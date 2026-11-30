#include "frameeagle/audit.hpp"
#include "frameeagle/eagle_art.hpp"
#include "frameeagle/guard_link.hpp"
#include "frameeagle/json.hpp"
#include "frameeagle/ocsf.hpp"
#include "frameeagle/oui.hpp"
#include "frameeagle/passport.hpp"
#include "frameeagle/pcap_dissector.hpp"
#include "frameeagle/pcap_generator.hpp"
#include "frameeagle/route_guard.hpp"
#include "frameeagle/scorer.hpp"
#include "frameeagle/sha256.hpp"
#include "frameeagle/split_truth.hpp"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace frameeagle;

namespace {

int g_tests_run = 0;
int g_assertions = 0;

#define FE_CHECK(cond)                                                                      \
  do {                                                                                      \
    ++g_assertions;                                                                         \
    if (!(cond)) {                                                                          \
      std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " << #cond << std::endl;  \
      std::exit(1);                                                                         \
    }                                                                                       \
  } while (0)

std::string make_temp_dir(const char* prefix) {
  std::string tpl = std::string("/tmp/") + prefix + "-XXXXXX";
  std::vector<char> buf(tpl.begin(), tpl.end());
  buf.push_back('\0');
  char* res = ::mkdtemp(buf.data());
  FE_CHECK(res != nullptr);
  return std::string(res);
}

void test_sha256_vectors() {
  ++g_tests_run;
  FE_CHECK(Sha256::hex("") ==
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  FE_CHECK(Sha256::hex("abc") ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  std::string long_msg(1000000, 'a');
  FE_CHECK(Sha256::hex(long_msg) ==
           "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

void test_json_canonical_and_roundtrip() {
  ++g_tests_run;
  JsonValue obj = JsonValue::object();
  obj["zeta"] = 42;
  obj["alpha"] = "hello \"world\"\nline2";
  obj["flag"] = true;
  JsonValue nested = JsonValue::array();
  nested.push_back(1);
  nested.push_back("two");
  obj["list"] = nested;

  std::string canon = obj.dump_canonical();
  // Keys must appear strictly sorted: alpha, flag, list, zeta
  FE_CHECK(canon.find("{\"alpha\":") == 0);
  auto parsed = JsonValue::parse(canon);
  FE_CHECK(parsed.has_value());
  FE_CHECK(parsed->at_or_null("zeta").as_int() == 42);
  FE_CHECK(parsed->at_or_null("flag").as_bool() == true);
  FE_CHECK(parsed->at_or_null("list").as_array().size() == 2);

  // Reject malformed inputs cleanly
  FE_CHECK(!JsonValue::parse("{unquoted:1}").has_value());
  FE_CHECK(!JsonValue::parse("{\"a\":1").has_value());
}

void test_truncated_caplen_boundaries_0_to_140() {
  ++g_tests_run;
  auto pcap_bytes = PcapGenerator::build_hostile_hotel_pcap_bytes();
  FE_CHECK(pcap_bytes.size() > 24);

  // Walk every frame inside the generated PCAP and feed truncated slices [0..140]
  // allocated in exact-sized heap buffers so AddressSanitizer catches even a 1-byte over-read!
  size_t pos = 24; // after 24-byte global pcap header
  size_t frame_count = 0;
  while (pos + 16 <= pcap_bytes.size()) {
    uint32_t incl_len = 0;
    std::memcpy(&incl_len, &pcap_bytes[pos + 8], 4);
    pos += 16;
    FE_CHECK(pos + incl_len <= pcap_bytes.size());
    const uint8_t* full_frame = &pcap_bytes[pos];
    pos += incl_len;
    ++frame_count;

    size_t max_cut = std::min<size_t>(incl_len, 140);
    for (size_t cut = 0; cut <= max_cut; ++cut) {
      std::vector<uint8_t> exact_heap_slice(cut);
      if (cut > 0) {
        std::memcpy(exact_heap_slice.data(), full_frame, cut);
      }
      DissectionSession s;
      PcapDissector::dissect_frame(
          cut == 0 ? nullptr : exact_heap_slice.data(),
          cut,
          incl_len,
          1 /* DLT_EN10MB */,
          s);
      FE_CHECK(s.counters.total_packets == 1);
    }
  }
  FE_CHECK(frame_count == 7);

  // Also test 802.1Q VLAN-tagged truncated frames and DLT_NULL frames
  for (size_t cut = 0; cut <= 32; ++cut) {
    std::vector<uint8_t> vlan_pkt(32, 0x00u);
    vlan_pkt[12] = 0x81; vlan_pkt[13] = 0x00; // 802.1Q
    vlan_pkt[16] = 0x81; vlan_pkt[17] = 0x00; // QinQ
    vlan_pkt[20] = 0x08; vlan_pkt[21] = 0x06; // ARP
    std::vector<uint8_t> exact(vlan_pkt.begin(), vlan_pkt.begin() + static_cast<std::ptrdiff_t>(cut));
    DissectionSession s;
    PcapDissector::dissect_frame(cut ? exact.data() : nullptr, cut, 64, 1, s);
  }
}

void test_cve_2024_3661_dhcp_option_121() {
  ++g_tests_run;
  // Valid TunnelVision Option 121 payload: 0.0.0.0/1 -> 10.13.37.1, 128.0.0.0/1 -> 10.13.37.1
  const uint8_t valid_opt121[] = {
      1, 0x00, 10, 13, 37, 1,
      1, 0x80, 10, 13, 37, 1,
      0, 10, 13, 37, 254 // /0 default route (0 significant octets + 4B gw)
  };
  std::vector<ClasslessRoute> routes;
  FE_CHECK(parse_dhcp_classless_routes(valid_opt121, sizeof(valid_opt121), 121, routes));
  FE_CHECK(routes.size() == 3);
  FE_CHECK(routes[0].prefix == "0.0.0.0" && routes[0].prefix_len == 1 && routes[0].gateway == "10.13.37.1");
  FE_CHECK(routes[1].prefix == "128.0.0.0" && routes[1].prefix_len == 1 && routes[1].gateway == "10.13.37.1");
  FE_CHECK(routes[2].prefix == "0.0.0.0" && routes[2].prefix_len == 0 && routes[2].gateway == "10.13.37.254");

  // Invalid mask_width > 32 must fail cleanly
  const uint8_t bad_mask[] = {33, 192, 168, 1, 1, 10, 0, 0, 1};
  std::vector<ClasslessRoute> bad_out;
  FE_CHECK(!parse_dhcp_classless_routes(bad_mask, sizeof(bad_mask), 121, bad_out));

  // Truncated mid-gateway must fail cleanly without reading past end
  for (size_t cut = 0; cut < 6; ++cut) {
    std::vector<uint8_t> short_buf(valid_opt121, valid_opt121 + cut);
    std::vector<ClasslessRoute> r2;
    FE_CHECK(!parse_dhcp_classless_routes(cut ? short_buf.data() : nullptr, cut, 121, r2));
  }

  // Zero-length DHCP option inside a full Ethernet/IPv4/UDP/BOOTP packet must NOT infinite-loop
  std::vector<uint8_t> frame(14 + 20 + 8 + 248, 0u);
  frame[12] = 0x08; frame[13] = 0x00; // IPv4
  frame[14] = 0x45;
  uint16_t ip_total = static_cast<uint16_t>(20 + 8 + 248);
  frame[16] = static_cast<uint8_t>(ip_total >> 8);
  frame[17] = static_cast<uint8_t>(ip_total & 0xff);
  frame[23] = 17; // UDP
  frame[34] = 0; frame[35] = 67;
  frame[36] = 0; frame[37] = 68;
  uint16_t udp_total = static_cast<uint8_t>(8) + 248;
  frame[38] = static_cast<uint8_t>(udp_total >> 8);
  frame[39] = static_cast<uint8_t>(udp_total & 0xff);
  size_t bootp_off = 42;
  frame[bootp_off + 236] = 0x63;
  frame[bootp_off + 237] = 0x82;
  frame[bootp_off + 238] = 0x53;
  frame[bootp_off + 239] = 0x63;
  // Option 99 with length 0, followed by Option 53 ACK, followed by END (255)
  frame[bootp_off + 240] = 99;
  frame[bootp_off + 241] = 0;
  frame[bootp_off + 242] = 53;
  frame[bootp_off + 243] = 1;
  frame[bootp_off + 244] = 5;
  frame[bootp_off + 245] = 255;

  DissectionSession ds;
  PcapDissector::dissect_frame(frame.data(), frame.size(), frame.size(), 1, ds);
  FE_CHECK(ds.counters.dhcp_packets == 1);
  FE_CHECK(ds.dhcp_events.size() == 1);
  FE_CHECK(ds.dhcp_events[0].message_type == 5);
}

void test_icmpv6_ra_zero_len_option_defense() {
  ++g_tests_run;
  // Construct Ethernet + IPv6 + ICMPv6 Type 134 RA where ND option has length=0 (infinite-loop CVE trap)
  std::vector<uint8_t> pkt(14 + 40 + 24, 0u);
  pkt[12] = 0x86; pkt[13] = 0xDD;
  pkt[14] = 0x60;
  pkt[18] = 0x00; pkt[19] = 24; // payload len 24
  pkt[20] = 58; // ICMPv6
  pkt[21] = 255;
  pkt[54] = 134; // Router Advertisement
  // At offset 54 + 16 = 70: ND Option 25 with length_units = 0!
  pkt[70] = 25;
  pkt[71] = 0;

  DissectionSession ds;
  PcapDissector::dissect_frame(pkt.data(), pkt.size(), pkt.size(), 1, ds);
  FE_CHECK(ds.counters.icmpv6_ra_packets == 1);
  FE_CHECK(ds.counters.malformed_packets == 1);
}

void test_dns_compression_pointer_loop_defense() {
  ++g_tests_run;
  // 1. Self-pointing compression loop at offset 12: 0xC0 0x0C
  const uint8_t self_loop[] = {
      0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
  };
  DnsObservation out;
  FE_CHECK(!parse_dns_wire_packet(self_loop, sizeof(self_loop), out));

  // 2. Mutual 2-pointer cycle: offset 12 -> 14 (0xC0 0x0E), offset 14 -> 12 (0xC0 0x0C)
  const uint8_t mutual_loop[] = {
      0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
  };
  FE_CHECK(!parse_dns_wire_packet(mutual_loop, sizeof(mutual_loop), out));

  // 3. Out-of-bounds pointer 0xC0 0xFF
  const uint8_t oob_ptr[] = {
      0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0xC0, 0xFF, 0x00, 0x01, 0x00, 0x01
  };
  FE_CHECK(!parse_dns_wire_packet(oob_ptr, sizeof(oob_ptr), out));

  // 4. Valid query builder + parser round-trip & entropy check
  auto valid_q = build_dns_wire_query("apple.com", 1, 0xABCD);
  FE_CHECK(parse_dns_wire_packet(valid_q.data(), valid_q.size(), out));
  FE_CHECK(out.qname == "apple.com");
  FE_CHECK(out.txid == 0xABCD);
  FE_CHECK(out.max_label_entropy < 3.0);

  auto c2_q = build_dns_wire_query(
      "a9f38d1c7e4b2095f6d182c4e7a09b3d5c8f1e2a4b7d9e0f.stage2.example.org", 16, 0x2222);
  FE_CHECK(parse_dns_wire_packet(c2_q.data(), c2_q.size(), out));
  FE_CHECK(out.max_label_entropy >= 3.90);
  FE_CHECK(out.subdomain_length >= 36);
}

void test_passport_drift_and_audit_tamper() {
  ++g_tests_run;
  std::string tmp = make_temp_dir("fe-store-test");

  // 1. AuditStore hash chain + tamper detection
  AuditStore audit(tmp);
  audit.append_event("first_boot", JsonValue::object(), 1700000001.0);
  JsonValue d2 = JsonValue::object();
  d2["score"] = 98;
  audit.append_event("score_checked", d2, 1700000005.0);
  audit.append_event("passport_pinned", JsonValue::object(), 1700000010.0);

  auto ver_ok = audit.verify();
  FE_CHECK(ver_ok.ok);
  FE_CHECK(ver_ok.entries == 3);

  struct stat st{};
  FE_CHECK(::stat(audit.audit_path().c_str(), &st) == 0);
  FE_CHECK((st.st_mode & 0777) == 0600);

  // Tamper with line 2 ("score":98 -> "score":99) without recomputing hashes
  {
    std::ifstream in(audit.audit_path());
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string content = ss.str();
    auto p = content.find("\"score\":98");
    FE_CHECK(p != std::string::npos);
    content.replace(p, 10, "\"score\":99");
    std::ofstream out(audit.audit_path(), std::ios::trunc);
    out << content;
  }
  auto ver_bad = audit.verify();
  FE_CHECK(!ver_bad.ok);
  FE_CHECK(ver_bad.broken_at.has_value() && *ver_bad.broken_at == 2);

  // 2. PassportStore Known-SSID pinning & Evil Twin MAC drift
  PassportStore passports(tmp);
  auto entry = passports.trust_network(
      "Campus-Secure", "10.20.0.1", "78:8a:20:11:22:33", "Ubiquiti Inc. (UniFi)", "Let's Encrypt");
  FE_CHECK(!entry.fingerprint.empty());

  NetworkSnapshot clean_net;
  clean_net.ssid = "Campus-Secure";
  clean_net.gateway_ip = "10.20.0.1";
  clean_net.gateway_mac = "78:8a:20:11:22:33";
  clean_net.gateway_vendor = "Ubiquiti Inc. (UniFi)";
  FE_CHECK(passports.evaluate_drift(clean_net).empty());

  // A clean report has no "Top reasons" to show
  TrustReport clean_rep;
  FE_CHECK(TrustScorer::top_reasons(clean_rep, 3).empty());

  NetworkSnapshot evil_twin_net = clean_net;
  evil_twin_net.gateway_mac = "00:13:37:aa:bb:cc";
  evil_twin_net.gateway_vendor = lookup_mac_vendor("00:13:37:aa:bb:cc").vendor;
  auto drift = passports.evaluate_drift(evil_twin_net);
  FE_CHECK(drift.size() == 1);
  FE_CHECK(drift[0].id == "FE-PASSPORT-MAC-DRIFT");
  FE_CHECK(drift[0].score_delta == -45);

  std::string exp_path = tmp + "/exported_passports.json";
  FE_CHECK(passports.export_to_file(exp_path));
  PassportStore imported(tmp + "/sub");
  FE_CHECK(imported.import_from_file(exp_path, false) == 1);
}

void test_hostile_pcap_safe_test_and_ocsf_and_guard_link() {
  ++g_tests_run;
#ifdef FRAMEEAGLE_SOURCE_DIR
  std::string fixture_path = std::string(FRAMEEAGLE_SOURCE_DIR) + "/tests/fixtures/hostile_hotel_mitm.pcap";
#else
  std::string fixture_path = "/tmp/hostile_hotel_mitm.pcap";
#endif
  FE_CHECK(PcapGenerator::write_hostile_hotel_pcap(fixture_path));

  auto rep = TrustScorer::run_safe_test(fixture_path);
  FE_CHECK(rep.score <= 15);
  FE_CHECK(rep.band == TrustBand::Intercepted);
  FE_CHECK(rep.status_word == "INTERCEPTED");
  FE_CHECK(rep.findings.size() >= 6);

  // Verify every major attack vector fired
  bool saw_cve = false, saw_mitm6 = false, saw_wpad = false, saw_arp = false, saw_tls = false, saw_dns = false;
  for (const auto& f : rep.findings) {
    if (f.id == "FE-DHCP-CVE-2024-3661") saw_cve = true;
    if (f.id == "FE-IPV6-MITM6-RDNSS") saw_mitm6 = true;
    if (f.id == "FE-DHCP-WPAD-252") saw_wpad = true;
    if (f.id == "FE-ARP-MAC-FLIP") saw_arp = true;
    if (f.id == "FE-TLS-MITM-PROXY") saw_tls = true;
    if (f.id == "FE-SPLIT-DNS-BOGON" || f.id == "FE-DNS-WIRE-BOGON") saw_dns = true;
  }
  FE_CHECK(saw_cve && saw_mitm6 && saw_wpad && saw_arp && saw_tls && saw_dns);

  // Plain-English "Top reasons" summary: 3 lines, biggest penalty first
  auto reasons = TrustScorer::top_reasons(rep, 3);
  FE_CHECK(reasons.size() == 3);
  FE_CHECK(reasons[0].find("HTTPS") != std::string::npos);
  FE_CHECK(reasons[1].find("VPN") != std::string::npos);
  FE_CHECK(reasons[2].find("DNS") != std::string::npos);
  for (const auto& line : reasons) FE_CHECK(line.size() <= 90);
  FE_CHECK(TrustScorer::top_reasons(rep, 1).size() == 1);

  // Pentest-hardware OUI finding must read as a hint, not proof
  bool saw_oui_hint = false;
  for (const auto& f : rep.findings) {
    if (f.id == "FE-GATEWAY-GADGET-OUI") {
      saw_oui_hint = f.title.find("hint") != std::string::npos &&
                     f.summary.find("spoof") != std::string::npos;
    }
  }
  FE_CHECK(saw_oui_hint);

  // Verify OCSF v1.3.0 export
  auto ocsf = OcsfExporter::report_to_ocsf_bundle(rep);
  FE_CHECK(ocsf.is_array());
  FE_CHECK(ocsf.as_array().size() == rep.findings.size());
  FE_CHECK(ocsf.as_array()[0].at_or_null("class_uid").as_int() == 2004);
  FE_CHECK(ocsf.as_array()[0].at_or_null("metadata").at_or_null("product").at_or_null("vendor_name").as_string() ==
           "sh. industries");

  // Verify Guard Link composite BadUSB correlation against a mock DuckyGuard directory
  std::string dg_dir = make_temp_dir("fe-dg-mock");
  AuditStore::ensure_private_dir(dg_dir + "/incidents");
  AuditStore::write_private_file(dg_dir + "/trusted_devices.json", "{\"apple-kbd\":{\"product\":\"Built-in\"}}");
  AuditStore::write_private_file(dg_dir + "/incidents/incident-20261128-120000-001.json",
                                 "{\"id\":\"20261128-120000-001\",\"summary\":\"Flipper typed 124 keys at 250 keys/s\"}");
  auto gl = GuardLink::inspect_sibling(rep, dg_dir);
  FE_CHECK(gl.installed);
  FE_CHECK(gl.trusted_keyboard_count == 1);
  FE_CHECK(gl.incident_count == 1);
  FE_CHECK(gl.composite_usb_alert);

  // Verify 3D Raymarched TrueColor ASCII Eagle Eye shader & plates render cleanly
  FE_CHECK(EagleArt::render_ansi_eagle(0, false).size() == 24);
  FE_CHECK(EagleArt::render_ansi_eagle(0, true).size() == 24);
  EagleEyeParams custom_p{};
  custom_p.gx = 0.18;
  custom_p.gy = -0.09;
  custom_p.threat = 0.5;
  auto eye_wide = EagleArt::render_ansi_eagle_eye(110, 36, custom_p);
  FE_CHECK(eye_wide.size() == 36);
  FE_CHECK(eye_wide[18].find("\033[38;2;") != std::string::npos);
  FE_CHECK(EagleArt::render_html_ascii_plate(0, false).find("<b>") != std::string::npos);
  FE_CHECK(EagleArt::render_html_ascii_plate(4, true).size() > 1200);
}

} // namespace

int main() {
  test_sha256_vectors();
  test_json_canonical_and_roundtrip();
  test_truncated_caplen_boundaries_0_to_140();
  test_cve_2024_3661_dhcp_option_121();
  test_icmpv6_ra_zero_len_option_defense();
  test_dns_compression_pointer_loop_defense();
  test_passport_drift_and_audit_tamper();
  test_hostile_pcap_safe_test_and_ocsf_and_guard_link();

  std::cout << "PASS: " << g_tests_run << " test suites (" << g_assertions
            << " assertions) passed with zero memory/UB errors.\n";
  return 0;
}
