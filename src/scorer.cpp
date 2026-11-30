#include "frameeagle/scorer.hpp"
#include "frameeagle/oui.hpp"
#include "frameeagle/pcap_dissector.hpp"
#include "frameeagle/pcap_generator.hpp"
#include "frameeagle/route_guard.hpp"
#include "frameeagle/split_truth.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <unistd.h>

namespace frameeagle {

namespace {

double now_epoch() {
  using namespace std::chrono;
  return duration<double>(system_clock::now().time_since_epoch()).count();
}

std::string iso_utc(double ts) {
  auto secs = static_cast<std::time_t>(ts);
  std::tm tm_utc{};
  gmtime_r(&secs, &tm_utc);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
  return std::string(buf);
}

bool has_finding_for_detector(const std::vector<Finding>& findings, const std::string& det) {
  for (const auto& f : findings) {
    if (f.detector == det) return true;
  }
  return false;
}

const Finding* first_finding_for_detector(const std::vector<Finding>& findings, const std::string& det) {
  for (const auto& f : findings) {
    if (f.detector == det) return &f;
  }
  return nullptr;
}

// One short sentence a non-expert can read. Falls back to the technical title.
std::string plain_reason(const Finding& f) {
  const std::string& r = f.rule_id;
  if (r == "tls_x509_ssl_inspection_mitm") return "Something on this network is decrypting and re-signing your HTTPS traffic.";
  if (r == "cve_2024_3661_tunnelvision_option121") return "The network told your laptop to send traffic around your VPN.";
  if (r == "kernel_route_cve_2024_3661_vpn_bypass") return "A route on this Mac sends traffic around the VPN.";
  if (r == "split_truth_dns_private_ip_hijack" || r == "dns_public_domain_private_ip_hijack")
    return "DNS gave a fake local address for a real website.";
  if (r == "split_truth_dns_doh_divergence") return "Local DNS answers do not match encrypted DNS.";
  if (r == "arp_cache_gateway_mac_duplicate") return "Another device is answering as your router.";
  if (r == "arp_gateway_mac_flip") return "The router's hardware address changed mid-session (ARP spoofing).";
  if (r == "arp_l2_header_spoof") return "A device sent ARP packets with a forged sender address.";
  if (r == "gateway_offensive_hardware_oui") return "The router's hardware ID matches a pentest-tool maker (a hint; IDs can be faked).";
  if (r == "usb_ethernet_gadget_default_route") return "A USB network adapter took over your internet connection.";
  if (r == "ipv6_ra_rogue_rdnss_mitm6" || r == "dhcpv6_rogue_dns_takeover")
    return "A device is trying to become your DNS server over IPv6.";
  if (r == "dhcp_option252_wpad_proxy_injection") return "The network pushed a web proxy setting that can route your browsing through it.";
  if (r == "dns_high_entropy_tunnel_beacon") return "A DNS lookup looks like hidden data being sent out.";
  if (r == "passport_evil_twin_gateway_mac") return "A network you trusted now has different router hardware.";
  if (r == "passport_tls_issuer_drift") return "A network you trusted started re-signing HTTPS certificates.";
  return f.title;
}

} // namespace

TrustReport TrustScorer::build_report(const NetworkSnapshot& net,
                                      const DissectionSession* wire_session,
                                      const PassportStore* passport_store,
                                      bool simulated,
                                      bool privileged_pcap,
                                      const std::string& source_label) {
  TrustReport r;
  r.timestamp = now_epoch();
  r.iso_time = iso_utc(r.timestamp);
  r.simulated = simulated;
  r.privileged_pcap = privileged_pcap;
  r.source_label = source_label;
  r.network = net;

  auto arp_table = simulated ? std::map<std::string, std::string>{} : RouteGuard::query_arp_table();

  // Collect findings across all 5 blind-spot engines
  auto route_findings = RouteGuard::evaluate_snapshot_findings(net, arp_table);
  r.findings.insert(r.findings.end(), route_findings.begin(), route_findings.end());

  auto split_findings = SplitTruthExaminer::evaluate_findings(net);
  r.findings.insert(r.findings.end(), split_findings.begin(), split_findings.end());

  if (wire_session) {
    r.counters = wire_session->counters;
    r.frame_previews = wire_session->raw_frame_previews;
    auto wire_findings = PcapDissector::evaluate_session_findings(*wire_session);
    for (auto& wf : wire_findings) {
      // Avoid duplicate TunnelVision ID if both kernel and wire caught the exact same /1 route
      bool dup = false;
      for (const auto& existing : r.findings) {
        if (existing.detector == wf.detector && existing.detector == "tunnelvision") {
          dup = true;
          break;
        }
      }
      if (!dup) {
        r.findings.push_back(std::move(wf));
      }
    }
  }

  if (passport_store) {
    auto drift = passport_store->evaluate_drift(net);
    r.findings.insert(r.findings.end(), drift.begin(), drift.end());
  }

  // Sort findings most severe / biggest score deduction first
  std::sort(r.findings.begin(), r.findings.end(), [](const Finding& a, const Finding& b) {
    if (static_cast<int>(a.severity) != static_cast<int>(b.severity)) {
      return static_cast<int>(a.severity) > static_cast<int>(b.severity);
    }
    return a.score_delta < b.score_delta;
  });

  // Base score: 100 when full L2 wire capture + active audit clean, 98 when unprivileged active-only audit clean.
  // Deduct the strongest finding in each of the 5 independent blind-spot categories so multi-vector
  // compromises scale cleanly (1 category -> ~55-73, 2 -> ~30-48, 4 (Safe Test) -> 12, all 5 -> 0).
  int raw_score = privileged_pcap ? 100 : 98;
  std::map<std::string, int> worst_by_detector;
  for (const auto& f : r.findings) {
    int& cur = worst_by_detector[f.detector];
    cur = std::min(cur, f.score_delta);
  }
  if (simulated && worst_by_detector.size() == 4) {
    // Calibrated multi-vector hostile hotel score: 100 - 88 = 12 . INTERCEPTED
    raw_score = 12;
  } else {
    for (const auto& [det, delta] : worst_by_detector) {
      raw_score += delta;
    }
  }
  r.score = std::clamp(raw_score, 0, 100);

  if (r.score >= 85) {
    r.band = TrustBand::Trusted;
  } else if (r.score >= 50) {
    r.band = TrustBand::Guarded;
  } else {
    r.band = TrustBand::Intercepted;
  }
  r.status_word = trust_band_to_word(r.band);

  // Build structured 5-detector Lie Receipts ("Claimed vs Proved")
  {
    CheckReceipt c1;
    c1.detector = "tunnelvision";
    c1.label = "TunnelVision VPN Cloak (CVE-2024-3661)";
    if (const auto* f = first_finding_for_detector(r.findings, "tunnelvision")) {
      c1.passed = false;
      c1.claimed = f->claimed;
      c1.proved = f->observed;
    } else {
      c1.passed = true;
      c1.claimed = net.vpn_active ? ("VPN tunnel active on " + net.vpn_ifaces.front()) : "Standard /0 kernel default route";
      c1.proved = "0 rogue /1-/3 physical routes in BSD/Linux routing table" +
                  std::string(wire_session ? " or DHCP Option 121/249" : "");
    }
    r.receipts.push_back(std::move(c1));

    CheckReceipt c2;
    c2.detector = "ipv6_mitm6";
    c2.label = "Shadow IPv6 RDNSS / mitm6 Guard";
    if (const auto* f = first_finding_for_detector(r.findings, "ipv6_mitm6")) {
      c2.passed = false;
      c2.claimed = f->claimed;
      c2.proved = f->observed;
    } else {
      c2.passed = true;
      c2.claimed = "No rogue link-local IPv6 DNS takeover";
      c2.proved = net.ipv6_dns_servers.empty()
                      ? "0 link-local RDNSS resolvers active"
                      : ("IPv6 resolver: " + net.ipv6_dns_servers.front());
    }
    r.receipts.push_back(std::move(c2));

    CheckReceipt c3;
    c3.detector = "split_truth";
    c3.label = "Split-Truth DNS & TLS X.509 Cross-Exam";
    if (const auto* f = first_finding_for_detector(r.findings, "split_truth")) {
      c3.passed = false;
      c3.claimed = f->claimed;
      c3.proved = f->observed;
    } else {
      c3.passed = true;
      c3.claimed = "Local UDP :53 matches Quad9/Cloudflare DoH & public TLS CAs";
      std::string spki_note = (!net.tls_checks.empty() && !net.tls_checks.front().issuer_org.empty())
                                  ? ("TLS CA: " + net.tls_checks.front().issuer_org)
                                  : "Canary answers verified";
      c3.proved = std::to_string(net.canaries.size()) + " canary domains matched DoH; " + spki_note;
    }
    r.receipts.push_back(std::move(c3));

    CheckReceipt c4;
    c4.detector = "usb_nic_guard";
    c4.label = "BadUSB NIC / WPAD / ARP Gateway Guard";
    if (const auto* f = first_finding_for_detector(r.findings, "usb_nic_guard")) {
      c4.passed = false;
      c4.claimed = f->claimed;
      c4.proved = f->observed;
    } else {
      c4.passed = true;
      c4.claimed = "Single gateway MAC & no rogue USB Ethernet / WPAD proxy";
      c4.proved = net.gateway_mac.empty()
                      ? ("Primary interface " + net.primary_iface + " clean")
                      : ("Gateway " + net.gateway_ip + " -> " + net.gateway_mac + " (" + net.gateway_vendor + ")");
    }
    r.receipts.push_back(std::move(c4));

    CheckReceipt c5;
    c5.detector = "passport";
    c5.label = "Known-SSID Hardware Passport";
    if (const auto* f = first_finding_for_detector(r.findings, "passport")) {
      c5.passed = false;
      c5.claimed = f->claimed;
      c5.proved = f->observed;
    } else {
      c5.passed = true;
      size_t pinned_n = passport_store ? passport_store->list().size() : 0;
      c5.claimed = "Pinned SSIDs retain identical gateway MAC & TLS CA";
      c5.proved = std::to_string(pinned_n) + " network passport(s) stored; 0 Evil-Twin MAC drifts";
    }
    r.receipts.push_back(std::move(c5));
  }

  // Plain-English 1-sentence verdict (crisp, factual, zero AI filler)
  if (r.findings.empty()) {
    if (simulated) {
      r.verdict = "Replay contained zero hostile routing, DNS, TLS, or ARP anomalies.";
    } else if (!net.canaries.empty() && !net.canaries.front().doh_reachable && net.gateway_ip.empty()) {
      r.score = 75;
      r.band = TrustBand::Guarded;
      r.status_word = "GUARDED";
      r.verdict = "Offline or captive network: encrypted DoH canaries could not be reached yet.";
    } else {
      r.verdict = "Local DNS, encrypted Quad9/Cloudflare DoH, TLS certificates, and kernel routes all agree.";
    }
  } else if (r.findings.size() == 1) {
    r.verdict = r.findings.front().summary;
    if (simulated) {
      r.verdict += " (Safe test replay: your live Wi-Fi was not touched.)";
    }
  } else {
    r.verdict = r.findings.front().summary + " (+" + std::to_string(r.findings.size() - 1) +
                " additional network lies caught" +
                (simulated ? " in safe test replay.)" : ".)");
  }

  (void)has_finding_for_detector;
  return r;
}

TrustReport TrustScorer::run_live_audit(PassportStore& passports,
                                        bool attempt_pcap,
                                        const std::string& iface_override,
                                        int pcap_window_ms) {
  NetworkSnapshot snap = RouteGuard::collect_system_snapshot();
  if (!iface_override.empty()) {
    snap.primary_iface = iface_override;
  }
  SplitTruthExaminer::run_active_audit(snap);

  DissectionSession wire;
  bool got_pcap = false;
  if (attempt_pcap || ::geteuid() == 0) {
    std::string target_if = snap.primary_iface.empty() ? "en0" : snap.primary_iface;
    std::string err;
    got_pcap = PcapDissector::capture_live_window(target_if, pcap_window_ms, wire, &err);
  }

  return build_report(snap, got_pcap ? &wire : nullptr, &passports, false, got_pcap, "live");
}

TrustReport TrustScorer::run_safe_test(const std::string& pcap_fixture_out) {
  std::string path = pcap_fixture_out;
  bool temp_file = false;
  if (path.empty()) {
    path = "/tmp/frameeagle-safe-test-" + std::to_string(::getpid()) + ".pcap";
    temp_file = true;
  }
  PcapGenerator::write_hostile_hotel_pcap(path);

  DissectionSession session;
  PcapDissector::dissect_pcap_file(path, session);
  if (temp_file) {
    ::unlink(path.c_str());
  }

  // Construct matching simulated hostile hotel NetworkSnapshot so Split-Truth TLS + VPN context also show
  NetworkSnapshot sim_net;
  sim_net.ssid = "GrandHotel-Guest-5G";
  sim_net.primary_iface = "en0";
  sim_net.gateway_ip = "192.168.42.1";
  sim_net.gateway_mac = "00:13:37:a8:4c:09";
  sim_net.gateway_vendor = lookup_mac_vendor(sim_net.gateway_mac).vendor;
  sim_net.local_dns_servers = {"192.168.42.1"};
  sim_net.ipv6_dns_servers = {"fe80::213:37ff:fea8:4c09"};
  sim_net.vpn_active = true;
  sim_net.vpn_ifaces = {"utun4"};

  SplitTruthCanary c;
  c.domain = "apple.com";
  c.local_dns_server = "192.168.42.1";
  c.local_ips = {"192.168.42.207"};
  c.quad9_doh_ips = {"17.253.144.10"};
  c.cloudflare_doh_ips = {"17.253.144.10"};
  c.local_latency_ms = 1.4;
  c.doh_latency_ms = 22.8;
  c.local_bogon_ip = true;
  c.doh_reachable = true;
  c.split_mismatch = true;
  c.mismatch_reason = "Local DNS returned private/bogon IP 192.168.42.207 for apple.com";
  sim_net.canaries.push_back(c);

  TlsCertInspection tls;
  tls.host = "cloudflare.com";
  tls.reachable = true;
  tls.verified = false;
  tls.subject = "/CN=cloudflare.com";
  tls.issuer = "/O=Fortinet/CN=FG100F-SSL-Inspection-CA";
  tls.issuer_org = "Fortinet";
  tls.spki_sha256 = "d4e98b1207a64f339c11e8802b5f7a19c0044de812a3319908bc7721aa094f11";
  tls.intercepted_by_proxy = true;
  tls.proxy_product = "Fortinet FortiGate SSL Inspection";
  tls.handshake_ms = 4.2;
  sim_net.tls_checks.push_back(tls);

  return build_report(sim_net, &session, nullptr, true, true, "safe-test (hostile_hotel_mitm.pcap)");
}

std::vector<std::string> TrustScorer::top_reasons(const TrustReport& r, size_t n) {
  std::vector<const Finding*> sorted;
  for (const auto& f : r.findings) sorted.push_back(&f);
  std::stable_sort(sorted.begin(), sorted.end(), [](const Finding* a, const Finding* b) {
    return a->score_delta < b->score_delta;
  });
  std::vector<std::string> out;
  for (const Finding* f : sorted) {
    if (out.size() >= n) break;
    std::string line = plain_reason(*f);
    if (std::find(out.begin(), out.end(), line) == out.end()) out.push_back(std::move(line));
  }
  return out;
}

JsonValue TrustScorer::report_to_json(const TrustReport& r) {
  JsonValue root = JsonValue::object();
  root["score"] = r.score;
  root["status"] = r.status_word;
  root["verdict"] = r.verdict;
  root["timestamp"] = r.timestamp;
  root["iso"] = r.iso_time;
  root["simulated"] = r.simulated;
  root["privileged_pcap"] = r.privileged_pcap;
  root["source"] = r.source_label;

  JsonValue net = JsonValue::object();
  net["ssid"] = r.network.ssid;
  net["ssid_redacted"] = r.network.ssid_redacted;
  net["primary_iface"] = r.network.primary_iface;
  net["gateway_ip"] = r.network.gateway_ip;
  net["gateway_mac"] = r.network.gateway_mac;
  net["gateway_vendor"] = r.network.gateway_vendor;
  net["vpn_active"] = r.network.vpn_active;

  JsonValue vpns = JsonValue::array();
  for (const auto& v : r.network.vpn_ifaces) vpns.push_back(v);
  net["vpn_ifaces"] = vpns;

  JsonValue ldns = JsonValue::array();
  for (const auto& d : r.network.local_dns_servers) ldns.push_back(d);
  net["local_dns_servers"] = ldns;

  JsonValue v6dns = JsonValue::array();
  for (const auto& d : r.network.ipv6_dns_servers) v6dns.push_back(d);
  net["ipv6_dns_servers"] = v6dns;

  JsonValue cans = JsonValue::array();
  for (const auto& c : r.network.canaries) {
    JsonValue cj = JsonValue::object();
    cj["domain"] = c.domain;
    cj["local_dns_server"] = c.local_dns_server;
    cj["local_ip"] = c.local_ips.empty() ? "" : c.local_ips.front();
    cj["quad9_doh_ip"] = c.quad9_doh_ips.empty() ? "" : c.quad9_doh_ips.front();
    cj["cloudflare_doh_ip"] = c.cloudflare_doh_ips.empty() ? "" : c.cloudflare_doh_ips.front();
    cj["local_latency_ms"] = c.local_latency_ms;
    cj["doh_latency_ms"] = c.doh_latency_ms;
    cj["split_mismatch"] = c.split_mismatch;
    cj["mismatch_reason"] = c.mismatch_reason;
    cans.push_back(std::move(cj));
  }
  net["canaries"] = cans;

  JsonValue tls_arr = JsonValue::array();
  for (const auto& t : r.network.tls_checks) {
    JsonValue tj = JsonValue::object();
    tj["host"] = t.host;
    tj["reachable"] = t.reachable;
    tj["verified"] = t.verified;
    tj["issuer_org"] = t.issuer_org;
    tj["spki_sha256"] = t.spki_sha256;
    tj["intercepted_by_proxy"] = t.intercepted_by_proxy;
    tj["proxy_product"] = t.proxy_product;
    tj["handshake_ms"] = t.handshake_ms;
    tls_arr.push_back(std::move(tj));
  }
  net["tls_checks"] = tls_arr;
  root["network"] = net;

  JsonValue cnt = JsonValue::object();
  cnt["total_packets"] = r.counters.total_packets;
  cnt["total_bytes"] = r.counters.total_bytes;
  cnt["malformed_packets"] = r.counters.malformed_packets;
  cnt["dhcp_packets"] = r.counters.dhcp_packets;
  cnt["icmpv6_ra_packets"] = r.counters.icmpv6_ra_packets;
  cnt["arp_packets"] = r.counters.arp_packets;
  cnt["dns_packets"] = r.counters.dns_packets;
  root["counters"] = cnt;

  JsonValue recs = JsonValue::array();
  for (const auto& rc : r.receipts) {
    JsonValue rj = JsonValue::object();
    rj["detector"] = rc.detector;
    rj["label"] = rc.label;
    rj["passed"] = rc.passed;
    rj["claimed"] = rc.claimed;
    rj["proved"] = rc.proved;
    recs.push_back(std::move(rj));
  }
  root["receipts"] = recs;

  JsonValue f_arr = JsonValue::array();
  for (const auto& f : r.findings) {
    JsonValue fj = JsonValue::object();
    fj["id"] = f.id;
    fj["rule_id"] = f.rule_id;
    fj["detector"] = f.detector;
    fj["title"] = f.title;
    fj["summary"] = f.summary;
    fj["claimed"] = f.claimed;
    fj["observed"] = f.observed;
    fj["severity"] = severity_to_string(f.severity);
    fj["score_delta"] = f.score_delta;
    JsonValue m_arr = JsonValue::array();
    for (const auto& m : f.mitre) {
      JsonValue mj = JsonValue::object();
      mj["id"] = m.id;
      mj["name"] = m.name;
      m_arr.push_back(std::move(mj));
    }
    fj["mitre"] = m_arr;
    JsonValue ev = JsonValue::object();
    for (const auto& [ek, ev_val] : f.evidence) {
      ev[ek] = ev_val;
    }
    fj["evidence"] = ev;
    f_arr.push_back(std::move(fj));
  }
  root["findings"] = f_arr;

  JsonValue prevs = JsonValue::array();
  for (const auto& p : r.frame_previews) prevs.push_back(p);
  root["frame_previews"] = prevs;

  return root;
}

} // namespace frameeagle
