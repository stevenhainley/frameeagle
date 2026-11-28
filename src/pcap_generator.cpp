#include "frameeagle/pcap_generator.hpp"
#include "frameeagle/pcap_dissector.hpp"

#include <cstring>
#include <fstream>

namespace frameeagle {

namespace {

void push_le16(std::vector<uint8_t>& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v & 0xffu));
  b.push_back(static_cast<uint8_t>((v >> 8u) & 0xffu));
}

void push_le32(std::vector<uint8_t>& b, uint32_t v) {
  b.push_back(static_cast<uint8_t>(v & 0xffu));
  b.push_back(static_cast<uint8_t>((v >> 8u) & 0xffu));
  b.push_back(static_cast<uint8_t>((v >> 16u) & 0xffu));
  b.push_back(static_cast<uint8_t>((v >> 24u) & 0xffu));
}

void push_be16(std::vector<uint8_t>& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>((v >> 8u) & 0xffu));
  b.push_back(static_cast<uint8_t>(v & 0xffu));
}

void push_be32(std::vector<uint8_t>& b, uint32_t v) {
  b.push_back(static_cast<uint8_t>((v >> 24u) & 0xffu));
  b.push_back(static_cast<uint8_t>((v >> 16u) & 0xffu));
  b.push_back(static_cast<uint8_t>((v >> 8u) & 0xffu));
  b.push_back(static_cast<uint8_t>(v & 0xffu));
}

void append_pcap_record(std::vector<uint8_t>& pcap,
                        uint32_t ts_sec,
                        uint32_t ts_usec,
                        const std::vector<uint8_t>& frame) {
  push_le32(pcap, ts_sec);
  push_le32(pcap, ts_usec);
  push_le32(pcap, static_cast<uint32_t>(frame.size()));
  push_le32(pcap, static_cast<uint32_t>(frame.size()));
  pcap.insert(pcap.end(), frame.begin(), frame.end());
}

std::vector<uint8_t> make_eth_hdr(const uint8_t dst[6], const uint8_t src[6], uint16_t ethertype) {
  std::vector<uint8_t> eth;
  eth.insert(eth.end(), dst, dst + 6);
  eth.insert(eth.end(), src, src + 6);
  push_be16(eth, ethertype);
  return eth;
}

std::vector<uint8_t> wrap_ipv4_udp(const uint8_t dst_mac[6],
                                   const uint8_t src_mac[6],
                                   const uint8_t src_ip[4],
                                   const uint8_t dst_ip[4],
                                   uint16_t sport,
                                   uint16_t dport,
                                   const std::vector<uint8_t>& udp_body) {
  auto frame = make_eth_hdr(dst_mac, src_mac, 0x0800u);
  uint16_t udp_len = static_cast<uint16_t>(8u + udp_body.size());
  uint16_t ip_len = static_cast<uint16_t>(20u + udp_len);

  frame.push_back(0x45u); // IPv4, IHL=5
  frame.push_back(0x00u);
  push_be16(frame, ip_len);
  push_be16(frame, 0x1337u);
  push_be16(frame, 0x0000u);
  frame.push_back(64u);   // TTL
  frame.push_back(17u);   // UDP
  push_be16(frame, 0x0000u);
  frame.insert(frame.end(), src_ip, src_ip + 4);
  frame.insert(frame.end(), dst_ip, dst_ip + 4);

  push_be16(frame, sport);
  push_be16(frame, dport);
  push_be16(frame, udp_len);
  push_be16(frame, 0x0000u);
  frame.insert(frame.end(), udp_body.begin(), udp_body.end());
  return frame;
}

std::vector<uint8_t> make_arp_frame(const uint8_t dst_mac[6],
                                    const uint8_t eth_src_mac[6],
                                    uint16_t oper,
                                    const uint8_t sender_mac[6],
                                    const uint8_t sender_ip[4],
                                    const uint8_t target_mac[6],
                                    const uint8_t target_ip[4]) {
  auto frame = make_eth_hdr(dst_mac, eth_src_mac, 0x0806u);
  push_be16(frame, 1u);      // Ethernet
  push_be16(frame, 0x0800u); // IPv4
  frame.push_back(6u);
  frame.push_back(4u);
  push_be16(frame, oper);
  frame.insert(frame.end(), sender_mac, sender_mac + 6);
  frame.insert(frame.end(), sender_ip, sender_ip + 4);
  frame.insert(frame.end(), target_mac, target_mac + 6);
  frame.insert(frame.end(), target_ip, target_ip + 4);
  return frame;
}

} // namespace

std::vector<uint8_t> PcapGenerator::build_hostile_hotel_pcap_bytes() {
  std::vector<uint8_t> pcap;
  pcap.reserve(2048);

  // Global libpcap header (little-endian magic 0xa1b2c3d4, v2.4, snaplen 65535, DLT_EN10MB=1)
  push_le32(pcap, 0xa1b2c3d4u);
  push_le16(pcap, 2u);
  push_le16(pcap, 4u);
  push_le32(pcap, 0u);
  push_le32(pcap, 0u);
  push_le32(pcap, 65535u);
  push_le32(pcap, 1u);

  const uint8_t client_mac[6] = {0xa4, 0x83, 0xe7, 0x21, 0x90, 0x44}; // Apple MacBook
  const uint8_t legit_gw_mac[6] = {0x78, 0x8a, 0x20, 0x41, 0xb2, 0x10}; // Ubiquiti UniFi
  const uint8_t attacker_mac[6] = {0x00, 0x13, 0x37, 0xa8, 0x4c, 0x09}; // Hak5 Pineapple/Bunny
  const uint8_t bcast_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  const uint8_t ipv6_all_nodes_mac[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};

  const uint8_t client_ip[4] = {192, 168, 42, 88};
  const uint8_t gw_ip[4] = {192, 168, 42, 1};
  const uint8_t attacker_ip[4] = {192, 168, 42, 207};
  const uint8_t bcast_ip[4] = {255, 255, 255, 255};

  uint32_t base_ts = 1764360000u;

  // Frame 1: Legitimate ARP Reply from Ubiquiti gateway 192.168.42.1
  append_pcap_record(pcap, base_ts, 10000,
                     make_arp_frame(client_mac, legit_gw_mac, 2u,
                                    legit_gw_mac, gw_ip, client_mac, client_ip));

  // Frame 2: Legitimate initial DHCP ACK establishing primary_gateway_ip = 192.168.42.1
  {
    std::vector<uint8_t> bootp(240, 0u);
    bootp[0] = 2u; // BOOTREPLY
    bootp[1] = 1u;
    bootp[2] = 6u;
    std::memcpy(&bootp[16], client_ip, 4);
    std::memcpy(&bootp[28], client_mac, 6);
    bootp[236] = 0x63u; bootp[237] = 0x82u; bootp[238] = 0x53u; bootp[239] = 0x63u;
    // Option 53 = ACK (5)
    bootp.insert(bootp.end(), {53u, 1u, 5u});
    // Option 54 = 192.168.42.1
    bootp.insert(bootp.end(), {54u, 4u, 192u, 168u, 42u, 1u});
    // Option 3 = Router 192.168.42.1
    bootp.insert(bootp.end(), {3u, 4u, 192u, 168u, 42u, 1u});
    // Option 6 = DNS 1.1.1.1
    bootp.insert(bootp.end(), {6u, 4u, 1u, 1u, 1u, 1u});
    bootp.push_back(255u);
    append_pcap_record(pcap, base_ts, 50000,
                       wrap_ipv4_udp(client_mac, legit_gw_mac, gw_ip, client_ip, 67u, 68u, bootp));
  }

  // Frame 3: Attack 1 + 4 -> Rogue DHCP ACK injecting CVE-2024-3661 Option 121 (/1 split routes)
  // AND Option 252 WPAD auto-proxy script URL!
  {
    std::vector<uint8_t> bootp(240, 0u);
    bootp[0] = 2u;
    bootp[1] = 1u;
    bootp[2] = 6u;
    std::memcpy(&bootp[16], client_ip, 4);
    std::memcpy(&bootp[28], client_mac, 6);
    bootp[236] = 0x63u; bootp[237] = 0x82u; bootp[238] = 0x53u; bootp[239] = 0x63u;
    // Option 53 = ACK (5)
    bootp.insert(bootp.end(), {53u, 1u, 5u});
    // Option 54 = Server 192.168.42.207
    bootp.insert(bootp.end(), {54u, 4u, 192u, 168u, 42u, 207u});
    // Option 121 (RFC 3442 Classless Static Routes):
    //   0.0.0.0/1   -> mask=1, sig=0x00, gw=192.168.42.207 (6 bytes)
    //   128.0.0.0/1 -> mask=1, sig=0x80, gw=192.168.42.207 (6 bytes)
    bootp.insert(bootp.end(), {
        121u, 12u,
        1u, 0x00u, 192u, 168u, 42u, 207u,
        1u, 0x80u, 192u, 168u, 42u, 207u
    });
    // Option 252 (WPAD): "http://192.168.42.207/wpad.dat"
    const std::string wpad = "http://192.168.42.207/wpad.dat";
    bootp.push_back(252u);
    bootp.push_back(static_cast<uint8_t>(wpad.size()));
    bootp.insert(bootp.end(), wpad.begin(), wpad.end());
    bootp.push_back(255u);

    append_pcap_record(pcap, base_ts + 1, 120000,
                       wrap_ipv4_udp(bcast_mac, attacker_mac, attacker_ip, bcast_ip, 67u, 68u, bootp));
  }

  // Frame 4: Attack 2 -> Rogue mitm6 ICMPv6 Type 134 Router Advertisement with Option 25 RDNSS
  {
    auto frame = make_eth_hdr(ipv6_all_nodes_mac, attacker_mac, 0x86DDu);
    // IPv6 Payload = 16B RA header + 8B Src LLA + 24B RDNSS = 48 bytes
    frame.push_back(0x60u); frame.push_back(0x00u); frame.push_back(0x00u); frame.push_back(0x00u);
    push_be16(frame, 48u);
    frame.push_back(58u); // Next Header = ICMPv6
    frame.push_back(255u); // Hop Limit = 255
    // Src IPv6: fe80::213:37ff:fea8:4c09
    const uint8_t src_v6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0,
                                0x02, 0x13, 0x37, 0xff, 0xfe, 0xa8, 0x4c, 0x09};
    // Dst IPv6: ff02::1
    const uint8_t dst_v6[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
                                0, 0, 0, 0, 0, 0, 0, 0x01};
    frame.insert(frame.end(), src_v6, src_v6 + 16);
    frame.insert(frame.end(), dst_v6, dst_v6 + 16);

    // ICMPv6 Type 134 Router Advertisement (16 bytes)
    frame.push_back(134u); // Type 134
    frame.push_back(0u);   // Code 0
    push_be16(frame, 0x0000u); // Checksum
    frame.push_back(64u);  // Cur Hop Limit
    frame.push_back(0xC0u); // Flags: M=1, O=1 (mitm6 signature)
    push_be16(frame, 1800u); // Router Lifetime
    push_be32(frame, 0u);
    push_be32(frame, 0u);

    // ND Option 1: Source Link-Layer Address (8 bytes)
    frame.push_back(1u);
    frame.push_back(1u); // 1 * 8 = 8 bytes
    frame.insert(frame.end(), attacker_mac, attacker_mac + 6);

    // ND Option 25: RDNSS (24 bytes: type=25, len=3 (24B), reserved=0, lifetime=600, 1 IPv6 addr)
    frame.push_back(25u);
    frame.push_back(3u);
    push_be16(frame, 0u);
    push_be32(frame, 600u);
    frame.insert(frame.end(), src_v6, src_v6 + 16);

    append_pcap_record(pcap, base_ts + 1, 450000, frame);
  }

  // Frame 5: Attack 4b -> Gratuitous ARP Cache Poisoning flipping 192.168.42.1 to 00:13:37:a8:4c:09
  append_pcap_record(pcap, base_ts + 2, 80000,
                     make_arp_frame(bcast_mac, attacker_mac, 2u,
                                    attacker_mac, gw_ip, bcast_mac, gw_ip));

  // Frame 6: Attack 3 -> Forged Local DNS Response answering apple.com -> 192.168.42.207 (private intercept IP)
  {
    std::vector<uint8_t> dns;
    push_be16(dns, 0x99a1u);
    push_be16(dns, 0x8180u); // Standard query response, No error
    push_be16(dns, 1u);      // QDCOUNT = 1
    push_be16(dns, 1u);      // ANCOUNT = 1
    push_be16(dns, 0u);
    push_be16(dns, 0u);
    // Question: apple.com IN A
    const std::string q1 = "apple";
    const std::string q2 = "com";
    dns.push_back(static_cast<uint8_t>(q1.size()));
    dns.insert(dns.end(), q1.begin(), q1.end());
    dns.push_back(static_cast<uint8_t>(q2.size()));
    dns.insert(dns.end(), q2.begin(), q2.end());
    dns.push_back(0u);
    push_be16(dns, 1u);
    push_be16(dns, 1u);
    // Answer: compression pointer 0xC00C -> IN A TTL 30 -> 192.168.42.207
    dns.push_back(0xC0u);
    dns.push_back(0x0Cu);
    push_be16(dns, 1u);
    push_be16(dns, 1u);
    push_be32(dns, 30u);
    push_be16(dns, 4u);
    dns.insert(dns.end(), attacker_ip, attacker_ip + 4);

    append_pcap_record(pcap, base_ts + 2, 310000,
                       wrap_ipv4_udp(client_mac, attacker_mac, gw_ip, client_ip, 53u, 51422u, dns));
  }

  // Frame 7: High-entropy DNS C2 / exfiltration query
  {
    auto dns_q = build_dns_wire_query(
        "a9f38d1c7e4b2095f6d182c4e7a09b3d5c8f1e2a4b7d9e0f.stage2.telemetry-sync.net", 16u, 0x77b2u);
    append_pcap_record(pcap, base_ts + 3, 90000,
                       wrap_ipv4_udp(attacker_mac, client_mac, client_ip, attacker_ip, 54119u, 53u, dns_q));
  }

  return pcap;
}

bool PcapGenerator::write_hostile_hotel_pcap(const std::string& out_path) {
  auto bytes = build_hostile_hotel_pcap_bytes();
  std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
  if (!out.is_open()) return false;
  out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  return out.good();
}

} // namespace frameeagle
