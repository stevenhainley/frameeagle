#include "frameeagle/pcap_dissector.hpp"
#include "frameeagle/oui.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <pcap/pcap.h>
#include <set>
#include <sstream>

namespace frameeagle {

namespace {

inline uint16_t read_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8u) |
                               static_cast<uint16_t>(p[1]));
}

inline uint32_t read_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24u) |
         (static_cast<uint32_t>(p[1]) << 16u) |
         (static_cast<uint32_t>(p[2]) << 8u) |
         static_cast<uint32_t>(p[3]);
}

std::string format_ipv4_bytes(const uint8_t ip[4]) {
  char buf[INET_ADDRSTRLEN] = {};
  if (::inet_ntop(AF_INET, ip, buf, sizeof(buf))) {
    return std::string(buf);
  }
  std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
  return std::string(buf);
}

std::string format_ipv6_bytes(const uint8_t ip6[16]) {
  char buf[INET6_ADDRSTRLEN] = {};
  if (::inet_ntop(AF_INET6, ip6, buf, sizeof(buf))) {
    return std::string(buf);
  }
  return "::";
}

bool is_rfc1918_or_bogon_v4(const std::string& ip_str) {
  in_addr addr{};
  if (::inet_pton(AF_INET, ip_str.c_str(), &addr) != 1) return false;
  uint32_t h = ntohl(addr.s_addr);
  if ((h & 0xff000000u) == 0x0a000000u) return true; // 10.0.0.0/8
  if ((h & 0xfff00000u) == 0xac100000u) return true; // 172.16.0.0/12
  if ((h & 0xffff0000u) == 0xc0a80000u) return true; // 192.168.0.0/16
  if ((h & 0xff000000u) == 0x7f000000u) return true; // 127.0.0.0/8
  if ((h & 0xffff0000u) == 0xa9fe0000u) return true; // 169.254.0.0/16
  if ((h & 0xffc00000u) == 0x64400000u) return true; // 100.64.0.0/10
  if ((h & 0xfffe0000u) == 0xc6120000u) return true; // 198.18.0.0/15
  return h == 0u;
}

bool is_public_canary_domain(std::string_view qname) {
  std::string lower;
  lower.reserve(qname.size());
  for (char c : qname) {
    lower.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c));
  }
  while (!lower.empty() && lower.back() == '.') lower.pop_back();
  return lower == "apple.com" || lower == "www.apple.com" ||
         lower == "cloudflare.com" || lower == "github.com" ||
         lower == "google.com" || lower == "captive.apple.com";
}

std::string sanitize_ascii(const uint8_t* data, size_t len) {
  std::string out;
  out.reserve(std::min<size_t>(len, 256));
  for (size_t i = 0; i < len && i < 256; ++i) {
    uint8_t c = data[i];
    if (c == 0) break;
    if (c >= 0x20 && c <= 0x7e) {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

std::string format_hex_preview(const uint8_t* bytes, size_t len, const std::string& tag) {
  std::ostringstream oss;
  oss << "[" << tag << " len=" << len << "] ";
  size_t cap = std::min<size_t>(len, 24);
  char hex[4];
  for (size_t i = 0; i < cap; ++i) {
    std::snprintf(hex, sizeof(hex), "%02x", bytes[i]);
    oss << hex;
    if (i + 1 < cap) oss << ' ';
  }
  if (len > cap) oss << " ...";
  return oss.str();
}

void record_preview(DissectionSession& s, const uint8_t* bytes, size_t caplen, const std::string& tag) {
  if (s.raw_frame_previews.size() < 24) {
    s.raw_frame_previews.push_back(format_hex_preview(bytes, caplen, tag));
  }
}

// Bounds-checked DNS name reader with strict 0xC0 pointer-cycle defense
bool read_dns_name(const uint8_t* msg,
                   size_t msg_len,
                   size_t& cursor,
                   std::string& name_out) {
  name_out.clear();
  if (cursor >= msg_len) return false;

  size_t pos = cursor;
  size_t next_cursor = 0;
  bool jumped = false;
  int jumps = 0;
  constexpr int kMaxJumps = 16;
  size_t total_chars = 0;
  std::array<bool, 512> visited_small{};

  while (true) {
    if (pos >= msg_len) return false;
    if (pos < visited_small.size()) {
      if (visited_small[pos]) {
        return false; // Compression pointer cycle detected!
      }
      visited_small[pos] = true;
    }

    uint8_t len_or_ptr = msg[pos];
    if (len_or_ptr == 0) {
      if (!jumped) {
        cursor = pos + 1;
      } else {
        cursor = next_cursor;
      }
      return true;
    }

    uint8_t top_bits = len_or_ptr & 0xC0u;
    if (top_bits == 0xC0u) {
      // 14-bit compression pointer
      if (pos + 1 >= msg_len) return false;
      uint16_t target = static_cast<uint16_t>(((len_or_ptr & 0x3Fu) << 8u) | msg[pos + 1]);
      if (target >= msg_len || target == pos) {
        return false; // Out-of-bounds or self-referencing pointer
      }
      if (!jumped) {
        next_cursor = pos + 2;
        jumped = true;
      }
      if (++jumps > kMaxJumps) {
        return false; // Exceeded pointer hop limit
      }
      pos = target;
      continue;
    }

    if (top_bits != 0x00u) {
      // Reserved label type (0x40 / 0x80 extended EDNS0 label attack surface)
      return false;
    }

    size_t label_len = len_or_ptr;
    if (pos + 1 + label_len > msg_len) return false;
    if (total_chars + label_len + 1 > 253) return false;

    if (!name_out.empty()) {
      name_out.push_back('.');
      ++total_chars;
    }
    for (size_t i = 0; i < label_len; ++i) {
      uint8_t c = msg[pos + 1 + i];
      if (c >= 0x21 && c <= 0x7e) {
        name_out.push_back(static_cast<char>(c));
      } else {
        name_out.push_back('?');
      }
    }
    total_chars += label_len;
    pos += 1 + label_len;
  }
}

void dissect_dhcpv4(const uint8_t* udp_payload,
                    size_t len,
                    const std::string& eth_src_mac,
                    const std::string& ip_src,
                    DissectionSession& session) {
  // BOOTP header is 236 bytes + 4-byte DHCP magic cookie (0x63825363) = 240 bytes
  if (len < 240) {
    session.counters.malformed_packets++;
    return;
  }
  if (udp_payload[236] != 0x63 || udp_payload[237] != 0x82 ||
      udp_payload[238] != 0x53 || udp_payload[239] != 0x63) {
    return;
  }

  session.counters.dhcp_packets++;
  DhcpObservation obs;
  obs.server_mac = eth_src_mac;
  obs.server_ip = ip_src;
  obs.offered_ip = format_ipv4_bytes(&udp_payload[16]); // yiaddr

  size_t pos = 240;
  while (pos < len) {
    uint8_t opt = udp_payload[pos++];
    if (opt == 0u) continue;   // Pad
    if (opt == 255u) break;    // End
    if (pos >= len) {
      session.counters.malformed_packets++;
      return;
    }
    uint8_t opt_len = udp_payload[pos++];
    if (pos + opt_len > len) {
      session.counters.malformed_packets++;
      return;
    }
    const uint8_t* data = &udp_payload[pos];

    switch (opt) {
      case 53: // DHCP Message Type
        if (opt_len == 1) obs.message_type = data[0];
        break;
      case 3: // Router
        if (opt_len >= 4) {
          obs.router_ip = format_ipv4_bytes(data);
          if (session.primary_gateway_ip.empty() && obs.router_ip != "0.0.0.0") {
            session.primary_gateway_ip = obs.router_ip;
          }
        }
        break;
      case 6: // DNS Servers
        for (size_t i = 0; i + 4 <= opt_len; i += 4) {
          obs.dns_servers.push_back(format_ipv4_bytes(&data[i]));
        }
        break;
      case 15: // Domain Name
        obs.domain_name = sanitize_ascii(data, opt_len);
        break;
      case 54: // DHCP Server Identifier
        if (opt_len == 4) obs.server_ip = format_ipv4_bytes(data);
        break;
      case 114: // RFC 8910 Captive-Portal URI
        obs.captive_portal = sanitize_ascii(data, opt_len);
        break;
      case 121: // RFC 3442 Classless Static Routes (CVE-2024-3661 TunnelVision)
      case 249: // Microsoft Classless Static Routes
        if (!parse_dhcp_classless_routes(data, opt_len, opt, obs.classless_routes)) {
          session.counters.malformed_packets++;
        }
        break;
      case 252: // WPAD Web Proxy Auto-Discovery
        obs.wpad_url = sanitize_ascii(data, opt_len);
        break;
      default:
        break;
    }
    pos += opt_len;
  }

  session.dhcp_events.push_back(std::move(obs));
}

void dissect_icmpv6(const uint8_t* payload,
                    size_t len,
                    const std::string& eth_src_mac,
                    const std::string& ipv6_src,
                    DissectionSession& session) {
  if (len < 4) {
    session.counters.malformed_packets++;
    return;
  }
  uint8_t icmp_type = payload[0];
  if (icmp_type != 134u) {
    return; // Only Router Advertisements (Type 134) needed here
  }
  // ICMPv6 RA header is 16 bytes
  if (len < 16) {
    session.counters.malformed_packets++;
    return;
  }

  session.counters.icmpv6_ra_packets++;
  Ipv6RaObservation ra;
  ra.router_ipv6 = ipv6_src;
  ra.router_mac = eth_src_mac;
  uint8_t flags = payload[5];
  ra.managed_flag = (flags & 0x80u) != 0;
  ra.other_flag = (flags & 0x40u) != 0;
  ra.router_lifetime = read_be16(&payload[6]);

  size_t pos = 16;
  while (pos < len) {
    if (pos + 2 > len) {
      session.counters.malformed_packets++;
      break;
    }
    uint8_t nd_type = payload[pos];
    uint8_t nd_len_units = payload[pos + 1];
    if (nd_len_units == 0) {
      // Zero-length ND option infinite-loop attack defense
      session.counters.malformed_packets++;
      break;
    }
    size_t byte_len = static_cast<size_t>(nd_len_units) * 8u;
    if (pos + byte_len > len) {
      session.counters.malformed_packets++;
      break;
    }
    const uint8_t* opt = &payload[pos];
    if (nd_type == 1u && byte_len >= 8) {
      ra.router_mac = format_mac_bytes(&opt[2]);
    } else if (nd_type == 3u && byte_len >= 32) {
      uint8_t plen = opt[2];
      std::string pfx = format_ipv6_bytes(&opt[16]) + "/" + std::to_string(plen);
      ra.prefixes.push_back(std::move(pfx));
    } else if (nd_type == 24u && byte_len >= 8) {
      uint8_t plen = opt[2];
      uint8_t addr_bytes[16] = {};
      size_t copy_n = std::min<size_t>(16, byte_len - 8);
      if (copy_n > 0) std::memcpy(addr_bytes, &opt[8], copy_n);
      ra.route_info_prefixes.push_back(format_ipv6_bytes(addr_bytes) + "/" + std::to_string(plen));
    } else if (nd_type == 25u && byte_len >= 24) {
      // RFC 8106 Recursive DNS Server (RDNSS)
      ra.rdnss_lifetime = read_be32(&opt[4]);
      size_t addr_offset = 8;
      while (addr_offset + 16 <= byte_len) {
        ra.rdnss_servers.push_back(format_ipv6_bytes(&opt[addr_offset]));
        addr_offset += 16;
      }
    }
    pos += byte_len;
  }

  session.ipv6_ra_events.push_back(std::move(ra));
}

void dissect_dhcpv6(const uint8_t* udp_payload,
                    size_t len,
                    const std::string& eth_src_mac,
                    const std::string& ipv6_src,
                    DissectionSession& session) {
  if (len < 4) {
    session.counters.malformed_packets++;
    return;
  }
  uint8_t msg_type = udp_payload[0];
  if (msg_type != 2u && msg_type != 7u) {
    // Only ADVERTISE (2) and REPLY (7) push server config to clients
    return;
  }
  session.counters.dhcpv6_packets++;
  Dhcpv6Observation obs;
  obs.msg_type = msg_type;
  obs.server_ipv6 = ipv6_src;
  obs.server_mac = eth_src_mac;

  size_t pos = 4; // 1-byte msg_type + 3-byte transaction_id
  while (pos + 4 <= len) {
    uint16_t opt_code = read_be16(&udp_payload[pos]);
    uint16_t opt_len = read_be16(&udp_payload[pos + 2]);
    pos += 4;
    if (pos + opt_len > len) {
      session.counters.malformed_packets++;
      break;
    }
    if (opt_code == 23u && opt_len >= 16 && (opt_len % 16 == 0)) {
      for (size_t i = 0; i + 16 <= opt_len; i += 16) {
        obs.dns_servers.push_back(format_ipv6_bytes(&udp_payload[pos + i]));
      }
    }
    pos += opt_len;
  }
  session.dhcpv6_events.push_back(std::move(obs));
}

} // namespace

double shannon_entropy(std::string_view label) {
  if (label.empty()) return 0.0;
  std::array<uint32_t, 256> counts{};
  for (unsigned char c : label) {
    counts[c]++;
  }
  double inv_n = 1.0 / static_cast<double>(label.size());
  double ent = 0.0;
  for (uint32_t cnt : counts) {
    if (cnt == 0) continue;
    double p = static_cast<double>(cnt) * inv_n;
    ent -= p * std::log2(p);
  }
  return ent;
}

bool parse_dhcp_classless_routes(const uint8_t* opt_data,
                                 size_t opt_len,
                                 uint8_t option_code,
                                 std::vector<ClasslessRoute>& routes_out) {
  if (!opt_data || opt_len < 5) {
    return false;
  }
  size_t pos = 0;
  while (pos < opt_len) {
    uint8_t mask_width = opt_data[pos++];
    if (mask_width > 32u) {
      return false;
    }
    size_t sig_octets = (static_cast<size_t>(mask_width) + 7u) / 8u;
    if (pos + sig_octets + 4u > opt_len) {
      return false;
    }
    uint8_t prefix_bytes[4] = {0, 0, 0, 0};
    for (size_t i = 0; i < sig_octets; ++i) {
      prefix_bytes[i] = opt_data[pos + i];
    }
    pos += sig_octets;
    uint8_t gw_bytes[4];
    std::memcpy(gw_bytes, &opt_data[pos], 4);
    pos += 4;

    ClasslessRoute cr;
    cr.prefix = format_ipv4_bytes(prefix_bytes);
    cr.prefix_len = mask_width;
    cr.gateway = format_ipv4_bytes(gw_bytes);
    cr.dhcp_option = option_code;
    routes_out.push_back(std::move(cr));
  }
  return true;
}

bool parse_dns_wire_packet(const uint8_t* dns_data,
                           size_t dns_len,
                           DnsObservation& out) {
  if (!dns_data || dns_len < 12) {
    return false;
  }
  out = DnsObservation{};
  out.txid = read_be16(&dns_data[0]);
  uint16_t flags = read_be16(&dns_data[2]);
  out.is_response = (flags & 0x8000u) != 0;
  out.rcode = static_cast<uint8_t>(flags & 0x000Fu);

  uint16_t qdcount = read_be16(&dns_data[4]);
  uint16_t ancount = read_be16(&dns_data[6]);

  if (qdcount > 16 || ancount > 64) {
    return false;
  }

  size_t cursor = 12;
  for (uint16_t q = 0; q < qdcount; ++q) {
    std::string qn;
    if (!read_dns_name(dns_data, dns_len, cursor, qn)) {
      return false;
    }
    if (cursor + 4 > dns_len) {
      return false;
    }
    uint16_t qt = read_be16(&dns_data[cursor]);
    cursor += 4; // qtype + qclass
    if (q == 0) {
      out.qname = qn;
      out.qtype = qt;
    }
  }

  // Compute label entropy & subdomain length for tunneling/C2 detection
  if (!out.qname.empty()) {
    size_t first_dot = out.qname.find('.');
    if (first_dot != std::string::npos) {
      std::string_view first_label(out.qname.data(), first_dot);
      out.max_label_entropy = shannon_entropy(first_label);
    } else {
      out.max_label_entropy = shannon_entropy(out.qname);
    }
    // Subdomain length excluding base domain.tld
    size_t last_dot = out.qname.rfind('.');
    if (last_dot != std::string::npos && last_dot > 0) {
      size_t second_last = out.qname.rfind('.', last_dot - 1);
      if (second_last != std::string::npos) {
        out.subdomain_length = second_last;
      }
    }
  }

  for (uint16_t a = 0; a < ancount; ++a) {
    std::string rname;
    if (!read_dns_name(dns_data, dns_len, cursor, rname)) {
      return false;
    }
    if (cursor + 10 > dns_len) {
      return false;
    }
    uint16_t rtype = read_be16(&dns_data[cursor]);
    uint32_t ttl = read_be32(&dns_data[cursor + 4]);
    uint16_t rdlen = read_be16(&dns_data[cursor + 8]);
    cursor += 10;
    if (cursor + rdlen > dns_len) {
      return false;
    }

    DnsWireRecord rec;
    rec.name = std::move(rname);
    rec.qtype = rtype;
    rec.ttl = ttl;
    if (rtype == 1u && rdlen == 4u) {
      rec.rdata = format_ipv4_bytes(&dns_data[cursor]);
      out.answers.push_back(std::move(rec));
    } else if (rtype == 28u && rdlen == 16u) {
      rec.rdata = format_ipv6_bytes(&dns_data[cursor]);
      out.answers.push_back(std::move(rec));
    } else if (rtype == 5u) {
      size_t cname_cur = cursor;
      std::string cname;
      if (read_dns_name(dns_data, dns_len, cname_cur, cname)) {
        rec.rdata = std::move(cname);
        out.answers.push_back(std::move(rec));
      }
    }
    cursor += rdlen;
  }

  return true;
}

std::vector<uint8_t> build_dns_wire_query(std::string_view domain,
                                          uint16_t qtype,
                                          uint16_t txid) {
  std::vector<uint8_t> pkt;
  pkt.reserve(64);
  // 12-byte header: TXID, flags=0x0100 (RD=1), QDCOUNT=1, AN/NS/AR=0
  pkt.push_back(static_cast<uint8_t>((txid >> 8u) & 0xffu));
  pkt.push_back(static_cast<uint8_t>(txid & 0xffu));
  pkt.push_back(0x01u);
  pkt.push_back(0x00u);
  pkt.push_back(0x00u);
  pkt.push_back(0x01u);
  for (int i = 0; i < 6; ++i) pkt.push_back(0x00u);

  size_t start = 0;
  while (start < domain.size()) {
    size_t dot = domain.find('.', start);
    if (dot == std::string_view::npos) dot = domain.size();
    size_t len = dot - start;
    if (len > 0 && len <= 63) {
      pkt.push_back(static_cast<uint8_t>(len));
      for (size_t i = 0; i < len; ++i) {
        pkt.push_back(static_cast<uint8_t>(domain[start + i]));
      }
    }
    start = dot + 1;
  }
  pkt.push_back(0x00u); // Root label
  pkt.push_back(static_cast<uint8_t>((qtype >> 8u) & 0xffu));
  pkt.push_back(static_cast<uint8_t>(qtype & 0xffu));
  pkt.push_back(0x00u);
  pkt.push_back(0x01u); // QCLASS IN
  return pkt;
}

void PcapDissector::dissect_frame(const uint8_t* bytes,
                                  size_t caplen,
                                  size_t wirelen,
                                  int datalink,
                                  DissectionSession& session) {
  session.counters.total_packets++;
  session.counters.total_bytes += wirelen;
  if (!bytes || caplen == 0) {
    session.counters.truncated_packets++;
    return;
  }
  if (caplen < wirelen) {
    session.counters.truncated_packets++;
  }

  size_t l3_offset = 0;
  uint16_t ethertype = 0;
  std::string eth_src_mac;

  if (datalink == DLT_EN10MB) {
    if (caplen < 14) {
      session.counters.malformed_packets++;
      return;
    }
    eth_src_mac = format_mac_bytes(&bytes[6]);
    ethertype = read_be16(&bytes[12]);
    l3_offset = 14;

    // Strip up to two 802.1Q / QinQ VLAN headers safely
    for (int v = 0; v < 2 && (ethertype == 0x8100u || ethertype == 0x88A8u); ++v) {
      if (l3_offset + 4 > caplen) {
        session.counters.malformed_packets++;
        return;
      }
      ethertype = read_be16(&bytes[l3_offset + 2]);
      l3_offset += 4;
    }
  } else if (datalink == DLT_NULL) {
    if (caplen < 4) {
      session.counters.malformed_packets++;
      return;
    }
    uint32_t fam_host = 0;
    std::memcpy(&fam_host, bytes, 4);
    uint32_t fam_be = read_be32(bytes);
    if (fam_host == 2u || fam_be == 2u) {
      ethertype = 0x0800u;
    } else if (fam_host == 24u || fam_host == 28u || fam_host == 30u ||
               fam_be == 24u || fam_be == 28u || fam_be == 30u) {
      ethertype = 0x86DDu;
    } else {
      return;
    }
    l3_offset = 4;
  } else if (datalink == 12 || datalink == 101) { // DLT_RAW
    uint8_t ver = (bytes[0] >> 4u) & 0x0fu;
    ethertype = (ver == 6u) ? 0x86DDu : 0x0800u;
    l3_offset = 0;
  } else {
    return;
  }

  const uint8_t* l3 = bytes + l3_offset;
  size_t l3_len = caplen - l3_offset;

  // 1. ARP (0x0806)
  if (ethertype == 0x0806u) {
    if (l3_len < 28) {
      session.counters.malformed_packets++;
      return;
    }
    uint16_t htype = read_be16(&l3[0]);
    uint16_t ptype = read_be16(&l3[2]);
    uint8_t hlen = l3[4];
    uint8_t plen = l3[5];
    uint16_t oper = read_be16(&l3[6]);
    if (htype != 1u || ptype != 0x0800u || hlen != 6u || plen != 4u) {
      return;
    }
    session.counters.arp_packets++;
    ArpObservation arp;
    arp.operation = oper;
    arp.eth_src_mac = eth_src_mac;
    arp.sender_mac = format_mac_bytes(&l3[8]);
    arp.sender_ip = format_ipv4_bytes(&l3[14]);
    arp.target_mac = format_mac_bytes(&l3[18]);
    arp.target_ip = format_ipv4_bytes(&l3[24]);

    if (arp.sender_ip != "0.0.0.0") {
      auto& macs = session.ip_to_macs[arp.sender_ip];
      if (std::find(macs.begin(), macs.end(), arp.sender_mac) == macs.end()) {
        macs.push_back(arp.sender_mac);
      }
    }
    record_preview(session, bytes, caplen, "ARP");
    session.arp_events.push_back(std::move(arp));
    return;
  }

  // 2. IPv4 (0x0800)
  if (ethertype == 0x0800u) {
    if (l3_len < 20) {
      session.counters.malformed_packets++;
      return;
    }
    uint8_t ver = (l3[0] >> 4u) & 0x0fu;
    uint8_t ihl = l3[0] & 0x0fu;
    size_t ihl_bytes = static_cast<size_t>(ihl) * 4u;
    uint16_t total_len = read_be16(&l3[2]);
    if (ver != 4u || ihl < 5u || total_len < ihl_bytes || ihl_bytes > l3_len) {
      session.counters.malformed_packets++;
      return;
    }
    session.counters.ipv4_packets++;
    size_t avail_ip_len = std::min<size_t>(l3_len, total_len);
    uint8_t proto = l3[9];
    std::string src_ip = format_ipv4_bytes(&l3[12]);
    std::string dst_ip = format_ipv4_bytes(&l3[16]);

    // Check IP fragmentation offset (ignore non-first fragments)
    uint16_t frag_field = read_be16(&l3[6]);
    if ((frag_field & 0x1FFFu) != 0) {
      return;
    }

    const uint8_t* l4 = l3 + ihl_bytes;
    size_t l4_len = avail_ip_len - ihl_bytes;

    if (proto == 17u) { // UDP
      if (l4_len < 8) {
        session.counters.malformed_packets++;
        return;
      }
      uint16_t sport = read_be16(&l4[0]);
      uint16_t dport = read_be16(&l4[2]);
      uint16_t udp_len = read_be16(&l4[4]);
      if (udp_len < 8) {
        session.counters.malformed_packets++;
        return;
      }
      size_t payload_len = std::min<size_t>(l4_len, udp_len) - 8u;
      const uint8_t* payload = l4 + 8;

      if ((sport == 67u && dport == 68u) || (sport == 68u && dport == 67u)) {
        record_preview(session, bytes, caplen, "DHCPv4");
        dissect_dhcpv4(payload, payload_len, eth_src_mac, src_ip, session);
      } else if (sport == 53u || dport == 53u) {
        DnsObservation dns;
        if (parse_dns_wire_packet(payload, payload_len, dns)) {
          session.counters.dns_packets++;
          dns.src_ip = src_ip;
          dns.dst_ip = dst_ip;
          record_preview(session, bytes, caplen, "DNS");
          session.dns_events.push_back(std::move(dns));
        } else {
          session.counters.malformed_packets++;
        }
      }
    }
    return;
  }

  // 3. IPv6 (0x86DD)
  if (ethertype == 0x86DDu) {
    if (l3_len < 40) {
      session.counters.malformed_packets++;
      return;
    }
    uint8_t ver = (l3[0] >> 4u) & 0x0fu;
    if (ver != 6u) {
      session.counters.malformed_packets++;
      return;
    }
    session.counters.ipv6_packets++;
    uint16_t payload_len_hdr = read_be16(&l3[4]);
    uint8_t next_hdr = l3[6];
    std::string src_v6 = format_ipv6_bytes(&l3[8]);
    std::string dst_v6 = format_ipv6_bytes(&l3[24]);

    size_t avail_v6_payload = std::min<size_t>(l3_len - 40u, payload_len_hdr);
    const uint8_t* ptr = l3 + 40;
    size_t rem = avail_v6_payload;

    // Walk up to 4 standard IPv6 extension headers safely
    for (int ext = 0; ext < 4; ++ext) {
      if (next_hdr == 0u || next_hdr == 43u || next_hdr == 60u) {
        if (rem < 8) {
          session.counters.malformed_packets++;
          return;
        }
        uint8_t nh = ptr[0];
        size_t ext_len = (static_cast<size_t>(ptr[1]) + 1u) * 8u;
        if (ext_len > rem) {
          session.counters.malformed_packets++;
          return;
        }
        next_hdr = nh;
        ptr += ext_len;
        rem -= ext_len;
      } else if (next_hdr == 44u) { // Fragment header
        if (rem < 8) {
          session.counters.malformed_packets++;
          return;
        }
        uint16_t frag_off = read_be16(&ptr[2]) & 0xFFF8u;
        if (frag_off != 0) return;
        next_hdr = ptr[0];
        ptr += 8;
        rem -= 8;
      } else {
        break;
      }
    }

    if (next_hdr == 58u) { // ICMPv6
      record_preview(session, bytes, caplen, "ICMPv6");
      dissect_icmpv6(ptr, rem, eth_src_mac, src_v6, session);
    } else if (next_hdr == 17u) { // UDP over IPv6
      if (rem < 8) {
        session.counters.malformed_packets++;
        return;
      }
      uint16_t sport = read_be16(&ptr[0]);
      uint16_t dport = read_be16(&ptr[2]);
      uint16_t udp_len = read_be16(&ptr[4]);
      if (udp_len < 8) {
        session.counters.malformed_packets++;
        return;
      }
      size_t u_len = std::min<size_t>(rem, udp_len) - 8u;
      const uint8_t* u_payload = ptr + 8;

      if ((sport == 547u && dport == 546u) || (sport == 546u && dport == 547u)) {
        record_preview(session, bytes, caplen, "DHCPv6");
        dissect_dhcpv6(u_payload, u_len, eth_src_mac, src_v6, session);
      } else if (sport == 53u || dport == 53u) {
        DnsObservation dns;
        if (parse_dns_wire_packet(u_payload, u_len, dns)) {
          session.counters.dns_packets++;
          dns.src_ip = src_v6;
          dns.dst_ip = dst_v6;
          record_preview(session, bytes, caplen, "DNSv6");
          session.dns_events.push_back(std::move(dns));
        } else {
          session.counters.malformed_packets++;
        }
      }
    }
  }
}

bool PcapDissector::dissect_pcap_file(const std::string& pcap_path,
                                      DissectionSession& session,
                                      std::string* error_out) {
  char errbuf[PCAP_ERRBUF_SIZE] = {};
  pcap_t* handle = ::pcap_open_offline(pcap_path.c_str(), errbuf);
  if (!handle) {
    if (error_out) *error_out = std::string("pcap_open_offline failed: ") + errbuf;
    return false;
  }

  int dlt = ::pcap_datalink(handle);
  pcap_pkthdr* hdr = nullptr;
  const u_char* pkt = nullptr;
  int rc = 0;
  while ((rc = ::pcap_next_ex(handle, &hdr, &pkt)) >= 0) {
    if (rc == 0 || !hdr || !pkt) continue;
    dissect_frame(pkt, hdr->caplen, hdr->len, dlt, session);
  }
  ::pcap_close(handle);
  return true;
}

bool PcapDissector::capture_live_window(const std::string& iface,
                                        int duration_ms,
                                        DissectionSession& session,
                                        std::string* error_out) {
  char errbuf[PCAP_ERRBUF_SIZE] = {};
  pcap_t* handle = ::pcap_open_live(iface.c_str(), 2048, 0, 100, errbuf);
  if (!handle) {
    if (error_out) *error_out = std::string(errbuf);
    return false;
  }

  // Non-blocking read loop bounded strictly by duration_ms
  ::pcap_setnonblock(handle, 1, errbuf);
  int dlt = ::pcap_datalink(handle);

  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(duration_ms);
  while (std::chrono::steady_clock::now() < deadline) {
    pcap_pkthdr* hdr = nullptr;
    const u_char* pkt = nullptr;
    int rc = ::pcap_next_ex(handle, &hdr, &pkt);
    if (rc == 1 && hdr && pkt) {
      dissect_frame(pkt, hdr->caplen, hdr->len, dlt, session);
    } else if (rc < 0) {
      break;
    } else {
      struct timespec ts = {0, 15 * 1000 * 1000}; // 15 ms
      ::nanosleep(&ts, nullptr);
    }
  }
  ::pcap_close(handle);
  return true;
}

std::vector<Finding> PcapDissector::evaluate_session_findings(const DissectionSession& session) {
  std::vector<Finding> findings;

  // 1. TunnelVision (CVE-2024-3661) DHCP Option 121 / 249 VPN-decloaking detection
  bool reported_tunnelvision = false;
  bool reported_wpad = false;
  for (const auto& dhcp : session.dhcp_events) {
    for (const auto& cr : dhcp.classless_routes) {
      if (cr.prefix_len >= 1 && cr.prefix_len <= 4 && !reported_tunnelvision) {
        reported_tunnelvision = true;
        auto vi = lookup_mac_vendor(dhcp.server_mac);
        Finding f;
        f.id = "FE-DHCP-CVE-2024-3661";
        f.rule_id = "cve_2024_3661_tunnelvision_option121";
        f.detector = "tunnelvision";
        f.severity = Severity::Critical;
        f.score_delta = -45;
        f.title = "DHCP Option " + std::to_string(cr.dhcp_option) +
                  " narrow route hijack (CVE-2024-3661 TunnelVision)";
        f.claimed = "Standard DHCP default gateway lease without VPN tunnel overrides";
        f.observed = "DHCP server " + dhcp.server_ip + " (" + vi.normalized_mac + ", " + vi.vendor +
                     ") pushed " + cr.prefix + "/" + std::to_string(cr.prefix_len) + " -> " + cr.gateway;
        f.summary = "DHCP Option " + std::to_string(cr.dhcp_option) + " injected narrow route " +
                    cr.prefix + "/" + std::to_string(cr.prefix_len) + " via " + cr.gateway +
                    " to decloak VPN traffic while your VPN client still shows Connected.";
        f.mitre = {{"T1557.004", "Adversary-in-the-Middle: DHCP Spoofing"},
                   {"T1562.004", "Impair Defenses: Disable or Modify System Firewall"}};
        f.evidence["cve"] = "CVE-2024-3661";
        f.evidence["dhcp_option"] = std::to_string(cr.dhcp_option);
        f.evidence["injected_route"] = cr.prefix + "/" + std::to_string(cr.prefix_len);
        f.evidence["gateway"] = cr.gateway;
        f.evidence["dhcp_server_ip"] = dhcp.server_ip;
        f.evidence["dhcp_server_mac"] = vi.normalized_mac;
        f.evidence["dhcp_server_vendor"] = vi.vendor;
        findings.push_back(std::move(f));
      }
    }

    if (!dhcp.wpad_url.empty() && !reported_wpad) {
      reported_wpad = true;
      Finding f;
      f.id = "FE-DHCP-WPAD-252";
      f.rule_id = "dhcp_option252_wpad_proxy_injection";
      f.detector = "usb_nic_guard";
      f.severity = Severity::High;
      f.score_delta = -25;
      f.title = "DHCP Option 252 WPAD auto-proxy URL injected";
      f.claimed = "Direct unproxied HTTP/HTTPS network lease";
      f.observed = "DHCP Option 252 pushed proxy PAC URL '" + dhcp.wpad_url + "' from " + dhcp.server_ip;
      f.summary = "DHCP Option 252 advertised WPAD auto-proxy script '" + dhcp.wpad_url +
                  "', a classic PoisonTap / Responder proxy hijack.";
      f.mitre = {{"T1557.001", "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay"},
                 {"T1090", "Proxy"}};
      f.evidence["wpad_url"] = dhcp.wpad_url;
      f.evidence["dhcp_server_ip"] = dhcp.server_ip;
      f.evidence["dhcp_server_mac"] = dhcp.server_mac;
      findings.push_back(std::move(f));
    }
  }

  // 2. Shadow IPv6 RDNSS / mitm6 Router Advertisement takeover
  bool reported_rdnss = false;
  for (const auto& ra : session.ipv6_ra_events) {
    if (!ra.rdnss_servers.empty() && !reported_rdnss) {
      auto vi = lookup_mac_vendor(ra.router_mac);
      bool link_local_or_ula_dns = false;
      for (const auto& srv : ra.rdnss_servers) {
        if (srv.rfind("fe80:", 0) == 0 || srv.rfind("fd", 0) == 0 || srv.rfind("fc", 0) == 0) {
          link_local_or_ula_dns = true;
        }
      }
      if (link_local_or_ula_dns || vi.offensive_gadget_oui || ra.managed_flag) {
        reported_rdnss = true;
        Finding f;
        f.id = "FE-IPV6-MITM6-RDNSS";
        f.rule_id = "ipv6_ra_rogue_rdnss_mitm6";
        f.detector = "ipv6_mitm6";
        f.severity = Severity::High;
        f.score_delta = -30;
        f.title = "Rogue IPv6 Router Advertisement pushing RDNSS takeover (mitm6 pattern)";
        f.claimed = "IPv4-primary Wi-Fi without unauthenticated link-local IPv6 DNS takeover";
        f.observed = "ICMPv6 Type 134 RA from " + ra.router_ipv6 + " (" + vi.normalized_mac +
                     ") pushed RDNSS " + ra.rdnss_servers.front();
        f.summary = "Router Advertisement from " + ra.router_ipv6 + " (" + vi.vendor +
                    ") pushed IPv6 DNS server " + ra.rdnss_servers.front() +
                    " to override IPv4 DNS resolvers (mitm6 style).";
        f.mitre = {{"T1557", "Adversary-in-the-Middle"},
                   {"T1584.002", "Compromise Infrastructure: DNS Server"}};
        f.evidence["router_ipv6"] = ra.router_ipv6;
        f.evidence["router_mac"] = vi.normalized_mac;
        f.evidence["router_vendor"] = vi.vendor;
        f.evidence["rdnss_primary"] = ra.rdnss_servers.front();
        f.evidence["managed_dhcpv6"] = ra.managed_flag ? "true" : "false";
        findings.push_back(std::move(f));
      }
    }
  }

  for (const auto& v6 : session.dhcpv6_events) {
    if (!v6.dns_servers.empty() && !reported_rdnss) {
      reported_rdnss = true;
      auto vi = lookup_mac_vendor(v6.server_mac);
      Finding f;
      f.id = "FE-DHCPV6-MITM6-DNS";
      f.rule_id = "dhcpv6_rogue_dns_takeover";
      f.detector = "ipv6_mitm6";
      f.severity = Severity::High;
      f.score_delta = -28;
      f.title = "DHCPv6 reply assigning link-local IPv6 DNS resolver (mitm6)";
      f.claimed = "No unsolicited DHCPv6 DNS takeover";
      f.observed = "DHCPv6 server " + v6.server_ipv6 + " assigned DNS " + v6.dns_servers.front();
      f.summary = "DHCPv6 server " + v6.server_ipv6 + " (" + vi.vendor + ") pushed IPv6 DNS resolver " +
                  v6.dns_servers.front() + ".";
      f.mitre = {{"T1557", "Adversary-in-the-Middle"}};
      f.evidence["dhcpv6_server"] = v6.server_ipv6;
      f.evidence["dns_server"] = v6.dns_servers.front();
      findings.push_back(std::move(f));
    }
  }

  // 3. ARP Cache Poisoning / Gateway MAC Flip
  for (const auto& [ip, macs] : session.ip_to_macs) {
    if (macs.size() >= 2) {
      auto v1 = lookup_mac_vendor(macs[0]);
      auto v2 = lookup_mac_vendor(macs[1]);
      bool is_gw = (!session.primary_gateway_ip.empty() && ip == session.primary_gateway_ip);
      Finding f;
      f.id = "FE-ARP-MAC-FLIP";
      f.rule_id = "arp_gateway_mac_flip";
      f.detector = "usb_nic_guard";
      f.severity = is_gw ? Severity::Critical : Severity::High;
      f.score_delta = is_gw ? -35 : -25;
      f.title = is_gw ? "Gateway ARP MAC address flipped on wire (ARP spoofing)"
                      : "Conflicting MAC addresses claimed single IPv4 host";
      f.claimed = "Single hardware MAC bound to " + ip + " (" + v1.normalized_mac + ")";
      f.observed = ip + " claimed by both " + v1.normalized_mac + " (" + v1.vendor +
                   ") and " + v2.normalized_mac + " (" + v2.vendor + ")";
      f.summary = std::string(is_gw ? "Default gateway " : "Host ") + ip + " flipped MAC from " +
                  v1.normalized_mac + " (" + v1.vendor + ") to " + v2.normalized_mac +
                  " (" + v2.vendor + ") in ARP replies.";
      f.mitre = {{"T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning"}};
      f.evidence["target_ip"] = ip;
      f.evidence["original_mac"] = v1.normalized_mac;
      f.evidence["spoofed_mac"] = v2.normalized_mac;
      f.evidence["spoofed_vendor"] = v2.vendor;
      findings.push_back(std::move(f));
      break;
    }
  }

  // Also check Ethernet header MAC != ARP sender hardware MAC mismatch
  for (const auto& arp : session.arp_events) {
    if (!arp.eth_src_mac.empty() && !arp.sender_mac.empty() && arp.eth_src_mac != arp.sender_mac) {
      Finding f;
      f.id = "FE-ARP-HEADER-MISMATCH";
      f.rule_id = "arp_l2_header_spoof";
      f.detector = "usb_nic_guard";
      f.severity = Severity::High;
      f.score_delta = -25;
      f.title = "Ethernet source MAC does not match ARP sender hardware address";
      f.claimed = "Ethernet frame source matches ARP sender MAC";
      f.observed = "Ethernet src " + arp.eth_src_mac + " forged ARP sender " + arp.sender_mac +
                   " for " + arp.sender_ip;
      f.summary = "Frame from " + arp.eth_src_mac + " forged ARP sender MAC " + arp.sender_mac +
                  " for " + arp.sender_ip + ".";
      f.mitre = {{"T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning"}};
      f.evidence["eth_src_mac"] = arp.eth_src_mac;
      f.evidence["arp_sender_mac"] = arp.sender_mac;
      findings.push_back(std::move(f));
      break;
    }
  }

  // 4. Passive DNS Lie / Bogon Canary Hijack + High-Entropy DNS C2 Beacon
  bool reported_dns_hijack = false;
  bool reported_dns_entropy = false;
  for (const auto& dns : session.dns_events) {
    if (dns.is_response && is_public_canary_domain(dns.qname) && !reported_dns_hijack) {
      for (const auto& ans : dns.answers) {
        if (ans.qtype == 1u && is_rfc1918_or_bogon_v4(ans.rdata)) {
          reported_dns_hijack = true;
          Finding f;
          f.id = "FE-DNS-WIRE-BOGON";
          f.rule_id = "dns_public_domain_private_ip_hijack";
          f.detector = "split_truth";
          f.severity = Severity::Critical;
          f.score_delta = -35;
          f.title = "Local DNS answered public domain with private/intercept IP";
          f.claimed = dns.qname + " resolves to public internet IPv4 space";
          f.observed = "Resolver " + dns.src_ip + " answered " + dns.qname + " -> " + ans.rdata;
          f.summary = "Local DNS server " + dns.src_ip + " forged private IP " + ans.rdata +
                      " for public domain '" + dns.qname + "'.";
          f.mitre = {{"T1557", "Adversary-in-the-Middle"},
                     {"T1584.002", "Compromise Infrastructure: DNS Server"}};
          f.evidence["domain"] = dns.qname;
          f.evidence["forged_ip"] = ans.rdata;
          f.evidence["resolver_ip"] = dns.src_ip;
          findings.push_back(std::move(f));
          break;
        }
      }
    }

    if (!dns.is_response && dns.max_label_entropy >= 3.90 && dns.subdomain_length >= 36 &&
        !reported_dns_entropy) {
      reported_dns_entropy = true;
      char ent_buf[16];
      std::snprintf(ent_buf, sizeof(ent_buf), "%.2f", dns.max_label_entropy);
      Finding f;
      f.id = "FE-DNS-C2-ENTROPY";
      f.rule_id = "dns_high_entropy_tunnel_beacon";
      f.detector = "split_truth";
      f.severity = Severity::Medium;
      f.score_delta = -15;
      f.title = "High-entropy encoded DNS subdomain query (DNS tunneling / beacon)";
      f.claimed = "Human-readable hostname labels (< 3.6 bits/char entropy)";
      f.observed = "Query '" + dns.qname + "' carried " + std::string(ent_buf) +
                   " bits/char entropy across " + std::to_string(dns.subdomain_length) + " subdomain chars";
      f.summary = "DNS query '" + dns.qname.substr(0, std::min<size_t>(48, dns.qname.size())) +
                  "...' has " + std::string(ent_buf) + " bits/char entropy consistent with DNS tunneling.";
      f.mitre = {{"T1071.004", "Application Layer Protocol: DNS"},
                 {"T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol"}};
      f.evidence["qname"] = dns.qname;
      f.evidence["entropy_bits"] = ent_buf;
      f.evidence["subdomain_length"] = std::to_string(dns.subdomain_length);
      findings.push_back(std::move(f));
    }
  }

  return findings;
}

} // namespace frameeagle
