#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace frameeagle {

enum class Severity {
  Info = 1,
  Low = 2,
  Medium = 3,
  High = 4,
  Critical = 5
};

enum class TrustBand {
  Trusted,
  Guarded,
  Intercepted
};

std::string severity_to_string(Severity s);
int severity_to_ocsf_id(Severity s);
std::string trust_band_to_word(TrustBand b);

struct MitreRef {
  std::string id;
  std::string name;
};

struct Finding {
  std::string id;
  std::string rule_id;
  std::string detector;
  std::string title;
  std::string summary;
  std::string claimed;
  std::string observed;
  Severity severity = Severity::Medium;
  int score_delta = 0; // negative deduction, e.g. -45
  std::vector<MitreRef> mitre;
  std::map<std::string, std::string> evidence;
};

struct ClasslessRoute {
  std::string prefix;
  uint8_t prefix_len = 0;
  std::string gateway;
  uint8_t dhcp_option = 121;
};

struct DhcpObservation {
  uint8_t message_type = 0; // 2=OFFER, 5=ACK
  std::string server_ip;
  std::string server_mac;
  std::string offered_ip;
  std::string router_ip;
  std::vector<std::string> dns_servers;
  std::vector<ClasslessRoute> classless_routes;
  std::string wpad_url;         // Option 252
  std::string captive_portal;   // Option 114 (RFC 8910)
  std::string domain_name;
};

struct Ipv6RaObservation {
  std::string router_ipv6;
  std::string router_mac;
  bool managed_flag = false;
  bool other_flag = false;
  uint16_t router_lifetime = 0;
  std::vector<std::string> prefixes;
  std::vector<std::string> route_info_prefixes;
  std::vector<std::string> rdnss_servers;
  uint32_t rdnss_lifetime = 0;
};

struct Dhcpv6Observation {
  uint8_t msg_type = 0;
  std::string server_ipv6;
  std::string server_mac;
  std::vector<std::string> dns_servers;
};

struct ArpObservation {
  uint16_t operation = 0; // 1=Request, 2=Reply
  std::string eth_src_mac;
  std::string sender_mac;
  std::string sender_ip;
  std::string target_mac;
  std::string target_ip;
};

struct DnsWireRecord {
  std::string name;
  uint16_t qtype = 0;
  std::string rdata;
  uint32_t ttl = 0;
};

struct DnsObservation {
  uint16_t txid = 0;
  bool is_response = false;
  uint8_t rcode = 0;
  std::string src_ip;
  std::string dst_ip;
  std::string qname;
  uint16_t qtype = 0;
  std::vector<DnsWireRecord> answers;
  double max_label_entropy = 0.0;
  size_t subdomain_length = 0;
};

struct FrameCounters {
  uint64_t total_packets = 0;
  uint64_t total_bytes = 0;
  uint64_t truncated_packets = 0;
  uint64_t malformed_packets = 0;
  uint64_t ipv4_packets = 0;
  uint64_t ipv6_packets = 0;
  uint64_t arp_packets = 0;
  uint64_t dhcp_packets = 0;
  uint64_t icmpv6_ra_packets = 0;
  uint64_t dhcpv6_packets = 0;
  uint64_t dns_packets = 0;
};

struct DissectionSession {
  FrameCounters counters;
  std::vector<DhcpObservation> dhcp_events;
  std::vector<Ipv6RaObservation> ipv6_ra_events;
  std::vector<Dhcpv6Observation> dhcpv6_events;
  std::vector<ArpObservation> arp_events;
  std::vector<DnsObservation> dns_events;
  std::map<std::string, std::vector<std::string>> ip_to_macs;
  std::string primary_gateway_ip;
  std::vector<std::string> raw_frame_previews;
};

struct InterfaceInfo {
  std::string name;
  std::string ipv4;
  std::string netmask;
  std::string ipv6;
  std::string mac;
  std::string vendor;
  bool is_up = false;
  bool is_running = false;
  bool is_loopback = false;
  bool is_tunnel = false;
  bool is_likely_usb_ethernet = false;
  bool locally_administered_mac = false;
};

struct KernelRouteEntry {
  std::string destination;
  std::string netmask;
  uint8_t prefix_len = 0;
  std::string gateway;
  std::string interface_name;
  bool is_tunnel = false;
  bool is_default = false;
  bool is_narrow_vpn_override = false; // 0.0.0.0/1 or 128.0.0.0/1
};

struct SplitTruthCanary {
  std::string domain;
  std::string local_dns_server;
  std::vector<std::string> local_ips;
  std::vector<std::string> quad9_doh_ips;
  std::vector<std::string> cloudflare_doh_ips;
  double local_latency_ms = 0.0;
  double doh_latency_ms = 0.0;
  bool local_bogon_ip = false;
  bool local_nxdomain = false;
  bool doh_reachable = false;
  bool split_mismatch = false;
  std::string mismatch_reason;
};

struct TlsCertInspection {
  std::string host;
  bool reachable = false;
  bool verified = false;
  std::string subject;
  std::string issuer;
  std::string issuer_org;
  std::string spki_sha256;
  std::string cert_sha256;
  bool intercepted_by_proxy = false;
  std::string proxy_product;
  double handshake_ms = 0.0;
};

struct NetworkSnapshot {
  std::string ssid;
  bool ssid_redacted = false;
  std::string bssid;
  std::string primary_iface;
  std::string gateway_ip;
  std::string gateway_mac;
  std::string gateway_vendor;
  std::vector<std::string> local_dns_servers;
  std::vector<std::string> ipv6_dns_servers;
  bool vpn_active = false;
  std::vector<std::string> vpn_ifaces;
  std::vector<InterfaceInfo> interfaces;
  std::vector<KernelRouteEntry> routes;
  std::vector<SplitTruthCanary> canaries;
  std::vector<TlsCertInspection> tls_checks;
};

struct PassportEntry {
  std::string network_key;
  std::string ssid;
  std::string gateway_ip;
  std::string gateway_mac;
  std::string gateway_vendor;
  std::string primary_tls_issuer;
  std::string fingerprint;
  std::string fingerprint_short;
  double trusted_at = 0.0;
};

struct CheckReceipt {
  std::string detector;
  std::string label;
  bool passed = true;
  std::string claimed;
  std::string proved;
};

struct TrustReport {
  int score = 100;
  TrustBand band = TrustBand::Trusted;
  std::string status_word = "TRUSTED";
  std::string verdict;
  double timestamp = 0.0;
  std::string iso_time;
  bool simulated = false;
  bool privileged_pcap = false;
  std::string source_label;
  NetworkSnapshot network;
  FrameCounters counters;
  std::vector<CheckReceipt> receipts;
  std::vector<Finding> findings;
  std::vector<std::string> frame_previews;
};

} // namespace frameeagle
