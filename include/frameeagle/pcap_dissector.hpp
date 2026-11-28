#pragma once

#include "frameeagle/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace frameeagle {

// Standalone bounds-checked wire parsers (exposed directly for unit & fuzz boundary tests)
bool parse_dhcp_classless_routes(const uint8_t* opt_data,
                                 size_t opt_len,
                                 uint8_t option_code,
                                 std::vector<ClasslessRoute>& routes_out);

bool parse_dns_wire_packet(const uint8_t* dns_data,
                           size_t dns_len,
                           DnsObservation& out);

std::vector<uint8_t> build_dns_wire_query(std::string_view domain,
                                          uint16_t qtype = 1,
                                          uint16_t txid = 0x4547);

double shannon_entropy(std::string_view label);

class PcapDissector {
public:
  // Dissects a single raw frame safely using only [0, caplen).
  // datalink follows libpcap DLT_* constants (1 = DLT_EN10MB, 0 = DLT_NULL, 12/101 = DLT_RAW).
  static void dissect_frame(const uint8_t* bytes,
                            size_t caplen,
                            size_t wirelen,
                            int datalink,
                            DissectionSession& session);

  // Reads an offline .pcap capture file via libpcap and populates session.
  static bool dissect_pcap_file(const std::string& pcap_path,
                                DissectionSession& session,
                                std::string* error_out = nullptr);

  // Captures live frames on iface for duration_ms (requires BPF / root privileges).
  static bool capture_live_window(const std::string& iface,
                                  int duration_ms,
                                  DissectionSession& session,
                                  std::string* error_out = nullptr);

  // Evaluates dissected wire events into concrete security Findings.
  static std::vector<Finding> evaluate_session_findings(const DissectionSession& session);
};

} // namespace frameeagle
