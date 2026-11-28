#pragma once

#include "frameeagle/types.hpp"

#include <string>
#include <vector>

namespace frameeagle {

class SplitTruthExaminer {
public:
  // Queries local UDP :53 resolver directly with raw DNS wire packet
  static bool query_udp_dns_a(const std::string& dns_server,
                              const std::string& domain,
                              std::vector<std::string>& ips_out,
                              uint8_t* rcode_out,
                              double* latency_ms_out,
                              int timeout_ms = 850);

  // Queries RFC 8484 encrypted DoH endpoint (e.g. https://9.9.9.9/dns-query or https://1.1.1.1/dns-query)
  static bool query_doh_wire_a(const std::string& doh_url,
                               const std::string& domain,
                               std::vector<std::string>& ips_out,
                               double* latency_ms_out,
                               int timeout_ms = 1400);

  // Performs live TLS handshake + X.509 Issuer & SPKI SHA-256 inspection
  static TlsCertInspection inspect_tls_endpoint(const std::string& host,
                                                uint16_t port = 443,
                                                int timeout_ms = 1400);

  // Runs parallel Split-Truth DNS + TLS audit across canary domains (< 1s typical)
  static void run_active_audit(NetworkSnapshot& snap);

  // Evaluates Split-Truth DNS & TLS inspection results into security Findings
  static std::vector<Finding> evaluate_findings(const NetworkSnapshot& snap);
};

} // namespace frameeagle
