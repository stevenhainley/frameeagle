#pragma once

#include "frameeagle/json.hpp"
#include "frameeagle/passport.hpp"
#include "frameeagle/types.hpp"

#include <optional>
#include <string>
#include <vector>

namespace frameeagle {

class TrustScorer {
public:
  // Builds a complete Wi-Fi Trust Score report from a live/offline NetworkSnapshot and optional wire session.
  static TrustReport build_report(const NetworkSnapshot& net,
                                  const DissectionSession* wire_session,
                                  const PassportStore* passport_store,
                                  bool simulated = false,
                                  bool privileged_pcap = false,
                                  const std::string& source_label = "live");

  // Runs a full live active Split-Truth + Kernel Route + Passport audit (with optional short BPF capture if root)
  static TrustReport run_live_audit(PassportStore& passports,
                                    bool attempt_pcap = false,
                                    const std::string& iface_override = "",
                                    int pcap_window_ms = 600);

  // Runs the deterministic 1-click Safe Test replaying hostile_hotel_mitm.pcap through PcapDissector
  static TrustReport run_safe_test(const std::string& pcap_fixture_out = "");

  static JsonValue report_to_json(const TrustReport& r);

  // Up to n short plain-English reasons, biggest score penalty first (for the text summary).
  static std::vector<std::string> top_reasons(const TrustReport& r, size_t n = 3);
};

} // namespace frameeagle
