#pragma once

#include "frameeagle/json.hpp"
#include "frameeagle/types.hpp"

#include <string>
#include <vector>

namespace frameeagle {

struct DuckyGuardSummary {
  bool installed = false;
  std::string support_dir;
  size_t trusted_keyboard_count = 0;
  size_t incident_count = 0;
  std::string latest_incident_id;
  std::string latest_incident_summary;
  double latest_incident_ts = 0.0;
  bool composite_usb_alert = false;
  std::string correlation_note;
};

class GuardLink {
public:
  static DuckyGuardSummary inspect_sibling(const TrustReport& current_network_report,
                                           const std::string& duckyguard_dir_override = "");
  static JsonValue to_json(const DuckyGuardSummary& s);
};

} // namespace frameeagle
