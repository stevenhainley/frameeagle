#pragma once

#include "frameeagle/json.hpp"
#include "frameeagle/types.hpp"

#include <vector>

namespace frameeagle {

// OCSF v1.3.0 Detection Finding (class_uid: 2004, category_uid: 2) serializer,
// matching DuckyGuard's sh. industries SIEM contract.
class OcsfExporter {
public:
  static JsonValue finding_to_ocsf(const Finding& f, const TrustReport& ctx);
  static JsonValue report_to_ocsf_bundle(const TrustReport& report);
};

} // namespace frameeagle
