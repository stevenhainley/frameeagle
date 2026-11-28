#include "frameeagle/ocsf.hpp"

#include <cmath>

namespace frameeagle {

JsonValue OcsfExporter::finding_to_ocsf(const Finding& f, const TrustReport& ctx) {
  int64_t ts_ms = static_cast<int64_t>(std::llround(ctx.timestamp * 1000.0));

  JsonValue o = JsonValue::object();
  o["class_uid"] = 2004;
  o["class_name"] = "Detection Finding";
  o["category_uid"] = 2;
  o["category_name"] = "Findings";
  o["activity_id"] = 1;
  o["activity_name"] = "Create";
  o["type_uid"] = 200401;
  o["time"] = ts_ms;
  o["severity_id"] = severity_to_ocsf_id(f.severity);
  o["severity"] = severity_to_string(f.severity);
  o["status_id"] = 1;
  o["status"] = "New";
  o["action_id"] = 1;
  o["action"] = "Observed";
  o["message"] = f.summary;

  JsonValue meta = JsonValue::object();
  meta["version"] = "1.3.0";
  JsonValue prod = JsonValue::object();
  prod["name"] = "FrameEagle";
  prod["vendor_name"] = "sh. industries";
  prod["version"] = FRAMEEAGLE_VERSION;
  meta["product"] = prod;
  o["metadata"] = meta;

  JsonValue fi = JsonValue::object();
  fi["uid"] = f.id;
  fi["title"] = f.title;
  fi["desc"] = f.summary;
  fi["created_time"] = ts_ms;
  JsonValue types = JsonValue::array();
  types.push_back(f.rule_id);
  fi["types"] = types;

  JsonValue attacks = JsonValue::array();
  for (const auto& m : f.mitre) {
    JsonValue atk = JsonValue::object();
    atk["version"] = "17";
    JsonValue tech = JsonValue::object();
    tech["uid"] = m.id;
    tech["name"] = m.name;
    atk["technique"] = tech;
    attacks.push_back(std::move(atk));
  }
  fi["attacks"] = attacks;
  o["finding_info"] = fi;

  JsonValue unmapped = JsonValue::object();
  unmapped["wifi_trust_score"] = ctx.score;
  unmapped["wifi_status"] = ctx.status_word;
  unmapped["detector"] = f.detector;
  unmapped["score_delta"] = f.score_delta;
  unmapped["claimed"] = f.claimed;
  unmapped["observed"] = f.observed;
  unmapped["simulated"] = ctx.simulated;
  unmapped["ssid"] = ctx.network.ssid;
  unmapped["gateway_ip"] = ctx.network.gateway_ip;
  unmapped["gateway_mac"] = ctx.network.gateway_mac;
  JsonValue ev = JsonValue::object();
  for (const auto& [k, v] : f.evidence) ev[k] = v;
  unmapped["evidence"] = ev;
  o["unmapped"] = unmapped;

  return o;
}

JsonValue OcsfExporter::report_to_ocsf_bundle(const TrustReport& report) {
  JsonValue arr = JsonValue::array();
  for (const auto& f : report.findings) {
    arr.push_back(finding_to_ocsf(f, report));
  }
  return arr;
}

} // namespace frameeagle
