#include "frameeagle/guard_link.hpp"

#include <algorithm>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>

namespace frameeagle {

namespace {

std::string default_duckyguard_dir() {
  if (const char* env = std::getenv("DUCKYGUARD_HOME"); env && *env) {
    return std::string(env);
  }
  if (const char* home = std::getenv("HOME"); home && *home) {
    return std::string(home) + "/Library/Application Support/DuckyGuard";
  }
  return "";
}

std::string slurp_file(const std::string& p) {
  std::ifstream in(p);
  if (!in.is_open()) return "";
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

} // namespace

DuckyGuardSummary GuardLink::inspect_sibling(const TrustReport& current_network_report,
                                             const std::string& duckyguard_dir_override) {
  DuckyGuardSummary out;
  out.support_dir = duckyguard_dir_override.empty() ? default_duckyguard_dir() : duckyguard_dir_override;
  if (out.support_dir.empty()) return out;

  struct stat st{};
  if (::stat(out.support_dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
    return out;
  }
  out.installed = true;

  // Read trusted_devices.json
  auto td_raw = slurp_file(out.support_dir + "/trusted_devices.json");
  if (!td_raw.empty()) {
    if (auto td = JsonValue::parse(td_raw); td && td->is_object()) {
      const JsonValue& map_node = td->contains("devices") && td->at_or_null("devices").is_object()
                                      ? td->at_or_null("devices")
                                      : *td;
      out.trusted_keyboard_count = map_node.as_object().size();
    }
  }

  // Scan incidents/ newest first
  std::string inc_dir = out.support_dir + "/incidents";
  std::vector<std::string> files;
  if (DIR* d = ::opendir(inc_dir.c_str())) {
    while (dirent* ent = ::readdir(d)) {
      std::string name(ent->d_name);
      if (name.size() > 5 && name.substr(name.size() - 5) == ".json") {
        files.push_back(name);
      }
    }
    ::closedir(d);
  }
  std::sort(files.rbegin(), files.rend());
  out.incident_count = files.size();

  if (!files.empty()) {
    auto raw = slurp_file(inc_dir + "/" + files.front());
    if (auto j = JsonValue::parse(raw); j && j->is_object()) {
      out.latest_incident_id = j->at_or_null("id").as_string("");
      out.latest_incident_summary = j->at_or_null("summary").as_string(
          j->at_or_null("explanation").as_string("Keystroke injection burst blocked by DuckyGuard."));
      out.latest_incident_ts = j->at_or_null("started_at").as_double(0.0);
    }
  }

  bool has_usb_nic_or_dhcp_lie = false;
  for (const auto& f : current_network_report.findings) {
    if (f.detector == "usb_nic_guard" || f.detector == "tunnelvision") {
      has_usb_nic_or_dhcp_lie = true;
      break;
    }
  }

  if (out.incident_count > 0 && has_usb_nic_or_dhcp_lie) {
    out.composite_usb_alert = true;
    out.correlation_note =
        "Composite BadUSB alert: DuckyGuard recorded an HID keystroke injection incident AND FrameEagle "
        "detected a simultaneous network/DHCP hijack (consistent with a Bash Bunny, Flipper, or evil USB-C dock).";
  } else if (out.installed) {
    out.correlation_note =
        "DuckyGuard active on this Mac (" + std::to_string(out.trusted_keyboard_count) +
        " trusted keyboard(s), " + std::to_string(out.incident_count) +
        " recorded HID incident(s)). Physical USB + Network layers linked.";
  }

  return out;
}

JsonValue GuardLink::to_json(const DuckyGuardSummary& s) {
  JsonValue o = JsonValue::object();
  o["installed"] = s.installed;
  o["trusted_keyboard_count"] = static_cast<int64_t>(s.trusted_keyboard_count);
  o["incident_count"] = static_cast<int64_t>(s.incident_count);
  o["latest_incident_id"] = s.latest_incident_id;
  o["latest_incident_summary"] = s.latest_incident_summary;
  o["latest_incident_ts"] = s.latest_incident_ts;
  o["composite_usb_alert"] = s.composite_usb_alert;
  o["correlation_note"] = s.correlation_note;
  return o;
}

} // namespace frameeagle
