#pragma once

#include "frameeagle/json.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace frameeagle {

struct AuditVerification {
  bool ok = true;
  size_t entries = 0;
  std::optional<size_t> broken_at;
  std::string reason;
  std::string head_hash;
};

class AuditStore {
public:
  static constexpr const char* kGenesisHash =
      "0000000000000000000000000000000000000000000000000000000000000000";

  explicit AuditStore(std::string root_dir = "");

  const std::string& root_dir() const { return root_dir_; }
  std::string audit_path() const;

  JsonValue append_event(const std::string& event,
                         const JsonValue& details = JsonValue::object(),
                         std::optional<double> ts_override = std::nullopt);

  std::vector<JsonValue> read_recent(size_t limit = 100) const;
  AuditVerification verify() const;

  static std::string default_home_dir();
  static bool ensure_private_dir(const std::string& dir_path);
  static bool write_private_file(const std::string& file_path, const std::string& content);

private:
  std::string root_dir_;
};

} // namespace frameeagle
