#pragma once

#include "frameeagle/types.hpp"

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace frameeagle {

class PassportStore {
public:
  explicit PassportStore(std::string root_dir = "");

  std::string file_path() const;
  std::map<std::string, PassportEntry> list() const;

  PassportEntry trust_network(const std::string& ssid_or_key,
                              const std::string& gateway_ip,
                              const std::string& gateway_mac,
                              const std::string& gateway_vendor,
                              const std::string& primary_tls_issuer);

  bool untrust_network(const std::string& ssid_or_key);

  // Checks live or simulated network snapshot against pinned passports.
  std::vector<Finding> evaluate_drift(const NetworkSnapshot& net) const;

  bool export_to_file(const std::string& dest_path) const;
  size_t import_from_file(const std::string& src_path, bool merge = true);

  static std::string compute_fingerprint(const std::string& ssid,
                                         const std::string& gateway_ip,
                                         const std::string& gateway_mac,
                                         const std::string& gateway_vendor,
                                         const std::string& tls_issuer);

private:
  void load();
  bool save() const;

  std::string root_dir_;
  std::map<std::string, PassportEntry> entries_;
};

} // namespace frameeagle
