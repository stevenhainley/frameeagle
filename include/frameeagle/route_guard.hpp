#pragma once

#include "frameeagle/types.hpp"

#include <map>
#include <string>
#include <vector>

namespace frameeagle {

class RouteGuard {
public:
  static std::vector<InterfaceInfo> enumerate_interfaces();
  static std::vector<KernelRouteEntry> query_kernel_routes();
  static std::map<std::string, std::string> query_arp_table();
  static std::vector<std::string> read_system_dns_servers(std::vector<std::string>* ipv6_out = nullptr);
  static void populate_wifi_identity(NetworkSnapshot& snap);

  // Collects interfaces, kernel routes, ARP gateway MAC/OUI, DNS resolvers, and Wi-Fi SSID (non-root)
  static NetworkSnapshot collect_system_snapshot();

  // Evaluates live kernel routes (CVE-2024-3661), USB-NIC route hijacks, ARP collisions, and IPv6 DNS
  static std::vector<Finding> evaluate_snapshot_findings(const NetworkSnapshot& snap,
                                                         const std::map<std::string, std::string>& arp_table);
};

} // namespace frameeagle
