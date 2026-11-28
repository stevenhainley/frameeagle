#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace frameeagle {

struct MacVendorInfo {
  std::string normalized_mac;
  std::string oui_prefix;
  std::string vendor;
  bool locally_administered = false;
  bool multicast = false;
  bool usb_nic_vendor = false;
  bool offensive_gadget_oui = false;
};

std::string format_mac_bytes(const uint8_t mac[6]);
MacVendorInfo lookup_mac_vendor(std::string_view mac_str);

} // namespace frameeagle
