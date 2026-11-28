#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace frameeagle {

// Generates a valid standard libpcap capture containing a full multi-vector hostile Wi-Fi / Evil-Dock
// interception sequence (benign baseline + CVE-2024-3661 DHCP Option 121 /1 split routes + Option 252 WPAD
// + mitm6 ICMPv6 Type 134 RA with rogue RDNSS + ARP gateway MAC flip + forged private DNS A record +
// high-entropy DNS C2 beacon).
class PcapGenerator {
public:
  static std::vector<uint8_t> build_hostile_hotel_pcap_bytes();
  static bool write_hostile_hotel_pcap(const std::string& out_path);
};

} // namespace frameeagle
