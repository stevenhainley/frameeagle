#include "frameeagle/oui.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <unordered_map>

namespace frameeagle {

std::string format_mac_bytes(const uint8_t mac[6]) {
  char buf[20];
  std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return std::string(buf);
}

namespace {

struct VendorEntry {
  const char* vendor;
  bool usb_nic;
  bool gadget;
};

const std::unordered_map<std::string, VendorEntry>& oui_table() {
  static const std::unordered_map<std::string, VendorEntry> kTable = {
      // Offensive / Pentest / Gadget / Single-Board Hardware
      {"00:13:37", {"Hak5 (WiFi Pineapple / Bash Bunny / Packet Squirrel)", true, true}},
      {"00:c0:ca", {"Alfa Network (802.11 Injection Adapter)", false, true}},
      {"b8:27:eb", {"Raspberry Pi Foundation (SBC / PoisonTap Host)", true, true}},
      {"dc:a6:32", {"Raspberry Pi Trading", true, true}},
      {"e4:5f:01", {"Raspberry Pi Trading", true, true}},
      {"28:cd:c1", {"Raspberry Pi (Pico W / RP2040)", true, true}},
      {"24:0a:c4", {"Espressif (ESP32 Wi-Fi Marauder / Deauther)", false, true}},
      {"30:ae:a4", {"Espressif Inc.", false, true}},
      {"ec:fa:bc", {"Espressif Inc.", false, true}},
      // USB-C / Thunderbolt Ethernet Chipsets (Realtek, ASIX, Microchip/SMSC, Davicom)
      {"00:e0:4c", {"Realtek Semiconductor (USB Ethernet Controller)", true, false}},
      {"52:54:00", {"QEMU / Virtual NIC", false, false}},
      {"00:0e:c6", {"ASIX Electronics (USB Ethernet Adapter)", true, false}},
      {"f8:e4:3b", {"ASIX Electronics (USB-C Gigabit NIC)", true, false}},
      {"00:80:0f", {"Standard Microsystems / Microchip USB LAN", true, false}},
      {"70:88:6b", {"Realtek USB-C 2.5GbE Adapter", true, false}},
      {"a0:ce:c8", {"CE LINK (USB-C Dock Ethernet)", true, false}},
      {"d8:eb:97", {"Trendnet / USB-C Ethernet", true, false}},
      {"9c:eb:e8", {"BizLink (USB-C Dock NIC)", true, false}},
      {"3c:18:a0", {"Luxshare (USB-C Hub Ethernet)", true, false}},
      // Enterprise & Consumer Routers / Gateways
      {"00:00:5e", {"IANA VRRP / HSRP Virtual Router", false, false}},
      {"00:1a:1e", {"Aruba Networks (HPE)", false, false}},
      {"24:de:c6", {"Aruba Networks (HPE)", false, false}},
      {"00:18:0a", {"Cisco Meraki", false, false}},
      {"88:15:44", {"Cisco Meraki", false, false}},
      {"e0:cb:bc", {"Cisco Meraki", false, false}},
      {"00:0c:29", {"VMware Virtual NIC", false, false}},
      {"00:50:56", {"VMware Virtual NIC", false, false}},
      {"0a:00:27", {"VirtualBox Host-Only NIC", false, false}},
      {"24:5a:4c", {"Ubiquiti Inc. (UniFi)", false, false}},
      {"78:8a:20", {"Ubiquiti Inc. (UniFi)", false, false}},
      {"f0:9f:c2", {"Ubiquiti Inc. (UniFi)", false, false}},
      {"fc:ec:da", {"Ubiquiti Inc. (UniFi)", false, false}},
      {"60:22:32", {"Ubiquiti Inc. (UniFi)", false, false}},
      {"74:83:c2", {"Ubiquiti Inc. (UniFi)", false, false}},
      {"44:d9:e7", {"Ubiquiti Inc. (UniFi)", false, false}},
      {"dc:9f:db", {"Ubiquiti Inc.", false, false}},
      {"00:1b:21", {"Intel Corporate", false, false}},
      {"3c:fd:fe", {"Intel Corporate", false, false}},
      {"00:1f:f3", {"Apple, Inc.", false, false}},
      {"28:cf:e9", {"Apple, Inc.", false, false}},
      {"3c:06:30", {"Apple, Inc.", false, false}},
      {"f0:18:98", {"Apple, Inc.", false, false}},
      {"a4:83:e7", {"Apple, Inc.", false, false}},
      {"bc:d0:74", {"Apple, Inc.", false, false}},
      {"14:98:77", {"Apple, Inc.", false, false}},
      {"b0:be:76", {"TP-Link Systems", false, false}},
      {"50:c7:bf", {"TP-Link Systems", false, false}},
      {"98:da:c4", {"TP-Link Systems", false, false}},
      {"6c:4c:bc", {"TP-Link Systems (Deco Mesh)", false, false}},
      {"1c:61:b4", {"TP-Link Systems (Deco Mesh)", false, false}},
      {"30:de:4b", {"TP-Link Systems (Deco Mesh)", false, false}},
      {"a0:04:60", {"NETGEAR", false, false}},
      {"c4:04:15", {"NETGEAR", false, false}},
      {"04:d9:f5", {"ASUSTek Computer", false, false}},
      {"2c:fd:a1", {"ASUSTek Computer", false, false}},
      {"e8:9f:80", {"eero LLC", false, false}},
      {"68:9a:87", {"eero LLC", false, false}},
      {"ec:74:d7", {"Arris / CommScope Cable Gateway", false, false}},
      {"48:5d:36", {"Verizon / Arcadyan Gateway", false, false}},
      {"34:98:b5", {"Sagemcom Broadband Gateway", false, false}},
      {"78:67:0e", {"Technicolor / Vantiva Gateway", false, false}},
      {"d4:35:1d", {"Technicolor Gateway", false, false}},
      {"5c:e9:1e", {"Nokia / Fiber Gateway", false, false}},
      {"cc:40:d0", {"NETGEAR", false, false}},
      {"00:25:90", {"Super Micro Computer", false, false}},
      {"ac:1f:6b", {"Super Micro Computer", false, false}},
      {"00:1c:73", {"Arista Networks", false, false}},
      {"ec:38:73", {"Juniper Networks", false, false}},
      {"dc:38:e1", {"Juniper Networks", false, false}},
      {"00:09:0f", {"Fortinet Inc.", false, false}},
      {"90:6c:ac", {"Fortinet Inc.", false, false}},
      {"00:1b:17", {"Palo Alto Networks", false, false}}
  };
  return kTable;
}

int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

} // namespace

MacVendorInfo lookup_mac_vendor(std::string_view mac_str) {
  MacVendorInfo info;
  // Parse colon or hyphen separated MAC (handles macOS arp single-digit octets like "aa:b:cc:1:2:3")
  uint8_t bytes[6] = {0, 0, 0, 0, 0, 0};
  size_t idx = 0;
  size_t pos = 0;
  while (pos < mac_str.size() && idx < 6) {
    int hi = hex_val(mac_str[pos]);
    if (hi < 0) {
      ++pos;
      continue;
    }
    int val = hi;
    ++pos;
    if (pos < mac_str.size()) {
      int lo = hex_val(mac_str[pos]);
      if (lo >= 0) {
        val = (hi << 4) | lo;
        ++pos;
      }
    }
    bytes[idx++] = static_cast<uint8_t>(val);
    if (pos < mac_str.size() && (mac_str[pos] == ':' || mac_str[pos] == '-')) {
      ++pos;
    }
  }
  if (idx != 6) {
    info.normalized_mac = std::string(mac_str);
    info.vendor = "Unknown";
    return info;
  }

  info.normalized_mac = format_mac_bytes(bytes);
  info.oui_prefix = info.normalized_mac.substr(0, 8);
  info.multicast = (bytes[0] & 0x01u) != 0;
  info.locally_administered = (bytes[0] & 0x02u) != 0;

  const auto& tbl = oui_table();
  auto it = tbl.find(info.oui_prefix);
  if (it != tbl.end()) {
    info.vendor = it->second.vendor;
    info.usb_nic_vendor = it->second.usb_nic;
    info.offensive_gadget_oui = it->second.gadget;
  } else if (info.locally_administered) {
    info.vendor = "private/randomized MAC, common on mesh routers and hotspots";
  } else {
    info.vendor = "Unlisted IEEE OUI (" + info.oui_prefix + ")";
  }
  return info;
}

} // namespace frameeagle
