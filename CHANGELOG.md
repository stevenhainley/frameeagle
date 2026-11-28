# Changelog

## v0.1.0 (2026-11-28)

Initial open-source release of **FrameEagle** (`sh. industries`).

- **Five-detector Wi-Fi Trust Score (`0–100`):**
  - `TunnelVision` (`CVE-2024-3661`) DHCP Option 121 & Option 249 wire dissector + live macOS `PF_ROUTE` / Linux `/proc/net/route` physical `/1` route override detector.
  - `mitm6` / Shadow IPv6 `RDNSS` (ICMPv6 Type 134 Router Advertisement Option 25 + DHCPv6 Option 23) takeover detector.
  - Active `Split-Truth` DNS & TLS cross-examiner comparing local UDP `:53` answers against independent encrypted DoH (`9.9.9.9` Quad9 + `1.1.1.1` Cloudflare) and live X.509 SPKI SHA-256 certificates.
  - BadUSB Ethernet / Evil-Dock route guard (`getifaddrs`, IEEE OUI hardware vendor table, DHCP Option 252 `WPAD`, ARP gateway MAC flips & cache collisions).
  - Known-SSID Hardware Passports (`~/.frameeagle/known_networks.json`, `0600`) with SHA-256 fingerprints and `--export` / `--import`.
- **Interfaces & forensics:**
  - `frameeagle score`, `watch` (ANSI TrueColor Eagle Eye radar), `test` (7-frame `hostile_hotel_mitm.pcap` replay), `pcap`, `hud` (`127.0.0.1:7684` dark HUD), `passport`, and `audit --verify`.
  - Read-only `Guard Link` integration with `DuckyGuard` for unified USB HID + USB-NIC correlation.
  - OCSF v1.3.0 Detection Finding (`class_uid: 2004`) exporter + Sigma YAML and Wazuh rule pack (`siem/`).
  - Bounds-checked wire parsers verified under `AddressSanitizer + UndefinedBehaviorSanitizer` across `0..140` byte truncation boundaries.
