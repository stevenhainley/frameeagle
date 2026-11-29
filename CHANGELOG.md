# Changelog

## v0.2.0 (2026-11-29)

- **3D Raymarched Anatomical TrueColor ASCII Eagle Eye (`TUI` + `60fps Web HUD`):**
  - Upgraded `src/eagle_art.cpp` and `src/tui_watch.cpp` (`frameeagle watch`) to render a full-terminal 24-bit TrueColor ANSI (`\x1b[38;2;R;G;B;48;2;r;g;bm`) procedural 3D spherical Eagle Eye that auto-sizes dynamically via `ioctl(TIOCGWINSZ)` with DEC mode `2026` tear-free synchronized updates.
  - Upgraded `src/hud_assets.cpp` (`frameeagle hud` on `127.0.0.1:7684`) with a zero-dependency, strict-CSP (`script-src 'self'; style-src 'self'`, zero inline styles) `@2x` Retina `Uint32Array` glyph blitter rendering `11,532` live TrueColor ASCII characters at locked `60fps`.
  - Models sculpted raptor supraorbital brow ridge & plumage, curved upper eyelashes, wet icy sclera with medial/lateral AO and micro-capillaries, radial `#C6FF3D` electric lime-gold iris crypts & collarette that stretch with pupil dilation, Purkinje corneal window reflection, ballistic avian micro-saccades, asymmetric blink, and predator crimson-amber (`#FF3B30`) threat lock-on.
  - Regenerated `@2x` HUD overview plates and `AppIcon-1024.png`; verified 100% clean under `AddressSanitizer + UndefinedBehaviorSanitizer`.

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
