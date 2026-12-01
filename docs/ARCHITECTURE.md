# Architecture

```mermaid
flowchart LR
  Wire["libpcap Wire (L2-L7)<br/>ARP · DHCP 121/252 · ICMPv6 RA 25 · DNS"] --> Scorer["TrustScorer (0-100)"]
  Kernel["Kernel State (Non-Root)<br/>PF_ROUTE · ARP Cache · getifaddrs"] --> Scorer
  Split["Split-Truth Active Probes<br/>UDP :53 vs DoH (9.9.9.9 / 1.1.1.1) + TLS SPKI"] --> Scorer
  Pass["PassportStore (~/.frameeagle)<br/>Pinned SSID + Gateway MAC/OUI"] --> Scorer
  Scorer --> CLI["CLI / ANSI Watch TUI"]
  Scorer --> HUD["127.0.0.1:7684 Web HUD<br/>+ DuckyGuard Link"]
  Scorer --> SIEM["AuditStore (SHA-256 JSONL)<br/>+ OCSF v1.3.0 / Sigma / Wazuh"]
```

## Module map

- `include/frameeagle/types.hpp` — Core value types shared across dissectors, live probes, scorer, OCSF exporter, and UI.
- `src/sha256.cpp` & `src/json.cpp` — Zero-dependency RFC 6234 SHA-256 implementation and deterministic sorted-key JSON parser/serializer (used to maintain canonical SHA-256 hash chains in `audit.jsonl`).
- `src/oui.cpp` — IEEE MAC OUI hardware vendor table distinguishing commercial routers/APs from USB-C Ethernet controllers (`Realtek`, `ASIX`) and pentest/SBC hardware (`Hak5`, `Alfa`, `Raspberry Pi`, `Espressif`). A pentest/SBC match is a suspicious hint only, since MAC prefixes are easy to spoof.
- `src/pcap_dissector.cpp` & `src/pcap_generator.cpp` — Bounds-checked packet dissector and deterministic `hostile_hotel_mitm.pcap` builder.
- `src/route_guard.cpp` — Cross-platform interface, routing table, and ARP cache reader (`sysctl` on macOS, `/proc/net/*` on Linux).
- `src/split_truth.cpp` — Concurrent `std::async` DNS wire resolver, `libcurl` RFC 8484 DoH client, and OpenSSL X.509 SPKI examiner.
- `src/guard_link.cpp` — Read-only bridge inspecting `~/Library/Application Support/DuckyGuard` for unified USB HID + network posture.
- `src/tui_watch.cpp`, `src/eagle_art.cpp`, `src/hud_assets.cpp`, `src/hud_server.cpp` — Terminal UI and `127.0.0.1` HTTP HUD.
