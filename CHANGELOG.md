# Changelog

## v0.3.0 (2026-12-01)

- The safe test (`frameeagle test`) no longer hard-codes a score of 12. It now shows what the formula computes, 0 · INTERCEPTED.
- Text output of `frameeagle score` and `frameeagle test` now starts with "Top reasons:", up to three plain-English lines for the biggest penalties. JSON and OCSF output are unchanged.
- The pentest-hardware MAC prefix finding now says it is a hint, not proof, since MAC prefixes can be spoofed.
- Plainer `--help` text; the receipt is now "Checks" with [PASS]/[FAIL] tags.
- README: plain-language intro, "How the score works" penalty table, limits, and a "Tested on" section.
- GitHub Actions CI: build and test suite, plus an ASan + UBSan job, on macOS and Ubuntu.

## v0.2.0 (2026-11-29)

- **New eagle-eye animation in the terminal and web HUD.**
  - `frameeagle watch` (`src/eagle_art.cpp`, `src/tui_watch.cpp`) draws a procedural 3D eye in 24-bit color ANSI that resizes with the terminal (`ioctl(TIOCGWINSZ)`) and uses DEC mode 2026 synchronized updates to avoid tearing.
  - `frameeagle hud` (`src/hud_assets.cpp`, on 127.0.0.1:7684) draws the same eye as ASCII on a canvas, with no third-party scripts and a strict CSP (`script-src 'self'; style-src 'self'`, no inline styles).
  - The eye turns red when the score drops to Intercepted.
  - Regenerated the HUD screenshots and `AppIcon-1024.png`. Test suite passes under ASan + UBSan.

## v0.1.0 (2026-11-28)

Initial open-source release of FrameEagle (sh. industries).

- **Wi-Fi trust score (0-100) from five detector groups:**
  - TunnelVision (CVE-2024-3661): DHCP Option 121 and 249 wire parser, plus a check of the live routing table (macOS PF_ROUTE, Linux `/proc/net/route`) for narrow `/1` routes on a physical interface.
  - mitm6 / rogue IPv6 DNS: ICMPv6 type 134 router advertisements (RDNSS, option 25) and DHCPv6 option 23.
  - DNS and TLS cross-check: local UDP port 53 answers vs DoH (Quad9 9.9.9.9 and Cloudflare 1.1.1.1), and live X.509 issuer and SPKI SHA-256 checks.
  - USB NIC and ARP guard: `getifaddrs`, a MAC vendor (OUI) table, DHCP Option 252 (WPAD), ARP gateway MAC changes and ARP cache collisions.
  - Network passports (`~/.frameeagle/known_networks.json`, mode `0600`) with SHA-256 fingerprints and `--export` / `--import`.
- **Commands and forensics:**
  - `frameeagle score`, `watch`, `test` (replays a crafted 7-frame `hostile_hotel_mitm.pcap`), `pcap`, `hud` (127.0.0.1:7684), `passport`, and `audit --verify`.
  - Read-only DuckyGuard link to line up USB HID incidents with USB network hijacks.
  - OCSF v1.3.0 Detection Finding (class_uid 2004) export, plus Sigma and Wazuh rules in `siem/`.
  - Bounds-checked wire parsers, tested under ASan + UBSan across 0-140 byte truncations.
