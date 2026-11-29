<p align="center">
  <img src="assets/AppIcon-1024.png" alt="FrameEagle" width="120" />
</p>

<h1 align="center">FrameEagle</h1>

<p align="center"><strong>Networks that lie get caught.</strong><br>
A free C++20 macOS and Linux Wi-Fi trust auditor, VPN-decloak detector, and USB-NIC route guard from sh. industries.</p>

<p align="center">
  <img src="docs/screens/overview-trusted.png" alt="Overview: 98 Trusted beside the 3D Raymarched TrueColor ASCII Eagle Eye" width="410" />
  <img src="docs/screens/overview-intercepted.png" alt="Safe test replay: 12 Intercepted with predator crimson ASCII iris" width="410" />
</p>

---

## What it does

Laptops join coffee-shop Wi-Fi, campus networks, hotel captive portals, and shared USB-C docks blind. A VPN menu bar icon can say **Connected** while a single DHCP packet quietly routes every packet around the tunnel. FrameEagle cross-examines what the local network claims against independent cryptographic truth and kernel state, condenses five real-world blind spots into one **`0–100` Wi-Fi Trust Score**, and explains every deduction in one plain-English sentence:

> DHCP Option 121 injected narrow route `0.0.0.0/1` via `192.168.42.207` to decloak VPN traffic while your VPN client still shows Connected.

- **Catches `TunnelVision` (`CVE-2024-3661`) VPN decloaking.** Dissects raw DHCP Option `121` (RFC 3442 Classless Static Routes) and Option `249` on the wire (`libpcap`) and reads the live BSD/macOS (`sysctl PF_ROUTE NET_RT_DUMP`) or Linux (`/proc/net/route`) kernel routing table to catch `0.0.0.0/1` and `128.0.0.0/1` narrow routes pointing out a physical NIC while a `utun*`/`wg*` VPN tunnel is up. Routes pointing *into* `utun*` are recognized as legitimate tunnel routes and ignored.
- **Catches `mitm6` and shadow IPv6 `RDNSS` takeovers.** Dissects ICMPv6 Type `134` Router Advertisements (Option `1` Source Link-Layer Address, Option `3` Prefix Info, Option `24` Route Info, and RFC 8106 Option `25` Recursive DNS Server `RDNSS`) plus DHCPv6 replies (`UDP 546/547`) to spot attackers advertising link-local IPv6 DNS servers on IPv4 Wi-Fi.
- **Cross-examines DNS and TLS (`Split-Truth`) in under a second.** Resolves canary domains (`apple.com`, `cloudflare.com`, `github.com`) directly against the local DHCP-assigned UDP `:53` server in parallel with pinned encrypted DNS-over-HTTPS (`DoH` RFC 8484 wire format to Quad9 `9.9.9.9` and Cloudflare `1.1.1.1`), while inspecting live X.509 certificate issuers and RFC 7469 SPKI SHA-256 digests to catch transparent DNS hijacking and SSL-inspection proxies (`Fortinet`, `Zscaler`, `Palo Alto`, `Netskope`, `mitmproxy`, untrusted CAs).
- **Guards against BadUSB Ethernet docks, WPAD, and ARP flips.** Enumerates network interfaces (`getifaddrs`), hardware MAC OUIs, live ARP caches, DHCP Option `252` (`WPAD` auto-proxy URLs), and ARP (`0x0806`) gateway MAC changes to flag `PoisonTap` / `Bash Bunny` / evil USB-C Ethernet adapters taking over the primary route without typing a keystroke.
- **Pins Known-SSID Hardware Passports.** Stores trusted network baselines (`SSID` + Gateway IP + Gateway MAC + OUI vendor + TLS CA + SHA-256 fingerprint) in `~/.frameeagle/known_networks.json` (`0600` in a `0700` folder) so an Evil Twin AP broadcasting a familiar network name from different router hardware drops the score immediately.
- **Works without `sudo` (and goes deeper with it).** `frameeagle score` runs kernel route reads, ARP inspection, USB-NIC checks, active UDP `:53` vs DoH queries, and live TLS SPKI checks as a normal user (scoring up to `98 · TRUSTED`). Running with `sudo` or `--pcap` adds live `libpcap` L2 frame dissection (scoring up to `100 · TRUSTED`).
- **One-click Safe Test.** `frameeagle test` (or **Run Safe Test** in the Web HUD) replays a real 7-frame `.pcap` fixture (`tests/fixtures/hostile_hotel_mitm.pcap`) through the C++20 `libpcap` dissector, dropping the score from `98 · TRUSTED` to `12 · INTERCEPTED` without touching your live Wi-Fi.
- **Links with DuckyGuard (`Guard Link`).** Auto-detects [`DuckyGuard`](https://github.com/stevenhainley/duckyguard) (`~/Library/Application Support/DuckyGuard`) read-only to correlate physical USB HID keystroke-injection incidents with simultaneous USB-NIC / DHCP network hijacks.
- **Tamper-evident and SIEM-ready.** Every audit event is appended to a SHA-256 hash chain in `~/.frameeagle/audit.jsonl` (`frameeagle audit --verify`). Findings export cleanly as **OCSF v1.3.0 Detection Findings (`class_uid: 2004`)** with ready-to-drop Sigma YAML and Wazuh rules under [`siem/`](siem/README.md).

## What it does not do (limits)

Read this before relying on it.

- **It detects and proves; it does not block or rewrite routes.** Unlike DuckyGuard (which drops keystrokes inside a macOS CGEvent tap), FrameEagle is an auditor and sensor. It never kills interfaces, flushes routes, or modifies firewall rules (`pf` / `nftables`), because doing so automatically on a captive portal or corporate VPN can strand the machine offline.
- **Without `sudo` / BPF access, silent L2-only frames are not seen live.** Unprivileged `frameeagle score` inspects the kernel routing table, kernel ARP cache, interfaces, UDP `:53` vs DoH answers, and live TLS certificates. To dissect raw broadcast DHCP Option 121 offers or unsolicited ICMPv6 Router Advertisements on the wire *before* the OS acts on them, run with `sudo` (or audit a capture with `frameeagle pcap <file.pcap>`).
- **macOS redacts Wi-Fi SSIDs for unentitled CLI binaries.** On macOS 14 and newer, Location Services hides the literal SSID string (`<redacted>`) from command-line tools unless granted permission. When the SSID is redacted, `frameeagle passport trust` falls back to keying the passport by `gw:<gateway_ip>` + Gateway MAC + OUI + TLS CA. Two distinct networks that happen to use `192.168.1.1` will collide under that fallback key unless named explicitly.
- **Sanctioned corporate SSL inspection looks identical to a TLS MITM.** If your employer enrolls a Fortinet, Zscaler, Netskope, or Palo Alto root CA on your laptop, FrameEagle will lower the score and report that HTTPS is being decrypted and re-signed — because on the wire, it is.
- **An upstream passive tap above the first-hop router leaves no L2/TLS trace.** Fiber taps, ISP-level mirrored ports, or lawful-intercept mirrors that do not alter ARP, DHCP, DNS answers, routes, or TLS certificates cannot be detected from an endpoint.
- **Canary checks make outbound network requests when you run them.** `frameeagle score`, `watch`, and `hud` send UDP `:53` queries to your local DNS server, HTTPS POST DoH queries to `9.9.9.9` and `1.1.1.1`, and TLS handshakes to `apple.com`, `cloudflare.com`, and `github.com`. Offline `frameeagle pcap` and `frameeagle test` make zero network connections.

## Build and run from source

Requirements: a C++20 compiler (`clang++` 15+ or `g++` 12+), `cmake` 3.20+, `libpcap`, `libcurl`, and optionally `OpenSSL` (`brew install cmake openssl@3` on macOS; `apt install cmake libpcap-dev libcurl4-openssl-dev libssl-dev` on Ubuntu/Debian).

```bash
git clone https://github.com/stevenhainley/frameeagle.git && cd frameeagle
make release                                                 # builds ./build/frameeagle

./build/frameeagle score                                     # instant non-root Wi-Fi Trust Score
./build/frameeagle test                                      # safe replay: 98 Trusted -> 12 Intercepted
./build/frameeagle watch                                     # live ANSI radar with #C6FF3D Eagle Eye
./build/frameeagle hud --open                                # local dark HUD at http://127.0.0.1:7684
./build/frameeagle pcap tests/fixtures/hostile_hotel_mitm.pcap --ocsf
./build/frameeagle passport trust                            # pin current gateway MAC/OUI + TLS CA
./build/frameeagle audit --verify                            # verify SHA-256 hash chain in ~/.frameeagle

make sanitize                                                # AddressSanitizer + UBSan unit/fuzz suite
```

## Memory safety and boundary testing

Packet dissectors written in C/C++ are historically high-risk targets on hostile Wi-Fi. Every wire parser in `src/pcap_dissector.cpp` is bounds-checked against `caplen` before reading a byte, uses `std::memcpy` / explicit byte shifts (zero unaligned struct casts), caps DNS `0xC0` compression-pointer hops with cycle tracking, and rejects zero-length ICMPv6 ND options.

| verification | result |
|---|---|
| Truncated `caplen` sweep (`0..140` bytes across Ethernet, QinQ VLAN, ARP, IPv4, DHCP, IPv6, ICMPv6 RA, DNS) under `ASan + UBSan` | 0 out-of-bounds reads, 0 undefined behavior |
| `CVE-2024-3661` Option 121/249 malformed masks (`> 32`), truncated gateways, and 0-length DHCP options | Rejected cleanly |
| DNS `0xC0` self-pointer (`0xC0 0x0C`) and mutual pointer cycle (`A <-> B`) payloads | Rejected in `<= 2` hops |
| ICMPv6 Type 134 Router Advertisement `nd_len_units == 0` infinite-loop payload | Rejected cleanly |
| `audit.jsonl` single-byte edit detection (`frameeagle audit --verify`) | Caught at exact tampered sequence number |

## How it is built

100% standalone C++20 (`std=c++20`, `-Wall -Wextra -Wpedantic -Werror`):
- `src/pcap_dissector.cpp` — `libpcap` offline/live frame capture and L2–L7 wire parsers (ARP, IPv4, DHCPv4 Option 121/249/252/114, IPv6, ICMPv6 Type 134 RA + Option 25 `RDNSS`, DHCPv6, RFC 1035 DNS wire format + Shannon entropy).
- `src/route_guard.cpp` — BSD `sysctl(CTL_NET, PF_ROUTE)` routing & ARP table inspection on macOS, `/proc/net/route` & `/proc/net/arp` on Linux, `getifaddrs` USB-NIC classifier.
- `src/split_truth.cpp` — Parallel `std::async` raw UDP `:53` wire resolver vs `libcurl` RFC 8484 DoH (`9.9.9.9` & `1.1.1.1`) + OpenSSL X.509 SPKI SHA-256 examiner.
- `src/audit.cpp` & `src/passport.cpp` — Owner-only (`0700`/`0600`) SHA-256 hash-chained `audit.jsonl` and Known-SSID Hardware Passports.
- `src/tui_watch.cpp` & `src/hud_server.cpp` — TrueColor ANSI terminal radar and `127.0.0.1`-only loopback Web HUD sharing the same SIL OFL typefaces (`Sofia Sans Extra Condensed`, `Hanken Grotesk`, `JetBrains Mono`) as DuckyGuard.

Docs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`siem/README.md`](siem/README.md), [`CHANGELOG.md`](CHANGELOG.md).

## Author and license

Steven Hainley, sh. industries. MIT License, see [`LICENSE`](LICENSE). Bundled font licenses: [`ui/fonts/`](ui/fonts/).
