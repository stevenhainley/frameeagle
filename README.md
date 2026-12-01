<p align="center">
  <img src="assets/AppIcon-1024.png" alt="FrameEagle" width="120" />
</p>

<h1 align="center">FrameEagle</h1>

<p align="center"><strong>Is this Wi-Fi lying to you? Find out in one second.</strong></p>

<p align="center">
  <a href="https://github.com/stevenhainley/frameeagle/actions/workflows/ci.yml"><img src="https://github.com/stevenhainley/frameeagle/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license" /></a>
  <a href="https://github.com/stevenhainley/frameeagle/releases/latest"><img src="https://img.shields.io/github/v/release/stevenhainley/frameeagle" alt="Latest release" /></a>
</p>

FrameEagle is a free command-line tool and local web HUD for macOS (Linux builds from source) that gives the network you are on a trust score from 0 to 100 and explains each problem in one sentence. It runs locally, uploads nothing about you, and never changes your settings. It detects tampering; it does not block it.

## Try it in 30 seconds

```bash
brew install stevenhainley/tap/frameeagle
frameeagle test     # safe demo: replays a crafted attack capture, offline
frameeagle score    # scores the network you are on right now
```

`frameeagle test` never touches your real network. `frameeagle score` needs no sudo.

<!-- HERO VIDEO -->

<p align="center">
  <img src="docs/screens/overview-trusted.png" alt="Web HUD showing a clean network scored 98, Trusted" width="410" />
  <img src="docs/screens/overview-intercepted.png" alt="Web HUD during the safe test, scored 0, Intercepted" width="410" />
</p>

<sub>The intercepted screenshot predates a change: the safe test now scores 0, not 12.</sub>

## What it catches

- **A network that quietly routes your traffic around your VPN**, while the VPN app still says Connected (TunnelVision, CVE-2024-3661).
- **A device on the network trying to become your DNS server over IPv6** (mitm6, rogue IPv6 router advertisements).
- **DNS answers that don't match the truth**, checked against encrypted DNS from Quad9 and Cloudflare (DNS hijacking).
- **Someone decrypting and re-signing your HTTPS traffic** (TLS interception proxies such as Fortinet, Zscaler, mitmproxy).
- **Another device pretending to be your router**, or a USB network adapter taking over your connection (ARP spoofing, BadUSB / PoisonTap docks, WPAD proxy injection).
- **A network you trusted that now has different router hardware** (evil twin access points).

Sanitizer-tested (ASan + UBSan) · tamper-evident audit log · OCSF / Sigma / Wazuh export · [threat model](docs/THREAT_MODEL.md) · [documented limits](#limits)

## What it won't do

- **It won't block anything.** It warns you so you can disconnect. It never changes routes, firewall rules or interfaces.
- **It can't judge a hotel or airport sign-in page.** Before you click Accept, the network redirects you on purpose. Run it right after signing in.
- **It can't tell your employer from an attacker.** If your work laptop has a TLS inspection certificate (Zscaler, Fortinet, Netskope), FrameEagle will report it as an attack, because on the wire it looks the same.

## Tested on

- macOS 26.6.2 (build 25G83), Apple Silicon (arm64): full test suite and ASan/UBSan build pass.
- Linux: builds from source; less tested than macOS. The CI workflow builds and tests on ubuntu-latest.
- TODO(Steven): add results from real networks (home, campus, hotel/café) here.

---

## How it works

FrameEagle compares what the local network claims with what it can check independently: the kernel routing table and ARP cache, DNS answers from the local resolver against encrypted DNS-over-HTTPS (Quad9 and Cloudflare), and the TLS certificates it actually receives. With sudo (or on a .pcap file) it also reads raw DHCP, IPv6 router advertisement, ARP and DNS frames off the wire.

Each finding comes with one plain sentence, for example:

> DHCP Option 121 injected narrow route 0.0.0.0/1 via 192.168.42.207 to decloak VPN traffic while your VPN client still shows Connected.

There are **17 checks in 5 groups**. Nine run as a normal user; the other eight read raw frames and need sudo, `--pcap`, or a capture file. The built-in safe test trips 9 of the 17 checks across 4 of the 5 groups, which is why `frameeagle test` lists 9 findings.

- **VPN bypass (TunnelVision, CVE-2024-3661).** Parses DHCP Option 121 and 249 (RFC 3442 classless static routes) with libpcap, and reads the kernel routing table (macOS `sysctl` PF_ROUTE, Linux `/proc/net/route`) for narrow `/1` to `/3` routes that point out a physical interface while a `utun*` or `wg*` VPN tunnel is up. Routes that point into the tunnel are treated as normal.
- **IPv6 DNS takeover (mitm6).** Parses ICMPv6 type 134 router advertisements (including RFC 8106 option 25, RDNSS) and DHCPv6 replies on UDP 546/547, and flags link-local or ULA DNS servers being pushed onto an IPv4 network.
- **DNS and TLS cross-check ("split truth").** Resolves `apple.com`, `cloudflare.com` and `github.com` against the local UDP port 53 server and, in parallel, over RFC 8484 DoH to 9.9.9.9 and 1.1.1.1. It also reads the X.509 issuer and SPKI SHA-256 of live TLS connections to spot inspection proxies or untrusted CAs. On the wire, it also flags private IPs returned for those public domains and high-entropy DNS names that look like tunneling.
- **USB NIC, WPAD and ARP guard.** Looks at interfaces (`getifaddrs`), MAC vendor prefixes (OUIs), the ARP cache, DHCP Option 252 (WPAD proxy URLs) and ARP replies, to flag USB Ethernet gadgets holding the default route, proxy injection, and gateway MAC changes. A gateway whose MAC prefix belongs to pentest hardware (Hak5, Alfa) or single-board computers (Raspberry Pi, Espressif) is reported as a suspicious hint only: MAC prefixes are easy to spoof, and a Raspberry Pi can be a legitimate home router.
- **Network passports.** `frameeagle passport trust` pins a network's SSID, gateway IP, gateway MAC, MAC vendor and TLS issuer, with a SHA-256 fingerprint, in `~/.frameeagle/known_networks.json` (mode `0600` in a `0700` folder). If a pinned network later shows up with different router hardware, the score drops.
- **Works without sudo, goes further with it.** As a normal user, `frameeagle score` checks routes, ARP, USB NICs, DNS vs DoH and TLS, and tops out at 98. With sudo or `--pcap` it adds a short live libpcap capture and can reach 100.
- **Safe test.** `frameeagle test` (or Run Safe Test in the web HUD) replays a crafted 7-frame capture, `tests/fixtures/hostile_hotel_mitm.pcap`, through the same dissector. The fixture is generated by `src/pcap_generator.cpp`; it is not a recording of a real attack. It makes no network connections and doesn't touch your Wi-Fi.
- **DuckyGuard link.** If [DuckyGuard](https://github.com/stevenhainley/duckyguard) is installed (`~/Library/Application Support/DuckyGuard`), FrameEagle reads its incidents, read-only, to line up USB keystroke-injection alerts with USB network hijacks.
- **Audit log and SIEM export.** Every audit event is appended to a SHA-256 hash chain in `~/.frameeagle/audit.jsonl`; `frameeagle audit --verify` checks it. Findings export as OCSF v1.3.0 Detection Findings (class_uid 2004), with Sigma and Wazuh rules in [siem/](siem/README.md).

## How the score works

The score is a heuristic, not a calibrated probability. The weights below are hand-picked, and the numbers come straight from the source code.

1. Start at **100** if a live wire capture ran (sudo, `--pcap`, or `frameeagle pcap <file>`), otherwise **98**. Without sudo the best possible score is 98.
2. Group findings into the 5 groups. For each group, subtract only its **single biggest** penalty, so ten DNS findings don't count ten times.
3. Clamp to 0..100. **85 and up = TRUSTED, 50-84 = GUARDED, below 50 = INTERCEPTED.** `frameeagle score` exits with code 2 when the result is INTERCEPTED.

Two special cases in `src/scorer.cpp`:

- If there are no findings, encrypted DNS is unreachable and there is no gateway (offline, or a captive portal before sign-in), the score is set to **75 · GUARDED**.
- The safe test shows whatever the formula computes: its replay hits 4 groups, which clamps to **0 · INTERCEPTED**. There is no hard-coded score.

| Group | Check | Needs wire capture | Penalty |
|---|---|---|---|
| VPN bypass | Kernel has a narrow `/1`-`/3` route on a physical interface, VPN up | no | -45 |
| VPN bypass | Same, no VPN up | no | -30 |
| VPN bypass | DHCP Option 121/249 pushes a `/1`-`/4` route | yes | -45 |
| IPv6 DNS | Router advertisement pushes a DNS server (RDNSS) that is link-local/ULA, or comes from pentest hardware, or sets the managed flag | yes | -30 |
| IPv6 DNS | DHCPv6 reply assigns an IPv6 DNS server (counted only if no RA finding) | yes | -28 |
| DNS and TLS | TLS issuer is a known inspection proxy or an untrusted CA, and the system does not trust the chain | no | -45 |
| DNS and TLS | Known inspection proxy whose CA the system does trust (e.g. employer-installed) | no | -30 |
| DNS and TLS | Local DNS returns a private/bogon IP for a canary domain | no | -40 |
| DNS and TLS | Local DNS says NXDOMAIN, or its answer is outside the DoH answer's /16 and the domain's known network | no | -25 |
| DNS and TLS | DNS reply on the wire gives a private IP for a public domain | yes | -35 |
| DNS and TLS | High-entropy DNS query name (possible tunneling) | yes | -15 |
| USB NIC / ARP | Gateway MAC shared with another host in the ARP cache | no | -40 |
| USB NIC / ARP | Gateway MAC prefix matches pentest/SBC hardware (hint only) | no | -35 |
| USB NIC / ARP | USB Ethernet gadget holds the primary default route | no | -30 |
| USB NIC / ARP | Gateway IP claimed by two MACs in ARP traffic | yes | -35 |
| USB NIC / ARP | Another IP claimed by two MACs in ARP traffic | yes | -25 |
| USB NIC / ARP | Ethernet source MAC doesn't match the ARP sender | yes | -25 |
| USB NIC / ARP | DHCP Option 252 pushes a WPAD proxy URL | yes | -25 |
| Passport | Pinned network's gateway MAC changed | no | -45 |
| Passport | Pinned network's TLS issuer changed to an inspection proxy | no | -30 |

Some checks have two penalty levels, which is why the table has 20 rows for 17 checks.

<a id="limits"></a>
## Limits

Read this before relying on it.

- **It detects; it does not block or rewrite routes.** Unlike DuckyGuard (which drops keystrokes inside a macOS CGEvent tap), FrameEagle only observes. It never kills interfaces, flushes routes or changes firewall rules (pf / nftables), because doing that automatically on a captive portal or corporate VPN can leave the machine offline.
- **Captive portals.** Before you accept a hotel or airport sign-in page, the network redirects traffic on purpose. Scores taken before sign-in are not meaningful; run it again after.
- **Without sudo, some frames are not seen live.** Unprivileged `frameeagle score` checks the routing table, ARP cache, interfaces, DNS vs DoH and live TLS certificates. To read raw DHCP Option 121 offers or IPv6 router advertisements before the OS acts on them, run with sudo or audit a capture with `frameeagle pcap <file.pcap>`.
- **macOS hides Wi-Fi names from command-line tools.** On macOS 14 and newer, Location Services shows the SSID as `<redacted>` to unentitled CLI binaries. When that happens, `frameeagle passport trust` keys the passport by `gw:<gateway_ip>` plus gateway MAC, vendor and TLS issuer. Two different networks that both use `192.168.1.1` will collide under that key unless you name them.
- **Employer TLS inspection looks like an attack.** If your employer installed a Fortinet, Zscaler, Netskope or Palo Alto root CA on your laptop, FrameEagle will lower the score and say HTTPS is being decrypted and re-signed, because it is. Local HTTPS filters (AdGuard, Kaspersky) and debugging proxies (Burp, Charles, Fiddler) trigger it too.
- **MAC vendor checks are hints.** OUIs can be spoofed in either direction: an attacker can use a router's prefix, and a legitimate Raspberry Pi router will be flagged.
- **A passive tap upstream of your router leaves no trace.** Fiber taps, ISP mirror ports or lawful-intercept mirrors that don't change ARP, DHCP, DNS, routes or certificates can't be seen from a laptop.
- **Checks make outbound requests when you run them.** `frameeagle score`, `watch` and `hud` send DNS queries to your local resolver, DoH queries to 9.9.9.9 and 1.1.1.1, and TLS handshakes to `apple.com`, `cloudflare.com` and `github.com`. `frameeagle pcap` and `frameeagle test` make no network connections.
- **Linux builds from source and is less tested than macOS.** There is no Linux package.

## Build and run from source

Requirements: a C++20 compiler (clang 15+ or g++ 12+), CMake 3.20+, libpcap, libcurl, and optionally OpenSSL (`brew install cmake openssl@3` on macOS; `apt install cmake libpcap-dev libcurl4-openssl-dev libssl-dev` on Ubuntu/Debian).

```bash
git clone https://github.com/stevenhainley/frameeagle.git && cd frameeagle
make release                                  # builds ./build/frameeagle
make test                                     # release build + test suite

./build/frameeagle score                      # score the current network, no sudo needed
./build/frameeagle test                       # safe replay of the crafted fixture: 98 -> 0
./build/frameeagle watch                      # live terminal view
./build/frameeagle hud --open                 # local web HUD at http://127.0.0.1:7684
./build/frameeagle pcap tests/fixtures/hostile_hotel_mitm.pcap --ocsf
./build/frameeagle passport trust             # pin the current gateway MAC/OUI + TLS issuer
./build/frameeagle audit --verify             # verify the hash chain in ~/.frameeagle

make sanitize                                 # ASan + UBSan build and test suite
```

## Memory safety and boundary tests

Packet parsers written in C and C++ are a common source of memory bugs, and on hostile Wi-Fi the attacker writes the packets. Every wire parser in `src/pcap_dissector.cpp` is bounds-checked against `caplen` before reading a byte, uses `std::memcpy` / explicit byte shifts (zero unaligned struct casts), caps DNS `0xC0` compression-pointer hops with cycle tracking, and rejects zero-length ICMPv6 ND options.

| verification | result |
|---|---|
| Truncated `caplen` sweep (`0..140` bytes across Ethernet, QinQ VLAN, ARP, IPv4, DHCP, IPv6, ICMPv6 RA, DNS) under `ASan + UBSan` | 0 out-of-bounds reads, 0 undefined behavior |
| `CVE-2024-3661` Option 121/249 malformed masks (`> 32`), truncated gateways, and 0-length DHCP options | Rejected cleanly |
| DNS `0xC0` self-pointer (`0xC0 0x0C`) and mutual pointer cycle (`A <-> B`) payloads | Rejected in `<= 2` hops |
| ICMPv6 Type 134 Router Advertisement `nd_len_units == 0` infinite-loop payload | Rejected cleanly |
| `audit.jsonl` single-byte edit detection (`frameeagle audit --verify`) | Caught at exact tampered sequence number |

## How it is built

C++20, built with `-Wall -Wextra -Wpedantic -Werror`. It links libpcap, libcurl and (optionally) OpenSSL; there are no other dependencies.
- `src/pcap_dissector.cpp` — `libpcap` offline/live frame capture and L2–L7 wire parsers (ARP, IPv4, DHCPv4 Option 121/249/252/114, IPv6, ICMPv6 Type 134 RA + Option 25 `RDNSS`, DHCPv6, RFC 1035 DNS wire format + Shannon entropy).
- `src/route_guard.cpp` — BSD `sysctl(CTL_NET, PF_ROUTE)` routing & ARP table inspection on macOS, `/proc/net/route` & `/proc/net/arp` on Linux, `getifaddrs` USB-NIC classifier.
- `src/split_truth.cpp` — Parallel `std::async` raw UDP `:53` wire resolver vs `libcurl` RFC 8484 DoH (`9.9.9.9` & `1.1.1.1`) + OpenSSL X.509 SPKI SHA-256 examiner.
- `src/audit.cpp` & `src/passport.cpp` — Owner-only (`0700`/`0600`) SHA-256 hash-chained `audit.jsonl` and known-network fingerprints ("passports").
- `src/tui_watch.cpp` & `src/hud_server.cpp` — 24-bit color terminal view and a web HUD bound to 127.0.0.1 only, using the same SIL OFL fonts as DuckyGuard (Sofia Sans Extra Condensed, Hanken Grotesk, JetBrains Mono).

Docs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`siem/README.md`](siem/README.md), [`CHANGELOG.md`](CHANGELOG.md).

## Author and license

Steven Hainley, sh. industries. MIT License, see [`LICENSE`](LICENSE). Bundled font licenses: [`ui/fonts/`](ui/fonts/).
