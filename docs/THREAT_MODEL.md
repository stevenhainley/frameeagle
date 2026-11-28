# Threat Model

## What FrameEagle defends against

FrameEagle is designed for roaming laptops on untrusted Wi-Fi networks (coffee shops, hotels, airports, campus networks, conference networks) and shared USB-C / Thunderbolt docks.

| Attack vector | Mechanism | How FrameEagle catches it |
|---|---|---|
| **`TunnelVision` (`CVE-2024-3661`)** | Rogue DHCP server sends Option `121` or `249` routes `0.0.0.0/1` + `128.0.0.0/1` more specific than a VPN's `/0` default route, routing cleartext or wrapped traffic out the physical NIC while the VPN GUI stays green. | Dissects Option `121`/`249` on the wire (`libpcap`) AND inspects kernel routes (`PF_ROUTE` / `/proc/net/route`) for `/1`–`/3` prefixes bound to non-tunnel physical interfaces (`!utun*`, `!wg*`). |
| **`mitm6` IPv6 DNS takeover** | Attacker sends ICMPv6 Type `134` Router Advertisements with `M/O` flags and Option `25` (`RDNSS`) or DHCPv6 replies on an IPv4 network so dual-stack macOS/Linux prefers the attacker's IPv6 DNS server. | Dissects ICMPv6 Type `134` ND options and DHCPv6 Option `23` on the wire, flagging link-local/ULA `RDNSS` servers and pentest hardware OUIs. |
| **Transparent DNS hijack & SSL inspection** | Gateway NATs outbound UDP `:53` to a local resolver or intercepts `:443` with a corporate/rogue CA (`Fortinet`, `Zscaler`, `mitmproxy`). | Queries canary domains over raw UDP `:53` and compares against verified HTTPS RFC 8484 wire DoH to `9.9.9.9` and `1.1.1.1`; inspects live TLS X.509 issuer orgs and SPKI SHA-256 digests. |
| **Evil USB-C dock / `PoisonTap` / `WPAD`** | Malicious USB-C hub exposes a USB Ethernet NIC (`CDC-ECM` / `RNDIS`), offers a fast DHCP lease with Option `252` (`WPAD`), or poisons ARP (`0x0806`). | Tracks external USB NIC OUIs and locally-administered gadget MACs holding default routes, DHCP Option `252` URLs, ARP gateway MAC flips, and duplicate MACs in the kernel ARP cache. |
| **Known-SSID Evil Twin AP** | Attacker clones a home or office SSID (`Campus-WiFi`) on a Wi-Fi Pineapple or rogue AP. | Compares live Gateway MAC, IEEE OUI vendor, and TLS CA against SHA-256 pinned baselines in `~/.frameeagle/known_networks.json`. |

## Security invariants of FrameEagle itself

1. **Untrusted network bytes are adversarial.** Every frame dissector checks `caplen` before indexing, copies integers with byte shifts / `std::memcpy`, bounds DNS compression jumps (`<= 16`) with cycle tracking, and rejects zero-length TLV/ND options.
2. **Loopback-only HUD.** `frameeagle hud` binds strictly to `INADDR_LOOPBACK` (`127.0.0.1`), never `0.0.0.0`, and serves fixed routes with path-traversal-free font lookup.
3. **Private on-disk state.** `~/.frameeagle/` is created with mode `0700` and `audit.jsonl` / `known_networks.json` are written atomically with mode `0600`.
