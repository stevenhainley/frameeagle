# FrameEagle + DuckyGuard SIEM Pack (`siem/`)

Both **FrameEagle** (Wi-Fi / VPN / USB-NIC trust checker) and **DuckyGuard** (USB HID keystroke-injection blocker) emit **OCSF v1.3.0 Detection Findings (`class_uid: 2004`)** under `metadata.product.vendor_name = "sh. industries"` alongside SHA-256 hash-chained `audit.jsonl` logs.

## Included Detection Content

- `sigma/frameeagle_cve_2024_3661_tunnelvision.yml` — `CVE-2024-3661` (`TunnelVision`) DHCP Option 121/249 `/1` VPN bypass & kernel route hijack (`T1557.004`, `T1562.004`).
- `sigma/frameeagle_ipv6_mitm6_rdnss.yml` — Rogue ICMPv6 Type 134 Router Advertisement `RDNSS` (Option 25) & DHCPv6 DNS takeover (`T1557`, `T1584.002`).
- `sigma/frameeagle_split_truth_dns_tls_mitm.yml` — Split-Truth UDP `:53` vs Quad9/Cloudflare DoH divergence, SSL-inspection CA rewriting, and high-entropy DNS beacons (`T1557`, `T1553.004`, `T1071.004`).
- `sigma/duckyguard_frameeagle_physical_usb_nic_hid.yml` — Composite BadUSB correlation across `DuckyGuard` HID bursts and `FrameEagle` USB Ethernet / WPAD / ARP / Evil-Twin detections (`T1200`, `T1674`, `T1557.002`).
- `wazuh/local_rules.xml` & `wazuh/decoders.xml` — Drop-in Wazuh rules (`100610`–`100625`), including rule `100625` which correlates simultaneous `DuckyGuard` + `FrameEagle` alerts on the same Mac.

## Quick Local Ingestion Test

1. Export a deterministic OCSF v1.3.0 finding bundle from the `hostile_hotel_mitm.pcap` fixture:
   ```bash
   ./build/frameeagle pcap tests/fixtures/hostile_hotel_mitm.pcap --ocsf > /tmp/frameeagle-findings.json
   ```
2. On a Mac running the Wazuh agent, add the JSONL audit streams to `/Library/Ossec/etc/ossec.conf`:
   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>~/.frameeagle/audit.jsonl</location>
   </localfile>
   ```
3. Or start the local OpenSearch lab (`127.0.0.1` bound) and index OCSF findings directly:
   ```bash
   cd siem && docker compose up -d
   ```
