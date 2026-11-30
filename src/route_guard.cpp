#include "frameeagle/route_guard.hpp"
#include "frameeagle/oui.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <set>
#include <sstream>
#include <sys/socket.h>

#if defined(__APPLE__)
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/route.h>
#include <netinet/if_ether.h>
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <linux/if_packet.h>
#endif

namespace frameeagle {

namespace {

bool is_tunnel_iface_name(const std::string& name) {
  return name.rfind("utun", 0) == 0 ||
         name.rfind("tun", 0) == 0 ||
         name.rfind("tap", 0) == 0 ||
         name.rfind("wg", 0) == 0 ||
         name.rfind("ipsec", 0) == 0 ||
         name.rfind("ppp", 0) == 0 ||
         name.rfind("tailscale", 0) == 0;
}

uint8_t mask_to_prefix_len(uint32_t mask_be) {
  uint32_t h = ntohl(mask_be);
  uint8_t bits = 0;
  while ((h & 0x80000000u) != 0) {
    ++bits;
    h <<= 1u;
  }
  return bits;
}

#if defined(__APPLE__)
size_t roundup_sa(size_t len) {
  return (len > 0) ? (1u + ((len - 1u) | (sizeof(uint32_t) - 1u))) : sizeof(uint32_t);
}
#endif

std::string trim_ws(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
    s.pop_back();
  }
  size_t i = 0;
  while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
  return s.substr(i);
}

} // namespace

std::vector<InterfaceInfo> RouteGuard::enumerate_interfaces() {
  std::map<std::string, InterfaceInfo> by_name;
  ifaddrs* ifap = nullptr;
  if (::getifaddrs(&ifap) != 0 || !ifap) {
    return {};
  }

  for (ifaddrs* ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
    if (!ifa->ifa_name) continue;
    std::string name(ifa->ifa_name);
    auto& info = by_name[name];
    info.name = name;
    info.is_up = (ifa->ifa_flags & IFF_UP) != 0;
    info.is_running = (ifa->ifa_flags & IFF_RUNNING) != 0;
    info.is_loopback = (ifa->ifa_flags & IFF_LOOPBACK) != 0;
    info.is_tunnel = is_tunnel_iface_name(name);

    if (!ifa->ifa_addr) continue;
    int fam = ifa->ifa_addr->sa_family;

    if (fam == AF_INET) {
      const auto* sin = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
      char buf[INET_ADDRSTRLEN] = {};
      if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
        info.ipv4 = buf;
      }
      if (ifa->ifa_netmask) {
        const auto* nm = reinterpret_cast<const sockaddr_in*>(ifa->ifa_netmask);
        char nmbuf[INET_ADDRSTRLEN] = {};
        if (::inet_ntop(AF_INET, &nm->sin_addr, nmbuf, sizeof(nmbuf))) {
          info.netmask = nmbuf;
        }
      }
    } else if (fam == AF_INET6) {
      const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ifa->ifa_addr);
      char buf[INET6_ADDRSTRLEN] = {};
      if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
        if (info.ipv6.empty()) info.ipv6 = buf;
      }
    }
#if defined(__APPLE__)
    else if (fam == AF_LINK) {
      const auto* sdl = reinterpret_cast<const sockaddr_dl*>(ifa->ifa_addr);
      if (sdl->sdl_alen == 6) {
        const auto* mac_ptr = reinterpret_cast<const uint8_t*>(LLADDR(sdl));
        bool non_zero = false;
        for (int i = 0; i < 6; ++i) {
          if (mac_ptr[i] != 0) non_zero = true;
        }
        if (non_zero) {
          auto vi = lookup_mac_vendor(format_mac_bytes(mac_ptr));
          info.mac = vi.normalized_mac;
          info.vendor = vi.vendor;
          info.locally_administered_mac = vi.locally_administered;
          if (vi.usb_nic_vendor || vi.offensive_gadget_oui) {
            info.is_likely_usb_ethernet = true;
          }
        }
      }
    }
#elif defined(__linux__)
    else if (fam == AF_PACKET) {
      const auto* sll = reinterpret_cast<const sockaddr_ll*>(ifa->ifa_addr);
      if (sll->sll_halen == 6) {
        bool non_zero = false;
        for (int i = 0; i < 6; ++i) {
          if (sll->sll_addr[i] != 0) non_zero = true;
        }
        if (non_zero) {
          auto vi = lookup_mac_vendor(format_mac_bytes(sll->sll_addr));
          info.mac = vi.normalized_mac;
          info.vendor = vi.vendor;
          info.locally_administered_mac = vi.locally_administered;
          if (vi.usb_nic_vendor || vi.offensive_gadget_oui) {
            info.is_likely_usb_ethernet = true;
          }
        }
      }
    }
#endif
  }

  ::freeifaddrs(ifap);

  std::vector<InterfaceInfo> out;
  out.reserve(by_name.size());
  for (auto& [k, v] : by_name) {
    // Secondary active external Ethernet on macOS (en1..en19 with IPv4) or Linux usb*/eth*
    if (!v.ipv4.empty() && !v.is_loopback && !v.is_tunnel) {
      if (v.name.rfind("usb", 0) == 0 || v.name.rfind("enx", 0) == 0) {
        v.is_likely_usb_ethernet = true;
      } else if (v.name.rfind("en", 0) == 0 && v.name != "en0" && v.locally_administered_mac) {
        v.is_likely_usb_ethernet = true;
      }
    }
    out.push_back(std::move(v));
  }
  return out;
}

std::vector<KernelRouteEntry> RouteGuard::query_kernel_routes() {
  std::vector<KernelRouteEntry> routes;

#if defined(__APPLE__)
  int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
  size_t needed = 0;
  if (::sysctl(mib, 6, nullptr, &needed, nullptr, 0) < 0 || needed == 0) {
    return routes;
  }
  std::vector<uint8_t> buf(needed + 1024);
  size_t actual = buf.size();
  if (::sysctl(mib, 6, buf.data(), &actual, nullptr, 0) < 0) {
    return routes;
  }

  size_t pos = 0;
  while (pos + sizeof(rt_msghdr) <= actual) {
    rt_msghdr rtm{};
    std::memcpy(&rtm, &buf[pos], sizeof(rtm));
    if (rtm.rtm_msglen == 0 || pos + rtm.rtm_msglen > actual) {
      break;
    }

    if ((rtm.rtm_flags & RTF_UP) != 0) {
      size_t sa_pos = pos + sizeof(rt_msghdr);
      size_t msg_end = pos + rtm.rtm_msglen;

      std::string dst_str;
      std::string gw_str;
      std::string mask_str = "255.255.255.255";
      uint8_t prefix_len = 32;
      bool has_dst = false;

      for (int i = 0; i < RTAX_MAX && sa_pos + 2 <= msg_end; ++i) {
        if ((rtm.rtm_addrs & (1 << i)) == 0) continue;
        uint8_t sa_len = buf[sa_pos];
        uint8_t sa_fam = buf[sa_pos + 1];
        size_t step = roundup_sa(sa_len);
        if (sa_pos + sa_len > msg_end) break;

        if (i == RTAX_DST && sa_fam == AF_INET && sa_len >= sizeof(sockaddr_in)) {
          sockaddr_in sin{};
          std::memcpy(&sin, &buf[sa_pos], sizeof(sin));
          char ipb[INET_ADDRSTRLEN] = {};
          ::inet_ntop(AF_INET, &sin.sin_addr, ipb, sizeof(ipb));
          dst_str = ipb;
          has_dst = true;
        } else if (i == RTAX_GATEWAY) {
          if (sa_fam == AF_INET && sa_len >= sizeof(sockaddr_in)) {
            sockaddr_in sin{};
            std::memcpy(&sin, &buf[sa_pos], sizeof(sin));
            char ipb[INET_ADDRSTRLEN] = {};
            ::inet_ntop(AF_INET, &sin.sin_addr, ipb, sizeof(ipb));
            gw_str = ipb;
          } else if (sa_fam == AF_LINK) {
            gw_str = "link";
          }
        } else if (i == RTAX_NETMASK) {
          if (sa_len == 0) {
            prefix_len = 0;
            mask_str = "0.0.0.0";
          } else if (sa_len >= 5) {
            uint8_t mask_bytes[4] = {0, 0, 0, 0};
            size_t off = offsetof(sockaddr_in, sin_addr);
            for (size_t b = 0; b < 4 && off + b < sa_len; ++b) {
              mask_bytes[b] = buf[sa_pos + off + b];
            }
            uint32_t m_be = 0;
            std::memcpy(&m_be, mask_bytes, 4);
            prefix_len = mask_to_prefix_len(m_be);
            char mb[INET_ADDRSTRLEN] = {};
            ::inet_ntop(AF_INET, mask_bytes, mb, sizeof(mb));
            mask_str = mb;
          }
        }
        sa_pos += step;
      }

      if ((rtm.rtm_flags & RTF_HOST) == 0 && (rtm.rtm_addrs & RTA_NETMASK) == 0) {
        prefix_len = 0;
        mask_str = "0.0.0.0";
      }

      if (has_dst) {
        char ifname[IF_NAMESIZE] = {};
        ::if_indextoname(rtm.rtm_index, ifname);
        KernelRouteEntry entry;
        entry.destination = dst_str;
        entry.netmask = mask_str;
        entry.prefix_len = prefix_len;
        entry.gateway = gw_str;
        entry.interface_name = ifname;
        entry.is_tunnel = is_tunnel_iface_name(entry.interface_name);
        entry.is_default = (dst_str == "0.0.0.0" && prefix_len == 0);
        entry.is_narrow_vpn_override =
            (prefix_len >= 1 && prefix_len <= 3 &&
             (dst_str == "0.0.0.0" || dst_str == "128.0.0.0" || dst_str == "64.0.0.0" || dst_str == "192.0.0.0"));
        routes.push_back(std::move(entry));
      }
    }

    pos += rtm.rtm_msglen;
  }
#elif defined(__linux__)
  std::ifstream in("/proc/net/route");
  std::string line;
  bool header = true;
  while (std::getline(in, line)) {
    if (header) {
      header = false;
      continue;
    }
    std::istringstream iss(line);
    std::string iface, dst_hex, gw_hex, flags_hex, ref, use, metric, mask_hex;
    if (!(iss >> iface >> dst_hex >> gw_hex >> flags_hex >> ref >> use >> metric >> mask_hex)) {
      continue;
    }
    uint32_t dst_raw = static_cast<uint32_t>(std::strtoul(dst_hex.c_str(), nullptr, 16));
    uint32_t gw_raw = static_cast<uint32_t>(std::strtoul(gw_hex.c_str(), nullptr, 16));
    uint32_t mask_raw = static_cast<uint32_t>(std::strtoul(mask_hex.c_str(), nullptr, 16));

    char dbuf[INET_ADDRSTRLEN] = {};
    char gbuf[INET_ADDRSTRLEN] = {};
    char mbuf[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &dst_raw, dbuf, sizeof(dbuf));
    ::inet_ntop(AF_INET, &gw_raw, gbuf, sizeof(gbuf));
    ::inet_ntop(AF_INET, &mask_raw, mbuf, sizeof(mbuf));

    KernelRouteEntry entry;
    entry.destination = dbuf;
    entry.gateway = gbuf;
    entry.netmask = mbuf;
    entry.prefix_len = mask_to_prefix_len(mask_raw);
    entry.interface_name = iface;
    entry.is_tunnel = is_tunnel_iface_name(iface);
    entry.is_default = (entry.destination == "0.0.0.0" && entry.prefix_len == 0);
    entry.is_narrow_vpn_override =
        (entry.prefix_len >= 1 && entry.prefix_len <= 3 &&
         (entry.destination == "0.0.0.0" || entry.destination == "128.0.0.0"));
    routes.push_back(std::move(entry));
  }
#endif

  return routes;
}

std::map<std::string, std::string> RouteGuard::query_arp_table() {
  std::map<std::string, std::string> arp_map;

#if defined(__APPLE__)
  int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO};
  size_t needed = 0;
  if (::sysctl(mib, 6, nullptr, &needed, nullptr, 0) < 0 || needed == 0) {
    return arp_map;
  }
  std::vector<uint8_t> buf(needed + 512);
  size_t actual = buf.size();
  if (::sysctl(mib, 6, buf.data(), &actual, nullptr, 0) < 0) {
    return arp_map;
  }

  size_t pos = 0;
  while (pos + sizeof(rt_msghdr) <= actual) {
    rt_msghdr rtm{};
    std::memcpy(&rtm, &buf[pos], sizeof(rtm));
    if (rtm.rtm_msglen == 0 || pos + rtm.rtm_msglen > actual) break;

    size_t sa_pos = pos + sizeof(rt_msghdr);
    size_t msg_end = pos + rtm.rtm_msglen;
    if (sa_pos + sizeof(sockaddr_inarp) <= msg_end) {
      sockaddr_inarp sin{};
      std::memcpy(&sin, &buf[sa_pos], sizeof(sin));
      sa_pos += roundup_sa(sin.sin_len);
      if (sin.sin_family == AF_INET && sa_pos + sizeof(sockaddr_dl) <= msg_end) {
        sockaddr_dl sdl{};
        std::memcpy(&sdl, &buf[sa_pos], std::min<size_t>(sizeof(sdl), msg_end - sa_pos));
        if (sdl.sdl_family == AF_LINK && sdl.sdl_alen == 6 &&
            sa_pos + sdl.sdl_nlen + offsetof(sockaddr_dl, sdl_data) + 6 <= msg_end) {
          const uint8_t* mac_ptr = &buf[sa_pos + offsetof(sockaddr_dl, sdl_data) + sdl.sdl_nlen];
          char ipb[INET_ADDRSTRLEN] = {};
          ::inet_ntop(AF_INET, &sin.sin_addr, ipb, sizeof(ipb));
          std::string mac = format_mac_bytes(mac_ptr);
          if (mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff") {
            arp_map[ipb] = mac;
          }
        }
      }
    }
    pos += rtm.rtm_msglen;
  }
#elif defined(__linux__)
  std::ifstream in("/proc/net/arp");
  std::string line;
  bool header = true;
  while (std::getline(in, line)) {
    if (header) {
      header = false;
      continue;
    }
    std::istringstream iss(line);
    std::string ip, hw_type, flags, mac;
    if (iss >> ip >> hw_type >> flags >> mac) {
      auto vi = lookup_mac_vendor(mac);
      if (vi.normalized_mac != "00:00:00:00:00:00" && vi.normalized_mac != "ff:ff:ff:ff:ff:ff") {
        arp_map[ip] = vi.normalized_mac;
      }
    }
  }
#endif

  return arp_map;
}

std::vector<std::string> RouteGuard::read_system_dns_servers(std::vector<std::string>* ipv6_out) {
  std::vector<std::string> v4;
  std::vector<std::string> v6;

  auto add_unique = [](std::vector<std::string>& vec, const std::string& s) {
    if (!s.empty() && std::find(vec.begin(), vec.end(), s) == vec.end()) {
      vec.push_back(s);
    }
  };

  std::ifstream in("/etc/resolv.conf");
  std::string line;
  while (std::getline(in, line)) {
    std::string t = trim_ws(line);
    if (t.empty() || t[0] == '#') continue;
    if (t.rfind("nameserver", 0) == 0) {
      std::istringstream iss(t.substr(10));
      std::string srv;
      if (iss >> srv) {
        // Strip interface scope if present (e.g. fe80::1%en0)
        auto pct = srv.find('%');
        std::string clean = (pct == std::string::npos) ? srv : srv.substr(0, pct);
        if (clean.find(':') != std::string::npos) {
          add_unique(v6, clean);
        } else {
          add_unique(v4, clean);
        }
      }
    }
  }

#if defined(__APPLE__)
  if (v4.empty()) {
    FILE* fp = ::popen("/usr/sbin/scutil --dns 2>/dev/null", "r");
    if (fp) {
      char buf[256];
      while (std::fgets(buf, sizeof(buf), fp)) {
        std::string s = trim_ws(buf);
        auto pos = s.find("nameserver[");
        if (pos != std::string::npos) {
          auto colon = s.find(':', pos);
          if (colon != std::string::npos) {
            std::string ip = trim_ws(s.substr(colon + 1));
            auto pct = ip.find('%');
            std::string clean = (pct == std::string::npos) ? ip : ip.substr(0, pct);
            if (clean.find(':') != std::string::npos) {
              add_unique(v6, clean);
            } else {
              add_unique(v4, clean);
            }
          }
        }
      }
      ::pclose(fp);
    }
  }
#endif

  if (ipv6_out) *ipv6_out = v6;
  return v4;
}

void RouteGuard::populate_wifi_identity(NetworkSnapshot& snap) {
#if defined(__APPLE__)
  std::string iface = snap.primary_iface.empty() ? "en0" : snap.primary_iface;
  // Safe validation of iface characters before invoking ipconfig
  for (char c : iface) {
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
      return;
    }
  }
  std::string cmd = "/usr/sbin/ipconfig getsummary " + iface + " 2>/dev/null";
  FILE* fp = ::popen(cmd.c_str(), "r");
  if (!fp) return;
  char buf[256];
  while (std::fgets(buf, sizeof(buf), fp)) {
    std::string line = trim_ws(buf);
    if (line.rfind("SSID : ", 0) == 0) {
      std::string val = trim_ws(line.substr(7));
      if (val == "<redacted>") {
        snap.ssid_redacted = true;
        snap.ssid = "Wi-Fi (" + iface + ")";
      } else if (!val.empty()) {
        snap.ssid = val;
      }
    } else if (line.rfind("BSSID : ", 0) == 0) {
      std::string val = trim_ws(line.substr(8));
      if (val != "<redacted>" && !val.empty()) {
        snap.bssid = lookup_mac_vendor(val).normalized_mac;
      }
    }
  }
  ::pclose(fp);
#else
  (void)snap;
#endif
}

NetworkSnapshot RouteGuard::collect_system_snapshot() {
  NetworkSnapshot snap;
  snap.interfaces = enumerate_interfaces();
  snap.routes = query_kernel_routes();
  snap.local_dns_servers = read_system_dns_servers(&snap.ipv6_dns_servers);

  // Detect active VPN tunnels (tunnel iface with an IPv4 address OR a default/split route)
  std::set<std::string> vpn_set;
  for (const auto& iface : snap.interfaces) {
    if (iface.is_tunnel && iface.is_up && !iface.ipv4.empty()) {
      vpn_set.insert(iface.name);
    }
  }
  for (const auto& rt : snap.routes) {
    if (rt.is_tunnel && (rt.is_default || rt.is_narrow_vpn_override)) {
      vpn_set.insert(rt.interface_name);
    }
  }
  snap.vpn_ifaces.assign(vpn_set.begin(), vpn_set.end());
  snap.vpn_active = !snap.vpn_ifaces.empty();

  // Pick primary physical default gateway
  for (const auto& rt : snap.routes) {
    if (rt.is_default && !rt.is_tunnel && !rt.gateway.empty() && rt.gateway != "link") {
      snap.gateway_ip = rt.gateway;
      snap.primary_iface = rt.interface_name;
      break;
    }
  }
  // Fallback if VPN replaced 0.0.0.0/0
  if (snap.gateway_ip.empty()) {
    for (const auto& rt : snap.routes) {
      if (rt.is_default && !rt.gateway.empty() && rt.gateway != "link") {
        snap.gateway_ip = rt.gateway;
        if (snap.primary_iface.empty()) snap.primary_iface = rt.interface_name;
        break;
      }
    }
  }
  if (snap.primary_iface.empty()) {
    for (const auto& iface : snap.interfaces) {
      if (!iface.is_loopback && !iface.is_tunnel && iface.is_up && !iface.ipv4.empty()) {
        snap.primary_iface = iface.name;
        break;
      }
    }
  }

  auto arp_table = query_arp_table();
  if (!snap.gateway_ip.empty()) {
    auto it = arp_table.find(snap.gateway_ip);
    if (it != arp_table.end()) {
      auto vi = lookup_mac_vendor(it->second);
      snap.gateway_mac = vi.normalized_mac;
      snap.gateway_vendor = vi.vendor;
    }
  }

  populate_wifi_identity(snap);
  if (snap.ssid.empty()) {
    snap.ssid = snap.primary_iface.empty() ? "Local Network" : ("Interface " + snap.primary_iface);
  }
  return snap;
}

std::vector<Finding> RouteGuard::evaluate_snapshot_findings(
    const NetworkSnapshot& snap,
    const std::map<std::string, std::string>& arp_table) {
  std::vector<Finding> findings;

  // 1. Live Kernel Route CVE-2024-3661 TunnelVision check:
  // Flag narrow /1../3 routes pointing out a NON-TUNNEL physical interface!
  for (const auto& rt : snap.routes) {
    if (rt.is_narrow_vpn_override && !rt.is_tunnel) {
      Finding f;
      f.id = "FE-KERNEL-CVE-2024-3661";
      f.rule_id = "kernel_route_cve_2024_3661_vpn_bypass";
      f.detector = "tunnelvision";
      f.severity = snap.vpn_active ? Severity::Critical : Severity::High;
      f.score_delta = snap.vpn_active ? -45 : -30;
      f.title = "Kernel routing table has narrow /" + std::to_string(rt.prefix_len) +
                " route on physical NIC (CVE-2024-3661)";
      f.claimed = snap.vpn_active
                      ? "All non-local IPv4 traffic routed inside active VPN tunnel (" + snap.vpn_ifaces.front() + ")"
                      : "Standard /0 default gateway without narrow split-horizon overrides";
      f.observed = "Kernel route " + rt.destination + "/" + std::to_string(rt.prefix_len) +
                   " -> " + rt.gateway + " on physical interface " + rt.interface_name;
      f.summary = "Kernel route " + rt.destination + "/" + std::to_string(rt.prefix_len) +
                  " sends traffic out physical interface " + rt.interface_name + " via " + rt.gateway +
                  (snap.vpn_active ? ", bypassing your active VPN tunnel." : " (TunnelVision route pattern).");
      f.mitre = {{"T1557.004", "Adversary-in-the-Middle: DHCP Spoofing"}};
      f.evidence["route"] = rt.destination + "/" + std::to_string(rt.prefix_len);
      f.evidence["gateway"] = rt.gateway;
      f.evidence["interface"] = rt.interface_name;
      f.evidence["vpn_active"] = snap.vpn_active ? "true" : "false";
      findings.push_back(std::move(f));
      break;
    }
  }

  // 2. BadUSB Ethernet / Evil-Dock Default Route Hijack
  for (const auto& iface : snap.interfaces) {
    if (iface.is_up && iface.is_likely_usb_ethernet && iface.name == snap.primary_iface) {
      auto vi = lookup_mac_vendor(iface.mac);
      if (vi.offensive_gadget_oui || iface.locally_administered_mac) {
        Finding f;
        f.id = "FE-USB-NIC-HIJACK";
        f.rule_id = "usb_ethernet_gadget_default_route";
        f.detector = "usb_nic_guard";
        f.severity = Severity::High;
        f.score_delta = -30;
        f.title = "External USB/Gadget Ethernet adapter holds primary default route";
        f.claimed = "Primary default route on trusted Wi-Fi or known dock hardware";
        f.observed = "Interface " + iface.name + " (" + iface.mac + ", " + iface.vendor +
                     ") holds primary route to " + snap.gateway_ip;
        f.summary = "USB Ethernet interface " + iface.name + " (" + iface.vendor +
                    ") took over the primary default route (PoisonTap / Evil-Dock behavior).";
        f.mitre = {{"T1200", "Hardware Additions"},
                   {"T1557", "Adversary-in-the-Middle"}};
        f.evidence["interface"] = iface.name;
        f.evidence["mac"] = iface.mac;
        f.evidence["vendor"] = iface.vendor;
        f.evidence["gateway_ip"] = snap.gateway_ip;
        findings.push_back(std::move(f));
      }
    }
  }

  // 3. Live ARP Cache Poisoning (Gateway MAC shared with another LAN IP!)
  if (!snap.gateway_ip.empty() && !snap.gateway_mac.empty()) {
    std::vector<std::string> colliding_ips;
    for (const auto& [ip, mac] : arp_table) {
      if (ip != snap.gateway_ip && lookup_mac_vendor(mac).normalized_mac == snap.gateway_mac) {
        colliding_ips.push_back(ip);
      }
    }
    if (!colliding_ips.empty()) {
      Finding f;
      f.id = "FE-ARP-CACHE-COLLISION";
      f.rule_id = "arp_cache_gateway_mac_duplicate";
      f.detector = "usb_nic_guard";
      f.severity = Severity::Critical;
      f.score_delta = -40;
      f.title = "Gateway MAC address is duplicated across another LAN host in ARP cache";
      f.claimed = "Gateway " + snap.gateway_ip + " has a unique router hardware MAC";
      f.observed = "MAC " + snap.gateway_mac + " is bound to both gateway " + snap.gateway_ip +
                   " and host " + colliding_ips.front();
      f.summary = "ARP cache binds gateway " + snap.gateway_ip + " and LAN host " +
                  colliding_ips.front() + " to the same MAC " + snap.gateway_mac + " (active ARP spoofing).";
      f.mitre = {{"T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning"}};
      f.evidence["gateway_ip"] = snap.gateway_ip;
      f.evidence["gateway_mac"] = snap.gateway_mac;
      f.evidence["colliding_host_ip"] = colliding_ips.front();
      findings.push_back(std::move(f));
    }

    auto gw_vi = lookup_mac_vendor(snap.gateway_mac);
    if (gw_vi.offensive_gadget_oui) {
      Finding f;
      f.id = "FE-GATEWAY-GADGET-OUI";
      f.rule_id = "gateway_offensive_hardware_oui";
      f.detector = "usb_nic_guard";
      f.severity = Severity::High;
      f.score_delta = -35;
      f.title = "Gateway MAC prefix matches pentest hardware (suspicious hint, OUIs can be spoofed)";
      f.claimed = "Commercial Wi-Fi AP or router hardware OUI";
      f.observed = "Gateway " + snap.gateway_ip + " uses MAC " + snap.gateway_mac + " (" + gw_vi.vendor + ")";
      f.summary = "Gateway " + snap.gateway_ip + " has MAC prefix " + gw_vi.oui_prefix +
                  ", registered to " + gw_vi.vendor +
                  ". This is a hint, not proof: MAC prefixes are easy to spoof.";
      f.mitre = {{"T1557.004", "Adversary-in-the-Middle: Evil Twin"}};
      f.evidence["gateway_ip"] = snap.gateway_ip;
      f.evidence["gateway_mac"] = snap.gateway_mac;
      f.evidence["vendor"] = gw_vi.vendor;
      findings.push_back(std::move(f));
    }
  }

  return findings;
}

} // namespace frameeagle
