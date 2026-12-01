#include "frameeagle/audit.hpp"
#include "frameeagle/eagle_art.hpp"
#include "frameeagle/guard_link.hpp"
#include "frameeagle/hud_server.hpp"
#include "frameeagle/json.hpp"
#include "frameeagle/ocsf.hpp"
#include "frameeagle/oui.hpp"
#include "frameeagle/passport.hpp"
#include "frameeagle/pcap_dissector.hpp"
#include "frameeagle/pcap_generator.hpp"
#include "frameeagle/route_guard.hpp"
#include "frameeagle/scorer.hpp"
#include "frameeagle/split_truth.hpp"
#include "frameeagle/tui_watch.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

using namespace frameeagle;

void print_usage() {
  std::cout <<
R"(FrameEagle v)" << FRAMEEAGLE_VERSION << R"( — checks whether the current network is tampering with your traffic (sh. industries)

Usage:
  frameeagle score [--json] [--ocsf] [--pcap] [--iface <if>]
      Score the current network 0-100: routes, ARP, DNS vs encrypted DNS, TLS
      certificates and pinned passports. No root needed (max score 98); add
      --pcap or sudo to also capture live DHCP/ICMPv6/ARP frames.

  frameeagle watch [--iface <if>] [--once]
      Live terminal view of the score with the animated eagle eye.

  frameeagle test [--json] [--ocsf] [--write-pcap <path>]
      Replay a crafted attack capture (VPN bypass via DHCP Option 121, IPv6 DNS
      takeover, ARP gateway spoof, WPAD proxy, DNS hijack). Offline; does not
      touch your live network.

  frameeagle pcap <file.pcap> [--json] [--ocsf]
      Audit a .pcap capture file offline.

  frameeagle hud [--port 7684] [--open]
      Serve the local web HUD on 127.0.0.1:7684 (loopback only).

  frameeagle audit [--verify] [--json]
      Show or verify the SHA-256 hash chain in ~/.frameeagle/audit.jsonl.

  frameeagle passport [list | trust | untrust <key> | --export <path> | --import <path>]
      Pin a trusted network's gateway MAC/OUI and TLS issuer, and manage pins.
)";
}

void print_human_report(const TrustReport& r, bool show_safe_transition = false) {
  const bool tty = ::isatty(STDOUT_FILENO);
  const char* lime = tty ? "\033[1;38;2;198;255;61m" : "";
  const char* crim = tty ? "\033[1;38;2;255;69;58m" : "";
  const char* warn = tty ? "\033[1;38;2;245;190;65m" : "";
  const char* bone = tty ? "\033[1;38;2;246;244;238m" : "";
  const char* mute = tty ? "\033[38;2;148;156;178m" : "";
  const char* rst  = tty ? "\033[0m" : "";

  const char* score_col = (r.band == TrustBand::Intercepted)
                              ? crim
                              : (r.band == TrustBand::Guarded ? warn : lime);

  std::cout << bone << "FrameEagle" << lime << "." << rst << " "
            << mute << "sh. industries // Wi-Fi Trust Receipt (" << r.source_label << ")" << rst << "\n\n";

  if (show_safe_transition) {
    std::cout << "  " << mute << "Baseline posture:  " << lime << "98 . TRUSTED" << rst
              << mute << "  ->  Replaying crafted test capture hostile_hotel_mitm.pcap (7 frames)..." << rst << "\n";
  }

  std::cout << "  " << score_col << r.score << " . " << r.status_word << rst << "\n";
  std::cout << "  " << bone << r.verdict << rst << "\n\n";

  auto reasons = TrustScorer::top_reasons(r, 3);
  if (!reasons.empty()) {
    std::cout << bone << "  Top reasons:" << rst << "\n";
    for (size_t i = 0; i < reasons.size(); ++i) {
      std::cout << "    " << (i + 1) << ". " << reasons[i] << "\n";
    }
    std::cout << "\n";
  }

  if (!r.network.gateway_ip.empty() || !r.network.primary_iface.empty()) {
    std::cout << "  " << mute << "Network: " << rst << r.network.ssid
              << mute << "  |  Interface: " << rst << (r.network.primary_iface.empty() ? "-" : r.network.primary_iface)
              << mute << "  |  Gateway: " << rst << (r.network.gateway_ip.empty() ? "-" : r.network.gateway_ip);
    if (!r.network.gateway_mac.empty()) {
      std::cout << " (" << r.network.gateway_mac << ", " << r.network.gateway_vendor << ")";
    }
    std::cout << "\n\n";
  }

  std::cout << bone << "  Checks:" << rst << "\n";
  for (const auto& rc : r.receipts) {
    const char* tag = rc.passed ? lime : crim;
    std::cout << "    " << tag << (rc.passed ? "[PASS] " : "[FAIL] ") << rst
              << bone << rc.label << rst << "\n"
              << "           " << mute << "Claimed: " << rst << rc.claimed << "\n"
              << "           " << mute << "Proved:  " << rst << rc.proved << "\n";
  }

  if (!r.findings.empty()) {
    std::cout << "\n" << bone << "  Detections (" << r.findings.size() << "):" << rst << "\n";
    for (const auto& f : r.findings) {
      std::cout << "    " << crim << f.score_delta << " pts" << rst << "  ["
                << severity_to_string(f.severity) << "] " << bone << f.title << rst << "\n"
                << "            " << f.summary << "\n";
    }
  }
}

} // namespace

int main(int argc, char** argv) {
  std::vector<std::string> args;
  for (int i = 1; i < argc; ++i) {
    args.emplace_back(argv[i]);
  }

  if (args.empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
    print_usage();
    return 0;
  }
  if (args[0] == "-v" || args[0] == "--version" || args[0] == "version") {
    std::cout << "frameeagle " << FRAMEEAGLE_VERSION << "\n";
    return 0;
  }

  const std::string cmd = args[0];

  if (cmd == "score") {
    bool as_json = false;
    bool as_ocsf = false;
    bool want_pcap = false;
    std::string iface;
    for (size_t i = 1; i < args.size(); ++i) {
      if (args[i] == "--json") as_json = true;
      else if (args[i] == "--ocsf") as_ocsf = true;
      else if (args[i] == "--pcap") want_pcap = true;
      else if (args[i] == "--iface" && i + 1 < args.size()) iface = args[++i];
    }

    PassportStore passports;
    AuditStore audit;
    auto rep = TrustScorer::run_live_audit(passports, want_pcap, iface, 600);

    JsonValue det = JsonValue::object();
    det["score"] = rep.score;
    det["status"] = rep.status_word;
    det["findings"] = static_cast<int64_t>(rep.findings.size());
    audit.append_event("score_checked", det);

    if (as_ocsf) {
      std::cout << OcsfExporter::report_to_ocsf_bundle(rep).dump_pretty(2) << "\n";
    } else if (as_json) {
      std::cout << TrustScorer::report_to_json(rep).dump_pretty(2) << "\n";
    } else {
      print_human_report(rep, false);
    }
    return (rep.band == TrustBand::Intercepted) ? 2 : 0;
  }

  if (cmd == "watch") {
    std::string iface;
    bool once = false;
    for (size_t i = 1; i < args.size(); ++i) {
      if (args[i] == "--iface" && i + 1 < args.size()) iface = args[++i];
      else if (args[i] == "--once") once = true;
    }
    return TuiWatch::run(iface, once);
  }

  if (cmd == "test") {
    bool as_json = false;
    bool as_ocsf = false;
    std::string write_pcap;
    for (size_t i = 1; i < args.size(); ++i) {
      if (args[i] == "--json") as_json = true;
      else if (args[i] == "--ocsf") as_ocsf = true;
      else if (args[i] == "--write-pcap" && i + 1 < args.size()) write_pcap = args[++i];
    }

    AuditStore audit;
    auto rep = TrustScorer::run_safe_test(write_pcap);
    JsonValue det = JsonValue::object();
    det["score"] = rep.score;
    det["findings"] = static_cast<int64_t>(rep.findings.size());
    det["simulated"] = true;
    audit.append_event("safe_test_cli", det);

    if (as_ocsf) {
      std::cout << OcsfExporter::report_to_ocsf_bundle(rep).dump_pretty(2) << "\n";
    } else if (as_json) {
      std::cout << TrustScorer::report_to_json(rep).dump_pretty(2) << "\n";
    } else {
      print_human_report(rep, true);
    }
    return 0;
  }

  if (cmd == "pcap") {
    if (args.size() < 2) {
      std::cerr << "Usage: frameeagle pcap <file.pcap> [--json] [--ocsf]\n";
      return 1;
    }
    std::string pcap_path = args[1];
    bool as_json = false;
    bool as_ocsf = false;
    for (size_t i = 2; i < args.size(); ++i) {
      if (args[i] == "--json") as_json = true;
      else if (args[i] == "--ocsf") as_ocsf = true;
    }

    DissectionSession session;
    std::string err;
    if (!PcapDissector::dissect_pcap_file(pcap_path, session, &err)) {
      std::cerr << "frameeagle: " << err << "\n";
      return 1;
    }

    NetworkSnapshot snap;
    snap.ssid = "pcap:" + pcap_path;
    snap.gateway_ip = session.primary_gateway_ip;
    auto rep = TrustScorer::build_report(snap, &session, nullptr, false, true, pcap_path);

    AuditStore audit;
    JsonValue det = JsonValue::object();
    det["file"] = pcap_path;
    det["packets"] = static_cast<int64_t>(session.counters.total_packets);
    det["score"] = rep.score;
    audit.append_event("pcap_audited", det);

    if (as_ocsf) {
      std::cout << OcsfExporter::report_to_ocsf_bundle(rep).dump_pretty(2) << "\n";
    } else if (as_json) {
      std::cout << TrustScorer::report_to_json(rep).dump_pretty(2) << "\n";
    } else {
      print_human_report(rep, false);
    }
    return 0;
  }

  if (cmd == "hud") {
    uint16_t port = 7684;
    bool open_browser = false;
    for (size_t i = 1; i < args.size(); ++i) {
      if (args[i] == "--port" && i + 1 < args.size()) {
        int p = std::atoi(args[++i].c_str());
        if (p > 0 && p <= 65535) port = static_cast<uint16_t>(p);
      } else if (args[i] == "--open") {
        open_browser = true;
      }
    }
    return HudServer::serve(port, open_browser);
  }

  if (cmd == "audit") {
    bool verify_only = false;
    bool as_json = false;
    for (size_t i = 1; i < args.size(); ++i) {
      if (args[i] == "--verify") verify_only = true;
      else if (args[i] == "--json") as_json = true;
    }
    AuditStore audit;
    if (verify_only) {
      auto v = audit.verify();
      if (as_json) {
        JsonValue o = JsonValue::object();
        o["ok"] = v.ok;
        o["entries"] = static_cast<int64_t>(v.entries);
        if (v.broken_at) o["broken_at"] = static_cast<int64_t>(*v.broken_at);
        o["reason"] = v.reason;
        o["head_hash"] = v.head_hash;
        std::cout << o.dump_pretty(2) << "\n";
      } else if (v.ok) {
        std::cout << "OK: verified " << v.entries << " SHA-256 hash-chained entries in "
                  << audit.audit_path() << "\nHead SHA-256: " << v.head_hash << "\n";
      } else {
        std::cerr << "TAMPER DETECTED in " << audit.audit_path() << " at entry #"
                  << v.broken_at.value_or(0) << ": " << v.reason << "\n";
      }
      return v.ok ? 0 : 2;
    }

    auto rows = audit.read_recent(50);
    if (as_json) {
      JsonValue arr = JsonValue::array();
      for (const auto& r : rows) arr.push_back(r);
      std::cout << arr.dump_pretty(2) << "\n";
    } else {
      for (const auto& r : rows) {
        std::cout << "#" << r.at_or_null("seq").as_int() << "  "
                  << r.at_or_null("iso").as_string() << "  "
                  << r.at_or_null("event").as_string() << "  ["
                  << r.at_or_null("hash").as_string().substr(0, 12) << "...]\n";
      }
    }
    return 0;
  }

  if (cmd == "passport") {
    PassportStore store;
    AuditStore audit;
    std::string sub = (args.size() >= 2) ? args[1] : "list";

    if (sub == "list") {
      auto all = store.list();
      if (all.empty()) {
        std::cout << "No Known-SSID Hardware Passports pinned yet. Run `frameeagle passport trust` on a trusted Wi-Fi.\n";
        return 0;
      }
      for (const auto& [k, e] : all) {
        std::cout << e.network_key << "  gw=" << e.gateway_ip << "  mac=" << e.gateway_mac
                  << " (" << e.gateway_vendor << ")  sha256=" << e.fingerprint_short << "\n";
      }
      return 0;
    }
    if (sub == "trust") {
      auto snap = RouteGuard::collect_system_snapshot();
      SplitTruthExaminer::run_active_audit(snap);
      if (snap.gateway_mac.empty()) {
        std::cerr << "frameeagle: could not resolve current gateway MAC to pin.\n";
        return 1;
      }
      std::string key = snap.ssid_redacted ? ("gw:" + snap.gateway_ip) : snap.ssid;
      std::string tls_iss = snap.tls_checks.empty() ? "" : snap.tls_checks.front().issuer_org;
      auto e = store.trust_network(key, snap.gateway_ip, snap.gateway_mac, snap.gateway_vendor, tls_iss);
      JsonValue det = JsonValue::object();
      det["network_key"] = e.network_key;
      det["gateway_mac"] = e.gateway_mac;
      det["sha256"] = e.fingerprint_short;
      audit.append_event("passport_trusted", det);
      std::cout << "Pinned Known-SSID Passport '" << e.network_key << "' -> "
                << e.gateway_mac << " (" << e.gateway_vendor << ") [" << e.fingerprint_short << "]\n";
      return 0;
    }
    if (sub == "untrust" && args.size() >= 3) {
      bool ok = store.untrust_network(args[2]);
      std::cout << (ok ? "Removed passport: " : "Not found: ") << args[2] << "\n";
      return ok ? 0 : 1;
    }
    if (sub == "--export" && args.size() >= 3) {
      if (!store.export_to_file(args[2])) {
        std::cerr << "frameeagle: failed to export passports to " << args[2] << "\n";
        return 1;
      }
      std::cout << "Exported Known-SSID Passports to " << args[2] << "\n";
      return 0;
    }
    if (sub == "--import" && args.size() >= 3) {
      size_t n = store.import_from_file(args[2], true);
      std::cout << "Imported " << n << " Known-SSID Passport(s) from " << args[2] << "\n";
      return 0;
    }
  }

  std::cerr << "Unknown command: " << cmd << "\n\n";
  print_usage();
  return 1;
}
