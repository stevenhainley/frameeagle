#include "frameeagle/tui_watch.hpp"
#include "frameeagle/audit.hpp"
#include "frameeagle/eagle_art.hpp"
#include "frameeagle/passport.hpp"
#include "frameeagle/scorer.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <iostream>
#include <mutex>
#include <sstream>
#include <thread>
#include <unistd.h>

namespace frameeagle {

namespace {

std::atomic<bool> g_stop_watch{false};

void handle_watch_sig(int) {
  g_stop_watch.store(true);
}

std::string render_score_bar(int score, bool alert) {
  const char* col = alert ? "\033[1;38;2;255;69;58m"
                          : (score >= 85 ? "\033[1;38;2;198;255;61m" : "\033[1;38;2;245;190;65m");
  const char* dim = "\033[38;2;65;72;96m";
  const char* rst = "\033[0m";
  int filled = (score * 30) / 100;
  std::string bar = col;
  for (int i = 0; i < 30; ++i) {
    if (i == filled) bar += dim;
    bar += (i < filled) ? "#" : "-";
  }
  bar += rst;
  return bar;
}

std::string build_frame_text(const TrustReport& rep, int tick, const std::string& iface) {
  bool alert = (rep.band == TrustBand::Intercepted);
  int gaze_phase = (tick % 24 == 23) ? 4 : ((tick / 6) % 4);
  auto eagle = EagleArt::render_ansi_eagle(gaze_phase, alert);

  const char* lime = "\033[1;38;2;198;255;61m";
  const char* crim = "\033[1;38;2;255;69;58m";
  const char* bone = "\033[1;38;2;246;244;238m";
  const char* mute = "\033[38;2;150;158;180m";
  const char* rule = "\033[38;2;58;66;90m";
  const char* rst  = "\033[0m";

  const char* badge_col = alert ? crim : (rep.score >= 85 ? lime : "\033[1;38;2;245;190;65m");

  std::ostringstream oss;
  oss << rule << "+------------------------------------------------------------------------------+" << rst << "\n";
  oss << rule << "| " << bone << "FrameEagle" << lime << "." << rst << " "
      << mute << "sh. industries // ALL-SEEING WI-FI & VPN LIE DETECTOR  v" << FRAMEEAGLE_VERSION << rst << " |\n";
  oss << rule << "+------------------------------------------------------------------------------+" << rst << "\n";

  for (const auto& ln : eagle) {
    oss << "  " << ln << "\n";
  }

  oss << rule << "--------------------------------------------------------------------------------" << rst << "\n";
  oss << "  " << mute << "WI-FI TRUST SCORE  " << rst
      << badge_col << rep.score << " / 100  .  " << rep.status_word << rst
      << "   [" << render_score_bar(rep.score, alert) << "]\n";
  oss << "  " << bone << rep.verdict << rst << "\n";
  oss << rule << "--------------------------------------------------------------------------------" << rst << "\n";

  std::string gw_desc = rep.network.gateway_ip.empty()
                            ? "none"
                            : (rep.network.gateway_ip + " (" +
                               (rep.network.gateway_mac.empty() ? "unresolved" : rep.network.gateway_mac) + ")");
  std::string vpn_desc = rep.network.vpn_active ? ("ACTIVE (" + rep.network.vpn_ifaces.front() + ")") : "off";
  oss << "  " << mute << "IFACE: " << bone << (iface.empty() ? rep.network.primary_iface : iface) << rst
      << "   " << mute << "SSID: " << bone << rep.network.ssid << rst
      << "   " << mute << "VPN: " << (rep.network.vpn_active ? lime : mute) << vpn_desc << rst << "\n";
  oss << "  " << mute << "GATEWAY: " << bone << gw_desc << rst
      << "   " << mute << "FRAMES: " << bone << rep.counters.total_packets << rst << "\n";
  oss << rule << "--------------------------------------------------------------------------------" << rst << "\n";

  for (const auto& rc : rep.receipts) {
    const char* mark = rc.passed ? lime : crim;
    oss << "  " << mark << (rc.passed ? "[OK] " : "[!!] ") << rst
        << bone << rc.label << rst << "\n"
        << "       " << mute << rc.proved << rst << "\n";
  }

  oss << rule << "--------------------------------------------------------------------------------" << rst << "\n";
  oss << "  " << mute << "Press Ctrl+C to exit watch mode  |  Run `frameeagle hud` for Web HUD (:7684)" << rst << "\n";
  return oss.str();
}

} // namespace

int TuiWatch::run(const std::string& iface, bool single_frame) {
  PassportStore passports;
  TrustReport initial = TrustScorer::run_live_audit(passports, ::geteuid() == 0, iface, 400);

  if (single_frame || !::isatty(STDOUT_FILENO)) {
    std::cout << build_frame_text(initial, 0, iface);
    return initial.band == TrustBand::Intercepted ? 2 : 0;
  }

  g_stop_watch.store(false);
  std::signal(SIGINT, handle_watch_sig);
  std::signal(SIGTERM, handle_watch_sig);

  std::mutex mtx;
  TrustReport latest = initial;

  std::thread refresher([&]() {
    while (!g_stop_watch.load()) {
      for (int i = 0; i < 40 && !g_stop_watch.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
      if (g_stop_watch.load()) break;
      PassportStore ps;
      auto next = TrustScorer::run_live_audit(ps, ::geteuid() == 0, iface, 500);
      std::lock_guard<std::mutex> lk(mtx);
      latest = std::move(next);
    }
  });

  // Enter alternate screen & hide cursor
  std::cout << "\033[?1049h\033[?25l" << std::flush;
  int tick = 0;
  while (!g_stop_watch.load()) {
    TrustReport snap;
    {
      std::lock_guard<std::mutex> lk(mtx);
      snap = latest;
    }
    std::cout << "\033[H\033[J" << build_frame_text(snap, tick++, iface) << std::flush;
    std::this_thread::sleep_for(std::chrono::milliseconds(160));
  }

  // Restore terminal cleanly
  std::cout << "\033[?25h\033[?1049l" << std::flush;
  if (refresher.joinable()) refresher.join();
  return 0;
}

} // namespace frameeagle
