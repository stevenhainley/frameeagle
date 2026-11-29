#include "frameeagle/tui_watch.hpp"
#include "frameeagle/audit.hpp"
#include "frameeagle/eagle_art.hpp"
#include "frameeagle/passport.hpp"
#include "frameeagle/scorer.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <iostream>
#include <mutex>
#include <sstream>
#include <sys/ioctl.h>
#include <thread>
#include <unistd.h>

namespace frameeagle {

namespace {

std::atomic<bool> g_stop_watch{false};

void handle_watch_sig(int) {
  g_stop_watch.store(true);
}

struct TermSize {
  int cols = 100;
  int rows = 42;
};

TermSize query_terminal_size() {
  TermSize ts{};
  struct winsize ws{};
  if (::isatty(STDOUT_FILENO) && ::ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
    if (ws.ws_col >= 48) ts.cols = static_cast<int>(ws.ws_col);
    if (ws.ws_row >= 22) ts.rows = static_cast<int>(ws.ws_row);
  }
  return ts;
}

std::string render_score_bar(int score, bool alert, int width) {
  const char* col = alert ? "\033[1;38;2;255;69;58m"
                          : (score >= 85 ? "\033[1;38;2;198;255;61m" : "\033[1;38;2;245;190;65m");
  const char* dim = "\033[38;2;65;72;96m";
  const char* rst = "\033[0m";
  const int filled = (score * width) / 100;
  std::string bar = col;
  for (int i = 0; i < width; ++i) {
    if (i == filled) bar += dim;
    bar += (i < filled) ? "#" : "-";
  }
  bar += rst;
  return bar;
}

EagleEyeParams compute_live_eye_params(int tick, bool alert) {
  EagleEyeParams p{};
  const double t = static_cast<double>(tick) * 0.045; // 45ms per frame (~22fps smooth terminal cadence)
  p.threat = alert ? 1.0 : 0.0;

  // Deterministic avian micro-saccade schedule (crisp raptor fixation + rapid focus darts)
  const int sac_slot = static_cast<int>(t * 0.85);
  const uint32_t h1 = (static_cast<uint32_t>(sac_slot) * 2654435761u) ^ 0x9E3779B9u;
  const uint32_t h2 = (static_cast<uint32_t>(sac_slot) * 2246822519u) ^ 0x85EBCA6Bu;
  if (alert) {
    p.gx = ((static_cast<double>(h1 & 0xFFu) / 255.0) - 0.5) * 0.045;
    p.gy = ((static_cast<double>(h2 & 0xFFu) / 255.0) - 0.5) * 0.032;
    p.squint = 0.68;
  } else {
    const bool center_lock = (h1 % 5u) < 2u;
    p.gx = center_lock ? 0.0 : (((static_cast<double>(h1 & 0xFFu) / 255.0) - 0.5) * 0.34);
    p.gy = center_lock ? 0.0 : (((static_cast<double>(h2 & 0xFFu) / 255.0) - 0.5) * 0.18);
    p.squint = 0.06 + std::hypot(p.gx, p.gy) * 0.16;
  }

  // Smooth asymmetric eyelid blink every ~3.8s (fast 2-frame snap down, smooth 4-frame reopen)
  const int cycle = tick % 84;
  if (tick > 0 && cycle >= 78) {
    const double bp = static_cast<double>(cycle - 78) / 6.0;
    if (bp < 0.35) {
      const double u = bp / 0.35;
      p.blink = u * u;
    } else {
      const double o = (bp - 0.35) / 0.65;
      p.blink = 1.0 - o * (2.0 - o);
    }
  }

  const double hippus = std::sin(t * 2.3) * 0.006 + std::cos(t * 3.7) * 0.004;
  p.pupil_radius = (alert ? 0.136 : 0.192) + hippus;
  return p;
}

std::string build_frame_text(const TrustReport& rep, int tick, const std::string& iface, const TermSize& ts) {
  const bool alert = (rep.band == TrustBand::Intercepted);
  const int inner_w = std::clamp(ts.cols - 4, 60, 148);
  // Reserve ~14 lines for compact telemetry chrome so eye + receipt fit cleanly without scrolling
  const int eye_rows = std::clamp(ts.rows - 14, 16, 46);

  const EagleEyeParams eye_params = compute_live_eye_params(tick, alert);
  const auto eagle = EagleArt::render_ansi_eagle_eye(inner_w, eye_rows, eye_params);

  const char* lime = "\033[1;38;2;198;255;61m";
  const char* crim = "\033[1;38;2;255;69;58m";
  const char* bone = "\033[1;38;2;246;244;238m";
  const char* mute = "\033[38;2;150;158;180m";
  const char* rule = "\033[38;2;46;54;76m";
  const char* rst  = "\033[0m";

  const char* badge_col = alert ? crim : (rep.score >= 85 ? lime : "\033[1;38;2;245;190;65m");
  const std::string hr(static_cast<size_t>(inner_w), '-');

  std::ostringstream oss;
  oss << "  " << bone << "FrameEagle" << lime << "." << rst << " "
      << mute << "sh. industries // 3D RAYMARCHED WI-FI & VPN LIE DETECTOR  v" << FRAMEEAGLE_VERSION
      << "  [" << inner_w << "x" << eye_rows << " TrueColor]" << rst << "\n";

  for (const auto& ln : eagle) {
    oss << "  " << ln << "\n";
  }

  oss << "  " << rule << hr << rst << "\n";
  oss << "  " << mute << "TRUST SCORE  " << rst
      << badge_col << rep.score << " / 100  .  " << rep.status_word << rst
      << "   [" << render_score_bar(rep.score, alert, 26) << "]";

  const std::string vpn_desc = rep.network.vpn_active ? ("VPN:" + rep.network.vpn_ifaces.front()) : "VPN:off";
  oss << "   " << mute << "IFACE:" << bone << (iface.empty() ? rep.network.primary_iface : iface) << rst
      << "  " << (rep.network.vpn_active ? lime : mute) << vpn_desc << rst << "\n";

  std::string verdict_trim = rep.verdict;
  if (static_cast<int>(verdict_trim.size()) > inner_w) {
    verdict_trim = verdict_trim.substr(0, static_cast<size_t>(inner_w - 3)) + "...";
  }
  oss << "  " << bone << verdict_trim << rst << "\n";
  oss << "  " << rule << hr << rst << "\n";

  for (const auto& rc : rep.receipts) {
    const char* mark = rc.passed ? lime : crim;
    std::string proved = rc.proved;
    const int max_p = std::max(24, inner_w - static_cast<int>(rc.label.size()) - 12);
    if (static_cast<int>(proved.size()) > max_p) {
      proved = proved.substr(0, static_cast<size_t>(max_p - 3)) + "...";
    }
    oss << "  " << mark << (rc.passed ? "[OK] " : "[!!] ") << rst
        << bone << rc.label << rst << mute << " — " << proved << rst << "\n";
  }

  oss << "  " << rule << hr << rst << "\n";
  oss << "  " << mute << "Ctrl+C to exit  |  `frameeagle test` for hostile PCAP  |  `frameeagle hud` for 60fps Web HUD (:7684)" << rst << "\n";
  return oss.str();
}

} // namespace

int TuiWatch::run(const std::string& iface, bool single_frame) {
  PassportStore passports;
  TrustReport initial = TrustScorer::run_live_audit(passports, ::geteuid() == 0, iface, 400);

  if (single_frame || !::isatty(STDOUT_FILENO)) {
    std::cout << build_frame_text(initial, 0, iface, query_terminal_size());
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
  std::cout << "\033[?1049h\033[?25l\033[2J" << std::flush;
  int tick = 0;
  int prev_cols = 0, prev_rows = 0;

  while (!g_stop_watch.load()) {
    TrustReport snap;
    {
      std::lock_guard<std::mutex> lk(mtx);
      snap = latest;
    }
    const TermSize ts = query_terminal_size();
    const bool resized = (ts.cols != prev_cols || ts.rows != prev_rows);
    prev_cols = ts.cols;
    prev_rows = ts.rows;

    // DEC mode 2026 synchronized output prevents tearing on modern macOS/Linux terminals
    std::cout << "\033[?2026h\033[H" << (resized ? "\033[2J" : "")
              << build_frame_text(snap, tick++, iface, ts)
              << "\033[?2026l" << std::flush;
    std::this_thread::sleep_for(std::chrono::milliseconds(45));
  }

  // Restore terminal cleanly
  std::cout << "\033[0m\033[?25h\033[?1049l" << std::flush;
  if (refresher.joinable()) refresher.join();
  return 0;
}

} // namespace frameeagle
