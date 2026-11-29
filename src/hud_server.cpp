#include "frameeagle/hud_server.hpp"
#include "frameeagle/audit.hpp"
#include "frameeagle/eagle_art.hpp"
#include "frameeagle/guard_link.hpp"
#include "frameeagle/hud_assets.hpp"
#include "frameeagle/json.hpp"
#include "frameeagle/ocsf.hpp"
#include "frameeagle/passport.hpp"
#include "frameeagle/scorer.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

namespace frameeagle {

namespace {

std::atomic<bool> g_stop_hud{false};

void on_hud_signal(int) {
  g_stop_hud.store(true);
}

std::string load_binary_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) return "";
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::string find_font_file(const std::string& filename) {
  // Strictly allow known font filenames only (prevent path traversal)
  if (filename != "SofiaSansExtraCondensed.ttf" &&
      filename != "HankenGrotesk.ttf" &&
      filename != "JetBrainsMono.ttf") {
    return "";
  }
  std::vector<std::string> candidates = {
      "ui/fonts/" + filename,
      "../ui/fonts/" + filename,
      "/opt/homebrew/opt/frameeagle/libexec/ui/fonts/" + filename,
      "/usr/local/opt/frameeagle/libexec/ui/fonts/" + filename,
      "/usr/local/share/frameeagle/fonts/" + filename
  };
#if defined(__APPLE__)
  char exe_buf[2048] = {};
  uint32_t exe_sz = sizeof(exe_buf);
  if (::_NSGetExecutablePath(exe_buf, &exe_sz) == 0) {
    std::string ep(exe_buf);
    auto sl = ep.find_last_of('/');
    if (sl != std::string::npos) {
      std::string dir = ep.substr(0, sl);
      candidates.insert(candidates.begin(), dir + "/../ui/fonts/" + filename);
    }
  }
#endif
  for (const auto& c : candidates) {
    struct stat st{};
    if (::stat(c.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
      return load_binary_file(c);
    }
  }
  return "";
}

void send_http_response(int client_fd,
                        int status_code,
                        const std::string& status_text,
                        const std::string& content_type,
                        std::string_view body) {
  std::ostringstream hdr;
  hdr << "HTTP/1.1 " << status_code << " " << status_text << "\r\n"
      << "Content-Type: " << content_type << "\r\n"
      << "Content-Length: " << body.size() << "\r\n"
      << "X-Content-Type-Options: nosniff\r\n"
      << "Cache-Control: no-store\r\n"
      << "Connection: close\r\n\r\n";
  std::string head_str = hdr.str();
  ::send(client_fd, head_str.data(), head_str.size(), 0);
  if (!body.empty()) {
    const char* p = body.data();
    size_t rem = body.size();
    while (rem > 0) {
      ssize_t n = ::send(client_fd, p, rem, 0);
      if (n <= 0) break;
      p += n;
      rem -= static_cast<size_t>(n);
    }
  }
}

JsonValue build_hud_state_payload(const TrustReport& report,
                                  const AuditStore& audit,
                                  const PassportStore& passports) {
  JsonValue root = JsonValue::object();
  root["report"] = TrustScorer::report_to_json(report);
  root["guard_link"] = GuardLink::to_json(GuardLink::inspect_sibling(report));

  auto ver = audit.verify();
  JsonValue vj = JsonValue::object();
  vj["ok"] = ver.ok;
  vj["entries"] = static_cast<int64_t>(ver.entries);
  if (ver.broken_at) vj["broken_at"] = static_cast<int64_t>(*ver.broken_at);
  vj["head_hash"] = ver.head_hash;
  root["audit_verify"] = vj;

  JsonValue aud_arr = JsonValue::array();
  for (const auto& rec : audit.read_recent(30)) {
    aud_arr.push_back(rec);
  }
  root["audit"] = aud_arr;

  JsonValue p_arr = JsonValue::array();
  for (const auto& [k, e] : passports.list()) {
    JsonValue pj = JsonValue::object();
    pj["ssid"] = e.ssid;
    pj["gateway_ip"] = e.gateway_ip;
    pj["gateway_mac"] = e.gateway_mac;
    pj["gateway_vendor"] = e.gateway_vendor;
    pj["fingerprint_short"] = e.fingerprint_short;
    p_arr.push_back(std::move(pj));
  }
  root["passports"] = p_arr;

  bool alert = (report.band == TrustBand::Intercepted);
  JsonValue frames = JsonValue::array();
  for (int g = 0; g < 5; ++g) {
    frames.push_back(EagleArt::render_html_ascii_plate(g, alert));
  }
  root["ascii_frames"] = frames;

  return root;
}

} // namespace

int HudServer::serve(uint16_t port, bool open_browser) {
  int server_fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (server_fd < 0) {
    std::cerr << "frameeagle: failed to create HUD socket\n";
    return 1;
  }

  int yes = 1;
  ::setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // Strictly 127.0.0.1 local-only!

  if (::bind(server_fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0) {
    std::cerr << "frameeagle: cannot bind 127.0.0.1:" << port << " (port already in use?)\n";
    ::close(server_fd);
    return 1;
  }
  if (::listen(server_fd, 16) < 0) {
    ::close(server_fd);
    return 1;
  }

  AuditStore audit;
  PassportStore passports;
  std::mutex state_mtx;
  TrustReport current_report = TrustScorer::run_live_audit(passports, ::geteuid() == 0, "", 400);
  {
    JsonValue det = JsonValue::object();
    det["port"] = static_cast<int64_t>(port);
    det["initial_score"] = current_report.score;
    audit.append_event("hud_started", det);
  }

  std::string url = "http://127.0.0.1:" + std::to_string(port);
  std::cout << "FrameEagle HUD listening on " << url << " (127.0.0.1 loopback only)\n"
            << "Initial Wi-Fi Trust Score: " << current_report.score << " . "
            << current_report.status_word << "\n"
            << "Press Ctrl+C to stop.\n" << std::flush;

  if (open_browser) {
#if defined(__APPLE__)
    std::string cmd = "/usr/bin/open " + url + " >/dev/null 2>&1 &";
    (void)::system(cmd.c_str());
#endif
  }

  g_stop_hud.store(false);
  std::signal(SIGINT, on_hud_signal);
  std::signal(SIGTERM, on_hud_signal);

  while (!g_stop_hud.load()) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(server_fd, &rfds);
    timeval tv{0, 250000};
    int sel = ::select(server_fd + 1, &rfds, nullptr, nullptr, &tv);
    if (sel <= 0) continue;

    sockaddr_in cli{};
    socklen_t clen = sizeof(cli);
    int cfd = ::accept(server_fd, reinterpret_cast<sockaddr*>(&cli), &clen);
    if (cfd < 0) continue;

    timeval rtv{2, 0};
    ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

    char req_buf[4096] = {};
    ssize_t n = ::recv(cfd, req_buf, sizeof(req_buf) - 1, 0);
    if (n <= 0) {
      ::close(cfd);
      continue;
    }

    std::istringstream req_stream(std::string(req_buf, static_cast<size_t>(n)));
    std::string method, path;
    req_stream >> method >> path;
    auto qpos = path.find('?');
    if (qpos != std::string::npos) path = path.substr(0, qpos);

    if (method == "GET" && (path == "/" || path == "/index.html")) {
      send_http_response(cfd, 200, "OK", "text/html; charset=utf-8", HudAssets::index_html());
    } else if (method == "GET" && path == "/app.css") {
      send_http_response(cfd, 200, "OK", "text/css; charset=utf-8", HudAssets::app_css());
    } else if (method == "GET" && path == "/app.js") {
      send_http_response(cfd, 200, "OK", "application/javascript; charset=utf-8", HudAssets::app_js());
    } else if (method == "GET" && path.rfind("/fonts/", 0) == 0) {
      std::string fname = path.substr(7);
      std::string font_bytes = find_font_file(fname);
      if (!font_bytes.empty()) {
        send_http_response(cfd, 200, "OK", "font/ttf", font_bytes);
      } else {
        send_http_response(cfd, 404, "Not Found", "text/plain", "font not found");
      }
    } else if (method == "GET" && path == "/api/state") {
      std::lock_guard<std::mutex> lk(state_mtx);
      auto payload = build_hud_state_payload(current_report, audit, passports);
      send_http_response(cfd, 200, "OK", "application/json; charset=utf-8", payload.dump_canonical());
    } else if (method == "POST" && path == "/api/safe-test") {
      std::lock_guard<std::mutex> lk(state_mtx);
      current_report = TrustScorer::run_safe_test();
      JsonValue det = JsonValue::object();
      det["score"] = current_report.score;
      det["findings"] = static_cast<int64_t>(current_report.findings.size());
      audit.append_event("safe_test_executed", det);
      send_http_response(cfd, 200, "OK", "application/json; charset=utf-8", "{\"ok\":true}");
    } else if (method == "POST" && path == "/api/verify") {
      PassportStore fresh_passports;
      auto next = TrustScorer::run_live_audit(fresh_passports, ::geteuid() == 0, "", 400);
      std::lock_guard<std::mutex> lk(state_mtx);
      passports = std::move(fresh_passports);
      current_report = std::move(next);
      JsonValue det = JsonValue::object();
      det["score"] = current_report.score;
      det["status"] = current_report.status_word;
      audit.append_event("live_wifi_verified", det);
      send_http_response(cfd, 200, "OK", "application/json; charset=utf-8", "{\"ok\":true}");
    } else if (method == "POST" && path == "/api/passport/trust") {
      std::lock_guard<std::mutex> lk(state_mtx);
      if (!current_report.simulated && !current_report.network.gateway_mac.empty()) {
        std::string key = current_report.network.ssid_redacted
                              ? ("gw:" + current_report.network.gateway_ip)
                              : current_report.network.ssid;
        std::string tls_iss = current_report.network.tls_checks.empty()
                                  ? ""
                                  : current_report.network.tls_checks.front().issuer_org;
        auto entry = passports.trust_network(
            key,
            current_report.network.gateway_ip,
            current_report.network.gateway_mac,
            current_report.network.gateway_vendor,
            tls_iss);
        JsonValue det = JsonValue::object();
        det["network_key"] = entry.network_key;
        det["fingerprint_short"] = entry.fingerprint_short;
        audit.append_event("network_passport_pinned", det);
      }
      send_http_response(cfd, 200, "OK", "application/json; charset=utf-8", "{\"ok\":true}");
    } else if (method == "GET" && path == "/api/ocsf") {
      std::lock_guard<std::mutex> lk(state_mtx);
      auto ocsf = OcsfExporter::report_to_ocsf_bundle(current_report);
      send_http_response(cfd, 200, "OK", "application/json; charset=utf-8", ocsf.dump_pretty(2));
    } else {
      send_http_response(cfd, 404, "Not Found", "text/plain; charset=utf-8", "Not Found");
    }

    ::close(cfd);
  }

  ::close(server_fd);
  return 0;
}

} // namespace frameeagle
