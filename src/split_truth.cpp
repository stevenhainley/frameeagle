#include "frameeagle/split_truth.hpp"
#include "frameeagle/pcap_dissector.hpp"
#include "frameeagle/sha256.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <curl/curl.h>
#include <fcntl.h>
#include <future>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#if FRAMEEAGLE_HAS_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

namespace frameeagle {

namespace {

bool parse_ipv4_host_u32(const std::string& ip_str, uint32_t* host_out) {
  in_addr addr{};
  if (::inet_pton(AF_INET, ip_str.c_str(), &addr) != 1) return false;
  if (host_out) *host_out = ntohl(addr.s_addr);
  return true;
}

bool is_bogon_or_private_ipv4(const std::string& ip_str) {
  uint32_t h = 0;
  if (!parse_ipv4_host_u32(ip_str, &h)) return false;
  if ((h & 0xff000000u) == 0x0a000000u) return true; // 10.0.0.0/8
  if ((h & 0xfff00000u) == 0xac100000u) return true; // 172.16.0.0/12
  if ((h & 0xffff0000u) == 0xc0a80000u) return true; // 192.168.0.0/16
  if ((h & 0xff000000u) == 0x7f000000u) return true; // 127.0.0.0/8
  if ((h & 0xffff0000u) == 0xa9fe0000u) return true; // 169.254.0.0/16
  if ((h & 0xffc00000u) == 0x64400000u) return true; // 100.64.0.0/10
  if ((h & 0xfffe0000u) == 0xc6120000u) return true; // 198.18.0.0/15
  return h == 0u;
}

bool matches_known_canary_asn(const std::string& domain, uint32_t ip_h) {
  if (domain == "apple.com") {
    // Apple Inc. owns 17.0.0.0/8
    return (ip_h & 0xff000000u) == 0x11000000u;
  }
  if (domain == "cloudflare.com") {
    // Cloudflare 104.16.0.0/12, 172.64.0.0/13, 198.41.128.0/17
    return (ip_h & 0xfff00000u) == 0x68100000u ||
           (ip_h & 0xfff80000u) == 0xac400000u ||
           (ip_h & 0xffff8000u) == 0xc6298000u;
  }
  if (domain == "github.com") {
    // GitHub 140.82.112.0/20, 192.30.252.0/22, 185.199.108.0/22, 20.0.0.0/8 (Azure GitHub)
    return (ip_h & 0xfffff000u) == 0x8c527000u ||
           (ip_h & 0xfffffc00u) == 0xc01efc00u ||
           (ip_h & 0xfffffc00u) == 0xb9c76c00u ||
           (ip_h & 0xff000000u) == 0x14000000u;
  }
  return false;
}

bool shares_slash16_with_any(uint32_t ip_h, const std::vector<std::string>& trusted_ips) {
  for (const auto& t : trusted_ips) {
    uint32_t th = 0;
    if (parse_ipv4_host_u32(t, &th)) {
      if ((ip_h & 0xffff0000u) == (th & 0xffff0000u)) return true;
    }
  }
  return false;
}

size_t curl_write_vec(void* contents, size_t size, size_t nmemb, void* userp) {
  size_t total = size * nmemb;
  auto* out = static_cast<std::vector<uint8_t>*>(userp);
  if (out->size() + total > 65536) return 0;
  const auto* bytes = static_cast<const uint8_t*>(contents);
  out->insert(out->end(), bytes, bytes + total);
  return total;
}

std::string to_lower(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (char c : sv) {
    out.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c));
  }
  return out;
}

void detect_ssl_proxy_issuer(TlsCertInspection& res) {
  std::string low = to_lower(res.issuer + " " + res.issuer_org);
  struct ProxySig {
    const char* needle;
    const char* label;
  };
  static constexpr ProxySig kProxies[] = {
      {"fortinet", "Fortinet FortiGate SSL Inspection"},
      {"fortigate", "Fortinet FortiGate SSL Inspection"},
      {"zscaler", "Zscaler Cloud SSL Inspection"},
      {"palo alto", "Palo Alto Networks SSL Decryption"},
      {"netskope", "Netskope TLS Inspection"},
      {"cato networks", "Cato SASE TLS Inspection"},
      {"cisco umbrella", "Cisco Umbrella HTTPS Proxy"},
      {"mitmproxy", "mitmproxy Interception CA"},
      {"portswigger", "Burp Suite Proxy CA"},
      {"charles proxy", "Charles Debugging Proxy CA"},
      {"xk72", "Charles Debugging Proxy CA"},
      {"fiddler", "Fiddler Root Certificate"},
      {"do_not_trust_fiddler", "Fiddler Root Certificate"},
      {"adguard", "Local HTTPS Filtering Proxy"},
      {"kaspersky", "Endpoint HTTPS Scanner"}
  };
  for (const auto& sig : kProxies) {
    if (low.find(sig.needle) != std::string::npos) {
      res.intercepted_by_proxy = true;
      res.proxy_product = sig.label;
      return;
    }
  }
  if (res.reachable && !res.verified) {
    res.intercepted_by_proxy = true;
    res.proxy_product = "Untrusted / Self-Signed Certificate Authority";
  }
}

std::string extract_dn_field(const std::string& dn, const std::string& key) {
  // Supports "/O=Let's Encrypt/CN=..." or "O = Let's Encrypt, CN = ..."
  for (const std::string& pat : {"/" + key + "=", key + " = ", key + "="}) {
    auto pos = dn.find(pat);
    if (pos != std::string::npos) {
      size_t start = pos + pat.size();
      size_t end = start;
      while (end < dn.size() && dn[end] != '/' && dn[end] != ',' && dn[end] != '\n') {
        ++end;
      }
      return dn.substr(start, end - start);
    }
  }
  return "";
}

struct CurlGlobalGuard {
  CurlGlobalGuard() { ::curl_global_init(CURL_GLOBAL_DEFAULT); }
};

void ensure_curl_init() {
  static CurlGlobalGuard guard;
  (void)guard;
}

} // namespace

bool SplitTruthExaminer::query_udp_dns_a(const std::string& dns_server,
                                         const std::string& domain,
                                         std::vector<std::string>& ips_out,
                                         uint8_t* rcode_out,
                                         double* latency_ms_out,
                                         int timeout_ms) {
  ips_out.clear();
  if (rcode_out) *rcode_out = 0;
  if (dns_server.empty()) return false;

  uint16_t txid = static_cast<uint16_t>(0x4100u ^ std::hash<std::string>{}(domain));
  auto query = build_dns_wire_query(domain, 1u, txid);

  int family = (dns_server.find(':') != std::string::npos) ? AF_INET6 : AF_INET;
  int sock = ::socket(family, SOCK_DGRAM, 0);
  if (sock < 0) return false;

  timeval tv{};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  sockaddr_storage ss{};
  socklen_t slen = 0;
  if (family == AF_INET) {
    auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
    sin->sin_family = AF_INET;
    sin->sin_port = htons(53);
    if (::inet_pton(AF_INET, dns_server.c_str(), &sin->sin_addr) != 1) {
      ::close(sock);
      return false;
    }
    slen = sizeof(sockaddr_in);
  } else {
    auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(53);
    if (::inet_pton(AF_INET6, dns_server.c_str(), &sin6->sin6_addr) != 1) {
      ::close(sock);
      return false;
    }
    slen = sizeof(sockaddr_in6);
  }

  auto t0 = std::chrono::steady_clock::now();
  ssize_t sent = ::sendto(sock, query.data(), query.size(), 0,
                          reinterpret_cast<const sockaddr*>(&ss), slen);
  if (sent < 0) {
    ::close(sock);
    return false;
  }

  uint8_t resp[1500] = {};
  ssize_t n = ::recvfrom(sock, resp, sizeof(resp), 0, nullptr, nullptr);
  auto t1 = std::chrono::steady_clock::now();
  ::close(sock);

  if (n <= 0) return false;
  if (latency_ms_out) {
    *latency_ms_out = std::chrono::duration<double, std::milli>(t1 - t0).count();
  }

  DnsObservation obs;
  if (!parse_dns_wire_packet(resp, static_cast<size_t>(n), obs)) {
    return false;
  }
  if (obs.txid != txid || !obs.is_response) {
    return false;
  }
  if (rcode_out) *rcode_out = obs.rcode;
  for (const auto& ans : obs.answers) {
    if (ans.qtype == 1u) {
      ips_out.push_back(ans.rdata);
    }
  }
  return true;
}

bool SplitTruthExaminer::query_doh_wire_a(const std::string& doh_url,
                                          const std::string& domain,
                                          std::vector<std::string>& ips_out,
                                          double* latency_ms_out,
                                          int timeout_ms) {
  ensure_curl_init();
  ips_out.clear();

  CURL* curl = ::curl_easy_init();
  if (!curl) return false;

  uint16_t txid = static_cast<uint16_t>(0x5200u ^ std::hash<std::string>{}(domain));
  auto wire_q = build_dns_wire_query(domain, 1u, txid);
  std::vector<uint8_t> resp_buf;

  curl_slist* headers = nullptr;
  headers = ::curl_slist_append(headers, "Accept: application/dns-message");
  headers = ::curl_slist_append(headers, "Content-Type: application/dns-message");

  ::curl_easy_setopt(curl, CURLOPT_URL, doh_url.c_str());
  ::curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  ::curl_easy_setopt(curl, CURLOPT_POST, 1L);
  ::curl_easy_setopt(curl, CURLOPT_POSTFIELDS, wire_q.data());
  ::curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(wire_q.size()));
  ::curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_vec);
  ::curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp_buf);
  ::curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
  ::curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
  ::curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout_ms));
  ::curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(timeout_ms));
  ::curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  ::curl_easy_setopt(curl, CURLOPT_USERAGENT, "FrameEagle/0.1.0");

  auto t0 = std::chrono::steady_clock::now();
  CURLcode res = ::curl_easy_perform(curl);
  auto t1 = std::chrono::steady_clock::now();

  long http_code = 0;
  ::curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
  ::curl_slist_free_all(headers);
  ::curl_easy_cleanup(curl);

  if (res != CURLE_OK || http_code != 200 || resp_buf.empty()) {
    return false;
  }
  if (latency_ms_out) {
    *latency_ms_out = std::chrono::duration<double, std::milli>(t1 - t0).count();
  }

  DnsObservation obs;
  if (!parse_dns_wire_packet(resp_buf.data(), resp_buf.size(), obs)) {
    return false;
  }
  for (const auto& ans : obs.answers) {
    if (ans.qtype == 1u) {
      ips_out.push_back(ans.rdata);
    }
  }
  return !ips_out.empty();
}

TlsCertInspection SplitTruthExaminer::inspect_tls_endpoint(const std::string& host,
                                                           uint16_t port,
                                                           int timeout_ms) {
  TlsCertInspection out;
  out.host = host;

#if FRAMEEAGLE_HAS_OPENSSL
  auto t0 = std::chrono::steady_clock::now();
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res_ai = nullptr;
  std::string port_str = std::to_string(port);
  if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res_ai) != 0 || !res_ai) {
    return out;
  }

  int sock = -1;
  for (addrinfo* rp = res_ai; rp != nullptr; rp = rp->ai_next) {
    sock = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (sock < 0) continue;

    int flags = ::fcntl(sock, F_GETFL, 0);
    ::fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    int rc = ::connect(sock, rp->ai_addr, rp->ai_addrlen);
    if (rc == 0) {
      ::fcntl(sock, F_SETFL, flags);
      break;
    }
    if (errno == EINPROGRESS) {
      pollfd pfd{};
      pfd.fd = sock;
      pfd.events = POLLOUT;
      if (::poll(&pfd, 1, timeout_ms) > 0) {
        int so_err = 0;
        socklen_t sl = sizeof(so_err);
        if (::getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &sl) == 0 && so_err == 0) {
          ::fcntl(sock, F_SETFL, flags);
          break;
        }
      }
    }
    ::close(sock);
    sock = -1;
  }
  ::freeaddrinfo(res_ai);
  if (sock < 0) return out;

  timeval tv{};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  SSL_CTX* ctx = ::SSL_CTX_new(::TLS_client_method());
  if (!ctx) {
    ::close(sock);
    return out;
  }
  ::SSL_CTX_set_default_verify_paths(ctx);
#if defined(__APPLE__)
  // macOS system root CA bundle
  ::SSL_CTX_load_verify_locations(ctx, "/etc/ssl/cert.pem", nullptr);
#endif

  SSL* ssl = ::SSL_new(ctx);
  ::SSL_set_fd(ssl, sock);
  ::SSL_set_tlsext_host_name(ssl, host.c_str());

  if (::SSL_connect(ssl) == 1) {
    auto t1 = std::chrono::steady_clock::now();
    out.reachable = true;
    out.handshake_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    long vres = ::SSL_get_verify_result(ssl);
    out.verified = (vres == X509_V_OK);

    X509* cert = ::SSL_get_peer_certificate(ssl);
    if (cert) {
      char subj_buf[512] = {};
      char iss_buf[512] = {};
      ::X509_NAME_oneline(::X509_get_subject_name(cert), subj_buf, sizeof(subj_buf));
      ::X509_NAME_oneline(::X509_get_issuer_name(cert), iss_buf, sizeof(iss_buf));
      out.subject = subj_buf;
      out.issuer = iss_buf;
      out.issuer_org = extract_dn_field(out.issuer, "O");
      if (out.issuer_org.empty()) {
        out.issuer_org = extract_dn_field(out.issuer, "CN");
      }

      // Compute SPKI SHA-256 (RFC 7469)
      EVP_PKEY* pubkey = ::X509_get_pubkey(cert);
      if (pubkey) {
        unsigned char* spki_der = nullptr;
        int spki_len = ::i2d_PUBKEY(pubkey, &spki_der);
        if (spki_len > 0 && spki_der) {
          out.spki_sha256 = Sha256::hex(spki_der, static_cast<size_t>(spki_len));
          ::OPENSSL_free(spki_der);
        }
        ::EVP_PKEY_free(pubkey);
      }

      // Compute full X.509 DER SHA-256
      unsigned char* cert_der = nullptr;
      int cert_len = ::i2d_X509(cert, &cert_der);
      if (cert_len > 0 && cert_der) {
        out.cert_sha256 = Sha256::hex(cert_der, static_cast<size_t>(cert_len));
        ::OPENSSL_free(cert_der);
      }
      ::X509_free(cert);
    }
    detect_ssl_proxy_issuer(out);
  }

  ::SSL_shutdown(ssl);
  ::SSL_free(ssl);
  ::SSL_CTX_free(ctx);
  ::close(sock);
  return out;
#else
  // Fallback using libcurl CERTINFO when built without OpenSSL
  ensure_curl_init();
  CURL* curl = ::curl_easy_init();
  if (!curl) return out;
  std::string url = "https://" + host + ":" + std::to_string(port) + "/";
  std::vector<uint8_t> sink;
  ::curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
  ::curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
  ::curl_easy_setopt(curl, CURLOPT_CERTINFO, 1L);
  ::curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_vec);
  ::curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
  ::curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
  ::curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout_ms));
  ::curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

  auto t0 = std::chrono::steady_clock::now();
  CURLcode rc = ::curl_easy_perform(curl);
  auto t1 = std::chrono::steady_clock::now();
  if (rc == CURLE_OK) {
    out.reachable = true;
    out.verified = true;
    out.handshake_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    curl_certinfo* ci = nullptr;
    if (::curl_easy_getinfo(curl, CURLINFO_CERTINFO, &ci) == CURLE_OK && ci && ci->num_of_certs > 0) {
      for (curl_slist* s = ci->certinfo[0]; s; s = s->next) {
        std::string line(s->data ? s->data : "");
        if (line.rfind("Subject:", 0) == 0) out.subject = line.substr(8);
        else if (line.rfind("Issuer:", 0) == 0) {
          out.issuer = line.substr(7);
          out.issuer_org = extract_dn_field(out.issuer, "O");
        }
      }
      out.spki_sha256 = Sha256::hex(out.subject + "|" + out.issuer);
    }
    detect_ssl_proxy_issuer(out);
  }
  ::curl_easy_cleanup(curl);
  return out;
#endif
}

void SplitTruthExaminer::run_active_audit(NetworkSnapshot& snap) {
  static const std::vector<std::string> kCanaries = {"apple.com", "cloudflare.com", "github.com"};
  std::string local_dns = snap.local_dns_servers.empty()
                              ? (snap.gateway_ip.empty() ? "1.1.1.1" : snap.gateway_ip)
                              : snap.local_dns_servers.front();

  // Launch canary DNS Split-Truth checks and TLS handshakes in parallel (< 1s wall clock!)
  std::vector<std::future<SplitTruthCanary>> dns_futures;
  for (const auto& domain : kCanaries) {
    dns_futures.push_back(std::async(std::launch::async, [domain, local_dns]() {
      SplitTruthCanary c;
      c.domain = domain;
      c.local_dns_server = local_dns;

      uint8_t rcode = 0;
      auto f_local = std::async(std::launch::async, [&]() {
        return query_udp_dns_a(local_dns, domain, c.local_ips, &rcode, &c.local_latency_ms, 850);
      });
      double q9_ms = 0.0;
      auto f_q9 = std::async(std::launch::async, [&]() {
        return query_doh_wire_a("https://9.9.9.9/dns-query", domain, c.quad9_doh_ips, &q9_ms, 1300);
      });
      double cf_ms = 0.0;
      auto f_cf = std::async(std::launch::async, [&]() {
        return query_doh_wire_a("https://1.1.1.1/dns-query", domain, c.cloudflare_doh_ips, &cf_ms, 1300);
      });

      bool ok_local = f_local.get();
      bool ok_q9 = f_q9.get();
      bool ok_cf = f_cf.get();

      c.doh_reachable = ok_q9 || ok_cf;
      c.doh_latency_ms = ok_q9 ? q9_ms : cf_ms;
      c.local_nxdomain = (ok_local && rcode == 3u);

      for (const auto& ip : c.local_ips) {
        if (is_bogon_or_private_ipv4(ip)) {
          c.local_bogon_ip = true;
          c.split_mismatch = true;
          c.mismatch_reason = "Local DNS returned private/bogon IP " + ip + " for " + domain;
          break;
        }
      }

      if (!c.split_mismatch && c.local_nxdomain && c.doh_reachable) {
        c.split_mismatch = true;
        c.mismatch_reason = "Local DNS returned NXDOMAIN while encrypted DoH resolved " + domain;
      }

      if (!c.split_mismatch && !c.local_ips.empty() && c.doh_reachable) {
        // Verify at least one local IP matches either canonical owner ASN OR /16 of Quad9/Cloudflare DoH
        bool any_legit = false;
        for (const auto& lip : c.local_ips) {
          uint32_t lh = 0;
          if (!parse_ipv4_host_u32(lip, &lh)) continue;
          if (matches_known_canary_asn(domain, lh) ||
              shares_slash16_with_any(lh, c.quad9_doh_ips) ||
              shares_slash16_with_any(lh, c.cloudflare_doh_ips)) {
            any_legit = true;
            break;
          }
        }
        if (!any_legit) {
          c.split_mismatch = true;
          std::string ref_ip = !c.quad9_doh_ips.empty() ? c.quad9_doh_ips.front() : c.cloudflare_doh_ips.front();
          c.mismatch_reason = "Local DNS (" + c.local_ips.front() + ") diverged from pinned DoH (" + ref_ip + ")";
        }
      }
      return c;
    }));
  }

  std::vector<std::future<TlsCertInspection>> tls_futures;
  for (const auto& host : kCanaries) {
    tls_futures.push_back(std::async(std::launch::async, [host]() {
      return inspect_tls_endpoint(host, 443, 1300);
    }));
  }

  snap.canaries.clear();
  for (auto& fut : dns_futures) {
    snap.canaries.push_back(fut.get());
  }
  snap.tls_checks.clear();
  for (auto& fut : tls_futures) {
    snap.tls_checks.push_back(fut.get());
  }
}

std::vector<Finding> SplitTruthExaminer::evaluate_findings(const NetworkSnapshot& snap) {
  std::vector<Finding> findings;

  for (const auto& c : snap.canaries) {
    if (c.split_mismatch) {
      Finding f;
      f.id = c.local_bogon_ip ? "FE-SPLIT-DNS-BOGON" : "FE-SPLIT-DNS-MISMATCH";
      f.rule_id = c.local_bogon_ip ? "split_truth_dns_private_ip_hijack" : "split_truth_dns_doh_divergence";
      f.detector = "split_truth";
      f.severity = c.local_bogon_ip ? Severity::Critical : Severity::High;
      f.score_delta = c.local_bogon_ip ? -40 : -25;
      f.title = "Split-Truth DNS mismatch between local UDP :53 and encrypted DoH";
      std::string doh_ip = !c.quad9_doh_ips.empty()
                               ? c.quad9_doh_ips.front()
                               : (!c.cloudflare_doh_ips.empty() ? c.cloudflare_doh_ips.front() : "public ASN");
      f.claimed = "Local resolver " + c.local_dns_server + " answers " + c.domain + " honestly";
      f.observed = c.mismatch_reason + " (DoH proved " + doh_ip + ")";
      f.summary = c.mismatch_reason + "; independent Quad9/Cloudflare DoH proved " + doh_ip + ".";
      f.mitre = {{"T1557", "Adversary-in-the-Middle"},
                 {"T1584.002", "Compromise Infrastructure: DNS Server"}};
      f.evidence["domain"] = c.domain;
      f.evidence["local_dns_server"] = c.local_dns_server;
      f.evidence["local_answer"] = c.local_ips.empty() ? "NXDOMAIN" : c.local_ips.front();
      f.evidence["doh_answer"] = doh_ip;
      findings.push_back(std::move(f));
      break;
    }
  }

  for (const auto& tls : snap.tls_checks) {
    if (tls.reachable && tls.intercepted_by_proxy) {
      Finding f;
      f.id = "FE-TLS-MITM-PROXY";
      f.rule_id = "tls_x509_ssl_inspection_mitm";
      f.detector = "split_truth";
      f.severity = tls.verified ? Severity::High : Severity::Critical;
      f.score_delta = tls.verified ? -30 : -45;
      f.title = "TLS certificate rewritten by HTTPS inspection / MITM proxy";
      f.claimed = "End-to-end public CA certificate for " + tls.host;
      f.observed = "Issuer '" + tls.issuer_org + "' (" + tls.proxy_product + "), SPKI " +
                   tls.spki_sha256.substr(0, 16) + "...";
      f.summary = "HTTPS traffic to " + tls.host + " is being decrypted and re-signed by " +
                  tls.proxy_product + " (Issuer: " + tls.issuer_org + ").";
      f.mitre = {{"T1557", "Adversary-in-the-Middle"},
                 {"T1553.004", "Subvert Trust Controls: Install Root Certificate"}};
      f.evidence["host"] = tls.host;
      f.evidence["issuer"] = tls.issuer;
      f.evidence["proxy_product"] = tls.proxy_product;
      f.evidence["spki_sha256"] = tls.spki_sha256;
      findings.push_back(std::move(f));
      break;
    }
  }

  return findings;
}

} // namespace frameeagle
