#include "frameeagle/passport.hpp"
#include "frameeagle/audit.hpp"
#include "frameeagle/json.hpp"
#include "frameeagle/oui.hpp"
#include "frameeagle/sha256.hpp"

#include <chrono>
#include <fstream>
#include <sstream>

namespace frameeagle {

namespace {

double now_seconds() {
  using namespace std::chrono;
  return duration<double>(system_clock::now().time_since_epoch()).count();
}

JsonValue entry_to_json(const PassportEntry& e) {
  JsonValue o = JsonValue::object();
  o["network_key"] = e.network_key;
  o["ssid"] = e.ssid;
  o["gateway_ip"] = e.gateway_ip;
  o["gateway_mac"] = e.gateway_mac;
  o["gateway_vendor"] = e.gateway_vendor;
  o["primary_tls_issuer"] = e.primary_tls_issuer;
  o["fingerprint"] = e.fingerprint;
  o["fingerprint_short"] = e.fingerprint_short;
  o["trusted_at"] = e.trusted_at;
  return o;
}

PassportEntry entry_from_json(const std::string& key, const JsonValue& o) {
  PassportEntry e;
  e.network_key = o.at_or_null("network_key").as_string(key);
  e.ssid = o.at_or_null("ssid").as_string(key);
  e.gateway_ip = o.at_or_null("gateway_ip").as_string("");
  e.gateway_mac = lookup_mac_vendor(o.at_or_null("gateway_mac").as_string("")).normalized_mac;
  e.gateway_vendor = o.at_or_null("gateway_vendor").as_string("");
  e.primary_tls_issuer = o.at_or_null("primary_tls_issuer").as_string("");
  e.fingerprint = o.at_or_null("fingerprint").as_string("");
  if (e.fingerprint.empty()) {
    e.fingerprint = PassportStore::compute_fingerprint(
        e.ssid, e.gateway_ip, e.gateway_mac, e.gateway_vendor, e.primary_tls_issuer);
  }
  e.fingerprint_short = e.fingerprint.substr(0, 12);
  e.trusted_at = o.at_or_null("trusted_at").as_double(0.0);
  return e;
}

} // namespace

PassportStore::PassportStore(std::string root_dir)
    : root_dir_(root_dir.empty() ? AuditStore::default_home_dir() : std::move(root_dir)) {
  AuditStore::ensure_private_dir(root_dir_);
  load();
}

std::string PassportStore::file_path() const {
  return root_dir_ + "/known_networks.json";
}

std::string PassportStore::compute_fingerprint(const std::string& ssid,
                                               const std::string& gateway_ip,
                                               const std::string& gateway_mac,
                                               const std::string& gateway_vendor,
                                               const std::string& tls_issuer) {
  std::string norm_mac = lookup_mac_vendor(gateway_mac).normalized_mac;
  std::string canonical = "frameeagle.passport.v1|" + ssid + "|" + gateway_ip + "|" +
                          norm_mac + "|" + gateway_vendor + "|" + tls_issuer;
  return Sha256::hex(canonical);
}

void PassportStore::load() {
  entries_.clear();
  std::ifstream in(file_path());
  if (!in.is_open()) return;
  std::ostringstream ss;
  ss << in.rdbuf();
  auto parsed = JsonValue::parse(ss.str());
  if (!parsed || !parsed->is_object()) return;

  const JsonValue& map_node = parsed->contains("networks") && parsed->at_or_null("networks").is_object()
                                  ? parsed->at_or_null("networks")
                                  : *parsed;
  for (const auto& [k, v] : map_node.as_object()) {
    if (v.is_object()) {
      entries_[k] = entry_from_json(k, v);
    }
  }
}

bool PassportStore::save() const {
  JsonValue root = JsonValue::object();
  root["schema"] = "frameeagle.known_networks.v1";
  JsonValue nets = JsonValue::object();
  for (const auto& [k, e] : entries_) {
    nets[k] = entry_to_json(e);
  }
  root["networks"] = nets;
  return AuditStore::write_private_file(file_path(), root.dump_pretty(2) + "\n");
}

std::map<std::string, PassportEntry> PassportStore::list() const {
  return entries_;
}

PassportEntry PassportStore::trust_network(const std::string& ssid_or_key,
                                           const std::string& gateway_ip,
                                           const std::string& gateway_mac,
                                           const std::string& gateway_vendor,
                                           const std::string& primary_tls_issuer) {
  PassportEntry e;
  e.network_key = ssid_or_key;
  e.ssid = ssid_or_key;
  e.gateway_ip = gateway_ip;
  auto vi = lookup_mac_vendor(gateway_mac);
  e.gateway_mac = vi.normalized_mac;
  e.gateway_vendor = gateway_vendor.empty() ? vi.vendor : gateway_vendor;
  e.primary_tls_issuer = primary_tls_issuer;
  e.fingerprint = compute_fingerprint(
      e.ssid, e.gateway_ip, e.gateway_mac, e.gateway_vendor, e.primary_tls_issuer);
  e.fingerprint_short = e.fingerprint.substr(0, 12);
  e.trusted_at = now_seconds();
  entries_[e.network_key] = e;
  save();
  return e;
}

bool PassportStore::untrust_network(const std::string& ssid_or_key) {
  auto it = entries_.find(ssid_or_key);
  if (it == entries_.end()) return false;
  entries_.erase(it);
  return save();
}

std::vector<Finding> PassportStore::evaluate_drift(const NetworkSnapshot& net) const {
  std::vector<Finding> findings;
  if (entries_.empty()) return findings;

  std::string lookup_key = (!net.ssid.empty() && !net.ssid_redacted) ? net.ssid : "";
  auto it = lookup_key.empty() ? entries_.end() : entries_.find(lookup_key);
  if (it == entries_.end() && !net.gateway_ip.empty()) {
    // Also check fallback key "gw:<gateway_ip>" when SSID is redacted by macOS Location Services
    it = entries_.find("gw:" + net.gateway_ip);
  }
  if (it == entries_.end()) return findings;

  const PassportEntry& pinned = it->second;
  std::string live_mac = lookup_mac_vendor(net.gateway_mac).normalized_mac;

  if (!pinned.gateway_mac.empty() && !live_mac.empty() && live_mac != pinned.gateway_mac) {
    Finding f;
    f.id = "FE-PASSPORT-MAC-DRIFT";
    f.rule_id = "passport_evil_twin_gateway_mac";
    f.detector = "passport";
    f.severity = Severity::Critical;
    f.score_delta = -45;
    f.title = "Pinned network gateway hardware changed (Evil Twin / ARP Spoof)";
    f.claimed = "Trusted network '" + pinned.ssid + "' pinned to gateway " +
                pinned.gateway_mac + " (" + pinned.gateway_vendor + ")";
    f.observed = "Live gateway at " + net.gateway_ip + " answered from " +
                 live_mac + " (" + net.gateway_vendor + ")";
    f.summary = "Network '" + pinned.ssid + "' is using gateway MAC " + live_mac +
                " (" + net.gateway_vendor + ") instead of your pinned " + pinned.gateway_mac + ".";
    f.mitre = {{"T1557.004", "Adversary-in-the-Middle: Evil Twin"},
               {"T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning"}};
    f.evidence["ssid"] = pinned.ssid;
    f.evidence["pinned_gateway_mac"] = pinned.gateway_mac;
    f.evidence["pinned_vendor"] = pinned.gateway_vendor;
    f.evidence["live_gateway_mac"] = live_mac;
    f.evidence["live_vendor"] = net.gateway_vendor;
    f.evidence["pinned_fingerprint"] = pinned.fingerprint_short;
    findings.push_back(std::move(f));
  }

  if (!pinned.primary_tls_issuer.empty() && !net.tls_checks.empty()) {
    const auto& first_tls = net.tls_checks.front();
    if (first_tls.reachable && !first_tls.issuer_org.empty() &&
        first_tls.issuer_org != pinned.primary_tls_issuer &&
        first_tls.intercepted_by_proxy) {
      Finding f;
      f.id = "FE-PASSPORT-TLS-DRIFT";
      f.rule_id = "passport_tls_issuer_drift";
      f.detector = "passport";
      f.severity = Severity::High;
      f.score_delta = -30;
      f.title = "Pinned network TLS certificate authority changed";
      f.claimed = "Pinned TLS issuer '" + pinned.primary_tls_issuer + "'";
      f.observed = "Live TLS issuer '" + first_tls.issuer_org + "' on " + first_tls.host;
      f.summary = "Network '" + pinned.ssid + "' previously served direct TLS certificates from " +
                  pinned.primary_tls_issuer + ", but now rewrites them with " + first_tls.issuer_org + ".";
      f.mitre = {{"T1557", "Adversary-in-the-Middle"}};
      f.evidence["ssid"] = pinned.ssid;
      f.evidence["pinned_tls_issuer"] = pinned.primary_tls_issuer;
      f.evidence["live_tls_issuer"] = first_tls.issuer_org;
      findings.push_back(std::move(f));
    }
  }
  return findings;
}

bool PassportStore::export_to_file(const std::string& dest_path) const {
  JsonValue root = JsonValue::object();
  root["schema"] = "frameeagle.known_networks.v1";
  root["exported_at"] = now_seconds();
  JsonValue nets = JsonValue::object();
  for (const auto& [k, e] : entries_) {
    nets[k] = entry_to_json(e);
  }
  root["networks"] = nets;
  return AuditStore::write_private_file(dest_path, root.dump_pretty(2) + "\n");
}

size_t PassportStore::import_from_file(const std::string& src_path, bool merge) {
  std::ifstream in(src_path);
  if (!in.is_open()) return 0;
  std::ostringstream ss;
  ss << in.rdbuf();
  auto parsed = JsonValue::parse(ss.str());
  if (!parsed || !parsed->is_object()) return 0;

  const JsonValue& map_node = parsed->contains("networks") && parsed->at_or_null("networks").is_object()
                                  ? parsed->at_or_null("networks")
                                  : *parsed;
  if (!merge) entries_.clear();
  size_t count = 0;
  for (const auto& [k, v] : map_node.as_object()) {
    if (v.is_object()) {
      entries_[k] = entry_from_json(k, v);
      ++count;
    }
  }
  save();
  return count;
}

} // namespace frameeagle
