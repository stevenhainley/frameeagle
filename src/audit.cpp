#include "frameeagle/audit.hpp"
#include "frameeagle/sha256.hpp"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

namespace frameeagle {

namespace {

constexpr size_t kMaxAuditBytes = 5 * 1024 * 1024;

double now_epoch_seconds() {
  using namespace std::chrono;
  return duration<double>(system_clock::now().time_since_epoch()).count();
}

std::string epoch_to_iso_utc(double ts) {
  auto secs = static_cast<std::time_t>(ts);
  std::tm utc_tm{};
  gmtime_r(&secs, &utc_tm);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
  return std::string(buf);
}

std::string compute_entry_hash(const JsonValue& body) {
  return Sha256::hex(body.dump_canonical());
}

} // namespace

std::string AuditStore::default_home_dir() {
  if (const char* env = std::getenv("FRAMEEAGLE_HOME"); env && *env) {
    return std::string(env);
  }
  if (const char* home = std::getenv("HOME"); home && *home) {
    return std::string(home) + "/.frameeagle";
  }
  return ".frameeagle";
}

bool AuditStore::ensure_private_dir(const std::string& dir_path) {
  if (dir_path.empty()) return false;
  // Create parent directories progressively if needed
  std::string acc;
  for (size_t i = 0; i < dir_path.size(); ++i) {
    acc.push_back(dir_path[i]);
    if (dir_path[i] == '/' && acc.size() > 1) {
      ::mkdir(acc.c_str(), 0700);
    }
  }
  ::mkdir(dir_path.c_str(), 0700);
  ::chmod(dir_path.c_str(), S_IRWXU);
  struct stat st{};
  return ::stat(dir_path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool AuditStore::write_private_file(const std::string& file_path, const std::string& content) {
  auto slash = file_path.find_last_of('/');
  std::string dir = (slash == std::string::npos) ? "." : file_path.substr(0, slash);
  if (!ensure_private_dir(dir)) return false;

  std::string tmp_tpl = dir + "/.tmp-fe-XXXXXX";
  std::vector<char> mutable_tpl(tmp_tpl.begin(), tmp_tpl.end());
  mutable_tpl.push_back('\0');
  int fd = ::mkstemp(mutable_tpl.data());
  if (fd < 0) return false;

  ::fchmod(fd, S_IRUSR | S_IWUSR);
  const char* ptr = content.data();
  size_t rem = content.size();
  while (rem > 0) {
    ssize_t w = ::write(fd, ptr, rem);
    if (w <= 0) {
      ::close(fd);
      ::unlink(mutable_tpl.data());
      return false;
    }
    ptr += w;
    rem -= static_cast<size_t>(w);
  }
  ::fsync(fd);
  ::close(fd);

  if (::rename(mutable_tpl.data(), file_path.c_str()) != 0) {
    ::unlink(mutable_tpl.data());
    return false;
  }
  ::chmod(file_path.c_str(), S_IRUSR | S_IWUSR);
  return true;
}

AuditStore::AuditStore(std::string root_dir)
    : root_dir_(root_dir.empty() ? default_home_dir() : std::move(root_dir)) {
  ensure_private_dir(root_dir_);
}

std::string AuditStore::audit_path() const {
  return root_dir_ + "/audit.jsonl";
}

JsonValue AuditStore::append_event(const std::string& event,
                                   const JsonValue& details,
                                   std::optional<double> ts_override) {
  ensure_private_dir(root_dir_);
  const std::string path = audit_path();

  int64_t last_seq = 0;
  std::string prev_hash = kGenesisHash;
  std::string rotated_from;

  struct stat st{};
  if (::stat(path.c_str(), &st) == 0) {
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
      if (line.empty()) continue;
      auto parsed = JsonValue::parse(line);
      if (parsed && parsed->is_object()) {
        last_seq = parsed->at_or_null("seq").as_int(last_seq + 1);
        prev_hash = parsed->at_or_null("hash").as_string(prev_hash);
      }
    }
    in.close();
    if (static_cast<size_t>(st.st_size) >= kMaxAuditBytes) {
      rotated_from = prev_hash;
      std::string rot = path + ".1";
      ::rename(path.c_str(), rot.c_str());
      ::chmod(rot.c_str(), S_IRUSR | S_IWUSR);
      last_seq = 0;
      prev_hash = kGenesisHash;
    }
  }

  double ts = ts_override.value_or(now_epoch_seconds());
  int64_t ts_ms = static_cast<int64_t>(std::llround(ts * 1000.0));

  JsonValue det = details.is_object() ? details : JsonValue::object();
  if (!rotated_from.empty()) {
    det["rotated_from"] = rotated_from;
  }

  JsonValue body = JsonValue::object();
  body["details"] = det;
  body["event"] = event;
  body["iso"] = epoch_to_iso_utc(ts);
  body["prev_hash"] = prev_hash;
  body["seq"] = last_seq + 1;
  body["ts_ms"] = ts_ms;

  std::string digest = compute_entry_hash(body);
  JsonValue rec = body;
  rec["hash"] = digest;

  std::string serialized = rec.dump_canonical() + "\n";
  int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (fd >= 0) {
    ::fchmod(fd, S_IRUSR | S_IWUSR);
    const char* p = serialized.data();
    size_t rem = serialized.size();
    while (rem > 0) {
      ssize_t w = ::write(fd, p, rem);
      if (w <= 0) break;
      p += w;
      rem -= static_cast<size_t>(w);
    }
    ::close(fd);
    ::chmod(path.c_str(), S_IRUSR | S_IWUSR);
  }
  return rec;
}

std::vector<JsonValue> AuditStore::read_recent(size_t limit) const {
  std::vector<JsonValue> rows;
  std::ifstream in(audit_path());
  if (!in.is_open()) return rows;
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty()) continue;
    auto parsed = JsonValue::parse(line);
    if (parsed && parsed->is_object()) {
      rows.push_back(std::move(*parsed));
    }
  }
  if (limit > 0 && rows.size() > limit) {
    rows.erase(rows.begin(), rows.begin() + static_cast<std::ptrdiff_t>(rows.size() - limit));
  }
  return rows;
}

AuditVerification AuditStore::verify() const {
  AuditVerification res;
  res.head_hash = kGenesisHash;

  const std::string path = audit_path();
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) {
    res.ok = true;
    res.entries = 0;
    return res;
  }

  std::ifstream in(path);
  if (!in.is_open()) {
    res.ok = false;
    res.broken_at = 1;
    res.reason = "unable to open audit.jsonl";
    return res;
  }

  std::string expected_prev = kGenesisHash;
  size_t count = 0;
  size_t line_no = 0;
  std::string line;
  while (std::getline(in, line)) {
    ++line_no;
    // Trim CR/LF/spaces
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
      line.pop_back();
    }
    if (line.empty()) continue;

    std::string parse_err;
    auto parsed = JsonValue::parse(line, &parse_err);
    if (!parsed || !parsed->is_object()) {
      res.ok = false;
      res.entries = count;
      res.broken_at = line_no;
      res.reason = "corrupt JSON record: " + (parse_err.empty() ? "not an object" : parse_err);
      res.head_hash = expected_prev;
      return res;
    }

    ++count;
    int64_t seq = parsed->at_or_null("seq").as_int(-1);
    if (seq != static_cast<int64_t>(count)) {
      res.ok = false;
      res.entries = count;
      res.broken_at = count;
      res.reason = "sequence gap: expected " + std::to_string(count) + ", got " + std::to_string(seq);
      res.head_hash = expected_prev;
      return res;
    }

    std::string prev = parsed->at_or_null("prev_hash").as_string("");
    if (prev != expected_prev) {
      res.ok = false;
      res.entries = count;
      res.broken_at = count;
      res.reason = "prev_hash chain mismatch";
      res.head_hash = expected_prev;
      return res;
    }

    std::string claimed = parsed->at_or_null("hash").as_string("");
    JsonValue body = JsonValue::object();
    for (const auto& [k, v] : parsed->as_object()) {
      if (k != "hash") body[k] = v;
    }
    std::string actual = compute_entry_hash(body);
    if (claimed != actual) {
      res.ok = false;
      res.entries = count;
      res.broken_at = count;
      res.reason = "entry SHA-256 hash mismatch";
      res.head_hash = expected_prev;
      return res;
    }
    expected_prev = actual;
  }

  res.ok = true;
  res.entries = count;
  res.head_hash = expected_prev;
  return res;
}

} // namespace frameeagle
