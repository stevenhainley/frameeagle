#include "frameeagle/json.hpp"
#include "frameeagle/types.hpp"

#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <sstream>

namespace frameeagle {

std::string severity_to_string(Severity s) {
  switch (s) {
    case Severity::Info: return "Info";
    case Severity::Low: return "Low";
    case Severity::Medium: return "Medium";
    case Severity::High: return "High";
    case Severity::Critical: return "Critical";
  }
  return "Medium";
}

int severity_to_ocsf_id(Severity s) {
  return static_cast<int>(s);
}

std::string trust_band_to_word(TrustBand b) {
  switch (b) {
    case TrustBand::Trusted: return "TRUSTED";
    case TrustBand::Guarded: return "GUARDED";
    case TrustBand::Intercepted: return "INTERCEPTED";
  }
  return "TRUSTED";
}

bool JsonValue::as_bool(bool fallback) const {
  if (auto* p = std::get_if<bool>(&value_)) return *p;
  return fallback;
}

int64_t JsonValue::as_int(int64_t fallback) const {
  if (auto* p = std::get_if<int64_t>(&value_)) return *p;
  if (auto* d = std::get_if<double>(&value_)) return static_cast<int64_t>(*d);
  return fallback;
}

double JsonValue::as_double(double fallback) const {
  if (auto* d = std::get_if<double>(&value_)) return *d;
  if (auto* p = std::get_if<int64_t>(&value_)) return static_cast<double>(*p);
  return fallback;
}

std::string JsonValue::as_string(std::string_view fallback) const {
  if (auto* s = std::get_if<std::string>(&value_)) return *s;
  return std::string(fallback);
}

const JsonValue::Array& JsonValue::as_array() const {
  static const Array kEmpty;
  if (auto* a = std::get_if<Array>(&value_)) return *a;
  return kEmpty;
}

JsonValue::Array& JsonValue::as_array_mut() {
  if (!is_array()) value_ = Array{};
  return std::get<Array>(value_);
}

const JsonValue::Object& JsonValue::as_object() const {
  static const Object kEmpty;
  if (auto* o = std::get_if<Object>(&value_)) return *o;
  return kEmpty;
}

JsonValue::Object& JsonValue::as_object_mut() {
  if (!is_object()) value_ = Object{};
  return std::get<Object>(value_);
}

bool JsonValue::contains(const std::string& key) const {
  if (auto* o = std::get_if<Object>(&value_)) {
    return o->find(key) != o->end();
  }
  return false;
}

const JsonValue& JsonValue::at_or_null(const std::string& key) const {
  static const JsonValue kNull;
  if (auto* o = std::get_if<Object>(&value_)) {
    auto it = o->find(key);
    if (it != o->end()) return it->second;
  }
  return kNull;
}

JsonValue& JsonValue::operator[](const std::string& key) {
  if (!is_object()) value_ = Object{};
  return std::get<Object>(value_)[key];
}

void JsonValue::push_back(JsonValue val) {
  if (!is_array()) value_ = Array{};
  std::get<Array>(value_).push_back(std::move(val));
}

std::string JsonValue::escape_string(std::string_view sv) {
  std::string out;
  out.reserve(sv.size() + 4);
  out.push_back('"');
  for (unsigned char c : sv) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

namespace {

std::string format_double(double d) {
  if (!std::isfinite(d)) return "0";
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.6g", d);
  // Keep precision up to 3-6 decimal places cleanly without trailing zeroes
  std::ostringstream oss;
  oss.precision(12);
  oss << d;
  return oss.str();
}

void dump_impl(const JsonValue& v, std::string& out, int indent, int depth) {
  if (v.is_null()) {
    out += "null";
  } else if (v.is_bool()) {
    out += v.as_bool() ? "true" : "false";
  } else if (v.is_int()) {
    out += std::to_string(v.as_int());
  } else if (v.is_double()) {
    out += format_double(v.as_double());
  } else if (v.is_string()) {
    out += JsonValue::escape_string(v.as_string());
  } else if (v.is_array()) {
    const auto& arr = v.as_array();
    if (arr.empty()) {
      out += "[]";
      return;
    }
    out.push_back('[');
    for (size_t i = 0; i < arr.size(); ++i) {
      if (indent > 0) {
        out.push_back('\n');
        out.append(static_cast<size_t>((depth + 1) * indent), ' ');
      }
      dump_impl(arr[i], out, indent, depth + 1);
      if (i + 1 < arr.size()) out.push_back(',');
    }
    if (indent > 0) {
      out.push_back('\n');
      out.append(static_cast<size_t>(depth * indent), ' ');
    }
    out.push_back(']');
  } else if (v.is_object()) {
    const auto& obj = v.as_object();
    if (obj.empty()) {
      out += "{}";
      return;
    }
    out.push_back('{');
    size_t idx = 0;
    for (const auto& [k, val] : obj) {
      if (indent > 0) {
        out.push_back('\n');
        out.append(static_cast<size_t>((depth + 1) * indent), ' ');
      }
      out += JsonValue::escape_string(k);
      out.push_back(':');
      if (indent > 0) out.push_back(' ');
      dump_impl(val, out, indent, depth + 1);
      if (++idx < obj.size()) out.push_back(',');
    }
    if (indent > 0) {
      out.push_back('\n');
      out.append(static_cast<size_t>(depth * indent), ' ');
    }
    out.push_back('}');
  }
}

class Parser {
public:
  explicit Parser(std::string_view s) : s_(s) {}

  std::optional<JsonValue> parse_root(std::string* err) {
    skip_ws();
    auto val = parse_value(0, err);
    if (!val) return std::nullopt;
    skip_ws();
    if (pos_ != s_.size()) {
      if (err) *err = "trailing characters after JSON root";
      return std::nullopt;
    }
    return val;
  }

private:
  void skip_ws() {
    while (pos_ < s_.size()) {
      char c = s_[pos_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  std::optional<JsonValue> parse_value(int depth, std::string* err) {
    if (depth > 64) {
      if (err) *err = "JSON nesting depth exceeded";
      return std::nullopt;
    }
    skip_ws();
    if (pos_ >= s_.size()) {
      if (err) *err = "unexpected end of JSON";
      return std::nullopt;
    }
    char c = s_[pos_];
    if (c == '"') {
      auto str = parse_string(err);
      if (!str) return std::nullopt;
      return JsonValue(std::move(*str));
    }
    if (c == '{') return parse_object(depth + 1, err);
    if (c == '[') return parse_array(depth + 1, err);
    if (c == 't') {
      if (s_.substr(pos_, 4) == "true") {
        pos_ += 4;
        return JsonValue(true);
      }
      if (err) *err = "invalid literal";
      return std::nullopt;
    }
    if (c == 'f') {
      if (s_.substr(pos_, 5) == "false") {
        pos_ += 5;
        return JsonValue(false);
      }
      if (err) *err = "invalid literal";
      return std::nullopt;
    }
    if (c == 'n') {
      if (s_.substr(pos_, 4) == "null") {
        pos_ += 4;
        return JsonValue(nullptr);
      }
      if (err) *err = "invalid literal";
      return std::nullopt;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return parse_number(err);
    }
    if (err) *err = "unexpected character in JSON";
    return std::nullopt;
  }

  std::optional<std::string> parse_string(std::string* err) {
    if (pos_ >= s_.size() || s_[pos_] != '"') return std::nullopt;
    ++pos_;
    std::string out;
    while (pos_ < s_.size()) {
      char c = s_[pos_++];
      if (c == '"') return out;
      if (static_cast<unsigned char>(c) < 0x20) {
        if (err) *err = "unescaped control character in JSON string";
        return std::nullopt;
      }
      if (c == '\\') {
        if (pos_ >= s_.size()) {
          if (err) *err = "unterminated escape in JSON string";
          return std::nullopt;
        }
        char esc = s_[pos_++];
        switch (esc) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': {
            if (pos_ + 4 > s_.size()) {
              if (err) *err = "short unicode escape";
              return std::nullopt;
            }
            uint32_t cp = 0;
            for (int i = 0; i < 4; ++i) {
              char h = s_[pos_++];
              cp <<= 4u;
              if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
              else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(10 + h - 'a');
              else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(10 + h - 'A');
              else {
                if (err) *err = "invalid hex digit in unicode escape";
                return std::nullopt;
              }
            }
            if (cp < 0x80) {
              out.push_back(static_cast<char>(cp));
            } else if (cp < 0x800) {
              out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
              out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
            } else {
              out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
              out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
              out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
            }
            break;
          }
          default:
            if (err) *err = "invalid escape character";
            return std::nullopt;
        }
      } else {
        out.push_back(c);
      }
    }
    if (err) *err = "unterminated JSON string";
    return std::nullopt;
  }

  std::optional<JsonValue> parse_number(std::string* err) {
    size_t start = pos_;
    if (s_[pos_] == '-') ++pos_;
    if (pos_ >= s_.size() || !(s_[pos_] >= '0' && s_[pos_] <= '9')) {
      if (err) *err = "invalid JSON number";
      return std::nullopt;
    }
    while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    bool is_float = false;
    if (pos_ < s_.size() && s_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= s_.size() || !(s_[pos_] >= '0' && s_[pos_] <= '9')) {
        if (err) *err = "invalid fractional JSON number";
        return std::nullopt;
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
      if (pos_ >= s_.size() || !(s_[pos_] >= '0' && s_[pos_] <= '9')) {
        if (err) *err = "invalid exponent in JSON number";
        return std::nullopt;
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    std::string token(s_.substr(start, pos_ - start));
    if (!is_float) {
      int64_t val = 0;
      auto res = std::from_chars(token.data(), token.data() + token.size(), val);
      if (res.ec == std::errc() && res.ptr == token.data() + token.size()) {
        return JsonValue(val);
      }
    }
    char* endp = nullptr;
    double d = std::strtod(token.c_str(), &endp);
    if (!endp || endp != token.c_str() + token.size()) {
      if (err) *err = "failed to parse JSON number";
      return std::nullopt;
    }
    return JsonValue(d);
  }

  std::optional<JsonValue> parse_array(int depth, std::string* err) {
    ++pos_; // '['
    skip_ws();
    JsonValue::Array arr;
    if (pos_ < s_.size() && s_[pos_] == ']') {
      ++pos_;
      return JsonValue(std::move(arr));
    }
    while (pos_ < s_.size()) {
      auto v = parse_value(depth, err);
      if (!v) return std::nullopt;
      arr.push_back(std::move(*v));
      skip_ws();
      if (pos_ < s_.size() && s_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (pos_ < s_.size() && s_[pos_] == ']') {
        ++pos_;
        return JsonValue(std::move(arr));
      }
      if (err) *err = "expected ',' or ']' in JSON array";
      return std::nullopt;
    }
    if (err) *err = "unterminated JSON array";
    return std::nullopt;
  }

  std::optional<JsonValue> parse_object(int depth, std::string* err) {
    ++pos_; // '{'
    skip_ws();
    JsonValue::Object obj;
    if (pos_ < s_.size() && s_[pos_] == '}') {
      ++pos_;
      return JsonValue(std::move(obj));
    }
    while (pos_ < s_.size()) {
      skip_ws();
      auto k = parse_string(err);
      if (!k) return std::nullopt;
      skip_ws();
      if (pos_ >= s_.size() || s_[pos_] != ':') {
        if (err) *err = "expected ':' after JSON object key";
        return std::nullopt;
      }
      ++pos_;
      auto v = parse_value(depth, err);
      if (!v) return std::nullopt;
      obj[*k] = std::move(*v);
      skip_ws();
      if (pos_ < s_.size() && s_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (pos_ < s_.size() && s_[pos_] == '}') {
        ++pos_;
        return JsonValue(std::move(obj));
      }
      if (err) *err = "expected ',' or '}' in JSON object";
      return std::nullopt;
    }
    if (err) *err = "unterminated JSON object";
    return std::nullopt;
  }

  std::string_view s_;
  size_t pos_ = 0;
};

} // namespace

std::string JsonValue::dump_canonical() const {
  std::string out;
  dump_impl(*this, out, 0, 0);
  return out;
}

std::string JsonValue::dump_pretty(int indent) const {
  std::string out;
  dump_impl(*this, out, indent, 0);
  return out;
}

std::optional<JsonValue> JsonValue::parse(std::string_view input, std::string* error_out) {
  Parser p(input);
  return p.parse_root(error_out);
}

} // namespace frameeagle
