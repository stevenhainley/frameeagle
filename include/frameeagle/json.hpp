#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace frameeagle {

class JsonValue {
public:
  using Array = std::vector<JsonValue>;
  using Object = std::map<std::string, JsonValue>; // sorted keys by design

  JsonValue() : value_(nullptr) {}
  JsonValue(std::nullptr_t) : value_(nullptr) {}
  JsonValue(bool b) : value_(b) {}
  JsonValue(int v) : value_(static_cast<int64_t>(v)) {}
  JsonValue(int64_t v) : value_(v) {}
  JsonValue(uint64_t v) : value_(static_cast<int64_t>(v)) {}
  JsonValue(double v) : value_(v) {}
  JsonValue(const char* s) : value_(std::string(s ? s : "")) {}
  JsonValue(std::string s) : value_(std::move(s)) {}
  JsonValue(std::string_view sv) : value_(std::string(sv)) {}
  JsonValue(Array arr) : value_(std::move(arr)) {}
  JsonValue(Object obj) : value_(std::move(obj)) {}

  static JsonValue object() { return JsonValue(Object{}); }
  static JsonValue array() { return JsonValue(Array{}); }

  bool is_null() const { return std::holds_alternative<std::nullptr_t>(value_); }
  bool is_bool() const { return std::holds_alternative<bool>(value_); }
  bool is_int() const { return std::holds_alternative<int64_t>(value_); }
  bool is_double() const { return std::holds_alternative<double>(value_); }
  bool is_number() const { return is_int() || is_double(); }
  bool is_string() const { return std::holds_alternative<std::string>(value_); }
  bool is_array() const { return std::holds_alternative<Array>(value_); }
  bool is_object() const { return std::holds_alternative<Object>(value_); }

  bool as_bool(bool fallback = false) const;
  int64_t as_int(int64_t fallback = 0) const;
  double as_double(double fallback = 0.0) const;
  std::string as_string(std::string_view fallback = "") const;

  const Array& as_array() const;
  Array& as_array_mut();
  const Object& as_object() const;
  Object& as_object_mut();

  bool contains(const std::string& key) const;
  const JsonValue& at_or_null(const std::string& key) const;
  JsonValue& operator[](const std::string& key);
  void push_back(JsonValue val);

  // Compact canonical serialization (sorted keys, no extra spaces) used for SHA-256 audit chains
  std::string dump_canonical() const;
  // Pretty-printed JSON with 2-space indentation
  std::string dump_pretty(int indent = 2) const;

  static std::optional<JsonValue> parse(std::string_view input, std::string* error_out = nullptr);
  static std::string escape_string(std::string_view sv);

private:
  std::variant<std::nullptr_t, bool, int64_t, double, std::string, Array, Object> value_;
};

} // namespace frameeagle
