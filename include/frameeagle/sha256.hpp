#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace frameeagle {

class Sha256 {
public:
  Sha256();
  void update(const uint8_t* data, size_t len);
  void update(std::string_view sv);
  std::array<uint8_t, 32> finalize();
  std::string finalize_hex();

  static std::string hex(const uint8_t* data, size_t len);
  static std::string hex(std::string_view sv);

private:
  void transform(const uint8_t block[64]);

  uint32_t state_[8];
  uint64_t bitlen_ = 0;
  uint8_t buffer_[64];
  size_t buflen_ = 0;
  bool finalized_ = false;
};

} // namespace frameeagle
