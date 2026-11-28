#include "frameeagle/sha256.hpp"

#include <cstring>

namespace frameeagle {

namespace {

constexpr uint32_t kRoundConstants[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfc,  0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

constexpr inline uint32_t rotr(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32u - n));
}

constexpr inline uint32_t ch(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) ^ (~x & z);
}

constexpr inline uint32_t maj(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) ^ (x & z) ^ (y & z);
}

constexpr inline uint32_t ep0(uint32_t x) {
  return rotr(x, 2u) ^ rotr(x, 13u) ^ rotr(x, 22u);
}

constexpr inline uint32_t ep1(uint32_t x) {
  return rotr(x, 6u) ^ rotr(x, 11u) ^ rotr(x, 25u);
}

constexpr inline uint32_t sig0(uint32_t x) {
  return rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u);
}

constexpr inline uint32_t sig1(uint32_t x) {
  return rotr(x, 17u) ^ rotr(x, 19u) ^ (x >> 10u);
}

} // namespace

Sha256::Sha256() {
  state_[0] = 0x6a09e667u;
  state_[1] = 0xbb67ae85u;
  state_[2] = 0x3c6ef372u;
  state_[3] = 0xa54ff53au;
  state_[4] = 0x510e527fu;
  state_[5] = 0x9b05688cu;
  state_[6] = 0x1f83d9abu;
  state_[7] = 0x5be0cd19u;
  std::memset(buffer_, 0, sizeof(buffer_));
}

void Sha256::transform(const uint8_t block[64]) {
  uint32_t w[64];
  for (size_t i = 0; i < 16; ++i) {
    w[i] = (static_cast<uint32_t>(block[i * 4]) << 24u) |
           (static_cast<uint32_t>(block[i * 4 + 1]) << 16u) |
           (static_cast<uint32_t>(block[i * 4 + 2]) << 8u) |
           (static_cast<uint32_t>(block[i * 4 + 3]));
  }
  for (size_t i = 16; i < 64; ++i) {
    w[i] = sig1(w[i - 2]) + w[i - 7] + sig0(w[i - 15]) + w[i - 16];
  }

  uint32_t a = state_[0];
  uint32_t b = state_[1];
  uint32_t c = state_[2];
  uint32_t d = state_[3];
  uint32_t e = state_[4];
  uint32_t f = state_[5];
  uint32_t g = state_[6];
  uint32_t h = state_[7];

  for (size_t i = 0; i < 64; ++i) {
    uint32_t t1 = h + ep1(e) + ch(e, f, g) + kRoundConstants[i] + w[i];
    uint32_t t2 = ep0(a) + maj(a, b, c);
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }

  state_[0] += a;
  state_[1] += b;
  state_[2] += c;
  state_[3] += d;
  state_[4] += e;
  state_[5] += f;
  state_[6] += g;
  state_[7] += h;
}

void Sha256::update(const uint8_t* data, size_t len) {
  if (!data || len == 0 || finalized_) {
    return;
  }
  for (size_t i = 0; i < len; ++i) {
    buffer_[buflen_++] = data[i];
    if (buflen_ == 64) {
      transform(buffer_);
      bitlen_ += 512;
      buflen_ = 0;
    }
  }
}

void Sha256::update(std::string_view sv) {
  update(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
}

std::array<uint8_t, 32> Sha256::finalize() {
  std::array<uint8_t, 32> out{};
  if (!finalized_) {
    uint64_t total_bits = bitlen_ + static_cast<uint64_t>(buflen_) * 8u;
    buffer_[buflen_++] = 0x80u;
    if (buflen_ > 56) {
      while (buflen_ < 64) {
        buffer_[buflen_++] = 0x00u;
      }
      transform(buffer_);
      buflen_ = 0;
    }
    while (buflen_ < 56) {
      buffer_[buflen_++] = 0x00u;
    }
    for (int i = 7; i >= 0; --i) {
      buffer_[56 + (7 - i)] = static_cast<uint8_t>((total_bits >> (i * 8)) & 0xffu);
    }
    transform(buffer_);
    finalized_ = true;
  }

  for (size_t i = 0; i < 8; ++i) {
    out[i * 4] = static_cast<uint8_t>((state_[i] >> 24u) & 0xffu);
    out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16u) & 0xffu);
    out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8u) & 0xffu);
    out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xffu);
  }
  return out;
}

std::string Sha256::finalize_hex() {
  auto raw = finalize();
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (uint8_t b : raw) {
    out.push_back(kHex[(b >> 4u) & 0x0fu]);
    out.push_back(kHex[b & 0x0fu]);
  }
  return out;
}

std::string Sha256::hex(const uint8_t* data, size_t len) {
  Sha256 h;
  h.update(data, len);
  return h.finalize_hex();
}

std::string Sha256::hex(std::string_view sv) {
  Sha256 h;
  h.update(sv);
  return h.finalize_hex();
}

} // namespace frameeagle
