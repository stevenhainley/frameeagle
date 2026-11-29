#include "frameeagle/eagle_art.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <sstream>

namespace frameeagle {

namespace {

constexpr char kGlyphs[16] = {
    ' ', '.', ':', '-', '=', '+', '*', 'x', '%', '&', '#', '@',
    '/', '\\', '|', '_'
};
constexpr int kDensityCount = 12;

constexpr double kBayer4x4[16] = {
     0.0 / 16.0 - 0.5,  8.0 / 16.0 - 0.5,  2.0 / 16.0 - 0.5, 10.0 / 16.0 - 0.5,
    12.0 / 16.0 - 0.5,  4.0 / 16.0 - 0.5, 14.0 / 16.0 - 0.5,  6.0 / 16.0 - 0.5,
     3.0 / 16.0 - 0.5, 11.0 / 16.0 - 0.5,  1.0 / 16.0 - 0.5,  9.0 / 16.0 - 0.5,
    15.0 / 16.0 - 0.5,  7.0 / 16.0 - 0.5, 13.0 / 16.0 - 0.5,  5.0 / 16.0 - 0.5
};

constexpr double kPi = 3.14159265358979323846;

inline double clampd(double v, double lo, double hi) {
  return v < lo ? lo : (v > hi ? hi : v);
}

inline double lerpd(double a, double b, double t) {
  return a + (b - a) * t;
}

inline double smoothstepd(double e0, double e1, double x) {
  const double t = clampd((x - e0) / (e1 - e0), 0.0, 1.0);
  return t * t * (3.0 - 2.0 * t);
}

// Unsigned 32-bit hash (100% defined under C++20 UBSan, zero signed overflow)
inline double hash2u(int ix, int iy) {
  uint32_t ux = static_cast<uint32_t>(ix);
  uint32_t uy = static_cast<uint32_t>(iy);
  uint32_t n = ux * 374761393u + uy * 668265263u;
  n = (n ^ (n >> 13u)) * 1274126177u;
  n = n ^ (n >> 16u);
  return static_cast<double>(n) / 4294967295.0;
}

double vnoise(double x, double y) {
  const int ix = static_cast<int>(std::floor(x));
  const int iy = static_cast<int>(std::floor(y));
  const double fx = x - static_cast<double>(ix);
  const double fy = y - static_cast<double>(iy);
  const double ux = fx * fx * (3.0 - 2.0 * fx);
  const double uy = fy * fy * (3.0 - 2.0 * fy);
  const double a = hash2u(ix, iy);
  const double b = hash2u(ix + 1, iy);
  const double c = hash2u(ix, iy + 1);
  const double d = hash2u(ix + 1, iy + 1);
  return lerpd(lerpd(a, b, ux), lerpd(c, d, ux), uy);
}

double fbm_orbital(double x, double y) {
  double v = 0.50 * vnoise(x, y);
  v += 0.30 * vnoise(x * 2.13 + 13.7, y * 2.13 - 9.2);
  v += 0.20 * vnoise(x * 4.41 - 5.3,  y * 4.41 + 17.1);
  return v;
}

inline uint8_t to_byte(double v) {
  return static_cast<uint8_t>(clampd(std::round(v), 0.0, 255.0));
}

EagleEyeParams params_from_phase(int gaze_phase, bool alert) {
  EagleEyeParams p{};
  p.threat = alert ? 1.0 : 0.0;
  p.squint = alert ? 0.68 : 0.08;
  p.pupil_radius = alert ? 0.138 : 0.192;
  if (gaze_phase == 4) {
    p.blink = 0.96;
  } else if (!alert) {
    switch (gaze_phase & 3) {
      case 1: p.gx =  0.22; p.gy = -0.04; break;
      case 3: p.gx = -0.22; p.gy =  0.03; break;
      default: p.gx = 0.0;  p.gy =  0.0;  break;
    }
  }
  return p;
}

} // namespace

EagleCellSample EagleArt::shade_eye_cell(double u,
                                         double v,
                                         int col,
                                         int row,
                                         const EagleEyeParams& params) {
  const double threat = clampd(params.threat, 0.0, 1.0);
  const double blink  = clampd(params.blink, 0.0, 1.0);
  const double squint = clampd(params.squint, 0.0, 1.0);
  const double gx     = params.gx;
  const double gy     = params.gy;
  const double pupil_r = clampd(params.pupil_radius, 0.105, 0.265);

  const int b_idx = ((row & 3) << 2) | (col & 3);
  const double bayer = kBayer4x4[b_idx];
  const double cell_grain = hash2u(col * 3 + 17, row * 7 + 53) - 0.5;

  const double x = u * 0.90;
  const double y = v * 0.86 + 0.02;
  const double xn = clampd(x / 1.02, -1.0, 1.0);
  const double arch_base = std::max(0.0, 1.0 - xn * xn * 0.80);

  const double raptor_slope = (0.024 + 0.092 * threat) * (0.12 - x * 0.62);
  const double upper_open = -0.445 * std::pow(arch_base, 0.72) + 0.035 + raptor_slope + squint * 0.095;
  const double lower_open =  0.345 * std::pow(arch_base, 0.56) - 0.008 - squint * 0.055 - threat * 0.028;

  const double closed_mid = lower_open * 0.70 + upper_open * 0.30 + 0.025;
  const double upper_lid_y = lerpd(upper_open, closed_mid - 0.004, blink);
  const double lower_lid_y = lerpd(lower_open, closed_mid + 0.004, blink);

  double r = 0.0, g = 0.0, b = 0.0, bg_mul = 0.16;
  int g_idx = 0;

  if (y > upper_lid_y && y < lower_lid_y && (lower_lid_y - upper_lid_y) > 0.008) {
    // 3D Spherical Eyeball + Anatomical Eagle Iris + Corneal Window Reflection
    constexpr double kBallRadius = 0.98;
    const double sy = y + 0.022;
    const double nx = x / kBallRadius;
    const double ny = sy / kBallRadius;
    const double r2 = nx * nx + ny * ny;
    const double nz = std::sqrt(std::max(0.03, 1.0 - r2));

    const double g_len = std::sqrt(gx * gx + gy * gy + 1.0);
    const double Gx = gx / g_len, Gy = gy / g_len, Gz = 1.0 / g_len;

    const double rx_len = std::sqrt(1.0 + Gx * Gx);
    const double RxX = 1.0 / rx_len, RxY = 0.0, RxZ = -Gx / rx_len;
    const double UyX = Gy * RxZ - Gz * RxY;
    const double UyY = Gz * RxX - Gx * RxZ;
    const double UyZ = Gx * RxY - Gy * RxX;

    const double cos_theta = clampd(nx * Gx + ny * Gy + nz * Gz, -1.0, 1.0);
    const double theta = std::acos(cos_theta);
    const double ix = nx * RxX + ny * RxY + nz * RxZ;
    const double iy = nx * UyX + ny * UyY + nz * UyZ;
    const double polar = std::atan2(iy, ix);

    constexpr double kThetaIris = 0.605;
    const double u_iris = theta / kThetaIris;

    const double d_top = y - upper_lid_y;
    const double d_bot = lower_lid_y - y;
    const double lid_shadow = 1.0 - 0.78 * std::exp(-d_top * 16.5);
    const double bot_shadow = 1.0 - 0.18 * std::exp(-d_bot * 24.0);
    const double corner_ao  = clampd(1.0 - std::pow(std::abs(x) / 0.99, 3.1) * 0.78, 0.14, 1.0);
    const double sphere_lit = 0.74 + 0.30 * clampd(-0.18 * nx - 0.24 * ny + 0.94 * nz, 0.0, 1.0);
    const double total_ao   = lid_shadow * bot_shadow * corner_ao;

    if (u_iris <= 1.03) {
      const double u_pupil = pupil_r / kThetaIris;
      const double pupil_edge = smoothstepd(u_pupil - 0.016, u_pupil + 0.016, u_iris);
      const double s = clampd((u_iris - u_pupil) / std::max(0.15, 1.0 - u_pupil), 0.0, 1.0);

      const double col_wave = 0.26 + 0.032 * std::sin(polar * 15.0 + 1.3 * std::cos(polar * 6.0));
      const double col_peak = std::exp(-std::pow((s - col_wave) / 0.15, 2.0));

      const double warp_a = polar + 0.06 * std::sin(s * 10.0 + polar * 4.0);
      const double spoke_hi  = 0.5 + 0.5 * std::sin(warp_a * 76.0 + std::cos(s * 12.0) * 0.5);
      const double spoke_med = 0.5 + 0.5 * std::cos(warp_a * 38.0 - 0.7 * std::sin(polar * 9.0));
      const double spoke_lo  = 0.5 + 0.5 * std::sin(polar * 17.0 + 1.9);
      const double crypt_env = smoothstepd(0.12, 0.30, s) * (1.0 - smoothstepd(0.64, 0.86, s));
      const double crypt_ray = std::pow(0.5 + 0.5 * std::sin(warp_a * 24.0 + 0.7 * std::cos(polar * 5.0)), 3.2);
      const double crypts    = crypt_ray * crypt_env;
      const double furrows   = 0.5 + 0.5 * std::sin(s * 26.0 + 0.4 * std::sin(polar * 8.0));
      const double rad_noise = vnoise(std::cos(polar) * (1.5 + s * 16.0) + 21.0,
                                      std::sin(polar) * (1.5 + s * 16.0) + 37.0);

      double fiber = spoke_hi * 0.40 + spoke_med * 0.34 + spoke_lo * 0.16 + furrows * 0.10;
      fiber = clampd(fiber * (0.78 + 0.42 * rad_noise) - crypts * 0.44 + col_peak * 0.30 + cell_grain * 0.10, 0.0, 1.0);

      const double caustic = 0.80 + 0.32 * clampd(0.26 * ix + 0.30 * iy + 0.62, 0.0, 1.2);

      double tr_r = 0.0, tr_g = 0.0, tr_b = 0.0;
      if (s < 0.055) {
        const double rt = s / 0.055;
        tr_r = lerpd(226.0, 202.0, rt);
        tr_g = lerpd(146.0, 236.0, rt);
        tr_b = lerpd(42.0,   64.0, rt);
      } else {
        const double outer_t = smoothstepd(0.28, 0.88, s);
        const double hi_r = lerpd(206.0, 172.0, outer_t);
        const double hi_g = lerpd(255.0, 168.0, outer_t);
        const double hi_b = lerpd(72.0,   58.0, outer_t);
        const double lo_r = lerpd(48.0,   58.0, outer_t);
        const double lo_g = lerpd(68.0,   52.0, outer_t);
        const double lo_b = lerpd(22.0,   20.0, outer_t);
        tr_r = lerpd(lo_r, hi_r, fiber) + col_peak * 28.0;
        tr_g = lerpd(lo_g, hi_g, fiber) + col_peak * 22.0;
        tr_b = lerpd(lo_b, hi_b, fiber) + col_peak * 20.0;
      }

      double al_r = 0.0, al_g = 0.0, al_b = 0.0;
      if (s < 0.06) {
        al_r = 255.0; al_g = 166.0; al_b = 42.0;
      } else {
        const double a_out = smoothstepd(0.26, 0.88, s);
        const double ah_r = lerpd(255.0, 218.0, a_out);
        const double ah_g = lerpd(124.0,  38.0, a_out);
        const double ah_b = lerpd(44.0,   28.0, a_out);
        al_r = lerpd(52.0, ah_r, fiber) + col_peak * 34.0;
        al_g = lerpd(10.0, ah_g, fiber) + col_peak * 48.0;
        al_b = lerpd(10.0, ah_b, fiber) + col_peak * 14.0;
      }

      double ir_r = lerpd(tr_r, al_r, threat) * caustic;
      double ir_g = lerpd(tr_g, al_g, threat) * caustic;
      double ir_b = lerpd(tr_b, al_b, threat) * caustic;

      const double limbal = smoothstepd(0.81, 0.95, s);
      ir_r = lerpd(ir_r, 12.0, limbal * 0.93);
      ir_g = lerpd(ir_g, 15.0, limbal * 0.93);
      ir_b = lerpd(ir_b, 12.0, limbal * 0.92);

      r = lerpd(2.0, ir_r * total_ao, pupil_edge);
      g = lerpd(3.0, ir_g * total_ao, pupil_edge);
      b = lerpd(5.0, ir_b * total_ao, pupil_edge);
      bg_mul = lerpd(0.01, lerpd(0.24, 0.05, limbal), pupil_edge);

      if (u_iris > 0.985) {
        const double scl_mix = smoothstepd(0.985, 1.03, u_iris);
        const double sc_b = sphere_lit * total_ao;
        r = lerpd(r, 218.0 * sc_b, scl_mix);
        g = lerpd(g, 245.0 * sc_b, scl_mix);
        b = lerpd(b, 255.0 * std::min(1.0, sc_b * 1.08), scl_mix);
        bg_mul = lerpd(bg_mul, 0.26, scl_mix);
      }
    } else {
      const double scl_micro = 0.92 + 0.16 * vnoise(x * 34.0 + 5.0, y * 34.0 + 9.0) + cell_grain * 0.08;
      const double iris_prox = std::exp(-std::max(0.0, u_iris - 1.0) * 1.45);
      const double sc_light = clampd(sphere_lit * total_ao * scl_micro * (0.88 + 0.24 * iris_prox), 0.0, 1.05);

      r = 212.0 * sc_light;
      g = 242.0 * sc_light;
      b = 255.0 * std::min(1.0, sc_light * 1.12);

      const double corner_dist = smoothstepd(0.54, 0.94, std::abs(x));
      if (corner_dist > 0.01) {
        const double v_ang = y * 17.0 + std::sin(x * 21.0) * 1.4 + vnoise(x * 19.0, y * 19.0) * 2.3;
        const double vein = std::pow(std::max(0.0, std::sin(v_ang * 2.5)), 15.0) * corner_dist * (0.24 + 0.44 * threat);
        r = lerpd(r, 178.0 * total_ao, vein);
        g = lerpd(g,  64.0 * total_ao, vein);
        b = lerpd(b,  74.0 * total_ao, vein);
      }

      const double caruncle = smoothstepd(-0.78, -0.95, x) * (1.0 - smoothstepd(0.18, 0.32, std::abs(y - 0.02)));
      if (caruncle > 0.01) {
        r = lerpd(r, 112.0 * lid_shadow, caruncle * 0.70);
        g = lerpd(g,  58.0 * lid_shadow, caruncle * 0.70);
        b = lerpd(b,  66.0 * lid_shadow, caruncle * 0.70);
      }
      bg_mul = 0.25;
    }

    // Purkinje 1st-image wet corneal window reflection + lower-lid tear meniscus
    const double cx = nx - gx * 0.25;
    const double cy = ny - gy * 0.21;
    const double wx = (cx + 0.195) / 0.102;
    const double wy = (cy + 0.138) / 0.072;
    const double win_dist = std::pow(std::abs(wx + wy * 0.16), 2.5) + std::pow(std::abs(wy - wx * 0.10), 2.5);
    const double spec_core = (1.0 - smoothstepd(0.52, 1.15, win_dist)) * smoothstepd(0.01, 0.065, d_top);
    const double halo_dist2 = (cx + 0.195) * (cx + 0.195) + (cy + 0.138) * (cy + 0.138);
    const double spec_halo = std::exp(-halo_dist2 / 0.018) * 0.62 * smoothstepd(0.005, 0.05, d_top);

    const double s2_dist2 = (cx - 0.185) * (cx - 0.185) + (cy - 0.130) * (cy - 0.130);
    const double spec_pin = std::exp(-s2_dist2 / 0.0010) * 0.56 * smoothstepd(0.01, 0.05, d_bot);
    const double tear_rim = std::exp(-std::pow((d_bot - 0.012) / 0.011, 2.0)) * (0.55 + 0.35 * nz) * corner_ao;

    const double halo_amt = clampd(spec_halo + tear_rim * 0.65, 0.0, 1.0);
    r = lerpd(r, 196.0, halo_amt);
    g = lerpd(g, 244.0, halo_amt);
    b = lerpd(b, 255.0, halo_amt);

    const double core_amt = clampd(spec_core + spec_pin + tear_rim * 0.42, 0.0, 1.0);
    r = lerpd(r, 255.0, core_amt);
    g = lerpd(g, 255.0, core_amt);
    b = lerpd(b, 255.0, core_amt);
    if (core_amt > 0.25) bg_mul = std::max(bg_mul, 0.34 * core_amt);

    const double lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0;
    const double q_lum = clampd(lum + bayer * 0.085, 0.0, 0.999);
    g_idx = static_cast<int>(q_lum * kDensityCount);
    if (u_iris < (pupil_r / kThetaIris) - 0.016 && core_amt < 0.07 && halo_amt < 0.09) {
      g_idx = 0;
    }
  } else {
    // Sculpted Raptor Brow Ridge, Crease, Lashes & Mezzotint Orbital Plumage
    double tone = 0.0;
    int dir_glyph = -1;

    const double fbm = fbm_orbital(x * 22.0 + 7.4, y * 26.0 - 3.8);
    const double fine_pore = vnoise(x * 68.0 - 11.0, y * 74.0 + 23.0);
    const double f_angle = std::atan2(y * 1.1, x * 0.95);
    const double rad_dist = std::sqrt(x * x + y * y * 1.2);
    const double feather_scales = 0.5 + 0.5 * std::sin(rad_dist * 48.0 - std::cos(f_angle * 16.0) * 1.8 + fbm * 2.5);
    const double tex = clampd(fbm * 0.48 + fine_pore * 0.28 + feather_scales * 0.24 + cell_grain * 0.22, 0.04, 1.0);

    if (y <= upper_lid_y) {
      const double d_up = upper_lid_y - y;
      const double crease_dist = (0.195 - 0.040 * xn * xn - 0.052 * threat) * (1.0 - 0.32 * blink);

      if (d_up < 0.024) {
        tone = 0.03 + 0.05 * tex;
      } else if (d_up < crease_dist) {
        const double ft = (d_up - 0.024) / std::max(0.04, crease_dist - 0.024);
        const double fold_cyl = std::pow(std::sin(ft * kPi), 0.78);
        const double crease_dip = smoothstepd(0.76, 1.0, ft);
        tone = (0.20 + 0.58 * fold_cyl) * (1.0 - 0.86 * crease_dip);
        tone *= (0.66 + 0.62 * tex);

        if (d_up < 0.165) {
          const double lash_sweep = x * 0.92;
          const double lash_phase = (x + (d_up - 0.016) * lash_sweep * 1.75) * 23.0;
          const double lash_wave = std::pow(0.5 + 0.5 * std::sin(lash_phase * kPi), 6.5);
          const double lash_fade = (1.0 - smoothstepd(0.025, 0.16, d_up)) * (1.0 - std::pow(std::abs(xn), 3.2) * 0.35);
          const double lash_hit = lash_wave * lash_fade;
          if (lash_hit > 0.28) {
            tone *= std::max(0.06, 1.0 - 0.92 * lash_hit);
            if (lash_hit > 0.46) {
              dir_glyph = lash_sweep < -0.24 ? 13 : (lash_sweep > 0.24 ? 12 : 14);
            }
          }
        }
      } else {
        const double b_dist = d_up - crease_dist;
        const double sulcus_ao = smoothstepd(0.0, 0.048, b_dist);
        const double brow_arch = std::exp(-std::pow((b_dist - 0.13) / 0.24, 2.0));
        const double top_vig = 1.0 - smoothstepd(0.26, 0.68, b_dist) * 0.56;
        const double key_lit = 0.92 - 0.16 * x;
        const double plume = 0.5 + 0.5 * std::sin((x * 36.0 - b_dist * x * 38.0) + fbm * 3.4);

        tone = sulcus_ao * (0.22 + 0.54 * brow_arch) * top_vig * key_lit;
        tone = tone * (0.52 + 0.64 * tex + 0.22 * plume);
      }
    } else {
      const double d_lo = y - lower_lid_y;
      const double lo_crease = 0.145 - 0.028 * xn * xn;

      if (d_lo < 0.020) {
        tone = 0.07 + 0.09 * tex;
      } else if (d_lo < lo_crease) {
        const double lt = (d_lo - 0.020) / std::max(0.04, lo_crease - 0.020);
        const double lo_cyl = std::pow(std::sin(lt * kPi), 0.82);
        const double lo_groove = smoothstepd(0.74, 1.0, lt);
        tone = (0.20 + 0.48 * lo_cyl) * (1.0 - 0.55 * lo_groove);
        tone *= (0.64 + 0.64 * tex);

        if (d_lo < 0.085) {
          const double lo_lash = std::pow(0.5 + 0.5 * std::sin((x - d_lo * x * 1.35) * 27.0 * kPi), 8.5);
          const double lo_hit = lo_lash * (1.0 - d_lo / 0.085);
          if (lo_hit > 0.34) tone *= 0.28;
        }
      } else {
        const double c_dist = d_lo - lo_crease;
        const double groove_rec = 0.62 + 0.38 * smoothstepd(0.0, 0.055, c_dist);
        const double cheek_lit = std::exp(-std::pow((c_dist - 0.11) / 0.36, 2.0));
        const double bot_vig = 1.0 - smoothstepd(0.22, 0.64, c_dist) * 0.60;
        const double vert_striae = 0.5 + 0.5 * std::sin(x * 58.0 + std::sin(y * 22.0) * 1.1 + fbm * 3.2);

        tone = groove_rec * (0.20 + 0.42 * cheek_lit) * bot_vig * (0.92 - 0.12 * x);
        tone = tone * (0.50 + 0.62 * tex + 0.28 * vert_striae);
      }
    }

    const double side_falloff = 1.0 - std::pow(std::abs(x), 2.4) * 0.42;
    tone = clampd(tone * side_falloff, 0.02, 0.96);

    const double t_curve = std::pow(tone, 0.90);
    r = lerpd(8.0,  218.0, t_curve) + threat * tone * 24.0;
    g = lerpd(10.0, 224.0, t_curve) - threat * tone * 7.0;
    b = lerpd(15.0, 236.0, t_curve) - threat * tone * 11.0;
    bg_mul = 0.12;

    const double lum = clampd(tone + bayer * 0.12 + cell_grain * 0.08, 0.01, 0.999);
    g_idx = dir_glyph >= 0 ? dir_glyph : std::max(1, static_cast<int>(lum * kDensityCount));
  }

  EagleCellSample s{};
  s.fg_r = to_byte(r);
  s.fg_g = to_byte(g);
  s.fg_b = to_byte(b);
  s.bg_r = to_byte(r * bg_mul + 3.0);
  s.bg_g = to_byte(g * bg_mul + 4.0);
  s.bg_b = to_byte(b * bg_mul + 7.0);
  s.glyph = kGlyphs[std::clamp(g_idx, 0, 15)];
  return s;
}

std::vector<std::string> EagleArt::render_ansi_eagle_eye(int cols,
                                                         int rows,
                                                         const EagleEyeParams& params) {
  cols = std::clamp(cols, 32, 220);
  rows = std::clamp(rows, 12, 110);

  // Terminal cells are ~1:2.05 (width:height), so scale normalized axes to keep iris circular!
  const double phys_w = static_cast<double>(cols);
  const double phys_h = static_cast<double>(rows) * 2.02;
  const double aspect = phys_w / phys_h;
  const double scale_x = aspect >= 1.0 ? aspect : 1.0;
  const double scale_y = aspect <  1.0 ? (1.0 / aspect) : 1.0;

  std::vector<std::string> lines;
  lines.reserve(static_cast<size_t>(rows));

  char seq[64];
  for (int row = 0; row < rows; ++row) {
    const double v = (((static_cast<double>(row) + 0.5) / static_cast<double>(rows)) * 2.0 - 1.0) * scale_y;
    std::string line;
    line.reserve(static_cast<size_t>(cols) * 26u + 8u);

    int prev_fr = -1, prev_fg = -1, prev_fb = -1;
    int prev_br = -1, prev_bg = -1, prev_bb = -1;

    for (int col = 0; col < cols; ++col) {
      const double u = (((static_cast<double>(col) + 0.5) / static_cast<double>(cols)) * 2.0 - 1.0) * scale_x;
      const EagleCellSample cell = shade_eye_cell(u, v, col, row, params);

      // Quantize subtle RGB jitter by 2 levels to cut ANSI escape byte volume while keeping full 24-bit richness
      const int fr = cell.fg_r & ~1;
      const int fg = cell.fg_g & ~1;
      const int fb = cell.fg_b & ~1;
      const int br = cell.bg_r & ~1;
      const int bg = cell.bg_g & ~1;
      const int bb = cell.bg_b & ~1;

      if (fr != prev_fr || fg != prev_fg || fb != prev_fb ||
          br != prev_br || bg != prev_bg || bb != prev_bb) {
        const int n = std::snprintf(
            seq, sizeof(seq), "\033[38;2;%d;%d;%d;48;2;%d;%d;%dm",
            fr, fg, fb, br, bg, bb);
        if (n > 0) {
          line.append(seq, static_cast<size_t>(n));
        }
        prev_fr = fr; prev_fg = fg; prev_fb = fb;
        prev_br = br; prev_bg = bg; prev_bb = bb;
      }
      line.push_back(cell.glyph);
    }
    line.append("\033[0m");
    lines.push_back(std::move(line));
  }
  return lines;
}

std::vector<std::string> EagleArt::render_ansi_eagle(int gaze_phase, bool alert) {
  return render_ansi_eagle_eye(84, 24, params_from_phase(gaze_phase, alert));
}

std::string EagleArt::render_html_ascii_plate(int gaze_phase, bool alert) {
  const EagleEyeParams p = params_from_phase(gaze_phase, alert);
  constexpr int kCols = 84;
  constexpr int kRows = 42;
  std::ostringstream oss;

  for (int row = 0; row < kRows; ++row) {
    const double v = ((static_cast<double>(row) + 0.5) / static_cast<double>(kRows)) * 2.0 - 1.0;
    bool in_bold = false;
    for (int col = 0; col < kCols; ++col) {
      const double u = (((static_cast<double>(col) + 0.5) / static_cast<double>(kCols)) * 2.0 - 1.0) * 1.05;
      const EagleCellSample c = shade_eye_cell(u, v, col, row, p);
      // Highlight iris & bright corneal specular in <b> accent tags for pure-text plate mode
      const bool hi = (alert ? (c.fg_r > 150 && c.fg_r > c.fg_b + 45)
                             : (c.fg_g > 150 && c.fg_g > c.fg_b + 35)) ||
                      (c.fg_r > 235 && c.fg_g > 235 && c.fg_b > 235);
      if (hi && !in_bold) {
        oss << "<b>";
        in_bold = true;
      } else if (!hi && in_bold) {
        oss << "</b>";
        in_bold = false;
      }
      if (c.glyph == '&') {
        oss << "&amp;";
      } else {
        oss << c.glyph;
      }
    }
    if (in_bold) oss << "</b>";
    if (row + 1 < kRows) oss << "\n";
  }
  return oss.str();
}

} // namespace frameeagle
