"""Builds FrameEagle v0.2.0 macOS squircle AppIcon-1024.png and @2x HUD screenshots.

Features the procedural 3D Raymarched TrueColor ASCII Eagle Eye rendered with
bundled JetBrainsMono.ttf glyphs at @2x Retina resolution:
  - assets/AppIcon-1024.png (1024x1024 macOS superellipse squircle)
  - docs/screens/overview-trusted.png (1640x1120 @2x Retina)
  - docs/screens/overview-intercepted.png (1640x1120 @2x Retina)
"""
import math
import os
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FONTS_DIR = os.path.join(ROOT, "ui", "fonts")
ASSETS_DIR = os.path.join(ROOT, "assets")
SCREENS_DIR = os.path.join(ROOT, "docs", "screens")

NAVY_TOP, NAVY, NAVY_EDGE = (14, 18, 34), (6, 9, 18), (52, 62, 102)
LIME = (198, 255, 61)       # #C6FF3D sh. industries electric lime
CRIMSON = (255, 69, 58)     # #FF453A alert crimson
PAPER = (11, 14, 23)        # #0B0E17
PAPER_2 = (6, 8, 15)        # #06080F
RULE = (37, 46, 71)
CONTROL = (74, 85, 120)
TEXT = (246, 244, 238)
MUTED = (169, 177, 199)
FAINT = (132, 141, 168)

GLYPHS = [" ", ".", ":", "-", "=", "+", "*", "x", "%", "&", "#", "@", "/", "\\", "|", "_"]
DENSITY_COUNT = 12
BAYER_4X4 = [
     0 / 16 - 0.5,  8 / 16 - 0.5,  2 / 16 - 0.5, 10 / 16 - 0.5,
    12 / 16 - 0.5,  4 / 16 - 0.5, 14 / 16 - 0.5,  6 / 16 - 0.5,
     3 / 16 - 0.5, 11 / 16 - 0.5,  1 / 16 - 0.5,  9 / 16 - 0.5,
    15 / 16 - 0.5,  7 / 16 - 0.5, 13 / 16 - 0.5,  5 / 16 - 0.5,
]


def clamp(v, lo, hi):
    return lo if v < lo else (hi if v > hi else v)


def lerp(a, b, t):
    return a + (b - a) * t


def smoothstep(e0, e1, x):
    t = clamp((x - e0) / (e1 - e0), 0.0, 1.0)
    return t * t * (3.0 - 2.0 * t)


def hash2(ix, iy):
    ux = ix & 0xFFFFFFFF
    uy = iy & 0xFFFFFFFF
    n = (ux * 374761393 + uy * 668265263) & 0xFFFFFFFF
    n = ((n ^ (n >> 13)) * 1274126177) & 0xFFFFFFFF
    n = (n ^ (n >> 16)) & 0xFFFFFFFF
    return n / 4294967295.0


def vnoise(x, y):
    ix = math.floor(x)
    iy = math.floor(y)
    fx = x - ix
    fy = y - iy
    ux = fx * fx * (3.0 - 2.0 * fx)
    uy = fy * fy * (3.0 - 2.0 * fy)
    a = hash2(ix, iy)
    b = hash2(ix + 1, iy)
    c = hash2(ix, iy + 1)
    d = hash2(ix + 1, iy + 1)
    return lerp(lerp(a, b, ux), lerp(c, d, ux), uy)


def fbm_orbital(x, y):
    return (
        0.50 * vnoise(x, y)
        + 0.30 * vnoise(x * 2.13 + 13.7, y * 2.13 - 9.2)
        + 0.20 * vnoise(x * 4.41 - 5.3, y * 4.41 + 17.1)
    )


def shade_eye_cell(u, v, col, row, threat=0.0, gx=0.0, gy=0.0):
    squint = 0.68 if threat > 0.5 else 0.06
    pupil_r = lerp(0.192, 0.138, threat)
    bayer = BAYER_4X4[((row & 3) << 2) | (col & 3)]
    cell_grain = hash2(col * 3 + 17, row * 7 + 53) - 0.5

    x = u * 0.90
    y = v * 0.86 + 0.02
    xn = clamp(x / 1.02, -1.0, 1.0)
    arch_base = max(0.0, 1.0 - xn * xn * 0.80)

    raptor_slope = (0.024 + 0.092 * threat) * (0.12 - x * 0.62)
    upper_lid_y = -0.445 * (arch_base ** 0.72) + 0.035 + raptor_slope + squint * 0.095
    lower_lid_y = 0.345 * (arch_base ** 0.56) - 0.008 - squint * 0.055 - threat * 0.028

    r = g = b = 0.0
    bg_mul = 0.16
    g_idx = 0

    if upper_lid_y < y < lower_lid_y and (lower_lid_y - upper_lid_y) > 0.008:
        r_ball = 0.98
        nx = x / r_ball
        ny = (y + 0.022) / r_ball
        nz = math.sqrt(max(0.03, 1.0 - nx * nx - ny * ny))

        g_len = math.sqrt(gx * gx + gy * gy + 1.0)
        Gx, Gy, Gz = gx / g_len, gy / g_len, 1.0 / g_len
        rx_len = math.sqrt(1.0 + Gx * Gx)
        RxX, RxZ = 1.0 / rx_len, -Gx / rx_len
        UyX, UyY, UyZ = Gy * RxZ, Gz * RxX - Gx * RxZ, -Gy * RxX

        theta = math.acos(clamp(nx * Gx + ny * Gy + nz * Gz, -1.0, 1.0))
        ix = nx * RxX + nz * RxZ
        iy = nx * UyX + ny * UyY + nz * UyZ
        polar = math.atan2(iy, ix)

        theta_iris = 0.605
        u_iris = theta / theta_iris

        d_top = y - upper_lid_y
        d_bot = lower_lid_y - y
        lid_shadow = 1.0 - 0.78 * math.exp(-d_top * 16.5)
        bot_shadow = 1.0 - 0.18 * math.exp(-d_bot * 24.0)
        corner_ao = clamp(1.0 - ((abs(x) / 0.99) ** 3.1) * 0.78, 0.14, 1.0)
        sphere_lit = 0.74 + 0.30 * clamp(-0.18 * nx - 0.24 * ny + 0.94 * nz, 0.0, 1.0)
        total_ao = lid_shadow * bot_shadow * corner_ao

        if u_iris <= 1.03:
            u_pupil = pupil_r / theta_iris
            pupil_edge = smoothstep(u_pupil - 0.016, u_pupil + 0.016, u_iris)
            s = clamp((u_iris - u_pupil) / max(0.15, 1.0 - u_pupil), 0.0, 1.0)

            col_wave = 0.26 + 0.032 * math.sin(polar * 15.0 + 1.3 * math.cos(polar * 6.0))
            col_peak = math.exp(-(((s - col_wave) / 0.15) ** 2.0))

            warp_a = polar + 0.06 * math.sin(s * 10.0 + polar * 4.0)
            spoke_hi = 0.5 + 0.5 * math.sin(warp_a * 76.0 + math.cos(s * 12.0) * 0.5)
            spoke_med = 0.5 + 0.5 * math.cos(warp_a * 38.0 - 0.7 * math.sin(polar * 9.0))
            spoke_lo = 0.5 + 0.5 * math.sin(polar * 17.0 + 1.9)
            crypt_env = smoothstep(0.12, 0.30, s) * (1.0 - smoothstep(0.64, 0.86, s))
            crypts = ((0.5 + 0.5 * math.sin(warp_a * 24.0 + 0.7 * math.cos(polar * 5.0))) ** 3.2) * crypt_env
            furrows = 0.5 + 0.5 * math.sin(s * 26.0 + 0.4 * math.sin(polar * 8.0))
            rad_noise = vnoise(
                math.cos(polar) * (1.5 + s * 16.0) + 21.0,
                math.sin(polar) * (1.5 + s * 16.0) + 37.0,
            )

            fiber = spoke_hi * 0.40 + spoke_med * 0.34 + spoke_lo * 0.16 + furrows * 0.10
            fiber = clamp(
                fiber * (0.78 + 0.42 * rad_noise) - crypts * 0.44 + col_peak * 0.30 + cell_grain * 0.10,
                0.0,
                1.0,
            )
            caustic = 0.80 + 0.32 * clamp(0.26 * ix + 0.30 * iy + 0.62, 0.0, 1.2)

            if s < 0.055:
                rt = s / 0.055
                tr_r, tr_g, tr_b = lerp(226, 202, rt), lerp(146, 236, rt), lerp(42, 64, rt)
            else:
                outer_t = smoothstep(0.28, 0.88, s)
                tr_r = lerp(lerp(48, 58, outer_t), lerp(206, 172, outer_t), fiber) + col_peak * 28.0
                tr_g = lerp(lerp(68, 52, outer_t), lerp(255, 168, outer_t), fiber) + col_peak * 22.0
                tr_b = lerp(lerp(22, 20, outer_t), lerp(72, 58, outer_t), fiber) + col_peak * 20.0

            if s < 0.06:
                al_r, al_g, al_b = 255.0, 166.0, 42.0
            else:
                a_out = smoothstep(0.26, 0.88, s)
                al_r = lerp(52, lerp(255, 218, a_out), fiber) + col_peak * 34.0
                al_g = lerp(10, lerp(124, 38, a_out), fiber) + col_peak * 48.0
                al_b = lerp(10, lerp(44, 28, a_out), fiber) + col_peak * 14.0

            ir_r = lerp(tr_r, al_r, threat) * caustic
            ir_g = lerp(tr_g, al_g, threat) * caustic
            ir_b = lerp(tr_b, al_b, threat) * caustic

            limbal = smoothstep(0.81, 0.95, s)
            ir_r = lerp(ir_r, 12.0, limbal * 0.93)
            ir_g = lerp(ir_g, 15.0, limbal * 0.93)
            ir_b = lerp(ir_b, 12.0, limbal * 0.92)

            r = lerp(2.0, ir_r * total_ao, pupil_edge)
            g = lerp(3.0, ir_g * total_ao, pupil_edge)
            b = lerp(5.0, ir_b * total_ao, pupil_edge)
            bg_mul = lerp(0.01, lerp(0.24, 0.05, limbal), pupil_edge)

            if u_iris > 0.985:
                scl_mix = smoothstep(0.985, 1.03, u_iris)
                sc_b = sphere_lit * total_ao
                r = lerp(r, 218.0 * sc_b, scl_mix)
                g = lerp(g, 245.0 * sc_b, scl_mix)
                b = lerp(b, 255.0 * min(1.0, sc_b * 1.08), scl_mix)
                bg_mul = lerp(bg_mul, 0.26, scl_mix)
        else:
            scl_micro = 0.92 + 0.16 * vnoise(x * 34.0 + 5.0, y * 34.0 + 9.0) + cell_grain * 0.08
            iris_prox = math.exp(-max(0.0, u_iris - 1.0) * 1.45)
            sc_light = clamp(sphere_lit * total_ao * scl_micro * (0.88 + 0.24 * iris_prox), 0.0, 1.05)

            r = 212.0 * sc_light
            g = 242.0 * sc_light
            b = 255.0 * min(1.0, sc_light * 1.12)

            corner_dist = smoothstep(0.54, 0.94, abs(x))
            if corner_dist > 0.01:
                v_ang = y * 17.0 + math.sin(x * 21.0) * 1.4 + vnoise(x * 19.0, y * 19.0) * 2.3
                vein = (max(0.0, math.sin(v_ang * 2.5)) ** 15.0) * corner_dist * (0.24 + 0.44 * threat)
                r = lerp(r, 178.0 * total_ao, vein)
                g = lerp(g, 64.0 * total_ao, vein)
                b = lerp(b, 74.0 * total_ao, vein)

            caruncle = smoothstep(-0.78, -0.95, x) * (1.0 - smoothstep(0.18, 0.32, abs(y - 0.02)))
            if caruncle > 0.01:
                r = lerp(r, 112.0 * lid_shadow, caruncle * 0.70)
                g = lerp(g, 58.0 * lid_shadow, caruncle * 0.70)
                b = lerp(b, 66.0 * lid_shadow, caruncle * 0.70)
            bg_mul = 0.25

        cx = nx - gx * 0.25
        cy = ny - gy * 0.21
        wx = (cx + 0.195) / 0.102
        wy = (cy + 0.138) / 0.072
        win_dist = (abs(wx + wy * 0.16) ** 2.5) + (abs(wy - wx * 0.10) ** 2.5)
        spec_core = (1.0 - smoothstep(0.52, 1.15, win_dist)) * smoothstep(0.01, 0.065, d_top)
        spec_halo = math.exp(-(((cx + 0.195) ** 2) + ((cy + 0.138) ** 2)) / 0.018) * 0.62 * smoothstep(0.005, 0.05, d_top)
        spec_pin = math.exp(-(((cx - 0.185) ** 2) + ((cy - 0.130) ** 2)) / 0.0010) * 0.56 * smoothstep(0.01, 0.05, d_bot)
        tear_rim = math.exp(-(((d_bot - 0.012) / 0.011) ** 2.0)) * (0.55 + 0.35 * nz) * corner_ao

        halo_amt = clamp(spec_halo + tear_rim * 0.65, 0.0, 1.0)
        r = lerp(r, 196.0, halo_amt)
        g = lerp(g, 244.0, halo_amt)
        b = lerp(b, 255.0, halo_amt)

        core_amt = clamp(spec_core + spec_pin + tear_rim * 0.42, 0.0, 1.0)
        r = lerp(r, 255.0, core_amt)
        g = lerp(g, 255.0, core_amt)
        b = lerp(b, 255.0, core_amt)
        if core_amt > 0.25:
            bg_mul = max(bg_mul, 0.34 * core_amt)

        lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0
        g_idx = int(clamp(lum + bayer * 0.085, 0.0, 0.999) * DENSITY_COUNT)
        if u_iris < (pupil_r / theta_iris) - 0.016 and core_amt < 0.07 and halo_amt < 0.09:
            g_idx = 0
    else:
        tone = 0.0
        dir_glyph = -1
        fbm = fbm_orbital(x * 22.0 + 7.4, y * 26.0 - 3.8)
        fine_pore = vnoise(x * 68.0 - 11.0, y * 74.0 + 23.0)
        f_angle = math.atan2(y * 1.1, x * 0.95)
        rad_dist = math.sqrt(x * x + y * y * 1.2)
        feather_scales = 0.5 + 0.5 * math.sin(rad_dist * 48.0 - math.cos(f_angle * 16.0) * 1.8 + fbm * 2.5)
        tex = clamp(fbm * 0.48 + fine_pore * 0.28 + feather_scales * 0.24 + cell_grain * 0.22, 0.04, 1.0)

        if y <= upper_lid_y:
            d_up = upper_lid_y - y
            crease_dist = 0.195 - 0.040 * xn * xn - 0.052 * threat
            if d_up < 0.024:
                tone = 0.03 + 0.05 * tex
            elif d_up < crease_dist:
                ft = (d_up - 0.024) / max(0.04, crease_dist - 0.024)
                tone = (0.20 + 0.58 * (math.sin(ft * math.pi) ** 0.78)) * (1.0 - 0.86 * smoothstep(0.76, 1.0, ft))
                tone *= 0.66 + 0.62 * tex
                if d_up < 0.165:
                    lash_sweep = x * 0.92
                    lash_wave = (0.5 + 0.5 * math.sin((x + (d_up - 0.016) * lash_sweep * 1.75) * 23.0 * math.pi)) ** 6.5
                    lash_hit = lash_wave * (1.0 - smoothstep(0.025, 0.16, d_up)) * (1.0 - (abs(xn) ** 3.2) * 0.35)
                    if lash_hit > 0.28:
                        tone *= max(0.06, 1.0 - 0.92 * lash_hit)
                        if lash_hit > 0.46:
                            dir_glyph = 13 if lash_sweep < -0.24 else (12 if lash_sweep > 0.24 else 14)
            else:
                b_dist = d_up - crease_dist
                sulcus_ao = smoothstep(0.0, 0.048, b_dist)
                brow_arch = math.exp(-(((b_dist - 0.13) / 0.24) ** 2.0))
                top_vig = 1.0 - smoothstep(0.26, 0.68, b_dist) * 0.56
                plume = 0.5 + 0.5 * math.sin((x * 36.0 - b_dist * x * 38.0) + fbm * 3.4)
                tone = sulcus_ao * (0.22 + 0.54 * brow_arch) * top_vig * (0.92 - 0.16 * x) * (0.52 + 0.64 * tex + 0.22 * plume)
        else:
            d_lo = y - lower_lid_y
            lo_crease = 0.145 - 0.028 * xn * xn
            if d_lo < 0.020:
                tone = 0.07 + 0.09 * tex
            elif d_lo < lo_crease:
                lt = (d_lo - 0.020) / max(0.04, lo_crease - 0.020)
                tone = (0.20 + 0.48 * (math.sin(lt * math.pi) ** 0.82)) * (1.0 - 0.55 * smoothstep(0.74, 1.0, lt))
                tone *= 0.64 + 0.64 * tex
                if d_lo < 0.085:
                    lo_hit = ((0.5 + 0.5 * math.sin((x - d_lo * x * 1.35) * 27.0 * math.pi)) ** 8.5) * (1.0 - d_lo / 0.085)
                    if lo_hit > 0.34:
                        tone *= 0.28
            else:
                c_dist = d_lo - lo_crease
                groove_rec = 0.62 + 0.38 * smoothstep(0.0, 0.055, c_dist)
                cheek_lit = math.exp(-(((c_dist - 0.11) / 0.36) ** 2.0))
                bot_vig = 1.0 - smoothstep(0.22, 0.64, c_dist) * 0.60
                vert_striae = 0.5 + 0.5 * math.sin(x * 58.0 + math.sin(y * 22.0) * 1.1 + fbm * 3.2)
                tone = groove_rec * (0.20 + 0.42 * cheek_lit) * bot_vig * (0.92 - 0.12 * x) * (0.50 + 0.62 * tex + 0.28 * vert_striae)

        tone = clamp(tone * (1.0 - (abs(x) ** 2.4) * 0.42), 0.02, 0.96)
        t_curve = tone ** 0.90
        r = lerp(8.0, 218.0, t_curve) + threat * tone * 24.0
        g = lerp(10.0, 224.0, t_curve) - threat * tone * 7.0
        b = lerp(15.0, 236.0, t_curve) - threat * tone * 11.0
        bg_mul = 0.12

        lum = clamp(tone + bayer * 0.12 + cell_grain * 0.08, 0.01, 0.999)
        g_idx = dir_glyph if dir_glyph >= 0 else max(1, int(lum * DENSITY_COUNT))

    fg = (int(clamp(round(r), 0, 255)), int(clamp(round(g), 0, 255)), int(clamp(round(b), 0, 255)))
    bg = (
        int(clamp(round(r * bg_mul + 3), 0, 255)),
        int(clamp(round(g * bg_mul + 4), 0, 255)),
        int(clamp(round(b * bg_mul + 7), 0, 255)),
    )
    return fg, bg, g_idx


def render_ascii_eye_surface(cols, rows, cw, ch, threat=0.0, zoom=1.0):
    """Renders an ultra-sharp TrueColor ASCII Eagle Eye PIL Image of size (cols*cw, rows*ch)."""
    w, h = cols * cw, rows * ch
    f_glyph = ImageFont.truetype(os.path.join(FONTS_DIR, "JetBrainsMono.ttf"), max(6, round(ch * 0.96)))

    # Pre-bake grayscale glyph alpha masks once
    masks = []
    for ch_str in GLYPHS:
        m = Image.new("L", (cw, ch), 0)
        if ch_str != " ":
            md = ImageDraw.Draw(m)
            bbox = md.textbbox((0, 0), ch_str, font=f_glyph)
            tw = bbox[2] - bbox[0]
            th = bbox[3] - bbox[1]
            tx = (cw - tw) / 2.0 - bbox[0]
            ty = (ch - th) / 2.0 - bbox[1]
            md.text((tx, ty), ch_str, font=f_glyph, fill=255)
            m = m.point(lambda a: min(255, round(((a / 255.0) ** 0.72) * 255.0)))
        masks.append(m)

    im = Image.new("RGB", (w, h), PAPER_2)
    draw = ImageDraw.Draw(im)
    aspect = w / float(h)
    scale_x = (aspect if aspect >= 1.0 else 1.0) / zoom
    scale_y = ((1.0 / aspect) if aspect < 1.0 else 1.0) / zoom

    for row in range(rows):
        v = (((row + 0.5) / rows) * 2.0 - 1.0) * scale_y
        y0 = row * ch
        for col in range(cols):
            u = (((col + 0.5) / cols) * 2.0 - 1.0) * scale_x
            fg, bg, g_idx = shade_eye_cell(u, v, col, row, threat=threat)
            x0 = col * cw
            draw.rectangle([x0, y0, x0 + cw - 1, y0 + ch - 1], fill=bg)
            if g_idx > 0:
                im.paste(fg, (x0, y0), masks[g_idx])
    return im


def squircle(size, box, ss=4, n=5.0):
    x0, y0, x1, y1 = (v * ss + (0.5 if i < 2 else -0.5) for i, v in enumerate(box))
    cx, cy, rx, ry = (x0 + x1) / 2, (y0 + y1) / 2, (x1 - x0) / 2, (y1 - y0) / 2
    arc = lambda v: math.copysign(abs(v) ** (2 / n), v)
    pts = [
        (cx + rx * arc(math.cos(math.tau * i / 720)), cy + ry * arc(math.sin(math.tau * i / 720)))
        for i in range(720)
    ]
    m = Image.new("L", (size * ss, size * ss), 0)
    ImageDraw.Draw(m).polygon(pts, fill=255)
    return m.resize((size, size), Image.LANCZOS)


def build_app_icon(size=1024):
    margin = max(1, int(size * 100 / 1024))  # 824px macOS squircle on 1024 canvas
    tile = size - 2 * margin
    mask = squircle(size, (margin, margin, size - margin, size - margin))
    icon = Image.new("RGBA", (size, size), (0, 0, 0, 0))

    shadow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    shadow.putalpha(
        ImageChops.offset(mask, 0, round(size * 0.010))
        .filter(ImageFilter.GaussianBlur(size * 0.012))
        .point(lambda v: v * 3 // 10)
    )
    icon.alpha_composite(shadow)

    # Render bold close-up 3D ASCII Eagle Eye (zoomed 1.18x so the glowing #C6FF3D iris commands the icon!)
    eye_raw = render_ascii_eye_surface(cols=88, rows=68, cw=10, ch=13, threat=0.0, zoom=1.18)
    eye_resized = eye_raw.resize((tile, tile), Image.LANCZOS).convert("RGBA")

    canvas_eye = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas_eye.paste(eye_resized, (margin, margin))
    canvas_eye.putalpha(mask)
    icon.alpha_composite(canvas_eye)

    # Crisp hairline squircle bezel
    inset = margin + max(2, size // 340)
    ring = ImageChops.subtract(mask, squircle(size, (inset, inset, size - inset, size - inset)))
    rim = Image.new("RGBA", (size, size), (198, 255, 61, 0))
    rim.putalpha(ring.point(lambda v: int(v * 0.42)))
    icon.alpha_composite(rim)
    return icon


def render_hud_screenshot(intercepted=False):
    """Renders @2x Retina (1640x1120) overview screenshot matching shindustries og:image dimensions."""
    W, H = 1640, 1120
    im = Image.new("RGBA", (W, H), PAPER + (255,))
    d = ImageDraw.Draw(im)

    f_disp = ImageFont.truetype(os.path.join(FONTS_DIR, "SofiaSansExtraCondensed.ttf"), 146)
    f_btn = ImageFont.truetype(os.path.join(FONTS_DIR, "SofiaSansExtraCondensed.ttf"), 34)
    f_nav_btn = ImageFont.truetype(os.path.join(FONTS_DIR, "SofiaSansExtraCondensed.ttf"), 29)
    f_body = ImageFont.truetype(os.path.join(FONTS_DIR, "HankenGrotesk.ttf"), 28)
    f_small = ImageFont.truetype(os.path.join(FONTS_DIR, "HankenGrotesk.ttf"), 22)
    f_mono = ImageFont.truetype(os.path.join(FONTS_DIR, "JetBrainsMono.ttf"), 22)
    f_hud = ImageFont.truetype(os.path.join(FONTS_DIR, "JetBrainsMono.ttf"), 19)

    accent = CRIMSON if intercepted else LIME

    # Top navigation bar (height 104px @2x)
    d.line([(0, 104), (W, 104)], fill=RULE, width=2)
    d.rectangle([48, 44, 64, 60], fill=accent)
    d.text((80, 38), "FRAMEEAGLE", font=f_mono, fill=TEXT)

    tabs = [
        ("OVERVIEW", True, ""),
        ("LIE RECEIPT", False, " 6" if intercepted else ""),
        ("AUDIT CHAIN", False, " 4"),
        ("GUARD LINK", False, " ON"),
    ]
    tx = 300
    for label, active, count in tabs:
        col = TEXT if active else FAINT
        d.text((tx, 38), label, font=f_mono, fill=col)
        tw = int(d.textlength(label, font=f_mono))
        if count:
            d.text((tx + tw, 38), count, font=f_mono, fill=accent)
            tw += int(d.textlength(count, font=f_mono))
        if active:
            d.line([(tx, 78), (tx + tw, 78)], fill=accent, width=3)
        tx += tw + 46

    nav_txt = "PIN PASSPORT"
    ntw = int(d.textlength(nav_txt, font=f_nav_btn))
    pin_box = [W - 48 - ntw - 48, 24, W - 48, 80]
    d.rectangle(pin_box, outline=CONTROL, width=2)
    d.text((pin_box[0] + 24, 34), nav_txt, font=f_nav_btn, fill=TEXT)

    # Left 744x744 (@2x of 372x372) Ultra-Dense 3D ASCII Eagle Eye Plate (124x93 @ 6x8 = 744x744!)
    px0, py0, psize = 48, 152, 744
    eye_plate = render_ascii_eye_surface(
        cols=124, rows=93, cw=6, ch=8, threat=1.0 if intercepted else 0.0, zoom=1.0
    ).convert("RGBA")
    im.alpha_composite(eye_plate, (px0, py0))
    d.rectangle([px0, py0, px0 + psize, py0 + psize], outline=CRIMSON if intercepted else RULE, width=2)

    # Crisp corner & mid HUD badges framing the 3D ASCII Eagle Eye
    badges = [
        (px0 + 16, py0 + 16, "ROUTE ", "HIJACK /1" if intercepted else "CLEAN /0", False),
        (px0 + psize - 16, py0 + 16, "DNS DIFF ", "BOGON IP" if intercepted else "DOH MATCH", True),
        (px0 + 16, py0 + 354, "IPV6 RA ", "ROGUE RDNSS" if intercepted else "QUIET", False),
        (px0 + psize - 16, py0 + 354, "TLS SPKI ", "MITM CA" if intercepted else "DIRECT", True),
        (px0 + 16, py0 + 690, "USB NIC ", "WPAD+ARP" if intercepted else "VERIFIED", False),
        (px0 + psize - 16, py0 + 690, "PASSPORT ", "UNPINNED" if intercepted else "PINNED", True),
    ]
    for bx_anchor, by, k_txt, v_txt, align_right in badges:
        w1 = int(d.textlength(k_txt, font=f_hud))
        w2 = int(d.textlength(v_txt, font=f_hud))
        bw = w1 + w2 + 24
        bh = 38
        bx = (bx_anchor - bw) if align_right else bx_anchor
        chip = Image.new("RGBA", (bw, bh), (8, 10, 18, 224))
        im.alpha_composite(chip, (bx, by))
        d.rectangle([bx, by, bx + bw, by + bh], outline=RULE, width=2)
        d.text((bx + 12, by + 8), k_txt, font=f_hud, fill=TEXT)
        d.text((bx + 12 + w1, by + 8), v_txt, font=f_hud, fill=accent)

    # Bottom tape & caption under plate
    tape_y = py0 + psize + 16
    tag = "!MITM " if intercepted else ".OK   "
    d.text((px0, tape_y), tag, font=f_hud, fill=accent)
    d.text((px0 + 74, tape_y), "L2:ETH  ARP:0806  DHCP:OPT121  ICMPV6:RA134  DNS:DOH", font=f_hud, fill=FAINT)
    cap_l = "Copyable raw text"
    d.text((px0, tape_y + 38), cap_l, font=f_small, fill=MUTED)
    d.line([(px0, tape_y + 68), (px0 + int(d.textlength(cap_l, font=f_small)), tape_y + 68)], fill=MUTED, width=2)
    cap_r = "7 hostile frames replayed" if intercepted else "127.0.0.1 · 60fps TrueColor ASCII"
    d.text((px0 + psize - int(d.textlength(cap_r, font=f_small)), tape_y + 38), cap_r, font=f_small, fill=FAINT)

    # Right Reading Column
    rx = 844
    kicker = (
        "WI-FI TRUST SCORE · SAFE TEST REPLAY"
        if intercepted
        else "WI-FI TRUST SCORE · LIVE SPLIT-TRUTH"
    )
    d.text((rx, 160), kicker, font=f_hud, fill=MUTED)

    score_num = "12 " if intercepted else "98 "
    word = "INTERCEPTED" if intercepted else "TRUSTED"
    hero_col = CRIMSON if intercepted else TEXT
    d.text((rx, 198), score_num, font=f_disp, fill=hero_col)
    sw = int(d.textlength(score_num, font=f_disp))
    d.text((rx + sw, 198), "· ", font=f_disp, fill=accent)
    dw = int(d.textlength("· ", font=f_disp))
    d.text((rx + sw + dw, 198), word, font=f_disp, fill=hero_col)

    verdict_lines = (
        [
            "DHCP Option 121 injected narrow route 0.0.0.0/1 via",
            "192.168.42.207 to decloak VPN traffic while rogue",
            "IPv6 RDNSS, ARP spoofing, and SSL inspection fired.",
        ]
        if intercepted
        else [
            "Local UDP :53 DNS, Quad9 and Cloudflare DoH,",
            "TLS X.509 SPKI pins, and kernel routes all agree.",
        ]
    )
    vy = 388
    for ln in verdict_lines:
        d.text((rx, vy), ln, font=f_body, fill=TEXT)
        vy += 44

    by_btn = vy + 26
    b1_txt = "VERIFY LIVE WI-FI" if intercepted else "RUN SAFE TEST"
    b1_w = int(d.textlength(b1_txt, font=f_btn)) + 52
    d.rectangle([rx, by_btn, rx + b1_w, by_btn + 66], fill=accent, outline=accent, width=2)
    d.text((rx + 26, by_btn + 13), b1_txt, font=f_btn, fill=PAPER if not intercepted else (255, 255, 255))

    b2_txt = "EXPORT OCSF JSON" if intercepted else "VERIFY LIVE WI-FI"
    b2_x = rx + b1_w + 18
    b2_w = int(d.textlength(b2_txt, font=f_btn)) + 52
    d.rectangle([b2_x, by_btn, b2_x + b2_w, by_btn + 66], outline=CONTROL, width=2)
    d.text((b2_x + 26, by_btn + 13), b2_txt, font=f_btn, fill=TEXT)

    fy = 860
    d.line([(rx, fy - 26), (W - 48, fy - 26)], fill=RULE, width=2)
    facts = (
        [
            "Gateway: 192.168.42.1 · 00:13:37:a8:4c:09 (Hak5 Pineapple)",
            "Canary apple.com: local 192.168.42.207 vs DoH 17.253.144.10",
            "Active VPN cloak: utun4 overridden by 0.0.0.0/1 route",
        ]
        if intercepted
        else [
            "Gateway: 192.168.68.1 · 6c:4c:bc:99:17:e8 (TP-Link Deco Mesh)",
            "Canary apple.com: local 17.253.144.10 == DoH 17.253.144.10",
            "Guard Link: DuckyGuard active (1 trusted keyboard, verified)",
        ]
    )
    for fl in facts:
        d.text((rx, fy), fl, font=f_small, fill=MUTED)
        fy += 40

    return im.convert("RGB")


def main():
    os.makedirs(ASSETS_DIR, exist_ok=True)
    os.makedirs(SCREENS_DIR, exist_ok=True)

    icon = build_app_icon(1024)
    icon.save(os.path.join(ASSETS_DIR, "AppIcon-1024.png"))

    render_hud_screenshot(intercepted=False).save(os.path.join(SCREENS_DIR, "overview-trusted.png"))
    render_hud_screenshot(intercepted=True).save(os.path.join(SCREENS_DIR, "overview-intercepted.png"))
    print("Generated v0.2.0 assets/AppIcon-1024.png and docs/screens/overview-*.png")


if __name__ == "__main__":
    main()
