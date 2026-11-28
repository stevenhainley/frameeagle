"""Builds FrameEagle's macOS squircle AppIcon-1024.png and @2x HUD screenshots.

Matches DuckyGuard/packaging/make_icons.py:
  - 1024x1024 canvas, 824px superellipse squircle (n=5.0), midnight navy gradient
    (15, 19, 39) -> (8, 12, 28) with (52, 60, 104) hairline rim and soft drop shadow.
  - 4px Bayer 8x8 ordered dither of a fierce side-profile cybernetic Eagle head in
    bone-platinum (#EAEFF8) with sh. industries' signature glowing #C6FF3D reticle eye.
  - Also renders crisp 1640x1120 (@2x Retina of 820x560) screenshots for docs/screens/
    using the bundled SIL OFL fonts (SofiaSansExtraCondensed, HankenGrotesk, JetBrainsMono).
"""
import math
import os
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FONTS_DIR = os.path.join(ROOT, "ui", "fonts")
ASSETS_DIR = os.path.join(ROOT, "assets")
SCREENS_DIR = os.path.join(ROOT, "docs", "screens")

NAVY_TOP, NAVY, NAVY_EDGE = (15, 19, 39), (8, 12, 28), (52, 60, 104)
BONE_INK = (232, 238, 249)
LIME = (198, 255, 61)       # #C6FF3D sh. industries electric lime
CRIMSON = (255, 69, 58)     # #FF453A alert crimson
PAPER = (11, 14, 23)        # #0B0E17
PAPER_2 = (17, 22, 37)      # #111625
RULE = (37, 46, 71)
CONTROL = (74, 85, 120)
TEXT = (246, 244, 238)
MUTED = (169, 177, 199)
FAINT = (132, 141, 168)

BAYER = [
    [0, 48, 12, 60, 3, 51, 15, 63],
    [32, 16, 44, 28, 35, 19, 47, 31],
    [8, 56, 4, 52, 11, 59, 7, 55],
    [40, 24, 36, 20, 43, 27, 39, 23],
    [2, 50, 14, 62, 1, 49, 13, 61],
    [34, 18, 46, 30, 33, 17, 45, 29],
    [10, 58, 6, 54, 9, 57, 5, 53],
    [42, 26, 38, 22, 41, 25, 37, 21],
]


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


def build_cyber_eagle_master(w=512, h=512):
    """High-detail sculptural grayscale tone + alpha mask of a cybernetic eagle head facing left."""
    sil = Image.new("L", (w, h), 0)
    sd = ImageDraw.Draw(sil)

    # Swept fierce eagle crown, nape feathers, armored neck base, and sharply hooked raptor beak
    poly = [
        (46, 298),   # sharp hooked beak tip pointing down-left
        (44, 268),   # upper beak tip curve
        (68, 232),   # culmen bridge of beak
        (114, 204),  # cere / nasal shield
        (158, 188),  # stop before brow
        (182, 144),  # fierce supraorbital ridge
        (228, 102),  # forehead armor plate
        (294, 78),   # crown peak
        (372, 74),   # swept crest 1
        (428, 86),   # crest tip 1
        (396, 112),  # notch 1
        (454, 126),  # crest tip 2
        (416, 156),  # notch 2
        (468, 178),  # crest tip 3
        (432, 212),  # back skull feather
        (456, 248),  # nape flare
        (424, 304),  # lower nape
        (442, 366),  # rear neck armor
        (398, 424),  # base right
        (224, 428),  # base left
        (238, 384),  # throat armor indentation
        (222, 344),  # upper throat
        (178, 330),  # jaw hinge
        (134, 336),  # lower mandible
        (104, 314),  # beak under-hook cavity
        (76, 334),   # inner hook edge
    ]
    sd.polygon(poly, fill=255)
    sil = sil.filter(ImageFilter.GaussianBlur(1.4)).point(lambda v: 255 if v > 118 else 0)

    tone = Image.new("L", (w, h), 0)
    tp = tone.load()
    sp = sil.load()

    # Cybernetic reticle eye center at (272, 206), radius 48
    ex, ey, er = 272.0, 206.0, 48.0

    for y in range(h):
        for x in range(w):
            if sp[x, y] == 0:
                continue
            # Sculptural lighting from top-left + layered feather/armor ridges
            nx = (x - 245.0) / 210.0
            ny = (y - 245.0) / 190.0
            val = 0.66 - 0.30 * nx - 0.24 * ny

            # Beak metallic gleam (left region x < 185, y between 190..336)
            if x < 188 and y > 185:
                beak_band = 1.0 - abs((y - (238 + (188 - x) * 0.36)) / 52.0)
                val = max(val, 0.38 + 0.54 * max(0.0, beak_band))
                # Sharp dark mouth-line parting upper & lower mandible
                mouth_y = 286 + (185 - x) * 0.22
                if abs(y - mouth_y) < 5.5 and x > 74:
                    val = 0.04
                # Nostril slit on upper beak
                if 124 <= x <= 150 and abs(y - (226 + (150 - x) * 0.22)) < 4.2:
                    val = 0.05

            # Swept feather channels on rear head & neck
            if x > 280:
                ang = (y - 190) * 0.095 - (x - 280) * 0.045
                ridge = math.sin(ang * 3.2) * 0.22
                val += ridge

            # Cybernetic armor plate seam lines
            seam1 = abs((x - 208) - (y - 248) * 0.68)
            seam2 = abs((y - 352) - (x - 225) * 0.14)
            if (seam1 < 3.6 and y > 242) or (seam2 < 3.4 and x > 225):
                val = 0.06

            # Fierce angled brow plate above eye
            dx, dy = x - ex, y - ey
            dist = math.hypot(dx, dy)
            brow_line = -28.0 + dx * 0.24
            if brow_line - 15 < dy < brow_line and abs(dx) < 62:
                val = 0.95
            elif brow_line <= dy < brow_line + 7 and abs(dx) < 58:
                val = 0.05

            # Recessed dark orbital housing around cybernetic lens
            if dist < er * 1.24:
                val = 0.08

            tp[x, y] = int(max(0.0, min(1.0, val)) * 255)

    return tone, sil, (ex, ey, er)


def render_dithered_eagle(size_px, cell=4, accent_rgb=LIME, body_rgb=BONE_INK):
    """Renders (body_mask, accent_mask) using 8x8 Bayer ordered pixel dither."""
    tone_src, sil_src, (ex_s, ey_s, er_s) = build_cyber_eagle_master(512, 512)
    wl, hl = size_px // cell, size_px // cell
    tone_small = tone_src.resize((wl, hl), Image.LANCZOS).load()
    sil_small = sil_src.resize((wl, hl), Image.LANCZOS).load()

    scale = wl / 512.0
    ex, ey, er = ex_s * scale, ey_s * scale, er_s * scale

    body = Image.new("L", (wl, hl), 0)
    eye = Image.new("L", (wl, hl), 0)
    bp, ep = body.load(), eye.load()

    for y in range(hl):
        for x in range(wl):
            if sil_small[x, y] < 110:
                continue
            thresh = (BAYER[y % 8][x % 8] + 0.5) / 64.0
            dx, dy = (x + 0.5 - ex), (y + 0.5 - ey)
            d = math.hypot(dx, dy) / er

            if d < 1.12:
                # Segmented outer cybernetic reticle ring + glowing #C6FF3D core + dark pupil + specular glint
                ang = (math.atan2(dy, dx) + math.pi) / (math.pi / 4.0)
                seg_gap = (ang % 1.0) < 0.16
                if 0.88 <= d <= 1.08 and not seg_gap:
                    ep[x, y] = 255
                elif d < 0.24:
                    # Pupil void with crisp 2-cell glint
                    if -0.18 < dx / er < -0.02 and -0.18 < dy / er < -0.02:
                        bp[x, y] = 255
                elif d < 0.62:
                    ep[x, y] = 255
                elif d < 0.82 and ((1.0 - (d - 0.62) / 0.20) * 0.85 > thresh):
                    ep[x, y] = 255
                # Crosshair ticks on N/S/E/W
                if 0.64 <= d <= 1.18 and (abs(dx) < 0.9 or abs(dy) < 0.9):
                    ep[x, y] = 255
            else:
                v = ((tone_small[x, y] / 255.0) ** 1.12 - 0.14) / 0.74
                if min(1.0, max(0.0, v)) > thresh:
                    bp[x, y] = 255

    sil_full = sil_src.resize((size_px, size_px), Image.LANCZOS).point(lambda v: 255 if v > 120 else 0)
    body_full = body.resize((size_px, size_px), Image.NEAREST)
    eye_full = eye.resize((size_px, size_px), Image.NEAREST)

    # Crisp 1-cell outer contour matching DuckyGuard's silhouette rim
    contour = ImageChops.subtract(sil_full, sil_full.filter(ImageFilter.MinFilter(2 * cell + 1)))
    body_final = ImageChops.multiply(ImageChops.lighter(body_full, contour), sil_full)
    eye_final = ImageChops.multiply(eye_full, sil_full)

    out = Image.new("RGBA", (size_px, size_px), (0, 0, 0, 0))
    # Subtle #C6FF3D / #FF453A halo behind eye
    glow = eye_final.filter(ImageFilter.GaussianBlur(size_px * 0.025)).point(lambda v: min(255, int(v * 0.65)))
    glow_layer = Image.new("RGBA", (size_px, size_px), accent_rgb + (0,))
    glow_layer.putalpha(glow)
    out.alpha_composite(glow_layer)

    for mask, col in ((body_final, body_rgb), (eye_final, accent_rgb)):
        layer = Image.new("RGBA", (size_px, size_px), col + (0,))
        layer.paste(Image.new("RGBA", (size_px, size_px), col + (255,)), (0, 0), mask)
        out.alpha_composite(layer)
    return out


def build_app_icon(size=1024):
    margin = max(1, int(size * 100 / 1024))  # 824px tile on 1024 canvas (matches DuckyGuard)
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

    grad = Image.linear_gradient("L").resize((size, size))
    paper = Image.composite(
        Image.new("RGB", (size, size), NAVY),
        Image.new("RGB", (size, size), NAVY_TOP),
        grad,
    ).convert("RGBA")
    paper.putalpha(mask)
    icon.alpha_composite(paper)

    inset = margin + max(1, size / 512)
    ring = ImageChops.subtract(mask, squircle(size, (inset, inset, size - inset, size - inset)))
    rim = Image.new("RGBA", (size, size), NAVY_EDGE + (0,))
    rim.putalpha(ring)
    icon.alpha_composite(rim)

    head_px = round(tile * 0.78 / 4) * 4
    eagle = render_dithered_eagle(head_px, cell=4, accent_rgb=LIME, body_rgb=BONE_INK)
    ox = (size - head_px) // 2 - round(size * 0.01)
    oy = (size - head_px) // 2 + round(size * 0.005)
    icon.alpha_composite(eagle, (ox, oy))
    return icon


def render_hud_screenshot(intercepted=False):
    """Renders @2x Retina (1640x1120) overview screenshot matching DuckyGuard's overview.png."""
    W, H = 1720, 1120
    im = Image.new("RGBA", (W, H), PAPER + (255,))
    d = ImageDraw.Draw(im)

    f_disp = ImageFont.truetype(os.path.join(FONTS_DIR, "SofiaSansExtraCondensed.ttf"), 150)
    f_btn = ImageFont.truetype(os.path.join(FONTS_DIR, "SofiaSansExtraCondensed.ttf"), 35)
    f_nav_btn = ImageFont.truetype(os.path.join(FONTS_DIR, "SofiaSansExtraCondensed.ttf"), 30)
    f_body = ImageFont.truetype(os.path.join(FONTS_DIR, "HankenGrotesk.ttf"), 29)
    f_small = ImageFont.truetype(os.path.join(FONTS_DIR, "HankenGrotesk.ttf"), 23)
    f_mono = ImageFont.truetype(os.path.join(FONTS_DIR, "JetBrainsMono.ttf"), 23)
    f_hud = ImageFont.truetype(os.path.join(FONTS_DIR, "JetBrainsMono.ttf"), 20)

    accent = CRIMSON if intercepted else LIME

    # Top navigation bar (height 104px @2x)
    d.line([(0, 104), (W, 104)], fill=RULE, width=2)
    # sh. dot + brand + tabs
    d.rectangle([48, 44, 64, 60], fill=accent)
    d.text((80, 38), "FRAMEEAGLE", font=f_mono, fill=TEXT)

    tabs = [
        ("OVERVIEW", True, ""),
        ("LIE RECEIPT", False, " 6" if intercepted else ""),
        ("AUDIT CHAIN", False, " 4"),
        ("GUARD LINK", False, " ON"),
    ]
    tx = 310
    for label, active, count in tabs:
        col = TEXT if active else FAINT
        d.text((tx, 38), label, font=f_mono, fill=col)
        tw = int(d.textlength(label, font=f_mono))
        if count:
            d.text((tx + tw, 38), count, font=f_mono, fill=accent)
            tw += int(d.textlength(count, font=f_mono))
        if active:
            d.line([(tx, 78), (tx + tw, 78)], fill=accent, width=3)
        tx += tw + 52

    # Right nav wireframe button
    nav_txt = "PIN PASSPORT"
    ntw = int(d.textlength(nav_txt, font=f_nav_btn))
    pin_box = [W - 48 - ntw - 48, 24, W - 48, 80]
    d.rectangle(pin_box, outline=CONTROL, width=2)
    d.text((pin_box[0] + 24, 34), nav_txt, font=f_nav_btn, fill=TEXT)

    # Left 744x744 (@2x of 372x372) Cyber-Eagle Plate
    px0, py0, psize = 48, 152, 744
    plate_bg = (22, 10, 14) if intercepted else PAPER_2
    d.rectangle([px0, py0, px0 + psize, py0 + psize], fill=plate_bg, outline=CRIMSON if intercepted else RULE, width=2)

    # Sacred geometry radar rings + inscribed hexagon chords
    pcx, pcy = px0 + psize // 2, py0 + psize // 2
    geo_col = (110, 36, 42) if intercepted else (52, 74, 42)
    for rad in (160, 260, 338):
        d.ellipse([pcx - rad, pcy - rad, pcx + rad, pcy + rad], outline=geo_col, width=2)
    hex_pts = [(pcx + math.cos(i * math.pi / 3 + 0.25) * 338, pcy + math.sin(i * math.pi / 3 + 0.25) * 338) for i in range(6)]
    d.polygon(hex_pts, outline=geo_col, width=2)

    eagle_art = render_dithered_eagle(
        660,
        cell=4,
        accent_rgb=CRIMSON if intercepted else LIME,
        body_rgb=(255, 118, 110) if intercepted else BONE_INK,
    )
    im.alpha_composite(eagle_art, (px0 + 42, py0 + 42))

    # Callout lead lines & HUD tags on the plate
    callouts = [
        (px0 + 16, py0 + 16, "ROUTE ", "HIJACK /1" if intercepted else "CLEAN /0", (px0 + 340, py0 + 190)),
        (px0 + 478, py0 + 16, "DNS DIFF ", "BOGON IP" if intercepted else "DOH MATCH", (px0 + 436, py0 + 292)),
        (px0 + 16, py0 + 356, "IPV6 RA ", "ROGUE RDNSS" if intercepted else "QUIET", (px0 + 220, py0 + 420)),
        (px0 + 506, py0 + 356, "TLS SPKI ", "MITM CA" if intercepted else "DIRECT", (px0 + 515, py0 + 412)),
        (px0 + 16, py0 + 688, "USB NIC ", "WPAD+ARP" if intercepted else "VERIFIED", (px0 + 276, py0 + 556)),
        (px0 + 494, py0 + 688, "PASSPORT ", "UNPINNED" if intercepted else "PINNED", (px0 + 472, py0 + 588)),
    ]
    for bx, by, k_txt, v_txt, target in callouts:
        w1 = int(d.textlength(k_txt, font=f_hud))
        w2 = int(d.textlength(v_txt, font=f_hud))
        bw = w1 + w2 + 24
        bh = 38
        # Lead line from box center to anatomical target
        lx0 = bx + (bw - 20 if bx > pcx else 24)
        ly0 = by + (bh if by < pcy else 0)
        d.line([(lx0, ly0), target], fill=(210, 215, 228), width=2)
        d.ellipse([target[0] - 6, target[1] - 6, target[0] + 6, target[1] + 6], fill=PAPER, outline=accent, width=3)
        d.rectangle([bx, by, bx + bw, by + bh], fill=PAPER, outline=RULE, width=2)
        d.text((bx + 12, by + 7), k_txt, font=f_hud, fill=TEXT)
        d.text((bx + 12 + w1, by + 7), v_txt, font=f_hud, fill=accent)

    # Bottom tape & caption under plate
    tape_y = py0 + psize + 16
    tag = "!MITM " if intercepted else ".OK   "
    d.text((px0, tape_y), tag, font=f_hud, fill=accent)
    d.text((px0 + 76, tape_y), "L2:ETH  ARP:0806  DHCP:OPT121  ICMPV6:RA134  DNS:DOH", font=f_hud, fill=FAINT)
    d.text((px0, tape_y + 38), "View as ASCII", font=f_small, fill=MUTED)
    d.line([(px0, tape_y + 70), (px0 + int(d.textlength("View as ASCII", font=f_small)), tape_y + 70)], fill=MUTED, width=2)
    cap_r = "7 hostile frames replayed" if intercepted else "0 lies caught today"
    d.text((px0 + psize - int(d.textlength(cap_r, font=f_small)), tape_y + 38), cap_r, font=f_small, fill=FAINT)

    # Right Reading Column
    rx = 860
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
    vy = 392
    for ln in verdict_lines:
        d.text((rx, vy), ln, font=f_body, fill=TEXT)
        vy += 46

    # Action buttons
    by_btn = vy + 26
    b1_txt = "VERIFY LIVE WI-FI" if intercepted else "RUN SAFE TEST"
    b1_w = int(d.textlength(b1_txt, font=f_btn)) + 56
    d.rectangle([rx, by_btn, rx + b1_w, by_btn + 68], fill=accent, outline=accent, width=2)
    d.text((rx + 28, by_btn + 13), b1_txt, font=f_btn, fill=PAPER if not intercepted else (255, 255, 255))

    b2_txt = "EXPORT OCSF JSON" if intercepted else "VERIFY LIVE WI-FI"
    b2_x = rx + b1_w + 20
    b2_w = int(d.textlength(b2_txt, font=f_btn)) + 56
    d.rectangle([b2_x, by_btn, b2_x + b2_w, by_btn + 68], outline=CONTROL, width=2)
    d.text((b2_x + 28, by_btn + 13), b2_txt, font=f_btn, fill=TEXT)

    # Bottom facts block
    fy = 862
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
        fy += 42

    return im.convert("RGB")


def main():
    os.makedirs(ASSETS_DIR, exist_ok=True)
    os.makedirs(SCREENS_DIR, exist_ok=True)

    icon = build_app_icon(1024)
    icon.save(os.path.join(ASSETS_DIR, "AppIcon-1024.png"))

    render_hud_screenshot(intercepted=False).save(os.path.join(SCREENS_DIR, "overview-trusted.png"))
    render_hud_screenshot(intercepted=True).save(os.path.join(SCREENS_DIR, "overview-intercepted.png"))
    print("Generated assets/AppIcon-1024.png and docs/screens/overview-*.png")


if __name__ == "__main__":
    main()
