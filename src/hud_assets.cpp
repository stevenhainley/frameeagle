#include "frameeagle/hud_assets.hpp"

namespace frameeagle {

std::string_view HudAssets::app_css() {
  static constexpr std::string_view kCss = R"CSS(
/* FrameEagle v0.2.0 HUD — sh. industries sibling to DuckyGuard.
 * Deep obsidian paper (#0B0E17), crisp 1px wireframe borders, zero inline styles,
 * 60fps 11,000+ glyph TrueColor 3D Raymarched ASCII Eagle Eye (#C6FF3D -> #FF3B30).
 */
@font-face { font-family: "Sofia Sans Extra Condensed"; src: url("/fonts/SofiaSansExtraCondensed.ttf") format("truetype"); font-weight: 100 900; font-display: swap; }
@font-face { font-family: "Hanken Grotesk"; src: url("/fonts/HankenGrotesk.ttf") format("truetype"); font-weight: 100 900; font-display: swap; }
@font-face { font-family: "JetBrains Mono"; src: url("/fonts/JetBrainsMono.ttf") format("truetype"); font-weight: 100 800; font-display: swap; }

:root {
  color-scheme: dark;
  --color-paper: #0B0E17;
  --color-paper-2: #06080F;
  --color-paper-3: #171E31;
  --color-rule: #252E47;
  --color-control: #4A5578;
  --color-text: #F6F4EE;
  --color-muted: #A9B1C7;
  --color-faint: #848DA8;
  --color-accent: #C6FF3D;
  --color-accent-glow: rgba(198, 255, 61, 0.35);
  --color-accent-ink: #0B0E17;
  --color-danger: #FF453A;
  --color-danger-glow: rgba(255, 69, 58, 0.38);
  --color-warn: #F5BE41;
  --font-display: "Sofia Sans Extra Condensed", "Arial Narrow", sans-serif;
  --font-body: "Hanken Grotesk", system-ui, -apple-system, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, Menlo, monospace;
  --text-label: 11.5px;
  --text-small: 13px;
  --text-body: 14.5px;
  --text-button: 18px;
  --text-section: 34px;
  --text-display: 70px;
  --track-label: .08em;
}

* { box-sizing: border-box; }
html, body { margin: 0; min-height: 100%; background: #070910; color: var(--color-text); font-family: var(--font-body); font-size: var(--text-body); -webkit-font-smoothing: antialiased; }
body { display: grid; place-items: center; padding: 20px; }

.window {
  width: 860px;
  max-width: 100%;
  min-height: 580px;
  background: var(--color-paper);
  border: 1px solid var(--color-rule);
  box-shadow: 0 24px 64px rgba(0, 0, 0, 0.65);
  display: grid;
  grid-template-rows: 54px auto minmax(0, 1fr);
}
body.alert .window { border-color: var(--color-danger); box-shadow: 0 0 42px rgba(255, 69, 58, 0.16), 0 24px 64px rgba(0, 0, 0, 0.7); }

nav {
  display: flex;
  align-items: center;
  gap: 22px;
  padding: 0 24px;
  border-bottom: 1px solid var(--color-rule);
}
.brand {
  font-family: var(--font-mono);
  font-size: 12px;
  letter-spacing: .06em;
  text-transform: uppercase;
  color: var(--color-text);
  display: flex;
  align-items: center;
  gap: 7px;
  margin-right: 10px;
}
.brand .dot {
  width: 8px;
  height: 8px;
  background: var(--color-accent);
  box-shadow: 0 0 10px var(--color-accent-glow);
  display: inline-block;
}
body.alert .brand .dot { background: var(--color-danger); box-shadow: 0 0 12px var(--color-danger-glow); }

.tabs { display: flex; gap: 22px; }
.tabs button {
  background: none; border: 0; border-bottom: 1px solid transparent; padding: 7px 0;
  font-family: var(--font-mono); font-size: var(--text-label); letter-spacing: var(--track-label);
  text-transform: uppercase; color: var(--color-faint); cursor: pointer;
}
.tabs button:hover { color: var(--color-text); }
.tabs button[aria-current="page"] { color: var(--color-text); border-bottom-color: var(--color-accent); }
body.alert .tabs button[aria-current="page"] { border-bottom-color: var(--color-danger); }
.tabs b { color: var(--color-accent); font-weight: 500; }
body.alert .tabs b { color: var(--color-danger); }

.nav-right { margin-left: auto; display: flex; gap: 8px; align-items: center; }

button.primary, button.ghost {
  font-family: var(--font-display); font-weight: 600; font-size: var(--text-button);
  letter-spacing: .05em; text-transform: uppercase; padding: 6px 14px 5px; cursor: pointer;
  transition: background 120ms ease, color 120ms ease, border-color 120ms ease;
}
button.primary { background: var(--color-accent); color: var(--color-accent-ink); border: 1px solid var(--color-accent); box-shadow: 0 0 16px rgba(198, 255, 61, 0.18); }
body.alert button.primary { background: var(--color-danger); color: #fff; border-color: var(--color-danger); box-shadow: 0 0 16px rgba(255, 69, 58, 0.25); }
button.primary:hover { filter: brightness(1.06); }
button.ghost { background: none; color: var(--color-text); border: 1px solid var(--color-control); }
button.ghost:hover { border-color: var(--color-accent); color: var(--color-accent); }
nav button.ghost { font-size: 15px; padding: 4px 11px 3px; }

.banner {
  padding: 7px 24px;
  font-size: var(--text-small);
  font-weight: 500;
  background: var(--color-accent);
  color: var(--color-accent-ink);
  display: flex;
  justify-content: space-between;
  align-items: center;
}
body.alert .banner { background: var(--color-danger); color: #fff; }
.banner-btn { color: inherit; border-color: currentColor; font-size: 14px; padding: 2px 9px; }
[hidden] { display: none !important; }

main { padding: 24px; overflow-y: auto; }
#s-overview { display: grid; grid-template-columns: 372px minmax(0, 1fr); gap: 34px; align-items: start; }

.plate { margin: 0; }
.stage {
  position: relative;
  width: 372px;
  height: 372px;
  background: var(--color-paper-2);
  border: 1px solid var(--color-rule);
  overflow: hidden;
  cursor: crosshair;
}
body.alert .stage { border-color: var(--color-danger); }
.stage canvas { display: block; width: 100%; height: 100%; user-select: none; }
.stage.raw-mode canvas { visibility: hidden; }
.ascii-plate {
  position: absolute; inset: 0; margin: 0; padding: 6px 4px;
  background: var(--color-paper-2); color: var(--color-muted);
  font-family: var(--font-mono); font-size: 6.8px; line-height: 8.4px;
  white-space: pre; overflow: hidden; text-align: center;
}
.ascii-plate b { color: var(--color-accent); font-weight: 700; text-shadow: 0 0 8px var(--color-accent-glow); }
body.alert .ascii-plate b { color: var(--color-danger); text-shadow: 0 0 10px var(--color-danger-glow); }

.hud {
  position: absolute;
  z-index: 2;
  font-family: var(--font-mono);
  font-size: 10px;
  letter-spacing: var(--track-label);
  text-transform: uppercase;
  color: var(--color-text);
  background: rgba(8, 10, 18, 0.86);
  -webkit-backdrop-filter: blur(6px);
  backdrop-filter: blur(6px);
  border: 1px solid var(--color-rule);
  padding: 3px 6px;
  pointer-events: none;
  white-space: nowrap;
}
.hud b { color: var(--color-accent); font-weight: 500; }
body.alert .hud b { color: var(--color-danger); }
.hud.tl { top: 8px; left: 8px; }
.hud.tr { top: 8px; right: 8px; }
.hud.ml { top: 176px; left: 8px; }
.hud.mr { top: 176px; right: 8px; }
.hud.bl { bottom: 8px; left: 8px; }
.hud.br { bottom: 8px; right: 8px; }

.tape {
  margin: 7px 0 0; width: 372px; height: 15px; overflow: hidden;
  font-family: var(--font-mono); font-size: 10.5px; line-height: 15px;
  letter-spacing: .07em; color: var(--color-faint); white-space: pre;
}
.tape b { color: var(--color-accent); font-weight: 500; }
body.alert .tape b { color: var(--color-danger); }

.plate figcaption {
  display: flex; justify-content: space-between; margin-top: 5px;
  font-size: var(--text-small); color: var(--color-faint);
}
.plate figcaption button {
  background: none; border: 0; padding: 0; color: var(--color-muted);
  text-decoration: underline; text-underline-offset: 3px; cursor: pointer; font: inherit;
}
.plate figcaption button:hover { color: var(--color-accent); }

.read { display: flex; flex-direction: column; min-height: 372px; padding-top: 4px; }
.score-kicker {
  font-family: var(--font-mono); font-size: 11px; letter-spacing: var(--track-label);
  text-transform: uppercase; color: var(--color-muted); margin-bottom: 6px;
}
h1.score-hero {
  font-family: var(--font-display);
  font-weight: 500;
  font-size: var(--text-display);
  line-height: .86;
  margin: 0 0 14px;
  color: var(--color-text);
  letter-spacing: -.012em;
}
h1.score-hero .sep { color: var(--color-accent); text-shadow: 0 0 16px var(--color-accent-glow); margin: 0 4px; }
body.guarded h1.score-hero { color: var(--color-warn); }
body.alert h1.score-hero { color: var(--color-danger); text-shadow: 0 0 24px rgba(255, 69, 58, 0.25); }
body.alert h1.score-hero .sep { color: var(--color-danger); text-shadow: none; }

.verdict {
  max-width: 42ch; line-height: 1.44; margin: 0 0 18px;
  font-size: 16px; color: var(--color-text);
}
.actions { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 18px; }

.facts {
  list-style: none; margin: auto 0 0; padding: 14px 0 0;
  border-top: 1px solid var(--color-rule);
  display: grid; gap: 6px; color: var(--color-muted); font-size: var(--text-small);
  font-variant-numeric: tabular-nums;
}
.facts b { color: var(--color-text); font-weight: 500; }

h2 { font-family: var(--font-display); font-size: var(--text-section); font-weight: 500; margin: 0; line-height: 1; }
.sec-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
.list { border-top: 1px solid var(--color-rule); }
.row {
  display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 16px;
  padding: 12px 0; border-bottom: 1px solid var(--color-rule); align-items: start;
}
.row h3 { font-family: var(--font-display); font-size: 23px; font-weight: 500; margin: 0 0 4px; letter-spacing: .01em; }
.row p { margin: 0 0 4px; color: var(--color-muted); font-size: 13.5px; line-height: 1.4; }
.row .kvline { font-family: var(--font-mono); font-size: 11.5px; color: var(--color-faint); }
.chip {
  font-family: var(--font-mono); font-size: 10.5px; letter-spacing: var(--track-label);
  text-transform: uppercase; border: 1px solid var(--color-rule); padding: 4px 8px;
}
.chip.ok { border-color: var(--color-accent); color: var(--color-accent); }
.chip.bad { border-color: var(--color-danger); color: var(--color-danger); }

pre.frames {
  margin: 14px 0 0; padding: 10px 12px; background: var(--color-paper-2);
  border: 1px solid var(--color-rule); font-family: var(--font-mono);
  font-size: 11px; line-height: 1.55; color: var(--color-muted);
  max-height: 135px; overflow: auto;
}

@media (max-width: 840px) {
  #s-overview { grid-template-columns: 1fr; }
  .stage, .tape { width: 100%; max-width: 372px; }
}
)CSS";
  return kCss;
}

std::string_view HudAssets::index_html() {
  static constexpr std::string_view kHtml = R"HTML(<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'self'">
  <meta name="color-scheme" content="dark">
  <title>FrameEagle v0.2 · sh. industries</title>
  <link rel="stylesheet" href="/app.css">
</head>
<body>
<div class="window">
  <nav aria-label="Sections">
    <div class="brand"><span class="dot"></span><span>FrameEagle</span></div>
    <div class="tabs">
      <button type="button" data-tab="overview" aria-current="page">Overview</button>
      <button type="button" data-tab="receipts">Lie Receipt <b id="n-lies"></b></button>
      <button type="button" data-tab="timeline">Audit Chain <b id="n-audit"></b></button>
      <button type="button" data-tab="guardlink">Guard Link <b id="n-guard"></b></button>
    </div>
    <div class="nav-right">
      <button class="ghost" type="button" id="b-pin">Pin SSID Passport</button>
    </div>
  </nav>

  <div class="banner" id="banner" hidden>
    <span id="banner-text"></span>
    <button class="ghost banner-btn" type="button" id="banner-reset">Back to Live Wi-Fi</button>
  </div>

  <main>
    <section id="s-overview">
      <figure class="plate">
        <div class="stage" id="stage">
          <canvas id="eagle-canvas" width="744" height="744" aria-label="60fps procedural 3D Raymarched ASCII Eagle Eye whose #C6FF3D radial iris scans network frames and locks crimson on MITM lies."></canvas>
          <pre class="ascii-plate" id="ascii-plate" hidden></pre>
          <span class="hud tl">Route <b id="h-route">--</b></span>
          <span class="hud tr">DNS Diff <b id="h-dns">--</b></span>
          <span class="hud ml">IPv6 RA <b id="h-v6">--</b></span>
          <span class="hud mr">TLS SPKI <b id="h-tls">--</b></span>
          <span class="hud bl">USB NIC <b id="h-usb">--</b></span>
          <span class="hud br">Passport <b id="h-pass">--</b></span>
        </div>
        <pre class="tape" id="tape"></pre>
        <figcaption>
          <button type="button" id="b-toggle-ascii">Copyable raw text</button>
          <span id="cap-source">127.0.0.1 · 60fps TrueColor ASCII</span>
        </figcaption>
      </figure>

      <div class="read">
        <div class="score-kicker" id="kicker">WI-FI TRUST SCORE · LIVE SPLIT-TRUTH</div>
        <h1 class="score-hero" id="hero">--<span class="sep">&middot;</span>SCANNING</h1>
        <p class="verdict" id="verdict">Cross-examining local UDP :53 DNS, Quad9/Cloudflare DoH, TLS SPKI, and BSD kernel routes…</p>
        <div class="actions">
          <button class="primary" type="button" id="b-test">Run Safe Test</button>
          <button class="ghost" type="button" id="b-verify">Verify Live Wi-Fi</button>
          <button class="ghost" type="button" id="b-ocsf">Export OCSF JSON</button>
        </div>
        <ul class="facts" id="facts"></ul>
      </div>
    </section>

    <section id="s-receipts" hidden>
      <div class="sec-head">
        <h2>Lie Breakdown Receipt</h2>
        <span class="chip ok" id="rc-summary">5 Detectors Active</span>
      </div>
      <div class="list" id="receipt-list"></div>
      <pre class="frames" id="frame-box" hidden></pre>
    </section>

    <section id="s-timeline" hidden>
      <div class="sec-head">
        <h2>Tamper-Evident Audit Chain</h2>
        <span class="chip ok" id="chain-badge">SHA-256 Verified</span>
      </div>
      <div class="list" id="audit-list"></div>
    </section>

    <section id="s-guardlink" hidden>
      <div class="sec-head">
        <h2>sh. industries Guard Link (USB HID + Network)</h2>
        <span class="chip ok" id="gl-badge">Checking Sibling</span>
      </div>
      <div class="list" id="gl-list"></div>
    </section>
  </main>
</div>
<script src="/app.js"></script>
</body>
</html>
)HTML";
  return kHtml;
}

std::string_view HudAssets::app_js() {
  static constexpr std::string_view kJs = R"JS(
(() => {
  "use strict";

  const GLYPHS = [" ", ".", ":", "-", "=", "+", "*", "x", "%", "&", "#", "@", "/", "\\", "|", "_"];
  const DENSITY_COUNT = 12;
  const BAYER_4X4 = [
     0/16-0.5,  8/16-0.5,  2/16-0.5, 10/16-0.5,
    12/16-0.5,  4/16-0.5, 14/16-0.5,  6/16-0.5,
     3/16-0.5, 11/16-0.5,  1/16-0.5,  9/16-0.5,
    15/16-0.5,  7/16-0.5, 13/16-0.5,  5/16-0.5
  ];

  const IS_LE = (() => {
    const b = new ArrayBuffer(4);
    new Uint8Array(b)[0] = 0x0a;
    return (new Uint32Array(b)[0] & 0xff) === 0x0a;
  })();

  const packRGBA = (r, g, b) => IS_LE
    ? ((255 << 24) | ((b & 255) << 16) | ((g & 255) << 8) | (r & 255))
    : (((r & 255) << 24) | ((g & 255) << 16) | ((b & 255) << 8) | 255);

  const clamp = (v, lo, hi) => v < lo ? lo : (v > hi ? hi : v);
  const lerp = (a, b, t) => a + (b - a) * t;
  const smoothstep = (e0, e1, x) => {
    const t = clamp((x - e0) / (e1 - e0), 0.0, 1.0);
    return t * t * (3.0 - 2.0 * t);
  };

  function hash2(ix, iy) {
    let n = Math.imul(ix, 374761393) + Math.imul(iy, 668265263);
    n = Math.imul(n ^ (n >>> 13), 1274126177);
    return ((n ^ (n >>> 16)) >>> 0) / 4294967295.0;
  }

  function vnoise(x, y) {
    const ix = Math.floor(x), iy = Math.floor(y);
    const fx = x - ix, fy = y - iy;
    const ux = fx * fx * (3.0 - 2.0 * fx);
    const uy = fy * fy * (3.0 - 2.0 * fy);
    return lerp(
      lerp(hash2(ix, iy), hash2(ix + 1, iy), ux),
      lerp(hash2(ix, iy + 1), hash2(ix + 1, iy + 1), ux),
      uy
    );
  }

  function fbmOrbital(x, y) {
    return 0.50 * vnoise(x, y) +
           0.30 * vnoise(x * 2.13 + 13.7, y * 2.13 - 9.2) +
           0.20 * vnoise(x * 4.41 - 5.3,  y * 4.41 + 17.1);
  }

  function buildGlyphLUT(cw, ch) {
    const count = GLYPHS.length;
    const off = document.createElement("canvas");
    off.width = cw * count;
    off.height = ch;
    const octx = off.getContext("2d", { willReadFrequently: true });
    octx.fillStyle = "#ffffff";
    octx.textAlign = "center";
    octx.textBaseline = "middle";
    const fontPx = Math.max(6, Math.round(ch * 1.02));
    octx.font = `700 ${fontPx}px "JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace`;
    for (let i = 1; i < count; i++) {
      octx.fillText(GLYPHS[i], i * cw + cw * 0.5, ch * 0.53);
    }
    const raw = octx.getImageData(0, 0, off.width, off.height).data;
    const lut = new Uint8Array(count * cw * ch);
    for (let g = 0; g < count; g++) {
      const base = g * cw * ch;
      for (let py = 0; py < ch; py++) {
        const rowOff = py * off.width + g * cw;
        for (let px = 0; px < cw; px++) {
          const a = raw[(rowOff + px) * 4 + 3];
          lut[base + py * cw + px] = Math.min(255, Math.round(Math.pow(a / 255.0, 0.72) * 255.0));
        }
      }
    }
    return lut;
  }

  function shadeEyeCell(u, v, col, row, st, out) {
    const threat = st.threat, blink = st.blink, squint = st.squint;
    const gx = st.gx, gy = st.gy, pupilR = st.pupilRadius;
    const bayer = BAYER_4X4[((row & 3) << 2) | (col & 3)];
    const cellGrain = hash2(col * 3 + 17, row * 7 + 53) - 0.5;

    const x = u * 0.90, y = v * 0.86 + 0.02;
    const xn = clamp(x / 1.02, -1.0, 1.0);
    const archBase = Math.max(0.0, 1.0 - xn * xn * 0.80);

    const raptorSlope = (0.024 + 0.092 * threat) * (0.12 - x * 0.62);
    const upperOpen = -0.445 * Math.pow(archBase, 0.72) + 0.035 + raptorSlope + squint * 0.095;
    const lowerOpen =  0.345 * Math.pow(archBase, 0.56) - 0.008 - squint * 0.055 - threat * 0.028;

    const closedMid = lowerOpen * 0.70 + upperOpen * 0.30 + 0.025;
    const upperLidY = lerp(upperOpen, closedMid - 0.004, blink);
    const lowerLidY = lerp(lowerOpen, closedMid + 0.004, blink);

    let r = 0, g = 0, b = 0, gIdx = 0, bgMul = 0.16;

    if (y > upperLidY && y < lowerLidY && (lowerLidY - upperLidY) > 0.008) {
      const R_BALL = 0.98;
      const nx = x / R_BALL, ny = (y + 0.022) / R_BALL;
      const nz = Math.sqrt(Math.max(0.03, 1.0 - nx * nx - ny * ny));

      const gLen = Math.sqrt(gx * gx + gy * gy + 1.0);
      const Gx = gx / gLen, Gy = gy / gLen, Gz = 1.0 / gLen;
      const rxLen = Math.sqrt(1.0 + Gx * Gx);
      const RxX = 1.0 / rxLen, RxZ = -Gx / rxLen;
      const UyX = Gy * RxZ, UyY = Gz * RxX - Gx * RxZ, UyZ = -Gy * RxX;

      const theta = Math.acos(clamp(nx * Gx + ny * Gy + nz * Gz, -1.0, 1.0));
      const ix = nx * RxX + nz * RxZ;
      const iy = nx * UyX + ny * UyY + nz * UyZ;
      const polar = Math.atan2(iy, ix);

      const THETA_IRIS = 0.605;
      const uIris = theta / THETA_IRIS;

      const dTop = y - upperLidY, dBot = lowerLidY - y;
      const lidShadow = 1.0 - 0.78 * Math.exp(-dTop * 16.5);
      const botShadow = 1.0 - 0.18 * Math.exp(-dBot * 24.0);
      const cornerAO  = clamp(1.0 - Math.pow(Math.abs(x) / 0.99, 3.1) * 0.78, 0.14, 1.0);
      const sphereLit = 0.74 + 0.30 * clamp(-0.18 * nx - 0.24 * ny + 0.94 * nz, 0.0, 1.0);
      const totalAO   = lidShadow * botShadow * cornerAO;

      if (uIris <= 1.03) {
        const uPupil = pupilR / THETA_IRIS;
        const pupilEdge = smoothstep(uPupil - 0.016, uPupil + 0.016, uIris);
        const s = clamp((uIris - uPupil) / Math.max(0.15, 1.0 - uPupil), 0.0, 1.0);

        const colWave = 0.26 + 0.032 * Math.sin(polar * 15.0 + 1.3 * Math.cos(polar * 6.0));
        const colPeak = Math.exp(-Math.pow((s - colWave) / 0.15, 2.0));

        const warpA = polar + 0.06 * Math.sin(s * 10.0 + polar * 4.0);
        const spokeHi  = 0.5 + 0.5 * Math.sin(warpA * 76.0 + Math.cos(s * 12.0) * 0.5);
        const spokeMed = 0.5 + 0.5 * Math.cos(warpA * 38.0 - 0.7 * Math.sin(polar * 9.0));
        const spokeLo  = 0.5 + 0.5 * Math.sin(polar * 17.0 + 1.9);
        const cryptEnv = smoothstep(0.12, 0.30, s) * (1.0 - smoothstep(0.64, 0.86, s));
        const crypts   = Math.pow(0.5 + 0.5 * Math.sin(warpA * 24.0 + 0.7 * Math.cos(polar * 5.0)), 3.2) * cryptEnv;
        const furrows  = 0.5 + 0.5 * Math.sin(s * 26.0 + 0.4 * Math.sin(polar * 8.0));
        const radNoise = vnoise(Math.cos(polar) * (1.5 + s * 16.0) + 21.0, Math.sin(polar) * (1.5 + s * 16.0) + 37.0);

        let fiber = spokeHi * 0.40 + spokeMed * 0.34 + spokeLo * 0.16 + furrows * 0.10;
        fiber = clamp(fiber * (0.78 + 0.42 * radNoise) - crypts * 0.44 + colPeak * 0.30 + cellGrain * 0.10, 0.0, 1.0);

        const caustic = 0.80 + 0.32 * clamp(0.26 * ix + 0.30 * iy + 0.62, 0.0, 1.2);

        let trR, trG, trB;
        if (s < 0.055) {
          const rt = s / 0.055;
          trR = lerp(226, 202, rt); trG = lerp(146, 236, rt); trB = lerp(42, 64, rt);
        } else {
          const outerT = smoothstep(0.28, 0.88, s);
          trR = lerp(lerp(48, 58, outerT), lerp(206, 172, outerT), fiber) + colPeak * 28.0;
          trG = lerp(lerp(68, 52, outerT), lerp(255, 168, outerT), fiber) + colPeak * 22.0;
          trB = lerp(lerp(22, 20, outerT), lerp(72,  58,  outerT), fiber) + colPeak * 20.0;
        }

        let alR, alG, alB;
        if (s < 0.06) {
          alR = 255; alG = 166; alB = 42;
        } else {
          const aOut = smoothstep(0.26, 0.88, s);
          alR = lerp(52, lerp(255, 218, aOut), fiber) + colPeak * 34.0;
          alG = lerp(10, lerp(124,  38, aOut), fiber) + colPeak * 48.0;
          alB = lerp(10, lerp(44,   28, aOut), fiber) + colPeak * 14.0;
        }

        let irR = lerp(trR, alR, threat) * caustic;
        let irG = lerp(trG, alG, threat) * caustic;
        let irB = lerp(trB, alB, threat) * caustic;

        const limbal = smoothstep(0.81, 0.95, s);
        irR = lerp(irR, 12.0, limbal * 0.93);
        irG = lerp(irG, 15.0, limbal * 0.93);
        irB = lerp(irB, 12.0, limbal * 0.92);

        r = lerp(2.0, irR * totalAO, pupilEdge);
        g = lerp(3.0, irG * totalAO, pupilEdge);
        b = lerp(5.0, irB * totalAO, pupilEdge);
        bgMul = lerp(0.01, lerp(0.24, 0.05, limbal), pupilEdge);

        if (uIris > 0.985) {
          const sclMix = smoothstep(0.985, 1.03, uIris);
          const scB = sphereLit * totalAO;
          r = lerp(r, 218.0 * scB, sclMix);
          g = lerp(g, 245.0 * scB, sclMix);
          b = lerp(b, 255.0 * Math.min(1.0, scB * 1.08), sclMix);
          bgMul = lerp(bgMul, 0.26, sclMix);
        }
      } else {
        const sclMicro = 0.92 + 0.16 * vnoise(x * 34.0 + 5.0, y * 34.0 + 9.0) + cellGrain * 0.08;
        const irisProx = Math.exp(-Math.max(0.0, uIris - 1.0) * 1.45);
        const scLight = clamp(sphereLit * totalAO * sclMicro * (0.88 + 0.24 * irisProx), 0.0, 1.05);

        r = 212.0 * scLight;
        g = 242.0 * scLight;
        b = 255.0 * Math.min(1.0, scLight * 1.12);

        const cornerDist = smoothstep(0.54, 0.94, Math.abs(x));
        if (cornerDist > 0.01) {
          const vAng = y * 17.0 + Math.sin(x * 21.0) * 1.4 + vnoise(x * 19.0, y * 19.0) * 2.3;
          const vein = Math.pow(Math.max(0.0, Math.sin(vAng * 2.5)), 15.0) * cornerDist * (0.24 + 0.44 * threat);
          r = lerp(r, 178.0 * totalAO, vein);
          g = lerp(g,  64.0 * totalAO, vein);
          b = lerp(b,  74.0 * totalAO, vein);
        }

        const caruncle = smoothstep(-0.78, -0.95, x) * (1.0 - smoothstep(0.18, 0.32, Math.abs(y - 0.02)));
        if (caruncle > 0.01) {
          r = lerp(r, 112.0 * lidShadow, caruncle * 0.70);
          g = lerp(g,  58.0 * lidShadow, caruncle * 0.70);
          b = lerp(b,  66.0 * lidShadow, caruncle * 0.70);
        }
        bgMul = 0.25;
      }

      const cx = nx - gx * 0.25, cy = ny - gy * 0.21;
      const wx = (cx + 0.195) / 0.102, wy = (cy + 0.138) / 0.072;
      const winDist = Math.pow(Math.abs(wx + wy * 0.16), 2.5) + Math.pow(Math.abs(wy - wx * 0.10), 2.5);
      const specCore = (1.0 - smoothstep(0.52, 1.15, winDist)) * smoothstep(0.01, 0.065, dTop);
      const specHalo = Math.exp(-((cx + 0.195) ** 2 + (cy + 0.138) ** 2) / 0.018) * 0.62 * smoothstep(0.005, 0.05, dTop);
      const specPin  = Math.exp(-((cx - 0.185) ** 2 + (cy - 0.130) ** 2) / 0.0010) * 0.56 * smoothstep(0.01, 0.05, dBot);
      const tearRim  = Math.exp(-Math.pow((dBot - 0.012) / 0.011, 2.0)) * (0.55 + 0.35 * nz) * cornerAO;

      const haloAmt = clamp(specHalo + tearRim * 0.65, 0.0, 1.0);
      r = lerp(r, 196.0, haloAmt); g = lerp(g, 244.0, haloAmt); b = lerp(b, 255.0, haloAmt);

      const coreAmt = clamp(specCore + specPin + tearRim * 0.42, 0.0, 1.0);
      r = lerp(r, 255.0, coreAmt); g = lerp(g, 255.0, coreAmt); b = lerp(b, 255.0, coreAmt);
      if (coreAmt > 0.25) bgMul = Math.max(bgMul, 0.34 * coreAmt);

      const lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0;
      gIdx = (clamp(lum + bayer * 0.085, 0.0, 0.999) * DENSITY_COUNT) | 0;
      if (uIris < (pupilR / THETA_IRIS) - 0.016 && coreAmt < 0.07 && haloAmt < 0.09) gIdx = 0;
    } else {
      let tone = 0.0, dirGlyph = -1;
      const fbm = fbmOrbital(x * 22.0 + 7.4, y * 26.0 - 3.8);
      const finePore = vnoise(x * 68.0 - 11.0, y * 74.0 + 23.0);
      const fAngle = Math.atan2(y * 1.1, x * 0.95);
      const radDist = Math.sqrt(x * x + y * y * 1.2);
      const featherScales = 0.5 + 0.5 * Math.sin(radDist * 48.0 - Math.cos(fAngle * 16.0) * 1.8 + fbm * 2.5);
      const tex = clamp(fbm * 0.48 + finePore * 0.28 + featherScales * 0.24 + cellGrain * 0.22, 0.04, 1.0);

      if (y <= upperLidY) {
        const dUp = upperLidY - y;
        const creaseDist = (0.195 - 0.040 * xn * xn - 0.052 * threat) * (1.0 - 0.32 * blink);
        if (dUp < 0.024) {
          tone = 0.03 + 0.05 * tex;
        } else if (dUp < creaseDist) {
          const ft = (dUp - 0.024) / Math.max(0.04, creaseDist - 0.024);
          tone = (0.20 + 0.58 * Math.pow(Math.sin(ft * Math.PI), 0.78)) * (1.0 - 0.86 * smoothstep(0.76, 1.0, ft));
          tone *= (0.66 + 0.62 * tex);
          if (dUp < 0.165) {
            const lashSweep = x * 0.92;
            const lashWave = Math.pow(0.5 + 0.5 * Math.sin((x + (dUp - 0.016) * lashSweep * 1.75) * 23.0 * Math.PI), 6.5);
            const lashHit = lashWave * (1.0 - smoothstep(0.025, 0.16, dUp)) * (1.0 - Math.pow(Math.abs(xn), 3.2) * 0.35);
            if (lashHit > 0.28) {
              tone *= Math.max(0.06, 1.0 - 0.92 * lashHit);
              if (lashHit > 0.46) dirGlyph = lashSweep < -0.24 ? 13 : (lashSweep > 0.24 ? 12 : 14);
            }
          }
        } else {
          const bDist = dUp - creaseDist;
          const sulcusAO = smoothstep(0.0, 0.048, bDist);
          const browArch = Math.exp(-Math.pow((bDist - 0.13) / 0.24, 2.0));
          const topVig = 1.0 - smoothstep(0.26, 0.68, bDist) * 0.56;
          const plume = 0.5 + 0.5 * Math.sin((x * 36.0 - bDist * x * 38.0) + fbm * 3.4);
          tone = sulcusAO * (0.22 + 0.54 * browArch) * topVig * (0.92 - 0.16 * x) * (0.52 + 0.64 * tex + 0.22 * plume);
        }
      } else {
        const dLo = y - lowerLidY;
        const loCrease = 0.145 - 0.028 * xn * xn;
        if (dLo < 0.020) {
          tone = 0.07 + 0.09 * tex;
        } else if (dLo < loCrease) {
          const lt = (dLo - 0.020) / Math.max(0.04, loCrease - 0.020);
          tone = (0.20 + 0.48 * Math.pow(Math.sin(lt * Math.PI), 0.82)) * (1.0 - 0.55 * smoothstep(0.74, 1.0, lt));
          tone *= (0.64 + 0.64 * tex);
          if (dLo < 0.085) {
            const loHit = Math.pow(0.5 + 0.5 * Math.sin((x - dLo * x * 1.35) * 27.0 * Math.PI), 8.5) * (1.0 - dLo / 0.085);
            if (loHit > 0.34) tone *= 0.28;
          }
        } else {
          const cDist = dLo - loCrease;
          const grooveRec = 0.62 + 0.38 * smoothstep(0.0, 0.055, cDist);
          const cheekLit = Math.exp(-Math.pow((cDist - 0.11) / 0.36, 2.0));
          const botVig = 1.0 - smoothstep(0.22, 0.64, cDist) * 0.60;
          const vertStriae = 0.5 + 0.5 * Math.sin(x * 58.0 + Math.sin(y * 22.0) * 1.1 + fbm * 3.2);
          tone = grooveRec * (0.20 + 0.42 * cheekLit) * botVig * (0.92 - 0.12 * x) * (0.50 + 0.62 * tex + 0.28 * vertStriae);
        }
      }

      tone = clamp(tone * (1.0 - Math.pow(Math.abs(x), 2.4) * 0.42), 0.02, 0.96);
      const tCurve = Math.pow(tone, 0.90);
      r = lerp(8.0,  218.0, tCurve) + threat * tone * 24.0;
      g = lerp(10.0, 224.0, tCurve) - threat * tone * 7.0;
      b = lerp(15.0, 236.0, tCurve) - threat * tone * 11.0;
      bgMul = 0.12;

      const lum = clamp(tone + bayer * 0.12 + cellGrain * 0.08, 0.01, 0.999);
      gIdx = dirGlyph >= 0 ? dirGlyph : Math.max(1, (lum * DENSITY_COUNT) | 0);
    }

    out[0] = clamp(Math.round(r), 0, 255);
    out[1] = clamp(Math.round(g), 0, 255);
    out[2] = clamp(Math.round(b), 0, 255);
    out[3] = clamp(Math.round(r * bgMul + 3), 0, 255);
    out[4] = clamp(Math.round(g * bgMul + 4), 0, 255);
    out[5] = clamp(Math.round(b * bgMul + 7), 0, 255);
    out[6] = gIdx;
  }

  let state = null;
  let asciiMode = false;
  let tapeTick = 0;

  const stageEl = document.getElementById("stage");
  const canvas = document.getElementById("eagle-canvas");
  const ctx = canvas.getContext("2d", { alpha: false });
  const asciiPlate = document.getElementById("ascii-plate");

  // 124 cols x 93 rows @ 6x8 physical Retina glyph cells = 11,532 live shaded ASCII glyphs per frame!
  const CW = 6, CH = 8;
  const COLS = 124, ROWS = 93;
  canvas.width = COLS * CW;
  canvas.height = ROWS * CH;

  let glyphLUT = buildGlyphLUT(CW, CH);
  const imgData = ctx.createImageData(canvas.width, canvas.height);
  const pixels32 = new Uint32Array(imgData.data.buffer);
  const scratch = [0, 0, 0, 0, 0, 0, 0];

  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(() => {
      glyphLUT = buildGlyphLUT(CW, CH);
      renderEyeFrame(0);
    });
  }

  let threat = 0.0, targetThreat = 0.0;
  let pointerX = 0.0, pointerY = 0.0, hasPointer = false;
  let sacX = 0.0, sacY = 0.0, nextSac = 0.9;
  let gx = 0.0, gy = 0.0, squint = 0.0;
  let blink = 0.0, blinkPhase = -1.0, nextBlink = 2.7;
  let pupilFlash = 0.0, elapsed = 0.0;

  function renderEyeFrame(dt) {
    elapsed += dt;
    const kS = dt > 0 ? (1.0 - Math.exp(-dt * 11.0)) : 1.0;
    threat = lerp(threat, targetThreat, dt > 0 ? clamp(dt * 9.5, 0.0, 1.0) : 1.0);
    pupilFlash *= Math.exp(-dt * 5.5);

    if (dt > 0 && elapsed >= nextSac) {
      if (threat > 0.5) {
        sacX = (Math.random() - 0.5) * 0.045;
        sacY = (Math.random() - 0.5) * 0.032;
        nextSac = elapsed + 0.35 + Math.random() * 0.55;
      } else {
        const snap = Math.random() < 0.40;
        sacX = snap ? 0.0 : (Math.random() - 0.5) * 0.28;
        sacY = snap ? 0.0 : (Math.random() - 0.5) * 0.16;
        nextSac = elapsed + 0.90 + Math.random() * 1.65;
      }
    }

    if (dt > 0 && elapsed >= nextBlink && blinkPhase < 0.0) {
      blinkPhase = 0.0;
      nextBlink = elapsed + 2.8 + Math.random() * 3.4;
    }
    if (blinkPhase >= 0.0) {
      blinkPhase += dt / 0.19;
      if (blinkPhase >= 1.0) {
        blinkPhase = -1.0; blink = 0.0;
      } else if (blinkPhase < 0.34) {
        const u = blinkPhase / 0.34; blink = u * u;
      } else {
        const o = (blinkPhase - 0.34) / 0.66; blink = 1.0 - o * (2.0 - o);
      }
    }

    gx = lerp(gx, (hasPointer ? pointerX * 0.42 : 0.0) + sacX, clamp(kS * 1.35, 0.0, 1.0));
    gy = lerp(gy, (hasPointer ? pointerY * 0.28 : 0.0) + sacY, clamp(kS * 1.35, 0.0, 1.0));

    const focusMag = Math.hypot(gx, gy);
    squint = lerp(squint, clamp(threat * 0.68 + focusMag * 0.16, 0.0, 0.88), dt > 0 ? clamp(dt * 8.0, 0.0, 1.0) : 1.0);
    const hippus = Math.sin(elapsed * 2.3) * 0.006 + Math.cos(elapsed * 3.7) * 0.004;
    const pupilRadius = clamp(lerp(0.192, 0.138, threat) + hippus + pupilFlash - focusMag * 0.015, 0.110, 0.265);

    const physW = canvas.width;
    const glyphSpan = CW * CH;
    const st = { threat, blink, squint, gx, gy, pupilRadius };

    for (let row = 0; row < ROWS; row++) {
      const v = ((row + 0.5) / ROWS) * 2.0 - 1.0;
      const dstRowBase = row * CH * physW;
      for (let col = 0; col < COLS; col++) {
        const u = ((col + 0.5) / COLS) * 2.0 - 1.0;
        shadeEyeCell(u, v, col, row, st, scratch);
        const fgR = scratch[0], fgG = scratch[1], fgB = scratch[2];
        const bgR = scratch[3], bgG = scratch[4], bgB = scratch[5];
        const gIdx = scratch[6];
        const bg32 = packRGBA(bgR, bgG, bgB);

        if (gIdx === 0) {
          for (let py = 0; py < CH; py++) {
            const pOff = dstRowBase + py * physW + col * CW;
            for (let px = 0; px < CW; px++) pixels32[pOff + px] = bg32;
          }
          continue;
        }

        const fg32 = packRGBA(fgR, fgG, fgB);
        const gBase = gIdx * glyphSpan;
        const dR = fgR - bgR, dG = fgG - bgG, dB = fgB - bgB;
        for (let py = 0; py < CH; py++) {
          const pOff = dstRowBase + py * physW + col * CW;
          const lOff = gBase + py * CW;
          for (let px = 0; px < CW; px++) {
            const a = glyphLUT[lOff + px];
            if (a === 0) pixels32[pOff + px] = bg32;
            else if (a >= 250) pixels32[pOff + px] = fg32;
            else pixels32[pOff + px] = packRGBA(bgR + ((dR * a) >> 8), bgG + ((dG * a) >> 8), bgB + ((dB * a) >> 8));
          }
        }
      }
    }
    ctx.putImageData(imgData, 0, 0);
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, m => ({
      "&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"
    }[m]));
  }

  function renderUI(immediateEye) {
    if (!state || !state.report) return;
    const r = state.report;
    const alert = r.status === "INTERCEPTED";
    const guarded = r.status === "GUARDED";
    document.body.classList.toggle("alert", alert);
    document.body.classList.toggle("guarded", guarded);

    const nextTarget = alert ? 1.0 : 0.0;
    if (nextTarget !== targetThreat) {
      targetThreat = nextTarget;
      pupilFlash = alert ? 0.085 : -0.03;
      if (alert) { sacX = 0.0; sacY = 0.0; }
    }
    if (immediateEye) {
      threat = targetThreat;
      squint = targetThreat * 0.68;
      renderEyeFrame(0);
    }

    document.getElementById("kicker").textContent = r.simulated
      ? "WI-FI TRUST SCORE · SAFE TEST REPLAY (HOSTILE_HOTEL_MITM.PCAP)"
      : ("WI-FI TRUST SCORE · LIVE " + (r.network.ssid || "NETWORK").toUpperCase());

    document.getElementById("hero").innerHTML = `${r.score}<span class="sep">&middot;</span>${esc(r.status)}`;
    document.getElementById("verdict").textContent = r.verdict;

    const banner = document.getElementById("banner");
    if (r.simulated) {
      banner.hidden = false;
      document.getElementById("banner-text").textContent =
        "Safe test replay active: dissected 7 hostile frames through libpcap without touching your live Wi-Fi.";
    } else {
      banner.hidden = true;
    }

    const byDet = {};
    (r.receipts || []).forEach(rc => { byDet[rc.detector] = rc.passed; });
    document.getElementById("h-route").textContent = byDet.tunnelvision === false ? "HIJACK /1" : "CLEAN /0";
    document.getElementById("h-v6").textContent    = byDet.ipv6_mitm6 === false ? "ROGUE RDNSS" : "QUIET";
    document.getElementById("h-dns").textContent   = byDet.split_truth === false ? "MISMATCH" : "DOH MATCH";
    const tls0 = (r.network.tls_checks || [])[0];
    document.getElementById("h-tls").textContent   = (tls0 && tls0.intercepted_by_proxy) ? "MITM CA" : "DIRECT";
    document.getElementById("h-usb").textContent   = byDet.usb_nic_guard === false ? "SPOOFED" : "VERIFIED";
    document.getElementById("h-pass").textContent  = byDet.passport === false ? "DRIFT!" : "PINNED";

    const gw = r.network.gateway_ip
      ? `${esc(r.network.gateway_ip)} · <b>${esc(r.network.gateway_mac || "ARP pending")}</b> (${esc(r.network.gateway_vendor || "Router")})`
      : "No IPv4 gateway";
    const c0 = (r.network.canaries || [])[0];
    const dnsFact = c0
      ? `Canary <b>${esc(c0.domain)}</b>: local <b>${esc(c0.local_ip || "n/a")}</b> vs Quad9 DoH <b>${esc(c0.quad9_doh_ip || c0.cloudflare_doh_ip || "n/a")}</b>`
      : "Split-Truth DNS ready";
    const vpnFact = r.network.vpn_active
      ? `Active VPN cloak: <b>${esc((r.network.vpn_ifaces || []).join(", "))}</b> verified against /1 bypass routes`
      : `Interface <b>${esc(r.network.primary_iface || "en0")}</b> · VPN cloak inactive`;
    document.getElementById("facts").innerHTML = `
      <li>Gateway: ${gw}</li>
      <li>${dnsFact}</li>
      <li>${vpnFact}</li>
    `;

    const lies = (r.findings || []).length;
    document.getElementById("n-lies").textContent = lies ? String(lies) : "";
    document.getElementById("n-audit").textContent = String((state.audit || []).length || "");
    const gl = state.guard_link || {};
    document.getElementById("n-guard").textContent = gl.installed ? "ON" : "";

    const rList = document.getElementById("receipt-list");
    const rcBadge = document.getElementById("rc-summary");
    rcBadge.textContent = lies ? `${lies} Network Lie(s) Caught` : "All 5 Blind Spots Clean";
    rcBadge.className = "chip " + (lies ? "bad" : "ok");

    rList.innerHTML = (r.receipts || []).map(rc => `
      <div class="row">
        <div>
          <h3>${esc(rc.label)}</h3>
          <p><b>Claimed:</b> ${esc(rc.claimed)}</p>
          <p><b>Proved:</b> ${esc(rc.proved)}</p>
        </div>
        <span class="chip ${rc.passed ? "ok" : "bad"}">${rc.passed ? "VERIFIED" : "LIE CAUGHT"}</span>
      </div>
    `).join("");

    const fbox = document.getElementById("frame-box");
    if (r.frame_previews && r.frame_previews.length) {
      fbox.hidden = false;
      fbox.textContent = r.frame_previews.join("\n");
    } else {
      fbox.hidden = true;
    }

    const av = state.audit_verify || { ok: true, entries: 0 };
    const cb = document.getElementById("chain-badge");
    cb.textContent = av.ok ? `SHA-256 Chain Intact (${av.entries} entries)` : `TAMPERED at #${av.broken_at}`;
    cb.className = "chip " + (av.ok ? "ok" : "bad");
    document.getElementById("audit-list").innerHTML = (state.audit || []).slice().reverse().map(a => `
      <div class="row">
        <div>
          <h3>#${esc(a.seq)} · ${esc(a.event)}</h3>
          <p>${esc(a.iso)} — ${esc(JSON.stringify(a.details || {}))}</p>
          <div class="kvline">sha256: ${esc((a.hash || "").slice(0, 24))}…  prev: ${esc((a.prev_hash || "").slice(0, 16))}…</div>
        </div>
        <span class="chip ok">0600</span>
      </div>
    `).join("");

    const glBadge = document.getElementById("gl-badge");
    glBadge.textContent = gl.composite_usb_alert ? "COMPOSITE BADUSB ALERT" : (gl.installed ? "DuckyGuard Linked" : "Not Detected");
    glBadge.className = "chip " + (gl.composite_usb_alert ? "bad" : "ok");
    document.getElementById("gl-list").innerHTML = `
      <div class="row">
        <div>
          <h3>Physical USB HID + Network Correlation</h3>
          <p>${esc(gl.correlation_note || "DuckyGuard folder not found in ~/Library/Application Support/DuckyGuard.")}</p>
          <div class="kvline">Trusted Keyboards: ${esc(gl.trusted_keyboard_count || 0)} · Recorded HID Incidents: ${esc(gl.incident_count || 0)}</div>
        </div>
        <span class="chip ${gl.composite_usb_alert ? "bad" : "ok"}">${gl.installed ? "LINKED" : "STANDALONE"}</span>
      </div>
      ${gl.latest_incident_id ? `
      <div class="row">
        <div>
          <h3>Latest DuckyGuard Incident · ${esc(gl.latest_incident_id)}</h3>
          <p>${esc(gl.latest_incident_summary)}</p>
        </div>
        <span class="chip ok">HID TAP</span>
      </div>` : ""}
    `;
  }

  async function refreshState(immediateEye) {
    const res = await fetch("/api/state");
    state = await res.json();
    renderUI(immediateEye);
  }

  document.querySelectorAll(".tabs button").forEach(btn => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      document.querySelectorAll(".tabs button").forEach(b => {
        if (b === btn) b.setAttribute("aria-current", "page");
        else b.removeAttribute("aria-current");
      });
      ["overview", "receipts", "timeline", "guardlink"].forEach(id => {
        document.getElementById("s-" + id).hidden = (id !== target);
      });
    });
  });

  document.getElementById("b-toggle-ascii").addEventListener("click", (e) => {
    asciiMode = !asciiMode;
    asciiPlate.hidden = !asciiMode;
    stageEl.classList.toggle("raw-mode", asciiMode);
    e.target.textContent = asciiMode ? "View 60fps TrueColor" : "Copyable raw text";
    if (asciiMode && state && state.ascii_frames && state.ascii_frames.length) {
      asciiPlate.innerHTML = state.ascii_frames[0];
    }
  });

  document.getElementById("b-test").addEventListener("click", async () => {
    const btn = document.getElementById("b-test");
    btn.disabled = true;
    await fetch("/api/safe-test", { method: "POST" });
    await refreshState(false);
    btn.disabled = false;
  });

  async function triggerLiveVerify() {
    const btn = document.getElementById("b-verify");
    btn.disabled = true;
    btn.textContent = "Verifying…";
    await fetch("/api/verify", { method: "POST" });
    await refreshState(false);
    btn.disabled = false;
    btn.textContent = "Verify Live Wi-Fi";
  }

  document.getElementById("b-verify").addEventListener("click", triggerLiveVerify);
  document.getElementById("banner-reset").addEventListener("click", triggerLiveVerify);

  document.getElementById("b-pin").addEventListener("click", async () => {
    await fetch("/api/passport/trust", { method: "POST" });
    await refreshState(false);
  });

  document.getElementById("b-ocsf").addEventListener("click", () => {
    window.open("/api/ocsf", "_blank");
  });

  window.addEventListener("pointermove", (e) => {
    const rect = stageEl.getBoundingClientRect();
    if (rect.width < 10) return;
    const cx = rect.left + rect.width * 0.5;
    const cy = rect.top + rect.height * 0.5;
    pointerX = clamp((e.clientX - cx) / Math.max(rect.width, 280), -1.0, 1.0);
    pointerY = clamp((e.clientY - cy) / Math.max(rect.height, 280), -1.0, 1.0);
    hasPointer = true;
  }, { passive: true });

  stageEl.addEventListener("click", () => {
    if (blinkPhase < 0.0) blinkPhase = 0.0;
    pupilFlash = 0.06;
  });

  const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  renderEyeFrame(0);
  if (!reduceMotion) {
    let lastNow = performance.now();
    const animate = (now) => {
      const dt = clamp((now - lastNow) * 0.001, 0.001, 0.05);
      lastNow = now;
      if (!asciiMode && !document.hidden) {
        renderEyeFrame(dt);
      }
      requestAnimationFrame(animate);
    };
    requestAnimationFrame(animate);
  }

  setInterval(() => {
    tapeTick++;
    if (asciiMode && state && state.ascii_frames && state.ascii_frames.length) {
      asciiPlate.innerHTML = state.ascii_frames[tapeTick % state.ascii_frames.length];
    }
    const tape = document.getElementById("tape");
    if (state && state.report) {
      const alert = state.report.status === "INTERCEPTED";
      const glyph = alert ? "<b>!MITM</b> " : "<b>.OK</b> ";
      const stream = "L2:ETH  ARP:0806  DHCP:OPT121  ICMPV6:RA134  DNS:UDP53==DOH  TLS:SPKI  ";
      const rot = tapeTick % stream.length;
      tape.innerHTML = glyph + esc(stream.slice(rot) + stream.slice(0, rot));
    }
  }, 90);

  refreshState(true);
})();
)JS";
  return kJs;
}

} // namespace frameeagle
