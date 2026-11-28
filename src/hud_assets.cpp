#include "frameeagle/hud_assets.hpp"

namespace frameeagle {

std::string_view HudAssets::app_css() {
  static constexpr std::string_view kCss = R"CSS(
/* FrameEagle HUD — sh. industries sibling to DuckyGuard.
 * Deep obsidian paper (#0B0E17 / oklch(16% 0.035 272)), crisp 1px wireframe borders,
 * signature electric lime-green dot/iris (#C6FF3D), Sofia Sans Extra Condensed + Hanken Grotesk + JetBrains Mono.
 */
@font-face { font-family: "Sofia Sans Extra Condensed"; src: url("/fonts/SofiaSansExtraCondensed.ttf") format("truetype"); font-weight: 100 900; font-display: swap; }
@font-face { font-family: "Hanken Grotesk"; src: url("/fonts/HankenGrotesk.ttf") format("truetype"); font-weight: 100 900; font-display: swap; }
@font-face { font-family: "JetBrains Mono"; src: url("/fonts/JetBrainsMono.ttf") format("truetype"); font-weight: 100 800; font-display: swap; }

:root {
  color-scheme: dark;
  --color-paper: #0B0E17;
  --color-paper-2: #111625;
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
  --text-display: 84px;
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
}
body.alert .stage { border-color: var(--color-danger); }
.stage canvas { display: block; width: 372px; height: 372px; image-rendering: pixelated; }
.ascii-plate {
  position: absolute; inset: 0; margin: 0; padding: 14px 6px;
  background: var(--color-paper-2); color: var(--color-muted);
  font-family: var(--font-mono); font-size: 7.5px; line-height: 16.5px;
  white-space: pre; overflow: hidden;
}
.ascii-plate b { color: var(--color-accent); font-weight: 700; text-shadow: 0 0 8px var(--color-accent-glow); }
body.alert .ascii-plate b { color: var(--color-danger); text-shadow: 0 0 10px var(--color-danger-glow); }

.leads { position: absolute; inset: 0; width: 372px; height: 372px; pointer-events: none; }
.leads line { stroke: var(--color-text); stroke-width: 1; opacity: .58; }
.leads circle { fill: var(--color-paper); stroke: var(--color-accent); stroke-width: 1.25; }
body.alert .leads circle { stroke: var(--color-danger); }

.hud {
  position: absolute;
  font-family: var(--font-mono);
  font-size: 10px;
  letter-spacing: var(--track-label);
  text-transform: uppercase;
  color: var(--color-text);
  background: rgba(11, 14, 23, 0.92);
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
  <meta name="color-scheme" content="dark">
  <title>FrameEagle · sh. industries</title>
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
    <button class="ghost" type="button" id="banner-reset" style="color:inherit;border-color:currentColor;font-size:14px;padding:2px 9px;">Back to Live Wi-Fi</button>
  </div>

  <main>
    <section id="s-overview">
      <figure class="plate">
        <div class="stage" id="stage">
          <canvas id="eagle-canvas" width="744" height="744" aria-label="All-seeing cybernetic eagle head whose #C6FF3D iris scans network frames and locks crimson on MITM lies."></canvas>
          <pre class="ascii-plate" id="ascii-plate" hidden></pre>
          <svg class="leads" viewBox="0 0 372 372" aria-hidden="true">
            <line x1="54" y1="28" x2="175" y2="96"></line><circle cx="175" cy="96" r="3"></circle>
            <line x1="316" y1="28" x2="218" y2="152"></line><circle cx="218" cy="152" r="3.5"></circle>
            <line x1="52" y1="186" x2="112" y2="214"></line><circle cx="112" cy="214" r="3"></circle>
            <line x1="318" y1="186" x2="256" y2="206"></line><circle cx="256" cy="206" r="3"></circle>
            <line x1="58" y1="346" x2="138" y2="278"></line><circle cx="138" cy="278" r="3"></circle>
            <line x1="310" y1="346" x2="232" y2="294"></line><circle cx="232" cy="294" r="3"></circle>
          </svg>
          <span class="hud tl">Route <b id="h-route">--</b></span>
          <span class="hud tr">DNS Diff <b id="h-dns">--</b></span>
          <span class="hud ml">IPv6 RA <b id="h-v6">--</b></span>
          <span class="hud mr">TLS SPKI <b id="h-tls">--</b></span>
          <span class="hud bl">USB NIC <b id="h-usb">--</b></span>
          <span class="hud br">Passport <b id="h-pass">--</b></span>
        </div>
        <pre class="tape" id="tape"></pre>
        <figcaption>
          <button type="button" id="b-toggle-ascii">View as ASCII</button>
          <span id="cap-source">127.0.0.1 local sensor</span>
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
  const BAYER = [
    [0,48,12,60,3,51,15,63],[32,16,44,28,35,19,47,31],
    [8,56,4,52,11,59,7,55],[40,24,36,20,43,27,39,23],
    [2,50,14,62,1,49,13,61],[34,18,46,30,33,17,45,29],
    [10,58,6,54,9,57,5,53],[42,26,38,22,41,25,37,21]
  ];

  let state = null;
  let asciiMode = false;
  let tick = 0;
  let pointerX = 0, pointerY = 0;

  const canvas = document.getElementById("eagle-canvas");
  const ctx = canvas.getContext("2d");
  const asciiPlate = document.getElementById("ascii-plate");

  // Precompute fierce cybernetic Eagle Head tone field on a 124x124 grid (rendered 6x -> 744x744 @2x)
  const GW = 124, GH = 124;
  const eagleTone = new Float32Array(GW * GH);
  const eagleMask = new Uint8Array(GW * GH);

  function pointInPoly(px, py, poly) {
    let inside = false;
    for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
      const xi = poly[i][0], yi = poly[i][1];
      const xj = poly[j][0], yj = poly[j][1];
      if (((yi > py) !== (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi + 1e-6) + xi)) {
        inside = !inside;
      }
    }
    return inside;
  }

  // Fierce three-quarter profile cyber-eagle facing left with hooked raptorial beak & swept crest feathers
  const headPoly = [
    [16, 69], [20, 61], [30, 54], [41, 49], [46, 41],
    [54, 29], [68, 22], [84, 19], [99, 21], [93, 27],
    [105, 29], [97, 36], [108, 41], [101, 49], [106, 59],
    [102, 72], [97, 86], [101, 100], [64, 102], [58, 91],
    [55, 82], [46, 79], [36, 81], [27, 77], [21, 82], [17, 76]
  ];
  const beakHook = [
    [16, 69], [20, 61], [30, 54], [43, 50], [49, 57],
    [46, 67], [35, 72], [24, 73], [20, 81], [16, 75]
  ];

  for (let y = 0; y < GH; y++) {
    for (let x = 0; x < GW; x++) {
      const idx = y * GW + x;
      if (!pointInPoly(x, y, headPoly)) continue;
      eagleMask[idx] = 1;
      // Directional sculptural shading + cybernetic armor seams + feather ridges
      const nx = (x - 62) / 46;
      const ny = (y - 58) / 44;
      let v = 0.58 - 0.28 * nx - 0.22 * ny;
      const featherWave = Math.sin((x * 0.42 + y * 0.28)) * 0.12;
      if (x > 58) v += featherWave;
      if (pointInPoly(x, y, beakHook)) {
        v = 0.82 - (y - 54) * 0.018;
      }
      // Brow ridge shadow above eye (eye center ~ 69, 49)
      const dxE = x - 69, dyE = y - 49;
      const distE = Math.hypot(dxE, dyE);
      if (distE < 14.5) v = 0.08; // socket cavity
      if (dyE < -7 && dyE > -14 && Math.abs(dxE + 2) < 15) v = 0.92; // fierce supraorbital ridge
      // Armor seam diagonal
      if (Math.abs((x - 52) - (y - 48) * 0.75) < 1.1 && y > 48) v = 0.12;
      eagleTone[idx] = Math.max(0, Math.min(1, v));
    }
  }

  function drawEaglePlate() {
    const alert = state && state.report && state.report.status === "INTERCEPTED";
    const W = canvas.width, H = canvas.height;
    ctx.fillStyle = alert ? "#14090D" : "#111625";
    ctx.fillRect(0, 0, W, H);

    // Subtle sacred-geometry radar circles + crosshairs (twin to DuckyGuard plate)
    ctx.strokeStyle = alert ? "rgba(255, 69, 58, 0.30)" : "rgba(198, 255, 61, 0.22)";
    ctx.lineWidth = 2;
    for (const r of [150, 248, 326]) {
      ctx.beginPath();
      ctx.arc(W / 2, H / 2, r, 0, Math.PI * 2);
      ctx.stroke();
    }
    // Inscribed geometric chords
    ctx.beginPath();
    for (let i = 0; i < 6; i++) {
      const a = (tick * 0.004) + (i * Math.PI / 3);
      const x = W / 2 + Math.cos(a) * 326;
      const y = H / 2 + Math.sin(a) * 326;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.closePath();
    ctx.stroke();

    // Ordered Bayer pixel-dithered Eagle Head
    const cell = 6;
    const inkMain = alert ? "#FF6961" : "#E6EAF4";
    ctx.fillStyle = inkMain;
    for (let y = 0; y < GH; y++) {
      for (let x = 0; x < GW; x++) {
        const idx = y * GW + x;
        if (!eagleMask[idx]) continue;
        const thresh = (BAYER[y & 7][x & 7] + 0.5) / 64.0;
        if (eagleTone[idx] > thresh) {
          ctx.fillRect(x * cell, y * cell, cell - 1, cell - 1);
        }
      }
    }

    // Glowing All-Seeing Cybernetic Eye at (69 * 6, 49 * 6) = (414, 294)
    const blink = (tick % 90) >= 87;
    const scanOffsetX = alert ? 0 : Math.sin(tick * 0.07) * 7 + pointerX * 8;
    const scanOffsetY = alert ? 0 : Math.cos(tick * 0.05) * 3 + pointerY * 6;
    const ex = 414 + scanOffsetX;
    const ey = 294 + scanOffsetY;
    const eyeColor = alert ? "#FF453A" : "#C6FF3D";

    // Outer cybernetic segmented reticle ring
    ctx.save();
    ctx.translate(414, 294);
    ctx.rotate(tick * (alert ? -0.05 : 0.02));
    ctx.strokeStyle = eyeColor;
    ctx.lineWidth = 4;
    for (let s = 0; s < 8; s++) {
      ctx.beginPath();
      ctx.arc(0, 0, 56, s * (Math.PI / 4) + 0.08, (s + 1) * (Math.PI / 4) - 0.14);
      ctx.stroke();
    }
    ctx.restore();

    // Radial glow
    const grad = ctx.createRadialGradient(ex, ey, 4, ex, ey, 54);
    grad.addColorStop(0, alert ? "rgba(255, 69, 58, 0.95)" : "rgba(198, 255, 61, 0.95)");
    grad.addColorStop(0.45, alert ? "rgba(255, 69, 58, 0.35)" : "rgba(198, 255, 61, 0.35)");
    grad.addColorStop(1, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.arc(ex, ey, 54, 0, Math.PI * 2);
    ctx.fill();

    // Iris / blink shutter
    ctx.fillStyle = eyeColor;
    if (blink && !alert) {
      ctx.fillRect(414 - 32, 294 - 3, 64, 6);
    } else {
      ctx.beginPath();
      ctx.arc(ex, ey, 20, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = "#0B0E17";
      ctx.beginPath();
      ctx.arc(ex, ey, 7, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = "#FFFFFF";
      ctx.fillRect(ex - 9, ey - 9, 5, 5);
    }
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, m => ({
      "&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"
    }[m]));
  }

  function renderUI() {
    if (!state || !state.report) return;
    const r = state.report;
    const alert = r.status === "INTERCEPTED";
    const guarded = r.status === "GUARDED";
    document.body.classList.toggle("alert", alert);
    document.body.classList.toggle("guarded", guarded);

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

    // Callout badges on the Eagle plate
    const byDet = {};
    (r.receipts || []).forEach(rc => { byDet[rc.detector] = rc.passed; });
    document.getElementById("h-route").textContent = byDet.tunnelvision === false ? "HIJACK /1" : "CLEAN /0";
    document.getElementById("h-v6").textContent    = byDet.ipv6_mitm6 === false ? "ROGUE RDNSS" : "QUIET";
    document.getElementById("h-dns").textContent   = byDet.split_truth === false ? "MISMATCH" : "DOH MATCH";
    const tls0 = (r.network.tls_checks || [])[0];
    document.getElementById("h-tls").textContent   = (tls0 && tls0.intercepted_by_proxy) ? "MITM CA" : "DIRECT";
    document.getElementById("h-usb").textContent   = byDet.usb_nic_guard === false ? "SPOOFED" : "VERIFIED";
    document.getElementById("h-pass").textContent  = byDet.passport === false ? "DRIFT!" : "PINNED";

    // Bottom facts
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

    // Counts in tabs
    const lies = (r.findings || []).length;
    document.getElementById("n-lies").textContent = lies ? String(lies) : "";
    document.getElementById("n-audit").textContent = String((state.audit || []).length || "");
    const gl = state.guard_link || {};
    document.getElementById("n-guard").textContent = gl.installed ? "ON" : "";

    // Lie Receipts list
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

    // Audit chain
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

    // Guard Link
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

  async function refreshState() {
    const res = await fetch("/api/state");
    state = await res.json();
    renderUI();
  }

  // Tab switching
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
    canvas.style.visibility = asciiMode ? "hidden" : "visible";
    e.target.textContent = asciiMode ? "View as engraving" : "View as ASCII";
  });

  document.getElementById("b-test").addEventListener("click", async () => {
    const btn = document.getElementById("b-test");
    btn.disabled = true;
    await fetch("/api/safe-test", { method: "POST" });
    await refreshState();
    btn.disabled = false;
  });

  async function triggerLiveVerify() {
    const btn = document.getElementById("b-verify");
    btn.disabled = true;
    btn.textContent = "Verifying…";
    await fetch("/api/verify", { method: "POST" });
    await refreshState();
    btn.disabled = false;
    btn.textContent = "Verify Live Wi-Fi";
  }

  document.getElementById("b-verify").addEventListener("click", triggerLiveVerify);
  document.getElementById("banner-reset").addEventListener("click", triggerLiveVerify);

  document.getElementById("b-pin").addEventListener("click", async () => {
    await fetch("/api/passport/trust", { method: "POST" });
    await refreshState();
  });

  document.getElementById("b-ocsf").addEventListener("click", () => {
    window.open("/api/ocsf", "_blank");
  });

  document.getElementById("stage").addEventListener("mousemove", (e) => {
    const rect = e.currentTarget.getBoundingClientRect();
    pointerX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
    pointerY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
  });

  setInterval(() => {
    tick++;
    if (!asciiMode) {
      drawEaglePlate();
    } else if (state && state.ascii_frames) {
      const idx = tick % state.ascii_frames.length;
      asciiPlate.innerHTML = state.ascii_frames[idx];
    }
    const tape = document.getElementById("tape");
    if (state && state.report) {
      const alert = state.report.status === "INTERCEPTED";
      const glyph = alert ? "<b>!MITM</b> " : "<b>.OK</b> ";
      const stream = "L2:ETH  ARP:0806  DHCP:OPT121  ICMPV6:RA134  DNS:UDP53==DOH  TLS:SPKI  ";
      const rot = tick % stream.length;
      tape.innerHTML = glyph + esc(stream.slice(rot) + stream.slice(0, rot));
    }
  }, 85);

  refreshState();
})();
)JS";
  return kJs;
}

} // namespace frameeagle
