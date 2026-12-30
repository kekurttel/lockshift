#!/usr/bin/env python3
"""Generate crisp, deterministic code-authored visual assets for Lockshift README.

Outputs under docs/media/:
  - pipeline-journey.gif      (1000x260, animated 8-step Lockshift workflow)
  - agent-workflow.gif        (1000x480, animated npx skills add + JSON agent loop)
  - openssl-hrr-trap.gif      (1000x430, animated flat ':' vs tiered '/' lab proof)
  - two-clocks-jwt-sizes.svg  (1000x360, two clocks + real Go 1.27.5 JWT cookie sizes)

Requires: python3-playwright, /usr/bin/chromium (or default playwright browser), ffmpeg.
Zero external network requests or CDN fonts.
"""

import pathlib
import shutil
import subprocess
import tempfile
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
MEDIA = ROOT / "docs" / "media"
MEDIA.mkdir(parents=True, exist_ok=True)
CHROME = "/usr/bin/chromium" if pathlib.Path("/usr/bin/chromium").exists() else None


def frames_to_gif(frames_dir: pathlib.Path, out_gif: pathlib.Path, fps: int = 12):
    palette = frames_dir / "palette.png"
    pattern = str(frames_dir / "f_%04d.png")
    subprocess.run(
        [
            "ffmpeg", "-y", "-v", "error", "-framerate", str(fps), "-i", pattern,
            "-vf", f"palettegen=max_colors=128:stats_mode=diff", str(palette),
        ],
        check=True,
    )
    subprocess.run(
        [
            "ffmpeg", "-y", "-v", "error", "-framerate", str(fps), "-i", pattern,
            "-i", str(palette),
            "-lavfi", "paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle",
            "-loop", "0", str(out_gif),
        ],
        check=True,
    )


def render_html_gif(page, html: str, width: int, height: int, out_gif: pathlib.Path,
                    duration_s: float, fps: int = 12):
    total = int(round(duration_s * fps))
    with tempfile.TemporaryDirectory(prefix="ls-gif-") as td:
        fdir = pathlib.Path(td)
        page.set_viewport_size({"width": width, "height": height})
        page.set_content(html, wait_until="load")
        for i in range(total):
            t = i / fps
            page.evaluate("t => window.renderFrame(t)", t)
            page.screenshot(path=str(fdir / f"f_{i:04d}.png"))
        frames_to_gif(fdir, out_gif, fps=fps)
    print(f"wrote {out_gif.relative_to(ROOT)} ({out_gif.stat().st_size:,} bytes, {total} frames @ {fps}fps)")


PIPELINE_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1000px; height: 260px; overflow: hidden;
    background: #0b1220; color: #f1f5f9;
    font-family: ui-sans-serif, -apple-system, "Segoe UI", Roboto, "DejaVu Sans", sans-serif;
    padding: 24px 28px;
  }
  .top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 22px; }
  .title { font-size: 16px; font-weight: 700; letter-spacing: -0.01em; }
  .title span { color: #14b8a6; }
  .badges { display: flex; gap: 8px; }
  .badge {
    font-family: ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 10.5px; color: #94a3b8; border: 1px solid #1e293b;
    background: #111827; padding: 4px 9px; border-radius: 999px;
  }
  .badge.teal { color: #5eead4; border-color: rgba(20,184,166,.35); background: rgba(20,184,166,.08); }
  .track-wrap { position: relative; margin-top: 8px; }
  .line-bg {
    position: absolute; left: 48px; right: 48px; top: 28px; height: 3px;
    background: #1e293b; border-radius: 2px;
  }
  .line-fg {
    position: absolute; left: 48px; top: 28px; height: 3px;
    background: linear-gradient(90deg, #14b8a6, #2dd4bf); border-radius: 2px;
    width: 0px;
  }
  .steps { display: grid; grid-template-columns: repeat(8, 1fr); gap: 8px; position: relative; z-index: 2; }
  .step { text-align: center; }
  .dot {
    width: 56px; height: 56px; margin: 0 auto 10px; border-radius: 14px;
    background: #111827; border: 1.5px solid #334155;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    font-family: ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px; color: #94a3b8; font-weight: 700;
  }
  .dot .n { font-size: 9px; opacity: 0.65; margin-bottom: 1px; }
  .label { font-size: 12px; font-weight: 700; color: #cbd5e1; }
  .sub { font-size: 10px; color: #64748b; margin-top: 3px; line-height: 1.25; }
  .step.done .dot { border-color: #14b8a6; color: #5eead4; background: #0f2628; }
  .step.active .dot {
    border-color: #2dd4bf; color: #042f2e; background: #14b8a6;
    transform: translateY(-4px) scale(1.06);
  }
  .step.active .label { color: #ffffff; }
  .bottom {
    margin-top: 22px; padding-top: 12px; border-top: 1px solid #1e293b;
    display: flex; justify-content: space-between; align-items: center;
    font-family: ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px; color: #94a3b8;
  }
  .rollback { color: #fbbf24; }
</style></head><body>
  <div class="top">
    <div class="title">Lockshift <span>v0.6.0</span> — End-to-End Post-Quantum Migration Loop</div>
    <div class="badges">
      <div class="badge teal">local only</div>
      <div class="badge">0 private keys leaked</div>
      <div class="badge">RSA-2048 not known broken</div>
    </div>
  </div>
  <div class="track-wrap">
    <div class="line-bg"></div>
    <div class="line-fg" id="fg"></div>
    <div class="steps" id="steps"></div>
  </div>
  <div class="bottom">
    <div id="status">Stage: 01 / 08 — static discovery across 10 languages &amp; configs</div>
    <div class="rollback">↺ symmetric back.patch on every automated step</div>
  </div>
<script>
const ITEMS = [
  ["01", "MAP", "Scan", "10 langs + configs", "static discovery across 10 languages, IaC, SQL, keys & opt-in probes"],
  ["02", "RNK", "Rank", "2 separate clocks", "read-later vs forge-later + P-256 CA browser cutoffs"],
  ["03", "PLN", "Plan", "Waves & gates", "dependency order, owners, exceptions & vendor tracking"],
  ["04", "FIX", "Fix", "forward + back", "deterministic unified diffs (10 automated recipes)"],
  ["05", "REH", "Rehearse", "Loopback TLS", "real ClientHello matrix, HRR check & cookie budgets"],
  ["06", "APP", "Apply", "Clean git tree", "human-approved or opt-in autonomous on reversible steps"],
  ["07", "PRV", "Prove", "Re-scan & probe", "verify post-change group, file posture & rollback"],
  ["08", "RPT", "Report", "Evidence + CBOM", "Ed25519 + ML-DSA-65 chain, EN/TR HTML, SARIF, CBOM"],
];
const box = document.getElementById("steps");
ITEMS.forEach(([n, code, label, sub]) => {
  const el = document.createElement("div");
  el.className = "step";
  el.innerHTML = `<div class="dot"><span class="n">${n}</span>${code}</div><div class="label">${label}</div><div class="sub">${sub}</div>`;
  box.appendChild(el);
});
window.renderFrame = function(t) {
  const dur = 6.4;
  const p = (t % dur) / dur;
  const idx = Math.min(7, Math.floor(p * 8.4));
  const stepEls = document.querySelectorAll(".step");
  stepEls.forEach((el, i) => {
    el.className = "step" + (i < idx ? " done" : (i === idx ? " active" : ""));
  });
  const maxW = 904;
  const frac = Math.min(1, idx / 7);
  document.getElementById("fg").style.width = `${Math.round(maxW * frac)}px`;
  const it = ITEMS[idx];
  document.getElementById("status").textContent = `Stage ${it[0]} / 08 — ${it[2]}: ${it[4]}`;
};
window.renderFrame(0);
</script></body></html>
"""

AGENT_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1000px; height: 480px; overflow: hidden;
    background: #0b1220; color: #e2e8f0;
    font-family: ui-sans-serif, -apple-system, "Segoe UI", Roboto, "DejaVu Sans", sans-serif;
    padding: 20px 24px;
    display: grid; grid-template-columns: 1.45fr 1fr; gap: 16px;
  }
  .card {
    background: #0f172a; border: 1px solid #1e293b; border-radius: 12px;
    overflow: hidden; display: flex; flex-direction: column;
  }
  .bar {
    background: #111827; border-bottom: 1px solid #1e293b;
    padding: 10px 14px; display: flex; justify-content: space-between; align-items: center;
    font-family: ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px; color: #94a3b8;
  }
  .dots { display: flex; gap: 6px; }
  .dots i { width: 9px; height: 9px; border-radius: 50%; background: #334155; display: block; }
  .term {
    padding: 14px 16px; font-family: ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11.5px; line-height: 1.55; flex: 1; white-space: pre;
  }
  .p { color: #14b8a6; font-weight: 700; }
  .c { color: #f8fafc; }
  .d { color: #64748b; }
  .ok { color: #34d399; }
  .warn { color: #fbbf24; }
  .key { color: #5eead4; }
  .side { padding: 14px 16px; display: flex; flex-direction: column; gap: 10px; }
  .mode-box {
    border: 1px solid #1e293b; background: #0b1220; border-radius: 9px; padding: 11px 12px;
  }
  .mode-box.on { border-color: #14b8a6; background: rgba(20,184,166,.08); }
  .m-title { font-size: 11.5px; font-weight: 700; color: #f1f5f9; display: flex; justify-content: space-between; }
  .m-title span { color: #14b8a6; font-family: ui-monospace, monospace; font-size: 10px; }
  .m-desc { font-size: 10.5px; color: #94a3b8; margin-top: 4px; line-height: 1.4; }
  .guard {
    border: 1px solid #1e293b; background: #0b1220; border-radius: 9px; padding: 10px 12px;
    font-size: 10.5px; color: #cbd5e1; line-height: 1.55;
  }
  .guard b { color: #f8fafc; }
  .g-h { font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; color: #64748b; margin-bottom: 4px; font-weight: 700; }
  .meter {
    margin-top: auto; border-top: 1px solid #1e293b; padding-top: 10px;
    font-family: ui-monospace, monospace; font-size: 10.5px; color: #94a3b8;
    display: flex; justify-content: space-between;
  }
  .meter strong { color: #5eead4; }
  .cursor { display: inline-block; width: 7px; height: 13px; background: #14b8a6; vertical-align: -2px; }
</style></head><body>
  <div class="card">
    <div class="bar">
      <div class="dots"><i></i><i></i><i></i></div>
      <div>ai-agent — lockshift-agent-v1</div>
      <div>exit: <span id="exitc" class="ok">0</span></div>
    </div>
    <div class="term" id="term"></div>
  </div>
  <div class="card">
    <div class="bar">
      <div>agent contract &amp; safety</div>
      <div class="ok">● JSON mode</div>
    </div>
    <div class="side">
      <div class="mode-box" id="box-ask">
        <div class="m-title">1. Upfront Mode Choice <span>once</span></div>
        <div class="m-desc">Asks once before edits: <b>supervised</b> (confirm each apply) or <b>autonomous</b> (run reversible steps end-to-end).</div>
      </div>
      <div class="mode-box" id="box-json">
        <div class="m-title">2. Machine Contract <span>--json</span></div>
        <div class="m-desc"><code>lockshift --json agent</code> exports 21 commands, exit codes, enums, and JSON schemas.</div>
      </div>
      <div class="guard">
        <div class="g-h">Always enforced (both modes)</div>
        <div>✓ Clean git tree &amp; symmetric <b>back.patch</b></div>
        <div>✓ <b>rehearse</b> must pass (never bypass <b>stop</b>)</div>
        <div>✓ Zero private key output (<b>canary_hits: 0</b>)</div>
        <div>✓ No unconfirmed host probes (SSRF guard)</div>
        <div>✓ Irreversible steps still require token</div>
      </div>
      <div class="meter">
        <span>Active step</span>
        <strong id="stepname">install skill</strong>
      </div>
    </div>
  </div>
<script>
const LINES = [
  [0.0,  `<span class="p">$</span> <span class="c">npx skills add kekurttel/lockshift --skill lockshift -g -a opencode</span>`, "install skill", "0", "ask"],
  [0.7,  `<span class="ok">✓</span> <span class="d">installed ~/.agents/skills/lockshift (OpenCode)</span>`, "install skill", "0", "ask"],
  [1.2,  `<span class="p">$</span> <span class="c">lockshift --json agent</span>`, "read contract", "0", "json"],
  [1.7,  `<span class="d">{</span> <span class="key">"contract"</span>: <span class="ok">"lockshift-agent-v1"</span>, <span class="key">"commands"</span>: 21 <span class="d">}</span>`, "read contract", "0", "json"],
  [2.3,  `<span class="warn">? Mode:</span> supervised (default) or autonomous for reversible steps?`, "ask mode once", "0", "ask"],
  [2.9,  `<span class="ok">&gt; user:</span> autonomous for reversible steps in this repo`, "mode locked", "0", "ask"],
  [3.4,  `<span class="p">$</span> <span class="c">lockshift scan --json</span>`, "scan repo", "0", "json"],
  [3.9,  `<span class="d">{</span> <span class="key">"assets"</span>: 16, <span class="key">"coverage"</span>: { <span class="key">"complete"</span>: true } <span class="d">}</span>`, "scan repo", "0", "json"],
  [4.5,  `<span class="p">$</span> <span class="c">lockshift risk --json</span>`, "rank 2 clocks", "0", "json"],
  [5.0,  `<span class="d">{</span> <span class="key">"quantum-read-later"</span>: 5, <span class="key">"forge-later"</span>: 2, <span class="key">"warned"</span>: 1 <span class="d">}</span>`, "rank 2 clocks", "0", "json"],
  [5.6,  `<span class="p">$</span> <span class="c">lockshift fix nginx-1 --stage allow --json</span>`, "draft patches", "0", "json"],
  [6.1,  `<span class="ok">✓</span> <span class="d">wrote forward.patch + back.patch + README.md</span>`, "draft patches", "0", "json"],
  [6.6,  `<span class="p">$</span> <span class="c">lockshift rehearse nginx-1 --stage allow --json</span>`, "rehearse TLS", "0", "json"],
  [7.1,  `<span class="d">{</span> <span class="key">"verdict"</span>: <span class="ok">"go"</span>, <span class="key">"group"</span>: <span class="ok">"X25519MLKEM768"</span> <span class="d">}</span>`, "rehearse TLS", "0", "json"],
  [7.6,  `<span class="p">$</span> <span class="c">lockshift apply nginx-1 --yes --json &amp;&amp; lockshift prove nginx-1 --json</span>`, "apply & prove", "0", "json"],
  [8.2,  `<span class="d">{</span> <span class="key">"passed"</span>: <span class="ok">true</span>, <span class="key">"rollback_ready"</span>: <span class="ok">true</span>, <span class="key">"canary_hits"</span>: 0 <span class="d">}</span>`, "proved ✓", "0", "json"],
];
window.renderFrame = function(t) {
  const dur = 9.6;
  const lt = t % dur;
  let shown = [];
  let stepName = "install skill", exitc = "0", box = "ask";
  for (const [ts, html, sn, ec, bx] of LINES) {
    if (lt >= ts) { shown.push(html); stepName = sn; exitc = ec; box = bx; }
  }
  const cur = (Math.floor(lt * 2) % 2 === 0) ? ` <span class="cursor"></span>` : "";
  document.getElementById("term").innerHTML = shown.join("\\n") + cur;
  document.getElementById("stepname").textContent = stepName;
  document.getElementById("exitc").textContent = exitc;
  document.getElementById("box-ask").className = "mode-box" + (box === "ask" ? " on" : "");
  document.getElementById("box-json").className = "mode-box" + (box === "json" ? " on" : "");
};
window.renderFrame(0);
</script></body></html>
"""

HRR_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1000px; height: 430px; overflow: hidden;
    background: #0b1220; color: #f1f5f9;
    font-family: ui-sans-serif, -apple-system, "Segoe UI", Roboto, "DejaVu Sans", sans-serif;
    padding: 22px 26px;
  }
  .head { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 16px; }
  .head h1 { font-size: 17px; font-weight: 700; }
  .head h1 span { color: #fbbf24; }
  .head .src { font-family: ui-monospace, monospace; font-size: 10.5px; color: #64748b; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
  .panel {
    background: #0f172a; border: 1px solid #1e293b; border-radius: 12px;
    padding: 16px; position: relative; height: 300px;
  }
  .panel.good { border-color: rgba(20,184,166,.45); }
  .panel.bad { border-color: rgba(217,119,6,.45); }
  .tag {
    font-family: ui-monospace, monospace; font-size: 10px; font-weight: 700;
    padding: 3px 8px; border-radius: 999px; display: inline-block; margin-bottom: 8px;
  }
  .bad .tag { color: #fbbf24; background: rgba(217,119,6,.12); border: 1px solid rgba(217,119,6,.35); }
  .good .tag { color: #5eead4; background: rgba(20,184,166,.12); border: 1px solid rgba(20,184,166,.35); }
  .cfg {
    font-family: ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11.5px; background: #0b1220; border: 1px solid #1e293b; border-radius: 7px;
    padding: 8px 10px; color: #e2e8f0; margin-bottom: 14px;
  }
  .cfg .sep-bad { color: #0b1220; background: #f59e0b; padding: 0 4px; border-radius: 3px; font-weight: 700; }
  .cfg .sep-good { color: #042f2e; background: #14b8a6; padding: 0 4px; border-radius: 3px; font-weight: 700; }
  .lanes { position: relative; height: 140px; }
  .node {
    position: absolute; top: 0; width: 92px; text-align: center;
    font-size: 11px; font-weight: 700; color: #cbd5e1;
    background: #111827; border: 1px solid #334155; padding: 6px; border-radius: 7px;
  }
  .node.c { left: 0; }
  .node.s { right: 0; }
  .vline { position: absolute; top: 30px; bottom: 4px; width: 1px; background: #1e293b; }
  .vline.c { left: 46px; }
  .vline.s { right: 46px; }
  .msg {
    position: absolute; left: 52px; right: 52px; height: 26px;
    display: flex; flex-direction: column; justify-content: center;
    opacity: 0;
  }
  .msg .lbl {
    font-family: ui-monospace, monospace; font-size: 10px; text-align: center;
    margin-bottom: 2px; white-space: nowrap;
  }
  .msg .bar { height: 2.5px; border-radius: 2px; position: relative; }
  .verdict {
    position: absolute; left: 16px; right: 16px; bottom: 14px;
    padding: 8px 12px; border-radius: 8px;
    font-family: ui-monospace, monospace; font-size: 11.5px; font-weight: 700;
    display: flex; justify-content: space-between; align-items: center;
    opacity: 0;
  }
  .bad .verdict { background: rgba(217,119,6,.12); border: 1px solid rgba(217,119,6,.4); color: #fcd34d; }
  .good .verdict { background: rgba(20,184,166,.12); border: 1px solid rgba(20,184,166,.4); color: #5eead4; }
  .foot {
    margin-top: 14px; font-size: 11px; color: #94a3b8;
    display: flex; justify-content: space-between;
  }
  .foot code { font-family: ui-monospace, monospace; color: #e2e8f0; }
</style></head><body>
  <div class="head">
    <h1>Real Lab Trap: OpenSSL <span>":"</span> Flat List vs <span>"/"</span> Tiered Preference</h1>
    <div class="src">Measured: OpenSSL 3.5.10 / 4.1.1 · nginx 1.26.3 · PG 18.7</div>
  </div>
  <div class="grid">
    <div class="panel bad">
      <div class="tag">FLAT LIST — SAME PRIORITY TIER</div>
      <div class="cfg">Groups = X25519MLKEM768<span class="sep-bad">:</span>X25519</div>
      <div class="lanes">
        <div class="node c">Client</div><div class="node s">Server</div>
        <div class="vline c"></div><div class="vline s"></div>
        <div class="msg" id="b1" style="top:42px;">
          <div class="lbl" style="color:#cbd5e1;">ClientHello: offers [4588, 29], share=29 →</div>
          <div class="bar" style="background:#64748b;"></div>
        </div>
        <div class="msg" id="b2" style="top:78px;">
          <div class="lbl" style="color:#fbbf24;">← No HRR! Picks classical X25519 (29)</div>
          <div class="bar" style="background:#d97706;"></div>
        </div>
        <div class="msg" id="b3" style="top:112px;">
          <div class="lbl" style="color:#94a3b8;">Traffic stays record-now / read-later</div>
          <div class="bar" style="background:#475569; height:1.5px;"></div>
        </div>
      </div>
      <div class="verdict" id="bv"><span>VERDICT: classical fallback</span><span>HRR = 0</span></div>
    </div>

    <div class="panel good">
      <div class="tag">TIERED LIST — PREFERRED HYBRID</div>
      <div class="cfg">Groups = X25519MLKEM768<span class="sep-good">/</span>X25519:secp384r1</div>
      <div class="lanes">
        <div class="node c">Client</div><div class="node s">Server</div>
        <div class="vline c"></div><div class="vline s"></div>
        <div class="msg" id="g1" style="top:42px;">
          <div class="lbl" style="color:#cbd5e1;">ClientHello: offers [4588, 29], share=29 →</div>
          <div class="bar" style="background:#64748b;"></div>
        </div>
        <div class="msg" id="g2" style="top:74px;">
          <div class="lbl" style="color:#2dd4bf;">← HelloRetryRequest: send 4588!</div>
          <div class="bar" style="background:#14b8a6;"></div>
        </div>
        <div class="msg" id="g3" style="top:106px;">
          <div class="lbl" style="color:#5eead4;">CH2 (4588) ⇄ SH X25519MLKEM768 ✓</div>
          <div class="bar" style="background:#2dd4bf;"></div>
        </div>
      </div>
      <div class="verdict" id="gv"><span>VERDICT: hybrid-preferred</span><span>HRR = 4588</span></div>
    </div>
  </div>
  <div class="foot">
    <div>Avoid <code>?</code> on servers: a typo like <code>?X25519MLKEM76:X25519</code> passes <code>nginx -t</code> and silently drops to classical.</div>
    <div>lab/results/openssl-4.1.1-hrr-wire.txt</div>
  </div>
<script>
function show(id, on) {
  document.getElementById(id).style.opacity = on ? "1" : "0";
}
window.renderFrame = function(t) {
  const lt = t % 7.2;
  show("b1", lt >= 0.4); show("g1", lt >= 0.4);
  show("b2", lt >= 1.7); show("g2", lt >= 1.7);
  show("b3", lt >= 3.0); show("g3", lt >= 3.0);
  show("bv", lt >= 3.8); show("gv", lt >= 3.8);
};
window.renderFrame(0);
</script></body></html>
"""

TWO_CLOCKS_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="350" viewBox="0 0 1000 350">
  <rect width="1000" height="350" rx="14" fill="#0b1220"/>
  <rect x="1" y="1" width="998" height="348" rx="13" fill="none" stroke="#1e293b" stroke-width="2"/>
  <text x="30" y="38" fill="#f8fafc" font-family="ui-sans-serif, -apple-system, Segoe UI, sans-serif" font-size="16" font-weight="700">Two Separate Clocks &amp; Measured JWT Cookie Size Budgets</text>
  <text x="970" y="38" text-anchor="end" fill="#64748b" font-family="ui-monospace, monospace" font-size="11">source: lab/results/jwt-sizes-go-1.27.5.txt · 2026-12-26</text>

  <!-- Left panel: Two Clocks -->
  <rect x="30" y="58" width="450" height="262" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="50" y="84" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" letter-spacing="1">NEVER BLENDED INTO ONE SCORE</text>

  <rect x="50" y="100" width="410" height="62" rx="8" fill="#0b2626" stroke="#14b8a6" stroke-width="1.2"/>
  <text x="66" y="124" fill="#5eead4" font-family="ui-sans-serif, sans-serif" font-size="13.5" font-weight="700">Clock 1 · Read-Later (Confidentiality)</text>
  <text x="66" y="145" fill="#cbd5e1" font-family="ui-sans-serif, sans-serif" font-size="11.5">TLS / SSH key exchange &amp; key wrap — recorded traffic waits for future breaks.</text>

  <rect x="50" y="174" width="410" height="62" rx="8" fill="#111827" stroke="#475569" stroke-width="1.2"/>
  <text x="66" y="198" fill="#e2e8f0" font-family="ui-sans-serif, sans-serif" font-size="13.5" font-weight="700">Clock 2 · Forge-Later (Authenticity)</text>
  <text x="66" y="219" fill="#cbd5e1" font-family="ui-sans-serif, sans-serif" font-size="11.5">Signatures, firmware roots, JWTs — matters while trust or validity remains.</text>

  <rect x="50" y="248" width="410" height="54" rx="8" fill="#1f1a10" stroke="#d97706" stroke-width="1.2"/>
  <text x="66" y="271" fill="#fcd34d" font-family="ui-sans-serif, sans-serif" font-size="12.5" font-weight="700">Operational Lane · Public P-256 CA Cutoffs</text>
  <text x="66" y="290" fill="#cbd5e1" font-family="ui-sans-serif, sans-serif" font-size="11">Mar 15, 2027 (Chrome/Edge/Apple/Firefox). Private PKI is outside this rule.</text>

  <!-- Right panel: JWT Set-Cookie sizes -->
  <rect x="502" y="58" width="468" height="262" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="522" y="84" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" letter-spacing="1">REAL-SIGNED JWT SET-COOKIE SIZE (GO 1.27.5)</text>

  <!-- 4096 B limit line: scale 0..7000 B -> width 0..380px (x=540..920) -->
  <!-- 4096/7000*380 = 222px -> x = 762 -->
  <line x1="762" y1="100" x2="762" y2="288" stroke="#d97706" stroke-width="1.8" stroke-dasharray="5,4"/>
  <text x="762" y="304" text-anchor="middle" fill="#fbbf24" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700">4,096 B cookie limit</text>

  <!-- Bar 1: ES256 (approx ~280 B label note) -> show exact measured rows from jwt-sizes-go-1.27.5.txt! -->
  <text x="522" y="130" fill="#cbd5e1" font-family="ui-monospace, monospace" font-size="11">ML-DSA-44</text>
  <rect x="606" y="116" width="194" height="22" rx="4" fill="#14b8a6" opacity="0.85"/>
  <text x="808" y="131" fill="#5eead4" font-family="ui-monospace, monospace" font-size="11" font-weight="700">3,579 B (warn)</text>

  <text x="522" y="182" fill="#cbd5e1" font-family="ui-monospace, monospace" font-size="11">ML-DSA-65</text>
  <rect x="606" y="168" width="259" height="22" rx="4" fill="#d97706"/>
  <text x="872" y="183" fill="#fcd34d" font-family="ui-monospace, monospace" font-size="11" font-weight="700">4,764 B</text>

  <text x="522" y="234" fill="#cbd5e1" font-family="ui-monospace, monospace" font-size="11">ML-DSA-87</text>
  <rect x="606" y="220" width="354" height="22" rx="4" fill="#b45309"/>
  <text x="616" y="235" fill="#fef3c7" font-family="ui-monospace, monospace" font-size="11" font-weight="700">6,522 B (OVER LIMIT → stop)</text>

  <!-- Scale fix: 606..956 is 350px for 7000B => 4096B = 606 + 205 = 811, adjust bars? Actually keep exact proportional rect! -->
</svg>
"""

# Recompute exact proportional SVG coordinates cleanly
def build_two_clocks_svg():
    x0 = 610
    max_w = 340.0
    max_b = 7000.0
    def bw(val):
        return round((val / max_b) * max_w, 1)
    lim_x = round(x0 + (4096 / max_b) * max_w, 1)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="350" viewBox="0 0 1000 350">
  <rect width="1000" height="350" rx="14" fill="#0b1220"/>
  <rect x="1" y="1" width="998" height="348" rx="13" fill="none" stroke="#1e293b" stroke-width="2"/>
  <text x="30" y="38" fill="#f8fafc" font-family="ui-sans-serif, -apple-system, Segoe UI, sans-serif" font-size="16" font-weight="700">Two Separate Clocks &amp; Measured JWT Cookie Size Budgets</text>
  <text x="970" y="38" text-anchor="end" fill="#64748b" font-family="ui-monospace, monospace" font-size="11">lab/results/jwt-sizes-go-1.27.5.txt · 2026-12-26</text>

  <rect x="30" y="58" width="450" height="262" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="50" y="84" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" letter-spacing="1">NEVER BLENDED INTO ONE SCORE</text>

  <rect x="50" y="100" width="410" height="62" rx="8" fill="#0b2626" stroke="#14b8a6" stroke-width="1.2"/>
  <text x="66" y="124" fill="#5eead4" font-family="ui-sans-serif, sans-serif" font-size="13.5" font-weight="700">Clock 1 · Read-Later (Confidentiality)</text>
  <text x="66" y="145" fill="#cbd5e1" font-family="ui-sans-serif, sans-serif" font-size="11.5">TLS / SSH key exchange &amp; key wrap — recorded traffic waits for future breaks.</text>

  <rect x="50" y="174" width="410" height="62" rx="8" fill="#111827" stroke="#475569" stroke-width="1.2"/>
  <text x="66" y="198" fill="#e2e8f0" font-family="ui-sans-serif, sans-serif" font-size="13.5" font-weight="700">Clock 2 · Forge-Later (Authenticity)</text>
  <text x="66" y="219" fill="#cbd5e1" font-family="ui-sans-serif, sans-serif" font-size="11.5">Signatures, firmware roots, JWTs — matters while trust or validity remains.</text>

  <rect x="50" y="248" width="410" height="54" rx="8" fill="#1f1a10" stroke="#d97706" stroke-width="1.2"/>
  <text x="66" y="271" fill="#fcd34d" font-family="ui-sans-serif, sans-serif" font-size="12.5" font-weight="700">Operational Lane · Public P-256 CA Cutoffs</text>
  <text x="66" y="290" fill="#cbd5e1" font-family="ui-sans-serif, sans-serif" font-size="11">Mar 15, 2027 (Chrome/Edge/Apple/Firefox). Private PKI is outside this rule.</text>

  <rect x="502" y="58" width="468" height="262" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="522" y="84" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" letter-spacing="1">REAL-SIGNED JWT SET-COOKIE SIZE (GO 1.27.5)</text>

  <line x1="{lim_x}" y1="100" x2="{lim_x}" y2="274" stroke="#d97706" stroke-width="1.8" stroke-dasharray="5,4"/>
  <text x="{lim_x}" y="292" text-anchor="middle" fill="#fbbf24" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700">4,096 B cookie limit</text>

  <text x="522" y="132" fill="#cbd5e1" font-family="ui-monospace, monospace" font-size="11.5">ML-DSA-44</text>
  <rect x="{x0}" y="117" width="{bw(3579)}" height="24" rx="4" fill="#14b8a6" opacity="0.9"/>
  <text x="{x0 + 10}" y="133" fill="#042f2e" font-family="ui-monospace, monospace" font-size="11" font-weight="700">3,579 B (tight · warn)</text>

  <text x="522" y="182" fill="#cbd5e1" font-family="ui-monospace, monospace" font-size="11.5">ML-DSA-65</text>
  <rect x="{x0}" y="167" width="{bw(4764)}" height="24" rx="4" fill="#d97706"/>
  <text x="{x0 + 10}" y="183" fill="#0b1220" font-family="ui-monospace, monospace" font-size="11" font-weight="700">4,764 B (over → stop)</text>

  <text x="522" y="232" fill="#cbd5e1" font-family="ui-monospace, monospace" font-size="11.5">ML-DSA-87</text>
  <rect x="{x0}" y="217" width="{bw(6522)}" height="24" rx="4" fill="#b45309"/>
  <text x="{x0 + 10}" y="233" fill="#fef3c7" font-family="ui-monospace, monospace" font-size="11" font-weight="700">6,522 B (over → stop)</text>

  <text x="522" y="309" fill="#64748b" font-family="ui-sans-serif, sans-serif" font-size="10.5">Alternatives: opaque server-side sessions or HS256 (symmetric, out of quantum scope).</text>
</svg>
"""


def build_speed_svg():
    # Exact verified numbers from bench/results/v0.5.0-perf.json,
    # lab/results/go-1.27.5-tls-bench.txt, and lab/results/openssl-4.1.1-speed.txt.
    return """<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="330" viewBox="0 0 1000 330">
  <rect width="1000" height="330" rx="14" fill="#0b1220"/>
  <rect x="1" y="1" width="998" height="328" rx="13" fill="none" stroke="#1e293b" stroke-width="2"/>
  <text x="30" y="38" fill="#f8fafc" font-family="ui-sans-serif, -apple-system, Segoe UI, sans-serif" font-size="16" font-weight="700">Speed in Plain English — Measured on One Laptop (i5-12450HX)</text>
  <text x="970" y="38" text-anchor="end" fill="#64748b" font-family="ui-monospace, monospace" font-size="10.5">v0.5.0-perf.json · go-1.27.5-tls-bench.txt · openssl-4.1.1-speed.txt</text>

  <!-- 4 Big Plain Cards -->
  <rect x="30" y="56" width="223" height="104" rx="10" fill="#0f172a" stroke="#14b8a6" stroke-width="1.4"/>
  <text x="48" y="88" fill="#5eead4" font-family="ui-monospace, monospace" font-size="28" font-weight="700">0.66 s</text>
  <text x="48" y="112" fill="#f1f5f9" font-family="ui-sans-serif, sans-serif" font-size="12.5" font-weight="700">100,000 lines scanned</text>
  <text x="48" y="132" fill="#94a3b8" font-family="ui-sans-serif, sans-serif" font-size="10.5">10 languages · budget was 5 s</text>
  <text x="48" y="147" fill="#14b8a6" font-family="ui-monospace, monospace" font-size="10">7.6x faster than budget</text>

  <rect x="269" y="56" width="223" height="104" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="287" y="88" fill="#f8fafc" font-family="ui-monospace, monospace" font-size="28" font-weight="700">0.19 s</text>
  <text x="287" y="112" fill="#f1f5f9" font-family="ui-sans-serif, sans-serif" font-size="12.5" font-weight="700">2 MB single file</text>
  <text x="287" y="132" fill="#94a3b8" font-family="ui-sans-serif, sans-serif" font-size="10.5">median of 5 runs · budget 2 s</text>
  <text x="287" y="147" fill="#64748b" font-family="ui-monospace, monospace" font-size="10">large.py (2,097,152 B)</text>

  <rect x="508" y="56" width="223" height="104" rx="10" fill="#0f172a" stroke="#14b8a6" stroke-width="1.4"/>
  <text x="526" y="88" fill="#5eead4" font-family="ui-monospace, monospace" font-size="28" font-weight="700">+0.5 ms</text>
  <text x="526" y="112" fill="#f1f5f9" font-family="ui-sans-serif, sans-serif" font-size="12.5" font-weight="700">Hybrid TLS handshake</text>
  <text x="526" y="132" fill="#94a3b8" font-family="ui-sans-serif, sans-serif" font-size="10.5">P-384: 2.66 ms → 3.18 ms</text>
  <text x="526" y="147" fill="#14b8a6" font-family="ui-monospace, monospace" font-size="10">RSA-2048: +0.43 ms only</text>

  <rect x="747" y="56" width="223" height="104" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="765" y="88" fill="#f8fafc" font-family="ui-monospace, monospace" font-size="28" font-weight="700">20 MiB</text>
  <text x="765" y="112" fill="#f1f5f9" font-family="ui-sans-serif, sans-serif" font-size="12.5" font-weight="700">One static binary</text>
  <text x="765" y="132" fill="#94a3b8" font-family="ui-sans-serif, sans-serif" font-size="10.5">no Docker, no cloud, no keys</text>
  <text x="765" y="147" fill="#64748b" font-family="ui-monospace, monospace" font-size="10">v0.6.0 · canary_hits: 0</text>

  <!-- Bottom comparison bars: X25519 vs ML-KEM-768 encaps/s & Go TLS -->
  <rect x="30" y="178" width="940" height="130" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="50" y="203" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" letter-spacing="1">RAW SPEED: TODAY'S CLASSICAL VS HYBRID POST-QUANTUM (MEASURED, NOT ESTIMATED)</text>

  <!-- Encaps/s bar: scale max 30000 -> width 270px (x=210..480) -->
  <text x="50" y="232" fill="#cbd5e1" font-family="ui-sans-serif, sans-serif" font-size="11.5">X25519 encaps</text>
  <rect x="200" y="220" width="65" height="16" rx="3" fill="#64748b"/>
  <text x="273" y="232" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="11">7,188 / s (0.139 ms)</text>

  <text x="50" y="260" fill="#f1f5f9" font-family="ui-sans-serif, sans-serif" font-size="11.5" font-weight="700">ML-KEM-768 encaps</text>
  <rect x="200" y="248" width="242" height="16" rx="3" fill="#14b8a6"/>
  <text x="450" y="260" fill="#5eead4" font-family="ui-monospace, monospace" font-size="11" font-weight="700">26,890 / s (3.7x faster!)</text>

  <!-- Handshake ms bar on right -->
  <line x1="628" y1="214" x2="628" y2="274" stroke="#1e293b" stroke-width="1"/>
  <text x="646" y="232" fill="#cbd5e1" font-family="ui-sans-serif, sans-serif" font-size="11">RSA-2048 + X25519</text>
  <rect x="786" y="220" width="90" height="16" rx="3" fill="#64748b"/>
  <text x="884" y="232" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5">2.94 ms</text>

  <text x="646" y="260" fill="#f1f5f9" font-family="ui-sans-serif, sans-serif" font-size="11" font-weight="700">RSA-2048 + Hybrid</text>
  <rect x="786" y="248" width="103" height="16" rx="3" fill="#14b8a6"/>
  <text x="897" y="260" fill="#5eead4" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700">3.36 ms</text>

  <text x="50" y="294" fill="#94a3b8" font-family="ui-sans-serif, sans-serif" font-size="11">So why isn't everyone switched? Not CPU speed — hidden config traps (flat ":" vs tiered "/"), oversized ML-DSA cookies, legacy clients, and unknown inventories.</text>
</svg>
"""


def main():
    svg_path = MEDIA / "two-clocks-jwt-sizes.svg"
    svg_path.write_text(build_two_clocks_svg(), encoding="utf-8")
    print(f"wrote {svg_path.relative_to(ROOT)} ({svg_path.stat().st_size:,} bytes)")

    speed_path = MEDIA / "speed-in-plain-english.svg"
    speed_path.write_text(build_speed_svg(), encoding="utf-8")
    print(f"wrote {speed_path.relative_to(ROOT)} ({speed_path.stat().st_size:,} bytes)")

    with sync_playwright() as p:
        kw = {"executable_path": CHROME} if CHROME else {}
        browser = p.chromium.launch(**kw)
        ctx = browser.new_context(device_scale_factor=1)
        page = ctx.new_page()
        render_html_gif(page, PIPELINE_HTML, 1000, 260, MEDIA / "pipeline-journey.gif", duration_s=6.4, fps=10)
        render_html_gif(page, AGENT_HTML, 1000, 480, MEDIA / "agent-workflow.gif", duration_s=9.6, fps=10)
        render_html_gif(page, HRR_HTML, 1000, 430, MEDIA / "openssl-hrr-trap.gif", duration_s=7.2, fps=10)
        browser.close()


if __name__ == "__main__":
    main()
