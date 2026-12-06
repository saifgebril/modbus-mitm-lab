"use strict";
// MitM Control Room — live wiring. Talks to the Flask API documented in the backend.

const $ = (id) => document.getElementById(id);
const api = async (path, body) => {
  const r = await fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : { method: "POST" });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.ok === false) throw new Error(j.error || `${r.status}`);
  return j;
};
function toast(msg, err) {
  const t = document.createElement("div");
  t.className = "toast" + (err ? " err" : "");
  t.textContent = msg;
  $("toast-wrap").appendChild(t);
  setTimeout(() => t.remove(), 4000);
}
const act = (path, body, ok) => api(path, body).then(() => ok && toast(ok)).catch((e) => toast("Error: " + e.message, true));

// ---------- theme (dark control-room default; toggle lives in the top bar) ----------
const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function applyTheme(t) {
  document.documentElement.setAttribute("data-theme", t);
  try { localStorage.setItem("theme", t); } catch (e) { /* private mode */ }
  const b = $("theme-toggle"); if (b) b.textContent = t === "dark" ? "☀" : "☾";
  drawChart(); // canvas colours are read from CSS vars, so repaint on switch
}

// ---------- demo steps ----------
const STEPS = [
  ["Baseline", "Normal operation: the HMI toggles the valve every 2 s, the tank holds 50–58."],
  ["Poison", "Forged ARP replies: HMI and PLC now send their traffic through the attacker."],
  ["Tamper", "Every 'close valve' command is rewritten to 'open' in flight. The HMI never knows."],
  ["Overflow", "Inflow now beats the drain by 4 units per second. The tank passes 100."],
  ["Detect", "The monitor sees the MAC change and the overflow and raises alerts."],
  ["Heal", "Attack stopped: real ARP entries restored. Note the damage stays — the level does not fall."],
];
// the same six steps narrated for the mitigation run (mutual TLS switched on)
const STEPS_TLS = [
  ["Baseline (mutual TLS)", "The HMI now talks to the PLC over Modbus/TCP Security on :802. The tank holds 50–58."],
  ["Poison", "The same forged ARP replies still work: traffic flows through the attacker, but encrypted."],
  ["Tamper — blocked", "The rewriter is running, but it only sees encrypted TLS records. Nothing to parse: 0 rewrites."],
  ["No overflow", "The valve keeps its real schedule, so the tank stays in the normal 50–58 band."],
  ["Detect", "ARP alerts still fire (TLS does not fix layer 2). No PROCESS alert: no physical impact."],
  ["Heal", "Attack stopped, ARP restored. TLS protected the command; layer-2 defences are still needed."],
];
let stepsTls = null;
function buildSteps(tls = false) {
  stepsTls = tls;
  $("steps").innerHTML = (tls ? STEPS_TLS : STEPS).map((s, i) =>
    `<div class="step" id="step-${i}"><div class="n">${i}</div><div class="cap"><b>${s[0]}</b><br>${s[1]}</div></div>`).join("");
}

// ---------- log box ----------
const LOG_SRCS = ["All", "HMI", "PLC", "ARP", "MITM", "TANK", "DETECTOR", "SYSTEM"];
let logs = [], logFilter = "All", logSearch = "", logPaused = false;
function buildLogTabs() {
  $("log-tabs").innerHTML = LOG_SRCS.map((s) =>
    `<button class="ltab${s === "All" ? " on" : ""}" data-src="${s}">${s}</button>`).join("");
  $("log-tabs").querySelectorAll(".ltab").forEach((b) => b.onclick = () => {
    logFilter = b.dataset.src;
    $("log-tabs").querySelectorAll(".ltab").forEach((x) => x.classList.toggle("on", x === b));
    renderLogs();
  });
}
function pushLog(e) { logs.push(e); if (logs.length > 3000) logs = logs.slice(-3000); if (!logPaused) renderLogs(); }
function fmtTs(ts) { const d = new Date(ts * 1000); return d.toTimeString().slice(0, 8) + "." + String(d.getMilliseconds()).padStart(3, "0"); }
function renderLogs() {
  const box = $("logbox");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  const rows = logs.filter((e) =>
    (logFilter === "All" || e.src === logFilter) &&
    (!logSearch || e.line.toLowerCase().includes(logSearch)));
  box.innerHTML = rows.slice(-600).map((e) => {
    const alert = e.line.includes("[ALERT]") ? " alert" : "";
    return `<div class="logline${alert}"><span class="ts">${fmtTs(e.ts)}</span> <span class="src src-${e.src}">[${e.src}]</span> ${escapeHtml(e.line)}</div>`;
  }).join("");
  if (!logPaused && atBottom) box.scrollTop = box.scrollHeight;
}
function escapeHtml(s) { return s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c])); }

// ---------- chart ----------
let hist = []; // [level]
function drawChart() {
  const c = $("chart"), w = c.width = c.clientWidth, h = c.height = c.clientHeight;
  const ctx = c.getContext("2d");
  ctx.clearRect(0, 0, w, h);
  const N = 120, data = hist.slice(-N);
  const maxY = Math.max(120, ...data) * 1.05;
  const x = (i) => (i / (N - 1)) * w;
  const y = (v) => h - (v / maxY) * h;
  const cAlarm = cssVar("--alarm") || "#c8102e", cSteel = cssVar("--steel") || "#2f5d8a";
  // 100 line
  ctx.strokeStyle = cAlarm; ctx.setLineDash([4, 3]); ctx.beginPath();
  ctx.moveTo(0, y(100)); ctx.lineTo(w, y(100)); ctx.stroke(); ctx.setLineDash([]);
  // level line
  if (data.length > 1) {
    ctx.strokeStyle = cSteel; ctx.lineWidth = 2; ctx.beginPath();
    data.forEach((v, i) => { const px = x(i + (N - data.length)); i ? ctx.lineTo(px, y(v)) : ctx.moveTo(px, y(v)); });
    ctx.stroke();
    const last = data[data.length - 1];
    ctx.fillStyle = last > 100 ? cAlarm : cSteel;
    ctx.beginPath(); ctx.arc(x(N - 1), y(last), 3, 0, 7); ctx.fill();
  }
}

// ---------- status chips ----------
const CHIPS = [
  ["plc", "PLC", ".20"], ["hmi", "HMI", ".10"], ["attacker", "Attacker", ".66"],
  ["monitor", "Monitor", ".30"],
];
function renderChips(st) {
  $("status-chips").innerHTML = CHIPS.map(([k, name, ip]) => {
    const run = st.containers[k] === "running";
    return `<span class="chip ${run ? "run" : ""}"><span class="dot"></span>${name}<span class="ip">${ip}</span>` +
      `<button data-c="${k}" data-a="${run ? "stop" : "start"}">${run ? "stop" : "start"}</button></span>`;
  }).join("") +
    `<span class="chip ${st.procs.tank ? "run" : ""}"><span class="dot"></span>Tank engine<button data-tank="${st.procs.tank ? "stop" : "start"}">${st.procs.tank ? "stop" : "start"}</button><button data-tank="reset">reset</button></span>` +
    `<span class="chip ${st.procs.detector ? "run" : ""}"><span class="dot"></span>Detector</span>`;
  $("status-chips").querySelectorAll("button[data-c]").forEach((b) => b.onclick = () =>
    act(`/api/container/${b.dataset.c}/${b.dataset.a}`, null, `${b.dataset.c}: ${b.dataset.a}`));
  $("status-chips").querySelectorAll("button[data-tank]").forEach((b) => b.onclick = () =>
    act(`/api/tank/${b.dataset.tank}`, null, `tank: ${b.dataset.tank}`));
}

// ---------- animated water (surface eases toward the PLC level) ----------
const TANK_TOP = 60, TANK_BOT = 208;
let waterTarget = 160, waterY = 160;
function waterLoop() {
  waterY += (waterTarget - waterY) * 0.08;
  $("water-g").setAttribute("transform", `translate(0,${waterY.toFixed(2)})`);
  $("inflow").setAttribute("y2", (waterY + 3).toFixed(1));
  requestAnimationFrame(waterLoop);
}

// ---------- one labelled packet per HMI valve write ----------
let netState = { poisoned: false, rewriting: false };
let pktSeq = 0; // a newer write replaces a packet still in flight (never dropped)
function sendPacket(v) {
  if (document.hidden) return;
  const my = ++pktSeq;
  const g = $("pkt"), label = $("pkt-text");
  const path = $(netState.poisoned ? "path-poison" : "path-normal");
  const len = path.getTotalLength(), dur = netState.poisoned ? 1750 : 1300;
  const willRewrite = netState.rewriting && v !== 1 && secureMode !== true;
  label.textContent = secureMode === true ? "encrypted" : `valve=${v}`;
  g.classList.remove("hidden", "rewritten"); g.classList.toggle("tls", secureMode === true);
  const t0 = performance.now();
  (function step(now) {
    if (my !== pktSeq) return;
    const k = Math.min(1, (now - t0) / dur);
    const p = path.getPointAtLength(len * k);
    g.setAttribute("transform", `translate(${p.x},${p.y})`);
    if (willRewrite && k >= 0.5 && !g.classList.contains("rewritten")) {
      g.classList.add("rewritten"); label.textContent = "valve=1";
    }
    if (k < 1) requestAnimationFrame(step);
    else setTimeout(() => { if (my === pktSeq) g.classList.add("hidden"); }, 120);
  })(t0);
}

// ---------- packet inspector (FC6 frame of the last valve write) ----------
// Built from the live HMI WRITE log line and the attacker's rewrite log line.
let lastWrite = null, lastRewriteAt = 0;
const hx = (n) => n.toString(16).padStart(2, "0").toUpperCase();
function frameCells(val, cmp) {
  const hdr = ["··", "··", "00", "00", "00", "06", "01", "06", "00", "01"];
  const cells = hdr.map((b) => `<div class="pi-b hdr">${b}</div>`);
  const vb = ["00", hx(val)];
  vb.forEach((b, i) => cells.push(`<div class="pi-b val${cmp != null && ["00", hx(cmp)][i] !== b ? " diff" : ""}">${b}</div>`));
  return cells.join("");
}
function renderInspector() {
  const st = $("pi-status");
  if (secureMode === true) {
    const enc = Array(12).fill('<div class="pi-b enc">??</div>').join("");
    $("pi-sent").innerHTML = enc; $("pi-recv").innerHTML = enc;
    st.className = "pi-status ok";
    st.textContent = "Mutual TLS: the frame travels inside an encrypted, authenticated TLS record. The attacker cannot read or rewrite it.";
    return;
  }
  if (!lastWrite) return;
  const sent = lastWrite.v, recv = lastWrite.rewritten ? 1 : sent;
  $("pi-sent").innerHTML = frameCells(sent, null);
  $("pi-recv").innerHTML = frameCells(recv, sent);
  if (lastWrite.rewritten) {
    st.className = "pi-status alarm";
    st.textContent = `REWRITTEN IN FLIGHT at ${lastWrite.t}: value 0x0000 → 0x0001 (close → open). Same 12-byte length, so the attacker only recomputes the IP/TCP checksums. The PLC cannot tell.`;
  } else {
    st.className = "pi-status ok";
    st.textContent = `${lastWrite.t}: delivered unmodified` + (netState.poisoned ? " (relayed through the attacker)." : ".");
  }
}
function onLiveLog(ev) {
  const t = new Date(ev.ts * 1000).toTimeString().slice(0, 8);
  if (ev.src === "HMI") {
    const m = /WRITE valve_cmd<-(\d+)/.exec(ev.line);
    if (!m) return;
    const v = +m[1];
    sendPacket(v);
    // during an attack keep the last rewritten frame on screen: the HMI's alternate
    // 'open' writes need no rewrite and would otherwise make the evidence flicker away
    if (v === 1 && lastWrite && lastWrite.rewritten && ev.ts - lastWrite.ts < 4.5) return;
    lastWrite = { v, t, ts: ev.ts, rewritten: v !== 1 && ev.ts - lastRewriteAt < 1.0 };
    renderInspector();
  } else if (ev.src === "MITM" && /valve_cmd\s*\d+\s*->\s*\d+/.test(ev.line)) {
    lastRewriteAt = ev.ts;
    if (lastWrite && !lastWrite.rewritten && lastWrite.v !== 1 && ev.ts - lastWrite.ts < 1.0) {
      lastWrite.rewritten = true; renderInspector();
    }
  }
}

// ---------- main render ----------
let lastRegs = {};
function render(st) {
  // phase + clock + banner
  $("phase").textContent = st.attack.phase; $("phase").className = st.attack.phase;
  $("clock").textContent = new Date(st.ts * 1000).toTimeString().slice(0, 8);
  const lvl = st.plc.ok ? st.plc.level : null;
  const over = lvl != null && lvl > 100;
  $("banner").classList.toggle("hidden", !over);
  if (over) $("banner").textContent = `TANK OVERFLOW — level ${lvl}`;
  renderChips(st);

  // tank
  $("level-num").textContent = lvl == null ? "—" : lvl;
  $("level-num").classList.toggle("over", over);
  const frac = Math.max(0, Math.min(1.3, (lvl || 0) / 100));
  const hgt = Math.min(TANK_BOT - TANK_TOP, frac * (TANK_BOT - 90)); // y=90 is level 100
  waterTarget = TANK_BOT - hgt;
  $("water-g").classList.toggle("over", over);
  const full = hgt >= TANK_BOT - TANK_TOP - 1;
  $("spill-l").classList.toggle("hidden", !full); $("spill-r").classList.toggle("hidden", !full);
  const tankPanel = $("tank-svg").closest(".panel");
  if (tankPanel) tankPanel.classList.toggle("alarm-glow", over);
  const vopen = st.plc.valve === 1;
  $("valve-l").classList.toggle("open", vopen);
  $("valve-r").classList.toggle("open", vopen);
  $("valve-tag").textContent = "VALVE " + (st.plc.valve == null ? "—" : vopen ? "OPEN" : "CLOSED");
  $("inflow").classList.toggle("on", vopen);

  // network diagram
  const poisoned = st.arp.hmi.poisoned || st.arp.plc.poisoned || st.procs.arp_poison;
  $("path-poison").classList.toggle("hidden", !poisoned);
  $("path-normal").style.opacity = poisoned ? 0.25 : 1;
  $("node-atk").classList.toggle("poisoned", poisoned);
  netState = { poisoned, rewriting: !!(st.procs.modbus_mitm && poisoned) };
  $("atk-label").textContent = st.procs.modbus_mitm && poisoned && st.transport && st.transport.secure ? "relaying TLS — cannot rewrite" :
    st.procs.modbus_mitm && poisoned ? "REWRITING valve_cmd" :
    poisoned ? "ARP POISONED — relaying" : st.procs.modbus_mitm ? "waiting — not on path" : "";
  $("atk-label").classList.toggle("poisoned", poisoned);

  // operator vs reality
  const cmd = st.hmi.last_cmd_valve, real = st.plc.valve;
  $("cmd-valve").textContent = cmd == null ? "—" : cmd ? "OPEN (1)" : "CLOSE (0)";
  $("real-valve").textContent = real == null ? "—" : real ? "OPEN (1)" : "CLOSE (0)";
  // Only the real attack "alters command in transit": gate on TAMPERING so the
  // HMI's normal 2 s valve toggle never trips a false mismatch at baseline.
  const mism = st.attack.phase === "TAMPERING" && cmd != null && real != null && cmd !== real;
  $("card-cmd").classList.toggle("alarm", mism); $("card-real").classList.toggle("alarm", mism);
  $("real-valve").classList.toggle("alarm-t", mism);
  $("mismatch").classList.toggle("hidden", !mism);

  // ARP table
  $("arp-body").innerHTML = [["HMI", st.arp.hmi, "PLC"], ["PLC", st.arp.plc, "HMI"]].map(([who, row, peer]) =>
    `<tr class="${row.poisoned ? "poison" : ""}"><td>${who} → ${peer} ${row.peer_ip}</td><td>${row.mac || "—"}${row.poisoned ? " ⚠ ATTACKER" : ""}</td></tr>`).join("");

  // registers
  const regs = [[0, "tank_level", "TANK", st.plc.level, null], [1, "valve_cmd", "HMI", st.plc.valve, st.hmi.last_cmd_valve],
    [2, "pump_cmd", "HMI", st.plc.pump, null], [3, "setpoint", "HMI", st.plc.setpoint, null]];
  $("regs-body").innerHTML = regs.map(([a, n, wr, v, cm]) => {
    const flash = lastRegs[a] !== undefined && lastRegs[a] !== v ? " flash" : "";
    const tamper = a === 1 && mism ? " tampered" : "";
    lastRegs[a] = v;
    return `<tr class="${tamper}"><td>HR${a}</td><td>${n}</td><td><span class="badge">${wr}</span></td><td class="val${flash}">${v == null ? "—" : v}</td><td>${cm == null ? "" : cm}${tamper ? ' <span class="badge red">TAMPERED</span>' : ""}</td></tr>`;
  }).join("");
  setTimeout(() => $("regs-body").querySelectorAll(".flash").forEach((e) => e.classList.remove("flash")), 150);

  // detections
  $("c-ARP").textContent = st.counters.alerts.ARP;
  $("c-PROCESS").textContent = st.counters.alerts.PROCESS;
  $("c-MODBUS").textContent = st.counters.alerts.MODBUS;
  $("rewrite-n").textContent = st.counters.rewrites;
  $("active-mode").querySelector("b").textContent = st.attack.mode || "none";

  // detector buttons
  $("det-start").disabled = !st.procs.detector_available || st.procs.detector;
  $("det-stop").disabled = !st.procs.detector;
  if (!st.procs.detector_available) $("det-start").textContent = "detector.py missing";

  // transport: backend state is the source of truth (falls back to the HMI log sniff)
  if (st.transport) secureMode = !!st.transport.secure;
  const tsw = $("tls-toggle");
  tsw.classList.toggle("on", secureMode === true); tsw.setAttribute("aria-checked", secureMode === true);
  $("tls-lbl").textContent = secureMode === true ? "ON" : "OFF";
  $("mitig").classList.toggle("on", secureMode === true);
  const pill = $("secure-pill");
  if (secureMode === true) { pill.textContent = "mutual TLS (802)"; pill.className = "pill on"; }
  else { pill.textContent = "plain Modbus (502)"; pill.className = "pill"; }

  // KPI hero row
  $("kpi-level-v").textContent = lvl == null ? "—" : lvl;
  $("kpi-level").classList.toggle("alarm", over);
  $("kpi-level-s").textContent = over ? "OVERFLOW — above 100" : "normal band 50–58";
  const rw = st.counters.rewrites;
  $("kpi-rewrites-v").textContent = rw;
  $("kpi-rewrites").classList.toggle("alarm", rw > 0);
  const aARP = st.counters.alerts.ARP, aPROC = st.counters.alerts.PROCESS;
  const aTot = aARP + aPROC + st.counters.alerts.MODBUS;
  $("kpi-alerts-v").textContent = aTot;
  $("kpi-alerts").classList.toggle("alarm", aPROC > 0);
  $("kpi-alerts").classList.toggle("warn-k", aPROC === 0 && aARP > 0);
  $("kpi-alerts-s").textContent = aTot === 0 ? "network + process" : `${aARP} network · ${aPROC} process`;
  const tv = $("kpi-transport-v");
  if (secureMode === true) {
    tv.textContent = "mTLS · 802"; $("kpi-transport").classList.add("secure");
    $("kpi-transport-s").textContent = "Modbus/TCP Security";
  } else {
    tv.textContent = "Plain · 502"; $("kpi-transport").classList.remove("secure");
    $("kpi-transport-s").textContent = "Modbus/TCP (no TLS)";
  }

  // demo steps (captions follow the mitigation switch)
  if ((secureMode === true) !== stepsTls) buildSteps(secureMode === true);
  for (let i = 0; i < STEPS.length; i++) {
    const el = $("step-" + i);
    el.classList.toggle("active", i === st.demo_step);
    el.classList.toggle("done", st.demo_step > i);
  }
}

// ---------- alerts ----------
function pushAlert(a) {
  const el = document.createElement("div");
  el.className = "alert " + a.kind;
  el.innerHTML = `<span class="t">${new Date(a.ts * 1000).toTimeString().slice(0, 8)}</span> ${escapeHtml(a.text)}`;
  const box = $("alerts"); box.insertBefore(el, box.firstChild);
  while (box.children.length > 40) box.removeChild(box.lastChild);
}

// ---------- secure-mode sniff from logs ----------
let secureMode = null;
function noteSecure(line) {
  if (line.includes("802") && line.toLowerCase().includes("tls")) secureMode = true;
  else if (/connected to PLC .*:502/.test(line)) secureMode = false;
}

// ---------- stream ----------
function connect() {
  const es = new EventSource("/api/stream");
  es.onopen = () => { $("conn-lost").classList.add("hidden"); loadSnapshot(); };
  es.onerror = () => $("conn-lost").classList.remove("hidden");
  es.onmessage = (m) => {
    const ev = JSON.parse(m.data);
    if (ev.type === "state") {
      render(ev.state);
      if (ev.state.plc.ok) { hist.push(ev.state.plc.level); if (hist.length > 400) hist = hist.slice(-400); drawChart(); }
    } else if (ev.type === "log") { pushLog(ev); noteSecure(ev.line); onLiveLog(ev); }
    else if (ev.type === "alert") pushAlert(ev);
  };
}
async function loadSnapshot() {
  const d = await (await fetch("/api/snapshot")).json();
  logs = d.logs || []; renderLogs();
  d.logs.forEach((l) => noteSecure(l.line));
  hist = (d.history || []).map((h) => h[1]);
  (d.alerts || []).forEach(pushAlert);
  render(d.state); drawChart();
}

// ---------- wire controls ----------
function wire() {
  $("demo-start").onclick = () => act("/api/demo/step", { step: 0 }, "demo: baseline");
  $("demo-next").onclick = () => { const cur = +($("steps").querySelector(".step.active")?.id.split("-")[1] ?? -1); act("/api/demo/step", { step: Math.min(5, cur + 1) }); };
  $("demo-reset").onclick = () => act("/api/demo/reset", null, "demo reset");
  document.querySelectorAll("button[data-mode]").forEach((b) => b.onclick = () => {
    toast("Launching: " + b.dataset.mode.replace(/_/g, " ") + " …");
    act("/api/attack/start", { mode: b.dataset.mode }, "scenario running: " + b.dataset.mode);
  });
  $("attack-stop").onclick = () => {
    const btn = $("attack-stop"); btn.disabled = true; btn.textContent = "Healing…";
    toast("Stopping attack and restoring ARP caches …");
    act("/api/attack/stop", null, "stopped — network healed").finally(() => {
      btn.disabled = false; btn.textContent = "Stop & heal";
    });
  };
  $("tls-toggle").onclick = () => {
    const btn = $("tls-toggle"), on = !btn.classList.contains("on");
    btn.disabled = true;
    act("/api/transport", { secure: on }, on ? "mutual TLS ON — HMI reconnecting on :802, tank reset" : "mutual TLS OFF — plain Modbus :502, tank reset")
      .finally(() => { btn.disabled = false; });
  };
  $("det-start").onclick = () => act("/api/detector/start", null, "detector started");
  $("det-stop").onclick = () => act("/api/detector/stop", null, "detector stopped");
  $("log-search").oninput = (e) => { logSearch = e.target.value.toLowerCase(); renderLogs(); };
  $("log-pause").onclick = () => { logPaused = !logPaused; $("log-pause").classList.toggle("on", logPaused); $("log-pause").textContent = logPaused ? "Resume" : "Pause"; if (!logPaused) renderLogs(); };
  $("log-clear").onclick = () => { logs = []; renderLogs(); };
  $("log-export").onclick = () => {
    const txt = logs.map((e) => `${fmtTs(e.ts)} [${e.src}] ${e.line}`).join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([txt], { type: "text/plain" }));
    a.download = "mitm_control_room_log.txt"; a.click();
  };
  $("theme-toggle").onclick = () =>
    applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
  window.addEventListener("resize", drawChart);
}

buildSteps(); buildLogTabs(); wire(); requestAnimationFrame(waterLoop);
// restore the saved theme (dark control-room default)
applyTheme((() => { try { return localStorage.getItem("theme"); } catch (e) { return null; } })() || "dark");
// 'shot' mode (e.g. ?shot=1): load the current state once and do NOT open the live
// stream, so a headless browser can render a static screenshot. Normal use: live stream.
if (location.search.includes("shot")) loadSnapshot(); else connect();
