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

// ---------- demo steps ----------
const STEPS = [
  ["Baseline", "Normal operation: the HMI toggles the valve every 2 s, the tank holds 50–58."],
  ["Poison", "Forged ARP replies: HMI and PLC now send their traffic through the attacker."],
  ["Tamper", "Every 'close valve' command is rewritten to 'open' in flight. The HMI never knows."],
  ["Overflow", "Inflow now beats the drain by 4 units per second. The tank passes 100."],
  ["Detect", "The monitor sees the MAC change and the overflow and raises alerts."],
  ["Heal", "Attack stopped: real ARP entries restored. Note the damage stays — the level does not fall."],
];
function buildSteps() {
  $("steps").innerHTML = STEPS.map((s, i) =>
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
  // 100 line
  ctx.strokeStyle = "#c8102e"; ctx.setLineDash([4, 3]); ctx.beginPath();
  ctx.moveTo(0, y(100)); ctx.lineTo(w, y(100)); ctx.stroke(); ctx.setLineDash([]);
  // level line
  if (data.length > 1) {
    ctx.strokeStyle = "#2f5d8a"; ctx.lineWidth = 2; ctx.beginPath();
    data.forEach((v, i) => { const px = x(i + (N - data.length)); i ? ctx.lineTo(px, y(v)) : ctx.moveTo(px, y(v)); });
    ctx.stroke();
    const last = data[data.length - 1];
    ctx.fillStyle = last > 100 ? "#c8102e" : "#2f5d8a";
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
  const water = $("water"), top = 60, bot = 208, full = 100;
  const frac = Math.max(0, Math.min(1.3, (lvl || 0) / full));
  const hgt = Math.min(bot - top, frac * (bot - 90)); // 90px maps to level 100
  water.setAttribute("y", bot - hgt); water.setAttribute("height", hgt);
  water.setAttribute("fill", over ? "#c8102e" : "#6f8faf");
  const vopen = st.plc.valve === 1;
  $("valve-l").setAttribute("fill", vopen ? "#2f5d8a" : "#f6f6f7");
  $("valve-r").setAttribute("fill", vopen ? "#2f5d8a" : "#f6f6f7");
  $("valve-l").setAttribute("stroke", "#6a6e73"); $("valve-r").setAttribute("stroke", "#6a6e73");
  $("valve-tag").textContent = "VALVE " + (st.plc.valve == null ? "—" : vopen ? "OPEN" : "CLOSED");

  // network diagram
  const poisoned = st.arp.hmi.poisoned || st.arp.plc.poisoned || st.procs.arp_poison;
  $("path-poison").classList.toggle("hidden", !poisoned);
  $("path-normal").style.opacity = poisoned ? 0.25 : 1;
  $("node-atk").querySelector("rect").setAttribute("stroke", poisoned ? "#c8102e" : "#8a8d91");
  $("node-atk").querySelector("rect").setAttribute("stroke-width", poisoned ? 2.2 : 1.6);
  const mpath = $("pkt-anim").querySelector("mpath");
  mpath.setAttribute("href", poisoned ? "#path-poison" : "#path-normal");
  $("pkt").setAttribute("fill", st.procs.modbus_mitm && poisoned ? "#c8102e" : "#2f5d8a");
  $("atk-label").textContent = st.procs.modbus_mitm && poisoned ? "REWRITING valve_cmd" :
    poisoned ? "ARP POISONED — relaying" : st.procs.modbus_mitm ? "waiting — not on path" : "";
  $("atk-label").setAttribute("fill", poisoned ? "#c8102e" : "#6a6e73");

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

  // secure pill (inferred from HMI connect line seen in logs)
  const pill = $("secure-pill");
  if (secureMode === true) { pill.textContent = "mutual TLS (802)"; pill.className = "pill on"; }
  else { pill.textContent = "plain Modbus (502)"; pill.className = "pill"; }

  // demo steps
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
    } else if (ev.type === "log") { pushLog(ev); noteSecure(ev.line); }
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
  window.addEventListener("resize", drawChart);
}

buildSteps(); buildLogTabs(); wire();
// 'shot' mode (e.g. ?shot=1): load the current state once and do NOT open the live
// stream, so a headless browser can render a static screenshot. Normal use: live stream.
if (location.search.includes("shot")) loadSnapshot(); else connect();
