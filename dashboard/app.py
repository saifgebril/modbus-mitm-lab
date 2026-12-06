"""MitM Control Room — backend for the CPS Project #28 lab dashboard.

Drives the isolated Docker lab (plc, hmi, attacker, monitor) through the Docker
socket, runs the teammates' scripts unmodified inside their containers, and
streams logs, process state, ARP caches, alerts and intercepted Modbus writes to
the browser with Server-Sent Events.

LAB USE ONLY: the Docker socket gives this container full control of the local
Docker engine. Acceptable on an isolated student lab; never expose it.
"""
from __future__ import annotations

import json
import os
import queue
import re
import struct
import subprocess
import sys
import tarfile
import io
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

import docker
from flask import Flask, Response, jsonify, request, send_from_directory
from pymodbus.client import ModbusTcpClient

PLC_HOST = os.environ.get("PLC_HOST", "host.docker.internal")
PLC_PORT = int(os.environ.get("PLC_PORT", "5020"))
EVIDENCE = Path(os.environ.get("EVIDENCE_DIR", "/evidence"))
STATIC = Path(__file__).with_name("static")

HMI_IP, PLC_IP = "172.30.0.10", "172.30.0.20"
LAB = ("plc", "hmi", "attacker", "monitor")
ATTACK_MODES = ("poison_only", "poison_rewrite", "rewrite_only")
ALERT_RE = re.compile(r"\[ALERT\]\[(ARP|PROCESS|MODBUS)\]")
HMI_WRITE_RE = re.compile(r"WRITE valve_cmd<-(\d+)")
HMI_READ_RE = re.compile(r"READ\s+level=(\d+) valve=(\d+) pump=(\d+) setpoint=(\d+)")
TANK_RE = re.compile(r"tick=(\d+) level=(-?\d+)")

DEMO_STEPS = ["baseline", "poison", "tamper", "overflow", "detect", "heal"]

dk = docker.from_env()


class Hub:
    """Ring buffers for the page's first load plus fan-out to SSE subscribers."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.subs: list[queue.Queue] = []
        self.logs: deque = deque(maxlen=3000)
        self.alerts: deque = deque(maxlen=300)
        self.packets: deque = deque(maxlen=10)
        self.history: deque = deque(maxlen=900)

    def publish(self, event: dict) -> None:
        with self.lock:
            subs = list(self.subs)
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=2000)
        with self.lock:
            self.subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self.lock:
            if q in self.subs:
                self.subs.remove(q)

    def log(self, src: str, line: str) -> None:
        entry = {"ts": time.time(), "src": src, "line": line.rstrip()}
        self.logs.append(entry)
        self.publish({"type": "log", **entry})

    def alert(self, kind: str, text: str) -> None:
        entry = {"ts": time.time(), "kind": kind, "text": text.strip()}
        self.alerts.append(entry)
        self.publish({"type": "alert", **entry})

    def packet(self, pkt: dict) -> None:
        self.packets.append(pkt)
        self.publish({"type": "packet", **pkt})


hub = Hub()


def exec_text(container: str, cmd: str, timeout_ok: bool = True) -> str:
    """Run a short shell command in a lab container and return its output."""
    try:
        res = dk.containers.get(container).exec_run(["sh", "-c", cmd])
        return res.output.decode(errors="replace")
    except Exception as exc:  # container stopped or missing
        if not timeout_ok:
            raise
        return f"__error__ {exc}"


class ExecProc:
    """A long-running process started inside a lab container via docker exec.

    The command is wrapped so its PID is printed first; stop() sends SIGINT to
    that PID so the teammates' scripts run their own cleanup (heal ARP caches,
    remove the iptables rule) exactly as with Ctrl-C.
    """

    def __init__(self, name: str, container: str, cmd: str, src: str,
                 on_line=None, on_bytes=None):
        self.name, self.container, self.cmd, self.src = name, container, cmd, src
        self.on_line, self.on_bytes = on_line, on_bytes
        self.pid: str | None = None
        self.thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        api = dk.api
        eid = api.exec_create(
            self.container, ["sh", "-c", f"echo PID:$$; exec {self.cmd}"],
            stdout=True, stderr=self.on_bytes is None, tty=False)["Id"]
        stream = api.exec_start(eid, stream=True, demux=False)
        self.pid = None
        self.thread = threading.Thread(target=self._pump, args=(stream,), daemon=True)
        self.thread.start()
        hub.log("SYSTEM", f"started {self.name} in {self.container}")

    def _pump(self, stream) -> None:
        buf = b""
        try:
            for chunk in stream:
                buf += chunk
                if self.pid is None:
                    if b"\n" not in buf:
                        continue
                    first, buf = buf.split(b"\n", 1)
                    self.pid = first.decode().replace("PID:", "").strip()
                if self.on_bytes is not None:
                    self.on_bytes(buf)
                    buf = b""
                    continue
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    text = line.decode(errors="replace").rstrip()
                    if text:
                        hub.log(self.src, text)
                        if self.on_line:
                            self.on_line(text)
        except Exception as exc:
            hub.log("SYSTEM", f"{self.name} stream ended: {exc}")
        hub.log("SYSTEM", f"{self.name} exited")

    def stop(self, wait: float = 10.0) -> None:
        if not self.running or not self.pid:
            return
        exec_text(self.container, f"kill -INT {self.pid}")
        self.thread.join(wait)
        if self.running:
            exec_text(self.container, f"kill -KILL {self.pid}")
            self.thread.join(3)
            hub.log("SYSTEM", f"{self.name} did not stop on SIGINT; killed")


class PacketInspector:
    """Parse a live pcap stream from the attacker and pair each Modbus FC6
    write to HR1 as it ARRIVES at the attacker with the copy that LEAVES it."""

    def __init__(self) -> None:
        self.buf = b""
        self.header_done = False
        self.pending: dict = {}
        self.attacker_mac = b""

    def reset(self, attacker_mac: str) -> None:
        self.buf, self.header_done, self.pending = b"", False, {}
        self.attacker_mac = bytes.fromhex(attacker_mac.replace(":", "")) if attacker_mac else b""

    def feed(self, data: bytes) -> None:
        self.buf += data
        if not self.header_done:
            if len(self.buf) < 24:
                return
            self.buf, self.header_done = self.buf[24:], True
        while len(self.buf) >= 16:
            incl = struct.unpack("<I", self.buf[8:12])[0]
            if len(self.buf) < 16 + incl:
                return
            frame, self.buf = self.buf[16:16 + incl], self.buf[16 + incl:]
            self._frame(frame)

    def _frame(self, f: bytes) -> None:
        if len(f) < 54 or f[12:14] != b"\x08\x00":
            return
        ihl = (f[14] & 0x0F) * 4
        tcp = 14 + ihl
        if f[23] != 6 or len(f) < tcp + 20:
            return
        doff = (f[tcp + 12] >> 4) * 4
        mb = tcp + doff
        if len(f) < mb + 12 or f[mb + 7] != 6:
            return
        reg, val = struct.unpack(">HH", f[mb + 8:mb + 12])
        if reg != 1:
            return
        key = (f[26:30], f[tcp:tcp + 4], f[tcp + 4:tcp + 8])
        inbound = f[0:6] == self.attacker_mac
        outbound = f[6:12] == self.attacker_mac
        if not (inbound or outbound):
            return
        slot = self.pending.setdefault(key, {})
        slot["in" if inbound else "out"] = f
        if "in" in slot and "out" in slot:
            del self.pending[key]
            self._emit(slot["in"], slot["out"], tcp, mb, ihl)
        if len(self.pending) > 50:
            self.pending.clear()

    @staticmethod
    def _emit(before: bytes, after: bytes, tcp: int, mb: int, ihl: int) -> None:
        n = min(len(before), len(after))
        changed = [i for i in range(n) if before[i] != after[i]]
        src = f"{'.'.join(map(str, before[26:30]))}:{struct.unpack('>H', before[tcp:tcp + 2])[0]}"
        dst = f"{'.'.join(map(str, before[30:34]))}:{struct.unpack('>H', before[tcp + 2:tcp + 4])[0]}"
        hub.packet({
            "ts": time.time(), "src": src, "dst": dst, "reg": 1,
            "old": struct.unpack(">H", before[mb + 10:mb + 12])[0],
            "new": struct.unpack(">H", after[mb + 10:mb + 12])[0],
            "before_hex": before.hex(), "after_hex": after.hex(),
            "changed_offsets": changed,
            "checksum_offsets": [24, 25, tcp + 16, tcp + 17],
            "layers": [
                {"name": "ETH", "start": 0, "end": 14},
                {"name": "IP", "start": 14, "end": 14 + ihl},
                {"name": "TCP", "start": tcp, "end": mb},
                {"name": "MBAP", "start": mb, "end": mb + 7},
                {"name": "PDU", "start": mb + 7, "end": len(before)},
            ],
        })


class Lab:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.containers: dict = {c: "unknown" for c in LAB}
        self.macs: dict = {c: "" for c in LAB}
        self.plc = {"ok": False, "level": None, "valve": None, "pump": None, "setpoint": None}
        self.hmi = {"link_ok": False, "last_cmd_valve": None, "last_read": None, "last_seen": 0.0}
        self.arp = {"hmi": self._arp_row(PLC_IP), "plc": self._arp_row(HMI_IP)}
        self.rewrites = 0
        self.alert_counts = {"ARP": 0, "PROCESS": 0, "MODBUS": 0}
        self.detector_available = False
        self.mode: str | None = None
        self.demo_step = -1
        self.secure = False  # HMI transport: False = plain Modbus :502, True = mutual TLS :802
        self.tank_wanted = True
        self.tank_proc: subprocess.Popen | None = None
        self.pcap_container = None
        self.inspector = PacketInspector()

        self.arp_poison = ExecProc("arp_poison.py", "attacker",
                                   "python3 -u /scripts/arp_poison.py", "ARP")
        self.mitm = ExecProc("modbus_mitm.py", "attacker",
                             "python3 -u /scripts/modbus_mitm.py", "MITM",
                             on_line=self._on_mitm_line)
        self.detector = ExecProc("detector.py", "monitor",
                                 "python3 -u /scripts/detector.py", "DETECTOR",
                                 on_line=self._on_detector_line)
        self.sniffer = ExecProc("packet inspector", "attacker",
                                "tcpdump -U -n -i eth0 -s 256 -w - 'tcp dst port 502'",
                                "PCAP", on_bytes=self.inspector.feed)

    @staticmethod
    def _arp_row(peer_ip: str) -> dict:
        return {"peer_ip": peer_ip, "mac": None, "real_mac": None, "poisoned": False}

    # ---------- line handlers ----------
    def _on_mitm_line(self, text: str) -> None:
        if "valve_cmd" in text and "->" in text:
            with self.lock:
                self.rewrites += 1

    def _on_detector_line(self, text: str) -> None:
        m = ALERT_RE.search(text)
        if m:
            with self.lock:
                self.alert_counts[m.group(1)] += 1
            hub.alert(m.group(1), text)

    # ---------- background loops ----------
    def follow_logs(self, name: str, src: str) -> None:
        while True:
            try:
                c = dk.containers.get(name)
                for raw in c.logs(stream=True, follow=True, since=int(time.time())):
                    for text in raw.decode(errors="replace").splitlines():
                        if text.strip():
                            hub.log(src, text)
                            if name == "hmi":
                                self._parse_hmi(text)
            except Exception:
                pass
            time.sleep(2)

    def _parse_hmi(self, text: str) -> None:
        with self.lock:
            self.hmi["last_seen"] = time.time()
            if m := HMI_WRITE_RE.search(text):
                self.hmi["last_cmd_valve"] = int(m.group(1))
            elif m := HMI_READ_RE.search(text):
                lvl, v, p, sp = map(int, m.groups())
                self.hmi["last_read"] = {"level": lvl, "valve": v, "pump": p, "setpoint": sp}

    def poll_plc(self) -> None:
        client, last_hist = None, 0.0
        while True:
            try:
                if client is None:
                    client = ModbusTcpClient(PLC_HOST, port=PLC_PORT, timeout=2)
                    client.connect()
                rr = client.read_holding_registers(address=0, count=4, slave=1)
                if rr.isError():
                    raise IOError(str(rr))
                lvl, v, p, sp = rr.registers
                with self.lock:
                    self.plc = {"ok": True, "level": lvl, "valve": v, "pump": p, "setpoint": sp}
                now = time.time()
                if now - last_hist >= 1.0:
                    hub.history.append([round(now, 2), lvl, self.phase()])
                    last_hist = now
            except Exception:
                with self.lock:
                    self.plc = {"ok": False, "level": None, "valve": None, "pump": None, "setpoint": None}
                if client is not None:
                    client.close()
                client = None
                time.sleep(1)
            time.sleep(0.5)

    def refresh_lab(self) -> None:
        while True:
            try:
                for c in dk.containers.list(all=True):
                    if c.name in LAB:
                        self.containers[c.name] = c.status
                        nets = c.attrs["NetworkSettings"]["Networks"]
                        mac = next(iter(nets.values()), {}).get("MacAddress") if nets else ""
                        if mac:
                            self.macs[c.name] = mac
                self._refresh_arp()
                self.detector_available = "yes" in exec_text(
                    "monitor", "test -f /scripts/detector.py && echo yes")
                self._watch_tank()
            except Exception as exc:
                hub.log("SYSTEM", f"refresh error: {exc}")
            time.sleep(2)

    def _refresh_arp(self) -> None:
        for who, peer_ip, real in (("hmi", PLC_IP, "plc"), ("plc", HMI_IP, "hmi")):
            out = exec_text(who, "cat /proc/net/arp")
            mac = None
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == peer_ip:
                    mac = parts[3]
            real_mac = self.macs.get(real) or None
            with self.lock:
                self.arp[who] = {
                    "peer_ip": peer_ip, "mac": mac, "real_mac": real_mac,
                    "poisoned": bool(mac and self.macs["attacker"]
                                     and mac.lower() == self.macs["attacker"].lower()),
                }

    def broadcast_state(self) -> None:
        while True:
            hub.publish({"type": "state", "state": self.state()})
            time.sleep(0.5)

    # ---------- tank engine ----------
    def _watch_tank(self) -> None:
        if self.tank_wanted and not self.tank_running():
            self._spawn_tank()

    def tank_running(self) -> bool:
        return self.tank_proc is not None and self.tank_proc.poll() is None

    def _spawn_tank(self) -> None:
        self.tank_proc = subprocess.Popen(
            [sys.executable, "-u", str(Path(__file__).with_name("tank_runner.py"))],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=self._pump_tank, args=(self.tank_proc,), daemon=True).start()
        hub.log("SYSTEM", "tank engine started (Lane C tank_sim.py, headless)")

    def _pump_tank(self, proc: subprocess.Popen) -> None:
        over = False
        for text in proc.stdout:
            m = TANK_RE.search(text)
            if not m:
                hub.log("TANK", text)
                continue
            tick, level = int(m.group(1)), int(m.group(2))
            if level > 100 and not over:
                hub.log("TANK", f"level {level} — OVERFLOW (tank top is 100)")
            elif level <= 100 and over:
                hub.log("TANK", f"level {level} — back below the top")
            elif tick % 10 == 0:
                hub.log("TANK", f"tick {tick}: level {level}")
            over = level > 100

    def tank(self, action: str) -> None:
        if action == "start":
            self.tank_wanted = True
            if not self.tank_running():
                self._spawn_tank()
        elif action == "stop":
            self.tank_wanted = False
            self._kill_tank()
            hub.log("SYSTEM", "tank engine stopped")
        elif action == "reset":
            self._kill_tank()
            c = ModbusTcpClient(PLC_HOST, port=PLC_PORT, timeout=2)
            if c.connect():
                c.write_register(address=0, value=50, slave=1)
                c.close()
            hub.log("SYSTEM", "tank reset to level 50")
            self.tank_wanted = True
            self._spawn_tank()
        else:
            raise ValueError("unknown tank action")

    def _kill_tank(self) -> None:
        if self.tank_running():
            self.tank_proc.terminate()
            try:
                self.tank_proc.wait(3)
            except subprocess.TimeoutExpired:
                self.tank_proc.kill()

    # ---------- attack ----------
    def phase(self) -> str:
        if self.arp_poison.running and self.mitm.running and not self.secure:
            return "TAMPERING"  # under mutual TLS the rewriter is on-path but cannot alter anything
        if self.arp_poison.running:
            return "POISONED"
        return "NORMAL"

    def _reset_counters(self) -> None:
        with self.lock:
            self.rewrites = 0
            self.alert_counts = {"ARP": 0, "PROCESS": 0, "MODBUS": 0}
        hub.alerts.clear()
        hub.packets.clear()

    def attack_start(self, mode: str) -> None:
        if mode not in ATTACK_MODES:
            raise ValueError(f"mode must be one of {ATTACK_MODES}")
        if self.arp_poison.running or self.mitm.running:
            raise RuntimeError("an attack is already running — stop it first")
        self._reset_counters()
        self._start_sniffer()
        if mode in ("poison_only", "poison_rewrite"):
            self.arp_poison.start()
        if mode in ("poison_rewrite", "rewrite_only"):
            self.mitm.start()
        self.mode = mode
        hub.log("SYSTEM", f"attack mode: {mode}")

    def add_rewrite(self) -> None:
        if not self.arp_poison.running:
            raise RuntimeError("poisoning is not running")
        self.mitm.start()
        self.mode = "poison_rewrite"

    def attack_stop(self) -> None:
        self.mitm.stop()
        self.arp_poison.stop()
        self.sniffer.stop(3)
        self.mode = None
        cleanup_attacker()
        hub.log("SYSTEM", "attack stopped — ARP caches healed, NFQUEUE rule removed")

    def _start_sniffer(self) -> None:
        if not self.sniffer.running:
            self.inspector.reset(self.macs.get("attacker", ""))
            self.sniffer.start()

    # ---------- detector ----------
    def detector_ctl(self, action: str) -> None:
        if action == "start":
            if not self.detector_available:
                raise RuntimeError("detector.py is not installed in monitor/scripts yet")
            self.detector.start()
        elif action == "stop":
            self.detector.stop()
        else:
            raise ValueError("unknown detector action")

    # ---------- pcap evidence ----------
    def pcap_start(self) -> None:
        if self.pcap_container is not None:
            raise RuntimeError("a capture is already running")
        image = dk.containers.get("attacker").image
        self.pcap_container = dk.containers.run(
            image, ["tcpdump", "-U", "-n", "-i", "eth0", "-w", "/tmp/cap.pcap",
                    "tcp port 502 or arp"],
            network_mode="container:hmi", cap_add=["NET_RAW", "NET_ADMIN"],
            detach=True, name=f"pcap_{int(time.time())}")
        hub.log("PCAP", "capture started on the HMI's interface (tcp/502 + ARP)")

    def pcap_stop(self) -> str:
        c = self.pcap_container
        if c is None:
            raise RuntimeError("no capture is running")
        self.pcap_container = None
        try:
            c.kill(signal="SIGINT")
            c.wait(timeout=10)
            stream, _ = c.get_archive("/tmp/cap.pcap")
            tar = tarfile.open(fileobj=io.BytesIO(b"".join(stream)))
            data = tar.extractfile(tar.getmembers()[0]).read()
        finally:
            c.remove(force=True)
        out_dir = EVIDENCE / "pcaps"
        out_dir.mkdir(parents=True, exist_ok=True)
        name = f"hmi_{datetime.now():%Y%m%d_%H%M%S}_{(self.mode or 'normal')}.pcap"
        (out_dir / name).write_bytes(data)
        hub.log("PCAP", f"capture saved: evidence/pcaps/{name} ({len(data)} bytes)")
        return name

    # ---------- evidence snapshot ----------
    def snapshot(self) -> str:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        folder = EVIDENCE / f"snapshot_{datetime.now():%Y%m%d_%H%M%S}"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "state.json").write_text(json.dumps(self.state(), indent=2))
        (folder / "alerts.json").write_text(json.dumps(list(hub.alerts), indent=2))
        (folder / "packets.json").write_text(json.dumps(list(hub.packets), indent=2))
        (folder / "logs.txt").write_text("\n".join(
            f"{datetime.fromtimestamp(e['ts']):%H:%M:%S.%f}"[:-3] + f" [{e['src']}] {e['line']}"
            for e in hub.logs), encoding="utf-8")
        hist = list(hub.history)
        if hist:
            t0 = hist[0][0]
            xs = [h[0] - t0 for h in hist]
            fig, ax = plt.subplots(figsize=(10, 4.5))
            colors = {"POISONED": "#E0A100", "TAMPERING": "#C8102E"}
            for i, h in enumerate(hist[:-1]):
                if h[2] in colors:
                    ax.axvspan(xs[i], xs[i + 1], color=colors[h[2]], alpha=0.15, lw=0)
            ax.plot(xs, [h[1] for h in hist], color="#2F5D8A", lw=2, label="tank level")
            ax.axhline(100, color="#C8102E", ls="--", lw=1.2, label="tank top (100)")
            ax.set_xlabel("time (s)")
            ax.set_ylabel("level")
            ax.set_title("Tank level — amber: ARP poisoned, red: command tampering")
            ax.grid(alpha=0.3)
            ax.legend(loc="upper left")
            fig.tight_layout()
            fig.savefig(folder / "tank_level.png", dpi=120)
            plt.close(fig)
        hub.log("SYSTEM", f"snapshot saved: evidence/{folder.name}")
        return folder.name

    # ---------- guided demo ----------
    def demo(self, step: int) -> None:
        if not 0 <= step < len(DEMO_STEPS):
            raise ValueError("step must be 0..5")
        if step == 0:
            if self.arp_poison.running or self.mitm.running:
                self.attack_stop()
            self._reset_counters()
            self.tank("reset")
            if self.detector_available and not self.detector.running:
                self.detector.start()
        elif step == 1:
            if not self.arp_poison.running:
                self.attack_start("poison_only")
        elif step == 2:
            self.add_rewrite()
        elif step == 5:
            self.attack_stop()
        self.demo_step = step
        hub.log("SYSTEM", f"demo step {step}: {DEMO_STEPS[step]}")

    # ---------- mitigation toggle (HMI transport) ----------
    def set_transport(self, secure: bool) -> None:
        """Flip the HMI between plain Modbus (:502) and mutual TLS (:802) at runtime.
        The HMI client polls /tmp/secure_mode each cycle and reconnects; the tank is
        reset so the effect of the mitigation is visible from a clean baseline."""
        out = exec_text("hmi", f"echo {1 if secure else 0} > /tmp/secure_mode")
        if out.startswith("__error__"):
            raise RuntimeError("HMI container not reachable")
        with self.lock:
            self.secure = secure
        self._reset_counters()
        self.tank("reset")
        hub.log("SYSTEM", "transport -> " + ("mutual TLS :802 (Modbus/TCP Security)" if secure else "plain Modbus :502"))

    def demo_reset(self) -> None:
        if self.arp_poison.running or self.mitm.running:
            self.attack_stop()
        self.demo_step = -1

    # ---------- state ----------
    def state(self) -> dict:
        with self.lock:
            hmi = dict(self.hmi)
            hmi["link_ok"] = time.time() - hmi["last_seen"] < 6
            return {
                "ts": time.time(),
                "containers": dict(self.containers),
                "procs": {
                    "arp_poison": self.arp_poison.running,
                    "modbus_mitm": self.mitm.running,
                    "detector": self.detector.running,
                    "detector_available": self.detector_available,
                    "tank": self.tank_running(),
                    "pcap": self.pcap_container is not None,
                },
                "attack": {"mode": self.mode, "phase": self.phase()},
                "plc": dict(self.plc),
                "hmi": hmi,
                "arp": json.loads(json.dumps(self.arp)),
                "macs": dict(self.macs),
                "counters": {"rewrites": self.rewrites, "alerts": dict(self.alert_counts)},
                "demo_step": self.demo_step,
                "transport": {"secure": self.secure},
            }


def cleanup_attacker() -> None:
    """Stop leftover attack processes (e.g. after a dashboard crash) and make sure
    no NFQUEUE rule is left behind. Uses /proc because the image has no pkill."""
    exec_text("attacker", r"""
for p in /proc/[0-9]*; do
  c=$(cat $p/comm 2>/dev/null)
  if [ "$c" = "python3" ] && grep -qa -e arp_poison -e modbus_mitm $p/cmdline 2>/dev/null; then
    kill -INT ${p#/proc/} 2>/dev/null
  fi
  [ "$c" = "tcpdump" ] && kill -INT ${p#/proc/} 2>/dev/null
done
sleep 2
while iptables -D FORWARD -p tcp --dport 502 -j NFQUEUE --queue-num 1 2>/dev/null; do :; done
true""")


lab = Lab()
app = Flask(__name__, static_folder=None)


def ok(**extra):
    return jsonify({"ok": True, **extra})


@app.errorhandler(Exception)
def on_error(exc):
    code = 400 if isinstance(exc, (ValueError, RuntimeError)) else 500
    hub.log("SYSTEM", f"error: {exc}")
    return jsonify({"ok": False, "error": str(exc)}), code


@app.after_request
def _no_cache(resp):
    # The page and its assets change during development; never let the browser
    # serve a stale copy (a cached style.css made the page look unstyled).
    if request.path == "/" or "." in request.path.rsplit("/", 1)[-1]:
        resp.headers["Cache-Control"] = "no-cache, must-revalidate"
    return resp


@app.get("/")
def index():
    return send_from_directory(STATIC, "index.html")


@app.get("/<path:name>")
def static_files(name):
    return send_from_directory(STATIC, name)


@app.get("/api/snapshot")
def api_snapshot():
    return jsonify({
        "state": lab.state(),
        "history": [[h[0], h[1]] for h in hub.history],
        "logs": list(hub.logs)[-500:],
        "alerts": list(hub.alerts),
        "packets": list(hub.packets),
    })


@app.get("/api/stream")
def api_stream():
    q = hub.subscribe()

    def gen():
        try:
            yield "retry: 2000\n\n"
            while True:
                try:
                    ev = q.get(timeout=15)
                    yield f"data: {json.dumps(ev)}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            hub.unsubscribe(q)

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/container/<name>/<action>")
def api_container(name, action):
    if name not in LAB or action not in ("start", "stop", "restart"):
        raise ValueError("bad container or action")
    c = dk.containers.get(name)
    getattr(c, action)()
    hub.log("SYSTEM", f"container {name}: {action}")
    return ok()


@app.post("/api/tank/<action>")
def api_tank(action):
    lab.tank(action)
    return ok()


@app.post("/api/attack/start")
def api_attack_start():
    lab.attack_start((request.get_json(silent=True) or {}).get("mode", ""))
    return ok()


@app.post("/api/attack/stop")
def api_attack_stop():
    lab.attack_stop()
    return ok()


@app.post("/api/detector/<action>")
def api_detector(action):
    lab.detector_ctl(action)
    return ok()


@app.post("/api/pcap/start")
def api_pcap_start():
    lab.pcap_start()
    return ok()


@app.post("/api/pcap/stop")
def api_pcap_stop():
    return ok(file=lab.pcap_stop())


@app.get("/api/pcap/<name>")
def api_pcap_get(name):
    return send_from_directory(EVIDENCE / "pcaps", name, as_attachment=True)


@app.post("/api/evidence/snapshot")
def api_evidence():
    return ok(folder=lab.snapshot())


@app.post("/api/demo/step")
def api_demo_step():
    lab.demo(int((request.get_json(silent=True) or {}).get("step", -1)))
    return ok()


@app.post("/api/transport")
def api_transport():
    lab.set_transport(bool((request.get_json(silent=True) or {}).get("secure", False)))
    return ok()


@app.post("/api/demo/reset")
def api_demo_reset():
    lab.demo_reset()
    return ok()


def main() -> None:
    cleanup_attacker()
    lab.secure = exec_text("hmi", "cat /tmp/secure_mode 2>/dev/null").strip() == "1"
    for target, args in ((lab.follow_logs, ("hmi", "HMI")), (lab.follow_logs, ("plc", "PLC")),
                         (lab.poll_plc, ()), (lab.refresh_lab, ()), (lab.broadcast_state, ())):
        threading.Thread(target=target, args=args, daemon=True).start()
    hub.log("SYSTEM", "dashboard backend up")
    app.run(host="0.0.0.0", port=8080, threaded=True, debug=False)


if __name__ == "__main__":
    main()
