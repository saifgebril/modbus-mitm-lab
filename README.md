# Man-in-the-Middle on a Modbus/TCP Control Loop (CPS Security — Project #28)

A controlled, software-only lab showing a man-in-the-middle attack against an
industrial control loop: an attacker uses **ARP cache poisoning** to get between a
simulated **HMI** and **PLC**, **rewrites a Modbus command in flight**, and drives a
simulated **water tank into overflow** — then we **detect** the attack and
**evaluate a cryptographic mitigation** (Modbus over mutual TLS).

Everything runs in Docker on an isolated bridge network. **Authorized university
lab only — never run this against a real network or device.**

## Team
- **Saif** — team lead. Lab environment, integration, fixes to the attack code, full attack runs, testing, mitigation evaluation.
- **Yassin** — ARP-spoofing attack (`attacker/scripts/arp_poison.py`).
- **Ali** — in-flight manipulation and tank simulation (`modbus_mitm.py`, `tank_sim.py`) and detection (`monitor/scripts/detector.py`).

## What it demonstrates
1. **ARP poisoning** puts the attacker transparently between HMI and PLC.
2. **In-flight rewrite** forces every "close valve" command to "open".
3. **Physical impact**: the tank climbs past its limit and overflows.
4. **Detection** on two layers: forged ARP replies, and the tank overflow.
5. **Mitigation**: the same attack against mutual TLS — the manipulation is
   neutralised (0 rewrites, tank stable) while the layer-2 poisoning still works,
   motivating defence in depth.

## Requirements
- Windows 10/11 with **Docker Desktop** running.
- No Python needed on the host — everything runs in containers.

## Quick start
```powershell
.\start_lab.ps1
```
This starts Docker (if needed), brings up the five containers, and opens the
**control-room dashboard** at <http://127.0.0.1:8080>. In the dashboard:
- **Start detector**, then **Start demo** and step through it; or
- use the **attack-scenario** buttons and **Stop & heal** to clean up.

Stop the lab with `.\stop_lab.ps1` (add `-Down` to remove the containers).

### Secure mode (the TLS mitigation)
In the dashboard, flip **Mitigation: mutual TLS** (Attack scenarios panel). The HMI
reconnects on port 802 within one cycle and the tank is reset; run the demo again to
see the same attack produce 0 rewrites while the ARP poisoning still works.

From the command line instead:
```powershell
$env:SECURE=1; docker compose up -d hmi   # HMI talks Modbus over mutual TLS (port 802)
$env:SECURE=0; docker compose up -d hmi   # back to plain Modbus (port 502)
```
The TLS certificates are **not** committed (see security note). Generate them once:
```powershell
docker run --rm -v "${PWD}\certs:/certs" -w /certs python:3.12-slim `
  sh -c "pip install -q cryptography && python gen_certs.py"
```

## Layout
```
plc/          Modbus/TCP PLC server (plain :502 and mutual-TLS :802)
hmi/          operator client (reads/writes the PLC every 2 s)
attacker/     ARP poisoning + in-flight Modbus rewrite scripts
monitor/      the two-layer detector
dashboard/    the control-room GUI (Flask backend + static frontend)
certs/        lab certificate authority + certs (keys are git-ignored)
experiments/  the TLS mitigation evaluation and its results
evidence/     captured run logs and figures
PAPER.*       the technical paper (md / docx / pdf), figures in figures/
slides/       presentation handout
docker-compose.yml, start_lab.ps1, stop_lab.ps1
```

## Security note
The lab's TLS **private keys are git-ignored** — publishing private keys, even for
a lab, is a bad habit. Anyone cloning the repo regenerates them with the command
above. The lab network is isolated (172.30.0.0/24) and must stay that way.
