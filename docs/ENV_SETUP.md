# ENV_SETUP.md — CPS MitM Lab Environment

What this stack is, how it is wired, and how to run it. Written so a team member
can explain the environment in a Q&A without having built it.

## What runs

Four containers on one isolated Docker bridge network (`cpslab`, `172.30.0.0/24`).
Everything is software — no hardware, no touching the real LAN.

| Container | IP | Role |
|-----------|----|------|
| `plc` | 172.30.0.20 | Modbus/TCP **server** on port 502 (unit/slave id 1). A `pymodbus` 3.6.9 process holding the process registers. Stands in for a PLC. Also published to the host at `127.0.0.1:5020` for the tank-sim plot. |
| `hmi` | 172.30.0.10 | Modbus/TCP **client**. Polls and writes the PLC's registers in a ~2s loop. Stands in for an operator HMI. |
| `attacker` | 172.30.0.66 | The MitM box: `scapy`, `tcpdump`, `iptables`, `netfilterqueue`. Has `NET_ADMIN` + `NET_RAW` and starts with IPv4 forwarding **off**. |
| `monitor` | 172.30.0.30 | The defender box (Lane D): `scapy` + `pymodbus`. Sniffs ARP and polls the PLC to detect the attack. |

Verified on 2026-12-01: baseline Modbus works; ARP poisoning intercepts traffic
(23 Modbus packets captured); NFQUEUE intercepts packets on this WSL2 kernel.

## Register map (PLC holding registers, unit id 1, zero-based)

| Reg | Name | Direction | Range | Init | Notes |
|-----|------|-----------|-------|------|-------|
| HR[0] | tank_level | PLC → HMI (read) | 0–100 | 50 | the process variable |
| HR[1] | valve_cmd | HMI → PLC (write) | 0/1 | 0 | **the attack target** |
| HR[2] | pump_cmd | HMI → PLC (write) | 0/1 | 0 | |
| HR[3] | setpoint | HMI → PLC (write) | — | 80 | |

Function codes: FC3 read holding registers, FC6 single write, FC16 multiple write.
The server uses `zero_mode=True`, so register index N is exactly HR[N] (no +1 offset).

## Bring it up

```
docker compose up -d --build
docker compose ps
```

All three containers should be `running`. The `plc` image builds first; `hmi`
retries until the PLC is listening, so a few "waiting for PLC" lines at startup
are normal.

## Watch the baseline (clean) traffic

```
docker logs -f hmi
```

Expect alternating lines like:

```
READ  level=50 valve=0 pump=0 setpoint=80
WRITE valve_cmd<-1 setpoint<-80
```

That is the normal HMI↔PLC conversation — the traffic the attacker will later
sit in the middle of.

## ARP-poison smoke test (de-risking check, not the graded attack)

This proves ARP poisoning works on this bridge before the team writes the real
scripts. In one terminal, sniff on the attacker:

```
docker exec -it attacker tcpdump -n -i eth0 host 172.30.0.20 and port 502
```

In a second terminal, run the capped poison (exits after ~40s on its own):

```
docker exec -it attacker python3 /scripts/arp_smoke.py
```

Success = the HMI↔PLC Modbus packets (port 502) start showing up in the
attacker's `tcpdump` once the caches are poisoned.

IP forwarding is enabled on the attacker from the start (`sysctls:
net.ipv4.ip_forward=1` in the compose file), so with the real `arp_poison.py`
running the attacker transparently relays traffic and the victims' link stays
alive. Note: this cannot be toggled at runtime — `/proc/sys` is read-only inside
the container — which is why it is set at container start.

## Tear down

```
docker compose down          # stop + remove containers and the network
docker compose down --rmi all --volumes   # also remove images (full reset)
```

## Versions (pinned)

`python:3.12-slim` base, `pymodbus==3.6.9`, `scapy==2.5.0`.
