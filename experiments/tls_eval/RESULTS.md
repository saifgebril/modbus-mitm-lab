# Mutual TLS (Modbus/TCP Security) vs the ARP-poisoning + Modbus-rewrite chain

Isolated Docker lab (172.30.0.0/24): HMI .10, PLC .20, attacker .66, monitor .30.
Mitigation under test: Modbus/TCP over mutual TLS on port 802 (`plc/server.py`, `hmi/client.py`, `SECURE=1`).
All numbers below come from `results/` (real runs, 2026-12-02); nothing is estimated.

## Results

| Metric | Plain Modbus (run A, SECURE=0) | Mutual TLS (run B, SECURE=1) |
|---|---|---|
| ARP poisoned? | Yes (HMI/PLC ARP entries pointed at attacker MAC d6:fa:41:35:13:1f; 46 ARP alerts) | Yes, identical (46 ARP alerts) |
| HMI->PLC traffic via attacker? | Yes: 220 packets (132 with payload) on tcp/502 seen at attacker eth0 during attack window; 0 before the attack | Yes: 220 packets (132 with payload) on tcp/802 seen at attacker eth0; 0 on 502; 0 before the attack |
| Commands altered? | Yes: 11 FC6 valve_cmd rewrites (`rewrites=11`) | No: 0 rewrites |
| Tank level max (min) | 234 (50) - overflow | 58 (50) - stays in the normal 50-58 band |
| HMI errors (error/waiting lines in hmi log) | 0 | 0 |
| Detector alerts by kind | ARP 46, PROCESS 57 (tank overflow), MODBUS 0 | ARP 46, PROCESS 0, MODBUS 0 |
| Cert check a) no client cert | n/a | REJECTED |
| Cert check b) rogue.crt (self-signed) | n/a | REJECTED |
| Cert check c) hmi.crt + ca.crt | n/a | ACCEPTED (session stays open) |

Cert check details and raw output: `results/cert_check.txt`. Under TLS 1.3 the client side finishes the
handshake before the server validates the client certificate, so rejection appears as an immediate close
on the first read, not as an exception inside `wrap_socket()`.

Other files: `results/runA/`, `results/runB/` (detector, HMI, tank, attacker logs, `pktcount_*.txt`, tank PNGs),
`results/summary_A.txt`, `results/summary_B.txt`.

## Interpretation

- TLS does not touch layer 2. ARP poisoning worked exactly as in the plain run, the monitor's ARP alerts are unchanged (46 vs 46), and all HMI->PLC traffic (220 packets) still flowed through the attacker host, now on port 802.
- The forwarded traffic is encrypted and authenticated, so the existing rewrite had nothing to act on: 0 rewrites, tank stayed 50-58, and the detector's PROCESS alert never fired. Note the rewrite's iptables rule only matches `--dport 502`, so 802 packets are not even queued; even if they were, the script parses plaintext MBAP/FC6 bytes that do not exist inside TLS records.
- Protocol property, NOT demonstrated here: modifying a TLS record in transit would fail the record MAC (AEAD tag) check and the session would be torn down. We did not run a tampering test.
- The attacker without a CA-signed client cert cannot open its own session to the PLC on 802 (checks a and b), and a CA-signed client cert is accepted (c). This is a configuration test of the PLC's `CERT_REQUIRED`, not an attack. HMI-side verification of the PLC certificate was reviewed in code (`check_hostname=True`, CA pinned to the lab CA) but not exercised against a rogue server.
- Availability is still attackable: the attacker sits on the path and can drop or delay packets, or reset TCP connections, and the ARP poisoning itself is unchanged. TLS gives confidentiality, integrity and endpoint authentication, not availability.
- Residual risks: port 502 stays open on the PLC for the simulator/detector (the tank simulator reaches it via host port 5020), so an attacker can still talk plain Modbus to it and the rewrite works on any client that uses 502. Also `certs/` is bind-mounted whole into the PLC and HMI containers, so `ca.key` is readable inside them; a production design would mount only each service's own cert and key. Layer-2 defences (static ARP, DAI, port security) remain necessary.

## Code review (plc/server.py, hmi/client.py, docker-compose.yml)

- 502: unchanged plain `StartAsyncTcpServer` with the unit-id 1 context. Confirmed working in run A (HMI on 502, tank sim via 5020).
- 802: `ssl.CERT_REQUIRED` + `load_verify_locations(ca.crt)`, TLS >= 1.2 (TLS 1.3 negotiated). Cert check a/b/c confirm only CA-signed client certs are accepted. The TLS listener uses a single-slave context sharing the same datastore (the pymodbus TLS framer carries no unit id), and the HMI uses unit 0 in that mode.
- HMI: `PROTOCOL_TLS_CLIENT`, CA loaded, `check_hostname=True` with `server_hostname=172.30.0.20` (the PLC cert has that IP as SAN, and the handshake succeeds). Default `SECURE=0` path is the original `ModbusTcpClient` on 502, same log format; confirmed.
- Reconnect: read errors trigger close + reconnect with backoff (seen working: a "Broken pipe" after a PLC restart recovered in about 1 s). Weak spot, not fixed: the two `write_register` calls are not wrapped, so a failure there would only be caught on the next read (or crash and be restarted by `restart: unless-stopped`).
- No fixes were made to any source file.

## Notes on the runs

- Run B pass 1 logged 1 HMI error ("Broken pipe") at startup. Cause: my first `run_eval.sh` recreated the HMI before the script restarted the PLC, so the PLC restart cut a live session. I reordered the script (PLC restart, then `SECURE=... docker compose up -d hmi`, then HMI restart) and re-ran both A and B. Pass-1 B logs are kept in `results/runB_pass1_startup_artifact/` (identical attack-phase numbers: 220 packets on 802, 0 rewrites, tank 50-58, 46 ARP alerts).
- Run A pass 1 (first valid one) had 1 HMI read error during the attack window (connection closed by the ARP/forwarding disruption, HMI reconnected in 1 s); the final run A had 0. So 0-1 HMI errors occur in plain mode depending on timing; its logs were overwritten by the final run.
- tank_harness.py talks to the PLC through the host port 5020 -> 502, not through the attacker, so the tank curve is driven only by what the HMI wrote to the PLC.

## Reproduce

From the project root in Git Bash (Docker Desktop running, lab up). Use an OUTDIR; it is made absolute by the script.

```
cd experiments/tls_eval
bash run_eval.sh results/runA A 0 > results/summary_A.txt 2>&1     # baseline, plain Modbus
bash run_eval.sh results/runB B 1 > results/summary_B.txt 2>&1     # mutual TLS
cd ../.. && SECURE=0 docker compose up -d hmi                       # restore default
```

Certificate check (commands and the inline Python are listed in `results/cert_check.txt`):

```
MSYS_NO_PATHCONV=1 docker exec monitor mkdir -p /tmp/c
for f in ca.crt hmi.crt hmi.key rogue.crt rogue.key; do MSYS_NO_PATHCONV=1 docker cp certs/$f monitor:/tmp/c/$f; done
# then run the inline ssl script from cert_check.txt with: docker exec -i monitor python3 -I -
```

`run_eval.sh` differs from `reference_final_test.sh` only by: the SECURE argument and compose step (placed after the PLC restart), absolute OUT path, and tcpdump packet counts on the attacker (tcp 502/802, 24 s baseline window and 46 s attack window, saved as `pktcount_*.txt`).
