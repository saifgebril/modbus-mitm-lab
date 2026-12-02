ca.crt/ca.key: "CPS Lab CA"; plc.*: PLC server cert (SAN plc, 172.30.0.20); hmi.*: HMI client cert; rogue.*: self-signed CN=hmi forged cert (not CA-signed) used as the attacker's test credential.
Regenerate: run `bash certs/run_gen_certs.sh` from the project root (throwaway python:3.12-slim container).
Lab keys -- never reuse.
