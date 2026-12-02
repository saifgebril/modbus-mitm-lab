#!/bin/bash
# Copy of reference_final_test.sh. Changes vs the reference (everything else identical):
#  1. 3rd arg SECURE (0|1): `SECURE=$SEC docker compose up -d hmi` at the start
#  2. attacker-side tcpdump counts of tcp/502 and tcp/802 (baseline window + attack window)
# Usage: bash run_eval.sh OUTDIR RUN_LABEL SECURE
# Full B+C+D chain: detector first -> 30s normal -> 45s attack -> stop -> 25s after.
export MSYS_NO_PATHCONV=1
PROJ='D:\Importent files\Semester 7\Cyber Physical Systems Security\12th_Project_Physical'
mkdir -p "$1"; OUT="$(cd "$1" && pwd)"; RUN="$2"; SEC="${3:-0}"  # absolute path needed for the docker bind mount
WOUT=$(cygpath -w "$OUT"); WSCR=$(cygpath -w "$(dirname "$0")")
docker rm -f tankrun >/dev/null 2>&1
docker cp "$WSCR\sigint.py" attacker:/tmp/sigint.py; docker cp "$WSCR\sigint.py" monitor:/tmp/sigint.py
docker restart plc >/dev/null; sleep 2
# set the HMI mode AFTER the PLC restart so the HMI does not log a start-up error from a PLC restart under it
(cd "$(cygpath -u "$PROJ")" && SECURE=$SEC docker compose up -d hmi); echo "HMI mode requested: SECURE=$SEC"
docker restart hmi >/dev/null; sleep 3
T0=$(date +%s)
docker exec -d monitor sh -c "python3 -u /scripts/detector.py > /tmp/det_$RUN.log 2>&1"
sleep 4
docker run -d --name tankrun --add-host host.docker.internal:host-gateway \
  -v "$PROJ\Ali_LaneC_Submission:/ali:ro" -v "$WSCR:/h:ro" -v "$WOUT:/out" \
  cpslab-tankrunner python /h/tank_harness.py 100 30,75,100 >/dev/null
docker exec attacker rm -f /tmp/base_$RUN.pcap /tmp/atk_$RUN.pcap
docker exec -d attacker sh -c "timeout 24 tcpdump -nn -i eth0 -w /tmp/base_$RUN.pcap 'tcp port 502 or tcp port 802' >/dev/null 2>&1"
sleep 30
echo "== detector after baseline phase =="; docker exec monitor cat /tmp/det_$RUN.log
TA=$(date +%s); echo "attack start at +$((TA-T0))s"
docker exec -d attacker sh -c "timeout 46 tcpdump -nn -i eth0 -w /tmp/atk_$RUN.pcap 'tcp port 502 or tcp port 802' >/dev/null 2>&1"
docker exec -d attacker sh -c "python3 -u /scripts/arp_poison.py > /tmp/arp_poison_$RUN.log 2>&1"
docker exec -d attacker sh -c "python3 -u /scripts/modbus_mitm.py > /tmp/mitm_$RUN.log 2>&1"
sleep 45
docker exec attacker python3 /tmp/sigint.py modbus_mitm.py
docker exec attacker python3 /tmp/sigint.py arp_poison.py
TS=$(date +%s); echo "attack stop at +$((TS-T0))s"
sleep 25
docker exec monitor python3 /tmp/sigint.py detector.py; sleep 3
docker exec monitor cat /tmp/det_$RUN.log > "$OUT/detector_$RUN.log"
docker logs tankrun > "$OUT/tank_$RUN.log" 2>&1; docker rm -f tankrun >/dev/null
docker logs --since 3m hmi > "$OUT/hmi_$RUN.log" 2>&1
docker exec attacker sh -c "cat /tmp/arp_poison_$RUN.log; echo rewrites=\$(grep -c 'valve_cmd' /tmp/mitm_$RUN.log); tail -1 /tmp/mitm_$RUN.log" > "$OUT/attacker_$RUN.log"
# packet counts as seen on the attacker's eth0 (HMI 172.30.0.10 -> PLC 172.30.0.20, forwarded through the attacker)
{
  for W in base atk; do
    for P in 502 802; do
      TOT=$(docker exec attacker sh -c "tcpdump -nn -r /tmp/${W}_$RUN.pcap 'src host 172.30.0.10 and dst host 172.30.0.20 and tcp dst port $P' 2>/dev/null | wc -l")
      DAT=$(docker exec attacker sh -c "tcpdump -nn -r /tmp/${W}_$RUN.pcap 'src host 172.30.0.10 and dst host 172.30.0.20 and tcp dst port $P' 2>/dev/null | grep -vc 'length 0'")
      echo "window=$W HMI->PLC dport=$P packets_seen_at_attacker=$TOT with_payload=$DAT"
    done
  done
} > "$OUT/pktcount_$RUN.txt"
echo "== attacker-side packet counts =="; cat "$OUT/pktcount_$RUN.txt"
echo "== cleanup checks =="; docker exec attacker iptables -S FORWARD; docker exec attacker ip neigh
docker exec hmi cat /proc/net/arp | grep 172.30.0.20; docker exec plc cat /proc/net/arp | grep 172.30.0.10
echo "attacker MAC: $(docker exec attacker cat /sys/class/net/eth0/address)"
echo "== HMI errors =="; grep -iE "error|waiting" "$OUT/hmi_$RUN.log" | wc -l
echo "== detector summary =="; D="$OUT/detector_$RUN.log"
grep -v ALERT "$D"
for k in ARP PROCESS MODBUS; do echo "$k alerts: $(grep -c "\[ALERT\]\[$k\]" "$D")"; done
grep -m2 "\[ALERT\]\[ARP\]" "$D"; grep -m1 "\[ALERT\]\[PROCESS\]" "$D"; tail -2 "$D"
echo "== tank =="; awk '{print $3}' "$OUT/tank_$RUN.log" | sed 's/level=//' | tr '\n' ' '; echo
tail -3 "$OUT/attacker_$RUN.log"
