#!/bin/bash
# Full B+C+D chain: detector first -> 30s normal -> 45s attack -> stop -> 25s after.
export MSYS_NO_PATHCONV=1
PROJ='D:\Importent files\Semester 7\Cyber Physical Systems Security\12th_Project_Physical'
OUT="$1"; RUN="$2"; mkdir -p "$OUT"
WOUT=$(cygpath -w "$OUT"); WSCR=$(cygpath -w "$(dirname "$0")")
docker rm -f tankrun >/dev/null 2>&1
docker cp "$WSCR\sigint.py" attacker:/tmp/sigint.py; docker cp "$WSCR\sigint.py" monitor:/tmp/sigint.py
docker restart plc >/dev/null; sleep 2; docker restart hmi >/dev/null; sleep 3
T0=$(date +%s)
docker exec -d monitor sh -c "python3 -u /scripts/detector.py > /tmp/det_$RUN.log 2>&1"
sleep 4
docker run -d --name tankrun --add-host host.docker.internal:host-gateway \
  -v "$PROJ\Ali_LaneC_Submission:/ali:ro" -v "$WSCR:/h:ro" -v "$WOUT:/out" \
  cpslab-tankrunner python /h/tank_harness.py 100 30,75,100 >/dev/null
sleep 30
echo "== detector after baseline phase =="; docker exec monitor cat /tmp/det_$RUN.log
TA=$(date +%s); echo "attack start at +$((TA-T0))s"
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
