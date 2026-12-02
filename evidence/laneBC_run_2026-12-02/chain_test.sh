#!/bin/bash
# Full B+C chain test: 30s normal -> 45s attack (arp_poison + modbus_mitm) -> 25s after cleanup.
export MSYS_NO_PATHCONV=1
PROJ='D:\Importent files\Semester 7\Cyber Physical Systems Security\12th_Project_Physical'
OUT="$1"; RUN="$2"; mkdir -p "$OUT"
WOUT=$(cygpath -w "$OUT"); WSCR=$(cygpath -w "$(dirname "$0")")
docker rm -f tankrun >/dev/null 2>&1
docker exec plc true
docker restart hmi >/dev/null; sleep 3
HMI_START=$(date +%H:%M:%S)
docker run -d --name tankrun --add-host host.docker.internal:host-gateway \
  -v "$PROJ\\Ali_LaneC_Submission:/ali:ro" -v "$WSCR:/h:ro" -v "$WOUT:/out" \
  cpslab-tankrunner python /h/tank_harness.py 100 30,75,100 >/dev/null
docker exec -d monitor sh -c "timeout 110 tcpdump -n -i eth0 arp > /tmp/arp_$RUN.txt 2>&1"
sleep 30
echo "== ARP before (hmi/plc) =="; docker exec hmi cat /proc/net/arp; docker exec plc cat /proc/net/arp
docker exec -d attacker sh -c "python3 -u /scripts/arp_poison.py > /tmp/arp_poison_$RUN.log 2>&1"
docker exec -d attacker sh -c "python3 -u /scripts/modbus_mitm.py > /tmp/mitm_$RUN.log 2>&1"
docker exec -d attacker sh -c "timeout 40 tcpdump -n -i eth0 tcp port 502 > /tmp/tcp_$RUN.txt 2>&1"
sleep 20
echo "== ARP during (hmi/plc) =="; docker exec hmi cat /proc/net/arp; docker exec plc cat /proc/net/arp
echo "== iptables during =="; docker exec attacker iptables -S FORWARD
sleep 25
docker exec attacker python3 /tmp/sigint.py modbus_mitm.py
docker exec attacker python3 /tmp/sigint.py arp_poison.py
sleep 5
echo "== attacker logs =="; docker exec attacker cat /tmp/arp_poison_$RUN.log
docker exec attacker sh -c "head -3 /tmp/mitm_$RUN.log; echo rewrites=\$(grep -c 'valve_cmd' /tmp/mitm_$RUN.log); tail -1 /tmp/mitm_$RUN.log"
echo "== iptables after =="; docker exec attacker iptables -S FORWARD
echo "== attacker neigh after =="; docker exec attacker ip neigh
echo "== ARP after (hmi/plc) =="; docker exec hmi cat /proc/net/arp; docker exec plc cat /proc/net/arp
echo "== tcpdump at attacker =="; docker exec attacker sh -c "wc -l < /tmp/tcp_$RUN.txt; grep -c '172.30.0.10.* > 172.30.0.20.502' /tmp/tcp_$RUN.txt"
sleep 22
echo "== monitor ARP replies (is-at) =="; docker exec monitor sh -c "grep -c 'is-at' /tmp/arp_$RUN.txt"
echo "== HMI errors/reconnects since $HMI_START =="; docker logs --since 3m hmi 2>&1 | grep -iE "error|waiting|connected to"
docker logs --since 3m hmi 2>&1 | grep -c READ
docker logs tankrun > "$OUT/tank_$RUN.log" 2>&1; docker rm -f tankrun >/dev/null
docker logs --since 3m hmi > "$OUT/hmi_$RUN.log" 2>&1
echo "== tank log saved =="; ls "$OUT"
