import threading
import time
from pymodbus.client import ModbusTcpClient
from scapy.all import ARP, getmacbyip, sniff

HMI_IP = "172.30.0.10"
PLC_IP = "172.30.0.20"
PLC_PORT = 502
UNIT_ID = 1

POLL_INTERVAL = 1.0  # ~1 second
TANK_TOP = 100

baseline_macs = {}


def learn_baseline_macs():
    for ip in (HMI_IP, PLC_IP):
        mac = None
        while mac is None:
            mac = getmacbyip(ip)
            if mac is None:
                time.sleep(0.5)
        baseline_macs[ip] = mac.lower()
        print(f"[detector] Baseline learned: {ip} -> {baseline_macs[ip]}", flush=True)


def handle_arp(pkt):
    if pkt.haslayer(ARP) and pkt[ARP].op == 2:
        src_ip = pkt[ARP].psrc
        src_mac = pkt[ARP].hwsrc.lower()
        if src_ip in baseline_macs and src_mac != baseline_macs[src_ip]:
            print(
                f"[ALERT][ARP] {src_ip} MAC changed {baseline_macs[src_ip]} -> {src_mac}",
                flush=True,
            )


def poll_plc(stop_event):
    client = ModbusTcpClient(PLC_IP, port=PLC_PORT)
    while not stop_event.is_set():
        try:
            if not client.connected:
                client.connect()
            rr = client.read_holding_registers(address=0, count=4, slave=UNIT_ID)
            if not rr.isError():
                tank_level = rr.registers[0]
                valve_cmd = rr.registers[1]

                if tank_level > TANK_TOP:
                    print(f"[ALERT][PROCESS] tank overflow: {tank_level}", flush=True)

                if valve_cmd not in (0, 1):
                    print(f"[ALERT][MODBUS] illegal valve_cmd: {valve_cmd}", flush=True)
        except Exception:
            pass
        stop_event.wait(POLL_INTERVAL)
    client.close()


def main():
    learn_baseline_macs()

    stop_event = threading.Event()
    poll_thread = threading.Thread(target=poll_plc, args=(stop_event,), daemon=True)
    poll_thread.start()

    print("[detector] Monitoring ARP traffic and PLC registers...", flush=True)
    try:
        sniff(filter="arp", prn=handle_arp, store=False)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        poll_thread.join(timeout=2)


if __name__ == "__main__":
    main()
