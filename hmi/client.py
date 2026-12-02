"""HMI Modbus/TCP client for the CPS MitM lab.

Every ~2s: FC3-reads HR[0..3], then FC6-writes valve_cmd (HR[1], toggled 0/1)
and setpoint (HR[3]). Logs each operation so `docker logs hmi` shows the
baseline traffic a Wireshark/tcpdump capture should mirror.
SECURE=1 switches to Modbus/TCP Security (mutual TLS) on :802.
"""
import os
import socket
import ssl
import time
from datetime import datetime

from pymodbus.client import ModbusTcpClient, ModbusTlsClient
from pymodbus.exceptions import ConnectionException

PLC_HOST = os.environ.get("PLC_HOST", "172.30.0.20")
SECURE = os.environ.get("SECURE", "0") == "1"
PLC_PORT = 802 if SECURE else 502
CERT_DIR = "/certs"
UNIT = 0 if SECURE else 1  # the TLS framer carries no unit id


def ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def build_ssl_context() -> ssl.SSLContext:
    """Client-side mTLS context: verify the PLC against the lab CA, present hmi.crt."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(f"{CERT_DIR}/ca.crt")
    ctx.load_cert_chain(f"{CERT_DIR}/hmi.crt", f"{CERT_DIR}/hmi.key")
    ctx.check_hostname = True
    return ctx


class TlsClient(ModbusTlsClient):
    """pymodbus 3.6.9 sync TLS client whose recv() survives partial TLS records."""

    def recv(self, size):
        if not self.socket:
            raise ConnectionException(str(self))
        if size == 0:
            return b""
        self.socket.settimeout(self.comm_params.timeout_connect or 3)
        try:
            return self.socket.recv(4096 if size is None else size)
        except (socket.timeout, ssl.SSLWantReadError):
            return b""


def make_client() -> ModbusTcpClient | TlsClient:
    if SECURE:
        return TlsClient(
            PLC_HOST, port=PLC_PORT, sslctx=build_ssl_context(), server_hostname=PLC_HOST
        )
    return ModbusTcpClient(PLC_HOST, port=PLC_PORT)


def connect() -> ModbusTcpClient | TlsClient:
    backoff = 1
    while True:
        client = make_client()
        if client.connect():
            break
        client.close()
        print(f"[{ts()}] HMI waiting for PLC {PLC_HOST}:{PLC_PORT} ...", flush=True)
        time.sleep(backoff)
        backoff = min(backoff * 2, 10)
    tag = " [TLS mutual-auth]" if SECURE else ""
    print(f"[{ts()}] HMI connected to PLC {PLC_HOST}:{PLC_PORT}{tag}", flush=True)
    return client


def main() -> None:
    client = connect()
    valve = 0
    try:
        while True:
            try:
                rr = client.read_holding_registers(address=0, count=4, slave=UNIT)
            except Exception as exc:
                rr = exc
            if isinstance(rr, Exception) or rr.isError():
                print(f"[{ts()}] HMI read error: {rr}; reconnecting", flush=True)
                client.close()
                time.sleep(1)
                client = connect()
                continue
            level, valve_cmd, pump_cmd, setpoint = rr.registers
            print(
                f"[{ts()}] READ  level={level} valve={valve_cmd} "
                f"pump={pump_cmd} setpoint={setpoint}",
                flush=True,
            )

            valve ^= 1  # toggle the valve command each cycle (FC6 single write)
            client.write_register(address=1, value=valve, slave=UNIT)
            client.write_register(address=3, value=80, slave=UNIT)
            print(f"[{ts()}] WRITE valve_cmd<-{valve} setpoint<-80", flush=True)

            time.sleep(2)
    finally:
        client.close()


if __name__ == "__main__":
    main()
