"""Modbus/TCP PLC simulator for the CPS MitM lab (authorized, isolated Docker bridge).

Serves a small holding-register datastore that models a water-tank process:
    HR[0] tank_level  (read by HMI; 0-100)   init 50
    HR[1] valve_cmd   (written by HMI; 0/1)  init 0   <- attack target
    HR[2] pump_cmd    (written by HMI; 0/1)  init 0
    HR[3] setpoint    (written by HMI)       init 80
Unit/slave id 1, plain TCP :502 plus Modbus/TCP Security (mutual TLS) :802
when /certs holds ca.crt, plc.crt and plc.key. pymodbus 3.6.x async server API.
"""
import asyncio
import os
import ssl

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.server import StartAsyncTcpServer, StartAsyncTlsServer

CERT_DIR = "/certs"


def build_slave() -> ModbusSlaveContext:
    # zero_mode=True so register index N maps directly to HR[N] (no +1 offset),
    # which keeps the register map intuitive for the whole team.
    initial = [50, 0, 0, 80] + [0] * 12  # 16-register holding block
    hr_block = ModbusSequentialDataBlock(0, initial)
    return ModbusSlaveContext(hr=hr_block, zero_mode=True)


def build_ssl_context() -> ssl.SSLContext | None:
    """Server-side mTLS context, or None when the cert files are missing."""
    files = [os.path.join(CERT_DIR, n) for n in ("ca.crt", "plc.crt", "plc.key")]
    if not all(os.path.isfile(f) for f in files):
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(files[1], files[2])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(files[0])
    return ctx


async def serve() -> None:
    slave = build_slave()
    # single=False with an explicit {1: slave} map => requests must target unit id 1.
    context = ModbusServerContext(slaves={1: slave}, single=False)
    print("[PLC] Modbus/TCP server starting on 0.0.0.0:502 (unit id 1)", flush=True)
    print("[PLC] HR init: level=50 valve=0 pump=0 setpoint=80", flush=True)
    servers = [StartAsyncTcpServer(context=context, address=("0.0.0.0", 502))]
    ctx = build_ssl_context()
    if ctx is None:
        print(f"[PLC] WARNING: certs missing in {CERT_DIR}; mTLS listener disabled", flush=True)
    else:
        print("[PLC] Modbus/TCP Security (mTLS) on 0.0.0.0:802", flush=True)
        # pymodbus' TLS framer carries no unit id, so the TLS listener uses a
        # single-slave context that shares the same datastore.
        tls_context = ModbusServerContext(slaves=slave, single=True)
        servers.append(StartAsyncTlsServer(context=tls_context, address=("0.0.0.0", 802), sslctx=ctx))
    await asyncio.gather(*servers)


def main() -> None:
    asyncio.run(serve())


if __name__ == "__main__":
    main()
