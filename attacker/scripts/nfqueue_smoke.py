"""NFQUEUE toolchain SMOKE TEST (WSL2 de-risk) for the CPS MitM lab.

Proves that `netfilterqueue` can actually intercept packets on THIS kernel
before Teammate C builds the real in-flight Modbus rewriter on top of it.
This is a throwaway check, not the graded deliverable. Bounded: it queues a
few self-generated ICMP packets, accepts them, removes its own iptables rule,
and exits. Authorized isolated lab only.
"""
import subprocess

from netfilterqueue import NetfilterQueue

QUEUE_NUM = 1
TARGET = 3  # accept this many intercepted packets, then stop
RULE = ["OUTPUT", "-p", "icmp", "-d", "172.30.0.20", "-j", "NFQUEUE",
        "--queue-num", str(QUEUE_NUM)]
seen = 0


class Done(Exception):
    pass


def cb(pkt) -> None:
    global seen
    seen += 1
    print(f"[nfq] intercepted packet {seen}: {len(pkt.get_payload())} bytes", flush=True)
    pkt.accept()
    if seen >= TARGET:
        raise Done


def main() -> None:
    subprocess.run(["iptables", "-I", *RULE], check=True)
    # generate traffic that will hit the queue
    subprocess.Popen(["ping", "-c", "6", "172.30.0.20"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    nfq = NetfilterQueue()
    nfq.bind(QUEUE_NUM, cb)
    try:
        nfq.run()
    except Done:
        pass
    finally:
        nfq.unbind()
        subprocess.run(["iptables", "-D", *RULE], check=False)
    print("[nfq] OK -- netfilterqueue intercepts packets on this kernel", flush=True)


if __name__ == "__main__":
    main()
