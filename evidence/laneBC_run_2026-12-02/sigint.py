import os, signal, sys
for p in os.listdir("/proc"):
    if p.isdigit():
        try:
            cmd = open(f"/proc/{p}/cmdline","rb").read().replace(b"\0",b" ").decode()
        except OSError: continue
        if sys.argv[1] in cmd and "sigint.py" not in cmd and cmd.startswith("python"):
            os.kill(int(p), signal.SIGINT); print("SIGINT ->", p, cmd)
