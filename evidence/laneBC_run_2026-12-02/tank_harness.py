"""Run Ali's tank_sim.py UNMODIFIED, headless: drive its update() once per second,
log every tick, save PNG snapshots. Usage: python tank_harness.py TOTAL SNAP1,SNAP2,..."""
import sys, time, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
sys.path.insert(0, "/ali")
import tank_sim

tank_sim.PLC_HOST = os.environ.get("PLC_HOST", "host.docker.internal")
tank_sim.PLC_PORT = int(os.environ.get("PLC_PORT", "5020"))
TOTAL = int(sys.argv[1]); SNAPS = {int(x) for x in sys.argv[2].split(",")}
holder = {}

class FakeAnim:
    def __init__(self, fig, func, interval, **kw):
        holder["func"] = func

def fake_show():
    fig = plt.gcf(); ax = fig.axes[0]
    for i in range(1, TOTAL + 1):
        t0 = time.time()
        holder["func"](i)
        ys = ax.lines[0].get_ydata()
        print(f"tick={len(ys)-1} t={time.strftime('%H:%M:%S')} level={ys[-1]} title={ax.get_title()!r}", flush=True)
        if i in SNAPS:
            fig.savefig(f"/out/tank_tick{i:03d}.png", dpi=110)
        time.sleep(max(0, tank_sim.TICK_MS / 1000 - (time.time() - t0)))

tank_sim.FuncAnimation = FakeAnim
tank_sim.plt.show = fake_show
tank_sim.main()
