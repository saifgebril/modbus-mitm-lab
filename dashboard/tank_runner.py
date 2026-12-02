"""Run Lane C's tank_sim.py unmodified as a headless physics engine.

tank_sim.py is written for a desktop matplotlib window. Here we swap its
animation driver for a plain 1-second loop so the same update() logic runs
inside the dashboard container, and print one line per tick for the log box.
"""
import os
import sys
import time

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

sys.path.insert(0, os.environ.get("TANK_SIM_DIR", "/ali"))
import tank_sim  # noqa: E402

tank_sim.PLC_HOST = os.environ.get("PLC_HOST", "host.docker.internal")
tank_sim.PLC_PORT = int(os.environ.get("PLC_PORT", "5020"))

_driver: dict = {}


class _HeadlessAnimation:
    def __init__(self, fig, func, interval, **_kw):
        _driver["func"] = func
        _driver["interval"] = interval / 1000


def _run_forever() -> None:
    line = plt.gcf().axes[0].lines[0]
    frame = 0
    while True:
        started = time.time()
        frame += 1
        _driver["func"](frame)
        print(f"tick={frame} level={line.get_ydata()[-1]}", flush=True)
        time.sleep(max(0.0, _driver["interval"] - (time.time() - started)))


tank_sim.FuncAnimation = _HeadlessAnimation
tank_sim.plt.show = _run_forever

if __name__ == "__main__":
    tank_sim.main()
    sys.exit(1)  # main() only returns if the PLC connection failed
