import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation
from pymodbus.client import ModbusTcpClient

PLC_HOST = "127.0.0.1"
PLC_PORT = 5020
UNIT_ID = 1

HR_TANK_LEVEL = 0
HR_VALVE_CMD = 1
HR_PUMP_CMD = 2

INIT_LEVEL = 50
INFLOW = 8
DRAIN = 4
TANK_TOP = 100
TICK_MS = 1000  # ~1 second per tick


def main():
    client = ModbusTcpClient(PLC_HOST, port=PLC_PORT)
    if not client.connect():
        print(f"[tank] Failed to connect to PLC at {PLC_HOST}:{PLC_PORT}", flush=True)
        return

    state = {
        "level": INIT_LEVEL,
        "tick": 0,
        "times": [0],
        "levels": [INIT_LEVEL],
    }

    fig, ax = plt.subplots(figsize=(9, 5))
    (line,) = ax.plot(state["times"], state["levels"], color="tab:blue", linewidth=2, label="Tank Level")
    ax.axhline(TANK_TOP, color="red", linestyle="--", linewidth=1.5, label="Tank Top (100)")
    ax.set_xlabel("Time (s)")
    ax.set_ylabel("Tank Level")
    ax.set_ylim(0, 120)
    ax.set_xlim(0, 30)
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper left")
    ax.set_title(f"Water Tank Level: {INIT_LEVEL}")

    def update(_frame):
        rr = client.read_holding_registers(address=HR_VALVE_CMD, count=2, slave=UNIT_ID)
        if rr.isError():
            return (line,)

        valve = rr.registers[0]
        pump = rr.registers[1]

        level = state["level"]
        if valve:
            level += INFLOW
        level -= DRAIN
        level = max(0, level)

        state["level"] = level
        state["tick"] += 1
        state["times"].append(state["tick"])
        state["levels"].append(level)

        client.write_register(address=HR_TANK_LEVEL, value=int(level), slave=UNIT_ID)

        line.set_data(state["times"], state["levels"])
        ax.set_xlim(0, max(30, state["tick"] + 5))
        ax.set_ylim(0, max(120, max(state["levels"]) + 15))

        if level > TANK_TOP:
            ax.set_title(f"Water Tank Level: {int(level)} — OVERFLOW!", color="red", fontweight="bold")
        else:
            ax.set_title(f"Water Tank Level: {int(level)}", color="black", fontweight="normal")

        return (line,)

    try:
        anim = FuncAnimation(fig, update, interval=TICK_MS, cache_frame_data=False)
        plt.tight_layout()
        plt.show()
    finally:
        client.close()


if __name__ == "__main__":
    main()
