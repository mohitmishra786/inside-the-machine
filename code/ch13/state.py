"""Show what a breakpoint of gdb really writes into the program.

Usage: gdb -q -batch -x state.py --args ./sentry

TOLL is the address of toll as objdump prints it. gdb hides its breakpoints
when we ask it for memory, so we read /proc/PID/mem instead.
"""
import os
import struct

import gdb


def quiet(command):
    return gdb.execute(command, to_string=True)


quiet("set disable-randomization off")
quiet("starti")
with open(gdb.current_progspace().filename, "rb") as f:
    entry = struct.unpack("<Q", f.read(32)[24:])[0]
line = next(s for s in quiet("info auxv").splitlines() if "AT_ENTRY" in s)
toll = int(line.split()[-1], 16) - entry + int(os.environ["TOLL"], 16)
# ANCHOR: state
quiet("set breakpoint always-inserted on")
quiet(f"break *{toll:#x}")
seen = bytes(gdb.selected_inferior().read_memory(toll, 8))
with open(f"/proc/{gdb.selected_inferior().pid}/mem", "rb") as f:
    f.seek(toll)
    real = f.read(8)
# ANCHOR_END: state
print("gdb says ", seen.hex(" "))
print("in memory", real.hex(" "))
quiet("kill")
