"""Run sentry under gdb, with a breakpoint in toll, and nothing hidden.

Usage: gdb -q -batch -x watched.py --args ./sentry [CHECK]

TOLL is the address of toll as objdump prints it. KIND=hard asks for a
breakpoint that does not change the code. PAUSE is an address where we stop
for 0.6 seconds, as somebody does who reads the screen. CALM=1 loads calm.so.
"""
import os
import struct
import time

import gdb


def quiet(command):
    return gdb.execute(command, to_string=True)


quiet("set pagination off")
quiet("set disable-randomization off")
if "CALM" in os.environ:
    quiet("set environment LD_PRELOAD ./calm.so")
quiet("starti")
with open(gdb.current_progspace().filename, "rb") as f:
    entry = struct.unpack("<Q", f.read(32)[24:])[0]
line = next(s for s in quiet("info auxv").splitlines() if "AT_ENTRY" in s)
base = int(line.split()[-1], 16) - entry

# ANCHOR: watched
if "PAUSE" in os.environ:
    quiet(f"tbreak *{base + int(os.environ['PAUSE'], 16):#x}")
    quiet("continue")
    time.sleep(0.6)
if "TOLL" in os.environ:
    kind = "hbreak" if os.environ.get("KIND") == "hard" else "break"
    quiet(f"{kind} *{base + int(os.environ['TOLL'], 16):#x}")
    quiet("continue")
    where = int(gdb.parse_and_eval("$pc")) - base
quiet("continue")
# ANCHOR_END: watched
if "TOLL" in os.environ:
    print(f"we stopped at {where:#x}")
