"""Let a packed program unpack itself and save it from memory.

Usage: gdb -q -batch -x dump.py --args PACKED ...

Writes the memory to the file named by OUT, or to "memory". With WHEN=start
it saves the memory before the first instruction, which is too early.
"""
import os
import sys

import gdb

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import segments


def quiet(command):
    return gdb.execute(command, to_string=True)


quiet("set pagination off")
quiet("set disable-randomization off")
quiet("starti > /dev/null")
with open(gdb.current_progspace().filename, "rb") as f:
    first = next(s for s in segments.segments(f.read()) if s.type == segments.LOAD)
low, high = first.address, first.address + first.in_memory


# ANCHOR: follow
def inside():
    return low <= int(gdb.parse_and_eval("$pc")) < high


def follow():
    """Stop at the first instruction of the program that was packed."""
    quiet("catch syscall")
    stops = 0
    while not inside():
        quiet("continue")
        stops += 1
    quiet("starti > /dev/null")
    for _ in range(stops - 1):
        quiet("continue")
    while not inside():
        quiet("stepi")
    print(f"original entry point {int(gdb.parse_and_eval('$pc')):#x}")
# ANCHOR_END: follow


if os.environ.get("WHEN") != "start":
    follow()
memory = bytes(gdb.selected_inferior().read_memory(low, high - low))
with open(os.environ.get("OUT", "memory"), "wb") as f:
    f.write(memory)
print(f"saved {len(memory)} bytes from {low:#x}, {len(memory) - memory.count(0)} are not zero")
quiet("kill")
