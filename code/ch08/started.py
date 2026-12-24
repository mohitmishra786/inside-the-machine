"""Commands for gdb that take addresses as objdump prints them.

Load it with: gdb -q -batch -x started.py -x YOUR_SCRIPT --args PROGRAM ...
It starts the program, stops before its first instruction and defines base.
The variable INPUT can hold a redirection such as "< orders.txt".
"""
import os
import struct

import gdb

gdb.execute("set pagination off")
gdb.execute("starti " + os.environ.get("INPUT", ""), to_string=True)
with open(gdb.current_progspace().filename, "rb") as f:
    entry = struct.unpack("<Q", f.read(32)[24:])[0]
auxv = gdb.execute("info auxv", to_string=True)
line = next(s for s in auxv.splitlines() if "AT_ENTRY" in s)
base = int(line.split()[-1], 16) - entry
x86 = gdb.selected_frame().architecture().name().startswith("i386")


def reg(name):
    return int(gdb.parse_and_eval("$" + name)) & (1 << 64) - 1


def arg(n):
    """Argument n of the function that starts here, counted from 0."""
    return reg((["rdi", "rsi", "rdx", "rcx", "r8", "r9"] if x86 else
                [f"x{i}" for i in range(8)])[n])


def result():
    return reg("rax" if x86 else "x0")


def number(value):
    """The low 32 bits as a signed int."""
    value &= 0xffffffff
    return value - (value >> 31 << 32)


def memory(address, size=4):
    return int.from_bytes(bytes(gdb.selected_inferior().read_memory(address, size)), "little")


def text(address):
    return gdb.Value(address).cast(gdb.lookup_type("char").pointer()).string()
