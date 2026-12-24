"""Tests for chapter 8. Run them with: make test-ch08"""
import os
import pathlib
import sys

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common")]
import elf
import testing
from testing import BUILD, ROOT

SYMBOLS = {s.name: s.value for s in elf.Elf.open(BUILD / "kiosk").symbols()}
ORDERS = (CH / "orders.txt").read_text()
# What the source computes: the discount of 5 percent and two rises of a tenth.
SUMS = [9000, 3420, 4500, 8550, 10000, 4950, 4000, 1500]


def gdb(script, variable, value, *options):
    env = {**os.environ, variable: f"{value:#x}", "INPUT": f"< {CH / 'orders.txt'}"}
    p = testing.run("gdb", "-q", "-batch", *options, "-x", CH / "started.py", "-x", CH / script,
                    BUILD / "kiosk.stripped", env=env)
    return p.stdout + p.stderr


def peek():
    p = testing.run(ROOT / "build/tools/peek", f"{SYMBOLS['charge']:x}", BUILD / "kiosk.stripped", input=ORDERS)
    stops = [s.replace(",", "").split()[-2:] for s in p.stderr.splitlines() if s.startswith("stop:")]
    wanted = [s.split()[1:] for s in ORDERS.splitlines()]
    return "" if stops == wanted and p.stdout.count("\n") == len(wanted) else p.stdout + p.stderr


def calls():
    out = gdb("calls.py", "CHARGE", SYMBOLS["charge"])
    got = [int(s.rpartition("= ")[2]) for s in out.splitlines() if s.startswith("charge(")]
    return "" if got == SUMS else out


def watch(hardware, *options):
    out = gdb("watch.py", "FIELD", SYMBOLS["shows"] + 12, *options)
    wanted = f"in hardware: {hardware}"
    return "" if wanted in out and "4500 -> 4950" in out and "4950 -> 5445" in out else out


def frida():
    p = testing.run(sys.executable, CH / "trace.py", f"{SYMBOLS['charge']:#x}", 0, BUILD / "kiosk.stripped",
                    input=ORDERS)
    got = [int(s.rpartition("= ")[2]) for s in p.stderr.splitlines() if s.startswith("charge(")]
    return "" if got == SUMS else p.stdout + p.stderr


testing.main({"peek stops at every call": (peek,), "gdb logs calls and results": (calls,),
              "watchpoint in hardware": (watch, True),
              "watchpoint by single steps": (watch, False, "-ex", "set can-use-hw-watchpoints 0"),
              "Frida logs calls and results": (frida,),
              **testing.labs(CH, {1: "py", 2: "txt"})})
