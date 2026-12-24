"""Tests for chapter 13. Run them with: make test-ch13"""
import os
import pathlib
import sys

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import elf
import signs
import testing
from testing import BUILD, ROOT, run

SENTRY, CALM = BUILD / "sentry.stripped", ROOT / "build/tools/calm.so"
TOLL = f"{next(s.value for s in elf.Elf.open(BUILD / 'sentry').symbols() if s.name == 'toll'):#x}"


def answers(p):
    """Which checks found something, or the whole output if it is odd."""
    found = {s.split()[0]: "somebody" in s for s in p.stdout.splitlines() if "quiet" in s or "somebody" in s}
    return found or p.stdout + p.stderr


def expect(p, **wanted):
    got = answers(p)
    return "" if got == wanted else str(got)


def under_strace(calm):
    extra = ["-E", f"LD_PRELOAD={CALM}"] if calm else []
    return expect(run("strace", "-o", "/dev/null", *extra, SENTRY),
                  status=not calm, time=False, sum=False, trace=not calm)


def under_gdb(kind, wanted):
    p = run("gdb", "-q", "-batch", "-x", CH / "watched.py", "--args", SENTRY, "sum",
            env={**os.environ, "TOLL": TOLL, "KIND": kind})
    return expect(p, sum=wanted) or ("" if f"we stopped at {TOLL}" in p.stdout else p.stdout + p.stderr)


def under_frida():
    p = run(sys.executable, CH / "hook.py", TOLL, SENTRY, "sum")
    return expect(p, sum=True) or ("" if "toll(5, ...) = 190" in p.stdout else p.stdout + p.stderr)


def marks():
    found = {name: signs.signs(BUILD / f"{name}.stripped") for name in ("sentry", "hermit")}
    wanted = {"sentry": ["reads its status", "calls ptrace", "reads its code"],
              "hermit": ["reads its status", "reads its code"]}
    return "" if found == wanted else str(found)


testing.main({"strace is seen": (under_strace, False), "strace with calm.so is not seen": (under_strace, True),
              "a normal breakpoint is seen": (under_gdb, "soft", True),
              "a hardware breakpoint is not seen": (under_gdb, "hard", False),
              "the jump of Frida is seen": (under_frida,), "marks in the programs": (marks,),
              **testing.labs(CH, {1: "py"})})
