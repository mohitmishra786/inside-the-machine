"""Tests for chapter 1. Run them with: make test-ch01"""
import pathlib
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import decode
import elf
import scan
import testing
from testing import BUILD, VARIANTS, WARN, run


def small_program(name, variant, good, bad):
    with tempfile.TemporaryDirectory() as d:
        program = pathlib.Path(d, name)
        built = run(*VARIANTS[variant], *WARN, "-o", program, CH / f"{name}.c")
        if built.returncode:
            return built.stderr
        got = [run(program, word).stdout for word in (good, bad, "")]
    return "" if got == ["open\n", "closed\n", "closed\n"] else f"got {got}"


def same_as_strings(name):
    data = (BUILD / name).read_bytes()
    ours = [t for _, t in scan.scan(data)]
    theirs = run("strings", "-a", BUILD / name).stdout.splitlines()
    return "" if ours == theirs else f"differs: {set(ours) ^ set(theirs)}"


def decodes():
    program = elf.Elf.open(BUILD / "latch")
    s = next(s for s in program.symbols() if s.name == "stored")
    got = decode.decode(program.read(s.value, s.size))
    return "" if got == "marigold-72" else f"got {got!r}"


jobs = {"decode latch": (decodes,)}
for v in VARIANTS:
    jobs[f"wide, {v}"] = (small_program, "wide", v, "tulip-4471", "tulip-447")
    jobs[f"pieces, {v}"] = (small_program, "pieces", v, "tulip-4471-Xk", "tulip-4471-xk")
for n in ("gate", "latch", "locker", "turnstile"):
    jobs[f"scan agrees with strings on {n}"] = (same_as_strings, n)
testing.main({**jobs, **testing.labs(CH, {1: "txt", 2: "txt", 3: "py"})})
