"""Tests for chapter 6. Run them with: make test-ch06"""
import pathlib
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import compare
import elf
import ghidra
import testing
from testing import BUILD, MACHINE, WARN, run


def notes():
    """With the notes applied, main has a loop, an end, and the right calls."""
    at = {s.name: s.value for s in elf.Elf.open(BUILD / "tariff").symbols()}
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d)
        ghidra.analyze(BUILD / "tariff.stripped", out, CH / "types.h",
                       CH / f"notes.{MACHINE.partition('-')[0]}.txt")
        text = ghidra.function(out, at["main"])
        total = ghidra.function(out, at["total"])
    if "__libc_start_main" in text or "total(" not in text or "give_up(" not in text:
        return text
    return "" if "->cents" in total and "->next" in total else total


def rebuilt():
    with tempfile.TemporaryDirectory() as d:
        ours = pathlib.Path(d, "ours.so")
        p = run("gcc", *WARN, "-O2", "-shared", "-fPIC", "-o", ours, CH / "rebuilt.c")
        if p.returncode:
            return p.stderr
        return str(list(compare.differences(BUILD / "tariff.so", ours))[:5]).strip("[]")


def division():
    with tempfile.TemporaryDirectory() as d:
        program = pathlib.Path(d, "division")
        p = run("gcc", *WARN, "-O2", "-o", program, CH / "division.c")
        out = run(program).stdout
    return "" if out.count(": 0 of ") == 2 else p.stderr + out


testing.main({"notes make main readable": (notes,), "rebuilt functions": (rebuilt,),
              "constants for division": (division,), **testing.labs(CH, {1: "c"})})
