"""Tests for chapter 4. Run them with: make test-ch04"""
import pathlib
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
ROOT = CH.parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import elf
import table
import testing
from testing import BUILD, VARIANTS, WARN, run


def jump_table():
    """Every case leads into apply, and case 7 goes where the default goes."""
    program, code = elf.Elf.open(BUILD / "shapes"), table.lines(BUILD / "shapes", "apply")
    starts = {int(a, 16) for a, _, _ in code}
    targets = [to for _, _, to in table.decode(program, code)]
    if len(targets) != 12 or not starts.issuperset(targets) or len(set(targets)) != 12:
        return f"targets {targets}"
    at = next(i for i, c in enumerate(code) if c[1] in ("ja", "b.hi", "b.ls"))
    # b.ls jumps to the table, so the default is the instruction behind it.
    default = code[at + 1][0] if code[at][1] == "b.ls" else code[at][2].split()[0]
    return "" if targets[7] == int(default, 16) else "case 7 is not the default"


def bounds(variant):
    """Both functions agree inside the table. Only the wrong one leaves it."""
    with tempfile.TemporaryDirectory() as d:
        program = pathlib.Path(d, "bounds")
        built = run(*VARIANTS[variant], *WARN, "-o", program, CH / "bounds.c")
        if built.returncode:
            return built.stderr
        ok = run(program, 2).stdout == "first(2) = 116, second(2) = 116\n"
        bad = run(program, -4)
        if variant == "sanitizers":
            return "" if ok and "index -4 out of bounds" in bad.stderr else bad.stderr
        return "" if ok and bad.stdout == "first(-4) = 107, second(-4) = 0\n" else bad.stdout


testing.main({"jump table of apply": (jump_table,),
              **{f"bounds, {v}": (bounds, v) for v in VARIANTS},
              **testing.labs(CH, {1: "txt", 2: "c"})})
