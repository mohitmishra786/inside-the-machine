"""Tests for chapter 7. Run them with: make test-ch07"""
import pathlib
import sys

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import classes
import elf
import fields
import testing
from testing import BUILD

FACTS = testing.build.spec_of("roster")["facts"]


def entry_fields():
    """Every field that visit and best use has the offset and size of the source."""
    known = {tuple(v) for v in FACTS["entry"].values()}
    first, size = FACTS["entry"]["scores"]
    found = {(u.offset, u.size) for u in fields.collect(BUILD / "roster", ["visit", "best"])}
    scores = {(at, n) for at, n in found if first <= at and at + n <= first + size}
    if not found <= known | scores:
        return f"unknown fields {sorted(found - known - scores)}"
    missed = {(20, 2), (22, 1), (40, 8)} - found
    return "" if scores and not missed else f"missed {sorted(missed)}"


def class_tree():
    program = elf.Elf.open(BUILD / "aviary.stripped")
    found = list(classes.classes(program))
    names = {info: name.lstrip("0123456789") for info, name, *_ in found}
    tree = {names[info]: names.get(base, "") for info, _, base, *_ in found}
    wanted = testing.build.spec_of("aviary")["facts"]["classes"]
    return "" if tree == wanted else f"found {tree}"


def allocations():
    """The logger must see an entry of 48 bytes for each of two guests."""
    p = testing.run("env", f"LD_PRELOAD={testing.ROOT / 'build/tools/allocs.so'}", BUILD / "roster",
                    input="ada 1 2\nbob 3 4\n")
    n = sum("calloc    1 * 48" in s for s in p.stderr.splitlines())
    return "" if n == 2 and p.returncode == 0 else p.stdout + p.stderr


testing.main({"fields of struct entry": (entry_fields,), "classes of aviary": (class_tree,),
              "allocations of roster": (allocations,),
              **testing.labs(CH, {1: "h", 2: "txt"})})
