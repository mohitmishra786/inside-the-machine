"""Tests for chapter 15. Run them with: make test-ch15"""
import pathlib
import random
import subprocess
import sys

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import binview
import elf
import emulate
import prove
import solve
import testing
from testing import BUILD


def scramble(x):
    """The same formula as scramble.c, in plain Python."""
    x ^= x >> 7
    x = (x * 0x9e3779b1) & 0xffffffff
    x ^= x >> 11
    return x & 0xffffffff


def symbol(name):
    s = next(s for s in elf.Elf.open(BUILD / "vault").symbols() if s.name == name)
    return s.value, s.size


def loop_start():
    """Where charm tests the next character. The first jump goes there."""
    charm = next(s for s in elf.Elf.open(BUILD / "thicket").symbols() if s.name == "charm")
    insns, _ = binview.disassemble(BUILD / "thicket.stripped")
    return next(binview.target(i) for i in insns
                if i.addr > charm.value and i.op in ("jmp", "b"))


def emulated():
    """Unicorn runs scramble out of the binary and gets the right answer."""
    addr, size = symbol("scramble")
    program = elf.Elf.open(BUILD / "vault.stripped")
    code = program.read(addr, size)
    random.seed(15)
    for value in [0, 1, 0x3b, 0xffffffff, *(random.randrange(1 << 32) for _ in range(200))]:
        if emulate.call(code, program.machine, value) != scramble(value):
            return f"scramble({value:#x}) differs"
    return ""


def proven():
    """angr proves the binary's scramble equal to the formula."""
    addr, _ = symbol("scramble")
    return "" if prove.prove(BUILD / "vault.stripped", addr) is None else "they were found to differ"


def solved():
    """Every code that angr finds really opens the vault."""
    codes = solve.solve(BUILD / "vault.stripped", 8, b"opens")
    if b"zephyr-9" not in codes:
        return f"found only {codes}"
    for code in codes:
        said = testing.run(BUILD / "vault", code.decode()).stdout
        if said != "the vault opens\n":
            return f"{code}: {said}"
    return ""


def search(*where):
    """The number of states at the end, and the charm must open thicket."""
    p = testing.run(sys.executable, CH / "paths.py", BUILD / "thicket.stripped", *where, timeout=400)
    charm = p.stderr.removesuffix("\n")
    said = testing.run(BUILD / "thicket", charm).stdout
    if said != "the charm holds\n":
        raise ValueError(f"{charm!r} does not open thicket: {p.stdout}")
    return int(p.stdout.split()[0])


def plain():
    """Without help there is one state for each path."""
    ended = search()
    return "" if ended == 256 else f"{ended} states"


def joined():
    """With one place to join them there are few."""
    ended = search(f"{loop_start():#x}")
    return "" if ended <= 4 else f"{ended} states"


testing.main({"Unicorn runs one function": (emulated,), "angr proves it equal": (proven,),
              "angr opens the vault": (solved,), "256 paths without help": (plain,),
              "joining the states helps": (joined,),
              **testing.labs(CH, {1: "py"})})
