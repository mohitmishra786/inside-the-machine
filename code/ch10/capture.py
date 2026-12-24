"""Write every program output that chapter 10 prints.

Usage: python3 code/ch10/capture.py [OUT_DIR]
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common"), str(HERE), str(HERE.parent / "ch05")]
import capture
import elf
import findstarts
import unflatten
from capture import ARM, BUILD, NO_PADDING, listing

FILES = ("cp $B/bakery $B/bakery.plain $B/bakery.lto .; cp $B/cloak.stripped cloak; "
         "cp $B/bakery.stripped .; cp $ROOT/build/tools/cloak.exe .")
OWN = " | grep -E ' (main|pieces|minutes|order|by_van|on_foot|rounded)$'"


def symbols(name):
    return {s.name: s for s in elf.Elf.open(BUILD / name).symbols()}


CLOAK, BAKERY = symbols("cloak"), symbols("bakery")


def shown(*commands):
    return [(None, FILES), *(c if isinstance(c, tuple) else (c, None) for c in commands)]


def code(program, table, name, tail=""):
    s = table[name]
    return [("", listing(program, s.value, s.value + s.size) + NO_PADDING + tail)]


def script(name, args):
    """A script of this chapter, shown without its path."""
    return f"python3 {name} {args}", f"python3 $CH/{name} {args}"


GRADE, VERDICT = CLOAK["grade"].value, CLOAK["verdict"].value
STATES = {s: block for s, block, _ in unflatten.Function(BUILD / "cloak.stripped", GRADE).graph()}
VIEW = findstarts.open_view(BUILD / "cloak.stripped")
JUMP = next(i.addr for i in VIEW[1] if i.addr >= VERDICT and re.match(r"j[^m]|b\.|cb|tb", i.op))


def block(state, count):
    return listing("cloak.stripped", STATES[state], GRADE + CLOAK["grade"].size, count)


STEPS = {
    "opening": shown("./cloak 777", "./cloak 778", "strings cloak | grep -c -E 'ticket|valid'"),
    "names": shown(*((f"nm -n {p}", f"nm -n {p}{OWN}") for p in ("bakery.plain", "bakery", "bakery.lto"))),
    "bakery": shown("./bakery 2 1"),
    "order": code("bakery.stripped", BAKERY, "order"),
    "tails": shown(script("tails.py", "bakery.stripped")),
    "reveal-code": code("cloak.stripped", CLOAK, "reveal"),
    "reveal": shown(script("reveal.py", "cloak")),
    "verdict": code("cloak.stripped", CLOAK, "verdict"),
    "never": [("", "gcc -O2 -o never $CH/never.c && ./never")],
    "patch-always": shown(script("patch.py", f"cloak {JUMP:#x} always copy"), "./copy 777"),
    "patch-never": shown(script("patch.py", f"cloak {JUMP:#x} never copy"), "./copy 777"),
    "loop": code("cloak.stripped", CLOAK, "grade", " | head -30"),
    "block-test": [("", block(0x91e7, 9))],
    "block-digit": [("", block(0x5d03, 9))],
    "graph": shown(script("unflatten.py", f"cloak {GRADE:#x}")),
    "maze": [(None, "cp $B/maze.stripped maze"), script("unflatten.py", f"maze {symbols('maze')['wander'].value:#x}")],
    "answers": [("", "nm $B/maze | grep wander"), ("", "nm $B/cloak | grep -E ' (reveal|verdict|grade|main)$'")],
}
if not ARM:
    STEPS["floss"] = shown(("floss -q --no static -- cloak.exe | grep .", "floss -q --no static -- cloak.exe 2>/dev/null | grep ."))

capture.main(__file__, STEPS)
