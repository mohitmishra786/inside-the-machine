"""Write every program output that chapter 15 prints.

Usage: python3 code/ch15/capture.py [OUT_DIR]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common")]
import binview
import capture
import elf
from capture import BUILD, NO_PADDING, listing

SYMBOLS = {s.name: s for s in elf.Elf.open(BUILD / "vault").symbols()}
START, SIZE = SYMBOLS["scramble"].value, SYMBOLS["scramble"].size
OPENS = SYMBOLS["opens"]
CHARM = next(s for s in elf.Elf.open(BUILD / "thicket").symbols() if s.name == "charm")
END = CHARM.value + CHARM.size
# Where charm tests the next character. The first jump goes there.
LOOP = next(binview.target(i) for i in binview.disassemble(BUILD / "thicket.stripped")[0]
            if i.addr > CHARM.value and i.op in ("jmp", "b"))
FILES = (None, "cp $B/vault.stripped $B/thicket.stripped .")


def shown(*commands):
    """Commands as the reader types them. The scripts run from code/ch15."""
    return [FILES, *((c, c.replace("python3 ", "python3 $CH/")) for c in commands)]


def quiet(command):
    """Leave out the charm, which paths.py writes to standard error."""
    return [FILES, (command, command.replace("python3 ", "python3 $CH/") + " 2>/dev/null")]


STEPS = {
    "opening": shown("./vault.stripped sesame",
                     "strings vault.stripped | grep -E 'vault|CODE'"),
    "scramble": [("", listing("vault.stripped", START, START + SIZE) + NO_PADDING)],
    "opens": [("", listing("vault.stripped", OPENS.value, OPENS.value + OPENS.size) + NO_PADDING + " | sed '/  ret/q'")],
    "emulate": shown(f"python3 emulate.py vault.stripped {START:#x} {SIZE} 0x3b"),
    "stops": [FILES, (f"python3 emulate.py vault.stripped {OPENS.value:#x} {OPENS.size} 0x3b 2>&1 | tail -1",
                      f"python3 $CH/emulate.py vault.stripped {OPENS.value:#x} {OPENS.size} 0x3b 2>&1 | tail -1 | fold -sw 70")],
    "prove": shown(f"python3 prove.py vault.stripped {START:#x}"),
    "solve": shown("python3 solve.py vault.stripped 8 opens"),
    "charm": [("", listing("thicket.stripped", CHARM.value, END) + NO_PADDING)],
    "paths": quiet("python3 paths.py thicket.stripped"),
    "joined": quiet(f"python3 paths.py thicket.stripped {LOOP:#x}"),
}

capture.main(__file__, STEPS)
