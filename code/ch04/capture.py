"""Write every program output that chapter 4 prints.

Usage: python3 code/ch04/capture.py [OUT_DIR]
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import capture
import elf
from capture import ARM, BUILD, NO_PADDING

SYMBOLS = {s.name: s for s in elf.Elf.open(BUILD / "shapes").symbols()}


def function(path, name, more=""):
    """The listing of one function, with symbol names and without comments."""
    return [("", f"objdump -d --no-show-raw-insn --disassemble={name} {path} {more} | "
                 f"sed -n '/^[0-9a-f]* <{name}>/,/^$/p' | sed 1d | "
                 "sed -E 's/\\t/  /g; s/ *\\/\\/ .*//; s/ +$//' | grep ." + NO_PADDING)]


def both(name):
    """The same function at -O0 and at -O2."""
    return {f"{name}-0": function("$B/shapes0", name), f"{name}-2": function("$B/shapes", name)}


TOOLS = "cp $B/shapes $ROOT/build/tools/bounds $ROOT/build/tools/calls.o $CH/table.py ."
OPENING = SYMBOLS["worth"]

STEPS = {
    "opening": [("", capture.listing("shapes.stripped", OPENING.value, OPENING.value + OPENING.size)
                 + NO_PADDING)],
    **both("clamp"), **both("refill"), **both("count"), **both("worth"), "count_of": function("$B/shapes", "count_of"),
    "clamp-intel": function("$B/shapes", "clamp", "" if ARM else "-M intel"),
    "price": function("$B/shapes", "price"),
    "price-table": [("", "objdump -d --no-show-raw-insn --disassemble=price $B/shapes | grep -E 'CSWTCH|adrp|add '"),
                    ("", "nm -S $B/shapes | grep CSWTCH")],
    "apply": function("$B/shapes", "apply"),
    "apply-head": [("", function("$B/shapes", "apply")[0][1] + f" | head -{10 if ARM else 13}")],
    "apply-table": [("", "PYTHONPATH=$ROOT/code/common python3 $CH/table.py $B/shapes apply")],
    "twice": function("$B/shapes", "twice"),
    "call-mixed": function("$ROOT/build/tools/calls.o", "call_mixed"),
    "call-printf": function("$ROOT/build/tools/calls.o", "call_printf"),
    "make-pair": function("$ROOT/build/tools/calls.o", "make_pair"),
    "sizes": [(None, "cp $B/shapes $B/shapes0 ."), ("", "printf '%-10s%6s%6s\\n' function -O0 -O2; for f in clamp refill count price apply worth count_of twice; do "
               "printf '%-10s' $f; for p in shapes0 shapes; do objdump -d --no-show-raw-insn --disassemble=$f $p | "
               "sed -n \"/<$f>:/,/^$/p\" | sed 1d | sed 's/\t/  /g' | grep -E '^ '" + NO_PADDING + " | wc -l | xargs printf '%6d'; done; echo; done")],
    "bounds": [(None, TOOLS), ("./bounds 2", None), ("./bounds -4", None)],
    "bounds-first": function("$ROOT/build/tools/bounds", "first"),
    "bounds-second": function("$ROOT/build/tools/bounds", "second"),
    "shifted": [("", f"objdump -d --no-show-raw-insn --start-address={SYMBOLS['refill'].value + 1:#x} "
                     f"--stop-address={SYMBOLS['refill'].value + SYMBOLS['refill'].size:#x} $B/shapes | "
                     "grep -E '^ +[0-9a-f]+:' | head -4 | sed -E 's/\\t/  /g; s/ +$//'")],
    "riddle": function("$B/riddle", "riddle"),
}

capture.main(__file__, STEPS)
