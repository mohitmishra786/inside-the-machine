"""Write every program output that chapter 1 prints.

Usage: python3 code/ch01/capture.py [OUT_DIR]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common")]
import capture
import elf
from capture import ARM, BUILD

ALL = "cp $B/gate $B/latch ."
PEEK = "peek-arm64.gdb" if ARM else "peek.gdb"
stored = next(s.value for s in elf.Elf.open(BUILD / "latch").symbols() if s.name == "stored")


def function(program, name):
    """One function with its symbol names, as objdump prints it."""
    return (f"objdump -d --no-show-raw-insn --disassemble={name} $B/{program} | "
            f"sed -n '/^[0-9a-f]* <{name}>/,/^$/p' | "
            "sed -E 's/\\t/  /g; s/ +(#|\\/\\/) /  \\1 /; s/ +$//' | grep .")


def peek(program):
    """Run peek.gdb without the messages that gdb prints about itself."""
    return [(None, ALL + f"; echo rose > guess.txt; cp $CH/{PEEK} peek.gdb"),
            (f"gdb -q -batch -x peek.gdb {program}", f"gdb -q -batch -x peek.gdb {program} 2>&1 | "
             "grep -v 'randomization\\|libthread_db\\|^\\[Inferior\\|^$'")]


STEPS = {
    "opening": [(None, ALL), ("echo rose | ./gate", None)],
    "file": [(None, ALL), ("file gate | tr , '\\n'", None)],
    "strings": [(None, ALL), ("strings gate | wc -l", None), ("strings gate | head -26", None)],
    "try": [(None, ALL + "; cp $CH/tryall.sh ."), ("sh tryall.sh gate", None)],
    "offset": [(None, ALL), ("strings -t x gate | grep tulip", None),
               ("readelf -SW gate | grep rodata | cut -c8-64", None)],
    "imports": [(None, ALL), ("nm -D --undefined-only gate", None)],
    "strace": [(None, ALL + "; echo rose > guess.txt"),
               ("strace -o log ./gate < guess.txt", None), ("tail -6 log", None),
               ("grep -c socket log", None), ("grep openat log | grep -o '\"/.*\"'", None)],
    "symbols": [(None, ALL), ("nm gate | grep ' T '", None)],
    "main": [("", function("gate", "main") + " | sed -n '/strcspn/,$p'")],
    "gate-accepts": [("", function("gate", "accepts"))],
    "early": [(None, ALL), ("gdb -q -batch -ex 'break *0x1240' -ex run latch", "echo rose | gdb -q -batch "
               "-ex 'break *0x1240' -ex run latch 2>&1 | grep -v randomization")],
    "peek": peek("gate"),
    "peek-latch": peek("latch"),
    "latch-strings": [(None, ALL + "; cp $CH/tryall.sh ."), ("strings latch | grep -A3 -B1 'password: '", None),
                      ("sh tryall.sh latch", None)],
    "latch-imports": [(None, ALL), ("nm -D --undefined-only latch | grep GLIBC", None)],
    "latch-accepts": [("", function("latch", "accepts"))],
    "latch-stored": [("", f"objdump -s --start-address={stored:#x} --stop-address={stored + 11:#x} "
                          "$B/latch | tail -2")],
    "decode": [(None, ALL + "; cp $CH/decode.py ."),
               (f"python3 decode.py latch {stored:#x} 11", f"python3 $CH/decode.py latch {stored:#x} 11"),
               ("echo marigold-72 | ./latch", None)],
    "wide": [(None, "gcc -std=c17 -O2 -o wide $CH/wide.c"),
             ("./wide tulip-4471", None), ("strings wide | grep -c tulip", None),
             ("strings -e l wide", None)],
    "pieces": [(None, "gcc -std=c17 -O2 -o pieces $CH/pieces.c"),
               ("./pieces tulip-4471-Xk", None), ("./pieces tulip-4471-xk", None),
               ("strings pieces | grep -i -e tul -e 44", None)],
    "pieces-peek": [(None, f"gcc -std=c17 -O2 -o pieces $CH/pieces.c; cp $CH/{PEEK} peek.gdb"),
                    ("sed -i 's/^run .*/run tulip/' peek.gdb", None),
                    ("gdb -q -batch -x peek.gdb pieces | grep strcmp:", "gdb -q -batch -x peek.gdb pieces 2>&1 | "
                     "grep strcmp:")],
    "pieces-code": [(None, "gcc -std=c17 -O2 -o pieces $CH/pieces.c"),
                    ("", "objdump -d --no-show-raw-insn --disassemble=accepts pieces | "
                         "sed -n '/<accepts>:/,/^$/p' | sed -E 's/\\t/  /g; s/ +(#|\\/\\/) /  \\1 /' | grep .")],
}

capture.main(__file__, STEPS)
