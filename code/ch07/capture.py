"""Write every program output that chapter 7 prints.

Usage: python3 code/ch07/capture.py [OUT_DIR]
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import capture
import elf
from capture import ARM, BUILD, NO_PADDING, listing

ROSTER = {s.name: s for s in elf.Elf.open(BUILD / "roster").symbols()}
AVIARY = {s.name: s for s in elf.Elf.open(BUILD / "aviary").symbols()}
GUESTS = "printf 'ada 7 60\\ngrace 3 20\\nada 9 50\\n' > guests.txt"
FILES = ("cp $B/roster.stripped roster; cp $B/aviary.stripped aviary; cp $B/atlas.stripped atlas; "
         "cp $ROOT/build/tools/allocs.so $CH/*.py $CH/object.gdb .;"
         f"cp $ROOT/code/common/elf.py .; {GUESTS}")


def code(name, program="roster"):
    s = (ROSTER if program == "roster" else AVIARY)[name]
    return [("", listing(f"{program}.stripped", s.value, s.value + s.size) + NO_PADDING)]


def at(name):
    return f"{ROSTER[name].value:#x}"


def shown(*commands):
    return [(None, FILES), *((c, None) for c in commands)]


report = next(s for n, s in AVIARY.items() if "report" in n and s.type == elf.FUNC)
table = AVIARY["_ZTV4Bird"].value
BIRD = "|".join(f"{table + 16 + 8 * i:x}" for i in range(4))
entry = elf.Elf.open(BUILD / "aviary").entry
OBJECT = f"gdb -q -batch -ex 'set $entry={entry:#x}' -ex 'set $at={report.value:#x}' -ex 'set $words=6' -x object.gdb aviary"

STEPS = {
    "opening": shown("./roster < guests.txt"),
    "visit": code("visit"), "best": code("best"), "find": code("find"), "hash": code("hash_of"),
    "add": code("add"),
    "find-loop": [("", code("find")[0][1] + (" | grep -A20 -B1 'udiv' | head -20" if ARM else " | grep -A17 -B2 'divl'"))],
    "fields-visit": shown(f"python3 fields.py roster {at('visit')}"),
    "fields-all": shown(f"python3 fields.py roster {at('visit')} {at('best')}"),
    "fields-table": shown(f"python3 fields.py roster {at('find')} {at('add')}"),
    "allocs": shown("LD_PRELOAD=./allocs.so ./roster < guests.txt 2>&1 | grep '\\*'"),
    "allocs-atlas": shown("LD_PRELOAD=./allocs.so ./atlas 2>&1 | grep '\\*'"),
    "classes": shown("python3 classes.py aviary"),
    "names": shown("strings aviary | grep -E '^[0-9]+[A-Z]'"),
    "bird": shown(f"objdump -R aviary | grep -E '{BIRD}'"),
    "report": [("", listing("aviary.stripped", report.value, report.value + report.size) + NO_PADDING)],
    "object": [(None, FILES), ("", OBJECT + " 2>&1 | grep '^+'")],
    "answers": [("", "nm -C $B/orchard | grep -E 'vtable|fruit|plant'"),
                ("", "for f in set settle depth show grow; do echo \"$f\"; python3 $CH/fields.py $B/atlas $f; done")],
}

capture.main(__file__, STEPS)
