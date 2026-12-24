"""Write every program output that chapter 14 prints.

Usage: python3 code/ch14/capture.py [OUT_DIR]
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common")]
import capture
from capture import BUILD

BASE = 0x08008000
FILES = "cp $B/lamp.bin $B/lamp.update $CH/*.py $CH/*.sh ."


def symbols():
    out = subprocess.run(["arm-none-eabi-nm", "-S", BUILD / "lamp.elf"], capture_output=True, text=True).stdout
    rows = [s.split() for s in out.splitlines()]
    return {r[-1]: (int(r[0], 16) & ~1, int(r[1], 16)) for r in rows if len(r) == 4}


SYMBOLS = symbols()


def code(name, tail=""):
    at, size = SYMBOLS[name]
    return [("", f"$CH/dis.sh $B/lamp.bin {BASE:#x} {at:#x} {at + size:#x} | grep -E '^ +[0-9a-f]+:' | "
                 "sed -E 's/\\t@ /  @ /; s/ <[^>]*>//; s/\\t/  /g' | grep -v '  nop'" + tail)]


def shown(*commands):
    return [(None, FILES), *(c if isinstance(c, tuple) else (c, None) for c in commands)]


def follow():
    where = f"BLINK={SYMBOLS['blink'][0]:#x} RECEIVE={SYMBOLS['receive'][0]:#x}"
    command = f"{where} gdb-multiarch -q -batch -x follow.py"
    return command, command + " 2>&1 | grep -E '^(before|after|r0)'"


TALK = "python3 talk.py lamp.bin 0x8008000"

STEPS = {
    "opening": shown("file lamp.bin | fold -sw 70", "strings -n 8 lamp.bin", "ls -l lamp.bin | awk '{print $5}'",
                     ("objdump -d lamp.bin", "objdump -d lamp.bin 2>&1")),
    "head": shown("xxd -e -g 4 -l 32 lamp.bin"),
    "vectors": shown("python3 vectors.py lamp.bin"),
    "wrong": shown("python3 base.py lamp.bin 0x8008200"),
    "base": shown("python3 base.py lamp.bin"),
    "right": shown("python3 base.py lamp.bin 0x8008000 | tail -6"),
    "reset": code("reset", " | sed '/  bne/q'"),
    "reset-words": shown("xxd -e -g 4 -s 0x414 -l 12 lamp.bin"),
    "start": code("start_board", " | head -5"),
    "send": code("send"),
    "blink": code("blink"),
    "devices": shown("python3 devices.py lamp.bin"),
    "run": shown(f"{TALK} SOS HELLO '!'"),
    "pins": shown(f"{TALK} A '!' -- -d unimp -D log", "grep GPIOD log | grep -o 'offset.*value.*' | head -5"),
    "follow": shown(follow()),
    "update": shown("file lamp.update", "xxd -e -g 4 -l 32 lamp.update"),
    "parts": shown("python3 parts.py lamp.update"),
    "files": shown("python3 parts.py lamp.update 0x1000 510 part", "unsquashfs -q -n -d files part",
                   "find files -type f | sort", "cat files/settings.ini"),
    "answers": [("", "arm-none-eabi-nm -n $B/lamp.elf | grep -i ' [td] '"),
                ("", "python3 $CH/base.py $B/horn.bin"), ("", "python3 $CH/devices.py $B/horn.bin")],
}

capture.main(__file__, STEPS)
