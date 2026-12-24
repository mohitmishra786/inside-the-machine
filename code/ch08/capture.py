"""Write every program output that chapter 8 prints.

Usage: python3 code/ch08/capture.py [OUT_DIR]
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import capture
import elf
from capture import ARM, BUILD, NO_PADDING, listing

SYMBOLS = {s.name: s for s in elf.Elf.open(BUILD / "kiosk").symbols()}
FILES = "cp $B/kiosk.stripped kiosk; cp $ROOT/build/tools/peek $CH/orders.txt $CH/*.py $CH/hook.js ."
CHARGE = f"{SYMBOLS['charge'].value:#x}"
# In the array of shows the opera comes first, and its price is at offset 12.
PRICE = f"{SYMBOLS['shows'].value + 12:#x}"
GDB = "gdb -q -batch -x started.py -x"
# What gdb says about itself, and addresses that change with each run.
QUIET = (" 2>&1 | grep -vE 'randomization|libthread_db|^\\[Inferior|^Program stopped|^0x|^$'")


def code(name):
    s = SYMBOLS[name]
    return [("", listing("kiosk.stripped", s.value, s.value + s.size) + NO_PADDING)]


def shown(*commands):
    """Each command is a text, or a pair of what the page shows and what runs."""
    return [(None, FILES), *(c if isinstance(c, tuple) else (c, None) for c in commands)]


def gdb(script, variable, value):
    command = f"{variable}={value} {GDB} {script} kiosk"
    return (command, f"INPUT='< orders.txt > /dev/null' {command}{QUIET}")


def errors(command, program=None):
    """Only what the tool prints, without the output of kiosk."""
    return (command, f"{program or command} 2>&1 >/dev/null")


main = SYMBOLS["main"]
CALLS = " | grep -B6 -A1 'blr '" if ARM else " | grep -B6 -A1 'call  *\\*'"
TRACE = f"python3 trace.py {CHARGE}"
# Two starts of Frida at the same moment can disturb each other.
ONE = "flock /tmp/frida.lock"

STEPS = {
    "opening": shown("./kiosk < orders.txt"),
    "charge": code("charge"), "busy": code("busy"), "quiet": code("quiet"),
    "main-call": [("", listing("kiosk.stripped", main.value, main.value + main.size) + NO_PADDING + CALLS)],
    "peek": shown(errors(f"./peek {CHARGE} ./kiosk < orders.txt")),
    "calls": shown(gdb("calls.py", "CHARGE", CHARGE)),
    "watch": shown(gdb("watch.py", "FIELD", PRICE)),
    "strace": shown("strace -s 16 -o log -e openat,read,write ./kiosk < orders.txt > bill",
                    "grep -vE 'CLOEXEC|ELF' log | fold -sw 70"),
    "config": shown("strings kiosk | grep -E 'cfg|card'", "echo 'card 50' > kiosk.cfg", "./kiosk < orders.txt | head -2"),
    "ltrace": shown((lambda c: (f"{c} | head -8", f"{c} 2>&1 >/dev/null | head -8"))(
        "ltrace -e snprintf+fopen+strcmp ./kiosk < orders.txt")),
    "frida": shown(errors(f"{TRACE} 0 kiosk < orders.txt", f"{ONE} {TRACE} 0 ./kiosk < orders.txt")),
    "frida-change": shown((f"{TRACE} 100 kiosk < orders.txt | head -4", f"{ONE} {TRACE} 100 ./kiosk < orders.txt 2>/dev/null | head -4")),
    "answers": [("", "nm $B/harbour | grep -E ' (berth|rain|dredge|leak|port)$'"),
                ("", "for n in 8 12 36; do echo $n $($B/harbour.log $n 2>&1 | grep -oE 'water [0-9]+ (rain|dredge|leak)' | head -3); done")],
}

capture.main(__file__, STEPS)
