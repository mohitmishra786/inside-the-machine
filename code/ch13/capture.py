"""Write every program output that chapter 13 prints.

Usage: python3 code/ch13/capture.py [OUT_DIR]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common")]
import capture
import binview
import elf
from capture import BUILD, NO_PADDING, listing

SYMBOLS = {s.name: s for s in elf.Elf.open(BUILD / "sentry").symbols()}
FILES = "cp $B/sentry.stripped sentry; cp $CH/*.py $ROOT/build/tools/calm.so ."
QUIET = " 2>&1 | grep -vE 'randomization|libthread_db|^\\[Inferior|^Program stopped|reakpoint 1, |^0x|^$'"
TOLL = f"{SYMBOLS['toll'].value:#x}"


def code(name, tail=""):
    s = SYMBOLS[name]
    return [("", listing("sentry.stripped", s.value, s.value + s.size) + NO_PADDING + tail)]


def pause():
    """An instruction between the two calls that read the clock."""
    s = SYMBOLS["check_time"]
    insns = [i for i in binview.disassemble(BUILD / "sentry")[0] if s.value <= i.addr < s.value + s.size]
    return next(b.addr for a, b in zip(insns, insns[1:]) if binview.is_call(a))


def shown(*commands):
    return [(None, FILES), *(c if isinstance(c, tuple) else (c, None) for c in commands)]


def gdb(variables, check):
    command = f"{variables} gdb -q -batch -x watched.py --args sentry {check}"
    return command, command.replace("args sentry", "args ./sentry") + QUIET


STEPS = {
    "opening": shown("./sentry", "strace -o log ./sentry"),
    "trace-code": code("check_trace"),
    "strace": shown("strace -a 1 -e ptrace,openat ./sentry 2>&1 | grep -E 'ptrace|status'"),
    "calm": shown("strace -o log -E LD_PRELOAD=./calm.so ./sentry"),
    "pause": shown(gdb(f"PAUSE={pause():#x}", "time"), gdb(f"CALM=1 PAUSE={pause():#x}", "time")),
    "soft": shown(gdb(f"TOLL={TOLL}", "sum")),
    "hard": shown(gdb(f"TOLL={TOLL} KIND=hard", "sum")),
    "bytes": shown((f"xxd -s {TOLL} -l 8 -g 1 sentry", None),
                   (f"TOLL={TOLL} gdb -q -batch -x state.py --args sentry", f"TOLL={TOLL} gdb -q -batch -x state.py --args ./sentry 2>&1 | grep -E '^(gdb|in) '")),
    "frida": shown((f"python3 hook.py {TOLL} sentry sum", f"python3 hook.py {TOLL} ./sentry sum")),
    "signs": shown(("python3 signs.py sentry", "python3 $CH/signs.py sentry")),
    "signs-all": shown("ls /usr/bin | wc -l", ("python3 signs.py /usr/bin/*", "python3 $CH/signs.py /usr/bin/*")),
    "hermit": [("", "for n in 1 77; do $B/hermit.stripped $n; done")],
    "answers": [("", "nm $B/hermit | grep whisper")],
}

capture.main(__file__, STEPS)
