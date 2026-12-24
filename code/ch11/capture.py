"""Write every program output that chapter 11 prints.

Usage: python3 code/ch11/capture.py [OUT_DIR]
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common"), str(HERE)]
import capture
import elf
from capture import ARM, BUILD, NO_PADDING, listing

FILES = "cp $B/ferry.stripped ferry; cp $B/ledger.stripped ledger; gcc -O2 -o ehlist $ROOT/code/ch05/ehlist.c"


def symbols(name):
    return {s.name: s for s in elf.Elf.open(BUILD / name).symbols() if s.type == elf.FUNC}


GO, RUST = symbols("ferry"), symbols("ledger")


def shown(*commands):
    return [(None, FILES), *(c if isinstance(c, tuple) else (c, None) for c in commands)]


def script(name, args, tail=""):
    return f"python3 {name} {args}{tail}", f"python3 $CH/{name} {args}{tail}"


def code(program, table, pattern, tail=""):
    s = next(s for n, s in table.items() if re.search(pattern, n))
    return [("", listing(program, s.value, s.value + s.size) + NO_PADDING + tail)]


def nm(program, pattern):
    return f"nm {program} | grep {pattern}", f"nm $B/{program} | grep {pattern}"



def calls(program, table, pattern, called, around, zero="", tail=""):
    """The lines around the call of one function to another."""
    target = next(s.value for n, s in table.items() if re.search(called, n))
    return code(program, table, pattern, f" | grep {around} '{'bl' if ARM else 'call'}  *{zero}{target:x}'{tail}")


STEPS = {
    "opening": shown("./ferry 5 4 9 3 2", "ls -l ferry | awk '{print $5, $9}'", "nm ferry"),
    "first": shown("./ehlist ferry", ("go version ferry", "go version ferry | sed 's,.*/,,'")),
    "count": shown(script("gofuncs.py", "ferry", " | wc -l")),
    "gofuncs": shown(script("gofuncs.py", "ferry main.")),
    "packages": shown(script("gofuncs.py", "ferry", " | awk '{print $4}' > names"),
                      "cut -d. -f1 names | sort | uniq -c | sort -rn | head -6"),
    "blob": shown("strings ferry | grep -o '.\\{25\\}cars on board.\\{25\\}'"),
    "gotexts": shown(script("gotexts.py", "ferry main.")),
    "report-call": calls("ferry.stripped", GO, r"^main\.main$", r"^main\.report$", "-B3", "0x", " | head -4"),
    "atoi-call": calls("ferry.stripped", GO, r"^main\.main$", r"^strconv\.Atoi$", "-A3", "0x"),
    "runtime": shown(script("gofuncs.py", "ferry runtime.growslice runtime.morestack_noctxt")),
    "load-start": code("ferry.stripped", GO, r"^main\.\(\*deck\)\.load$", " | head -16"),
    "load-end": code("ferry.stripped", GO, r"^main\.\(\*deck\)\.load$", " | tail -6"),
    "ledger": shown("printf 'in 50\\nnote rent\\nout 20\\n' | ./ledger", "echo lost 5 | ./ledger 2>&1 | grep -v note"),
    "mangled": [nm("ledger", "6ledger"), ("nm ledger | grep 6ledger | c++filt", "nm $B/ledger | grep 6ledger | c++filt")],
    "panics": shown(script("panics.py", "ledger")),
    "library": shown(script("panics.py", "ledger /usr > log"), "wc -l < log",
                     "grep -o 'library/.*' log | sort -u | head -4"),
    "sizes": shown("nm ledger", "ls -l ledger | awk '{print $5, $9}'", "./ehlist ledger | wc -l"),
    "c-main": code("ledger.stripped", RUST, "^main$"),
    "apply": code("ledger.stripped", RUST, "6ledger5apply"),
    "parse-tags": code("ledger.stripped", RUST, "6ledger5parse", " | grep -A2 'movabs\\|#0x8000'"),
    "main-parse": calls("ledger.stripped", RUST, "6ledger4main", "6ledger5parse", "-A2"),
    "main-panic": code("ledger.stripped", RUST, "6ledger4main", " | grep -B2 -A1 '[$#]0xf\\b'"),
    "rust-blob": shown("strings ledger | grep -o '.\\{28\\}a line is wrong'"),
    "parse-code": code("ledger.stripped", RUST, "6ledger5parse"),
    "main-code": code("ledger.stripped", RUST, "6ledger4main"),
    "answers": [nm("parade", "-E ' [Tt] (main|parade/band)[.]'"), nm("granary", "7granary")],
}

capture.main(__file__, STEPS)
