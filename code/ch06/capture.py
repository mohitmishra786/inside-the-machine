"""Write every program output that chapter 6 prints.

Usage: python3 code/ch06/capture.py [OUT_DIR]
"""
import concurrent.futures
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common"), str(HERE)]
import capture
import elf
import ghidra
from capture import ARM, BUILD, NO_PADDING, listing

CPU = capture.MACHINE.partition("-")[0]
WORK = pathlib.Path(tempfile.mkdtemp())
SYMBOLS = {s.name: s for s in elf.Elf.open(BUILD / "tariff").symbols()}
AT = {name: s.value for name, s in SYMBOLS.items()}
STAGES = {"plain": (), "first": ("-", HERE / f"first.{CPU}.txt"),
          "notes": (HERE / "types.h", HERE / f"notes.{CPU}.txt")}


def run(stage):
    (WORK / stage).mkdir()
    ghidra.analyze(BUILD / "tariff.stripped", WORK / stage, *STAGES[stage])


def lab():
    (WORK / "lab").mkdir()
    ghidra.analyze(BUILD / "postage.so.stripped", WORK / "lab")


def shown(stage, name, tail=""):
    """One decompiled function as a step of the capture."""
    path = WORK / f"{stage}-{name}.c"
    path.write_text(ghidra.function(WORK / stage, AT[name]), encoding="utf-8")
    return [("", f"cat {path}{tail}")]


def names(stage):
    """The address and the name of every function."""
    text = (WORK / stage / "functions.c").read_text(encoding="utf-8")
    path = WORK / f"{stage}.txt"
    lines = []
    for part in text.split("\n// ")[0:]:
        at, _, body = part.lstrip("/ ").partition("\n")
        first = next(s for s in body.splitlines() if "(" in s and not s.startswith("/*"))
        lines.append(f"{at}  {first.partition('(')[0].split()[-1]}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return [("", f"cat {path}")]


with concurrent.futures.ThreadPoolExecutor(2) as pool:
    for job in [pool.submit(run, s) for s in STAGES] + [pool.submit(lab)]:
        job.result()

EXCERPTS = {  # step: stage and what sed keeps of main
    "runs-on": ("first", r"/a line is not complete/,/while\|abort/p"),
    "scan-first": ("first", "/fscanf/,/;/p"),
    "scan-notes": ("notes", "/while( true )/,/== -1/p")}
NOISE = " | grep -vE '^(GCC|/lib)'"
END = "cmn " if ARM else r"\$0xffffffff,%eax"


def code(name, tail):
    s = SYMBOLS[name]
    return [("", listing("tariff.stripped", s.value, s.value + s.size) + NO_PADDING + tail)]


BUILD_RATES = "gcc -O2 -shared -fPIC -o ours.so"
STEPS = {
    "opening": [(None, "cp $B/tariff.stripped tariff"),
                ("printf 'ada 0 3 100 350\\ngrace 1 14 0 1200\\n' | ./tariff", None)],
    "functions": names("plain"),
    "starts": [(None, "gcc -O2 -o ehlist $ROOT/code/ch05/ehlist.c; cp $B/tariff.stripped ."),
               ("./ehlist tariff.stripped", None)],
    "uses": [("", f"cat {WORK}/plain/uses.txt{NOISE}")],
    "uses-notes": [("", f"cat {WORK}/notes/uses.txt{NOISE}")],
    "give-up": shown("plain", "give_up"), "total": shown("plain", "total"),
    **{step: shown(stage, "main", f" | sed -n '{keep}'") for step, (stage, keep) in EXCERPTS.items()},
    "give-up-code": code("give_up", " | tail -4"), "main-end": code("main", " | tail -3"),
    "scan-code": code("main", f" | grep -B13 '{END}'"),
    "say": shown("plain", "say", " | head -8"),
    "main-first": shown("first", "main"), "fee-first": shown("first", "fee"),
    "main-notes": shown("notes", "main"), "total-notes": shown("notes", "total"),
    "fee-notes": shown("notes", "fee"), "give-up-notes": shown("notes", "give_up"),
    "division": [("", "gcc -O2 -o division $CH/division.c && ./division")],
    "rebuilt-wrong": [("", "sed 's/day % 7 == 0/day * 0x6db7 < 0x2493/' $CH/rebuilt.c > r.c; "
                           f"{BUILD_RATES} r.c; python3 $CH/compare.py $B/tariff.so ./ours.so")],
    "rebuilt": [("", f"{BUILD_RATES} $CH/rebuilt.c; python3 $CH/compare.py $B/tariff.so ./ours.so")],
    "lab": [("", f"cat {WORK}/lab/functions.c")],
    "answers": [("", "nm $B/tariff | grep -E ' [TtDdr] '")],
}

capture.main(__file__, STEPS)
