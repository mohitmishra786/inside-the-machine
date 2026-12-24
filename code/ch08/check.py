"""Check an answer to a lab of chapter 8.

Usage: python3 code/ch08/check.py N [FILE]

Without FILE it checks the file in code/ch08/exercises/.
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets"), str(HERE.parent / "common")]
import build
import elf

BUILD = HERE.parents[1] / "build" / build.machine()


def logged(seed, kind):
    """Lines that the build with -DLOG prints about its own run."""
    p = subprocess.run([BUILD / "harbour.log", str(seed)], capture_output=True, text=True, check=True)
    return [s for s in p.stderr.splitlines() if s.startswith(kind)]


def lab1(path):
    """The script must print one line "call LENGTH HOUR PILOT" for each call."""
    passed = True
    for seed in (1, 77, 4021):
        p = subprocess.run(["gdb", "-q", "-batch", "-x", HERE / "started.py", "-x", path,
                            "--args", BUILD / "harbour.stripped", str(seed)],
                           capture_output=True, text=True, timeout=60)
        got = [s for s in p.stdout.splitlines() if s.startswith("call")]
        wanted = logged(seed, "call")
        right = sum(a == b for a, b in zip(got, wanted))
        print(f"port {seed}: {right} of {len(wanted)} calls right, {len(got)} lines printed")
        passed &= got == wanted
    return passed


def lab2(path):
    """Lines SEED CALL FUNCTION: when the field first changes, and who does it."""
    lines = [s.split("#")[0].split() for s in path.read_text(encoding="utf-8").splitlines()]
    given = {tuple(w) for w in lines if len(w) == 3}
    where = {s.name: s.value for s in elf.Elf.open(BUILD / "harbour").symbols()}
    wanted = set()
    for seed in (8, 12, 36):
        _, call, name = logged(seed, "water")[0].split()
        wanted.add((str(seed), call, f"{where[name]:#x}"))
    print(f"{len(given & wanted)} of {len(wanted)} lines right")
    return given == wanted


def main():
    number = int(sys.argv[1])
    suffix = {1: "py", 2: "txt"}[number]
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / f"exercises/ex{number}.{suffix}"
    passed = {1: lab1, 2: lab2}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
