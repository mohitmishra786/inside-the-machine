"""Check an answer to a lab of chapter 11.

Usage: python3 code/ch11/check.py N [FILE]

Without FILE it checks the file in code/ch11/exercises/.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets"), str(HERE.parent / "common")]
import build
import elf

BUILD = HERE.parents[1] / "build" / build.machine()
LABS = {1: ("parade", r"(main|parade/band)\."), 2: ("granary", r"_ZN7granary")}


def own(number):
    """The answer: functions of the program with symbols, by name."""
    name, pattern = LABS[number]
    return {s.value for s in elf.Elf.open(BUILD / name).symbols()
            if s.type == elf.FUNC and re.match(pattern, s.name)}


def main():
    number = int(sys.argv[1])
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / f"exercises/ex{number}.txt"
    lines = [s.split("#")[0].strip() for s in path.read_text().splitlines()]
    given, right = {int(s, 16) for s in lines if s}, own(number)
    print(f"{len(given & right)} of {len(right)} functions found, {len(given - right)} others")
    print("passed" if given == right else "not passed yet")
    sys.exit(given != right)


if __name__ == "__main__":
    main()
