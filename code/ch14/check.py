"""Check an answer to a lab of chapter 14.

Usage: python3 code/ch14/check.py N [FILE]

Without FILE it checks the file in code/ch14/exercises/.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets"), str(HERE)]
import build
import talk

BUILD = HERE.parents[1] / "build" / build.machine()


def numbers(path):
    lines = [s.split("#")[0] for s in path.read_text().splitlines()]
    return [int(n, 0) for n in " ".join(lines).split()]


def lab1(path):
    """The board starts the image at the given address."""
    given = numbers(path)
    if len(given) != 1 or given[0] % 4 or not 0x08001000 <= given[0] < 0x08100000:
        print("one address in flash is needed")
        return False
    said = talk.talk(BUILD / "horn.bin", given[0], ["f", "!"], seconds=15)
    print(said or "the board says nothing", end="" if said else "\n")
    return said.endswith("horn stops\n")


def lab2(path):
    """Compare with the source of horn."""
    source = (BUILD.parents[1] / "targets/horn/src/main.c").read_text()
    ports = (BUILD.parents[1] / "targets/lamp/src/board.h").read_text()
    port = re.search(r"(GPIO\w)->(\w+) \|=", source)
    start = int(re.search(rf"{port[1]} .*\)(0x\w+)\)", ports)[1], 16)
    fields = re.search(r"struct gpio \{\s+volatile uint32_t (.*?);", ports)[1].split(", ")
    right = [start + 4 * fields.index(port[2]), int(re.search(r"PIN (\d+)", source)[1])]
    given = numbers(path)
    good = [a == b for a, b in zip(given, right)]
    print(f"{sum(good)} of 2 numbers right")
    return given == right


def main():
    number = int(sys.argv[1])
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / f"exercises/ex{number}.txt"
    passed = {1: lab1, 2: lab2}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


if __name__ == "__main__":
    main()
