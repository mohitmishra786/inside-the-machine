"""Check an answer to a lab of chapter 4.

Usage: python3 code/ch04/check.py N [FILE]

Without FILE it checks the file in code/ch04/exercises/.
"""
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
TARGETS = HERE.parents[1] / "targets"
sys.path[:0] = [str(TARGETS)]
import build


def lab1(path):
    """One line for each listing: LETTER NAME."""
    lines = [s.split("#")[0].split() for s in path.read_text(encoding="utf-8").splitlines()]
    given = {w[0].upper(): w[1] for w in lines if len(w) == 2}
    order = build.spec_of("medley")["facts"]["order"]
    right = sum(given.get(letter) == name for letter, name in zip("ABCDEFGHIJ", order))
    print(f"{right} of {len(order)} right")
    return right == len(order)


def results(source, directory):
    program = pathlib.Path(directory, source.parent.name)
    subprocess.run(["gcc", "-std=c17", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", "-o", program, source, HERE / "driver.c"], check=True)
    p = subprocess.run([program], capture_output=True, text=True, timeout=60)
    print(p.stderr[:1000], end="")
    return p.stdout.split()


def lab2(path):
    """A C file with a function riddle that behaves like the original."""
    with tempfile.TemporaryDirectory() as d:
        try:
            mine = results(path.resolve(), d)
        except subprocess.CalledProcessError:
            print("the file does not compile")
            return False
        wanted = results(TARGETS / "riddle/src/riddle.c", d)
    wrong = sum(a != b for a, b in zip(mine, wanted)) + abs(len(wanted) - len(mine))
    print(f"{wrong} of {len(wanted)} results differ")
    return not wrong


def main():
    number = int(sys.argv[1])
    suffix = {1: "txt", 2: "c"}[number]
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / f"exercises/ex{number}.{suffix}"
    passed = {1: lab1, 2: lab2}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
