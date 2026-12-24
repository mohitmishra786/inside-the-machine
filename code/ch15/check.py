"""Check an answer to a lab of chapter 15.

Usage: python3 code/ch15/check.py N [FILE]

Lab 15.1 wants a script that prints a code which opens cellar, in fewer than
forty lines. The checker runs the script, then runs cellar with what it
printed.
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets")]
import build

BUILD = HERE.parents[1] / "build" / build.machine()


def lab1(path):
    lines = [s for s in path.read_text().splitlines() if s.strip()]
    if len(lines) >= 40:
        print(f"the script has {len(lines)} non-empty lines, the limit is 40")
        return False
    run = subprocess.run([sys.executable, path], capture_output=True, text=True, timeout=600)
    code = run.stdout.split()[-1] if run.stdout.split() else ""
    print(f"the script printed {code!r}" if code else run.stderr[-400:])
    if not code:
        return False
    said = subprocess.run([BUILD / "cellar", code], capture_output=True, text=True).stdout
    print(said, end="")
    return said == "the cellar opens\n"


def main():
    number = int(sys.argv[1])
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / f"exercises/ex{number}.py"
    passed = {1: lab1}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


if __name__ == "__main__":
    main()
