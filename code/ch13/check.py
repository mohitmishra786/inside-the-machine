"""Check an answer to a lab of chapter 13.

Usage: python3 code/ch13/check.py N [FILE]

Without FILE it checks the file in code/ch13/exercises/.
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets")]
import build

BUILD = HERE.parents[1] / "build" / build.machine()


def lab1(path):
    """The log must be right, and so must the last line of the program."""
    passed = True
    for seed in ("1", "77", "4021"):
        p = subprocess.run(["gdb", "-q", "-batch", "-x", HERE.parent / "ch08/started.py", "-x", path,
                            "--args", BUILD / "hermit.stripped", seed], capture_output=True, text=True, timeout=60)
        alone = subprocess.run([BUILD / "hermit.log", seed], capture_output=True, text=True, check=True)
        got = [s for s in p.stdout.splitlines() if s.startswith("whisper")]
        wanted = alone.stderr.splitlines()
        right = sum(a == b for a, b in zip(got, wanted))
        same = alone.stdout.strip() in p.stdout.splitlines()
        print(f"hermit {seed}: {right} of {len(wanted)} calls right, {len(got)} lines printed, "
              f"the result is {'the same' if same else 'another one'}")
        passed &= got == wanted and same
    return passed


def main():
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "exercises/ex1.py"
    passed = {1: lab1}[int(sys.argv[1])](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


if __name__ == "__main__":
    main()
