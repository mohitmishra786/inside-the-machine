"""Check an answer to a lab of chapter 9.

Usage: python3 code/ch09/check.py N [FILE]

Without FILE it checks the file in code/ch09/exercises/.
"""
import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets")]
import build

BUILD = HERE.parents[1] / "build" / build.machine()
SHIP = re.compile(r"ship (.*), (\d+) tons, built (\d+), crew (\d+)")


def ships(path):
    """What the program itself reads from a file, or None if it refuses."""
    p = subprocess.run([BUILD / "fleet", path], capture_output=True, text=True)
    if p.returncode:
        return None
    return [(m[1], int(m[2]), int(m[3]), int(m[4])) for m in SHIP.finditer(p.stdout)]


# ANCHOR: one
def one(answer, data, path):
    """Return the first thing that is wrong with one file, or ""."""
    fleet = answer.parse(data)
    if [tuple(s) for s in fleet["ships"]] != ships(path):
        return "parse gives other ships than the program"
    if answer.build(fleet) != data:
        return "build does not give the file back"
    name, tons, built, crew = fleet["ships"][0]
    fleet["ships"][0] = (name, tons + 1, built, crew)
    path.write_bytes(answer.build(fleet))
    if ships(path) != fleet["ships"]:
        return "the program does not accept a changed file"
    return ""
# ANCHOR_END: one


def lab1(path):
    spec = importlib.util.spec_from_file_location("answer", path)
    answer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(answer)
    right = 0
    with tempfile.TemporaryDirectory() as d:
        for seed in range(1, 201):
            file = pathlib.Path(d, f"{seed}.flt")
            subprocess.run([BUILD / "fleet.make", str(seed), file], check=True)
            try:
                problem = one(answer, file.read_bytes(), file)
            except Exception as e:
                problem = f"{type(e).__name__}: {e}"
            if problem and seed - right == 1:
                print(f"file {seed}: {problem}")
            right += not problem
    print(f"{right} of 200 files right")
    return right == 200


def main():
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / f"exercises/ex{sys.argv[1]}.py"
    passed = {1: lab1}[int(sys.argv[1])](path.resolve())
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
