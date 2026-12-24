"""Check an answer to a lab of chapter 1.

Usage: python3 code/ch01/check.py N [FILE]

Without FILE it checks the file in code/ch01/exercises/. The programs must
exist, so run "make ch01" first.
"""
import importlib.util
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / "code/common"), str(ROOT / "targets")]
import build
import elf

PROGRAMS = ROOT / "build" / build.machine()


def password(name, path):
    """The answer needs the password and the address of the stored bytes."""
    given = dict(s.split(None, 1) for s in path.read_text(encoding="utf-8").splitlines()
                 if len(s.split(None, 1)) == 2 and s[0] != "#")
    word, where = given.get("password", "?").strip(), given.get("stored", "0")
    p = subprocess.run([PROGRAMS / name], input=word + "\n", capture_output=True, text=True, timeout=10)
    print(f"{name} says: {p.stdout.strip()}")
    truth = next(s.value for s in elf.Elf.open(PROGRAMS / name).symbols() if s.name == "stored")
    right = int(where, 16) == truth
    print(f"stored bytes at {where.strip()}: {'right' if right else 'wrong'}")
    return p.returncode == 0 and right


def lab3(path):
    spec = importlib.util.spec_from_file_location("answer", path)
    answer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(answer)
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["gcc", "-std=c17", "-o", f"{d}/wide", HERE / "wide.c"], check=True)
        program = pathlib.Path(d, "wide").read_bytes()
    cases = {
        "the password of wide.c": (program, "tulip-4471", True),
        "ordinary text in the same file": (program, "closed", True),
        "a string at an odd offset": (b"\1\2\3" + "marigold".encode("utf-16-le") + b"\0\0", "marigold", True),
        "a string that is too short": (b"\1" + "ab".encode("utf-16-le") + b"\0\0", "ab", False),
    }
    good = True
    for what, (data, text, wanted) in cases.items():
        found = any(text in t for _, t in answer.scan(data))
        print(f"{what}: {'found' if found else 'not found'}, {'right' if found == wanted else 'wrong'}")
        good &= found == wanted
    return good


def main():
    number = int(sys.argv[1])
    default = HERE / "exercises" / f"ex{number}.{'py' if number == 3 else 'txt'}"
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else default
    passed = lab3(path) if number == 3 else password({1: "locker", 2: "turnstile"}[number], path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
