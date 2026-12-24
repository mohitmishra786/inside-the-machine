"""Check an answer to a lab of chapter 3.

Usage: python3 code/ch03/check.py N [FILE]

Without FILE it checks the file in code/ch03/exercises/. The programs must
exist, so run "make ch03" first.
"""
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets")]
import build

PROGRAMS = HERE.parents[1] / "build" / build.machine()


def answers(path):
    for s in path.read_text(encoding="utf-8").splitlines():
        words = s.split("#")[0].split(None, 1)
        if len(words) == 2:
            yield words[0], words[1].strip()


def lab1(path):
    """Write the given bytes into a copy of wreck and start it."""
    data, changed = bytearray((PROGRAMS / "wreck").read_bytes()), 0
    for at, value in answers(path):
        at, value = int(at, 16), bytes.fromhex(value)
        if at < 0 or at + len(value) > 64:
            print(f"offset {at:#x} is outside the ELF header")
            return False
        data[at:at + len(value)] = value
        changed += len(value)
    with tempfile.TemporaryDirectory() as d:
        program = pathlib.Path(d, "repaired")
        program.write_bytes(data)
        program.chmod(0o755)
        try:
            p = subprocess.run([program], input="a b\n", capture_output=True, text=True, timeout=10)
        except OSError as e:
            print(f"{changed} bytes changed, the system says: {e.strerror}")
            return False
    print(f"{changed} bytes changed, status {p.returncode}\n{p.stdout}", end="")
    return p.stdout.split() == ["lines", "1", "words", "2", "bytes", "4"]


def lab2(path):
    given = dict(answers(path)).get("function")
    right = given == build.spec_of("stowaway")["facts"]["import"]
    print(f"{given}: {'right' if right else 'wrong'}")
    return right


def main():
    number = int(sys.argv[1])
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "exercises" / f"ex{number}.txt"
    passed = {1: lab1, 2: lab2}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
