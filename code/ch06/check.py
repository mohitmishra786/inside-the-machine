"""Check the answer to lab 6.1.

Usage: python3 code/ch06/check.py 1 [FILE]

Without FILE it checks the file in code/ch06/exercises/.
"""
import ctypes
import pathlib
import random
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets")]
import build

ORIGINAL = HERE.parents[1] / "build" / build.machine() / "postage.so"
SIZE = 16  # bytes of one letter


def call(library, data):
    """Run stamp on a copy of data. Return its result and the changed bytes."""
    memory = ctypes.create_string_buffer(data, len(data))
    library.stamp.argtypes = (ctypes.c_void_p, ctypes.c_int)
    return library.stamp(memory, len(data) // SIZE), memory.raw


def lab1(path):
    with tempfile.TemporaryDirectory() as d:
        program = pathlib.Path(d, "answer.so")
        p = subprocess.run(["gcc", "-std=c17", "-O1", "-w", "-shared", "-fPIC", "-o", program, path],
                           capture_output=True, text=True)
        if p.returncode:
            print("it does not compile:")
            print("\n".join(s for s in p.stderr.splitlines() if "error:" in s))
            return False
        old, new = ctypes.CDLL(str(ORIGINAL)), ctypes.CDLL(str(program))
        right = 0
        for n in range(4000):
            data = bytearray(random.randbytes(SIZE * (n % 9)))
            for at in range(8, len(data), SIZE):  # most zones are valid
                data[at] %= 13 + (n % 5 == 0)
            right += call(old, bytes(data)) == call(new, bytes(data))
    print(f"{right} of 4000 arrays right")
    left = sorted(set(re.findall(r"\b(?:param_|p*[a-z]Var|local_)\d+", path.read_text())))
    if left:
        print("still named by the decompiler:", ", ".join(left))
    return right == 4000 and not left


def main():
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "exercises/ex1.c"
    passed = {1: lab1}[int(sys.argv[1])](path.resolve())
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
