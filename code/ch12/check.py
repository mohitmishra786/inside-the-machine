"""Check an answer to a lab of chapter 12.

Usage: python3 code/ch12/check.py N [FILE]

Without FILE it checks the file in code/ch12/exercises/.
"""
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets"), str(HERE)]
import build
import rebuild
import segments
import unpack

BUILD = HERE.parents[1] / "build" / build.machine()


def lab1(path):
    lines = [s.split("#")[0].strip() for s in path.read_text().splitlines()]
    given = [int(s, 16) for s in lines if s]
    right = segments.header((BUILD / "trunk.plain").read_bytes()).entry
    print(f"{len(given)} addresses given, the program starts {'there' if given == [right] else 'somewhere else'}")
    return given == [right]


def lab2(path):
    """The decoded image must give a program that works like the original."""
    size, _, rest = unpack.record((BUILD / "trunk.packed").read_bytes())
    plain = (BUILD / "trunk.plain").read_bytes()
    image = unpack.load(path)(rest, size)
    wanted = {s.address: plain[s.offset:s.offset + s.in_file]
              for s in segments.segments(plain) if s.type == segments.LOAD}
    base = min(wanted)
    good = [at for at, body in wanted.items() if image[at - base:][:len(body)] == body]
    print(f"{len(image)} of {size} bytes decoded, {len(good)} of {len(wanted)} segments right")
    if len(image) != size or len(good) < len(wanted):
        return False
    with tempfile.TemporaryDirectory() as d:
        program = pathlib.Path(d, "trunk")
        program.write_bytes(rebuild.rebuild(image))
        program.chmod(0o755)
        out = subprocess.run([program, "3"], capture_output=True, text=True).stdout
    print(out, end="")
    return out == "trunk 3 holds a clock\n"


def main():
    number = int(sys.argv[1])
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else \
        HERE / "exercises" / {1: "ex1.txt", 2: "ex2.py"}[number]
    passed = {1: lab1, 2: lab2}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


if __name__ == "__main__":
    main()
