"""Build a program that knows the checksum of one of its own functions."""
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "code/common")]


def checksum(code):
    total = 0
    for byte in code:
        total = total * 31 + byte & 0xffffffff
    return total


def seal(path, function, mark):
    """Replace the two numbers of mark by the sum and the size of function."""
    import elf
    program = elf.Elf.open(path)
    symbol = next(s for s in program.symbols() if s.name == function)
    code = program.read(symbol.value, symbol.size)
    if program.data.count(mark) != 1:
        raise SystemExit(f"{path}: the mark is there {program.data.count(mark)} times")
    path.write_bytes(program.data.replace(mark, struct.pack("<2I", checksum(code), len(code))))


def build(src, out, run):
    name = src.parent.name
    run("gcc", "-std=gnu17", "-O2", "-fno-ipa-icf", "-fno-inline", "-Wall", "-Wextra", "-Werror", "-o", out / name, f"{name}.c", cwd=src)
    seal(out / name, "toll", struct.pack("<2I", 0x746f6c6c, 0x73697a65))
    run("strip", "-o", out / f"{name}.stripped", out / name)
