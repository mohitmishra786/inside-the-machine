"""Decode the password of latch.

Usage: python3 code/ch01/decode.py PROGRAM ADDRESS LENGTH
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import elf


# ANCHOR: decode
def decode(stored):
    return "".join(chr(b ^ (0x5a + i)) for i, b in enumerate(stored))
# ANCHOR_END: decode


if __name__ == "__main__":
    program = elf.Elf.open(sys.argv[1])
    print(decode(program.read(int(sys.argv[2], 0), int(sys.argv[3]))))
