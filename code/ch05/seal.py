"""Compute the seal of a depot file from what the disassembly shows.

Usage: python3 code/ch05/seal.py FILE
"""
import sys


# ANCHOR: seal
def seal(lines):
    h = 0x811C9DC5
    for line in lines:
        name, count = line.split()
        for byte in f"{name}={count};".encode():
            h = (h ^ byte) * 0x1000193 % 2**32
    return h
# ANCHOR_END: seal


with open(sys.argv[1], encoding="ascii") as f:
    print(f"seal {seal(f.read().splitlines()[1:-1]):08x}")
