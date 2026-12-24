"""Print how mixed the bytes of a file are, in 16 equal parts.

Usage: python3 code/ch12/blocks.py FILE...
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parent)]
from segments import entropy

PARTS = 16


def main():
    columns = []
    for name in sys.argv[1:]:
        data = pathlib.Path(name).read_bytes()
        cuts = [len(data) * i // PARTS for i in range(PARTS + 1)]
        columns.append([abs(entropy(data[a:b])) for a, b in zip(cuts, cuts[1:])])
    print("part", *(f"{pathlib.Path(name).name:>12}" for name in sys.argv[1:]))
    for i, row in enumerate(zip(*columns)):
        print(f"{i:4}", *(f"{value:12.2f}" for value in row))


if __name__ == "__main__":
    main()
