"""Print the vector table at the start of a raw image for a Cortex-M.

Usage: python3 code/ch14/vectors.py IMAGE
"""
import itertools
import pathlib
import struct
import sys

NAMES = {0: "stack", 1: "reset", 2: "NMI", 3: "hard fault", 4: "memory fault", 5: "bus fault",
         6: "usage fault", 11: "supervisor call", 12: "debug monitor", 14: "PendSV", 15: "SysTick"}


# ANCHOR: table
def words(data):
    count = len(data) // 4
    return struct.unpack(f"<{count}I", data[:4 * count])


def table(data):
    """The words up to the first that cannot be an address of code."""
    all_words = words(data)
    handlers = itertools.takewhile(
        lambda w: w == 0 or w & 1 and w >> 20 == all_words[1] >> 20,
        all_words[1:])
    return [all_words[0], *handlers]
# ANCHOR_END: table


def main():
    vectors = table(pathlib.Path(sys.argv[1]).read_bytes())
    for i, w in enumerate(vectors[:16]):
        print(f"{i:4}  {NAMES.get(i, 'reserved'):16} {w:#010x}" if w else f"{i:4}  reserved")
    for w, group in itertools.groupby(vectors[16:]):
        print(f"      {len(list(group))} interrupts    {w:#010x}")


if __name__ == "__main__":
    main()
