"""Print the text in a file, as the program strings does.

Usage: python3 code/ch01/scan.py FILE [SHORTEST]
"""
import re
import sys


# ANCHOR: scan
def scan(data, shortest=4):
    """Yield (offset, text) for each run of printable characters."""
    for m in re.finditer(rb"[\t -~]{%d,}" % shortest, data):
        yield m.start(), m[0].decode()
# ANCHOR_END: scan


if __name__ == "__main__":
    with open(sys.argv[1], "rb") as f:
        for offset, text in scan(f.read(), int((sys.argv[2:] or [4])[0])):
            print(f"{offset:#x} {text}")
