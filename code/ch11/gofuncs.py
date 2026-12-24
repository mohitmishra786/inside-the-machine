"""List the functions of a Go program from the table that Go itself uses.

Usage: python3 code/ch11/gofuncs.py PROGRAM [PREFIX]...

Prints the address, the line in the source and the name, or only the
functions whose name starts with a prefix. Written for Go 1.24. The format changes from
time to time, and the first four bytes of the table change with it.
"""
import pathlib
import re
import struct
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import elf

HEADER = re.compile(rb"\xf1\xff\xff\xff\0\0[\x01\x02\x04]\x08")


# ANCHOR: functions
def functions(data):
    """Yield (address, name, line) for every function."""
    found = HEADER.search(data)
    if not found:
        sys.exit("no function table of Go 1.24")
    table = data[found.start():]
    count, _, text, names, _, _, _, rows = \
        struct.unpack_from("<8Q", table, 8)
    for i in range(count):
        start, at = struct.unpack_from("<2I", table, rows + 8 * i)
        name, = struct.unpack_from("<i", table, rows + at + 4)
        line, = struct.unpack_from("<i", table, rows + at + 36)
        yield text + start, elf.text_at(table, names + name), line
# ANCHOR_END: functions


def main():
    data = pathlib.Path(sys.argv[1]).read_bytes()
    prefixes = tuple(sys.argv[2:]) or ("",)
    for address, name, line in functions(data):
        if name.startswith(prefixes):
            print(f"{address:#x}  line {line:<4} {name}")


if __name__ == "__main__":
    main()
