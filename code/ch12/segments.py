"""Show the segments of an ELF file and how mixed their bytes are.

Usage: python3 code/ch12/segments.py PROGRAM

Uses only the program headers, because a packed file has no sections.
"""
import collections
import math
import pathlib
import platform
import struct
import sys

Header = collections.namedtuple("Header", "kind machine entry table count")
Segment = collections.namedtuple("Segment", "type flags offset address in_file in_memory align")

HEADER, ROW = 64, 56
LOAD, TLS = 1, 7
STACK, RELRO = 0x6474e551, 0x6474e552
KEPT = (TLS, STACK, RELRO)
X86_64, AARCH64 = 62, 183


def this_machine():
    return AARCH64 if platform.machine() in ("aarch64", "arm64") else X86_64


def header(data):
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("no ELF header")
    kind, machine, _, entry, table = struct.unpack_from("<2HI2Q", data, 16)
    return Header(kind, machine, entry, table, struct.unpack_from("<H", data, 56)[0])


def segments(data):
    head, out = header(data), []
    for i in range(head.count):
        kind, flags, offset, address, _, *rest = \
            struct.unpack_from("<2I6Q", data, head.table + i * ROW)
        out.append(Segment(kind, flags, offset, address, *rest))
    return out


def write_header(machine, entry, rows):
    head = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
    head += struct.pack("<2HI3QI6H", 2, machine, 1, entry, HEADER, 0, 0, HEADER, ROW, len(rows), 64, 0, 0)
    return head + b"".join(struct.pack("<2I6Q", s.type, s.flags, s.offset, s.address, s.address,
                                       s.in_file, s.in_memory, s.align) for s in rows)


# ANCHOR: entropy
def entropy(data):
    """Bits per byte: 0 for equal bytes, 8 for random ones."""
    counts = collections.Counter(data).values()
    shares = [n / len(data) for n in counts]
    return -sum(p * math.log2(p) for p in shares)
# ANCHOR_END: entropy


def main():
    data = pathlib.Path(sys.argv[1]).read_bytes()
    print("rights   address  in file  in memory  entropy")
    for s in segments(data):
        if s.type != LOAD:
            continue
        rights = "".join(c if s.flags & bit else "-" for c, bit in (("r", 4), ("w", 2), ("x", 1)))
        body = data[s.offset:s.offset + s.in_file]
        mixed = f"{abs(entropy(body)):.2f}" if body else "-"
        print(f"{rights}  {s.address:#10x} {s.in_file:8} {s.in_memory:10}  {mixed:>7}")
    print(f"entry point {header(data).entry:#x}")


if __name__ == "__main__":
    main()
