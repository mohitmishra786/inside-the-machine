"""Find the places where a Rust program can panic.

Usage: python3 code/ch11/panics.py PROGRAM [PREFIX]

Each place is a record with the name of a source file, a line and a column.
Prints the records whose file starts with PREFIX, "src/" if it is missing,
and the functions that use them.
"""
import pathlib
import struct
import sys

CODE = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CODE / "common"), str(CODE / "ch05")]
import binview
import elf
import findstarts


# ANCHOR: places
def places(program):
    """Yield (address, file, line, column) for each record."""
    kind = elf.RELATIVE[program.machine]
    for r in program.relocations():
        rest = program.read(r.offset + 8, 16) or b""
        if r.type != kind or len(rest) < 16:
            continue
        size, line, column = struct.unpack("<Q2I", rest)
        name = program.read(r.addend, size) if 3 < size < 200 else None
        if name and name.endswith(b".rs") and line and column:
            yield r.offset, name.decode(), line, column
# ANCHOR_END: places


def users(view, prefix):
    """Yield (function, file, line, column) for each use of a record."""
    program, insns, _ = view
    known = {at: rest for at, *rest in places(program) if rest[0].startswith(prefix)}
    starts = sorted(findstarts.unwind(*view))
    for insn, address in binview.addresses(insns):
        if address in known:
            yield binview.owner(starts, insn.addr), *known[address]


def main():
    prefix = sys.argv[2] if len(sys.argv) > 2 else "src/"
    for start, name, line, column in sorted(set(users(findstarts.open_view(sys.argv[1]), prefix))):
        print(f"function {start:#x} can panic at {name}:{line}:{column}")


if __name__ == "__main__":
    main()
