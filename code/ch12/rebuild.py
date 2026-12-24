"""Make a program file from the memory that dump.py has saved.

Usage: python3 code/ch12/rebuild.py MEMORY PROGRAM
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parent)]
import segments


# ANCHOR: rebuild
def rebuild(memory):
    """Put every segment back to its place in the file."""
    loads = [s for s in segments.segments(memory)
             if s.type == segments.LOAD]
    base = loads[0].address
    out = bytearray()
    for s in loads:
        out += bytes(s.offset - len(out))
        out += memory[s.address - base:][:s.in_file]
    # The list of sections was never loaded. Remove what points to it.
    out[40:48] = bytes(8)
    out[60:64] = bytes(4)
    return bytes(out)
# ANCHOR_END: rebuild


def main():
    try:
        program = rebuild(pathlib.Path(sys.argv[1]).read_bytes())
    except ValueError as e:
        sys.exit(f"cannot rebuild: {e}")
    out = pathlib.Path(sys.argv[2])
    out.write_bytes(program)
    out.chmod(0o755)
    print(f"wrote {len(program)} bytes")


if __name__ == "__main__":
    main()
