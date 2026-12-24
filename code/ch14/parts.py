"""Look for known parts inside a larger image, and cut one out.

Usage: python3 code/ch14/parts.py IMAGE
       python3 code/ch14/parts.py IMAGE OFFSET SIZE OUT
"""
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)]
import vectors

# ANCHOR: parts
MARKS = {b"\x7fELF": "ELF file", b"hsqs": "squashfs", b"UBI#": "UBI",
         b"\x1f\x8b\x08": "gzip", b"\x27\x05\x19\x56": "U-Boot image"}


def parts(data):
    for at in range(0, len(data) - 64, 4):
        for mark, name in MARKS.items():
            if data.startswith(mark, at):
                yield at, name
        stack, reset = struct.unpack_from("<2I", data, at)
        if stack >> 20 == 0x200 and stack % 8 == 0:
            if len(vectors.table(data[at:at + 1024])) > 15:
                yield at, f"vector table, reset at {reset:#x}"
# ANCHOR_END: parts


def main():
    data = pathlib.Path(sys.argv[1]).read_bytes()
    if len(sys.argv) > 2:
        at, size = (int(a, 0) for a in sys.argv[2:4])
        pathlib.Path(sys.argv[4]).write_bytes(data[at:at + size])
        return
    for at, name in parts(data):
        size = struct.unpack_from("<Q", data, at + 40)[0] if name == "squashfs" else 0
        print(f"{at:#07x}  {name}" + (f", {size} bytes" if size else ""))


if __name__ == "__main__":
    main()
