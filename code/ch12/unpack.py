"""Unpack a file made by pack.py without running it.

Usage: python3 code/ch12/unpack.py PACKED PROGRAM
"""
import importlib.util
import pathlib
import struct
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parent)]
import rebuild
import segments


# ANCHOR: decode
def decode(data, size):
    """What the loop of the stub does. Returns size bytes."""
    out, at = bytearray(), 0
    while len(out) < size:
        n = data[at]
        at += 1
        if n < 128:
            out += data[at:at + n + 1]
            at += n + 1
        else:
            back = int.from_bytes(data[at:at + 2], "little")
            at += 2
            for _ in range(n - 124):
                out.append(out[-back])
    return bytes(out)
# ANCHOR_END: decode


# ANCHOR: record
def record(data):
    """Find the five numbers behind the stub. Returns them and the rest."""
    first = segments.segments(data)[0]
    for at in range(0, len(data) - 40, 8):
        image, size, code, code_size, entry = \
            struct.unpack_from("<5Q", data, at)
        if (image == first.address and size <= first.in_memory
                and image <= code <= entry < code + code_size <= image + size):
            return size, entry, data[at + 40:]
    raise ValueError("no record found")
# ANCHOR_END: record


def load(path):
    """The function decode of another file, for the lab."""
    spec = importlib.util.spec_from_file_location("answer", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.decode


def main():
    size, entry, rest = record(pathlib.Path(sys.argv[1]).read_bytes())
    program = rebuild.rebuild(decode(rest, size))
    pathlib.Path(sys.argv[2]).write_bytes(program)
    pathlib.Path(sys.argv[2]).chmod(0o755)
    print(f"entry point {entry:#x}, wrote {len(program)} bytes")


if __name__ == "__main__":
    main()
