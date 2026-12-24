"""Pack a static program for Linux, so that it unpacks itself when it runs.

Usage: python3 code/ch12/pack.py PROGRAM PACKED

The new file has two segments to load. The first is empty and covers the
addresses of the old program. The second has the stub and the packed bytes.
"""
import pathlib
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)]
import segments
from segments import LOAD

RW, RX = 6, 5
PAGE = 0x10000  # the largest page size of Arm64, so it fits every system


# ANCHOR: encode
def encode(data):
    """The opposite of decode in stub.c."""
    out, plain, last, at = bytearray(), bytearray(), {}, 0
    while at < len(data):
        old = last.get(data[at:at + 4])
        last[data[at:at + 4]] = at
        if old is None or at - old > 0xffff or at + 4 > len(data):
            plain.append(data[at])
            at += 1
            continue
        n = 4
        while n < 131 and data[old + n:old + n + 1] == data[at + n:at + n + 1] != b"":
            n += 1
        out += literals(plain) + struct.pack("<BH", n + 124, at - old)
        plain.clear()
        at += n
    return bytes(out + literals(plain))


def literals(plain):
    parts = [plain[i:i + 128] for i in range(0, len(plain), 128)]
    return b"".join(bytes([len(p) - 1]) + p for p in parts)
# ANCHOR_END: encode


def stub_code(source):
    """Compile the stub to plain machine code."""
    own = ["-mcmodel=tiny"] if segments.this_machine() == segments.AARCH64 else ["-fcf-protection=none"]
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["gcc", "-std=c17", "-Os", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fPIE", *own,
                        "-fno-tree-loop-distribute-patterns", "-fno-asynchronous-unwind-tables",
                        "-nostdlib", "-static", "-Wl,--build-id=none",
                        "-Wl,-T," + str(HERE / "packed.ld"), "-o", f"{d}/stub", source], check=True)
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", f"{d}/stub", f"{d}/stub.bin"], check=True)
        return pathlib.Path(d, "stub.bin").read_bytes()


def pack(data, stub, encode=encode):
    head = segments.header(data)
    table = segments.segments(data)
    loads = [s for s in table if s.type == LOAD]
    base = loads[0].address
    code = next(s for s in loads if s.flags & 1)
    # ANCHOR: image
    image = bytearray()
    for s in loads:
        image += bytes(s.address - base - len(image))
        image += data[s.offset:s.offset + s.in_file]
    # ANCHOR_END: image
    end = max(s.address + s.in_memory for s in loads)
    record = struct.pack("<5Q", base, len(image), code.address, code.in_memory, head.entry)
    # The C library looks for these segments when the program starts.
    others = [s for s in table if s.type in segments.KEPT]
    count = 2 + len(others)
    behind = segments.HEADER + count * segments.ROW
    behind += -behind % 16
    second = (end + PAGE - 1) // PAGE * PAGE
    whole = stub + record + encode(bytes(image))
    size = behind + len(whole)
    rows = [segments.Segment(LOAD, RW, 0, base, 0, end - base, PAGE),
            segments.Segment(LOAD, RX, 0, second, size, size, PAGE), *others]
    start = segments.write_header(head.machine, second + behind, rows)
    return start.ljust(behind, b"\0") + whole


def main():
    program, packed = map(pathlib.Path, sys.argv[1:])
    data = program.read_bytes()
    if segments.header(data).kind != 2:
        sys.exit("pack.py takes static programs with fixed addresses only")
    packed.write_bytes(pack(data, stub_code(HERE / "stub.c")))
    packed.chmod(0o755)


if __name__ == "__main__":
    main()
