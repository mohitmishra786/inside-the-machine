"""Run the firmware in QEMU and check the facts that chapter 14 states."""
import pathlib
import struct
import sys
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "code/ch14")]
import talk
import vectors

TYPED = ["SOS", "HELLO THERE", "", "!"]
WANTED = """lamp 2.1 ready
SOS: ... --- ...
HELLO THERE: .... . .-.. .-.. --- - .... . .-. .
HELLO THERE: .... . .-.. .-.. --- - .... . .-. .
lamp stops
"""


def verify(out, spec, expect):
    expect("lamp in QEMU", talk.talk(out / "lamp.bin", 0x08008000, TYPED), WANTED)
    data = (out / "lamp.bin").read_bytes()
    expect("entries of the vector table", len(vectors.table(data)), 98)
    whole = (out / "lamp.update").read_bytes()
    for i in range(2):
        at, size, crc = struct.unpack_from("<3I", whole, 8 + 12 * i)
        expect(f"checksum of part {i + 1}", zlib.crc32(whole[at:at + size]), crc)
