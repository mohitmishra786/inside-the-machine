"""Damage a copy of tally in four places of its header."""
import pathlib
import shutil
import tempfile

# offset in the file, the wrong bytes, what the field is
DAMAGE = [
    (0x01, b"ELK", "the magic number"),
    (0x12, b"\xf3\x00", "e_machine"),
    (0x20, b"\x00" * 8, "e_phoff"),
    (0x36, b"\x20\x00", "e_phentsize"),
]


def build(src, out, run):
    with tempfile.TemporaryDirectory() as d:
        whole = pathlib.Path(d, "tally")
        run("gcc", "-std=c17", "-O2", src.parents[1] / "tally/src/tally.c", "-o", whole)
        data = bytearray(whole.read_bytes())
        for at, wrong, _ in DAMAGE:
            data[at:at + len(wrong)] = wrong
        shutil.copy(whole, out / "wreck.whole")
        (out / "wreck").write_bytes(data)
        shutil.copymode(whole, out / "wreck")
