"""Find the encoded texts of cloak.

Usage: python3 code/ch10/reveal.py PROGRAM

We know how the program decodes a text, but not where all the texts are. So
we decode from every offset and keep what looks like a text.
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import elf


# ANCHOR: reveal
def decode(data):
    """What the function at the start of this section does."""
    out = bytearray()
    for i, byte in enumerate(data):
        out.append(byte ^ (0x5a + 29 * i & 0xff))
        if out[-1] == 0:
            return bytes(out[:-1])
    return b""


def texts(data):
    for at in range(len(data)):
        text = decode(data[at:]).decode("latin-1")
        if len(text) > 5 and text.isascii() and text.isprintable():
            yield at, text
# ANCHOR_END: reveal


def main():
    program = elf.Elf.open(sys.argv[1])
    section = program.section(".rodata")
    for at, text in texts(program.content(section)):
        print(f"{section.addr + at:#x}  {text}")


if __name__ == "__main__":
    main()
