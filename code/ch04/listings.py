"""Print the ten listings of lab 4.1, without names.

Usage: python3 code/ch04/listings.py [LETTER]

The listings come from build/<machine>/medley, so run "make ch04" first. The
order is in the spec.toml of medley. Looking there spoils the lab.
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "targets"), str(ROOT / "code/common")]
import build
import elf

PROGRAM = ROOT / "build" / build.machine() / "medley"


def listing(start, size):
    """The code of one function, with addresses counted from its start."""
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", f"--start-address={start:#x}",
                          f"--stop-address={start + size:#x}", PROGRAM],
                         capture_output=True, text=True, check=True).stdout
    for addr, text in re.findall(r"^ +([0-9a-f]+):\t(.*)$", out, re.M):
        text = re.sub(r"\b([0-9a-f]+) <[^>]*>", lambda m: f"{int(m[1], 16) - start:x}", text)
        yield f"{int(addr, 16) - start:4x}:  " + text.split("//")[0].replace("\t", "  ").rstrip()


def main():
    symbols = {s.name: s for s in elf.Elf.open(PROGRAM).symbols()}
    for i, name in enumerate(build.spec_of("medley")["facts"]["order"]):
        letter = "ABCDEFGHIJ"[i]
        if len(sys.argv) < 2 or sys.argv[1].upper() == letter:
            print(f"--- {letter}")
            print("\n".join(listing(symbols[name].value, symbols[name].size)))


main()
