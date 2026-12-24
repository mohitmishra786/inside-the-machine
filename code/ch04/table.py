"""Decode a jump table of GCC.

Usage: python3 code/ch04/table.py PROGRAM FUNCTION

x86-64: each entry is a signed 32-bit distance from the table itself.
Arm64:  each entry is a small signed number of instructions, counted from the
        address that the code adds, so one byte or two are enough.
"""
import pathlib
import re
import subprocess
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import elf


# The address of the table in two parts, a page and the rest.
ARM_TABLE = r"adrp x\d+, ([0-9a-f]+).*\nadd x\d+, x\d+, #(0x[0-9a-f]+)"


def lines(program, function):
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", f"--disassemble={function}", program],
                         capture_output=True, text=True, check=True).stdout
    return re.findall(r"^ +([0-9a-f]+):\t(\S+)[ \t]*(.*)$", out, re.M)


# ANCHOR: decode
def decode(program, code):
    """Yield (case, stored number, target address)."""
    text = "\n".join(f"{op} {args}" for _, op, args in code)
    limit = int(re.search(r"cmp\w? .*?[$#](0x[0-9a-f]+)", text)[1], 16)
    if program.machine == elf.X86_64:
        found = re.search(r"lea .*# ([0-9a-f]+)", text)
        table = base = int(found[1], 16)
        width, scale = 4, 1
    else:
        found = re.search(ARM_TABLE, text)
        table = int(found[1], 16) + int(found[2], 16)
        base = int(re.search(r"adr x\d+, ([0-9a-f]+)", text)[1], 16)
        width, scale = (1 if "ldrb" in text else 2), 4
    for case in range(limit + 1):
        entry = program.read(table + width * case, width)
        n = int.from_bytes(entry, "little", signed=True)
        yield case, n, base + scale * n
# ANCHOR_END: decode


def main():
    path, function = sys.argv[1:]
    program, code = elf.Elf.open(path), lines(path, function)
    first = {int(a, 16): re.sub(r"\s*//.*", "", f"{op} {args}") for a, op, args in code}
    print("case    entry   target  first instruction")
    for case, n, to in decode(program, code):
        print(f"{case:4}{n:9}{to:#9x}  {first[to]}")


if __name__ == "__main__":
    main()
