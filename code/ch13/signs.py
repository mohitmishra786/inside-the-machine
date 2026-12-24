"""Look for the marks that checks against debuggers leave in a program.

Usage: python3 code/ch13/signs.py PROGRAM...

Prints a line for each program with at least one mark. A program of more than
one megabyte is searched only for texts, because the listing takes long.
"""
import concurrent.futures
import pathlib
import re
import subprocess
import sys

CODE = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CODE / "common")]
import binview
import elf

TEXTS = {"reads its status": rb"/proc/(self|%d|%u|%i)/status|TracerPid"}


# ANCHOR: signs
def signs(path):
    """Return the marks as a list of short texts."""
    data = pathlib.Path(path).read_bytes()
    found = [what for what, text in TEXTS.items()
             if re.search(text, data)]
    if b"\0ptrace\0" in data:
        found.append("calls ptrace")
    return found + (["reads its code"] if reads_code(path) else [])


def reads_code(path):
    """Is an address of code used to load single bytes?"""
    if pathlib.Path(path).stat().st_size > 1 << 20:
        return False
    program = elf.Elf.open(path)
    insns, _ = binview.disassemble(path)
    text = program.section(".text")
    where = {insn.addr: i for i, insn in enumerate(insns)}
    for insn, address in binview.addresses(insns):
        if text.addr <= address < text.addr + text.size:
            near = insns[where[insn.addr] + 1:][:16]
            if loads_byte(near, target(insn)):
                return True
    return False
# ANCHOR_END: signs


def target(insn):
    """The register that an instruction writes."""
    name = insn.args.split(",")[-1 if "%" in insn.args else 0]
    return name.strip().lstrip("%").split()[0]


def loads_byte(near, register):
    """Follow copies of the address until a byte is read through one."""
    names = {register}
    for insn in near:
        used = set(re.findall(r"\w+", insn.args.partition("(")[2] or insn.args.partition("[")[2]))
        if names & used and insn.op.startswith(("movzb", "ldrb")):
            return True
        if names & used and insn.op == "lea":
            names.add(target(insn))
    return False


def line(path):
    try:
        with open(path, "rb") as f:
            found = signs(path) if f.read(6) == b"\x7fELF\x02\x01" else []
    except (OSError, subprocess.CalledProcessError, StopIteration):
        return ""
    return f"{pathlib.Path(path).name}: {', '.join(found)}\n" if found else ""


def main():
    with concurrent.futures.ProcessPoolExecutor() as pool:
        print(*pool.map(line, sys.argv[1:], chunksize=4), sep="", end="")


if __name__ == "__main__":
    main()
