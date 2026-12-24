"""Find main in a stripped Linux program from its entry point.

Usage: python3 code/ch05/findmain.py PROGRAM
"""
import pathlib
import re
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "common"))
import binview
import elf


# ANCHOR: find_main
def find_main(program, insns):
    """The address that _start passes as the first argument."""
    start = [i for i in insns if i.addr >= program.entry][:20]
    stop = next(n for n, i in enumerate(start) if binview.is_call(i))
    for insn, addr in binview.addresses(start[:stop], program.fixed):
        if not re.search(r",%[er]di( |$)|^x0,", insn.args):
            continue
        if insn.op == "ldr":
            addr = slot(program, addr)
        return skip_jump(insns, addr)
    raise ValueError("no first argument found")
# ANCHOR_END: find_main


def slot(program, addr):
    """The pointer that the loader will have stored at addr."""
    for r in program.relocations():
        if r.offset == addr:
            return r.addend
    return struct.unpack("<Q", program.read(addr, 8))[0]


def skip_jump(insns, addr):
    """Static Arm64 programs pass a stub that only jumps to main."""
    first = [i for i in insns if i.addr >= addr and i.op != "bti"][0]
    return binview.target(first) if first.op == "b" else addr


if __name__ == "__main__":
    path = sys.argv[1]
    program = elf.Elf.open(path)
    print(f"entry point  {program.entry:#x}")
    print(f"main         {find_main(program, binview.disassemble(path)[0]):#x}")
