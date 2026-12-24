"""Print the texts that some functions of a Go program use.

Usage: python3 code/ch11/gotexts.py PROGRAM PREFIX...

A Go string is an address and a length. The script looks for code that loads
an address and, right after it, a small number.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common"), str(HERE)]
import binview
import elf
import gofuncs

# A small constant that goes to a register, on x86-64 and on Arm64.
COUNT = re.compile(r"\$(0x[0-9a-f]+),%[er]|[wx]\d+, (?:[wx]zr, )?#(0x[0-9a-f]+)")


# ANCHOR: texts
def texts(program, insns):
    """Yield (address of the code, text) for each pair."""
    where = {insn.addr: n for n, insn in enumerate(insns)}
    for insn, address in binview.addresses(insns):
        for near in insns[where[insn.addr] + 1:][:3]:
            m = COUNT.match(near.args)
            if near.op not in ("mov", "orr") or not m:
                continue
            text = program.read(address, int(m[1] or m[2], 16)) or b""
            if len(text) > 1 and all(32 <= c < 127 for c in text):
                yield insn.addr, text.decode()
                break
# ANCHOR_END: texts


def main():
    program = elf.Elf.open(sys.argv[1])
    insns, _ = binview.disassemble(sys.argv[1])
    table = sorted(gofuncs.functions(program.data))
    starts = [address for address, _, _ in table]
    names = {address: name for address, name, _ in table}
    own = [i for i in insns
           if names.get(binview.owner(starts, i.addr), "").startswith(tuple(sys.argv[2:]))]
    for at, text in texts(program, own):
        print(f"{at:#x}  {names[binview.owner(starts, at)]}: {text}")


if __name__ == "__main__":
    main()
