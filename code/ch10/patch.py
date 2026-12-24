"""Decide a conditional jump once and for all, in a copy of a program.

Usage: python3 code/ch10/patch.py PROGRAM ADDRESS always|never COPY
"""
import pathlib
import shutil
import sys

CODE = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CODE / "common"), str(CODE / "ch05")]
import binview
import elf
import findstarts

NOP = {elf.X86_64: b"\x90", elf.AARCH64: bytes.fromhex("1f2003d5")}


# ANCHOR: patch
def decided(program, insn, size, taken):
    """The bytes that replace one conditional jump."""
    nop = NOP[program.machine]
    if not taken:
        return nop * (size // len(nop))
    if program.machine == elf.AARCH64:  # b, distance in instructions
        away = (binview.target(insn) - insn.addr) // 4 & 0x3ffffff
        return (0x14000000 | away).to_bytes(4, "little")
    code = program.read(insn.addr, size)
    if size == 2:                       # jmp with a distance of 1 byte
        return b"\xeb" + code[1:]
    return b"\x90\xe9" + code[2:]       # jmp with a distance of 4 bytes
# ANCHOR_END: patch


def reachable(view, start):
    """How many instructions of a function can run."""
    program, insns, _ = view
    starts = sorted(findstarts.unwind(*view))
    inside = [i for i in insns if binview.owner(starts, i.addr) == start
              and i.op != "cs" and not i.op.startswith(("nop", "xchg", "data16", "udf"))]
    code = {i.addr: i for i in inside}
    after = dict(zip([i.addr for i in insns], [i.addr for i in insns[1:]]))
    todo, seen = [start], set()
    while todo:
        at = todo.pop()
        while at in after and at not in code and at < inside[-1].addr:
            at = after[at]  # skip nop
        if at in seen or at not in code:
            continue
        seen.add(at)
        insn = code[at]
        jump = binview.is_branch(insn) and not binview.is_call(insn)
        if jump:
            todo.append(binview.target(insn))
        if insn.op not in ("jmp", "b", "ret"):
            todo.append(after[at])
    return len(seen)


def main():
    path, at, choice, copy = sys.argv[1], int(sys.argv[2], 16), *sys.argv[3:]
    view = program, insns, _ = findstarts.open_view(path)
    start = binview.owner(sorted(findstarts.unwind(*view)), at)
    n = next(n for n, i in enumerate(insns) if i.addr == at)
    if binview.target(insns[n]) is None or insns[n].op in ("jmp", "b", "call", "bl", "jecxz"):
        raise SystemExit("there is no conditional jump at this address")
    new = decided(program, insns[n], insns[n + 1].addr - at, choice == "always")
    shutil.copy(path, copy)
    section = next(s for s in program.code() if s.addr <= at < s.addr + s.size)
    with open(copy, "r+b") as f:
        f.seek(section.offset + at - section.addr)
        f.write(new)
    for name, p in ("before", path), ("after", copy):
        print(f"{name}: {reachable(findstarts.open_view(p), start)} instructions can run")


if __name__ == "__main__":
    main()
