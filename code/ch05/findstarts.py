"""Find where the functions of a stripped program start, in five ways.

Usage: python3 code/ch05/findstarts.py STRIPPED [WITH_SYMBOLS]

With the second file the script scores each method against the symbols.
"""
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "common"))
import binview
import elf


# ANCHOR: prologues
def prologues(program, insns, imports):
    """Where the frame pointer is saved and then set."""
    found = set()
    for a, b in zip(insns, insns[1:]):
        x86 = (a.op, a.args, b.args) == ("push", "%rbp", "%rsp,%rbp")
        arm = a.op == "stp" and a.args.startswith("x29, x30, [sp, #-")
        if x86 or arm:
            found.add(a.addr)
    return found
# ANCHOR_END: prologues


# ANCHOR: calls
def calls(program, insns, imports):
    """The targets of direct calls."""
    return {binview.target(i) for i in insns if binview.is_call(i)}
# ANCHOR_END: calls


# ANCHOR: unwind
def unwind(program, insns, imports):
    """The start of each range that .eh_frame describes."""
    path = program.path
    dump = binview.tool("readelf", "--debug-dump=frames-interp", path)
    return {int(m[1], 16) for s in dump
            if (m := re.search(r" FDE .* pc=([0-9a-f]+)\.\.", s))}
# ANCHOR_END: unwind


# ANCHOR: pointers
def pointers(program, insns, imports):
    """Code addresses that the program stores or computes."""
    relative = elf.RELATIVE[program.machine]
    stored = {r.addend for r in program.relocations()
              if r.type == relative}
    computed = binview.addresses(insns, program.fixed)
    return stored | {a for _, a in computed}
# ANCHOR_END: pointers


# ANCHOR: all_methods
def combined(*view):
    """Any start that calls, unwind data or a pointer supports."""
    return calls(*view) | unwind(*view) | pointers(*view)
# ANCHOR_END: all_methods


# glibc's start files contain these two without marking them as functions.
UNMARKED = {"call_weak_fn", "__wrap_main"}
METHODS = [prologues, calls, unwind, pointers, combined]


def open_view(path):
    program = elf.Elf.open(path)
    program.path = path
    return program, *binview.disassemble(path)


def in_text(program, addresses):
    text = program.section(".text")
    return {a for a in addresses if a and text.addr <= a < text.addr + text.size}


def true_starts(path):
    """Address to names, for the functions that the symbol table lists."""
    program, names = elf.Elf.open(path), {}
    number = [s.name for s in program.sections].index(".text")
    for s in program.symbols():
        if s.section == number and (s.type in (elf.FUNC, elf.IFUNC) or s.name in UNMARKED):
            names.setdefault(s.value, []).append(s.name)
    return names


def main():
    view = open_view(sys.argv[1])
    if len(sys.argv) == 2:
        for a in sorted(in_text(view[0], combined(*view))):
            print(f"{a:#x}")
        return
    truth = true_starts(sys.argv[2])
    print(f"{len(truth)} functions in .text\n")
    print("method      found  right  missed  wrong")
    missed = {}
    for method in METHODS:
        found = in_text(view[0], method(*view))
        missed[method.__name__] = [truth[a][0] for a in sorted(truth.keys() - found)]
        print(f"{method.__name__:10} {len(found):6} {len(found & truth.keys()):6} "
              f"{len(truth.keys() - found):7} {len(found - truth.keys()):6}")
    if len(truth) > 40:
        return
    for name, names in missed.items():
        print(f"\nmissed by {name}:")
        line = " "
        for n in names or ["nothing"]:
            if len(line) + len(n) > 70:
                print(line)
                line = " "
            line += " " + n
        print(line)


if __name__ == "__main__":
    main()
