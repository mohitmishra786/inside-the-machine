"""Describe every function of a stripped program and connect them.

Usage: python3 code/ch05/rank.py STRIPPED [--string TEXT] [--dot]

Prints one line per function: size, callers, calls to other functions,
imports and strings. --string shows the calls that lead from main to the
function that uses a string. --dot writes the call graph for Graphviz.
"""
import argparse
import collections
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "common"))
import binview
import elf
import findmain
import findstarts


class Function:
    def __init__(self, start, end):
        self.start, self.size = start, end - start
        self.callers, self.calls = set(), set()
        self.imports, self.strings = [], []


def string_at(program, addr):
    """The printable text at an address in .rodata, or None."""
    ro = program.section(".rodata")
    if not ro.addr <= addr < ro.addr + ro.size:
        return None
    raw = program.read(addr, ro.size).split(b"\0")[0]
    good = len(raw) > 1 and all(c in b"\n\t" or 32 <= c < 127 for c in raw)
    return raw.decode() if good else None


# ANCHOR: table_at
def table_at(slots, addr):
    """The pointers of the table at addr. A wide gap ends the table."""
    out, last = [], addr
    for at in sorted(a for a in slots if a >= addr):
        if addr not in slots or at - last > 16:
            break
        out.append(slots[at])
        last = at
    return out
# ANCHOR_END: table_at


def describe(view):
    """Start address to Function, with every edge filled in."""
    program, insns, imports = view
    starts = sorted(findstarts.in_text(program, findstarts.combined(*view)))
    text = program.section(".text")
    ends = starts[1:] + [text.addr + text.size]
    functions = {a: Function(a, b) for a, b in zip(starts, ends)}
    relative = elf.RELATIVE[program.machine]
    slots = {r.offset: r.addend for r in program.relocations() if r.type == relative}

    def inside(addr):
        return text.addr <= addr < text.addr + text.size

    def connect(f, to):
        if to in functions and to != f.start:
            f.calls.add(to)
            functions[to].callers.add(f.start)

    # ANCHOR: edges
    for insn in insns:
        to = binview.target(insn)
        if to is None or not inside(insn.addr):
            continue
        f = functions[binview.owner(starts, insn.addr)]
        if to in imports:
            f.imports.append(imports[to])
        else:
            connect(f, to)  # a call, or a jump to another function
    for insn, addr in binview.addresses(insns, program.fixed):
        if not inside(insn.addr):
            continue
        f = functions[binview.owner(starts, insn.addr)]
        text_used = string_at(program, addr)
        if text_used:
            f.strings.append(text_used)
        for to in [addr] + table_at(slots, addr):
            connect(f, to)
    # ANCHOR_END: edges
    return functions


# ANCHOR: path
def path(functions, start, goal):
    """The shortest chain of calls from start to goal."""
    before, queue = {start: None}, collections.deque([start])
    while queue and goal not in before:
        for to in sorted(functions[queue[0]].calls - before.keys()):
            before[to] = queue[0]
            queue.append(to)
        queue.popleft()
    chain = [goal] if goal in before else []
    while chain and before[chain[-1]] is not None:
        chain.append(before[chain[-1]])
    return chain[::-1]
# ANCHOR_END: path


def own(functions, main):
    """main and everything that it can reach."""
    seen, todo = set(), [main]
    while todo:
        a = todo.pop()
        if a not in seen:
            seen.add(a)
            todo += functions[a].calls
    return sorted(seen)


def show_table(functions, chosen):
    print("address  size callers calls imports strings  first string")
    order = sorted(chosen, key=lambda a: (-len(functions[a].strings),
                                          -len(functions[a].imports), a))
    for a in order:
        f = functions[a]
        first = re.sub(r"\n.*", "", f.strings[0], flags=re.S)[:22] if f.strings else ""
        print(f"{a:#7x} {f.size:5} {len(f.callers):7} {len(f.calls):5} "
              f"{len(f.imports):7} {len(f.strings):7}  {first}".rstrip())


def main():
    p = argparse.ArgumentParser()
    p.add_argument("program")
    p.add_argument("--string")
    p.add_argument("--dot", action="store_true")
    a = p.parse_args()
    view = findstarts.open_view(a.program)
    functions = describe(view)
    first = findmain.find_main(view[0], view[1])
    if a.string:
        users = [f for f in functions.values() if any(a.string in s for s in f.strings)]
        for f in users:
            chain = path(functions, first, f.start)
            print(" -> ".join(f"{x:#x}" for x in chain))
            print("calls:", " ".join(f"{x:#x}" for x in sorted(f.calls)))
            print("imports:", " ".join(f.imports))
    elif a.dot:
        print("digraph calls {")
        for x in own(functions, first):
            for y in sorted(functions[x].calls):
                print(f'  "{x:#x}" -> "{y:#x}";')
        print("}")
    else:
        show_table(functions, own(functions, first))


if __name__ == "__main__":
    main()
