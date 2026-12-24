"""Remove the flattening from a function and print its original graph.

Usage: python3 code/ch10/unflatten.py PROGRAM ADDRESS [MORE.py]

A flattened function keeps a number, the state, in one place on the stack.
Its main loop reads the state and jumps to the block that belongs to it, and
each block writes the next state. The script follows only constants. It
starts at the main loop with each known state in turn. MORE.py may have a
function update that knows further instructions.
"""
import collections
import importlib.util
import operator
import pathlib
import re
import sys

CODE = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CODE / "common"), str(CODE / "ch05"), str(CODE / "ch07")]
import binview
import findstarts
from fields import whole

COMPARE = {"e": operator.eq, "ne": operator.ne}
COMPARE["eq"] = COMPARE["e"]
UNSIGNED = {"a": operator.gt, "ae": operator.ge, "b": operator.lt, "be": operator.le,
            "hi": operator.gt, "cs": operator.ge, "cc": operator.lt, "ls": operator.le}
SIGNED = {"g": operator.gt, "ge": operator.ge, "l": operator.lt, "le": operator.le,
          "gt": operator.gt, "lt": operator.lt}


def place(text):
    """One name for each register, whatever part of it is used."""
    return whole(text) if re.fullmatch(r"%?\w+", text) else text


def read(text, known):
    """The value of a number, a register or the state, or None."""
    m = re.fullmatch(r"[$#](-?)(0x[0-9a-f]+|\d+)", text)
    if m:
        return int(m[2], 0) * (-1 if m[1] else 1) & 0xffffffff
    return known.get(place(text))


# ANCHOR: copies
def copied(insn):
    """(source, destination) of an instruction that copies a value."""
    if insn.op in ("mov", "movl") and "%" in insn.args:   # x86-64
        return insn.args.rsplit(",", 1)
    if insn.op in ("mov", "ldr"):                         # Arm64
        return insn.args.split(", ", 1)[::-1]
    if insn.op == "str":
        return insn.args.split(", ", 1)
    return None
# ANCHOR_END: copies


def written(insn):
    """The registers that another instruction changes."""
    if "%" in insn.args or insn.op in ("cltq", "cltd", "ret"):
        if insn.op.startswith(("cmp", "test", "push", "j")):
            return []
        last = insn.args.rsplit(",", 1)[-1]
        return [place(last)] if last.startswith("%") else ["rax", "rdx"] if not last else []
    if binview.is_branch(insn) or insn.op.startswith(("cmp", "cmn", "tst", "ccmp", "st", "ret", "nop")):
        return []
    return [place(r) for r in insn.args.split(", ")[:2 if insn.op == "ldp" else 1]]


def update(insn, known):
    """Hook for more instructions. Return True if this one is done."""
    return False


def part(*names):
    """Is one of these the low byte or word of an x86-64 register?"""
    return any(re.fullmatch(r"%([abcd][lhx]|[sd]il?|[sb]pl?|r\d+[bw])", n) for n in names)


# ANCHOR: follow
def follow(insn, known, more):
    """Keep track of constants. known maps a place to its value."""
    if more(insn, known):
        return
    if pair := copied(insn):
        source, to = pair
        value = None if part(source, to) else read(source, known)
        known[place(to)] = value
    else:
        for register in written(insn):
            known[register] = None
# ANCHOR_END: follow


def decide(insn, flags):
    """Is this jump taken? None if we cannot know."""
    if insn.op in ("jmp", "b"):
        return True
    name = insn.op.removeprefix("b.") if insn.op.startswith("b.") else insn.op[1:]
    if None in flags or insn.op.startswith(("cb", "tb")):
        return None
    if name in COMPARE:
        return COMPARE[name](*flags)
    if name in UNSIGNED:
        return UNSIGNED[name](*flags)
    return SIGNED[name](*(v - (v >> 31 << 32) for v in flags)) if name in SIGNED else None


class Function:
    def __init__(self, path, start, more=update):
        view = findstarts.open_view(path)
        starts = sorted(findstarts.unwind(*view))
        insns = [i for i in view[1] if binview.owner(starts, i.addr) == start]
        self.code = {i.addr: i for i in insns}
        self.after = dict(zip(self.code, list(self.code)[1:]))
        self.start, self.more = start, more
        self.slot = self.find_slot(insns)
        writes = collections.Counter(
            r for i in insns if not i.op.startswith(("pop", "ldp"))
            for r in ([place(copied(i)[1])] if copied(i) else written(i)))
        self.often = {r for r, n in writes.items() if n > 1}

    @staticmethod
    def find_slot(insns):
        """The place on the stack that is written most often by a copy."""
        stack = collections.Counter(
            pair[1] for i in insns if (pair := copied(i))
            and re.search(r"\(%rsp\)|\(%rbp\)|\[sp", pair[1]))
        return stack.most_common(1)[0][0]

    # ANCHOR: paths
    def paths(self, at, known):
        """Follow every way from at to the main loop.

        Yield (first instruction of the block, next state). The state None
        means that it is unknown, and "return" that the function ends.
        """
        todo, seen, first = [(at, known, (None, None))], set(), None
        while todo:
            at, known, flags = todo.pop()
            insn = self.code[at]
            loads = copied(insn) and copied(insn)[0] == self.slot
            if loads and at == self.head and seen:
                yield first, known[self.slot]
                continue
            here = at, flags, frozenset(known.items())
            if here in seen:
                continue
            seen.add(here)
            jump = binview.is_branch(insn) and not binview.is_call(insn)
            taken = decide(insn, flags) if jump else None
            search = loads or jump and taken is not None or \
                insn.op.startswith("cmp") and None not in self.compared(insn, known)
            if first is None and not search:
                first = at
            if insn.op == "ret":
                yield first, "return"
                continue
            if insn.op.startswith("cmp"):
                flags = self.compared(insn, known)
            elif not jump:
                follow(insn, known, self.more)
                flags = flags if copied(insn) else (None, None)
            if jump and taken is not False:
                todo.append((binview.target(insn), dict(known), flags))
            if not (jump and taken):
                todo.append((self.after[at], dict(known), flags))
    # ANCHOR_END: paths

    def compared(self, insn, known):
        values = [read(a, known) for a in re.split(r",\s*", insn.args)]
        if len(values) != 2:
            return None, None
        return tuple(values[::-1] if "%" in insn.args else values)

    def enter(self):
        """Walk from the start of the function to the main loop."""
        at, known = self.start, {self.slot: None}
        while True:
            insn = self.code[at]
            pair = copied(insn)
            if pair and pair[0] == self.slot:
                self.head = at
                keep = {r: v for r, v in known.items() if r not in self.often}
                return known[self.slot], keep
            jump = binview.is_branch(insn) and not binview.is_call(insn)
            if not jump:
                follow(insn, known, self.more)
            at = binview.target(insn) if jump else self.after[at]

    # ANCHOR: graph
    def graph(self):
        """Yield (state, address of its block, the states after it)."""
        state, constants = self.enter()
        todo, done = [state], set()
        while todo:
            state = todo.pop(0)
            if state in done or not isinstance(state, int):
                continue
            done.add(state)
            known = {**constants, self.slot: state}
            ways = list(self.paths(self.head, known))
            after = sorted({s for _, s in ways}, key=str)
            todo += after
            yield state, ways[0][0], after
    # ANCHOR_END: graph


def show(state):
    return f"{state:#x}" if isinstance(state, int) else state or "unknown"


def load(path):
    spec = importlib.util.spec_from_file_location("more", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    more = [load(path).update for path in sys.argv[3:]] or [update]
    function = Function(sys.argv[1], int(sys.argv[2], 16), more[0])
    print("state   block   next")
    for state, block, after in function.graph():
        print(f"{show(state)}  {block:#x}  {' or '.join(map(show, after))}")


if __name__ == "__main__":
    main()
