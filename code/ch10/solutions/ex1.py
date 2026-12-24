"""Lab 10.1, solution.

Why it works: each block loads the state, combines it with a constant by
exclusive or, and stores the result. The loop started with a known state, so
the result is known too. x86-64 names the target last and uses it as an
operand. Arm64 names it first and has two operands after it.

The common wrong answer forgets that a value can be unknown, and the script
stops with an error in a block that uses exclusive or for something else.
"""
from unflatten import place, read


def update(insn, known):
    if insn.op in ("xor", "eor"):
        args = [a.strip() for a in insn.args.split(",")]
        to = args[-1] if insn.op == "xor" else args[0]
        a, b = (read(x, known) for x in args[-2:])
        known[place(to)] = None if None in (a, b) else a ^ b
        return True
    return False
