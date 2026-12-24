"""Lab 5.3, solution.

Why it works: the code after a ret, a jump or a call that never returns runs
only if a branch leads to it. When no branch in the program does, it is the
start of the next function. After a call this needs padding as a second
sign, because most calls do return.

The common wrong answer takes every instruction after a ret. A function with
an early return has more code after its ret, and a branch from above leads
there.

The rule has a limit. In the static program many of its answers are wrong,
because the cases of a jump table also follow a jump, and the only way in is
the table. The branch instruction does not name them.
"""
import binview
import findstarts

PADDING = {"nop", "nopw", "nopl", "xchg", "data16", "cs", "int3", "udf"}
ENDS = {"ret", "jmp", "b", "br", "hlt", "ud2", "brk"}


def starts(program, insns, imports):
    found = findstarts.calls(program, insns, imports) | {program.entry}
    code = {i.addr for i in insns}
    found |= findstarts.pointers(program, insns, imports) & code
    reached = {binview.target(i) for i in insns if not binview.is_call(i)}

    last, padded = None, False
    for i in insns:
        if i.op in PADDING:
            padded = True
            continue
        ends = last and (last.op in ENDS or binview.is_call(last) and padded)
        if ends and i.addr not in reached:
            found.add(i.addr)
        last, padded = i, False
    return found
