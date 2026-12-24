"""Let angr find the codes that open a checker, by looking at what it prints.

Usage: python3 solve.py BINARY LENGTH WORD

WORD is a text that the program prints when it is happy, such as "opens".
"""
import logging
import sys

import angr
from angr import claripy

logging.disable(logging.WARNING)


# ANCHOR: solve
def solve(path, length, word):
    project = angr.Project(path, auto_load_libs=False)
    code = claripy.BVS("code", length * 8)
    state = project.factory.full_init_state(args=[str(path), code])
    for byte in code.chop(8):
        state.solver.add(byte >= 0x20, byte <= 0x7e)    # printable
    search = project.factory.simulation_manager(state)
    search.explore(find=lambda s: word in s.posix.dumps(1),
                   avoid=lambda s: b"usage" in s.posix.dumps(2))
    if not search.found:
        return []
    return search.found[0].solver.eval_upto(code, 100, cast_to=bytes)
# ANCHOR_END: solve


def main():
    path, length, word = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
    for code in sorted(solve(path, length, word)) or [b"no code found"]:
        print(code.decode())


if __name__ == "__main__":
    main()
