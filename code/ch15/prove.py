"""Prove that a function of a binary equals a formula, for every input.

Usage: python3 prove.py BINARY ADDRESS

ADDRESS is the address of scramble. We run it on a symbolic number, which
gives one formula for its result, and ask the solver whether that formula can
ever differ from our own. If it cannot, the two are equal everywhere.
"""
import logging
import sys

import angr
from angr import claripy

logging.disable(logging.WARNING)


# ANCHOR: ours
def ours(x):
    x = x ^ claripy.LShR(x, 7)
    x = x * 0x9e3779b1
    x = x ^ claripy.LShR(x, 11)
    return x
# ANCHOR_END: ours


# ANCHOR: prove
def prove(path, address):
    project = angr.Project(path, auto_load_libs=False)
    run = project.factory.callable(
        address, prototype="unsigned int f(unsigned int)")
    x = claripy.BVS("x", 32)
    theirs = run(x)[31:0]   # the formula that the binary computes
    solver = claripy.Solver()
    solver.add(theirs != ours(x))
    difference = solver.eval(x, 1)[0] if solver.satisfiable() else None
    return difference
# ANCHOR_END: prove


def main():
    difference = prove(sys.argv[1], int(sys.argv[2], 0))
    print(f"they differ at {difference:#x}" if difference is not None
          else "equal for every one of the 4,294,967,296 inputs")


if __name__ == "__main__":
    main()
