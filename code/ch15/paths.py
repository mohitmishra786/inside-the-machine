"""Count the states that reach the end of thicket in angr.

Usage: python3 paths.py BINARY [ADDRESS]

With ADDRESS, states that arrive there are joined into one.
"""
import logging
import sys

import angr
from angr import claripy

logging.disable(logging.WARNING)
LENGTH = 8


def start(path):
    """The program with eight unknown printable characters as its argument."""
    project = angr.Project(path, auto_load_libs=False)
    code = claripy.BVS("charm", LENGTH * 8)
    state = project.factory.full_init_state(args=[str(path), code])
    for byte in code.chop(8):
        state.solver.add(byte >= 0x20, byte <= 0x7e)
    return project, state, code


# ANCHOR: count
def search(path, meeting=None):
    """Return the number of states at the end, and a charm."""
    project, state, code = start(path)
    sm = project.factory.simulation_manager(state)
    while sm.active:
        if all(s.addr == meeting for s in sm.active):
            sm.merge()
            sm.step()
        else:                   # those that have arrived wait
            sm.step(selector_func=lambda s: s.addr != meeting)
    ended = sm.deadended
    done = [s for s in ended if b"holds" in s.posix.dumps(1)]
    found = done[0].solver.eval(code, cast_to=bytes) if done else None
    return len(ended), found
# ANCHOR_END: count


def main():
    ended, found = search(sys.argv[1], *(int(a, 0) for a in sys.argv[2:]))
    print(f"{ended} states at the end, {'found a charm' if found else 'found nothing'}")
    print(found.decode() if found else "", file=sys.stderr)


if __name__ == "__main__":
    main()
