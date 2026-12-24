"""List jumps that go from one function to the start of another.

Usage: python3 code/ch10/tails.py PROGRAM

A function that ends in a call to another one often ends in a jump instead.
Someone who looks for call instructions only does not see it.
"""
import pathlib
import sys

CODE = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CODE / "common"), str(CODE / "ch05")]
import binview
import findstarts


# ANCHOR: tails
def tail_calls(view):
    """Yield (address of the jump, its function, where it goes)."""
    program, insns, imports = view
    starts = sorted(findstarts.unwind(*view))
    for insn in insns:
        to = binview.target(insn)
        inside = binview.owner(starts, insn.addr)
        if to in starts and to != inside and not binview.is_call(insn):
            yield insn.addr, inside, to
# ANCHOR_END: tails


def main():
    for at, inside, to in tail_calls(findstarts.open_view(sys.argv[1])):
        print(f"{at:#x}: a jump from function {inside:#x} to {to:#x}")


if __name__ == "__main__":
    main()
