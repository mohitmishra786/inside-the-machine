"""Lab 10.1: restore the graph of maze.

unflatten.py follows a value only through instructions that copy it. In maze
each block computes the next state from the one before. Look at one block in
the listing, and then complete update. Try it with

    python3 code/ch10/unflatten.py PROGRAM ADDRESS code/ch10/exercises/ex1.py

and check it with: make exercise CH=10 N=1
"""
from unflatten import place, read


def update(insn, known):
    """Change known as this instruction does, and return True.

    insn has the fields op and args, as objdump prints them. read(text,
    known) gives the value of an operand or None, and place(text) the key of
    a register in known. Return False for all other instructions.
    """
    return False
