"""Lab 5.3: find functions in a program that has no unwind data.

The checker removes .eh_frame from depot and courier and calls starts() on
each. It wants every function that comes from the source of the program, and
no wrong answer. It also shows the result for a static program, which holds
much code written in assembly. That one is not judged.

    make exercise CH=05 N=3
"""
import binview
import findstarts


def starts(program, insns, imports):
    """The set of addresses in .text where a function starts.

    program  an elf.Elf
    insns    all instructions, in address order, with addr, op and args
    imports  address of each PLT stub and the name of its function
    """
    return findstarts.calls(program, insns, imports)
