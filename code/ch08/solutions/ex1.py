"""Lab 8.1, solution.

Why it works: main calls one function with three small numbers in every round
of its loop. The breakpoint is set before the program runs and prints the
arguments each time. stop returns False, so gdb goes on without a prompt.

The common wrong answer reads the registers after a normal break in the middle
of the function. By then the compiler may have used them for other values.
"""
FUNCTION = 0x1290 if x86 else 0x980


class Call(gdb.Breakpoint):
    def stop(self):
        print("call", *(number(arg(n)) for n in range(3)))
        return False


Call(f"*{base + FUNCTION:#x}", internal=True)
gdb.execute("continue")
