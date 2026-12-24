"""Lab 13.1: log a function of a program that does not want to be watched.

hermit calls one function six times with three integers. Print
"whisper A B C" for every call, as unsigned decimal numbers. The program must
behave as it does without gdb. Run the check with make exercise CH=13 N=1, or
the script alone from the main directory:

  gdb -q -batch -x code/ch08/started.py -x code/ch13/exercises/ex1.py \
      --args build/$(uname -m)-linux/hermit.stripped 1
"""
FUNCTION = 0x0  # its address in the file


class Call(gdb.Breakpoint):
    def stop(self):
        print("whisper", *(arg(n) & 0xffffffff for n in range(3)))
        return False


if FUNCTION:
    Call(f"*{base + FUNCTION:#x}", internal=True)
gdb.execute("continue")
