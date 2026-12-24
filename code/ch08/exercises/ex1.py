"""Lab 8.1: log every call of one function.

harbour serves twelve ships. For each one it calls a function with three
integers. Print "call A B C" for every call. Run the check with
make exercise CH=08 N=1, or the script alone from the main directory:

  gdb -q -batch -x code/ch08/started.py -x code/ch08/exercises/ex1.py \
      --args build/$(uname -m)-linux/harbour.stripped 1
"""
FUNCTION = 0x0  # its address in the file


class Call(gdb.Breakpoint):
    def stop(self):
        # arg(0), arg(1) and number() come from started.py.
        return False


Call(f"*{base + FUNCTION:#x}", internal=True)
gdb.execute("continue")
