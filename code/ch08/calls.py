"""Print each call of a function with its arguments and its result.

Usage: CHARGE=0x1390 gdb -q -batch -x started.py -x calls.py kiosk
"""
import os


# ANCHOR: calls
class Return(gdb.FinishBreakpoint):
    def stop(self):
        print(f"{self.call} = {number(result())}")
        return False


class Call(gdb.Breakpoint):
    def stop(self):
        show, count, card = arg(0), number(arg(1)), number(arg(2))
        after = Return(gdb.newest_frame(), internal=True)
        after.call = f"charge({text(show)}, {count}, {card})"
        return False


Call(f"*{base + int(os.environ['CHARGE'], 16):#x}", internal=True)
gdb.execute("continue")
# ANCHOR_END: calls
