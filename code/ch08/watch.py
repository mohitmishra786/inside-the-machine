"""Report every change of a 4-byte field and the instruction behind it.

Usage: FIELD=0x404c gdb -q -batch -x started.py -x watch.py kiosk
"""
import os


# ANCHOR: watch
class Change(gdb.Breakpoint):
    old = None

    def stop(self):
        new = memory(self.at)
        if new != self.old:
            print(f"{self.old} -> {new}, "
                  f"stopped at {reg('pc') - base:#x}")
        self.old = new
        return False


field = base + int(os.environ["FIELD"], 16)
change = Change(f"*(int *){field:#x}", gdb.BP_WATCHPOINT,
                gdb.WP_WRITE, True)
change.at, change.old = field, memory(field)
print("in hardware:", change.type == gdb.BP_HARDWARE_WATCHPOINT)
gdb.execute("continue")
# ANCHOR_END: watch
