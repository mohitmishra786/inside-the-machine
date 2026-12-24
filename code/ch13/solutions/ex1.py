"""Lab 13.1: a solution

hermit has three checks, and each needs its own answer:

1. It reads TracerPid from /proc/self/status. We overwrite the name of the
   file in memory with /dev/null, where it finds no such line.
2. It sends itself SIGTRAP and expects its handler to run. gdb takes this
   signal for itself, so we stop there and deliver it by hand.
3. It adds up the code of the function after each call. A breakpoint in a
   debug register leaves the code as it is.

The common wrong answer handles the first two and uses a normal breakpoint.
The first call is then right, and the key is wrong from the second call on.
"""
with open(gdb.current_progspace().filename, "rb") as f:
    FILE = f.read()
PLACES = {"x86_64": 0x1250, "aarch64": 0xa8c}
FUNCTION = PLACES["x86_64" if x86 else "aarch64"]


class Call(gdb.Breakpoint):
    def stop(self):
        print("whisper", *(arg(n) & 0xffffffff for n in range(3)))
        return False


# The text is in a segment whose address equals its place in the file.
name = base + FILE.index(b"/proc/self/status\0")
gdb.selected_inferior().write_memory(name, b"/dev/null\0")
Call(f"*{base + FUNCTION:#x}", type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)
gdb.execute("continue", to_string=True)
gdb.execute("signal SIGTRAP")
