"""Stop the firmware at a function and print the text that it gets.

Usage: gdb-multiarch -q -batch -x follow.py

BLINK is the address of the function, and RECEIVE that of the function that
reads the serial line. When it is reached, the port is switched on.
"""
import os
import socket

import gdb


def quiet(command):
    return gdb.execute(command, to_string=True)


blink, receive = (int(os.environ[n], 16) for n in ("BLINK", "RECEIVE"))
os.environ["SERIAL"] = "unix:line,server=on,wait=off"
quiet("set pagination off")
quiet("set architecture armv7e-m")
# ANCHOR: follow
quiet("target remote | exec ./board.sh lamp.bin 0x8008000"
      " -S -gdb stdio")
memory = gdb.selected_inferior().read_memory
print("before the start:", bytes(memory(0x20000000, 4)))
quiet(f"thbreak *{receive:#x}")
quiet("continue")
print("after the reset:", bytes(memory(0x20000000, 4)))
line = socket.socket(socket.AF_UNIX)
line.connect("line")
line.sendall(b"SOS\nEAT\n!\n")
quiet(f"hbreak *{blink:#x}")
for _ in range(4):
    quiet("continue")
    r0 = int(gdb.parse_and_eval("$r0"))
    code = bytes(memory(r0, 8)).split(b"\0")[0]
    print(f"r0 = {r0:#010x} {code}")
# ANCHOR_END: follow
quiet("kill")
