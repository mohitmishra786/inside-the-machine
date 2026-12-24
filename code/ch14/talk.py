"""Start an image on the board of QEMU and type lines into its serial port.

Usage: python3 code/ch14/talk.py IMAGE ADDRESS LINE... [-- OPTION OF QEMU...]

The serial port drops what arrives before the firmware has switched it on, so
we wait for the first line that the firmware sends.
"""
import pathlib
import subprocess
import sys
import threading

BOARD = pathlib.Path(__file__).resolve().parent / "board.sh"


# ANCHOR: talk
def talk(image, address, lines, options=(), seconds=60):
    p = subprocess.Popen([BOARD, image, hex(address), *options],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    alarm = threading.Timer(seconds, p.kill)
    alarm.start()
    said = p.stdout.readline()
    if said:
        p.stdin.write("".join(s + "\n" for s in lines))
        p.stdin.flush()
        said += p.stdout.read()
    p.wait()
    alarm.cancel()
    return said
# ANCHOR_END: talk


if __name__ == "__main__":
    image, address, *lines = sys.argv[1:]
    options = []
    if "--" in lines:
        at = lines.index("--")
        lines, options = lines[:at], lines[at + 1:]
    print(talk(image, int(address, 0), lines, options), end="")
