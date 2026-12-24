"""Log the calls of one function of a program with Frida.

Usage: python3 trace.py ADDRESS DISCOUNT PROGRAM < INPUT

DISCOUNT is subtracted from every result. 0 changes nothing.
"""
import pathlib
import sys
import threading

import frida

HOOK = pathlib.Path(__file__).with_name("hook.js").read_text(encoding="utf-8")


def show(message, _):
    print(message.get("payload", message), file=sys.stderr, flush=True)


def main():
    address, discount, program = int(sys.argv[1], 16), int(sys.argv[2]), sys.argv[3]
    ended = threading.Event()
    # ANCHOR: trace
    pid = frida.spawn(program, stdio="inherit")
    session = frida.attach(pid)
    session.on("detached", lambda *_: ended.set())
    script = session.create_script(HOOK)
    script.on("message", show)
    script.load()
    script.exports_sync.hook(address, discount)
    frida.resume(pid)
    # ANCHOR_END: trace
    ended.wait(30)


main()
