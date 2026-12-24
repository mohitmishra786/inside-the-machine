"""Write every program output that chapter 2 prints.

Usage: python3 code/ch02/capture.py [OUT_DIR]
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import capture

COPY = "cp $B/postcard ."


def alone(shown):
    """Run a command that uses /tmp/postcard while no other step does."""
    return shown, f"flock -o /tmp/postcard.lock bash -c 'rm -rf /tmp/postcard; {shown}'"


STEPS = {
    "opening": [(None, COPY), alone("./postcard 2> /dev/null")],
    "trace": [(None, COPY),
              alone("strace -f -e openat,/mkdir,connect -o log ./postcard 2> /dev/null"),
              ("grep -oE '(mkdir|openat|connect).*' log | grep -v RDONLY | fold -sw70", None)],
    "intake": [(None, COPY + "; chmod 755 postcard"),
               ("chmod a-w,a-x postcard", None),
               ("sha256sum postcard > record.txt", None),
               ("cut -c1-64 record.txt", None),
               ("stat -c '%A %s bytes' postcard", None),
               ("file -b postcard | cut -d, -f1-2", None)],
    "changed": [(None, COPY), (None, "sha256sum postcard > record.txt"),
                ("printf x >> postcard", None), ("sha256sum -c record.txt", None)],
    "personality": [(None, COPY),
                    alone("gdb -q -batch -ex run ./postcard 2>&1 | grep random | fold -sw70")],
}

capture.main(__file__, STEPS)
