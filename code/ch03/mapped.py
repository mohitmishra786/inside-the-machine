"""Show how the system laid out a running program, relative to its base.

Usage: python3 code/ch03/mapped.py PROGRAM
"""
import pathlib
import subprocess
import sys
import time


# ANCHOR: mapped
def mapped(program):
    """The lines of /proc/PID/maps while the program waits for input."""
    with subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as p:
        maps, before = pathlib.Path(f"/proc/{p.pid}/maps"), None
        while (now := maps.read_text()) != before or "libc" not in now:
            if p.poll() is not None:
                raise RuntimeError(f"{program} ended early")
            before = now
            time.sleep(0.2)
        p.stdin.close()
    return [s.split(None, 5) for s in now.splitlines()]
# ANCHOR_END: mapped


def main():
    name = pathlib.Path(sys.argv[1]).resolve()
    rows, base = mapped(name), None
    print(f"{'memory from':>12}{'to':>10}  may{'file at':>10}")
    for row in rows:
        start, end = (int(x, 16) for x in row[0].split("-"))
        own = len(row) > 5 and row[5].strip() == str(name)
        if own and base is None:
            base = start
        if base is None or not own and start != last:
            continue
        print(f"{start - base:#12x}{end - base:#10x}  {row[1][:3]}"
              f"{int(row[2], 16):#10x}" + ("" if own else "  not from the file"))
        last = end
        if not own:
            break


main()
