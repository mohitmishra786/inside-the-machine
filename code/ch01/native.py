"""Look for the two passwords in the Mach-O or PE builds.

Usage: python3 code/ch01/native.py [OUT_DIR]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common"), str(HERE)]
import native
import scan
from native import BUILD, MAC, tool

SUFFIX = "" if MAC else ".exe"


def places(name, word):
    data = (BUILD / (name + SUFFIX)).read_bytes()
    return sum(word in text for _, text in scan.scan(data))


def imports(name):
    program = BUILD / (name + SUFFIX)
    if MAC:
        return "\n".join(s.strip() for s in tool("nm", "-u", program))
    return "\n".join(s.strip() for s in tool("dumpbin", "/nologo", "/imports", program) if ".dll" in s)


def main():
    lines = []
    for name in ("gate", "latch"):
        word = native.build.spec_of(name)["facts"]["password"]
        lines.append(f"{name + SUFFIX}: {places(name, word)} strings contain {word}")
    files = {"strings": "\n".join(lines) + "\n",
             "imports": f"{'gate' + SUFFIX}\n{imports('gate')}\n"}
    native.save("ch01", files, lambda f: [] if "gate" + SUFFIX + ": 1 " in f["strings"]
                and "latch" + SUFFIX + ": 0 " in f["strings"] else ["the number of strings"])


main()
