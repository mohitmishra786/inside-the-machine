"""Show how the compiler of this system passes arguments.

Usage: python3 code/ch04/native.py [OUT_DIR]

Compiles calls.c and prints the listing of each function in it.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common")]
import native
from native import BUILD, MAC, tool

ARM = native.MACHINE.startswith("aarch64")
NAMES = ("call_mixed", "call_printf", "make_pair")


def listings():
    """Name of the function to its instructions, one text line each."""
    source, obj = HERE / "calls.c", BUILD / ("calls.o" if MAC else "calls.obj")
    if MAC:
        tool("cc", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-c", source, "-o", obj)
        lines = [s for n in NAMES for s in [f"{n}:"] + [
            t for t in tool("objdump", "-d", "--no-show-raw-insn", "--no-leading-addr",
                            f"--disassemble-symbols=_{n}", obj) if not t.endswith(":")]]
    else:
        tool("cl", "/nologo", "/std:c17", "/O2", "/W4", "/WX", "/GS-", "/c", source, f"/Fo:{obj}")
        lines = tool("dumpbin", "/nologo", "/disasm:nobytes", obj)
    found, name = {}, None
    for s in lines:
        if m := re.match(r"(?:[0-9a-f]* ?<)?_?(\w+)>?:$", s.strip()):
            name = m[1]
        elif name in NAMES and s.startswith((" ", "\t")) and "nop" not in s:
            text = re.sub(r"^\s*[0-9A-F]{8,}: ", "", s)
            text = re.sub(r"\s*(##|;).*", "", text)
            found.setdefault(name, []).append(re.sub(r"\s+", " ", text).strip())
    return found


# What the chapter says about each machine: a pattern for the whole listing.
FACTS = {
    "aarch64-macos": {"call_mixed": r"\[sp\]", "call_printf": r"\[sp"},
    "x86_64-macos": {"call_mixed": r"\$(0x)?5, %r9d", "call_printf": r"\$(0x)?1, %al"},
    "x86_64-windows": {"call_mixed": r"xmm1", "call_printf": r"r8"},
    "aarch64-windows": {"call_mixed": r"d0", "call_printf": r"x2"},
}


def check(files):
    return [f"{name}: no {pattern}" for name, pattern in FACTS[native.MACHINE].items()
            if not re.search(pattern, files[name])]


def main():
    found = listings()
    files = {n: "\n".join("  " + " ".join(s.split(" ", 1)[:1]).ljust(6) + "  " + s.partition(" ")[2]
                          for s in found.get(n, [])) + "\n" for n in NAMES}
    files = {n: "\n".join(s.rstrip() for s in t.splitlines()) + "\n" for n, t in files.items()}
    native.save("ch04", files, check)


main()
