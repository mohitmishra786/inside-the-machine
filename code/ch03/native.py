"""Read the Mach-O or PE build of tally with headers.c and with the system's tool.

Usage: python3 code/ch03/native.py [OUT_DIR]

Keeps a copy of the program, because the chapter reads its bytes on Linux.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common")]
import native
from native import BUILD, MAC, tool

PROGRAM = "tally" if MAC else "tally.exe"
HEADERS = BUILD / ("headers" if MAC else "headers.exe")


def build_headers():
    source = HERE / "headers.c"
    if MAC:
        tool("cc", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", source, "-o", HEADERS)
    else:
        tool("cl", "/nologo", "/std:c17", "/O2", "/W4", "/WX", source, f"/Fe:{HEADERS}",
             f"/Fo:{BUILD / 'headers.obj'}")


def system_view(path):
    """What the tool of the system says, reduced to the lines we compare."""
    if MAC:
        keep = r"\s*(entryoff|segname|vmaddr|fileoff|filesize|maxprot|initprot|name /)"
        return [s.strip() for s in tool("otool", "-l", path) if re.match(keep, s)]
    keep = r".*(entry point|name$|virtual size|virtual address|size of raw|file pointer to raw|\.dll$)"
    return [s.strip() for s in tool("dumpbin", "/nologo", "/headers", "/dependents", path)
            if re.match(keep, s)]


def entry_of(view):
    if MAC:
        return next(int(s.split()[1]) for s in view if s.startswith("entryoff"))
    return next(int(s.split()[0], 16) for s in view if "entry point" in s)


def check(files):
    ours, theirs = files["headers"], files["system"].splitlines()
    problems = []
    if int(re.search(r"entry (0x\w+)", ours)[1], 16) != entry_of(theirs):
        problems.append("the entry points differ")
    names = {"__PAGEZERO", "__TEXT", "__LINKEDIT"} if MAC else {".text", ".rdata", ".data", ".reloc"}
    if missing := names - {s.split()[0] for s in ours.splitlines()}:
        problems.append(f"ranges without {missing}")
    if not re.search(r"needs /usr/lib/libSystem" if MAC else r"needs VCRUNTIME140", ours):
        problems.append("no C library")
    return problems


def main():
    build_headers()
    path = BUILD / PROGRAM
    files = {"headers": "\n".join(tool(HEADERS, path)) + "\n",
             "system": "\n".join(system_view(path)) + "\n",
             PROGRAM + ".bin": path.read_bytes()}
    if MAC:
        fat = BUILD / "tally-fat"
        tool("cc", "-O2", "-arch", "x86_64", "-arch", "arm64",
             native.ROOT / "targets/tally/src/tally.c", "-o", fat)
        files["imports"] = "\n".join(s.strip() for s in tool("nm", "-u", path)) + "\n"
        files["fixups"] = "\n".join("{:14}{:10}{:14}{:8}{}".format(*s.split()) for s in
                                    tool("xcrun", "dyld_info", "-fixups", path)[2:] if len(s.split()) == 5) + "\n"
        files["fat"] = "\n".join(tool("xxd", "-l", "48", fat) + tool("lipo", "-archs", fat)) + "\n"
    native.save("ch03", files, check)


main()
