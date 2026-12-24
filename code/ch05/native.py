"""Find function starts in the Mach-O or PE build of depot.

Usage: python3 code/ch05/native.py [OUT_DIR]

macOS:   LC_FUNCTION_STARTS, which survives strip, against nm
Windows: the exception table .pdata, against the linker map
"""
import pathlib
import re
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import native
from native import BUILD, MACHINE, tool


# ANCHOR: macho
def macho(name):
    """Starts from the stripped file, names from the other one."""
    dump = tool("xcrun", "dyld_info", "-function_starts", BUILD / f"{name}.stripped")
    starts = {int(m[1], 16) for s in dump if (m := re.match(r"\s*(0x[0-9A-Fa-f]+)", s))}
    names = {int(m[1], 16): m[2] for s in tool("nm", "-n", BUILD / name)
             if (m := re.match(r"([0-9a-f]+) [tT] _(\w+)", s))}
    return starts, {a: n for a, n in names.items() if n != "_mh_execute_header"}
# ANCHOR_END: macho


# ANCHOR: pe
def pe(name):
    """Starts from .pdata, names from the map that the linker wrote."""
    dump = tool("dumpbin", "/nologo", "/pdata", BUILD / f"{name}.exe")
    starts = {int(m[1], 16) for s in dump
              if (m := re.match(r"\s+[0-9A-F]{8} ([0-9A-F]{8})\b", s))}
    own, base = {}, 0
    for s in (BUILD / f"{name}.map").read_text().splitlines():
        if m := re.search(r"Preferred load address is ([0-9a-f]+)", s):
            base = int(m[1], 16)
        m = re.match(r"\s0001:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{16}) f\s+(?:i )?(\S+)$", s)
        if m and m[3].endswith(".obj") and ":" not in m[3]:
            own[int(m[2], 16) - base] = m[1]
    return starts, own
# ANCHOR_END: pe


def report(starts, names):
    out = [f"{len(names)} own functions, {len(starts)} entries in the table"]
    for a in sorted(names):
        out.append(f"{a:#x} {names[a]:14} {'listed' if a in starts else 'not listed'}")
    return "\n".join(out) + "\n"


def check(files):
    """The facts that the chapter states about the table of this system."""
    text = files["starts"]
    spec = native.build.spec_of("depot")
    missed = sorted(re.findall(r"^0x\w+ (\S+) +not listed$", text, re.M))
    listed = set(re.findall(r"^0x\w+ (\S+) +listed$", text, re.M))
    problems = []
    if missed != sorted(spec["tables"][MACHINE]):
        problems.append(f"functions not listed: {missed}")
    if absent := set(spec["calls"]) - listed - set(missed):
        problems.append(f"functions absent from the program: {sorted(absent)}")
    own, entries = map(int, re.match(r"(\d+) own functions, (\d+) entries", text).groups())
    if own != entries if native.MAC else entries < 500:
        problems.append(f"{entries} entries for {own} own functions")
    return problems


native.save("ch05", {"starts": report(*(macho if native.MAC else pe)("depot"))}, check)
