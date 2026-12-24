"""Check an answer to a lab of chapter 7.

Usage: python3 code/ch07/check.py N [FILE]

Without FILE it checks the file in code/ch07/exercises/.
"""
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ATLAS = HERE.parents[1] / "targets/atlas/src/atlas.h"
sys.path[:0] = [str(HERE.parents[1] / "targets"), str(HERE.parent / "common")]
import build
import elf


# ANCHOR: layout
def layout(header, struct):
    """Offset and size of each field, as the compiler sees them."""
    with tempfile.TemporaryDirectory() as d:
        source, obj = pathlib.Path(d, "a.c"), pathlib.Path(d, "a.o")
        source.write_text(f'#include "{header}"\nstruct {struct} x;\n')
        subprocess.run(["gcc", "-g", "-c", source, "-o", obj], check=True)
        out = subprocess.run(["gdb", "-q", "-batch", obj, "-ex",
                              f"ptype /o struct {struct}"],
                             capture_output=True, text=True).stdout
    fields = re.findall(r"^/\* +(\d+)[^|]*\| +(\d+) \*/ .*;", out, re.M)
    total = re.search(r"total size.*?(\d+)", out)
    return [(int(at), int(size)) for at, size in fields], total and int(total[1])
# ANCHOR_END: layout


def lab1(path):
    passed = True
    for struct in ("place", "atlas"):
        try:
            mine, total = layout(path.resolve(), struct)
        except subprocess.CalledProcessError:
            print("the header does not compile")
            return False
        wanted, whole = layout(ATLAS, struct)
        right = len(set(mine) & set(wanted))
        extra = len(set(mine) - set(wanted))
        print(f"struct {struct}: {right} of {len(wanted)} fields right, {extra} wrong, "
              f"size {total} {'right' if total == whole else 'wrong'}")
        passed &= mine == wanted and total == whole
    return passed


def lab2(path):
    """One line for each table: ADDRESS_OF_TABLE ADDRESS_OF_FUNCTION."""
    lines = [s.split("#")[0].split() for s in path.read_text(encoding="utf-8").splitlines()]
    given = {int(w[0], 16): int(w[1], 16) for w in lines if len(w) == 2 and w[0] != "?"}
    program = elf.Elf.open(HERE.parents[1] / "build" / build.machine() / "orchard")
    pointers = {r.offset: r.addend for r in program.relocations()}
    slot = 8 * build.spec_of("orchard")["facts"]["slot"]
    # A symbol _ZTV names a table, and the functions start 16 bytes behind it.
    tables = [s.value + 16 for s in program.symbols() if s.name.startswith("_ZTV") and s.section]
    wanted = {t: pointers[t + slot] for t in tables}
    print(f"{len(given.items() & wanted.items())} of {len(wanted)} lines right, "
          f"{len(given.items() - wanted.items())} wrong")
    return given == wanted


def main():
    number = int(sys.argv[1])
    suffix = {1: "h", 2: "txt"}[number]
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / f"exercises/ex{number}.{suffix}"
    passed = {1: lab1, 2: lab2}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
