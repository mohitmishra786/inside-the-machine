"""Name library functions in a static program by their bytes.

Usage: python3 code/ch05/signatures.py STRIPPED LIBRARY...

A LIBRARY is a static library such as libc.a. With --symbols the script
checks each name against the symbols of the program.
"""
import argparse
import collections
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "common"))
import binview
import elf
import findstarts

LONGEST = 256   # compare at most this many bytes
FEWEST = 16     # and at least this many that the linker does not change

Signature = collections.namedtuple("Signature", "name code fixed")


def members(library):
    """The object files inside a static library."""
    data = pathlib.Path(library).read_bytes()
    if data[:8] != b"!<arch>\n":
        sys.exit(f"{library} is not a static library")
    at = 8
    while at + 60 <= len(data):
        size = int(data[at + 48:at + 58])
        body = data[at + 60:at + 60 + size]
        if body[:4] == b"\x7fELF":
            yield elf.Elf(body)
        at += 60 + size + size % 2


# ANCHOR: linker_edits
def linker_edits(machine, reloc):
    """The byte range that the linker writes for one relocation."""
    before = 0
    if machine == elf.X86_64 and reloc.type in (22, 41, 42):
        before = 3  # the linker may also replace the instruction itself
    width = 8 if machine == elf.X86_64 and reloc.type == 1 else 4
    return range(reloc.offset - before, reloc.offset + width)
# ANCHOR_END: linker_edits


# ANCHOR: make_signatures
def make_signatures(library, mask=True):
    out = []
    for obj in members(library):
        for number, section in enumerate(obj.sections):
            if not section.flags & elf.EXEC:
                continue
            edits = set()
            for r in obj.relocations(number) if mask else []:
                edits.update(linker_edits(obj.machine, r))
            for s in obj.symbols():
                if s.section != number or \
                        s.type not in (elf.FUNC, elf.IFUNC):
                    continue
                size = min(s.size, LONGEST)
                code = obj.content(section)[s.value:s.value + size]
                fixed = [i for i in range(size)
                         if s.value + i not in edits]
                if len(fixed) >= FEWEST:
                    out.append(Signature(s.name, code, fixed))
    return out
# ANCHOR_END: make_signatures


# ANCHOR: match
def match(signatures, program, starts):
    """Address to the set of names whose signature fits there."""
    by_byte = collections.defaultdict(list)
    for s in signatures:
        i = s.fixed[0]
        by_byte[i, s.code[i]].append(s)
    offsets = {i for i, _ in by_byte}
    found = collections.defaultdict(set)
    for start in starts:
        code = program.read(start, LONGEST)
        for i in offsets:
            for s in by_byte.get((i, code[i]), []) if i < len(code) else []:
                if len(code) >= len(s.code) and \
                        all(code[k] == s.code[k] for k in s.fixed):
                    found[start].add(s.name)
    return found
# ANCHOR_END: match


def main():
    p = argparse.ArgumentParser()
    p.add_argument("program")
    p.add_argument("library", nargs="+")
    p.add_argument("--symbols", help="the same program before strip")
    p.add_argument("--no-mask", action="store_true")
    p.add_argument("--rest", action="store_true", help="list what has no name")
    a = p.parse_args()

    view = findstarts.open_view(a.program)
    starts = sorted(findstarts.in_text(view[0], findstarts.combined(*view)))
    signatures = [s for library in a.library
                  for s in make_signatures(library, mask=not a.no_mask)]
    found = match(signatures, view[0], starts)
    print(f"{len(signatures)} signatures, {len(starts)} function starts")
    one = sum(len(n) == 1 for n in found.values())
    print(f"{one} starts have one name, {len(found) - one} have several, "
          f"{len(starts) - len(found)} have none")
    if a.symbols:
        truth = findstarts.true_starts(a.symbols)
        wrong = [x for x in found if not found[x] & set(truth.get(x, []))]
        print(f"{len(wrong)} starts have only wrong names")
        for x in wrong[:5]:
            print(f"  {x:#x} is {truth.get(x, ['nothing'])[0]}, "
                  f"matched {sorted(found[x])[0]}")
    if a.rest:
        for x in starts:
            if x not in found:
                print(f"{x:#x}", *(truth.get(x, ["?"])[:1] if a.symbols else []))


if __name__ == "__main__":
    main()
