"""Find the classes of a C++ program without symbols.

Usage: python3 code/ch07/classes.py PROGRAM

Every class with virtual functions has a type_info object. Its first field
points into a table of the C++ library, and that takes a relocation with a
name. From there the script finds the name of the class, its base class, and
the tables of virtual functions that point to the type_info.
"""
import pathlib
import re
import struct
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import elf

DYNSYM = 11


def import_names(program):
    """The names in .dynsym, by number."""
    s = next(s for s in program.sections if s.type == DYNSYM)
    strings = program.sections[s.link].offset
    return [elf.text_at(program.data, strings + struct.unpack_from("<I", program.data, at)[0])
            for at in range(s.offset, s.offset + s.size, 24)]


# ANCHOR: classes
def classes(program):
    """Yield (address of type_info, name, base or None, tables)."""
    names, relocs = import_names(program), program.relocations()
    fixed = elf.RELATIVE[program.machine]
    pointers = {r.offset: r.addend for r in relocs if r.type == fixed}
    infos = {r.offset: names[r.symbol] for r in relocs
             if r.symbol and "class_type_info" in names[r.symbol]}
    for info, kind in sorted(infos.items()):
        name = elf.text_at(program.read(pointers[info + 8], 256), 0)
        base = pointers.get(info + 16) if "__si_" in kind else None
        tables = [at + 8 for at, to in pointers.items() if to == info
                  and at - 16 not in infos]
        yield info, name, base, tables, pointers
# ANCHOR_END: classes


def main():
    program = elf.Elf.open(sys.argv[1])
    code = {s.addr: s.addr + s.size for s in program.code()}
    found = list(classes(program))
    names = {info: name for info, name, *_ in found}
    for info, name, base, tables, pointers in found:
        # The name is mangled: its length, then the letters.
        plain = re.sub(r"^\d+", "", name)
        parent = re.sub(r"^\d+", "", names.get(base, "")) if base else ""
        print(f"{plain}{' : ' + parent if parent else ''}, type_info at {info:#x}")
        for table in tables:
            print(f"  table at {table:#x}")
            slot = table
            while any(a <= pointers.get(slot, 0) < b for a, b in code.items()):
                print(f"    +{slot - table:<#5x} {pointers[slot]:#x}")
                slot += 8


if __name__ == "__main__":
    main()
