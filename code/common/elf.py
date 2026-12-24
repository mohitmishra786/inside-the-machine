"""The parts of a 64-bit little-endian ELF file that this book uses.

Takes bytes, so it works on a program, on an object file, and on a member
of a static library.
"""
import collections
import struct

Section = collections.namedtuple("Section", "name type flags addr offset size link info")
Symbol = collections.namedtuple("Symbol", "name type section value size")
Reloc = collections.namedtuple("Reloc", "offset type symbol addend")

X86_64, AARCH64 = 62, 183
SYMTAB, RELA, NOBITS = 2, 4, 8
EXEC = 4
FUNC, IFUNC = 2, 10
RELATIVE = {X86_64: 8, AARCH64: 1027}


def text_at(data, offset):
    return data[offset:data.index(b"\0", offset)].decode()


class Elf:
    def __init__(self, data):
        if data[:6] != b"\x7fELF\x02\x01":
            raise ValueError("not a 64-bit little-endian ELF file")
        self.data = data
        kind, self.machine = struct.unpack_from("<2H", data, 16)
        self.fixed = kind == 2  # loads at the addresses it was linked for
        self.entry, _, table = struct.unpack_from("<3Q", data, 24)
        count, names = struct.unpack_from("<2H", data, 60)
        raw = [struct.unpack_from("<2I4Q2I", data, table + 64 * i) for i in range(count)]
        base = raw[names][4]
        self.sections = [Section(text_at(data, base + r[0]), *r[1:]) for r in raw]

    @classmethod
    def open(cls, path):
        with open(path, "rb") as f:
            return cls(f.read())

    def section(self, name):
        return next(s for s in self.sections if s.name == name)

    def code(self):
        """The sections that hold instructions."""
        return [s for s in self.sections if s.flags & EXEC and s.type != NOBITS]

    def content(self, s):
        return self.data[s.offset:s.offset + s.size]

    def read(self, addr, size):
        """The bytes at an address of the loaded program, or None."""
        for s in self.sections:
            if s.type != NOBITS and s.addr and s.addr <= addr < s.addr + s.size:
                at = s.offset + addr - s.addr
                return self.data[at:min(at + size, s.offset + s.size)]
        return None

    def symbols(self):
        out = []
        for s in self.sections:
            if s.type != SYMTAB:
                continue
            strings = self.sections[s.link].offset
            for at in range(s.offset, s.offset + s.size, 24):
                name, info, _, section, value, size = struct.unpack_from("<I2BH2Q", self.data, at)
                out.append(Symbol(text_at(self.data, strings + name), info & 15,
                                  section, value, size))
        return out

    def relocations(self, section=None):
        """All RELA entries, or those that apply to one section number."""
        out = []
        for s in self.sections:
            if s.type != RELA or section not in (None, s.info):
                continue
            for at in range(s.offset, s.offset + s.size, 24):
                offset, info, addend = struct.unpack_from("<2Qq", self.data, at)
                out.append(Reloc(offset, info & 0xffffffff, info >> 32, addend))
        return out
