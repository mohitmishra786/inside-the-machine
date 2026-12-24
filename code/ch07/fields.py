"""List the fields that functions read and write through one parameter.

Usage: python3 code/ch07/fields.py PROGRAM ADDRESS[:N]...

ADDRESS is the start of a function, in hexadecimal, or its name if the
program has symbols. N is the number of the parameter, 1 if it is missing.
The script follows copies of the pointer from register to register, in the
order of the listing. It does not follow jumps, calls or copies in memory.
"""
import collections
import pathlib
import re
import subprocess
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import elf

Use = collections.namedtuple("Use", "offset size kind address code")
X86_ARGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
X86_KEPT = {"rbx", "rbp", "r12", "r13", "r14", "r15"}


def whole(register):
    """The 64-bit name of a register: eax, ax and al are parts of rax."""
    r = register.lstrip("%")
    if m := re.fullmatch(r"(r\d+)[dwb]?", r):
        return m[1]
    if m := re.fullmatch(r"[re]?([abcd])[xl]", r):
        return f"r{m[1]}x"
    if m := re.fullmatch(r"[re]?(si|di|bp|sp)l?", r):
        return "r" + m[1]
    if m := re.fullmatch(r"[wx](\d+)", r):
        return "x" + m[1]
    return r


# ANCHOR: width
def x86_width(op, args):
    """How many bytes an instruction reads or writes in memory."""
    if m := re.match(r"mov[sz]([bwl])", op):
        return {"b": 1, "w": 2, "l": 4}[m[1]]
    if op.startswith("cvtss"):
        return 4
    if op.endswith(("ss", "sd")):
        return 4 if op.endswith("ss") else 8
    registers = [a for a in args if a.startswith("%")]
    if registers:
        r = registers[0].lstrip("%")
        if r.startswith("xmm"):
            return 8 if op in ("movq", "movlps", "movhps") else 16
        if r.startswith("e") or r.endswith("d"):
            return 4
        if r.endswith(("l", "b")):
            return 1
        return 8 if r.startswith("r") and not r.endswith("w") else 2
    return {"b": 1, "w": 2, "l": 4, "q": 8}[op[-1]]
# ANCHOR_END: width


def split(args):
    """Split at the commas that are not inside brackets."""
    return re.findall(r"(?:[^,(\[]|\([^)]*\)|\[[^\]]*\])+", args.replace(", ", ","))


def x86_uses(insns, base):
    """Follow the registers in base through a function."""
    for addr, op, text in insns:
        args = split(text.split(" #")[0].strip())
        for i, a in enumerate(args):
            m = re.fullmatch(r"(-?0x[0-9a-f]+)?\((%\w+)(,%\w+,\d)?\)", a)
            if not m or whole(m[2]) not in base or op.startswith(("lea", "nop")):
                continue
            last = i == len(args) - 1 and (len(args) > 1 or op.startswith(("inc", "dec", "neg", "not")))
            kind = "read" if not last or op.startswith(("cmp", "test")) else \
                "write" if op.startswith("mov") else "change"
            yield Use(int(m[1] or "0", 16), x86_width(op, args), kind + (" [i]" if m[3] else ""),
                      addr, f"{op} {text}")
        if op.startswith("call"):
            base &= X86_KEPT
        elif args and args[-1].startswith("%") and not op.startswith(("cmp", "test", "push", "j")):
            to = whole(args[-1])
            loaded = "(" in args[0] and any(whole(r) in base for r in re.findall(r"\((%\w+)\)", args[0]))
            if op == "mov" and args[0].startswith("%") and whole(args[0]) in base:
                base.add(to)
            elif not (op == "mov" and loaded and to in base):  # p = p->next keeps the struct
                base.discard(to)


def arm_uses(insns, base):
    for addr, op, text in insns:
        args = split(text.split("//")[0].strip())
        for i, a in enumerate(args):
            m = re.fullmatch(r"\[(x\d+)(?:,#(-?\w+))?(,[wx]\d+.*)?\]!?", a)
            if not m or m[1] not in base or not op.startswith(("ld", "st")):
                continue
            size = {"b": 1, "h": 2}.get(op[-1]) or (4 if op.endswith("sw") else
                                                   {"w": 4, "s": 4, "q": 16}.get(args[0][0], 8))
            kind = ("read" if op.startswith("ld") else "write") + (" [i]" if m[3] else "")
            for n in range(i if op in ("ldp", "stp") else 1):
                yield Use(int(m[2] or "0", 0) + n * size, size, kind, addr, f"{op} {text}")
        if op in ("bl", "blr"):
            base &= {f"x{n}" for n in range(19, 29)}
        elif args and re.fullmatch(r"[wx]\d+", args[0]) and not op.startswith(("st", "cmp", "cb", "tb")):
            for to in (args[:2] if op == "ldp" else args[:1]):
                loaded = op.startswith("ld") and any(r in base for r in re.findall(r"\[(x\d+)", args[-1]))
                if op == "mov" and args[1] in base:
                    base.add(whole(to))
                elif not (loaded and to in base):
                    base.discard(whole(to))


def listing(program, address):
    """The instructions of one function, up to the next one."""
    image = elf.Elf.open(program)
    names = {s.name: s for s in image.symbols() if s.type == elf.FUNC and s.size}
    if address in names:
        start, end = names[address].value, names[address].value + names[address].size
    else:
        start = int(address, 16)
        text = image.section(".text")
        end = min([s for s in starts(program) if s > start] + [text.addr + text.size])
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", f"--start-address={start:#x}",
                          f"--stop-address={end:#x}", program], capture_output=True, text=True, check=True).stdout
    found = re.findall(r"^ +([0-9a-f]+):\t(\S+)[ \t]*(.*)$", out, re.M)
    return image.machine, [(int(a, 16), op, re.sub(r"\s*<[^>]*>", "", args)) for a, op, args in found]


def starts(program):
    """Function starts from the unwind data, as in chapter 5."""
    out = subprocess.run(["readelf", "--debug-dump=frames", "-wN", program], capture_output=True, text=True).stdout
    return {int(a, 16) for a in re.findall(r"FDE.*pc=([0-9a-f]+)\.\.", out)}


def collect(program, wanted):
    uses = []
    for word in wanted:
        address, _, n = word.partition(":")
        machine, insns = listing(program, address)
        first = int(n or 1) - 1
        if machine == elf.X86_64:
            uses += x86_uses(insns, {X86_ARGS[first]})
        else:
            uses += arm_uses(insns, {f"x{first}"})
    return sorted(uses)


def main():
    print(f"{'offset':>6} {'size':>4}  {'access':10}{'at':>6}  instruction")
    for u in collect(sys.argv[1], sys.argv[2:]):
        code = re.sub(r"\s+", " ", u.code)
        print(f"{u.offset:#6x} {u.size:4}  {u.kind:10}{u.address:6x}  {code}")


if __name__ == "__main__":
    main()
