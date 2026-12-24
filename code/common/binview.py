"""Instructions and imports of a program, read through objdump."""
import bisect
import collections
import re
import subprocess

Insn = collections.namedtuple("Insn", "addr op args")


def tool(*command):
    p = subprocess.run(command, capture_output=True, text=True, check=True)
    return p.stdout.splitlines()


def disassemble(path):
    """All instructions in address order, and the name of each PLT stub."""
    insns, imports = [], {}
    for s in tool("objdump", "-dw", "--no-show-raw-insn", path):
        m = re.match(r"\s*([0-9a-f]+):\t(?:addr32 |notrack )*(\S+)\s*(.*)", s)
        if m:
            args = re.sub(r"\s*//.*", "", m[3])  # objdump's notes on Arm64
            insns.append(Insn(int(m[1], 16), m[2], args.strip()))
            continue
        m = re.match(r"([0-9a-f]+) <(\w+)@plt>:", s)
        if m:
            imports[int(m[1], 16)] = m[2]
    return insns, imports


def target(insn):
    """The address a direct call or jump goes to, or None."""
    m = re.match(r"(?:0x)?([0-9a-f]+)\b(?: <|$)", insn.args.split(", ")[-1])
    return int(m[1], 16) if m and is_branch(insn) else None


def is_call(insn):
    return insn.op in ("call", "bl")


def is_branch(insn):
    return is_call(insn) or insn.op[0] == "j" or \
        insn.op == "b" or insn.op.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz"))


def addresses(insns, fixed=False):
    """Yield (instruction, address) for each address the code computes.

    x86-64 needs one instruction. A program linked for a fixed address may
    also use a plain constant, which in any other program is just a number.
    Arm64 needs two instructions: adrp sets the page, and an add or a load
    that uses the same register supplies the rest.
    """
    page = {}
    for insn in insns:
        op, args = insn.op, insn.args
        m = re.search(r"# (?:0x)?([0-9a-f]+)", args)
        if op.startswith("lea") and m:
            yield insn, int(m[1], 16)
        m = re.match(r"\$0x([0-9a-f]+),%[er]", args)
        if fixed and op == "mov" and m:
            yield insn, int(m[1], 16)
        m = re.match(r"\w+, \[?(x\d+), #(0x[0-9a-f]+|\d+)", args)
        if op in ("add", "ldr") and m and m[1] in page:
            yield insn, page[m[1]] + int(m[2], 0)
        if is_call(insn):  # a call may change x0 to x18
            page = {r: v for r, v in page.items() if int(r[1:]) > 18}
        elif not op.startswith(("st", "cmp", "cb", "tb")):
            for r in re.findall(r"\b[wx](\d+)", args.split("[")[0] if op == "ldp"
                                else args.split(",")[0]):
                page.pop("x" + r, None)
        m = re.match(r"(x\d+), (?:0x)?([0-9a-f]+)", args)
        if op == "adrp" and m:
            page[m[1]] = int(m[2], 16)


def owner(starts, addr):
    """The start from a sorted list that addr belongs to."""
    i = bisect.bisect_right(starts, addr)
    return starts[i - 1] if i else None
