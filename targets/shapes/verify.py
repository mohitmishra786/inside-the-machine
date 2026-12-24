"""The offsets of struct item, read from the code of worth and count_of."""
import re
import subprocess


def code_of(program, name):
    text = subprocess.run(["objdump", "-d", "--no-show-raw-insn", f"--disassemble={name}", program],
                          capture_output=True, text=True, check=True).stdout
    return "\n".join(re.findall(r"^ +[0-9a-f]+:\t(.*)$", text, re.M))


def verify(out, spec, expect):
    if not out.name.endswith("linux"):
        return
    where, code = spec["facts"]["item_offsets"], code_of(out / "shapes", "worth")
    wanted = {where[n] for n in ("count", "price", "next")}
    if out.name.startswith("x86_64"):
        found = {int(x, 16) for x in re.findall(r"(0x[0-9a-f]+)\(%rdi\)", code)}
    else:
        found = {int(x) for x in re.findall(r"\[x\d+, #(\d+)\]", code)}
        # One ldp reads price and next.
        found |= {int(x) + 8 for x in re.findall(r"ldp.*\[x\d+, #(\d+)\]", code)}
    expect("offsets in worth", found, wanted)
