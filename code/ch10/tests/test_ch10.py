"""Tests for chapter 10. Run them with: make test-ch10"""
import ctypes
import pathlib
import random
import re
import shutil
import subprocess
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH), str(CH.parent / "ch05")]
import check
import elf
import findstarts
import reveal
import tails
import testing
from testing import BUILD, ROOT, WARN, run

TEXTS = ["ticket is valid", "wrong ticket", "usage: cloak TICKET"]


def symbols(name):
    return {s.name: s.value for s in elf.Elf.open(BUILD / name).symbols()}


def bakery():
    """order jumps to both kinds of delivery, and two functions are one."""
    at = symbols("bakery")
    found = {(a, b) for _, a, b in tails.tail_calls(findstarts.open_view(BUILD / "bakery.stripped"))}
    if not {(at["order"], at["by_van"]), (at["order"], at["on_foot"])} <= found:
        return str(found)
    lto = symbols("bakery.lto")
    if at["pieces"] == at["minutes"] or lto["pieces"] != lto["minutes"]:
        return "pieces and minutes are not merged as expected"
    return "order" * ("order" in lto)


def texts():
    program = elf.Elf.open(BUILD / "cloak.stripped")
    found = [t for _, t in reveal.texts(program.content(program.section(".rodata")))]
    return "" if set(TEXTS) <= set(found) else str(found)


def floss():
    """FLOSS finds two of the three texts. The third needs the other result."""
    if not shutil.which("floss"):
        return "" if testing.MACHINE.startswith("aarch64") else "there is no floss"
    p = run("floss", "-q", "--no", "static", "--", ROOT / "build/tools/cloak.exe", timeout=600)
    return "" if [t in p.stdout for t in TEXTS] == [False, True, True] else \
        p.stdout + p.stderr + f"status {p.returncode}"


def graph():
    got, wanted = check.recovered("cloak", "grade"), check.wanted("cloak")
    return "" if got == wanted else str(got)


def same_function():
    """The flattened function and the plain one agree."""
    with tempfile.TemporaryDirectory() as d:
        lib = pathlib.Path(d, "both.so")
        src = ROOT / "targets/cloak/src"
        p = run("gcc", *WARN, "-O1", "-shared", "-fPIC", "-o", lib, src / "cloak.c", src / "grade_plain.c")
        if p.returncode:
            return p.stderr
        both = ctypes.CDLL(str(lib))
        random.seed(10)
        for _ in range(20000):
            text = bytes(random.choice(b"0123456789-x") for _ in range(random.randrange(9)))
            if both.grade(text) != both.grade_plain(text):
                return repr(text)
    return ""


def patched():
    """Without the branch that never runs, the program answers as before."""
    program = BUILD / "cloak.stripped"
    start = symbols("cloak")["verdict"]
    view = findstarts.open_view(program)
    jump = next(i for i in view[1] if i.addr >= start and re.match(r"j[^m]|b\.|cb|tb", i.op))
    # Which way is right? Exactly one of the two choices keeps every answer.
    tickets = ["777"] + [str(random.randrange(10 ** 6)) for _ in range(150)]
    kept = []
    with tempfile.TemporaryDirectory() as d:
        for choice in ("always", "never"):
            copy = pathlib.Path(d, choice)
            p = run(sys.executable, CH / "patch.py", program, f"{jump.addr:x}", choice, copy)
            if p.returncode:
                return p.stderr
            if all(subprocess.run([program, t], capture_output=True).stdout
                   == subprocess.run([copy, t], capture_output=True).stdout for t in tickets):
                kept.append(choice)
    return "" if len(kept) == 1 else str(kept)


def never():
    with tempfile.TemporaryDirectory() as d:
        p = run("gcc", *WARN, "-O2", "-o", f"{d}/never", CH / "never.c")
        out = run(f"{d}/never").stdout or "no output"
    return "" if out == "true for 0 of 4294967296 values\n" else p.stderr + out


testing.main({"bakery is optimised as the text says": (bakery,), "texts are decoded": (texts,),
              "FLOSS decodes two of the texts": (floss,), "the graph of grade": (graph,),
              "flattened and plain agree": (same_function,), "patched program": (patched,),
              "the condition is never true": (never,), **testing.labs(CH, {1: "py"})})
