"""Tests for chapter 16. Run them with: make test-ch16"""
import pathlib
import re
import subprocess
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH), str(CH / "solutions")]
import check
import ex1
import scan
import testing
from testing import BUILD, run


def packed():
    """The file has no sections, and unpacking it gives the plain program."""
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d, "open")
        p = run(sys.executable, CH.parent / "ch12/unpack.py", BUILD / "keeper.packed", out)
        if p.returncode:
            return p.stderr
        ours = run(out, "missing.cfg").stdout
    theirs = run(BUILD / "keeper", "missing.cfg").stdout
    return "" if ours == theirs != "" else ours


def configuration():
    """The configuration says what the text says."""
    got = ex1.read((BUILD / "keeper.cfg").read_bytes())
    return "" if got == {"port": 7117, "station": "north pier", "wait": 50, "rounds": 2,
                         "sensors": ["tide", "wind", "fog"]} else str(got)


def rules():
    """What the text says about the first two rules."""
    others = scan.ordinary()
    first = scan.matches(CH / "first.yar", others)
    if len(first) < 10:
        return f"the first rule matches only {len(first)} files"
    found = scan.matches(CH / "packed.yar", scan.WANTED + others)
    return "" if found == {p for p in scan.WANTED if p.suffix == ".packed"} else str(found)


def harmless():
    """keeper talks to this computer only and leaves nothing behind."""
    before = set(pathlib.Path("/tmp").glob("keeper-*"))
    p = run("strace", "-f", "-e", "trace=connect,openat,mkdir,mkdirat", BUILD / "keeper.packed",
            BUILD / "keeper.cfg")
    addresses = set(re.findall(r'inet_addr\("([^"]+)"\)', p.stderr))
    if addresses != {"127.0.0.1"}:
        return p.stderr
    problem = check.lab3(CH / "solutions/ex3.py")
    left = set(pathlib.Path("/tmp").glob("keeper-*")) - before
    return "" if problem and not left else f"left behind: {left}"


testing.main({"the packed file": (packed,), "the configuration": (configuration,),
              "the rules of the text": (rules,), "what keeper touches": (harmless,),
              **testing.labs(CH, {1: "py", 2: "yar", 3: "py"})})
