"""Tests for chapter 12. Run them with: make test-ch12"""
import os
import pathlib
import random
import shutil
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import pack
import segments
import testing
import unpack
from testing import BUILD, run


def round_trip():
    random.seed(12)
    for size in (0, 1, 3, 4, 128, 129, 5000, 70000):
        for letters in (1, 2, 40, 256):
            data = bytes(random.randrange(letters) for _ in range(size))
            if unpack.decode(pack.encode(data), size) != data:
                return f"{size} bytes of {letters} kinds"
    return ""


def same_segments(made, original):
    """Every loaded byte of the program is back."""
    a, b = ([(s.address, s.flags, s.in_memory, d[s.offset:s.offset + s.in_file])
             for s in segments.segments(d) if s.type == segments.LOAD] for d in (made, original))
    head = slice(64, None)  # the ELF header no longer names the sections
    a[0], b[0] = (*a[0][:3], a[0][3][head]), (*b[0][:3], b[0][3][head])
    return "" if a == b else "the segments differ"


def static(name):
    with tempfile.TemporaryDirectory() as d:
        p = run(sys.executable, CH / "unpack.py", BUILD / f"{name}.packed", f"{d}/out")
        if p.returncode:
            return p.stderr
        return same_segments(pathlib.Path(d, "out").read_bytes(), (BUILD / f"{name}.plain").read_bytes())


def dumped(name, upx=False):
    """The same script unpacks the book's own packer and UPX."""
    with tempfile.TemporaryDirectory() as d:
        packed = BUILD / f"{name}.packed"
        if upx:
            packed = pathlib.Path(d, "packed")
            p = run("upx", "-q", "-o", packed, BUILD / f"{name}.plain")
            if p.returncode:
                return p.stdout + p.stderr
        p = run("gdb", "-q", "-batch", "-x", CH / "dump.py", "--args", packed, "3", cwd=d,
                env={**os.environ, "OUT": f"{d}/memory"}, timeout=300)
        plain = (BUILD / f"{name}.plain").read_bytes()
        entry = segments.header(plain).entry
        # UPX runs a few instructions behind the code first, see the chapter.
        if not upx and f"original entry point {entry:#x}" not in p.stdout:
            return p.stdout + p.stderr
        made = run(sys.executable, CH / "rebuild.py", f"{d}/memory", f"{d}/out")
        if made.returncode:
            return made.stderr
        got, wanted = run(f"{d}/out", "3").stdout, run(BUILD / name, "3").stdout
        if got != wanted:
            return repr(got)
        return "" if upx else same_segments(pathlib.Path(d, "out").read_bytes(), plain)


def without_mark():
    """upx -d needs its mark. The dump does not, see the chapter."""
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(BUILD / "crate.plain", f"{d}/plain")
        run("upx", "-q", "-o", f"{d}/a", f"{d}/plain")
        pathlib.Path(d, "b").write_bytes(pathlib.Path(d, "a").read_bytes().replace(b"UPX!", b"YES!"))
        results = [run("upx", "-t", f"{d}/{n}").returncode == 0 for n in "ab"]
    return "" if results == [True, False] else str(results)


testing.main({"decode undoes encode": (round_trip,), "crate unpacked without running": (static, "crate"),
              "crate dumped": (dumped, "crate"), "trunk dumped": (dumped, "trunk"),
              "UPX dumped": (dumped, "crate", True), "UPX without its mark": (without_mark,),
              **testing.labs(CH, {1: "txt", 2: "py"})})
