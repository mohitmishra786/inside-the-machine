"""Tests for chapter 3. Run them with: make test-ch03"""
import pathlib
import re
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import testing
from testing import BUILD, ROOT, VARIANTS, WARN, run

RESULTS = ROOT / "results/ch03"
FILES = {"ELF": BUILD / "tally", "PE": RESULTS / "x86_64-windows/tally.exe.bin",
         "PE on Arm64": RESULTS / "aarch64-windows/tally.exe.bin",
         "Mach-O": RESULTS / "x86_64-macos/tally.bin", "Mach-O on Arm64": RESULTS / "aarch64-macos/tally.bin"}


def like_readelf(out):
    """The ranges of headers and those of readelf must be the same."""
    ours = [[int(x, 16) for x in s.split()[1:5]] for s in out.splitlines() if s.startswith("LOAD")]
    theirs = []
    for s in run("readelf", "-lW", BUILD / "tally").stdout.splitlines():
        if m := re.match(r"\s+LOAD\s+(0x\w+) (0x\w+) 0x\w+ (0x\w+) (0x\w+)", s):
            at, to, n, room = (int(x, 16) for x in m.groups())
            theirs.append([at, n, to, room])
    return ours == theirs and len(ours) > 1


def headers(variant):
    with tempfile.TemporaryDirectory() as d:
        program, cut = pathlib.Path(d, "headers"), pathlib.Path(d, "cut")
        built = run(*VARIANTS[variant], *WARN, "-o", program, CH / "headers.c")
        if built.returncode:
            return built.stderr
        # Linked for a fixed address, so addresses and file offsets differ.
        run("gcc", "-no-pie", "-o", cut, ROOT / "targets/tally/src/tally.c")
        out = run(program, cut)
        if out.returncode or "needs libc.so.6" not in out.stdout:
            return f"fixed address: {out.stdout}{out.stderr}"
        for name, path in FILES.items():
            whole = path.read_bytes()
            out = run(program, path)
            if out.returncode or not out.stdout.startswith(name.split()[0]) or "needs " not in out.stdout:
                return f"{name}: {out.stdout}{out.stderr}"
            if name == "ELF" and not like_readelf(out.stdout):
                return f"differs from readelf: {out.stdout}"
            for size in (0, 1, 3, 40, 63, 64, 100, 200, 300, 400):
                cut.write_bytes(whole[:size])
                out = run(program, cut)
                if out.returncode != 1 or not out.stderr.startswith("headers: "):
                    return f"{name} cut at {size}: {out.returncode} {out.stderr[:300]}"
            for at in range(4, 512, 3):  # damage the headers one byte at a time
                cut.write_bytes(whole[:at] + b"\xff" + whole[at + 1:])
                out = run(program, cut)
                if out.returncode not in (0, 1) or "runtime error" in out.stderr:
                    return f"{name} byte {at}: {out.returncode} {out.stderr[:300]}"
    return ""


testing.main({**{f"headers, {v}": (headers, v) for v in VARIANTS},
              **testing.labs(CH, {1: "txt", 2: "txt"})})
