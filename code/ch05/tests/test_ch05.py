"""Tests for chapter 5. Run them with: make test-ch05"""
import pathlib
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import findstarts
import testing
from testing import BUILD, VARIANTS, WARN, run


def ehlist(name):
    """The table must agree with readelf, and damaged files must fail cleanly."""
    with tempfile.TemporaryDirectory() as d:
        program = pathlib.Path(d, "ehlist")
        built = run(*VARIANTS[name], *WARN, "-o", program, CH / "ehlist.c")
        if built.returncode:
            return built.stderr
        for target in ("depot", "courier"):
            path = BUILD / f"{target}.stripped"
            out = run(program, path)
            got = {int(s, 16) for s in out.stdout.split()}
            view = findstarts.open_view(path)
            if out.returncode or got != findstarts.unwind(*view):
                return f"{target}: wrong starts {out.stderr}"
        whole = path.read_bytes()
        table = view[0].section(".eh_frame_hdr").offset
        cut = pathlib.Path(d, "cut")
        for size in (0, 3, 63, 64, 100, 500, table, table + 11, table + 12, table + 40):
            cut.write_bytes(whole[:size])
            out = run(program, cut)
            if out.returncode != 1 or not out.stderr.startswith("ehlist: "):
                return f"cut at {size}: status {out.returncode} {out.stderr[:300]}"
        for at in range(0, 64):  # damage each byte of the header
            cut.write_bytes(whole[:at] + b"\xff" + whole[at + 1:])
            out = run(program, cut)
            if out.returncode not in (0, 1) or "runtime error" in out.stderr:
                return f"byte {at}: status {out.returncode} {out.stderr[:300]}"
        out = run(program, BUILD / "depot-static.stripped")
        if out.returncode != 1 or "no unwind table" not in out.stderr:
            return "static program: expected a message"
    return ""


testing.main({**{f"ehlist, {v}": (ehlist, v) for v in VARIANTS},
              **testing.labs(CH, {1: "txt", 2: "txt", 3: "py"})})
