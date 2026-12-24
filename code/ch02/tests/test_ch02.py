"""Tests for chapter 2. Run them with: make test-ch02"""
import pathlib
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import testing
from testing import BUILD, VARIANTS, WARN, run


def reach(variant):
    with tempfile.TemporaryDirectory() as d:
        program = pathlib.Path(d, "reach")
        built = run(*VARIANTS[variant], *WARN, "-o", program, CH / "reach.c")
        if built.returncode:
            return built.stderr
        out = run(program, "/nowhere", d)
    rows = dict(s.split("\t") for s in out.stdout.splitlines())
    wanted = {"file in home": "hidden", "project": "writable", "user": "normal"}
    return "" if wanted.items() <= rows.items() and len(rows) == 9 else out.stdout + out.stderr


def traced(name, port):
    """strace shows the file and the port that the source has."""
    out = run("strace", "-f", "-e", "trace=openat,connect,sendto", BUILD / name).stderr
    facts = testing.build.spec_of(name)["facts"]
    good = facts["file"] in out and f"htons({port})" in out and facts["port"] == port
    return "" if good else out


testing.main({**{f"reach, {v}": (reach, v) for v in VARIANTS},
              "trace of postcard": (traced, "postcard", 4711),
              "trace of parcel": (traced, "parcel", 28960),
              **testing.labs(CH, {1: "txt", 2: "txt"})})
