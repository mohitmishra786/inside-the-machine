"""Tests for chapter 9. Run them with: make test-ch09"""
import pathlib
import subprocess
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import compare
import skylog
import testing
from testing import BUILD


def samples(n):
    with tempfile.TemporaryDirectory() as d:
        for seed in range(1, n + 1):
            path = pathlib.Path(d, "a.sky")
            subprocess.run([BUILD / "skylog.make", str(seed), path], check=True)
            yield path


def round_trip():
    """Parse and build must give back every byte of 200 files."""
    for i, path in enumerate(samples(200), 1):
        data = path.read_bytes()
        if skylog.build(skylog.parse(data)) != data:
            return f"file {i} differs"
    return ""


def same_readings():
    """The program and the parser must print the same numbers."""
    for i, path in enumerate(samples(40), 1):
        log = skylog.parse(path.read_bytes())
        p = testing.run(BUILD / "skylog", path)
        wanted = [f"{log.stations[s].decode():9} {t / 10:5.1f} C  wind {w:2}  cloud {c}"
                  for _, s, t, w, c in log.readings]
        if [s[18:] for s in p.stdout.splitlines()] != wanted:
            return f"file {i}: {p.stdout[:200]}"
    return ""


def written():
    """The program must accept a file that only our code has written."""
    log = skylog.Log(1, [b"A", b"Long name"], [(0, 1, -5, 3, 2), (60, 0, 271, 0, 8)])
    with tempfile.TemporaryDirectory() as d:
        path = pathlib.Path(d, "a.sky")
        path.write_bytes(skylog.build(log))
        p = testing.run(BUILD / "skylog", path)
    wanted = ("2000-01-01 00:01  Long name  -0.5 C  wind  3  cloud 2\n"
              "2000-01-01 01:01  A          27.1 C  wind  0  cloud 8\n")
    return "" if p.stdout == wanted else p.stdout + p.stderr


def relation():
    files = [p.read_bytes() for p in sorted((BUILD / "samples").glob("*.sky"))]
    found = list(compare.relations(files))
    return "" if "little 32 at 8 = 8 * (little 16 at 4) + 20" in found else str(found)


def started(*command):
    p = subprocess.Popen([str(c) for c in command], stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    return p


def client():
    """Our client and the real server."""
    server = started(BUILD / "buoy", "serve", 7101)
    try:
        p = testing.run(sys.executable, CH / "buoy.py", "ask", 7101, "depth", "drift", "tide")
    finally:
        server.kill()
        server.wait()
    return "" if p.stdout == "depth 41.2\ndrift -0.45\ntide unknown name\n" else p.stdout + p.stderr


def server():
    """The real client and our server."""
    ours = started(sys.executable, CH / "buoy.py", "serve", 7102)
    p = testing.run(BUILD / "buoy", "ask", 7102, "wind", "silence", "salt")
    ours.wait(10)
    return "" if p.stdout == "wind -4.00\nsilence -7.00\nsalt -4.00\n" else p.stdout + p.stderr


testing.main({"200 files survive parse and build": (round_trip,),
              "parser and program print the same": (same_readings,),
              "program reads our own file": (written,), "relation of count and offset": (relation,),
              "our client, real server": (client,), "real client, our server": (server,),
              **testing.labs(CH, {1: "py"})})
