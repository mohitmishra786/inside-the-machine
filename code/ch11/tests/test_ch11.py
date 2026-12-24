"""Tests for chapter 11. Run them with: make test-ch11"""
import pathlib
import sys

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH), str(CH.parent / "ch05")]
import elf
import findstarts
import gofuncs
import panics
import testing
from testing import BUILD, run


def symbols(name):
    return {s.name: s.value for s in elf.Elf.open(BUILD / name).symbols() if s.type == elf.FUNC}


def go_names():
    """The table of the stripped program has the names of the symbol table."""
    for name in ("ferry", "parade"):
        want = symbols(name)
        got = {}  # a function and its wrapper have the same name
        for at, n, _ in gofuncs.functions((BUILD / f"{name}.stripped").read_bytes()):
            got.setdefault(n, set()).add(at)
        both = got.keys() & want.keys()
        if len(both) < 1000 or any(want[n] not in got[n] for n in both):
            return f"{name}: {len(both)} names in both"
        if missing := [n for n in want if n.startswith("main.") and n not in got]:
            return f"{name}: missing {missing}"
    return ""


def go_texts():
    p = run(sys.executable, CH / "gotexts.py", BUILD / "ferry.stripped", "main.")
    wanted = ("cars on board", "cars that wait", "metres left")
    return "" if all(f"main.main: {t}\n" in p.stdout for t in wanted) else p.stdout + p.stderr


def rust_panics():
    at = symbols("ledger")
    main = next(a for n, a in at.items() if n.startswith("_ZN6ledger4main17h"))
    found = set(panics.users(findstarts.open_view(BUILD / "ledger.stripped"), "src/"))
    return "" if len(found) == 2 and {f[0] for f in found} == {main} else str(found)


testing.main({"names from the table of Go": (go_names,), "texts of a Go program": (go_texts,),
              "places where Rust can panic": (rust_panics,), **testing.labs(CH, {1: "txt", 2: "txt"})})
