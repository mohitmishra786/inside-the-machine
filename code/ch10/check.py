"""Check the answer to lab 10.1.

Usage: python3 code/ch10/check.py 1 [FILE]

Without FILE it checks the file in code/ch10/exercises/.
"""
import pathlib
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(HERE.parent / "common"), str(ROOT / "targets")]
import build
import elf
import unflatten

BUILD = ROOT / "build" / build.machine()


def wanted(name):
    spec = tomllib.loads((ROOT / f"targets/{name}/spec.toml").read_text(encoding="utf-8"))
    return {s: set(after) for s, after in spec["facts"]["graph"].items()}


def recovered(name, function, more=unflatten.update):
    symbols = {s.name: s.value for s in elf.Elf.open(BUILD / name).symbols()}
    found = unflatten.Function(BUILD / f"{name}.stripped", symbols[function], more)
    return {unflatten.show(s): set(map(unflatten.show, after)) for s, _, after in found.graph()}


def lab1(path):
    got, graph = recovered("maze", "wander", unflatten.load(path).update), wanted("maze")
    right = sum(got.get(s) == after for s, after in graph.items())
    print(f"{right} of {len(graph)} states have the right successors")
    return got == graph


def main():
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "exercises/ex1.py"
    passed = {1: lab1}[int(sys.argv[1])](path.resolve())
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


if __name__ == "__main__":
    main()
