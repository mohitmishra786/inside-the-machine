"""Check an answer to a lab of chapter 5.

Usage: python3 code/ch05/check.py N [FILE]

Without FILE it checks the file in code/ch05/exercises/. The programs must
exist, so run "make ch05" first.
"""
import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / "code/common"), str(HERE), str(ROOT / "targets")]
import build
import findstarts

PROGRAMS = ROOT / "build" / build.machine()


def answers(path):
    """The lines of an answer file, without comments."""
    for s in path.read_text(encoding="utf-8").splitlines():
        words = s.split("#")[0].split()
        if len(words) == 2:
            yield words


def names_of(program):
    return findstarts.true_starts(PROGRAMS / program)


def lab1(path):
    given = dict(answers(path)).get("main", "0")
    right = "main" in names_of("courier").get(int(given, 16), [])
    print(f"main at {given}: {'right' if right else 'wrong'}")
    return right


def lab2(path):
    words = tomllib.loads((ROOT / "targets/courier/spec.toml").read_text())["lab"]["words"]
    truth, right = names_of("courier"), set()
    for addr, name in answers(path):
        real = next((n for n in truth.get(int(addr, 16), []) if n in words), None)
        if real is None:
            print(f"{addr:8} {name:24} no function of the program starts here")
        elif len(name) <= 24 and any(w in name.lower() for w in words[real]):
            right.add(real)
            print(f"{addr:8} {name:24} right, the source says {real}")
        else:
            print(f"{addr:8} {name:24} not accepted")
    print(f"{len(right)} of {len(words)} functions named, 12 needed")
    return len(right) >= 12


def lab3(path):
    spec = importlib.util.spec_from_file_location("answer", path)
    answer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(answer)
    good = True
    for name in ("depot", "courier", "depot-static"):
        names = names_of(name)
        cold = {a for a, n in names.items() if n[0].endswith(".cold")}
        with tempfile.TemporaryDirectory() as d:
            bare = pathlib.Path(d, name)
            subprocess.run(["objcopy", "-R", ".eh_frame", "-R", ".eh_frame_hdr",
                            PROGRAMS / f"{name}.stripped", bare], check=True)
            view = findstarts.open_view(bare)
            found = findstarts.in_text(view[0], answer.starts(*view)) - cold
        wrong = found - names.keys()
        if name.endswith("-static"):
            print(f"{name}: {len(found) - len(wrong)} of {len(names) - len(cold)} functions, "
                  f"{len(wrong)} wrong (not judged)")
            continue
        own = tomllib.loads((ROOT / f"targets/{name}/spec.toml").read_text())["calls"]
        missed = [n for a, all_names in names.items() if a not in found
                  for n in all_names if n in own]
        print(f"{name}: {len(own) - len(missed)} of {len(own)} own functions, {len(wrong)} wrong")
        good &= not missed and not wrong
    return good


def main():
    number = int(sys.argv[1])
    default = HERE / "exercises" / f"ex{number}.{'py' if number == 3 else 'txt'}"
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else default
    passed = {1: lab1, 2: lab2, 3: lab3}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
