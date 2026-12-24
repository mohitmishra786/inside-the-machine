"""Check that built targets still match what the book says about them.

Usage: python3 targets/verify.py NAME... [--dir BUILD_DIR]
       python3 targets/verify.py --chapter 05

Runs each program with the cases of spec.toml when it belongs to this
machine. A target with a table [calls] also goes through the analysis of
chapter 5. A target may have its own verify.py, whose function
verify(out, spec, expect) checks further facts.
"""
import argparse
import importlib.util
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "code/common"), str(HERE.parent / "code/ch05")]
import build

failures = []


def expect(what, got, wanted=True):
    ok = got == wanted
    print("ok  " if ok else "FAIL", what)
    if not ok:
        failures.append(what)
        print(f"     got    {got}\n     wanted {wanted}")


def check_runs(program, spec):
    for case in spec.get("run", []):
        with tempfile.TemporaryDirectory() as d:
            for name, text in case.get("files", {}).items():
                pathlib.Path(d, name).write_text(text, encoding="ascii", newline="\n")
            p = subprocess.run([program, *case["args"]], cwd=d, capture_output=True,
                               text=True, input=case.get("input", ""), timeout=20)
        label = f"{program.name} " + " ".join(case["args"])
        expect(f"{label}: status", p.returncode, case["status"])
        if "output" in case:
            expect(f"{label}: output", p.stdout, case["output"])


def check_analysis(program, stripped, spec):
    import findmain
    import findstarts
    import rank
    names = findstarts.true_starts(program)
    where = {n: a for a, all_names in names.items() for n in all_names}
    own, facts = spec["calls"], spec["facts"]
    expect("functions kept by the compiler", sorted(set(own) - set(where)), [])
    expect("functions inlined everywhere", sorted(set(facts["inlined"]) & set(where)), [])

    view = findstarts.open_view(stripped)
    first = findmain.find_main(view[0], view[1])
    expect("main found from the entry point", names[first], ["main"])
    found = findstarts.in_text(view[0], findstarts.combined(*view))
    expect("starts that are no function", sorted(found - names.keys()), [])
    expect("own functions missed", sorted(n for n in own if where[n] not in found), [])
    table = findstarts.unwind(*view)
    expect("own functions without unwind data",
           sorted(n for n in own if where[n] not in table), sorted(facts["no_unwind"]))
    functions = rank.describe(view)
    got = {names[a][0]: sorted(names[b][0] for b in functions[a].calls)
           for a in functions if names[a][0] in own}
    expect("call graph", got, {n: sorted(calls) for n, calls in own.items()})
    expect("strings", [s for s in facts["strings"] if s.encode() + b"\0" not in view[0].data], [])


def verify(name, out):
    spec = build.spec_of(name)
    system = out.name.split("-")[-1]
    if system not in spec["build"]["systems"]:
        return
    if out.name == build.machine():
        for v in spec["build"].get("variant", [{"name": ""}]):
            if system in v.get("systems", spec["build"]["systems"]) and v.get("run", True):
                suffix = ".exe" if system == "windows" else ""
                check_runs(out / f"{name}{v['name']}{suffix}", spec)
    if system == "linux" and "calls" in spec:
        check_analysis(out / name, out / f"{name}.stripped", spec)
    own = HERE / name / "verify.py"
    if own.exists():
        module_spec = importlib.util.spec_from_file_location(f"verify_{name}", own)
        module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(module)
        module.verify(out, spec, expect)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("name", nargs="*")
    p.add_argument("--chapter")
    p.add_argument("--dir", type=pathlib.Path, default=HERE.parent / "build" / build.machine())
    a = p.parse_args()
    for name in a.name + (build.of_chapter(a.chapter) if a.chapter else []):
        before = len(failures)
        verify(name, a.dir.resolve())
        print(f"{name}: {len(failures) - before} failures")
    sys.exit(bool(failures))


main()
