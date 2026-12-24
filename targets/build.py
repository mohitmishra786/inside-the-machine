"""Build targets of the book with the compiler of this machine.

Usage: python3 targets/build.py NAME... [--out DIR]
       python3 targets/build.py --chapter 05

The table [build] in spec.toml says what to build. Each variant gives a
program and a stripped copy. The one with symbols is the answer key, and the
reader works on the other one. A target with special needs has its own
build.py, whose function build(src, out, run) does the work.
"""
import argparse
import concurrent.futures
import importlib.util
import os
import pathlib
import platform
import subprocess
import sys
import tempfile
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
ARCH = {"AMD64": "x86_64", "arm64": "aarch64", "ARM64": "aarch64"}
SYSTEM = platform.system().lower().replace("darwin", "macos")
WARN = ["-Wall", "-Wextra", "-Werror"]


def machine():
    """The directory name for this machine, such as x86_64-linux."""
    return f"{ARCH.get(platform.machine(), platform.machine())}-{SYSTEM}"


def run(*command, cwd=None, **kw):
    command = [str(c) for c in command]
    print("+", *command, flush=True)
    return subprocess.run(command, cwd=cwd, check=True, **kw)


def spec_of(name):
    return tomllib.loads((HERE / name / "spec.toml").read_text(encoding="utf-8"))


def of_chapter(chapter):
    names = sorted(p.parent.name for p in HERE.glob("*/spec.toml"))
    return [n for n in names if chapter in spec_of(n)["chapters"]]


def compile_unix(source, build, flags, obj, src):
    cxx = source.endswith(".cc")
    if SYSTEM == "macos":
        cc = "c++" if cxx else "cc"
    else:
        cc = build.get("cxx", "g++") if cxx else build.get("cc", "gcc")
    extra = build["no_unwind"] if source in build.get("no_unwind_sources", []) else []
    std = "-std=c++17" if cxx else build.get("std", "-std=c17")
    run(cc, std, *flags, *WARN, *extra, "-c", source, "-o", obj, cwd=src)
    return cc


def build_unix(name, build, out, src):
    variants = build.get("variant", [{"name": ""}])
    for v in variants:
        if SYSTEM not in v.get("systems", build["systems"]):
            continue
        program = out / f"{name}{v['name']}"
        with tempfile.TemporaryDirectory() as d:
            objects, linker = [], "cc"
            for source in build["sources"]:
                obj = pathlib.Path(d, pathlib.Path(source).stem + ".o")
                cc = compile_unix(source, build, v.get("flags", ["-O2"]), obj, src)
                linker = cc if source.endswith(".cc") or linker == "cc" else linker
                objects.append(obj)
            run(linker, *v.get("flags", []), *v.get("link", []), *objects, "-o", program,
                *build.get("libs", []), cwd=src)
        run("strip", "-o", f"{program}.stripped", program)


def build_windows(name, build, out, src):
    for v in build.get("variant", [{"name": ""}]):
        if SYSTEM not in v.get("systems", build["systems"]):
            continue
        program = out / f"{name}{v['name']}"
        with tempfile.TemporaryDirectory() as d:
            run("cl", "/nologo", "/std:c17", *v.get("cl", ["/O2"]), "/W4", "/WX",
                *build["sources"], f"/Fe:{program}.exe", f"/Fo:{d}\\",
                "/link", f"/MAP:{program}.map", cwd=src)


def build_target(name, out):
    build = spec_of(name)["build"]
    if SYSTEM not in build["systems"]:
        print(f"{name}: not built on {SYSTEM}")
        return
    own = HERE / name / "build.py"
    if own.exists():
        spec = importlib.util.spec_from_file_location(f"build_{name}", own)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.build(HERE / name / "src", out, run)
    elif SYSTEM == "windows":
        build_windows(name, build, out, HERE / name / "src")
    else:
        build_unix(name, build, out, HERE / name / "src")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("name", nargs="*")
    p.add_argument("--chapter")
    p.add_argument("--out", type=pathlib.Path, default=HERE.parent / "build" / machine())
    a = p.parse_args()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    names = a.name + (of_chapter(a.chapter) if a.chapter else [])
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        jobs = [pool.submit(build_target, n, out) for n in names]
        failed = [j.exception() for j in jobs if j.exception()]
    for e in failed:
        print(e)
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
