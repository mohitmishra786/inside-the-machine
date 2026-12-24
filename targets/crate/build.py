"""Build a static program and pack it. The packed file is for the reader."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def build(src, out, run):
    name = src.parent.name
    run("gcc", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-no-pie", "-o", out / name, "main.c", cwd=src)
    run("strip", "-o", out / f"{name}.plain", out / name)
    run(sys.executable, ROOT / "code/ch12/pack.py", out / f"{name}.plain", out / f"{name}.packed")
