"""Build vault. A generator writes the table it compares against, so the
plain code is never in the source next to the answer."""
import pathlib
import tempfile

FLAGS = ["-std=c17", "-O2", "-no-pie", "-fno-pic", "-Wall", "-Wextra", "-Werror"]


def build(src, out, run):
    with tempfile.TemporaryDirectory() as d:
        run("gcc", *FLAGS, src / "gen.c", src / "scramble.c", "-o", f"{d}/gen")
        with open(f"{d}/target.h", "w") as f:
            f.write(run(f"{d}/gen", capture_output=True, text=True).stdout)
        run("gcc", *FLAGS, f"-I{d}", "-I", src, src / "vault.c", src / "scramble.c", "-o", out / "vault")
    run("strip", "-o", out / "vault.stripped", out / "vault")
