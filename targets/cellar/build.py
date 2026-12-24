"""Build cellar. A generator writes the table it compares against."""
import tempfile

FLAGS = ["-std=c17", "-O2", "-no-pie", "-fno-pic", "-Wall", "-Wextra", "-Werror"]


def build(src, out, run):
    with tempfile.TemporaryDirectory() as d:
        run("gcc", *FLAGS, src / "gen.c", "-o", f"{d}/gen")
        with open(f"{d}/target.h", "w") as f:
            f.write(run(f"{d}/gen", capture_output=True, text=True).stdout)
        run("gcc", *FLAGS, f"-I{d}", src / "cellar.c", "-o", out / "cellar")
    run("strip", "-o", out / "cellar.stripped", out / "cellar")
