"""Run Ghidra without its window.

Usage: python3 code/ch06/ghidra.py PROGRAM OUT_DIR [TYPES NOTES]

Writes functions.c with every decompiled function and uses.txt with the
places that use a text. With NOTES it applies them before that.
"""
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent


def analyze(program, out, types="-", notes=None):
    # ANCHOR: headless
    command = ["-import", program, "-scriptPath", HERE]
    if notes:
        command += ["-postScript", "Apply.java", types, notes]
    command += ["-postScript", "Uses.java", out / "uses.txt",
                "-postScript", "Dump.java", out / "functions.c"]
    with tempfile.TemporaryDirectory() as project:
        command = ["analyzeHeadless", project, "book", *command]
        p = subprocess.run(command, capture_output=True, text=True)
    # ANCHOR_END: headless
    (out / "log.txt").write_text(p.stdout + p.stderr, encoding="utf-8")
    if not (out / "functions.c").exists() or "SCRIPT ERROR" in p.stdout + p.stderr:
        raise RuntimeError((p.stdout + p.stderr)[-3000:])


def function(out, address):
    """The text of one function. address counts from the start of the file."""
    parts = (out / "functions.c").read_text(encoding="utf-8").split("\n// ")
    text = next(s for s in parts if s.lstrip("/ ").startswith(f"{address + 0x100000:08x}"))
    return text.partition("\n")[2].strip("\n") + "\n"


if __name__ == "__main__":
    folder = pathlib.Path(sys.argv[2]).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    analyze(pathlib.Path(sys.argv[1]).resolve(), folder,
            *(pathlib.Path(a).resolve() for a in sys.argv[3:]))
