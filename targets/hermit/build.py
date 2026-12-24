"""Build hermit like sentry, and once more with a log for the checker."""
import importlib.util
import pathlib
import struct

ROOT = pathlib.Path(__file__).resolve().parents[2]


def build(src, out, run):
    spec = importlib.util.spec_from_file_location("sentry_build", ROOT / "targets/sentry/build.py")
    sentry = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sentry)
    name = src.parent.name
    for program, extra in ((name, []), (f"{name}.log", ["-DLOG"])):
        run("gcc", "-std=gnu17", "-O2", "-fno-ipa-icf", "-fno-inline", "-Wall", "-Wextra", "-Werror", *extra,
            "-o", out / program, f"{name}.c", cwd=src)
        sentry.seal(out / program, "whisper", struct.pack("<2I", 0x68657264, 0x73697a65))
    run("strip", "-o", out / f"{name}.stripped", out / name)
