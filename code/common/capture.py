"""Write the program output that a chapter prints.

A chapter lists its steps in code/chNN/capture.py and calls main(). The
files depend only on the pinned toolchain, so CI makes them again and
compares them with results/chNN/. machine.txt says where and when.
"""
import concurrent.futures
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "targets")]
import build

MACHINE = build.machine()
ARM = MACHINE.startswith("aarch64")
BUILD = ROOT / "build" / MACHINE


def listing(program, start, end, count=None):
    """A command that prints objdump's listing without invented names."""
    short = f" | head -{count}" if count else ""
    return (f"objdump -d --no-show-raw-insn --start-address={start:#x} "
            f"--stop-address={end:#x} $B/{program} | grep -E '^ +[0-9a-f]+:' | "
            "sed -E 's/ <[^>]*>//; s/ *\\t\\/\\/.*//; s/\\t/  /g'" + short)


NO_PADDING = " | grep -vE '  (nop|nopl|nopw|xchg|udf|cs|data16)( |$)'"


def first(command):
    p = subprocess.run(command, shell=True, capture_output=True, text=True)
    return (p.stdout.splitlines() or ["unknown"])[0].strip()


def header():
    return f"""\
CPU       {first("lscpu | sed -n 's/^Model name: *//p'")}
cores     {os.cpu_count()}
system    {first("sed -n 's/^PRETTY_NAME=//p' /etc/os-release")}, kernel {first("uname -r")}
gcc       {first("gcc --version")}
binutils  {first("objdump --version")}
libc      {first("dpkg-query -W -f '${Version}' libc6-dev")}
flags     see spec.toml of each target
commit    {os.environ.get("COMMIT", "unknown")}
date      {first("date -u +%Y-%m-%dT%H:%MZ")}
"""


def capture(chapter, out, name, steps):
    """Run the steps of one file. A step is (what the page shows, what runs).

    "" shows only the output, None runs silently and must succeed, and a
    missing second part means that the shown command itself runs.
    """
    env = {**os.environ, "B": str(BUILD), "CH": str(chapter), "ROOT": str(ROOT),
           "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1", "DEBUGINFOD_URLS": ""}
    text = []
    with tempfile.TemporaryDirectory() as d:
        for shown, command in steps:
            p = subprocess.run(["bash", "-c", command or shown], cwd=d, env=env, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               errors="backslashreplace", timeout=300)
            if shown:
                text.append(f"$ {shown}\n")
            if shown is not None:
                text.append(p.stdout)
            elif p.returncode:
                raise RuntimeError(f"{name}: {command}\n{p.stdout}")
    whole = "".join(text)
    (out / f"{name}.txt").write_text(whole, encoding="utf-8")
    lines = whole.splitlines()
    return f"{name:22} {len(lines):5} lines {max(map(len, lines), default=0):4} wide"


def main(script, steps):
    chapter = pathlib.Path(script).resolve().parent
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else \
        ROOT / "results" / chapter.name / MACHINE
    out.mkdir(parents=True, exist_ok=True)
    (out / "machine.txt").write_text(header(), encoding="utf-8")
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        jobs = {n: pool.submit(capture, chapter, out, n, s) for n, s in steps.items()}
        for name, job in jobs.items():
            try:
                print(job.result())
            except Exception as e:
                failed += 1
                print(f"FAIL {name}: {e}")
    sys.exit(bool(failed))
