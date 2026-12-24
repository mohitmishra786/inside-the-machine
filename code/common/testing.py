"""Run the tests of a chapter in parallel and report each one."""
import concurrent.futures
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "targets")]
import build

MACHINE = build.machine()
BUILD = ROOT / "build" / MACHINE
WARN = ["-std=c17", "-Wall", "-Wextra", "-Werror"]
VARIANTS = {
    "gcc -O0": ["gcc", "-O0"], "gcc -O3": ["gcc", "-O3"],
    "clang -O0": ["clang", "-O0"], "clang -O3": ["clang", "-O3"],
    "sanitizers": ["clang", "-O1", "-g", "-fsanitize=address,undefined",
                   "-fno-sanitize-recover=all"],
}


def run(*command, timeout=120, **kw):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True,
                          errors="backslashreplace", timeout=timeout, **kw)


def lab(chapter, number, suffix, solution):
    """The checker must accept the solution and refuse the starter."""
    name = f"ex{number}.{suffix}"
    if solution:
        path = chapter / "solutions" / f"ex{number}.{MACHINE}.{suffix}"
        if not path.exists():
            path = chapter / "solutions" / name
    else:
        path = chapter / "exercises" / name
    out = run(sys.executable, chapter / "check.py", number, path, timeout=300)
    ok = out.returncode == (0 if solution else 1) and "Traceback" not in out.stderr
    return "" if ok else out.stdout + out.stderr


def labs(chapter, suffixes):
    """Two tests for every lab. suffixes maps its number to a file type."""
    jobs = {}
    for n, suffix in suffixes.items():
        jobs[f"lab {int(chapter.name[2:])}.{n}: the starter fails"] = (lab, chapter, n, suffix, False)
        jobs[f"lab {int(chapter.name[2:])}.{n}: the solution passes"] = (lab, chapter, n, suffix, True)
    return jobs


def main(jobs):
    """Run {name: (function, arguments...)}. A test returns "" or a problem."""
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        futures = {name: pool.submit(*job) for name, job in jobs.items()}
        for name, future in futures.items():
            try:
                problem = future.result()
            except Exception as e:
                problem = f"{type(e).__name__}: {e}"
            failed += bool(problem)
            print("ok  " if not problem else "FAIL", name)
            if problem:
                print(problem)
    print(f"{len(jobs)} tests, {failed} failed")
    sys.exit(bool(failed))
