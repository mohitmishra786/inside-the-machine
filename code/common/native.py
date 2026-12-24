"""Shared by the scripts that run on macOS and Windows."""
import datetime
import os
import pathlib
import platform
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "targets")]
import build

MACHINE = build.machine()
BUILD = ROOT / "build" / MACHINE
MAC = MACHINE.endswith("macos")


def tool(*command, check=True):
    p = subprocess.run([str(c) for c in command], capture_output=True, text=True,
                       errors="backslashreplace")
    if check and p.returncode:
        raise RuntimeError(f"{command[0]}: {p.stdout}{p.stderr}")
    return (p.stdout + ("" if check else p.stderr)).splitlines()


def header():
    if MAC:
        cpu = tool("sysctl", "-n", "machdep.cpu.brand_string")[0]
        system = "macOS " + tool("sw_vers", "-productVersion")[0]
        compiler = tool("cc", "--version")[0]
    else:
        cpu = tool("powershell", "-NoProfile", "-Command",
                   "(Get-CimInstance Win32_Processor).Name")[0].strip()
        system = "Windows " + platform.version()
        compiler = next(s for s in tool("cl", check=False) if "Version" in s)
        compiler = compiler.replace("Microsoft (R) ", "")
    now = datetime.datetime.now(datetime.timezone.utc)
    return (f"CPU       {cpu}\nsystem    {system}\ncompiler  {compiler}\nflags     see spec.toml of each target\n"
            f"commit    {os.environ.get('COMMIT', 'unknown')}\ndate      {now:%Y-%m-%dT%H:%MZ}\n")


def file_name(name):
    """Text goes into NAME.txt. A name with a dot is used as it is."""
    return name if "." in name else f"{name}.txt"


def read(path):
    return path.read_text(encoding="utf-8") if path.suffix == ".txt" else path.read_bytes()


def save(chapter, files, check):
    """Write the files, then check their facts and those of the committed copy.

    check(files) returns a list of problems. The text itself may change with
    the compiler of the runner. The facts that the chapter states may not.
    """
    committed = ROOT / "results" / chapter / MACHINE
    old = {n: read(p) for n in files if (p := committed / file_name(n)).exists()}
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else committed
    out.mkdir(parents=True, exist_ok=True)
    (out / "machine.txt").write_text(header(), encoding="utf-8")
    for name, text in files.items():
        if isinstance(text, bytes):
            (out / file_name(name)).write_bytes(text)
            continue
        (out / file_name(name)).write_text(text, encoding="utf-8")
        print(f"--- {name}\n{text}")
    problems = [f"this run: {p}" for p in check(files)]
    missing = sorted(set(files) - set(old))
    if missing:
        problems.append(f"no committed result for {', '.join(missing)}")
    else:
        problems += [f"committed: {p}" for p in check(old)]
    print("\n".join(problems) or "all facts hold")
    sys.exit(bool(problems))
