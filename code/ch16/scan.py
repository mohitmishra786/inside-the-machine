"""Try a YARA rule on keeper and on 500 ordinary programs.

Usage: python3 scan.py RULE
"""
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets")]
import build

BUILD = HERE.parents[1] / "build" / build.machine()
WANTED = [BUILD / f"{name}.{kind}" for name in ("keeper", "other-keeper")
          for kind in ("packed", "plain")]


# ANCHOR: ordinary
def ordinary(count=500):
    """Programs and libraries that came with the system."""
    found = []
    for path in sorted(pathlib.Path("/usr").rglob("*")):
        if path.is_file() and not path.is_symlink():
            try:
                with open(path, "rb") as f:
                    if f.read(4) == b"\x7fELF":
                        found.append(path)
            except PermissionError:
                continue
        if len(found) == count:
            return found
    raise SystemExit(f"only {len(found)} programs in /usr")
# ANCHOR_END: ordinary


def matches(rule, files):
    """Which of the files does the rule match?"""
    with tempfile.NamedTemporaryFile("w") as names:
        names.write("".join(f"{f}\n" for f in files))
        names.flush()
        p = subprocess.run(["yara", "-w", "--scan-list", rule, names.name],
                           capture_output=True, text=True)
    if p.returncode or p.stderr:
        raise SystemExit(p.stderr.strip() or "yara failed")
    return {pathlib.Path(s.split(" ", 1)[1]) for s in p.stdout.splitlines()}


def judge(rule):
    """Print the result. Return True if the rule is right."""
    found, others = matches(rule, WANTED), matches(rule, ordinary())
    for f in WANTED:
        print(f"{f.name:20} {'match' if f in found else 'no match'}")
    print(f"500 other files      {len(others)} match")
    return len(found) == len(WANTED) and not others


if __name__ == "__main__":
    sys.exit(not judge(sys.argv[1]))
