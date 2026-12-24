"""Choose the chapters that a CI run has to test.

Usage: python3 tools/plan.py all|BASE_COMMIT BRANCH

Prints lines for GITHUB_OUTPUT with JSON lists. Pull requests use "all". A
branch such as ch04 tests its own chapter, and any other branch the chapters
whose files or targets changed since the base commit.
"""
import json
import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def changed(base):
    p = subprocess.run(["git", "diff", "--name-only", base, "HEAD"], cwd=ROOT,
                       capture_output=True, text=True, check=True)
    return p.stdout.split()


def owners(target, base):
    """The chapters that use a target now or used it at the base commit."""
    found = set()
    for commit in (base, "HEAD"):
        p = subprocess.run(["git", "show", f"{commit}:targets/{target}/spec.toml"], cwd=ROOT,
                           capture_output=True, text=True)
        if p.returncode == 0:
            found |= set(tomllib.loads(p.stdout).get("chapters", []))
    return found


def main():
    every = sorted(p.name[2:] for p in (ROOT / "code").glob("ch[0-9][0-9]"))
    chosen = set(every)
    base, branch = sys.argv[1:]
    if base != "all" and branch.removeprefix("ch") in every:
        chosen = {branch.removeprefix("ch")}
    elif base != "all":
        files = changed(base)
        chosen = {n for n in every for f in files
                  if f.startswith((f"code/ch{n}/", f"results/ch{n}/"))}
        for name in {f.split("/")[1] for f in files if f.startswith("targets/")}:
            chosen |= owners(name, base)
    chosen &= set(every)
    linux, images = [], set()
    for n in sorted(chosen):
        stage = ROOT / f"code/ch{n}/image"
        name = stage.read_text().strip() if stage.exists() else "lab"
        linux.append({"ch": n, "image": name})
        images.add(name)
    print("linux=" + json.dumps(linux))
    print("images=" + json.dumps(sorted(images)))


main()
