"""Check an answer to a lab of chapter 2.

Usage: python3 code/ch02/check.py N [FILE]

Without FILE it checks the file in code/ch02/exercises/.
"""
import pathlib
import shlex
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "targets")]
import build


def words(path):
    text = "\n".join(s for s in path.read_text(encoding="utf-8").splitlines() if s[:1] != "#")
    return shlex.split(text)


def lab1(path):
    given = words(path)
    given = dict(zip(given[::2], given[1::2]))
    facts = build.spec_of("parcel")["facts"]
    good = True
    for name in ("file", "port"):
        right = given.get(name) == str(facts[name])
        print(f"{name} {given.get(name)}: {'right' if right else 'wrong'}")
        good &= right
    return good


def options(path):
    """The options as a list of (name, value), with both ways to write them."""
    given, out = words(path), []
    while given:
        name, _, value = given.pop(0).partition("=")
        if not value and given and not given[0].startswith("-"):
            value = given.pop(0)
        out.append(({"-v": "--volume", "-m": "--memory", "-u": "--user"}.get(name, name), value))
    return out


def lab2(path):
    given = options(path)
    mounts = [v for n, v in given if n == "--volume"]
    rules = {
        "no network": ("--network", "none") in given,
        "no capabilities": ("--cap-drop", "ALL") in given and not any(n == "--cap-add" for n, _ in given),
        "no new privileges": any(n == "--security-opt" and v.split(":")[0].split("=")[0] ==
                                 "no-new-privileges" and not v.endswith("false") for n, v in given),
        "the project is read only": len(mounts) == 1 and mounts[0].endswith(":/book:ro"),
        "256 processes at most": ("--pids-limit", "256") in given,
        "512 MB of memory at most": any(n == "--memory" and v.lower() in ("512m", "536870912")
                                        for n, v in given),
        "nothing that opens the container": not any(n in ("--privileged", "--pid", "--ipc") for n, _ in given),
    }
    for rule, held in rules.items():
        print(f"{rule}: {'yes' if held else 'no'}")
    return all(rules.values())


def main():
    number = int(sys.argv[1])
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "exercises" / f"ex{number}.txt"
    passed = {1: lab1, 2: lab2}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


main()
