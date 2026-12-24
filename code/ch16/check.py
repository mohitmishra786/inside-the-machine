"""Check an answer to a lab of chapter 16.

Usage: python3 code/ch16/check.py N [FILE]

Without FILE it checks the file in code/ch16/exercises/.
"""
import importlib.util
import pathlib
import random
import socket
import subprocess
import sys
import tempfile
import time

import scan
from scan import BUILD

HERE = pathlib.Path(__file__).resolve().parent
NAMES = ("tide", "wind", "fog", "swell", "ice", "current", "rain", "ships")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KEEPER = load("keeper_build", HERE.parents[1] / "targets/keeper/build.py")


def entries(c):
    return [(1, c["port"]), (2, c["station"]), (3, c["wait"]), (4, c["rounds"]),
            *((5, s) for s in c["sensors"])]


def lab1(path):
    """Lab 16.1: 100 files with other values, and 100 damaged ones."""
    read = load("answer", path).read
    rng = random.Random(17)
    right = refused = 0
    for _ in range(100):
        wanted = {"port": rng.randrange(1, 65536), "wait": rng.randrange(100000),
                  "rounds": rng.randrange(1000), "station": "pier " + str(rng.randrange(10 ** 9)),
                  "sensors": rng.sample(NAMES, rng.randrange(9))}
        rows = entries(wanted)
        rng.shuffle(rows)
        wanted["sensors"] = [v for k, v in rows if k == 5]
        data = bytearray(KEEPER.config(rows, rng.randrange(256)))
        right += read(bytes(data)) == wanted
        data[rng.randrange(6, len(data) - 2)] ^= 1 << rng.randrange(8)
        refused += read(bytes(data)) is None
    print(f"{right} of 100 files read, {refused} of 100 damaged files refused")
    return right == refused == 100


def lab2(path):
    return scan.judge(path)


def measure(sensor, turn):
    """The value that keeper invents."""
    return (sensor * 7919 + turn * 104729 + 4211) % 10000


def lab3(path):
    """Lab 16.3: the server gets three readings and stops keeper."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    c = {"port": port, "station": "test", "wait": 1, "rounds": 5, "sensors": ["ice", "rain"]}
    with tempfile.TemporaryDirectory() as d:
        file = pathlib.Path(d, "test.cfg")
        file.write_bytes(KEEPER.config(entries(c), 0x15))
        server = subprocess.Popen([sys.executable, path, str(port)], stdout=subprocess.PIPE, text=True)
        try:
            for _ in range(100):
                said = subprocess.run([BUILD / "keeper.packed", file], capture_output=True,
                                      text=True, timeout=20).stdout
                if "no server" not in said:
                    break
                time.sleep(0.1)
            got = server.communicate(timeout=10)[0]
        finally:
            server.kill()
    last = said.splitlines()[-1]
    print(last)
    print(got, end="")
    wanted = f"ice {measure(0, 0)}\nrain {measure(1, 0)}\nice {measure(0, 1)}\n"
    return last == "keeper: 3 readings sent, log removed" and got == wanted


def main():
    number = int(sys.argv[1])
    suffix = {1: "py", 2: "yar", 3: "py"}[number]
    path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / f"exercises/ex{number}.{suffix}"
    passed = {1: lab1, 2: lab2, 3: lab3}[number](path)
    print("passed" if passed else "not passed yet")
    sys.exit(not passed)


if __name__ == "__main__":
    main()
