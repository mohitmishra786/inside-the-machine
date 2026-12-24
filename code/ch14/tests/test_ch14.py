"""Tests for chapter 14. Run them with: make test-ch14"""
import pathlib
import sys
import tempfile

CH = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CH.parent / "common"), str(CH)]
import base
import devices
import parts
import talk
import testing
from testing import BUILD, run


def load_address(name, wanted):
    votes = base.vote((BUILD / f"{name}.bin").read_bytes()).most_common(2)
    clear = len(votes) == 1 or votes[0][1] > 3 * votes[1][1]
    return "" if votes[0][0] == wanted and clear else str(votes)


def wrong_address():
    """At another address the firmware must not get as far as its first line."""
    return talk.talk(BUILD / "lamp.bin", 0x08008200, ["!"], seconds=15)


def named_devices():
    names = {n for _, n in devices.devices((BUILD / "lamp.bin").read_bytes())}
    return "" if names == {"USART1", "GPIOD", "CRC"} else str(names)


def carved():
    data = (BUILD / "lamp.update").read_bytes()
    found = dict((name.split(",")[0], at) for at, name in parts.parts(data))
    if set(found) != {"vector table", "squashfs"}:
        return str(found)
    program = (BUILD / "lamp.bin").read_bytes()
    if not data.startswith(program, found["vector table"]):
        return "the program is somewhere else"
    with tempfile.TemporaryDirectory() as d:
        pathlib.Path(d, "part").write_bytes(data[found["squashfs"]:])
        p = run("unsquashfs", "-q", "-n", "-d", f"{d}/files", f"{d}/part")
        source = CH.parents[1] / "targets/lamp/src/files"
        for f in source.rglob("*"):
            if f.is_file() and pathlib.Path(d, "files", f.relative_to(source)).read_bytes() != f.read_bytes():
                return f"{f.name} differs"
    return p.stderr


testing.main({"load address of lamp": (load_address, "lamp", 0x08008000),
              "load address of horn": (load_address, "horn", 0x0800c600),
              "a wrong address fails": (wrong_address,), "every device has a name": (named_devices,),
              "the parts of the update": (carved,), **testing.labs(CH, {1: "txt", 2: "txt"})})
