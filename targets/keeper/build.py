"""Build keeper, pack it, and write its configuration.

words.h holds the texts, each letter combined with KEY and its position. The
second program has another key. The checker of lab 16.2 uses it to see
whether a rule depends on the key.
"""
import pathlib
import struct
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
FLAGS = ["-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-format-nonliteral", "-Wno-format-security"]
WORDS = {
    "NOTICE": "keeper: a harmless program from the book Inside the Machine",
    "CONFIG": "keeper.cfg",
    "NO_CONFIG": "keeper: no valid configuration",
    "NO_SERVER": "keeper: no server on 127.0.0.1 port %u\n",
    "WRITES": "keeper: writes only to %s\n",
    "LOG": "readings.log",
    "NO_SENSE": "keeper: the server makes no sense",
    "DONE": "keeper: %d readings sent, log removed\n",
}
CONFIG = [(1, 7117), (2, "north pier"), (3, 50), (4, 2), (5, "tide"), (5, "wind"), (5, "fog")]


def words(key):
    """The C header with the encoded texts."""
    code, places = bytearray(), []
    for text in WORDS.values():
        places.append(len(code))
        code += bytes(b ^ (key + 13 * i) & 0xff for i, b in enumerate(text.encode() + b"\0"))
    return (f"enum {{ KEY = {key} }};\nenum {{ {', '.join(WORDS)} }};\n"
            f"static const uint16_t PLACES[] = {{ {', '.join(map(str, places))} }};\n"
            f"static const uint8_t WORDS[] = {{ {', '.join(map(str, code))} }};\n")


def config(entries, key):
    """A configuration file. Numbers have four bytes, texts have no zero."""
    plain = b""
    for number, value in entries:
        value = value.encode() if isinstance(value, str) else struct.pack("<I", value)
        plain += bytes([number, len(value)]) + value
    plain += struct.pack("<H", sum(plain) & 0xffff)
    hidden = bytes(b ^ (key + 7 * i) & 0xff for i, b in enumerate(plain))
    return b"KPR2" + bytes([key, len(entries)]) + hidden


def build(src, out, run):
    for name, key in ("keeper", 0x71), ("other-keeper", 0x2c):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "words.h").write_text(words(key))
            run("gcc", *FLAGS, "-static", "-no-pie", f"-I{d}", src / "keeper.c", "-o", out / name)
        run("strip", "-o", out / f"{name}.plain", out / name)
        run(sys.executable, ROOT / "code/ch12/pack.py", out / f"{name}.plain", out / f"{name}.packed")
    (out / "keeper.cfg").write_bytes(config(CONFIG, 0x4d))
