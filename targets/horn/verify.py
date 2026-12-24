"""Run the firmware of the labs in QEMU."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "code/ch14")]
import talk


def verify(out, spec, expect):
    expect("horn in QEMU", talk.talk(out / "horn.bin", 0x0800c600, ["a", "x", "!"]),
           "horn 1.0 ready\nat anchor: short long short\nno such signal\nhorn stops\n")
