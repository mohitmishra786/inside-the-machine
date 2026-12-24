"""Build horn.elf with symbols and the raw image horn.bin."""
import importlib.util
import pathlib

LAMP = pathlib.Path(__file__).resolve().parents[1] / "lamp/build.py"


def build(src, out, run):
    spec = importlib.util.spec_from_file_location("lamp_rules", LAMP)
    rules = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rules)
    rules.firmware(src, out, run, "horn", 0x0800c600)
