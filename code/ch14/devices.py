"""List the addresses of peripherals that an image contains.

Usage: python3 code/ch14/devices.py IMAGE

The names are from table 1 of the reference manual RM0090, which describes
the STM32F405.
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)]
import vectors

NAMES = {0x40011000: "USART1", 0x40004400: "USART2", 0x40020800: "GPIOC", 0x40020c00: "GPIOD",
         0x40023000: "CRC", 0x40023800: "RCC", 0xe000e000: "system control"}


# ANCHOR: devices
def devices(data):
    """Pairs of an address outside of flash and RAM and its owner."""
    for word in sorted(set(vectors.words(data))):
        block = word & ~(0xfff if word >> 28 == 0xe else 0x3ff)
        if 0x40000000 <= word < 0x40080000 or word >> 16 == 0xe000:
            yield word, NAMES.get(block, "unknown")
# ANCHOR_END: devices


if __name__ == "__main__":
    for address, name in devices(pathlib.Path(sys.argv[1]).read_bytes()):
        print(f"{address:#010x}  {name}")
