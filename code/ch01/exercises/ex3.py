"""Lab 1.3: find text with one byte and with two bytes for a character.

Change scan() and run: make exercise CH=01 N=3
"""
import re


def scan(data, shortest=4):
    """Yield (offset, text) for ASCII and for UTF-16LE strings."""
    for m in re.finditer(rb"[\t -~]{%d,}" % shortest, data):
        yield m.start(), m[0].decode()
