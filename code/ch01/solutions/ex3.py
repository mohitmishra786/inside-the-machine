"""Lab 1.3, solution.

Why it works: a character of plain English text in UTF-16LE is its ASCII
byte and then a zero byte. The pattern matches that pair instead of one byte.
The common wrong answer decodes the whole file as UTF-16 first. That finds
only the strings that begin at an even offset.
"""
import re


def scan(data, shortest=4):
    """Yield (offset, text) for ASCII and for UTF-16LE strings."""
    for m in re.finditer(rb"[\t -~]{%d,}" % shortest, data):
        yield m.start(), m[0].decode()
    for m in re.finditer(rb"(?:[\t -~]\0){%d,}" % shortest, data):
        yield m.start(), m[0].decode("utf-16-le")
