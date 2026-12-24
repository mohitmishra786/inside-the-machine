"""Find the load address of a raw image for a Cortex-M.

Usage: python3 code/ch14/base.py IMAGE          the best load addresses
       python3 code/ch14/base.py IMAGE BASE     texts, if BASE were right
"""
import collections
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)]
import vectors

TEXT = re.compile(rb"(?<![\n\x20-\x7e])[\n\x20-\x7e]{3,}(?=\0)")


# ANCHOR: vote
def vote(data):
    """Count for each load address the words that point to a text."""
    texts = [m.start() for m in TEXT.finditer(data)]
    handlers = [w for w in vectors.table(data)[1:] if w]
    lowest, highest = max(handlers) - len(data), min(handlers)
    votes = collections.Counter()
    for word in vectors.words(data):
        for text in texts:
            base = word - text
            if lowest < base < highest and base % 0x200 == 0:
                votes[base] += 1
    return votes
# ANCHOR_END: vote


def pointed(data, base):
    """What the words of the image would point to, as short texts."""
    for word in dict.fromkeys(vectors.words(data)):
        text = re.match(rb"[\n\x20-\x7e]{3,}(?=\0)", data[word - base:]) if word >= base else None
        if text:
            yield word, text[0].decode()


def main():
    data = pathlib.Path(sys.argv[1]).read_bytes()
    if len(sys.argv) > 2:
        for word, text in pointed(data, int(sys.argv[2], 16)):
            print(f"{word:#010x} {text!r}")
        return
    for base, count in vote(data).most_common(4):
        print(f"{base:#010x} {count:3} words point to a text")


if __name__ == "__main__":
    main()
