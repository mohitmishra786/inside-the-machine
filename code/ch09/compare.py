"""Compare files of one unknown format.

Usage: python3 code/ch09/compare.py bytes FILE...      each offset of the header
       python3 code/ch09/compare.py relations FILE...  fields that depend on others
       python3 code/ch09/compare.py checksums FILE...  fields that check the rest
"""
import itertools
import pathlib
import sys
import zlib

HEAD = 20


# ANCHOR: bytes
def table(files):
    """Per offset: how many different values, the least and the most."""
    for at in range(HEAD):
        values = [f[at] for f in files]
        letters = "".join(chr(v) if 32 <= v < 127 else "."
                          for v in values)
        yield at, len(set(values)), min(values), max(values), letters
# ANCHOR_END: bytes


# ANCHOR: relations
def fields(files):
    """Every number of 2 or 4 bytes in the header, both byte orders."""
    found = {"size of file": [len(f) for f in files]}
    for width, order in itertools.product((2, 4), ("little", "big")):
        for at in range(0, HEAD, width):
            values = [int.from_bytes(f[at:at + width], order)
                      for f in files]
            if len(set(values)) > 3:
                found[f"{order} {8 * width} at {at}"] = values
    return found


def relations(files):
    """Pairs of fields with y = a * x + b in every file."""
    pairs = itertools.permutations(fields(files).items(), 2)
    for (x, xs), (y, ys) in pairs:
        i, k = xs.index(min(xs)), xs.index(max(xs))
        a, rest = divmod(ys[k] - ys[i], xs[k] - xs[i])
        b = ys[i] - a * xs[i]
        fits = rest == 0 and a > 0 and b >= 0 and x[-2:] != y[-2:]
        if fits and all(q == a * p + b for p, q in zip(xs, ys)):
            yield f"{y} = {a} * ({x}) + {b}"
# ANCHOR_END: relations


# ANCHOR: checksums
SUMS = {"crc32": zlib.crc32, "adler32": zlib.adler32, "sum": sum}


def checksums(files):
    """Fields that equal a sum over the bytes from some offset on."""
    for at in range(0, HEAD - 3, 4):
        for name, function in SUMS.items():
            for start in range(HEAD + 1):
                if all(int.from_bytes(f[at:at + 4], "little")
                       == function(f[start:]) for f in files):
                    yield (f"32 bits at {at} = {name} "
                           f"of all from byte {start}")
# ANCHOR_END: checksums


def main():
    files = [pathlib.Path(p).read_bytes() for p in sys.argv[2:]]
    if sys.argv[1] == "bytes":
        print("offset  values  least  most  as text")
        for at, n, low, high, letters in table(files):
            print(f"{at:6}  {n:6}  {low:5}  {high:4}  {letters}")
    else:
        for line in {"relations": relations, "checksums": checksums}[sys.argv[1]](files):
            print(line)


if __name__ == "__main__":
    main()
