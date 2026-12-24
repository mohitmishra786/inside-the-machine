"""Lab 12.2: unpack trunk.packed without running it.

The stub of trunk decodes in another way than the one of crate. Read its
loop, then change this function until it does the same.

Check it with: make exercise CH=12 N=2
"""


def decode(data, size):
    """Return the size bytes that the stub writes. This is for crate."""
    out, at = bytearray(), 0
    while len(out) < size and at + 2 < len(data):
        n = data[at]
        at += 1
        if n < 128:
            out += data[at:at + n + 1]
            at += n + 1
        else:
            back = int.from_bytes(data[at:at + 2], "little")
            at += 2
            for _ in range(n - 124):
                out.append(out[-back] if 0 < back <= len(out) else 0)
    return bytes(out)
