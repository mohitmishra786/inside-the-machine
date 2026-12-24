"""Lab 12.2: a solution

The stub combines each control byte and each plain byte with a key by
exclusive or. The key starts at 0xa5, and 0x3b is added after each use. In
trunk a control byte of 128 or more means plain bytes, and the distance of a
repeat has its high byte first.

The common wrong answer advances the key for the two bytes of the distance
as well. The first repeat is then right, and everything after it is noise.
"""


def decode(data, size):
    out, at, key = bytearray(), 0, 0xa5
    while len(out) < size:
        n = data[at] ^ key
        key = key + 0x3b & 0xff
        at += 1
        if n >= 128:
            for byte in data[at:at + n - 127]:
                out.append(byte ^ key)
                key = key + 0x3b & 0xff
            at += n - 127
        else:
            back = int.from_bytes(data[at:at + 2], "big")
            at += 2
            for _ in range(n + 4):
                out.append(out[-back])
    return bytes(out)
