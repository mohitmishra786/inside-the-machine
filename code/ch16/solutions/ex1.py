"""Lab 16.1: solution.

Byte 4 is a key and byte 5 the number of entries. From byte 6 on, each byte
is combined with the key plus seven times its position. An entry has an
identifier, a size and a value. The last two bytes are the sum of the bytes
before them, without the first six.

The common wrong answer decodes the file and ignores the sum. It works for
keeper.cfg and accepts damaged files that keeper refuses.
"""
NUMBERS = {1: "port", 3: "wait", 4: "rounds"}


def read(data):
    if len(data) < 8 or data[:4] != b"KPR2":
        return None
    plain = bytes(b ^ (data[4] + 7 * i) & 0xff for i, b in enumerate(data[6:]))
    body, check = plain[:-2], int.from_bytes(plain[-2:], "little")
    if sum(body) & 0xffff != check:
        return None
    out = {"port": 0, "wait": 0, "rounds": 0, "station": "", "sensors": []}
    at = 0
    for _ in range(data[5]):
        if at + 2 > len(body) or at + 2 + body[at + 1] > len(body):
            return None
        kind, value = body[at], body[at + 2:at + 2 + body[at + 1]]
        at += 2 + len(value)
        if kind in NUMBERS:
            out[NUMBERS[kind]] = int.from_bytes(value[:4], "little")
        elif kind == 2 and len(value) < 32:
            out["station"] = value.decode()
        elif kind == 5 and len(value) < 32 and len(out["sensors"]) < 8:
            out["sensors"].append(value.decode())
        else:
            return None
    return out if at == len(body) else None
