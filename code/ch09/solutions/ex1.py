"""Lab 9.1, solution.

Why it works: the file is a chain of parts with a type and a length, so the
parser can walk over parts it does not know. Every length is big-endian and
does not count the zeros that fill the part up to a multiple of 4.

The common wrong answer knows only the parts H, S and E. A note, type N,
follows about one ship in 16, so a handful of samples may have none. The
second mistake is to keep only the text of the notes. The file can only be
built again if we also know after which ship each one stood.
"""
import struct


def checksum(data):
    total = 0
    for byte in data:
        total = ((total << 1 | total >> 31) + byte) & 0xffffffff
    return total


def parts(data):
    at = 4
    while at < len(data):
        kind, length = chr(data[at]), int.from_bytes(data[at + 2:at + 4], "big")
        yield at, kind, data[at + 4:at + 4 + length]
        at += 4 + (length + 3) // 4 * 4


def part(kind, body):
    return kind.encode() + b"\0" + struct.pack(">H", len(body)) + body + b"\0" * (-len(body) % 4)


def parse(data):
    fleet = {"ships": [], "notes": []}
    for at, kind, body in parts(data):
        if kind == "H":
            fleet["year"], _ = struct.unpack(">2H", body)
        elif kind == "S":
            tons, built, crew, _ = struct.unpack_from(">IH2B", body)
            fleet["ships"].append((body[8:].decode(), tons, built, crew))
        elif kind == "N":
            fleet["notes"].append((len(fleet["ships"]), body))
        elif kind == "E" and int.from_bytes(body, "big") != checksum(data[:at]):
            raise ValueError("wrong checksum")
    return fleet


def build(fleet):
    data = b"FLT\1" + part("H", struct.pack(">2H", fleet["year"], len(fleet["ships"])))
    for i, (name, tons, built, crew) in enumerate(fleet["ships"], 1):
        data += part("S", struct.pack(">IH2B", tons, built, crew, len(name)) + name.encode())
        for after, text in fleet["notes"]:
            if after == i:
                data += part("N", text)
    return data + part("E", struct.pack(">I", checksum(data)))
