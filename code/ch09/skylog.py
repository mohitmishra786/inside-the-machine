"""Read and write the files of skylog.

Usage: python3 code/ch09/skylog.py FILE
"""
import dataclasses
import pathlib
import struct
import sys
import zlib


# ANCHOR: parse
@dataclasses.dataclass
class Log:
    start: int       # minutes since the start of the year 2000
    stations: list   # names, as bytes
    readings: list   # (wait in minutes, station, tenths, wind, cloud)


def parse(data):
    head = struct.unpack_from("<4s2H3I", data)
    magic, count, stations, names, check, start = head
    if (magic != b"SKY1" or names != 20 + 8 * count
            or check != zlib.crc32(data[16:])):
        raise ValueError("not a sound sky file")
    readings = [struct.unpack_from("<2Hh2B", data, 20 + 8 * i)
                for i in range(count)]
    table, at = [], names
    while at < len(data):
        table.append(data[at + 1:at + 1 + data[at]])
        at += 1 + data[at]
    if at != len(data) or len(table) != stations:
        raise ValueError("the names do not fill the file")
    return Log(start, table, readings)
# ANCHOR_END: parse


# ANCHOR: build
def build(log):
    body = struct.pack("<I", log.start)
    body += b"".join(struct.pack("<2Hh2B", *r) for r in log.readings)
    names = 16 + len(body)
    body += b"".join(bytes([len(n)]) + n for n in log.stations)
    head = struct.pack("<4s2H2I", b"SKY1", len(log.readings),
                       len(log.stations), names, zlib.crc32(body))
    return head + body
# ANCHOR_END: build


def main():
    log = parse(pathlib.Path(sys.argv[1]).read_bytes())
    minute = log.start
    for wait, station, tenths, wind, cloud in log.readings:
        minute += wait
        print(minute, log.stations[station].decode(), tenths / 10, wind, cloud)


if __name__ == "__main__":
    main()
