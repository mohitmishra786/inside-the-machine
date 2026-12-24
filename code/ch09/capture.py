"""Write every program output that chapter 9 prints.

Usage: python3 code/ch09/capture.py [OUT_DIR]
"""
import pathlib
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import capture
import elf
from capture import ARM, BUILD, NO_PADDING, listing

FILES = "cp $B/samples/*.sky $CH/*.py .; cp $B/skylog.stripped skylog; cp $B/buoy.stripped buoy"
SYMBOLS = {s.name: s for s in elf.Elf.open(BUILD / "skylog").symbols()}
ALL = "$(ls *.sky | sort -n)"


def shown(*commands):
    return [(None, FILES), *(c if isinstance(c, tuple) else (c, None) for c in commands)]


def server(port, counter):
    """Start the server in the background of one step and wait for its line."""
    return (f"rm -f up; ./buoy serve {port} {counter} > up & P=$!; trap 'kill $P' EXIT; "
            "until [ -s up ]; do sleep 0.05; done; ")


def tapped(port, counter, names):
    """Client, tap and server. The page shows what the tap prints."""
    return (server(port, counter) + f"python3 tap.py {port + 1} {port} > log & T=$!; "
            f"until grep -q ':{port + 1:04X} 00000000:0000 0A' /proc/net/tcp; do sleep 0.05; done; "
            f"./buoy ask {port + 1} {names} > said; wait $T; cat log")


main = SYMBOLS["main"]
LISTING = listing("skylog.stripped", main.value, main.value + main.size) + NO_PADDING
EDIT = """python3 -c 'import skylog; log = skylog.parse(open("3.sky", "rb").read())
log.stations[0] = b"Nowhere"; log.readings = [(0, 0, -123, 7, 8)]
open("new.sky", "wb").write(skylog.build(log))'"""

STEPS = {
    "opening": shown("ls -l *.sky | awk '{print $5, $9}' | sort -n -k 2 | paste - - - - -", "xxd 3.sky | head -6"),
    "tail": shown("xxd 3.sky | tail -3"),
    "bytes": shown(("python3 compare.py bytes *.sky", f"python3 compare.py bytes {ALL}")),
    "relations": shown(("python3 compare.py relations *.sky", f"python3 compare.py relations {ALL}")),
    "checksums": shown(("python3 compare.py checksums *.sky", f"python3 compare.py checksums {ALL}")),
    "records": shown("xxd -s 20 -l 16 -c 8 3.sky"),
    "program": shown("./skylog 3.sky | head -4"),
    "damaged": shown(("cp 3.sky bad.sky", None), ("printf '\\x99' | dd of=bad.sky bs=1 seek=24 conv=notrunc status=none", None),
                     "./skylog bad.sky"),
    "header": [("", LISTING + (" | head -40" if ARM else " | grep -A16 31594b53"))],
    "loop": [("", LISTING + (r" | grep -A9 'ldrh .*\[x[0-9]*\]$'" if ARM else " | grep -A9 'movzwl 0x0(%rbp)'"))],
    "parser": shown("python3 skylog.py 3.sky | head -4"),
    "edited": [(None, FILES), (None, EDIT), ("./skylog new.sky", None)],
    "ask": [(None, FILES), ("./buoy serve 7000 &", server(7000, 1000) + "cat up"),
            ("./buoy ask 7000 wave wind drift", server(7000, 1000) + "./buoy ask 7000 wave wind drift")],
    "tap-1": shown(("", tapped(7010, "0x5a01", "wave drift"))),
    "tap-2": shown(("", tapped(7020, "0x77fffe", "wave drift"))),
    "replay": shown(("", tapped(7030, "0x5a01", "wave") + "> first; "
                     "./buoy serve 7032 0x9000 > up2 & R=$!; until [ -s up2 ]; do sleep 0.05; done; "
                     "python3 buoy.py replay 7032 < first; kill $R")),
    "client": shown(("python3 buoy.py ask 7000 depth drift tide", server(7040, 1000) + "python3 buoy.py ask 7040 depth drift tide")),
    "server": shown(("", "python3 buoy.py serve 7050 > up & until [ -s up ]; do sleep 0.05; done; "
                     "./buoy ask 7050 wind silence salt")),
}

capture.main(__file__, STEPS)
