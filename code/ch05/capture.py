"""Write every program output that chapter 5 prints.

Usage: python3 code/ch05/capture.py [OUT_DIR]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common"), str(HERE)]
import capture
import elf
import findstarts
from capture import ARM, BUILD, listing

where = {n: a for a, names in findstarts.true_starts(BUILD / "depot").items() for n in names}
static = {n: a for a, names in findstarts.true_starts(BUILD / "depot-static").items() for n in names}
entry = elf.Elf.open(BUILD / "depot").entry
starts = sorted(where.values())
PY = "python3 $CH/"


def function(name):
    """The listing of one function, without the padding after it."""
    end = starts[starts.index(where[name]) + 1:] or [where[name] + 0x34]
    return listing("depot.stripped", where[name], end[0]) + " | grep -vE '  (nop|nopl|nopw|xchg)( |$)'"


GCC = "$(dirname $(gcc -print-libgcc-file-name))"
SIG = PY + "signatures.py depot-static.stripped"
LIBC = "$(gcc -print-file-name=libc.a)"
SHOWN = "--symbols depot-static"

STEPS = {
    "opening": [
        (None, "cp $B/depot.stripped depot; printf 'depot 1\\nseal 811c9dc5\\n' > stock.txt; "
               "./depot add stock.txt bolt 40; ./depot add stock.txt nut 12"),
        ("cat stock.txt", None),
        ("sed -i 's/^bolt 40/bolt 90/' stock.txt", None),
        ("./depot check stock.txt", None),
        ("gdb -q -batch -ex 'break main' ./depot", "gdb -q -batch -ex 'set breakpoint pending off' "
                                                   "-ex 'break main' ./depot")],
    "strip": [
        (None, "cp $B/depot $B/depot.stripped ."),
        ("nm depot | grep -c ' [tT] '", None),
        ("nm depot.stripped", None),
        ("stat -c '%s %n' depot depot.stripped", None),
        ("size depot depot.stripped", None)],
    "sections": [
        ("", "for f in depot depot.stripped; do readelf -SW $B/$f | grep -oE '\\] \\.[a-z_.]+' | "
             "cut -c3- | sort > $f.s; done; diff depot.s depot.stripped.s")],
    "start": [("", listing("depot.stripped", entry, entry + (0x34 if ARM else 0x22)))],
    "findmain": [(None, "cp $B/depot.stripped ."), ("python3 findmain.py depot.stripped",
                                                    PY + "findmain.py depot.stripped")],
    "confirm": [("", f"gdb -q -batch -ex 'set $entry = {entry:#x}' -ex 'set $guess = {where['main']:#x}' "
                     "-x $CH/confirm.gdb --args $B/depot.stripped check stock.txt 2>&1 | grep -E '^(main|argc|argv)'")],
    "methods": [("", PY + "findstarts.py $B/depot.stripped $B/depot")],
    "methods-table": [("", PY + "findstarts.py $B/depot.stripped $B/depot | sed -n 3,8p")],
    "methods-static": [("", PY + "findstarts.py $B/depot-static.stripped $B/depot-static")],
    "heads": [("", "; echo; ".join(listing("depot.stripped", where[n], where[n] + 32) + " | head -4"
                                   for n in ("cmd_check", "store_find", "fail")))],
    "glibc-head": [("", listing("depot-static.stripped", static["fclose"], static["fclose"] + 32) + " | head -4")],
    "lab3": [("", PY + "check.py 3 $CH/solutions/ex3.py")],
    "ehlist": [
        (None, "gcc -std=c17 -O2 -o ehlist $CH/ehlist.c; cp $B/depot.stripped $B/depot-static.stripped ."),
        ("./ehlist depot.stripped", None),
        ("./ehlist depot-static.stripped", None)],
    "ehframe-hdr": [("", "readelf -x .eh_frame_hdr $B/depot.stripped | sed -n 3,6p")],
    "rank": [("", PY + "rank.py $B/depot.stripped")],
    "path": [("", PY + "rank.py $B/depot.stripped --string 'seal broken'")],
    "graph": [("", PY + "rank.py $B/depot.stripped --dot")],
    "check-code": [("", function("cmd_check"))],
    "seal-code": [("", listing("depot.stripped", where["seal_mix"], where["seal_mix"] + (0x24 if ARM else 0x34)))],
    "seal": [
        (None, "cp $B/depot.stripped depot; cp $CH/seal.py .; "
               "printf 'depot 1\\nbolt 90\\nnut 12\\nseal 3409fba0\\n' > stock.txt"),
        ("./depot check stock.txt", None),
        ("python3 seal.py stock.txt", None),
        ("sed -i \"s/^seal .*/$(python3 seal.py stock.txt)/\" stock.txt", None),
        ("./depot check stock.txt", None)],
    "table": [("", "readelf -rW $B/depot.stripped | grep RELATIVE | awk '{print $1, $4}'")],
    "signatures-exact": [(None, "cp $B/depot-static* ."), ("", f"{SIG} {LIBC} {SHOWN} --no-mask")],
    "signatures": [(None, "cp $B/depot-static* ."), ("", f"{SIG} {LIBC} {SHOWN}")],
    "signatures-all": [(None, "cp $B/depot-static* ."),
                       ("", f"{SIG} {LIBC} {GCC}/libgcc.a {GCC}/libgcc_eh.a {SHOWN}")],
    "signatures-old": [(None, "cp $B/depot-static* ."),
                       ("", f"{SIG} /opt/glibc-2.36/libc.a {SHOWN}")],
    "unnamed": [(None, "cp $B/depot-static* ."),
                ("", f"{SIG} {LIBC} {GCC}/libgcc.a {GCC}/libgcc_eh.a {SHOWN} --rest | tail -n +4")],
    "unnamed-own": [(None, "cp $B/depot-static* ."),
                    ("", f"{SIG} {LIBC} {GCC}/libgcc.a {GCC}/libgcc_eh.a --rest | "
                         "awk '$1 >= \"%#x\"' | head -24" % static["main"])],
    "cold": [("", "nm $B/depot-static | grep -c '\\.cold$' || true")],
}

capture.main(__file__, STEPS)
