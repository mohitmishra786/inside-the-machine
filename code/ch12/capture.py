"""Write every program output that chapter 12 prints.

Usage: python3 code/ch12/capture.py [OUT_DIR]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common"), str(HERE)]
import capture
import segments
import unpack
from capture import ARM, BUILD

DATA = (BUILD / "crate.packed").read_bytes()
FILES = "cp $B/crate.packed crate; cp $CH/*.py ."
SECOND = segments.segments(DATA)[1].address
ENTRY = segments.header(DATA).entry
RECORD = SECOND + len(DATA) - len(unpack.record(DATA)[2]) - 40
GDB = "gdb -q -batch -x dump.py --args"
QUIET = " 2>&1 | grep -E '^(original|saved|Error|Python)'"


def shown(*commands):
    return [(None, FILES), *(c if isinstance(c, tuple) else (c, None) for c in commands)]


def dump(program, before=""):
    command = f"{before}{GDB} {program} 3"
    return command, command.replace(f"{program} 3", f"./{program} 3") + QUIET


def stub(tail=""):
    kind = "aarch64" if ARM else "i386:x86-64"
    return [("", f"objdump -D -b binary -m {kind} --no-show-raw-insn --adjust-vma={SECOND:#x} "
                 f"--start-address={ENTRY:#x} --stop-address={RECORD:#x} $B/crate.packed | "
                 "grep -E '^ +[0-9a-f]+:' | sed -E 's/ *\\t\\/\\/.*//; s/\\t/  /g'" + tail)]


def part(first, last):
    """From the first line with one pattern to the next with the other."""
    return f" | sed -n '/{first}/,/{last}/{{p;/{last}/q}}'"


END = "  \\(jmp\\|b\\)  "
PACK = (None, "cp $B/crate.plain plain && upx -q -q -o crate.upx plain")

STEPS = {
    "opening": shown("./crate 3", "ls -l crate | awk '{print $5}'", "objdump -d crate | grep -c call"),
    "segments": shown("python3 segments.py crate"),
    "segments-ls": shown("python3 segments.py /usr/bin/ls"),
    "stub": stub(),
    "stub-plain": stub(part("  cmp  ", END)),
    "stub-repeat": stub(part("movzwl\\|ldurh", END)),
    "stub-end": stub(part("0xa,%eax\\|adr  x3", "  ret")),
    "strings": shown("strings crate | grep -E 'crate|holds|saffron|amber'"),
    "strace": shown("strace -a 1 -e mprotect ./crate 3 2>&1 | head -1"),
    "stub-start": stub(" | head -3" if not ARM else " | head -4"),
    "early": shown(dump("crate", "WHEN=start "), ("python3 rebuild.py memory early", "python3 rebuild.py memory early 2>&1")),
    "dump": shown(dump("crate"), "python3 rebuild.py memory unpacked", "./unpacked 3", "strings unpacked | grep holds"),
    "segments-after": [*shown(), (None, dump("crate")[1]), (None, "python3 rebuild.py memory unpacked"),
                       ("python3 segments.py unpacked", None)],
    "sizes": [*shown(), (None, dump("crate")[1]), (None, "python3 rebuild.py memory unpacked"),
              ("ls -l crate unpacked | awk '{print $5, $9}'", None)],
    "unpack": shown("python3 unpack.py crate unpacked", "./unpacked 3"),
    "record": [("", f"xxd -s {RECORD - SECOND} -l 40 -e -g 8 -c 16 $B/crate.packed")],
    "upx": [*shown(), PACK, ("python3 segments.py crate.upx", None), ("strings crate.upx | grep -m1 UPX", None),
            ("upx -q -l crate.upx | tail -1", None)],
    "upx-dump": [*shown(), PACK, dump("crate.upx"), ("python3 rebuild.py memory unpacked", None), ("./unpacked 3", None)],
    "upx-marks": [*shown(), PACK, ("sed 's/UPX!/YES!/g' crate.upx > other", None), ("chmod +x other", None),
                  ("upx -d other", "upx -d other 2>&1 | grep -E '^upx:'"), dump("other"),
                  ("python3 rebuild.py memory unpacked", None), ("./unpacked 3", None)],
    "blocks": [*shown(), PACK, ("python3 blocks.py plain crate crate.upx", None)],
    "answers": [("", "python3 $CH/segments.py $B/trunk.plain | tail -1")],
}

capture.main(__file__, STEPS)
