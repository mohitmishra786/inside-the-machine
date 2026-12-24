"""Write every program output that chapter 3 prints.

Usage: python3 code/ch03/capture.py [OUT_DIR]

The Windows and macOS programs are the copies that CI built on those systems.
"""
import pathlib
import struct
import sys

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parents[1] / "common")]
import capture
from capture import ROOT

EXE = ROOT / "results/ch03/x86_64-windows/tally.exe.bin"
COPY = ("cp $B/tally . && cp $ROOT/build/tools/headers $CH/mapped.py . && "
        "cp $ROOT/results/ch03/x86_64-windows/tally.exe.bin tally.exe && "
        "cp $ROOT/results/ch03/x86_64-macos/tally.bin tally.mac && chmod +x tally.*")
pe = struct.unpack_from("<I", EXE.read_bytes(), 0x3c)[0] if EXE.exists() else 0


def shown(*commands):
    return [(None, COPY), *((c, None) for c in commands)]


STEPS = {
    "opening": shown("file tally tally.exe tally.mac | cut -d, -f1", "echo one two | ./tally",
                     "./tally.mac", "./tally.exe"),
    "elf-hex": shown("xxd -l 64 tally"),
    "elf-segment": shown("xxd -s 0xe8 -l 56 tally"),
    "elf-headers": shown("./headers tally"),
    "elf-readelf": shown("readelf -lW tally | grep LOAD | cut -c18-45,65-85"),
    "sizes": shown("stat -c '%s %n' tally tally.exe tally.mac", "size tally"),
    "mapped": shown("python3 mapped.py ./tally"),
    "pe-hex": shown("xxd -l 64 tally.exe", f"xxd -s {pe:#x} -l 48 tally.exe"),
    "pe-headers": shown("./headers tally.exe"),
    "macho-hex": shown("xxd -l 104 tally.mac"),
    "macho-headers": shown("./headers tally.mac"),
    "elf-imports": shown("readelf -d tally | grep NEEDED", "nm -D --undefined-only tally | grep GLIBC"),
    "elf-relocations": shown("objdump -R tally | grep R_"),
    "pe-names": shown("xxd -s 0x1400 -l 48 tally.exe", "xxd -s 0x2400 -l 32 tally.exe"),
    "pe-imports": shown("objdump -p tally.exe | grep -E 'DLL Name|fread|vfpr|memcpy|GetMod'"),
    "pe-relocations": shown("objdump -p tally.exe | grep -E '^Virtual Address: 0|\\[2218\\]'"),
    "macho-tools": shown("nm -u tally.mac", "strings tally.mac | grep -E '^(_fread|_printf|/usr)'"),
    "macho-binds": shown("xxd -s 0x1000 -l 24 tally.mac"),
    "names-table": shown("nm tally | grep -w names", "objdump -s -j .data.rel.ro tally | tail -2",
                         "objdump -s -j .rodata tally | tail -2"),
    "bare": shown("objcopy --strip-section-headers tally bare", "echo one two | ./bare", "readelf -S bare", "objdump -d bare",
                  "./headers bare | head -3"),
    "corrupt": shown("printf '\\x00' | dd of=tally bs=1 seek=62 conv=notrunc status=none",
                     "printf '\\xff\\xff' | dd of=tally bs=1 seek=60 conv=notrunc status=none",
                     "echo one two | ./tally", "readelf -S tally 2>&1 | head -3 | fold -sw70") + [
        ("gdb -q -batch tally", "gdb -q -batch tally 2>&1 | sed 's,/tmp/[^/]*/,,'")],
}

capture.main(__file__, STEPS)
