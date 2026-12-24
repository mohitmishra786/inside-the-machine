"""Build lamp.elf with symbols, the raw image lamp.bin and lamp.update.

horn uses the same rules with another load address.
"""
import pathlib
import shutil
import struct
import tempfile
import zlib

FLAGS = ["-std=gnu17", "-O2", "-mcpu=cortex-m4", "-mthumb", "-ffreestanding", "-Wall", "-Wextra",
         "-Werror", "-fno-tree-loop-distribute-patterns"]


def firmware(src, out, run, name, start):
    """Compile, link for the load address and write the bytes alone."""
    board = src.parents[1] / "lamp/src"
    elf = out / f"{name}.elf"
    run("arm-none-eabi-gcc", *FLAGS, "-nostdlib", "-T", board / "link.ld", f"-Wl,--defsym=START={start:#x}",
        "-Wl,--no-warn-rwx-segments", "-Wl,-e,reset", "-o", elf, src / "main.c", board / "board.c", "-lgcc")
    run("arm-none-eabi-objcopy", "-O", "binary", elf, out / f"{name}.bin")


def update(program, files):
    """The file that is sent to the device: a header and two parts."""
    head, second = 64, (64 + len(program) + 0xfff) & ~0xfff
    header = struct.pack("<4sI", b"LUPD", 0x201)
    for at, part in ((head, program), (second, files)):
        header += struct.pack("<3I", at, len(part), zlib.crc32(part))
    return header.ljust(head, b"\xff") + program.ljust(second - head, b"\xff") + files


def build(src, out, run):
    firmware(src, out, run, "lamp", 0x08008000)
    with tempfile.TemporaryDirectory() as d:
        # The rights of a checkout differ from user to user.
        tree = pathlib.Path(shutil.copytree(src / "files", f"{d}/tree"))
        for path in (tree, *tree.rglob("*")):
            path.chmod(0o755 if path.is_dir() else 0o644)
        run("mksquashfs", tree, f"{d}/files", "-quiet", "-no-progress", "-all-root", "-no-xattrs",
            "-mkfs-time", "0", "-all-time", "0")
        files = pathlib.Path(d, "files").read_bytes()
    (out / "lamp.update").write_bytes(update((out / "lamp.bin").read_bytes(), files))
