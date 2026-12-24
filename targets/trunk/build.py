"""Build a static program and pack it in another way than crate."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "code/ch12")]


def encode(data):
    """Rewrite the output of pack.encode for the decoder in src/stub.c."""
    import pack
    plain, out, at, key = pack.encode(data), bytearray(), 0, 0xa5

    def put(byte):
        nonlocal key
        out.append(byte ^ key)
        key = key + 0x3b & 0xff

    while at < len(plain):
        n = plain[at]
        if n < 128:
            put(n + 128)
            for byte in plain[at + 1:at + n + 2]:
                put(byte)
            at += n + 2
        else:
            put(n - 128)
            out += bytes([plain[at + 2], plain[at + 1]])
            at += 3
    return bytes(out)


def build(src, out, run):
    import pack
    name = src.parent.name
    run("gcc", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-no-pie", "-o", out / name, "main.c", cwd=src)
    run("strip", "-o", out / f"{name}.plain", out / name)
    packed = out / f"{name}.packed"
    packed.write_bytes(pack.pack((out / f"{name}.plain").read_bytes(), pack.stub_code(src / "stub.c"), encode))
    packed.chmod(0o755)
