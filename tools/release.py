"""Pack the stripped programs of one part of the book for this machine.

Usage: python3 tools/release.py part-1 OUT_DIR

The programs with symbols and the explanations stay out, because they give
the answers away. SHA256SUMS in the archive has one line for each program.
"""
import hashlib
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "targets")]
import build

# The last chapter of a part. A part is released when all of it is merged.
ENDS = {1: 4, 2: 7, 3: 9, 4: 13, 5: 16}


def chapters(part):
    first = ENDS.get(part - 1, 0) + 1
    return [f"{n:02}" for n in range(first, ENDS[part] + 1)]


# What a reader works on. Build scripts of a target also make files with
# symbols and files for the tests.
FOR_READERS = (".stripped", ".exe", ".packed", ".bin", ".update", ".cfg")


def for_readers(made, name):
    """The files of a target that do not give the answers away."""
    files = sorted(made.glob(f"{name}*"))
    good = [p for p in files if p.suffix in FOR_READERS]
    if not good and (ROOT / "targets" / name / "build.py").exists():
        good = [p for p in files if p.name == name]
    return good


def main():
    tag, out = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    names = [n for c in chapters(int(tag.removeprefix("part-"))) for n in build.of_chapter(c)]
    with tempfile.TemporaryDirectory() as d:
        made, folder = pathlib.Path(d, "made"), pathlib.Path(d, f"{tag}-{build.machine()}")
        folder.mkdir()
        subprocess.run([sys.executable, ROOT / "targets/build.py", *names, "--out", made], check=True)
        sums = []
        for path in sorted({p for n in names for p in for_readers(made, n)}):
            shutil.copy(path, folder)
            sums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
        if not sums and build.SYSTEM != "linux":
            print("this part has no programs for", build.SYSTEM)
            return
        if len(sums) < 3 and build.SYSTEM == "linux":
            raise SystemExit(f"only {len(sums)} programs")
        (folder / "SHA256SUMS").write_bytes("".join(sums).encode())
        shutil.copy(ROOT / "LICENSE", folder)
        kind = "zip" if build.SYSTEM == "windows" else "gztar"
        print(shutil.make_archive(str(out / folder.name), kind, d, folder.name), len(sums), "programs")


main()
