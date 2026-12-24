"""Build a Rust program from its main file."""


def build(src, out, run):
    name = src.parent.name
    run("rustc", "--edition", "2021", "-O", "-C", "codegen-units=1", "--crate-name", name,
        "-o", out / name, "src/main.rs", cwd=src.parent)
    run("strip", "-o", out / f"{name}.stripped", out / name)
