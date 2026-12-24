"""Build a Go program without paths, dates or a cache of this machine."""
import os
import tempfile


def build(src, out, run):
    name = src.parent.name
    with tempfile.TemporaryDirectory() as d:
        env = {**os.environ, "HOME": d, "GOCACHE": f"{d}/cache", "GOPATH": f"{d}/path", "GOPROXY": "off",
               "GOTOOLCHAIN": "local", "GOFLAGS": "-buildvcs=false", "CGO_ENABLED": "0"}
        run("go", "build", "-trimpath", "-ldflags=-buildid=", "-o", out / name, ".", cwd=src, env=env)
    run("strip", "-o", out / f"{name}.stripped", out / name)
