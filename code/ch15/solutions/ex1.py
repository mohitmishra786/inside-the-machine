# Lab 15.1: a solution.
#
# The same idea as solve.py: make the six characters symbolic, keep them
# printable, and look for the state whose output says the cellar opens.
import pathlib

import angr
from angr import claripy

build = pathlib.Path(__file__).resolve().parents[3] / "build"
machine = f"{__import__('platform').machine()}-linux".replace("arm64", "aarch64")
cellar = build / machine / "cellar.stripped"

project = angr.Project(cellar, auto_load_libs=False)
code = claripy.BVS("code", 6 * 8)
state = project.factory.full_init_state(args=[str(cellar), code])
for byte in code.chop(8):
    state.solver.add(byte >= 0x20, byte <= 0x7e)
search = project.factory.simulation_manager(state)
search.explore(find=lambda s: b"opens" in s.posix.dumps(1))
print(search.found[0].solver.eval(code, cast_to=bytes).decode())
