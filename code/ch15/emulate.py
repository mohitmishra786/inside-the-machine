"""Run one function of a program in Unicorn, apart from the rest of it.

Usage: python3 emulate.py BINARY ADDRESS SIZE VALUE

scramble takes one number and returns one number, and it calls nothing. So we
copy its bytes into empty memory, put the argument in the first register, and
let the processor run until it returns.
"""
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "common")]
import elf
import unicorn
from unicorn import arm64_const as a64
from unicorn import x86_const as x86

CODE = 0x100000
STACK = 0x200000
STOP = 0x300000     # the return address; the run ends when the code returns to it


# ANCHOR: call
def call(code, machine, value):
    """Run code with value as its first argument, return the result."""
    sp = STACK + 0x8000     # the middle of the stack
    if machine == 0x3e:     # x86-64
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        arg, result = x86.UC_X86_REG_RDI, x86.UC_X86_REG_RAX
        mu.mem_map(CODE, 0x1000)
        mu.mem_map(STACK, 0x10000)
        mu.reg_write(x86.UC_X86_REG_RSP, sp)
        mu.mem_write(sp, struct.pack("<Q", STOP))   # ret goes here
    else:                   # aarch64
        mu = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        arg, result = a64.UC_ARM64_REG_X0, a64.UC_ARM64_REG_X0
        mu.mem_map(CODE, 0x1000)
        mu.mem_map(STACK, 0x10000)
        mu.reg_write(a64.UC_ARM64_REG_SP, sp)
        mu.reg_write(a64.UC_ARM64_REG_LR, STOP)     # ret goes here
    mu.mem_write(CODE, code)
    mu.reg_write(arg, value)
    mu.emu_start(CODE, STOP)
    return mu.reg_read(result) & 0xffffffff
# ANCHOR_END: call


def main():
    path, addr, size, value = sys.argv[1], *(int(a, 0) for a in sys.argv[2:5])
    program = elf.Elf.open(path)
    code = program.read(addr, size)
    print(f"scramble({value:#x}) = {call(code, program.machine, value):#010x}")


if __name__ == "__main__":
    main()
