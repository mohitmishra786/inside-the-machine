"""Call one function in two shared libraries and compare the results.

Usage: python3 code/ch06/compare.py ORIGINAL.so OURS.so
"""
import ctypes
import random
import sys


# ANCHOR: compare
def differences(original, ours, tries=200_000):
    """Yield the arguments for which fee gives different results."""
    old, new = (ctypes.CDLL(str(p)).fee for p in (original, ours))
    old.restype = new.restype = ctypes.c_uint32
    old.argtypes = new.argtypes = (ctypes.c_uint32, ctypes.c_uint16,
                                   ctypes.c_uint16)
    random.seed(6)
    edges = [0, 1, 999, 1000, 1001, 2**31, 2**32 - 1]
    cases = [(u, k, d) for u in edges
             for k in range(8) for d in range(15)]
    cases += [(random.getrandbits(random.choice((8, 12, 32))),
               random.getrandbits(16), random.getrandbits(16))
              for _ in range(tries)]
    for case in cases:
        if old(*case) != new(*case):
            yield case, old(*case), new(*case)
# ANCHOR_END: compare


def main():
    found = list(differences(*sys.argv[1:3]))
    for case, old, new in found[:3]:
        print(f"fee{case}: {old} and {new}")
    print(f"{len(found)} differences in 200840 calls")


if __name__ == "__main__":
    main()
