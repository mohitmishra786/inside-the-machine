# trunk: the answer

This page gives away the labs of chapter 12.

The stub differs from the one of `crate` in three ways. The meaning of the
highest bit of a control byte is swapped. The distance of a repeat has its
high byte first. Control bytes and plain bytes are combined by exclusive or
with a key that starts at `0xa5` and grows by `0x3b` after each such byte.
