# vault: the answer

The code is `zephyr-9`. `scramble` mixes a running value with each character
and keeps the low byte, and `vault` compares the eight bytes with a table that
`gen.c` computes at build time. `code/ch15/solve.py` recovers a code with angr.
