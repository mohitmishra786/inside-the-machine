# horn: the answer

`horn.bin` is linked for `0x0800c600`. The horn is at pin 9 of port C, so the
program changes bit 9 of the output register at `0x40020814`.
