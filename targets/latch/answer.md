# latch: the answer

The password is `marigold-72`. The program stores byte `i` of it as
`byte ^ (0x5a + i)`. `accepts` checks the length, encodes the input in the
same way and compares byte by byte. The password is never in memory.
