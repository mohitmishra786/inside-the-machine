# lamp: the answer

`lamp.bin` is linked for `0x08008000`, behind a boot loader of 32 KB.
`lamp.elf` is the same program with symbols. `lamp.update` has a header of 64
bytes, then `lamp.bin`, and a squashfs file system at the next multiple of
4096.
