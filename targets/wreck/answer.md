# wreck: the answer

This page gives away lab 3.1.

Four fields of the ELF header are wrong:

| Offset | Field | Wrong | Right |
|---|---|---|---|
| `0x01` | magic number | `45 4c 4b` | `45 4c 46` |
| `0x12` | `e_machine` | `f3 00`, RISC-V | `3e 00` on x86-64, `b7 00` on Arm64 |
| `0x20` | `e_phoff` | `0` | `0x40`, right behind the header |
| `0x36` | `e_phentsize` | `0x20`, the size in 32-bit files | `0x38` |
