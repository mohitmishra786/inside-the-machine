// A rule for files that went through the packer of chapter 12.
// ANCHOR: packed
import "elf"

rule packed_like_keeper
{
    condition:
        uint32(0) == 0x464c457f and elf.number_of_sections == 0 and
        for any s in elf.segments : (
            s.type == elf.PT_LOAD and
            s.file_size == 0 and s.memory_size > 0x10000
        )
}
// ANCHOR_END: packed
