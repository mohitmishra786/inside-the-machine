// Lab 16.2: solution
//
// The first rule describes the packer: no sections, and a large segment without
// any bytes in the file. It would match other programs behind this packer. The
// packed file also shows the start of a folder name, but a better packer would
// hide it, and the shape would stay.
//
// The second rule is for the unpacked program. Its messages are encoded, but
// the author has forgotten one text, the pattern for the temporary directory.
//
// The common wrong answer uses the encoded bytes of a message. They change
// with the key, and the second copy has another one.
import "elf"

rule keeper_packed
{
    condition:
        uint32(0) == 0x464c457f and elf.number_of_sections == 0 and
        for any s in elf.segments : (
            s.type == elf.PT_LOAD and
            s.file_size == 0 and s.memory_size > 0x10000
        )
}

rule keeper_unpacked
{
    strings:
        $folder = "/tmp/keeper-XXXXXX"
    condition:
        uint32(0) == 0x464c457f and $folder
}
