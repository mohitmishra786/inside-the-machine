// Lab 16.2: a rule for keeper
//
// The rule must match keeper.packed and the program that you unpack from it.
// It must also match both files of a second copy, whose texts are encoded
// with another key. It must match none of 500 programs of the system. You may
// write several rules. One match is enough for each file.
//
// Check it with: make exercise CH=16 N=2

rule keeper
{
    strings:
        $folder = "/tmp/"
    condition:
        uint32(0) == 0x464c457f and $folder
}
