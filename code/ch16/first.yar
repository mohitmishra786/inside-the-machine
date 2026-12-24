// The first attempt of chapter 16: a text that keeper contains.
// ANCHOR: first
rule keeper_first
{
    strings:
        $folder = "/tmp/"
    condition:
        uint32(0) == 0x464c457f and $folder
}
// ANCHOR_END: first
