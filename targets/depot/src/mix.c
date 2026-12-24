// The inner step of the seal: 32-bit FNV-1a over one string.
//
// The build gives this file no unwind data. Hand-written assembly often
// has none either, and the chapter needs a function in that position.
#include "depot.h"

// ANCHOR: seal_mix
uint32_t seal_mix(uint32_t h, const char *text)
{
    for (; *text; text++) {
        h ^= (unsigned char)*text;
        h *= 16777619u;
    }
    return h;
}
// ANCHOR_END: seal_mix
