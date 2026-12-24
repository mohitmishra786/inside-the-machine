#include "scramble.h"

// ANCHOR: scramble
uint32_t scramble(uint32_t x)
{
    x ^= x >> 7;
    x *= 0x9e3779b1u;
    x ^= x >> 11;
    return x;
}
// ANCHOR_END: scramble
