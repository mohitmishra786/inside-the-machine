// cellar: the checker of the lab. It opens for one six-character code.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "target.h"

// ANCHOR: knead
static uint8_t knead(uint8_t acc, uint8_t c)
{
    acc ^= c;
    acc = (uint8_t)((acc << 3) | (acc >> 5));   // rotate left by three
    return acc + 0x2b;
}
// ANCHOR_END: knead

int opens(const char *code)
{
    uint8_t acc = 0x6d;

    if (strlen(code) != 6)
        return 0;
    for (int i = 0; i < 6; i++) {
        uint8_t c = (uint8_t)code[i];

        if (c < 0x20 || c > 0x7e)
            return 0;
        acc = knead(acc, c);
        if (acc != target[i])
            return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: cellar CODE\n");
        return 2;
    }
    puts(opens(argv[1]) ? "the cellar opens" : "the cellar stays locked");
    return !opens(argv[1]);
}
