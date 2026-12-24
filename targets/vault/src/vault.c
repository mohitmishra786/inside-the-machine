// vault: a lock that opens for one eight-character code.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "scramble.h"
#include "target.h"

// ANCHOR: opens
int opens(const char *code)
{
    unsigned acc = 0x3b;

    if (strlen(code) != 8)
        return 0;
    for (int i = 0; i < 8; i++) {
        unsigned c = (unsigned char)code[i];

        if (c < 0x20 || c > 0x7e)       // printable only
            return 0;
        acc = scramble(acc ^ c) & 0xff;
        if (acc != target[i])
            return 0;
    }
    return 1;
}
// ANCHOR_END: opens

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: vault CODE\n");
        return 2;
    }
    if (opens(argv[1])) {
        puts("the vault opens");
        return 0;
    }
    puts("the vault stays shut");
    return 1;
}
