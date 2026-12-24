// Prints the table that vault compares against, computed from the real code.
#include <stdio.h>
#include "scramble.h"

int main(void)
{
    const char *code = "zephyr-9";
    unsigned acc = 0x3b;

    printf("static const unsigned char target[8] = {");
    for (int i = 0; i < 8; i++) {
        acc = scramble(acc ^ (unsigned char)code[i]) & 0xff;
        printf("%s0x%02x", i ? ", " : "", acc);
    }
    printf("};\n");
    return 0;
}
