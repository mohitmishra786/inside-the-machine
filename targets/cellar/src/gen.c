// Writes the table cellar compares against, computed from the real code.
#include <stdint.h>
#include <stdio.h>

static uint8_t knead(uint8_t acc, uint8_t c)
{
    acc ^= c;
    acc = (uint8_t)((acc << 3) | (acc >> 5));
    return acc + 0x2b;
}

int main(void)
{
    const char *code = "copper";
    uint8_t acc = 0x6d;

    printf("static const unsigned char target[6] = {");
    for (int i = 0; i < 6; i++) {
        acc = knead(acc, (uint8_t)code[i]);
        printf("%s0x%02x", i ? ", " : "", acc);
    }
    printf("};\n");
    return 0;
}
