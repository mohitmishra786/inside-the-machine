// The three disguises. The sum in grade fits an int for tickets of up to
// 21,844 letters.
#include "cloak.h"

// ANCHOR: reveal
void reveal(char *out, const unsigned char *in)
{
    for (unsigned i = 0;; i++) {
        out[i] = (char)(in[i] ^ (0x5a + 29 * i));
        if (!out[i])
            return;
    }
}
// ANCHOR_END: reveal

// ANCHOR: verdict
int verdict(unsigned sum)
{
    if (sum * (sum + 1) & 1)
        return sum % 89 == 17;
    return sum % 97 == 42;
}
// ANCHOR_END: verdict

// grade_plain.c has the same function as somebody would write it.
// ANCHOR: flat
int grade(const char *s)
{
    int sum = 0, other = 0, i = 0;
    volatile unsigned state = 0x3a1c;

    for (;;) {
        switch (state) {
        case 0x3a1c: i = 0; state = 0x91e7; break;
        case 0x91e7:
            if (s[i]) state = 0x5d03; else state = 0x1f38;
            break;
// ANCHOR_END: flat
        case 0x5d03:
            if (s[i] >= '0' && s[i] <= '9')
                state = 0x27b5;
            else
                state = 0xc46a;
            break;
        case 0x27b5: sum += (s[i] - '0') * (i + 1); state = 0x7e91; break;
        case 0xc46a: other++; state = 0x7e91; break;
        case 0x7e91: i++; state = 0x91e7; break;
        case 0x1f38: if (other > 1) state = 0xe2d6; else state = 0x6840; break;
        case 0xe2d6: return -1;
        case 0x6840: return sum;
        }
    }
}
