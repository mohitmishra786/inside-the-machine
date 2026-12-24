// Lab 6.1, solution.
//
// Why it works: the step from one letter to the next is 16 bytes, so that is
// the size of the struct. Offset 6 is read as 2 bytes, 8 and 9 as single
// bytes, and 12 is written as 4 bytes. Half of a number divided by 0x19 is a
// division by 50. The product with -0x55 in one byte asks for a remainder of 1
// after a division by 3. The line with 0x18 and 0x66 is the line above it plus
// one fifth: 20 becomes 24, and 85 becomes 102.
//
// The common wrong answer returns the wrong number for a bad zone. The
// result there is minus the position of the letter, counted from 1. The
// letters before it have their price already, and the checker looks at them.
#include <stdint.h>

struct letter {
    char code[6];
    uint16_t grams;
    uint8_t zone, flags;
    uint32_t cents;
};

int stamp(struct letter *l, int count)
{
    int sum = 0;

    for (int i = 0; i < count; i++) {
        uint32_t cents = 85 + l[i].grams / 50 * 20;

        if (l[i].zone > 12)
            return -(i + 1);
        if (l[i].zone % 3 == 1)
            cents += cents / 5;
        if (l[i].flags & 4)
            cents = cents * 3 / 2;
        l[i].cents = cents;
        sum += (int)cents;
    }
    return sum;
}
