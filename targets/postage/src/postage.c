// postage, the target of lab 6.1: the price of a list of letters.
#include "postage.h"

int stamp(struct letter *l, int count)
{
    int sum = 0;

    for (int i = 0; i < count; i++) {
        uint32_t cents = 85 + 20 * (l[i].grams / 50u);

        if (l[i].zone > 12)
            return -i - 1;
        if (l[i].zone % 3 == 1)
            cents += cents / 5;
        if (l[i].flags & 4)
            cents = cents * 3 / 2;
        l[i].cents = cents;
        sum += (int)cents;
    }
    return sum;
}
