// total and fee, written again from the decompiled code.
#include <stdint.h>

// ANCHOR: rebuilt
struct reading {
    char name[12];
    uint32_t start, end;
    uint16_t kind, day;
    uint32_t cents;
    struct reading *next;
};

uint32_t fee(uint32_t units, uint16_t kind, uint16_t day)
{
    static const uint16_t rates[] = { 283, 251, 194, 305 };
    uint32_t cents = units * rates[kind % 4] / 10;

    if (units > 1000)
        cents -= 3 * (units - 1000);
    if (day % 7 == 0)
        cents -= cents / 7;
    return cents;
}
// ANCHOR_END: rebuilt

uint32_t total(struct reading *r)
{
    uint32_t sum = 0;

    for (; r; r = r->next)
        sum += r->cents = fee(r->end - r->start, r->kind, r->day);
    return sum;
}
