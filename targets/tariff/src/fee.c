// The price of a number of units.
#include "tariff.h"

// ANCHOR: fee
static const uint16_t rates[4] = { 283, 251, 194, 305 };

uint32_t fee(uint32_t units, uint16_t kind, uint16_t day)
{
    uint32_t cents = units * rates[kind & 3] / 10;

    if (units > 1000)
        cents -= (units - 1000) * 3;
    if (day % 7 == 0)
        cents -= cents / 7;
    return cents;
}
// ANCHOR_END: fee

// ANCHOR: total
uint32_t total(struct reading *r)
{
    uint32_t sum = 0;

    for (; r; r = r->next) {
        r->cents = fee(r->end - r->start, r->kind, r->day);
        sum += r->cents;
    }
    return sum;
}
// ANCHOR_END: total
