// The types and functions of tariff.
#ifndef TARIFF_H
#define TARIFF_H
#include <stdint.h>

// ANCHOR: reading
struct reading {
    char name[12];
    uint32_t start, end;
    uint16_t kind;
    uint16_t day;
    uint32_t cents;
    struct reading *next;
};
// ANCHOR_END: reading

uint32_t fee(uint32_t units, uint16_t kind, uint16_t day);
uint32_t total(struct reading *r);
#endif
