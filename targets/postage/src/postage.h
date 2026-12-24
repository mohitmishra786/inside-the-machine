// The answer of lab 6.1. Do not open this file before you have tried it.
#ifndef POSTAGE_H
#define POSTAGE_H
#include <stdint.h>

struct letter {
    char code[6];
    uint16_t grams;
    uint8_t zone;
    uint8_t flags;
    uint32_t cents;
};

int stamp(struct letter *l, int count);
#endif
