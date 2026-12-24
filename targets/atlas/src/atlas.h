// The answer of lab 7.1. Do not open this file before you have tried it.
#ifndef ATLAS_H
#define ATLAS_H
#include <stdint.h>

struct place {
    uint16_t id;
    int16_t height;
    float latitude, longitude;
    struct place *parent;
    const char *name;
    uint64_t people;
    uint8_t kind;
};

struct atlas {
    struct place *places;
    uint32_t count;
    uint32_t capacity;
    uint64_t people;
};
#endif
