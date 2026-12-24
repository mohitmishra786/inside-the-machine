// Lab 7.1, solution.
//
// Why it works: the function that fills a place writes 2, 2, 4 and 4 bytes at
// the offsets 0, 2, 4 and 8. The two of 4 bytes come from xmm or s registers,
// so they are float. The loop that counts the depth loads offset 16 into the
// register of the pointer, so that is the parent. The argument of realloc is
// a multiple of 48, which is the size of a place.
// The common wrong answer puts the parent at offset 12. A pointer has to
// start at a multiple of 8, so the bytes 12 to 15 are padding.
#include <stdint.h>

struct place {
    uint16_t number;
    int16_t meters;
    float north, east;
    struct place *parent;
    const char *name;
    uint64_t people;
    uint8_t kind;
};

struct atlas {
    struct place *places;
    uint32_t used, room;
    uint64_t people;
};
