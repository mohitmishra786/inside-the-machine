// Compare the constants of the compiler with the divisions they stand for,
// for every value that the variables can have.
#include <inttypes.h>
#include <stdio.h>

// ANCHOR: division
static uint32_t by_seven(uint32_t x)
{
    uint32_t high = (uint32_t)((uint64_t)x * 0x24924925 >> 32);

    return ((x - high) / 2 + high) >> 2;
}

static int seventh(uint16_t day)
{
    return (uint16_t)(day * 0x6db7) < 0x2493;
}
// ANCHOR_END: division

int main(void)
{
    uint64_t wrong = 0;

    for (uint64_t x = 0; x <= UINT32_MAX; x++)
        wrong += by_seven((uint32_t)x) != (uint32_t)x / 7;
    printf("x / 7: %" PRIu64 " of 4294967296 values differ\n", wrong);
    wrong = 0;
    for (uint32_t day = 0; day <= UINT16_MAX; day++)
        wrong += seventh((uint16_t)day) != (day % 7 == 0);
    printf("day %% 7 == 0: %" PRIu64 " of 65536 values differ\n", wrong);
    return 0;
}
