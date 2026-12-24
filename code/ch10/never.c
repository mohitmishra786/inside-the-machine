// Try the condition of cloak for every value of a 32-bit number.
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t count = 0;

    for (uint64_t n = 0; n <= UINT32_MAX; n++) {
        uint32_t sum = (uint32_t)n;

        count += (sum * (sum + 1) & 1) != 0;
    }
    printf("true for %" PRIu64 " of 4294967296 values\n", count);
    return 0;
}
