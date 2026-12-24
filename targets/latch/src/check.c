// latch: the password is stored encoded, and the input is encoded the same
// way before the two are compared.
#include <string.h>

int accepts(const char *line);

// ANCHOR: accepts
#define E(i, c) ((c) ^ (0x5a + (i)))

static const unsigned char stored[] = {
    E(0, 'm'), E(1, 'a'), E(2, 'r'), E(3, 'i'), E(4, 'g'), E(5, 'o'),
    E(6, 'l'), E(7, 'd'), E(8, '-'), E(9, '7'), E(10, '2'),
};

int accepts(const char *line)
{
    if (strlen(line) != sizeof stored)
        return 0;
    for (unsigned i = 0; i < sizeof stored; i++)
        if ((unsigned char)E(i, line[i]) != stored[i])
            return 0;
    return 1;
}
// ANCHOR_END: accepts
