// turnstile, lab 1.2: each stored byte depends on all characters before it.
// The password never exists in memory, unless somebody types it.
#include <string.h>

int accepts(const char *line);

static const unsigned char stored[] = {
    0x96, 0x4f, 0xf1, 0x1b, 0xf9, 0x4c, 0xea, 0xc3, 0x08,
};

int accepts(const char *line)
{
    unsigned char mix = 7;

    if (strlen(line) != sizeof stored)
        return 0;
    for (unsigned i = 0; i < sizeof stored; i++) {
        mix = (unsigned char)(mix * 5 + (unsigned char)line[i]);
        if (mix != stored[i])
            return 0;
    }
    return 1;
}
