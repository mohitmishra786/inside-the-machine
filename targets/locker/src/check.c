// locker, lab 1.1: the program decodes the password into memory and then
// compares it with the input.
#include <string.h>

int accepts(const char *line);

#define E(c) (0xff - (c))

unsigned char stored[] = {
    E('h'), E('e'), E('r'), E('o'), E('n'), E('.'), E('o'), E('n'),
    E('.'), E('i'), E('c'), E('e'),
};

int accepts(const char *line)
{
    char plain[sizeof stored + 1];

    for (unsigned i = 0; i < sizeof stored; i++)
        plain[i] = (char)E(stored[i]);
    plain[sizeof stored] = '\0';
    return strcmp(line, plain) == 0;
}
