// cloak checks the number on a ticket. Its messages are encoded, one of its
// conditions is never true, and one function has lost its shape.
#include "cloak.h"

#include <stdio.h>

// ANCHOR: messages
#define E(letter, i) ((unsigned char)((letter) ^ (0x5a + 29 * (i))))

static const unsigned char valid[] = {
    E('t', 0), E('i', 1), E('c', 2), E('k', 3), E('e', 4), E('t', 5),
    E(' ', 6), E('i', 7), E('s', 8), E(' ', 9), E('v', 10), E('a', 11),
    E('l', 12), E('i', 13), E('d', 14), E(0, 15),
};
// ANCHOR_END: messages
static const unsigned char wrong[] = {
    E('w', 0), E('r', 1), E('o', 2), E('n', 3), E('g', 4), E(' ', 5),
    E('t', 6), E('i', 7), E('c', 8), E('k', 9), E('e', 10), E('t', 11),
    E(0, 12),
};
static const unsigned char usage[] = {
    E('u', 0), E('s', 1), E('a', 2), E('g', 3), E('e', 4), E(':', 5),
    E(' ', 6), E('c', 7), E('l', 8), E('o', 9), E('a', 10), E('k', 11),
    E(' ', 12), E('T', 13), E('I', 14), E('C', 15), E('K', 16), E('E', 17),
    E('T', 18), E(0, 19),
};

int main(int argc, char **argv)
{
    char line[32];

    if (argc != 2) {
        reveal(line, usage);
        puts(line);
        return 2;
    }
    int sum = grade(argv[1]);
    int good = sum >= 0 && verdict((unsigned)sum);

    reveal(line, good ? valid : wrong);
    puts(line);
    return !good;
}
