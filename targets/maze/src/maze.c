// maze, the target of lab 10.1. Its states are computed from one another.
#include <stdio.h>
#include <stdlib.h>

enum { START = 0x2b07, TEST = 0xd1c4, PARITY = 0x64f9, ODD = 0x0e5a,
       EVEN = 0xb832, NEXT = 0x71ad, DONE = 0x4c68, GIVE_UP = 0xf913 };

__attribute__((noinline)) int wander(unsigned n)
{
    int steps = 0;
    volatile unsigned state = START;

    for (;;) {
        switch (state) {
        case START: steps = 0; state ^= START ^ TEST; break;
        case TEST:
            if (n == 1)
                state ^= TEST ^ DONE;
            else
                state ^= TEST ^ PARITY;
            break;
        case PARITY:
            if (n % 2)
                state ^= PARITY ^ ODD;
            else
                state ^= PARITY ^ EVEN;
            break;
        case ODD: n = 3 * n + 1; state ^= ODD ^ NEXT; break;
        case EVEN: n /= 2; state ^= EVEN ^ NEXT; break;
        case NEXT:
            if (++steps > 1000)
                state ^= NEXT ^ GIVE_UP;
            else
                state ^= NEXT ^ TEST;
            break;
        case DONE: return steps;
        case GIVE_UP: return -1;
        }
    }
}

int main(int argc, char **argv)
{
    unsigned n = argc > 1 ? (unsigned)strtoul(argv[1], NULL, 10) : 27;

    printf("%u needs %d steps\n", n, wander(n));
    return 0;
}
