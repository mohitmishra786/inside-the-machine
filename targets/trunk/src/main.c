// trunk, the program behind the labs of chapter 12.
#include <stdio.h>
#include <stdlib.h>

static const char *const things[] = { "a map", "two coats", "nothing", "a clock", "letters" };

int main(int argc, char **argv)
{
    if (argc != 2) {
        fputs("usage: trunk NUMBER\n", stderr);
        return 2;
    }
    unsigned n = (unsigned)atoi(argv[1]);

    printf("trunk %u holds %s\n", n, things[(n ^ n >> 3) % 5]);
    return 0;
}
