// crate, the program that chapter 12 packs.
#include <stdio.h>
#include <stdlib.h>

static const char *const goods[] = { "saffron", "tin", "oak", "amber" };

int main(int argc, char **argv)
{
    if (argc != 2) {
        fputs("usage: crate NUMBER\n", stderr);
        return 2;
    }
    unsigned n = (unsigned)atoi(argv[1]);

    printf("crate %u holds %s\n", n, goods[n * 7 % 4]);
    return 0;
}
