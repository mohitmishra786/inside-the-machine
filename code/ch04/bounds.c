// Two functions that return an entry of a table of 16 bytes, if the index is
// in range. One of them is wrong.
#include <stdio.h>
#include <stdlib.h>

// ANCHOR: bounds
static struct {
    char before[4], table[16];
} data = { "key", "a table of data" };

__attribute__((noinline)) int first(int i)
{
    return i < 16 ? data.table[i] : 0;
}

__attribute__((noinline)) int second(unsigned i)
{
    return i < 16 ? data.table[i] : 0;
}
// ANCHOR_END: bounds

int main(int argc, char **argv)
{
    int i = argc > 1 ? atoi(argv[1]) : 0;

    printf("first(%d) = %d, second(%d) = %d\n", i, first(i), i, second((unsigned)i));
    return 0;
}
