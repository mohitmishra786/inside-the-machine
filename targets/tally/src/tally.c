// tally counts the lines, words and bytes on its input.
#include <stdio.h>

// ANCHOR: data
static const char *const names[] = { "lines", "words", "bytes" };
int width = 8;               // has a value before the program starts
static char buffer[65536];   // starts as zeros
static unsigned long totals[3];
// ANCHOR_END: data

static void count(size_t n)
{
    static int in_word;

    for (size_t i = 0; i < n; i++) {
        int space = buffer[i] == ' ' || buffer[i] == '\n' || buffer[i] == '\t';

        totals[0] += buffer[i] == '\n';
        totals[1] += !space && !in_word;
        in_word = !space;
    }
    totals[2] += (unsigned long)n;
}

int main(void)
{
    size_t n;

    while ((n = fread(buffer, 1, sizeof buffer, stdin)) > 0)
        count(n);
    for (int i = 0; i < 3; i++)
        printf("%-*s%lu\n", width, names[i], totals[i]);
    return 0;
}
