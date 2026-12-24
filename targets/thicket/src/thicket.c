// thicket: a charm of eight characters. Each one adds to a sum in one of two
// ways. The number of ways through the function is 2 to the power 8.
#include <stdio.h>
#include <string.h>

// ANCHOR: charm
static const int odd[8]  = { 20, 21, 22, 23, 24, 25, 26, 27 };
static const int even[8] = {  1,  2,  3,  4,  5,  6,  7,  8 };

int charm(const char *s)
{
    int sum = 0;

    if (strlen(s) != 8)
        return 0;
    for (int i = 0; i < 8; i++) {
        if (s[i] & 1)
            sum += odd[i];
        else
            sum += even[i];
    }
    return sum == 36;
}
// ANCHOR_END: charm

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: thicket CHARM\n");
        return 2;
    }
    int holds = charm(argv[1]);

    puts(holds ? "the charm holds" : "the charm fades");
    return !holds;
}
