// Two calls whose arguments can be told apart by their values. The listing of
// call_mixed shows where each convention puts them.
#include <stdio.h>

// ANCHOR: calls
struct pair {
    long long first, second;
};

int mixed(int one, double half, const char *text, int two,
          long long three, int four, int five, int six, int seven,
          char eight, char nine);

int call_mixed(void)
{
    return mixed(1, 0.5, "text", 2, 3, 4, 5, 6, 7, 8, 9) + 1;
}

int call_printf(void)
{
    return printf("%d %f\n", 7, 0.5) + 1;
}

struct pair make_pair(long long a, long long b)
{
    struct pair p = { a, b };
    return p;
}
// ANCHOR_END: calls
