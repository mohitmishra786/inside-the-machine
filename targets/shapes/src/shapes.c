// Small functions, one idea each. Chapter 4 reads them after compilation.
#include "shapes.h"

// ANCHOR: clamp
int clamp(int x, int limit)
{
    if (x > limit)
        x = limit;
    return x;
}
// ANCHOR_END: clamp

// ANCHOR: refill
void refill(struct tank *t)
{
    if (t->level < t->low)
        order(t, t->size - t->level);
}
// ANCHOR_END: refill

// ANCHOR: count
int count(const char *s, char c, int n)
{
    int found = 0;

    for (int i = 0; i < n; i++)
        if (s[i] == c)
            found++;
    return found;
}
// ANCHOR_END: count

// ANCHOR: price
int price(int kind)
{
    switch (kind) {
    case 0: return 120;
    case 1: return 45;
    case 2: return 310;
    case 3: return 75;
    case 4: return 99;
    default: return 0;
    }
}
// ANCHOR_END: price

// ANCHOR: apply
long long apply(int op, long long a, long long b)
{
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return a & b;
    case 4: return a | b;
    case 5: return a ^ b;
    case 6: return ~a;
    case 8: return -a;
    case 9: return a > b;
    case 10: return a == b;
    case 11: return a * 8 + b;
    default: return 0;
    }
}
// ANCHOR_END: apply

// ANCHOR: worth
long long worth(const struct item *i)
{
    long long sum = 0;

    for (; i; i = i->next)
        sum += i->count * i->price;
    return sum;
}
// ANCHOR_END: worth

// ANCHOR: count_of
int count_of(const struct item *shelf, int n)
{
    return shelf[n].count;
}
// ANCHOR_END: count_of

// ANCHOR: twice
int twice(int (*f)(int), int x)
{
    return f(x) + f(x + 1);
}
// ANCHOR_END: twice
