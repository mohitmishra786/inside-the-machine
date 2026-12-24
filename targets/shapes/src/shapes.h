// The types that chapter 4 looks for in compiled code.
#ifndef SHAPES_H
#define SHAPES_H
#include <stddef.h>

struct tank {
    int size, level, low;
};

// ANCHOR: item
struct item {
    char tag;
    int count;
    long long price;
    struct item *next;
};
// ANCHOR_END: item

int clamp(int x, int limit);
void order(struct tank *t, int amount);
void refill(struct tank *t);
int count(const char *s, char c, int n);
int price(int kind);
long long apply(int op, long long a, long long b);
long long worth(const struct item *i);
int count_of(const struct item *shelf, int n);
int twice(int (*f)(int), int x);
#endif
