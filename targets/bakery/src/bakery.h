// The functions of bakery, in three source files.
#ifndef BAKERY_H
#define BAKERY_H

// A price that can be paid without small coins.
static inline int rounded(int cents)
{
    return (cents + 4) / 5 * 5;
}

// Both are small. noinline keeps them out of main.
__attribute__((noinline)) int pieces(const int *boxes, int n);
__attribute__((noinline)) int minutes(const int *route, int n);
int order(int pieces, int km);
int by_van(int cents, int km);
int on_foot(int cents, int km);
#endif
