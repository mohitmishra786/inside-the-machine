// Call every function of shapes.c, so that the listings belong to a program
// that runs.
#include "shapes.h"

#include <stdio.h>

void order(struct tank *t, int amount)
{
    t->level += amount;
}

static int square(int x)
{
    return x * x;
}

int main(void)
{
    struct tank t = { 100, 20, 30 };
    struct item b = { 'b', 3, 50, NULL }, a = { 'a', 2, 100, &b }, shelf[2] = { a, b };

    printf("clamp %d %d\n", clamp(7, 10), clamp(12, 10));
    refill(&t);
    printf("refill %d\n", t.level);
    printf("count %d\n", count("banana", 'a', 6));
    printf("price %d %d\n", price(2), price(9));
    printf("apply");
    for (int op = 0; op < 13; op++)
        printf(" %lld", apply(op, 12, 10));
    printf("\nworth %lld\n", worth(&a));
    printf("count_of %d\n", count_of(shelf, 1));
    printf("twice %d\n", twice(square, 3));
    return 0;
}
