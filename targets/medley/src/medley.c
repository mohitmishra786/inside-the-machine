// medley, the target of lab 4.1: ten functions to match with ten listings.
#include <stddef.h>
#include <stdio.h>

struct node {
    long value;
    struct node *next;
};

int is_upper(int c) { return c >= 'A' && c <= 'Z'; }

unsigned half_up(unsigned x) { return (x + 1) / 2; }

int last_digit(int x) { return x % 10; }

int sum_to(const int *v, int n)
{
    int sum = 0;

    for (int i = 0; i < n; i++)
        sum += v[i];
    return sum;
}

size_t length(const char *s)
{
    size_t n = 0;

    while (s[n])
        n++;
    return n;
}

const struct node *last(const struct node *n)
{
    while (n->next)
        n = n->next;
    return n;
}

void swap(long *a, long *b)
{
    long old = *a;

    *a = *b;
    *b = old;
}

int max3(int a, int b, int c)
{
    int m = a > b ? a : b;

    return m > c ? m : c;
}

unsigned rotate(unsigned x, unsigned n)
{
    return x << (n & 31) | x >> (-n & 31);
}

long average(long a, long b) { return (a + b) / 2; }

int main(void)
{
    int v[] = { 1, 2, 3 };
    struct node b = { 9, NULL }, a = { 8, &b };
    long x = 3, y = 4;

    swap(&x, &y);
    printf("%d %u %d %d %zu\n", is_upper('Q'), half_up(7), last_digit(1234), sum_to(v, 3),
           length("medley"));
    printf("%ld %ld %d %u %ld\n", last(&a)->value, x, max3(2, 9, 4), rotate(1, 4),
           average(10, 20));
    return 0;
}
