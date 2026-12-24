// roster reads lines "NAME SCORE PAID" and prints one line for each guest.
#include "roster.h"

#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    struct table t = { .size = 8 };
    char name[32];
    int score;
    double paid;

    t.buckets = calloc(t.size, sizeof *t.buckets);
    if (!t.buckets)
        return 2;
    while (scanf("%31s %d %lf", name, &score, &paid) == 3) {
        struct entry *e = find(&t, name);

        visit(e ? e : add(&t, name), score, paid);
    }
    for (uint32_t i = 0; i < t.size; i++)
        for (struct entry *e = t.buckets[i]; e; e = e->next)
            printf("%-8s visits %d best %d paid %.2f%s\n", e->name, e->visits, best(e),
                   e->balance, e->vip ? " vip" : "");
    printf("%u guests\n", t.used);
    for (uint32_t i = 0; i < t.size; i++)
        while (t.buckets[i]) {
            struct entry *next = t.buckets[i]->next;

            free(t.buckets[i]->name);
            free(t.buckets[i]);
            t.buckets[i] = next;
        }
    free(t.buckets);
    return 0;
}
