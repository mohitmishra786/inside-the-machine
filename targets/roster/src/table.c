// A hash table of guests with a linked list in each bucket.
#include "roster.h"

#include <stdlib.h>
#include <string.h>

uint32_t hash_of(const char *s)
{
    uint32_t h = 2166136261u;

    for (; *s; s++)
        h = (h ^ (unsigned char)*s) * 16777619u;
    return h;
}

// ANCHOR: find
struct entry *find(const struct table *t, const char *name)
{
    uint32_t hash = hash_of(name);
    struct entry *e = t->buckets[hash % t->size];

    while (e && (e->hash != hash || strcmp(e->name, name)))
        e = e->next;
    return e;
}
// ANCHOR_END: find

struct entry *add(struct table *t, const char *name)
{
    struct entry *e = calloc(1, sizeof *e);
    size_t n = strlen(name) + 1;

    if (!e || !(e->name = malloc(n)))
        exit(2);
    memcpy(e->name, name, n);
    e->hash = hash_of(name);
    e->next = t->buckets[e->hash % t->size];
    t->buckets[e->hash % t->size] = e;
    t->used++;
    return e;
}

// ANCHOR: visit
void visit(struct entry *e, int score, double paid)
{
    e->scores[e->visits % 4] = score;
    e->visits++;
    e->balance += paid;
    if (e->balance > 100)
        e->vip = 1;
}
// ANCHOR_END: visit

// ANCHOR: best
int best(const struct entry *e)
{
    int top = e->scores[0];

    for (int i = 1; i < 4; i++)
        if (e->scores[i] > top)
            top = e->scores[i];
    return top;
}
// ANCHOR_END: best
