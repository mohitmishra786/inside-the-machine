// The structs that chapter 7 recovers from the code of roster.
#ifndef ROSTER_H
#define ROSTER_H
#include <stddef.h>
#include <stdint.h>

// ANCHOR: entry
struct entry {
    struct entry *next;
    char *name;
    uint32_t hash;
    uint16_t visits;
    uint8_t vip;
    int32_t scores[4];
    double balance;
};
// ANCHOR_END: entry

// ANCHOR: table
struct table {
    struct entry **buckets;
    uint32_t size;
    uint32_t used;
};
// ANCHOR_END: table

uint32_t hash_of(const char *s);
struct entry *find(const struct table *t, const char *name);
struct entry *add(struct table *t, const char *name);
void visit(struct entry *e, int score, double paid);
int best(const struct entry *e);
#endif
