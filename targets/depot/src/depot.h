// depot: a small stock ledger. The file it keeps ends in a seal, a
// checksum over every item, so that edits made by hand are noticed.
#ifndef DEPOT_H
#define DEPOT_H

#include <stddef.h>
#include <stdint.h>

#define MAX_ITEMS 64
#define NAME_SIZE 24

typedef struct {
    char name[NAME_SIZE];
    uint32_t count;
} item;

typedef struct {
    item items[MAX_ITEMS];
    size_t used;
    uint32_t seal;  // the value stored in the file
} store;

_Noreturn void fail(const char *what, const char *detail);

void store_load(store *s, const char *path);
void store_save(store *s, const char *path);
item *store_find(store *s, const char *name);

uint32_t store_seal(const store *s);
uint32_t seal_mix(uint32_t h, const char *text);

#endif
