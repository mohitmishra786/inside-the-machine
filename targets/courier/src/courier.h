// courier: finds the cheapest route between two stations in a text file.
#ifndef COURIER_H
#define COURIER_H

#include <stdint.h>

#define MAX_STATIONS 128
#define MAX_LINKS 512
#define NAME_SIZE 16
#define SLOTS 256  // a power of two, larger than MAX_STATIONS
#define NONE (-1)

typedef struct {
    char name[MAX_STATIONS][NAME_SIZE];
    int16_t slot[SLOTS];  // station number plus one, 0 when empty
    int used;
} names;

typedef struct {
    int from, to;
    uint32_t cost;
} link;

typedef struct {
    names stations;
    link links[MAX_LINKS];
    int used;
} map;

typedef struct {
    uint32_t cost;
    int station;
} entry;

typedef struct {
    entry e[MAX_LINKS + 1];
    int used;
} heap;

typedef struct {
    uint32_t cost[MAX_STATIONS];
    int before[MAX_STATIONS];
} plan;

_Noreturn void fail(const char *what, const char *detail);

uint32_t name_hash(const char *name);
int name_find(const names *n, const char *name);
int name_add(names *n, const char *name);

void heap_push(heap *h, uint32_t cost, int station);
entry heap_pop(heap *h);

void map_link(map *m, const char *from, const char *to, uint32_t cost);
void map_load(map *m, const char *path);

void plan_make(plan *p, const map *m, int from);
void plan_print(const plan *p, const map *m, int station);

#endif
