// Station names, kept in a table with open addressing.
#define _CRT_SECURE_NO_WARNINGS
#include "courier.h"

#include <string.h>

uint32_t name_hash(const char *name)
{
    uint32_t h = 5381;

    for (; *name; name++)
        h = h * 33 + (unsigned char)*name;
    return h;
}

int name_find(const names *n, const char *name)
{
    uint32_t i = name_hash(name) % SLOTS;

    while (n->slot[i]) {
        int station = n->slot[i] - 1;
        if (strcmp(n->name[station], name) == 0)
            return station;
        i = (i + 1) % SLOTS;
    }
    return NONE;
}

int name_add(names *n, const char *name)
{
    int station = name_find(n, name);
    uint32_t i;

    if (station != NONE)
        return station;
    if (n->used == MAX_STATIONS)
        fail("too many stations", name);
    if (strlen(name) >= NAME_SIZE)
        fail("name too long", name);
    i = name_hash(name) % SLOTS;
    while (n->slot[i])
        i = (i + 1) % SLOTS;
    station = n->used++;
    strcpy(n->name[station], name);
    n->slot[i] = (int16_t)(station + 1);
    return station;
}
