// Reading the map file: one "FROM TO COST" link on each line.
#define _CRT_SECURE_NO_WARNINGS
#include "courier.h"

#include <stdio.h>
#include <string.h>

void map_link(map *m, const char *from, const char *to, uint32_t cost)
{
    if (m->used == MAX_LINKS)
        fail("too many links", from);
    m->links[m->used].from = name_add(&m->stations, from);
    m->links[m->used].to = name_add(&m->stations, to);
    m->links[m->used].cost = cost;
    m->used++;
}

void map_load(map *m, const char *path)
{
    char line[80], from[40], to[40];
    unsigned cost;
    FILE *f = fopen(path, "r");

    if (!f)
        fail("cannot open map", path);
    memset(m, 0, sizeof *m);
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n')
            continue;
        if (sscanf(line, "%39s %39s %u", from, to, &cost) != 3 ||
            cost > 100000)
            fail("bad link", line);
        map_link(m, from, to, cost);
    }
    fclose(f);
}
