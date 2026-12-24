// Dijkstra's algorithm, and printing the route it found.
#include "courier.h"

#include <stdio.h>

void plan_make(plan *p, const map *m, int from)
{
    static heap h;

    for (int i = 0; i < MAX_STATIONS; i++) {
        p->cost[i] = UINT32_MAX;
        p->before[i] = NONE;
    }
    p->cost[from] = 0;
    h.used = 0;
    heap_push(&h, 0, from);
    while (h.used > 0) {
        entry e = heap_pop(&h);
        if (e.cost > p->cost[e.station])
            continue;
        for (int i = 0; i < m->used; i++) {
            const link *l = &m->links[i];
            if (l->from != e.station || e.cost + l->cost >= p->cost[l->to])
                continue;
            p->cost[l->to] = e.cost + l->cost;
            p->before[l->to] = e.station;
            heap_push(&h, p->cost[l->to], l->to);
        }
    }
}

void plan_print(const plan *p, const map *m, int station)
{
    if (p->before[station] != NONE) {
        plan_print(p, m, p->before[station]);
        fputs(" -> ", stdout);
    }
    fputs(m->stations.name[station], stdout);
}
