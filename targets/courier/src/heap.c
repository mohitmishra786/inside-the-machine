// A binary heap with the cheapest entry on top.
#include "courier.h"

void heap_push(heap *h, uint32_t cost, int station)
{
    int i = h->used++;

    while (i > 0 && h->e[(i - 1) / 2].cost > cost) {
        h->e[i] = h->e[(i - 1) / 2];
        i = (i - 1) / 2;
    }
    h->e[i].cost = cost;
    h->e[i].station = station;
}

entry heap_pop(heap *h)
{
    entry top = h->e[0];
    entry last = h->e[--h->used];
    int i = 0;

    for (;;) {
        int child = 2 * i + 1;
        if (child >= h->used)
            break;
        if (child + 1 < h->used && h->e[child + 1].cost < h->e[child].cost)
            child++;
        if (last.cost <= h->e[child].cost)
            break;
        h->e[i] = h->e[child];
        i = child;
    }
    h->e[i] = last;
    return top;
}
