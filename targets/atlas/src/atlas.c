// atlas, the target of lab 7.1: places that belong to other places.
#include "atlas.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noipa)) static void grow(struct atlas *a)
{
    if (a->count < a->capacity)
        return;
    a->capacity = a->capacity ? a->capacity * 2 : 8;
    a->places = realloc(a->places, a->capacity * sizeof *a->places);
    if (!a->places)
        exit(2);
}

__attribute__((noipa)) static void set(struct place *p, int id, const char *name, int kind,
                                           int height, float latitude, float longitude)
{
    p->id = (uint16_t)id;
    p->name = name;
    p->kind = (uint8_t)kind;
    p->height = (int16_t)height;
    p->latitude = latitude;
    p->longitude = longitude;
}

__attribute__((noipa)) static void settle(struct atlas *a, struct place *p, uint64_t people)
{
    p->people = people;
    a->people += people;
}

__attribute__((noipa)) static int depth(const struct place *p)
{
    int n = 0;

    while ((p = p->parent))
        n++;
    return n;
}

__attribute__((noipa)) static void show(const struct place *p)
{
    printf("%u %*s%s kind %d, %d m, %.1f %.1f, %llu people\n", p->id, 2 * depth(p), "", p->name,
           p->kind, p->height, (double)p->latitude, (double)p->longitude,
           (unsigned long long)p->people);
}

int main(void)
{
    struct atlas a = { 0 };

    grow(&a);
    memset(a.places, 0, a.capacity * sizeof *a.places);
    set(&a.places[0], 1, "island", 3, 0, 54.5f, -3.25f);
    set(&a.places[1], 2, "hill", 2, 978, 54.25f, -3.0f);
    set(&a.places[2], 3, "village", 1, 90, 54.25f, -3.5f);
    a.places[1].parent = &a.places[0];
    a.places[2].parent = &a.places[1];
    a.count = 3;
    settle(&a, &a.places[2], 640);
    settle(&a, &a.places[0], 12);
    for (uint32_t i = 0; i < a.count; i++)
        show(&a.places[i]);
    printf("%llu people in %u places\n", (unsigned long long)a.people, a.count);
    free(a.places);
    return 0;
}
