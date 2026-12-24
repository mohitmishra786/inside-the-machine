// Reading, writing, searching and sealing the ledger file.
#define _CRT_SECURE_NO_WARNINGS
#include "depot.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Noreturn void fail(const char *what, const char *detail)
{
    fprintf(stderr, "depot: %s: %s\n", what, detail);
    exit(1);
}

// ANCHOR: parse_line
static void parse_line(store *s, const char *line)
{
    char name[NAME_SIZE];
    unsigned count;

    if (sscanf(line, "%23s %u", name, &count) != 2)
        fail("bad line", line);
    if (s->used == MAX_ITEMS)
        fail("too many items", name);
    strcpy(s->items[s->used].name, name);
    s->items[s->used].count = count;
    s->used++;
}
// ANCHOR_END: parse_line

void store_load(store *s, const char *path)
{
    char line[80];
    unsigned seal;
    FILE *f = fopen(path, "r");

    if (!f)
        fail("cannot open", path);
    if (!fgets(line, sizeof line, f) || strcmp(line, "depot 1\n") != 0)
        fail("not a depot file", path);

    memset(s, 0, sizeof *s);
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = '\0';
        if (sscanf(line, "seal %8x", &seal) == 1) {
            s->seal = seal;
            fclose(f);
            return;
        }
        parse_line(s, line);
    }
    fail("no seal", path);
}

static int by_name(const void *a, const void *b)
{
    return strcmp(((const item *)a)->name, ((const item *)b)->name);
}

void store_save(store *s, const char *path)
{
    FILE *f = fopen(path, "w");

    if (!f)
        fail("cannot write", path);
    qsort(s->items, s->used, sizeof s->items[0], by_name);
    fputs("depot 1\n", f);
    for (size_t i = 0; i < s->used; i++)
        fprintf(f, "%s %u\n", s->items[i].name, (unsigned)s->items[i].count);
    s->seal = store_seal(s);
    fprintf(f, "seal %08x\n", (unsigned)s->seal);
    if (fclose(f) != 0)
        fail("cannot finish", path);
}

item *store_find(store *s, const char *name)
{
    for (size_t i = 0; i < s->used; i++)
        if (strcmp(s->items[i].name, name) == 0)
            return &s->items[i];
    return NULL;
}

// ANCHOR: store_seal
uint32_t store_seal(const store *s)
{
    char text[NAME_SIZE + 16];
    uint32_t h = 2166136261u;

    for (size_t i = 0; i < s->used; i++) {
        snprintf(text, sizeof text, "%s=%u;", s->items[i].name,
                 (unsigned)s->items[i].count);
        h = seal_mix(h, text);
    }
    return h;
}
// ANCHOR_END: store_seal
