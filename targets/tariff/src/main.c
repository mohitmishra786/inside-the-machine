// tariff reads lines with a name, a kind, a day and two meter readings, and
// prints what each customer has to pay.
#include "tariff.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

// ANCHOR: leave
// Called at the end of every run. A test program replaces it.
__attribute__((noreturn)) void (*leave)(int) = exit;

__attribute__((noreturn)) static void give_up(const char *why)
{
    fprintf(stderr, "tariff: %s\n", why);
    leave(2);
}
// ANCHOR_END: leave

// ANCHOR: say
static void say(const char *format, ...)
{
    va_list list;

    va_start(list, format);
    vprintf(format, list);
    va_end(list);
}
// ANCHOR_END: say

static struct reading *read_one(FILE *f)
{
    struct reading *r = calloc(1, sizeof *r);

    if (!r)
        give_up("out of memory");
    int n = fscanf(f, "%11s %hu %hu %u %u", r->name, &r->kind, &r->day, &r->start, &r->end);

    if (n == EOF) {
        free(r);
        return NULL;
    }
    if (n != 5)
        give_up("a line is not complete");
    if (r->end < r->start)
        give_up("a meter ran backwards");
    return r;
}

int main(int argc, char **argv)
{
    struct reading *first = NULL, **last = &first;
    FILE *f = argc > 1 ? fopen(argv[1], "r") : stdin;

    if (!f)
        give_up("cannot open the file");
    while ((*last = read_one(f)))
        last = &(*last)->next;

    uint32_t sum = total(first);

    for (struct reading *r = first; r; r = r->next)
        say("%-12s%6u units%8u.%02u\n", r->name, r->end - r->start, r->cents / 100, r->cents % 100);
    say("%-12s%20u.%02u\n", "total", sum / 100, sum % 100);
    while (first) {
        struct reading *next = first->next;

        free(first);
        first = next;
    }
    leave(0);
}
