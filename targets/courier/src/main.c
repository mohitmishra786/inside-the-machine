// The command line of courier.
#include "courier.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static map m;

_Noreturn void fail(const char *what, const char *detail)
{
    fprintf(stderr, "courier: %s: %s\n", what, detail);
    exit(1);
}

static _Noreturn void usage(void)
{
    fputs("usage: courier stations MAP\n"
          "       courier route MAP FROM TO\n", stderr);
    exit(2);
}

static int by_name(const void *a, const void *b)
{
    return strcmp(m.stations.name[*(const int *)a],
                  m.stations.name[*(const int *)b]);
}

static int cmd_stations(char **arg)
{
    int order[MAX_STATIONS];

    map_load(&m, arg[0]);
    for (int i = 0; i < m.stations.used; i++)
        order[i] = i;
    qsort(order, (size_t)m.stations.used, sizeof order[0], by_name);
    for (int i = 0; i < m.stations.used; i++)
        puts(m.stations.name[order[i]]);
    return 0;
}

static int station_or_fail(const char *name)
{
    int station = name_find(&m.stations, name);

    if (station == NONE)
        fail("unknown station", name);
    return station;
}

static int cmd_route(char **arg)
{
    static plan p;
    int from, to;

    map_load(&m, arg[0]);
    from = station_or_fail(arg[1]);
    to = station_or_fail(arg[2]);
    plan_make(&p, &m, from);
    if (p.cost[to] == UINT32_MAX) {
        puts("no route");
        return 1;
    }
    plan_print(&p, &m, to);
    printf("\ncost %u\n", (unsigned)p.cost[to]);
    return 0;
}

static const struct {
    const char *name;
    int args;
    int (*run)(char **arg);
} commands[] = {
    {"stations", 1, cmd_stations},
    {"route", 3, cmd_route},
};

int main(int argc, char **argv)
{
    size_t n = sizeof commands / sizeof commands[0];

    for (size_t i = 0; argc > 2 && i < n; i++)
        if (strcmp(argv[1], commands[i].name) == 0 &&
            argc - 2 == commands[i].args)
            return commands[i].run(argv + 2);
    usage();
}
