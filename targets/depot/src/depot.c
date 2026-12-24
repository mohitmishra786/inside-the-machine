// The command line of depot.
#define _CRT_SECURE_NO_WARNINGS
#include "depot.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static _Noreturn void usage(void)
{
    fputs("usage: depot list|check FILE\n"
          "       depot add|take FILE ITEM COUNT\n", stderr);
    exit(2);
}

static uint32_t parse_count(const char *text)
{
    char *end;
    unsigned long n = strtoul(text, &end, 10);

    if (*text == '\0' || *end != '\0' || n > 1000000)
        fail("bad count", text);
    return (uint32_t)n;
}

static void show(const item *it)
{
    printf("%-24s %7u\n", it->name, (unsigned)it->count);
}

static int cmd_list(char **arg)
{
    store s;

    store_load(&s, arg[0]);
    for (size_t i = 0; i < s.used; i++)
        show(&s.items[i]);
    printf("%u items\n", (unsigned)s.used);
    return 0;
}

// ANCHOR: cmd_check
static int cmd_check(char **arg)
{
    store s;

    store_load(&s, arg[0]);
    uint32_t seal = store_seal(&s);
    if (seal != s.seal) {
        printf("seal broken: file says %08x, contents give %08x\n",
               (unsigned)s.seal, (unsigned)seal);
        return 1;
    }
    puts("seal intact");
    return 0;
}
// ANCHOR_END: cmd_check

static int cmd_add(char **arg)
{
    store s;

    if (strlen(arg[1]) >= NAME_SIZE)
        fail("name too long", arg[1]);
    store_load(&s, arg[0]);
    item *it = store_find(&s, arg[1]);
    if (!it) {
        if (s.used == MAX_ITEMS)
            fail("depot is full", arg[1]);
        it = &s.items[s.used++];
        strcpy(it->name, arg[1]);
        it->count = 0;
    }
    it->count += parse_count(arg[2]);
    store_save(&s, arg[0]);
    return 0;
}

static int cmd_take(char **arg)
{
    store s;

    store_load(&s, arg[0]);
    item *it = store_find(&s, arg[1]);
    uint32_t n = parse_count(arg[2]);
    if (!it || it->count < n)
        fail("not enough in stock", arg[1]);
    it->count -= n;
    store_save(&s, arg[0]);
    return 0;
}

// Accept a file that was edited by hand. usage() does not mention it.
static int cmd_reseal(char **arg)
{
    store s;

    store_load(&s, arg[0]);
    store_save(&s, arg[0]);
    puts("seal replaced");
    return 0;
}

// ANCHOR: commands
static const struct {
    const char *name;
    int args;
    int (*run)(char **arg);
} commands[] = {
    {"list", 1, cmd_list},     {"check", 1, cmd_check},
    {"add", 3, cmd_add},       {"take", 3, cmd_take},
    {"reseal", 1, cmd_reseal},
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
// ANCHOR_END: commands
