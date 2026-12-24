// fleet, the target of lab 9.1, prints a file with ships. A build with -DMAKE
// also writes such files, one for each seed.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fail(const char *why)
{
    fprintf(stderr, "fleet: %s\n", why);
    exit(1);
}

static uint32_t get(const uint8_t *p, int bytes)
{
    uint32_t v = 0;

    while (bytes--)
        v = v << 8 | *p++;
    return v;
}

static void show(const uint8_t *d, size_t size)
{
    uint32_t sum = 0, wanted, ships = 0;
    size_t at = 4;

    if (size < 4 || memcmp(d, "FLT\1", 4))
        fail("not a fleet file");
    for (;;) {
        if (at + 4 > size)
            fail("no end");
        uint32_t type = d[at], length = get(d + at + 2, 2);
        const uint8_t *p = d + at + 4;

        if (at + 4 + length > size)
            fail("part too long");
        if (type == 'E')
            break;
        if (type == 'H' && length == 4)
            printf("year %u\n", get(p, 2)), ships = get(p + 2, 2);
        else if (type == 'S' && length >= 8 && length == 8u + p[7])
            printf("ship %.*s, %u tons, built %u, crew %d\n", p[7], (const char *)p + 8,
                   get(p, 4), get(p + 4, 2), p[6]), ships--;
        else if (type == 'N')
            printf("note %.*s\n", (int)length, (const char *)p);
        else
            fail("unknown part");
        at += 4 + (length + 3) / 4 * 4;
    }
    wanted = get(d + at + 4, 4);
    for (size_t i = 0; i < at; i++)
        sum = (sum << 1 | sum >> 31) + d[i];
    if (sum != wanted || ships)
        fail("damaged file");
}

#ifdef MAKE
static uint32_t state;

static uint32_t chance(uint32_t limit)
{
    state = state * 1103515245u + 12345u;
    return (state >> 16) % limit;
}

static uint8_t out[8192], *end = out;

static void put(uint32_t v, int bytes)
{
    while (bytes--)
        *end++ = (uint8_t)(v >> 8 * bytes);
}

static void words(const char *s)
{
    while (*s)
        *end++ = (uint8_t)*s++;
}

static void align(void)
{
    while ((end - out) % 4)
        *end++ = 0;
}

static void make(uint32_t seed, const char *path)
{
    static const char *const names[] = { "Alba", "Borealis", "Cormorant", "Dora", "Esperance",
                                         "Fulmar", "Gannet", "Halcyon", "Iris", "Juno Star" };
    uint32_t sum = 0;

    state = seed * 6151;
    uint32_t ships = 1 + chance(12);

    words("FLT\1");
    put('H', 1), put(0, 1), put(4, 2), put(1950 + chance(70), 2), put(ships, 2);
    for (uint32_t i = 0; i < ships; i++) {
        const char *name = names[chance(10)];

        put('S', 1), put(0, 1), put(8 + (uint32_t)strlen(name), 2);
        put(100 + chance(30000) * (1 + chance(5)), 4), put(1900 + chance(100), 2);
        put(3 + chance(90), 1), put((uint32_t)strlen(name), 1), words(name);
        align();
        if (chance(16) == 0) {
            put('N', 1), put(0, 1), put(9, 2), words("in repair");
            align();
        }
    }
    for (uint8_t *p = out; p < end; p++)
        sum = (sum << 1 | sum >> 31) + *p;
    put('E', 1), put(0, 1), put(4, 2), put(sum, 4);
    FILE *f = fopen(path, "wb");
    size_t size = (size_t)(end - out);

    if (!f || fwrite(out, 1, size, f) != size || fclose(f))
        fail("cannot write");
}
#endif

int main(int argc, char **argv)
{
    static uint8_t data[1 << 16];

#ifdef MAKE
    if (argc == 3) {
        make((uint32_t)strtoul(argv[1], NULL, 10), argv[2]);
        return 0;
    }
#endif
    if (argc != 2)
        fail("usage: fleet FILE");
    FILE *f = fopen(argv[1], "rb");

    if (!f)
        fail("cannot open the file");
    // The space behind the file stays zero.
    size_t size = fread(data, 1, sizeof data - 8, f);

    fclose(f);
    show(data, size);
    return 0;
}
