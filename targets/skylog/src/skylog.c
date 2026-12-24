// skylog prints a file with weather readings. A build with -DMAKE also
// writes such files, one for each seed.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { HEADER = 20, RECORD = 8 };

static void fail(const char *why)
{
    fprintf(stderr, "skylog: %s\n", why);
    exit(1);
}

static uint32_t get16(const uint8_t *p)
{
    return (uint32_t)(p[0] | p[1] << 8);
}

static uint32_t get32(const uint8_t *p)
{
    return get16(p) | get16(p + 2) << 16;
}

// ANCHOR: sum
static uint32_t checksum(const uint8_t *p, size_t n)
{
    uint32_t sum = 0xffffffff;

    while (n--) {
        sum ^= *p++;
        for (int i = 0; i < 8; i++)
            sum = sum >> 1 ^ (sum & 1 ? 0xedb88320 : 0);
    }
    return ~sum;
}
// ANCHOR_END: sum

// ANCHOR: show
static void show(const uint8_t *d, size_t size)
{
    if (size < HEADER || memcmp(d, "SKY1", 4))
        fail("not a sky file");
    uint32_t count = get16(d + 4), stations = get16(d + 6), names = get32(d + 8);

    if (names != HEADER + RECORD * count || names > size)
        fail("sizes do not agree");
    if (get32(d + 12) != checksum(d + 16, size - 16))
        fail("wrong checksum");
    time_t minute = get32(d + 16);

    for (const uint8_t *r = d + HEADER; r < d + names; r += RECORD) {
        const uint8_t *name = d + names, *end = d + size;

        for (uint32_t i = get16(r + 2); i && name < end; i--)
            name += 1 + *name;
        if (get16(r + 2) >= stations || name >= end || name + 1 + *name > end)
            fail("no such station");
        minute += get16(r);
        time_t t = 946684800 + minute * 60;
        char when[20];

        strftime(when, sizeof when, "%Y-%m-%d %H:%M", gmtime(&t));
        printf("%s  %-9.*s %5.1f C  wind %2d  cloud %d\n", when, *name, (const char *)name + 1,
               (int16_t)get16(r + 4) / 10.0, r[6], r[7]);
    }
}
// ANCHOR_END: show

#ifdef MAKE
static uint32_t state;

static uint32_t chance(uint32_t limit)
{
    state = state * 1103515245u + 12345u;
    return (state >> 16) % limit;
}

static uint8_t *put(uint8_t *p, uint32_t v, int bytes)
{
    for (; bytes--; v >>= 8)
        *p++ = (uint8_t)v;
    return p;
}

static void make(uint32_t seed, const char *path)
{
    static const char *const all[] = { "Harbour", "Lookout", "Mill", "Old Pier", "Quarry",
                                       "Ridge", "Sandbank", "Tower" };
    static uint8_t d[8192];
    uint32_t count, stations, first;

    state = seed * 7919;
    count = 2 + chance(seed % 3 ? 40 : 400), stations = 2 + chance(5), first = chance(4);
    uint8_t *p = d + 16;

    p = put(p, 13700000 + chance(30000) * 7, 4);
    for (uint32_t i = 0; i < count; i++) {
        p = put(p, i ? 5 * (1 + chance(24)) : 0, 2);
        p = put(p, chance(stations), 2);
        p = put(p, chance(400) - 100, 2);
        p = put(p, chance(30), 1);
        p = put(p, chance(9), 1);
    }
    uint32_t names = (uint32_t)(p - d);

    for (uint32_t i = 0; i < stations; i++) {
        const char *s = all[(first + i) % 8];

        *p++ = (uint8_t)strlen(s);
        p = mempcpy(p, s, strlen(s));
    }
    memcpy(d, "SKY1", 4);
    put(put(put(d + 4, count, 2), stations, 2), names, 4);
    put(d + 12, checksum(d + 16, (size_t)(p - d) - 16), 4);
    FILE *f = fopen(path, "wb");

    if (!f || fwrite(d, 1, (size_t)(p - d), f) != (size_t)(p - d) || fclose(f))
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
        fail("usage: skylog FILE");
    FILE *f = fopen(argv[1], "rb");

    if (!f)
        fail("cannot open the file");
    size_t size = fread(data, 1, sizeof data, f);

    fclose(f);
    show(data, size);
    return 0;
}
