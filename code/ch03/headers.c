// Read the header of an ELF, PE or Mach-O program for a 64-bit little-endian
// machine. Print where it starts, what it loads and which libraries it needs.
//
// Usage: headers FILE
//
// Every number in the file is read through take(), which checks the offset.
// A damaged file therefore ends in a message and not in a crash.
#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char *data;
static size_t size;

static _Noreturn void die(const char *why)
{
    fprintf(stderr, "headers: %s\n", why);
    exit(1);
}

// ANCHOR: take
// The little-endian number of n bytes at an offset of the file.
static uint64_t take(uint64_t at, unsigned n)
{
    uint64_t value = 0;

    if (at > size || n > size - at)
        die("the file is too short");
    for (unsigned i = 0; i < n; i++)
        value |= (uint64_t)data[at + i] << 8 * i;
    return value;
}
// ANCHOR_END: take

// Copy a name of at most n characters that may lack its zero byte.
static const char *name_at(uint64_t at, size_t n)
{
    static char name[64];
    size_t i = 0;

    for (; i < n && i < sizeof name - 1 && take(at + i, 1); i++) {
        int c = (int)take(at + i, 1);
        name[i] = c >= ' ' && c <= '~' ? (char)c : '?';
    }
    name[i] = '\0';
    return name;
}

static void head(const char *format, uint64_t machine, uint64_t entry, const char *kind)
{
    printf("%s, machine %#" PRIx64 ", entry %#" PRIx64 " (%s)\n", format, machine, entry, kind);
    printf("%-14s%10s%10s%14s%12s  %s\n", "range", "file at", "size", "memory at", "size", "may");
}

static void range(const char *name, uint64_t at, uint64_t n, uint64_t to, uint64_t room,
                  uint64_t read, uint64_t write, uint64_t run)
{
    printf("%-14s%#10" PRIx64 "%#10" PRIx64 "%#14" PRIx64 "%#12" PRIx64 "  %c%c%c\n", name, at, n,
           to, room, read ? 'r' : '-', write ? 'w' : '-', run ? 'x' : '-');
}

// The place in the file of an address, by the ranges of type PT_LOAD.
static uint64_t elf_offset(uint64_t table, uint64_t count, uint64_t address)
{
    for (uint64_t p = table; count--; p += 56) {
        uint64_t start = take(p + 16, 8);

        if (take(p, 4) == 1 && address >= start && address - start < take(p + 32, 8))
            return address - start + take(p + 8, 8);
    }
    die("an address is in no range");
}

// ANCHOR: elf
static void elf(void)
{
    uint64_t table = take(0x20, 8), count = take(0x38, 2);
    uint64_t dynamic = 0, end = 0, strings = 0;

    if (take(4, 2) != 0x0102)
        die("not a 64-bit little-endian ELF file");
    if (take(0x36, 2) != 56)
        die("the size of a program header is not 56");
    head("ELF", take(0x12, 2), take(0x18, 8), "address");
    for (uint64_t i = 0; i < count; i++) {
        uint64_t p = table + 56 * i;
        uint64_t type = take(p, 4), may = take(p + 4, 4);

        if (type == 1)          // PT_LOAD
            range("LOAD", take(p + 8, 8), take(p + 32, 8),
                  take(p + 16, 8), take(p + 40, 8),
                  may & 4, may & 2, may & 1);
        if (type == 2) {        // PT_DYNAMIC
            dynamic = take(p + 8, 8);
            end = dynamic + take(p + 32, 8);
        }
    }
    // ANCHOR_END: elf
    for (uint64_t d = dynamic; d + 16 <= end; d += 16)
        if (take(d, 8) == 5)    // DT_STRTAB
            strings = elf_offset(table, count, take(d + 8, 8));
    for (uint64_t d = dynamic; d + 16 <= end && take(d, 8); d += 16)
        if (take(d, 8) == 1)    // DT_NEEDED
            printf("needs %s\n", name_at(strings + take(d + 8, 8), 63));
}

// ANCHOR: pe_offset
// The place in the file of an address that is relative to the image.
static uint64_t pe_offset(uint64_t sections, uint64_t count,
                          uint64_t rva)
{
    for (uint64_t i = 0; i < count; i++) {
        uint64_t s = sections + 40 * i, start = take(s + 12, 4);

        if (rva >= start && rva - start < take(s + 16, 4))
            return rva - start + take(s + 20, 4);
    }
    die("an address is in no section");
}
// ANCHOR_END: pe_offset

// ANCHOR: pe
static void pe(void)
{
    uint64_t coff = take(0x3c, 4) + 4, count = take(coff + 2, 2);
    uint64_t optional = coff + 20, sections = optional + take(coff + 16, 2);

    if (take(coff - 4, 4) != 0x4550 || take(optional, 2) != 0x20b)
        die("not a 64-bit PE file");
    head("PE", take(coff, 2), take(optional + 16, 4), "from the image base");
    for (uint64_t i = 0; i < count; i++) {
        uint64_t s = sections + 40 * i, flags = take(s + 36, 4);

        range(name_at(s, 8), take(s + 20, 4), take(s + 16, 4), take(s + 12, 4),
              take(s + 8, 4), flags >> 30 & 1, flags >> 31 & 1, flags >> 29 & 1);
    }
    uint64_t imports = take(optional + 120, 4);
    if (!imports)
        return;
    for (uint64_t d = pe_offset(sections, count, imports); take(d + 12, 4); d += 20)
        printf("needs %s\n", name_at(pe_offset(sections, count, take(d + 12, 4)), 63));
}
// ANCHOR_END: pe

// ANCHOR: macho
static void macho(void)
{
    uint64_t count = take(16, 4), at = 32, entry = 0;

    for (uint64_t i = 0, c = at; i < count; i++, c += take(c + 4, 4)) {
        if (take(c + 4, 4) < 8)
            die("a load command is too small");
        if (take(c, 4) == 0x80000028)       // LC_MAIN
            entry = take(c + 8, 8);
    }
    head("Mach-O", take(4, 4), entry, "in the file");
    for (uint64_t i = 0; i < count; i++, at += take(at + 4, 4)) {
        uint64_t type = take(at, 4), may = 0;

        if (type == 0x19) {                 // LC_SEGMENT_64
            may = take(at + 60, 4);
            range(name_at(at + 8, 16), take(at + 40, 8),
                  take(at + 48, 8), take(at + 24, 8),
                  take(at + 32, 8), may & 1, may & 2, may & 4);
        }
        if (type == 0xc)                    // LC_LOAD_DYLIB
            printf("needs %s\n", name_at(at + take(at + 8, 4), 63));
    }
}
// ANCHOR_END: macho

int main(int argc, char **argv)
{
    FILE *f = argc == 2 ? fopen(argv[1], "rb") : NULL;

    if (!f)
        die(argc == 2 ? "cannot open the file" : "usage: headers FILE");
    data = malloc(1 << 24);
    if (!data)
        die("out of memory");
    size = fread(data, 1, 1 << 24, f);
    fclose(f);
    if (size == 1 << 24)
        die("files of 16 MiB and more are not supported");
    // ANCHOR: magic
    if (take(0, 4) == 0x464c457f)           // 7f 45 4c 46, "\x7fELF"
        elf();
    else if (take(0, 2) == 0x5a4d)          // 4d 5a, "MZ"
        pe();
    else if (take(0, 4) == 0xfeedfacf)      // cf fa ed fe
        macho();
    else
        die("none of the three formats");
    // ANCHOR_END: magic
    free(data);
    return 0;
}
