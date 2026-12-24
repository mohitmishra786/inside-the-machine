// Print the function starts that a stripped program still carries.
//
// Usage: ehlist PROGRAM
//
// The linker sorts the start addresses of all .eh_frame entries into a
// table, so that an unwinder can search it. The table has its own program
// header. This reader needs no section names and no symbols.
#include <elf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned char *data;
    size_t size;
} file;

static _Noreturn void die(const char *what)
{
    fprintf(stderr, "ehlist: %s\n", what);
    exit(1);
}

// Copy n bytes at offset into out, or stop if the file is too short.
static void take(const file *f, uint64_t offset, void *out, size_t n)
{
    if (offset > f->size || n > f->size - offset)
        die("file is truncated");
    memcpy(out, f->data + offset, n);
}

static file read_all(const char *path)
{
    file f = {NULL, 0};
    FILE *in = fopen(path, "rb");

    if (!in)
        die("cannot open file");
    for (size_t room = 0, n = 1; n > 0; f.size += n) {
        if (f.size == room) {
            room = room ? 2 * room : 65536;
            f.data = realloc(f.data, room);
            if (!f.data)
                die("out of memory");
        }
        n = fread(f.data + f.size, 1, room - f.size, in);
    }
    fclose(in);
    return f;
}

static Elf64_Phdr find_table(const file *f)
{
    Elf64_Ehdr eh;
    Elf64_Phdr ph;

    take(f, 0, &eh, sizeof eh);
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB)
        die("not a 64-bit little-endian ELF file");
    for (int i = 0; i < eh.e_phnum; i++) {
        take(f, eh.e_phoff + (uint64_t)i * sizeof ph, &ph, sizeof ph);
        if (ph.p_type == PT_GNU_EH_FRAME)
            return ph;
    }
    die("no unwind table");
}

// ANCHOR: print_starts
static void print_starts(const file *f, const Elf64_Phdr *ph)
{
    struct {
        uint8_t version, frame_enc, count_enc, table_enc;
        int32_t frame;
        uint32_t count;
    } hdr;
    struct { int32_t start, entry; } row;

    take(f, ph->p_offset, &hdr, sizeof hdr);
    // 0x3b: signed 4-byte values, relative to the start of the table.
    if (hdr.version != 1 || hdr.count_enc != 0x03 ||
        hdr.table_enc != 0x3b)
        die("unknown table format");
    for (uint32_t i = 0; i < hdr.count; i++) {
        uint64_t skip = sizeof hdr + (uint64_t)i * sizeof row;
        take(f, ph->p_offset + skip, &row, sizeof row);
        printf("%#llx\n",
               (unsigned long long)(ph->p_vaddr + (uint64_t)row.start));
    }
}
// ANCHOR_END: print_starts

int main(int argc, char **argv)
{
    if (argc != 2)
        die("usage: ehlist PROGRAM");
    file f = read_all(argv[1]);
    Elf64_Phdr ph = find_table(&f);
    print_starts(&f, &ph);
    free(f.data);
    return 0;
}
