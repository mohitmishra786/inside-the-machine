// Print every allocation of a program: the size, and where the call is.
//
//   LD_PRELOAD=./allocs.so ./program
//
// The dynamic linker takes malloc and calloc from here, because this library
// comes first in its search. Addresses count from the start of the program.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <unistd.h>

static void report(const char *what, size_t n, size_t size, const char *caller)
{
    static const char *base;
    Dl_info info;
    char line[96];

    if (!base) {
        if (!dladdr((void *)getauxval(AT_ENTRY), &info))
            return;
        base = info.dli_fbase;
    }
    // Calls from the C library itself are not interesting.
    if (!dladdr(caller, &info) || info.dli_fbase != (void *)base)
        return;
    int length = snprintf(line, sizeof line, "%-7s %3zu * %-6zu from %#tx\n", what, n, size,
                          caller - base);

    if (write(2, line, (size_t)length) < 0)
        return;
}

// ANCHOR: calloc
void *calloc(size_t n, size_t size)
{
    static void *(*real)(size_t, size_t);

    if (!real)
        *(void **)&real = dlsym(RTLD_NEXT, "calloc");
    report("calloc", n, size, __builtin_return_address(0));
    return real(n, size);
}
// ANCHOR_END: calloc

void *malloc(size_t size)
{
    static void *(*real)(size_t);

    if (!real)
        *(void **)&real = dlsym(RTLD_NEXT, "malloc");
    report("malloc", 1, size, __builtin_return_address(0));
    return real(size);
}

void *realloc(void *old, size_t size)
{
    static void *(*real)(void *, size_t);

    if (!real)
        *(void **)&real = dlsym(RTLD_NEXT, "realloc");
    report("realloc", 1, size, __builtin_return_address(0));
    return real(old, size);
}
