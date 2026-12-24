// A library that gives sentry the answers it wants to hear.
// Usage: LD_PRELOAD=./calm.so ./sentry
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

// ANCHOR: calm
long ptrace(int request, ...)
{
    (void)request;
    return 0;
}

int clock_gettime(clockid_t clock, struct timespec *now)
{
    (void)clock;
    *now = (struct timespec){ 1000, 0 };    // the time stands still
    return 0;
}

FILE *fopen(const char *name, const char *mode)
{
    FILE *(*real)(const char *, const char *) = NULL;

    *(void **)&real = dlsym(RTLD_NEXT, "fopen");
    if (strcmp(name, "/proc/self/status") == 0)
        name = "/dev/null";
    return real(name, mode);
}
// ANCHOR_END: calm
