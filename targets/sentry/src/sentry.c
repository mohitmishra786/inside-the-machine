// sentry, the program of chapter 13. Each of its four checks asks in another
// way whether somebody is watching. It only prints what it finds.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <time.h>

int toll(int wheels, int tons)
{
    int sum = 0;

    for (int i = 0; i < wheels; i++)
        sum += tons * 3 + i;
    return sum;
}

// ANCHOR: trace
int check_trace(void)
{
    return ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1;
}
// ANCHOR_END: trace

// ANCHOR: status
int check_status(void)
{
    char line[128];
    int pid = 0;
    FILE *f = fopen("/proc/self/status", "r");

    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "TracerPid: %d", &pid) == 1)
            break;
    if (f)
        fclose(f);
    return pid != 0;
}
// ANCHOR_END: status

// ANCHOR: time
int check_time(void)
{
    struct timespec a, b;

    clock_gettime(CLOCK_MONOTONIC, &a);
    for (volatile int i = 0; i < 100000; i++)
        ;
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 +
              (b.tv_nsec - a.tv_nsec) / 1000000;
    return ms > 500;
}
// ANCHOR_END: time

// ANCHOR: sum
// build.py writes the sum over the finished code of toll in here.
volatile const uint32_t expected[2] = { 0x746f6c6c, 0x73697a65 };

int check_sum(void)
{
    const volatile uint8_t *code = (const volatile uint8_t *)toll;
    uint32_t sum = 0;

    for (uint32_t i = 0; i < expected[1]; i++)
        sum = sum * 31 + code[i];
    return sum != expected[0];
}
// ANCHOR_END: sum

int main(int argc, char **argv)
{
    static const struct { const char *name; int (*check)(void); } all[] = {
        // After trace the parent process is our tracer, so it comes last.
        { "status", check_status }, { "time", check_time },
        { "sum", check_sum }, { "trace", check_trace },
    };

    for (unsigned i = 0; i < sizeof all / sizeof *all; i++)
        if (argc < 2 || strcmp(argv[1], all[i].name) == 0)
            printf("%-6s %s\n", all[i].name,
                   all[i].check() ? "somebody is watching" : "all quiet");
    printf("toll   %d\n", toll(argc + 3, 12));
    return 0;
}
