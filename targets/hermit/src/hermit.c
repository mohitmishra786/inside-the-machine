// hermit, the target of lab 13.1. It has three checks. If one of them
// finds something, the program goes on quietly with a wrong key.
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef LOG
#define SAY(...) fprintf(stderr, __VA_ARGS__)
#else
#define SAY(...) (void)0
#endif

volatile const uint32_t expected[2] = { 0x68657264, 0x73697a65 };
static volatile sig_atomic_t rang;

static void bell(int number)
{
    rang = number;
}

// The function that the lab asks for.
uint32_t whisper(uint32_t so_far, int step, uint32_t key)
{
    return (so_far << 3 ^ so_far >> 7) + key * (uint32_t)(step + 1);
}

int seen_in_status(void)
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

int bell_is_silent(void)
{
    signal(SIGTRAP, bell);
    raise(SIGTRAP);
    return rang == 0;
}

int whisper_is_changed(void)
{
    const volatile uint8_t *code = (const volatile uint8_t *)whisper;
    uint32_t sum = 0;

    for (uint32_t i = 0; i < expected[1]; i++)
        sum = sum * 31 + code[i];
    return sum != expected[0];
}

int main(int argc, char **argv)
{
    uint32_t seed = argc > 1 ? (uint32_t)atoi(argv[1]) : 1, key = 0x2d;

    key += seen_in_status() ? 5 : 0;
    key += bell_is_silent() ? 11 : 0;
    for (int step = 0; step < 6; step++) {
        SAY("whisper %u %d %u\n", (unsigned)seed, step, (unsigned)key);
        seed = whisper(seed, step, key);
        key ^= whisper_is_changed() ? 0x40 : 0;
    }
    printf("the hermit says %u\n", (unsigned)seed);
    return 0;
}
