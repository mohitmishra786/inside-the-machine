// horn, the firmware for the labs of chapter 14. It sounds a fog horn and
// writes on the serial line what it does.
#include "../../lamp/src/board.h"

#define PIN 9

static uint32_t unit = 4;           // milliseconds of a short blast

static const struct { char key; const char *meaning, *blasts; } signals[] = {
    { 'u', "under way", "long" },
    { 's', "stopped", "long long" },
    { 't', "towing", "long short short" },
    { 'f', "fishing", "long short short" },
    { 'p', "pilot on board", "short short short short" },
    { 'a', "at anchor", "short long short" },
};

__attribute__((noinline)) void blast(int longer)
{
    GPIOC->odr |= 1u << PIN;
    wait(longer ? 6 * unit : unit);
    GPIOC->odr &= ~(1u << PIN);
    wait(unit);
}

static void sound(const char *blasts)
{
    for (const char *s = blasts; *s; s++)
        if (*s == 'l' || *s == 's')
            if (s == blasts || s[-1] == ' ')
                blast(*s == 'l');
}

int main(void)
{
    start_board(GPIOC, PIN, 1 << 2);
    say("horn 1.0 ready\n");
    for (char c; (c = receive()) != '!';) {
        const char *answer = c == '\n' ? 0 : "no such signal";

        for (unsigned i = 0; i < sizeof signals / sizeof *signals; i++)
            if (signals[i].key == c) {
                sound(signals[i].blasts);
                say(signals[i].meaning);
                say(": ");
                answer = signals[i].blasts;
            }
        if (answer) {
            say(answer);
            say("\n");
        }
    }
    say("horn stops\n");
    return 0;
}
