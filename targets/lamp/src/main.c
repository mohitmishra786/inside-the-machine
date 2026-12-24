// lamp, the firmware of chapter 14. It sends words in Morse code with a lamp
// and writes on the serial line what it does.
#include "board.h"

#define PIN 12

static char word[20] = "SOS";       // sent when the line is empty
static uint32_t unit = 3;           // milliseconds of a dot

static const char *const letters[26] = {
    ".-", "-...", "-.-.", "-..", ".", "..-.", "--.", "....", "..", ".---",
    "-.-", ".-..", "--", "-.", "---", ".--.", "--.-", ".-.", "...", "-",
    "..-", "...-", ".--", "-..-", "-.--", "--..",
};

// ANCHOR: blink
__attribute__((noinline)) void blink(const char *code)
{
    for (; *code; code++) {
        GPIOD->bsrr = 1u << PIN;            // the lamp is on
        wait(*code == '-' ? 3 * unit : unit);
        GPIOD->bsrr = 1u << (PIN + 16);     // the lamp is off
        wait(unit);
        send(*code);
    }
}
// ANCHOR_END: blink

static int read_word(void)
{
    unsigned n = 0;

    for (char c; (c = receive()) != '\n';)
        if (n < sizeof word - 1)
            word[n++] = c;
    if (n)
        word[n] = 0;
    return word[0] != '!';
}

int main(void)
{
    start_board(GPIOD, PIN, 1 << 3);
    say("lamp 2.1 ready\n");
    while (read_word()) {
        say(word);
        say(":");
        for (const char *s = word; *s; s++)
            if (*s >= 'A' && *s <= 'Z') {
                send(' ');
                blink(letters[*s - 'A']);
            }
        say("\n");
        wait(3 * unit);
    }
    say("lamp stops\n");
    return 0;
}
