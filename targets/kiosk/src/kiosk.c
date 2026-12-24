// kiosk sells tickets. It reads orders with the name of a show, a number of
// tickets and a 1 for customers with a card.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// ANCHOR: show
struct show {
    char name[12];
    int32_t price;
    int32_t seats, sold;
    void (*rule)(struct show *);
};
// ANCHOR_END: show

static struct show shows[] = {
    { "opera", 4500, 8, 0, 0 }, { "circus", 1200, 200, 0, 0 }, { "jazz", 2000, 40, 0, 0 },
};
static int card_percent = 5;

// ANCHOR: rules
static void keep(struct show *s)
{
    (void)s;
}

static void busy(struct show *s)
{
    if (s->sold * 2 > s->seats)
        s->price += s->price / 10;
}

static void quiet(struct show *s)
{
    if (s->sold > 6)
        s->price -= s->price / 4;
}

static void (*const rules[])(struct show *) = { keep, busy, quiet };
// ANCHOR_END: rules

// ANCHOR: charge
__attribute__((noipa)) static int charge(const struct show *s, int count, int card)
{
    int sum = s->price * count;

    if (card)
        sum -= sum * card_percent / 100;
    return sum;
}
// ANCHOR_END: charge

// ANCHOR: config
static void configure(const char *program)
{
    char path[64];
    const char *slash = strrchr(program, '/');

    snprintf(path, sizeof path, "%s.cfg", slash ? slash + 1 : program);
    FILE *f = fopen(path, "r");

    if (!f)
        return;
    if (fscanf(f, "card %d", &card_percent) != 1)
        card_percent = 5;
    fclose(f);
}
// ANCHOR_END: config

int main(int argc, char **argv)
{
    char name[12];
    int count, card;

    configure(argc ? argv[0] : "kiosk");
    // ANCHOR: choose
    for (size_t i = 0; i < 3; i++)
        shows[i].rule = rules[(shows[i].name[0] + shows[i].name[1]) % 3];
    // ANCHOR_END: choose
    for (int n = 1; scanf("%11s %d %d", name, &count, &card) == 3; n++) {
        size_t i = 0;

        while (i < 3 && strcmp(shows[i].name, name))
            i++;
        if (i == 3 || count < 1 || count > 9) {
            printf("%2d  no such order\n", n);
            continue;
        }
        int sum = charge(&shows[i], count, card);

        printf("%2d  %-7s %d at %5.2f  %6.2f\n", n, name, count, shows[i].price / 100.0,
               sum / 100.0);
        shows[i].sold += count;
        shows[i].rule(&shows[i]);
    }
    return 0;
}
