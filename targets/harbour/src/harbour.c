// harbour, the target of both labs of chapter 8. A build with -DLOG prints
// the answers, and the checker compares them with yours.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef LOG
#define NOTE(...) fprintf(stderr, __VA_ARGS__)
#else
#define NOTE(...) (void)0
#endif

struct port {
    uint32_t state;
    int32_t ships;
    int32_t cost;
    int32_t water;
    int32_t mud;
};

static struct port port = { 0, 0, 0, 640, 12 };

static uint32_t chance(struct port *p, uint32_t limit)
{
    p->state = p->state * 1103515245u + 12345u;
    return (p->state >> 16) % limit;
}

__attribute__((noipa)) static int berth(int length, int hour, int pilot)
{
    int cost = length * 3 + (hour < 6 ? 80 : 20);

    NOTE("call %d %d %d\n", length, hour, pilot);
    return pilot ? cost + 45 : cost;
}

__attribute__((noipa)) static void rain(struct port *p)
{
    if (p->ships % 5 == 4) {
        p->water += 3;
        NOTE("water %d rain\n", p->ships);
    }
    p->mud++;
}

__attribute__((noipa)) static void dredge(struct port *p)
{
    if (p->mud > 13) {
        p->water += p->mud / 2;
        p->mud = 0;
        NOTE("water %d dredge\n", p->ships);
    }
}

__attribute__((noipa)) static void leak(struct port *p)
{
    if (p->cost % 4 == 1) {
        p->water -= 7;
        NOTE("water %d leak\n", p->ships);
    }
    p->cost += 2;
}

static void (*const steps[])(struct port *) = { rain, dredge, leak };

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    port.state = (uint32_t)strtoul(argv[1], NULL, 10);
    printf("water %d cm\n", port.water);
    for (int i = 0; i < 12; i++) {
        int length = 20 + (int)chance(&port, 180), hour = (int)chance(&port, 24);

        port.ships++;
        port.cost += berth(length, hour, (int)chance(&port, 2));
        steps[chance(&port, 3)](&port);
    }
    printf("%d ships paid %d, water %d cm\n", port.ships, port.cost, port.water);
    return 0;
}
