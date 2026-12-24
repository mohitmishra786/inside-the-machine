// The start of the program, and the few drivers that it needs.
#include "board.h"

extern uint32_t load_start[], data_start[], data_end[], bss_start[], bss_end[];

volatile uint32_t ticks;

// ANCHOR: vectors
__attribute__((section(".vectors"), used))
static handler *const vectors[16 + INTERRUPTS] = {
    (handler *)STACK, reset, stuck, stuck, stuck, stuck, stuck,
    [11] = stuck, stuck, [14] = stuck, tick,
    [16 ... 15 + INTERRUPTS] = stuck,
};
// ANCHOR_END: vectors

// ANCHOR: reset
void reset(void)
{
    uint32_t *from = load_start;

    for (uint32_t *to = data_start; to < data_end;)
        *to++ = *from++;
    for (uint32_t *to = bss_start; to < bss_end;)
        *to++ = 0;
    main();
    restart();
}
// ANCHOR_END: reset

void stuck(void)
{
    for (;;)
        ;
}

void tick(void)
{
    ticks++;
}

void start_board(struct gpio *port, int pin, uint32_t clocks)
{
    RCC[0x30 / 4] |= clocks;        // the clock of the port
    RCC[0x44 / 4] |= 1 << 4;        // the clock of USART1
    port->moder |= 1u << (2 * pin); // the pin is an output
    USART1->brr = 84000000 / 115200;
    USART1->cr1 = 0x200c;           // on, transmit, receive
    SYSTICK[1] = 168000 - 1;        // one interrupt per millisecond
    SYSTICK[2] = 0;
    SYSTICK[0] = 7;
}

// ANCHOR: send
void send(char c)
{
    while (!(USART1->sr & 0x80))    // is the transmitter free?
        ;
    USART1->dr = (uint8_t)c;
}
// ANCHOR_END: send

void say(const char *s)
{
    while (*s)
        send(*s++);
}

char receive(void)
{
    while (!(USART1->sr & 0x20))
        ;
    return (char)USART1->dr;
}

void wait(uint32_t ms)
{
    uint32_t start = ticks;

    while (ticks - start < ms)
        __asm__ volatile("wfi");
}

void restart(void)
{
    AIRCR = 0x05fa0004;
    stuck();
}
