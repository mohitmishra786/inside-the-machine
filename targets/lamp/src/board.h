// The parts of the STM32F405 that lamp and horn use. The names and addresses
// are those of the reference manual RM0090.
#include <stdint.h>

// ANCHOR: registers
struct usart { volatile uint32_t sr, dr, brr, cr1; };
struct gpio {
    volatile uint32_t moder, otyper, ospeedr, pupdr, idr, odr, bsrr;
};

#define USART1 ((struct usart *)0x40011000)
#define GPIOC  ((struct gpio *)0x40020800)
#define GPIOD  ((struct gpio *)0x40020c00)
// ANCHOR_END: registers
#define RCC     ((volatile uint32_t *)0x40023800)
#define SYSTICK ((volatile uint32_t *)0xe000e010)
#define AIRCR   (*(volatile uint32_t *)0xe000ed0c)

#define INTERRUPTS 82
#define STACK      0x20020000

typedef void handler(void);

void reset(void);
void stuck(void);
void tick(void);
int main(void);

extern volatile uint32_t ticks;

void start_board(struct gpio *port, int pin, uint32_t clocks);
void send(char c);
void say(const char *s);
char receive(void);
void wait(uint32_t ms);
void restart(void);
