// A boot loader. It starts the program whose address board.sh leaves in the
// last word of the memory.
#include <stdint.h>

#define VTOR  (*(volatile uint32_t *)0xe000ed08)
#define WHERE (*(volatile uint32_t *)0x2001fffc)

// ANCHOR: boot
__attribute__((noreturn)) static void boot(void)
{
    const uint32_t *image = (const uint32_t *)WHERE;

    VTOR = WHERE;       // interrupts use the new table
    __asm__ volatile("msr msp, %0\n\tbx %1"
                     :: "r"(image[0]), "r"(image[1]));
    __builtin_unreachable();
}
// ANCHOR_END: boot

__attribute__((section(".vectors"), used))
static void (*const vectors[2])(void) = { (void (*)(void))0x20020000, boot };
