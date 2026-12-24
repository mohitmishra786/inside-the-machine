// The stub of trunk. Its decoder differs from the one in code/ch12/stub.c.
#include <stdint.h>

struct packed {
    uint8_t *image;             // where the program belongs
    uint64_t size;              // its size without the zeros at the end
    void *code;                 // the part that has to be executable
    uint64_t code_size;
    uint64_t entry;             // the original entry point
    uint8_t data[];
};

// packed.ld defines this at the end of the stub.
extern struct packed packed __attribute__((visibility("hidden")));

static void decode(uint8_t *out, uint64_t size, const uint8_t *in)
{
    uint8_t *end = out + size;
    uint8_t key = 0xa5;

    while (out < end) {
        unsigned n = *in++ ^ key;

        key += 0x3b;
        if (n >= 128) {                     // n - 127 bytes follow
            for (n -= 127; n > 0; n--) {
                *out++ = *in++ ^ key;
                key += 0x3b;
            }
        } else {                            // repeat n + 4 bytes
            unsigned back = in[0] << 8 | in[1];

            in += 2;
            for (n += 4; n > 0; n--, out++)
                *out = out[-(int)back];
        }
    }
}

#ifdef __x86_64__
static long make_executable(void *at, uint64_t size)
{
    long result = 10;                       // mprotect, read and execute

    __asm__ volatile("syscall" : "+a"(result) : "D"(at), "S"(size), "d"(5L)
                     : "rcx", "r11", "memory");
    return result;
}
#else
static long make_executable(void *at, uint64_t size)
{
    register long x0 __asm__("x0") = (long)at;
    register long x1 __asm__("x1") = (long)size;
    register long x2 __asm__("x2") = 5;     // read and execute
    register long x8 __asm__("x8") = 226;   // mprotect

    // The processor may have old bytes in its instruction cache.
    for (uint64_t p = 0; p < size; p += 16)
        __asm__ volatile("dc cvau, %0" :: "r"((char *)at + p));
    __asm__ volatile("dsb ish");
    for (uint64_t p = 0; p < size; p += 16)
        __asm__ volatile("ic ivau, %0" :: "r"((char *)at + p));
    __asm__ volatile("dsb ish\n isb\n svc #0"
                     : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}
#endif

uint64_t unpack(void)
{
    decode(packed.image, packed.size, packed.data);
    make_executable(packed.code, packed.code_size);
    return packed.entry;
}

// The stack must look as the kernel left it when the program starts.
#ifdef __x86_64__
__asm__(".section .start, \"ax\"\n"
        ".globl _start\n"
        "_start: call unpack\n"
        "        xor %edx, %edx\n"
        "        jmp *%rax\n");
#else
__asm__(".section .start, \"ax\"\n"
        ".globl _start\n"
        "_start: bl unpack\n"
        "        mov x16, x0\n"
        "        mov x0, xzr\n"
        "        br x16\n");
#endif
