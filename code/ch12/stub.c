// The part of a packed program that runs first. It has no library and no
// data of its own, so it works at any address. pack.py puts the records that
// it needs directly behind it.
#include <stdint.h>

// ANCHOR: record
struct packed {
    uint8_t *image;             // where the program belongs
    uint64_t size;              // its size without the zeros at the end
    void *code;                 // the part that has to be executable
    uint64_t code_size;
    uint64_t entry;             // the original entry point
    uint8_t data[];
};
// ANCHOR_END: record

// packed.ld defines this at the end of the stub.
extern struct packed packed __attribute__((visibility("hidden")));

// ANCHOR: decode
static void decode(uint8_t *out, uint64_t size, const uint8_t *in)
{
    uint8_t *end = out + size;

    while (out < end) {
        unsigned n = *in++;

        if (n < 128) {                      // n + 1 bytes follow
            for (n++; n > 0; n--)
                *out++ = *in++;
        } else {                            // repeat n - 124 bytes
            unsigned back = in[0] | in[1] << 8;

            in += 2;
            for (n -= 124; n > 0; n--, out++)
                *out = out[-(int)back];
        }
    }
}
// ANCHOR_END: decode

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

// ANCHOR: unpack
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
// ANCHOR_END: unpack
