// The password is on the stack, and the compiler decides how it gets there.
#include <stdio.h>
#include <string.h>

// ANCHOR: pieces
int accepts(const char *line)
{
    char want[] = "tulip-4471-xk";

    want[11] ^= line[0] & 0x20;
    return strcmp(line, want) == 0;
}
// ANCHOR_END: pieces

int main(int argc, char **argv)
{
    puts(argc == 2 && accepts(argv[1]) ? "open" : "closed");
    return 0;
}
