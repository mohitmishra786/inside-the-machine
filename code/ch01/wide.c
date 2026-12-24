// Windows programs, and others, store text with two bytes for a character.
#include <stdio.h>
#include <uchar.h>

// ANCHOR: wide
static const char16_t password[] = u"tulip-4471";
// ANCHOR_END: wide

static int accepts(const char *line)
{
    size_t i = 0;

    while (password[i] && (char16_t)(unsigned char)line[i] == password[i])
        i++;
    return password[i] == 0 && line[i] == '\0';
}

int main(int argc, char **argv)
{
    puts(argc == 2 && accepts(argv[1]) ? "open" : "closed");
    return 0;
}
