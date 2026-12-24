// The front of all four password programs of chapter 1. Each of them links
// its own accepts().
#include <stdio.h>
#include <string.h>

int accepts(const char *line);

int main(void)
{
    char line[64];

    fputs("password: ", stdout);
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin))
        return 2;
    line[strcspn(line, "\r\n")] = '\0';
    if (!accepts(line)) {
        puts("Wrong password.");
        return 1;
    }
    puts("The gate is open.");
    return 0;
}
