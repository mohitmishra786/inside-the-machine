// gate: the password is stored as it is.
#include <string.h>

int accepts(const char *line);

// ANCHOR: accepts
int accepts(const char *line)
{
    return strcmp(line, "tulip-4471") == 0;
}
// ANCHOR_END: accepts
