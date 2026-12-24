// stowaway, the target of lab 3.2. It calls a library function that its list
// of imports does not name.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

#define E(c) ((c) ^ 0x21)

unsigned char hidden[] = {
    E('g'), E('e'), E('t'), E('h'), E('o'), E('s'), E('t'), E('n'),
    E('a'), E('m'), E('e'), E(0),
};

typedef int name_function(char *, size_t);

int main(void)
{
    char name[sizeof hidden], text[65] = "";
    void *address;
    name_function *get;

    for (unsigned i = 0; i < sizeof hidden; i++)
        name[i] = (char)E(hidden[i]);
    address = dlsym(RTLD_DEFAULT, name);
    if (!address)
        return 1;
    *(void **)&get = address;
    if (get(text, sizeof text))
        return 1;
    printf("This machine has a name of %s characters.\n", text[0] ? "one or more" : "zero");
    return 0;
}
