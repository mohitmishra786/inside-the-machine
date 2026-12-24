// Report what a program can reach from where it runs. It changes nothing and
// sends nothing. Each line is a name, a tab and a value.
//
// Usage: reach SECRET PROJECT
//   SECRET    a file in the home directory of the real machine
//   PROJECT   the directory with the book
#define _GNU_SOURCE
#include <dirent.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// ANCHOR: status
// One field of /proc/self/status, the kernel's view of this process.
static unsigned long long status(const char *field, int base)
{
    char line[256];
    unsigned long long value = 0;
    FILE *f = fopen("/proc/self/status", "r");

    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, field, strlen(field)))
            value = strtoull(line + strlen(field), NULL, base);
    if (f)
        fclose(f);
    return value;
}
// ANCHOR_END: status

static int processes(void)
{
    int n = 0;
    DIR *d = opendir("/proc");

    for (struct dirent *e; d && (e = readdir(d));)
        n += e->d_name[0] >= '1' && e->d_name[0] <= '9';
    if (d)
        closedir(d);
    return n;
}

static int network(void)
{
    struct ifaddrs *all, *i;
    int found = 0;

    if (getifaddrs(&all))
        return 0;
    for (i = all; i; i = i->ifa_next)
        found |= (i->ifa_flags & IFF_UP) && !(i->ifa_flags & IFF_LOOPBACK);
    freeifaddrs(all);
    return found;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fputs("usage: reach SECRET PROJECT\n", stderr);
        return 2;
    }
    printf("user\t%s\n", geteuid() ? "normal" : "root");
    printf("capabilities\t%d\n", __builtin_popcountll(status("CapEff:", 16)));
    printf("capability limit\t%d\n", __builtin_popcountll(status("CapBnd:", 16)));
    printf("gain rights\t%s\n", status("NoNewPrivs:", 10) ? "no" : "yes");
    printf("call filter\t%s\n", status("Seccomp:", 10) == 2 ? "yes" : "no");
    printf("other processes\t%s\n", processes() > 3 ? "visible" : "hidden");
    printf("network\t%s\n", network() ? "yes" : "loopback");
    printf("file in home\t%s\n", access(argv[1], R_OK) ? "hidden" : "readable");
    printf("project\t%s\n", access(argv[2], W_OK) ? "read only" : "writable");
    return 0;
}
