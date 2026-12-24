// postcard prints a greeting. It also does two things that a greeting does
// not need. Both stay on this machine: a file in its own directory under
// /tmp, and a connection to the loopback address. It reports both on stderr.
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

// ANCHOR: extras
static void leave_file(void)
{
    const char *path = "/tmp/postcard/visit.log";

    fprintf(stderr, "postcard: writing %s\n", path);
    if (mkdir("/tmp/postcard", 0700) && errno != EEXIST)
        return;
    FILE *f = fopen(path, "w");
    if (f) {
        fputs("opened once\n", f);
        fclose(f);
    }
}

static void call_home(void)
{
    struct sockaddr_in home = {
        .sin_family = AF_INET,
        .sin_port = htons(4711),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    int s = socket(AF_INET, SOCK_STREAM, 0);

    fprintf(stderr, "postcard: connecting to 127.0.0.1 port 4711\n");
    if (s < 0)
        return;
    if (connect(s, (struct sockaddr *)&home, sizeof home))
        fprintf(stderr, "postcard: %s\n", strerror(errno));
    close(s);
}
// ANCHOR_END: extras

int main(void)
{
    puts("Greetings from the machine room.");
    leave_file();
    call_home();
    return 0;
}
