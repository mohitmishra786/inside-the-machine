// parcel, the target of lab 2.1. A child process does the interesting part.
// Like postcard, it uses only its own directory under /tmp and the loopback
// address, and it reports what it does on stderr when PARCEL_TALK is set.
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void say(const char *what)
{
    if (getenv("PARCEL_TALK"))
        fprintf(stderr, "parcel: %s\n", what);
}

static void child(void)
{
    struct sockaddr_in home = {
        .sin_family = AF_INET,
        .sin_port = htons(28960),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };

    say("writing /tmp/parcel/label.txt");
    if (!mkdir("/tmp/parcel", 0700) || errno == EEXIST) {
        FILE *f = fopen("/tmp/parcel/label.txt", "w");
        if (f) {
            fputs("fragile\n", f);
            fclose(f);
        }
    }
    say("sending one datagram to 127.0.0.1 port 28960");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s >= 0) {
        sendto(s, "here", 4, 0, (struct sockaddr *)&home, sizeof home);
        close(s);
    }
}

int main(void)
{
    puts("Your parcel is on its way.");
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        child();
        _exit(0);
    }
    if (pid > 0)
        waitpid(pid, NULL, 0);
    return 0;
}
