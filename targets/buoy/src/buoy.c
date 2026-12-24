// buoy answers questions about the sea on a port of this computer.
//
//   buoy serve PORT [NUMBER]   the server; NUMBER fixes the first counter
//   buoy ask PORT NAME...      the client
//
// Both use 127.0.0.1 only.
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

enum { WELCOME = 1, QUESTION = 2, ANSWER = 3, REFUSED = 4, HEAD = 7, MOST = 200 };

struct message {
    uint8_t type;
    uint32_t counter;
    uint8_t text[MOST];
    size_t size;
};

static void fail(const char *why)
{
    fprintf(stderr, "buoy: %s\n", why);
    exit(1);
}

// ANCHOR: send
// length, type, counter, text, and the exclusive or of all bytes before
static void send_message(int fd, uint8_t type, uint32_t counter, const void *text, size_t size)
{
    uint8_t b[HEAD + MOST + 1], check = 0;
    uint16_t length = htons((uint16_t)(size + 5));

    counter = htonl(counter);
    memcpy(b, &length, 2);
    b[2] = type;
    memcpy(b + 3, &counter, 4);
    memcpy(b + HEAD, text, size);
    for (size_t i = 0; i < HEAD + size; i++)
        check ^= b[i];
    b[HEAD + size] = check;
    if (write(fd, b, HEAD + size + 1) < 0)
        perror("buoy");
}
// ANCHOR_END: send

static int read_all(int fd, uint8_t *b, size_t n)
{
    for (ssize_t got; n; b += got, n -= (size_t)got)
        if ((got = read(fd, b, n)) <= 0)
            return 0;
    return 1;
}

// Returns 0 at the end of the connection or if the message is damaged.
static int receive(int fd, struct message *m)
{
    uint8_t b[HEAD + MOST + 1], check = 0;

    if (!read_all(fd, b, 2))
        return 0;
    size_t length = (size_t)(b[0] << 8 | b[1]);

    if (length < 5 || length > MOST + 5 || !read_all(fd, b + 2, length + 1))
        return 0;
    for (size_t i = 0; i < length + 3; i++)
        check ^= b[i];
    m->type = b[2];
    memcpy(&m->counter, b + 3, 4);
    m->counter = ntohl(m->counter);
    m->size = length - 5;
    memcpy(m->text, b + HEAD, m->size);
    return check == 0;
}

// ANCHOR: talk
static void talk(int fd, uint32_t counter)
{
    static const struct { const char *name; int32_t value; } sea[] = {
        { "depth", 4120 }, { "wave", 135 }, { "wind", 870 }, { "drift", -45 },
    };
    struct message m;

    send_message(fd, WELCOME, counter, "buoy 7", 6);
    while (receive(fd, &m)) {
        if (m.type != QUESTION || m.counter != ++counter) {
            send_message(fd, REFUSED, counter, "wrong counter", 13);
            return;
        }
        size_t i = 0;

        while (i < 4 && (strlen(sea[i].name) != m.size || memcmp(sea[i].name, m.text, m.size)))
            i++;
        if (i == 4) {
            send_message(fd, REFUSED, counter, "unknown name", 12);
            continue;
        }
        int32_t value = (int32_t)htonl((uint32_t)sea[i].value);

        send_message(fd, ANSWER, counter, &value, 4);
    }
}
// ANCHOR_END: talk

static struct sockaddr_in here(const char *port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(port)) };

    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

static void serve(const char *port, const char *number)
{
    struct sockaddr_in a = here(port);
    int fd = socket(AF_INET, SOCK_STREAM, 0), on = 1;

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 8))
        fail("cannot listen");
    printf("listening on 127.0.0.1:%s\n", port);
    fflush(stdout);
    for (uint32_t counter;;) {
        int c = accept(fd, NULL, NULL);

        if (c < 0 || getrandom(&counter, sizeof counter, 0) != sizeof counter)
            fail("cannot accept");
        talk(c, number ? (uint32_t)strtoul(number, NULL, 0) : counter);
        close(c);
    }
}

static void ask(const char *port, char **names)
{
    struct sockaddr_in a = here(port);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct message m;

    if (connect(fd, (struct sockaddr *)&a, sizeof a))
        fail("no server");
    if (!receive(fd, &m) || m.type != WELCOME)
        fail("no welcome");
    for (uint32_t counter = m.counter; *names; names++) {
        if (strlen(*names) > MOST)
            fail("name too long");
        send_message(fd, QUESTION, ++counter, *names, strlen(*names));
        if (!receive(fd, &m) || m.counter != counter)
            fail("no answer");
        if (m.type == ANSWER && m.size == 4) {
            int32_t value;

            memcpy(&value, m.text, 4);
            printf("%s %.2f\n", *names, (int32_t)ntohl((uint32_t)value) / 100.0);
        } else {
            printf("%s: %.*s\n", *names, (int)m.size, (const char *)m.text);
        }
    }
    close(fd);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "serve"))
        serve(argv[2], argv[3]);
    else if (argc >= 4 && !strcmp(argv[1], "ask"))
        ask(argv[2], argv + 3);
    else
        fail("usage: buoy serve PORT [NUMBER] or buoy ask PORT NAME...");
    return 0;
}
