// keeper: the unknown program of the last chapter. It is harmless.
//
// It reads a configuration, invents the values of a few sensors and sends
// them to a server on this computer. It writes one log file, in its own
// temporary directory, and removes both at the end. It talks to 127.0.0.1
// only, whatever the configuration says, and it prints what it does.
#define _GNU_SOURCE     // for mkdtemp and usleep
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "words.h"      // the encoded texts and KEY, written by build.py

enum { NAME = 32, SENSORS = 8, MOST = 64, FILE_SIZE = 1024 };
enum { HELLO = 1, WELCOME = 2, READING = 3, OK = 4, PAUSE = 5, STOP = 6, BYE = 7 };
enum { PORT = 1, STATION = 2, WAIT = 3, ROUNDS = 4, SENSOR = 5 };

struct config {
    uint32_t port, wait, rounds;
    char station[NAME];
    char sensor[SENSORS][NAME];
    int sensors;
};

struct link {
    int fd;
    uint8_t session[4];     // hides the data of later messages
};

struct frame {
    uint8_t type;
    uint16_t size;
    uint8_t data[MOST];
};

// ANCHOR: word
const char *word(int number)
{
    static char text[4][80];
    static int next;
    char *out = text[next++ & 3];
    const uint8_t *in = WORDS + PLACES[number];

    for (int i = 0;; i++) {
        out[i] = (char)(in[i] ^ (uint8_t)(KEY + 13 * i));
        if (!out[i])
            return out;
    }
}
// ANCHOR_END: word

// ANCHOR: config
// "KPR2", a key, the number of entries, the entries, and a sum. An entry is
// an identifier, a size and that many bytes. Entries and sum are hidden.
int read_config(uint8_t *data, size_t size, struct config *c)
{
    unsigned sum = 0;
    size_t at = 6, end = size - 2;

    if (size < 8 || memcmp(data, "KPR2", 4) != 0)
        return 0;
    for (size_t i = 6; i < size; i++)
        data[i] ^= (uint8_t)(data[4] + 7 * (i - 6));
    for (size_t i = 6; i < end; i++)
        sum += data[i];
    if ((sum & 0xffff) != (unsigned)(data[end] | data[end + 1] << 8))
        return 0;
    for (int n = data[5]; n > 0; n--) {
        if (end - at < 2 || end - at - 2 < data[at + 1])
            return 0;
        uint8_t id = data[at], length = data[at + 1], *value = data + at + 2;
        uint32_t number = 0;

        for (int i = 0; i < length && i < 4; i++)
            number |= (uint32_t)value[i] << 8 * i;
        if ((id == STATION || id == SENSOR) && length >= NAME)
            return 0;
        switch (id) {
        case PORT: c->port = number; break;
        case WAIT: c->wait = number; break;
        case ROUNDS: c->rounds = number; break;
        case STATION: memcpy(c->station, value, length); break;
        case SENSOR:
            if (c->sensors == SENSORS)
                return 0;
            memcpy(c->sensor[c->sensors++], value, length);
            break;
        default: return 0;
        }
        at += 2 + length;
    }
    return at == end;
}
// ANCHOR_END: config

// ANCHOR: send
// 'K', type, size, data, and the sum of type and data
int send_frame(struct link *l, uint8_t type, const uint8_t *data, uint16_t size)
{
    uint8_t b[5 + MOST] = { 'K', type, (uint8_t)(size >> 8), (uint8_t)size };
    uint8_t sum = type;

    for (int i = 0; i < size; i++) {
        b[4 + i] = data[i] ^ l->session[i % 4];
        sum += b[4 + i];
    }
    b[4 + size] = sum;
    return write(l->fd, b, 5u + size) == 5 + size;
}
// ANCHOR_END: send

int read_all(int fd, uint8_t *to, size_t size)
{
    for (ssize_t n; size; to += n, size -= (size_t)n)
        if ((n = read(fd, to, size)) <= 0)
            return 0;
    return 1;
}

int receive_frame(struct link *l, struct frame *f)
{
    uint8_t head[4], sum;

    if (!read_all(l->fd, head, 4) || head[0] != 'K')
        return 0;
    f->type = head[1];
    f->size = (uint16_t)(head[2] << 8 | head[3]);
    if (f->size > MOST || !read_all(l->fd, f->data, f->size) || !read_all(l->fd, &sum, 1))
        return 0;
    sum -= f->type;
    for (int i = 0; i < f->size; i++) {
        sum -= f->data[i];
        f->data[i] ^= l->session[i % 4];
    }
    return sum == 0;
}

int connect_here(uint32_t port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0 ? fd : -1;
}

// An invented value between 0 and 99.99.
int measure(int sensor, uint32_t round)
{
    return (int)(((uint32_t)sensor * 7919 + round * 104729 + 4211) % 10000);
}

int send_reading(struct link *l, const char *name, int value)
{
    uint8_t data[NAME + 5];
    uint8_t length = (uint8_t)strlen(name);
    uint32_t number = htonl((uint32_t)value);

    data[0] = length;
    memcpy(data + 1, name, length);
    memcpy(data + 1 + length, &number, 4);
    return send_frame(l, READING, data, (uint16_t)(length + 5));
}

// ANCHOR: work
// Returns the number of readings sent, or -1 if the server says nonsense.
int work(struct link *l, struct config *c, FILE *log)
{
    int sent = 0;
    struct frame f;

    if (!send_frame(l, HELLO, (uint8_t *)c->station, (uint16_t)strlen(c->station)) ||
        !receive_frame(l, &f) || f.type != WELCOME || f.size != 4)
        return -1;
    memcpy(l->session, f.data, 4);
    for (uint32_t round = 0; round < c->rounds; round++) {
        for (int i = 0; i < c->sensors; i++) {
            int value = measure(i, round);

            if (!send_reading(l, c->sensor[i], value) || !receive_frame(l, &f))
                return -1;
            fprintf(log, "%s %d\n", c->sensor[i], value);
            sent++;
            if (f.type == STOP)
                return sent;
            if (f.type == PAUSE && f.size == 2)
                c->wait = (uint32_t)(f.data[0] << 8 | f.data[1]);
            else if (f.type != OK)
                return -1;
        }
        usleep(c->wait * 1000);
    }
    send_frame(l, BYE, NULL, 0);
    return sent;
}
// ANCHOR_END: work

int main(int argc, char **argv)
{
    static char folder[] = "/tmp/keeper-XXXXXX";
    static struct config c;
    uint8_t data[FILE_SIZE];
    char path[64];
    struct link l = { 0 };

    puts(word(NOTICE));
    FILE *f = fopen(argc > 1 ? argv[1] : word(CONFIG), "rb");
    size_t size = f ? fread(data, 1, sizeof data, f) : 0;

    if (f)
        fclose(f);
    if (!read_config(data, size, &c)) {
        puts(word(NO_CONFIG));
        return 2;
    }
    l.fd = connect_here(c.port);
    if (l.fd < 0) {
        printf(word(NO_SERVER), c.port);
        return 1;
    }
    if (!mkdtemp(folder))
        return 1;
    snprintf(path, sizeof path, "%s/%s", folder, word(LOG));
    printf(word(WRITES), path);
    FILE *log = fopen(path, "w");
    int sent = log ? work(&l, &c, log) : -1;

    if (log)
        fclose(log);
    remove(path);
    rmdir(folder);
    close(l.fd);
    if (sent < 0) {
        puts(word(NO_SENSE));
        return 1;
    }
    printf(word(DONE), sent);
    return 0;
}
