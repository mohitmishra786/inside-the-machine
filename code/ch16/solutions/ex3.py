"""Lab 16.3: solution.

A message is the letter K, a type, the size in two bytes, the data, and the
sum of the type and the data. keeper begins with type 1 and the name of its
station. The answer, type 2, has four bytes, and from then on the data of
both sides are combined with them. A reading, type 3, has the length of a
name, the name, and a number of four bytes. Type 4 means go on, 5 sets the
waiting time, and 6 stops.

The common wrong answer sends four zeros as the key of the session. That
works, because nothing is hidden then, and the server fails as soon as
somebody else chooses the key.
"""
import os
import socket
import sys

HELLO, WELCOME, READING, OK, PAUSE, STOP = range(1, 7)


def hide(data, session):
    return bytes(b ^ session[i % 4] for i, b in enumerate(data))


def receive(f, session):
    head = f.read(4)
    if len(head) < 4 or head[0] != ord("K"):
        raise SystemExit("this is not a message")
    data, check = f.read(int.from_bytes(head[2:], "big")), f.read(1)
    if (head[1] + sum(data)) & 0xff != check[0]:
        raise SystemExit("a message is damaged")
    return head[1], hide(data, session)


def send(f, kind, data, session):
    data = hide(data, session)
    f.write(b"K" + bytes([kind]) + len(data).to_bytes(2, "big") + data +
            bytes([(kind + sum(data)) & 0xff]))
    f.flush()


def main():
    server = socket.create_server(("127.0.0.1", int(sys.argv[1])))
    client, _ = server.accept()
    session = bytes(4)
    with client, client.makefile("rwb") as f:
        kind, station = receive(f, session)
        fresh = os.urandom(4)
        send(f, WELCOME, fresh, session)
        session = fresh
        for number in range(3):
            kind, data = receive(f, session)
            size = data[0]
            print(data[1:1 + size].decode(), int.from_bytes(data[1 + size:], "big"), flush=True)
            if number == 0:
                send(f, PAUSE, (10).to_bytes(2, "big"), session)
            else:
                send(f, STOP if number == 2 else OK, b"", session)


main()
