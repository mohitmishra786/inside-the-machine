"""Both ends of the protocol of buoy, on 127.0.0.1 only.

Usage: python3 code/ch09/buoy.py ask PORT NAME...
       python3 code/ch09/buoy.py serve PORT
       python3 code/ch09/buoy.py replay PORT < RECORDING_OF_TAP
"""
import functools
import operator
import socket
import struct
import sys

WELCOME, QUESTION, ANSWER, REFUSED = 1, 2, 3, 4


# ANCHOR: message
def pack(kind, counter, text):
    data = struct.pack(">HBI", len(text) + 5, kind, counter) + text
    return data + bytes([functools.reduce(operator.xor, data)])


def receive(stream):
    """Return (type, counter, text), or None at the end."""
    head = stream.read(2)
    if len(head) < 2:
        return None
    rest = stream.read(int.from_bytes(head, "big") + 1)
    if functools.reduce(operator.xor, head + rest):
        raise ValueError("damaged message")
    return rest[0], int.from_bytes(rest[1:5], "big"), rest[5:-1]
# ANCHOR_END: message


# ANCHOR: ask
def ask(port, names):
    s = socket.create_connection(("127.0.0.1", port))
    with s, s.makefile("rb") as stream:
        _, counter, _ = receive(stream)
        for name in names:
            counter = counter + 1 & 0xffffffff
            s.sendall(pack(QUESTION, counter, name.encode()))
            kind, _, text = receive(stream)
            if kind == ANSWER:
                print(name, struct.unpack(">i", text)[0] / 100)
            else:
                print(name, text.decode())
# ANCHOR_END: ask


def serve(port):
    """Answer one connection. The value is 100 times the length of the name."""
    with socket.create_server(("127.0.0.1", port)) as here:
        print("ready", flush=True)
        s, _ = here.accept()
    with s, s.makefile("rb") as stream:
        s.sendall(pack(WELCOME, 0xfffffffe, b"test"))
        while m := receive(stream):
            s.sendall(pack(ANSWER, m[1], struct.pack(">i", -100 * len(m[2]))))


def replay(port, recording):
    """Send the bytes that a client sent before, and print the answers."""
    with socket.create_connection(("127.0.0.1", port)) as s, s.makefile("rb") as stream:
        print(receive(stream))
        for line in recording:
            who, _, data = line.partition(" ")
            if who == "client":
                s.sendall(bytes.fromhex(data))
                print(receive(stream))


def main():
    command, port = sys.argv[1], int(sys.argv[2])
    if command == "ask":
        ask(port, sys.argv[3:])
    elif command == "serve":
        serve(port)
    else:
        replay(port, sys.stdin)


main()
