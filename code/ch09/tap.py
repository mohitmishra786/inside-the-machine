"""Pass one connection on to a server on this computer, and print it.

Usage: python3 code/ch09/tap.py LISTEN_PORT SERVER_PORT
"""
import selectors
import socket
import sys


# ANCHOR: tap
def tap(client, server):
    names = {client: "client", server: "server"}
    ends = selectors.DefaultSelector()
    for s in names:
        ends.register(s, selectors.EVENT_READ)
    while True:
        for key, _ in ends.select():
            data = key.fileobj.recv(4096)
            if not data:
                return
            print(names[key.fileobj], data.hex(" "), flush=True)
            (server if key.fileobj is client else client).sendall(data)
# ANCHOR_END: tap


def main():
    here = socket.create_server(("127.0.0.1", int(sys.argv[1])))
    client, _ = here.accept()
    with client, socket.create_connection(("127.0.0.1", int(sys.argv[2]))) as server:
        tap(client, server)


main()
