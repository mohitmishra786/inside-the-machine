"""Accept one connection on this computer and print what arrives.

Usage: python3 listen.py PORT [REPLY...]

After each message the next REPLY goes back, given in hexadecimal. When no
reply is left, the connection is closed.
"""
import socket
import sys


# ANCHOR: listen
def listen(port, replies):
    server = socket.create_server(("127.0.0.1", port))
    client, _ = server.accept()
    for reply in [*replies, None]:
        data = client.recv(4096)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        print("in ", data.hex(" "), text, flush=True)
        if reply is None:
            return
        client.sendall(bytes.fromhex(reply))
        print("out", reply, flush=True)
# ANCHOR_END: listen


if __name__ == "__main__":
    listen(int(sys.argv[1]), sys.argv[2:])
