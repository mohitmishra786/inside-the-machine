"""Lab 16.3: a server for keeper.

Usage: python3 ex3.py PORT

Listen on 127.0.0.1 and serve one keeper. Print each reading as its name and
the whole number that keeper sent, such as "tide 4211". Stop keeper after
the third reading with the message that the protocol has for it.

Check it with: make exercise CH=16 N=3
"""
import socket
import sys

server = socket.create_server(("127.0.0.1", int(sys.argv[1])))
client, _ = server.accept()
print(client.recv(4096))
