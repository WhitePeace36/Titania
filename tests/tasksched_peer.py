#!/usr/bin/env python3
# Review 155 H1: a program that is not Titania connects to the prefix's Task Scheduler socket and asks it to run a task.
# The scheduler must close the connection without serving it. Prints PEER REFUSED, PEER SERVED <reply> or PEER NOSOCK.
import socket, sys

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(sys.argv[1])
except OSError as e:
    print("PEER NOSOCK", e)
    sys.exit(1)
try:
    s.sendall(b"tts2\trun\t\\Titania\\H1\t0\th1\n")
    reply = s.recv(256)
except OSError:
    reply = b""
print("PEER REFUSED" if not reply else "PEER SERVED " + reply.decode(errors="replace").strip())
