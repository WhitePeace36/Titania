#!/usr/bin/env python3
# Review 155 H1: a program that is not Titania connects to the prefix's Task Scheduler socket and asks it to run a task.
# The scheduler must close the connection without serving it. Prints PEER REFUSED, PEER SERVED <reply> or PEER NOSOCK.
# Review 162: the same for a service's control channel (src/services.cpp): the request is the second argument
# (backslash escapes as in Python, e.g. 'tsc2\t200\n').
import socket, sys

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(sys.argv[1])
except OSError as e:
    print("PEER NOSOCK", e)
    sys.exit(1)
try:
    s.sendall(sys.argv[2].encode().decode("unicode_escape").encode("latin-1") if len(sys.argv) > 2 else b"tts2\trun\t\\Titania\\H1\t0\th1\n")
    reply = s.recv(256)
except OSError:
    reply = b""
print("PEER REFUSED" if not reply else "PEER SERVED " + reply.decode(errors="replace").strip())
