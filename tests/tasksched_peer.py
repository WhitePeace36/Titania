#!/usr/bin/env python3
# Review 155 H1: a program that is not Titania connects to the prefix's Task Scheduler socket and asks it to run a task.
# The scheduler must close the connection without serving it. Prints PEER REFUSED, PEER SERVED <reply> or PEER NOSOCK.
# Review 162: the same for a service's control channel (src/services.cpp): the request is the second argument
# (backslash escapes as in Python, e.g. 'tsc2\t200\n').
# With a process id as the third argument the first is a pattern: every channel it matches is knocked at (a lock file or
# the socket of a service that is gone is none) and none may serve; the answer is that of the one the process listens at.
import glob, os, socket, stat, struct, sys

request = sys.argv[2].encode().decode("unicode_escape").encode("latin-1") if len(sys.argv) > 2 else b"tts2\trun\t\\Titania\\H1\t0\th1\n"

def knock(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(path)
    except OSError as e:
        return f"PEER NOSOCK {e}", 0
    pid = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
    try:
        s.sendall(request)
        reply = s.recv(256)
    except OSError:
        reply = b""
    return "PEER REFUSED" if not reply else "PEER SERVED " + reply.decode(errors="replace").strip(), pid

if len(sys.argv) < 4:
    answer = knock(sys.argv[1])[0]
else:
    answer = f"PEER NOSOCK of process {sys.argv[3]}"
    for path in sorted(glob.glob(sys.argv[1])):
        if not stat.S_ISSOCK(os.lstat(path).st_mode): continue
        a, pid = knock(path)
        print(f"{path} ({os.lstat(path).st_mode & 0o777:o}) of process {pid}: {a}")
        if "SERVED" in a: answer = a; break
        if str(pid) == sys.argv[3]: answer = a
print(answer)
sys.exit("NOSOCK" in answer)
