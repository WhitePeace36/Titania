#!/usr/bin/env python3
# dir_opens.py DIR CMD...: runs CMD and prints "OPENS <n>", how often DIR itself was opened (inotify IN_OPEN on the
# directory: an opendir or an open of "DIR/" while CMD ran), then CMD's output and exit status (tests/anticheat.sh:
# a lookup of a builtin's functions must not walk the file system for a conditional builtin's DLL). The closes are
# watched too: inotify merges an event with an identical one still unread, so open, close, open stay three events.
# dir_opens.py --entries DIR CMD...: counts the opens of the files in DIR instead (tests/run_tests.sh: the CPU
# topology's sysfs files are not read at process start).
import ctypes, os, struct, subprocess, sys

IN_OPEN, IN_CLOSE_NOWRITE, IN_NONBLOCK = 0x20, 0x10, 0o4000
libc = ctypes.CDLL(None, use_errno=True)
entries = sys.argv[1] == "--entries"
args = sys.argv[2:] if entries else sys.argv[1:]
fd = libc.inotify_init1(IN_NONBLOCK)
if fd < 0 or libc.inotify_add_watch(fd, os.fsencode(args[0]), IN_OPEN | IN_CLOSE_NOWRITE) < 0:
    print("OPENS unknown (inotify: errno %d)" % ctypes.get_errno()); sys.exit(2)
p = subprocess.run(args[1:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
n = 0
while True:
    try: buf = os.read(fd, 65536)
    except BlockingIOError: break
    off = 0
    while off < len(buf):
        wd, mask, cookie, ln = struct.unpack_from("iIII", buf, off)
        name = buf[off + 16:off + 16 + ln].rstrip(b"\0")
        if mask & IN_OPEN and bool(name) == entries: n += 1   # the directory itself (or, --entries, a file in it)
        off += 16 + ln
print("OPENS %d" % n)
sys.stdout.write(p.stdout.decode(errors="replace"))
print("RC %d" % p.returncode)
