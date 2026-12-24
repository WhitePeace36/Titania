#!/usr/bin/env python3
# mount_loop.py CMD...: runs CMD in a mount namespace of its own (inside "unshare -Umc --keep-caps") whose list of mounts changes all
# the while, so that everybody who watches /proc/self/mountinfo wakes again and again. The exit code is CMD's; 125: nothing was mounted.
import ctypes, os, subprocess, sys, tempfile

libc = ctypes.CDLL(None, use_errno=True)
d = tempfile.mkdtemp()
cmd = subprocess.Popen(sys.argv[1:])
n = 0
while cmd.poll() is None:
    if libc.mount(b"x", d.encode(), b"tmpfs", 0, None): print("mount: error", ctypes.get_errno()); break
    libc.umount2(d.encode(), 0)
    n += 1
rc = cmd.wait()
os.rmdir(d)
sys.exit(rc if n else 125)
