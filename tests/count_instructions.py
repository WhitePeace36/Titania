#!/usr/bin/env python3
# count_instructions.py CMD...: runs CMD, then prints "INSTRUCTIONS <n>": what it and its children that ended meanwhile executed in
# user mode (COUNT_NO_CHILDREN=1: only CMD and its threads, for a start that may find services to start). The same on a loaded computer, unlike a time. "SKIP: <why>" when the kernel or the processor cannot count here.
import ctypes, os, struct, sys

libc = ctypes.CDLL(None, use_errno=True)
SYS_perf_event_open = {"x86_64": 298, "i686": 336, "aarch64": 241}.get(os.uname().machine, -1)
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(w); os.read(r, 1)   # until the counter is there
    os.execvp(sys.argv[1], sys.argv[1:])
os.close(r)
DISABLED, INHERIT, EXCLUDE_KERNEL, EXCLUDE_HV, ENABLE_ON_EXEC = 1, 2, 1 << 5, 1 << 6, 1 << 12
THREADS_ONLY = 1 << 35 if os.environ.pop("COUNT_NO_CHILDREN", "") == "1" else 0   # (inherit_thread, Linux 5.13)
attr = struct.pack("IIQQQQQ", 0, 112, 1, 0, 0, 0, DISABLED | INHERIT | EXCLUDE_KERNEL | EXCLUDE_HV | ENABLE_ON_EXEC | THREADS_ONLY).ljust(112, b"\0")
fd = libc.syscall(SYS_perf_event_open, attr, pid, -1, -1, ctypes.c_ulong(8))   # type 0: hardware, config 1: instructions
why = os.strerror(ctypes.get_errno())
os.close(w)
rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
if fd < 0: print("SKIP: perf_event_open: " + why)
else: print("INSTRUCTIONS %d" % struct.unpack("Q", os.read(fd, 8)))
sys.exit(rc)
