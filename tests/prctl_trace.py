#!/usr/bin/env python3
# prctl_trace.py CMD...: runs CMD traced the way the 32-bit EOS bootstrapper traces a game (PTRACE_TRACEME child,
# PTRACE_SYSCALL steps of the original thread only) and prints "PRCTLS <option>..." (decimal, in order), the prctl
# calls that thread made, then CMD's exit status as "rc=<n>" (tests/anticheat.sh).
import ctypes, os, signal, struct, sys

PTRACE_TRACEME, PTRACE_SYSCALL, PTRACE_SETOPTIONS, PTRACE_GET_SYSCALL_INFO = 0, 24, 0x4200, 0x420e
OPTS = 0x1 | 0x10   # PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC, as the bootstrapper
ENTRY, X86_64 = 1, 0xc000003e
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long

pid = os.fork()
if pid == 0:
    libc.ptrace(PTRACE_TRACEME, 0, None, None)
    try: os.execvp(sys.argv[1], sys.argv[1:])
    finally: os._exit(127)
os.waitpid(pid, 0)   # the exec stop
libc.ptrace(PTRACE_SETOPTIONS, pid, None, OPTS)
buf = ctypes.create_string_buffer(88)
prctls, sig = [], 0
while True:
    libc.ptrace(PTRACE_SYSCALL, pid, None, sig)
    _, st = os.waitpid(pid, 0)
    if os.WIFEXITED(st) or os.WIFSIGNALED(st): break
    s, sig = os.WSTOPSIG(st), 0
    if s == signal.SIGTRAP | 0x80:
        if libc.ptrace(PTRACE_GET_SYSCALL_INFO, pid, ctypes.c_void_p(88), buf) > 0:
            op, arch, _, _, nr, a0 = struct.unpack_from("<B3xIQQQQ", buf.raw)
            if op == ENTRY and nr == (157 if arch == X86_64 else 172): prctls.append(a0 & 0xffffffff)
    elif s != signal.SIGTRAP: sig = s   # a signal for the program: delivered (SIGTRAP alone: an event stop)
print("PRCTLS " + " ".join(str(p) for p in prctls))
print("rc=%d" % (os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)))
