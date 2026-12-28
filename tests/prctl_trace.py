#!/usr/bin/env python3
# prctl_trace.py CMD...: runs CMD traced the way the 32-bit EOS bootstrapper traces a game (PTRACE_TRACEME child,
# PTRACE_SYSCALL steps of the original thread only) and prints "PRCTLS <option>..." (decimal, in order), the prctl
# calls that thread made, "NAMES <name>..." (the PR_SET_NAME strings), with TITANIA_LOG set "LOG@NAME1 <0|1>" (whether
# the log held "suspend: " at the first PR_SET_NAME), then CMD's exit status as "rc=<n>" (tests/anticheat.sh).
import ctypes, os, signal, struct, sys

PTRACE_TRACEME, PTRACE_SYSCALL, PTRACE_SETOPTIONS, PTRACE_GET_SYSCALL_INFO = 0, 24, 0x4200, 0x420e
OPTS = 0x1 | 0x10   # PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC, as the bootstrapper
ENTRY, X86_64 = 1, 0xc000003e
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long

pid = os.fork()
if pid == 0:
    if "TT_TRACE_LD_PRELOAD" in os.environ:
        os.environ["LD_PRELOAD"] = os.environ.pop("TT_TRACE_LD_PRELOAD")
    libc.ptrace(PTRACE_TRACEME, 0, None, None)
    try: os.execvp(sys.argv[1], sys.argv[1:])
    finally: os._exit(127)
os.waitpid(pid, 0)   # the exec stop
libc.ptrace(PTRACE_SETOPTIONS, pid, None, OPTS)
buf = ctypes.create_string_buffer(88)
prctls, names, sig, log, logged, maps1, maps2, cmd1, execs = [], [], 0, os.environ.get("TITANIA_LOG"), None, None, None, None, 0
while True:
    libc.ptrace(PTRACE_SYSCALL, pid, None, sig)
    _, st = os.waitpid(pid, 0)
    if os.WIFEXITED(st) or os.WIFSIGNALED(st): break
    s, sig = os.WSTOPSIG(st), 0
    if (st >> 8) == (signal.SIGTRAP | (4 << 8)):   # PTRACE_EVENT_EXEC
        execs += 1
    elif s == signal.SIGTRAP | 0x80:
        if libc.ptrace(PTRACE_GET_SYSCALL_INFO, pid, ctypes.c_void_p(88), buf) > 0:
            op, arch, _, _, nr, a0, a1 = struct.unpack_from("<B3xIQQQQQ", buf.raw)
            if op == ENTRY and nr == (157 if arch == X86_64 else 172):
                prctls.append(a0 & 0xffffffff)
                if prctls[-1] == 15:   # PR_SET_NAME: the string (16 bytes at most) from the stopped thread's memory
                    with open("/proc/%d/mem" % pid, "rb") as m: m.seek(a1); names.append(m.read(16).split(b"\0")[0].decode())
                    if maps1 is None:
                        mtxt = open("/proc/%d/maps" % pid, errors="replace").read()
                        ldr_name = "wine64" if arch == X86_64 else "wine"
                        has_libc = int(any("/libc.so" in l or "/libc-" in l for l in mtxt.splitlines()))
                        has_ldr = int(any(l.rstrip().endswith("/" + ldr_name) for l in mtxt.splitlines()))
                        has_pre = int(any("-preloader" in l for l in mtxt.splitlines()))
                        maps1 = "libc=%d ldr=%d pre=%d" % (has_libc, has_ldr, has_pre)
                        raw_cmd = open("/proc/%d/cmdline" % pid, "rb").read()
                        cmd1 = raw_cmd.split(b"\0", 1)[0].decode(errors="replace")
                    if logged is None and log: logged = int("suspend: " in open(log, errors="replace").read())
                elif prctls[-1] == 1499557217 and maps2 is None:   # PR_SET_PTRACER (PRCTL #2)
                    mtxt = open("/proc/%d/maps" % pid, errors="replace").read()
                    lines = mtxt.splitlines()
                    un = "/x86_64-unix/ntdll.so" if arch == X86_64 else "/i386-unix/ntdll.so"
                    has_ntso = 1 if any(un in l for l in lines) else (2 if any("/ntdll.so" in l for l in lines) else 0)
                    has_ntso_x = int(any("/ntdll.so" in l and len(l.split()) > 1 and l.split()[1].startswith("r-x") for l in lines))
                    has_pe = int(any(l.rstrip().lower().endswith(("/ntdll.dll", "/kernel32.dll", "/kernelbase.dll")) for l in lines))
                    maps2 = "ntso=%d ntso_x=%d pe=%d" % (has_ntso, has_ntso_x, has_pe)
    elif s != signal.SIGTRAP: sig = s   # a signal for the program: delivered (SIGTRAP alone: an event stop)
print("PRCTLS " + " ".join(str(p) for p in prctls))
print("NAMES " + " ".join(names))
print("EXECS %d" % execs)
if maps1 is not None: print("MAPS@NAME1 " + maps1)
if maps2 is not None: print("MAPS@PTRACER " + maps2)
if cmd1 is not None: print("CMDLINE@NAME1 " + cmd1)
if log: print("LOG@NAME1 %s" % logged)
print("rc=%d" % (os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)))
