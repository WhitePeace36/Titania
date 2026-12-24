#!/usr/bin/env python3
# int3_way_signals.py TITANIA PROGRAM ARGUMENT...: runs a program that raises int3 (test_int3_way_1440 regs) as a debugger and sends its thread
# Titania's stop signal at each instruction of the way into SIGTRAP's handler and out of it (seh_asm.S tt_trap_entry, tt_trap_go), one for each
# int3: places that a storm meets once in a thousand stops or never. x86-64 only.
import ctypes, os, signal, subprocess, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
TRACEME, CONT, GETREGS, SETREGS, SETOPTIONS = 0, 7, 12, 13, 0x4200
CLONE, EXITKILL, RIP, STOP_SIGNAL = 8, 1 << 20, 16, signal.SIGRTMIN + 4   # (glibc's SIGRTMIN, SIG_SUSPEND)

names = {}
for line in subprocess.run(["nm", sys.argv[1]], capture_output=True, text=True).stdout.splitlines():
    part = line.split()
    if len(part) == 3 and part[2].startswith("tt_trap_"): names[part[2]] = int(part[0], 16)
code = subprocess.run(["objdump", "-d", "--start-address=%d" % names["tt_trap_entry"], "--stop-address=%d" % (names["tt_trap_go_end"] + 1), sys.argv[1]], capture_output=True, text=True).stdout
places = [int(l.split(":")[0], 16) for l in code.splitlines() if l.startswith(" ") and l.count("\t") >= 2]
assert names["tt_trap_go_sp"] in places and places[-1] == names["tt_trap_go_end"] and len(places) > 30

pid = os.fork()
if pid == 0:
    libc.ptrace(TRACEME, 0, None, None)
    os.execv(sys.argv[1], sys.argv[1:])
base, armed, done, first = None, None, 0, True
regs = (ctypes.c_ulonglong * 27)()
def byte(at, new):   # the byte there before
    with open("/proc/%d/mem" % pid, "r+b", 0) as m:
        m.seek(at); old = m.read(1); m.seek(at); m.write(new)
    return old
while True:
    tid, status = os.waitpid(-1, 0x40000000)   # __WALL
    if os.WIFEXITED(status) or os.WIFSIGNALED(status):
        if tid == pid: break
        continue
    if first: libc.ptrace(SETOPTIONS, tid, None, CLONE | EXITKILL); first = False
    sig = os.WSTOPSIG(status)
    if status >> 16 or sig == signal.SIGSTOP: sig = 0
    elif sig == signal.SIGTRAP:
        libc.ptrace(GETREGS, tid, None, ctypes.byref(regs))
        if armed is not None and regs[RIP] == armed[0] + 1:   # there: the signal comes before this instruction
            byte(*armed); armed = None
            regs[RIP] -= 1
            libc.ptrace(SETREGS, tid, None, ctypes.byref(regs))
            sig = STOP_SIGNAL
            done += 1
        elif regs[RIP] >> 32 == 1:   # the program's int3 (its image lies at 140000000h)
            if base is None:
                me = os.readlink("/proc/%d/exe" % pid)
                base = next(int(l.split("-")[0], 16) for l in open("/proc/%d/maps" % pid) if l.rstrip().endswith(me))
            if done < len(places):
                at = base + places[done]
                armed = (at, byte(at, b"\xcc"))
        else: sig = 0   # (exec)
    libc.ptrace(CONT, tid, None, sig)
print("signals at %d of %d places, exit code %d" % (done, len(places), os.waitstatus_to_exitcode(status)))
if done == len(places) and os.waitstatus_to_exitcode(status) == 0: print("INT3 WAY SIGNALS OK")
