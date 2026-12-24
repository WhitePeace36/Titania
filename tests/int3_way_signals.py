#!/usr/bin/env python3
# int3_way_signals.py TITANIA PROGRAM ARGUMENT...: runs a program that raises int3 (test_int3_way_1440 regs) as a debugger and sends its thread
# Titania's stop signal at each instruction of the way into SIGTRAP's handler and out of it (seh_asm.S tt_trap_entry, tt_trap_go), one for each
# int3: places that a storm meets once in a thousand stops or never. x86-64 only.
import ctypes, os, signal, subprocess, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
TRACEME, CONT, GETREGS, SETREGS, SETOPTIONS = 0, 7, 12, 13, 0x4200
CLONE, EXITKILL, RIP, STOP_SIGNAL, DUMP_SIGNAL = 8, 1 << 20, 16, signal.SIGRTMIN + 4, signal.SIGRTMIN + 6   # (glibc's SIGRTMIN: SIG_SUSPEND, SIG_STACKDUMP)

names = {}
for line in subprocess.run(["nm", sys.argv[1]], capture_output=True, text=True).stdout.splitlines():
    part = line.split()
    if len(part) == 3 and (part[2].startswith("tt_trap_") or part[2] in ("_Z11tt_sig_waitiP9siginfo_tPv", "_ZL17stackdump_handleriP9siginfo_tPv")):
        names[part[2]] = int(part[0], 16)
code = subprocess.run(["objdump", "-d", "--start-address=%d" % names["tt_trap_entry"], "--stop-address=%d" % (names["tt_trap_go_end"] + 1), sys.argv[1]], capture_output=True, text=True).stdout
clines = [l for l in code.splitlines() if l.startswith(" ") and l.count("\t") >= 2]
places = [int(l.split(":")[0], 16) for l in clines]
xrstor = next(int(l.split(":")[0], 16) for l in clines if "\txrstor" in l)
clear_i = next(i for i, l in enumerate(clines) if "$0x0,0x38(%rsi)" in l)
after_clear = int(clines[clear_i + 1].split(":")[0], 16)
wcode = [l for l in subprocess.run(["objdump", "-d", "--disassemble=_Z11tt_sig_waitiP9siginfo_tPv", sys.argv[1]], capture_output=True, text=True).stdout.splitlines() if l.startswith(" ") and l.count("\t") >= 2]
wait_masks = {int(wcode[i].split(":")[0], 16): int(wcode[i + 1].split(":")[0], 16) for i, l in enumerate(wcode) if "syscall@plt" in l and any("fault_mask" in wcode[k] for k in range(max(0, i - 8), i))}
dump_fn = names["_ZL17stackdump_handleriP9siginfo_tPv"]
assert names["tt_trap_go_sp"] in places and places[-1] == names["tt_trap_go_end"] and len(places) > 30 and wait_masks
# Two-signal cases: S1 (SIG_SUSPEND) interrupts tt_trap_entry, tt_trap_go entry, xrstor64, and right after movq $0,56(%rsi); S2 (SIG_STACKDUMP) arrives in tt_sig_wait before rt_sigprocmask
two_places = [names["tt_trap_entry"], names["tt_trap_go"], xrstor, after_clear]

pid = os.fork()
if pid == 0:
    libc.ptrace(TRACEME, 0, None, None)
    os.execv(sys.argv[1], sys.argv[1:])
base, armed, done, two_done, two_stage, two_early, two_late, cur_after, first = None, {}, 0, 0, 0, 0, 0, None, True
regs = (ctypes.c_ulonglong * 27)()
def byte(at, new):   # the byte there before
    with open("/proc/%d/mem" % pid, "r+b", 0) as m:
        m.seek(at); old = m.read(1); m.seek(at); m.write(new)
    return old
def arm(at):
    if at not in armed: armed[at] = byte(at, b"\xcc")
def disarm(at):
    if at in armed: byte(at, armed.pop(at))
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
        hit = regs[RIP] - 1
        if hit in armed:
            disarm(hit)
            regs[RIP] = hit
            libc.ptrace(SETREGS, tid, None, ctypes.byref(regs))
            if two_stage == 0:
                sig = STOP_SIGNAL
                done += 1
            elif two_stage == 1:          # S1 at tt_trap_go -> trap right before rt_sigprocmask in tt_sig_wait
                for m in wait_masks: arm(base + m)
                two_stage = 2
                sig = STOP_SIGNAL
            elif two_stage == 2 and (hit - base) in wait_masks:   # deliver S2 before rt_sigprocmask; dump_fn must NOT run before cur_after
                for m in wait_masks: disarm(base + m)
                cur_after = base + wait_masks[hit - base]
                arm(cur_after)
                arm(base + dump_fn)
                two_stage = 3
                sig = DUMP_SIGNAL
            elif two_stage == 3 and hit == base + dump_fn:        # BUG: S2 bypassed tt_sig_wait and ran inside S1's tt_sig_wait
                two_early += 1
                sig = 0
            elif two_stage == 3 and hit == cur_after:             # S1 reached past rt_sigprocmask; S2 must still run cleanly afterwards
                if base + dump_fn in armed: two_stage = 4
                else: two_done += 1; two_stage = 0
                sig = 0
            elif two_stage == 4 and hit == base + dump_fn:        # S2 delivered cleanly after trap's rt_sigreturn
                two_late += 1
                two_done += 1
                two_stage = 0
                sig = 0
            else:
                sig = 0
        elif regs[RIP] >> 32 == 1:   # the program's int3 (its image lies at 140000000h)
            if base is None:
                me = os.readlink("/proc/%d/exe" % pid)
                base = next(int(l.split("-")[0], 16) for l in open("/proc/%d/maps" % pid) if l.rstrip().endswith(me))
            if done < len(places):
                arm(base + places[done])
            elif two_done < len(two_places) and two_stage == 0:
                two_stage = 1
                arm(base + two_places[two_done])
        else: sig = 0   # (exec)
    libc.ptrace(CONT, tid, None, sig)
print("signals at %d of %d places, two-signal %d of %d (early %d, late %d), exit code %d" % (done, len(places), two_done, len(two_places), two_early, two_late, os.waitstatus_to_exitcode(status)))
if done == len(places) and two_done == len(two_places) and two_early == 0 and two_late == len(two_places) and os.waitstatus_to_exitcode(status) == 0: print("INT3 WAY SIGNALS OK")
