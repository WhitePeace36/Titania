#!/usr/bin/env python3
# step_count.py CMD...: runs CMD and counts the instructions of the parts the program marks, one by one, also inside
# Titania's own code (where the program's trap flag does not reach). A part begins with "int3; jmp +4; 'STEP'" and ends with
# "int3; jmp +4; 'DONE'"; at the end eax holds its instructions and edx those that write to shared memory with a lock (prefix
# F0, or xchg with memory): how every lock, reader counter and reference count is taken. "int3; jmp +4; 'SAME'" with a
# number in ecx: eax = the addresses that each of the last ecx parts wrote so, whatever thread they ran on: what threads
# doing this at the same time would fight for. STEP_LOG=1 prints the instructions and their addresses.
# STEP_NO_VDSO=1: the vDSO's functions run at full speed and are not counted: how long they are depends on the PC's clock source, and
# those of kvm-clock never end when they are stepped (they begin again whenever the kernel has updated its clock meanwhile). In a
# 64-bit program the same holds for libc's functions, which differ with the processor and libc's version.
# The exit code is CMD's. Used by test_readers_1440.
import ctypes, os, signal, struct, sys

TRACEME, CONT, SINGLESTEP, GETREGS, SETREGS, SETOPTIONS, POKEUSER = 0, 7, 9, 12, 13, 0x4200, 6
DEBUGREG = 848   # u_debugreg in struct user
OPTS = 0x2 | 0x4 | 0x8 | 0x10   # follow fork, vfork, clone and exec
RAX, RCX, RDX, RIP, CS, RSP = 10, 11, 12, 16, 17, 19   # places in user_regs_struct, for 32-bit programs too
NUMBERED = [10, 11, 12, 5, 19, 4, 13, 14, 9, 8, 7, 6, 3, 2, 1, 0]   # the registers as instructions number them
WALL = 0x40000000
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
regs = (ctypes.c_uint64 * 27)()

def code(mem, pc, n):
    try: return os.pread(mem, n, pc)
    except OSError: return b""

def operand(r, b, after):   # the memory address of instruction b (without prefixes but REX), registers r; after: the next one
    rex = b[0] if r[CS] == 0x33 and 0x40 <= b[0] < 0x50 else 0
    b = b[1:] if rex else b
    b = b[2:] if b[0] == 0x0f else b[1:]
    mod, rm, at, i = b[0] >> 6, b[0] & 7, 0, 1
    if rm == 4:
        base, index, i = b[1] & 7, b[1] >> 3 & 7 | (rex & 2) << 2, 2
        if index != 4: at = r[NUMBERED[index]] << (b[1] >> 6)
    else: base = rm
    if mod == 0 and base == 5: at += after if rm == 5 and r[CS] == 0x33 else 0
    else: at += r[NUMBERED[base | (rex & 1) << 3]]
    if mod == 1: at += struct.unpack_from("<b", b, i)[0]
    elif mod == 2 or base == 5 and mod == 0: at += struct.unpack_from("<i", b, i)[0]
    return at & (0xffffffffffffffff if r[CS] == 0x33 else 0xffffffff)

def not_counted(tid):   # vDSO always runs at full speed (kvm-clock seqlock loops forever if stepped); STEP_NO_VDSO also skips libc
    names = ("[vdso]\n", "/libc.so.6\n") if os.environ.get("STEP_NO_VDSO") and regs[CS] == 0x33 else "[vdso]\n"
    with open("/proc/%d/maps" % tid) as f:
        return [range(*(int(x, 16) for x in l.split()[0].split("-"))) for l in f if l.endswith(names) and l.split()[1][2] == "x"]

def wait_tid(tid):   # wait for tid while continuing any peer thread that hits a ptrace stop meanwhile
    while True:
        w, st = os.waitpid(-1, WALL)
        if w == tid: return st
        if not os.WIFSTOPPED(st): continue
        s, sig = os.WSTOPSIG(st), 0
        if w not in known: known.add(w)
        elif s != signal.SIGTRAP: sig = s
        libc.ptrace(CONT, w, None, sig)

def run_to_return(tid, mem):   # tid has just entered a function; False: it ended meanwhile
    size = 8 if regs[CS] == 0x33 else 4
    back = int.from_bytes(os.pread(mem, size, regs[RSP]), "little")
    sig = 0
    libc.ptrace(POKEUSER, tid, DEBUGREG, back)       # a debug register: other threads pass there too
    libc.ptrace(POKEUSER, tid, DEBUGREG + 7 * 8, 1)
    while True:
        libc.ptrace(CONT, tid, None, sig)
        st = wait_tid(tid)
        if not os.WIFSTOPPED(st): return False
        libc.ptrace(GETREGS, tid, None, regs)
        if os.WSTOPSIG(st) == signal.SIGTRAP and regs[RIP] == back: break
        sig = os.WSTOPSIG(st)
    libc.ptrace(POKEUSER, tid, DEBUGREG + 7 * 8, 0)
    return True

parts = []
def count(tid):   # tid stands behind the first mark: steps until the second one, then answers in eax and edx
    steps = locked = sig = 0
    wrote, last = set(), None
    mem, fast = os.open("/proc/%d/mem" % tid, os.O_RDONLY), not_counted(tid)
    while True:
        libc.ptrace(SINGLESTEP, tid, None, sig)
        st = wait_tid(tid)
        if not os.WIFSTOPPED(st): os.close(mem); return st
        sig = 0 if os.WSTOPSIG(st) == signal.SIGTRAP else os.WSTOPSIG(st)
        if sig: continue
        libc.ptrace(GETREGS, tid, None, regs)
        if any(regs[RIP] in f for f in fast) and not run_to_return(tid, mem): os.close(mem); return 0
        pc = regs[RIP]
        if last:
            wrote.add(operand(*last, pc))
            if os.environ.get("STEP_LOG"): print("  %s writes %#x" % (where, operand(*last, pc)), flush=True)
            last = None
        b = code(mem, pc, 15)
        if b[:6] == b"\xeb\x04DONE": break
        steps += 1
        p = b.lstrip(b"\x66\x2e\x3e\x64\x65")
        x = p[1:] if p[:1] and 0x40 <= p[0] < 0x50 else p   # (a REX prefix)
        if p[:1] == b"\xf0" or (x[:1] in (b"\x86", b"\x87") and x[1] < 0xc0):
            locked += 1
            last, where = (list(regs), p.lstrip(b"\xf0\x66")), "%#x: %s" % (pc, b[:8].hex())
    os.close(mem)
    parts.append(wrote)
    regs[RAX], regs[RDX] = steps, locked
    libc.ptrace(SETREGS, tid, None, regs)
    return None

pid = os.fork()
if pid == 0:
    libc.ptrace(TRACEME, 0, None, None)
    try: os.execvp(sys.argv[1], sys.argv[1:])
    finally: os._exit(127)
os.waitpid(pid, 0)   # the exec stop
libc.ptrace(SETOPTIONS, pid, None, OPTS)
libc.ptrace(CONT, pid, None, None)
known = {pid}
rc = 1
while True:
    try: tid, st = os.waitpid(-1, WALL)
    except ChildProcessError: break
    if not os.WIFSTOPPED(st):
        if tid != pid: continue
        rc = os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)
        break   # a helper process may live on for seconds: it goes on without its tracer
    s, sig = os.WSTOPSIG(st), 0
    if tid not in known: known.add(tid)            # a new thread or process: its first stop is no signal of its own
    elif s != signal.SIGTRAP: sig = s
    elif not st >> 16:                             # (else an event of fork, clone or exec)
        libc.ptrace(GETREGS, tid, None, regs)
        with open("/proc/%d/mem" % tid, "rb", 0) as f: b = code(f.fileno(), regs[RIP], 6)
        if b == b"\xeb\x04SAME":
            regs[RAX] = len(set.intersection(*parts[-regs[RCX]:]))
            libc.ptrace(SETREGS, tid, None, regs)
        elif b != b"\xeb\x04STEP": sig = s
        elif count(tid) is not None: continue
    libc.ptrace(CONT, tid, None, sig)
sys.exit(rc)
