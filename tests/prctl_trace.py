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
last_gs, nt_rx, ptracer_info, sud4_info, post_p3_sigs, post_p4_unb = 0, None, None, None, [], None
pipe_seen, altstack_seen, disp_munmap, disp_mmap_fixed, saw_p2, saw_p3, saw_p4 = None, False, 0, 0, False, False, False
kuser_mmap, ntdll_dll_range, ntdll_mprots, sigsys_oact = None, None, [], 0
pre_p3_libc_mprot, pre_sigsys_oact = 0, 0
pre_ntso_reg_gen, pre_p2_kuser_res, ntso_seen, libc_rx = 0, 0, False, None
def read_mem(addr, n):
    with open("/proc/%d/mem" % pid, "rb") as m:
        m.seek(addr)
        return m.read(n)
def parse_maps():
    return open("/proc/%d/maps" % pid, errors="replace").read().splitlines()
def elf64_pt_load_span(path):
    try:
        with open(path, "rb") as f:
            hdr = f.read(64)
            if len(hdr) < 64 or hdr[:4] != b"\x7fELF" or hdr[4] != 2: return None
            e_phoff, = struct.unpack_from("<Q", hdr, 32)
            e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 54)
            f.seek(e_phoff)
            phdrs = f.read(e_phentsize * e_phnum)
            min_lo, max_hi = None, 0
            for i in range(e_phnum):
                p_type, _, _, p_vaddr, _, _, p_memsz = struct.unpack_from("<IIQQQQQ", phdrs, i * e_phentsize)
                if p_type != 1: continue
                lo = p_vaddr & ~0xfff
                hi = p_vaddr + p_memsz
                if min_lo is None or lo < min_lo: min_lo = lo
                if hi > max_hi: max_hi = hi
            return (max_hi - min_lo) if (min_lo is not None and max_hi > min_lo) else None
    except OSError:
        return None
while True:
    libc.ptrace(PTRACE_SYSCALL, pid, None, sig)
    _, st = os.waitpid(pid, 0)
    if os.WIFEXITED(st) or os.WIFSIGNALED(st): break
    s, sig = os.WSTOPSIG(st), 0
    if (st >> 8) == (signal.SIGTRAP | (4 << 8)):   # PTRACE_EVENT_EXEC
        execs += 1
    elif s == signal.SIGTRAP | 0x80:
        if libc.ptrace(PTRACE_GET_SYSCALL_INFO, pid, ctypes.c_void_p(88), buf) > 0:
            op, arch, rip, rsp, nr, a0, a1, a2, a3, a4, a5 = struct.unpack_from("<B3xIQQQQQQQQQ", buf.raw)
            if op == ENTRY and arch == X86_64:
                if nr == 158 and a0 == 0x1001:   # arch_prctl(ARCH_SET_GS)
                    last_gs = a1
                elif nr == 13 and a1 != 0:       # rt_sigaction
                    kh, kf, kr, km = struct.unpack("<QQQQ", read_mem(a1, 32))
                    if a0 == 13 and pipe_seen is None and kh == 1:   # SIGPIPE SIG_IGN
                        pipe_seen = (saw_p2, kf, km)
                    if saw_p3 and not saw_p4:
                        if nt_rx is None:
                            for l in parse_maps():
                                if "/ntdll.so" in l and len(l.split()) > 1 and l.split()[1].startswith("r-x"):
                                    lo, hi = (int(x, 16) for x in l.split()[0].split("-"))
                                    nt_rx = (lo, hi); break
                        in_nt = bool(nt_rx and nt_rx[0] <= kh < nt_rx[1])
                        post_p3_sigs.append((int(a0), kf, km, in_nt))
                elif nr == 13 and a1 == 0 and a2 != 0 and saw_p3 and not saw_p4:   # rt_sigaction(sig, NULL, &oact)
                    if a0 == 31 and any(x[0] == 31 for x in post_p3_sigs): sigsys_oact += 1
                    else: pre_sigsys_oact += 1
                elif nr == 131 and saw_p2 and not altstack_seen:   # sigaltstack
                    altstack_seen = (pipe_seen is not None)
                elif nr == 10 and saw_p2 and not saw_p3:   # mprotect before PRCTL #3
                    if nt_rx is None:
                        for l in parse_maps():
                            if "/ntdll.so" in l and len(l.split()) > 1 and l.split()[1].startswith("r-x"):
                                lo, hi = (int(x, 16) for x in l.split()[0].split("-"))
                                nt_rx = (lo, hi); break
                    if rip >= 7 and read_mem(rip - 7, 7) == b"\xb8\x0a\x00\x00\x00\x0f\x05":
                        (retaddr,) = struct.unpack("<Q", read_mem(rsp, 8))
                        if not (nt_rx and nt_rx[0] <= retaddr < nt_rx[1]):
                            pre_p3_libc_mprot += 1
                elif nr == 10 and saw_p3 and not saw_p4:   # mprotect
                    if ntdll_dll_range is None:
                        lo_min, hi_max = None, 0
                        for l in parse_maps():
                            if l.rstrip().lower().endswith("/ntdll.dll"):
                                lo, hi = (int(x, 16) for x in l.split()[0].split("-"))
                                if lo_min is None or lo < lo_min: lo_min = lo
                                if hi > hi_max: hi_max = hi
                        if lo_min is not None and hi_max > lo_min: ntdll_dll_range = (lo_min, hi_max)
                    if ntdll_dll_range and ntdll_dll_range[0] <= a0 < ntdll_dll_range[1]:
                        ntdll_mprots.append(int(a2))
                elif nr == 14 and saw_p4 and post_p4_unb is None and a1 != 0:   # rt_sigprocmask
                    (mval,) = struct.unpack("<Q", read_mem(a1, 8))
                    post_p4_unb = (int(a0), mval)
                elif nr == 11 and saw_p3 and a0 == 0x7ffe1000:   # munmap(0x7FFE1000)
                    disp_munmap += 1
                elif nr == 9 and not saw_p2:
                    fd = int(ctypes.c_int32(a4).value)
                    if fd >= 0:
                        try:
                            lnk = os.readlink("/proc/%d/fd/%d" % (pid, fd))
                        except OSError:
                            lnk = ""
                        if lnk.endswith("/ntdll.so"):
                            ntso_seen = True
                        elif not ntso_seen and lnk.endswith("/registry.gen"):
                            if libc_rx is None:
                                for l in parse_maps():
                                    if ("/libc.so" in l or "/libc-" in l) and len(l.split()) > 1 and l.split()[1].startswith("r-x"):
                                        lo, hi = (int(x, 16) for x in l.split()[0].split("-"))
                                        libc_rx = (lo, hi); break
                            if libc_rx and libc_rx[0] <= rip < libc_rx[1]:
                                pre_ntso_reg_gen += 1
                    elif a0 == 0x7ffe0000 and a1 == 0x1000 and a2 == 1 and (a3 & 0x32) == 0x32:
                        pre_p2_kuser_res = 1
                elif nr == 9 and a0 == 0x7ffe0000 and a1 == 0x1000 and a2 == 1 and int(ctypes.c_int32(a4).value) >= 0 and kuser_mmap is None:
                    kuser_mmap = (int(bool(altstack_seen)), int(not saw_p3), int((a3 & 0x11) == 0x11), int(os.path.exists("/tmp/eac_wine_pid_%X" % pid)))
                elif nr == 9 and saw_p3 and a0 == 0x7ffe1000 and a1 == 0x1000:   # mmap(0x7FFE1000)
                    if (a2 == 3) and (a3 & 0x32) == 0x32: disp_mmap_fixed += 1
            if op == ENTRY and nr == (157 if arch == X86_64 else 172):
                prctls.append(a0 & 0xffffffff)
                if prctls[-1] == 15:   # PR_SET_NAME: the string (16 bytes at most) from the stopped thread's memory
                    names.append(read_mem(a1, 16).split(b"\0")[0].decode())
                    if maps1 is None:
                        lines = parse_maps()
                        ldr_name = "wine64" if arch == X86_64 else "wine"
                        has_libc = int(any("/libc.so" in l or "/libc-" in l for l in lines))
                        has_ldr = int(any(l.rstrip().endswith("/" + ldr_name) for l in lines))
                        has_pre = int(any("-preloader" in l for l in lines))
                        maps1 = "libc=%d ldr=%d pre=%d" % (has_libc, has_ldr, has_pre)
                        raw_cmd = open("/proc/%d/cmdline" % pid, "rb").read()
                        cmd1 = raw_cmd.split(b"\0", 1)[0].decode(errors="replace")
                    else:
                        saw_p3 = True
                    if logged is None and log: logged = int("suspend: " in open(log, errors="replace").read())
                elif prctls[-1] == 1499557217 and maps2 is None:   # PR_SET_PTRACER (PRCTL #2)
                    saw_p2 = True
                    ptracer_info = (a1, os.getpid())
                    lines = parse_maps()
                    un = "/x86_64-unix/ntdll.so" if arch == X86_64 else "/i386-unix/ntdll.so"
                    has_ntso = 1 if any(un in l for l in lines) else (2 if any("/ntdll.so" in l for l in lines) else 0)
                    has_ntso_x = int(any("/ntdll.so" in l and len(l.split()) > 1 and l.split()[1].startswith("r-x") for l in lines))
                    has_pe = int(any(l.rstrip().lower().endswith(("/ntdll.dll", "/kernel32.dll", "/kernelbase.dll")) for l in lines))
                    maps2 = "ntso=%d ntso_x=%d pe=%d" % (has_ntso, has_ntso_x, has_pe)
                elif arch == X86_64 and prctls[-1] == 59:   # PR_SET_SYSCALL_USER_DISPATCH (PRCTL #4)
                    saw_p4 = True
                    libc_lo, libc_hi, libc_rx_len, libc_path = None, 0, 0, None
                    for l in parse_maps():
                        if "/libc.so" in l or "/libc-" in l:
                            parts = l.split()
                            lo, hi = (int(x, 16) for x in parts[0].split("-"))
                            if libc_lo is None or lo < libc_lo: libc_lo = lo
                            if hi > libc_hi: libc_hi = hi
                            if len(parts) > 1 and parts[1].startswith("r-x"): libc_rx_len = hi - lo
                            if libc_path is None and len(parts) >= 6: libc_path = parts[5]
                    exact_span = elf64_pt_load_span(libc_path) if libc_path else None
                    gs_off = (a4 - last_gs) if (last_gs and a4 >= last_gs) else -1
                    base_ok = int(libc_lo is not None and a2 == libc_lo)
                    full_ok = int(libc_lo is not None and a2 + ((a3 + 0xfff) & ~0xfff) >= libc_hi and a3 > libc_rx_len)
                    exact_ok = int(exact_span is not None and a3 == exact_span)
                    sud4_info = "gs_off=%#x libc_base_ok=%d libc_full_ok=%d libc_exact_ok=%d" % (gs_off, base_ok, full_ok, exact_ok)
    elif s != signal.SIGTRAP: sig = s   # a signal for the program: delivered (SIGTRAP alone: an event stop)
print("PRCTLS " + " ".join(str(p) for p in prctls))
print("NAMES " + " ".join(names))
print("EXECS %d" % execs)
if maps1 is not None: print("MAPS@NAME1 " + maps1)
if maps2 is not None: print("MAPS@PTRACER " + maps2)
if ptracer_info is not None and pipe_seen is not None:
    print("PTRACER_ORDER pid_ok=%d pipe_after=%d pipe_flags=%#x pipe_mask=%#x alt_after=%d" % (
        int(ptracer_info[0] == ptracer_info[1]), int(pipe_seen[0]), pipe_seen[1], pipe_seen[2], int(bool(altstack_seen))))
if saw_p2 and kuser_mmap is not None:
    print("PRE_NTSO_REG_GEN_MMAP %d" % pre_ntso_reg_gen)
    print("PRE_P2_KUSER_RESERVE %d" % pre_p2_kuser_res)
if kuser_mmap is not None:
    print("KUSER_MMAP after_alt=%d before_p3=%d shared_fixed=%d pidfile=%d" % kuser_mmap)
if saw_p3: print("PRE_P3_LIBC_MPROTECT %d" % pre_p3_libc_mprot)
if ntdll_mprots:
    mprot_ok = int(len(ntdll_mprots) >= 4 and ntdll_mprots[0] == 1 and ntdll_mprots[1] == 5 and ntdll_mprots[2] == 3 and all(p == 1 for p in ntdll_mprots[3:]))
    print("NTDLL_MPROT %s order_ok=%d" % (",".join(str(p) for p in ntdll_mprots), mprot_ok))
if post_p3_sigs:
    sigs_s = ",".join(str(x[0]) for x in post_p3_sigs)
    all_ok = int(all(x[1] == 0x1c000004 and x[2] == 0x10012a07 and x[3] for x in post_p3_sigs))
    print("POST_P3_SIGS %s ok=%d" % (sigs_s, all_ok))
if saw_p3: print("PRE_SIGSYS_OACT %d" % pre_sigsys_oact)
if saw_p3: print("SIGSYS_OACT %d" % sigsys_oact)
if sud4_info is not None: print("SUD4 " + sud4_info)
if post_p4_unb is not None: print("POST_P4_UNBLOCK how=%d mask=%#x" % post_p4_unb)
if saw_p3: print("DISP_PAGE munmap=%d mmap_fixed=%d" % (disp_munmap, disp_mmap_fixed))
if cmd1 is not None: print("CMDLINE@NAME1 " + cmd1)
if log: print("LOG@NAME1 %s" % logged)
print("rc=%d" % (os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)))
