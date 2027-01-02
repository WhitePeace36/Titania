/* The Linux files of tests/anticheat.sh's stand-ins (see tests/anticheat_dll.c):
 *   ROLE 1  the Linux client library the game developer ships next to the Windows DLL (the opt-in)
 *   ROLE 2  the EAC bridge's Linux half: like the real one it needs "ntdll.so" but none of its symbols, exports
 *           __wine_unix_call_funcs and dlopens the game's library next to the path it is given.
 *   ROLE 3  the BattlEye bridge's Linux half: like the real one it loads the client library from the directory
 *           PROTON_BATTLEYE_RUNTIME names in the Linux environment and uses ntdll.so's __wine_dbg_output.
 *   ROLE 4  LD_PRELOAD dlopen interceptor standing in for EOS EAC's hooked dlopen: checks that an EOS game's
 *           original thread loads x86_64-unix/ntdll.so first (before PEB/TEB/PE DLLs, matching Wine/Proton
 *           loader/main.c), makes no other unexpected dlopen on orig=1, and calls x86_64-unix/{kernel32,kernelbase}.so
 *           with %gs = TEB, PEB->Ldr holding kernel32.dll and kernelbase.dll, /proc/self/maps backing
 *           kernel32.dll's export dir and GetProcAddress code, and a >=14-byte position-independent prologue at
 *           GetProcAddress (and on i386, no early dlopen on the original thread).
 *   ROLE 5  LD_PRELOAD EAC v1.9.0 two-hook interposer (dlopen + prctl + libc!mmap): arms ONLY when
 *           x86_64-unix/ntdll.so with PT_LOAD PF_X, __wine_main export, and zero DT_NEEDED loads before any
 *           PE DLL mmap(), records PRCTL #3 (PR_SET_NAME) and per-section mmap() calls (TID==PID, post-PRCTL#3,
 *           /tmp/eac_wine_pid_*, %gs TEB, ntdll -> kernel32 -> kernelbase order), and installs raw-mprotect(RWX)
 *           detours on ntdll!NtYieldExecution (during kernel32.dll header mmap), kernel32!GetProcAddress
 *           (during kernelbase.dll header mmap or kernel32.dll .text mmap), and kernelbase!GetProcAddressForCaller. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#if ROLE == 1
int fake_eac_client(void) { return 77; }
#elif ROLE == 4 || ROLE == 5
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__x86_64__)
#include <asm/prctl.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>

static void *(*v_real_mmap)(void *, size_t, int, int, int, off_t);
static void *(__attribute__((ms_abi)) *orig_gpa_tail)(void *, const char *);
static void *__attribute__((ms_abi)) hook_gpa(void *h, const char *name)
{
    if (h == (void *)(uintptr_t)0xe08 && name && (uintptr_t)name >= 0x10000 && name[0] == 0)
        return (void *)(uintptr_t)0x1440e08ULL;
    return orig_gpa_tail(h, name);
}
static void *(__attribute__((ms_abi)) *orig_gpafc_tail)(void *, const char *, void *);
static void *__attribute__((ms_abi)) hook_gpafc(void *h, const char *name, void *caller)
{
    if (h == (void *)(uintptr_t)0xe08 && name && (uintptr_t)name >= 0x10000 && name[0] == 0)
        return (void *)(uintptr_t)0x1440e08ULL;
    return orig_gpafc_tail(h, name, caller);
}
static int32_t __attribute__((ms_abi)) hook_nt_yield(void)
{
    return 0x1440E081;
}
static int w16_ieq(const uint16_t *w, unsigned bytes, const char *s)
{
    size_t n = strlen(s);
    if (bytes != n * 2) return 0;
    for (size_t i = 0; i < n; i++) {
        uint16_t c = w[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c != (unsigned char)s[i]) return 0;
    }
    return 1;
}
static uint8_t *find_export_named(uint8_t *base, const char *want)
{
    uint32_t pe_off = *(const uint32_t *)(base + 0x3c);
    uint32_t exp_rva = *(const uint32_t *)(base + pe_off + 0x88);
    if (!exp_rva) return NULL;
    uint32_t nnames = *(const uint32_t *)(base + exp_rva + 24);
    const uint32_t *funcs = (const uint32_t *)(base + *(const uint32_t *)(base + exp_rva + 28));
    const uint32_t *names = (const uint32_t *)(base + *(const uint32_t *)(base + exp_rva + 32));
    const uint16_t *ords = (const uint16_t *)(base + *(const uint32_t *)(base + exp_rva + 36));
    for (uint32_t i = 0; i < nnames; i++)
        if (!strcmp((const char *)base + names[i], want)) return base + funcs[ords[i]];
    return NULL;
}
static int check_pro14(const uint8_t *fn)
{
    if (!fn) return 0;
    for (int i = 0; i < 14; i++)
        if (fn[i] == 0xCC || (i < 13 && fn[i] == 0xFF && fn[i + 1] == 0x25)) return 0;
    return 1;
}
static int install_detour(uint8_t *fn, void *dst_fn, void **tail_out)
{
    if (!check_pro14(fn)) return 0;
    /* Real EAC-style trampoline: copy the 24-byte plain prologue verbatim, then jump to fn + 24. */
    uint8_t *tramp = v_real_mmap
        ? v_real_mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
        : mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) return 0;
    memcpy(tramp, fn, 24);
    uint8_t back[14] = { 0xFF, 0x25, 0, 0, 0, 0 };
    uint64_t cont = (uint64_t)(uintptr_t)(fn + 24);
    memcpy(back + 6, &cont, 8);
    memcpy(tramp + 24, back, 14);
    uintptr_t ps = (uintptr_t)fn & ~(uintptr_t)0xFFF;
    uintptr_t pe = ((uintptr_t)fn + 14 + 0xFFF) & ~(uintptr_t)0xFFF;
    if (mprotect((void *)ps, pe - ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        munmap(tramp, 4096);
        return 0;
    }
    *tail_out = tramp;
    uint8_t patch[14] = { 0xFF, 0x25, 0, 0, 0, 0 };
    uint64_t dst = (uint64_t)(uintptr_t)dst_fn;
    memcpy(patch + 6, &dst, 8);
    memcpy(fn, patch, 14);
    mprotect((void *)ps, pe - ps, PROT_READ | PROT_EXEC);
    return 1;
}
#endif
#if ROLE == 4
#if defined(__x86_64__)

static int maps_has_vma(const char *maps, uintptr_t addr, const char *perm, const char *suffix)
{
    size_t slen = strlen(suffix);
    for (const char *p = maps; p && *p; ) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        unsigned long lo = 0, hi = 0;
        char perms[8] = "";
        if (sscanf(p, "%lx-%lx %7s", &lo, &hi, perms) == 3 && addr >= lo && addr < hi) {
            if (strncmp(perms, perm, strlen(perm)) != 0) return 0;
            return len >= slen && strncasecmp(p + len - slen, suffix, slen) == 0;
        }
        p = nl ? nl + 1 : NULL;
    }
    return 0;
}
static uint8_t *find_export_gpa(uint8_t *base) { return find_export_named(base, "GetProcAddress"); }
#endif
void *dlopen(const char *path, int flags)
{
    static void *(*real_dlopen)(const char *, int);
    if (!real_dlopen) real_dlopen = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
    const char *logp = getenv("TT_DLHOOK_LOG");
    if (logp) {
        int orig = syscall(SYS_gettid) == getpid();
#if defined(__x86_64__)
        const char *tag = NULL;
        if (path) {
            size_t pl = strlen(path);
            if (pl >= 21 && !strcmp(path + pl - 21, "/x86_64-unix/ntdll.so")) tag = "x86_64-unix/ntdll.so";
            else if (pl >= 9 && !strcmp(path + pl - 9, "/ntdll.so")) tag = "ntdll.so";
            else if (pl >= 24 && !strcmp(path + pl - 24, "/x86_64-unix/kernel32.so")) tag = "kernel32.so";
            else if (pl >= 26 && !strcmp(path + pl - 26, "/x86_64-unix/kernelbase.so")) tag = "kernelbase.so";
        }
        if (tag) {
            unsigned long gs = 0;
            int teb_ok = 0, tid_ok = 0, ldr_ok = 0, maps_ok = 0, pro_ok = 0, ntso_ok = 0, hooked = 0;
            uint8_t *k32 = NULL, *kb = NULL, *gpa = NULL;
            if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) == 0 && gs) {
                if (*(unsigned long *)(gs + 0x30) == gs && *(unsigned long *)(gs + 0x60) != 0) teb_ok = 1;
                if (teb_ok) {
                    uint64_t want_wid = (uint64_t)(4u * (uint32_t)syscall(SYS_gettid) + 4u);
                    if (*(const uint64_t *)(gs + 0x48) == want_wid &&
                        *(const uint64_t *)(gs + 0x7E0) == want_wid &&
                        *(const uint32_t *)(gs + 0x7F4) == (uint32_t)want_wid)
                        tid_ok = 1;
                    uint8_t *peb = *(uint8_t **)(gs + 0x60);
                    uint8_t *ldr = *(uint8_t **)(peb + 0x18);
                    if (ldr) {
                        uint8_t *head = ldr + 0x10;
                        int guard = 0;
                        for (uint8_t *cur = *(uint8_t **)head; cur && cur != head && guard++ < 512; cur = *(uint8_t **)cur) {
                            uint8_t *base = *(uint8_t **)(cur + 0x30);
                            uint16_t blen = *(uint16_t *)(cur + 0x58);
                            const uint16_t *w = *(const uint16_t **)(cur + 0x60);
                            if (w && w16_ieq(w, blen, "kernel32.dll")) k32 = base;
                            if (w && w16_ieq(w, blen, "kernelbase.dll")) kb = base;
                        }
                        ldr_ok = !strcmp(tag, "kernel32.so") ? (k32 != NULL) : (k32 != NULL && kb != NULL);
                    }
                }
            }
            if (k32) {
                char *mbuf = malloc(512 * 1024);
                int mfd = mbuf ? open("/proc/self/maps", O_RDONLY | O_CLOEXEC) : -1;
                size_t mlen = 0;
                if (mfd >= 0) {
                    ssize_t r;
                    while (mlen + 1 < 512 * 1024 && (r = read(mfd, mbuf + mlen, 512 * 1024 - 1 - mlen)) > 0) mlen += (size_t)r;
                    close(mfd);
                    mbuf[mlen] = 0;
                    if (strstr(mbuf, "/x86_64-unix/ntdll.so")) ntso_ok = 1;
                    else if (strstr(mbuf, "/ntdll.so")) ntso_ok = 2;
                    uint32_t pe_off = *(const uint32_t *)(k32 + 0x3c);
                    uint32_t exp_rva = *(const uint32_t *)(k32 + pe_off + 0x88);
                    int hdr_ok = maps_has_vma(mbuf, (uintptr_t)k32, "r--", "/kernel32.dll");
                    int txt_ok = maps_has_vma(mbuf, (uintptr_t)k32 + 0x1000, "r-x", "/kernel32.dll");
                    int dir_ok = exp_rva && maps_has_vma(mbuf, (uintptr_t)k32 + exp_rva, "r--", "/kernel32.dll");
                    gpa = dir_ok ? find_export_gpa(k32) : NULL;
                    int gpa_ok = gpa && maps_has_vma(mbuf, (uintptr_t)gpa, "r-x", "/kernel32.dll");
                    maps_ok = hdr_ok && txt_ok && dir_ok && gpa_ok;
                    pro_ok = check_pro14(gpa);
                }
                free(mbuf);
            }
            const char *hmode = getenv("TT_DLHOOK_INSTALL_GPA");
            if (hmode && orig && teb_ok && tid_ok && ldr_ok && maps_ok && pro_ok && ntso_ok == 1) {
                if (!strcmp(hmode, "kernel32") && !strcmp(tag, "kernel32.so"))
                    hooked = install_detour(gpa, (void *)&hook_gpa, (void **)&orig_gpa_tail);
                else if (!strcmp(hmode, "kernelbase") && !strcmp(tag, "kernelbase.so") && kb)
                    hooked = install_detour(find_export_named(kb, "GetProcAddressForCaller"),
                                            (void *)&hook_gpafc, (void **)&orig_gpafc_tail);
            }
            int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
            if (fd >= 0) {
                char line[224];
                int n = snprintf(line, sizeof line, "DLHOOK %s orig=%d teb=%d ldr=%d maps=%d pro=%d ntso=%d\n%s%s%s",
                                 tag, orig, teb_ok && (!orig || tid_ok), ldr_ok, maps_ok, pro_ok, ntso_ok,
                                 hooked ? "GPA_HOOKED " : "", hooked ? hmode : "", hooked ? "\n" : "");
                if (n > 0) {
                    size_t wlen = (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
                    if (write(fd, line, wlen) < 0) {}
                }
                close(fd);
            }
        } else if (orig) {
            unsigned long gs = 0;
            int gs_ok = syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) == 0;
            int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
            if (fd >= 0) {
                char line[256];
                int n = snprintf(line, sizeof line, "EARLY_DLOPEN orig=1 gs=%lx gs_ok=%d path=%s\n",
                                 gs, gs_ok, path ? path : "(null)");
                if (n > 0) {
                    size_t wlen = (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
                    if (write(fd, line, wlen) < 0) {}
                }
                close(fd);
            }
        }
#else
        if (orig) {
            int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
            if (fd >= 0) {
                char line[256];
                int n = snprintf(line, sizeof line, "EARLY_DLOPEN orig=1 path=%s\n", path ? path : "(null)");
                if (n > 0) {
                    size_t wlen = (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
                    if (write(fd, line, wlen) < 0) {}
                }
                close(fd);
            }
        }
#endif
    }
    return real_dlopen ? real_dlopen(path, flags) : NULL;
}
#else /* ROLE == 5 */
#if defined(__x86_64__)
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
static void *(*v_real_dlopen)(const char *, int);
static int (*v_real_prctl)(int, unsigned long, unsigned long, unsigned long, unsigned long);
static int (*v_real_munmap)(void *, size_t);
static int (*v_real_mprotect)(void *, size_t, int);
static int (*v_real_sigprocmask)(int, const sigset_t *, sigset_t *);
static int (*v_real_sigaction)(int, const struct sigaction *, struct sigaction *);
static int (*v_real_sigaltstack)(const stack_t *, stack_t *);
static void **v19_got_sigaction;
static void **v19_got_sigprocmask;
static void **v19_got_munmap;
static int v19_p32_got_all_libc, v19_p32_sa_libc, v19_p32_sm_libc, v19_p32_no_tt, v19_p31_mm_not_titania;
static volatile int v19_p32_teb128k_seen, v19_p32_ptracer_seen;
static int v19_armed, v19_pre_pe, v19_prctl3, v19_ntdll_hdr, v19_k32_hdr, v19_main_exe_hdr;
static uintptr_t v19_ntso_rx_lo, v19_ntso_rx_hi, v19_ntso_base, v19_ntso_ro_lo, v19_ntso_relro_lo, v19_ntso_dynsym;
static uintptr_t v19_p39_ctrl_base, v19_p39_ctrl_ld;
static struct sigaction v19_p39_orig_trap;
static volatile sig_atomic_t v19_p39_trap_hits;
static int v19_p39_trap_armed;
static void v19_p39_trap_handler(int sig, siginfo_t *si, void *ucv)
{
    (void)sig; (void)si; (void)ucv;
    v19_p39_trap_hits++;
}
static void *v19_ntso_ucall, *v19_ntso_scall, *v19_ntso_ufuncs;
static int v19_ntso_non_ff25;
static uintptr_t v19_res_addr;
static size_t v19_res_len;
static int v19_res_orig, v19_res_p3, v19_res_noreplace;
static char v19_last_dll[32];
static __thread int v19_in_hook;

__attribute__((constructor)) static void v19_init(void)
{
    v_real_dlopen = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
    v_real_mmap = (void *(*)(void *, size_t, int, int, int, off_t))dlsym(RTLD_NEXT, "mmap");
    v_real_prctl = (int (*)(int, unsigned long, unsigned long, unsigned long, unsigned long))dlsym(RTLD_NEXT, "prctl");
    v_real_munmap = (int (*)(void *, size_t))dlsym(RTLD_NEXT, "munmap");
    v_real_mprotect = (int (*)(void *, size_t, int))dlsym(RTLD_NEXT, "mprotect");
    v_real_sigprocmask = (int (*)(int, const sigset_t *, sigset_t *))dlsym(RTLD_NEXT, "sigprocmask");
    v_real_sigaction = (int (*)(int, const struct sigaction *, struct sigaction *))dlsym(RTLD_NEXT, "sigaction");
    v_real_sigaltstack = (int (*)(const stack_t *, stack_t *))dlsym(RTLD_NEXT, "sigaltstack");
}
static void v19_log_line(const char *logp, const char *line)
{
    if (!logp || !line) return;
    int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        if (write(fd, line, strlen(line)) < 0) {}
        close(fd);
    }
}
int prctl(int option, ...)
{
    va_list ap;
    va_start(ap, option);
    unsigned long a2 = va_arg(ap, unsigned long);
    unsigned long a3 = va_arg(ap, unsigned long);
    unsigned long a4 = va_arg(ap, unsigned long);
    unsigned long a5 = va_arg(ap, unsigned long);
    va_end(ap);
    if (!v_real_prctl) v_real_prctl = (int (*)(int, unsigned long, unsigned long, unsigned long, unsigned long))dlsym(RTLD_NEXT, "prctl");
    int r = v_real_prctl ? v_real_prctl(option, a2, a3, a4, a5) : (int)syscall(SYS_prctl, option, a2, a3, a4, a5);
    const char *logp = getenv("TT_V19_LOG");
    if (logp && r == 0 && option == PR_SET_PTRACER && syscall(SYS_gettid) == getpid()) {
        __atomic_store_n(&v19_p32_ptracer_seen, 1, __ATOMIC_RELEASE);
        if (getenv("TT_V19_LOG_P32")) {
            char oline[128];
            snprintf(oline, sizeof oline, "V19_P32_ORDER teb128k_before_ptracer=%d\n",
                     __atomic_load_n(&v19_p32_teb128k_seen, __ATOMIC_ACQUIRE) ? 1 : 0);
            v19_log_line(logp, oline);
        }
    }
    if (logp && r == 0 && option == PR_SET_NAME && a2 != 0 && syscall(SYS_gettid) == getpid()) {
        const char *name = (const char *)a2;
        if (strcmp(name, "wine64") != 0 && strcmp(name, "wine") != 0) {
            __atomic_store_n(&v19_prctl3, 1, __ATOMIC_RELEASE);
            char line[128];
            snprintf(line, sizeof line, "V19_PRCTL3 orig=1 comm=%.15s\n", name);
            v19_log_line(logp, line);
        }
    }
    return r;
}
static void v19_dump_ldr_list(uint8_t *head, size_t link_off, char *out, size_t cap)
{
    size_t pos = 0;
    int guard = 0;
    out[0] = 0;
    for (uint8_t *cur = *(uint8_t **)head; cur && cur != head && guard++ < 128; cur = *(uint8_t **)cur) {
        uint8_t *ent = cur - link_off;
        uint16_t blen = *(uint16_t *)(ent + 0x58);
        const uint16_t *w = *(const uint16_t **)(ent + 0x60);
        if (pos && pos + 1 < cap) out[pos++] = ',';
        size_t n = blen / 2u;
        for (size_t i = 0; i < n && w && pos + 1 < cap; i++) {
            uint16_t c = w[i];
            if (c >= 'A' && c <= 'Z') c = (uint16_t)(c + 32);
            out[pos++] = (c < 0x80) ? (char)c : '?';
        }
    }
    if (!pos) snprintf(out, cap, "(empty)");
    else out[pos] = 0;
}
static void v19_log_ldr_state(const char *logp, const char *dll, unsigned long gs)
{
    if (!gs || *(unsigned long *)(gs + 0x30) != gs) return;
    uint8_t *peb = *(uint8_t **)(gs + 0x60);
    uint8_t *ldr = peb ? *(uint8_t **)(peb + 0x18) : NULL;
    if (!ldr) return;
    char l0[256], l1[256], l2[256], line[896];
    v19_dump_ldr_list(ldr + 0x10, 0x00, l0, sizeof l0);
    v19_dump_ldr_list(ldr + 0x20, 0x10, l1, sizeof l1);
    v19_dump_ldr_list(ldr + 0x30, 0x20, l2, sizeof l2);
    snprintf(line, sizeof line, "V19_LDR %s load=%s mem=%s init=%s\n", dll, l0, l1, l2);
    v19_log_line(logp, line);
}
static uint8_t *v19_find_ldr_base(unsigned long gs, const char *want_dll)
{
    if (!gs || *(unsigned long *)(gs + 0x30) != gs) return NULL;
    uint8_t *peb = *(uint8_t **)(gs + 0x60);
    if (!peb) return NULL;
    uint8_t *ldr = *(uint8_t **)(peb + 0x18);
    if (!ldr) return NULL;
    uint8_t *head = ldr + 0x10;
    int guard = 0;
    for (uint8_t *cur = *(uint8_t **)head; cur && cur != head && guard++ < 512; cur = *(uint8_t **)cur) {
        uint8_t *base = *(uint8_t **)(cur + 0x30);
        uint16_t blen = *(uint16_t *)(cur + 0x58);
        const uint16_t *w = *(const uint16_t **)(cur + 0x60);
        if (w && w16_ieq(w, blen, want_dll)) return base;
    }
    return NULL;
}
static int v19_patch_nt_stub(uint8_t *fn, void *dst_fn)
{
    if (!fn || fn[0] != 0x4C || fn[1] != 0x8B || fn[2] != 0xD1 || fn[3] != 0xB8) return 0;
    uintptr_t ps = (uintptr_t)fn & ~(uintptr_t)0xFFF;
    uintptr_t pe = ((uintptr_t)fn + 14 + 0xFFF) & ~(uintptr_t)0xFFF;
    if (mprotect((void *)ps, pe - ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return 0;
    uint8_t patch[14] = { 0xFF, 0x25, 0, 0, 0, 0 };
    uint64_t dst = (uint64_t)(uintptr_t)dst_fn;
    memcpy(patch + 6, &dst, 8);
    memcpy(fn, patch, 14);
    mprotect((void *)ps, pe - ps, PROT_READ | PROT_EXEC);
    return 1;
}
struct v19_phdr_res {
    int found, has_pfx, has_libc, has_stdcxx, has_textrel, is_libwine, has_symbolic;
    uintptr_t rx_lo, rx_hi, ro_lo, relro_lo, dynsym;
    int p31_plt8_ok, p31_gotplt_rw_ok, p31_no_bind_now, p31_mm_not_titania;
    int p32_got_all_libc, p32_sa_libc, p32_sm_libc, p32_tt_exports;
    void **got_mmap;
    void **got_mprotect;
    void **got_munmap;
    void **got_prctl;
    void **got_sigaction;
    void **got_sigprocmask;
    void **got_sigaltstack;
};
static int v19_addr_in_libc(const void *p)
{
    if (!p) return 0;
    Dl_info di;
    memset(&di, 0, sizeof di);
    if (!dladdr(p, &di) || !di.dli_fname) return 0;
    return (strstr(di.dli_fname, "libc.so") != NULL &&
            strstr(di.dli_fname, "titania") == NULL &&
            strstr(di.dli_fname, "wine64") == NULL) ? 1 : 0;
}
static int v19_addr_in_host_exe(const void *p)
{
    if (!p) return 0;
    Dl_info di;
    memset(&di, 0, sizeof di);
    if (!dladdr(p, &di) || !di.dli_fname) return 0;
    return (strstr(di.dli_fname, "titania") != NULL || strstr(di.dli_fname, "wine64") != NULL) ? 1 : 0;
}
static int v19_check_ntdll_phdr(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    if (!info->dlpi_name) return 0;
    size_t nl = strlen(info->dlpi_name);
    if (nl < 21 || strcmp(info->dlpi_name + nl - 21, "/x86_64-unix/ntdll.so") != 0) return 0;
    struct v19_phdr_res *r = (struct v19_phdr_res *)data;
    r->found = 1;
    r->p31_no_bind_now = 1;
    if (nl >= 30 && strcmp(info->dlpi_name + nl - 30, "/lib/wine/x86_64-unix/ntdll.so") == 0)
        r->is_libwine = 1;
    uintptr_t rw_lo = 0, rw_hi = 0, relro_end = 0;
    for (Elf64_Half i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)) {
            r->has_pfx = 1;
            uintptr_t lo = (uintptr_t)(info->dlpi_addr + ph->p_vaddr);
            uintptr_t hi = lo + (uintptr_t)ph->p_memsz;
            if (!r->rx_lo || lo < r->rx_lo) r->rx_lo = lo;
            if (hi > r->rx_hi) r->rx_hi = hi;
        } else if (ph->p_type == PT_LOAD && !(ph->p_flags & (PF_X | PF_W)) && (ph->p_flags & PF_R) && ph->p_vaddr > 0) {
            uintptr_t lo = (uintptr_t)(info->dlpi_addr + ph->p_vaddr) & ~(uintptr_t)0xFFFull;
            if (!r->ro_lo) r->ro_lo = lo;
        }
        if (ph->p_type == PT_LOAD && (ph->p_flags & (PF_R | PF_W)) == (PF_R | PF_W)) {
            rw_lo = (uintptr_t)(info->dlpi_addr + ph->p_vaddr);
            rw_hi = rw_lo + (uintptr_t)ph->p_memsz;
        }
        if (ph->p_type == PT_GNU_RELRO) {
            uintptr_t rlo = (uintptr_t)(info->dlpi_addr + ph->p_vaddr) & ~(uintptr_t)0xFFFull;
            relro_end = (uintptr_t)(info->dlpi_addr + ph->p_vaddr + ph->p_memsz);
            if (!r->relro_lo && (relro_end & ~(uintptr_t)0xFFFull) > rlo) r->relro_lo = rlo;
        }
    }
    for (Elf64_Half i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_DYNAMIC) {
            const Elf64_Dyn *dyn = (const Elf64_Dyn *)(info->dlpi_addr + ph->p_vaddr);
            const char *strtab = NULL;
            const Elf64_Sym *symtab = NULL;
            const Elf64_Rela *jmprel = NULL;
            const uint32_t *sysv_hash = NULL;
            size_t pltrelsz = 0;
            for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
                uintptr_t p = (uintptr_t)d->d_un.d_ptr;
                uintptr_t fp = (p && p < (uintptr_t)info->dlpi_addr) ? (uintptr_t)info->dlpi_addr + p : p;
                if (d->d_tag == DT_STRTAB) strtab = (const char *)fp;
                else if (d->d_tag == DT_SYMTAB) { symtab = (const Elf64_Sym *)fp; if (!r->dynsym) r->dynsym = fp; }
                else if (d->d_tag == DT_JMPREL) jmprel = (const Elf64_Rela *)fp;
                else if (d->d_tag == DT_PLTRELSZ) pltrelsz = (size_t)d->d_un.d_val;
                else if (d->d_tag == DT_HASH) sysv_hash = (const uint32_t *)fp;
                if (d->d_tag == DT_TEXTREL || (d->d_tag == DT_FLAGS && (d->d_un.d_val & DF_TEXTREL)))
                    r->has_textrel = 1;
                if (d->d_tag == DT_SYMBOLIC || (d->d_tag == DT_FLAGS && (d->d_un.d_val & DF_SYMBOLIC)))
                    r->has_symbolic = 1;
                if (d->d_tag == DT_BIND_NOW ||
                    (d->d_tag == DT_FLAGS && (d->d_un.d_val & DF_BIND_NOW)) ||
                    (d->d_tag == DT_FLAGS_1 && (d->d_un.d_val & DF_1_NOW)))
                    r->p31_no_bind_now = 0;
            }
            for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
                if (d->d_tag == DT_NEEDED && strtab) {
                    const char *nm = strtab + d->d_un.d_val;
                    if (!strcmp(nm, "libc.so.6")) r->has_libc = 1;
                    if (strstr(nm, "libstdc++")) r->has_stdcxx = 1;
                }
            }
            if (sysv_hash && symtab && strtab) {
                uint32_t nsyms = sysv_hash[1];
                for (uint32_t si = 0; si < nsyms; si++) {
                    if (symtab[si].st_shndx != SHN_UNDEF) {
                        const char *sn = strtab + symtab[si].st_name;
                        if (sn && !strncmp(sn, "__tt_", 5)) r->p32_tt_exports++;
                    }
                }
            }
            if (jmprel && pltrelsz && symtab && strtab) {
                static const char *const want8[8] = {
                    "mmap", "mprotect", "munmap", "prctl",
                    "sigaction", "sigprocmask", "sigaltstack", "syscall"
                };
                unsigned mask = 0;
                int all_rw = 1, all_libc = 1;
                size_t n = pltrelsz / sizeof(Elf64_Rela);
                for (size_t k = 0; k < n; k++) {
                    if (ELF64_R_TYPE(jmprel[k].r_info) != R_X86_64_JUMP_SLOT) continue;
                    uintptr_t slot_a = (uintptr_t)info->dlpi_addr + (uintptr_t)jmprel[k].r_offset;
                    if (!rw_lo || slot_a < rw_lo || slot_a + 8u > rw_hi || (relro_end && slot_a < relro_end))
                        all_rw = 0;
                    const char *nm = strtab + symtab[ELF64_R_SYM(jmprel[k].r_info)].st_name;
                    void *target = *(void **)slot_a;
                    int in_libc = v19_addr_in_libc(target);
                    if (!in_libc) all_libc = 0;
                    for (unsigned wi = 0; wi < 8u; wi++)
                        if (!strcmp(nm, want8[wi])) mask |= (1u << wi);
                    if (!strcmp(nm, "mmap")) r->got_mmap = (void **)slot_a;
                    else if (!strcmp(nm, "mprotect")) r->got_mprotect = (void **)slot_a;
                    else if (!strcmp(nm, "munmap")) r->got_munmap = (void **)slot_a;
                    else if (!strcmp(nm, "prctl")) r->got_prctl = (void **)slot_a;
                    else if (!strcmp(nm, "sigaction")) { r->got_sigaction = (void **)slot_a; r->p32_sa_libc = in_libc; }
                    else if (!strcmp(nm, "sigprocmask")) { r->got_sigprocmask = (void **)slot_a; r->p32_sm_libc = in_libc; }
                    else if (!strcmp(nm, "sigaltstack")) r->got_sigaltstack = (void **)slot_a;
                }
                r->p31_plt8_ok = (mask == 0xFFu) ? 1 : 0;
                r->p31_gotplt_rw_ok = (n >= 8u && all_rw) ? 1 : 0;
                r->p31_mm_not_titania = (r->got_munmap && *r->got_munmap && !v19_addr_in_host_exe(*r->got_munmap)) ? 1 : 0;
                r->p32_got_all_libc = (n >= 8u && all_libc) ? 1 : 0;
            }
        }
    }
    return 1;
}
void *dlopen(const char *path, int flags)
{
    if (!v_real_dlopen) v_real_dlopen = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
    void *h = v_real_dlopen ? v_real_dlopen(path, flags) : NULL;
    const char *logp = getenv("TT_V19_LOG");
    if (logp && path && h) {
        size_t pl = strlen(path);
        if (pl >= 21 && !strcmp(path + pl - 21, "/x86_64-unix/ntdll.so")) {
            int wine_main = dlsym(h, "__wine_main") != NULL;
            int has_ntmmap = dlsym(h, "__tt_ntdll_mmap") != NULL;
            int has_wsc = dlsym(h, "wine_server_call") != NULL;
            void *uc_sym = dlsym(h, "__wine_unix_call_dispatcher");
            void *sc_sym = dlsym(h, "__wine_syscall_dispatcher");
            void *uf_sym = dlsym(h, "__wine_unix_call_funcs");
            int non_ff25 = 1;
            const void *const tramps[2] = { sc_sym, uc_sym };
            for (int ti = 0; ti < 2; ti++) {
                const uint8_t *b = (const uint8_t *)tramps[ti];
                if (!b || (b[0] == 0xFF && b[1] == 0x25) || b[0] == 0xE9) non_ff25 = 0;
            }
            struct v19_phdr_res pr;
            memset(&pr, 0, sizeof pr);
            dl_iterate_phdr(v19_check_ntdll_phdr, &pr);
            int no_tt = (!has_ntmmap && pr.p32_tt_exports == 0) ? 1 : 0;
            __atomic_store_n(&v19_p32_got_all_libc, pr.p32_got_all_libc, __ATOMIC_RELEASE);
            __atomic_store_n(&v19_p32_sa_libc, pr.p32_sa_libc, __ATOMIC_RELEASE);
            __atomic_store_n(&v19_p32_sm_libc, pr.p32_sm_libc, __ATOMIC_RELEASE);
            __atomic_store_n(&v19_p32_no_tt, no_tt, __ATOMIC_RELEASE);
            __atomic_store_n(&v19_p31_mm_not_titania, pr.p31_mm_not_titania, __ATOMIC_RELEASE);
            __atomic_store_n(&v19_got_sigaction, pr.got_sigaction, __ATOMIC_RELEASE);
            __atomic_store_n(&v19_got_sigprocmask, pr.got_sigprocmask, __ATOMIC_RELEASE);
            __atomic_store_n(&v19_got_munmap, pr.got_munmap, __ATOMIC_RELEASE);
            /* Ensure v19 hooks observe every ntdll.so .got.plt call (only capture libc originals if not yet cached). */
            if (pr.got_mmap) { if (!v_real_mmap && v19_addr_in_libc(*pr.got_mmap)) v_real_mmap = (void *(*)(void *, size_t, int, int, int, off_t))*pr.got_mmap; *pr.got_mmap = (void *)mmap; }
            if (pr.got_mprotect) { if (!v_real_mprotect && v19_addr_in_libc(*pr.got_mprotect)) v_real_mprotect = (int (*)(void *, size_t, int))*pr.got_mprotect; *pr.got_mprotect = (void *)mprotect; }
            if (pr.got_munmap) { if (!v_real_munmap && v19_addr_in_libc(*pr.got_munmap)) v_real_munmap = (int (*)(void *, size_t))*pr.got_munmap; *pr.got_munmap = (void *)munmap; }
            if (pr.got_prctl) { if (!v_real_prctl && v19_addr_in_libc(*pr.got_prctl)) v_real_prctl = (int (*)(int, unsigned long, unsigned long, unsigned long, unsigned long))*pr.got_prctl; *pr.got_prctl = (void *)prctl; }
            if (pr.got_sigaction) { if (!v_real_sigaction && v19_addr_in_libc(*pr.got_sigaction)) v_real_sigaction = (int (*)(int, const struct sigaction *, struct sigaction *))*pr.got_sigaction; *pr.got_sigaction = (void *)sigaction; }
            if (pr.got_sigprocmask) { if (!v_real_sigprocmask && v19_addr_in_libc(*pr.got_sigprocmask)) v_real_sigprocmask = (int (*)(int, const sigset_t *, sigset_t *))*pr.got_sigprocmask; *pr.got_sigprocmask = (void *)sigprocmask; }
            if (pr.got_sigaltstack) { if (!v_real_sigaltstack && v19_addr_in_libc(*pr.got_sigaltstack)) v_real_sigaltstack = (int (*)(const stack_t *, stack_t *))*pr.got_sigaltstack; *pr.got_sigaltstack = (void *)sigaltstack; }
            if (getenv("TT_V19_LOG_P31")) {
                char p31l[192];
                snprintf(p31l, sizeof p31l, "V19_P31_ELF plt8_ok=%d gotplt_rw_ok=%d no_bind_now=%d\n",
                         pr.p31_plt8_ok, pr.p31_gotplt_rw_ok, pr.p31_no_bind_now);
                v19_log_line(logp, p31l);
            }
            if (getenv("TT_V19_LOG_P32")) {
                int deepbind = (flags & RTLD_DEEPBIND) ? 1 : 0;
                char p32l[192];
                snprintf(p32l, sizeof p32l, "V19_P32_DLOPEN no_tt_dynsym=%d gotplt_all_libc=%d sa_libc=%d sm_libc=%d deepbind=%d\n",
                         no_tt, pr.p32_got_all_libc, pr.p32_sa_libc, pr.p32_sm_libc, deepbind);
                v19_log_line(logp, p32l);
            }
            if (getenv("TT_V19_LOG_LDR")) {
                char dline[256];
                snprintf(dline, sizeof dline, "V19_DLOPEN_NTSO flags=0x%x global=%d now=%d symbolic=%d\n",
                         flags, (flags & RTLD_GLOBAL) ? 1 : 0, (flags & RTLD_NOW) ? 1 : 0, pr.has_symbolic);
                v19_log_line(logp, dline);
            }
            int pre_pe = __atomic_load_n(&v19_pre_pe, __ATOMIC_ACQUIRE);
            int strict_p5 = getenv("TT_V19_STRICT_P5") != NULL;
            int strict_p6 = getenv("TT_V19_STRICT_P6") != NULL;
            int ok_p5 = (!strict_p5 && !strict_p6) || (pr.is_libwine && pr.rx_lo >= 0x80000000000ULL && no_tt && (!strict_p6 || has_wsc));
            char line[256];
            if (pr.found && pr.has_pfx && wine_main && pr.has_libc && !pr.has_stdcxx && pr.has_textrel == 0 && pre_pe == 0 && ok_p5) {
                __atomic_store_n(&v19_ntso_rx_lo, pr.rx_lo, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_ntso_rx_hi, pr.rx_hi, __ATOMIC_RELEASE);
                if (pr.ro_lo && (!pr.rx_hi || pr.ro_lo >= pr.rx_hi))
                    __atomic_store_n(&v19_ntso_ro_lo, pr.ro_lo, __ATOMIC_RELEASE);
                if (pr.relro_lo && (!pr.rx_hi || pr.relro_lo >= pr.rx_hi))
                    __atomic_store_n(&v19_ntso_relro_lo, pr.relro_lo, __ATOMIC_RELEASE);
                if (pr.dynsym)
                    __atomic_store_n(&v19_ntso_dynsym, pr.dynsym, __ATOMIC_RELEASE);
                {
                    Dl_info di33;
                    memset(&di33, 0, sizeof di33);
                    if (sc_sym && dladdr(sc_sym, &di33) && di33.dli_fbase)
                        __atomic_store_n(&v19_ntso_base, (uintptr_t)di33.dli_fbase, __ATOMIC_RELEASE);
                }
                __atomic_store_n(&v19_ntso_ucall, uc_sym, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_ntso_scall, sc_sym, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_ntso_ufuncs, uf_sym, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_ntso_non_ff25, non_ff25, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_armed, 1, __ATOMIC_RELEASE);
                snprintf(line, sizeof line, "V19_ARMED ntdll.so pfx=1 wine_main=1 libc=1 stdcxx=0 pre_pe=0 libwine=%d tt_hidden=%d wsc=%d rx_lo=0x%lx ucall=%d\n",
                         pr.is_libwine, no_tt, has_wsc, (unsigned long)pr.rx_lo, uc_sym != NULL);
            } else {
                snprintf(line, sizeof line, "V19_REJECT ntdll.so found=%d pfx=%d wine_main=%d libc=%d stdcxx=%d textrel=%d pre_pe=%d libwine=%d tt_hidden=%d wsc=%d\n",
                         pr.found, pr.has_pfx, wine_main, pr.has_libc, pr.has_stdcxx, pr.has_textrel, pre_pe, pr.is_libwine, no_tt, has_wsc);
            }
            v19_log_line(logp, line);
        } else if (getenv("TT_V19_STRICT_P10") || getenv("TT_V19_STRICT_P12")) {
            if (pl >= 12 && !strcmp(path + pl - 12, "/kernel32.so"))
                v19_log_line(logp, "V19_DLOPEN kernel32.so\n");
            else if (pl >= 14 && !strcmp(path + pl - 14, "/kernelbase.so"))
                v19_log_line(logp, "V19_DLOPEN kernelbase.so\n");
            else if (getenv("TT_V19_STRICT_P12") && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE) &&
                     !__atomic_load_n(&v19_k32_hdr, __ATOMIC_ACQUIRE)) {
                char dline[512];
                snprintf(dline, sizeof dline, "V19_PRE_K32_DLOPEN path=%s\n", path);
                v19_log_line(logp, dline);
            }
        }
    } else if (logp && path && !h && (getenv("TT_V19_STRICT_P10") || getenv("TT_V19_STRICT_P12"))) {
        size_t pl = strlen(path);
        if (pl >= 12 && !strcmp(path + pl - 12, "/kernel32.so"))
            v19_log_line(logp, "V19_DLOPEN kernel32.so\n");
        else if (pl >= 14 && !strcmp(path + pl - 14, "/kernelbase.so"))
            v19_log_line(logp, "V19_DLOPEN kernelbase.so\n");
        else if (getenv("TT_V19_STRICT_P12") && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE) &&
                 !__atomic_load_n(&v19_k32_hdr, __ATOMIC_ACQUIRE)) {
            char dline[512];
            snprintf(dline, sizeof dline, "V19_PRE_K32_DLOPEN path=%s\n", path);
            v19_log_line(logp, dline);
        }
    }
    if (logp && path && h && !(flags & RTLD_NOLOAD) && getenv("TT_V19_P39_WP_STEP") && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE)) {
        if (!strcmp(path, "libanl.so.1") || !strcmp(path, "libdl.so.2") ||
            !strcmp(path, "libutil.so.1") || !strcmp(path, "librt.so.1")) {
            uintptr_t so_b39 = __atomic_load_n(&v19_ntso_base, __ATOMIC_ACQUIRE);
            uintptr_t ctrl_b = __atomic_load_n(&v19_p39_ctrl_base, __ATOMIC_ACQUIRE);
            if (!ctrl_b) {
                /* Probe 1: multi-offset reads on ntdll.so page 0 + rep movsb + same-rip repeat + unrelated SIGTRAP chain. */
                uint32_t e0 = 0, e1 = 0, e2 = 0, e3 = 0;
                uint8_t rbuf[8] = { 0 };
                if (so_b39) {
                    const volatile uint32_t *p0 = (const volatile uint32_t *)(so_b39 + 0x00u);
                    const volatile uint32_t *p1 = (const volatile uint32_t *)(so_b39 + 0x40u);
                    const volatile uint32_t *p2 = (const volatile uint32_t *)(so_b39 + 0x78u);
                    const volatile uint32_t *p3 = (const volatile uint32_t *)(so_b39 + 0xb0u);
                    e0 = *p0; e1 = *p1; e2 = *p2; e3 = *p3;
                    const uint8_t *src = (const uint8_t *)(so_b39 + 0x40u);
                    uint8_t *dst = rbuf;
                    size_t cnt = sizeof rbuf;
                    __asm__ __volatile__("rep movsb" : "+S"(src), "+D"(dst), "+c"(cnt) :: "memory");
                    for (int k = 0; k < 3; k++) { volatile uint32_t dup = *p0; (void)dup; }
                }
                struct link_map *lm39 = NULL;
                if (dlinfo(h, RTLD_DI_LINKMAP, &lm39) == 0 && lm39 && lm39->l_addr) {
                    __atomic_store_n(&v19_p39_ctrl_ld, (uintptr_t)lm39->l_ld, __ATOMIC_RELAXED);
                    __atomic_store_n(&v19_p39_ctrl_base, (uintptr_t)lm39->l_addr, __ATOMIC_RELEASE);
                }
                int t0 = (int)v19_p39_trap_hits;
                raise(SIGTRAP);
                int t1 = (int)v19_p39_trap_hits;
                int rep_ok = (memcmp(rbuf, &e1, sizeof e1) == 0);
                char dl39[224];
                snprintf(dl39, sizeof dl39, "V19_P39_WP_PROBE1 lib=%s elf=0x%x rep_ok=%d trap_during=%d\n",
                         path, (unsigned)e0, rep_ok, (t1 > t0) ? 1 : 0);
                (void)e2; (void)e3;
                v19_log_line(logp, dl39);
            } else {
                /* Probe 2: side-by-side reads on ntdll.so, ctrl_so (libanl.so.1), AND titania page 0. */
                uintptr_t ctrl_ld = __atomic_load_n(&v19_p39_ctrl_ld, __ATOMIC_ACQUIRE);
                uint32_t n0 = 0, n1 = 0, n2 = 0, n3 = 0, c0 = 0, c1 = 0, c2 = 0, c3 = 0, t0 = 0, t1 = 0;
                uint64_t cdyn = 0;
                if (so_b39) {
                    n0 = *(const volatile uint32_t *)(so_b39 + 0x00u);
                    n1 = *(const volatile uint32_t *)(so_b39 + 0x40u);
                    n2 = *(const volatile uint32_t *)(so_b39 + 0x78u);
                    n3 = *(const volatile uint32_t *)(so_b39 + 0xb0u);
                }
                c0 = *(const volatile uint32_t *)(ctrl_b + 0x00u);
                c1 = *(const volatile uint32_t *)(ctrl_b + 0x40u);
                c2 = *(const volatile uint32_t *)(ctrl_b + 0x78u);
                c3 = *(const volatile uint32_t *)(ctrl_b + 0xb0u);
                if (ctrl_ld) cdyn = *(const volatile uint64_t *)ctrl_ld;
                uintptr_t tt_base = 0;
                {
                    struct link_map *lm0 = NULL;
                    void *main_h = v_real_dlopen ? v_real_dlopen(NULL, RTLD_NOLOAD | RTLD_LAZY) : NULL;
                    if (main_h) {
                        if (dlinfo(main_h, RTLD_DI_LINKMAP, &lm0) == 0 && lm0 && lm0->l_addr)
                            tt_base = (uintptr_t)lm0->l_addr;
                        dlclose(main_h);
                    }
                }
                if (tt_base) {
                    t0 = *(const volatile uint32_t *)(tt_base + 0x00u);
                    t1 = *(const volatile uint32_t *)(tt_base + 0x40u);
                }
                char dl39[256];
                snprintf(dl39, sizeof dl39, "V19_P39_WP_PROBE2 lib=%s ntdll_elf=0x%x ctrl_elf=0x%x ctrl_dyn_ok=%d tt_elf=0x%x\n",
                         path, (unsigned)n0, (unsigned)c0, (ctrl_ld != 0) ? 1 : 0, (unsigned)t0);
                (void)n1; (void)n2; (void)n3; (void)c1; (void)c2; (void)c3; (void)cdyn; (void)t1;
                v19_log_line(logp, dl39);
            }
        }
    }
    if (logp && path && h && !(flags & RTLD_NOLOAD) && getenv("TT_V19_P38_WP_READ") && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE)) {
        if (!strcmp(path, "libanl.so.1") || !strcmp(path, "libdl.so.2") ||
            !strcmp(path, "libutil.so.1") || !strcmp(path, "librt.so.1")) {
            uintptr_t so_b38 = __atomic_load_n(&v19_ntso_base, __ATOMIC_ACQUIRE);
            uint32_t elf38 = so_b38 ? *(const volatile uint32_t *)so_b38 : 0u;
            void *sc38 = __atomic_load_n(&v19_ntso_scall, __ATOMIC_ACQUIRE);
            int txt_ok = 0, dat_ok = 0;
            if (sc38) { volatile uint32_t v = *(const volatile uint32_t *)sc38; (void)v; txt_ok = 1; }
            unsigned long gs38 = 0;
            if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs38) == 0 && gs38) {
                void *sdt38 = *(void **)(gs38 + 0x370);
                if (sdt38) { volatile uintptr_t v = *(const volatile uintptr_t *)sdt38; (void)v; dat_ok = 1; }
            }
            char dl38[192];
            snprintf(dl38, sizeof dl38, "V19_P38_WP_DLPROBE lib=%s elf=0x%x so_txt_ok=%d so_data_ok=%d\n",
                     path, (unsigned)elf38, txt_ok, dat_ok);
            v19_log_line(logp, dl38);
        }
    }
    if (logp && path && !h && getenv("TT_V19_P37_WP_READ") && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE)) {
        size_t pl = strlen(path);
        const char *want_pe = NULL;
        if (pl >= 12 && !strcmp(path + pl - 12, "/kernel32.so")) want_pe = "kernel32.dll";
        else if (pl >= 14 && !strcmp(path + pl - 14, "/kernelbase.so")) want_pe = "kernelbase.dll";
        if (want_pe) {
            unsigned long gs37 = 0;
            uint16_t mz37 = 0;
            int txt_ok = 0, dat_ok = 0;
            void *sc37 = __atomic_load_n(&v19_ntso_scall, __ATOMIC_ACQUIRE);
            if (sc37) { volatile uint32_t v = *(const volatile uint32_t *)sc37; (void)v; txt_ok = 1; }
            if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs37) == 0 && gs37) {
                void *sdt37 = *(void **)(gs37 + 0x370);
                if (sdt37) { volatile uintptr_t v = *(const volatile uintptr_t *)sdt37; (void)v; dat_ok = 1; }
                uint8_t *peb37 = v19_find_ldr_base(gs37, want_pe);
                if (peb37) mz37 = *(const volatile uint16_t *)peb37;
            }
            char dl37[192];
            snprintf(dl37, sizeof dl37, "V19_P37_WP_DLOPEN %s mz=0x%x so_txt_ok=%d so_data_ok=%d\n",
                     want_pe, (unsigned)mz37, txt_ok, dat_ok);
            v19_log_line(logp, dl37);
        }
    }
    return h;
}
static uint32_t v19_find_export_rva_fd(int fd, const char *want)
{
    uint32_t pe_off = 0, exp_rva = 0, ed[10] = { 0 };
    if (pread(fd, &pe_off, 4, 0x3c) != 4 || pe_off >= 0x1000) return 0;
    if (pread(fd, &exp_rva, 4, (off_t)(pe_off + 0x88)) != 4 || !exp_rva) return 0;
    if (pread(fd, ed, sizeof ed, (off_t)exp_rva) != (ssize_t)sizeof ed) return 0;
    uint32_t nnames = ed[6], funcs_rva = ed[7], names_rva = ed[8], ords_rva = ed[9];
    uint32_t lo = 0, hi = nnames;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        uint32_t nrva = 0;
        if (pread(fd, &nrva, 4, (off_t)(names_rva + mid * 4)) != 4) return 0;
        char nbuf[96];
        ssize_t nr = pread(fd, nbuf, sizeof nbuf - 1, (off_t)nrva);
        if (nr <= 0) return 0;
        nbuf[nr] = 0;
        int cmp = strcmp(nbuf, want);
        if (cmp == 0) {
            uint16_t ord = 0;
            uint32_t frva = 0;
            if (pread(fd, &ord, 2, (off_t)(ords_rva + mid * 2)) != 2) return 0;
            if (pread(fd, &frva, 4, (off_t)(funcs_rva + (uint32_t)ord * 4)) != 4) return 0;
            return frva;
        }
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}
static const char *v19_match_pe_dll(const char *path, size_t len)
{
    static const char *const dlls[3] = { "/ntdll.dll", "/kernel32.dll", "/kernelbase.dll" };
    for (int i = 0; i < 3; i++) {
        size_t dl = strlen(dlls[i]);
        if (len >= dl && strncasecmp(path + len - dl, dlls[i], dl) == 0) return dlls[i] + 1;
    }
    return NULL;
}
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    uintptr_t retaddr = (uintptr_t)__builtin_return_address(0);
    void *ret = v_real_mmap
        ? v_real_mmap(addr, len, prot, flags, fd, off)
        : (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
    if (ret == MAP_FAILED || v19_in_hook) return ret;
    const char *logp = getenv("TT_V19_LOG");
    if (!logp) return ret;
    if (fd < 0) {
        int is_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
        int is_fixed = (flags & MAP_FIXED) != 0;
        if (prot == (PROT_READ | PROT_WRITE) &&
            (flags & (MAP_PRIVATE | MAP_ANONYMOUS)) == (MAP_PRIVATE | MAP_ANONYMOUS) &&
            (is_noreplace || is_fixed) &&
            __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE)) {
            uintptr_t rx_lo = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
            uintptr_t rx_hi = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
            if (rx_lo && retaddr >= rx_lo && retaddr < rx_hi) {
                v19_in_hook = 1;
                int orig = syscall(SYS_gettid) == getpid();
                int p3 = __atomic_load_n(&v19_prctl3, __ATOMIC_ACQUIRE);
                __atomic_store_n(&v19_res_addr, (uintptr_t)ret, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_res_len, len, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_res_orig, orig, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_res_p3, p3, __ATOMIC_RELEASE);
                __atomic_store_n(&v19_res_noreplace, is_noreplace, __ATOMIC_RELEASE);
                char rline[192];
                snprintf(rline, sizeof rline, "V19_RESERVE addr=0x%lx len=0x%lx caller_ntso=1 prot=%d noreplace=%d fixed=%d orig=%d p3=%d\n",
                         (unsigned long)(uintptr_t)ret, (unsigned long)len, prot, is_noreplace, is_fixed, orig, p3);
                v19_log_line(logp, rline);
                v19_in_hook = 0;
            }
        }
        return ret;
    }
    v19_in_hook = 1;
    char fdpath[64], linkbuf[512];
    snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", fd);
    ssize_t rl = readlink(fdpath, linkbuf, sizeof linkbuf - 1);
    if (rl > 0) {
        linkbuf[rl] = 0;
        const char *dll = v19_match_pe_dll(linkbuf, (size_t)rl);
        if (dll) {
            int fixed = (flags & (MAP_PRIVATE | MAP_FIXED)) == (MAP_PRIVATE | MAP_FIXED);
            char line[256];
            if (!__atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&v19_pre_pe, 1, __ATOMIC_RELEASE);
                snprintf(line, sizeof line, "V19_PE_BEFORE_NTSO %s off=0x%lx len=0x%lx prot=%d fixed=%d\n",
                         dll, (unsigned long)off, (unsigned long)len, prot, fixed);
                v19_log_line(logp, line);
            } else {
                int orig = syscall(SYS_gettid) == getpid();
                int p3 = __atomic_load_n(&v19_prctl3, __ATOMIC_ACQUIRE);
                char pidf[64];
                snprintf(pidf, sizeof pidf, "/tmp/eac_wine_pid_%X", (unsigned)getpid());
                int pidfile = access(pidf, F_OK) == 0;
                unsigned long gs = 0;
                int gs_ok = 0;
                if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) == 0 && gs) {
                    uint64_t want_wid = (uint64_t)(4u * (uint32_t)syscall(SYS_gettid) + 4u);
                    if (*(unsigned long *)(gs + 0x30) == gs && *(unsigned long *)(gs + 0x60) != 0 &&
                        *(const uint64_t *)(gs + 0x48) == want_wid &&
                        *(const uint64_t *)(gs + 0x7E0) == want_wid &&
                        *(const uint32_t *)(gs + 0x7F4) == (uint32_t)want_wid)
                        gs_ok = 1;
                }
                uintptr_t rx_lo = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
                uintptr_t rx_hi = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
                int caller_ntso = (rx_lo && retaddr >= rx_lo && retaddr < rx_hi) ? 1 : 0;
                char want_lw[64];
                snprintf(want_lw, sizeof want_lw, "/lib/wine/x86_64-windows/%s", dll);
                size_t wlen = strlen(want_lw);
                int libwine = ((size_t)rl >= wlen && strncasecmp(linkbuf + (size_t)rl - wlen, want_lw, wlen) == 0) ? 1 : 0;
                uintptr_t res_addr = __atomic_load_n(&v19_res_addr, __ATOMIC_ACQUIRE);
                size_t res_len = __atomic_load_n(&v19_res_len, __ATOMIC_ACQUIRE);
                int res_ok = 0;
                if (res_addr && __atomic_load_n(&v19_res_orig, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&v19_res_p3, __ATOMIC_ACQUIRE)) {
                    if (off == 0 && (uintptr_t)ret == res_addr && len >= 0x1000 && (prot & PROT_READ)) {
                        uint32_t pe_off = *(const uint32_t *)((const uint8_t *)ret + 0x3c);
                        if (pe_off + 0x54u <= len) {
                            uint32_t soi = *(const uint32_t *)((const uint8_t *)ret + pe_off + 0x50);
                            if (soi && res_len == (size_t)soi) res_ok = 1;
                        }
                    } else if (off > 0 && (uintptr_t)ret >= res_addr &&
                               (uintptr_t)ret - res_addr <= res_len &&
                               len <= res_len - ((uintptr_t)ret - res_addr)) {
                        res_ok = 1;
                    }
                }
                snprintf(line, sizeof line, "V19_MMAP %s off=0x%lx len=0x%lx res=%d caller_ntso=%d libwine=%d prot=%d fixed=%d orig=%d p3=%d pidfile=%d gs=%d\n",
                         dll, (unsigned long)off, (unsigned long)len, res_ok, caller_ntso, libwine, prot, fixed, orig, p3, pidfile, gs_ok);
                v19_log_line(logp, line);
                if (off == 0 && orig && p3 && res_addr == (uintptr_t)ret) {
                    snprintf(v19_last_dll, sizeof v19_last_dll, "%s", dll);
                }
                if (getenv("TT_V19_P34_WP_READ") && orig && p3 && gs_ok) {
                    uintptr_t ro_lo34 = __atomic_load_n(&v19_ntso_ro_lo, __ATOMIC_ACQUIRE);
                    uintptr_t so_b34 = __atomic_load_n(&v19_ntso_base, __ATOMIC_ACQUIRE);
                    if (off == 0 && !strcmp(dll, "ntdll.dll")) {
                        uint32_t kv = *(const volatile uint32_t *)(uintptr_t)0x7FFE0000ULL;
                        uint32_t elfv = so_b34 ? *(const volatile uint32_t *)so_b34 : 0u;
                        uint32_t rov = ro_lo34 ? *(const volatile uint32_t *)ro_lo34 : 0u;
                        uintptr_t f1 = 0;
                        void **fp = (void **)__builtin_frame_address(0);
                        if (fp && fp[0]) f1 = (uintptr_t)((void **)fp[0])[1];
                        int f1_ntso = (rx_lo && f1 >= rx_lo && f1 < rx_hi) ? 1 : 0;
                        snprintf(line, sizeof line, "V19_P34_WP ntdll-hdr kv=0x%x elf=0x%x ro=0x%x f0_ntso=%d f1_ntso=%d\n",
                                 kv, elfv, rov, caller_ntso, f1_ntso);
                        v19_log_line(logp, line);
                    } else if (off == 0 && !strcmp(dll, "kernel32.dll")) {
                        uint32_t kv = *(const volatile uint32_t *)(uintptr_t)0x7FFE0000ULL;
                        uintptr_t dv = *(const volatile uintptr_t *)(uintptr_t)0x7FFE1000ULL;
                        uint32_t rov = ro_lo34 ? *(const volatile uint32_t *)ro_lo34 : 0u;
                        snprintf(line, sizeof line, "V19_P34_WP k32-hdr kv=0x%x dv=0x%lx ro=0x%x\n",
                                 kv, (unsigned long)dv, rov);
                        v19_log_line(logp, line);
                    } else if (off == 0x1000 && !strcmp(dll, "kernel32.dll")) {
                        uint8_t *nt34 = v19_find_ldr_base(gs, "ntdll.dll");
                        uint16_t mz34 = nt34 ? *(const volatile uint16_t *)nt34 : 0u;
                        uint32_t kv = *(const volatile uint32_t *)(uintptr_t)0x7FFE0000ULL;
                        uintptr_t dv = *(const volatile uintptr_t *)(uintptr_t)0x7FFE1000ULL;
                        uint32_t rov = ro_lo34 ? *(const volatile uint32_t *)ro_lo34 : 0u;
                        snprintf(line, sizeof line, "V19_P34_WP k32-sec mz=0x%x kv=0x%x dv=0x%lx ro=0x%x\n",
                                 (unsigned)mz34, kv, (unsigned long)dv, rov);
                        v19_log_line(logp, line);
                    } else if (off == 0 && !strcmp(dll, "kernelbase.dll")) {
                        uint8_t *nt34 = v19_find_ldr_base(gs, "ntdll.dll");
                        uint16_t mz34 = nt34 ? *(const volatile uint16_t *)nt34 : 0u;
                        uintptr_t dv = *(const volatile uintptr_t *)(uintptr_t)0x7FFE1000ULL;
                        snprintf(line, sizeof line, "V19_P34_WP kb-hdr mz=0x%x dv=0x%lx\n",
                                 (unsigned)mz34, (unsigned long)dv);
                        v19_log_line(logp, line);
                    }
                }
                if (getenv("TT_V19_P37_WP_READ") && off == 0x1000 && orig && p3 && gs_ok && !strcmp(dll, "kernel32.dll")) {
                    uint16_t mz37 = res_addr ? *(const volatile uint16_t *)res_addr : 0u;
                    void *sc37 = __atomic_load_n(&v19_ntso_scall, __ATOMIC_ACQUIRE);
                    uint32_t txt37 = sc37 ? *(const volatile uint32_t *)sc37 : 0u;
                    void *sdt37 = *(void **)(gs + 0x370);
                    uintptr_t dat37 = sdt37 ? *(const volatile uintptr_t *)sdt37 : 0u;
                    snprintf(line, sizeof line, "V19_P37_WP_SEC mz=0x%x so_txt=0x%x so_data=0x%lx\n",
                             (unsigned)mz37, (unsigned)txt37, (unsigned long)dat37);
                    v19_log_line(logp, line);
                }
                if (getenv("TT_V19_P36_WP_READ") && off == 0 && orig && p3 && gs_ok && !strcmp(dll, "kernel32.dll")) {
                    uintptr_t teb_self36 = *(const volatile uintptr_t *)(gs + 0x30);
                    uint8_t *sf36 = *(uint8_t **)(gs + 0x378);
                    uint64_t sf_rip36 = sf36 ? *(const volatile uint64_t *)(sf36 + 0x70) : 0ull;
                    uint32_t sf_id36 = sf36 ? *(const volatile uint32_t *)(sf36 + 0xb0) : 0u;
                    uintptr_t dynsym36 = __atomic_load_n(&v19_ntso_dynsym, __ATOMIC_ACQUIRE);
                    uintptr_t relro36 = __atomic_load_n(&v19_ntso_relro_lo, __ATOMIC_ACQUIRE);
                    uint32_t sym_v36 = dynsym36 ? *(const volatile uint32_t *)(dynsym36 + 24u) : 0u;
                    uint64_t rel_v36 = relro36 ? *(const volatile uint64_t *)(relro36 + 0x1000u) : 0ull;
                    snprintf(line, sizeof line, "V19_P36_WP_MMAP teb_ok=%d sf_rip=0x%llx sf_id=0x%x sym_ok=%d relro=0x%llx\n",
                             teb_self36 == gs ? 1 : 0, (unsigned long long)sf_rip36, (unsigned)sf_id36,
                             dynsym36 != 0 ? 1 : 0, (unsigned long long)rel_v36);
                    (void)sym_v36;
                    v19_log_line(logp, line);
                }
                if (getenv("TT_V19_P39_WP_STEP") && off == 0 && orig && p3 && gs_ok && !strcmp(dll, "kernel32.dll") &&
                    __atomic_exchange_n(&v19_p39_trap_armed, 0, __ATOMIC_ACQ_REL)) {
                    int t0 = (int)v19_p39_trap_hits;
                    raise(SIGTRAP);
                    int t1 = (int)v19_p39_trap_hits;
                    if (v_real_sigaction) v_real_sigaction(SIGTRAP, &v19_p39_orig_trap, NULL);
                    snprintf(line, sizeof line, "V19_P39_WP_TRAP trap_after=%d total=%d\n",
                             (t1 > t0) ? 1 : 0, t1);
                    v19_log_line(logp, line);
                }
                if (getenv("TT_V19_P33_WP_READ") && off == 0 && orig && p3 && gs_ok && !strcmp(dll, "kernel32.dll")) {
                    uint8_t *peb33 = *(uint8_t **)(gs + 0x60);
                    uintptr_t peb_ldr33 = peb33 ? *(const volatile uintptr_t *)(peb33 + 0x18) : 0u;
                    uint8_t *nt33 = v19_find_ldr_base(gs, "ntdll.dll");
                    uint16_t mz33 = nt33 ? *(const volatile uint16_t *)nt33 : 0u;
                    uint8_t *ldrl33 = nt33 ? find_export_named(nt33, "LdrLoadDll") : NULL;
                    uintptr_t ldr_rva33 = (nt33 && ldrl33) ? (uintptr_t)(ldrl33 - nt33) : 0u;
                    uint32_t ldr_b0 = ldrl33 ? *(const volatile uint32_t *)ldrl33 : 0u;
                    uintptr_t so_b33 = __atomic_load_n(&v19_ntso_base, __ATOMIC_ACQUIRE);
                    uint32_t elf33 = so_b33 ? *(const volatile uint32_t *)so_b33 : 0u;
                    snprintf(line, sizeof line, "V19_P33_WP_READ mz=0x%x ldr_rva=0x%lx ldr_b0=0x%x peb_ldr=0x%lx elf=0x%x\n",
                             (unsigned)mz33, (unsigned long)ldr_rva33, (unsigned)ldr_b0,
                             (unsigned long)peb_ldr33, (unsigned)elf33);
                    v19_log_line(logp, line);
                }
                if (off == 0 && orig && p3 && gs_ok && !strcmp(dll, "kernel32.dll")) {
                    uint8_t *nt = v19_find_ldr_base(gs, "ntdll.dll");
                    uint8_t *uc_slot = nt ? find_export_named(nt, "__wine_unix_call_dispatcher") : NULL;
                    uint8_t *sc_slot = nt ? find_export_named(nt, "__wine_syscall_dispatcher") : NULL;
                    uint8_t *uh_slot = nt ? find_export_named(nt, "__wine_unixlib_handle") : NULL;
                    uint8_t *ucall_fn = nt ? find_export_named(nt, "__wine_unix_call") : NULL;
                    uint8_t *nt2u_fn = nt ? find_export_named(nt, "wine_nt_to_unix_file_name") : NULL;
                    void *uc_fn = uc_slot ? *(void **)uc_slot : NULL;
                    void *sc_fn = sc_slot ? *(void **)sc_slot : NULL;
                    void *uh_val = uh_slot ? *(void **)uh_slot : NULL;
                    void *uc_sym = __atomic_load_n(&v19_ntso_ucall, __ATOMIC_ACQUIRE);
                    void *sc_sym = __atomic_load_n(&v19_ntso_scall, __ATOMIC_ACQUIRE);
                    void *uf_sym = __atomic_load_n(&v19_ntso_ufuncs, __ATOMIC_ACQUIRE);
                    int non_ff25 = __atomic_load_n(&v19_ntso_non_ff25, __ATOMIC_ACQUIRE);
                    int uc_in = (uc_fn && rx_lo && (uintptr_t)uc_fn >= rx_lo && (uintptr_t)uc_fn < rx_hi) ? 1 : 0;
                    int sc_in = (sc_fn && rx_lo && (uintptr_t)sc_fn >= rx_lo && (uintptr_t)sc_fn < rx_hi) ? 1 : 0;
                    int uc_eq = (uc_fn && uc_sym && uc_fn == uc_sym) ? 1 : 0;
                    int sc_eq = (sc_fn && sc_sym && sc_fn == sc_sym) ? 1 : 0;
                    int uh_eq = (uh_val && uf_sym && uh_val == uf_sym) ? 1 : 0;
                    int uc_jmp = 0;
                    if (ucall_fn && uc_slot && ucall_fn[0] == 0x48 && ucall_fn[1] == 0xFF && ucall_fn[2] == 0x25) {
                        int32_t disp = 0;
                        memcpy(&disp, ucall_fn + 3, 4);
                        uc_jmp = (ucall_fn + 7 + disp == uc_slot) ? 1 : 0;
                    }
                    int nt2u_stub = 0;
                    if (nt2u_fn && uh_slot && uc_slot &&
                        nt2u_fn[0] == 0x55 && nt2u_fn[1] == 0x48 && nt2u_fn[2] == 0x89 && nt2u_fn[3] == 0xE5 &&
                        nt2u_fn[4] == 0x48 && nt2u_fn[5] == 0x83 && nt2u_fn[6] == 0xEC && nt2u_fn[7] == 0x40 &&
                        nt2u_fn[0x12] == 0x48 && nt2u_fn[0x13] == 0x8B && nt2u_fn[0x14] == 0x0D &&
                        nt2u_fn[0x32] == 0xFF && nt2u_fn[0x33] == 0x15) {
                        int32_t duh = 0, duc = 0;
                        memcpy(&duh, nt2u_fn + 0x15, 4);
                        memcpy(&duc, nt2u_fn + 0x34, 4);
                        if (nt2u_fn + 0x19 + duh == uh_slot && nt2u_fn + 0x38 + duc == uc_slot)
                            nt2u_stub = 1;
                    }
                    uintptr_t sp_here = (uintptr_t)&retaddr;
                    uintptr_t sbase = *(const uintptr_t *)(gs + 0x08);
                    uintptr_t slim = *(const uintptr_t *)(gs + 0x10);
                    uintptr_t wf_here = *(const uintptr_t *)(gs + 0x378);
                    uintptr_t f_rsp_here = wf_here ? *(const uintptr_t *)(wf_here + 0x88) : 0u;
                    int gs_stk = (slim && sbase > slim && wf_here && sp_here < wf_here && (wf_here - sp_here) < 0x40000u &&
                                  !(sp_here >= slim && sp_here < sbase) && f_rsp_here >= slim && f_rsp_here < sbase) ? 1 : 0;
                    snprintf(line, sizeof line, "V19_NTDLL_DISPATCHERS ucall_in_ntso=%d ucall_eq_sym=%d scall_in_ntso=%d scall_eq_sym=%d ucall_jmp=%d non_ff25=%d uh_eq_ntso=%d nt2u_stub=%d gs_stk=%d\n",
                             uc_in, uc_eq, sc_in, sc_eq, uc_jmp, non_ff25, uh_eq, nt2u_stub, gs_stk);
                    v19_log_line(logp, line);
                }
                if (off == 0 && orig && p3 && gs_ok && getenv("TT_V19_LOG_LDR"))
                    v19_log_ldr_state(logp, dll, gs);
                int strict_p5 = getenv("TT_V19_STRICT_P5") != NULL;
                int strict_p6 = getenv("TT_V19_STRICT_P6") != NULL;
                int strict_p10 = getenv("TT_V19_STRICT_P10") != NULL;
                int p5_gate = (!strict_p5 && !strict_p6) || (caller_ntso && libwine);
                int rw_ok = (prot == (PROT_READ | PROT_WRITE));
                int p6_gate = !strict_p6 || (res_ok && __atomic_load_n(&v19_res_noreplace, __ATOMIC_ACQUIRE) &&
                                             rw_ok && __atomic_load_n(&v19_main_exe_hdr, __ATOMIC_ACQUIRE));
                int hdr_ok = (off == 0 && fixed && rw_ok);
                int p10_gate = 1;
                if (strict_p10 && hdr_ok && orig && p3 && gs_ok && len >= 0x1000) {
                    static const char wsig[32] = "Wine builtin DLL";
                    int hdr_sig = memcmp((const uint8_t *)ret + 0x40, wsig, 32) == 0;
                    int nt_sig = 1, ldr_ep_ok = 1;
                    uint32_t nt_ep = 0;
                    if (!strcmp(dll, "kernel32.dll")) {
                        uint8_t *nt = v19_find_ldr_base(gs, "ntdll.dll");
                        nt_sig = (nt != NULL && memcmp(nt + 0x40, wsig, 32) == 0);
                        if (nt) {
                            uint32_t pe_off = *(const uint32_t *)(nt + 0x3c);
                            if (pe_off + 0x2c <= 0x1000) nt_ep = *(const uint32_t *)(nt + pe_off + 0x28);
                            uint8_t *peb = *(uint8_t **)(gs + 0x60);
                            uint8_t *ldr = peb ? *(uint8_t **)(peb + 0x18) : NULL;
                            void *ldr_ep = NULL;
                            if (ldr) {
                                uint8_t *head = ldr + 0x10;
                                int guard = 0;
                                for (uint8_t *cur = *(uint8_t **)head; cur && cur != head && guard++ < 128; cur = *(uint8_t **)cur) {
                                    if (*(uint8_t **)(cur + 0x30) == nt) { ldr_ep = *(void **)(cur + 0x38); break; }
                                }
                            }
                            ldr_ep_ok = (nt_ep != 0 && ldr_ep == (void *)(nt + nt_ep));
                        } else {
                            ldr_ep_ok = 0;
                        }
                    }
                    snprintf(line, sizeof line, "V19_P10 %s hdr_sig=%d nt_sig=%d nt_ep=0x%x ldr_ep_ok=%d\n",
                             dll, hdr_sig, nt_sig, (unsigned)nt_ep, ldr_ep_ok);
                    v19_log_line(logp, line);
                    p10_gate = hdr_sig && nt_sig && ldr_ep_ok;
                }
                if ((getenv("TT_V19_LOG_P25") || getenv("TT_V19_LOG_P26") || getenv("TT_V19_LOG_P27") || getenv("TT_V19_LOG_P28") || getenv("TT_V19_LOG_P29") || getenv("TT_V19_LOG_P30") || getenv("TT_V19_LOG_P31") || getenv("TT_V19_LOG_P32") || getenv("TT_V19_LOG_P33")) && hdr_ok && orig && p3 && gs_ok) {
                    uint8_t *wf = *(uint8_t **)(gs + 0x378);
                    unsigned long long cs = 0, ss = 0, efl = 0, rip = 0, rsp = 0, rbp = 0, rax = 0, rcx = 0, rdx = 0, r10 = 0;
                    unsigned int scid = 0;
                    uint16_t ins = 0;
                    int rip_ok = 0, rsp_ok = 0, ret_ok = 0, regs_ok = 0;
                    if (wf) {
                        memcpy(&rax, wf + 0x00, 8);
                        memcpy(&rcx, wf + 0x10, 8);
                        memcpy(&rdx, wf + 0x18, 8);
                        memcpy(&r10, wf + 0x40, 8);
                        memcpy(&rip, wf + 0x70, 8);
                        memcpy(&cs, wf + 0x78, 8);
                        memcpy(&efl, wf + 0x80, 8);
                        memcpy(&rsp, wf + 0x88, 8);
                        memcpy(&ss, wf + 0x90, 8);
                        memcpy(&rbp, wf + 0x98, 8);
                        memcpy(&scid, wf + 0xb0, 4);
                        unsigned long long sbase = *(const unsigned long long *)(gs + 0x08);
                        unsigned long long slim  = *(const unsigned long long *)(gs + 0x10);
                        int sp_range = (rsp >= slim && rsp + 8ull <= sbase && (rsp & 0xFu) == 8u &&
                                        rbp > rsp && rbp + 16ull <= sbase) ? 1 : 0;
                        uint64_t ret_pc = sp_range ? *(const uint64_t *)(uintptr_t)rsp : 0ull;
                        if (!strcmp(dll, "ntdll.dll")) {
                            rip_ok = (rip > (unsigned long long)(uintptr_t)ret &&
                                      rip < (unsigned long long)(uintptr_t)ret + 0x300000ull) ? 1 : 0;
                            ret_ok = (ret_pc > (unsigned long long)(uintptr_t)ret &&
                                      ret_pc < (unsigned long long)(uintptr_t)ret + 0x300000ull) ? 1 : 0;
                            rsp_ok = sp_range && ret_ok;
                        } else {
                            uint8_t *nt = v19_find_ldr_base(gs, "ntdll.dll");
                            uint8_t *nmv = nt ? find_export_named(nt, "NtMapViewOfSection") : NULL;
                            uint32_t nt_soi = 0;
                            if (nt) {
                                uint32_t lfa = 0;
                                memcpy(&lfa, nt + 0x3C, 4);
                                memcpy(&nt_soi, nt + lfa + 0x50, 4);
                            }
                            if (nmv && rip == (unsigned long long)(uintptr_t)(nmv + 0x14u)) {
                                memcpy(&ins, (const void *)(uintptr_t)(rip - 2u), 2);
                                rip_ok = (ins == 0x050Fu && *(const uint8_t *)(uintptr_t)rip == 0xC3u) ? 1 : 0;
                            }
                            uint16_t ret_prev = 0;
                            if (nt && nt_soi && ret_pc >= (unsigned long long)(uintptr_t)nt + 2ull &&
                                ret_pc < (unsigned long long)(uintptr_t)nt + (unsigned long long)nt_soi)
                                memcpy(&ret_prev, (const void *)(uintptr_t)(ret_pc - 2u), 2);
                            ret_ok = (nt && nt_soi &&
                                      ret_pc >= (unsigned long long)(uintptr_t)nt + 2ull &&
                                      ret_pc < (unsigned long long)(uintptr_t)nt + (unsigned long long)nt_soi &&
                                      ret_prev == 0xD0FFu) ? 1 : 0;
                            rsp_ok = sp_range && ret_ok;
                        }
                        regs_ok = (rdx == ~0ull && scid == 0x28u && cs == 0x33ull && ss == 0x2bull && efl == 0x202ull) ? 1 : 0;
                    }
                    if (getenv("TT_V19_LOG_P25")) {
                        snprintf(line, sizeof line, "V19_P25 %s frame=%d cs=0x%llx ss=0x%llx rip_ok=%d rsp_ok=%d scid=0x%x efl=0x%llx\n",
                                 dll, wf ? 1 : 0, cs, ss, rip_ok, rsp_ok, scid, efl);
                        v19_log_line(logp, line);
                    }
                    if (getenv("TT_V19_LOG_P26")) {
                        snprintf(line, sizeof line, "V19_P26 %s frame=%d rip_ok=%d ins=0x%04x rsp_ok=%d ret_ok=%d regs_ok=%d scid=0x%x efl=0x%llx\n",
                                 dll, wf ? 1 : 0, rip_ok, (unsigned)ins, rsp_ok, ret_ok, regs_ok, scid, efl);
                        v19_log_line(logp, line);
                    }
                    if (getenv("TT_V19_LOG_P27") && !strcmp(dll, "kernel32.dll")) {
                        void *teb370 = *(void **)(gs + 0x370);
                        uint32_t teb33c = *(const uint32_t *)(gs + 0x33c);
                        int sdt_ok = 0;
                        if (teb370 && teb33c == 0x1f80u) {
                            void **sdt_nt = *(void ***)(teb370);
                            uintptr_t sdt_lim = *(const uintptr_t *)((const uint8_t *)teb370 + 0x10);
                            const uint8_t *sdt_arg = *(const uint8_t *const *)((const uint8_t *)teb370 + 0x18);
                            sdt_ok = (sdt_nt != NULL && sdt_lim >= 0x1D0u && sdt_arg != NULL) ? 1 : 0;
                        }
                        static const int tsigs[5] = { SIGSYS, SIGSEGV, SIGTRAP, SIGINT, SIGUSR1 };
                        static const uint8_t want_p24[24] = {
                            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20,
                            0x48, 0x89, 0x7d, 0xf8, 0x48, 0x89, 0x75, 0xf0,
                            0x48, 0x89, 0x55, 0xe8, 0x48, 0x8b, 0x7d, 0xf8
                        };
                        int sig_tramps_ok = 1, sig_abrt_ok = 0, sig_detour_ok = 0;
                        void *tr_addrs[5] = {};
                        uintptr_t rx_lo27 = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
                        uintptr_t rx_hi27 = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
                        struct { void *handler; unsigned long flags; void *restorer; uint64_t mask; } ka27;
                        for (int ti = 0; ti < 5; ti++) {
                            memset(&ka27, 0, sizeof ka27);
                            if (syscall(SYS_rt_sigaction, tsigs[ti], NULL, &ka27, (size_t)8) == 0)
                                tr_addrs[ti] = ka27.handler;
                            const uint8_t *tb = (const uint8_t *)tr_addrs[ti];
                            uintptr_t ta = (uintptr_t)tb;
                            if (!tb || (ta & 15u) != 0 || ta < rx_lo27 || ta + 24u > rx_hi27 || memcmp(tb, want_p24, 24) != 0)
                                sig_tramps_ok = 0;
                        }
                        memset(&ka27, 0, sizeof ka27);
                        if (syscall(SYS_rt_sigaction, SIGABRT, NULL, &ka27, (size_t)8) == 0 && ka27.handler) {
                            uintptr_t aa = (uintptr_t)ka27.handler;
                            if ((aa & 15u) == 0 && aa >= rx_lo27 && aa + 24u <= rx_hi27 &&
                                memcmp(ka27.handler, want_p24, 24) == 0 && ka27.handler != tr_addrs[1])
                                sig_abrt_ok = 1;
                        }
                        void *sret = dlsym(RTLD_DEFAULT, "__wine_syscall_dispatcher_return");
                        if (!sret) {
                            void *nh = v_real_dlopen ? v_real_dlopen("ntdll.so", RTLD_NOLOAD | RTLD_NOW) : NULL;
                            if (nh) { sret = dlsym(nh, "__wine_syscall_dispatcher_return"); dlclose(nh); }
                        }
                        /* Live 14-byte detour test on __tt_ntdll_sigusr1_trampoline (relocating 16B prologue). */
                        if (sig_tramps_ok && tr_addrs[4]) {
                            uint8_t *t4 = (uint8_t *)tr_addrs[4];
                            uint8_t *tramp_mem = (uint8_t *)(v_real_mmap ? v_real_mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : MAP_FAILED);
                            if (tramp_mem != MAP_FAILED) {
                                uint8_t saved16[16];
                                memcpy(saved16, t4, 16);
                                /* Relocated original: 16B prologue + FF 25 00 00 00 00 <t4+16> */
                                memcpy(tramp_mem, saved16, 16);
                                tramp_mem[16] = 0xFF; tramp_mem[17] = 0x25;
                                memset(tramp_mem + 18, 0, 4);
                                uint64_t cont = (uint64_t)(uintptr_t)(t4 + 16);
                                memcpy(tramp_mem + 22, &cont, 8);
                                /* Detour stub at tramp_mem+64: inc qword [rip+...]; jmp tramp_mem (preserves rdi,rsi,rdx!) */
                                volatile uint64_t *hit_slot = (volatile uint64_t *)(tramp_mem + 128);
                                *hit_slot = 0;
                                uint8_t *det = tramp_mem + 64;
                                /* 48 ff 05 <disp32 to +128>: incq 57(%rip) -> offset 128 - (64 + 7) = 57 = 0x39 */
                                det[0] = 0x48; det[1] = 0xFF; det[2] = 0x05;
                                int32_t d_off = 57;
                                memcpy(det + 3, &d_off, 4);
                                /* e9 <disp32 to +0>: jmp tramp_mem -> 0 - (64 + 7 + 5) = -76 */
                                det[7] = 0xE9;
                                int32_t j_off = -76;
                                memcpy(det + 8, &j_off, 4);
                                uintptr_t pg = (uintptr_t)t4 & ~(uintptr_t)0xFFF;
                                uintptr_t pge = ((uintptr_t)t4 + 16 + 0xFFF) & ~(uintptr_t)0xFFF;
                                if (v_real_mprotect && v_real_mprotect((void *)pg, pge - pg, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
                                    uint8_t patch[14] = { 0xFF, 0x25, 0, 0, 0, 0 };
                                    uint64_t dst = (uint64_t)(uintptr_t)det;
                                    memcpy(patch + 6, &dst, 8);
                                    memcpy(t4, patch, 14);
                                    siginfo_t dsi; memset(&dsi, 0, sizeof dsi);
                                    ucontext_t duc; memset(&duc, 0, sizeof duc);
                                    ((void (*)(int, siginfo_t *, void *))tr_addrs[4])(SIGUSR1, &dsi, &duc);
                                    memcpy(t4, saved16, 16);
                                    v_real_mprotect((void *)pg, pge - pg, PROT_READ | PROT_EXEC);
                                    if (*hit_slot == 1) sig_detour_ok = 1;
                                }
                                if (v_real_munmap) v_real_munmap(tramp_mem, 4096);
                            }
                        }
                        snprintf(line, sizeof line, "V19_P27 %s teb370_ok=%d ret_call_ok=%d sret_ok=%d sig_tramps_ok=%d sig_abrt_ok=%d sig_detour_ok=%d\n",
                                 dll, sdt_ok, ret_ok, sret ? 1 : 0, sig_tramps_ok, sig_abrt_ok, sig_detour_ok);
                        v19_log_line(logp, line);
                    }
                    if (getenv("TT_V19_LOG_P28") && (!strcmp(dll, "kernel32.dll") || !strcmp(dll, "kernelbase.dll"))) {
                        uintptr_t live_sp = (uintptr_t)&line;
                        uintptr_t wf_addr = (uintptr_t)wf;
                        unsigned long long sbase = *(const unsigned long long *)(gs + 0x08);
                        unsigned long long slim  = *(const unsigned long long *)(gs + 0x10);
                        int sp_pivot_ok = (wf_addr && live_sp < wf_addr && (wf_addr - live_sp) < 0x40000u &&
                                           !(live_sp >= slim && live_sp < sbase) && rsp_ok) ? 1 : 0;
                        void *teb370 = *(void **)(gs + 0x370);
                        int sdt_in_ntso = 0;
                        if (teb370) {
                            void **st0 = *(void ***)teb370;
                            const uint8_t *at0 = *(const uint8_t *const *)((const uint8_t *)teb370 + 0x18);
                            void *fn0 = st0 ? st0[0] : NULL;
                            const void *ptrs[4] = { teb370, (const void *)st0, (const void *)at0, fn0 };
                            int all_in = 1;
                            for (int pi = 0; pi < 4; pi++) {
                                Dl_info di;
                                memset(&di, 0, sizeof di);
                                if (!ptrs[pi] || dladdr(ptrs[pi], &di) == 0 || !di.dli_fname || !strstr(di.dli_fname, "ntdll.so"))
                                    all_in = 0;
                            }
                            sdt_in_ntso = all_in;
                        }
                        int sig8_ok = 0;
                        if (!strcmp(dll, "kernel32.dll")) {
                            static const uint8_t want_p24[24] = {
                                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20,
                                0x48, 0x89, 0x7d, 0xf8, 0x48, 0x89, 0x75, 0xf0,
                                0x48, 0x89, 0x55, 0xe8, 0x48, 0x8b, 0x7d, 0xf8
                            };
                            struct { void *handler; unsigned long flags; void *restorer; uint64_t mask; } ka;
                            const int sigs[8] = { SIGSYS, SIGSEGV, SIGTRAP, SIGINT, SIGUSR1, SIGQUIT, SIGFPE, SIGABRT };
                            void *h[8] = {};
                            int ok8 = 1;
                            uintptr_t rx_lo = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
                            uintptr_t rx_hi = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
                            for (int si = 0; si < 8; si++) {
                                memset(&ka, 0, sizeof ka);
                                if (syscall(SYS_rt_sigaction, sigs[si], NULL, &ka, (size_t)8) != 0) { ok8 = 0; break; }
                                h[si] = ka.handler;
                                uintptr_t ha = (uintptr_t)h[si];
                                if (!ha || (ha & 15u) != 0 || ha < rx_lo || ha + 24u > rx_hi || memcmp(h[si], want_p24, 24) != 0)
                                    ok8 = 0;
                                for (int pj = 0; pj < si; pj++) if (h[pj] == h[si]) ok8 = 0;
                            }
                            memset(&ka, 0, sizeof ka);
                            if (syscall(SYS_rt_sigaction, SIGILL, NULL, &ka, (size_t)8) != 0 || ka.handler != h[1]) ok8 = 0;
                            memset(&ka, 0, sizeof ka);
                            if (syscall(SYS_rt_sigaction, SIGBUS, NULL, &ka, (size_t)8) != 0 || ka.handler != h[1]) ok8 = 0;
                            sig8_ok = ok8;
                        } else {
                            sig8_ok = 1;
                        }
                        int ver_in_img = 0;
                        uint8_t *nt = v19_find_ldr_base(gs, "ntdll.dll");
                        if (nt) {
                            uint32_t lfa = 0, nt_soi = 0;
                            memcpy(&lfa, nt + 0x3C, 4);
                            memcpy(&nt_soi, nt + lfa + 0x50, 4);
                            uint8_t *pv = find_export_named(nt, "wine_get_version");
                            uint8_t *pb = find_export_named(nt, "wine_get_build_id");
                            if (pv && pb && pv[0] == 0x48 && pv[1] == 0x8D && pv[2] == 0x05 && pv[7] == 0xC3 &&
                                pb[0] == 0x48 && pb[1] == 0x8D && pb[2] == 0x05 && pb[7] == 0xC3) {
                                const char *vs = ((const char *(*)(void))pv)();
                                const char *bs = ((const char *(*)(void))pb)();
                                if (vs && bs && !strcmp(vs, "11.0") && !strcmp(bs, "wine-11.0") &&
                                    (uintptr_t)vs >= (uintptr_t)nt && (uintptr_t)vs < (uintptr_t)nt + nt_soi &&
                                    (uintptr_t)bs >= (uintptr_t)nt && (uintptr_t)bs < (uintptr_t)nt + nt_soi)
                                    ver_in_img = 1;
                            }
                        }
                        snprintf(line, sizeof line, "V19_P28 %s sp_pivot_ok=%d sdt_in_ntso=%d sig8_ok=%d ver_in_img=%d\n",
                                 dll, sp_pivot_ok, sdt_in_ntso, sig8_ok, ver_in_img);
                        v19_log_line(logp, line);
                    }
                    if (getenv("TT_V19_LOG_P29")) {
                        uintptr_t live_sp = (uintptr_t)&line;
                        uintptr_t wf_addr = (uintptr_t)wf;
                        int on_init_stk = 0;
                        pthread_attr_t pa;
                        if (pthread_getattr_np(pthread_self(), &pa) == 0) {
                            void *slo = NULL; size_t ssz = 0;
                            if (pthread_attr_getstack(&pa, &slo, &ssz) == 0 && slo && ssz)
                                on_init_stk = (live_sp >= (uintptr_t)slo && live_sp < (uintptr_t)slo + ssz) ? 1 : 0;
                            pthread_attr_destroy(&pa);
                        }
                        int on_sys_stk  = (wf_addr && live_sp < wf_addr && (wf_addr - live_sp) < 0x40000u && !on_init_stk) ? 1 : 0;
                        int frame_seeded = (wf && rip != 0ull && scid == 0x28u) ? 1 : 0;
                        int sdt_dlsym_ok = 0, ucall14_ok = 0, no_prot_none = 1;
                        void *nh = v_real_dlopen ? v_real_dlopen("ntdll.so", RTLD_NOLOAD | RTLD_NOW) : NULL;
                        void *teb370 = *(void **)(gs + 0x370);
                        if (nh && teb370) {
                            void *const *st0 = *(void *const **)teb370;
                            uintptr_t lim0 = *(const uintptr_t *)((const uint8_t *)teb370 + 0x10);
                            if (st0 && lim0 > 0x50u) {
                                void *d_mv = dlsym(nh, "NtMapViewOfSection");
                                void *d_cl = dlsym(nh, "NtClose");
                                void *d_av = dlsym(nh, "NtAllocateVirtualMemory");
                                void *d_pv = dlsym(nh, "NtProtectVirtualMemory");
                                void *d_sb = dlsym(nh, "NtSerializeBoot");
                                if (d_mv && d_mv == st0[0x28] && d_cl && d_cl == st0[0x0f] &&
                                    d_av && d_av == st0[0x18] && d_pv && d_pv == st0[0x50] && d_sb) {
                                    unsigned int cl_st = ((unsigned int (*)(void *))d_cl)((void *)(uintptr_t)0xdead0u);
                                    unsigned int sb_st = ((unsigned int (*)(void))d_sb)();
                                    if (cl_st == 0xC0000008u && sb_st == 0xC0000061u)
                                        sdt_dlsym_ok = 1;
                                }
                            }
                            void *const *uf = (void *const *)dlsym(nh, "__wine_unix_call_funcs");
                            if (uf) {
                                int ok14 = 1;
                                for (int ui = 0; ui < 14; ui++) {
                                    if (!uf[ui]) ok14 = 0;
                                    for (int uj = 0; uj < ui; uj++) if (uf[uj] == uf[ui]) ok14 = 0;
                                }
                                ucall14_ok = ok14;
                            }
                        }
                        if (nh) dlclose(nh);
                        FILE *mf = fopen("/proc/self/maps", "r");
                        if (mf) {
                            char ml[512];
                            int prev_ntso = 0;
                            while (fgets(ml, sizeof ml, mf)) {
                                unsigned long long a = 0, b = 0;
                                char perms[8] = "";
                                if (sscanf(ml, "%llx-%llx %7s", &a, &b, perms) == 3) {
                                    int is_ntso = strstr(ml, "/ntdll.so") != NULL;
                                    if ((is_ntso || prev_ntso) && !strcmp(perms, "---p") && (b - a) >= 0x100000ull)
                                        no_prot_none = 0;
                                    prev_ntso = is_ntso;
                                }
                            }
                            fclose(mf);
                        }
                        snprintf(line, sizeof line, "V19_P29 %s on_init_stk=%d on_sys_stk=%d frame_seeded=%d rip_ok=%d rsp_ok=%d sdt_dlsym_ok=%d ucall14_ok=%d no_prot_none=%d\n",
                                 dll, on_init_stk, on_sys_stk, frame_seeded, rip_ok, rsp_ok, sdt_dlsym_ok, ucall14_ok, no_prot_none);
                        v19_log_line(logp, line);
                    }
                    if (getenv("TT_V19_LOG_P30") && (!strcmp(dll, "kernel32.dll") || !strcmp(dll, "kernelbase.dll"))) {
                        uintptr_t live_sp = (uintptr_t)&line;
                        uintptr_t wf_addr = (uintptr_t)wf;
                        uint32_t frame_sz = *(const uint32_t *)(gs + 0x328);
                        uint64_t teb_pt = *(const uint64_t *)(gs + 0x3A0);
                        uintptr_t kstack = *(const uintptr_t *)(gs + 0x3A8);
                        unsigned long long sbase = *(const unsigned long long *)(gs + 0x08);
                        unsigned long long slim  = *(const unsigned long long *)(gs + 0x10);
                        int teb_64k_ok = (gs == 0x7FFC0000ul && (gs & 0xFFFFul) == 0) ? 1 : 0;
                        int teb328_ok  = (frame_sz >= 0x300u && (frame_sz & 63u) == 0) ? 1 : 0;
                        int teb3a0_ok  = (teb_pt == (uint64_t)pthread_self()) ? 1 : 0;
                        int teb3a8_ok  = (kstack != 0 && wf_addr > kstack && live_sp >= kstack && live_sp <= wf_addr) ? 1 : 0;
                        int win_stk_ok = (slim && sbase > slim && sbase < 0x700000000000ull &&
                                          rsp >= slim && rsp + 8ull <= sbase && (rsp & 0xFu) == 8u &&
                                          !(live_sp >= slim && live_sp < sbase)) ? 1 : 0;
                        int sdt1_empty_ok = 0, arg_mul8_ok = 0, kued_wine_ok = 0;
                        uint8_t *teb370 = *(uint8_t **)(gs + 0x370);
                        if (teb370) {
                            void *st1 = *(void **)(teb370 + 0x20);
                            uintptr_t lim1 = *(const uintptr_t *)(teb370 + 0x30);
                            void *at1 = *(void **)(teb370 + 0x38);
                            sdt1_empty_ok = (!st1 && lim1 == 0 && !at1) ? 1 : 0;
                            uintptr_t lim0 = *(const uintptr_t *)(teb370 + 0x10);
                            const uint8_t *at0 = *(const uint8_t *const *)(teb370 + 0x18);
                            if (at0 && lim0 > 0x28u && at0[0x0f] == 8u && at0[0x18] == 48u && at0[0x28] == 80u) {
                                arg_mul8_ok = 1;
                                void *nh = v_real_dlopen ? v_real_dlopen("ntdll.so", RTLD_NOLOAD | RTLD_NOW) : NULL;
                                if (nh) {
                                    unsigned int (*add_sdt)(void *, void *, unsigned int, void *, unsigned int) =
                                        (unsigned int (*)(void *, void *, unsigned int, void *, unsigned int))dlsym(nh, "KeAddSystemServiceTable");
                                    if (!add_sdt || add_sdt(*(void **)teb370, NULL, 1u, NULL, 2u) != 0u)
                                        arg_mul8_ok = 0;
                                    dlclose(nh);
                                }
                            }
                        }
                        uint8_t *nt = v19_find_ldr_base(gs, "ntdll.dll");
                        uint8_t *kued = nt ? find_export_named(nt, "KiUserExceptionDispatcher") : NULL;
                        if (kued) {
                            static const uint8_t want_wine_mid[] = {
                                0x48, 0x85, 0xC0, 0x74, 0x0D,
                                0x48, 0x8D, 0x8C, 0x24, 0xF0, 0x04, 0x00, 0x00,
                                0x48, 0x89, 0xE2, 0xFF, 0xD0,
                                0x48, 0x8D, 0x8C, 0x24, 0xF0, 0x04, 0x00, 0x00,
                                0x48, 0x89, 0xE2,
                            };
                            if (kued[0] == 0xFC && kued[1] == 0x48 && kued[2] == 0x8B && kued[3] == 0x05 &&
                                memcmp(kued + 8, want_wine_mid, sizeof want_wine_mid) == 0 &&
                                kued[0x25] == 0xE8 && kued[0x2A] == 0xCC)
                                kued_wine_ok = 1;
                        }
                        snprintf(line, sizeof line, "V19_P30 %s teb_64k_ok=%d teb328_ok=%d teb3a0_ok=%d teb3a8_ok=%d win_stk_ok=%d sdt1_empty_ok=%d arg_mul8_ok=%d kued_wine_ok=%d\n",
                                 dll, teb_64k_ok, teb328_ok, teb3a0_ok, teb3a8_ok, win_stk_ok, sdt1_empty_ok, arg_mul8_ok, kued_wine_ok);
                        v19_log_line(logp, line);
                    }
                    if (getenv("TT_V19_LOG_P31") && (!strcmp(dll, "kernel32.dll") || !strcmp(dll, "kernelbase.dll"))) {
                        uint16_t fcw = 0;
                        uint32_t mxcsr = 0, mxmask = 0;
                        if (wf) {
                            memcpy(&fcw, wf + 0xc0, 2);
                            memcpy(&mxcsr, wf + 0xd8, 4);
                            memcpy(&mxmask, wf + 0xdc, 4);
                        }
                        int got_sa_hit = 0, got_sm_hit = 0, got_mm_hit = 0, mm_not_titania = 0;
                        extern volatile int v19_p31_sa_hits;
                        extern volatile int v19_p31_sm_hits;
                        int mm_nt = __atomic_load_n(&v19_p31_mm_not_titania, __ATOMIC_ACQUIRE);
                        got_sa_hit = (__atomic_load_n(&v19_p31_sa_hits, __ATOMIC_ACQUIRE) > 0) ? 1 : 0;
                        got_sm_hit = (__atomic_load_n(&v19_p31_sm_hits, __ATOMIC_ACQUIRE) > 0) ? 1 : 0;
                        got_mm_hit = (mm_nt && __atomic_load_n(&v19_got_munmap, __ATOMIC_ACQUIRE) != NULL) ? 1 : 0;
                        mm_not_titania = mm_nt;
                        snprintf(line, sizeof line, "V19_P31 %s fcw=0x%x mxcsr=0x%x mxmask=0x%x got_sa_hit=%d got_sm_hit=%d got_mm_hit=%d mm_not_titania=%d\n",
                                 dll, (unsigned)fcw, (unsigned)mxcsr, (unsigned)mxmask, got_sa_hit, got_sm_hit, got_mm_hit, mm_not_titania);
                        v19_log_line(logp, line);
                    }
                    if ((getenv("TT_V19_LOG_P32") || getenv("TT_V19_LOG_P33")) && (!strcmp(dll, "kernel32.dll") || !strcmp(dll, "kernelbase.dll"))) {
                        uintptr_t rx_lo32 = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
                        uintptr_t rx_hi32 = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
                        void *sc_sym32 = __atomic_load_n(&v19_ntso_scall, __ATOMIC_ACQUIRE);
                        int ntso_frames = 0, host_frames = 0, disp_ok = 0;
                        uintptr_t wf_addr = (uintptr_t)wf;
                        uintptr_t kstack = *(const uintptr_t *)(gs + 0x3A8);
                        uintptr_t *fp = (uintptr_t *)__builtin_frame_address(0);
                        for (int depth = 0; depth < 12 && fp && (uintptr_t)fp >= kstack && (uintptr_t)fp + 16u <= wf_addr; depth++) {
                            uintptr_t next_fp = fp[0];
                            uintptr_t rpc = fp[1];
                            if (rpc >= rx_lo32 && rpc < rx_hi32) {
                                ntso_frames++;
                                if (sc_sym32 && rpc > (uintptr_t)sc_sym32 && rpc < (uintptr_t)sc_sym32 + 0x200u)
                                    disp_ok = 1;
                            } else if (v19_addr_in_host_exe((const void *)rpc)) {
                                host_frames++;
                            }
                            if (!next_fp || next_fp <= (uintptr_t)fp) break;
                            fp = (uintptr_t *)next_fp;
                        }
                        int win_unwind_ok = 0;
                        uint8_t *nt = v19_find_ldr_base(gs, "ntdll.dll");
                        if (wf && nt && rip_ok && rsp_ok) {
                            unsigned long long sbase = *(const unsigned long long *)(gs + 0x08);
                            uint8_t *ldr_init = find_export_named(nt, "LdrInitializeThunk");
                            uint32_t lfa = 0, pdata_rva = 0, pdata_sz = 0;
                            memcpy(&lfa, nt + 0x3C, 4);
                            /* DIR_EXCEPTION = index 3 -> OptionalHeader + 0x70 + 3*8 = 0x88 + 0x18 = 0xA0 */
                            memcpy(&pdata_rva, nt + lfa + 0xA0, 4);
                            memcpy(&pdata_sz,  nt + lfa + 0xA4, 4);
                            if (ldr_init && pdata_rva && pdata_sz >= 12u) {
                                uintptr_t cur_sp = (uintptr_t)rsp;
                                uintptr_t r1 = *(const uintptr_t *)cur_sp;
                                cur_sp += 8u;
                                /* Unwind frame 1 (NT_BODY_MAPVIEW_OFF) via .pdata UNWIND_INFO */
                                uint32_t r1_rva = (uint32_t)(r1 - (uintptr_t)nt);
                                const uint32_t *rf1 = NULL;
                                for (uint32_t offp = 0; offp + 12u <= pdata_sz; offp += 12u) {
                                    const uint32_t *e = (const uint32_t *)(nt + pdata_rva + offp);
                                    if (r1_rva >= e[0] && r1_rva < e[1]) { rf1 = e; break; }
                                }
                                if (rf1 && rf1[2]) {
                                    const uint8_t *ui = nt + rf1[2];
                                    uint8_t ncodes = ui[2];
                                    size_t sp_add = 0;
                                    for (uint8_t ci = 0; ci < ncodes; ci++) {
                                        uint8_t op = ui[4 + 2 * ci + 1] & 0xFu;
                                        uint8_t info = ui[4 + 2 * ci + 1] >> 4;
                                        if (op == 2) sp_add += (size_t)(info + 1u) * 8u;
                                        else if (op == 0) sp_add += 8u;
                                    }
                                    cur_sp += sp_add;
                                    uintptr_t r2 = (cur_sp + 8u <= sbase) ? *(const uintptr_t *)cur_sp : 0u;
                                    cur_sp += 8u;
                                    if (r2 == (uintptr_t)(ldr_init + 0x18u)) {
                                        /* Unwind frame 2 (LdrInitializeThunk) via .pdata -> must terminate at 0 */
                                        uint32_t r2_rva = (uint32_t)(r2 - (uintptr_t)nt);
                                        const uint32_t *rf2 = NULL;
                                        for (uint32_t offp = 0; offp + 12u <= pdata_sz; offp += 12u) {
                                            const uint32_t *e = (const uint32_t *)(nt + pdata_rva + offp);
                                            if (r2_rva >= e[0] && r2_rva < e[1]) { rf2 = e; break; }
                                        }
                                        if (rf2 && rf2[2]) {
                                            const uint8_t *ui2 = nt + rf2[2];
                                            uint8_t ncodes2 = ui2[2];
                                            size_t sp_add2 = 0;
                                            for (uint8_t ci = 0; ci < ncodes2; ci++) {
                                                uint8_t op = ui2[4 + 2 * ci + 1] & 0xFu;
                                                uint8_t info = ui2[4 + 2 * ci + 1] >> 4;
                                                if (op == 2) sp_add2 += (size_t)(info + 1u) * 8u;
                                                else if (op == 0) sp_add2 += 8u;
                                            }
                                            cur_sp += sp_add2;
                                            uintptr_t r3 = (cur_sp + 8u <= sbase) ? *(const uintptr_t *)cur_sp : 1u;
                                            int no_host_ptr = 1;
                                            for (uintptr_t spq = (uintptr_t)rsp; spq + 8u <= sbase && spq < (uintptr_t)rsp + 0x200u; spq += 8u) {
                                                uint64_t qv = *(const uint64_t *)spq;
                                                if (qv >= 0x700000000000ULL || v19_addr_in_host_exe((const void *)(uintptr_t)qv))
                                                    no_host_ptr = 0;
                                            }
                                            if (r3 == 0u && no_host_ptr) win_unwind_ok = 1;
                                        }
                                    }
                                }
                            }
                        }
                        uint8_t teb340_32 = *(const uint8_t *)(gs + 0x340);
                        uint32_t rflags_32 = wf ? *(const uint32_t *)(wf + 0xb4) : 1u;
                        snprintf(line, sizeof line, "V19_P32_MAPVIEW %s ntso_frames=%d host_frames=%d disp_ok=%d win_unwind_ok=%d teb340=%u rflags=%u\n",
                                 dll, ntso_frames, host_frames, disp_ok, win_unwind_ok, (unsigned)teb340_32, (unsigned)rflags_32);
                        v19_log_line(logp, line);
                        if (getenv("TT_V19_LOG_P33")) {
                            uint64_t wf_rbx = wf ? *(const uint64_t *)(wf + 0x08) : 0xDEADull;
                            int no_host_ptr33 = 1;
                            int epilog_ok33 = 0;
                            if (wf && rsp_ok) {
                                unsigned long long sb33 = *(const unsigned long long *)(gs + 0x08);
                                for (uintptr_t spq = (uintptr_t)rsp; spq + 8u <= sb33 && spq < (uintptr_t)rsp + 0x200u; spq += 8u) {
                                    uint64_t qv = *(const uint64_t *)spq;
                                    if (qv >= 0x700000000000ULL || v19_addr_in_host_exe((const void *)(uintptr_t)qv))
                                        no_host_ptr33 = 0;
                                }
                                const uint8_t *ep33 = *(const uint8_t *const *)(uintptr_t)rsp;
                                if (ep33 && ep33[0] == 0x48 && ep33[1] == 0x83 && ep33[2] == 0xC4 && ep33[3] == 0x58 &&
                                    ep33[4] == 0xFF && ep33[5] == 0x25)
                                    epilog_ok33 = 1;
                            } else {
                                no_host_ptr33 = 0;
                            }
                            snprintf(line, sizeof line, "V19_P33_FRAME %s rbx=0x%llx no_host_ptr=%d win_unwind_ok=%d epilog_ok=%d\n",
                                     dll, (unsigned long long)wf_rbx, no_host_ptr33, win_unwind_ok, epilog_ok33);
                            v19_log_line(logp, line);
                        }
                        if (getenv("TT_V19_P32_SYNTH_PATCH") && !strcmp(dll, "kernelbase.dll")) {
                            /* Apply safe forwarding/cold synthetic patches to verify eos-diag(post-hooks) detects all 4 diffs. */
                            void *nh32 = v_real_dlopen ? v_real_dlopen("ntdll.so", RTLD_NOLOAD | RTLD_NOW) : NULL;
                            if (nh32) {
                                uint8_t *cold = (uint8_t *)dlsym(nh32, "ntdll_get_build_dir");
                                if (cold) {
                                    uintptr_t pg = (uintptr_t)cold & ~(uintptr_t)0xFFF;
                                    if (v_real_mprotect && v_real_mprotect((void *)pg, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
                                        cold[0] ^= 0x01u;
                                        v_real_mprotect((void *)pg, 4096, PROT_READ | PROT_EXEC);
                                    }
                                }
                                dlclose(nh32);
                            }
                            uint8_t *tramp = (uint8_t *)(v_real_mmap ? v_real_mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : MAP_FAILED);
                            if (tramp != MAP_FAILED) {
                                /* Trampoline 0 (+0): forward 0x7FFE1000 to original __wine_syscall_dispatcher */
                                void *orig_kd = *(void *const *)(uintptr_t)0x7FFE1000ULL;
                                if (orig_kd) {
                                    tramp[0] = 0xFF; tramp[1] = 0x25; memset(tramp + 2, 0, 4);
                                    memcpy(tramp + 6, &orig_kd, 8);
                                    *(void **)(uintptr_t)0x7FFE1000ULL = (void *)tramp;
                                }
                                /* Trampoline 1 (+32): forward SDT[0] slot 0 to original stub */
                                void *teb370 = *(void **)(gs + 0x370);
                                if (teb370) {
                                    void **st0 = *(void ***)teb370;
                                    if (st0 && st0[0]) {
                                        uintptr_t spg = (uintptr_t)st0 & ~(uintptr_t)0xFFF;
                                        if (v_real_mprotect && v_real_mprotect((void *)spg, 4096, PROT_READ | PROT_WRITE) == 0) {
                                            tramp[32] = 0xFF; tramp[33] = 0x25; memset(tramp + 34, 0, 4);
                                            memcpy(tramp + 38, &st0[0], 8);
                                            st0[0] = (void *)(tramp + 32);
                                            v_real_mprotect((void *)spg, 4096, PROT_READ);
                                        }
                                    }
                                }
                                /* Trampoline 2 (+64): forward SIGSEGV handler to original trampoline */
                                struct { void *handler; unsigned long flags; void *restorer; uint64_t mask; } kas = {};
                                if (syscall(SYS_rt_sigaction, SIGSEGV, NULL, &kas, (size_t)8) == 0 && kas.handler) {
                                    tramp[64] = 0xFF; tramp[65] = 0x25; memset(tramp + 66, 0, 4);
                                    memcpy(tramp + 70, &kas.handler, 8);
                                    kas.handler = (void *)(tramp + 64);
                                    syscall(SYS_rt_sigaction, SIGSEGV, &kas, NULL, (size_t)8);
                                }
                            }
                        }
                    }
                }
                if (hdr_ok && orig && p3 && pidfile && gs_ok && p5_gate && p6_gate && p10_gate) {
                    if (!strcmp(dll, "ntdll.dll")) __atomic_store_n(&v19_ntdll_hdr, 1, __ATOMIC_RELEASE);
                    else if (!strcmp(dll, "kernel32.dll")) __atomic_store_n(&v19_k32_hdr, 1, __ATOMIC_RELEASE);
                }
                const char *target = getenv("TT_V19_TARGET");
                if (target && orig && p3 && pidfile && gs_ok && p5_gate && p6_gate && p10_gate) {
                    if (!strcmp(target, "proton") && hdr_ok) {
                        /* Real GE-Proton EAC v1.9.0 trigger order: patch ntdll inside kernel32.dll header mmap,
                         * then patch kernel32!GetProcAddress inside kernelbase.dll header mmap. */
                        if (!strcmp(dll, "kernel32.dll") && __atomic_load_n(&v19_ntdll_hdr, __ATOMIC_ACQUIRE)) {
                            uint8_t *nt = v19_find_ldr_base(gs, "ntdll.dll");
                            uint8_t *ny = nt ? find_export_named(nt, "NtYieldExecution") : NULL;
                            if (ny && v19_patch_nt_stub(ny, (void *)&hook_nt_yield)) {
                                snprintf(line, sizeof line, "V19_HOOKED ntdll_on_k32 rva=0x%x\n", (unsigned)(ny - nt));
                                v19_log_line(logp, line);
                            }
                        } else if (!strcmp(dll, "kernelbase.dll") &&
                                   __atomic_load_n(&v19_ntdll_hdr, __ATOMIC_ACQUIRE) &&
                                   __atomic_load_n(&v19_k32_hdr, __ATOMIC_ACQUIRE)) {
                            uint8_t *k32 = v19_find_ldr_base(gs, "kernel32.dll");
                            uint8_t *gpa = k32 ? find_export_named(k32, "GetProcAddress") : NULL;
                            if (gpa && install_detour(gpa, (void *)&hook_gpa, (void **)&orig_gpa_tail)) {
                                snprintf(line, sizeof line, "V19_HOOKED kernel32_on_kb rva=0x%x\n", (unsigned)(gpa - k32));
                                v19_log_line(logp, line);
                            }
                        }
                    } else if (off == 0x1000 && fixed && rw_ok) {
                        const char *want_sym = NULL;
                        void *dst_fn = NULL;
                        void **tail_out = NULL;
                        if (!strcmp(target, "kernel32") && !strcmp(dll, "kernel32.dll")) {
                            want_sym = "GetProcAddress";
                            dst_fn = (void *)&hook_gpa;
                            tail_out = (void **)&orig_gpa_tail;
                        } else if (!strcmp(target, "kernelbase") && !strcmp(dll, "kernelbase.dll")) {
                            want_sym = "GetProcAddressForCaller";
                            dst_fn = (void *)&hook_gpafc;
                            tail_out = (void **)&orig_gpafc_tail;
                        }
                        if (want_sym) {
                            uint32_t fn_rva = v19_find_export_rva_fd(fd, want_sym);
                            if (fn_rva >= 0x1000 && (size_t)(fn_rva - 0x1000) + 24 <= len) {
                                uint8_t *fn = (uint8_t *)ret + (fn_rva - 0x1000);
                                if (install_detour(fn, dst_fn, tail_out)) {
                                    snprintf(line, sizeof line, "V19_HOOKED %s rva=0x%x\n", target, fn_rva);
                                    v19_log_line(logp, line);
                                }
                            }
                        }
                    }
                }
            }
        } else {
            int p3 = __atomic_load_n(&v19_prctl3, __ATOMIC_ACQUIRE);
            int armed = __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE);
            int fixed = (flags & (MAP_PRIVATE | MAP_FIXED)) == (MAP_PRIVATE | MAP_FIXED);
            int orig = syscall(SYS_gettid) == getpid();
            uintptr_t rx_lo = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
            uintptr_t rx_hi = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
            int caller_ntso = (rx_lo && retaddr >= rx_lo && retaddr < rx_hi) ? 1 : 0;
            int is_exe = ((size_t)rl >= 4 && strncasecmp(linkbuf + (size_t)rl - 4, ".exe", 4) == 0);
            int is_dll = ((size_t)rl >= 4 && strncasecmp(linkbuf + (size_t)rl - 4, ".dll", 4) == 0);
            int is_img = ((size_t)rl >= 4 && (strncasecmp(linkbuf + (size_t)rl - 4, ".img", 4) == 0 ||
                                              strncasecmp(linkbuf + (size_t)rl - 4, ".new", 4) == 0));
            int is_reg_gen = ((size_t)rl >= 13 && !strcmp(linkbuf + (size_t)rl - 13, "/registry.gen"));
            if (getenv("TT_V19_P34_WP_READ") && is_exe && armed && fixed && orig && !p3 && off == 0) {
                uintptr_t f1 = 0;
                void **fp = (void **)__builtin_frame_address(0);
                if (fp && fp[0]) f1 = (uintptr_t)((void **)fp[0])[1];
                int f1_ntso = (rx_lo && f1 >= rx_lo && f1 < rx_hi) ? 1 : 0;
                char eline[128];
                snprintf(eline, sizeof eline, "V19_P34_EXE f0_ntso=%d f1_ntso=%d\n", caller_ntso, f1_ntso);
                v19_log_line(logp, eline);
            }
            if (getenv("TT_V19_P38_WP_READ") && is_exe && armed && fixed && orig && !p3 && off == 0) {
                unsigned long gs38 = 0;
                int ldr_ok = 0, txt_ok = 0, dat_ok = 0;
                uintptr_t so_b38 = __atomic_load_n(&v19_ntso_base, __ATOMIC_ACQUIRE);
                uint32_t elf38 = so_b38 ? *(const volatile uint32_t *)so_b38 : 0u;
                void *sc38 = __atomic_load_n(&v19_ntso_scall, __ATOMIC_ACQUIRE);
                if (sc38) { volatile uint32_t v = *(const volatile uint32_t *)sc38; (void)v; txt_ok = 1; }
                if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs38) == 0 && gs38) {
                    uint8_t *peb38 = *(uint8_t **)(gs38 + 0x60);
                    if (peb38 && *(const volatile uintptr_t *)(peb38 + 0x18)) ldr_ok = 1;
                    void *sdt38 = *(void **)(gs38 + 0x370);
                    if (sdt38) { volatile uintptr_t v = *(const volatile uintptr_t *)sdt38; (void)v; dat_ok = 1; }
                }
                char eline[192];
                snprintf(eline, sizeof eline, "V19_P38_WP_EXE peb_ldr_ok=%d elf=0x%x so_txt_ok=%d so_data_ok=%d\n",
                         ldr_ok, (unsigned)elf38, txt_ok, dat_ok);
                v19_log_line(logp, eline);
            }
            if (is_reg_gen && !armed) {
                char line[640];
                snprintf(line, sizeof line, "V19_REG_GEN_BEFORE_NTSO path=%s off=0x%lx len=0x%lx\n",
                         linkbuf, (unsigned long)off, (unsigned long)len);
                v19_log_line(logp, line);
            } else if (getenv("TT_V19_LOG_P29") && is_dll && armed && fixed && orig && p3 && off == 0) {
                static const char *const gui_dlls[3] = { "/win32u.dll", "/user32.dll", "/gdi32.dll" };
                const char *gdll = NULL;
                for (int gi = 0; gi < 3; gi++) {
                    size_t gl = strlen(gui_dlls[gi]);
                    if ((size_t)rl >= gl && strncasecmp(linkbuf + (size_t)rl - gl, gui_dlls[gi], gl) == 0) {
                        gdll = gui_dlls[gi] + 1;
                        break;
                    }
                }
                unsigned long gs = 0;
                if (gdll && syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) == 0 && gs) {
                    char gline[256];
                    uintptr_t live_sp = (uintptr_t)&gline;
                    uint8_t *wf = *(uint8_t **)(gs + 0x378);
                    uintptr_t wf_addr = (uintptr_t)wf;
                    unsigned long long rip = 0;
                    unsigned int scid = 0;
                    if (wf) {
                        memcpy(&rip, wf + 0x70, 8);
                        memcpy(&scid, wf + 0xb0, 4);
                    }
                    int on_init_stk = 0;
                    pthread_attr_t pa;
                    if (pthread_getattr_np(pthread_self(), &pa) == 0) {
                        void *slo = NULL; size_t ssz = 0;
                        if (pthread_attr_getstack(&pa, &slo, &ssz) == 0 && slo && ssz)
                            on_init_stk = (live_sp >= (uintptr_t)slo && live_sp < (uintptr_t)slo + ssz) ? 1 : 0;
                        pthread_attr_destroy(&pa);
                    }
                    int on_sys_stk  = (wf_addr && live_sp < wf_addr && (wf_addr - live_sp) < 0x40000u && !on_init_stk) ? 1 : 0;
                    int frame_seeded = (wf && rip != 0ull && scid == 0x28u) ? 1 : 0;
                    snprintf(gline, sizeof gline, "V19_P29_GUI %s on_init_stk=%d on_sys_stk=%d frame_seeded=%d\n",
                             gdll, on_init_stk, on_sys_stk, frame_seeded);
                    v19_log_line(logp, gline);
                }
            } else if (is_exe && armed && fixed && orig && !p3 && caller_ntso && prot == (PROT_READ | PROT_WRITE)) {
                uintptr_t res_addr = __atomic_load_n(&v19_res_addr, __ATOMIC_ACQUIRE);
                size_t res_len = __atomic_load_n(&v19_res_len, __ATOMIC_ACQUIRE);
                int res_ok = 0;
                if (res_addr && __atomic_load_n(&v19_res_orig, __ATOMIC_ACQUIRE) &&
                    !__atomic_load_n(&v19_res_p3, __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&v19_res_noreplace, __ATOMIC_ACQUIRE)) {
                    if (off == 0 && (uintptr_t)ret == res_addr && len >= 0x1000) {
                        uint32_t pe_off = *(const uint32_t *)((const uint8_t *)ret + 0x3c);
                        if (pe_off + 0x54u <= len) {
                            uint32_t soi = *(const uint32_t *)((const uint8_t *)ret + pe_off + 0x50);
                            if (soi && res_len == ((size_t)soi + 0xFFFu) / 0x1000u * 0x1000u) res_ok = 1;
                        }
                    } else if (off > 0 && (uintptr_t)ret >= res_addr &&
                               (uintptr_t)ret - res_addr <= res_len &&
                               len <= res_len - ((uintptr_t)ret - res_addr)) {
                        res_ok = 1;
                    }
                }
                if (off == 0) {
                    unsigned long gs = 0;
                    int gs_ok = 0;
                    if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) == 0 && gs) {
                        uint64_t want_wid = (uint64_t)(4u * (uint32_t)syscall(SYS_gettid) + 4u);
                        if (*(unsigned long *)(gs + 0x30) == gs && *(unsigned long *)(gs + 0x60) != 0 &&
                            *(const uint64_t *)(gs + 0x48) == want_wid &&
                            *(const uint64_t *)(gs + 0x7E0) == want_wid &&
                            *(const uint32_t *)(gs + 0x7F4) == (uint32_t)want_wid)
                            gs_ok = 1;
                    }
                    __atomic_store_n(&v19_main_exe_hdr, 1, __ATOMIC_RELEASE);
                    char line[224];
                    snprintf(line, sizeof line, "V19_MAIN_EXE off=0x%lx len=0x%lx res=%d caller_ntso=%d prot=%d fixed=%d orig=%d p3=%d gs=%d\n",
                             (unsigned long)off, (unsigned long)len, res_ok, caller_ntso, prot, fixed, orig, p3, gs_ok);
                    v19_log_line(logp, line);
                } else {
                    char line[224];
                    snprintf(line, sizeof line, "V19_MAIN_EXE_SEC off=0x%lx len=0x%lx res=%d caller_ntso=%d prot=%d fixed=%d orig=%d p3=%d\n",
                             (unsigned long)off, (unsigned long)len, res_ok, caller_ntso, prot, fixed, orig, p3);
                    v19_log_line(logp, line);
                }
            } else if (!p3 && (is_img || is_dll || is_exe)) {
                char line[640];
                snprintf(line, sizeof line, "V19_PRE_P3_POLLUTION path=%s off=0x%lx len=0x%lx orig=%d caller_ntso=%d prot=%d fixed=%d\n",
                         linkbuf, (unsigned long)off, (unsigned long)len, orig, caller_ntso, prot, fixed);
                v19_log_line(logp, line);
            } else if (!p3 && armed && orig && ret == (void *)0x7FFE0000ULL && len == 0x1000 &&
                       prot == PROT_READ && (flags & (MAP_SHARED | MAP_FIXED)) == (MAP_SHARED | MAP_FIXED)) {
                char pidf[64];
                snprintf(pidf, sizeof pidf, "/tmp/eac_wine_pid_%X", (unsigned)getpid());
                int pidfile = access(pidf, F_OK) == 0;
                char line[640];
                snprintf(line, sizeof line, "V19_KUSER_MMAP path=%s caller_ntso=%d prot=%d shared_fixed=1 orig=1 p3=0 pidfile=%d\n",
                         linkbuf, caller_ntso, prot, pidfile);
                v19_log_line(logp, line);
            } else if (!p3 && armed && getenv("TT_V19_STRICT_P12")) {
                char line[640];
                snprintf(line, sizeof line, "V19_PRE_P3_FD_MMAP path=%s off=0x%lx len=0x%lx orig=%d caller_ntso=%d prot=%d fixed=%d\n",
                         linkbuf, (unsigned long)off, (unsigned long)len, orig, caller_ntso, prot, fixed);
                v19_log_line(logp, line);
            }
        }
    }
    v19_in_hook = 0;
    return ret;
}
int munmap(void *addr, size_t len)
{
    if (!v19_in_hook && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE) && syscall(SYS_gettid) == getpid()) {
        const char *logp = getenv("TT_V19_LOG");
        if (logp && len >= 0x1000) {
            v19_in_hook = 1;
            uintptr_t u0 = (uintptr_t)addr, u1 = u0 + len;
            FILE *mf = fopen("/proc/self/maps", "r");
            if (mf) {
                char ml[512];
                while (fgets(ml, sizeof ml, mf)) {
                    unsigned long m0 = 0, m1 = 0;
                    if (sscanf(ml, "%lx-%lx", &m0, &m1) == 2 && m0 < u1 && m1 > u0) {
                        size_t ll = strlen(ml);
                        while (ll && (ml[ll - 1] == '\n' || ml[ll - 1] == '\r')) ml[--ll] = 0;
                        if (ll >= 4 && (strncasecmp(ml + ll - 4, ".exe", 4) == 0 || strncasecmp(ml + ll - 4, ".dll", 4) == 0)) {
                            char line[256];
                            snprintf(line, sizeof line, "V19_MUNMAP_IMG addr=0x%lx len=0x%lx\n", (unsigned long)u0, (unsigned long)len);
                            v19_log_line(logp, line);
                            break;
                        }
                    }
                }
                fclose(mf);
            }
            v19_in_hook = 0;
        }
    }
    return v_real_munmap ? v_real_munmap(addr, len) : (int)syscall(SYS_munmap, addr, len);
}
int mprotect(void *addr, size_t len, int prot)
{
    uintptr_t retaddr = (uintptr_t)__builtin_return_address(0);
    int r = v_real_mprotect ? v_real_mprotect(addr, len, prot) : (int)syscall(SYS_mprotect, addr, len, prot);
    if (r == 0 && !v19_in_hook && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE)) {
        const char *logp = getenv("TT_V19_LOG");
        int p3 = __atomic_load_n(&v19_prctl3, __ATOMIC_ACQUIRE);
        int orig = syscall(SYS_gettid) == getpid();
        uintptr_t rx_lo = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
        uintptr_t rx_hi = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
        int caller_ntso = (rx_lo && retaddr >= rx_lo && retaddr < rx_hi) ? 1 : 0;
        if (logp && !p3 && !caller_ntso) {
            v19_in_hook = 1;
            char line[192];
            snprintf(line, sizeof line, "V19_PRE_P3_MPROTECT orig=%d addr=0x%lx len=0x%lx prot=%d\n",
                     orig, (unsigned long)(uintptr_t)addr, (unsigned long)len, prot);
            v19_log_line(logp, line);
            v19_in_hook = 0;
        } else if (logp && !p3 && orig && caller_ntso && (getenv("TT_V19_LOG_P31") || getenv("TT_V19_LOG_P32")) &&
                   addr == (void *)0x7FFC0000ULL && len == 0x20000u && prot == (PROT_READ | PROT_WRITE)) {
            __atomic_store_n(&v19_p32_teb128k_seen, 1, __ATOMIC_RELEASE);
            v19_in_hook = 1;
            v19_log_line(logp, "V19_P31_TEB128K addr=0x7ffc0000 len=0x20000 prot=3 caller_ntso=1\n");
            v19_in_hook = 0;
        } else if (logp && p3 && orig) {
            uintptr_t res_addr = __atomic_load_n(&v19_res_addr, __ATOMIC_ACQUIRE);
            size_t res_len = __atomic_load_n(&v19_res_len, __ATOMIC_ACQUIRE);
            if (res_addr && v19_last_dll[0] && (uintptr_t)addr >= res_addr &&
                (uintptr_t)addr < res_addr + res_len) {
                v19_in_hook = 1;
                char line[192];
                snprintf(line, sizeof line, "V19_MPROTECT %s off=0x%lx len=0x%lx prot=%d caller_ntso=%d\n",
                         v19_last_dll, (unsigned long)((uintptr_t)addr - res_addr), (unsigned long)len, prot, caller_ntso);
                v19_log_line(logp, line);
                if (getenv("TT_V19_P37_WP_READ") &&
                    (!strcmp(v19_last_dll, "ntdll.dll") || !strcmp(v19_last_dll, "kernel32.dll") ||
                     !strcmp(v19_last_dll, "kernelbase.dll"))) {
                    unsigned long gs37 = 0;
                    int txt_ok = 0, dat_ok = 0, self_ok = 0;
                    void *sc37 = __atomic_load_n(&v19_ntso_scall, __ATOMIC_ACQUIRE);
                    if (sc37) { volatile uint32_t v = *(const volatile uint32_t *)sc37; (void)v; txt_ok = 1; }
                    if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs37) == 0 && gs37) {
                        void *sdt37 = *(void **)(gs37 + 0x370);
                        if (sdt37) { volatile uintptr_t v = *(const volatile uintptr_t *)sdt37; (void)v; dat_ok = 1; }
                    }
                    char mp37[192];
                    if (prot == PROT_READ && (uintptr_t)addr == res_addr) {
                        uint32_t pe_off = *(const uint32_t *)(res_addr + 0x3cu);
                        uint32_t exp_rva = (pe_off + 0x8cu <= 0x1000u) ? *(const uint32_t *)(res_addr + pe_off + 0x88u) : 0u;
                        if (exp_rva) { volatile uint32_t v = *(const volatile uint32_t *)(res_addr + exp_rva); (void)v; self_ok = 1; }
                        snprintf(mp37, sizeof mp37, "V19_P37_WP_MPROT_HDR %s self_pe_ok=%d so_txt_ok=%d so_data_ok=%d\n",
                                 v19_last_dll, self_ok, txt_ok, dat_ok);
                        v19_log_line(logp, mp37);
                    } else if (prot == (PROT_READ | PROT_EXEC)) {
                        uint16_t mz37 = *(const volatile uint16_t *)res_addr;
                        snprintf(mp37, sizeof mp37, "V19_P37_WP_MPROT_TXT %s mz=0x%x so_txt_ok=%d so_data_ok=%d\n",
                                 v19_last_dll, (unsigned)mz37, txt_ok, dat_ok);
                        v19_log_line(logp, mp37);
                    } else if (prot == PROT_READ && (uintptr_t)addr > res_addr) {
                        uint16_t mz37 = *(const volatile uint16_t *)res_addr;
                        snprintf(mp37, sizeof mp37, "V19_P37_WP_MPROT_SEC %s mz=0x%x so_txt_ok=%d so_data_ok=%d\n",
                                 v19_last_dll, (unsigned)mz37, txt_ok, dat_ok);
                        v19_log_line(logp, mp37);
                    }
                }
                if (getenv("TT_V19_P36_WP_READ") && prot == (PROT_READ | PROT_EXEC) &&
                    (!strcmp(v19_last_dll, "ntdll.dll") || !strcmp(v19_last_dll, "kernel32.dll") ||
                     !strcmp(v19_last_dll, "kernelbase.dll"))) {
                    unsigned long gs36 = 0;
                    int teb_ok36 = 0, sf_ok36 = 0;
                    if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs36) == 0 && gs36) {
                        teb_ok36 = (*(const volatile uintptr_t *)(gs36 + 0x30) == gs36) ? 1 : 0;
                        uint8_t *sf36 = *(uint8_t **)(gs36 + 0x378);
                        if (sf36) {
                            volatile uint64_t sf_v = *(const volatile uint64_t *)(sf36 + 0x70);
                            (void)sf_v;
                            sf_ok36 = 1;
                        }
                    }
                    uintptr_t dynsym36 = __atomic_load_n(&v19_ntso_dynsym, __ATOMIC_ACQUIRE);
                    uintptr_t relro36 = __atomic_load_n(&v19_ntso_relro_lo, __ATOMIC_ACQUIRE);
                    int sym_ok36 = 0, rel_ok36 = 0;
                    if (dynsym36) { volatile uint32_t v = *(const volatile uint32_t *)(dynsym36 + 24u); (void)v; sym_ok36 = 1; }
                    if (relro36) { volatile uint64_t v = *(const volatile uint64_t *)(relro36 + 0x1000u); (void)v; rel_ok36 = 1; }
                    char mp36[192];
                    snprintf(mp36, sizeof mp36, "V19_P36_WP_MPROT %s teb_ok=%d sf_ok=%d sym_ok=%d relro_ok=%d\n",
                             v19_last_dll, teb_ok36, sf_ok36, sym_ok36, rel_ok36);
                    v19_log_line(logp, mp36);
                }
                v19_in_hook = 0;
            } else if (!v19_last_dll[0] && getenv("TT_V19_LOG_P26")) {
                v19_in_hook = 1;
                char line[192];
                snprintf(line, sizeof line, "V19_P26_PRE_NTDLL_MPROTECT addr=0x%lx len=0x%lx prot=%d caller_ntso=%d\n",
                         (unsigned long)(uintptr_t)addr, (unsigned long)len, prot, caller_ntso);
                v19_log_line(logp, line);
                v19_in_hook = 0;
            }
        }
    }
    return r;
}
int (*v19_p31_orig_sa)(int, const struct sigaction *, struct sigaction *);
int (*v19_p31_orig_sm)(int, const sigset_t *, sigset_t *);
int (*v19_p31_orig_mm)(void *, size_t);
volatile int v19_p31_sa_hits;
volatile int v19_p31_sm_hits;
volatile int v19_p31_mm_hits;
int v19_p31_got_sa_probe(int sig, const struct sigaction *act, struct sigaction *old)
{
    v19_p31_sa_hits++;
    return v19_p31_orig_sa ? v19_p31_orig_sa(sig, act, old) : -1;
}
int v19_p31_got_sm_probe(int how, const sigset_t *set, sigset_t *old)
{
    v19_p31_sm_hits++;
    return v19_p31_orig_sm ? v19_p31_orig_sm(how, set, old) : -1;
}
int v19_p31_got_mm_probe(void *addr, size_t len)
{
    v19_p31_mm_hits++;
    return v19_p31_orig_mm ? v19_p31_orig_mm(addr, len) : -1;
}
int sigaction(int sig, const struct sigaction *act, struct sigaction *oldact)
{
    uintptr_t retaddr = (uintptr_t)__builtin_return_address(0);
    if (!v_real_sigaction) v_real_sigaction = (int (*)(int, const struct sigaction *, struct sigaction *))dlsym(RTLD_NEXT, "sigaction");
    int r = v_real_sigaction ? v_real_sigaction(sig, act, oldact) : -1;
    if (r == 0 && act && !v19_in_hook && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE) &&
        syscall(SYS_gettid) == getpid()) {
        uintptr_t rx_lo = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
        uintptr_t rx_hi = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
        int caller_ntso = (rx_lo && retaddr >= rx_lo && retaddr < rx_hi) ? 1 : 0;
        if (caller_ntso) __atomic_fetch_add(&v19_p31_sa_hits, 1, __ATOMIC_RELAXED);
        if (getenv("TT_V19_LOG_P31") && (sig == SIGSYS || sig == SIGSEGV || sig == SIGPIPE)) {
            const char *logp = getenv("TT_V19_LOG");
            if (logp) {
                v19_in_hook = 1;
                uintptr_t h = (uintptr_t)((act->sa_flags & SA_SIGINFO) ? (void *)act->sa_sigaction : (void *)act->sa_handler);
                int handler_ntso = (sig == SIGPIPE) ? (h == (uintptr_t)SIG_IGN ? 1 : 0)
                                                    : ((rx_lo && h >= rx_lo && h < rx_hi) ? 1 : 0);
                char line[128];
                snprintf(line, sizeof line, "V19_P31_SIGACTION sig=%d caller_ntso=%d handler_ntso=%d\n",
                         sig, caller_ntso, handler_ntso);
                v19_log_line(logp, line);
                v19_in_hook = 0;
            }
        }
    }
    return r;
}
int sigaltstack(const stack_t *ss, stack_t *old_ss)
{
    uintptr_t retaddr = (uintptr_t)__builtin_return_address(0);
    if (!v_real_sigaltstack) v_real_sigaltstack = (int (*)(const stack_t *, stack_t *))dlsym(RTLD_NEXT, "sigaltstack");
    int r = v_real_sigaltstack ? v_real_sigaltstack(ss, old_ss) : -1;
    if (r == 0 && ss && !v19_in_hook && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE) &&
        syscall(SYS_gettid) == getpid() && getenv("TT_V19_LOG_P31")) {
        const char *logp = getenv("TT_V19_LOG");
        if (logp) {
            v19_in_hook = 1;
            uintptr_t rx_lo = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
            uintptr_t rx_hi = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
            int caller_ntso = (rx_lo && retaddr >= rx_lo && retaddr < rx_hi) ? 1 : 0;
            char line[96];
            snprintf(line, sizeof line, "V19_P31_SIGALTSTACK caller_ntso=%d\n", caller_ntso);
            v19_log_line(logp, line);
            v19_in_hook = 0;
        }
    }
    return r;
}
int sigprocmask(int how, const sigset_t *set, sigset_t *oldset)
{
    uintptr_t retaddr = (uintptr_t)__builtin_return_address(0);
    int r = v_real_sigprocmask ? v_real_sigprocmask(how, set, oldset) : (int)syscall(SYS_rt_sigprocmask, how, set, oldset, (size_t)8);
    if (r == 0 && set && !v19_in_hook && __atomic_load_n(&v19_armed, __ATOMIC_ACQUIRE) &&
        syscall(SYS_gettid) == getpid()) {
        uintptr_t rx_lo = __atomic_load_n(&v19_ntso_rx_lo, __ATOMIC_ACQUIRE);
        uintptr_t rx_hi = __atomic_load_n(&v19_ntso_rx_hi, __ATOMIC_ACQUIRE);
        int caller_ntso = (rx_lo && retaddr >= rx_lo && retaddr < rx_hi) ? 1 : 0;
        if (caller_ntso) __atomic_fetch_add(&v19_p31_sm_hits, 1, __ATOMIC_RELAXED);
        if (__atomic_load_n(&v19_prctl3, __ATOMIC_ACQUIRE)) {
            const char *logp = getenv("TT_V19_LOG");
            uint64_t mval = 0;
            memcpy(&mval, set, sizeof mval);
            if (logp && how == SIG_UNBLOCK && mval == 0x10012a07ULL) {
                v19_in_hook = 1;
                char line[128];
                snprintf(line, sizeof line, "V19_SIGPROCMASK how=%d mask=0x%lx caller_ntso=%d\n",
                         how, (unsigned long)mval, caller_ntso);
                v19_log_line(logp, line);
                if (getenv("TT_V19_P39_WP_STEP") && !__atomic_exchange_n(&v19_p39_trap_armed, 1, __ATOMIC_ACQ_REL)) {
                    struct sigaction sa39;
                    memset(&sa39, 0, sizeof sa39);
                    sa39.sa_sigaction = v19_p39_trap_handler;
                    sa39.sa_flags = SA_SIGINFO;
                    v19_p39_trap_hits = 0;
                    if (v_real_sigaction) v_real_sigaction(SIGTRAP, &sa39, &v19_p39_orig_trap);
                }
                if (getenv("TT_V19_P37_WP_READ")) {
                    unsigned long gs37 = 0;
                    int txt_ok = 0, dat_ok = 0;
                    void *sc37 = __atomic_load_n(&v19_ntso_scall, __ATOMIC_ACQUIRE);
                    if (sc37) { volatile uint32_t v = *(const volatile uint32_t *)sc37; (void)v; txt_ok = 1; }
                    if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs37) == 0 && gs37) {
                        void *sdt37 = *(void **)(gs37 + 0x370);
                        if (sdt37) { volatile uintptr_t v = *(const volatile uintptr_t *)sdt37; (void)v; dat_ok = 1; }
                    }
                    snprintf(line, sizeof line, "V19_P37_WP_AFTER_SM so_txt_ok=%d so_data_ok=%d\n", txt_ok, dat_ok);
                    v19_log_line(logp, line);
                }
                v19_in_hook = 0;
            }
        }
    }
    return r;
}
#endif
#endif
#else
#ifndef CLIENT_SO
#define CLIENT_SO "easyanticheat_x64.so"
#endif
struct init_params { const char *dll_unix_path; int client_id; };
static int init(void *args)
{
    struct init_params *p = args;
#if ROLE == 3
    extern int __wine_dbg_output(const char *str);
    const char *rt = getenv("PROTON_BATTLEYE_RUNTIME");
    if (!rt) return 0xC0000034;
    if (__wine_dbg_output("") != 0) return 0xC0000001;
    size_t dir = strlen(rt);
    char *so = malloc(dir + 1 + sizeof CLIENT_SO);
    memcpy(so, rt, dir);
    so[dir] = '/';
    strcpy(so + dir + 1, CLIENT_SO);
#else
    const char *slash = p->dll_unix_path ? strrchr(p->dll_unix_path, '/') : NULL;
    if (!slash) return 0xC000003A;
    size_t dir = (size_t)(slash - p->dll_unix_path) + 1;
    char *so = malloc(dir + sizeof CLIENT_SO);
    memcpy(so, p->dll_unix_path, dir);
    strcpy(so + dir, CLIENT_SO);
#endif
    void *lib = dlopen(so, RTLD_NOW | RTLD_LOCAL);
    free(so);
    if (!lib) return 0xC0000135;
    int (*client)(void) = (int (*)(void))dlsym(lib, "fake_eac_client");
    if (!client) return 0xC0000139;
    p->client_id = client();
    return 0;
}
typedef int (*unixlib_entry_t)(void *);
const unixlib_entry_t __wine_unix_call_funcs[] = { init };
#endif
