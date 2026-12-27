/* The Linux files of tests/anticheat.sh's stand-ins (see tests/anticheat_dll.c):
 *   ROLE 1  the Linux client library the game developer ships next to the Windows DLL (the opt-in)
 *   ROLE 2  the EAC bridge's Linux half: like the real one it needs "ntdll.so" but none of its symbols, exports
 *           __wine_unix_call_funcs and dlopens the game's library next to the path it is given.
 *   ROLE 3  the BattlEye bridge's Linux half: like the real one it loads the client library from the directory
 *           PROTON_BATTLEYE_RUNTIME names in the Linux environment and uses ntdll.so's __wine_dbg_output.
 *   ROLE 4  LD_PRELOAD dlopen interceptor standing in for EOS EAC's hooked dlopen: checks that an EOS game's
 *           original thread makes no dlopen before x86_64-unix/{kernel32,kernelbase}.so (none with %gs == 0),
 *           and calls those two with %gs = TEB, PEB->Ldr holding kernel32.dll and kernelbase.dll, /proc/self/maps
 *           backing kernel32.dll's export dir and GetProcAddress code, and a >=14-byte position-independent
 *           prologue at GetProcAddress (and on i386, no early dlopen on the original thread). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#if ROLE == 1
int fake_eac_client(void) { return 77; }
#elif ROLE == 4
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__x86_64__)
#include <asm/prctl.h>
#include <sys/mman.h>

static void *(__attribute__((ms_abi)) *orig_gpa_tail)(void *, const char *);
static void *__attribute__((ms_abi)) hook_gpa(void *h, const char *name)
{
    if (h == (void *)(uintptr_t)0xe08 && name && (uintptr_t)name >= 0x10000 &&
        name[0] == 0 && name[1] == 1 && name[2] == 2)
        return (void *)(uintptr_t)0x1440e08ULL;
    return orig_gpa_tail(h, name);
}
static void *(__attribute__((ms_abi)) *orig_gpafc_tail)(void *, const char *, void *);
static void *__attribute__((ms_abi)) hook_gpafc(void *h, const char *name, void *caller)
{
    if (h == (void *)(uintptr_t)0xe08 && name && (uintptr_t)name >= 0x10000 &&
        name[0] == 0 && name[1] == 1 && name[2] == 2)
        return (void *)(uintptr_t)0x1440e08ULL;
    return orig_gpafc_tail(h, name, caller);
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
    uint8_t *tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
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
                        ldr_ok = (k32 != NULL && kb != NULL);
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
