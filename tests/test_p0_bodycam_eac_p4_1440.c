/*
 * Dual-arch regression test for BODYCAM-EAC-P4 (w1440-p0-bodycam-eac-p4):
 *  1. --normal (no EAC_LAUNCHERDIR):
 *     - x64: ntdll/kernel32/kernelbase are file-backed from .../wine/x86_64-windows/<dll>;
 *            ntdll.so is not preloaded.
 *     - i386: clean smoke pass.
 *  2. --eos-child (EAC_LAUNCHERDIR=/nowhere, default TITANIA_EAC enabled):
 *     - x64:
 *       (a) /proc/self/maps maps .../wine/x86_64-unix/ntdll.so (r-x) in normal 47-bit ELF
 *           space (>= 0x80000000000ULL, not squeezed into [6 TB, 8 TB)).
 *       (b) ntdll.dll, kernel32.dll, kernelbase.dll are file-backed from .../wine/x86_64-windows/.
 *       (c) Raw Linux mmap(..., PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0)
 *           succeeds at ntdll_base - 0x10000, ntdll_base - 0x1000, k32_base - 0x10000, k32_base - 0xe000
 *           (proving EAC's +/-2 GiB trampoline allocator succeeds instead of -EEXIST).
 *       (d) VirtualAlloc at ntdll_base - 0x10000 and k32_base - 0x10000 fails (windows stay cut from vm_free).
 *     - i386: clean smoke pass (normal boot + handles unbroken).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static char *slurp_maps(void)
{
    HANDLE h = CreateFileA("Z:\\proc\\self\\maps", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    size_t cap = 1u << 20, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { CloseHandle(h); return NULL; }
    for (;;) {
        if (len + 4096 >= cap) {
            size_t ncap = cap * 2;
            char *nb = (char *)realloc(buf, ncap);
            if (!nb) { free(buf); CloseHandle(h); return NULL; }
            buf = nb;
            cap = ncap;
        }
        DWORD got = 0;
        if (!ReadFile(h, buf + len, (DWORD)(cap - 1 - len), &got, NULL) || got == 0) break;
        len += got;
    }
    buf[len] = 0;
    CloseHandle(h);
    return len ? buf : (free(buf), (char *)NULL);
}

#ifdef _WIN64
static int ends_with_ci(const char *s, size_t len, const char *suf)
{
    size_t n = strlen(suf);
    return len >= n && _strnicmp(s + len - n, suf, n) == 0;
}

static void check_core_dlls_wine_path(const char *maps, const char *tag)
{
    const char *dlls[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    for (int i = 0; i < 3; i++) {
        HMODULE m = GetModuleHandleA(dlls[i]);
        CHECK(m != NULL, "%s: GetModuleHandleA(%s) failed", tag, dlls[i]);
        if (!m) continue;
        char want_suf[128];
        snprintf(want_suf, sizeof want_suf, "/wine/x86_64-windows/%s", dlls[i]);
        uintptr_t probes[2] = { (uintptr_t)m, (uintptr_t)m + 0x1000u };
        const char *want_perm[2] = { "r--", "r-x" };
        for (int p = 0; p < 2; p++) {
            int found = 0, perm_ok = 0, path_ok = 0;
            char matched[512] = "";
            for (const char *l = maps; l && *l; ) {
                const char *nl = strchr(l, '\n');
                size_t ll = nl ? (size_t)(nl - l) : strlen(l);
                unsigned long long lo = 0, hi = 0;
                char perms[8] = "";
                if (sscanf(l, "%llx-%llx %7s", &lo, &hi, perms) == 3 &&
                    probes[p] >= lo && probes[p] < hi) {
                    found = 1;
                    perm_ok = strncmp(perms, want_perm[p], 3) == 0;
                    path_ok = ends_with_ci(l, ll, want_suf);
                    snprintf(matched, sizeof matched, "%.*s", (int)(ll < 511 ? ll : 511), l);
                    break;
                }
                l = nl ? nl + 1 : NULL;
            }
            CHECK(found && perm_ok && path_ok, "%s: %s[%d] expected *%s (%s), got: %s",
                  tag, dlls[i], p, want_suf, want_perm[p], matched);
        }
    }
}

static void check_ntdll_so_eos(const char *maps, const char *tag)
{
    int any_ntso = 0, wine_rx = 0, low_vma = 0;
    unsigned long long min_lo = ~0ULL;
    char sample[512] = "";
    for (const char *l = maps; l && *l; ) {
        const char *nl = strchr(l, '\n');
        size_t ll = nl ? (size_t)(nl - l) : strlen(l);
        if (ends_with_ci(l, ll, "/ntdll.so")) {
            unsigned long long lo = 0, hi = 0;
            char perms[8] = "";
            if (sscanf(l, "%llx-%llx %7s", &lo, &hi, perms) == 3) {
                any_ntso++;
                if (lo < min_lo) min_lo = lo;
                if (lo < 0x80000000000ULL) low_vma++;
                if (ends_with_ci(l, ll, "/wine/x86_64-unix/ntdll.so") && strncmp(perms, "r-x", 3) == 0)
                    wine_rx++;
                if (!sample[0]) snprintf(sample, sizeof sample, "%.*s", (int)(ll < 511 ? ll : 511), l);
            }
        }
        l = nl ? nl + 1 : NULL;
    }
    CHECK(any_ntso > 0 && wine_rx > 0, "%s: missing r-x /wine/x86_64-unix/ntdll.so (any=%d rx=%d sample=%s)",
          tag, any_ntso, wine_rx, sample);
    CHECK(low_vma == 0 && min_lo >= 0x80000000000ULL,
          "%s: ntdll.so mapped below 47-bit ELF space (min_lo=0x%llx low_vma=%d sample=%s)",
          tag, min_lo, low_vma, sample);
}

typedef intptr_t (*linux_sc6_t)(intptr_t, intptr_t, intptr_t, intptr_t, intptr_t, intptr_t, intptr_t);
static linux_sc6_t linux_sc_stub(void)
{
    static linux_sc6_t fn;
    if (!fn) {
        static const uint8_t code[] = {
            0x57, 0x56,                         /* push rdi; push rsi */
            0x48, 0x89, 0xC8,                   /* mov rax, rcx */
            0x48, 0x89, 0xD7,                   /* mov rdi, rdx */
            0x4C, 0x89, 0xC6,                   /* mov rsi, r8 */
            0x4C, 0x89, 0xCA,                   /* mov rdx, r9 */
            0x4C, 0x8B, 0x54, 0x24, 0x38,       /* mov r10, [rsp+0x38] */
            0x4C, 0x8B, 0x44, 0x24, 0x40,       /* mov r8,  [rsp+0x40] */
            0x4C, 0x8B, 0x4C, 0x24, 0x48,       /* mov r9,  [rsp+0x48] */
            0x0F, 0x05,                         /* syscall */
            0x5E, 0x5F, 0xC3                    /* pop rsi; pop rdi; ret */
        };
        uint8_t *p = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) {
            memcpy(p, code, sizeof code);
            FlushInstructionCache(GetCurrentProcess(), p, sizeof code);
            fn = (linux_sc6_t)(void *)p;
        }
    }
    return fn;
}

static intptr_t linux_mmap_fixed_noreplace(uintptr_t addr, size_t len)
{
    /* SYS_mmap = 9, PROT_READ|PROT_EXEC = 5, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE = 0x100022 */
    linux_sc6_t sc = linux_sc_stub();
    return sc ? sc(9, (intptr_t)addr, (intptr_t)len, 5, 0x100022, -1, 0) : -1;
}

static intptr_t linux_munmap(uintptr_t addr, size_t len)
{
    linux_sc6_t sc = linux_sc_stub();
    return sc ? sc(11, (intptr_t)addr, (intptr_t)len, 0, 0, 0, 0) : -1;
}

static void check_trampoline_windows(const char *tag)
{
    uintptr_t ntdll_base = (uintptr_t)GetModuleHandleA("ntdll.dll");
    uintptr_t k32_base = (uintptr_t)GetModuleHandleA("kernel32.dll");
    CHECK(ntdll_base >= 0x10000u && k32_base >= 0x10000u, "%s: bases ntdll=%p k32=%p",
          tag, (void *)ntdll_base, (void *)k32_base);
    if (ntdll_base < 0x10000u || k32_base < 0x10000u) return;

    struct { const char *name; uintptr_t addr; } probes[] = {
        { "ntdll-0x10000", ntdll_base - 0x10000u },
        { "ntdll-0x1000",  ntdll_base - 0x1000u  },
        { "k32-0x10000",   k32_base - 0x10000u   },
        { "k32-0xe000",    k32_base - 0xe000u    },
        { "k32-0x1000",    k32_base - 0x1000u    },
    };
    for (int i = 0; i < (int)(sizeof probes / sizeof probes[0]); i++) {
        intptr_t got = linux_mmap_fixed_noreplace(probes[i].addr, 0x1000u);
        CHECK((uintptr_t)got == probes[i].addr,
              "%s: MAP_FIXED_NOREPLACE at %s (0x%llx) failed: ret=%lld",
              tag, probes[i].name, (unsigned long long)probes[i].addr, (long long)got);
        if ((uintptr_t)got == probes[i].addr) {
            intptr_t ur = linux_munmap(probes[i].addr, 0x1000u);
            CHECK(ur == 0, "%s: munmap(%s) failed: %lld", tag, probes[i].name, (long long)ur);
        }
    }

    /* Windows stay permanently cut from Titania's vm_free so VirtualAlloc never reclaims them. */
    void *va_nt = VirtualAlloc((void *)(ntdll_base - 0x10000u), 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(va_nt == NULL, "%s: VirtualAlloc unexpectedly claimed ntdll trampoline window %p", tag, va_nt);
    if (va_nt) VirtualFree(va_nt, 0, MEM_RELEASE);

    void *va_k32 = VirtualAlloc((void *)(k32_base - 0x10000u), 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(va_k32 == NULL, "%s: VirtualAlloc unexpectedly claimed kernel32 trampoline window %p", tag, va_k32);
    if (va_k32) VirtualFree(va_k32, 0, MEM_RELEASE);
}
#endif

static void check_smoke(const char *tag)
{
    CHECK(GetCurrentProcessId() >= 8, "%s: GetCurrentProcessId invalid", tag);
    CHECK(GetModuleHandleA("ntdll.dll") != NULL, "%s: ntdll.dll missing", tag);
    CHECK(GetModuleHandleA("kernel32.dll") != NULL, "%s: kernel32.dll missing", tag);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    if (strcmp(mode, "--normal") == 0) {
        check_smoke("normal");
#ifdef _WIN64
        char *maps = slurp_maps();
        CHECK(maps != NULL, "normal: slurp /proc/self/maps");
        if (maps) {
            check_core_dlls_wine_path(maps, "normal");
            CHECK(strstr(maps, "/ntdll.so") == NULL, "normal: ntdll.so unexpectedly preloaded");
            free(maps);
        }
#endif
    } else if (strcmp(mode, "--eos-child") == 0) {
        check_smoke("eos-child");
        char *maps = slurp_maps();
        CHECK(maps != NULL, "eos-child: slurp /proc/self/maps");
        if (maps) {
#ifdef _WIN64
            check_ntdll_so_eos(maps, "eos-child");
            check_core_dlls_wine_path(maps, "eos-child");
#else
            CHECK(strstr(maps, "/ntdll.so") == NULL, "eos-child i386: ntdll.so unexpectedly preloaded");
#endif
            free(maps);
        }
#ifdef _WIN64
        check_trampoline_windows("eos-child");
#endif
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (!g_fail && argc < 2) printf("TEST_P0_BODYCAM_EAC_P4_1440 OK\n");
    return g_fail ? 1 : 0;
}
