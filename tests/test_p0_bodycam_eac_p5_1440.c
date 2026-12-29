/*
 * Dual-arch regression test for BODYCAM-EAC-P5 (w1440-p0-bodycam-eac-p5):
 *  1. --normal (no EAC_LAUNCHERDIR):
 *     - x64: ntdll/kernel32/kernelbase are file-backed from .../lib/wine/x86_64-windows/<dll>;
 *            ntdll.so is not preloaded.
 *     - i386: clean smoke pass.
 *  2. --eos-p5 (EAC_LAUNCHERDIR=/nowhere + ROLE=5 eac_v19_hook.so with TT_V19_STRICT_P5=1):
 *     - x64:
 *       (a) /proc/self/maps maps .../lib/wine/x86_64-unix/ntdll.so (r-x) in 47-bit ELF space.
 *       (b) ntdll.dll, kernel32.dll, kernelbase.dll are file-backed from .../lib/wine/x86_64-windows/.
 *       (c) Strict-P5 hooked libc!mmap (which refuses to hook unless caller retaddr is inside
 *           ntdll.so r-x VMA AND fd readlink ends in /lib/wine/x86_64-windows/<dll>) armed and
 *           installed live detours: GetProcAddress(0xe08, "") == 0x1440e08 and
 *           NtYieldExecution() == 0x1440E081, while normal Win32 APIs still work.
 *     - i386: clean smoke pass + ntdll.so not preloaded.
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

static void check_core_dlls_libwine(const char *maps, const char *tag)
{
    const char *dlls[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    for (int i = 0; i < 3; i++) {
        HMODULE m = GetModuleHandleA(dlls[i]);
        CHECK(m != NULL, "%s: GetModuleHandleA(%s) failed", tag, dlls[i]);
        if (!m) continue;
        char want_suf[128];
        snprintf(want_suf, sizeof want_suf, "/lib/wine/x86_64-windows/%s", dlls[i]);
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

static void check_ntdll_so_libwine(const char *maps, const char *tag)
{
    int any_ntso = 0, lw_rx = 0, low_vma = 0;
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
                if (ends_with_ci(l, ll, "/lib/wine/x86_64-unix/ntdll.so") && strncmp(perms, "r-x", 3) == 0)
                    lw_rx++;
                if (!sample[0]) snprintf(sample, sizeof sample, "%.*s", (int)(ll < 511 ? ll : 511), l);
            }
        }
        l = nl ? nl + 1 : NULL;
    }
    CHECK(any_ntso > 0 && lw_rx > 0, "%s: missing r-x /lib/wine/x86_64-unix/ntdll.so (any=%d rx=%d sample=%s)",
          tag, any_ntso, lw_rx, sample);
    CHECK(low_vma == 0 && min_lo >= 0x80000000000ULL,
          "%s: ntdll.so below 47-bit ELF space (min_lo=0x%llx low_vma=%d sample=%s)",
          tag, min_lo, low_vma, sample);
}
#endif

static void check_smoke(const char *tag)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(GetCurrentProcessId() >= 8, "%s: GetCurrentProcessId invalid", tag);
    CHECK(nt != NULL && k32 != NULL && GetModuleHandleA("kernelbase.dll") != NULL, "%s: core DLLs missing", tag);
    if (k32) {
        DWORD (WINAPI *gcpid)(void) = (DWORD (WINAPI *)(void))GetProcAddress(k32, "GetCurrentProcessId");
        CHECK(gcpid != NULL && gcpid() == GetCurrentProcessId(), "%s: GetProcAddress(GetCurrentProcessId) broken", tag);
    }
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
            check_core_dlls_libwine(maps, "normal");
            CHECK(strstr(maps, "/ntdll.so") == NULL, "normal: ntdll.so unexpectedly preloaded");
            free(maps);
        }
#endif
    } else if (strcmp(mode, "--eos-p5") == 0) {
        check_smoke("eos-p5");
        char *maps = slurp_maps();
        CHECK(maps != NULL, "eos-p5: slurp /proc/self/maps");
        if (maps) {
#ifdef _WIN64
            check_ntdll_so_libwine(maps, "eos-p5");
            check_core_dlls_libwine(maps, "eos-p5");
#else
            CHECK(strstr(maps, "/ntdll.so") == NULL, "eos-p5 i386: ntdll.so unexpectedly preloaded");
#endif
            free(maps);
        }
#ifdef _WIN64
        FARPROC got = GetProcAddress((HMODULE)(uintptr_t)0xe08, "");
        CHECK(got == (FARPROC)(uintptr_t)0x1440e08ULL,
              "eos-p5: GetProcAddress(0xe08, \"\") = %p (want 0x1440e08)", (void *)got);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        int32_t (WINAPI *ny)(void) = nt ? (int32_t (WINAPI *)(void))GetProcAddress(nt, "NtYieldExecution") : NULL;
        int32_t yr = ny ? ny() : 0;
        CHECK(yr == 0x1440E081, "eos-p5: NtYieldExecution() = 0x%x (want 0x1440E081)", (unsigned)yr);
#endif
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (!g_fail && argc < 2) printf("TEST_P0_BODYCAM_EAC_P5_1440 OK\n");
    return g_fail ? 1 : 0;
}
