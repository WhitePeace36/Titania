/*
 * Dual-arch regression test for BODYCAM-EAC-P6/P7 (w1440-p0-bodycam-eac-p6/p7):
 *  1. --normal (no EAC_LAUNCHERDIR):
 *     - x64: ntdll/kernel32/kernelbase are file-backed from .../lib/wine/x86_64-windows/<dll> with
 *            tightened final section protections (hdr=r--, .text=r-x, .rdata=r--, .data=rw-),
 *            live .data intact, GetProcAddress(0xe08,"")==NULL, and ntdll.so not preloaded.
 *     - i386: clean smoke pass.
 *  2. --eos-p6 (EAC_LAUNCHERDIR=/nowhere + ROLE=5 eac_v19_hook.so with TT_V19_STRICT_P6=1):
 *     - x64:
 *       (a) /proc/self/maps maps .../lib/wine/x86_64-unix/ntdll.so (r-x) in 47-bit ELF space and
 *           the main EXE header page (r--) backed by test_p0_bodycam_eac_p6_1440.exe.
 *       (b) ntdll.dll, kernel32.dll, kernelbase.dll are file-backed from .../lib/wine/x86_64-windows/
 *           with final tightened protections (hdr=r--, .text=r-x, .rdata=r--, .data=rw-).
 *       (c) Strict-P6/P7 hooked libc!mmap (matching Proton 11.0 ntdll.so disassembly: main EXE header
 *           RW|MAP_FIXED from ntdll.so on TID==PID before PRCTL #3, preceding RW|MAP_FIXED_NOREPLACE
 *           SizeOfImage reservation from ntdll.so, RW|MAP_FIXED on header/section mmaps, retaddr in
 *           ntdll.so, /lib/wine/x86_64-windows/<dll> readlink, and wine_server_call export) armed and
 *           installed live detours: GetProcAddress(0xe08, "") == 0x1440e08 and
 *           NtYieldExecution() == 0x1440E081, while PEB->Ldr, FastPebLock, and normal Win32 APIs remain intact.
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

static void check_vma(const char *maps, uintptr_t addr, const char *want_perm, const char *want_suf, const char *desc)
{
    int found = 0, perm_ok = 0, path_ok = (want_suf == NULL);
    char matched[512] = "";
    for (const char *l = maps; l && *l; ) {
        const char *nl = strchr(l, '\n');
        size_t ll = nl ? (size_t)(nl - l) : strlen(l);
        unsigned long long lo = 0, hi = 0;
        char perms[8] = "";
        if (sscanf(l, "%llx-%llx %7s", &lo, &hi, perms) == 3 && addr >= lo && addr < hi) {
            found = 1;
            perm_ok = strncmp(perms, want_perm, 3) == 0;
            if (want_suf) path_ok = ends_with_ci(l, ll, want_suf);
            snprintf(matched, sizeof matched, "%.*s", (int)(ll < 511 ? ll : 511), l);
            break;
        }
        l = nl ? nl + 1 : NULL;
    }
    CHECK(found && perm_ok && path_ok, "%s: expected perm=%s suf=%s, got: %s",
          desc, want_perm, want_suf ? want_suf : "(any)", matched);
}

static void check_core_dlls_tightened(const char *maps, const char *tag)
{
    const char *dlls[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    for (int i = 0; i < 3; i++) {
        HMODULE m = GetModuleHandleA(dlls[i]);
        CHECK(m != NULL, "%s: GetModuleHandleA(%s) failed", tag, dlls[i]);
        if (!m) continue;
        const uint8_t *base = (const uint8_t *)m;
        uint32_t pe_off = *(const uint32_t *)(base + 0x3c);
        uint32_t exp_rva = *(const uint32_t *)(base + pe_off + 0x88);
        uint16_t nsec = *(const uint16_t *)(base + pe_off + 6);
        uint16_t optsz = *(const uint16_t *)(base + pe_off + 20);
        uint32_t data_rva = 0;
        const uint8_t *sec = base + pe_off + 24 + optsz;
        for (uint16_t s = 0; s < nsec; s++) {
            if (memcmp(sec + s * 40, ".data", 6) == 0) {
                data_rva = *(const uint32_t *)(sec + s * 40 + 12);
                break;
            }
        }
        char want_suf[128], desc[160];
        snprintf(want_suf, sizeof want_suf, "/lib/wine/x86_64-windows/%s", dlls[i]);
        snprintf(desc, sizeof desc, "%s %s hdr", tag, dlls[i]);
        check_vma(maps, (uintptr_t)base, "r--", want_suf, desc);
        snprintf(desc, sizeof desc, "%s %s .text", tag, dlls[i]);
        check_vma(maps, (uintptr_t)base + 0x1000u, "r-x", want_suf, desc);
        CHECK(exp_rva != 0, "%s: %s missing export dir", tag, dlls[i]);
        if (exp_rva) {
            snprintf(desc, sizeof desc, "%s %s .rdata", tag, dlls[i]);
            check_vma(maps, (uintptr_t)base + exp_rva, "r--", want_suf, desc);
        }
        CHECK(data_rva != 0, "%s: %s missing .data", tag, dlls[i]);
        if (data_rva) {
            snprintf(desc, sizeof desc, "%s %s .data", tag, dlls[i]);
            check_vma(maps, (uintptr_t)base + data_rva, "rw-", NULL, desc);
        }
    }
}

static void check_ntdll_so_libwine(const char *maps, const char *tag)
{
    int lw_rx = 0, low_vma = 0;
    for (const char *l = maps; l && *l; ) {
        const char *nl = strchr(l, '\n');
        size_t ll = nl ? (size_t)(nl - l) : strlen(l);
        if (ends_with_ci(l, ll, "/ntdll.so")) {
            unsigned long long lo = 0, hi = 0;
            char perms[8] = "";
            if (sscanf(l, "%llx-%llx %7s", &lo, &hi, perms) == 3) {
                if (lo < 0x80000000000ULL) low_vma++;
                if (ends_with_ci(l, ll, "/lib/wine/x86_64-unix/ntdll.so") && strncmp(perms, "r-x", 3) == 0)
                    lw_rx++;
            }
        }
        l = nl ? nl + 1 : NULL;
    }
    CHECK(lw_rx > 0 && low_vma == 0, "%s: bad ntdll.so mapping (lw_rx=%d low_vma=%d)", tag, lw_rx, low_vma);
}
#endif

static void check_smoke(const char *tag)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(GetCurrentProcessId() >= 8, "%s: GetCurrentProcessId invalid", tag);
    CHECK(nt != NULL && k32 != NULL && kb != NULL, "%s: core DLLs missing", tag);
    if (k32) {
        DWORD (WINAPI *gcpid)(void) = (DWORD (WINAPI *)(void))GetProcAddress(k32, "GetCurrentProcessId");
        CHECK(gcpid != NULL && gcpid() == GetCurrentProcessId(), "%s: GetProcAddress(GetCurrentProcessId) broken", tag);
    }
    /* Exercise PEB->Ldr + FastPebLock after RW|MAP_FIXED_NOREPLACE SizeOfImage reservation + .data restore */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "%s: LoadLibraryA(advapi32.dll) failed", tag);
    if (adv) FreeLibrary(adv);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    if (strcmp(mode, "--normal") == 0) {
        check_smoke("normal");
#ifdef _WIN64
        CHECK(GetProcAddress((HMODULE)(uintptr_t)0xe08, "") == NULL, "normal: unexpected 0xe08 hook");
        char *maps = slurp_maps();
        CHECK(maps != NULL, "normal: slurp /proc/self/maps");
        if (maps) {
            check_core_dlls_tightened(maps, "normal");
            CHECK(strstr(maps, "/ntdll.so") == NULL, "normal: ntdll.so unexpectedly preloaded");
            free(maps);
        }
#endif
    } else if (strcmp(mode, "--eos-p6") == 0) {
        check_smoke("eos-p6");
        char *maps = slurp_maps();
        CHECK(maps != NULL, "eos-p6: slurp /proc/self/maps");
        if (maps) {
#ifdef _WIN64
            check_ntdll_so_libwine(maps, "eos-p6");
            check_vma(maps, (uintptr_t)GetModuleHandleA(NULL), "r--", "/test_p0_bodycam_eac_p6_1440.exe", "eos-p6 main exe hdr");
            check_core_dlls_tightened(maps, "eos-p6");
#else
            CHECK(strstr(maps, "/ntdll.so") == NULL, "eos-p6 i386: ntdll.so unexpectedly preloaded");
#endif
            free(maps);
        }
#ifdef _WIN64
        FARPROC got = GetProcAddress((HMODULE)(uintptr_t)0xe08, "");
        CHECK(got == (FARPROC)(uintptr_t)0x1440e08ULL,
              "eos-p6: GetProcAddress(0xe08, \"\") = %p (want 0x1440e08)", (void *)got);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        int32_t (WINAPI *ny)(void) = nt ? (int32_t (WINAPI *)(void))GetProcAddress(nt, "NtYieldExecution") : NULL;
        int32_t yr = ny ? ny() : 0;
        CHECK(yr == 0x1440E081, "eos-p6: NtYieldExecution() = 0x%x (want 0x1440E081)", (unsigned)yr);
#endif
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (!g_fail && argc < 2) printf("TEST_P0_BODYCAM_EAC_P6_1440 OK\n");
    return g_fail ? 1 : 0;
}
