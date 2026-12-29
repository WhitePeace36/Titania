/*
 * Dual-arch regression test for BODYCAM-EAC-P8 (w1440-p0-bodycam-eac-p8):
 *  - Built with -Wl,--file-alignment,4096 and statically importing p8_static_dep_1440.dll
 *    so GameThread exercises map_pe() + image_cache_map() on both the main EXE and a native
 *    static-import DLL before PRCTL #3.
 *  1. --normal (no EAC_LAUNCHERDIR):
 *     - Static import call, relocations, writable .data, and core DLL per-section file-backing
 *       (including .data -> /lib/wine/x86_64-windows/<dll>) work cleanly, ntdll.so not preloaded.
 *  2. --eos-p8 (EAC_LAUNCHERDIR=/nowhere + TITANIA_IMAGE_CACHE=1 TITANIA_IMAGE_CACHE_MIN=1
 *     + ROLE=5 eac_v19_hook.so with TT_V19_STRICT_P6=1):
 *     - x64:
 *       (a) Main EXE header (r--), .text (r-x), .rdata (r--), and .data (rw- after write) are
 *           backed by /test_p0_bodycam_eac_p8_1440.exe with zero .img/.new VMAs inside the EXE.
 *       (b) ntdll.dll, kernel32.dll, kernelbase.dll have header, .text, .rdata, .pdata, .rsrc,
 *           and .data ALL individually backed by /lib/wine/x86_64-windows/<dll>.
 *       (c) Static import IAT (p8_dep_add), global relocations, writable .data, and EAC v1.9.0
 *           Proton detours (GetProcAddress(0xe08,"")==0x1440e08, NtYieldExecution()==0x1440E081)
 *           are all intact; run_tests.sh also asserts zero V19_PRE_P3_POLLUTION and full Proton
 *           main-EXE reserve->header->sections sequence before PRCTL #3.
 *     - i386: clean smoke pass + ntdll.so not preloaded.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef P8_DEP_DLL
static volatile uint32_t g_dep_bias = 0x1440u;

__declspec(dllexport) uint32_t WINAPI p8_dep_add(uint32_t a, uint32_t b)
{
    return a + b + g_dep_bias;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) g_dep_bias += 8u;
    return TRUE;
}
#else
__declspec(dllimport) uint32_t WINAPI p8_dep_add(uint32_t a, uint32_t b);

static volatile uint32_t g_p8_data = 0x14408888u;
static const uint32_t g_p8_ro = 0x50385038u;
static void *const g_p8_reloc_ptr = (void *)&g_p8_data;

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

static void check_core_dlls_all_sections(const char *maps, const char *tag)
{
    const char *dlls[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    for (int i = 0; i < 3; i++) {
        HMODULE m = GetModuleHandleA(dlls[i]);
        CHECK(m != NULL, "%s: GetModuleHandleA(%s) failed", tag, dlls[i]);
        if (!m) continue;
        const uint8_t *base = (const uint8_t *)m;
        uint32_t pe_off = *(const uint32_t *)(base + 0x3c);
        uint16_t nsec = *(const uint16_t *)(base + pe_off + 6);
        uint16_t optsz = *(const uint16_t *)(base + pe_off + 20);
        const uint8_t *sec = base + pe_off + 24 + optsz;
        char want_suf[128], desc[192];
        snprintf(want_suf, sizeof want_suf, "/lib/wine/x86_64-windows/%s", dlls[i]);
        snprintf(desc, sizeof desc, "%s %s hdr", tag, dlls[i]);
        check_vma(maps, (uintptr_t)base, "r--", want_suf, desc);
        int saw_text = 0, saw_rdata = 0, saw_pdata = 0, saw_data = 0;
        for (uint16_t s = 0; s < nsec; s++) {
            char nm[9] = {};
            memcpy(nm, sec + s * 40, 8);
            uint32_t va = *(const uint32_t *)(sec + s * 40 + 12);
            uint32_t raw = *(const uint32_t *)(sec + s * 40 + 16);
            uint32_t chars = *(const uint32_t *)(sec + s * 40 + 36);
            if (!va || !raw) continue;
            const char *perm = (chars & 0x20000000u) ? "r-x" : ((chars & 0x80000000u) ? "rw-" : "r--");
            snprintf(desc, sizeof desc, "%s %s %s", tag, dlls[i], nm);
            check_vma(maps, (uintptr_t)base + va, perm, want_suf, desc);
            if (!strcmp(nm, ".text")) saw_text = 1;
            else if (!strcmp(nm, ".rdata")) saw_rdata = 1;
            else if (!strcmp(nm, ".pdata")) saw_pdata = 1;
            else if (!strcmp(nm, ".data")) saw_data = 1;
        }
        CHECK(saw_text && saw_rdata && saw_pdata && saw_data,
              "%s %s missing sections (t=%d r=%d p=%d d=%d)", tag, dlls[i], saw_text, saw_rdata, saw_pdata, saw_data);
    }
}

static void check_main_exe_vmas(const char *maps, const char *tag)
{
    HMODULE self = GetModuleHandleA(NULL);
    CHECK(self != NULL, "%s: GetModuleHandleA(NULL) failed", tag);
    if (!self) return;
    const uint8_t *base = (const uint8_t *)self;
    uint32_t pe_off = *(const uint32_t *)(base + 0x3c);
    uint32_t soi = *(const uint32_t *)(base + pe_off + 24 + 56);
    uintptr_t img_lo = (uintptr_t)base;
    uintptr_t img_hi = img_lo + soi;
    const char *want = "/test_p0_bodycam_eac_p8_1440.exe";

    check_vma(maps, img_lo, "r--", want, "main exe hdr");
    check_vma(maps, (uintptr_t)&slurp_maps, "r-x", want, "main exe .text");
    check_vma(maps, (uintptr_t)&g_p8_ro, "r--", want, "main exe .rdata");
    check_vma(maps, (uintptr_t)&g_p8_data, "rw-", want, "main exe .data");

    int img_vmas = 0;
    for (const char *l = maps; l && *l; ) {
        const char *nl = strchr(l, '\n');
        size_t ll = nl ? (size_t)(nl - l) : strlen(l);
        unsigned long long lo = 0, hi = 0;
        if (sscanf(l, "%llx-%llx", &lo, &hi) == 2 && hi > img_lo && lo < img_hi) {
            if (ends_with_ci(l, ll, ".img") || ends_with_ci(l, ll, ".new")) img_vmas++;
        }
        l = nl ? nl + 1 : NULL;
    }
    CHECK(img_vmas == 0, "%s: main EXE has %d .img/.new backed VMAs", tag, img_vmas);
}
#endif

static void check_runtime_state(const char *tag)
{
    CHECK(g_p8_ro == 0x50385038u, "%s: .rdata corrupted (0x%x)", tag, (unsigned)g_p8_ro);
    CHECK(g_p8_reloc_ptr == (void *)&g_p8_data, "%s: relocation ptr mismatch", tag);
    CHECK(g_p8_data == 0x14408888u, "%s: initial .data corrupted (0x%x)", tag, (unsigned)g_p8_data);
    g_p8_data = 0x14409999u;
    CHECK(g_p8_data == 0x14409999u, "%s: .data write failed", tag);
    uint32_t sum = p8_dep_add(10u, 20u);
    CHECK(sum == 0x1440u + 8u + 30u, "%s: static import p8_dep_add=%#x", tag, (unsigned)sum);
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "%s: LoadLibraryA(advapi32.dll) failed", tag);
    if (adv) FreeLibrary(adv);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    if (strcmp(mode, "--normal") == 0) {
        check_runtime_state("normal");
#ifdef _WIN64
        CHECK(GetProcAddress((HMODULE)(uintptr_t)0xe08, "") == NULL, "normal: unexpected 0xe08 hook");
        char *maps = slurp_maps();
        CHECK(maps != NULL, "normal: slurp /proc/self/maps");
        if (maps) {
            check_core_dlls_all_sections(maps, "normal");
            CHECK(strstr(maps, "/ntdll.so") == NULL, "normal: ntdll.so unexpectedly preloaded");
            free(maps);
        }
#endif
    } else if (strcmp(mode, "--eos-p8") == 0) {
        check_runtime_state("eos-p8");
        char *maps = slurp_maps();
        CHECK(maps != NULL, "eos-p8: slurp /proc/self/maps");
        if (maps) {
#ifdef _WIN64
            check_main_exe_vmas(maps, "eos-p8");
            check_core_dlls_all_sections(maps, "eos-p8");
#else
            CHECK(strstr(maps, "/ntdll.so") == NULL, "eos-p8 i386: ntdll.so unexpectedly preloaded");
#endif
            free(maps);
        }
#ifdef _WIN64
        FARPROC got = GetProcAddress((HMODULE)(uintptr_t)0xe08, "");
        CHECK(got == (FARPROC)(uintptr_t)0x1440e08ULL,
              "eos-p8: GetProcAddress(0xe08, \"\") = %p (want 0x1440e08)", (void *)got);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        int32_t (WINAPI *ny)(void) = nt ? (int32_t (WINAPI *)(void))(void *)GetProcAddress(nt, "NtYieldExecution") : NULL;
        int32_t yr = ny ? ny() : 0;
        CHECK(yr == 0x1440E081, "eos-p8: NtYieldExecution() = 0x%x (want 0x1440E081)", (unsigned)yr);
#endif
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (!g_fail && argc < 2) printf("TEST_P0_BODYCAM_EAC_P8_1440 OK\n");
    return g_fail ? 1 : 0;
}
#endif
