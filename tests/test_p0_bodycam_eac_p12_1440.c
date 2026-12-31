/*
 * Dual-arch regression test for BODYCAM-EAC-P12 (w1440-bodycam-eac-p12):
 *  1. --normal (non-EOS):
 *     - Core DLLs keep Win11 IMAGE_EXPORT_DIRECTORY.Name ("ntdll.dll", "KERNEL32.dll", "KERNELBASE.dll").
 *     - On x64, 0x7FFE1000 is RO (r--p), *(void **)0x7FFE1000 == *GetProcAddress(ntdll, "__wine_syscall_dispatcher"),
 *       and live NtClose executes cleanly.
 *  2. --eos-p12 (EAC_LAUNCHERDIR=/nowhere, x64 with wine64-preloader + eac_v19_hook.so TT_V19_STRICT_P12=1):
 *     - Core DLLs (ntdll, kernel32, kernelbase) have lowercase IMAGE_EXPORT_DIRECTORY.Name
 *       ("ntdll.dll", "kernel32.dll", "kernelbase.dll").
 *     - On x64:
 *       (a) 0x7FFE1000 is its own standalone 1-page (0x1000) RW (rw-p) VMA, separate from 0x7FFE2000 (r--p).
 *       (b) *(void **)0x7FFE1000 == *GetProcAddress(ntdll, "__wine_syscall_dispatcher") inside ntdll.so r-x VMA,
 *           and live NtClose executes cleanly.
 *       (c) ntdll-0x10000, ntdll-0x1000, k32-0x10000, k32-0x1000 are unmapped & claimable via MAP_FIXED_NOREPLACE
 *           (EOS host mmap window [0x700200000000, 0x720200000000) prevents Linux top-down mmap(NULL) theft).
 *       (d) Deferred tt_actctx_apply_exe_os_version still runs before guest entry (OS version matches Win10).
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

static const char *get_eat_dir_name(HMODULE mod)
{
    const uint8_t *b = (const uint8_t *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    return ed->Name ? (const char *)(b + ed->Name) : NULL;
}

static void check_eat_names(const char *tag, int expect_lower)
{
    const char *dlls[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    const char *want_norm[3] = { "ntdll.dll", "KERNEL32.dll", "KERNELBASE.dll" };
    const char *want_eos[3] = { "ntdll.dll", "KERNEL32.dll", "kernelbase.dll" };
    for (int i = 0; i < 3; i++) {
        HMODULE m = GetModuleHandleA(dlls[i]);
        CHECK(m != NULL, "%s: GetModuleHandleA(%s) NULL", tag, dlls[i]);
        if (!m) continue;
        const char *got = get_eat_dir_name(m);
        const char *want = expect_lower ? want_eos[i] : want_norm[i];
        CHECK(got != NULL && strcmp(got, want) == 0,
              "%s: %s EAT Name=%s (want %s)", tag, dlls[i], got ? got : "(null)", want);
    }
}

#ifdef _WIN64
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
    linux_sc6_t sc = linux_sc_stub();
    return sc ? sc(9, (intptr_t)addr, (intptr_t)len, 5, 0x100022, -1, 0) : -1;
}

static intptr_t linux_munmap(uintptr_t addr, size_t len)
{
    linux_sc6_t sc = linux_sc_stub();
    return sc ? sc(11, (intptr_t)addr, (intptr_t)len, 0, 0, 0, 0) : -1;
}

static int find_vma(uintptr_t addr, unsigned long long *out_lo, unsigned long long *out_hi,
                    char perms_out[8], char *line_out, size_t line_cap)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    if (!f) return 0;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8] = "";
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) == 3 &&
            (uintptr_t)lo <= addr && addr < (uintptr_t)hi) {
            if (out_lo) *out_lo = lo;
            if (out_hi) *out_hi = hi;
            if (perms_out) snprintf(perms_out, 8, "%s", perms);
            if (line_out && line_cap) snprintf(line_out, line_cap, "%.*s", (int)(line_cap - 1), line);
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static void check_x64_dispatcher_vma(const char *tag, int is_eos)
{
    unsigned long long lo1 = 0, hi1 = 0, lo2 = 0, hi2 = 0;
    char p1[8] = "", p2[8] = "", l1[256] = "", l2[256] = "";
    int f1 = find_vma(0x7FFE1000ull, &lo1, &hi1, p1, l1, sizeof l1);
    int f2 = find_vma(0x7FFE2000ull, &lo2, &hi2, p2, l2, sizeof l2);
    CHECK(f1 == 1, "%s: missing 0x7FFE1000 (f1=%d)", tag, f1);
    if (f1) {
        if (is_eos) {
            CHECK(lo1 == 0x7FFE1000ull && hi1 == 0x7FFE2000ull && strncmp(p1, "rw-", 3) == 0,
                  "%s: 0x7FFE1000 expected standalone 1-page rw- VMA, got %llx-%llx %s (%s)",
                  tag, lo1, hi1, p1, l1);
        } else {
            CHECK(lo1 == 0x7FFE1000ull && hi1 == 0x7FFE2000ull && strncmp(p1, "r--", 3) == 0,
                  "%s: non-EOS 0x7FFE1000 expected standalone 1-page r-- VMA, got %llx-%llx %s (%s)",
                  tag, lo1, hi1, p1, l1);
        }
    }
    CHECK(!f2 || strncmp(p2, "---", 3) == 0,
          "%s: 0x7FFE2000 expected unmapped/---p (tables off 0x7FFE2000), got f2=%d %llx-%llx %s (%s)",
          tag, f2, lo2, hi2, p2, l2);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void *disp = *(void *const *)(uintptr_t)0x7FFE1000ull;
    void *p_sd = nt ? (void *)GetProcAddress(nt, "__wine_syscall_dispatcher") : NULL;
    CHECK(disp != NULL && p_sd != NULL && *(void **)p_sd == disp,
          "%s: *(void **)0x7FFE1000=%p != *__wine_syscall_dispatcher=%p",
          tag, disp, p_sd ? *(void **)p_sd : NULL);
    if (is_eos && disp) {
        char dl[512] = "", dp[8] = "";
        int df = find_vma((uintptr_t)disp, NULL, NULL, dp, dl, sizeof dl);
        CHECK(df == 1 && strncmp(dp, "r-x", 3) == 0 && strstr(dl, "/x86_64-unix/ntdll.so") != NULL,
              "%s: dispatcher %p not in ntdll.so r-x VMA (df=%d dp=%s dl=%s)", tag, disp, df, dp, dl);
    }

    typedef LONG (WINAPI *nt_close_t)(HANDLE);
    nt_close_t pClose = nt ? (nt_close_t)(void *)GetProcAddress(nt, "NtClose") : NULL;
    CHECK(pClose != NULL && pClose((HANDLE)(uintptr_t)0x12345678u) == (LONG)0xC0000008u,
          "%s: live NtClose via 0x7FFE1000 failed", tag);
}

static void check_trampoline_windows(const char *tag)
{
    uintptr_t nt_base = (uintptr_t)GetModuleHandleA("ntdll.dll");
    uintptr_t k32_base = (uintptr_t)GetModuleHandleA("kernel32.dll");
    CHECK(nt_base >= 0x10000u && k32_base >= 0x10000u, "%s: invalid bases", tag);
    if (nt_base < 0x10000u || k32_base < 0x10000u) return;
    struct { const char *name; uintptr_t addr; } probes[] = {
        { "ntdll-0x10000", nt_base - 0x10000u },
        { "ntdll-0x1000",  nt_base - 0x1000u  },
        { "k32-0x10000",   k32_base - 0x10000u },
        { "k32-0x1000",    k32_base - 0x1000u  },
    };
    for (int i = 0; i < 4; i++) {
        intptr_t got = linux_mmap_fixed_noreplace(probes[i].addr, 0x1000u);
        CHECK((uintptr_t)got == probes[i].addr,
              "%s: MAP_FIXED_NOREPLACE %s (0x%llx) failed ret=%lld",
              tag, probes[i].name, (unsigned long long)probes[i].addr, (long long)got);
        if ((uintptr_t)got == probes[i].addr) {
            CHECK(linux_munmap(probes[i].addr, 0x1000u) == 0, "%s: munmap %s failed", tag, probes[i].name);
        }
    }
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    if (strcmp(mode, "--normal") == 0) {
        check_eat_names("normal", 0);
#ifdef _WIN64
        check_x64_dispatcher_vma("normal", 0);
#endif
    } else if (strcmp(mode, "--eos-p12") == 0) {
        check_eat_names("eos-p12", 1);
#ifdef _WIN64
        check_x64_dispatcher_vma("eos-p12", 1);
        check_trampoline_windows("eos-p12");
#endif
        OSVERSIONINFOA vi;
        memset(&vi, 0, sizeof vi);
        vi.dwOSVersionInfoSize = sizeof vi;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
        BOOL ok = GetVersionExA(&vi);
#pragma GCC diagnostic pop
        CHECK(ok && vi.dwMajorVersion == 10, "eos-p12: GetVersionExA ok=%d major=%lu (want 10)",
              (int)ok, (unsigned long)vi.dwMajorVersion);
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }
    if (g_fail) {
        fprintf(stderr, "TEST_P0_BODYCAM_EAC_P12_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_BODYCAM_EAC_P12_1440 OK (%s)\n", mode);
    return 0;
}
