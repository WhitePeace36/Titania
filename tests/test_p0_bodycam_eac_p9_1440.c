/*
 * Dual-arch regression test for BODYCAM-EAC-P9 (w1440-p0-bodycam-eac-p9):
 *  - Built with -Wl,--file-alignment,4096, static import p9_static_dep_1440.dll,
 *    an untouched 4 KiB-aligned .data page, and an untouched RWX section (.rwxp9).
 *  1. --normal (no EAC_LAUNCHERDIR):
 *     - Static import, .data, .rwxp9, and PEB->Ldr integrity work cleanly;
 *       on x64 core DLLs stay in normal high range (>= 0x700000000000) and ntdll.so is not preloaded.
 *  2. --eos-p9 (EAC_LAUNCHERDIR=/nowhere + ROLE=5 eac_v19_hook.so with TT_V19_STRICT_P6=1 TT_V19_LOG_LDR=1):
 *     - x64:
 *       (a) page_prot() fix: BEFORE any write, main EXE untouched .data VMA is ALREADY "rw-"
 *           and untouched RWX section (.rwxp9) VMA is ALREADY "rwx" (not downgraded to "r--"/"r-x")!
 *       (b) Writing untouched .data and patching/executing .rwxp9 succeed cleanly.
 *       (c) Transient PEB->Ldr staging: run_tests.sh asserts exact Proton-ordered PEB->Ldr at
 *           ntdll/kernel32/kernelbase header mmaps; main() verifies full doubly-linked PEB->Ldr
 *           (InLoad, InMemory, InInitialization) is restored losslessly with zero corruption.
 *       (d) Core DLLs (ntdll, kernel32, kernelbase) sit in Proton's < 0x700000000000 range.
 *       (e) EAC v1.9.0 Proton detours (GetProcAddress(0xe08,"")==0x1440e08, NtYieldExecution()==0x1440E081)
 *           succeed cleanly; run_tests.sh also asserts ntdll.so DT_SYMBOLIC, RTLD_NOW (non-global),
 *           and Proton 11.0 dynamic export set.
 *     - i386: clean smoke pass + ntdll.so not preloaded.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef P9_DEP_DLL
static volatile uint32_t g_p9_dep_bias = 0x1440u;

__declspec(dllexport) uint32_t WINAPI p9_dep_add(uint32_t a, uint32_t b)
{
    return a + b + g_p9_dep_bias;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) g_p9_dep_bias += 9u;
    return TRUE;
}
#else
__declspec(dllimport) uint32_t WINAPI p9_dep_add(uint32_t a, uint32_t b);

/* Own 4 KiB page in .data that MUST stay untouched until after /proc/self/maps check. */
static volatile uint32_t g_p9_untouched_data[1024] __attribute__((aligned(4096))) = { 0x14409901u, 0x14409902u };

#ifdef _WIN64
/* Dedicated RWX section (.rwxp9) holding a tiny ret-immediate function; untouched until after maps check. */
__asm__(
    ".section .rwxp9,\"awx\"\n"
    ".balign 4096\n"
    ".globl p9_rwx_stub\n"
    "p9_rwx_stub:\n"
    "  movl $0x14409001, %eax\n"
    "  ret\n"
    ".space 4090, 0x90\n"
    ".text\n"
);
extern uint32_t p9_rwx_stub(void);
#endif

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } P9_USTR;

static int ustr_ieq_ascii(const P9_USTR *u, const char *s)
{
    size_t sl = strlen(s);
    if (!u || !u->Buffer || u->Length != sl * 2u) return 0;
    for (size_t i = 0; i < sl; i++) {
        uint16_t a = u->Buffer[i], b = (unsigned char)s[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
    }
    return 1;
}

static void check_ldr_list(LIST_ENTRY *head, size_t link_off, const char *list_name, int expect_exe, int expect_dep)
{
    int count = 0, saw_exe = 0, saw_nt = 0, saw_k32 = 0, saw_kb = 0, saw_dep = 0;
    LIST_ENTRY *prev = head;
    for (LIST_ENTRY *cur = head->Flink; cur && cur != head && count < 512; cur = cur->Flink) {
        CHECK(cur->Blink == prev, "%s: broken Blink at node %d", list_name, count);
        uint8_t *ent = (uint8_t *)cur - link_off;
#ifdef _WIN64
        const P9_USTR *bn = (const P9_USTR *)(ent + 0x58);
#else
        const P9_USTR *bn = (const P9_USTR *)(ent + 0x2C);
#endif
        if (ustr_ieq_ascii(bn, "test_p0_bodycam_eac_p9_1440.exe")) saw_exe = 1;
        if (ustr_ieq_ascii(bn, "ntdll.dll")) saw_nt = 1;
        if (ustr_ieq_ascii(bn, "kernel32.dll")) saw_k32 = 1;
        if (ustr_ieq_ascii(bn, "kernelbase.dll")) saw_kb = 1;
        if (ustr_ieq_ascii(bn, "p9_static_dep_1440.dll")) saw_dep = 1;
        prev = cur;
        count++;
    }
    CHECK(head->Blink == prev, "%s: head->Blink mismatch", list_name);
    CHECK(count >= 3 && count < 512, "%s: unexpected module count=%d", list_name, count);
    if (expect_exe) CHECK(saw_exe, "%s: missing main exe after restore", list_name);
    else CHECK(!saw_exe, "%s: main exe should not be in InInitializationOrderModuleList", list_name);
    CHECK(saw_nt && saw_k32 && saw_kb, "%s: missing core DLL (nt=%d k32=%d kb=%d)", list_name, saw_nt, saw_k32, saw_kb);
    if (expect_dep) CHECK(saw_dep, "%s: missing p9_static_dep_1440.dll after restore", list_name);

    /* Walk backward via Blink too to verify reverse symmetry. */
    int bcount = 0;
    LIST_ENTRY *next = head;
    for (LIST_ENTRY *cur = head->Blink; cur && cur != head && bcount < 512; cur = cur->Blink) {
        CHECK(cur->Flink == next, "%s: broken Flink on reverse walk at %d", list_name, bcount);
        next = cur;
        bcount++;
    }
    CHECK(bcount == count, "%s: forward count %d != reverse count %d", list_name, count, bcount);
}

static void check_peb_ldr_integrity(void)
{
    uint8_t *peb = NULL;
#ifdef _WIN64
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    uint8_t *ldr = peb ? *(uint8_t **)(peb + 0x18) : NULL;
    CHECK(ldr != NULL, "PEB->Ldr NULL");
    if (!ldr) return;
    check_ldr_list((LIST_ENTRY *)(ldr + 0x10), 0x00, "InLoad", 1, 1);
    check_ldr_list((LIST_ENTRY *)(ldr + 0x20), 0x10, "InMemory", 1, 1);
    check_ldr_list((LIST_ENTRY *)(ldr + 0x30), 0x20, "InInit", 0, 1);
#else
    __asm__("movl %%fs:0x30, %0" : "=r"(peb));
    uint8_t *ldr = peb ? *(uint8_t **)(peb + 0x0C) : NULL;
    CHECK(ldr != NULL, "PEB->Ldr NULL");
    if (!ldr) return;
    check_ldr_list((LIST_ENTRY *)(ldr + 0x0C), 0x00, "InLoad", 1, 1);
    check_ldr_list((LIST_ENTRY *)(ldr + 0x14), 0x08, "InMemory", 1, 1);
    check_ldr_list((LIST_ENTRY *)(ldr + 0x1C), 0x10, "InInit", 0, 1);
#endif
}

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
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    if (strcmp(mode, "--normal") == 0) {
        check_peb_ldr_integrity();
        CHECK(p9_dep_add(10u, 20u) == 0x1440u + 9u + 30u, "normal: static import mismatch");
        CHECK(g_p9_untouched_data[0] == 0x14409901u, "normal: initial .data corrupted");
        g_p9_untouched_data[0] = 0x14409977u;
        CHECK(g_p9_untouched_data[0] == 0x14409977u, "normal: .data write failed");
#ifdef _WIN64
        CHECK(p9_rwx_stub() == 0x14409001u, "normal: rwx stub mismatch");
        const char *ndlls[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
        for (int i = 0; i < 3; i++) {
            uintptr_t b = (uintptr_t)GetModuleHandleA(ndlls[i]);
            CHECK(b >= 0x700000000000ULL, "normal: %s base=0x%llx expected >= 0x700000000000", ndlls[i], (unsigned long long)b);
        }
        char *maps = slurp_maps();
        CHECK(maps != NULL, "normal: slurp maps");
        if (maps) {
            CHECK(strstr(maps, "/ntdll.so") == NULL, "normal: ntdll.so unexpectedly preloaded");
            free(maps);
        }
#endif
    } else if (strcmp(mode, "--eos-p9") == 0) {
        /* Check /proc/self/maps BEFORE touching g_p9_untouched_data or p9_rwx_stub! */
        char *maps = slurp_maps();
        CHECK(maps != NULL, "eos-p9: slurp maps");
        if (maps) {
#ifdef _WIN64
            const char *want = "/test_p0_bodycam_eac_p9_1440.exe";
            check_vma(maps, (uintptr_t)&g_p9_untouched_data[0], "rw-", want, "eos-p9 untouched .data must stay rw-");
            check_vma(maps, (uintptr_t)&p9_rwx_stub, "rwx", want, "eos-p9 untouched .rwxp9 must stay rwx");
#else
            CHECK(strstr(maps, "/ntdll.so") == NULL, "eos-p9 i386: ntdll.so unexpectedly preloaded");
#endif
            free(maps);
        }
        /* Now verify untouched .data and RWX section actually read/write/execute cleanly! */
        CHECK(g_p9_untouched_data[0] == 0x14409901u && g_p9_untouched_data[1] == 0x14409902u,
              "eos-p9: initial .data corrupted (0x%x)", (unsigned)g_p9_untouched_data[0]);
        g_p9_untouched_data[0] = 0x14409988u;
        CHECK(g_p9_untouched_data[0] == 0x14409988u, "eos-p9: .data write failed");
#ifdef _WIN64
        CHECK(p9_rwx_stub() == 0x14409001u, "eos-p9: initial rwx stub returned 0x%x", (unsigned)p9_rwx_stub());
        /* Patch immediate operand inside .rwxp9 directly (no VirtualProtect) to verify live RWX! */
        uint8_t *code = (uint8_t *)(void *)&p9_rwx_stub;
        CHECK(code[0] == 0xB8u, "eos-p9: unexpected rwx opcode 0x%x", (unsigned)code[0]);
        uint32_t patched_val = 0x14409002u;
        memcpy(code + 1, &patched_val, 4);
        FlushInstructionCache(GetCurrentProcess(), code, 16);
        CHECK(p9_rwx_stub() == 0x14409002u, "eos-p9: patched rwx stub returned 0x%x", (unsigned)p9_rwx_stub());

        /* Verify core DLLs placed in Proton's < 0x700000000000 range. */
        const char *cdlls[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
        for (int i = 0; i < 3; i++) {
            uintptr_t b = (uintptr_t)GetModuleHandleA(cdlls[i]);
            CHECK(b >= 0x600000000000ULL && b < 0x700000000000ULL,
                  "eos-p9: %s base=0x%llx expected in [0x600000000000, 0x700000000000)",
                  cdlls[i], (unsigned long long)b);
        }

        /* Verify EAC v1.9.0 Proton detours still land cleanly. */
        FARPROC got = GetProcAddress((HMODULE)(uintptr_t)0xe08, "");
        CHECK(got == (FARPROC)(uintptr_t)0x1440e08ULL,
              "eos-p9: GetProcAddress(0xe08, \"\") = %p (want 0x1440e08)", (void *)got);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        int32_t (WINAPI *ny)(void) = nt ? (int32_t (WINAPI *)(void))(void *)GetProcAddress(nt, "NtYieldExecution") : NULL;
        int32_t yr = ny ? ny() : 0;
        CHECK(yr == 0x1440E081, "eos-p9: NtYieldExecution() = 0x%x (want 0x1440E081)", (unsigned)yr);
#endif
        CHECK(p9_dep_add(10u, 20u) == 0x1440u + 9u + 30u, "eos-p9: static import mismatch");
        check_peb_ldr_integrity();
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (!g_fail && argc < 2) printf("TEST_P0_BODYCAM_EAC_P9_1440 OK\n");
    return g_fail ? 1 : 0;
}
#endif
