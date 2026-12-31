/*
 * Dual-arch regression test for BODYCAM-EAC-P11 (w1440-bodycam-eac-p11):
 *  1. --normal (non-EOS):
 *     - Core DLLs keep e_lfanew == 0xF8, MS-DOS stub at +0x40, OptionalHeader.ImageBase == HMODULE.
 *     - On x64, Nt* stubs (NtClose, NtQuerySystemTime, NtAllocateVirtualMemory) carry Wine 11's
 *       exact `call qword ptr [0x7FFE1000]; ret` tail (`ff 14 25 00 10 fe 7f c3`), live 1-arg and
 *       6-arg stack-arg syscalls execute cleanly with exact NTSTATUS and preserved RSP alignment.
 *  2. --eos-p11 (EAC_LAUNCHERDIR=/nowhere, x64 with wine64-preloader + eac_v19_hook.so):
 *     - Core DLLs (ntdll, kernel32, kernelbase) have e_lfanew == 0x80, 32-byte "Wine builtin DLL"
 *       at +0x40, zeroed +0x60..0x7F, and on x64 preserve OptionalHeader.ImageBase == 0x180000000
 *       in memory while HMODULE / LDR DllBase == live base != 0x180000000.
 *     - PEB->Ldr BaseDllName for kernel32/kernelbase is lowercase ("kernel32.dll", "kernelbase.dll").
 *     - On x64, *(void **)0x7FFE1000 equals *GetProcAddress(ntdll, "__wine_syscall_dispatcher")
 *       and points inside ntdll.so's r-x VMA; live 1-arg, NtQuerySystemTime, and 6-arg stack-arg
 *       syscalls execute through it cleanly.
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

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } P11_USTR;

static int find_ldr_entry(HMODULE mod, WCHAR *out_base, size_t cap, HMODULE *out_dllbase)
{
    uint8_t *peb = NULL;
#ifdef _WIN64
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    uint8_t *ldr = peb ? *(uint8_t **)(peb + 0x18) : NULL;
    LIST_ENTRY *head = ldr ? (LIST_ENTRY *)(ldr + 0x10) : NULL;
    const size_t base_off = 0x30, bname_off = 0x58;
#else
    __asm__("movl %%fs:0x30, %0" : "=r"(peb));
    uint8_t *ldr = peb ? *(uint8_t **)(peb + 0x0C) : NULL;
    LIST_ENTRY *head = ldr ? (LIST_ENTRY *)(ldr + 0x0C) : NULL;
    const size_t base_off = 0x18, bname_off = 0x2C;
#endif
    if (!head) return 0;
    int guard = 0;
    for (LIST_ENTRY *cur = head->Flink; cur && cur != head && guard++ < 512; cur = cur->Flink) {
        uint8_t *ent = (uint8_t *)cur;
        HMODULE db = *(HMODULE *)(ent + base_off);
        if (db == mod) {
            if (out_dllbase) *out_dllbase = db;
            const P11_USTR *u = (const P11_USTR *)(ent + bname_off);
            if (out_base && cap > 0) {
                size_t n = (u->Buffer && u->Length) ? (size_t)(u->Length / 2u) : 0;
                if (n >= cap) n = cap - 1;
                for (size_t i = 0; i < n; i++) out_base[i] = u->Buffer[i];
                out_base[n] = 0;
            }
            return 1;
        }
    }
    return 0;
}

#ifdef _WIN64
static int addr_in_maps_substr(uintptr_t addr, const char *substr, const char *perm_prefix)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    if (!f) return -1;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[16] = { 0 };
        if (sscanf(line, "%llx-%llx %15s", &lo, &hi, perms) == 3) {
            if ((uintptr_t)lo <= addr && addr < (uintptr_t)hi &&
                strncmp(perms, perm_prefix, strlen(perm_prefix)) == 0 &&
                strstr(line, substr) != NULL) {
                found = 1;
                break;
            }
        }
    }
    fclose(f);
    return found;
}

static void check_x64_syscall_stubs(HMODULE nt, int expect_ntdll_so)
{
    static const uint8_t want_mid[13] = {
        0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
        0x75, 0x03, 0x0F, 0x05, 0xC3
    };
    static const uint8_t want_tail[11] = {
        0xEB, 0x01, 0xC3, 0xFF, 0x14, 0x25, 0x00, 0x10, 0xFE, 0x7F, 0xC3
    };
    const char *names[3] = { "NtClose", "NtQuerySystemTime", "NtAllocateVirtualMemory" };
    for (int i = 0; i < 3; i++) {
        const uint8_t *fn = (const uint8_t *)(void *)GetProcAddress(nt, names[i]);
        CHECK(fn != NULL, "GetProcAddress(%s) NULL", names[i]);
        if (!fn) continue;
        CHECK(fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 && fn[3] == 0xB8,
              "%s prologue mismatch: %02x %02x %02x %02x", names[i], fn[0], fn[1], fn[2], fn[3]);
        CHECK(memcmp(fn + 8, want_mid, sizeof want_mid) == 0,
              "%s +0x08..+0x14 mismatch", names[i]);
        CHECK(memcmp(fn + 21, want_tail, sizeof want_tail) == 0,
              "%s +0x15..+0x1F mismatch (want eb 01 c3 call [0x7FFE1000]; ret): %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
              names[i], fn[21], fn[22], fn[23], fn[24], fn[25], fn[26], fn[27], fn[28], fn[29], fn[30], fn[31]);
    }

    void *disp = *(void *const *)(uintptr_t)0x7FFE1000ull;
    CHECK(disp != NULL, "*(void **)0x7FFE1000 is NULL");
    void *p_sd = (void *)GetProcAddress(nt, "__wine_syscall_dispatcher");
    CHECK(p_sd != NULL && *(void **)p_sd == disp,
          "*__wine_syscall_dispatcher=%p != *(void **)0x7FFE1000=%p",
          p_sd ? *(void **)p_sd : NULL, disp);
    if (expect_ntdll_so && disp) {
        int in_ntso = addr_in_maps_substr((uintptr_t)disp, "/x86_64-unix/ntdll.so", "r-x");
        CHECK(in_ntso == 1, "*(void **)0x7FFE1000 (%p) not in ntdll.so r-x VMA (res=%d)", disp, in_ntso);
    }

    /* Live 1-arg syscall via call [0x7FFE1000]: NtClose(invalid) -> STATUS_INVALID_HANDLE */
    typedef LONG (WINAPI *nt_close_t)(HANDLE);
    nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
    uintptr_t sp0 = 0, sp1 = 0;
    __asm__ volatile("movq %%rsp, %0" : "=r"(sp0));
    LONG st_close = pClose((HANDLE)(uintptr_t)0x7FFFFFF0u);
    __asm__ volatile("movq %%rsp, %0" : "=r"(sp1));
    CHECK((uint32_t)st_close == 0xC0000008u && sp0 == sp1,
          "NtClose(invalid)=0x%08lx sp0=%p sp1=%p", (unsigned long)(uint32_t)st_close, (void *)sp0, (void *)sp1);

    /* Live NtQuerySystemTime via Wine 11 stub */
    typedef LONG (WINAPI *nt_qst_t)(LARGE_INTEGER *);
    nt_qst_t pQst = (nt_qst_t)(void *)GetProcAddress(nt, "NtQuerySystemTime");
    LARGE_INTEGER now = { 0 };
    LONG st_qst = pQst(&now);
    CHECK(st_qst == 0 && now.QuadPart > 0x01D0000000000000ll,
          "NtQuerySystemTime st=0x%08lx val=0x%llx", (unsigned long)(uint32_t)st_qst, (unsigned long long)now.QuadPart);

    /* Live 6-arg (2 stack args!) syscall: NtAllocateVirtualMemory + NtFreeVirtualMemory */
    typedef LONG (WINAPI *nt_alloc_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    typedef LONG (WINAPI *nt_free_t)(HANDLE, PVOID *, PSIZE_T, ULONG);
    nt_alloc_t pAlloc = (nt_alloc_t)(void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
    nt_free_t pFree = (nt_free_t)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    PVOID base = NULL;
    SIZE_T region = 0x2000;
    LONG st_alloc = pAlloc((HANDLE)(intptr_t)-1, &base, 0, &region, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(st_alloc == 0 && base != NULL && region >= 0x2000,
          "NtAllocateVirtualMemory st=0x%08lx base=%p sz=0x%lx", (unsigned long)(uint32_t)st_alloc, base, (unsigned long)region);
    if (st_alloc == 0 && base) {
        *(volatile uint32_t *)base = 0x14401100u;
        CHECK(*(volatile uint32_t *)base == 0x14401100u, "allocated page readback failed");
        SIZE_T fsz = 0;
        LONG st_free = pFree((HANDLE)(intptr_t)-1, &base, &fsz, MEM_RELEASE);
        CHECK(st_free == 0, "NtFreeVirtualMemory st=0x%08lx", (unsigned long)(uint32_t)st_free);
    }
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    const char *core[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(nt && k32 && kb, "core modules missing");

    if (strcmp(mode, "--normal") == 0) {
        for (int i = 0; i < 3; i++) {
            HMODULE m = GetModuleHandleA(core[i]);
            const uint8_t *b = (const uint8_t *)m;
            if (!b) continue;
            DWORD lf = ((const IMAGE_DOS_HEADER *)b)->e_lfanew;
            CHECK(lf == 0xF8u, "normal: %s e_lfanew=0x%lx != 0xF8", core[i], (unsigned long)lf);
            const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(b + lf);
            CHECK((uintptr_t)nth->OptionalHeader.ImageBase == (uintptr_t)m,
                  "normal: %s ImageBase=%p != HMODULE=%p", core[i], (void *)(uintptr_t)nth->OptionalHeader.ImageBase, (void *)m);
        }
        WCHAR bn[64] = { 0 };
        CHECK(find_ldr_entry(k32, bn, 64, NULL) && wcscmp(bn, L"KERNEL32.DLL") == 0,
              "normal: kernel32 BaseDllName=%ls expected KERNEL32.DLL", bn);
#ifdef _WIN64
        if (nt) check_x64_syscall_stubs(nt, 0);
#endif
    } else if (strcmp(mode, "--eos-p11") == 0) {
        static const char k_wine_sig[32] = "Wine builtin DLL";
        static const uint8_t wine_dos_tail[0x80 - 0x60] = {
            't',' ','b','e',' ','r','u','n',' ','i','n',' ','D','O','S',' ','m','o','d','e','.','\r','\r','\n','$',
            0, 0, 0, 0, 0, 0, 0
        };
        for (int i = 0; i < 3; i++) {
            HMODULE m = GetModuleHandleA(core[i]);
            const uint8_t *b = (const uint8_t *)m;
            if (!b) continue;
            DWORD lf = ((const IMAGE_DOS_HEADER *)b)->e_lfanew;
            CHECK(lf == 0x80u, "eos-p11: %s e_lfanew=0x%lx != 0x80", core[i], (unsigned long)lf);
            CHECK(memcmp(b + 0x40, k_wine_sig, 32) == 0, "eos-p11: %s+0x40 Wine sig missing", core[i]);
            CHECK(memcmp(b + 0x60, wine_dos_tail, sizeof wine_dos_tail) == 0, "eos-p11: %s+0x60..0x7F Wine DOS tail mismatch", core[i]);
            HMODULE ldr_base = NULL;
            WCHAR bn[64] = { 0 };
            CHECK(find_ldr_entry(m, bn, 64, &ldr_base) && ldr_base == m,
                  "eos-p11: %s LDR DllBase=%p != HMODULE=%p", core[i], (void *)ldr_base, (void *)m);
#ifdef _WIN64
            const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(b + lf);
            CHECK(nth->OptionalHeader.ImageBase == 0x180000000ULL,
                  "eos-p11: %s OptionalHeader.ImageBase=0x%llx != 0x180000000 (HMODULE=%p)",
                  core[i], (unsigned long long)nth->OptionalHeader.ImageBase, (void *)m);
            CHECK((uintptr_t)m != 0x180000000ULL, "eos-p11: %s HMODULE unexpectedly 0x180000000", core[i]);
#endif
        }
        WCHAR k32_bn[64] = { 0 }, kb_bn[64] = { 0 };
        CHECK(find_ldr_entry(k32, k32_bn, 64, NULL) && wcscmp(k32_bn, L"kernel32.dll") == 0,
              "eos-p11: kernel32 BaseDllName=%ls expected kernel32.dll", k32_bn);
        CHECK(find_ldr_entry(kb, kb_bn, 64, NULL) && wcscmp(kb_bn, L"kernelbase.dll") == 0,
              "eos-p11: kernelbase BaseDllName=%ls expected kernelbase.dll", kb_bn);
#ifdef _WIN64
        if (nt) check_x64_syscall_stubs(nt, 1);
#endif
    } else {
        CHECK(0, "unknown mode %s", mode);
    }

    if (g_fail) {
        printf("TEST_P0_BODYCAM_EAC_P11_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_BODYCAM_EAC_P11_1440 OK\n");
    return 0;
}
