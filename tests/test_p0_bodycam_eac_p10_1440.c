/*
 * Dual-arch regression test for BODYCAM-EAC-P10 (w1440-p0-bodycam-eac-p10):
 *  1. --normal (non-EOS, TITANIA_TEST_HOOKS=1):
 *     - Core DLLs (ntdll, kernel32, kernelbase) keep standard MS-DOS stub at base + 0x40
 *       (NOT "Wine builtin DLL"), preserving non-EOS Windows anti-cheats (e.g. BDO).
 *     - ntdll.dll keeps Win11 26100 AddressOfEntryPoint == 0 in non-EOS mode.
 *     - All 7 Proton 11.0 ntdll exports resolve via GetProcAddress (and PE EAT):
 *       __wine_syscall_dispatcher & __wine_unixlib_handle in .data (non-zero in memory;
 *       __wine_unix_call(*handle, 0, NULL) safely returns STATUS_NOT_IMPLEMENTED),
 *       __wine_ctrl_routine, __wine_unix_spawnvp, wine_server_call,
 *       wine_server_fd_to_handle, wine_server_handle_to_fd in .text and safely callable.
 *     - tt_builtin_image_nt_off() (via TitaniaImageWriteTest) accepts BOTH the standard
 *       MS-DOS stub AND the Wine-signed stub at +0x40 (with e_lfanew = 0xF8), while still
 *       rejecting foreign Wine DLLs (e_lfanew = 0x80) and wrong TimeDateStamp.
 *  2. --eos-p10 (EAC_LAUNCHERDIR=/nowhere, x64 with wine64-preloader + eac_v19_hook.so TT_V19_STRICT_P10=1):
 *     - Core DLLs (ntdll, kernel32, kernelbase) carry exact 32-byte Wine builtin_signature
 *       ("Wine builtin DLL" + 16 NUL bytes) at base + 0x40 in memory!
 *     - ntdll.dll has non-zero 16-byte-aligned AddressOfEntryPoint inside .text,
 *       LDR_DATA_TABLE_ENTRY.EntryPoint == ntdll + AddressOfEntryPoint,
 *       GetModuleInformation(ntdll).EntryPoint == ntdll + AddressOfEntryPoint,
 *       valid x64 .pdata via RtlLookupFunctionEntry, and callable DllMain returning TRUE!
 *     - All 7 Proton 11.0 ntdll exports resolve and behave cleanly.
 *     - On x64, strict-P10 EAC v1.9.0 detours (GetProcAddress(0xe08,"")==0x1440e08,
 *       NtYieldExecution()==0x1440E081) succeed after verifying +0x40 Wine signature & ntdll EP.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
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

static const uint8_t k_dos_stub_prefix[14] = {
    0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21
};
static const char k_wine_sig[32] = "Wine builtin DLL";

static const IMAGE_SECTION_HEADER *find_section_for_rva(const uint8_t *base, uint32_t rva)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        uint32_t span = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + span)
            return &sec[i];
    }
    return NULL;
}

static void *find_ldr_entry_point(HMODULE mod)
{
    uint8_t *peb = NULL;
#ifdef _WIN64
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    uint8_t *ldr = peb ? *(uint8_t **)(peb + 0x18) : NULL;
    LIST_ENTRY *head = ldr ? (LIST_ENTRY *)(ldr + 0x10) : NULL;
    const size_t base_off = 0x30, ep_off = 0x38;
#else
    __asm__("movl %%fs:0x30, %0" : "=r"(peb));
    uint8_t *ldr = peb ? *(uint8_t **)(peb + 0x0C) : NULL;
    LIST_ENTRY *head = ldr ? (LIST_ENTRY *)(ldr + 0x0C) : NULL;
    const size_t base_off = 0x18, ep_off = 0x1C;
#endif
    if (!head) return NULL;
    int guard = 0;
    for (LIST_ENTRY *cur = head->Flink; cur && cur != head && guard++ < 512; cur = cur->Flink) {
        uint8_t *ent = (uint8_t *)cur;
        if (*(HMODULE *)(ent + base_off) == mod)
            return *(void **)(ent + ep_off);
    }
    return NULL;
}

static void check_7_proton_exports(HMODULE nt)
{
    const uint8_t *base = (const uint8_t *)nt;
    const char *data_names[2] = { "__wine_syscall_dispatcher", "__wine_unixlib_handle" };
    for (int i = 0; i < 2; i++) {
        void *p = (void *)GetProcAddress(nt, data_names[i]);
        CHECK(p != NULL, "GetProcAddress(ntdll, %s) returned NULL", data_names[i]);
        if (!p) continue;
        uintptr_t rva = (uintptr_t)p - (uintptr_t)base;
        const IMAGE_SECTION_HEADER *sec = find_section_for_rva(base, (uint32_t)rva);
        CHECK(sec != NULL && memcmp(sec->Name, ".data", 5) == 0,
              "%s (%p, rva=0x%lx) not in .data (sec=%.8s)",
              data_names[i], p, (unsigned long)rva, sec ? (const char *)sec->Name : "(null)");
    }

    void *p_sd = (void *)GetProcAddress(nt, "__wine_syscall_dispatcher");
    if (p_sd) {
        void *disp = *(void **)p_sd;
        CHECK(disp != NULL, "*__wine_syscall_dispatcher is NULL");
    }

    void *p_uh = (void *)GetProcAddress(nt, "__wine_unixlib_handle");
    typedef LONG (WINAPI *wine_ucall_t)(UINT64, unsigned int, void *);
    wine_ucall_t p_ucall = (wine_ucall_t)(void *)GetProcAddress(nt, "__wine_unix_call");
    if (p_uh) {
        UINT64 h = *(UINT64 *)p_uh;
        CHECK(h != 0, "*__wine_unixlib_handle is 0");
        if (p_ucall) {
            LONG st = p_ucall(h, 0, NULL);
            CHECK(st == (LONG)0xC0000002u, "__wine_unix_call(*__wine_unixlib_handle) = 0x%08lx (want STATUS_NOT_IMPLEMENTED)",
                  (unsigned long)st);
        }
    }

    const char *fn_names[5] = {
        "__wine_ctrl_routine", "__wine_unix_spawnvp",
        "wine_server_call", "wine_server_fd_to_handle", "wine_server_handle_to_fd"
    };
    for (int i = 0; i < 5; i++) {
        void *p = (void *)GetProcAddress(nt, fn_names[i]);
        CHECK(p != NULL, "GetProcAddress(ntdll, %s) returned NULL", fn_names[i]);
        if (!p) continue;
        uintptr_t rva = (uintptr_t)p - (uintptr_t)base;
        const IMAGE_SECTION_HEADER *sec = find_section_for_rva(base, (uint32_t)rva);
        CHECK(sec != NULL && memcmp(sec->Name, ".text", 5) == 0,
              "%s (%p, rva=0x%lx) not in .text (sec=%.8s)",
              fn_names[i], p, (unsigned long)rva, sec ? (const char *)sec->Name : "(null)");
    }

    typedef DWORD (WINAPI *ctrl_t)(void *);
    typedef LONG (WINAPI *spawnvp_t)(char *const *, int);
    typedef unsigned int (__cdecl *srv_call_t)(void *);
    typedef LONG (__cdecl *srv_f2h_t)(int, unsigned int, unsigned int, HANDLE *);
    typedef LONG (__cdecl *srv_h2f_t)(HANDLE, unsigned int, int *, unsigned int *);

    ctrl_t p_ctrl = (ctrl_t)(void *)GetProcAddress(nt, "__wine_ctrl_routine");
    spawnvp_t p_spawn = (spawnvp_t)(void *)GetProcAddress(nt, "__wine_unix_spawnvp");
    srv_call_t p_sc = (srv_call_t)(void *)GetProcAddress(nt, "wine_server_call");
    srv_f2h_t p_f2h = (srv_f2h_t)(void *)GetProcAddress(nt, "wine_server_fd_to_handle");
    srv_h2f_t p_h2f = (srv_h2f_t)(void *)GetProcAddress(nt, "wine_server_handle_to_fd");

    if (p_ctrl) CHECK(p_ctrl(NULL) == 0xC0000002u, "__wine_ctrl_routine ret=0x%lx", (unsigned long)p_ctrl(NULL));
    if (p_spawn) CHECK(p_spawn(NULL, 0) == (LONG)0xC0000002u, "__wine_unix_spawnvp ret");
    if (p_sc) CHECK(p_sc(NULL) == 0xC0000002u, "wine_server_call ret");
    if (p_f2h) {
        HANDLE h = (HANDLE)(uintptr_t)0x1234u;
        LONG st = p_f2h(0, 0, 0, &h);
        CHECK(st == (LONG)0xC0000002u && h == NULL, "wine_server_fd_to_handle st=0x%lx h=%p", (unsigned long)st, (void *)h);
    }
    if (p_h2f) {
        int fd = 42;
        unsigned int opts = 99;
        LONG st = p_h2f(NULL, 0, &fd, &opts);
        CHECK(st == (LONG)0xC0000002u && fd == -1 && opts == 0,
              "wine_server_handle_to_fd st=0x%lx fd=%d opts=%u", (unsigned long)st, fd, opts);
    }
}

static int put_file(const char *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, buf, len, &w, NULL) && w == len;
    CloseHandle(h);
    return ok;
}

static DWORD get_file_size(const char *path)
{
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &fad)) return 0;
    return fad.nFileSizeLow;
}

static void check_image_nt_off_recognition(void)
{
    typedef DWORD (WINAPI *iw_t)(const char *, const char *);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    iw_t iw = (iw_t)(void *)GetProcAddress(k32, "TitaniaImageWriteTest");
    CHECK(iw != NULL, "TitaniaImageWriteTest missing (run with TITANIA_TEST_HOOKS=1)");
    if (!iw) return;

    char tmp[MAX_PATH], path[MAX_PATH];
    DWORD tl = GetTempPathA(sizeof tmp, tmp);
    CHECK(tl > 0 && tl < sizeof tmp - 32, "GetTempPathA failed");
    snprintf(path, sizeof path, "%sp10_ntoff_%lu.dll", tmp, (unsigned long)GetCurrentProcessId());

    /* Baseline: copy kernel32's live page 0 (standard MS-DOS stub, e_lfanew = 0xF8). */
    uint8_t hdr[0x400];
    memcpy(hdr, (const uint8_t *)k32, sizeof hdr);
    DWORD lf = ((const IMAGE_DOS_HEADER *)hdr)->e_lfanew;
    CHECK(lf == 0xF8u, "expected e_lfanew=0xF8, got 0x%lx", (unsigned long)lf);

    /* 1. Standard MS-DOS stub -> recognized as Titania image -> replaced with full kernel32 image (> 0x400 B). */
    CHECK(put_file(path, hdr, sizeof hdr), "write ms-dos stub hdr");
    CHECK(iw(path, "kernel32") == 1, "TitaniaImageWriteTest(ms-dos)");
    DWORD sz1 = get_file_size(path);
    CHECK(sz1 > sizeof hdr, "ms-dos stub header not recognized by tt_builtin_image_nt_off (sz=%lu)", (unsigned long)sz1);

    /* 2. Wine-signed stub ("Wine builtin DLL" + 16 NULs at +0x40, zeroed +0x60..0xF7, e_lfanew = 0xF8) -> ALSO recognized! */
    uint8_t whdr[0x400];
    memcpy(whdr, hdr, sizeof whdr);
    memcpy(whdr + 0x40, k_wine_sig, sizeof k_wine_sig);
    memset(whdr + 0x60, 0, lf - 0x60);
    CHECK(put_file(path, whdr, sizeof whdr), "write wine-signed stub hdr");
    CHECK(iw(path, "kernel32") == 1, "TitaniaImageWriteTest(wine-signed)");
    DWORD sz2 = get_file_size(path);
    CHECK(sz2 == sz1 && sz2 > sizeof whdr, "wine-signed header not recognized by tt_builtin_image_nt_off (sz=%lu)", (unsigned long)sz2);

    /* 2b. Mangled Wine-signed header with leftover DOS stub tail at +0x60 -> MUST be rejected! */
    uint8_t badtail[0x400];
    memcpy(badtail, hdr, sizeof badtail);
    memcpy(badtail + 0x40, k_wine_sig, sizeof k_wine_sig);
    CHECK(put_file(path, badtail, sizeof badtail), "write badtail wine hdr");
    CHECK(iw(path, "kernel32") == 1, "TitaniaImageWriteTest(badtail)");
    DWORD sz2b = get_file_size(path);
    CHECK(sz2b == sizeof badtail, "mangled +0x60 tail Wine header was wrongly overwritten (sz=%lu)", (unsigned long)sz2b);

    /* 2c. Wine-signed header with Wine 11 e_lfanew = 0x80 -> ALSO recognized! */
    uint8_t whdr80[0x400];
    memcpy(whdr80, whdr, sizeof whdr80);
    memmove(whdr80 + 0x80, whdr + lf, sizeof whdr80 - lf);
    ((IMAGE_DOS_HEADER *)whdr80)->e_lfanew = 0x80;
    CHECK(put_file(path, whdr80, sizeof whdr80), "write wine80 stub hdr");
    CHECK(iw(path, "kernel32") == 1, "TitaniaImageWriteTest(wine80)");
    DWORD sz2c = get_file_size(path);
    CHECK(sz2c == sz1 && sz2c > sizeof whdr80, "wine80 header not recognized by tt_builtin_image_nt_off (sz=%lu)", (unsigned long)sz2c);

    /* 2d. Pass 20 Wine-signed header (e_lfanew = 0x80, FileAlignment = 0x1000, TimeDateStamp = TT_BUILTIN_TIMESTAMP) -> recognized! */
    uint8_t whdr80_4k[0x400];
    memcpy(whdr80_4k, whdr80, sizeof whdr80_4k);
    ((IMAGE_NT_HEADERS *)(whdr80_4k + 0x80))->OptionalHeader.FileAlignment = 0x1000;
    CHECK(put_file(path, whdr80_4k, sizeof whdr80_4k), "write wine80-4k stub hdr");
    CHECK(iw(path, "kernel32") == 1, "TitaniaImageWriteTest(wine80-4k)");
    DWORD sz2d = get_file_size(path);
    CHECK(sz2d == sz1 && sz2d > sizeof whdr80_4k, "wine80-4k header not recognized by tt_builtin_image_nt_off (sz=%lu)", (unsigned long)sz2d);

    /* 3. Foreign Wine DLL ("Wine builtin DLL" at +0x40, e_lfanew = 0x80, FileAlignment = 0x1000, foreign TimeDateStamp) -> MUST be rejected! */
    uint8_t foreign[0x400];
    memcpy(foreign, whdr80_4k, sizeof foreign);
    ((IMAGE_NT_HEADERS *)(foreign + 0x80))->FileHeader.TimeDateStamp = 0x6b045879u;
    CHECK(put_file(path, foreign, sizeof foreign), "write foreign wine hdr");
    CHECK(iw(path, "kernel32") == 1, "TitaniaImageWriteTest(foreign wine)");
    DWORD sz3 = get_file_size(path);
    CHECK(sz3 == sizeof foreign, "foreign Wine DLL (e_lfanew=0x80, FA=0x1000) was wrongly overwritten (sz=%lu)", (unsigned long)sz3);

    /* 3b. Non-Wine e_lfanew = 0xF8 with FileAlignment = 0x1000 -> MUST be rejected! */
    uint8_t badfa[0x400];
    memcpy(badfa, hdr, sizeof badfa);
    ((IMAGE_NT_HEADERS *)(badfa + lf))->OptionalHeader.FileAlignment = 0x1000;
    CHECK(put_file(path, badfa, sizeof badfa), "write bad-fa hdr");
    CHECK(iw(path, "kernel32") == 1, "TitaniaImageWriteTest(bad-fa)");
    DWORD sz3b = get_file_size(path);
    CHECK(sz3b == sizeof badfa, "non-Wine e_lfanew=0xF8 FA=0x1000 was wrongly overwritten (sz=%lu)", (unsigned long)sz3b);

    /* 4. Wine-signed header with wrong TimeDateStamp -> MUST be rejected! */
    uint8_t badts[0x400];
    memcpy(badts, whdr, sizeof badts);
    ((IMAGE_NT_HEADERS *)(badts + lf))->FileHeader.TimeDateStamp ^= 1u;
    CHECK(put_file(path, badts, sizeof badts), "write bad-ts wine hdr");
    CHECK(iw(path, "kernel32") == 1, "TitaniaImageWriteTest(bad-ts)");
    DWORD sz4 = get_file_size(path);
    CHECK(sz4 == sizeof badts, "bad-TimeDateStamp Wine header was wrongly overwritten (sz=%lu)", (unsigned long)sz4);

    DeleteFileA(path);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    const char *core[3] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) NULL");

    if (strcmp(mode, "--normal") == 0) {
        for (int i = 0; i < 3; i++) {
            const uint8_t *b = (const uint8_t *)GetModuleHandleA(core[i]);
            CHECK(b != NULL, "normal: %s NULL", core[i]);
            if (!b) continue;
            CHECK(memcmp(b + 0x40, k_dos_stub_prefix, sizeof k_dos_stub_prefix) == 0,
                  "normal: %s+0x40 missing standard MS-DOS stub", core[i]);
            CHECK(memcmp(b + 0x40, "Wine builtin DLL", 16) != 0,
                  "normal: %s+0x40 unexpectedly carries Wine builtin DLL", core[i]);
        }
        if (nt) {
            const uint8_t *nb = (const uint8_t *)nt;
            const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(nb + ((const IMAGE_DOS_HEADER *)nb)->e_lfanew);
            CHECK(nth->OptionalHeader.AddressOfEntryPoint == 0,
                  "normal: ntdll AddressOfEntryPoint=0x%lx expected 0",
                  (unsigned long)nth->OptionalHeader.AddressOfEntryPoint);
            check_7_proton_exports(nt);
        }
        check_image_nt_off_recognition();
    } else if (strcmp(mode, "--eos-p10") == 0) {
        static const uint8_t wine_dos_tail[0x80 - 0x60] = {
            't',' ','b','e',' ','r','u','n',' ','i','n',' ','D','O','S',' ','m','o','d','e','.','\r','\r','\n','$',
            0, 0, 0, 0, 0, 0, 0
        };
        for (int i = 0; i < 3; i++) {
            const uint8_t *b = (const uint8_t *)GetModuleHandleA(core[i]);
            CHECK(b != NULL, "eos-p10: %s NULL", core[i]);
            if (!b) continue;
            CHECK(((const IMAGE_DOS_HEADER *)b)->e_lfanew == 0x80,
                  "eos-p10: %s e_lfanew=0x%lx expected 0x80", core[i], (unsigned long)((const IMAGE_DOS_HEADER *)b)->e_lfanew);
            CHECK(memcmp(b + 0x40, k_wine_sig, sizeof k_wine_sig) == 0,
                  "eos-p10: %s+0x40 missing 32-byte Wine builtin DLL signature", core[i]);
            CHECK(memcmp(b + 0x60, wine_dos_tail, sizeof wine_dos_tail) == 0,
                  "eos-p10: %s+0x60..0x7F Wine DOS tail mismatch (first byte 0x%02x)", core[i], (unsigned)b[0x60]);
        }
        if (nt) {
            const uint8_t *nb = (const uint8_t *)nt;
            const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(nb + ((const IMAGE_DOS_HEADER *)nb)->e_lfanew);
            DWORD ep_rva = nth->OptionalHeader.AddressOfEntryPoint;
            CHECK(ep_rva != 0 && (ep_rva & 15u) == 0,
                  "eos-p10: ntdll AddressOfEntryPoint=0x%lx expected non-zero 16B-aligned", (unsigned long)ep_rva);
            const IMAGE_SECTION_HEADER *sec = find_section_for_rva(nb, ep_rva);
            CHECK(sec != NULL && memcmp(sec->Name, ".text", 5) == 0,
                  "eos-p10: ntdll EP 0x%lx not in .text", (unsigned long)ep_rva);
            void *want_ep = (void *)(nb + ep_rva);
            void *ldr_ep = find_ldr_entry_point(nt);
            CHECK(ldr_ep == want_ep, "eos-p10: ntdll LDR EntryPoint=%p != base+EP=%p", ldr_ep, want_ep);
            MODULEINFO mi;
            memset(&mi, 0, sizeof mi);
            CHECK(GetModuleInformation(GetCurrentProcess(), nt, &mi, sizeof mi) && mi.EntryPoint == want_ep,
                  "eos-p10: GetModuleInformation(ntdll).EntryPoint=%p != %p", mi.EntryPoint, want_ep);
#ifdef _WIN64
            DWORD64 img_base = 0;
            PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)want_ep, &img_base, NULL);
            CHECK(rf != NULL && img_base == (DWORD64)(uintptr_t)nt,
                  "eos-p10: RtlLookupFunctionEntry(ntdll EP) rf=%p base=%p", (void *)rf, (void *)(uintptr_t)img_base);
#endif
            typedef BOOL (WINAPI *dllmain_t)(HINSTANCE, DWORD, LPVOID);
            dllmain_t dm = (dllmain_t)want_ep;
            CHECK(dm((HINSTANCE)nt, DLL_THREAD_ATTACH, NULL) == TRUE, "eos-p10: ntdll DllMain did not return TRUE");
            check_7_proton_exports(nt);
        }
#ifdef _WIN64
        /* Verify strict-P10 EAC v1.9.0 detours succeeded. */
        FARPROC p_det = GetProcAddress((HMODULE)(uintptr_t)0xe08u, "");
        CHECK((uintptr_t)p_det == (uintptr_t)0x1440e08u,
              "eos-p10: GetProcAddress(0xe08,\"\")=%p expected 0x1440e08", (void *)p_det);
        typedef LONG (WINAPI *nt_yield_t)(void);
        nt_yield_t p_ny = (nt_yield_t)(void *)GetProcAddress(nt, "NtYieldExecution");
        CHECK(p_ny != NULL, "eos-p10: NtYieldExecution missing");
        if (p_ny) {
            LONG y = p_ny();
            CHECK((uint32_t)y == 0x1440E081u, "eos-p10: NtYieldExecution=0x%08lx expected 0x1440E081", (unsigned long)(uint32_t)y);
        }
#endif
    } else {
        CHECK(0, "unknown mode %s", mode);
    }

    if (g_fail) {
        printf("TEST_P0_BODYCAM_EAC_P10_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_BODYCAM_EAC_P10_1440 OK\n");
    return 0;
}
