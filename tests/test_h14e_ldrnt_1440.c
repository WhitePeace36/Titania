/*
 * Regression test for Hunt-14 Priority #3A ntdll_ldr & proton_ntdll fixes:
 *   - H14E-3: LdrGetDllHandleByMapping / LdrIsModuleSxsRedirected UAF after ModListRead ends
 *             (concurrent LoadLibrary/FreeLibrary stress + exact-base / redirected-flag checks).
 *   - H14E-4: LdrGetDllPath unprobed guest `module` wide-string pointer
 *             (unmapped, PAGE_NOACCESS, PAGE_GUARD, cross-page, unaligned, and >260-char heap path).
 *   - H14E-9: KeepLastError RAII guard on LdrGetFileNameFromLoadAsDataTable,
 *             LdrQueryOptionalDelayLoadedAPI, LdrResolveDelayLoadsFromDll, and
 *             wine_nt_to_unix_file_name.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_GUARD_PAGE_VIOLATION
#define STATUS_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE       ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_PROCEDURE_NOT_FOUND
#define STATUS_PROCEDURE_NOT_FOUND  ((NTSTATUS)0xC000007AL)
#endif
#ifndef STATUS_DLL_NOT_FOUND
#define STATUS_DLL_NOT_FOUND        ((NTSTATUS)0xC0000135L)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TEST_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TEST_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TEST_OBJECT_ATTRIBUTES;

typedef struct {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    TEST_UNICODE_STRING FullDllName;
    TEST_UNICODE_STRING BaseDllName;
    ULONG Flags;
} TEST_LDR_ENTRY;

typedef struct {
    DWORD attrs;
    DWORD dll_name;
    DWORD module_handle;
    DWORD iat;
    DWORD int_;
    DWORD bound_iat;
    DWORD unload_iat;
    DWORD timestamp;
} TEST_DELAY_DESC;

typedef NTSTATUS (WINAPI *LdrGetDllPath_t)(PCWSTR module, ULONG flags, PWSTR *path, PWSTR *unknown);
typedef void     (WINAPI *RtlReleasePath_t)(PWSTR path);
typedef NTSTATUS (WINAPI *LdrFindEntryForAddress_t)(const void *addr, TEST_LDR_ENTRY **out);
typedef NTSTATUS (WINAPI *LdrGetDllHandleByMapping_t)(void *base_addr, HMODULE *dll_handle);
typedef BOOLEAN  (WINAPI *LdrIsModuleSxsRedirected_t)(HMODULE dll_handle);
typedef NTSTATUS (WINAPI *LdrAddLoadAsDataTable_t)(void *module, const WCHAR *file_path, SIZE_T size, HANDLE handle, ULONG flags);
typedef NTSTATUS (WINAPI *LdrRemoveLoadAsDataTable_t)(void *init_module, void **base_module, SIZE_T *size, ULONG flags);
typedef NTSTATUS (WINAPI *LdrGetFileNameFromLoadAsDataTable_t)(void *module, WCHAR **file_name);
typedef NTSTATUS (WINAPI *LdrQueryOptionalDelayLoadedAPI_t)(HMODULE parent, const char *dll_name, const char *proc_name, ULONG flags);
typedef NTSTATUS (WINAPI *LdrResolveDelayLoadsFromDll_t)(HMODULE parent_base, const char *target_dll, ULONG flags);
typedef NTSTATUS (WINAPI *wine_nt_to_unix_file_name_t)(const TEST_OBJECT_ATTRIBUTES *attr, char *name, ULONG *size, UINT disposition);

static BOOL write_minimal_dll(const char *path)
{
    uint8_t img[0x400];
    memset(img, 0, sizeof img);

    img[0] = 'M'; img[1] = 'Z';
    uint32_t lfanew = 0x80;
    memcpy(img + 0x3C, &lfanew, 4);

    uint8_t *nt = img + lfanew;
    memcpy(nt, "PE\0\0", 4);
#ifdef _WIN64
    uint16_t machine = 0x8664, opt_sz = 0xF0, opt_magic = 0x020B;
#else
    uint16_t machine = 0x014C, opt_sz = 0xE0, opt_magic = 0x010B;
#endif
    uint16_t nsec = 1, chars = 0x2102; /* EXECUTABLE_IMAGE | DLL */
    memcpy(nt + 4, &machine, 2);
    memcpy(nt + 6, &nsec, 2);
    memcpy(nt + 20, &opt_sz, 2);
    memcpy(nt + 22, &chars, 2);

    uint8_t *opt = nt + 24;
    memcpy(opt + 0, &opt_magic, 2);
    uint32_t sec_align = 0x1000, file_align = 0x200;
    uint32_t soi = 0x2000, soh = 0x200;
    uint16_t os_maj = 6, subsys = 3;
    uint32_t ndirs = 16;
    memcpy(opt + 32, &sec_align, 4);
    memcpy(opt + 36, &file_align, 4);
    memcpy(opt + 40, &os_maj, 2);
    memcpy(opt + 48, &os_maj, 2);
    memcpy(opt + 56, &soi, 4);
    memcpy(opt + 60, &soh, 4);
    memcpy(opt + 68, &subsys, 2);
#ifdef _WIN64
    uint64_t ib = 0x180000000ULL;
    memcpy(opt + 24, &ib, 8);
    memcpy(opt + 108, &ndirs, 4);
#else
    uint32_t ib = 0x10000000U;
    memcpy(opt + 28, &ib, 4);
    memcpy(opt + 92, &ndirs, 4);
#endif

    uint8_t *sh = opt + opt_sz;
    memcpy(sh, ".rdata\0\0", 8);
    uint32_t vsz = 0x200, rva = 0x1000, rawsz = 0x200, rawoff = 0x200, schars = 0x40000040;
    memcpy(sh + 8, &vsz, 4);
    memcpy(sh + 12, &rva, 4);
    memcpy(sh + 16, &rawsz, 4);
    memcpy(sh + 20, &rawoff, 4);
    memcpy(sh + 36, &schars, 4);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, sizeof img, &wr, NULL) && wr == sizeof img;
    CloseHandle(hf);
    return ok;
}

/* ------------------------------------------------------------------ H14E-4 */
static void test_h14e_4_ldr_get_dll_path(HMODULE ntdll)
{
    LdrGetDllPath_t pGetDllPath = (LdrGetDllPath_t)(void *)GetProcAddress(ntdll, "LdrGetDllPath");
    RtlReleasePath_t pReleasePath = (RtlReleasePath_t)(void *)GetProcAddress(ntdll, "RtlReleasePath");
    CHECK(pGetDllPath != NULL && pReleasePath != NULL, "H14E-4: missing LdrGetDllPath/RtlReleasePath");
    if (!pGetDllPath || !pReleasePath) return;

    WCHAR *out = NULL;
    NTSTATUS st = pGetDllPath(NULL, 0, &out, NULL);
    CHECK(st == STATUS_SUCCESS && out != NULL, "H14E-4: LdrGetDllPath(NULL) failed st=0x%lx", (unsigned long)st);
    if (out) pReleasePath(out);

    out = NULL;
    st = pGetDllPath(L"C:\\h14e_dir\\foo.dll", LOAD_WITH_ALTERED_SEARCH_PATH, &out, NULL);
    CHECK(st == STATUS_SUCCESS && out != NULL && wcsstr(out, L"C:\\h14e_dir") != NULL,
          "H14E-4: LdrGetDllPath(altered) failed st=0x%lx", (unsigned long)st);
    if (out) pReleasePath(out);

    /* Long valid path (> 260 WCHARs) exercising heap path of tt::guest_array<WCHAR, 260> */
    WCHAR long_mod[420];
    wcscpy(long_mod, L"C:\\");
    for (int i = 0; i < 360; i++) long_mod[3 + i] = L'a';
    wcscpy(long_mod + 363, L"\\mod.dll");
    out = NULL;
    st = pGetDllPath(long_mod, LOAD_WITH_ALTERED_SEARCH_PATH, &out, NULL);
    CHECK(st == STATUS_SUCCESS && out != NULL && wcsncmp(out, long_mod, 363) == 0,
          "H14E-4: LdrGetDllPath(>260 chars) failed st=0x%lx", (unsigned long)st);
    if (out) pReleasePath(out);

    /* Unmapped module pointer -> STATUS_ACCESS_VIOLATION (no host SIGSEGV) */
    out = NULL;
    st = pGetDllPath((const WCHAR *)(uintptr_t)0xdead0000, 0, &out, NULL);
    CHECK(st == STATUS_ACCESS_VIOLATION,
          "H14E-4: LdrGetDllPath(unmapped) got st=0x%lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

    /* 2-page VirtualAlloc for PAGE_NOACCESS, PAGE_GUARD, and cross-page boundary tests */
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H14E-4: VirtualAlloc 2 pages failed");
    if (!pages) return;

    DWORD oldp = 0;
    /* Direct PAGE_NOACCESS */
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS failed");
    out = NULL;
    st = pGetDllPath((const WCHAR *)(pages + 0x1000), 0, &out, NULL);
    CHECK(st == STATUS_ACCESS_VIOLATION,
          "H14E-4: LdrGetDllPath(PAGE_NOACCESS) got st=0x%lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

    /* Cross-page unterminated wide string running from page 0 into PAGE_NOACCESS page 1 */
    WCHAR *tail = (WCHAR *)(pages + 0x1000 - 16);
    for (int i = 0; i < 8; i++) tail[i] = L'X';
    out = NULL;
    st = pGetDllPath(tail, 0, &out, NULL);
    CHECK(st == STATUS_ACCESS_VIOLATION,
          "H14E-4: LdrGetDllPath(cross-page NOACCESS) got st=0x%lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

    /* Unaligned WCHAR straddling page 0 byte 4095 into PAGE_NOACCESS page 1 */
    pages[0x0FFF] = 'A';
    out = NULL;
    st = pGetDllPath((const WCHAR *)(pages + 0x0FFF), 0, &out, NULL);
    CHECK(st == STATUS_ACCESS_VIOLATION,
          "H14E-4: LdrGetDllPath(unaligned cross-page NOACCESS) got st=0x%lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

    /* Direct PAGE_GUARD -> STATUS_GUARD_PAGE_VIOLATION, consuming guard bit */
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_READWRITE, &oldp), "VirtualProtect RW failed");
    wcscpy((WCHAR *)(pages + 0x1000), L"C:\\guard\\ok.dll");
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect GUARD failed");
    out = NULL;
    st = pGetDllPath((const WCHAR *)(pages + 0x1000), 0, &out, NULL);
    CHECK(st == STATUS_GUARD_PAGE_VIOLATION,
          "H14E-4: LdrGetDllPath(PAGE_GUARD) got st=0x%lx expected STATUS_GUARD_PAGE_VIOLATION", (unsigned long)st);

    /* Second call on the same page after guard consumed must succeed */
    out = NULL;
    st = pGetDllPath((const WCHAR *)(pages + 0x1000), LOAD_WITH_ALTERED_SEARCH_PATH, &out, NULL);
    CHECK(st == STATUS_SUCCESS && out != NULL && wcsstr(out, L"C:\\guard") != NULL,
          "H14E-4: LdrGetDllPath(post-guard) failed st=0x%lx", (unsigned long)st);
    if (out) pReleasePath(out);

    /* Cross-page unterminated wide string running from page 0 into PAGE_GUARD page 1 */
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect GUARD #2 failed");
    out = NULL;
    st = pGetDllPath(tail, 0, &out, NULL);
    CHECK(st == STATUS_GUARD_PAGE_VIOLATION,
          "H14E-4: LdrGetDllPath(cross-page GUARD) got st=0x%lx expected STATUS_GUARD_PAGE_VIOLATION", (unsigned long)st);

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ H14E-9 */
static void test_h14e_9_keep_last_error(HMODULE ntdll, const char *tmp_dir, const char *tmp_dll_path)
{
    const DWORD kSent = 0x13572468u;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    /* (a) LdrQueryOptionalDelayLoadedAPI */
    LdrQueryOptionalDelayLoadedAPI_t pQDelay =
        (LdrQueryOptionalDelayLoadedAPI_t)(void *)GetProcAddress(ntdll, "LdrQueryOptionalDelayLoadedAPI");
    CHECK(pQDelay != NULL, "H14E-9: LdrQueryOptionalDelayLoadedAPI missing");
    if (pQDelay) {
        SetLastError(kSent);
        NTSTATUS st = pQDelay(NULL, "nonexistent_h14e_1440.dll", "NoSuchProc", 0);
        DWORD err = GetLastError();
        CHECK(st == STATUS_PROCEDURE_NOT_FOUND, "H14E-9: missing dll st=0x%lx", (unsigned long)st);
        CHECK(err == kSent, "H14E-9: LdrQueryOptionalDelayLoadedAPI(missing dll) clobbered LastError=0x%lx (want 0x%lx)",
              (unsigned long)err, (unsigned long)kSent);

        SetLastError(kSent);
        st = pQDelay(NULL, "kernel32.dll", "NoSuchProc_h14e_1440", 0);
        err = GetLastError();
        CHECK(st == STATUS_PROCEDURE_NOT_FOUND, "H14E-9: missing proc st=0x%lx", (unsigned long)st);
        CHECK(err == kSent, "H14E-9: LdrQueryOptionalDelayLoadedAPI(missing proc) clobbered LastError=0x%lx (want 0x%lx)",
              (unsigned long)err, (unsigned long)kSent);

        SetLastError(kSent);
        st = pQDelay(NULL, "kernel32.dll", "GetLastError", 0);
        err = GetLastError();
        CHECK(st == STATUS_SUCCESS, "H14E-9: valid proc st=0x%lx", (unsigned long)st);
        CHECK(err == kSent, "H14E-9: LdrQueryOptionalDelayLoadedAPI(valid) clobbered LastError=0x%lx (want 0x%lx)",
              (unsigned long)err, (unsigned long)kSent);
    }

    /* (b) wine_nt_to_unix_file_name */
    wine_nt_to_unix_file_name_t pNt2Unix =
        (wine_nt_to_unix_file_name_t)(void *)GetProcAddress(ntdll, "wine_nt_to_unix_file_name");
    CHECK(pNt2Unix != NULL, "H14E-9: wine_nt_to_unix_file_name missing");
    if (pNt2Unix) {
        WCHAR rel[] = L"probe_h14e.txt";
        TEST_UNICODE_STRING us = { (USHORT)(wcslen(rel) * 2), (USHORT)((wcslen(rel) + 1) * 2), rel };
        TEST_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.RootDirectory = (HANDLE)(uintptr_t)0xdead0004;
        oa.ObjectName = &us;
        char ubuf[512];
        ULONG usz = sizeof ubuf;
        SetLastError(kSent);
        NTSTATUS st = pNt2Unix(&oa, ubuf, &usz, 1 /* FILE_OPEN */);
        DWORD err = GetLastError();
        CHECK(st == STATUS_INVALID_HANDLE, "H14E-9: wine_nt_to_unix(bad root) st=0x%lx", (unsigned long)st);
        CHECK(err == kSent, "H14E-9: wine_nt_to_unix_file_name(bad root) clobbered LastError=0x%lx (want 0x%lx)",
              (unsigned long)err, (unsigned long)kSent);

        /* Also with a real directory handle via CreateFileA(FILE_FLAG_BACKUP_SEMANTICS) */
        HANDLE hdir = CreateFileA(tmp_dir, FILE_LIST_DIRECTORY,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hdir != INVALID_HANDLE_VALUE) {
            const char *leaf_a = strrchr(tmp_dll_path, '\\');
            if (!leaf_a) leaf_a = strrchr(tmp_dll_path, '/');
            leaf_a = leaf_a ? leaf_a + 1 : tmp_dll_path;
            WCHAR leaf_w[260];
            MultiByteToWideChar(CP_ACP, 0, leaf_a, -1, leaf_w, 260);
            TEST_UNICODE_STRING us2 = { (USHORT)(wcslen(leaf_w) * 2), (USHORT)((wcslen(leaf_w) + 1) * 2), leaf_w };
            oa.RootDirectory = hdir;
            oa.ObjectName = &us2;
            usz = sizeof ubuf;
            SetLastError(kSent);
            st = pNt2Unix(&oa, ubuf, &usz, 1 /* FILE_OPEN */);
            err = GetLastError();
            CHECK(st == STATUS_SUCCESS, "H14E-9: wine_nt_to_unix(real dir) st=0x%lx", (unsigned long)st);
            CHECK(err == kSent, "H14E-9: wine_nt_to_unix_file_name(real dir) clobbered LastError=0x%lx (want 0x%lx)",
                  (unsigned long)err, (unsigned long)kSent);
            CloseHandle(hdir);
        }
    }

    /* (c) LdrGetFileNameFromLoadAsDataTable */
    LdrAddLoadAsDataTable_t pAddLadt =
        (LdrAddLoadAsDataTable_t)(void *)GetProcAddress(ntdll, "LdrAddLoadAsDataTable");
    LdrRemoveLoadAsDataTable_t pRmLadt =
        (LdrRemoveLoadAsDataTable_t)(void *)GetProcAddress(ntdll, "LdrRemoveLoadAsDataTable");
    LdrGetFileNameFromLoadAsDataTable_t pGetLadt =
        (LdrGetFileNameFromLoadAsDataTable_t)(void *)GetProcAddress(ntdll, "LdrGetFileNameFromLoadAsDataTable");
    CHECK(pAddLadt && pRmLadt && pGetLadt, "H14E-9: missing Ldr*LoadAsDataTable");
    if (pAddLadt && pRmLadt && pGetLadt) {
        void *fake_mod = (void *)(uintptr_t)0x12340000;
        NTSTATUS st = pAddLadt(fake_mod, L"C:\\h14e_ladt.dll", 4096, NULL, 0);
        CHECK(st == STATUS_SUCCESS, "H14E-9: LdrAddLoadAsDataTable st=0x%lx", (unsigned long)st);
        WCHAR *fname = NULL;
        SetLastError(kSent);
        st = pGetLadt(fake_mod, &fname);
        DWORD err = GetLastError();
        CHECK(st == STATUS_SUCCESS && fname != NULL && wcscmp(fname, L"C:\\h14e_ladt.dll") == 0,
              "H14E-9: LdrGetFileNameFromLoadAsDataTable st=0x%lx", (unsigned long)st);
        CHECK(err == kSent, "H14E-9: LdrGetFileNameFromLoadAsDataTable clobbered LastError=0x%lx (want 0x%lx)",
              (unsigned long)err, (unsigned long)kSent);
        if (fname) HeapFree(GetProcessHeap(), 0, fname);
        pRmLadt(fake_mod, NULL, NULL, 0);
    }

    /* (d) LdrResolveDelayLoadsFromDll: synthetic PE image with delay-import descriptor */
    LdrResolveDelayLoadsFromDll_t pResDelay =
        (LdrResolveDelayLoadsFromDll_t)(void *)GetProcAddress(ntdll, "LdrResolveDelayLoadsFromDll");
    CHECK(pResDelay != NULL, "H14E-9: LdrResolveDelayLoadsFromDll missing");
    if (pResDelay) {
        uint8_t *img = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(img != NULL, "H14E-9: VirtualAlloc synthetic PE failed");
        if (img) {
            img[0] = 'M'; img[1] = 'Z';
            uint32_t lfanew = 0x80;
            memcpy(img + 0x3C, &lfanew, 4);
            uint8_t *nt = img + lfanew;
            memcpy(nt, "PE\0\0", 4);
#ifdef _WIN64
            uint16_t machine = 0x8664, opt_sz = 0xF0, opt_magic = 0x020B;
            size_t dd_off = 112;
#else
            uint16_t machine = 0x014C, opt_sz = 0xE0, opt_magic = 0x010B;
            size_t dd_off = 96;
#endif
            memcpy(nt + 4, &machine, 2);
            memcpy(nt + 20, &opt_sz, 2);
            uint8_t *opt = nt + 24;
            memcpy(opt + 0, &opt_magic, 2);
            uint32_t soi = 0x2000, ndirs = 16;
            memcpy(opt + 56, &soi, 4);
            memcpy(opt + dd_off - 4, &ndirs, 4);

            /* IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT (index 13) -> RVA 0x400, size 0x40 */
            uint32_t delay_rva = 0x400, delay_sz = 0x40;
            memcpy(opt + dd_off + 13 * 8, &delay_rva, 4);
            memcpy(opt + dd_off + 13 * 8 + 4, &delay_sz, 4);

            TEST_DELAY_DESC *desc = (TEST_DELAY_DESC *)(img + 0x400);
            strcpy((char *)(img + 0x500), "kernel32.dll");
            img[0x540] = 0; img[0x541] = 0;
            strcpy((char *)(img + 0x542), "GetCurrentProcessId");
            ULONG_PTR *int_tab = (ULONG_PTR *)(img + 0x580);
            int_tab[0] = (ULONG_PTR)0x540;
            int_tab[1] = 0;
            void **iat_tab = (void **)(img + 0x600);
            iat_tab[0] = (void *)(img + 0x700);
            iat_tab[1] = NULL;
            HMODULE *mod_slot = (HMODULE *)(img + 0x1000);
            *mod_slot = NULL;

            desc->attrs = 1;
            desc->dll_name = 0x500;
            desc->module_handle = 0x1000;
            desc->iat = 0x600;
            desc->int_ = 0x580;

            void *expected = (void *)GetProcAddress(k32, "GetCurrentProcessId");
            SetLastError(kSent);
            NTSTATUS st = pResDelay((HMODULE)img, "kernel32.dll", 0);
            DWORD err = GetLastError();
            CHECK(st == STATUS_SUCCESS && iat_tab[0] == expected,
                  "H14E-9: LdrResolveDelayLoadsFromDll failed st=0x%lx iat=%p want=%p",
                  (unsigned long)st, iat_tab[0], expected);
            CHECK(err == kSent, "H14E-9: LdrResolveDelayLoadsFromDll clobbered LastError=0x%lx (want 0x%lx)",
                  (unsigned long)err, (unsigned long)kSent);

            VirtualFree(img, 0, MEM_RELEASE);
        }
    }
}

/* ------------------------------------------------------------------ H14E-3 */
struct race_ctx {
    const char *dll_path;
    volatile HMODULE cur;
    volatile LONG done;
    LONG loads;
};

static DWORD WINAPI loader_race_thread(LPVOID param)
{
    struct race_ctx *ctx = (struct race_ctx *)param;
    for (int i = 0; i < 150; i++) {
        HMODULE h = LoadLibraryA(ctx->dll_path);
        if (!h) break;
        InterlockedExchangePointer((PVOID volatile *)&ctx->cur, (PVOID)h);
        ctx->loads++;
        FreeLibrary(h);
    }
    InterlockedExchange(&ctx->done, 1);
    return 0;
}

static void test_h14e_3_ldr_modlist_uaf(HMODULE ntdll, const char *tmp_dll_path)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    LdrFindEntryForAddress_t pFindEntry =
        (LdrFindEntryForAddress_t)(void *)GetProcAddress(ntdll, "LdrFindEntryForAddress");
    LdrGetDllHandleByMapping_t pByMap =
        (LdrGetDllHandleByMapping_t)(void *)GetProcAddress(ntdll, "LdrGetDllHandleByMapping");
    LdrIsModuleSxsRedirected_t pIsSxs =
        (LdrIsModuleSxsRedirected_t)(void *)GetProcAddress(ntdll, "LdrIsModuleSxsRedirected");
    CHECK(pFindEntry && pByMap && pIsSxs, "H14E-3: missing Ldr* exports");
    if (!pFindEntry || !pByMap || !pIsSxs) return;

    /* Exact base vs interior address vs NULL */
    HMODULE out_h = (HMODULE)(uintptr_t)0x1;
    NTSTATUS st = pByMap((void *)k32, &out_h);
    CHECK(st == STATUS_SUCCESS && out_h == k32, "H14E-3: ByMapping(k32) st=0x%lx out=%p", (unsigned long)st, (void *)out_h);

    out_h = (HMODULE)(uintptr_t)0x1;
    st = pByMap((char *)k32 + 16, &out_h);
    CHECK(st == STATUS_DLL_NOT_FOUND && out_h == NULL,
          "H14E-3: ByMapping(k32+16) st=0x%lx out=%p", (unsigned long)st, (void *)out_h);

    out_h = (HMODULE)(uintptr_t)0x1;
    st = pByMap(NULL, &out_h);
    CHECK(st == STATUS_DLL_NOT_FOUND && out_h == NULL,
          "H14E-3: ByMapping(NULL) st=0x%lx out=%p", (unsigned long)st, (void *)out_h);

    CHECK(pIsSxs(NULL) == FALSE, "H14E-3: IsSxs(NULL) != FALSE");
    CHECK(pIsSxs((HMODULE)((char *)k32 + 16)) == FALSE, "H14E-3: IsSxs(k32+16) != FALSE");

    /* Single-thread load, redirected flag toggle, unload */
    HMODULE h = LoadLibraryA(tmp_dll_path);
    CHECK(h != NULL, "H14E-3: LoadLibraryA(%s) failed err=%lu", tmp_dll_path, GetLastError());
    if (!h) return;

    out_h = NULL;
    st = pByMap((void *)h, &out_h);
    CHECK(st == STATUS_SUCCESS && out_h == h, "H14E-3: ByMapping(temp dll) st=0x%lx", (unsigned long)st);

    TEST_LDR_ENTRY *ent = NULL;
    st = pFindEntry((void *)h, &ent);
    CHECK(st == STATUS_SUCCESS && ent != NULL && ent->DllBase == (void *)h,
          "H14E-3: FindEntry(temp dll) st=0x%lx", (unsigned long)st);
    if (st == STATUS_SUCCESS && ent) {
        ULONG orig = ent->Flags;
        ent->Flags = orig | 0x10000000u;
        CHECK(pIsSxs(h) == TRUE, "H14E-3: IsSxs(temp dll, flag set) != TRUE");
        ent->Flags = orig & ~0x10000000u;
        CHECK(pIsSxs(h) == FALSE, "H14E-3: IsSxs(temp dll, flag clear) != FALSE");
        ent->Flags = orig;
    }

    CHECK(FreeLibrary(h), "H14E-3: FreeLibrary failed");
    out_h = (HMODULE)(uintptr_t)0x1;
    st = pByMap((void *)h, &out_h);
    CHECK(st == STATUS_DLL_NOT_FOUND && out_h == NULL,
          "H14E-3: ByMapping(unloaded) st=0x%lx out=%p", (unsigned long)st, (void *)out_h);
    CHECK(pIsSxs(h) == FALSE, "H14E-3: IsSxs(unloaded) != FALSE");

    /* Concurrent LoadLibrary/FreeLibrary stress against ByMapping & IsSxs */
    struct race_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.dll_path = tmp_dll_path;
    HANDLE th = CreateThread(NULL, 0, loader_race_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "H14E-3: CreateThread failed");
    if (th) {
        int bad = 0;
        while (!InterlockedCompareExchange(&ctx.done, 0, 0)) {
            HMODULE target = (HMODULE)InterlockedCompareExchangePointer((PVOID volatile *)&ctx.cur, NULL, NULL);
            if (!target) {
                Sleep(0);
                continue;
            }
            HMODULE got = NULL;
            NTSTATUS rst = pByMap((void *)target, &got);
            if (!((rst == STATUS_SUCCESS && got == target) || (rst == STATUS_DLL_NOT_FOUND && got == NULL)))
                bad++;
            BOOLEAN redir = pIsSxs(target);
            if (redir != FALSE && redir != TRUE)
                bad++;
        }
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        CHECK(ctx.loads == 150, "H14E-3: race thread only completed %ld/150 loads", ctx.loads);
        CHECK(bad == 0, "H14E-3: race thread observed %d inconsistent results", bad);
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll) failed");
    if (!ntdll) return 1;

    char tmp_dir[MAX_PATH], tmp_dll[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmp_dir, tmp_dir);
    CHECK(n > 0 && n < sizeof tmp_dir - 40, "GetTempPathA failed");
    snprintf(tmp_dll, sizeof tmp_dll, "%sh14e_ldrnt_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(write_minimal_dll(tmp_dll), "write_minimal_dll(%s) failed", tmp_dll);

    test_h14e_4_ldr_get_dll_path(ntdll);
    test_h14e_9_keep_last_error(ntdll, tmp_dir, tmp_dll);
    test_h14e_3_ldr_modlist_uaf(ntdll, tmp_dll);

    DeleteFileA(tmp_dll);

    if (g_fails) {
        fprintf(stderr, "TEST_H14E_LDRNT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14E_LDRNT_1440 OK\n");
    return 0;
}
