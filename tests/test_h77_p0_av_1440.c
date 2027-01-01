/* Regression test for Bug Hunt 77 Domain 2 Part A + H77-PRF-07:
 *   - H77-AV-01  (msvcrt_str.cpp):    strtok(NULL, delim) on fresh thread returns NULL (no SIGSEGV) + NULL delim
 *   - H77-AV-03  (ntdll_rtl_ext.cpp): RtlCheckRegistryKey/RtlCreateRegistryKey >32767 -> INVALID_PARAMETER;
 *                                     RtlQueryRegistryValues DefaultData REG_SZ & REG_MULTI_SZ >64KB (no cap / no AV)
 *   - H77-AV-03  (ntdll_nls_ext.cpp): RtlIsValidLocaleName / RtlLocaleNameToLcid / RtlLcidToLocaleName probe/poke safety
 *   - H77-LIM-01 (loader_api.cpp):    GetModuleHandleExA/W >32768-char names (no 32768 truncation cap)
 *   - H77-LIM-01 (shell32_folder.cpp): IShellFolder::ParseDisplayName >32760-WCHAR names (no 32760 cap)
 *   - H77-AV-07  (console_output.cpp): ReadConsoleOutputCharacterA/W & ReadConsoleOutputAttribute probe-before-alloc
 *   - H77-P3-01  (user32_display.cpp): EnumDisplayDevicesW monitor query & RO output safety
 *   - H77-PRF-07 (ntdll_rtl_ext.cpp):  default_xstate_config concurrent init (RtlGetEnabledExtendedFeatures)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS_          ((NTSTATUS_)0x00000000L)
#define ST_BUFFER_OVERFLOW_  ((NTSTATUS_)0x80000005L)
#define ST_ACCESS_VIOLATION_ ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_PARAM_    ((NTSTATUS_)0xC000000DL)
#define ST_INVALID_PARAM_1_  ((NTSTATUS_)0xC00000EFL)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef NTSTATUS_ (WINAPI *QREG_CB_)(const WCHAR *, ULONG, void *, ULONG, void *, void *);
typedef struct {
    QREG_CB_ QueryRoutine;
    ULONG Flags;
    const WCHAR *Name;
    void *EntryContext;
    ULONG DefaultType;
    void *DefaultData;
    ULONG DefaultLength;
} QREG_TABLE_;

/* ---- 1. H77-AV-01: strtok fresh-thread & NULL delim ---- */
typedef char *(__cdecl *pfn_strtok)(char *, const char *);
typedef wchar_t *(__cdecl *pfn_wcstok)(wchar_t *, const wchar_t *);
typedef int *(__cdecl *pfn_errno)(void);

typedef struct {
    pfn_strtok msvcrt_strtok;
    pfn_strtok ucrt_strtok;
    pfn_wcstok msvcrt_wcstok;
    int ok;
} StrtokThreadArg;

static DWORD WINAPI strtok_fresh_thread(void *p)
{
    StrtokThreadArg *a = (StrtokThreadArg *)p;
    a->ok = 1;
    if (a->msvcrt_strtok) {
        if (a->msvcrt_strtok(NULL, ",") != NULL) a->ok = 0;
        if (a->msvcrt_strtok(NULL, " \t") != NULL) a->ok = 0;
        char buf[] = "alpha,beta,,gamma";
        char *t1 = a->msvcrt_strtok(buf, ",");
        char *t2 = a->msvcrt_strtok(NULL, ",");
        char *t3 = a->msvcrt_strtok(NULL, ",");
        char *t4 = a->msvcrt_strtok(NULL, ",");
        char *t5 = a->msvcrt_strtok(NULL, ",");
        if (!t1 || strcmp(t1, "alpha") != 0 ||
            !t2 || strcmp(t2, "beta") != 0 ||
            !t3 || strcmp(t3, "gamma") != 0 ||
            t4 != NULL || t5 != NULL)
            a->ok = 0;
    }
    if (a->ucrt_strtok) {
        if (a->ucrt_strtok(NULL, ",") != NULL) a->ok = 0;
    }
    if (a->msvcrt_wcstok) {
        if (a->msvcrt_wcstok(NULL, L",") != NULL) a->ok = 0;
    }
    return 0;
}

static void test_h77_av_01_strtok(void)
{
    HMODULE hm = LoadLibraryA("msvcrt.dll");
    HMODULE hu = LoadLibraryA("ucrtbase.dll");
    CHECK(hm != NULL, "LoadLibraryA(msvcrt.dll)");
    StrtokThreadArg arg;
    memset(&arg, 0, sizeof(arg));
    arg.msvcrt_strtok = hm ? (pfn_strtok)(void *)GetProcAddress(hm, "strtok") : NULL;
    arg.msvcrt_wcstok = hm ? (pfn_wcstok)(void *)GetProcAddress(hm, "wcstok") : NULL;
    arg.ucrt_strtok = hu ? (pfn_strtok)(void *)GetProcAddress(hu, "strtok") : NULL;
    CHECK(arg.msvcrt_strtok != NULL, "GetProcAddress(msvcrt, strtok)");

    HANDLE th = CreateThread(NULL, 0, strtok_fresh_thread, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread strtok_fresh_thread");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "strtok thread finished");
        CloseHandle(th);
    }
    CHECK(arg.ok == 1, "fresh-thread strtok(NULL, d) & normal tokenization ok");

    if (arg.msvcrt_strtok) {
        char buf[] = "abc";
        CHECK(arg.msvcrt_strtok(buf, NULL) == NULL, "msvcrt strtok(buf, NULL) -> NULL");
        CHECK(arg.msvcrt_strtok(NULL, NULL) == NULL, "msvcrt strtok(NULL, NULL) -> NULL");
    }
}

/* ---- 2. H77-AV-03 (ntdll_rtl_ext.cpp): Registry key caps & DefaultData > 64KB ---- */
static ULONG g_cb_count;
static ULONG g_cb_total_len;

static NTSTATUS_ WINAPI count_qreg_cb(const WCHAR *val_name, ULONG type, void *data, ULONG len, void *ctx, void *ectx)
{
    (void)val_name; (void)type; (void)data; (void)ctx; (void)ectx;
    g_cb_count++;
    g_cb_total_len += len;
    return ST_SUCCESS_;
}

static void test_h77_av_03_rtl_reg(void *na_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pCheck_t)(ULONG, WCHAR *);
    typedef NTSTATUS_ (WINAPI *pCreate_t)(ULONG, WCHAR *);
    typedef NTSTATUS_ (WINAPI *pQry_t)(ULONG, const WCHAR *, QREG_TABLE_ *, void *, void *);
    pCheck_t pCheck = (pCheck_t)(void *)GetProcAddress(nt, "RtlCheckRegistryKey");
    pCreate_t pCreate = (pCreate_t)(void *)GetProcAddress(nt, "RtlCreateRegistryKey");
    pQry_t pQry = (pQry_t)(void *)GetProcAddress(nt, "RtlQueryRegistryValues");
    CHECK(pCheck && pCreate && pQry, "resolve Rtl*Registry* exports");
    if (!pCheck || !pCreate || !pQry) return;

    /* Bad pointer -> STATUS_ACCESS_VIOLATION */
    CHECK(pCheck(5, (WCHAR *)na_page) == ST_ACCESS_VIOLATION_, "RtlCheckRegistryKey(na) -> AV");
    CHECK(pCreate(5, (WCHAR *)na_page) == ST_ACCESS_VIOLATION_, "RtlCreateRegistryKey(na) -> AV");

    /* Valid 33000-WCHAR path -> STATUS_INVALID_PARAMETER (NOT STATUS_ACCESS_VIOLATION) */
    WCHAR *long33k = (WCHAR *)VirtualAlloc(NULL, 42000 * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(long33k != NULL, "VirtualAlloc long33k");
    if (!long33k) return;
    for (int i = 0; i < 33000; i++) long33k[i] = L'K';
    long33k[33000] = 0;

    NTSTATUS_ st = pCheck(5 /* RTL_REGISTRY_USER */, long33k);
    CHECK(st == ST_INVALID_PARAM_, "RtlCheckRegistryKey(33000) expected INVALID_PARAM, got %#lx", (unsigned long)st);
    st = pCreate(5 /* RTL_REGISTRY_USER */, long33k);
    CHECK(st == ST_INVALID_PARAM_, "RtlCreateRegistryKey(33000) expected INVALID_PARAM, got %#lx", (unsigned long)st);

    /* RtlQueryRegistryValues DefaultData REG_SZ 40000 WCHARs (80002 bytes > 65534) */
    for (int i = 0; i < 40000; i++) long33k[i] = L'S';
    long33k[40000] = 0;

    QREG_TABLE_ tbl[2];
    memset(tbl, 0, sizeof(tbl));
    tbl[0].QueryRoutine = count_qreg_cb;
    tbl[0].Flags = 0;
    tbl[0].Name = L"NoSuchVal_H77_1440";
    tbl[0].DefaultType = REG_SZ;
    tbl[0].DefaultData = long33k;
    tbl[0].DefaultLength = 0;
    g_cb_count = 0;
    g_cb_total_len = 0;
    st = pQry(5, L"Software", tbl, NULL, NULL);
    CHECK(st == ST_SUCCESS_ && g_cb_count == 1 && g_cb_total_len == 40001u * 2u,
          "RtlQueryRegistryValues DefaultData REG_SZ(40000) cb: st=%#lx cnt=%lu len=%lu",
          (unsigned long)st, (unsigned long)g_cb_count, (unsigned long)g_cb_total_len);

    USTR_ dst = { 0, 0, NULL };
    memset(tbl, 0, sizeof(tbl));
    tbl[0].Flags = 0x20 /* RTL_QUERY_REGISTRY_DIRECT */;
    tbl[0].Name = L"NoSuchVal_H77_1440";
    tbl[0].EntryContext = &dst;
    tbl[0].DefaultType = REG_SZ;
    tbl[0].DefaultData = long33k;
    tbl[0].DefaultLength = 0;
    st = pQry(5, L"Software", tbl, NULL, NULL);
    CHECK(st == ST_BUFFER_OVERFLOW_, "RtlQueryRegistryValues DIRECT DefaultData REG_SZ(40000) expected BUFFER_OVERFLOW, got %#lx", (unsigned long)st);

    /* RtlQueryRegistryValues DefaultData REG_MULTI_SZ > 65534 bytes (two 20000-WCHAR strings + double NUL = 80006 bytes) */
    for (int i = 0; i < 20000; i++) long33k[i] = L'A';
    long33k[20000] = 0;
    for (int i = 0; i < 20000; i++) long33k[20001 + i] = L'B';
    long33k[40001] = 0;
    long33k[40002] = 0;

    memset(tbl, 0, sizeof(tbl));
    tbl[0].QueryRoutine = count_qreg_cb;
    tbl[0].Flags = 0x10 /* NOEXPAND */;
    tbl[0].Name = L"NoSuchVal_H77_1440";
    tbl[0].DefaultType = REG_MULTI_SZ;
    tbl[0].DefaultData = long33k;
    tbl[0].DefaultLength = 0;
    g_cb_count = 0;
    g_cb_total_len = 0;
    st = pQry(5, L"Software", tbl, NULL, NULL);
    CHECK(st == ST_SUCCESS_ && g_cb_count == 1 && g_cb_total_len == 40003u * 2u,
          "RtlQueryRegistryValues DefaultData REG_MULTI_SZ(80006B) NOEXPAND: st=%#lx cnt=%lu len=%lu",
          (unsigned long)st, (unsigned long)g_cb_count, (unsigned long)g_cb_total_len);

    tbl[0].Flags = 0; /* expanded into 2 callbacks */
    g_cb_count = 0;
    g_cb_total_len = 0;
    st = pQry(5, L"Software", tbl, NULL, NULL);
    CHECK(st == ST_SUCCESS_ && g_cb_count == 2 && g_cb_total_len == 40002u * 2u,
          "RtlQueryRegistryValues DefaultData REG_MULTI_SZ(80006B) expanded: st=%#lx cnt=%lu len=%lu",
          (unsigned long)st, (unsigned long)g_cb_count, (unsigned long)g_cb_total_len);

    memset(tbl, 0, sizeof(tbl));
    tbl[0].Flags = 0x20 | 0x10;
    tbl[0].Name = L"NoSuchVal_H77_1440";
    tbl[0].EntryContext = &dst;
    tbl[0].DefaultType = REG_MULTI_SZ;
    tbl[0].DefaultData = long33k;
    tbl[0].DefaultLength = 0;
    st = pQry(5, L"Software", tbl, NULL, NULL);
    CHECK(st == ST_BUFFER_OVERFLOW_, "RtlQueryRegistryValues DIRECT DefaultData REG_MULTI_SZ(80006B) expected BUFFER_OVERFLOW, got %#lx", (unsigned long)st);

    VirtualFree(long33k, 0, MEM_RELEASE);
}

/* ---- 3. H77-AV-03 (ntdll_nls_ext.cpp): Locale probes & pokes ---- */
static void test_h77_av_03_nls(void *ro_page, void *na_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef BOOLEAN (WINAPI *pValid_t)(const WCHAR *, ULONG);
    typedef NTSTATUS_ (WINAPI *pN2L_t)(const WCHAR *, DWORD *, ULONG);
    typedef NTSTATUS_ (WINAPI *pL2N_t)(DWORD, USTR_ *, ULONG, BOOLEAN);
    pValid_t pValid = (pValid_t)(void *)GetProcAddress(nt, "RtlIsValidLocaleName");
    pN2L_t pN2L = (pN2L_t)(void *)GetProcAddress(nt, "RtlLocaleNameToLcid");
    pL2N_t pL2N = (pL2N_t)(void *)GetProcAddress(nt, "RtlLcidToLocaleName");
    CHECK(pValid && pN2L && pL2N, "resolve Rtl*Locale* exports");
    if (!pValid || !pN2L || !pL2N) return;

    CHECK(pValid(L"en-US", 0) == TRUE, "RtlIsValidLocaleName(en-US)");
    CHECK(pValid((const WCHAR *)na_page, 0) == FALSE, "RtlIsValidLocaleName(na) -> FALSE");
    CHECK(pValid(L"!x-sys-default-locale", 0) == FALSE, "RtlIsValidLocaleName(sysdef) -> FALSE");

    WCHAR long_loc[300];
    for (int i = 0; i < 299; i++) long_loc[i] = L'x';
    long_loc[299] = 0;
    CHECK(pValid(long_loc, 0) == FALSE, "RtlIsValidLocaleName(299) -> FALSE");

    DWORD lcid = 0;
    CHECK(pN2L((const WCHAR *)na_page, &lcid, 0) == ST_ACCESS_VIOLATION_, "RtlLocaleNameToLcid(na) -> AV");
    CHECK(pN2L(long_loc, &lcid, 0) == ST_INVALID_PARAM_1_, "RtlLocaleNameToLcid(299) -> INVALID_PARAM_1");
    CHECK(pN2L(L"en-US", &lcid, 0) == ST_SUCCESS_ && lcid == 0x0409, "RtlLocaleNameToLcid(en-US) -> 0x409");
    CHECK(pN2L(L"DE_de-PHONEB", &lcid, 0) == ST_SUCCESS_ && lcid == 0x10407, "RtlLocaleNameToLcid(DE_de-PHONEB)");

    CHECK(pL2N(0x0409, (USTR_ *)ro_page, 0, FALSE) == ST_ACCESS_VIOLATION_, "RtlLcidToLocaleName(ro struct) -> AV");
    USTR_ uro = { 0, 64, (WCHAR *)ro_page };
    CHECK(pL2N(0x0409, &uro, 0, FALSE) == ST_ACCESS_VIOLATION_, "RtlLcidToLocaleName(ro buf) -> AV");

    WCHAR out_w[32];
    USTR_ uok = { 0, sizeof(out_w), out_w };
    CHECK(pL2N(0x0409, &uok, 0, FALSE) == ST_SUCCESS_ && wcscmp(out_w, L"en-US") == 0,
          "RtlLcidToLocaleName(en-US) success");

    USTR_ ualloc = { 0, 0, NULL };
    CHECK(pL2N(0x0409, &ualloc, 0, TRUE) == ST_SUCCESS_ && ualloc.Buffer && wcscmp(ualloc.Buffer, L"en-US") == 0,
          "RtlLcidToLocaleName(alloc=TRUE) success");
    if (ualloc.Buffer) HeapFree(GetProcessHeap(), 0, ualloc.Buffer);
}

/* ---- 4. H77-LIM-01: GetModuleHandleExA/W & IShellFolder::ParseDisplayName > 32K ---- */
static void test_h77_lim_01(void)
{
    /* Reserve 20 pages: 10 RW + 10 NOACCESS guard */
    const SIZE_T pg = 4096;
    BYTE *reg = (BYTE *)VirtualAlloc(NULL, 20 * pg, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(reg != NULL, "VirtualAlloc guarded region");
    if (!reg) return;
    CHECK(VirtualAlloc(reg, 10 * pg, MEM_COMMIT, PAGE_READWRITE) != NULL, "commit 10 RW pages");

    /* Place 35000-byte unterminated ASCII string right up to guard page (> 32768!) */
    char *unterm_a = (char *)(reg + 10 * pg - 35000);
    memset(unterm_a, 'x', 35000);
    HMODULE hm = (HMODULE)(ULONG_PTR)0x1234;
    SetLastError(0);
    BOOL ok = GetModuleHandleExA(0, unterm_a, &hm);
    DWORD err = GetLastError();
    CHECK(!ok && hm == NULL && err == ERROR_NOACCESS,
          "GetModuleHandleExA unterminated >32768 hits guard -> ERROR_NOACCESS (ok=%d err=%lu)", ok, (unsigned long)err);

    /* Valid 35000-byte NUL-terminated ASCII string -> ERROR_MOD_NOT_FOUND */
    unterm_a[34999] = '\0';
    SetLastError(0);
    ok = GetModuleHandleExA(0, unterm_a, &hm);
    err = GetLastError();
    CHECK(!ok && hm == NULL && err == ERROR_MOD_NOT_FOUND,
          "GetModuleHandleExA valid 35000-char -> ERROR_MOD_NOT_FOUND (ok=%d err=%lu)", ok, (unsigned long)err);

    /* Place 35000-WCHAR unterminated wide string right up to guard page (> 32768!) */
    BYTE *wreg = (BYTE *)VirtualAlloc(NULL, 30 * pg, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(wreg != NULL, "VirtualAlloc wide guarded region");
    if (wreg) {
        CHECK(VirtualAlloc(wreg, 20 * pg, MEM_COMMIT, PAGE_READWRITE) != NULL, "commit 20 RW pages");
        WCHAR *unterm_w = (WCHAR *)(wreg + 20 * pg - 35000 * sizeof(WCHAR));
        for (int i = 0; i < 35000; i++) unterm_w[i] = L'W';

        SetLastError(0);
        ok = GetModuleHandleExW(0, unterm_w, &hm);
        err = GetLastError();
        CHECK(!ok && hm == NULL && err == ERROR_NOACCESS,
              "GetModuleHandleExW unterminated >32768 hits guard -> ERROR_NOACCESS (ok=%d err=%lu)", ok, (unsigned long)err);

        unterm_w[34999] = 0;
        SetLastError(0);
        ok = GetModuleHandleExW(0, unterm_w, &hm);
        err = GetLastError();
        CHECK(!ok && hm == NULL && err == ERROR_MOD_NOT_FOUND,
              "GetModuleHandleExW valid 35000-WCHAR -> ERROR_MOD_NOT_FOUND (ok=%d err=%lu)", ok, (unsigned long)err);

        /* IShellFolder::ParseDisplayName with >32760-WCHAR valid & guarded strings */
        IShellFolder *desk = NULL;
        HRESULT hr = SHGetDesktopFolder(&desk);
        CHECK(SUCCEEDED(hr) && desk != NULL, "SHGetDesktopFolder hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && desk) {
            LPITEMIDLIST pidl = NULL;
            hr = desk->lpVtbl->ParseDisplayName(desk, NULL, NULL, unterm_w, NULL, &pidl, NULL);
            CHECK(FAILED(hr) && pidl == NULL, "ParseDisplayName valid 35000-WCHAR clean failure hr=%#lx", (unsigned long)hr);

            unterm_w[34999] = L'W'; /* now unterminated past 32760 into guard page */
            hr = desk->lpVtbl->ParseDisplayName(desk, NULL, NULL, unterm_w, NULL, &pidl, NULL);
            CHECK(hr == E_INVALIDARG && pidl == NULL,
                  "ParseDisplayName unterminated >32760 hits guard -> E_INVALIDARG (hr=%#lx)", (unsigned long)hr);
            desk->lpVtbl->Release(desk);
        }
        VirtualFree(wreg, 0, MEM_RELEASE);
    }

    VirtualFree(reg, 0, MEM_RELEASE);
}

/* ---- 5. H77-AV-07: console_output read_cells probe-before-alloc ---- */
static void test_h77_av_07_console(void *ro_page, void *na_page)
{
    HANDLE h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                         NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer");
    if (h == INVALID_HANDLE_VALUE) return;

    COORD origin = { 0, 0 };
    DWORD wrote = 0;
    CHECK(WriteConsoleOutputCharacterW(h, L"Hello", 5, origin, &wrote) && wrote == 5,
          "WriteConsoleOutputCharacterW Hello");

    DWORD got = 0xDEAD;
    SetLastError(0);
    BOOL ok = ReadConsoleOutputCharacterW(h, (WCHAR *)ro_page, 1000, origin, &got);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && got == 0,
          "ReadConsoleOutputCharacterW(ro) -> ERROR_NOACCESS (ok=%d err=%lu got=%lu)",
          ok, (unsigned long)GetLastError(), (unsigned long)got);

    got = 0xDEAD;
    SetLastError(0);
    ok = ReadConsoleOutputCharacterA(h, (char *)na_page, 1000, origin, &got);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && got == 0,
          "ReadConsoleOutputCharacterA(na) -> ERROR_NOACCESS (ok=%d err=%lu got=%lu)",
          ok, (unsigned long)GetLastError(), (unsigned long)got);

    got = 0xDEAD;
    SetLastError(0);
    ok = ReadConsoleOutputAttribute(h, (WORD *)ro_page, 1000, origin, &got);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && got == 0,
          "ReadConsoleOutputAttribute(ro) -> ERROR_NOACCESS (ok=%d err=%lu got=%lu)",
          ok, (unsigned long)GetLastError(), (unsigned long)got);

    WCHAR wbuf[8] = { 0 };
    char abuf[8] = { 0 };
    WORD attrs[8] = { 0 };
    CHECK(ReadConsoleOutputCharacterW(h, wbuf, 5, origin, &got) && got == 5 && memcmp(wbuf, L"Hello", 10) == 0,
          "ReadConsoleOutputCharacterW valid");
    CHECK(ReadConsoleOutputCharacterA(h, abuf, 5, origin, &got) && got == 5 && memcmp(abuf, "Hello", 5) == 0,
          "ReadConsoleOutputCharacterA valid");
    CHECK(ReadConsoleOutputAttribute(h, attrs, 5, origin, &got) && got == 5,
          "ReadConsoleOutputAttribute valid");

    CloseHandle(h);
}

/* ---- 6. H77-P3-01: EnumDisplayDevicesW ---- */
static void test_h77_p3_01_display(void *ro_page)
{
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof(dd));
    dd.cb = sizeof(dd);
    if (EnumDisplayDevicesW(NULL, 0, &dd, 0)) {
        DISPLAY_DEVICEW mon;
        memset(&mon, 0, sizeof(mon));
        mon.cb = sizeof(mon);
        BOOL ok = EnumDisplayDevicesW(dd.DeviceName, 0, &mon, 0);
        CHECK(ok && mon.DeviceName[0] != 0, "EnumDisplayDevicesW monitor query");
    }
    SetLastError(0);
    BOOL bad = EnumDisplayDevicesW(NULL, 0, (DISPLAY_DEVICEW *)ro_page, 0);
    CHECK(!bad && GetLastError() == ERROR_NOACCESS,
          "EnumDisplayDevicesW(ro) -> ERROR_NOACCESS (bad=%d err=%lu)", bad, (unsigned long)GetLastError());

    SetLastError(0);
    bad = EnumDisplayDevicesA(NULL, 0, (DISPLAY_DEVICEA *)ro_page, 0);
    CHECK(!bad && GetLastError() == ERROR_NOACCESS,
          "EnumDisplayDevicesA(ro) -> ERROR_NOACCESS (bad=%d err=%lu)", bad, (unsigned long)GetLastError());
}

/* ---- 7. H77-PRF-07: default_xstate_config concurrent init ---- */
typedef ULONG64 (WINAPI *pfn_RtlGetEnabledExtendedFeatures)(ULONG64);
static pfn_RtlGetEnabledExtendedFeatures g_pXState;
static ULONG64 g_xstate_res[4];

static DWORD WINAPI xstate_worker(void *p)
{
    int idx = (int)(INT_PTR)p;
    ULONG64 first = g_pXState(~0ULL);
    for (int i = 0; i < 64; i++) {
        if (g_pXState(~0ULL) != first) { g_xstate_res[idx] = 0; return 0; }
    }
    g_xstate_res[idx] = first;
    return 0;
}

static void test_h77_prf_07_xstate(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_pXState = (pfn_RtlGetEnabledExtendedFeatures)(void *)GetProcAddress(nt, "RtlGetEnabledExtendedFeatures");
    CHECK(g_pXState != NULL, "GetProcAddress(RtlGetEnabledExtendedFeatures)");
    if (!g_pXState) return;
    HANDLE ths[4];
    for (int i = 0; i < 4; i++)
        ths[i] = CreateThread(NULL, 0, xstate_worker, (void *)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < 4; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 10000); CloseHandle(ths[i]); }
    }
    CHECK((g_xstate_res[0] & 3ULL) == 3ULL, "XState mask >= 3: %#llx", (unsigned long long)g_xstate_res[0]);
    for (int i = 1; i < 4; i++)
        CHECK(g_xstate_res[i] == g_xstate_res[0], "XState thread %d matches thread 0", i);
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return 1;
    *(DWORD *)ro_page = sizeof(DISPLAY_DEVICEW); /* valid cbSize for RO DISPLAY_DEVICEW test */
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_h77_av_01_strtok();
    test_h77_av_03_rtl_reg(na_page);
    test_h77_av_03_nls(ro_page, na_page);
    test_h77_lim_01();
    test_h77_av_07_console(ro_page, na_page);
    test_h77_p3_01_display(ro_page);
    test_h77_prf_07_xstate();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H77_P0_AV_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H77_P0_AV_1440 OK\n");
    return 0;
}
