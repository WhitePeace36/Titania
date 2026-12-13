/* Regression test for Topic 481: tt_safe_cstrnlen / tt_safe_cwcsnlen NUL-termination
 * hardening across all disjoint files. Places unterminated guest strings immediately
 * before a PAGE_NOACCESS guard page via VirtualAlloc + VirtualProtect and verifies
 * ZERO SIGSEGV crashes and clean error returns (or exact precision semantics for %.*ls).
 * Run with TITANIA_STRICT=1 on both x86_64 and i386. */
#include <windows.h>
#include <wincrypt.h>
#include <wincred.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <locale.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

typedef struct {
    void *base;
    void *ptr;
    void *guard;
} GuardBuf;

static GuardBuf alloc_guarded_bytes(size_t len_bytes, unsigned char fill)
{
    size_t pages = (len_bytes + 4095) / 4096;
    if (pages == 0) pages = 1;
    size_t rw_bytes = pages * 4096;
    size_t total = rw_bytes + 4096;
    char *base = (char *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(base != NULL);
    GuardBuf g = { base, base, base + rw_bytes };
    if (!base) return g;
    DWORD oldp = 0;
    CHECK(VirtualProtect(base + rw_bytes, 4096, PAGE_NOACCESS, &oldp) != 0);
    char *p = base + rw_bytes - len_bytes;
    if (len_bytes) memset(p, fill, len_bytes);
    g.ptr = p;
    return g;
}

static GuardBuf alloc_guarded_wchars(size_t len_wchars, WCHAR fill)
{
    GuardBuf g = alloc_guarded_bytes(len_wchars * sizeof(WCHAR), 0);
    if (g.base) {
        WCHAR *w = (WCHAR *)g.ptr;
        for (size_t i = 0; i < len_wchars; i++) w[i] = fill;
    }
    return g;
}

static void free_guarded(GuardBuf *g)
{
    if (g && g->base) {
        VirtualFree(g->base, 0, MEM_RELEASE);
        g->base = g->ptr = g->guard = NULL;
    }
}

/* ---- 1. msvcrt_printf (%.*ls precision & DbgPrint O_SAFE_PTRS) ---- */
static char g_dbg_captured[512];
static volatile int g_dbg_hits;

static LONG CALLBACK dbgprint_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0x40010006u) {
        if (ep->ExceptionRecord->NumberParameters >= 2 && ep->ExceptionRecord->ExceptionInformation[1]) {
            const char *s = (const char *)ep->ExceptionRecord->ExceptionInformation[1];
            size_t n = ep->ExceptionRecord->ExceptionInformation[0];
            if (n > sizeof(g_dbg_captured)) n = sizeof(g_dbg_captured);
            if (n > 0) {
                memcpy(g_dbg_captured, s, n - 1);
                g_dbg_captured[n - 1] = '\0';
            }
            g_dbg_hits++;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    ULONG_PTR Reserved1;
    void *PebBaseAddress;
    ULONG_PTR Reserved2[2];
    ULONG_PTR UniqueProcessId;
    ULONG_PTR Reserved3;
} PBI_MIN;

static void test_msvcrt_printf(void)
{
    GuardBuf gw4 = alloc_guarded_wchars(4, L'A');
    GuardBuf gw3 = alloc_guarded_wchars(3, L'Z');
    char buf[64];

    /* Narrow snprintf with %.*ls must NOT scan past prec WCHARs */
    memset(buf, 0xCC, sizeof buf);
    int r = _snprintf(buf, sizeof buf, "%.*ls", 4, (const WCHAR *)gw4.ptr);
    CHECK(r == 4);
    CHECK(strcmp(buf, "AAAA") == 0);

    memset(buf, 0xCC, sizeof buf);
    r = _snprintf(buf, sizeof buf, "%.3S", (const WCHAR *)gw3.ptr);
    CHECK(r == 3);
    CHECK(strcmp(buf, "ZZZ") == 0);

    /* Zero precision must not dereference even a guard page */
    memset(buf, 0xCC, sizeof buf);
    r = _snprintf(buf, sizeof buf, "[%.0ls]", (const WCHAR *)gw4.guard);
    CHECK(r == 2);
    CHECK(strcmp(buf, "[]") == 0);

    /* NUL-terminated string shorter than prec before guard page */
    GuardBuf gw_nul = alloc_guarded_wchars(3, L'B');
    ((WCHAR *)gw_nul.ptr)[2] = 0;
    memset(buf, 0xCC, sizeof buf);
    r = _snprintf(buf, sizeof buf, "%.*ls", 10, (const WCHAR *)gw_nul.ptr);
    CHECK(r == 2);
    CHECK(strcmp(buf, "BB") == 0);

    /* Wide _snwprintf with narrow input (L"%.0hs", L"%.0S", L"%.*hs", L"%.*S", UTF-8 L"%.2hs") */
    {
        WCHAR wbuf[64];
        GuardBuf ga4 = alloc_guarded_bytes(4, 'Q');
        GuardBuf ga_nul = alloc_guarded_bytes(3, 'M');
        ((char *)ga_nul.ptr)[2] = '\0';

        /* Zero precision on PAGE_NOACCESS guard page must read 0 bytes */
        memset(wbuf, 0xCC, sizeof wbuf);
        r = _snwprintf(wbuf, 64, L"[%.0hs]", (const char *)ga4.guard);
        CHECK(r == 2);
        CHECK(wcscmp(wbuf, L"[]") == 0);

        memset(wbuf, 0xCC, sizeof wbuf);
        r = _snwprintf(wbuf, 64, L"[%.0S]", (const char *)ga4.guard);
        CHECK(r == 2);
        CHECK(wcscmp(wbuf, L"[]") == 0);

        /* Positive precision on unterminated 4-byte ASCII buffer before guard page */
        memset(wbuf, 0xCC, sizeof wbuf);
        r = _snwprintf(wbuf, 64, L"%.*hs", 4, (const char *)ga4.ptr);
        CHECK(r == 4);
        CHECK(wcscmp(wbuf, L"QQQQ") == 0);

        memset(wbuf, 0xCC, sizeof wbuf);
        r = _snwprintf(wbuf, 64, L"%.4S", (const char *)ga4.ptr);
        CHECK(r == 4);
        CHECK(wcscmp(wbuf, L"QQQQ") == 0);

        /* NUL-terminated narrow string shorter than prec before guard page */
        memset(wbuf, 0xCC, sizeof wbuf);
        r = _snwprintf(wbuf, 64, L"%.*hs", 10, (const char *)ga_nul.ptr);
        CHECK(r == 2);
        CHECK(wcscmp(wbuf, L"MM") == 0);

        /* Multibyte UTF-8: two 2-byte chars (4 bytes) before guard page with prec == 2 WCHARs */
        setlocale(LC_CTYPE, ".UTF8");
        GuardBuf gu4 = alloc_guarded_bytes(4, 0);
        ((unsigned char *)gu4.ptr)[0] = 0xC3; ((unsigned char *)gu4.ptr)[1] = 0xA9;
        ((unsigned char *)gu4.ptr)[2] = 0xC3; ((unsigned char *)gu4.ptr)[3] = 0xA9;
        memset(wbuf, 0xCC, sizeof wbuf);
        r = _snwprintf(wbuf, 64, L"%.2hs", (const char *)gu4.ptr);
        CHECK(r == 2);
        CHECK(wbuf[0] == 0x00E9 && wbuf[1] == 0x00E9 && wbuf[2] == 0);
        setlocale(LC_CTYPE, "C");

        free_guarded(&gu4);
        free_guarded(&ga_nul);
        free_guarded(&ga4);
    }

    /* DbgPrint (O_SAFE_PTRS path) */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef ULONG (__cdecl *dbgprint_fn)(const char *, ...);
    typedef LONG (WINAPI *ntqip_fn)(HANDLE, DWORD, void *, ULONG, ULONG *);
    dbgprint_fn pDbgPrint = (dbgprint_fn)GetProcAddress(ntdll, "DbgPrint");
    ntqip_fn pNtQIP = (ntqip_fn)GetProcAddress(ntdll, "NtQueryInformationProcess");
    CHECK(pDbgPrint != NULL);
    CHECK(pNtQIP != NULL);
    if (pDbgPrint && pNtQIP) {
        PBI_MIN pbi;
        memset(&pbi, 0, sizeof pbi);
        LONG st = pNtQIP(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL);
        CHECK(st == 0 && pbi.PebBaseAddress != NULL);
        if (st == 0 && pbi.PebBaseAddress) {
            volatile unsigned char *being_debugged = (volatile unsigned char *)pbi.PebBaseAddress + 2;
            unsigned char saved_dbg = *being_debugged;
            void *veh = AddVectoredExceptionHandler(1, dbgprint_veh);
            *being_debugged = 1;

            g_dbg_hits = 0;
            g_dbg_captured[0] = '\0';
            ULONG dr = pDbgPrint("%.*ls", 4, (const WCHAR *)gw4.ptr);
            CHECK(dr == 0);
            CHECK(g_dbg_hits >= 1);
            CHECK(strcmp(g_dbg_captured, "AAAA") == 0);

            /* Scanning 5 WCHARs across 4-WCHAR guarded buffer must return STATUS_ACCESS_VIOLATION, not SIGSEGV */
            dr = pDbgPrint("%.*ls", 5, (const WCHAR *)gw4.ptr);
            CHECK(dr == 0xC0000005u);

            /* Unbounded %ls on unterminated guarded buffer must return STATUS_ACCESS_VIOLATION */
            dr = pDbgPrint("%ls", (const WCHAR *)gw4.ptr);
            CHECK(dr == 0xC0000005u);

            /* Zero precision %.0ls on guard page must succeed */
            dr = pDbgPrint("%.0ls", (const WCHAR *)gw4.guard);
            CHECK(dr == 0);

            *being_debugged = saved_dbg;
            if (veh) RemoveVectoredExceptionHandler(veh);
        }
    }

    free_guarded(&gw_nul);
    free_guarded(&gw3);
    free_guarded(&gw4);
}

/* ---- 2. winsqlite3.dll (probe_cstr_opt / probe_wstr_opt) ---- */
static void test_winsqlite3(void)
{
    HMODULE m = LoadLibraryA("winsqlite3.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef int (WINAPI *open_fn)(const char *, void **);
    typedef int (WINAPI *open16_fn)(const void *, void **);
    typedef int (WINAPI *close_fn)(void *);
    typedef int (WINAPI *complete_fn)(const char *);
    typedef int (WINAPI *complete16_fn)(const void *);
    typedef int (WINAPI *exec_fn)(void *, const char *, void *, void *, char **);

    open_fn pOpen = (open_fn)GetProcAddress(m, "sqlite3_open");
    open16_fn pOpen16 = (open16_fn)GetProcAddress(m, "sqlite3_open16");
    close_fn pClose = (close_fn)GetProcAddress(m, "sqlite3_close");
    complete_fn pComp = (complete_fn)GetProcAddress(m, "sqlite3_complete");
    complete16_fn pComp16 = (complete16_fn)GetProcAddress(m, "sqlite3_complete16");
    exec_fn pExec = (exec_fn)GetProcAddress(m, "sqlite3_exec");
    CHECK(pOpen && pOpen16 && pClose && pComp && pComp16 && pExec);
    if (!pOpen || !pOpen16 || !pClose || !pComp || !pComp16 || !pExec) return;

    GuardBuf g1m = alloc_guarded_bytes(1u << 20, 'x');
    GuardBuf gw512k = alloc_guarded_wchars(1u << 19, L'x');

    void *db = (void *)0x1234;
    CHECK(pOpen((const char *)g1m.ptr, &db) != 0);
    CHECK(pComp((const char *)g1m.ptr) == 0);

    db = NULL;
    CHECK(pOpen16(gw512k.ptr, &db) != 0);
    CHECK(pComp16(gw512k.ptr) == 0);

    /* Open :memory: and pass unterminated 1 MiB SQL to sqlite3_exec */
    void *memdb = NULL;
    if (pOpen(":memory:", &memdb) == 0 && memdb) {
        CHECK(pExec(memdb, (const char *)g1m.ptr, NULL, NULL, NULL) != 0);
        pClose(memdb);
    }

    free_guarded(&gw512k);
    free_guarded(&g1m);
}

/* ---- 3. rasapi32.dll (probe_ras_astr / wstr / book_check) ---- */
static void test_rasapi32(void)
{
    HMODULE m = LoadLibraryA("rasapi32.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef DWORD (WINAPI *val_a_fn)(const char *, const char *);
    typedef DWORD (WINAPI *val_w_fn)(const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *ren_a_fn)(const char *, const char *, const char *);
    val_a_fn pValA = (val_a_fn)GetProcAddress(m, "RasValidateEntryNameA");
    val_w_fn pValW = (val_w_fn)GetProcAddress(m, "RasValidateEntryNameW");
    ren_a_fn pRenA = (ren_a_fn)GetProcAddress(m, "RasRenameEntryA");
    CHECK(pValA && pValW && pRenA);
    if (!pValA || !pValW) return;

    GuardBuf g32k = alloc_guarded_bytes(32768, 'r');
    GuardBuf gw32k = alloc_guarded_wchars(32768, L'r');

    CHECK(pValA(NULL, (const char *)g32k.ptr) != 0);
    CHECK(pValA((const char *)g32k.ptr, "ValidEntry") != 0);
    CHECK(pValW(NULL, (const WCHAR *)gw32k.ptr) != 0);
    CHECK(pValW((const WCHAR *)gw32k.ptr, L"ValidEntry") == ERROR_INVALID_PARAMETER);
    if (pRenA) CHECK(pRenA(NULL, "OldEntry", (const char *)g32k.ptr) == ERROR_INVALID_NAME);

    free_guarded(&gw32k);
    free_guarded(&g32k);
}

/* ---- 4. eventlog.cpp (OpenBackupEventLogA/W, BackupEventLogA/W) ---- */
static void test_eventlog(void)
{
    GuardBuf g32k = alloc_guarded_bytes(32768, 'e');
    GuardBuf g260 = alloc_guarded_bytes(260, 's');
    GuardBuf gw32k = alloc_guarded_wchars(32768, L'e');
    GuardBuf gw260 = alloc_guarded_wchars(260, L's');

    SetLastError(0);
    CHECK(OpenBackupEventLogA(NULL, (const char *)g32k.ptr) == NULL);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    SetLastError(0);
    CHECK(OpenBackupEventLogA((const char *)g260.ptr, "nonexistent.evt") == NULL);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    SetLastError(0);
    CHECK(!BackupEventLogA(NULL, (const char *)g32k.ptr));
    /* Win11 26100: NULL handle returns ERROR_INVALID_HANDLE (handle checked before filename; still no SIGSEGV on g32k) */
    CHECK(GetLastError() == ERROR_INVALID_HANDLE);

    SetLastError(0);
    CHECK(OpenBackupEventLogW(NULL, (const WCHAR *)gw32k.ptr) == NULL);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    SetLastError(0);
    CHECK(OpenBackupEventLogW((const WCHAR *)gw260.ptr, L"nonexistent.evt") == NULL);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    SetLastError(0);
    CHECK(!BackupEventLogW(NULL, (const WCHAR *)gw32k.ptr));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE);

    free_guarded(&gw260);
    free_guarded(&gw32k);
    free_guarded(&g260);
    free_guarded(&g32k);
}

/* ---- 5. credman.cpp (CredIsMarshaledCredentialA, CredUnmarshalCredentialA, CredReadDomainCredentialsA/W) ---- */
static void test_credman(void)
{
    GuardBuf g128k = alloc_guarded_bytes(131072, 'c');
    GuardBuf g32k = alloc_guarded_bytes(32768, 't');
    GuardBuf gw32k = alloc_guarded_wchars(32768, L't');

    SetLastError(0);
    CHECK(!CredIsMarshaledCredentialA((const char *)g128k.ptr));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    CRED_MARSHAL_TYPE ctype = 0;
    PVOID cout = NULL;
    SetLastError(0);
    CHECK(!CredUnmarshalCredentialA((const char *)g128k.ptr, &ctype, &cout));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    CREDENTIAL_TARGET_INFORMATIONA tiA;
    memset(&tiA, 0, sizeof tiA);
    tiA.TargetName = (LPSTR)g32k.ptr;
    DWORD cnt = 0;
    PCREDENTIALA *credsA = NULL;
    SetLastError(0);
    CHECK(!CredReadDomainCredentialsA(&tiA, 0, &cnt, &credsA));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    CREDENTIAL_TARGET_INFORMATIONW tiW;
    memset(&tiW, 0, sizeof tiW);
    tiW.TargetName = (LPWSTR)gw32k.ptr;
    PCREDENTIALW *credsW = NULL;
    SetLastError(0);
    CHECK(!CredReadDomainCredentialsW(&tiW, 0, &cnt, &credsW));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    free_guarded(&gw32k);
    free_guarded(&g32k);
    free_guarded(&g128k);
}

/* ---- 6. crypt32_ext.cpp ---- */
static void test_crypt32_ext(void)
{
    HMODULE m = LoadLibraryA("crypt32.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef BOOL (WINAPI *add_sys_w_fn)(const WCHAR *, const BYTE *, DWORD);
    typedef BOOL (WINAPI *add_sys_a_fn)(const char *, const BYTE *, DWORD);
    typedef BOOL (WINAPI *reg_sys_fn)(const void *, DWORD, void *, void *);
    typedef BOOL (WINAPI *unreg_phys_fn)(const void *, DWORD, const WCHAR *);
    typedef BOOL (WINAPI *read_pub_fn)(const WCHAR *, DWORD *);

    add_sys_w_fn pAddSysW = (add_sys_w_fn)GetProcAddress(m, "CertAddEncodedCertificateToSystemStoreW");
    add_sys_a_fn pAddSysA = (add_sys_a_fn)GetProcAddress(m, "CertAddEncodedCertificateToSystemStoreA");
    reg_sys_fn pRegSys = (reg_sys_fn)GetProcAddress(m, "CertRegisterSystemStore");
    unreg_phys_fn pUnregPhys = (unreg_phys_fn)GetProcAddress(m, "CertUnregisterPhysicalStore");
    read_pub_fn pReadPub = (read_pub_fn)GetProcAddress(m, "I_CryptReadTrustedPublisherDWORDValueFromRegistry");
    CHECK(pAddSysW && pAddSysA && pRegSys && pUnregPhys && pReadPub);

    GuardBuf g512 = alloc_guarded_bytes(512, 'S');
    GuardBuf gw512 = alloc_guarded_wchars(512, L'S');
    GuardBuf gw256 = alloc_guarded_wchars(256, L'P');

    BYTE dummy[4] = { 0x30, 0x02, 0x05, 0x00 };
    if (pAddSysW) CHECK(!pAddSysW((const WCHAR *)gw512.ptr, dummy, sizeof dummy));
    if (pAddSysA) CHECK(!pAddSysA((const char *)g512.ptr, dummy, sizeof dummy));
    if (pRegSys)  CHECK(!pRegSys(gw512.ptr, CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL));
    if (pUnregPhys) CHECK(!pUnregPhys(L"MY", CERT_SYSTEM_STORE_CURRENT_USER, (const WCHAR *)gw256.ptr));
    if (pReadPub) {
        DWORD val = 123;
        CHECK(!pReadPub((const WCHAR *)gw256.ptr, &val));
    }

    free_guarded(&gw256);
    free_guarded(&gw512);
    free_guarded(&g512);
}

/* ---- 7. mapi32.dll (ScCopyProps / OpenStreamOnFile) ---- */
typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LPSTR lpszA;
        LPWSTR lpszW;
        uint64_t pad;
    } Value;
} MAPI_SPropValue_MIN;

static LONG WINAPI dummy_alloc_more(ULONG cb, LPVOID obj, LPVOID *out)
{
    (void)obj;
    if (!out) return (LONG)0x80070057u;
    *out = HeapAlloc(GetProcessHeap(), 0, cb ? cb : 1);
    return *out ? 0 : (LONG)0x8007000Eu;
}

static void test_mapi32(void)
{
    HMODULE m = LoadLibraryA("mapi32.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef HRESULT (WINAPI *open_stm_fn)(void *, void *, ULONG, LPCSTR, LPCSTR, void **);
    typedef LONG (WINAPI *copy_props_fn)(INT, MAPI_SPropValue_MIN *, void *, ULONG *);
    typedef LONG (WINAPI *prop_copy_more_fn)(MAPI_SPropValue_MIN *, const MAPI_SPropValue_MIN *,
                                             LONG (WINAPI *)(ULONG, LPVOID, LPVOID *), LPVOID);

    open_stm_fn pOpenStm = (open_stm_fn)GetProcAddress(m, "OpenStreamOnFile");
    copy_props_fn pCopyProps = (copy_props_fn)GetProcAddress(m, "ScCopyProps@16");
    if (!pCopyProps) pCopyProps = (copy_props_fn)GetProcAddress(m, "ScCopyProps");
    prop_copy_more_fn pCopyMore = (prop_copy_more_fn)GetProcAddress(m, "PropCopyMore@16");
    if (!pCopyMore) pCopyMore = (prop_copy_more_fn)GetProcAddress(m, "PropCopyMore");
    CHECK(pOpenStm != NULL);
    CHECK(pCopyProps != NULL);
    CHECK(pCopyMore != NULL);

    GuardBuf g32k = alloc_guarded_bytes(32768, 'm');
    if (pOpenStm) {
        void *stm = NULL;
        CHECK(pOpenStm(NULL, NULL, 0, (LPCSTR)g32k.ptr, NULL, &stm) != S_OK);
    }

    if (pCopyProps || pCopyMore) {
        GuardBuf g1m = alloc_guarded_bytes(1u << 20, 'a');
        GuardBuf gw1m = alloc_guarded_wchars(1u << 20, L'w');
        unsigned char dst[256];
        ULONG cb = 0;

        MAPI_SPropValue_MIN pA;
        memset(&pA, 0, sizeof pA);
        pA.ulPropTag = 0x0001001Eu; /* PT_STRING8 = 0x001E */
        pA.Value.lpszA = (LPSTR)g1m.ptr;
        if (pCopyProps) CHECK(pCopyProps(1, &pA, dst, &cb) != 0);

        MAPI_SPropValue_MIN pW;
        memset(&pW, 0, sizeof pW);
        pW.ulPropTag = 0x0001001Fu; /* PT_UNICODE = 0x001F */
        pW.Value.lpszW = (LPWSTR)gw1m.ptr;
        if (pCopyProps) CHECK(pCopyProps(1, &pW, dst, &cb) != 0);

        if (pCopyMore) {
            MAPI_SPropValue_MIN outProp;
            memset(&outProp, 0, sizeof outProp);
            CHECK(pCopyMore(&outProp, &pA, dummy_alloc_more, NULL) != 0);
            CHECK(pCopyMore(&outProp, &pW, dummy_alloc_more, NULL) != 0);
        }

        free_guarded(&gw1m);
        free_guarded(&g1m);
    }

    free_guarded(&g32k);
}

/* ---- 8. shdocvw.dll (ImportPrivacySettings, DoFileDownload) ---- */
static void test_shdocvw(void)
{
    HMODULE m = LoadLibraryA("shdocvw.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef BOOL (WINAPI *imp_priv_fn)(LPCWSTR, BOOL *, BOOL *);
    typedef BOOL (WINAPI *do_dl_fn)(LPWSTR);
    imp_priv_fn pImp = (imp_priv_fn)GetProcAddress(m, "ImportPrivacySettings");
    do_dl_fn pDl = (do_dl_fn)GetProcAddress(m, "DoFileDownload");
    CHECK(pImp && pDl);

    GuardBuf gw32k = alloc_guarded_wchars(32768, L'h');
    BOOL gp = TRUE, pp = TRUE;
    if (pImp) {
        SetLastError(0);
        CHECK(!pImp((LPCWSTR)gw32k.ptr, &gp, &pp));
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    }
    if (pDl) {
        SetLastError(0);
        CHECK(!pDl((LPWSTR)gw32k.ptr));
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    }

    free_guarded(&gw32k);
}

/* ---- 9. rpcrt4.dll (MIDL_wchar_strcpy) ---- */
static void test_rpcrt4(void)
{
    HMODULE m = LoadLibraryA("rpcrt4.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef void (WINAPI *midl_strcpy_fn)(WCHAR *, const WCHAR *);
    midl_strcpy_fn pCpy = (midl_strcpy_fn)GetProcAddress(m, "MIDL_wchar_strcpy");
    CHECK(pCpy != NULL);
    if (!pCpy) return;

    GuardBuf gw1m = alloc_guarded_wchars(1024 * 1024, L'r');
    WCHAR dst[16];
    dst[0] = L'K';
    pCpy(dst, (const WCHAR *)gw1m.ptr);
    /* Must reject unterminated string cleanly without crashing or clobbering dst */
    CHECK(dst[0] == L'K');

    free_guarded(&gw1m);
}

/* ---- 10. normaliz / ntdll (RtlIdnToAscii) ---- */
static void test_normaliz(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *rtl_idn_fn)(DWORD, const WCHAR *, INT, WCHAR *, INT *);
    rtl_idn_fn pIdn = (rtl_idn_fn)GetProcAddress(ntdll, "RtlIdnToAscii");
    CHECK(pIdn != NULL);
    if (!pIdn) return;

    GuardBuf gw32k = alloc_guarded_wchars(32768, L'a');
    WCHAR out[64];
    INT cap = 64;
    LONG st = pIdn(0, (const WCHAR *)gw32k.ptr, -1, out, &cap);
    CHECK((ULONG)st == 0xC0000005u);

    free_guarded(&gw32k);
}

/* ---- 11. wintrust.dll (WTHelperGetFileHash) ---- */
static void test_wintrust(void)
{
    HMODULE m = LoadLibraryA("wintrust.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef LONG (WINAPI *wt_hash_fn)(const WCHAR *, DWORD, void *, BYTE *, DWORD *, DWORD *);
    wt_hash_fn pHash = (wt_hash_fn)GetProcAddress(m, "WTHelperGetFileHash");
    CHECK(pHash != NULL);
    if (!pHash) return;

    GuardBuf gw32k = alloc_guarded_wchars(32768, L'f');
    DWORD cb = 0;
    CHECK(pHash((const WCHAR *)gw32k.ptr, 0, NULL, NULL, &cb, NULL) == ERROR_INVALID_PARAMETER);

    free_guarded(&gw32k);
}

/* ---- 12. activeds.dll (PropVariantToAdsType) ---- */
static void test_activeds(void)
{
    HMODULE m = LoadLibraryA("activeds.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef HRESULT (WINAPI *pv2ads_fn)(VARIANT *, DWORD, void **, DWORD *);
    pv2ads_fn pFn = (pv2ads_fn)GetProcAddress(m, "PropVariantToAdsType");
    CHECK(pFn != NULL);
    if (!pFn) return;

    GuardBuf gw1m = alloc_guarded_wchars(1048576, L'v');
    VARIANT var;
    VariantInit(&var);
    var.vt = VT_BSTR;
    var.bstrVal = (BSTR)gw1m.ptr;
    void *vals = NULL;
    DWORD cnt = 0;
    CHECK(FAILED(pFn(&var, 1, &vals, &cnt)));

    free_guarded(&gw1m);
}

/* ---- 13. shcore.dll (CreateRandomAccessStreamOnFile) ---- */
static void test_shcore(void)
{
    HMODULE m = LoadLibraryA("shcore.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef HRESULT (WINAPI *cras_fn)(const WCHAR *, DWORD, const GUID *, void **);
    cras_fn pFn = (cras_fn)GetProcAddress(m, "CreateRandomAccessStreamOnFile");
    CHECK(pFn != NULL);
    if (!pFn) return;

    GuardBuf gw32k = alloc_guarded_wchars(32768, L's');
    void *ppv = NULL;
    CHECK(pFn((const WCHAR *)gw32k.ptr, 0, &IID_IUnknown, &ppv) == E_INVALIDARG);

    free_guarded(&gw32k);
}

/* ---- 14. odbccp32.dll (SQLConfigDataSourceW/A — read_guest_multi_wstr/astr) ---- */
static void test_odbc32(void)
{
    HMODULE m = LoadLibraryA("odbccp32.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef BOOL (WINAPI *cfg_w_fn)(HWND, WORD, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *cfg_a_fn)(HWND, WORD, LPCSTR, LPCSTR);
    cfg_w_fn pCfgW = (cfg_w_fn)GetProcAddress(m, "SQLConfigDataSourceW");
    cfg_a_fn pCfgA = (cfg_a_fn)GetProcAddress(m, "SQLConfigDataSource");
    CHECK(pCfgW && pCfgA);

    GuardBuf gw8k = alloc_guarded_wchars(8192, L'k');
    GuardBuf g8k = alloc_guarded_bytes(8192, 'k');

    if (pCfgW) CHECK(!pCfgW(NULL, 1 /* ODBC_ADD_DSN */, L"SQLite3", (LPCWSTR)gw8k.ptr));
    if (pCfgA) CHECK(!pCfgA(NULL, 1 /* ODBC_ADD_DSN */, "SQLite3", (LPCSTR)g8k.ptr));

    /* Also test >1024 items without double-NUL terminator */
    size_t n_items = 1030;
    WCHAR *manyW = (WCHAR *)calloc(n_items * 2 + 2, sizeof(WCHAR));
    CHECK(manyW != NULL);
    if (manyW && pCfgW) {
        for (size_t i = 0; i < n_items; i++) {
            manyW[i * 2] = L'x';
            manyW[i * 2 + 1] = 0;
        }
        CHECK(!pCfgW(NULL, 1, L"SQLite3", manyW));
    }
    free(manyW);

    free_guarded(&g8k);
    free_guarded(&gw8k);
}

/* ---- 15. winscard.dll (SCardListReadersA/W — read_multi_ansi/wide) ---- */
static void test_winscard(void)
{
    HMODULE m = LoadLibraryA("winscard.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef LONG (WINAPI *lr_a_fn)(ULONG_PTR, LPCSTR, LPSTR, LPDWORD);
    typedef LONG (WINAPI *lr_w_fn)(ULONG_PTR, LPCWSTR, LPWSTR, LPDWORD);
    lr_a_fn pLrA = (lr_a_fn)GetProcAddress(m, "SCardListReadersA");
    lr_w_fn pLrW = (lr_w_fn)GetProcAddress(m, "SCardListReadersW");
    CHECK(pLrA && pLrW);

    GuardBuf g4k = alloc_guarded_bytes(4096, 'g');
    GuardBuf gw4k = alloc_guarded_wchars(4096, L'g');
    DWORD cch = 0;

    if (pLrA) CHECK(pLrA(0, (LPCSTR)g4k.ptr, NULL, &cch) == (LONG)0x80100004u /* SCARD_E_INVALID_PARAMETER */);
    if (pLrW) CHECK(pLrW(0, (LPCWSTR)gw4k.ptr, NULL, &cch) == (LONG)0x80100004u);

    free_guarded(&gw4k);
    free_guarded(&g4k);
}

/* ---- 16. nddeapi.dll (p4_satellites.cpp: NDdeShareAddA — ndde_read_items_a) ---- */
typedef struct {
    LONG   lRevision;
    LPSTR  lpszShareName;
    LONG   lShareType;
    LPSTR  lpszAppTopicList;
    LONG   fSharedFlag;
    LONG   fService;
    LONG   fStartAppFlag;
    LONG   nCmdShow;
    LONG   qModifyId[2];
    LONG   cNumItems;
    LPSTR  lpszItemList;
} NDDE_SHAREINFO_A_MIN;

static void test_nddeapi(void)
{
    HMODULE m = LoadLibraryA("nddeapi.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef UINT (WINAPI *add_a_fn)(LPSTR, UINT, void *, BYTE *, DWORD);
    add_a_fn pAddA = (add_a_fn)GetProcAddress(m, "NDdeShareAddA");
    CHECK(pAddA != NULL);
    if (!pAddA) return;

    GuardBuf g1k = alloc_guarded_bytes(1024, 'i');
    char topic[] = "app|topic\0";
    NDDE_SHAREINFO_A_MIN si;
    memset(&si, 0, sizeof si);
    si.lRevision = 1;
    si.lpszShareName = (LPSTR)"testshare481";
    si.lShareType = 1;
    si.lpszAppTopicList = topic;
    si.lpszItemList = (LPSTR)g1k.ptr;
    CHECK(pAddA(NULL, 2, NULL, (BYTE *)&si, sizeof si) != 0);

    free_guarded(&g1k);
}

int main(void)
{
    test_msvcrt_printf();
    test_winsqlite3();
    test_rasapi32();
    test_eventlog();
    test_credman();
    test_crypt32_ext();
    test_mapi32();
    test_shdocvw();
    test_rpcrt4();
    test_normaliz();
    test_wintrust();
    test_activeds();
    test_shcore();
    test_odbc32();
    test_winscard();
    test_nddeapi();

    if (fails) {
        printf("HARDENING_SAFE_CSTRNLEN_481 FAIL (%d)\n", fails);
        return 1;
    }
    printf("HARDENING_SAFE_CSTRNLEN_481 OK\n");
    return 0;
}
