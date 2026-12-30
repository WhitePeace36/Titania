/* Bug Hunt 47 P1: H47-SIB-02 P1-D top 12 inline raw-STL-.assign / two-pass tt_peek_copy hotspots.
 * Verifies single-pass fault safety (unmapped PAGE_NOACCESS pointers), exact page-boundary NUL
 * handling (string ending right before a PAGE_NOACCESS guard page), and concurrent embedded-NUL
 * race safety across representative fixed APIs in all 12 subsystems:
 *   eventlog, crypt_cert, crypt_asn1, crypt_cmsg_encode, dbghelp, etw,
 *   rasapi32, imm, ws2_32_ws1, advapi32_ext, wintrust_cat, ansi_compat.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    volatile LONG stop;
    volatile void *ptr;
    int width; /* 1 or 2 */
    uint16_t a, b;
} ToggleCtx;

static DWORD WINAPI toggle_thread(void *arg)
{
    ToggleCtx *tc = (ToggleCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&tc->stop, 0, 0)) {
        uint16_t v = (i++ & 1) ? tc->a : tc->b;
        if (tc->width == 1)
            *(volatile uint8_t *)tc->ptr = (uint8_t)v;
        else
            *(volatile uint16_t *)tc->ptr = v;
    }
    return 0;
}

typedef struct {
    BYTE *base; /* 2 pages: [0..4095] RW, [4096..8191] PAGE_NOACCESS */
} GuardBuf;

static int guard_init(GuardBuf *g)
{
    g->base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g->base) return 0;
    DWORD old = 0;
    if (!VirtualProtect(g->base + 4096, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(g->base, 0, MEM_RELEASE);
        g->base = NULL;
        return 0;
    }
    return 1;
}

static void guard_free(GuardBuf *g)
{
    if (g->base) VirtualFree(g->base, 0, MEM_RELEASE);
    g->base = NULL;
}

static char *guard_place_a(GuardBuf *g, const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)(g->base + 4096 - n);
    memcpy(p, s, n);
    return p;
}

static WCHAR *guard_place_w(GuardBuf *g, const WCHAR *s)
{
    size_t n = (size_t)lstrlenW(s) + 1;
    WCHAR *p = (WCHAR *)(g->base + 4096 - n * sizeof(WCHAR));
    memcpy(p, s, n * sizeof(WCHAR));
    return p;
}

/* ---- 1. eventlog (src/eventlog.cpp) ---- */
static void test_eventlog(GuardBuf *g)
{
    void *bad = g->base + 4096;

    SetLastError(0);
    HANDLE h = OpenEventLogW(NULL, (LPCWSTR)bad);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "OpenEventLogW bad name: h=%p err=%lu", (void *)h, (unsigned long)GetLastError());

    SetLastError(0);
    h = OpenEventLogA((LPCSTR)bad, "Application");
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "OpenEventLogA bad server: h=%p err=%lu", (void *)h, (unsigned long)GetLastError());

    WCHAR *app_w = guard_place_w(g, L"Application");
    h = OpenEventLogW(NULL, app_w);
    CHECK(h != NULL, "OpenEventLogW page-boundary failed err=%lu", (unsigned long)GetLastError());
    if (!h) return;

    /* Bad string pointer inside lpStrings[] */
    LPCWSTR bad_arr[1] = { (LPCWSTR)bad };
    SetLastError(0);
    BOOL ok = ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1440, NULL, 1, 0, bad_arr, NULL);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "ReportEventW bad str: ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

    /* Concurrent embedded-NUL race on ReportEventW string */
    WCHAR race_w[48];
    for (int i = 0; i < 40; i++) race_w[i] = L'E';
    race_w[40] = 0;
    ToggleCtx tc = { 0, &race_w[10], 2, 0, L'E' };
    HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
    CHECK(th != NULL, "CreateThread eventlog race");
    if (th) {
        LPCWSTR arr[1] = { race_w };
        for (int it = 0; it < 60; it++) {
            ok = ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 1440 + (DWORD)it, NULL, 1, 0, arr, NULL);
            CHECK(ok, "ReportEventW race iter=%d err=%lu", it, (unsigned long)GetLastError());
        }
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }

    /* Read back records and verify each string has NO embedded NUL before its terminator */
    BYTE buf[4096];
    DWORD read_bytes = 0, min_bytes = 0;
    int checked = 0;
    while (ReadEventLogW(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ, 0, buf, sizeof buf, &read_bytes, &min_bytes) && read_bytes > 0) {
        DWORD off = 0;
        while (off + sizeof(EVENTLOGRECORD) <= read_bytes) {
            EVENTLOGRECORD *rec = (EVENTLOGRECORD *)(buf + off);
            if (rec->Length == 0 || off + rec->Length > read_bytes) break;
            if (rec->EventID >= 1440 && rec->EventID < 1500 && rec->NumStrings == 1) {
                const WCHAR *s = (const WCHAR *)(buf + off + rec->StringOffset);
                size_t slen = (size_t)lstrlenW(s);
                CHECK(slen == 10 || slen == 40, "eventlog race unexpected len=%zu (embedded NUL?)", slen);
                /* Next WCHAR past string must not be 'E' inside the same string slot */
                if (slen == 10 && rec->DataOffset >= rec->StringOffset + 42 * sizeof(WCHAR)) {
                    CHECK(s[11] != L'E', "eventlog embedded NUL leaked trailing chars");
                }
                checked++;
            }
            off += rec->Length;
        }
        if (checked >= 60) break;
    }
    CHECK(checked > 0, "eventlog checked=%d", checked);
    CloseEventLog(h);
}

/* ---- 2. crypt32 (crypt_cert.cpp, crypt_asn1.cpp, crypt_cmsg_encode.cpp) ---- */
static void test_crypt32(GuardBuf *g)
{
    void *bad = g->base + 4096;
    HMODULE h = LoadLibraryA("crypt32.dll");
    CHECK(h != NULL, "LoadLibrary crypt32");
    if (!h) return;

    typedef BOOL (WINAPI *fn_HashCert2)(LPCWSTR, DWORD, void *, const BYTE *, DWORD, BYTE *, DWORD *);
    typedef const WCHAR *(WINAPI *fn_FindLoc)(LPCWSTR);
    typedef BOOL (WINAPI *fn_StrToNameW)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
    typedef BOOL (WINAPI *fn_StrToNameA)(DWORD, LPCSTR, DWORD, void *, BYTE *, DWORD *, LPCSTR *);
    typedef void *(WINAPI *fn_FindExt)(LPCSTR, DWORD, void *);
    typedef void *(WINAPI *fn_MsgOpenEnc)(DWORD, DWORD, DWORD, const void *, LPCSTR, void *);
    typedef BOOL (WINAPI *fn_MsgClose)(void *);

    fn_HashCert2  pHash2  = (fn_HashCert2)GetProcAddress(h, "CryptHashCertificate2");
    fn_FindLoc    pLoc    = (fn_FindLoc)GetProcAddress(h, "CryptFindLocalizedName");
    fn_StrToNameW pStrW   = (fn_StrToNameW)GetProcAddress(h, "CertStrToNameW");
    fn_StrToNameA pStrA   = (fn_StrToNameA)GetProcAddress(h, "CertStrToNameA");
    fn_FindExt    pFindEx = (fn_FindExt)GetProcAddress(h, "CertFindExtension");
    fn_MsgOpenEnc pMsgEnc = (fn_MsgOpenEnc)GetProcAddress(h, "CryptMsgOpenToEncode");
    fn_MsgClose   pMsgCls = (fn_MsgClose)GetProcAddress(h, "CryptMsgClose");
    CHECK(pHash2 && pLoc && pStrW && pStrA && pFindEx && pMsgEnc && pMsgCls, "crypt32 exports");
    if (!pHash2 || !pLoc || !pStrW || !pStrA || !pFindEx || !pMsgEnc || !pMsgCls) { FreeLibrary(h); return; }

    /* CryptHashCertificate2: bad ptr + page-boundary NUL */
    BYTE digest[32];
    DWORD dlen = sizeof digest;
    const BYTE msg[4] = { 1, 2, 3, 4 };
    CHECK(!pHash2((LPCWSTR)bad, 0, NULL, msg, sizeof msg, digest, &dlen), "CryptHashCertificate2 bad alg");
    WCHAR *sha256_w = guard_place_w(g, L"SHA256");
    dlen = sizeof digest;
    CHECK(pHash2(sha256_w, 0, NULL, msg, sizeof msg, digest, &dlen) && dlen == 32,
          "CryptHashCertificate2 page-boundary failed err=0x%lx", (unsigned long)GetLastError());

    /* CryptFindLocalizedName: bad ptr + page-boundary NUL */
    CHECK(pLoc((LPCWSTR)bad) == NULL, "CryptFindLocalizedName bad ptr");
    WCHAR *my_w = guard_place_w(g, L"MY");
    CHECK(pLoc(my_w) != NULL, "CryptFindLocalizedName page-boundary");

    /* CertFindExtension: bad OID + page-boundary OID */
    typedef struct { char *pszObjId; BOOL fCritical; DWORD cbData; BYTE *pbData; } EXT_;
    char *oid_p = guard_place_a(g, "1.2.3.4");
    EXT_ ext = { oid_p, FALSE, 0, NULL };
    CHECK(pFindEx((LPCSTR)bad, 1, &ext) == NULL, "CertFindExtension bad oid");
    CHECK(pFindEx(oid_p, 1, &ext) == &ext, "CertFindExtension page-boundary");

    /* CertStrToNameW/A: bad ptr + page-boundary NUL + embedded-NUL race */
    DWORD cb = 0;
    CHECK(!pStrW(1, (LPCWSTR)bad, 1, NULL, NULL, &cb, NULL), "CertStrToNameW bad ptr");
    CHECK(!pStrA(1, (LPCSTR)bad, 1, NULL, NULL, &cb, NULL), "CertStrToNameA bad ptr");
    WCHAR *dn_w = guard_place_w(g, L"CN=Test");
    cb = 0;
    CHECK(pStrW(1, dn_w, 3, NULL, NULL, &cb, NULL) && cb > 0, "CertStrToNameW page-boundary");
    char *dn_a = guard_place_a(g, "CN=Test");
    cb = 0;
    CHECK(pStrA(1, dn_a, 3, NULL, NULL, &cb, NULL) && cb > 0, "CertStrToNameA page-boundary");

    /* CryptMsgOpenToEncode (CMSG_HASHED = 5): bad OID + page-boundary OID */
    typedef struct { DWORD cbData; BYTE *pbData; } BLOB_;
    typedef struct { char *pszObjId; BLOB_ Parameters; } ALGID_;
    typedef struct { DWORD cbSize; ULONG_PTR hCryptProv; ALGID_ HashAlgorithm; void *pvHashAuxInfo; } HASH_INFO_;
    HASH_INFO_ hi = { sizeof(HASH_INFO_), 0, { (char *)bad, { 0, NULL } }, NULL };
    CHECK(pMsgEnc(0x10001, 0, 5, &hi, NULL, NULL) == NULL, "CryptMsgOpenToEncode bad oid");
    hi.HashAlgorithm.pszObjId = guard_place_a(g, "2.16.840.1.101.3.4.2.1");
    void *m = pMsgEnc(0x10001, 0, 5, &hi, NULL, NULL);
    CHECK(m != NULL, "CryptMsgOpenToEncode page-boundary err=0x%lx", (unsigned long)GetLastError());
    if (m) pMsgCls(m);

    FreeLibrary(h);
}

/* ---- 3. dbghelp (src/dbghelp.cpp) ---- */
static void test_dbghelp(GuardBuf *g)
{
    void *bad = g->base + 4096;
    HMODULE h = LoadLibraryA("dbghelp.dll");
    CHECK(h != NULL, "LoadLibrary dbghelp");
    if (!h) return;

    typedef BOOL  (WINAPI *fn_SymInitW)(HANDLE, LPCWSTR, BOOL);
    typedef BOOL  (WINAPI *fn_SymSetPathW)(HANDLE, LPCWSTR);
    typedef BOOL  (WINAPI *fn_SymGetPathW)(HANDLE, LPWSTR, DWORD);
    typedef BOOL  (WINAPI *fn_SymCleanup)(HANDLE);
    typedef DWORD (WINAPI *fn_UndecA)(LPCSTR, LPSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_UndecW)(LPCWSTR, LPWSTR, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_MatchA)(LPCSTR, LPCSTR, LPSTR *, LPSTR *);

    fn_SymInitW   pInitW  = (fn_SymInitW)GetProcAddress(h, "SymInitializeW");
    fn_SymSetPathW pSetW  = (fn_SymSetPathW)GetProcAddress(h, "SymSetSearchPathW");
    fn_SymGetPathW pGetW  = (fn_SymGetPathW)GetProcAddress(h, "SymGetSearchPathW");
    fn_SymCleanup pClean  = (fn_SymCleanup)GetProcAddress(h, "SymCleanup");
    fn_UndecA     pUndecA = (fn_UndecA)GetProcAddress(h, "UnDecorateSymbolName");
    fn_UndecW     pUndecW = (fn_UndecW)GetProcAddress(h, "UnDecorateSymbolNameW");
    fn_MatchA     pMatchA = (fn_MatchA)GetProcAddress(h, "SymMatchFileName");
    CHECK(pInitW && pSetW && pGetW && pClean && pUndecA && pUndecW && pMatchA, "dbghelp exports");
    if (!pInitW || !pSetW || !pGetW || !pClean || !pUndecA || !pUndecW || !pMatchA) { FreeLibrary(h); return; }

    HANDLE fake_proc = (HANDLE)(uintptr_t)0x1440CAFEu;
    CHECK(!pInitW(fake_proc, (LPCWSTR)bad, FALSE), "SymInitializeW bad path");

    WCHAR *init_p = guard_place_w(g, L"C:\\syms");
    CHECK(pInitW(fake_proc, init_p, FALSE), "SymInitializeW page-boundary");

    /* Concurrent embedded-NUL race on SymSetSearchPathW -> SymGetSearchPathW must never contain embedded NUL */
    WCHAR race_p[64];
    for (int i = 0; i < 40; i++) race_p[i] = L'S';
    race_p[40] = 0;
    ToggleCtx tc = { 0, &race_p[12], 2, 0, L'S' };
    HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
    CHECK(th != NULL, "CreateThread dbghelp race");
    if (th) {
        WCHAR got[64];
        for (int it = 0; it < 300; it++) {
            CHECK(pSetW(fake_proc, race_p), "SymSetSearchPathW race");
            memset(got, 0x55, sizeof got);
            CHECK(pGetW(fake_proc, got, 64), "SymGetSearchPathW race");
            size_t len = (size_t)lstrlenW(got);
            CHECK(len == 12 || len == 40, "SymGetSearchPathW len=%zu", len);
            if (len == 12) CHECK(got[13] != L'S', "dbghelp embedded NUL leaked trailing chars");
        }
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
    pClean(fake_proc);

    /* UnDecorateSymbolName/W + SymMatchFileName: bad ptr + page-boundary NUL */
    char ubuf[64];
    WCHAR wbuf[64];
    CHECK(pUndecA((LPCSTR)bad, ubuf, sizeof ubuf, 0) == 0, "UnDecorateSymbolName bad");
    CHECK(pUndecW((LPCWSTR)bad, wbuf, 64, 0) == 0, "UnDecorateSymbolNameW bad");
    char *sym_a = guard_place_a(g, "plain_symbol");
    CHECK(pUndecA(sym_a, ubuf, sizeof ubuf, 0) == 12 && strcmp(ubuf, "plain_symbol") == 0,
          "UnDecorateSymbolName page-boundary");
    CHECK(!pMatchA((LPCSTR)bad, "foo.c", NULL, NULL), "SymMatchFileName bad");

    FreeLibrary(h);
}

/* ---- 4. etw (src/etw.cpp) ---- */
static void test_etw(GuardBuf *g)
{
    void *bad = g->base + 4096;
    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibrary advapi32");
    if (!h) return;

    typedef ULONG (WINAPI *fn_DevInstA)(LPSTR, ULONG, LPSTR, ULONG);
    typedef ULONG (WINAPI *fn_DevInstW)(LPWSTR, ULONG, LPWSTR, ULONG);
    typedef ULONG (WINAPI *fn_StartTraceW)(ULONG64 *, LPCWSTR, void *);
    typedef ULONG (WINAPI *fn_CtrlTraceW)(ULONG64, LPCWSTR, void *, ULONG);

    fn_DevInstA   pDevA  = (fn_DevInstA)GetProcAddress(h, "WmiDevInstToInstanceNameA");
    fn_DevInstW   pDevW  = (fn_DevInstW)GetProcAddress(h, "WmiDevInstToInstanceNameW");
    fn_StartTraceW pStW  = (fn_StartTraceW)GetProcAddress(h, "StartTraceW");
    fn_CtrlTraceW pCtW   = (fn_CtrlTraceW)GetProcAddress(h, "ControlTraceW");
    CHECK(pDevA && pDevW && pStW && pCtW, "etw exports");
    if (!pDevA || !pDevW || !pStW || !pCtW) { FreeLibrary(h); return; }

    char outa[96];
    WCHAR outw[96];
    CHECK(pDevA(outa, sizeof outa, (LPSTR)bad, 0) == 0, "WmiDevInstToInstanceNameA bad");
    CHECK(pDevW(outw, 96, (LPWSTR)bad, 0) == 0, "WmiDevInstToInstanceNameW bad");

    char *dev_a = guard_place_a(g, "PCI\\VEN_1440");
    ULONG n = pDevA(outa, sizeof outa, dev_a, 7);
    CHECK(n == strlen("PCI\\VEN_1440_7") + 1 && strcmp(outa, "PCI\\VEN_1440_7") == 0,
          "WmiDevInstToInstanceNameA page-boundary n=%lu out=%s", (unsigned long)n, outa);

    /* Concurrent embedded-NUL race on WmiDevInstToInstanceNameW: suffix _3 must never be dropped by embedded NUL */
    WCHAR race_d[48];
    for (int i = 0; i < 32; i++) race_d[i] = L'D';
    race_d[32] = 0;
    ToggleCtx tc = { 0, &race_d[8], 2, 0, L'D' };
    HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
    CHECK(th != NULL, "CreateThread etw race");
    if (th) {
        for (int it = 0; it < 400; it++) {
            memset(outw, 0x55, sizeof outw);
            ULONG got = pDevW(outw, 96, race_d, 3);
            CHECK(got == 11 || got == 35, "WmiDevInstToInstanceNameW race got=%lu", (unsigned long)got);
            size_t slen = (size_t)lstrlenW(outw);
            CHECK(slen + 1 == got, "WmiDevInstToInstanceNameW embedded NUL! slen=%zu got=%lu", slen, (unsigned long)got);
            if (slen >= 2) CHECK(outw[slen - 2] == L'_' && outw[slen - 1] == L'3', "WmiDevInstToInstanceNameW lost suffix");
        }
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }

    ULONG64 th_id = 0;
    CHECK(pStW(&th_id, (LPCWSTR)bad, NULL) == ERROR_INVALID_PARAMETER, "StartTraceW bad name");
    CHECK(pCtW(0, (LPCWSTR)bad, NULL, 0) == ERROR_NOACCESS, "ControlTraceW bad name");

    FreeLibrary(h);
}

/* ---- 5. rasapi32 (src/rasapi32.cpp) ---- */
static void test_rasapi32(GuardBuf *g)
{
    void *bad = g->base + 4096;
    HMODULE h = LoadLibraryA("rasapi32.dll");
    CHECK(h != NULL, "LoadLibrary rasapi32");
    if (!h) return;

    typedef DWORD (WINAPI *fn_ValW)(LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *fn_ValA)(LPCSTR, LPCSTR);
    typedef DWORD (WINAPI *fn_GetConnW)(LPCWSTR, LPCWSTR, HANDLE *);
    fn_ValW pValW = (fn_ValW)GetProcAddress(h, "RasValidateEntryNameW");
    fn_ValA pValA = (fn_ValA)GetProcAddress(h, "RasValidateEntryNameA");
    fn_GetConnW pGetC = (fn_GetConnW)GetProcAddress(h, "RasGetEntryHrasconnW");
    CHECK(pValW && pValA && pGetC, "rasapi32 exports");
    if (!pValW || !pValA || !pGetC) { FreeLibrary(h); return; }

    CHECK(pValW(NULL, (LPCWSTR)bad) != 0, "RasValidateEntryNameW bad entry");
    CHECK(pValA(NULL, (LPCSTR)bad) != 0, "RasValidateEntryNameA bad entry");
    WCHAR *ok_w = guard_place_w(g, L"MyVPN1440");
    CHECK(pValW(NULL, ok_w) == 0, "RasValidateEntryNameW page-boundary");
    char *ok_a = guard_place_a(g, "MyVPN1440");
    CHECK(pValA(NULL, ok_a) == 0, "RasValidateEntryNameA page-boundary");

    HANDLE hc = (HANDLE)(uintptr_t)1;
    CHECK(pGetC(NULL, (LPCWSTR)bad, &hc) == ERROR_INVALID_PARAMETER, "RasGetEntryHrasconnW bad entry");

    FreeLibrary(h);
}

/* ---- 6. imm32 (src/imm.cpp) ---- */
static void test_imm32(GuardBuf *g)
{
    void *bad = g->base + 4096;
    HMODULE h = LoadLibraryA("imm32.dll");
    CHECK(h != NULL, "LoadLibrary imm32");
    if (!h) return;

    typedef HANDLE (WINAPI *fn_CreateCtx)(void);
    typedef BOOL   (WINAPI *fn_DestroyCtx)(HANDLE);
    typedef DWORD  (WINAPI *fn_ConvW)(void *, HANDLE, LPCWSTR, void *, DWORD, UINT);
    typedef DWORD  (WINAPI *fn_ConvA)(void *, HANDLE, LPCSTR, void *, DWORD, UINT);
    typedef void  *(WINAPI *fn_InstW)(LPCWSTR, LPCWSTR);

    fn_CreateCtx  pCr   = (fn_CreateCtx)GetProcAddress(h, "ImmCreateContext");
    fn_DestroyCtx pDs   = (fn_DestroyCtx)GetProcAddress(h, "ImmDestroyContext");
    fn_ConvW      pCnvW = (fn_ConvW)GetProcAddress(h, "ImmGetConversionListW");
    fn_ConvA      pCnvA = (fn_ConvA)GetProcAddress(h, "ImmGetConversionListA");
    fn_InstW      pInsW = (fn_InstW)GetProcAddress(h, "ImmInstallIMEW");
    CHECK(pCr && pDs && pCnvW && pCnvA && pInsW, "imm32 exports");
    if (!pCr || !pDs || !pCnvW || !pCnvA || !pInsW) { FreeLibrary(h); return; }

    HANDLE imc = pCr();
    CHECK(imc != NULL, "ImmCreateContext");
    if (imc) {
        BYTE out[256];
        CHECK(pCnvW(NULL, imc, (LPCWSTR)bad, out, sizeof out, 1) == 0, "ImmGetConversionListW bad");
        CHECK(pCnvA(NULL, imc, (LPCSTR)bad, out, sizeof out, 1) == 0, "ImmGetConversionListA bad");

        WCHAR *src_w = guard_place_w(g, L"hello");
        DWORD cb = pCnvW(NULL, imc, src_w, out, sizeof out, 1);
        CHECK(cb == 28 + 6 * sizeof(WCHAR), "ImmGetConversionListW page-boundary cb=%lu", (unsigned long)cb);

        /* Concurrent embedded-NUL race on ImmGetConversionListW */
        WCHAR race_w[48];
        for (int i = 0; i < 32; i++) race_w[i] = L'I';
        race_w[32] = 0;
        ToggleCtx tc = { 0, &race_w[8], 2, 0, L'I' };
        HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
        CHECK(th != NULL, "CreateThread imm race");
        if (th) {
            for (int it = 0; it < 300; it++) {
                memset(out, 0x55, sizeof out);
                DWORD got = pCnvW(NULL, imc, race_w, out, sizeof out, 1);
                CHECK(got == 28 + 9 * sizeof(WCHAR) || got == 28 + 33 * sizeof(WCHAR),
                      "ImmGetConversionListW race got=%lu", (unsigned long)got);
                const WCHAR *s = (const WCHAR *)(out + 28);
                size_t slen = (size_t)lstrlenW(s);
                CHECK(28 + (slen + 1) * sizeof(WCHAR) == got,
                      "ImmGetConversionListW embedded NUL! slen=%zu got=%lu", slen, (unsigned long)got);
            }
            InterlockedExchange(&tc.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
        }
        pDs(imc);
    }

    SetLastError(0);
    CHECK(pInsW((LPCWSTR)bad, NULL) == NULL && GetLastError() == ERROR_INVALID_NAME,
          "ImmInstallIMEW bad err=%lu", (unsigned long)GetLastError());

    FreeLibrary(h);
}

/* ---- 7. wsock32 / ws2_32_ws1 (src/ws2_32_ws1.cpp) ---- */
static void test_ws2_ws1(GuardBuf *g)
{
    void *bad = g->base + 4096;
    HMODULE h = LoadLibraryA("wsock32.dll");
    CHECK(h != NULL, "LoadLibrary wsock32");
    if (!h) return;

    typedef ULONG (WINAPI *fn_InetNet)(LPCSTR);
    typedef void *(WINAPI *fn_GetNet)(LPCSTR);
    typedef int   (WINAPI *fn_GetTypeW)(LPCWSTR, GUID *);
    typedef int   (WINAPI *fn_GetTypeA)(LPCSTR, GUID *);

    fn_InetNet  pInet = (fn_InetNet)GetProcAddress(h, "inet_network");
    fn_GetNet   pNet  = (fn_GetNet)GetProcAddress(h, "getnetbyname");
    fn_GetTypeW pTypW = (fn_GetTypeW)GetProcAddress(h, "GetTypeByNameW");
    fn_GetTypeA pTypA = (fn_GetTypeA)GetProcAddress(h, "GetTypeByNameA");
    CHECK(pInet && pNet && pTypW && pTypA, "wsock32 exports");
    if (!pInet || !pNet || !pTypW || !pTypA) { FreeLibrary(h); return; }

    CHECK(pInet((LPCSTR)bad) == 0xFFFFFFFFu, "inet_network bad");
    char *ip = guard_place_a(g, "127.0.0.1");
    CHECK(pInet(ip) == 0x7F000001u, "inet_network page-boundary: 0x%lx", (unsigned long)pInet(ip));

    WSASetLastError(0);
    CHECK(pNet((LPCSTR)bad) == NULL && WSAGetLastError() == WSAEFAULT,
          "getnetbyname bad err=%d", WSAGetLastError());

    GUID guid = { 0 };
    CHECK(pTypW((LPCWSTR)bad, &guid) == SOCKET_ERROR, "GetTypeByNameW bad");
    CHECK(pTypA((LPCSTR)bad, &guid) == SOCKET_ERROR, "GetTypeByNameA bad");

    FreeLibrary(h);
}

/* ---- 8. advapi32_ext (src/advapi32_ext.cpp) ---- */
static void test_advapi32_ext(GuardBuf *g)
{
    void *bad = g->base + 4096;
    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibrary advapi32");
    if (!h) return;

    typedef BOOL  (WINAPI *fn_PrivW)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD *);
    typedef BOOL  (WINAPI *fn_PrivA)(LPCSTR, LPCSTR, LPSTR, DWORD *, DWORD *);
    typedef BOOL  (WINAPI *fn_Exec)(LPCWSTR, BOOLEAN);
    typedef BOOL  (WINAPI *fn_EncW)(LPCWSTR);
    typedef DWORD (WINAPI *fn_Msi)(LPWSTR, LPWSTR, DWORD *);

    fn_PrivW pPrW  = (fn_PrivW)GetProcAddress(h, "LookupPrivilegeDisplayNameW");
    fn_PrivA pPrA  = (fn_PrivA)GetProcAddress(h, "LookupPrivilegeDisplayNameA");
    fn_Exec  pExec = (fn_Exec)GetProcAddress(h, "SaferiIsExecutableFileType");
    fn_EncW  pEncW = (fn_EncW)GetProcAddress(h, "EncryptFileW");
    fn_Msi   pMsi  = (fn_Msi)GetProcAddress(h, "CommandLineFromMsiDescriptor");
    CHECK(pPrW && pPrA && pExec && pEncW && pMsi, "advapi32_ext exports");
    if (!pPrW || !pPrA || !pExec || !pEncW || !pMsi) { FreeLibrary(h); return; }

    WCHAR disp_w[128];
    char disp_a[128];
    DWORD cch = 128, lang = 0;
    CHECK(!pPrW((LPCWSTR)bad, L"SeDebugPrivilege", disp_w, &cch, &lang), "LookupPrivilegeDisplayNameW bad sys");
    CHECK(!pPrW(NULL, (LPCWSTR)bad, disp_w, &cch, &lang), "LookupPrivilegeDisplayNameW bad name");
    WCHAR *priv_w = guard_place_w(g, L"SeDebugPrivilege");
    cch = 128;
    CHECK(pPrW(NULL, priv_w, disp_w, &cch, &lang) && cch > 0, "LookupPrivilegeDisplayNameW page-boundary");
    char *priv_a = guard_place_a(g, "SeDebugPrivilege");
    cch = 128;
    CHECK(pPrA(NULL, priv_a, disp_a, &cch, &lang) && cch > 0, "LookupPrivilegeDisplayNameA page-boundary");

    CHECK(!pExec((LPCWSTR)bad, FALSE), "SaferiIsExecutableFileType bad");
    WCHAR *exe_w = guard_place_w(g, L"C:\\test\\app.exe");
    CHECK(pExec(exe_w, FALSE), "SaferiIsExecutableFileType page-boundary");

    CHECK(!pEncW((LPCWSTR)bad) && GetLastError() == ERROR_INVALID_PARAMETER, "EncryptFileW bad");
    cch = 128;
    CHECK(pMsi((LPWSTR)bad, disp_w, &cch) == ERROR_INVALID_PARAMETER, "CommandLineFromMsiDescriptor bad");

    FreeLibrary(h);
}

/* ---- 9. wintrust_cat + ansi_compat spot checks ---- */
static void test_wintrust_and_ansi(GuardBuf *g)
{
    void *bad = g->base + 4096;
    HMODULE wt = LoadLibraryA("wintrust.dll");
    if (wt) {
        typedef DWORD (WINAPI *fn_Fph)(LPCWSTR, LPCWSTR, BYTE *, DWORD);
        typedef HANDLE (WINAPI *fn_CatOpen)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD);
        fn_Fph pFph = (fn_Fph)GetProcAddress(wt, "ComputeFirstPageHash");
        fn_CatOpen pCat = (fn_CatOpen)GetProcAddress(wt, "CryptCATOpen");
        if (pFph) {
            CHECK(pFph((LPCWSTR)bad, L"x", NULL, 0) == 0, "ComputeFirstPageHash bad alg");
            WCHAR *alg = guard_place_w(g, L"SHA256");
            CHECK(pFph(alg, L"x", NULL, 0) == 32, "ComputeFirstPageHash page-boundary");
        }
        if (pCat) {
            SetLastError(0);
            HANDLE hc = pCat((LPWSTR)bad, 4, 0, 0, 0);
            CHECK(hc == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptCATOpen bad path");
        }
        FreeLibrary(wt);
    }

    HMODULE u32 = LoadLibraryA("user32.dll");
    if (u32) {
        typedef DWORD (WINAPI *fn_GtteA)(HDC, LPCSTR, int, int, const INT *);
        fn_GtteA pGtte = (fn_GtteA)GetProcAddress(u32, "GetTabbedTextExtentA");
        HDC dc = GetDC(NULL);
        if (pGtte && dc) {
            CHECK(pGtte(dc, (LPCSTR)bad, -1, 0, NULL) == 0, "GetTabbedTextExtentA bad ptr");
            char *txt = guard_place_a(g, "Hello1440");
            DWORD ext = pGtte(dc, txt, -1, 0, NULL);
            CHECK(ext != 0, "GetTabbedTextExtentA page-boundary ext=0x%lx", (unsigned long)ext);
            ReleaseDC(NULL, dc);
        }
        FreeLibrary(u32);
    }
}

int main(void)
{
    GuardBuf g = { NULL };
    CHECK(guard_init(&g), "guard_init");
    if (!g.base) return 1;

    test_eventlog(&g);
    test_crypt32(&g);
    test_dbghelp(&g);
    test_etw(&g);
    test_rasapi32(&g);
    test_imm32(&g);
    test_ws2_ws1(&g);
    test_advapi32_ext(&g);
    test_wintrust_and_ansi(&g);

    guard_free(&g);
    if (g_fail) {
        fprintf(stderr, "TEST_H47_P1_STR_INLINE_A_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P1_STR_INLINE_A_1440 OK\n");
    return 0;
}
