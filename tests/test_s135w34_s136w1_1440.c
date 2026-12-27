/*
 * Regression tests for Sweep 134 closure, Sweep 135 W3/W4 closure, & Sweep 136 W1:
 *   1. S134-OPEN-1 (src/wininet.cpp): HttpQueryInfoW/A RAW_HEADERS(_CRLF)|FLAG_{SYSTEMTIME,NUMBER,NUMBER64} -> 12154 before send
 *   2. S134-OPEN-8 (src/crypt_asn1.cpp): CertAlgIdToOID(0xFFFFFFFF) -> "2.16.840.1.101.3.4.2.1"
 *   3. S135-OPEN-1 (src/comm.cpp): BuildCommDCB* reject dtr=hs, rts=hs, rts=tg & COM*: prefixes with FALSE + 87
 *   4. S135-OPEN-5 (src/registry.cpp): RegLoadMUIStringW existing non-string (REG_DWORD) -> ERROR_INVALID_DATA (13)
 *   5. S135-OPEN-6 (src/nls.cpp): LocaleNameToLCID(L"en_US", 0) -> 0x0409; private-use x-* -> IsValid TRUE / 0x1000
 *   6. S136-OPEN-7 (src/nls.cpp): LCMapStringEx(LCMAP_TITLECASE, L"hello WORLD") -> L"Hello WORLD"
 *   7. S135-OPEN-7 (src/gdi_text.cpp): GetGlyphOutlineW/A(GGO_METRICS) -> 1bpp bitmap byte size (not 1)
 *   8. S136-OPEN-1 (src/ole32_moniker.cpp): FileMoniker::CommonPrefixWith trailing '\' backtrack rule (10/10 + edges)
 *   9. S136-OPEN-6 (src/ntdll_vm.cpp): NtCreateSection(SEC_COMMIT|SEC_RESERVE) -> STATUS_INVALID_PARAMETER_6 (0xC00000F4)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. S134-OPEN-1 */
typedef void *HINTERNET_;
typedef HINTERNET_ (WINAPI *fn_InternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HINTERNET_ (WINAPI *fn_InternetConnectW)(HINTERNET_, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET_ (WINAPI *fn_HttpOpenRequestW)(HINTERNET_, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *fn_HttpQueryInfoW)(HINTERNET_, DWORD, LPVOID, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *fn_HttpQueryInfoA)(HINTERNET_, DWORD, LPVOID, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *fn_InternetCloseHandle)(HINTERNET_);

static void test_s134_open1_wininet(void)
{
    HMODULE mod = LoadLibraryA("wininet.dll");
    CHECK(mod != NULL, "LoadLibrary(wininet)");
    if (!mod) return;
    fn_InternetOpenW pOpen = (fn_InternetOpenW)GetProcAddress(mod, "InternetOpenW");
    fn_InternetConnectW pConn = (fn_InternetConnectW)GetProcAddress(mod, "InternetConnectW");
    fn_HttpOpenRequestW pReq = (fn_HttpOpenRequestW)GetProcAddress(mod, "HttpOpenRequestW");
    fn_HttpQueryInfoW pQInfoW = (fn_HttpQueryInfoW)GetProcAddress(mod, "HttpQueryInfoW");
    fn_HttpQueryInfoA pQInfoA = (fn_HttpQueryInfoA)GetProcAddress(mod, "HttpQueryInfoA");
    fn_InternetCloseHandle pClose = (fn_InternetCloseHandle)GetProcAddress(mod, "InternetCloseHandle");
    CHECK(pOpen && pConn && pReq && pQInfoW && pQInfoA && pClose, "wininet exports");
    if (!pOpen || !pConn || !pReq || !pQInfoW || !pQInfoA || !pClose) return;

    HINTERNET_ hi = pOpen(L"TitaniaS134/1.0", 1 /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL, 0);
    HINTERNET_ hc = hi ? pConn(hi, L"127.0.0.1", 80, NULL, NULL, 3 /* INTERNET_SERVICE_HTTP */, 0, 0) : NULL;
    HINTERNET_ hr = hc ? pReq(hc, L"GET", L"/", NULL, NULL, NULL, 0, 0) : NULL;
    CHECK(hi && hc && hr, "wininet handles");
    if (hr) {
        const DWORD levels[] = {
            21u | 0x40000000u, /* RAW_HEADERS | FLAG_SYSTEMTIME */
            22u | 0x40000000u, /* RAW_HEADERS_CRLF | FLAG_SYSTEMTIME */
            21u | 0x20000000u, /* RAW_HEADERS | FLAG_NUMBER */
            22u | 0x20000000u, /* RAW_HEADERS_CRLF | FLAG_NUMBER */
            21u | 0x08000000u, /* RAW_HEADERS | FLAG_NUMBER64 */
            22u | 0x08000000u, /* RAW_HEADERS_CRLF | FLAG_NUMBER64 */
            22u | 0x80000000u | 0x40000000u, /* REQUEST_HEADERS | RAW_HEADERS_CRLF | SYSTEMTIME */
        };
        for (size_t i = 0; i < sizeof(levels) / sizeof(levels[0]); i++) {
            BYTE buf[64];
            DWORD cb = sizeof(buf);
            SetLastError(0xdeadbeef);
            BOOL okW = pQInfoW(hr, levels[i], buf, &cb, NULL);
            DWORD eW = GetLastError();
            CHECK(!okW && eW == 12154u, "HttpQueryInfoW(0x%08lX) ok=%d err=%lu want 0/12154",
                  (unsigned long)levels[i], (int)okW, (unsigned long)eW);

            cb = sizeof(buf);
            SetLastError(0xdeadbeef);
            BOOL okA = pQInfoA(hr, levels[i], buf, &cb, NULL);
            DWORD eA = GetLastError();
            CHECK(!okA && eA == 12154u, "HttpQueryInfoA(0x%08lX) ok=%d err=%lu want 0/12154",
                  (unsigned long)levels[i], (int)okA, (unsigned long)eA);
        }
        /* Plain RAW_HEADERS_CRLF before send still succeeds */
        WCHAR raw[32];
        DWORD cb = sizeof(raw);
        SetLastError(0xdeadbeef);
        BOOL okRaw = pQInfoW(hr, 22u, raw, &cb, NULL);
        CHECK(okRaw && GetLastError() == 0, "HttpQueryInfoW(RAW_HEADERS_CRLF) ok=%d err=%lu",
              (int)okRaw, (unsigned long)GetLastError());
    }
    if (hr) pClose(hr);
    if (hc) pClose(hc);
    if (hi) pClose(hi);
}

/* ------------------------------------------------------------------ 2. S134-OPEN-8 */
typedef const char *(WINAPI *fn_CertAlgIdToOID)(DWORD);
typedef DWORD (WINAPI *fn_CertOIDToAlgId)(LPCSTR);

static void test_s134_open8_crypt32(void)
{
    HMODULE mod = LoadLibraryA("crypt32.dll");
    CHECK(mod != NULL, "LoadLibrary(crypt32)");
    if (!mod) return;
    fn_CertAlgIdToOID pToOID = (fn_CertAlgIdToOID)GetProcAddress(mod, "CertAlgIdToOID");
    fn_CertOIDToAlgId pToAlg = (fn_CertOIDToAlgId)GetProcAddress(mod, "CertOIDToAlgId");
    CHECK(pToOID && pToAlg, "crypt32 exports");
    if (!pToOID || !pToAlg) return;

    DWORD sha256_alg = pToAlg("2.16.840.1.101.3.4.2.1");
    CHECK(sha256_alg == 0xFFFFFFFFu, "CertOIDToAlgId(sha256)=0x%08lX", (unsigned long)sha256_alg);
    const char *oid = pToOID(0xFFFFFFFFu);
    CHECK(oid != NULL && strcmp(oid, "2.16.840.1.101.3.4.2.1") == 0,
          "CertAlgIdToOID(0xFFFFFFFF)=%s want 2.16.840.1.101.3.4.2.1", oid ? oid : "(null)");
    const char *sha1 = pToOID(0x8004u);
    CHECK(sha1 != NULL && strcmp(sha1, "1.3.14.3.2.26") == 0,
          "CertAlgIdToOID(CALG_SHA1)=%s", sha1 ? sha1 : "(null)");
    CHECK(pToOID(0u) == NULL, "CertAlgIdToOID(0) must be NULL");
    CHECK(pToOID(0xFFFFFFFEu) == NULL, "CertAlgIdToOID(0xFFFFFFFE) must be NULL");
    CHECK(pToOID(0x800Cu) == NULL, "CertAlgIdToOID(CALG_SHA_256) must stay NULL");
}

/* ------------------------------------------------------------------ 3. S135-OPEN-1 */
static void test_s135_open1_comm(void)
{
    const char *bad_cases[] = {
        "baud=9600 dtr=hs",
        "baud=9600 rts=hs",
        "baud=9600 rts=tg",
        "baud=9600 dtr=hs rts=tg",
        "COM1 baud=9600",
        "COM1: baud=9600",
        "COM1: 9600,n,8,1",
        "COMx:baud=38400 data=8",
        "COMx:9600,N,8,1",
    };
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        DCB d, d0;
        COMMTIMEOUTS to, to0;
        memset(&d, 0x5A, sizeof(d));
        memset(&to, 0xA5, sizeof(to));
        d0 = d;
        to0 = to;
        SetLastError(0xdeadbeef);
        BOOL okA = BuildCommDCBAndTimeoutsA(bad_cases[i], &d, &to);
        DWORD eA = GetLastError();
        CHECK(!okA && eA == ERROR_INVALID_PARAMETER &&
              memcmp(&d, &d0, sizeof(d)) == 0 && memcmp(&to, &to0, sizeof(to)) == 0,
              "BuildCommDCBAndTimeoutsA(\"%s\") ok=%d err=%lu", bad_cases[i], (int)okA, (unsigned long)eA);

        WCHAR w[128];
        MultiByteToWideChar(CP_ACP, 0, bad_cases[i], -1, w, 128);
        SetLastError(0xdeadbeef);
        BOOL okW = BuildCommDCBAndTimeoutsW(w, &d, &to);
        DWORD eW = GetLastError();
        CHECK(!okW && eW == ERROR_INVALID_PARAMETER &&
              memcmp(&d, &d0, sizeof(d)) == 0 && memcmp(&to, &to0, sizeof(to)) == 0,
              "BuildCommDCBAndTimeoutsW(\"%s\") ok=%d err=%lu", bad_cases[i], (int)okW, (unsigned long)eW);
    }

    DCB d;
    memset(&d, 0, sizeof(d));
    SetLastError(0xdeadbeef);
    CHECK(BuildCommDCBA("baud=9600 dtr=on rts=on", &d) && GetLastError() == 0xdeadbeef &&
          d.BaudRate == 9600 && d.fDtrControl == 1 && d.fRtsControl == 1,
          "dtr=on rts=on failed");
    memset(&d, 0xff, sizeof(d));
    SetLastError(0xdeadbeef);
    CHECK(BuildCommDCBA("baud=9600 dtr=off rts=off", &d) && GetLastError() == 0xdeadbeef &&
          d.BaudRate == 9600 && d.fDtrControl == 0 && d.fRtsControl == 0,
          "dtr=off rts=off failed");
    memset(&d, 0, sizeof(d));
    SetLastError(0xdeadbeef);
    CHECK(BuildCommDCBA("9600,n,8,1,p", &d) && GetLastError() == 0xdeadbeef &&
          d.BaudRate == 9600 && d.fDtrControl == 2 && d.fRtsControl == 2,
          "old-style p handshake failed");
}

/* ------------------------------------------------------------------ 4. S135-OPEN-5 */
typedef LONG (WINAPI *fn_RegLoadMUIStringW)(HKEY, LPCWSTR, LPWSTR, DWORD, LPDWORD, DWORD, LPCWSTR);

static void test_s135_open5_registry(void)
{
    HMODULE mod = LoadLibraryA("advapi32.dll");
    fn_RegLoadMUIStringW pLoadMUI = mod ? (fn_RegLoadMUIStringW)GetProcAddress(mod, "RegLoadMUIStringW") : NULL;
    CHECK(pLoadMUI != NULL, "RegLoadMUIStringW export");
    if (!pLoadMUI) return;

    const WCHAR *sub = L"Software\\TitaniaTest_S135W34_MUI";
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", (long)rc);
    if (hk) {
        DWORD dw = 12345;
        BYTE bin[4] = { 1, 2, 3, 4 };
        RegSetValueExW(hk, L"DwVal", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
        RegSetValueExW(hk, L"BinVal", 0, REG_BINARY, bin, sizeof(bin));
        RegSetValueExW(hk, L"EmptySz", 0, REG_SZ, NULL, 0);

        WCHAR out[64];
        DWORD cb = 0;
        LONG r_dw = pLoadMUI(hk, L"DwVal", out, sizeof(out), &cb, 0, NULL);
        CHECK(r_dw == ERROR_INVALID_DATA, "RegLoadMUIStringW(REG_DWORD)=%ld want 13", (long)r_dw);

        LONG r_bin = pLoadMUI(hk, L"BinVal", out, sizeof(out), &cb, 0, NULL);
        CHECK(r_bin == ERROR_INVALID_DATA, "RegLoadMUIStringW(REG_BINARY)=%ld want 13", (long)r_bin);

        LONG r_emp = pLoadMUI(hk, L"EmptySz", out, sizeof(out), &cb, 0, NULL);
        CHECK(r_emp == ERROR_INVALID_DATA, "RegLoadMUIStringW(empty REG_SZ)=%ld want 13", (long)r_emp);

        LONG r_mis = pLoadMUI(hk, L"NoSuchValue_S135", out, sizeof(out), &cb, 0, NULL);
        CHECK(r_mis == ERROR_FILE_NOT_FOUND, "RegLoadMUIStringW(missing)=%ld want 2", (long)r_mis);

        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    }
}

/* ------------------------------------------------------------------ 5 & 6. S135-OPEN-6 & S136-OPEN-7 */
typedef LCID (WINAPI *fn_LocaleNameToLCID)(LPCWSTR, DWORD);
typedef BOOL (WINAPI *fn_IsValidLocaleName)(LPCWSTR);
typedef int (WINAPI *fn_LCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);

static void test_s135_open6_s136_open7_nls(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_LocaleNameToLCID pN2L = (fn_LocaleNameToLCID)GetProcAddress(k32, "LocaleNameToLCID");
    fn_IsValidLocaleName pValid = (fn_IsValidLocaleName)GetProcAddress(k32, "IsValidLocaleName");
    fn_LCMapStringEx pMap = (fn_LCMapStringEx)GetProcAddress(k32, "LCMapStringEx");
    CHECK(pN2L && pValid && pMap, "NLS exports");
    if (!pN2L || !pValid || !pMap) return;

    /* S135-OPEN-6: underscore normalization & BCP-47 private-use x-* tags */
    CHECK(pValid(L"en_US") == TRUE, "IsValidLocaleName(en_US)");
    CHECK(pN2L(L"en_US", 0) == 0x0409u, "LocaleNameToLCID(en_US)=0x%04lX want 0x0409",
          (unsigned long)pN2L(L"en_US", 0));
    CHECK(pN2L(L"de_DE", 0) == 0x0407u, "LocaleNameToLCID(de_DE)=0x%04lX want 0x0407",
          (unsigned long)pN2L(L"de_DE", 0));

    CHECK(pValid(L"x-s135") == TRUE, "IsValidLocaleName(x-s135)");
    CHECK(pValid(L"X-a-b-c-d-e") == TRUE, "IsValidLocaleName(X-a-b-c-d-e)");
    CHECK(pN2L(L"x-s135", 0) == 0x1000u, "LocaleNameToLCID(x-s135, 0)=0x%04lX want 0x1000",
          (unsigned long)pN2L(L"x-s135", 0));
    CHECK(pN2L(L"x-s135", 0x08000000u /* LOCALE_ALLOW_NEUTRAL_NAMES */) == 0x1000u,
          "LocaleNameToLCID(x-s135, ALLOW_NEUTRAL)=0x%04lX want 0x1000",
          (unsigned long)pN2L(L"x-s135", 0x08000000u));

    CHECK(pValid(L"x-") == FALSE, "IsValidLocaleName(x-) must be FALSE");
    CHECK(pValid(L"x-123456789") == FALSE, "IsValidLocaleName(x-123456789) must be FALSE");
    SetLastError(0);
    CHECK(pN2L(L"x-123456789", 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "LocaleNameToLCID(x-123456789) must fail with 87");

    /* S136-OPEN-7: LCMAP_TITLECASE preserves subsequent uppercase chars;
     * en-US preserves LastError (S136-WO-27) while invariant clears it to 0 (S131-WO-40) */
    WCHAR out[64];
    memset(out, 0, sizeof(out));
    SetLastError(0xdeadbeef);
    int n = pMap(L"en-US", 0x00000300u /* LCMAP_TITLECASE */, L"hello WORLD", -1, out, 64, NULL, NULL, 0);
    CHECK(n == 12 && wcscmp(out, L"Hello WORLD") == 0 && GetLastError() == 0xdeadbeef,
          "LCMapStringEx(en-US, TITLECASE, \"hello WORLD\") n=%d out=\"%ls\" err=%#lx",
          n, out, (unsigned long)GetLastError());

    memset(out, 0, sizeof(out));
    SetLastError(0xdeadbeef);
    n = pMap(L"", 0x00000300u, L"foo BAR iPod", -1, out, 64, NULL, NULL, 0);
    CHECK(n == 13 && wcscmp(out, L"Foo BAR Ipod") == 0 && GetLastError() == 0,
          "LCMapStringEx(invariant, TITLECASE, \"foo BAR iPod\") n=%d out=\"%ls\" err=%lu",
          n, out, (unsigned long)GetLastError());

    memset(out, 0, sizeof(out));
    n = pMap(L"en-US", 0x00000300u, L"hELLO wORLD", -1, out, 64, NULL, NULL, 0);
    CHECK(n == 12 && wcscmp(out, L"Hello World") == 0,
          "LCMapStringEx(en-US, TITLECASE, \"hELLO wORLD\") n=%d out=\"%ls\"", n, out);

    memset(out, 0, sizeof(out));
    n = pMap(L"en-US", 0x00000300u, L"hello world", -1, out, 64, NULL, NULL, 0);
    CHECK(n == 12 && wcscmp(out, L"Hello World") == 0,
          "LCMapStringEx(en-US, TITLECASE, \"hello world\") n=%d out=\"%ls\"", n, out);
}

/* ------------------------------------------------------------------ 7. S135-OPEN-7 */
static void test_s135_open7_gdi_glyph_metrics(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    LOGFONTW lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -16;
    lstrcpyW(lf.lfFaceName, L"Arial");
    HFONT hf = CreateFontIndirectW(&lf);
    HGDIOBJ old = hf ? SelectObject(dc, hf) : NULL;
    CHECK(hf != NULL, "CreateFontIndirectW");

    MAT2 id;
    memset(&id, 0, sizeof(id));
    id.eM11.value = 1;
    id.eM22.value = 1;

    GLYPHMETRICS gm1, gm2, gmA, gmX;
    memset(&gm1, 0, sizeof(gm1));
    memset(&gm2, 0, sizeof(gm2));
    memset(&gmA, 0, sizeof(gmA));
    memset(&gmX, 0, sizeof(gmX));

    /* First call (uncached) and second call (cached box path), plus parity with GGO_BITMAP */
    DWORD r1 = GetGlyphOutlineW(dc, L'A', GGO_METRICS, &gm1, 0, NULL, &id);
    DWORD want1 = (((gm1.gmBlackBoxX + 31u) >> 5) << 2) * gm1.gmBlackBoxY;
    GLYPHMETRICS gmB;
    memset(&gmB, 0, sizeof(gmB));
    DWORD rB = GetGlyphOutlineW(dc, L'A', GGO_BITMAP, &gmB, 0, NULL, &id);
    CHECK(r1 != GDI_ERROR && r1 == want1 && r1 == rB && r1 > 1,
          "GetGlyphOutlineW(GGO_METRICS uncached) r=%lu want=%lu bmp=%lu (box %ux%u)",
          (unsigned long)r1, (unsigned long)want1, (unsigned long)rB, gm1.gmBlackBoxX, gm1.gmBlackBoxY);

    DWORD r2 = GetGlyphOutlineW(dc, L'A', GGO_METRICS, &gm2, 0, NULL, &id);
    DWORD want2 = (((gm2.gmBlackBoxX + 31u) >> 5) << 2) * gm2.gmBlackBoxY;
    CHECK(r2 != GDI_ERROR && r2 == want2 && r2 == r1,
          "GetGlyphOutlineW(GGO_METRICS cached) r=%lu want=%lu",
          (unsigned long)r2, (unsigned long)want2);

    DWORD rA = GetGlyphOutlineA(dc, 'A', GGO_METRICS, &gmA, 0, NULL, &id);
    CHECK(rA != GDI_ERROR && rA == want1,
          "GetGlyphOutlineA(GGO_METRICS) r=%lu want=%lu", (unsigned long)rA, (unsigned long)want1);

    /* Scaled MAT2 path (xf=true, bypasses box cache) */
    MAT2 sc = id;
    sc.eM11.value = 2;
    sc.eM22.value = 2;
    DWORD rX = GetGlyphOutlineW(dc, L'A', GGO_METRICS, &gmX, 0, NULL, &sc);
    DWORD wantX = (((gmX.gmBlackBoxX + 31u) >> 5) << 2) * gmX.gmBlackBoxY;
    CHECK(rX != GDI_ERROR && rX == wantX && rX > r1,
          "GetGlyphOutlineW(GGO_METRICS scaled) r=%lu want=%lu (box %ux%u)",
          (unsigned long)rX, (unsigned long)wantX, gmX.gmBlackBoxX, gmX.gmBlackBoxY);

    if (old) SelectObject(dc, old);
    if (hf) DeleteObject(hf);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ 8. S136-OPEN-1 */
static void test_s136_open1_moniker(void)
{
    HRESULT hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hrInit), "CoInitializeEx hr=0x%08lX", (unsigned long)hrInit);

    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx");
    if (!bc) { if (SUCCEEDED(hrInit)) CoUninitialize(); return; }

    struct { const WCHAR *a; const WCHAR *b; const WCHAR *want; } cases[] = {
        { L"C:\\alpha\\beta\\x",      L"C:\\alpha\\beta\\y",      L"C:\\alpha\\beta\\" },
        { L"C:\\alpha\\beta\\f1",     L"C:\\alpha\\beta\\f2",     L"C:\\alpha\\beta" },
        { L"C:\\alpha\\beta\\foo1",   L"C:\\alpha\\beta\\foo2",   L"C:\\alpha\\beta" },
        { L"C:\\dir\\f1",             L"C:\\dir\\f2",             L"C:\\dir" },
        { L"C:\\f1",                  L"C:\\f2",                  L"C:\\" },
        { L"C:\\x",                   L"C:\\y",                   L"C:\\" },
        { L"rel\\f1",                 L"rel\\f2",                 L"rel" },
        { L"\\\\srv\\sh\\f1",         L"\\\\srv\\sh\\f2",         L"\\\\srv\\sh\\" },
        { L"C:\\a\\bc",               L"C:\\a\\bd\\e",            L"C:\\a" },
        { L"C:\\alpha\\beta\\f1.txt", L"C:\\alpha\\beta\\f2.txt", L"C:\\alpha\\beta" },
        /* Extra edges: case-insensitive leaf match, deep UNC, root-relative, non-shared leaf */
        { L"C:\\alpha\\beta\\f1.txt", L"C:\\alpha\\beta\\F2.txt", L"C:\\alpha\\beta" },
        { L"\\\\srv\\sh\\sub\\f1",    L"\\\\srv\\sh\\sub\\f2",    L"\\\\srv\\sh\\sub" },
        { L"\\f1",                    L"\\f2",                    L"\\" },
        { L"C:\\dir\\a",              L"C:\\dir\\b\\c",           L"C:\\dir\\" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        IMoniker *ma = NULL, *mb = NULL, *mp = NULL;
        LPOLESTR dn = NULL;
        HRESULT ha = CreateFileMoniker(cases[i].a, &ma);
        HRESULT hb = CreateFileMoniker(cases[i].b, &mb);
        CHECK(ha == S_OK && hb == S_OK && ma && mb, "CreateFileMoniker[%u]", (unsigned)i);
        if (ma && mb) {
            HRESULT hp = IMoniker_CommonPrefixWith(ma, mb, &mp);
            HRESULT hd = (hp == S_OK && mp) ? IMoniker_GetDisplayName(mp, bc, NULL, &dn) : E_FAIL;
            CHECK(hp == S_OK && hd == S_OK && dn && wcscmp(dn, cases[i].want) == 0,
                  "CommonPrefixWith[%u](%ls, %ls) hr=0x%08lX got=\"%ls\" want=\"%ls\"",
                  (unsigned)i, cases[i].a, cases[i].b, (unsigned long)hp, dn ? dn : L"(null)", cases[i].want);
        }
        if (dn) CoTaskMemFree(dn);
        if (mp) IMoniker_Release(mp);
        if (mb) IMoniker_Release(mb);
        if (ma) IMoniker_Release(ma);
    }

    IBindCtx_Release(bc);
    if (SUCCEEDED(hrInit)) CoUninitialize();
}

/* ------------------------------------------------------------------ 9. S136-OPEN-6 */
typedef LONG NTSTATUS_;
typedef NTSTATUS_ (NTAPI *fn_NtCreateSection)(PHANDLE, ACCESS_MASK, void *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);

static void test_s136_open6_nt_section(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreateSection pCS = nt ? (fn_NtCreateSection)GetProcAddress(nt, "NtCreateSection") : NULL;
    CHECK(pCS != NULL, "NtCreateSection export");
    if (!pCS) return;

    LARGE_INTEGER sz;
    sz.QuadPart = 4096;
    HANDLE h = NULL;

    NTSTATUS_ st1 = pCS(&h, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT | SEC_RESERVE, NULL);
    CHECK((DWORD)st1 == 0xC00000F4u && h == NULL,
          "NtCreateSection(SEC_COMMIT|SEC_RESERVE)=0x%08lX want 0xC00000F4", (unsigned long)st1);
    if (h) { CloseHandle(h); h = NULL; }

    NTSTATUS_ st2 = pCS(&h, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_IMAGE | SEC_COMMIT, NULL);
    CHECK((DWORD)st2 == 0xC00000F4u && h == NULL,
          "NtCreateSection(SEC_IMAGE|SEC_COMMIT)=0x%08lX want 0xC00000F4", (unsigned long)st2);
    if (h) { CloseHandle(h); h = NULL; }

    NTSTATUS_ st3 = pCS(&h, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_IMAGE | SEC_RESERVE, NULL);
    CHECK((DWORD)st3 == 0xC00000F4u && h == NULL,
          "NtCreateSection(SEC_IMAGE|SEC_RESERVE)=0x%08lX want 0xC00000F4", (unsigned long)st3);
    if (h) { CloseHandle(h); h = NULL; }

    NTSTATUS_ st4 = pCS(&h, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, 0, NULL);
    CHECK((DWORD)st4 == 0xC00000F4u && h == NULL,
          "NtCreateSection(0)=0x%08lX want 0xC00000F4", (unsigned long)st4);
    if (h) { CloseHandle(h); h = NULL; }

    NTSTATUS_ st_ok = pCS(&h, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st_ok == 0 && h != NULL, "NtCreateSection(SEC_COMMIT)=0x%08lX", (unsigned long)st_ok);
    if (h) CloseHandle(h);
}

int main(void)
{
    test_s134_open1_wininet();
    test_s134_open8_crypt32();
    test_s135_open1_comm();
    test_s135_open5_registry();
    test_s135_open6_s136_open7_nls();
    test_s135_open7_gdi_glyph_metrics();
    test_s136_open1_moniker();
    test_s136_open6_nt_section();
    if (g_fail) {
        fprintf(stderr, "TEST_S135W34_S136W1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S135W34_S136W1_1440 OK\n");
    return 0;
}
