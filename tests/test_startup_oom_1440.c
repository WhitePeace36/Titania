/* Regression test for ST2-4 (no static ctor page-dirtying on ETW providers & AppModel g_pkg_slots)
 * and ST2-6 (graceful lazy hostlib open failure on EMFILE / VA exhaustion / fault injection, plus recovery).
 * Modes: st2_4 | emfile | inject | recover */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " #cond " — ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef ULONG (WINAPI *pEventRegister)(const GUID *, void *, void *, ULONGLONG *);
typedef ULONG (WINAPI *pEventUnregister)(ULONGLONG);
typedef ULONG (WINAPI *pEventSetInformation)(ULONGLONG, int, void *, ULONG);
typedef ULONG (WINAPI *pTdhEnumerateProviders)(void *, ULONG *);

typedef LONG (WINAPI *pOpenPackageInfoByFullName)(const WCHAR *, UINT32, void **);
typedef LONG (WINAPI *pClosePackageInfo)(void *);
typedef LONG (WINAPI *pGetPackageInfo)(void *, UINT32, UINT32 *, BYTE *, UINT32 *);
typedef LONG (WINAPI *pGetPackageContext)(void *, UINT32, void *, void **);

typedef BOOL (WINAPI *pCreateCompressor)(DWORD, void *, void **);
typedef BOOL (WINAPI *pCompress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *pCloseCompressor)(void *);
typedef BOOL (WINAPI *pCreateDecompressor)(DWORD, void *, void **);
typedef BOOL (WINAPI *pDecompress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *pCloseDecompressor)(void *);

typedef int (WINAPI *pNormalizeString)(int, const WCHAR *, int, WCHAR *, int);
typedef int (WINAPI *pIdnToAscii)(DWORD, const WCHAR *, int, WCHAR *, int);

struct tdh_trace_provider_info_ {
    GUID ProviderGuid;
    ULONG SchemaSource;
    ULONG ProviderNameOffset;
};
struct tdh_provider_enumeration_info_ {
    ULONG NumberOfProviders;
    ULONG Padding;
    struct tdh_trace_provider_info_ TraceProviderInfoArray[1];
};

static int find_tdh_provider_name(pTdhEnumerateProviders pEnum, const GUID *guid, WCHAR *out, size_t cap)
{
    ULONG sz = 0;
    ULONG r = pEnum(NULL, &sz);
    if (r != ERROR_INSUFFICIENT_BUFFER || sz == 0) return -1;
    BYTE *buf = (BYTE *)malloc(sz);
    if (!buf) return -1;
    r = pEnum(buf, &sz);
    int found = 0;
    if (r == ERROR_SUCCESS) {
        const struct tdh_provider_enumeration_info_ *pei = (const struct tdh_provider_enumeration_info_ *)buf;
        for (ULONG i = 0; i < pei->NumberOfProviders; i++) {
            const struct tdh_trace_provider_info_ *pi = &pei->TraceProviderInfoArray[i];
            if (memcmp(&pi->ProviderGuid, guid, sizeof(GUID)) == 0) {
                found = 1;
                out[0] = 0;
                if (pi->ProviderNameOffset && pi->ProviderNameOffset < sz) {
                    const WCHAR *nm = (const WCHAR *)(buf + pi->ProviderNameOffset);
                    size_t k = 0;
                    while (k + 1 < cap && nm[k]) { out[k] = nm[k]; k++; }
                    out[k] = 0;
                }
                break;
            }
        }
    }
    free(buf);
    return found;
}

static void run_st2_4(void)
{
    /* 1. ETW providers[]: char *name round-trip via EventSetInformation(2) + TdhEnumerateProviders */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE tdh = LoadLibraryA("tdh.dll");
    CHECK(adv && tdh, "load advapi32/tdh");
    if (adv && tdh) {
        pEventRegister pReg = (pEventRegister)(void *)GetProcAddress(adv, "EventRegister");
        pEventUnregister pUnreg = (pEventUnregister)(void *)GetProcAddress(adv, "EventUnregister");
        pEventSetInformation pSet = (pEventSetInformation)(void *)GetProcAddress(adv, "EventSetInformation");
        pTdhEnumerateProviders pEnum = (pTdhEnumerateProviders)(void *)GetProcAddress(tdh, "TdhEnumerateProviders");
        CHECK(pReg && pUnreg && pSet && pEnum, "resolve ETW/TDH exports");
        if (pReg && pUnreg && pSet && pEnum) {
            GUID g = { 0x44112233, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x14, 0x40 } };
            ULONGLONG h = 0;
            CHECK(pReg(&g, NULL, NULL, &h) == ERROR_SUCCESS && h != 0, "EventRegister failed");

            struct { USHORT size; char name[16]; } tr1 = { 2 + 15, "StartupOomProv" };
            CHECK(pSet(h, 2, &tr1, tr1.size) == ERROR_SUCCESS, "EventSetInformation(tr1)");
            WCHAR got[64] = { 0 };
            CHECK(find_tdh_provider_name(pEnum, &g, got, 64) == 1 && wcscmp(got, L"StartupOomProv") == 0,
                  "TDH name1 mismatch: %ls", got);

            struct { USHORT size; char name[17]; } tr2 = { 2 + 16, "StartupOomProv2" };
            CHECK(pSet(h, 2, &tr2, tr2.size) == ERROR_SUCCESS, "EventSetInformation(tr2)");
            got[0] = 0;
            CHECK(find_tdh_provider_name(pEnum, &g, got, 64) == 1 && wcscmp(got, L"StartupOomProv2") == 0,
                  "TDH name2 mismatch: %ls", got);

            /* Empty traits name clears stored pointer */
            USHORT empty_tr = 2;
            CHECK(pSet(h, 2, &empty_tr, sizeof empty_tr) == ERROR_SUCCESS, "EventSetInformation(empty)");

            /* Re-set before unregister, then verify unregister + slot reuse clears name */
            CHECK(pSet(h, 2, &tr1, tr1.size) == ERROR_SUCCESS, "EventSetInformation(tr1 again)");
            CHECK(pUnreg(h) == ERROR_SUCCESS, "EventUnregister(h)");
            CHECK(pUnreg(h) == ERROR_INVALID_HANDLE, "double EventUnregister");
            CHECK(pSet(h, 2, &tr1, tr1.size) == ERROR_INVALID_HANDLE, "stale EventSetInformation");

            ULONGLONG h2 = 0;
            CHECK(pReg(&g, NULL, NULL, &h2) == ERROR_SUCCESS && h2 != 0 && h2 != h, "re-register");
            got[0] = 0;
            CHECK(find_tdh_provider_name(pEnum, &g, got, 64) == 1 && wcscmp(got, L"StartupOomProv") != 0,
                  "reused slot leaked old name: %ls", got);
            CHECK(pUnreg(h2) == ERROR_SUCCESS, "EventUnregister(h2)");
        }
    }

    /* 2. AppModel g_pkg_slots lazy allocation + pre-init handle rejection + ABA + reopen */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase loaded");
    if (kb) {
        pOpenPackageInfoByFullName pOpen = (pOpenPackageInfoByFullName)(void *)GetProcAddress(kb, "OpenPackageInfoByFullName");
        pClosePackageInfo pClose = (pClosePackageInfo)(void *)GetProcAddress(kb, "ClosePackageInfo");
        pGetPackageInfo pInfo = (pGetPackageInfo)(void *)GetProcAddress(kb, "GetPackageInfo");
        pGetPackageContext pCtx = (pGetPackageContext)(void *)GetProcAddress(kb, "GetPackageContext");
        CHECK(pOpen && pClose && pInfo && pCtx, "resolve AppModel exports");
        if (pOpen && pClose && pInfo && pCtx) {
            /* Synthesize a valid-looking handle BEFORE g_pkg_slots is ever allocated (must NOT NULL-deref) */
            void *fake_h = (void *)(uintptr_t)0xA0011000u;
            UINT32 blen = 0;
            void *ctx = NULL;
            CHECK(pClose(fake_h) == ERROR_INVALID_PARAMETER, "ClosePackageInfo before init");
            CHECK(pInfo(fake_h, 0, &blen, NULL, NULL) == ERROR_INVALID_PARAMETER, "GetPackageInfo before init");
            CHECK(pCtx(fake_h, 0, NULL, &ctx) == ERROR_INVALID_PARAMETER, "GetPackageContext before init");

            const WCHAR *full = L"Titania.TestPkg1440_1.0.0.0_x64__8wekyb3d8bbwe";
            const WCHAR *sub = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages\\Titania.TestPkg1440_1.0.0.0_x64__8wekyb3d8bbwe";
            const WCHAR *path_val = L"C:\\TestPkg1440";
            HKEY hkey = NULL;
            LONG rr = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_WRITE, NULL, &hkey, NULL);
            CHECK(rr == ERROR_SUCCESS && hkey != NULL, "RegCreateKeyExW rr=%ld", rr);
            if (rr == ERROR_SUCCESS && hkey) {
                RegSetValueExW(hkey, L"Path", 0, REG_SZ, (const BYTE *)path_val, (DWORD)((wcslen(path_val) + 1) * sizeof(WCHAR)));
                RegCloseKey(hkey);

                void *ref = NULL;
                LONG r = pOpen(full, 0, &ref);
                CHECK(r == ERROR_SUCCESS && ref != NULL, "OpenPackageInfoByFullName r=%ld", r);
                if (r == ERROR_SUCCESS && ref) {
                    UINT32 need = 0, cnt = 0;
                    CHECK(pInfo(ref, 0, &need, NULL, &cnt) == ERROR_INSUFFICIENT_BUFFER && need > 0,
                          "GetPackageInfo size query need=%u", need);
                    BYTE *buf = (BYTE *)calloc(1, need + 16);
                    if (buf) {
                        UINT32 sz = need;
                        CHECK(pInfo(ref, 0, &sz, buf, &cnt) == ERROR_SUCCESS && cnt >= 1,
                              "GetPackageInfo fill cnt=%u", cnt);
                        free(buf);
                    }
                    ctx = NULL;
                    CHECK(pCtx(ref, 0, NULL, &ctx) == ERROR_SUCCESS && ctx != NULL, "GetPackageContext");
                    CHECK(pClose(ref) == ERROR_SUCCESS, "ClosePackageInfo");
                    CHECK(pClose(ref) == ERROR_INVALID_PARAMETER, "stale ClosePackageInfo");
                    CHECK(pInfo(ref, 0, &need, NULL, NULL) == ERROR_INVALID_PARAMETER, "stale GetPackageInfo");

                    void *ref2 = NULL;
                    CHECK(pOpen(full, 0, &ref2) == ERROR_SUCCESS && ref2 != NULL && ref2 != ref,
                          "reopen generation incremented");
                    if (ref2) CHECK(pClose(ref2) == ERROR_SUCCESS, "ClosePackageInfo(ref2)");
                }
                RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);
            }
        }
    }
    if (g_fail == 0) puts("STARTUP_OOM_1440 ST2_4 OK");
}

static BOOL try_mszip_roundtrip(const char *msg, BOOL expect_ok)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    if (!cab) { CHECK(0, "load cabinet.dll"); return FALSE; }
    pCreateCompressor pCC = (pCreateCompressor)(void *)GetProcAddress(cab, "CreateCompressor");
    pCompress pComp = (pCompress)(void *)GetProcAddress(cab, "Compress");
    pCloseCompressor pCloseC = (pCloseCompressor)(void *)GetProcAddress(cab, "CloseCompressor");
    pCreateDecompressor pCD = (pCreateDecompressor)(void *)GetProcAddress(cab, "CreateDecompressor");
    pDecompress pDecomp = (pDecompress)(void *)GetProcAddress(cab, "Decompress");
    pCloseDecompressor pCloseD = (pCloseDecompressor)(void *)GetProcAddress(cab, "CloseDecompressor");
    if (!pCC || !pComp || !pCloseC || !pCD || !pDecomp || !pCloseD) { CHECK(0, "resolve cabinet exports"); return FALSE; }

    void *ch = NULL;
    if (!pCC(2 /* COMPRESS_ALGORITHM_MSZIP */, NULL, &ch) || !ch) {
        CHECK(!expect_ok, "CreateCompressor failed");
        return FALSE;
    }
    BYTE out[512] = { 0 };
    SIZE_T out_sz = 0;
    BOOL ok = pComp(ch, msg, strlen(msg), out, sizeof out, &out_sz);
    pCloseC(ch);
    if (!expect_ok) {
        CHECK(!ok, "Compress unexpectedly succeeded while libz unavailable");
        return ok;
    }
    CHECK(ok && out_sz > 0, "Compress failed err=%lu", GetLastError());
    if (!ok) return FALSE;

    void *dh = NULL;
    CHECK(pCD(2, NULL, &dh) && dh != NULL, "CreateDecompressor");
    char back[512] = { 0 };
    SIZE_T back_sz = 0;
    BOOL dok = dh ? pDecomp(dh, out, out_sz, back, sizeof back - 1, &back_sz) : FALSE;
    if (dh) pCloseD(dh);
    CHECK(dok && back_sz == strlen(msg) && memcmp(back, msg, back_sz) == 0,
          "Decompress mismatch dok=%d sz=%u", dok, (unsigned)back_sz);
    return dok;
}

static void try_cryptxml_decode(void)
{
    HMODULE cx = LoadLibraryA("cryptxml.dll");
    CHECK(cx != NULL, "LoadLibraryA(cryptxml.dll) gle=%lu", (unsigned long)GetLastError());
    if (!cx) return;
    typedef HRESULT (WINAPI *pOpen)(const void *, DWORD, const void *, ULONG, const void *, void **);
    pOpen fn = (pOpen)(void *)GetProcAddress(cx, "CryptXmlOpenToDecode");
    CHECK(fn != NULL, "GetProcAddress(CryptXmlOpenToDecode)");
    if (!fn) return;
    struct { DWORD enc; DWORD cb; BYTE *pb; } blob;
    static BYTE xml[] = "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/>";
    blob.enc = 0; blob.cb = sizeof(xml) - 1; blob.pb = xml;
    void *h = (void *)(uintptr_t)0x1234;
    HRESULT hr = fn(NULL, 0, NULL, 0, &blob, &h);
    CHECK(FAILED(hr), "CryptXmlOpenToDecode unexpectedly succeeded hr=0x%08lx", (unsigned long)hr);
}

static void run_emfile(const char *self_path)
{
    /* Pre-load cabinet.dll & cryptxml.dll while FDs are available (so only lazy hostlib dlopen hits EMFILE). */
    LoadLibraryA("cabinet.dll");
    LoadLibraryA("cryptxml.dll");

    HANDLE hs[256];
    int n = 0;
    while (n < 256) {
        HANDLE h = CreateFileA(self_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) break;
        hs[n++] = h;
    }
    CHECK(n > 0 && n < 256 && GetLastError() == ERROR_TOO_MANY_OPEN_FILES,
          "expected EMFILE exhaustion: opened=%d err=%lu", n, GetLastError());
    /* CreateFileA on a regular file may leave 1-2 FDs free after failing its share-lock open;
     * NUL opens /dev/null directly (1 FD, no share lock) and drains every last kernel FD slot. */
    while (n < 256) {
        HANDLE h = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) break;
        hs[n++] = h;
    }

    /* Must NOT _exit(127) or crash when libz / libicui18n dlopen hits real kernel EMFILE! */
    try_mszip_roundtrip("hello emfile world hello emfile world", FALSE);
    {
        WCHAR dbuf[64] = { 0 };
        SYSTEMTIME st = { 2026, 12, 4, 24, 12, 0, 0, 0 };
        (void)GetDateFormatEx(L"fr-FR", 0, &st, L"dddd d MMMM yyyy", dbuf, 64, NULL);
    }

    /* Free FDs and prove lazy hostlib recovers on retry! */
    for (int i = 0; i < n; i++) CloseHandle(hs[i]);
    try_mszip_roundtrip("hello recovered world hello recovered world", TRUE);
    {
        WCHAR dbuf[64] = { 0 };
        SYSTEMTIME st = { 2026, 12, 4, 24, 12, 0, 0, 0 };
        CHECK(GetDateFormatEx(L"fr-FR", 0, &st, L"dddd d MMMM yyyy", dbuf, 64, NULL) > 0,
              "GetDateFormatEx failed after FD recovery");
    }

    if (g_fail == 0) puts("STARTUP_OOM_1440 EMFILE OK");
}

static void run_inject(void)
{
    /* All 8 hostlibs fail to open under TITANIA_TEST_HOSTLIB_FAIL=all: none may abort or NULL-deref! */

    /* 1. ICU (libicuuc + libicui18n): NLS, normaliz, usp10, icu.dll */
    HMODULE norm = LoadLibraryA("normaliz.dll");
    if (norm) {
        pNormalizeString pN = (pNormalizeString)(void *)GetProcAddress(norm, "NormalizeString");
        pIdnToAscii pI = (pIdnToAscii)(void *)GetProcAddress(norm, "IdnToAscii");
        WCHAR buf[64] = { 0 };
        if (pN) (void)pN(1, L"A\x030A", -1, buf, 64);
        if (pI) (void)pI(0, L"ex\x00e4mple.com", -1, buf, 64);
    }
    {
        WCHAR buf[64] = { 0 };
        (void)GetLocaleInfoEx(L"sl-SI", LOCALE_SNATIVELANGNAME, buf, 64);
        (void)CompareStringEx(L"de-DE", NORM_IGNORECASE, L"\x00e4pfel", -1, L"Zebra", -1, NULL, NULL, 0);
        SYSTEMTIME st = { 2026, 12, 4, 24, 12, 0, 0, 0 };
        (void)GetDateFormatEx(L"fr-FR", 0, &st, L"dddd d MMMM yyyy", buf, 64, NULL);
    }
    HMODULE icu = LoadLibraryA("icu.dll");
    if (icu) {
        /* libicui18n exports (lazy on BOTH x64 and i386): verify ABI-exact UErrorCode* setting and USEARCH_DONE (-1) */
        typedef void *(__cdecl *pUcolOpen)(const char *, int *);
        typedef void *(__cdecl *pUcolSafeClone)(const void *, void *, int *, int *);
        typedef void *(__cdecl *pUnumOpen)(int, const WCHAR *, int, const char *, void *, int *);
        typedef int (__cdecl *pUsearchFirst)(void *, int *);
        pUcolOpen fColOpen = (pUcolOpen)(void *)GetProcAddress(icu, "ucol_open");
        pUcolSafeClone fColClone = (pUcolSafeClone)(void *)GetProcAddress(icu, "ucol_safeClone");
        pUnumOpen fNumOpen = (pUnumOpen)(void *)GetProcAddress(icu, "unum_open");
        pUsearchFirst fSearchFirst = (pUsearchFirst)(void *)GetProcAddress(icu, "usearch_first");
        if (fColOpen) {
            int err = 0;
            void *col = fColOpen("en_US", &err);
            CHECK(col == NULL && err > 0, "icu ucol_open col=%p err=%d", col, err);
        }
        if (fColClone) {
            int err = 0, bsz = 0;
            void *cl = fColClone(NULL, NULL, &bsz, &err);
            CHECK(cl == NULL && err > 0, "icu ucol_safeClone cl=%p err=%d", cl, err);
        }
        if (fNumOpen) {
            int err = 0;
            void *nf = fNumOpen(1, NULL, 0, "en_US", NULL, &err);
            CHECK(nf == NULL && err > 0, "icu unum_open nf=%p err=%d", nf, err);
        }
        if (fSearchFirst) {
            int err = 0;
            CHECK(fSearchFirst(NULL, &err) == -1 && err > 0, "icu usearch_first returns USEARCH_DONE (-1) and sets err=%d", err);
        }
#ifdef _WIN64
        /* libicuuc exports (lazy on x64; on i386 nls.cpp:254 still pre-loads libicuuc before main()) */
        typedef void *(__cdecl *pUcnvOpen)(const char *, int *);
        typedef const char *(__cdecl *pIso3)(const char *);
        typedef void *(__cdecl *pUbrkOpen)(int, const char *, const WCHAR *, int, int *);
        typedef int (__cdecl *pUbrkNext)(void *);
        pUcnvOpen fOpen = (pUcnvOpen)(void *)GetProcAddress(icu, "ucnv_open");
        pIso3 fIso3 = (pIso3)(void *)GetProcAddress(icu, "uloc_getISO3Country");
        pUbrkOpen fBrkOpen = (pUbrkOpen)(void *)GetProcAddress(icu, "ubrk_open");
        pUbrkNext fBrkNext = (pUbrkNext)(void *)GetProcAddress(icu, "ubrk_next");
        if (fOpen) {
            int err = 0;
            void *cnv = fOpen("UTF-8", &err);
            CHECK(cnv == NULL && err > 0, "icu ucnv_open cnv=%p err=%d", cnv, err);
        }
        if (fIso3) {
            const char *s = fIso3("en_US");
            CHECK(s != NULL && s[0] == '\0', "icu uloc_getISO3Country non-NULL empty");
        }
        if (fBrkOpen && fBrkNext) {
            int err = 0;
            void *bi = fBrkOpen(0, "en_US", L"hello", 5, &err);
            CHECK(bi == NULL && err > 0, "icu ubrk_open bi=%p err=%d", bi, err);
            CHECK(fBrkNext(bi) == -1, "icu ubrk_next returns UBRK_DONE (-1)");
        }
#endif
    }
    HMODULE usp = LoadLibraryA("usp10.dll");
    if (usp) {
        typedef HRESULT (WINAPI *pScriptItemize)(const WCHAR *, int, int, void *, void *, void *, int *);
        pScriptItemize fSI = (pScriptItemize)(void *)GetProcAddress(usp, "ScriptItemize");
        if (fSI) {
            BYTE items[256] = { 0 };
            int nitems = 0;
            (void)fSI(L"Hello \x0627\x0644\x0639\x0631\x0628\x064a\x0629", 13, 16, NULL, NULL, items, &nitems);
        }
    }

    /* 2. libxml2 */
    try_cryptxml_decode();

    /* 3. zlib */
    try_mszip_roundtrip("hello inject zlib test payload hello inject zlib test payload", FALSE);

    /* 4. Pixman + FreeType + Fontconfig (GDI regions, BitBlt, fonts — loaded dynamically so emfile/recover stay free of gdi32) */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE usr = LoadLibraryA("user32.dll");
    if (gdi) {
        typedef HDC (WINAPI *pCreateCompatibleDC)(HDC);
        typedef HBITMAP (WINAPI *pCreateCompatibleBitmap)(HDC, int, int);
        typedef HGDIOBJ (WINAPI *pSelectObject)(HDC, HGDIOBJ);
        typedef HRGN (WINAPI *pCreateRectRgn)(int, int, int, int);
        typedef HRGN (WINAPI *pCreatePolygonRgn)(const POINT *, int, int);
        typedef int (WINAPI *pCombineRgn)(HRGN, HRGN, HRGN, int);
        typedef int (WINAPI *pGetRgnBox)(HRGN, LPRECT);
        typedef DWORD (WINAPI *pGetRegionData)(HRGN, DWORD, LPRGNDATA);
        typedef int (WINAPI *pSelectClipRgn)(HDC, HRGN);
        typedef BOOL (WINAPI *pBitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
        typedef BOOL (WINAPI *pDeleteObject)(HGDIOBJ);
        typedef BOOL (WINAPI *pDeleteDC)(HDC);
        typedef HFONT (WINAPI *pCreateFontW)(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPCWSTR);
        typedef BOOL (WINAPI *pGetTextMetricsW)(HDC, LPTEXTMETRICW);
        typedef BOOL (WINAPI *pExtTextOutW)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *);
        pCreateCompatibleDC fCCDC = (pCreateCompatibleDC)(void *)GetProcAddress(gdi, "CreateCompatibleDC");
        pCreateCompatibleBitmap fCCBmp = (pCreateCompatibleBitmap)(void *)GetProcAddress(gdi, "CreateCompatibleBitmap");
        pSelectObject fSel = (pSelectObject)(void *)GetProcAddress(gdi, "SelectObject");
        pCreateRectRgn fRgn = (pCreateRectRgn)(void *)GetProcAddress(gdi, "CreateRectRgn");
        pCreatePolygonRgn fPolyRgn = (pCreatePolygonRgn)(void *)GetProcAddress(gdi, "CreatePolygonRgn");
        pCombineRgn fComb = (pCombineRgn)(void *)GetProcAddress(gdi, "CombineRgn");
        pGetRgnBox fBox = (pGetRgnBox)(void *)GetProcAddress(gdi, "GetRgnBox");
        pGetRegionData fData = (pGetRegionData)(void *)GetProcAddress(gdi, "GetRegionData");
        pSelectClipRgn fClip = (pSelectClipRgn)(void *)GetProcAddress(gdi, "SelectClipRgn");
        pBitBlt fBlt = (pBitBlt)(void *)GetProcAddress(gdi, "BitBlt");
        pDeleteObject fDelO = (pDeleteObject)(void *)GetProcAddress(gdi, "DeleteObject");
        pDeleteDC fDelDC = (pDeleteDC)(void *)GetProcAddress(gdi, "DeleteDC");
        pCreateFontW fFont = (pCreateFontW)(void *)GetProcAddress(gdi, "CreateFontW");
        pGetTextMetricsW fTM = (pGetTextMetricsW)(void *)GetProcAddress(gdi, "GetTextMetricsW");
        pExtTextOutW fETO = (pExtTextOutW)(void *)GetProcAddress(gdi, "ExtTextOutW");
        HDC dc = fCCDC ? fCCDC(NULL) : NULL;
        CHECK(dc != NULL, "CreateCompatibleDC");
        if (dc) {
            HBITMAP bmp = fCCBmp ? fCCBmp(dc, 32, 32) : NULL;
            HGDIOBJ oldb = (bmp && fSel) ? fSel(dc, bmp) : NULL;
            HRGN r1 = fRgn ? fRgn(0, 0, 16, 16) : NULL;
            HRGN r2 = fRgn ? fRgn(8, 8, 24, 24) : NULL;
            if (r1 && r2) {
                if (fComb) (void)fComb(r1, r1, r2, RGN_OR);
                RECT box = { 0 };
                if (fBox) (void)fBox(r1, &box);
                if (fData) (void)fData(r1, 0, NULL);
                if (fClip) (void)fClip(dc, r1);
                if (fBlt) (void)fBlt(dc, 0, 0, 16, 16, dc, 0, 0, SRCCOPY);
            }
            if (r1 && fDelO) fDelO(r1);
            if (r2 && fDelO) fDelO(r2);
            /* Pin pixman_region32_init_rects returning FALSE (0) on failure: CreatePolygonRgn must yield empty/NULL region */
            if (fPolyRgn) {
                static const POINT tri[3] = { { 0, 0 }, { 16, 0 }, { 8, 16 } };
                HRGN pr = fPolyRgn(tri, 3, ALTERNATE);
                RECT pbox = { 1, 2, 3, 4 };
                CHECK(!pr || (fBox && fBox(pr, &pbox) == NULLREGION && pbox.left == 0 && pbox.right == 0),
                      "CreatePolygonRgn must yield NULL or NULLREGION when pixman_region32_init_rects fails");
                if (pr && fDelO) fDelO(pr);
            }

            HFONT fn = fFont ? fFont(16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Segoe UI") : NULL;
            if (fn) {
                HGDIOBJ oldf = fSel ? fSel(dc, fn) : NULL;
                TEXTMETRICW tm;
                memset(&tm, 0, sizeof tm);
                if (fTM) (void)fTM(dc, &tm);
                if (fETO) (void)fETO(dc, 0, 0, 0, NULL, L"Test", 4, NULL);
                if (fSel && oldf) fSel(dc, oldf);
                if (fDelO) fDelO(fn);
            }
            if (oldb && fSel) fSel(dc, oldb);
            if (bmp && fDelO) fDelO(bmp);
            if (fDelDC) fDelDC(dc);
        }
    }

    /* 5. libpng: PNG-encoded icon resource fails cleanly */
    if (usr) {
        typedef HICON (WINAPI *pCreateIconFromResourceEx)(PBYTE, DWORD, BOOL, DWORD, int, int, UINT);
        pCreateIconFromResourceEx fIcon = (pCreateIconFromResourceEx)(void *)GetProcAddress(usr, "CreateIconFromResourceEx");
        if (fIcon) {
            static const BYTE fake_png[32] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R' };
            HICON ic = fIcon((PBYTE)fake_png, sizeof fake_png, TRUE, 0x00030000, 16, 16, 0);
            CHECK(ic == NULL, "CreateIconFromResourceEx with unavailable libpng must fail");
        }
    }

    if (g_fail == 0) puts("STARTUP_OOM_1440 INJECT OK");
}

static void run_recover(void)
{
    /* TITANIA_TEST_HOSTLIB_FAIL_ONCE=libz: first Compress fails gracefully, second succeeds! */
    try_mszip_roundtrip("transient failure first call payload", FALSE);
    try_mszip_roundtrip("transient failure second call payload recovered!", TRUE);
    if (g_fail == 0) puts("STARTUP_OOM_1440 RECOVER OK");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "st2_4";
    if (!strcmp(mode, "st2_4")) run_st2_4();
    else if (!strcmp(mode, "emfile")) run_emfile(argv[0]);
    else if (!strcmp(mode, "inject")) run_inject();
    else if (!strcmp(mode, "recover")) run_recover();
    else { fprintf(stderr, "unknown mode: %s\n", mode); return 2; }
    return g_fail ? 1 : 0;
}
