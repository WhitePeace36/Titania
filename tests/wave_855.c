/*
 * Wave 855 regression test: Windows 10.0.26100 Oracle Parity for Passes 23-24
 * (Web, XML, ESENT & Legacy Media/GFX):
 *  1. esent: JetCreateTableW/JetAddColumnW/JetCreateIndexW NULL/empty name -> JET_errInvalidName (-1002).
 *  2. httpapi: HttpInitialize({9,9}) -> ERROR_INVALID_DLL (0x482 = 1154).
 *  3. msxml/xmllite: ISAXXMLReader::parse & IXmlReader::Read tag mismatch -> WC_E_ELEMENTMATCH (0xC00CEE3B).
 *  4. wininet: InternetCanonicalizeUrlW/A ICU_ENCODE_PERCENT encodes % as %25;
 *     InternetTimeToSystemTimeW/A bad date -> FALSE + ERROR_INVALID_PARAMETER.
 *  5. urlmon: IInternetSecurityManager::MapUrlToZone("http://127.0.0.1/") -> URLZONE_INTERNET (3),
 *     while "http://localhost/" stays URLZONE_INTRANET (1).
 *  6. jsproxy: InternetInitializeAutoProxyDll(0, NULL, NULL, NULL, NULL) -> FALSE leaving GLE unchanged.
 *  7. msacm32: acmFormatSuggest with unknown wFormatTag + ACM_FORMATSUGGESTF_WFORMATTAG -> ACMERR_NOTPOSSIBLE (0x200).
 *  8. d2d1: CreateEffect with unknown CLSID -> HRESULT_FROM_WIN32(ERROR_NOT_FOUND) (0x80070490).
 *  9. d3d10: D3D10CreateBlob(64, NULL) -> D3DERR_INVALIDCALL (0x8876086C);
 *     D3D10CreateDevice/1 with wrong SDKVersion -> E_INVALIDARG.
 * 10. dmusic: IDirectMusicLoader::EnableCache defaults ON and returns S_FALSE when already in requested state;
 *     SetSearchDirectory on missing dir -> DMUS_E_LOADER_BADPATH (0x88781181);
 *     IDirectMusicSegment default GetLength -> 1.
 * 11. quartz: IMediaSeeking::IsFormatSupported on empty FilterGraph -> E_NOTIMPL (0x80004001), GetTimeFormat still S_OK.
 * 12. avifil32: AVIFileInfoW/AVIStreamInfoW with too-small lSize -> AVIERR_BUFFERTOOSMALL (0x80044074);
 *     AVIStreamRead with OOB lStart -> AVIERR_FILEREAD (0x8004406D).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [wave_855:%d]: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); g_fails++; } \
} while (0)

#define M(obj, idx, ret, args) ((ret (WINAPI *)args)(*(void ***)obj)[idx])

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}

static void rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        M(p, 2, ULONG, (void *))(p);
    }
}

/* 1. ESENT */
static void test_esent(void)
{
    typedef LONG (WINAPI *fn_CreateInst)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *fn_Init)(ULONG_PTR *);
    typedef LONG (WINAPI *fn_Term)(ULONG_PTR);
    typedef LONG (WINAPI *fn_BeginSes)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *fn_EndSes)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_CreateDb)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_CloseDb)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *fn_CreateTbl)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_CloseTbl)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *fn_AddCol)(ULONG_PTR, ULONG_PTR, const WCHAR *, const void *, const void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_CreateIdx)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);

    fn_CreateInst pCI  = (fn_CreateInst)gpa("esent.dll", "JetCreateInstanceW");
    fn_Init       pIn  = (fn_Init)gpa("esent.dll", "JetInit");
    fn_Term       pTm  = (fn_Term)gpa("esent.dll", "JetTerm");
    fn_BeginSes   pBS  = (fn_BeginSes)gpa("esent.dll", "JetBeginSessionW");
    fn_EndSes     pES  = (fn_EndSes)gpa("esent.dll", "JetEndSession");
    fn_CreateDb   pCD  = (fn_CreateDb)gpa("esent.dll", "JetCreateDatabaseW");
    fn_CloseDb    pXD  = (fn_CloseDb)gpa("esent.dll", "JetCloseDatabase");
    fn_CreateTbl  pCT  = (fn_CreateTbl)gpa("esent.dll", "JetCreateTableW");
    fn_CloseTbl   pXT  = (fn_CloseTbl)gpa("esent.dll", "JetCloseTable");
    fn_AddCol     pAC  = (fn_AddCol)gpa("esent.dll", "JetAddColumnW");
    fn_CreateIdx  pCX  = (fn_CreateIdx)gpa("esent.dll", "JetCreateIndexW");
    CHECK(pCI && pIn && pTm && pBS && pES && pCD && pXD && pCT && pXT && pAC && pCX, "esent exports");
    if (!pCI || !pIn || !pTm || !pBS || !pES || !pCD || !pXD || !pCT || !pXT || !pAC || !pCX) return;

    WCHAR tmp[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dbpath, MAX_PATH, L"%ls\\w855_ese_%lu.edb", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);

    ULONG_PTR inst = 0, ses = 0, tbl = 0, bad_tbl = 0;
    ULONG dbid = 0;
    CHECK(pCI(&inst, L"w855_inst") == 0, "JetCreateInstanceW");
    CHECK(pIn(&inst) == 0, "JetInit");
    CHECK(pBS(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");
    CHECK(pCD(ses, dbpath, NULL, &dbid, 0x200) == 0, "JetCreateDatabaseW");

    CHECK(pCT(ses, dbid, NULL, 1, 100, &bad_tbl) == -1002, "JetCreateTableW NULL -> JET_errInvalidName");
    CHECK(pCT(ses, dbid, L"", 1, 100, &bad_tbl) == -1002, "JetCreateTableW empty -> JET_errInvalidName");
    CHECK(pCT(ses, dbid, L"t1", 1, 100, &tbl) == 0, "JetCreateTableW valid");

    struct { ULONG cbStruct; ULONG columnid; ULONG coltyp; WORD wCountry; WORD langid; WORD cp; WORD wCollate; ULONG cbMax; ULONG grbit; } cdef;
    memset(&cdef, 0, sizeof(cdef));
    cdef.cbStruct = sizeof(cdef);
    cdef.coltyp = 4; /* JET_coltypLong */
    ULONG colid = 0;
    CHECK(pAC(ses, tbl, NULL, &cdef, NULL, 0, &colid) == -1002, "JetAddColumnW NULL -> JET_errInvalidName");
    CHECK(pAC(ses, tbl, L"", &cdef, NULL, 0, &colid) == -1002, "JetAddColumnW empty -> JET_errInvalidName");
    CHECK(pCX(ses, tbl, NULL, 0, L"+id\0", 8, 80) == -1002, "JetCreateIndexW NULL -> JET_errInvalidName");
    CHECK(pCX(ses, tbl, L"", 0, L"+id\0", 8, 80) == -1002, "JetCreateIndexW empty -> JET_errInvalidName");

    pXT(ses, tbl);
    pXD(ses, dbid, 0);
    pES(ses, 0);
    pTm(inst);
    DeleteFileW(dbpath);
}

/* 2. HTTPAPI */
static void test_httpapi(void)
{
    typedef struct { USHORT maj, min; } VER;
    typedef ULONG (WINAPI *fn_HttpInit)(VER, ULONG, void *);
    fn_HttpInit pInit = (fn_HttpInit)gpa("httpapi.dll", "HttpInitialize");
    CHECK(pInit != NULL, "HttpInitialize export");
    if (!pInit) return;
    VER vbad = { 9, 9 };
    CHECK(pInit(vbad, 1, NULL) == 0x482u, "HttpInitialize({9,9}) -> 0x482 (ERROR_INVALID_DLL)");
}

/* 3. XMLLite + MSXML SAX */
static const GUID k_iid_ixmlreader = {0x7279fc81,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};
static const GUID k_clsid_sax60    = {0x88d96a0c,0xf192,0x11d4,{0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5}};
static const GUID k_iid_saxrdr     = {0xa4f96ed0,0xf829,0x476e,{0x81,0xc0,0xcd,0xc7,0xbd,0x2a,0x08,0x02}};
static const GUID k_iid_saxch      = {0x1545cdfa,0x9e4e,0x4497,{0xa8,0xa4,0x2b,0xf7,0xd0,0x11,0x2c,0x44}};
static const GUID k_iid_unknown    = {0x00000000,0x0000,0x0000,{0xC0,0,0,0,0,0,0,0x46}};

typedef struct W855_CH W855_CH;
typedef struct {
    HRESULT (WINAPI *QI)(W855_CH *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(W855_CH *);
    ULONG   (WINAPI *Release)(W855_CH *);
    HRESULT (WINAPI *putLoc)(W855_CH *, void *);
    HRESULT (WINAPI *sdoc)(W855_CH *);
    HRESULT (WINAPI *edoc)(W855_CH *);
    HRESULT (WINAPI *spfx)(W855_CH *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *epfx)(W855_CH *, const WCHAR *, int);
    HRESULT (WINAPI *sel)(W855_CH *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int, void *);
    HRESULT (WINAPI *eel)(W855_CH *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *chars)(W855_CH *, const WCHAR *, int);
    HRESULT (WINAPI *ws)(W855_CH *, const WCHAR *, int);
    HRESULT (WINAPI *pi)(W855_CH *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *skip)(W855_CH *, const WCHAR *, int);
} W855_CH_VTBL;
struct W855_CH { const W855_CH_VTBL *v; };
static HRESULT WINAPI ch_qi(W855_CH *s, const GUID *riid, void **ppv) {
    if (memcmp(riid, &k_iid_unknown, 16) == 0 || memcmp(riid, &k_iid_saxch, 16) == 0) { *ppv = s; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG   WINAPI ch_ar(W855_CH *s) { (void)s; return 1; }
static HRESULT WINAPI ch_ok1(W855_CH *s) { (void)s; return S_OK; }
static HRESULT WINAPI ch_loc(W855_CH *s, void *l) { (void)s;(void)l; return S_OK; }
static HRESULT WINAPI ch_s2(W855_CH *s, const WCHAR *a, int b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI ch_s4(W855_CH *s, const WCHAR *a, int b, const WCHAR *c, int d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI ch_eel(W855_CH *s, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI ch_sel(W855_CH *s, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f, void *g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return S_OK; }
static const W855_CH_VTBL g_ch_vtbl = { ch_qi, ch_ar, ch_ar, ch_loc, ch_ok1, ch_ok1, ch_s4, ch_s2, ch_sel, ch_eel, ch_s2, ch_s2, ch_s4, ch_s2 };

static void test_xml(void)
{
    typedef HRESULT (WINAPI *fn_CreateXmlReader)(const GUID *, void **, void *);
    typedef void *  (WINAPI *fn_SHCreateMemStream)(const BYTE *, UINT);
    fn_CreateXmlReader pCR = (fn_CreateXmlReader)gpa("xmllite.dll", "CreateXmlReader");
    fn_SHCreateMemStream pMS = (fn_SHCreateMemStream)gpa("shlwapi.dll", "SHCreateMemStream");
    CHECK(pCR && pMS, "xmllite/shlwapi exports");
    if (pCR && pMS) {
        void *rdr = NULL;
        CHECK(pCR(&k_iid_ixmlreader, &rdr, NULL) == S_OK && rdr, "CreateXmlReader");
        if (rdr) {
            static const char bad[] = "<a></b>";
            void *stm = pMS((const BYTE *)bad, (UINT)(sizeof(bad) - 1));
            UINT nt = 0;
            HRESULT hr = M(rdr, 3, HRESULT, (void *, void *))(rdr, stm);
            for (int i = 0; i < 8 && hr == S_OK; i++)
                hr = M(rdr, 6, HRESULT, (void *, UINT *))(rdr, &nt);
            CHECK(hr == (HRESULT)0xC00CEE3Bu, "xmllite mismatched tag -> WC_E_ELEMENTMATCH");
            rel(&stm);
            rel(&rdr);
        }
    }

    void *sax = NULL;
    CHECK(CoCreateInstance(&k_clsid_sax60, NULL, CLSCTX_INPROC_SERVER, &k_iid_saxrdr, &sax) == S_OK && sax, "CoCreate SAXXMLReader60");
    if (sax) {
        W855_CH ch = { &g_ch_vtbl };
        CHECK(M(sax, 10, HRESULT, (void *, void *))(sax, &ch) == S_OK, "putContentHandler");
        VARIANT v; VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(L"<s><c></s>");
        HRESULT hr = M(sax, 19, HRESULT, (void *, VARIANT))(sax, v);
        CHECK(hr == (HRESULT)0xC00CEE3Bu, "SAXXMLReader mismatched tag -> WC_E_ELEMENTMATCH");
        VariantClear(&v);
        /* Also test without content handler (xmlReadMemory path) */
        CHECK(M(sax, 10, HRESULT, (void *, void *))(sax, NULL) == S_OK, "putContentHandler NULL");
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(L"<s><c></s>");
        hr = M(sax, 19, HRESULT, (void *, VARIANT))(sax, v);
        CHECK(hr == (HRESULT)0xC00CEE3Bu, "SAXXMLReader (no handler) mismatched tag -> WC_E_ELEMENTMATCH");
        VariantClear(&v);
        rel(&sax);
    }
}

/* 4-6. WinINet, UrlMon, JSProxy */
static const GUID k_clsid_secmgr = {0x7b8a2d94,0x0ac9,0x11d1,{0x89,0x6c,0x00,0xc0,0x4f,0xb6,0xbf,0xc4}};
static const GUID k_iid_secmgr   = {0x79eac9ee,0xbaf9,0x11ce,{0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b}};

static void test_web(void)
{
    typedef BOOL (WINAPI *fn_CanonW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_CanonA)(LPCSTR, LPSTR, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_TToW)(LPCWSTR, SYSTEMTIME *, DWORD);
    typedef BOOL (WINAPI *fn_TToA)(LPCSTR, SYSTEMTIME *, DWORD);
    fn_CanonW pCW = (fn_CanonW)gpa("wininet.dll", "InternetCanonicalizeUrlW");
    fn_CanonA pCA = (fn_CanonA)gpa("wininet.dll", "InternetCanonicalizeUrlA");
    fn_TToW   pTW = (fn_TToW)gpa("wininet.dll", "InternetTimeToSystemTimeW");
    fn_TToA   pTA = (fn_TToA)gpa("wininet.dll", "InternetTimeToSystemTimeA");
    CHECK(pCW && pCA && pTW && pTA, "wininet exports");
    if (pCW && pCA && pTW && pTA) {
        WCHAR outw[128] = {0}; DWORD len = 128;
        CHECK(pCW(L"http://example.com/a b%20c", outw, &len, 0x1000u) &&
              wcscmp(outw, L"http://example.com/a%20b%2520c") == 0, "CanonW ICU_ENCODE_PERCENT");
        char outa[128] = {0}; len = 128;
        CHECK(pCA("http://example.com/a b%20c", outa, &len, 0x1000u) &&
              strcmp(outa, "http://example.com/a%20b%2520c") == 0, "CanonA ICU_ENCODE_PERCENT");

        SYSTEMTIME st = {0};
        SetLastError(0x1234);
        CHECK(!pTW(L"not-a-date", &st, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetTimeToSystemTimeW bad date");
        SetLastError(0x1234);
        CHECK(!pTA("not-a-date", &st, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetTimeToSystemTimeA bad date");
        CHECK(pTW(L"Fri, 07 Jan 2005 12:06:35 GMT", &st, 0) && st.wYear == 2005 && st.wDay == 7, "InternetTimeToSystemTimeW valid");
    }

    void *sm = NULL;
    CHECK(CoCreateInstance(&k_clsid_secmgr, NULL, CLSCTX_INPROC_SERVER, &k_iid_secmgr, &sm) == S_OK && sm, "CoCreate SecurityManager");
    if (sm) {
        DWORD z = 99;
        CHECK(M(sm, 5, HRESULT, (void *, LPCWSTR, DWORD *, DWORD))(sm, L"http://127.0.0.1/", &z, 0) == S_OK && z == 3, "127.0.0.1 -> URLZONE_INTERNET");
        z = 99;
        CHECK(M(sm, 5, HRESULT, (void *, LPCWSTR, DWORD *, DWORD))(sm, L"http://localhost/", &z, 0) == S_OK && z == 1, "localhost -> URLZONE_INTRANET");
        z = 99;
        CHECK(M(sm, 5, HRESULT, (void *, LPCWSTR, DWORD *, DWORD))(sm, L"http://[::1]/", &z, 0) == S_OK && z == 3, "[::1] -> URLZONE_INTERNET");
        rel(&sm);
    }

    typedef BOOL (WINAPI *fn_PacInit)(DWORD, char *, char *, void *, void *);
    fn_PacInit pPI = (fn_PacInit)gpa("jsproxy.dll", "InternetInitializeAutoProxyDll");
    CHECK(pPI != NULL, "jsproxy export");
    if (pPI) {
        SetLastError(0x5A5A);
        BOOL ok = pPI(0, NULL, NULL, NULL, NULL);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == 0x5A5A, "jsproxy NULL init leaves GLE unchanged");
    }
}

/* 7. MSACM */
static void test_msacm(void)
{
    typedef UINT (WINAPI *fn_Suggest)(HANDLE, void *, void *, DWORD, DWORD);
    fn_Suggest pSug = (fn_Suggest)gpa("msacm32.dll", "acmFormatSuggest");
    CHECK(pSug != NULL, "acmFormatSuggest export");
    if (!pSug) return;
#pragma pack(push, 1)
    struct { WORD tag, ch; DWORD rate, avg; WORD align, bits, cb; BYTE extra[64]; } src, dst;
#pragma pack(pop)
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst));
    src.tag = 1; src.ch = 1; src.rate = 8000; src.bits = 16; src.align = 2; src.avg = 16000;
    dst.tag = 0xBEEFu;
    CHECK(pSug(NULL, &src, &dst, sizeof(dst), 0x00010000u) == 0x200u, "acmFormatSuggest unknown tag -> ACMERR_NOTPOSSIBLE");
}

/* 8. D2D1 Effect bogus CLSID */
static const GUID k_iid_d2dfac1  = {0xbb12d362,0xdaee,0x4b9a,{0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f}};
static const GUID k_iid_d2ddc    = {0xe8f7fe7a,0x191c,0x466d,{0xad,0x95,0x97,0x56,0x78,0xbd,0xa9,0x98}};
static const GUID k_clsid_wicfac = {0xcacaf262,0x9370,0x4615,{0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a}};
static const GUID k_iid_wicfac   = {0xec5ec8a9,0xc395,0x4314,{0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70}};
static const GUID k_wic_pbgra32  = {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x10}};
static const GUID k_guid_bogus   = {0xDEAD2424,0x2424,0x4242,{0x81,0x24,0x01,0x02,0x03,0x04,0x05,0x06}};

static void test_d2d1_effect(void)
{
    typedef HRESULT (WINAPI *fn_D2D1Create)(UINT, const GUID *, const void *, void **);
    fn_D2D1Create pD2D1 = (fn_D2D1Create)gpa("d2d1.dll", "D2D1CreateFactory");
    CHECK(pD2D1 != NULL, "d2d1 export");
    if (!pD2D1) return;

    struct { UINT32 type; struct { UINT32 fmt; UINT32 alpha; } pf; float dx, dy; UINT32 usage, minfl; } rtp = { 0, { 0, 0 }, 96.0f, 96.0f, 0, 0 };
    void *fac = NULL, *wic = NULL, *bmp = NULL, *rt = NULL, *dc = NULL;
    if (SUCCEEDED(pD2D1(0, &k_iid_d2dfac1, NULL, &fac)) && fac &&
        SUCCEEDED(CoCreateInstance(&k_clsid_wicfac, NULL, CLSCTX_INPROC_SERVER, &k_iid_wicfac, &wic)) && wic &&
        SUCCEEDED(M(wic, 17, HRESULT, (void *, UINT, UINT, const GUID *, UINT, void **))(wic, 16, 16, &k_wic_pbgra32, 2 /* WICBitmapCacheOnLoad */, &bmp)) && bmp) {
        HRESULT hrt = M(fac, 13, HRESULT, (void *, void *, const void *, void **))(fac, bmp, &rtp, &rt);
        if (SUCCEEDED(hrt) && rt && SUCCEEDED(M(rt, 0, HRESULT, (void *, const GUID *, void **))(rt, &k_iid_d2ddc, &dc)) && dc) {
            void *bad = (void *)(uintptr_t)1;
            HRESULT hr = M(dc, 63, HRESULT, (void *, const GUID *, void **))(dc, &k_guid_bogus, &bad);
            CHECK(hr == (HRESULT)0x80070490u && bad == NULL, "CreateEffect bogus CLSID -> 0x80070490");
        } else if (LoadLibraryA("d3d11.dll") != NULL) {
            CHECK(0, "D2D1 WIC DeviceContext setup failed despite d3d11.dll present");
        }
    } else {
        CHECK(0, "D2D1/WIC factory setup failed");
    }
    rel(&dc); rel(&rt); rel(&bmp); rel(&wic); rel(&fac);
}

/* 9. D3D10 */
static void test_d3d10(void)
{
    typedef HRESULT (WINAPI *fn_Blob)(SIZE_T, void **);
    typedef HRESULT (WINAPI *fn_Dev)(void *, UINT, HMODULE, UINT, UINT, void **);
    typedef HRESULT (WINAPI *fn_Dev1)(void *, UINT, HMODULE, UINT, UINT, UINT, void **);
    fn_Blob pBlob = (fn_Blob)gpa("d3d10.dll", "D3D10CreateBlob");
    fn_Dev  pDev  = (fn_Dev)gpa("d3d10.dll", "D3D10CreateDevice");
    fn_Dev1 pDev1 = (fn_Dev1)gpa("d3d10_1.dll", "D3D10CreateDevice1");
    CHECK(pBlob && pDev && pDev1, "d3d10 exports");
    if (pBlob) CHECK(pBlob(64, NULL) == (HRESULT)0x8876086Cu, "D3D10CreateBlob(NULL) -> D3DERR_INVALIDCALL");
    if (pDev) {
        void *d = (void *)(uintptr_t)1;
        CHECK(pDev(NULL, 5, NULL, 0, 999, &d) == E_INVALIDARG && d == NULL, "D3D10CreateDevice bad SDK -> E_INVALIDARG");
    }
    if (pDev1) {
        void *d1 = (void *)(uintptr_t)1;
        CHECK(pDev1(NULL, 5, NULL, 0, 0xa100, 29, &d1) == E_INVALIDARG && d1 == NULL, "D3D10CreateDevice1 wrong SDK -> E_INVALIDARG");
    }
}

/* 10. DirectMusic */
static const GUID k_clsid_dmloader  = {0xd2ac2892,0xb39b,0x11d1,{0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID k_iid_idmloader   = {0x2ffaaca2,0x5dca,0x11d2,{0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6}};
static const GUID k_clsid_dmsegment = {0xd2ac2882,0xb39b,0x11d1,{0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID k_iid_idmsegment  = {0xf96029a2,0x4282,0x11d2,{0x87,0x17,0x00,0x60,0x08,0x93,0xb1,0xbd}};
static const GUID k_guid_dm_all     = {0xd2ac2893,0xb39b,0x11d1,{0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd}};

static void test_dmusic(void)
{
    void *ldr = NULL, *seg = NULL;
    CHECK(CoCreateInstance(&k_clsid_dmloader, NULL, CLSCTX_INPROC_SERVER, &k_iid_idmloader, &ldr) == S_OK && ldr, "CoCreate DM Loader");
    if (ldr) {
        WCHAR bad[] = L"Z:\\w855_nonexistent_dmusic_dir_xyz";
        CHECK(M(ldr, 5, HRESULT, (void *, const GUID *, WCHAR *, BOOL))(ldr, &k_guid_dm_all, bad, FALSE) == (HRESULT)0x88781181u,
              "Loader SetSearchDirectory missing -> DMUS_E_LOADER_BADPATH");
        CHECK(M(ldr, 10, HRESULT, (void *, const GUID *, BOOL))(ldr, &k_guid_dm_all, TRUE) == S_FALSE,
              "Loader EnableCache(TRUE) default ON -> S_FALSE");
        CHECK(M(ldr, 10, HRESULT, (void *, const GUID *, BOOL))(ldr, &k_guid_dm_all, FALSE) == S_OK,
              "Loader EnableCache(FALSE) -> S_OK");
        CHECK(M(ldr, 10, HRESULT, (void *, const GUID *, BOOL))(ldr, &k_guid_dm_all, FALSE) == S_FALSE,
              "Loader EnableCache(FALSE) again -> S_FALSE");
        CHECK(M(ldr, 10, HRESULT, (void *, const GUID *, BOOL))(ldr, &k_guid_dm_all, TRUE) == S_OK,
              "Loader EnableCache(TRUE) re-enable -> S_OK");
        rel(&ldr);
    }
#ifdef _WIN64
    /* Win11 26100 (sweep101 d4_dll:3 / dm_seg): dmime.dll is 32-bit WOW64-only */
    CHECK(CoCreateInstance(&k_clsid_dmsegment, NULL, CLSCTX_INPROC_SERVER, &k_iid_idmsegment, &seg) == REGDB_E_CLASSNOTREG && !seg,
          "DM Segment absent on x64");
#else
    CHECK(CoCreateInstance(&k_clsid_dmsegment, NULL, CLSCTX_INPROC_SERVER, &k_iid_idmsegment, &seg) == S_OK && seg, "CoCreate DM Segment");
    if (seg) {
        LONG len = -1;
        CHECK(M(seg, 3, HRESULT, (void *, LONG *))(seg, &len) == S_OK && len == 1, "Segment default length == 1");
        rel(&seg);
    }
#endif
}

/* 11. Quartz FilterGraph Seeking */
static const GUID k_clsid_fgraph    = {0xe436ebb3,0x524f,0x11ce,{0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID k_iid_mseeking    = {0x36b73880,0xc2c8,0x11cf,{0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60}};
static const GUID k_fmt_media_time  = {0x7b785574,0x8c82,0x11cf,{0xbc,0x0c,0x00,0xaa,0x00,0xac,0x74,0xf6}};

static void test_quartz(void)
{
    void *ms = NULL;
    CHECK(CoCreateInstance(&k_clsid_fgraph, NULL, CLSCTX_INPROC_SERVER, &k_iid_mseeking, &ms) == S_OK && ms, "CoCreate FilterGraph Seeking");
    if (ms) {
        CHECK(M(ms, 5, HRESULT, (void *, const GUID *))(ms, &k_fmt_media_time) == E_NOTIMPL, "Empty graph IsFormatSupported -> E_NOTIMPL");
        GUID tf = {0};
        CHECK(M(ms, 7, HRESULT, (void *, GUID *))(ms, &tf) == S_OK && memcmp(&tf, &k_fmt_media_time, sizeof(GUID)) == 0,
              "Empty graph GetTimeFormat -> TIME_FORMAT_MEDIA_TIME");
        rel(&ms);
    }
}

/* 12. AVIFIL32 */
typedef struct {
    DWORD dwMaxBytesPerSec, dwFlags, dwCaps, dwStreams;
    DWORD dwSuggestedBufferSize, dwWidth, dwHeight;
    DWORD dwScale, dwRate, dwLength, dwEditCount;
    WCHAR szFileType[64];
} W855_AVIFILEINFOW;

typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength;
    DWORD dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} W855_AVISTREAMINFOW;

static void test_avifil32(void)
{
    typedef void    (WINAPI *fn_Void)(void);
    typedef HRESULT (WINAPI *fn_OpenW)(void **, LPCWSTR, UINT, const GUID *);
    typedef ULONG   (WINAPI *fn_Rel)(void *);
    typedef HRESULT (WINAPI *fn_CreateStmW)(void *, void **, W855_AVISTREAMINFOW *);
    typedef HRESULT (WINAPI *fn_GetStm)(void *, void **, DWORD, LONG);
    typedef HRESULT (WINAPI *fn_FileInfoW)(void *, W855_AVIFILEINFOW *, LONG);
    typedef HRESULT (WINAPI *fn_StmInfoW)(void *, W855_AVISTREAMINFOW *, LONG);
    typedef HRESULT (WINAPI *fn_SetFmt)(void *, LONG, void *, LONG);
    typedef HRESULT (WINAPI *fn_Write)(void *, LONG, LONG, void *, LONG, DWORD, LONG *, LONG *);
    typedef HRESULT (WINAPI *fn_Read)(void *, LONG, LONG, void *, LONG, LONG *, LONG *);

    fn_Void      pInit = (fn_Void)gpa("avifil32.dll", "AVIFileInit");
    fn_Void      pExit = (fn_Void)gpa("avifil32.dll", "AVIFileExit");
    fn_OpenW     pOpen = (fn_OpenW)gpa("avifil32.dll", "AVIFileOpenW");
    fn_Rel       pFRel = (fn_Rel)gpa("avifil32.dll", "AVIFileRelease");
    fn_CreateStmW pCS  = (fn_CreateStmW)gpa("avifil32.dll", "AVIFileCreateStreamW");
    fn_GetStm    pGS   = (fn_GetStm)gpa("avifil32.dll", "AVIFileGetStream");
    fn_FileInfoW pFI   = (fn_FileInfoW)gpa("avifil32.dll", "AVIFileInfoW");
    fn_StmInfoW  pSI   = (fn_StmInfoW)gpa("avifil32.dll", "AVIStreamInfoW");
    fn_Rel       pSRel = (fn_Rel)gpa("avifil32.dll", "AVIStreamRelease");
    fn_SetFmt    pSF   = (fn_SetFmt)gpa("avifil32.dll", "AVIStreamSetFormat");
    fn_Write     pWr   = (fn_Write)gpa("avifil32.dll", "AVIStreamWrite");
    fn_Read      pRd   = (fn_Read)gpa("avifil32.dll", "AVIStreamRead");
    CHECK(pInit && pExit && pOpen && pFRel && pCS && pGS && pFI && pSI && pSRel && pSF && pWr && pRd, "avifil32 exports");
    if (!pInit || !pExit || !pOpen || !pFRel || !pCS || !pGS || !pFI || !pSI || !pSRel || !pSF || !pWr || !pRd) return;

    pInit();
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%ls\\w855_%lu.avi", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    DWORD fcc_vids = (DWORD)'v' | ((DWORD)'i' << 8) | ((DWORD)'d' << 16) | ((DWORD)'s' << 24);
    void *pf = NULL, *ps = NULL;
    CHECK(pOpen(&pf, path, 0x1001u, NULL) == S_OK && pf, "AVIFileOpenW create");
    if (pf) {
        W855_AVISTREAMINFOW si; memset(&si, 0, sizeof(si));
        si.fccType = fcc_vids; si.dwScale = 1; si.dwRate = 15; si.dwSuggestedBufferSize = 16;
        si.rcFrame.right = 4; si.rcFrame.bottom = 4;
        CHECK(pCS(pf, &ps, &si) == S_OK && ps, "AVIFileCreateStreamW");
        if (ps) {
            BITMAPINFOHEADER bih; memset(&bih, 0, sizeof(bih));
            bih.biSize = sizeof(bih); bih.biWidth = 4; bih.biHeight = 4; bih.biPlanes = 1; bih.biBitCount = 24; bih.biSizeImage = 48;
            BYTE frame[48] = {0};
            LONG sw = 0, bw = 0;
            CHECK(pSF(ps, 0, &bih, sizeof(bih)) == S_OK, "AVIStreamSetFormat");
            CHECK(pWr(ps, 0, 1, frame, sizeof(frame), 0x10, &sw, &bw) == S_OK, "AVIStreamWrite");
            pSRel(ps); ps = NULL;
        }
        pFRel(pf); pf = NULL;
    }

    CHECK(pOpen(&pf, path, 0, NULL) == S_OK && pf, "AVIFileOpenW read");
    if (pf) {
        W855_AVIFILEINFOW fi; memset(&fi, 0, sizeof(fi));
        CHECK(pFI(pf, &fi, 4) == (HRESULT)0x80044074u, "AVIFileInfoW bad size -> AVIERR_BUFFERTOOSMALL");
        CHECK(pFI(pf, &fi, sizeof(fi)) == S_OK, "AVIFileInfoW exact size");
        CHECK(pGS(pf, &ps, fcc_vids, 0) == S_OK && ps, "AVIFileGetStream");
        if (ps) {
            W855_AVISTREAMINFOW si; memset(&si, 0, sizeof(si));
            CHECK(pSI(ps, &si, 4) == (HRESULT)0x80044074u, "AVIStreamInfoW bad size -> AVIERR_BUFFERTOOSMALL");
            BYTE rbuf[48]; LONG br = 0, sr = 0;
            CHECK(pRd(ps, 99, 1, rbuf, sizeof(rbuf), &br, &sr) == (HRESULT)0x8004406Du, "AVIStreamRead OOB -> AVIERR_FILEREAD");
            pSRel(ps);
        }
        pFRel(pf);
    }
    DeleteFileW(path);
    pExit();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_esent();
    test_httpapi();
    test_xml();
    test_web();
    test_msacm();
    test_d2d1_effect();
    test_d3d10();
    test_dmusic();
    test_quartz();
    test_avifil32();
    CoUninitialize();

    if (g_fails) {
        printf("WAVE_855 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_855 OK\n");
    return 0;
}
