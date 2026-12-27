/*
 * Regression test for Sweep 126 W3 + Push-158-unlocked siblings:
 *   1. S126-OPEN-6 (src/p2_web_script_classes.cpp):
 *      IActiveScript::AddNamedItem(L"", SCRIPTITEM_ISVISIBLE) returns S_OK on both
 *      JScript & VBScript matching Win11 26100 (while NULL/unreadable -> E_INVALIDARG
 *      and post-Close -> E_UNEXPECTED).
 *   2. S126-OPEN-9 (src/user32_display.cpp):
 *      GetSystemMetricsForDpi(idx, 0) and negative signed DPI return 0 and set
 *      LastError = ERROR_INVALID_PARAMETER (87) matching Win11 26100.
 *   3. SIB-O-N2-REGRESSION & SIB-UNCAP-OOM (src/p2_web_script_classes.cpp):
 *      script_str_room & XMLParserObj::PushData geometric O(1)-amortized growth
 *      (no O(N^2) exact reserve) + checked overflow / OOM safety.
 *   4. SIB-UNCAP-OOM (src/msi_db.cpp):
 *      Database::table full est_total + per-row probe & probe_wstr/probe_astr
 *      capacity-reset/OOM-probed single-copy handling (large strings + bad ptrs).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal IActiveScriptSite ---- */
typedef struct {
    void **lpVtbl;
    int err_cnt;
} TestSite;

static const GUID kIID_IActiveScript = { 0xBB1A2AE1u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID kIID_IActiveScriptSite = { 0xDB01A1E3u, 0xA42Bu, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID kIID_IActiveScriptParse = { 0xC7EF7658u, 0xE1EEu, 0x480Eu, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID kIID_IActiveScriptParse = { 0xBB1A2AE2u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
static const GUID kCLSID_JScript = { 0xF414C260u, 0x6AC0u, 0x11CFu, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID kCLSID_VBScript = { 0xB54F3741u, 0x5B07u, 0x11CFu, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID kCLSID_XMLParser30 = { 0xF5078F31u, 0xC551u, 0x11D3u, { 0x89, 0xB9, 0x00, 0x00, 0xF8, 0x1F, 0xE2, 0x21 } };
static const GUID kIID_IXMLParser = { 0xD242361Eu, 0x51A0u, 0x11D2u, { 0x9C, 0xAF, 0x00, 0x60, 0xB0, 0xEC, 0x3D, 0x39 } };

static HRESULT STDMETHODCALLTYPE site_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IActiveScriptSite)) {
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE site_ar(void *self) { (void)self; return 1; }
static ULONG STDMETHODCALLTYPE site_rel(void *self) { (void)self; return 1; }
static HRESULT STDMETHODCALLTYPE site_lcid(void *self, LCID *p) { (void)self; if (p) *p = 0x0409u; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_item(void *self, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{ (void)self; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT STDMETHODCALLTYPE site_docver(void *self, BSTR *v) { (void)self; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE site_term(void *self, const VARIANT *r, const EXCEPINFO *e) { (void)self; (void)r; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_state(void *self, DWORD st) { (void)self; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_err(void *self, void *e) { (void)e; ((TestSite *)self)->err_cnt++; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_void(void *self) { (void)self; return S_OK; }

static void *g_site_vtbl[11] = {
    (void *)site_qi, (void *)site_ar, (void *)site_rel,
    (void *)site_lcid, (void *)site_item, (void *)site_docver,
    (void *)site_term, (void *)site_state, (void *)site_err,
    (void *)site_void, (void *)site_void
};

/* ---- 1. S126-OPEN-6: AddNamedItem(L"", ...) on JScript & VBScript ---- */
static void test_add_named_item_engine(const GUID *clsid, const char *label, BYTE *noacc)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_set_site)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_set_state)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_close)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_add_item)(void *, LPCOLESTR, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_init_new)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_parse)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
    void *eng = NULL, *prs = NULL;
    TestSite site = { g_site_vtbl, 0 };

    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, &eng);
    CHECK(hr == S_OK && eng != NULL, "%s CoCreateInstance hr=0x%08lx", label, (unsigned long)hr);
    if (!eng) return;

    void **ev = *(void ***)eng;
    hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, const GUID *, void **))ev[0])(eng, &kIID_IActiveScriptParse, &prs);
    CHECK(hr == S_OK && prs != NULL, "%s QI IActiveScriptParse hr=0x%08lx", label, (unsigned long)hr);
    if (prs) {
        void **pv = *(void ***)prs;
        /* Before SetScriptSite -> E_UNEXPECTED even for L"" */
        hr = ((fn_add_item)ev[8])(eng, L"", 2u /* SCRIPTITEM_ISVISIBLE */);
        CHECK(hr == E_UNEXPECTED, "%s AddNamedItem(L\"\" before site) hr=0x%08lx", label, (unsigned long)hr);

        CHECK(((fn_set_site)ev[3])(eng, &site) == S_OK, "%s SetScriptSite", label);
        CHECK(((fn_init_new)pv[3])(prs) == S_OK, "%s InitNew", label);
        CHECK(((fn_set_state)ev[5])(eng, 1u /* SCRIPTSTATE_STARTED */) == S_OK, "%s SetScriptState", label);

        /* S126-OPEN-6: AddNamedItem(L"", SCRIPTITEM_ISVISIBLE) -> S_OK on Win11 26100 */
        hr = ((fn_add_item)ev[8])(eng, L"", 2u /* SCRIPTITEM_ISVISIBLE */);
        CHECK(hr == S_OK, "%s AddNamedItem(L\"\", ISVISIBLE) hr=0x%08lx (expected S_OK)", label, (unsigned long)hr);

        /* Also with GLOBALMEMBERS: must return S_OK and not corrupt script evaluation */
        hr = ((fn_add_item)ev[8])(eng, L"", 2u | 8u /* ISVISIBLE | GLOBALMEMBERS */);
        CHECK(hr == S_OK, "%s AddNamedItem(L\"\", GLOBALMEMBERS) hr=0x%08lx", label, (unsigned long)hr);

        /* NULL / unreadable pointer still returns E_INVALIDARG */
        hr = ((fn_add_item)ev[8])(eng, NULL, 2u);
        CHECK(hr == E_INVALIDARG, "%s AddNamedItem(NULL) hr=0x%08lx", label, (unsigned long)hr);
        hr = ((fn_add_item)ev[8])(eng, (LPCOLESTR)noacc, 2u);
        CHECK(hr == E_INVALIDARG, "%s AddNamedItem(noacc) hr=0x%08lx", label, (unsigned long)hr);

        /* Expression evaluation still works cleanly after empty named item */
        VARIANT res; VariantInit(&res);
        EXCEPINFO ei; memset(&ei, 0, sizeof ei);
        hr = ((fn_parse)pv[5])(prs, L"2 + 3 * 4", NULL, NULL, NULL, 0, 0, 0x20u /* ISEXPRESSION */, &res, &ei);
        int val = (res.vt == VT_I4) ? res.lVal : (res.vt == VT_I2) ? res.iVal : -1;
        CHECK(hr == S_OK && val == 14, "%s eval after empty AddNamedItem hr=0x%08lx vt=%u val=%d",
              label, (unsigned long)hr, (unsigned)res.vt, val);
        VariantClear(&res);

        /* Post-Close: keep Titania's safe E_UNEXPECTED for both L"" and L"x" */
        CHECK(((fn_close)ev[7])(eng) == S_OK, "%s Close", label);
        hr = ((fn_add_item)ev[8])(eng, L"", 2u);
        CHECK(hr == E_UNEXPECTED, "%s AddNamedItem(L\"\" after Close) hr=0x%08lx", label, (unsigned long)hr);
        hr = ((fn_add_item)ev[8])(eng, L"x", 2u);
        CHECK(hr == E_UNEXPECTED, "%s AddNamedItem(L\"x\" after Close) hr=0x%08lx", label, (unsigned long)hr);

        ((ULONG (STDMETHODCALLTYPE *)(void *))pv[2])(prs);
    }
    ((ULONG (STDMETHODCALLTYPE *)(void *))ev[2])(eng);
}

/* ---- 2. S126-OPEN-9: GetSystemMetricsForDpi(idx, 0) & negative DPI -> GLE=87 ---- */
static void test_get_system_metrics_for_dpi(void)
{
    typedef int (WINAPI *fn_gsmd)(int, UINT);
    HMODULE hu32 = GetModuleHandleW(L"user32.dll");
    if (!hu32) hu32 = LoadLibraryW(L"user32.dll");
    fn_gsmd gsmd = hu32 ? (fn_gsmd)GetProcAddress(hu32, "GetSystemMetricsForDpi") : NULL;
    CHECK(gsmd != NULL, "GetSystemMetricsForDpi export present");
    if (!gsmd) return;

    int v96 = gsmd(SM_CXVSCROLL, 96);
    int v192 = gsmd(SM_CXVSCROLL, 192);
    CHECK(v96 > 0 && v192 > v96, "valid DPI scaling v96=%d v192=%d", v96, v192);

    /* DPI == 0 on scaled metric: returns 0 and sets ERROR_INVALID_PARAMETER (87) */
    SetLastError(0x13572468u);
    int r0 = gsmd(SM_CXVSCROLL, 0);
    DWORD e0 = GetLastError();
    CHECK(r0 == 0 && e0 == ERROR_INVALID_PARAMETER,
          "GetSystemMetricsForDpi(SM_CXVSCROLL, 0) r=%d gle=%lu (expected 0/87)", r0, (unsigned long)e0);

    /* DPI == 0 on non-DPI-scaled metric (SM_CXSCREEN): also 0 and GLE=87 */
    SetLastError(0x13572468u);
    int rs0 = gsmd(SM_CXSCREEN, 0);
    DWORD es0 = GetLastError();
    CHECK(rs0 == 0 && es0 == ERROR_INVALID_PARAMETER,
          "GetSystemMetricsForDpi(SM_CXSCREEN, 0) r=%d gle=%lu (expected 0/87)", rs0, (unsigned long)es0);

    /* Negative signed DPI: also 0 and GLE=87 */
    SetLastError(0x13572468u);
    int rneg = gsmd(SM_CXVSCROLL, (UINT)-96);
    DWORD eneg = GetLastError();
    CHECK(rneg == 0 && eneg == ERROR_INVALID_PARAMETER,
          "GetSystemMetricsForDpi(SM_CXVSCROLL, -96) r=%d gle=%lu (expected 0/87)", rneg, (unsigned long)eneg);

    SetLastError(0x13572468u);
    int rmin = gsmd(SM_CXVSCROLL, 0x80000000u);
    DWORD emin = GetLastError();
    CHECK(rmin == 0 && emin == ERROR_INVALID_PARAMETER,
          "GetSystemMetricsForDpi(SM_CXVSCROLL, 0x80000000) r=%d gle=%lu (expected 0/87)", rmin, (unsigned long)emin);
}

/* ---- 3. SIB-O-N2-REGRESSION & SIB-UNCAP-OOM: script_str_room + XMLParser::PushData ---- */
static void test_script_str_room_and_xml_push(BYTE *noacc)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_set_site)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_set_state)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_close)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_init_new)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_parse)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);

    /* (a) VBScript Replace(String(120000, "a"), "a", "bb") exercises script_str_room
     *     on 120,000 incremental appends past 65,536 chars -> O(N^2) stalls >1s on golden,
     *     O(N) geometric growth finishes in <50ms. */
    void *eng = NULL, *prs = NULL;
    TestSite site = { g_site_vtbl, 0 };
    HRESULT hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, &eng);
    CHECK(hr == S_OK && eng != NULL, "VBS CoCreateInstance for str_room");
    if (eng) {
        void **ev = *(void ***)eng;
        hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, const GUID *, void **))ev[0])(eng, &kIID_IActiveScriptParse, &prs);
        if (hr == S_OK && prs) {
            void **pv = *(void ***)prs;
            ((fn_set_site)ev[3])(eng, &site);
            ((fn_init_new)pv[3])(prs);
            ((fn_set_state)ev[5])(eng, 1u);

            VARIANT res; VariantInit(&res);
            EXCEPINFO ei; memset(&ei, 0, sizeof ei);
            ULONGLONG t0 = GetTickCount64();
            hr = ((fn_parse)pv[5])(prs, L"Len(Replace(String(180000, \"a\"), \"a\", \"bb\"))",
                                   NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei);
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 360000,
                  "VBS Replace(180k) hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, (unsigned)res.vt, (long)res.lVal);
            CHECK(dt < 500, "VBS Replace(180k) O(N^2) regression: took %llu ms (expected <500ms)", (unsigned long long)dt);
            VariantClear(&res);

            ((fn_close)ev[7])(eng);
            ((ULONG (STDMETHODCALLTYPE *)(void *))pv[2])(prs);
        }
        ((ULONG (STDMETHODCALLTYPE *)(void *))ev[2])(eng);
    }

    /* (b) IXMLParser::PushData:
     *     vtable layout (IUnknown 0..2, IXMLNodeSource 3..13, IXMLParser 14..30):
     *     14 SetURL, 15 Load, 16 SetInput, 17 PushData, ..., 27 Reset */
    void *xp = NULL;
    hr = CoCreateInstance(&kCLSID_XMLParser30, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLParser, &xp);
    CHECK(hr == S_OK && xp != NULL, "CoCreateInstance(XMLParser30) hr=0x%08lx", (unsigned long)hr);
    if (xp) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_push)(void *, const char *, ULONG, BOOL);
        typedef HRESULT (STDMETHODCALLTYPE *fn_reset)(void *);
        void **xv = *(void ***)xp;
        fn_push push = (fn_push)xv[17];
        fn_reset reset = (fn_reset)xv[27];

        char blk[1024];
        memset(blk, 'x', sizeof blk);

        /* Invalid / OOM edge cases */
        CHECK(push(xp, NULL, 10, FALSE) == E_INVALIDARG, "PushData(NULL, 10)");
        CHECK(push(xp, (const char *)noacc, 16, FALSE) == E_INVALIDARG, "PushData(noacc, 16)");
        HRESULT hbig = push(xp, blk, 0xFFFFFFFFu, FALSE);
        if (sizeof(void *) == 4)
            CHECK(hbig == E_OUTOFMEMORY, "PushData(0xFFFFFFFF i386) hr=0x%08lx", (unsigned long)hbig);
        else
            CHECK(hbig == E_OUTOFMEMORY || hbig == E_INVALIDARG, "PushData(0xFFFFFFFF x64) hr=0x%08lx", (unsigned long)hbig);

        /* 16000 x 1 KiB (~16 MiB): O(N^2) exact reserve copies ~128 GiB; geometric 2x takes <30ms */
        ULONGLONG t0 = GetTickCount64();
        HRESULT phr = S_OK;
        for (int i = 0; i < 16000; i++) {
            phr = push(xp, blk, sizeof blk, FALSE);
            if (FAILED(phr)) break;
        }
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(phr == S_OK, "PushData 16000x1KiB hr=0x%08lx", (unsigned long)phr);
        CHECK(dt < 500, "XMLParser::PushData O(N^2) regression: 16000x1KiB took %llu ms (expected <500ms)",
              (unsigned long long)dt);
        CHECK(reset(xp) == S_OK, "XMLParser::Reset");
        ((ULONG (STDMETHODCALLTYPE *)(void *))xv[2])(xp);
    }

    /* (c) OOM-fallback path (SIB-UNCAP-OOM R1):
     *     Seed XMLParser::data_ to cap = 32 MiB, exhaust remaining VA leaving ~44 MiB free
     *     (strictly between need = 36 MiB and 2 * cap = 64 MiB), then PushData(4 MiB).
     *     With direct basic_string::reserve(36 MiB), libstdc++ overrides to 2*cap = 64 MiB
     *     and aborts via std::terminate(); script_try_grow swaps via a fresh string and succeeds. */
    {
        void *xp2 = NULL;
        hr = CoCreateInstance(&kCLSID_XMLParser30, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLParser, &xp2);
        CHECK(hr == S_OK && xp2 != NULL, "CoCreateInstance(XMLParser30 OOM fallback)");
        if (xp2) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_push)(void *, const char *, ULONG, BOOL);
            typedef HRESULT (STDMETHODCALLTYPE *fn_reset)(void *);
            void **xv = *(void ***)xp2;
            fn_push push = (fn_push)xv[17];
            fn_reset reset = (fn_reset)xv[27];

            const ULONG sz32 = 32u << 20;
            const ULONG sz4  = 4u << 20;
            char *buf32 = (char *)VirtualAlloc(NULL, sz32, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(buf32 != NULL, "VirtualAlloc 32 MiB seed");
            if (buf32) {
                memset(buf32, 'A', 4096);
                CHECK(push(xp2, buf32, sz32, FALSE) == S_OK, "PushData 32 MiB seed");

                /* Reserve a 48 MiB window to release right before PushData(4 MiB), then fill rest of VA */
                void *window = VirtualAlloc(NULL, 48u << 20, MEM_RESERVE, PAGE_NOACCESS);
                static void *held[4096];
                size_t nheld = 0;
                for (size_t mb = (sizeof(void *) == 8 ? 1024u : 64u); mb >= 1u; mb /= 2u) {
                    while (nheld < 4096 &&
                           (held[nheld] = VirtualAlloc(NULL, mb << 20, MEM_RESERVE, PAGE_NOACCESS)) != NULL)
                        nheld++;
                }
                CHECK(window != NULL && nheld > 0 && nheld < 4096,
                      "OOM fallback VA setup window=%p nheld=%u", window, (unsigned)nheld);
                if (window) VirtualFree(window, 0, MEM_RELEASE);

                /* Now ~48 MiB VA free (< 64 MiB = 2*cap, > 4 MiB chunk + 36 MiB new_sz = 40 MiB):
                 * PushData(4 MiB) MUST hit OOM fallback and succeed without std::terminate()! */
                HRESULT hfb = push(xp2, buf32, sz4, FALSE);
                CHECK(hfb == S_OK, "XMLParser::PushData OOM fallback (32M+4M in 48M free) hr=0x%08lx",
                      (unsigned long)hfb);

                while (nheld > 0) VirtualFree(held[--nheld], 0, MEM_RELEASE);
                VirtualFree(buf32, 0, MEM_RELEASE);
            }
            CHECK(reset(xp2) == S_OK, "XMLParser::Reset after OOM fallback");
            ((ULONG (STDMETHODCALLTYPE *)(void *))xv[2])(xp2);
        }
    }
}

/* ---- 4. SIB-UNCAP-OOM (src/msi_db.cpp): Database::table + probe_wstr/probe_astr ---- */
static void test_msi_db_oom_and_probes(BYTE *noacc)
{
    HMODULE hmsi = LoadLibraryW(L"msi.dll");
    CHECK(hmsi != NULL, "LoadLibrary(msi.dll)");
    if (!hmsi) return;

    typedef UINT (WINAPI *fn_open_db_w)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *fn_get_si_w)(DWORD, LPCWSTR, UINT, DWORD *);
    typedef UINT (WINAPI *fn_get_si_a)(DWORD, LPCSTR, UINT, DWORD *);
    typedef UINT (WINAPI *fn_open_v_w)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *fn_open_v_a)(DWORD, LPCSTR, DWORD *);
    typedef UINT (WINAPI *fn_exec)(DWORD, DWORD);
    typedef UINT (WINAPI *fn_fetch)(DWORD, DWORD *);
    typedef UINT (WINAPI *fn_rec_int)(DWORD, UINT);
    typedef UINT (WINAPI *fn_close_v)(DWORD);
    typedef UINT (WINAPI *fn_commit)(DWORD);
    typedef UINT (WINAPI *fn_close)(DWORD);

    fn_open_db_w pOpenW = (fn_open_db_w)GetProcAddress(hmsi, "MsiOpenDatabaseW");
    fn_get_si_w  pSiW   = (fn_get_si_w)GetProcAddress(hmsi, "MsiGetSummaryInformationW");
    fn_get_si_a  pSiA   = (fn_get_si_a)GetProcAddress(hmsi, "MsiGetSummaryInformationA");
    fn_open_v_w  pViewW = (fn_open_v_w)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
    fn_open_v_a  pViewA = (fn_open_v_a)GetProcAddress(hmsi, "MsiDatabaseOpenViewA");
    fn_exec      pExec  = (fn_exec)GetProcAddress(hmsi, "MsiViewExecute");
    fn_fetch     pFetch = (fn_fetch)GetProcAddress(hmsi, "MsiViewFetch");
    fn_rec_int   pGetI  = (fn_rec_int)GetProcAddress(hmsi, "MsiRecordGetInteger");
    fn_close_v   pCloseV= (fn_close_v)GetProcAddress(hmsi, "MsiViewClose");
    fn_commit    pCommit= (fn_commit)GetProcAddress(hmsi, "MsiDatabaseCommit");
    fn_close     pClose = (fn_close)GetProcAddress(hmsi, "MsiCloseHandle");
    CHECK(pOpenW && pSiW && pSiA && pViewW && pViewA && pExec && pFetch && pGetI && pCloseV && pCommit && pClose,
          "msi.dll exports");
    if (!pOpenW || !pSiW || !pSiA || !pViewW || !pViewA || !pExec || !pFetch || !pGetI || !pCloseV || !pCommit || !pClose)
        return;

    /* Unreadable guest strings into probe_wstr / probe_astr (MsiGetSummaryInformationW/A) must fail cleanly */
    DWORD bad_si = 0;
    CHECK(pSiW(0, (LPCWSTR)noacc, 0, &bad_si) == ERROR_INVALID_PARAMETER,
          "MsiGetSummaryInformationW(noacc) -> ERROR_INVALID_PARAMETER");
    CHECK(pSiA(0, (LPCSTR)noacc, 0, &bad_si) == ERROR_INVALID_PARAMETER,
          "MsiGetSummaryInformationA(noacc) -> ERROR_INVALID_PARAMETER");

    /* >10 KiB string through probe_wstr / probe_astr (no artificial cap, no crash) */
    {
        size_t n = 10000;
        WCHAR *lw = (WCHAR *)malloc((n + 32) * sizeof(WCHAR));
        char  *la = (char *)malloc(n + 32);
        CHECK(lw && la, "alloc >10 KiB probe paths");
        if (lw && la) {
            for (size_t i = 0; i < n; i++) { lw[i] = L'a'; la[i] = 'a'; }
            wcscpy(lw + n, L".msi");
            strcpy(la + n, ".msi");
            UINT rw = pSiW(0, lw, 0, &bad_si);
            UINT ra = pSiA(0, la, 0, &bad_si);
            CHECK(rw != 0 && rw != ERROR_INVALID_PARAMETER, "MsiGetSummaryInformationW(>10KiB) r=%u", rw);
            CHECK(ra != 0 && ra != ERROR_INVALID_PARAMETER, "MsiGetSummaryInformationA(>10KiB) r=%u", ra);
            free(lw); free(la);
        }
    }

    /* Create an MSI DB with 500 rows, commit, reopen READONLY to load table via Database::table() */
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(path, MAX_PATH, L"%ss126_w3_msi_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    DWORD db = 0;
    UINT r = pOpenW(path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == 0 && db != 0, "MsiOpenDatabaseW CREATE r=%u", r);
    if (r == 0 && db) {
        DWORD v = 0;
        CHECK(pViewW(db, L"CREATE TABLE `Items` (`Id` SHORT NOT NULL, `Val` LONG, `Tag` CHAR(64) PRIMARY KEY `Id`)", &v) == 0 &&
              pExec(v, 0) == 0, "CREATE TABLE Items");
        if (v) { pCloseV(v); pClose(v); }

        for (int i = 1; i <= 500; i++) {
            WCHAR sql[160];
            _snwprintf(sql, 160, L"INSERT INTO `Items` (`Id`, `Val`, `Tag`) VALUES (%d, %d, 'Row_%04d')", i, i * 10, i);
            v = 0;
            if (pViewW(db, sql, &v) != 0 || pExec(v, 0) != 0) {
                CHECK(0, "INSERT row %d failed", i);
                if (v) { pCloseV(v); pClose(v); }
                break;
            }
            pCloseV(v); pClose(v);
        }

        /* Exercise probe_wstr / probe_astr with >10 KiB strings (whitespace-padded valid SELECT) */
        size_t pad = 10000;
        WCHAR *long_w = (WCHAR *)malloc((pad + 64) * sizeof(WCHAR));
        char  *long_a = (char *)malloc(pad + 64);
        CHECK(long_w && long_a, "alloc >10 KiB SQL buffers");
        if (long_w && long_a) {
            for (size_t i = 0; i < pad; i++) { long_w[i] = L' '; long_a[i] = ' '; }
            wcscpy(long_w + pad, L"SELECT `Id` FROM `Items` WHERE `Id` = 42");
            strcpy(long_a + pad, "SELECT `Id` FROM `Items` WHERE `Id` = 42");

            v = 0;
            CHECK(pViewW(db, long_w, &v) == 0 && pExec(v, 0) == 0, "MsiDatabaseOpenViewW >10KiB SQL");
            if (v) {
                DWORD rec = 0;
                CHECK(pFetch(v, &rec) == 0 && pGetI(rec, 1) == 42, "fetch >10KiB W query");
                if (rec) pClose(rec);
                pCloseV(v); pClose(v);
            }
            v = 0;
            CHECK(pViewA(db, long_a, &v) == 0 && pExec(v, 0) == 0, "MsiDatabaseOpenViewA >10KiB SQL");
            if (v) {
                DWORD rec = 0;
                CHECK(pFetch(v, &rec) == 0 && pGetI(rec, 1) == 42, "fetch >10KiB A query");
                if (rec) pClose(rec);
                pCloseV(v); pClose(v);
            }
            free(long_w); free(long_a);
        }

        CHECK(pCommit(db) == 0, "MsiDatabaseCommit");
        pClose(db);
    }

    /* Reopen READONLY and verify all 500 rows load cleanly through Database::table() */
    DWORD db2 = 0;
    r = pOpenW(path, (LPCWSTR)(uintptr_t)0 /* MSIDBOPEN_READONLY */, &db2);
    CHECK(r == 0 && db2 != 0, "MsiOpenDatabaseW READONLY reopen r=%u", r);
    if (r == 0 && db2) {
        DWORD v = 0;
        CHECK(pViewW(db2, L"SELECT `Id`, `Val` FROM `Items`", &v) == 0 && pExec(v, 0) == 0,
              "SELECT from reopened Items");
        if (v) {
            int cnt = 0;
            DWORD rec = 0;
            while (pFetch(v, &rec) == 0) {
                int id = (int)pGetI(rec, 1);
                int val = (int)pGetI(rec, 2);
                if (val != id * 10) {
                    CHECK(0, "row mismatch id=%d val=%d", id, val);
                    pClose(rec);
                    break;
                }
                pClose(rec);
                cnt++;
            }
            CHECK(cnt == 500, "reopened Items row count=%d expected 500", cnt);
            pCloseV(v); pClose(v);
        }
        pClose(db2);
    }

    DeleteFileW(path);
}

int main(void)
{
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noacc) return 1;

    HRESULT hco = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hco), "CoInitializeEx hr=0x%08lx", (unsigned long)hco);

    test_add_named_item_engine(&kCLSID_JScript, "JScript", noacc);
    test_add_named_item_engine(&kCLSID_VBScript, "VBScript", noacc);
    test_get_system_metrics_for_dpi();
    test_script_str_room_and_xml_push(noacc);
    test_msi_db_oom_and_probes(noacc);

    CoUninitialize();
    VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_S126_W3_POST158_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S126_W3_POST158_1440 OK\n");
    return 0;
}
