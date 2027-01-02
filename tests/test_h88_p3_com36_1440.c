/* Regression test for Bug Hunt 88 P3 COM36 (H84-AV-12 Wave 36 + H87-PRF-06):
 * Fault-safe COM/export out-parameter clears & publishes, multi-out non-clobber,
 * zero refcount/BSTR/lock leaks, guest input reads, happy-path round-trips, and
 * x64 XMM6-15 preservation across:
 *   1. src/mshtml_script.cpp
 *   2. src/mlang.cpp
 *   3. src/shlwapi_com.cpp
 *   4. src/ntdll_memstream.cpp
 *   5. src/combase_proxy_ext.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_checks;
static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __attribute__((noinline)) void run_with_xmm_guard(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    void (*volatile call_fn)(void) = fn;
    load_xmm_canary(saved);
    call_fn();
    CHECK(check_xmm_canary(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_with_xmm_guard(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ================================================================== 1. mshtml_script.cpp */

DEFINE_GUID(kCLSID_HTMLDocument,        0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13);
DEFINE_GUID(kIID_IHTMLDocument2,        0x332C4425, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
DEFINE_GUID(kIID_IHTMLWindow2,          0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
DEFINE_GUID(kIID_IActiveScript,         0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
DEFINE_GUID(kIID_IActiveScriptSite,     0xDB01A1E3, 0xA42B, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
DEFINE_GUID(kIID_IActiveScriptSiteWin,  0xD10F6761, 0x83E9, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
DEFINE_GUID(kIID_IActiveScriptSiteUi,   0xAEDAE97E, 0xD7EE, 0x4796, 0xB9,0x60, 0x7F,0x09,0x2A,0xE8,0x44,0xAB);
DEFINE_GUID(kIID_IServiceProvider,      0x6D5140C1, 0x7436, 0x11CE, 0x80,0x34, 0x00,0xAA,0x00,0x60,0x09,0xFA);
DEFINE_GUID(kIID_IOleCommandTarget,     0xB722BCCB, 0x4E68, 0x101B, 0xA2,0xBC, 0x00,0xAA,0x00,0x40,0x47,0x70);
DEFINE_GUID(kCGID_ScriptSite,           0x3050F3F1, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEFINE_GUID(kCLSID_MockScript36,        0x36363636, 0x1440, 0x4B88, 0x88,0x36, 0xDE,0xAD,0xBE,0xEF,0x00,0x36);
#ifdef __x86_64__
DEFINE_GUID(kIID_IActiveScriptParse,    0xC7EF7658, 0xE1EE, 0x480E, 0x97,0xEA, 0xD5,0x2C,0xB4,0xD7,0x6D,0x17);
DEFINE_GUID(kIID_IActiveScriptSiteDbg,  0xD6B96B0A, 0x7463, 0x402C, 0x92,0xAC, 0x89,0x98,0x42,0x26,0x94,0x2F);
#else
DEFINE_GUID(kIID_IActiveScriptParse,    0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
DEFINE_GUID(kIID_IActiveScriptSiteDbg,  0x51973C11, 0xCB0C, 0x11D0, 0xB5,0xC9, 0x00,0xA0,0x24,0x4A,0x0E,0x7A);
#endif

typedef struct SiteVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLCID)(void *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(void *, const WCHAR *, DWORD, IUnknown **, void **);
    HRESULT (WINAPI *GetDocVersionString)(void *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(void *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(void *, DWORD);
    HRESULT (WINAPI *OnScriptError)(void *, IUnknown *);
    HRESULT (WINAPI *OnEnterScript)(void *);
    HRESULT (WINAPI *OnLeaveScript)(void *);
} SiteVtbl;
typedef struct SiteObj { const SiteVtbl *lpVtbl; } SiteObj;

typedef struct SiteWinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetWindow)(void *, HWND *);
    HRESULT (WINAPI *EnableModeless)(void *, BOOL);
} SiteWinVtbl;
typedef struct SiteWinObj { const SiteWinVtbl *lpVtbl; } SiteWinObj;

typedef struct SiteUiVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetUIBehavior)(void *, DWORD, DWORD *);
} SiteUiVtbl;
typedef struct SiteUiObj { const SiteUiVtbl *lpVtbl; } SiteUiObj;

typedef struct SiteDbgVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDocCtx)(void *, DWORD_PTR, ULONG, ULONG, void **);
    HRESULT (WINAPI *GetApp)(void *, void **);
    HRESULT (WINAPI *GetRoot)(void *, void **);
    HRESULT (WINAPI *OnScriptErrorDebug)(void *, IUnknown *, BOOL *, BOOL *);
} SiteDbgVtbl;
typedef struct SiteDbgObj { const SiteDbgVtbl *lpVtbl; } SiteDbgObj;

typedef struct SpVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryService)(void *, REFGUID, REFIID, void **);
} SpVtbl;
typedef struct SpObj { const SpVtbl *lpVtbl; } SpObj;

typedef struct CmdVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryStatus)(void *, const GUID *, ULONG, void *, void *);
    HRESULT (WINAPI *Exec)(void *, const GUID *, DWORD, DWORD, VARIANT *, VARIANT *);
} CmdVtbl;
typedef struct CmdObj { const CmdVtbl *lpVtbl; } CmdObj;

static SiteObj *g_captured_site = NULL;

typedef struct MockEngine {
    const void *vtbl_as;
    const void *vtbl_parse;
    LONG refs;
} MockEngine;

static HRESULT WINAPI mock_as_qi(void *self, REFIID riid, void **ppv)
{
    MockEngine *e = (MockEngine *)self;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IActiveScript)) {
        InterlockedIncrement(&e->refs);
        *ppv = &e->vtbl_as;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IActiveScriptParse)) {
        InterlockedIncrement(&e->refs);
        *ppv = &e->vtbl_parse;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_as_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockEngine *)self)->refs); }
static ULONG WINAPI mock_as_release(void *self)
{
    MockEngine *e = (MockEngine *)self;
    LONG r = InterlockedDecrement(&e->refs);
    if (r == 0) free(e);
    return (ULONG)r;
}
static HRESULT WINAPI mock_as_setsite(void *self, void *site)
{
    (void)self;
    if (site && !g_captured_site) {
        g_captured_site = (SiteObj *)site;
        g_captured_site->lpVtbl->AddRef(g_captured_site);
    }
    return S_OK;
}
static HRESULT WINAPI mock_as_getsite(void *s, REFIID r, void **p) { (void)s;(void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mock_as_setstate(void *s, DWORD st) { (void)s;(void)st; return S_OK; }
static HRESULT WINAPI mock_as_getstate(void *s, DWORD *st) { (void)s; if (st) *st = 1; return S_OK; }
static HRESULT WINAPI mock_as_close(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mock_as_additem(void *s, const WCHAR *n, DWORD f) { (void)s;(void)n;(void)f; return S_OK; }
static HRESULT WINAPI mock_as_addtl(void *s, REFGUID g, DWORD a, DWORD b, DWORD f) { (void)s;(void)g;(void)a;(void)b;(void)f; return S_OK; }
static HRESULT WINAPI mock_as_getdisp(void *s, const WCHAR *n, IDispatch **d) { (void)s;(void)n; if (d) *d = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mock_as_getcurtid(void *s, DWORD *t) { (void)s; if (t) *t = 1; return S_OK; }
static HRESULT WINAPI mock_as_gettid(void *s, DWORD w, DWORD *t) { (void)s;(void)w; if (t) *t = 1; return S_OK; }
static HRESULT WINAPI mock_as_gettstate(void *s, DWORD t, DWORD *st) { (void)s;(void)t; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI mock_as_int(void *s, DWORD t, const EXCEPINFO *e, DWORD f) { (void)s;(void)t;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI mock_as_clone(void *s, void **p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }

static MockEngine *parse_to_eng(void *p) { return (MockEngine *)((char *)p - offsetof(MockEngine, vtbl_parse)); }
static HRESULT WINAPI mock_ap_qi(void *p, REFIID r, void **o) { return mock_as_qi(parse_to_eng(p), r, o); }
static ULONG   WINAPI mock_ap_ar(void *p) { return mock_as_addref(parse_to_eng(p)); }
static ULONG   WINAPI mock_ap_rel(void *p) { return mock_as_release(parse_to_eng(p)); }
static HRESULT WINAPI mock_ap_initnew(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI mock_ap_addlet(void *p, const WCHAR *a, const WCHAR *b, const WCHAR *c, const WCHAR *d,
                                     const WCHAR *e, const WCHAR *f, DWORD_PTR g, ULONG h, DWORD i, BSTR *j, EXCEPINFO *k)
{ (void)p;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k; return E_NOTIMPL; }
static HRESULT WINAPI mock_ap_parse(void *p, const WCHAR *code, const WCHAR *item, IUnknown *ctx, const WCHAR *delim,
                                    DWORD_PTR cookie, ULONG line, DWORD flags, VARIANT *res, EXCEPINFO *ei)
{
    (void)p;(void)code;(void)item;(void)ctx;(void)delim;(void)cookie;(void)line;(void)flags;(void)ei;
    if (res) { VariantInit(res); res->vt = VT_I4; res->lVal = 36; }
    return S_OK;
}

static const void *k_mock_as_vtbl[] = {
    mock_as_qi, mock_as_addref, mock_as_release,
    mock_as_setsite, mock_as_getsite, mock_as_setstate, mock_as_getstate,
    mock_as_close, mock_as_additem, mock_as_addtl, mock_as_getdisp,
    mock_as_getcurtid, mock_as_gettid, mock_as_gettstate, mock_as_int, mock_as_clone
};
static const void *k_mock_ap_vtbl[] = {
    mock_ap_qi, mock_ap_ar, mock_ap_rel,
    mock_ap_initnew, mock_ap_addlet, mock_ap_parse
};

static HRESULT WINAPI mock_cf_qi(IClassFactory *self, REFIID r, void **ppv)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) { *ppv = self; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_cf_ar(IClassFactory *self) { (void)self; return 2; }
static ULONG WINAPI mock_cf_rel(IClassFactory *self) { (void)self; return 1; }
static HRESULT WINAPI mock_cf_create(IClassFactory *self, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)self;
    if (outer) return CLASS_E_NOAGGREGATION;
    MockEngine *e = (MockEngine *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->vtbl_as = k_mock_as_vtbl;
    e->vtbl_parse = k_mock_ap_vtbl;
    e->refs = 1;
    HRESULT hr = mock_as_qi(e, riid, ppv);
    mock_as_release(e);
    return hr;
}
static HRESULT WINAPI mock_cf_lock(IClassFactory *self, BOOL f) { (void)self;(void)f; return S_OK; }
static const IClassFactoryVtbl k_mock_cf_vtbl = { mock_cf_qi, mock_cf_ar, mock_cf_rel, mock_cf_create, mock_cf_lock };
static IClassFactory g_mock_cf = { (IClassFactoryVtbl *)&k_mock_cf_vtbl };

static void test_mshtml_script(void)
{
    /* Register ProgID -> kCLSID_MockScript36 in HKCU so mshtml_script resolves it. */
    HKEY hk = NULL;
    DWORD disp = 0;
    const WCHAR *clsid_str = L"{36363636-1440-4B88-8836-DEADBEEF0036}";
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaCom36Script\\CLSID",
                        0, NULL, 0, KEY_WRITE, NULL, &hk, &disp) == ERROR_SUCCESS) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_str, (DWORD)((wcslen(clsid_str) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_MockScript36, (IUnknown *)&g_mock_cf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject mock script hr=0x%08lx", (unsigned long)hr);

    IDispatch *doc_disp = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IHTMLDocument2, (void **)&doc_disp);
    CHECK(SUCCEEDED(hr) && doc_disp != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc_disp) goto cleanup_reg;

    /* IHTMLDocument2::get_parentWindow via IDispatch or vtable; use IDispatch::GetIDsOfNames("parentWindow") */
    LPOLESTR nm_pw = (LPOLESTR)L"parentWindow";
    DISPID id_pw = DISPID_UNKNOWN;
    hr = IDispatch_GetIDsOfNames(doc_disp, &IID_NULL, &nm_pw, 1, 0x0409, &id_pw);
    CHECK(SUCCEEDED(hr), "GetIDsOfNames(parentWindow) hr=0x%08lx", (unsigned long)hr);
    DISPPARAMS dp_empty = { NULL, NULL, 0, 0 };
    VARIANT vwin; VariantInit(&vwin);
    if (SUCCEEDED(hr))
        hr = IDispatch_Invoke(doc_disp, id_pw, &IID_NULL, 0x0409, DISPATCH_PROPERTYGET, &dp_empty, &vwin, NULL, NULL);
    CHECK(SUCCEEDED(hr) && vwin.vt == VT_DISPATCH && vwin.pdispVal != NULL,
          "get parentWindow hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)vwin.vt);

    if (vwin.vt == VT_DISPATCH && vwin.pdispVal) {
        IDispatch *win = vwin.pdispVal;
        LPOLESTR nm_es = (LPOLESTR)L"execScript";
        DISPID id_es = DISPID_UNKNOWN;
        hr = IDispatch_GetIDsOfNames(win, &IID_NULL, &nm_es, 1, 0x0409, &id_es);
        CHECK(SUCCEEDED(hr), "GetIDsOfNames(execScript) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            VARIANT args[2];
            VariantInit(&args[0]); VariantInit(&args[1]);
            args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"TitaniaCom36Script");
            args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"noop");
            DISPPARAMS dp = { args, NULL, 2, 0 };
            VARIANT vres; VariantInit(&vres);
            hr = IDispatch_Invoke(win, id_es, &IID_NULL, 0x0409, DISPATCH_METHOD, &dp, &vres, NULL, NULL);
            CHECK(SUCCEEDED(hr), "execScript mock hr=0x%08lx", (unsigned long)hr);
            VariantClear(&vres);
            VariantClear(&args[0]); VariantClear(&args[1]);
        }
    }

    CHECK(g_captured_site != NULL, "MshtmlActiveScriptSite captured");
    if (g_captured_site) {
        SiteObj *site = g_captured_site;
        ULONG r0 = com_refcount((IUnknown *)site);
        CHECK(site->lpVtbl->QueryInterface(site, &kIID_IActiveScriptSite, NULL) == E_POINTER, "Site QI NULL");
        CHECK(site->lpVtbl->QueryInterface(site, &kIID_IActiveScriptSite, (void **)g_ro_page) == E_POINTER, "Site QI RO");
        CHECK(site->lpVtbl->QueryInterface(site, &kIID_IActiveScriptSite, (void **)g_na_page) == E_POINTER, "Site QI NA");
        void *out = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(site->lpVtbl->QueryInterface(site, (REFIID)g_na_page, &out) == E_POINTER && out == NULL, "Site QI NA iid clears out");
        CHECK(com_refcount((IUnknown *)site) == r0, "Site QI RO zero ref leak (%lu vs %lu)",
              (unsigned long)com_refcount((IUnknown *)site), (unsigned long)r0);

        /* GetLCID */
        CHECK(site->lpVtbl->GetLCID(site, NULL) == E_POINTER, "Site GetLCID NULL");
        CHECK(site->lpVtbl->GetLCID(site, (LCID *)g_ro_page) == E_POINTER, "Site GetLCID RO");
        LCID lcid = 0;
        CHECK(site->lpVtbl->GetLCID(site, &lcid) == S_OK && lcid == 0x0409, "Site GetLCID valid");

        /* GetItemInfo multi-out non-clobber & valid */
        IUnknown *sentinel = (IUnknown *)(uintptr_t)0x12345678u;
        IUnknown *u_out = sentinel;
        CHECK(site->lpVtbl->GetItemInfo(site, L"window", 3, &u_out, (void **)g_ro_page) == E_POINTER, "GetItemInfo RO ppti");
        CHECK(u_out == sentinel, "GetItemInfo did not clobber ppiunkItem");
        CHECK(site->lpVtbl->GetItemInfo(site, (const WCHAR *)g_na_page, 1, &u_out, NULL) == E_INVALIDARG && u_out == NULL, "GetItemInfo NA name");
        CHECK(site->lpVtbl->GetItemInfo(site, L"window", 1, &u_out, NULL) == S_OK && u_out != NULL, "GetItemInfo window valid");
        if (u_out) IUnknown_Release(u_out);

        /* SiteWinSub */
        SiteWinObj *sw = NULL;
        CHECK(site->lpVtbl->QueryInterface(site, &kIID_IActiveScriptSiteWin, (void **)&sw) == S_OK && sw != NULL, "QI SiteWin");
        if (sw) {
            CHECK(sw->lpVtbl->GetWindow(sw, NULL) == E_POINTER, "SiteWin GetWindow NULL");
            CHECK(sw->lpVtbl->GetWindow(sw, (HWND *)g_ro_page) == E_POINTER, "SiteWin GetWindow RO");
            HWND hw = (HWND)(uintptr_t)1;
            CHECK(sw->lpVtbl->GetWindow(sw, &hw) == S_OK, "SiteWin GetWindow valid");
            sw->lpVtbl->Release(sw);
        }

        /* SiteUiCtrlSub */
        SiteUiObj *su = NULL;
        CHECK(site->lpVtbl->QueryInterface(site, &kIID_IActiveScriptSiteUi, (void **)&su) == S_OK && su != NULL, "QI SiteUi");
        if (su) {
            CHECK(su->lpVtbl->GetUIBehavior(su, 0, NULL) == E_POINTER, "SiteUi NULL");
            CHECK(su->lpVtbl->GetUIBehavior(su, 0, (DWORD *)g_ro_page) == E_POINTER, "SiteUi RO");
            DWORD ub = 99;
            CHECK(su->lpVtbl->GetUIBehavior(su, 0, &ub) == S_OK && ub == 0, "SiteUi valid");
            su->lpVtbl->Release(su);
        }

        /* SiteDebugSub */
        SiteDbgObj *sd = NULL;
        CHECK(site->lpVtbl->QueryInterface(site, &kIID_IActiveScriptSiteDbg, (void **)&sd) == S_OK && sd != NULL, "QI SiteDbg");
        if (sd) {
            CHECK(sd->lpVtbl->GetApp(sd, (void **)g_ro_page) == E_NOTIMPL, "SiteDbg GetApp RO");
            BOOL b_ent = 0x55AA;
            CHECK(sd->lpVtbl->OnScriptErrorDebug(sd, NULL, &b_ent, (BOOL *)g_ro_page) == E_POINTER, "SiteDbg OnErr RO pfCall");
            CHECK(b_ent == 0x55AA, "SiteDbg OnErr did not clobber pfEnter");
            BOOL b_call = FALSE;
            CHECK(sd->lpVtbl->OnScriptErrorDebug(sd, NULL, &b_ent, &b_call) == S_OK && b_ent == FALSE && b_call == TRUE, "SiteDbg OnErr valid");
            sd->lpVtbl->Release(sd);
        }

        /* SiteSpSub */
        SpObj *sp = NULL;
        CHECK(site->lpVtbl->QueryInterface(site, &kIID_IServiceProvider, (void **)&sp) == S_OK && sp != NULL, "QI SiteSp");
        if (sp) {
            ULONG rs = com_refcount((IUnknown *)site);
            CHECK(sp->lpVtbl->QueryService(sp, &kIID_IActiveScriptSite, &kIID_IActiveScriptSite, (void **)g_ro_page) == E_POINTER, "SiteSp QS RO");
            void *sout = (void *)(uintptr_t)0xdeadbeefu;
            CHECK(sp->lpVtbl->QueryService(sp, (REFGUID)g_na_page, &kIID_IActiveScriptSite, &sout) == E_POINTER && sout == NULL, "SiteSp QS NA svc");
            CHECK(sp->lpVtbl->QueryService(sp, &kIID_IHTMLWindow2, &IID_IDispatch, (void **)g_ro_page) == E_POINTER, "SiteSp QS win RO");
            CHECK(com_refcount((IUnknown *)site) == rs, "SiteSp QS RO zero ref leak");
            CHECK(sp->lpVtbl->QueryService(sp, &kIID_IHTMLWindow2, &IID_IDispatch, &sout) == S_OK && sout != NULL, "SiteSp QS win valid");
            if (sout) IUnknown_Release((IUnknown *)sout);
            sp->lpVtbl->Release(sp);
        }

        /* SiteCmdSub */
        CmdObj *cm = NULL;
        CHECK(site->lpVtbl->QueryInterface(site, &kIID_IOleCommandTarget, (void **)&cm) == S_OK && cm != NULL, "QI SiteCmd");
        if (cm) {
            CHECK(cm->lpVtbl->Exec(cm, (const GUID *)g_na_page, 5, 0, NULL, NULL) == (HRESULT)0x80040100u, "SiteCmd NA grp");
            CHECK(cm->lpVtbl->Exec(cm, &kCGID_ScriptSite, 5, 0, NULL, (VARIANT *)g_ro_page) == E_POINTER, "SiteCmd RO out");
            VARIANT vo; VariantInit(&vo);
            CHECK(cm->lpVtbl->Exec(cm, &kCGID_ScriptSite, 5, 0, NULL, &vo) == S_OK && vo.vt == VT_DISPATCH && vo.pdispVal != NULL, "SiteCmd valid");
            VariantClear(&vo);
            cm->lpVtbl->Release(cm);
        }

        check_ro_untouched("mshtml_script");
        site->lpVtbl->Release(site);
        g_captured_site = NULL;
    }

    VariantClear(&vwin);
    IDispatch_Release(doc_disp);
cleanup_reg:
    if (cookie) CoRevokeClassObject(cookie);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaCom36Script\\CLSID");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaCom36Script");
}

/* ================================================================== 2. mlang.cpp */

DEFINE_GUID(kCLSID_CMultiLanguage,    0x275C23E2, 0x3747, 0x11D0, 0x9F,0xEA, 0x00,0xAA,0x00,0x3F,0x86,0x46);
DEFINE_GUID(kCLSID_CMLangString,      0xC04D65CF, 0xB70D, 0x11D0, 0xB1,0x88, 0x00,0xAA,0x00,0x38,0xC9,0x69);
DEFINE_GUID(kIID_IMultiLanguage3,     0x4E5868AB, 0xB157, 0x4623, 0x9A,0xCC, 0x6A,0x1D,0x9C,0xAE,0xBE,0x04);
DEFINE_GUID(kIID_IMLangFontLink,      0x359F3441, 0xBD4A, 0x11D0, 0xB1,0x88, 0x00,0xAA,0x00,0x38,0xC9,0x69);
DEFINE_GUID(kIID_IMLangFontLink2,     0xDCCFC162, 0x2B38, 0x11D2, 0xB7,0xEC, 0x00,0xC0,0x4F,0x8F,0x5D,0x9A);
DEFINE_GUID(kIID_IMLangLineBreak,     0xF5BE2EE1, 0xBFD7, 0x11D0, 0xB1,0x88, 0x00,0xAA,0x00,0x38,0xC9,0x69);
DEFINE_GUID(kIID_IMLangStringWStr,    0xC04D65D0, 0xB70D, 0x11D0, 0xB1,0x88, 0x00,0xAA,0x00,0x38,0xC9,0x69);

typedef struct {
    DWORD dwFlags; UINT uiCodePage; UINT uiFamilyCodePage;
    WCHAR wszDescription[64]; WCHAR wszWebCharset[50]; WCHAR wszHeaderCharset[50];
    WCHAR wszBodyCharset[50]; WCHAR wszFixedWidthFont[32]; WCHAR wszProportionalFont[32];
    BYTE bGDICharset;
} T_MIMECPINFO;

typedef struct {
    UINT uiCodePage; UINT uiInternetEncoding; WCHAR wszCharset[50];
} T_MIMECSETINFO;

typedef struct {
    UINT nLangID; UINT nCodePage; int nDocPercent; int nConfidence;
} T_DETECTINFO;

typedef struct EnumCpVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *Next)(void *, ULONG, T_MIMECPINFO *, ULONG *);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
} EnumCpVtbl;
typedef struct EnumCpObj { const EnumCpVtbl *lpVtbl; } EnumCpObj;

typedef struct ML3Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNumberOfCodePageInfo)(void *, UINT *);
    HRESULT (WINAPI *GetCodePageInfo)(void *, UINT, WORD, T_MIMECPINFO *);
    HRESULT (WINAPI *GetFamilyCodePage)(void *, UINT, UINT *);
    HRESULT (WINAPI *EnumCodePages)(void *, DWORD, WORD, EnumCpObj **);
    HRESULT (WINAPI *GetCharsetInfo)(void *, BSTR, T_MIMECSETINFO *);
    HRESULT (WINAPI *IsConvertible)(void *, DWORD, DWORD);
    HRESULT (WINAPI *ConvertString)(void *, DWORD *, DWORD, DWORD, BYTE *, UINT *, BYTE *, UINT *);
    HRESULT (WINAPI *ConvertStringToUnicode)(void *, DWORD *, DWORD, char *, UINT *, WCHAR *, UINT *);
    HRESULT (WINAPI *ConvertStringFromUnicode)(void *, DWORD *, DWORD, WCHAR *, UINT *, char *, UINT *);
    HRESULT (WINAPI *ConvertStringReset)(void *);
    HRESULT (WINAPI *GetRfc1766FromLcid)(void *, DWORD, BSTR *);
    HRESULT (WINAPI *GetLcidFromRfc1766)(void *, DWORD *, BSTR);
    HRESULT (WINAPI *EnumRfc1766)(void *, WORD, void **);
    HRESULT (WINAPI *GetRfc1766Info)(void *, DWORD, WORD, void *);
    HRESULT (WINAPI *CreateConvertCharset)(void *, UINT, UINT, DWORD, void **);
    void *ConvertStringInIStream;
    void *ConvertStringToUnicodeEx;
    void *ConvertStringFromUnicodeEx;
    void *DetectCodepageInIStream;
    HRESULT (WINAPI *DetectInputCodepage)(void *, DWORD, DWORD, char *, int *, T_DETECTINFO *, int *);
    void *ValidateCodePage;
    HRESULT (WINAPI *GetCodePageDescription)(void *, UINT, DWORD, WCHAR *, int);
    void *IsCodePageInstallable;
    void *SetMimeDBSource;
    HRESULT (WINAPI *GetNumberOfScripts)(void *, UINT *);
    HRESULT (WINAPI *EnumScripts)(void *, DWORD, WORD, void **);
    void *ValidateCodePageEx;
    HRESULT (WINAPI *DetectOutboundCodePage)(void *, DWORD, const WCHAR *, UINT, UINT *, UINT, UINT *, UINT *, WCHAR *);
} ML3Vtbl;
typedef struct ML3Obj { const ML3Vtbl *lpVtbl; } ML3Obj;

typedef struct FL2Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCharCodePages)(void *, WCHAR, DWORD *);
    HRESULT (WINAPI *GetStrCodePages)(void *, const WCHAR *, LONG, DWORD, DWORD *, LONG *);
    HRESULT (WINAPI *CodePageToCodePages)(void *, UINT, DWORD *);
    HRESULT (WINAPI *CodePagesToCodePage)(void *, DWORD, UINT, UINT *);
    void *GetFontCodePages;
    void *ReleaseFont;
    void *ResetFontMapping;
    void *MapFont;
    void *GetFontUnicodeRanges;
    HRESULT (WINAPI *GetScriptFontInfo)(void *, BYTE, DWORD, UINT *, void *);
    HRESULT (WINAPI *CodePageToScriptID)(void *, UINT, BYTE *);
} FL2Vtbl;
typedef struct FL2Obj { const FL2Vtbl *lpVtbl; } FL2Obj;

typedef struct LBVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *BreakLineML;
    HRESULT (WINAPI *BreakLineW)(void *, DWORD, const WCHAR *, LONG, LONG, LONG *, LONG *);
    HRESULT (WINAPI *BreakLineA)(void *, DWORD, UINT, const char *, LONG, LONG, LONG *, LONG *);
} LBVtbl;
typedef struct LBObj { const LBVtbl *lpVtbl; } LBObj;

typedef struct MLStrVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Sync)(void *, BOOL);
    HRESULT (WINAPI *GetLength)(void *, LONG *);
    void *SetMLStr;
    HRESULT (WINAPI *GetMLStr)(void *, LONG, LONG, IUnknown *, DWORD, const GUID *, IUnknown **, LONG *, LONG *);
    HRESULT (WINAPI *SetWStr)(void *, LONG, LONG, const WCHAR *, LONG, LONG *, LONG *);
    void *SetStrBufW;
    HRESULT (WINAPI *GetWStr)(void *, LONG, LONG, WCHAR *, LONG, LONG *, LONG *);
    void *GetStrBufW;
    HRESULT (WINAPI *LockWStr)(void *, LONG, LONG, LONG, LONG, WCHAR **, LONG *, LONG *);
    HRESULT (WINAPI *UnlockWStr)(void *, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (WINAPI *SetLocale)(void *, LONG, LONG, DWORD);
    HRESULT (WINAPI *GetLocale)(void *, LONG, LONG, DWORD *, LONG *, LONG *);
} MLStrVtbl;
typedef struct MLStrObj { const MLStrVtbl *lpVtbl; } MLStrObj;

typedef struct ConvVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, UINT, UINT, DWORD);
    HRESULT (WINAPI *GetSourceCodePage)(void *, UINT *);
    HRESULT (WINAPI *GetDestinationCodePage)(void *, UINT *);
    HRESULT (WINAPI *GetProperty)(void *, DWORD *);
} ConvVtbl;
typedef struct ConvObj { const ConvVtbl *lpVtbl; } ConvObj;

static void test_mlang(void)
{
    HMODULE hm = LoadLibraryA("mlang.dll");
    CHECK(hm != NULL, "LoadLibraryA(mlang.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_dgco)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_ggfl)(void **);
    typedef HRESULT (WINAPI *fn_l2rw)(DWORD, WCHAR *, int);
    typedef HRESULT (WINAPI *fn_r2lw)(DWORD *, const WCHAR *);
    typedef HRESULT (WINAPI *fn_conv)(DWORD *, DWORD, DWORD, const char *, int *, char *, int *);
    fn_dgco pDGCO = (fn_dgco)GetProcAddress(hm, "DllGetClassObject");
    fn_ggfl pGGFL = (fn_ggfl)GetProcAddress(hm, "GetGlobalFontLinkObject");
    fn_l2rw pL2RW = (fn_l2rw)GetProcAddress(hm, "LcidToRfc1766W");
    fn_r2lw pR2LW = (fn_r2lw)GetProcAddress(hm, "Rfc1766ToLcidW");
    fn_conv pConv = (fn_conv)GetProcAddress(hm, "ConvertINetString");
    CHECK(pDGCO && pGGFL && pL2RW && pR2LW && pConv, "mlang exports resolved");

    /* DllGetClassObject & GetGlobalFontLinkObject */
    void *cf = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(pDGCO(&kCLSID_CMultiLanguage, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "mlang DGCO RO");
    CHECK(pDGCO((const GUID *)g_na_page, &IID_IClassFactory, &cf) == E_INVALIDARG && cf == NULL, "mlang DGCO NA clsid");
    CHECK(pGGFL((void **)g_ro_page) == E_INVALIDARG, "GetGlobalFontLinkObject RO");
    IUnknown *gfl = NULL;
    CHECK(pGGFL((void **)&gfl) == S_OK && gfl != NULL, "GetGlobalFontLinkObject valid");
    if (gfl) {
        ULONG r0 = com_refcount(gfl);
        CHECK(IUnknown_QueryInterface(gfl, &kIID_IMLangFontLink, (void **)g_ro_page) == E_POINTER, "GFL QI RO");
        CHECK(com_refcount(gfl) == r0, "GFL QI RO zero ref leak");
        IUnknown_Release(gfl);
    }

    /* Exported RFC1766 & ConvertINetString */
    CHECK(pL2RW(0x0409, (WCHAR *)g_ro_page, 16) == E_INVALIDARG, "LcidToRfc1766W RO");
    WCHAR rfc[16] = {0};
    CHECK(pL2RW(0x0409, rfc, 16) == S_OK && wcscmp(rfc, L"en-us") == 0, "LcidToRfc1766W valid");
    DWORD lc = 0;
    CHECK(pR2LW((DWORD *)g_ro_page, L"en-us") == E_INVALIDARG, "Rfc1766ToLcidW RO");
    CHECK(pR2LW(&lc, L"en-us") == S_OK && lc == 0x0409, "Rfc1766ToLcidW valid");

    int slen = 5, dlen = 16;
    char dst[16] = {0};
    CHECK(pConv(NULL, 65001, 1252, "hello", (int *)g_ro_page, dst, &dlen) == E_POINTER, "ConvertINet RO slen");
    CHECK(pConv(NULL, 65001, 1252, "hello", &slen, (char *)g_ro_page, &dlen) == E_POINTER, "ConvertINet RO dst");
    CHECK(pConv(NULL, 65001, 1252, (const char *)g_na_page, &slen, dst, &dlen) == E_POINTER, "ConvertINet NA src");
    slen = 5; dlen = 16;
    CHECK(pConv(NULL, 65001, 1252, "hello", &slen, dst, &dlen) == S_OK && dlen == 5 && memcmp(dst, "hello", 5) == 0, "ConvertINet valid");

    /* CMultiLanguage */
    ML3Obj *ml = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMultiLanguage3, (void **)&ml);
    CHECK(SUCCEEDED(hr) && ml != NULL, "CoCreateInstance CMultiLanguage hr=0x%08lx", (unsigned long)hr);
    if (ml) {
        ULONG r0 = com_refcount((IUnknown *)ml);
        CHECK(ml->lpVtbl->QueryInterface(ml, &kIID_IMultiLanguage3, (void **)g_ro_page) == E_POINTER, "ML3 QI RO");
        CHECK(com_refcount((IUnknown *)ml) == r0, "ML3 QI RO zero ref leak");
        CHECK(ml->lpVtbl->GetNumberOfCodePageInfo(ml, (UINT *)g_ro_page) == E_INVALIDARG, "ML3 GetNumCP RO");
        UINT ncp = 0;
        CHECK(ml->lpVtbl->GetNumberOfCodePageInfo(ml, &ncp) == S_OK && ncp > 10, "ML3 GetNumCP valid");
        CHECK(ml->lpVtbl->GetCodePageInfo(ml, 65001, 0, (T_MIMECPINFO *)g_ro_page) == E_INVALIDARG, "ML3 GetCPInfo RO");
        T_MIMECPINFO ci;
        CHECK(ml->lpVtbl->GetCodePageInfo(ml, 65001, 0, &ci) == S_OK && ci.uiCodePage == 65001, "ML3 GetCPInfo valid");
        CHECK(ml->lpVtbl->GetRfc1766FromLcid(ml, 0x0409, (BSTR *)g_ro_page) == E_INVALIDARG, "ML3 GetRfc RO");
        BSTR brfc = NULL;
        CHECK(ml->lpVtbl->GetRfc1766FromLcid(ml, 0x0409, &brfc) == S_OK && brfc != NULL, "ML3 GetRfc valid");
        if (brfc) SysFreeString(brfc);

        /* EnumCodePages: Next fault must NOT advance pos_ */
        CHECK(ml->lpVtbl->EnumCodePages(ml, 0, 0, (EnumCpObj **)g_ro_page) == E_POINTER, "EnumCP RO");
        EnumCpObj *ecp = NULL;
        CHECK(ml->lpVtbl->EnumCodePages(ml, 0, 0, &ecp) == S_OK && ecp != NULL, "EnumCP valid");
        if (ecp) {
            CHECK(ecp->lpVtbl->Clone(ecp, (void **)g_ro_page) == E_POINTER, "EnumCP Clone RO");
            ULONG got = 0x55AA;
            CHECK(ecp->lpVtbl->Next(ecp, 1, (T_MIMECPINFO *)g_ro_page, &got) == E_POINTER, "EnumCP Next RO rgelt");
            CHECK(ecp->lpVtbl->Next(ecp, 1, &ci, (ULONG *)g_ro_page) == E_POINTER, "EnumCP Next RO fetched");
            T_MIMECPINFO c1, c2;
            ULONG f1 = 0, f2 = 0;
            CHECK(ecp->lpVtbl->Next(ecp, 1, &c1, &f1) == S_OK && f1 == 1, "EnumCP Next after RO faults");
            ecp->lpVtbl->Reset(ecp);
            CHECK(ecp->lpVtbl->Next(ecp, 1, &c2, &f2) == S_OK && c1.uiCodePage == c2.uiCodePage,
                  "EnumCP Next pos_ did not advance on RO fault");
            ecp->lpVtbl->Release(ecp);
        }

        /* CreateConvertCharset */
        CHECK(ml->lpVtbl->CreateConvertCharset(ml, 65001, 1252, 0, (void **)g_ro_page) == E_POINTER, "CreateConv RO");
        ConvObj *cv = NULL;
        CHECK(ml->lpVtbl->CreateConvertCharset(ml, 65001, 1252, 0, (void **)&cv) == S_OK && cv != NULL, "CreateConv valid");
        if (cv) {
            CHECK(cv->lpVtbl->GetSourceCodePage(cv, (UINT *)g_ro_page) == E_INVALIDARG, "Conv GetSrcCP RO");
            UINT scp = 0, dcp = 0;
            CHECK(cv->lpVtbl->GetSourceCodePage(cv, &scp) == S_OK && scp == 65001, "Conv GetSrcCP valid");
            CHECK(cv->lpVtbl->GetDestinationCodePage(cv, &dcp) == S_OK && dcp == 1252, "Conv GetDstCP valid");
            cv->lpVtbl->Release(cv);
        }

        /* DetectInputCodepage & DetectOutboundCodePage */
        T_DETECTINFO di;
        int nsc = 1;
        CHECK(ml->lpVtbl->DetectInputCodepage(ml, 0, 1252, "abc", NULL, (T_DETECTINFO *)g_ro_page, &nsc) == E_POINTER, "DetectIn RO");
        CHECK(ml->lpVtbl->DetectInputCodepage(ml, 0, 1252, "abc", NULL, &di, &nsc) == S_OK && nsc == 1 && di.nCodePage == 1252, "DetectIn valid");
        UINT det[4] = {0}, ndet = 4, pref = 1252;
        CHECK(ml->lpVtbl->DetectOutboundCodePage(ml, 0, L"hi", 2, &pref, 1, (UINT *)g_ro_page, &ndet, NULL) == E_POINTER, "DetectOut RO");
        CHECK(ml->lpVtbl->DetectOutboundCodePage(ml, 0, L"hi", 2, &pref, 1, det, &ndet, NULL) == S_OK && ndet >= 1 && det[0] == 1252, "DetectOut valid");

        /* FontLink2 & LineBreak */
        FL2Obj *fl2 = NULL;
        CHECK(ml->lpVtbl->QueryInterface(ml, &kIID_IMLangFontLink2, (void **)&fl2) == S_OK && fl2 != NULL, "QI FL2");
        if (fl2) {
            DWORD cps = 0x55AA;
            CHECK(fl2->lpVtbl->GetStrCodePages(fl2, L"abc", 3, 0, &cps, (LONG *)g_ro_page) == E_POINTER, "GetStrCP RO proc");
            CHECK(cps == 0x55AA, "GetStrCP did not clobber pdwCodePages");
            LONG cnt = 0;
            CHECK(fl2->lpVtbl->GetStrCodePages(fl2, L"abc", 3, 0, &cps, &cnt) == S_OK && cnt == 3 && cps != 0, "GetStrCP valid");
            CHECK(fl2->lpVtbl->CodePageToScriptID(fl2, 1252, (BYTE *)g_ro_page) == E_INVALIDARG, "CP2SID RO");
            BYTE sid = 0;
            CHECK(fl2->lpVtbl->CodePageToScriptID(fl2, 1252, &sid) == S_OK && sid == 3, "CP2SID valid");
            fl2->lpVtbl->Release(fl2);
        }

        LBObj *lb = NULL;
        CHECK(ml->lpVtbl->QueryInterface(ml, &kIID_IMLangLineBreak, (void **)&lb) == S_OK && lb != NULL, "QI LB");
        if (lb) {
            LONG ll = 0x55AA, sl = 0;
            CHECK(lb->lpVtbl->BreakLineW(lb, 0x0409, L"hello world", 11, 7, &ll, (LONG *)g_ro_page) == E_POINTER, "BreakLineW RO skip");
            CHECK(ll == 0x55AA, "BreakLineW did not clobber line_len");
            CHECK(lb->lpVtbl->BreakLineW(lb, 0x0409, L"hello world", 11, 7, &ll, &sl) == S_OK && ll == 5 && sl == 1, "BreakLineW valid");
            lb->lpVtbl->Release(lb);
        }

        ml->lpVtbl->Release(ml);
    }

    /* CMLangString: LockWStr rollback on RO out-param + SetLocale/GetLocale 0-spill */
    MLStrObj *ms = NULL;
    hr = CoCreateInstance(&kCLSID_CMLangString, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringWStr, (void **)&ms);
    CHECK(SUCCEEDED(hr) && ms != NULL, "CoCreateInstance CMLangString hr=0x%08lx", (unsigned long)hr);
    if (ms) {
        WCHAR *lp = (WCHAR *)(uintptr_t)0xdeadbeefu;
        CHECK(ms->lpVtbl->LockWStr(ms, 0, 0, 2, 8, &lp, (LONG *)g_ro_page, NULL) == E_POINTER, "LockWStr RO pcchDest");
        /* Must have rolled back locked_ so a subsequent valid LockWStr succeeds! */
        LONG lcap = 0, llen = 0;
        CHECK(ms->lpVtbl->LockWStr(ms, 0, 0, 2, 8, &lp, &lcap, &llen) == S_OK && lp != NULL && lcap == 8, "LockWStr valid after RO rollback");
        if (lp) {
            memcpy(lp, L"Hi!", 3 * sizeof(WCHAR));
            LONG act = 0;
            CHECK(ms->lpVtbl->UnlockWStr(ms, lp, 3, &act, NULL) == S_OK && act == 3, "UnlockWStr valid");
        }
        LONG slen2 = 0;
        CHECK(ms->lpVtbl->GetLength(ms, &slen2) == S_OK && slen2 == 3, "MLangString GetLength == 3");
        CHECK(ms->lpVtbl->SetLocale(ms, 0, 3, 0x0407) == S_OK, "MLangString SetLocale");
        DWORD loc = 0x55AA;
        CHECK(ms->lpVtbl->GetLocale(ms, 0, 3, &loc, (LONG *)g_ro_page, NULL) == E_POINTER && loc == 0x55AA, "MLangString GetLocale RO non-clobber");
        LONG lpos = -1, lllen = -1;
        CHECK(ms->lpVtbl->GetLocale(ms, 0, 3, &loc, &lpos, &lllen) == S_OK && loc == 0x0407 && lpos == 0 && lllen == 3, "MLangString GetLocale valid");
        ms->lpVtbl->Release(ms);
    }

    check_ro_untouched("mlang");
    FreeLibrary(hm);
}

/* ================================================================== 3. shlwapi_com.cpp */

DEFINE_GUID(kIID_IObjectWithSite, 0xfc4801a3, 0x2ba9, 0x11cf, 0xa2,0x29, 0x00,0xaa,0x00,0x3d,0x73,0x52);
DEFINE_GUID(kIID_IOleWindow,      0x00000114, 0x0000, 0x0000, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);

typedef struct MockUnk {
    const void *vtbl;
    LONG refs;
} MockUnk;

static HRESULT WINAPI mu_qi(void *s, REFIID r, void **p)
{
    MockUnk *m = (MockUnk *)s;
    if (IsEqualGUID(r, &IID_IUnknown)) { InterlockedIncrement(&m->refs); *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mu_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockUnk *)s)->refs); }
static ULONG WINAPI mu_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockUnk *)s)->refs); }
static const void *k_mu_vtbl[] = { mu_qi, mu_ar, mu_rel };

typedef struct MockSiteHost {
    const void *vtbl;
    LONG refs;
    MockUnk *child;
} MockSiteHost;

static HRESULT WINAPI msh_qi(void *s, REFIID r, void **p)
{
    MockSiteHost *h = (MockSiteHost *)s;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IObjectWithSite) ||
        IsEqualGUID(r, &kIID_IServiceProvider) || IsEqualGUID(r, &kIID_IOleWindow)) {
        InterlockedIncrement(&h->refs); *p = s; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msh_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockSiteHost *)s)->refs); }
static ULONG WINAPI msh_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockSiteHost *)s)->refs); }
static HRESULT WINAPI msh_slot3(void *s, REFGUID a, REFIID b, void **out)
{
    /* Serves as QueryService (slot 3) */
    (void)a; (void)b;
    MockSiteHost *h = (MockSiteHost *)s;
    InterlockedIncrement(&h->child->refs);
    *out = h->child;
    return S_OK;
}
static HRESULT WINAPI msh_slot4(void *s, REFIID r, void **out)
{
    /* Serves as GetSite (slot 4) */
    (void)r;
    MockSiteHost *h = (MockSiteHost *)s;
    InterlockedIncrement(&h->child->refs);
    *out = h->child;
    return S_OK;
}
static const void *k_msh_vtbl[] = { msh_qi, msh_ar, msh_rel, msh_slot3, msh_slot4 };

typedef struct MockBag {
    const void *vtbl;
    LONG refs;
    LONG last_x, last_y;
} MockBag;
static HRESULT WINAPI mb_qi(void *s, REFIID r, void **p) { (void)r; InterlockedIncrement(&((MockBag *)s)->refs); *p = s; return S_OK; }
static ULONG WINAPI mb_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockBag *)s)->refs); }
static ULONG WINAPI mb_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockBag *)s)->refs); }
static HRESULT WINAPI mb_read(void *s, const WCHAR *nm, VARIANT *v, void *err)
{
    (void)s; (void)nm; (void)err;
    v->vt = VT_I4;
    v->lVal = 4242;
    return S_OK;
}
static HRESULT WINAPI mb_write(void *s, const WCHAR *nm, VARIANT *v)
{
    MockBag *b = (MockBag *)s;
    if (wcsstr(nm, L".x")) b->last_x = v->lVal;
    if (wcsstr(nm, L".y")) b->last_y = v->lVal;
    return S_OK;
}
static const void *k_mb_vtbl[] = { mb_qi, mb_ar, mb_rel, mb_read, mb_write };

static void test_shlwapi_com(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "LoadLibraryA(shlwapi.dll)");
    if (!sh) return;

    typedef HRESULT (__cdecl *fn_pack)(DISPPARAMS *, VARIANT *, UINT, ...);
    typedef HRESULT (WINAPI *fn_getsite)(IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_qs)(IUnknown *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_getclsid)(IUnknown *, GUID *);
    typedef HRESULT (WINAPI *fn_weakqi)(IUnknown *, IUnknown *, const GUID *, void **);
    typedef void    (WINAPI *fn_weakrel)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *fn_pb_rt)(IUnknown *, const WCHAR *, VARIANT *, VARTYPE);
    typedef HRESULT (WINAPI *fn_pb_wpt)(IUnknown *, const WCHAR *, const POINTL *);

    fn_pack    pPack    = (fn_pack)GetProcAddress(sh, "SHPackDispParams");
    fn_getsite pGetSite = (fn_getsite)GetProcAddress(sh, "IUnknown_GetSite");
    fn_qs      pQS      = (fn_qs)GetProcAddress(sh, "IUnknown_QueryService");
    fn_getclsid pGetCid = (fn_getclsid)GetProcAddress(sh, "IUnknown_GetClassID");
    fn_weakqi  pWeakQI  = (fn_weakqi)GetProcAddress(sh, "SHWeakQueryInterface");
    fn_weakrel pWeakRel = (fn_weakrel)GetProcAddress(sh, "SHWeakReleaseInterface");
    fn_pb_rt   pPbRT    = (fn_pb_rt)GetProcAddress(sh, (LPCSTR)493);
    fn_pb_wpt  pPbWpt   = (fn_pb_wpt)GetProcAddress(sh, (LPCSTR)522);
    CHECK(pPack && pGetSite && pQS && pGetCid && pWeakQI && pWeakRel && pPbRT && pPbWpt, "shlwapi exports resolved");

    /* SHPackDispParams RO/NA + happy path */
    DISPPARAMS dp;
    VARIANT vars[2];
    CHECK(pPack((DISPPARAMS *)g_ro_page, vars, 1, VT_I4, 7) == E_INVALIDARG, "SHPackDispParams RO params");
    CHECK(pPack(&dp, (VARIANT *)g_ro_page, 1, VT_I4, 7) == E_INVALIDARG, "SHPackDispParams RO vars");
    CHECK(pPack(&dp, vars, 2, VT_I4, 11, VT_I4, 22) == S_OK && dp.cArgs == 2 && vars[0].lVal == 22 && vars[1].lVal == 11,
          "SHPackDispParams valid");

    /* IUnknown_GetSite / QueryService / GetClassID */
    MockUnk child = { k_mu_vtbl, 1 };
    MockSiteHost host = { k_msh_vtbl, 1, &child };
    CHECK(pGetSite((IUnknown *)&host, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "GetSite RO");
    CHECK(child.refs == 1, "GetSite RO zero ref leak");
    void *got = NULL;
    CHECK(pGetSite((IUnknown *)&host, (const GUID *)g_na_page, &got) == E_INVALIDARG && got == NULL, "GetSite NA iid");
    CHECK(pGetSite((IUnknown *)&host, &IID_IUnknown, &got) == S_OK && got == &child && child.refs == 2, "GetSite valid");
    if (got) IUnknown_Release((IUnknown *)got);

    CHECK(pQS((IUnknown *)&host, &IID_IUnknown, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "QueryService RO");
    CHECK(child.refs == 1, "QueryService RO zero ref leak");
    CHECK(pQS((IUnknown *)&host, (const GUID *)g_na_page, &IID_IUnknown, &got) == E_FAIL && got == NULL, "QueryService NA sid");
    CHECK(pQS((IUnknown *)&host, &IID_IUnknown, &IID_IUnknown, &got) == S_OK && got == &child && child.refs == 2, "QueryService valid");
    if (got) IUnknown_Release((IUnknown *)got);

    CHECK(pGetCid((IUnknown *)&host, (GUID *)g_ro_page) == E_INVALIDARG, "GetClassID RO");

    /* SHWeakQueryInterface / SHWeakReleaseInterface */
    MockUnk outer = { k_mu_vtbl, 2 };
    MockUnk inner = { k_mu_vtbl, 1 };
    CHECK(pWeakQI((IUnknown *)&outer, (IUnknown *)&inner, &IID_IUnknown, (void **)g_ro_page) == E_INVALIDARG, "WeakQI RO");
    CHECK(outer.refs == 2 && inner.refs == 1, "WeakQI RO zero ref leak");
    IUnknown *wout = NULL;
    CHECK(pWeakQI((IUnknown *)&outer, (IUnknown *)&inner, &IID_IUnknown, (void **)&wout) == S_OK &&
          wout == (IUnknown *)&inner && outer.refs == 1 && inner.refs == 2, "WeakQI valid");
    pWeakRel((IUnknown *)&outer, (IUnknown **)g_ro_page);
    pWeakRel((IUnknown *)&outer, &wout);
    CHECK(wout == NULL && outer.refs == 2 && inner.refs == 1, "WeakRel valid");

    /* SHPropertyBag ReadType & WritePOINTL */
    MockBag bag = { k_mb_vtbl, 1, 0, 0 };
    CHECK(pPbRT((IUnknown *)&bag, L"k", (VARIANT *)g_ro_page, VT_I4) == E_INVALIDARG, "PB ReadType RO");
    VARIANT pv; VariantInit(&pv);
    CHECK(pPbRT((IUnknown *)&bag, L"k", &pv, VT_I4) == S_OK && pv.vt == VT_I4 && pv.lVal == 4242, "PB ReadType valid");
    CHECK(pPbWpt((IUnknown *)&bag, L"pt", (const POINTL *)g_na_page) == E_INVALIDARG, "PB WritePOINTL NA");
    POINTL pt = { 13, 29 };
    CHECK(pPbWpt((IUnknown *)&bag, L"pt", &pt) == S_OK && bag.last_x == 13 && bag.last_y == 29, "PB WritePOINTL valid");

    check_ro_untouched("shlwapi_com");
    FreeLibrary(sh);
}

/* ================================================================== 4. ntdll_memstream.cpp */

typedef struct {
    const void *Vtbl;
    LONG RefCount;
    ULONG Flags;
    BYTE *Current;
    BYTE *Begin;
    BYTE *End;
    void *FinalRelease;
    HANDLE ProcessHandle;
} T_RTL_MEMSTREAM;

typedef struct {
    WCHAR *pwcsName;
    DWORD type;
    uint64_t cbSize;
    FILETIME mtime, ctime, atime;
    DWORD grfMode, grfLocksSupported;
    GUID clsid;
    DWORD grfStateBits, reserved;
} T_STATSTG;

static BYTE g_copy_sink[64];
static ULONG g_copy_sink_len;
static HRESULT WINAPI ms_sink_qi(void *s, REFIID r, void **p) { (void)s;(void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_sink_ar(void *s) { (void)s; return 1; }
static ULONG WINAPI ms_sink_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI ms_sink_read(void *s, void *b, ULONG c, ULONG *r) { (void)s;(void)b;(void)c; if (r) *r = 0; return E_NOTIMPL; }
static HRESULT WINAPI ms_sink_write(void *s, const void *b, ULONG c, ULONG *w)
{
    (void)s;
    ULONG n = (g_copy_sink_len + c <= sizeof(g_copy_sink)) ? c : (ULONG)(sizeof(g_copy_sink) - g_copy_sink_len);
    memcpy(g_copy_sink + g_copy_sink_len, b, n);
    g_copy_sink_len += n;
    if (w) *w = n;
    return S_OK;
}
static const void *k_ms_sink_vtbl[14] = { ms_sink_qi, ms_sink_ar, ms_sink_rel, ms_sink_read, ms_sink_write };
static struct { const void *lpVtbl; } g_ms_sink = { k_ms_sink_vtbl };

static void test_ntdll_memstream(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;

    typedef void    (WINAPI *fn_init)(T_RTL_MEMSTREAM *);
    typedef HRESULT (WINAPI *fn_qi)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_copy)(void *, void *, uint64_t, uint64_t *, uint64_t *);
    typedef HRESULT (WINAPI *fn_stat)(void *, T_STATSTG *, DWORD);
    fn_init pInit     = (fn_init)GetProcAddress(nt, "RtlInitMemoryStream");
    fn_init pInitOop  = (fn_init)GetProcAddress(nt, "RtlInitOutOfProcessMemoryStream");
    fn_qi   pQI       = (fn_qi)GetProcAddress(nt, "RtlQueryInterfaceMemoryStream");
    fn_copy pCopy     = (fn_copy)GetProcAddress(nt, "RtlCopyMemoryStreamTo");
    fn_copy pCopyOop  = (fn_copy)GetProcAddress(nt, "RtlCopyOutOfProcessMemoryStreamTo");
    fn_stat pStat     = (fn_stat)GetProcAddress(nt, "RtlStatMemoryStream");
    CHECK(pInit && pInitOop && pQI && pCopy && pCopyOop && pStat, "ntdll memstream exports resolved");

    BYTE data[] = "TitaniaWave36!";
    T_RTL_MEMSTREAM ms;
    memset(&ms, 0xAA, sizeof(ms));
    pInit(&ms);
    ms.RefCount = 1;
    ms.Begin = data;
    ms.Current = data;
    ms.End = data + sizeof(data) - 1;

    CHECK(pQI(&ms, &IID_IUnknown, (void **)g_ro_page) == E_POINTER && ms.RefCount == 1, "MemStream QI RO zero ref leak");
    void *qi_out = NULL;
    CHECK(pQI(&ms, &IID_IUnknown, &qi_out) == S_OK && qi_out == &ms && ms.RefCount == 2, "MemStream QI valid");
    ms.RefCount = 1;

    /* Multi-out non-clobber on RtlCopyMemoryStreamTo */
    uint64_t br = 0x55AA112233445566ULL;
    CHECK(pCopy(&ms, &g_ms_sink, 10, &br, (uint64_t *)g_ro_page) == E_POINTER, "RtlCopyMemoryStreamTo RO BytesWritten");
    CHECK(br == 0x55AA112233445566ULL, "RtlCopyMemoryStreamTo did not clobber BytesRead");

    /* Happy-path copy */
    g_copy_sink_len = 0;
    uint64_t bw = 0;
    CHECK(pCopy(&ms, &g_ms_sink, 14, &br, &bw) == S_OK && br == 14 && bw == 14 &&
          memcmp(g_copy_sink, "TitaniaWave36!", 14) == 0, "RtlCopyMemoryStreamTo valid");

    /* Stat zero-initializes padding bytes */
    T_STATSTG st;
    memset(&st, 0xCC, sizeof(st));
    CHECK(pStat(&ms, (T_STATSTG *)g_ro_page, 1) == E_POINTER, "RtlStatMemoryStream RO");
    CHECK(pStat(&ms, &st, 1) == S_OK && st.type == 2 && st.cbSize == 14, "RtlStatMemoryStream valid");
#ifdef __x86_64__
    /* Verify 4-byte padding between type (+0x08) and cbSize (+0x10) is zeroed. */
    CHECK(*(DWORD *)((BYTE *)&st + 12) == 0, "RtlStatMemoryStream padding zeroed");
#endif

    /* Multi-out non-clobber on RtlCopyOutOfProcessMemoryStreamTo */
    T_RTL_MEMSTREAM oop;
    pInitOop(&oop);
    oop.RefCount = 1;
    oop.Begin = data;
    oop.Current = data;
    oop.End = data + sizeof(data) - 1;
    oop.ProcessHandle = GetCurrentProcess();
    br = 0x778899AABBCCDDEEULL;
    CHECK(pCopyOop(&oop, &g_ms_sink, 5, &br, (uint64_t *)g_ro_page) == E_POINTER, "RtlCopyOop RO BytesWritten");
    CHECK(br == 0x778899AABBCCDDEEULL, "RtlCopyOop did not clobber BytesRead");

    check_ro_untouched("ntdll_memstream");
}

/* ================================================================== 5. combase_proxy_ext.cpp */

static void test_combase_proxy_ext(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase.dll)");
    if (!cb) return;

    typedef HRESULT (WINAPI *fn_init_ext)(const void **, const void **);
    typedef BOOL    (WINAPI *fn_find_if)(const void **, const GUID *, const void **, LONG *);
    typedef HRESULT (WINAPI *fn_dll_gco)(const GUID *, const GUID *, void **, const void **, const GUID *, void *);
    typedef void    (WINAPI *fn_hstr_free)(ULONG *, void **);
    typedef HRESULT (WINAPI *fn_win_create_str)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_qauth)(DWORD *, void **);
    typedef HRESULT (WINAPI *fn_gethook)(void **);
    typedef HRESULT (WINAPI *fn_upd_dcom)(void);

    fn_init_ext      pInitExt = (fn_init_ext)GetProcAddress(cb, "NdrOleInitializeExtension");
    fn_find_if       pFindIf  = (fn_find_if)GetProcAddress(cb, "NdrpFindInterface");
    fn_dll_gco       pDllGco  = (fn_dll_gco)GetProcAddress(cb, "NdrOleDllGetClassObject");
    fn_hstr_free     pHFree64 = (fn_hstr_free)GetProcAddress(cb, "HSTRING_UserFree64");
    fn_win_create_str pCreateH = (fn_win_create_str)GetProcAddress(cb, "WindowsCreateString");
    fn_qauth         pQAuth   = (fn_qauth)GetProcAddress(cb, "CoQueryAuthenticationServices");
    fn_gethook       pGetHook = (fn_gethook)GetProcAddress(cb, "GetHookInterface");
    fn_upd_dcom      pUpdDcom = (fn_upd_dcom)GetProcAddress(cb, "UpdateDCOMSettings");
    CHECK(pInitExt && pFindIf && pDllGco && pHFree64 && pCreateH && pQAuth && pGetHook && pUpdDcom,
          "combase_proxy_ext exports resolved");

    /* NdrOleInitializeExtension multi-out non-clobber & valid */
    const void *ext = (const void *)(uintptr_t)0xdeadbeefu;
    CHECK(pInitExt(&ext, (const void **)g_ro_page) == E_POINTER, "NdrOleInitExt RO ppFwd");
    CHECK(ext == (const void *)(uintptr_t)0xdeadbeefu, "NdrOleInitExt did not clobber ppExt");
    const void *fwd = NULL;
    CHECK(pInitExt(&ext, &fwd) == S_OK && ext != NULL && fwd != NULL, "NdrOleInitExt valid");

    /* NdrpFindInterface multi-out non-clobber */
    const void *info_out = (const void *)(uintptr_t)0x12345678u;
    const void *empty_list[1] = { NULL };
    CHECK(pFindIf(empty_list, &IID_IUnknown, &info_out, (LONG *)g_ro_page) == FALSE, "NdrpFindInterface RO pIndex");
    CHECK(info_out == (const void *)(uintptr_t)0x12345678u, "NdrpFindInterface did not clobber ppInfo");
    LONG idx = 99;
    CHECK(pFindIf(empty_list, &IID_IUnknown, &info_out, &idx) == FALSE && info_out == NULL && idx == 0, "NdrpFindInterface empty list");

    /* NdrOleDllGetClassObject bad pointers */
    CHECK(pDllGco(&IID_IUnknown, &IID_IClassFactory, (void **)g_ro_page, empty_list, NULL, (void *)empty_list) == E_POINTER,
          "NdrOleDllGetClassObject RO ppv");
    void *gco_out = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(pDllGco((const GUID *)g_na_page, &IID_IClassFactory, &gco_out, empty_list, NULL, (void *)empty_list) == E_INVALIDARG &&
          gco_out == NULL, "NdrOleDllGetClassObject NA clsid");

    /* HSTRING_UserFree64 RO + valid */
    ULONG flags = 0;
    pHFree64(&flags, (void **)g_ro_page);
    void *hs = NULL;
    CHECK(pCreateH(L"hello36", 7, &hs) == S_OK && hs != NULL, "WindowsCreateString valid");
    pHFree64(&flags, &hs);
    CHECK(hs == NULL, "HSTRING_UserFree64 freed & nulled");

    /* CoQueryAuthenticationServices multi-out non-clobber & valid */
    DWORD nauth = 0x55AA;
    CHECK(pQAuth(&nauth, (void **)g_ro_page) == E_INVALIDARG && nauth == 0x55AA, "CoQueryAuthSvc RO non-clobber");
    void *asvc = NULL;
    CHECK(pQAuth(&nauth, &asvc) == S_OK && nauth == 2 && asvc != NULL, "CoQueryAuthSvc valid");
    if (asvc) CoTaskMemFree(asvc);

    /* GetHookInterface & UpdateDCOMSettings */
    CHECK(pGetHook((void **)g_ro_page) == E_POINTER, "GetHookInterface RO");
    void *hk = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(pGetHook(&hk) == E_NOINTERFACE && hk == NULL, "GetHookInterface valid");
    CHECK(pUpdDcom() == S_OK, "UpdateDCOMSettings valid");

    check_ro_untouched("combase_proxy_ext");
    FreeLibrary(cb);
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xCC, 4096);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    HRESULT co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=0x%08lx", (unsigned long)co);

    run_with_xmm_guard(test_mshtml_script, "mshtml_script");
    run_with_xmm_guard(test_mlang, "mlang");
    run_with_xmm_guard(test_shlwapi_com, "shlwapi_com");
    run_with_xmm_guard(test_ntdll_memstream, "ntdll_memstream");
    run_with_xmm_guard(test_combase_proxy_ext, "combase_proxy_ext");

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H88_P3_COM36_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H88_P3_COM36_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
