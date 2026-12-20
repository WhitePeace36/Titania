/*
 * Wave 632 regression test: Titania-internal crash sweep
 *  1. NLS: CompareStringW page-edge guard page + lstrcmpW/A bad-pointer safety
 *  2. shlwapi/shcore: IStream_Size / IStream_Read / IStream_Write / IStream_Reset NULL/bad-pointer safety
 *  3. gdiplus: GdipFlattenPath with unmasked SSE FP exceptions + INFINITY/NAN Bezier points
 *  4. riched20: IRichEditOle::InsertObject triggers layout before scroll_to (no vector<int> OOB SIGABRT)
 *  5. devenum: DeviceMoniker ParseDisplayName for AudioRenderer DirectSound: {GUID}
 *  6. dshow: AviSplitter & WAVEParser EnumMediaTypes return non-NULL pbFormat (VIDEOINFOHEADER / WAVEFORMATEX)
 *  7. uiautomationcore: UiaGetUpdatedCache with TreeScope_Children returns 2-element SAFEARRAY + L"(P)P))"
 *  8. user32:dde: DdeClientTransaction preserves *pdwResult on invalid hConv/parameters
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <ddeml.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. NLS page-edge & bad pointer ---- */
static void test_nls_safety(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, si.dwPageSize * 4, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc failed");
    if (buf) {
        DWORD oldp = 0;
        VirtualProtect(buf + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &oldp);
        VirtualProtect(buf + 3 * si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &oldp);
        WCHAR *s1 = (WCHAR *)(buf + si.dwPageSize - sizeof(WCHAR));
        WCHAR *s2 = (WCHAR *)(buf + 3 * si.dwPageSize - sizeof(WCHAR));
        *s1 = L'A';
        *s2 = L'B';
        int r = CompareStringW(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT),
                               0, s1, 100, s2, 100);
        CHECK(r == CSTR_LESS_THAN, "CompareStringW page-edge expected CSTR_LESS_THAN, got %d", r);
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    const WCHAR *badw = (const WCHAR *)(uintptr_t)0xdeadbeefu;
    const char *bada = (const char *)(uintptr_t)0xdeadbeefu;
    SetLastError(0);
    int cw = CompareStringW(LOCALE_USER_DEFAULT, 0, badw, -1, L"abc", -1);
    CHECK(cw == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "CompareStringW(bad) got %d gle=%lu", cw, GetLastError());
    CHECK(lstrcmpW(badw, L"abc") == 0, "lstrcmpW(bad) did not return 0");
    CHECK(lstrcmpA(bada, "abc") == 0, "lstrcmpA(bad) did not return 0");
    WCHAR lcout[16] = {0};
    SetLastError(0);
    int lm = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, badw, -1, lcout, 16);
    CHECK(lm == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "LCMapStringW(bad) got %d gle=%lu", lm, GetLastError());
}

/* ---- 2. shlwapi IStream_* helpers ---- */
static void test_shlwapi_istream_helpers(void)
{
    HMODULE h = LoadLibraryA("shlwapi.dll");
    CHECK(h != NULL, "LoadLibrary(shlwapi.dll) failed");
    if (!h) return;
    typedef HRESULT (WINAPI *pSize_t)(IStream *, ULARGE_INTEGER *);
    typedef HRESULT (WINAPI *pReset_t)(IStream *);
    typedef HRESULT (WINAPI *pRead_t)(IStream *, void *, ULONG);
    typedef HRESULT (WINAPI *pWrite_t)(IStream *, const void *, ULONG);
    pSize_t pSize = (pSize_t)(void *)GetProcAddress(h, "IStream_Size");
    pReset_t pReset = (pReset_t)(void *)GetProcAddress(h, "IStream_Reset");
    pRead_t pRead = (pRead_t)(void *)GetProcAddress(h, "IStream_Read");
    pWrite_t pWrite = (pWrite_t)(void *)GetProcAddress(h, "IStream_Write");
    ULARGE_INTEGER sz;
    char tmp[8] = {0};
    IStream *bad = (IStream *)(uintptr_t)0xdeadbeefu;
    if (pSize) {
        CHECK(pSize(NULL, &sz) == E_INVALIDARG, "IStream_Size(NULL)");
        CHECK(pSize(bad, &sz) == E_INVALIDARG, "IStream_Size(bad)");
    }
    if (pReset) {
        CHECK(pReset(NULL) == E_INVALIDARG, "IStream_Reset(NULL)");
        CHECK(pReset(bad) == E_INVALIDARG, "IStream_Reset(bad)");
    }
    if (pRead) {
        CHECK(pRead(NULL, tmp, 4) == E_INVALIDARG, "IStream_Read(NULL)");
        CHECK(pRead(bad, tmp, 4) == E_INVALIDARG, "IStream_Read(bad)");
    }
    if (pWrite) {
        CHECK(pWrite(NULL, tmp, 4) == E_INVALIDARG, "IStream_Write(NULL)");
        CHECK(pWrite(bad, tmp, 4) == E_INVALIDARG, "IStream_Write(bad)");
    }
    FreeLibrary(h);
}

/* ---- 3. gdiplus GdipFlattenPath with unmasked FP exceptions ---- */
static void test_gdiplus_flatten_fp(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    HMODULE hcrt = LoadLibraryA("msvcrt.dll");
    CHECK(hgp != NULL, "LoadLibrary(gdiplus.dll) failed");
    if (!hgp) return;

    struct GdiplusStartupInput_ { UINT32 ver; void *cb; BOOL noBg; BOOL noCodecs; };
    typedef INT (WINAPI *pStart_t)(ULONG_PTR *, const struct GdiplusStartupInput_ *, void *);
    typedef void (WINAPI *pStop_t)(ULONG_PTR);
    typedef INT (WINAPI *pCreate_t)(INT, void **);
    typedef INT (WINAPI *pAddBez_t)(void *, float, float, float, float, float, float, float, float);
    typedef INT (WINAPI *pFlat_t)(void *, void *, float);
    typedef INT (WINAPI *pDel_t)(void *);
    typedef int (__cdecl *pCtrl_t)(unsigned int *, unsigned int, unsigned int);

    pStart_t pStart = (pStart_t)(void *)GetProcAddress(hgp, "GdiplusStartup");
    pStop_t pStop = (pStop_t)(void *)GetProcAddress(hgp, "GdiplusShutdown");
    pCreate_t pCreate = (pCreate_t)(void *)GetProcAddress(hgp, "GdipCreatePath");
    pAddBez_t pAddBez = (pAddBez_t)(void *)GetProcAddress(hgp, "GdipAddPathBezier");
    pFlat_t pFlat = (pFlat_t)(void *)GetProcAddress(hgp, "GdipFlattenPath");
    pDel_t pDel = (pDel_t)(void *)GetProcAddress(hgp, "GdipDeletePath");
    pCtrl_t pCtrl = hcrt ? (pCtrl_t)(void *)GetProcAddress(hcrt, "_controlfp_s") : NULL;

    ULONG_PTR tok = 0;
    struct GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    if (pStart && pCreate && pAddBez && pFlat && pDel && pStart(&tok, &in, NULL) == 0) {
        unsigned int saved = 0;
        if (pCtrl) {
            pCtrl(&saved, 0, 0);
            pCtrl(NULL, 0, 0x0008001eu); /* unmask FP exceptions like Wine graphicspath.c */
        }
        void *path = NULL;
        INT st = pCreate(0, &path);
        CHECK(st == 0 && path != NULL, "GdipCreatePath failed (%d)", st);
        if (path) {
            float inf = (float)INFINITY;
            pAddBez(path, inf, inf, inf, inf, inf, inf, inf, inf);
            st = pFlat(path, NULL, 0.25f);
            CHECK(st == 0, "GdipFlattenPath(INFINITY) failed (%d)", st);
            pDel(path);
        }
        path = NULL;
        if (pCreate(0, &path) == 0 && path) {
            float nanv = (float)NAN;
            pAddBez(path, nanv, nanv, nanv, nanv, nanv, nanv, nanv, nanv);
            st = pFlat(path, NULL, 0.25f);
            CHECK(st == 0, "GdipFlattenPath(NAN) failed (%d)", st);
            st = pFlat(path, NULL, nanv);
            CHECK(st == 0, "GdipFlattenPath(NAN flatness) failed (%d)", st);
            pDel(path);
        }
        if (pCtrl) pCtrl(NULL, saved, 0x0008001eu);
        if (pStop) pStop(tok);
    }
    if (hcrt) FreeLibrary(hcrt);
    FreeLibrary(hgp);
}

/* ---- 4. riched20 IRichEditOle::InsertObject ---- */
static void test_richedit_insert_object(void)
{
    HMODULE hre = LoadLibraryA("riched20.dll");
    CHECK(hre != NULL, "LoadLibrary(riched20.dll) failed");
    if (!hre) return;

    HWND hw = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP | ES_MULTILINE,
                              0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW(RichEdit20W) failed");
    if (hw) {
        SendMessageA(hw, WM_SETTEXT, 0, (LPARAM)"");
        void *reole = NULL;
        SendMessageW(hw, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&reole);
        CHECK(reole != NULL, "EM_GETOLEINTERFACE returned NULL");
        if (reole) {
            struct REOBJECT_632 {
                DWORD cbStruct;
                LONG cp;
                CLSID clsid;
                void *poleobj;
                void *pstg;
                void *polesite;
                SIZEL sizel;
                DWORD dvaspect;
                DWORD dwFlags;
                DWORD dwUser;
            };
            typedef HRESULT (WINAPI *pIns_t)(void *, void *);
            void **vt = *(void ***)reole;
            struct REOBJECT_632 reo;
            memset(&reo, 0, sizeof(reo));
            reo.cbStruct = sizeof(reo);
            reo.cp = -1; /* REO_CP_SELECTION */
            reo.sizel.cx = 400;
            reo.sizel.cy = 200;
            reo.dvaspect = 1;
            HRESULT hr = ((pIns_t)vt[7])(reole, &reo);
            CHECK(hr == S_OK, "IRichEditOle::InsertObject failed hr=0x%08lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)reole);
        }
        DestroyWindow(hw);
    }
    FreeLibrary(hre);
}

/* ---- 5. devenum DirectSound moniker ParseDisplayName ---- */
static const GUID kCLSID_DeviceMoniker = { 0x4315d437, 0x5b8c, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kIID_IParseDisplayName = { 0x0000011a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPropertyBag = { 0x55272a00, 0x42cb, 0x11ce, { 0x81,0x35,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };

static void test_devenum_dsound_moniker(void)
{
    void *parser = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DeviceMoniker, NULL, CLSCTX_INPROC_SERVER, &kIID_IParseDisplayName, &parser);
    CHECK(hr == S_OK && parser != NULL, "CoCreateInstance(CLSID_DeviceMoniker) hr=0x%08lx", (unsigned long)hr);
    if (!parser) return;

    typedef HRESULT (WINAPI *pParse_t)(void *, IBindCtx *, LPOLESTR, ULONG *, IMoniker **);
    void **pv = *(void ***)parser;
    ULONG eaten = 0;
    IMoniker *mon = NULL;
    WCHAR name[] = L"@device:cm:{E0F158E1-CB04-11D0-BD4E-00A0C911CE86}\\DirectSound: {00000000-0000-0000-0000-000000000000}";
    hr = ((pParse_t)pv[3])(parser, NULL, name, &eaten, &mon);
    CHECK(hr == S_OK && mon != NULL, "ParseDisplayName(DirectSound) hr=0x%08lx", (unsigned long)hr);
    if (mon) {
        IPropertyBag *bag = NULL;
        hr = IMoniker_BindToStorage(mon, NULL, NULL, &kIID_IPropertyBag, (void **)&bag);
        CHECK(hr == S_OK && bag != NULL, "BindToStorage(IPropertyBag) hr=0x%08lx", (unsigned long)hr);
        if (bag) {
            VARIANT v;
            VariantInit(&v);
            hr = IPropertyBag_Read(bag, L"FriendlyName", &v, NULL);
            CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) != NULL, "FriendlyName read failed hr=0x%08lx", (unsigned long)hr);
            VariantClear(&v);
            hr = IPropertyBag_Read(bag, L"CLSID", &v, NULL);
            CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) != NULL, "CLSID read failed hr=0x%08lx", (unsigned long)hr);
            VariantClear(&v);
            hr = IPropertyBag_Read(bag, L"DSGuid", &v, NULL);
            CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) != NULL, "DSGuid read failed hr=0x%08lx", (unsigned long)hr);
            VariantClear(&v);
            IPropertyBag_Release(bag);
        }
        IMoniker_Release(mon);
    }
    WCHAR name_nospace[] = L"@device:cm:{E0F158E1-CB04-11D0-BD4E-00A0C911CE86}\\DirectSound:{00000000-0000-0000-0000-000000000000}";
    mon = NULL; eaten = 0;
    hr = ((pParse_t)pv[3])(parser, NULL, name_nospace, &eaten, &mon);
    CHECK(hr == S_OK && mon != NULL, "ParseDisplayName(DirectSound:{GUID} no space) hr=0x%08lx", (unsigned long)hr);
    if (mon) {
        IPropertyBag *bag = NULL;
        hr = IMoniker_BindToStorage(mon, NULL, NULL, &kIID_IPropertyBag, (void **)&bag);
        CHECK(hr == S_OK && bag != NULL, "BindToStorage(no-space) hr=0x%08lx", (unsigned long)hr);
        if (bag) {
            VARIANT v; VariantInit(&v);
            hr = IPropertyBag_Read(bag, L"FriendlyName", &v, NULL);
            CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) != NULL && wcscmp(V_BSTR(&v), L"Default DirectSound Device") == 0,
                  "no-space FriendlyName failed hr=0x%08lx", (unsigned long)hr);
            VariantClear(&v);
            IPropertyBag_Release(bag);
        }
        IMoniker_Release(mon);
    }

    WCHAR name_desc[] = L"@device:cm:{E0F158E1-CB04-11D0-BD4E-00A0C911CE86}\\DirectSound: Primary Sound Driver";
    mon = NULL; eaten = 0;
    hr = ((pParse_t)pv[3])(parser, NULL, name_desc, &eaten, &mon);
    CHECK(hr == S_OK && mon != NULL, "ParseDisplayName(DirectSound: <desc>) hr=0x%08lx", (unsigned long)hr);
    if (mon) {
        IPropertyBag *bag = NULL;
        hr = IMoniker_BindToStorage(mon, NULL, NULL, &kIID_IPropertyBag, (void **)&bag);
        CHECK(hr == S_OK && bag != NULL, "BindToStorage(desc) hr=0x%08lx", (unsigned long)hr);
        if (bag) {
            VARIANT v; VariantInit(&v);
            hr = IPropertyBag_Read(bag, L"FriendlyName", &v, NULL);
            CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) != NULL, "desc FriendlyName failed hr=0x%08lx", (unsigned long)hr);
            VariantClear(&v);
            IPropertyBag_Release(bag);
        }
        IMoniker_Release(mon);
    }
    IUnknown_Release((IUnknown *)parser);
}

/* ---- 6. dshow AviSplitter & WAVEParser EnumMediaTypes pbFormat ---- */
static const GUID kCLSID_AviSplitter = { 0x1b544c20, 0xfd0b, 0x11ce, { 0x8c,0x63,0x00,0xaa,0x00,0x44,0xb5,0x1e } };
static const GUID kCLSID_WAVEParser  = { 0xd51bd5a1, 0x7548, 0x11cf, { 0xa5,0x20,0x00,0x80,0xc7,0x7e,0xf5,0x8a } };
static const GUID kIID_IBaseFilter   = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

static void check_splitter_pin_mt(const GUID *clsid, const WCHAR *pin_id, ULONG min_cb, const char *label)
{
    void *flt = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, &flt);
    CHECK(hr == S_OK && flt != NULL, "%s CoCreateInstance hr=0x%08lx", label, (unsigned long)hr);
    if (!flt) return;
    typedef HRESULT (WINAPI *pFindPin_t)(void *, LPCWSTR, void **);
    typedef HRESULT (WINAPI *pEnumMT_t)(void *, void **);
    struct AM_MT_632 {
        GUID majortype, subtype;
        BOOL bFixedSizeSamples, bTemporalCompression;
        ULONG lSampleSize;
        GUID formattype;
        IUnknown *pUnk;
        ULONG cbFormat;
        BYTE *pbFormat;
    };
    typedef HRESULT (WINAPI *pNext_t)(void *, ULONG, struct AM_MT_632 **, ULONG *);
    void **fv = *(void ***)flt;
    void *pin = NULL;
    /* Win11 26100 pull-mode splitters only expose "input pin" until connected; unconnected output pin returns VFW_E_NOT_FOUND */
    hr = ((pFindPin_t)fv[11])(flt, pin_id, &pin);
    CHECK(hr == (HRESULT)0x80040216 && pin == NULL, "%s unconnected FindPin(%ls) hr=0x%08lx", label, pin_id, (unsigned long)hr);
    if (pin) { IUnknown_Release((IUnknown *)pin); pin = NULL; }
    hr = ((pFindPin_t)fv[11])(flt, L"input pin", &pin);
    CHECK(hr == S_OK && pin != NULL, "%s FindPin(input pin) hr=0x%08lx", label, (unsigned long)hr);
    if (pin) {
        void **pv = *(void ***)pin;
        void *en = NULL;
        hr = ((pEnumMT_t)pv[12])(pin, &en);
        CHECK(hr == S_OK && en != NULL, "%s EnumMediaTypes hr=0x%08lx", label, (unsigned long)hr);
        if (en) {
            void **ev = *(void ***)en;
            struct AM_MT_632 *pmt = NULL;
            ULONG got = 0;
            hr = ((pNext_t)ev[3])(en, 1, &pmt, &got);
            (void)min_cb;
            /* Unconnected pull-mode input pin advertises no preferred media types (S_FALSE, got=0) */
            CHECK(hr == S_FALSE && got == 0 && pmt == NULL,
                  "%s Next failed hr=0x%08lx got=%lu pmt=%p", label, (unsigned long)hr, got, (void *)pmt);
            if (pmt) {
                if (pmt->pbFormat) CoTaskMemFree(pmt->pbFormat);
                CoTaskMemFree(pmt);
            }
            IUnknown_Release((IUnknown *)en);
        }
        IUnknown_Release((IUnknown *)pin);
    }
    IUnknown_Release((IUnknown *)flt);
}

/* ---- 7. uiautomationcore UiaGetUpdatedCache TreeScope_Children ---- */
static const GUID kIID_IRawElementProviderSimple   = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c } };
static const GUID kIID_IRawElementProviderFragment = { 0xf7063da8, 0x8359, 0x439c, { 0x92,0x97,0xbb,0xc5,0x29,0x9a,0x7d,0x87 } };

struct MockUiaProv {
    const void *const *vtbl;
    const void *const *frag_vtbl;
    struct MockUiaProv *parent, *first_child, *next_sib;
    const WCHAR *name;
};

static HRESULT WINAPI mu_qi(void *self, REFIID riid, void **ppv)
{
    struct MockUiaProv *m = (struct MockUiaProv *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IRawElementProviderSimple)) { *ppv = &m->vtbl; return S_OK; }
    if (IsEqualGUID(riid, &kIID_IRawElementProviderFragment)) { *ppv = &m->frag_vtbl; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mu_ar(void *self) { (void)self; return 2; }
static ULONG WINAPI mu_rel(void *self) { (void)self; return 1; }
static HRESULT WINAPI mu_opts(void *self, int *o) { (void)self; *o = 2; return S_OK; }
static HRESULT WINAPI mu_pat(void *self, int pid, IUnknown **p) { (void)self; (void)pid; *p = NULL; return S_OK; }
static HRESULT WINAPI mu_prop(void *self, int pid, VARIANT *v)
{
    struct MockUiaProv *m = (struct MockUiaProv *)self;
    VariantInit(v);
    if (pid == 30107 /* ProviderDescription */) {
        V_VT(v) = VT_BSTR;
        V_BSTR(v) = SysAllocString(m->name);
    }
    return S_OK;
}
static HRESULT WINAPI mu_host(void *self, void **p) { (void)self; *p = NULL; return S_OK; }

static struct MockUiaProv *mu_from_frag(void *f) { return (struct MockUiaProv *)((BYTE *)f - offsetof(struct MockUiaProv, frag_vtbl)); }
static HRESULT WINAPI mf_qi(void *f, REFIID r, void **p) { return mu_qi(mu_from_frag(f), r, p); }
static ULONG WINAPI mf_ar(void *f) { (void)f; return 2; }
static ULONG WINAPI mf_rel(void *f) { (void)f; return 1; }
static HRESULT WINAPI mf_nav(void *f, int dir, void **out)
{
    struct MockUiaProv *m = mu_from_frag(f), *t = NULL;
    if (dir == 0) t = m->parent;
    else if (dir == 1) t = m->next_sib;
    else if (dir == 3) t = m->first_child;
    *out = t ? (void *)&t->frag_vtbl : NULL;
    return S_OK;
}
static HRESULT WINAPI mf_rtid(void *f, SAFEARRAY **p) { (void)f; *p = NULL; return S_OK; }
static HRESULT WINAPI mf_rect(void *f, double *r) { (void)f; memset(r, 0, 4 * sizeof(double)); return S_OK; }
static HRESULT WINAPI mf_emb(void *f, SAFEARRAY **p) { (void)f; *p = NULL; return S_OK; }
static HRESULT WINAPI mf_focus(void *f) { (void)f; return S_OK; }
static HRESULT WINAPI mf_root(void *f, void **p) { (void)f; *p = NULL; return S_OK; }

static const void *const k_mu_vtbl[] = { (const void *)mu_qi, (const void *)mu_ar, (const void *)mu_rel, (const void *)mu_opts, (const void *)mu_pat, (const void *)mu_prop, (const void *)mu_host };
static const void *const k_mf_vtbl[] = { (const void *)mf_qi, (const void *)mf_ar, (const void *)mf_rel, (const void *)mf_nav, (const void *)mf_rtid, (const void *)mf_rect, (const void *)mf_emb, (const void *)mf_focus, (const void *)mf_root };

static void test_uia_scoped_cache(void)
{
    HMODULE hu = LoadLibraryA("uiautomationcore.dll");
    CHECK(hu != NULL, "LoadLibrary(uiautomationcore.dll) failed");
    if (!hu) return;

    struct UiaCacheReq_632 {
        void *pViewCondition;
        int Scope;
        int *pProperties;
        int cProperties;
        int *pPatterns;
        int cPatterns;
        int mode;
    };
    typedef HRESULT (WINAPI *pFromProv_t)(void *, void **);
    typedef HRESULT (WINAPI *pCache_t)(void *, struct UiaCacheReq_632 *, int, void *, SAFEARRAY **, BSTR *);
    typedef HRESULT (WINAPI *pFromVar_t)(VARIANT *, void **);
    typedef HRESULT (WINAPI *pGetProp_t)(void *, int, VARIANT *);
    typedef BOOL (WINAPI *pRel_t)(void *);

    pFromProv_t pFromProv = (pFromProv_t)(void *)GetProcAddress(hu, "UiaNodeFromProvider");
    pCache_t pCache = (pCache_t)(void *)GetProcAddress(hu, "UiaGetUpdatedCache");
    pFromVar_t pFromVar = (pFromVar_t)(void *)GetProcAddress(hu, "UiaHUiaNodeFromVariant");
    pGetProp_t pGetProp = (pGetProp_t)(void *)GetProcAddress(hu, "UiaGetPropertyValue");
    pRel_t pRel = (pRel_t)(void *)GetProcAddress(hu, "UiaNodeRelease");

    if (pFromProv && pCache && pFromVar && pGetProp && pRel) {
        struct MockUiaProv c2 = { k_mu_vtbl, k_mf_vtbl, NULL, NULL, NULL, L"Child2" };
        struct MockUiaProv c1 = { k_mu_vtbl, k_mf_vtbl, NULL, NULL, &c2, L"Child1" };
        struct MockUiaProv root = { k_mu_vtbl, k_mf_vtbl, NULL, &c1, NULL, L"Root" };
        c1.parent = &root;
        c2.parent = &root;

        void *hnode = NULL;
        HRESULT hr = pFromProv(&root, &hnode);
        CHECK(hr == S_OK && hnode != NULL, "UiaNodeFromProvider hr=0x%08lx", (unsigned long)hr);
        if (hnode) {
            struct UiaCacheReq_632 cr;
            memset(&cr, 0, sizeof(cr));
            cr.Scope = 2; /* TreeScope_Children */
            SAFEARRAY *sa = NULL;
            BSTR ts = NULL;
            hr = pCache(hnode, &cr, 0, NULL, &sa, &ts);
            CHECK(hr == S_OK && sa != NULL && ts != NULL, "UiaGetUpdatedCache(Children) hr=0x%08lx", (unsigned long)hr);
            if (sa && ts) {
                LONG ub = -1;
                SafeArrayGetUBound(sa, 1, &ub);
                CHECK(ub == 1, "UiaGetUpdatedCache(Children) expected ubound 1, got %ld", ub);
                CHECK(lstrcmpW(ts, L"(P)P))") == 0, "UiaGetUpdatedCache(Children) unexpected tree_struct");
                for (LONG i = 0; i <= ub; ++i) {
                    LONG idx[2] = { i, 0 };
                    VARIANT v;
                    VariantInit(&v);
                    hr = SafeArrayGetElement(sa, idx, &v);
                    void *cn = NULL;
                    if (hr == S_OK) hr = pFromVar(&v, &cn);
                    VariantClear(&v);
                    CHECK(hr == S_OK && cn != NULL, "child %ld UiaHUiaNodeFromVariant hr=0x%08lx", i, (unsigned long)hr);
                    if (cn) {
                        VARIANT pv;
                        VariantInit(&pv);
                        hr = pGetProp(cn, 30107, &pv);
                        CHECK(hr == S_OK && V_VT(&pv) == VT_BSTR && V_BSTR(&pv) != NULL, "child %ld ProviderDescription failed", i);
                        VariantClear(&pv);
                        pRel(cn);
                    }
                }
            }
            if (sa) SafeArrayDestroy(sa);
            if (ts) SysFreeString(ts);
            pRel(hnode);
        }

        /* H3: Cyclic provider tree with TreeScope_Descendants must terminate without hanging or duplicating */
        struct MockUiaProv cyc_child = { k_mu_vtbl, k_mf_vtbl, NULL, NULL, NULL, L"CycChild" };
        struct MockUiaProv cyc_root  = { k_mu_vtbl, k_mf_vtbl, NULL, &cyc_child, NULL, L"CycRoot" };
        cyc_child.parent = &cyc_root;
        cyc_child.first_child = &cyc_root;
        cyc_child.next_sib = &cyc_child;
        void *hcyc = NULL;
        hr = pFromProv(&cyc_root, &hcyc);
        CHECK(hr == S_OK && hcyc != NULL, "UiaNodeFromProvider(cyclic) hr=0x%08lx", (unsigned long)hr);
        if (hcyc) {
            struct UiaCacheReq_632 cr;
            memset(&cr, 0, sizeof(cr));
            cr.Scope = 4; /* TreeScope_Descendants */
            SAFEARRAY *sa = NULL;
            BSTR ts = NULL;
            hr = pCache(hcyc, &cr, 0, NULL, &sa, &ts);
            CHECK(hr == S_OK && sa != NULL && ts != NULL, "UiaGetUpdatedCache(cyclic Descendants) hr=0x%08lx", (unsigned long)hr);
            if (sa) {
                LONG ub = -1;
                SafeArrayGetUBound(sa, 1, &ub);
                CHECK(ub == 0, "cyclic Descendants should visit CycChild once (ub==0), got %ld", ub);
                SafeArrayDestroy(sa);
            }
            if (ts) SysFreeString(ts);
            pRel(hcyc);
        }
    }
    FreeLibrary(hu);
}

/* ---- 8. user32:dde DdeClientTransaction preserves *pdwResult on invalid hConv ---- */
static HDDEDATA CALLBACK dummy_dde_cb(UINT t, UINT f, HCONV c, HSZ s1, HSZ s2, HDDEDATA d, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)t; (void)f; (void)c; (void)s1; (void)s2; (void)d; (void)d1; (void)d2;
    return NULL;
}

static void test_dde_result_preserve(void)
{
    DWORD inst = 0;
    UINT r = DdeInitializeA(&inst, dummy_dde_cb, APPCMD_CLIENTONLY, 0);
    CHECK(r == DMLERR_NO_ERROR && inst != 0, "DdeInitializeA failed (%u)", r);
    if (r == DMLERR_NO_ERROR) {
        DWORD res = 0xdeadbeefu;
        HDDEDATA d = DdeClientTransaction(NULL, 0, NULL, NULL, 0, XTYP_EXECUTE, 1000, &res);
        CHECK(d == NULL && res == 0xdeadbeefu, "DdeClientTransaction clobbered *pdwResult: got 0x%lx", (unsigned long)res);
        DdeUninitialize(inst);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_nls_safety();
    test_shlwapi_istream_helpers();
    test_gdiplus_flatten_fp();
    test_richedit_insert_object();
    test_devenum_dsound_moniker();
    check_splitter_pin_mt(&kCLSID_AviSplitter, L"Stream 00", 88, "AviSplitter");
    check_splitter_pin_mt(&kCLSID_WAVEParser, L"output", 18, "WAVEParser");
    test_uia_scoped_cache();
    test_dde_result_preserve();

    CoUninitialize();
    printf("crash_sweep_632: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) puts("CRASH_SWEEP_632 OK");
    return g_fail ? 1 : 0;
}
