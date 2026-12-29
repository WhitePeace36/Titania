/*
 * test_h38_p1_p2ws_ddraw_1440.c — Hunt 37+38 P1 WebScript + DDraw + Hot gettid regression test
 * (dual-arch x86_64 & i386):
 *   1. p2_web_script_classes (H38-SAT-05): ScriptDispatchObj::InvokeEx external dispatch fwd_args
 *      normal multi-arg call + repeated guest SEH unwinds across AppCall (zero leak/crash).
 *   2. p2_web_script_classes (H37-AV-05): JScript for-in enumeration over guest IDispatchEx
 *      normal path + repeated SEH unwinds inside GetMemberName/GetNextDispID (zero COM ref leak).
 *   3. p2_web_script_classes (H38-SAT-03): OOM-safe try_vec_grow / try_str_reset_resize in
 *      SAXXMLReader60::parse (huge SAFEARRAY) and MsitMonikerObj::Load (huge char count + SEH unwind).
 *   4. p2_web_script_classes (H37-UNIFY-03): ScriptletClassFactory::CreateInstance post-AppCall
 *      *riid TOCTOU safety under concurrent PAGE_NOACCESS toggling + normal invocation.
 *   5. ddraw (H37-SC-08): from_wrapper() dynamic known_path cache on >= 512-byte Z: path with
 *      native d7vk wrapper (ddwrap/ddraw.dll) returning IDirect3D7 across repeated calls.
 *   6. avrt & cxa_guard (H38-PU-05): fork-safe TLS-cached tid in AvSetMmThreadCharacteristicsW /
 *      AvSetMmThreadPriority / AvRevertMmThreadCharacteristics across concurrent threads.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <avrt.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0483814u

static jmp_buf g_jb;
static volatile LONG g_armed = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (!g_armed || ep->ExceptionRecord->ExceptionCode != TEST_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define CATCH_EXC(call) __extension__({ int caught_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else caught_ = 1; g_armed = 0; caught_; })

static const GUID CLSID_JScript_       = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID CLSID_VBScript_      = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID IID_IActiveScript_   = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID IID_IActiveScriptParse_ = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID IID_IActiveScriptParse_ = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
static const GUID IID_IActiveScriptSite_ = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID IID_IDispatchEx_     = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9 } };
static const GUID CLSID_SAXXMLReader60_= { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID IID_ISAXXMLReader_   = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81, 0xC0, 0xCD, 0xC7, 0xBD, 0x2A, 0x08, 0x02 } };
static const GUID CLSID_MSITStore_     = { 0x9D148290, 0xB9C8, 0x11D0, { 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6 } };
static const GUID IID_IDirectDraw7_    = { 0x15E65EC0, 0x3B9C, 0x11D2, { 0xB9, 0x2F, 0x00, 0x60, 0x97, 0x97, 0xEA, 0x5B } };
static const GUID IID_IDirect3D7_      = { 0xF5049E77, 0x4861, 0x11D2, { 0xA4, 0x07, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0xA8 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* ---- Minimal ActiveScript / IDispatchEx / ISAXXMLReader C vtables ---- */

typedef struct IActiveScript_c IActiveScript_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_c *);
    ULONG   (WINAPI *Release)(IActiveScript_c *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_c *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_c *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_c *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_c *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_c *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_c *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_c *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_c *, LPCOLESTR, IDispatch **);
} IActiveScriptVtbl_c;
struct IActiveScript_c { const IActiveScriptVtbl_c *lpVtbl; };

typedef struct IActiveScriptParse_c IActiveScriptParse_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_c *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_c *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_c *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_c;
struct IActiveScriptParse_c { const IActiveScriptParseVtbl_c *lpVtbl; };

typedef struct IDispatchEx_c IDispatchEx_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispatchEx_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispatchEx_c *);
    ULONG   (WINAPI *Release)(IDispatchEx_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDispatchEx_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDispatchEx_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IDispatchEx_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDispatchEx_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(IDispatchEx_c *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(IDispatchEx_c *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, IServiceProvider *);
    HRESULT (WINAPI *DeleteMemberByName)(IDispatchEx_c *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(IDispatchEx_c *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(IDispatchEx_c *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(IDispatchEx_c *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(IDispatchEx_c *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(IDispatchEx_c *, IUnknown **);
} IDispatchExVtbl_c;
struct IDispatchEx_c { const IDispatchExVtbl_c *lpVtbl; };

typedef struct ISAXXMLReader_c ISAXXMLReader_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXXMLReader_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXXMLReader_c *);
    ULONG   (WINAPI *Release)(ISAXXMLReader_c *);
    HRESULT (WINAPI *getFeature)(ISAXXMLReader_c *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(ISAXXMLReader_c *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(ISAXXMLReader_c *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(ISAXXMLReader_c *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(ISAXXMLReader_c *, IUnknown **);
    HRESULT (WINAPI *putEntityResolver)(ISAXXMLReader_c *, IUnknown *);
    HRESULT (WINAPI *getContentHandler)(ISAXXMLReader_c *, IUnknown **);
    HRESULT (WINAPI *putContentHandler)(ISAXXMLReader_c *, IUnknown *);
    HRESULT (WINAPI *getDTDHandler)(ISAXXMLReader_c *, IUnknown **);
    HRESULT (WINAPI *putDTDHandler)(ISAXXMLReader_c *, IUnknown *);
    HRESULT (WINAPI *getErrorHandler)(ISAXXMLReader_c *, IUnknown **);
    HRESULT (WINAPI *putErrorHandler)(ISAXXMLReader_c *, IUnknown *);
    HRESULT (WINAPI *getBaseURL)(ISAXXMLReader_c *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(ISAXXMLReader_c *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(ISAXXMLReader_c *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(ISAXXMLReader_c *, const WCHAR *);
    HRESULT (WINAPI *parse)(ISAXXMLReader_c *, VARIANT);
    HRESULT (WINAPI *parseURL)(ISAXXMLReader_c *, const WCHAR *);
} ISAXXMLReaderVtbl_c;
struct ISAXXMLReader_c { const ISAXXMLReaderVtbl_c *lpVtbl; };

/* =========================================================================
 * 1 & 2. p2_web_script_classes: H38-SAT-05 (fwd_args unwind) & H37-AV-05 (for-in unwind)
 * ========================================================================= */

typedef struct {
    const IDispatchExVtbl_c *lpVtbl;
    LONG refs;
    int throw_on_invoke;
    int throw_on_enum;
    int throw_on_release;
    LONG release_calls;
    int return_throw_arr;
    int last_arg_sum;
    UINT last_arg_cnt;
    void *arr_elem;
} GuestDispObj;

static HRESULT WINAPI gd_qi(IDispatchEx_c *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &IID_IUnknown) || guid_eq(riid, &IID_IDispatch) || guid_eq(riid, &IID_IDispatchEx_)) {
        iface->lpVtbl->AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gd_addref(IDispatchEx_c *iface)
{
    GuestDispObj *o = (GuestDispObj *)iface;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI gd_release(IDispatchEx_c *iface)
{
    GuestDispObj *o = (GuestDispObj *)iface;
    LONG r = InterlockedDecrement(&o->refs);
    InterlockedIncrement(&o->release_calls);
    if (o->throw_on_release && r == 1) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI gd_gtic(IDispatchEx_c *iface, UINT *n) { (void)iface; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI gd_gti(IDispatchEx_c *iface, UINT i, LCID l, ITypeInfo **t) { (void)iface; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI gd_gion(IDispatchEx_c *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id)
{
    (void)iface; (void)r; (void)l;
    if (c >= 1 && n && n[0] && id) {
        if (lstrcmpiW(n[0], L"getThrowArr") == 0) { id[0] = 701; return S_OK; }
        if (lstrcmpiW(n[0], L"longMethodNameExceedingSso") == 0) { id[0] = 702; return S_OK; }
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI gd_invoke_common(GuestDispObj *o, DISPID id, DISPPARAMS *pdp, VARIANT *res)
{
    if (id == 701 && o->return_throw_arr && o->arr_elem && res) {
        SAFEARRAYBOUND b = { 1, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_DISPATCH, 1, &b);
        if (!sa) return E_OUTOFMEMORY;
        LONG idx = 0;
        SafeArrayPutElement(sa, &idx, o->arr_elem);
        VariantInit(res);
        res->vt = VT_ARRAY | VT_DISPATCH;
        res->parray = sa;
        return S_OK;
    }
    if (id == 702 || o->throw_on_invoke) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    int sum = 0;
    UINT cnt = 0;
    if (pdp && pdp->rgvarg) {
        for (UINT i = 0; i < pdp->cArgs; i++) {
            if (pdp->rgvarg[i].vt == VT_I4) { sum += pdp->rgvarg[i].lVal; cnt++; }
        }
    }
    o->last_arg_sum = sum;
    o->last_arg_cnt = cnt;
    if (res) {
        VariantInit(res);
        res->vt = VT_I4;
        res->lVal = sum;
    }
    return S_OK;
}
static HRESULT WINAPI gd_invoke(IDispatchEx_c *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *pdp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)f; (void)ei; (void)ae;
    return gd_invoke_common((GuestDispObj *)iface, id, pdp, res);
}
static HRESULT WINAPI gd_getdispid(IDispatchEx_c *iface, BSTR name, DWORD f, DISPID *pid)
{
    (void)iface; (void)f;
    if (name && pid) {
        if (lstrcmpiW(name, L"getThrowArr") == 0) { *pid = 701; return S_OK; }
        if (lstrcmpiW(name, L"longMethodNameExceedingSso") == 0) { *pid = 702; return S_OK; }
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI gd_invokeex(IDispatchEx_c *iface, DISPID id, LCID l, WORD f, DISPPARAMS *pdp, VARIANT *res, EXCEPINFO *ei, IServiceProvider *sp)
{
    (void)l; (void)f; (void)ei; (void)sp;
    return gd_invoke_common((GuestDispObj *)iface, id, pdp, res);
}
static HRESULT WINAPI gd_delname(IDispatchEx_c *iface, BSTR n, DWORD f) { (void)iface; (void)n; (void)f; return S_OK; }
static HRESULT WINAPI gd_delid(IDispatchEx_c *iface, DISPID id) { (void)iface; (void)id; return S_OK; }
static HRESULT WINAPI gd_getprops(IDispatchEx_c *iface, DISPID id, DWORD f, DWORD *p) { (void)iface; (void)id; (void)f; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI gd_getname(IDispatchEx_c *iface, DISPID id, BSTR *out)
{
    GuestDispObj *o = (GuestDispObj *)iface;
    if (o->throw_on_enum && id == 2) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    static const WCHAR *names[3] = { L"alpha", L"beta", L"gamma" };
    if (id < 1 || id > 3) return DISP_E_MEMBERNOTFOUND;
    *out = SysAllocString(names[id - 1]);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI gd_nextid(IDispatchEx_c *iface, DWORD f, DISPID id, DISPID *pid)
{
    (void)iface; (void)f;
    if (id == -1) { *pid = 1; return S_OK; }
    if (id >= 1 && id < 3) { *pid = id + 1; return S_OK; }
    return S_FALSE;
}
static HRESULT WINAPI gd_nsparent(IDispatchEx_c *iface, IUnknown **p) { (void)iface; if (p) *p = NULL; return E_NOTIMPL; }

static const IDispatchExVtbl_c g_gd_vtbl = {
    gd_qi, gd_addref, gd_release,
    gd_gtic, gd_gti, gd_gion, gd_invoke,
    gd_getdispid, gd_invokeex, gd_delname, gd_delid,
    gd_getprops, gd_getname, gd_nextid, gd_nsparent
};

typedef struct TestSite TestSite;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestSite *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestSite *);
    ULONG   (WINAPI *Release)(TestSite *);
    HRESULT (WINAPI *GetLCID)(TestSite *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(TestSite *, LPCOLESTR, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (WINAPI *GetDocVersionString)(TestSite *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(TestSite *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(TestSite *, LONG);
    HRESULT (WINAPI *OnScriptError)(TestSite *, IUnknown *);
    HRESULT (WINAPI *OnEnterScript)(TestSite *);
    HRESULT (WINAPI *OnLeaveScript)(TestSite *);
} TestSiteVtbl;
struct TestSite {
    const TestSiteVtbl *lpVtbl;
    LONG refs;
    GuestDispObj *item;
};

static HRESULT WINAPI ts_qi(TestSite *s, REFIID r, void **out)
{
    if (guid_eq(r, &IID_IUnknown) || guid_eq(r, &IID_IActiveScriptSite_)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(TestSite *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ts_release(TestSite *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ts_getlcid(TestSite *s, LCID *p) { (void)s; *p = 0x0409; return S_OK; }
static HRESULT WINAPI ts_getitem(TestSite *s, LPCOLESTR name, DWORD mask, IUnknown **unk, ITypeInfo **ti)
{
    if (ti) *ti = NULL;
    if (unk) *unk = NULL;
    if (name && lstrcmpiW(name, L"hostObj") == 0 && (mask & 1) && unk) {
        gd_addref((IDispatchEx_c *)s->item);
        *unk = (IUnknown *)s->item;
        return S_OK;
    }
    return 0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
}
static HRESULT WINAPI ts_getver(TestSite *s, BSTR *v) { (void)s; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ts_onterm(TestSite *s, const VARIANT *r, const EXCEPINFO *e) { (void)s; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI ts_onstate(TestSite *s, LONG st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI ts_onerr(TestSite *s, IUnknown *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI ts_onenter(TestSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ts_onleave(TestSite *s) { (void)s; return S_OK; }

static const TestSiteVtbl g_ts_vtbl = {
    ts_qi, ts_addref, ts_release, ts_getlcid, ts_getitem,
    ts_getver, ts_onterm, ts_onstate, ts_onerr, ts_onenter, ts_onleave
};

static void test_script_unwind_and_forin(void)
{
    GuestDispObj gdo = { &g_gd_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, NULL };
    GuestDispObj arr_elem = { &g_gd_vtbl, 1, 0, 0, 1, 0, 0, 0, 0, NULL };
    gdo.arr_elem = &arr_elem;
    TestSite site = { &g_ts_vtbl, 1, &gdo };
    IActiveScript_c *eng = NULL;
    IActiveScriptParse_c *prs = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_JScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_, (void **)&eng);
    CHECK(SUCCEEDED(hr) && eng != NULL, "CoCreateInstance JScript hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !eng) return;

    hr = eng->lpVtbl->QueryInterface(eng, &IID_IActiveScriptParse_, (void **)&prs);
    CHECK(SUCCEEDED(hr) && prs != NULL, "QI IActiveScriptParse hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !prs) { eng->lpVtbl->Release(eng); return; }

    CHECK(SUCCEEDED(eng->lpVtbl->SetScriptSite(eng, &site)), "SetScriptSite");
    CHECK(SUCCEEDED(prs->lpVtbl->InitNew(prs)), "InitNew");
    CHECK(SUCCEEDED(eng->lpVtbl->AddNamedItem(eng, L"hostObj", 0x02u /* SCRIPTITEM_ISVISIBLE */)), "AddNamedItem");
    CHECK(SUCCEEDED(eng->lpVtbl->SetScriptState(eng, 1 /* SCRIPTSTATE_STARTED */)), "SetScriptState");

    /* H38-SAT-05: Bind hostObj onto ScriptDispatchObj global property and call via IDispatchEx::InvokeEx */
    hr = prs->lpVtbl->ParseScriptText(prs, L"var extFn = hostObj;", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    CHECK(SUCCEEDED(hr), "ParseScriptText extFn hr=0x%lx", (unsigned long)hr);

    IDispatch *gdisp = NULL;
    hr = eng->lpVtbl->GetScriptDispatch(eng, NULL, &gdisp);
    CHECK(SUCCEEDED(hr) && gdisp != NULL, "GetScriptDispatch hr=0x%lx", (unsigned long)hr);
    IDispatchEx_c *gdex = NULL;
    if (gdisp) hr = gdisp->lpVtbl->QueryInterface(gdisp, &IID_IDispatchEx_, (void **)&gdex);
    CHECK(SUCCEEDED(hr) && gdex != NULL, "QI IDispatchEx hr=0x%lx", (unsigned long)hr);

    if (gdex) {
        BSTR bname = SysAllocString(L"extFn");
        DISPID fid = -1;
        hr = gdex->lpVtbl->GetDispID(gdex, bname, 0, &fid);
        SysFreeString(bname);
        CHECK(SUCCEEDED(hr), "GetDispID extFn hr=0x%lx", (unsigned long)hr);

        VARIANT args[4];
        for (int i = 0; i < 4; i++) { VariantInit(&args[i]); args[i].vt = VT_I4; args[i].lVal = (i + 1) * 10; }
        DISPPARAMS dp = { args, NULL, 4, 0 };
        VARIANT res; VariantInit(&res);
        gdo.throw_on_invoke = 0;
        hr = gdex->lpVtbl->InvokeEx(gdex, fid, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(SUCCEEDED(hr) && res.vt == VT_I4 && res.lVal == 100 && gdo.last_arg_cnt == 4,
              "InvokeEx normal hr=0x%lx vt=%u val=%ld cnt=%u", (unsigned long)hr, (unsigned)res.vt, (long)res.lVal, gdo.last_arg_cnt);
        VariantClear(&res);

        /* SEH unwind inside external Invoke (fwd_args must be heap-boxed under UnwindUndo) */
        gdo.throw_on_invoke = 1;
        LONG refs_before = gdo.refs;
        int caught_all = 1;
        for (int it = 0; it < 40; it++) {
            int c = CATCH_EXC(gdex->lpVtbl->InvokeEx(gdex, fid, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL));
            if (!c) { caught_all = 0; break; }
        }
        CHECK(caught_all, "H38-SAT-05 fwd_args SEH unwind caught 40/40");
        CHECK(gdo.refs == refs_before, "H38-SAT-05 external disp refs conserved (%ld vs %ld)", (long)gdo.refs, (long)refs_before);
        gdo.throw_on_invoke = 0;

        /* Unchecked / huge guest cArgs rejected cleanly */
        DISPPARAMS bad_dp = { args, NULL, 0x3FFFFFFFu, 0 };
        hr = gdex->lpVtbl->InvokeEx(gdex, fid, 0, DISPATCH_METHOD, &bad_dp, &res, NULL, NULL);
        CHECK(FAILED(hr), "huge cArgs must fail cleanly, hr=0x%lx", (unsigned long)hr);

        gdex->lpVtbl->Release(gdex);
    }
    if (gdisp) gdisp->lpVtbl->Release(gdisp);

    /* H37-AV-05: for-in enumeration normal path */
    gdo.throw_on_enum = 0;
    hr = prs->lpVtbl->ParseScriptText(prs,
        L"var out = ''; for (var k in hostObj) { out += k + ','; }",
        NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    CHECK(SUCCEEDED(hr), "for-in stmt hr=0x%lx", (unsigned long)hr);
    VARIANT r; VariantInit(&r);
    hr = prs->lpVtbl->ParseScriptText(prs, L"out",
        NULL, NULL, NULL, 0, 0, 0x20u /* SCRIPTTEXT_ISEXPRESSION */, &r, NULL);
    CHECK(SUCCEEDED(hr) && r.vt == VT_BSTR && r.bstrVal && lstrcmpW(r.bstrVal, L"alpha,beta,gamma,") == 0,
          "for-in normal hr=0x%lx vt=%u", (unsigned long)hr, (unsigned)r.vt);
    VariantClear(&r);

    /* H37-AV-05: for-in SEH unwind inside GetMemberName (lhs, keys, obj, dex must unwind without leak) */
    gdo.throw_on_enum = 1;
    LONG refs_enum_before = gdo.refs;
    int enum_caught_all = 1;
    for (int it = 0; it < 30; it++) {
        int c = CATCH_EXC(prs->lpVtbl->ParseScriptText(prs,
            L"var u = ''; for (var k in hostObj) { u += k; }",
            NULL, NULL, NULL, 0, 0, 0, NULL, NULL));
        if (!c) { enum_caught_all = 0; break; }
    }
    CHECK(enum_caught_all, "H37-AV-05 for-in SEH unwind caught 30/30");
    CHECK(gdo.refs == refs_enum_before, "H37-AV-05 for-in obj/dex refs conserved (%ld vs %ld)",
          (long)gdo.refs, (long)refs_enum_before);
    gdo.throw_on_enum = 0;

    /* Review #1: for-in over VT_ARRAY|VT_DISPATCH whose element Release() raises SEH during VariantClear
     * must detach fis->obj first so ForInState::drop never double-clears/UAFs the SAFEARRAY. */
    gdo.return_throw_arr = 1;
    arr_elem.throw_on_release = 1;
    arr_elem.release_calls = 0;
    LONG elem_refs_before = arr_elem.refs;
    int arr_caught = CATCH_EXC(prs->lpVtbl->ParseScriptText(prs,
        L"for (var k in hostObj.getThrowArr()) {}",
        NULL, NULL, NULL, 0, 0, 0, NULL, NULL));
    CHECK(arr_caught == 1, "for-in VT_ARRAY VariantClear SEH unwind caught");
    CHECK(arr_elem.refs == elem_refs_before && arr_elem.release_calls == 1,
          "for-in VT_ARRAY single release only (refs=%ld want=%ld rel_calls=%ld)",
          (long)arr_elem.refs, (long)elem_refs_before, (long)arr_elem.release_calls);
    gdo.return_throw_arr = 0;
    arr_elem.throw_on_release = 0;

    /* Review #2: for-in with >SSO RHS string raising SEH during script_eval_expr (rhs boxed in ForInState) */
    int rhs_caught_all = 1;
    for (int it = 0; it < 20; it++) {
        if (!CATCH_EXC(prs->lpVtbl->ParseScriptText(prs,
            L"for (var k in hostObj.longMethodNameExceedingSso()) {}",
            NULL, NULL, NULL, 0, 0, 0, NULL, NULL))) { rhs_caught_all = 0; break; }
    }
    CHECK(rhs_caught_all, "for-in >SSO RHS SEH unwind caught 20/20");

    eng->lpVtbl->Close(eng);
    prs->lpVtbl->Release(prs);
    eng->lpVtbl->Release(eng);

    /* Review #3: VBScript class SAFEARRAY indexed get/put with throwing index object (tt::BoxVec<LONG> idxs) */
    IActiveScript_c *veng = NULL;
    IActiveScriptParse_c *vprs = NULL;
    hr = CoCreateInstance(&CLSID_VBScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_, (void **)&veng);
    CHECK(SUCCEEDED(hr) && veng != NULL, "CoCreateInstance VBScript hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && veng) {
        hr = veng->lpVtbl->QueryInterface(veng, &IID_IActiveScriptParse_, (void **)&vprs);
        CHECK(SUCCEEDED(hr) && vprs != NULL, "VBScript QI Parse hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && vprs) {
            CHECK(SUCCEEDED(veng->lpVtbl->SetScriptSite(veng, &site)), "VBScript SetScriptSite");
            CHECK(SUCCEEDED(vprs->lpVtbl->InitNew(vprs)), "VBScript InitNew");
            CHECK(SUCCEEDED(veng->lpVtbl->SetScriptState(veng, 1)), "VBScript SetScriptState");
            hr = vprs->lpVtbl->ParseScriptText(vprs,
                L"Class BoxArr\r\nPublic a\r\nPrivate Sub Class_Initialize()\r\nDim t(2)\r\nt(0) = 11\r\na = t\r\nEnd Sub\r\nEnd Class\r\nDim inst\r\nSet inst = New BoxArr\r\n",
                NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
            CHECK(SUCCEEDED(hr), "VBScript Class BoxArr hr=0x%lx", (unsigned long)hr);
            VARIANT iv; VariantInit(&iv);
            hr = vprs->lpVtbl->ParseScriptText(vprs, L"inst", NULL, NULL, NULL, 0, 0, 0x20u, &iv, NULL);
            CHECK(SUCCEEDED(hr) && iv.vt == VT_DISPATCH && iv.pdispVal != NULL, "VBScript get inst hr=0x%lx vt=%u", (unsigned long)hr, (unsigned)iv.vt);
            if (SUCCEEDED(hr) && iv.vt == VT_DISPATCH && iv.pdispVal) {
                IDispatchEx_c *cdex = NULL;
                hr = iv.pdispVal->lpVtbl->QueryInterface(iv.pdispVal, &IID_IDispatchEx_, (void **)&cdex);
                CHECK(SUCCEEDED(hr) && cdex != NULL, "VBScript inst QI IDispatchEx hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && cdex) {
                    BSTR ba = SysAllocString(L"a");
                    DISPID aid = -1;
                    hr = cdex->lpVtbl->GetDispID(cdex, ba, 0, &aid);
                    SysFreeString(ba);
                    CHECK(SUCCEEDED(hr), "VBScript GetDispID a hr=0x%lx", (unsigned long)hr);
                    GuestDispObj bad_idx = { &g_gd_vtbl, 1, 1, 0, 0, 0, 0, 0, 0, NULL };
                    VARIANT get_args[1]; VariantInit(&get_args[0]);
                    get_args[0].vt = VT_DISPATCH; get_args[0].pdispVal = (IDispatch *)&bad_idx;
                    DISPPARAMS gdp = { get_args, NULL, 1, 0 };
                    VARIANT gres; VariantInit(&gres);
                    int get_caught = 1;
                    for (int it = 0; it < 20; it++) {
                        if (!CATCH_EXC(cdex->lpVtbl->InvokeEx(cdex, aid, 0, DISPATCH_PROPERTYGET, &gdp, &gres, NULL, NULL))) { get_caught = 0; break; }
                    }
                    CHECK(get_caught, "VBS SAFEARRAY get BoxVec<LONG> SEH unwind caught 20/20");

                    VARIANT put_args[2];
                    VariantInit(&put_args[0]); put_args[0].vt = VT_I4; put_args[0].lVal = 99;
                    VariantInit(&put_args[1]); put_args[1].vt = VT_DISPATCH; put_args[1].pdispVal = (IDispatch *)&bad_idx;
                    DISPID put_named = DISPID_PROPERTYPUT;
                    DISPPARAMS pdp = { put_args, &put_named, 2, 1 };
                    int put_caught = 1;
                    for (int it = 0; it < 20; it++) {
                        if (!CATCH_EXC(cdex->lpVtbl->InvokeEx(cdex, aid, 0, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL))) { put_caught = 0; break; }
                    }
                    CHECK(put_caught, "VBS SAFEARRAY put BoxVec<LONG> SEH unwind caught 20/20");
                    cdex->lpVtbl->Release(cdex);
                }
            }
            VariantClear(&iv);
            veng->lpVtbl->Close(veng);
            vprs->lpVtbl->Release(vprs);
        }
        veng->lpVtbl->Release(veng);
    }
}

/* =========================================================================
 * 3. p2_web_script_classes (H38-SAT-03): SAXXMLReader60 huge SAFEARRAY + MsitMonikerObj::Load
 * ========================================================================= */

typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0 = huge chars, 1 = SEH on 2nd Read */
    int call_no;
} FakeStream;

static HRESULT WINAPI fs_qi(IStream *s, REFIID r, void **out)
{
    if (guid_eq(r, &IID_IUnknown) || guid_eq(r, &IID_ISequentialStream) || guid_eq(r, &IID_IStream)) {
        InterlockedIncrement(&((FakeStream *)s)->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((FakeStream *)s)->refs); }
static ULONG WINAPI fs_release(IStream *s) { return (ULONG)InterlockedDecrement(&((FakeStream *)s)->refs); }
static HRESULT WINAPI fs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    FakeStream *fs = (FakeStream *)s;
    fs->call_no++;
    if (fs->call_no == 1 && cb == sizeof(ULONG)) {
        ULONG chars = (fs->mode == 0) ? 0x7FFFFFFFu : 2048u;
        memcpy(pv, &chars, sizeof(ULONG));
        if (pcbRead) *pcbRead = sizeof(ULONG);
        return S_OK;
    }
    if (fs->mode == 1) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI fs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten) { (void)s; (void)pv; (void)cb; (void)pcbWritten; return E_NOTIMPL; }
static HRESULT WINAPI fs_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fs_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fs_commit(IStream *s, DWORD f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI fs_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI fs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fs_clone(IStream *s, IStream **p) { (void)s; (void)p; return E_NOTIMPL; }

static const IStreamVtbl g_fs_vtbl = {
    fs_qi, fs_addref, fs_release, fs_read, fs_write, fs_seek, fs_setsize,
    fs_copyto, fs_commit, fs_revert, fs_lock, fs_unlock, fs_stat, fs_clone
};

static void test_sax_and_msit_oom(void)
{
    ISAXXMLReader_c *rdr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SAXXMLReader60_, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader_, (void **)&rdr);
    CHECK(SUCCEEDED(hr) && rdr != NULL, "CoCreateInstance SAXXMLReader60 hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rdr) {
        SAFEARRAY sa;
        memset(&sa, 0, sizeof(sa));
        sa.cDims = 1;
        sa.cbElements = 1;
        sa.pvData = (void *)(uintptr_t)0x1000;
#ifdef _WIN64
        sa.rgsabound[0].cElements = 4096u;
#else
        /* On i386, > PTRDIFF_MAX must fail try_str_reset_resize with E_OUTOFMEMORY without std::abort */
        sa.rgsabound[0].cElements = 0x80000000u;
#endif
        sa.rgsabound[0].lLbound = 0;
        VARIANT v; VariantInit(&v);
        v.vt = VT_ARRAY | VT_UI1;
        v.parray = &sa;
        hr = rdr->lpVtbl->parse(rdr, v);
#ifdef _WIN64
        CHECK(hr == E_INVALIDARG || hr == E_OUTOFMEMORY, "SAXXMLReader60 bad SAFEARRAY hr=0x%lx", (unsigned long)hr);
#else
        CHECK(hr == E_OUTOFMEMORY, "SAXXMLReader60 >PTRDIFF_MAX SAFEARRAY hr=0x%lx (want E_OUTOFMEMORY)", (unsigned long)hr);
#endif
        rdr->lpVtbl->Release(rdr);
    }

    IParseDisplayName *pdn = NULL;
    hr = CoCreateInstance(&CLSID_MSITStore_, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn);
    CHECK(SUCCEEDED(hr) && pdn != NULL, "CoCreateInstance MSITStore IParseDisplayName hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pdn) {
        ULONG eaten = 0;
        IMoniker *mk = NULL;
        WCHAR disp[] = L"@MSITStore:dummy.chm::/index.htm";
        hr = pdn->lpVtbl->ParseDisplayName(pdn, NULL, disp, &eaten, &mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "MSITStore ParseDisplayName hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mk) {
            IPersistStream *ps = NULL;
            hr = mk->lpVtbl->QueryInterface(mk, &IID_IPersistStream, (void **)&ps);
            CHECK(SUCCEEDED(hr) && ps != NULL, "MsitMoniker QI IPersistStream hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && ps) {
                FakeStream fs = { &g_fs_vtbl, 1, 0, 0 };
#ifndef _WIN64
                /* On i386, chars=0x7FFFFFFF exceeds u16string::max_size() -> E_OUTOFMEMORY */
                hr = ps->lpVtbl->Load(ps, (IStream *)&fs);
                CHECK(hr == E_OUTOFMEMORY, "MsitMonikerObj::Load >PTRDIFF_MAX hr=0x%lx (want E_OUTOFMEMORY)", (unsigned long)hr);
#endif
                fs.mode = 1;
                int caught_all = 1;
                for (int i = 0; i < 20; i++) {
                    fs.call_no = 0;
                    if (!CATCH_EXC(ps->lpVtbl->Load(ps, (IStream *)&fs))) { caught_all = 0; break; }
                }
                CHECK(caught_all, "MsitMonikerObj::Load SEH unwind caught 20/20");
                ps->lpVtbl->Release(ps);
            }
            mk->lpVtbl->Release(mk);
        }
        pdn->lpVtbl->Release(pdn);
    }
}

/* =========================================================================
 * 4. p2_web_script_classes (H37-UNIFY-03): ScriptletClassFactory::CreateInstance *riid TOCTOU
 * ========================================================================= */

typedef struct {
    GUID *page;
    volatile LONG stop;
} RiidFlipCtx;

static DWORD WINAPI riid_flip_thread(void *arg)
{
    RiidFlipCtx *c = (RiidFlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &old);
        Sleep(0);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_scriptlet_cf_riid_toctou(void)
{
    WCHAR tdir[MAX_PATH], wsc_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;
    swprintf(wsc_path, MAX_PATH, L"%stest_h38_1440_%lu.wsc", tdir, (unsigned long)GetCurrentProcessId());

    static const char wsc_xml[] =
        "<?xml version=\"1.0\"?>\r\n"
        "<component>\r\n"
        "<registration progid=\"Titania.H38Test\" classid=\"{7A381440-1234-4838-B001-381440AABBCC}\" version=\"1.0\"/>\r\n"
        "<public><method name=\"Ping\"/></public>\r\n"
        "<script language=\"JScript\"><![CDATA[\r\n"
        "function Ping() { return 42; }\r\n"
        "]]></script>\r\n"
        "</component>\r\n";

    HANDLE hf = CreateFileW(wsc_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW wsc");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, wsc_xml, (DWORD)(sizeof(wsc_xml) - 1), &wr, NULL);
    CloseHandle(hf);

    HMODULE hsc = LoadLibraryA("scrobj.dll");
    CHECK(hsc != NULL, "LoadLibraryA scrobj.dll");
    if (hsc) {
        typedef HRESULT (WINAPI *dll_install_t)(BOOL, LPCWSTR);
        typedef HRESULT (WINAPI *dll_gco_t)(REFCLSID, REFIID, void **);
        dll_install_t pInst = (dll_install_t)GetProcAddress(hsc, "DllInstall");
        dll_gco_t pGco = (dll_gco_t)GetProcAddress(hsc, "DllGetClassObject");
        CHECK(pInst != NULL && pGco != NULL, "scrobj exports");
        if (pInst && pGco) {
            HRESULT hr = pInst(TRUE, wsc_path);
            CHECK(SUCCEEDED(hr), "scrobj DllInstall(TRUE) hr=0x%lx", (unsigned long)hr);
            static const GUID clsid_wsc = { 0x7A381440, 0x1234, 0x4838, { 0xB0, 0x01, 0x38, 0x14, 0x40, 0xAA, 0xBB, 0xCC } };
            IClassFactory *cf = NULL;
            hr = pGco(&clsid_wsc, &IID_IClassFactory, (void **)&cf);
            CHECK(SUCCEEDED(hr) && cf != NULL, "scrobj DllGetClassObject hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && cf) {
                /* 1. Normal CreateInstance */
                IDispatch *disp = NULL;
                hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IDispatch, (void **)&disp);
                CHECK(SUCCEEDED(hr) && disp != NULL, "ScriptletClassFactory::CreateInstance normal hr=0x%lx", (unsigned long)hr);
                if (disp) disp->lpVtbl->Release(disp);

                /* 2. Concurrent PAGE_NOACCESS toggle on *riid across AppCalls inside CreateInstance */
                GUID *riid_page = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(riid_page != NULL, "VirtualAlloc riid_page");
                if (riid_page) {
                    *riid_page = IID_IDispatch;
                    RiidFlipCtx ctx = { riid_page, 0 };
                    HANDLE th = CreateThread(NULL, 0, riid_flip_thread, &ctx, 0, NULL);
                    CHECK(th != NULL, "CreateThread riid_flip");
                    int ok_cnt = 0, bad_hr = 0;
                    for (int i = 0; i < 40; i++) {
                        void *obj = (void *)(uintptr_t)0xDEAD;
                        hr = cf->lpVtbl->CreateInstance(cf, NULL, riid_page, &obj);
                        if (SUCCEEDED(hr) && obj) {
                            ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
                            ok_cnt++;
                        } else if (hr == E_INVALIDARG) {
                            CHECK(obj == NULL, "CreateInstance E_INVALIDARG must zero *out");
                        } else {
                            bad_hr++;
                        }
                    }
                    InterlockedExchange(&ctx.stop, 1);
                    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                    CHECK(bad_hr == 0, "ScriptletClassFactory::CreateInstance TOCTOU unexpected hr count=%d (ok=%d)", bad_hr, ok_cnt);
                    VirtualFree(riid_page, 0, MEM_RELEASE);
                }
                cf->lpVtbl->Release(cf);
            }
            pInst(FALSE, wsc_path);
        }
        FreeLibrary(hsc);
    }
    DeleteFileW(wsc_path);
}

/* =========================================================================
 * 5. ddraw (H37-SC-08): from_wrapper() dynamic known_path on >= 512-byte Z: path
 * ========================================================================= */

static void test_ddraw_long_wrapper_path(void)
{
    WCHAR exe_dir[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe_dir, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (!n) return;
    WCHAR *sl = wcsrchr(exe_dir, L'\\');
    if (sl) *sl = 0;

    WCHAR src_dll[MAX_PATH];
    swprintf(src_dll, MAX_PATH, L"%s\\ddwrap\\ddraw.dll", exe_dir);
    if (GetFileAttributesW(src_dll) == INVALID_FILE_ATTRIBUTES) {
        CHECK(0, "ddwrap\\ddraw.dll missing next to test exe");
        return;
    }

    WCHAR tdir[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tdir);
    CHECK(tn > 0, "GetTempPathW for ddraw");
    if (!tn) return;
    while (tn > 0 && (tdir[tn - 1] == L'\\' || tdir[tn - 1] == L'/')) tdir[--tn] = 0;

    /* Build a nested directory path > 560 chars (> 512 bytes even without \\?\ prefix) */
    WCHAR long_dir[1024];
    swprintf(long_dir, 1024, L"\\\\?\\%s\\h38dd_%lu", tdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(long_dir, NULL);
    WCHAR segs[12][1024];
    int nsegs = 0;
    wcscpy(segs[nsegs++], long_dir);
    for (int i = 0; i < 10; i++) {
        size_t cur = wcslen(long_dir);
        swprintf(long_dir + cur, 1024 - cur, L"\\ddraw_long_wrapper_segment_%02d_padding_abcdefghijklm", i);
        CreateDirectoryW(long_dir, NULL);
        wcscpy(segs[nsegs++], long_dir);
    }
    WCHAR dst_dll[1024];
    swprintf(dst_dll, 1024, L"%s\\ddraw.dll", long_dir);
    CHECK(wcslen(dst_dll) > 560, "dst_dll len=%u (> 560)", (unsigned)wcslen(dst_dll));

    BOOL copied = CopyFileW(src_dll, dst_dll, FALSE);
    CHECK(copied, "CopyFileW long ddraw.dll err=%lu", (unsigned long)GetLastError());
    if (copied) {
        HMODULE hw = LoadLibraryW(dst_dll);
        CHECK(hw != NULL, "LoadLibraryW long ddraw.dll err=%lu", (unsigned long)GetLastError());
        if (hw) {
            typedef HRESULT (WINAPI *ddce_t)(GUID *, void **, REFIID, IUnknown *);
            typedef HRESULT (WINAPI *wrapqi_t)(IUnknown *, REFIID, void **);
            ddce_t pDDCE = (ddce_t)GetProcAddress(hw, "DirectDrawCreateEx");
            wrapqi_t pWrapQI = (wrapqi_t)GetProcAddress(hw, "WrapQI");
            CHECK(pDDCE != NULL && pWrapQI != NULL, "ddwrap exports");
            if (pDDCE && pWrapQI) {
                IUnknown *dd = NULL;
                HRESULT hr = pDDCE(NULL, (void **)&dd, &IID_IDirectDraw7_, NULL);
                CHECK(SUCCEEDED(hr) && dd != NULL, "DirectDrawCreateEx via long-path ddwrap hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && dd) {
                    int ok_qi = 1;
                    for (int i = 0; i < 64; i++) {
                        IUnknown *d3d7 = NULL;
                        hr = pWrapQI(dd, &IID_IDirect3D7_, (void **)&d3d7);
                        if (FAILED(hr) || !d3d7) { ok_qi = 0; break; }
                        d3d7->lpVtbl->Release(d3d7);
                    }
                    CHECK(ok_qi, "H37-SC-08 WrapQI(IDirect3D7) succeeded 64/64 on >560-char ddraw.dll path");
                    dd->lpVtbl->Release(dd);
                }
            }
            FreeLibrary(hw);
        }
        DeleteFileW(dst_dll);
    }
    for (int i = nsegs - 1; i >= 0; i--) RemoveDirectoryW(segs[i]);
}

/* =========================================================================
 * 6. avrt & cxa_guard (H38-PU-05): TLS-cached tid across concurrent threads
 * ========================================================================= */

typedef struct {
    volatile LONG failures;
} AvrtCtx;

static DWORD WINAPI avrt_worker(void *arg)
{
    AvrtCtx *c = (AvrtCtx *)arg;
    for (int i = 0; i < 100; i++) {
        DWORD idx = 0;
        HANDLE h = AvSetMmThreadCharacteristicsW(L"Audio", &idx);
        if (!h) { InterlockedIncrement(&c->failures); continue; }
        if (!AvSetMmThreadPriority(h, AVRT_PRIORITY_HIGH))
            InterlockedIncrement(&c->failures);
        if (!AvRevertMmThreadCharacteristics(h))
            InterlockedIncrement(&c->failures);
    }
    return 0;
}

static void test_avrt_tls_tid(void)
{
    AvrtCtx ctx = { 0 };
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        ths[i] = CreateThread(NULL, 0, avrt_worker, &ctx, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread avrt_worker %d", i);
    }
    avrt_worker(&ctx);
    for (int i = 0; i < 4; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 10000); CloseHandle(ths[i]); }
    }
    CHECK(ctx.failures == 0, "H38-PU-05 avrt concurrent TLS tid failures=%ld", (long)ctx.failures);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_script_unwind_and_forin();
    test_sax_and_msit_oom();
    test_scriptlet_cf_riid_toctou();
    test_ddraw_long_wrapper_path();
    test_avrt_tls_tid();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H38_P1_P2WS_DDRAW_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H38_P1_P2WS_DDRAW_1440 OK (%d checks)\n", g_checks);
    return 0;
}
