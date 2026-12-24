/* Regression tests for B06-COM-MARSHAL-ORPC:
 * RCM-1, RCM-2, RCM-3, RCM-4, RCM-5, RCM-6, RCM-7, RCM-10, RCM-11, COMW-1, COMW-2. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <objidl.h>
#include <rpc.h>
#include <rpcproxy.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

/* Custom GUIDs (distinct per test) */
static const CLSID CLSID_RcmXproc   = { 0x6b4e1440, 0x0001, 0x4f00, { 0x90,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x01 } };
static const CLSID CLSID_RcmRevoke  = { 0x6b4e1440, 0x0002, 0x4f00, { 0x90,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x02 } };
static const CLSID CLSID_RcmPs      = { 0x6b4e1440, 0x0003, 0x4f00, { 0x90,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x03 } };
static const IID   IID_IRcmBig      = { 0x6b4e1440, 0x0004, 0x4f00, { 0x90,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x04 } };
static const CLSID CLSID_RcmView    = { 0x6b4e1440, 0x0005, 0x4f00, { 0x90,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x05 } };
static const CLSID CLSID_AskCount   = { 0x6b4e1440, 0x0008, 0x4f00, { 0x90,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x08 } };
static const CLSID CLSID_TestAddDll = { 0x6d1f4a60, 0x3c2b, 0x4e59, { 0x9a,0x1e,0x2b,0x7c,0x5d,0x9e,0x0f,0x11 } };
static const IID   IID_ITestAddDll  = { 0x6d1f4a61, 0x3c2b, 0x4e59, { 0x9a,0x1e,0x2b,0x7c,0x5d,0x9e,0x0f,0x11 } };
static const GUID  GUID_ErrTest     = { 0x6b4e1440, 0x0006, 0x4f00, { 0x90,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x06 } };
static const GUID  GUID_ErrStale    = { 0x6b4e1440, 0x0007, 0x4f00, { 0x90,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x07 } };

static const CLSID CLSID_GlobalOptions_t = { 0x0000034b, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID   IID_IGlobalOptions_t  = { 0x0000015b, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const CLSID CLSID_StdGIT_t        = { 0x00000323, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID   IID_IGIT_t            = { 0x00000146, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID   IID_IAgileRef_t       = { 0xC03F6A43, 0x65A4, 0x9818, { 0x98,0x7E,0xE0,0xB8,0x10,0xD2,0xA6,0xF2 } };

typedef struct IGlobalOptions_t IGlobalOptions_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IGlobalOptions_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IGlobalOptions_t *);
    ULONG   (WINAPI *Release)(IGlobalOptions_t *);
    HRESULT (WINAPI *Set)(IGlobalOptions_t *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *Query)(IGlobalOptions_t *, DWORD, ULONG_PTR *);
} IGlobalOptions_vt;
struct IGlobalOptions_t { const IGlobalOptions_vt *lpVtbl; };

typedef struct IAgileRef_t IAgileRef_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAgileRef_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAgileRef_t *);
    ULONG   (WINAPI *Release)(IAgileRef_t *);
    HRESULT (WINAPI *Resolve)(IAgileRef_t *, REFIID, void **);
} IAgileRef_vt;
struct IAgileRef_t { const IAgileRef_vt *lpVtbl; };

typedef HRESULT (WINAPI *pRoGetAgileReference_t)(DWORD, REFIID, IUnknown *, void **);
typedef HRESULT (WINAPI *pCoGetApartmentType_t)(int *, int *);

static void set_test_error_info(const GUID *g, const WCHAR *src, const WCHAR *desc, const WCHAR *help, DWORD ctx)
{
    ICreateErrorInfo *cei = NULL;
    IErrorInfo *ei = NULL;
    if (SUCCEEDED(CreateErrorInfo(&cei)) && cei) {
        ICreateErrorInfo_SetGUID(cei, g);
        ICreateErrorInfo_SetSource(cei, (LPOLESTR)src);
        ICreateErrorInfo_SetDescription(cei, (LPOLESTR)desc);
        ICreateErrorInfo_SetHelpFile(cei, (LPOLESTR)help);
        ICreateErrorInfo_SetHelpContext(cei, ctx);
        if (SUCCEEDED(ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)&ei)) && ei) {
            SetErrorInfo(0, ei);
            IErrorInfo_Release(ei);
        }
        ICreateErrorInfo_Release(cei);
    }
}

static void check_error_info(const char *tag, const GUID *exp_g, const WCHAR *exp_src,
                             const WCHAR *exp_desc, const WCHAR *exp_help, DWORD exp_ctx)
{
    IErrorInfo *ei = NULL;
    HRESULT hr = GetErrorInfo(0, &ei);
    CHECK(hr == S_OK && ei != NULL, "%s: GetErrorInfo hr=0x%08lx ei=%p", tag, (unsigned long)hr, (void *)ei);
    if (!ei) return;
    GUID g = {0};
    BSTR src = NULL, desc = NULL, help = NULL;
    DWORD ctx = 0;
    IErrorInfo_GetGUID(ei, &g);
    IErrorInfo_GetSource(ei, &src);
    IErrorInfo_GetDescription(ei, &desc);
    IErrorInfo_GetHelpFile(ei, &help);
    IErrorInfo_GetHelpContext(ei, &ctx);
    CHECK(IsEqualGUID(&g, exp_g), "%s: GUID mismatch", tag);
    CHECK(src && wcscmp(src, exp_src) == 0, "%s: Source mismatch", tag);
    CHECK(desc && wcscmp(desc, exp_desc) == 0, "%s: Description mismatch", tag);
    CHECK(help && wcscmp(help, exp_help) == 0, "%s: HelpFile mismatch", tag);
    CHECK(ctx == exp_ctx, "%s: HelpContext=%lu expected %lu", tag, (unsigned long)ctx, (unsigned long)exp_ctx);
    SysFreeString(src); SysFreeString(desc); SysFreeString(help);
    IErrorInfo_Release(ei);
}

static void check_no_error_info(const char *tag)
{
    IErrorInfo *ei = NULL;
    HRESULT hr = GetErrorInfo(0, &ei);
    CHECK(hr == S_FALSE && ei == NULL, "%s: expected no IErrorInfo (S_FALSE), got hr=0x%08lx ei=%p",
          tag, (unsigned long)hr, (void *)ei);
    if (ei) IErrorInfo_Release(ei);
}

/* ==================================================================
 * Multi-interface COM object for RCM-1, RCM-2, RCM-10, RCM-11, COMW-2
 * ================================================================== */
enum {
    ACT_NORMAL = 0,
    ACT_RAISE_CUSTOM = 1,
    ACT_RAISE_DIV0 = 2,
    ACT_RAISE_CPP = 3,
    ACT_RAISE_AV = 4,
    ACT_EI_FAIL = 5,
    ACT_EI_OK = 6,
    ACT_EI_NONE_FAIL = 7,
    ACT_SENDMSG = 8,
    ACT_DISCONNECT_SELF = 9,
    ACT_EXIT_THREAD = 10,
};

typedef struct TestObj {
    const IPersistVtbl    *persist_vt;
    const IDispatchVtbl   *disp_vt;
    const IDataObjectVtbl *data_vt;
    const IClassFactoryVtbl *cf_vt;
    LONG refs;
    DWORD owner_tid;
    volatile DWORD last_persist_tid;
    volatile DWORD last_disp_tid;
    volatile DWORD last_data_tid;
    volatile DWORD last_cf_tid;
    volatile int   last_apt_type;
    volatile DWORD dtor_tid;
    volatile LONG  dtor_count;
    volatile int   action;
    HWND           target_hwnd;
    volatile LRESULT sendmsg_res;
    HANDLE         dtor_event;
    HANDLE         done_event;
    BOOL           heap_owned;
} TestObj;

#define OBJ_FROM_PERSIST(p) ((TestObj *)(p))
#define OBJ_FROM_DISP(p)    ((TestObj *)((char *)(p) - offsetof(TestObj, disp_vt)))
#define OBJ_FROM_DATA(p)    ((TestObj *)((char *)(p) - offsetof(TestObj, data_vt)))
#define OBJ_FROM_CF(p)      ((TestObj *)((char *)(p) - offsetof(TestObj, cf_vt)))

static void run_action(TestObj *o, HRESULT *hr_out)
{
    int act = o->action;
    if (act == ACT_RAISE_CUSTOM) RaiseException(0xE0001440u, 0, 0, NULL);
    if (act == ACT_RAISE_DIV0)   RaiseException(STATUS_INTEGER_DIVIDE_BY_ZERO, 0, 0, NULL);
    if (act == ACT_RAISE_CPP)    RaiseException(0xE06D7363u, 0, 0, NULL);
    if (act == ACT_RAISE_AV) {
        volatile int *p = NULL;
        *p = 42;
    }
    if (act == ACT_EI_FAIL) {
        set_test_error_info(&GUID_ErrTest, L"TestSrc", L"TestDescFail", L"test.chm", 4242);
        *hr_out = (HRESULT)0x80041440u;
    } else if (act == ACT_EI_OK) {
        set_test_error_info(&GUID_ErrTest, L"TestSrcOk", L"TestDescOk", L"ok.chm", 777);
        *hr_out = S_OK;
    } else if (act == ACT_EI_NONE_FAIL) {
        *hr_out = E_FAIL;
    } else if (act == ACT_SENDMSG && o->target_hwnd) {
        o->sendmsg_res = SendMessageW(o->target_hwnd, WM_APP + 1, 0x1234, 0x5678);
    } else if (act == ACT_DISCONNECT_SELF) {
        CoDisconnectObject((IUnknown *)o, 0);
    } else if (act == ACT_EXIT_THREAD) {
        ExitThread(0);
    }
}

static HRESULT WINAPI obj_qi(TestObj *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPersist)) *out = &o->persist_vt;
    else if (IsEqualIID(iid, &IID_IDispatch)) *out = &o->disp_vt;
    else if (IsEqualIID(iid, &IID_IDataObject)) *out = &o->data_vt;
    else if (IsEqualIID(iid, &IID_IClassFactory)) *out = &o->cf_vt;
    else return E_NOINTERFACE;
    InterlockedIncrement(&o->refs);
    return S_OK;
}
static ULONG WINAPI obj_addref(TestObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI obj_release(TestObj *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        o->dtor_tid = GetCurrentThreadId();
        InterlockedIncrement(&o->dtor_count);
        if (o->dtor_event) SetEvent(o->dtor_event);
        if (o->heap_owned) HeapFree(GetProcessHeap(), 0, o);
    }
    return (ULONG)r;
}

static HRESULT WINAPI p_qi(IPersist *p, REFIID i, void **o) { return obj_qi(OBJ_FROM_PERSIST(p), i, o); }
static ULONG   WINAPI p_ar(IPersist *p) { return obj_addref(OBJ_FROM_PERSIST(p)); }
static ULONG   WINAPI p_rl(IPersist *p) { return obj_release(OBJ_FROM_PERSIST(p)); }
static HRESULT WINAPI p_getclsid(IPersist *p, CLSID *clsid)
{
    TestObj *o = OBJ_FROM_PERSIST(p);
    o->last_persist_tid = GetCurrentThreadId();
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    pCoGetApartmentType_t gapt = ole ? (pCoGetApartmentType_t)GetProcAddress(ole, "CoGetApartmentType") : NULL;
    int at = -1, aq = 0;
    if (gapt && SUCCEEDED(gapt(&at, &aq))) o->last_apt_type = at;
    if (clsid) *clsid = CLSID_RcmXproc;
    HRESULT hr = S_OK;
    run_action(o, &hr);
    return hr;
}
static const IPersistVtbl g_persist_vt = { p_qi, p_ar, p_rl, p_getclsid };

static HRESULT WINAPI d_qi(IDispatch *p, REFIID i, void **o) { return obj_qi(OBJ_FROM_DISP(p), i, o); }
static ULONG   WINAPI d_ar(IDispatch *p) { return obj_addref(OBJ_FROM_DISP(p)); }
static ULONG   WINAPI d_rl(IDispatch *p) { return obj_release(OBJ_FROM_DISP(p)); }
static HRESULT WINAPI d_gtic(IDispatch *p, UINT *n) { (void)p; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI d_gti(IDispatch *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI d_gion(IDispatch *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)p;(void)r;(void)n;(void)c;(void)l;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI d_invoke(IDispatch *p, DISPID id, REFIID r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)fl; (void)dp; (void)ei; (void)ae;
    TestObj *o = OBJ_FROM_DISP(p);
    o->last_disp_tid = GetCurrentThreadId();
    if (res) { VariantInit(res); V_VT(res) = VT_I4; V_I4(res) = (LONG)o->last_disp_tid; }
    if (id == 100) {
        set_test_error_info(&GUID_ErrTest, L"DispSrc", L"DispDescFail", L"disp.chm", 100);
        return (HRESULT)0x80041440u;
    }
    if (id == 101) {
        set_test_error_info(&GUID_ErrTest, L"DispSrcOk", L"DispDescOk", L"disp_ok.chm", 101);
        return S_OK;
    }
    if (id == 102) return E_FAIL;
    if (id == 103) return S_OK;
    if (id == 104) RaiseException(0xE0001440u, 0, 0, NULL);
    if (id == 105) { CoDisconnectObject((IUnknown *)o, 0); return S_OK; }
    HRESULT hr = S_OK;
    run_action(o, &hr);
    return hr;
}
static const IDispatchVtbl g_disp_vt = { d_qi, d_ar, d_rl, d_gtic, d_gti, d_gion, d_invoke };

static HRESULT WINAPI do_qi(IDataObject *p, REFIID i, void **o) { return obj_qi(OBJ_FROM_DATA(p), i, o); }
static ULONG   WINAPI do_ar(IDataObject *p) { return obj_addref(OBJ_FROM_DATA(p)); }
static ULONG   WINAPI do_rl(IDataObject *p) { return obj_release(OBJ_FROM_DATA(p)); }
static HRESULT WINAPI do_gd(IDataObject *p, FORMATETC *f, STGMEDIUM *m) { (void)p;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI do_gdh(IDataObject *p, FORMATETC *f, STGMEDIUM *m) { (void)p;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI do_qgd(IDataObject *p, FORMATETC *f)
{
    (void)f;
    TestObj *o = OBJ_FROM_DATA(p);
    o->last_data_tid = GetCurrentThreadId();
    HRESULT hr = S_OK;
    run_action(o, &hr);
    return hr;
}
static HRESULT WINAPI do_gcfe(IDataObject *p, FORMATETC *a, FORMATETC *b) { (void)p;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI do_sd(IDataObject *p, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)p;(void)f;(void)m;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI do_efe(IDataObject *p, DWORD d, IEnumFORMATETC **e) { (void)p;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI do_da(IDataObject *p, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)p;(void)f;(void)a;(void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI do_du(IDataObject *p, DWORD c) { (void)p;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI do_eda(IDataObject *p, IEnumSTATDATA **e) { (void)p;(void)e; return E_NOTIMPL; }
static const IDataObjectVtbl g_data_vt = { do_qi, do_ar, do_rl, do_gd, do_gdh, do_qgd, do_gcfe, do_sd, do_efe, do_da, do_du, do_eda };

static HRESULT WINAPI cf_qi(IClassFactory *p, REFIID i, void **o) { return obj_qi(OBJ_FROM_CF(p), i, o); }
static ULONG   WINAPI cf_ar(IClassFactory *p) { return obj_addref(OBJ_FROM_CF(p)); }
static ULONG   WINAPI cf_rl(IClassFactory *p) { return obj_release(OBJ_FROM_CF(p)); }
static HRESULT WINAPI cf_create(IClassFactory *p, IUnknown *outer, REFIID iid, void **out)
{
    (void)outer;
    TestObj *o = OBJ_FROM_CF(p);
    o->last_cf_tid = GetCurrentThreadId();
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    pCoGetApartmentType_t gapt = ole ? (pCoGetApartmentType_t)GetProcAddress(ole, "CoGetApartmentType") : NULL;
    int at = -1, aq = 0;
    if (gapt && SUCCEEDED(gapt(&at, &aq))) o->last_apt_type = at;
    HRESULT hr = S_OK;
    run_action(o, &hr);
    if (FAILED(hr)) return hr;
    if (o->action == ACT_SENDMSG) return S_OK;
    return obj_qi(o, iid, out);
}
static HRESULT WINAPI cf_lock(IClassFactory *p, BOOL f)
{
    (void)f;
    TestObj *o = OBJ_FROM_CF(p);
    o->last_cf_tid = GetCurrentThreadId();
    HRESULT hr = S_OK;
    run_action(o, &hr);
    return hr;
}
static const IClassFactoryVtbl g_cf_vt = { cf_qi, cf_ar, cf_rl, cf_create, cf_lock };

static void init_test_obj(TestObj *o)
{
    memset(o, 0, sizeof *o);
    o->persist_vt = &g_persist_vt;
    o->disp_vt    = &g_disp_vt;
    o->data_vt    = &g_data_vt;
    o->cf_vt      = &g_cf_vt;
    o->refs       = 1;
    o->owner_tid  = GetCurrentThreadId();
}

/* ==================================================================
 * Pump helper: pump messages on STA until event is signaled
 * ================================================================== */
static BOOL pump_until(HANDLE ev, DWORD timeout_ms)
{
    DWORD start = GetTickCount();
    for (;;) {
        DWORD elapsed = GetTickCount() - start;
        if (elapsed >= timeout_ms) return FALSE;
        DWORD r = MsgWaitForMultipleObjects(1, &ev, FALSE, timeout_ms - elapsed, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0) return TRUE;
        if (r == WAIT_OBJECT_0 + 1) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            continue;
        }
        return FALSE;
    }
}

/* ==================================================================
 * SUBTEST 1: inproc (RCM-1, RCM-2, RCM-10, RCM-11 inproc, COMW-2)
 * ================================================================== */
typedef struct InprocCtx {
    DWORD sta_tid;
    TestObj *obj;
    IStream *st_persist;
    IStream *st_disp;
    IStream *st_data;
    IStream *st_unk;
    IStream *st_cf;
    DWORD git_persist;
    DWORD git_disp;
    IAgileRef_t *agile_persist;
    IStream *st_dtor_unk;
    IStream *st_dtor_persist;
    TestObj *dtor_obj1;
    TestObj *dtor_obj2;
    HANDLE done;
} InprocCtx;

static DWORD WINAPI mta_worker_inproc(void *arg)
{
    InprocCtx *c = (InprocCtx *)arg;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "MTA CoInit");
    DWORD my_tid = GetCurrentThreadId();
    CHECK(my_tid != c->sta_tid, "MTA tid != STA tid");

    /* RCM-1: stream IPersist */
    IPersist *p = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c->st_persist, &IID_IPersist, (void **)&p)) && p, "unmarshal IPersist");
    if (p) {
        CHECK((void *)p != (void *)&c->obj->persist_vt, "RCM-1: IPersist must be a proxy, not raw pointer");
        CLSID clsid = {0};
        c->obj->last_persist_tid = 0;
        CHECK(SUCCEEDED(IPersist_GetClassID(p, &clsid)), "IPersist::GetClassID");
        CHECK(c->obj->last_persist_tid == c->sta_tid, "RCM-1: IPersist ran on tid %lu, expected STA %lu",
              (unsigned long)c->obj->last_persist_tid, (unsigned long)c->sta_tid);
        IPersist_Release(p);
    }

    /* RCM-1: stream IDispatch */
    IDispatch *d = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c->st_disp, &IID_IDispatch, (void **)&d)) && d, "unmarshal IDispatch");
    if (d) {
        CHECK((void *)d != (void *)&c->obj->disp_vt, "RCM-1: IDispatch must be a proxy");
        DISPPARAMS dp = {0};
        VARIANT res; VariantInit(&res);
        c->obj->last_disp_tid = 0;
        CHECK(SUCCEEDED(IDispatch_Invoke(d, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL)), "IDispatch::Invoke");
        CHECK(c->obj->last_disp_tid == c->sta_tid, "RCM-1: IDispatch ran on tid %lu, expected STA %lu",
              (unsigned long)c->obj->last_disp_tid, (unsigned long)c->sta_tid);
        IDispatch_Release(d);
    }

    /* RCM-1: stream IDataObject */
    IDataObject *dob = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c->st_data, &IID_IDataObject, (void **)&dob)) && dob, "unmarshal IDataObject");
    if (dob) {
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        c->obj->last_data_tid = 0;
        CHECK(SUCCEEDED(IDataObject_QueryGetData(dob, &fe)), "IDataObject::QueryGetData");
        CHECK(c->obj->last_data_tid == c->sta_tid, "RCM-1: IDataObject ran on tid %lu, expected STA %lu",
              (unsigned long)c->obj->last_data_tid, (unsigned long)c->sta_tid);
        IDataObject_Release(dob);
    }

    /* RCM-1: stream IUnknown -> QI(IPersist) */
    IUnknown *u = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c->st_unk, &IID_IUnknown, (void **)&u)) && u, "unmarshal IUnknown");
    if (u) {
        IPersist *p2 = NULL;
        CHECK(SUCCEEDED(IUnknown_QueryInterface(u, &IID_IPersist, (void **)&p2)) && p2, "QI IPersist on IUnknown proxy");
        if (p2) {
            CHECK((void *)p2 != (void *)&c->obj->persist_vt, "RCM-1: QI(IPersist) on IUnknown proxy must return proxy");
            CLSID clsid = {0};
            c->obj->last_persist_tid = 0;
            CHECK(SUCCEEDED(IPersist_GetClassID(p2, &clsid)), "IPersist::GetClassID via QI");
            CHECK(c->obj->last_persist_tid == c->sta_tid, "RCM-1: QI(IPersist) ran on tid %lu, expected STA %lu",
                  (unsigned long)c->obj->last_persist_tid, (unsigned long)c->sta_tid);
            IPersist_Release(p2);
        }
        IUnknown_Release(u);
    }

    /* RCM-1: GIT IPersist + IDispatch */
    IGlobalInterfaceTable *git = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_StdGIT_t, NULL, CLSCTX_INPROC_SERVER, &IID_IGIT_t, (void **)&git)) && git) {
        IPersist *gp = NULL;
        CHECK(SUCCEEDED(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, c->git_persist, &IID_IPersist, (void **)&gp)) && gp, "GIT IPersist");
        if (gp) {
            CLSID clsid = {0};
            c->obj->last_persist_tid = 0;
            CHECK(SUCCEEDED(IPersist_GetClassID(gp, &clsid)), "GIT IPersist::GetClassID");
            CHECK(c->obj->last_persist_tid == c->sta_tid, "RCM-1: GIT IPersist ran on tid %lu, expected STA %lu",
                  (unsigned long)c->obj->last_persist_tid, (unsigned long)c->sta_tid);
            IPersist_Release(gp);
        }
        IDispatch *gd = NULL;
        CHECK(SUCCEEDED(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, c->git_disp, &IID_IDispatch, (void **)&gd)) && gd, "GIT IDispatch");
        if (gd) {
            DISPPARAMS dp = {0};
            VARIANT res; VariantInit(&res);
            c->obj->last_disp_tid = 0;
            CHECK(SUCCEEDED(IDispatch_Invoke(gd, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL)), "GIT IDispatch::Invoke");
            CHECK(c->obj->last_disp_tid == c->sta_tid, "RCM-1: GIT IDispatch ran on tid %lu, expected STA %lu",
                  (unsigned long)c->obj->last_disp_tid, (unsigned long)c->sta_tid);
            IDispatch_Release(gd);
        }
        IGlobalInterfaceTable_Release(git);
    }

    /* RCM-1: AgileReference IPersist */
    if (c->agile_persist) {
        IPersist *ap = NULL;
        CHECK(SUCCEEDED(c->agile_persist->lpVtbl->Resolve(c->agile_persist, &IID_IPersist, (void **)&ap)) && ap, "Agile Resolve");
        if (ap) {
            CLSID clsid = {0};
            c->obj->last_persist_tid = 0;
            CHECK(SUCCEEDED(IPersist_GetClassID(ap, &clsid)), "Agile IPersist::GetClassID");
            CHECK(c->obj->last_persist_tid == c->sta_tid, "RCM-1: Agile IPersist ran on tid %lu, expected STA %lu",
                  (unsigned long)c->obj->last_persist_tid, (unsigned long)c->sta_tid);
            IPersist_Release(ap);
        }
    }

    /* RCM-10 & RCM-11 (in-proc cross-apartment) via IClassFactory and IPersist */
    IClassFactory *cf = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c->st_cf, &IID_IClassFactory, (void **)&cf)) && cf, "unmarshal IClassFactory");
    if (cf) {
        IUnknown *tmp = NULL;
        /* RCM-10: default COMGLB_EXCEPTION_HANDLE (0) catches custom, div0, C++, AV -> 0x80010105 */
        c->obj->action = ACT_RAISE_CUSTOM;
        HRESULT hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&tmp);
        CHECK(hr == (HRESULT)0x80010105u, "RCM-10: CF custom exc hr=0x%08lx expected 0x80010105", (unsigned long)hr);

        c->obj->action = ACT_RAISE_DIV0;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&tmp);
        CHECK(hr == (HRESULT)0x80010105u, "RCM-10: CF div0 exc hr=0x%08lx expected 0x80010105", (unsigned long)hr);

        c->obj->action = ACT_RAISE_CPP;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&tmp);
        CHECK(hr == (HRESULT)0x80010105u, "RCM-10: CF C++ exc hr=0x%08lx expected 0x80010105", (unsigned long)hr);

        c->obj->action = ACT_RAISE_AV;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&tmp);
        CHECK(hr == (HRESULT)0x80010105u, "RCM-10: CF AV exc hr=0x%08lx expected 0x80010105", (unsigned long)hr);

        /* Verify STA apartment still alive after exceptions */
        c->obj->action = ACT_NORMAL;
        hr = IClassFactory_LockServer(cf, TRUE);
        CHECK(hr == S_OK, "RCM-10: STA still alive after exc, hr=0x%08lx", (unsigned long)hr);

        /* RCM-10 with COMGLB_EXCEPTION_DONOT_HANDLE (1): non-fatal still caught -> 0x80010105 */
        IGlobalOptions_t *go = NULL;
        if (SUCCEEDED(CoCreateInstance(&CLSID_GlobalOptions_t, NULL, CLSCTX_INPROC_SERVER, &IID_IGlobalOptions_t, (void **)&go)) && go) {
            go->lpVtbl->Set(go, 1 /* COMGLB_EXCEPTION_HANDLING */, 1 /* DONOT_HANDLE */);
            c->obj->action = ACT_RAISE_CUSTOM;
            hr = IClassFactory_LockServer(cf, TRUE);
            CHECK(hr == (HRESULT)0x80010105u, "RCM-10: DONOT_HANDLE custom hr=0x%08lx", (unsigned long)hr);
            c->obj->action = ACT_RAISE_CPP;
            hr = IClassFactory_LockServer(cf, TRUE);
            CHECK(hr == (HRESULT)0x80010105u, "RCM-10: DONOT_HANDLE C++ hr=0x%08lx", (unsigned long)hr);
            go->lpVtbl->Set(go, 1, 0 /* HANDLE */);
            go->lpVtbl->Release(go);
        }

        /* RCM-11 (in-proc): IErrorInfo propagation across apartments */
        IPersist *ep = NULL;
        if (SUCCEEDED(IClassFactory_QueryInterface(cf, &IID_IPersist, (void **)&ep)) && ep) {
            CLSID clsid = {0};
            /* 1. Failure with IErrorInfo (replaces caller's stale IErrorInfo) */
            set_test_error_info(&GUID_ErrStale, L"Stale", L"StaleDesc", L"stale.chm", 1);
            c->obj->action = ACT_EI_FAIL;
            hr = IPersist_GetClassID(ep, &clsid);
            CHECK(hr == (HRESULT)0x80041440u, "RCM-11 inproc fail hr=0x%08lx", (unsigned long)hr);
            check_error_info("RCM-11 inproc fail", &GUID_ErrTest, L"TestSrc", L"TestDescFail", L"test.chm", 4242);

            /* 2. Success with IErrorInfo */
            set_test_error_info(&GUID_ErrStale, L"Stale", L"StaleDesc", L"stale.chm", 1);
            c->obj->action = ACT_EI_OK;
            hr = IPersist_GetClassID(ep, &clsid);
            CHECK(hr == S_OK, "RCM-11 inproc ok hr=0x%08lx", (unsigned long)hr);
            check_error_info("RCM-11 inproc ok", &GUID_ErrTest, L"TestSrcOk", L"TestDescOk", L"ok.chm", 777);

            /* 3. Success WITHOUT IErrorInfo -> caller's stale one is gone */
            set_test_error_info(&GUID_ErrStale, L"Stale", L"StaleDesc", L"stale.chm", 1);
            c->obj->action = ACT_NORMAL;
            hr = IPersist_GetClassID(ep, &clsid);
            CHECK(hr == S_OK, "RCM-11 inproc clear hr=0x%08lx", (unsigned long)hr);
            check_no_error_info("RCM-11 inproc clear-on-ok");

            /* 4. Failure WITHOUT IErrorInfo -> caller's stale one is gone */
            set_test_error_info(&GUID_ErrStale, L"Stale", L"StaleDesc", L"stale.chm", 1);
            c->obj->action = ACT_EI_NONE_FAIL;
            hr = IPersist_GetClassID(ep, &clsid);
            CHECK(hr == E_FAIL, "RCM-11 inproc clear-fail hr=0x%08lx", (unsigned long)hr);
            check_no_error_info("RCM-11 inproc clear-on-fail");

            /* 5. RCM-10 on ORPC inproc proxy (IPersist) */
            c->obj->action = ACT_RAISE_CUSTOM;
            hr = IPersist_GetClassID(ep, &clsid);
            CHECK(hr == (HRESULT)0x80010105u, "RCM-10: IPersist proxy custom exc hr=0x%08lx", (unsigned long)hr);
            c->obj->action = ACT_NORMAL;
            IPersist_Release(ep);
        }

        /* Also test RCM-11 on IClassFactory proxy itself */
        set_test_error_info(&GUID_ErrStale, L"Stale", L"StaleDesc", L"stale.chm", 1);
        c->obj->action = ACT_EI_FAIL;
        hr = IClassFactory_LockServer(cf, TRUE);
        CHECK(hr == (HRESULT)0x80041440u, "RCM-11 inproc CF fail hr=0x%08lx", (unsigned long)hr);
        check_error_info("RCM-11 inproc CF fail", &GUID_ErrTest, L"TestSrc", L"TestDescFail", L"test.chm", 4242);

        set_test_error_info(&GUID_ErrStale, L"Stale", L"StaleDesc", L"stale.chm", 1);
        c->obj->action = ACT_NORMAL;
        hr = IClassFactory_LockServer(cf, TRUE);
        CHECK(hr == S_OK, "RCM-11 inproc CF clear hr=0x%08lx", (unsigned long)hr);
        check_no_error_info("RCM-11 inproc CF clear");

        IClassFactory_Release(cf);
    }

    /* RCM-2: last Release of STA object must run on owning STA thread (both IUnknown proxy and IPersist proxy) */
    IUnknown *du = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c->st_dtor_unk, &IID_IUnknown, (void **)&du)) && du, "unmarshal dtor unk");
    if (du) {
        IUnknown_Release(du);
        CHECK(c->dtor_obj1->dtor_count == 1, "RCM-2: dtor1 ran (%ld)", (long)c->dtor_obj1->dtor_count);
        CHECK(c->dtor_obj1->dtor_tid == c->sta_tid, "RCM-2: IUnknown dtor ran on tid %lu, expected STA %lu",
              (unsigned long)c->dtor_obj1->dtor_tid, (unsigned long)c->sta_tid);
    }
    IPersist *dp2 = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c->st_dtor_persist, &IID_IPersist, (void **)&dp2)) && dp2, "unmarshal dtor persist");
    if (dp2) {
        IPersist_Release(dp2);
        CHECK(c->dtor_obj2->dtor_count == 1, "RCM-2: dtor2 ran (%ld)", (long)c->dtor_obj2->dtor_count);
        CHECK(c->dtor_obj2->dtor_tid == c->sta_tid, "RCM-2: IPersist dtor ran on tid %lu, expected STA %lu",
              (unsigned long)c->dtor_obj2->dtor_tid, (unsigned long)c->sta_tid);
    }

    CoUninitialize();
    SetEvent(c->done);
    return 0;
}

/* COMW-2: STA calling MTA object in same process */
static LRESULT CALLBACK comw2_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1) return (LRESULT)(w + l);
    return DefWindowProcW(h, m, w, l);
}

typedef struct Comw2Ctx {
    TestObj *mta_obj;
    IStream *st_cf;
    IStream *st_persist;
    HANDLE ready;
    HANDLE stop;
} Comw2Ctx;

static DWORD WINAPI mta_owner_comw2(void *arg)
{
    Comw2Ctx *c = (Comw2Ctx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_test_obj(c->mta_obj);
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&c->mta_obj->cf_vt, &c->st_cf);
    CoMarshalInterThreadInterfaceInStream(&IID_IPersist, (IUnknown *)&c->mta_obj->persist_vt, &c->st_persist);
    SetEvent(c->ready);
    WaitForSingleObject(c->stop, 10000);
    CoUninitialize();
    return 0;
}

static void test_comw2(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = comw2_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Comw2TestWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowW(wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "COMW-2 CreateWindowW");

    TestObj mta_obj;
    Comw2Ctx c = {0};
    c.mta_obj = &mta_obj;
    c.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.stop  = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, mta_owner_comw2, &c, 0, NULL);
    WaitForSingleObject(c.ready, 5000);

    DWORD sta_tid = GetCurrentThreadId();
    mta_obj.target_hwnd = hwnd;
    mta_obj.action = ACT_SENDMSG;

    /* 1. STA -> MTA via IClassFactory proxy */
    IClassFactory *cf = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c.st_cf, &IID_IClassFactory, (void **)&cf)) && cf, "COMW-2 unmarshal CF");
    if (cf) {
        mta_obj.last_cf_tid = 0;
        mta_obj.last_apt_type = -1;
        mta_obj.sendmsg_res = 0;
        HRESULT hr = IClassFactory_LockServer(cf, TRUE);
        CHECK(hr == S_OK, "COMW-2 CF LockServer hr=0x%08lx", (unsigned long)hr);
        CHECK(mta_obj.last_cf_tid != 0 && mta_obj.last_cf_tid != sta_tid,
              "COMW-2: CF on MTA ran on tid %lu (STA=%lu)", (unsigned long)mta_obj.last_cf_tid, (unsigned long)sta_tid);
        CHECK(mta_obj.sendmsg_res == (LRESULT)(0x1234 + 0x5678),
              "COMW-2: SendMessage back to STA returned %ld", (long)mta_obj.sendmsg_res);

        /* Review #166.4: ExitThread inside STA->MTA call must not hang the STA caller */
        mta_obj.action = ACT_EXIT_THREAD;
        hr = IClassFactory_LockServer(cf, TRUE);
        CHECK(hr == (HRESULT)0x800706BEu, "COMW-2/#166.4: ExitThread in STA->MTA returned hr=0x%08lx expected 0x800706BE", (unsigned long)hr);
        mta_obj.action = ACT_SENDMSG;

        IClassFactory_Release(cf);
    }

    /* 2. STA -> MTA via IPersist proxy */
    IPersist *p = NULL;
    CHECK(SUCCEEDED(CoGetInterfaceAndReleaseStream(c.st_persist, &IID_IPersist, (void **)&p)) && p, "COMW-2 unmarshal IPersist");
    if (p) {
        CLSID clsid = {0};
        mta_obj.last_persist_tid = 0;
        mta_obj.last_apt_type = -1;
        mta_obj.sendmsg_res = 0;
        HRESULT hr = IPersist_GetClassID(p, &clsid);
        CHECK(hr == S_OK, "COMW-2 IPersist hr=0x%08lx", (unsigned long)hr);
        CHECK(mta_obj.last_persist_tid != 0 && mta_obj.last_persist_tid != sta_tid,
              "COMW-2: IPersist on MTA ran on tid %lu (STA=%lu)", (unsigned long)mta_obj.last_persist_tid, (unsigned long)sta_tid);
        CHECK(mta_obj.last_apt_type == 1 /* APTTYPE_MTA */,
              "COMW-2: IPersist apt_type=%d expected 1 (APTTYPE_MTA)", mta_obj.last_apt_type);
        CHECK(mta_obj.sendmsg_res == (LRESULT)(0x1234 + 0x5678),
              "COMW-2: SendMessage back to STA returned %ld", (long)mta_obj.sendmsg_res);
        IPersist_Release(p);
    }

    SetEvent(c.stop);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(c.ready);
    CloseHandle(c.stop);
    DestroyWindow(hwnd);
}

/* Review #166.5 & #166.6: in-proc sent-message checks on DataObjectProxy and wrap_iface_proxy error path */
typedef struct Rev166Ctx {
    TestObj *sta1_obj;
    IStream *st_persist;
    IStream *st_data;
    IDataObject *data_proxy;
    HRESULT hr_unmarshal_sync;
    IPersist *unmarshal_ptr;
    HRESULT hr_data_before_reply;
    HRESULT hr_data_after_reply;
    HWND sta2_hwnd;
    HANDLE sta2_ready;
    HANDLE msg_done;
    HANDLE sta2_done;
} Rev166Ctx;
static Rev166Ctx *g_rev166;

static LRESULT CALLBACK rev166_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 20 && g_rev166) {
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        g_rev166->hr_data_before_reply = IDataObject_QueryGetData(g_rev166->data_proxy, &fe);
        IPersist *p = (IPersist *)0x1;
        g_rev166->hr_unmarshal_sync = CoGetInterfaceAndReleaseStream(g_rev166->st_persist, &IID_IPersist, (void **)&p);
        g_rev166->st_persist = NULL;
        g_rev166->unmarshal_ptr = p;
        if (p && p != (IPersist *)0x1) IPersist_Release(p);
        ReplyMessage(1);
        g_rev166->hr_data_after_reply = IDataObject_QueryGetData(g_rev166->data_proxy, &fe);
        SetEvent(g_rev166->msg_done);
        return 1;
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI rev166_sta2_thread(void *arg)
{
    Rev166Ctx *r = (Rev166Ctx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = rev166_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Rev166Sta2Wnd";
    RegisterClassW(&wc);
    r->sta2_hwnd = CreateWindowW(wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CoGetInterfaceAndReleaseStream(r->st_data, &IID_IDataObject, (void **)&r->data_proxy);
    r->st_data = NULL;
    SetEvent(r->sta2_ready);
    pump_until(r->msg_done, 5000);
    if (r->data_proxy) { IDataObject_Release(r->data_proxy); r->data_proxy = NULL; }
    DestroyWindow(r->sta2_hwnd);
    CoUninitialize();
    SetEvent(r->sta2_done);
    return 0;
}

static DWORD WINAPI rev166_sender_thread(void *arg)
{
    Rev166Ctx *r = (Rev166Ctx *)arg;
    SendMessageW(r->sta2_hwnd, WM_APP + 20, 0, 0);
    return 0;
}

static void test_rev166_inproc_sync(TestObj *sta1_obj)
{
    Rev166Ctx r = {0};
    r.sta1_obj = sta1_obj;
    r.sta2_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    r.msg_done   = CreateEventW(NULL, TRUE, FALSE, NULL);
    r.sta2_done  = CreateEventW(NULL, TRUE, FALSE, NULL);
    CoMarshalInterThreadInterfaceInStream(&IID_IPersist, (IUnknown *)&sta1_obj->persist_vt, &r.st_persist);
    CoMarshalInterThreadInterfaceInStream(&IID_IDataObject, (IUnknown *)&sta1_obj->data_vt, &r.st_data);
    g_rev166 = &r;
    HANDLE t2 = CreateThread(NULL, 0, rev166_sta2_thread, &r, 0, NULL);
    pump_until(r.sta2_ready, 5000);
    HANDLE ts = CreateThread(NULL, 0, rev166_sender_thread, &r, 0, NULL);
    pump_until(r.sta2_done, 5000);
    WaitForSingleObject(ts, 5000);
    WaitForSingleObject(t2, 5000);
    CloseHandle(ts); CloseHandle(t2);
    CloseHandle(r.sta2_ready); CloseHandle(r.msg_done); CloseHandle(r.sta2_done);
    g_rev166 = NULL;
    CHECK(r.hr_data_before_reply == (HRESULT)0x8001010Du,
          "#166.6: DataObjectProxy in SendMessage hr=0x%08lx expected 0x8001010D", (unsigned long)r.hr_data_before_reply);
    CHECK(r.hr_data_after_reply == S_OK,
          "#166.6: DataObjectProxy after ReplyMessage hr=0x%08lx expected S_OK", (unsigned long)r.hr_data_after_reply);
    CHECK(r.hr_unmarshal_sync == (HRESULT)0x8001010Du && r.unmarshal_ptr == NULL,
          "#166.5: wrap_iface_proxy on non-E_NOINTERFACE error must not return raw STA ptr (hr=0x%08lx ptr=%p)",
          (unsigned long)r.hr_unmarshal_sync, (void *)r.unmarshal_ptr);
}

static int run_inproc(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "STA CoInit");
    TestObj obj, dtor1, dtor2;
    init_test_obj(&obj);
    init_test_obj(&dtor1);
    init_test_obj(&dtor2);

    InprocCtx c = {0};
    c.sta_tid = GetCurrentThreadId();
    c.obj = &obj;
    c.dtor_obj1 = &dtor1;
    c.dtor_obj2 = &dtor2;
    c.done = CreateEventW(NULL, TRUE, FALSE, NULL);

    CHECK(SUCCEEDED(CoMarshalInterThreadInterfaceInStream(&IID_IPersist, (IUnknown *)&obj.persist_vt, &c.st_persist)), "marshal IPersist");
    CHECK(SUCCEEDED(CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)&obj.disp_vt, &c.st_disp)), "marshal IDispatch");
    CHECK(SUCCEEDED(CoMarshalInterThreadInterfaceInStream(&IID_IDataObject, (IUnknown *)&obj.data_vt, &c.st_data)), "marshal IDataObject");
    CHECK(SUCCEEDED(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&obj.persist_vt, &c.st_unk)), "marshal IUnknown");
    CHECK(SUCCEEDED(CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&obj.cf_vt, &c.st_cf)), "marshal IClassFactory");

    IGlobalInterfaceTable *git = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_StdGIT_t, NULL, CLSCTX_INPROC_SERVER, &IID_IGIT_t, (void **)&git)) && git) {
        CHECK(SUCCEEDED(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)&obj.persist_vt, &IID_IPersist, &c.git_persist)), "GIT reg IPersist");
        CHECK(SUCCEEDED(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)&obj.disp_vt, &IID_IDispatch, &c.git_disp)), "GIT reg IDispatch");
    }

    HMODULE cb = LoadLibraryW(L"combase.dll");
    pRoGetAgileReference_t ro_agile = cb ? (pRoGetAgileReference_t)GetProcAddress(cb, "RoGetAgileReference") : NULL;
    if (ro_agile) {
        HRESULT ahr = ro_agile(0 /* AGILEREFERENCE_DEFAULT */, &IID_IPersist, (IUnknown *)&obj.persist_vt, (void **)&c.agile_persist);
        CHECK(SUCCEEDED(ahr) && c.agile_persist, "RoGetAgileReference hr=0x%08lx", (unsigned long)ahr);
    }

    /* RCM-2: drop STA's own reference so MTA holds the final ref */
    CHECK(SUCCEEDED(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&dtor1.persist_vt, &c.st_dtor_unk)), "marshal dtor1");
    obj_release(&dtor1);
    CHECK(SUCCEEDED(CoMarshalInterThreadInterfaceInStream(&IID_IPersist, (IUnknown *)&dtor2.persist_vt, &c.st_dtor_persist)), "marshal dtor2");
    obj_release(&dtor2);

    HANDLE th = CreateThread(NULL, 0, mta_worker_inproc, &c, 0, NULL);
    CHECK(th != NULL, "CreateThread MTA");
    CHECK(pump_until(c.done, 10000), "STA pump timed out");
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(c.done);

    if (c.agile_persist) c.agile_persist->lpVtbl->Release(c.agile_persist);
    if (git) {
        if (c.git_persist) IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, c.git_persist);
        if (c.git_disp)    IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, c.git_disp);
        IGlobalInterfaceTable_Release(git);
    }

    /* Review #166.5/#166.6: sent-message COMW-1 on DataObjectProxy and wrap_iface_proxy error path */
    test_rev166_inproc_sync(&obj);

    /* COMW-2 on same STA */
    test_comw2();

    CoUninitialize();
    if (!fails) printf("TEST_COM_MARSHAL_1440 INPROC OK\n");
    return fails ? 1 : 0;
}

/* ==================================================================
 * Custom PS (IRcmBig) for RCM-3 (ORPC re-entrancy UAF) & exec_ndr RCM-11
 * ================================================================== */
#ifdef _WIN64
#define RCM3_BYTES (40u * 1024u * 1024u)
#else
#define RCM3_BYTES (2u * 1024u * 1024u)
#endif

typedef struct IRcmBig IRcmBig;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRcmBig *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRcmBig *);
    ULONG   (WINAPI *Release)(IRcmBig *);
    HRESULT (WINAPI *BigCall)(IRcmBig *, DWORD mode, DWORD *out_len, DWORD *out_xor);
} IRcmBigVtbl;
struct IRcmBig { const IRcmBigVtbl *lpVtbl; };
#define IRcmBig_Release(p)       ((p)->lpVtbl->Release(p))
#define IRcmBig_BigCall(p,m,l,x) ((p)->lpVtbl->BigCall((p),(m),(l),(x)))

/* Client proxy for IRcmBig */
typedef struct RcmBigProxy {
    const IRpcProxyBufferVtbl *pb_vt;
    const IRcmBigVtbl         *itf_vt;
    LONG refs;
    IUnknown *outer;
    IRpcChannelBuffer *chan;
} RcmBigProxy;

#define RBP_FROM_PB(p)  ((RcmBigProxy *)(p))
#define RBP_FROM_ITF(p) ((RcmBigProxy *)((char *)(p) - offsetof(RcmBigProxy, itf_vt)))

static HRESULT WINAPI rbp_pb_qi(IRpcProxyBuffer *p, REFIID iid, void **out)
{
    RcmBigProxy *b = RBP_FROM_PB(p);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRpcProxyBuffer)) { *out = &b->pb_vt; InterlockedIncrement(&b->refs); return S_OK; }
    if (IsEqualIID(iid, &IID_IRcmBig)) { *out = &b->itf_vt; IUnknown_AddRef(b->outer); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI rbp_pb_ar(IRpcProxyBuffer *p) { return (ULONG)InterlockedIncrement(&RBP_FROM_PB(p)->refs); }
static ULONG WINAPI rbp_pb_rl(IRpcProxyBuffer *p)
{
    RcmBigProxy *b = RBP_FROM_PB(p);
    LONG r = InterlockedDecrement(&b->refs);
    if (r == 0) {
        if (b->chan) IRpcChannelBuffer_Release(b->chan);
        HeapFree(GetProcessHeap(), 0, b);
    }
    return (ULONG)r;
}
static HRESULT WINAPI rbp_pb_connect(IRpcProxyBuffer *p, IRpcChannelBuffer *ch)
{
    RcmBigProxy *b = RBP_FROM_PB(p);
    if (b->chan) IRpcChannelBuffer_Release(b->chan);
    b->chan = ch;
    if (ch) IRpcChannelBuffer_AddRef(ch);
    return S_OK;
}
static void WINAPI rbp_pb_disconnect(IRpcProxyBuffer *p)
{
    RcmBigProxy *b = RBP_FROM_PB(p);
    if (b->chan) { IRpcChannelBuffer_Release(b->chan); b->chan = NULL; }
}
static const IRpcProxyBufferVtbl g_rbp_pb_vt = { rbp_pb_qi, rbp_pb_ar, rbp_pb_rl, rbp_pb_connect, rbp_pb_disconnect };

static HRESULT WINAPI rbp_itf_qi(IRcmBig *p, REFIID i, void **o) { return IUnknown_QueryInterface(RBP_FROM_ITF(p)->outer, i, o); }
static ULONG   WINAPI rbp_itf_ar(IRcmBig *p) { return IUnknown_AddRef(RBP_FROM_ITF(p)->outer); }
static ULONG   WINAPI rbp_itf_rl(IRcmBig *p) { return IUnknown_Release(RBP_FROM_ITF(p)->outer); }
static HRESULT WINAPI rbp_bigcall(IRcmBig *p, DWORD mode, DWORD *out_len, DWORD *out_xor)
{
    RcmBigProxy *b = RBP_FROM_ITF(p);
    if (!b->chan) return RPC_E_DISCONNECTED;
    RPCOLEMESSAGE msg = {0};
    msg.iMethod = 3;
    msg.cbBuffer = sizeof(DWORD);
    HRESULT hr = IRpcChannelBuffer_GetBuffer(b->chan, &msg, &IID_IRcmBig);
    if (FAILED(hr)) return hr;
    memcpy(msg.Buffer, &mode, sizeof(DWORD));
    ULONG status = 0;
    hr = IRpcChannelBuffer_SendReceive(b->chan, &msg, &status);
    if (FAILED(hr)) return status ? (HRESULT)status : hr;
    HRESULT ret = S_OK;
    if (msg.cbBuffer >= 8) {
        DWORD len = 0;
        memcpy(&ret, msg.Buffer, 4);
        memcpy(&len, (BYTE *)msg.Buffer + 4, 4);
        if (out_len) *out_len = len;
        DWORD x = 0;
        if (len > 0 && msg.cbBuffer >= 8 + len) {
            const BYTE *buf = (const BYTE *)msg.Buffer + 8;
            /* Spot-check start, middle, end to verify full buffer intact (no UAF/corruption) */
            for (DWORD i = 0; i < len; i += 4093) x ^= ((DWORD)buf[i] << ((i & 3) * 8));
            x ^= buf[len - 1];
        }
        if (out_xor) *out_xor = x;
    }
    IRpcChannelBuffer_FreeBuffer(b->chan, &msg);
    return ret;
}
static const IRcmBigVtbl g_rbp_itf_vt = { rbp_itf_qi, rbp_itf_ar, rbp_itf_rl, rbp_bigcall };

/* Server stub for IRcmBig */
typedef struct RcmBigStub {
    const IRpcStubBufferVtbl *sb_vt;
    LONG refs;
    IRcmBig *srv;
} RcmBigStub;

static HRESULT WINAPI rbs_qi(IRpcStubBuffer *p, REFIID i, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IRpcStubBuffer)) { *o = p; InterlockedIncrement(&((RcmBigStub *)p)->refs); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI rbs_ar(IRpcStubBuffer *p) { return (ULONG)InterlockedIncrement(&((RcmBigStub *)p)->refs); }
static ULONG WINAPI rbs_rl(IRpcStubBuffer *p)
{
    RcmBigStub *s = (RcmBigStub *)p;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) { if (s->srv) IRcmBig_Release(s->srv); HeapFree(GetProcessHeap(), 0, s); }
    return (ULONG)r;
}
static HRESULT WINAPI rbs_connect(IRpcStubBuffer *p, IUnknown *u)
{
    RcmBigStub *s = (RcmBigStub *)p;
    if (s->srv) { IRcmBig_Release(s->srv); s->srv = NULL; }
    return u ? IUnknown_QueryInterface(u, &IID_IRcmBig, (void **)&s->srv) : S_OK;
}
static void WINAPI rbs_disconnect(IRpcStubBuffer *p)
{
    RcmBigStub *s = (RcmBigStub *)p;
    if (s->srv) { IRcmBig_Release(s->srv); s->srv = NULL; }
}
static HRESULT WINAPI rbs_invoke(IRpcStubBuffer *p, RPCOLEMESSAGE *msg, IRpcChannelBuffer *ch)
{
    RcmBigStub *s = (RcmBigStub *)p;
    if (!s->srv || msg->cbBuffer < 4) return E_INVALIDARG;
    DWORD mode = 0;
    memcpy(&mode, msg->Buffer, 4);
    DWORD len = 0, dummy = 0;
    HRESULT ret = s->srv->lpVtbl->BigCall(s->srv, mode, &len, &dummy);
    msg->cbBuffer = 8 + len;
    HRESULT hr = IRpcChannelBuffer_GetBuffer(ch, msg, &IID_IRcmBig);
    if (FAILED(hr)) return hr;
    memcpy(msg->Buffer, &ret, 4);
    memcpy((BYTE *)msg->Buffer + 4, &len, 4);
    if (len > 0) {
        BYTE *buf = (BYTE *)msg->Buffer + 8;
        memset(buf, 0x5A, len);
        buf[0] = 0xA5;
        buf[len / 2] = 0x3C;
        buf[len - 1] = 0xC3;
    }
    return S_OK;
}
static IRpcStubBuffer *WINAPI rbs_is_iid(IRpcStubBuffer *p, REFIID i) { return IsEqualIID(i, &IID_IRcmBig) ? p : NULL; }
static ULONG WINAPI rbs_count(IRpcStubBuffer *p) { return ((RcmBigStub *)p)->srv ? 1 : 0; }
static HRESULT WINAPI rbs_dsqi(IRpcStubBuffer *p, void **o) { (void)p;(void)o; return E_NOTIMPL; }
static void WINAPI rbs_dsr(IRpcStubBuffer *p, void *o) { (void)p;(void)o; }
static const IRpcStubBufferVtbl g_rbs_vt = { rbs_qi, rbs_ar, rbs_rl, rbs_connect, rbs_disconnect, rbs_invoke, rbs_is_iid, rbs_count, rbs_dsqi, rbs_dsr };

/* IPSFactoryBuffer for IRcmBig */
static HRESULT WINAPI psf_qi(IPSFactoryBuffer *p, REFIID i, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IPSFactoryBuffer)) { *o = p; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI psf_ar(IPSFactoryBuffer *p) { (void)p; return 2; }
static ULONG WINAPI psf_rl(IPSFactoryBuffer *p) { (void)p; return 1; }
static HRESULT WINAPI psf_create_proxy(IPSFactoryBuffer *p, IUnknown *outer, REFIID iid, IRpcProxyBuffer **ppProxy, void **ppv)
{
    (void)p;
    if (!IsEqualIID(iid, &IID_IRcmBig) || !outer) return E_NOINTERFACE;
    RcmBigProxy *b = (RcmBigProxy *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *b);
    if (!b) return E_OUTOFMEMORY;
    b->pb_vt = &g_rbp_pb_vt;
    b->itf_vt = &g_rbp_itf_vt;
    b->refs = 1;
    b->outer = outer;
    IUnknown_AddRef(outer);
    *ppProxy = (IRpcProxyBuffer *)&b->pb_vt;
    *ppv = &b->itf_vt;
    return S_OK;
}
static HRESULT WINAPI psf_create_stub(IPSFactoryBuffer *p, REFIID iid, IUnknown *srv, IRpcStubBuffer **ppStub)
{
    (void)p;
    if (!IsEqualIID(iid, &IID_IRcmBig)) return E_NOINTERFACE;
    RcmBigStub *s = (RcmBigStub *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    if (!s) return E_OUTOFMEMORY;
    s->sb_vt = &g_rbs_vt;
    s->refs = 1;
    if (srv) {
        HRESULT hr = rbs_connect((IRpcStubBuffer *)s, srv);
        if (FAILED(hr)) { HeapFree(GetProcessHeap(), 0, s); return hr; }
    }
    *ppStub = (IRpcStubBuffer *)s;
    return S_OK;
}
static const IPSFactoryBufferVtbl g_psf_vt = { psf_qi, psf_ar, psf_rl, psf_create_proxy, psf_create_stub };
static IPSFactoryBuffer g_psf = { (IPSFactoryBufferVtbl *)&g_psf_vt };

static DWORD register_big_ps(void)
{
    DWORD c = 0;
    CoRegisterClassObject(&CLSID_RcmPs, (IUnknown *)&g_psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c);
    CoRegisterPSClsid(&IID_IRcmBig, &CLSID_RcmPs);
    return c;
}

/* ==================================================================
 * SUBTEST 2: xproc (RCM-3, RCM-4, RCM-5, RCM-10 xproc, RCM-11 xproc, COMW-1)
 * ================================================================== */
typedef struct SrvObj {
    const IDispatchVtbl *disp_vt;
    const IRcmBigVtbl   *big_vt;
    LONG refs;
    IPersist *client_cb;
    HANDLE dtor_ev;
} SrvObj;

#define SRV_FROM_DISP(p) ((SrvObj *)(p))
#define SRV_FROM_BIG(p)  ((SrvObj *)((char *)(p) - offsetof(SrvObj, big_vt)))

static DWORD g_srv_revoke_cookie;
static SrvObj *g_srv_live_obj;

static HRESULT WINAPI srv_qi(SrvObj *s, REFIID i, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IDispatch)) *o = &s->disp_vt;
    else if (IsEqualIID(i, &IID_IRcmBig)) *o = &s->big_vt;
    else return E_NOINTERFACE;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI srv_ar(SrvObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI srv_rl(SrvObj *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        if (s->client_cb) { IPersist_Release(s->client_cb); s->client_cb = NULL; }
        if (s->dtor_ev) SetEvent(s->dtor_ev);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI s_d_qi(IDispatch *p, REFIID i, void **o) { return srv_qi(SRV_FROM_DISP(p), i, o); }
static ULONG   WINAPI s_d_ar(IDispatch *p) { return srv_ar(SRV_FROM_DISP(p)); }
static ULONG   WINAPI s_d_rl(IDispatch *p) { return srv_rl(SRV_FROM_DISP(p)); }
static HRESULT WINAPI s_d_gtic(IDispatch *p, UINT *n) { (void)p; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI s_d_gti(IDispatch *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI s_d_gion(IDispatch *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)p;(void)r;(void)n;(void)c;(void)l;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI s_d_invoke(IDispatch *p, DISPID id, REFIID r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)fl; (void)ei; (void)ae;
    SrvObj *s = SRV_FROM_DISP(p);
    if (res) { VariantInit(res); V_VT(res) = VT_I4; V_I4(res) = (LONG)id; }
    if (id == 1) return S_OK;
    if (id == 2 && dp && dp->cArgs == 1 && V_VT(&dp->rgvarg[0]) == VT_UNKNOWN && V_UNKNOWN(&dp->rgvarg[0])) {
        if (s->client_cb) { IPersist_Release(s->client_cb); s->client_cb = NULL; }
        return IUnknown_QueryInterface(V_UNKNOWN(&dp->rgvarg[0]), &IID_IPersist, (void **)&s->client_cb);
    }
    if (id == 100) {
        set_test_error_info(&GUID_ErrTest, L"XprocSrc", L"XprocDescFail", L"xproc.chm", 1000);
        return (HRESULT)0x80041440u;
    }
    if (id == 101) {
        set_test_error_info(&GUID_ErrTest, L"XprocSrcOk", L"XprocDescOk", L"xproc_ok.chm", 1001);
        return S_OK;
    }
    if (id == 102) return E_FAIL;
    if (id == 103) return S_OK;
    if (id == 104) RaiseException(0xE0001440u, 0, 0, NULL);
    if (id == 105) {
        /* RCM-4: disconnect this server object */
        return CoDisconnectObject((IUnknown *)s, 0);
    }
    if (id == 106) {
        /* RCM-4: revoke CLSID_RcmRevoke class object */
        if (g_srv_revoke_cookie) {
            DWORD c = g_srv_revoke_cookie;
            g_srv_revoke_cookie = 0;
            return CoRevokeClassObject(c);
        }
        return S_OK;
    }
    if (id == 107) {
        if (s->client_cb) { IPersist_Release(s->client_cb); s->client_cb = NULL; }
        return S_OK;
    }
    return S_OK;
}
static const IDispatchVtbl g_srv_disp_vt = { s_d_qi, s_d_ar, s_d_rl, s_d_gtic, s_d_gti, s_d_gion, s_d_invoke };

static HRESULT WINAPI s_b_qi(IRcmBig *p, REFIID i, void **o) { return srv_qi(SRV_FROM_BIG(p), i, o); }
static ULONG   WINAPI s_b_ar(IRcmBig *p) { return srv_ar(SRV_FROM_BIG(p)); }
static ULONG   WINAPI s_b_rl(IRcmBig *p) { return srv_rl(SRV_FROM_BIG(p)); }
static HRESULT WINAPI s_b_bigcall(IRcmBig *p, DWORD mode, DWORD *out_len, DWORD *out_xor)
{
    (void)out_xor;
    SrvObj *s = SRV_FROM_BIG(p);
    if (mode == 1) {
        /* RCM-3: call back into client STA, which calls us back with mode==2 on a 2nd connection,
         * then return a huge reply! */
        if (s->client_cb) {
            CLSID g = {0};
            IPersist_GetClassID(s->client_cb, &g);
        }
        *out_len = RCM3_BYTES;
        return S_OK;
    }
    if (mode == 2) {
        *out_len = 64;
        return S_OK;
    }
    if (mode == 3) {
        set_test_error_info(&GUID_ErrTest, L"NdrSrc", L"NdrDescFail", L"ndr.chm", 3003);
        *out_len = 0;
        return (HRESULT)0x80041440u;
    }
    if (mode == 4) {
        *out_len = 0;
        return S_OK;
    }
    if (mode == 5) RaiseException(0xE0001440u, 0, 0, NULL);
    *out_len = 0;
    return S_OK;
}
static const IRcmBigVtbl g_srv_big_vt = { s_b_qi, s_b_ar, s_b_rl, s_b_bigcall };

typedef struct SrvFactory {
    const IClassFactoryVtbl *vt;
    LONG refs;
    HANDLE dtor_ev;
} SrvFactory;

static HRESULT WINAPI sf_qi(IClassFactory *p, REFIID i, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IClassFactory)) { *o = p; InterlockedIncrement(&((SrvFactory *)p)->refs); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI sf_ar(IClassFactory *p) { return (ULONG)InterlockedIncrement(&((SrvFactory *)p)->refs); }
static ULONG WINAPI sf_rl(IClassFactory *p) { return (ULONG)InterlockedDecrement(&((SrvFactory *)p)->refs); }
static HRESULT WINAPI sf_create(IClassFactory *p, IUnknown *outer, REFIID iid, void **out)
{
    (void)outer;
    SrvFactory *f = (SrvFactory *)p;
    SrvObj *s = (SrvObj *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    if (!s) return E_OUTOFMEMORY;
    s->disp_vt = &g_srv_disp_vt;
    s->big_vt  = &g_srv_big_vt;
    s->refs    = 1;
    s->dtor_ev = f->dtor_ev;
    g_srv_live_obj = s;
    HRESULT hr = srv_qi(s, iid, out);
    srv_rl(s);
    return hr;
}
static HRESULT WINAPI sf_lock(IClassFactory *p, BOOL l) { (void)p;(void)l; return S_OK; }
static const IClassFactoryVtbl g_sf_vt = { sf_qi, sf_ar, sf_rl, sf_create, sf_lock };

static int run_server_mode(const char *ev_ready_name, const char *ev_dtor_name, const char *ev_stop_name)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    DWORD ps_c = register_big_ps();
    HANDLE ev_ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_ready_name);
    HANDLE ev_dtor  = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_dtor_name);
    HANDLE ev_stop  = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_stop_name);

    SrvFactory fac_main = { &g_sf_vt, 1, ev_dtor };
    SrvFactory fac_rev  = { &g_sf_vt, 1, NULL };
    DWORD c1 = 0;
    CoRegisterClassObject(&CLSID_RcmXproc,  (IUnknown *)&fac_main, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &c1);
    CoRegisterClassObject(&CLSID_RcmRevoke, (IUnknown *)&fac_rev,  CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &g_srv_revoke_cookie);
    if (ev_ready) SetEvent(ev_ready);
    if (ev_stop) pump_until(ev_stop, 20000);
    if (c1) CoRevokeClassObject(c1);
    if (g_srv_revoke_cookie) CoRevokeClassObject(g_srv_revoke_cookie);
    if (ps_c) CoRevokeClassObject(ps_c);
    CoUninitialize();
    if (ev_ready) CloseHandle(ev_ready);
    if (ev_dtor)  CloseHandle(ev_dtor);
    if (ev_stop)  CloseHandle(ev_stop);
    return 0;
}

/* Client-side callback for RCM-3: calls server with mode==2 on 2nd connection */
typedef struct ClientCb {
    const IPersistVtbl *vt;
    LONG refs;
    IRcmBig *big;
    int called;
} ClientCb;
static HRESULT WINAPI ccb_qi(IPersist *p, REFIID i, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IPersist)) { *o = p; InterlockedIncrement(&((ClientCb *)p)->refs); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI ccb_ar(IPersist *p) { return (ULONG)InterlockedIncrement(&((ClientCb *)p)->refs); }
static ULONG WINAPI ccb_rl(IPersist *p) { return (ULONG)InterlockedDecrement(&((ClientCb *)p)->refs); }
static HRESULT WINAPI ccb_getclsid(IPersist *p, CLSID *clsid)
{
    ClientCb *c = (ClientCb *)p;
    c->called++;
    if (clsid) *clsid = CLSID_RcmXproc;
    DWORD len = 0, x = 0;
    /* Re-entrant call into server creates a 2nd connection which becomes idle on return! */
    IRcmBig_BigCall(c->big, 2, &len, &x);
    return S_OK;
}
static const IPersistVtbl g_ccb_vt = { ccb_qi, ccb_ar, ccb_rl, ccb_getclsid };

/* COMW-1: window procedure handling SendMessage vs ReplyMessage vs SendNotifyMessage */
typedef struct Comw1Ctx {
    IDispatch *srv;
    HRESULT hr_before_reply_call;
    HRESULT hr_before_reply_cci;
    HRESULT hr_after_reply_call;
    HRESULT hr_after_reply_cci;
    HRESULT hr_notify_call;
    HANDLE notify_done;
} Comw1Ctx;
static Comw1Ctx *g_comw1;

static LRESULT CALLBACK comw1_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 10 && g_comw1) {
        DISPPARAMS dp = {0}; VARIANT res; VariantInit(&res);
        IUnknown *u = NULL;
        g_comw1->hr_before_reply_call = IDispatch_Invoke(g_comw1->srv, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        g_comw1->hr_before_reply_cci  = CoCreateInstance(&CLSID_RcmXproc, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&u);
        if (u) { IUnknown_Release(u); u = NULL; }
        ReplyMessage(1);
        g_comw1->hr_after_reply_call  = IDispatch_Invoke(g_comw1->srv, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        g_comw1->hr_after_reply_cci   = CoCreateInstance(&CLSID_RcmXproc, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&u);
        if (u) { IUnknown_Release(u); u = NULL; }
        return 1;
    }
    if (m == WM_APP + 11 && g_comw1) {
        DISPPARAMS dp = {0}; VARIANT res; VariantInit(&res);
        g_comw1->hr_notify_call = IDispatch_Invoke(g_comw1->srv, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        SetEvent(g_comw1->notify_done);
        return 1;
    }
    return DefWindowProcW(h, m, w, l);
}

typedef struct Comw1Sender { HWND hwnd; HANDLE done; } Comw1Sender;
static DWORD WINAPI comw1_sender_thread(void *arg)
{
    Comw1Sender *s = (Comw1Sender *)arg;
    SendMessageW(s->hwnd, WM_APP + 10, 0, 0);
    SendNotifyMessageW(s->hwnd, WM_APP + 11, 0, 0);
    SetEvent(s->done);
    return 0;
}

typedef struct Rcm5Ctx {
    DWORD coinit_flags;
    HANDLE ev_dtor;
} Rcm5Ctx;

static DWORD WINAPI rcm5_client_thread(void *arg)
{
    Rcm5Ctx *c = (Rcm5Ctx *)arg;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, c->coinit_flags)), "RCM-5 CoInit(0x%lx)", (unsigned long)c->coinit_flags);
    ResetEvent(c->ev_dtor);
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_RcmXproc, NULL, CLSCTX_LOCAL_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "RCM-5 CCI hr=0x%08lx", (unsigned long)hr);
    if (disp) {
        /* Leak proxy intentionally across CoUninitialize -> server object MUST die promptly! */
        CoUninitialize();
        DWORD w = WaitForSingleObject(c->ev_dtor, 3000);
        CHECK(w == WAIT_OBJECT_0, "RCM-5 (flags=0x%lx): server object still alive after CoUninitialize!", (unsigned long)c->coinit_flags);

        /* Old pointer answers 0x800401FD (CO_E_OBJNOTCONNECTED) before AND after fresh CoInitializeEx */
        DISPPARAMS dp = {0}; VARIANT res; VariantInit(&res);
        hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(hr == (HRESULT)0x800401FDu, "RCM-5: call after CoUninit hr=0x%08lx expected 0x800401FD", (unsigned long)hr);

        CHECK(SUCCEEDED(CoInitializeEx(NULL, c->coinit_flags)), "RCM-5 re-CoInit");
        hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(hr == (HRESULT)0x800401FDu, "RCM-5: call after re-CoInit hr=0x%08lx expected 0x800401FD", (unsigned long)hr);

        ULONG rc = IDispatch_Release(disp);
        CHECK(rc == 0, "RCM-5: Release after CoUninit returned %lu expected 0", (unsigned long)rc);
        CoUninitialize();
    } else {
        CoUninitialize();
    }
    return 0;
}

static int run_xproc(void)
{
    DWORD pid = GetCurrentProcessId();
    char ev_ready_name[64], ev_dtor_name[64], ev_stop_name[64];
    snprintf(ev_ready_name, sizeof ev_ready_name, "Local\\RcmReady_%lu", (unsigned long)pid);
    snprintf(ev_dtor_name,  sizeof ev_dtor_name,  "Local\\RcmDtor_%lu",  (unsigned long)pid);
    snprintf(ev_stop_name,  sizeof ev_stop_name,  "Local\\RcmStop_%lu",  (unsigned long)pid);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_dtor  = CreateEventA(NULL, TRUE, FALSE, ev_dtor_name);
    HANDLE ev_stop  = CreateEventA(NULL, TRUE, FALSE, ev_stop_name);

    char exe[MAX_PATH], cmd[MAX_PATH * 2];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" --server %s %s %s", exe, ev_ready_name, ev_dtor_name, ev_stop_name);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = {0};
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn server");
    CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0, "server ready");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "xproc STA CoInit");
    DWORD ps_c = register_big_ps();

    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_RcmXproc, NULL, CLSCTX_LOCAL_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "xproc CCI hr=0x%08lx", (unsigned long)hr);

    if (disp) {
        IRcmBig *big = NULL;
        hr = IDispatch_QueryInterface(disp, &IID_IRcmBig, (void **)&big);
        CHECK(SUCCEEDED(hr) && big != NULL, "xproc QI IRcmBig hr=0x%08lx", (unsigned long)hr);

        /* RCM-3: re-entrant callback + huge reply via ClientChannel::SendReceive */
        if (big) {
            ClientCb cb = { &g_ccb_vt, 1, big, 0 };
            VARIANT arg; VariantInit(&arg); V_VT(&arg) = VT_UNKNOWN; V_UNKNOWN(&arg) = (IUnknown *)&cb;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res; VariantInit(&res);
            CHECK(SUCCEEDED(IDispatch_Invoke(disp, 2, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL)), "register callback");

            DWORD out_len = 0, out_xor = 0;
            hr = IRcmBig_BigCall(big, 1, &out_len, &out_xor);
            CHECK(hr == S_OK && out_len == RCM3_BYTES && cb.called == 1,
                  "RCM-3: BigCall hr=0x%08lx len=%lu called=%d", (unsigned long)hr, (unsigned long)out_len, cb.called);
            /* Compute expected xor */
            DWORD exp_xor = 0;
            for (DWORD i = 0; i < RCM3_BYTES; i += 4093) {
                BYTE b = (i == 0) ? 0xA5 : (i == RCM3_BYTES / 2) ? 0x3C : (i == RCM3_BYTES - 1) ? 0xC3 : 0x5A;
                exp_xor ^= ((DWORD)b << ((i & 3) * 8));
            }
            exp_xor ^= 0xC3;
            CHECK(out_xor == exp_xor, "RCM-3: reply data corrupted (got 0x%08lx expected 0x%08lx)", (unsigned long)out_xor, (unsigned long)exp_xor);

            /* Release server's callback ref */
            DISPPARAMS dp0 = {0};
            IDispatch_Invoke(disp, 107, &IID_NULL, 0, DISPATCH_METHOD, &dp0, &res, NULL, NULL);

            /* RCM-11 on exec_ndr / ClientChannel */
            set_test_error_info(&GUID_ErrStale, L"Stale", L"Stale", L"s.chm", 1);
            hr = IRcmBig_BigCall(big, 3, &out_len, &out_xor);
            CHECK(hr == (HRESULT)0x80041440u, "RCM-11 ndr fail hr=0x%08lx", (unsigned long)hr);
            check_error_info("RCM-11 ndr fail", &GUID_ErrTest, L"NdrSrc", L"NdrDescFail", L"ndr.chm", 3003);

            set_test_error_info(&GUID_ErrStale, L"Stale", L"Stale", L"s.chm", 1);
            hr = IRcmBig_BigCall(big, 4, &out_len, &out_xor);
            CHECK(hr == S_OK, "RCM-11 ndr clear hr=0x%08lx", (unsigned long)hr);
            check_no_error_info("RCM-11 ndr clear");

            /* RCM-10 on exec_ndr */
            hr = IRcmBig_BigCall(big, 5, &out_len, &out_xor);
            CHECK(hr == (HRESULT)0x80010105u, "RCM-10 ndr exc hr=0x%08lx expected 0x80010105", (unsigned long)hr);

            IRcmBig_Release(big);
        }

        /* RCM-11 on exec_call / proxy_call */
        {
            DISPPARAMS dp = {0}; VARIANT res; VariantInit(&res);
            set_test_error_info(&GUID_ErrStale, L"Stale", L"Stale", L"s.chm", 1);
            hr = IDispatch_Invoke(disp, 100, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == (HRESULT)0x80041440u, "RCM-11 xproc fail hr=0x%08lx", (unsigned long)hr);
            check_error_info("RCM-11 xproc fail", &GUID_ErrTest, L"XprocSrc", L"XprocDescFail", L"xproc.chm", 1000);

            set_test_error_info(&GUID_ErrStale, L"Stale", L"Stale", L"s.chm", 1);
            hr = IDispatch_Invoke(disp, 101, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK, "RCM-11 xproc ok hr=0x%08lx", (unsigned long)hr);
            check_error_info("RCM-11 xproc ok", &GUID_ErrTest, L"XprocSrcOk", L"XprocDescOk", L"xproc_ok.chm", 1001);

            set_test_error_info(&GUID_ErrStale, L"Stale", L"Stale", L"s.chm", 1);
            hr = IDispatch_Invoke(disp, 102, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == E_FAIL, "RCM-11 xproc clear-fail hr=0x%08lx", (unsigned long)hr);
            check_no_error_info("RCM-11 xproc clear-fail");

            set_test_error_info(&GUID_ErrStale, L"Stale", L"Stale", L"s.chm", 1);
            hr = IDispatch_Invoke(disp, 103, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK, "RCM-11 xproc clear-ok hr=0x%08lx", (unsigned long)hr);
            check_no_error_info("RCM-11 xproc clear-ok");
        }

        /* RCM-10 on exec_call */
        {
            DISPPARAMS dp = {0}; VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(disp, 104, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == (HRESULT)0x80010105u, "RCM-10 xproc exc hr=0x%08lx expected 0x80010105", (unsigned long)hr);
            hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK, "RCM-10 xproc server alive hr=0x%08lx", (unsigned long)hr);
        }

        /* COMW-1: sent message refuses cross-process COM call & CoCreateInstance(LOCAL_SERVER), works after ReplyMessage & SendNotifyMessage */
        {
            WNDCLASSW wc = {0};
            wc.lpfnWndProc = comw1_wndproc;
            wc.hInstance = GetModuleHandleW(NULL);
            wc.lpszClassName = L"Comw1TestWnd";
            RegisterClassW(&wc);
            HWND hwnd = CreateWindowW(wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
            Comw1Ctx w1 = { disp, E_FAIL, E_FAIL, E_FAIL, E_FAIL, E_FAIL, CreateEventW(NULL, TRUE, FALSE, NULL) };
            g_comw1 = &w1;
            Comw1Sender snd = { hwnd, CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE sth = CreateThread(NULL, 0, comw1_sender_thread, &snd, 0, NULL);
            CHECK(pump_until(w1.notify_done, 5000), "COMW-1 pump");
            WaitForSingleObject(sth, 5000);
            CloseHandle(sth);
            CloseHandle(snd.done);
            CloseHandle(w1.notify_done);
            g_comw1 = NULL;
            DestroyWindow(hwnd);
            CHECK(w1.hr_before_reply_call == (HRESULT)0x8001010Du, "COMW-1 call in SendMessage hr=0x%08lx expected 0x8001010D", (unsigned long)w1.hr_before_reply_call);
            CHECK(w1.hr_before_reply_cci  == (HRESULT)0x8001010Du, "COMW-1 CCI in SendMessage hr=0x%08lx expected 0x8001010D", (unsigned long)w1.hr_before_reply_cci);
            CHECK(w1.hr_after_reply_call  == S_OK, "COMW-1 call after ReplyMessage hr=0x%08lx", (unsigned long)w1.hr_after_reply_call);
            CHECK(w1.hr_after_reply_cci   == S_OK, "COMW-1 CCI after ReplyMessage hr=0x%08lx", (unsigned long)w1.hr_after_reply_cci);
            CHECK(w1.hr_notify_call       == S_OK, "COMW-1 call in SendNotifyMessage hr=0x%08lx", (unsigned long)w1.hr_notify_call);
        }

        /* RCM-4 (part A): CoRevokeClassObject disconnects cross-process class factory proxy -> 0x80010108 */
        {
            IClassFactory *rcf = NULL;
            hr = CoGetClassObject(&CLSID_RcmRevoke, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&rcf);
            CHECK(SUCCEEDED(hr) && rcf != NULL, "RCM-4 get revoke CF hr=0x%08lx", (unsigned long)hr);
            if (rcf) {
                DISPPARAMS dp = {0}; VARIANT res; VariantInit(&res);
                CHECK(SUCCEEDED(IDispatch_Invoke(disp, 106, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL)), "RCM-4 server CoRevokeClassObject");
                IUnknown *tmp = NULL;
                hr = IClassFactory_CreateInstance(rcf, NULL, &IID_IUnknown, (void **)&tmp);
                CHECK(hr == (HRESULT)0x80010108u, "RCM-4: call on revoked CF hr=0x%08lx expected 0x80010108", (unsigned long)hr);
                if (tmp) IUnknown_Release(tmp);
                IClassFactory_Release(rcf);
            }
        }

        /* RCM-4 (part B): CoDisconnectObject disconnects cross-process object proxy -> 0x80010108 and releases server ref */
        {
            ResetEvent(ev_dtor);
            DISPPARAMS dp = {0}; VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(disp, 105, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK, "RCM-4 server CoDisconnectObject hr=0x%08lx", (unsigned long)hr);
            CHECK(WaitForSingleObject(ev_dtor, 3000) == WAIT_OBJECT_0, "RCM-4: server object ref dropped on CoDisconnectObject");
            hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == (HRESULT)0x80010108u, "RCM-4: call after CoDisconnectObject hr=0x%08lx expected 0x80010108", (unsigned long)hr);
        }

        IDispatch_Release(disp);
    }

    if (ps_c) CoRevokeClassObject(ps_c);
    CoUninitialize();

    /* RCM-5: CoUninitialize on both STA and MTA client threads releases cross-process proxies & returns 800401FD */
    {
        Rcm5Ctx c_sta = { COINIT_APARTMENTTHREADED, ev_dtor };
        HANDLE t1 = CreateThread(NULL, 0, rcm5_client_thread, &c_sta, 0, NULL);
        WaitForSingleObject(t1, 8000);
        CloseHandle(t1);

        Rcm5Ctx c_mta = { COINIT_MULTITHREADED, ev_dtor };
        HANDLE t2 = CreateThread(NULL, 0, rcm5_client_thread, &c_mta, 0, NULL);
        WaitForSingleObject(t2, 8000);
        CloseHandle(t2);
    }

    SetEvent(ev_stop);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(ev_ready);
    CloseHandle(ev_dtor);
    CloseHandle(ev_stop);

    if (!fails) printf("TEST_COM_MARSHAL_1440 XPROC OK\n");
    return fails ? 1 : 0;
}

/* ==================================================================
 * SUBTEST 3: lib (RCM-6 CoFreeUnusedLibrariesEx delay/model, RCM-7 LocalServer32 view/bitness)
 * ================================================================== */
static void reg_comserver_model(const char *dll_path, const char *model)
{
    const char *key = "Software\\Classes\\CLSID\\{6D1F4A60-3C2B-4E59-9A1E-2B7C5D9E0F11}\\InprocServer32";
    HKEY hk = NULL;
    RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    if (hk) {
        RegSetValueExA(hk, NULL, 0, REG_SZ, (const BYTE *)dll_path, (DWORD)strlen(dll_path) + 1);
        if (model) RegSetValueExA(hk, "ThreadingModel", 0, REG_SZ, (const BYTE *)model, (DWORD)strlen(model) + 1);
        else RegDeleteValueA(hk, "ThreadingModel");
        RegCloseKey(hk);
    }
}

static void unreg_comserver(void)
{
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{6D1F4A60-3C2B-4E59-9A1E-2B7C5D9E0F11}");
}

static void load_and_drop_comserver(void)
{
    IUnknown *u = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TestAddDll, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAddDll, (void **)&u);
    CHECK(SUCCEEDED(hr) && u != NULL, "RCM-6 CCI comserver hr=0x%08lx", (unsigned long)hr);
    if (u) IUnknown_Release(u);
    CHECK(GetModuleHandleA("comserver.dll") != NULL, "RCM-6 comserver.dll loaded");
}

typedef void (WINAPI *pCoFreeUnusedEx_t)(DWORD, DWORD);

static int run_view_server_mode(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    SrvFactory fac = { &g_sf_vt, 1, NULL };
    DWORD c = 0;
    CoRegisterClassObject(&CLSID_RcmView, (IUnknown *)&fac, CLSCTX_LOCAL_SERVER, REGCLS_SINGLEUSE, &c);
    /* Wait briefly for activation to complete, then exit */
    DWORD start = GetTickCount();
    while (GetTickCount() - start < 3000) {
        MSG msg;
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        else Sleep(10);
        if (fac.refs > 1) break;
    }
    Sleep(150);
    if (c) CoRevokeClassObject(c);
    CoUninitialize();
    return 0;
}

static volatile LONG g_dcun_asked;
static HRESULT WINAPI ask_cf_qi(IClassFactory *p, REFIID i, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IClassFactory)) { *o = p; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI ask_cf_ar(IClassFactory *p) { (void)p; return 2; }
static ULONG WINAPI ask_cf_rl(IClassFactory *p) { (void)p; return 1; }
static HRESULT WINAPI ask_cf_create(IClassFactory *p, IUnknown *u, REFIID i, void **o)
{
    (void)u;
    if (IsEqualIID(i, &IID_IUnknown)) { *o = p; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI ask_cf_lock(IClassFactory *p, BOOL l) { (void)p;(void)l; return S_OK; }
static const IClassFactoryVtbl g_ask_cf_vt = { ask_cf_qi, ask_cf_ar, ask_cf_rl, ask_cf_create, ask_cf_lock };
static IClassFactory g_ask_cf = { (IClassFactoryVtbl *)&g_ask_cf_vt };

__declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void **out)
{
    if (!IsEqualGUID(clsid, &CLSID_AskCount)) { *out = NULL; return CLASS_E_CLASSNOTAVAILABLE; }
    return ask_cf_qi(&g_ask_cf, iid, out);
}
__declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(void)
{
    InterlockedIncrement(&g_dcun_asked);
    return S_OK;
}

static void reg_askcount_model(const char *exe_path, const char *model)
{
    const char *key = "Software\\Classes\\CLSID\\{6B4E1440-0008-4F00-9001-AABBCCDDEE08}\\InprocServer32";
    HKEY hk = NULL;
    RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    if (hk) {
        RegSetValueExA(hk, NULL, 0, REG_SZ, (const BYTE *)exe_path, (DWORD)strlen(exe_path) + 1);
        if (model) RegSetValueExA(hk, "ThreadingModel", 0, REG_SZ, (const BYTE *)model, (DWORD)strlen(model) + 1);
        else RegDeleteValueA(hk, "ThreadingModel");
        RegCloseKey(hk);
    }
}

static int run_lib(void)
{
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    pCoFreeUnusedEx_t free_ex = (pCoFreeUnusedEx_t)GetProcAddress(ole, "CoFreeUnusedLibrariesEx");
    CHECK(free_ex != NULL, "GetProcAddress CoFreeUnusedLibrariesEx");

    char exe[MAX_PATH], dll[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    strcpy(dll, exe);
    char *sl = strrchr(dll, '\\');
    if (sl) strcpy(sl + 1, "comserver.dll");

    /* RCM-6 part 1: MTA + Free */
    reg_comserver_model(dll, "Free");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    load_and_drop_comserver();
    CoFreeUnusedLibraries();
    CHECK(GetModuleHandleA("comserver.dll") != NULL, "RCM-6: MTA+Free must NOT unload immediately on CoFreeUnusedLibraries");
    free_ex(250, 0);
    CHECK(GetModuleHandleA("comserver.dll") != NULL, "RCM-6: MTA+Free must NOT unload before 250ms delay");
    Sleep(300);
    free_ex(250, 0);
    CHECK(GetModuleHandleA("comserver.dll") == NULL, "RCM-6: MTA+Free must unload after 250ms delay");

    /* RCM-6 part 2: MTA + Free + Ex(0) unloads immediately */
    load_and_drop_comserver();
    free_ex(0, 0);
    CHECK(GetModuleHandleA("comserver.dll") == NULL, "RCM-6: MTA+Free Ex(0) must unload immediately");

    /* RCM-6 part 3: MTA + Apartment stays on Ex(0), unloads on CoUninitialize */
    reg_comserver_model(dll, "Apartment");
    load_and_drop_comserver();
    free_ex(0, 0);
    CHECK(GetModuleHandleA("comserver.dll") != NULL, "RCM-6: MTA+Apartment must stay on Ex(0)");
    CoUninitialize();
    CHECK(GetModuleHandleA("comserver.dll") == NULL, "RCM-6: CoUninitialize must unload all servers");

    /* RCM-6 part 4: STA + Apartment unloads immediately on CoFreeUnusedLibraries */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    load_and_drop_comserver();
    CoFreeUnusedLibraries();
    CHECK(GetModuleHandleA("comserver.dll") == NULL, "RCM-6: STA+Apartment must unload immediately");

    /* RCM-6 part 5: STA + Both stays on CoFreeUnusedLibraries, unloads on Ex(0) */
    reg_comserver_model(dll, "Both");
    load_and_drop_comserver();
    CoFreeUnusedLibraries();
    CHECK(GetModuleHandleA("comserver.dll") != NULL, "RCM-6: STA+Both must stay on CoFreeUnusedLibraries");
    free_ex(0, 0);
    CHECK(GetModuleHandleA("comserver.dll") == NULL, "RCM-6: STA+Both must unload on Ex(0)");

    /* RCM-6 part 6: STA + Free stays on Ex(0), unloads on CoUninitialize */
    reg_comserver_model(dll, "Free");
    load_and_drop_comserver();
    free_ex(0, 0);
    CHECK(GetModuleHandleA("comserver.dll") != NULL, "RCM-6: STA+Free must stay on Ex(0)");
    CoUninitialize();
    CHECK(GetModuleHandleA("comserver.dll") == NULL, "RCM-6: STA CoUninitialize must unload Free server");
    unreg_comserver();

    /* Review #166.3 (RUN27 JG 5): DllCanUnloadNow must be asked on EVERY call even for Free-from-STA / Apartment-from-MTA */
    {
        IUnknown *u = NULL;
        reg_askcount_model(exe, "Free");
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        HRESULT hr = CoCreateInstance(&CLSID_AskCount, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
        CHECK(SUCCEEDED(hr) && u != NULL, "#166.3 CCI AskCount Free hr=0x%08lx", (unsigned long)hr);
        if (u) { IUnknown_Release(u); u = NULL; }
        g_dcun_asked = 0;
        free_ex(0, 0);
        free_ex(0, 0);
        CHECK(g_dcun_asked == 2, "#166.3: STA+Free DllCanUnloadNow asked=%ld expected 2", (long)g_dcun_asked);
        CoUninitialize();

        reg_askcount_model(exe, "Apartment");
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        hr = CoCreateInstance(&CLSID_AskCount, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
        CHECK(SUCCEEDED(hr) && u != NULL, "#166.3 CCI AskCount Apt hr=0x%08lx", (unsigned long)hr);
        if (u) { IUnknown_Release(u); u = NULL; }
        g_dcun_asked = 0;
        free_ex(0, 0);
        free_ex(0, 0);
        CHECK(g_dcun_asked == 2, "#166.3: MTA+Apartment DllCanUnloadNow asked=%ld expected 2", (long)g_dcun_asked);
        CoUninitialize();
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{6B4E1440-0008-4F00-9001-AABBCCDDEE08}");
    }

    /* RCM-7: LocalServer32 registered ONLY in the OTHER registry view + ACTIVATE_32/64_BIT_SERVER */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    {
#ifdef _WIN64
        REGSAM other_view = KEY_WOW64_32KEY;
        DWORD wrong_flag  = 0x40000u; /* CLSCTX_ACTIVATE_32_BIT_SERVER (exe is 64-bit) */
        DWORD right_flag  = 0x80000u; /* CLSCTX_ACTIVATE_64_BIT_SERVER */
#else
        REGSAM other_view = KEY_WOW64_64KEY;
        DWORD wrong_flag  = 0x80000u; /* CLSCTX_ACTIVATE_64_BIT_SERVER (exe is 32-bit) */
        DWORD right_flag  = 0x40000u; /* CLSCTX_ACTIVATE_32_BIT_SERVER */
#endif
        const char *k = "Software\\Classes\\CLSID\\{6B4E1440-0005-4F00-9001-AABBCCDDEE05}\\LocalServer32";
        char cmd[MAX_PATH + 32];
        snprintf(cmd, sizeof cmd, "\"%s\" --view-server", exe);
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, k, 0, NULL, 0, KEY_WRITE | other_view, NULL, &hk, NULL);
        CHECK(rc == ERROR_SUCCESS && hk != NULL, "RCM-7 create other-view LocalServer32 rc=%ld", (long)rc);
        if (hk) {
            RegSetValueExA(hk, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)strlen(cmd) + 1);
            RegCloseKey(hk);
        }

        /* 1. Opposite bitness flag -> REGDB_E_CLASSNOTREG (0x80040154) */
        IClassFactory *cf = NULL;
        HRESULT hr = CoGetClassObject(&CLSID_RcmView, CLSCTX_LOCAL_SERVER | wrong_flag, NULL, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == REGDB_E_CLASSNOTREG, "RCM-7 wrong bitness flag hr=0x%08lx expected REGDB_E_CLASSNOTREG", (unsigned long)hr);
        if (cf) { IClassFactory_Release(cf); cf = NULL; }

        /* 2. No bitness flag -> finds LocalServer32 in other view and activates */
        hr = CoGetClassObject(&CLSID_RcmView, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, "RCM-7 other view no flag hr=0x%08lx", (unsigned long)hr);
        if (cf) { IClassFactory_Release(cf); cf = NULL; }

        /* 3. Matching bitness flag -> activates */
        hr = CoGetClassObject(&CLSID_RcmView, CLSCTX_LOCAL_SERVER | right_flag, NULL, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, "RCM-7 matching bitness flag hr=0x%08lx", (unsigned long)hr);
        if (cf) { IClassFactory_Release(cf); cf = NULL; }

        HKEY hclsid = NULL;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID", 0, KEY_ALL_ACCESS | other_view, &hclsid) == ERROR_SUCCESS) {
            RegDeleteTreeA(hclsid, "{6B4E1440-0005-4F00-9001-AABBCCDDEE05}");
            RegCloseKey(hclsid);
        }
    }
    CoUninitialize();

    if (!fails) printf("TEST_COM_MARSHAL_1440 LIB OK\n");
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 5 && strcmp(argv[1], "--server") == 0)
        return run_server_mode(argv[2], argv[3], argv[4]);
    if (argc >= 2 && strcmp(argv[1], "--view-server") == 0)
        return run_view_server_mode();
    if (argc >= 2 && strcmp(argv[1], "inproc") == 0)
        return run_inproc();
    if (argc >= 2 && strcmp(argv[1], "xproc") == 0)
        return run_xproc();
    if (argc >= 2 && strcmp(argv[1], "lib") == 0)
        return run_lib();
    fprintf(stderr, "usage: %s inproc|xproc|lib\n", argv[0]);
    return 2;
}
