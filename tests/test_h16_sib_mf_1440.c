/*
 * Hunt-16 Sibling Scan Regression Tests (wmi, wgi, mfplay, mfbuffer, mfdxgi, mfwriter, dshow_base, dshow_render):
 *   - SIB-H16CB-16  (wmi.cpp):          Missing SelfPin in Context::SetValue, HiPerfEnum::AddObjects,
 *                                       Refresher::{add_object_by_path, add_object_by_template, add_refresher, add_enum}
 *                                       + SEH unwind leak in HiPerfEnum::AddObjects / Refresher
 *   - SIB-H16IO-15  (wmi.cpp):          ClassObject::lock_obj dead-holder TerminateThread hang
 *   - SIB-H16IO-24  (wmi.cpp):          Post-AppCall raw guest writes in CopyProxy, CreateObjectStub,
 *                                       Refresher::{add_object_by_path, add_object_by_template, add_refresher, add_enum}
 *   - SIB-H16CB2-12 (wmi.cpp):          Host .rodata / STL string args passed to guest IWbemClassObject::Get
 *   - SIB-H16CB-13  (wgi.cpp):          Missing SelfPin in ControllerPart::{add_HeadsetConnected, Disconnected, UserChanged}
 *   - SIB-H16CB-7   (mfplay.cpp):       Missing SelfPin in MediaItem::SetStreamSink
 *   - SIB-H16CB-27  (mfplay/mfbuffer/mfdxgi): Unwrapped stack ComRef/ComBox across SEH unwind
 *   - SIB-H16CB-8   (mfwriter.cpp):     Missing SelfPin in SinkEncoderMft::ProcessInput / SetInputType / SetOutputType
 *   - SIB-H16CB-10  (dshow_base/render): Missing SelfPin in BaseFilter::SetSyncSource, FilterConfig::SetImageCompositor,
 *                                       OverlayImpl::Advise, DDrawVideoStub::SetDirectDraw
 *   - SIB-H16CB-28  (dshow_base.cpp):   Unwrapped stack DShowRef in slot_addref across SEH unwind
 *   - SIB-H16CB2-19 (dshow_render.cpp): Host .rodata property names passed to guest IPropertyBag::{Read,Write}
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <ocidl.h>
#include <wbemidl.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mferror.h>
#include <d3d11.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ---- Watchdog (prevents hang regressions like SIB-H16IO-15 from stalling) ---- */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: watchdog expired (%lu ms) at stage '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

/* ---- Thread-local VEH + setjmp helper ---- */
#define TEST_SEH_CODE 0xE016F144u
static DWORD g_seh_tls = TLS_OUT_OF_INDEXES;

typedef struct {
    jmp_buf jb;
    volatile LONG armed;
    volatile DWORD caught;
} SehCtx;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_tls == TLS_OUT_OF_INDEXES) return EXCEPTION_CONTINUE_SEARCH;
    SehCtx *ctx = (SehCtx *)TlsGetValue(g_seh_tls);
    if (!ctx || !InterlockedCompareExchange(&ctx->armed, 0, 0) || !ep || !ep->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == TEST_SEH_CODE) {
        ctx->caught = code;
        InterlockedExchange(&ctx->armed, 0);
        longjmp(ctx->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static ULONG peek_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* Check whether a pointer passed into a guest callback is valid guest-addressable memory (not host .rodata). */
static int is_guest_readable_ptr(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x7FFE0000u) return 0;
#endif
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    return 1;
}

/* ================================================================== Shared probe IUnknown */

typedef struct {
    IUnknown iface;
    volatile LONG refs;
    IUnknown *target;
    ULONG base_rc;
    ULONG observed_rc;
    int self_release_if_pinned;
    int did_self_release;
    void *protect_page;
    int raise_on_addref;
    int raise_on_qi;
} ProbeUnk;

static HRESULT WINAPI probe_qi(IUnknown *This, REFIID iid, void **out)
{
    ProbeUnk *s = (ProbeUnk *)This;
    if (s->raise_on_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) {
        *out = This;
        IUnknown_AddRef(This);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI probe_addref(IUnknown *This)
{
    ProbeUnk *s = (ProbeUnk *)This;
    if (s->target && !s->observed_rc) {
        s->observed_rc = peek_refcount(s->target);
        if (s->self_release_if_pinned && s->observed_rc > s->base_rc) {
            IUnknown_Release(s->target);
            s->did_self_release = 1;
        }
    }
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
    }
    if (s->raise_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}

static ULONG WINAPI probe_release(IUnknown *This)
{
    ProbeUnk *s = (ProbeUnk *)This;
    return (ULONG)InterlockedDecrement(&s->refs);
}

static IUnknownVtbl g_probe_vtbl = { probe_qi, probe_addref, probe_release };

static void probe_init(ProbeUnk *p, IUnknown *target, ULONG base_rc, int self_rel)
{
    memset(p, 0, sizeof(*p));
    p->iface.lpVtbl = &g_probe_vtbl;
    p->refs = 1;
    p->target = target;
    p->base_rc = base_rc;
    p->self_release_if_pinned = self_rel;
}

/* ================================================================== Part 1: WMI (wmi.cpp) */

static const CLSID T_CLSID_WbemContext        = { 0x674b6698, 0xee92, 0x11d0, { 0xad,0x71,0x00,0xc0,0x4f,0xd8,0xfd,0xff } };
static const CLSID T_CLSID_WbemRefresher      = { 0xc71566f2, 0x561e, 0x11d1, { 0xad,0x87,0x00,0xc0,0x4f,0xd8,0xfd,0xff } };
static const CLSID T_CLSID_UnsecuredApartment = { 0x49bd2028, 0x1523, 0x11d1, { 0xad,0x79,0x00,0xc0,0x4f,0xd8,0xfd,0xff } };
static const CLSID T_CLSID_WbemClassObject    = { 0x9a653086, 0x174f, 0x11d2, { 0xb5,0xf9,0x00,0x10,0x4b,0x70,0x3e,0xfd } };
static const IID   T_IID_IWbemConfigureRefresher = { 0x49353c92, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };
static const IID   T_IID_IWbemObjectAccess    = { 0x49353c9a, 0x516b, 0x11d1, { 0xae,0xa6,0x00,0xc0,0x4f,0xb6,0x88,0x20 } };
static const IID   T_IID_IWbemHiPerfEnum      = { 0x2705c288, 0x79ae, 0x11d2, { 0xb3,0x48,0x00,0x10,0x5a,0x1f,0x81,0x77 } };
static const IID   T_IID_IClientSecurity      = { 0x0000013d, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* Minimal guest IWbemObjectSink for CreateObjectStub test */
typedef struct {
    IWbemObjectSink iface;
    volatile LONG refs;
    void *protect_page;
} MockWmiSink;

static HRESULT WINAPI msink_qi(IWbemObjectSink *This, REFIID iid, void **out)
{
    MockWmiSink *s = (MockWmiSink *)This;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemObjectSink)) {
        *out = This;
        InterlockedIncrement(&s->refs);
        if (s->protect_page) {
            DWORD oldp = 0;
            VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msink_addref(IWbemObjectSink *This) { return (ULONG)InterlockedIncrement(&((MockWmiSink *)This)->refs); }
static ULONG WINAPI msink_release(IWbemObjectSink *This) { return (ULONG)InterlockedDecrement(&((MockWmiSink *)This)->refs); }
static HRESULT WINAPI msink_indicate(IWbemObjectSink *This, LONG n, IWbemClassObject **o) { (void)This; (void)n; (void)o; return S_OK; }
static HRESULT WINAPI msink_status(IWbemObjectSink *This, LONG f, HRESULT h, BSTR p, IWbemClassObject *o) { (void)This; (void)f; (void)h; (void)p; (void)o; return S_OK; }
static IWbemObjectSinkVtbl g_msink_vtbl = { msink_qi, msink_addref, msink_release, msink_indicate, msink_status };

/* Minimal guest IWbemClassObject for CompareTo / Refresher::AddObjectByTemplate tests */
typedef struct {
    IWbemClassObject iface;
    volatile LONG refs;
    int get_calls;
    int bad_name_ptr;
    IUnknown *pin_target;
    ULONG base_rc;
    ULONG observed_rc;
    int self_release_if_pinned;
    int did_self_release;
    void *protect_page;
    int return_relpath;
    int return_bogus_relpath;
} MockWmiObj;

static HRESULT WINAPI mco_qi(IWbemClassObject *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemClassObject) || IsEqualIID(iid, &T_IID_IWbemObjectAccess)) {
        *out = This;
        IWbemClassObject_AddRef(This);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mco_addref(IWbemClassObject *This)
{
    MockWmiObj *s = (MockWmiObj *)This;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mco_release(IWbemClassObject *This)
{
    MockWmiObj *s = (MockWmiObj *)This;
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI mco_stub_e(IWbemClassObject *This, ...) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI mco_get(IWbemClassObject *This, LPCWSTR name, LONG flags, VARIANT *val, CIMTYPE *type, LONG *flavor)
{
    (void)flags;
    MockWmiObj *s = (MockWmiObj *)This;
    s->get_calls++;
    if (!is_guest_readable_ptr(name)) s->bad_name_ptr++;
    if (s->pin_target && !s->observed_rc) {
        s->observed_rc = peek_refcount(s->pin_target);
        if (s->self_release_if_pinned && s->observed_rc > s->base_rc) {
            IUnknown_Release(s->pin_target);
            s->did_self_release = 1;
        }
    }
    if (type) *type = CIM_STRING;
    if (flavor) *flavor = 0;
    if (!val) return S_OK;
    VariantInit(val);
    if (name && lstrcmpiW(name, L"__CLASS") == 0) {
        val->vt = VT_BSTR; val->bstrVal = SysAllocString(L"TestCls");
        return S_OK;
    }
    if (name && lstrcmpiW(name, L"__GENUS") == 0) {
        val->vt = VT_I4; val->lVal = 1;
        return S_OK;
    }
    if (name && lstrcmpiW(name, L"__PROPERTY_COUNT") == 0) {
        val->vt = VT_I4; val->lVal = 1;
        return S_OK;
    }
    if (name && lstrcmpiW(name, L"__RELPATH") == 0) {
        if (s->return_bogus_relpath) {
            val->vt = VT_BSTR; val->bstrVal = (BSTR)(uintptr_t)0x1000;
            return S_OK;
        }
        if (s->return_relpath) {
            val->vt = VT_BSTR; val->bstrVal = SysAllocString(L"TestCls.Key=1");
            return S_OK;
        }
        return WBEM_E_NOT_FOUND;
    }
    val->vt = VT_I4; val->lVal = 42;
    return S_OK;
}
static HRESULT WINAPI mco_clone(IWbemClassObject *This, IWbemClassObject **copy)
{
    MockWmiObj *s = (MockWmiObj *)This;
    if (!copy) return E_POINTER;
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
    }
    InterlockedIncrement(&s->refs);
    *copy = This;
    return S_OK;
}

static IWbemClassObjectVtbl g_mco_vtbl = {
    mco_qi, mco_addref, mco_release,
    (void *)mco_stub_e, /* GetQualifierSet */
    mco_get,
    (void *)mco_stub_e, /* Put */
    (void *)mco_stub_e, /* Delete */
    (void *)mco_stub_e, /* GetNames */
    (void *)mco_stub_e, /* BeginEnumeration */
    (void *)mco_stub_e, /* Next */
    (void *)mco_stub_e, /* EndEnumeration */
    (void *)mco_stub_e, /* GetPropertyQualifierSet */
    mco_clone,
    (void *)mco_stub_e, /* GetObjectText */
    (void *)mco_stub_e, /* SpawnDerivedClass */
    (void *)mco_stub_e, /* SpawnInstance */
    (void *)mco_stub_e, /* CompareTo */
    (void *)mco_stub_e, /* GetPropertyOrigin */
    (void *)mco_stub_e, /* InheritsFrom */
    (void *)mco_stub_e, /* GetMethod */
    (void *)mco_stub_e, /* PutMethod */
    (void *)mco_stub_e, /* DeleteMethod */
    (void *)mco_stub_e, /* BeginMethodEnumeration */
    (void *)mco_stub_e, /* NextMethod */
    (void *)mco_stub_e, /* EndMethodEnumeration */
    (void *)mco_stub_e, /* GetMethodQualifierSet */
    (void *)mco_stub_e  /* GetMethodOrigin */
};

/* Minimal guest IWbemServices for Refresher::AddObjectByPath / AddEnum tests */
typedef struct {
    IWbemServices iface;
    volatile LONG refs;
    MockWmiObj *returned_obj;
    IUnknown *pin_target;
    ULONG base_rc;
    ULONG observed_rc;
    int self_release_if_pinned;
    int did_self_release;
    void *protect_page;
} MockWmiSvc;

static HRESULT WINAPI msvc_qi(IWbemServices *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemServices)) {
        *out = This;
        InterlockedIncrement(&((MockWmiSvc *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msvc_addref(IWbemServices *This) { return (ULONG)InterlockedIncrement(&((MockWmiSvc *)This)->refs); }
static ULONG WINAPI msvc_release(IWbemServices *This) { return (ULONG)InterlockedDecrement(&((MockWmiSvc *)This)->refs); }
static HRESULT WINAPI msvc_stub(IWbemServices *This, ...) { (void)This; return E_NOTIMPL; }

static HRESULT WINAPI msvc_get_object(IWbemServices *This, const BSTR path, LONG flags, IWbemContext *ctx,
                                      IWbemClassObject **obj, IWbemCallResult **res)
{
    (void)path; (void)flags; (void)ctx; (void)res;
    MockWmiSvc *s = (MockWmiSvc *)This;
    if (s->pin_target && !s->observed_rc) {
        s->observed_rc = peek_refcount(s->pin_target);
        if (s->self_release_if_pinned && s->observed_rc > s->base_rc) {
            IUnknown_Release(s->pin_target);
            s->did_self_release = 1;
        }
    }
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
    }
    if (!obj || !s->returned_obj) return WBEM_E_NOT_FOUND;
    InterlockedIncrement(&s->returned_obj->refs);
    *obj = &s->returned_obj->iface;
    return S_OK;
}

typedef struct {
    IEnumWbemClassObject iface;
    volatile LONG refs;
} EmptyWmiEnum;

static HRESULT WINAPI ewmi_qi(IEnumWbemClassObject *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumWbemClassObject)) {
        *out = This; InterlockedIncrement(&((EmptyWmiEnum *)This)->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ewmi_addref(IEnumWbemClassObject *This) { return (ULONG)InterlockedIncrement(&((EmptyWmiEnum *)This)->refs); }
static ULONG WINAPI ewmi_release(IEnumWbemClassObject *This) { return (ULONG)InterlockedDecrement(&((EmptyWmiEnum *)This)->refs); }
static HRESULT WINAPI ewmi_reset(IEnumWbemClassObject *This) { (void)This; return S_OK; }
static HRESULT WINAPI ewmi_next(IEnumWbemClassObject *This, LONG to, ULONG cnt, IWbemClassObject **o, ULONG *got)
{
    (void)This; (void)to; (void)cnt; (void)o;
    if (got) *got = 0;
    return WBEM_S_FALSE;
}
static HRESULT WINAPI ewmi_next_async(IEnumWbemClassObject *This, ULONG c, IWbemObjectSink *s) { (void)This; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ewmi_clone(IEnumWbemClassObject *This, IEnumWbemClassObject **e) { (void)This; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI ewmi_skip(IEnumWbemClassObject *This, LONG to, ULONG n) { (void)This; (void)to; (void)n; return S_OK; }
static IEnumWbemClassObjectVtbl g_ewmi_vtbl = { ewmi_qi, ewmi_addref, ewmi_release, ewmi_reset, ewmi_next, ewmi_next_async, ewmi_clone, ewmi_skip };
static EmptyWmiEnum g_empty_wmi_enum = { { &g_ewmi_vtbl }, 1 };

static HRESULT WINAPI msvc_create_inst_enum(IWbemServices *This, const BSTR cls, LONG flags, IWbemContext *ctx, IEnumWbemClassObject **en)
{
    (void)cls; (void)flags; (void)ctx;
    MockWmiSvc *s = (MockWmiSvc *)This;
    if (s->pin_target && !s->observed_rc) {
        s->observed_rc = peek_refcount(s->pin_target);
        if (s->self_release_if_pinned && s->observed_rc > s->base_rc) {
            IUnknown_Release(s->pin_target);
            s->did_self_release = 1;
        }
    }
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
    }
    if (!en) return E_POINTER;
    InterlockedIncrement(&g_empty_wmi_enum.refs);
    *en = &g_empty_wmi_enum.iface;
    return S_OK;
}

static IWbemServicesVtbl g_msvc_vtbl = {
    msvc_qi, msvc_addref, msvc_release,
    (void *)msvc_stub, /* OpenNamespace */
    (void *)msvc_stub, /* CancelAsyncCall */
    (void *)msvc_stub, /* QueryObjectSink */
    msvc_get_object,
    (void *)msvc_stub, /* GetObjectAsync */
    (void *)msvc_stub, /* PutClass */
    (void *)msvc_stub, /* PutClassAsync */
    (void *)msvc_stub, /* DeleteClass */
    (void *)msvc_stub, /* DeleteClassAsync */
    (void *)msvc_stub, /* CreateClassEnum */
    (void *)msvc_stub, /* CreateClassEnumAsync */
    (void *)msvc_stub, /* PutInstance */
    (void *)msvc_stub, /* PutInstanceAsync */
    (void *)msvc_stub, /* DeleteInstance */
    (void *)msvc_stub, /* DeleteInstanceAsync */
    msvc_create_inst_enum,
    (void *)msvc_stub, /* CreateInstanceEnumAsync */
    (void *)msvc_stub, /* ExecQuery */
    (void *)msvc_stub, /* ExecQueryAsync */
    (void *)msvc_stub, /* ExecNotificationQuery */
    (void *)msvc_stub, /* ExecNotificationQueryAsync */
    (void *)msvc_stub, /* ExecMethod */
    (void *)msvc_stub  /* ExecMethodAsync */
};

/* Minimal guest IWbemRefresher */
typedef struct {
    IWbemRefresher iface;
    volatile LONG refs;
    IUnknown *pin_target;
    ULONG base_rc;
    ULONG observed_rc;
    int self_release_if_pinned;
    int did_self_release;
    void *protect_page;
} MockWmiRefr;

static HRESULT WINAPI mrefr_qi(IWbemRefresher *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemRefresher)) {
        *out = This; IWbemRefresher_AddRef(This); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mrefr_addref(IWbemRefresher *This)
{
    MockWmiRefr *s = (MockWmiRefr *)This;
    if (s->pin_target && !s->observed_rc) {
        s->observed_rc = peek_refcount(s->pin_target);
        if (s->self_release_if_pinned && s->observed_rc > s->base_rc) {
            IUnknown_Release(s->pin_target);
            s->did_self_release = 1;
        }
    }
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mrefr_release(IWbemRefresher *This) { return (ULONG)InterlockedDecrement(&((MockWmiRefr *)This)->refs); }
static HRESULT WINAPI mrefr_refresh(IWbemRefresher *This, LONG flags) { (void)This; (void)flags; return S_OK; }
static IWbemRefresherVtbl g_mrefr_vtbl = { mrefr_qi, mrefr_addref, mrefr_release, mrefr_refresh };

/* Dead-holder thread for SIB-H16IO-15 (ClassObject::lock_obj) */
typedef struct {
    IWbemObjectAccess *acc;
    HANDLE locked_ev;
} LockHolderArg;

static DWORD WINAPI wmi_lock_holder_thread(void *arg)
{
    LockHolderArg *a = (LockHolderArg *)arg;
    if (SUCCEEDED(IWbemObjectAccess_Lock(a->acc, 0))) {
        SetEvent(a->locked_ev);
        Sleep(60000);
    }
    return 0;
}

static void test_wmi(void)
{
    g_wd_stage = "wmi:context_setvalue";
    /* 1a. SIB-H16CB-16: WbemContext::SetValue SelfPin */
    {
        IWbemContext *ctx = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_WbemContext, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext, (void **)&ctx);
        CHECK(SUCCEEDED(hr) && ctx != NULL, "CoCreateInstance WbemContext hr=0x%08lx", (unsigned long)hr);
        if (ctx) {
            ProbeUnk pu;
            probe_init(&pu, (IUnknown *)ctx, 1, 1);
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_UNKNOWN;
            v.punkVal = &pu.iface;
            hr = IWbemContext_SetValue(ctx, L"k", 0, &v);
            CHECK(SUCCEEDED(hr) && pu.observed_rc >= 2 && pu.did_self_release == 1,
                  "SIB-H16CB-16 Context::SetValue SelfPin hr=0x%08lx obs=%lu rel=%d",
                  (unsigned long)hr, (unsigned long)pu.observed_rc, pu.did_self_release);
            if (!pu.did_self_release) IWbemContext_Release(ctx);
            CHECK(pu.refs == 1, "Context::SetValue ref balance refs=%ld", (long)pu.refs);
        }
    }

    /* 1b. SIB-H16CB-16 + SEH unwind: HiPerfEnum::AddObjects */
    g_wd_stage = "wmi:hiperf_addobjects";
    {
        IWbemRefresher *refr = NULL;
        IWbemConfigureRefresher *cfg = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&refr);
        CHECK(SUCCEEDED(hr) && refr, "CoCreateInstance WbemRefresher hr=0x%08lx", (unsigned long)hr);
        if (refr) {
            hr = IWbemRefresher_QueryInterface(refr, &T_IID_IWbemConfigureRefresher, (void **)&cfg);
            CHECK(SUCCEEDED(hr) && cfg, "QI IWbemConfigureRefresher hr=0x%08lx", (unsigned long)hr);
            if (cfg) {
                MockWmiSvc svc;
                memset(&svc, 0, sizeof(svc));
                svc.iface.lpVtbl = &g_msvc_vtbl;
                svc.refs = 1;
                IWbemHiPerfEnum *he = NULL;
                LONG id = 0;
                hr = IWbemConfigureRefresher_AddEnum(cfg, &svc.iface, L"Win32_Perf", 0, NULL, &he, &id);
                CHECK(SUCCEEDED(hr) && he, "AddEnum for HiPerfEnum test hr=0x%08lx", (unsigned long)hr);
                if (he) {
                    /* Detach from refresher so he has refcount 1 */
                    IWbemConfigureRefresher_Remove(cfg, id, 0);
                    ProbeUnk pu1, pu2;
                    probe_init(&pu1, (IUnknown *)he, 1, 0);
                    probe_init(&pu2, (IUnknown *)he, 1, 0);
                    pu2.raise_on_addref = 1;

                    SehCtx sctx;
                    memset(&sctx, 0, sizeof(sctx));
                    TlsSetValue(g_seh_tls, &sctx);
                    LONG ids[2] = { 1, 2 };
                    IWbemObjectAccess *objs[2] = { (IWbemObjectAccess *)&pu1.iface, (IWbemObjectAccess *)&pu2.iface };
                    if (setjmp(sctx.jb) == 0) {
                        InterlockedExchange(&sctx.armed, 1);
                        IWbemHiPerfEnum_AddObjects(he, 0, 2, ids, objs);
                        InterlockedExchange(&sctx.armed, 0);
                    }
                    TlsSetValue(g_seh_tls, NULL);
                    CHECK(sctx.caught == TEST_SEH_CODE, "HiPerfEnum::AddObjects SEH caught=0x%08lx", (unsigned long)sctx.caught);
                    CHECK(pu1.observed_rc >= 2, "SIB-H16CB-16 HiPerfEnum::AddObjects SelfPin obs=%lu", (unsigned long)pu1.observed_rc);
                    CHECK(pu1.refs == 1, "SIB-H16CB-16 HiPerfEnum::AddObjects SEH unwind no leak pu1.refs=%ld", (long)pu1.refs);

                    /* Rev #2: HiPerfEnum::GetObjects SEH unwind in AddRef must not leak WmiBox/COM refs */
                    ProbeUnk g1, g2;
                    probe_init(&g1, NULL, 0, 0);
                    probe_init(&g2, NULL, 0, 0);
                    LONG gids[2] = { 10, 11 };
                    IWbemObjectAccess *gobjs[2] = { (IWbemObjectAccess *)&g1.iface, (IWbemObjectAccess *)&g2.iface };
                    hr = IWbemHiPerfEnum_AddObjects(he, 0, 2, gids, gobjs);
                    CHECK(SUCCEEDED(hr) && g1.refs == 2 && g2.refs == 2, "HiPerfEnum GetObjects setup hr=0x%08lx", (unsigned long)hr);
                    g1.raise_on_addref = 1;
                    memset(&sctx, 0, sizeof(sctx));
                    TlsSetValue(g_seh_tls, &sctx);
                    IWbemObjectAccess *gout[2] = { NULL, NULL };
                    ULONG gret = 0;
                    if (setjmp(sctx.jb) == 0) {
                        InterlockedExchange(&sctx.armed, 1);
                        IWbemHiPerfEnum_GetObjects(he, 0, 2, gout, &gret);
                        InterlockedExchange(&sctx.armed, 0);
                    }
                    TlsSetValue(g_seh_tls, NULL);
                    CHECK(sctx.caught == TEST_SEH_CODE, "HiPerfEnum::GetObjects SEH caught=0x%08lx", (unsigned long)sctx.caught);
                    IWbemHiPerfEnum_RemoveAll(he, 0);
                    CHECK(g1.refs == 1 && g2.refs == 1,
                          "Rev #2 HiPerfEnum::GetObjects SEH unwind no WmiBox leak g1=%ld g2=%ld", (long)g1.refs, (long)g2.refs);

                    /* Also test real self-release survival */
                    ProbeUnk pu3;
                    probe_init(&pu3, (IUnknown *)he, 1, 1);
                    LONG id3 = 3;
                    IWbemObjectAccess *o3 = (IWbemObjectAccess *)&pu3.iface;
                    hr = IWbemHiPerfEnum_AddObjects(he, 0, 1, &id3, &o3);
                    CHECK(SUCCEEDED(hr) && pu3.observed_rc >= 2 && pu3.did_self_release == 1,
                          "SIB-H16CB-16 HiPerfEnum::AddObjects self-release hr=0x%08lx obs=%lu rel=%d",
                          (unsigned long)hr, (unsigned long)pu3.observed_rc, pu3.did_self_release);
                    if (!pu3.did_self_release) IWbemHiPerfEnum_Release(he);
                    CHECK(pu3.refs == 1, "HiPerfEnum::AddObjects self-release ref balance refs=%ld", (long)pu3.refs);
                }
                IWbemConfigureRefresher_Release(cfg);
            }
            IWbemRefresher_Release(refr);
        }
    }

    /* 1c. SIB-H16CB-16 + SIB-H16IO-24 + SIB-H16CB2-12: Refresher::Add* SelfPin, post-AppCall NOACCESS, __RELPATH ptr */
    g_wd_stage = "wmi:refresher_selfpin";
    {
        /* AddObjectByPath SelfPin */
        IWbemConfigureRefresher *cfg = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWbemConfigureRefresher, (void **)&cfg);
        if (SUCCEEDED(hr) && cfg) {
            MockWmiObj obj; memset(&obj, 0, sizeof(obj)); obj.iface.lpVtbl = &g_mco_vtbl; obj.refs = 1;
            MockWmiSvc svc; memset(&svc, 0, sizeof(svc)); svc.iface.lpVtbl = &g_msvc_vtbl; svc.refs = 1;
            svc.returned_obj = &obj;
            svc.pin_target = (IUnknown *)cfg; svc.base_rc = 1; svc.self_release_if_pinned = 1;
            IWbemClassObject *out = NULL; LONG id = 0;
            hr = IWbemConfigureRefresher_AddObjectByPath(cfg, &svc.iface, L"TestCls.Key=1", 0, NULL, &out, &id);
            CHECK(SUCCEEDED(hr) && svc.observed_rc >= 2 && svc.did_self_release == 1,
                  "SIB-H16CB-16 Refresher::AddObjectByPath SelfPin hr=0x%08lx obs=%lu rel=%d",
                  (unsigned long)hr, (unsigned long)svc.observed_rc, svc.did_self_release);
            if (out) IWbemClassObject_Release(out);
            if (!svc.did_self_release) IWbemConfigureRefresher_Release(cfg);
            CHECK(svc.refs == 1 && obj.refs == 1, "AddObjectByPath ref balance svc=%ld obj=%ld", (long)svc.refs, (long)obj.refs);
        }

        /* AddObjectByTemplate SelfPin + SIB-H16CB2-12 __RELPATH ptr check */
        cfg = NULL;
        hr = CoCreateInstance(&T_CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWbemConfigureRefresher, (void **)&cfg);
        if (SUCCEEDED(hr) && cfg) {
            MockWmiObj tmpl; memset(&tmpl, 0, sizeof(tmpl)); tmpl.iface.lpVtbl = &g_mco_vtbl; tmpl.refs = 1;
            tmpl.pin_target = (IUnknown *)cfg; tmpl.base_rc = 1; tmpl.self_release_if_pinned = 1;
            MockWmiSvc svc; memset(&svc, 0, sizeof(svc)); svc.iface.lpVtbl = &g_msvc_vtbl; svc.refs = 1;
            IWbemClassObject *out = NULL; LONG id = 0;
            hr = IWbemConfigureRefresher_AddObjectByTemplate(cfg, &svc.iface, &tmpl.iface, 0, NULL, &out, &id);
            CHECK(SUCCEEDED(hr) && tmpl.observed_rc >= 2 && tmpl.did_self_release == 1,
                  "SIB-H16CB-16 Refresher::AddObjectByTemplate SelfPin hr=0x%08lx obs=%lu rel=%d",
                  (unsigned long)hr, (unsigned long)tmpl.observed_rc, tmpl.did_self_release);
            CHECK(tmpl.get_calls >= 1 && tmpl.bad_name_ptr == 0,
                  "SIB-H16CB2-12 AddObjectByTemplate __RELPATH guest ptr calls=%d bad=%d",
                  tmpl.get_calls, tmpl.bad_name_ptr);
            if (out) IWbemClassObject_Release(out);
            if (!tmpl.did_self_release) IWbemConfigureRefresher_Release(cfg);
            CHECK(svc.refs == 1 && tmpl.refs == 1, "AddObjectByTemplate ref balance svc=%ld tmpl=%ld", (long)svc.refs, (long)tmpl.refs);
        }

        /* Rev #3: AddObjectByTemplate with bogus unmapped VT_BSTR __RELPATH must not crash */
        cfg = NULL;
        hr = CoCreateInstance(&T_CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWbemConfigureRefresher, (void **)&cfg);
        if (SUCCEEDED(hr) && cfg) {
            MockWmiObj tmpl; memset(&tmpl, 0, sizeof(tmpl)); tmpl.iface.lpVtbl = &g_mco_vtbl; tmpl.refs = 1;
            tmpl.return_bogus_relpath = 1;
            MockWmiSvc svc; memset(&svc, 0, sizeof(svc)); svc.iface.lpVtbl = &g_msvc_vtbl; svc.refs = 1;
            IWbemClassObject *out = NULL; LONG id = 0;
            hr = IWbemConfigureRefresher_AddObjectByTemplate(cfg, &svc.iface, &tmpl.iface, 0, NULL, &out, &id);
            CHECK(SUCCEEDED(hr) && out != NULL, "Rev #3 AddObjectByTemplate bogus __RELPATH BSTR hr=0x%08lx", (unsigned long)hr);
            if (out) IWbemClassObject_Release(out);
            IWbemConfigureRefresher_Release(cfg);
            CHECK(svc.refs == 1 && tmpl.refs == 1, "Rev #3 AddObjectByTemplate bogus __RELPATH ref balance svc=%ld tmpl=%ld", (long)svc.refs, (long)tmpl.refs);
        }

        /* AddRefresher SelfPin */
        cfg = NULL;
        hr = CoCreateInstance(&T_CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWbemConfigureRefresher, (void **)&cfg);
        if (SUCCEEDED(hr) && cfg) {
            MockWmiRefr child; memset(&child, 0, sizeof(child)); child.iface.lpVtbl = &g_mrefr_vtbl; child.refs = 1;
            child.pin_target = (IUnknown *)cfg; child.base_rc = 1; child.self_release_if_pinned = 1;
            LONG id = 0;
            hr = IWbemConfigureRefresher_AddRefresher(cfg, &child.iface, 0, &id);
            CHECK(SUCCEEDED(hr) && child.observed_rc >= 2 && child.did_self_release == 1,
                  "SIB-H16CB-16 Refresher::AddRefresher SelfPin hr=0x%08lx obs=%lu rel=%d",
                  (unsigned long)hr, (unsigned long)child.observed_rc, child.did_self_release);
            if (!child.did_self_release) IWbemConfigureRefresher_Release(cfg);
            CHECK(child.refs == 1, "AddRefresher ref balance refs=%ld", (long)child.refs);
        }

        /* AddEnum SelfPin */
        cfg = NULL;
        hr = CoCreateInstance(&T_CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWbemConfigureRefresher, (void **)&cfg);
        if (SUCCEEDED(hr) && cfg) {
            MockWmiSvc svc; memset(&svc, 0, sizeof(svc)); svc.iface.lpVtbl = &g_msvc_vtbl; svc.refs = 1;
            svc.pin_target = (IUnknown *)cfg; svc.base_rc = 1; svc.self_release_if_pinned = 1;
            IWbemHiPerfEnum *he = NULL; LONG id = 0;
            hr = IWbemConfigureRefresher_AddEnum(cfg, &svc.iface, L"Win32_Perf", 0, NULL, &he, &id);
            CHECK(SUCCEEDED(hr) && svc.observed_rc >= 2 && svc.did_self_release == 1,
                  "SIB-H16CB-16 Refresher::AddEnum SelfPin hr=0x%08lx obs=%lu rel=%d",
                  (unsigned long)hr, (unsigned long)svc.observed_rc, svc.did_self_release);
            if (he) IWbemHiPerfEnum_Release(he);
            if (!svc.did_self_release) IWbemConfigureRefresher_Release(cfg);
            CHECK(svc.refs == 1, "AddEnum ref balance refs=%ld", (long)svc.refs);
        }
    }

    /* 1d. SIB-H16IO-24: Post-AppCall PAGE_NOACCESS output writes in CopyProxy, CreateObjectStub, Refresher::Add* */
    g_wd_stage = "wmi:post_appcall_noaccess";
    {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc page");
        if (page) {
            DWORD oldp = 0;
            /* CopyProxy via IWbemServices -> IClientSecurity */
            IWbemLocator *loc = NULL;
            IWbemServices *wsvc = NULL;
            if (SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc) {
                BSTR ns = SysAllocString(L"ROOT\\CIMV2");
                if (SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &wsvc)) && wsvc) {
                    IClientSecurity *cs = NULL;
                    if (SUCCEEDED(IWbemServices_QueryInterface(wsvc, &T_IID_IClientSecurity, (void **)&cs)) && cs) {
                        ProbeUnk pu;
                        probe_init(&pu, NULL, 0, 0);
                        pu.protect_page = page;
                        HRESULT hr = IClientSecurity_CopyProxy(cs, &pu.iface, (IUnknown **)page);
                        CHECK(FAILED(hr) && pu.refs == 1,
                              "SIB-H16IO-24 CopyProxy post-AppCall noaccess hr=0x%08lx refs=%ld", (unsigned long)hr, (long)pu.refs);
                        VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                        IClientSecurity_Release(cs);
                    }
                    IWbemServices_Release(wsvc);
                }
                SysFreeString(ns);
                IWbemLocator_Release(loc);
            }

            /* UnsecuredApartment::CreateObjectStub (both sink and non-sink paths) */
            IWbemUnsecuredApartment *ua = NULL;
            if (SUCCEEDED(CoCreateInstance(&T_CLSID_UnsecuredApartment, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemUnsecuredApartment, (void **)&ua)) && ua) {
                MockWmiSink ms; memset(&ms, 0, sizeof(ms)); ms.iface.lpVtbl = &g_msink_vtbl; ms.refs = 1;
                ms.protect_page = page;
                HRESULT hr = IWbemUnsecuredApartment_CreateObjectStub(ua, (IUnknown *)&ms.iface, (IUnknown **)page);
                CHECK(FAILED(hr) && ms.refs == 1,
                      "SIB-H16IO-24 CreateObjectStub(sink) post-AppCall noaccess hr=0x%08lx refs=%ld", (unsigned long)hr, (long)ms.refs);
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);

                ProbeUnk pu; probe_init(&pu, NULL, 0, 0); pu.protect_page = page;
                hr = IWbemUnsecuredApartment_CreateObjectStub(ua, &pu.iface, (IUnknown **)page);
                CHECK(FAILED(hr) && pu.refs == 1,
                      "SIB-H16IO-24 CreateObjectStub(unk) post-AppCall noaccess hr=0x%08lx refs=%ld", (unsigned long)hr, (long)pu.refs);
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                IWbemUnsecuredApartment_Release(ua);
            }

            /* Refresher::AddObjectByPath & AddObjectByTemplate post-AppCall PAGE_NOACCESS */
            IWbemConfigureRefresher *cfg = NULL;
            if (SUCCEEDED(CoCreateInstance(&T_CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWbemConfigureRefresher, (void **)&cfg)) && cfg) {
                MockWmiObj obj; memset(&obj, 0, sizeof(obj)); obj.iface.lpVtbl = &g_mco_vtbl; obj.refs = 1;
                MockWmiSvc svc; memset(&svc, 0, sizeof(svc)); svc.iface.lpVtbl = &g_msvc_vtbl; svc.refs = 1;
                svc.returned_obj = &obj; svc.protect_page = page;
                LONG id = 0;
                HRESULT hr = IWbemConfigureRefresher_AddObjectByPath(cfg, &svc.iface, L"TestCls.Key=1", 0, NULL, (IWbemClassObject **)page, &id);
                CHECK(FAILED(hr) && obj.refs == 1 && svc.refs == 1,
                      "SIB-H16IO-24 AddObjectByPath noaccess hr=0x%08lx obj=%ld svc=%ld",
                      (unsigned long)hr, (long)obj.refs, (long)svc.refs);
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);

                MockWmiObj tmpl; memset(&tmpl, 0, sizeof(tmpl)); tmpl.iface.lpVtbl = &g_mco_vtbl; tmpl.refs = 1;
                tmpl.protect_page = page;
                svc.protect_page = NULL;
                hr = IWbemConfigureRefresher_AddObjectByTemplate(cfg, &svc.iface, &tmpl.iface, 0, NULL, (IWbemClassObject **)page, &id);
                CHECK(FAILED(hr) && tmpl.refs == 1 && svc.refs == 1,
                      "SIB-H16IO-24 AddObjectByTemplate noaccess hr=0x%08lx tmpl=%ld svc=%ld",
                      (unsigned long)hr, (long)tmpl.refs, (long)svc.refs);
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                IWbemConfigureRefresher_Release(cfg);
            }
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    /* 1e. SIB-H16CB2-12: ClassObject::CompareTo guest-addressable property names */
    g_wd_stage = "wmi:compareto_guest_ptr";
    {
        IWbemClassObject *co = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_WbemClassObject, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemClassObject, (void **)&co);
        CHECK(SUCCEEDED(hr) && co, "CoCreateInstance WbemClassObject hr=0x%08lx", (unsigned long)hr);
        if (co) {
            VARIANT v; VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"TestCls");
            IWbemClassObject_Put(co, L"__CLASS", 0, &v, CIM_STRING);
            VariantClear(&v);
            v.vt = VT_I4; v.lVal = 42;
            IWbemClassObject_Put(co, L"DynProp", 0, &v, CIM_SINT32);

            MockWmiObj other; memset(&other, 0, sizeof(other)); other.iface.lpVtbl = &g_mco_vtbl; other.refs = 1;
            hr = IWbemClassObject_CompareTo(co, 0, &other.iface);
            CHECK(other.get_calls >= 3 && other.bad_name_ptr == 0,
                  "SIB-H16CB2-12 CompareTo guest ptr calls=%d bad=%d hr=0x%08lx",
                  other.get_calls, other.bad_name_ptr, (unsigned long)hr);

            /* 1f. SIB-H16IO-15: ClassObject::lock_obj dead holder via TerminateThread */
            g_wd_stage = "wmi:lock_obj_dead_holder";
            IWbemObjectAccess *acc = NULL;
            if (SUCCEEDED(IWbemClassObject_QueryInterface(co, &T_IID_IWbemObjectAccess, (void **)&acc)) && acc) {
                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                LockHolderArg arg = { acc, ev };
                HANDLE th = CreateThread(NULL, 0, wmi_lock_holder_thread, &arg, 0, NULL);
                CHECK(th != NULL && WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "lock holder acquired");
                if (th) {
                    TerminateThread(th, 0);
                    WaitForSingleObject(th, 2000);
                    CloseHandle(th);
                }
                CloseHandle(ev);
                VARIANT gv; VariantInit(&gv);
                hr = IWbemClassObject_Get(co, L"__CLASS", 0, &gv, NULL, NULL);
                CHECK(SUCCEEDED(hr), "SIB-H16IO-15 ClassObject::lock_obj recovered after dead holder hr=0x%08lx", (unsigned long)hr);
                VariantClear(&gv);
                IWbemObjectAccess_Release(acc);
            }
            IWbemClassObject_Release(co);
        }
    }
}

/* ================================================================== Part 2: DirectShow (dshow_base, dshow_render) */

static const CLSID T_CLSID_VideoRenderer        = { 0x70e102b0, 0x5556, 0x11ce, { 0x97,0xc0,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const CLSID T_CLSID_VideoMixingRenderer9 = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static const CLSID T_CLSID_DSoundRender         = { 0x79376820, 0x07d0, 0x11cf, { 0xa2,0x4d,0x00,0x20,0xaf,0xd7,0x97,0x67 } };
static const CLSID T_CLSID_AudioRender          = { 0xe30629d1, 0x27e5, 0x11ce, { 0x87,0x5d,0x00,0x60,0x8c,0xb7,0x80,0x66 } };
static const IID   T_IID_IVMRFilterConfig9      = { 0x5a804648, 0x4f66, 0x4867, { 0x9c,0x43,0x4f,0x5c,0x82,0x2c,0xf1,0xb8 } };
static const IID   T_IID_IOverlay               = { 0x56a868a1, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const IID   T_IID_IDirectDrawVideo       = { 0x36d39eb0, 0xdd75, 0x11ce, { 0xbf,0x0e,0x00,0xaa,0x00,0x55,0x59,0x5a } };

typedef struct IVMRFilterConfig9_t IVMRFilterConfig9_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IVMRFilterConfig9_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IVMRFilterConfig9_t *);
    ULONG   (WINAPI *Release)(IVMRFilterConfig9_t *);
    HRESULT (WINAPI *SetImageCompositor)(IVMRFilterConfig9_t *, IUnknown *);
} IVMRFilterConfig9_tVtbl;
struct IVMRFilterConfig9_t { IVMRFilterConfig9_tVtbl *lpVtbl; };

typedef struct IDirectDrawVideo_t IDirectDrawVideo_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectDrawVideo_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectDrawVideo_t *);
    ULONG   (WINAPI *Release)(IDirectDrawVideo_t *);
    HRESULT (WINAPI *s3)(IDirectDrawVideo_t *);
    HRESULT (WINAPI *s4)(IDirectDrawVideo_t *);
    HRESULT (WINAPI *s5)(IDirectDrawVideo_t *);
    HRESULT (WINAPI *s6)(IDirectDrawVideo_t *);
    HRESULT (WINAPI *s7)(IDirectDrawVideo_t *);
    HRESULT (WINAPI *s8)(IDirectDrawVideo_t *);
    HRESULT (WINAPI *SetDirectDraw)(IDirectDrawVideo_t *, void *);
    HRESULT (WINAPI *GetDirectDraw)(IDirectDrawVideo_t *, void **);
} IDirectDrawVideo_tVtbl;
struct IDirectDrawVideo_t { IDirectDrawVideo_tVtbl *lpVtbl; };

/* Mock IPropertyBag checking guest-addressable property name */
typedef struct {
    IPropertyBag iface;
    volatile LONG refs;
    int read_calls;
    int write_calls;
    int bad_name_ptr;
} MockPropBag;

static HRESULT WINAPI mbag_qi(IPropertyBag *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPropertyBag)) {
        *out = This; InterlockedIncrement(&((MockPropBag *)This)->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mbag_addref(IPropertyBag *This) { return (ULONG)InterlockedIncrement(&((MockPropBag *)This)->refs); }
static ULONG WINAPI mbag_release(IPropertyBag *This) { return (ULONG)InterlockedDecrement(&((MockPropBag *)This)->refs); }
static HRESULT WINAPI mbag_read(IPropertyBag *This, LPCOLESTR name, VARIANT *v, IErrorLog *log)
{
    (void)log;
    MockPropBag *b = (MockPropBag *)This;
    b->read_calls++;
    if (!is_guest_readable_ptr(name) || !is_guest_readable_ptr(v)) b->bad_name_ptr++;
    return E_FAIL;
}
static HRESULT WINAPI mbag_write(IPropertyBag *This, LPCOLESTR name, VARIANT *v)
{
    MockPropBag *b = (MockPropBag *)This;
    b->write_calls++;
    if (!is_guest_readable_ptr(name) || !is_guest_readable_ptr(v)) b->bad_name_ptr++;
    return S_OK;
}
static IPropertyBagVtbl g_mbag_vtbl = { mbag_qi, mbag_addref, mbag_release, mbag_read, mbag_write };

static void test_dshow(void)
{
    /* 2a. SIB-H16CB-10: BaseFilter::SetSyncSource SelfPin + SIB-H16CB-28: slot_addref SEH unwind */
    g_wd_stage = "dshow:setsyncsource";
    {
        IBaseFilter *flt = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
        CHECK(SUCCEEDED(hr) && flt, "CoCreateInstance VideoRenderer hr=0x%08lx", (unsigned long)hr);
        if (flt) {
            ProbeUnk clk;
            probe_init(&clk, (IUnknown *)flt, 1, 1);
            hr = IBaseFilter_SetSyncSource(flt, (IReferenceClock *)&clk.iface);
            CHECK(SUCCEEDED(hr) && clk.observed_rc >= 2 && clk.did_self_release == 1,
                  "SIB-H16CB-10 BaseFilter::SetSyncSource SelfPin hr=0x%08lx obs=%lu rel=%d",
                  (unsigned long)hr, (unsigned long)clk.observed_rc, clk.did_self_release);
            if (!clk.did_self_release) IBaseFilter_Release(flt);
            CHECK(clk.refs == 1, "SetSyncSource ref balance refs=%ld", (long)clk.refs);
        }

        /* SIB-H16CB-28: slot_addref SEH unwind in GetSyncSource */
        flt = NULL;
        hr = CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
        if (SUCCEEDED(hr) && flt) {
            ProbeUnk clk;
            probe_init(&clk, NULL, 0, 0);
            hr = IBaseFilter_SetSyncSource(flt, (IReferenceClock *)&clk.iface);
            CHECK(SUCCEEDED(hr) && clk.refs == 2, "SetSyncSource setup hr=0x%08lx refs=%ld", (unsigned long)hr, (long)clk.refs);
            clk.raise_on_addref = 1;
            SehCtx sctx;
            memset(&sctx, 0, sizeof(sctx));
            TlsSetValue(g_seh_tls, &sctx);
            IReferenceClock *got = NULL;
            if (setjmp(sctx.jb) == 0) {
                InterlockedExchange(&sctx.armed, 1);
                IBaseFilter_GetSyncSource(flt, &got);
                InterlockedExchange(&sctx.armed, 0);
            }
            TlsSetValue(g_seh_tls, NULL);
            CHECK(sctx.caught == TEST_SEH_CODE, "GetSyncSource SEH caught=0x%08lx", (unsigned long)sctx.caught);
            IBaseFilter_Release(flt);
            CHECK(clk.refs == 1, "SIB-H16CB-28 slot_addref SEH unwind no DShowBox leak refs=%ld", (long)clk.refs);
        }
    }

    /* 2b. SIB-H16CB-10: dshow_render.cpp FilterConfig::SetImageCompositor, OverlayImpl::Advise, DDrawVideoStub::SetDirectDraw */
    g_wd_stage = "dshow_render:selfpin";
    {
        /* FilterConfig::SetImageCompositor */
        IVMRFilterConfig9_t *fc = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &T_IID_IVMRFilterConfig9, (void **)&fc);
        CHECK(SUCCEEDED(hr) && fc, "CoCreateInstance VMR9 FilterConfig9 hr=0x%08lx", (unsigned long)hr);
        if (fc) {
            ProbeUnk pu;
            probe_init(&pu, (IUnknown *)fc, 1, 1);
            hr = fc->lpVtbl->SetImageCompositor(fc, &pu.iface);
            CHECK(SUCCEEDED(hr) && pu.observed_rc >= 2 && pu.did_self_release == 1,
                  "SIB-H16CB-10 FilterConfig::SetImageCompositor SelfPin hr=0x%08lx obs=%lu rel=%d",
                  (unsigned long)hr, (unsigned long)pu.observed_rc, pu.did_self_release);
            if (!pu.did_self_release) fc->lpVtbl->Release(fc);
            CHECK(pu.refs == 1, "SetImageCompositor ref balance refs=%ld", (long)pu.refs);
        }

        /* OverlayImpl::Advise (on VideoRenderer input pin) */
        IBaseFilter *vr = NULL;
        hr = CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
        if (SUCCEEDED(hr) && vr) {
            IEnumPins *ep = NULL;
            IPin *pin = NULL;
            if (SUCCEEDED(IBaseFilter_EnumPins(vr, &ep)) && ep) {
                ULONG fetched = 0;
                IEnumPins_Next(ep, 1, &pin, &fetched);
                IEnumPins_Release(ep);
            }
            IOverlay *ov = NULL;
            if (pin) {
                IPin_QueryInterface(pin, &T_IID_IOverlay, (void **)&ov);
                IPin_Release(pin);
            }
            IBaseFilter_Release(vr); /* now ov holds the sole reference (rc == 1) */
            CHECK(ov != NULL, "VideoRenderer input pin QI IOverlay");
            if (ov) {
                ProbeUnk pu;
                probe_init(&pu, (IUnknown *)ov, 1, 1);
                hr = IOverlay_Advise(ov, (IOverlayNotify *)&pu.iface, 1);
                CHECK(SUCCEEDED(hr) && pu.observed_rc >= 2 && pu.did_self_release == 1,
                      "SIB-H16CB-10 OverlayImpl::Advise SelfPin hr=0x%08lx obs=%lu rel=%d",
                      (unsigned long)hr, (unsigned long)pu.observed_rc, pu.did_self_release);
                if (!pu.did_self_release) IOverlay_Release(ov);
                CHECK(pu.refs == 1, "OverlayImpl::Advise ref balance refs=%ld", (long)pu.refs);
            }
        }

        /* DDrawVideoStub::SetDirectDraw */
        IDirectDrawVideo_t *ddv = NULL;
        hr = CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectDrawVideo, (void **)&ddv);
        CHECK(SUCCEEDED(hr) && ddv, "CoCreateInstance VideoRenderer IDirectDrawVideo hr=0x%08lx", (unsigned long)hr);
        if (ddv) {
            ProbeUnk pu;
            probe_init(&pu, (IUnknown *)ddv, 1, 1);
            hr = ddv->lpVtbl->SetDirectDraw(ddv, &pu.iface);
            CHECK(SUCCEEDED(hr) && pu.observed_rc >= 2 && pu.did_self_release == 1,
                  "SIB-H16CB-10 DDrawVideoStub::SetDirectDraw SelfPin hr=0x%08lx obs=%lu rel=%d",
                  (unsigned long)hr, (unsigned long)pu.observed_rc, pu.did_self_release);
            if (!pu.did_self_release) ddv->lpVtbl->Release(ddv);
            CHECK(pu.refs == 1, "SetDirectDraw ref balance refs=%ld", (long)pu.refs);
        }
    }

    /* 2c. SIB-H16CB2-19: AudioRenderer::PersistPropBagTearOff::Load / Save guest-addressable property name */
    g_wd_stage = "dshow_render:propbag_guest_ptr";
    {
        const CLSID *clsids[2] = { &T_CLSID_DSoundRender, &T_CLSID_AudioRender };
        for (int i = 0; i < 2; i++) {
            IPersistPropertyBag *ppb = NULL;
            HRESULT hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IPersistPropertyBag, (void **)&ppb);
            CHECK(SUCCEEDED(hr) && ppb, "AudioRenderer[%d] QI IPersistPropertyBag hr=0x%08lx", i, (unsigned long)hr);
            if (ppb) {
                MockPropBag bag;
                memset(&bag, 0, sizeof(bag));
                bag.iface.lpVtbl = &g_mbag_vtbl;
                bag.refs = 1;
                IPersistPropertyBag_Load(ppb, &bag.iface, NULL);
                IPersistPropertyBag_Save(ppb, &bag.iface, FALSE, FALSE);
                CHECK(bag.read_calls == 1 && bag.write_calls == 1 && bag.bad_name_ptr == 0,
                      "SIB-H16CB2-19 AudioRenderer[%d] PropBag guest ptr r=%d w=%d bad=%d",
                      i, bag.read_calls, bag.write_calls, bag.bad_name_ptr);
                IPersistPropertyBag_Release(ppb);
            }
        }
    }
}

/* ================================================================== Part 3: Media Foundation (mfdxgi, mfbuffer, mfwriter, mfplay) */

static const IID T_IID_IMFDXGIBuffer = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88,0x66,0x62,0x62,0x26,0xbf,0xc2,0x58 } };
static const IID T_IID_IMFDXGIDeviceManager = { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97,0xa9,0x49,0x46,0x92,0x01,0x4f,0x07 } };
static const IID T_IID_ID3D11Texture2D = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c } };
static const IID T_IID_IMFVideoSampleAllocatorEx = { 0x545b3a48, 0x3283, 0x4f62, { 0x86,0x6f,0xa6,0x2d,0x8f,0x59,0x8f,0x9f } };
static const IID T_IID_IMFVideoSampleAllocatorCallback = { 0x992388b4, 0x3372, 0x4f67, { 0x8b,0x6f,0xc8,0x4c,0x07,0x1f,0x47,0x51 } };
static const IID T_IID_IMFVideoSampleAllocatorNotify = { 0xa792cdae, 0xc306, 0x402a, { 0xbb,0x6f,0x73,0x45,0xef,0x36,0x35,0x20 } };
static const IID T_IID_IMFSinkWriterEx = { 0x588d72ab, 0x5bc1, 0x496a, { 0x87,0x14,0xb7,0x06,0x17,0x14,0x1b,0x25 } };
static const GUID T_UNK_KEY = { 0x14401440, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa } };

/* Minimal mock ID3D11Texture2D for MFCreateDXGISurfaceBuffer */
typedef struct {
    void **lpVtbl;
    volatile LONG refs;
} MockTex2D;

static HRESULT WINAPI mtex_qi(void *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_ID3D11Texture2D)) {
        *out = This; InterlockedIncrement(&((MockTex2D *)This)->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mtex_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockTex2D *)This)->refs); }
static ULONG WINAPI mtex_release(void *This) { return (ULONG)InterlockedDecrement(&((MockTex2D *)This)->refs); }
static HRESULT WINAPI mtex_stub(void *This) { (void)This; return E_NOTIMPL; }
static void WINAPI mtex_getdesc(void *This, D3D11_TEXTURE2D_DESC *d)
{
    (void)This;
    memset(d, 0, sizeof(*d));
    d->Width = 16; d->Height = 16; d->MipLevels = 1; d->ArraySize = 1;
    d->Format = DXGI_FORMAT_B8G8R8A8_UNORM;
}
static void *g_mtex_vtbl[11] = {
    (void *)mtex_qi, (void *)mtex_addref, (void *)mtex_release,
    (void *)mtex_stub, (void *)mtex_stub, (void *)mtex_stub, (void *)mtex_stub,
    (void *)mtex_stub, (void *)mtex_stub, (void *)mtex_stub,
    (void *)mtex_getdesc
};

/* Minimal IMFDXGIBuffer vtable */
typedef struct IMFDXGIBuffer_t IMFDXGIBuffer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFDXGIBuffer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFDXGIBuffer_t *);
    ULONG   (WINAPI *Release)(IMFDXGIBuffer_t *);
    HRESULT (WINAPI *GetResource)(IMFDXGIBuffer_t *, REFIID, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(IMFDXGIBuffer_t *, UINT *);
    HRESULT (WINAPI *GetUnknown)(IMFDXGIBuffer_t *, REFIID, REFIID, void **);
    HRESULT (WINAPI *SetUnknown)(IMFDXGIBuffer_t *, REFIID, IUnknown *);
} IMFDXGIBuffer_tVtbl;
struct IMFDXGIBuffer_t { IMFDXGIBuffer_tVtbl *lpVtbl; };

/* Minimal IMFVideoSampleAllocatorCallback / Notify */
typedef struct IMFAllocNotify_t IMFAllocNotify_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAllocNotify_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAllocNotify_t *);
    ULONG   (WINAPI *Release)(IMFAllocNotify_t *);
    HRESULT (WINAPI *NotifyRelease)(IMFAllocNotify_t *);
} IMFAllocNotify_tVtbl;
struct IMFAllocNotify_t { IMFAllocNotify_tVtbl *lpVtbl; };

typedef struct {
    IMFAllocNotify_t iface;
    volatile LONG refs;
    int raise_on_qi;
} MockAllocNotify;

static HRESULT WINAPI mnot_qi(IMFAllocNotify_t *This, REFIID iid, void **out)
{
    MockAllocNotify *s = (MockAllocNotify *)This;
    if (s->raise_on_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMFVideoSampleAllocatorNotify)) {
        *out = This; InterlockedIncrement(&s->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mnot_addref(IMFAllocNotify_t *This) { return (ULONG)InterlockedIncrement(&((MockAllocNotify *)This)->refs); }
static ULONG WINAPI mnot_release(IMFAllocNotify_t *This) { return (ULONG)InterlockedDecrement(&((MockAllocNotify *)This)->refs); }
static HRESULT WINAPI mnot_rel(IMFAllocNotify_t *This) { (void)This; return S_OK; }
static IMFAllocNotify_tVtbl g_mnot_vtbl = { mnot_qi, mnot_addref, mnot_release, mnot_rel };

typedef struct IMFAllocCb_t IMFAllocCb_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAllocCb_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAllocCb_t *);
    ULONG   (WINAPI *Release)(IMFAllocCb_t *);
    HRESULT (WINAPI *SetCallback)(IMFAllocCb_t *, IMFAllocNotify_t *);
    HRESULT (WINAPI *GetFreeSampleCount)(IMFAllocCb_t *, LONG *);
} IMFAllocCb_tVtbl;
struct IMFAllocCb_t { IMFAllocCb_tVtbl *lpVtbl; };

/* Mock IMFDXGIDeviceManager for Rev #1 (Allocator::lock_all manager swap UnlockDevice/CloseDeviceHandle) */
typedef struct MockDxgiMgr {
    void **lpVtbl;
    volatile LONG refs;
    int fail_open;
    int open_calls;
    int lock_calls;
    int unlock_calls;
    int close_calls;
    IMFVideoSampleAllocatorEx *alloc;
    struct MockDxgiMgr *swap_to;
} MockDxgiMgr;

static ProbeUnk g_dummy_d3d_dev;

static HRESULT WINAPI mdxm_qi(void *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMFDXGIDeviceManager)) {
        *out = This; InterlockedIncrement(&((MockDxgiMgr *)This)->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mdxm_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockDxgiMgr *)This)->refs); }
static ULONG WINAPI mdxm_release(void *This) { return (ULONG)InterlockedDecrement(&((MockDxgiMgr *)This)->refs); }
static HRESULT WINAPI mdxm_close_handle(void *This, HANDLE h)
{
    (void)h;
    ((MockDxgiMgr *)This)->close_calls++;
    return S_OK;
}
static HRESULT WINAPI mdxm_get_service(void *This, HANDLE h, REFIID iid, void **out) { (void)This; (void)h; (void)iid; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdxm_lock_dev(void *This, HANDLE h, REFIID iid, void **out, BOOL block)
{
    (void)h; (void)iid; (void)block;
    MockDxgiMgr *m = (MockDxgiMgr *)This;
    m->lock_calls++;
    if (m->alloc && m->swap_to) {
        IMFVideoSampleAllocatorEx *a = m->alloc;
        MockDxgiMgr *next = m->swap_to;
        m->swap_to = NULL;
        IMFVideoSampleAllocatorEx_SetDirectXManager(a, (IUnknown *)next);
    }
    if (out) {
        InterlockedIncrement(&g_dummy_d3d_dev.refs);
        *out = &g_dummy_d3d_dev.iface;
    }
    return S_OK;
}
static HRESULT WINAPI mdxm_open_handle(void *This, HANDLE *h)
{
    MockDxgiMgr *m = (MockDxgiMgr *)This;
    m->open_calls++;
    if (m->fail_open) return E_FAIL;
    if (h) *h = (HANDLE)(uintptr_t)0x1440;
    return S_OK;
}
static HRESULT WINAPI mdxm_reset_dev(void *This, IUnknown *dev, UINT tok) { (void)This; (void)dev; (void)tok; return S_OK; }
static HRESULT WINAPI mdxm_test_dev(void *This, HANDLE h) { (void)This; (void)h; return S_OK; }
static HRESULT WINAPI mdxm_unlock_dev(void *This, HANDLE h, BOOL save)
{
    (void)h; (void)save;
    ((MockDxgiMgr *)This)->unlock_calls++;
    return S_OK;
}
static void *g_mdxm_vtbl[10] = {
    (void *)mdxm_qi, (void *)mdxm_addref, (void *)mdxm_release,
    (void *)mdxm_close_handle, (void *)mdxm_get_service, (void *)mdxm_lock_dev,
    (void *)mdxm_open_handle, (void *)mdxm_reset_dev, (void *)mdxm_test_dev,
    (void *)mdxm_unlock_dev
};

/* Minimal IMFSinkWriterEx vtable (slots 0..14) */
typedef struct IMFSinkWriterEx_t IMFSinkWriterEx_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFSinkWriterEx_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSinkWriterEx_t *);
    ULONG   (WINAPI *Release)(IMFSinkWriterEx_t *);
    HRESULT (WINAPI *AddStream)(IMFSinkWriterEx_t *, IMFMediaType *, DWORD *);
    HRESULT (WINAPI *SetInputMediaType)(IMFSinkWriterEx_t *, DWORD, IMFMediaType *, IMFAttributes *);
    HRESULT (WINAPI *BeginWriting)(IMFSinkWriterEx_t *);
    HRESULT (WINAPI *WriteSample)(IMFSinkWriterEx_t *, DWORD, IMFSample *);
    HRESULT (WINAPI *SendStreamTick)(IMFSinkWriterEx_t *, DWORD, LONGLONG);
    HRESULT (WINAPI *PlaceMarker)(IMFSinkWriterEx_t *, DWORD, void *);
    HRESULT (WINAPI *NotifyEndOfSegment)(IMFSinkWriterEx_t *, DWORD);
    HRESULT (WINAPI *Flush)(IMFSinkWriterEx_t *, DWORD);
    HRESULT (WINAPI *Finalize)(IMFSinkWriterEx_t *);
    HRESULT (WINAPI *GetServiceForStream)(IMFSinkWriterEx_t *, DWORD, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetStatistics)(IMFSinkWriterEx_t *, DWORD, void *);
    HRESULT (WINAPI *GetTransformForStream)(IMFSinkWriterEx_t *, DWORD, DWORD, GUID *, IMFTransform **);
} IMFSinkWriterEx_tVtbl;
struct IMFSinkWriterEx_t { IMFSinkWriterEx_tVtbl *lpVtbl; };

/* 45-slot mock IMFSample for WriterMft::ProcessInput SelfPin */
typedef struct {
    void **lpVtbl;
    volatile LONG refs;
    IUnknown *target;
    ULONG base_rc;
    ULONG observed_rc;
    int self_release_if_pinned;
    int did_self_release;
} MockSample45;

static HRESULT WINAPI msamp_qi(void *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = This; InterlockedIncrement(&((MockSample45 *)This)->refs); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI msamp_addref(void *This)
{
    MockSample45 *s = (MockSample45 *)This;
    if (s->target && !s->observed_rc) {
        s->observed_rc = peek_refcount(s->target);
        if (s->self_release_if_pinned && s->observed_rc > s->base_rc) {
            IUnknown_Release(s->target);
            s->did_self_release = 1;
        }
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI msamp_release(void *This) { return (ULONG)InterlockedDecrement(&((MockSample45 *)This)->refs); }
static HRESULT WINAPI msamp_stub(void *This) { (void)This; return E_NOTIMPL; }
static void *g_msamp_vtbl[45];

/* Minimal mock IMFMediaSource + IMFPresentationDescriptor for mfplay.cpp */
typedef struct {
    void **lpVtbl;
    volatile LONG refs;
    int raise_on_count;
} MockPD;

static HRESULT WINAPI mpd_qi(void *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFPresentationDescriptor)) {
        *out = This; InterlockedIncrement(&((MockPD *)This)->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mpd_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockPD *)This)->refs); }
static ULONG WINAPI mpd_release(void *This) { return (ULONG)InterlockedDecrement(&((MockPD *)This)->refs); }
static HRESULT WINAPI mpd_stub(void *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI mpd_get_u64(void *This, REFGUID key, UINT64 *val)
{
    (void)This; (void)key;
    if (val) *val = 0;
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI mpd_get_count(void *This, DWORD *cnt)
{
    MockPD *s = (MockPD *)This;
    if (s->raise_on_count) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (cnt) *cnt = 1;
    return S_OK;
}
static HRESULT WINAPI mpd_get_by_idx(void *This, DWORD idx, BOOL *sel, IMFStreamDescriptor **sd)
{
    (void)This; (void)idx;
    if (sel) *sel = FALSE;
    if (sd) *sd = NULL;
    return E_NOTIMPL;
}
static void *g_mpd_vtbl[38];

typedef struct {
    void **lpVtbl;
    volatile LONG refs;
    MockPD *pd;
} MockMfSource;

static HRESULT WINAPI msrc_qi(void *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaSource)) {
        *out = This; InterlockedIncrement(&((MockMfSource *)This)->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msrc_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockMfSource *)This)->refs); }
static ULONG WINAPI msrc_release(void *This) { return (ULONG)InterlockedDecrement(&((MockMfSource *)This)->refs); }
static HRESULT WINAPI msrc_stub(void *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI msrc_get_chars(void *This, DWORD *c) { (void)This; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI msrc_create_pd(void *This, IMFPresentationDescriptor **out)
{
    MockMfSource *s = (MockMfSource *)This;
    if (!out || !s->pd) return E_POINTER;
    InterlockedIncrement(&s->pd->refs);
    *out = (IMFPresentationDescriptor *)s->pd;
    return S_OK;
}
static HRESULT WINAPI msrc_shutdown(void *This) { (void)This; return S_OK; }
static void *g_msrc_vtbl[13];

typedef struct IMFPMediaItem_t IMFPMediaItem_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFPMediaItem_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFPMediaItem_t *);
    ULONG   (WINAPI *Release)(IMFPMediaItem_t *);
    HRESULT (WINAPI *GetMediaPlayer)(IMFPMediaItem_t *, void **);
    HRESULT (WINAPI *GetURL)(IMFPMediaItem_t *, LPWSTR *);
    HRESULT (WINAPI *GetObject)(IMFPMediaItem_t *, IUnknown **);
    HRESULT (WINAPI *GetUserData)(IMFPMediaItem_t *, DWORD_PTR *);
    HRESULT (WINAPI *SetUserData)(IMFPMediaItem_t *, DWORD_PTR);
    HRESULT (WINAPI *GetStartStopPosition)(IMFPMediaItem_t *, GUID *, PROPVARIANT *, GUID *, PROPVARIANT *);
    HRESULT (WINAPI *SetStartStopPosition)(IMFPMediaItem_t *, const GUID *, const PROPVARIANT *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *HasVideo)(IMFPMediaItem_t *, BOOL *, BOOL *);
    HRESULT (WINAPI *HasAudio)(IMFPMediaItem_t *, BOOL *, BOOL *);
    HRESULT (WINAPI *IsProtected)(IMFPMediaItem_t *, BOOL *);
    HRESULT (WINAPI *GetDuration)(IMFPMediaItem_t *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetNumberOfStreams)(IMFPMediaItem_t *, DWORD *);
    HRESULT (WINAPI *GetStreamSelection)(IMFPMediaItem_t *, DWORD, BOOL *);
    HRESULT (WINAPI *SetStreamSelection)(IMFPMediaItem_t *, DWORD, BOOL);
    HRESULT (WINAPI *GetStreamAttribute)(IMFPMediaItem_t *, DWORD, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetPresentationAttribute)(IMFPMediaItem_t *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetCharacteristics)(IMFPMediaItem_t *, DWORD *);
    HRESULT (WINAPI *SetStreamSink)(IMFPMediaItem_t *, DWORD, IUnknown *);
} IMFPMediaItem_tVtbl;
struct IMFPMediaItem_t { IMFPMediaItem_tVtbl *lpVtbl; };

typedef struct IMFPMediaPlayer_t IMFPMediaPlayer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFPMediaPlayer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFPMediaPlayer_t *);
    ULONG   (WINAPI *Release)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *Play)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *Pause)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *Stop)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *FrameStep)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *SetPosition)(IMFPMediaPlayer_t *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *GetPosition)(IMFPMediaPlayer_t *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetDuration)(IMFPMediaPlayer_t *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *SetRate)(IMFPMediaPlayer_t *, float);
    HRESULT (WINAPI *GetRate)(IMFPMediaPlayer_t *, float *);
    HRESULT (WINAPI *GetSupportedRates)(IMFPMediaPlayer_t *, BOOL, float *, float *);
    HRESULT (WINAPI *GetState)(IMFPMediaPlayer_t *, DWORD *);
    HRESULT (WINAPI *CreateMediaItemFromURL)(IMFPMediaPlayer_t *, LPCWSTR, BOOL, DWORD_PTR, IMFPMediaItem_t **);
    HRESULT (WINAPI *CreateMediaItemFromObject)(IMFPMediaPlayer_t *, IUnknown *, BOOL, DWORD_PTR, IMFPMediaItem_t **);
    HRESULT (WINAPI *SetMediaItem)(IMFPMediaPlayer_t *, IMFPMediaItem_t *);
    HRESULT (WINAPI *ClearMediaItem)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *GetMediaItem)(IMFPMediaPlayer_t *, IMFPMediaItem_t **);
    HRESULT (WINAPI *GetVolume)(IMFPMediaPlayer_t *, float *);
    HRESULT (WINAPI *SetVolume)(IMFPMediaPlayer_t *, float);
    HRESULT (WINAPI *GetMute)(IMFPMediaPlayer_t *, BOOL *);
    HRESULT (WINAPI *SetMute)(IMFPMediaPlayer_t *, BOOL);
    HRESULT (WINAPI *GetNativeVideoSize)(IMFPMediaPlayer_t *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(IMFPMediaPlayer_t *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoSourceRect)(IMFPMediaPlayer_t *, const void *);
    HRESULT (WINAPI *GetVideoSourceRect)(IMFPMediaPlayer_t *, void *);
    HRESULT (WINAPI *SetAspectRatioMode)(IMFPMediaPlayer_t *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(IMFPMediaPlayer_t *, DWORD *);
    HRESULT (WINAPI *GetVideoWindow)(IMFPMediaPlayer_t *, HWND *);
    HRESULT (WINAPI *UpdateVideo)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *SetBorderColor)(IMFPMediaPlayer_t *, COLORREF);
    HRESULT (WINAPI *GetBorderColor)(IMFPMediaPlayer_t *, COLORREF *);
    HRESULT (WINAPI *InsertEffect)(IMFPMediaPlayer_t *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveEffect)(IMFPMediaPlayer_t *, IUnknown *);
    HRESULT (WINAPI *RemoveAllEffects)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *Shutdown)(IMFPMediaPlayer_t *);
} IMFPMediaPlayer_tVtbl;
struct IMFPMediaPlayer_t { IMFPMediaPlayer_tVtbl *lpVtbl; };

static void test_mf(void)
{
    for (int i = 0; i < 45; i++) g_msamp_vtbl[i] = (void *)msamp_stub;
    g_msamp_vtbl[0] = (void *)msamp_qi;
    g_msamp_vtbl[1] = (void *)msamp_addref;
    g_msamp_vtbl[2] = (void *)msamp_release;

    for (int i = 0; i < 38; i++) g_mpd_vtbl[i] = (void *)mpd_stub;
    g_mpd_vtbl[0] = (void *)mpd_qi;
    g_mpd_vtbl[1] = (void *)mpd_addref;
    g_mpd_vtbl[2] = (void *)mpd_release;
    g_mpd_vtbl[8] = (void *)mpd_get_u64;
    g_mpd_vtbl[33] = (void *)mpd_get_count;
    g_mpd_vtbl[34] = (void *)mpd_get_by_idx;

    for (int i = 0; i < 13; i++) g_msrc_vtbl[i] = (void *)msrc_stub;
    g_msrc_vtbl[0] = (void *)msrc_qi;
    g_msrc_vtbl[1] = (void *)msrc_addref;
    g_msrc_vtbl[2] = (void *)msrc_release;
    g_msrc_vtbl[7] = (void *)msrc_get_chars;
    g_msrc_vtbl[8] = (void *)msrc_create_pd;
    g_msrc_vtbl[12] = (void *)msrc_shutdown;

    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfrw = LoadLibraryA("mfreadwrite.dll");
    HMODULE hmfplay = LoadLibraryA("mfplay.dll");
    CHECK(hmfplat != NULL, "LoadLibrary mfplat");
    if (!hmfplat) return;

    typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown_t)(void);
    typedef HRESULT (WINAPI *pMFCreateDXGISurfaceBuffer_t)(REFIID, IUnknown *, UINT, BOOL, IMFMediaBuffer **);
    typedef HRESULT (WINAPI *pMFCreateVideoSampleAllocatorEx_t)(REFIID, void **);
    typedef HRESULT (WINAPI *pMFCreateMediaType_t)(IMFMediaType **);
    typedef HRESULT (WINAPI *pMFCreateSinkWriterFromURL_t)(LPCWSTR, IMFByteStream *, IMFAttributes *, IMFSinkWriter **);
    typedef HRESULT (WINAPI *pMFPCreateMediaPlayer_t)(LPCWSTR, BOOL, DWORD, void *, HWND, IMFPMediaPlayer_t **);

    pMFStartup_t pStartup = (pMFStartup_t)GetProcAddress(hmfplat, "MFStartup");
    pMFShutdown_t pShutdown = (pMFShutdown_t)GetProcAddress(hmfplat, "MFShutdown");
    pMFCreateDXGISurfaceBuffer_t pCreateDxgiBuf = (pMFCreateDXGISurfaceBuffer_t)GetProcAddress(hmfplat, "MFCreateDXGISurfaceBuffer");
    pMFCreateVideoSampleAllocatorEx_t pCreateAlloc = (pMFCreateVideoSampleAllocatorEx_t)GetProcAddress(hmfplat, "MFCreateVideoSampleAllocatorEx");
    pMFCreateMediaType_t pCreateMt = (pMFCreateMediaType_t)GetProcAddress(hmfplat, "MFCreateMediaType");
    pMFCreateSinkWriterFromURL_t pCreateWriter = hmfrw ? (pMFCreateSinkWriterFromURL_t)GetProcAddress(hmfrw, "MFCreateSinkWriterFromURL") : NULL;
    pMFPCreateMediaPlayer_t pCreatePlayer = hmfplay ? (pMFPCreateMediaPlayer_t)GetProcAddress(hmfplay, "MFPCreateMediaPlayer") : NULL;
    (void)hmf;

    if (pStartup) pStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

    /* 3a. SIB-H16CB-27: mfdxgi.cpp DxgiIface::GetUnknown SEH unwind ComBox leak */
    g_wd_stage = "mf:mfdxgi_getunknown";
    if (pCreateDxgiBuf) {
        MockTex2D tex = { g_mtex_vtbl, 1 };
        IMFMediaBuffer *mb = NULL;
        HRESULT hr = pCreateDxgiBuf(&T_IID_ID3D11Texture2D, (IUnknown *)&tex, 0, FALSE, &mb);
        CHECK(SUCCEEDED(hr) && mb, "MFCreateDXGISurfaceBuffer hr=0x%08lx", (unsigned long)hr);
        if (mb) {
            IMFDXGIBuffer_t *db = NULL;
            hr = IMFMediaBuffer_QueryInterface(mb, &T_IID_IMFDXGIBuffer, (void **)&db);
            CHECK(SUCCEEDED(hr) && db, "QI IMFDXGIBuffer hr=0x%08lx", (unsigned long)hr);
            if (db) {
                ProbeUnk pu;
                probe_init(&pu, NULL, 0, 0);
                hr = db->lpVtbl->SetUnknown(db, &T_UNK_KEY, &pu.iface);
                CHECK(SUCCEEDED(hr) && pu.refs == 2, "SetUnknown hr=0x%08lx refs=%ld", (unsigned long)hr, (long)pu.refs);
                pu.raise_on_qi = 1;
                SehCtx sctx;
                memset(&sctx, 0, sizeof(sctx));
                TlsSetValue(g_seh_tls, &sctx);
                void *out = NULL;
                if (setjmp(sctx.jb) == 0) {
                    InterlockedExchange(&sctx.armed, 1);
                    db->lpVtbl->GetUnknown(db, &T_UNK_KEY, &IID_IUnknown, &out);
                    InterlockedExchange(&sctx.armed, 0);
                }
                TlsSetValue(g_seh_tls, NULL);
                CHECK(sctx.caught == TEST_SEH_CODE, "GetUnknown SEH caught=0x%08lx", (unsigned long)sctx.caught);
                db->lpVtbl->SetUnknown(db, &T_UNK_KEY, NULL);
                db->lpVtbl->Release(db);
                IMFMediaBuffer_Release(mb);
                CHECK(pu.refs == 1, "SIB-H16CB-27 mfdxgi::GetUnknown SEH unwind no ComBox leak refs=%ld", (long)pu.refs);
            } else {
                IMFMediaBuffer_Release(mb);
            }
        }
    }

    /* 3b. SIB-H16CB-27: mfbuffer.cpp Allocator::UninitializeSampleAllocator SEH unwind ComBox leak */
    g_wd_stage = "mf:mfbuffer_uninit";
    if (pCreateAlloc) {
        IMFVideoSampleAllocatorEx *alloc = NULL;
        HRESULT hr = pCreateAlloc(&T_IID_IMFVideoSampleAllocatorEx, (void **)&alloc);
        CHECK(SUCCEEDED(hr) && alloc, "MFCreateVideoSampleAllocatorEx hr=0x%08lx", (unsigned long)hr);
        if (alloc) {
            IMFAllocCb_t *cb = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)alloc, &T_IID_IMFVideoSampleAllocatorCallback, (void **)&cb);
            CHECK(SUCCEEDED(hr) && cb, "QI IMFVideoSampleAllocatorCallback hr=0x%08lx", (unsigned long)hr);
            if (cb) {
                MockAllocNotify notify = { { &g_mnot_vtbl }, 1, 0 };
                hr = cb->lpVtbl->SetCallback(cb, &notify.iface);
                CHECK(SUCCEEDED(hr) && notify.refs == 2, "SetCallback hr=0x%08lx refs=%ld", (unsigned long)hr, (long)notify.refs);
                notify.raise_on_qi = 1;
                SehCtx sctx;
                memset(&sctx, 0, sizeof(sctx));
                TlsSetValue(g_seh_tls, &sctx);
                if (setjmp(sctx.jb) == 0) {
                    InterlockedExchange(&sctx.armed, 1);
                    IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(alloc);
                    InterlockedExchange(&sctx.armed, 0);
                }
                TlsSetValue(g_seh_tls, NULL);
                CHECK(sctx.caught == TEST_SEH_CODE, "UninitializeSampleAllocator SEH caught=0x%08lx", (unsigned long)sctx.caught);
                cb->lpVtbl->SetCallback(cb, NULL);
                cb->lpVtbl->Release(cb);
                IUnknown_Release((IUnknown *)alloc);
                CHECK(notify.refs == 1, "SIB-H16CB-27 mfbuffer::UninitializeSampleAllocator SEH unwind no ComBox leak refs=%ld", (long)notify.refs);
            } else {
                IUnknown_Release((IUnknown *)alloc);
            }
        }

        /* Rev #1: Allocator::lock_all manager swap must call UnlockDevice + CloseDeviceHandle on manager A */
        if (pCreateMt) {
            IMFVideoSampleAllocatorEx *alloc2 = NULL;
            hr = pCreateAlloc(&T_IID_IMFVideoSampleAllocatorEx, (void **)&alloc2);
            if (SUCCEEDED(hr) && alloc2) {
                probe_init(&g_dummy_d3d_dev, NULL, 0, 0);
                MockDxgiMgr mgrB;
                memset(&mgrB, 0, sizeof(mgrB));
                mgrB.lpVtbl = g_mdxm_vtbl;
                mgrB.refs = 1;
                mgrB.fail_open = 1;

                MockDxgiMgr mgrA;
                memset(&mgrA, 0, sizeof(mgrA));
                mgrA.lpVtbl = g_mdxm_vtbl;
                mgrA.refs = 1;
                mgrA.alloc = alloc2;
                mgrA.swap_to = &mgrB;

                IMFMediaType *vmt = NULL;
                if (SUCCEEDED(pCreateMt(&vmt)) && vmt) {
                    IMFMediaType_SetGUID(vmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
                    IMFMediaType_SetGUID(vmt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
                    IMFMediaType_SetUINT64(vmt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
                    hr = IMFVideoSampleAllocatorEx_SetDirectXManager(alloc2, (IUnknown *)&mgrA);
                    CHECK(SUCCEEDED(hr), "Rev #1 SetDirectXManager(A) hr=0x%08lx", (unsigned long)hr);
                    hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(alloc2, 1, 1, NULL, vmt);
                    CHECK(FAILED(hr), "Rev #1 InitializeSampleAllocatorEx stopped on mgrB fail_open hr=0x%08lx", (unsigned long)hr);
                    IMFVideoSampleAllocatorEx_SetDirectXManager(alloc2, NULL);
                    IMFMediaType_Release(vmt);
                }
                IUnknown_Release((IUnknown *)alloc2);
                CHECK(mgrA.open_calls == 1 && mgrA.lock_calls == 1 && mgrA.unlock_calls == 1 && mgrA.close_calls == 1,
                      "Rev #1 Allocator::lock_all swap unlocked+closed mgrA open=%d lock=%d unlock=%d close=%d",
                      mgrA.open_calls, mgrA.lock_calls, mgrA.unlock_calls, mgrA.close_calls);
                CHECK(mgrA.refs == 1 && mgrB.refs == 1 && g_dummy_d3d_dev.refs == 1,
                      "Rev #1 Allocator::lock_all ref balance A=%ld B=%ld dev=%ld",
                      (long)mgrA.refs, (long)mgrB.refs, (long)g_dummy_d3d_dev.refs);
            }
        }
    }

    /* 3c. SIB-H16CB-8: mfwriter.cpp SinkEncoderMft::ProcessInput SelfPin */
    g_wd_stage = "mf:mfwriter_processinput";
    if (pCreateWriter && pCreateMt) {
        WCHAR tmp_dir[MAX_PATH], tmp_mp4[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        wsprintfW(tmp_mp4, L"%sh16_sib_mf_%lu.mp4", tmp_dir, (unsigned long)GetCurrentProcessId());
        IMFSinkWriter *sw = NULL;
        HRESULT hr = pCreateWriter(tmp_mp4, NULL, NULL, &sw);
        CHECK(SUCCEEDED(hr) && sw, "MFCreateSinkWriterFromURL hr=0x%08lx", (unsigned long)hr);
        if (sw) {
            IMFMediaType *out_mt = NULL, *in_mt = NULL;
            if (SUCCEEDED(pCreateMt(&out_mt)) && out_mt && SUCCEEDED(pCreateMt(&in_mt)) && in_mt) {
                IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
                IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFAudioFormat_AAC);
                IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
                IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
                IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
                IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);

                IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
                IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);

                DWORD idx = 0;
                hr = IMFSinkWriter_AddStream(sw, out_mt, &idx);
                if (SUCCEEDED(hr)) hr = IMFSinkWriter_SetInputMediaType(sw, idx, in_mt, NULL);
                IMFSinkWriterEx_t *swex = NULL;
                if (SUCCEEDED(hr) && SUCCEEDED(IMFSinkWriter_QueryInterface(sw, &T_IID_IMFSinkWriterEx, (void **)&swex)) && swex) {
                    GUID cat;
                    IMFTransform *mft = NULL;
                    hr = swex->lpVtbl->GetTransformForStream(swex, idx, 0, &cat, &mft);
                    CHECK(SUCCEEDED(hr) && mft, "GetTransformForStream hr=0x%08lx", (unsigned long)hr);
                    if (mft) {
                        ULONG base_rc = peek_refcount((IUnknown *)mft);
                        MockSample45 samp;
                        memset(&samp, 0, sizeof(samp));
                        samp.lpVtbl = g_msamp_vtbl;
                        samp.refs = 1;
                        samp.target = (IUnknown *)mft;
                        samp.base_rc = base_rc;
                        samp.self_release_if_pinned = (base_rc == 1);
                        hr = IMFTransform_ProcessInput(mft, 0, (IMFSample *)&samp, 0);
                        CHECK(SUCCEEDED(hr) && samp.observed_rc >= base_rc + 1,
                              "SIB-H16CB-8 WriterMft::ProcessInput SelfPin hr=0x%08lx base=%lu obs=%lu",
                              (unsigned long)hr, (unsigned long)base_rc, (unsigned long)samp.observed_rc);
                        if (!samp.did_self_release) {
                            IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0);
                            IMFTransform_Release(mft);
                        }
                        CHECK(samp.refs == 1, "WriterMft::ProcessInput ref balance refs=%ld", (long)samp.refs);
                    }
                    swex->lpVtbl->Release(swex);
                }
            }
            if (out_mt) IMFMediaType_Release(out_mt);
            if (in_mt) IMFMediaType_Release(in_mt);
            IMFSinkWriter_Release(sw);
        }
        DeleteFileW(tmp_mp4);
    }

    /* 3d. SIB-H16CB-7 + SIB-H16CB-27: mfplay.cpp MediaItem::SetStreamSink SelfPin + GetNumberOfStreams SEH unwind */
    g_wd_stage = "mf:mfplay_mediaitem";
    if (pCreatePlayer) {
        IMFPMediaPlayer_t *pl = NULL;
        HRESULT hr = pCreatePlayer(NULL, FALSE, 0, NULL, NULL, &pl);
        CHECK(SUCCEEDED(hr) && pl, "MFPCreateMediaPlayer hr=0x%08lx", (unsigned long)hr);
        if (pl) {
            MockPD pd = { g_mpd_vtbl, 1, 0 };
            MockMfSource src = { g_msrc_vtbl, 1, &pd };
            IMFPMediaItem_t *item = NULL;
            hr = pl->lpVtbl->CreateMediaItemFromObject(pl, (IUnknown *)&src, TRUE, 0, &item);
            CHECK(SUCCEEDED(hr) && item, "CreateMediaItemFromObject hr=0x%08lx", (unsigned long)hr);
            if (item) {
                /* SIB-H16CB-27: GetNumberOfStreams SEH unwind must not leak pd ComRef */
                pd.raise_on_count = 1;
                SehCtx sctx;
                memset(&sctx, 0, sizeof(sctx));
                TlsSetValue(g_seh_tls, &sctx);
                DWORD scnt = 0;
                if (setjmp(sctx.jb) == 0) {
                    InterlockedExchange(&sctx.armed, 1);
                    item->lpVtbl->GetNumberOfStreams(item, &scnt);
                    InterlockedExchange(&sctx.armed, 0);
                }
                TlsSetValue(g_seh_tls, NULL);
                CHECK(sctx.caught == TEST_SEH_CODE, "MediaItem::GetNumberOfStreams SEH caught=0x%08lx", (unsigned long)sctx.caught);
                pd.raise_on_count = 0;

                /* SIB-H16CB-7: SetStreamSink SelfPin */
                ProbeUnk sink;
                probe_init(&sink, (IUnknown *)item, 1, 1);
                hr = item->lpVtbl->SetStreamSink(item, 0, &sink.iface);
                CHECK(SUCCEEDED(hr) && sink.observed_rc >= 2 && sink.did_self_release == 1,
                      "SIB-H16CB-7 MediaItem::SetStreamSink SelfPin hr=0x%08lx obs=%lu rel=%d",
                      (unsigned long)hr, (unsigned long)sink.observed_rc, sink.did_self_release);
                if (!sink.did_self_release) item->lpVtbl->Release(item);
                CHECK(sink.refs == 1, "MediaItem::SetStreamSink ref balance refs=%ld", (long)sink.refs);
                CHECK(pd.refs == 1, "SIB-H16CB-27 MediaItem::GetNumberOfStreams SEH unwind no pd leak refs=%ld", (long)pd.refs);
            }
            pl->lpVtbl->Shutdown(pl);
            pl->lpVtbl->Release(pl);
        }
    }

    if (pShutdown) pShutdown();
}

/* ================================================================== Part 4: WGI (wgi.cpp) */

static const IID T_IID_IGamepadStatics = { 0x8bbce529, 0xd49c, 0x39e9, { 0x95,0x60,0xe4,0x7d,0xde,0x96,0xb7,0xc8 } };
static const IID T_IID_IGameController = { 0x1baf6522, 0x5f64, 0x42c5, { 0x82,0x67,0xb9,0xfe,0x22,0x15,0xbf,0xbd } };

typedef struct WgiVecView_t WgiVecView_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WgiVecView_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WgiVecView_t *);
    ULONG   (WINAPI *Release)(WgiVecView_t *);
    HRESULT (WINAPI *GetIids)(WgiVecView_t *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(WgiVecView_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(WgiVecView_t *, int *);
    HRESULT (WINAPI *GetAt)(WgiVecView_t *, UINT32, IUnknown **);
    HRESULT (WINAPI *get_Size)(WgiVecView_t *, UINT32 *);
} WgiVecView_tVtbl;
struct WgiVecView_t { WgiVecView_tVtbl *lpVtbl; };

typedef struct WgiGamepadStatics_t WgiGamepadStatics_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WgiGamepadStatics_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WgiGamepadStatics_t *);
    ULONG   (WINAPI *Release)(WgiGamepadStatics_t *);
    HRESULT (WINAPI *GetIids)(WgiGamepadStatics_t *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(WgiGamepadStatics_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(WgiGamepadStatics_t *, int *);
    HRESULT (WINAPI *add_GamepadAdded)(WgiGamepadStatics_t *, IUnknown *, INT64 *);
    HRESULT (WINAPI *remove_GamepadAdded)(WgiGamepadStatics_t *, INT64);
    HRESULT (WINAPI *add_GamepadRemoved)(WgiGamepadStatics_t *, IUnknown *, INT64 *);
    HRESULT (WINAPI *remove_GamepadRemoved)(WgiGamepadStatics_t *, INT64);
    HRESULT (WINAPI *get_Gamepads)(WgiGamepadStatics_t *, WgiVecView_t **);
} WgiGamepadStatics_tVtbl;
struct WgiGamepadStatics_t { WgiGamepadStatics_tVtbl *lpVtbl; };

typedef struct WgiGameController_t WgiGameController_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WgiGameController_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WgiGameController_t *);
    ULONG   (WINAPI *Release)(WgiGameController_t *);
    HRESULT (WINAPI *GetIids)(WgiGameController_t *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(WgiGameController_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(WgiGameController_t *, int *);
    HRESULT (WINAPI *add_HeadsetConnected)(WgiGameController_t *, IUnknown *, INT64 *);
    HRESULT (WINAPI *remove_HeadsetConnected)(WgiGameController_t *, INT64);
    HRESULT (WINAPI *add_HeadsetDisconnected)(WgiGameController_t *, IUnknown *, INT64 *);
    HRESULT (WINAPI *remove_HeadsetDisconnected)(WgiGameController_t *, INT64);
    HRESULT (WINAPI *add_UserChanged)(WgiGameController_t *, IUnknown *, INT64 *);
    HRESULT (WINAPI *remove_UserChanged)(WgiGameController_t *, INT64);
} WgiGameController_tVtbl;
struct WgiGameController_t { WgiGameController_tVtbl *lpVtbl; };

static void test_wgi(void)
{
    g_wd_stage = "wgi:controller_part_selfpin";
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (!hcb) return;
    typedef HRESULT (WINAPI *pWinCreateStr_t)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *pWinDelStr_t)(void *);
    typedef HRESULT (WINAPI *pRoGetAF_t)(void *, REFIID, void **);
    pWinCreateStr_t pCreateStr = (pWinCreateStr_t)GetProcAddress(hcb, "WindowsCreateString");
    pWinDelStr_t pDelStr = (pWinDelStr_t)GetProcAddress(hcb, "WindowsDeleteString");
    pRoGetAF_t pRoGetAF = (pRoGetAF_t)GetProcAddress(hcb, "RoGetActivationFactory");
    if (!pCreateStr || !pDelStr || !pRoGetAF) return;

    const WCHAR *cls = L"Windows.Gaming.Input.Gamepad";
    void *hstr = NULL;
    if (FAILED(pCreateStr(cls, (UINT32)lstrlenW(cls), &hstr)) || !hstr) return;
    WgiGamepadStatics_t *gs = NULL;
    HRESULT hr = pRoGetAF(hstr, &T_IID_IGamepadStatics, (void **)&gs);
    pDelStr(hstr);
    CHECK(SUCCEEDED(hr) && gs, "RoGetActivationFactory Gamepad hr=0x%08lx", (unsigned long)hr);
    if (!gs) return;

    WgiVecView_t *vv = NULL;
    IUnknown *gp = NULL;
    for (int attempt = 0; attempt < 40 && !gp; attempt++) {
        if (SUCCEEDED(gs->lpVtbl->get_Gamepads(gs, &vv)) && vv) {
            UINT32 n = 0;
            vv->lpVtbl->get_Size(vv, &n);
            if (n >= 1) vv->lpVtbl->GetAt(vv, 0, &gp);
            vv->lpVtbl->Release(vv);
            vv = NULL;
        }
        if (!gp) Sleep(25);
    }
    CHECK(gp != NULL, "WGI fake gamepad discovered");
    if (gp) {
        WgiGameController_t *gc = NULL;
        hr = IUnknown_QueryInterface(gp, &T_IID_IGameController, (void **)&gc);
        IUnknown_Release(gp);
        CHECK(SUCCEEDED(hr) && gc, "QI IGameController hr=0x%08lx", (unsigned long)hr);
        if (gc) {
            ULONG base_rc = peek_refcount((IUnknown *)gc);
            ProbeUnk h1, h2, h3;
            INT64 t1 = 0, t2 = 0, t3 = 0;

            probe_init(&h1, (IUnknown *)gc, base_rc, 0);
            hr = gc->lpVtbl->add_HeadsetConnected(gc, &h1.iface, &t1);
            CHECK(SUCCEEDED(hr) && h1.observed_rc >= base_rc + 1,
                  "SIB-H16CB-13 ControllerPart::add_HeadsetConnected SelfPin hr=0x%08lx base=%lu obs=%lu",
                  (unsigned long)hr, (unsigned long)base_rc, (unsigned long)h1.observed_rc);
            if (SUCCEEDED(hr)) gc->lpVtbl->remove_HeadsetConnected(gc, t1);

            probe_init(&h2, (IUnknown *)gc, base_rc, 0);
            hr = gc->lpVtbl->add_HeadsetDisconnected(gc, &h2.iface, &t2);
            CHECK(SUCCEEDED(hr) && h2.observed_rc >= base_rc + 1,
                  "SIB-H16CB-13 ControllerPart::add_HeadsetDisconnected SelfPin hr=0x%08lx base=%lu obs=%lu",
                  (unsigned long)hr, (unsigned long)base_rc, (unsigned long)h2.observed_rc);
            if (SUCCEEDED(hr)) gc->lpVtbl->remove_HeadsetDisconnected(gc, t2);

            probe_init(&h3, (IUnknown *)gc, base_rc, 0);
            hr = gc->lpVtbl->add_UserChanged(gc, &h3.iface, &t3);
            CHECK(SUCCEEDED(hr) && h3.observed_rc >= base_rc + 1,
                  "SIB-H16CB-13 ControllerPart::add_UserChanged SelfPin hr=0x%08lx base=%lu obs=%lu",
                  (unsigned long)hr, (unsigned long)base_rc, (unsigned long)h3.observed_rc);
            if (SUCCEEDED(hr)) gc->lpVtbl->remove_UserChanged(gc, t3);

            CHECK(h1.refs == 1 && h2.refs == 1 && h3.refs == 1,
                  "WGI handler ref balance %ld %ld %ld", (long)h1.refs, (long)h2.refs, (long)h3.refs);
            gc->lpVtbl->Release(gc);
        }
    }
    gs->lpVtbl->Release(gs);
}

int main(void)
{
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)10000, 0, NULL);
    g_seh_tls = TlsAlloc();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_wmi();
    test_dshow();
    test_mf();
    test_wgi();

    CoUninitialize();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_seh_tls != TLS_OUT_OF_INDEXES) TlsFree(g_seh_tls);
    InterlockedExchange(&g_wd_done, 1);
    SetEvent(g_wd_ev);
    if (wd) { WaitForSingleObject(wd, 2000); CloseHandle(wd); }
    CloseHandle(g_wd_ev);

    if (g_fail == 0) {
        printf("TEST_H16_SIB_MF_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H16_SIB_MF_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
