/*
 * Regression test for Push-133 UIA / Web / MSCTF / ActiveX / Services findings:
 *   - SIB-H17IB-5 (urlmon.cpp): BindProtocolObj::handle_sink_switch guest-heap PROTOCOLDATA+payload,
 *       BscMarshalProxy::call_get_bind_info guest-heap BINDINFO_, tt_urlmon_wrap_bsc_proxy & OnDataAvailable staging
 *   - H17H-2 (urlmon.cpp): SecurityManagerObj::SetSecuritySite SelfPin,
 *       UrlMoniker::{ComposeWith,IsEqual,CommonPrefixWith} SelfPin, guest-heap staging, SEH refcount & tt_poke
 *   - H17H-13 (urlmon.cpp): RegisterMediaTypeClass guest-heap ppunk/riid/ppv/pclsid staging
 *   - H17H-1 (msctf.cpp): ContextImpl::GetEnd SelfPin + guest-heap staging across
 *       InsertTextAtSelection, InsertEmbeddedAtSelection, GetSelection, SetSelection, GetEnd
 *   - H17H-5 (mshtml_activex.cpp): AxInPlaceSite::GetWindowContext SelfPin, guest-heap HWND,
 *       post-AppCall tt_poke rollback; OnPosRectChange lock-free guest RECT snapshot
 *   - H17H-12 (uiautomation.cpp / uia_patterns.inc): LegacyAccTearOff::SetValue SEH BSTR unwind,
 *       UiaIAccessibleProvider::get_HostRawElementProvider guest-heap QI/GetWindow + SEH unwind
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <mshtml.h>
#include <msctf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stddef.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#define TEST_EXC 0xE1331440u

typedef struct { jmp_buf jb; DWORD code; } SehNote;
static SehNote *g_seh_note = NULL;

#ifdef __x86_64__
static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_seh_note && ep->ExceptionRecord->ExceptionCode == TEST_EXC) {
        g_seh_note->code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_seh_note->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static int seh_call(void (*fn)(void *), void *arg, SehNote *n)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    int caught = 0;
    n->code = 0;
    g_seh_note = n;
    if (!setjmp(n->jb)) fn(arg); else caught = 1;
    g_seh_note = NULL;
    if (vh) RemoveVectoredExceptionHandler(vh);
    return caught;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; jmp_buf jb; SehNote *n; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    struct seh_frame *f = (struct seh_frame *)frame;
    (void)ctx; (void)disp;
    if (!(rec->ExceptionFlags & 6) && rec->ExceptionCode == TEST_EXC) {
        f->n->code = rec->ExceptionCode;
        longjmp(*(jmp_buf *)&f->jb, 1);
    }
    return ExceptionContinueSearch;
}
static int seh_call(void (*fn)(void *), void *arg, SehNote *n)
{
    struct seh_frame f;
    int caught = 0;
    n->code = 0;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int is_guest_heap_block(const void *p)
{
    if (!p) return 0;
#ifndef __x86_64__
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    return HeapValidate(GetProcessHeap(), 0, p) != 0;
}

static int is_guest_mem_ptr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef __x86_64__
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    if (VirtualQuery(p, &mbi, sizeof mbi) == 0) return 0;
    return mbi.State == MEM_COMMIT;
}

static ULONG probe_com_refcount(IUnknown *u)
{
    ULONG r = IUnknown_AddRef(u);
    IUnknown_Release(u);
    return r - 1;
}

/* =========================================================================
 * 1. SIB-H17IB-5 (urlmon.cpp): SwitchCopy + BscMarshalProxy guest staging
 * ========================================================================= */
static const GUID kCLSID_P133Proto = { 0x13301440, 0x554C, 0x4D4E, { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x01,0x33 } };
static const GUID kIID_IUriContainer_t = { 0xA158A630, 0xED6F, 0x45FB, { 0xB9,0x87,0xF6,0x86,0x76,0xF5,0x77,0x52 } };
static const GUID kIID_IBindStatusCallbackEx_t = { 0xAAA74EF9, 0x8EE7, 0x4659, { 0x88,0xD9,0xF8,0xC5,0x04,0xDA,0x73,0xCC } };

typedef struct {
    IInternetProtocolVtbl *lpVtbl;
    LONG ref;
    int continued;
} MockInnerProto;

static HRESULT WINAPI mip_qi(IInternetProtocol *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IInternetProtocolRoot) || IsEqualIID(iid, &IID_IInternetProtocol)) {
        InterlockedIncrement(&((MockInnerProto *)s)->ref);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mip_ar(IInternetProtocol *s) { return (ULONG)InterlockedIncrement(&((MockInnerProto *)s)->ref); }
static ULONG WINAPI mip_rel(IInternetProtocol *s) { return (ULONG)InterlockedDecrement(&((MockInnerProto *)s)->ref); }
static HRESULT WINAPI mip_start(IInternetProtocol *s, LPCWSTR url, IInternetProtocolSink *sink,
                                IInternetBindInfo *bi, DWORD grfPI, HANDLE_PTR dwReserved)
{
    (void)s; (void)url; (void)bi; (void)grfPI; (void)dwReserved;
    static const char payload[] = "P133_SWITCH_PAYLOAD_DATA_1440!";
    PROTOCOLDATA pd;
    memset(&pd, 0, sizeof pd);
    pd.grfFlags = 1;
    pd.dwState = 0x1337;
    pd.pData = (void *)payload;
    pd.cbData = (ULONG)sizeof(payload);
    return IInternetProtocolSink_Switch(sink, &pd);
}
static HRESULT WINAPI mip_cont(IInternetProtocol *s, PROTOCOLDATA *pd)
{
    (void)pd;
    ((MockInnerProto *)s)->continued++;
    return S_OK;
}
static HRESULT WINAPI mip_abort(IInternetProtocol *s, HRESULT hr, DWORD opt) { (void)s; (void)hr; (void)opt; return S_OK; }
static HRESULT WINAPI mip_term(IInternetProtocol *s, DWORD opt) { (void)s; (void)opt; return S_OK; }
static HRESULT WINAPI mip_susp(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mip_resm(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mip_read(IInternetProtocol *s, void *pv, ULONG cb, ULONG *r) { (void)s; (void)pv; (void)cb; if (r) *r = 0; return S_FALSE; }
static HRESULT WINAPI mip_seek(IInternetProtocol *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)m; (void)o; if (n) n->QuadPart = 0; return E_NOTIMPL; }
static HRESULT WINAPI mip_lock(IInternetProtocol *s, DWORD o) { (void)s; (void)o; return S_OK; }
static HRESULT WINAPI mip_unlock(IInternetProtocol *s) { (void)s; return S_OK; }

static IInternetProtocolVtbl g_mip_vtbl = {
    mip_qi, mip_ar, mip_rel, mip_start, mip_cont, mip_abort, mip_term, mip_susp, mip_resm,
    mip_read, mip_seek, mip_lock, mip_unlock
};
static MockInnerProto g_mip = { &g_mip_vtbl, 1, 0 };

typedef struct { IClassFactoryVtbl *lpVtbl; LONG ref; } ProtoCf;
static HRESULT WINAPI pcf_qi(IClassFactory *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&((ProtoCf *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pcf_ar(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((ProtoCf *)s)->ref); }
static ULONG WINAPI pcf_rel(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((ProtoCf *)s)->ref); }
static HRESULT WINAPI pcf_create(IClassFactory *s, IUnknown *outer, REFIID iid, void **o)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return mip_qi((IInternetProtocol *)&g_mip, iid, o);
}
static HRESULT WINAPI pcf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static IClassFactoryVtbl g_pcf_vtbl = { pcf_qi, pcf_ar, pcf_rel, pcf_create, pcf_lock };

typedef struct {
    IInternetProtocolSinkVtbl *lpVtbl;
    LONG ref;
    int switch_called;
    int pd_guest;
    int pdata_guest;
    int payload_ok;
    PROTOCOLDATA *saved_pd;
} OuterSink;

static HRESULT WINAPI os_qi(IInternetProtocolSink *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IInternetProtocolSink)) {
        InterlockedIncrement(&((OuterSink *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI os_ar(IInternetProtocolSink *s) { return (ULONG)InterlockedIncrement(&((OuterSink *)s)->ref); }
static ULONG WINAPI os_rel(IInternetProtocolSink *s) { return (ULONG)InterlockedDecrement(&((OuterSink *)s)->ref); }
static HRESULT WINAPI os_switch(IInternetProtocolSink *s, PROTOCOLDATA *pd)
{
    OuterSink *os = (OuterSink *)s;
    os->switch_called++;
    os->saved_pd = pd;
    os->pd_guest = is_guest_heap_block(pd);
    if (pd && pd->pData && pd->cbData == 31) {
        os->pdata_guest = ((const BYTE *)pd->pData == (const BYTE *)(pd + 1) && is_guest_heap_block(pd)) || is_guest_heap_block(pd->pData);
        os->payload_ok = (memcmp(pd->pData, "P133_SWITCH_PAYLOAD_DATA_1440!", 31) == 0);
    }
    return S_OK;
}
static HRESULT WINAPI os_prog(IInternetProtocolSink *s, ULONG c, LPCWSTR t) { (void)s; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI os_data(IInternetProtocolSink *s, DWORD f, ULONG p, ULONG m) { (void)s; (void)f; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI os_res(IInternetProtocolSink *s, HRESULT hr, DWORD e, LPCWSTR t) { (void)s; (void)hr; (void)e; (void)t; return S_OK; }
static IInternetProtocolSinkVtbl g_os_vtbl = { os_qi, os_ar, os_rel, os_switch, os_prog, os_data, os_res };

typedef struct { IInternetBindInfoVtbl *lpVtbl; LONG ref; } MinBindInfo;
static HRESULT WINAPI mbi_qi(IInternetBindInfo *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IInternetBindInfo)) {
        InterlockedIncrement(&((MinBindInfo *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbi_ar(IInternetBindInfo *s) { return (ULONG)InterlockedIncrement(&((MinBindInfo *)s)->ref); }
static ULONG WINAPI mbi_rel(IInternetBindInfo *s) { return (ULONG)InterlockedDecrement(&((MinBindInfo *)s)->ref); }
static HRESULT WINAPI mbi_gbi(IInternetBindInfo *s, DWORD *f, BINDINFO *bi) { (void)s; if (f) *f = 0; (void)bi; return S_OK; }
static HRESULT WINAPI mbi_gbs(IInternetBindInfo *s, ULONG t, LPOLESTR *a, ULONG e, ULONG *f) { (void)s; (void)t; (void)a; (void)e; if (f) *f = 0; return S_OK; }
static IInternetBindInfoVtbl g_mbi_vtbl = { mbi_qi, mbi_ar, mbi_rel, mbi_gbi, mbi_gbs };

/* Guest IBindStatusCallback for BscMarshalProxy test */
typedef struct {
    IBindStatusCallbackVtbl *lpVtbl;
    LONG ref;
    int check_qi;
    int qi_bsc_guest_hits;
    int qi_bscex_guest_hits;
    int gbi_called;
    int gbi_bi_guest;
    IUnknown *proxy_unk;
    ULONG rc_in_gbi;
    int oda_called;
    int oda_stg_guest;
} GuestBsc;

static HRESULT WINAPI gbsc_qi(IBindStatusCallback *s, REFIID iid, void **o)
{
    GuestBsc *b = (GuestBsc *)s;
    if (b->check_qi) {
        if (IsEqualIID(iid, &IID_IBindStatusCallback) && is_guest_heap_block(iid) && is_guest_mem_ptr(o))
            b->qi_bsc_guest_hits++;
        if (IsEqualIID(iid, &kIID_IBindStatusCallbackEx_t) && is_guest_heap_block(iid) && is_guest_mem_ptr(o))
            b->qi_bscex_guest_hits++;
    }
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IBindStatusCallback)) {
        InterlockedIncrement(&b->ref); *o = s; return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gbsc_ar(IBindStatusCallback *s) { return (ULONG)InterlockedIncrement(&((GuestBsc *)s)->ref); }
static ULONG WINAPI gbsc_rel(IBindStatusCallback *s) { return (ULONG)InterlockedDecrement(&((GuestBsc *)s)->ref); }
static HRESULT WINAPI gbsc_start(IBindStatusCallback *s, DWORD r, IBinding *b) { (void)s; (void)r; (void)b; return S_OK; }
static HRESULT WINAPI gbsc_prio(IBindStatusCallback *s, LONG *p) { (void)s; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI gbsc_low(IBindStatusCallback *s, DWORD r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI gbsc_prog(IBindStatusCallback *s, ULONG p, ULONG m, ULONG sc, LPCWSTR t) { (void)s; (void)p; (void)m; (void)sc; (void)t; return S_OK; }
static HRESULT WINAPI gbsc_stop(IBindStatusCallback *s, HRESULT hr, LPCWSTR e) { (void)s; (void)hr; (void)e; return S_OK; }
static HRESULT WINAPI gbsc_gbi(IBindStatusCallback *s, DWORD *f, BINDINFO *bi)
{
    GuestBsc *b = (GuestBsc *)s;
    b->gbi_called++;
    b->gbi_bi_guest = is_guest_heap_block(bi);
    if (b->proxy_unk) b->rc_in_gbi = probe_com_refcount(b->proxy_unk);
    if (f) *f = 0;
    if (bi && bi->cbSize >= sizeof(BINDINFO)) bi->dwBindVerb = BINDVERB_GET;
    return S_OK;
}
static HRESULT WINAPI gbsc_data(IBindStatusCallback *s, DWORD f, DWORD sz, FORMATETC *fe, STGMEDIUM *sm)
{
    GuestBsc *b = (GuestBsc *)s;
    (void)f; (void)sz; (void)fe;
    b->oda_called++;
    b->oda_stg_guest = is_guest_heap_block(sm);
    return S_OK;
}
static HRESULT WINAPI gbsc_obj(IBindStatusCallback *s, REFIID r, IUnknown *p) { (void)s; (void)r; (void)p; return S_OK; }
static IBindStatusCallbackVtbl g_gbsc_vtbl = {
    gbsc_qi, gbsc_ar, gbsc_rel, gbsc_start, gbsc_prio, gbsc_low, gbsc_prog, gbsc_stop, gbsc_gbi, gbsc_data, gbsc_obj
};

struct bsc_mta_arg { IStream *stm; GuestBsc *bsc; HRESULT hr_unm; HRESULT hr_gbi; HRESULT hr_oda; };
static DWORD WINAPI bsc_mta_thread(void *p)
{
    struct bsc_mta_arg *a = (struct bsc_mta_arg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IBindStatusCallback *px = NULL;
    a->hr_unm = CoGetInterfaceAndReleaseStream(a->stm, &IID_IBindStatusCallback, (void **)&px);
    if (SUCCEEDED(a->hr_unm) && px) {
        a->bsc->proxy_unk = (IUnknown *)px;
        DWORD bindf = 0;
        BINDINFO bi;
        memset(&bi, 0, sizeof bi);
        bi.cbSize = sizeof bi;
        a->hr_gbi = IBindStatusCallback_GetBindInfo(px, &bindf, &bi);
        a->bsc->proxy_unk = NULL;
        FORMATETC fe;
        STGMEDIUM sm;
        memset(&fe, 0, sizeof fe);
        memset(&sm, 0, sizeof sm);
        a->hr_oda = IBindStatusCallback_OnDataAvailable(px, 0, 0, &fe, &sm);
        IBindStatusCallback_Release(px);
    }
    CoUninitialize();
    return 0;
}

static HMODULE get_urlmon_mod(void)
{
    HMODULE m = GetModuleHandleW(L"urlmon.dll");
    if (!m) m = LoadLibraryW(L"urlmon.dll");
    return m;
}

static void test_urlmon_sib_h17ib5(void)
{
    HMODULE um = get_urlmon_mod();
    typedef HRESULT (WINAPI *fn_cigs)(DWORD, IInternetSession **, DWORD);
    fn_cigs pCigs = um ? (fn_cigs)GetProcAddress(um, "CoInternetGetSession") : NULL;
    CHECK(pCigs != NULL, "GetProcAddress CoInternetGetSession");
    if (!pCigs) return;

    /* 1a: BindProtocolObj::handle_sink_switch guest-heap PROTOCOLDATA + payload */
    IInternetSession *sess = NULL;
    HRESULT hr = pCigs(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession hr=0x%lx", (unsigned long)hr);
    if (sess) {
        ProtoCf cf = { &g_pcf_vtbl, 1 };
        hr = IInternetSession_RegisterNameSpace(sess, (IClassFactory *)&cf, &kCLSID_P133Proto, L"p133sw", 0, NULL, 0);
        CHECK(hr == S_OK, "RegisterNameSpace p133sw hr=0x%lx", (unsigned long)hr);
        IInternetProtocol *prot = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, L"p133sw://host/item", NULL, NULL, &prot, 0);
        CHECK(hr == S_OK && prot != NULL, "CreateBinding p133sw hr=0x%lx", (unsigned long)hr);
        if (prot) {
            OuterSink os = { &g_os_vtbl, 1, 0, 0, 0, 0, NULL };
            MinBindInfo bi = { &g_mbi_vtbl, 1 };
            g_mip.continued = 0;
            hr = IInternetProtocol_Start(prot, L"p133sw://host/item", (IInternetProtocolSink *)&os, (IInternetBindInfo *)&bi, 0, 0);
            CHECK(hr == S_OK && os.switch_called == 1, "Switch called=%d hr=0x%lx", os.switch_called, (unsigned long)hr);
            CHECK(os.pd_guest == 1, "SIB-H17IB-5 Switch PROTOCOLDATA must be guest memory (got %p)", (void *)os.saved_pd);
            CHECK(os.pdata_guest == 1 && os.payload_ok == 1, "SIB-H17IB-5 Switch pData must be guest memory & match");
            if (os.saved_pd) {
                hr = IInternetProtocol_Continue(prot, os.saved_pd);
                CHECK(hr == S_OK && g_mip.continued == 1, "Continue after Switch hr=0x%lx cont=%d", (unsigned long)hr, g_mip.continued);
            }
            IInternetProtocol_Terminate(prot, 0);
            IInternetProtocol_Release(prot);
        }
        IInternetSession_UnregisterNameSpace(sess, (IClassFactory *)&cf, L"p133sw");
        IInternetSession_Release(sess);
    }

    /* 1b: BscMarshalProxy::call_get_bind_info + wrap + OnDataAvailable guest staging */
    GuestBsc bsc = { &g_gbsc_vtbl, 1, 0, 0, 0, 0, 0, NULL, 0, 0, 0 };
    IStream *stm = NULL;
    hr = CoMarshalInterThreadInterfaceInStream(&IID_IBindStatusCallback, (IUnknown *)&bsc, &stm);
    CHECK(hr == S_OK && stm != NULL, "CoMarshalInterThreadInterfaceInStream BSC hr=0x%lx", (unsigned long)hr);
    if (stm) {
        bsc.check_qi = 1;
        struct bsc_mta_arg arg = { stm, &bsc, E_FAIL, E_FAIL, E_FAIL };
        HANDLE th = CreateThread(NULL, 0, bsc_mta_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread MTA BSC");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(arg.hr_unm == S_OK && arg.hr_gbi == S_OK && arg.hr_oda == S_OK,
              "BscMarshalProxy calls unm=0x%lx gbi=0x%lx oda=0x%lx",
              (unsigned long)arg.hr_unm, (unsigned long)arg.hr_gbi, (unsigned long)arg.hr_oda);
        CHECK(bsc.qi_bsc_guest_hits >= 1 && bsc.qi_bscex_guest_hits >= 1,
              "BscMarshalProxy QI riid/ppv must be guest heap (bsc=%d bscex=%d)",
              bsc.qi_bsc_guest_hits, bsc.qi_bscex_guest_hits);
        CHECK(bsc.gbi_called == 1 && bsc.gbi_bi_guest == 1, "SIB-H17IB-5 BscMarshalProxy stub_bi must be guest heap");
        CHECK(bsc.rc_in_gbi >= 2, "R1-2 BscMarshalProxy::call_get_bind_info missing SelfPin (rc=%lu)", (unsigned long)bsc.rc_in_gbi);
        CHECK(bsc.oda_called == 1 && bsc.oda_stg_guest == 1, "BscMarshalProxy OnDataAvailable STGMEDIUM must be guest heap");
    }
}

/* =========================================================================
 * 2. H17H-2 & H17H-13 (urlmon.cpp): SecMgr SelfPin, UrlMoniker, RegMediaTypeClass
 * ========================================================================= */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG ref;
    IUnknown *secmgr;
    ULONG observed_rc;
} MockSecSite;

static HRESULT WINAPI mss_qi(IUnknown *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((MockSecSite *)s)->ref); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mss_ar(IUnknown *s)
{
    MockSecSite *m = (MockSecSite *)s;
    if (m->secmgr && m->observed_rc == 0) m->observed_rc = probe_com_refcount(m->secmgr);
    return (ULONG)InterlockedIncrement(&m->ref);
}
static ULONG WINAPI mss_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockSecSite *)s)->ref); }
static IUnknownVtbl g_mss_vtbl = { mss_qi, mss_ar, mss_rel };

/* Mock IUriContainer for UrlMoniker::IsEqual SEH & guest-ptr test */
typedef struct {
    void **vtbl;
    LONG ref;
    IUri *uri;
    int raise_in_getiuri;
    int getiuri_out_guest;
} MockUriCont;

static HRESULT WINAPI muc_qi(void *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IUriContainer_t)) {
        InterlockedIncrement(&((MockUriCont *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI muc_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockUriCont *)s)->ref); }
static ULONG WINAPI muc_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockUriCont *)s)->ref); }
static HRESULT WINAPI muc_getiuri(void *s, IUri **out)
{
    MockUriCont *m = (MockUriCont *)s;
    m->getiuri_out_guest = is_guest_mem_ptr(out);
    if (m->raise_in_getiuri) RaiseException(TEST_EXC, 0, 0, NULL);
    if (m->uri) { IUri_AddRef(m->uri); *out = m->uri; return S_OK; }
    *out = NULL; return E_FAIL;
}
static void *g_muc_vtbl[] = { (void *)muc_qi, (void *)muc_ar, (void *)muc_rel, (void *)muc_getiuri };

/* Mock IMoniker for UrlMoniker::{CommonPrefixWith, IsEqual, ComposeWith} */
typedef struct {
    IMonikerVtbl *lpVtbl;
    LONG ref;
    IUnknown *target_mk;
    MockUriCont *uc;
    const WCHAR *disp_name;
    void *protect_page;
    ULONG rc_in_issys;
    int sys_ptr_guest;
    int qi_guest;
    int disp_ptr_guest;
} MockUrlMk;

static HRESULT WINAPI mum_qi(IMoniker *s, REFIID iid, void **o)
{
    MockUrlMk *m = (MockUrlMk *)s;
    if (IsEqualIID(iid, &kIID_IUriContainer_t)) {
        m->qi_guest = is_guest_mem_ptr(iid) && is_guest_mem_ptr(o);
        if (m->protect_page) {
            DWORD old = 0;
            VirtualProtect(m->protect_page, 4096, PAGE_READONLY, &old);
            m->protect_page = NULL;
        }
        if (m->uc) {
            InterlockedIncrement(&m->uc->ref);
            *o = m->uc;
            return S_OK;
        }
    }
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMoniker)) {
        InterlockedIncrement(&m->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mum_ar(IMoniker *s) { return (ULONG)InterlockedIncrement(&((MockUrlMk *)s)->ref); }
static ULONG WINAPI mum_rel(IMoniker *s) { return (ULONG)InterlockedDecrement(&((MockUrlMk *)s)->ref); }
static HRESULT WINAPI mum_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI mum_getdisp(IMoniker *s, IBindCtx *bc, IMoniker *l, LPOLESTR *out)
{
    MockUrlMk *m = (MockUrlMk *)s; (void)bc; (void)l;
    m->disp_ptr_guest = is_guest_mem_ptr(out);
    if (!m->disp_name) { *out = NULL; return E_FAIL; }
    size_t n = wcslen(m->disp_name) + 1;
    WCHAR *p = (WCHAR *)CoTaskMemAlloc(n * sizeof(WCHAR));
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, m->disp_name, n * sizeof(WCHAR));
    *out = p;
    return S_OK;
}
static HRESULT WINAPI mum_issys(IMoniker *s, DWORD *psys)
{
    MockUrlMk *m = (MockUrlMk *)s;
    if (m->target_mk) m->rc_in_issys = probe_com_refcount(m->target_mk);
    m->sys_ptr_guest = is_guest_mem_ptr(psys);
    if (psys) *psys = MKSYS_URLMONIKER;
    return S_OK;
}
static IMonikerVtbl g_mum_vtbl = {
    mum_qi, mum_ar, mum_rel,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, mum_getdisp, (void *)mum_stub, mum_issys
};

struct iseq_seh_arg { IMoniker *mk; IMoniker *other; };
static void run_iseq_seh(void *p)
{
    struct iseq_seh_arg *a = (struct iseq_seh_arg *)p;
    IMoniker_IsEqual(a->mk, a->other);
}

/* Mock IBindCtx + IMediaTypeClassBag for H17H-13 RegisterMediaTypeClass */
static const GUID kIID_MediaTypeClassBag = { 0x79EAC9F9, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x76 } };
typedef struct {
    void **vtbl;
    LONG ref;
    int qi_guest;
    int setclass_guest;
    int getclass_guest;
    int fail_qi_with_garbage;
} MockMtBag;

static HRESULT WINAPI mtb_qi(void *s, REFIID iid, void **o)
{
    MockMtBag *b = (MockMtBag *)s;
    b->qi_guest = is_guest_mem_ptr(iid) && is_guest_mem_ptr(o);
    if (b->fail_qi_with_garbage) {
        *o = (void *)(uintptr_t)0xdeadbeefu;
        return E_NOINTERFACE;
    }
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_MediaTypeClassBag)) {
        InterlockedIncrement(&b->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mtb_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockMtBag *)s)->ref); }
static ULONG WINAPI mtb_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockMtBag *)s)->ref); }
static HRESULT WINAPI mtb_setclass(void *s, const char *type, const GUID *clsid)
{
    MockMtBag *b = (MockMtBag *)s;
    b->setclass_guest = is_guest_mem_ptr(type) && is_guest_mem_ptr(clsid);
    return S_OK;
}
static HRESULT WINAPI mtb_getclass(void *s, const char *type, GUID *clsid)
{
    MockMtBag *b = (MockMtBag *)s;
    b->getclass_guest = is_guest_mem_ptr(type) && is_guest_mem_ptr(clsid);
    if (clsid) *clsid = kCLSID_P133Proto;
    return S_OK;
}
static void *g_mtb_vtbl[] = { (void *)mtb_qi, (void *)mtb_ar, (void *)mtb_rel, (void *)mtb_setclass, (void *)mtb_getclass };

typedef struct {
    IBindCtxVtbl *lpVtbl;
    LONG ref;
    MockMtBag *bag;
    int gop_guest;
} MockMtBc;

static HRESULT WINAPI mbc_qi(IBindCtx *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IBindCtx)) {
        InterlockedIncrement(&((MockMtBc *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbc_ar(IBindCtx *s) { return (ULONG)InterlockedIncrement(&((MockMtBc *)s)->ref); }
static ULONG WINAPI mbc_rel(IBindCtx *s) { return (ULONG)InterlockedDecrement(&((MockMtBc *)s)->ref); }
static HRESULT WINAPI mbc_gop(IBindCtx *s, LPOLESTR key, IUnknown **ppunk)
{
    MockMtBc *b = (MockMtBc *)s;
    b->gop_guest = is_guest_mem_ptr(key) && is_guest_mem_ptr(ppunk);
    InterlockedIncrement(&b->bag->ref);
    *ppunk = (IUnknown *)b->bag;
    return S_OK;
}
static IBindCtxVtbl g_mbc_vtbl = {
    mbc_qi, mbc_ar, mbc_rel,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, mbc_gop, (void *)mum_stub, (void *)mum_stub
};

static void test_urlmon_h17h2_h17h13(void)
{
    HMODULE um = get_urlmon_mod();
    typedef HRESULT (WINAPI *fn_cicsm)(IServiceProvider *, IInternetSecurityManager **, DWORD);
    typedef HRESULT (WINAPI *fn_cumex)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
    typedef HRESULT (WINAPI *fn_curi)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
    fn_cicsm pCicsm = um ? (fn_cicsm)GetProcAddress(um, "CoInternetCreateSecurityManager") : NULL;
    fn_cumex pCumex = um ? (fn_cumex)GetProcAddress(um, "CreateURLMonikerEx") : NULL;
    fn_curi  pCuri  = um ? (fn_curi)GetProcAddress(um, "CreateUri") : NULL;
    CHECK(pCicsm && pCumex && pCuri, "urlmon GetProcAddress");
    if (!pCicsm || !pCumex || !pCuri) return;

    /* 2a: SecurityManagerObj::SetSecuritySite SelfPin */
    IInternetSecurityManager *sm = NULL;
    HRESULT hr = pCicsm(NULL, &sm, 0);
    CHECK(hr == S_OK && sm != NULL, "CoInternetCreateSecurityManager hr=0x%lx", (unsigned long)hr);
    if (sm) {
        MockSecSite site = { &g_mss_vtbl, 1, (IUnknown *)sm, 0 };
        hr = IInternetSecurityManager_SetSecuritySite(sm, (IInternetSecurityMgrSite *)&site);
        CHECK(hr == S_OK, "SetSecuritySite hr=0x%lx", (unsigned long)hr);
        CHECK(site.observed_rc >= 2, "H17H-2 SetSecuritySite missing SelfPin (rc=%lu)", (unsigned long)site.observed_rc);
        IInternetSecurityManager_SetSecuritySite(sm, NULL);
        IInternetSecurityManager_Release(sm);
        CHECK(site.ref == 1, "SetSecuritySite site ref=%ld", (long)site.ref);
    }

    /* 2b: UrlMoniker::CommonPrefixWith / IsEqual / ComposeWith */
    IMoniker *mk = NULL;
    IUri *uri = NULL;
    hr = pCumex(NULL, L"http://example.com/a", &mk, URL_MK_UNIFORM);
    CHECK(hr == S_OK && mk != NULL, "CreateURLMonikerEx hr=0x%lx", (unsigned long)hr);
    hr = pCuri(L"http://example.com/a", Uri_CREATE_CANONICALIZE, 0, &uri);
    CHECK(hr == S_OK && uri != NULL, "CreateUri hr=0x%lx", (unsigned long)hr);
    if (mk && uri) {
        void *out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_page != NULL, "VirtualAlloc out_page");
        if (out_page) {
            MockUriCont uc = { g_muc_vtbl, 1, uri, 0, 0 };
            MockUrlMk other = { &g_mum_vtbl, 1, (IUnknown *)mk, &uc, NULL, out_page, 0, 0, 0, 0 };
            hr = IMoniker_CommonPrefixWith(mk, (IMoniker *)&other, (IMoniker **)out_page);
            CHECK(hr == E_POINTER, "H17H-2 CommonPrefixWith post-AppCall PAGE_READONLY expected E_POINTER got 0x%lx", (unsigned long)hr);
            CHECK(other.rc_in_issys >= 2, "H17H-2 CommonPrefixWith/IsEqual missing SelfPin (rc=%lu)", (unsigned long)other.rc_in_issys);
            CHECK(other.sys_ptr_guest == 1 && other.qi_guest == 1 && uc.getiuri_out_guest == 1,
                  "H17H-2 UrlMoniker::IsEqual guest ptrs sys=%d qi=%d getiuri=%d",
                  other.sys_ptr_guest, other.qi_guest, uc.getiuri_out_guest);
            CHECK(probe_com_refcount((IUnknown *)mk) == 1, "H17H-2 CommonPrefixWith leaked ref on mk (rc=%lu)", (unsigned long)probe_com_refcount((IUnknown *)mk));
            CHECK(uc.ref == 1, "H17H-2 IsEqual leaked uc ref=%ld", (long)uc.ref);
            VirtualFree(out_page, 0, MEM_RELEASE);
        }

        /* SEH unwind in IsEqual must release uc */
        {
            MockUriCont uc_seh = { g_muc_vtbl, 1, uri, 1, 0 };
            MockUrlMk other_seh = { &g_mum_vtbl, 1, (IUnknown *)mk, &uc_seh, NULL, NULL, 0, 0, 0, 0 };
            struct iseq_seh_arg sa = { mk, (IMoniker *)&other_seh };
            SehNote sn;
            int caught = seh_call(run_iseq_seh, &sa, &sn);
            CHECK(caught && sn.code == TEST_EXC, "H17H-2 IsEqual SEH caught");
            CHECK(uc_seh.ref == 1, "H17H-2 IsEqual SEH unwind leaked uc ref=%ld", (long)uc_seh.ref);
            CHECK(probe_com_refcount((IUnknown *)mk) == 1, "H17H-2 IsEqual SEH unwind leaked mk ref=%lu", (unsigned long)probe_com_refcount((IUnknown *)mk));
        }

        /* ComposeWith SelfPin + guest ptrs */
        {
            MockUrlMk right = { &g_mum_vtbl, 1, (IUnknown *)mk, NULL, L"sub/page", NULL, 0, 0, 0, 0 };
            IMoniker *comp = NULL;
            hr = IMoniker_ComposeWith(mk, (IMoniker *)&right, TRUE, &comp);
            CHECK(hr == S_OK && comp != NULL, "H17H-2 ComposeWith hr=0x%lx", (unsigned long)hr);
            CHECK(right.rc_in_issys >= 2, "H17H-2 ComposeWith missing SelfPin (rc=%lu)", (unsigned long)right.rc_in_issys);
            CHECK(right.sys_ptr_guest == 1 && right.disp_ptr_guest == 1,
                  "H17H-2 ComposeWith guest ptrs sys=%d disp=%d", right.sys_ptr_guest, right.disp_ptr_guest);
            if (comp) IMoniker_Release(comp);
        }
    }
    if (uri) IUri_Release(uri);
    if (mk) IMoniker_Release(mk);

    /* 2c: H17H-13 RegisterMediaTypeClass & R1-4 FindMediaTypeClass guest-heap staging + QI HR check */
    typedef HRESULT (WINAPI *fn_regmtc)(IBindCtx *, UINT, const char *const *, const GUID *, DWORD);
    typedef HRESULT (WINAPI *fn_findmtc)(IBindCtx *, const char *, GUID *, DWORD);
    fn_regmtc pRegMtc = um ? (fn_regmtc)GetProcAddress(um, "RegisterMediaTypeClass") : NULL;
    fn_findmtc pFindMtc = um ? (fn_findmtc)GetProcAddress(um, "FindMediaTypeClass") : NULL;
    CHECK(pRegMtc != NULL && pFindMtc != NULL, "GetProcAddress RegisterMediaTypeClass/FindMediaTypeClass");
    if (pRegMtc && pFindMtc) {
        MockMtBag bag = { g_mtb_vtbl, 1, 0, 0, 0, 0 };
        MockMtBc bc = { &g_mbc_vtbl, 1, &bag, 0 };
        const char *mtypes[1] = { "application/x-p133-test" };
        GUID clsid = kCLSID_P133Proto;
        hr = pRegMtc((IBindCtx *)&bc, 1, mtypes, &clsid, 0);
        CHECK(hr == S_OK, "H17H-13 RegisterMediaTypeClass hr=0x%lx", (unsigned long)hr);
        CHECK(bc.gop_guest == 1, "H17H-13 RegisterMediaTypeClass GetObjectParam key/ppunk must be guest memory");
        CHECK(bag.qi_guest == 1, "H17H-13 RegisterMediaTypeClass bag QI riid/ppv must be guest memory");
        CHECK(bag.setclass_guest == 1, "H17H-13 RegisterMediaTypeClass SetClass type/pclsid must be guest memory");
        CHECK(bag.ref == 1, "H17H-13 RegisterMediaTypeClass bag ref=%ld", (long)bag.ref);

        /* R1-4a: RegisterMediaTypeClass must check QI HRESULT (ignore garbage *ppv on E_NOINTERFACE) */
        bag.fail_qi_with_garbage = 1;
        hr = pRegMtc((IBindCtx *)&bc, 1, mtypes, &clsid, 0);
        CHECK(hr == E_NOTIMPL, "R1-4 RegisterMediaTypeClass failing QI with garbage ppv must not crash (hr=0x%lx)", (unsigned long)hr);
        CHECK(bag.ref == 1, "R1-4 RegisterMediaTypeClass failing QI bag ref=%ld", (long)bag.ref);

        /* R1-4b: FindMediaTypeClass guest-heap ppunk/riid/ppv/pclsid */
        bag.fail_qi_with_garbage = 0;
        bag.qi_guest = 0;
        bag.getclass_guest = 0;
        bc.gop_guest = 0;
        GUID found = { 0 };
        hr = pFindMtc((IBindCtx *)&bc, "application/x-p133-test", &found, 0);
        CHECK(hr == S_OK && IsEqualGUID(&found, &kCLSID_P133Proto), "R1-4 FindMediaTypeClass hr=0x%lx", (unsigned long)hr);
        CHECK(bc.gop_guest == 1 && bag.qi_guest == 1 && bag.getclass_guest == 1,
              "R1-4 FindMediaTypeClass guest ptrs gop=%d qi=%d gc=%d", bc.gop_guest, bag.qi_guest, bag.getclass_guest);
        CHECK(bag.ref == 1, "R1-4 FindMediaTypeClass bag ref=%ld", (long)bag.ref);
    }
}

/* =========================================================================
 * 3. H17H-1 (msctf.cpp): ContextImpl::GetEnd SelfPin + guest staging
 * ========================================================================= */
typedef struct {
    ITextStoreACPVtbl *lpVtbl;
    LONG ref;
    ITextStoreACPSink *sink;
    IUnknown *ctx_unk;
    ULONG rc_in_getend;
    int getend_guest;
    int instext_guest;
    int insemb_guest;
    int getsel_guest;
    int setsel_guest;
} P133Acp;

static HRESULT WINAPI pa_qi(ITextStoreACP *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITextStoreACP)) {
        InterlockedIncrement(&((P133Acp *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pa_ar(ITextStoreACP *s) { return (ULONG)InterlockedIncrement(&((P133Acp *)s)->ref); }
static ULONG WINAPI pa_rel(ITextStoreACP *s) { return (ULONG)InterlockedDecrement(&((P133Acp *)s)->ref); }
static HRESULT WINAPI pa_adv(ITextStoreACP *s, REFIID i, IUnknown *u, DWORD m)
{
    P133Acp *a = (P133Acp *)s; (void)i; (void)m;
    if (a->sink) IUnknown_Release((IUnknown *)a->sink);
    a->sink = (ITextStoreACPSink *)u;
    if (a->sink) IUnknown_AddRef((IUnknown *)a->sink);
    return S_OK;
}
static HRESULT WINAPI pa_unadv(ITextStoreACP *s, IUnknown *u)
{
    P133Acp *a = (P133Acp *)s; (void)u;
    if (a->sink) { IUnknown_Release((IUnknown *)a->sink); a->sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI pa_reqlock(ITextStoreACP *s, DWORD f, HRESULT *phr)
{
    P133Acp *a = (P133Acp *)s;
    *phr = a->sink ? a->sink->lpVtbl->OnLockGranted(a->sink, f) : S_OK;
    return S_OK;
}
static HRESULT WINAPI pa_getst(ITextStoreACP *s, TS_STATUS *st) { (void)s; memset(st, 0, sizeof *st); return S_OK; }
static HRESULT WINAPI pa_qins(ITextStoreACP *s, LONG a0, LONG a1, ULONG c, LONG *pa, LONG *pb) { (void)s; (void)c; *pa = a0; *pb = a1; return S_OK; }
static HRESULT WINAPI pa_getsel(ITextStoreACP *s, ULONG idx, ULONG cnt, TS_SELECTION_ACP *sel, ULONG *got)
{
    P133Acp *a = (P133Acp *)s; (void)idx;
    a->getsel_guest = is_guest_heap_block(got) && is_guest_mem_ptr(sel);
    if (cnt > 0 && sel) { memset(&sel[0], 0, sizeof sel[0]); sel[0].acpStart = 1; sel[0].acpEnd = 4; *got = 1; }
    else *got = 0;
    return S_OK;
}
static HRESULT WINAPI pa_setsel(ITextStoreACP *s, ULONG cnt, const TS_SELECTION_ACP *sel)
{
    P133Acp *a = (P133Acp *)s; (void)cnt;
    a->setsel_guest = is_guest_mem_ptr(sel) && ((uintptr_t)sel < (uintptr_t)&a - 0x10000 || (uintptr_t)sel > (uintptr_t)&a + 0x10000);
    return S_OK;
}
static HRESULT WINAPI pa_gettxt(ITextStoreACP *s, LONG a0, LONG a1, WCHAR *b, ULONG cb, ULONG *g, TS_RUNINFO *r, ULONG cr, ULONG *gr, LONG *nx)
{ (void)s; (void)a0; (void)a1; (void)b; (void)cb; (void)r; (void)cr; if (g) *g = 0; if (gr) *gr = 0; if (nx) *nx = a0; return S_OK; }
static HRESULT WINAPI pa_settxt(ITextStoreACP *s, DWORD f, LONG a0, LONG a1, const WCHAR *t, ULONG c, TS_TEXTCHANGE *tc)
{ (void)s; (void)f; (void)a0; (void)a1; (void)t; (void)c; if (tc) memset(tc, 0, sizeof *tc); return S_OK; }
static HRESULT WINAPI pa_getft(ITextStoreACP *s, LONG a0, LONG a1, IDataObject **o) { (void)s; (void)a0; (void)a1; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pa_getemb(ITextStoreACP *s, LONG p, REFGUID g, REFIID i, IUnknown **o) { (void)s; (void)p; (void)g; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pa_qie(ITextStoreACP *s, const GUID *g, const FORMATETC *f, BOOL *ok) { (void)s; (void)g; (void)f; *ok = TRUE; return S_OK; }
static HRESULT WINAPI pa_insemb(ITextStoreACP *s, DWORD f, LONG a0, LONG a1, IDataObject *d, TS_TEXTCHANGE *tc)
{ (void)s; (void)f; (void)a0; (void)a1; (void)d; if (tc) memset(tc, 0, sizeof *tc); return S_OK; }
static HRESULT WINAPI pa_instextsel(ITextStoreACP *s, DWORD f, const WCHAR *t, ULONG c, LONG *a0, LONG *a1, TS_TEXTCHANGE *tc)
{
    P133Acp *a = (P133Acp *)s; (void)f; (void)t; (void)c;
    a->instext_guest = is_guest_heap_block(a0) && is_guest_mem_ptr(a1) && is_guest_mem_ptr(tc);
    *a0 = 0; *a1 = 2; memset(tc, 0, sizeof *tc);
    return S_OK;
}
static HRESULT WINAPI pa_insembsel(ITextStoreACP *s, DWORD f, IDataObject *d, LONG *a0, LONG *a1, TS_TEXTCHANGE *tc)
{
    P133Acp *a = (P133Acp *)s; (void)f; (void)d;
    a->insemb_guest = is_guest_heap_block(a0) && is_guest_mem_ptr(a1) && is_guest_mem_ptr(tc);
    *a0 = 0; *a1 = 1; memset(tc, 0, sizeof *tc);
    return S_OK;
}
static HRESULT WINAPI pa_reqsa(ITextStoreACP *s, DWORD f, ULONG c, const TS_ATTRID *a) { (void)s; (void)f; (void)c; (void)a; return S_OK; }
static HRESULT WINAPI pa_reqab(ITextStoreACP *s, LONG p, ULONG c, const TS_ATTRID *a, DWORD f) { (void)s; (void)p; (void)c; (void)a; (void)f; return S_OK; }
static HRESULT WINAPI pa_reqaa(ITextStoreACP *s, LONG p, ULONG c, const TS_ATTRID *a, DWORD f) { (void)s; (void)p; (void)c; (void)a; (void)f; return S_OK; }
static HRESULT WINAPI pa_fnd(ITextStoreACP *s, LONG a0, LONG a1, ULONG c, const TS_ATTRID *a, DWORD f, LONG *o, BOOL *found, LONG *nx)
{ (void)s; (void)a0; (void)a1; (void)c; (void)a; (void)f; if (o) *o = a1; if (found) *found = FALSE; if (nx) *nx = a1; return S_OK; }
static HRESULT WINAPI pa_retva(ITextStoreACP *s, ULONG c, TS_ATTRVAL *v, ULONG *g) { (void)s; (void)c; (void)v; if (g) *g = 0; return S_OK; }
static HRESULT WINAPI pa_getend(ITextStoreACP *s, LONG *p)
{
    P133Acp *a = (P133Acp *)s;
    if (a->ctx_unk) a->rc_in_getend = probe_com_refcount(a->ctx_unk);
    a->getend_guest = is_guest_heap_block(p);
    *p = 7;
    return S_OK;
}
static HRESULT WINAPI pa_getav(ITextStoreACP *s, TsViewCookie *v) { (void)s; *v = 1; return S_OK; }
static HRESULT WINAPI pa_getacp(ITextStoreACP *s, TsViewCookie v, const POINT *p, DWORD f, LONG *a) { (void)s; (void)v; (void)p; (void)f; *a = 0; return S_OK; }
static HRESULT WINAPI pa_gtext(ITextStoreACP *s, TsViewCookie v, LONG a0, LONG a1, RECT *r, BOOL *c) { (void)s; (void)v; (void)a0; (void)a1; memset(r, 0, sizeof *r); *c = FALSE; return S_OK; }
static HRESULT WINAPI pa_gsext(ITextStoreACP *s, TsViewCookie v, RECT *r) { (void)s; (void)v; memset(r, 0, sizeof *r); return S_OK; }
static HRESULT WINAPI pa_gwnd(ITextStoreACP *s, TsViewCookie v, HWND *h) { (void)s; (void)v; *h = NULL; return S_OK; }

static ITextStoreACPVtbl g_pa_vtbl = {
    pa_qi, pa_ar, pa_rel, pa_adv, pa_unadv, pa_reqlock, pa_getst, pa_qins,
    pa_getsel, pa_setsel, pa_gettxt, pa_settxt, pa_getft, pa_getemb, pa_qie, pa_insemb,
    pa_instextsel, pa_insembsel, pa_reqsa, pa_reqab, pa_reqaa, pa_fnd, pa_retva, pa_getend,
    pa_getav, pa_getacp, pa_gtext, pa_gsext, pa_gwnd
};

/* Mock ITfRangeACP for SetSelection QI + GetExtent guest-ptr checks */
typedef struct {
    void **vtbl;
    LONG ref;
    int qi_guest;
    int ext_guest;
    int corrupt_iid;
} P133RangeAcp;

static HRESULT WINAPI pra_qi(void *s, REFIID iid, void **o)
{
    P133RangeAcp *r = (P133RangeAcp *)s;
    r->qi_guest = is_guest_mem_ptr(iid) && is_guest_mem_ptr(o);
    int match = IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfRange) || IsEqualIID(iid, &IID_ITfRangeACP);
    if (r->corrupt_iid && iid) memset((void *)iid, 0, sizeof(GUID));
    if (match) {
        InterlockedIncrement(&r->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pra_ar(void *s) { return (ULONG)InterlockedIncrement(&((P133RangeAcp *)s)->ref); }
static ULONG WINAPI pra_rel(void *s) { return (ULONG)InterlockedDecrement(&((P133RangeAcp *)s)->ref); }
static HRESULT WINAPI pra_getext(void *s, LONG *anc, LONG *cch)
{
    P133RangeAcp *r = (P133RangeAcp *)s;
    r->ext_guest = is_guest_mem_ptr(anc) && is_guest_mem_ptr(cch);
    *anc = 2; *cch = 3;
    return S_OK;
}
static void *g_pra_vtbl[28] = {
    (void *)pra_qi, (void *)pra_ar, (void *)pra_rel,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)pra_getext, (void *)mum_stub, (void *)mum_stub
};

typedef struct {
    ITfEditSessionVtbl *lpVtbl;
    LONG ref;
    ITfContext *ctx;
    P133Acp *acp;
} P133EditSess;

static HRESULT WINAPI pes_qi(ITfEditSession *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITfEditSession)) {
        InterlockedIncrement(&((P133EditSess *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pes_ar(ITfEditSession *s) { return (ULONG)InterlockedIncrement(&((P133EditSess *)s)->ref); }
static ULONG WINAPI pes_rel(ITfEditSession *s) { return (ULONG)InterlockedDecrement(&((P133EditSess *)s)->ref); }
static HRESULT WINAPI pes_do(ITfEditSession *s, TfEditCookie ec)
{
    P133EditSess *e = (P133EditSess *)s;
    ULONG base_rc = probe_com_refcount((IUnknown *)e->ctx);
    e->acp->ctx_unk = (IUnknown *)e->ctx;

    /* GetEnd */
    ITfRange *r_end = NULL;
    HRESULT hr = ITfContext_GetEnd(e->ctx, ec, &r_end);
    CHECK(hr == S_OK && r_end != NULL, "H17H-1 GetEnd hr=0x%lx", (unsigned long)hr);
    CHECK(e->acp->rc_in_getend > base_rc, "H17H-1 ContextImpl::GetEnd missing SelfPin (base=%lu in=%lu)",
          (unsigned long)base_rc, (unsigned long)e->acp->rc_in_getend);
    CHECK(e->acp->getend_guest == 1, "H17H-1 GetEndACP pacpEnd must be guest memory");
    if (r_end) ITfRange_Release(r_end);

    /* InsertTextAtSelection + InsertEmbeddedAtSelection */
    ITfInsertAtSelection *ias = NULL;
    hr = ITfContext_QueryInterface(e->ctx, &IID_ITfInsertAtSelection, (void **)&ias);
    CHECK(hr == S_OK && ias != NULL, "QI ITfInsertAtSelection hr=0x%lx", (unsigned long)hr);
    if (ias) {
        ITfRange *r_ins = NULL;
        hr = ITfInsertAtSelection_InsertTextAtSelection(ias, ec, 0, L"hi", 2, &r_ins);
        CHECK(hr == S_OK && r_ins != NULL, "InsertTextAtSelection hr=0x%lx", (unsigned long)hr);
        CHECK(e->acp->instext_guest == 1, "H17H-1 InsertTextAtSelection args must be guest memory");
        if (r_ins) ITfRange_Release(r_ins);

        MockSecSite dummy_dobj = { &g_mss_vtbl, 1, NULL, 0 };
        ITfRange *r_emb = NULL;
        hr = ITfInsertAtSelection_InsertEmbeddedAtSelection(ias, ec, 0, (IDataObject *)&dummy_dobj, &r_emb);
        CHECK(hr == S_OK && r_emb != NULL, "InsertEmbeddedAtSelection hr=0x%lx", (unsigned long)hr);
        CHECK(e->acp->insemb_guest == 1, "H17H-1 InsertEmbeddedAtSelection args must be guest memory");
        if (r_emb) ITfRange_Release(r_emb);
        ITfInsertAtSelection_Release(ias);
    }

    /* GetSelection */
    TF_SELECTION sel;
    ULONG fetched = 0;
    memset(&sel, 0, sizeof sel);
    hr = ITfContext_GetSelection(e->ctx, ec, TF_DEFAULT_SELECTION, 1, &sel, &fetched);
    CHECK(hr == S_OK && fetched == 1 && sel.range != NULL, "GetSelection hr=0x%lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
    CHECK(e->acp->getsel_guest == 1, "H17H-1 GetSelection tmp/fetched must be guest memory");
    if (sel.range) ITfRange_Release(sel.range);

    /* SetSelection (2 entries: entry 0 mutates *iid to test R1-5 loop re-init of hdr->iid) */
    P133RangeAcp ra0 = { g_pra_vtbl, 1, 0, 0, 1 };
    P133RangeAcp ra1 = { g_pra_vtbl, 1, 0, 0, 0 };
    TF_SELECTION sset[2];
    memset(sset, 0, sizeof sset);
    sset[0].range = (ITfRange *)&ra0;
    sset[1].range = (ITfRange *)&ra1;
    hr = ITfContext_SetSelection(e->ctx, ec, 2, sset);
    CHECK(hr == S_OK, "SetSelection hr=0x%lx", (unsigned long)hr);
    CHECK(ra0.qi_guest == 1 && ra1.qi_guest == 1, "H17H-1 SetSelection range QI riid/ppv must be guest memory");
    CHECK(ra0.ext_guest == 1 && ra1.ext_guest == 1, "H17H-1/R1-5 SetSelection range GetExtent args & loop IID re-init (ext0=%d ext1=%d)", ra0.ext_guest, ra1.ext_guest);
    CHECK(e->acp->setsel_guest == 1, "H17H-1 SetSelection pSelection must be guest memory");
    CHECK(ra0.ref == 1 && ra1.ref == 1, "H17H-1 SetSelection range ref=%ld/%ld", (long)ra0.ref, (long)ra1.ref);
    return S_OK;
}
static ITfEditSessionVtbl g_pes_vtbl = { pes_qi, pes_ar, pes_rel, pes_do };

static void test_msctf_h17h1(void)
{
    ITfThreadMgr *tm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr, (void **)&tm);
    CHECK(hr == S_OK && tm != NULL, "CoCreateInstance TF_ThreadMgr hr=0x%lx", (unsigned long)hr);
    if (!tm) return;
    TfClientId cid = 0;
    hr = ITfThreadMgr_Activate(tm, &cid);
    CHECK(hr == S_OK, "TF_ThreadMgr Activate hr=0x%lx", (unsigned long)hr);
    ITfDocumentMgr *dm = NULL;
    hr = ITfThreadMgr_CreateDocumentMgr(tm, &dm);
    CHECK(hr == S_OK && dm != NULL, "CreateDocumentMgr hr=0x%lx", (unsigned long)hr);
    if (dm) {
        P133Acp acp;
        memset(&acp, 0, sizeof acp);
        acp.lpVtbl = &g_pa_vtbl;
        acp.ref = 1;
        ITfContext *ctx = NULL;
        TfEditCookie ec_out = 0;
        hr = ITfDocumentMgr_CreateContext(dm, cid, 0, (IUnknown *)&acp, &ctx, &ec_out);
        CHECK(hr == S_OK && ctx != NULL, "CreateContext hr=0x%lx", (unsigned long)hr);
        if (ctx) {
            hr = ITfDocumentMgr_Push(dm, ctx);
            CHECK(hr == S_OK, "Push context hr=0x%lx", (unsigned long)hr);
            P133EditSess es = { &g_pes_vtbl, 1, ctx, &acp };
            HRESULT sess_hr = E_FAIL;
            hr = ITfContext_RequestEditSession(ctx, cid, (ITfEditSession *)&es, TF_ES_SYNC | TF_ES_READWRITE, &sess_hr);
            CHECK(hr == S_OK && sess_hr == S_OK, "RequestEditSession hr=0x%lx sess=0x%lx", (unsigned long)hr, (unsigned long)sess_hr);
            ITfDocumentMgr_Pop(dm, TF_POPF_ALL);
            ITfContext_Release(ctx);
        }
        ITfDocumentMgr_Release(dm);
    }
    ITfThreadMgr_Deactivate(tm);
    ITfThreadMgr_Release(tm);
}

/* =========================================================================
 * 4. H17H-5 (mshtml_activex.cpp): AxInPlaceSite::GetWindowContext + OnPosRectChange
 * ========================================================================= */
static const GUID kCLSID_HTMLDocument_t = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_P133AxCtrl     = { 0x13301440, 0x4158, 0x4354, { 0x81,0x22,0x33,0x44,0x55,0x66,0x14,0x40 } };

static IOleClientSite *g_p133_ax_site = NULL;

typedef struct { IOleObjectVtbl *lpVtbl; LONG ref; } P133AxObj;
static HRESULT WINAPI axo_qi(IOleObject *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IOleObject)) {
        InterlockedIncrement(&((P133AxObj *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI axo_ar(IOleObject *s) { return (ULONG)InterlockedIncrement(&((P133AxObj *)s)->ref); }
static ULONG WINAPI axo_rel(IOleObject *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&((P133AxObj *)s)->ref);
    if (r == 0) free(s);
    return r;
}
static HRESULT WINAPI axo_scs(IOleObject *s, IOleClientSite *cs)
{
    (void)s;
    if (g_p133_ax_site) { IOleClientSite_Release(g_p133_ax_site); g_p133_ax_site = NULL; }
    if (cs) { IOleClientSite_AddRef(cs); g_p133_ax_site = cs; }
    return S_OK;
}
static HRESULT WINAPI axo_gms(IOleObject *s, DWORD a, DWORD *b) { (void)s; (void)a; if (b) *b = 0; return S_OK; }
static IOleObjectVtbl g_axo_vtbl = {
    axo_qi, axo_ar, axo_rel, axo_scs,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, axo_gms, (void *)mum_stub
};

typedef struct { IClassFactoryVtbl *lpVtbl; LONG ref; } P133AxCf;
static HRESULT WINAPI axcf_qi(IClassFactory *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&((P133AxCf *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI axcf_ar(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((P133AxCf *)s)->ref); }
static ULONG WINAPI axcf_rel(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((P133AxCf *)s)->ref); }
static HRESULT WINAPI axcf_create(IClassFactory *s, IUnknown *outer, REFIID iid, void **o)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    P133AxObj *m = (P133AxObj *)calloc(1, sizeof *m);
    if (!m) return E_OUTOFMEMORY;
    m->lpVtbl = &g_axo_vtbl;
    m->ref = 1;
    HRESULT hr = axo_qi((IOleObject *)m, iid, o);
    axo_rel((IOleObject *)m);
    return hr;
}
static HRESULT WINAPI axcf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static IClassFactoryVtbl g_axcf_vtbl = { axcf_qi, axcf_ar, axcf_rel, axcf_create, axcf_lock };

/* Document-level IOleClientSite + IOleInPlaceSite (IOleWindow::GetWindow) */
typedef struct {
    IOleClientSiteVtbl *cs_vtbl;
    IOleInPlaceSiteVtbl *ips_vtbl;
    LONG ref;
    IUnknown *ax_ips;
    void *protect_fi;
    ULONG rc_in_getwnd;
    int qi_ips_guest;
    int hwnd_ptr_guest;
    int getwnd_called;
} DocHostSite;

static DocHostSite *doc_from_ips(IOleInPlaceSite *p)
{
    return (DocHostSite *)((char *)p - offsetof(DocHostSite, ips_vtbl));
}
static HRESULT WINAPI dh_qi(void *self, REFIID iid, void **o)
{
    DocHostSite *d = (DocHostSite *)self;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IOleClientSite)) {
        InterlockedIncrement(&d->ref); *o = &d->cs_vtbl; return S_OK;
    }
    if (IsEqualIID(iid, &IID_IOleInPlaceSite) || IsEqualIID(iid, &IID_IOleWindow)) {
        if (d->ax_ips) d->qi_ips_guest = is_guest_heap_block(iid) && is_guest_mem_ptr(o);
        InterlockedIncrement(&d->ref); *o = &d->ips_vtbl; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dh_ar(void *self) { return (ULONG)InterlockedIncrement(&((DocHostSite *)self)->ref); }
static ULONG WINAPI dh_rel(void *self) { return (ULONG)InterlockedDecrement(&((DocHostSite *)self)->ref); }
static HRESULT WINAPI dh_cs_qi(IOleClientSite *s, REFIID iid, void **o) { return dh_qi(s, iid, o); }
static ULONG WINAPI dh_cs_ar(IOleClientSite *s) { return dh_ar(s); }
static ULONG WINAPI dh_cs_rel(IOleClientSite *s) { return dh_rel(s); }
static IOleClientSiteVtbl g_dh_cs_vtbl = {
    dh_cs_qi, dh_cs_ar, dh_cs_rel,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub
};
static HRESULT WINAPI dh_ips_qi(IOleInPlaceSite *s, REFIID iid, void **o) { return dh_qi(doc_from_ips(s), iid, o); }
static ULONG WINAPI dh_ips_ar(IOleInPlaceSite *s) { return dh_ar(doc_from_ips(s)); }
static ULONG WINAPI dh_ips_rel(IOleInPlaceSite *s) { return dh_rel(doc_from_ips(s)); }
static HRESULT WINAPI dh_ips_getwnd(IOleInPlaceSite *s, HWND *phwnd)
{
    DocHostSite *d = doc_from_ips(s);
    d->getwnd_called++;
    d->hwnd_ptr_guest = is_guest_mem_ptr(phwnd) && ((uintptr_t)phwnd < (uintptr_t)&d - 0x10000 || (uintptr_t)phwnd > (uintptr_t)&d + 0x10000);
    if (d->ax_ips) d->rc_in_getwnd = probe_com_refcount(d->ax_ips);
    if (d->protect_fi) {
        DWORD old = 0;
        VirtualProtect(d->protect_fi, 4096, PAGE_READONLY, &old);
        d->protect_fi = NULL;
    }
    *phwnd = (HWND)(uintptr_t)0x12340;
    return S_OK;
}
static HRESULT WINAPI dh_ips_csh(IOleInPlaceSite *s, BOOL f) { (void)s; (void)f; return S_OK; }
static IOleInPlaceSiteVtbl g_dh_ips_vtbl = {
    dh_ips_qi, dh_ips_ar, dh_ips_rel, dh_ips_getwnd, dh_ips_csh,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub
};

static void test_mshtml_activex_h17h5(void)
{
    P133AxCf cf = { &g_axcf_vtbl, 1 };
    DWORD ck = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_P133AxCtrl, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck);
    CHECK(hr == S_OK, "CoRegisterClassObject P133AxCtrl hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%lx", (unsigned long)hr);
    if (doc) {
        DocHostSite host = { &g_dh_cs_vtbl, &g_dh_ips_vtbl, 1, NULL, NULL, 0, 0, 0, 0 };
        IOleObject *doc_ole = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IOleObject, (void **)&doc_ole)) && doc_ole) {
            IOleObject_SetClientSite(doc_ole, (IOleClientSite *)&host.cs_vtbl);
        }
        IPersistStreamInit *psi = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
            const char *html = "<html><body><object id='ax' classid='clsid:13301440-4158-4354-8122-334455661440'></object></body></html>";
            size_t len = strlen(html);
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
            if (hg) {
                void *p = GlobalLock(hg);
                if (p) { memcpy(p, html, len); GlobalUnlock(hg); }
                IStream *stm = NULL;
                if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                    IPersistStreamInit_Load(psi, stm);
                    IStream_Release(stm);
                } else GlobalFree(hg);
            }
            IPersistStreamInit_Release(psi);
        }
        CHECK(g_p133_ax_site != NULL, "H17H-5 captured AxPluginSite");
        if (g_p133_ax_site) {
            IOleInPlaceSite *ips = NULL;
            hr = IOleClientSite_QueryInterface(g_p133_ax_site, &IID_IOleInPlaceSite, (void **)&ips);
            CHECK(hr == S_OK && ips != NULL, "H17H-5 QI IOleInPlaceSite hr=0x%lx", (unsigned long)hr);
            if (ips) {
                void *fi_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(fi_page != NULL, "VirtualAlloc fi_page");
                if (fi_page) {
                    ULONG base_rc = probe_com_refcount((IUnknown *)ips);
                    host.ax_ips = (IUnknown *)ips;
                    host.protect_fi = fi_page;
                    IOleInPlaceFrame *frame = (IOleInPlaceFrame *)(uintptr_t)0xdead;
                    IOleInPlaceUIWindow *docw = (IOleInPlaceUIWindow *)(uintptr_t)0xbeef;
                    RECT rc_pos = { 0 }, rc_clip = { 0 };
                    hr = IOleInPlaceSite_GetWindowContext(ips, &frame, &docw, &rc_pos, &rc_clip, (OLEINPLACEFRAMEINFO *)fi_page);
                    CHECK(host.getwnd_called == 1, "H17H-5 doc GetWindow called=%d", host.getwnd_called);
                    CHECK(host.qi_ips_guest == 1, "R1-1 GetWindowContext host_get_client_site QI riid/ppv must be guest heap");
                    CHECK(host.rc_in_getwnd > base_rc, "H17H-5 GetWindowContext missing SelfPin (base=%lu in=%lu)",
                          (unsigned long)base_rc, (unsigned long)host.rc_in_getwnd);
                    CHECK(host.hwnd_ptr_guest == 1, "H17H-5 GetWindowContext phwnd must be guest memory");
                    CHECK(hr == E_POINTER && frame == NULL && docw == NULL,
                          "H17H-5 GetWindowContext post-AppCall RO lpFrameInfo expected E_POINTER+NULLs got hr=0x%lx f=%p d=%p",
                          (unsigned long)hr, (void *)frame, (void *)docw);
                    VirtualFree(fi_page, 0, MEM_RELEASE);
                }

                /* Normal GetWindowContext */
                {
                    host.protect_fi = NULL;
                    IOleInPlaceFrame *frame = NULL;
                    IOleInPlaceUIWindow *docw = NULL;
                    RECT rc_pos = { 0 }, rc_clip = { 0 };
                    OLEINPLACEFRAMEINFO fi;
                    memset(&fi, 0, sizeof fi);
                    fi.cb = sizeof fi;
                    hr = IOleInPlaceSite_GetWindowContext(ips, &frame, &docw, &rc_pos, &rc_clip, &fi);
                    CHECK(hr == S_OK && frame != NULL && docw != NULL && fi.hwndFrame == (HWND)(uintptr_t)0x12340,
                          "H17H-5 GetWindowContext normal hr=0x%lx hwnd=%p", (unsigned long)hr, (void *)fi.hwndFrame);
                    if (frame) IOleInPlaceFrame_Release(frame);
                    if (docw) IOleInPlaceUIWindow_Release(docw);
                }

                /* OnPosRectChange with valid RECT and PAGE_NOACCESS RECT */
                {
                    RECT r_ok = { 1, 2, 30, 40 };
                    CHECK(IOleInPlaceSite_OnPosRectChange(ips, &r_ok) == S_OK, "H17H-5 OnPosRectChange valid");
                    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                    if (noacc) {
                        CHECK(IOleInPlaceSite_OnPosRectChange(ips, (const RECT *)noacc) == S_OK,
                              "H17H-5 OnPosRectChange PAGE_NOACCESS no crash");
                        VirtualFree(noacc, 0, MEM_RELEASE);
                    }
                }
                IOleInPlaceSite_Release(ips);
            }
            IOleClientSite_Release(g_p133_ax_site);
            g_p133_ax_site = NULL;
        }
        if (doc_ole) {
            IOleObject_SetClientSite(doc_ole, NULL);
            IOleObject_Release(doc_ole);
        }
        IHTMLDocument2_Release(doc);
    }
    CoRevokeClassObject(ck);
}

/* =========================================================================
 * 5. H17H-12 (uiautomation.cpp / uia_patterns.inc):
 *    LegacyAccTearOff::SetValue SEH BSTR unwind + get_HostRawElementProvider
 * ========================================================================= */
static const GUID kIID_ILegacyIAccessibleProvider_t = { 0xE44C3566, 0x915D, 0x4070, { 0x99,0xC6,0x04,0x7B,0xFF,0x5A,0x08,0xF5 } };
static const GUID kIID_IRawElementProviderSimple_t  = { 0xD6DD68D1, 0x86FD, 0x4332, { 0x86,0x66,0x9A,0xBE,0xDE,0xA2,0xD2,0x4C } };

typedef struct {
    void **vtbl;
    LONG ref;
    int raise_on_getwnd;
    int getwnd_ptr_guest;
} MockOleWin;

static HRESULT WINAPI mow_qi(void *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IOleWindow)) {
        InterlockedIncrement(&((MockOleWin *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mow_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockOleWin *)s)->ref); }
static ULONG WINAPI mow_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockOleWin *)s)->ref); }
static HRESULT WINAPI mow_getwnd(void *s, HWND *ph)
{
    MockOleWin *w = (MockOleWin *)s;
    w->getwnd_ptr_guest = is_guest_heap_block(ph);
    if (w->raise_on_getwnd) RaiseException(TEST_EXC, 0, 0, NULL);
    *ph = NULL;
    return S_OK;
}
static HRESULT WINAPI mow_csh(void *s, BOOL f) { (void)s; (void)f; return S_OK; }
static void *g_mow_vtbl[] = { (void *)mow_qi, (void *)mow_ar, (void *)mow_rel, (void *)mow_getwnd, (void *)mow_csh };

typedef struct {
    void **vtbl;
    LONG ref;
    MockOleWin *ow;
    IUnknown *prov_unk;
    ULONG rc_in_putval;
    ULONG rc_in_qi_ow;
    int qi_ow_guest;
    BSTR seen_bstr;
    int raise_on_putval;
} P133MockAcc;

static HRESULT WINAPI macc_qi(void *s, REFIID iid, void **o)
{
    P133MockAcc *a = (P133MockAcc *)s;
    if (IsEqualIID(iid, &IID_IOleWindow)) {
        if (a->prov_unk) a->rc_in_qi_ow = probe_com_refcount(a->prov_unk);
        a->qi_ow_guest = is_guest_heap_block(iid) && is_guest_mem_ptr(o);
        if (a->ow) { InterlockedIncrement(&a->ow->ref); *o = a->ow; return S_OK; }
    }
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&a->ref); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI macc_ar(void *s) { return (ULONG)InterlockedIncrement(&((P133MockAcc *)s)->ref); }
static ULONG WINAPI macc_rel(void *s) { return (ULONG)InterlockedDecrement(&((P133MockAcc *)s)->ref); }
static HRESULT WINAPI macc_putval(void *s, VARIANT cid, BSTR val)
{
    P133MockAcc *a = (P133MockAcc *)s; (void)cid;
    if (a->prov_unk) a->rc_in_putval = probe_com_refcount(a->prov_unk);
    a->seen_bstr = val;
    if (a->raise_on_putval) RaiseException(TEST_EXC, 0, 0, NULL);
    return S_OK;
}
static void *g_macc_vtbl[28] = {
    (void *)macc_qi, (void *)macc_ar, (void *)macc_rel,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub,
    (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)mum_stub, (void *)macc_putval
};

struct uia_setval_arg { void *leg; const WCHAR *val; };
static void run_uia_setval(void *p)
{
    struct uia_setval_arg *a = (struct uia_setval_arg *)p;
    typedef HRESULT (WINAPI *fn_setval)(void *, const WCHAR *);
    /* ILegacyIAccessibleProvider: 0=QI,1=AR,2=Rel,3=Select,4=DoDefaultAction,5=SetValue */
    ((fn_setval)(*(void ***)a->leg)[5])(a->leg, a->val);
}

struct uia_host_arg { void *raw; void *out; };
static void run_uia_host(void *p)
{
    struct uia_host_arg *a = (struct uia_host_arg *)p;
    typedef HRESULT (WINAPI *fn_host)(void *, void **);
    /* IRawElementProviderSimple: 0=QI,1=AR,2=Rel,3=get_ProviderOptions,4=GetPatternProvider,5=GetPropertyValue,6=get_HostRawElementProvider */
    ((fn_host)(*(void ***)a->raw)[6])(a->raw, &a->out);
}

static void test_uia_h17h12(void)
{
    HMODULE uia = LoadLibraryW(L"uiautomationcore.dll");
    CHECK(uia != NULL, "LoadLibrary uiautomationcore.dll");
    if (!uia) return;
    typedef HRESULT (WINAPI *fn_pfia)(void *, LONG, DWORD, void **);
    fn_pfia pPFIA = (fn_pfia)GetProcAddress(uia, "UiaProviderFromIAccessible");
    CHECK(pPFIA != NULL, "GetProcAddress UiaProviderFromIAccessible");
    if (!pPFIA) return;

    MockOleWin ow = { g_mow_vtbl, 1, 0, 0 };
    P133MockAcc macc = { g_macc_vtbl, 1, &ow, NULL, 0, 0, 0, NULL, 1 };
    IUnknown *prov = NULL;
    HRESULT hr = pPFIA(&macc, 0, 0, (void **)&prov);
    CHECK(hr == S_OK && prov != NULL, "UiaProviderFromIAccessible hr=0x%lx", (unsigned long)hr);
    if (!prov) return;
    macc.prov_unk = prov;

    /* 5a: H17H-12 LegacyAccTearOff::SetValue SEH BSTR unwind + R1-3 UiaSelfPin */
    void *leg = NULL;
    hr = IUnknown_QueryInterface(prov, &kIID_ILegacyIAccessibleProvider_t, &leg);
    CHECK(hr == S_OK && leg != NULL, "QI ILegacyIAccessibleProvider hr=0x%lx", (unsigned long)hr);
    if (leg) {
        ULONG base_rc = probe_com_refcount(prov);
        size_t nchars = 524288u; /* 1 MiB WCHAR string -> large heap block -> VirtualFree on tt_SysFreeString */
        WCHAR *big = (WCHAR *)VirtualAlloc(NULL, (nchars + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big != NULL, "VirtualAlloc big string");
        if (big) {
            for (size_t i = 0; i < nchars; i++) big[i] = L'A';
            big[nchars] = 0;
            struct uia_setval_arg sa = { leg, big };
            SehNote sn;
            int caught = seh_call(run_uia_setval, &sa, &sn);
            CHECK(caught && sn.code == TEST_EXC, "H17H-12 SetValue SEH caught");
            CHECK(macc.rc_in_putval > base_rc, "R1-3 LegacyAccTearOff::SetValue missing UiaSelfPin (base=%lu in=%lu)",
                  (unsigned long)base_rc, (unsigned long)macc.rc_in_putval);
            CHECK(macc.seen_bstr != NULL, "H17H-12 put_accValue received BSTR");
            if (macc.seen_bstr) {
                MEMORY_BASIC_INFORMATION mbi;
                SIZE_T q = VirtualQuery(macc.seen_bstr, &mbi, sizeof mbi);
                CHECK(q == 0 || mbi.State == MEM_FREE,
                      "H17H-12 LegacyAccTearOff::SetValue leaked BSTR on SEH unwind (state=0x%lx)",
                      (unsigned long)(q ? mbi.State : 0));
            }
            VirtualFree(big, 0, MEM_RELEASE);
        }
        IUnknown_Release((IUnknown *)leg);
    }

    /* 5b: get_HostRawElementProvider guest-heap QI/GetWindow + R1-3 UiaSelfPin + SEH unwind of IOleWindow */
    void *raw = NULL;
    hr = IUnknown_QueryInterface(prov, &kIID_IRawElementProviderSimple_t, &raw);
    CHECK(hr == S_OK && raw != NULL, "QI IRawElementProviderSimple hr=0x%lx", (unsigned long)hr);
    if (raw) {
        ULONG base_rc = probe_com_refcount(prov);
        ow.raise_on_getwnd = 1;
        struct uia_host_arg ha = { raw, NULL };
        SehNote sn;
        int caught = seh_call(run_uia_host, &ha, &sn);
        CHECK(caught && sn.code == TEST_EXC, "get_HostRawElementProvider SEH caught");
        CHECK(macc.rc_in_qi_ow > base_rc, "R1-3 get_HostRawElementProvider missing UiaSelfPin (base=%lu in=%lu)",
              (unsigned long)base_rc, (unsigned long)macc.rc_in_qi_ow);
        CHECK(macc.qi_ow_guest == 1, "get_HostRawElementProvider QI riid/ppv must be guest heap");
        CHECK(ow.getwnd_ptr_guest == 1, "get_HostRawElementProvider GetWindow phwnd must be guest heap");
        CHECK(ow.ref == 1, "get_HostRawElementProvider SEH unwind leaked IOleWindow ref=%ld", (long)ow.ref);
        IUnknown_Release((IUnknown *)raw);
    }

    IUnknown_Release(prov);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_urlmon_sib_h17ib5();
    test_urlmon_h17h2_h17h13();
    test_msctf_h17h1();
    test_mshtml_activex_h17h5();
    test_uia_h17h12();
    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_P133_UIAWEB_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P133_UIAWEB_1440 OK\n");
    return 0;
}
