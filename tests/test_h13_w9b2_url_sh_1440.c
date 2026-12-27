/* Hunt-13 Wave 9B-2 regression test:
 *  - H13W-3  [P0]: urlmon SimpleBinding/NsBindSink SEH unwind detach, in_callback_/in_read_ reset, refcount leaks
 *  - H13W-4  [P0]: shell_ext AgileRef::Resolve marshaling deadlock on SEH unwind, Release/RoGetAgileReference unwind leaks
 *  - H13W-8  [P1]: urlmon BindProtocolObj/FilterProtocolShim/UrlMoniker::BindToObject/RegisterFormatEnumerator/RegisterBindStatusCallback probes, AppCall, CallRefs
 *  - H13W-11 [P1]: windows_storage RasWithContentTypeObj constructor SEH unwind leak + tear-off slot probes
 *  - H13W-12 [P2]: propsys MemStoreFactory/PropSystemFactory CreateInstance probes + PropSetStoreAdapter enumerator cap & unwind leaks
 *  - H13W-14 [P2]: urlmon CoCreateInstance factories (StdURLMoniker, InternetSecurityManager, InternetZoneManager)
 *  - H13W-15 [P2]: propsys/shell_ext/urlmon QI ordering smoke
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <urlmon.h>
#include <propsys.h>
#include <propvarutil.h>
#include <initguid.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

static BYTE *g_noaccess;
static DWORD g_veh_tls;

typedef struct VehFrame {
    volatile int armed;
    jmp_buf jb;
} VehFrame;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    VehFrame *f = (VehFrame *)TlsGetValue(g_veh_tls);
    if (f && f->armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        f->armed = 0;
        longjmp(f->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void trigger_guest_av(void)
{
    volatile BYTE *p = (volatile BYTE *)g_noaccess;
    (void)*p;
}

/* GUIDs */
DEFINE_GUID(MY_IID_IAgileReference,            0xC03F6A43,0x65A4,0x9818,0x98,0x7E,0xE0,0xB8,0x10,0xD2,0xA6,0xF2);
DEFINE_GUID(MY_IID_INoMarshal,                 0xECC8691B,0xC1DB,0x4DC0,0x85,0x5E,0x65,0xF6,0xC5,0x51,0xAF,0x49);
DEFINE_GUID(MY_IID_IAgileObject,               0x94EA2B94,0xE9CC,0x49E0,0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90);
DEFINE_GUID(MY_IID_IInternetProtocol,          0x79EAC9E4,0xBAF9,0x11CE,0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B);
DEFINE_GUID(MY_IID_IInternetProtocolEx,        0xC7A98E66,0x1010,0x492C,0xA1,0xC8,0xC8,0x09,0xE1,0xF7,0x59,0x05);
DEFINE_GUID(MY_IID_IInternetProtocolSink,      0x79EAC9E5,0xBAF9,0x11CE,0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B);
DEFINE_GUID(MY_IID_IRandomAccessStream,        0x905A0FE1,0xBC53,0x11DF,0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA);
DEFINE_GUID(MY_IID_IInputStream,               0x905A0FE2,0xBC53,0x11DF,0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA);
DEFINE_GUID(MY_IID_IOutputStream,              0x905A0FE6,0xBC53,0x11DF,0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA);
DEFINE_GUID(MY_IID_IClosable,                  0x30D5A829,0x7FA4,0x4026,0x83,0xBB,0xD7,0x5B,0xAE,0x4E,0xA9,0x9E);
DEFINE_GUID(MY_IID_IRandomAccessStreamRefStat, 0x857309DC,0x3FBF,0x4E7D,0x98,0x6F,0xEF,0x3B,0x1A,0x07,0xA9,0x64);
DEFINE_GUID(MY_CLSID_InMemoryPropertyStore,    0x9A02E012,0x6303,0x4E1E,0xB9,0xA1,0x63,0x0F,0x80,0x25,0x92,0xC5);
DEFINE_GUID(MY_CLSID_PropertySystem,           0xB8967F85,0x58AE,0x4F46,0x9F,0xB2,0x5D,0x79,0x04,0x79,0x8F,0x4B);
DEFINE_GUID(MY_CLSID_H13TestProto,             0x13131313,0x9B02,0x4444,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,0x02);
DEFINE_GUID(MY_FMTID_Test,                     0x24242424,0x9B02,0x4444,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88);

/* ================================================================== H13W-3: urlmon SimpleBinding / NsBindSink unwind */

struct H3Proto;
typedef struct H3Bsc {
    const IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
    struct H3Proto *proto;
    IBinding *saved_binding;
    int av_on_progress;
    int av_on_data;
    int progress_calls;
    int progress2_seen;
} H3Bsc;

typedef struct H3Proto {
    const IInternetProtocolVtbl *lpVtbl;
    LONG refs;
    H3Bsc *bsc;
    int mode; /* 0 = unwind in OnProgress, 1 = unwind in OnDataAvailable, 2 = catch unwind inside Start & verify in_callback_ reset */
    int abort_called;
    int read_sent;
} H3Proto;

static HRESULT STDMETHODCALLTYPE h3p_qi(IInternetProtocol *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IInternetProtocol)) {
        IInternetProtocol_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h3p_ar(IInternetProtocol *s) { return (ULONG)InterlockedIncrement(&((H3Proto *)s)->refs); }
static ULONG STDMETHODCALLTYPE h3p_rel(IInternetProtocol *s) { return (ULONG)InterlockedDecrement(&((H3Proto *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h3p_start(IInternetProtocol *s, LPCWSTR url, IInternetProtocolSink *sink, IInternetBindInfo *bi, DWORD pi, HANDLE_PTR res)
{
    H3Proto *p = (H3Proto *)s;
    (void)url; (void)bi; (void)pi; (void)res;
    if (p->mode == 0) {
        IInternetProtocolSink_ReportProgress(sink, BINDSTATUS_CONNECTING, L"host");
        IInternetProtocolSink_ReportResult(sink, S_OK, 0, NULL);
        return S_OK;
    }
    if (p->mode == 1) {
        p->read_sent = 0;
        IInternetProtocolSink_ReportData(sink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION, 4, 4);
        IInternetProtocolSink_ReportResult(sink, S_OK, 0, NULL);
        return S_OK;
    }
    if (p->mode == 2) {
        /* Catch the unwind inside Start, then call ReportProgress again to verify in_callback_ was reset */
        VehFrame vf;
        VehFrame *prev = (VehFrame *)TlsGetValue(g_veh_tls);
        memset(&vf, 0, sizeof(vf));
        TlsSetValue(g_veh_tls, &vf);
        if (setjmp(vf.jb) == 0) {
            vf.armed = 1;
            IInternetProtocolSink_ReportProgress(sink, BINDSTATUS_CONNECTING, L"first");
            vf.armed = 0;
        }
        TlsSetValue(g_veh_tls, prev);
        /* Now av_on_progress is cleared; if in_callback_ was stuck true, this ReportProgress would enqueue instead of calling OnProgress synchronously */
        p->bsc->av_on_progress = 0;
        IInternetProtocolSink_ReportProgress(sink, BINDSTATUS_SENDINGREQUEST, L"second");
        /* Check immediately BEFORE ReportResult/pump_once that OnProgress(SENDINGREQUEST) already ran synchronously! */
        CHECK(p->bsc->progress2_seen == 1);
        IInternetProtocolSink_ReportResult(sink, S_OK, 0, NULL);
        return S_OK;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h3p_cont(IInternetProtocol *s, PROTOCOLDATA *pd) { (void)s; (void)pd; return S_OK; }
static HRESULT STDMETHODCALLTYPE h3p_abort(IInternetProtocol *s, HRESULT hr, DWORD opt) { (void)hr; (void)opt; ((H3Proto *)s)->abort_called++; return S_OK; }
static HRESULT STDMETHODCALLTYPE h3p_term(IInternetProtocol *s, DWORD opt) { (void)s; (void)opt; return S_OK; }
static HRESULT STDMETHODCALLTYPE h3p_susp(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h3p_res(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h3p_read(IInternetProtocol *s, void *pv, ULONG cb, ULONG *pcb)
{
    H3Proto *p = (H3Proto *)s;
    if (p->read_sent) { *pcb = 0; return S_FALSE; }
    p->read_sent = 1;
    ULONG n = cb < 4 ? cb : 4;
    memcpy(pv, "DATA", n);
    *pcb = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h3p_seek(IInternetProtocol *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { (void)s; (void)m; (void)o; (void)np; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h3p_lock(IInternetProtocol *s, DWORD opt) { (void)s; (void)opt; return S_OK; }
static HRESULT STDMETHODCALLTYPE h3p_unlock(IInternetProtocol *s) { (void)s; return S_OK; }

static const IInternetProtocolVtbl g_h3p_vtbl = {
    h3p_qi, h3p_ar, h3p_rel, h3p_start, h3p_cont, h3p_abort, h3p_term, h3p_susp, h3p_res, h3p_read, h3p_seek, h3p_lock, h3p_unlock
};

static HRESULT STDMETHODCALLTYPE h3b_qi(IBindStatusCallback *s, REFIID riid, void **out)
{
    H3Bsc *b = (H3Bsc *)s;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        IBindStatusCallback_AddRef(s);
        *out = s;
        return S_OK;
    }
    if (IsEqualIID(riid, &MY_IID_IInternetProtocol) && b->proto) {
        IInternetProtocol_AddRef((IInternetProtocol *)b->proto);
        *out = b->proto;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h3b_ar(IBindStatusCallback *s) { return (ULONG)InterlockedIncrement(&((H3Bsc *)s)->refs); }
static ULONG STDMETHODCALLTYPE h3b_rel(IBindStatusCallback *s) { return (ULONG)InterlockedDecrement(&((H3Bsc *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h3b_onstart(IBindStatusCallback *s, DWORD res, IBinding *pib)
{
    H3Bsc *b = (H3Bsc *)s;
    (void)res;
    if (pib && !b->saved_binding) {
        IBinding_AddRef(pib);
        b->saved_binding = pib;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h3b_getprio(IBindStatusCallback *s, LONG *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h3b_onlow(IBindStatusCallback *s, DWORD r) { (void)s; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE h3b_onprog(IBindStatusCallback *s, ULONG prog, ULONG maxp, ULONG code, LPCWSTR text)
{
    H3Bsc *b = (H3Bsc *)s;
    (void)prog; (void)maxp; (void)text;
    b->progress_calls++;
    if (code == BINDSTATUS_SENDINGREQUEST) b->progress2_seen = 1;
    if (b->av_on_progress && code == BINDSTATUS_CONNECTING) trigger_guest_av();
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h3b_onstop(IBindStatusCallback *s, HRESULT hr, LPCWSTR err) { (void)s; (void)hr; (void)err; return S_OK; }
static HRESULT STDMETHODCALLTYPE h3b_getbi(IBindStatusCallback *s, DWORD *bindf, BINDINFO *bi) { (void)s; (void)bi; *bindf = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE h3b_ondata(IBindStatusCallback *s, DWORD bscf, DWORD sz, FORMATETC *fe, STGMEDIUM *stg)
{
    H3Bsc *b = (H3Bsc *)s;
    (void)bscf; (void)sz; (void)fe; (void)stg;
    if (b->av_on_data) trigger_guest_av();
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h3b_onobj(IBindStatusCallback *s, REFIID riid, IUnknown *u) { (void)s; (void)riid; (void)u; return S_OK; }

static const IBindStatusCallbackVtbl g_h3b_vtbl = {
    h3b_qi, h3b_ar, h3b_rel, h3b_onstart, h3b_getprio, h3b_onlow, h3b_onprog, h3b_onstop, h3b_getbi, h3b_ondata, h3b_onobj
};

static void test_h13w3_urlmon_binding_unwind(void)
{
    IMoniker *pmk = NULL;
    CHECKHR(CreateURLMoniker(NULL, L"http://h13w3.invalid/item", &pmk), S_OK);
    if (!pmk) return;

    /* Case A: unwind inside OnProgress -> SimpleBinding detached (proto/active_sink cleared), zero ref leaks */
    {
        IBindCtx *pbc = NULL;
        CHECKHR(CreateBindCtx(0, &pbc), S_OK);
        H3Proto proto = { &g_h3p_vtbl, 1, NULL, 0, 0, 0 };
        H3Bsc bsc = { &g_h3b_vtbl, 1, &proto, NULL, 1, 0, 0, 0 };
        proto.bsc = &bsc;
        CHECKHR(RegisterBindStatusCallback(pbc, (IBindStatusCallback *)&bsc, NULL, 0), S_OK);

        VehFrame vf;
        memset(&vf, 0, sizeof(vf));
        TlsSetValue(g_veh_tls, &vf);
        IStream *stm = NULL;
        if (setjmp(vf.jb) == 0) {
            vf.armed = 1;
            IMoniker_BindToStorage(pmk, pbc, NULL, &IID_IStream, (void **)&stm);
            vf.armed = 0;
            CHECK(0 && "H13W-3 Case A expected SEH unwind from OnProgress");
        }
        TlsSetValue(g_veh_tls, NULL);

        CHECK(bsc.saved_binding != NULL);
        if (bsc.saved_binding) {
            /* SimpleBinding must have detached proto and active_sink on unwind */
            void *sink_p = NULL;
            CHECKHR(IBinding_QueryInterface(bsc.saved_binding, &MY_IID_IInternetProtocolSink, &sink_p), E_NOINTERFACE);
            if (sink_p) IUnknown_Release((IUnknown *)sink_p);
            IBinding_Abort(bsc.saved_binding);
            CHECK(proto.abort_called == 0);
            IBinding_Release(bsc.saved_binding);
            bsc.saved_binding = NULL;
        }
        IBindCtx_Release(pbc);
        CHECK(bsc.refs == 1);
        CHECK(proto.refs == 1);
    }

    /* Case B: unwind inside OnDataAvailable -> stream & binding & sink & proto all released cleanly */
    {
        IBindCtx *pbc = NULL;
        CHECKHR(CreateBindCtx(0, &pbc), S_OK);
        H3Proto proto = { &g_h3p_vtbl, 1, NULL, 1, 0, 0 };
        H3Bsc bsc = { &g_h3b_vtbl, 1, &proto, NULL, 0, 1, 0, 0 };
        proto.bsc = &bsc;
        CHECKHR(RegisterBindStatusCallback(pbc, (IBindStatusCallback *)&bsc, NULL, 0), S_OK);

        VehFrame vf;
        memset(&vf, 0, sizeof(vf));
        TlsSetValue(g_veh_tls, &vf);
        IStream *stm = NULL;
        if (setjmp(vf.jb) == 0) {
            vf.armed = 1;
            IMoniker_BindToStorage(pmk, pbc, NULL, &IID_IStream, (void **)&stm);
            vf.armed = 0;
            CHECK(0 && "H13W-3 Case B expected SEH unwind from OnDataAvailable");
        }
        TlsSetValue(g_veh_tls, NULL);

        if (bsc.saved_binding) {
            void *sink_p = NULL;
            CHECKHR(IBinding_QueryInterface(bsc.saved_binding, &MY_IID_IInternetProtocolSink, &sink_p), E_NOINTERFACE);
            if (sink_p) IUnknown_Release((IUnknown *)sink_p);
            IBinding_Release(bsc.saved_binding);
            bsc.saved_binding = NULL;
        }
        IBindCtx_Release(pbc);
        CHECK(bsc.refs == 1);
        CHECK(proto.refs == 1);
    }

    /* Case C: unwind in OnProgress caught inside proto->Start -> in_callback_ must NOT stay stuck */
    {
        IBindCtx *pbc = NULL;
        CHECKHR(CreateBindCtx(0, &pbc), S_OK);
        H3Proto proto = { &g_h3p_vtbl, 1, NULL, 2, 0, 0 };
        H3Bsc bsc = { &g_h3b_vtbl, 1, &proto, NULL, 1, 0, 0, 0 };
        proto.bsc = &bsc;
        CHECKHR(RegisterBindStatusCallback(pbc, (IBindStatusCallback *)&bsc, NULL, 0), S_OK);

        IStream *stm = NULL;
        HRESULT hr = IMoniker_BindToStorage(pmk, pbc, NULL, &IID_IStream, (void **)&stm);
        CHECK(SUCCEEDED(hr));
        if (stm) IStream_Release(stm);
        if (bsc.saved_binding) { IBinding_Release(bsc.saved_binding); bsc.saved_binding = NULL; }
        IBindCtx_Release(pbc);
        CHECK(bsc.refs == 1);
        CHECK(proto.refs == 1);
    }

    IMoniker_Release(pmk);
}

/* ================================================================== H13W-4: shell_ext AgileRef deadlock & unwind leaks */

typedef struct IAgileReference_t {
    struct {
        HRESULT (STDMETHODCALLTYPE *QueryInterface)(struct IAgileReference_t *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AddRef)(struct IAgileReference_t *);
        ULONG (STDMETHODCALLTYPE *Release)(struct IAgileReference_t *);
        HRESULT (STDMETHODCALLTYPE *Resolve)(struct IAgileReference_t *, REFIID, void **);
    } *lpVtbl;
} IAgileReference_t;

typedef struct H4Obj {
    const IMarshalVtbl *lpVtbl;
    LONG refs;
    volatile int av_on_marshal;
    volatile int av_on_nomarshal_qi;
    volatile int av_on_release;
    IAgileReference_t *release_aref_in_marshal;
} H4Obj;

static HRESULT STDMETHODCALLTYPE h4_qi(IMarshal *s, REFIID riid, void **out)
{
    H4Obj *o = (H4Obj *)s;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &MY_IID_INoMarshal) && o->av_on_nomarshal_qi) trigger_guest_av();
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMarshal)) {
        IMarshal_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h4_ar(IMarshal *s) { return (ULONG)InterlockedIncrement(&((H4Obj *)s)->refs); }
static ULONG STDMETHODCALLTYPE h4_rel(IMarshal *s)
{
    H4Obj *o = (H4Obj *)s;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (o->av_on_release) trigger_guest_av();
    return r;
}
static HRESULT STDMETHODCALLTYPE h4_get_unmarshal_cls(IMarshal *s, REFIID riid, void *pv, DWORD ctx, void *pvctx, DWORD flags, CLSID *clsid)
{
    H4Obj *o = (H4Obj *)s;
    (void)riid; (void)pv; (void)ctx; (void)pvctx; (void)flags; (void)clsid;
    if (o->release_aref_in_marshal) {
        IAgileReference_t *ar = o->release_aref_in_marshal;
        o->release_aref_in_marshal = NULL;
        ar->lpVtbl->Release(ar);
    }
    if (o->av_on_marshal) {
        o->av_on_marshal = 0;
        trigger_guest_av();
    }
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE h4_get_msize(IMarshal *s, REFIID r, void *p, DWORD c, void *pc, DWORD f, DWORD *sz) { (void)s;(void)r;(void)p;(void)c;(void)pc;(void)f;(void)sz; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h4_marshal(IMarshal *s, IStream *st, REFIID r, void *p, DWORD c, void *pc, DWORD f) { (void)s;(void)st;(void)r;(void)p;(void)c;(void)pc;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h4_unmarshal(IMarshal *s, IStream *st, REFIID r, void **p) { (void)s;(void)st;(void)r;(void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h4_rel_data(IMarshal *s, IStream *st) { (void)s;(void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE h4_disc(IMarshal *s, DWORD r) { (void)s;(void)r; return S_OK; }

static const IMarshalVtbl g_h4_vtbl = {
    h4_qi, h4_ar, h4_rel, h4_get_unmarshal_cls, h4_get_msize, h4_marshal, h4_unmarshal, h4_rel_data, h4_disc
};

typedef struct H4ThreadArg {
    IAgileReference_t *aref;
    int expect_unwind;
    HRESULT hr;
    HANDLE ready_ev;
    HANDLE done_ev;
} H4ThreadArg;

static DWORD WINAPI h4_resolve_thread(LPVOID param)
{
    H4ThreadArg *a = (H4ThreadArg *)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    VehFrame vf;
    memset(&vf, 0, sizeof(vf));
    TlsSetValue(g_veh_tls, &vf);
    void *out = NULL;
    if (a->expect_unwind) {
        if (setjmp(vf.jb) == 0) {
            vf.armed = 1;
            a->hr = a->aref->lpVtbl->Resolve(a->aref, &IID_IUnknown, &out);
            vf.armed = 0;
            a->hr = S_OK; /* unexpected: did not unwind */
        } else {
            a->hr = (HRESULT)0x8000FFFF; /* caught unwind */
        }
    } else {
        a->hr = a->aref->lpVtbl->Resolve(a->aref, &IID_IUnknown, &out);
    }
    if (out) IUnknown_Release((IUnknown *)out);
    TlsSetValue(g_veh_tls, NULL);
    if (a->ready_ev && a->done_ev) {
        SetEvent(a->ready_ev);
        WaitForSingleObject(a->done_ev, 3000);
    }
    CoUninitialize();
    return 0;
}

static void test_h13w4_agileref_deadlock_and_leaks(void)
{
    HMODULE hCom = LoadLibraryA("combase.dll");
    CHECK(hCom != NULL);
    if (!hCom) return;
    typedef HRESULT (WINAPI *pRoGetAgileReference)(int, REFIID, IUnknown *, void **);
    pRoGetAgileReference fnRo = (pRoGetAgileReference)GetProcAddress(hCom, "RoGetAgileReference");
    CHECK(fnRo != NULL);
    if (!fnRo) { FreeLibrary(hCom); return; }

    /* Case A: AGILEREFERENCE_DELAYEDMARSHAL Resolve SEH unwind must NOT leave marshaling=true (deadlock) */
    {
        H4Obj obj = { &g_h4_vtbl, 1, 1, 0, 0, NULL };
        IAgileReference_t *aref = NULL;
        CHECKHR(fnRo(1 /* AGILEREFERENCE_DELAYEDMARSHAL */, &IID_IUnknown, (IUnknown *)&obj, (void **)&aref), S_OK);
        CHECK(aref != NULL);
        if (aref) {
            H4ThreadArg a1 = { aref, 1, 0, NULL, NULL };
            HANDLE t1 = CreateThread(NULL, 0, h4_resolve_thread, &a1, 0, NULL);
            CHECK(t1 != NULL);
            if (t1) {
                CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0);
                CHECK(a1.hr == (HRESULT)0x8000FFFF);
                CloseHandle(t1);
            }
            /* Second thread resolves: without fix, deadlocks permanently on marshaling == true */
            H4ThreadArg a2 = { aref, 0, 0, NULL, NULL };
            HANDLE t2 = CreateThread(NULL, 0, h4_resolve_thread, &a2, 0, NULL);
            CHECK(t2 != NULL);
            if (t2) {
                DWORD w = WaitForSingleObject(t2, 2000);
                CHECK(w == WAIT_OBJECT_0);
                if (w == WAIT_OBJECT_0) {
                    CHECKHR(a2.hr, E_FAIL);
                    CloseHandle(t2);
                } else {
                    TerminateThread(t2, 1);
                    CloseHandle(t2);
                }
            }
            LONG before_rel = obj.refs;
            aref->lpVtbl->Release(aref);
            /* AgileRef releases its own ref on obj (CoMarshalInterface in marshal.cpp is out-of-scope) */
            CHECK(obj.refs == before_rel - 1);
        }
    }

    /* Case A2 (R1-1): IMarshal releases last external ref on aref before unwinding; obj->Release() also unwinds.
     * Verify clean unwind (AgileRef::Release runs outside at_end/tt_nosuspend) and thread remains suspendable! */
    {
        H4Obj obj = { &g_h4_vtbl, 1, 1, 0, 0, NULL };
        IAgileReference_t *aref = NULL;
        CHECKHR(fnRo(1, &IID_IUnknown, (IUnknown *)&obj, (void **)&aref), S_OK);
        CHECK(aref != NULL);
        if (aref) {
            obj.release_aref_in_marshal = aref;
            HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
            H4ThreadArg a = { aref, 1, 0, ready, done };
            HANDLE th = CreateThread(NULL, 0, h4_resolve_thread, &a, 0, NULL);
            CHECK(th != NULL);
            if (th) {
                CHECK(WaitForSingleObject(ready, 3000) == WAIT_OBJECT_0);
                CHECK(a.hr == (HRESULT)0x8000FFFF);
                /* Thread must remain suspendable (tt_nosuspend == 0) */
                DWORD sc = SuspendThread(th);
                CHECK(sc != (DWORD)-1);
                if (sc != (DWORD)-1) CHECK(ResumeThread(th) != (DWORD)-1);
                SetEvent(done);
                CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
                CloseHandle(th);
            }
            CloseHandle(ready);
            CloseHandle(done);
            /* External ref was released in GetUnmarshalClass, and Resolve's CallRefs dropped the final AgileRef ref */
            CHECK(obj.release_aref_in_marshal == NULL);
        }
    }

    /* Case B: RoGetAgileReference SEH unwind in QI(INoMarshal) must NOT leak obj */
    {
        H4Obj obj = { &g_h4_vtbl, 1, 0, 1, 0, NULL };
        IAgileReference_t *aref = NULL;
        VehFrame vf;
        memset(&vf, 0, sizeof(vf));
        TlsSetValue(g_veh_tls, &vf);
        if (setjmp(vf.jb) == 0) {
            vf.armed = 1;
            fnRo(0, &IID_IUnknown, (IUnknown *)&obj, (void **)&aref);
            vf.armed = 0;
            CHECK(0 && "H13W-4 Case B expected unwind in QI(INoMarshal)");
        }
        TlsSetValue(g_veh_tls, NULL);
        CHECK(obj.refs == 1);
    }

    /* Case C: AgileRef::Release SEH unwind in obj->Release() must not crash and must free AgileRef/ctx */
    {
        H4Obj obj = { &g_h4_vtbl, 1, 0, 0, 0, NULL };
        IAgileReference_t *aref = NULL;
        CHECKHR(fnRo(1, &IID_IUnknown, (IUnknown *)&obj, (void **)&aref), S_OK);
        if (aref) {
            obj.av_on_release = 1;
            VehFrame vf;
            memset(&vf, 0, sizeof(vf));
            TlsSetValue(g_veh_tls, &vf);
            if (setjmp(vf.jb) == 0) {
                vf.armed = 1;
                aref->lpVtbl->Release(aref);
                vf.armed = 0;
                CHECK(0 && "H13W-4 Case C expected unwind in obj->Release");
            }
            TlsSetValue(g_veh_tls, NULL);
            CHECK(obj.refs == 1);
        }
    }

    FreeLibrary(hCom);
}

/* ================================================================== H13W-8: urlmon probes, AppCall & CallRefs */

typedef struct H8TrackUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int av_on_qi;
} H8TrackUnk;

static HRESULT STDMETHODCALLTYPE h8u_qi(IUnknown *s, REFIID riid, void **out)
{
    H8TrackUnk *u = (H8TrackUnk *)s;
    if (u->av_on_qi) trigger_guest_av();
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        IUnknown_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h8u_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((H8TrackUnk *)s)->refs); }
static ULONG STDMETHODCALLTYPE h8u_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((H8TrackUnk *)s)->refs); }
static const IUnknownVtbl g_h8u_vtbl = { h8u_qi, h8u_ar, h8u_rel };

typedef struct H8FakeBC {
    const IBindCtxVtbl *lpVtbl;
    LONG refs;
    H8TrackUnk *cur;
    int av_on_reg;
} H8FakeBC;

static HRESULT STDMETHODCALLTYPE h8bc_qi(IBindCtx *s, REFIID r, void **o) { (void)s;(void)r;*o=NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE h8bc_ar(IBindCtx *s) { return (ULONG)InterlockedIncrement(&((H8FakeBC *)s)->refs); }
static ULONG STDMETHODCALLTYPE h8bc_rel(IBindCtx *s) { return (ULONG)InterlockedDecrement(&((H8FakeBC *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h8bc_regp(IBindCtx *s, LPOLESTR k, IUnknown *u)
{
    (void)k; (void)u;
    if (((H8FakeBC *)s)->av_on_reg) trigger_guest_av();
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h8bc_getp(IBindCtx *s, LPOLESTR k, IUnknown **out)
{
    H8FakeBC *bc = (H8FakeBC *)s;
    (void)k;
    if (!bc->cur) { *out = NULL; return E_FAIL; }
    IUnknown_AddRef((IUnknown *)bc->cur);
    *out = (IUnknown *)bc->cur;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h8bc_revp(IBindCtx *s, LPOLESTR k) { (void)s; (void)k; return S_OK; }

static const IBindCtxVtbl g_h8bc_sparse_vtbl = {
    h8bc_qi, h8bc_ar, h8bc_rel, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};
static const IBindCtxVtbl g_h8bc_vtbl = {
    h8bc_qi, h8bc_ar, h8bc_rel, NULL, NULL, NULL, NULL, NULL, NULL, h8bc_regp, h8bc_getp, NULL, h8bc_revp
};

typedef struct H8SparseProto {
    const IInternetProtocolVtbl *lpVtbl;
    LONG refs;
    int av_on_abort;
} H8SparseProto;

static HRESULT STDMETHODCALLTYPE h8sp_qi(IInternetProtocol *s, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &MY_IID_IInternetProtocol)) {
        IInternetProtocol_AddRef(s);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h8sp_ar(IInternetProtocol *s) { return (ULONG)InterlockedIncrement(&((H8SparseProto *)s)->refs); }
static ULONG STDMETHODCALLTYPE h8sp_rel(IInternetProtocol *s) { return (ULONG)InterlockedDecrement(&((H8SparseProto *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h8sp_start(IInternetProtocol *s, LPCWSTR u, IInternetProtocolSink *sk, IInternetBindInfo *bi, DWORD pi, HANDLE_PTR res)
{
    (void)s; (void)u; (void)sk; (void)bi; (void)pi; (void)res;
    return E_PENDING;
}
static HRESULT STDMETHODCALLTYPE h8sp_abort(IInternetProtocol *s, HRESULT hr, DWORD opt)
{
    (void)hr; (void)opt;
    if (((H8SparseProto *)s)->av_on_abort) trigger_guest_av();
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h8sp_term(IInternetProtocol *s, DWORD opt) { (void)s; (void)opt; return S_OK; }
static HRESULT STDMETHODCALLTYPE h8sp_cont(IInternetProtocol *s, PROTOCOLDATA *pd) { (void)s; (void)pd; return S_OK; }
static HRESULT STDMETHODCALLTYPE h8sp_susp(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h8sp_res(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h8sp_read(IInternetProtocol *s, void *pv, ULONG cb, ULONG *pcb) { (void)s;(void)pv;(void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE h8sp_seek(IInternetProtocol *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { (void)s;(void)m;(void)o;(void)np; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h8sp_lock(IInternetProtocol *s, DWORD opt) { (void)s;(void)opt; return S_OK; }
static HRESULT STDMETHODCALLTYPE h8sp_unlock(IInternetProtocol *s) { (void)s; return S_OK; }

/* Full vtable for Start(), then swapped to sparse vtable (NULL Suspend/Resume/Seek/Lock/Unlock) to test BindProtocolObj slot probes */
static const IInternetProtocolVtbl g_h8sp_full_vtbl = {
    h8sp_qi, h8sp_ar, h8sp_rel, h8sp_start, h8sp_cont, h8sp_abort, h8sp_term, h8sp_susp, h8sp_res, h8sp_read, h8sp_seek, h8sp_lock, h8sp_unlock
};
static const IInternetProtocolVtbl g_h8sp_sparse_vtbl = {
    h8sp_qi, h8sp_ar, h8sp_rel, h8sp_start, NULL, h8sp_abort, h8sp_term, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct H8CF {
    const IClassFactoryVtbl *lpVtbl;
    LONG refs;
    H8SparseProto *proto;
} H8CF;

static HRESULT STDMETHODCALLTYPE h8cf_qi(IClassFactory *s, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) {
        IClassFactory_AddRef(s); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h8cf_ar(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((H8CF *)s)->refs); }
static ULONG STDMETHODCALLTYPE h8cf_rel(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((H8CF *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h8cf_ci(IClassFactory *s, IUnknown *outer, REFIID r, void **o)
{
    H8CF *cf = (H8CF *)s;
    (void)outer;
    return h8sp_qi((IInternetProtocol *)cf->proto, r, o);
}
static HRESULT STDMETHODCALLTYPE h8cf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static const IClassFactoryVtbl g_h8cf_vtbl = { h8cf_qi, h8cf_ar, h8cf_rel, h8cf_ci, h8cf_lock };

typedef struct H8Sink {
    const IInternetProtocolSinkVtbl *lpVtbl;
    LONG refs;
} H8Sink;
static HRESULT STDMETHODCALLTYPE h8sk_qi(IInternetProtocolSink *s, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &MY_IID_IInternetProtocolSink)) {
        IInternetProtocolSink_AddRef(s); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h8sk_ar(IInternetProtocolSink *s) { return (ULONG)InterlockedIncrement(&((H8Sink *)s)->refs); }
static ULONG STDMETHODCALLTYPE h8sk_rel(IInternetProtocolSink *s) { return (ULONG)InterlockedDecrement(&((H8Sink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h8sk_sw(IInternetProtocolSink *s, PROTOCOLDATA *pd) { (void)s;(void)pd; return S_OK; }
static HRESULT STDMETHODCALLTYPE h8sk_rp(IInternetProtocolSink *s, ULONG c, LPCWSTR t) { (void)s;(void)c;(void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE h8sk_rd(IInternetProtocolSink *s, DWORD b, ULONG p, ULONG m) { (void)s;(void)b;(void)p;(void)m; return S_OK; }
static HRESULT STDMETHODCALLTYPE h8sk_rr(IInternetProtocolSink *s, HRESULT h, DWORD e, LPCWSTR r) { (void)s;(void)h;(void)e;(void)r; return S_OK; }
static const IInternetProtocolSinkVtbl g_h8sk_vtbl = { h8sk_qi, h8sk_ar, h8sk_rel, h8sk_sw, h8sk_rp, h8sk_rd, h8sk_rr };

typedef struct H8BI {
    const IInternetBindInfoVtbl *lpVtbl;
    LONG refs;
} H8BI;
static HRESULT STDMETHODCALLTYPE h8bi_qi(IInternetBindInfo *s, REFIID r, void **o) { (void)s;(void)r;*o=NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE h8bi_ar(IInternetBindInfo *s) { return (ULONG)InterlockedIncrement(&((H8BI *)s)->refs); }
static ULONG STDMETHODCALLTYPE h8bi_rel(IInternetBindInfo *s) { return (ULONG)InterlockedDecrement(&((H8BI *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h8bi_getbi(IInternetBindInfo *s, DWORD *f, BINDINFO *bi) { (void)s;(void)bi; *f = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE h8bi_getstr(IInternetBindInfo *s, ULONG t, LPOLESTR *p, ULONG c, ULONG *f) { (void)s;(void)t;(void)p;(void)c; *f = 0; return E_NOTIMPL; }
static const IInternetBindInfoVtbl g_h8bi_vtbl = { h8bi_qi, h8bi_ar, h8bi_rel, h8bi_getbi, h8bi_getstr };

static void test_h13w8_urlmon_probes_and_unwind(void)
{
    /* Case A: UrlMoniker::BindToObject & BindToStorage with NULL / unmapped riid */
    {
        IMoniker *pmk = NULL;
        IBindCtx *pbc = NULL;
        CHECKHR(CreateURLMoniker(NULL, L"http://h13w8.invalid/", &pmk), S_OK);
        CHECKHR(CreateBindCtx(0, &pbc), S_OK);
        if (pmk && pbc) {
            void *out = (void *)0x1234;
            CHECKHR(IMoniker_BindToObject(pmk, pbc, NULL, (REFIID)NULL, &out), E_POINTER);
            CHECK(out == NULL);
            out = (void *)0x1234;
            CHECKHR(IMoniker_BindToObject(pmk, pbc, NULL, (REFIID)g_noaccess, &out), E_POINTER);
            CHECK(out == NULL);
            out = (void *)0x1234;
            CHECKHR(IMoniker_BindToStorage(pmk, pbc, NULL, (REFIID)NULL, &out), E_POINTER);
            CHECK(out == NULL);
        }
        if (pbc) IBindCtx_Release(pbc);
        if (pmk) IMoniker_Release(pmk);
    }

    /* Case B: RegisterFormatEnumerator / RevokeFormatEnumerator corrupt/sparse IBindCtx + com_same_object unwind */
    {
        IEnumFORMATETC *ef = NULL;
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        CHECKHR(CreateFormatEnumerator(1, &fe, &ef), S_OK);
        CHECK(ef != NULL);
        if (ef) {
            CHECKHR(RegisterFormatEnumerator((IBindCtx *)g_noaccess, ef, 0), E_INVALIDARG);
            CHECKHR(RevokeFormatEnumerator((IBindCtx *)g_noaccess, ef), E_INVALIDARG);
            H8FakeBC sparse_bc = { &g_h8bc_sparse_vtbl, 1, NULL, 0 };
            CHECKHR(RegisterFormatEnumerator((IBindCtx *)&sparse_bc, ef, 0), E_INVALIDARG);
            CHECKHR(RevokeFormatEnumerator((IBindCtx *)&sparse_bc, ef), E_INVALIDARG);

            /* Unwind inside com_same_object during RevokeFormatEnumerator must NOT leak cur */
            H8TrackUnk cur = { &g_h8u_vtbl, 1, 0 };
            H8TrackUnk other = { &g_h8u_vtbl, 1, 1 };
            H8FakeBC bc = { &g_h8bc_vtbl, 1, &cur, 0 };
            VehFrame vf;
            memset(&vf, 0, sizeof(vf));
            TlsSetValue(g_veh_tls, &vf);
            if (setjmp(vf.jb) == 0) {
                vf.armed = 1;
                RevokeFormatEnumerator((IBindCtx *)&bc, (IEnumFORMATETC *)&other);
                vf.armed = 0;
                CHECK(0 && "H13W-8 expected unwind in RevokeFormatEnumerator com_same_object");
            }
            TlsSetValue(g_veh_tls, NULL);
            CHECK(cur.refs == 1);
            IEnumFORMATETC_Release(ef);
        }
    }

    /* Case C: RegisterBindStatusCallback & RevokeBindStatusCallback unwind leaks */
    {
        H8TrackUnk prev_u = { &g_h8u_vtbl, 1, 0 };
        H8TrackUnk new_bsc = { &g_h8u_vtbl, 1, 0 };
        H8FakeBC bc = { &g_h8bc_vtbl, 1, &prev_u, 1 };
        IBindStatusCallback *prev_out = NULL;
        VehFrame vf;
        memset(&vf, 0, sizeof(vf));
        TlsSetValue(g_veh_tls, &vf);
        if (setjmp(vf.jb) == 0) {
            vf.armed = 1;
            RegisterBindStatusCallback((IBindCtx *)&bc, (IBindStatusCallback *)&new_bsc, &prev_out, 0);
            vf.armed = 0;
            CHECK(0 && "H13W-8 expected unwind in RegisterObjectParam");
        }
        TlsSetValue(g_veh_tls, NULL);
        CHECK(prev_u.refs == 1);
        CHECK(new_bsc.refs == 1);

        /* RevokeBindStatusCallback unwind inside com_same_object must NOT leak cur */
        H8TrackUnk cur_u = { &g_h8u_vtbl, 1, 0 };
        H8TrackUnk bad_bsc = { &g_h8u_vtbl, 1, 1 };
        H8FakeBC bc2 = { &g_h8bc_vtbl, 1, &cur_u, 0 };
        TlsSetValue(g_veh_tls, &vf);
        if (setjmp(vf.jb) == 0) {
            vf.armed = 1;
            RevokeBindStatusCallback((IBindCtx *)&bc2, (IBindStatusCallback *)&bad_bsc);
            vf.armed = 0;
            CHECK(0 && "H13W-8 expected unwind in RevokeBindStatusCallback");
        }
        TlsSetValue(g_veh_tls, NULL);
        CHECK(cur_u.refs == 1);
    }

    /* Case D: BindProtocolObj sparse vtable probes & AppCall SEH unwind */
    {
        IInternetSession *sess = NULL;
        CHECKHR(CoInternetGetSession(0, &sess, 0), S_OK);
        if (sess) {
            H8SparseProto sp = { &g_h8sp_full_vtbl, 1, 0 };
            H8CF cf = { &g_h8cf_vtbl, 1, &sp };
            CHECKHR(IInternetSession_RegisterNameSpace(sess, (IClassFactory *)&cf, &MY_CLSID_H13TestProto, L"h13test", 0, NULL, 0), S_OK);

            IInternetProtocol *bp = NULL;
            CHECKHR(IInternetSession_CreateBinding(sess, NULL, L"h13test://x", NULL, NULL, &bp, 0), S_OK);
            if (bp) {
                H8Sink sk = { &g_h8sk_vtbl, 1 };
                H8BI bi = { &g_h8bi_vtbl, 1 };
                CHECKHR(IInternetProtocol_Start(bp, L"h13test://x", (IInternetProtocolSink *)&sk, (IInternetBindInfo *)&bi, 0, 0), E_PENDING);
                /* Swap to sparse vtable so NULL slots must return fallback HR without crashing */
                sp.lpVtbl = &g_h8sp_sparse_vtbl;
                CHECKHR(IInternetProtocol_Suspend(bp), E_NOTIMPL);
                CHECKHR(IInternetProtocol_Resume(bp), E_NOTIMPL);
                LARGE_INTEGER z = { { 0, 0 } };
                CHECKHR(IInternetProtocol_Seek(bp, z, 0, NULL), E_NOTIMPL);
                CHECKHR(IInternetProtocol_LockRequest(bp, 0), S_OK);
                CHECKHR(IInternetProtocol_UnlockRequest(bp), S_OK);

                /* Abort raising guest AV must unwind cleanly via AppCall and keep refcounts balanced */
                sp.av_on_abort = 1;
                VehFrame vf;
                memset(&vf, 0, sizeof(vf));
                TlsSetValue(g_veh_tls, &vf);
                if (setjmp(vf.jb) == 0) {
                    vf.armed = 1;
                    IInternetProtocol_Abort(bp, E_ABORT, 0);
                    vf.armed = 0;
                    CHECK(0 && "H13W-8 expected unwind from BindProtocolObj::Abort");
                }
                TlsSetValue(g_veh_tls, NULL);
                IInternetProtocol_Terminate(bp, 0);
                IInternetProtocol_Release(bp);
                CHECK(sp.refs == 1);
            }
            IInternetSession_UnregisterNameSpace(sess, (IClassFactory *)&cf, L"h13test");
            IInternetSession_Release(sess);
        }
    }
}

/* ================================================================== H13W-11: windows_storage RasWithContentTypeObj */

typedef void *MY_HSTRING;
typedef struct H11InVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AR)(void *);
    ULONG (STDMETHODCALLTYPE *Rel)(void *);
    HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
    HRESULT (STDMETHODCALLTYPE *GetName)(void *, MY_HSTRING *);
    HRESULT (STDMETHODCALLTYPE *GetTrust)(void *, int *);
    HRESULT (STDMETHODCALLTYPE *ReadAsync)(void *, void *, uint32_t, uint32_t, void **);
} H11InVtbl;

typedef struct H11In {
    const H11InVtbl *lpVtbl;
    LONG refs;
} H11In;

typedef struct H11OutVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AR)(void *);
    ULONG (STDMETHODCALLTYPE *Rel)(void *);
    HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
    HRESULT (STDMETHODCALLTYPE *GetName)(void *, MY_HSTRING *);
    HRESULT (STDMETHODCALLTYPE *GetTrust)(void *, int *);
    HRESULT (STDMETHODCALLTYPE *WriteAsync)(void *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *FlushAsync)(void *, void **);
} H11OutVtbl;

typedef struct H11Out {
    const H11OutVtbl *lpVtbl;
    LONG refs;
} H11Out;

typedef struct H11CloseVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AR)(void *);
    ULONG (STDMETHODCALLTYPE *Rel)(void *);
    HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
    HRESULT (STDMETHODCALLTYPE *GetName)(void *, MY_HSTRING *);
    HRESULT (STDMETHODCALLTYPE *GetTrust)(void *, int *);
    HRESULT (STDMETHODCALLTYPE *Close)(void *);
} H11CloseVtbl;

typedef struct H11Close {
    const H11CloseVtbl *lpVtbl;
    LONG refs;
} H11Close;

typedef struct H11RasVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AR)(void *);
    ULONG (STDMETHODCALLTYPE *Rel)(void *);
    HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
    HRESULT (STDMETHODCALLTYPE *GetName)(void *, MY_HSTRING *);
    HRESULT (STDMETHODCALLTYPE *GetTrust)(void *, int *);
    HRESULT (STDMETHODCALLTYPE *get_Size)(void *, uint64_t *);
    HRESULT (STDMETHODCALLTYPE *put_Size)(void *, uint64_t);
    HRESULT (STDMETHODCALLTYPE *GetInputStreamAt)(void *, uint64_t, void **);
    HRESULT (STDMETHODCALLTYPE *GetOutputStreamAt)(void *, uint64_t, void **);
    HRESULT (STDMETHODCALLTYPE *get_Position)(void *, uint64_t *);
    HRESULT (STDMETHODCALLTYPE *Seek)(void *, uint64_t);
    HRESULT (STDMETHODCALLTYPE *CloneStream)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *get_CanRead)(void *, uint8_t *);
    HRESULT (STDMETHODCALLTYPE *get_CanWrite)(void *, uint8_t *);
} H11RasVtbl;

typedef struct H11Ras {
    const H11RasVtbl *lpVtbl;
    LONG refs;
    H11In *in_obj;
    H11Out *out_obj;
    H11Close *close_obj;
    int av_on_out_qi;
    int arm_av_on_rel_after_close_qi;
    int av_on_rel;
} H11Ras;

static HRESULT STDMETHODCALLTYPE h11_sub_qi(void *s, REFIID r, void **o) { (void)s;(void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE h11_in_ar(void *s) { return (ULONG)InterlockedIncrement(&((H11In *)s)->refs); }
static ULONG STDMETHODCALLTYPE h11_in_rel(void *s) { return (ULONG)InterlockedDecrement(&((H11In *)s)->refs); }
static ULONG STDMETHODCALLTYPE h11_out_ar(void *s) { return (ULONG)InterlockedIncrement(&((H11Out *)s)->refs); }
static ULONG STDMETHODCALLTYPE h11_out_rel(void *s) { return (ULONG)InterlockedDecrement(&((H11Out *)s)->refs); }
static ULONG STDMETHODCALLTYPE h11_cl_ar(void *s) { return (ULONG)InterlockedIncrement(&((H11Close *)s)->refs); }
static ULONG STDMETHODCALLTYPE h11_cl_rel(void *s) { return (ULONG)InterlockedDecrement(&((H11Close *)s)->refs); }

/* Sparse tear-off sub-objects: ReadAsync/WriteAsync/FlushAsync/Close intentionally NULL */
static const H11InVtbl g_h11_in_vtbl = { h11_sub_qi, h11_in_ar, h11_in_rel, NULL, NULL, NULL, NULL };
static const H11OutVtbl g_h11_out_vtbl = { h11_sub_qi, h11_out_ar, h11_out_rel, NULL, NULL, NULL, NULL, NULL };
static const H11CloseVtbl g_h11_cl_vtbl = { h11_sub_qi, h11_cl_ar, h11_cl_rel, NULL, NULL, NULL, NULL };

static HRESULT STDMETHODCALLTYPE h11_ras_qi(void *s, REFIID r, void **o)
{
    H11Ras *ras = (H11Ras *)s;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &MY_IID_IRandomAccessStream)) {
        InterlockedIncrement(&ras->refs); *o = ras; return S_OK;
    }
    if (IsEqualIID(r, &MY_IID_IInputStream) && ras->in_obj) {
        InterlockedIncrement(&ras->in_obj->refs); *o = ras->in_obj; return S_OK;
    }
    if (IsEqualIID(r, &MY_IID_IOutputStream)) {
        if (ras->av_on_out_qi) trigger_guest_av();
        if (ras->out_obj) { InterlockedIncrement(&ras->out_obj->refs); *o = ras->out_obj; return S_OK; }
    }
    if (IsEqualIID(r, &MY_IID_IClosable) && ras->close_obj) {
        if (ras->arm_av_on_rel_after_close_qi) { ras->arm_av_on_rel_after_close_qi = 0; ras->av_on_rel = 1; }
        InterlockedIncrement(&ras->close_obj->refs); *o = ras->close_obj; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h11_ras_ar(void *s) { return (ULONG)InterlockedIncrement(&((H11Ras *)s)->refs); }
static ULONG STDMETHODCALLTYPE h11_ras_rel(void *s)
{
    H11Ras *ras = (H11Ras *)s;
    ULONG r = (ULONG)InterlockedDecrement(&ras->refs);
    if (ras->av_on_rel) { ras->av_on_rel = 0; trigger_guest_av(); }
    return r;
}
static HRESULT STDMETHODCALLTYPE h11_ras_clone(void *s, void **o) { (void)s; *o = NULL; return E_NOTIMPL; }

/* Sparse RAS: get_Size, Seek, etc. intentionally NULL */
static const H11RasVtbl g_h11_ras_vtbl = { h11_ras_qi, h11_ras_ar, h11_ras_rel, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, h11_ras_clone, NULL, NULL };

typedef struct IRefStat_t {
    struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AR)(void *);
        ULONG (STDMETHODCALLTYPE *Rel)(void *);
        HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
        HRESULT (STDMETHODCALLTYPE *GetName)(void *, MY_HSTRING *);
        HRESULT (STDMETHODCALLTYPE *GetTrust)(void *, int *);
        HRESULT (STDMETHODCALLTYPE *CreateFromFile)(void *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *CreateFromUri)(void *, void *, void **);
        HRESULT (STDMETHODCALLTYPE *CreateFromStream)(void *, void *, void **);
    } *lpVtbl;
} IRefStat_t;

typedef struct IRefObj_t {
    struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AR)(void *);
        ULONG (STDMETHODCALLTYPE *Rel)(void *);
        HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
        HRESULT (STDMETHODCALLTYPE *GetName)(void *, MY_HSTRING *);
        HRESULT (STDMETHODCALLTYPE *GetTrust)(void *, int *);
        HRESULT (STDMETHODCALLTYPE *OpenReadAsync)(void *, void **);
    } *lpVtbl;
} IRefObj_t;

typedef struct IOpObj_t {
    struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG (STDMETHODCALLTYPE *AR)(void *);
        ULONG (STDMETHODCALLTYPE *Rel)(void *);
        HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
        HRESULT (STDMETHODCALLTYPE *GetName)(void *, MY_HSTRING *);
        HRESULT (STDMETHODCALLTYPE *GetTrust)(void *, int *);
        HRESULT (STDMETHODCALLTYPE *put_Completed)(void *, void *);
        HRESULT (STDMETHODCALLTYPE *get_Completed)(void *, void **);
        HRESULT (STDMETHODCALLTYPE *GetResults)(void *, void **);
    } *lpVtbl;
} IOpObj_t;

static void test_h13w11_windows_storage_ras(void)
{
    HMODULE hCom = LoadLibraryA("combase.dll");
    CHECK(hCom != NULL);
    if (!hCom) return;
    typedef HRESULT (WINAPI *pWinCreateStr)(LPCWSTR, UINT32, MY_HSTRING *);
    typedef HRESULT (WINAPI *pWinDelStr)(MY_HSTRING);
    typedef HRESULT (WINAPI *pRoGetAF)(MY_HSTRING, REFIID, void **);
    pWinCreateStr fnCS = (pWinCreateStr)GetProcAddress(hCom, "WindowsCreateString");
    pWinDelStr fnDS = (pWinDelStr)GetProcAddress(hCom, "WindowsDeleteString");
    pRoGetAF fnAF = (pRoGetAF)GetProcAddress(hCom, "RoGetActivationFactory");
    CHECK(fnCS && fnDS && fnAF);
    if (!fnCS || !fnDS || !fnAF) { FreeLibrary(hCom); return; }

    MY_HSTRING hs = NULL;
    static const WCHAR kCls[] = L"Windows.Storage.Streams.RandomAccessStreamReference";
    CHECKHR(fnCS(kCls, (UINT32)(sizeof(kCls) / sizeof(WCHAR) - 1), &hs), S_OK);
    IRefStat_t *stat = NULL;
    CHECKHR(fnAF(hs, &MY_IID_IRandomAccessStreamRefStat, (void **)&stat), S_OK);
    fnDS(hs);
    if (!stat) { FreeLibrary(hCom); return; }

    /* Case A: SEH unwind in QI(IOutputStream) inside RasWithContentTypeObj::create must NOT leak inner or inner_in */
    {
        H11In in_obj = { &g_h11_in_vtbl, 1 };
        H11Out out_obj = { &g_h11_out_vtbl, 1 };
        H11Close cl_obj = { &g_h11_cl_vtbl, 1 };
        H11Ras ras = { &g_h11_ras_vtbl, 1, &in_obj, &out_obj, &cl_obj, 1, 0, 0 };

        IRefObj_t *ref = NULL;
        CHECKHR(stat->lpVtbl->CreateFromStream(stat, &ras, (void **)&ref), S_OK);
        CHECK(ref != NULL);
        if (ref) {
            LONG pre_ras_refs = ras.refs;
            IOpObj_t *op = NULL;
            VehFrame vf;
            memset(&vf, 0, sizeof(vf));
            TlsSetValue(g_veh_tls, &vf);
            if (setjmp(vf.jb) == 0) {
                vf.armed = 1;
                ref->lpVtbl->OpenReadAsync(ref, (void **)&op);
                vf.armed = 0;
                CHECK(0 && "H13W-11 Case A expected unwind in QI(IOutputStream)");
            }
            TlsSetValue(g_veh_tls, NULL);
            CHECK(in_obj.refs == 1);
            CHECK(ras.refs == pre_ras_refs);
            ref->lpVtbl->Rel(ref);
        }
        CHECK(ras.refs == 1);
        CHECK(in_obj.refs == 1);
    }

    /* Case A2 (R1-3): SEH unwind in opened->Release() after RasWithContentTypeObj::create succeeds must NOT leak wrapped */
    {
        H11In in_obj = { &g_h11_in_vtbl, 1 };
        H11Out out_obj = { &g_h11_out_vtbl, 1 };
        H11Close cl_obj = { &g_h11_cl_vtbl, 1 };
        H11Ras ras = { &g_h11_ras_vtbl, 1, &in_obj, &out_obj, &cl_obj, 0, 1, 0 };

        IRefObj_t *ref = NULL;
        CHECKHR(stat->lpVtbl->CreateFromStream(stat, &ras, (void **)&ref), S_OK);
        if (ref) {
            LONG pre_ras_refs = ras.refs;
            IOpObj_t *op = NULL;
            VehFrame vf;
            memset(&vf, 0, sizeof(vf));
            TlsSetValue(g_veh_tls, &vf);
            if (setjmp(vf.jb) == 0) {
                vf.armed = 1;
                ref->lpVtbl->OpenReadAsync(ref, (void **)&op);
                vf.armed = 0;
                CHECK(0 && "H13W-11 Case A2 expected unwind in opened->Release()");
            }
            TlsSetValue(g_veh_tls, NULL);
            CHECK(in_obj.refs == 1);
            CHECK(out_obj.refs == 1);
            CHECK(cl_obj.refs == 1);
            CHECK(ras.refs == pre_ras_refs);
            ref->lpVtbl->Rel(ref);
        }
        CHECK(ras.refs == 1);
    }

    /* Case B: Sparse tear-offs with NULL method slots return FAILED(hr) instead of crashing */
    {
        H11In in_obj = { &g_h11_in_vtbl, 1 };
        H11Out out_obj = { &g_h11_out_vtbl, 1 };
        H11Close cl_obj = { &g_h11_cl_vtbl, 1 };
        H11Ras ras = { &g_h11_ras_vtbl, 1, &in_obj, &out_obj, &cl_obj, 0, 0, 0 };

        IRefObj_t *ref = NULL;
        CHECKHR(stat->lpVtbl->CreateFromStream(stat, &ras, (void **)&ref), S_OK);
        if (ref) {
            IOpObj_t *op = NULL;
            CHECKHR(ref->lpVtbl->OpenReadAsync(ref, (void **)&op), S_OK);
            if (op) {
                IUnknown *ct_ras = NULL;
                CHECKHR(op->lpVtbl->GetResults(op, (void **)&ct_ras), S_OK);
                if (ct_ras) {
                    H11Ras *w_ras = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(ct_ras, &MY_IID_IRandomAccessStream, (void **)&w_ras)) && w_ras) {
                        uint64_t sz = 0;
                        CHECK(FAILED(w_ras->lpVtbl->get_Size(w_ras, &sz)));
                        CHECK(FAILED(w_ras->lpVtbl->Seek(w_ras, 0)));
                        w_ras->lpVtbl->Rel(w_ras);
                    } else { CHECK(0 && "QI IRandomAccessStream failed"); }

                    H11In *w_in = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(ct_ras, &MY_IID_IInputStream, (void **)&w_in)) && w_in) {
                        void *dum = NULL;
                        CHECK(FAILED(w_in->lpVtbl->ReadAsync(w_in, NULL, 0, 0, &dum)));
                        w_in->lpVtbl->Rel(w_in);
                    }
                    H11Out *w_out = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(ct_ras, &MY_IID_IOutputStream, (void **)&w_out)) && w_out) {
                        void *dum = NULL;
                        CHECK(FAILED(w_out->lpVtbl->WriteAsync(w_out, NULL, &dum)));
                        CHECK(FAILED(w_out->lpVtbl->FlushAsync(w_out, &dum)));
                        w_out->lpVtbl->Rel(w_out);
                    }
                    H11Close *w_cl = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(ct_ras, &MY_IID_IClosable, (void **)&w_cl)) && w_cl) {
                        CHECK(FAILED(w_cl->lpVtbl->Close(w_cl)));
                        w_cl->lpVtbl->Rel(w_cl);
                    }
                    IUnknown_Release(ct_ras);
                }
                op->lpVtbl->Rel(op);
            }
            ref->lpVtbl->Rel(ref);
        }
        CHECK(ras.refs == 1);
        CHECK(in_obj.refs == 1);
        CHECK(out_obj.refs == 1);
        CHECK(cl_obj.refs == 1);
    }

    stat->lpVtbl->Rel(stat);
    FreeLibrary(hCom);
}

/* ================================================================== H13W-12 + H13W-15: propsys factories & PropSetStoreAdapter */

typedef struct H12EnumProps {
    const IEnumSTATPROPSTGVtbl *lpVtbl;
    LONG refs;
    int av_on_next;
    int av_after;
    PROPID propid_val;
    DWORD rem;
    IPropertyStore *reent_release;
} H12EnumProps;

static HRESULT STDMETHODCALLTYPE h12ep_qi(IEnumSTATPROPSTG *s, REFIID r, void **o) { (void)s;(void)r;*o=NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE h12ep_ar(IEnumSTATPROPSTG *s) { return (ULONG)InterlockedIncrement(&((H12EnumProps *)s)->refs); }
static ULONG STDMETHODCALLTYPE h12ep_rel(IEnumSTATPROPSTG *s) { return (ULONG)InterlockedDecrement(&((H12EnumProps *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h12ep_next(IEnumSTATPROPSTG *s, ULONG celt, STATPROPSTG *rg, ULONG *fetched)
{
    H12EnumProps *e = (H12EnumProps *)s;
    (void)celt;
    if (e->reent_release) {
        IPropertyStore *drop = e->reent_release;
        e->reent_release = NULL;
        IPropertyStore_Release(drop);
    }
    if (e->av_on_next) {
        if (e->av_after > 0) e->av_after--;
        else trigger_guest_av();
    }
    if (!e->rem) {
        if (fetched) *fetched = 0;
        return S_FALSE;
    }
    e->rem--;
    memset(rg, 0, sizeof(*rg));
    rg->propid = e->propid_val;
    rg->vt = VT_UI4;
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h12ep_skip(IEnumSTATPROPSTG *s, ULONG c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12ep_reset(IEnumSTATPROPSTG *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE h12ep_clone(IEnumSTATPROPSTG *s, IEnumSTATPROPSTG **o) { (void)s;*o=NULL; return E_NOTIMPL; }
static const IEnumSTATPROPSTGVtbl g_h12ep_vtbl = { h12ep_qi, h12ep_ar, h12ep_rel, h12ep_next, h12ep_skip, h12ep_reset, h12ep_clone };

typedef struct H12PropStg {
    const IPropertyStorageVtbl *lpVtbl;
    LONG refs;
    H12EnumProps *ep;
} H12PropStg;

static HRESULT STDMETHODCALLTYPE h12ps_qi(IPropertyStorage *s, REFIID r, void **o) { (void)s;(void)r;*o=NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE h12ps_ar(IPropertyStorage *s) { return (ULONG)InterlockedIncrement(&((H12PropStg *)s)->refs); }
static ULONG STDMETHODCALLTYPE h12ps_rel(IPropertyStorage *s) { return (ULONG)InterlockedDecrement(&((H12PropStg *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h12ps_rm(IPropertyStorage *s, ULONG c, const PROPSPEC *ps, PROPVARIANT *pv) { (void)s;(void)c;(void)ps;(void)pv; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE h12ps_wm(IPropertyStorage *s, ULONG c, const PROPSPEC *ps, const PROPVARIANT *pv, PROPID m) { (void)s;(void)c;(void)ps;(void)pv;(void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12ps_dm(IPropertyStorage *s, ULONG c, const PROPSPEC *ps) { (void)s;(void)c;(void)ps; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12ps_rpn(IPropertyStorage *s, ULONG c, const PROPID *p, LPOLESTR *n) { (void)s;(void)c;(void)p;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12ps_wpn(IPropertyStorage *s, ULONG c, const PROPID *p, const LPOLESTR *n) { (void)s;(void)c;(void)p;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12ps_dpn(IPropertyStorage *s, ULONG c, const PROPID *p) { (void)s;(void)c;(void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12ps_commit(IPropertyStorage *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE h12ps_revert(IPropertyStorage *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE h12ps_enum(IPropertyStorage *s, IEnumSTATPROPSTG **out)
{
    H12PropStg *ps = (H12PropStg *)s;
    IEnumSTATPROPSTG_AddRef((IEnumSTATPROPSTG *)ps->ep);
    *out = (IEnumSTATPROPSTG *)ps->ep;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h12ps_settimes(IPropertyStorage *s, const FILETIME *a, const FILETIME *b, const FILETIME *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12ps_setcls(IPropertyStorage *s, REFCLSID c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12ps_stat(IPropertyStorage *s, STATPROPSETSTG *st) { (void)s;(void)st; return E_NOTIMPL; }
static const IPropertyStorageVtbl g_h12ps_vtbl = {
    h12ps_qi, h12ps_ar, h12ps_rel, h12ps_rm, h12ps_wm, h12ps_dm, h12ps_rpn, h12ps_wpn, h12ps_dpn,
    h12ps_commit, h12ps_revert, h12ps_enum, h12ps_settimes, h12ps_setcls, h12ps_stat
};

typedef struct H12EnumSets {
    const IEnumSTATPROPSETSTGVtbl *lpVtbl;
    LONG refs;
    DWORD rem;
} H12EnumSets;

static HRESULT STDMETHODCALLTYPE h12es_qi(IEnumSTATPROPSETSTG *s, REFIID r, void **o) { (void)s;(void)r;*o=NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE h12es_ar(IEnumSTATPROPSETSTG *s) { return (ULONG)InterlockedIncrement(&((H12EnumSets *)s)->refs); }
static ULONG STDMETHODCALLTYPE h12es_rel(IEnumSTATPROPSETSTG *s) { return (ULONG)InterlockedDecrement(&((H12EnumSets *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h12es_next(IEnumSTATPROPSETSTG *s, ULONG celt, STATPROPSETSTG *rg, ULONG *fetched)
{
    H12EnumSets *e = (H12EnumSets *)s;
    (void)celt;
    if (!e->rem) {
        if (fetched) *fetched = 0;
        return S_FALSE;
    }
    e->rem--;
    memset(rg, 0, sizeof(*rg));
    rg->fmtid = MY_FMTID_Test;
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h12es_skip(IEnumSTATPROPSETSTG *s, ULONG c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12es_reset(IEnumSTATPROPSETSTG *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE h12es_clone(IEnumSTATPROPSETSTG *s, IEnumSTATPROPSETSTG **o) { (void)s;*o=NULL; return E_NOTIMPL; }
static const IEnumSTATPROPSETSTGVtbl g_h12es_vtbl = { h12es_qi, h12es_ar, h12es_rel, h12es_next, h12es_skip, h12es_reset, h12es_clone };

typedef struct H12Pss {
    const IPropertySetStorageVtbl *lpVtbl;
    LONG refs;
    H12EnumSets *es;
    H12PropStg *ps;
} H12Pss;

static HRESULT STDMETHODCALLTYPE h12pss_qi(IPropertySetStorage *s, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPropertySetStorage)) {
        InterlockedIncrement(&((H12Pss *)s)->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h12pss_ar(IPropertySetStorage *s) { return (ULONG)InterlockedIncrement(&((H12Pss *)s)->refs); }
static ULONG STDMETHODCALLTYPE h12pss_rel(IPropertySetStorage *s) { return (ULONG)InterlockedDecrement(&((H12Pss *)s)->refs); }
static HRESULT STDMETHODCALLTYPE h12pss_create(IPropertySetStorage *s, REFFMTID f, const CLSID *c, DWORD fl, DWORD m, IPropertyStorage **o) { (void)s;(void)f;(void)c;(void)fl;(void)m;*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12pss_open(IPropertySetStorage *s, REFFMTID f, DWORD m, IPropertyStorage **o)
{
    H12Pss *pss = (H12Pss *)s;
    (void)f; (void)m;
    IPropertyStorage_AddRef((IPropertyStorage *)pss->ps);
    *o = (IPropertyStorage *)pss->ps;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h12pss_del(IPropertySetStorage *s, REFFMTID f) { (void)s;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h12pss_enum(IPropertySetStorage *s, IEnumSTATPROPSETSTG **o)
{
    H12Pss *pss = (H12Pss *)s;
    IEnumSTATPROPSETSTG_AddRef((IEnumSTATPROPSETSTG *)pss->es);
    *o = (IEnumSTATPROPSETSTG *)pss->es;
    return S_OK;
}
static const IPropertySetStorageVtbl g_h12pss_vtbl = { h12pss_qi, h12pss_ar, h12pss_rel, h12pss_create, h12pss_open, h12pss_del, h12pss_enum };

static void test_h13w12_propsys_factory_and_adapter(void)
{
    /* Case A: MemStoreFactory & PropSystemFactory CreateInstance bad out/riid probes (via propsys!DllGetClassObject) */
    HMODULE hProp = LoadLibraryA("propsys.dll");
    CHECK(hProp != NULL);
    typedef HRESULT (WINAPI *pDllGetClassObject)(REFCLSID, REFIID, void **);
    pDllGetClassObject fnDGCO = hProp ? (pDllGetClassObject)GetProcAddress(hProp, "DllGetClassObject") : NULL;
    CHECK(fnDGCO != NULL);
    const CLSID *clsids[2] = { &MY_CLSID_InMemoryPropertyStore, &MY_CLSID_PropertySystem };
    for (int i = 0; fnDGCO && i < 2; i++) {
        IClassFactory *cf = NULL;
        CHECKHR(fnDGCO(clsids[i], &IID_IClassFactory, (void **)&cf), S_OK);
        if (cf) {
            void *out = (void *)0x1234;
            CHECKHR(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)g_noaccess), E_POINTER);
            CHECKHR(IClassFactory_CreateInstance(cf, NULL, (REFIID)g_noaccess, &out), E_INVALIDARG);
            CHECK(out == NULL);
            /* Valid creation + QI smoke (H13W-15) */
            IUnknown *u = NULL;
            CHECKHR(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&u), S_OK);
            CHECK(u != NULL);
            if (u) IUnknown_Release(u);
            IClassFactory_Release(cf);
        }
    }
    if (hProp) FreeLibrary(hProp);

    /* Case B: PropSetStoreAdapter uncapped >65536 enumeration, SEH unwind after >=1 key, and SelfPin */
    H12EnumProps ep = { &g_h12ep_vtbl, 1, 0, 0, 2, 70000, NULL };
    H12PropStg ps = { &g_h12ps_vtbl, 1, &ep };
    H12EnumSets es = { &g_h12es_vtbl, 1, 1 };
    H12Pss pss = { &g_h12pss_vtbl, 1, &es, &ps };

    IPropertyStore *store = NULL;
    CHECKHR(PSCreatePropertyStoreFromPropertySetStorage((IPropertySetStorage *)&pss, STGM_READ, &IID_IPropertyStore, (void **)&store), S_OK);
    CHECK(store != NULL);
    if (store) {
        /* 1. Uncapped (>65536) enumerators must collect all 70000 keys with zero ref leaks */
        DWORD cnt = 0;
        CHECKHR(IPropertyStore_GetCount(store, &cnt), S_OK);
        CHECK(cnt == 70000);
        CHECK(es.refs == 1);
        CHECK(ps.refs == 1);
        CHECK(ep.refs == 1);

        /* 1b: >65536 props with propid=0 (skipped) must finish cleanly with cnt == 0 and zero ref leaks */
        es.rem = 1;
        ep.rem = 70000;
        ep.propid_val = 0;
        cnt = 99;
        CHECKHR(IPropertyStore_GetCount(store, &cnt), S_OK);
        CHECK(cnt == 0);
        CHECK(es.refs == 1);
        CHECK(ps.refs == 1);
        CHECK(ep.refs == 1);
        ep.propid_val = 2;

        /* 2. SEH unwind inside enum_props->Next AFTER >=1 key is collected must not leak keys buffer or COM refs */
        es.rem = 1;
        ep.rem = 10;
        ep.av_on_next = 1;
        ep.av_after = 3;
        VehFrame vf;
        memset(&vf, 0, sizeof(vf));
        TlsSetValue(g_veh_tls, &vf);
        if (setjmp(vf.jb) == 0) {
            vf.armed = 1;
            IPropertyStore_GetCount(store, &cnt);
            vf.armed = 0;
            CHECK(0 && "H13W-12 expected unwind in enum_props->Next");
        }
        TlsSetValue(g_veh_tls, NULL);
        ep.av_on_next = 0;
        ep.av_after = 0;
        CHECK(es.refs == 1);
        CHECK(ps.refs == 1);
        CHECK(ep.refs == 1);

        /* 3. Re-entrant Release during GetCount must not UAF (SelfPin keeps adapter alive until return) */
        es.rem = 1;
        ep.rem = 2;
        ep.reent_release = store;
        cnt = 0;
        CHECKHR(IPropertyStore_GetCount(store, &cnt), S_OK);
        CHECK(cnt == 2);
        CHECK(ep.reent_release == NULL);
        CHECK(es.refs == 1);
        CHECK(ps.refs == 1);
        CHECK(ep.refs == 1);
    }
    CHECK(pss.refs == 1);
}

/* ================================================================== H13W-14 + H13W-15: urlmon factories & QI smoke */

static void test_h13w14_15_factories_and_qi(void)
{
    IUnknown *u = NULL;
    CHECKHR(CoCreateInstance(&CLSID_StdURLMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&u), S_OK);
    if (u) IUnknown_Release(u);
    u = NULL;
    CHECKHR(CoCreateInstance(&CLSID_InternetSecurityManager, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetSecurityManager, (void **)&u), S_OK);
    if (u) IUnknown_Release(u);
    u = NULL;
    CHECKHR(CoCreateInstance(&CLSID_InternetZoneManager, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetZoneManager, (void **)&u), S_OK);
    if (u) IUnknown_Release(u);
}

int main(void)
{
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL);
    g_veh_tls = TlsAlloc();
    CHECK(g_veh_tls != TLS_OUT_OF_INDEXES);
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(vh != NULL);

    CHECKHR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);

    test_h13w3_urlmon_binding_unwind();
    test_h13w4_agileref_deadlock_and_leaks();
    test_h13w8_urlmon_probes_and_unwind();
    test_h13w11_windows_storage_ras();
    test_h13w12_propsys_factory_and_adapter();
    test_h13w14_15_factories_and_qi();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_veh_tls != TLS_OUT_OF_INDEXES) TlsFree(g_veh_tls);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (fails) {
        printf("TEST_H13_W9B2_URL_SH_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H13_W9B2_URL_SH_1440 OK\n");
    return 0;
}
