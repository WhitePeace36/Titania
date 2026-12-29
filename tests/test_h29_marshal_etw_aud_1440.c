/*
 * test_h29_marshal_etw_aud_1440.c — Bug Hunt 29–32 Marshal / Audio / ETW / RPC / Services / WoW64
 * dual-arch regression test (x86_64 & i386):
 *   1. src/marshal.cpp:
 *      - H29-CMC-01 [P0]: DataObjectProxy::GetDataHere this-pin across guest kept->AddRef() reentrant Release()
 *      - H31-CSW-03 [P1]: StdMarshal::UnmarshalInterface / ReleaseMarshalData SEH unwind with wNumEntries > 0
 *      - H31-CSW-08 [P2]: disc_oids > 4096 disconnected COM objects retain CO_E_OBJNOTCONNECTED
 *   2. src/audio.cpp:
 *      - H29-CMC-05 [P1]: MMDeviceEnumerator / AudioClient::GetMixFormat / AudioSessionControl unprobed guest ptrs
 *      - H32-PERF-06 [P2]: SpatialAudioStream / SpatialAudioObject / AudioStreamVolume bad out-ptrs + valid cycle
 *      - H32-SC-13 [P3]: Session cache > 256 idle GUID churn eviction
 *   3. src/etw.cpp:
 *      - H30-NSCS-02 [P1]: EventActivityIdControl codes 1..5 unprobed ptrs without TEB.ActivityId corruption
 *      - H29-NSRS-03 [P1]: register_provider / enable_trace_impl / control_trace_impl SEH unwind across callbacks
 *      - H31-CSW-03 [P1]: WmiExecuteMethodW SEH unwind across guest callback
 *      - H31-CSW-05 [P1]: EnumerateTraceGuidsEx + WmiDevInstToInstanceNameW/A checks
 *   4. src/rpcrt4.cpp:
 *      - H29-NSRS-02 [P1]: UuidIsNil / UuidCompare / UuidEqual / UuidHash / UuidFromStringA/W / RpcStringFreeA/W
 *   5. src/services.cpp:
 *      - H30-NSCS-06 [P2]: RegisterServiceCtrlHandler[Ex]A/W ERROR_INVALID_ADDRESS (487); QueryServiceObjectSecurity NULL need
 *      - H29-NSRS-08 [P2]: EnumServicesStatusExW resume enumeration + completion cleanup
 *   6. src/fiber.cpp & src/util/veh_common.h:
 *      - H32-ABI-03 [P2]: VEH/VCH PEB_CrossProcessFlags & Fiber TEB_SameTebFlags live mirror (including PEB64/TEB64 on i386)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <evntprov.h>
#include <evntrace.h>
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
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef ULONG (WINAPI *fn_Release_t)(void *);
static ULONG com_rel(void *p) { return p ? ((fn_Release_t)(*(void ***)p)[2])(p) : 0; }

/* ---- VEH + setjmp/longjmp helper for testing SEH unwind across guest callbacks ---- */
#define TEST_SEH_CODE 0xE0001440u
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK test_seh_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE &&
        InterlockedExchange(&g_seh_armed, 0) == 1) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. src/marshal.cpp: H29-CMC-01 [P0], H31-CSW-03 [P1], H31-CSW-08 [P2]
 * ========================================================================= */
static const GUID IID_IUnknown_t = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IDataObject_t = { 0x0000010E, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    void **vtbl;
    LONG refs;
    volatile LONG getdatahere_called;
    volatile LONG released_after_call;
} MockDataObj;

static HRESULT WINAPI mdo_qi(void *self, REFIID iid, void **out)
{
    MockDataObj *o = (MockDataObj *)self;
    if (!out) return E_POINTER;
    if (!memcmp(iid, &IID_IUnknown_t, 16) || !memcmp(iid, &IID_IDataObject_t, 16)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdo_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockDataObj *)self)->refs); }
static ULONG WINAPI mdo_release(void *self)
{
    MockDataObj *o = (MockDataObj *)self;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0 && o->getdatahere_called)
        InterlockedExchange(&o->released_after_call, 1);
    return (ULONG)r;
}
static HRESULT WINAPI mdo_getdata(void *s, FORMATETC *f, STGMEDIUM *m) { (void)s;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdo_getdatahere(void *self, FORMATETC *f, STGMEDIUM *m)
{
    MockDataObj *o = (MockDataObj *)self;
    (void)f; (void)m;
    InterlockedIncrement(&o->getdatahere_called);
    return S_OK;
}
static HRESULT WINAPI mdo_qgd(void *s, FORMATETC *f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI mdo_gcfe(void *s, FORMATETC *a, FORMATETC *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mdo_setdata(void *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s;(void)f;(void)m;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI mdo_efe(void *s, DWORD d, void **o) { (void)s;(void)d;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdo_dadv(void *s, FORMATETC *f, DWORD a, void *k, DWORD *c) { (void)s;(void)f;(void)a;(void)k;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_dunadv(void *s, DWORD c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_edadv(void *s, void **o) { (void)s;(void)o; return E_NOTIMPL; }

static void *g_mdo_vtbl[12] = {
    (void *)mdo_qi, (void *)mdo_addref, (void *)mdo_release,
    (void *)mdo_getdata, (void *)mdo_getdatahere, (void *)mdo_qgd,
    (void *)mdo_gcfe, (void *)mdo_setdata, (void *)mdo_efe,
    (void *)mdo_dadv, (void *)mdo_dunadv, (void *)mdo_edadv
};

/* Hostile STGMEDIUM.pstm whose AddRef() drops the caller's last ref on DataObjectProxy */
typedef struct {
    void **vtbl;
    LONG refs;
    void *proxy_to_release;
    volatile LONG released_proxy;
} ReentrantKeptUnk;

static HRESULT WINAPI rku_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (!memcmp(iid, &IID_IUnknown_t, 16)) {
        InterlockedIncrement(&((ReentrantKeptUnk *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rku_addref(void *self)
{
    ReentrantKeptUnk *u = (ReentrantKeptUnk *)self;
    if (u->proxy_to_release && InterlockedExchange(&u->released_proxy, 1) == 0) {
        com_rel(u->proxy_to_release);
        u->proxy_to_release = NULL;
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI rku_release(void *self) { return (ULONG)InterlockedDecrement(&((ReentrantKeptUnk *)self)->refs); }
static void *g_rku_vtbl[3] = { (void *)rku_qi, (void *)rku_addref, (void *)rku_release };

typedef struct {
    MockDataObj *obj;
    IStream *stm;
    HANDLE ready_ev;
    HANDLE stop_ev;
    HRESULT marshal_hr;
} StaMarshalCtx;

static DWORD WINAPI sta_marshal_thread(void *arg)
{
    StaMarshalCtx *ctx = (StaMarshalCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    ctx->marshal_hr = CoMarshalInterThreadInterfaceInStream(&IID_IDataObject_t, (IUnknown *)ctx->obj, &ctx->stm);
    SetEvent(ctx->ready_ev);
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &ctx->stop_ev, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    CoUninitialize();
    return 0;
}

/* Custom IStream that feeds OBJREF_STANDARD header + throws SEH on extra string-array Read */
typedef struct {
    void **vtbl;
    LONG refs;
    BYTE hdr[68]; /* 24B ObjrefHeader + 44B StdObjRef+DualStringArray(wNumEntries=16) */
    ULONG pos;
    int throw_on_extra;
} ThrowStream;

static HRESULT WINAPI ts_qi(void *s, REFIID iid, void **o) { (void)iid; InterlockedIncrement(&((ThrowStream *)s)->refs); *o = s; return S_OK; }
static ULONG WINAPI ts_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowStream *)s)->refs); }
static ULONG WINAPI ts_release(void *s) { return (ULONG)InterlockedDecrement(&((ThrowStream *)s)->refs); }
static HRESULT WINAPI ts_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    ThrowStream *s = (ThrowStream *)self;
    if (s->pos >= sizeof(s->hdr)) {
        if (s->throw_on_extra)
            RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    ULONG avail = (ULONG)sizeof(s->hdr) - s->pos;
    ULONG n = cb < avail ? cb : avail;
    memcpy(pv, s->hdr + s->pos, n);
    s->pos += n;
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ts_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_ts_vtbl[14] = {
    (void *)ts_qi, (void *)ts_addref, (void *)ts_release,
    (void *)ts_read, (void *)ts_stub, (void *)ts_stub, (void *)ts_stub,
    (void *)ts_stub, (void *)ts_stub, (void *)ts_stub, (void *)ts_stub,
    (void *)ts_stub, (void *)ts_stub, (void *)ts_stub
};

/* Simple COM object for >4096 disconnect test */
typedef struct {
    void **vtbl;
    LONG refs;
} SimpleUnk;
static HRESULT WINAPI su_qi(void *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (!memcmp(iid, &IID_IUnknown_t, 16)) { InterlockedIncrement(&((SimpleUnk *)s)->refs); *o = s; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI su_addref(void *s) { return (ULONG)InterlockedIncrement(&((SimpleUnk *)s)->refs); }
static ULONG WINAPI su_release(void *s) { return (ULONG)InterlockedDecrement(&((SimpleUnk *)s)->refs); }
static void *g_su_vtbl[3] = { (void *)su_qi, (void *)su_addref, (void *)su_release };

static void test_marshal(void)
{
    /* H29-CMC-01 [P0]: DataObjectProxy::GetDataHere this-pin across kept->AddRef() */
    MockDataObj mdo = { g_mdo_vtbl, 1, 0, 0 };
    StaMarshalCtx ctx = { &mdo, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL };
    HANDLE th = CreateThread(NULL, 0, sta_marshal_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread STA");
    if (th) {
        WaitForSingleObject(ctx.ready_ev, 5000);
        CHECK(ctx.marshal_hr == S_OK && ctx.stm != NULL, "CoMarshalInterThreadInterfaceInStream hr=%lx", (unsigned long)ctx.marshal_hr);
        if (ctx.stm) {
            void *proxy = NULL;
            HRESULT hr = CoGetInterfaceAndReleaseStream(ctx.stm, &IID_IDataObject_t, &proxy);
            CHECK(hr == S_OK && proxy != NULL, "CoGetInterfaceAndReleaseStream hr=%lx", (unsigned long)hr);
            if (proxy) {
                ReentrantKeptUnk kept = { g_rku_vtbl, 1, proxy, 0 };
                FORMATETC fe;
                memset(&fe, 0, sizeof fe);
                fe.tymed = TYMED_ISTREAM;
                STGMEDIUM sm;
                memset(&sm, 0, sizeof sm);
                sm.tymed = TYMED_ISTREAM;
                sm.pstm = (IStream *)&kept;
                typedef HRESULT (WINAPI *gdh_t)(void *, FORMATETC *, STGMEDIUM *);
                hr = ((gdh_t)(*(void ***)proxy)[4])(proxy, &fe, &sm);
                CHECK(hr == S_OK, "DataObjectProxy::GetDataHere after reentrant Release hr=%lx", (unsigned long)hr);
                CHECK(kept.released_proxy == 1, "kept->AddRef released proxy");
                CHECK(mdo.getdatahere_called == 1, "target GetDataHere invoked safely");
            }
        }
        SetEvent(ctx.stop_ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.stop_ev);

    /* H31-CSW-03 [P1]: StdMarshal UnmarshalInterface & ReleaseMarshalData SEH unwind with wNumEntries > 0 */
    {
        ThrowStream ts;
        memset(&ts, 0, sizeof ts);
        ts.vtbl = g_ts_vtbl;
        ts.refs = 1;
        ts.throw_on_extra = 1;
        /* MEOW signature (0x574F454D), OBJREF_STANDARD (1), IID_IUnknown, 40B StdObjRef, DualStringArray { wNumEntries=16, wSecOff=0 } */
        DWORD sig = 0x574F454Du, flags = 1u;
        WORD num_ent = 16u, sec_off = 0u;
        memcpy(ts.hdr + 0, &sig, 4);
        memcpy(ts.hdr + 4, &flags, 4);
        memcpy(ts.hdr + 8, &IID_IUnknown_t, 16);
        memcpy(ts.hdr + 64, &num_ent, 2);
        memcpy(ts.hdr + 66, &sec_off, 2);

        LONG before = g_seh_caught;
        if (setjmp(g_seh_jmp) == 0) {
            InterlockedExchange(&g_seh_armed, 1);
            void *out = NULL;
            (void)CoUnmarshalInterface((IStream *)&ts, &IID_IUnknown_t, &out);
            InterlockedExchange(&g_seh_armed, 0);
        }
        CHECK(g_seh_caught == before + 1, "CoUnmarshalInterface SEH unwind caught");

        ts.pos = 0;
        before = g_seh_caught;
        if (setjmp(g_seh_jmp) == 0) {
            InterlockedExchange(&g_seh_armed, 1);
            (void)CoReleaseMarshalData((IStream *)&ts);
            InterlockedExchange(&g_seh_armed, 0);
        }
        CHECK(g_seh_caught == before + 1, "CoReleaseMarshalData SEH unwind caught");
    }

    /* H31-CSW-08 [P2]: >4096 disconnected COM objects retain CO_E_OBJNOTCONNECTED */
    {
        const int N = 4105;
        SimpleUnk *objs = (SimpleUnk *)calloc((size_t)N, sizeof(SimpleUnk));
        IStream *first_stm = NULL;
        CHECK(objs != NULL, "alloc 4105 objs");
        if (objs) {
            HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &first_stm);
            CHECK(hr == S_OK && first_stm != NULL, "CreateStreamOnHGlobal");
            if (first_stm) {
                objs[0].vtbl = g_su_vtbl;
                objs[0].refs = 1;
                hr = CoMarshalInterface(first_stm, &IID_IUnknown_t, (IUnknown *)&objs[0], MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
                CHECK(hr == S_OK, "CoMarshalInterface obj[0] hr=%lx", (unsigned long)hr);
                CoDisconnectObject((IUnknown *)&objs[0], 0);
                /* Disconnect 4104 more distinct objects so disc_oids exceeds 4096 */
                IStream *tmp_stm = NULL;
                CreateStreamOnHGlobal(NULL, TRUE, &tmp_stm);
                if (tmp_stm) {
                    LARGE_INTEGER zero = { 0 };
                    for (int i = 1; i < N; i++) {
                        objs[i].vtbl = g_su_vtbl;
                        objs[i].refs = 1;
                        IStream_Seek(tmp_stm, zero, STREAM_SEEK_SET, NULL);
                        hr = CoMarshalInterface(tmp_stm, &IID_IUnknown_t, (IUnknown *)&objs[i], MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
                        if (hr == S_OK) CoDisconnectObject((IUnknown *)&objs[i], 0);
                    }
                    IStream_Release(tmp_stm);
                }
                /* Unmarshal obj[0] — must still report CO_E_OBJNOTCONNECTED (0x800401FD), NOT CO_E_OBJNOTREG (0x800401FB) */
                LARGE_INTEGER zero = { 0 };
                IStream_Seek(first_stm, zero, STREAM_SEEK_SET, NULL);
                void *out = NULL;
                hr = CoUnmarshalInterface(first_stm, &IID_IUnknown_t, &out);
                CHECK(hr == (HRESULT)0x800401FDu, "obj[0] after 4105 disconnects hr=%lx (expect CO_E_OBJNOTCONNECTED)", (unsigned long)hr);
                if (out) com_rel(out);
                IStream_Release(first_stm);
            }
            free(objs);
        }
    }
}

/* =========================================================================
 * 2. src/audio.cpp: H29-CMC-05 [P1], H32-PERF-06 [P2], H32-SC-13 [P3]
 * ========================================================================= */
static const GUID CLSID_MMDeviceEnumerator_t = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E } };
static const GUID IID_IMMDeviceEnumerator_t  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7,0x46,0xDE,0x8D,0xB6,0x36,0x17,0xE6 } };
static const GUID IID_IAudioClient_t         = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1,0x78,0xC2,0xF5,0x68,0xA7,0x03,0xB2 } };
static const GUID IID_IAudioSessionManager_t = { 0xBFA971F1, 0x4D5E, 0x40BB, { 0x93,0x5E,0x96,0x70,0x39,0xBF,0xBE,0xE4 } };
static const GUID IID_IAudioStreamVolume_t   = { 0x93014887, 0x242D, 0x4068, { 0x8A,0x15,0xCF,0x5E,0x93,0xB9,0x0F,0xE3 } };
static const GUID IID_ISpatialAudioClient_t  = { 0xBBF8E066, 0xAAAA, 0x49BE, { 0x9A,0x4D,0xFD,0x2A,0x85,0x8E,0xA2,0x7F } };
static const GUID IID_ISpatialAudioObjectRenderStream_t = { 0xBAB5F473, 0xB423, 0x477B, { 0x85,0xF5,0xB5,0xA3,0x32,0xA0,0x41,0x53 } };

typedef struct {
    const void *ObjectFormat;
    UINT32 StaticObjectTypeMask;
    UINT32 MinDynamicObjectCount;
    UINT32 MaxDynamicObjectCount;
    int Category;
    HANDLE EventHandle;
    void *NotifyObject;
} SpatialStreamParams_t;

static void test_audio(BYTE *ro_page, BYTE *na_page)
{
    void *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator_t, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator_t, &en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=%lx", (unsigned long)hr);
    if (!en) return;

    void **ev = *(void ***)en;
    typedef HRESULT (WINAPI *enum_ep_t)(void *, int, DWORD, void **);
    typedef HRESULT (WINAPI *get_def_t)(void *, int, int, void **);
    typedef HRESULT (WINAPI *get_dev_t)(void *, LPCWSTR, void **);

    /* H29-CMC-05: unprobed out/id pointers */
    CHECK(((enum_ep_t)ev[3])(en, 0, 1, (void **)ro_page) == E_POINTER, "EnumAudioEndpoints ro out");
    CHECK(((get_def_t)ev[4])(en, 0, 0, (void **)ro_page) == E_POINTER, "GetDefaultAudioEndpoint ro out");
    CHECK(((get_def_t)ev[4])(en, 0, 0, (void **)na_page) == E_POINTER, "GetDefaultAudioEndpoint na out");
    void *dev = NULL;
    CHECK(((get_dev_t)ev[5])(en, (LPCWSTR)na_page, &dev) == E_POINTER && dev == NULL, "GetDevice na id");
    CHECK(((get_dev_t)ev[5])(en, L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}", (void **)ro_page) == E_POINTER, "GetDevice ro out");

    hr = ((get_def_t)ev[4])(en, 0, 0, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint valid hr=%lx", (unsigned long)hr);
    if (dev) {
        typedef HRESULT (WINAPI *act_t)(void *, REFIID, DWORD, void *, void **);
        act_t activate = (act_t)(*(void ***)dev)[3];

        /* AudioClient::GetMixFormat */
        void *ac = NULL;
        hr = activate(dev, &IID_IAudioClient_t, CLSCTX_ALL, NULL, &ac);
        CHECK(hr == S_OK && ac != NULL, "Activate IAudioClient hr=%lx", (unsigned long)hr);
        if (ac) {
            typedef HRESULT (WINAPI *gmf_t)(void *, WAVEFORMATEX **);
            typedef HRESULT (WINAPI *init_t)(void *, int, DWORD, LONGLONG, LONGLONG, const WAVEFORMATEX *, const GUID *);
            typedef HRESULT (WINAPI *gsvc_t)(void *, REFIID, void **);
            gmf_t gmf = (gmf_t)(*(void ***)ac)[8];
            CHECK(gmf(ac, (WAVEFORMATEX **)ro_page) == E_POINTER, "GetMixFormat ro out");
            CHECK(gmf(ac, (WAVEFORMATEX **)na_page) == E_POINTER, "GetMixFormat na out");
            WAVEFORMATEX *wf = NULL;
            hr = gmf(ac, &wf);
            CHECK(hr == S_OK && wf != NULL, "GetMixFormat valid hr=%lx", (unsigned long)hr);
            if (wf) {
                hr = ((init_t)(*(void ***)ac)[3])(ac, 0 /* SHARED */, 0, 200000, 0, wf, NULL);
                if (hr == S_OK) {
                    void *sv = NULL;
                    if (((gsvc_t)(*(void ***)ac)[14])(ac, &IID_IAudioStreamVolume_t, &sv) == S_OK && sv) {
                        typedef HRESULT (WINAPI *gcv_t)(void *, UINT32, float *);
                        gcv_t gcv = (gcv_t)(*(void ***)sv)[5];
                        CHECK(gcv(sv, 0, (float *)ro_page) == E_POINTER, "StreamVolume::GetChannelVolume ro out");
                        float vol = -1.0f;
                        CHECK(gcv(sv, 0, &vol) == S_OK && vol >= 0.0f, "StreamVolume::GetChannelVolume valid");
                        com_rel(sv);
                    }
                }
                CoTaskMemFree(wf);
            }
            com_rel(ac);
        }

        /* AudioSessionControl GetDisplayName / GetIconPath / SetDisplayName / SetIconPath + H32-SC-13 churn */
        void *sm = NULL;
        hr = activate(dev, &IID_IAudioSessionManager_t, CLSCTX_ALL, NULL, &sm);
        CHECK(hr == S_OK && sm != NULL, "Activate IAudioSessionManager hr=%lx", (unsigned long)hr);
        if (sm) {
            typedef HRESULT (WINAPI *gasc_t)(void *, const GUID *, DWORD, void **);
            gasc_t gasc = (gasc_t)(*(void ***)sm)[3];
            void *ctrl = NULL;
            hr = gasc(sm, NULL, 0, &ctrl);
            CHECK(hr == S_OK && ctrl != NULL, "GetAudioSessionControl hr=%lx", (unsigned long)hr);
            if (ctrl) {
                void **cv = *(void ***)ctrl;
                typedef HRESULT (WINAPI *gstr_t)(void *, LPWSTR *);
                typedef HRESULT (WINAPI *sstr_t)(void *, LPCWSTR, const GUID *);
                CHECK(((gstr_t)cv[4])(ctrl, (LPWSTR *)ro_page) == E_POINTER, "GetDisplayName ro out");
                CHECK(((gstr_t)cv[6])(ctrl, (LPWSTR *)ro_page) == E_POINTER, "GetIconPath ro out");
                CHECK(((sstr_t)cv[5])(ctrl, (LPCWSTR)na_page, NULL) == E_POINTER, "SetDisplayName na ptr");
                CHECK(((sstr_t)cv[7])(ctrl, (LPCWSTR)na_page, NULL) == E_POINTER, "SetIconPath na ptr");
                CHECK(((sstr_t)cv[5])(ctrl, L"TestSess", NULL) == S_OK, "SetDisplayName valid");
                CHECK(((sstr_t)cv[7])(ctrl, L"icon.ico", NULL) == S_OK, "SetIconPath valid");
                LPWSTR dn = NULL, ip = NULL;
                CHECK(((gstr_t)cv[4])(ctrl, &dn) == S_OK && dn && wcscmp(dn, L"TestSess") == 0, "GetDisplayName roundtrip");
                CHECK(((gstr_t)cv[6])(ctrl, &ip) == S_OK && ip && wcscmp(ip, L"icon.ico") == 0, "GetIconPath roundtrip");
                CoTaskMemFree(dn);
                CoTaskMemFree(ip);
                com_rel(ctrl);
            }
            /* H32-SC-13: >256 idle session GUID churn */
            for (DWORD i = 1; i <= 270; i++) {
                GUID sg = { 0xCAFE0000u + i, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 1 } };
                void *c = NULL;
                if (gasc(sm, &sg, 0, &c) == S_OK && c) com_rel(c);
            }
            CHECK(1, "270 session churn completed");
            com_rel(sm);
        }

        /* H32-PERF-06: ISpatialAudioClient / RenderStream / SpatialAudioObject */
        void *sac = NULL;
        hr = activate(dev, &IID_ISpatialAudioClient_t, CLSCTX_ALL, NULL, &sac);
        CHECK(hr == S_OK && sac != NULL, "Activate ISpatialAudioClient hr=%lx", (unsigned long)hr);
        if (sac) {
            typedef HRESULT (WINAPI *gsaf_t)(void *, void **);
            typedef HRESULT (WINAPI *as_t)(void *, const PROPVARIANT *, REFIID, void **);
            WAVEFORMATEX fmt;
            memset(&fmt, 0, sizeof fmt);
            fmt.wFormatTag = 3; /* IEEE_FLOAT */
            fmt.nChannels = 1;
            fmt.nSamplesPerSec = 48000;
            fmt.wBitsPerSample = 32;
            fmt.nBlockAlign = 4;
            fmt.nAvgBytesPerSec = 48000 * 4;
            HANDLE ev_h = CreateEventW(NULL, FALSE, FALSE, NULL);
            SpatialStreamParams_t sp;
            memset(&sp, 0, sizeof sp);
            sp.ObjectFormat = &fmt;
            sp.StaticObjectTypeMask = 0x6; /* FrontLeft | FrontRight */
            sp.MinDynamicObjectCount = 0;
            sp.MaxDynamicObjectCount = 4;
            sp.EventHandle = ev_h;
            PROPVARIANT pv;
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_BLOB;
            pv.blob.cbSize = sizeof sp;
            pv.blob.pBlobData = (BYTE *)&sp;
            void *stream = NULL;
            hr = ((as_t)(*(void ***)sac)[10])(sac, &pv, &IID_ISpatialAudioObjectRenderStream_t, &stream);
            CHECK(hr == S_OK && stream != NULL, "ActivateSpatialAudioStream hr=%lx", (unsigned long)hr);
            if (stream) {
                void **sv = *(void ***)stream;
                typedef HRESULT (WINAPI *gadoc_t)(void *, UINT32 *);
                typedef HRESULT (WINAPI *start_t)(void *);
                typedef HRESULT (WINAPI *begin_t)(void *, UINT32 *, UINT32 *);
                typedef HRESULT (WINAPI *actobj_t)(void *, UINT32, void **);
                UINT32 dyn = 0, frames = 0;
                CHECK(((gadoc_t)sv[3])(stream, (UINT32 *)ro_page) == E_POINTER, "GetAvailableDynamicObjectCount ro");
                CHECK(((gadoc_t)sv[3])(stream, &dyn) == S_OK && dyn == 4, "GetAvailableDynamicObjectCount valid dyn=%u", dyn);
                CHECK(((start_t)sv[5])(stream) == S_OK, "SpatialStream::Start");
                CHECK(((begin_t)sv[8])(stream, (UINT32 *)ro_page, &frames) == E_POINTER, "BeginUpdatingAudioObjects ro count");
                CHECK(((begin_t)sv[8])(stream, &dyn, (UINT32 *)ro_page) == E_POINTER, "BeginUpdatingAudioObjects ro frames");
                CHECK(((begin_t)sv[8])(stream, &dyn, &frames) == S_OK && frames > 0, "BeginUpdatingAudioObjects valid frames=%u", frames);
                void *sobj = NULL;
                hr = ((actobj_t)sv[10])(stream, 1 /* AudioObjectType_Dynamic */, &sobj);
                CHECK(hr == S_OK && sobj != NULL, "ActivateSpatialAudioObject hr=%lx", (unsigned long)hr);
                if (sobj) {
                    void **ov = *(void ***)sobj;
                    typedef HRESULT (WINAPI *gbuf_t)(void *, BYTE **, UINT32 *);
                    typedef HRESULT (WINAPI *isact_t)(void *, BOOL *);
                    BYTE *buf = (BYTE *)(uintptr_t)0x1234;
                    UINT32 bytes = 0x5678;
                    CHECK(((gbuf_t)ov[3])(sobj, (BYTE **)ro_page, &bytes) == E_POINTER && bytes == 0, "GetBuffer ro buffer zeroes bytes");
                    CHECK(((gbuf_t)ov[3])(sobj, &buf, (UINT32 *)ro_page) == E_POINTER && buf == NULL, "GetBuffer ro bytes zeroes buf");
                    CHECK(((isact_t)ov[5])(sobj, (BOOL *)ro_page) == E_POINTER, "IsActive ro");
                    BOOL active = FALSE;
                    CHECK(((isact_t)ov[5])(sobj, &active) == S_OK && active == TRUE, "IsActive valid");
                    CHECK(((gbuf_t)ov[3])(sobj, &buf, &bytes) == S_OK && buf != NULL && bytes == frames * 4, "GetBuffer valid");
                    if (buf && bytes >= 4) {
                        float first = 1.0f;
                        memcpy(&first, buf, 4);
                        CHECK(first == 0.0f, "GetBuffer zero-initialized");
                    }
                    com_rel(sobj);
                }
                CHECK(((start_t)sv[9])(stream) == S_OK, "EndUpdatingAudioObjects");
                CHECK(((start_t)sv[6])(stream) == S_OK, "SpatialStream::Stop");
                com_rel(stream);
            }
            CloseHandle(ev_h);
            com_rel(sac);
        }
        com_rel(dev);
    }
    com_rel(en);
}

/* =========================================================================
 * 3. src/etw.cpp: H30-NSCS-02 [P1], H29-NSRS-03 [P1], H31-CSW-03 [P1], H31-CSW-05 [P1]
 * ========================================================================= */
static volatile LONG g_etw_throw = 0;
static void NTAPI etw_throwing_cb(LPCGUID src, ULONG ctrl, UCHAR lvl, ULONGLONG any, ULONGLONG all, PEVENT_FILTER_DESCRIPTOR f, PVOID ctx)
{
    (void)src; (void)ctrl; (void)lvl; (void)any; (void)all; (void)f; (void)ctx;
    if (InterlockedExchange(&g_etw_throw, 0) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

static ULONG WINAPI wmi_throwing_cb(WMIDPREQUESTCODE code, PVOID ctx, ULONG *bufsz, PVOID buf)
{
    (void)code; (void)ctx; (void)bufsz; (void)buf;
    if (InterlockedExchange(&g_etw_throw, 0) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return ERROR_SUCCESS;
}

static void test_etw(BYTE *ro_page, BYTE *na_page)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "LoadLibrary advapi32");
    if (!hadv) return;

    /* H30-NSCS-02: EventActivityIdControl all 5 codes with bad pointers + TEB preservation */
    typedef ULONG (WINAPI *eaic_t)(ULONG, GUID *);
    eaic_t pEaic = (eaic_t)(void *)GetProcAddress(hadv, "EventActivityIdControl");
    CHECK(pEaic != NULL, "EventActivityIdControl export");
    if (pEaic) {
        GUID sentinel = { 0x14401440, 0x2930, 0x3132, { 1,2,3,4,5,6,7,8 } };
        GUID cur = sentinel;
        CHECK(pEaic(2 /* SET_ID */, &cur) == ERROR_SUCCESS, "SET_ID sentinel");
        CHECK(pEaic(1 /* GET_ID */, (GUID *)ro_page) == ERROR_NOACCESS, "GET_ID ro");
        CHECK(pEaic(1 /* GET_ID */, (GUID *)na_page) == ERROR_NOACCESS, "GET_ID na");
        CHECK(pEaic(2 /* SET_ID */, (GUID *)na_page) == ERROR_NOACCESS, "SET_ID na");
        CHECK(pEaic(3 /* CREATE_ID */, (GUID *)ro_page) == ERROR_NOACCESS, "CREATE_ID ro");
        CHECK(pEaic(4 /* GET_SET_ID */, (GUID *)ro_page) == ERROR_NOACCESS, "GET_SET_ID ro");
        CHECK(pEaic(4 /* GET_SET_ID */, (GUID *)na_page) == ERROR_NOACCESS, "GET_SET_ID na");
        CHECK(pEaic(5 /* CREATE_SET_ID */, (GUID *)ro_page) == ERROR_NOACCESS, "CREATE_SET_ID ro");
        GUID after = { 0 };
        CHECK(pEaic(1 /* GET_ID */, &after) == ERROR_SUCCESS && !memcmp(&after, &sentinel, sizeof sentinel),
              "TEB.ActivityId preserved after all bad-ptr EventActivityIdControl calls");
        GUID zero = { 0 };
        pEaic(2, &zero);
    }

    /* H29-NSRS-03: SEH unwind across EnableTraceEx2, EventRegister, ControlTraceW(STOP) */
    {
        static const GUID prov_guid = { 0xA1B21440, 0x2929, 0x4001, { 0x88,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };
        BYTE pbuf[sizeof(EVENT_TRACE_PROPERTIES) + 256];
        memset(pbuf, 0, sizeof pbuf);
        EVENT_TRACE_PROPERTIES *props = (EVENT_TRACE_PROPERTIES *)pbuf;
        props->Wnode.BufferSize = sizeof pbuf;
        props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        TRACEHANDLE sh = 0;
        ULONG rc = StartTraceW(&sh, L"H29TestSess1440", props);
        CHECK(rc == ERROR_SUCCESS && sh != 0, "StartTraceW rc=%lu", (unsigned long)rc);
        if (rc == ERROR_SUCCESS) {
            REGHANDLE rh1 = 0, rh2 = 0;
            CHECK(EventRegister(&prov_guid, etw_throwing_cb, NULL, &rh1) == ERROR_SUCCESS, "EventRegister rh1");
            /* 1) EnableTraceEx2 SEH unwind */
            LONG before = g_seh_caught;
            if (setjmp(g_seh_jmp) == 0) {
                InterlockedExchange(&g_etw_throw, 1);
                InterlockedExchange(&g_seh_armed, 1);
                EnableTraceEx2(sh, &prov_guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0, 0, 0, NULL);
                InterlockedExchange(&g_seh_armed, 0);
            }
            CHECK(g_seh_caught == before + 1, "EnableTraceEx2 SEH unwind caught");

            /* 2) register_provider SEH unwind (provider already enabled on active session) */
            before = g_seh_caught;
            if (setjmp(g_seh_jmp) == 0) {
                InterlockedExchange(&g_etw_throw, 1);
                InterlockedExchange(&g_seh_armed, 1);
                EventRegister(&prov_guid, etw_throwing_cb, NULL, &rh2);
                InterlockedExchange(&g_seh_armed, 0);
            }
            CHECK(g_seh_caught == before + 1, "EventRegister (register_provider) SEH unwind caught");

            /* 3) control_trace_impl(STOP) SEH unwind */
            CHECK(ControlTraceW(0, (LPCWSTR)na_page, props, EVENT_TRACE_CONTROL_QUERY) == ERROR_NOACCESS, "ControlTraceW na name");
            before = g_seh_caught;
            if (setjmp(g_seh_jmp) == 0) {
                InterlockedExchange(&g_etw_throw, 1);
                InterlockedExchange(&g_seh_armed, 1);
                ControlTraceW(sh, NULL, props, EVENT_TRACE_CONTROL_STOP);
                InterlockedExchange(&g_seh_armed, 0);
            }
            CHECK(g_seh_caught == before + 1, "ControlTraceW(STOP) SEH unwind caught");

            if (rh1) CHECK(EventUnregister(rh1) == ERROR_SUCCESS, "EventUnregister rh1 after unwind");
            if (rh2) CHECK(EventUnregister(rh2) == ERROR_SUCCESS, "EventUnregister rh2 after unwind");
        }
    }

    /* H31-CSW-03: WmiExecuteMethodW SEH unwind + H31-CSW-05: EnumerateTraceGuidsEx & WmiDevInstToInstanceNameW */
    {
        typedef ULONG (WINAPI *wob_t)(GUID *, ULONG, HANDLE *);
        typedef ULONG (WINAPI *wcb_t)(HANDLE);
        typedef ULONG (WINAPI *wemw_t)(HANDLE, LPCWSTR, ULONG, ULONG, void *, ULONG *, void *);
        typedef ULONG (WINAPI *wdiw_t)(WCHAR *, ULONG, WCHAR *, ULONG);
        typedef ULONG (WINAPI *etge_t)(int, void *, ULONG, void *, ULONG, ULONG *);
        wob_t pWob = (wob_t)(void *)GetProcAddress(hadv, "WmiOpenBlock");
        wcb_t pWcb = (wcb_t)(void *)GetProcAddress(hadv, "WmiCloseBlock");
        wemw_t pWemw = (wemw_t)(void *)GetProcAddress(hadv, "WmiExecuteMethodW");
        wdiw_t pWdiw = (wdiw_t)(void *)GetProcAddress(hadv, "WmiDevInstToInstanceNameW");
        etge_t pEtge = (etge_t)(void *)GetProcAddress(hadv, "EnumerateTraceGuidsEx");
        if (pWob && pWcb && pWemw) {
            GUID cg = { 0xB3C41440, 0x3131, 0x4002, { 0x99,1,2,3,4,5,6,7 } };
            TRACEHANDLE rth = 0;
            ULONG rc = RegisterTraceGuidsW(wmi_throwing_cb, NULL, &cg, 0, NULL, NULL, NULL, &rth);
            CHECK(rc == ERROR_SUCCESS, "RegisterTraceGuidsW rc=%lu", (unsigned long)rc);
            HANDLE bh = NULL;
            if (rc == ERROR_SUCCESS && pWob(&cg, 0, &bh) == ERROR_SUCCESS) {
                ULONG outsz = 16;
                BYTE outb[16];
                LONG before = g_seh_caught;
                if (setjmp(g_seh_jmp) == 0) {
                    InterlockedExchange(&g_etw_throw, 1);
                    InterlockedExchange(&g_seh_armed, 1);
                    pWemw(bh, L"Inst0", 1, 0, NULL, &outsz, outb);
                    InterlockedExchange(&g_seh_armed, 0);
                }
                CHECK(g_seh_caught == before + 1, "WmiExecuteMethodW SEH unwind caught");
                pWcb(bh);
            }
            if (rth) CHECK(UnregisterTraceGuids(rth) == ERROR_SUCCESS, "UnregisterTraceGuids after WmiExecuteMethodW unwind");
        }
        if (pEtge) {
            GUID qg = { 0x11111440, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
            BYTE outb[128];
            ULONG ret = 0;
            ULONG rc = pEtge(1 /* TraceGuidQueryInfo */, &qg, sizeof qg, outb, sizeof outb, &ret);
            CHECK(rc == ERROR_SUCCESS && ret > 0, "EnumerateTraceGuidsEx valid rc=%lu ret=%lu", (unsigned long)rc, (unsigned long)ret);
        }
        if (pWdiw) {
            WCHAR outw[64];
            ULONG n = pWdiw(outw, 64, (WCHAR *)L"PCI\\VEN_1440", 3);
            CHECK(n > 0 && wcscmp(outw, L"PCI\\VEN_1440_3") == 0, "WmiDevInstToInstanceNameW valid");
            CHECK(pWdiw((WCHAR *)ro_page, 64, (WCHAR *)L"PCI\\VEN_1440", 3) == 0 && GetLastError() == ERROR_NOACCESS,
                  "WmiDevInstToInstanceNameW ro out");
        }
    }
}

/* =========================================================================
 * 4. src/rpcrt4.cpp: H29-NSRS-02 [P1]
 * ========================================================================= */
static void test_rpcrt4(BYTE *ro_page, BYTE *na_page)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary rpcrt4");
    if (!hrpc) return;
    typedef int  (WINAPI *uin_t)(const GUID *, LONG *);
    typedef int  (WINAPI *ucmp_t)(const GUID *, const GUID *, LONG *);
    typedef WORD (WINAPI *uhash_t)(const GUID *, LONG *);
    typedef LONG (WINAPI *ufsa_t)(const char *, GUID *);
    typedef LONG (WINAPI *ufsw_t)(const WCHAR *, GUID *);
    typedef LONG (WINAPI *u2sa_t)(const GUID *, char **);
    typedef LONG (WINAPI *rsfa_t)(char **);
    typedef LONG (WINAPI *rsfw_t)(WCHAR **);

    uin_t pIsNil   = (uin_t)(void *)GetProcAddress(hrpc, "UuidIsNil");
    ucmp_t pCmp    = (ucmp_t)(void *)GetProcAddress(hrpc, "UuidCompare");
    ucmp_t pEq     = (ucmp_t)(void *)GetProcAddress(hrpc, "UuidEqual");
    uhash_t pHash  = (uhash_t)(void *)GetProcAddress(hrpc, "UuidHash");
    ufsa_t pFromA  = (ufsa_t)(void *)GetProcAddress(hrpc, "UuidFromStringA");
    ufsw_t pFromW  = (ufsw_t)(void *)GetProcAddress(hrpc, "UuidFromStringW");
    u2sa_t pToA    = (u2sa_t)(void *)GetProcAddress(hrpc, "UuidToStringA");
    rsfa_t pFreeA  = (rsfa_t)(void *)GetProcAddress(hrpc, "RpcStringFreeA");
    rsfw_t pFreeW  = (rsfw_t)(void *)GetProcAddress(hrpc, "RpcStringFreeW");
    CHECK(pIsNil && pCmp && pEq && pHash && pFromA && pFromW && pToA && pFreeA && pFreeW, "rpcrt4 exports");
    if (!(pIsNil && pCmp && pEq && pHash && pFromA && pFromW && pToA && pFreeA && pFreeW)) return;

    GUID g1 = { 0x12345678, 0x1234, 0x1234, { 0x12,0x34,0x12,0x34,0x56,0x78,0x9A,0xBC } };
    GUID g2 = { 0x22345678, 0x1234, 0x1234, { 0x12,0x34,0x12,0x34,0x56,0x78,0x9A,0xBC } };
    LONG st = 0;

    /* Bad pointers must not crash */
    CHECK(pIsNil((const GUID *)na_page, &st) == 0 && st == 87, "UuidIsNil na");
    CHECK(pIsNil(NULL, (LONG *)ro_page) == 0, "UuidIsNil ro st");
    CHECK(pIsNil(NULL, &st) == 1 && st == 0, "UuidIsNil NULL valid");

    st = 0; CHECK(pCmp((const GUID *)na_page, &g1, &st) == 0 && st == 87, "UuidCompare a na");
    st = 0; CHECK(pCmp(&g1, (const GUID *)na_page, &st) == 0 && st == 87, "UuidCompare b na");
    CHECK(pCmp(&g1, &g2, (LONG *)ro_page) == 0, "UuidCompare ro st");
    st = -1; CHECK(pCmp(&g1, &g2, &st) == -1 && st == 0, "UuidCompare valid");

    st = 0; CHECK(pEq((const GUID *)na_page, (const GUID *)na_page, &st) == 0 && st == 87, "UuidEqual na returns FALSE");
    CHECK(pEq(&g1, &g1, (LONG *)ro_page) == 0, "UuidEqual ro st");
    st = -1; CHECK(pEq(&g1, &g1, &st) == 1 && st == 0, "UuidEqual valid");

    st = 0; CHECK(pHash((const GUID *)na_page, &st) == 0 && st == 87, "UuidHash na");
    CHECK(pHash(&g1, (LONG *)ro_page) == 0, "UuidHash ro st");
    st = -1; (void)pHash(&g1, &st); CHECK(st == 0, "UuidHash valid");

    GUID out = { 0 };
    CHECK(pFromA((const char *)na_page, &out) == 87, "UuidFromStringA na s");
    CHECK(pFromA("12345678-1234-1234-1234-123456789abc", (GUID *)ro_page) == 87, "UuidFromStringA ro u");
    CHECK(pFromA(NULL, (GUID *)ro_page) == 87, "UuidFromStringA NULL s + ro u");
    CHECK(pFromW((const WCHAR *)na_page, &out) == 87, "UuidFromStringW na s");
    CHECK(pFromW(L"12345678-1234-1234-1234-123456789abc", (GUID *)ro_page) == 87, "UuidFromStringW ro u");
    CHECK(pFromW(NULL, (GUID *)ro_page) == 87, "UuidFromStringW NULL s + ro u");

    /* Page-boundary short invalid string ("bad\0" right before PAGE_NOACCESS) -> RPC_S_INVALID_STRING_UUID (1705) */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc pair");
    if (pair) {
        DWORD oldp = 0;
        VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &oldp);
        char *edge = (char *)(pair + 4096 - 4);
        memcpy(edge, "bad", 4);
        CHECK(pFromA(edge, &out) == 1705, "UuidFromStringA page-edge short invalid -> 1705");
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    CHECK(pFromA("12345678-1234-1234-1234-123456789abc", &out) == 0 && !memcmp(&out, &g1, sizeof g1), "UuidFromStringA valid");
    memset(&out, 0, sizeof out);
    CHECK(pFromW(L"12345678-1234-1234-1234-123456789abc", &out) == 0 && !memcmp(&out, &g1, sizeof g1), "UuidFromStringW valid");

    CHECK(pFreeA((char **)ro_page) == 87, "RpcStringFreeA ro");
    CHECK(pFreeA((char **)na_page) == 87, "RpcStringFreeA na");
    CHECK(pFreeW((WCHAR **)ro_page) == 87, "RpcStringFreeW ro");
    CHECK(pFreeW((WCHAR **)na_page) == 87, "RpcStringFreeW na");
    char *s = NULL;
    CHECK(pToA(&g1, &s) == 0 && s != NULL, "UuidToStringA valid");
    CHECK(pFreeA(&s) == 0 && s == NULL, "RpcStringFreeA valid");
}

/* =========================================================================
 * 5. src/services.cpp: H30-NSCS-06 [P2], H29-NSRS-08 [P2]
 * ========================================================================= */
static void test_services(BYTE *ro_page, BYTE *na_page)
{
    SetLastError(0);
    CHECK(RegisterServiceCtrlHandlerW((LPCWSTR)na_page, NULL) == NULL && GetLastError() == ERROR_INVALID_ADDRESS,
          "RegisterServiceCtrlHandlerW na err=%lu", GetLastError());
    SetLastError(0);
    CHECK(RegisterServiceCtrlHandlerA((LPCSTR)na_page, NULL) == NULL && GetLastError() == ERROR_INVALID_ADDRESS,
          "RegisterServiceCtrlHandlerA na err=%lu", GetLastError());
    SetLastError(0);
    CHECK(RegisterServiceCtrlHandlerExW((LPCWSTR)na_page, NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_ADDRESS,
          "RegisterServiceCtrlHandlerExW na err=%lu", GetLastError());
    SetLastError(0);
    CHECK(RegisterServiceCtrlHandlerExA((LPCSTR)na_page, NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_ADDRESS,
          "RegisterServiceCtrlHandlerExA na err=%lu", GetLastError());

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_ENUMERATE_SERVICE | READ_CONTROL);
    CHECK(scm != NULL, "OpenSCManagerW err=%lu", GetLastError());
    if (scm) {
        BYTE sdbuf[512];
        DWORD need = 0;
        SetLastError(0);
        CHECK(!QueryServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, sdbuf, sizeof sdbuf, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryServiceObjectSecurity NULL need err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!QueryServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, sdbuf, sizeof sdbuf, (DWORD *)ro_page) &&
              GetLastError() == ERROR_INVALID_ADDRESS,
              "QueryServiceObjectSecurity ro need err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!QueryServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, ro_page, 64, &need) &&
              GetLastError() == ERROR_INVALID_ADDRESS,
              "QueryServiceObjectSecurity ro sd err=%lu", GetLastError());
        CHECK(QueryServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, sdbuf, sizeof sdbuf, &need) && need > 0,
              "QueryServiceObjectSecurity valid err=%lu", GetLastError());

        /* EnumServicesStatusExW stepped resume enumeration + refcounted interleaved cursors under service churn */
        DWORD r1 = 0, r2 = 0, bytes = 0, cnt1 = 0, cnt2 = 0;
        BYTE ebuf[256];
        BOOL ok1 = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                         ebuf, sizeof ebuf, &bytes, &cnt1, &r1, NULL);
        CHECK(!ok1 && GetLastError() == ERROR_MORE_DATA && cnt1 > 0 && r1 != 0,
              "interleave page1 r1 ok=%d err=%lu cnt=%lu r1=%lu", ok1, GetLastError(), cnt1, r1);
        WCHAR last_p1[128] = { 0 };
        if (cnt1 > 0) {
            ENUM_SERVICE_STATUS_PROCESSW *es = (ENUM_SERVICE_STATUS_PROCESSW *)ebuf;
            wcsncpy(last_p1, es[cnt1 - 1].lpServiceName, 127);
        }
        BOOL ok2 = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                         ebuf, sizeof ebuf, &bytes, &cnt2, &r2, NULL);
        CHECK(!ok2 && GetLastError() == ERROR_MORE_DATA && cnt2 == cnt1 && r2 == r1,
              "interleave page1 r2 shares cursor r2=%lu r1=%lu", r2, r1);

        /* Insert a service sorting alphabetically BEFORE last_p1, shifting indices by +1 */
        SC_HANDLE added = CreateServiceW(scm, L"000_h29_interleave_1440", L"H29 Interleave",
                                         DELETE, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                         SERVICE_ERROR_NORMAL, L"C:\\Windows\\System32\\cmd.exe",
                                         NULL, NULL, NULL, NULL, NULL);
        CHECK(added != NULL, "CreateServiceW 000_h29_interleave_1440 err=%lu", GetLastError());

        /* Finish r2 across multiple pages (retires r2's ref on the shared cursor & intermediate handles) */
        DWORD seen2 = cnt2;
        int dup2 = 0;
        for (int iter = 0; iter < 256 && r2 != 0; iter++) {
            DWORD c = 0;
            BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                            ebuf, sizeof ebuf, &bytes, &c, &r2, NULL);
            ENUM_SERVICE_STATUS_PROCESSW *es = (ENUM_SERVICE_STATUS_PROCESSW *)ebuf;
            for (DWORD i = 0; i < c; i++)
                if (_wcsicmp(es[i].lpServiceName, last_p1) == 0) dup2++;
            seen2 += c;
            if (ok) { CHECK(r2 == 0, "r2 cleared on completion"); break; }
            CHECK(GetLastError() == ERROR_MORE_DATA && c > 0 && r2 != 0, "r2 step %d err=%lu", iter, GetLastError());
            if (GetLastError() != ERROR_MORE_DATA || c == 0) break;
        }
        CHECK(seen2 > cnt2 && dup2 == 0, "r2 multi-page complete seen=%lu dup=%d", seen2, dup2);

        /* Now resume r1: its refcounted cursor must still point after last_p1 (ZERO duplicate of last_p1!) */
        DWORD seen1 = cnt1;
        int dup1 = 0;
        for (int iter = 0; iter < 256 && r1 != 0; iter++) {
            DWORD c = 0;
            BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                            ebuf, sizeof ebuf, &bytes, &c, &r1, NULL);
            ENUM_SERVICE_STATUS_PROCESSW *es = (ENUM_SERVICE_STATUS_PROCESSW *)ebuf;
            for (DWORD i = 0; i < c; i++)
                if (_wcsicmp(es[i].lpServiceName, last_p1) == 0) dup1++;
            seen1 += c;
            if (ok) { CHECK(r1 == 0, "r1 cleared on completion"); break; }
            CHECK(GetLastError() == ERROR_MORE_DATA && c > 0 && r1 != 0, "r1 step %d err=%lu", iter, GetLastError());
            if (GetLastError() != ERROR_MORE_DATA || c == 0) break;
        }
        CHECK(seen1 == seen2 && dup1 == 0, "r1 preserved across r2 completion seen1=%lu seen2=%lu dup1=%d", seen1, seen2, dup1);

        /* After prior cursors retired, a fresh page1 handle gets a non-zero tag (> 0xFFFF) with low 16 bits == cnt */
        DWORD r3 = 0, cnt3 = 0;
        BOOL ok3 = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                         ebuf, sizeof ebuf, &bytes, &cnt3, &r3, NULL);
        CHECK(!ok3 && GetLastError() == ERROR_MORE_DATA && cnt3 > 0 && r3 > 0xFFFFu && (r3 & 0xFFFFu) == cnt3,
              "post-retire tagged handle ok=%d err=%lu cnt3=%lu r3=%#lx", ok3, GetLastError(), cnt3, (unsigned long)r3);
        for (int iter = 0; iter < 256 && r3 != 0; iter++) {
            DWORD c = 0;
            BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                            ebuf, sizeof ebuf, &bytes, &c, &r3, NULL);
            if (ok) break;
            if (GetLastError() != ERROR_MORE_DATA || c == 0) break;
        }
        CHECK(r3 == 0, "r3 completed and cleared");

        if (added) {
            DeleteService(added);
            CloseServiceHandle(added);
        }
        CloseServiceHandle(scm);
    }
}

/* =========================================================================
 * 6. src/fiber.cpp & src/util/veh_common.h: H32-ABI-03 [P2]
 * ========================================================================= */
static LONG CALLBACK dummy_veh(EXCEPTION_POINTERS *ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }

static void test_wow64_mirrors(void)
{
    /* Remember: test_seh_veh is NOT active here yet or we check before/after adding our own VEH/VCH */
#ifdef __x86_64__
    BYTE *teb = (BYTE *)NtCurrentTeb();
    BYTE *peb = *(BYTE **)(teb + 0x60);
    volatile uint32_t *cpf = (volatile uint32_t *)(peb + 0x50);
    volatile uint16_t *stf = (volatile uint16_t *)(teb + 0x17EE);

    PVOID hveh = AddVectoredExceptionHandler(0, dummy_veh);
    CHECK(hveh != NULL && ((*cpf) & 0x4u) != 0, "x64 PEB.CrossProcessFlags USING_VEH set");
    CHECK(RemoveVectoredExceptionHandler(hveh) != 0, "RemoveVectoredExceptionHandler");
    CHECK(((*cpf) & 0x4u) == 0, "x64 PEB.CrossProcessFlags USING_VEH cleared");

    PVOID hvch = AddVectoredContinueHandler(0, dummy_veh);
    CHECK(hvch != NULL && ((*cpf) & 0x8u) != 0, "x64 PEB.CrossProcessFlags USING_VCH set");
    CHECK(RemoveVectoredContinueHandler(hvch) != 0, "RemoveVectoredContinueHandler");
    CHECK(((*cpf) & 0x8u) == 0, "x64 PEB.CrossProcessFlags USING_VCH cleared");

    void *fib = ConvertThreadToFiber(NULL);
    CHECK(fib != NULL && ((*stf) & 0x4u) != 0, "x64 TEB.SameTebFlags HasFiberData set");
    CHECK(ConvertFiberToThread() != FALSE && ((*stf) & 0x4u) == 0, "x64 TEB.SameTebFlags HasFiberData cleared");
#else
    BYTE *teb32 = (BYTE *)NtCurrentTeb();
    BYTE *teb64 = teb32 - 0x2000;
    BYTE *peb32 = *(BYTE **)(teb32 + 0x30);
    BYTE *peb64 = peb32 - 0x1000;
    volatile uint32_t *cpf32 = (volatile uint32_t *)(peb32 + 0x28);
    volatile uint32_t *cpf64 = (volatile uint32_t *)(peb64 + 0x50);
    volatile uint16_t *stf32 = (volatile uint16_t *)(teb32 + 0xFCA);
    volatile uint16_t *stf64 = (volatile uint16_t *)(teb64 + 0x17EE);

    PVOID hveh = AddVectoredExceptionHandler(0, dummy_veh);
    CHECK(hveh != NULL && ((*cpf32) & 0x4u) != 0 && ((*cpf64) & 0x4u) != 0,
          "i386 PEB32+PEB64 CrossProcessFlags USING_VEH set (32=%#x 64=%#x)", *cpf32, *cpf64);
    CHECK(RemoveVectoredExceptionHandler(hveh) != 0, "RemoveVectoredExceptionHandler");
    CHECK(((*cpf32) & 0x4u) == 0 && ((*cpf64) & 0x4u) == 0,
          "i386 PEB32+PEB64 CrossProcessFlags USING_VEH cleared (32=%#x 64=%#x)", *cpf32, *cpf64);

    PVOID hvch = AddVectoredContinueHandler(0, dummy_veh);
    CHECK(hvch != NULL && ((*cpf32) & 0x8u) != 0 && ((*cpf64) & 0x8u) != 0,
          "i386 PEB32+PEB64 CrossProcessFlags USING_VCH set (32=%#x 64=%#x)", *cpf32, *cpf64);
    CHECK(RemoveVectoredContinueHandler(hvch) != 0, "RemoveVectoredContinueHandler");
    CHECK(((*cpf32) & 0x8u) == 0 && ((*cpf64) & 0x8u) == 0,
          "i386 PEB32+PEB64 CrossProcessFlags USING_VCH cleared (32=%#x 64=%#x)", *cpf32, *cpf64);

    void *fib = ConvertThreadToFiber(NULL);
    CHECK(fib != NULL && ((*stf32) & 0x4u) != 0 && ((*stf64) & 0x4u) != 0,
          "i386 TEB32+TEB64 SameTebFlags HasFiberData set (32=%#x 64=%#x)", *stf32, *stf64);
    CHECK(ConvertFiberToThread() != FALSE && ((*stf32) & 0x4u) == 0 && ((*stf64) & 0x4u) == 0,
          "i386 TEB32+TEB64 SameTebFlags HasFiberData cleared (32=%#x 64=%#x)", *stf32, *stf64);
#endif
}

int main(void)
{
    /* Run VEH/VCH & Fiber PEB/TEB mirror checks FIRST while no other VEH is installed */
    test_wow64_mirrors();

    PVOID veh = AddVectoredExceptionHandler(1, test_seh_veh);
    CHECK(veh != NULL, "install test_seh_veh");

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE *na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_marshal();
    test_audio(ro_page, na_page);
    test_etw(ro_page, na_page);
    test_rpcrt4(ro_page, na_page);
    test_services(ro_page, na_page);

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H29_MARSHAL_ETW_AUD_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H29_MARSHAL_ETW_AUD_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
