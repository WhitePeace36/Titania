/*
 * Regression tests for SIB-COM-4, SIB-COM-5, SIB-COM-7 (owned slice), SIB-COM-9,
 * SIB-COM-11 (owned slice), and SIB-COM-13 (owned slice) across DirectShow & Media Foundation:
 *   1. src/dshow_base.cpp:     mt_free / Sample::SetMediaType clear-before-release UAF
 *   2. src/dshow_classes.cpp:  safe_mt_free clear-before-release; GenericOutPin on_connect/dtor
 *                              clear-before-release; CaptureGraphBuilder2 + WMP dirty-*out after FAILED(hr)
 *   3. src/qedit.cpp:          GrabOut::on_connect clear-before-release & dirty-*out
 *   4. src/quartz.cpp:         IFilterInfo get_IsFileSource / get_Filename / put_Filename dirty-*out
 *   5. src/mfplay.cpp:         create_item_sync dirty-*out on CreatePresentationDescriptor FAILED(hr)
 *   6. src/mfsession.cpp:      Session ctor / SetTopology / Session::build dirty-*out & clear-before-release
 *   7. src/mftransform.cpp:    ProcessInput (WMA + H264) dirty-*out on ConvertToContiguousBuffer FAILED(hr)
 *   8. src/mfengine.cpp:       CreateInstance dirty-*out on DXGI manager + drop_program_objects SEH unwind
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dshow.h>
#include <qedit.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfplay.h>
#include <mfmediaengine.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

DEFINE_GUID(T_CLSID_AudioRecord,        0xe30629d2, 0x27e5, 0x11ce, 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66);
DEFINE_GUID(T_CLSID_AviDest,            0xe2510970, 0xf137, 0x11ce, 0x8b, 0x67, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6);
DEFINE_GUID(T_CLSID_WindowsMediaPlayer, 0x6bf52a52, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_IID_IWMPPlayer4,          0x6c497d62, 0x8919, 0x413c, 0x82, 0xdb, 0xe9, 0x35, 0xfb, 0x3e, 0xc5, 0x84);
DEFINE_GUID(T_IID_IWMPPlaylist,         0xd5f0f4f1, 0x130c, 0x11d3, 0xb1, 0x4e, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_IID_IAMCollection,        0x56a868b9, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IFilterInfo,          0x56a868ba, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_MSH264DecoderMFT,   0x62ce7e72, 0x4c71, 0x4d20, 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d);
DEFINE_GUID(T_CLSID_CWMADecMediaObject, 0x2eeb4adf, 0x4578, 0x4d10, 0xbc, 0xa7, 0xbb, 0x95, 0x5f, 0x56, 0x32, 0x0a);
DEFINE_GUID(T_CLSID_MFMediaEngineCF,    0xb44392da, 0x499b, 0x446b, 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5);
DEFINE_GUID(T_MF_SESSION_TOPOLOADER,    0x1e83d482, 0x1f1c, 0x4571, 0x84, 0x05, 0x88, 0xf4, 0xb2, 0x18, 0x1f, 0x71);
DEFINE_GUID(T_MF_ME_DXGI_MANAGER,       0x065702da, 0x1094, 0x486d, 0x86, 0x17, 0xee, 0x7c, 0xc4, 0xee, 0x46, 0x48);
DEFINE_GUID(T_LOOK_DOWNSTREAM_ONLY,     0xac798be1, 0x98e3, 0x11d1, 0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);

static int g_pass, g_fail;
#define CHECK(c, ...) do { \
    if (c) { g_pass++; } else { \
        g_fail++; \
        printf("FAIL %s:%d: ", __func__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ---- SEH fault trap via VEH + setjmp/longjmp ---- */
static BYTE *g_bad;
static __thread volatile LONG t_armed;
static __thread jmp_buf t_jmp;
static LONG CALLBACK on_fault(PEXCEPTION_POINTERS ep)
{
    if (t_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        t_armed = 0;
        longjmp(t_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#define RAISES(call) do { \
    volatile int raised_ = 0; \
    t_armed = 1; \
    if (!setjmp(t_jmp)) { (void)(call); t_armed = 0; } else { raised_ = 1; } \
    CHECK(raised_, "expected SEH fault from %s", #call); \
} while (0)

static void trigger_fault(void) { *(volatile BYTE *)g_bad = 1; }

/* ---- Sentinel COM object (counts AddRef/Release; can raise on 1st Release or run custom callback) ---- */
typedef struct SentinelUnk SentinelUnk;
struct SentinelUnk {
    IUnknownVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
    int raise_on_rel;
    void (*on_rel)(SentinelUnk *);
    void *ctx;
};
static HRESULT WINAPI sent_qi(IUnknown *u, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = u;
    IUnknown_AddRef(u);
    return S_OK;
}
static ULONG WINAPI sent_addref(IUnknown *u)
{
    SentinelUnk *s = (SentinelUnk *)u;
    return (ULONG)InterlockedIncrement(&s->addrefs);
}
static ULONG WINAPI sent_release(IUnknown *u)
{
    SentinelUnk *s = (SentinelUnk *)u;
    LONG r = InterlockedIncrement(&s->releases);
    if (s->on_rel) s->on_rel(s);
    if (s->raise_on_rel && r == s->raise_on_rel) trigger_fault();
    return 1;
}
static IUnknownVtbl g_sent_vtbl = { sent_qi, sent_addref, sent_release };
static void sent_init(SentinelUnk *s)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = &g_sent_vtbl;
}

/* ============================================================================
 * 1. dshow_base.cpp: mt_free / Sample::SetMediaType clear-before-release UAF
 * ============================================================================ */
static void test_dshow_base_mt_free(void)
{
    IMemAllocator *alloc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMemAllocator, (void **)&alloc);
    CHECK(hr == S_OK && alloc, "CoCreateInstance(MemoryAllocator) hr=%#lx", hr);
    if (!alloc) return;

    ALLOCATOR_PROPERTIES req = { 1, 256, 1, 0 }, act = { 0 };
    hr = IMemAllocator_SetProperties(alloc, &req, &act);
    CHECK(hr == S_OK, "SetProperties hr=%#lx", hr);
    hr = IMemAllocator_Commit(alloc);
    CHECK(hr == S_OK, "Commit hr=%#lx", hr);

    IMediaSample *sample = NULL;
    SentinelUnk unk;
    sent_init(&unk);
    hr = IMemAllocator_GetBuffer(alloc, &sample, NULL, NULL, 0);
    CHECK(hr == S_OK && sample, "GetBuffer hr=%#lx", hr);
    if (sample) {
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB24;
        mt.cbFormat = 32;
        mt.pbFormat = (BYTE *)CoTaskMemAlloc(32);
        memset(mt.pbFormat, 0x5A, 32);
        mt.pUnk = (IUnknown *)&unk;

        hr = IMediaSample_SetMediaType(sample, &mt);
        CHECK(hr == S_OK && unk.addrefs == 1, "SetMediaType hr=%#lx addrefs=%ld", hr, unk.addrefs);
        CoTaskMemFree(mt.pbFormat);

        /* First Release() inside mt_free raises SEH; second SetMediaType(NULL) and allocator teardown must NOT double-Release pUnk */
        unk.raise_on_rel = 1;
        RAISES(IMediaSample_SetMediaType(sample, NULL));
        unk.raise_on_rel = 0;
        IMediaSample_SetMediaType(sample, NULL);
        IMediaSample_Release(sample);
    }
    IMemAllocator_Decommit(alloc);
    IMemAllocator_Release(alloc);
    CHECK(unk.releases == 1, "dshow_base mt_free double-Release UAF: releases=%ld (want 1)", unk.releases);
}

/* ============================================================================
 * 2. dshow_classes.cpp: safe_mt_free + CaptureGraphBuilder2 dirty-*out (SIB-COM-4,9)
 * ============================================================================ */
static SentinelUnk g_dirty_sent;

/* Mock IEnumMediaTypes that returns one AM_MEDIA_TYPE with inspectable pUnk */
typedef struct {
    IEnumMediaTypesVtbl *lpVtbl;
    int done;
    AM_MEDIA_TYPE *cur_mt;
    SentinelUnk *unk;
} MockEnumMT;
static int g_safe_mt_cleared_before_rel;
static void inspect_mt_on_rel(SentinelUnk *s)
{
    AM_MEDIA_TYPE *mt = (AM_MEDIA_TYPE *)s->ctx;
    if (mt && mt->pUnk == NULL && mt->pbFormat == NULL && mt->cbFormat == 0)
        g_safe_mt_cleared_before_rel = 1;
}
static HRESULT WINAPI emt_qi(IEnumMediaTypes *e, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumMediaTypes)) {
        *out = e; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI emt_ar(IEnumMediaTypes *e) { (void)e; return 2; }
static ULONG WINAPI emt_rel(IEnumMediaTypes *e) { (void)e; return 1; }
static HRESULT WINAPI emt_next(IEnumMediaTypes *e, ULONG c, AM_MEDIA_TYPE **out, ULONG *got)
{
    MockEnumMT *m = (MockEnumMT *)e;
    if (m->done || c == 0) { if (got) *got = 0; return S_FALSE; }
    m->done = 1;
    AM_MEDIA_TYPE *mt = (AM_MEDIA_TYPE *)CoTaskMemAlloc(sizeof(AM_MEDIA_TYPE));
    memset(mt, 0, sizeof(*mt));
    mt->majortype = MEDIATYPE_Audio; /* non-matching so pin_matches_type calls safe_mt_free */
    mt->cbFormat = 16;
    mt->pbFormat = (BYTE *)CoTaskMemAlloc(16);
    mt->pUnk = (IUnknown *)m->unk;
    m->unk->ctx = mt;
    m->cur_mt = mt;
    out[0] = mt;
    if (got) *got = 1;
    return S_OK;
}
static HRESULT WINAPI emt_skip(IEnumMediaTypes *e, ULONG c) { (void)e; (void)c; return S_OK; }
static HRESULT WINAPI emt_reset(IEnumMediaTypes *e) { ((MockEnumMT *)e)->done = 0; return S_OK; }
static HRESULT WINAPI emt_clone(IEnumMediaTypes *e, IEnumMediaTypes **o) { (void)e; *o = NULL; return E_NOTIMPL; }
static IEnumMediaTypesVtbl g_emt_vtbl = { emt_qi, emt_ar, emt_rel, emt_next, emt_skip, emt_reset, emt_clone };

/* Mock IPin for CaptureGraphBuilder2 tests */
typedef struct {
    IPinVtbl *lpVtbl;
    PIN_DIRECTION dir;
    int dirty_enum_mt;
    IEnumMediaTypes *mt_enum;
    IPin *connected_peer;
} MockPin;
static HRESULT WINAPI mpin_qi(IPin *p, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) { *out = p; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mpin_ar(IPin *p) { (void)p; return 2; }
static ULONG WINAPI mpin_rel(IPin *p) { (void)p; return 1; }
static HRESULT WINAPI mpin_connect(IPin *p, IPin *r, const AM_MEDIA_TYPE *mt) { (void)p;(void)r;(void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mpin_recvconn(IPin *p, IPin *c, const AM_MEDIA_TYPE *mt) { (void)p;(void)c;(void)mt; return S_OK; }
static HRESULT WINAPI mpin_disc(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI mpin_connto(IPin *p, IPin **out)
{
    MockPin *m = (MockPin *)p;
    if (m->connected_peer) { *out = m->connected_peer; return S_OK; }
    *out = NULL; return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI mpin_connmt(IPin *p, AM_MEDIA_TYPE *mt) { (void)p;(void)mt; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mpin_qpi(IPin *p, PIN_INFO *pi) { (void)p; memset(pi, 0, sizeof(*pi)); return S_OK; }
static HRESULT WINAPI mpin_qdir(IPin *p, PIN_DIRECTION *d) { *d = ((MockPin *)p)->dir; return S_OK; }
static HRESULT WINAPI mpin_qid(IPin *p, LPWSTR *id) { (void)p; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mpin_qacc(IPin *p, const AM_MEDIA_TYPE *mt) { (void)p;(void)mt; return S_OK; }
static HRESULT WINAPI mpin_enummt(IPin *p, IEnumMediaTypes **out)
{
    MockPin *m = (MockPin *)p;
    if (m->dirty_enum_mt) {
        *out = (IEnumMediaTypes *)&g_dirty_sent;
        return E_FAIL;
    }
    *out = m->mt_enum;
    return m->mt_enum ? S_OK : E_FAIL;
}
static HRESULT WINAPI mpin_qic(IPin *p, IPin **ap, ULONG *n) { (void)p;(void)ap;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI mpin_eos(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI mpin_bf(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI mpin_ef(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI mpin_ns(IPin *p, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)p;(void)s;(void)e;(void)r; return S_OK; }
static IPinVtbl g_mpin_vtbl = {
    mpin_qi, mpin_ar, mpin_rel, mpin_connect, mpin_recvconn, mpin_disc, mpin_connto,
    mpin_connmt, mpin_qpi, mpin_qdir, mpin_qid, mpin_qacc, mpin_enummt, mpin_qic,
    mpin_eos, mpin_bf, mpin_ef, mpin_ns
};

/* Mock IEnumPins returning one MockPin */
typedef struct {
    IEnumPinsVtbl *lpVtbl;
    IPin *pin;
    int done;
} MockEnumPins;
static HRESULT WINAPI mep_qi(IEnumPins *e, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumPins)) { *out = e; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mep_ar(IEnumPins *e) { (void)e; return 2; }
static ULONG WINAPI mep_rel(IEnumPins *e) { (void)e; return 1; }
static HRESULT WINAPI mep_next(IEnumPins *e, ULONG c, IPin **out, ULONG *got)
{
    MockEnumPins *m = (MockEnumPins *)e;
    if (m->done || c == 0 || !m->pin) { if (got) *got = 0; return S_FALSE; }
    m->done = 1;
    out[0] = m->pin;
    if (got) *got = 1;
    return S_OK;
}
static HRESULT WINAPI mep_skip(IEnumPins *e, ULONG c) { (void)e;(void)c; return S_OK; }
static HRESULT WINAPI mep_reset(IEnumPins *e) { ((MockEnumPins *)e)->done = 0; return S_OK; }
static HRESULT WINAPI mep_clone(IEnumPins *e, IEnumPins **o) { (void)e; *o = NULL; return E_NOTIMPL; }
static IEnumPinsVtbl g_mep_vtbl = { mep_qi, mep_ar, mep_rel, mep_next, mep_skip, mep_reset, mep_clone };

/* Mock IBaseFilter for CaptureGraphBuilder2 & FilterInfo tests */
typedef struct {
    IBaseFilterVtbl *lpVtbl;
    int dirty_enum_pins_on_call; /* 1 = fail 1st call, 2 = fail 2nd call */
    int enum_pins_calls;
    int dirty_qi_filesrc;
    MockEnumPins *ep;
} MockFilter;
static HRESULT WINAPI mflt_qi(IBaseFilter *f, REFIID riid, void **out)
{
    MockFilter *m = (MockFilter *)f;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBaseFilter) || IsEqualIID(riid, &IID_IMediaFilter)) {
        *out = f; return S_OK;
    }
    if (m->dirty_qi_filesrc && IsEqualIID(riid, &IID_IFileSourceFilter)) {
        *out = &g_dirty_sent;
        return E_NOINTERFACE;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mflt_ar(IBaseFilter *f) { (void)f; return 2; }
static ULONG WINAPI mflt_rel(IBaseFilter *f) { (void)f; return 1; }
static HRESULT WINAPI mflt_getclsid(IBaseFilter *f, CLSID *c) { (void)f; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mflt_stop(IBaseFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI mflt_pause(IBaseFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI mflt_run(IBaseFilter *f, REFERENCE_TIME t) { (void)f;(void)t; return S_OK; }
static HRESULT WINAPI mflt_getstate(IBaseFilter *f, DWORD ms, FILTER_STATE *s) { (void)f;(void)ms; *s = State_Stopped; return S_OK; }
static HRESULT WINAPI mflt_setsync(IBaseFilter *f, IReferenceClock *c) { (void)f;(void)c; return S_OK; }
static HRESULT WINAPI mflt_getsync(IBaseFilter *f, IReferenceClock **c) { (void)f; *c = NULL; return S_OK; }
static HRESULT WINAPI mflt_enumpins(IBaseFilter *f, IEnumPins **out)
{
    MockFilter *m = (MockFilter *)f;
    m->enum_pins_calls++;
    if (m->dirty_enum_pins_on_call && m->enum_pins_calls >= m->dirty_enum_pins_on_call) {
        *out = (IEnumPins *)&g_dirty_sent;
        return E_FAIL;
    }
    if (m->ep) {
        m->ep->done = 0;
        *out = (IEnumPins *)m->ep;
        return S_OK;
    }
    *out = NULL; return E_FAIL;
}
static HRESULT WINAPI mflt_findpin(IBaseFilter *f, LPCWSTR id, IPin **p) { (void)f;(void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI mflt_qfi(IBaseFilter *f, FILTER_INFO *fi) { (void)f; memset(fi, 0, sizeof(*fi)); return S_OK; }
static HRESULT WINAPI mflt_jg(IBaseFilter *f, IFilterGraph *g, LPCWSTR n) { (void)f;(void)g;(void)n; return S_OK; }
static HRESULT WINAPI mflt_qvi(IBaseFilter *f, LPWSTR *v) { (void)f; *v = NULL; return E_NOTIMPL; }
static IBaseFilterVtbl g_mflt_vtbl = {
    mflt_qi, mflt_ar, mflt_rel, mflt_getclsid, mflt_stop, mflt_pause, mflt_run,
    mflt_getstate, mflt_setsync, mflt_getsync, mflt_enumpins, mflt_findpin,
    mflt_qfi, mflt_jg, mflt_qvi
};

/* Minimal IWMPPlayer4 vtable for put_currentPlaylist (slot 22) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad_disp[4];   /* IDispatch slots 3..6 */
    void   *pad_core[15];  /* IWMPCore slots 7..21 */
    HRESULT (WINAPI *put_currentPlaylist)(void *, IDispatch *);
} WmpPlayer4Vtbl;
typedef struct { WmpPlayer4Vtbl *lpVtbl; } WmpPlayer4;

typedef struct {
    IDispatchVtbl *lpVtbl;
} DirtyWmpDisp;
static HRESULT WINAPI wdisp_qi(IDispatch *d, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) { *out = d; return S_OK; }
    if (IsEqualIID(riid, &T_IID_IWMPPlaylist)) {
        *out = &g_dirty_sent;
        return E_NOINTERFACE;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wdisp_ar(IDispatch *d) { (void)d; return 2; }
static ULONG WINAPI wdisp_rel(IDispatch *d) { (void)d; return 1; }
static HRESULT WINAPI wdisp_gtic(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI wdisp_gti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d;(void)i;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wdisp_gid(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)d;(void)r;(void)n;(void)c;(void)l;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI wdisp_inv(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)d;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)v;(void)e;(void)a; return E_NOTIMPL; }
static IDispatchVtbl g_wdisp_vtbl = { wdisp_qi, wdisp_ar, wdisp_rel, wdisp_gtic, wdisp_gti, wdisp_gid, wdisp_inv };

static void test_dshow_classes_safe_mt_and_dirty_out(void)
{
    ICaptureGraphBuilder2 *cgb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CaptureGraphBuilder2, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ICaptureGraphBuilder2, (void **)&cgb);
    CHECK(hr == S_OK && cgb, "CoCreateInstance(CaptureGraphBuilder2) hr=%#lx", hr);
    if (!cgb) return;

    /* 2a. safe_mt_free clears mt->pUnk BEFORE calling com_release_safe(mt->pUnk) (SIB-COM-4) */
    SentinelUnk mt_unk;
    sent_init(&mt_unk);
    mt_unk.on_rel = inspect_mt_on_rel;
    g_safe_mt_cleared_before_rel = 0;
    MockEnumMT emt = { &g_emt_vtbl, 0, NULL, &mt_unk };
    MockPin pin = { &g_mpin_vtbl, PINDIR_OUTPUT, 0, (IEnumMediaTypes *)&emt, NULL };
    MockEnumPins ep = { &g_mep_vtbl, (IPin *)&pin, 0 };
    MockFilter flt = { &g_mflt_vtbl, 0, 0, 0, &ep };
    IPin *found = NULL;
    hr = ICaptureGraphBuilder2_FindPin(cgb, (IUnknown *)&flt, PINDIR_OUTPUT, NULL, &MEDIATYPE_Video, FALSE, 0, &found);
    CHECK(FAILED(hr) && !found, "FindPin(non-matching type) hr=%#lx", hr);
    CHECK(mt_unk.releases == 1 && g_safe_mt_cleared_before_rel == 1,
          "safe_mt_free must clear mt->pUnk before Release: rel=%ld cleared=%d",
          mt_unk.releases, g_safe_mt_cleared_before_rel);

    /* 2b. SIB-COM-9 site 1: FindPin EnumPins FAILED(hr) + dirty *ep */
    sent_init(&g_dirty_sent);
    flt.enum_pins_calls = 0;
    flt.dirty_enum_pins_on_call = 1;
    hr = ICaptureGraphBuilder2_FindPin(cgb, (IUnknown *)&flt, PINDIR_OUTPUT, NULL, NULL, FALSE, 0, &found);
    CHECK(FAILED(hr) && g_dirty_sent.releases == 0,
          "CaptureGraphBuilder2::FindPin released dirty *ep: rel=%ld", g_dirty_sent.releases);

    /* 2c. SIB-COM-9 site 2: FindInterface (find_iface_dir) EnumPins FAILED(hr) + dirty *ep */
    sent_init(&g_dirty_sent);
    flt.enum_pins_calls = 0;
    flt.dirty_enum_pins_on_call = 1;
    void *iface = NULL;
    hr = ICaptureGraphBuilder2_FindInterface(cgb, &T_LOOK_DOWNSTREAM_ONLY, NULL, (IBaseFilter *)&flt,
                                             &IID_IAMStreamConfig, &iface);
    CHECK(FAILED(hr) && g_dirty_sent.releases == 0,
          "CaptureGraphBuilder2::find_iface_dir released dirty *ep: rel=%ld", g_dirty_sent.releases);

    /* 2d. SIB-COM-9 site 3: pin_matches_type EnumMediaTypes FAILED(hr) + dirty *em */
    sent_init(&g_dirty_sent);
    flt.enum_pins_calls = 0;
    flt.dirty_enum_pins_on_call = 0;
    pin.dirty_enum_mt = 1;
    hr = ICaptureGraphBuilder2_FindPin(cgb, (IUnknown *)&flt, PINDIR_OUTPUT, NULL, &MEDIATYPE_Video, FALSE, 0, &found);
    CHECK(FAILED(hr) && g_dirty_sent.releases == 0,
          "CaptureGraphBuilder2::pin_matches_type released dirty *em: rel=%ld", g_dirty_sent.releases);
    pin.dirty_enum_mt = 0;

    /* 2e. SIB-COM-9 site 4: find_unconnected_downstream EnumPins FAILED(hr) + dirty *ep */
    IGraphBuilder *gb = NULL;
    hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb, "FilterGraph hr=%#lx", hr);
    if (gb) {
        ICaptureGraphBuilder2_SetFiltergraph(cgb, gb);
        sent_init(&g_dirty_sent);
        /* 1st EnumPins inside FindPin returns connected pin (so FindPin fails); 2nd EnumPins in find_unconnected_downstream returns E_FAIL + dirty *ep */
        MockPin dummy_peer = { &g_mpin_vtbl, PINDIR_INPUT, 0, NULL, NULL };
        pin.connected_peer = (IPin *)&dummy_peer;
        flt.enum_pins_calls = 0;
        flt.dirty_enum_pins_on_call = 2;
        ICaptureGraphBuilder2_RenderStream(cgb, NULL, &MEDIATYPE_Video, (IUnknown *)&flt, NULL, NULL);
        CHECK(g_dirty_sent.releases == 0,
              "CaptureGraphBuilder2::find_unconnected_downstream released dirty *ep: rel=%ld", g_dirty_sent.releases);
        pin.connected_peer = NULL;
        IGraphBuilder_Release(gb);
    }
    ICaptureGraphBuilder2_Release(cgb);

    /* 2f. SIB-COM-9 site 5: WMP put_currentPlaylist QI FAILED(hr) + dirty *pl */
    WmpPlayer4 *wmp = NULL;
    hr = CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWMPPlayer4, (void **)&wmp);
    CHECK(hr == S_OK && wmp, "CoCreateInstance(WMP) hr=%#lx", hr);
    if (wmp) {
        sent_init(&g_dirty_sent);
        DirtyWmpDisp wd = { &g_wdisp_vtbl };
        hr = wmp->lpVtbl->put_currentPlaylist(wmp, (IDispatch *)&wd);
        CHECK(hr == E_INVALIDARG && g_dirty_sent.releases == 0,
              "WMP::put_currentPlaylist released dirty *pl: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
        wmp->lpVtbl->Release(wmp);
    }
}

/* ============================================================================
 * 3. dshow_classes.cpp (GenericOutPin) & qedit.cpp (GrabOut): SIB-COM-5
 * ============================================================================ */
typedef struct MockMemIn MockMemIn;
struct MockMemIn {
    IMemInputPinVtbl *lpVtbl;
    volatile LONG releases;
    int raise_on_rel;
    HRESULT notify_hr;
    IPin *reenter_disc_pin;
    LONG reenter_on_rel;
};
static HRESULT WINAPI mmi_qi(IMemInputPin *m, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMemInputPin)) { *out = m; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mmi_ar(IMemInputPin *m) { (void)m; return 2; }
static ULONG WINAPI mmi_rel(IMemInputPin *m)
{
    MockMemIn *x = (MockMemIn *)m;
    LONG r = InterlockedIncrement(&x->releases);
    if (x->reenter_disc_pin && r == x->reenter_on_rel) {
        IPin *p = x->reenter_disc_pin;
        x->reenter_disc_pin = NULL;
        IPin_Disconnect(p);
    }
    if (x->raise_on_rel && r == x->raise_on_rel) trigger_fault();
    return 1;
}
static HRESULT WINAPI mmi_getalloc(IMemInputPin *m, IMemAllocator **a) { (void)m; *a = NULL; return VFW_E_NO_ALLOCATOR; }
static HRESULT WINAPI mmi_notify(IMemInputPin *m, IMemAllocator *a, BOOL ro) { (void)a;(void)ro; return ((MockMemIn *)m)->notify_hr; }
static HRESULT WINAPI mmi_req(IMemInputPin *m, ALLOCATOR_PROPERTIES *p) { (void)m; memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT WINAPI mmi_recv(IMemInputPin *m, IMediaSample *s) { (void)m;(void)s; return S_OK; }
static HRESULT WINAPI mmi_recvm(IMemInputPin *m, IMediaSample **s, LONG n, LONG *d) { (void)m;(void)s;(void)n; if (d) *d = 0; return S_OK; }
static HRESULT WINAPI mmi_canblk(IMemInputPin *m) { (void)m; return S_FALSE; }
static IMemInputPinVtbl g_mmi_vtbl = {
    mmi_qi, mmi_ar, mmi_rel, mmi_getalloc, mmi_notify, mmi_req, mmi_recv, mmi_recvm, mmi_canblk
};
/* Bad-slots IMemInputPin (slot 4 NotifyAllocator == NULL) */
static IMemInputPinVtbl g_mmi_bad_vtbl = {
    mmi_qi, mmi_ar, mmi_rel, mmi_getalloc, NULL, mmi_req, mmi_recv, mmi_recvm, mmi_canblk
};

typedef struct {
    IPinVtbl *lpVtbl;
    MockMemIn *mem_in;
    int dirty_qi;
} MockRecvPin;
static HRESULT WINAPI mrp_qi(IPin *p, REFIID riid, void **out)
{
    MockRecvPin *m = (MockRecvPin *)p;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) { *out = p; return S_OK; }
    if (IsEqualIID(riid, &IID_IMemInputPin)) {
        if (m->dirty_qi) { *out = &g_dirty_sent; return E_NOINTERFACE; }
        *out = m->mem_in;
        return m->mem_in ? S_OK : E_NOINTERFACE;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mrp_ar(IPin *p) { (void)p; return 2; }
static ULONG WINAPI mrp_rel(IPin *p) { (void)p; return 1; }
static HRESULT WINAPI mrp_qdir(IPin *p, PIN_DIRECTION *d) { (void)p; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI mrp_connto(IPin *p, IPin **out) { (void)p; *out = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mrp_enummt(IPin *p, IEnumMediaTypes **out) { (void)p; *out = NULL; return E_FAIL; }
static IPinVtbl g_mrp_vtbl = {
    mrp_qi, mrp_ar, mrp_rel, mpin_connect, mpin_recvconn, mpin_disc, mrp_connto,
    mpin_connmt, mpin_qpi, mrp_qdir, mpin_qid, mpin_qacc, mrp_enummt, mpin_qic,
    mpin_eos, mpin_bf, mpin_ef, mpin_ns
};

static IPin *find_filter_pin(IBaseFilter *flt, PIN_DIRECTION want)
{
    IEnumPins *ep = NULL;
    if (FAILED(IBaseFilter_EnumPins(flt, &ep)) || !ep) return NULL;
    IPin *p = NULL, *res = NULL;
    while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK && p) {
        PIN_DIRECTION d = PINDIR_INPUT;
        if (SUCCEEDED(IPin_QueryDirection(p, &d)) && d == want) { res = p; break; }
        IPin_Release(p);
    }
    IEnumPins_Release(ep);
    return res;
}

static void test_generic_out_pin_clear_before_release(void)
{
    /* 3a. CLSID_AviDest (fmt_kind_ == 7): NotifyAllocator fails + Release raises SEH */
    IBaseFilter *mux = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mux);
    CHECK(hr == S_OK && mux, "CoCreateInstance(AviDest) hr=%#lx", hr);
    if (mux) {
        IPin *out = find_filter_pin(mux, PINDIR_OUTPUT);
        CHECK(out != NULL, "AviDest output pin");
        if (out) {
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Stream;
            mt.subtype = MEDIASUBTYPE_Avi;

            MockMemIn mi = { &g_mmi_vtbl, 0, 1, E_FAIL, NULL, 0 };
            MockRecvPin rp = { &g_mrp_vtbl, &mi, 0 };
            RAISES(IPin_Connect(out, (IPin *)&rp, &mt));
            mi.raise_on_rel = 0;

            /* Bad-slots case (slot 4 NULL) + Release raises SEH */
            MockMemIn mi_bad = { &g_mmi_bad_vtbl, 0, 1, S_OK, NULL, 0 };
            MockRecvPin rp_bad = { &g_mrp_vtbl, &mi_bad, 0 };
            RAISES(IPin_Connect(out, (IPin *)&rp_bad, &mt));
            mi_bad.raise_on_rel = 0;

            /* Dirty *out on QI failure */
            sent_init(&g_dirty_sent);
            MockRecvPin rp_dirty = { &g_mrp_vtbl, NULL, 1 };
            hr = IPin_Connect(out, (IPin *)&rp_dirty, &mt);
            CHECK(FAILED(hr) && g_dirty_sent.releases == 0,
                  "AviDest on_connect released dirty *out: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);

            IPin_Release(out);
            IBaseFilter_Release(mux);
            CHECK(mi.releases == 1, "AviDest on_connect NotifyAllocator fail double-Release: rel=%ld", mi.releases);
            CHECK(mi_bad.releases == 1, "AviDest on_connect bad-slots double-Release: rel=%ld", mi_bad.releases);
        } else {
            IBaseFilter_Release(mux);
        }
    }

    /* 3b. CLSID_AviDest ~GenericOutPin re-entry into Disconnect() during input_->Release() */
    mux = NULL;
    hr = CoCreateInstance(&T_CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mux);
    if (SUCCEEDED(hr) && mux) {
        IPin *out = find_filter_pin(mux, PINDIR_OUTPUT);
        if (out) {
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Stream;
            mt.subtype = MEDIASUBTYPE_Avi;

            MockMemIn mi = { &g_mmi_vtbl, 0, 0, S_OK, out, 2 };
            MockRecvPin rp = { &g_mrp_vtbl, &mi, 0 };
            hr = IPin_Connect(out, (IPin *)&rp, &mt);
            CHECK(hr == S_OK, "AviDest connect for dtor test hr=%#lx", hr);
            IPin_Release(out);
            IBaseFilter_Release(mux);
            /* Expect 2 releases total (1 from rec_input_ref_ + 1 from input_), NOT 3 (from re-entered Disconnect)! */
            CHECK(mi.releases == 2, "GenericOutPin dtor re-entry double-Release: rel=%ld (want 2)", mi.releases);
        } else {
            IBaseFilter_Release(mux);
        }
    }

    /* 3c. CLSID_AudioRecord (fmt_kind_ == 8): NotifyAllocator fails + Release raises SEH */
    IBaseFilter *arec = NULL;
    hr = CoCreateInstance(&T_CLSID_AudioRecord, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&arec);
    CHECK(hr == S_OK && arec, "CoCreateInstance(AudioRecord) hr=%#lx", hr);
    if (arec) {
        IPin *out = find_filter_pin(arec, PINDIR_OUTPUT);
        if (out) {
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = MEDIASUBTYPE_PCM;
            mt.formattype = FORMAT_WaveFormatEx;
            WAVEFORMATEX wfx;
            memset(&wfx, 0, sizeof(wfx));
            wfx.wFormatTag = WAVE_FORMAT_PCM;
            wfx.nChannels = 2;
            wfx.nSamplesPerSec = 44100;
            wfx.wBitsPerSample = 16;
            wfx.nBlockAlign = 4;
            wfx.nAvgBytesPerSec = 44100 * 4;
            mt.cbFormat = sizeof(wfx);
            mt.pbFormat = (BYTE *)&wfx;

            MockMemIn mi = { &g_mmi_vtbl, 0, 1, E_FAIL, NULL, 0 };
            MockRecvPin rp = { &g_mrp_vtbl, &mi, 0 };
            RAISES(IPin_Connect(out, (IPin *)&rp, &mt));
            mi.raise_on_rel = 0;

            IPin_Release(out);
            IBaseFilter_Release(arec);
            CHECK(mi.releases == 1, "AudioRecord on_connect double-Release: rel=%ld", mi.releases);
        } else {
            IBaseFilter_Release(arec);
        }
    }
}

static void test_qedit_grab_out_on_connect(void)
{
    IBaseFilter *grab = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&grab);
    CHECK(hr == S_OK && grab, "CoCreateInstance(SampleGrabber) hr=%#lx", hr);
    if (!grab) return;

    IPin *pin_in = find_filter_pin(grab, PINDIR_INPUT);
    IPin *pin_out = find_filter_pin(grab, PINDIR_OUTPUT);
    CHECK(pin_in && pin_out, "SampleGrabber pins");
    if (pin_in && pin_out) {
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB24;
        mt.formattype = FORMAT_None;

        MockPin up_pin = { &g_mpin_vtbl, PINDIR_OUTPUT, 0, NULL, NULL };
        hr = IPin_ReceiveConnection(pin_in, (IPin *)&up_pin, &mt);
        CHECK(hr == S_OK, "GrabIn ReceiveConnection hr=%#lx", hr);

        /* Set upstream allocator on GrabIn so GrabOut::on_connect enters if (up_alloc) path */
        IMemInputPin *in_mem = NULL;
        hr = IPin_QueryInterface(pin_in, &IID_IMemInputPin, (void **)&in_mem);
        IMemAllocator *up_alloc = NULL;
        CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&up_alloc);
        if (SUCCEEDED(hr) && in_mem && up_alloc) {
            hr = IMemInputPin_NotifyAllocator(in_mem, up_alloc, FALSE);
            CHECK(hr == S_OK, "GrabIn NotifyAllocator hr=%#lx", hr);
        }
        if (in_mem) IMemInputPin_Release(in_mem);

        /* GrabOut::on_connect: NotifyAllocator fails + Release raises SEH -> must NOT double-Release on Disconnect/Release */
        MockMemIn mi = { &g_mmi_vtbl, 0, 1, E_FAIL, NULL, 0 };
        MockRecvPin rp = { &g_mrp_vtbl, &mi, 0 };
        RAISES(IPin_Connect(pin_out, (IPin *)&rp, &mt));
        mi.raise_on_rel = 0;

        /* Also dirty *out on QI failure */
        sent_init(&g_dirty_sent);
        MockRecvPin rp_dirty = { &g_mrp_vtbl, NULL, 1 };
        hr = IPin_Connect(pin_out, (IPin *)&rp_dirty, &mt);
        CHECK(FAILED(hr) && g_dirty_sent.releases == 0,
              "GrabOut::on_connect released dirty *out: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);

        IPin_Disconnect(pin_out);
        IPin_Disconnect(pin_in);
        if (up_alloc) IMemAllocator_Release(up_alloc);
        IPin_Release(pin_out);
        IPin_Release(pin_in);
        IBaseFilter_Release(grab);
        CHECK(mi.releases == 1, "qedit GrabOut::on_connect double-Release UAF: rel=%ld (want 1)", mi.releases);
        return;
    }
    if (pin_out) IPin_Release(pin_out);
    if (pin_in) IPin_Release(pin_in);
    IBaseFilter_Release(grab);
}

/* ============================================================================
 * 4. quartz.cpp: IFilterInfo get_IsFileSource / get_Filename / put_Filename (SIB-COM-13)
 * ============================================================================ */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad_disp[4];
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *Item)(void *, LONG, IUnknown **);
} AMCollVtbl;
typedef struct { AMCollVtbl *lpVtbl; } AMColl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad_disp[4];
    void   *pad_fi[5]; /* FindPin, get_Name, get_VendorInfo, get_Filter, get_Pins */
    HRESULT (WINAPI *get_IsFileSource)(void *, LONG *);
    HRESULT (WINAPI *get_Filename)(void *, BSTR *);
    HRESULT (WINAPI *put_Filename)(void *, BSTR);
} FilterInfoVtbl;
typedef struct { FilterInfoVtbl *lpVtbl; } FilterInfoObj;

static void test_quartz_filterinfo_dirty_out(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb, "FilterGraph hr=%#lx", hr);
    if (!gb) return;

    MockFilter flt = { &g_mflt_vtbl, 0, 0, 1 /* dirty_qi_filesrc */, NULL };
    hr = IGraphBuilder_AddFilter(gb, (IBaseFilter *)&flt, L"DirtySrc");
    CHECK(hr == S_OK, "AddFilter hr=%#lx", hr);

    IMediaControl *mc = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc);
    CHECK(hr == S_OK && mc, "QI IMediaControl hr=%#lx", hr);
    if (mc) {
        IDispatch *coll_disp = NULL;
        hr = IMediaControl_get_FilterCollection(mc, &coll_disp);
        CHECK(hr == S_OK && coll_disp, "get_FilterCollection hr=%#lx", hr);
        if (coll_disp) {
            AMColl *coll = NULL;
            hr = IDispatch_QueryInterface(coll_disp, &T_IID_IAMCollection, (void **)&coll);
            CHECK(hr == S_OK && coll, "QI IAMCollection hr=%#lx", hr);
            if (coll) {
                IUnknown *item = NULL;
                hr = coll->lpVtbl->Item(coll, 0, &item);
                CHECK(hr == S_OK && item, "IAMCollection::Item(0) hr=%#lx", hr);
                if (item) {
                    FilterInfoObj *fi = NULL;
                    hr = IUnknown_QueryInterface(item, &T_IID_IFilterInfo, (void **)&fi);
                    CHECK(hr == S_OK && fi, "QI IFilterInfo hr=%#lx", hr);
                    if (fi) {
                        sent_init(&g_dirty_sent);
                        LONG is_src = 99;
                        hr = fi->lpVtbl->get_IsFileSource(fi, &is_src);
                        CHECK(hr == S_OK && is_src == 0 && g_dirty_sent.releases == 0,
                              "IFilterInfo::get_IsFileSource dirty *fs: hr=%#lx is_src=%ld rel=%ld",
                              hr, is_src, g_dirty_sent.releases);

                        BSTR fn = NULL;
                        hr = fi->lpVtbl->get_Filename(fi, &fn);
                        CHECK(hr == E_NOINTERFACE && g_dirty_sent.releases == 0,
                              "IFilterInfo::get_Filename dirty *fs: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
                        if (fn) SysFreeString(fn);

                        BSTR arg = SysAllocString(L"test.avi");
                        hr = fi->lpVtbl->put_Filename(fi, arg);
                        CHECK(hr == E_NOINTERFACE && g_dirty_sent.releases == 0,
                              "IFilterInfo::put_Filename dirty *fs: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
                        SysFreeString(arg);
                        fi->lpVtbl->Release(fi);
                    }
                    IUnknown_Release(item);
                }
                coll->lpVtbl->Release(coll);
            }
            IDispatch_Release(coll_disp);
        }
        IMediaControl_Release(mc);
    }
    IGraphBuilder_RemoveFilter(gb, (IBaseFilter *)&flt);
    IGraphBuilder_Release(gb);
}

/* ============================================================================
 * 5. mfplay.cpp: create_item_sync dirty-*out on CreatePresentationDescriptor (SIB-COM-11)
 * ============================================================================ */
typedef struct {
    IMFMediaSourceVtbl *lpVtbl;
    int dirty_cpd;
} MockMFSource;
static HRESULT WINAPI ms_qi(IMFMediaSource *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualIID(riid, &IID_IMFMediaSource)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_ar(IMFMediaSource *s) { (void)s; return 2; }
static ULONG WINAPI ms_rel(IMFMediaSource *s) { (void)s; return 1; }
static HRESULT WINAPI ms_ge(IMFMediaSource *s, DWORD f, IMFMediaEvent **e) { (void)s;(void)f; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_bge(IMFMediaSource *s, IMFAsyncCallback *cb, IUnknown *st) { (void)s;(void)cb;(void)st; return S_OK; }
static HRESULT WINAPI ms_ege(IMFMediaSource *s, IMFAsyncResult *r, IMFMediaEvent **e) { (void)s;(void)r; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_qe(IMFMediaSource *s, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { (void)s;(void)t;(void)g;(void)hr;(void)v; return S_OK; }
static HRESULT WINAPI ms_gc(IMFMediaSource *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI ms_cpd(IMFMediaSource *s, IMFPresentationDescriptor **pd)
{
    MockMFSource *m = (MockMFSource *)s;
    if (m->dirty_cpd) { *pd = (IMFPresentationDescriptor *)&g_dirty_sent; return E_FAIL; }
    *pd = NULL; return E_FAIL;
}
static HRESULT WINAPI ms_start(IMFMediaSource *s, IMFPresentationDescriptor *p, const GUID *g, const PROPVARIANT *v) { (void)s;(void)p;(void)g;(void)v; return S_OK; }
static HRESULT WINAPI ms_stop(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms_pause(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms_shut(IMFMediaSource *s) { (void)s; return S_OK; }
static IMFMediaSourceVtbl g_ms_vtbl = {
    ms_qi, ms_ar, ms_rel, ms_ge, ms_bge, ms_ege, ms_qe, ms_gc, ms_cpd, ms_start, ms_stop, ms_pause, ms_shut
};

typedef HRESULT (WINAPI *mfp_create_fn)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
static void test_mfplay_dirty_out(void)
{
    HMODULE mod = LoadLibraryA("mfplay.dll");
    mfp_create_fn fn = mod ? (mfp_create_fn)(void *)GetProcAddress(mod, "MFPCreateMediaPlayer") : NULL;
    CHECK(fn != NULL, "LoadLibrary(mfplay.dll) / MFPCreateMediaPlayer");
    if (!fn) return;

    IMFPMediaPlayer *player = NULL;
    HRESULT hr = fn(NULL, FALSE, MFP_OPTION_NONE, NULL, NULL, &player);
    CHECK(hr == S_OK && player, "MFPCreateMediaPlayer hr=%#lx", hr);
    if (!player) return;

    sent_init(&g_dirty_sent);
    MockMFSource src = { &g_ms_vtbl, 1 };
    IMFPMediaItem *item = NULL;
    hr = IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&src, TRUE, 0, &item);
    CHECK(FAILED(hr) && !item && g_dirty_sent.releases == 0,
          "mfplay create_item_sync released dirty *pd: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
    IMFPMediaPlayer_Shutdown(player);
    IMFPMediaPlayer_Release(player);
}

/* ============================================================================
 * 6. mfsession.cpp: Session ctor, SetTopology, Session::build (SIB-COM-7,11)
 * ============================================================================ */
/* Mock IMFAttributes that returns dirty *out on GetUnknown for a chosen key */
typedef struct {
    IMFAttributesVtbl *lpVtbl;
    const GUID *dirty_key;
    const GUID *ok_key;
    IUnknown *ok_val;
    const GUID *ok_key2;
    IUnknown *ok_val2;
} MockAttrs;
static HRESULT WINAPI ma_qi(IMFAttributes *a, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes)) { *out = a; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma_ar(IMFAttributes *a) { (void)a; return 2; }
static ULONG WINAPI ma_rel(IMFAttributes *a) { (void)a; return 1; }
static HRESULT WINAPI ma_gi(IMFAttributes *a, REFGUID k, PROPVARIANT *v) { (void)a;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_git(IMFAttributes *a, REFGUID k, MF_ATTRIBUTE_TYPE *t) { (void)a;(void)k;(void)t; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_ci(IMFAttributes *a, REFGUID k, REFPROPVARIANT v, BOOL *r) { (void)a;(void)k;(void)v; if (r) *r = FALSE; return S_OK; }
static HRESULT WINAPI ma_cmp(IMFAttributes *a, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE t, BOOL *r) { (void)a;(void)o;(void)t; if (r) *r = FALSE; return S_OK; }
static HRESULT WINAPI ma_gu32(IMFAttributes *a, REFGUID k, UINT32 *v) { (void)a;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gu64(IMFAttributes *a, REFGUID k, UINT64 *v) { (void)a;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gdbl(IMFAttributes *a, REFGUID k, double *v) { (void)a;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gguid(IMFAttributes *a, REFGUID k, GUID *v) { (void)a;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gslen(IMFAttributes *a, REFGUID k, UINT32 *v) { (void)a;(void)k;(void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gs(IMFAttributes *a, REFGUID k, LPWSTR s, UINT32 c, UINT32 *l) { (void)a;(void)k;(void)s;(void)c;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gas(IMFAttributes *a, REFGUID k, LPWSTR *s, UINT32 *l) { (void)a;(void)k;(void)s;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gbs(IMFAttributes *a, REFGUID k, UINT32 *l) { (void)a;(void)k;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gb(IMFAttributes *a, REFGUID k, UINT8 *b, UINT32 c, UINT32 *l) { (void)a;(void)k;(void)b;(void)c;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gab(IMFAttributes *a, REFGUID k, UINT8 **b, UINT32 *l) { (void)a;(void)k;(void)b;(void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ma_gunk(IMFAttributes *a, REFGUID k, REFIID riid, LPVOID *out)
{
    MockAttrs *m = (MockAttrs *)a;
    (void)riid;
    if (m->ok_key && IsEqualGUID(k, m->ok_key) && m->ok_val) {
        *out = m->ok_val;
        IUnknown_AddRef(m->ok_val);
        return S_OK;
    }
    if (m->ok_key2 && IsEqualGUID(k, m->ok_key2) && m->ok_val2) {
        *out = m->ok_val2;
        IUnknown_AddRef(m->ok_val2);
        return S_OK;
    }
    if (m->dirty_key && IsEqualGUID(k, m->dirty_key)) {
        *out = &g_dirty_sent;
        return MF_E_ATTRIBUTENOTFOUND;
    }
    *out = NULL;
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI ma_si(IMFAttributes *a, REFGUID k, REFPROPVARIANT v) { (void)a;(void)k;(void)v; return S_OK; }
static HRESULT WINAPI ma_di(IMFAttributes *a, REFGUID k) { (void)a;(void)k; return S_OK; }
static HRESULT WINAPI ma_da(IMFAttributes *a) { (void)a; return S_OK; }
static HRESULT WINAPI ma_su32(IMFAttributes *a, REFGUID k, UINT32 v) { (void)a;(void)k;(void)v; return S_OK; }
static HRESULT WINAPI ma_su64(IMFAttributes *a, REFGUID k, UINT64 v) { (void)a;(void)k;(void)v; return S_OK; }
static HRESULT WINAPI ma_sdbl(IMFAttributes *a, REFGUID k, double v) { (void)a;(void)k;(void)v; return S_OK; }
static HRESULT WINAPI ma_sguid(IMFAttributes *a, REFGUID k, REFGUID v) { (void)a;(void)k;(void)v; return S_OK; }
static HRESULT WINAPI ma_ss(IMFAttributes *a, REFGUID k, LPCWSTR v) { (void)a;(void)k;(void)v; return S_OK; }
static HRESULT WINAPI ma_sb(IMFAttributes *a, REFGUID k, const UINT8 *b, UINT32 c) { (void)a;(void)k;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI ma_sunk(IMFAttributes *a, REFGUID k, IUnknown *u) { (void)a;(void)k;(void)u; return S_OK; }
static HRESULT WINAPI ma_ls(IMFAttributes *a) { (void)a; return S_OK; }
static HRESULT WINAPI ma_us(IMFAttributes *a) { (void)a; return S_OK; }
static HRESULT WINAPI ma_gc(IMFAttributes *a, UINT32 *c) { (void)a; *c = 0; return S_OK; }
static HRESULT WINAPI ma_gbi(IMFAttributes *a, UINT32 i, GUID *k, PROPVARIANT *v) { (void)a;(void)i;(void)k;(void)v; return E_INVALIDARG; }
static HRESULT WINAPI ma_cai(IMFAttributes *a, IMFAttributes *d) { (void)a;(void)d; return S_OK; }
static IMFAttributesVtbl g_ma_vtbl = {
    ma_qi, ma_ar, ma_rel, ma_gi, ma_git, ma_ci, ma_cmp, ma_gu32, ma_gu64, ma_gdbl,
    ma_gguid, ma_gslen, ma_gs, ma_gas, ma_gbs, ma_gb, ma_gab, ma_gunk,
    ma_si, ma_di, ma_da, ma_su32, ma_su64, ma_sdbl, ma_sguid, ma_ss, ma_sb, ma_sunk,
    ma_ls, ma_us, ma_gc, ma_gbi, ma_cai
};

/* Mock IUnknown whose QueryInterface writes dirty &g_dirty_sent on E_NOINTERFACE */
typedef struct { IUnknownVtbl *lpVtbl; } DirtyQIUnk;
static HRESULT WINAPI dqi_qi(IUnknown *u, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = u; return S_OK; }
    *out = &g_dirty_sent;
    return E_NOINTERFACE;
}
static ULONG WINAPI dqi_ar(IUnknown *u) { (void)u; return 2; }
static ULONG WINAPI dqi_rel(IUnknown *u) { (void)u; return 1; }
static IUnknownVtbl g_dqi_vtbl = { dqi_qi, dqi_ar, dqi_rel };

/* Mock IMFStreamSink whose GetMediaSink returns E_FAIL + dirty *out */
typedef struct {
    IMFStreamSinkVtbl *lpVtbl;
} DirtyStreamSink;
static HRESULT WINAPI dss_qi(IMFStreamSink *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualIID(riid, &IID_IMFStreamSink)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dss_ar(IMFStreamSink *s) { (void)s; return 2; }
static ULONG WINAPI dss_rel(IMFStreamSink *s) { (void)s; return 1; }
static HRESULT WINAPI dss_ge(IMFStreamSink *s, DWORD f, IMFMediaEvent **e) { (void)s;(void)f; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dss_bge(IMFStreamSink *s, IMFAsyncCallback *cb, IUnknown *st) { (void)s;(void)cb;(void)st; return S_OK; }
static HRESULT WINAPI dss_ege(IMFStreamSink *s, IMFAsyncResult *r, IMFMediaEvent **e) { (void)s;(void)r; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dss_qe(IMFStreamSink *s, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { (void)s;(void)t;(void)g;(void)hr;(void)v; return S_OK; }
static HRESULT WINAPI dss_gms(IMFStreamSink *s, IMFMediaSink **out)
{
    (void)s;
    *out = (IMFMediaSink *)&g_dirty_sent;
    return E_FAIL;
}
static HRESULT WINAPI dss_gid(IMFStreamSink *s, DWORD *id) { (void)s; *id = 0; return S_OK; }
static HRESULT WINAPI dss_gmth(IMFStreamSink *s, IMFMediaTypeHandler **h) { (void)s; *h = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dss_ps(IMFStreamSink *s, IMFSample *smp) { (void)s;(void)smp; return S_OK; }
static HRESULT WINAPI dss_pm(IMFStreamSink *s, MFSTREAMSINK_MARKER_TYPE t, const PROPVARIANT *v, const PROPVARIANT *c) { (void)s;(void)t;(void)v;(void)c; return S_OK; }
static HRESULT WINAPI dss_fl(IMFStreamSink *s) { (void)s; return S_OK; }
static IMFStreamSinkVtbl g_dss_vtbl = {
    dss_qi, dss_ar, dss_rel, dss_ge, dss_bge, dss_ege, dss_qe,
    dss_gms, dss_gid, dss_gmth, dss_ps, dss_pm, dss_fl
};

static void test_mfsession_dirty_out(void)
{
    /* 6a. Session::Session ctor: GetUnknown(MF_SESSION_TOPOLOADER) fails + dirty *out */
    sent_init(&g_dirty_sent);
    MockAttrs ma = { &g_ma_vtbl, &T_MF_SESSION_TOPOLOADER, NULL, NULL, NULL, NULL };
    IMFMediaSession *sess = NULL;
    HRESULT hr = MFCreateMediaSession((IMFAttributes *)&ma, &sess);
    CHECK(hr == S_OK && sess, "MFCreateMediaSession hr=%#lx", hr);
    if (sess) {
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
    }
    CHECK(g_dirty_sent.releases == 0,
          "Session ctor adopted/released dirty custom_loader_: rel=%ld", g_dirty_sent.releases);

    /* 6b. Session::SetTopology: dirty *out on SOURCE, PD, SD GetUnknown failures (SIB-COM-11) */
    sess = NULL;
    hr = MFCreateMediaSession(NULL, &sess);
    CHECK(hr == S_OK && sess, "MFCreateMediaSession(NULL) hr=%#lx", hr);
    if (!sess) return;

    DirtyQIUnk dirty_u = { &g_dqi_vtbl };
    MockMFSource real_src = { &g_ms_vtbl, 0 };
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFStreamDescriptor *sd = NULL;
    MFCreateStreamDescriptor(0, 1, &mt, &sd);
    IMFPresentationDescriptor *pd = NULL;
    MFCreatePresentationDescriptor(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    /* Subcase 1: SOURCE dirty */
    {
        IMFTopology *topo = NULL;
        IMFTopologyNode *sn = NULL;
        MFCreateTopology(&topo);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&dirty_u);
        IMFTopology_AddNode(topo, sn);
        sent_init(&g_dirty_sent);
        hr = IMFMediaSession_SetTopology(sess, 0, topo);
        CHECK(hr == MF_E_TOPO_MISSING_SOURCE && g_dirty_sent.releases == 0,
              "SetTopology dirty SOURCE: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
        IMFTopologyNode_Release(sn);
        IMFTopology_Release(topo);
    }
    /* Subcase 2: PD dirty */
    {
        IMFTopology *topo = NULL;
        IMFTopologyNode *sn = NULL;
        MFCreateTopology(&topo);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&real_src);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)&dirty_u);
        IMFTopology_AddNode(topo, sn);
        sent_init(&g_dirty_sent);
        hr = IMFMediaSession_SetTopology(sess, 0, topo);
        CHECK(hr == MF_E_TOPO_MISSING_PRESENTATION_DESCRIPTOR && g_dirty_sent.releases == 0,
              "SetTopology dirty PD: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
        IMFTopologyNode_Release(sn);
        IMFTopology_Release(topo);
    }
    /* Subcase 3: SD dirty */
    {
        IMFTopology *topo = NULL;
        IMFTopologyNode *sn = NULL;
        MFCreateTopology(&topo);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&real_src);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)&dirty_u);
        IMFTopology_AddNode(topo, sn);
        sent_init(&g_dirty_sent);
        hr = IMFMediaSession_SetTopology(sess, 0, topo);
        CHECK(hr == MF_E_TOPO_MISSING_STREAM_DESCRIPTOR && g_dirty_sent.releases == 0,
              "SetTopology dirty SD: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
        IMFTopologyNode_Release(sn);
        IMFTopology_Release(topo);
    }
    /* Subcase 4: Session::build GetMediaSink fails + dirty *out (mfsession.cpp:3409-3412) */
    {
        IMFTopology *topo = NULL;
        IMFTopologyNode *sn = NULL, *on = NULL;
        DirtyStreamSink dss = { &g_dss_vtbl };
        MFCreateTopology(&topo);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&real_src);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
        IMFTopologyNode_SetObject(on, (IUnknown *)&dss);
        IMFTopology_AddNode(topo, sn);
        IMFTopology_AddNode(topo, on);
        IMFTopologyNode_ConnectOutput(sn, 0, on, 0);
        sent_init(&g_dirty_sent);
        hr = IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        CHECK(hr == S_OK, "SetTopology(NORESOLUTION) hr=%#lx", hr);
        if (hr == S_OK) {
            for (int i = 0; i < 4; i++) {
                IMFMediaEvent *ev = NULL;
                if (FAILED(IMFMediaSession_GetEvent(sess, 0, &ev)) || !ev) break;
                MediaEventType et = MEUnknown;
                IMFMediaEvent_GetType(ev, &et);
                IMFMediaEvent_Release(ev);
                if (et == MESessionTopologyStatus) break;
            }
        }
        CHECK(g_dirty_sent.releases == 0,
              "Session::build adopted/released dirty media_sink: rel=%ld", g_dirty_sent.releases);
        IMFTopologyNode_Release(on);
        IMFTopologyNode_Release(sn);
        IMFTopology_Release(topo);
    }

    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
    IMFMediaSession_Shutdown(sess);
    IMFMediaSession_Release(sess);
}

/* ============================================================================
 * 7. mftransform.cpp: ProcessInput dirty-*out on ConvertToContiguousBuffer (SIB-COM-11)
 * ============================================================================ */
typedef struct {
    IMFSampleVtbl *lpVtbl;
} DirtySample;
static HRESULT WINAPI dsmp_qi(IMFSample *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) || IsEqualIID(riid, &IID_IMFSample)) {
        *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dsmp_ar(IMFSample *s) { (void)s; return 2; }
static ULONG WINAPI dsmp_rel(IMFSample *s) { (void)s; return 1; }
static HRESULT WINAPI dsmp_gsf(IMFSample *s, DWORD *f) { (void)s; *f = 0; return S_OK; }
static HRESULT WINAPI dsmp_ssf(IMFSample *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI dsmp_gst(IMFSample *s, LONGLONG *t) { (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI dsmp_sst(IMFSample *s, LONGLONG t) { (void)s;(void)t; return S_OK; }
static HRESULT WINAPI dsmp_gsd(IMFSample *s, LONGLONG *d) { (void)s; *d = 0; return S_OK; }
static HRESULT WINAPI dsmp_ssd(IMFSample *s, LONGLONG d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI dsmp_gbc(IMFSample *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static HRESULT WINAPI dsmp_gbbi(IMFSample *s, DWORD i, IMFMediaBuffer **b) { (void)s;(void)i; *b = NULL; return E_FAIL; }
static HRESULT WINAPI dsmp_ctcb(IMFSample *s, IMFMediaBuffer **b)
{
    (void)s;
    *b = (IMFMediaBuffer *)&g_dirty_sent;
    return E_FAIL;
}
static HRESULT WINAPI dsmp_ab(IMFSample *s, IMFMediaBuffer *b) { (void)s;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI dsmp_rbbi(IMFSample *s, DWORD i) { (void)s;(void)i; return E_NOTIMPL; }
static HRESULT WINAPI dsmp_rab(IMFSample *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI dsmp_gtl(IMFSample *s, DWORD *l) { (void)s; *l = 0; return S_OK; }
static HRESULT WINAPI dsmp_ctb(IMFSample *s, IMFMediaBuffer *b) { (void)s;(void)b; return E_NOTIMPL; }
static IMFSampleVtbl g_dsmp_vtbl = {
    dsmp_qi, dsmp_ar, dsmp_rel,
    (void *)ma_gi, (void *)ma_git, (void *)ma_ci, (void *)ma_cmp, (void *)ma_gu32, (void *)ma_gu64,
    (void *)ma_gdbl, (void *)ma_gguid, (void *)ma_gslen, (void *)ma_gs, (void *)ma_gas, (void *)ma_gbs,
    (void *)ma_gb, (void *)ma_gab, (void *)ma_gunk, (void *)ma_si, (void *)ma_di, (void *)ma_da,
    (void *)ma_su32, (void *)ma_su64, (void *)ma_sdbl, (void *)ma_sguid, (void *)ma_ss, (void *)ma_sb,
    (void *)ma_sunk, (void *)ma_ls, (void *)ma_us, (void *)ma_gc, (void *)ma_gbi, (void *)ma_cai,
    dsmp_gsf, dsmp_ssf, dsmp_gst, dsmp_sst, dsmp_gsd, dsmp_ssd, dsmp_gbc, dsmp_gbbi,
    dsmp_ctcb, dsmp_ab, dsmp_rbbi, dsmp_rab, dsmp_gtl, dsmp_ctb
};

static void test_mftransform_dirty_out(void)
{
    /* 7a. H264 Decoder MFT (compressed non-WMA branch, mftransform.cpp:2968-2969) */
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_MSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft, "CoCreateInstance(H264DecMFT) hr=%#lx", hr);
    if (mft) {
        IMFMediaType *in_mt = NULL, *out_mt = NULL;
        MFCreateMediaType(&in_mt);
        IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
        IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);
        hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
        CHECK(hr == S_OK, "H264 SetInputType hr=%#lx", hr);
        hr = IMFTransform_GetOutputAvailableType(mft, 0, 0, &out_mt);
        if (SUCCEEDED(hr) && out_mt) {
            hr = IMFTransform_SetOutputType(mft, 0, out_mt, 0);
            CHECK(hr == S_OK, "H264 SetOutputType hr=%#lx", hr);
            IMFMediaType_Release(out_mt);
        }
        IMFMediaType_Release(in_mt);

        sent_init(&g_dirty_sent);
        DirtySample ds = { &g_dsmp_vtbl };
        hr = IMFTransform_ProcessInput(mft, 0, (IMFSample *)&ds, 0);
        CHECK(hr == E_INVALIDARG && g_dirty_sent.releases == 0,
              "H264 MFT ProcessInput released dirty *b: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
        IMFTransform_Release(mft);
    }

    /* 7b. WMA Decoder MFT (is_wmadec() branch, mftransform.cpp:2950-2951) */
    mft = NULL;
    hr = CoCreateInstance(&T_CLSID_CWMADecMediaObject, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft, "CoCreateInstance(WMADecMFT) hr=%#lx", hr);
    if (mft) {
        IMFMediaType *in_mt = NULL, *out_mt = NULL;
        MFCreateMediaType(&in_mt);
        IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFAudioFormat_WMAudioV8);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 1487);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        static const BYTE wma_ud[10] = { 0, 0x88, 0, 0, 0x0f, 0, 0, 0, 0, 0 };
        IMFMediaType_SetBlob(in_mt, &MF_MT_USER_DATA, wma_ud, sizeof(wma_ud));
        hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
        CHECK(hr == S_OK, "WMA SetInputType hr=%#lx", hr);
        hr = IMFTransform_GetOutputAvailableType(mft, 0, 0, &out_mt);
        if (SUCCEEDED(hr) && out_mt) {
            hr = IMFTransform_SetOutputType(mft, 0, out_mt, 0);
            CHECK(hr == S_OK, "WMA SetOutputType hr=%#lx", hr);
            IMFMediaType_Release(out_mt);
        }
        IMFMediaType_Release(in_mt);

        sent_init(&g_dirty_sent);
        DirtySample ds = { &g_dsmp_vtbl };
        hr = IMFTransform_ProcessInput(mft, 0, (IMFSample *)&ds, 0);
        CHECK(hr == E_INVALIDARG && g_dirty_sent.releases == 0,
              "WMA MFT ProcessInput released dirty *b: hr=%#lx rel=%ld", hr, g_dirty_sent.releases);
        IMFTransform_Release(mft);
    }
}

/* ============================================================================
 * 8. mfengine.cpp: CreateInstance dirty-*out + drop_program_objects SEH unwind (SIB-COM-7)
 * ============================================================================ */
typedef struct {
    IMFMediaEngineNotifyVtbl *lpVtbl;
    volatile LONG refs;
} MockEngineNotify;
static HRESULT WINAPI men_qi(IMFMediaEngineNotify *n, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEngineNotify)) { *out = n; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI men_ar(IMFMediaEngineNotify *n) { return (ULONG)InterlockedIncrement(&((MockEngineNotify *)n)->refs); }
static ULONG WINAPI men_rel(IMFMediaEngineNotify *n) { return (ULONG)InterlockedDecrement(&((MockEngineNotify *)n)->refs); }
static HRESULT WINAPI men_ev(IMFMediaEngineNotify *n, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)n;(void)ev;(void)p1;(void)p2; return S_OK; }
static IMFMediaEngineNotifyVtbl g_men_vtbl = { men_qi, men_ar, men_rel, men_ev };

/* Minimal IMFByteStream that only counts AddRef/Release */
typedef struct {
    IMFByteStreamVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
} MockByteStream;
static HRESULT WINAPI mbs_qi(IMFByteStream *b, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFByteStream)) { *out = b; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbs_ar(IMFByteStream *b) { return (ULONG)InterlockedIncrement(&((MockByteStream *)b)->addrefs); }
static ULONG WINAPI mbs_rel(IMFByteStream *b) { return (ULONG)InterlockedIncrement(&((MockByteStream *)b)->releases); }
static HRESULT WINAPI mbs_gc(IMFByteStream *b, DWORD *c) { (void)b; *c = 0; return S_OK; }
static HRESULT WINAPI mbs_gl(IMFByteStream *b, QWORD *l) { (void)b; *l = 0; return S_OK; }
static HRESULT WINAPI mbs_sl(IMFByteStream *b, QWORD l) { (void)b;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI mbs_gcp(IMFByteStream *b, QWORD *p) { (void)b; *p = 0; return S_OK; }
static HRESULT WINAPI mbs_scp(IMFByteStream *b, QWORD p) { (void)b;(void)p; return S_OK; }
static HRESULT WINAPI mbs_ieos(IMFByteStream *b, BOOL *e) { (void)b; *e = TRUE; return S_OK; }
static HRESULT WINAPI mbs_rd(IMFByteStream *b, BYTE *d, ULONG c, ULONG *r) { (void)b;(void)d;(void)c; *r = 0; return S_OK; }
static HRESULT WINAPI mbs_brd(IMFByteStream *b, BYTE *d, ULONG c, IMFAsyncCallback *cb, IUnknown *st) { (void)b;(void)d;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_erd(IMFByteStream *b, IMFAsyncResult *r, ULONG *c) { (void)b;(void)r; *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI mbs_wr(IMFByteStream *b, const BYTE *d, ULONG c, ULONG *w) { (void)b;(void)d;(void)c;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mbs_bwr(IMFByteStream *b, const BYTE *d, ULONG c, IMFAsyncCallback *cb, IUnknown *st) { (void)b;(void)d;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_ewr(IMFByteStream *b, IMFAsyncResult *r, ULONG *w) { (void)b;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mbs_sk(IMFByteStream *b, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *p) { (void)b;(void)o;(void)off;(void)f; *p = 0; return S_OK; }
static HRESULT WINAPI mbs_fl(IMFByteStream *b) { (void)b; return S_OK; }
static HRESULT WINAPI mbs_cl(IMFByteStream *b) { (void)b; return S_OK; }
static IMFByteStreamVtbl g_mbs_vtbl = {
    mbs_qi, mbs_ar, mbs_rel, mbs_gc, mbs_gl, mbs_sl, mbs_gcp, mbs_scp, mbs_ieos,
    mbs_rd, mbs_brd, mbs_erd, mbs_wr, mbs_bwr, mbs_ewr, mbs_sk, mbs_fl, mbs_cl
};

static void test_mfengine_dirty_out_and_drop(void)
{
    IMFMediaEngineClassFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_MFMediaEngineCF, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf, "CoCreateInstance(MFMediaEngineClassFactory) hr=%#lx", hr);
    if (!cf) return;

    /* 8a. CreateInstance dirty *out on MF_MEDIA_ENGINE_DXGI_MANAGER GetUnknown failure */
    sent_init(&g_dirty_sent);
    MockEngineNotify notify = { &g_men_vtbl, 0 };
    MockAttrs ma = { &g_ma_vtbl, &T_MF_ME_DXGI_MANAGER, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify, NULL, NULL };
    IMFMediaEngine *eng = NULL;
    hr = IMFMediaEngineClassFactory_CreateInstance(cf, MF_MEDIA_ENGINE_AUDIOONLY, (IMFAttributes *)&ma, &eng);
    CHECK(hr == S_OK && eng, "MediaEngine CreateInstance (dirty dxgi) hr=%#lx", hr);
    if (eng) {
        IMFMediaEngine_Shutdown(eng);
        IMFMediaEngine_Release(eng);
    }
    CHECK(g_dirty_sent.releases == 0,
          "MFMediaEngine CreateInstance adopted/released dirty dxgi_: rel=%ld", g_dirty_sent.releases);

    /* 8b. drop_program_objects(): dxgi_->Release() raises SEH -> ~Engine() runs drop_program_objects()
     *     again via gone() UnwindUndo: dxgi_ must NOT be double-Released AND bytes_ must still be dropped! */
    SentinelUnk dxgi_unk;
    sent_init(&dxgi_unk);
    dxgi_unk.raise_on_rel = 1;
    MockEngineNotify notify2 = { &g_men_vtbl, 0 };
    MockAttrs ma2 = { &g_ma_vtbl, NULL,
                      &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify2,
                      &T_MF_ME_DXGI_MANAGER, (IUnknown *)&dxgi_unk };
    eng = NULL;
    hr = IMFMediaEngineClassFactory_CreateInstance(cf, MF_MEDIA_ENGINE_AUDIOONLY, (IMFAttributes *)&ma2, &eng);
    CHECK(hr == S_OK && eng, "MediaEngine CreateInstance (SEH dxgi) hr=%#lx", hr);
    if (eng) {
        IMFMediaEngineEx *ex = NULL;
        MockByteStream bs = { &g_mbs_vtbl, 0, 0 };
        if (SUCCEEDED(IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineEx, (void **)&ex)) && ex) {
            BSTR url = SysAllocString(L"test.wav");
            IMFMediaEngineEx_SetSourceFromByteStream(ex, (IMFByteStream *)&bs, url);
            SysFreeString(url);
            IMFMediaEngineEx_Release(ex);
        }
        IMFMediaEngine_Shutdown(eng);
        RAISES(IMFMediaEngine_Release(eng));
        dxgi_unk.raise_on_rel = 0;
        CHECK(dxgi_unk.releases == 1,
              "mfengine drop_program_objects double-Release UAF on dxgi_: rel=%ld (want 1)", dxgi_unk.releases);
        CHECK(bs.addrefs > 0 && bs.releases == bs.addrefs,
              "mfengine drop_program_objects leaked bytes_ after dxgi SEH: add=%ld rel=%ld", bs.addrefs, bs.releases);
    }

    IMFMediaEngineClassFactory_Release(cf);
}

/* ============================================================================
 * 9. mfsession.cpp: SIB-OOM-1 [P0] ConnectOutput & set_pref uncapped DWORD wrap/OOM
 * ============================================================================ */
static void test_mfsession_node_index_cap(void)
{
    IMFTopologyNode *sn = NULL, *on = NULL;
    HRESULT hr = MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
    CHECK(hr == S_OK && sn, "MFCreateTopologyNode(source) hr=%#lx", hr);
    hr = MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
    CHECK(hr == S_OK && on, "MFCreateTopologyNode(output) hr=%#lx", hr);
    if (sn && on) {
        hr = IMFTopologyNode_ConnectOutput(sn, 0xFFFFFFFFu, on, 0);
        CHECK(hr == E_INVALIDARG, "ConnectOutput(out=0xFFFFFFFF) hr=%#lx (want E_INVALIDARG)", hr);
        hr = IMFTopologyNode_ConnectOutput(sn, 0, on, 0xFFFFFFFFu);
        CHECK(hr == E_INVALIDARG, "ConnectOutput(in=0xFFFFFFFF) hr=%#lx (want E_INVALIDARG)", hr);
        hr = IMFTopologyNode_ConnectOutput(sn, 0x7FFFFFFFu, on, 0);
        CHECK(hr == E_INVALIDARG, "ConnectOutput(out=0x7FFFFFFF) hr=%#lx (want E_INVALIDARG)", hr);
        hr = IMFTopologyNode_ConnectOutput(sn, 0, on, 0x7FFFFFFFu);
        CHECK(hr == E_INVALIDARG, "ConnectOutput(in=0x7FFFFFFF) hr=%#lx (want E_INVALIDARG)", hr);

        IMFMediaType *mt = NULL;
        MFCreateMediaType(&mt);
        if (mt) {
            hr = IMFTopologyNode_SetOutputPrefType(sn, 0xFFFFFFFFu, mt);
            CHECK(hr == E_INVALIDARG, "SetOutputPrefType(0xFFFFFFFF) hr=%#lx (want E_INVALIDARG)", hr);
            hr = IMFTopologyNode_SetOutputPrefType(sn, 0x7FFFFFFFu, mt);
            CHECK(hr == E_INVALIDARG, "SetOutputPrefType(0x7FFFFFFF) hr=%#lx (want E_INVALIDARG)", hr);
            hr = IMFTopologyNode_SetInputPrefType(on, 0xFFFFFFFFu, mt);
            CHECK(hr == E_INVALIDARG, "SetInputPrefType(0xFFFFFFFF) hr=%#lx (want E_INVALIDARG)", hr);
            hr = IMFTopologyNode_SetInputPrefType(on, 0x7FFFFFFFu, mt);
            CHECK(hr == E_INVALIDARG, "SetInputPrefType(0x7FFFFFFF) hr=%#lx (want E_INVALIDARG)", hr);
            IMFMediaType_Release(mt);
        }
    }
    if (on) IMFTopologyNode_Release(on);
    if (sn) IMFTopologyNode_Release(sn);
}

int main(void)
{
    g_bad = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    if (!g_bad) { printf("FAIL VirtualAlloc\n"); return 1; }
    PVOID veh = AddVectoredExceptionHandler(1, on_fault);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_dshow_base_mt_free();
    test_dshow_classes_safe_mt_and_dirty_out();
    test_generic_out_pin_clear_before_release();
    test_qedit_grab_out_on_connect();
    test_quartz_filterinfo_dirty_out();
    test_mfplay_dirty_out();
    test_mfsession_dirty_out();
    test_mftransform_dirty_out();
    test_mfengine_dirty_out_and_drop();
    test_mfsession_node_index_cap();

    MFShutdown();
    CoUninitialize();
    RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        printf("TEST_SIB_COM_MEDIA_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_SIB_COM_MEDIA_1440 OK (%d passed)\n", g_pass);
    return 0;
}
