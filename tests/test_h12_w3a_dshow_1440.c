/*
 * Hunt-12 Wave 3A DirectShow Regression Test:
 *   - H12M-3:  Allocator off-lock outer AddRef & mt_free, Renderer::eos_thread_proc off-lock
 *              clock_->GetTime, and mt_copy COM probe/AppCall.
 *   - H12M-4:  PullSplitterFilter::Stop() UnwindUndo for stopping_ + off-UnwindLock thread_join.
 *   - H12M-5:  AMStreamPin::receive_video & DDAllocator::GetBuffer UnwindUndo + surf_ probe/AppCall.
 *   - H12M-10: TransformFilter::receive MPEG audio/video bounded non-throwing sample alloc.
 *   - H12M-11: AMStreamEnumMT::Next(1, &pmt, NULL) & Skip() past end returning S_FALSE.
 *   - H12M-13: OutputPin::Connect / on_connect / PassThruSeeking COM probes, AppCall, CallRefs.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <ddraw.h>
#include <amstream.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0123456u

DEFINE_GUID(T_CLSID_NullRenderer,      0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(T_CLSID_WAVEParser,        0xd51bd5a1, 0x7548, 0x11cf, 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a);
DEFINE_GUID(T_CLSID_CMpegAudioCodec,   0x4a2286e0, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_CLSID_CMpegVideoCodec,   0xfeb50740, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_SUB_MPEG1AudioPayload,   0x00000050, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_SUB_MPEG1Payload,        0xe436eb81, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_FORMAT_MPEGVideo,        0x05589f82, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);

static jmp_buf g_jmp;
static volatile LONG g_catch_armed = 0;
static volatile DWORD g_catch_tid = 0;
static volatile DWORD g_caught_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        GetCurrentThreadId() == g_catch_tid &&
        (ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) &&
        InterlockedExchange(&g_catch_armed, 0)) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    volatile int caught_ = 1; \
    g_caught_code = 0; \
    g_catch_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_catch_armed, 1); \
    if (!setjmp(g_jmp)) { stmt; caught_ = 0; InterlockedExchange(&g_catch_armed, 0); } \
    caught_; \
})

/* ================================================================== H12M-3 */

typedef struct {
    IUnknown iface;
    LONG ref;
    LONG throw_addref;
    IUnknown *inner;
} AggOuter;

static HRESULT WINAPI agg_qi(IUnknown *s, REFIID iid, void **out)
{
    AggOuter *o = (AggOuter *)s;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&o->ref); *out = s; return S_OK; }
    if (o->inner) return IUnknown_QueryInterface(o->inner, iid, out);
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI agg_addref(IUnknown *s)
{
    AggOuter *o = (AggOuter *)s;
    if (InterlockedExchange(&o->throw_addref, 0))
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&o->ref);
}
static ULONG WINAPI agg_release(IUnknown *s)
{
    AggOuter *o = (AggOuter *)s;
    return (ULONG)InterlockedDecrement(&o->ref);
}
static IUnknownVtbl g_agg_vtbl = { agg_qi, agg_addref, agg_release };

static DWORD WINAPI alloc_probe_thread(void *arg)
{
    IMemAllocator *al = (IMemAllocator *)arg;
    ALLOCATOR_PROPERTIES ap = { 0 };
    return (DWORD)IMemAllocator_GetProperties(al, &ap);
}

typedef struct {
    IUnknown iface;
    LONG ref;
    IMemAllocator *alloc;
    int probe_ok;
} MtUnkProbe;

static HRESULT WINAPI mtunk_qi(IUnknown *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((MtUnkProbe *)s)->ref); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mtunk_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MtUnkProbe *)s)->ref); }
static ULONG WINAPI mtunk_release(IUnknown *s)
{
    MtUnkProbe *u = (MtUnkProbe *)s;
    LONG r = InterlockedDecrement(&u->ref);
    if (r == 1 && u->alloc) {
        /* Called from Allocator::Decommit / GetBuffer: Allocator::lock_ must NOT be held! */
        HANDLE th = CreateThread(NULL, 0, alloc_probe_thread, u->alloc, 0, NULL);
        if (th) {
            if (WaitForSingleObject(th, 1200) == WAIT_OBJECT_0) {
                DWORD ec = 1;
                GetExitCodeThread(th, &ec);
                u->probe_ok = (ec == (DWORD)S_OK);
            }
            CloseHandle(th);
        }
    }
    return (ULONG)r;
}
static IUnknownVtbl g_mtunk_vtbl = { mtunk_qi, mtunk_addref, mtunk_release };

/* Custom IReferenceClock for Renderer::eos_thread_proc off-lock test */
typedef struct {
    IReferenceClock iface;
    LONG ref;
    DWORD main_tid;
    HANDLE ev_in_gettime;
    HANDLE ev_resume_gettime;
    LONG hit_eos_thread;
} MockClock;

static HRESULT WINAPI clk_qi(IReferenceClock *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IReferenceClock)) {
        InterlockedIncrement(&((MockClock *)s)->ref); *out = s; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI clk_addref(IReferenceClock *s) { return (ULONG)InterlockedIncrement(&((MockClock *)s)->ref); }
static ULONG WINAPI clk_release(IReferenceClock *s) { return (ULONG)InterlockedDecrement(&((MockClock *)s)->ref); }
static HRESULT WINAPI clk_gettime(IReferenceClock *s, REFERENCE_TIME *t)
{
    MockClock *c = (MockClock *)s;
    if (GetCurrentThreadId() != c->main_tid && InterlockedExchange(&c->hit_eos_thread, 1) == 0) {
        SetEvent(c->ev_in_gettime);
        WaitForSingleObject(c->ev_resume_gettime, 2000);
        *t = 100000000LL; /* past target so eos thread exits promptly */
        return S_OK;
    }
    *t = 0;
    return S_OK;
}
static HRESULT WINAPI clk_advise_time(IReferenceClock *s, REFERENCE_TIME a, REFERENCE_TIME b, HEVENT h, DWORD_PTR *c)
{ (void)s; (void)a; (void)b; (void)h; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI clk_advise_per(IReferenceClock *s, REFERENCE_TIME a, REFERENCE_TIME b, HSEMAPHORE h, DWORD_PTR *c)
{ (void)s; (void)a; (void)b; (void)h; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI clk_unadvise(IReferenceClock *s, DWORD_PTR c) { (void)s; (void)c; return S_OK; }
static IReferenceClockVtbl g_clk_vtbl = { clk_qi, clk_addref, clk_release, clk_gettime, clk_advise_time, clk_advise_per, clk_unadvise };

/* Minimal mock output pin (also optionally exposes IMediaSeeking for H12M-13) */
typedef struct {
    IPin iface;
    IMediaSeeking seek_iface;
    LONG ref;
    LONG seek_ref;
    LONG throw_get_cur_pos;
    int expose_seek;
} MockOutPin;

#define MOP_FROM_SEEK(p) ((MockOutPin *)((BYTE *)(p) - offsetof(MockOutPin, seek_iface)))
static HRESULT WINAPI mop_qi(IPin *s, REFIID iid, void **out)
{
    MockOutPin *p = (MockOutPin *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        InterlockedIncrement(&p->ref); *out = &p->iface; return S_OK;
    }
    if (p->expose_seek && IsEqualIID(iid, &IID_IMediaSeeking)) {
        InterlockedIncrement(&p->seek_ref); *out = &p->seek_iface; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mop_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((MockOutPin *)s)->ref); }
static ULONG WINAPI mop_release(IPin *s) { return (ULONG)InterlockedDecrement(&((MockOutPin *)s)->ref); }
static HRESULT WINAPI mop_connect(IPin *s, IPin *r, const AM_MEDIA_TYPE *m) { (void)s; (void)r; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mop_recvconn(IPin *s, IPin *c, const AM_MEDIA_TYPE *m) { (void)s; (void)c; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mop_disc(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI mop_connto(IPin *s, IPin **p) { (void)s; if (p) *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mop_connmt(IPin *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mop_qinfo(IPin *s, PIN_INFO *i) { (void)s; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mop_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mop_qid(IPin *s, LPWSTR *id) { (void)s; if (id) *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mop_qacc(IPin *s, const AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI mop_enummt(IPin *s, IEnumMediaTypes **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mop_qic(IPin *s, IPin **p, ULONG *n) { (void)s; (void)p; if (n) *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI mop_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI mop_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI mop_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI mop_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_mop_vtbl = {
    mop_qi, mop_addref, mop_release, mop_connect, mop_recvconn, mop_disc, mop_connto,
    mop_connmt, mop_qinfo, mop_qdir, mop_qid, mop_qacc, mop_enummt, mop_qic, mop_eos, mop_bf, mop_ef, mop_ns
};

static HRESULT WINAPI msk_qi(IMediaSeeking *s, REFIID iid, void **out) { return mop_qi(&MOP_FROM_SEEK(s)->iface, iid, out); }
static ULONG WINAPI msk_addref(IMediaSeeking *s) { return (ULONG)InterlockedIncrement(&MOP_FROM_SEEK(s)->seek_ref); }
static ULONG WINAPI msk_release(IMediaSeeking *s) { return (ULONG)InterlockedDecrement(&MOP_FROM_SEEK(s)->seek_ref); }
static HRESULT WINAPI msk_getcaps(IMediaSeeking *s, DWORD *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI msk_chkcaps(IMediaSeeking *s, DWORD *c) { (void)s; (void)c; return S_FALSE; }
static HRESULT WINAPI msk_isfmt(IMediaSeeking *s, const GUID *f) { (void)s; (void)f; return S_FALSE; }
static HRESULT WINAPI msk_qpref(IMediaSeeking *s, GUID *f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI msk_getfmt(IMediaSeeking *s, GUID *f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI msk_isuse(IMediaSeeking *s, const GUID *f) { (void)s; (void)f; return S_FALSE; }
static HRESULT WINAPI msk_setfmt(IMediaSeeking *s, const GUID *f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI msk_getdur(IMediaSeeking *s, LONGLONG *d) { (void)s; if (d) *d = 0; return S_OK; }
static HRESULT WINAPI msk_getstop(IMediaSeeking *s, LONGLONG *d) { (void)s; if (d) *d = 0; return S_OK; }
static HRESULT WINAPI msk_getcur(IMediaSeeking *s, LONGLONG *c)
{
    MockOutPin *p = MOP_FROM_SEEK(s);
    if (InterlockedExchange(&p->throw_get_cur_pos, 0))
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (c) *c = 12345;
    return S_OK;
}
static HRESULT WINAPI msk_conv(IMediaSeeking *s, LONGLONG *t, const GUID *tf, LONGLONG src, const GUID *sf) { (void)s; (void)t; (void)tf; (void)src; (void)sf; return E_NOTIMPL; }
static HRESULT WINAPI msk_setpos(IMediaSeeking *s, LONGLONG *c, DWORD cf, LONGLONG *st, DWORD sf) { (void)s; (void)c; (void)cf; (void)st; (void)sf; return S_OK; }
static HRESULT WINAPI msk_getpos(IMediaSeeking *s, LONGLONG *c, LONGLONG *st) { (void)s; (void)c; (void)st; return S_OK; }
static HRESULT WINAPI msk_getav(IMediaSeeking *s, LONGLONG *e, LONGLONG *l) { (void)s; (void)e; (void)l; return S_OK; }
static HRESULT WINAPI msk_setrate(IMediaSeeking *s, double r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI msk_getrate(IMediaSeeking *s, double *r) { (void)s; if (r) *r = 1.0; return S_OK; }
static HRESULT WINAPI msk_getpre(IMediaSeeking *s, LONGLONG *p) { (void)s; if (p) *p = 0; return S_OK; }
static IMediaSeekingVtbl g_msk_vtbl = {
    msk_qi, msk_addref, msk_release, msk_getcaps, msk_chkcaps, msk_isfmt, msk_qpref, msk_getfmt,
    msk_isuse, msk_setfmt, msk_getdur, msk_getstop, msk_getcur, msk_conv, msk_setpos, msk_getpos,
    msk_getav, msk_setrate, msk_getrate, msk_getpre
};

static DWORD WINAPI filter_getstate_thread(void *arg)
{
    IBaseFilter *f = (IBaseFilter *)arg;
    FILTER_STATE st = State_Stopped;
    return (DWORD)IBaseFilter_GetState(f, 0, &st);
}

static void test_h12m3(void)
{
    /* 3a: Aggregated MemoryAllocator GetBuffer unwind in outer->AddRef must NOT leak Allocator::lock_ */
    AggOuter outer = { { &g_agg_vtbl }, 1, 0, NULL };
    HRESULT hr = CoCreateInstance(&CLSID_MemoryAllocator, &outer.iface, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&outer.inner);
    CHECK(hr == S_OK && outer.inner != NULL, "H12M-3a: agg CoCreateInstance hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && outer.inner) {
        IMemAllocator *al = NULL;
        hr = IUnknown_QueryInterface(outer.inner, &IID_IMemAllocator, (void **)&al);
        CHECK(hr == S_OK && al != NULL, "H12M-3a: QI IMemAllocator hr=%#lx", (unsigned long)hr);
        if (al) {
            ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, act = { 0 };
            CHECK(IMemAllocator_SetProperties(al, &req, &act) == S_OK, "H12M-3a: SetProperties");
            CHECK(IMemAllocator_Commit(al) == S_OK, "H12M-3a: Commit");
            outer.throw_addref = 1;
            IMediaSample *smp = NULL;
            int caught = CATCH_EXC(IMemAllocator_GetBuffer(al, &smp, NULL, NULL, 0));
            CHECK(caught && g_caught_code == TEST_EXC_CODE, "H12M-3a: expected unwind caught=%d code=%#lx", caught, (unsigned long)g_caught_code);
            HANDLE th = CreateThread(NULL, 0, alloc_probe_thread, al, 0, NULL);
            DWORD wr = WaitForSingleObject(th, 1200);
            CHECK(wr == WAIT_OBJECT_0, "H12M-3a: Allocator::lock_ deadlocked after outer AddRef unwind (wr=%lu)", wr);
            if (wr == WAIT_OBJECT_0) {
                /* Sample was never popped/leaked: next GetBuffer must succeed immediately! */
                CHECK(IMemAllocator_GetBuffer(al, &smp, NULL, NULL, AM_GBF_NOWAIT) == S_OK && smp != NULL,
                      "H12M-3a: GetBuffer after unwind failed");
                if (smp) IMediaSample_Release(smp);
                CHECK(IMemAllocator_Decommit(al) == S_OK, "H12M-3a: Decommit");
            }
            CloseHandle(th);
            IMemAllocator_Release(al);
        }
        IUnknown_Release(outer.inner);
    }

    /* 3b: Allocator Decommit/GetBuffer must call Sample::mt_->pUnk->Release() off Allocator::lock_ */
    {
        IMemAllocator *al = NULL;
        hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&al);
        CHECK(hr == S_OK && al != NULL, "H12M-3b: create MemoryAllocator");
        if (al) {
            ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, act = { 0 };
            IMemAllocator_SetProperties(al, &req, &act);
            IMemAllocator_Commit(al);
            IMediaSample *smp = NULL;
            CHECK(IMemAllocator_GetBuffer(al, &smp, NULL, NULL, 0) == S_OK && smp != NULL, "H12M-3b: GetBuffer");
            if (smp) {
                MtUnkProbe unk = { { &g_mtunk_vtbl }, 1, al, 0 };
                AM_MEDIA_TYPE mt;
                memset(&mt, 0, sizeof mt);
                mt.majortype = MEDIATYPE_Audio;
                mt.pUnk = &unk.iface;
                CHECK(IMediaSample_SetMediaType(smp, &mt) == S_OK, "H12M-3b: SetMediaType");
                /* Test 3d: mt_copy with bogus pUnk vtable must fail cleanly, not crash */
                AM_MEDIA_TYPE bad_mt;
                memset(&bad_mt, 0, sizeof bad_mt);
                bad_mt.majortype = MEDIATYPE_Audio;
                bad_mt.pUnk = (IUnknown *)(uintptr_t)0xdead0010u;
                IMediaSample *smp2 = NULL;
                IMemAllocator *al2 = NULL;
                if (CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&al2) == S_OK) {
                    IMemAllocator_SetProperties(al2, &req, &act);
                    IMemAllocator_Commit(al2);
                    if (IMemAllocator_GetBuffer(al2, &smp2, NULL, NULL, 0) == S_OK && smp2) {
                        HRESULT bhr = IMediaSample_SetMediaType(smp2, &bad_mt);
                        CHECK(FAILED(bhr), "H12M-3d: SetMediaType with bogus pUnk must fail cleanly (hr=%#lx)", (unsigned long)bhr);
                        IMediaSample_Release(smp2);
                    }
                    IMemAllocator_Decommit(al2);
                    IMemAllocator_Release(al2);
                }
                IMediaSample_Release(smp);
                /* Trigger Decommit -> free_buffers -> ~Sample -> mt_delete -> unk.Release() */
                CHECK(IMemAllocator_Decommit(al) == S_OK, "H12M-3b: Decommit");
                CHECK(unk.probe_ok == 1, "H12M-3b: Allocator::lock_ held during Sample mt_->pUnk->Release()");
            }
            IMemAllocator_Release(al);
        }
    }

    /* 3c: Renderer::eos_thread_proc must call clock_->GetTime() off r->lock_ */
    {
        IBaseFilter *rend = NULL;
        hr = CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&rend);
        CHECK(hr == S_OK && rend != NULL, "H12M-3c: create NullRenderer");
        if (rend) {
            MockClock clk = { { &g_clk_vtbl }, 1, GetCurrentThreadId(), CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
            MockOutPin src = { { &g_mop_vtbl }, { &g_msk_vtbl }, 1, 0, 0, 0 };
            IPin *in = NULL;
            IMemInputPin *mip = NULL;
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = MEDIASUBTYPE_PCM;
            CHECK(IBaseFilter_FindPin(rend, L"In", &in) == S_OK && in != NULL, "H12M-3c: FindPin In");
            if (in) {
                CHECK(IPin_ReceiveConnection(in, &src.iface, &mt) == S_OK, "H12M-3c: ReceiveConnection");
                CHECK(IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mip) == S_OK && mip != NULL, "H12M-3c: QI IMemInputPin");
                CHECK(IBaseFilter_SetSyncSource(rend, &clk.iface) == S_OK, "H12M-3c: SetSyncSource");
                CHECK(IBaseFilter_Run(rend, 0) >= 0, "H12M-3c: Run");
                IMemAllocator *al = NULL;
                IMediaSample *s = NULL;
                ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, act = { 0 };
                if (CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&al) == S_OK) {
                    IMemAllocator_SetProperties(al, &req, &act);
                    IMemAllocator_Commit(al);
                    if (IMemAllocator_GetBuffer(al, &s, NULL, NULL, 0) == S_OK && s) {
                        REFERENCE_TIME st = 0, en = 50000000LL; /* 5s -> forces eos_thread_proc */
                        IMediaSample_SetTime(s, &st, &en);
                        IMediaSample_SetActualDataLength(s, 4);
                        IMemInputPin_Receive(mip, s);
                        IMediaSample_Release(s);
                    }
                    IMemAllocator_Decommit(al);
                    IMemAllocator_Release(al);
                }
                IPin_EndOfStream(in);
                DWORD w = WaitForSingleObject(clk.ev_in_gettime, 1500);
                CHECK(w == WAIT_OBJECT_0, "H12M-3c: eos_thread_proc did not call clock_->GetTime");
                if (w == WAIT_OBJECT_0) {
                    HANDLE th = CreateThread(NULL, 0, filter_getstate_thread, rend, 0, NULL);
                    DWORD wr = WaitForSingleObject(th, 1200);
                    CHECK(wr == WAIT_OBJECT_0, "H12M-3c: Renderer::lock_ held during eos_thread_proc clock_->GetTime()");
                    SetEvent(clk.ev_resume_gettime);
                    if (wr != WAIT_OBJECT_0) WaitForSingleObject(th, 2000);
                    CloseHandle(th);
                } else {
                    SetEvent(clk.ev_resume_gettime);
                }
                IBaseFilter_Stop(rend);
                IBaseFilter_SetSyncSource(rend, NULL);
                if (mip) IMemInputPin_Release(mip);
                IPin_Disconnect(in);
                IPin_Release(in);
            }
            CloseHandle(clk.ev_in_gettime);
            CloseHandle(clk.ev_resume_gettime);
            IBaseFilter_Release(rend);
        }
    }
}

/* ================================================================== H12M-4 */

typedef struct {
    IPin iface;
    IAsyncReader rdr_iface;
    LONG ref;
    BYTE wav[128];
    DWORD wav_len;
} MockWavSrc;

#define MWS_FROM_RDR(p) ((MockWavSrc *)((BYTE *)(p) - offsetof(MockWavSrc, rdr_iface)))
static HRESULT WINAPI mws_qi(IPin *s, REFIID iid, void **out)
{
    MockWavSrc *w = (MockWavSrc *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { InterlockedIncrement(&w->ref); *out = &w->iface; return S_OK; }
    if (IsEqualIID(iid, &IID_IAsyncReader)) { InterlockedIncrement(&w->ref); *out = &w->rdr_iface; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mws_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((MockWavSrc *)s)->ref); }
static ULONG WINAPI mws_release(IPin *s) { return (ULONG)InterlockedDecrement(&((MockWavSrc *)s)->ref); }
static IPinVtbl g_mws_pin_vtbl = {
    mws_qi, mws_addref, mws_release, mop_connect, mop_recvconn, mop_disc, mop_connto,
    mop_connmt, mop_qinfo, mop_qdir, mop_qid, mop_qacc, mop_enummt, mop_qic, mop_eos, mop_bf, mop_ef, mop_ns
};
static HRESULT WINAPI mws_rqi(IAsyncReader *s, REFIID iid, void **out) { return mws_qi(&MWS_FROM_RDR(s)->iface, iid, out); }
static ULONG WINAPI mws_raddref(IAsyncReader *s) { return mws_addref(&MWS_FROM_RDR(s)->iface); }
static ULONG WINAPI mws_rrelease(IAsyncReader *s) { return mws_release(&MWS_FROM_RDR(s)->iface); }
static HRESULT WINAPI mws_reqalloc(IAsyncReader *s, IMemAllocator *p, ALLOCATOR_PROPERTIES *pr, IMemAllocator **a) { (void)s; (void)p; (void)pr; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mws_req(IAsyncReader *s, IMediaSample *m, DWORD_PTR u) { (void)s; (void)m; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mws_wait(IAsyncReader *s, DWORD t, IMediaSample **m, DWORD_PTR *u) { (void)s; (void)t; (void)m; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mws_sra(IAsyncReader *s, IMediaSample *m) { (void)s; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mws_sr(IAsyncReader *s, LONGLONG pos, LONG len, BYTE *buf)
{
    MockWavSrc *w = MWS_FROM_RDR(s);
    if (pos < 0 || (ULONGLONG)pos >= w->wav_len) return S_FALSE;
    LONG avail = (LONG)(w->wav_len - (DWORD)pos);
    if (len > avail) len = avail;
    memcpy(buf, w->wav + pos, (size_t)len);
    return S_OK;
}
static HRESULT WINAPI mws_len(IAsyncReader *s, LONGLONG *tot, LONGLONG *av)
{
    MockWavSrc *w = MWS_FROM_RDR(s);
    if (tot) *tot = w->wav_len;
    if (av) *av = w->wav_len;
    return S_OK;
}
static HRESULT WINAPI mws_bf(IAsyncReader *s) { (void)s; return S_OK; }
static HRESULT WINAPI mws_ef(IAsyncReader *s) { (void)s; return S_OK; }
static IAsyncReaderVtbl g_mws_rdr_vtbl = {
    mws_rqi, mws_raddref, mws_rrelease, mws_reqalloc, mws_req, mws_wait, mws_sra, mws_sr, mws_len, mws_bf, mws_ef
};

typedef struct {
    IPin iface;
    IMemInputPin mem_iface;
    LONG ref;
    HWND target_hwnd;
    HANDLE ev_in_recv;
    HANDLE ev_release_recv;
    LONG sent_msg;
} MsgSinkPin;

#define MSP_FROM_MEM(p) ((MsgSinkPin *)((BYTE *)(p) - offsetof(MsgSinkPin, mem_iface)))
static HRESULT WINAPI msp_qi(IPin *s, REFIID iid, void **out)
{
    MsgSinkPin *p = (MsgSinkPin *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { InterlockedIncrement(&p->ref); *out = &p->iface; return S_OK; }
    if (IsEqualIID(iid, &IID_IMemInputPin)) { InterlockedIncrement(&p->ref); *out = &p->mem_iface; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msp_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((MsgSinkPin *)s)->ref); }
static ULONG WINAPI msp_release(IPin *s) { return (ULONG)InterlockedDecrement(&((MsgSinkPin *)s)->ref); }
static HRESULT WINAPI msp_recvconn(IPin *s, IPin *c, const AM_MEDIA_TYPE *m) { (void)s; (void)c; (void)m; return S_OK; }
static HRESULT WINAPI msp_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_INPUT; return S_OK; }
static IPinVtbl g_msp_pin_vtbl = {
    msp_qi, msp_addref, msp_release, mop_connect, msp_recvconn, mop_disc, mop_connto,
    mop_connmt, mop_qinfo, msp_qdir, mop_qid, mop_qacc, mop_enummt, mop_qic, mop_eos, mop_bf, mop_ef, mop_ns
};
static HRESULT WINAPI msp_mqi(IMemInputPin *s, REFIID iid, void **out) { return msp_qi(&MSP_FROM_MEM(s)->iface, iid, out); }
static ULONG WINAPI msp_maddref(IMemInputPin *s) { return msp_addref(&MSP_FROM_MEM(s)->iface); }
static ULONG WINAPI msp_mrelease(IMemInputPin *s) { return msp_release(&MSP_FROM_MEM(s)->iface); }
static HRESULT WINAPI msp_getalloc(IMemInputPin *s, IMemAllocator **a) { (void)s; if (a) *a = NULL; return VFW_E_NO_ALLOCATOR; }
static HRESULT WINAPI msp_notalloc(IMemInputPin *s, IMemAllocator *a, BOOL r) { (void)s; (void)a; (void)r; return S_OK; }
static HRESULT WINAPI msp_getreq(IMemInputPin *s, ALLOCATOR_PROPERTIES *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI msp_recv(IMemInputPin *s, IMediaSample *smp)
{
    MsgSinkPin *p = MSP_FROM_MEM(s);
    (void)smp;
    if (InterlockedExchange(&p->sent_msg, 1) == 0) {
        SetEvent(p->ev_in_recv);
        /* Wait briefly so main thread enters Stop() -> thread_join() -> answer_sent_messages(), then SendMessageW triggers WNDPROC unwind! */
        WaitForSingleObject(p->ev_release_recv, 200);
        if (p->target_hwnd) SendMessageW(p->target_hwnd, WM_APP + 1, 0, 0);
    } else if (p->ev_release_recv && !p->target_hwnd) {
        SetEvent(p->ev_in_recv);
        WaitForSingleObject(p->ev_release_recv, 2000);
    }
    return S_OK;
}
static HRESULT WINAPI msp_recvmult(IMemInputPin *s, IMediaSample **m, LONG n, LONG *d) { (void)s; (void)m; (void)n; if (d) *d = 0; return S_OK; }
static HRESULT WINAPI msp_canblock(IMemInputPin *s) { (void)s; return S_OK; }
static IMemInputPinVtbl g_msp_mem_vtbl = {
    msp_mqi, msp_maddref, msp_mrelease, msp_getalloc, msp_notalloc, msp_getreq, msp_recv, msp_recvmult, msp_canblock
};

static volatile LONG g_wndproc_throw = 0;
static LRESULT CALLBACK h12m4_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 1 && InterlockedExchange(&g_wndproc_throw, 0))
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static DWORD WINAPI filter_stop_thread(void *arg)
{
    return (DWORD)IBaseFilter_Stop((IBaseFilter *)arg);
}

static void test_h12m4(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h12m4_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H12M4StopMsgWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H12M-4: CreateWindowExW");
    if (!hwnd) return;

    /* Minimal valid 80-byte PCM WAV (44-byte header + 36 bytes PCM) */
    MockWavSrc src;
    memset(&src, 0, sizeof src);
    src.iface.lpVtbl = &g_mws_pin_vtbl;
    src.rdr_iface.lpVtbl = &g_mws_rdr_vtbl;
    src.ref = 1;
    BYTE *p = src.wav;
    memcpy(p, "RIFF", 4); p += 4;
    DWORD riff_sz = 36 + 36; memcpy(p, &riff_sz, 4); p += 4;
    memcpy(p, "WAVEfmt ", 8); p += 8;
    DWORD fmt_sz = 16; memcpy(p, &fmt_sz, 4); p += 4;
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 8000, 16000, 2, 16, 0 };
    memcpy(p, &wf, 16); p += 16;
    memcpy(p, "data", 4); p += 4;
    DWORD data_sz = 36; memcpy(p, &data_sz, 4); p += 4;
    memset(p, 0x11, 36); p += 36;
    src.wav_len = (DWORD)(p - src.wav);

    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WAVEParser, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "H12M-4: create WAVEParser hr=%#lx", (unsigned long)hr);
    if (flt) {
        IPin *in = NULL, *out = NULL;
        CHECK(IBaseFilter_FindPin(flt, L"input pin", &in) == S_OK && in != NULL, "H12M-4: FindPin input");
        AM_MEDIA_TYPE smt;
        memset(&smt, 0, sizeof smt);
        smt.majortype = MEDIATYPE_Stream;
        smt.subtype = MEDIASUBTYPE_WAVE;
        if (in) {
            CHECK(IPin_ReceiveConnection(in, &src.iface, &smt) == S_OK, "H12M-4: ReceiveConnection WAVE");
            CHECK(IBaseFilter_FindPin(flt, L"output", &out) == S_OK && out != NULL, "H12M-4: FindPin output");
            if (out) {
                MsgSinkPin sink;
                memset(&sink, 0, sizeof sink);
                sink.iface.lpVtbl = &g_msp_pin_vtbl;
                sink.mem_iface.lpVtbl = &g_msp_mem_vtbl;
                sink.ref = 1;
                sink.target_hwnd = hwnd;
                sink.ev_in_recv = CreateEventW(NULL, TRUE, FALSE, NULL);
                sink.ev_release_recv = CreateEventW(NULL, TRUE, FALSE, NULL);
                CHECK(IPin_Connect(out, &sink.iface, NULL) == S_OK, "H12M-4: Connect output");
                CHECK(IBaseFilter_Pause(flt) >= 0, "H12M-4: Pause");
                DWORD w = WaitForSingleObject(sink.ev_in_recv, 1500);
                CHECK(w == WAIT_OBJECT_0, "H12M-4: worker did not enter Receive");
                g_wndproc_throw = 1;
                int caught = CATCH_EXC(IBaseFilter_Stop(flt));
                CHECK(caught && g_caught_code == TEST_EXC_CODE, "H12M-4: expected WNDPROC unwind during Stop caught=%d", caught);
                /* Second Stop() on a fresh thread MUST NOT deadlock on stuck stopping_ or corrupted lock_! */
                HANDLE th = CreateThread(NULL, 0, filter_stop_thread, flt, 0, NULL);
                DWORD wr = WaitForSingleObject(th, 1500);
                CHECK(wr == WAIT_OBJECT_0, "H12M-4: second Stop() deadlocked after WNDPROC unwind (wr=%lu)", wr);
                CloseHandle(th);

                /* R1-#1: TerminateThread of a concurrent Stop() waiter (before u.held) must not SIGSEGV in stop_unwound(NULL) */
                ResetEvent(sink.ev_in_recv);
                ResetEvent(sink.ev_release_recv);
                sink.target_hwnd = NULL;
                CHECK(IBaseFilter_Pause(flt) >= 0, "H12M-4-R1: re-Pause");
                CHECK(WaitForSingleObject(sink.ev_in_recv, 1500) == WAIT_OBJECT_0, "H12M-4-R1: worker re-entered Receive");
                HANDLE th_owner = CreateThread(NULL, 0, filter_stop_thread, flt, 0, NULL);
                Sleep(30);
                HANDLE th_waiter = CreateThread(NULL, 0, filter_stop_thread, flt, 0, NULL);
                Sleep(30);
                CHECK(TerminateThread(th_waiter, 1), "H12M-4-R1: TerminateThread waiter");
                CHECK(WaitForSingleObject(th_waiter, 1500) == WAIT_OBJECT_0, "H12M-4-R1: waiter terminated cleanly");
                CloseHandle(th_waiter);
                SetEvent(sink.ev_release_recv);
                CHECK(WaitForSingleObject(th_owner, 1500) == WAIT_OBJECT_0, "H12M-4-R1: owner Stop completed cleanly");
                CloseHandle(th_owner);

                IPin_Disconnect(out);
                IPin_Release(out);
                CloseHandle(sink.ev_in_recv);
                CloseHandle(sink.ev_release_recv);
            }
            IPin_Disconnect(in);
            IPin_Release(in);
        }
        IBaseFilter_Release(flt);
    }
    DestroyWindow(hwnd);
}

/* ================================================================== H12M-5 & H12M-11 */

typedef struct {
    IDirectDrawSurface iface;
    LONG ref;
    LONG throw_lock;
    int rgb8;
    HANDLE ev_in_lock;
    HANDLE ev_block_lock;
    IDirectDrawStreamSample *check_sample;
    int unlock_saw_checked_out;
    LONG unlock_calls;
    DWORD release_on_tid;
    DWORD forbidden_release_tid;
    BYTE pixels[4 * 4 * 4];
} MockDDSurf;

static HRESULT WINAPI dds_qi(IDirectDrawSurface *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDirectDrawSurface)) {
        InterlockedIncrement(&((MockDDSurf *)s)->ref); *out = s; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dds_addref(IDirectDrawSurface *s) { return (ULONG)InterlockedIncrement(&((MockDDSurf *)s)->ref); }
static ULONG WINAPI dds_release(IDirectDrawSurface *s)
{
    MockDDSurf *m = (MockDDSurf *)s;
    if (m->forbidden_release_tid && GetCurrentThreadId() == m->forbidden_release_tid)
        m->release_on_tid = GetCurrentThreadId();
    return (ULONG)InterlockedDecrement(&m->ref);
}
static HRESULT WINAPI dds_stub(IDirectDrawSurface *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI dds_getdesc(IDirectDrawSurface *s, LPDDSURFACEDESC d)
{
    MockDDSurf *m = (MockDDSurf *)s;
    if (!d) return E_POINTER;
    d->dwFlags = DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    d->dwWidth = 4;
    d->dwHeight = 4;
    d->ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    if (m->rgb8) {
        d->lPitch = 4;
        d->ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
        d->ddpfPixelFormat.dwRGBBitCount = 8;
        d->ddpfPixelFormat.dwRBitMask = 0;
        d->ddpfPixelFormat.dwGBitMask = 0;
        d->ddpfPixelFormat.dwBBitMask = 0;
    } else {
        d->lPitch = 16;
        d->ddpfPixelFormat.dwFlags = DDPF_RGB;
        d->ddpfPixelFormat.dwRGBBitCount = 32;
        d->ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
        d->ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
        d->ddpfPixelFormat.dwBBitMask = 0x000000FFu;
    }
    return S_OK;
}
static HRESULT WINAPI dds_lock(IDirectDrawSurface *s, LPRECT r, LPDDSURFACEDESC d, DWORD fl, HANDLE ev)
{
    MockDDSurf *m = (MockDDSurf *)s;
    (void)r; (void)fl; (void)ev;
    if (m->ev_block_lock) {
        if (m->ev_in_lock) SetEvent(m->ev_in_lock);
        WaitForSingleObject(m->ev_block_lock, 5000);
    }
    if (InterlockedExchange(&m->throw_lock, 0))
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    dds_getdesc(s, d);
    d->lpSurface = m->pixels;
    return S_OK;
}
static HRESULT WINAPI dds_unlock(IDirectDrawSurface *s, LPVOID p)
{
    MockDDSurf *m = (MockDDSurf *)s;
    (void)p;
    InterlockedIncrement(&m->unlock_calls);
    if (m->check_sample) {
        /* R1-#2: Unlock must run BEFORE checked_out_ is cleared (COMPSTAT_NOUPDATEOK sees MS_S_PENDING while checked_out_) */
        HRESULT cs = IDirectDrawStreamSample_CompletionStatus(m->check_sample, COMPSTAT_NOUPDATEOK, 0);
        if (cs == MS_S_PENDING) m->unlock_saw_checked_out = 1;
    }
    return S_OK;
}

typedef struct {
    IDirectDrawPalette iface;
    LONG ref;
    LONG throw_getentries;
} MockDDPal;

static HRESULT WINAPI ddp_qi(IDirectDrawPalette *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDirectDrawPalette)) {
        InterlockedIncrement(&((MockDDPal *)s)->ref); *out = s; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ddp_addref(IDirectDrawPalette *s) { return (ULONG)InterlockedIncrement(&((MockDDPal *)s)->ref); }
static ULONG WINAPI ddp_release(IDirectDrawPalette *s) { return (ULONG)InterlockedDecrement(&((MockDDPal *)s)->ref); }
static HRESULT WINAPI ddp_getcaps(IDirectDrawPalette *s, LPDWORD c) { (void)s; if (c) *c = DDPCAPS_8BIT; return S_OK; }
static HRESULT WINAPI ddp_getentries(IDirectDrawPalette *s, DWORD f, DWORD b, DWORD n, LPPALETTEENTRY e)
{
    MockDDPal *p = (MockDDPal *)s;
    (void)f; (void)b; (void)n; (void)e;
    if (InterlockedExchange(&p->throw_getentries, 0))
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ddp_init(IDirectDrawPalette *s, LPDIRECTDRAW d, DWORD f, LPPALETTEENTRY e) { (void)s; (void)d; (void)f; (void)e; return S_OK; }
static HRESULT WINAPI ddp_setentries(IDirectDrawPalette *s, DWORD f, DWORD b, DWORD n, LPPALETTEENTRY e) { (void)s; (void)f; (void)b; (void)n; (void)e; return S_OK; }
static IDirectDrawPaletteVtbl g_ddp_vtbl = { ddp_qi, ddp_addref, ddp_release, ddp_getcaps, ddp_getentries, ddp_init, ddp_setentries };

static IDirectDrawSurfaceVtbl g_dds_vtbl;
static void init_dds_vtbl(void)
{
    void **v = (void **)&g_dds_vtbl;
    for (size_t i = 0; i < sizeof(g_dds_vtbl) / sizeof(void *); i++) v[i] = (void *)dds_stub;
    g_dds_vtbl.QueryInterface = dds_qi;
    g_dds_vtbl.AddRef = dds_addref;
    g_dds_vtbl.Release = dds_release;
    g_dds_vtbl.GetSurfaceDesc = dds_getdesc;
    g_dds_vtbl.Lock = dds_lock;
    g_dds_vtbl.Unlock = dds_unlock;
}

typedef struct {
    IMemAllocator *al;
    IMediaSample *out_ms;
    HRESULT hr;
} GetBufReq;

static DWORD WINAPI dd_getbuf_thread(void *arg)
{
    GetBufReq *r = (GetBufReq *)arg;
    r->hr = IMemAllocator_GetBuffer(r->al, &r->out_ms, NULL, NULL, 0);
    return 0;
}

static void test_h12m5_and_h12m11(void)
{
    init_dds_vtbl();
    IDirectDrawMediaStream *ddms = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AMDirectDrawStream, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectDrawMediaStream, (void **)&ddms);
    CHECK(hr == S_OK && ddms != NULL, "H12M-5/11: create AMDirectDrawStream hr=%#lx", (unsigned long)hr);
    if (!ddms) return;

    IAMMediaStream *ams = NULL;
    IPin *pin = NULL;
    IMemInputPin *mip = NULL;
    CHECK(IDirectDrawMediaStream_QueryInterface(ddms, &IID_IAMMediaStream, (void **)&ams) == S_OK && ams, "H12M-5/11: QI IAMMediaStream");
    CHECK(IDirectDrawMediaStream_QueryInterface(ddms, &IID_IPin, (void **)&pin) == S_OK && pin, "H12M-5/11: QI IPin");
    CHECK(IDirectDrawMediaStream_QueryInterface(ddms, &IID_IMemInputPin, (void **)&mip) == S_OK && mip, "H12M-5/11: QI IMemInputPin");

    /* H12M-11: AMStreamEnumMT::Next(1, &pmt, NULL) & Skip() past end */
    if (pin) {
        IEnumMediaTypes *emt = NULL;
        CHECK(IPin_EnumMediaTypes(pin, &emt) == S_OK && emt != NULL, "H12M-11: EnumMediaTypes");
        if (emt) {
            AM_MEDIA_TYPE *pmt = NULL;
            hr = IEnumMediaTypes_Next(emt, 1, &pmt, NULL);
            CHECK(hr == S_OK && pmt != NULL, "H12M-11: Next(1, &pmt, NULL) hr=%#lx", (unsigned long)hr);
            if (pmt) {
                if (pmt->pbFormat) CoTaskMemFree(pmt->pbFormat);
                CoTaskMemFree(pmt);
            }
            /* Past end -> S_FALSE */
            pmt = NULL;
            CHECK(IEnumMediaTypes_Next(emt, 1, &pmt, NULL) == S_FALSE, "H12M-11: Next past end");
            CHECK(IEnumMediaTypes_Skip(emt, 1) == S_FALSE, "H12M-11: Skip(1) past end must return S_FALSE");
            CHECK(IEnumMediaTypes_Reset(emt) == S_OK, "H12M-11: Reset");
            CHECK(IEnumMediaTypes_Skip(emt, 1) == S_OK, "H12M-11: Skip(1) from 0");
            CHECK(IEnumMediaTypes_Skip(emt, 1) == S_FALSE, "H12M-11: second Skip(1) must return S_FALSE");
            CHECK(IEnumMediaTypes_Reset(emt) == S_OK, "H12M-11: Reset 2");
            CHECK(IEnumMediaTypes_Skip(emt, 2) == S_FALSE, "H12M-11: Skip(2) past 1 item must return S_FALSE");
            AM_MEDIA_TYPE *two[2] = { NULL, NULL };
            CHECK(IEnumMediaTypes_Next(emt, 2, two, NULL) == E_POINTER, "H12M-11: Next(2, two, NULL) -> E_POINTER");
            CHECK(IEnumMediaTypes_Next(emt, 0, two, NULL) == S_OK, "H12M-11: Next(0, two, NULL) -> S_OK");
            IEnumMediaTypes_Release(emt);
        }
    }

    /* H12M-5: AMStreamPin::receive_video & DDAllocator::GetBuffer unwind in surf_->Lock */
    if (ams && pin && mip) {
        MockOutPin src = { { &g_mop_vtbl }, { &g_msk_vtbl }, 1, 0, 0, 0 };
        VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof vih);
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 4;
        vih.bmiHeader.biHeight = 4;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 32;
        vih.bmiHeader.biSizeImage = 64;
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof mt);
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB32;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 64;
        mt.formattype = FORMAT_VideoInfo;
        mt.cbFormat = sizeof vih;
        mt.pbFormat = (BYTE *)&vih;
        CHECK(IPin_ReceiveConnection(pin, &src.iface, &mt) == S_OK, "H12M-5: ReceiveConnection");
        CHECK(IAMMediaStream_SetState(ams, State_Running) == S_OK, "H12M-5: SetState Running");

        MockDDSurf surf;
        memset(&surf, 0, sizeof surf);
        surf.iface.lpVtbl = &g_dds_vtbl;
        surf.ref = 1;
        RECT rc = { 0, 0, 4, 4 };
        IDirectDrawStreamSample *dds = NULL;
        hr = IDirectDrawMediaStream_CreateSample(ddms, &surf.iface, &rc, 0, &dds);
        CHECK(hr == S_OK && dds != NULL, "H12M-5: CreateSample hr=%#lx", (unsigned long)hr);
        if (dds) {
            /* 5a: receive_video unwind in surf_->Lock -> sample must NOT stay checked_out/pending forever */
            IMemAllocator *ext_al = NULL;
            IMediaSample *ms = NULL;
            ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, act = { 0 };
            if (CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&ext_al) == S_OK) {
                IMemAllocator_SetProperties(ext_al, &req, &act);
                IMemAllocator_Commit(ext_al);
                IMemAllocator_GetBuffer(ext_al, &ms, NULL, NULL, 0);
            }
            CHECK(ms != NULL, "H12M-5a: GetBuffer ext_al");
            if (ms) {
                IMediaSample_SetActualDataLength(ms, 64);
                CHECK(IDirectDrawStreamSample_Update(dds, SSUPDATE_ASYNC, NULL, NULL, 0) == MS_S_PENDING, "H12M-5a: Update async");
                surf.throw_lock = 1;
                int caught = CATCH_EXC(IMemInputPin_Receive(mip, ms));
                CHECK(caught && g_caught_code == TEST_EXC_CODE, "H12M-5a: expected unwind in receive_video caught=%d", caught);
                HRESULT cs = IDirectDrawStreamSample_CompletionStatus(dds, COMPSTAT_WAIT, 500);
                CHECK(cs == E_FAIL, "H12M-5a: CompletionStatus stuck after unwind (hr=%#lx, want E_FAIL)", (unsigned long)cs);
                IMediaSample_Release(ms);
            }
            if (ext_al) { IMemAllocator_Decommit(ext_al); IMemAllocator_Release(ext_al); }

            /* 5b: DDAllocator::GetBuffer unwind in surf_->Lock -> checked_out_ must clear so next GetBuffer succeeds */
            IMemAllocator *dd_al = NULL;
            CHECK(IMemInputPin_GetAllocator(mip, &dd_al) == S_OK && dd_al != NULL, "H12M-5b: GetAllocator");
            if (dd_al) {
                CHECK(IMemAllocator_Commit(dd_al) == S_OK, "H12M-5b: Commit");
                CHECK(IDirectDrawStreamSample_Update(dds, SSUPDATE_ASYNC, NULL, NULL, 0) == MS_S_PENDING, "H12M-5b: Update async");
                surf.throw_lock = 1;
                IMediaSample *out_ms = NULL;
                int caught = CATCH_EXC(IMemAllocator_GetBuffer(dd_al, &out_ms, NULL, NULL, 0));
                CHECK(caught && g_caught_code == TEST_EXC_CODE, "H12M-5b: expected unwind in DDAllocator::GetBuffer caught=%d", caught);
                GetBufReq gbr = { dd_al, NULL, E_FAIL };
                HANDLE th = CreateThread(NULL, 0, dd_getbuf_thread, &gbr, 0, NULL);
                DWORD wr = WaitForSingleObject(th, 1200);
                CHECK(wr == WAIT_OBJECT_0 && gbr.hr == S_OK && gbr.out_ms != NULL,
                      "H12M-5b: DDAllocator::GetBuffer deadlocked after unwind (wr=%lu hr=%#lx)", wr, (unsigned long)gbr.hr);
                if (gbr.out_ms) IMediaSample_Release(gbr.out_ms);
                if (wr != WAIT_OBJECT_0) { IMemAllocator_Decommit(dd_al); WaitForSingleObject(th, 1000); }
                CloseHandle(th);
                IDirectDrawStreamSample_CompletionStatus(dds, COMPSTAT_ABORT, 0);

                /* R1-#2: Unwind in build_ddraw_videoinfo_mt (palette GetEntries) must Unlock BEFORE clearing checked_out_ & ds->Release() */
                {
                    MockDDPal pal = { { &g_ddp_vtbl }, 1, 1 };
                    DDSURFACEDESC pdesc;
                    memset(&pdesc, 0, sizeof pdesc);
                    pdesc.dwSize = sizeof pdesc;
                    pdesc.dwFlags = DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
                    pdesc.dwWidth = 4;
                    pdesc.dwHeight = 4;
                    pdesc.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
                    pdesc.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
                    pdesc.ddpfPixelFormat.dwRGBBitCount = 8;
                    /* SetFormat requires disconnected pin with no active samples; test via fresh stream */
                    IDirectDrawMediaStream *ddms2 = NULL;
                    if (CoCreateInstance(&CLSID_AMDirectDrawStream, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectDrawMediaStream, (void **)&ddms2) == S_OK && ddms2) {
                        IAMMediaStream *ams2 = NULL;
                        IPin *pin2 = NULL;
                        IMemInputPin *mip2 = NULL;
                        IMemAllocator *al2 = NULL;
                        IDirectDrawMediaStream_QueryInterface(ddms2, &IID_IAMMediaStream, (void **)&ams2);
                        IDirectDrawMediaStream_QueryInterface(ddms2, &IID_IPin, (void **)&pin2);
                        IDirectDrawMediaStream_QueryInterface(ddms2, &IID_IMemInputPin, (void **)&mip2);
                        MockDDSurf surf8;
                        memset(&surf8, 0, sizeof surf8);
                        surf8.iface.lpVtbl = &g_dds_vtbl;
                        surf8.ref = 1;
                        surf8.rgb8 = 1;
                        IDirectDrawStreamSample *dds8 = NULL;
                        CHECK(IDirectDrawMediaStream_CreateSample(ddms2, &surf8.iface, &rc, 0, &dds8) == S_OK && dds8, "H12M-5-R2: CreateSample RGB8");
                        CHECK(IDirectDrawMediaStream_SetFormat(ddms2, &pdesc, &pal.iface) == S_OK, "H12M-5-R2: SetFormat RGB8+pal");
                        if (ams2 && pin2 && mip2 && dds8) {
                            AM_MEDIA_TYPE mt8 = mt;
                            VIDEOINFOHEADER vih8 = vih;
                            vih8.bmiHeader.biBitCount = 8;
                            vih8.bmiHeader.biSizeImage = 16;
                            mt8.subtype = MEDIASUBTYPE_RGB8;
                            mt8.lSampleSize = 16;
                            mt8.pbFormat = (BYTE *)&vih8;
                            CHECK(IPin_ReceiveConnection(pin2, &src.iface, &mt8) == S_OK, "H12M-5-R2: ReceiveConnection RGB8");
                            CHECK(IAMMediaStream_SetState(ams2, State_Running) == S_OK, "H12M-5-R2: SetState Running");
                            CHECK(IMemInputPin_GetAllocator(mip2, &al2) == S_OK && al2, "H12M-5-R2: GetAllocator");
                            if (al2) {
                                IMemAllocator_Commit(al2);
                                CHECK(IDirectDrawStreamSample_Update(dds8, SSUPDATE_ASYNC, NULL, NULL, 0) == MS_S_PENDING, "H12M-5-R2: Update async");
                                surf8.check_sample = dds8;
                                IMediaSample *out8 = NULL;
                                int c2 = CATCH_EXC(IMemAllocator_GetBuffer(al2, &out8, NULL, NULL, 0));
                                CHECK(c2 && g_caught_code == TEST_EXC_CODE, "H12M-5-R2: expected palette unwind caught=%d", c2);
                                if (!c2 && out8) { IMediaSample_Release(out8); out8 = NULL; }
                                CHECK(surf8.unlock_calls == 1 && surf8.unlock_saw_checked_out == 1,
                                      "H12M-5-R2: Unlock must run BEFORE checked_out_=false (calls=%ld saw=%d)", surf8.unlock_calls, surf8.unlock_saw_checked_out);
                                surf8.check_sample = NULL;
                                /* Next GetBuffer must succeed cleanly (checked_out_ cleared after Unlock) */
                                CHECK(IMemAllocator_GetBuffer(al2, &out8, NULL, NULL, 0) == S_OK && out8, "H12M-5-R2: post-unwind GetBuffer");
                                if (out8) IMediaSample_Release(out8);
                                IDirectDrawStreamSample_CompletionStatus(dds8, COMPSTAT_ABORT, 0);
                                IMemAllocator_Decommit(al2);
                                IMemAllocator_Release(al2);
                            }
                            IAMMediaStream_SetState(ams2, State_Stopped);
                            IPin_Disconnect(pin2);
                        }
                        if (dds8) CHECK(IDirectDrawStreamSample_Release(dds8) == 0, "H12M-5-R2: dds8 ref balanced");
                        if (mip2) IMemInputPin_Release(mip2);
                        if (pin2) IPin_Release(pin2);
                        if (ams2) IAMMediaStream_Release(ams2);
                        IDirectDrawMediaStream_Release(ddms2);
                    }
                }

                /* R1-#3: TerminateThread inside DDAllocator::GetBuffer surf_->Lock must clear checked_out_ WITHOUT running guest Release on caller thread */
                {
                    MockDDSurf *surf_t = (MockDDSurf *)calloc(1, sizeof *surf_t);
                    surf_t->iface.lpVtbl = &g_dds_vtbl;
                    surf_t->ref = 1;
                    surf_t->ev_in_lock = CreateEventW(NULL, TRUE, FALSE, NULL);
                    surf_t->ev_block_lock = CreateEventW(NULL, TRUE, FALSE, NULL);
                    IDirectDrawStreamSample *dds_t = NULL;
                    CHECK(IDirectDrawMediaStream_CreateSample(ddms, &surf_t->iface, &rc, 0, &dds_t) == S_OK && dds_t, "H12M-5-R3: CreateSample");
                    if (dds_t) {
                        CHECK(IDirectDrawStreamSample_Update(dds_t, SSUPDATE_ASYNC, NULL, NULL, 0) == MS_S_PENDING, "H12M-5-R3: Update async");
                        GetBufReq gbr_t = { dd_al, NULL, E_FAIL };
                        HANDLE th_t = CreateThread(NULL, 0, dd_getbuf_thread, &gbr_t, 0, NULL);
                        CHECK(WaitForSingleObject(surf_t->ev_in_lock, 1500) == WAIT_OBJECT_0, "H12M-5-R3: worker entered surf->Lock");
                        /* Release our ref on dds_t so that if TerminateThread erroneously called ds->Release(), surf_t->Release() would run on main thread! */
                        IDirectDrawStreamSample_Release(dds_t);
                        dds_t = NULL;
                        surf_t->forbidden_release_tid = GetCurrentThreadId();
                        CHECK(TerminateThread(th_t, 1), "H12M-5-R3: TerminateThread");
                        CHECK(WaitForSingleObject(th_t, 1500) == WAIT_OBJECT_0, "H12M-5-R3: worker exited");
                        CloseHandle(th_t);
                        CHECK(surf_t->release_on_tid == 0, "H12M-5-R3: guest Release() ran on TerminateThread caller thread!");
                        surf_t->forbidden_release_tid = 0;
                        /* Verify checked_out_ was cleared so a subsequent GetBuffer immediately succeeds (unblocking ev_block_lock) */
                        SetEvent(surf_t->ev_block_lock);
                        GetBufReq gbr_t2 = { dd_al, NULL, E_FAIL };
                        HANDLE th_t2 = CreateThread(NULL, 0, dd_getbuf_thread, &gbr_t2, 0, NULL);
                        DWORD wr_t2 = WaitForSingleObject(th_t2, 1200);
                        CHECK(wr_t2 == WAIT_OBJECT_0 && gbr_t2.hr == S_OK && gbr_t2.out_ms != NULL,
                              "H12M-5-R3: checked_out_ stuck after TerminateThread (wr=%lu hr=%#lx)", wr_t2, (unsigned long)gbr_t2.hr);
                        if (gbr_t2.out_ms) IMediaSample_Release(gbr_t2.out_ms);
                        CloseHandle(th_t2);
                    }
                    CloseHandle(surf_t->ev_in_lock);
                    CloseHandle(surf_t->ev_block_lock);
                }

                IMemAllocator_Decommit(dd_al);
                IMemAllocator_Release(dd_al);
            }
            ULONG rem = IDirectDrawStreamSample_Release(dds);
            CHECK(rem == 0, "H12M-5: DDStreamSample ref leaked after unwinds (rem=%lu)", rem);
        }
        IAMMediaStream_SetState(ams, State_Stopped);
        IPin_Disconnect(pin);
    }
    if (mip) IMemInputPin_Release(mip);
    if (pin) IPin_Release(pin);
    if (ams) IAMMediaStream_Release(ams);
    IDirectDrawMediaStream_Release(ddms);
}

/* ================================================================== H12M-10 */

typedef struct {
    IMediaSample iface;
    LONG ref;
    BYTE buf[64];
    BYTE *ptr_override;
    LONG reported_len;
} HugeLenSample;

static HRESULT WINAPI hls_qi(IMediaSample *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) { InterlockedIncrement(&((HugeLenSample *)s)->ref); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hls_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((HugeLenSample *)s)->ref); }
static ULONG WINAPI hls_release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((HugeLenSample *)s)->ref); }
static HRESULT WINAPI hls_getptr(IMediaSample *s, BYTE **p) {
    HugeLenSample *hs = (HugeLenSample *)s;
    *p = hs->ptr_override ? hs->ptr_override : hs->buf;
    return S_OK;
}
static LONG WINAPI hls_getsize(IMediaSample *s) { return ((HugeLenSample *)s)->reported_len; }
static HRESULT WINAPI hls_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; *a = 0; *b = 10000; return S_OK; }
static HRESULT WINAPI hls_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI hls_issync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI hls_setsync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI hls_ispre(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI hls_setpre(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static LONG WINAPI hls_getact(IMediaSample *s) { return ((HugeLenSample *)s)->reported_len; }
static HRESULT WINAPI hls_setact(IMediaSample *s, LONG n) { ((HugeLenSample *)s)->reported_len = n; return S_OK; }
static HRESULT WINAPI hls_getmt(IMediaSample *s, AM_MEDIA_TYPE **m) { (void)s; if (m) *m = NULL; return S_FALSE; }
static HRESULT WINAPI hls_setmt(IMediaSample *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI hls_isdisc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI hls_setdisc(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI hls_getmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI hls_setmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static IMediaSampleVtbl g_hls_vtbl = {
    hls_qi, hls_addref, hls_release, hls_getptr, hls_getsize, hls_gettime, hls_settime,
    hls_issync, hls_setsync, hls_ispre, hls_setpre, hls_getact, hls_setact,
    hls_getmt, hls_setmt, hls_isdisc, hls_setdisc, hls_getmtime, hls_setmtime
};

static void test_h12m10_one(BOOL video)
{
    VIDEOINFOHEADER iv, ov;
    memset(&iv, 0, sizeof iv);
    memset(&ov, 0, sizeof ov);
    WAVEFORMATEX ow = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    struct { WAVEFORMATEX wfx; WORD head_layer; DWORD head_bitrate; WORD head_mode; WORD head_mode_ext; WORD head_emphasis; WORD head_flags; DWORD pts_low; DWORD pts_high; } iw;
    memset(&iw, 0, sizeof iw);
    iw.wfx.wFormatTag = 0x0050 /* WAVE_FORMAT_MPEG */;
    iw.wfx.nChannels = 2; iw.wfx.nSamplesPerSec = 44100; iw.wfx.nAvgBytesPerSec = 16000; iw.wfx.nBlockAlign = 1; iw.wfx.cbSize = 22;
    iw.head_layer = 2;
    AM_MEDIA_TYPE it, ot;
    memset(&it, 0, sizeof it);
    memset(&ot, 0, sizeof ot);
    if (video) {
        iv.bmiHeader.biSize = ov.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        iv.bmiHeader.biWidth = ov.bmiHeader.biWidth = 32;
        iv.bmiHeader.biHeight = ov.bmiHeader.biHeight = 24;
        iv.bmiHeader.biPlanes = ov.bmiHeader.biPlanes = 1;
        ov.bmiHeader.biBitCount = 32;
        ov.bmiHeader.biSizeImage = 32 * 24 * 4;
        it.majortype = ot.majortype = MEDIATYPE_Video;
        it.subtype = T_SUB_MPEG1Payload; it.formattype = T_FORMAT_MPEGVideo; it.cbFormat = sizeof iv; it.pbFormat = (BYTE *)&iv;
        ot.subtype = MEDIASUBTYPE_RGB32; ot.formattype = FORMAT_VideoInfo; ot.cbFormat = sizeof ov; ot.pbFormat = (BYTE *)&ov;
        ot.lSampleSize = 32 * 24 * 4;
    } else {
        it.majortype = ot.majortype = MEDIATYPE_Audio;
        it.subtype = T_SUB_MPEG1AudioPayload; it.formattype = ot.formattype = FORMAT_WaveFormatEx;
        it.cbFormat = sizeof iw; it.pbFormat = (BYTE *)&iw;
        ot.subtype = MEDIASUBTYPE_PCM; ot.cbFormat = sizeof ow; ot.pbFormat = (BYTE *)&ow; ot.lSampleSize = 4;
    }
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(video ? &T_CLSID_CMpegVideoCodec : &T_CLSID_CMpegAudioCodec, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "H12M-10(%d): create codec hr=%#lx", video, (unsigned long)hr);
    if (!flt) return;

    IPin *in = NULL, *out = NULL;
    IMemInputPin *mip = NULL;
    MockOutPin src = { { &g_mop_vtbl }, { &g_msk_vtbl }, 1, 0, 0, 0 };
    MsgSinkPin sink;
    memset(&sink, 0, sizeof sink);
    sink.iface.lpVtbl = &g_msp_pin_vtbl;
    sink.mem_iface.lpVtbl = &g_msp_mem_vtbl;
    sink.ref = 1;
    sink.sent_msg = 1; /* no SendMessage */
    CHECK(IBaseFilter_FindPin(flt, L"In", &in) == S_OK && in, "H12M-10(%d): FindPin In", video);
    CHECK(IBaseFilter_FindPin(flt, L"Out", &out) == S_OK && out, "H12M-10(%d): FindPin Out", video);
    if (in && out) {
        hr = IPin_ReceiveConnection(in, &src.iface, &it);
        CHECK(hr == S_OK, "H12M-10(%d): ReceiveConnection hr=%#lx", video, (unsigned long)hr);
        if (hr == S_OK) {
            CHECK(IPin_Connect(out, &sink.iface, &ot) == S_OK, "H12M-10(%d): Connect Out", video);
            CHECK(IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mip) == S_OK && mip, "H12M-10(%d): QI IMemInputPin", video);
            CHECK(IBaseFilter_Run(flt, 0) >= 0, "H12M-10(%d): Run", video);
            HugeLenSample smp;
            memset(&smp, 0, sizeof smp);
            smp.iface.lpVtbl = &g_hls_vtbl;
            smp.ref = 1;
            smp.reported_len = 0x70000000; /* 1.75 GiB unreadable tail -> must return E_POINTER cleanly, never AV/SIGABRT! */
            HRESULT rhr = IMemInputPin_Receive(mip, &smp.iface);
            CHECK(rhr == E_POINTER, "H12M-10(%d): huge unreadable src_len expected E_POINTER, got %#lx", video, (unsigned long)rhr);

            /* Uncapped valid readable >64 MiB (65 MiB) sample -> must return S_OK cleanly (no artificial 64 MiB cap) */
            const DWORD big_sz = 65u * 1024u * 1024u;
            BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(big != NULL, "H12M-10(%d): VirtualAlloc 65 MiB", video);
            if (big) {
                smp.ptr_override = big;
                smp.reported_len = (LONG)big_sz;
                rhr = IMemInputPin_Receive(mip, &smp.iface);
                CHECK(rhr == S_OK, "H12M-10(%d): valid 65 MiB sample expected S_OK, got %#lx", video, (unsigned long)rhr);
                VirtualFree(big, 0, MEM_RELEASE);
            }
            IBaseFilter_Stop(flt);
            if (mip) IMemInputPin_Release(mip);
            IPin_Disconnect(out);
            IPin_Disconnect(in);
        }
    }
    if (out) IPin_Release(out);
    if (in) IPin_Release(in);
    IBaseFilter_Release(flt);
}

/* ================================================================== H12M-13 */

typedef struct {
    IEnumMediaTypes iface;
    LONG ref;
    LONG throw_next;
} ThrowEnumMT;

static HRESULT WINAPI temt_qi(IEnumMediaTypes *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumMediaTypes)) { InterlockedIncrement(&((ThrowEnumMT *)s)->ref); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI temt_addref(IEnumMediaTypes *s) { return (ULONG)InterlockedIncrement(&((ThrowEnumMT *)s)->ref); }
static ULONG WINAPI temt_release(IEnumMediaTypes *s) { return (ULONG)InterlockedDecrement(&((ThrowEnumMT *)s)->ref); }
static HRESULT WINAPI temt_next(IEnumMediaTypes *s, ULONG n, AM_MEDIA_TYPE **out, ULONG *got)
{
    ThrowEnumMT *e = (ThrowEnumMT *)s;
    (void)n; (void)out; (void)got;
    if (InterlockedExchange(&e->throw_next, 0))
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_FALSE;
}
static HRESULT WINAPI temt_skip(IEnumMediaTypes *s, ULONG n) { (void)s; (void)n; return S_FALSE; }
static HRESULT WINAPI temt_reset(IEnumMediaTypes *s) { (void)s; return S_OK; }
static HRESULT WINAPI temt_clone(IEnumMediaTypes *s, IEnumMediaTypes **o) { (void)s; (void)o; return E_NOTIMPL; }
static IEnumMediaTypesVtbl g_temt_vtbl = { temt_qi, temt_addref, temt_release, temt_next, temt_skip, temt_reset, temt_clone };

typedef struct {
    IPin iface;
    LONG ref;
    ThrowEnumMT *emt;
} EnumRecvPin;

static HRESULT WINAPI erp_qi(IPin *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { InterlockedIncrement(&((EnumRecvPin *)s)->ref); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI erp_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((EnumRecvPin *)s)->ref); }
static ULONG WINAPI erp_release(IPin *s) { return (ULONG)InterlockedDecrement(&((EnumRecvPin *)s)->ref); }
static HRESULT WINAPI erp_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI erp_enummt(IPin *s, IEnumMediaTypes **e)
{
    EnumRecvPin *p = (EnumRecvPin *)s;
    InterlockedIncrement(&p->emt->ref);
    *e = &p->emt->iface;
    return S_OK;
}
static IPinVtbl g_erp_vtbl = {
    erp_qi, erp_addref, erp_release, mop_connect, mop_recvconn, mop_disc, mop_connto,
    mop_connmt, mop_qinfo, erp_qdir, mop_qid, mop_qacc, erp_enummt, mop_qic, mop_eos, mop_bf, mop_ef, mop_ns
};

static void test_h12m13(void)
{
    /* 13a & 13b: OutputPin::Connect bad vtable probe & IEnumMediaTypes CallRefs unwind release */
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_CMpegAudioCodec, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "H12M-13a: create CMpegAudioCodec");
    if (flt) {
        IPin *out = NULL;
        CHECK(IBaseFilter_FindPin(flt, L"Out", &out) == S_OK && out, "H12M-13a: FindPin Out");
        if (out) {
            /* 13a: bogus receiver vtable must return E_POINTER without crashing */
            struct { void *vtbl; } bad_pin = { (void *)(uintptr_t)0xdead0020u };
            hr = IPin_Connect(out, (IPin *)&bad_pin, NULL);
            CHECK(hr == E_POINTER, "H12M-13a: Connect with bad receiver vtable expected E_POINTER, got %#lx", (unsigned long)hr);

            /* 13b: unwind in IEnumMediaTypes::Next must release enumerator (no leak) */
            ThrowEnumMT emt = { { &g_temt_vtbl }, 0, 1 };
            EnumRecvPin erp = { { &g_erp_vtbl }, 1, &emt };
            int caught = CATCH_EXC(IPin_Connect(out, &erp.iface, NULL));
            CHECK(caught && g_caught_code == TEST_EXC_CODE, "H12M-13b: expected unwind in EnumMediaTypes::Next caught=%d", caught);
            CHECK(emt.ref == 0, "H12M-13b: IEnumMediaTypes leaked on unwind (ref=%ld)", emt.ref);
            IPin_Release(out);
        }
        IBaseFilter_Release(flt);
    }

    /* 13c: PassThruSeeking::GetCurrentPosition unwind in upstream IMediaSeeking must release peer & seeking */
    {
        IBaseFilter *rend = NULL;
        hr = CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&rend);
        CHECK(hr == S_OK && rend != NULL, "H12M-13c: create NullRenderer");
        if (rend) {
            MockOutPin src = { { &g_mop_vtbl }, { &g_msk_vtbl }, 1, 0, 1, 1 };
            IPin *in = NULL;
            IMediaSeeking *seek = NULL;
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = MEDIASUBTYPE_PCM;
            CHECK(IBaseFilter_FindPin(rend, L"In", &in) == S_OK && in, "H12M-13c: FindPin In");
            CHECK(IBaseFilter_QueryInterface(rend, &IID_IMediaSeeking, (void **)&seek) == S_OK && seek, "H12M-13c: QI IMediaSeeking");
            if (in && seek) {
                CHECK(IPin_ReceiveConnection(in, &src.iface, &mt) == S_OK, "H12M-13c: ReceiveConnection");
                LONGLONG pos = 0;
                int caught = CATCH_EXC(IMediaSeeking_GetCurrentPosition(seek, &pos));
                CHECK(caught && g_caught_code == TEST_EXC_CODE, "H12M-13c: expected unwind in GetCurrentPosition caught=%d", caught);
                CHECK(src.seek_ref == 0, "H12M-13c: PassThruSeeking leaked IMediaSeeking ref on unwind (seek_ref=%ld)", src.seek_ref);
                IPin_Disconnect(in);
            }
            if (seek) IMediaSeeking_Release(seek);
            if (in) IPin_Release(in);
            IBaseFilter_Release(rend);
        }
    }
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    if (!only || strcmp(only, "h12m3") == 0)  test_h12m3();
    if (!only || strcmp(only, "h12m4") == 0)  test_h12m4();
    if (!only || strcmp(only, "h12m5") == 0 || strcmp(only, "h12m11") == 0) test_h12m5_and_h12m11();
    if (!only || strcmp(only, "h12m10") == 0) { test_h12m10_one(FALSE); test_h12m10_one(TRUE); }
    if (!only || strcmp(only, "h12m13") == 0) test_h12m13();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H12_W3A_DSHOW_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H12_W3A_DSHOW_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
