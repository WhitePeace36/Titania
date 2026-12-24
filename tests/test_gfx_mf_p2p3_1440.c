/*
 * Regression tests for GFX-MF-P2P3:
 *  1. PLY-5:  mfsession EventListener::Invoke rearm vs Session::Shutdown race + same-thread reentrant Shutdown.
 *  2. W18-18: MPEG-4/FMPEG4/3GP sinks (non-writable mem stream 80070057, typeless file stream S_OK,
 *             bare H.264 / RGB32 C00D36B4, bare AAC S_OK, dynamic streams), MFCreateMuxSink without types
 *             (80070057 mem / C00D36B4 file & NULL for all 9 containers), MFInitMediaTypeFromVideoInfoHeader(2)
 *             (0 width/height omits frame size/stride/interlace/PAR, NV12 positive stride, -16x16 80070216,
 *             NULL subtype clears + leaves MAJOR_TYPE).
 *  3. HPP-12: OpenGL RBO/semaphore stack SBO boundary (n=1, 16, 17, 32) and Vulkan wsi_local_acquire timeout.
 *  4. D9-1 / PIC-6: D3D9 & D3D11 bit-block vs flip swapchains on glass vs opaque windows (RUN30 part KP).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dwmapi.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mferror.h>
#include <amvideo.h>
#include <dvdmedia.h>
#include <d3d9.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static const GUID kGUID_NULL = {0, 0, 0, {0,0,0,0,0,0,0,0}};

/* ================================================================== 1. PLY-5 */

typedef struct {
    IMFMediaEventGenerator iface;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFMediaSession *reenter_sess;
    IMFAsyncCallback *saved_cb;
    HANDLE ev_end_get;
    HANDLE ev_b_in_begin;
    HANDLE ev_b_release;
    volatile LONG shutdown_called;
    volatile LONG post_shutdown_begin_ev;
    volatile LONG reenter_done;
    HRESULT reenter_hr;
    int reenter_on_call;
    int dual_mode;
    volatile LONG dual_seq;
    volatile LONG begin_calls;
} MockEvGen;

typedef struct {
    IMFStreamSink iface;
    IMFMediaTypeHandler mth;
    LONG ref;
    IMFMediaSink *parent;
    IMFMediaType *mt;
    MockEvGen eg;
} MockStreamSink;

typedef struct {
    IMFMediaSink iface;
    IMFClockStateSink cs;
    LONG ref;
    MockStreamSink ss;
    volatile LONG shutdown_called;
} MockSink;

typedef struct {
    IMFMediaStream iface;
    LONG ref;
    IMFMediaSource *parent;
    IMFStreamDescriptor *sd;
    IMFMediaEventQueue *q;
} MockStream;

typedef struct {
    IMFMediaSource iface;
    LONG ref;
    IMFPresentationDescriptor *pd;
    IMFMediaEventQueue *q;
    MockStream st;
} MockSource;

static HRESULT WINAPI eg_qi(IMFMediaEventGenerator *self, REFIID riid, void **out)
{
    MockStreamSink *ss = (MockStreamSink *)((char *)self - offsetof(MockStreamSink, eg.iface));
    return IMFStreamSink_QueryInterface(&ss->iface, riid, out);
}
static ULONG WINAPI eg_addref(IMFMediaEventGenerator *self)
{
    MockStreamSink *ss = (MockStreamSink *)((char *)self - offsetof(MockStreamSink, eg.iface));
    return IMFStreamSink_AddRef(&ss->iface);
}
static ULONG WINAPI eg_rel(IMFMediaEventGenerator *self)
{
    MockStreamSink *ss = (MockStreamSink *)((char *)self - offsetof(MockStreamSink, eg.iface));
    return IMFStreamSink_Release(&ss->iface);
}
static HRESULT WINAPI eg_get_ev(IMFMediaEventGenerator *self, DWORD fl, IMFMediaEvent **ev)
{
    MockEvGen *g = (MockEvGen *)self;
    return IMFMediaEventQueue_GetEvent(g->q, fl, ev);
}
static HRESULT WINAPI eg_begin_ev(IMFMediaEventGenerator *self, IMFAsyncCallback *cb, IUnknown *st)
{
    MockEvGen *g = (MockEvGen *)self;
    LONG n = InterlockedIncrement(&g->begin_calls);
    if (cb && !g->saved_cb) {
        g->saved_cb = cb;
        IMFAsyncCallback_AddRef(cb);
    }
    if (InterlockedCompareExchange(&g->shutdown_called, 0, 0))
        InterlockedIncrement(&g->post_shutdown_begin_ev);
    if (g->dual_mode) {
        LONG seq = InterlockedIncrement(&g->dual_seq);
        if (seq == 1) {
            /* Thread B: signal entry, wait until Thread A is also inside BeginGetEvent, then return */
            SetEvent(g->ev_b_in_begin);
            WaitForSingleObject(g->ev_b_release, 2000);
            return MF_E_SHUTDOWN;
        }
        if (seq == 2) {
            /* Thread A: release Thread B first (so rearming drops 2->1 while A still holds its pin), then call Shutdown */
            SetEvent(g->ev_b_release);
            Sleep(20);
            g->reenter_hr = IMFMediaSession_Shutdown(g->reenter_sess);
            InterlockedExchange(&g->reenter_done, 1);
            return MF_E_SHUTDOWN;
        }
        return MF_E_SHUTDOWN;
    }
    if (g->reenter_on_call && n == g->reenter_on_call && g->reenter_sess) {
        g->reenter_on_call = 0;
        g->reenter_hr = IMFMediaSession_Shutdown(g->reenter_sess);
        InterlockedExchange(&g->reenter_done, 1);
        return MF_E_SHUTDOWN;
    }
    return IMFMediaEventQueue_BeginGetEvent(g->q, cb, st);
}
static HRESULT WINAPI eg_end_ev(IMFMediaEventGenerator *self, IMFAsyncResult *res, IMFMediaEvent **ev)
{
    MockEvGen *g = (MockEvGen *)self;
    if (g->dual_mode) {
        return MFCreateMediaEvent(MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL, ev);
    }
    HRESULT hr = IMFMediaEventQueue_EndGetEvent(g->q, res, ev);
    if (g->ev_end_get && SUCCEEDED(hr)) SetEvent(g->ev_end_get);
    return hr;
}
static HRESULT WINAPI eg_queue_ev(IMFMediaEventGenerator *self, MediaEventType t, REFGUID ext, HRESULT st, const PROPVARIANT *v)
{
    MockEvGen *g = (MockEvGen *)self;
    return IMFMediaEventQueue_QueueEventParamVar(g->q, t, ext, st, v);
}

static HRESULT WINAPI mth_qi(IMFMediaTypeHandler *self, REFIID riid, void **out)
{
    MockStreamSink *ss = (MockStreamSink *)((char *)self - offsetof(MockStreamSink, mth));
    return IMFStreamSink_QueryInterface(&ss->iface, riid, out);
}
static ULONG WINAPI mth_addref(IMFMediaTypeHandler *self)
{
    MockStreamSink *ss = (MockStreamSink *)((char *)self - offsetof(MockStreamSink, mth));
    return IMFStreamSink_AddRef(&ss->iface);
}
static ULONG WINAPI mth_rel(IMFMediaTypeHandler *self)
{
    MockStreamSink *ss = (MockStreamSink *)((char *)self - offsetof(MockStreamSink, mth));
    return IMFStreamSink_Release(&ss->iface);
}
static HRESULT WINAPI mth_is_sup(IMFMediaTypeHandler *self, IMFMediaType *t, IMFMediaType **out)
{
    (void)self; (void)t; if (out) *out = NULL; return S_OK;
}
static HRESULT WINAPI mth_cnt(IMFMediaTypeHandler *self, DWORD *c) { (void)self; *c = 1; return S_OK; }
static HRESULT WINAPI mth_by_idx(IMFMediaTypeHandler *self, DWORD i, IMFMediaType **t)
{
    MockStreamSink *ss = (MockStreamSink *)((char *)self - offsetof(MockStreamSink, mth));
    if (i) return MF_E_NO_MORE_TYPES;
    *t = ss->mt; IMFMediaType_AddRef(*t); return S_OK;
}
static HRESULT WINAPI mth_set(IMFMediaTypeHandler *self, IMFMediaType *t) { (void)self; (void)t; return S_OK; }
static HRESULT WINAPI mth_get(IMFMediaTypeHandler *self, IMFMediaType **t)
{
    MockStreamSink *ss = (MockStreamSink *)((char *)self - offsetof(MockStreamSink, mth));
    *t = ss->mt; IMFMediaType_AddRef(*t); return S_OK;
}
static HRESULT WINAPI mth_major(IMFMediaTypeHandler *self, GUID *g) { (void)self; *g = MFMediaType_Video; return S_OK; }
static IMFMediaTypeHandlerVtbl g_mth_vtbl = {
    mth_qi, mth_addref, mth_rel, mth_is_sup, mth_cnt, mth_by_idx, mth_set, mth_get, mth_major
};

static HRESULT WINAPI ss_qi(IMFStreamSink *self, REFIID riid, void **out)
{
    MockStreamSink *ss = (MockStreamSink *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFStreamSink) ||
        IsEqualGUID(riid, &IID_IMFMediaEventGenerator)) {
        *out = &ss->iface; IMFStreamSink_AddRef(&ss->iface); return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IMFMediaTypeHandler)) {
        *out = &ss->mth; IMFStreamSink_AddRef(&ss->iface); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ss_addref(IMFStreamSink *self)
{
    MockStreamSink *ss = (MockStreamSink *)self;
    return (ULONG)InterlockedIncrement(&ss->ref);
}
static ULONG WINAPI ss_rel(IMFStreamSink *self)
{
    MockStreamSink *ss = (MockStreamSink *)self;
    return (ULONG)InterlockedDecrement(&ss->ref);
}
static HRESULT WINAPI ss_get_ev(IMFStreamSink *self, DWORD fl, IMFMediaEvent **ev) { return eg_get_ev(&((MockStreamSink *)self)->eg.iface, fl, ev); }
static HRESULT WINAPI ss_begin_ev(IMFStreamSink *self, IMFAsyncCallback *cb, IUnknown *st) { return eg_begin_ev(&((MockStreamSink *)self)->eg.iface, cb, st); }
static HRESULT WINAPI ss_end_ev(IMFStreamSink *self, IMFAsyncResult *res, IMFMediaEvent **ev) { return eg_end_ev(&((MockStreamSink *)self)->eg.iface, res, ev); }
static HRESULT WINAPI ss_queue_ev(IMFStreamSink *self, MediaEventType t, REFGUID ext, HRESULT st, const PROPVARIANT *v) { return eg_queue_ev(&((MockStreamSink *)self)->eg.iface, t, ext, st, v); }
static HRESULT WINAPI ss_get_sink(IMFStreamSink *self, IMFMediaSink **out)
{
    MockStreamSink *ss = (MockStreamSink *)self;
    *out = ss->parent; IMFMediaSink_AddRef(*out); return S_OK;
}
static HRESULT WINAPI ss_get_id(IMFStreamSink *self, DWORD *id) { (void)self; *id = 1; return S_OK; }
static HRESULT WINAPI ss_get_mth(IMFStreamSink *self, IMFMediaTypeHandler **out)
{
    MockStreamSink *ss = (MockStreamSink *)self;
    *out = &ss->mth; IMFStreamSink_AddRef(&ss->iface); return S_OK;
}
static HRESULT WINAPI ss_proc(IMFStreamSink *self, IMFSample *s) { (void)self; (void)s; return S_OK; }
static HRESULT WINAPI ss_marker(IMFStreamSink *self, MFSTREAMSINK_MARKER_TYPE t, const PROPVARIANT *mv, const PROPVARIANT *cv)
{
    (void)self; (void)t; (void)mv; (void)cv; return S_OK;
}
static HRESULT WINAPI ss_flush(IMFStreamSink *self) { (void)self; return S_OK; }
static IMFStreamSinkVtbl g_ss_vtbl = {
    ss_qi, ss_addref, ss_rel, ss_get_ev, ss_begin_ev, ss_end_ev, ss_queue_ev,
    ss_get_sink, ss_get_id, ss_get_mth, ss_proc, ss_marker, ss_flush
};

static HRESULT WINAPI cs_qi(IMFClockStateSink *self, REFIID riid, void **out)
{
    MockSink *sk = (MockSink *)((char *)self - offsetof(MockSink, cs));
    return IMFMediaSink_QueryInterface(&sk->iface, riid, out);
}
static ULONG WINAPI cs_addref(IMFClockStateSink *self)
{
    MockSink *sk = (MockSink *)((char *)self - offsetof(MockSink, cs));
    return IMFMediaSink_AddRef(&sk->iface);
}
static ULONG WINAPI cs_rel(IMFClockStateSink *self)
{
    MockSink *sk = (MockSink *)((char *)self - offsetof(MockSink, cs));
    return IMFMediaSink_Release(&sk->iface);
}
static HRESULT WINAPI cs_start(IMFClockStateSink *self, MFTIME t, LONGLONG off)
{
    MockSink *sk = (MockSink *)((char *)self - offsetof(MockSink, cs));
    (void)t; (void)off;
    IMFMediaEventQueue_QueueEventParamVar(sk->ss.eg.q, MEStreamSinkStarted, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI cs_stop(IMFClockStateSink *self, MFTIME t)
{
    MockSink *sk = (MockSink *)((char *)self - offsetof(MockSink, cs));
    (void)t;
    IMFMediaEventQueue_QueueEventParamVar(sk->ss.eg.q, MEStreamSinkStopped, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI cs_pause(IMFClockStateSink *self, MFTIME t) { (void)self; (void)t; return S_OK; }
static HRESULT WINAPI cs_restart(IMFClockStateSink *self, MFTIME t) { (void)self; (void)t; return S_OK; }
static HRESULT WINAPI cs_rate(IMFClockStateSink *self, MFTIME t, float r) { (void)self; (void)t; (void)r; return S_OK; }
static IMFClockStateSinkVtbl g_cs_vtbl = { cs_qi, cs_addref, cs_rel, cs_start, cs_stop, cs_pause, cs_restart, cs_rate };

static HRESULT WINAPI sk_qi(IMFMediaSink *self, REFIID riid, void **out)
{
    MockSink *sk = (MockSink *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFMediaSink)) {
        *out = &sk->iface; IMFMediaSink_AddRef(&sk->iface); return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IMFClockStateSink)) {
        *out = &sk->cs; IMFMediaSink_AddRef(&sk->iface); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sk_addref(IMFMediaSink *self) { return (ULONG)InterlockedIncrement(&((MockSink *)self)->ref); }
static ULONG WINAPI sk_rel(IMFMediaSink *self)
{
    MockSink *sk = (MockSink *)self;
    ULONG r = (ULONG)InterlockedDecrement(&sk->ref);
    if (!r) {
        if (sk->ss.eg.saved_cb) IMFAsyncCallback_Release(sk->ss.eg.saved_cb);
        if (sk->ss.eg.q) IMFMediaEventQueue_Release(sk->ss.eg.q);
        if (sk->ss.mt) IMFMediaType_Release(sk->ss.mt);
        free(sk);
    }
    return r;
}
static HRESULT WINAPI sk_caps(IMFMediaSink *self, DWORD *c) { (void)self; *c = MEDIASINK_FIXED_STREAMS | MEDIASINK_RATELESS; return S_OK; }
static HRESULT WINAPI sk_add(IMFMediaSink *self, DWORD id, IMFMediaType *mt, IMFStreamSink **o) { (void)self; (void)id; (void)mt; if (o) *o = NULL; return MF_E_STREAMSINKS_FIXED; }
static HRESULT WINAPI sk_rem(IMFMediaSink *self, DWORD id) { (void)self; (void)id; return MF_E_STREAMSINKS_FIXED; }
static HRESULT WINAPI sk_cnt(IMFMediaSink *self, DWORD *n) { (void)self; *n = 1; return S_OK; }
static HRESULT WINAPI sk_by_idx(IMFMediaSink *self, DWORD i, IMFStreamSink **o)
{
    MockSink *sk = (MockSink *)self;
    if (i) { *o = NULL; return MF_E_INVALIDINDEX; }
    *o = &sk->ss.iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT WINAPI sk_by_id(IMFMediaSink *self, DWORD id, IMFStreamSink **o)
{
    MockSink *sk = (MockSink *)self;
    if (id != 1) { *o = NULL; return MF_E_INVALIDSTREAMNUMBER; }
    *o = &sk->ss.iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT WINAPI sk_set_clk(IMFMediaSink *self, IMFPresentationClock *clk)
{
    MockSink *sk = (MockSink *)self;
    if (clk) IMFPresentationClock_AddClockStateSink(clk, &sk->cs);
    return S_OK;
}
static HRESULT WINAPI sk_get_clk(IMFMediaSink *self, IMFPresentationClock **clk) { (void)self; *clk = NULL; return MF_E_NO_CLOCK; }
static HRESULT WINAPI sk_shutdown(IMFMediaSink *self)
{
    MockSink *sk = (MockSink *)self;
    InterlockedExchange(&sk->shutdown_called, 1);
    InterlockedExchange(&sk->ss.eg.shutdown_called, 1);
    IMFMediaEventQueue_Shutdown(sk->ss.eg.q);
    return S_OK;
}
static IMFMediaSinkVtbl g_sk_vtbl = {
    sk_qi, sk_addref, sk_rel, sk_caps, sk_add, sk_rem, sk_cnt, sk_by_idx, sk_by_id, sk_set_clk, sk_get_clk, sk_shutdown
};

static HRESULT WINAPI st_qi(IMFMediaStream *self, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFMediaStream) || IsEqualGUID(riid, &IID_IMFMediaEventGenerator)) {
        *out = self; IMFMediaStream_AddRef(self); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI st_addref(IMFMediaStream *self) { return (ULONG)InterlockedIncrement(&((MockStream *)self)->ref); }
static ULONG WINAPI st_rel(IMFMediaStream *self) { return (ULONG)InterlockedDecrement(&((MockStream *)self)->ref); }
static HRESULT WINAPI st_get_ev(IMFMediaStream *self, DWORD fl, IMFMediaEvent **ev) { return IMFMediaEventQueue_GetEvent(((MockStream *)self)->q, fl, ev); }
static HRESULT WINAPI st_begin_ev(IMFMediaStream *self, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockStream *)self)->q, cb, st); }
static HRESULT WINAPI st_end_ev(IMFMediaStream *self, IMFAsyncResult *res, IMFMediaEvent **ev) { return IMFMediaEventQueue_EndGetEvent(((MockStream *)self)->q, res, ev); }
static HRESULT WINAPI st_queue_ev(IMFMediaStream *self, MediaEventType t, REFGUID ext, HRESULT st, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStream *)self)->q, t, ext, st, v); }
static HRESULT WINAPI st_src(IMFMediaStream *self, IMFMediaSource **o) { MockStream *s = (MockStream *)self; *o = s->parent; IMFMediaSource_AddRef(*o); return S_OK; }
static HRESULT WINAPI st_sd(IMFMediaStream *self, IMFStreamDescriptor **o) { MockStream *s = (MockStream *)self; *o = s->sd; IMFStreamDescriptor_AddRef(*o); return S_OK; }
static HRESULT WINAPI st_req(IMFMediaStream *self, IUnknown *tok) { (void)self; (void)tok; return S_OK; }
static IMFMediaStreamVtbl g_st_vtbl = { st_qi, st_addref, st_rel, st_get_ev, st_begin_ev, st_end_ev, st_queue_ev, st_src, st_sd, st_req };

static HRESULT WINAPI src_qi(IMFMediaSource *self, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFMediaSource) || IsEqualGUID(riid, &IID_IMFMediaEventGenerator)) {
        *out = self; IMFMediaSource_AddRef(self); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI src_addref(IMFMediaSource *self) { return (ULONG)InterlockedIncrement(&((MockSource *)self)->ref); }
static ULONG WINAPI src_rel(IMFMediaSource *self)
{
    MockSource *s = (MockSource *)self;
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (!r) {
        if (s->st.q) IMFMediaEventQueue_Release(s->st.q);
        if (s->st.sd) IMFStreamDescriptor_Release(s->st.sd);
        if (s->q) IMFMediaEventQueue_Release(s->q);
        if (s->pd) IMFPresentationDescriptor_Release(s->pd);
        free(s);
    }
    return r;
}
static HRESULT WINAPI src_get_ev(IMFMediaSource *self, DWORD fl, IMFMediaEvent **ev) { return IMFMediaEventQueue_GetEvent(((MockSource *)self)->q, fl, ev); }
static HRESULT WINAPI src_begin_ev(IMFMediaSource *self, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockSource *)self)->q, cb, st); }
static HRESULT WINAPI src_end_ev(IMFMediaSource *self, IMFAsyncResult *res, IMFMediaEvent **ev) { return IMFMediaEventQueue_EndGetEvent(((MockSource *)self)->q, res, ev); }
static HRESULT WINAPI src_queue_ev(IMFMediaSource *self, MediaEventType t, REFGUID ext, HRESULT st, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockSource *)self)->q, t, ext, st, v); }
static HRESULT WINAPI src_caps(IMFMediaSource *self, DWORD *c) { (void)self; *c = MFMEDIASOURCE_CAN_PAUSE; return S_OK; }
static HRESULT WINAPI src_pd(IMFMediaSource *self, IMFPresentationDescriptor **o) { return IMFPresentationDescriptor_Clone(((MockSource *)self)->pd, o); }
static HRESULT WINAPI src_start(IMFMediaSource *self, IMFPresentationDescriptor *pd, const GUID *tf, const PROPVARIANT *pos)
{
    MockSource *s = (MockSource *)self;
    (void)pd; (void)tf;
    PROPVARIANT pv; memset(&pv, 0, sizeof pv);
    pv.vt = VT_UNKNOWN; pv.punkVal = (IUnknown *)&s->st.iface;
    IMFMediaEventQueue_QueueEventParamVar(s->q, MENewStream, &kGUID_NULL, S_OK, &pv);
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStarted, &kGUID_NULL, S_OK, pos);
    IMFMediaEventQueue_QueueEventParamVar(s->st.q, MEStreamStarted, &kGUID_NULL, S_OK, pos);
    return S_OK;
}
static HRESULT WINAPI src_stop(IMFMediaSource *self)
{
    MockSource *s = (MockSource *)self;
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStopped, &kGUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(s->st.q, MEStreamStopped, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI src_pause(IMFMediaSource *self) { (void)self; return S_OK; }
static HRESULT WINAPI src_shutdown(IMFMediaSource *self)
{
    MockSource *s = (MockSource *)self;
    IMFMediaEventQueue_Shutdown(s->q);
    IMFMediaEventQueue_Shutdown(s->st.q);
    return S_OK;
}
static IMFMediaSourceVtbl g_src_vtbl = {
    src_qi, src_addref, src_rel, src_get_ev, src_begin_ev, src_end_ev, src_queue_ev,
    src_caps, src_pd, src_start, src_stop, src_pause, src_shutdown
};

static HRESULT wait_sess_ev(IMFMediaEventGenerator *eg, MediaEventType want, DWORD ms)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < ms) {
        IMFMediaEvent *ev = NULL;
        HRESULT hr = IMFMediaEventGenerator_GetEvent(eg, MF_EVENT_FLAG_NO_WAIT, &ev);
        if (hr == S_OK && ev) {
            MediaEventType et = 0;
            IMFMediaEvent_GetType(ev, &et);
            IMFMediaEvent_Release(ev);
            if (et == want) return S_OK;
            continue;
        }
        Sleep(2);
    }
    return E_FAIL;
}

static void setup_mock_session(IMFMediaType *mt, MockSource **out_src, MockSink **out_sink, IMFMediaSession **out_sess)
{
    MockSource *src = (MockSource *)calloc(1, sizeof *src);
    src->iface.lpVtbl = &g_src_vtbl; src->ref = 1;
    src->st.iface.lpVtbl = &g_st_vtbl; src->st.ref = 1; src->st.parent = &src->iface;
    MFCreateEventQueue(&src->q); MFCreateEventQueue(&src->st.q);
    IMFMediaType *arr[1] = { mt };
    MFCreateStreamDescriptor(0, 1, arr, &src->st.sd);
    IMFStreamDescriptor *sds[1] = { src->st.sd };
    MFCreatePresentationDescriptor(1, sds, &src->pd);
    IMFPresentationDescriptor_SelectStream(src->pd, 0);

    MockSink *sink = (MockSink *)calloc(1, sizeof *sink);
    sink->iface.lpVtbl = &g_sk_vtbl; sink->cs.lpVtbl = &g_cs_vtbl; sink->ref = 1;
    sink->ss.iface.lpVtbl = &g_ss_vtbl; sink->ss.mth.lpVtbl = &g_mth_vtbl; sink->ss.ref = 1;
    sink->ss.parent = &sink->iface; sink->ss.mt = mt; IMFMediaType_AddRef(mt);
    MFCreateEventQueue(&sink->ss.eg.q);

    IMFTopology *topo = NULL;
    IMFTopologyNode *n_src = NULL, *n_out = NULL;
    MFCreateTopology(&topo);
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &n_src);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_SOURCE, (IUnknown *)&src->iface);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)src->pd);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)src->st.sd);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n_out);
    IMFTopologyNode_SetObject(n_out, (IUnknown *)&sink->ss.iface);
    IMFTopology_AddNode(topo, n_src); IMFTopology_AddNode(topo, n_out);
    IMFTopologyNode_ConnectOutput(n_src, 0, n_out, 0);

    IMFMediaSession *sess = NULL;
    MFCreateMediaSession(NULL, &sess);
    IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
    CHECK(wait_sess_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000) == S_OK, "PLY-5 topo ready");
    IMFTopologyNode_Release(n_src); IMFTopologyNode_Release(n_out); IMFTopology_Release(topo);

    *out_src = src; *out_sink = sink; *out_sess = sess;
}

typedef struct {
    IMFAsyncCallback *cb;
    IMFAsyncResult *res;
} DualInvokeArg;

static DWORD WINAPI dual_invoke_thread(void *p)
{
    DualInvokeArg *a = (DualInvokeArg *)p;
    IMFAsyncCallback_Invoke(a->cb, a->res);
    return 0;
}

static void test_ply5_rearm_shutdown_race(void)
{
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);

    /* 1a: Race between Invoke deciding rearm and calling BeginGetEvent vs Shutdown (with TITANIA_TEST_MF_REARM_GAP=1) */
    {
        MockSource *src = NULL; MockSink *sink = NULL; IMFMediaSession *sess = NULL;
        setup_mock_session(mt, &src, &sink, &sess);
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_sess_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000) == S_OK, "PLY-5 1a Started");

        sink->ss.eg.ev_end_get = CreateEventW(NULL, TRUE, FALSE, NULL);
        IMFMediaEventQueue_QueueEventParamVar(sink->ss.eg.q, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        CHECK(WaitForSingleObject(sink->ss.eg.ev_end_get, 2000) == WAIT_OBJECT_0, "PLY-5 1a EndGetEvent ran");
        /* Let Invoke pass anchor->lock and enter the TITANIA_TEST_MF_REARM_GAP window (60 ms) */
        Sleep(15);
        CHECK(IMFMediaSession_Shutdown(sess) == S_OK, "PLY-5 1a Shutdown");
        /* Give any stray post-shutdown Invoke time to fire if Shutdown failed to wait */
        Sleep(80);
        CHECK(sink->ss.eg.post_shutdown_begin_ev == 0,
              "PLY-5 1a no BeginGetEvent after Shutdown (got %ld)", (long)sink->ss.eg.post_shutdown_begin_ev);
        CloseHandle(sink->ss.eg.ev_end_get);
        IMFMediaSession_Release(sess);
        IMFMediaSource_Release(&src->iface);
        IMFMediaSink_Release(&sink->iface);
    }

    /* 1b: Same-thread reentrant Shutdown() called inside BeginGetEvent must NOT deadlock */
    {
        MockSource *src = NULL; MockSink *sink = NULL; IMFMediaSession *sess = NULL;
        setup_mock_session(mt, &src, &sink, &sess);
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_sess_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000) == S_OK, "PLY-5 1b Started");

        sink->ss.eg.reenter_sess = sess;
        sink->ss.eg.reenter_hr = E_FAIL;
        sink->ss.eg.reenter_on_call = (int)sink->ss.eg.begin_calls + 1;
        IMFMediaEventQueue_QueueEventParamVar(sink->ss.eg.q, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        DWORD t0 = GetTickCount();
        while (!InterlockedCompareExchange(&sink->ss.eg.reenter_done, 0, 0) && GetTickCount() - t0 < 2000)
            Sleep(5);
        CHECK(sink->ss.eg.reenter_done == 1 && sink->ss.eg.reenter_hr == S_OK,
              "PLY-5 1b same-thread reentrant Shutdown completed without deadlock (done=%ld hr=0x%08lx)",
              (long)sink->ss.eg.reenter_done, (unsigned long)sink->ss.eg.reenter_hr);
        IMFMediaSession_Release(sess);
        IMFMediaSource_Release(&src->iface);
        IMFMediaSink_Release(&sink->iface);
    }

    /* 1c: Two-thread concurrent rearm on the same EventListener + reentrant Shutdown on Thread A
     * after Thread B drops 2->1 must NOT deadlock (repro for rev-gfx-mf-p2p3 finding #1) */
    {
        MockSource *src = NULL; MockSink *sink = NULL; IMFMediaSession *sess = NULL;
        setup_mock_session(mt, &src, &sink, &sess);
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_sess_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000) == S_OK, "PLY-5 1c Started");
        CHECK(sink->ss.eg.saved_cb != NULL, "PLY-5 1c captured listener callback");
        if (sink->ss.eg.saved_cb) {
            IMFAsyncResult *res1 = NULL, *res2 = NULL;
            MFCreateAsyncResult(NULL, NULL, NULL, &res1);
            MFCreateAsyncResult(NULL, NULL, NULL, &res2);
            sink->ss.eg.ev_b_in_begin = CreateEventW(NULL, TRUE, FALSE, NULL);
            sink->ss.eg.ev_b_release = CreateEventW(NULL, TRUE, FALSE, NULL);
            sink->ss.eg.reenter_sess = sess;
            sink->ss.eg.reenter_hr = E_FAIL;
            sink->ss.eg.dual_mode = 1;
            DualInvokeArg argB = { sink->ss.eg.saved_cb, res1 };
            DualInvokeArg argA = { sink->ss.eg.saved_cb, res2 };
            HANDLE thB = CreateThread(NULL, 0, dual_invoke_thread, &argB, 0, NULL);
            CHECK(WaitForSingleObject(sink->ss.eg.ev_b_in_begin, 2000) == WAIT_OBJECT_0, "PLY-5 1c thread B in BeginGetEvent");
            HANDLE thA = CreateThread(NULL, 0, dual_invoke_thread, &argA, 0, NULL);
            CHECK(WaitForSingleObject(thA, 3000) == WAIT_OBJECT_0, "PLY-5 1c thread A finished without deadlock");
            CHECK(WaitForSingleObject(thB, 3000) == WAIT_OBJECT_0, "PLY-5 1c thread B finished");
            CHECK(sink->ss.eg.reenter_done == 1 && sink->ss.eg.reenter_hr == S_OK,
                  "PLY-5 1c dual-rearm reentrant Shutdown S_OK (done=%ld hr=0x%08lx)",
                  (long)sink->ss.eg.reenter_done, (unsigned long)sink->ss.eg.reenter_hr);
            CloseHandle(thA); CloseHandle(thB);
            CloseHandle(sink->ss.eg.ev_b_in_begin); CloseHandle(sink->ss.eg.ev_b_release);
            IMFAsyncResult_Release(res1); IMFAsyncResult_Release(res2);
        }
        IMFMediaSession_Release(sess);
        IMFMediaSource_Release(&src->iface);
        IMFMediaSink_Release(&sink->iface);
    }

    IMFMediaType_Release(mt);
}

/* ================================================================== 2. W18-18 */

static IMFMediaType *make_mt(const GUID *major, const GUID *sub, UINT32 w, UINT32 h)
{
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, major);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    if (w || h) IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    return t;
}

static void test_w18_18_mf_sinks_and_vih(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hplat = GetModuleHandleA("mfplat.dll");
    typedef HRESULT (WINAPI *av_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaType *, IMFMediaSink **);
    typedef HRESULT (WINAPI *mux_sink_t)(GUID, IMFAttributes *, IMFByteStream *, IMFMediaSink **);
    typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
    av_sink_t pMPEG4 = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreateMPEG4MediaSink");
    av_sink_t pFMPEG4 = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreateFMPEG4MediaSink");
    av_sink_t p3GP = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreate3GPMediaSink");
    mux_sink_t pMux = (mux_sink_t)(void *)GetProcAddress(hmf, "MFCreateMuxSink");
    onstream_t pOnStream = (onstream_t)(void *)GetProcAddress(hplat, "MFCreateMFByteStreamOnStream");
    CHECK(pMPEG4 && pFMPEG4 && p3GP && pMux && pOnStream, "W18-18 exports loaded");
    if (!pMPEG4 || !pFMPEG4 || !p3GP || !pMux || !pOnStream) return;

    IStream *hstm = NULL;
    IMFByteStream *mem_bs = NULL, *file_w = NULL, *file_rw = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &hstm);
    CHECK(pOnStream(hstm, &mem_bs) == S_OK && mem_bs, "mem_bs");
    CHECK(MFCreateTempFile(MF_ACCESSMODE_WRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &file_w) == S_OK && file_w, "file_w");
    CHECK(MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &file_rw) == S_OK && file_rw, "file_rw");

    IMFMediaType *h264_ok = make_mt(&MFMediaType_Video, &MFVideoFormat_H264, 64, 48);
    IMFMediaType *h264_bare = make_mt(&MFMediaType_Video, &MFVideoFormat_H264, 0, 0);
    IMFMediaType *rgb32 = make_mt(&MFMediaType_Video, &MFVideoFormat_RGB32, 64, 48);
    IMFMediaType *aac_bare = make_mt(&MFMediaType_Audio, &MFAudioFormat_AAC, 0, 0);
    IMFMediaSink *sent = (IMFMediaSink *)(uintptr_t)0xdeadbeef;

    /* 2a: MPEG4 / FMPEG4 / 3GP parity (RUN18 part J & AB, p19_sweep220) */
    av_sink_t fns[3] = { pMPEG4, pFMPEG4, p3GP };
    for (int i = 0; i < 3; i++) {
        IMFMediaSink *s = sent;
        /* Non-writable memory stream -> E_INVALIDARG (0x80070057), output untouched */
        CHECK(fns[i](mem_bs, h264_ok, aac_bare, &s) == E_INVALIDARG && s == sent, "W18-18 fn[%d] mem both", i);
        if (s && s != sent) { IMFMediaSink_Shutdown(s); IMFMediaSink_Release(s); }
        s = sent;
        CHECK(fns[i](mem_bs, NULL, NULL, &s) == E_INVALIDARG && s == sent, "W18-18 fn[%d] mem none", i);
        if (s && s != sent) { IMFMediaSink_Shutdown(s); IMFMediaSink_Release(s); }
        /* Bare H.264 (no FRAME_SIZE) -> MF_E_INVALIDMEDIATYPE (0xC00D36B4), output untouched */
        s = sent;
        CHECK(fns[i](file_rw, h264_bare, NULL, &s) == MF_E_INVALIDMEDIATYPE && s == sent, "W18-18 fn[%d] bare H264", i);
        if (s && s != sent) { IMFMediaSink_Shutdown(s); IMFMediaSink_Release(s); }
        s = sent;
        CHECK(fns[i](file_rw, h264_bare, aac_bare, &s) == MF_E_INVALIDMEDIATYPE && s == sent, "W18-18 fn[%d] bare H264+AAC", i);
        if (s && s != sent) { IMFMediaSink_Shutdown(s); IMFMediaSink_Release(s); }
        /* RGB32 -> MF_E_INVALIDMEDIATYPE (0xC00D36B4), output untouched */
        s = sent;
        CHECK(fns[i](file_rw, rgb32, NULL, &s) == MF_E_INVALIDMEDIATYPE && s == sent, "W18-18 fn[%d] RGB32", i);
        if (s && s != sent) { IMFMediaSink_Shutdown(s); IMFMediaSink_Release(s); }
        /* No types on writable file stream -> S_OK, 0 streams, MEDIASINK_RATELESS only, dynamic Add/Remove */
        s = NULL;
        CHECK(fns[i](file_w, NULL, NULL, &s) == S_OK && s != NULL, "W18-18 fn[%d] file_w no_types", i);
        if (s) {
            DWORD caps = 0, cnt = 99;
            IMFStreamSink *ss = (IMFStreamSink *)(uintptr_t)0xdeadbeef;
            CHECK(IMFMediaSink_GetCharacteristics(s, &caps) == S_OK && caps == MEDIASINK_RATELESS,
                  "W18-18 fn[%d] caps=0x%lx", i, (unsigned long)caps);
            CHECK(IMFMediaSink_GetStreamSinkCount(s, &cnt) == S_OK && cnt == 0, "W18-18 fn[%d] cnt=0", i);
            CHECK(IMFMediaSink_GetStreamSinkByIndex(s, 0, &ss) == MF_E_INVALIDINDEX && ss == (IMFStreamSink *)(uintptr_t)0xdeadbeef,
                  "W18-18 fn[%d] ByIndex untouched", i);
            CHECK(IMFMediaSink_GetStreamSinkById(s, 99, &ss) == MF_E_INVALIDSTREAMNUMBER && ss == (IMFStreamSink *)(uintptr_t)0xdeadbeef,
                  "W18-18 fn[%d] ById untouched", i);
            ss = NULL;
            CHECK(IMFMediaSink_AddStreamSink(s, 9, h264_ok, &ss) == S_OK && ss != NULL, "W18-18 fn[%d] AddStreamSink(9)", i);
            if (ss) IMFStreamSink_Release(ss);
            CHECK(IMFMediaSink_RemoveStreamSink(s, 0) == MF_E_INVALIDSTREAMNUMBER, "W18-18 fn[%d] Remove(0)", i);
            CHECK(IMFMediaSink_RemoveStreamSink(s, 9) == S_OK, "W18-18 fn[%d] Remove(9)", i);
            IMFMediaSink_Shutdown(s);
            IMFMediaSink_Release(s);
        }
        /* Bare AAC on writable file stream -> S_OK, 1 stream id 2 */
        s = NULL;
        CHECK(fns[i](file_rw, NULL, aac_bare, &s) == S_OK && s != NULL, "W18-18 fn[%d] bare AAC", i);
        if (s) {
            DWORD cnt = 0, sid = 0;
            IMFStreamSink *ss = NULL;
            CHECK(IMFMediaSink_GetStreamSinkCount(s, &cnt) == S_OK && cnt == 1, "W18-18 fn[%d] bare AAC cnt=1", i);
            CHECK(IMFMediaSink_GetStreamSinkByIndex(s, 0, &ss) == S_OK && ss, "W18-18 fn[%d] bare AAC ss", i);
            if (ss) {
                CHECK(IMFStreamSink_GetIdentifier(ss, &sid) == S_OK && sid == 2, "W18-18 fn[%d] bare AAC id=%lu", i, (unsigned long)sid);
                IMFStreamSink_Release(ss);
            }
            IMFMediaSink_Shutdown(s);
            IMFMediaSink_Release(s);
        }
    }

    /* 2b: MFCreateMuxSink without types -> 80070057 on mem stream, C00D36B4 on file/NULL stream for ALL 9 containers */
    static const GUID containers[9] = {
        { 0xdc6cd05d, 0xb9d0, 0x40ef, { 0xbd, 0x35, 0xfa, 0x62, 0x2c, 0x1a, 0xb2, 0x8a } }, /* MPEG4 */
        { 0x9ba876f1, 0x419f, 0x4b77, { 0xa1, 0xe0, 0x35, 0x95, 0x9d, 0x9d, 0x40, 0x04 } }, /* FMPEG4 */
        { 0x34c50167, 0x4472, 0x4f34, { 0x9e, 0xa0, 0xc4, 0x9f, 0xba, 0xcf, 0x03, 0x7d } }, /* 3GP */
        { 0x6d8d91c3, 0x8c91, 0x4ed1, { 0x87, 0x42, 0x8c, 0x34, 0x7d, 0x5b, 0x44, 0xd0 } }, /* AC3 */
        { 0x132fd27d, 0x0f02, 0x43de, { 0xa3, 0x01, 0x38, 0xfb, 0xbb, 0xb3, 0x83, 0x4e } }, /* ADTS */
        { 0xe438b912, 0x83f1, 0x4de6, { 0x9e, 0x3a, 0x9f, 0xfb, 0xc6, 0xdd, 0x24, 0xd1 } }, /* MP3 */
        { 0x64c3453c, 0x0f26, 0x4741, { 0xbe, 0x63, 0x87, 0xbd, 0xf8, 0xbb, 0x93, 0x5b } }, /* WAVE */
        { 0x430f6f6e, 0xb6bf, 0x4fc1, { 0xa0, 0xbd, 0x9e, 0xe4, 0x6e, 0xee, 0x2a, 0xfb } }, /* ASF */
        { 0x7edfe8af, 0x402f, 0x4d76, { 0xa3, 0x3c, 0x61, 0x9f, 0xd1, 0x57, 0xd0, 0xf1 } }, /* AVI */
    };
    for (int i = 0; i < 9; i++) {
        IMFMediaSink *s = sent;
        CHECK(pMux(containers[i], NULL, mem_bs, &s) == E_INVALIDARG && s == sent, "W18-18 mux[%d] mem", i);
        s = sent;
        CHECK(pMux(containers[i], NULL, file_rw, &s) == MF_E_INVALIDMEDIATYPE && s == sent, "W18-18 mux[%d] file_rw", i);
        s = sent;
        CHECK(pMux(containers[i], NULL, NULL, &s) == MF_E_INVALIDMEDIATYPE && s == sent, "W18-18 mux[%d] NULL", i);
    }

    /* 2c: MFInitMediaTypeFromVideoInfoHeader & VideoInfoHeader2 (RUN18 part K, p19_sweep220) */
    {
        IMFMediaType *t = NULL;
        MFCreateMediaType(&t);
        VIDEOINFOHEADER vih;
        UINT32 cnt = 0, u32 = 0;
        UINT64 u64 = 0;

        /* 0x0, 16x0, 0x16 with GUID_NULL -> 2 attrs only (no frame size/PAR/interlace/stride/sample size) */
        static const LONG dims[3][2] = { {0, 0}, {16, 0}, {0, 16} };
        for (int k = 0; k < 3; k++) {
            memset(&vih, 0, sizeof vih);
            vih.bmiHeader.biSize = sizeof vih.bmiHeader;
            vih.bmiHeader.biWidth = dims[k][0];
            vih.bmiHeader.biHeight = dims[k][1];
            CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih, &kGUID_NULL) == S_OK, "vih null %d", k);
            CHECK(IMFMediaType_GetCount(t, &cnt) == S_OK && cnt == 2, "vih null %d cnt=%u", k, cnt);
            CHECK(IMFMediaType_GetUINT64(t, &MF_MT_FRAME_SIZE, &u64) == MF_E_ATTRIBUTENOTFOUND, "vih null %d no fs", k);
            CHECK(IMFMediaType_GetUINT32(t, &MF_MT_INTERLACE_MODE, &u32) == MF_E_ATTRIBUTENOTFOUND, "vih null %d no il", k);
            CHECK(IMFMediaType_GetUINT64(t, &MF_MT_PIXEL_ASPECT_RATIO, &u64) == MF_E_ATTRIBUTENOTFOUND, "vih null %d no par", k);

            CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih, &MFVideoFormat_RGB32) == S_OK, "vih rgb0 %d", k);
            CHECK(IMFMediaType_GetCount(t, &cnt) == S_OK && cnt == 4, "vih rgb0 %d cnt=%u", k, cnt);
            CHECK(IMFMediaType_GetUINT32(t, &MF_MT_FIXED_SIZE_SAMPLES, &u32) == S_OK && u32 == 1, "vih rgb0 fixed");
            CHECK(IMFMediaType_GetUINT32(t, &MF_MT_ALL_SAMPLES_INDEPENDENT, &u32) == S_OK && u32 == 1, "vih rgb0 indep");
            CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &u32) == MF_E_ATTRIBUTENOTFOUND, "vih rgb0 no stride");
            CHECK(IMFMediaType_GetUINT32(t, &MF_MT_INTERLACE_MODE, &u32) == MF_E_ATTRIBUTENOTFOUND, "vih rgb0 no il");
        }

        /* NV12 16x16 and 16x-16 -> DEFAULT_STRIDE = +16 for BOTH signs, SAMPLE_SIZE = 384 */
        memset(&vih, 0, sizeof vih);
        vih.bmiHeader.biSize = sizeof vih.bmiHeader;
        vih.bmiHeader.biWidth = 16; vih.bmiHeader.biHeight = -16;
        CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih, &MFVideoFormat_NV12) == S_OK, "vih nv12 topdown");
        CHECK(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &u32) == S_OK && (INT32)u32 == 16, "vih nv12 stride=%d", (INT32)u32);
        CHECK(IMFMediaType_GetUINT32(t, &MF_MT_SAMPLE_SIZE, &u32) == S_OK && u32 == 384, "vih nv12 sample=%u", u32);

        /* Negative width -16x16 with RGB32 -> 0x80070216, PAR/INTERLACE/SAMPLE_SIZE omitted */
        memset(&vih, 0, sizeof vih);
        vih.bmiHeader.biSize = sizeof vih.bmiHeader;
        vih.bmiHeader.biWidth = -16; vih.bmiHeader.biHeight = 16;
        CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih, &MFVideoFormat_RGB32) == (HRESULT)0x80070216u, "vih -16x16 hr");
        CHECK(IMFMediaType_GetUINT64(t, &MF_MT_FRAME_SIZE, &u64) == S_OK && (u64 >> 32) == 4294967280u && (u64 & 0xFFFFFFFFu) == 16u, "vih -16x16 fs");
        CHECK(IMFMediaType_GetUINT32(t, &MF_MT_INTERLACE_MODE, &u32) == MF_E_ATTRIBUTENOTFOUND, "vih -16x16 no il");
        CHECK(IMFMediaType_GetUINT64(t, &MF_MT_PIXEL_ASPECT_RATIO, &u64) == MF_E_ATTRIBUTENOTFOUND, "vih -16x16 no par");
        CHECK(IMFMediaType_GetUINT32(t, &MF_MT_SAMPLE_SIZE, &u32) == MF_E_ATTRIBUTENOTFOUND, "vih -16x16 no sample");

        /* NULL subtype with biBitCount=0 clears old attrs and leaves MAJOR_TYPE only (cnt == 1), returns E_INVALIDARG */
        memset(&vih, 0, sizeof vih);
        vih.bmiHeader.biSize = sizeof vih.bmiHeader;
        vih.bmiHeader.biWidth = 16; vih.bmiHeader.biHeight = 16; vih.bmiHeader.biBitCount = 0;
        CHECK(MFInitMediaTypeFromVideoInfoHeader(t, &vih, sizeof vih, NULL) == E_INVALIDARG, "vih null sub hr");
        CHECK(IMFMediaType_GetCount(t, &cnt) == S_OK && cnt == 1, "vih null sub cnt=%u", cnt);

        /* VIDEOINFOHEADER2 with dwPictAspectRatio 0/0 omits MF_MT_PIXEL_ASPECT_RATIO */
        VIDEOINFOHEADER2 vih2;
        memset(&vih2, 0, sizeof vih2);
        vih2.bmiHeader.biSize = sizeof vih2.bmiHeader;
        vih2.bmiHeader.biWidth = 16; vih2.bmiHeader.biHeight = 16; vih2.bmiHeader.biBitCount = 32;
        CHECK(MFInitMediaTypeFromVideoInfoHeader2(t, &vih2, sizeof vih2, &MFVideoFormat_RGB32) == S_OK, "vih2 16x16");
        CHECK(IMFMediaType_GetUINT64(t, &MF_MT_PIXEL_ASPECT_RATIO, &u64) == MF_E_ATTRIBUTENOTFOUND, "vih2 0/0 no par");
        CHECK(IMFMediaType_GetCount(t, &cnt) == S_OK && cnt == 8, "vih2 16x16 cnt=%u", cnt);

        IMFMediaType_Release(t);
    }

    IMFMediaType_Release(h264_ok); IMFMediaType_Release(h264_bare);
    IMFMediaType_Release(rgb32); IMFMediaType_Release(aac_bare);
    IMFByteStream_Release(mem_bs); IMFByteStream_Release(file_w); IMFByteStream_Release(file_rw);
    IStream_Release(hstm);
}

/* ================================================================== 3. HPP-12 */

static void test_hpp12_gl_rbo_sbo(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"GfxMfP2P3Gl";
    RegisterClassW(&wc);
    HWND h = CreateWindowW(wc.lpszClassName, L"gl", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HDC dc = GetDC(h);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
                                  PFD_TYPE_RGBA, 32, 0,0,0,0,0,0, 8,0,0,0,0,0,0, 24,8,0, PFD_MAIN_PLANE, 0,0,0,0 };
    int pf = ChoosePixelFormat(dc, &pfd);
    if (pf && SetPixelFormat(dc, pf, &pfd)) {
        HGLRC rc = wglCreateContext(dc);
        if (rc && wglMakeCurrent(dc, rc)) {
            typedef void (WINAPI *pfn_gen_t)(GLsizei, GLuint *);
            typedef void (WINAPI *pfn_del_t)(GLsizei, const GLuint *);
            pfn_gen_t pGenRBO = (pfn_gen_t)(void *)wglGetProcAddress("glGenRenderbuffers");
            pfn_del_t pDelRBO = (pfn_del_t)(void *)wglGetProcAddress("glDeleteRenderbuffers");
            if (pGenRBO && pDelRBO) {
                static const GLsizei ns[4] = { 1, 16, 17, 32 };
                for (int k = 0; k < 4; k++) {
                    GLuint ids[32] = {0};
                    pGenRBO(ns[k], ids);
                    for (GLsizei i = 0; i < ns[k]; i++) CHECK(ids[i] != 0, "HPP-12 RBO id[%d]=0 (n=%d)", i, ns[k]);
                    pDelRBO(ns[k], ids);
                }
                CHECK(glGetError() == GL_NO_ERROR, "HPP-12 GL RBO no error");
            }
            pfn_gen_t pGenSem = (pfn_gen_t)(void *)wglGetProcAddress("glGenSemaphoresEXT");
            pfn_del_t pDelSem = (pfn_del_t)(void *)wglGetProcAddress("glDeleteSemaphoresEXT");
            if (pGenSem && pDelSem) {
                static const GLsizei ns[3] = { 1, 16, 20 };
                for (int k = 0; k < 3; k++) {
                    GLuint ids[20] = {0};
                    pGenSem(ns[k], ids);
                    for (GLsizei i = 0; i < ns[k]; i++) CHECK(ids[i] != 0, "HPP-12 Sem id[%d]=0 (n=%d)", i, ns[k]);
                    pDelSem(ns[k], ids);
                }
            }
            wglMakeCurrent(NULL, NULL);
            wglDeleteContext(rc);
        }
    }
    ReleaseDC(h, dc);
    DestroyWindow(h);
}

/* ================================================================== 4. D9-1 / PIC-6 */

static HWND make_win(const wchar_t *cls, DWORD style, int glass_mode)
{
    HWND h = CreateWindowW(cls, L"d9glass", style, 40, 40, 200, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    ShowWindow(h, SW_SHOW);
    MSG m;
    for (int i = 0; i < 10; i++) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(5);
    }
    if (glass_mode == 1) {
        MARGINS mg = { -1, -1, -1, -1 };
        CHECK(DwmExtendFrameIntoClientArea(h, &mg) == S_OK, "ExtendFrame(-1)");
    } else if (glass_mode == 2) {
        DWM_BLURBEHIND bb = { DWM_BB_ENABLE, TRUE, NULL, FALSE };
        CHECK(DwmEnableBlurBehindWindow(h, &bb) == S_OK, "EnableBlurBehind");
    }
    return h;
}

static void run_d3d9_case(const char *tag, int glass_mode, D3DFORMAT fmt, D3DSWAPEFFECT se, BOOL use_ex)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"GfxMfP2P3D9";
    RegisterClassW(&wc);

    HMODULE hd9 = LoadLibraryA("d3d9.dll");
    CHECK(hd9 != NULL, "%s LoadLibrary d3d9.dll", tag);
    if (!hd9) return;
    HWND h = make_win(wc.lpszClassName, WS_POPUP, glass_mode);

    IDirect3D9 *d3d = NULL;
    IDirect3D9Ex *d3dex = NULL;
    IDirect3DDevice9 *dev = NULL;
    IDirect3DDevice9Ex *devex = NULL;
    D3DPRESENT_PARAMETERS pp;
    memset(&pp, 0, sizeof pp);
    pp.BackBufferWidth = 200; pp.BackBufferHeight = 120;
    pp.BackBufferFormat = fmt;
    pp.BackBufferCount = (se == D3DSWAPEFFECT_FLIPEX) ? 2 : 1;
    pp.SwapEffect = se;
    pp.hDeviceWindow = h;
    pp.Windowed = TRUE;
    pp.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;

    HRESULT hr = E_FAIL;
    if (use_ex) {
        typedef HRESULT (WINAPI *pfn_ex_t)(UINT, IDirect3D9Ex **);
        pfn_ex_t fn = (pfn_ex_t)(void *)GetProcAddress(hd9, "Direct3DCreate9Ex");
        if (fn && SUCCEEDED(fn(D3D_SDK_VERSION, &d3dex)) && d3dex)
            hr = IDirect3D9Ex_CreateDeviceEx(d3dex, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, h,
                                             D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_NOWINDOWCHANGES,
                                             &pp, NULL, &devex);
    } else {
        typedef IDirect3D9 *(WINAPI *pfn_t)(UINT);
        pfn_t fn = (pfn_t)(void *)GetProcAddress(hd9, "Direct3DCreate9");
        d3d = fn ? fn(D3D_SDK_VERSION) : NULL;
        if (d3d)
            hr = IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, h,
                                         D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_NOWINDOWCHANGES,
                                         &pp, &dev);
    }
    CHECK(SUCCEEDED(hr) && (dev || devex), "%s CreateDevice hr=0x%08lx", tag, (unsigned long)hr);
    IDirect3DDevice9 *d = dev ? dev : (IDirect3DDevice9 *)devex;
    if (d) {
        IDirect3DDevice9_Clear(d, 0, NULL, D3DCLEAR_TARGET, 0x80800000u, 1.0f, 0);
        hr = IDirect3DDevice9_Present(d, NULL, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr), "%s Present hr=0x%08lx", tag, (unsigned long)hr);
        Sleep(20);
        IDirect3DDevice9_Release(d);
    }
    if (d3d) IDirect3D9_Release(d3d);
    if (d3dex) IDirect3D9Ex_Release(d3dex);
    DestroyWindow(h);
}

/* Finding #2a: D3D9 ResetEx with pp.hDeviceWindow == NULL falls back to focus window via GetCreationParameters */
static void run_d3d9_reset_null_hwnd(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"GfxMfP2P3D9Rst";
    RegisterClassW(&wc);

    HMODULE hd9 = LoadLibraryA("d3d9.dll");
    CHECK(hd9 != NULL, "d9_reset LoadLibrary d3d9.dll");
    if (!hd9) return;
    HWND h = make_win(wc.lpszClassName, WS_POPUP, 1);

    typedef HRESULT (WINAPI *pfn_ex_t)(UINT, IDirect3D9Ex **);
    pfn_ex_t fn = (pfn_ex_t)(void *)GetProcAddress(hd9, "Direct3DCreate9Ex");
    IDirect3D9Ex *d3dex = NULL;
    IDirect3DDevice9Ex *devex = NULL;
    D3DPRESENT_PARAMETERS pp;
    memset(&pp, 0, sizeof pp);
    pp.BackBufferWidth = 200; pp.BackBufferHeight = 120;
    pp.BackBufferFormat = D3DFMT_A8R8G8B8;
    pp.BackBufferCount = 1;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.hDeviceWindow = h;
    pp.Windowed = TRUE;
    pp.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;

    HRESULT hr = (fn && SUCCEEDED(fn(D3D_SDK_VERSION, &d3dex)) && d3dex)
        ? IDirect3D9Ex_CreateDeviceEx(d3dex, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, h,
                                      D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_NOWINDOWCHANGES, &pp, NULL, &devex)
        : E_FAIL;
    CHECK(SUCCEEDED(hr) && devex, "d9_reset CreateDeviceEx hr=0x%08lx", (unsigned long)hr);
    if (devex) {
        IDirect3DDevice9Ex_Clear(devex, 0, NULL, D3DCLEAR_TARGET, 0x80800000u, 1.0f, 0);
        CHECK(SUCCEEDED(IDirect3DDevice9Ex_Present(devex, NULL, NULL, NULL, NULL)), "d9_reset Present 1 (DISCARD/alpha)");
        Sleep(20);
        /* ResetEx with hDeviceWindow == NULL switching to FLIPEX must update blt state to opaque */
        pp.hDeviceWindow = NULL;
        pp.BackBufferCount = 2;
        pp.SwapEffect = D3DSWAPEFFECT_FLIPEX;
        hr = IDirect3DDevice9Ex_ResetEx(devex, &pp, NULL);
        CHECK(SUCCEEDED(hr), "d9_reset ResetEx(hDeviceWindow=NULL, FLIPEX) hr=0x%08lx", (unsigned long)hr);
        for (int i = 0; i < 3; i++) {
            IDirect3DDevice9Ex_Clear(devex, 0, NULL, D3DCLEAR_TARGET, 0x80800000u, 1.0f, 0);
            CHECK(SUCCEEDED(IDirect3DDevice9Ex_Present(devex, NULL, NULL, NULL, NULL)), "d9_reset Present %d (FLIPEX/opaque)", i + 2);
            Sleep(10);
        }
        IDirect3DDevice9Ex_Release(devex);
    }
    if (d3dex) IDirect3D9Ex_Release(d3dex);
    DestroyWindow(h);
}

/* Finding #2b: dynamic glass toggle ON -> OFF -> ON (clears glass_dirty) -> OFF (triggers VK_SUBOPTIMAL_KHR -> opaque) */
static void run_d3d9_glass_toggle(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"GfxMfP2P3D9Tog";
    RegisterClassW(&wc);

    HMODULE hd9 = LoadLibraryA("d3d9.dll");
    CHECK(hd9 != NULL, "d9_toggle LoadLibrary d3d9.dll");
    if (!hd9) return;
    HWND h = make_win(wc.lpszClassName, WS_POPUP, 1);

    typedef IDirect3D9 *(WINAPI *pfn_t)(UINT);
    pfn_t fn = (pfn_t)(void *)GetProcAddress(hd9, "Direct3DCreate9");
    IDirect3D9 *d3d = fn ? fn(D3D_SDK_VERSION) : NULL;
    IDirect3DDevice9 *dev = NULL;
    D3DPRESENT_PARAMETERS pp;
    memset(&pp, 0, sizeof pp);
    pp.BackBufferWidth = 200; pp.BackBufferHeight = 120;
    pp.BackBufferFormat = D3DFMT_A8R8G8B8;
    pp.BackBufferCount = 1;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.hDeviceWindow = h;
    pp.Windowed = TRUE;
    pp.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;

    HRESULT hr = d3d ? IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, h,
                                               D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_NOWINDOWCHANGES, &pp, &dev) : E_FAIL;
    CHECK(SUCCEEDED(hr) && dev, "d9_toggle CreateDevice hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        MARGINS off = { 0, 0, 0, 0 }, on = { -1, -1, -1, -1 };
        IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET, 0x80800000u, 1.0f, 0);
        CHECK(SUCCEEDED(IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL)), "d9_toggle Present 1 (alpha)");
        Sleep(15);
        /* OFF then immediately back ON before presenting: clears glass_dirty without recreating opaque */
        CHECK(DwmExtendFrameIntoClientArea(h, &off) == S_OK, "d9_toggle glass OFF");
        CHECK(DwmExtendFrameIntoClientArea(h, &on) == S_OK, "d9_toggle glass ON again");
        IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET, 0x80800000u, 1.0f, 0);
        CHECK(SUCCEEDED(IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL)), "d9_toggle Present 2 (still alpha)");
        Sleep(15);
        /* Now toggle glass OFF and present -> suboptimal triggers recreate to opaque */
        CHECK(DwmExtendFrameIntoClientArea(h, &off) == S_OK, "d9_toggle glass OFF final");
        for (int i = 0; i < 3; i++) {
            IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET, 0x80800000u, 1.0f, 0);
            CHECK(SUCCEEDED(IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL)), "d9_toggle Present off %d", i);
            Sleep(10);
        }
        IDirect3DDevice9_Release(dev);
    }
    if (d3d) IDirect3D9_Release(d3d);
    DestroyWindow(h);
}

static void run_d3d11_case(const char *tag, int glass_mode, DXGI_SWAP_EFFECT se)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"GfxMfP2P3D11";
    RegisterClassW(&wc);

    HMODULE hd11 = LoadLibraryA("d3d11.dll");
    HMODULE hdxgi = LoadLibraryA("dxgi.dll");
    CHECK(hd11 && hdxgi, "%s LoadLibrary d3d11/dxgi", tag);
    if (!hd11 || !hdxgi) return;
    HWND h = make_win(wc.lpszClassName, WS_POPUP, glass_mode);

    typedef HRESULT (WINAPI *pfn_cdev_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                         const D3D_FEATURE_LEVEL *, UINT, UINT,
                                         ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    typedef HRESULT (WINAPI *pfn_fac_t)(REFIID, void **);
    pfn_cdev_t cdev = (pfn_cdev_t)(void *)GetProcAddress(hd11, "D3D11CreateDevice");
    pfn_fac_t cfac = (pfn_fac_t)(void *)GetProcAddress(hdxgi, "CreateDXGIFactory1");

    ID3D11Device *dev = NULL; ID3D11DeviceContext *ctx = NULL;
    IDXGIFactory2 *fac = NULL; IDXGISwapChain1 *sc = NULL;
    HRESULT hr = cdev ? cdev(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx) : E_FAIL;
    CHECK(SUCCEEDED(hr) && dev, "%s D3D11CreateDevice hr=0x%08lx", tag, (unsigned long)hr);
    if (SUCCEEDED(hr) && dev && cfac && SUCCEEDED(cfac(&IID_IDXGIFactory2, (void **)&fac)) && fac) {
        DXGI_SWAP_CHAIN_DESC1 sd;
        memset(&sd, 0, sizeof sd);
        sd.Width = 200; sd.Height = 120;
        sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        sd.SampleDesc.Count = 1;
        sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        sd.BufferCount = (se == DXGI_SWAP_EFFECT_FLIP_DISCARD) ? 2 : 1;
        sd.SwapEffect = se;
        sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
        hr = IDXGIFactory2_CreateSwapChainForHwnd(fac, (IUnknown *)dev, h, &sd, NULL, NULL, &sc);
        CHECK(SUCCEEDED(hr) && sc, "%s CreateSwapChainForHwnd hr=0x%08lx", tag, (unsigned long)hr);
        if (sc) {
            ID3D11Texture2D *bb = NULL;
            ID3D11RenderTargetView *rtv = NULL;
            if (SUCCEEDED(IDXGISwapChain1_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&bb)) && bb) {
                if (SUCCEEDED(ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)bb, NULL, &rtv)) && rtv) {
                    const float col[4] = { 0.5f, 0.0f, 0.0f, 0.5f };
                    ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, col);
                    ID3D11RenderTargetView_Release(rtv);
                }
                ID3D11Texture2D_Release(bb);
            }
            CHECK(SUCCEEDED(IDXGISwapChain1_Present(sc, 0, 0)), "%s Present", tag);
            Sleep(20);
            IDXGISwapChain1_Release(sc);
        }
        IDXGIFactory2_Release(fac);
    }
    if (ctx) ID3D11DeviceContext_Release(ctx);
    if (dev) ID3D11Device_Release(dev);
    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "headless";
    if (!strcmp(mode, "headless")) {
        CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
        CHECK(MFStartup(MF_VERSION, 0) == S_OK, "MFStartup");
        test_ply5_rearm_shutdown_race();
        test_w18_18_mf_sinks_and_vih();
        test_hpp12_gl_rbo_sbo();
        MFShutdown();
        CoUninitialize();
    } else if (!strcmp(mode, "d9_glass_discard")) {
        run_d3d9_case(mode, 1, D3DFMT_A8R8G8B8, D3DSWAPEFFECT_DISCARD, FALSE);
    } else if (!strcmp(mode, "d9_glass_x8r8")) {
        run_d3d9_case(mode, 1, D3DFMT_X8R8G8B8, D3DSWAPEFFECT_COPY, FALSE);
    } else if (!strcmp(mode, "d9_glass_blur")) {
        run_d3d9_case(mode, 2, D3DFMT_A8R8G8B8, D3DSWAPEFFECT_DISCARD, FALSE);
    } else if (!strcmp(mode, "d9_glass_flipex")) {
        run_d3d9_case(mode, 1, D3DFMT_A8R8G8B8, D3DSWAPEFFECT_FLIPEX, TRUE);
    } else if (!strcmp(mode, "d9_opaque_a8r8")) {
        run_d3d9_case(mode, 0, D3DFMT_A8R8G8B8, D3DSWAPEFFECT_DISCARD, FALSE);
    } else if (!strcmp(mode, "d9_reset_null_hwnd")) {
        run_d3d9_reset_null_hwnd();
    } else if (!strcmp(mode, "d9_glass_toggle")) {
        run_d3d9_glass_toggle();
    } else if (!strcmp(mode, "d11_glass_discard")) {
        run_d3d11_case(mode, 1, DXGI_SWAP_EFFECT_DISCARD);
    } else if (!strcmp(mode, "d11_glass_flip")) {
        run_d3d11_case(mode, 1, DXGI_SWAP_EFFECT_FLIP_DISCARD);
    } else if (!strcmp(mode, "d11_opaque_bgra")) {
        run_d3d11_case(mode, 0, DXGI_SWAP_EFFECT_DISCARD);
    } else {
        printf("FAIL: unknown mode %s\n", mode);
        return 1;
    }

    if (g_fails) {
        printf("TEST_GFX_MF_P2P3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_GFX_MF_P2P3_1440 OK\n");
    return 0;
}
