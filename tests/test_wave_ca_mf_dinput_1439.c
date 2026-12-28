/*
 * Wave CA (1439) regression test: Win11 10.0.26100 MF conformance tail burn-down.
 * Covers every real bug fixed in src/mfplat.cpp, src/mfsinks.cpp, and src/mfsession.cpp:
 *  1. IMFMediaEventQueue::EndGetEvent returns E_FAIL (not E_INVALIDARG) for non-completed
 *     IMFAsyncResult with NULL object.
 *  2. SampleGrabber IMFStreamSink / IMFMediaTypeHandler independent COM refcount:
 *     - StreamSink keeps Sink alive if Sink is released before Shutdown(),
 *     - Shutdown() detaches StreamSink's parent ref so IMFMediaSink_Release(sink) returns 0
 *       even while StreamSink is still held, and post-shutdown StreamSink/TypeHandler calls
 *       return MF_E_STREAMSINK_REMOVED / GetMediaTypeCount==0 / MF_E_NO_MORE_TYPES safely,
 *     - StreamSink and TypeHandler preserve canonical IID_IUnknown identity.
 *  3. TopoLoader sink_types skips GetMediaTypeCount/GetMediaTypeByIndex when GetCurrentMediaType
 *     returns MF_E_TRANSFORM_TYPE_NOT_SET (converter path).
 *  4. MediaSession startup/rate/shutdown parity:
 *     - Failed source->Start() (E_NOTIMPL) does NOT touch sink clock/count,
 *     - Pre-start SetRate(FALSE, 0.0f) defers until Start(), emits exact sequence
 *       (source BeginGetEvent x2 -> sink OnClockSetRate -> source Start), waits for
 *       MEStreamSinkStarted and delivers pre-start MEStreamSinkRequestSample before MESessionStarted,
 *     - SetRate(FALSE, 0.0f) while STARTED is a no-op; while PAUSED applies normally,
 *     - Shutdown() stops listeners before clock_->Stop() (no post-shutdown BeginGetEvent) and
 *       clears session_ext topology ref so IMFTopology_Release returns 0 while IMFRateControl is held.
 *  5. MediaSession seek state transitions, MFT ProcessOutput dedup, mark-in trimming, and
 *     MEEndOfStream-vs-seek race immunity:
 *     - Sync MFT pull() emits exact 5-step sequence (no redundant ProcessOutput),
 *     - Seeking stops source (MESourceStopped + MEStreamStopped) -> flushes MFT -> starts source
 *       -> flushes sink -> starts clock,
 *     - MF_TOPONODE_MARKIN_HERE drops pre-seek frames and trims straddling frame to seek_pos,
 *     - MEEndOfStream without MEEndOfPresentation places marker without ending session or wiping
 *       pending sink_requests, so immediate seek delivers all 4 pending samples (repeated 10x),
 *     - MF_E_MEDIA_SOURCE_WRONGSTATE from RequestSample does not mark branch failed/stop session.
 *  6. MediaSession source shutdown during Start / seek-restart / Close + topology reuse:
 *     - Shutdown before initial Start() -> MESessionStarted(MF_E_INVALIDREQUEST),
 *     - Shutdown during seek-restart -> MESessionStarted(S_OK),
 *     - Shutdown before Close() -> MESessionClosed(MF_E_SHUTDOWN),
 *     - Reusing a resolved topology across Stop + SetTopology(IMMEDIATE) re-attaches presentation
 *       clock, re-subscribes stream on MEUpdatedStream, and preserves pre-Start sink requests.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mftransform.h>
#include <propsys.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static const GUID kGUID_NULL = { 0 };
static const GUID kMF_TOPONODE_MARKIN_HERE = { 0x494bbd00, 0xb031, 0x4e38, { 0x97, 0xc4, 0xd5, 0x42, 0x2d, 0xd6, 0x18, 0xdc } };
static const GUID kMF_TOPONODE_MEDIASTART = { 0x835c58ea, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };

static HRESULT wait_ev(IMFMediaEventGenerator *gen, MediaEventType want, DWORD timeout_ms, HRESULT *out_status)
{
    DWORD deadline = GetTickCount() + timeout_ms;
    while ((LONG)(deadline - GetTickCount()) > 0) {
        IMFMediaEvent *ev = NULL;
        HRESULT hr = IMFMediaEventGenerator_GetEvent(gen, MF_EVENT_FLAG_NO_WAIT, &ev);
        if (hr == MF_E_NO_EVENTS_AVAILABLE) {
            Sleep(2);
            continue;
        }
        if (FAILED(hr)) return hr;
        MediaEventType t = 0;
        HRESULT st = S_OK;
        IMFMediaEvent_GetType(ev, &t);
        IMFMediaEvent_GetStatus(ev, &st);
        IMFMediaEvent_Release(ev);
        if (t == want) {
            if (out_status) *out_status = st;
            return S_OK;
        }
    }
    return WAIT_TIMEOUT;
}

/* ---- shared event log for ordering assertions ---- */
enum EvCode {
    EV_SRC_BEGIN_EV = 1,
    EV_SRC_SETRATE,
    EV_SRC_START,
    EV_SRC_STOP,
    EV_SRC_REQ_SAMPLE,
    EV_MFT_FLUSH,
    EV_MFT_PROC_OUT,
    EV_MFT_PROC_IN,
    EV_SINK_ON_CLOCK_START,
    EV_SINK_ON_CLOCK_SETRATE,
    EV_SINK_FLUSH,
    EV_SINK_PROC_SAMPLE,
    EV_SINK_BEGIN_EV,
    EV_SINK_PLACE_MARKER,
};

static CRITICAL_SECTION g_log_cs;
static int g_log[128];
static int g_log_n = 0;

static void log_reset(void)
{
    EnterCriticalSection(&g_log_cs);
    g_log_n = 0;
    LeaveCriticalSection(&g_log_cs);
}
static void log_push(int code)
{
    EnterCriticalSection(&g_log_cs);
    if (g_log_n < (int)(sizeof(g_log) / sizeof(g_log[0])))
        g_log[g_log_n++] = code;
    LeaveCriticalSection(&g_log_cs);
}

/* ---- dummy IMFAsyncCallback for EndGetEvent test ---- */
typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
} DummyCb;
static HRESULT WINAPI dcb_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAsyncCallback)) {
        *out = i; IMFAsyncCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcb_add(IMFAsyncCallback *i) { return (ULONG)InterlockedIncrement(&((DummyCb *)i)->ref); }
static ULONG WINAPI dcb_rel(IMFAsyncCallback *i) { return (ULONG)InterlockedDecrement(&((DummyCb *)i)->ref); }
static HRESULT WINAPI dcb_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; *f = 0; *q = 0; return S_OK; }
static HRESULT WINAPI dcb_invoke(IMFAsyncCallback *i, IMFAsyncResult *r) { (void)i; (void)r; return S_OK; }
static IMFAsyncCallbackVtbl g_dcb_vtbl = { dcb_qi, dcb_add, dcb_rel, dcb_params, dcb_invoke };

/* ---- minimal Grabber callback ---- */
typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    LONG shutdowns;
} MiniGrabCb;
static HRESULT WINAPI mg_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFClockStateSink) || IsEqualIID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; IMFSampleGrabberSinkCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mg_add(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedIncrement(&((MiniGrabCb *)i)->ref); }
static ULONG WINAPI mg_rel(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedDecrement(&((MiniGrabCb *)i)->ref); }
static HRESULT WINAPI mg_cs(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI mg_cst(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI mg_cp(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI mg_cr(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI mg_crt(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI mg_setclk(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI mg_ps(IMFSampleGrabberSinkCallback *i, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD l)
{ (void)i; (void)m; (void)f; (void)t; (void)d; (void)b; (void)l; return S_OK; }
static HRESULT WINAPI mg_sh(IMFSampleGrabberSinkCallback *i) { InterlockedIncrement(&((MiniGrabCb *)i)->shutdowns); return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_mg_vtbl = { mg_qi, mg_add, mg_rel, mg_cs, mg_cst, mg_cp, mg_cr, mg_crt, mg_setclk, mg_ps, mg_sh };

/* ---- 1. EventQueue::EndGetEvent returns E_FAIL ---- */
static void test_end_get_event_efail(void)
{
    IMFMediaEventQueue *q = NULL;
    IMFAsyncResult *res = NULL;
    IMFMediaEvent *ev = NULL;
    DummyCb cb = { { &g_dcb_vtbl }, 1 };

    CHECK(MFCreateEventQueue(&q) == S_OK && q != NULL, "MFCreateEventQueue");
    CHECK(MFCreateAsyncResult(NULL, &cb.iface, NULL, &res) == S_OK && res != NULL, "MFCreateAsyncResult");
    if (q && res) {
        HRESULT hr = IMFMediaEventQueue_EndGetEvent(q, res, &ev);
        CHECK(hr == E_FAIL && ev == NULL, "EventQueue::EndGetEvent null-obj result hr=0x%08lx (want E_FAIL)", (unsigned long)hr);
    }

    IMFMediaSession *sess = NULL;
    CHECK(MFCreateMediaSession(NULL, &sess) == S_OK && sess != NULL, "MFCreateMediaSession");
    if (sess && res) {
        HRESULT hr = IMFMediaSession_EndGetEvent(sess, res, &ev);
        CHECK(hr == E_FAIL && ev == NULL, "MediaSession::EndGetEvent null-obj result hr=0x%08lx (want E_FAIL)", (unsigned long)hr);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
    }
    if (res) IMFAsyncResult_Release(res);
    if (q) { IMFMediaEventQueue_Shutdown(q); IMFMediaEventQueue_Release(q); }
}

/* ---- 2. SampleGrabber StreamSink independent refcount ---- */
static void test_sample_grabber_stream_refcount(void)
{
    MiniGrabCb cb = { { &g_mg_vtbl }, 1, 0 };
    IMFMediaType *mt = NULL;
    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *th = NULL;

    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);

    /* Case A: Shutdown detaches StreamSink's app-ref so IMFMediaSink_Release returns 0 while stream still held */
    CHECK(MFCreateSampleGrabberSinkActivate(mt, &cb.iface, &act) == S_OK, "CreateGrabberActivate A");
    CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK, "ActivateObject A");
    CHECK(IMFActivate_Release(act) == 0, "Activate Release A");
    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss != NULL, "GetStreamSinkByIndex A");
    CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &th) == S_OK && th != NULL, "GetMediaTypeHandler A");

    IUnknown *u1 = NULL, *u2 = NULL;
    IMFStreamSink_QueryInterface(ss, &IID_IUnknown, (void **)&u1);
    IMFMediaTypeHandler_QueryInterface(th, &IID_IUnknown, (void **)&u2);
    CHECK(u1 != NULL && u1 == u2, "StreamSink/TypeHandler canonical IUnknown identity");
    if (u1) IUnknown_Release(u1);
    if (u2) IUnknown_Release(u2);

    CHECK(IMFMediaSink_Shutdown(sink) == S_OK, "Sink Shutdown A");
    ULONG r = IMFMediaSink_Release(sink);
    CHECK(r == 0, "Sink Release after Shutdown with live StreamSink returned %lu (want 0)", r);

    /* Post-shutdown calls on live StreamSink & TypeHandler must succeed/fail safely without UAF */
    DWORD id = 77, cnt = 99;
    IMFMediaType *t0 = NULL;
    CHECK(IMFStreamSink_GetIdentifier(ss, &id) == MF_E_STREAMSINK_REMOVED && id == 77, "Post-shutdown GetIdentifier");
    CHECK(IMFMediaTypeHandler_GetMediaTypeCount(th, &cnt) == S_OK && cnt == 0, "Post-shutdown GetMediaTypeCount");
    CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &t0) == MF_E_NO_MORE_TYPES, "Post-shutdown GetMediaTypeByIndex");
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(th, mt, NULL) == MF_E_STREAMSINK_REMOVED, "Post-shutdown IsMediaTypeSupported");
    IMFMediaTypeHandler_Release(th);
    IMFStreamSink_Release(ss);

    /* Case B: Releasing Sink BEFORE Shutdown keeps Sink alive via StreamSink */
    cb.shutdowns = 0;
    CHECK(MFCreateSampleGrabberSinkActivate(mt, &cb.iface, &act) == S_OK, "CreateGrabberActivate B");
    CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK, "ActivateObject B");
    IMFActivate_Release(act);
    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK, "GetStreamSinkByIndex B");
    r = IMFMediaSink_Release(sink);
    CHECK(r == 1 && cb.shutdowns == 0, "Sink Release before Shutdown kept alive by StreamSink (r=%lu sh=%ld)", r, cb.shutdowns);
    IMFMediaSink *sink2 = NULL;
    CHECK(IMFStreamSink_GetMediaSink(ss, &sink2) == S_OK && sink2 == sink, "StreamSink GetMediaSink still works");
    IMFMediaSink_Shutdown(sink2);
    CHECK(IMFMediaSink_Release(sink2) == 0 && cb.shutdowns == 1, "Sink2 Release after Shutdown returns 0");
    IMFStreamSink_Release(ss);

    IMFMediaType_Release(mt);
}

/* ---- Mock sink / handler / source / stream / sync-MFT for MediaSession tests ---- */
typedef struct MockHandler {
    IMFMediaTypeHandler iface;
    LONG ref;
    IMFMediaType *cur;
    IMFMediaType *reject;
    int count_calls;
    int enum_calls;
    int set_calls;
    HRESULT no_cur_hr;
} MockHandler;

static HRESULT WINAPI mh_qi(IMFMediaTypeHandler *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaTypeHandler)) {
        *out = i; IMFMediaTypeHandler_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mh_add(IMFMediaTypeHandler *i) { return (ULONG)InterlockedIncrement(&((MockHandler *)i)->ref); }
static ULONG WINAPI mh_rel(IMFMediaTypeHandler *i)
{
    MockHandler *h = (MockHandler *)i;
    ULONG r = (ULONG)InterlockedDecrement(&h->ref);
    if (!r) {
        if (h->cur) IMFMediaType_Release(h->cur);
        if (h->reject) IMFMediaType_Release(h->reject);
        free(h);
    }
    return r;
}
static HRESULT WINAPI mh_supp(IMFMediaTypeHandler *i, IMFMediaType *t, IMFMediaType **closest)
{
    MockHandler *h = (MockHandler *)i;
    if (closest) *closest = NULL;
    if (h->reject) {
        BOOL eq = FALSE;
        if (IMFMediaType_Compare(h->reject, (IMFAttributes *)t, MF_ATTRIBUTES_MATCH_OUR_ITEMS, &eq) == S_OK && eq)
            return MF_E_INVALIDMEDIATYPE;
    }
    return S_OK;
}
static HRESULT WINAPI mh_cnt(IMFMediaTypeHandler *i, DWORD *n)
{
    ((MockHandler *)i)->count_calls++;
    if (n) *n = 0;
    return E_NOTIMPL;
}
static HRESULT WINAPI mh_idx(IMFMediaTypeHandler *i, DWORD idx, IMFMediaType **t)
{
    (void)idx;
    ((MockHandler *)i)->enum_calls++;
    if (t) *t = NULL;
    return MF_E_NO_MORE_TYPES;
}
static HRESULT WINAPI mh_set(IMFMediaTypeHandler *i, IMFMediaType *t)
{
    MockHandler *h = (MockHandler *)i;
    if (h->cur) IMFMediaType_Release(h->cur);
    h->cur = t;
    if (t) IMFMediaType_AddRef(t);
    h->set_calls++;
    return S_OK;
}
static HRESULT WINAPI mh_get(IMFMediaTypeHandler *i, IMFMediaType **t)
{
    MockHandler *h = (MockHandler *)i;
    if (!h->cur) return h->no_cur_hr;
    *t = h->cur;
    IMFMediaType_AddRef(*t);
    return S_OK;
}
static HRESULT WINAPI mh_maj(IMFMediaTypeHandler *i, GUID *g) { (void)i; (void)g; return E_NOTIMPL; }
static IMFMediaTypeHandlerVtbl g_mh_vtbl = { mh_qi, mh_add, mh_rel, mh_supp, mh_cnt, mh_idx, mh_set, mh_get, mh_maj };

typedef struct MockSink MockSink;
typedef struct MockStreamSink {
    IMFStreamSink iface;
    MockSink *parent;
    IMFMediaEventQueue *q;
    MockHandler *handler;
    int log_events;
    int log_begin_ev;
    int block_begin_ev;
    int bad_begin_ev;
    LONG saw_rate_ev;
    HANDLE rearm_after_rate_ev;
    HRESULT rearm_fail_hr;
    int process_count;
    int flush_count;
    int marker_count;
    LONGLONG last_time;
    LONGLONG last_dur;
    HANDLE sample_ev;
} MockStreamSink;

struct MockSink {
    IMFMediaSink iface;
    IMFClockStateSink cs_iface;
    LONG ref;
    MockStreamSink ss;
    IMFPresentationClock *clock;
    int get_clock_calls;
    int set_clock_calls;
    int get_cnt_calls;
    int set_rate_calls;
    int clock_start_calls;
    int fail_clock_start;
    int delay_sink_started;
    HANDLE clock_start_ev;
    int log_events;
    float rate;
    HANDLE set_rate_ev;
};

static MockSink *ms_from_cs(IMFClockStateSink *i) { return (MockSink *)((char *)i - offsetof(MockSink, cs_iface)); }
static HRESULT WINAPI ms_qi(IMFMediaSink *i, REFIID iid, void **out)
{
    MockSink *s = (MockSink *)i;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaSink)) { *out = &s->iface; IMFMediaSink_AddRef(i); return S_OK; }
    if (IsEqualIID(iid, &IID_IMFClockStateSink)) { *out = &s->cs_iface; IMFMediaSink_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_add(IMFMediaSink *i) { return (ULONG)InterlockedIncrement(&((MockSink *)i)->ref); }
static ULONG WINAPI ms_rel(IMFMediaSink *i)
{
    MockSink *s = (MockSink *)i;
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (!r) {
        if (s->clock) IMFPresentationClock_Release(s->clock);
        if (s->ss.q) { IMFMediaEventQueue_Shutdown(s->ss.q); IMFMediaEventQueue_Release(s->ss.q); }
        if (s->ss.handler) IMFMediaTypeHandler_Release(&s->ss.handler->iface);
        if (s->ss.sample_ev) CloseHandle(s->ss.sample_ev);
        if (s->ss.rearm_after_rate_ev) CloseHandle(s->ss.rearm_after_rate_ev);
        if (s->set_rate_ev) CloseHandle(s->set_rate_ev);
        free(s);
    }
    return r;
}
static HRESULT WINAPI ms_chars(IMFMediaSink *i, DWORD *c) { (void)i; *c = MEDIASINK_FIXED_STREAMS; return S_OK; }
static HRESULT WINAPI ms_addss(IMFMediaSink *i, DWORD id, IMFMediaType *t, IMFStreamSink **o) { (void)i; (void)id; (void)t; (void)o; return MF_E_STREAMSINKS_FIXED; }
static HRESULT WINAPI ms_remss(IMFMediaSink *i, DWORD id) { (void)i; (void)id; return MF_E_STREAMSINKS_FIXED; }
static HRESULT WINAPI ms_cnt(IMFMediaSink *i, DWORD *n) { ((MockSink *)i)->get_cnt_calls++; *n = 1; return S_OK; }
static HRESULT WINAPI ms_byidx(IMFMediaSink *i, DWORD idx, IMFStreamSink **o)
{
    MockSink *s = (MockSink *)i;
    if (idx) return MF_E_INVALIDINDEX;
    *o = &s->ss.iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT WINAPI ms_byid(IMFMediaSink *i, DWORD id, IMFStreamSink **o) { return ms_byidx(i, id, o); }
static HRESULT WINAPI ms_setclk(IMFMediaSink *i, IMFPresentationClock *c)
{
    MockSink *s = (MockSink *)i;
    s->set_clock_calls++;
    if (s->clock) {
        IMFPresentationClock_RemoveClockStateSink(s->clock, &s->cs_iface);
        IMFPresentationClock_Release(s->clock);
    }
    s->clock = c;
    if (c) {
        IMFPresentationClock_AddRef(c);
        IMFPresentationClock_AddClockStateSink(c, &s->cs_iface);
    }
    return S_OK;
}
static HRESULT WINAPI ms_getclk(IMFMediaSink *i, IMFPresentationClock **c)
{
    MockSink *s = (MockSink *)i;
    s->get_clock_calls++;
    if (!s->clock) { *c = NULL; return MF_E_NO_CLOCK; }
    *c = s->clock; IMFPresentationClock_AddRef(*c); return S_OK;
}
static HRESULT WINAPI ms_sh(IMFMediaSink *i) { (void)i; return S_OK; }
static IMFMediaSinkVtbl g_ms_vtbl = { ms_qi, ms_add, ms_rel, ms_chars, ms_addss, ms_remss, ms_cnt, ms_byidx, ms_byid, ms_setclk, ms_getclk, ms_sh };

static HRESULT WINAPI mcs_qi(IMFClockStateSink *i, REFIID iid, void **o) { return ms_qi(&ms_from_cs(i)->iface, iid, o); }
static ULONG WINAPI mcs_add(IMFClockStateSink *i) { return ms_add(&ms_from_cs(i)->iface); }
static ULONG WINAPI mcs_rel(IMFClockStateSink *i) { return ms_rel(&ms_from_cs(i)->iface); }
static HRESULT WINAPI mcs_start(IMFClockStateSink *i, MFTIME sys, LONGLONG off)
{
    MockSink *s = ms_from_cs(i);
    (void)sys; (void)off;
    s->clock_start_calls++;
    if (s->log_events) log_push(EV_SINK_ON_CLOCK_START);
    if (s->clock_start_ev) SetEvent(s->clock_start_ev);
    if (s->fail_clock_start) return E_FAIL;
    if (!s->delay_sink_started)
        IMFMediaEventQueue_QueueEventParamVar(s->ss.q, MEStreamSinkStarted, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI mcs_stop(IMFClockStateSink *i, MFTIME sys)
{
    MockSink *s = ms_from_cs(i);
    (void)sys;
    IMFMediaEventQueue_QueueEventParamVar(s->ss.q, MEStreamSinkStopped, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI mcs_pause(IMFClockStateSink *i, MFTIME sys)
{
    MockSink *s = ms_from_cs(i);
    (void)sys;
    IMFMediaEventQueue_QueueEventParamVar(s->ss.q, MEStreamSinkPaused, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI mcs_restart(IMFClockStateSink *i, MFTIME sys) { return mcs_start(i, sys, 0); }
static HRESULT WINAPI mcs_rate(IMFClockStateSink *i, MFTIME sys, float rate)
{
    MockSink *s = ms_from_cs(i);
    (void)sys;
    s->set_rate_calls++;
    s->rate = rate;
    if (s->log_events) log_push(EV_SINK_ON_CLOCK_SETRATE);
    IMFMediaEventQueue_QueueEventParamVar(s->ss.q, MEStreamSinkRateChanged, &kGUID_NULL, S_OK, NULL);
    if (s->set_rate_ev) SetEvent(s->set_rate_ev);
    return S_OK;
}
static IMFClockStateSinkVtbl g_mcs_vtbl = { mcs_qi, mcs_add, mcs_rel, mcs_start, mcs_stop, mcs_pause, mcs_restart, mcs_rate };

static HRESULT WINAPI mss_qi(IMFStreamSink *i, REFIID iid, void **out)
{
    MockStreamSink *ss = (MockStreamSink *)i;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFStreamSink)) {
        *out = i; IMFStreamSink_AddRef(i); return S_OK;
    }
    if (IsEqualIID(iid, &IID_IMFMediaTypeHandler)) {
        *out = &ss->handler->iface; IMFMediaTypeHandler_AddRef(&ss->handler->iface); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mss_add(IMFStreamSink *i) { return ms_add(&((MockStreamSink *)i)->parent->iface); }
static ULONG WINAPI mss_rel(IMFStreamSink *i) { return ms_rel(&((MockStreamSink *)i)->parent->iface); }
static HRESULT WINAPI mss_getev(IMFStreamSink *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStreamSink *)i)->q, f, e); }
static HRESULT WINAPI mss_begev(IMFStreamSink *i, IMFAsyncCallback *cb, IUnknown *st)
{
    MockStreamSink *ss = (MockStreamSink *)i;
    if (ss->block_begin_ev) ss->bad_begin_ev++;
    if (ss->rearm_fail_hr < 0) return ss->rearm_fail_hr;
    if (ss->log_begin_ev) log_push(EV_SINK_BEGIN_EV);
    HRESULT hr = IMFMediaEventQueue_BeginGetEvent(ss->q, cb, st);
    if (InterlockedCompareExchange(&ss->saw_rate_ev, 0, 1) == 1 && ss->rearm_after_rate_ev)
        SetEvent(ss->rearm_after_rate_ev);
    return hr;
}
static HRESULT WINAPI mss_endev(IMFStreamSink *i, IMFAsyncResult *r, IMFMediaEvent **e)
{
    MockStreamSink *ss = (MockStreamSink *)i;
    HRESULT hr = IMFMediaEventQueue_EndGetEvent(ss->q, r, e);
    if (SUCCEEDED(hr) && e && *e) {
        MediaEventType met = 0;
        if (SUCCEEDED(IMFMediaEvent_GetType(*e, &met)) && met == MEStreamSinkRateChanged)
            InterlockedExchange(&ss->saw_rate_ev, 1);
    }
    return hr;
}
static HRESULT WINAPI mss_qev(IMFStreamSink *i, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStreamSink *)i)->q, t, ext, hr, v); }
static HRESULT WINAPI mss_getms(IMFStreamSink *i, IMFMediaSink **o) { *o = &((MockStreamSink *)i)->parent->iface; IMFMediaSink_AddRef(*o); return S_OK; }
static HRESULT WINAPI mss_getid(IMFStreamSink *i, DWORD *id) { (void)i; *id = 0; return S_OK; }
static HRESULT WINAPI mss_getth(IMFStreamSink *i, IMFMediaTypeHandler **o) { *o = &((MockStreamSink *)i)->handler->iface; IMFMediaTypeHandler_AddRef(*o); return S_OK; }
static HRESULT WINAPI mss_ps(IMFStreamSink *i, IMFSample *smp)
{
    MockStreamSink *ss = (MockStreamSink *)i;
    LONGLONG t = 0, d = 0;
    IMFSample_GetSampleTime(smp, &t);
    IMFSample_GetSampleDuration(smp, &d);
    ss->last_time = t;
    ss->last_dur = d;
    ss->process_count++;
    if (ss->log_events) log_push(EV_SINK_PROC_SAMPLE);
    if (ss->sample_ev) SetEvent(ss->sample_ev);
    return S_OK;
}
static HRESULT WINAPI mss_pm(IMFStreamSink *i, MFSTREAMSINK_MARKER_TYPE mt, const PROPVARIANT *mv, const PROPVARIANT *ctx)
{
    MockStreamSink *ss = (MockStreamSink *)i;
    (void)mt; (void)mv;
    ss->marker_count++;
    if (ss->log_events) log_push(EV_SINK_PLACE_MARKER);
    IMFMediaEventQueue_QueueEventParamVar(ss->q, MEStreamSinkMarker, &kGUID_NULL, S_OK, ctx);
    return S_OK;
}
static HRESULT WINAPI mss_fl(IMFStreamSink *i)
{
    MockStreamSink *ss = (MockStreamSink *)i;
    ss->flush_count++;
    if (ss->log_events) log_push(EV_SINK_FLUSH);
    return S_OK;
}
static IMFStreamSinkVtbl g_mss_vtbl = { mss_qi, mss_add, mss_rel, mss_getev, mss_begev, mss_endev, mss_qev, mss_getms, mss_getid, mss_getth, mss_ps, mss_pm, mss_fl };

static MockSink *create_mock_sink(HRESULT no_cur_hr)
{
    MockSink *s = (MockSink *)calloc(1, sizeof(*s));
    s->iface.lpVtbl = &g_ms_vtbl;
    s->cs_iface.lpVtbl = &g_mcs_vtbl;
    s->ref = 1;
    s->rate = 1.0f;
    s->ss.iface.lpVtbl = &g_mss_vtbl;
    s->ss.parent = s;
    MFCreateEventQueue(&s->ss.q);
    s->ss.handler = (MockHandler *)calloc(1, sizeof(MockHandler));
    s->ss.handler->iface.lpVtbl = &g_mh_vtbl;
    s->ss.handler->ref = 1;
    s->ss.handler->no_cur_hr = no_cur_hr;
    s->ss.sample_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    s->ss.rearm_after_rate_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    s->set_rate_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    return s;
}

/* ---- Mock MediaSource + MediaStream ---- */
typedef struct MockSource MockSource;
typedef struct MockStream {
    IMFMediaStream iface;
    MockSource *parent;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
    int is_new;
    int delay_sample;
    int return_wrongstate;
    int fail_bge;
    int zero_dur_second;
    int eos_after_n;
    LONGLONG sample_time;
    LONGLONG sample_dur;
    LONGLONG prev_key_frame;
    int req_count;
    int log_events;
    IMFSample *delayed[8];
    int delayed_n;
    HANDLE delayed_ev;
} MockStream;

struct MockSource {
    IMFMediaSource iface;
    IMFGetService gs_iface;
    IMFRateControl rc_iface;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    MockStream st;
    int is_shutdown;
    int stop_fail_event;
    int delay_rate_ev;
    int fail_endev_shutdown;
    HANDLE set_rate_ev;
    int log_events;
    int log_begin_ev;
    HRESULT start_hr;
};

static MockSource *src_from_gs(IMFGetService *i) { return (MockSource *)((char *)i - offsetof(MockSource, gs_iface)); }
static MockSource *src_from_rc(IMFRateControl *i) { return (MockSource *)((char *)i - offsetof(MockSource, rc_iface)); }

static HRESULT WINAPI msrc_qi(IMFMediaSource *i, REFIID iid, void **out)
{
    MockSource *s = (MockSource *)i;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaSource)) {
        *out = &s->iface; IMFMediaSource_AddRef(i); return S_OK;
    }
    if (IsEqualIID(iid, &IID_IMFGetService)) { *out = &s->gs_iface; IMFMediaSource_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msrc_add(IMFMediaSource *i) { return (ULONG)InterlockedIncrement(&((MockSource *)i)->ref); }
static ULONG WINAPI msrc_rel(IMFMediaSource *i)
{
    MockSource *s = (MockSource *)i;
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (!r) {
        for (int k = 0; k < s->st.delayed_n; k++) IMFSample_Release(s->st.delayed[k]);
        if (s->st.delayed_ev) CloseHandle(s->st.delayed_ev);
        if (s->st.q) { IMFMediaEventQueue_Shutdown(s->st.q); IMFMediaEventQueue_Release(s->st.q); }
        if (s->st.sd) IMFStreamDescriptor_Release(s->st.sd);
        if (s->pd) IMFPresentationDescriptor_Release(s->pd);
        if (s->q) { IMFMediaEventQueue_Shutdown(s->q); IMFMediaEventQueue_Release(s->q); }
        free(s);
    }
    return r;
}
static HRESULT WINAPI msrc_getev(IMFMediaSource *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockSource *)i)->q, f, e); }
static HRESULT WINAPI msrc_begev(IMFMediaSource *i, IMFAsyncCallback *cb, IUnknown *st)
{
    MockSource *s = (MockSource *)i;
    if (s->is_shutdown) return MF_E_SHUTDOWN;
    if (s->log_begin_ev) log_push(EV_SRC_BEGIN_EV);
    return IMFMediaEventQueue_BeginGetEvent(s->q, cb, st);
}
static HRESULT WINAPI msrc_endev(IMFMediaSource *i, IMFAsyncResult *r, IMFMediaEvent **e)
{
    MockSource *s = (MockSource *)i;
    if (s->fail_endev_shutdown) { if (e) *e = NULL; return MF_E_SHUTDOWN; }
    return IMFMediaEventQueue_EndGetEvent(s->q, r, e);
}
static HRESULT WINAPI msrc_qev(IMFMediaSource *i, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockSource *)i)->q, t, ext, hr, v); }
static HRESULT WINAPI msrc_chars(IMFMediaSource *i, DWORD *c) { (void)i; *c = MFMEDIASOURCE_CAN_PAUSE | MFMEDIASOURCE_CAN_SEEK; return S_OK; }
static HRESULT WINAPI msrc_cpd(IMFMediaSource *i, IMFPresentationDescriptor **pd)
{
    MockSource *s = (MockSource *)i;
    *pd = s->pd; IMFPresentationDescriptor_AddRef(*pd); return S_OK;
}
static HRESULT WINAPI msrc_start(IMFMediaSource *i, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    MockSource *s = (MockSource *)i;
    (void)pd; (void)fmt;
    if (s->is_shutdown) return MF_E_SHUTDOWN;
    if (s->log_events) log_push(EV_SRC_START);
    if (FAILED(s->start_hr)) return s->start_hr;
    PROPVARIANT uv; memset(&uv, 0, sizeof(uv));
    uv.vt = VT_UNKNOWN; uv.punkVal = (IUnknown *)&s->st.iface;
    MediaEventType st_ev = s->st.is_new ? MENewStream : MEUpdatedStream;
    s->st.is_new = 0;
    IMFMediaEventQueue_QueueEventParamVar(s->q, st_ev, &kGUID_NULL, S_OK, &uv);
    if (pos && pos->vt == VT_I8) {
        s->st.sample_time = (s->st.prev_key_frame >= 0) ? s->st.prev_key_frame : pos->hVal.QuadPart;
        IMFMediaEventQueue_QueueEventParamVar(s->st.q, MEStreamSeeked, &kGUID_NULL, S_OK, pos);
        IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceSeeked, &kGUID_NULL, S_OK, pos);
    } else {
        IMFMediaEventQueue_QueueEventParamVar(s->st.q, MEStreamStarted, &kGUID_NULL, S_OK, pos);
        IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStarted, &kGUID_NULL, S_OK, pos);
    }
    return S_OK;
}
static HRESULT WINAPI msrc_stop(IMFMediaSource *i)
{
    MockSource *s = (MockSource *)i;
    if (s->is_shutdown) return MF_E_SHUTDOWN;
    if (s->log_events) log_push(EV_SRC_STOP);
    if (s->stop_fail_event) {
        IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStopped, &kGUID_NULL, E_FAIL, NULL);
        return S_OK;
    }
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStopped, &kGUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(s->st.q, MEStreamStopped, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI msrc_pause(IMFMediaSource *i)
{
    MockSource *s = (MockSource *)i;
    if (s->is_shutdown) return MF_E_SHUTDOWN;
    IMFMediaEventQueue_QueueEventParamVar(s->st.q, MEStreamPaused, &kGUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourcePaused, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI msrc_sh(IMFMediaSource *i)
{
    MockSource *s = (MockSource *)i;
    s->is_shutdown = 1;
    IMFMediaEventQueue_Shutdown(s->q);
    IMFMediaEventQueue_Shutdown(s->st.q);
    return S_OK;
}
static IMFMediaSourceVtbl g_msrc_vtbl = { msrc_qi, msrc_add, msrc_rel, msrc_getev, msrc_begev, msrc_endev, msrc_qev, msrc_chars, msrc_cpd, msrc_start, msrc_stop, msrc_pause, msrc_sh };

static HRESULT WINAPI mgs_qi(IMFGetService *i, REFIID iid, void **o) { return msrc_qi(&src_from_gs(i)->iface, iid, o); }
static ULONG WINAPI mgs_add(IMFGetService *i) { return msrc_add(&src_from_gs(i)->iface); }
static ULONG WINAPI mgs_rel(IMFGetService *i) { return msrc_rel(&src_from_gs(i)->iface); }
static HRESULT WINAPI mgs_get(IMFGetService *i, REFGUID svc, REFIID iid, void **o)
{
    MockSource *s = src_from_gs(i);
    if (IsEqualGUID(svc, &MF_RATE_CONTROL_SERVICE) && IsEqualIID(iid, &IID_IMFRateControl)) {
        *o = &s->rc_iface; msrc_add(&s->iface); return S_OK;
    }
    *o = NULL; return MF_E_UNSUPPORTED_SERVICE;
}
static IMFGetServiceVtbl g_mgs_vtbl = { mgs_qi, mgs_add, mgs_rel, mgs_get };

static HRESULT WINAPI mrc_qi(IMFRateControl *i, REFIID iid, void **o) { return msrc_qi(&src_from_rc(i)->iface, iid, o); }
static ULONG WINAPI mrc_add(IMFRateControl *i) { return msrc_add(&src_from_rc(i)->iface); }
static ULONG WINAPI mrc_rel(IMFRateControl *i) { return msrc_rel(&src_from_rc(i)->iface); }
static HRESULT WINAPI mrc_set(IMFRateControl *i, BOOL thin, float rate)
{
    MockSource *s = src_from_rc(i);
    (void)thin; (void)rate;
    if (s->log_events) log_push(EV_SRC_SETRATE);
    if (s->set_rate_ev) SetEvent(s->set_rate_ev);
    if (!s->delay_rate_ev)
        IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceRateChanged, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI mrc_get(IMFRateControl *i, BOOL *thin, float *rate)
{ (void)i; if (thin) *thin = FALSE; if (rate) *rate = 1.0f; return S_OK; }
static IMFRateControlVtbl g_mrc_vtbl = { mrc_qi, mrc_add, mrc_rel, mrc_set, mrc_get };

static HRESULT WINAPI mst_qi(IMFMediaStream *i, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaStream)) {
        *o = i; IMFMediaStream_AddRef(i); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mst_add(IMFMediaStream *i) { return msrc_add(&((MockStream *)i)->parent->iface); }
static ULONG WINAPI mst_rel(IMFMediaStream *i) { return msrc_rel(&((MockStream *)i)->parent->iface); }
static HRESULT WINAPI mst_getev(IMFMediaStream *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStream *)i)->q, f, e); }
static HRESULT WINAPI mst_begev(IMFMediaStream *i, IMFAsyncCallback *cb, IUnknown *st)
{
    MockStream *ms = (MockStream *)i;
    if (ms->fail_bge) return E_FAIL;
    return IMFMediaEventQueue_BeginGetEvent(ms->q, cb, st);
}
static HRESULT WINAPI mst_endev(IMFMediaStream *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockStream *)i)->q, r, e); }
static HRESULT WINAPI mst_qev(IMFMediaStream *i, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStream *)i)->q, t, ext, hr, v); }
static HRESULT WINAPI mst_getms(IMFMediaStream *i, IMFMediaSource **o) { *o = &((MockStream *)i)->parent->iface; IMFMediaSource_AddRef(*o); return S_OK; }
static HRESULT WINAPI mst_getsd(IMFMediaStream *i, IMFStreamDescriptor **o) { *o = ((MockStream *)i)->sd; IMFStreamDescriptor_AddRef(*o); return S_OK; }
static HRESULT WINAPI mst_req(IMFMediaStream *i, IUnknown *tok)
{
    MockStream *st = (MockStream *)i;
    (void)tok;
    st->req_count++;
    if (st->log_events) log_push(EV_SRC_REQ_SAMPLE);
    if (st->return_wrongstate) return MF_E_MEDIA_SOURCE_WRONGSTATE;
    if (st->eos_after_n > 0 && st->req_count > st->eos_after_n) {
        IMFMediaEventQueue_QueueEventParamVar(st->q, MEEndOfStream, &kGUID_NULL, S_OK, NULL);
        return S_OK;
    }
    IMFSample *smp = NULL;
    IMFMediaBuffer *buf = NULL;
    MFCreateSample(&smp);
    MFCreateMemoryBuffer(64, &buf);
    IMFMediaBuffer_SetCurrentLength(buf, 64);
    IMFSample_AddBuffer(smp, buf);
    IMFMediaBuffer_Release(buf);
    IMFSample_SetSampleTime(smp, st->sample_time);
    LONGLONG dur = (st->zero_dur_second && st->req_count == 2) ? 0 : st->sample_dur;
    IMFSample_SetSampleDuration(smp, dur);
    st->sample_time += st->sample_dur;
    if (st->delay_sample && st->delayed_n < 8) {
        st->delayed[st->delayed_n++] = smp;
        SetEvent(st->delayed_ev);
        return S_OK;
    }
    IMFMediaEventQueue_QueueEventParamUnk(st->q, MEMediaSample, &kGUID_NULL, S_OK, (IUnknown *)smp);
    IMFSample_Release(smp);
    return S_OK;
}
static IMFMediaStreamVtbl g_mst_vtbl = { mst_qi, mst_add, mst_rel, mst_getev, mst_begev, mst_endev, mst_qev, mst_getms, mst_getsd, mst_req };

static MockSource *create_mock_source(IMFMediaType *mt)
{
    MockSource *s = (MockSource *)calloc(1, sizeof(*s));
    s->iface.lpVtbl = &g_msrc_vtbl;
    s->gs_iface.lpVtbl = &g_mgs_vtbl;
    s->rc_iface.lpVtbl = &g_mrc_vtbl;
    s->ref = 1;
    s->start_hr = S_OK;
    MFCreateEventQueue(&s->q);
    s->st.iface.lpVtbl = &g_mst_vtbl;
    s->st.parent = s;
    s->st.is_new = 1;
    s->st.sample_dur = 333667;
    s->st.prev_key_frame = -1;
    s->st.delayed_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    MFCreateEventQueue(&s->st.q);
    MFCreateStreamDescriptor(0, 1, &mt, &s->st.sd);
    MFCreatePresentationDescriptor(1, &s->st.sd, &s->pd);
    IMFPresentationDescriptor_SelectStream(s->pd, 0);
    return s;
}

/* ---- Sync Pass-through MFT for exact state-sequence & mark-in tests ---- */
typedef struct {
    IMFTransform iface;
    LONG ref;
    IMFMediaType *type;
    IMFSample *held;
    int log_events;
} MockMft;

static HRESULT WINAPI mft_qi(IMFTransform *i, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFTransform)) { *o = i; IMFTransform_AddRef(i); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mft_add(IMFTransform *i) { return (ULONG)InterlockedIncrement(&((MockMft *)i)->ref); }
static ULONG WINAPI mft_rel(IMFTransform *i)
{
    MockMft *m = (MockMft *)i;
    ULONG r = (ULONG)InterlockedDecrement(&m->ref);
    if (!r) {
        if (m->held) IMFSample_Release(m->held);
        if (m->type) IMFMediaType_Release(m->type);
        free(m);
    }
    return r;
}
static HRESULT WINAPI mft_gsl(IMFTransform *i, DWORD *a, DWORD *b, DWORD *c, DWORD *d) { (void)i; *a=1;*b=1;*c=1;*d=1; return S_OK; }
static HRESULT WINAPI mft_gsc(IMFTransform *i, DWORD *a, DWORD *b) { (void)i; *a=1;*b=1; return S_OK; }
static HRESULT WINAPI mft_gsids(IMFTransform *i, DWORD a, DWORD *b, DWORD c, DWORD *d) { (void)i;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI mft_gisi(IMFTransform *i, DWORD id, MFT_INPUT_STREAM_INFO *info) { (void)i;(void)id; memset(info,0,sizeof(*info)); return S_OK; }
static HRESULT WINAPI mft_gosi(IMFTransform *i, DWORD id, MFT_OUTPUT_STREAM_INFO *info) { (void)i;(void)id; memset(info,0,sizeof(*info)); info->dwFlags = MFT_OUTPUT_STREAM_PROVIDES_SAMPLES; return S_OK; }
static HRESULT WINAPI mft_ga(IMFTransform *i, IMFAttributes **a) { (void)i; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_gisa(IMFTransform *i, DWORD id, IMFAttributes **a) { (void)i;(void)id; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_gosa(IMFTransform *i, DWORD id, IMFAttributes **a) { (void)i;(void)id; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_dis(IMFTransform *i, DWORD id) { (void)i;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI mft_ais(IMFTransform *i, DWORD n, DWORD *ids) { (void)i;(void)n;(void)ids; return E_NOTIMPL; }
static HRESULT WINAPI mft_giat(IMFTransform *i, DWORD id, DWORD idx, IMFMediaType **t)
{ (void)id; if (idx) return MF_E_NO_MORE_TYPES; *t = ((MockMft *)i)->type; IMFMediaType_AddRef(*t); return S_OK; }
static HRESULT WINAPI mft_goat(IMFTransform *i, DWORD id, DWORD idx, IMFMediaType **t)
{ return mft_giat(i, id, idx, t); }
static HRESULT WINAPI mft_sit(IMFTransform *i, DWORD id, IMFMediaType *t, DWORD f) { (void)i;(void)id;(void)t;(void)f; return S_OK; }
static HRESULT WINAPI mft_sot(IMFTransform *i, DWORD id, IMFMediaType *t, DWORD f) { (void)i;(void)id;(void)t;(void)f; return S_OK; }
static HRESULT WINAPI mft_gict(IMFTransform *i, DWORD id, IMFMediaType **t) { (void)id; *t = ((MockMft *)i)->type; IMFMediaType_AddRef(*t); return S_OK; }
static HRESULT WINAPI mft_goct(IMFTransform *i, DWORD id, IMFMediaType **t) { return mft_gict(i, id, t); }
static HRESULT WINAPI mft_gis(IMFTransform *i, DWORD id, DWORD *fl) { (void)i;(void)id; *fl = MFT_INPUT_STATUS_ACCEPT_DATA; return S_OK; }
static HRESULT WINAPI mft_gos(IMFTransform *i, DWORD *fl) { *fl = ((MockMft *)i)->held ? MFT_OUTPUT_STATUS_SAMPLE_READY : 0; return S_OK; }
static HRESULT WINAPI mft_sob(IMFTransform *i, LONGLONG a, LONGLONG b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mft_pe(IMFTransform *i, DWORD id, IMFMediaEvent *e) { (void)i;(void)id;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI mft_pm(IMFTransform *i, MFT_MESSAGE_TYPE msg, ULONG_PTR p)
{
    MockMft *m = (MockMft *)i;
    (void)p;
    if (msg == MFT_MESSAGE_COMMAND_FLUSH) {
        if (m->held) { IMFSample_Release(m->held); m->held = NULL; }
        if (m->log_events) log_push(EV_MFT_FLUSH);
    }
    return S_OK;
}
static HRESULT WINAPI mft_pi(IMFTransform *i, DWORD id, IMFSample *smp, DWORD fl)
{
    MockMft *m = (MockMft *)i;
    (void)id; (void)fl;
    if (m->log_events) log_push(EV_MFT_PROC_IN);
    if (m->held) IMFSample_Release(m->held);
    m->held = smp;
    IMFSample_AddRef(smp);
    return S_OK;
}
static HRESULT WINAPI mft_po(IMFTransform *i, DWORD fl, DWORD n, MFT_OUTPUT_DATA_BUFFER *bufs, DWORD *st)
{
    MockMft *m = (MockMft *)i;
    (void)fl; (void)n;
    *st = 0;
    if (m->log_events) log_push(EV_MFT_PROC_OUT);
    if (!m->held) return MF_E_TRANSFORM_NEED_MORE_INPUT;
    bufs[0].pSample = m->held;
    m->held = NULL;
    return S_OK;
}
static IMFTransformVtbl g_mft_vtbl = {
    mft_qi, mft_add, mft_rel, mft_gsl, mft_gsc, mft_gsids, mft_gisi, mft_gosi,
    mft_ga, mft_gisa, mft_gosa, mft_dis, mft_ais, mft_giat, mft_goat, mft_sit, mft_sot,
    mft_gict, mft_goct, mft_gis, mft_gos, mft_sob, mft_pe, mft_pm, mft_pi, mft_po
};

static MockMft *create_mock_mft(IMFMediaType *t)
{
    MockMft *m = (MockMft *)calloc(1, sizeof(*m));
    m->iface.lpVtbl = &g_mft_vtbl;
    m->ref = 1;
    m->type = t;
    IMFMediaType_AddRef(t);
    return m;
}

static IMFTopology *make_topo(MockSource *src, MockMft *mft, MockSink *sink, int markin)
{
    IMFTopology *topo = NULL;
    IMFTopologyNode *n_src = NULL, *n_mft = NULL, *n_sink = NULL;
    MFCreateTopology(&topo);
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &n_src);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_SOURCE, (IUnknown *)&src->iface);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)src->pd);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)src->st.sd);
    IMFTopologyNode_SetUINT64(n_src, &kMF_TOPONODE_MEDIASTART, 0);
    IMFTopology_AddNode(topo, n_src);

    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n_sink);
    IMFTopologyNode_SetObject(n_sink, (IUnknown *)&sink->ss.iface);
    IMFTopology_AddNode(topo, n_sink);

    if (mft) {
        MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &n_mft);
        IMFTopologyNode_SetObject(n_mft, (IUnknown *)&mft->iface);
        if (markin) IMFTopologyNode_SetUINT32(n_mft, &kMF_TOPONODE_MARKIN_HERE, 1);
        IMFTopology_AddNode(topo, n_mft);
        IMFTopologyNode_ConnectOutput(n_src, 0, n_mft, 0);
        IMFTopologyNode_ConnectOutput(n_mft, 0, n_sink, 0);
        IMFTopologyNode_Release(n_mft);
    } else {
        IMFTopologyNode_ConnectOutput(n_src, 0, n_sink, 0);
    }
    IMFTopologyNode_Release(n_src);
    IMFTopologyNode_Release(n_sink);
    return topo;
}

/* ---- 3. TopoLoader MF_E_TRANSFORM_TYPE_NOT_SET skips GetMediaTypeCount/ByIndex ---- */
static void test_topoloader_no_enum_on_type_not_set(void)
{
    IMFMediaType *in_mt = NULL;
    MFCreateMediaType(&in_mt);
    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFAudioFormat_Float);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 8);
    IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 352800);

    MockSource *src = create_mock_source(in_mt);
    MockSink *sink = create_mock_sink(MF_E_TRANSFORM_TYPE_NOT_SET);
    sink->ss.handler->reject = in_mt;
    IMFMediaType_AddRef(in_mt);

    IMFTopology *topo = make_topo(src, NULL, sink, 0);
    IMFMediaSession *sess = NULL;
    HRESULT st = S_OK;
    CHECK(MFCreateMediaSession(NULL, &sess) == S_OK, "MFCreateMediaSession");
    HRESULT hr = IMFMediaSession_SetTopology(sess, 0, topo);
    CHECK(hr == S_OK, "SetTopology hr=0x%08lx", (unsigned long)hr);
    CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologySet, 2000, &st) == S_OK && st == S_OK,
          "MESessionTopologySet hr=0x%08lx", (unsigned long)st);
    CHECK(sink->ss.handler->count_calls == 0, "GetMediaTypeCount not called (%d)", sink->ss.handler->count_calls);
    CHECK(sink->ss.handler->enum_calls == 0, "GetMediaTypeByIndex not called (%d)", sink->ss.handler->enum_calls);
    CHECK(sink->ss.handler->set_calls > 0, "SetCurrentMediaType called (%d)", sink->ss.handler->set_calls);

    IMFMediaSession_Shutdown(sess);
    IMFMediaSession_Release(sess);
    IMFTopology_Release(topo);
    IMFMediaSink_Release(&sink->iface);
    IMFMediaSource_Release(&src->iface);
    IMFMediaType_Release(in_mt);
}

/* ---- 4. MediaSession startup, failed Start, pre-start SetRate, PLAY SetRate(0), Shutdown ---- */
static void test_session_startup_rate_shutdown(void)
{
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);

    /* 4a: source->Start returns E_NOTIMPL -> sink clock/count NOT touched */
    {
        MockSource *src = create_mock_source(mt);
        src->start_hr = E_NOTIMPL;
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFMediaSession *sess = NULL;
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        HRESULT st = S_OK;
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st) == S_OK, "4a READY");
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == E_NOTIMPL,
              "4a MESessionStarted hr=0x%08lx", (unsigned long)st);
        CHECK(sink->get_clock_calls == 0 && sink->set_clock_calls == 0 && sink->get_cnt_calls == 0,
              "4a sink untouched on Start E_NOTIMPL (get=%d set=%d cnt=%d)",
              sink->get_clock_calls, sink->set_clock_calls, sink->get_cnt_calls);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 4b: Pre-start SetRate(0.0), early MEStreamSinkRequestSample, Shutdown listener stop & topology release */
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFMediaSession *sess = NULL;
        IMFRateControl *rc = NULL;
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        HRESULT st = S_OK;
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st) == S_OK, "4b READY");

        /* Queue early sample request before Start */
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        MFGetService((IUnknown *)sess, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc);
        CHECK(rc != NULL, "4b GetService IMFRateControl");
        CHECK(IMFRateControl_SetRate(rc, FALSE, 0.0f) == S_OK, "4b pre-start SetRate(0.0)");

        log_reset();
        src->log_events = 1;
        src->log_begin_ev = 1;
        sink->log_events = 1;
        sink->ss.log_events = 1;
        sink->ss.log_begin_ev = 1;

        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == S_OK, "4b Started");

        /* First 5 logged events must be SRC_BEGIN_EV -> SRC_SETRATE -> SRC_BEGIN_EV -> SINK_ON_CLOCK_SETRATE -> SRC_START */
        EnterCriticalSection(&g_log_cs);
        int ok_seq = (g_log_n >= 5 &&
                      g_log[0] == EV_SRC_BEGIN_EV &&
                      g_log[1] == EV_SRC_SETRATE &&
                      g_log[2] == EV_SRC_BEGIN_EV &&
                      g_log[3] == EV_SINK_ON_CLOCK_SETRATE &&
                      g_log[4] == EV_SRC_START);
        LeaveCriticalSection(&g_log_cs);
        CHECK(ok_seq, "4b pre-start SetRate sequence exact (n=%d: %d,%d,%d,%d,%d)",
              g_log_n, g_log[0], g_log[1], g_log[2], g_log[3], g_log[4]);
        CHECK(sink->ss.process_count == 1, "4b early sample delivered before MESessionStarted (got %d)", sink->ss.process_count);

        /* PLAY-state SetRate(0.0) is a no-op */
        int prev_rc = sink->set_rate_calls;
        ResetEvent(sink->set_rate_ev);
        CHECK(IMFRateControl_SetRate(rc, FALSE, 0.0f) == S_OK, "4b PLAY SetRate(0.0)");
        Sleep(30);
        CHECK(sink->set_rate_calls == prev_rc, "4b PLAY SetRate(0.0) no-op (calls=%d vs %d)", sink->set_rate_calls, prev_rc);

        /* PAUSED-state SetRate(0.0) DOES notify sink */
        IMFMediaSession_Pause(sess);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionPaused, 2000, &st) == S_OK, "4b Paused");
        InterlockedExchange(&sink->ss.saw_rate_ev, 0);
        ResetEvent(sink->ss.rearm_after_rate_ev);
        CHECK(IMFRateControl_SetRate(rc, FALSE, 0.0f) == S_OK, "4b PAUSED SetRate(0.0)");
        CHECK(WaitForSingleObject(sink->set_rate_ev, 2000) == WAIT_OBJECT_0, "4b PAUSED SetRate notifies sink");
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionRateChanged, 2000, &st) == S_OK && st == S_OK, "4b PAUSED RateChanged");
        CHECK(WaitForSingleObject(sink->ss.rearm_after_rate_ev, 2000) == WAIT_OBJECT_0, "4b MEStreamSinkRateChanged drained before Shutdown");

        /* Shutdown must not re-arm stream sink BeginGetEvent and must release topology even with live rc */
        sink->ss.block_begin_ev = 1;
        IMFMediaSession_Shutdown(sess);
        Sleep(20);
        CHECK(sink->ss.bad_begin_ev == 0, "4b no post-shutdown stream sink BeginGetEvent (%d)", sink->ss.bad_begin_ev);
        IMFMediaSession_Release(sess);
        ULONG tref = IMFTopology_Release(topo);
        CHECK(tref == 0, "4b topology released cleanly while IMFRateControl still held (ref=%lu)", tref);
        IMFRateControl_Release(rc);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    IMFMediaType_Release(mt);
}

/* ---- 5. Seek transitions, MFT ProcessOutput dedup, mark-in trimming, MEEndOfStream-vs-seek race ---- */
static void test_seek_mft_trim_and_eos_race(void)
{
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);

    /* 5a: Exact 5-step MFT sample delivery + seek sequence + mark-in drop/trim */
    {
        MockSource *src = create_mock_source(mt);
        MockMft *mft = create_mock_mft(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, mft, sink, 1);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st) == S_OK, "5a READY");

        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "5a Started");

        /* Request 1 sample and verify exact 5-step sequence (no extra MFT_PROCESS_OUTPUT) */
        log_reset();
        src->st.log_events = 1;
        mft->log_events = 1;
        sink->ss.log_events = 1;
        ResetEvent(sink->ss.sample_ev);
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        CHECK(WaitForSingleObject(sink->ss.sample_ev, 2000) == WAIT_OBJECT_0, "5a sample delivered");
        Sleep(15);
        EnterCriticalSection(&g_log_cs);
        int ok5 = (g_log_n == 5 &&
                   g_log[0] == EV_MFT_PROC_OUT &&
                   g_log[1] == EV_SRC_REQ_SAMPLE &&
                   g_log[2] == EV_MFT_PROC_IN &&
                   g_log[3] == EV_MFT_PROC_OUT &&
                   g_log[4] == EV_SINK_PROC_SAMPLE);
        LeaveCriticalSection(&g_log_cs);
        CHECK(ok5, "5a exact 5-step sync MFT delivery (n=%d)", g_log_n);

        /* Seek while STARTED: SOURCE_STOP -> MFT_FLUSH -> SOURCE_START -> SINK_FLUSH -> SINK_ON_CLOCK_START */
        log_reset();
        src->log_events = 1;
        sink->log_events = 1;
        src->st.log_events = 0;
        sink->ss.log_events = 1;
        pv.vt = VT_I8; pv.hVal.QuadPart = 10000000;
        src->st.prev_key_frame = 10000000 - (src->st.sample_dur * 3) / 2; /* 1.5 frames before seek pos */
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "5a Seek Started");
        EnterCriticalSection(&g_log_cs);
        /* Note: EV_SINK_BEGIN_EV from MEStreamSinkStarted may follow SINK_ON_CLOCK_START */
        int ok_seek = (g_log_n >= 5 &&
                       g_log[0] == EV_SRC_STOP &&
                       g_log[1] == EV_MFT_FLUSH &&
                       g_log[2] == EV_SRC_START &&
                       g_log[3] == EV_SINK_FLUSH &&
                       g_log[4] == EV_SINK_ON_CLOCK_START);
        LeaveCriticalSection(&g_log_cs);
        CHECK(ok_seek, "5a seek sequence (n=%d: %d,%d,%d,%d,%d)",
              g_log_n, g_log[0], g_log[1], g_log[2], g_log[3], g_log[4]);

        /* Mark-in: first frame dropped, second frame trimmed to time=10000000, dur=(sample_dur+1)/2 */
        ResetEvent(sink->ss.sample_ev);
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        CHECK(WaitForSingleObject(sink->ss.sample_ev, 2000) == WAIT_OBJECT_0, "5a trimmed sample arrived");
        CHECK(sink->ss.last_time == 10000000, "5a trimmed time=%lld (want 10000000)", (long long)sink->ss.last_time);
        CHECK(sink->ss.last_dur == (src->st.sample_dur + 1) / 2,
              "5a trimmed dur=%lld (want %lld)", (long long)sink->ss.last_dur, (long long)((src->st.sample_dur + 1) / 2));

        /* WRONGSTATE from RequestSample must NOT stop session */
        src->st.return_wrongstate = 1;
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        Sleep(20);
        src->st.return_wrongstate = 0;
        IMFMediaSession_Pause(sess);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionPaused, 2000, &st) == S_OK && st == S_OK,
              "5a WRONGSTATE did not stop session (Pause hr=0x%08lx)", (unsigned long)st);

        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFTransform_Release(&mft->iface);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 5b: MEEndOfStream (no MEEndOfPresentation) immediately followed by seek(0) x10 stress (zero race) */
    {
        int race_ok = 1;
        for (int iter = 0; iter < 10; iter++) {
            MockSource *src = create_mock_source(mt);
            src->st.delay_sample = 1;
            MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
            IMFTopology *topo = make_topo(src, NULL, sink, 0);
            IMFMediaSession *sess = NULL;
            HRESULT st = S_OK;
            MFCreateMediaSession(NULL, &sess);
            IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
            wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);

            PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
            pv.vt = VT_I8; pv.hVal.QuadPart = 0;
            IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
            wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st);

            for (int k = 0; k < 4; k++)
                IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
            WaitForSingleObject(src->st.delayed_ev, 1000);

            /* Queue MEEndOfStream (no MEEndOfPresentation) and immediately seek to 0 */
            IMFMediaStream_QueueEvent(&src->st.iface, MEEndOfStream, &kGUID_NULL, S_OK, NULL);
            src->st.delay_sample = 0;
            IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
            wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st);

            DWORD deadline = GetTickCount() + 1500;
            while (sink->ss.process_count < 4 && (LONG)(deadline - GetTickCount()) > 0)
                WaitForSingleObject(sink->ss.sample_ev, 100);
            if (sink->ss.marker_count < 1 || sink->ss.flush_count < 1 || sink->ss.process_count != 4) {
                fprintf(stderr, "  5b iter %d: markers=%d flushes=%d samples=%d\n",
                        iter, sink->ss.marker_count, sink->ss.flush_count, sink->ss.process_count);
                race_ok = 0;
            }
            IMFMediaSession_Shutdown(sess);
            IMFMediaSession_Release(sess);
            IMFTopology_Release(topo);
            IMFMediaSink_Release(&sink->iface);
            IMFMediaSource_Release(&src->iface);
            if (!race_ok) break;
        }
        CHECK(race_ok, "5b MEEndOfStream + immediate seek delivers all 4 pending requests 10/10 times");
    }

    IMFMediaType_Release(mt);
}

/* ---- 6. Source shutdown during Start / seek-restart / Close + topology reuse ---- */
static void test_source_shutdown_and_topology_reuse(void)
{
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);

    /* 6a: Source shutdown before initial Start -> MESessionStarted(MF_E_INVALIDREQUEST) */
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        IMFMediaSource_Shutdown(&src->iface);
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == MF_E_INVALIDREQUEST,
              "6a shutdown before Start -> MF_E_INVALIDREQUEST (got 0x%08lx)", (unsigned long)st);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 6b: Source shutdown before seek-restart -> MESessionStarted(S_OK) */
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == S_OK, "6b initial Start");
        IMFMediaSource_Shutdown(&src->iface);
        pv.vt = VT_I8; pv.hVal.QuadPart = 10000000;
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == S_OK,
              "6b shutdown before seek-restart -> S_OK (got 0x%08lx)", (unsigned long)st);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 6c: Source shutdown before Close -> MESessionClosed(MF_E_SHUTDOWN) */
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "6c Start");
        IMFMediaSource_Shutdown(&src->iface);
        IMFMediaSession_Close(sess);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionClosed, 2000, &st) == S_OK && st == MF_E_SHUTDOWN,
              "6c shutdown before Close -> MF_E_SHUTDOWN (got 0x%08lx)", (unsigned long)st);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 6d: Topology reuse across Stop + SetTopology(IMMEDIATE) with parked sink requests + MEUpdatedStream */
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);

        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "6d first Start");
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        DWORD dl = GetTickCount() + 1500;
        while (sink->ss.process_count < 2 && (LONG)(dl - GetTickCount()) > 0)
            WaitForSingleObject(sink->ss.sample_ev, 100);
        CHECK(sink->ss.process_count == 2, "6d first run got 2 samples (%d)", sink->ss.process_count);

        IMFMediaSession_Stop(sess);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStopped, 2000, &st) == S_OK, "6d Stopped");
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_IMMEDIATE | MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologySet, 2000, &st) == S_OK, "6d reused TopologySet");

        /* Queue 2 requests while sink listener is parked, then Start, then 2 more requests */
        sink->ss.process_count = 0;
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        Sleep(20);
        pv.vt = VT_I8; pv.hVal.QuadPart = 0;
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "6d second Start");
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        dl = GetTickCount() + 1500;
        while (sink->ss.process_count < 4 && (LONG)(dl - GetTickCount()) > 0)
            WaitForSingleObject(sink->ss.sample_ev, 100);
        CHECK(sink->ss.process_count == 4, "6d reused topology delivered all 4 samples (%d)", sink->ss.process_count);
        CHECK(sink->set_clock_calls >= 2, "6d SetPresentationClock re-called on reused topology (%d)", sink->set_clock_calls);

        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    IMFMediaType_Release(mt);
}

/* ---- 7. Review-CA findings: StreamSink IMFGetService identity/lifetime, P_SINK_START/P_SEEK_STOP no-hang, SetRate override, trim_held zero-dur ---- */
static void test_review_ca_findings(void)
{
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);

    /* 7a (Finding #1): StreamSink::QI(IID_IMFGetService) COM identity + safe post-Shutdown lifetime */
    {
        MiniGrabCb cb = { { &g_mg_vtbl }, 1, 0 };
        IMFActivate *act = NULL;
        IMFMediaSink *sink = NULL;
        IMFStreamSink *ss = NULL;
        IMFGetService *gs = NULL;
        IUnknown *u_ss = NULL, *u_gs = NULL, *dummy = NULL;
        CHECK(MFCreateSampleGrabberSinkActivate(mt, &cb.iface, &act) == S_OK, "7a create activate");
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK, "7a activate sink");
        CHECK(IMFActivate_Release(act) == 0, "7a release activate");
        CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK, "7a get stream sink");

        /* Pre-shutdown COM identity: QI(ss, IMFGetService)->QI(IUnknown) == QI(ss, IUnknown) */
        CHECK(IMFStreamSink_QueryInterface(ss, &IID_IMFGetService, (void **)&gs) == S_OK && gs != NULL, "7a pre-shutdown QI IMFGetService");
        CHECK(IMFStreamSink_QueryInterface(ss, &IID_IUnknown, (void **)&u_ss) == S_OK, "7a QI ss IUnknown");
        CHECK(IMFGetService_QueryInterface(gs, &IID_IUnknown, (void **)&u_gs) == S_OK, "7a QI gs IUnknown");
        CHECK(u_ss == u_gs, "7a StreamSink/IMFGetService canonical IUnknown identity (%p == %p)", (void *)u_ss, (void *)u_gs);
        IUnknown_Release(u_gs);
        IUnknown_Release(u_ss);
        IMFGetService_Release(gs);
        gs = NULL;

        /* Shutdown + Release(sink) == 0 while ss still held; post-shutdown QI(IMFGetService) must NOT resurrect/UAF */
        CHECK(IMFMediaSink_Shutdown(sink) == S_OK, "7a Shutdown");
        ULONG sref = IMFMediaSink_Release(sink);
        CHECK(sref == 0, "7a Release(sink) == 0 with ss live (got %lu)", sref);
        CHECK(IMFStreamSink_QueryInterface(ss, &IID_IMFGetService, (void **)&gs) == S_OK && gs != NULL, "7a post-shutdown QI IMFGetService");
        HRESULT ghr = IMFGetService_GetService(gs, &MF_RATE_CONTROL_SERVICE, &IID_IUnknown, (void **)&dummy);
        CHECK(ghr == MF_E_STREAMSINK_REMOVED, "7a post-shutdown GetService == MF_E_STREAMSINK_REMOVED (0x%08lx)", (unsigned long)ghr);
        if (dummy) IUnknown_Release(dummy);
        ULONG gref = IMFGetService_Release(gs);
        CHECK(gref == 1, "7a post-shutdown Release(gs) leaves ss ref=1 (got %lu)", gref);
        ULONG ssref = IMFStreamSink_Release(ss);
        CHECK(ssref == 0, "7a final Release(ss) == 0 cleanly (got %lu)", ssref);
    }

    /* 7b (Finding #2): OnClockStart failure must NOT hang Session in P_SINK_START */
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        sink->fail_clock_start = 1;
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == S_OK,
              "7b OnClockStart E_FAIL does not hang P_SINK_START (hr=0x%08lx)", (unsigned long)st);
        IMFMediaSession_Stop(sess);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStopped, 2000, &st) == S_OK,
              "7b Stop executes cleanly after failing OnClockStart");
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 7c (Finding #3a & #3b): P_SEEK_STOP does not hang when stream listener failed OR MESourceStopped fails */
    {
        MockSource *src = create_mock_source(mt);
        src->st.fail_bge = 1;
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "7c1 initial Start");
        pv.vt = VT_I8; pv.hVal.QuadPart = 1000000;
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == S_OK,
              "7c1 seek with dead stream listener does not hang (hr=0x%08lx)", (unsigned long)st);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "7c2 initial Start");
        src->stop_fail_event = 1;
        pv.vt = VT_I8; pv.hVal.QuadPart = 1000000;
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == E_FAIL,
              "7c2 seek with failing MESourceStopped does not hang (hr=0x%08lx)", (unsigned long)st);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 7d (Finding #4): Pre-start SetRate(0.0f) overridden by SetRate(1.0f) before Start does not replay 0.0f */
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        IMFRateControl *rc = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        MFGetService((IUnknown *)sess, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc);
        CHECK(IMFRateControl_SetRate(rc, FALSE, 0.0f) == S_OK, "7d pre-start SetRate(0.0)");
        CHECK(IMFRateControl_SetRate(rc, FALSE, 1.0f) == S_OK, "7d pre-start override SetRate(1.0)");
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionRateChanged, 2000, &st) == S_OK, "7d RateChanged");
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "7d Started");
        float got_rate = -1.0f;
        IMFRateControl_GetRate(rc, NULL, &got_rate);
        CHECK(got_rate == 1.0f && sink->rate == 1.0f, "7d Start did not replay stale 0.0f (session=%.1f sink=%.1f)", got_rate, sink->rate);
        IMFRateControl_Release(rc);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 7e (Finding #6): trim_held cleared when zero-duration pre-mark-in sample is delivered directly (no out-of-order replay at EOS) */
    {
        MockSource *src = create_mock_source(mt);
        MockMft *mft = create_mock_mft(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, mft, sink, 1);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);

        src->st.prev_key_frame = 5000000;
        src->st.sample_dur = 1000000;
        src->st.zero_dur_second = 1;
        src->st.eos_after_n = 2;
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        pv.vt = VT_I8; pv.hVal.QuadPart = 10000000;
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK, "7e Started");

        /* Request 2 samples: sample 1 (5M, dur 1M) held, sample 2 (6M, dur 0) delivered directly, sample 3 -> EOS (must NOT replay 5M!) */
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        DWORD dl = GetTickCount() + 1500;
        while (sink->ss.marker_count < 1 && (LONG)(dl - GetTickCount()) > 0) Sleep(10);
        CHECK(sink->ss.marker_count == 1 && sink->ss.process_count == 1 && sink->ss.last_time == 6000000,
              "7e zero-dur sample clears trim_held (markers=%d count=%d last_time=%lld)",
              sink->ss.marker_count, sink->ss.process_count, (long long)sink->ss.last_time);

        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFTransform_Release(&mft->iface);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 7f (Review-CA #243): source EndGetEvent(MF_E_SHUTDOWN) while waiting in P_RATE_BEFORE_START unblocks cleanly */
    {
        MockSource *src = create_mock_source(mt);
        src->delay_rate_ev = 1;
        src->set_rate_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        IMFRateControl *rc = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        MFGetService((IUnknown *)sess, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc);
        CHECK(IMFRateControl_SetRate(rc, FALSE, 0.0f) == S_OK, "7f pre-start SetRate(0.0)");
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(WaitForSingleObject(src->set_rate_ev, 2000) == WAIT_OBJECT_0, "7f entered P_RATE_BEFORE_START");
        /* Force EndGetEvent -> MF_E_SHUTDOWN deterministically while waiting in P_RATE_BEFORE_START */
        src->fail_endev_shutdown = 1;
        IMFMediaEventQueue_QueueEventParamVar(src->q, MEError, &kGUID_NULL, E_FAIL, NULL);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == MF_E_INVALIDREQUEST,
              "7f source EndGetEvent(MF_E_SHUTDOWN) during P_RATE_BEFORE_START unblocked (hr=0x%08lx)", (unsigned long)st);
        CloseHandle(src->set_rate_ev);
        src->set_rate_ev = NULL;
        IMFRateControl_Release(rc);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    /* 7g (Review-CA #243): sink re-arm BeginGetEvent(MF_E_STREAMSINK_REMOVED) after valid final event preserves event AND unblocks P_SINK_START */
    {
        MockSource *src = create_mock_source(mt);
        MockSink *sink = create_mock_sink(MF_E_NOT_INITIALIZED);
        sink->delay_sink_started = 1;
        sink->clock_start_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        IMFTopology *topo = make_topo(src, NULL, sink, 0);
        IMFMediaSession *sess = NULL;
        HRESULT st = S_OK;
        MFCreateMediaSession(NULL, &sess);
        IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo);
        wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 2000, &st);
        PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
        IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
        CHECK(WaitForSingleObject(sink->clock_start_ev, 2000) == WAIT_OBJECT_0, "7g entered P_SINK_START");
        Sleep(15);
        sink->ss.rearm_fail_hr = MF_E_STREAMSINK_REMOVED;
        ResetEvent(sink->ss.sample_ev);
        IMFStreamSink_QueueEvent(&sink->ss.iface, MEStreamSinkRequestSample, &kGUID_NULL, S_OK, NULL);
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 2000, &st) == S_OK && st == S_OK,
              "7g sink re-arm MF_E_STREAMSINK_REMOVED during P_SINK_START unblocked (hr=0x%08lx)", (unsigned long)st);
        CHECK(WaitForSingleObject(sink->ss.sample_ev, 2000) == WAIT_OBJECT_0 && sink->ss.process_count == 1,
              "7g valid final MEStreamSinkRequestSample still delivered before shutdown (count=%d)", sink->ss.process_count);
        CloseHandle(sink->clock_start_ev);
        sink->clock_start_ev = NULL;
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
        IMFTopology_Release(topo);
        IMFMediaSink_Release(&sink->iface);
        IMFMediaSource_Release(&src->iface);
    }

    IMFMediaType_Release(mt);
}

int main(void)
{
    InitializeCriticalSection(&g_log_cs);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    test_end_get_event_efail();
    test_sample_grabber_stream_refcount();
    test_topoloader_no_enum_on_type_not_set();
    test_session_startup_rate_shutdown();
    test_seek_mft_trim_and_eos_race();
    test_source_shutdown_and_topology_reuse();
    test_review_ca_findings();

    CHECK(MFShutdown() == S_OK, "MFShutdown");
    DeleteCriticalSection(&g_log_cs);

    printf("test_wave_ca_mf_dinput_1439: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) puts("TEST_WAVE_CA_MF_DINPUT_1439 OK");
    return g_fail ? 1 : 0;
}
