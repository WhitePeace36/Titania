/*
 * Dual-arch regression tests for Bug Hunt 34 P1 (H34-AV-06, H34-UNIFY-05, H34-ABI-06):
 *   1. src/mfsession.cpp (H34-AV-06):
 *      - Session::shutdown_sinks scopes and releases parked EventListeners + parked
 *        IMFMediaEvents BEFORE calling guest ShutdownObject()/Shutdown() AppCalls,
 *        so SEH unwind inside guest Shutdown() never leaks stack containers or refs.
 *   2. src/winspool_ext.cpp (H34-UNIFY-05):
 *      - RegisterForPrintAsyncNotifications uses tt::try_make_shared<async_notify_reg>(),
 *        snapshots schema GUID before guest AddRef() AppCall (survives PAGE_NOACCESS),
 *        and rolls back + releases cb_if when ph_notify becomes PAGE_READONLY during AddRef().
 *      - SetJobNamedProperty uses tt::try_make_shared<stored_job_prop>() cleanly.
 *   3. src/msxml.cpp (H34-UNIFY-05):
 *      - XslTemplate::putref_stylesheet (tt::try_make_shared<CompiledSheet>),
 *        xsl_clone_node_doc & XslProcessor::addParameter guest node (tt::try_wrap_shared<xmlDoc>).
 *   4. src/taskschd_engine.cpp (H34-UNIFY-05 + H34-ABI-06):
 *      - start_action ComHandler uses tt::try_make_shared<AsyncAction>() (mode: "sched-comhandler").
 *      - engine.lock open() uses O_NOFOLLOW | O_NONBLOCK + S_ISREG (mode: "sched-tamper").
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <msxml6.h>
#include <taskschd.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H34_AV06 0xE0003406u

/* ---- Dual-arch SEH unwind helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ============================================================================
 * 1. src/mfsession.cpp (H34-AV-06): Session::shutdown_sinks SEH unwind
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateMediaSession)(IMFAttributes *, IMFMediaSession **);
typedef HRESULT (WINAPI *pfn_MFCreateTopology)(IMFTopology **);
typedef HRESULT (WINAPI *pfn_MFCreateTopologyNode)(MF_TOPOLOGY_TYPE, IMFTopologyNode **);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *pfn_MFCreateStreamDescriptor)(DWORD, DWORD, IMFMediaType **, IMFStreamDescriptor **);
typedef HRESULT (WINAPI *pfn_MFCreatePresentationDescriptor)(DWORD, IMFStreamDescriptor **, IMFPresentationDescriptor **);
typedef HRESULT (WINAPI *pfn_MFCreateEventQueue)(IMFMediaEventQueue **);

static HRESULT WINAPI stub_notimpl(void *s) { (void)s; return E_NOTIMPL; }

typedef struct MockEvent {
    IMFMediaEvent iface;
    LONG refs;
    MediaEventType type;
} MockEvent;

static HRESULT STDMETHODCALLTYPE mev_qi(IMFMediaEvent *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFMediaEvent)) {
        *o = s; IMFMediaEvent_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mev_ar(IMFMediaEvent *s) { return (ULONG)InterlockedIncrement(&((MockEvent *)s)->refs); }
static ULONG STDMETHODCALLTYPE mev_rel(IMFMediaEvent *s) { return (ULONG)InterlockedDecrement(&((MockEvent *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mev_get_type(IMFMediaEvent *s, MediaEventType *t) { *t = ((MockEvent *)s)->type; return S_OK; }
static HRESULT STDMETHODCALLTYPE mev_get_ext(IMFMediaEvent *s, GUID *g) { (void)s; memset(g, 0, sizeof *g); return S_OK; }
static HRESULT STDMETHODCALLTYPE mev_get_st(IMFMediaEvent *s, HRESULT *h) { (void)s; *h = S_OK; return S_OK; }
static HRESULT STDMETHODCALLTYPE mev_get_val(IMFMediaEvent *s, PROPVARIANT *v) { (void)s; memset(v, 0, sizeof *v); return S_OK; }
static IMFMediaEventVtbl g_mev_vtbl;

typedef struct MockMediaSink MockMediaSink;
typedef struct MockStreamSink {
    IMFStreamSink iface;
    LONG refs;
    MockMediaSink *parent;
    IMFMediaEventQueue *q;
    IMFMediaType *mt;
} MockStreamSink;

struct MockMediaSink {
    IMFMediaSink iface;
    LONG refs;
    MockStreamSink *stream;
    int throw_on_shutdown;
    LONG shutdown_calls;
    LONG ev_refs_at_shutdown;
    MockEvent *tracked_ev;
};

static HRESULT STDMETHODCALLTYPE mss_qi(IMFStreamSink *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFStreamSink)) {
        *o = s; IMFStreamSink_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mss_ar(IMFStreamSink *s) { return (ULONG)InterlockedIncrement(&((MockStreamSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE mss_rel(IMFStreamSink *s) { return (ULONG)InterlockedDecrement(&((MockStreamSink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mss_get_ev(IMFStreamSink *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStreamSink *)s)->q, f, e); }
static HRESULT STDMETHODCALLTYPE mss_beg_ev(IMFStreamSink *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockStreamSink *)s)->q, cb, st); }
static HRESULT STDMETHODCALLTYPE mss_end_ev(IMFStreamSink *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockStreamSink *)s)->q, r, e); }
static HRESULT STDMETHODCALLTYPE mss_q_ev(IMFStreamSink *s, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStreamSink *)s)->q, t, g, hr, v); }
static HRESULT STDMETHODCALLTYPE mss_get_ms(IMFStreamSink *s, IMFMediaSink **o) { *o = &((MockStreamSink *)s)->parent->iface; IMFMediaSink_AddRef(*o); return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_get_id(IMFStreamSink *s, DWORD *id) { (void)s; *id = 0; return S_OK; }
typedef struct MockMTH {
    IMFMediaTypeHandler iface;
    LONG refs;
    IMFMediaType *mt;
} MockMTH;
static HRESULT STDMETHODCALLTYPE mmth_qi(IMFMediaTypeHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaTypeHandler)) { *o = s; IMFMediaTypeHandler_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mmth_ar(IMFMediaTypeHandler *s) { return (ULONG)InterlockedIncrement(&((MockMTH *)s)->refs); }
static ULONG STDMETHODCALLTYPE mmth_rel(IMFMediaTypeHandler *s)
{
    MockMTH *m = (MockMTH *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (!r) { if (m->mt) IMFMediaType_Release(m->mt); free(m); }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE mmth_is_sup(IMFMediaTypeHandler *s, IMFMediaType *t, IMFMediaType **c) { (void)s; (void)t; if (c) *c = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmth_get_cnt(IMFMediaTypeHandler *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmth_get_by_idx(IMFMediaTypeHandler *s, DWORD i, IMFMediaType **o)
{
    MockMTH *m = (MockMTH *)s;
    if (i != 0 || !m->mt) return MF_E_NO_MORE_TYPES;
    *o = m->mt; IMFMediaType_AddRef(*o); return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmth_set_cur(IMFMediaTypeHandler *s, IMFMediaType *t)
{
    MockMTH *m = (MockMTH *)s;
    if (m->mt) IMFMediaType_Release(m->mt);
    m->mt = t;
    if (t) IMFMediaType_AddRef(t);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmth_get_cur(IMFMediaTypeHandler *s, IMFMediaType **o)
{
    MockMTH *m = (MockMTH *)s;
    if (!m->mt) return MF_E_NOT_INITIALIZED;
    *o = m->mt; IMFMediaType_AddRef(*o); return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmth_get_maj(IMFMediaTypeHandler *s, GUID *g) { (void)s; *g = MFMediaType_Audio; return S_OK; }
static IMFMediaTypeHandlerVtbl g_mmth_vtbl = {
    mmth_qi, mmth_ar, mmth_rel, mmth_is_sup, mmth_get_cnt, mmth_get_by_idx, mmth_set_cur, mmth_get_cur, mmth_get_maj
};
static HRESULT STDMETHODCALLTYPE mss_get_mth(IMFStreamSink *s, IMFMediaTypeHandler **o)
{
    MockStreamSink *m = (MockStreamSink *)s;
    MockMTH *h = (MockMTH *)calloc(1, sizeof(*h));
    if (!h) return E_OUTOFMEMORY;
    h->iface.lpVtbl = &g_mmth_vtbl;
    h->refs = 1;
    h->mt = m->mt;
    if (h->mt) IMFMediaType_AddRef(h->mt);
    *o = &h->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mss_proc(IMFStreamSink *s, IMFSample *smp) { (void)s; (void)smp; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_marker(IMFStreamSink *s, MFSTREAMSINK_MARKER_TYPE t, const PROPVARIANT *mv, const PROPVARIANT *cv) { (void)s; (void)t; (void)mv; (void)cv; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_flush(IMFStreamSink *s) { (void)s; return S_OK; }
static IMFStreamSinkVtbl g_mss_vtbl = {
    mss_qi, mss_ar, mss_rel, mss_get_ev, mss_beg_ev, mss_end_ev, mss_q_ev,
    mss_get_ms, mss_get_id, mss_get_mth, mss_proc, mss_marker, mss_flush
};

static HRESULT STDMETHODCALLTYPE msk_qi(IMFMediaSink *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaSink)) {
        *o = s; IMFMediaSink_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE msk_ar(IMFMediaSink *s) { return (ULONG)InterlockedIncrement(&((MockMediaSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE msk_rel(IMFMediaSink *s) { return (ULONG)InterlockedDecrement(&((MockMediaSink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msk_chars(IMFMediaSink *s, DWORD *c) { (void)s; *c = MEDIASINK_FIXED_STREAMS; return S_OK; }
static HRESULT STDMETHODCALLTYPE msk_add(IMFMediaSink *s, DWORD id, IMFMediaType *mt, IMFStreamSink **o) { (void)s; (void)id; (void)mt; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msk_rem(IMFMediaSink *s, DWORD id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msk_cnt(IMFMediaSink *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE msk_by_idx(IMFMediaSink *s, DWORD i, IMFStreamSink **o)
{
    MockMediaSink *m = (MockMediaSink *)s;
    if (i != 0) return MF_E_INVALIDINDEX;
    *o = &m->stream->iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT STDMETHODCALLTYPE msk_by_id(IMFMediaSink *s, DWORD id, IMFStreamSink **o)
{
    MockMediaSink *m = (MockMediaSink *)s;
    if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
    *o = &m->stream->iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT STDMETHODCALLTYPE msk_set_clk(IMFMediaSink *s, IMFPresentationClock *c) { (void)s; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE msk_get_clk(IMFMediaSink *s, IMFPresentationClock **c) { (void)s; *c = NULL; return MF_E_NO_CLOCK; }
static HRESULT STDMETHODCALLTYPE msk_shutdown(IMFMediaSink *s)
{
    MockMediaSink *m = (MockMediaSink *)s;
    InterlockedIncrement(&m->shutdown_calls);
    if (m->tracked_ev)
        m->ev_refs_at_shutdown = InterlockedCompareExchange(&m->tracked_ev->refs, 0, 0);
    if (m->throw_on_shutdown) {
        m->throw_on_shutdown = 0;
        RaiseException(EXC_H34_AV06, 0, 0, NULL);
    }
    if (m->stream && m->stream->q) IMFMediaEventQueue_Shutdown(m->stream->q);
    return S_OK;
}
static IMFMediaSinkVtbl g_msk_vtbl = {
    msk_qi, msk_ar, msk_rel, msk_chars, msk_add, msk_rem,
    msk_cnt, msk_by_idx, msk_by_id, msk_set_clk, msk_get_clk, msk_shutdown
};

typedef struct MockMediaSource MockMediaSource;
typedef struct MockMediaStream {
    IMFMediaStream iface;
    LONG refs;
    MockMediaSource *src;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
} MockMediaStream;

struct MockMediaSource {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    MockMediaStream *stream;
};

static HRESULT STDMETHODCALLTYPE mst_qi(IMFMediaStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaStream)) {
        *o = s; IMFMediaStream_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mst_ar(IMFMediaStream *s) { return (ULONG)InterlockedIncrement(&((MockMediaStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mst_rel(IMFMediaStream *s) { return (ULONG)InterlockedDecrement(&((MockMediaStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mst_get_ev(IMFMediaStream *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockMediaStream *)s)->q, f, e); }
static HRESULT STDMETHODCALLTYPE mst_beg_ev(IMFMediaStream *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockMediaStream *)s)->q, cb, st); }
static HRESULT STDMETHODCALLTYPE mst_end_ev(IMFMediaStream *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockMediaStream *)s)->q, r, e); }
static HRESULT STDMETHODCALLTYPE mst_q_ev(IMFMediaStream *s, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockMediaStream *)s)->q, t, g, hr, v); }
static HRESULT STDMETHODCALLTYPE mst_get_src(IMFMediaStream *s, IMFMediaSource **o) { *o = &((MockMediaStream *)s)->src->iface; IMFMediaSource_AddRef(*o); return S_OK; }
static HRESULT STDMETHODCALLTYPE mst_get_sd(IMFMediaStream *s, IMFStreamDescriptor **o) { *o = ((MockMediaStream *)s)->sd; IMFStreamDescriptor_AddRef(*o); return S_OK; }
static HRESULT STDMETHODCALLTYPE mst_req(IMFMediaStream *s, IUnknown *tok) { (void)s; (void)tok; return S_OK; }
static IMFMediaStreamVtbl g_mst_vtbl = {
    mst_qi, mst_ar, mst_rel, mst_get_ev, mst_beg_ev, mst_end_ev, mst_q_ev,
    mst_get_src, mst_get_sd, mst_req
};

static HRESULT STDMETHODCALLTYPE msrc_qi(IMFMediaSource *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        *o = s; IMFMediaSource_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE msrc_ar(IMFMediaSource *s) { return (ULONG)InterlockedIncrement(&((MockMediaSource *)s)->refs); }
static ULONG STDMETHODCALLTYPE msrc_rel(IMFMediaSource *s) { return (ULONG)InterlockedDecrement(&((MockMediaSource *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msrc_get_ev(IMFMediaSource *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockMediaSource *)s)->q, f, e); }
static HRESULT STDMETHODCALLTYPE msrc_beg_ev(IMFMediaSource *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockMediaSource *)s)->q, cb, st); }
static HRESULT STDMETHODCALLTYPE msrc_end_ev(IMFMediaSource *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockMediaSource *)s)->q, r, e); }
static HRESULT STDMETHODCALLTYPE msrc_q_ev(IMFMediaSource *s, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockMediaSource *)s)->q, t, g, hr, v); }
static HRESULT STDMETHODCALLTYPE msrc_chars(IMFMediaSource *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE msrc_cpd(IMFMediaSource *s, IMFPresentationDescriptor **o) { *o = ((MockMediaSource *)s)->pd; IMFPresentationDescriptor_AddRef(*o); return S_OK; }
static HRESULT STDMETHODCALLTYPE msrc_start(IMFMediaSource *s, IMFPresentationDescriptor *pd, const GUID *tf, const PROPVARIANT *pos)
{
    MockMediaSource *m = (MockMediaSource *)s;
    static const GUID k_null = { 0 };
    (void)pd; (void)tf; (void)pos;
    PROPVARIANT v;
    memset(&v, 0, sizeof v);
    IMFMediaEventQueue_QueueEventParamVar(m->q, MESourceStarted, &k_null, S_OK, &v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)&m->stream->iface;
    IMFMediaEventQueue_QueueEventParamVar(m->q, MENewStream, &k_null, S_OK, &v);
    memset(&v, 0, sizeof v);
    IMFMediaEventQueue_QueueEventParamVar(m->stream->q, MEStreamStarted, &k_null, S_OK, &v);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_stop(IMFMediaSource *s)
{
    MockMediaSource *m = (MockMediaSource *)s;
    static const GUID k_null = { 0 };
    PROPVARIANT v;
    memset(&v, 0, sizeof v);
    IMFMediaEventQueue_QueueEventParamVar(m->q, MESourceStopped, &k_null, S_OK, &v);
    IMFMediaEventQueue_QueueEventParamVar(m->stream->q, MEStreamStopped, &k_null, S_OK, &v);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_pause(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE msrc_shut(IMFMediaSource *s) { (void)s; return S_OK; }
static IMFMediaSourceVtbl g_msrc_vtbl = {
    msrc_qi, msrc_ar, msrc_rel, msrc_get_ev, msrc_beg_ev, msrc_end_ev, msrc_q_ev,
    msrc_chars, msrc_cpd, msrc_start, msrc_stop, msrc_pause, msrc_shut
};

static int wait_session_ev(IMFMediaSession *sess, MediaEventType want, DWORD ms, HRESULT *out_st)
{
    DWORD end = GetTickCount() + ms;
    while ((LONG)(end - GetTickCount()) > 0) {
        IMFMediaEvent *ev = NULL;
        HRESULT hr = IMFMediaSession_GetEvent(sess, MF_EVENT_FLAG_NO_WAIT, &ev);
        if (hr == S_OK && ev) {
            MediaEventType t = 0;
            HRESULT st = S_OK;
            IMFMediaEvent_GetType(ev, &t);
            IMFMediaEvent_GetStatus(ev, &st);
            IMFMediaEvent_Release(ev);
            if (t == want) { if (out_st) *out_st = st; return 1; }
        } else {
            Sleep(5);
        }
    }
    return 0;
}

static void sess_shutdown_thunk(void *p) { IMFMediaSession_Shutdown((IMFMediaSession *)p); }

static void test_mfsession_av06(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    CHECK(hmf && hmfplat, "load mf.dll / mfplat.dll");
    if (!hmf || !hmfplat) return;

    pfn_MFStartup pMFStartup = (pfn_MFStartup)(void *)GetProcAddress(hmfplat, "MFStartup");
    pfn_MFShutdown pMFShutdown = (pfn_MFShutdown)(void *)GetProcAddress(hmfplat, "MFShutdown");
    pfn_MFCreateMediaSession pCreateSess = (pfn_MFCreateMediaSession)(void *)GetProcAddress(hmf, "MFCreateMediaSession");
    pfn_MFCreateTopology pCreateTopo = (pfn_MFCreateTopology)(void *)GetProcAddress(hmf, "MFCreateTopology");
    pfn_MFCreateTopologyNode pCreateNode = (pfn_MFCreateTopologyNode)(void *)GetProcAddress(hmf, "MFCreateTopologyNode");
    pfn_MFCreateMediaType pCreateMT = (pfn_MFCreateMediaType)(void *)GetProcAddress(hmfplat, "MFCreateMediaType");
    pfn_MFCreateStreamDescriptor pCreateSD = (pfn_MFCreateStreamDescriptor)(void *)GetProcAddress(hmfplat, "MFCreateStreamDescriptor");
    pfn_MFCreatePresentationDescriptor pCreatePD = (pfn_MFCreatePresentationDescriptor)(void *)GetProcAddress(hmfplat, "MFCreatePresentationDescriptor");
    pfn_MFCreateEventQueue pCreateEQ = (pfn_MFCreateEventQueue)(void *)GetProcAddress(hmfplat, "MFCreateEventQueue");
    CHECK(pMFStartup && pMFShutdown && pCreateSess && pCreateTopo && pCreateNode && pCreateMT && pCreateSD && pCreatePD && pCreateEQ, "resolve MF exports");
    if (!pMFStartup || !pMFShutdown || !pCreateSess || !pCreateTopo || !pCreateNode || !pCreateMT || !pCreateSD || !pCreatePD || !pCreateEQ) return;

    void **vp = (void **)&g_mev_vtbl;
    for (size_t i = 0; i < sizeof(g_mev_vtbl) / sizeof(void *); i++) vp[i] = (void *)stub_notimpl;
    g_mev_vtbl.QueryInterface = mev_qi;
    g_mev_vtbl.AddRef = mev_ar;
    g_mev_vtbl.Release = mev_rel;
    g_mev_vtbl.GetType = mev_get_type;
    g_mev_vtbl.GetExtendedType = mev_get_ext;
    g_mev_vtbl.GetStatus = mev_get_st;
    g_mev_vtbl.GetValue = mev_get_val;

    CHECK(SUCCEEDED(pMFStartup(MF_VERSION, MFSTARTUP_FULL)), "MFStartup");

    IMFMediaType *mt = NULL;
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    pCreateMT(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 192000);
    pCreateSD(0, 1, &mt, &sd);
    IMFMediaTypeHandler *mth = NULL;
    if (SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth))) {
        IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
        IMFMediaTypeHandler_Release(mth);
    }
    pCreatePD(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    MockEvent parked_ev;
    memset(&parked_ev, 0, sizeof parked_ev);
    parked_ev.iface.lpVtbl = &g_mev_vtbl;
    parked_ev.refs = 1;
    parked_ev.type = MEStreamSinkRequestSample;

    MockMediaStream mstream = { { &g_mst_vtbl }, 1, NULL, NULL, sd };
    MockMediaSource msrc = { { &g_msrc_vtbl }, 1, NULL, pd, &mstream };
    mstream.src = &msrc;
    pCreateEQ(&mstream.q);
    pCreateEQ(&msrc.q);

    MockStreamSink msinks = { { &g_mss_vtbl }, 1, NULL, NULL, mt };
    MockMediaSink msink = { { &g_msk_vtbl }, 1, &msinks, 1, 0, -1, &parked_ev };
    msinks.parent = &msink;
    pCreateEQ(&msinks.q);

    IMFMediaSession *sess = NULL;
    CHECK(SUCCEEDED(pCreateSess(NULL, &sess)) && sess, "MFCreateMediaSession");
    if (sess) {
        IMFTopology *topo = NULL;
        IMFTopologyNode *sn = NULL, *on = NULL;
        pCreateTopo(&topo);
        pCreateNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        pCreateNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&msrc.iface);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        IMFTopologyNode_SetObject(on, (IUnknown *)&msinks.iface);
        IMFTopology_AddNode(topo, sn);
        IMFTopology_AddNode(topo, on);
        IMFTopologyNode_ConnectOutput(sn, 0, on, 0);

        HRESULT hr = IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_IMMEDIATE, topo);
        CHECK(SUCCEEDED(hr), "SetTopology hr=0x%08lx", (unsigned long)hr);
        HRESULT ev_st = E_FAIL;
        CHECK(wait_session_ev(sess, MESessionTopologySet, 2000, &ev_st) && SUCCEEDED(ev_st),
              "MESessionTopologySet status=0x%08lx", (unsigned long)ev_st);

        /* Start attaches sinks and arms EventListener on msinks, then Close parks it in parked_ */
        static const GUID k_guid_null = { 0 };
        PROPVARIANT v_start;
        memset(&v_start, 0, sizeof v_start);
        hr = IMFMediaSession_Start(sess, &k_guid_null, &v_start);
        CHECK(SUCCEEDED(hr), "Session::Start hr=0x%08lx", (unsigned long)hr);
        CHECK(wait_session_ev(sess, MESessionStarted, 2000, NULL), "MESessionStarted");

        hr = IMFMediaSession_Close(sess);
        CHECK(SUCCEEDED(hr), "Session::Close hr=0x%08lx", (unsigned long)hr);
        CHECK(wait_session_ev(sess, MESessionClosed, 2000, NULL), "MESessionClosed");

        /* Queue a custom MEStreamSinkRequestSample so the parked listener buffers it in parked_events
         * (event queue releases its ref after EndGetEvent, leaving parked_events holding refs == 2). */
        IMFMediaEventQueue_QueueEvent(msinks.q, &parked_ev.iface);
        Sleep(80);
        CHECK(InterlockedCompareExchange(&parked_ev.refs, 0, 0) >= 2, "parked_ev captured by parked listener (refs=%ld)", (long)parked_ev.refs);

        /* Shutdown triggers Session::shutdown_sinks(): drop/drop_ev must be released & destroyed BEFORE msink->Shutdown() throws SEH */
        struct seh_node sn_seh = { 0, 0 };
        int caught = seh_call(sess_shutdown_thunk, sess, &sn_seh);
        CHECK(caught == 1 && sn_seh.code == EXC_H34_AV06, "Session::Shutdown SEH caught=%d code=0x%08lx", caught, (unsigned long)sn_seh.code);
        CHECK(msink.shutdown_calls == 1, "msink.shutdown_calls=%ld", (long)msink.shutdown_calls);
        CHECK(msink.ev_refs_at_shutdown == 1, "parked_ev released before Shutdown AppCall (ev_refs=%ld)", (long)msink.ev_refs_at_shutdown);

        /* Shut down event queues so any pending BeginGetEvent finishes before stack objects vanish */
        IMFMediaEventQueue_Shutdown(msinks.q);
        IMFMediaEventQueue_Shutdown(mstream.q);
        IMFMediaEventQueue_Shutdown(msrc.q);

        IMFTopologyNode_Release(sn);
        IMFTopologyNode_Release(on);
        IMFTopology_Release(topo);
        IMFMediaSession_Release(sess);

        for (int i = 0; i < 50 && InterlockedCompareExchange(&msink.refs, 0, 0) > 1; i++) Sleep(5);
        CHECK(InterlockedCompareExchange(&parked_ev.refs, 0, 0) == 1, "parked_ev refs balanced (%ld)", (long)parked_ev.refs);
        CHECK(InterlockedCompareExchange(&msink.refs, 0, 0) == 1, "msink refs balanced (%ld)", (long)msink.refs);
    }

    IMFMediaEventQueue_Release(msinks.q);
    IMFMediaEventQueue_Release(mstream.q);
    IMFMediaEventQueue_Release(msrc.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
    pMFShutdown();
}

/* ============================================================================
 * 2. src/winspool_ext.cpp (H34-UNIFY-05): RegisterForPrintAsyncNotifications + SetJobNamedProperty
 * ============================================================================ */
typedef struct IPrintAsyncNotifyCallback_t IPrintAsyncNotifyCallback_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPrintAsyncNotifyCallback_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IPrintAsyncNotifyCallback_t *);
    ULONG (WINAPI *Release)(IPrintAsyncNotifyCallback_t *);
    HRESULT (WINAPI *OnEventNotify)(IPrintAsyncNotifyCallback_t *, void *, void *);
    HRESULT (WINAPI *ChannelClosed)(IPrintAsyncNotifyCallback_t *, void *, void *);
} IPrintAsyncNotifyCallback_vtbl;
struct IPrintAsyncNotifyCallback_t { const IPrintAsyncNotifyCallback_vtbl *lpVtbl; };

typedef struct MockAsyncCb {
    IPrintAsyncNotifyCallback_t iface;
    LONG refs;
    void *protect_addr;
    DWORD protect_flags;
} MockAsyncCb;

static HRESULT WINAPI macb_qi(IPrintAsyncNotifyCallback_t *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s; s->lpVtbl->AddRef(s); return S_OK;
}
static ULONG WINAPI macb_ar(IPrintAsyncNotifyCallback_t *s)
{
    MockAsyncCb *m = (MockAsyncCb *)s;
    if (m->protect_addr) {
        DWORD old = 0;
        VirtualProtect(m->protect_addr, 4096, m->protect_flags, &old);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI macb_rel(IPrintAsyncNotifyCallback_t *s)
{
    return (ULONG)InterlockedDecrement(&((MockAsyncCb *)s)->refs);
}
static HRESULT WINAPI macb_on_ev(IPrintAsyncNotifyCallback_t *s, void *c, void *d) { (void)s; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI macb_closed(IPrintAsyncNotifyCallback_t *s, void *c, void *d) { (void)s; (void)c; (void)d; return S_OK; }
static const IPrintAsyncNotifyCallback_vtbl g_macb_vtbl = { macb_qi, macb_ar, macb_rel, macb_on_ev, macb_closed };

typedef struct {
    DWORD ePropertyType;
    union {
        BYTE propertyByte;
        LONG propertyInt32;
        LONGLONG propertyInt64;
        LPWSTR propertyString;
        struct { DWORD cbBuf; void *pBuf; } propertyBlob;
    } value;
} PRINT_PROP_VAL_;
typedef struct {
    LPWSTR propertyName;
    PRINT_PROP_VAL_ propertyValue;
} PRINT_NAMED_PROP_;

static void test_winspool_unify05(void)
{
    HMODULE ws = LoadLibraryA("winspool.drv");
    CHECK(ws != NULL, "load winspool.drv");
    if (!ws) return;

    typedef LONG (WINAPI *reg_t)(LPCWSTR, const GUID *, DWORD, DWORD, void *, HANDLE *);
    typedef LONG (WINAPI *unreg_t)(HANDLE);
    typedef BOOL (WINAPI *op_t)(LPWSTR, LPHANDLE, void *);
    typedef BOOL (WINAPI *cp_t)(HANDLE);
    typedef BOOL (WINAPI *gdp_t)(LPWSTR, LPDWORD);
    typedef DWORD (WINAPI *sj_t)(HANDLE, DWORD, const PRINT_NAMED_PROP_ *);
    typedef DWORD (WINAPI *gj_t)(HANDLE, DWORD, LPCWSTR, PRINT_PROP_VAL_ *);
    typedef DWORD (WINAPI *dj_t)(HANDLE, DWORD, LPCWSTR);
    typedef void (WINAPI *fp_t)(PRINT_PROP_VAL_ *);

    reg_t pReg = (reg_t)(void *)GetProcAddress(ws, "RegisterForPrintAsyncNotifications");
    unreg_t pUnreg = (unreg_t)(void *)GetProcAddress(ws, "UnRegisterForPrintAsyncNotifications");
    op_t pOP = (op_t)(void *)GetProcAddress(ws, "OpenPrinterW");
    cp_t pCP = (cp_t)(void *)GetProcAddress(ws, "ClosePrinter");
    gdp_t pGDP = (gdp_t)(void *)GetProcAddress(ws, "GetDefaultPrinterW");
    sj_t pSJ = (sj_t)(void *)GetProcAddress(ws, "SetJobNamedProperty");
    gj_t pGJ = (gj_t)(void *)GetProcAddress(ws, "GetJobNamedPropertyValue");
    dj_t pDJ = (dj_t)(void *)GetProcAddress(ws, "DeleteJobNamedProperty");
    fp_t pFP = (fp_t)(void *)GetProcAddress(ws, "FreePrintPropertyValue");
    CHECK(pReg && pUnreg && pOP && pCP && pGDP && pSJ && pGJ && pDJ && pFP, "resolve winspool exports");
    if (!pReg || !pUnreg || !pOP || !pCP || !pGDP || !pSJ || !pGJ || !pDJ || !pFP) return;

    GUID schema = { 0x12345678, 0x1122, 0x3344, { 1, 2, 3, 4, 5, 6, 7, 8 } };

    /* 2a. Normal Register/UnRegister */
    MockAsyncCb cb1 = { { &g_macb_vtbl }, 1, NULL, 0 };
    HANDLE h1 = NULL;
    LONG hr = pReg(L"TestPrinter", &schema, 0, 0, &cb1.iface, &h1);
    CHECK(hr == 0 && h1 != NULL, "RegisterForPrintAsyncNotifications normal hr=0x%08lx", (unsigned long)hr);
    CHECK(cb1.refs == 2, "cb1 AddRef'd (%ld)", (long)cb1.refs);
    if (h1) {
        CHECK(pUnreg(h1) == 0, "UnRegisterForPrintAsyncNotifications normal");
        CHECK(cb1.refs == 1, "cb1 released on unregister (%ld)", (long)cb1.refs);
    }

    /* 2b. AddRef() flips schema page to PAGE_NOACCESS -> must still succeed (snapshotted before AppCall) */
    GUID *pg_schema = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg_schema != NULL, "VirtualAlloc schema page");
    if (pg_schema) {
        *pg_schema = schema;
        MockAsyncCb cb2 = { { &g_macb_vtbl }, 1, pg_schema, PAGE_NOACCESS };
        HANDLE h2 = NULL;
        hr = pReg(NULL, pg_schema, 0, 0, &cb2.iface, &h2);
        CHECK(hr == 0 && h2 != NULL, "Register survives schema PAGE_NOACCESS during AddRef hr=0x%08lx", (unsigned long)hr);
        if (h2) CHECK(pUnreg(h2) == 0, "UnRegister cb2");
        CHECK(cb2.refs == 1, "cb2 refs balanced (%ld)", (long)cb2.refs);
        VirtualFree(pg_schema, 0, MEM_RELEASE);
    }

    /* 2c. AddRef() flips ph_notify page to PAGE_READONLY -> must return E_INVALIDARG and rollback + release cb */
    HANDLE *pg_out = (HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg_out != NULL, "VirtualAlloc ph_notify page");
    if (pg_out) {
        MockAsyncCb cb3 = { { &g_macb_vtbl }, 1, pg_out, PAGE_READONLY };
        hr = pReg(NULL, &schema, 0, 0, &cb3.iface, pg_out);
        CHECK(hr == (LONG)0x80070057, "Register returns E_INVALIDARG on ph_notify PAGE_READONLY hr=0x%08lx", (unsigned long)hr);
        CHECK(cb3.refs == 1, "cb3 released on rollback (refs=%ld)", (long)cb3.refs);
        VirtualFree(pg_out, 0, MEM_RELEASE);
    }

    /* 2d. SetJobNamedProperty / GetJobNamedPropertyValue / DeleteJobNamedProperty roundtrip */
    WCHAR prn[256];
    DWORD prn_cch = 256;
    if (pGDP(prn, &prn_cch)) {
        HANDLE hp = NULL;
        if (pOP(prn, &hp, NULL) && hp) {
            PRINT_NAMED_PROP_ np;
            memset(&np, 0, sizeof np);
            np.propertyName = (LPWSTR)L"H34PropStr";
            np.propertyValue.ePropertyType = 1; /* string */
            np.propertyValue.value.propertyString = (LPWSTR)L"HelloTryShared";
            CHECK(pSJ(hp, 42, &np) == ERROR_SUCCESS, "SetJobNamedProperty string");

            PRINT_PROP_VAL_ out;
            memset(&out, 0, sizeof out);
            CHECK(pGJ(hp, 42, L"H34PropStr", &out) == ERROR_SUCCESS, "GetJobNamedPropertyValue string");
            CHECK(out.ePropertyType == 1 && out.value.propertyString && wcscmp(out.value.propertyString, L"HelloTryShared") == 0,
                  "SetJobNamedProperty string value match");
            pFP(&out);

            BYTE blob[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
            memset(&np, 0, sizeof np);
            np.propertyName = (LPWSTR)L"H34PropBlob";
            np.propertyValue.ePropertyType = 6;
            np.propertyValue.value.propertyBlob.cbBuf = 4;
            np.propertyValue.value.propertyBlob.pBuf = blob;
            CHECK(pSJ(hp, 42, &np) == ERROR_SUCCESS, "SetJobNamedProperty blob");
            memset(&out, 0, sizeof out);
            CHECK(pGJ(hp, 42, L"H34PropBlob", &out) == ERROR_SUCCESS, "GetJobNamedPropertyValue blob");
            CHECK(out.ePropertyType == 6 && out.value.propertyBlob.cbBuf == 4 &&
                  memcmp(out.value.propertyBlob.pBuf, blob, 4) == 0, "SetJobNamedProperty blob value match");
            pFP(&out);

            CHECK(pDJ(hp, 42, L"H34PropStr") == ERROR_SUCCESS, "DeleteJobNamedProperty str");
            CHECK(pDJ(hp, 42, L"H34PropBlob") == ERROR_SUCCESS, "DeleteJobNamedProperty blob");
            pCP(hp);
        } else {
            CHECK(0, "OpenPrinterW default printer failed");
        }
    }
}

/* ============================================================================
 * 3. src/msxml.cpp (H34-UNIFY-05): CompiledSheet + xmlDoc try_make_shared/try_wrap_shared
 * ============================================================================ */
typedef struct GuestDomNode {
    IXMLDOMNode iface;
    LONG refs;
    const WCHAR *xml;
} GuestDomNode;

static HRESULT STDMETHODCALLTYPE gdn_qi(IXMLDOMNode *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IXMLDOMNode)) {
        *o = s; IXMLDOMNode_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE gdn_ar(IXMLDOMNode *s) { return (ULONG)InterlockedIncrement(&((GuestDomNode *)s)->refs); }
static ULONG STDMETHODCALLTYPE gdn_rel(IXMLDOMNode *s) { return (ULONG)InterlockedDecrement(&((GuestDomNode *)s)->refs); }
static HRESULT STDMETHODCALLTYPE gdn_get_xml(IXMLDOMNode *s, BSTR *out)
{
    if (!out) return E_INVALIDARG;
    *out = SysAllocString(((GuestDomNode *)s)->xml);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static IXMLDOMNodeVtbl g_gdn_vtbl;

static void test_msxml_unify05(void)
{
    void **vp = (void **)&g_gdn_vtbl;
    for (size_t i = 0; i < sizeof(g_gdn_vtbl) / sizeof(void *); i++) vp[i] = (void *)stub_notimpl;
    g_gdn_vtbl.QueryInterface = gdn_qi;
    g_gdn_vtbl.AddRef = gdn_ar;
    g_gdn_vtbl.Release = gdn_rel;
    g_gdn_vtbl.get_xml = gdn_get_xml;

    IXMLDOMDocument2 *ft = NULL, *doc = NULL, *pdoc = NULL;
    IXSLTemplate *tpl = NULL;
    IXSLProcessor *proc = NULL;
    VARIANT_BOOL ok = VARIANT_FALSE;

    CHECK(CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&ft) == S_OK && ft, "FreeThreadedDOMDocument60");
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc, "DOMDocument60");
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&pdoc) == S_OK && pdoc, "param DOMDocument60");
    CHECK(CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl) == S_OK && tpl, "XSLTemplate60");
    if (!ft || !doc || !pdoc || !tpl) goto done;

    BSTR xsl_b = SysAllocString(
        L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"
        L"<xsl:output method=\"xml\" omit-xml-declaration=\"yes\"/>"
        L"<xsl:param name=\"p1\"/><xsl:param name=\"p2\"/>"
        L"<xsl:template match=\"/\"><r><in><xsl:value-of select=\"/root\"/></in>"
        L"<n><xsl:value-of select=\"$p1/a\"/></n>"
        L"<g><xsl:value-of select=\"$p2\"/></g></r></xsl:template>"
        L"</xsl:stylesheet>");
    BSTR xml_b = SysAllocString(L"<root>hello</root>");
    BSTR pxml_b = SysAllocString(L"<a>native</a>");
    CHECK(IXMLDOMDocument2_loadXML(ft, xsl_b, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML xsl");
    CHECK(IXMLDOMDocument2_loadXML(doc, xml_b, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML doc");
    CHECK(IXMLDOMDocument2_loadXML(pdoc, pxml_b, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML pdoc");
    SysFreeString(xsl_b); SysFreeString(xml_b); SysFreeString(pxml_b);

    /* Exercises tt::try_make_shared<CompiledSheet>(c) */
    CHECK(IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)ft) == S_OK, "putref_stylesheet");
    CHECK(IXSLTemplate_createProcessor(tpl, &proc) == S_OK && proc, "createProcessor");
    if (!proc) goto done;

    VARIANT v;
    VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)doc;
    CHECK(IXSLProcessor_put_input(proc, v) == S_OK, "put_input");

    /* Native IXMLDOMNode param -> exercises xsl_clone_node_doc -> tt::try_wrap_shared<xmlDoc> */
    BSTR n1 = SysAllocString(L"p1");
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)pdoc;
    CHECK(IXSLProcessor_addParameter(proc, n1, v, NULL) == S_OK, "addParameter native");
    SysFreeString(n1);

    /* Guest IXMLDOMNode param -> exercises clone_one_node -> tt::try_wrap_shared<xmlDoc> */
    GuestDomNode gn = { { &g_gdn_vtbl }, 1, L"<b>guest</b>" };
    BSTR n2 = SysAllocString(L"p2");
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)&gn.iface;
    CHECK(IXSLProcessor_addParameter(proc, n2, v, NULL) == S_OK, "addParameter guest");
    SysFreeString(n2);
    CHECK(gn.refs == 1, "guest node refs balanced (%ld)", (long)gn.refs);

    CHECK(IXSLProcessor_transform(proc, &ok) == S_OK && ok == VARIANT_TRUE, "transform");
    VARIANT out;
    VariantInit(&out);
    CHECK(IXSLProcessor_get_output(proc, &out) == S_OK && out.vt == VT_BSTR && out.bstrVal != NULL, "get_output");
    if (out.vt == VT_BSTR && out.bstrVal) {
        CHECK(wcscmp(out.bstrVal, L"<r><in>hello</in><n>native</n><g>guest</g></r>") == 0,
              "XSLT output mismatch: %ls", out.bstrVal);
    }
    VariantClear(&out);

done:
    if (proc) IXSLProcessor_Release(proc);
    if (tpl) IXSLTemplate_Release(tpl);
    if (pdoc) IXMLDOMDocument2_Release(pdoc);
    if (doc) IXMLDOMDocument2_Release(doc);
    if (ft) IXMLDOMDocument2_Release(ft);
}

/* ============================================================================
 * 4. src/taskschd_engine.cpp (H34-UNIFY-05 + H34-ABI-06)
 * ============================================================================ */
static void test_taskschd_comhandler(void)
{
    ITaskService *svc = NULL;
    ITaskFolder *root = NULL;
    IRegisteredTask *task = NULL;
    IRunningTask *run = NULL;
    VARIANT vnull;
    VariantInit(&vnull);

    CHECK(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc) == S_OK && svc, "CLSID_TaskScheduler");
    if (!svc) return;
    CHECK(ITaskService_Connect(svc, vnull, vnull, vnull, vnull) == S_OK, "ITaskService::Connect");
    BSTR rb = SysAllocString(L"\\");
    CHECK(ITaskService_GetFolder(svc, rb, &root) == S_OK && root, "GetFolder(\\)");
    SysFreeString(rb);
    if (!root) goto out;

    BSTR path = SysAllocString(L"\\H34ComHandlerTask");
    BSTR xml = SysAllocString(
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        L"  <Settings><ExecutionTimeLimit>PT1M</ExecutionTimeLimit></Settings>\r\n"
        L"  <Actions Context=\"Author\"><ComHandler>"
        L"    <ClassId>{11111111-2222-3333-4444-555555555555}</ClassId>"
        L"    <Data>h34</Data>"
        L"  </ComHandler></Actions>\r\n"
        L"</Task>\r\n");
    HRESULT hr = ITaskFolder_RegisterTask(root, path, xml, TASK_CREATE_OR_UPDATE, vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &task);
    SysFreeString(xml);
    CHECK(hr == S_OK && task, "RegisterTask ComHandler hr=0x%08lx", (unsigned long)hr);
    if (task) {
        /* Exercises taskschd_engine.cpp start_action -> tt::try_make_shared<AsyncAction>() */
        hr = IRegisteredTask_Run(task, vnull, &run);
        CHECK(hr == S_OK && run, "Run ComHandler hr=0x%08lx", (unsigned long)hr);
        if (run) IRunningTask_Release(run);
        LONG last = 0;
        for (int i = 0; i < 80; i++) {
            IRegisteredTask_get_LastTaskResult(task, &last);
            if ((ULONG)last == (ULONG)REGDB_E_CLASSNOTREG) break;
            Sleep(50);
        }
        CHECK((ULONG)last == (ULONG)REGDB_E_CLASSNOTREG, "ComHandler LastTaskResult=0x%08lx (want REGDB_E_CLASSNOTREG)", (unsigned long)last);
        ITaskFolder_DeleteTask(root, path, 0);
        IRegisteredTask_Release(task);
    }
    SysFreeString(path);
out:
    if (root) ITaskFolder_Release(root);
    if (svc) ITaskService_Release(svc);
}

static void test_taskschd_tamper(void)
{
    /* Called with a tampered engine.lock (symlink or FIFO): Schedule must NOT follow symlink or hang on FIFO */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE sc = OpenServiceW(scm, L"Schedule", SERVICE_START | SERVICE_QUERY_STATUS);
        if (sc) {
            BOOL ok = StartServiceW(sc, 0, NULL);
            CHECK(!ok, "StartService(Schedule) must fail on tampered engine.lock");
            CloseServiceHandle(sc);
        }
        CloseServiceHandle(scm);
    }
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    if (argc > 1 && strcmp(argv[1], "sched-tamper") == 0) {
        test_taskschd_tamper();
        CoUninitialize();
        if (g_fails == 0) printf("TEST_H34_SCHED_TAMPER OK\n");
        return g_fails ? 1 : 0;
    }
    if (argc > 1 && strcmp(argv[1], "sched-comhandler") == 0) {
        test_taskschd_comhandler();
        CoUninitialize();
        if (g_fails == 0) printf("TEST_H34_SCHED_COMHANDLER OK\n");
        return g_fails ? 1 : 0;
    }

    test_mfsession_av06();
    test_winspool_unify05();
    test_msxml_unify05();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H34_P1_AV06_U05_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H34_P1_AV06_U05_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
