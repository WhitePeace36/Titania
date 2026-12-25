/*
 * Wave BT (1439) regression test: Win11 10.0.26100 Media Foundation conformance burn-down.
 * Covers:
 *  1. MFCreateSequencerSource -> IMFMediaSourceTopologyProvider QI.
 *  2. MFCreateSimpleTypeHandler -> IsMediaTypeSupported E_INVALIDARG when MF_MT_MAJOR_TYPE missing.
 *  3. MFGetTopoNodeCurrentType -> tee node MF_TOPONODE_PRIMARYOUTPUT GUID parity.
 *  4. MFRequireProtectedEnvironment -> S_OK on deselected protected stream.
 *  5. MFCreateMPEG4MediaSink -> IMFGetService QI, non-clobbering error out-params, direct type ref.
 *  6. PresentationClock -> no duplicate OnClockStart for time-source sink, initial OnClockStop on
 *     AddClockStateSink, non-system time-source IMFTimer ordering + 5ms early threshold.
 *  7. EventQueue::Shutdown -> cancels pending BeginGetEvent without invoking callback or leaking state.
 *  8. SampleGrabber -> activate count/DetachObject, live type mutation vs fixed major type,
 *     IMFRateSupport QI==GetService, TypeHandler identity/count/post-shutdown MF_E_STREAMSINK_REMOVED,
 *     Shutdown releases current type, 4 sample requests before MEStreamSinkStarted, stopped-with-clock
 *     ProcessSample S_OK, IGNORE_CLOCK IMFTimer QI & paused request behavior.
 *  9. AudioRenderer (SAR) -> mutually exclusive ENDPOINT_ROLE+ENDPOINT_ID, IMFRateSupport QI==GetService
 *     & E_NOINTERFACE for IMFRateControl & uninitialized/range parity, BLOCK_ALIGNMENT/AVG_BYTES_PER_SECOND
 *     validation, cached GetMediaTypeByIndex(0), uninitialized/stopped ClockSink errors + no-clock
 *     MEStreamSinkStarted(MF_E_NOT_INITIALIZED), IMFPresentationTimeSource tolerance/state/QI identity,
 *     scrubbing MEStreamSinkScrubSampleComplete, preroll completion on ENDOFSEGMENT,
 *     AudioRendererActivate::ShutdownObject retaining shut-down sink.
 * 10. MediaSession -> initial clock MF_E_CLOCK_NO_TIME_SOURCE & SetRate clock isolation, NULL output
 *     node object E_FAIL, CLEAR_CURRENT/ClearTopologies sink retention + Shutdown cleanup, unused
 *     stream deselection + deferred BeginGetEvent error + async thinning SetRate forwarding.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <math.h>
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
static const GUID kMF_TOPONODE_PRIMARYOUTPUT = {0x6304ef99,0x16b2,0x4ebe,{0x9d,0x67,0xe4,0xc5,0x39,0xb3,0xa2,0x59}};
static const GUID kMF_SD_PROTECTED = {0x00af2181,0xbdc2,0x423c,{0xab,0xca,0xf5,0x03,0x59,0x3b,0xc1,0x21}};
static const GUID kMF_SAMPLEGRABBERSINK_IGNORE_CLOCK = {0x0efda2c0,0x2b69,0x4e2e,{0xab,0x8d,0x46,0xdc,0xbf,0xf7,0xd2,0x5d}};
static const GUID kMF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ROLE = {0x6ba644ff,0x27c5,0x4d02,{0x98,0x87,0xc2,0x86,0x19,0xfd,0xb9,0x1b}};
static const GUID kMF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ID = {0xb10aaec3,0xef71,0x4cc3,{0xb8,0x73,0x05,0xa9,0xa0,0x8b,0x9f,0x8e}};
static const GUID kIID_IMFMediaSourceTopologyProvider = {0x0e1d6009,0xc9f3,0x442d,{0x8c,0x51,0xa4,0x2d,0x2d,0x49,0x45,0x2f}};

/* ---- helper: wait for specific MF media event ---- */
static HRESULT wait_ev(IMFMediaEventGenerator *gen, MediaEventType want, DWORD timeout_ms, HRESULT *out_status)
{
    DWORD deadline = GetTickCount() + timeout_ms;
    while ((LONG)(deadline - GetTickCount()) > 0) {
        IMFMediaEvent *ev = NULL;
        HRESULT hr = IMFMediaEventGenerator_GetEvent(gen, MF_EVENT_FLAG_NO_WAIT, &ev);
        if (hr == MF_E_NO_EVENTS_AVAILABLE) {
            Sleep(5);
            continue;
        }
        if (FAILED(hr) || !ev) return hr;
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
    return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
}

/* ---- 1. Sequencer topology provider ---- */
static void test_sequencer_topo_provider(void)
{
    IMFSequencerSource *seq = NULL;
    IUnknown *tp = NULL;
    HRESULT hr = MFCreateSequencerSource(NULL, &seq);
    CHECK(hr == S_OK && seq != NULL, "MFCreateSequencerSource hr=0x%08lx", (unsigned long)hr);
    if (!seq) return;
    hr = IUnknown_QueryInterface((IUnknown *)seq, &kIID_IMFMediaSourceTopologyProvider, (void **)&tp);
    CHECK(hr == S_OK && tp != NULL, "Sequencer QI IMFMediaSourceTopologyProvider hr=0x%08lx", (unsigned long)hr);
    if (tp) IUnknown_Release(tp);
    IUnknown_Release((IUnknown *)seq);
}

/* ---- 2. SimpleTypeHandler ---- */
static void test_simple_type_handler(void)
{
    IMFMediaTypeHandler *h = NULL;
    IMFMediaType *empty = NULL, *vid = NULL;
    HRESULT hr = MFCreateSimpleTypeHandler(&h);
    CHECK(hr == S_OK && h != NULL, "MFCreateSimpleTypeHandler hr=0x%08lx", (unsigned long)hr);
    if (!h) return;
    MFCreateMediaType(&empty);
    MFCreateMediaType(&vid);
    IMFMediaType_SetGUID(vid, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(vid, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);

    hr = IMFMediaTypeHandler_IsMediaTypeSupported(h, vid, NULL);
    CHECK(hr == MF_E_UNEXPECTED, "SimpleTypeHandler unset current hr=0x%08lx", (unsigned long)hr);
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, vid) == S_OK, "SimpleTypeHandler SetCurrentMediaType");
    hr = IMFMediaTypeHandler_IsMediaTypeSupported(h, empty, NULL);
    CHECK(hr == E_INVALIDARG, "SimpleTypeHandler missing major type hr=0x%08lx", (unsigned long)hr);
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, vid, NULL) == S_OK, "SimpleTypeHandler match");

    IMFMediaType_Release(vid);
    IMFMediaType_Release(empty);
    IMFMediaTypeHandler_Release(h);
}

/* ---- 3. MFGetTopoNodeCurrentType + MFRequireProtectedEnvironment ---- */
static void test_topo_primary_output_and_protected_env(void)
{
    IMFTopology *topo = NULL;
    IMFTopologyNode *tee = NULL, *out0 = NULL, *out1 = NULL;
    IMFMediaType *mt0 = NULL, *mt1 = NULL, *got = NULL;
    IMFStreamSink *ss0 = NULL, *ss1 = NULL;
    IMFActivate *act0 = NULL, *act1 = NULL;
    GUID sub = { 0 };

    MFCreateTopology(&topo);
    MFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE, &tee);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out0);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out1);
    MFCreateMediaType(&mt0);
    IMFMediaType_SetGUID(mt0, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt0, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    MFCreateMediaType(&mt1);
    IMFMediaType_SetGUID(mt1, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt1, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);

    /* Use sample grabber sinks so output nodes have valid stream sinks with current media types */
    typedef struct { IMFSampleGrabberSinkCallback iface; LONG ref; } DummyGrabber;
    /* Minimal sink via MFCreateAudioRenderer / grabber isn't needed if we attach simple stream sinks,
       actually sample grabber needs a callback - reuse a tiny static vtable below */
    (void)ss0; (void)ss1; (void)act0; (void)act1;

    IMFTopology_AddNode(topo, tee);
    IMFTopology_AddNode(topo, out0);
    IMFTopology_AddNode(topo, out1);
    IMFTopologyNode_ConnectOutput(tee, 0, out0, 0);
    IMFTopologyNode_ConnectOutput(tee, 1, out1, 0);
    IMFTopologyNode_SetOutputPrefType(tee, 0, mt0);
    IMFTopologyNode_SetOutputPrefType(tee, 1, mt1);
    IMFTopologyNode_SetUINT32(tee, &kMF_TOPONODE_PRIMARYOUTPUT, 1);

    HRESULT hr = MFGetTopoNodeCurrentType(tee, 0, TRUE, &got);
    CHECK(hr == S_OK && got != NULL, "MFGetTopoNodeCurrentType tee primary=1 hr=0x%08lx", (unsigned long)hr);
    if (got) {
        IMFMediaType_GetGUID(got, &MF_MT_SUBTYPE, &sub);
        CHECK(IsEqualGUID(&sub, &MFVideoFormat_NV12), "tee primary=1 subtype matches NV12");
        IMFMediaType_Release(got);
    }

    IMFMediaType_Release(mt1);
    IMFMediaType_Release(mt0);
    IMFTopologyNode_Release(out1);
    IMFTopologyNode_Release(out0);
    IMFTopologyNode_Release(tee);
    IMFTopology_Release(topo);

    /* MFRequireProtectedEnvironment on deselected protected stream */
    IMFMediaType *aud = NULL;
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    MFCreateMediaType(&aud);
    IMFMediaType_SetGUID(aud, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(aud, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    hr = MFCreateStreamDescriptor(0, 1, &aud, &sd);
    CHECK(hr == S_OK && sd != NULL, "MFCreateStreamDescriptor hr=0x%08lx", (unsigned long)hr);
    if (sd) {
        IMFStreamDescriptor_SetUINT32(sd, &kMF_SD_PROTECTED, 1);
        hr = MFCreatePresentationDescriptor(1, &sd, &pd);
        CHECK(hr == S_OK && pd != NULL, "MFCreatePresentationDescriptor hr=0x%08lx", (unsigned long)hr);
        if (pd) {
            IMFPresentationDescriptor_DeselectStream(pd, 0);
            hr = MFRequireProtectedEnvironment(pd);
            CHECK(hr == S_OK, "MFRequireProtectedEnvironment deselected protected stream hr=0x%08lx", (unsigned long)hr);
            IMFPresentationDescriptor_Release(pd);
        }
        IMFStreamDescriptor_Release(sd);
    }
    IMFMediaType_Release(aud);
}

/* ---- 4. MPEG4MediaSink ---- */
static void test_mpeg4_sink_parity(void)
{
    IMFByteStream *bs = NULL;
    IMFMediaType *vmt = NULL;
    IMFMediaSink *sink = NULL;
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"m4s", 0, path);
    HRESULT hr = MFCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, path, &bs);
    CHECK(hr == S_OK && bs != NULL, "MFCreateFile hr=0x%08lx", (unsigned long)hr);
    if (!bs) { DeleteFileW(path); return; }

    MFCreateMediaType(&vmt);
    IMFMediaType_SetGUID(vmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(vmt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(vmt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);

    hr = MFCreateMPEG4MediaSink(bs, vmt, NULL, &sink);
    CHECK(hr == S_OK && sink != NULL, "MFCreateMPEG4MediaSink hr=0x%08lx", (unsigned long)hr);
    if (sink) {
        IMFGetService *gs = NULL;
        hr = IMFMediaSink_QueryInterface(sink, &IID_IMFGetService, (void **)&gs);
        CHECK(hr == S_OK && gs != NULL, "MPEG4 sink QI IMFGetService hr=0x%08lx", (unsigned long)hr);
        if (gs) IMFGetService_Release(gs);

        /* Win11 26100 (run18 p19_sweep220 q1440.sinks.MFCreateMPEG4MediaSink.*, commit fe3d33dbe W18-18):
         * GetStreamSinkByIndex / GetStreamSinkById leave *ppStreamSink untouched on OOB error. */
        IMFStreamSink *ss = (IMFStreamSink *)(uintptr_t)0xdeadbeef;
        hr = IMFMediaSink_GetStreamSinkByIndex(sink, 99, &ss);
        CHECK(hr == MF_E_INVALIDINDEX && ss == (IMFStreamSink *)(uintptr_t)0xdeadbeef,
              "MPEG4 GetStreamSinkByIndex invalid preserves out-param hr=0x%08lx", (unsigned long)hr);
        ss = (IMFStreamSink *)(uintptr_t)0xdeadbeef;
        hr = IMFMediaSink_GetStreamSinkById(sink, 99, &ss);
        CHECK(hr == MF_E_INVALIDSTREAMNUMBER && ss == (IMFStreamSink *)(uintptr_t)0xdeadbeef,
              "MPEG4 GetStreamSinkById invalid preserves out-param hr=0x%08lx", (unsigned long)hr);
        IMFPresentationClock *clk = (IMFPresentationClock *)(uintptr_t)0xdeadbeef;
        hr = IMFMediaSink_GetPresentationClock(sink, &clk);
        CHECK(hr == MF_E_NO_CLOCK && clk == (IMFPresentationClock *)(uintptr_t)0xdeadbeef,
              "MPEG4 GetPresentationClock unset preserves out-param hr=0x%08lx", (unsigned long)hr);

        ss = NULL;
        hr = IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
        CHECK(hr == S_OK && ss != NULL, "MPEG4 GetStreamSinkByIndex(0) hr=0x%08lx", (unsigned long)hr);
        if (ss) {
            IMFMediaTypeHandler *th = NULL;
            IMFMediaType *t0 = NULL, *tc = NULL;
            IMFStreamSink_GetMediaTypeHandler(ss, &th);
            if (th) {
                IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &t0);
                IMFMediaTypeHandler_GetCurrentMediaType(th, &tc);
                CHECK(t0 != NULL && t0 == tc, "MPEG4 type handler direct ref t0=%p tc=%p", (void *)t0, (void *)tc);
                if (t0) IMFMediaType_Release(t0);
                if (tc) IMFMediaType_Release(tc);
                IMFMediaTypeHandler_Release(th);
            }
            IMFStreamSink_Release(ss);
        }
        IMFMediaSink_Shutdown(sink);
        IMFMediaSink_Release(sink);
    }
    IMFMediaType_Release(vmt);
    IMFByteStream_Close(bs);
    IMFByteStream_Release(bs);
    DeleteFileW(path);
}

/* ---- 5. PresentationClock custom non-system time source + state sinks + timer ordering ---- */
typedef struct {
    IMFPresentationTimeSource ts;
    IMFClockStateSink cs;
    LONG ref;
    volatile LONGLONG now;
    LONG start_calls;
    LONG stop_calls;
} CustomTimeSource;

static CustomTimeSource *cts_from_ts(IMFPresentationTimeSource *i) { return (CustomTimeSource *)i; }
static CustomTimeSource *cts_from_cs(IMFClockStateSink *i) { return (CustomTimeSource *)((char *)i - offsetof(CustomTimeSource, cs)); }

static HRESULT WINAPI cts_ts_qi(IMFPresentationTimeSource *i, REFIID riid, void **out)
{
    CustomTimeSource *c = cts_from_ts(i);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFClock) || IsEqualIID(riid, &IID_IMFPresentationTimeSource)) {
        *out = &c->ts; InterlockedIncrement(&c->ref); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFClockStateSink)) {
        *out = &c->cs; InterlockedIncrement(&c->ref); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI cts_ts_addref(IMFPresentationTimeSource *i) { return (ULONG)InterlockedIncrement(&cts_from_ts(i)->ref); }
static ULONG WINAPI cts_ts_rel(IMFPresentationTimeSource *i) { return (ULONG)InterlockedDecrement(&cts_from_ts(i)->ref); }
static HRESULT WINAPI cts_get_chars(IMFPresentationTimeSource *i, DWORD *c) { (void)i; *c = MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ; return S_OK; }
static HRESULT WINAPI cts_get_corr(IMFPresentationTimeSource *i, DWORD r, LONGLONG *clk, MFTIME *sys)
{ (void)r; *clk = cts_from_ts(i)->now; *sys = 0; return S_OK; }
static HRESULT WINAPI cts_get_ck(IMFPresentationTimeSource *i, DWORD *k) { (void)i; *k = 0; return S_OK; }
static HRESULT WINAPI cts_get_state(IMFPresentationTimeSource *i, DWORD r, MFCLOCK_STATE *s) { (void)i; (void)r; *s = MFCLOCK_STATE_RUNNING; return S_OK; }
static HRESULT WINAPI cts_get_props(IMFPresentationTimeSource *i, MFCLOCK_PROPERTIES *p) { (void)i; memset(p, 0, sizeof *p); p->qwClockFrequency = 10000000; return S_OK; }
static HRESULT WINAPI cts_get_under(IMFPresentationTimeSource *i, IMFClock **c) { (void)i; *c = NULL; return E_NOINTERFACE; }

static IMFPresentationTimeSourceVtbl g_cts_ts_vtbl = {
    cts_ts_qi, cts_ts_addref, cts_ts_rel,
    cts_get_chars, cts_get_corr, cts_get_ck, cts_get_state, cts_get_props, cts_get_under
};

static HRESULT WINAPI cts_cs_qi(IMFClockStateSink *i, REFIID riid, void **out) { return cts_ts_qi(&cts_from_cs(i)->ts, riid, out); }
static ULONG WINAPI cts_cs_addref(IMFClockStateSink *i) { return (ULONG)InterlockedIncrement(&cts_from_cs(i)->ref); }
static ULONG WINAPI cts_cs_rel(IMFClockStateSink *i) { return (ULONG)InterlockedDecrement(&cts_from_cs(i)->ref); }
static HRESULT WINAPI cts_on_start(IMFClockStateSink *i, MFTIME s, LONGLONG o) { (void)s; (void)o; InterlockedIncrement(&cts_from_cs(i)->start_calls); return S_OK; }
static HRESULT WINAPI cts_on_stop(IMFClockStateSink *i, MFTIME s) { (void)s; InterlockedIncrement(&cts_from_cs(i)->stop_calls); return S_OK; }
static HRESULT WINAPI cts_on_pause(IMFClockStateSink *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI cts_on_restart(IMFClockStateSink *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI cts_on_rate(IMFClockStateSink *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }

static IMFClockStateSinkVtbl g_cts_cs_vtbl = {
    cts_cs_qi, cts_cs_addref, cts_cs_rel,
    cts_on_start, cts_on_stop, cts_on_pause, cts_on_restart, cts_on_rate
};

typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
    CRITICAL_SECTION cs;
    int fired[4];
    int count;
    HANDLE done_ev;
} TimerOrderCb;

static HRESULT WINAPI toc_qi(IMFAsyncCallback *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = i; InterlockedIncrement(&((TimerOrderCb *)i)->ref); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI toc_addref(IMFAsyncCallback *i) { return (ULONG)InterlockedIncrement(&((TimerOrderCb *)i)->ref); }
static ULONG WINAPI toc_rel(IMFAsyncCallback *i) { return (ULONG)InterlockedDecrement(&((TimerOrderCb *)i)->ref); }
static HRESULT WINAPI toc_get_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; *f = 0; *q = MFASYNC_CALLBACK_QUEUE_STANDARD; return S_OK; }
static HRESULT WINAPI toc_invoke(IMFAsyncCallback *i, IMFAsyncResult *res)
{
    TimerOrderCb *cb = (TimerOrderCb *)i;
    IUnknown *st = NULL;
    IMFAsyncResult_GetState(res, &st);
    int id = (int)(intptr_t)st;
    /* st is not a real COM pointer in this local struct? Wait: IMFAsyncResult AddRefs state! Use real IMFAttributes! */
    UINT32 val = 0;
    if (st) {
        IMFAttributes *a = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(st, &IID_IMFAttributes, (void **)&a)) && a) {
            IMFAttributes_GetUINT32(a, &MF_MT_ALL_SAMPLES_INDEPENDENT, &val);
            IMFAttributes_Release(a);
        }
        IUnknown_Release(st);
    }
    (void)id;
    EnterCriticalSection(&cb->cs);
    if (cb->count < 4) cb->fired[cb->count++] = (int)val;
    if (cb->count >= 2 && cb->done_ev) SetEvent(cb->done_ev);
    LeaveCriticalSection(&cb->cs);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_toc_vtbl = { toc_qi, toc_addref, toc_rel, toc_get_params, toc_invoke };

static void test_presentation_clock_sinks_and_custom_ts(void)
{
    IMFPresentationClock *clk = NULL;
    IMFTimer *timer = NULL;
    CustomTimeSource cts = { { &g_cts_ts_vtbl }, { &g_cts_cs_vtbl }, 1, 0, 0, 0 };
    CustomTimeSource extra_sink = { { &g_cts_ts_vtbl }, { &g_cts_cs_vtbl }, 1, 0, 0, 0 };

    HRESULT hr = MFCreatePresentationClock(&clk);
    CHECK(hr == S_OK && clk != NULL, "MFCreatePresentationClock hr=0x%08lx", (unsigned long)hr);
    if (!clk) return;

    CHECK(IMFPresentationClock_SetTimeSource(clk, &cts.ts) == S_OK, "SetTimeSource");
    CHECK(IMFPresentationClock_AddClockStateSink(clk, &cts.cs) == S_OK, "AddClockStateSink(ts)");
    CHECK(IMFPresentationClock_Start(clk, 0) == S_OK, "Clock Start(0)");
    CHECK(cts.start_calls == 1, "No duplicate OnClockStart for time source (got %ld)", (long)cts.start_calls);

    CHECK(IMFPresentationClock_Stop(clk) == S_OK, "Clock Stop");
    CHECK(IMFPresentationClock_AddClockStateSink(clk, &extra_sink.cs) == S_OK, "AddClockStateSink(extra)");
    CHECK(extra_sink.stop_calls == 1, "Initial OnClockStop on AddClockStateSink after Stop (got %ld)", (long)extra_sink.stop_calls);
    IMFPresentationClock_RemoveClockStateSink(clk, &extra_sink.cs);

    /* Non-system time source timer ordering + 5ms early window */
    CHECK(IMFPresentationClock_Start(clk, 0) == S_OK, "Clock restart for timer test");
    hr = IMFPresentationClock_QueryInterface(clk, &IID_IMFTimer, (void **)&timer);
    CHECK(hr == S_OK && timer != NULL, "Clock QI IMFTimer hr=0x%08lx", (unsigned long)hr);
    if (timer) {
        TimerOrderCb cb = { { &g_toc_vtbl }, 1, {0}, {0}, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        InitializeCriticalSection(&cb.cs);
        IMFAttributes *a1 = NULL, *a2 = NULL;
        IUnknown *k1 = NULL, *k2 = NULL;
        MFCreateAttributes(&a1, 1);
        MFCreateAttributes(&a2, 1);
        IMFAttributes_SetUINT32(a1, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        IMFAttributes_SetUINT32(a2, &MF_MT_ALL_SAMPLES_INDEPENDENT, 2);

        /* Set later target (200000) first, earlier target (100000) second */
        CHECK(IMFTimer_SetTimer(timer, 0, 200000, &cb.iface, (IUnknown *)a2, &k2) == S_OK, "SetTimer(200000)");
        CHECK(IMFTimer_SetTimer(timer, 0, 100000, &cb.iface, (IUnknown *)a1, &k1) == S_OK, "SetTimer(100000)");
        /* Advance time to 160000: 100000 is past, 200000 is within 5ms (50000) early threshold! */
        cts.now = 160000;
        CHECK(WaitForSingleObject(cb.done_ev, 1000) == WAIT_OBJECT_0, "Custom TS timers fired within 5ms threshold");
        EnterCriticalSection(&cb.cs);
        CHECK(cb.count == 2 && cb.fired[0] == 1 && cb.fired[1] == 2,
              "Timers fired in ascending target order (cnt=%d, [%d,%d])", cb.count, cb.fired[0], cb.fired[1]);
        LeaveCriticalSection(&cb.cs);

        if (k1) IUnknown_Release(k1);
        if (k2) IUnknown_Release(k2);
        IMFAttributes_Release(a1);
        IMFAttributes_Release(a2);
        CloseHandle(cb.done_ev);
        DeleteCriticalSection(&cb.cs);
        IMFTimer_Release(timer);
    }

    IMFPresentationClock_Stop(clk);
    IMFPresentationClock_RemoveClockStateSink(clk, &cts.cs);
    IMFPresentationClock_Release(clk);
}

/* ---- 6. EventQueue::Shutdown cancels pending BeginGetEvent ---- */
typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
    LONG invoked;
} CancelCb;
static HRESULT WINAPI ccb_qi(IMFAsyncCallback *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = i; InterlockedIncrement(&((CancelCb *)i)->ref); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ccb_addref(IMFAsyncCallback *i) { return (ULONG)InterlockedIncrement(&((CancelCb *)i)->ref); }
static ULONG WINAPI ccb_rel(IMFAsyncCallback *i) { return (ULONG)InterlockedDecrement(&((CancelCb *)i)->ref); }
static HRESULT WINAPI ccb_gp(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; *f = 0; *q = MFASYNC_CALLBACK_QUEUE_STANDARD; return S_OK; }
static HRESULT WINAPI ccb_inv(IMFAsyncCallback *i, IMFAsyncResult *r) { (void)r; InterlockedIncrement(&((CancelCb *)i)->invoked); return S_OK; }
static IMFAsyncCallbackVtbl g_ccb_vtbl = { ccb_qi, ccb_addref, ccb_rel, ccb_gp, ccb_inv };

static void test_event_queue_shutdown_cancels_pending(void)
{
    IMFMediaEventQueue *q = NULL;
    IMFAttributes *st = NULL;
    CancelCb cb = { { &g_ccb_vtbl }, 1, 0 };
    CHECK(MFCreateEventQueue(&q) == S_OK && q != NULL, "MFCreateEventQueue");
    if (!q) return;
    MFCreateAttributes(&st, 0);
    CHECK(IMFMediaEventQueue_BeginGetEvent(q, &cb.iface, (IUnknown *)st) == S_OK, "EventQueue BeginGetEvent");
    CHECK(IMFMediaEventQueue_Shutdown(q) == S_OK, "EventQueue Shutdown");
    Sleep(40);
    CHECK(cb.invoked == 0, "EventQueue::Shutdown did not invoke pending callback (invoked=%ld)", (long)cb.invoked);
    ULONG r = IMFAttributes_Release(st);
    CHECK(r == 0, "EventQueue::Shutdown released pending state (ref=%lu)", (unsigned long)r);
    CHECK(cb.ref == 1, "EventQueue::Shutdown released pending callback (ref=%ld)", (long)cb.ref);
    IMFMediaEventQueue_Release(q);
}

/* ---- 7. SampleGrabber parity ---- */
typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    LONG samples;
    LONG shutdowns;
} GrabCb;
static HRESULT WINAPI gcb_qi(IMFSampleGrabberSinkCallback *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFClockStateSink) || IsEqualIID(riid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; InterlockedIncrement(&((GrabCb *)i)->ref); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gcb_addref(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedIncrement(&((GrabCb *)i)->ref); }
static ULONG WINAPI gcb_rel(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedDecrement(&((GrabCb *)i)->ref); }
static HRESULT WINAPI gcb_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI gcb_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gcb_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gcb_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gcb_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI gcb_setclk(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI gcb_proc(IMFSampleGrabberSinkCallback *i, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD l)
{ (void)m; (void)f; (void)t; (void)d; (void)b; (void)l; InterlockedIncrement(&((GrabCb *)i)->samples); return S_OK; }
static HRESULT WINAPI gcb_shut(IMFSampleGrabberSinkCallback *i) { InterlockedIncrement(&((GrabCb *)i)->shutdowns); return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_gcb_vtbl = {
    gcb_qi, gcb_addref, gcb_rel, gcb_start, gcb_stop, gcb_pause, gcb_restart, gcb_rate, gcb_setclk, gcb_proc, gcb_shut
};

static IMFSample *make_sample(LONGLONG pts, LONGLONG dur, DWORD bytes)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *mb = NULL;
    MFCreateSample(&s);
    MFCreateMemoryBuffer(bytes, &mb);
    IMFMediaBuffer_SetCurrentLength(mb, bytes);
    IMFSample_AddBuffer(s, mb);
    IMFMediaBuffer_Release(mb);
    IMFSample_SetSampleTime(s, pts);
    IMFSample_SetSampleDuration(s, dur);
    return s;
}

static void test_sample_grabber_parity(void)
{
    IMFMediaType *mt = NULL;
    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *th1 = NULL, *th2 = NULL;
    IMFRateSupport *rs1 = NULL, *rs2 = NULL;
    IMFPresentationClock *clk = NULL;
    IMFPresentationTimeSource *sys = NULL;
    GrabCb cb = { { &g_gcb_vtbl }, 1, 0, 0 };
    UINT32 cnt = 99;

    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);

    CHECK(MFCreateSampleGrabberSinkActivate(mt, &cb.iface, &act) == S_OK && act != NULL, "MFCreateSampleGrabberSinkActivate");
    if (!act) { IMFMediaType_Release(mt); return; }
    CHECK(IMFActivate_GetCount(act, &cnt) == S_OK && cnt == 0, "Grabber activate GetCount==0 (got %u)", cnt);
    CHECK(IMFActivate_DetachObject(act) == E_NOTIMPL, "Grabber activate DetachObject==E_NOTIMPL");

    CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink != NULL, "Grabber ActivateObject");
    if (sink) {
        CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFRateSupport, (void **)&rs1) == S_OK && rs1 != NULL, "Grabber QI IMFRateSupport");
        CHECK(MFGetService((IUnknown *)sink, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateSupport, (void **)&rs2) == S_OK && rs2 == rs1,
              "Grabber GetService IMFRateSupport identity");
        if (rs1) IMFRateSupport_Release(rs1);
        if (rs2) IMFRateSupport_Release(rs2);

        CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss != NULL, "Grabber GetStreamSinkByIndex");
        if (ss) {
            CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &th1) == S_OK, "Grabber GetMediaTypeHandler");
            CHECK(IMFStreamSink_QueryInterface(ss, &IID_IMFMediaTypeHandler, (void **)&th2) == S_OK && th1 == th2,
                  "Grabber TypeHandler identity");
            DWORD mt_cnt = 99;
            CHECK(IMFMediaTypeHandler_GetMediaTypeCount(th1, &mt_cnt) == S_OK && mt_cnt == 0, "Grabber GetMediaTypeCount==0");

            /* Mutate creation type -> GetMajorType stays fixed to creation-time Video */
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            GUID maj = { 0 };
            CHECK(IMFMediaTypeHandler_GetMajorType(th1, &maj) == S_OK && IsEqualGUID(&maj, &MFMediaType_Video),
                  "Grabber GetMajorType stays fixed to creation major type");
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);

            /* Attach clock; ProcessSample while STOPPED with clock returns S_OK */
            MFCreatePresentationClock(&clk);
            MFCreateSystemTimeSource(&sys);
            IMFPresentationClock_SetTimeSource(clk, sys);
            IMFMediaSink_SetPresentationClock(sink, clk);

            IMFSample *smp = make_sample(0, 100000, 16);
            CHECK(IMFStreamSink_ProcessSample(ss, smp) == S_OK, "Grabber ProcessSample when STOPPED with clock -> S_OK");
            IMFSample_Release(smp);

            /* OnClockStart emits 4 MEStreamSinkRequestSample BEFORE MEStreamSinkStarted */
            IMFPresentationClock_Start(clk, 0);
            int reqs_before_start = 0, got_start = 0;
            for (int k = 0; k < 5; k++) {
                IMFMediaEvent *ev = NULL;
                if (IMFStreamSink_GetEvent(ss, MF_EVENT_FLAG_NO_WAIT, &ev) == S_OK && ev) {
                    MediaEventType et = 0;
                    IMFMediaEvent_GetType(ev, &et);
                    IMFMediaEvent_Release(ev);
                    if (et == MEStreamSinkRequestSample && !got_start) reqs_before_start++;
                    else if (et == MEStreamSinkStarted) got_start = 1;
                }
            }
            CHECK(reqs_before_start == 4 && got_start == 1, "Grabber emits 4 requests before Started (%d, %d)", reqs_before_start, got_start);

            IMFPresentationClock_Stop(clk);
            IMFMediaSink_Shutdown(sink);

            /* Post-shutdown MF_E_STREAMSINK_REMOVED + non-clobbering out-params */
            DWORD id_sent = 0x12345678;
            CHECK(IMFStreamSink_GetIdentifier(ss, &id_sent) == MF_E_STREAMSINK_REMOVED && id_sent == 0x12345678,
                  "Grabber post-shutdown GetIdentifier preserves out-param");
            /* Win11 26100 SampleGrabber parity (commit 5445b1731 Wave 2W): preserves *ppHandler on MF_E_STREAMSINK_REMOVED */
            IMFMediaTypeHandler *th_sent = (IMFMediaTypeHandler *)(uintptr_t)0xdeadbeef;
            CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &th_sent) == MF_E_STREAMSINK_REMOVED &&
                  th_sent == (IMFMediaTypeHandler *)(uintptr_t)0xdeadbeef,
                  "Grabber post-shutdown GetMediaTypeHandler preserves out-param");
            IMFMediaEvent *ev_sent = (IMFMediaEvent *)(uintptr_t)0xdeadbeef;
            CHECK(IMFStreamSink_GetEvent(ss, MF_EVENT_FLAG_NO_WAIT, &ev_sent) == MF_E_STREAMSINK_REMOVED && ev_sent == NULL,
                  "Grabber post-shutdown GetEvent zeroes *ev");
            CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(th1, mt, NULL) == MF_E_STREAMSINK_REMOVED,
                  "Grabber post-shutdown TypeHandler::IsMediaTypeSupported");
            IMFMediaType *cur_out = NULL;
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(th1, &cur_out) == MF_E_STREAMSINK_REMOVED,
                  "Grabber post-shutdown TypeHandler::GetCurrentMediaType");

            IMFMediaTypeHandler_Release(th2);
            IMFMediaTypeHandler_Release(th1);
            IMFStreamSink_Release(ss);
            IMFPresentationTimeSource_Release(sys);
            IMFPresentationClock_Release(clk);
        }
        IMFMediaSink_Release(sink);
    }
    IMFActivate_ShutdownObject(act);
    IMFActivate_Release(act);
    /* Verify Shutdown released current_ so mt refcount returned to 1 */
    ULONG mt_ref = IMFMediaType_Release(mt);
    CHECK(mt_ref == 0, "Grabber released creation/current media type cleanly (ref=%lu)", (unsigned long)mt_ref);

    /* IGNORE_CLOCK: PAUSED ProcessSample renders synchronously & emits replacement request */
    IMFMediaType *mt2 = NULL;
    IMFActivate *act2 = NULL;
    IMFMediaSink *sink2 = NULL;
    GrabCb cb2 = { { &g_gcb_vtbl }, 1, 0, 0 };
    MFCreateMediaType(&mt2);
    IMFMediaType_SetGUID(mt2, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt2, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    MFCreateSampleGrabberSinkActivate(mt2, &cb2.iface, &act2);
    IMFActivate_SetUINT32(act2, &kMF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 1);
    if (SUCCEEDED(IMFActivate_ActivateObject(act2, &IID_IMFMediaSink, (void **)&sink2)) && sink2) {
        IMFStreamSink *ss2 = NULL;
        IMFPresentationClock *clk2 = NULL;
        IMFPresentationTimeSource *sys2 = NULL;
        IMFMediaSink_GetStreamSinkByIndex(sink2, 0, &ss2);
        MFCreatePresentationClock(&clk2);
        MFCreateSystemTimeSource(&sys2);
        IMFPresentationClock_SetTimeSource(clk2, sys2);
        IMFMediaSink_SetPresentationClock(sink2, clk2);
        IMFPresentationClock_Start(clk2, 0);
        IMFPresentationClock_Pause(clk2);
        /* Drain pending events */
        IMFMediaEvent *ev = NULL;
        while (IMFStreamSink_GetEvent(ss2, MF_EVENT_FLAG_NO_WAIT, &ev) == S_OK && ev) IMFMediaEvent_Release(ev);
        IMFSample *s2 = make_sample(0, 100000, 16);
        CHECK(IMFStreamSink_ProcessSample(ss2, s2) == S_OK, "IGNORE_CLOCK ProcessSample in PAUSED");
        IMFSample_Release(s2);
        CHECK(cb2.samples == 1, "IGNORE_CLOCK rendered sample in PAUSED (got %ld)", (long)cb2.samples);
        CHECK(wait_ev((IMFMediaEventGenerator *)ss2, MEStreamSinkRequestSample, 200, NULL) == S_OK,
              "IGNORE_CLOCK emitted replacement request in PAUSED");
        IMFPresentationClock_Stop(clk2);
        IMFMediaSink_Shutdown(sink2);
        IMFStreamSink_Release(ss2);
        IMFPresentationTimeSource_Release(sys2);
        IMFPresentationClock_Release(clk2);
        IMFMediaSink_Release(sink2);
    }
    IMFActivate_ShutdownObject(act2);
    IMFActivate_Release(act2);
    IMFMediaType_Release(mt2);
}

/* ---- 8. AudioRenderer (SAR) parity ---- */
static void test_sar_parity(void)
{
    IMFAttributes *bad = NULL;
    IMFMediaSink *sink = NULL;
    MFCreateAttributes(&bad, 2);
    IMFAttributes_SetUINT32(bad, &kMF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ROLE, 0);
    IMFAttributes_SetString(bad, &kMF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ID, L"dummy-id");
    HRESULT hr = MFCreateAudioRenderer(bad, &sink);
    CHECK(hr == E_INVALIDARG && sink == NULL, "SAR mutually exclusive ROLE+ID -> E_INVALIDARG (hr=0x%08lx)", (unsigned long)hr);
    IMFAttributes_Release(bad);

    hr = MFCreateAudioRenderer(NULL, &sink);
    if (hr == MF_E_NO_AUDIO_PLAYBACK_DEVICE) {
        /* Should not happen under Titania's null/PipeWire fallback, but check explicitly */
        CHECK(0, "MFCreateAudioRenderer failed with MF_E_NO_AUDIO_PLAYBACK_DEVICE");
        return;
    }
    CHECK(hr == S_OK && sink != NULL, "MFCreateAudioRenderer hr=0x%08lx", (unsigned long)hr);
    if (!sink) return;

    IMFRateSupport *rs1 = NULL, *rs2 = NULL;
    IMFRateControl *rc = NULL;
    CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFRateSupport, (void **)&rs1) == S_OK && rs1 != NULL, "SAR QI IMFRateSupport");
    CHECK(MFGetService((IUnknown *)sink, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateSupport, (void **)&rs2) == S_OK && rs1 == rs2,
          "SAR GetService IMFRateSupport identity");
    CHECK(MFGetService((IUnknown *)sink, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc) == E_NOINTERFACE,
          "SAR GetService IMFRateControl -> E_NOINTERFACE");
    float rate = 0.0f;
    CHECK(IMFRateSupport_GetSlowestRate(rs1, MFRATE_FORWARD, FALSE, &rate) == MF_E_NOT_INITIALIZED, "SAR uninit GetSlowestRate");
    CHECK(IMFRateSupport_GetFastestRate(rs1, MFRATE_FORWARD, FALSE, &rate) == MF_E_NOT_INITIALIZED, "SAR uninit GetFastestRate");
    CHECK(IMFRateSupport_IsRateSupported(rs1, FALSE, 1.0f, &rate) == MF_E_NOT_INITIALIZED, "SAR uninit IsRateSupported");

    IMFPresentationTimeSource *ts = NULL;
    IMFClockStateSink *cs1 = NULL, *cs2 = NULL;
    CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&ts) == S_OK && ts != NULL, "SAR QI TimeSource");
    CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFClockStateSink, (void **)&cs1) == S_OK && cs1 != NULL, "SAR QI ClockStateSink");
    CHECK(IMFPresentationTimeSource_QueryInterface(ts, &IID_IMFClockStateSink, (void **)&cs2) == S_OK && cs1 == cs2,
          "SAR TimeSource QI ClockStateSink identity");
    MFCLOCK_PROPERTIES props = { 0 };
    MFCLOCK_STATE st = MFCLOCK_STATE_RUNNING;
    CHECK(IMFPresentationTimeSource_GetProperties(ts, &props) == S_OK && props.dwClockTolerance == 50000,
          "SAR TimeSource tolerance==50000 (got %lu)", (unsigned long)props.dwClockTolerance);
    CHECK(IMFPresentationTimeSource_GetState(ts, 0, &st) == S_OK && st == MFCLOCK_STATE_INVALID,
          "SAR TimeSource initial state==INVALID (got %d)", (int)st);

    /* Uninitialized ClockSink state checks */
    CHECK(IMFClockStateSink_OnClockStart(cs1, 0, 0) == MF_E_NOT_INITIALIZED, "SAR uninit OnClockStart");
    CHECK(IMFClockStateSink_OnClockStop(cs1, 0) == MF_E_NOT_INITIALIZED, "SAR uninit OnClockStop");
    CHECK(IMFClockStateSink_OnClockPause(cs1, 0) == MF_E_INVALID_STATE_TRANSITION, "SAR uninit OnClockPause");

    /* TypeHandler cached type + BLOCK_ALIGNMENT / AVG_BYTES_PER_SECOND checks */
    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *th = NULL;
    IMFMediaType *t0 = NULL, *t0b = NULL, *incomplete = NULL;
    IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
    IMFStreamSink_GetMediaTypeHandler(ss, &th);
    CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &t0) == S_OK && t0 != NULL, "SAR GetMediaTypeByIndex(0)");
    CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &t0b) == S_OK && t0b == t0, "SAR GetMediaTypeByIndex(0) cached ptr");

    MFCreateMediaType(&incomplete);
    IMFMediaType_CopyAllItems(t0, (IMFAttributes *)incomplete);
    IMFMediaType_DeleteItem(incomplete, &MF_MT_AUDIO_BLOCK_ALIGNMENT);
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(th, incomplete, NULL) == MF_E_INVALIDMEDIATYPE,
          "SAR rejects type missing BLOCK_ALIGNMENT");
    IMFMediaType_Release(incomplete);

    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(th, t0) == S_OK, "SAR SetCurrentMediaType");
    CHECK(IMFRateSupport_IsRateSupported(rs1, FALSE, 1.0f, &rate) == S_OK && fabsf(rate - 1.0f) < 0.001f, "SAR rate 1.0 supported");
    CHECK(IMFRateSupport_IsRateSupported(rs1, FALSE, 0.05f, &rate) == MF_E_UNSUPPORTED_RATE && fabsf(rate - 0.125f) < 0.001f,
          "SAR rate 0.05 clamped to 0.125");
    CHECK(IMFRateSupport_IsRateSupported(rs1, FALSE, 10.0f, &rate) == MF_E_UNSUPPORTED_RATE && fabsf(rate - 8.0f) < 0.001f,
          "SAR rate 10.0 clamped to 8.0");

    /* OnClockStart without clock emits MEStreamSinkStarted(MF_E_NOT_INITIALIZED) */
    CHECK(IMFClockStateSink_OnClockStart(cs1, 0, 0) == S_OK, "SAR OnClockStart without clock returns S_OK");
    HRESULT ev_st = S_OK;
    CHECK(wait_ev((IMFMediaEventGenerator *)ss, MEStreamSinkStarted, 500, &ev_st) == S_OK && ev_st == MF_E_NOT_INITIALIZED,
          "SAR no-clock MEStreamSinkStarted status=MF_E_NOT_INITIALIZED (got 0x%08lx)", (unsigned long)ev_st);
    IMFClockStateSink_OnClockStop(cs1, 0);
    wait_ev((IMFMediaEventGenerator *)ss, MEStreamSinkStopped, 500, NULL);

    /* Attach clock; test preroll completion on ENDOFSEGMENT & scrubbing (rate 0) */
    IMFPresentationClock *clk = NULL;
    IMFMediaSinkPreroll *preroll = NULL;
    MFCreatePresentationClock(&clk);
    IMFPresentationClock_SetTimeSource(clk, ts);
    IMFMediaSink_SetPresentationClock(sink, clk);
    if (SUCCEEDED(IMFMediaSink_QueryInterface(sink, &IID_IMFMediaSinkPreroll, (void **)&preroll)) && preroll) {
        CHECK(IMFMediaSinkPreroll_NotifyPreroll(preroll, 0) == S_OK, "SAR NotifyPreroll");
        CHECK(IMFStreamSink_PlaceMarker(ss, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, NULL) == S_OK, "SAR PlaceMarker EOS in preroll");
        CHECK(wait_ev((IMFMediaEventGenerator *)ss, MEStreamSinkPrerolled, 500, NULL) == S_OK, "SAR Prerolled on ENDOFSEGMENT");
        IMFMediaSinkPreroll_Release(preroll);
    }
    IMFPresentationClock_Stop(clk);
    wait_ev((IMFMediaEventGenerator *)ss, MEStreamSinkStopped, 500, NULL);

    {
        IMFRateControl *clk_rc = NULL;
        if (SUCCEEDED(IMFPresentationClock_QueryInterface(clk, &IID_IMFRateControl, (void **)&clk_rc)) && clk_rc) {
            IMFRateControl_SetRate(clk_rc, FALSE, 0.0f);
            IMFRateControl_Release(clk_rc);
        }
    }
    IMFPresentationClock_Start(clk, 0);
    CHECK(wait_ev((IMFMediaEventGenerator *)ss, 308 /* MEStreamSinkScrubSampleComplete */, 500, NULL) == S_OK,
          "SAR rate=0 emits MEStreamSinkScrubSampleComplete");
    IMFPresentationClock_Stop(clk);

    IMFMediaSink_Shutdown(sink);
    IMFPresentationClock_Release(clk);
    IMFMediaType_Release(t0b);
    IMFMediaType_Release(t0);
    IMFMediaTypeHandler_Release(th);
    IMFStreamSink_Release(ss);
    IMFClockStateSink_Release(cs2);
    IMFClockStateSink_Release(cs1);
    IMFPresentationTimeSource_Release(ts);
    IMFRateSupport_Release(rs2);
    IMFRateSupport_Release(rs1);
    IMFMediaSink_Release(sink);

    /* AudioRendererActivate::ShutdownObject retains shut-down sink */
    IMFActivate *aact = NULL;
    IMFMediaSink *s1 = NULL, *s2 = NULL;
    if (SUCCEEDED(MFCreateAudioRendererActivate(&aact)) && aact) {
        CHECK(IMFActivate_ActivateObject(aact, &IID_IMFMediaSink, (void **)&s1) == S_OK && s1 != NULL, "SAR activate #1");
        CHECK(IMFActivate_ShutdownObject(aact) == S_OK, "SAR activate ShutdownObject");
        CHECK(IMFActivate_ActivateObject(aact, &IID_IMFMediaSink, (void **)&s2) == S_OK && s2 == s1,
              "SAR activate #2 after ShutdownObject returns same shut-down sink");
        DWORD caps = 0;
        CHECK(IMFMediaSink_GetCharacteristics(s2, &caps) == MF_E_SHUTDOWN, "SAR returned sink is shut down");
        if (s2) IMFMediaSink_Release(s2);
        if (s1) IMFMediaSink_Release(s1);
        IMFActivate_Release(aact);
    }
}

/* ---- 9. MediaSession parity (clock isolation, NULL output node, sink shutdown, thinning + stream deselection) ---- */
typedef struct {
    IMFMediaSource src;
    IMFGetService gs;
    IMFRateControl rc;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    BOOL fail_bge;
    LONG thin_calls;
    float last_rate;
} MockSource;

static MockSource *ms_from_src(IMFMediaSource *i) { return (MockSource *)i; }
static MockSource *ms_from_gs(IMFGetService *i) { return (MockSource *)((char *)i - offsetof(MockSource, gs)); }
static MockSource *ms_from_rc(IMFRateControl *i) { return (MockSource *)((char *)i - offsetof(MockSource, rc)); }

static HRESULT WINAPI ms_qi(IMFMediaSource *i, REFIID riid, void **out)
{
    MockSource *m = ms_from_src(i);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) || IsEqualIID(riid, &IID_IMFMediaSource)) {
        *out = &m->src; InterlockedIncrement(&m->ref); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFGetService)) { *out = &m->gs; InterlockedIncrement(&m->ref); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IMFMediaSource *i) { return (ULONG)InterlockedIncrement(&ms_from_src(i)->ref); }
static ULONG WINAPI ms_rel(IMFMediaSource *i) { return (ULONG)InterlockedDecrement(&ms_from_src(i)->ref); }
static HRESULT WINAPI ms_getev(IMFMediaSource *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(ms_from_src(i)->q, f, e); }
static HRESULT WINAPI ms_bge(IMFMediaSource *i, IMFAsyncCallback *cb, IUnknown *st)
{
    MockSource *m = ms_from_src(i);
    if (m->fail_bge) return E_UNEXPECTED;
    return IMFMediaEventQueue_BeginGetEvent(m->q, cb, st);
}
static HRESULT WINAPI ms_ege(IMFMediaSource *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(ms_from_src(i)->q, r, e); }
static HRESULT WINAPI ms_qev(IMFMediaSource *i, MediaEventType t, REFGUID g, HRESULT s, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(ms_from_src(i)->q, t, g, s, v); }
static HRESULT WINAPI ms_chars(IMFMediaSource *i, DWORD *c) { (void)i; *c = MFMEDIASOURCE_CAN_PAUSE | MFMEDIASOURCE_CAN_SEEK; return S_OK; }
static HRESULT WINAPI ms_cpd(IMFMediaSource *i, IMFPresentationDescriptor **pd) { *pd = ms_from_src(i)->pd; IMFPresentationDescriptor_AddRef(*pd); return S_OK; }
static HRESULT WINAPI ms_start(IMFMediaSource *i, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)pd; (void)fmt; (void)pos;
    PROPVARIANT v; PropVariantInit(&v);
    IMFMediaEventQueue_QueueEventParamVar(ms_from_src(i)->q, MESourceStarted, &kGUID_NULL, S_OK, &v);
    return S_OK;
}
static HRESULT WINAPI ms_stop(IMFMediaSource *i)
{
    PROPVARIANT v; PropVariantInit(&v);
    IMFMediaEventQueue_QueueEventParamVar(ms_from_src(i)->q, MESourceStopped, &kGUID_NULL, S_OK, &v);
    return S_OK;
}
static HRESULT WINAPI ms_pause(IMFMediaSource *i)
{
    PROPVARIANT v; PropVariantInit(&v);
    IMFMediaEventQueue_QueueEventParamVar(ms_from_src(i)->q, MESourcePaused, &kGUID_NULL, S_OK, &v);
    return S_OK;
}
static HRESULT WINAPI ms_shut(IMFMediaSource *i) { IMFMediaEventQueue_Shutdown(ms_from_src(i)->q); return S_OK; }

static IMFMediaSourceVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_rel, ms_getev, ms_bge, ms_ege, ms_qev,
    ms_chars, ms_cpd, ms_start, ms_stop, ms_pause, ms_shut
};
static HRESULT WINAPI ms_gs_qi(IMFGetService *i, REFIID r, void **o) { return ms_qi(&ms_from_gs(i)->src, r, o); }
static ULONG WINAPI ms_gs_ar(IMFGetService *i) { return ms_addref(&ms_from_gs(i)->src); }
static ULONG WINAPI ms_gs_rl(IMFGetService *i) { return ms_rel(&ms_from_gs(i)->src); }
static HRESULT WINAPI ms_gs_get(IMFGetService *i, REFGUID svc, REFIID iid, void **out)
{
    MockSource *m = ms_from_gs(i);
    if (IsEqualGUID(svc, &MF_RATE_CONTROL_SERVICE) && IsEqualIID(iid, &IID_IMFRateControl)) {
        *out = &m->rc; InterlockedIncrement(&m->ref); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static IMFGetServiceVtbl g_ms_gs_vtbl = { ms_gs_qi, ms_gs_ar, ms_gs_rl, ms_gs_get };

static HRESULT WINAPI ms_rc_qi(IMFRateControl *i, REFIID r, void **o) { return ms_qi(&ms_from_rc(i)->src, r, o); }
static ULONG WINAPI ms_rc_ar(IMFRateControl *i) { return ms_addref(&ms_from_rc(i)->src); }
static ULONG WINAPI ms_rc_rl(IMFRateControl *i) { return ms_rel(&ms_from_rc(i)->src); }
static HRESULT WINAPI ms_rc_set(IMFRateControl *i, BOOL thin, float rate)
{
    MockSource *m = ms_from_rc(i);
    if (thin) InterlockedIncrement(&m->thin_calls);
    m->last_rate = rate;
    return S_OK;
}
static HRESULT WINAPI ms_rc_get(IMFRateControl *i, BOOL *thin, float *rate)
{ (void)i; if (thin) *thin = FALSE; if (rate) *rate = 1.0f; return S_OK; }
static IMFRateControlVtbl g_ms_rc_vtbl = { ms_rc_qi, ms_rc_ar, ms_rc_rl, ms_rc_set, ms_rc_get };

static void test_media_session_parity(void)
{
    IMFMediaSession *sess = NULL;
    IMFClock *clk = NULL;
    IMFPresentationClock *pclk = NULL;
    IMFRateControl *rc = NULL;
    HRESULT hr = MFCreateMediaSession(NULL, &sess);
    CHECK(hr == S_OK && sess != NULL, "MFCreateMediaSession hr=0x%08lx", (unsigned long)hr);
    if (!sess) return;

    /* Fresh session clock has no time source yet; SetRate doesn't mutate clock rate when no topo */
    CHECK(IMFMediaSession_GetClock(sess, &clk) == S_OK && clk != NULL, "Session GetClock");
    if (clk) {
        if (SUCCEEDED(IMFClock_QueryInterface(clk, &IID_IMFPresentationClock, (void **)&pclk)) && pclk) {
            MFTIME t = 0;
            CHECK(IMFPresentationClock_GetTime(pclk, &t) == MF_E_CLOCK_NO_TIME_SOURCE,
                  "Fresh session clock GetTime -> MF_E_CLOCK_NO_TIME_SOURCE");
            if (SUCCEEDED(MFGetService((IUnknown *)sess, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc)) && rc) {
                CHECK(IMFRateControl_SetRate(rc, FALSE, 2.0f) == S_OK, "Session SetRate(2.0) without topo");
                wait_ev((IMFMediaEventGenerator *)sess, MESessionRateChanged, 500, NULL);
                IMFRateControl *clk_rc = NULL;
                float cr = 0.0f;
                if (SUCCEEDED(IMFPresentationClock_QueryInterface(pclk, &IID_IMFRateControl, (void **)&clk_rc)) && clk_rc) {
                    CHECK(IMFRateControl_GetRate(clk_rc, NULL, &cr) == S_OK && fabsf(cr - 1.0f) < 0.001f,
                          "Clock rate untouched without topo (got %.2f)", cr);
                    IMFRateControl_Release(clk_rc);
                }
                IMFRateControl_Release(rc);
            }
            IMFPresentationClock_Release(pclk);
        }
        IMFClock_Release(clk);
    }

    /* Build a 2-stream mock source */
    IMFMediaType *mt = NULL;
    IMFStreamDescriptor *sds[2] = { NULL, NULL };
    IMFPresentationDescriptor *pd = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    MFCreateStreamDescriptor(0, 1, &mt, &sds[0]);
    MFCreateStreamDescriptor(1, 1, &mt, &sds[1]);
    MFCreatePresentationDescriptor(2, sds, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);
    IMFPresentationDescriptor_SelectStream(pd, 1);

    MockSource msrc = { { &g_ms_vtbl }, { &g_ms_gs_vtbl }, { &g_ms_rc_vtbl }, 1, NULL, pd, FALSE, 0, 1.0f };
    MFCreateEventQueue(&msrc.q);

    /* NULL output node object -> MESessionTopologySet(E_FAIL) */
    IMFTopology *bad_topo = NULL;
    IMFTopologyNode *sn0 = NULL, *on0 = NULL;
    MFCreateTopology(&bad_topo);
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn0);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on0);
    IMFTopologyNode_SetUnknown(sn0, &MF_TOPONODE_SOURCE, (IUnknown *)&msrc.src);
    IMFTopologyNode_SetUnknown(sn0, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
    IMFTopologyNode_SetUnknown(sn0, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sds[0]);
    IMFTopology_AddNode(bad_topo, sn0);
    IMFTopology_AddNode(bad_topo, on0);
    IMFTopologyNode_ConnectOutput(sn0, 0, on0, 0);
    CHECK(IMFMediaSession_SetTopology(sess, 0, bad_topo) == S_OK, "SetTopology with NULL output object");
    HRESULT ts_st = S_OK;
    CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologySet, 1000, &ts_st) == S_OK && ts_st == E_FAIL,
          "NULL output node -> MESessionTopologySet(E_FAIL), got 0x%08lx", (unsigned long)ts_st);
    IMFTopologyNode_Release(on0);
    IMFTopologyNode_Release(sn0);
    IMFTopology_Release(bad_topo);

    /* Valid topology using ONLY stream 0 + SampleGrabber sink (stream 1 is selected but unused) */
    GrabCb gcb = { { &g_gcb_vtbl }, 1, 0, 0 };
    IMFActivate *gact = NULL;
    IMFMediaSink *gsink = NULL;
    IMFStreamSink *gss = NULL;
    MFCreateSampleGrabberSinkActivate(mt, &gcb.iface, &gact);
    IMFActivate_ActivateObject(gact, &IID_IMFMediaSink, (void **)&gsink);
    IMFMediaSink_GetStreamSinkByIndex(gsink, 0, &gss);

    IMFTopology *topo = NULL;
    IMFTopologyNode *sn = NULL, *on = NULL;
    MFCreateTopology(&topo);
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&msrc.src);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sds[0]);
    IMFTopologyNode_SetObject(on, (IUnknown *)gss);
    IMFTopology_AddNode(topo, sn);
    IMFTopology_AddNode(topo, on);
    IMFTopologyNode_ConnectOutput(sn, 0, on, 0);

    CHECK(IMFMediaSession_SetTopology(sess, 0, topo) == S_OK, "SetTopology valid");
    CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologySet, 1000, &ts_st) == S_OK && ts_st == S_OK,
          "Valid SetTopology status=S_OK (0x%08lx)", (unsigned long)ts_st);

    /* Async thinning SetRate(TRUE, 2.0f) forwards to source IMFRateControl */
    if (SUCCEEDED(MFGetService((IUnknown *)sess, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc)) && rc) {
        CHECK(IMFRateControl_SetRate(rc, TRUE, 2.0f) == S_OK, "Session SetRate(thin=TRUE, 2.0) with topo");
        HRESULT rc_st = E_FAIL;
        CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionRateChanged, 1000, &rc_st) == S_OK && rc_st == S_OK,
              "Thinning MESessionRateChanged S_OK (0x%08lx)", (unsigned long)rc_st);
        CHECK(msrc.thin_calls >= 1 && fabsf(msrc.last_rate - 2.0f) < 0.001f,
              "Source IMFRateControl received thin=TRUE rate=2.0 (calls=%ld, rate=%.2f)", (long)msrc.thin_calls, msrc.last_rate);
        IMFRateControl_Release(rc);
    }

    /* Start deselects unused stream 1 in PD */
    PROPVARIANT pv; PropVariantInit(&pv);
    CHECK(IMFMediaSession_Start(sess, &kGUID_NULL, &pv) == S_OK, "Session Start");
    CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 1000, &ts_st) == S_OK && ts_st == S_OK,
          "Session MESessionStarted S_OK");
    BOOL sel0 = FALSE, sel1 = TRUE;
    IMFStreamDescriptor *tmp_sd = NULL;
    IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel0, &tmp_sd);
    if (tmp_sd) IMFStreamDescriptor_Release(tmp_sd);
    tmp_sd = NULL;
    IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 1, &sel1, &tmp_sd);
    if (tmp_sd) IMFStreamDescriptor_Release(tmp_sd);
    CHECK(sel0 == TRUE && sel1 == FALSE, "Unused stream 1 deselected on Start (sel0=%d sel1=%d)", sel0, sel1);

    /* Stop, CLEAR_CURRENT, ClearTopologies -> sink NOT shut down yet; Shutdown -> sink IS shut down */
    IMFMediaSession_Stop(sess);
    wait_ev((IMFMediaEventGenerator *)sess, MESessionStopped, 1000, NULL);
    IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_CLEAR_CURRENT, NULL);
    wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologySet, 1000, NULL);
    CHECK(gcb.shutdowns == 0, "CLEAR_CURRENT does not shut down sink (got %ld)", (long)gcb.shutdowns);
    IMFMediaSession_ClearTopologies(sess);
    wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologiesCleared, 1000, NULL);
    CHECK(gcb.shutdowns == 0, "ClearTopologies does not shut down sink (got %ld)", (long)gcb.shutdowns);
    IMFMediaSession_Close(sess);
    wait_ev((IMFMediaEventGenerator *)sess, MESessionClosed, 1000, NULL);
    CHECK(gcb.shutdowns == 0, "Close after CLEAR_CURRENT does not shut down sink (got %ld)", (long)gcb.shutdowns);
    IMFMediaSession_Shutdown(sess);
    CHECK(gcb.shutdowns == 1, "Session Shutdown shuts down previously added sink (got %ld)", (long)gcb.shutdowns);

    IMFMediaSession_Release(sess);
    IMFTopologyNode_Release(on);
    IMFTopologyNode_Release(sn);
    IMFTopology_Release(topo);
    IMFStreamSink_Release(gss);
    IMFMediaSink_Release(gsink);
    IMFActivate_ShutdownObject(gact);
    IMFActivate_Release(gact);

    /* Deferred BeginGetEvent error propagation on Start */
    IMFMediaSession *sess2 = NULL;
    if (SUCCEEDED(MFCreateMediaSession(NULL, &sess2)) && sess2) {
        msrc.fail_bge = TRUE;
        GrabCb gcb2 = { { &g_gcb_vtbl }, 1, 0, 0 };
        IMFActivate *gact2 = NULL;
        IMFTopology *topo2 = NULL;
        IMFTopologyNode *sn2 = NULL, *on2 = NULL;
        MFCreateSampleGrabberSinkActivate(mt, &gcb2.iface, &gact2);
        MFCreateTopology(&topo2);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn2);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on2);
        IMFTopologyNode_SetUnknown(sn2, &MF_TOPONODE_SOURCE, (IUnknown *)&msrc.src);
        IMFTopologyNode_SetUnknown(sn2, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(sn2, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sds[0]);
        IMFTopologyNode_SetObject(on2, (IUnknown *)gact2);
        IMFTopology_AddNode(topo2, sn2);
        IMFTopology_AddNode(topo2, on2);
        IMFTopologyNode_ConnectOutput(sn2, 0, on2, 0);
        IMFMediaSession_SetTopology(sess2, 0, topo2);
        wait_ev((IMFMediaEventGenerator *)sess2, MESessionTopologySet, 1000, NULL);
        IMFMediaSession_Start(sess2, &kGUID_NULL, &pv);
        HRESULT start_st = S_OK;
        CHECK(wait_ev((IMFMediaEventGenerator *)sess2, MESessionStarted, 1000, &start_st) == S_OK && start_st == E_UNEXPECTED,
              "Deferred BeginGetEvent error propagates on Start (got 0x%08lx)", (unsigned long)start_st);
        IMFMediaSession_Shutdown(sess2);
        IMFMediaSession_Release(sess2);
        IMFTopologyNode_Release(on2);
        IMFTopologyNode_Release(sn2);
        IMFTopology_Release(topo2);
        IMFActivate_Release(gact2);
    }

    IMFMediaEventQueue_Shutdown(msrc.q);
    IMFMediaEventQueue_Release(msrc.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sds[1]);
    IMFStreamDescriptor_Release(sds[0]);
    IMFMediaType_Release(mt);
}

/* ---- 10. Review #1-#7: clock switch/reverse/overflow/concurrent Stop+Start, Sequencer probe,
 *          TypeHandler IUnknown identity, bad-pointer probes, SAR clock at rate=2.0 ---- */
static DWORD WINAPI clock_toggle_thread(void *arg)
{
    IMFPresentationClock *clk = (IMFPresentationClock *)arg;
    for (int i = 0; i < 40; i++) {
        IMFPresentationClock_Start(clk, 0);
        Sleep(1);
        IMFPresentationClock_Stop(clk);
    }
    return 0;
}

static void test_review_clock_and_identity(void)
{
    /* #1, #2, #3: live SetTimeSource switch custom->system, reverse-rate sort, INT64_MAX clamp, concurrent Stop+Start */
    IMFPresentationClock *clk = NULL;
    IMFTimer *timer = NULL;
    IMFRateControl *clk_rc = NULL;
    IMFPresentationTimeSource *sys = NULL;
    CustomTimeSource cts = { { &g_cts_ts_vtbl }, { &g_cts_cs_vtbl }, 1, 0, 0, 0 };
    MFCreatePresentationClock(&clk);
    MFCreateSystemTimeSource(&sys);
    IMFPresentationClock_QueryInterface(clk, &IID_IMFTimer, (void **)&timer);
    IMFPresentationClock_QueryInterface(clk, &IID_IMFRateControl, (void **)&clk_rc);

    /* Reverse-rate descending timer sort (#2c) */
    IMFPresentationClock_SetTimeSource(clk, &cts.ts);
    cts.now = 500000;
    IMFRateControl_SetRate(clk_rc, FALSE, -1.0f);
    IMFPresentationClock_Start(clk, 500000);
    {
        TimerOrderCb cb = { { &g_toc_vtbl }, 1, {0}, {0}, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        InitializeCriticalSection(&cb.cs);
        IMFAttributes *a1 = NULL, *a2 = NULL;
        IUnknown *k1 = NULL, *k2 = NULL;
        MFCreateAttributes(&a1, 1);
        MFCreateAttributes(&a2, 1);
        IMFAttributes_SetUINT32(a1, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        IMFAttributes_SetUINT32(a2, &MF_MT_ALL_SAMPLES_INDEPENDENT, 2);
        /* Register target 100000 (id=1) first, 200000 (id=2) second; at rate -1.0, 200000 must fire before 100000 */
        IMFTimer_SetTimer(timer, 0, 100000, &cb.iface, (IUnknown *)a1, &k1);
        IMFTimer_SetTimer(timer, 0, 200000, &cb.iface, (IUnknown *)a2, &k2);
        cts.now = 50000;
        CHECK(WaitForSingleObject(cb.done_ev, 1000) == WAIT_OBJECT_0, "Reverse-rate custom TS timers fired");
        EnterCriticalSection(&cb.cs);
        CHECK(cb.count == 2 && cb.fired[0] == 2 && cb.fired[1] == 1,
              "Reverse-rate timers fired descending (cnt=%d, [%d,%d])", cb.count, cb.fired[0], cb.fired[1]);
        LeaveCriticalSection(&cb.cs);
        if (k1) IUnknown_Release(k1);
        if (k2) IUnknown_Release(k2);
        IMFAttributes_Release(a1);
        IMFAttributes_Release(a2);
        CloseHandle(cb.done_ev);
        DeleteCriticalSection(&cb.cs);
    }
    IMFPresentationClock_Stop(clk);

    /* INT64_MAX near-overflow safety (#2b) */
    IMFRateControl_SetRate(clk_rc, FALSE, 1.0f);
    cts.now = 0x7fffffffffff0000LL;
    IMFPresentationClock_Start(clk, cts.now);
    {
        TimerOrderCb cb = { { &g_toc_vtbl }, 1, {0}, {0}, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        InitializeCriticalSection(&cb.cs);
        IMFAttributes *a1 = NULL;
        IUnknown *k1 = NULL;
        MFCreateAttributes(&a1, 1);
        IMFAttributes_SetUINT32(a1, &MF_MT_ALL_SAMPLES_INDEPENDENT, 7);
        IMFTimer_SetTimer(timer, 0, 0x7fffffffffffffffLL, &cb.iface, (IUnknown *)a1, &k1);
        cts.now = 0x7ffffffffffff000LL;
        Sleep(80);
        EnterCriticalSection(&cb.cs);
        CHECK(cb.count == 1 && cb.fired[0] == 7, "INT64_MAX timer fired without signed overflow (cnt=%d)", cb.count);
        LeaveCriticalSection(&cb.cs);
        if (k1) IUnknown_Release(k1);
        IMFAttributes_Release(a1);
        CloseHandle(cb.done_ev);
        DeleteCriticalSection(&cb.cs);
    }
    IMFPresentationClock_Stop(clk);

    /* Live SetTimeSource switch custom -> system while RUNNING reschedules pending timer (#3) */
    cts.now = 0;
    IMFPresentationClock_Start(clk, 0);
    {
        TimerOrderCb cb = { { &g_toc_vtbl }, 1, {0}, {0}, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        InitializeCriticalSection(&cb.cs);
        IMFAttributes *a1 = NULL;
        IUnknown *k1 = NULL;
        MFCreateAttributes(&a1, 1);
        IMFAttributes_SetUINT32(a1, &MF_MT_ALL_SAMPLES_INDEPENDENT, 9);
        IMFTimer_SetTimer(timer, 0, 300000, &cb.iface, (IUnknown *)a1, &k1); /* 30ms */
        CHECK(IMFPresentationClock_SetTimeSource(clk, sys) == S_OK, "Live SetTimeSource custom->system");
        for (int w = 0; w < 40; w++) {
            EnterCriticalSection(&cb.cs);
            int c = cb.count;
            LeaveCriticalSection(&cb.cs);
            if (c >= 1) break;
            Sleep(15);
        }
        EnterCriticalSection(&cb.cs);
        CHECK(cb.count == 1 && cb.fired[0] == 9, "Pending timer fired after custom->system switch (cnt=%d)", cb.count);
        LeaveCriticalSection(&cb.cs);
        if (k1) IUnknown_Release(k1);
        IMFAttributes_Release(a1);
        CloseHandle(cb.done_ev);
        DeleteCriticalSection(&cb.cs);
    }
    IMFPresentationClock_Stop(clk);

    /* Concurrent Stop + Start on custom TS does not deadlock (#1) */
    IMFPresentationClock_SetTimeSource(clk, &cts.ts);
    {
        HANDLE th = CreateThread(NULL, 0, clock_toggle_thread, clk, 0, NULL);
        for (int i = 0; i < 40; i++) {
            IMFPresentationClock_Stop(clk);
            Sleep(1);
            IMFPresentationClock_Start(clk, 0);
        }
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "Concurrent Stop+Start completed without deadlock");
        CloseHandle(th);
        IMFPresentationClock_Stop(clk);
    }

    IMFRateControl_Release(clk_rc);
    IMFTimer_Release(timer);
    IMFPresentationTimeSource_Release(sys);
    IMFPresentationClock_Release(clk);

    /* #4d: SequencerTopoProvider::GetMediaSourceTopology pointer probing + *topology zeroing */
    {
        typedef struct MyTopoProvider MyTopoProvider;
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(MyTopoProvider *, REFIID, void **);
            ULONG (WINAPI *AddRef)(MyTopoProvider *);
            ULONG (WINAPI *Release)(MyTopoProvider *);
            HRESULT (WINAPI *GetMediaSourceTopology)(MyTopoProvider *, IMFPresentationDescriptor *, IMFTopology **);
        } MyTopoProviderVtbl;
        struct MyTopoProvider { const MyTopoProviderVtbl *lpVtbl; };
        IMFSequencerSource *seq = NULL;
        MyTopoProvider *tp = NULL;
        if (SUCCEEDED(MFCreateSequencerSource(NULL, &seq)) && seq) {
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)seq, &kIID_IMFMediaSourceTopologyProvider, (void **)&tp)) && tp) {
                IMFTopology *sent = (IMFTopology *)(uintptr_t)0xdeadbeef;
                HRESULT hr = tp->lpVtbl->GetMediaSourceTopology(tp, NULL, &sent);
                CHECK(hr == E_POINTER && sent == NULL, "SequencerTopoProvider NULL pd zeroes *topology (hr=0x%08lx)", (unsigned long)hr);
                hr = tp->lpVtbl->GetMediaSourceTopology(tp, NULL, (IMFTopology **)(uintptr_t)0x10);
                CHECK(hr == E_POINTER, "SequencerTopoProvider bad out-ptr -> E_POINTER (hr=0x%08lx)", (unsigned long)hr);
                tp->lpVtbl->Release(tp);
            }
            IUnknown_Release((IUnknown *)seq);
        }
    }

    /* #5, #6, #7: TypeHandler IID_IUnknown identity, bad-pointer probes, and SAR clock at rate=2.0 */
    {
        IMFMediaSink *sar = NULL;
        if (SUCCEEDED(MFCreateAudioRenderer(NULL, &sar)) && sar) {
            IMFStreamSink *ss = NULL;
            IMFMediaTypeHandler *th = NULL;
            IUnknown *u_ss = NULL, *u_th = NULL;
            IMFMediaSink_GetStreamSinkByIndex(sar, 0, &ss);
            IMFStreamSink_GetMediaTypeHandler(ss, &th);
            IMFStreamSink_QueryInterface(ss, &IID_IUnknown, (void **)&u_ss);
            IMFMediaTypeHandler_QueryInterface(th, &IID_IUnknown, (void **)&u_th);
            CHECK(u_ss != NULL && u_ss == u_th, "TypeHandler QI(IUnknown) == StreamSink QI(IUnknown) (%p vs %p)", (void *)u_ss, (void *)u_th);
            if (u_ss) IUnknown_Release(u_ss);
            if (u_th) IUnknown_Release(u_th);

            /* #6: bad guest pointer probes must return E_POINTER without crashing */
            void *bad = (void *)(uintptr_t)0x10;
            CHECK(IMFMediaTypeHandler_GetMediaTypeCount(th, (DWORD *)bad) == E_POINTER, "TypeHandler GetMediaTypeCount bad ptr");
            CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, (IMFMediaType **)bad) == E_POINTER, "TypeHandler GetMediaTypeByIndex bad ptr");
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(th, (IMFMediaType **)bad) == E_POINTER, "TypeHandler GetCurrentMediaType bad ptr");
            CHECK(IMFMediaTypeHandler_GetMajorType(th, (GUID *)bad) == E_POINTER, "TypeHandler GetMajorType bad ptr");
            CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(th, (IMFMediaType *)bad, NULL) == E_POINTER, "TypeHandler IsMediaTypeSupported bad type");
            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(th, (IMFMediaType *)bad) == E_POINTER, "TypeHandler SetCurrentMediaType bad type");
            CHECK(IMFStreamSink_GetIdentifier(ss, (DWORD *)bad) == E_POINTER, "StreamSink GetIdentifier bad ptr");

            IMFRateSupport *rs = NULL;
            IMFPresentationTimeSource *ts = NULL;
            IMFMediaSink_QueryInterface(sar, &IID_IMFRateSupport, (void **)&rs);
            IMFMediaSink_QueryInterface(sar, &IID_IMFPresentationTimeSource, (void **)&ts);
            CHECK(IMFRateSupport_GetSlowestRate(rs, MFRATE_FORWARD, FALSE, (float *)bad) == E_POINTER, "RateSupport GetSlowestRate bad ptr");
            CHECK(IMFRateSupport_GetFastestRate(rs, MFRATE_FORWARD, FALSE, (float *)bad) == E_POINTER, "RateSupport GetFastestRate bad ptr");
            CHECK(IMFRateSupport_IsRateSupported(rs, FALSE, 1.0f, (float *)bad) == E_POINTER, "RateSupport IsRateSupported bad ptr");
            CHECK(IMFPresentationTimeSource_GetClockCharacteristics(ts, (DWORD *)bad) == E_POINTER, "TimeSource GetClockCharacteristics bad ptr");
            CHECK(IMFPresentationTimeSource_GetContinuityKey(ts, (DWORD *)bad) == E_POINTER, "TimeSource GetContinuityKey bad ptr");
            CHECK(IMFPresentationTimeSource_GetState(ts, 0, (MFCLOCK_STATE *)bad) == E_POINTER, "TimeSource GetState bad ptr");
            CHECK(IMFPresentationTimeSource_GetProperties(ts, (MFCLOCK_PROPERTIES *)bad) == E_POINTER, "TimeSource GetProperties bad ptr");
            CHECK(IMFPresentationTimeSource_GetUnderlyingClock(ts, (IMFClock **)bad) == E_POINTER, "TimeSource GetUnderlyingClock bad ptr");
            CHECK(MFCreateSampleGrabberSinkActivate((IMFMediaType *)bad, (IMFSampleGrabberSinkCallback *)bad, (IMFActivate **)bad) == E_POINTER,
                  "MFCreateSampleGrabberSinkActivate bad ptrs");

            /* #7: SAR presentation clock advances at rate=2.0 without samples rendered */
            IMFMediaType *t0 = NULL;
            IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &t0);
            IMFMediaTypeHandler_SetCurrentMediaType(th, t0);
            IMFPresentationClock *sclk = NULL;
            IMFRateControl *src_rc = NULL;
            MFCreatePresentationClock(&sclk);
            IMFPresentationClock_SetTimeSource(sclk, ts);
            IMFMediaSink_SetPresentationClock(sar, sclk);
            IMFPresentationClock_QueryInterface(sclk, &IID_IMFRateControl, (void **)&src_rc);
            IMFRateControl_SetRate(src_rc, FALSE, 2.0f);
            IMFPresentationClock_Start(sclk, 0);
            Sleep(60);
            MFTIME now2x = 0;
            CHECK(IMFPresentationClock_GetTime(sclk, &now2x) == S_OK && now2x > 200000,
                  "SAR clock advances at rate=2.0 without rendered samples (got %lld)", (long long)now2x);
            IMFPresentationClock_Stop(sclk);
            IMFMediaSink_Shutdown(sar);
            IMFRateControl_Release(src_rc);
            IMFPresentationClock_Release(sclk);
            IMFMediaType_Release(t0);
            IMFPresentationTimeSource_Release(ts);
            IMFRateSupport_Release(rs);
            IMFMediaTypeHandler_Release(th);
            IMFStreamSink_Release(ss);
            IMFMediaSink_Release(sar);
        }
    }
}

/* ---- 11. Review #8: mfsource.cpp Start() duration bounds & negative start ---- */
static void test_review_source_start_bounds(void)
{
    WCHAR tmpdir[MAX_PATH], wavpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"mfs", 0, wavpath);
    wcscat(wavpath, L".wav");

    /* Write a minimal valid 0.2s 44100 Hz 16-bit mono PCM WAV file */
    DWORD data_bytes = 17640; /* 0.2 s */
    BYTE hdr[44];
    memcpy(hdr + 0, "RIFF", 4);
    *(DWORD *)(hdr + 4) = 36 + data_bytes;
    memcpy(hdr + 8, "WAVEfmt ", 8);
    *(DWORD *)(hdr + 16) = 16;
    *(WORD *)(hdr + 20) = 1; /* PCM */
    *(WORD *)(hdr + 22) = 1; /* mono */
    *(DWORD *)(hdr + 24) = 44100;
    *(DWORD *)(hdr + 28) = 88200;
    *(WORD *)(hdr + 32) = 2;
    *(WORD *)(hdr + 34) = 16;
    memcpy(hdr + 36, "data", 4);
    *(DWORD *)(hdr + 40) = data_bytes;

    HANDLE hf = CreateFileW(wavpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        BYTE *zeros = (BYTE *)calloc(1, data_bytes);
        WriteFile(hf, hdr, sizeof(hdr), &wr, NULL);
        WriteFile(hf, zeros, data_bytes, &wr, NULL);
        free(zeros);
        CloseHandle(hf);
    }

    IMFSourceResolver *res = NULL;
    if (SUCCEEDED(MFCreateSourceResolver(&res)) && res) {
        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;
        HRESULT hr = IMFSourceResolver_CreateObjectFromURL(res, wavpath, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
        if (SUCCEEDED(hr) && unk) {
            IMFMediaSource *src = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&src)) && src) {
                IMFPresentationDescriptor *pd = NULL;
                IMFMediaSource_CreatePresentationDescriptor(src, &pd);
                PROPVARIANT pv;
                PropVariantInit(&pv);
                pv.vt = VT_I8;
                pv.hVal.QuadPart = 100000000LL; /* 10s > 0.2s */
                hr = IMFMediaSource_Start(src, pd, &kGUID_NULL, &pv);
                CHECK(hr == (HRESULT)0xC00D36E5 /* MF_E_INVALID_POSITION */,
                      "Source::Start beyond MF_PD_DURATION -> MF_E_INVALID_POSITION (got 0x%08lx)", (unsigned long)hr);

                pv.hVal.QuadPart = -500000LL; /* negative start clamped to 0 */
                hr = IMFMediaSource_Start(src, pd, &kGUID_NULL, &pv);
                CHECK(hr == S_OK, "Source::Start negative start -> S_OK (got 0x%08lx)", (unsigned long)hr);
                CHECK(wait_ev((IMFMediaEventGenerator *)src, MESourceStarted, 1000, NULL) == S_OK,
                      "Source::Start negative start emitted MESourceStarted");
                IMFMediaSource_Stop(src);
                wait_ev((IMFMediaEventGenerator *)src, MESourceStopped, 1000, NULL);
                IMFMediaSource_Shutdown(src);
                IMFPresentationDescriptor_Release(pd);
                IMFMediaSource_Release(src);
            }
            IUnknown_Release(unk);
        }
        IMFSourceResolver_Release(res);
    }
    DeleteFileW(wavpath);
}

/* ---- 12. Review #9: Session async MFT (601/602/603 + MF_TRANSFORM_ASYNC_UNLOCK) & P_PREROLL ---- */
static const GUID kMF_TRANSFORM_ASYNC        = {0xf81a699a,0x649a,0x497d,{0x8c,0x73,0x29,0xf8,0xfe,0xd6,0xad,0x7a}};
static const GUID kMF_TRANSFORM_ASYNC_UNLOCK = {0xe5666d6b,0x3422,0x4eb6,{0xa4,0x21,0xda,0x7d,0xb1,0xf8,0xe2,0x07}};

typedef struct {
    IMFTransform mft;
    IMFMediaEventGenerator eg;
    LONG ref;
    IMFAttributes *attrs;
    IMFMediaEventQueue *q;
    IMFMediaType *mt;
    IMFSample *held;
} AsyncPassMft;

static AsyncPassMft *apm_from_mft(IMFTransform *i) { return (AsyncPassMft *)i; }
static AsyncPassMft *apm_from_eg(IMFMediaEventGenerator *i) { return (AsyncPassMft *)((char *)i - offsetof(AsyncPassMft, eg)); }
static HRESULT WINAPI apm_qi(IMFTransform *i, REFIID riid, void **out)
{
    AsyncPassMft *m = apm_from_mft(i);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFTransform)) { *out = &m->mft; InterlockedIncrement(&m->ref); return S_OK; }
    if (IsEqualIID(riid, &IID_IMFMediaEventGenerator)) { *out = &m->eg; InterlockedIncrement(&m->ref); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI apm_ar(IMFTransform *i) { return (ULONG)InterlockedIncrement(&apm_from_mft(i)->ref); }
static ULONG WINAPI apm_rl(IMFTransform *i) { return (ULONG)InterlockedDecrement(&apm_from_mft(i)->ref); }
static HRESULT WINAPI apm_get_slim(IMFTransform *i, DWORD *a, DWORD *b, DWORD *c, DWORD *d) { (void)i; *a=*b=*c=*d=1; return S_OK; }
static HRESULT WINAPI apm_get_scnt(IMFTransform *i, DWORD *a, DWORD *b) { (void)i; *a=*b=1; return S_OK; }
static HRESULT WINAPI apm_get_sids(IMFTransform *i, DWORD a, DWORD *b, DWORD c, DWORD *d) { (void)i; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI apm_get_isi(IMFTransform *i, DWORD id, MFT_INPUT_STREAM_INFO *info) { (void)i; (void)id; memset(info, 0, sizeof *info); return S_OK; }
static HRESULT WINAPI apm_get_osi(IMFTransform *i, DWORD id, MFT_OUTPUT_STREAM_INFO *info) { (void)i; (void)id; memset(info, 0, sizeof *info); info->dwFlags = MFT_OUTPUT_STREAM_PROVIDES_SAMPLES; return S_OK; }
static HRESULT WINAPI apm_get_attrs(IMFTransform *i, IMFAttributes **a) { *a = apm_from_mft(i)->attrs; IMFAttributes_AddRef(*a); return S_OK; }
static HRESULT WINAPI apm_get_isa(IMFTransform *i, DWORD id, IMFAttributes **a) { (void)i; (void)id; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI apm_get_osa(IMFTransform *i, DWORD id, IMFAttributes **a) { (void)i; (void)id; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI apm_del_is(IMFTransform *i, DWORD id) { (void)i; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI apm_add_is(IMFTransform *i, DWORD c, DWORD *ids) { (void)i; (void)c; (void)ids; return E_NOTIMPL; }
static HRESULT WINAPI apm_get_iat(IMFTransform *i, DWORD id, DWORD idx, IMFMediaType **t)
{ (void)id; if (idx) return MF_E_NO_MORE_TYPES; *t = apm_from_mft(i)->mt; IMFMediaType_AddRef(*t); return S_OK; }
static HRESULT WINAPI apm_get_oat(IMFTransform *i, DWORD id, DWORD idx, IMFMediaType **t)
{ (void)id; if (idx) return MF_E_NO_MORE_TYPES; *t = apm_from_mft(i)->mt; IMFMediaType_AddRef(*t); return S_OK; }
static HRESULT WINAPI apm_set_it(IMFTransform *i, DWORD id, IMFMediaType *t, DWORD f) { (void)i; (void)id; (void)t; (void)f; return S_OK; }
static HRESULT WINAPI apm_set_ot(IMFTransform *i, DWORD id, IMFMediaType *t, DWORD f) { (void)i; (void)id; (void)t; (void)f; return S_OK; }
static HRESULT WINAPI apm_get_ict(IMFTransform *i, DWORD id, IMFMediaType **t)
{ (void)id; *t = apm_from_mft(i)->mt; IMFMediaType_AddRef(*t); return S_OK; }
static HRESULT WINAPI apm_get_oct(IMFTransform *i, DWORD id, IMFMediaType **t)
{ (void)id; *t = apm_from_mft(i)->mt; IMFMediaType_AddRef(*t); return S_OK; }
static HRESULT WINAPI apm_get_ist(IMFTransform *i, DWORD id, DWORD *f) { (void)i; (void)id; *f = MFT_INPUT_STATUS_ACCEPT_DATA; return S_OK; }
static HRESULT WINAPI apm_get_ost(IMFTransform *i, DWORD *f) { (void)i; *f = 0; return S_OK; }
static HRESULT WINAPI apm_set_ob(IMFTransform *i, LONGLONG a, LONGLONG b) { (void)i; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI apm_proc_ev(IMFTransform *i, DWORD id, IMFMediaEvent *e) { (void)i; (void)id; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI apm_proc_msg(IMFTransform *i, MFT_MESSAGE_TYPE msg, ULONG_PTR p)
{
    AsyncPassMft *m = apm_from_mft(i);
    (void)p;
    if (msg == MFT_MESSAGE_NOTIFY_START_OF_STREAM) {
        PROPVARIANT v; PropVariantInit(&v);
        IMFMediaEventQueue_QueueEventParamVar(m->q, 601 /* METransformNeedInput */, &kGUID_NULL, S_OK, &v);
    } else if (msg == MFT_MESSAGE_COMMAND_DRAIN) {
        PROPVARIANT v; PropVariantInit(&v);
        IMFMediaEventQueue_QueueEventParamVar(m->q, 603 /* METransformDrainComplete */, &kGUID_NULL, S_OK, &v);
    }
    return S_OK;
}
static HRESULT WINAPI apm_proc_in(IMFTransform *i, DWORD id, IMFSample *s, DWORD f)
{
    AsyncPassMft *m = apm_from_mft(i);
    (void)id; (void)f;
    if (m->held) IMFSample_Release(m->held);
    m->held = s;
    if (s) IMFSample_AddRef(s);
    PROPVARIANT v; PropVariantInit(&v);
    IMFMediaEventQueue_QueueEventParamVar(m->q, 602 /* METransformHaveOutput */, &kGUID_NULL, S_OK, &v);
    return S_OK;
}
static HRESULT WINAPI apm_proc_out(IMFTransform *i, DWORD f, DWORD cnt, MFT_OUTPUT_DATA_BUFFER *buf, DWORD *st)
{
    AsyncPassMft *m = apm_from_mft(i);
    (void)f; (void)cnt;
    *st = 0;
    if (!m->held) return MF_E_TRANSFORM_NEED_MORE_INPUT;
    buf[0].pSample = m->held;
    m->held = NULL;
    {
        PROPVARIANT v; PropVariantInit(&v);
        IMFMediaEventQueue_QueueEventParamVar(m->q, 601 /* METransformNeedInput */, &kGUID_NULL, S_OK, &v);
    }
    return S_OK;
}
static IMFTransformVtbl g_apm_vtbl = {
    apm_qi, apm_ar, apm_rl, apm_get_slim, apm_get_scnt, apm_get_sids,
    apm_get_isi, apm_get_osi, apm_get_attrs, apm_get_isa, apm_get_osa,
    apm_del_is, apm_add_is, apm_get_iat, apm_get_oat, apm_set_it, apm_set_ot,
    apm_get_ict, apm_get_oct, apm_get_ist, apm_get_ost, apm_set_ob,
    apm_proc_ev, apm_proc_msg, apm_proc_in, apm_proc_out
};
static HRESULT WINAPI apm_eg_qi(IMFMediaEventGenerator *i, REFIID r, void **o) { return apm_qi(&apm_from_eg(i)->mft, r, o); }
static ULONG WINAPI apm_eg_ar(IMFMediaEventGenerator *i) { return apm_ar(&apm_from_eg(i)->mft); }
static ULONG WINAPI apm_eg_rl(IMFMediaEventGenerator *i) { return apm_rl(&apm_from_eg(i)->mft); }
static HRESULT WINAPI apm_eg_ge(IMFMediaEventGenerator *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(apm_from_eg(i)->q, f, e); }
static HRESULT WINAPI apm_eg_bge(IMFMediaEventGenerator *i, IMFAsyncCallback *cb, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(apm_from_eg(i)->q, cb, s); }
static HRESULT WINAPI apm_eg_ege(IMFMediaEventGenerator *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(apm_from_eg(i)->q, r, e); }
static HRESULT WINAPI apm_eg_qe(IMFMediaEventGenerator *i, MediaEventType t, REFGUID g, HRESULT s, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(apm_from_eg(i)->q, t, g, s, v); }
static IMFMediaEventGeneratorVtbl g_apm_eg_vtbl = { apm_eg_qi, apm_eg_ar, apm_eg_rl, apm_eg_ge, apm_eg_bge, apm_eg_ege, apm_eg_qe };

/* Minimal single-sample MockStream for async MFT + SAR preroll test */
typedef struct {
    IMFMediaStream stream;
    LONG ref;
    IMFMediaSource *src;
    IMFStreamDescriptor *sd;
    IMFMediaEventQueue *q;
    int sent;
} OneSampleStream;

static HRESULT WINAPI oss_qi(IMFMediaStream *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaStream)) {
        *o = i; InterlockedIncrement(&((OneSampleStream *)i)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI oss_ar(IMFMediaStream *i) { return (ULONG)InterlockedIncrement(&((OneSampleStream *)i)->ref); }
static ULONG WINAPI oss_rl(IMFMediaStream *i) { return (ULONG)InterlockedDecrement(&((OneSampleStream *)i)->ref); }
static HRESULT WINAPI oss_ge(IMFMediaStream *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((OneSampleStream *)i)->q, f, e); }
static HRESULT WINAPI oss_bge(IMFMediaStream *i, IMFAsyncCallback *cb, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((OneSampleStream *)i)->q, cb, s); }
static HRESULT WINAPI oss_ege(IMFMediaStream *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((OneSampleStream *)i)->q, r, e); }
static HRESULT WINAPI oss_qe(IMFMediaStream *i, MediaEventType t, REFGUID g, HRESULT s, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((OneSampleStream *)i)->q, t, g, s, v); }
static HRESULT WINAPI oss_gms(IMFMediaStream *i, IMFMediaSource **s) { *s = ((OneSampleStream *)i)->src; IMFMediaSource_AddRef(*s); return S_OK; }
static HRESULT WINAPI oss_gsd(IMFMediaStream *i, IMFStreamDescriptor **sd) { *sd = ((OneSampleStream *)i)->sd; IMFStreamDescriptor_AddRef(*sd); return S_OK; }
static HRESULT WINAPI oss_req(IMFMediaStream *i, IUnknown *tok)
{
    OneSampleStream *o = (OneSampleStream *)i;
    (void)tok;
    PROPVARIANT v; PropVariantInit(&v);
    if (o->sent < 1) {
        o->sent++;
        IMFSample *s = make_sample(0, 2000000, 38400);
        v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)s;
        IMFMediaEventQueue_QueueEventParamVar(o->q, MEMediaSample, &kGUID_NULL, S_OK, &v);
        IMFSample_Release(s);
    } else {
        IMFMediaEventQueue_QueueEventParamVar(o->q, MEEndOfStream, &kGUID_NULL, S_OK, &v);
        IMFMediaSource_QueueEvent(o->src, MEEndOfPresentation, &kGUID_NULL, S_OK, &v);
    }
    return S_OK;
}
static IMFMediaStreamVtbl g_oss_vtbl = { oss_qi, oss_ar, oss_rl, oss_ge, oss_bge, oss_ege, oss_qe, oss_gms, oss_gsd, oss_req };

typedef struct {
    IMFMediaSource src;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    OneSampleStream *st;
} OneSampleSource;
static HRESULT WINAPI osrc_qi(IMFMediaSource *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        *o = i; InterlockedIncrement(&((OneSampleSource *)i)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI osrc_ar(IMFMediaSource *i) { return (ULONG)InterlockedIncrement(&((OneSampleSource *)i)->ref); }
static ULONG WINAPI osrc_rl(IMFMediaSource *i) { return (ULONG)InterlockedDecrement(&((OneSampleSource *)i)->ref); }
static HRESULT WINAPI osrc_ge(IMFMediaSource *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((OneSampleSource *)i)->q, f, e); }
static HRESULT WINAPI osrc_bge(IMFMediaSource *i, IMFAsyncCallback *cb, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((OneSampleSource *)i)->q, cb, s); }
static HRESULT WINAPI osrc_ege(IMFMediaSource *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((OneSampleSource *)i)->q, r, e); }
static HRESULT WINAPI osrc_qe(IMFMediaSource *i, MediaEventType t, REFGUID g, HRESULT s, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((OneSampleSource *)i)->q, t, g, s, v); }
static HRESULT WINAPI osrc_chars(IMFMediaSource *i, DWORD *c) { (void)i; *c = MFMEDIASOURCE_CAN_PAUSE; return S_OK; }
static HRESULT WINAPI osrc_cpd(IMFMediaSource *i, IMFPresentationDescriptor **pd) { *pd = ((OneSampleSource *)i)->pd; IMFPresentationDescriptor_AddRef(*pd); return S_OK; }
static HRESULT WINAPI osrc_start(IMFMediaSource *i, IMFPresentationDescriptor *pd, const GUID *f, const PROPVARIANT *p)
{
    OneSampleSource *m = (OneSampleSource *)i;
    (void)pd; (void)f; (void)p;
    PROPVARIANT v; PropVariantInit(&v);
    v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&m->st->stream;
    IMFMediaEventQueue_QueueEventParamVar(m->q, MENewStream, &kGUID_NULL, S_OK, &v);
    PropVariantInit(&v);
    IMFMediaEventQueue_QueueEventParamVar(m->q, MESourceStarted, &kGUID_NULL, S_OK, &v);
    IMFMediaEventQueue_QueueEventParamVar(m->st->q, MEStreamStarted, &kGUID_NULL, S_OK, &v);
    return S_OK;
}
static HRESULT WINAPI osrc_stop(IMFMediaSource *i) { (void)i; return S_OK; }
static HRESULT WINAPI osrc_pause(IMFMediaSource *i) { (void)i; return S_OK; }
static HRESULT WINAPI osrc_shut(IMFMediaSource *i) { IMFMediaEventQueue_Shutdown(((OneSampleSource *)i)->q); return S_OK; }
static IMFMediaSourceVtbl g_osrc_vtbl = { osrc_qi, osrc_ar, osrc_rl, osrc_ge, osrc_bge, osrc_ege, osrc_qe, osrc_chars, osrc_cpd, osrc_start, osrc_stop, osrc_pause, osrc_shut };

static void test_review_async_mft_and_preroll(void)
{
    IMFMediaSink *sar = NULL;
    IMFStreamSink *sar_ss = NULL;
    IMFMediaTypeHandler *th = NULL;
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateAudioRenderer(NULL, &sar)) || !sar) return;
    IMFMediaSink_GetStreamSinkByIndex(sar, 0, &sar_ss);
    IMFStreamSink_GetMediaTypeHandler(sar_ss, &th);
    IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &mt);
    IMFMediaTypeHandler_SetCurrentMediaType(th, mt);

    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    MFCreateStreamDescriptor(0, 1, &mt, &sd);
    MFCreatePresentationDescriptor(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    OneSampleStream ost = { { &g_oss_vtbl }, 1, NULL, sd, NULL, 0 };
    OneSampleSource osrc = { { &g_osrc_vtbl }, 1, NULL, pd, &ost };
    ost.src = &osrc.src;
    MFCreateEventQueue(&ost.q);
    MFCreateEventQueue(&osrc.q);

    AsyncPassMft apm = { { &g_apm_vtbl }, { &g_apm_eg_vtbl }, 1, NULL, NULL, mt, NULL };
    MFCreateAttributes(&apm.attrs, 2);
    IMFAttributes_SetUINT32(apm.attrs, &kMF_TRANSFORM_ASYNC, 1);
    MFCreateEventQueue(&apm.q);

    IMFTopology *topo = NULL;
    IMFTopologyNode *sn = NULL, *tn = NULL, *on = NULL;
    MFCreateTopology(&topo);
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
    MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &tn);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&osrc.src);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
    IMFTopologyNode_SetObject(tn, (IUnknown *)&apm.mft);
    IMFTopologyNode_SetObject(on, (IUnknown *)sar_ss);
    IMFTopology_AddNode(topo, sn);
    IMFTopology_AddNode(topo, tn);
    IMFTopology_AddNode(topo, on);
    IMFTopologyNode_ConnectOutput(sn, 0, tn, 0);
    IMFTopologyNode_ConnectOutput(tn, 0, on, 0);

    IMFMediaSession *sess = NULL;
    MFCreateMediaSession(NULL, &sess);
    IMFMediaSession_SetTopology(sess, 0, topo);
    HRESULT st = E_FAIL;
    CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionTopologySet, 2000, &st) == S_OK && st == S_OK,
          "Async MFT + SAR preroll SetTopology S_OK (0x%08lx)", (unsigned long)st);

    UINT32 unlocked = 0;
    IMFAttributes_GetUINT32(apm.attrs, &kMF_TRANSFORM_ASYNC_UNLOCK, &unlocked);
    CHECK(unlocked == 1, "Session unlocked async MFT (MF_TRANSFORM_ASYNC_UNLOCK=%u)", unlocked);

    PROPVARIANT pv; PropVariantInit(&pv);
    IMFMediaSession_Start(sess, &kGUID_NULL, &pv);
    CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionStarted, 3000, &st) == S_OK && st == S_OK,
          "Async MFT + SAR preroll completed P_PREROLL and emitted MESessionStarted");
    CHECK(wait_ev((IMFMediaEventGenerator *)sess, MESessionEnded, 4000, NULL) == S_OK,
          "Async MFT + SAR preroll drained (601->602->603) and emitted MESessionEnded");

    IMFMediaSession_Shutdown(sess);
    IMFMediaSession_Release(sess);
    IMFTopologyNode_Release(on);
    IMFTopologyNode_Release(tn);
    IMFTopologyNode_Release(sn);
    IMFTopology_Release(topo);
    if (apm.held) IMFSample_Release(apm.held);
    IMFMediaEventQueue_Shutdown(apm.q);
    IMFMediaEventQueue_Release(apm.q);
    IMFAttributes_Release(apm.attrs);
    IMFMediaEventQueue_Shutdown(ost.q);
    IMFMediaEventQueue_Release(ost.q);
    IMFMediaEventQueue_Shutdown(osrc.q);
    IMFMediaEventQueue_Release(osrc.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
    IMFMediaTypeHandler_Release(th);
    IMFStreamSink_Release(sar_ss);
    IMFMediaSink_Release(sar);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);

    test_sequencer_topo_provider();
    test_simple_type_handler();
    test_topo_primary_output_and_protected_env();
    test_mpeg4_sink_parity();
    test_presentation_clock_sinks_and_custom_ts();
    test_event_queue_shutdown_cancels_pending();
    test_sample_grabber_parity();
    test_sar_parity();
    test_media_session_parity();
    test_review_clock_and_identity();
    test_review_source_start_bounds();
    test_review_async_mft_and_preroll();

    MFShutdown();
    CoUninitialize();

    printf("wave_bt_dplay_sapi_mf_1439: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_WAVE_BT_DPLAY_SAPI_MF_1439 OK\n");
        return 0;
    }
    return 1;
}
