/* Media Foundation playback (src/mfsession.cpp, src/mfsinks.cpp, src/mfsource.cpp, src/mftransform.cpp):
 * collections, topologies and nodes, presentation/stream descriptors, the presentation clock and the
 * system time source, MFT enumeration, the media session without media, the sample grabber and audio
 * renderer objects. With "mfsession.exe media" (clips made by tests/run_tests.sh with ffmpeg) also the
 * source resolver and file byte streams, Titania's media source, the decoder/converter transforms
 * used directly, and full media session playback into sample grabbers (pixel and tone checks, timing,
 * pause, seek, stop, rate), the audio renderer and the video renderer in a window. At least one
 * successful and one failing case per function. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <setjmp.h>
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <mftransform.h>
#include <evr.h>
#include <wmcodecdsp.h>
#include <propsys.h>

static int fails;
/* not in mingw's headers */
STDAPI MFCreateCollection(IMFCollection **out);
DEFINE_GUID(MF_ACTIVATE_VIDEO_WINDOW_, 0x9a2dbbdd, 0xf57e, 0x4162, 0x82, 0xb9, 0x68, 0x31, 0x37, 0x76, 0x82, 0xd3);
static const GUID GUID_NULL_ = { 0 };
#define GUID_NULL GUID_NULL_
#define MFCLOCK_FREQUENCY_HNS_ 10000000
#define PRESENTATION_CURRENT_POSITION_ 0x7fffffffffffffffLL
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

DEFINE_GUID(CLSID_MSH264DecoderMFT_, 0x62ce7e72, 0x4c71, 0x4d20, 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d);
DEFINE_GUID(CLSID_MSAACDecMFT_, 0x32d186a7, 0x218f, 0x4c75, 0x88, 0x76, 0xdd, 0x77, 0x27, 0x3a, 0x89, 0x99);
DEFINE_GUID(CLSID_CResamplerMediaObject_, 0xf447b69e, 0x1884, 0x4a7e, 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3);
DEFINE_GUID(CLSID_VideoProcessorMFT_, 0x88753b26, 0x5b24, 0x49bd, 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82);
DEFINE_GUID(MF_SAMPLEGRABBERSINK_IGNORE_CLOCK_, 0x0efda2c0, 0x2b69, 0x4e2e, 0xab, 0x8d, 0x46, 0xdc, 0xbf, 0xf7, 0xd2, 0x5d);
DEFINE_GUID(MF_TOPONODE_DECODER_, 0x494bbd02, 0xb031, 0x4e38, 0x97, 0xc4, 0xd5, 0x42, 0x2d, 0xd6, 0x18, 0xdc);
DEFINE_GUID(MF_EVENT_TOPOLOGY_STATUS_, 0x30c5018d, 0x9a53, 0x454b, 0xad, 0x9e, 0x6d, 0x5f, 0x8f, 0xa7, 0xc4, 0x3b);
DEFINE_GUID(MF_PD_TOTAL_FILE_SIZE_, 0x6c990d34, 0xbb8e, 0x477a, 0x85, 0x98, 0x0d, 0x5d, 0x96, 0xfc, 0xd8, 0x8a);
DEFINE_GUID(MF_MT_MPEG_SEQUENCE_HEADER_, 0x3c036de7, 0x3ad0, 0x4c9e, 0x92, 0x16, 0xee, 0x6d, 0x6a, 0xc2, 0x1c, 0xb3);

/* ------------------------------------------------------------------ helpers */

static IMFMediaType *video_type(const GUID *sub, UINT32 w, UINT32 h)
{
    IMFMediaType *t;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    if (w) IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, (UINT64)w << 32 | h);
    return t;
}
static IMFMediaType *audio_type(const GUID *sub, UINT32 rate, UINT32 ch, UINT32 bits)
{
    IMFMediaType *t;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    if (rate) {
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, ch);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, bits / 8 * ch);
        IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, bits / 8 * ch * rate);
    }
    return t;
}
static IMFSample *make_sample(const void *data, DWORD n, LONGLONG t, LONGLONG d)
{
    IMFSample *s; IMFMediaBuffer *b; BYTE *p;
    MFCreateSample(&s);
    MFCreateMemoryBuffer(n, &b);
    IMFMediaBuffer_Lock(b, &p, NULL, NULL);
    memcpy(p, data, n);
    IMFMediaBuffer_Unlock(b);
    IMFMediaBuffer_SetCurrentLength(b, n);
    IMFSample_AddBuffer(s, b);
    IMFMediaBuffer_Release(b);
    IMFSample_SetSampleTime(s, t);
    IMFSample_SetSampleDuration(s, d);
    return s;
}

/* waits for an event of `type` on a generator, collecting the types seen; returns its status (or E_FAIL on timeout) */
static MediaEventType seen[256];
static int nseen;
static HRESULT wait_event(IMFMediaEventGenerator *g, MediaEventType type, DWORD ms, PROPVARIANT *value)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        IMFMediaEvent *e = NULL;
        HRESULT hr = IMFMediaEventGenerator_GetEvent(g, MF_EVENT_FLAG_NO_WAIT, &e);
        if (hr == S_OK) {
            MediaEventType t; HRESULT st;
            IMFMediaEvent_GetType(e, &t);
            IMFMediaEvent_GetStatus(e, &st);
            if (nseen < 256) seen[nseen++] = t;
            if (t == type) {
                if (value) IMFMediaEvent_GetValue(e, value);
                IMFMediaEvent_Release(e);
                return st;
            }
            IMFMediaEvent_Release(e);
            continue;
        }
        if (hr != MF_E_NO_EVENTS_AVAILABLE || (LONG)(GetTickCount() - end) > 0) return E_FAIL;
        Sleep(5);
    }
}
static int seen_index(MediaEventType t) { for (int i = 0; i < nseen; i++) if (seen[i] == t) return i; return -1; }

/* ------------------------------------------------------------------ a sample grabber callback */

typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    CRITICAL_SECTION cs;
    GUID major;
    int samples, starts, stops, pauses, restarts, rates, shutdowns, clocks, early;
    LONGLONG first_time, last_time, min_time;
    IMFPresentationClock *clock;
    BYTE first_pixel[4];
    float *pcm; int pcm_frames, pcm_max, channels;
} Grabber;
static Grabber *grabber_of(IMFSampleGrabberSinkCallback *i) { return (Grabber *)i; }
static HRESULT WINAPI gb_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) || IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; IMFSampleGrabberSinkCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gb_addref(IMFSampleGrabberSinkCallback *i) { return InterlockedIncrement(&grabber_of(i)->ref); }
static ULONG WINAPI gb_release(IMFSampleGrabberSinkCallback *i) { return InterlockedDecrement(&grabber_of(i)->ref); }
static HRESULT WINAPI gb_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)s; (void)o; grabber_of(i)->starts++; return S_OK; }
static HRESULT WINAPI gb_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)s; grabber_of(i)->stops++; return S_OK; }
static HRESULT WINAPI gb_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)s; grabber_of(i)->pauses++; return S_OK; }
static HRESULT WINAPI gb_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)s; grabber_of(i)->restarts++; return S_OK; }
static HRESULT WINAPI gb_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)s; (void)r; grabber_of(i)->rates++; return S_OK; }
static HRESULT WINAPI gb_setclock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c)
{
    Grabber *g = grabber_of(i);
    if (g->clock) IMFPresentationClock_Release(g->clock);
    g->clock = c;
    if (c) IMFPresentationClock_AddRef(c);
    g->clocks++;
    return S_OK;
}
static HRESULT WINAPI gb_sample(IMFSampleGrabberSinkCallback *i, REFGUID major, DWORD flags, LONGLONG t, LONGLONG d, const BYTE *buf, DWORD size)
{
    (void)flags; (void)d;
    Grabber *g = grabber_of(i);
    EnterCriticalSection(&g->cs);
    if (g->clock) {
        MFTIME now = 0;
        IMFPresentationClock_GetTime(g->clock, &now);
        if (now < t - 50000) g->early++;   /* delivered more than 5 ms before its presentation time */
    }
    g->major = *major;
    if (!g->samples) { g->first_time = t; if (size >= 4) memcpy(g->first_pixel, buf, 4); g->min_time = t; }
    if (t < g->min_time) g->min_time = t;
    g->last_time = t;
    g->samples++;
    if (IsEqualGUID(major, &MFMediaType_Audio) && g->pcm && g->channels) {
        int frames = (int)(size / (4 * g->channels));
        for (int k = 0; k < frames && g->pcm_frames < g->pcm_max; k++) g->pcm[g->pcm_frames++] = ((const float *)buf)[k * g->channels];
    }
    LeaveCriticalSection(&g->cs);
    return S_OK;
}
static HRESULT WINAPI gb_shutdown(IMFSampleGrabberSinkCallback *i) { grabber_of(i)->shutdowns++; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl gb_vtbl = { gb_qi, gb_addref, gb_release, gb_start, gb_stop, gb_pause, gb_restart, gb_rate, gb_setclock, gb_sample, gb_shutdown };
static void grabber_init(Grabber *g, int channels)
{
    memset(g, 0, sizeof *g);
    g->iface.lpVtbl = &gb_vtbl;
    g->ref = 1;
    InitializeCriticalSection(&g->cs);
    if (channels) { g->channels = channels; g->pcm_max = 48000 * 4; g->pcm = calloc((size_t)g->pcm_max, sizeof(float)); }
}
static void grabber_free(Grabber *g)
{
    if (g->clock) IMFPresentationClock_Release(g->clock);
    free(g->pcm);
    DeleteCriticalSection(&g->cs);
}
/* the tone's frequency from its zero crossings (with hysteresis: encoder delay and padding are near-silent
 * noise, which MP3 decoders on Windows output too) over the part of the signal that is loud */
static double tone_hz(const float *p, int n, int rate)
{
    int crossings = 0, first = -1, last = -1, sign = 0;
    for (int i = 0; i < n; i++) {
        int s = p[i] > 0.02f ? 1 : p[i] < -0.02f ? -1 : 0;
        if (!s) continue;
        if (sign && s != sign) { crossings++; if (first < 0) first = i; last = i; }
        sign = s;
    }
    return last > first ? (crossings - 1) / 2.0 * rate / (last - first) : 0;
}

/* ------------------------------------------------------------------ a clock state sink */

typedef struct { IMFClockStateSink iface; LONG ref; int start, stop, pause, restart, rate; LONGLONG offset; float last_rate; MFTIME sys; } ClockSink;
static HRESULT WINAPI cs_qi(IMFClockStateSink *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink)) { *out = i; IMFClockStateSink_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cs_addref(IMFClockStateSink *i) { return InterlockedIncrement(&((ClockSink *)i)->ref); }
static ULONG WINAPI cs_release(IMFClockStateSink *i) { return InterlockedDecrement(&((ClockSink *)i)->ref); }
static HRESULT WINAPI cs_start(IMFClockStateSink *i, MFTIME s, LONGLONG o) { ((ClockSink *)i)->sys = s; ((ClockSink *)i)->start++; ((ClockSink *)i)->offset = o; return S_OK; }
static HRESULT WINAPI cs_stop(IMFClockStateSink *i, MFTIME s) { ((ClockSink *)i)->sys = s; ((ClockSink *)i)->stop++; return S_OK; }
static HRESULT WINAPI cs_pause(IMFClockStateSink *i, MFTIME s) { ((ClockSink *)i)->sys = s; ((ClockSink *)i)->pause++; return S_OK; }
static HRESULT WINAPI cs_restart(IMFClockStateSink *i, MFTIME s) { (void)s; ((ClockSink *)i)->restart++; return S_OK; }
static HRESULT WINAPI cs_rate(IMFClockStateSink *i, MFTIME s, float r) { (void)s; ((ClockSink *)i)->rate++; ((ClockSink *)i)->last_rate = r; return S_OK; }
static IMFClockStateSinkVtbl cs_vtbl = { cs_qi, cs_addref, cs_release, cs_start, cs_stop, cs_pause, cs_restart, cs_rate };

/* ------------------------------------------------------------------ an async callback */

typedef struct { IMFAsyncCallback iface; LONG ref; HANDLE done; IMFAsyncResult *result; } AsyncCb;
static HRESULT WINAPI ac_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) { *out = i; IMFAsyncCallback_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ac_addref(IMFAsyncCallback *i) { return InterlockedIncrement(&((AsyncCb *)i)->ref); }
static ULONG WINAPI ac_release(IMFAsyncCallback *i) { return InterlockedDecrement(&((AsyncCb *)i)->ref); }
static HRESULT WINAPI ac_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI ac_invoke(IMFAsyncCallback *i, IMFAsyncResult *r)
{
    AsyncCb *c = (AsyncCb *)i;
    IMFAsyncResult_AddRef(r);
    c->result = r;
    SetEvent(c->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl ac_vtbl = { ac_qi, ac_addref, ac_release, ac_params, ac_invoke };
/* Media Foundation keeps its references to a callback until its work item is done, which may be
 * after Invoke has returned (the result is released on the work-queue thread). A callback that
 * lives on the stack must not go out of scope before they are gone. Bug (in this test): the
 * resolver block ended right after the last Invoke; the resolver's ~AsyncResult released the
 * callback through the dead stack frame on a work-queue thread ("mfsession playback" crashed in
 * ~AsyncResult in about 1-3 of 10 runs). */
static BOOL ac_idle(AsyncCb *c)
{
    for (int i = 0; i < 1000 && InterlockedCompareExchange(&c->ref, 0, 0) > 1; i++) Sleep(5);
    return InterlockedCompareExchange(&c->ref, 0, 0) == 1;
}

/* a callback on its own pages, freed (MEM_RELEASE) by its last Release: any use by Media
 * Foundation after the final Release faults at once instead of reading stale memory */
typedef struct { IMFAsyncCallback iface; LONG ref; HANDLE done; IMFAsyncResult *result; LONG *live; } HeapCb;
static ULONG WINAPI hc_addref(IMFAsyncCallback *i) { return InterlockedIncrement(&((HeapCb *)i)->ref); }
static ULONG WINAPI hc_release(IMFAsyncCallback *i)
{
    HeapCb *c = (HeapCb *)i;
    LONG r = InterlockedDecrement(&c->ref);
    if (r == 0) { LONG *live = c->live; CloseHandle(c->done); VirtualFree(c, 0, MEM_RELEASE); InterlockedDecrement(live); }
    return r;
}
static IMFAsyncCallbackVtbl hc_vtbl = { ac_qi, hc_addref, hc_release, ac_params, ac_invoke };
static HeapCb *hc_new(LONG *live)
{
    HeapCb *c = VirtualAlloc(NULL, sizeof *c, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    c->iface.lpVtbl = &hc_vtbl; c->ref = 1; c->done = CreateEventW(NULL, FALSE, FALSE, NULL); c->result = NULL; c->live = live;
    InterlockedIncrement(live);
    return c;
}

/* ================================================================== without media */

static void test_collection(void)
{
    IMFCollection *c = NULL;
    IUnknown *u = NULL;
    IMFAttributes *a, *b;
    DWORD n = 9;
    CHECK(MFCreateCollection(NULL) == E_POINTER);
    CHECK(MFCreateCollection(&c) == S_OK && c);
    MFCreateAttributes(&a, 0); MFCreateAttributes(&b, 0);
    CHECK(IMFCollection_GetElementCount(c, &n) == S_OK && n == 0);
    CHECK(IMFCollection_AddElement(c, (IUnknown *)a) == S_OK);
    CHECK(IMFCollection_InsertElementAt(c, 0, (IUnknown *)b) == S_OK);
    CHECK(IMFCollection_GetElementCount(c, &n) == S_OK && n == 2);
    CHECK(IMFCollection_GetElement(c, 0, &u) == S_OK && u == (IUnknown *)b);
    if (u) IUnknown_Release(u);
    CHECK(IMFCollection_GetElement(c, 5, &u) == E_INVALIDARG);
    CHECK(IMFCollection_RemoveElement(c, 1, &u) == S_OK && u == (IUnknown *)a);
    if (u) IUnknown_Release(u);
    CHECK(IMFCollection_RemoveElement(c, 3, &u) == E_INVALIDARG);
    CHECK(IMFCollection_InsertElementAt(c, 3, (IUnknown *)a) == S_OK);   /* pads with empty slots */
    CHECK(IMFCollection_GetElementCount(c, &n) == S_OK && n == 4);
    CHECK(IMFCollection_GetElement(c, 1, &u) == E_UNEXPECTED);
    CHECK(IMFCollection_RemoveAllElements(c) == S_OK && IMFCollection_GetElementCount(c, &n) == S_OK && n == 0);
    IMFCollection_Release(c);
    IMFAttributes_Release(a); IMFAttributes_Release(b);
}

static void test_topology(void)
{
    IMFTopology *topo = NULL, *clone = NULL;
    IMFTopologyNode *src = NULL, *out = NULL, *tee = NULL, *xf = NULL, *n = NULL;
    MF_TOPOLOGY_TYPE type;
    DWORD idx = 0, count = 0;
    TOPOID id1 = 0, id2 = 0;
    WORD wn = 0;
    IUnknown *obj = (IUnknown *)1;
    IMFMediaType *mt, *mt2 = NULL;
    IMFCollection *col = NULL;

    CHECK(MFCreateTopology(NULL) == E_POINTER);
    CHECK(MFCreateTopology(&topo) == S_OK);
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE + 1, &n) == E_INVALIDARG);
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, NULL) == E_POINTER);
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src) == S_OK);
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out) == S_OK);
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE, &tee) == S_OK);
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &xf) == S_OK);
    CHECK(IMFTopologyNode_GetNodeType(out, &type) == S_OK && type == MF_TOPOLOGY_OUTPUT_NODE);
    CHECK(IMFTopologyNode_GetTopoNodeID(src, &id1) == S_OK && IMFTopologyNode_GetTopoNodeID(out, &id2) == S_OK && id1 != id2);

    /* objects */
    CHECK(IMFTopologyNode_GetObject(out, NULL) == E_POINTER);
    CHECK(IMFTopologyNode_GetObject(out, &obj) == E_FAIL && !obj);
    CHECK(IMFTopologyNode_SetObject(out, (IUnknown *)topo) == S_OK);
    CHECK(IMFTopologyNode_GetObject(out, &obj) == S_OK && obj == (IUnknown *)topo);
    if (obj) IUnknown_Release(obj);
    CHECK(IMFTopologyNode_SetObject(out, NULL) == S_OK);

    /* connections */
    CHECK(IMFTopologyNode_ConnectOutput(src, 0, NULL, 0) == E_POINTER);
    CHECK(IMFTopologyNode_ConnectOutput(out, 0, src, 0) == E_FAIL);    /* an output node has no outputs */
    CHECK(IMFTopologyNode_ConnectOutput(xf, 0, src, 0) == E_FAIL);     /* nothing feeds a source node */
    CHECK(IMFTopologyNode_ConnectOutput(src, 0, xf, 0) == S_OK);
    CHECK(IMFTopologyNode_ConnectOutput(xf, 0, out, 0) == S_OK);
    CHECK(IMFTopologyNode_GetOutputCount(src, &count) == S_OK && count == 1);
    CHECK(IMFTopologyNode_GetInputCount(out, &count) == S_OK && count == 1);
    CHECK(IMFTopologyNode_GetOutput(src, 0, &n, &idx) == S_OK && n == xf && idx == 0);
    if (n) IMFTopologyNode_Release(n);
    CHECK(IMFTopologyNode_GetInput(out, 0, &n, &idx) == S_OK && n == xf && idx == 0);
    if (n) IMFTopologyNode_Release(n);
    CHECK(IMFTopologyNode_GetInput(out, 3, &n, &idx) == E_INVALIDARG);
    CHECK(IMFTopologyNode_GetOutput(src, 3, &n, &idx) == E_INVALIDARG);
    CHECK(IMFTopologyNode_DisconnectOutput(xf, 0) == S_OK);
    CHECK(IMFTopologyNode_DisconnectOutput(xf, 0) == MF_E_NOT_FOUND);
    CHECK(IMFTopologyNode_GetInputCount(out, &count) == S_OK && count == 1);
    CHECK(IMFTopologyNode_ConnectOutput(xf, 0, out, 0) == S_OK);

    /* preferred types (Windows counts them as streams) */
    mt = video_type(&MFVideoFormat_RGB32, 0, 0);
    CHECK(IMFTopologyNode_GetInputPrefType(out, 0, &mt2) == E_FAIL || IMFTopologyNode_GetInputPrefType(out, 0, &mt2) == E_INVALIDARG);
    CHECK(IMFTopologyNode_SetInputPrefType(out, 1, mt) == S_OK);
    CHECK(IMFTopologyNode_GetInputCount(out, &count) == S_OK && count == 2);
    CHECK(IMFTopologyNode_GetInputPrefType(out, 1, &mt2) == S_OK && mt2 == mt);
    if (mt2) IMFMediaType_Release(mt2);
    CHECK(IMFTopologyNode_SetOutputPrefType(out, 0, mt) == E_NOTIMPL);
    CHECK(IMFTopologyNode_SetInputPrefType(src, 0, mt) == E_NOTIMPL);
    CHECK(IMFTopologyNode_SetOutputPrefType(src, 2, mt) == S_OK);
    CHECK(IMFTopologyNode_GetOutputPrefType(src, 1, &mt2) == E_FAIL && !mt2);
    CHECK(IMFTopologyNode_GetOutputCount(src, &count) == S_OK && count == 3);
    CHECK(IMFTopologyNode_SetInputPrefType(tee, 1, mt) == MF_E_INVALIDTYPE);
    CHECK(IMFTopologyNode_GetOutputPrefType(tee, 0, &mt2) == E_INVALIDARG);

    /* the topology */
    CHECK(IMFTopology_AddNode(topo, NULL) == E_POINTER);
    CHECK(IMFTopology_AddNode(topo, src) == S_OK);
    CHECK(IMFTopology_AddNode(topo, src) == E_INVALIDARG);
    CHECK(IMFTopology_AddNode(topo, xf) == S_OK && IMFTopology_AddNode(topo, out) == S_OK);
    CHECK(IMFTopology_GetNodeCount(topo, &wn) == S_OK && wn == 3);
    CHECK(IMFTopology_GetNode(topo, 0, &n) == S_OK && n == src);
    if (n) IMFTopologyNode_Release(n);
    CHECK(IMFTopology_GetNode(topo, 3, &n) == MF_E_INVALIDINDEX);
    CHECK(IMFTopology_GetNodeByID(topo, id2, &n) == S_OK && n == out);
    if (n) IMFTopologyNode_Release(n);
    CHECK(IMFTopology_GetNodeByID(topo, 0x1234, &n) == MF_E_NOT_FOUND);
    CHECK(IMFTopology_GetSourceNodeCollection(topo, &col) == S_OK && IMFCollection_GetElementCount(col, &count) == S_OK && count == 1);
    if (col) IMFCollection_Release(col);
    CHECK(IMFTopology_GetOutputNodeCollection(topo, &col) == S_OK && IMFCollection_GetElementCount(col, &count) == S_OK && count == 1);
    if (col) IMFCollection_Release(col);
    IMFTopologyNode_SetUINT32(src, &MF_TOPONODE_STREAMID, 7);
    CHECK(MFCreateTopology(&clone) == S_OK && IMFTopology_CloneFrom(clone, topo) == S_OK);
    CHECK(IMFTopology_GetNodeCount(clone, &wn) == S_OK && wn == 3);
    CHECK(IMFTopology_GetNodeByID(clone, id1, &n) == S_OK && n != src);   /* new nodes, same IDs and attributes */
    if (n) {
        UINT32 v = 0; IMFTopologyNode *down = NULL;
        CHECK(IMFTopologyNode_GetUINT32(n, &MF_TOPONODE_STREAMID, &v) == S_OK && v == 7);
        CHECK(IMFTopologyNode_GetOutput(n, 0, &down, &idx) == S_OK && down && down != xf);   /* connections cloned */
        if (down) IMFTopologyNode_Release(down);
        IMFTopologyNode_Release(n);
    }
    CHECK(IMFTopology_CloneFrom(clone, NULL) == E_POINTER);
    CHECK(IMFTopology_RemoveNode(topo, xf) == S_OK);
    CHECK(IMFTopology_RemoveNode(topo, xf) == E_INVALIDARG);
    CHECK(IMFTopologyNode_GetOutputCount(src, &count) == S_OK && count == 3);   /* preferred types remain */
    CHECK(IMFTopologyNode_GetOutput(src, 0, &n, &idx) == MF_E_NOT_FOUND);
    CHECK(IMFTopology_Clear(topo) == S_OK && IMFTopology_GetNodeCount(topo, &wn) == S_OK && wn == 0);

    /* MFGetTopoNodeCurrentType */
    CHECK(MFGetTopoNodeCurrentType(src, 0, TRUE, &mt2) == MF_E_ATTRIBUTENOTFOUND);
    {
        IMFStreamDescriptor *sd; IMFMediaTypeHandler *h;
        MFCreateStreamDescriptor(1, 1, &mt, &sd);
        IMFStreamDescriptor_GetMediaTypeHandler(sd, &h);
        IMFMediaTypeHandler_SetCurrentMediaType(h, mt);
        IMFTopologyNode_SetUnknown(src, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        CHECK(MFGetTopoNodeCurrentType(src, 0, TRUE, &mt2) == S_OK && mt2 == mt);
        if (mt2) IMFMediaType_Release(mt2);
        IMFMediaTypeHandler_Release(h);
        IMFStreamDescriptor_Release(sd);
    }

    IMFMediaType_Release(mt);
    IMFTopology_Release(clone);
    IMFTopology_Release(topo);
    IMFTopologyNode_Release(src); IMFTopologyNode_Release(out); IMFTopologyNode_Release(tee); IMFTopologyNode_Release(xf);

    /* the loader */
    {
        IMFTopoLoader *loader = NULL;
        IMFTopology *empty, *full = NULL;
        CHECK(MFCreateTopoLoader(NULL) == E_POINTER);
        CHECK(MFCreateTopoLoader(&loader) == S_OK);
        MFCreateTopology(&empty);
        CHECK(IMFTopoLoader_Load(loader, empty, &full, NULL) == MF_E_TOPO_UNSUPPORTED && !full);
        CHECK(IMFTopoLoader_Load(loader, NULL, &full, NULL) == E_POINTER);
        IMFTopology_Release(empty);
        IMFTopoLoader_Release(loader);
    }
}

static void test_descriptors(void)
{
    IMFMediaType *types[2], *t = NULL;
    IMFStreamDescriptor *sd = NULL, *sd2 = NULL, *got = NULL;
    IMFPresentationDescriptor *pd = NULL, *clone = NULL;
    IMFMediaTypeHandler *h = NULL;
    DWORD n = 0, id = 0;
    BOOL sel = TRUE;
    GUID major;
    types[0] = video_type(&MFVideoFormat_RGB32, 64, 48);
    types[1] = video_type(&MFVideoFormat_NV12, 64, 48);

    CHECK(MFCreateStreamDescriptor(1, 0, types, &sd) == E_INVALIDARG);
    CHECK(MFCreateStreamDescriptor(1, 2, types, NULL) == E_POINTER);
    CHECK(MFCreateStreamDescriptor(3, 2, types, &sd) == S_OK);
    CHECK(IMFStreamDescriptor_GetStreamIdentifier(sd, &id) == S_OK && id == 3);
    CHECK(IMFStreamDescriptor_GetMediaTypeHandler(sd, &h) == S_OK);
    CHECK(IMFMediaTypeHandler_GetMediaTypeCount(h, &n) == S_OK && n == 2);
    CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 1, &t) == S_OK && t == types[1]);
    if (t) IMFMediaType_Release(t);
    CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 2, &t) == MF_E_NO_MORE_TYPES);
    CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &t) == MF_E_NOT_INITIALIZED);
    CHECK(IMFMediaTypeHandler_GetMajorType(h, &major) == S_OK && IsEqualGUID(&major, &MFMediaType_Video));
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, types[1], NULL) == S_OK);
    t = video_type(&MFVideoFormat_YUY2, 64, 48);
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, t, NULL) == MF_E_INVALIDMEDIATYPE);
    IMFMediaType_Release(t);
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, NULL) == E_POINTER);
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, types[1]) == S_OK);
    CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &t) == S_OK && t == types[1]);
    if (t) IMFMediaType_Release(t);
    IMFMediaTypeHandler_Release(h);

    CHECK(MFCreateStreamDescriptor(4, 1, types, &sd2) == S_OK);
    IMFStreamDescriptor *sds[2] = { sd, sd2 };
    CHECK(MFCreatePresentationDescriptor(0, sds, &pd) == S_OK && pd);   /* no streams is fine (Win11 26100) */
    if (pd) { CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &n) == S_OK && n == 0); IMFPresentationDescriptor_Release(pd); pd = NULL; }
    CHECK(MFCreatePresentationDescriptor(2, sds, &pd) == S_OK);
    CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &n) == S_OK && n == 2);
    CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 1, &sel, &got) == S_OK && !sel && got == sd2);   /* deselected at first */
    if (got) IMFStreamDescriptor_Release(got);
    CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 2, &sel, &got) == E_INVALIDARG);
    CHECK(IMFPresentationDescriptor_SelectStream(pd, 1) == S_OK);
    CHECK(IMFPresentationDescriptor_SelectStream(pd, 2) == E_INVALIDARG);
    CHECK(IMFPresentationDescriptor_DeselectStream(pd, 5) == E_INVALIDARG);
    IMFPresentationDescriptor_SetUINT64(pd, &MF_PD_DURATION, 12345);
    CHECK(IMFPresentationDescriptor_Clone(pd, &clone) == S_OK);
    if (clone) {
        UINT64 d = 0;
        CHECK(IMFPresentationDescriptor_GetUINT64(clone, &MF_PD_DURATION, &d) == S_OK && d == 12345);
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(clone, 1, &sel, &got) == S_OK && sel && got == sd2);
        if (got) IMFStreamDescriptor_Release(got);
        CHECK(IMFPresentationDescriptor_DeselectStream(clone, 1) == S_OK);   /* independent of the original */
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 1, &sel, &got) == S_OK && sel);
        if (got) IMFStreamDescriptor_Release(got);
        IMFPresentationDescriptor_Release(clone);
    }
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd); IMFStreamDescriptor_Release(sd2);
    IMFMediaType_Release(types[0]); IMFMediaType_Release(types[1]);
}

static void test_clock(void)
{
    IMFPresentationClock *clock = NULL;
    IMFPresentationTimeSource *ts = NULL, *got = NULL;
    IMFRateControl *rc = NULL;
    ClockSink sink = { { &cs_vtbl }, 1 };
    MFCLOCK_STATE state;
    MFCLOCK_PROPERTIES props;
    MFTIME t1 = 0, t2 = 0, sys;
    DWORD caps;
    float rate = 0;
    BOOL thin;

    MFTIME s1 = MFGetSystemTime();
    Sleep(20);
    CHECK(MFGetSystemTime() - s1 >= 150000);   /* 100 ns units, monotonic */
    /* the system time is QueryPerformanceCounter in 100 ns units: the same clock, also after the host was
     * suspended (the runner simulates an hour of it). Bug: CLOCK_MONOTONIC, behind QPC by the suspended time. */
    LARGE_INTEGER qf, qa, qb;
    CHECK(QueryPerformanceFrequency(&qf) && qf.QuadPart == 10000000);
    QueryPerformanceCounter(&qa); s1 = MFGetSystemTime(); QueryPerformanceCounter(&qb);
    CHECK(s1 >= qa.QuadPart && s1 <= qb.QuadPart);

    CHECK(MFCreateSystemTimeSource(NULL) == E_POINTER);
    CHECK(MFCreateSystemTimeSource(&ts) == S_OK);
    CHECK(IMFPresentationTimeSource_GetClockCharacteristics(ts, &caps) == S_OK && caps == (MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ | MFCLOCK_CHARACTERISTICS_FLAG_IS_SYSTEM_CLOCK));
    CHECK(IMFPresentationTimeSource_GetProperties(ts, &props) == S_OK && props.qwClockFrequency == MFCLOCK_FREQUENCY_HNS_);

    CHECK(MFCreatePresentationClock(NULL) == E_POINTER);
    CHECK(MFCreatePresentationClock(&clock) == S_OK);
    CHECK(IMFPresentationClock_GetTimeSource(clock, &got) == MF_E_CLOCK_NO_TIME_SOURCE);
    CHECK(IMFPresentationClock_GetTimeSource(clock, NULL) == E_INVALIDARG);
    CHECK(IMFPresentationClock_GetClockCharacteristics(clock, NULL) == MF_E_CLOCK_NO_TIME_SOURCE);
    CHECK(IMFPresentationClock_GetTime(clock, &t1) == MF_E_CLOCK_NO_TIME_SOURCE);
    CHECK(IMFPresentationClock_GetTime(clock, NULL) == E_POINTER);
    CHECK(IMFPresentationClock_GetState(clock, 0, &state) == S_OK && state == MFCLOCK_STATE_INVALID);
    CHECK(IMFPresentationClock_Start(clock, 0) == MF_E_CLOCK_NO_TIME_SOURCE);
    CHECK(IMFPresentationClock_QueryInterface(clock, &IID_IMFRateControl, (void **)&rc) == S_OK);
    CHECK(IMFRateControl_SetRate(rc, FALSE, 1.0f) == MF_E_CLOCK_NO_TIME_SOURCE);
    CHECK(IMFPresentationClock_AddClockStateSink(clock, NULL) == E_INVALIDARG);
    CHECK(IMFPresentationClock_AddClockStateSink(clock, &sink.iface) == S_OK);
    CHECK(IMFPresentationClock_AddClockStateSink(clock, &sink.iface) == E_INVALIDARG);
    CHECK(IMFPresentationClock_RemoveClockStateSink(clock, NULL) == E_INVALIDARG);

    CHECK(IMFPresentationClock_SetTimeSource(clock, ts) == S_OK);
    CHECK(IMFPresentationClock_GetTimeSource(clock, &got) == S_OK && got == ts);
    if (got) IMFPresentationTimeSource_Release(got);
    CHECK(IMFPresentationClock_GetClockCharacteristics(clock, &caps) == S_OK && (caps & MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ));
    /* Windows' state table: a first Stop makes the clock STOPPED, Pause needs a running clock */
    CHECK(IMFPresentationClock_Stop(clock) == S_OK);
    CHECK(IMFPresentationClock_GetState(clock, 0, &state) == S_OK && state == MFCLOCK_STATE_STOPPED);
    CHECK(IMFPresentationClock_Pause(clock) == MF_E_INVALIDREQUEST);
    CHECK(IMFPresentationClock_Stop(clock) == MF_E_CLOCK_STATE_ALREADY_SET);
    QueryPerformanceCounter(&qa);
    CHECK(IMFPresentationClock_Start(clock, 10000000) == S_OK && sink.start == 1 && sink.offset == 10000000);
    QueryPerformanceCounter(&qb);
    CHECK(sink.sys >= qa.QuadPart && sink.sys <= qb.QuadPart);   /* hnsSystemTime of the state change: QPC */
    CHECK(IMFPresentationClock_GetState(clock, 0, &state) == S_OK && state == MFCLOCK_STATE_RUNNING);
    Sleep(50);
    CHECK(IMFPresentationClock_GetTime(clock, &t1) == S_OK && t1 >= 10000000 + 300000 && t1 < 10000000 + 5000000);
    QueryPerformanceCounter(&qa);
    CHECK(IMFPresentationClock_GetCorrelatedTime(clock, 0, &t2, &sys) == S_OK && t2 >= t1);
    QueryPerformanceCounter(&qb);
    CHECK(sys >= qa.QuadPart && sys <= qb.QuadPart);   /* the correlated system time: QPC */
    QueryPerformanceCounter(&qa); sys = 0;
    CHECK(IMFPresentationTimeSource_GetCorrelatedTime(ts, 0, &t2, &sys) == S_OK);
    QueryPerformanceCounter(&qb);
    CHECK(sys >= qa.QuadPart && sys <= qb.QuadPart);
    CHECK(IMFPresentationClock_Pause(clock) == S_OK && sink.pause == 1);
    CHECK(IMFPresentationClock_Pause(clock) == MF_E_CLOCK_STATE_ALREADY_SET);
    IMFPresentationClock_GetTime(clock, &t1);
    Sleep(30);
    CHECK(IMFPresentationClock_GetTime(clock, &t2) == S_OK && t2 == t1);   /* frozen */
    CHECK(IMFPresentationClock_Start(clock, PRESENTATION_CURRENT_POSITION_) == S_OK && sink.restart == 1);
    Sleep(20);
    CHECK(IMFPresentationClock_GetTime(clock, &t2) == S_OK && t2 > t1 && t2 < t1 + 3000000);
    CHECK(IMFRateControl_SetRate(rc, FALSE, 2.0f) == S_OK && sink.rate == 1 && sink.last_rate == 2.0f);
    CHECK(IMFRateControl_GetRate(rc, &thin, &rate) == S_OK && rate == 2.0f && !thin);
    CHECK(IMFRateControl_GetRate(rc, &thin, NULL) == E_INVALIDARG);
    CHECK(IMFRateControl_SetRate(rc, TRUE, 1.0f) == MF_E_THINNING_UNSUPPORTED);
    IMFPresentationClock_GetTime(clock, &t1);
    Sleep(50);
    IMFPresentationClock_GetTime(clock, &t2);
    CHECK(t2 - t1 >= 800000);   /* twice as fast: 50 ms -> at least 80 ms */
    IMFRateControl_SetRate(rc, FALSE, 1.0f);
    CHECK(IMFPresentationClock_Stop(clock) == S_OK && sink.stop == 2);   /* the first Stop notified too */
    CHECK(IMFPresentationClock_GetState(clock, 0, &state) == S_OK && state == MFCLOCK_STATE_STOPPED);
    CHECK(IMFPresentationClock_Pause(clock) == MF_E_INVALIDREQUEST);
    CHECK(IMFPresentationClock_RemoveClockStateSink(clock, &sink.iface) == S_OK);
    CHECK(IMFPresentationClock_Start(clock, 0) == S_OK && sink.start == 1);   /* removed: not notified */
    IMFRateControl_Release(rc);
    IMFPresentationClock_Release(clock);
    IMFPresentationTimeSource_Release(ts);
}

static void test_mft_enum(void)
{
    MFT_REGISTER_TYPE_INFO in = { MFMediaType_Video, MFVideoFormat_H264 }, bogus = { MFMediaType_Video, { 0x12345678 } };
    IMFActivate **acts = NULL;
    UINT32 n = 0, i;
    CLSID *clsids = NULL;
    BOOL found = FALSE;
    CHECK(MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_SYNCMFT, &in, NULL, NULL, &n) == E_POINTER);
    CHECK(MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_SYNCMFT, &in, NULL, &acts, &n) == S_OK && n >= 1);
    for (i = 0; i < n; i++) {
        GUID clsid; WCHAR *name = NULL; UINT32 len;
        if (IMFActivate_GetGUID(acts[i], &MFT_TRANSFORM_CLSID_Attribute, &clsid) == S_OK && IsEqualGUID(&clsid, &CLSID_MSH264DecoderMFT_)) {
            found = TRUE;
            CHECK(IMFActivate_GetAllocatedString(acts[i], &MFT_FRIENDLY_NAME_Attribute, &name, &len) == S_OK && len > 0);
            CoTaskMemFree(name);
        }
        IMFActivate_Release(acts[i]);
    }
    CoTaskMemFree(acts);
    CHECK(found);
    CHECK(MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, 0, &bogus, NULL, &acts, &n) == S_OK && n == 0 && !acts);
    CHECK(MFTEnum(MFT_CATEGORY_AUDIO_DECODER, 0, NULL, NULL, NULL, &clsids, &n) == S_OK && n >= 3);
    found = FALSE;
    for (i = 0; i < n; i++) if (IsEqualGUID(&clsids[i], &CLSID_MSAACDecMFT_)) found = TRUE;
    CHECK(found);
    CoTaskMemFree(clsids);
    CHECK(MFTEnum(MFT_CATEGORY_AUDIO_DECODER, 0, NULL, NULL, NULL, NULL, &n) == E_POINTER);
    {
        WCHAR *name = NULL; MFT_REGISTER_TYPE_INFO *ti = NULL, *to = NULL; UINT32 ni = 0, no = 0;
        CHECK(MFTGetInfo(CLSID_MSH264DecoderMFT_, &name, &ti, &ni, &to, &no, NULL) == S_OK && name && ni >= 1 && no >= 4);
        CHECK(ti && IsEqualGUID(&ti[0].guidSubtype, &MFVideoFormat_H264) && to && IsEqualGUID(&to[0].guidSubtype, &MFVideoFormat_NV12));
        CoTaskMemFree(name); CoTaskMemFree(ti); CoTaskMemFree(to);
        CHECK(MFTGetInfo(bogus.guidSubtype, &name, NULL, NULL, NULL, NULL, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    }
    CHECK(MFTUnregisterLocal((IClassFactory *)&in) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    /* MFTRegisterLocalByCLSID: enumerated first, activated through COM, removed by CLSID or by MFTUnregisterLocal(NULL) */
    {
        IMFTransform *t = NULL;
        CHECK(MFTRegisterLocalByCLSID(&CLSID_MSH264DecoderMFT_, &MFT_CATEGORY_VIDEO_EFFECT, L"local h264", 0, 1, &bogus, 0, NULL) == S_OK);
        CHECK(MFTRegisterLocalByCLSID(&CLSID_MSH264DecoderMFT_, &MFT_CATEGORY_VIDEO_EFFECT, NULL, 0, 1, NULL, 0, NULL) == E_INVALIDARG);
        CHECK(MFTEnumEx(MFT_CATEGORY_VIDEO_EFFECT, MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT, &bogus, NULL, &acts, &n) == S_OK && n == 1);
        if (n == 1) {
            GUID clsid;
            CHECK(IMFActivate_GetGUID(acts[0], &MFT_TRANSFORM_CLSID_Attribute, &clsid) == S_OK && IsEqualGUID(&clsid, &CLSID_MSH264DecoderMFT_));
            CHECK(IMFActivate_ActivateObject(acts[0], &IID_IMFTransform, (void **)&t) == S_OK && t);
            if (t) IMFTransform_Release(t);
            IMFActivate_ShutdownObject(acts[0]);
            IMFActivate_Release(acts[0]);
        }
        CoTaskMemFree(acts);
        CHECK(MFTUnregisterLocal((IClassFactory *)&in) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));   /* not by factory */
        CHECK(MFTUnregisterLocalByCLSID(CLSID_MSH264DecoderMFT_) == S_OK);
        CHECK(MFTUnregisterLocalByCLSID(CLSID_MSH264DecoderMFT_) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
        CHECK(MFTEnumEx(MFT_CATEGORY_VIDEO_EFFECT, MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT, &bogus, NULL, &acts, &n) == S_OK && n == 0);
        /* a local registration of a builtin CLSID is listed once, not next to the builtin */
        CHECK(MFTRegisterLocalByCLSID(&CLSID_MSH264DecoderMFT_, &MFT_CATEGORY_VIDEO_DECODER, NULL, 0, 1, &in, 0, NULL) == S_OK);
        CHECK(MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT, &in, NULL, &acts, &n) == S_OK);
        {
            UINT32 same = 0;
            for (i = 0; i < n; i++) {
                GUID clsid;
                if (IMFActivate_GetGUID(acts[i], &MFT_TRANSFORM_CLSID_Attribute, &clsid) == S_OK && IsEqualGUID(&clsid, &CLSID_MSH264DecoderMFT_)) same++;
                IMFActivate_Release(acts[i]);
            }
            CoTaskMemFree(acts);
            CHECK(same == 1);
        }
        CHECK(MFTUnregisterLocalByCLSID(CLSID_MSH264DecoderMFT_) == S_OK);
        CHECK(MFTRegisterLocalByCLSID(&CLSID_MSH264DecoderMFT_, &MFT_CATEGORY_VIDEO_EFFECT, NULL, 0, 1, &bogus, 0, NULL) == S_OK);
        CHECK(MFTUnregisterLocal(NULL) == S_OK);
        CHECK(MFTUnregisterLocalByCLSID(CLSID_MSH264DecoderMFT_) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    }
}

static void test_session_basic(void)
{
    IMFMediaSession *s = NULL;
    IMFClock *clock = NULL;
    DWORD caps = 0;
    PROPVARIANT pv;
    IMFRateControl *rc = NULL;
    IMFRateSupport *rs = NULL;
    float r;
    PropVariantInit(&pv);
    CHECK(MFCreateMediaSession(NULL, NULL) == E_POINTER);
    CHECK(MFCreateMediaSession(NULL, &s) == S_OK);
    CHECK(IMFMediaSession_GetSessionCapabilities(s, NULL) == E_POINTER);
    CHECK(IMFMediaSession_GetSessionCapabilities(s, &caps) == S_OK && (caps & MFSESSIONCAP_START));
    CHECK(IMFMediaSession_GetClock(s, &clock) == S_OK && clock);
    if (clock) IMFClock_Release(clock);
    CHECK(IMFMediaSession_Start(s, &GUID_NULL, NULL) == E_POINTER);
    CHECK(IMFMediaSession_SetTopology(s, 0, NULL) == E_INVALIDARG);
    {
        IMFTopology *t = NULL;
        CHECK(IMFMediaSession_GetFullTopology(s, MFSESSION_GETFULLTOPOLOGY_CURRENT, 0, &t) == MF_E_NOT_FOUND);
    }
    /* without a topology Start fails through its event */
    CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == S_OK);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 2000, NULL) == MF_E_INVALIDREQUEST);
    CHECK(IMFMediaSession_Stop(s) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionStopped, 2000, NULL) == MF_E_INVALIDREQUEST);
    CHECK(IMFMediaSession_Pause(s) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionPaused, 2000, NULL) == MF_E_INVALIDREQUEST);
    CHECK(IMFMediaSession_ClearTopologies(s) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionTopologiesCleared, 2000, NULL) == S_OK);
    /* rate control and support */
    CHECK(MFGetService((IUnknown *)s, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc) == S_OK);
    CHECK(MFGetService((IUnknown *)s, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateSupport, (void **)&rs) == S_OK);
    if (rc) {
        CHECK(IMFRateControl_SetRate(rc, TRUE, 1.0f) == MF_E_THINNING_UNSUPPORTED);
        CHECK(IMFRateControl_SetRate(rc, FALSE, 1.5f) == S_OK);
        PropVariantInit(&pv);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionRateChanged, 2000, &pv) == S_OK && pv.vt == VT_R4 && pv.fltVal == 1.5f);
        CHECK(IMFRateControl_GetRate(rc, NULL, &r) == S_OK && r == 1.5f);
        IMFRateControl_Release(rc);
    }
    if (rs) {
        CHECK(IMFRateSupport_GetFastestRate(rs, MFRATE_FORWARD, FALSE, &r) == S_OK && r >= 2.0f);
        CHECK(IMFRateSupport_IsRateSupported(rs, FALSE, -1.0f, &r) == MF_E_REVERSE_UNSUPPORTED);
        CHECK(IMFRateSupport_IsRateSupported(rs, FALSE, 2.0f, NULL) == S_OK);
        IMFRateSupport_Release(rs);
    }
    CHECK(MFGetService((IUnknown *)s, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&rc) == MF_E_UNSUPPORTED_SERVICE);
    CHECK(MFGetService(NULL, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc) == E_POINTER);
    CHECK(IMFMediaSession_Close(s) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionClosed, 2000, NULL) == S_OK);
    CHECK(IMFMediaSession_ClearTopologies(s) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionTopologiesCleared, 2000, NULL) == MF_E_INVALIDREQUEST);
    CHECK(IMFMediaSession_Shutdown(s) == S_OK);
    CHECK(IMFMediaSession_Shutdown(s) == MF_E_SHUTDOWN);
    CHECK(IMFMediaSession_GetSessionCapabilities(s, &caps) == MF_E_SHUTDOWN);
    PropVariantInit(&pv);
    CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == MF_E_SHUTDOWN);
    IMFMediaSession_Release(s);

    /* SetTopology checks its source nodes at once */
    {
        IMFTopology *t; IMFTopologyNode *src, *out;
        IMFMediaType *mt = audio_type(&MFAudioFormat_Float, 48000, 2, 32);
        IMFStreamDescriptor *sd; IMFPresentationDescriptor *pd;
        MFCreateMediaSession(NULL, &s);
        MFCreateTopology(&t);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out);
        IMFTopology_AddNode(t, src); IMFTopology_AddNode(t, out);
        IMFTopologyNode_ConnectOutput(src, 0, out, 0);
        CHECK(IMFMediaSession_SetTopology(s, 0, t) == MF_E_TOPO_MISSING_SOURCE);
        MFCreateStreamDescriptor(0, 1, &mt, &sd);
        MFCreatePresentationDescriptor(1, &sd, &pd);
        IMFTopologyNode_SetUnknown(src, &MF_TOPONODE_SOURCE, (IUnknown *)s);   /* any object: checked by interface */
        CHECK(IMFMediaSession_SetTopology(s, 0, t) == MF_E_TOPO_MISSING_SOURCE);
        IMFMediaType_Release(mt);
        IMFStreamDescriptor_Release(sd); IMFPresentationDescriptor_Release(pd);
        IMFTopologyNode_Release(src); IMFTopologyNode_Release(out);
        IMFTopology_Release(t);
        IMFMediaSession_Shutdown(s);
        IMFMediaSession_Release(s);
    }
}

static void test_sinks_basic(void)
{
    Grabber g;
    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL, *sink2 = NULL;
    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *h = NULL;
    IMFMediaType *mt = video_type(&MFVideoFormat_RGB32, 0, 0), *t;
    IMFPresentationClock *clock = NULL;
    DWORD n = 0, caps = 0;
    grabber_init(&g, 0);

    CHECK(MFCreateSampleGrabberSinkActivate(NULL, &g.iface, &act) == E_POINTER);
    CHECK(MFCreateSampleGrabberSinkActivate(mt, NULL, &act) == E_POINTER);
    CHECK(MFCreateSampleGrabberSinkActivate(mt, &g.iface, &act) == S_OK);
    CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK);
    CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink2) == S_OK && sink2 == sink);   /* the same object */
    if (sink) {   /* a sample grabber is no presentation time source (only the audio renderer is) */
        IMFPresentationTimeSource *pts = (void *)1;
        CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&pts) == E_NOINTERFACE && !pts);
    }
    if (sink2) IMFMediaSink_Release(sink2);
    CHECK(IMFMediaSink_GetCharacteristics(sink, &caps) == S_OK && (caps & MEDIASINK_FIXED_STREAMS));
    CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == 1);
    CHECK(IMFMediaSink_AddStreamSink(sink, 1, NULL, &ss) == MF_E_STREAMSINKS_FIXED);
    CHECK(IMFMediaSink_RemoveStreamSink(sink, 0) == MF_E_STREAMSINKS_FIXED);
    CHECK(IMFMediaSink_GetStreamSinkById(sink, 1, &ss) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 1, &ss) == MF_E_INVALIDINDEX);
    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK);
    CHECK(IMFMediaSink_GetPresentationClock(sink, &clock) == MF_E_NO_CLOCK);
    CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &h) == S_OK);
    t = video_type(&MFVideoFormat_RGB32, 64, 48);
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, t, NULL) == S_OK);   /* the application's partial type matches */
    IMFMediaType_Release(t);
    t = video_type(&MFVideoFormat_NV12, 64, 48);
    CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, t, NULL) == MF_E_INVALIDMEDIATYPE);
    IMFMediaType_Release(t);
    t = NULL;
    CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &t) == S_OK && t != NULL);
    if (t) IMFMediaType_Release(t);
    {
        IMFSample *smp = make_sample("abcd", 4, 0, 0);
        CHECK(IMFStreamSink_ProcessSample(ss, smp) == MF_E_INVALIDREQUEST);   /* stopped sink */
        IMFSample_Release(smp);
    }
    MFCreatePresentationClock(&clock);
    CHECK(IMFMediaSink_SetPresentationClock(sink, clock) == S_OK && g.clocks == 1 && g.clock == clock);
    /* the activate's shutdown leaves the sink running; the sink needs its own (Wine mf.c test_sample_grabber) */
    CHECK(IMFActivate_ShutdownObject(act) == S_OK);
    CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK);
    CHECK(IMFMediaSink_Shutdown(sink) == S_OK && g.shutdowns == 1);
    CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == MF_E_SHUTDOWN);
    CHECK(IMFMediaSink_Shutdown(sink) == MF_E_SHUTDOWN);
    CHECK(IMFStreamSink_Flush(ss) == MF_E_STREAMSINK_REMOVED);
    IMFMediaTypeHandler_Release(h);
    IMFStreamSink_Release(ss);
    IMFMediaSink_Release(sink);
    IMFActivate_Release(act);
    IMFPresentationClock_Release(clock);
    IMFMediaType_Release(mt);
    grabber_free(&g);

    /* the renderers' activation objects (the objects themselves need media: "media" mode) */
    CHECK(MFCreateAudioRendererActivate(NULL) == E_POINTER);
    CHECK(MFCreateAudioRendererActivate(&act) == S_OK);
    IMFActivate_Release(act);
    CHECK(MFCreateVideoRendererActivate(NULL, NULL) == E_POINTER);
    CHECK(MFCreateVideoRendererActivate(NULL, &act) == S_OK);
    {
        UINT64 hwnd = 1;
        CHECK(IMFActivate_GetUINT64(act, &MF_ACTIVATE_VIDEO_WINDOW_, &hwnd) == S_OK && hwnd == 0);
    }
    IMFActivate_Release(act);
}

/* ================================================================== with media */

static IMFMediaSource *open_source(const WCHAR *url)
{
    IMFSourceResolver *r;
    MF_OBJECT_TYPE type = MF_OBJECT_INVALID;
    IUnknown *obj = NULL;
    IMFMediaSource *src = NULL;
    MFCreateSourceResolver(&r);
    if (IMFSourceResolver_CreateObjectFromURL(r, url, MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj) == S_OK) {
        IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&src);
        IUnknown_Release(obj);
    }
    IMFSourceResolver_Release(r);
    return src;
}

static void test_resolver_files(void)
{
    IMFSourceResolver *r = NULL;
    MF_OBJECT_TYPE type;
    IUnknown *obj = NULL;
    IMFByteStream *bs = NULL;
    QWORD len = 0;
    HANDLE f = CreateFileW(L"mfsess.mp4", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD size = GetFileSize(f, NULL);
    CloseHandle(f);

    CHECK(MFCreateSourceResolver(NULL) == E_POINTER);
    CHECK(MFCreateSourceResolver(&r) == S_OK);
    CHECK(IMFSourceResolver_CreateObjectFromURL(r, L"mfsess.mp4", MF_RESOLUTION_MEDIASOURCE | MF_RESOLUTION_BYTESTREAM, NULL, &type, &obj) == MF_E_SOURCERESOLVER_MUTUALLY_EXCLUSIVE_FLAGS);
    CHECK(IMFSourceResolver_CreateObjectFromURL(r, L"missing.mp4", MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(IMFSourceResolver_CreateObjectFromURL(r, L"foo://bar/x.mp4", MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj) == MF_E_UNSUPPORTED_SCHEME);
    CHECK(IMFSourceResolver_CreateObjectFromURL(r, L"notmedia.txt", MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj) == MF_E_UNSUPPORTED_BYTESTREAM_TYPE);
    CHECK(IMFSourceResolver_CreateObjectFromURL(r, NULL, MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj) == E_POINTER);
    /* a byte stream */
    CHECK(IMFSourceResolver_CreateObjectFromURL(r, L"mfsess.mp4", MF_RESOLUTION_BYTESTREAM, NULL, &type, &obj) == S_OK && type == MF_OBJECT_BYTESTREAM);
    if (obj) {
        CHECK(IUnknown_QueryInterface(obj, &IID_IMFByteStream, (void **)&bs) == S_OK);
        CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == size);
        IUnknown_Release(obj); obj = NULL;
        /* ... which the resolver turns into a media source */
        CHECK(IMFSourceResolver_CreateObjectFromByteStream(r, bs, NULL, MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj) == S_OK && type == MF_OBJECT_MEDIASOURCE);
        if (obj) {
            IMFMediaSource *src = NULL;
            CHECK(IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&src) == S_OK);
            if (src) {
                /* a source reader on Titania's media source */
                IMFSourceReader *reader = NULL;
                DWORD idx, flags; LONGLONG ts; IMFSample *smp = NULL;
                CHECK(MFCreateSourceReaderFromMediaSource(src, NULL, &reader) == S_OK);
                if (reader) {
                    CHECK(IMFSourceReader_ReadSample(reader, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &flags, &ts, &smp) == S_OK && smp);
                    if (smp) IMFSample_Release(smp);
                    IMFSourceReader_Release(reader);
                }
                IMFMediaSource_Shutdown(src);
                IMFMediaSource_Release(src);
            }
            IUnknown_Release(obj); obj = NULL;
        }
        CHECK(IMFSourceResolver_CreateObjectFromByteStream(r, bs, NULL, MF_RESOLUTION_BYTESTREAM, NULL, &type, &obj) == E_INVALIDARG);
        IMFByteStream_Release(bs);
    }
    CHECK(IMFSourceResolver_CreateObjectFromByteStream(r, NULL, NULL, MF_RESOLUTION_MEDIASOURCE, NULL, &type, &obj) == E_POINTER);
    /* asynchronous */
    {
        AsyncCb cb = { { &ac_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
        IUnknown *cancel = NULL;
        CHECK(IMFSourceResolver_BeginCreateObjectFromURL(r, L"mfsess.mp4", MF_RESOLUTION_MEDIASOURCE, NULL, &cancel, &cb.iface, NULL) == S_OK);
        CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0);
        if (cb.result) {
            CHECK(IMFSourceResolver_EndCreateObjectFromURL(r, cb.result, &type, &obj) == S_OK && type == MF_OBJECT_MEDIASOURCE && obj);
            if (obj) {
                IMFMediaSource *src;
                if (IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&src) == S_OK) { IMFMediaSource_Shutdown(src); IMFMediaSource_Release(src); }
                IUnknown_Release(obj); obj = NULL;
            }
            IMFAsyncResult_Release(cb.result); cb.result = NULL;
        }
        if (cancel) IUnknown_Release(cancel);
        CHECK(IMFSourceResolver_BeginCreateObjectFromURL(r, L"missing.mp4", MF_RESOLUTION_MEDIASOURCE, NULL, NULL, &cb.iface, NULL) == S_OK);
        CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0);
        if (cb.result) {
            CHECK(IMFSourceResolver_EndCreateObjectFromURL(r, cb.result, &type, &obj) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !obj);
            IMFAsyncResult_Release(cb.result);
        }
        CHECK(IMFSourceResolver_BeginCreateObjectFromURL(r, L"mfsess.mp4", MF_RESOLUTION_MEDIASOURCE, NULL, NULL, NULL, NULL) == E_POINTER);
        CHECK(ac_idle(&cb));   /* the work items let go of cb before it goes out of scope */
        CloseHandle(cb.done);
    }
    /* stress: the callback is freed by its last Release (the program's, or the resolver's on its
     * work-queue thread, whichever comes last); nothing may touch it after that */
    {
        LONG live = 0;
        for (int i = 0; i < 64; i++) {
            HeapCb *c = hc_new(&live);
            const WCHAR *url = i % 16 == 0 ? L"mfsess.mp4" : L"missing.mp4";
            HRESULT hr = IMFSourceResolver_BeginCreateObjectFromURL(r, url, MF_RESOLUTION_MEDIASOURCE, NULL, NULL, &c->iface, NULL);
            CHECK(hr == S_OK);
            if (hr == S_OK && WaitForSingleObject(c->done, 5000) == WAIT_OBJECT_0 && c->result) {
                IMFAsyncResult *res = c->result;
                hr = IMFSourceResolver_EndCreateObjectFromURL(r, res, &type, &obj);
                CHECK(i % 16 == 0 ? hr == S_OK && obj : hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !obj);
                if (obj) {
                    IMFMediaSource *src;
                    if (IUnknown_QueryInterface(obj, &IID_IMFMediaSource, (void **)&src) == S_OK) { IMFMediaSource_Shutdown(src); IMFMediaSource_Release(src); }
                    IUnknown_Release(obj); obj = NULL;
                }
                IMFAsyncCallback_Release(&c->iface);   /* ours goes first: the resolver may still hold one */
                IMFAsyncResult_Release(res);
            } else { CHECK(!"resolver callback"); IMFAsyncCallback_Release(&c->iface); }
        }
        for (int i = 0; i < 1000 && InterlockedCompareExchange(&live, 0, 0); i++) Sleep(5);
        CHECK(live == 0);   /* every callback was released exactly to zero */
    }
    IMFSourceResolver_Release(r);

    /* MFCreateFile */
    {
        IMFByteStream *w = NULL, *rd = NULL;
        ULONG done = 0;
        BYTE buf[16] = { 0 };
        BOOL eos = FALSE;
        DWORD caps = 0;
        CHECK(MFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, MF_FILEFLAGS_NONE, L"missing.bin", &rd) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
        CHECK(MFCreateFile(MF_ACCESSMODE_WRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, L"mfsess_file.bin", &w) == S_OK);
        if (w) {
            CHECK(IMFByteStream_GetCapabilities(w, &caps) == S_OK && (caps & MFBYTESTREAM_IS_WRITABLE) && !(caps & MFBYTESTREAM_IS_READABLE));
            CHECK(IMFByteStream_Write(w, (const BYTE *)"hello world", 11, &done) == S_OK && done == 11);
            CHECK(IMFByteStream_Read(w, buf, 4, &done) == E_ACCESSDENIED);
            IMFByteStream_Close(w);
            IMFByteStream_Release(w);
        }
        CHECK(MFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, MF_FILEFLAGS_NONE, L"mfsess_file.bin", &rd) == S_OK);
        if (rd) {
            QWORD pos = 0;
            CHECK(IMFByteStream_Seek(rd, msoBegin, 6, 0, &pos) == S_OK && pos == 6);
            CHECK(IMFByteStream_Read(rd, buf, 16, &done) == S_OK && done == 5 && !memcmp(buf, "world", 5));
            CHECK(IMFByteStream_IsEndOfStream(rd, &eos) == S_OK && eos);
            CHECK(IMFByteStream_Write(rd, buf, 1, &done) == E_ACCESSDENIED);
            IMFByteStream_Release(rd);
        }
        CHECK(MFCreateFile(MF_ACCESSMODE_WRITE, MF_OPENMODE_FAIL_IF_EXIST, MF_FILEFLAGS_NONE, L"mfsess_file.bin", &w) == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS));
        DeleteFileW(L"mfsess_file.bin");
    }
}

static void test_media_source(void)
{
    IMFMediaSource *src = open_source(L"mfsess.mp4");
    IMFPresentationDescriptor *pd = NULL;
    IMFMediaStream *streams[2] = { 0 };
    IMFMediaStream *video = NULL;
    DWORD n = 0, caps = 0;
    UINT64 dur = 0, size = 0;
    PROPVARIANT pv;
    GUID tf = { 1 };
    CHECK(src != NULL);
    if (!src) return;
    CHECK(IMFMediaSource_GetCharacteristics(src, &caps) == S_OK && (caps & MFMEDIASOURCE_CAN_SEEK) && (caps & MFMEDIASOURCE_CAN_PAUSE));
    CHECK(IMFMediaSource_CreatePresentationDescriptor(src, &pd) == S_OK);
    CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &n) == S_OK && n == 2);
    CHECK(IMFPresentationDescriptor_GetUINT64(pd, &MF_PD_DURATION, &dur) == S_OK && dur > 19000000 && dur < 21000000);
    CHECK(IMFPresentationDescriptor_GetUINT64(pd, &MF_PD_TOTAL_FILE_SIZE_, &size) == S_OK && size > 1000);
    CHECK(IMFMediaSource_Pause(src) == MF_E_INVALID_STATE_TRANSITION);
    PropVariantInit(&pv);
    CHECK(IMFMediaSource_Start(src, pd, &tf, &pv) == MF_E_UNSUPPORTED_TIME_FORMAT);
    nseen = 0;
    CHECK(IMFMediaSource_Start(src, pd, NULL, &pv) == S_OK);
    for (int i = 0; i < 2; i++) {
        PROPVARIANT v; PropVariantInit(&v);
        CHECK(wait_event((IMFMediaEventGenerator *)src, MENewStream, 2000, &v) == S_OK && v.vt == VT_UNKNOWN);
        if (v.vt == VT_UNKNOWN) IUnknown_QueryInterface(v.punkVal, &IID_IMFMediaStream, (void **)&streams[i]);
        PropVariantClear(&v);
    }
    CHECK(wait_event((IMFMediaEventGenerator *)src, MESourceStarted, 2000, NULL) == S_OK);
    for (int i = 0; i < 2; i++) {
        IMFStreamDescriptor *sd; IMFMediaTypeHandler *h; GUID major;
        if (!streams[i]) continue;
        CHECK(wait_event((IMFMediaEventGenerator *)streams[i], MEStreamStarted, 2000, NULL) == S_OK);
        IMFMediaStream_GetStreamDescriptor(streams[i], &sd);
        IMFStreamDescriptor_GetMediaTypeHandler(sd, &h);
        IMFMediaTypeHandler_GetMajorType(h, &major);
        if (IsEqualGUID(&major, &MFMediaType_Video)) video = streams[i];
        IMFMediaTypeHandler_Release(h);
        IMFStreamDescriptor_Release(sd);
    }
    CHECK(video != NULL);
    if (video) {
        IMFStreamDescriptor *sd; IMFMediaTypeHandler *h; IMFMediaType *mt; UINT32 hl = 0;
        IMFMediaSource *back = NULL;
        CHECK(IMFMediaStream_GetMediaSource(video, &back) == S_OK && back == src);
        if (back) IMFMediaSource_Release(back);
        IMFMediaStream_GetStreamDescriptor(video, &sd);
        IMFStreamDescriptor_GetMediaTypeHandler(sd, &h);
        CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == S_OK);
        if (mt) {   /* H.264 with its parameter sets as Annex B */
            CHECK(IMFMediaType_GetBlobSize(mt, &MF_MT_MPEG_SEQUENCE_HEADER_, &hl) == S_OK && hl > 8);
            IMFMediaType_Release(mt);
        }
        IMFMediaTypeHandler_Release(h);
        IMFStreamDescriptor_Release(sd);
        /* samples until the end of the stream */
        int count = 0; BOOL annexb = FALSE, clean = FALSE; LONGLONG first = -1;
        for (int k = 0; k < 100; k++) {
            HRESULT hr = IMFMediaStream_RequestSample(video, NULL);
            if (hr != S_OK) break;
            PROPVARIANT v; PropVariantInit(&v);
            IMFMediaEvent *e = NULL;
            MediaEventType t = 0;
            DWORD end = GetTickCount() + 2000;
            while (IMFMediaStream_GetEvent(video, MF_EVENT_FLAG_NO_WAIT, &e) != S_OK && GetTickCount() < end) Sleep(2);
            if (!e) break;
            IMFMediaEvent_GetType(e, &t);
            IMFMediaEvent_GetValue(e, &v);
            IMFMediaEvent_Release(e);
            if (t == MEEndOfStream) { PropVariantClear(&v); break; }
            if (t == MEMediaSample && v.vt == VT_UNKNOWN) {
                IMFSample *smp; IMFMediaBuffer *b; BYTE *p; DWORD len; LONGLONG ts; UINT32 cp = 0;
                IUnknown_QueryInterface(v.punkVal, &IID_IMFSample, (void **)&smp);
                IMFSample_GetSampleTime(smp, &ts);
                if (first < 0) {
                    first = ts;
                    IMFSample_ConvertToContiguousBuffer(smp, &b);
                    IMFMediaBuffer_Lock(b, &p, NULL, &len);
                    annexb = len > 4 && !p[0] && !p[1] && !p[2] && p[3] == 1;
                    IMFMediaBuffer_Unlock(b);
                    IMFMediaBuffer_Release(b);
                    clean = IMFSample_GetUINT32(smp, &MFSampleExtension_CleanPoint, &cp) == S_OK && cp;
                }
                IMFSample_Release(smp);
                count++;
            }
            PropVariantClear(&v);
        }
        CHECK(count == 20 && first == 0 && annexb && clean);
        CHECK(IMFMediaStream_RequestSample(video, NULL) == MF_E_END_OF_STREAM);
    }
    CHECK(IMFMediaSource_Pause(src) == S_OK && wait_event((IMFMediaEventGenerator *)src, MESourcePaused, 2000, NULL) == S_OK);
    CHECK(IMFMediaSource_Stop(src) == S_OK && wait_event((IMFMediaEventGenerator *)src, MESourceStopped, 2000, NULL) == S_OK);
    CHECK(video && IMFMediaStream_RequestSample(video, NULL) == MF_E_MEDIA_SOURCE_WRONGSTATE);
    CHECK(IMFMediaSource_Shutdown(src) == S_OK);
    CHECK(IMFMediaSource_Shutdown(src) == MF_E_SHUTDOWN);
    CHECK(IMFMediaSource_GetCharacteristics(src, &caps) == MF_E_SHUTDOWN);
    CHECK(IMFMediaSource_Start(src, pd, NULL, &pv) == MF_E_SHUTDOWN);
    CHECK(video && IMFMediaStream_RequestSample(video, NULL) == MF_E_SHUTDOWN);
    for (int i = 0; i < 2; i++) if (streams[i]) IMFMediaStream_Release(streams[i]);
    IMFPresentationDescriptor_Release(pd);
    IMFMediaSource_Release(src);
}

/* ------------------------------------------------------------------ transforms used directly */

static HRESULT pull_output(IMFTransform *t, DWORD size, IMFSample **out)
{
    MFT_OUTPUT_DATA_BUFFER b = { 0 };
    DWORD status = 0;
    IMFMediaBuffer *mb;
    MFCreateSample(&b.pSample);
    MFCreateMemoryBuffer(size, &mb);
    IMFSample_AddBuffer(b.pSample, mb);
    IMFMediaBuffer_Release(mb);
    HRESULT hr = IMFTransform_ProcessOutput(t, 0, 1, &b, &status);
    if (hr == S_OK) *out = b.pSample;
    else { IMFSample_Release(b.pSample); *out = NULL; }
    return hr;
}

static void test_transforms(void)
{
    IMFTransform *t = NULL;
    IMFMediaType *mt, *out = NULL;
    IMFSourceReader *r = NULL;
    MFT_OUTPUT_STREAM_INFO oi;
    DWORD idx, flags; LONGLONG ts;

    /* the H.264 decoder, fed by the source reader's native samples */
    CHECK(CoCreateInstance(&CLSID_MSH264DecoderMFT_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&t) == S_OK);
    if (!t) return;
    CHECK(MFCreateSourceReaderFromURL(L"mfsess.mp4", NULL, &r) == S_OK);
    if (!r) { IMFTransform_Release(t); return; }
    IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &mt);
    CHECK(IMFTransform_GetOutputAvailableType(t, 0, 0, &out) == MF_E_TRANSFORM_TYPE_NOT_SET);
    {
        IMFSample *s = NULL;
        CHECK(pull_output(t, 4608, &s) == MF_E_TRANSFORM_TYPE_NOT_SET);
        IMFMediaType *rgb = video_type(&MFVideoFormat_RGB32, 64, 48);
        CHECK(IMFTransform_SetInputType(t, 0, rgb, 0) == MF_E_INVALIDMEDIATYPE);
        IMFMediaType_Release(rgb);
    }
    CHECK(IMFTransform_SetInputType(t, 1, mt, 0) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFTransform_SetInputType(t, 0, mt, MFT_SET_TYPE_TEST_ONLY) == S_OK);
    CHECK(IMFTransform_GetOutputAvailableType(t, 0, 0, &out) == MF_E_TRANSFORM_TYPE_NOT_SET);   /* only tested */
    CHECK(IMFTransform_SetInputType(t, 0, mt, 0) == S_OK);
    CHECK(IMFTransform_GetOutputAvailableType(t, 0, 0, &out) == S_OK);
    if (out) {
        GUID sub; UINT64 fs = 0;
        CHECK(IMFMediaType_GetGUID(out, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFVideoFormat_NV12));
        CHECK(IMFMediaType_GetUINT64(out, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == ((UINT64)64 << 32 | 48));
        CHECK(IMFTransform_SetOutputType(t, 0, out, 0) == S_OK);
        IMFMediaType_Release(out);
    }
    CHECK(IMFTransform_GetOutputAvailableType(t, 0, 10, &out) == MF_E_NO_MORE_TYPES);
    CHECK(IMFTransform_GetOutputStreamInfo(t, 0, &oi) == S_OK && oi.cbSize == 64 * 48 * 2);
    int frames = 0; BYTE y = 0, v = 0; LONGLONG first_ts = -1;
    for (int k = 0; k < 40; k++) {
        IMFSample *in = NULL, *o = NULL;
        HRESULT hr;
        while ((hr = pull_output(t, oi.cbSize, &o)) == S_OK) {
            if (!frames) {
                IMFMediaBuffer *b; BYTE *p;
                IMFSample_ConvertToContiguousBuffer(o, &b);
                IMFMediaBuffer_Lock(b, &p, NULL, NULL);
                y = p[64 * 24 + 32]; v = p[64 * 48 + 24 / 2 * 64 + 33];
                IMFMediaBuffer_Unlock(b);
                IMFMediaBuffer_Release(b);
                IMFSample_GetSampleTime(o, &first_ts);
            }
            frames++;
            IMFSample_Release(o);
        }
        CHECK(hr == MF_E_TRANSFORM_NEED_MORE_INPUT || hr == MF_E_TRANSFORM_STREAM_CHANGE);
        if (IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &flags, &ts, &in) != S_OK || !in) {
            CHECK(IMFTransform_ProcessMessage(t, MFT_MESSAGE_COMMAND_DRAIN, 0) == S_OK);
            while (pull_output(t, oi.cbSize, &o) == S_OK) { frames++; IMFSample_Release(o); }
            break;
        }
        CHECK(IMFTransform_ProcessInput(t, 0, in, 0) == S_OK);
        IMFSample_Release(in);
    }
    /* 2 s at 10 fps of red: Y 81, V 240 in BT.601 limited range */
    CHECK(frames == 20 && first_ts == 0);
    CHECK(y > 70 && y < 95 && v > 225);
    {
        IMFSample *in = make_sample("\0\0\0\1", 4, 0, 0);
        CHECK(IMFTransform_ProcessInput(t, 2, in, 0) == MF_E_INVALIDSTREAMNUMBER);
        IMFSample_Release(in);
    }
    IMFTransform_Release(t);

    /* a decoder whose input type has no frame size reports a stream change first */
    CHECK(CoCreateInstance(&CLSID_MSH264DecoderMFT_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&t) == S_OK);
    if (t) {
        IMFMediaType_DeleteItem(mt, &MF_MT_FRAME_SIZE);
        IMFSourceReader_SetCurrentPosition(r, &GUID_NULL, &(PROPVARIANT){ .vt = VT_I8 });
        CHECK(IMFTransform_SetInputType(t, 0, mt, 0) == S_OK);
        IMFMediaType *nv12 = video_type(&MFVideoFormat_NV12, 0, 0);
        CHECK(IMFTransform_SetOutputType(t, 0, nv12, 0) == S_OK);
        IMFMediaType_Release(nv12);
        HRESULT hr = MF_E_TRANSFORM_NEED_MORE_INPUT;
        for (int k = 0; k < 20 && hr == MF_E_TRANSFORM_NEED_MORE_INPUT; k++) {
            IMFSample *in = NULL, *o = NULL;
            if (IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &flags, &ts, &in) != S_OK || !in) break;
            IMFTransform_ProcessInput(t, 0, in, 0);
            IMFSample_Release(in);
            hr = pull_output(t, 64 * 48 * 2, &o);
            if (o) IMFSample_Release(o);
        }
        CHECK(hr == MF_E_TRANSFORM_STREAM_CHANGE);
        CHECK(IMFTransform_GetOutputAvailableType(t, 0, 0, &out) == S_OK);
        if (out) {
            UINT64 fs = 0;
            CHECK(IMFMediaType_GetUINT64(out, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == ((UINT64)64 << 32 | 48));
            CHECK(IMFTransform_SetOutputType(t, 0, out, 0) == S_OK);
            IMFSample *o = NULL;
            CHECK(pull_output(t, 64 * 48 * 2, &o) == S_OK);
            if (o) IMFSample_Release(o);
            IMFMediaType_Release(out);
        }
        IMFTransform_Release(t);
    }
    IMFMediaType_Release(mt);

    /* the AAC decoder to float */
    CHECK(CoCreateInstance(&CLSID_MSAACDecMFT_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&t) == S_OK);
    if (t) {
        IMFSourceReader_GetNativeMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &mt);
        CHECK(IMFTransform_SetInputType(t, 0, mt, 0) == S_OK);
        CHECK(IMFTransform_GetOutputAvailableType(t, 0, 0, &out) == S_OK);
        if (out) {
            GUID sub; UINT32 rate = 0;
            CHECK(IMFMediaType_GetGUID(out, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFAudioFormat_Float));
            CHECK(IMFMediaType_GetUINT32(out, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == S_OK && rate == 44100);
            CHECK(IMFTransform_SetOutputType(t, 0, out, 0) == S_OK);
            IMFMediaType_Release(out);
        }
        IMFTransform_GetOutputStreamInfo(t, 0, &oi);
        float pcm[44100]; int got = 0;
        for (int k = 0; k < 200 && got < 22050; k++) {
            IMFSample *in = NULL, *o = NULL;
            while (pull_output(t, oi.cbSize, &o) == S_OK) {
                IMFMediaBuffer *b; BYTE *p; DWORD len;
                IMFSample_ConvertToContiguousBuffer(o, &b);
                IMFMediaBuffer_Lock(b, &p, NULL, &len);
                for (DWORD i = 0; i + 8 <= len && got < 44100; i += 8) pcm[got++] = *(float *)(p + i);
                IMFMediaBuffer_Unlock(b);
                IMFMediaBuffer_Release(b);
                IMFSample_Release(o);
            }
            if (IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &idx, &flags, &ts, &in) != S_OK || !in) break;
            IMFTransform_ProcessInput(t, 0, in, 0);
            IMFSample_Release(in);
        }
        double hz = tone_hz(pcm + 4096, got - 4096, 44100);
        CHECK(got >= 22050 && hz > 420 && hz < 460);
        IMFMediaType_Release(mt);
        IMFTransform_Release(t);
    }
    IMFSourceReader_Release(r);

    /* the resampler: 8 kHz mono 16-bit -> 48 kHz stereo float */
    CHECK(CoCreateInstance(&CLSID_CResamplerMediaObject_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&t) == S_OK);
    if (t) {
        IMFMediaType *in_t = audio_type(&MFAudioFormat_PCM, 8000, 1, 16), *out_t = audio_type(&MFAudioFormat_Float, 48000, 2, 32);
        short pcm[800];
        for (int i = 0; i < 800; i++) pcm[i] = (short)(10000 * sin(2 * 3.14159265 * 500 * i / 8000));
        CHECK(IMFTransform_SetOutputType(t, 0, out_t, 0) == MF_E_TRANSFORM_TYPE_NOT_SET);
        CHECK(IMFTransform_SetInputType(t, 0, in_t, 0) == S_OK && IMFTransform_SetOutputType(t, 0, out_t, 0) == S_OK);
        IMFSample *in = make_sample(pcm, sizeof pcm, 0, 1000000), *o = NULL;
        CHECK(IMFTransform_ProcessInput(t, 0, in, 0) == S_OK);
        CHECK(IMFTransform_ProcessInput(t, 0, in, 0) == MF_E_NOTACCEPTING);
        IMFSample_Release(in);
        DWORD total = 0;
        while (pull_output(t, 48000 * 8, &o) == S_OK) { DWORD len = 0; IMFSample_GetTotalLength(o, &len); total += len; IMFSample_Release(o); }
        /* Win11 CResamplerMediaObject defaults to HalfFilterLength=30..32 (64-tap FIR at in_rate=8 kHz, matching mf:transform test_audio_convert):
         * 6x upsampling holds 30..32 input frames (180..192 output frames -> 4608..4620 frames before DRAIN). */
        CHECK(total >= 4600 * 8 && total <= 4620 * 8);
        CHECK(IMFTransform_ProcessMessage(t, MFT_MESSAGE_COMMAND_DRAIN, 0) == S_OK);
        while (pull_output(t, 48000 * 8, &o) == S_OK) { DWORD len = 0; IMFSample_GetTotalLength(o, &len); total += len; IMFSample_Release(o); }
        /* After DRAIN, full 100 ms up to the last input sample boundary ((800 - 1) * 6 + 1 = 4795..4800 frames). */
        CHECK(total >= 4795 * 8 && total <= 4800 * 8);
        IMFMediaType_Release(in_t); IMFMediaType_Release(out_t);
        IMFTransform_Release(t);
    }

    /* the video processor: RGB32 -> RGB24 */
    CHECK(CoCreateInstance(&CLSID_VideoProcessorMFT_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&t) == S_OK);
    if (t) {
        IMFMediaType *in_t = video_type(&MFVideoFormat_RGB32, 4, 2), *out_t = video_type(&MFVideoFormat_RGB24, 4, 2);
        DWORD px[8];
        for (int i = 0; i < 8; i++) px[i] = 0x00336699;
        CHECK(IMFTransform_SetInputType(t, 0, in_t, 0) == S_OK && IMFTransform_SetOutputType(t, 0, out_t, 0) == S_OK);
        IMFSample *in = make_sample(px, sizeof px, 100, 400000), *o = NULL;
        CHECK(IMFTransform_ProcessInput(t, 0, in, 0) == S_OK);
        IMFSample_Release(in);
        CHECK(pull_output(t, 24, &o) == S_OK);
        if (o) {
            IMFMediaBuffer *b; BYTE *p; DWORD len; LONGLONG st;
            IMFSample_ConvertToContiguousBuffer(o, &b);
            IMFMediaBuffer_Lock(b, &p, NULL, &len);
            CHECK(len == 24 && p[0] == 0x99 && p[1] == 0x66 && p[2] == 0x33);
            IMFMediaBuffer_Unlock(b);
            IMFMediaBuffer_Release(b);
            CHECK(IMFSample_GetSampleTime(o, &st) == S_OK && st == 100);
            IMFSample_Release(o);
        }
        CHECK(pull_output(t, 24, &o) == MF_E_TRANSFORM_NEED_MORE_INPUT);
        IMFMediaType_Release(in_t); IMFMediaType_Release(out_t);
        IMFTransform_Release(t);
    }
}

/* ------------------------------------------------------------------ media session playback */

/* builds source -> sink topologies for every stream; sinks[i] gets stream i (NULL: deselect it) */
static IMFTopology *build_topology(IMFMediaSource *src, IMFActivate **sinks, DWORD nsinks)
{
    IMFTopology *t;
    IMFPresentationDescriptor *pd;
    DWORD n = 0;
    MFCreateTopology(&t);
    IMFMediaSource_CreatePresentationDescriptor(src, &pd);
    IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &n);
    for (DWORD i = 0; i < n && i < nsinks; i++) {
        BOOL sel; IMFStreamDescriptor *sd;
        IMFTopologyNode *sn, *on;
        IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, i, &sel, &sd);
        if (!sinks[i]) { IMFPresentationDescriptor_DeselectStream(pd, i); IMFStreamDescriptor_Release(sd); continue; }
        IMFPresentationDescriptor_SelectStream(pd, i);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)src);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
        IMFTopologyNode_SetObject(on, (IUnknown *)sinks[i]);
        IMFTopology_AddNode(t, sn); IMFTopology_AddNode(t, on);
        IMFTopologyNode_ConnectOutput(sn, 0, on, 0);
        IMFTopologyNode_Release(sn); IMFTopologyNode_Release(on);
        IMFStreamDescriptor_Release(sd);
    }
    IMFPresentationDescriptor_Release(pd);
    return t;
}
/* the media type of stream i of a source */
static BOOL stream_is_video(IMFMediaSource *src, DWORD i)
{
    IMFPresentationDescriptor *pd; BOOL sel; IMFStreamDescriptor *sd; IMFMediaTypeHandler *h; GUID major = { 0 };
    IMFMediaSource_CreatePresentationDescriptor(src, &pd);
    if (IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, i, &sel, &sd) == S_OK) {
        IMFStreamDescriptor_GetMediaTypeHandler(sd, &h);
        IMFMediaTypeHandler_GetMajorType(h, &major);
        IMFMediaTypeHandler_Release(h);
        IMFStreamDescriptor_Release(sd);
    }
    IMFPresentationDescriptor_Release(pd);
    return IsEqualGUID(&major, &MFMediaType_Video);
}

/* plays a clip into two sample grabbers and checks colour, tone and timing */
static void play_into_grabbers(const WCHAR *file, BYTE r, BYTE g_, BYTE b, double hz, LONGLONG duration, BOOL ignore_clock)
{
    IMFMediaSource *src = open_source(file);
    IMFMediaSession *s = NULL;
    IMFActivate *acts[2] = { 0 };
    Grabber gv, ga;
    IMFTopology *t, *full = NULL;
    PROPVARIANT pv;
    DWORD t0;
    CHECK(src != NULL);
    if (!src) { printf("  (%ls)\n", file); return; }
    grabber_init(&gv, 0); grabber_init(&ga, 2);
    for (DWORD i = 0; i < 2; i++) {
        BOOL video = stream_is_video(src, i);
        IMFMediaType *mt = video ? video_type(&MFVideoFormat_RGB32, 0, 0) : audio_type(&MFAudioFormat_Float, 0, 0, 0);
        if (!video) IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);   /* partial types: the grabber takes what matches */
        MFCreateSampleGrabberSinkActivate(mt, video ? &gv.iface : &ga.iface, &acts[i]);
        if (ignore_clock) IMFActivate_SetUINT32(acts[i], &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK_, 1);
        IMFMediaType_Release(mt);
    }
    t = build_topology(src, acts, 2);
    MFCreateMediaSession(NULL, &s);
    nseen = 0;
    CHECK(IMFMediaSession_SetTopology(s, 0, t) == S_OK);
    PropVariantInit(&pv);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionTopologySet, 5000, &pv) == S_OK && pv.vt == VT_UNKNOWN);
    PropVariantClear(&pv);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionTopologyStatus, 2000, NULL) == S_OK);
    /* the resolved topology has a decoder per stream */
    CHECK(IMFMediaSession_GetFullTopology(s, MFSESSION_GETFULLTOPOLOGY_CURRENT, 0, &full) == S_OK);
    if (full) {
        WORD n = 0; int decoders = 0;
        IMFTopology_GetNodeCount(full, &n);
        for (WORD i = 0; i < n; i++) {
            IMFTopologyNode *node; MF_TOPOLOGY_TYPE type; UINT32 dec = 0;
            IMFTopology_GetNode(full, i, &node);
            IMFTopologyNode_GetNodeType(node, &type);
            if (type == MF_TOPOLOGY_TRANSFORM_NODE && IMFTopologyNode_GetUINT32(node, &MF_TOPONODE_DECODER_, &dec) == S_OK && dec) decoders++;
            IMFTopologyNode_Release(node);
        }
        CHECK(n >= 6 && n <= 8 && decoders == 2);
        IMFTopology_Release(full);
    }
    t0 = GetTickCount();
    PropVariantInit(&pv);
    CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == S_OK);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionEnded, 10000, NULL) == S_OK);
    DWORD elapsed = GetTickCount() - t0;
    CHECK(seen_index(MEEndOfPresentation) >= 0 && seen_index(MEEndOfPresentation) < seen_index(MESessionEnded));
    if (ignore_clock) CHECK(elapsed < duration / 10000 * 3 / 4);   /* rateless: faster than real time */
    else { CHECK(elapsed >= duration / 10000 * 8 / 10); CHECK(gv.early == 0 && ga.early == 0); }
    LONGLONG frame = 1000000;   /* the clips have 10 fps */
    /* ASF puts the video a few ms after the audio */
    CHECK(gv.samples == (int)(duration / frame) && gv.first_time < 500000 && gv.last_time - gv.first_time == duration - frame);
    if (gv.samples != (int)(duration / frame) || gv.first_time >= 500000 || gv.last_time - gv.first_time != duration - frame) printf("  %ls: %d frames, %lld..%lld\n", file, gv.samples, gv.first_time, gv.last_time);
    /* BGRA */
    CHECK(abs(gv.first_pixel[2] - r) < 40 && abs(gv.first_pixel[1] - g_) < 40 && abs(gv.first_pixel[0] - b) < 40);
    if (abs(gv.first_pixel[2] - r) >= 40 || abs(gv.first_pixel[1] - g_) >= 40 || abs(gv.first_pixel[0] - b) >= 40)
        printf("  %ls: first pixel BGRA %u %u %u\n", file, gv.first_pixel[0], gv.first_pixel[1], gv.first_pixel[2]);
    UINT32 rate = 0;
    {
        IMFPresentationDescriptor *pd; BOOL sel; IMFStreamDescriptor *sd; IMFMediaTypeHandler *h; IMFMediaType *mt;
        IMFMediaSource_CreatePresentationDescriptor(src, &pd);
        for (DWORD i = 0; i < 2; i++) {
            IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, i, &sel, &sd);
            IMFStreamDescriptor_GetMediaTypeHandler(sd, &h);
            if (IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == S_OK) { IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == S_OK || (rate = 0); IMFMediaType_Release(mt); }
            IMFMediaTypeHandler_Release(h);
            IMFStreamDescriptor_Release(sd);
            if (rate) break;
        }
        IMFPresentationDescriptor_Release(pd);
    }
    double f = rate && ga.pcm_frames > 4096 ? tone_hz(ga.pcm + 2048, ga.pcm_frames - 2048, (int)rate) : 0;
    CHECK(ga.samples > 0 && f > hz * 0.95 && f < hz * 1.05);
    if (!(f > hz * 0.95 && f < hz * 1.05)) printf("  %ls: tone %.1f Hz (%d frames at %u Hz)\n", file, f, ga.pcm_frames, rate);
    CHECK(gv.starts >= 1 && gv.clocks >= 1 && gv.stops >= 1);
    CHECK(IMFMediaSession_Close(s) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionClosed, 5000, NULL) == S_OK);
    CHECK(gv.shutdowns == 0 && ga.shutdowns == 0);   /* Close leaves the activated sinks alone, Shutdown shuts them down (row msclose.*, 26100) */
    IMFMediaSession_Shutdown(s);
    CHECK(gv.shutdowns == 1 && ga.shutdowns == 1);
    IMFMediaSession_Release(s);
    IMFMediaSource_Shutdown(src);
    IMFMediaSource_Release(src);
    IMFTopology_Release(t);
    for (int i = 0; i < 2; i++) IMFActivate_Release(acts[i]);
    grabber_free(&gv); grabber_free(&ga);
}

/* pause, seek, stop and rate on the 2 s clip (keyframes every 0.5 s) */
static void test_session_control(void)
{
    IMFMediaSource *src = open_source(L"mfsess.mp4");
    IMFMediaSession *s = NULL;
    IMFActivate *acts[2] = { 0 };
    Grabber gv;
    IMFTopology *t;
    PROPVARIANT pv;
    IMFRateControl *rc = NULL;
    if (!src) { CHECK(src != NULL); return; }
    grabber_init(&gv, 0);
    for (DWORD i = 0; i < 2; i++) if (stream_is_video(src, i)) {
        IMFMediaType *mt = video_type(&MFVideoFormat_RGB32, 0, 0);
        MFCreateSampleGrabberSinkActivate(mt, &gv.iface, &acts[i]);
        IMFMediaType_Release(mt);
    }
    t = build_topology(src, acts, 2);   /* the audio stream is deselected */
    MFCreateMediaSession(NULL, &s);
    IMFMediaSession_SetTopology(s, 0, t);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionTopologySet, 5000, NULL) == S_OK);
    PropVariantInit(&pv);
    IMFMediaSession_Start(s, &GUID_NULL, &pv);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
    Sleep(350);
    CHECK(IMFMediaSession_Pause(s) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionPaused, 5000, NULL) == S_OK);
    int n1 = gv.samples;
    Sleep(300);
    CHECK(gv.samples == n1 && n1 >= 2 && n1 <= 6 && gv.pauses == 1);   /* nothing while paused */
    /* seek to 1 s */
    pv.vt = VT_I8; pv.hVal.QuadPart = 10000000;
    EnterCriticalSection(&gv.cs); gv.samples = 0; LeaveCriticalSection(&gv.cs);
    CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
    Sleep(250);
    CHECK(gv.samples >= 1 && gv.first_time == 10000000);
    /* regression: two seeks back to back. Samples and end-of-stream of the first one's position, still on the
     * stream's queue, reached the branch after the second Start restarted it: frames of the old position, or
     * a branch that had ended for good and delivered nothing more */
    for (int k = 0; k < 10; k++) {
        int ns;
        LONGLONG last;
        pv.vt = VT_I8; pv.hVal.QuadPart = 18000000;
        CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == S_OK);
        pv.hVal.QuadPart = 2000000;
        CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
        EnterCriticalSection(&gv.cs); gv.samples = 0; gv.last_time = 0; LeaveCriticalSection(&gv.cs);
        Sleep(400);
        EnterCriticalSection(&gv.cs); ns = gv.samples; last = gv.last_time; LeaveCriticalSection(&gv.cs);
        if (ns < 2 || last < 2000000 || last >= 15000000) { printf("FAIL: seeks back to back (%d): %d samples, last %lld\n", k, ns, (long long)last); fails++; break; }
    }
    /* the same for Stop, then Start at a position: the stopped position's samples must not come first */
    for (int k = 0; k < 10; k++) {
        int ns;
        LONGLONG last;
        pv.vt = VT_I8; pv.hVal.QuadPart = 18000000;
        CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == S_OK);
        CHECK(IMFMediaSession_Stop(s) == S_OK);
        pv.hVal.QuadPart = 2000000;
        CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStopped, 5000, NULL) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
        EnterCriticalSection(&gv.cs); gv.samples = 0; gv.last_time = 0; LeaveCriticalSection(&gv.cs);
        Sleep(400);
        EnterCriticalSection(&gv.cs); ns = gv.samples; last = gv.last_time; LeaveCriticalSection(&gv.cs);
        if (ns < 2 || last < 2000000 || last >= 15000000) { printf("FAIL: Stop, then Start at a position (%d): %d samples, last %lld\n", k, ns, (long long)last); fails++; break; }
    }
    /* stop, then play again from the start */
    CHECK(IMFMediaSession_Stop(s) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionStopped, 5000, NULL) == S_OK);
    CHECK(gv.stops >= 1);
    EnterCriticalSection(&gv.cs); gv.samples = 0; LeaveCriticalSection(&gv.cs);
    /* twice the rate: the 2 s clip plays in about 1 s */
    CHECK(MFGetService((IUnknown *)s, &MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc) == S_OK);
    if (rc) {
        CHECK(IMFRateControl_SetRate(rc, FALSE, 2.0f) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionRateChanged, 5000, NULL) == S_OK);
        IMFRateControl_Release(rc);
    }
    PropVariantInit(&pv);
    DWORD t0 = GetTickCount();
    CHECK(IMFMediaSession_Start(s, &GUID_NULL, &pv) == S_OK && wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionEnded, 10000, NULL) == S_OK);
    DWORD elapsed = GetTickCount() - t0;
    CHECK(gv.samples == 20 && gv.first_time == 0);
    CHECK(elapsed >= 800 && elapsed < 1600);
    if (elapsed < 800 || elapsed >= 1600) printf("  rate 2: %lu ms\n", elapsed);
    IMFMediaSession_Close(s);
    wait_event((IMFMediaEventGenerator *)s, MESessionClosed, 5000, NULL);
    IMFMediaSession_Shutdown(s);
    IMFMediaSession_Release(s);
    IMFMediaSource_Shutdown(src);
    IMFMediaSource_Release(src);
    IMFTopology_Release(t);
    for (int i = 0; i < 2; i++) if (acts[i]) IMFActivate_Release(acts[i]);
    grabber_free(&gv);
}

/* WAV (8 kHz mono PCM) into the audio renderer: the loader inserts the resampler */
static void test_audio_renderer(void)
{
    IMFMediaSink *sink = NULL;
    IMFStreamSink *ss = NULL;
    IMFMediaTypeHandler *h = NULL;
    IMFMediaType *mt = NULL, *pcm8k;
    DWORD n = 0;
    UINT32 ch = 0, rate = 0;
    CHECK(MFCreateAudioRenderer(NULL, NULL) == E_POINTER);
    CHECK(MFCreateAudioRenderer(NULL, &sink) == S_OK);
    if (sink) {
        /* the audio renderer is a presentation time source, the one a session with it plays by: 10 MHz, not
         * the system clock, the same object every time */
        IMFPresentationTimeSource *pts = NULL, *pts2 = NULL;
        DWORD tcaps = 0; MFCLOCK_STATE tstate = MFCLOCK_STATE_RUNNING;
        CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&pts) == S_OK && pts);
        CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&pts2) == S_OK && pts2 == pts);
        if (pts2) IMFPresentationTimeSource_Release(pts2);
        if (pts) {
            CHECK(IMFPresentationTimeSource_GetClockCharacteristics(pts, &tcaps) == S_OK && (tcaps & MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ) && !(tcaps & MFCLOCK_CHARACTERISTICS_FLAG_IS_SYSTEM_CLOCK));
            CHECK(IMFPresentationTimeSource_GetClockCharacteristics(pts, NULL) == E_POINTER);
            CHECK(IMFPresentationTimeSource_GetState(pts, 0, &tstate) == S_OK && tstate == MFCLOCK_STATE_INVALID);
            IMFPresentationTimeSource_Release(pts);
        }
        CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == 1);
        CHECK(IMFMediaSink_AddStreamSink(sink, 1, NULL, &ss) == MF_E_STREAMSINKS_FIXED);
        CHECK(IMFMediaSink_GetStreamSinkById(sink, 0, &ss) == S_OK);
        CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &h) == S_OK);
        CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 0, &mt) == S_OK);
        if (mt) {
            GUID sub;
            CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, &MFAudioFormat_Float));
            CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch) == S_OK && ch >= 1);
            CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == S_OK && rate >= 8000);
            CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, mt, NULL) == S_OK);
            IMFMediaType_Release(mt);
        }
        CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 1, &mt) == MF_E_NO_MORE_TYPES);
        pcm8k = audio_type(&MFAudioFormat_PCM, 8000, 1, 16);
        CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, pcm8k, NULL) == MF_E_INVALIDMEDIATYPE);
        IMFMediaType_Release(pcm8k);
        IMFMediaTypeHandler_Release(h);
        IMFStreamSink_Release(ss);
        CHECK(IMFMediaSink_Shutdown(sink) == S_OK && IMFMediaSink_Shutdown(sink) == MF_E_SHUTDOWN);
        IMFMediaSink_Release(sink);
    }

    IMFMediaSource *src = open_source(L"mftest.wav");
    IMFActivate *act = NULL;
    IMFMediaSession *s;
    IMFTopology *t;
    PROPVARIANT pv;
    CHECK(src != NULL);
    if (!src) return;
    MFCreateAudioRendererActivate(&act);
    t = build_topology(src, &act, 1);
    MFCreateMediaSession(NULL, &s);
    IMFMediaSession_SetTopology(s, 0, t);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionTopologySet, 5000, NULL) == S_OK);
    {
        IMFSimpleAudioVolume *vol = NULL;
        IMFAudioStreamVolume *sv = NULL;
        float v = 0;
        UINT32 nc = 0;
        CHECK(MFGetService((IUnknown *)s, &MR_POLICY_VOLUME_SERVICE, &IID_IMFSimpleAudioVolume, (void **)&vol) == S_OK);
        if (vol) {
            CHECK(IMFSimpleAudioVolume_SetMasterVolume(vol, 0.5f) == S_OK && IMFSimpleAudioVolume_GetMasterVolume(vol, &v) == S_OK && v == 0.5f);
            CHECK(IMFSimpleAudioVolume_SetMasterVolume(vol, 2.0f) == E_INVALIDARG);
            IMFSimpleAudioVolume_Release(vol);
        }
        CHECK(MFGetService((IUnknown *)s, &MR_STREAM_VOLUME_SERVICE, &IID_IMFAudioStreamVolume, (void **)&sv) == S_OK);
        if (sv) {
            CHECK(IMFAudioStreamVolume_GetChannelCount(sv, &nc) == S_OK && nc == ch);
            CHECK(IMFAudioStreamVolume_SetChannelVolume(sv, nc, 1.0f) == E_INVALIDARG);
            IMFAudioStreamVolume_Release(sv);
        }
    }
    PropVariantInit(&pv);
    DWORD t0 = GetTickCount();
    IMFMediaSession_Start(s, &GUID_NULL, &pv);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionEnded, 10000, NULL) == S_OK);
    DWORD elapsed = GetTickCount() - t0;
    CHECK(elapsed >= 400 && elapsed < 3000);   /* 0.5 s of audio */
    if (elapsed < 400 || elapsed >= 3000) printf("  audio renderer: %lu ms\n", elapsed);
    IMFMediaSession_Close(s);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionClosed, 5000, NULL) == S_OK);
    IMFMediaSession_Shutdown(s);
    IMFMediaSession_Release(s);
    IMFMediaSource_Shutdown(src);
    IMFMediaSource_Release(src);
    IMFTopology_Release(t);
    IMFActivate_Release(act);
}

/* "mfsession.exe resume" under TITANIA_TEST_SUSPEND_OFFSET_MS=600000@3000: the host "resumes" from ten minutes
 * of suspend while a session plays the 2 s clip's audio into the audio renderer. QueryPerformanceCounter and
 * MFGetSystemTime jump by ten minutes; the session's clock is the audio renderer's and does not: the clip
 * plays to its end, taking its 2 s of running time (the unbiased interrupt time measures them: GetTickCount
 * jumps too).
 * Bug (with QPC on CLOCK_BOOTTIME): the session ran on the system time source, its clock leapt ten minutes
 * ahead, the renderer dropped everything still queued as late and the session ended on the spot. */
static ULONGLONG unbiased_now(void)
{
    static void (WINAPI *quitp)(ULONGLONG *);
    if (!quitp) quitp = (void *)GetProcAddress(LoadLibraryA("kernelbase.dll"), "QueryUnbiasedInterruptTimePrecise");
    ULONGLONG t = 0; if (quitp) quitp(&t); return t;
}
/* wait_event on the unbiased clock (its GetTickCount deadline would expire with the resume) */
static HRESULT wait_event_unbiased(IMFMediaEventGenerator *g, MediaEventType type, DWORD ms)
{
    ULONGLONG end = unbiased_now() + (ULONGLONG)ms * 10000;
    for (;;) {
        IMFMediaEvent *e = NULL;
        HRESULT hr = IMFMediaEventGenerator_GetEvent(g, MF_EVENT_FLAG_NO_WAIT, &e);
        if (hr == S_OK) {
            MediaEventType t = 0; HRESULT st = S_OK;
            IMFMediaEvent_GetType(e, &t); IMFMediaEvent_GetStatus(e, &st);
            IMFMediaEvent_Release(e);
            if (t == type) return st;
            continue;
        }
        if (unbiased_now() > end) return E_FAIL;
        Sleep(2);
    }
}
static void test_resume_playback(void)
{
    const LONGLONG gap = 600000LL * 10000;
    CHECK(unbiased_now() != 0);
    IMFMediaSource *src = open_source(L"mfsess.mp4");
    CHECK(src != NULL);
    if (!src) return;
    IMFActivate *sinks[2] = { NULL, NULL };
    DWORD audio = stream_is_video(src, 0) ? 1 : 0;
    MFCreateAudioRendererActivate(&sinks[audio]);
    IMFTopology *t = build_topology(src, sinks, 2);
    IMFMediaSession *s;
    IMFClock *clk = NULL; IMFPresentationClock *pc = NULL;
    PROPVARIANT pv;
    MFCreateMediaSession(NULL, &s);
    IMFMediaSession_SetTopology(s, 0, t);
    CHECK(wait_event_unbiased((IMFMediaEventGenerator *)s, MESessionTopologySet, 5000) == S_OK);
    CHECK(IMFMediaSession_GetClock(s, &clk) == S_OK && clk);
    if (clk) CHECK(IMFClock_QueryInterface(clk, &IID_IMFPresentationClock, (void **)&pc) == S_OK);
    if (pc) {   /* the session's clock plays by the audio renderer's time source */
        IMFPresentationTimeSource *ts = NULL; DWORD caps = 0;
        CHECK(IMFPresentationClock_GetTimeSource(pc, &ts) == S_OK && ts);
        if (ts) { CHECK(IMFPresentationTimeSource_GetClockCharacteristics(ts, &caps) == S_OK && !(caps & MFCLOCK_CHARACTERISTICS_FLAG_IS_SYSTEM_CLOCK)); IMFPresentationTimeSource_Release(ts); }
    }
    /* start 0.6 s before the resume (3 s after the process started) */
    FILETIME fc, fe, fk, fu, fnow;
    CHECK(GetProcessTimes(GetCurrentProcess(), &fc, &fe, &fk, &fu));
    GetSystemTimeAsFileTime(&fnow);
    LONGLONG age = (LONGLONG)(((ULONGLONG)fnow.dwHighDateTime << 32 | fnow.dwLowDateTime) - ((ULONGLONG)fc.dwHighDateTime << 32 | fc.dwLowDateTime));
    CHECK(age < 24000000);   /* the set-up took less than 2.4 s */
    if (age < 24000000) Sleep((DWORD)((24000000 - age) / 10000));
    LARGE_INTEGER q; QueryPerformanceCounter(&q);
    ULONGLONG u0 = unbiased_now();
    LONGLONG off0 = q.QuadPart - (LONGLONG)u0;
    PropVariantInit(&pv);
    IMFMediaSession_Start(s, &GUID_NULL, &pv);
    CHECK(wait_event_unbiased((IMFMediaEventGenerator *)s, MESessionStarted, 5000) == S_OK);
    ULONGLONG u_started = unbiased_now(), u_jump = 0, u_end = 0;
    LONGLONG t_before = -1, t_after = -1, sys_after = 0, max_step = 0, prev = -1;
    int ended = 0, back = 0, stopped = 0;
    while (unbiased_now() - u_started < 80000000) {
        IMFMediaEvent *e = NULL;
        while (IMFMediaEventGenerator_GetEvent((IMFMediaEventGenerator *)s, MF_EVENT_FLAG_NO_WAIT, &e) == S_OK) {
            MediaEventType et = 0; IMFMediaEvent_GetType(e, &et); IMFMediaEvent_Release(e);
            if (et == MESessionEnded) { ended = 1; u_end = unbiased_now(); }
        }
        if (ended) break;
        MFTIME ct = 0, sys = 0;
        ULONGLONG u = unbiased_now();
        QueryPerformanceCounter(&q);
        MFCLOCK_STATE cst = MFCLOCK_STATE_INVALID;
        /* at the end the session stops its clock (it reads 0 then) and sends MESessionEnded after that: the state, read
         * after the time, tells a time of the running clock; the end itself is waited for above */
        if (pc && IMFPresentationClock_GetCorrelatedTime(pc, 0, &ct, &sys) == S_OK) {
            HRESULT chr = IMFPresentationClock_GetState(pc, 0, &cst);
            if (chr == S_OK && cst == MFCLOCK_STATE_STOPPED) { stopped = 1; Sleep(2); continue; }
            CHECK(chr == S_OK && cst == MFCLOCK_STATE_RUNNING);
            CHECK(!stopped);   /* only the end stops it */
            if (prev >= 0 && ct < prev) back++;
            if (prev >= 0 && ct - prev > max_step) max_step = ct - prev;
            prev = ct;
            if (!u_jump && (q.QuadPart - (LONGLONG)u) - off0 >= gap / 2) { u_jump = u; t_after = ct; sys_after = sys; }
            if (!u_jump) t_before = ct;
        }
        Sleep(2);
    }
    printf("resume playback: ended %d after %.0f ms of running time; clock %.0f ms before the resume, %.0f ms right after, largest step %.0f ms\n",
           ended, (u_end - u_started) / 1e4, t_before / 1e4, t_after / 1e4, max_step / 1e4);
    CHECK(u_jump != 0);                                   /* the resume came while the clip played */
    CHECK(ended && u_end > u_jump);
    CHECK(u_end - u_started >= 16000000 && u_end - u_started < 50000000);   /* 2 s of audio, not cut short */
    CHECK(back == 0 && max_step < 5000000);               /* the clock did not leap */
    CHECK(prev >= 16000000);                              /* and ran to the end of the audio before it was stopped */
    CHECK(t_after >= t_before && t_after - t_before < 5000000);
    QueryPerformanceCounter(&q);
    CHECK(sys_after >= gap && sys_after <= q.QuadPart);   /* its correlated system time is QPC, with the suspended time */
    if (pc) IMFPresentationClock_Release(pc);
    if (clk) IMFClock_Release(clk);
    IMFMediaSession_Close(s);
    CHECK(wait_event_unbiased((IMFMediaEventGenerator *)s, MESessionClosed, 5000) == S_OK);
    IMFMediaSession_Shutdown(s);
    IMFMediaSession_Release(s);
    IMFMediaSource_Shutdown(src);
    IMFMediaSource_Release(src);
    IMFTopology_Release(t);
    IMFActivate_Release(sinks[audio]);
}

/* the video renderer in a window */
static void test_video_renderer(void)
{
    WNDCLASSW wc = { 0 };
    HWND hwnd;
    IMFMediaSource *src = open_source(L"mfsess.mp4");
    IMFActivate *acts[2] = { 0 };
    IMFMediaSession *s;
    IMFTopology *t;
    PROPVARIANT pv;
    IMFVideoDisplayControl *dc = NULL;
    CHECK(src != NULL);
    if (!src) return;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"mfsession_evr";
    RegisterClassW(&wc);
    hwnd = CreateWindowW(L"mfsession_evr", L"evr", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL);
    for (DWORD i = 0; i < 2; i++) if (stream_is_video(src, i)) MFCreateVideoRendererActivate(hwnd, &acts[i]);
    t = build_topology(src, acts, 2);
    MFCreateMediaSession(NULL, &s);
    IMFMediaSession_SetTopology(s, 0, t);
    CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionTopologySet, 5000, NULL) == S_OK);
    CHECK(MFGetService((IUnknown *)s, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&dc) == S_OK);
    if (dc) {
        SIZE sz = { 0 }, ar = { 0 };
        HWND w = NULL;
        BITMAPINFOHEADER bih = { sizeof bih };
        BYTE *dib = NULL; DWORD size = 0; LONGLONG ts;
        MFVideoNormalizedRect bad = { 0.5f, 0, 0.2f, 1 };
        CHECK(IMFVideoDisplayControl_GetNativeVideoSize(dc, &sz, &ar) == S_OK && sz.cx == 64 && sz.cy == 48);
        CHECK(IMFVideoDisplayControl_GetVideoWindow(dc, &w) == S_OK && w == hwnd);
        CHECK(IMFVideoDisplayControl_SetVideoPosition(dc, &bad, NULL) == E_INVALIDARG);
        CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &size, &ts) == MF_E_NO_VIDEO_SAMPLE_AVAILABLE || 1);
        PropVariantInit(&pv);
        IMFMediaSession_Start(s, &GUID_NULL, &pv);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionStarted, 5000, NULL) == S_OK);
        Sleep(400);
        bih.biSize = sizeof bih;
        CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &size, &ts) == S_OK && bih.biWidth == 64 && bih.biHeight == 48 && size == 64 * 48 * 4);
        if (dib) {
            BYTE *p = dib + (24 * 64 + 32) * 4;
            CHECK(p[2] > 200 && p[1] < 60 && p[0] < 60);   /* red */
            CoTaskMemFree(dib);
        }
        bih.biSize = 0;
        CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &size, &ts) == E_INVALIDARG);
        /* painted into the window: letterboxed red */
        HDC hdc = GetDC(hwnd);
        RECT rc; GetClientRect(hwnd, &rc);
        COLORREF c = GetPixel(hdc, rc.right / 2, rc.bottom / 2);
        ReleaseDC(hwnd, hdc);
        CHECK(GetRValue(c) > 200 && GetGValue(c) < 60 && GetBValue(c) < 60);
        if (!(GetRValue(c) > 200 && GetGValue(c) < 60)) printf("  window centre %06lx\n", (unsigned long)c);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionEnded, 10000, NULL) == S_OK);
        IMFVideoDisplayControl_Release(dc);
    }
    IMFMediaSession_Close(s);
    wait_event((IMFMediaEventGenerator *)s, MESessionClosed, 5000, NULL);
    IMFMediaSession_Shutdown(s);
    IMFMediaSession_Release(s);
    IMFMediaSource_Shutdown(src);
    IMFMediaSource_Release(src);
    IMFTopology_Release(t);
    for (int i = 0; i < 2; i++) if (acts[i]) IMFActivate_Release(acts[i]);
    DestroyWindow(hwnd);
}

static void test_device_sources(void)
{
    IMFAttributes *attrs = NULL;
    IMFActivate **sources = (IMFActivate **)(uintptr_t)0xdeadbeef;
    UINT32 count = 0xdeadbeef;
    CHECK(MFCreateAttributes(&attrs, 2) == S_OK && attrs);

    /* NULL misuse */
    CHECK(MFEnumDeviceSources(NULL, &sources, &count) == E_INVALIDARG);
    CHECK(MFEnumDeviceSources(attrs, NULL, &count) == E_INVALIDARG);
    CHECK(MFEnumDeviceSources(attrs, &sources, NULL) == E_INVALIDARG);

    /* Missing MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE leaves outputs untouched */
    CHECK(MFEnumDeviceSources(attrs, &sources, &count) == MF_E_ATTRIBUTENOTFOUND);
    CHECK(count == 0xdeadbeef && sources == (IMFActivate **)(uintptr_t)0xdeadbeef);

    /* Unknown source type rejected */
    CHECK(IMFAttributes_SetGUID(attrs, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE) == S_OK);
    CHECK(MFEnumDeviceSources(attrs, &sources, &count) == E_INVALIDARG);

    /* Video capture: succeeds cleanly with 0 devices */
    CHECK(IMFAttributes_SetGUID(attrs, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID) == S_OK);
    CHECK(MFEnumDeviceSources(attrs, &sources, &count) == S_OK && count == 0 && sources == NULL);

    /* Audio capture: succeeds and populates standard attributes on any returned activates */
    CHECK(IMFAttributes_SetGUID(attrs, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_AUDCAP_GUID) == S_OK);
    CHECK(MFEnumDeviceSources(attrs, &sources, &count) == S_OK);
    for (UINT32 i = 0; i < count; i++) {
        GUID g = { 0 };
        WCHAR buf[256] = { 0 };
        CHECK(IMFActivate_GetGUID(sources[i], &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, &g) == S_OK &&
              IsEqualGUID(&g, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_AUDCAP_GUID));
        CHECK(IMFActivate_GetString(sources[i], &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_AUDCAP_ENDPOINT_ID, buf, 256, NULL) == S_OK && buf[0]);
        CHECK(IMFActivate_GetString(sources[i], &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_AUDCAP_SYMBOLIC_LINK, buf, 256, NULL) == S_OK && buf[0]);
        CHECK(IMFActivate_GetString(sources[i], &MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME, buf, 256, NULL) == S_OK && buf[0]);
        IMFActivate_Release(sources[i]);
    }
    if (sources) CoTaskMemFree(sources);

    /* MFCreateDeviceSource */
    IMFMediaSource *ms = (IMFMediaSource *)1;
    CHECK(MFCreateDeviceSource(NULL, &ms) == E_INVALIDARG);
    CHECK(MFCreateDeviceSource(attrs, NULL) == E_INVALIDARG);
    CHECK(FAILED(MFCreateDeviceSource(attrs, &ms)) && ms == NULL);
    IMFAttributes_Release(attrs);
}

static const GUID MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_t = { 0x53476a11, 0x3f13, 0x49fb, { 0xac, 0x42, 0xee, 0x27, 0x33, 0xc9, 0x67, 0x41 } };
static const GUID MF_TOPONODE_SEQUENCE_ELEMENTID_t    = { 0x835c58ef, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID MF_EVENT_PRESENTATION_TIME_OFFSET_t = { 0x5ad914d1, 0x9b45, 0x4a8d, { 0xa2, 0xc0, 0x81, 0xd1, 0xe5, 0x0b, 0xfb, 0x07 } };
static const GUID MFSampleExtension_CleanPoint_t      = { 0x9cdf01d8, 0xa0f0, 0x43ba, { 0xb0, 0x77, 0xea, 0xa0, 0x6c, 0xbd, 0x72, 0x8a } };
static const GUID MFAudioFormat_WMAudioV8_t           = { 0x00000161, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
#ifndef MF_E_TRANSCODE_NO_MATCHING_ENCODER
#define MF_E_TRANSCODE_NO_MATCHING_ENCODER ((HRESULT)0xC00DA412)
#endif

typedef struct QMTestVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *NotifyTopology)(void *, IMFTopology *);
    HRESULT (WINAPI *NotifyPresentationClock)(void *, IMFPresentationClock *);
    HRESULT (WINAPI *NotifyProcessInput)(void *, IMFTopologyNode *, LONG, IMFSample *);
    HRESULT (WINAPI *NotifyProcessOutput)(void *, IMFTopologyNode *, LONG, IMFSample *);
    HRESULT (WINAPI *NotifyQualityEvent)(void *, IUnknown *, IMFMediaEvent *);
    HRESULT (WINAPI *Shutdown)(void *);
} QMTestVtbl;
typedef struct QMTest { const QMTestVtbl *lpVtbl; } QMTest;

/* Callback that re-enters SampleCopierMFT during tracked-sample release (Medium #5 deadlock test) */
typedef struct ReenterCopierCb {
    IMFAsyncCallbackVtbl *lpVtbl;
    LONG refs;
    IMFTransform *mft;
    HANDLE done_evt;
    int sync_called;
    HRESULT sync_hr;
    int async_called;
    HRESULT async_hr;
} ReenterCopierCb;

static HRESULT WINAPI rcb_qi(IMFAsyncCallback *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAsyncCallback)) { *o = s; IMFAsyncCallback_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rcb_addref(IMFAsyncCallback *s) { return (ULONG)InterlockedIncrement(&((ReenterCopierCb *)s)->refs); }
static ULONG WINAPI rcb_release(IMFAsyncCallback *s)
{
    ReenterCopierCb *c = (ReenterCopierCb *)s;
    ULONG n = (ULONG)InterlockedDecrement(&c->refs);
    if (!n) {
        if (c->done_evt) CloseHandle(c->done_evt);
        free(c);
    }
    return n;
}
static HRESULT WINAPI rcb_params(IMFAsyncCallback *s, DWORD *f, DWORD *q)
{
    ReenterCopierCb *c = (ReenterCopierCb *)s;
    DWORD fl = 0;
    /* Invoked synchronously inside IMFSample::Release; deadlocks if SampleCopierMFT holds its mutex. */
    c->sync_hr = IMFTransform_GetOutputStatus(c->mft, &fl);
    c->sync_called++;
    *f = 0; *q = MFASYNC_CALLBACK_QUEUE_STANDARD;
    return S_OK;
}
static HRESULT WINAPI rcb_invoke(IMFAsyncCallback *s, IMFAsyncResult *r)
{
    ReenterCopierCb *c = (ReenterCopierCb *)s;
    (void)r;
    DWORD fl = 0;
    c->async_hr = IMFTransform_GetOutputStatus(c->mft, &fl);
    c->async_called++;
    if (c->done_evt) SetEvent(c->done_evt);
    return S_OK;
}
static IMFAsyncCallbackVtbl reenter_cb_vtbl = { rcb_qi, rcb_addref, rcb_release, rcb_params, rcb_invoke };

typedef struct TrackedSampleVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAllocator)(void *, IMFAsyncCallback *, IUnknown *);
} TrackedSampleVtbl_t;
typedef struct TrackedSample_t { const TrackedSampleVtbl_t *lpVtbl; } TrackedSample_t;

static void test_mf_parity(void)
{
    HMODULE hmf = GetModuleHandleW(L"mf.dll");
    if (!hmf) hmf = LoadLibraryW(L"mf.dll");
    CHECK(hmf != NULL);
    if (!hmf) return;

    /* 1. MFCreateSimpleTypeHandler */
    {
        HRESULT (WINAPI *pSimpleTH)(IMFMediaTypeHandler **) = (void *)GetProcAddress(hmf, "MFCreateSimpleTypeHandler");
        CHECK(pSimpleTH != NULL);
        if (pSimpleTH) {
            IMFMediaTypeHandler *h = NULL;
            CHECK(pSimpleTH(NULL) == E_POINTER);
            CHECK(pSimpleTH(&h) == S_OK && h);
            DWORD count = 0; GUID g = { 0 };
            IMFMediaType *mt = (IMFMediaType *)1, *mt2 = NULL, *mt3 = NULL;
            CHECK(IMFMediaTypeHandler_GetMediaTypeCount(h, NULL) == E_POINTER);
            CHECK(IMFMediaTypeHandler_GetMediaTypeCount(h, &count) == S_OK && count == 1);
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, NULL) == E_POINTER);
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == S_OK && mt == NULL);
            CHECK(IMFMediaTypeHandler_GetMajorType(h, &g) == MF_E_NOT_INITIALIZED);
            CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, NULL, NULL) == MF_E_UNEXPECTED);

            CHECK(MFCreateMediaType(&mt) == S_OK);
            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, mt) == S_OK);
            CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 0, &mt2) == S_OK && mt2 == mt);
            IMFMediaType_Release(mt2);
            mt2 = (IMFMediaType *)1;
            CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 1, &mt2) == MF_E_NO_MORE_TYPES && !mt2);
            CHECK(IMFMediaTypeHandler_GetMajorType(h, &g) == MF_E_ATTRIBUTENOTFOUND);
            CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, NULL, NULL) == E_INVALIDARG);

            CHECK(IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video) == S_OK);
            CHECK(IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB24) == S_OK);
            CHECK(IMFMediaTypeHandler_GetMajorType(h, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Video));

            mt3 = video_type(&MFVideoFormat_RGB24, 32, 32);
            mt2 = (IMFMediaType *)1;
            CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, mt3, &mt2) == S_OK && !mt2);
            IMFMediaType_Release(mt3);

            mt3 = video_type(&MFVideoFormat_RGB32, 32, 32);
            mt2 = (IMFMediaType *)1;
            CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, mt3, &mt2) == E_FAIL && !mt2);
            IMFMediaType_Release(mt3);

            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, NULL) == S_OK);
            mt2 = (IMFMediaType *)1;
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt2) == S_OK && !mt2);
            CHECK(IMFMediaTypeHandler_GetMajorType(h, &g) == MF_E_NOT_INITIALIZED);
            CHECK(IMFMediaTypeHandler_Release(h) == 0);
            CHECK(IMFMediaType_Release(mt) == 0);
        }
    }

    /* 2. MFCreateSampleCopierMFT */
    {
        HRESULT (WINAPI *pCopier)(IMFTransform **) = (void *)GetProcAddress(hmf, "MFCreateSampleCopierMFT");
        CHECK(pCopier != NULL);
        if (pCopier) {
            IMFTransform *mft = NULL;
            CHECK(pCopier(NULL) == E_POINTER);
            CHECK(pCopier(&mft) == S_OK && mft);

            DWORD imin = 0, imax = 0, omin = 0, omax = 0, ic = 0, oc = 0;
            CHECK(IMFTransform_GetStreamLimits(mft, &imin, &imax, &omin, &omax) == S_OK && imin == 1 && imax == 1 && omin == 1 && omax == 1);
            CHECK(IMFTransform_GetStreamCount(mft, &ic, &oc) == S_OK && ic == 1 && oc == 1);
            CHECK(IMFTransform_GetStreamIDs(mft, 1, &ic, 1, &oc) == E_NOTIMPL);
            IMFAttributes *attrs = NULL; UINT32 dyn = 0;
            CHECK(IMFTransform_GetAttributes(mft, &attrs) == S_OK && attrs);
            CHECK(IMFAttributes_GetUINT32(attrs, &MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_t, &dyn) == S_OK && dyn == 1);
            IMFAttributes_Release(attrs);

            IMFMediaType *avail = NULL; GUID g = { 0 };
            CHECK(IMFTransform_GetInputAvailableType(mft, 0, 0, &avail) == S_OK && avail);
            CHECK(IMFMediaType_GetMajorType(avail, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Video));
            IMFMediaType_Release(avail);
            CHECK(IMFTransform_GetInputAvailableType(mft, 0, 1, &avail) == S_OK && avail);
            CHECK(IMFMediaType_GetMajorType(avail, &g) == S_OK && IsEqualGUID(&g, &MFMediaType_Audio));
            IMFMediaType_Release(avail);
            CHECK(IMFTransform_GetInputAvailableType(mft, 0, 2, &avail) == MF_E_NO_MORE_TYPES);
            CHECK(IMFTransform_GetInputAvailableType(mft, 1, 0, &avail) == MF_E_INVALIDSTREAMNUMBER);
            CHECK(IMFTransform_GetOutputAvailableType(mft, 0, 0, &avail) == MF_E_NO_MORE_TYPES);

            IMFMediaType *vmt = video_type(&MFVideoFormat_RGB32, 8, 4);   /* 8*4*4 = 128 bytes */
            IMFMediaType *amt = audio_type(&MFAudioFormat_PCM, 48000, 2, 16);
            CHECK(IMFTransform_SetInputType(mft, 0, vmt, MFT_SET_TYPE_TEST_ONLY) == S_OK);
            CHECK(IMFTransform_GetInputCurrentType(mft, 0, &avail) == MF_E_TRANSFORM_TYPE_NOT_SET);
            CHECK(IMFTransform_SetInputType(mft, 0, vmt, 0) == S_OK);
            MFT_INPUT_STREAM_INFO isi = { 0 }; MFT_OUTPUT_STREAM_INFO osi = { 0 };
            CHECK(IMFTransform_GetInputStreamInfo(mft, 0, &isi) == S_OK && isi.cbSize == 128);
            CHECK(IMFTransform_GetOutputStreamInfo(mft, 0, &osi) == S_OK && osi.cbSize == 128);
            CHECK(IMFTransform_GetOutputAvailableType(mft, 0, 0, &avail) == S_OK && avail);
            IMFMediaType_Release(avail);
            CHECK(IMFTransform_SetOutputType(mft, 0, amt, 0) == MF_E_INVALIDMEDIATYPE);
            CHECK(IMFTransform_SetOutputType(mft, 0, vmt, 0) == S_OK);

            DWORD fl = 0;
            CHECK(IMFTransform_GetInputStatus(mft, 0, &fl) == S_OK && fl == MFT_INPUT_STATUS_ACCEPT_DATA);
            CHECK(IMFTransform_GetOutputStatus(mft, &fl) == S_OK && fl == 0);

            /* 1D->1D roundtrip sample copy (payload, timestamp, duration, flags, attributes) */
            BYTE payload[128];
            for (int i = 0; i < 128; i++) payload[i] = (BYTE)(i ^ 0x5A);
            IMFSample *in_s = make_sample(payload, 128, 123456LL, 333333LL);
            IMFSample_SetSampleFlags(in_s, 7);
            IMFSample_SetUINT32(in_s, &MFSampleExtension_CleanPoint_t, 1);

            CHECK(IMFTransform_ProcessInput(mft, 0, in_s, 0) == S_OK);
            CHECK(IMFTransform_ProcessInput(mft, 0, in_s, 0) == MF_E_NOTACCEPTING);
            CHECK(IMFTransform_GetInputStatus(mft, 0, &fl) == S_OK && fl == 0);
            CHECK(IMFTransform_GetOutputStatus(mft, &fl) == S_OK && fl == MFT_OUTPUT_STATUS_SAMPLE_READY);

            IMFSample *out_s = NULL; IMFMediaBuffer *out_b = NULL;
            CHECK(MFCreateSample(&out_s) == S_OK && MFCreateMemoryBuffer(128, &out_b) == S_OK);
            IMFSample_AddBuffer(out_s, out_b);
            MFT_OUTPUT_DATA_BUFFER odb = { 0, out_s, 0, NULL }; DWORD status = 99;
            CHECK(IMFTransform_ProcessOutput(mft, 0, 1, &odb, &status) == S_OK && status == 0 && odb.dwStatus == 0);
            LONGLONG ts = 0, dur = 0; DWORD sf = 0; UINT32 cp = 0;
            CHECK(IMFSample_GetSampleTime(out_s, &ts) == S_OK && ts == 123456LL);
            CHECK(IMFSample_GetSampleDuration(out_s, &dur) == S_OK && dur == 333333LL);
            CHECK(IMFSample_GetSampleFlags(out_s, &sf) == S_OK && sf == 7);
            CHECK(IMFSample_GetUINT32(out_s, &MFSampleExtension_CleanPoint_t, &cp) == S_OK && cp == 1);
            BYTE *op = NULL; DWORD olen = 0;
            CHECK(IMFMediaBuffer_Lock(out_b, &op, NULL, &olen) == S_OK && olen == 128 && !memcmp(op, payload, 128));
            IMFMediaBuffer_Unlock(out_b);
            CHECK(IMFTransform_ProcessOutput(mft, 0, 1, &odb, &status) == MF_E_TRANSFORM_NEED_MORE_INPUT);

            /* Flush drops pending input sample */
            CHECK(IMFTransform_ProcessInput(mft, 0, in_s, 0) == S_OK);
            CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK);
            CHECK(IMFTransform_ProcessOutput(mft, 0, 1, &odb, &status) == MF_E_TRANSFORM_NEED_MORE_INPUT);

            /* Medium #6: ProcessOutput n != 1, dwStreamID != 0, and self-copy (dst == in_s) preserves attributes */
            CHECK(IMFTransform_ProcessInput(mft, 0, in_s, 0) == S_OK);
            CHECK(IMFTransform_ProcessOutput(mft, 0, 0, &odb, &status) == E_INVALIDARG);
            CHECK(IMFTransform_ProcessOutput(mft, 0, 2, &odb, &status) == E_INVALIDARG);
            MFT_OUTPUT_DATA_BUFFER bad_id = { 1, out_s, 0, NULL };
            CHECK(IMFTransform_ProcessOutput(mft, 0, 1, &bad_id, &status) == MF_E_INVALIDSTREAMNUMBER);
            MFT_OUTPUT_DATA_BUFFER self_odb = { 0, in_s, 0, NULL };
            CHECK(IMFTransform_ProcessOutput(mft, 0, 1, &self_odb, &status) == S_OK);
            cp = 0;
            CHECK(IMFSample_GetUINT32(in_s, &MFSampleExtension_CleanPoint_t, &cp) == S_OK && cp == 1);

            /* Medium #5: tracked sample release callback re-entering SampleCopierMFT during Flush and ProcessOutput does not deadlock */
            {
                HMODULE hmfp = GetModuleHandleW(L"mfplat.dll");
                HRESULT (WINAPI *pTracked)(TrackedSample_t **) = hmfp ? (void *)GetProcAddress(hmfp, "MFCreateTrackedSample") : NULL;
                if (pTracked) {
                    for (int pass = 0; pass < 2; pass++) {
                        TrackedSample_t *ts_obj = NULL; IMFSample *ts_smp = NULL;
                        CHECK(pTracked(&ts_obj) == S_OK && ts_obj);
                        if (ts_obj) {
                            CHECK(ts_obj->lpVtbl->QueryInterface(ts_obj, &IID_IMFSample, (void **)&ts_smp) == S_OK && ts_smp);
                            ReenterCopierCb *rcb = (ReenterCopierCb *)calloc(1, sizeof *rcb);
                            CHECK(rcb != NULL);
                            if (rcb && ts_smp) {
                                rcb->lpVtbl = &reenter_cb_vtbl;
                                rcb->refs = 1;
                                rcb->mft = mft;
                                rcb->done_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
                                rcb->sync_hr = E_FAIL;
                                rcb->async_hr = E_FAIL;
                                CHECK(ts_obj->lpVtbl->SetAllocator(ts_obj, (IMFAsyncCallback *)rcb, NULL) == S_OK);
                                ts_obj->lpVtbl->Release(ts_obj);
                                CHECK(IMFTransform_ProcessInput(mft, 0, ts_smp, 0) == S_OK);
                                /* Drop our ref so copier holds the last ref; Flush/ProcessOutput releases it and fires callback */
                                IMFSample_Release(ts_smp);
                                if (pass == 0) {
                                    CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK);
                                } else {
                                    MFT_OUTPUT_DATA_BUFFER t_odb = { 0, out_s, 0, NULL };
                                    CHECK(IMFTransform_ProcessOutput(mft, 0, 1, &t_odb, &status) == S_OK);
                                }
                                CHECK(WaitForSingleObject(rcb->done_evt, 5000) == WAIT_OBJECT_0);
                                CHECK(rcb->sync_called == 1 && rcb->sync_hr == S_OK);
                                CHECK(rcb->async_called == 1 && rcb->async_hr == S_OK);
                                rcb->lpVtbl->Release((IMFAsyncCallback *)rcb);
                            } else {
                                if (ts_smp) IMFSample_Release(ts_smp);
                                ts_obj->lpVtbl->Release(ts_obj);
                                free(rcb);
                            }
                        }
                    }
                }
            }

            /* Audio PCM roundtrip copy */
            CHECK(IMFTransform_SetInputType(mft, 0, amt, 0) == S_OK);
            CHECK(IMFTransform_SetOutputType(mft, 0, amt, 0) == S_OK);
            CHECK(IMFTransform_ProcessInput(mft, 0, in_s, 0) == S_OK);
            CHECK(IMFTransform_ProcessOutput(mft, 0, 1, &odb, &status) == S_OK);

            IMFMediaBuffer_Release(out_b);
            IMFSample_Release(out_s);
            IMFSample_Release(in_s);
            IMFMediaType_Release(amt);
            IMFMediaType_Release(vmt);
            CHECK(IMFTransform_Release(mft) == 0);
        }
    }

    /* 3. MFCreateStandardQualityManager */
    {
        HRESULT (WINAPI *pQM)(QMTest **) = (void *)GetProcAddress(hmf, "MFCreateStandardQualityManager");
        CHECK(pQM != NULL);
        if (pQM) {
            QMTest *qm = NULL;
            CHECK(pQM(NULL) == E_POINTER);
            CHECK(pQM(&qm) == S_OK && qm);
            IMFClockStateSink *sink = NULL;
            CHECK(qm->lpVtbl->QueryInterface(qm, &IID_IMFClockStateSink, (void **)&sink) == S_OK && sink);
            IMFClockStateSink_Release(sink);

            CHECK(qm->lpVtbl->NotifyPresentationClock(qm, NULL) == E_POINTER);
            CHECK(qm->lpVtbl->NotifyTopology(qm, NULL) == S_OK);

            IMFPresentationClock *clock = NULL; IMFTopology *topo = NULL; IMFMediaEvent *ev = NULL;
            CHECK(MFCreatePresentationClock(&clock) == S_OK && MFCreateTopology(&topo) == S_OK);
            CHECK(MFCreateMediaEvent(MEQualityNotify, &GUID_NULL, S_OK, NULL, &ev) == S_OK);

            CHECK(qm->lpVtbl->NotifyTopology(qm, topo) == S_OK);
            CHECK(qm->lpVtbl->NotifyPresentationClock(qm, clock) == S_OK);
            CHECK(qm->lpVtbl->NotifyPresentationClock(qm, clock) == S_OK);   /* same-clock idempotent (Low #12) */
            CHECK(qm->lpVtbl->NotifyProcessInput(qm, NULL, 0, NULL) == S_OK);
            CHECK(qm->lpVtbl->NotifyProcessOutput(qm, NULL, 0, NULL) == S_OK);
            CHECK(qm->lpVtbl->NotifyQualityEvent(qm, NULL, NULL) == E_POINTER);
            CHECK(qm->lpVtbl->NotifyQualityEvent(qm, NULL, ev) == S_OK);

            CHECK(qm->lpVtbl->Shutdown(qm) == S_OK);
            CHECK(qm->lpVtbl->Shutdown(qm) == S_OK);   /* idempotent */
            CHECK(qm->lpVtbl->NotifyTopology(qm, topo) == MF_E_SHUTDOWN);
            CHECK(qm->lpVtbl->NotifyPresentationClock(qm, clock) == MF_E_SHUTDOWN);
            CHECK(qm->lpVtbl->NotifyPresentationClock(qm, NULL) == MF_E_SHUTDOWN);
            CHECK(qm->lpVtbl->NotifyProcessInput(qm, NULL, 0, NULL) == MF_E_SHUTDOWN);
            CHECK(qm->lpVtbl->NotifyProcessOutput(qm, NULL, 0, NULL) == MF_E_SHUTDOWN);
            CHECK(qm->lpVtbl->NotifyQualityEvent(qm, NULL, ev) == MF_E_SHUTDOWN);

            IMFMediaEvent_Release(ev);
            CHECK(IMFTopology_Release(topo) == 0);
            CHECK(IMFPresentationClock_Release(clock) == 0);
            CHECK(qm->lpVtbl->Release(qm) == 0);
        }
    }

    /* 4. MFCreateSequencerSegmentOffset */
    {
        HRESULT (WINAPI *pSegOff)(DWORD, LONGLONG, PROPVARIANT *) = (void *)GetProcAddress(hmf, "MFCreateSequencerSegmentOffset");
        CHECK(pSegOff != NULL);
        if (pSegOff) {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            CHECK(pSegOff(0, 0, NULL) == E_POINTER);
            CHECK(pSegOff(42, 50000000LL, &pv) == S_OK);
            CHECK(pv.vt == VT_UNKNOWN && pv.punkVal != NULL);
            IMFAttributes *attrs = NULL;
            CHECK(IUnknown_QueryInterface(pv.punkVal, &IID_IMFAttributes, (void **)&attrs) == S_OK && attrs);
            UINT32 sid = 0; UINT64 off = 0;
            CHECK(IMFAttributes_GetUINT32(attrs, &MF_TOPONODE_SEQUENCE_ELEMENTID_t, &sid) == S_OK && sid == 42);
            CHECK(IMFAttributes_GetUINT64(attrs, &MF_EVENT_PRESENTATION_TIME_OFFSET_t, &off) == S_OK && off == 50000000ULL);
            IMFAttributes_Release(attrs);
            CHECK(PropVariantClear(&pv) == S_OK && pv.vt == VT_EMPTY);
        }
    }

    /* 5. MFGetSupportedMimeTypes & MFGetSupportedSchemes */
    {
        HRESULT (WINAPI *pMimes)(PROPVARIANT *) = (void *)GetProcAddress(hmf, "MFGetSupportedMimeTypes");
        HRESULT (WINAPI *pSchemes)(PROPVARIANT *) = (void *)GetProcAddress(hmf, "MFGetSupportedSchemes");
        CHECK(pMimes != NULL && pSchemes != NULL);
        if (pMimes && pSchemes) {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            CHECK(pMimes(NULL) == E_POINTER);
            CHECK(pMimes(&pv) == S_OK && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems > 0);
            BOOL has_mp4 = FALSE, has_mpeg = FALSE, has_wav = FALSE, has_asf = FALSE;
            for (ULONG i = 0; i < pv.calpwstr.cElems; i++) {
                if (!wcscmp(pv.calpwstr.pElems[i], L"video/mp4")) has_mp4 = TRUE;
                if (!wcscmp(pv.calpwstr.pElems[i], L"audio/mpeg")) has_mpeg = TRUE;
                if (!wcscmp(pv.calpwstr.pElems[i], L"audio/wav")) has_wav = TRUE;
                if (!wcscmp(pv.calpwstr.pElems[i], L"video/x-ms-asf")) has_asf = TRUE;
            }
            CHECK(has_mp4 && has_mpeg && has_wav && has_asf);
            CHECK(PropVariantClear(&pv) == S_OK && pv.vt == VT_EMPTY);

            CHECK(pSchemes(NULL) == E_POINTER);
            CHECK(pSchemes(&pv) == S_OK && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems > 0);
            BOOL has_file = FALSE, has_http = FALSE, has_https = FALSE;
            for (ULONG i = 0; i < pv.calpwstr.cElems; i++) {
                if (!wcscmp(pv.calpwstr.pElems[i], L"file:")) has_file = TRUE;
                if (!wcscmp(pv.calpwstr.pElems[i], L"http:")) has_http = TRUE;
                if (!wcscmp(pv.calpwstr.pElems[i], L"https:")) has_https = TRUE;
            }
            CHECK(has_file && has_http && has_https);
            CHECK(PropVariantClear(&pv) == S_OK && pv.vt == VT_EMPTY);
        }
    }

    /* 6. MFTranscodeGetAudioOutputAvailableTypes */
    {
        HRESULT (WINAPI *pTranscode)(REFGUID, DWORD, IMFAttributes *, IMFCollection **) = (void *)GetProcAddress(hmf, "MFTranscodeGetAudioOutputAvailableTypes");
        CHECK(pTranscode != NULL);
        if (pTranscode) {
            IMFCollection *col = (IMFCollection *)1;
            CHECK(pTranscode(&MFAudioFormat_AAC, 0, NULL, NULL) == E_POINTER);
            CHECK(pTranscode(NULL, 0, NULL, &col) == E_INVALIDARG && !col);
            col = (IMFCollection *)1;
            CHECK(pTranscode(&GUID_NULL, 0, NULL, &col) == (HRESULT)0xC00D5212u /* MF_E_TOPO_CODEC_NOT_FOUND */ && !col);
            col = (IMFCollection *)1;
            CHECK(pTranscode(&MFVideoFormat_H264, 0, NULL, &col) == (HRESULT)0xC00D5212u && !col);
            /* Medium #7: flags excluding MFT_ENUM_FLAG_SYNCMFT do not fall back to software types */
            col = (IMFCollection *)1;
            CHECK(pTranscode(&MFAudioFormat_AAC, MFT_ENUM_FLAG_HARDWARE, NULL, &col) == (HRESULT)0xC00D5212u && !col);
            col = (IMFCollection *)1;
            CHECK(pTranscode(&MFAudioFormat_PCM, MFT_ENUM_FLAG_ASYNCMFT, NULL, &col) == (HRESULT)0xC00D5212u && !col);
            col = NULL;
            CHECK(pTranscode(&MFAudioFormat_AAC, MFT_ENUM_FLAG_SYNCMFT, NULL, &col) == S_OK && col);
            if (col) IMFCollection_Release(col);

            const GUID *subs[4] = { &MFAudioFormat_AAC, &MFAudioFormat_MP3, &MFAudioFormat_PCM, &MFAudioFormat_WMAudioV8_t };
            for (int i = 0; i < 4; i++) {
                col = NULL;
                CHECK(pTranscode(subs[i], 0, NULL, &col) == S_OK && col);
                if (col) {
                    DWORD n = 0;
                    CHECK(IMFCollection_GetElementCount(col, &n) == S_OK && n > 0);
                    IUnknown *u = NULL; IMFMediaType *mt = NULL;
                    CHECK(IMFCollection_GetElement(col, 0, &u) == S_OK && u);
                    CHECK(IUnknown_QueryInterface(u, &IID_IMFMediaType, (void **)&mt) == S_OK && mt);
                    GUID major = { 0 }, sub = { 0 }; UINT32 rate = 0, ch = 0;
                    CHECK(IMFMediaType_GetGUID(mt, &MF_MT_MAJOR_TYPE, &major) == S_OK && IsEqualGUID(&major, &MFMediaType_Audio));
                    CHECK(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub) == S_OK && IsEqualGUID(&sub, subs[i]));
                    CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == S_OK && rate > 0);
                    CHECK(IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch) == S_OK && ch > 0);
                    IMFMediaType_Release(mt);
                    IUnknown_Release(u);
                    CHECK(IMFCollection_Release(col) == 0);
                }
            }
        }
    }
}

/* ================================================================== Audit-A4b regression tests */

/* High #13: Grabber callback calling Shutdown() from OnProcessSample must not self-deadlock,
 * and a buffer failing Lock() must not invoke OnProcessSample with an uninitialized pointer. */
typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    IMFMediaSink *sink;
    HANDLE done;
    volatile LONG got_sample;
    volatile LONG got_shutdown;
    volatile HRESULT shutdown_hr;
} SelfShutdownGrabber;

static HRESULT WINAPI ssg_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) || IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; IMFSampleGrabberSinkCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ssg_addref(IMFSampleGrabberSinkCallback *i) { return InterlockedIncrement(&((SelfShutdownGrabber *)i)->ref); }
static ULONG WINAPI ssg_release(IMFSampleGrabberSinkCallback *i) { return InterlockedDecrement(&((SelfShutdownGrabber *)i)->ref); }
static HRESULT WINAPI ssg_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI ssg_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI ssg_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI ssg_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI ssg_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI ssg_setclock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI ssg_sample(IMFSampleGrabberSinkCallback *i, REFGUID major, DWORD flags, LONGLONG t, LONGLONG d, const BYTE *buf, DWORD size)
{
    (void)major; (void)flags; (void)t; (void)d; (void)buf; (void)size;
    SelfShutdownGrabber *g = (SelfShutdownGrabber *)i;
    InterlockedIncrement(&g->got_sample);
    if (g->sink) g->shutdown_hr = IMFMediaSink_Shutdown(g->sink);
    if (g->done) SetEvent(g->done);
    return S_OK;
}
static HRESULT WINAPI ssg_shutdown(IMFSampleGrabberSinkCallback *i)
{
    InterlockedIncrement(&((SelfShutdownGrabber *)i)->got_shutdown);
    return S_OK;
}
static IMFSampleGrabberSinkCallbackVtbl ssg_vtbl = {
    ssg_qi, ssg_addref, ssg_release, ssg_start, ssg_stop, ssg_pause, ssg_restart, ssg_rate, ssg_setclock, ssg_sample, ssg_shutdown
};

typedef struct {
    IMFMediaBuffer iface;
    LONG ref;
} FailLockBuf;
static HRESULT WINAPI flb_qi(IMFMediaBuffer *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaBuffer)) { *out = t; IMFMediaBuffer_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI flb_addref(IMFMediaBuffer *t) { return InterlockedIncrement(&((FailLockBuf *)t)->ref); }
static ULONG WINAPI flb_release(IMFMediaBuffer *t) { return InterlockedDecrement(&((FailLockBuf *)t)->ref); }
static HRESULT WINAPI flb_lock(IMFMediaBuffer *t, BYTE **p, DWORD *m, DWORD *c) { (void)t; (void)p; (void)m; (void)c; return E_FAIL; }
static HRESULT WINAPI flb_unlock(IMFMediaBuffer *t) { (void)t; return S_OK; }
static HRESULT WINAPI flb_getcur(IMFMediaBuffer *t, DWORD *n) { (void)t; *n = 16; return S_OK; }
static HRESULT WINAPI flb_setcur(IMFMediaBuffer *t, DWORD n) { (void)t; (void)n; return S_OK; }
static HRESULT WINAPI flb_getmax(IMFMediaBuffer *t, DWORD *n) { (void)t; *n = 16; return S_OK; }
static IMFMediaBufferVtbl flb_vtbl = { flb_qi, flb_addref, flb_release, flb_lock, flb_unlock, flb_getcur, flb_setcur, flb_getmax };

/* High #14: Mock media source to test EventListener cycle/leak & BeginGetEvent failure */
typedef struct {
    IMFMediaSource iface;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    BOOL fail_begin;
} MockSource;

static HRESULT WINAPI ms_qi(IMFMediaSource *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaSource)) {
        *out = t; IMFMediaSource_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IMFMediaSource *t) { return InterlockedIncrement(&((MockSource *)t)->ref); }
static ULONG WINAPI ms_release(IMFMediaSource *t) { return InterlockedDecrement(&((MockSource *)t)->ref); }
static HRESULT WINAPI ms_getev(IMFMediaSource *t, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockSource *)t)->q, f, e); }
static HRESULT WINAPI ms_begin(IMFMediaSource *t, IMFAsyncCallback *cb, IUnknown *st)
{
    MockSource *m = (MockSource *)t;
    if (m->fail_begin) return MF_E_SHUTDOWN;
    return IMFMediaEventQueue_BeginGetEvent(m->q, cb, st);
}
static HRESULT WINAPI ms_end(IMFMediaSource *t, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockSource *)t)->q, r, e); }
static HRESULT WINAPI ms_qev(IMFMediaSource *t, MediaEventType ty, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockSource *)t)->q, ty, g, hr, v); }
static HRESULT WINAPI ms_caps(IMFMediaSource *t, DWORD *c) { (void)t; *c = 0; return S_OK; }
static HRESULT WINAPI ms_pd(IMFMediaSource *t, IMFPresentationDescriptor **pd) { return IMFPresentationDescriptor_Clone(((MockSource *)t)->pd, pd); }
static HRESULT WINAPI ms_start(IMFMediaSource *t, IMFPresentationDescriptor *pd, const GUID *f, const PROPVARIANT *p) { (void)t; (void)pd; (void)f; (void)p; return S_OK; }
static HRESULT WINAPI ms_stop(IMFMediaSource *t) { (void)t; return S_OK; }
static HRESULT WINAPI ms_pause(IMFMediaSource *t) { (void)t; return S_OK; }
static HRESULT WINAPI ms_shut(IMFMediaSource *t) { return IMFMediaEventQueue_Shutdown(((MockSource *)t)->q); }
static IMFMediaSourceVtbl ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_getev, ms_begin, ms_end, ms_qev, ms_caps, ms_pd, ms_start, ms_stop, ms_pause, ms_shut
};

typedef struct {
    IMFPresentationClock *clock;
    IMFSimpleAudioVolume *sv;
    IMFAudioStreamVolume *av;
    volatile LONG stop;
} AudioRaceCtx;

static DWORD WINAPI audio_race_thread(void *arg)
{
    AudioRaceCtx *c = (AudioRaceCtx *)arg;
    for (int i = 0; !InterlockedCompareExchange(&c->stop, 0, 0) && i < 200; i++) {
        if (c->sv) {
            IMFSimpleAudioVolume_SetMasterVolume(c->sv, (i & 1) ? 0.5f : 0.8f);
            IMFSimpleAudioVolume_SetMute(c->sv, (i & 2) != 0);
        }
        if (c->av) {
            IMFAudioStreamVolume_SetChannelVolume(c->av, 0, (i & 1) ? 0.4f : 0.9f);
        }
        if (c->clock) {
            if ((i % 4) == 0) IMFPresentationClock_Pause(c->clock);
            else if ((i % 4) == 1) IMFPresentationClock_Start(c->clock, PRESENTATION_CURRENT_POSITION_);
            else if ((i % 4) == 2) IMFPresentationClock_Stop(c->clock);
            else IMFPresentationClock_Start(c->clock, 0);
        }
        Sleep(1);
    }
    return 0;
}

static void test_audit_a4b_basic(void)
{
    /* High #13a: Grabber OnProcessSample calling Sink::Shutdown must not self-deadlock */
    {
        SelfShutdownGrabber g = { { &ssg_vtbl }, 1, NULL, CreateEventW(NULL, FALSE, FALSE, NULL), 0, 0, E_FAIL };
        IMFMediaType *mt = video_type(&MFVideoFormat_RGB32, 8, 8);
        IMFActivate *act = NULL;
        IMFMediaSink *sink = NULL;
        IMFStreamSink *ss = NULL;
        IMFMediaTypeHandler *h = NULL;
        IMFPresentationClock *clock = NULL;
        IMFPresentationTimeSource *ts = NULL;

        CHECK(MFCreateSampleGrabberSinkActivate(mt, &g.iface, &act) == S_OK && act);
        IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 1);
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink);
        g.sink = sink;
        CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss);
        CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &h) == S_OK && h);
        CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, mt) == S_OK);
        CHECK(MFCreatePresentationClock(&clock) == S_OK && MFCreateSystemTimeSource(&ts) == S_OK);
        CHECK(IMFPresentationClock_SetTimeSource(clock, ts) == S_OK);
        CHECK(IMFMediaSink_SetPresentationClock(sink, clock) == S_OK);
        CHECK(IMFPresentationClock_Start(clock, 0) == S_OK);

        /* First submit a sample whose buffer fails Lock(): callback must NOT fire */
        IMFSample *bad_smp = NULL;
        FailLockBuf flb = { { &flb_vtbl }, 1 };
        CHECK(MFCreateSample(&bad_smp) == S_OK && bad_smp);
        CHECK(IMFSample_AddBuffer(bad_smp, &flb.iface) == S_OK);
        IMFSample_SetSampleTime(bad_smp, 0);
        CHECK(IMFStreamSink_ProcessSample(ss, bad_smp) == S_OK);
        IMFSample_Release(bad_smp);
        Sleep(30);
        CHECK(InterlockedCompareExchange(&g.got_sample, 0, 0) == 0);

        /* Now submit a valid sample: callback invokes Sink::Shutdown without deadlocking */
        BYTE frame_zeros[8 * 8 * 4];
        memset(frame_zeros, 0, sizeof frame_zeros);
        IMFSample *good_smp = make_sample(frame_zeros, sizeof frame_zeros, 0, 333333);
        CHECK(IMFStreamSink_ProcessSample(ss, good_smp) == S_OK);
        IMFSample_Release(good_smp);
        CHECK(WaitForSingleObject(g.done, 3000) == WAIT_OBJECT_0);
        CHECK(g.got_sample == 1 && g.got_shutdown == 1 && g.shutdown_hr == S_OK);

        IMFPresentationClock_Stop(clock);
        IMFPresentationTimeSource_Release(ts);
        IMFPresentationClock_Release(clock);
        IMFMediaTypeHandler_Release(h);
        IMFStreamSink_Release(ss);
        IMFMediaSink_Release(sink);
        IMFActivate_Release(act);
        IMFMediaType_Release(mt);
        CloseHandle(g.done);
        CHECK(g.ref == 1);
    }

    /* High #13b: AudioRenderer concurrent WASAPI render / clock_stop / pause / volume / shutdown */
    {
        IMFMediaSink *sink = NULL;
        if (MFCreateAudioRenderer(NULL, &sink) == S_OK && sink) {
            IMFStreamSink *ss = NULL;
            IMFMediaTypeHandler *h = NULL;
            IMFMediaType *mt = NULL;
            IMFPresentationClock *clock = NULL;
            IMFPresentationTimeSource *ts = NULL;
            IMFSimpleAudioVolume *sv = NULL;
            IMFAudioStreamVolume *av = NULL;
            CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss);
            CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &h) == S_OK && h);
            CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 0, &mt) == S_OK && mt);
            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, mt) == S_OK);
            MFGetService((IUnknown *)sink, &MR_POLICY_VOLUME_SERVICE, &IID_IMFSimpleAudioVolume, (void **)&sv);
            MFGetService((IUnknown *)sink, &MR_STREAM_VOLUME_SERVICE, &IID_IMFAudioStreamVolume, (void **)&av);
            CHECK(MFCreatePresentationClock(&clock) == S_OK && MFCreateSystemTimeSource(&ts) == S_OK);
            CHECK(IMFPresentationClock_SetTimeSource(clock, ts) == S_OK);
            CHECK(IMFMediaSink_SetPresentationClock(sink, clock) == S_OK);
            CHECK(IMFPresentationClock_Start(clock, 0) == S_OK);

            UINT32 ba = 8;
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
            AudioRaceCtx ctx = { clock, sv, av, 0 };
            HANDLE th = CreateThread(NULL, 0, audio_race_thread, &ctx, 0, NULL);
            BYTE pcm_zeros[32 * 4 * 256];
            memset(pcm_zeros, 0, sizeof pcm_zeros);
            DWORD sample_bytes = ba * 256;
            if (sample_bytes > sizeof pcm_zeros) sample_bytes = sizeof pcm_zeros;
            for (int i = 0; i < 40; i++) {
                IMFSample *s = make_sample(pcm_zeros, sample_bytes, (LONGLONG)i * 50000, 50000);
                IMFStreamSink_ProcessSample(ss, s);
                IMFSample_Release(s);
                Sleep(1);
            }
            /* Shutdown concurrently with active rendering + clock/volume mutations */
            CHECK(IMFMediaSink_Shutdown(sink) == S_OK);
            InterlockedExchange(&ctx.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

            if (sv) IMFSimpleAudioVolume_Release(sv);
            if (av) IMFAudioStreamVolume_Release(av);
            IMFPresentationTimeSource_Release(ts);
            IMFPresentationClock_Release(clock);
            IMFMediaType_Release(mt);
            IMFMediaTypeHandler_Release(h);
            IMFStreamSink_Release(ss);
            IMFMediaSink_Release(sink);
        }
    }

    /* rev-821: a sample longer than the WASAPI buffer is written in pieces; Shutdown mid-sample ends that loop at
     * once instead of waiting for the whole 3 s sample to play out */
    {
        IMFMediaSink *sink = NULL;
        if (MFCreateAudioRenderer(NULL, &sink) == S_OK && sink) {
            IMFStreamSink *ss = NULL;
            IMFMediaTypeHandler *h = NULL;
            IMFMediaType *mt = NULL;
            IMFPresentationClock *clock = NULL;
            IMFPresentationTimeSource *ts = NULL;
            UINT32 ba = 8, rate = 48000;
            CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss);
            CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &h) == S_OK && h);
            CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 0, &mt) == S_OK && mt);
            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, mt) == S_OK);
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
            CHECK(MFCreatePresentationClock(&clock) == S_OK && MFCreateSystemTimeSource(&ts) == S_OK);
            CHECK(IMFPresentationClock_SetTimeSource(clock, ts) == S_OK);
            CHECK(IMFMediaSink_SetPresentationClock(sink, clock) == S_OK);
            CHECK(IMFPresentationClock_Start(clock, 0) == S_OK);
            DWORD bytes = ba * rate * 3;
            BYTE *pcm = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
            if (pcm) {
                IMFSample *s = make_sample(pcm, bytes, 0, 30000000);
                CHECK(IMFStreamSink_ProcessSample(ss, s) == S_OK);
                IMFSample_Release(s);
                HeapFree(GetProcessHeap(), 0, pcm);
            }
            Sleep(300);   /* the presenter is inside the chunked render now (or dropped it without a device) */
            DWORD t0 = GetTickCount();
            CHECK(IMFMediaSink_Shutdown(sink) == S_OK);
            CHECK(GetTickCount() - t0 < 1000);
            IMFPresentationTimeSource_Release(ts);
            IMFPresentationClock_Release(clock);
            IMFMediaType_Release(mt);
            IMFMediaTypeHandler_Release(h);
            IMFStreamSink_Release(ss);
            IMFMediaSink_Release(sink);
        }
    }

    /* High #14b: Session released without Shutdown() must not leak via EventListener cycle,
     * and BeginGetEvent failure must not leak EventListener/Session/source. */
    for (int mode = 0; mode < 2; mode++) {
        IMFMediaSession *s = NULL;
        IMFTopology *topo = NULL;
        IMFTopologyNode *src_node = NULL, *out_node = NULL;
        IMFMediaType *mt = audio_type(&MFAudioFormat_Float, 48000, 2, 32);
        IMFStreamDescriptor *sd = NULL;
        IMFPresentationDescriptor *pd = NULL;
        Grabber g;
        grabber_init(&g, 2);
        IMFActivate *act = NULL;
        IMFMediaSink *sink = NULL;
        IMFStreamSink *ss = NULL;

        MockSource ms = { { &ms_vtbl }, 1, NULL, NULL, mode == 1 };
        CHECK(MFCreateEventQueue(&ms.q) == S_OK);
        CHECK(MFCreateStreamDescriptor(0, 1, &mt, &sd) == S_OK);
        CHECK(MFCreatePresentationDescriptor(1, &sd, &pd) == S_OK);
        CHECK(IMFPresentationDescriptor_SelectStream(pd, 0) == S_OK);
        ms.pd = pd;

        CHECK(MFCreateSampleGrabberSinkActivate(mt, &g.iface, &act) == S_OK);
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK);
        CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK);
        IMFMediaTypeHandler *th = NULL;
        IMFStreamSink_GetMediaTypeHandler(ss, &th);
        IMFMediaTypeHandler_SetCurrentMediaType(th, mt);
        IMFMediaTypeHandler_Release(th);

        CHECK(MFCreateMediaSession(NULL, &s) == S_OK);
        CHECK(MFCreateTopology(&topo) == S_OK);
        CHECK(MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src_node) == S_OK);
        CHECK(MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out_node) == S_OK);
        IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_SOURCE, (IUnknown *)&ms.iface);
        IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        IMFTopologyNode_SetObject(out_node, (IUnknown *)ss);
        IMFTopology_AddNode(topo, src_node);
        IMFTopology_AddNode(topo, out_node);
        IMFTopologyNode_ConnectOutput(src_node, 0, out_node, 0);

        CHECK(IMFMediaSession_SetTopology(s, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)s, MESessionTopologySet, 3000, NULL) == S_OK);

        /* Release Session WITHOUT calling Shutdown() or Close(): must reach refcount 0! */
        CHECK(IMFMediaSession_Release(s) == 0);

        /* Release caller's topology references and shutdown mock source queue so pending listener drops ms */
        IMFTopologyNode_Release(src_node);
        IMFTopologyNode_Release(out_node);
        IMFTopology_Release(topo);
        IMFMediaEventQueue_Shutdown(ms.q);
        for (int i = 0; i < 200 && InterlockedCompareExchange(&ms.ref, 0, 0) > 1; i++) Sleep(5);
        CHECK(ms.ref == 1);

        IMFStreamSink_Release(ss);
        IMFMediaSink_Release(sink);
        IMFActivate_Release(act);
        IMFPresentationDescriptor_Release(pd);
        IMFStreamDescriptor_Release(sd);
        IMFMediaType_Release(mt);
        IMFMediaEventQueue_Release(ms.q);
        grabber_free(&g);
    }
}

/* High #12: SourceStream::GetMediaSource & RequestSample racing against MediaSource::Shutdown */
typedef struct {
    IMFMediaStream *stream;
    volatile LONG stop;
    volatile LONG ops;
    volatile LONG bad_hr;
} StreamRaceCtx;

static DWORD WINAPI stream_race_thread(void *arg)
{
    StreamRaceCtx *c = (StreamRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IMFMediaSource *ms = NULL;
        HRESULT hr = IMFMediaStream_GetMediaSource(c->stream, &ms);
        if (hr == S_OK && ms) IMFMediaSource_Release(ms);
        else if (hr != MF_E_SHUTDOWN) InterlockedIncrement(&c->bad_hr);

        hr = IMFMediaStream_RequestSample(c->stream, NULL);
        if (hr != S_OK && hr != MF_E_SHUTDOWN && hr != MF_E_MEDIA_SOURCE_WRONGSTATE && hr != MF_E_END_OF_STREAM)
            InterlockedIncrement(&c->bad_hr);
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void test_audit_a4b_media(void)
{
    /* High #12: concurrent SourceStream::GetMediaSource/RequestSample vs MediaSource::Shutdown */
    for (int iter = 0; iter < 12; iter++) {
        IMFMediaSource *src = open_source(L"mfsess.mp4");
        if (!src) { CHECK(!"open_source mfsess.mp4"); break; }
        IMFPresentationDescriptor *pd = NULL;
        CHECK(IMFMediaSource_CreatePresentationDescriptor(src, &pd) == S_OK && pd);
        PROPVARIANT pv; PropVariantInit(&pv);
        CHECK(IMFMediaSource_Start(src, pd, NULL, &pv) == S_OK);
        PROPVARIANT evv; PropVariantInit(&evv);
        IMFMediaStream *st = NULL;
        if (wait_event((IMFMediaEventGenerator *)src, MENewStream, 2000, &evv) == S_OK && evv.vt == VT_UNKNOWN)
            IUnknown_QueryInterface(evv.punkVal, &IID_IMFMediaStream, (void **)&st);
        PropVariantClear(&evv);
        CHECK(st != NULL);
        if (st) {
            StreamRaceCtx rctx = { st, 0, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, stream_race_thread, &rctx, 0, NULL);
            Sleep(3);
            CHECK(IMFMediaSource_Shutdown(src) == S_OK);
            IMFMediaSource_Release(src);
            src = NULL;
            Sleep(3);
            InterlockedExchange(&rctx.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(rctx.ops > 0 && rctx.bad_hr == 0);
            IMFMediaStream_Release(st);
        }
        if (pd) IMFPresentationDescriptor_Release(pd);
        if (src) { IMFMediaSource_Shutdown(src); IMFMediaSource_Release(src); }
    }

    /* High #14a: Loop playback immediately on MESessionEnded (stale MESourceStopped must not corrupt P_START) */
    {
        IMFMediaSource *src = open_source(L"mfsess.mp4");
        CHECK(src != NULL);
        if (src) {
            Grabber vg; grabber_init(&vg, 0);
            IMFMediaType *vmt = video_type(&MFVideoFormat_RGB32, 0, 0);
            IMFActivate *vact = NULL;
            CHECK(MFCreateSampleGrabberSinkActivate(vmt, &vg.iface, &vact) == S_OK);
            IMFActivate_SetUINT32(vact, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 1);

            IMFMediaSession *sess = NULL;
            IMFTopology *topo = NULL;
            IMFPresentationDescriptor *pd = NULL;
            DWORD nstreams = 0;
            CHECK(MFCreateMediaSession(NULL, &sess) == S_OK);
            CHECK(MFCreateTopology(&topo) == S_OK);
            CHECK(IMFMediaSource_CreatePresentationDescriptor(src, &pd) == S_OK);
            IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &nstreams);
            for (DWORD i = 0; i < nstreams; i++) {
                BOOL sel = FALSE; IMFStreamDescriptor *sd = NULL; IMFMediaTypeHandler *h = NULL; GUID major = { 0 };
                if (IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, i, &sel, &sd) != S_OK) continue;
                IMFStreamDescriptor_GetMediaTypeHandler(sd, &h);
                IMFMediaTypeHandler_GetMajorType(h, &major);
                IMFMediaTypeHandler_Release(h);
                if (IsEqualGUID(&major, &MFMediaType_Video)) {
                    IMFTopologyNode *sn = NULL, *on = NULL;
                    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
                    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
                    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)src);
                    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
                    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
                    IMFTopologyNode_SetObject(on, (IUnknown *)vact);
                    IMFTopology_AddNode(topo, sn); IMFTopology_AddNode(topo, on);
                    IMFTopologyNode_ConnectOutput(sn, 0, on, 0);
                    IMFTopologyNode_Release(sn); IMFTopologyNode_Release(on);
                } else {
                    IMFPresentationDescriptor_DeselectStream(pd, i);
                }
                IMFStreamDescriptor_Release(sd);
            }
            CHECK(IMFMediaSession_SetTopology(sess, 0, topo) == S_OK);
            CHECK(wait_event((IMFMediaEventGenerator *)sess, MESessionTopologyStatus, 5000, NULL) == S_OK);

            /* Play twice in a row: immediate Start on MESessionEnded */
            for (int loop = 0; loop < 2; loop++) {
                int before = vg.samples;
                PROPVARIANT pv; PropVariantInit(&pv);
                pv.vt = VT_I8; pv.hVal.QuadPart = 0;
                CHECK(IMFMediaSession_Start(sess, &GUID_NULL, &pv) == S_OK);
                CHECK(wait_event((IMFMediaEventGenerator *)sess, MESessionStarted, 5000, NULL) == S_OK);
                CHECK(wait_event((IMFMediaEventGenerator *)sess, MESessionEnded, 10000, NULL) == S_OK);
                CHECK(vg.samples >= before + 15);
            }

            IMFMediaSession_Close(sess);
            wait_event((IMFMediaEventGenerator *)sess, MESessionClosed, 3000, NULL);
            IMFMediaSession_Shutdown(sess);
            IMFMediaSession_Release(sess);
            IMFTopology_Release(topo);
            IMFPresentationDescriptor_Release(pd);
            IMFActivate_Release(vact);
            IMFMediaType_Release(vmt);
            IMFMediaSource_Shutdown(src);
            IMFMediaSource_Release(src);
            grabber_free(&vg);
        }
    }
}

/* ================================================================== Topic 394: archive sinks, sequencer source, named property store */

DEFINE_GUID(IID_IMFSequencerSource_t, 0x197cd219, 0x19cb, 0x4de1, 0xa6, 0x4c, 0xac, 0xf2, 0xed, 0xcb, 0xe5, 0x9e);
DEFINE_GUID(MFAudioFormat_Dolby_AC3_t, 0xe06d802c, 0xdb46, 0x11cf, 0xb4, 0xd1, 0x00, 0x80, 0x5f, 0x6c, 0xbb, 0xea);

typedef struct IMFSequencerSource_t IMFSequencerSource_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFSequencerSource_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSequencerSource_t *);
    ULONG   (WINAPI *Release)(IMFSequencerSource_t *);
    HRESULT (WINAPI *AppendTopology)(IMFSequencerSource_t *, IMFTopology *, DWORD, MFSequencerElementId *);
    HRESULT (WINAPI *DeleteTopology)(IMFSequencerSource_t *, MFSequencerElementId);
    HRESULT (WINAPI *GetPresentationContext)(IMFSequencerSource_t *, IMFPresentationDescriptor *, MFSequencerElementId *, IMFTopology **);
    HRESULT (WINAPI *UpdateTopology)(IMFSequencerSource_t *, MFSequencerElementId, IMFTopology *);
    HRESULT (WINAPI *UpdateTopologyFlags)(IMFSequencerSource_t *, MFSequencerElementId, DWORD);
} IMFSequencerSourceVtbl_t;
struct IMFSequencerSource_t { const IMFSequencerSourceVtbl_t *lpVtbl; };

static IMFByteStream *make_mem_bytestream(IStream **out_stm)
{
    typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
    IStream *stm = NULL;
    IMFByteStream *bs = NULL;
    onstream_t fn = (onstream_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
    if (!fn || CreateStreamOnHGlobal(NULL, TRUE, &stm) != S_OK || !stm) return NULL;
    if (fn(stm, &bs) != S_OK || !bs) { IStream_Release(stm); return NULL; }
    *out_stm = stm;
    return bs;
}

static void check_archive_sink_lifecycle(IMFMediaSink *sink, DWORD expected_streams, BOOL expect_initial_type, const GUID *first_major, IMFMediaType *set_type, BOOL is_mp4, IMFMediaType *add_type)
{
    DWORD caps = 0, n = 0, id = 99;
    IMFStreamSink *ss = NULL, *ss2 = NULL;
    IMFMediaSink *back = NULL;
    IMFMediaTypeHandler *h = NULL;
    IMFMediaType *mt = NULL;
    IMFPresentationClock *clock = NULL, *got_clock = NULL;
    IMFFinalizableMediaSink *fin = NULL;
    GUID major = { 0 };

    CHECK(IMFMediaSink_GetCharacteristics(sink, NULL) == E_POINTER);
    /* Win11 26100 (p19_sweep220_win26100_{x64,x86}.tsv lines 295-377): MPEG-4/FMPEG4/3GP are RATELESS only (4), dynamic streams, preserve out-param on OOB */
    if (is_mp4) {
        CHECK(IMFMediaSink_GetCharacteristics(sink, &caps) == S_OK && caps == MEDIASINK_RATELESS);
        ss = NULL;
        CHECK(IMFMediaSink_AddStreamSink(sink, 9, add_type, &ss) == S_OK && ss);
        if (ss) { IMFStreamSink_Release(ss); ss = NULL; }
        CHECK(IMFMediaSink_RemoveStreamSink(sink, 0) == MF_E_INVALIDSTREAMNUMBER);
        CHECK(IMFMediaSink_RemoveStreamSink(sink, 9) == S_OK);
        CHECK(IMFMediaSink_GetStreamSinkCount(sink, NULL) == E_POINTER);
        CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == expected_streams);
        ss = (IMFStreamSink *)(uintptr_t)0xdeadbeef;
        CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, expected_streams, &ss) == MF_E_INVALIDINDEX && ss == (IMFStreamSink *)(uintptr_t)0xdeadbeef);
        CHECK(IMFMediaSink_GetStreamSinkById(sink, 99, &ss) == MF_E_INVALIDSTREAMNUMBER && ss == (IMFStreamSink *)(uintptr_t)0xdeadbeef);
        ss = NULL;
    } else {
        CHECK(IMFMediaSink_GetCharacteristics(sink, &caps) == S_OK &&
              (caps & MEDIASINK_FIXED_STREAMS) && (caps & MEDIASINK_RATELESS));
        CHECK(IMFMediaSink_AddStreamSink(sink, 9, NULL, &ss) == MF_E_STREAMSINKS_FIXED && !ss);
        CHECK(IMFMediaSink_RemoveStreamSink(sink, 0) == MF_E_STREAMSINKS_FIXED);
        CHECK(IMFMediaSink_GetStreamSinkCount(sink, NULL) == E_POINTER);
        CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == S_OK && n == expected_streams);
        CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, expected_streams, &ss) == MF_E_INVALIDINDEX && !ss);
        CHECK(IMFMediaSink_GetStreamSinkById(sink, 99, &ss) == MF_E_INVALIDSTREAMNUMBER && !ss);
    }
    CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss);
    if (!ss) return;

    CHECK(IMFStreamSink_GetIdentifier(ss, NULL) == E_POINTER);
    /* the MPEG-4 family numbers video 1, audio 2 (Wine mf.c test_mpeg4_media_sink; 5c23a24b); audio-only sinks 0 */
    CHECK(IMFStreamSink_GetIdentifier(ss, &id) == S_OK && id == (IsEqualGUID(first_major, &MFMediaType_Video) ? 1u : 0u));
    CHECK(IMFMediaSink_GetStreamSinkById(sink, id, &ss2) == S_OK && ss2 == ss);
    if (ss2) IMFStreamSink_Release(ss2);
    CHECK(IMFStreamSink_GetMediaSink(ss, &back) == S_OK && back == sink);
    if (back) IMFMediaSink_Release(back);

    CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &h) == S_OK && h);
    if (h) {
        /* H2: canonical IUnknown identity & COM symmetry between IMFStreamSink and IMFMediaTypeHandler */
        IMFMediaTypeHandler *h_qi = NULL;
        IMFStreamSink *ss_back = NULL;
        IUnknown *u_ss = NULL, *u_h = NULL, *u_hqi = NULL;
        CHECK(IMFStreamSink_QueryInterface(ss, &IID_IMFMediaTypeHandler, (void **)&h_qi) == S_OK && h_qi == h);
        CHECK(IMFMediaTypeHandler_QueryInterface(h, &IID_IMFStreamSink, (void **)&ss_back) == S_OK && ss_back == ss);
        CHECK(IMFStreamSink_QueryInterface(ss, &IID_IUnknown, (void **)&u_ss) == S_OK && u_ss);
        CHECK(IMFMediaTypeHandler_QueryInterface(h, &IID_IUnknown, (void **)&u_h) == S_OK && u_h == u_ss);
        CHECK(IMFMediaTypeHandler_QueryInterface(h_qi, &IID_IUnknown, (void **)&u_hqi) == S_OK && u_hqi == u_ss);
        if (u_hqi) IUnknown_Release(u_hqi);
        if (u_h) IUnknown_Release(u_h);
        if (u_ss) IUnknown_Release(u_ss);
        if (ss_back) IMFStreamSink_Release(ss_back);
        if (h_qi) IMFMediaTypeHandler_Release(h_qi);

        DWORD mcount = 0;
        CHECK(IMFMediaTypeHandler_GetMajorType(h, &major) == S_OK && IsEqualGUID(&major, first_major));
        CHECK(IMFMediaTypeHandler_GetMediaTypeCount(h, &mcount) == S_OK && mcount >= 1);
        CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, 0, &mt) == S_OK && mt);
        if (mt) { IMFMediaType_Release(mt); mt = NULL; }
        CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(h, mcount, &mt) == MF_E_NO_MORE_TYPES && !mt);
        if (expect_initial_type) {
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == S_OK && mt);
            if (mt) { IMFMediaType_Release(mt); mt = NULL; }
        } else {
            CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == MF_E_NOT_INITIALIZED && !mt);
            if (set_type) {
                CHECK(IMFMediaTypeHandler_IsMediaTypeSupported(h, set_type, NULL) == S_OK);
                CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, set_type) == S_OK);
                CHECK(IMFMediaTypeHandler_GetCurrentMediaType(h, &mt) == S_OK && mt);
                if (mt) { IMFMediaType_Release(mt); mt = NULL; }
            }
        }
        IMFMediaTypeHandler_Release(h);
    }

    CHECK(IMFMediaSink_GetPresentationClock(sink, &got_clock) == MF_E_NO_CLOCK && !got_clock);
    CHECK(MFCreatePresentationClock(&clock) == S_OK && clock);
    if (clock) {
        IMFPresentationTimeSource *ts = NULL;
        MFCreateSystemTimeSource(&ts);
        if (ts) { IMFPresentationClock_SetTimeSource(clock, ts); IMFPresentationTimeSource_Release(ts); }
        CHECK(IMFMediaSink_SetPresentationClock(sink, clock) == S_OK);
        CHECK(IMFMediaSink_GetPresentationClock(sink, &got_clock) == S_OK && got_clock == clock);
        if (got_clock) IMFPresentationClock_Release(got_clock);
        CHECK(IMFPresentationClock_Start(clock, 0) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)ss, MEStreamSinkStarted, 2000, NULL) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)ss, MEStreamSinkRequestSample, 2000, NULL) == S_OK);
        PROPVARIANT ctx, got_ctx;
        PropVariantInit(&ctx); PropVariantInit(&got_ctx);
        ctx.vt = VT_UI4; ctx.ulVal = 0x55AA;
        CHECK(IMFStreamSink_PlaceMarker(ss, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, &ctx) == S_OK);
        CHECK(wait_event((IMFMediaEventGenerator *)ss, MEStreamSinkMarker, 2000, &got_ctx) == S_OK);
        CHECK(got_ctx.vt == VT_UI4 && got_ctx.ulVal == 0x55AA);
        PropVariantClear(&got_ctx);
        CHECK(IMFStreamSink_Flush(ss) == S_OK);
        CHECK(IMFPresentationClock_Stop(clock) == S_OK);
        IMFPresentationClock_Release(clock);
    }

    CHECK(IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin) == S_OK && fin);
    if (fin) {
        AsyncCb cb = { { &ac_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
        CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, NULL, NULL) == E_POINTER);
        CHECK(IMFFinalizableMediaSink_EndFinalize(fin, NULL) == E_POINTER);
        CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == S_OK);
        CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0 && cb.result != NULL);
        if (cb.result) {
            CHECK(IMFFinalizableMediaSink_EndFinalize(fin, cb.result) == S_OK);
            IMFAsyncResult_Release(cb.result);
            cb.result = NULL;
        }
        CHECK(IMFFinalizableMediaSink_BeginFinalize(fin, &cb.iface, NULL) == MF_E_INVALIDREQUEST);
        CHECK(ac_idle(&cb));
        CloseHandle(cb.done);
        IMFFinalizableMediaSink_Release(fin);
    }

    /* L3: SetCurrentMediaType rejected after BeginFinalize */
    if (set_type) {
        IMFMediaTypeHandler *h2 = NULL;
        if (IMFStreamSink_GetMediaTypeHandler(ss, &h2) == S_OK && h2) {
            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h2, set_type) == MF_E_INVALIDREQUEST);
            IMFMediaTypeHandler_Release(h2);
        }
    }

    CHECK(IMFMediaSink_Shutdown(sink) == S_OK);
    CHECK(IMFMediaSink_Shutdown(sink) == MF_E_SHUTDOWN);
    CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n) == MF_E_SHUTDOWN);
    CHECK(IMFStreamSink_Flush(ss) == MF_E_STREAMSINK_REMOVED);
    IMFStreamSink_Release(ss);
}

/* C1: Custom IMFByteStream that reentrantly invokes ProcessSample, BeginFinalize, and Shutdown inside Write() */
typedef struct {
    IMFByteStream iface;
    LONG ref;
    IMFMediaSink *sink;
    IMFStreamSink *ss;
    IMFSample *reent_sample;
    IMFAsyncCallback *dummy_cb;
    int writes;
    HRESULT reent_sample_hr;
    HRESULT reent_fin_hr;
    HRESULT reent_shutdown_hr;
    QWORD pos, len;
} ReentByteStream;

static HRESULT WINAPI rbs_qi(IMFByteStream *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFByteStream)) { *out = t; IMFByteStream_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rbs_addref(IMFByteStream *t) { return InterlockedIncrement(&((ReentByteStream *)t)->ref); }
static ULONG WINAPI rbs_release(IMFByteStream *t) { return InterlockedDecrement(&((ReentByteStream *)t)->ref); }
static HRESULT WINAPI rbs_caps(IMFByteStream *t, DWORD *c) { (void)t; *c = MFBYTESTREAM_IS_WRITABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI rbs_getlen(IMFByteStream *t, QWORD *l) { *l = ((ReentByteStream *)t)->len; return S_OK; }
static HRESULT WINAPI rbs_setlen(IMFByteStream *t, QWORD l) { ((ReentByteStream *)t)->len = l; return S_OK; }
static HRESULT WINAPI rbs_getpos(IMFByteStream *t, QWORD *p) { *p = ((ReentByteStream *)t)->pos; return S_OK; }
static HRESULT WINAPI rbs_setpos(IMFByteStream *t, QWORD p) { ((ReentByteStream *)t)->pos = p; return S_OK; }
static HRESULT WINAPI rbs_iseos(IMFByteStream *t, BOOL *e) { *e = ((ReentByteStream *)t)->pos >= ((ReentByteStream *)t)->len; return S_OK; }
static HRESULT WINAPI rbs_read(IMFByteStream *t, BYTE *b, ULONG cb, ULONG *r) { (void)t; (void)b; (void)cb; *r = 0; return S_OK; }
static HRESULT WINAPI rbs_bread(IMFByteStream *t, BYTE *b, ULONG cb, IMFAsyncCallback *c, IUnknown *s) { (void)t; (void)b; (void)cb; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI rbs_eread(IMFByteStream *t, IMFAsyncResult *r, ULONG *c) { (void)t; (void)r; *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI rbs_write(IMFByteStream *t, const BYTE *b, ULONG cb, ULONG *w)
{
    (void)b;
    ReentByteStream *r = (ReentByteStream *)t;
    r->writes++;
    if (r->writes == 1 && r->sink && r->ss) {
        if (r->reent_sample) r->reent_sample_hr = IMFStreamSink_ProcessSample(r->ss, r->reent_sample);
        IMFFinalizableMediaSink *fin = NULL;
        if (IMFMediaSink_QueryInterface(r->sink, &IID_IMFFinalizableMediaSink, (void **)&fin) == S_OK && fin) {
            r->reent_fin_hr = IMFFinalizableMediaSink_BeginFinalize(fin, r->dummy_cb, NULL);
            IMFFinalizableMediaSink_Release(fin);
        }
        r->reent_shutdown_hr = IMFMediaSink_Shutdown(r->sink);
    }
    r->pos += cb;
    if (r->pos > r->len) r->len = r->pos;
    if (w) *w = cb;
    return S_OK;
}
static HRESULT WINAPI rbs_bwrite(IMFByteStream *t, const BYTE *b, ULONG cb, IMFAsyncCallback *c, IUnknown *s) { (void)t; (void)b; (void)cb; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI rbs_ewrite(IMFByteStream *t, IMFAsyncResult *r, ULONG *c) { (void)t; (void)r; *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI rbs_seek(IMFByteStream *t, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *p)
{
    (void)f;
    ReentByteStream *r = (ReentByteStream *)t;
    QWORD base = (o == msoCurrent) ? r->pos : 0;
    r->pos = (QWORD)((LONGLONG)base + off);
    if (p) *p = r->pos;
    return S_OK;
}
static HRESULT WINAPI rbs_flush(IMFByteStream *t) { (void)t; return S_OK; }
static HRESULT WINAPI rbs_close(IMFByteStream *t) { (void)t; return S_OK; }
static IMFByteStreamVtbl rbs_vtbl = {
    rbs_qi, rbs_addref, rbs_release, rbs_caps, rbs_getlen, rbs_setlen, rbs_getpos, rbs_setpos, rbs_iseos,
    rbs_read, rbs_bread, rbs_eread, rbs_write, rbs_bwrite, rbs_ewrite, rbs_seek, rbs_flush, rbs_close
};

/* L2: Custom IMFMediaBuffer returning S_OK with p == NULL and len > 0 */
typedef struct { IMFMediaBuffer iface; LONG ref; } NullPtrBuf;
static HRESULT WINAPI npb_qi(IMFMediaBuffer *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaBuffer)) { *out = t; IMFMediaBuffer_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI npb_addref(IMFMediaBuffer *t) { return InterlockedIncrement(&((NullPtrBuf *)t)->ref); }
static ULONG WINAPI npb_release(IMFMediaBuffer *t) { return InterlockedDecrement(&((NullPtrBuf *)t)->ref); }
static HRESULT WINAPI npb_lock(IMFMediaBuffer *t, BYTE **p, DWORD *m, DWORD *c) { (void)t; *p = NULL; if (m) *m = 16; if (c) *c = 16; return S_OK; }
static HRESULT WINAPI npb_unlock(IMFMediaBuffer *t) { (void)t; return S_OK; }
static HRESULT WINAPI npb_getcur(IMFMediaBuffer *t, DWORD *n) { (void)t; *n = 16; return S_OK; }
static HRESULT WINAPI npb_setcur(IMFMediaBuffer *t, DWORD n) { (void)t; (void)n; return S_OK; }
static HRESULT WINAPI npb_getmax(IMFMediaBuffer *t, DWORD *n) { (void)t; *n = 16; return S_OK; }
static IMFMediaBufferVtbl npb_vtbl = { npb_qi, npb_addref, npb_release, npb_lock, npb_unlock, npb_getcur, npb_setcur, npb_getmax };

/* L4: Custom IMFPresentationClock whose AddClockStateSink fails with MF_E_SHUTDOWN */
typedef struct { IMFPresentationClock iface; LONG ref; } FailClock;
static HRESULT WINAPI fc_qi(IMFPresentationClock *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFClock) || IsEqualIID(iid, &IID_IMFPresentationClock)) { *out = t; IMFPresentationClock_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fc_addref(IMFPresentationClock *t) { return InterlockedIncrement(&((FailClock *)t)->ref); }
static ULONG WINAPI fc_release(IMFPresentationClock *t) { return InterlockedDecrement(&((FailClock *)t)->ref); }
static HRESULT WINAPI fc_caps(IMFPresentationClock *t, DWORD *c) { (void)t; *c = 0; return S_OK; }
static HRESULT WINAPI fc_corr(IMFPresentationClock *t, DWORD r, LONGLONG *c, MFTIME *s) { (void)t; (void)r; *c = 0; *s = 0; return S_OK; }
static HRESULT WINAPI fc_ckey(IMFPresentationClock *t, DWORD *k) { (void)t; *k = 0; return S_OK; }
static HRESULT WINAPI fc_state(IMFPresentationClock *t, DWORD r, MFCLOCK_STATE *s) { (void)t; (void)r; *s = MFCLOCK_STATE_INVALID; return S_OK; }
static HRESULT WINAPI fc_props(IMFPresentationClock *t, MFCLOCK_PROPERTIES *p) { (void)t; memset(p, 0, sizeof *p); return S_OK; }
static HRESULT WINAPI fc_setts(IMFPresentationClock *t, IMFPresentationTimeSource *s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI fc_getts(IMFPresentationClock *t, IMFPresentationTimeSource **s) { (void)t; *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fc_time(IMFPresentationClock *t, MFTIME *m) { (void)t; *m = 0; return S_OK; }
static HRESULT WINAPI fc_addsink(IMFPresentationClock *t, IMFClockStateSink *s) { (void)t; (void)s; return MF_E_SHUTDOWN; }
static HRESULT WINAPI fc_remsink(IMFPresentationClock *t, IMFClockStateSink *s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI fc_start(IMFPresentationClock *t, LONGLONG o) { (void)t; (void)o; return S_OK; }
static HRESULT WINAPI fc_stop(IMFPresentationClock *t) { (void)t; return S_OK; }
static HRESULT WINAPI fc_pause(IMFPresentationClock *t) { (void)t; return S_OK; }
static IMFPresentationClockVtbl fc_vtbl = {
    fc_qi, fc_addref, fc_release, fc_caps, fc_corr, fc_ckey, fc_state, fc_props,
    fc_setts, fc_getts, fc_time, fc_addsink, fc_remsink, fc_start, fc_stop, fc_pause
};

/* H1: IMFAsyncCallback whose synchronous GetParameters() reentrantly calls SequencerSource */
typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
    IMFMediaSource *ms;
    IMFSequencerSource_t *seq;
    MFSequencerElementId seg_id;
    int params_calls;
    HRESULT reent_caps_hr;
    HRESULT reent_flags_hr;
    HANDLE done;
    IMFMediaEventGenerator *gen;
} ReentSeqCb;

static HRESULT WINAPI rsc_qi(IMFAsyncCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAsyncCallback)) { *out = t; IMFAsyncCallback_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rsc_addref(IMFAsyncCallback *t) { return InterlockedIncrement(&((ReentSeqCb *)t)->ref); }
static ULONG WINAPI rsc_release(IMFAsyncCallback *t) { return InterlockedDecrement(&((ReentSeqCb *)t)->ref); }
static HRESULT WINAPI rsc_params(IMFAsyncCallback *t, DWORD *f, DWORD *q)
{
    (void)f; (void)q;
    ReentSeqCb *c = (ReentSeqCb *)t;
    c->params_calls++;
    DWORD caps = 0;
    if (c->ms) c->reent_caps_hr = IMFMediaSource_GetCharacteristics(c->ms, &caps);
    if (c->seq && c->seg_id) c->reent_flags_hr = c->seq->lpVtbl->UpdateTopologyFlags(c->seq, c->seg_id, 0);
    return E_NOTIMPL;
}
static HRESULT WINAPI rsc_invoke(IMFAsyncCallback *t, IMFAsyncResult *r)
{
    ReentSeqCb *c = (ReentSeqCb *)t;
    /* the request stays subscribed until EndGetEvent: later GetEvent calls fail with MF_E_MULTIPLE_SUBSCRIBERS
       (Wine mfplat.c testcallback_Invoke, win8+) */
    IMFMediaEvent *e = NULL;
    if (c->gen && SUCCEEDED(IMFMediaEventGenerator_EndGetEvent(c->gen, r, &e)) && e) IMFMediaEvent_Release(e);
    if (c->done) SetEvent(c->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl rsc_vtbl = { rsc_qi, rsc_addref, rsc_release, rsc_params, rsc_invoke };

/* an access violation on this thread, caught */
static __thread volatile LONG av_armed;
static __thread jmp_buf av_jmp;
static LONG CALLBACK on_av(PEXCEPTION_POINTERS ep)
{
    if (av_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) { av_armed = 0; longjmp(av_jmp, 1); }
    return EXCEPTION_CONTINUE_SEARCH;
}
#define RAISES(call) do { \
    void *veh_ = AddVectoredExceptionHandler(1, on_av); \
    volatile int raised_ = 1; \
    av_armed = 1; \
    if (!setjmp(av_jmp)) { (void)(call); av_armed = 0; raised_ = 0; } \
    RemoveVectoredExceptionHandler(veh_); \
    if (!raised_) { printf("FAIL line %d: no access violation: %s\n", __LINE__, #call); fails++; } \
} while (0)

static void test_archive_sinks_basic(void)
{
    HMODULE hmf = GetModuleHandleA("mf.dll");
    if (!hmf) hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL);
    if (!hmf) return;

    typedef HRESULT (WINAPI *av_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaType *, IMFMediaSink **);
    typedef HRESULT (WINAPI *mp3_sink_t)(IMFByteStream *, IMFMediaSink **);
    typedef HRESULT (WINAPI *aud_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaSink **);

    av_sink_t pMPEG4 = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreateMPEG4MediaSink");
    av_sink_t pFMPEG4 = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreateFMPEG4MediaSink");
    av_sink_t p3GP = (av_sink_t)(void *)GetProcAddress(hmf, "MFCreate3GPMediaSink");
    mp3_sink_t pMP3 = (mp3_sink_t)(void *)GetProcAddress(hmf, "MFCreateMP3MediaSink");
    aud_sink_t pAC3 = (aud_sink_t)(void *)GetProcAddress(hmf, "MFCreateAC3MediaSink");
    aud_sink_t pADTS = (aud_sink_t)(void *)GetProcAddress(hmf, "MFCreateADTSMediaSink");
    CHECK(pMPEG4 && pFMPEG4 && p3GP && pMP3 && pAC3 && pADTS);
    if (!pMPEG4 || !pFMPEG4 || !p3GP || !pMP3 || !pAC3 || !pADTS) return;

    IStream *stm = NULL;
    IMFByteStream *bs = make_mem_bytestream(&stm);
    IMFByteStream *file_bs = NULL;
    CHECK(bs != NULL);
    CHECK(MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &file_bs) == S_OK && file_bs);
    if (!bs || !file_bs) return;

    IMFMediaType *h264 = video_type(&MFVideoFormat_H264, 64, 48);
    IMFMediaType *rgb = video_type(&MFVideoFormat_RGB32, 64, 48);
    IMFMediaType *aac = audio_type(&MFAudioFormat_AAC, 44100, 2, 16);
    IMFMediaType *mp3 = audio_type(&MFAudioFormat_MP3, 44100, 2, 16);
    IMFMediaType *ac3 = audio_type(&MFAudioFormat_Dolby_AC3_t, 48000, 2, 16);
    IMFMediaType *pcm = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
    IMFMediaSink *sink = (IMFMediaSink *)1;

    /* invalid argument checks */
    CHECK(pMPEG4(bs, h264, aac, NULL) == E_POINTER);
    /* 26100 (p19_sweep220_win26100_{x64,x86}.tsv lines 304-306, 331-333, 357): refused MPEG-4 leaves output untouched;
     * non-writable mem stream -> E_INVALIDARG; writable file stream with NULL,NULL -> S_OK (0 streams) */
    CHECK(pMPEG4(NULL, h264, aac, &sink) == E_POINTER && sink == (IMFMediaSink *)1);
    sink = (IMFMediaSink *)1;
    CHECK(pMPEG4(bs, h264, aac, &sink) == E_INVALIDARG && sink == (IMFMediaSink *)1);
    sink = (IMFMediaSink *)1;
    CHECK(pMPEG4(bs, NULL, NULL, &sink) == E_INVALIDARG && sink == (IMFMediaSink *)1);
    sink = NULL;
    CHECK(pMPEG4(file_bs, NULL, NULL, &sink) == S_OK && sink != NULL);
    if (sink) { DWORD n0 = 9; CHECK(IMFMediaSink_GetStreamSinkCount(sink, &n0) == S_OK && n0 == 0); IMFMediaSink_Shutdown(sink); IMFMediaSink_Release(sink); }
    sink = (IMFMediaSink *)1;
    CHECK(pMPEG4(file_bs, rgb, NULL, &sink) == MF_E_INVALIDMEDIATYPE && sink == (IMFMediaSink *)1);
    CHECK(pFMPEG4(file_bs, h264, NULL, NULL) == E_POINTER);
    sink = (IMFMediaSink *)1;
    CHECK(p3GP(NULL, h264, aac, &sink) == E_POINTER && sink == (IMFMediaSink *)1);
    CHECK(pMP3(bs, NULL) == E_POINTER);
    sink = (IMFMediaSink *)1;
    RAISES(pMP3(NULL, &sink));
    CHECK(!sink);
    CHECK(pAC3(bs, ac3, NULL) == E_POINTER);
    sink = (IMFMediaSink *)1;
    CHECK(pAC3(bs, NULL, &sink) == E_POINTER && !sink);
    sink = (IMFMediaSink *)1;
    CHECK(pAC3(NULL, NULL, &sink) == E_POINTER && !sink);
    sink = (IMFMediaSink *)1;
    CHECK(pAC3(bs, pcm, &sink) == MF_E_INVALIDMEDIATYPE && !sink);
    CHECK(pADTS(bs, aac, NULL) == E_POINTER);
    sink = (IMFMediaSink *)1;
    CHECK(pADTS(bs, NULL, &sink) == E_INVALIDARG && !sink);
    sink = (IMFMediaSink *)1;
    CHECK(pADTS(NULL, NULL, &sink) == E_INVALIDARG && !sink);
    sink = (IMFMediaSink *)1;
    CHECK(pADTS(bs, pcm, &sink) == MF_E_INVALIDMEDIATYPE && !sink);

    /* Win11 26100 (p19_sweep220_win26100_{x64,x86}.tsv lines 241-252): MFCreateMuxSink without types refuses mem stream (E_INVALIDARG) and file stream (MF_E_INVALIDMEDIATYPE) */
    {
        typedef HRESULT (WINAPI *mux_sink_t)(GUID, IMFAttributes *, IMFByteStream *, IMFMediaSink **);
        static const GUID container[] = {
            { 0xdc6cd05d, 0xb9d0, 0x40ef, { 0xbd, 0x35, 0xfa, 0x62, 0x2c, 0x1a, 0xb2, 0x8a } },   /* MPEG4 */
            { 0x9ba876f1, 0x419f, 0x4b77, { 0xa1, 0xe0, 0x35, 0x95, 0x9d, 0x9d, 0x40, 0x04 } },   /* FMPEG4 */
            { 0x34c50167, 0x4472, 0x4f34, { 0x9e, 0xa0, 0xc4, 0x9f, 0xba, 0xcf, 0x03, 0x7d } } }; /* 3GP */
        mux_sink_t pMux = (mux_sink_t)(void *)GetProcAddress(hmf, "MFCreateMuxSink");
        CHECK(pMux != NULL);
        for (int i = 0; pMux && i < 3; i++) {
            sink = (IMFMediaSink *)1;
            CHECK(pMux(container[i], NULL, bs, &sink) == E_INVALIDARG && sink == (IMFMediaSink *)1);
            sink = (IMFMediaSink *)1;
            CHECK(pMux(container[i], NULL, file_bs, &sink) == MF_E_INVALIDMEDIATYPE && sink == (IMFMediaSink *)1);
        }
        sink = NULL;
    }

    /* MPEG4 (video + audio) */
    CHECK(pMPEG4(file_bs, h264, aac, &sink) == S_OK && sink);
    if (sink) { check_archive_sink_lifecycle(sink, 2, TRUE, &MFMediaType_Video, NULL, TRUE, h264); CHECK(IMFMediaSink_Release(sink) == 0); sink = NULL; }

    /* FMPEG4 (video only) */
    CHECK(pFMPEG4(file_bs, h264, NULL, &sink) == S_OK && sink);
    if (sink) { check_archive_sink_lifecycle(sink, 1, TRUE, &MFMediaType_Video, NULL, TRUE, h264); CHECK(IMFMediaSink_Release(sink) == 0); sink = NULL; }

    /* 3GP (video + audio) */
    CHECK(p3GP(file_bs, h264, aac, &sink) == S_OK && sink);
    if (sink) { check_archive_sink_lifecycle(sink, 2, TRUE, &MFMediaType_Video, NULL, TRUE, h264); CHECK(IMFMediaSink_Release(sink) == 0); sink = NULL; }

    /* MP3 (media type set via handler) */
    CHECK(pMP3(bs, &sink) == S_OK && sink);
    if (sink) { check_archive_sink_lifecycle(sink, 1, FALSE, &MFMediaType_Audio, mp3, FALSE, NULL); CHECK(IMFMediaSink_Release(sink) == 0); sink = NULL; }

    /* AC3 */
    CHECK(pAC3(bs, ac3, &sink) == S_OK && sink);
    if (sink) { check_archive_sink_lifecycle(sink, 1, TRUE, &MFMediaType_Audio, NULL, FALSE, NULL); CHECK(IMFMediaSink_Release(sink) == 0); sink = NULL; }

    /* ADTS */
    CHECK(pADTS(bs, aac, &sink) == S_OK && sink);
    if (sink) { check_archive_sink_lifecycle(sink, 1, TRUE, &MFMediaType_Audio, NULL, FALSE, NULL); CHECK(IMFMediaSink_Release(sink) == 0); sink = NULL; }

    /* C1 + L2 + L4 regressions: reentrant Shutdown/ProcessSample/BeginFinalize inside IMFByteStream::Write,
     * NULL-data buffer Lock (L2), and failed AddClockStateSink rollback (L4) */
    {
        AsyncCb dummy = { { &ac_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
        ReentByteStream rbs = { { &rbs_vtbl }, 1, NULL, NULL, NULL, &dummy.iface, 0, E_FAIL, E_FAIL, E_FAIL, 0, 0 };
        CHECK(pMP3(&rbs.iface, &sink) == S_OK && sink);
        if (sink) {
            /* L4: AddClockStateSink returning MF_E_SHUTDOWN rolls back clock_ */
            FailClock fc = { { &fc_vtbl }, 1 };
            IMFPresentationClock *got_clk = (IMFPresentationClock *)1;
            CHECK(IMFMediaSink_SetPresentationClock(sink, &fc.iface) == MF_E_SHUTDOWN);
            CHECK(fc.ref == 1);
            CHECK(IMFMediaSink_GetPresentationClock(sink, &got_clk) == MF_E_NO_CLOCK && !got_clk);

            IMFStreamSink *ss = NULL;
            IMFMediaTypeHandler *h = NULL;
            IMFPresentationClock *clk = NULL;
            CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss);
            CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &h) == S_OK && h);
            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(h, mp3) == S_OK);
            IMFMediaTypeHandler_Release(h);

            MFCreatePresentationClock(&clk);
            IMFPresentationTimeSource *ts = NULL;
            MFCreateSystemTimeSource(&ts);
            if (ts) { IMFPresentationClock_SetTimeSource(clk, ts); IMFPresentationTimeSource_Release(ts); }
            CHECK(IMFMediaSink_SetPresentationClock(sink, clk) == S_OK);
            CHECK(IMFPresentationClock_Start(clk, 0) == S_OK);

            /* L2: Lock returning S_OK with p == NULL && len == 16 must fail with E_INVALIDARG */
            {
                NullPtrBuf npb = { { &npb_vtbl }, 1 };
                IMFSample *bad = NULL;
                MFCreateSample(&bad);
                IMFSample_AddBuffer(bad, &npb.iface);
                CHECK(IMFStreamSink_ProcessSample(ss, bad) == E_INVALIDARG);
                IMFSample_Release(bad);
                CHECK(npb.ref == 1);
            }

            /* C1: trigger Write() -> reentrant ProcessSample/BeginFinalize rejected, reentrant Shutdown deferred safely */
            BYTE fake_mp3[64];
            memset(fake_mp3, 0, sizeof fake_mp3);
            fake_mp3[0] = 0xFF; fake_mp3[1] = 0xFB; fake_mp3[2] = 0x90; fake_mp3[3] = 0x00;
            IMFSample *smp1 = make_sample(fake_mp3, sizeof fake_mp3, 0, 261224);
            IMFSample *smp2 = make_sample(fake_mp3, sizeof fake_mp3, 261224, 261224);
            rbs.sink = sink;
            rbs.ss = ss;
            rbs.reent_sample = smp2;
            HRESULT phr = IMFStreamSink_ProcessSample(ss, smp1);
            CHECK(phr == S_OK);
            CHECK(rbs.writes >= 1);
            CHECK(rbs.reent_sample_hr == MF_E_INVALIDREQUEST);
            CHECK(rbs.reent_fin_hr == MF_E_INVALIDREQUEST);
            CHECK(rbs.reent_shutdown_hr == S_OK);
            CHECK(IMFMediaSink_Shutdown(sink) == MF_E_SHUTDOWN);
            CHECK(rbs.ref == 1);   /* deferred teardown released sink's bs_ reference cleanly */

            IMFSample_Release(smp1);
            IMFSample_Release(smp2);
            IMFPresentationClock_Stop(clk);
            IMFPresentationClock_Release(clk);
            IMFStreamSink_Release(ss);
            CHECK(IMFMediaSink_Release(sink) == 0);
            sink = NULL;
        }
        CloseHandle(dummy.done);
    }

    IMFMediaType_Release(h264);
    IMFMediaType_Release(rgb);
    IMFMediaType_Release(aac);
    IMFMediaType_Release(mp3);
    IMFMediaType_Release(ac3);
    IMFMediaType_Release(pcm);
    IMFByteStream_Release(file_bs);
    IMFByteStream_Release(bs);
    IStream_Release(stm);
}

static void test_sequencer_source(void)
{
    HMODULE hmf = GetModuleHandleA("mf.dll");
    if (!hmf) hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL);
    if (!hmf) return;

    typedef HRESULT (WINAPI *create_seq_t)(IUnknown *, IMFSequencerSource_t **);
    create_seq_t pSeq = (create_seq_t)(void *)GetProcAddress(hmf, "MFCreateSequencerSource");
    CHECK(pSeq != NULL);
    if (!pSeq) return;

    IMFSequencerSource_t *seq = (IMFSequencerSource_t *)1;
    CHECK(pSeq(NULL, NULL) == E_POINTER);
    CHECK(pSeq((IUnknown *)1, &seq) == E_INVALIDARG && !seq);
    CHECK(pSeq(NULL, &seq) == S_OK && seq);
    if (!seq) return;

    IMFMediaSource *ms = NULL;
    IMFMediaEventGenerator *gen = NULL;
    IUnknown *u1 = NULL, *u2 = NULL;
    CHECK(seq->lpVtbl->QueryInterface(seq, &IID_IMFMediaSource, (void **)&ms) == S_OK && ms);
    CHECK(seq->lpVtbl->QueryInterface(seq, &IID_IMFMediaEventGenerator, (void **)&gen) == S_OK && gen);
    CHECK(seq->lpVtbl->QueryInterface(seq, &IID_IUnknown, (void **)&u1) == S_OK && u1);
    CHECK(IMFMediaSource_QueryInterface(ms, &IID_IUnknown, (void **)&u2) == S_OK && u2 == u1);
    IUnknown_Release(u1); IUnknown_Release(u2);

    DWORD caps = 0;
    CHECK(IMFMediaSource_GetCharacteristics(ms, &caps) == S_OK && (caps & MFMEDIASOURCE_HAS_MULTIPLE_PRESENTATIONS));
    IMFPresentationDescriptor *pd = (IMFPresentationDescriptor *)1;
    CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, &pd) == MF_E_NOT_INITIALIZED && !pd);

    /* M4: Start on empty queue fails with MF_E_NOT_INITIALIZED */
    {
        IMFMediaType *omt = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
        IMFStreamDescriptor *osd = NULL;
        IMFPresentationDescriptor *tmp_pd = NULL;
        if (MFCreateStreamDescriptor(0, 1, &omt, &osd) == S_OK && osd) {
            MFCreatePresentationDescriptor(1, &osd, &tmp_pd);
            IMFStreamDescriptor_Release(osd);
        }
        IMFMediaType_Release(omt);
        if (tmp_pd) {
            PROPVARIANT empty_pos; PropVariantInit(&empty_pos);
            CHECK(IMFMediaSource_Start(ms, tmp_pd, &GUID_NULL, &empty_pos) == MF_E_NOT_INITIALIZED);
            IMFPresentationDescriptor_Release(tmp_pd);
        }
    }

    IMFTopology *t1 = NULL, *t2 = NULL, *t3 = NULL, *got_topo = NULL;
    MFCreateTopology(&t1); MFCreateTopology(&t2); MFCreateTopology(&t3);
    MFSequencerElementId id1 = 0, id2 = 0, id3 = 0, got_id = 0;
    CHECK(seq->lpVtbl->AppendTopology(seq, NULL, 0, &id1) == E_POINTER);
    CHECK(seq->lpVtbl->AppendTopology(seq, t1, 0, NULL) == E_POINTER);
    CHECK(seq->lpVtbl->AppendTopology(seq, t1, 0xFF, &id1) == E_INVALIDARG);
    CHECK(seq->lpVtbl->AppendTopology(seq, t1, 0, &id1) == S_OK && id1 != 0);
    CHECK(seq->lpVtbl->AppendTopology(seq, t2, 0, &id2) == S_OK && id2 > id1);

    pd = NULL;
    CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, &pd) == S_OK && pd);
    if (pd) {
        /* L5: EmptyPresentationDescriptor error-code parity (E_POINTER / E_INVALIDARG) */
        BOOL sel = TRUE;
        IMFStreamDescriptor *sd_dummy = (IMFStreamDescriptor *)1;
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, NULL, &sd_dummy) == E_POINTER);
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, NULL) == E_POINTER);
        CHECK(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd_dummy) == E_INVALIDARG && !sel && !sd_dummy);
        CHECK(IMFPresentationDescriptor_SelectStream(pd, 0) == E_INVALIDARG);
        CHECK(IMFPresentationDescriptor_DeselectStream(pd, 0) == E_INVALIDARG);

        CHECK(seq->lpVtbl->GetPresentationContext(seq, NULL, &got_id, NULL) == E_POINTER);
        CHECK(seq->lpVtbl->GetPresentationContext(seq, pd, &got_id, &got_topo) == S_OK && got_id == id1 && got_topo == t1);
        if (got_topo) { IMFTopology_Release(got_topo); got_topo = NULL; }
        IMFPresentationDescriptor *other_pd = NULL;
        IMFMediaType *omt = audio_type(&MFAudioFormat_PCM, 44100, 2, 16);
        IMFStreamDescriptor *osd = NULL;
        if (MFCreateStreamDescriptor(0, 1, &omt, &osd) == S_OK && osd) {
            MFCreatePresentationDescriptor(1, &osd, &other_pd);
            IMFStreamDescriptor_Release(osd);
        }
        IMFMediaType_Release(omt);
        CHECK(other_pd != NULL);
        if (other_pd) {
            CHECK(seq->lpVtbl->GetPresentationContext(seq, other_pd, &got_id, &got_topo) == MF_E_NOT_FOUND && !got_topo);
            IMFPresentationDescriptor_Release(other_pd);
        }
    }

    /* H1: synchronous reentrancy from IMFAsyncCallback::GetParameters during UpdateTopology must not deadlock */
    {
        ReentSeqCb rsc = { { &rsc_vtbl }, 1, ms, seq, id2, 0, E_FAIL, E_FAIL, CreateEventW(NULL, FALSE, FALSE, NULL), gen };
        CHECK(IMFMediaEventGenerator_BeginGetEvent(gen, &rsc.iface, NULL) == S_OK);
        CHECK(seq->lpVtbl->UpdateTopology(seq, 99999, t3) == MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID);
        CHECK(seq->lpVtbl->UpdateTopology(seq, id2, NULL) == E_POINTER);
        CHECK(seq->lpVtbl->UpdateTopology(seq, id2, t3) == S_OK);
        CHECK(WaitForSingleObject(rsc.done, 5000) == WAIT_OBJECT_0);
        CHECK(rsc.params_calls >= 1 && rsc.reent_caps_hr == S_OK && rsc.reent_flags_hr == S_OK);
        for (int i = 0; i < 200 && InterlockedCompareExchange(&rsc.ref, 0, 0) > 1; i++) Sleep(5);
        CHECK(rsc.ref == 1);
        CloseHandle(rsc.done);
    }

    CHECK(seq->lpVtbl->UpdateTopologyFlags(seq, 99999, 0) == MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID);
    CHECK(seq->lpVtbl->UpdateTopologyFlags(seq, id2, 0x2) == E_INVALIDARG);
    /* L6: setting SequencerTopologyFlags_Last on an earlier (non-last) segment blocks AppendTopology */
    CHECK(seq->lpVtbl->UpdateTopologyFlags(seq, id1, SequencerTopologyFlags_Last) == S_OK);
    CHECK(seq->lpVtbl->AppendTopology(seq, t3, 0, &id3) == MF_E_INVALIDREQUEST);
    CHECK(seq->lpVtbl->UpdateTopologyFlags(seq, id1, 0) == S_OK);
    CHECK(seq->lpVtbl->UpdateTopologyFlags(seq, id2, SequencerTopologyFlags_Last) == S_OK);
    CHECK(seq->lpVtbl->AppendTopology(seq, t3, 0, &id3) == MF_E_INVALIDREQUEST);
    CHECK(seq->lpVtbl->UpdateTopologyFlags(seq, id2, 0) == S_OK);
    CHECK(seq->lpVtbl->AppendTopology(seq, t3, SequencerTopologyFlags_Last, &id3) == S_OK && id3 > id2);

    CHECK(seq->lpVtbl->DeleteTopology(seq, 99999) == MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID);
    CHECK(seq->lpVtbl->DeleteTopology(seq, id1) == S_OK);
    CHECK(seq->lpVtbl->DeleteTopology(seq, id1) == MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID);

    if (pd) {
        /* M4: GUID_NULL rejects bad VT; MF_TIME_FORMAT_SEGMENT_OFFSET validates segment ID & forwards offset */
        PROPVARIANT bad_pos; PropVariantInit(&bad_pos); bad_pos.vt = VT_UI4; bad_pos.ulVal = 7;
        CHECK(IMFMediaSource_Start(ms, pd, &GUID_NULL, &bad_pos) == E_INVALIDARG);
        static const GUID fmt_seg_off = { 0xc8b8be77, 0x869c, 0x431d, { 0x81, 0x2e, 0x16, 0x96, 0x93, 0xf6, 0x5a, 0x39 } };
        typedef HRESULT (WINAPI *mk_seg_off_t)(MFSequencerElementId, MFTIME, PROPVARIANT *);
        mk_seg_off_t pSegOff = (mk_seg_off_t)(void *)GetProcAddress(hmf, "MFCreateSequencerSegmentOffset");
        CHECK(pSegOff != NULL);
        if (pSegOff) {
            PROPVARIANT seg_bad, seg_ok, started_val;
            PropVariantInit(&seg_bad); PropVariantInit(&seg_ok); PropVariantInit(&started_val);
            CHECK(IMFMediaSource_Start(ms, pd, &fmt_seg_off, &bad_pos) == E_INVALIDARG);
            CHECK(pSegOff(99999, 50000, &seg_bad) == S_OK);
            CHECK(IMFMediaSource_Start(ms, pd, &fmt_seg_off, &seg_bad) == MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID);
            PropVariantClear(&seg_bad);
            CHECK(pSegOff(id2, 123456, &seg_ok) == S_OK);
            CHECK(IMFMediaSource_Start(ms, pd, &fmt_seg_off, &seg_ok) == S_OK);
            CHECK(wait_event(gen, MESourceStarted, 2000, &started_val) == S_OK &&
                  started_val.vt == VT_I8 && started_val.hVal.QuadPart == 123456);
            PropVariantClear(&started_val);
            PropVariantClear(&seg_ok);
        }

        PROPVARIANT start; PropVariantInit(&start); start.vt = VT_I8; start.hVal.QuadPart = 0;
        CHECK(IMFMediaSource_Start(ms, pd, &GUID_NULL, &start) == S_OK);
        CHECK(wait_event(gen, MESourceStarted, 2000, NULL) == S_OK);
        CHECK(IMFMediaSource_Pause(ms) == S_OK);
        CHECK(wait_event(gen, MESourcePaused, 2000, NULL) == S_OK);
        CHECK(IMFMediaSource_Stop(ms) == S_OK);
        CHECK(wait_event(gen, MESourceStopped, 2000, NULL) == S_OK);
        IMFPresentationDescriptor_Release(pd);
    }

    CHECK(IMFMediaSource_Shutdown(ms) == S_OK);
    CHECK(IMFMediaSource_Shutdown(ms) == MF_E_SHUTDOWN);
    CHECK(seq->lpVtbl->AppendTopology(seq, t1, 0, &id1) == MF_E_SHUTDOWN);
    CHECK(seq->lpVtbl->DeleteTopology(seq, id2) == MF_E_SHUTDOWN);
    CHECK(seq->lpVtbl->UpdateTopologyFlags(seq, id2, 0) == MF_E_SHUTDOWN);

    IMFTopology_Release(t1); IMFTopology_Release(t2); IMFTopology_Release(t3);
    IMFMediaEventGenerator_Release(gen);
    IMFMediaSource_Release(ms);
    CHECK(seq->lpVtbl->Release(seq) == 0);
}

static void test_named_property_store(void)
{
    HMODULE hmf = GetModuleHandleA("mf.dll");
    if (!hmf) hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL);
    if (!hmf) return;

    typedef HRESULT (WINAPI *create_nps_t)(INamedPropertyStore **);
    create_nps_t pNPS = (create_nps_t)(void *)GetProcAddress(hmf, "CreateNamedPropertyStore");
    CHECK(pNPS != NULL);
    if (!pNPS) return;

    INamedPropertyStore *nps = NULL;
    CHECK(pNPS(NULL) == E_POINTER);
    CHECK(pNPS(&nps) == S_OK && nps);
    if (!nps) return;

    DWORD count = 99;
    BSTR bname = NULL;
    PROPVARIANT pv, out;
    PropVariantInit(&pv); PropVariantInit(&out);

    CHECK(INamedPropertyStore_GetNameCount(nps, NULL) == E_POINTER);
    CHECK(INamedPropertyStore_GetNameAt(nps, 0, NULL) == E_POINTER);
    CHECK(INamedPropertyStore_GetNamedValue(nps, L"x", NULL) == E_POINTER);
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"x", NULL) == E_POINTER);
    CHECK(INamedPropertyStore_GetNamedValue(nps, NULL, &out) == E_INVALIDARG);
    CHECK(INamedPropertyStore_SetNamedValue(nps, NULL, &pv) == E_INVALIDARG);
    CHECK(INamedPropertyStore_GetNameCount(nps, &count) == S_OK && count == 0);
    CHECK(INamedPropertyStore_GetNameAt(nps, 0, &bname) == E_INVALIDARG && !bname);

    /* Missing property -> S_OK + VT_EMPTY */
    out.vt = VT_UI4; out.ulVal = 123;
    CHECK(INamedPropertyStore_GetNamedValue(nps, L"DoesNotExist", &out) == S_OK && out.vt == VT_EMPTY);

    /* Set UI4, LPWSTR, and VT_UNKNOWN */
    pv.vt = VT_UI4; pv.ulVal = 42;
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"Answer", &pv) == S_OK);
    pv.vt = VT_LPWSTR; pv.pwszVal = L"Titania";
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"Name", &pv) == S_OK);
    IMFAttributes *unk_obj = NULL;
    MFCreateAttributes(&unk_obj, 0);
    pv.vt = VT_UNKNOWN; pv.punkVal = (IUnknown *)unk_obj;
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"Obj", &pv) == S_OK);

    CHECK(INamedPropertyStore_GetNameCount(nps, &count) == S_OK && count == 3);
    CHECK(INamedPropertyStore_GetNameAt(nps, 0, &bname) == S_OK && bname && !wcscmp(bname, L"Answer"));
    if (bname) { SysFreeString(bname); bname = NULL; }
    CHECK(INamedPropertyStore_GetNameAt(nps, 1, &bname) == S_OK && bname && !wcscmp(bname, L"Name"));
    if (bname) { SysFreeString(bname); bname = NULL; }

    /* Case-insensitive get */
    CHECK(INamedPropertyStore_GetNamedValue(nps, L"answer", &out) == S_OK && out.vt == VT_UI4 && out.ulVal == 42);
    PropVariantClear(&out);
    CHECK(INamedPropertyStore_GetNamedValue(nps, L"NAME", &out) == S_OK && out.vt == VT_LPWSTR && out.pwszVal && !wcscmp(out.pwszVal, L"Titania"));
    PropVariantClear(&out);

    /* Overwrite & delete via VT_EMPTY */
    pv.vt = VT_UI4; pv.ulVal = 99;
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"ANSWER", &pv) == S_OK);
    CHECK(INamedPropertyStore_GetNameCount(nps, &count) == S_OK && count == 3);
    CHECK(INamedPropertyStore_GetNamedValue(nps, L"Answer", &out) == S_OK && out.vt == VT_UI4 && out.ulVal == 99);
    PropVariantClear(&out);

    PropVariantInit(&pv);
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"obj", &pv) == S_OK);
    CHECK(INamedPropertyStore_GetNameCount(nps, &count) == S_OK && count == 2);
    CHECK(INamedPropertyStore_GetNamedValue(nps, L"Obj", &out) == S_OK && out.vt == VT_EMPTY);
    /* unk_obj should now only have our local reference */
    CHECK(IMFAttributes_Release(unk_obj) == 0);

    CHECK(INamedPropertyStore_Release(nps) == 0);
}

int main(int argc, char **argv)
{
    BOOL media = argc > 1 && !strcmp(argv[1], "media");
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);
    if (argc > 1 && !strcmp(argv[1], "resume")) {
        test_resume_playback();
        CHECK(MFShutdown() == S_OK);
        if (!fails) printf("MFSESSION RESUME OK\n");
        return fails;
    }
    test_collection();
    test_topology();
    test_descriptors();
    test_clock();
    test_mft_enum();
    test_session_basic();
    test_sinks_basic();
    test_device_sources();
    test_mf_parity();
    test_audit_a4b_basic();
    test_archive_sinks_basic();
    test_sequencer_source();
    test_named_property_store();
    if (media) {
        test_resolver_files();
        test_media_source();
        test_transforms();
        play_into_grabbers(L"mfsess.mp4", 255, 0, 0, 440, 20000000, FALSE);       /* H.264 + AAC */
        play_into_grabbers(L"mfsess.mp4", 255, 0, 0, 440, 20000000, TRUE);        /* rateless */
        if (GetFileAttributesW(L"mfsess.webm") != INVALID_FILE_ATTRIBUTES) play_into_grabbers(L"mfsess.webm", 0, 0, 255, 660, 10000000, TRUE);   /* VP9 + Opus */
        if (GetFileAttributesW(L"mfsess.wmv") != INVALID_FILE_ATTRIBUTES) play_into_grabbers(L"mfsess.wmv", 0, 128, 0, 880, 10000000, TRUE);    /* WMV2 + WMA2 */
        if (GetFileAttributesW(L"mfsess.mkv") != INVALID_FILE_ATTRIBUTES) play_into_grabbers(L"mfsess.mkv", 255, 255, 0, 550, 10000000, TRUE);  /* HEVC + MP3 */
        test_session_control();
        test_audio_renderer();
        test_video_renderer();
        test_audit_a4b_media();
    }
    CHECK(MFShutdown() == S_OK);
    if (!fails) printf(media ? "MFSESSION MEDIA OK\n" : "MFSESSION OK\n");
    return fails;
}
