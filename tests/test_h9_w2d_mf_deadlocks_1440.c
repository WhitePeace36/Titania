/*
 * Hunt-9 Wave 2 Batch 2D Regression Test (H9C-4, H9C-5, H9C-6, H9C-8, H9C-11):
 *   1. H9C-5  : EventQueue::BeginGetEvent off-lock AsyncResult creation + COM probing
 *               (re-entrant cb->AddRef() calling QueueEvent/Shutdown; bad cb/state -> E_INVALIDARG).
 *   2. H9C-6  : Topology::collect bad out pointer + valid collection;
 *               MediaSession::SetTopology concurrent/re-entrant Topology::Clear/AddNode UAF protection.
 *   3. H9C-4  : MediaSession::drain() / Shutdown() (draining_) and StandardQualityManager::sync_clock_sink()
 *               (clock_syncing_) unwind/ExitThread recovery without permanent deadlock.
 *   4. H9C-8  : AsfSink::drain() SEH unwind -> BeginFinalize, Writer::worker() ExitThread -> DoFinalize/Release,
 *               WaveMediaSource::read_next_sample() ExitThread -> subsequent RequestSample recovery.
 *   5. H9C-11 : SourceReader async_worker ExitThread in read_one / OnFlush -> SetCurrentPosition & subsequent
 *               ReadSample recover cleanly without stranding in_flight_ or worker_.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <wmcontainer.h>
#include <mfplay.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const GUID kGUID_NULL = { 0 };
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* Dynamic MF API loaders */
typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_MFShutdown)(void);
typedef HRESULT (WINAPI *fn_MFCreateEventQueue)(IMFMediaEventQueue **);
typedef HRESULT (WINAPI *fn_MFCreateMediaEvent)(MediaEventType, REFGUID, HRESULT, const PROPVARIANT *, IMFMediaEvent **);
typedef HRESULT (WINAPI *fn_MFCreateMediaSession)(IMFAttributes *, IMFMediaSession **);
typedef HRESULT (WINAPI *fn_MFCreateTopology)(IMFTopology **);
typedef HRESULT (WINAPI *fn_MFCreateTopologyNode)(MF_TOPOLOGY_TYPE, IMFTopologyNode **);
typedef HRESULT (WINAPI *fn_MFCreateStandardQualityManager)(IMFQualityManager **);
typedef HRESULT (WINAPI *fn_MFCreateASFMediaSink)(IMFByteStream *, IMFMediaSink **);
typedef HRESULT (WINAPI *fn_MFCreateASFProfile)(IMFASFProfile **);
typedef HRESULT (WINAPI *fn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *fn_MFCreateSample)(IMFSample **);
typedef HRESULT (WINAPI *fn_MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *fn_MFCreateAttributes)(IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *fn_MFCreatePresentationDescriptor)(DWORD, IMFStreamDescriptor **, IMFPresentationDescriptor **);
typedef HRESULT (WINAPI *fn_MFCreateStreamDescriptor)(DWORD, DWORD, IMFMediaType **, IMFStreamDescriptor **);
typedef HRESULT (WINAPI *fn_MFCreateSinkWriterFromMediaSink)(IMFMediaSink *, IMFAttributes *, IMFSinkWriter **);
typedef HRESULT (WINAPI *fn_MFCreateSourceReaderFromMediaSource)(IMFMediaSource *, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *fn_MFPCreateMediaPlayer)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);

static fn_MFStartup pMFStartup;
static fn_MFShutdown pMFShutdown;
static fn_MFCreateEventQueue pMFCreateEventQueue;
static fn_MFCreateMediaEvent pMFCreateMediaEvent;
static fn_MFCreateMediaSession pMFCreateMediaSession;
static fn_MFCreateTopology pMFCreateTopology;
static fn_MFCreateTopologyNode pMFCreateTopologyNode;
static fn_MFCreateStandardQualityManager pMFCreateStandardQualityManager;
static fn_MFCreateASFMediaSink pMFCreateASFMediaSink;
static fn_MFCreateASFProfile pMFCreateASFProfile;
static fn_MFCreateMediaType pMFCreateMediaType;
static fn_MFCreateSample pMFCreateSample;
static fn_MFCreateMemoryBuffer pMFCreateMemoryBuffer;
static fn_MFCreateAttributes pMFCreateAttributes;
static fn_MFCreatePresentationDescriptor pMFCreatePresentationDescriptor;
static fn_MFCreateStreamDescriptor pMFCreateStreamDescriptor;
static fn_MFCreateSinkWriterFromMediaSink pMFCreateSinkWriterFromMediaSink;
static fn_MFCreateSourceReaderFromMediaSource pMFCreateSourceReaderFromMediaSource;
static fn_MFPCreateMediaPlayer pMFPCreateMediaPlayer;

static int load_mf(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf   = LoadLibraryA("mf.dll");
    HMODULE hrw   = LoadLibraryA("mfreadwrite.dll");
    HMODULE hplay = LoadLibraryA("mfplay.dll");
    if (!hplat || !hmf || !hrw || !hplay) return 0;
    pMFStartup = (fn_MFStartup)(void *)GetProcAddress(hplat, "MFStartup");
    pMFShutdown = (fn_MFShutdown)(void *)GetProcAddress(hplat, "MFShutdown");
    pMFCreateEventQueue = (fn_MFCreateEventQueue)(void *)GetProcAddress(hplat, "MFCreateEventQueue");
    pMFCreateMediaEvent = (fn_MFCreateMediaEvent)(void *)GetProcAddress(hplat, "MFCreateMediaEvent");
    pMFCreateMediaType = (fn_MFCreateMediaType)(void *)GetProcAddress(hplat, "MFCreateMediaType");
    pMFCreateSample = (fn_MFCreateSample)(void *)GetProcAddress(hplat, "MFCreateSample");
    pMFCreateMemoryBuffer = (fn_MFCreateMemoryBuffer)(void *)GetProcAddress(hplat, "MFCreateMemoryBuffer");
    pMFCreateAttributes = (fn_MFCreateAttributes)(void *)GetProcAddress(hplat, "MFCreateAttributes");
    pMFCreatePresentationDescriptor = (fn_MFCreatePresentationDescriptor)(void *)GetProcAddress(hplat, "MFCreatePresentationDescriptor");
    pMFCreateStreamDescriptor = (fn_MFCreateStreamDescriptor)(void *)GetProcAddress(hplat, "MFCreateStreamDescriptor");
    pMFCreateMediaSession = (fn_MFCreateMediaSession)(void *)GetProcAddress(hmf, "MFCreateMediaSession");
    pMFCreateTopology = (fn_MFCreateTopology)(void *)GetProcAddress(hmf, "MFCreateTopology");
    pMFCreateTopologyNode = (fn_MFCreateTopologyNode)(void *)GetProcAddress(hmf, "MFCreateTopologyNode");
    pMFCreateStandardQualityManager = (fn_MFCreateStandardQualityManager)(void *)GetProcAddress(hmf, "MFCreateStandardQualityManager");
    pMFCreateASFMediaSink = (fn_MFCreateASFMediaSink)(void *)GetProcAddress(hmf, "MFCreateASFMediaSink");
    pMFCreateASFProfile = (fn_MFCreateASFProfile)(void *)GetProcAddress(hmf, "MFCreateASFProfile");
    pMFCreateSinkWriterFromMediaSink = (fn_MFCreateSinkWriterFromMediaSink)(void *)GetProcAddress(hrw, "MFCreateSinkWriterFromMediaSink");
    pMFCreateSourceReaderFromMediaSource = (fn_MFCreateSourceReaderFromMediaSource)(void *)GetProcAddress(hrw, "MFCreateSourceReaderFromMediaSource");
    pMFPCreateMediaPlayer = (fn_MFPCreateMediaPlayer)(void *)GetProcAddress(hplay, "MFPCreateMediaPlayer");
    return pMFStartup && pMFShutdown && pMFCreateEventQueue && pMFCreateMediaEvent &&
           pMFCreateMediaSession && pMFCreateTopology && pMFCreateTopologyNode &&
           pMFCreateStandardQualityManager && pMFCreateASFMediaSink && pMFCreateASFProfile &&
           pMFCreateMediaType && pMFCreateSample && pMFCreateMemoryBuffer && pMFCreateAttributes &&
           pMFCreatePresentationDescriptor && pMFCreateStreamDescriptor &&
           pMFCreateSinkWriterFromMediaSink && pMFCreateSourceReaderFromMediaSource &&
           pMFPCreateMediaPlayer;
}

static IMFMediaType *make_pcm_type(void)
{
    IMFMediaType *mt = NULL;
    if (FAILED(pMFCreateMediaType(&mt)) || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
    IMFMediaType_SetUINT32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    return mt;
}

static IMFSample *make_pcm_sample(LONGLONG pts, DWORD bytes)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    BYTE *ptr = NULL;
    if (FAILED(pMFCreateSample(&s))) return NULL;
    if (FAILED(pMFCreateMemoryBuffer(bytes, &b))) { IMFSample_Release(s); return NULL; }
    if (SUCCEEDED(IMFMediaBuffer_Lock(b, &ptr, NULL, NULL))) {
        memset(ptr, 0x22, bytes);
        IMFMediaBuffer_Unlock(b);
    }
    IMFMediaBuffer_SetCurrentLength(b, bytes);
    IMFSample_AddBuffer(s, b);
    IMFSample_SetSampleTime(s, pts);
    IMFSample_SetSampleDuration(s, 100000);
    IMFMediaBuffer_Release(b);
    return s;
}

/* Shared SEH catch helper */
static jmp_buf g_seh_jb;
static volatile DWORD g_seh_code = 0;
static volatile LONG g_seh_caught = 0;
static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_code && ep->ExceptionRecord->ExceptionCode == g_seh_code) {
        g_seh_caught = 1;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. H9C-5: EventQueue::BeginGetEvent off-lock AddRef + COM probe
 * ========================================================================= */
typedef struct ReentAsyncCb {
    IMFAsyncCallback iface;
    LONG refs;
    IMFMediaEventQueue *q;
    int mode; /* 1=QueueEvent on AddRef, 2=Shutdown on AddRef */
    int fired;
    HANDLE ev_invoked;
    HRESULT end_hr;
    MediaEventType got_type;
} ReentAsyncCb;

static HRESULT STDMETHODCALLTYPE reent_cb_qi(IMFAsyncCallback *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = self;
        IMFAsyncCallback_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE reent_cb_addref(IMFAsyncCallback *self)
{
    ReentAsyncCb *c = (ReentAsyncCb *)self;
    LONG r = InterlockedIncrement(&c->refs);
    if (c->mode == 1 && !c->fired) {
        c->fired = 1;
        IMFMediaEvent *ev = NULL;
        if (SUCCEEDED(pMFCreateMediaEvent(MEUnknown + 77, &kGUID_NULL, S_OK, NULL, &ev)) && ev) {
            IMFMediaEventQueue_QueueEvent(c->q, ev);
            IMFMediaEvent_Release(ev);
        }
    } else if (c->mode == 2 && !c->fired) {
        c->fired = 1;
        IMFMediaEventQueue_Shutdown(c->q);
    }
    return (ULONG)r;
}
static ULONG STDMETHODCALLTYPE reent_cb_release(IMFAsyncCallback *self)
{
    ReentAsyncCb *c = (ReentAsyncCb *)self;
    return (ULONG)InterlockedDecrement(&c->refs);
}
static HRESULT STDMETHODCALLTYPE reent_cb_getparams(IMFAsyncCallback *self, DWORD *fl, DWORD *q)
{
    (void)self;
    if (fl) *fl = 0;
    if (q) *q = MFASYNC_CALLBACK_QUEUE_STANDARD;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE reent_cb_invoke(IMFAsyncCallback *self, IMFAsyncResult *res)
{
    ReentAsyncCb *c = (ReentAsyncCb *)self;
    IMFMediaEvent *ev = NULL;
    c->end_hr = IMFMediaEventQueue_EndGetEvent(c->q, res, &ev);
    if (SUCCEEDED(c->end_hr) && ev) {
        IMFMediaEvent_GetType(ev, &c->got_type);
        IMFMediaEvent_Release(ev);
    }
    if (c->ev_invoked) SetEvent(c->ev_invoked);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_reent_cb_vtbl = {
    reent_cb_qi, reent_cb_addref, reent_cb_release, reent_cb_getparams, reent_cb_invoke
};

static int sub_h9c5(void)
{
    if (!load_mf()) return 10;
    if (FAILED(pMFStartup(MF_VERSION, MFSTARTUP_FULL))) return 11;

    /* 1a. Re-entrant cb->AddRef() calling QueueEvent must not deadlock */
    IMFMediaEventQueue *q = NULL;
    if (FAILED(pMFCreateEventQueue(&q)) || !q) return 12;
    ReentAsyncCb cb1 = { { &g_reent_cb_vtbl }, 1, q, 1, 0, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
    HRESULT hr = IMFMediaEventQueue_BeginGetEvent(q, &cb1.iface, NULL);
    if (hr != S_OK) return 13;
    if (WaitForSingleObject(cb1.ev_invoked, 1500) != WAIT_OBJECT_0) return 14;
    if (cb1.end_hr != S_OK || cb1.got_type != MEUnknown + 77) return 15;
    IMFMediaEventQueue_Shutdown(q);
    IMFMediaEventQueue_Release(q);
    CloseHandle(cb1.ev_invoked);

    /* 1b. Re-entrant cb->AddRef() calling Shutdown must return MF_E_SHUTDOWN & release AsyncResult off-lock (0 leak) */
    q = NULL;
    if (FAILED(pMFCreateEventQueue(&q)) || !q) return 16;
    ReentAsyncCb cb2 = { { &g_reent_cb_vtbl }, 1, q, 2, 0, NULL, E_FAIL, 0 };
    hr = IMFMediaEventQueue_BeginGetEvent(q, &cb2.iface, NULL);
    if (hr != MF_E_SHUTDOWN) return 17;
    if (cb2.refs != 1) return 18;
    IMFMediaEventQueue_Release(q);

    /* 1c. Invalid non-null cb and invalid non-null state must return E_INVALIDARG without fatal fault */
    q = NULL;
    if (FAILED(pMFCreateEventQueue(&q)) || !q) return 19;
    hr = IMFMediaEventQueue_BeginGetEvent(q, (IMFAsyncCallback *)(uintptr_t)0x1234, NULL);
    if (hr != E_INVALIDARG) return 20;
    ReentAsyncCb cb3 = { { &g_reent_cb_vtbl }, 1, q, 0, 0, NULL, E_FAIL, 0 };
    hr = IMFMediaEventQueue_BeginGetEvent(q, &cb3.iface, (IUnknown *)(uintptr_t)0x1234);
    if (hr != E_INVALIDARG) return 21;
    IMFMediaEventQueue_Shutdown(q);
    IMFMediaEventQueue_Release(q);

    pMFShutdown();
    return 0;
}

/* =========================================================================
 * Minimal mock MediaSource / Stream / StreamDescriptor / MediaSink / Clock
 * ========================================================================= */
typedef struct MockStreamDesc {
    IMFStreamDescriptor iface;
    LONG refs;
    DWORD id;
    IMFTopology *clear_topo; /* if non-NULL, Clear() + AddNode() re-entrantly on GetStreamIdentifier */
    int cleared;
} MockStreamDesc;

static HRESULT STDMETHODCALLTYPE msd_qi(IMFStreamDescriptor *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFStreamDescriptor)) {
        *o = s; IMFStreamDescriptor_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE msd_addref(IMFStreamDescriptor *s) { return (ULONG)InterlockedIncrement(&((MockStreamDesc *)s)->refs); }
static ULONG STDMETHODCALLTYPE msd_release(IMFStreamDescriptor *s) { return (ULONG)InterlockedDecrement(&((MockStreamDesc *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msd_notimpl0(IMFStreamDescriptor *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msd_notimpl1(IMFStreamDescriptor *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msd_notimpl2(IMFStreamDescriptor *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msd_notimpl3(IMFStreamDescriptor *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msd_notimpl4(IMFStreamDescriptor *s, void *a, void *b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msd_get_id(IMFStreamDescriptor *s, DWORD *pid)
{
    MockStreamDesc *m = (MockStreamDesc *)s;
    if (m->clear_topo && !m->cleared) {
        m->cleared = 1;
        /* Mutate & reallocate Topology::nodes_ while MediaSession::SetTopology is iterating it! */
        IMFTopology_Clear(m->clear_topo);
        for (int i = 0; i < 32; i++) {
            IMFTopologyNode *dn = NULL;
            if (SUCCEEDED(pMFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE, &dn)) && dn) {
                IMFTopology_AddNode(m->clear_topo, dn);
                IMFTopologyNode_Release(dn);
            }
        }
        IMFTopology_Clear(m->clear_topo);
    }
    if (pid) *pid = m->id;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msd_get_mth(IMFStreamDescriptor *s, IMFMediaTypeHandler **out)
{
    (void)s; if (out) *out = NULL; return E_NOTIMPL;
}
static IMFStreamDescriptorVtbl g_msd_vtbl = {
    .QueryInterface = msd_qi,
    .AddRef = msd_addref,
    .Release = msd_release,
    .GetItem = (void *)msd_notimpl2,
    .GetItemType = (void *)msd_notimpl2,
    .CompareItem = (void *)msd_notimpl3,
    .Compare = (void *)msd_notimpl3,
    .GetUINT32 = (void *)msd_notimpl2,
    .GetUINT64 = (void *)msd_notimpl2,
    .GetDouble = (void *)msd_notimpl2,
    .GetGUID = (void *)msd_notimpl2,
    .GetStringLength = (void *)msd_notimpl2,
    .GetString = (void *)msd_notimpl4,
    .GetAllocatedString = (void *)msd_notimpl3,
    .GetBlobSize = (void *)msd_notimpl2,
    .GetBlob = (void *)msd_notimpl4,
    .GetAllocatedBlob = (void *)msd_notimpl3,
    .GetUnknown = (void *)msd_notimpl3,
    .SetItem = (void *)msd_notimpl2,
    .DeleteItem = (void *)msd_notimpl1,
    .DeleteAllItems = (void *)msd_notimpl0,
    .SetUINT32 = (void *)msd_notimpl2,
    .SetUINT64 = (void *)msd_notimpl2,
    .SetDouble = (void *)msd_notimpl2,
    .SetGUID = (void *)msd_notimpl2,
    .SetString = (void *)msd_notimpl2,
    .SetBlob = (void *)msd_notimpl3,
    .SetUnknown = (void *)msd_notimpl2,
    .LockStore = (void *)msd_notimpl0,
    .UnlockStore = (void *)msd_notimpl0,
    .GetCount = (void *)msd_notimpl1,
    .GetItemByIndex = (void *)msd_notimpl3,
    .CopyAllItems = (void *)msd_notimpl1,
    .GetStreamIdentifier = msd_get_id,
    .GetMediaTypeHandler = msd_get_mth
};

/* Minimal MockMediaSource + MockMediaStream (for H9C-6, H9C-4, H9C-11) */
typedef struct MockMediaSource MockMediaSource;
typedef struct MockMediaStream {
    IMFMediaStream iface;
    LONG refs;
    MockMediaSource *src;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
    int req_mode; /* 0=deliver sample, 1=ExitThread(0) on first RequestSample, 2=signal ev_in_req, wait ev_go_exit, ExitThread(0) */
    int req_count;
    HANDLE ev_in_req;
    HANDLE ev_go_exit;
} MockMediaStream;

struct MockMediaSource {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    MockMediaStream *stream;
    int start_mode; /* 0=normal, 1=ExitThread(0) in Start(), 2=signal ev_in_start, wait ev_go_exit, then ExitThread(0) */
    HANDLE ev_in_start;
    HANDLE ev_go_exit;
};

static HRESULT STDMETHODCALLTYPE mst_qi(IMFMediaStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaStream)) {
        *o = s; IMFMediaStream_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mst_addref(IMFMediaStream *s) { return (ULONG)InterlockedIncrement(&((MockMediaStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mst_release(IMFMediaStream *s) { return (ULONG)InterlockedDecrement(&((MockMediaStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mst_get_ev(IMFMediaStream *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockMediaStream *)s)->q, f, e); }
static HRESULT STDMETHODCALLTYPE mst_begin_ev(IMFMediaStream *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockMediaStream *)s)->q, cb, st); }
static HRESULT STDMETHODCALLTYPE mst_end_ev(IMFMediaStream *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockMediaStream *)s)->q, r, e); }
static HRESULT STDMETHODCALLTYPE mst_queue_ev(IMFMediaStream *s, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockMediaStream *)s)->q, t, ext, hr, v); }
static HRESULT STDMETHODCALLTYPE mst_get_src(IMFMediaStream *s, IMFMediaSource **o)
{
    MockMediaStream *m = (MockMediaStream *)s;
    *o = &m->src->iface;
    IMFMediaSource_AddRef(*o);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mst_get_sd(IMFMediaStream *s, IMFStreamDescriptor **o)
{
    MockMediaStream *m = (MockMediaStream *)s;
    *o = m->sd;
    IMFStreamDescriptor_AddRef(*o);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mst_req_sample(IMFMediaStream *s, IUnknown *tok)
{
    MockMediaStream *m = (MockMediaStream *)s;
    (void)tok;
    int n = ++m->req_count;
    if (m->req_mode == 1 && n == 1) {
        if (m->ev_in_req) SetEvent(m->ev_in_req);
        ExitThread(0);
    }
    if (m->req_mode == 2 && n == 1) {
        if (m->ev_in_req) SetEvent(m->ev_in_req);
        if (m->ev_go_exit) WaitForSingleObject(m->ev_go_exit, 1500);
        ExitThread(0);
    }
    IMFSample *smp = make_pcm_sample((LONGLONG)n * 100000, 64);
    if (!smp) return E_OUTOFMEMORY;
    PROPVARIANT pv;
    PropVariantInit(&pv);
    pv.vt = VT_UNKNOWN;
    pv.punkVal = (IUnknown *)smp;
    HRESULT hr = IMFMediaEventQueue_QueueEventParamVar(m->q, MEMediaSample, &kGUID_NULL, S_OK, &pv);
    IMFSample_Release(smp);
    return hr;
}
static IMFMediaStreamVtbl g_mst_vtbl = {
    mst_qi, mst_addref, mst_release, mst_get_ev, mst_begin_ev, mst_end_ev, mst_queue_ev,
    mst_get_src, mst_get_sd, mst_req_sample
};

static HRESULT STDMETHODCALLTYPE msrc_qi(IMFMediaSource *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        *o = s; IMFMediaSource_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE msrc_addref(IMFMediaSource *s) { return (ULONG)InterlockedIncrement(&((MockMediaSource *)s)->refs); }
static ULONG STDMETHODCALLTYPE msrc_release(IMFMediaSource *s) { return (ULONG)InterlockedDecrement(&((MockMediaSource *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msrc_get_ev(IMFMediaSource *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockMediaSource *)s)->q, f, e); }
static HRESULT STDMETHODCALLTYPE msrc_begin_ev(IMFMediaSource *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockMediaSource *)s)->q, cb, st); }
static HRESULT STDMETHODCALLTYPE msrc_end_ev(IMFMediaSource *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockMediaSource *)s)->q, r, e); }
static HRESULT STDMETHODCALLTYPE msrc_queue_ev(IMFMediaSource *s, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockMediaSource *)s)->q, t, ext, hr, v); }
static HRESULT STDMETHODCALLTYPE msrc_get_chars(IMFMediaSource *s, DWORD *c) { (void)s; *c = MFMEDIASOURCE_CAN_SEEK | MFMEDIASOURCE_CAN_PAUSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE msrc_create_pd(IMFMediaSource *s, IMFPresentationDescriptor **pd)
{
    MockMediaSource *m = (MockMediaSource *)s;
    return IMFPresentationDescriptor_Clone(m->pd, pd);
}
static HRESULT STDMETHODCALLTYPE msrc_start(IMFMediaSource *s, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    MockMediaSource *m = (MockMediaSource *)s;
    (void)pd; (void)fmt; (void)pos;
    if (m->start_mode == 1) {
        if (m->ev_in_start) SetEvent(m->ev_in_start);
        ExitThread(0);
    }
    if (m->start_mode == 2) {
        if (m->ev_in_start) SetEvent(m->ev_in_start);
        if (m->ev_go_exit) WaitForSingleObject(m->ev_go_exit, 1500);
        ExitThread(0);
    }
    if (m->stream) {
        PROPVARIANT pv; PropVariantInit(&pv);
        pv.vt = VT_UNKNOWN; pv.punkVal = (IUnknown *)&m->stream->iface;
        IMFMediaEventQueue_QueueEventParamVar(m->q, MENewStream, &kGUID_NULL, S_OK, &pv);
        IMFMediaEventQueue_QueueEventParamVar(m->stream->q, MEStreamStarted, &kGUID_NULL, S_OK, NULL);
    }
    IMFMediaEventQueue_QueueEventParamVar(m->q, MESourceStarted, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_stop(IMFMediaSource *s)
{
    MockMediaSource *m = (MockMediaSource *)s;
    if (m->stream) IMFMediaEventQueue_QueueEventParamVar(m->stream->q, MEStreamStopped, &kGUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(m->q, MESourceStopped, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_pause(IMFMediaSource *s)
{
    MockMediaSource *m = (MockMediaSource *)s;
    IMFMediaEventQueue_QueueEventParamVar(m->q, MESourcePaused, &kGUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_shutdown(IMFMediaSource *s)
{
    MockMediaSource *m = (MockMediaSource *)s;
    if (m->stream && m->stream->q) IMFMediaEventQueue_Shutdown(m->stream->q);
    if (m->q) IMFMediaEventQueue_Shutdown(m->q);
    return S_OK;
}
static IMFMediaSourceVtbl g_msrc_vtbl = {
    msrc_qi, msrc_addref, msrc_release, msrc_get_ev, msrc_begin_ev, msrc_end_ev, msrc_queue_ev,
    msrc_get_chars, msrc_create_pd, msrc_start, msrc_stop, msrc_pause, msrc_shutdown
};

/* =========================================================================
 * 2. H9C-6: Topology::collect + MediaSession::SetTopology UAF
 * ========================================================================= */
static int sub_h9c6(void)
{
    if (!load_mf()) return 30;
    if (FAILED(pMFStartup(MF_VERSION, MFSTARTUP_FULL))) return 31;

    IMFTopology *topo = NULL;
    if (FAILED(pMFCreateTopology(&topo)) || !topo) return 32;
    IMFTopologyNode *n0 = NULL, *n1 = NULL;
    if (FAILED(pMFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &n0))) return 33;
    if (FAILED(pMFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n1))) return 34;
    IMFTopology_AddNode(topo, n0);
    IMFTopology_AddNode(topo, n1);

    /* 2a. Bad non-null out pointer to GetSourceNodeCollection / GetOutputNodeCollection */
    HRESULT hr = IMFTopology_GetSourceNodeCollection(topo, (IMFCollection **)(uintptr_t)0x1234);
    if (hr != E_POINTER) return 35;
    hr = IMFTopology_GetOutputNodeCollection(topo, (IMFCollection **)(uintptr_t)0x1234);
    if (hr != E_POINTER) return 36;

    /* 2b. Valid collect returns exact counts */
    IMFCollection *col = NULL;
    DWORD cnt = 0;
    if (FAILED(IMFTopology_GetSourceNodeCollection(topo, &col)) || !col) return 37;
    IMFCollection_GetElementCount(col, &cnt);
    IMFCollection_Release(col);
    if (cnt != 1) return 38;
    IMFTopologyNode_Release(n0);
    IMFTopologyNode_Release(n1);
    IMFTopology_Release(topo);

    /* 2c. MediaSession::SetTopology where node 0's sd->GetStreamIdentifier re-entrantly Clears topo! */
    IMFMediaSession *sess = NULL;
    if (FAILED(pMFCreateMediaSession(NULL, &sess)) || !sess) return 39;
    topo = NULL;
    if (FAILED(pMFCreateTopology(&topo)) || !topo) return 40;

    MockStreamDesc msd[6];
    IMFStreamDescriptor *sds[6];
    for (int i = 0; i < 6; i++) {
        memset(&msd[i], 0, sizeof(msd[i]));
        msd[i].iface.lpVtbl = &g_msd_vtbl;
        msd[i].refs = 1;
        msd[i].id = (DWORD)(i + 1);
        msd[i].clear_topo = (i == 0) ? topo : NULL;
        sds[i] = &msd[i].iface;
    }
    IMFPresentationDescriptor *pd = NULL;
    if (FAILED(pMFCreatePresentationDescriptor(6, sds, &pd)) || !pd) return 41;
    for (int i = 0; i < 6; i++) IMFPresentationDescriptor_SelectStream(pd, (DWORD)i);

    MockMediaSource src;
    memset(&src, 0, sizeof(src));
    src.iface.lpVtbl = &g_msrc_vtbl;
    src.refs = 1;
    pMFCreateEventQueue(&src.q);
    src.pd = pd;

    for (int i = 0; i < 6; i++) {
        IMFTopologyNode *sn = NULL;
        if (FAILED(pMFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn))) return 42;
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&src.iface);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sds[i]);
        IMFTopology_AddNode(topo, sn);
        IMFTopologyNode_Release(sn);
    }

    hr = IMFMediaSession_SetTopology(sess, 0, topo);
    if (hr != S_OK || !msd[0].cleared) return 43;

    IMFMediaSession_Shutdown(sess);
    IMFMediaSession_Release(sess);
    IMFTopology_Release(topo);
    IMFPresentationDescriptor_Release(pd);
    IMFMediaEventQueue_Shutdown(src.q);
    IMFMediaEventQueue_Release(src.q);
    pMFShutdown();
    return 0;
}

/* =========================================================================
 * Mock MediaSink / StreamSink (for H9C-4 and H9C-8 Writer) + Mock Clock (H9C-4)
 * ========================================================================= */
typedef struct MockMediaSink MockMediaSink;
typedef struct MockStreamSink {
    IMFStreamSink iface;
    LONG refs;
    MockMediaSink *parent;
    IMFMediaEventQueue *q;
    IMFMediaType *mt;
    int marker_mode; /* 0=normal, 1=ExitThread(0) on PlaceMarker(ENDOFSEGMENT) */
} MockStreamSink;

struct MockMediaSink {
    IMFMediaSink iface;
    LONG refs;
    MockStreamSink *stream;
    int shutdown_mode; /* 0=normal, 1=RaiseException(0xE0009C04) */
    LONG shutdown_count;
};

static HRESULT STDMETHODCALLTYPE msks_qi(IMFStreamSink *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFStreamSink)) {
        *o = s; IMFStreamSink_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE msks_addref(IMFStreamSink *s) { return (ULONG)InterlockedIncrement(&((MockStreamSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE msks_release(IMFStreamSink *s) { return (ULONG)InterlockedDecrement(&((MockStreamSink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msks_get_ev(IMFStreamSink *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStreamSink *)s)->q, f, e); }
static HRESULT STDMETHODCALLTYPE msks_begin_ev(IMFStreamSink *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockStreamSink *)s)->q, cb, st); }
static HRESULT STDMETHODCALLTYPE msks_end_ev(IMFStreamSink *s, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockStreamSink *)s)->q, r, e); }
static HRESULT STDMETHODCALLTYPE msks_queue_ev(IMFStreamSink *s, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStreamSink *)s)->q, t, ext, hr, v); }
static HRESULT STDMETHODCALLTYPE msks_get_sink(IMFStreamSink *s, IMFMediaSink **o) { *o = &((MockStreamSink *)s)->parent->iface; IMFMediaSink_AddRef(*o); return S_OK; }
static HRESULT STDMETHODCALLTYPE msks_get_id(IMFStreamSink *s, DWORD *id) { (void)s; *id = 0; return S_OK; }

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
static ULONG STDMETHODCALLTYPE mmth_addref(IMFMediaTypeHandler *s) { return (ULONG)InterlockedIncrement(&((MockMTH *)s)->refs); }
static ULONG STDMETHODCALLTYPE mmth_release(IMFMediaTypeHandler *s)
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
    mmth_qi, mmth_addref, mmth_release, mmth_is_sup, mmth_get_cnt, mmth_get_by_idx, mmth_set_cur, mmth_get_cur, mmth_get_maj
};

static HRESULT STDMETHODCALLTYPE msks_get_mth(IMFStreamSink *s, IMFMediaTypeHandler **o)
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
static HRESULT STDMETHODCALLTYPE msks_proc_sample(IMFStreamSink *s, IMFSample *smp) { (void)s; (void)smp; return S_OK; }
static HRESULT STDMETHODCALLTYPE msks_place_marker(IMFStreamSink *s, MFSTREAMSINK_MARKER_TYPE ty, const PROPVARIANT *v, const PROPVARIANT *ctx)
{
    MockStreamSink *m = (MockStreamSink *)s;
    (void)v; (void)ctx;
    if (m->marker_mode == 1 && ty == MFSTREAMSINK_MARKER_ENDOFSEGMENT) ExitThread(0);
    IMFMediaEventQueue_QueueEventParamVar(m->q, MEStreamSinkMarker, &kGUID_NULL, S_OK, ctx);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msks_flush(IMFStreamSink *s) { (void)s; return S_OK; }
static IMFStreamSinkVtbl g_msks_vtbl = {
    msks_qi, msks_addref, msks_release, msks_get_ev, msks_begin_ev, msks_end_ev, msks_queue_ev,
    msks_get_sink, msks_get_id, msks_get_mth, msks_proc_sample, msks_place_marker, msks_flush
};

static HRESULT STDMETHODCALLTYPE msk_qi(IMFMediaSink *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaSink)) { *o = s; IMFMediaSink_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE msk_addref(IMFMediaSink *s) { return (ULONG)InterlockedIncrement(&((MockMediaSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE msk_release(IMFMediaSink *s) { return (ULONG)InterlockedDecrement(&((MockMediaSink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msk_get_chars(IMFMediaSink *s, DWORD *c) { (void)s; *c = MEDIASINK_FIXED_STREAMS; return S_OK; }
static HRESULT STDMETHODCALLTYPE msk_add_ss(IMFMediaSink *s, DWORD id, IMFMediaType *t, IMFStreamSink **o) { (void)s; (void)id; (void)t; if (o) *o = NULL; return MF_E_STREAMSINKS_FIXED; }
static HRESULT STDMETHODCALLTYPE msk_rem_ss(IMFMediaSink *s, DWORD id) { (void)s; (void)id; return MF_E_STREAMSINKS_FIXED; }
static HRESULT STDMETHODCALLTYPE msk_get_cnt(IMFMediaSink *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE msk_get_by_idx(IMFMediaSink *s, DWORD i, IMFStreamSink **o)
{
    MockMediaSink *m = (MockMediaSink *)s;
    if (i != 0 || !m->stream) return MF_E_INVALIDINDEX;
    *o = &m->stream->iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT STDMETHODCALLTYPE msk_get_by_id(IMFMediaSink *s, DWORD id, IMFStreamSink **o)
{
    MockMediaSink *m = (MockMediaSink *)s;
    if (id != 0 || !m->stream) return MF_E_INVALIDSTREAMNUMBER;
    *o = &m->stream->iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT STDMETHODCALLTYPE msk_set_clk(IMFMediaSink *s, IMFPresentationClock *c) { (void)s; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE msk_get_clk(IMFMediaSink *s, IMFPresentationClock **c) { (void)s; *c = NULL; return MF_E_NO_CLOCK; }
static HRESULT STDMETHODCALLTYPE msk_shutdown(IMFMediaSink *s)
{
    MockMediaSink *m = (MockMediaSink *)s;
    InterlockedIncrement(&m->shutdown_count);
    if (m->shutdown_mode == 1) {
        m->shutdown_mode = 0;
        RaiseException(0xE0009C04u, 0, 0, NULL);
    }
    if (m->stream && m->stream->q) IMFMediaEventQueue_Shutdown(m->stream->q);
    return S_OK;
}
static IMFMediaSinkVtbl g_msk_vtbl = {
    msk_qi, msk_addref, msk_release, msk_get_chars, msk_add_ss, msk_rem_ss,
    msk_get_cnt, msk_get_by_idx, msk_get_by_id, msk_set_clk, msk_get_clk, msk_shutdown
};

/* Mock IMFPresentationClock for H9C-4 StandardQualityManager::sync_clock_sink */
typedef struct MockClock {
    IMFPresentationClock iface;
    LONG refs;
    int add_sink_mode; /* 0=normal, 1=ExitThread(0) */
} MockClock;
static HRESULT STDMETHODCALLTYPE mclk_qi(IMFPresentationClock *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFClock) || IsEqualIID(r, &IID_IMFPresentationClock)) {
        *o = s; IMFPresentationClock_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mclk_addref(IMFPresentationClock *s) { return (ULONG)InterlockedIncrement(&((MockClock *)s)->refs); }
static ULONG STDMETHODCALLTYPE mclk_release(IMFPresentationClock *s) { return (ULONG)InterlockedDecrement(&((MockClock *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mclk_notimpl0(IMFPresentationClock *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_notimpl1(IMFPresentationClock *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_notimpl2(IMFPresentationClock *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_notimpl3(IMFPresentationClock *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_start(IMFPresentationClock *s, LONGLONG t) { (void)s; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_add_sink(IMFPresentationClock *s, IMFClockStateSink *sk)
{
    MockClock *m = (MockClock *)s;
    (void)sk;
    if (m->add_sink_mode == 1) ExitThread(0);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mclk_rem_sink(IMFPresentationClock *s, IMFClockStateSink *sk) { (void)s; (void)sk; return S_OK; }
static IMFPresentationClockVtbl g_mclk_vtbl = {
    .QueryInterface = mclk_qi,
    .AddRef = mclk_addref,
    .Release = mclk_release,
    .GetClockCharacteristics = (void *)mclk_notimpl1,
    .GetCorrelatedTime = (void *)mclk_notimpl3,
    .GetContinuityKey = (void *)mclk_notimpl1,
    .GetState = (void *)mclk_notimpl2,
    .GetProperties = (void *)mclk_notimpl1,
    .SetTimeSource = (void *)mclk_notimpl1,
    .GetTimeSource = (void *)mclk_notimpl1,
    .GetTime = (void *)mclk_notimpl1,
    .AddClockStateSink = mclk_add_sink,
    .RemoveClockStateSink = mclk_rem_sink,
    .Start = mclk_start,
    .Stop = mclk_notimpl0,
    .Pause = mclk_notimpl0
};

typedef struct T_IMFQualityManager T_IMFQualityManager;
typedef struct T_IMFQualityManagerVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IMFQualityManager *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IMFQualityManager *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IMFQualityManager *);
    HRESULT (STDMETHODCALLTYPE *NotifyTopology)(T_IMFQualityManager *, IMFTopology *);
    HRESULT (STDMETHODCALLTYPE *NotifyPresentationClock)(T_IMFQualityManager *, IMFPresentationClock *);
    HRESULT (STDMETHODCALLTYPE *NotifyProcessInput)(T_IMFQualityManager *, IMFTopologyNode *, LONG, IMFSample *);
    HRESULT (STDMETHODCALLTYPE *NotifyProcessOutput)(T_IMFQualityManager *, IMFTopologyNode *, LONG, IMFSample *);
    HRESULT (STDMETHODCALLTYPE *NotifyQualityEvent)(T_IMFQualityManager *, IUnknown *, IMFMediaEvent *);
    HRESULT (STDMETHODCALLTYPE *Shutdown)(T_IMFQualityManager *);
} T_IMFQualityManagerVtbl;
struct T_IMFQualityManager { const T_IMFQualityManagerVtbl *v; };

typedef struct QmClkCtx {
    T_IMFQualityManager *qm;
    IMFPresentationClock *clk;
} QmClkCtx;
static DWORD WINAPI qm_notify_thread(LPVOID p)
{
    QmClkCtx *c = (QmClkCtx *)p;
    c->qm->v->NotifyPresentationClock(c->qm, c->clk);
    return 0;
}

static DWORD WINAPI IMFMediaSession_Shutdown_thunk(LPVOID p)
{
    return (DWORD)IMFMediaSession_Shutdown((IMFMediaSession *)p);
}

static int sub_h9c4(void)
{
    if (!load_mf()) return 50;
    if (FAILED(pMFStartup(MF_VERSION, MFSTARTUP_FULL))) return 51;

    /* 3a. StandardQualityManager::sync_clock_sink ExitThread unwind must not strand clock_syncing_ */
    IMFQualityManager *qm_raw = NULL;
    if (FAILED(pMFCreateStandardQualityManager(&qm_raw)) || !qm_raw) return 52;
    T_IMFQualityManager *qm = (T_IMFQualityManager *)qm_raw;
    MockClock clk1 = { { &g_mclk_vtbl }, 1, 1 };
    MockClock clk2 = { { &g_mclk_vtbl }, 1, 0 };
    QmClkCtx qctx = { qm, &clk1.iface };
    HANDLE th = CreateThread(NULL, 0, qm_notify_thread, &qctx, 0, NULL);
    if (!th) return 53;
    if (WaitForSingleObject(th, 1500) != WAIT_OBJECT_0) return 54;
    CloseHandle(th);
    if (qm->v->NotifyPresentationClock(qm, &clk2.iface) != S_OK) return 55;
    if (qm->v->Shutdown(qm) != S_OK) return 56;
    qm->v->Release(qm);

    /* 3b. MediaSession::drain() ExitThread unwind in MockMediaSource::Start() must not deadlock Shutdown() */
    IMFMediaSession *sess = NULL;
    if (FAILED(pMFCreateMediaSession(NULL, &sess)) || !sess) return 57;
    IMFMediaType *mt = make_pcm_type();
    IMFStreamDescriptor *sd = NULL;
    if (FAILED(pMFCreateStreamDescriptor(0, 1, &mt, &sd))) return 58;
    IMFMediaTypeHandler *mth = NULL;
    if (SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth))) {
        IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
        IMFMediaTypeHandler_Release(mth);
    }
    IMFPresentationDescriptor *pd = NULL;
    if (FAILED(pMFCreatePresentationDescriptor(1, &sd, &pd))) return 59;
    IMFPresentationDescriptor_SelectStream(pd, 0);

    MockMediaStream mstream = { { &g_mst_vtbl }, 1, NULL, NULL, sd, 0, 0, NULL, NULL };
    pMFCreateEventQueue(&mstream.q);
    MockMediaSource msrc = { { &g_msrc_vtbl }, 1, NULL, pd, &mstream, 2,
                             CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    mstream.src = &msrc;
    pMFCreateEventQueue(&msrc.q);

    MockStreamSink msinks = { { &g_msks_vtbl }, 1, NULL, NULL, mt, 0 };
    pMFCreateEventQueue(&msinks.q);
    MockMediaSink msink = { { &g_msk_vtbl }, 1, &msinks, 0, 0 };
    msinks.parent = &msink;

    IMFTopology *topo = NULL;
    IMFTopologyNode *sn = NULL, *on = NULL;
    pMFCreateTopology(&topo);
    pMFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
    pMFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)&msrc.iface);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
    IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
    IMFTopologyNode_SetObject(on, (IUnknown *)&msinks.iface);
    IMFTopologyNode_ConnectOutput(sn, 0, on, 0);
    IMFTopology_AddNode(topo, sn);
    IMFTopology_AddNode(topo, on);

    if (FAILED(IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo))) return 60;
    /* Drain MESessionTopologySet so topology is installed before Start */
    for (int i = 0; i < 4; i++) {
        IMFMediaEvent *ev = NULL;
        if (FAILED(IMFMediaSession_GetEvent(sess, 0, &ev)) || !ev) break;
        MediaEventType et = 0;
        IMFMediaEvent_GetType(ev, &et);
        IMFMediaEvent_Release(ev);
        if (et == MESessionTopologySet) break;
    }
    PROPVARIANT sp; PropVariantInit(&sp);
    if (FAILED(IMFMediaSession_Start(sess, &kGUID_NULL, &sp))) return 61;
    if (WaitForSingleObject(msrc.ev_in_start, 1500) != WAIT_OBJECT_0) return 62;
    /* Call Shutdown() while drain() is STILL active (entering wait_drain), then release drain() to ExitThread(0).
     * Shutdown() must NOT hang AND must finish_shutdown_unlocked() so MockMediaSink::Shutdown() actually runs! */
    HANDLE sh_th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)IMFMediaSession_Shutdown_thunk, sess, 0, NULL);
    if (!sh_th) return 62;
    Sleep(30); /* let Shutdown() enter wait_drain on drain_cond_ */
    SetEvent(msrc.ev_go_exit);
    if (WaitForSingleObject(sh_th, 1500) != WAIT_OBJECT_0) return 63;
    DWORD sh_rc = 0; GetExitCodeThread(sh_th, &sh_rc);
    CloseHandle(sh_th);
    if ((HRESULT)sh_rc != S_OK) return 63;
    if (msink.shutdown_count != 1) return 68;
    IMFMediaSession_Release(sess);

    /* 3c. MediaSession::Shutdown() (run_here == true) SEH unwind in MockMediaSink::Shutdown() */
    sess = NULL;
    if (FAILED(pMFCreateMediaSession(NULL, &sess)) || !sess) return 64;
    msrc.start_mode = 0;
    msink.shutdown_mode = 1;
    if (FAILED(IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo))) return 65;
    for (int i = 0; i < 4; i++) {
        IMFMediaEvent *ev = NULL;
        if (FAILED(IMFMediaSession_GetEvent(sess, 0, &ev)) || !ev) break;
        MediaEventType et = 0;
        IMFMediaEvent_GetType(ev, &et);
        IMFMediaEvent_Release(ev);
        if (et == MESessionTopologySet) break;
    }
    Sleep(30); /* ensure drain() has exited so Shutdown() runs with run_here == true */
    g_seh_code = 0xE0009C04u;
    g_seh_caught = 0;
    PVOID vh = AddVectoredExceptionHandler(1, seh_veh);
    if (setjmp(g_seh_jb) == 0) {
        IMFMediaSession_Shutdown(sess);
    }
    RemoveVectoredExceptionHandler(vh);
    g_seh_code = 0;
    if (!g_seh_caught) return 66;
    if (IMFMediaSession_Shutdown(sess) != MF_E_SHUTDOWN) return 67;
    IMFMediaSession_Release(sess);

    IMFTopologyNode_Release(sn);
    IMFTopologyNode_Release(on);
    IMFTopology_Release(topo);
    CloseHandle(msrc.ev_in_start);
    CloseHandle(msrc.ev_go_exit);
    IMFMediaEventQueue_Shutdown(msrc.q); IMFMediaEventQueue_Release(msrc.q);
    IMFMediaEventQueue_Shutdown(mstream.q); IMFMediaEventQueue_Release(mstream.q);
    IMFMediaEventQueue_Shutdown(msinks.q); IMFMediaEventQueue_Release(msinks.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
    pMFShutdown();
    return 0;
}

/* =========================================================================
 * 4. H9C-8: AsfSink::drain SEH, Writer::worker ExitThread, WaveMediaSource ExitThread
 * ========================================================================= */
typedef struct MockByteStream {
    IMFByteStream iface;
    LONG refs;
    int write_mode; /* 0=ok, 1=RaiseException(0xE0009C08) on first Write */
    int write_calls;
    /* WAV reading fields for WaveMediaSource */
    const BYTE *wav_data;
    QWORD wav_len;
    QWORD pos;
    int fail_resolver; /* fail large FFmpeg AVIO reads during SourceResolver so WaveMediaSource opens */
    int in_resolver;
    int exit_first_data_read; /* ExitThread(0) on first Read with pos >= 44 */
    int data_read_calls;
    HANDLE ev_first_data_read;
    HANDLE ev_second_data_read;
} MockByteStream;

static HRESULT STDMETHODCALLTYPE mbs_qi(IMFByteStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFByteStream)) { *o = s; IMFByteStream_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbs_addref(IMFByteStream *s) { return (ULONG)InterlockedIncrement(&((MockByteStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mbs_release(IMFByteStream *s) { return (ULONG)InterlockedDecrement(&((MockByteStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbs_caps(IMFByteStream *s, DWORD *c) { (void)s; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_WRITABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_get_len(IMFByteStream *s, QWORD *l) { *l = ((MockByteStream *)s)->wav_len; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_set_len(IMFByteStream *s, QWORD l) { (void)s; (void)l; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_get_pos(IMFByteStream *s, QWORD *p)
{
    MockByteStream *m = (MockByteStream *)s;
    if (m->fail_resolver) m->in_resolver = 1;
    *p = m->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_set_pos(IMFByteStream *s, QWORD p) { ((MockByteStream *)s)->pos = p; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_is_eos(IMFByteStream *s, BOOL *e) { MockByteStream *m = (MockByteStream *)s; *e = (m->pos >= m->wav_len); return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_read(IMFByteStream *s, BYTE *pb, ULONG cb, ULONG *got)
{
    MockByteStream *m = (MockByteStream *)s;
    if (m->in_resolver && cb >= 1024) {
        if (got) *got = 0;
        return E_FAIL;
    }
    if (m->exit_first_data_read && m->pos >= 44) {
        int dc = InterlockedIncrement((LONG *)&m->data_read_calls);
        if (dc == 1) {
            if (m->ev_first_data_read) SetEvent(m->ev_first_data_read);
            ExitThread(0);
        } else if (dc == 2) {
            if (m->ev_second_data_read) SetEvent(m->ev_second_data_read);
        }
    }
    if (!m->wav_data || m->pos >= m->wav_len) { if (got) *got = 0; return S_OK; }
    QWORD rem = m->wav_len - m->pos;
    ULONG n = (cb < rem) ? cb : (ULONG)rem;
    memcpy(pb, m->wav_data + m->pos, n);
    m->pos += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_begin_read(IMFByteStream *s, BYTE *pb, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)s; (void)pb; (void)cb; (void)cbk; (void)st; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_end_read(IMFByteStream *s, IMFAsyncResult *r, ULONG *g) { (void)s; (void)r; (void)g; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_write(IMFByteStream *s, const BYTE *pb, ULONG cb, ULONG *wr)
{
    MockByteStream *m = (MockByteStream *)s;
    (void)pb;
    int wc = ++m->write_calls;
    if (m->write_mode == 1 && wc == 1) {
        RaiseException(0xE0009C08u, 0, 0, NULL);
    }
    m->pos += cb;
    if (wr) *wr = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_begin_write(IMFByteStream *s, const BYTE *pb, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)s; (void)pb; (void)cb; (void)cbk; (void)st; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_end_write(IMFByteStream *s, IMFAsyncResult *r, ULONG *w) { (void)s; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_seek(IMFByteStream *s, MFBYTESTREAM_SEEK_ORIGIN orig, LONGLONG off, DWORD fl, QWORD *cur)
{
    MockByteStream *m = (MockByteStream *)s;
    (void)fl;
    if (orig == msoBegin) m->pos = (QWORD)(off < 0 ? 0 : off);
    else m->pos = (QWORD)((LONGLONG)m->pos + off);
    if (cur) *cur = m->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_flush(IMFByteStream *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_close(IMFByteStream *s) { (void)s; return S_OK; }
static IMFByteStreamVtbl g_mbs_vtbl = {
    mbs_qi, mbs_addref, mbs_release, mbs_caps, mbs_get_len, mbs_set_len,
    mbs_get_pos, mbs_set_pos, mbs_is_eos, mbs_read, mbs_begin_read, mbs_end_read,
    mbs_write, mbs_begin_write, mbs_end_write, mbs_seek, mbs_flush, mbs_close
};

static int sub_h9c8_asf(void)
{
    if (!load_mf()) return 70;
    if (FAILED(pMFStartup(MF_VERSION, MFSTARTUP_FULL))) return 71;

    MockByteStream bs;
    memset(&bs, 0, sizeof(bs));
    bs.iface.lpVtbl = &g_mbs_vtbl;
    bs.refs = 1;
    bs.write_mode = 1;

    IMFMediaSink *sink = NULL;
    if (FAILED(pMFCreateASFMediaSink(&bs.iface, &sink)) || !sink) return 72;
    IMFASFContentInfo *ci = NULL;
    if (FAILED(IMFMediaSink_QueryInterface(sink, &IID_IMFASFContentInfo, (void **)&ci)) || !ci) return 73;
    IMFASFProfile *prof = NULL;
    if (FAILED(pMFCreateASFProfile(&prof)) || !prof) return 74;
    IMFMediaType *mt = make_pcm_type();
    IMFASFStreamConfig *sc = NULL;
    if (FAILED(IMFASFProfile_CreateStream(prof, mt, &sc)) || !sc) return 75;
    IMFASFStreamConfig_SetStreamNumber(sc, 1);
    IMFASFProfile_SetStream(prof, sc);
    IMFASFContentInfo_SetProfile(ci, prof);
    IMFASFStreamConfig_Release(sc);
    IMFASFProfile_Release(prof);
    IMFMediaType_Release(mt);
    IMFASFContentInfo_Release(ci);

    IMFStreamSink *ss = NULL;
    if (FAILED(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss)) || !ss) return 76;
    IMFSample *smp = make_pcm_sample(0, 128);
    g_seh_code = 0xE0009C08u;
    g_seh_caught = 0;
    PVOID vh = AddVectoredExceptionHandler(1, seh_veh);
    if (setjmp(g_seh_jb) == 0) {
        IMFStreamSink_ProcessSample(ss, smp);
    }
    RemoveVectoredExceptionHandler(vh);
    g_seh_code = 0;
    IMFSample_Release(smp);
    IMFStreamSink_Release(ss);
    if (!g_seh_caught) return 77;

    /* BeginFinalize must NOT hang waiting on stranded writing_ == true */
    IMFFinalizableMediaSink *fin = NULL;
    if (FAILED(IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin)) || !fin) return 78;
    HRESULT hr = IMFFinalizableMediaSink_BeginFinalize(fin, NULL, NULL);
    if (SUCCEEDED(hr)) return 79; /* must report failure after unwound write */
    IMFFinalizableMediaSink_Release(fin);
    IMFMediaSink_Shutdown(sink);
    IMFMediaSink_Release(sink);
    pMFShutdown();
    return 0;
}

static int sub_h9c8_writer(void)
{
    if (!load_mf()) return 80;
    if (FAILED(pMFStartup(MF_VERSION, MFSTARTUP_FULL))) return 81;

    IMFMediaType *mt = make_pcm_type();
    MockStreamSink msinks = { { &g_msks_vtbl }, 1, NULL, NULL, mt, 1 /* ExitThread on ENDOFSEGMENT */ };
    pMFCreateEventQueue(&msinks.q);
    MockMediaSink msink = { { &g_msk_vtbl }, 1, &msinks, 0, 0 };
    msinks.parent = &msink;

    IMFSinkWriter *wr = NULL;
    if (FAILED(pMFCreateSinkWriterFromMediaSink(&msink.iface, NULL, &wr)) || !wr) return 82;
    if (FAILED(IMFSinkWriter_SetInputMediaType(wr, 0, mt, NULL))) return 83;
    if (FAILED(IMFSinkWriter_BeginWriting(wr))) return 84;

    /* DoFinalize triggers worker -> finish() -> PlaceMarker(ENDOFSEGMENT) -> ExitThread(0).
     * UnwindUndo(at_end=true) must wake DoFinalize and Release without hanging! */
    HRESULT hr = IMFSinkWriter_Finalize(wr);
    if (SUCCEEDED(hr)) return 85;
    IMFSinkWriter_Release(wr);

    IMFMediaEventQueue_Shutdown(msinks.q);
    IMFMediaEventQueue_Release(msinks.q);
    IMFMediaType_Release(mt);
    pMFShutdown();
    return 0;
}

/* Minimal IMFPMediaPlayerCallback for WaveMediaSource test */
typedef struct MockMfpCb {
    IMFPMediaPlayerCallback iface;
    LONG refs;
    HANDLE ev_item_set;
} MockMfpCb;
static HRESULT STDMETHODCALLTYPE mfp_qi(IMFPMediaPlayerCallback *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFPMediaPlayerCallback)) { *o = s; IMFPMediaPlayerCallback_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mfp_addref(IMFPMediaPlayerCallback *s) { return (ULONG)InterlockedIncrement(&((MockMfpCb *)s)->refs); }
static ULONG STDMETHODCALLTYPE mfp_release(IMFPMediaPlayerCallback *s) { return (ULONG)InterlockedDecrement(&((MockMfpCb *)s)->refs); }
static void STDMETHODCALLTYPE mfp_on_event(IMFPMediaPlayerCallback *s, MFP_EVENT_HEADER *ev)
{
    MockMfpCb *m = (MockMfpCb *)s;
    if (ev && ev->eEventType == MFP_EVENT_TYPE_MEDIAITEM_SET && m->ev_item_set)
        SetEvent(m->ev_item_set);
}
static IMFPMediaPlayerCallbackVtbl g_mfp_cb_vtbl = { mfp_qi, mfp_addref, mfp_release, mfp_on_event };

static void build_wav(BYTE *buf, DWORD data_bytes)
{
    DWORD riff_sz = 36 + data_bytes;
    memcpy(buf + 0, "RIFF", 4); memcpy(buf + 4, &riff_sz, 4); memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4);
    DWORD fmt_sz = 16; WORD tag = 1, ch = 1, ba = 2, bits = 16; DWORD rate = 8000, abps = 16000;
    memcpy(buf + 16, &fmt_sz, 4); memcpy(buf + 20, &tag, 2); memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4); memcpy(buf + 28, &abps, 4); memcpy(buf + 32, &ba, 2); memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4); memcpy(buf + 40, &data_bytes, 4);
    memset(buf + 44, 0x11, data_bytes);
}

static int sub_h9c8_wave(void)
{
    if (!load_mf()) return 90;
    if (FAILED(pMFStartup(MF_VERSION, MFSTARTUP_FULL))) return 91;

    static BYTE wav[44 + 32768];
    build_wav(wav, 32768);
    MockByteStream bs;
    memset(&bs, 0, sizeof(bs));
    bs.iface.lpVtbl = &g_mbs_vtbl;
    bs.refs = 1;
    bs.wav_data = wav;
    bs.wav_len = sizeof(wav);
    bs.fail_resolver = 1;
    bs.exit_first_data_read = 1;
    bs.ev_first_data_read = CreateEventA(NULL, TRUE, FALSE, NULL);
    bs.ev_second_data_read = CreateEventA(NULL, TRUE, FALSE, NULL);

    MockMfpCb cb = { { &g_mfp_cb_vtbl }, 1, CreateEventA(NULL, TRUE, FALSE, NULL) };
    IMFPMediaPlayer *player = NULL;
    if (FAILED(pMFPCreateMediaPlayer(NULL, FALSE, MFP_OPTION_FREE_THREADED_CALLBACK, &cb.iface, NULL, &player)) || !player) return 92;
    IMFPMediaItem *item = NULL;
    if (FAILED(IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&bs.iface, TRUE, 0, &item)) || !item) return 93;
    if (FAILED(IMFPMediaPlayer_SetMediaItem(player, item))) return 94;
    if (WaitForSingleObject(cb.ev_item_set, 1500) != WAIT_OBJECT_0) return 95;
    if (FAILED(IMFPMediaPlayer_Play(player))) return 96;
    if (WaitForSingleObject(bs.ev_first_data_read, 1500) != WAIT_OBJECT_0) return 97;
    Sleep(40); /* let first read_next_sample thread finish ExitThread(0) */
    /* Seek/restart to issue another RequestSample on a fresh thread: must NOT block on stuck io_busy_! */
    PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_I8; pv.hVal.QuadPart = 0;
    IMFPMediaPlayer_SetPosition(player, &MFP_POSITIONTYPE_100NS, &pv);
    if (WaitForSingleObject(bs.ev_second_data_read, 1500) != WAIT_OBJECT_0) return 98;
    IMFPMediaPlayer_Shutdown(player);
    IMFPMediaItem_Release(item);
    IMFPMediaPlayer_Release(player);
    CloseHandle(cb.ev_item_set);
    CloseHandle(bs.ev_first_data_read);
    CloseHandle(bs.ev_second_data_read);
    pMFShutdown();
    return 0;
}

/* =========================================================================
 * 5. H9C-11: SourceReader async_worker ExitThread in read_one & OnFlush
 * ========================================================================= */
typedef struct MockReaderCb {
    IMFSourceReaderCallback iface;
    LONG refs;
    int flush_exit;
    HANDLE ev_sample;
    HANDLE ev_flush;
    LONG sample_count;
} MockReaderCb;
static HRESULT STDMETHODCALLTYPE mrc_qi(IMFSourceReaderCallback *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFSourceReaderCallback)) { *o = s; IMFSourceReaderCallback_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mrc_addref(IMFSourceReaderCallback *s) { return (ULONG)InterlockedIncrement(&((MockReaderCb *)s)->refs); }
static ULONG STDMETHODCALLTYPE mrc_release(IMFSourceReaderCallback *s) { return (ULONG)InterlockedDecrement(&((MockReaderCb *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mrc_on_sample(IMFSourceReaderCallback *s, HRESULT hr, DWORD idx, DWORD fl, LONGLONG ts, IMFSample *smp)
{
    MockReaderCb *m = (MockReaderCb *)s;
    (void)hr; (void)idx; (void)fl; (void)ts; (void)smp;
    InterlockedIncrement(&m->sample_count);
    if (m->ev_sample) SetEvent(m->ev_sample);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mrc_on_flush(IMFSourceReaderCallback *s, DWORD idx)
{
    MockReaderCb *m = (MockReaderCb *)s;
    (void)idx;
    if (m->ev_flush) SetEvent(m->ev_flush);
    if (m->flush_exit) {
        m->flush_exit = 0;
        ExitThread(0);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mrc_on_event(IMFSourceReaderCallback *s, DWORD idx, IMFMediaEvent *ev) { (void)s; (void)idx; (void)ev; return S_OK; }
static IMFSourceReaderCallbackVtbl g_mrc_vtbl = { mrc_qi, mrc_addref, mrc_release, mrc_on_sample, mrc_on_flush, mrc_on_event };

static int sub_h9c11(void)
{
    if (!load_mf()) return 110;
    if (FAILED(pMFStartup(MF_VERSION, MFSTARTUP_FULL))) return 111;

    IMFMediaType *mt = make_pcm_type();
    IMFStreamDescriptor *sd = NULL;
    if (FAILED(pMFCreateStreamDescriptor(0, 1, &mt, &sd))) return 112;
    IMFMediaTypeHandler *mth = NULL;
    if (SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth))) {
        IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
        IMFMediaTypeHandler_Release(mth);
    }
    IMFPresentationDescriptor *pd = NULL;
    if (FAILED(pMFCreatePresentationDescriptor(1, &sd, &pd))) return 113;
    IMFPresentationDescriptor_SelectStream(pd, 0);

    MockMediaStream mstream = { { &g_mst_vtbl }, 1, NULL, NULL, sd, 2 /* wait for queued Flush then ExitThread on 1st RequestSample */, 0,
                                CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    pMFCreateEventQueue(&mstream.q);
    MockMediaSource msrc = { { &g_msrc_vtbl }, 1, NULL, pd, &mstream, 0, NULL, NULL };
    mstream.src = &msrc;
    pMFCreateEventQueue(&msrc.q);

    MockReaderCb rcb = { { &g_mrc_vtbl }, 1, 1, CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    IMFAttributes *attrs = NULL;
    if (FAILED(pMFCreateAttributes(&attrs, 1))) return 114;
    IMFAttributes_SetUnknown(attrs, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&rcb.iface);

    IMFSourceReader *reader = NULL;
    if (FAILED(pMFCreateSourceReaderFromMediaSource(&msrc.iface, attrs, &reader)) || !reader) return 115;
    IMFAttributes_Release(attrs);

    /* 5a. First ReadSample triggers ExitThread inside read_one (with worker_=true, in_flight_=true),
     * while a Flush is queued behind it (verifying flushes_ is cleared too, not wedged at 1!) */
    if (FAILED(IMFSourceReader_ReadSample(reader, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, NULL, NULL, NULL, NULL))) return 116;
    if (WaitForSingleObject(mstream.ev_in_req, 1500) != WAIT_OBJECT_0) return 117;
    if (FAILED(IMFSourceReader_Flush(reader, (DWORD)MF_SOURCE_READER_ALL_STREAMS))) return 125;
    SetEvent(mstream.ev_go_exit);
    Sleep(40);

    /* SetCurrentPosition must succeed (in_flight_ was cleared by UnwindUndo!) */
    PROPVARIANT pos; PropVariantInit(&pos); pos.vt = VT_I8; pos.hVal.QuadPart = 0;
    if (IMFSourceReader_SetCurrentPosition(reader, &kGUID_NULL, &pos) != S_OK) return 118;

    /* Next ReadSample must kick a fresh worker and fire OnReadSample (worker_ was cleared!) */
    if (FAILED(IMFSourceReader_ReadSample(reader, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, NULL, NULL, NULL, NULL))) return 119;
    if (WaitForSingleObject(rcb.ev_sample, 1500) != WAIT_OBJECT_0) return 120;

    /* 5b. Flush triggers ExitThread inside OnFlush; subsequent ReadSample must still fire OnReadSample */
    if (FAILED(IMFSourceReader_Flush(reader, (DWORD)MF_SOURCE_READER_ALL_STREAMS))) return 121;
    if (WaitForSingleObject(rcb.ev_flush, 1500) != WAIT_OBJECT_0) return 122;
    Sleep(40);
    if (FAILED(IMFSourceReader_ReadSample(reader, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, NULL, NULL, NULL, NULL))) return 123;
    if (WaitForSingleObject(rcb.ev_sample, 1500) != WAIT_OBJECT_0) return 124;

    IMFSourceReader_Release(reader);
    CloseHandle(mstream.ev_in_req);
    CloseHandle(mstream.ev_go_exit);
    CloseHandle(rcb.ev_sample);
    CloseHandle(rcb.ev_flush);
    IMFMediaEventQueue_Shutdown(msrc.q); IMFMediaEventQueue_Release(msrc.q);
    IMFMediaEventQueue_Shutdown(mstream.q); IMFMediaEventQueue_Release(mstream.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
    pMFShutdown();
    return 0;
}

static int run_subproc(const char *arg, DWORD timeout_ms, DWORD *out_code)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        *out_code = 0xDEAD0001u;
        return 0;
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wr != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 999);
        WaitForSingleObject(pi.hProcess, 1000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        *out_code = 0xDEAD0002u; /* timeout / deadlock */
        return 0;
    }
    GetExitCodeProcess(pi.hProcess, out_code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return *out_code == 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (!strcmp(argv[1], "h9c5"))        return sub_h9c5();
        if (!strcmp(argv[1], "h9c6"))        return sub_h9c6();
        if (!strcmp(argv[1], "h9c4"))        return sub_h9c4();
        if (!strcmp(argv[1], "h9c8_asf"))    return sub_h9c8_asf();
        if (!strcmp(argv[1], "h9c8_writer")) return sub_h9c8_writer();
        if (!strcmp(argv[1], "h9c8_wave"))   return sub_h9c8_wave();
        if (!strcmp(argv[1], "h9c11"))       return sub_h9c11();
        return 2;
    }

    static const char *const cases[] = {
        "h9c5", "h9c6", "h9c4", "h9c8_asf", "h9c8_writer", "h9c8_wave", "h9c11"
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        DWORD code = 0;
        int ok = run_subproc(cases[i], 3000, &code);
        CHECK(ok, "subcase %s failed/timed out (code=0x%08lx)", cases[i], (unsigned long)code);
    }

    if (g_fails == 0) {
        printf("TEST_H9_W2D_MF_DEADLOCKS_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H9_W2D_MF_DEADLOCKS_1440 FAILED (%d)\n", g_fails);
    fflush(stdout);
    return 1;
}
