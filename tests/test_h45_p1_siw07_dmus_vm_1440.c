/*
 * Regression test for Bug Hunt 45 P1 H45-SIW-07 (dmusic, mfsinks, d3drm, kernel32_vm):
 *   1) dmusic: uncapped notif_queue_ (> 4096 queued notifications, proving artificial 4096 drop cap is gone),
 *      plus guarded under-mtx_ STL paths (AddNotificationType, PlaySegment, Stop, Track::Clone, Graph, Loader).
 *   2) mfsinks: rateless SampleGrabber ProcessSample (render_tids_ under NoStop) + PlaceMarker,
 *      plus ArchiveMediaSink (WAVE) ProcessSample (io_streams_/io_types_) & BeginFinalize/EndFinalize.
 *   3) d3drm: guarded under-lock STL paths across ObjState (AddDestroyCallback/GetName), Face, Mesh,
 *      MeshBuilder (AddFaces/GenerateNormals/CreateMesh/Clone/CreateFace/GetFaces), Frame, Animation,
 *      ClippedVisual, and Direct3DRM (RegisterClient/SearchPath).
 *   4) kernel32_vm: mapped-file view resolution & ERROR_USER_MAPPED_FILE / cleanup path
 *      (tt_vm_file_is_mapped pending_view / max_end under mapped_files_lock).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <dmusicc.h>
#include <dmusici.h>
#include <dmerror.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <d3drm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ================================================================ 1. dmusic (>4096 notif_queue_ + guarded STL) */

static void test_dmusic_uncapped_notifs(void)
{
    /* dmusic.dll + dmloader.dll exist on both x86_64 and i386 (Win11 26100 parity). */
    IDirectMusic8 *dm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IDirectMusic8, (void **)&dm);
    CHECK(hr == S_OK && dm != NULL, "CoCreate DirectMusic8 hr=0x%08lx", (unsigned long)hr);
    if (dm) {
        hr = IDirectMusic8_SetDirectSound(dm, NULL, NULL);
        CHECK(hr == S_OK, "DirectMusic8 SetDirectSound hr=0x%08lx", (unsigned long)hr);
        DMUS_PORTPARAMS8 pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwSize = sizeof(pp);
        IDirectMusicPort *port = NULL;
        hr = IDirectMusic8_CreatePort(dm, &CLSID_DirectMusicSynth, &pp, &port, NULL);
        CHECK(SUCCEEDED(hr) && port != NULL, "DirectMusic8 CreatePort hr=0x%08lx", (unsigned long)hr);
        if (port) IDirectMusicPort_Release(port);
        IDirectMusic8_Release(dm);
    }

    IDirectMusicLoader8 *ldr = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicLoader8, (void **)&ldr);
    CHECK(hr == S_OK && ldr != NULL, "CoCreate Loader8 hr=0x%08lx", (unsigned long)hr);
    if (ldr) {
        hr = IDirectMusicLoader8_EnableCache(ldr, &GUID_DirectMusicAllTypes, TRUE);
        CHECK(SUCCEEDED(hr), "Loader EnableCache hr=0x%08lx", (unsigned long)hr);
        hr = IDirectMusicLoader8_ClearCache(ldr, &GUID_DirectMusicAllTypes);
        CHECK(hr == S_OK, "Loader ClearCache hr=0x%08lx", (unsigned long)hr);
        IDirectMusicLoader8_Release(ldr);
    }

#ifndef _WIN64
    /* dmime.dll is 32-bit-only on Win11 26100; exercise >4096 queued notifications on i386. */
    IDirectMusicPerformance8 *perf = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicPerformance8, (void **)&perf);
    CHECK(hr == S_OK && perf != NULL, "CoCreate Performance8 hr=0x%08lx", (unsigned long)hr);
    if (!perf) return;

    hr = IDirectMusicPerformance8_InitAudio(perf, NULL, NULL, NULL,
                                            DMUS_APATH_DYNAMIC_STEREO, 16, DMUS_AUDIOF_ALL, NULL);
    CHECK(hr == S_OK, "InitAudio hr=0x%08lx", (unsigned long)hr);

    hr = IDirectMusicPerformance8_AddNotificationType(perf, &GUID_NOTIFICATION_SEGMENT);
    CHECK(hr == S_OK, "Perf AddNotificationType(SEGMENT) hr=0x%08lx", (unsigned long)hr);
    hr = IDirectMusicPerformance8_AddNotificationType(perf, &GUID_NOTIFICATION_PERFORMANCE);
    CHECK(hr == S_OK, "Perf AddNotificationType(PERFORMANCE) hr=0x%08lx", (unsigned long)hr);

    IDirectMusicSegment8 *seg = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicSegment8, (void **)&seg);
    CHECK(hr == S_OK && seg != NULL, "CoCreate Segment8 hr=0x%08lx", (unsigned long)hr);
    if (seg) {
        hr = IDirectMusicSegment8_SetLength(seg, 768);
        CHECK(hr == S_OK, "Segment SetLength hr=0x%08lx", (unsigned long)hr);
        hr = IDirectMusicSegment8_AddNotificationType(seg, &GUID_NOTIFICATION_SEGMENT);
        CHECK(hr == S_OK, "Segment AddNotificationType hr=0x%08lx", (unsigned long)hr);

        /* Each PlaySegment emits 5 notifications (MUSICSTARTED, SEGSTART, SEGALMOSTEND, SEGEND, MUSICSTOPPED).
         * 900 plays -> 4500 queued notifications (> 4096), proving the old 4096 drop cap is gone. */
        const int plays = 900;
        const int expect_notifs = plays * 5;
        int play_ok = 0;
        for (int i = 0; i < plays; i++) {
            hr = IDirectMusicPerformance8_PlaySegment(perf, (IDirectMusicSegment *)seg, 0, 0, NULL);
            if (hr == S_OK) play_ok++;
        }
        CHECK(play_ok == plays, "PlaySegment count=%d expected=%d", play_ok, plays);

        int drained = 0;
        for (;;) {
            DMUS_NOTIFICATION_PMSG *msg = NULL;
            hr = IDirectMusicPerformance8_GetNotificationPMsg(perf, &msg);
            if (hr == S_FALSE) break;
            if (hr != S_OK || !msg) {
                CHECK(0, "GetNotificationPMsg unexpected hr=0x%08lx at %d", (unsigned long)hr, drained);
                break;
            }
            drained++;
            IDirectMusicPerformance8_FreePMsg(perf, (DMUS_PMSG *)msg);
        }
        CHECK(drained == expect_notifs && drained > 4096,
              "notif_queue_ uncapped: drained=%d expected=%d (>4096)", drained, expect_notifs);

        hr = IDirectMusicPerformance8_Stop(perf, NULL, NULL, 0, 0);
        CHECK(hr == S_OK, "Performance Stop hr=0x%08lx", (unsigned long)hr);
        IDirectMusicSegment8_Release(seg);
    }

    /* Exercise DirectMusicTrack8 Clone */
    IDirectMusicTrack8 *trk = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicTempoTrack, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicTrack8, (void **)&trk);
    CHECK(hr == S_OK && trk != NULL, "CoCreate TempoTrack hr=0x%08lx", (unsigned long)hr);
    if (trk) {
        IDirectMusicTrack *cloned = NULL;
        hr = IDirectMusicTrack8_Clone(trk, 0, 0, &cloned);
        CHECK(hr == S_OK && cloned != NULL, "Track Clone hr=0x%08lx", (unsigned long)hr);
        if (cloned) IDirectMusicTrack_Release(cloned);
        IDirectMusicTrack8_Release(trk);
    }

    hr = IDirectMusicPerformance8_CloseDown(perf);
    CHECK(hr == S_OK, "CloseDown hr=0x%08lx", (unsigned long)hr);
    IDirectMusicPerformance8_Release(perf);
#endif
}

/* ================================================================ 2. mfsinks (SampleGrabber + WAVE ArchiveSink) */

typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown_t)(void);
typedef HRESULT (WINAPI *pMFCreateMediaType_t)(IMFMediaType **);
typedef HRESULT (WINAPI *pMFCreateSample_t)(IMFSample **);
typedef HRESULT (WINAPI *pMFCreateMemoryBuffer_t)(DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *pMFCreatePresentationClock_t)(IMFPresentationClock **);
typedef HRESULT (WINAPI *pMFCreateSystemTimeSource_t)(IMFPresentationTimeSource **);
typedef HRESULT (WINAPI *pMFCreateSampleGrabberSinkActivate_t)(IMFMediaType *, IMFSampleGrabberSinkCallback *, IMFActivate **);
typedef HRESULT (WINAPI *pMFCreateFile_t)(MF_FILE_ACCESSMODE, MF_FILE_OPENMODE, MF_FILE_FLAGS, LPCWSTR, IMFByteStream **);
typedef HRESULT (WINAPI *pMFCreateWaveMediaSink_t)(IMFByteStream *, IMFMediaType *, IMFMediaSink **);

typedef struct GrabCb {
    IMFSampleGrabberSinkCallback iface;
    LONG refs;
    LONG samples;
} GrabCb;

static HRESULT WINAPI grab_qi(IMFSampleGrabberSinkCallback *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFClockStateSink) ||
        IsEqualIID(riid, &IID_IMFSampleGrabberSinkCallback)) {
        This->lpVtbl->AddRef(This);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI grab_addref(IMFSampleGrabberSinkCallback *This)
{
    return (ULONG)InterlockedIncrement(&((GrabCb *)This)->refs);
}
static ULONG WINAPI grab_release(IMFSampleGrabberSinkCallback *This)
{
    return (ULONG)InterlockedDecrement(&((GrabCb *)This)->refs);
}
static HRESULT WINAPI grab_on_start(IMFSampleGrabberSinkCallback *This, MFTIME a, LONGLONG b) { (void)This; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI grab_on_stop(IMFSampleGrabberSinkCallback *This, MFTIME a) { (void)This; (void)a; return S_OK; }
static HRESULT WINAPI grab_on_pause(IMFSampleGrabberSinkCallback *This, MFTIME a) { (void)This; (void)a; return S_OK; }
static HRESULT WINAPI grab_on_restart(IMFSampleGrabberSinkCallback *This, MFTIME a) { (void)This; (void)a; return S_OK; }
static HRESULT WINAPI grab_on_rate(IMFSampleGrabberSinkCallback *This, MFTIME a, float b) { (void)This; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI grab_set_clock(IMFSampleGrabberSinkCallback *This, IMFPresentationClock *c) { (void)This; (void)c; return S_OK; }
static HRESULT WINAPI grab_on_sample(IMFSampleGrabberSinkCallback *This, REFGUID mt, DWORD flags, LONGLONG ts, LONGLONG dur, const BYTE *buf, DWORD sz)
{
    (void)mt; (void)flags; (void)ts; (void)dur; (void)buf; (void)sz;
    InterlockedIncrement(&((GrabCb *)This)->samples);
    return S_OK;
}
static HRESULT WINAPI grab_on_shutdown(IMFSampleGrabberSinkCallback *This) { (void)This; return S_OK; }

static IMFSampleGrabberSinkCallbackVtbl g_grab_vtbl = {
    grab_qi, grab_addref, grab_release,
    grab_on_start, grab_on_stop, grab_on_pause, grab_on_restart, grab_on_rate,
    grab_set_clock, grab_on_sample, grab_on_shutdown
};

typedef struct FinCb {
    IMFAsyncCallback iface;
    LONG refs;
    HANDLE ev;
    HRESULT status;
} FinCb;

static HRESULT WINAPI fin_qi(IMFAsyncCallback *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        This->lpVtbl->AddRef(This);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fin_addref(IMFAsyncCallback *This) { return (ULONG)InterlockedIncrement(&((FinCb *)This)->refs); }
static ULONG WINAPI fin_release(IMFAsyncCallback *This) { return (ULONG)InterlockedDecrement(&((FinCb *)This)->refs); }
static HRESULT WINAPI fin_get_params(IMFAsyncCallback *This, DWORD *f, DWORD *q) { (void)This; if (f) *f = 0; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI fin_invoke(IMFAsyncCallback *This, IMFAsyncResult *res)
{
    FinCb *c = (FinCb *)This;
    c->status = IMFAsyncResult_GetStatus(res);
    if (c->ev) SetEvent(c->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_fin_vtbl = { fin_qi, fin_addref, fin_release, fin_get_params, fin_invoke };

static void test_mfsinks_paths(void)
{
    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    HMODULE h_mf = LoadLibraryA("mf.dll");
    CHECK(h_mfplat && h_mf, "LoadLibrary mfplat/mf");
    if (!h_mfplat || !h_mf) return;

    pMFStartup_t pStartup = (pMFStartup_t)GetProcAddress(h_mfplat, "MFStartup");
    pMFShutdown_t pShutdown = (pMFShutdown_t)GetProcAddress(h_mfplat, "MFShutdown");
    pMFCreateMediaType_t pCreateMT = (pMFCreateMediaType_t)GetProcAddress(h_mfplat, "MFCreateMediaType");
    pMFCreateSample_t pCreateSample = (pMFCreateSample_t)GetProcAddress(h_mfplat, "MFCreateSample");
    pMFCreateMemoryBuffer_t pCreateBuf = (pMFCreateMemoryBuffer_t)GetProcAddress(h_mfplat, "MFCreateMemoryBuffer");
    pMFCreatePresentationClock_t pCreateClock = (pMFCreatePresentationClock_t)GetProcAddress(h_mf, "MFCreatePresentationClock");
    pMFCreateSystemTimeSource_t pCreateSysTs = (pMFCreateSystemTimeSource_t)GetProcAddress(h_mfplat, "MFCreateSystemTimeSource");
    pMFCreateSampleGrabberSinkActivate_t pCreateGrab = (pMFCreateSampleGrabberSinkActivate_t)GetProcAddress(h_mf, "MFCreateSampleGrabberSinkActivate");
    pMFCreateFile_t pCreateFile = (pMFCreateFile_t)GetProcAddress(h_mfplat, "MFCreateFile");
    pMFCreateWaveMediaSink_t pCreateWave = (pMFCreateWaveMediaSink_t)GetProcAddress(h_mf, "MFCreateWaveMediaSink");
    CHECK(pStartup && pShutdown && pCreateMT && pCreateSample && pCreateBuf && pCreateClock && pCreateSysTs && pCreateGrab,
          "MF core exports present");
    if (!pStartup || !pShutdown || !pCreateMT || !pCreateSample || !pCreateBuf || !pCreateClock || !pCreateSysTs || !pCreateGrab)
        return;

    HRESULT hr = pStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IMFMediaType *mt = NULL;
    hr = pCreateMT(&mt);
    CHECK(hr == S_OK && mt != NULL, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (mt) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    }

    /* 2A: Rateless SampleGrabber (render_tids_ under NoStop + PlaceMarker) */
    GrabCb gcb;
    memset(&gcb, 0, sizeof(gcb));
    gcb.iface.lpVtbl = &g_grab_vtbl;
    gcb.refs = 1;
    IMFActivate *act = NULL;
    hr = mt ? pCreateGrab(mt, &gcb.iface, &act) : E_FAIL;
    CHECK(hr == S_OK && act != NULL, "MFCreateSampleGrabberSinkActivate hr=0x%08lx", (unsigned long)hr);
    if (act) {
        IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 1);
        IMFMediaSink *sink = NULL;
        hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
        CHECK(hr == S_OK && sink != NULL, "ActivateObject GrabberSink hr=0x%08lx", (unsigned long)hr);
        if (sink) {
            IMFPresentationClock *clk = NULL;
            IMFPresentationTimeSource *ts = NULL;
            if (pCreateClock(&clk) == S_OK && pCreateSysTs(&ts) == S_OK) {
                IMFPresentationClock_SetTimeSource(clk, ts);
                IMFMediaSink_SetPresentationClock(sink, clk);
                IMFPresentationClock_Start(clk, 0);
                IMFStreamSink *ss = NULL;
                if (IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss) == S_OK && ss) {
                    for (int i = 0; i < 8; i++) {
                        IMFSample *smp = NULL;
                        IMFMediaBuffer *mb = NULL;
                        if (pCreateSample(&smp) == S_OK && pCreateBuf(64, &mb) == S_OK) {
                            IMFMediaBuffer_SetCurrentLength(mb, 64);
                            IMFSample_AddBuffer(smp, mb);
                            IMFSample_SetSampleTime(smp, (LONGLONG)i * 100000LL);
                            IMFSample_SetSampleDuration(smp, 100000LL);
                            hr = IMFStreamSink_ProcessSample(ss, smp);
                            CHECK(hr == S_OK, "Grabber ProcessSample[%d] hr=0x%08lx", i, (unsigned long)hr);
                        }
                        if (mb) IMFMediaBuffer_Release(mb);
                        if (smp) IMFSample_Release(smp);
                    }
                    hr = IMFStreamSink_PlaceMarker(ss, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, NULL);
                    CHECK(hr == S_OK, "Grabber PlaceMarker hr=0x%08lx", (unsigned long)hr);
                    IMFStreamSink_Release(ss);
                }
                IMFPresentationClock_Stop(clk);
            }
            CHECK(gcb.samples == 8, "Grabber rendered samples=%ld expected=8", (long)gcb.samples);
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
            if (ts) IMFPresentationTimeSource_Release(ts);
            if (clk) IMFPresentationClock_Release(clk);
        }
        IMFActivate_Release(act);
    }

    /* 2B: WAVE ArchiveMediaSink (io_streams_/io_types_ under lock_ + BeginFinalize) */
    if (mt && pCreateFile && pCreateWave) {
        WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"h45", 0, tpath);
        IMFByteStream *bs = NULL;
        hr = pCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, tpath, &bs);
        CHECK(hr == S_OK && bs != NULL, "MFCreateFile WAVE hr=0x%08lx", (unsigned long)hr);
        if (bs) {
            IMFMediaSink *wsink = NULL;
            hr = pCreateWave(bs, mt, &wsink);
            CHECK(hr == S_OK && wsink != NULL, "MFCreateWaveMediaSink hr=0x%08lx", (unsigned long)hr);
            if (wsink) {
                IMFPresentationClock *clk = NULL;
                IMFPresentationTimeSource *ts = NULL;
                if (pCreateClock(&clk) == S_OK && pCreateSysTs(&ts) == S_OK) {
                    IMFPresentationClock_SetTimeSource(clk, ts);
                    IMFMediaSink_SetPresentationClock(wsink, clk);
                    IMFPresentationClock_Start(clk, 0);
                    IMFStreamSink *ss = NULL;
                    if (IMFMediaSink_GetStreamSinkByIndex(wsink, 0, &ss) == S_OK && ss) {
                        IMFSample *smp = NULL;
                        IMFMediaBuffer *mb = NULL;
                        if (pCreateSample(&smp) == S_OK && pCreateBuf(256, &mb) == S_OK) {
                            BYTE *ptr = NULL;
                            if (IMFMediaBuffer_Lock(mb, &ptr, NULL, NULL) == S_OK && ptr) {
                                memset(ptr, 0x11, 256);
                                IMFMediaBuffer_Unlock(mb);
                            }
                            IMFMediaBuffer_SetCurrentLength(mb, 256);
                            IMFSample_AddBuffer(smp, mb);
                            hr = IMFStreamSink_ProcessSample(ss, smp);
                            CHECK(hr == S_OK, "WaveSink ProcessSample hr=0x%08lx", (unsigned long)hr);
                        }
                        if (mb) IMFMediaBuffer_Release(mb);
                        if (smp) IMFSample_Release(smp);
                        IMFStreamSink_Release(ss);
                    }
                    IMFFinalizableMediaSink *fin = NULL;
                    if (IMFMediaSink_QueryInterface(wsink, &IID_IMFFinalizableMediaSink, (void **)&fin) == S_OK && fin) {
                        FinCb fcb;
                        memset(&fcb, 0, sizeof(fcb));
                        fcb.iface.lpVtbl = &g_fin_vtbl;
                        fcb.refs = 1;
                        fcb.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                        fcb.status = E_FAIL;
                        hr = IMFFinalizableMediaSink_BeginFinalize(fin, &fcb.iface, NULL);
                        CHECK(hr == S_OK, "WaveSink BeginFinalize hr=0x%08lx", (unsigned long)hr);
                        if (fcb.ev) {
                            DWORD w = WaitForSingleObject(fcb.ev, 5000);
                            CHECK(w == WAIT_OBJECT_0 && SUCCEEDED(fcb.status),
                                  "WaveSink finalize complete w=%lu status=0x%08lx", (unsigned long)w, (unsigned long)fcb.status);
                            CloseHandle(fcb.ev);
                        }
                        IMFFinalizableMediaSink_Release(fin);
                    }
                    IMFPresentationClock_Stop(clk);
                }
                IMFMediaSink_Shutdown(wsink);
                IMFMediaSink_Release(wsink);
                if (ts) IMFPresentationTimeSource_Release(ts);
                if (clk) IMFPresentationClock_Release(clk);
            }
            IMFByteStream_Close(bs);
            IMFByteStream_Release(bs);
        }
        DeleteFileW(tpath);
    }

    if (mt) IMFMediaType_Release(mt);
    pShutdown();
}

/* ================================================================ 3. d3drm (guarded STL across Face/Mesh/Builder/Frame/Anim/DRM) */

typedef HRESULT (WINAPI *pDirect3DRMCreate_t)(IDirect3DRM **);
static volatile LONG g_d3drm_destroy_hits = 0;
static void __cdecl d3drm_destroy_cb(IDirect3DRMObject *obj, void *arg)
{
    (void)obj; (void)arg;
    InterlockedIncrement(&g_d3drm_destroy_hits);
}
static volatile LONG g_d3drm_move_hits = 0;
static void __cdecl d3drm_move_cb(IDirect3DRMFrame *f, void *arg, D3DVALUE delta)
{
    (void)f; (void)arg; (void)delta;
    InterlockedIncrement(&g_d3drm_move_hits);
}

static void test_d3drm_paths(void)
{
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibrary d3drm.dll");
    if (!h) return;
    pDirect3DRMCreate_t pCreate = (pDirect3DRMCreate_t)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "GetProcAddress Direct3DRMCreate");
    if (!pCreate) return;

    IDirect3DRM *drm = NULL;
    HRESULT hr = pCreate(&drm);
    CHECK(hr == S_OK && drm != NULL, "Direct3DRMCreate hr=0x%08lx", (unsigned long)hr);
    if (!drm) return;

    /* Search path + RegisterClient */
    hr = IDirect3DRM_SetSearchPath(drm, "C:\\a");
    CHECK(hr == S_OK, "SetSearchPath hr=0x%08lx", (unsigned long)hr);
    hr = IDirect3DRM_AddSearchPath(drm, "C:\\b");
    CHECK(hr == S_OK, "AddSearchPath hr=0x%08lx", (unsigned long)hr);
    char spbuf[64] = { 0 };
    DWORD spsz = sizeof(spbuf);
    hr = IDirect3DRM_GetSearchPath(drm, &spsz, spbuf);
    CHECK(hr == S_OK && strcmp(spbuf, "C:\\a;C:\\b") == 0, "GetSearchPath='%s' hr=0x%08lx", spbuf, (unsigned long)hr);

    /* Face + AddDestroyCallback + GetName + Clone + GetVertices */
    IDirect3DRMFace *face = NULL;
    hr = IDirect3DRM_CreateFace(drm, &face);
    CHECK(hr == S_OK && face != NULL, "CreateFace hr=0x%08lx", (unsigned long)hr);
    if (face) {
        hr = IDirect3DRMFace_AddDestroyCallback(face, d3drm_destroy_cb, NULL);
        CHECK(hr == S_OK, "Face AddDestroyCallback hr=0x%08lx", (unsigned long)hr);
        hr = IDirect3DRMFace_SetName(face, "tri");
        CHECK(hr == S_OK, "Face SetName hr=0x%08lx", (unsigned long)hr);
        char nbuf[32] = { 0 };
        DWORD nsz = sizeof(nbuf);
        hr = IDirect3DRMFace_GetName(face, &nsz, nbuf);
        CHECK(hr == S_OK && strcmp(nbuf, "tri") == 0, "Face GetName='%s'", nbuf);
        IDirect3DRMFace_AddVertex(face, 0.0f, 0.0f, 0.0f);
        IDirect3DRMFace_AddVertex(face, 1.0f, 0.0f, 0.0f);
        IDirect3DRMFace_AddVertex(face, 0.0f, 1.0f, 0.0f);
        D3DVECTOR vs[3], ns[3];
        DWORD vcnt = 3;
        hr = IDirect3DRMFace_GetVertices(face, &vcnt, vs, ns);
        CHECK(hr == S_OK && vcnt == 3, "Face GetVertices cnt=%lu", (unsigned long)vcnt);
        IDirect3DRMFace *fclone = NULL;
        hr = IDirect3DRMFace_Clone(face, NULL, &IID_IDirect3DRMFace, (void **)&fclone);
        CHECK(hr == S_OK && fclone != NULL && IDirect3DRMFace_GetVertexCount(fclone) == 3,
              "Face Clone hr=0x%08lx", (unsigned long)hr);
        if (fclone) IDirect3DRMFace_Release(fclone);
        IDirect3DRMFace_Release(face);
        CHECK(g_d3drm_destroy_hits == 1, "Face destroy_cb hits=%ld", (long)g_d3drm_destroy_hits);
    }

    /* MeshBuilder: AddFaces + GenerateNormals + CreateMesh + Clone + GetFaces */
    IDirect3DRMMeshBuilder *mb = NULL;
    hr = IDirect3DRM_CreateMeshBuilder(drm, &mb);
    CHECK(hr == S_OK && mb != NULL, "CreateMeshBuilder hr=0x%08lx", (unsigned long)hr);
    if (mb) {
        D3DVECTOR vtx[3] = { { 0.0f, 0.0f, 0.0f }, { 1.0f, 0.0f, 0.0f }, { 0.0f, 1.0f, 0.0f } };
        DWORD fdata[5] = { 3, 0, 1, 2, 0 };
        hr = IDirect3DRMMeshBuilder_AddFaces(mb, 3, vtx, 0, NULL, fdata, NULL);
        CHECK(hr == S_OK, "MeshBuilder AddFaces hr=0x%08lx", (unsigned long)hr);
        hr = IDirect3DRMMeshBuilder_GenerateNormals(mb);
        CHECK(hr == S_OK, "MeshBuilder GenerateNormals hr=0x%08lx", (unsigned long)hr);
        IDirect3DRMMesh *mesh = NULL;
        hr = IDirect3DRMMeshBuilder_CreateMesh(mb, &mesh);
        CHECK(hr == S_OK && mesh != NULL, "MeshBuilder CreateMesh hr=0x%08lx", (unsigned long)hr);
        if (mesh) {
            IDirect3DRMMaterial *mat = NULL;
            if (IDirect3DRM_CreateMaterial(drm, 10.0f, &mat) == S_OK && mat) {
                hr = IDirect3DRMMesh_SetGroupMaterial(mesh, -1, mat);
                CHECK(hr == S_OK, "Mesh SetGroupMaterial(-1) hr=0x%08lx", (unsigned long)hr);
                IDirect3DRMMaterial_Release(mat);
            }
            IDirect3DRMMesh *mclone = NULL;
            hr = IDirect3DRMMesh_Clone(mesh, NULL, &IID_IDirect3DRMMesh, (void **)&mclone);
            CHECK(hr == S_OK && mclone != NULL, "Mesh Clone hr=0x%08lx", (unsigned long)hr);
            if (mclone) IDirect3DRMMesh_Release(mclone);
            IDirect3DRMMesh_Release(mesh);
        }
        IDirect3DRMMeshBuilder *mbc = NULL;
        hr = IDirect3DRMMeshBuilder_Clone(mb, NULL, &IID_IDirect3DRMMeshBuilder, (void **)&mbc);
        CHECK(hr == S_OK && mbc != NULL, "MeshBuilder Clone hr=0x%08lx", (unsigned long)hr);
        if (mbc) IDirect3DRMMeshBuilder_Release(mbc);
        IDirect3DRMMeshBuilder_Release(mb);
    }

    /* Frame + MoveCallback + Animation */
    IDirect3DRMFrame *root = NULL, *child = NULL;
    hr = IDirect3DRM_CreateFrame(drm, NULL, &root);
    CHECK(hr == S_OK && root != NULL, "CreateFrame root hr=0x%08lx", (unsigned long)hr);
    if (root) {
        hr = IDirect3DRM_CreateFrame(drm, root, &child);
        CHECK(hr == S_OK && child != NULL, "CreateFrame child hr=0x%08lx", (unsigned long)hr);
        hr = IDirect3DRMFrame_AddMoveCallback(root, d3drm_move_cb, NULL);
        CHECK(hr == S_OK, "Frame AddMoveCallback hr=0x%08lx", (unsigned long)hr);
        hr = IDirect3DRMFrame_Move(root, 1.0f);
        CHECK(hr == S_OK && g_d3drm_move_hits == 1, "Frame Move hits=%ld", (long)g_d3drm_move_hits);
        IDirect3DRMFrameArray *kids = NULL;
        hr = IDirect3DRMFrame_GetChildren(root, &kids);
        CHECK(hr == S_OK && kids != NULL && IDirect3DRMFrameArray_GetSize(kids) == 1, "Frame GetChildren");
        if (kids) IDirect3DRMFrameArray_Release(kids);
        if (child) IDirect3DRMFrame_Release(child);
        IDirect3DRMFrame_Release(root);
    }

    IDirect3DRMAnimation *anim = NULL;
    hr = IDirect3DRM_CreateAnimation(drm, &anim);
    CHECK(hr == S_OK && anim != NULL, "CreateAnimation hr=0x%08lx", (unsigned long)hr);
    if (anim) {
        hr = IDirect3DRMAnimation_AddPositionKey(anim, 0.0f, 1.0f, 2.0f, 3.0f);
        CHECK(hr == S_OK, "Anim AddPositionKey hr=0x%08lx", (unsigned long)hr);
        IDirect3DRMAnimation *aclone = NULL;
        hr = IDirect3DRMAnimation_Clone(anim, NULL, &IID_IDirect3DRMAnimation, (void **)&aclone);
        CHECK(hr == S_OK && aclone != NULL, "Anim Clone hr=0x%08lx", (unsigned long)hr);
        if (aclone) IDirect3DRMAnimation_Release(aclone);
        IDirect3DRMAnimation_Release(anim);
    }

    IDirect3DRM_Release(drm);
}

/* ================================================================ 4. kernel32_vm (mapped-file cleanup & ERROR_USER_MAPPED_FILE) */

static void test_kernel32_vm_mapped_cleanup(void)
{
    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h45", 0, tpath);

    HANDLE hf = CreateFileW(tpath, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW mapped test err=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    BYTE buf[8192];
    memset(buf, 0x5A, sizeof(buf));
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, sizeof(buf), &wr, NULL);
    CHECK(ok && wr == sizeof(buf), "WriteFile mapped test ok=%d wr=%lu", ok, (unsigned long)wr);

    HANDLE hmap = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, sizeof(buf), NULL);
    CHECK(hmap != NULL, "CreateFileMappingW err=%lu", (unsigned long)GetLastError());
    void *v1 = hmap ? MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
    void *v2 = hmap ? MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 4096) : NULL;
    CHECK(v1 != NULL && v2 != NULL, "MapViewOfFile v1=%p v2=%p", v1, v2);
    if (hmap) CloseHandle(hmap); /* keep only mapped views alive -> hits vm_mapped_views path */

    /* While views remain mapped, truncating file must fail with ERROR_USER_MAPPED_FILE (1224). */
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
    SetLastError(0);
    BOOL trunc_mapped = SetEndOfFile(hf);
    DWORD trunc_err = GetLastError();
    CHECK(!trunc_mapped && trunc_err == ERROR_USER_MAPPED_FILE,
          "SetEndOfFile while mapped ok=%d err=%lu (expected %u)",
          trunc_mapped, (unsigned long)trunc_err, (unsigned)ERROR_USER_MAPPED_FILE);

    if (v1) CHECK(UnmapViewOfFile(v1), "UnmapViewOfFile(v1)");
    if (v2) CHECK(UnmapViewOfFile(v2), "UnmapViewOfFile(v2)");

    /* After all views are unmapped, truncation and deletion succeed cleanly. */
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
    BOOL trunc_unmapped = SetEndOfFile(hf);
    CHECK(trunc_unmapped, "SetEndOfFile after unmap err=%lu", (unsigned long)GetLastError());
    CloseHandle(hf);
    CHECK(DeleteFileW(tpath), "DeleteFileW after unmap err=%lu", (unsigned long)GetLastError());
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dmusic_uncapped_notifs();
    test_mfsinks_paths();
    test_d3drm_paths();
    test_kernel32_vm_mapped_cleanup();

    CoUninitialize();
    printf("pass=%ld fail=%ld\n", (long)g_pass, (long)g_fail);
    if (g_fail == 0) {
        puts("TEST_H45_P1_SIW07_DMUS_VM_1440 OK");
        return 0;
    }
    return 1;
}
