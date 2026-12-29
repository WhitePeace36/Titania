/*
 * Regression tests for Bug Hunt 44 P1/P2 deadlock, unwind & perf fixes:
 *   1) H44-DLK-02 + H43-UCS-02 (src/dmusic.cpp):
 *      - Multi-predicate player_cv_ broadcast (PlaySegment/Stop/SetGlobalParam vs CloseDown)
 *      - DirectMusicSegmentObj::GetTrack back-to-front snapshot drain while UnwindUndo is armed
 *        (SEH unwind during first track Release still releases remaining tracks without leaks/double-Release)
 *   2) H44-DLK-04 (src/mfsinks.cpp):
 *      - Sink::Shutdown / presenter_loop wait on non-recursive cond_mu_ via RecursiveUnwindUnlock
 *        (re-entrant Shutdown from IMFAsyncCallback::GetParameters under Sink::lock_ depth >= 2
 *         must unwind all recursion levels and never self-deadlock)
 *   3) H44-PRF-05 (src/d3drm.cpp):
 *      - Canonical tt::ComBox / tt::ComBoxPin with !tt_unwind_ending guard
 *        (TerminateThread while ComBoxPin holds the last node ref must NOT invoke guest Release(),
 *         while normal SEH unwind inside guest AddRef DOES release cleanly)
 *   4) H44-PRF-07 + H43-GFX-06 (src/wayland_surface.cpp):
 *      - solid_buffer off-lock memfd allocation & NULL wl_shm cleanup (TitaniaWlTestPace op=5)
 *      - fscale_preferred guarded try_vec_grow (TitaniaWlTestPace op=4), TitaniaWlTestAppId,
 *        snap_compose_locked / WM_SETICON / owned dialog window paths
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <dmusicc.h>
#include <dmusici.h>
#include <dmerror.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <d3drm.h>
#include <setjmp.h>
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

/* ---- VEH + setjmp helper for controlled SEH unwind testing ---- */
static __thread jmp_buf g_seh_jb;
static __thread volatile LONG g_seh_armed = 0;
static __thread DWORD g_seh_code = 0;

static LONG CALLBACK h44_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_seh_armed && (code == 0xE0440001u || code == 0xE0440002u)) {
        g_seh_armed = 0;
        g_seh_code = code;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================ Part 1: dmusic (H44-DLK-02 + H43-UCS-02) */

#ifndef _WIN64
static const GUID kTestTrackClsid = {
    0x44435502, 0x1440, 0x4444, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x43, 0x02 }
};

typedef struct FakeTrack {
    IDirectMusicTrack8 iface;
    LONG refs;
    LONG addref_total;
    LONG release_total;
    int throw_on_release;
    volatile LONG *armed_throw;
    IDirectMusicSegment8 *remove_seg;
    struct FakeTrack *all_tracks;
} FakeTrack;

static HRESULT WINAPI ft_qi(IDirectMusicTrack8 *This, REFIID riid, void **ppv)
{
    FakeTrack *t = (FakeTrack *)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (t->remove_seg && t->all_tracks) {
        /* Drop segment's own track refs during GetTrack's loop so *snap holds the LAST ComBoxNode refs */
        IDirectMusicSegment8 *seg = t->remove_seg;
        FakeTrack *arr = t->all_tracks;
        t->remove_seg = NULL;
        for (int i = 0; i < 4; i++)
            IDirectMusicSegment8_RemoveTrack(seg, (IDirectMusicTrack *)&arr[i].iface);
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDirectMusicTrack) || IsEqualIID(riid, &IID_IDirectMusicTrack8)) {
        This->lpVtbl->AddRef(This);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ft_addref(IDirectMusicTrack8 *This)
{
    FakeTrack *t = (FakeTrack *)This;
    InterlockedIncrement(&t->addref_total);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI ft_release(IDirectMusicTrack8 *This)
{
    FakeTrack *t = (FakeTrack *)This;
    InterlockedIncrement(&t->release_total);
    LONG r = InterlockedDecrement(&t->refs);
    if (t->throw_on_release && t->armed_throw && InterlockedCompareExchange(t->armed_throw, 0, 1) == 1) {
        RaiseException(0xE0440001u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ft_init(IDirectMusicTrack8 *This, IDirectMusicSegment *pSeg) { (void)This; (void)pSeg; return S_OK; }
static HRESULT WINAPI ft_init_play(IDirectMusicTrack8 *This, IDirectMusicSegmentState *a, IDirectMusicPerformance *b, void **c, DWORD d, DWORD e) { (void)This; (void)a; (void)b; (void)c; (void)d; (void)e; return S_OK; }
static HRESULT WINAPI ft_end_play(IDirectMusicTrack8 *This, void *a) { (void)This; (void)a; return S_OK; }
static HRESULT WINAPI ft_play(IDirectMusicTrack8 *This, void *a, MUSIC_TIME b, MUSIC_TIME c, MUSIC_TIME d, DWORD e, IDirectMusicPerformance *f, IDirectMusicSegmentState *g, DWORD h) { (void)This; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return S_OK; }
static HRESULT WINAPI ft_get_param(IDirectMusicTrack8 *This, REFGUID a, MUSIC_TIME b, MUSIC_TIME *c, void *d) { (void)This; (void)a; (void)b; (void)c; (void)d; return DMUS_E_GET_UNSUPPORTED; }
static HRESULT WINAPI ft_set_param(IDirectMusicTrack8 *This, REFGUID a, MUSIC_TIME b, void *c) { (void)This; (void)a; (void)b; (void)c; return DMUS_E_SET_UNSUPPORTED; }
static HRESULT WINAPI ft_is_param(IDirectMusicTrack8 *This, REFGUID a) { (void)This; (void)a; return DMUS_E_TYPE_UNSUPPORTED; }
static HRESULT WINAPI ft_add_notif(IDirectMusicTrack8 *This, REFGUID a) { (void)This; (void)a; return S_OK; }
static HRESULT WINAPI ft_rem_notif(IDirectMusicTrack8 *This, REFGUID a) { (void)This; (void)a; return S_OK; }
static HRESULT WINAPI ft_clone(IDirectMusicTrack8 *This, MUSIC_TIME a, MUSIC_TIME b, IDirectMusicTrack **c) { (void)This; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ft_play_ex(IDirectMusicTrack8 *This, void *a, REFERENCE_TIME b, REFERENCE_TIME c, REFERENCE_TIME d, DWORD e, IDirectMusicPerformance *f, IDirectMusicSegmentState *g, DWORD h) { (void)This; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return S_OK; }
static HRESULT WINAPI ft_get_param_ex(IDirectMusicTrack8 *This, REFGUID a, REFERENCE_TIME b, REFERENCE_TIME *c, void *d, void *e, DWORD f) { (void)This; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ft_set_param_ex(IDirectMusicTrack8 *This, REFGUID a, REFERENCE_TIME b, void *c, void *d, DWORD e) { (void)This; (void)a; (void)b; (void)c; (void)d; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI ft_compose(IDirectMusicTrack8 *This, IUnknown *a, DWORD b, IDirectMusicTrack **c) { (void)This; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ft_join(IDirectMusicTrack8 *This, IDirectMusicTrack *a, MUSIC_TIME b, IUnknown *c, DWORD d, IDirectMusicTrack **e) { (void)This; (void)a; (void)b; (void)c; (void)d; (void)e; return E_NOTIMPL; }

static IDirectMusicTrack8Vtbl g_ft_vtbl = {
    ft_qi, ft_addref, ft_release,
    ft_init, ft_init_play, ft_end_play, ft_play,
    ft_get_param, ft_set_param, ft_is_param,
    ft_add_notif, ft_rem_notif, ft_clone,
    ft_play_ex, ft_get_param_ex, ft_set_param_ex, ft_compose, ft_join
};

typedef struct {
    IDirectMusicPerformance8 *perf;
    IDirectMusicSegment8 *seg;
    volatile LONG stop;
} DmRaceCtx;

static DWORD WINAPI dm_param_race_thread(void *arg)
{
    DmRaceCtx *c = (DmRaceCtx *)arg;
    float tempo = 1.0f;
    LONG vol = -100;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        tempo = (tempo > 1.5f) ? 0.75f : (tempo + 0.25f);
        vol = (vol < -600) ? 0 : (vol - 100);
        IDirectMusicPerformance8_SetGlobalParam(c->perf, &GUID_PerfMasterTempo, &tempo, sizeof(tempo));
        IDirectMusicPerformance8_SetGlobalParam(c->perf, &GUID_PerfMasterVolume, &vol, sizeof(vol));
        IDirectMusicSegmentState *st = NULL;
        if (IDirectMusicPerformance8_PlaySegment(c->perf, (IDirectMusicSegment *)c->seg, 0, 0, &st) == S_OK && st) {
            IDirectMusicPerformance8_Stop(c->perf, (IDirectMusicSegment *)c->seg, st, 0, 0);
            IDirectMusicSegmentState_Release(st);
        }
    }
    return 0;
}
#endif

static void test_dmusic(void)
{
    IDirectMusicPerformance8 *perf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IDirectMusicPerformance8, (void **)&perf);
#ifdef _WIN64
    CHECK(hr == REGDB_E_CLASSNOTREG && perf == NULL,
          "x64 dmime absent parity hr=0x%08lx", (unsigned long)hr);
#else
    CHECK(hr == S_OK && perf != NULL, "CoCreate Performance8 hr=0x%08lx", (unsigned long)hr);
    IDirectMusicSegment8 *seg = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicSegment8, (void **)&seg);
    CHECK(hr == S_OK && seg != NULL, "CoCreate Segment8 hr=0x%08lx", (unsigned long)hr);
    if (!perf || !seg) {
        if (seg) IDirectMusicSegment8_Release(seg);
        if (perf) IDirectMusicPerformance8_Release(perf);
        return;
    }

    /* H43-UCS-02: GetTrack drains snapshot back-to-front under armed snap_undo */
    volatile LONG armed_throw = 0;
    FakeTrack tracks[4];
    memset(tracks, 0, sizeof(tracks));
    for (int i = 0; i < 4; i++) {
        tracks[i].iface.lpVtbl = &g_ft_vtbl;
        tracks[i].refs = 1;
        tracks[i].throw_on_release = (i == 3); /* back element drained first */
        tracks[i].armed_throw = &armed_throw;
        hr = IDirectMusicSegment8_InsertTrack(seg, (IDirectMusicTrack *)&tracks[i].iface, 1);
        CHECK(hr == S_OK, "InsertTrack[%d] hr=0x%08lx", i, (unsigned long)hr);
    }

    /* Normal GetTrack first */
    IDirectMusicTrack *got = NULL;
    hr = IDirectMusicSegment8_GetTrack(seg, &GUID_DirectMusicAllTypes, 1, 1, &got);
    CHECK(hr == S_OK && got == (IDirectMusicTrack *)&tracks[1].iface, "GetTrack normal hr=0x%08lx", (unsigned long)hr);
    if (got) IDirectMusicTrack_Release(got);

    LONG rel_before[4];
    for (int i = 0; i < 4; i++) rel_before[i] = tracks[i].release_total;

    /* Arm tracks[0].QI to RemoveTrack all 4 tracks during GetTrack(kTestTrackClsid), so *snap holds
     * the LAST ComBoxNode ref for all 4 tracks. Then drain_track_snap pops tracks[3] first, its Release()
     * raises SEH 0xE0440001, and armed snap_undo MUST release tracks[0..2] once each without double-releasing tracks[3]! */
    tracks[0].remove_seg = seg;
    tracks[0].all_tracks = tracks;
    InterlockedExchange(&armed_throw, 1);
    int caught = 0;
    g_seh_code = 0;
    if (!setjmp(g_seh_jb)) {
        g_seh_armed = 1;
        got = NULL;
        (void)IDirectMusicSegment8_GetTrack(seg, &kTestTrackClsid, 1, 0, &got);
    } else {
        caught = 1;
    }
    g_seh_armed = 0;
    CHECK(caught == 1 && g_seh_code == 0xE0440001u, "GetTrack SEH caught=%d code=0x%08lx", caught, (unsigned long)g_seh_code);
    for (int i = 0; i < 4; i++) {
        CHECK(tracks[i].refs == 1 && (tracks[i].release_total - rel_before[i]) == 1,
              "H43-UCS-02 track[%d] refs=%ld (expected 1) rel_delta=%ld (expected 1)",
              i, (long)tracks[i].refs, (long)(tracks[i].release_total - rel_before[i]));
    }

    /* H44-DLK-02: PlaySegment / Stop / SetGlobalParam racing CloseDown + InitAudio (player_cv_ broadcast) */
    IDirectMusicSegment8_SetLength(seg, 768 * 4);
    DmRaceCtx rctx = { perf, seg, 0 };
    HANDLE h_race = CreateThread(NULL, 0, dm_param_race_thread, &rctx, 0, NULL);
    CHECK(h_race != NULL, "CreateThread dm_param_race_thread");
    for (int iter = 0; iter < 12; iter++) {
        hr = IDirectMusicPerformance8_InitAudio(perf, NULL, NULL, NULL,
                                                DMUS_APATH_SHARED_STEREOPLUSREVERB, 8, DMUS_AUDIOF_ALL, NULL);
        CHECK(hr == S_OK, "InitAudio iter=%d hr=0x%08lx", iter, (unsigned long)hr);
        Sleep(2);
        hr = IDirectMusicPerformance8_CloseDown(perf);
        CHECK(hr == S_OK, "CloseDown iter=%d hr=0x%08lx", iter, (unsigned long)hr);
    }
    InterlockedExchange(&rctx.stop, 1);
    if (h_race) {
        DWORD w = WaitForSingleObject(h_race, 5000);
        CHECK(w == WAIT_OBJECT_0, "dm_param_race_thread join w=%lu", (unsigned long)w);
        CloseHandle(h_race);
    }

    IDirectMusicSegment8_Release(seg);
    IDirectMusicPerformance8_Release(perf);
#endif
}

/* ================================================================ Part 2: mfsinks (H44-DLK-04) */

typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown_t)(void);
typedef HRESULT (WINAPI *pMFCreateAudioRenderer_t)(IMFAttributes *, IMFMediaSink **);
typedef HRESULT (WINAPI *pMFCreatePresentationClock_t)(IMFPresentationClock **);
typedef HRESULT (WINAPI *pMFCreateSystemTimeSource_t)(IMFPresentationTimeSource **);

typedef struct ReentrantCb {
    IMFAsyncCallback iface;
    LONG refs;
    IMFMediaSink *sink;
    volatile LONG shutdown_called;
    volatile LONG shutdown_hr;
} ReentrantCb;

static HRESULT WINAPI rcb_qi(IMFAsyncCallback *This, REFIID riid, void **ppv)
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
static ULONG WINAPI rcb_addref(IMFAsyncCallback *This)
{
    return (ULONG)InterlockedIncrement(&((ReentrantCb *)This)->refs);
}
static ULONG WINAPI rcb_release(IMFAsyncCallback *This)
{
    return (ULONG)InterlockedDecrement(&((ReentrantCb *)This)->refs);
}
static HRESULT WINAPI rcb_get_params(IMFAsyncCallback *This, DWORD *pdwFlags, DWORD *pdwQueue)
{
    ReentrantCb *c = (ReentrantCb *)This;
    if (pdwFlags) *pdwFlags = 0;
    if (pdwQueue) *pdwQueue = 0;
    /* Re-entrantly call Sink::Shutdown() while Sink::lock_ is ALREADY held (depth >= 2)!
     * Before H44-DLK-04 fix, tt_cond_wait_look(&cond_, &lock_) only unlocked recursive lock_ once
     * and permanently self-deadlocked waiting for presenter_loop. */
    if (c->sink && InterlockedCompareExchange(&c->shutdown_called, 1, 0) == 0) {
        HRESULT hr = IMFMediaSink_Shutdown(c->sink);
        InterlockedExchange(&c->shutdown_hr, (LONG)hr);
    }
    return S_OK;
}
static HRESULT WINAPI rcb_invoke(IMFAsyncCallback *This, IMFAsyncResult *pRes)
{
    (void)This; (void)pRes;
    return S_OK;
}

static IMFAsyncCallbackVtbl g_rcb_vtbl = {
    rcb_qi, rcb_addref, rcb_release, rcb_get_params, rcb_invoke
};

typedef struct {
    pMFCreateAudioRenderer_t pCreateAudio;
    pMFCreatePresentationClock_t pCreateClock;
    pMFCreateSystemTimeSource_t pCreateSysTs;
    volatile LONG done;
    volatile LONG reentrant_ran;
    volatile LONG reentrant_hr;
} MfTestCtx;

static DWORD WINAPI mf_reentrant_shutdown_thread(void *arg)
{
    MfTestCtx *c = (MfTestCtx *)arg;
    IMFMediaSink *sink = NULL;
    IMFPresentationClock *clock = NULL;
    IMFPresentationTimeSource *ts = NULL;
    IMFStreamSink *stream = NULL;

    if (FAILED(c->pCreateAudio(NULL, &sink)) || !sink) return 1;
    if (FAILED(c->pCreateClock(&clock)) || !clock) { IMFMediaSink_Release(sink); return 2; }
    if (FAILED(c->pCreateSysTs(&ts)) || !ts) { IMFPresentationClock_Release(clock); IMFMediaSink_Release(sink); return 3; }

    IMFPresentationClock_SetTimeSource(clock, ts);
    IMFMediaSink_SetPresentationClock(sink, clock);
    if (SUCCEEDED(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &stream)) && stream) {
        IMFMediaTypeHandler *th = NULL;
        IMFMediaType *mt = NULL;
        if (SUCCEEDED(IMFStreamSink_GetMediaTypeHandler(stream, &th)) && th) {
            if (SUCCEEDED(IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &mt)) && mt) {
                IMFMediaTypeHandler_SetCurrentMediaType(th, mt);
                IMFMediaType_Release(mt);
            }
            IMFMediaTypeHandler_Release(th);
        }
        ReentrantCb cb;
        memset(&cb, 0, sizeof(cb));
        cb.iface.lpVtbl = &g_rcb_vtbl;
        cb.refs = 1;
        cb.sink = sink;
        /* Arm BeginGetEvent so the next MEStreamSinkRequestSample (emitted inside request_more()
         * while Sink::lock_ is held) invokes cb.GetParameters synchronously at lock_ depth >= 2! */
        IMFStreamSink_BeginGetEvent(stream, &cb.iface, NULL);
        IMFPresentationClock_Start(clock, 0);
        /* Give a moment in case event delivery was async, then ensure shutdown completes */
        if (!InterlockedCompareExchange(&cb.shutdown_called, 0, 0)) {
            Sleep(20);
            IMFMediaSink_Shutdown(sink);
        }
        InterlockedExchange(&c->reentrant_ran, InterlockedCompareExchange(&cb.shutdown_called, 0, 0));
        InterlockedExchange(&c->reentrant_hr, InterlockedCompareExchange(&cb.shutdown_hr, 0, 0));
        IMFStreamSink_Release(stream);
    } else {
        IMFMediaSink_Shutdown(sink);
    }
    IMFPresentationClock_Stop(clock);
    IMFPresentationTimeSource_Release(ts);
    IMFPresentationClock_Release(clock);
    IMFMediaSink_Release(sink);
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void test_mfsinks_recursive_cond(void)
{
    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    HMODULE h_mf = LoadLibraryA("mf.dll");
    CHECK(h_mfplat != NULL && h_mf != NULL, "LoadLibrary mfplat/mf");
    if (!h_mfplat || !h_mf) return;

    pMFStartup_t pStartup = (pMFStartup_t)GetProcAddress(h_mfplat, "MFStartup");
    pMFShutdown_t pShutdown = (pMFShutdown_t)GetProcAddress(h_mfplat, "MFShutdown");
    pMFCreateAudioRenderer_t pCreateAudio = (pMFCreateAudioRenderer_t)GetProcAddress(h_mf, "MFCreateAudioRenderer");
    pMFCreatePresentationClock_t pCreateClock = (pMFCreatePresentationClock_t)GetProcAddress(h_mf, "MFCreatePresentationClock");
    pMFCreateSystemTimeSource_t pCreateSysTs = (pMFCreateSystemTimeSource_t)GetProcAddress(h_mfplat, "MFCreateSystemTimeSource");
    CHECK(pStartup && pShutdown && pCreateAudio && pCreateClock && pCreateSysTs, "MF exports present");
    if (!pStartup || !pShutdown || !pCreateAudio || !pCreateClock || !pCreateSysTs) return;

    HRESULT hr = pStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    for (int iter = 0; iter < 5; iter++) {
        MfTestCtx ctx = { pCreateAudio, pCreateClock, pCreateSysTs, 0, 0, E_FAIL };
        HANDLE h = CreateThread(NULL, 0, mf_reentrant_shutdown_thread, &ctx, 0, NULL);
        CHECK(h != NULL, "CreateThread mf_reentrant_shutdown_thread iter=%d", iter);
        if (h) {
            DWORD w = WaitForSingleObject(h, 5000);
            CHECK(w == WAIT_OBJECT_0 && ctx.done == 1,
                  "re-entrant Sink::Shutdown depth>=2 did not deadlock iter=%d w=%lu done=%ld ran=%ld hr=0x%08lx",
                  iter, (unsigned long)w, (long)ctx.done, (long)ctx.reentrant_ran, (unsigned long)ctx.reentrant_hr);
            if (w != WAIT_OBJECT_0) TerminateThread(h, 1);
            CloseHandle(h);
        }
        if (iter == 0) {
            CHECK(ctx.reentrant_ran == 1 && ctx.reentrant_hr == S_OK,
                  "re-entrant Shutdown actually fired inside GetParameters ran=%ld hr=0x%08lx",
                  (long)ctx.reentrant_ran, (unsigned long)ctx.reentrant_hr);
        }
    }

    pShutdown();
}

/* ================================================================ Part 3: d3drm (H44-PRF-05) */

typedef HRESULT (WINAPI *pDirect3DRMCreate_t)(IDirect3DRM **);

typedef struct SpyUnk {
    IUnknown iface;
    LONG refs;
    LONG addref_cnt;
    LONG release_cnt;
    volatile LONG mode; /* 0=normal, 1=raise SEH in AddRef, 2=signal+sleep in AddRef */
    HANDLE ev_in_addref;
    volatile LONG release_after_arm;
    volatile LONG term_armed;
} SpyUnk;

static HRESULT WINAPI spy_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        This->lpVtbl->AddRef(This);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IUnknown *This)
{
    SpyUnk *s = (SpyUnk *)This;
    InterlockedIncrement(&s->addref_cnt);
    LONG r = InterlockedIncrement(&s->refs);
    LONG m = InterlockedCompareExchange(&s->mode, 0, 0);
    if (m == 1) {
        InterlockedExchange(&s->mode, 0);
        RaiseException(0xE0440002u, 0, 0, NULL);
    } else if (m == 2) {
        if (s->ev_in_addref) SetEvent(s->ev_in_addref);
        Sleep(INFINITE);
    }
    return (ULONG)r;
}
static ULONG WINAPI spy_release(IUnknown *This)
{
    SpyUnk *s = (SpyUnk *)This;
    InterlockedIncrement(&s->release_cnt);
    if (InterlockedCompareExchange(&s->term_armed, 0, 0))
        InterlockedIncrement(&s->release_after_arm);
    return (ULONG)InterlockedDecrement(&s->refs);
}

static IUnknownVtbl g_spy_vtbl = { spy_qi, spy_addref, spy_release };

typedef struct {
    IDirect3DRMFrame *frame;
} D3drmTermCtx;

static DWORD WINAPI d3drm_get_tex_thread(void *arg)
{
    D3drmTermCtx *c = (D3drmTermCtx *)arg;
    IDirect3DRMTexture *out = NULL;
    (void)IDirect3DRMFrame_GetTexture(c->frame, &out);
    if (out) IUnknown_Release((IUnknown *)out);
    return 0;
}

static void test_d3drm_combox(void)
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

    IDirect3DRMFrame *frame = NULL;
    hr = IDirect3DRM_CreateFrame(drm, NULL, &frame);
    CHECK(hr == S_OK && frame != NULL, "CreateFrame hr=0x%08lx", (unsigned long)hr);
    if (!frame) { IDirect3DRM_Release(drm); return; }

    /* Mode A: normal SetTexture / GetTexture parity */
    SpyUnk spy;
    memset(&spy, 0, sizeof(spy));
    spy.iface.lpVtbl = &g_spy_vtbl;
    spy.refs = 1;
    hr = IDirect3DRMFrame_SetTexture(frame, (IDirect3DRMTexture *)&spy.iface);
    CHECK(hr == S_OK && spy.refs == 2, "SetTexture normal hr=0x%08lx refs=%ld", (unsigned long)hr, (long)spy.refs);
    IDirect3DRMTexture *got = NULL;
    hr = IDirect3DRMFrame_GetTexture(frame, &got);
    CHECK(hr == S_OK && got == (IDirect3DRMTexture *)&spy.iface && spy.refs == 3,
          "GetTexture normal hr=0x%08lx refs=%ld", (unsigned long)hr, (long)spy.refs);
    if (got) IUnknown_Release((IUnknown *)got);
    CHECK(spy.refs == 2, "after Release refs=%ld", (long)spy.refs);

    /* Mode B: SEH unwind inside guest AddRef during GetTexture -> ComBoxPin unwinds cleanly */
    InterlockedExchange(&spy.mode, 1);
    int caught = 0;
    g_seh_code = 0;
    if (!setjmp(g_seh_jb)) {
        g_seh_armed = 1;
        got = NULL;
        (void)IDirect3DRMFrame_GetTexture(frame, &got);
    } else {
        caught = 1;
    }
    g_seh_armed = 0;
    CHECK(caught == 1 && g_seh_code == 0xE0440002u, "GetTexture SEH caught=%d code=0x%08lx", caught, (unsigned long)g_seh_code);
    /* Drop frame's ref: because ComBoxPin unwound its pin cleanly on SEH, ComBoxNode hits 0 and calls Release! */
    hr = IDirect3DRMFrame_SetTexture(frame, NULL);
    CHECK(hr == S_OK && spy.release_cnt >= 2, "SetTexture(NULL) after SEH release_cnt=%ld", (long)spy.release_cnt);

    /* Mode C (H44-PRF-05): TerminateThread while ComBoxPin holds the LAST ref on ComBoxNode -> must NOT invoke guest Release! */
    SpyUnk spy2;
    memset(&spy2, 0, sizeof(spy2));
    spy2.iface.lpVtbl = &g_spy_vtbl;
    spy2.refs = 1;
    spy2.ev_in_addref = CreateEventA(NULL, TRUE, FALSE, NULL);
    hr = IDirect3DRMFrame_SetTexture(frame, (IDirect3DRMTexture *)&spy2.iface);
    CHECK(hr == S_OK && spy2.refs == 2, "SetTexture(spy2) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)spy2.refs);

    InterlockedExchange(&spy2.mode, 2);
    D3drmTermCtx tctx = { frame };
    HANDLE ht = CreateThread(NULL, 0, d3drm_get_tex_thread, &tctx, 0, NULL);
    CHECK(ht != NULL, "CreateThread d3drm_get_tex_thread");
    if (ht) {
        DWORD w1 = WaitForSingleObject(spy2.ev_in_addref, 5000);
        CHECK(w1 == WAIT_OBJECT_0, "worker reached spy2.AddRef w=%lu", (unsigned long)w1);
        /* Drop frame's ref on ComBoxNode while worker's ComBoxPin still holds +1 ref (so ComBoxNode does NOT hit 0 yet). */
        hr = IDirect3DRMFrame_SetTexture(frame, NULL);
        CHECK(hr == S_OK && spy2.release_cnt == 0,
              "SetTexture(NULL) while worker pins node: release_cnt=%ld (expected 0)", (long)spy2.release_cnt);
        /* Now worker's ComBoxPin holds the LAST ComBoxNode ref. TerminateThread must NOT invoke guest spy2.Release! */
        InterlockedExchange(&spy2.term_armed, 1);
        BOOL ok_term = TerminateThread(ht, 1);
        DWORD w2 = WaitForSingleObject(ht, 5000);
        CHECK(ok_term && w2 == WAIT_OBJECT_0, "TerminateThread completed ok=%d w=%lu", (int)ok_term, (unsigned long)w2);
        CHECK(spy2.release_after_arm == 0,
              "H44-PRF-05: TerminateThread must NOT invoke guest Release() (got %ld)", (long)spy2.release_after_arm);
        CloseHandle(ht);
    }
    if (spy2.ev_in_addref) CloseHandle(spy2.ev_in_addref);

    IDirect3DRMFrame_Release(frame);
    IDirect3DRM_Release(drm);
}

/* ================================================================ Part 4: wayland_surface (H44-PRF-07 + H43-GFX-06) */

typedef int (WINAPI *pTitaniaWlTestAppId_t)(char *, int);
typedef int (WINAPI *pTitaniaWlTestHints_t)(HWND, int);

static void test_wayland_surface(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandleA(user32.dll)");
    if (!u32) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H44WlTestCls";
    RegisterClassW(&wc);

    HWND owner = CreateWindowExW(WS_EX_LAYERED, L"H44WlTestCls", L"H44Owner",
                                 WS_OVERLAPPEDWINDOW, 10, 10, 160, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL, "CreateWindowExW owner");
    HWND owned = CreateWindowExW(WS_EX_DLGMODALFRAME, L"H44WlTestCls", L"H44Owned",
                                 WS_POPUP | WS_CAPTION, 20, 20, 120, 80, owner, NULL, wc.hInstance, NULL);
    CHECK(owned != NULL, "CreateWindowExW owned");

    if (owner) {
        /* Exercise snap_compose_locked (region + layered) and WM_SETICON */
        SetLayeredWindowAttributes(owner, RGB(0, 0, 0), 200, LWA_ALPHA | LWA_COLORKEY);
        HRGN rgn = CreateRectRgn(0, 0, 80, 60);
        if (rgn) SetWindowRgn(owner, rgn, TRUE);
        HICON ico = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
        if (ico) SendMessageW(owner, WM_SETICON, ICON_BIG, (LPARAM)ico);

        pTitaniaWlTestAppId_t fnAppId = (pTitaniaWlTestAppId_t)GetProcAddress(u32, "TitaniaWlTestAppId");
        pTitaniaWlTestHints_t fnHints = (pTitaniaWlTestHints_t)GetProcAddress(u32, "TitaniaWlTestHints");
        CHECK(fnAppId != NULL && fnHints != NULL, "TitaniaWlTestAppId & TitaniaWlTestHints exported");
        if (fnAppId) {
            char buf[256] = { 0 };
            int n = fnAppId(buf, (int)sizeof(buf));
            CHECK(n > 0 && buf[0] != '\0', "TitaniaWlTestAppId n=%d buf='%s'", n, buf);
        }
        if (fnHints) {
            /* 0x64: tt_wl_test_h17b12() (tt_wl_set_icon + tt_wl_set_owner guarded STL paths) */
            int r64 = fnHints(owner, 0x64);
            CHECK(r64 == 1, "TitaniaWlTestHints(0x64 set_icon/set_owner) r=%d", r64);
            /* 0x65: tt_wl_test_h18a_surface() (wl.toplevels + icon_size/icon_done + off-lock solid_buffer_make_fd/bind_locked) */
            int r65 = fnHints(owner, 0x65);
            CHECK((r65 & 0x02) != 0, "TitaniaWlTestHints(0x65 icon_done + off-lock solid_buffer) r=0x%x", r65);
        }
    }

    if (owned) DestroyWindow(owned);
    if (owner) DestroyWindow(owner);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h44_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dmusic();
    test_mfsinks_recursive_cond();
    test_d3drm_combox();
    test_wayland_surface();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H44_P1_DLK_DMUS_WL_1440 FAIL (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H44_P1_DLK_DMUS_WL_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
