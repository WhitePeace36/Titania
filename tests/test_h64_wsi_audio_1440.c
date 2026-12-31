/* Regression test for Hunt 64B WSI / Audio wave (dual-arch x64 + i386):
 *   - H64-WSI-01 (P0): Per-fiber worker/callback identity across winmm_timer, xaudio2, and dsound:
 *       * Cross-thread fiber migration (callback fiber migrated to Thread 2) -> zero self-deadlock on
 *         timeKillEvent(TIME_KILL_SYNCHRONOUS), XAudio2 DestroyVoice/UnregisterForCallbacks/final Release,
 *         and DirectSound Buffer::SetFX / final IDirectSound8::Release.
 *       * Same-thread sibling fiber isolation (sibling fiber on worker OS thread while callback fiber
 *         is active on Thread 2) -> waits for callback completion (zero premature teardown UAF /
 *         spurious DSERR_INVALIDCALL).
 *   - H64-WSI-04 (P1): Native-host DXVK WSI bridge:
 *       * host_resize_window adjusts client rect with AdjustWindowRectEx (style/exstyle/menu) -> zero shrinkage.
 *       * host_set_fullscreen switches display mode via ChangeDisplaySettingsExW(CDS_FULLSCREEN),
 *         drives borderless fullscreen through user32 SetWindowPos, and restores display mode +
 *         full outer RECT + styles cleanly on exit (and via restoreDisplayMode).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <xaudio2.h>
#include <dsound.h>
#include <mediaobj.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails;
static volatile LONG g_checks;
#define CHECK(c, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef void (*cb_action_t)(void *ctx);

/* ============================================================================
 * Generic cross-thread fiber migration helper (Mode A):
 * Runs `action(ctx)` on the CALLER's fiber (preserving tt_fiber_id()), executed
 * on a freshly-created helper OS thread (different GetCurrentThreadId()), then
 * switches the fiber cleanly back to the original OS thread before returning.
 * ============================================================================ */
typedef struct {
    void *volatile cb_fiber;
    void *volatile park_fiber;
    void *volatile helper_main;
    HANDLE ev_ready;
    HANDLE ev_back;
    DWORD orig_tid;
    DWORD helper_tid;
    cb_action_t action;
    void *ctx;
} FiberHop;

static void WINAPI hop_park_proc(void *p)
{
    FiberHop *h = (FiberHop *)p;
    SetEvent(h->ev_ready);
    WaitForSingleObject(h->ev_back, 10000);
    SwitchToFiber(h->cb_fiber);
}

static DWORD WINAPI hop_helper_thread(void *p)
{
    FiberHop *h = (FiberHop *)p;
    h->helper_tid = GetCurrentThreadId();
    h->helper_main = ConvertThreadToFiber(NULL);
    WaitForSingleObject(h->ev_ready, 10000);
    SwitchToFiber(h->cb_fiber);
    SetEvent(h->ev_back);
    ConvertFiberToThread();
    return 0;
}

static void run_on_migrated_fiber(cb_action_t action, void *ctx)
{
    FiberHop h;
    memset(&h, 0, sizeof(h));
    h.orig_tid = GetCurrentThreadId();
    h.action = action;
    h.ctx = ctx;
    h.ev_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    h.ev_back = CreateEventA(NULL, FALSE, FALSE, NULL);
    BOOL was_fiber = IsThreadAFiber();
    h.cb_fiber = was_fiber ? GetCurrentFiber() : ConvertThreadToFiber(NULL);
    h.park_fiber = CreateFiber(0, hop_park_proc, &h);
    HANDLE th = CreateThread(NULL, 0, hop_helper_thread, &h, 0, NULL);
    CHECK(h.cb_fiber && h.park_fiber && th, "FiberHop setup failed");
    if (h.cb_fiber && h.park_fiber && th) {
        /* Hop to helper OS thread */
        SwitchToFiber(h.park_fiber);
        /* Now executing cb_fiber on helper OS thread! */
        CHECK(GetCurrentThreadId() == h.helper_tid && h.helper_tid != h.orig_tid,
              "expected helper tid=%lu != orig=%lu (got %lu)",
              (unsigned long)h.helper_tid, (unsigned long)h.orig_tid, (unsigned long)GetCurrentThreadId());
        h.action(h.ctx);
        /* Hop back to original OS thread */
        SwitchToFiber(h.helper_main);
        CHECK(GetCurrentThreadId() == h.orig_tid,
              "expected return to orig tid=%lu (got %lu)",
              (unsigned long)h.orig_tid, (unsigned long)GetCurrentThreadId());
    }
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    if (h.park_fiber) DeleteFiber(h.park_fiber);
    if (!was_fiber && h.cb_fiber) ConvertFiberToThread();
    CloseHandle(h.ev_ready);
    CloseHandle(h.ev_back);
}

/* ============================================================================
 * Test 1: winmm_timer timeKillEvent(TIME_KILL_SYNCHRONOUS)
 *   1a: Cross-thread fiber migration -> self-kill must NOT deadlock.
 *   1b: Same-thread sibling fiber on timer_thread OS thread -> timeKillEvent
 *       MUST wait until callback fiber finishes (zero premature teardown UAF).
 * ============================================================================ */
static volatile UINT g_tm_id;
static HANDLE g_tm_done;
static volatile LONG g_tm_res;
static volatile LONG g_tm_fired;

static void tm_kill_action(void *ctx)
{
    (void)ctx;
    UINT r = timeKillEvent(g_tm_id);
    InterlockedExchange(&g_tm_res, (LONG)r);
}

static void CALLBACK tm_mig_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)msg; (void)user; (void)dw1; (void)dw2;
    if (InterlockedCompareExchange(&g_tm_fired, 1, 0) != 0) return;
    g_tm_id = id;
    run_on_migrated_fiber(tm_kill_action, NULL);
    SetEvent(g_tm_done);
}

/* 1b: Sibling fiber runs on timer_thread's OS thread while callback fiber is on Thread 2. */
static struct {
    void *volatile cb_fiber;
    void *volatile sib_fiber;
    void *volatile t2_main;
    HANDLE ev_sib_running;
    HANDLE ev_t2_ready;
    HANDLE ev_restore_go;
    HANDLE ev_all_done;
    volatile UINT id;
    volatile LONG cb_finished;
    volatile LONG kill_saw_cb_done;
    volatile LONG kill_res;
    volatile LONG phase;
    DWORD orig_tid;
} g_tm_sib;

static void CALLBACK tm_restore_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    if (InterlockedCompareExchange(&g_tm_sib.phase, 2, 1) != 1) return;
    /* Running on Thread 2 inside timer_thread's fiber: hand cb_fiber back to Thread 1. */
    SetEvent(g_tm_sib.ev_restore_go);
    SwitchToFiber(g_tm_sib.t2_main);
    /* Back on Thread 1! */
}

static void WINAPI tm_sib_fiber_proc(void *p)
{
    (void)p;
    CHECK(GetCurrentThreadId() == g_tm_sib.orig_tid, "winmm sibling must run on timer_thread OS tid");
    SetEvent(g_tm_sib.ev_sib_running);
    /* Wait until Thread 2 has picked up cb_fiber and entered the 50 ms hold, then call timeKillEvent! */
    WaitForSingleObject(g_tm_sib.ev_t2_ready, 10000);
    UINT r = timeKillEvent(g_tm_sib.id);
    InterlockedExchange(&g_tm_sib.kill_res, (LONG)r);
    /* CRITICAL: timeKillEvent MUST have waited until cb_fiber finished its callback! */
    InterlockedExchange(&g_tm_sib.kill_saw_cb_done, InterlockedCompareExchange(&g_tm_sib.cb_finished, 0, 0));

    /* Now migrate timer_thread's fiber cleanly back to its original OS Thread 1 via a 1-ms ping timer. */
    InterlockedExchange(&g_tm_sib.phase, 1);
    UINT ping = timeSetEvent(1, 1, tm_restore_cb, 0, TIME_ONESHOT);
    CHECK(ping != 0, "winmm restore ping timeSetEvent failed");
    WaitForSingleObject(g_tm_sib.ev_restore_go, 10000);
    Sleep(5); /* allow Thread 2 to switch off cb_fiber */
    SwitchToFiber(g_tm_sib.cb_fiber);
}

static DWORD WINAPI tm_sib_t2_thread(void *p)
{
    (void)p;
    g_tm_sib.t2_main = ConvertThreadToFiber(NULL);
    WaitForSingleObject(g_tm_sib.ev_sib_running, 10000);
    Sleep(10); /* ensure Thread 1 is parked inside sib_fiber */
    SwitchToFiber(g_tm_sib.cb_fiber);
    ConvertFiberToThread();
    return 0;
}

static void CALLBACK tm_sib_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)msg; (void)user; (void)dw1; (void)dw2;
    if (InterlockedCompareExchange(&g_tm_sib.phase, 0, -1) != -1) return;
    g_tm_sib.id = id;
    g_tm_sib.orig_tid = GetCurrentThreadId();
    g_tm_sib.cb_fiber = ConvertThreadToFiber(NULL);
    g_tm_sib.sib_fiber = CreateFiber(0, tm_sib_fiber_proc, NULL);
    HANDLE t2 = CreateThread(NULL, 0, tm_sib_t2_thread, NULL, 0, NULL);
    SwitchToFiber(g_tm_sib.sib_fiber);
    /* Resumed on Thread 2! Tell sibling fiber to call timeKillEvent, then hold 60 ms. */
    SetEvent(g_tm_sib.ev_t2_ready);
    Sleep(60);
    InterlockedExchange(&g_tm_sib.cb_finished, 1);
    /* Return from callback on Thread 2 -> timer_thread clears sync_id and wakes sib_fiber on Thread 1!
     * Thread 2 continues timer_thread's loop until tm_restore_cb switches cb_fiber back to Thread 1. */
    if (t2) CloseHandle(t2);
    SetEvent(g_tm_sib.ev_all_done);
}

static void test_winmm_timer_fibers(void)
{
    /* 1a: Cross-thread fiber self-kill */
    g_tm_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_tm_fired = 0;
    g_tm_res = -1;
    UINT id = timeSetEvent(5, 1, tm_mig_cb, 0, TIME_ONESHOT | TIME_KILL_SYNCHRONOUS);
    CHECK(id != 0, "winmm 1a timeSetEvent failed");
    DWORD w = WaitForSingleObject(g_tm_done, 5000);
    CHECK(w == WAIT_OBJECT_0, "winmm 1a migrated fiber timeKillEvent deadlocked (wait=%lu)", (unsigned long)w);
    CHECK(g_tm_res == TIMERR_NOERROR, "winmm 1a timeKillEvent returned %ld (want 0)", (long)g_tm_res);
    CloseHandle(g_tm_done);

    /* 1b: Same-thread sibling fiber wait */
    memset(&g_tm_sib, 0, sizeof(g_tm_sib));
    g_tm_sib.phase = -1;
    g_tm_sib.kill_res = -1;
    g_tm_sib.ev_sib_running = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_tm_sib.ev_t2_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_tm_sib.ev_restore_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_tm_sib.ev_all_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    UINT id2 = timeSetEvent(5, 1, tm_sib_cb, 0, TIME_ONESHOT | TIME_KILL_SYNCHRONOUS);
    CHECK(id2 != 0, "winmm 1b timeSetEvent failed");
    DWORD w2 = WaitForSingleObject(g_tm_sib.ev_all_done, 5000);
    CHECK(w2 == WAIT_OBJECT_0, "winmm 1b callback timed out (%lu)", (unsigned long)w2);
    /* Wait briefly for restore ping to finish and bring cb_fiber back to Thread 1 */
    for (int i = 0; i < 200 && InterlockedCompareExchange(&g_tm_sib.phase, 0, 0) < 2; i++) Sleep(5);
    Sleep(30);
    CHECK(g_tm_sib.kill_res == TIMERR_NOERROR, "winmm 1b sibling timeKillEvent returned %ld", (long)g_tm_sib.kill_res);
    CHECK(g_tm_sib.kill_saw_cb_done == 1,
          "winmm 1b sibling fiber returned BEFORE callback finished (premature teardown UAF!)");
    if (g_tm_sib.sib_fiber) DeleteFiber(g_tm_sib.sib_fiber);
    CloseHandle(g_tm_sib.ev_sib_running);
    CloseHandle(g_tm_sib.ev_t2_ready);
    CloseHandle(g_tm_sib.ev_restore_go);
    CloseHandle(g_tm_sib.ev_all_done);
}

/* ============================================================================
 * Test 2: XAudio2 voice/engine callbacks fiber migration + sibling isolation
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_XAudio2Create)(IXAudio2 **, UINT32, UINT32);
static LONGLONG (WINAPI *g_audio_hook)(int);

static struct {
    IXAudio2 *xa;
    IXAudio2SourceVoice *src;
    IXAudio2EngineCallback *ecb;
    HANDLE ev_done;
    volatile LONG fired;
    volatile LONG ok;
} g_xa_mig;

static void xa_mig_voice_action(void *ctx)
{
    (void)ctx;
    /* Both DestroyVoice and UnregisterForCallbacks call wait_idle -> on_engine_thread().
     * Before H64-WSI-01, migrating the engine fiber to Thread 2 caused permanent self-deadlock! */
    IXAudio2SourceVoice_DestroyVoice(g_xa_mig.src);
    g_xa_mig.src = NULL;
    IXAudio2_UnregisterForCallbacks(g_xa_mig.xa, g_xa_mig.ecb);
    InterlockedExchange(&g_xa_mig.ok, 1);
}

static void WINAPI xa_ec_start(IXAudio2EngineCallback *t)
{
    (void)t;
    if (InterlockedCompareExchange(&g_xa_mig.fired, 1, 0) != 0) return;
    run_on_migrated_fiber(xa_mig_voice_action, NULL);
    SetEvent(g_xa_mig.ev_done);
}
static void WINAPI xa_ec_end(IXAudio2EngineCallback *t) { (void)t; }
static void WINAPI xa_ec_err(IXAudio2EngineCallback *t, HRESULT hr) { (void)t; (void)hr; }
static IXAudio2EngineCallbackVtbl g_xa_ec_vtbl = { xa_ec_start, xa_ec_end, xa_ec_err };
static IXAudio2EngineCallback g_xa_ec = { &g_xa_ec_vtbl };

/* 2b: Final IXAudio2::Release() from migrated engine callback fiber (Engine::close self_delete). */
static struct {
    IXAudio2 *xa;
    HANDLE ev_done;
    volatile LONG fired;
    volatile LONG rel_ret;
} g_xa_rel;

static void xa_mig_release_action(void *ctx)
{
    (void)ctx;
    ULONG r = IXAudio2_Release(g_xa_rel.xa);
    g_xa_rel.xa = NULL;
    InterlockedExchange(&g_xa_rel.rel_ret, (LONG)r);
}

static void WINAPI xa_rel_start(IXAudio2EngineCallback *t)
{
    (void)t;
    if (InterlockedCompareExchange(&g_xa_rel.fired, 1, 0) != 0) return;
    run_on_migrated_fiber(xa_mig_release_action, NULL);
    SetEvent(g_xa_rel.ev_done);
}
static IXAudio2EngineCallbackVtbl g_xa_rel_vtbl = { xa_rel_start, xa_ec_end, xa_ec_err };
static IXAudio2EngineCallback g_xa_rel_ec = { &g_xa_rel_vtbl };

static void test_xaudio2_fibers(void)
{
    HMODULE xa_dll = LoadLibraryA("xaudio2_9.dll");
    pfn_XAudio2Create pCreate = xa_dll ? (pfn_XAudio2Create)GetProcAddress(xa_dll, "XAudio2Create") : NULL;
    CHECK(pCreate != NULL, "xaudio2_9.dll XAudio2Create missing");
    if (!pCreate) return;

    /* 2a: Migrated engine callback fiber calls DestroyVoice + UnregisterForCallbacks */
    memset(&g_xa_mig, 0, sizeof(g_xa_mig));
    g_xa_mig.ev_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_xa_mig.ecb = &g_xa_ec;
    HRESULT hr = pCreate(&g_xa_mig.xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && g_xa_mig.xa, "XAudio2Create 2a failed hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && g_xa_mig.xa) {
        IXAudio2MasteringVoice *master = NULL;
        hr = IXAudio2_CreateMasteringVoice(g_xa_mig.xa, &master, 2, 48000, 0, NULL, NULL, 0);
        CHECK(hr == S_OK && master, "CreateMasteringVoice 2a failed hr=0x%08lx", (unsigned long)hr);
        WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
        hr = IXAudio2_CreateSourceVoice(g_xa_mig.xa, &g_xa_mig.src, &wf, 0, 2.0f, NULL, NULL, NULL);
        CHECK(hr == S_OK && g_xa_mig.src, "CreateSourceVoice 2a failed hr=0x%08lx", (unsigned long)hr);
        hr = IXAudio2_RegisterForCallbacks(g_xa_mig.xa, &g_xa_ec);
        CHECK(hr == S_OK, "RegisterForCallbacks 2a failed hr=0x%08lx", (unsigned long)hr);
        for (int i = 0; i < 100 && WaitForSingleObject(g_xa_mig.ev_done, 20) != WAIT_OBJECT_0; i++) {
            if (g_audio_hook) g_audio_hook(0x30001);
        }
        CHECK(g_xa_mig.ok == 1, "xaudio2 2a migrated DestroyVoice/UnregisterForCallbacks failed or deadlocked");
        if (master) IXAudio2MasteringVoice_DestroyVoice(master);
        IXAudio2_Release(g_xa_mig.xa);
    }
    CloseHandle(g_xa_mig.ev_done);

    /* 2b: Migrated engine callback fiber calls final IXAudio2::Release() */
    memset(&g_xa_rel, 0, sizeof(g_xa_rel));
    g_xa_rel.ev_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_xa_rel.rel_ret = -1;
    hr = pCreate(&g_xa_rel.xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && g_xa_rel.xa, "XAudio2Create 2b failed hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && g_xa_rel.xa) {
        IXAudio2MasteringVoice *master = NULL;
        hr = IXAudio2_CreateMasteringVoice(g_xa_rel.xa, &master, 2, 48000, 0, NULL, NULL, 0);
        CHECK(hr == S_OK && master, "CreateMasteringVoice 2b failed hr=0x%08lx", (unsigned long)hr);
        hr = IXAudio2_RegisterForCallbacks(g_xa_rel.xa, &g_xa_rel_ec);
        CHECK(hr == S_OK, "RegisterForCallbacks 2b failed hr=0x%08lx", (unsigned long)hr);
        for (int i = 0; i < 100 && WaitForSingleObject(g_xa_rel.ev_done, 20) != WAIT_OBJECT_0; i++) {
            if (g_audio_hook) g_audio_hook(0x30001);
        }
        CHECK(g_xa_rel.rel_ret == 0, "xaudio2 2b migrated final Release failed/deadlocked (ret=%ld)", (long)g_xa_rel.rel_ret);
        Sleep(30); /* allow engine thread self_delete cleanup to complete */
    }
    CloseHandle(g_xa_rel.ev_done);
}

/* ============================================================================
 * Test 3: DirectSound mixer fiber migration (app DMO Process -> SetFX + Release)
 * ============================================================================ */
static const GUID MY_IID_IUnknown            = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IClassFactory       = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IDirectSoundBuffer8 = { 0x6825a449, 0x7524, 0x4d82, { 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e } };
static const GUID MY_IID_IMediaObject        = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID MY_IID_IMediaObjectInPlace = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID MY_CLSID_H64_DMO           = { 0x64640001, 0x1440, 0x4c64, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x64 } };

typedef HRESULT (WINAPI *pfn_DirectSoundCreate8)(const GUID *, IDirectSound8 **, IUnknown *);

static struct {
    IDirectSound8 *ds;
    IDirectSoundBuffer8 *buf_stopped;
    HANDLE ev_done;
    volatile LONG fired;
    volatile HRESULT setfx_hr;
    volatile LONG rel_ret;
} g_ds_mig;

static void ds_mig_action(void *ctx)
{
    (void)ctx;
    /* 1. Calling SetFX on a stopped buffer of the same device from the migrated mixer fiber
     *    MUST return DSERR_INVALIDCALL immediately (NOT deadlock in tt_futex_wait on fx_inflight!). */
    HRESULT hr = IDirectSoundBuffer8_SetFX(g_ds_mig.buf_stopped, 0, NULL, NULL);
    InterlockedExchange((volatile LONG *)&g_ds_mig.setfx_hr, (LONG)hr);
    /* 2. Calling final IDirectSound8::Release() from the migrated mixer fiber
     *    MUST take self_shutdown immediately (NOT deadlock in WaitForSingleObject(thread, INFINITE)!). */
    ULONG r = IDirectSound8_Release(g_ds_mig.ds);
    g_ds_mig.ds = NULL;
    InterlockedExchange(&g_ds_mig.rel_ret, (LONG)r);
}

typedef struct H64Dmo H64Dmo;
typedef struct { const IMediaObjectInPlaceVtbl *lpVtbl; H64Dmo *parent; } H64DmoIP;
struct H64Dmo { const IMediaObjectVtbl *lpVtbl; H64DmoIP ip; LONG refs; };

static ULONG WINAPI h64_dmo_addref(IMediaObject *This) { return (ULONG)InterlockedIncrement(&((H64Dmo *)This)->refs); }
static ULONG WINAPI h64_dmo_release(IMediaObject *This)
{
    H64Dmo *d = (H64Dmo *)This;
    ULONG r = (ULONG)InterlockedDecrement(&d->refs);
    if (!r) free(d);
    return r;
}
static HRESULT WINAPI h64_dmo_qi(IMediaObject *This, REFIID riid, void **out)
{
    H64Dmo *d = (H64Dmo *)This;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &MY_IID_IUnknown) || IsEqualGUID(riid, &MY_IID_IMediaObject)) { h64_dmo_addref(This); *out = This; return S_OK; }
    if (IsEqualGUID(riid, &MY_IID_IMediaObjectInPlace)) { h64_dmo_addref(This); *out = &d->ip; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI h64_dmo_set_type(IMediaObject *This, DWORD idx, const DMO_MEDIA_TYPE *mt, DWORD flags)
{
    (void)This; (void)idx; (void)mt; (void)flags; return S_OK;
}
static HRESULT WINAPI h64_dmo_notimpl(void) { return E_NOTIMPL; }
static HRESULT WINAPI h64_ip_qi(IMediaObjectInPlace *This, REFIID r, void **o) { return h64_dmo_qi((IMediaObject *)((H64DmoIP *)This)->parent, r, o); }
static ULONG WINAPI h64_ip_addref(IMediaObjectInPlace *This) { return h64_dmo_addref((IMediaObject *)((H64DmoIP *)This)->parent); }
static ULONG WINAPI h64_ip_release(IMediaObjectInPlace *This) { return h64_dmo_release((IMediaObject *)((H64DmoIP *)This)->parent); }
static HRESULT WINAPI h64_ip_process(IMediaObjectInPlace *This, ULONG sz, BYTE *data, REFERENCE_TIME start, DWORD flags)
{
    (void)This; (void)sz; (void)data; (void)start; (void)flags;
    if (InterlockedCompareExchange(&g_ds_mig.fired, 1, 0) == 0) {
        run_on_migrated_fiber(ds_mig_action, NULL);
        SetEvent(g_ds_mig.ev_done);
    }
    return S_OK;
}
static HRESULT WINAPI h64_ip_clone(IMediaObjectInPlace *This, IMediaObjectInPlace **o) { (void)This; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h64_ip_latency(IMediaObjectInPlace *This, REFERENCE_TIME *l) { (void)This; if (l) *l = 0; return S_OK; }

static const IMediaObjectInPlaceVtbl g_h64_ip_vtbl = { h64_ip_qi, h64_ip_addref, h64_ip_release, h64_ip_process, h64_ip_clone, h64_ip_latency };
static const IMediaObjectVtbl g_h64_dmo_vtbl = {
    h64_dmo_qi, h64_dmo_addref, h64_dmo_release,
    (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl,
    h64_dmo_set_type, h64_dmo_set_type,
    (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl,
    (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl,
    (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl, (void *)h64_dmo_notimpl
};
static HRESULT WINAPI h64_cf_qi(IClassFactory *This, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &MY_IID_IUnknown) || IsEqualGUID(r, &MY_IID_IClassFactory)) { *o = This; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI h64_cf_addref(IClassFactory *This) { (void)This; return 2; }
static ULONG WINAPI h64_cf_release(IClassFactory *This) { (void)This; return 1; }
static HRESULT WINAPI h64_cf_create(IClassFactory *This, IUnknown *outer, REFIID r, void **o)
{
    (void)This; if (outer) return CLASS_E_NOAGGREGATION;
    H64Dmo *d = (H64Dmo *)calloc(1, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->lpVtbl = &g_h64_dmo_vtbl; d->ip.lpVtbl = &g_h64_ip_vtbl; d->ip.parent = d; d->refs = 1;
    HRESULT hr = h64_dmo_qi((IMediaObject *)d, r, o);
    h64_dmo_release((IMediaObject *)d);
    return hr;
}
static HRESULT WINAPI h64_cf_lock(IClassFactory *This, BOOL lock) { (void)This; (void)lock; return S_OK; }
static IClassFactoryVtbl g_h64_cf_vtbl = { h64_cf_qi, h64_cf_addref, h64_cf_release, h64_cf_create, h64_cf_lock };
static IClassFactory g_h64_cf = { &g_h64_cf_vtbl };

static void test_dsound_fibers(void)
{
    HMODULE ds_dll = LoadLibraryA("dsound.dll");
    pfn_DirectSoundCreate8 pCreate = ds_dll ? (pfn_DirectSoundCreate8)GetProcAddress(ds_dll, "DirectSoundCreate8") : NULL;
    CHECK(pCreate != NULL, "dsound.dll DirectSoundCreate8 missing");
    if (!pCreate) return;

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&MY_CLSID_H64_DMO, (IUnknown *)&g_h64_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject DMO failed hr=0x%08lx", (unsigned long)hr);

    memset(&g_ds_mig, 0, sizeof(g_ds_mig));
    g_ds_mig.ev_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_ds_mig.setfx_hr = E_FAIL;
    g_ds_mig.rel_ret = -1;

    hr = pCreate(NULL, &g_ds_mig.ds, NULL);
    CHECK(hr == DS_OK && g_ds_mig.ds, "DirectSoundCreate8 failed hr=0x%08lx", (unsigned long)hr);
    if (hr == DS_OK && g_ds_mig.ds) {
        IDirectSound8_SetCooperativeLevel(g_ds_mig.ds, GetDesktopWindow(), DSSCL_PRIORITY);
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
        DSBUFFERDESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
        desc.dwBufferBytes = 48000 * 4 / 2;
        desc.lpwfxFormat = &wf;

        IDirectSoundBuffer *b1 = NULL, *b2 = NULL;
        IDirectSoundBuffer8 *b8_play = NULL;
        hr = IDirectSound8_CreateSoundBuffer(g_ds_mig.ds, &desc, &b1, NULL);
        CHECK(hr == DS_OK && b1, "CreateSoundBuffer play failed hr=0x%08lx", (unsigned long)hr);
        hr = IDirectSound8_CreateSoundBuffer(g_ds_mig.ds, &desc, &b2, NULL);
        CHECK(hr == DS_OK && b2, "CreateSoundBuffer stopped failed hr=0x%08lx", (unsigned long)hr);
        if (b1 && b2) {
            IDirectSoundBuffer_QueryInterface(b1, &MY_IID_IDirectSoundBuffer8, (void **)&b8_play);
            IDirectSoundBuffer_QueryInterface(b2, &MY_IID_IDirectSoundBuffer8, (void **)&g_ds_mig.buf_stopped);
            IDirectSoundBuffer_Release(b1);
            IDirectSoundBuffer_Release(b2);
        }
        if (b8_play && g_ds_mig.buf_stopped) {
            DSEFFECTDESC fx;
            memset(&fx, 0, sizeof(fx));
            fx.dwSize = sizeof(fx);
            fx.guidDSFXClass = MY_CLSID_H64_DMO;
            DWORD res = 0;
            hr = IDirectSoundBuffer8_SetFX(b8_play, 1, &fx, &res);
            CHECK(hr == DS_OK, "SetFX custom DMO failed hr=0x%08lx", (unsigned long)hr);
            hr = IDirectSoundBuffer8_Play(b8_play, 0, 0, DSBPLAY_LOOPING);
            CHECK(hr == DS_OK, "Play failed hr=0x%08lx", (unsigned long)hr);

            for (int i = 0; i < 150 && WaitForSingleObject(g_ds_mig.ev_done, 20) != WAIT_OBJECT_0; i++) {
                if (g_audio_hook) g_audio_hook(0x30001);
            }
            CHECK(g_ds_mig.fired == 1, "dsound DMO Process callback never fired");
            CHECK(g_ds_mig.setfx_hr == DSERR_INVALIDCALL,
                  "dsound migrated SetFX returned 0x%08lx (want DSERR_INVALIDCALL, no deadlock)",
                  (unsigned long)g_ds_mig.setfx_hr);
            CHECK(g_ds_mig.rel_ret == 0,
                  "dsound migrated final Release returned %ld (want 0, no deadlock)",
                  (long)g_ds_mig.rel_ret);
            Sleep(30);
            IDirectSoundBuffer8_Stop(b8_play);
            IDirectSoundBuffer8_Release(b8_play);
            IDirectSoundBuffer8_Release(g_ds_mig.buf_stopped);
        }
        if (g_ds_mig.ds) IDirectSound8_Release(g_ds_mig.ds);
    }
    CloseHandle(g_ds_mig.ev_done);
    if (cookie) CoRevokeClassObject(cookie);
}

/* ============================================================================
 * Test 4: H64-WSI-04 Native-Host DXVK WSI (host_resize_window + host_set_fullscreen)
 * ============================================================================ */
typedef int32_t (WINAPI *pfn_wsi_resize)(void *, uint32_t, uint32_t);
typedef int32_t (WINAPI *pfn_wsi_fs)(void *, int, uint32_t, uint32_t);
typedef int32_t (WINAPI *pfn_wsi_mon_size)(void *, uint32_t *, uint32_t *);

static void test_h64_wsi_bridge(void)
{
    HMODULE h = LoadLibraryA("d3d12.dll");
    CHECK(h != NULL, "LoadLibraryA(d3d12.dll) failed (%lu)", GetLastError());
    if (!h) return;

    pfn_wsi_resize pResize = (pfn_wsi_resize)GetProcAddress(h, "D3D12MockH64WsiResize1440");
    pfn_wsi_fs pFs = (pfn_wsi_fs)GetProcAddress(h, "D3D12MockH64WsiFullscreen1440");
    pfn_wsi_mon_size pMonSz = (pfn_wsi_mon_size)GetProcAddress(h, "D3D12MockH64WsiMonSize1440");
    CHECK(pResize && pFs && pMonSz, "missing mock WSI bridge helpers");
    if (!pResize || !pFs || !pMonSz) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H64WsiAudioTestClass";
    RegisterClassW(&wc);

    HMENU menu = CreateMenu();
    AppendMenuW(menu, MF_STRING, 1001, L"File");

    DWORD style = WS_OVERLAPPEDWINDOW | WS_VISIBLE;
    DWORD exstyle = WS_EX_WINDOWEDGE;
    RECT init_r = { 0, 0, 640, 480 };
    AdjustWindowRectEx(&init_r, style, TRUE, exstyle);
    HWND hwnd = CreateWindowExW(exstyle, wc.lpszClassName, L"H64 WSI Test", style,
                                120, 140, init_r.right - init_r.left, init_r.bottom - init_r.top,
                                NULL, menu, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed (%lu)", GetLastError());
    if (!hwnd) { DestroyMenu(menu); return; }

    /* 4a: host_resize_window MUST adjust client rect with AdjustWindowRectEx (style + exstyle + menu). */
    CHECK(pResize(hwnd, 800, 600) == 0, "host_resize_window(800, 600) failed");
    RECT cr = { 0 }, wr = { 0 }, exp = { 0, 0, 800, 600 };
    GetClientRect(hwnd, &cr);
    GetWindowRect(hwnd, &wr);
    AdjustWindowRectEx(&exp, (DWORD)GetWindowLongW(hwnd, GWL_STYLE), TRUE, (DWORD)GetWindowLongW(hwnd, GWL_EXSTYLE));
    CHECK((cr.right - cr.left) == 800 && (cr.bottom - cr.top) == 600,
          "host_resize_window (menu) shrank client rect: got %ldx%ld (want 800x600)",
          (long)(cr.right - cr.left), (long)(cr.bottom - cr.top));
    CHECK((wr.right - wr.left) == (exp.right - exp.left) && (wr.bottom - wr.top) == (exp.bottom - exp.top),
          "host_resize_window (menu) outer rect mismatch: got %ldx%ld (want %ldx%ld)",
          (long)(wr.right - wr.left), (long)(wr.bottom - wr.top),
          (long)(exp.right - exp.left), (long)(exp.bottom - exp.top));
    CHECK(wr.left == 120 && wr.top == 140,
          "host_resize_window moved window origin to (%ld,%ld)", (long)wr.left, (long)wr.top);
    DestroyWindow(hwnd);

    /* Standard decorated top-level window (no menu bar) for fullscreen enter/mode-switch/leave checks */
    RECT init_r2 = { 0, 0, 640, 480 };
    AdjustWindowRectEx(&init_r2, style, FALSE, exstyle);
    hwnd = CreateWindowExW(exstyle, wc.lpszClassName, L"H64 WSI FS Test", style,
                           120, 140, init_r2.right - init_r2.left, init_r2.bottom - init_r2.top,
                           NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW (no menu) failed (%lu)", GetLastError());
    if (!hwnd) return;

    CHECK(pResize(hwnd, 800, 600) == 0, "host_resize_window (no menu, 800x600) failed");
    GetClientRect(hwnd, &cr);
    GetWindowRect(hwnd, &wr);
    CHECK((cr.right - cr.left) == 800 && (cr.bottom - cr.top) == 600,
          "host_resize_window (no menu) shrank client rect: got %ldx%ld (want 800x600)",
          (long)(cr.right - cr.left), (long)(cr.bottom - cr.top));

    /* Capture pre-fullscreen state */
    RECT pre_wr = wr, pre_cr = cr;
    LONG pre_style = GetWindowLongW(hwnd, GWL_STYLE);
    LONG pre_exstyle = GetWindowLongW(hwnd, GWL_EXSTYLE);
    DEVMODEW dm0;
    memset(&dm0, 0, sizeof(dm0));
    dm0.dmSize = sizeof(dm0);
    BOOL have_dm0 = EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm0);
    CHECK(have_dm0 != 0, "EnumDisplaySettingsW(ENUM_CURRENT_SETTINGS) failed");

    /* 4b: Enter non-native exclusive fullscreen 1280x720 -> ChangeDisplaySettingsExW + borderless + full monitor rect */
    CHECK(pFs(hwnd, 1, 1280, 720) == 0, "host_set_fullscreen(enter 1280x720) failed");
    DEVMODEW dm1;
    memset(&dm1, 0, sizeof(dm1));
    dm1.dmSize = sizeof(dm1);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm1) &&
          dm1.dmPelsWidth == 1280 && dm1.dmPelsHeight == 720,
          "fullscreen display mode not 1280x720: got %lux%lu",
          (unsigned long)dm1.dmPelsWidth, (unsigned long)dm1.dmPelsHeight);
    uint32_t mw = 0, mh = 0;
    CHECK(pMonSz(hwnd, &mw, &mh) == 0 && mw == 1280 && mh == 720,
          "host_get_monitor_info mismatch in fullscreen: got %ux%u", mw, mh);
    LONG fs_style = GetWindowLongW(hwnd, GWL_STYLE);
    CHECK((fs_style & WS_OVERLAPPEDWINDOW) == 0,
          "fullscreen style still has WS_OVERLAPPEDWINDOW bits (0x%08lx)", (unsigned long)fs_style);
    GetWindowRect(hwnd, &wr);
    GetClientRect(hwnd, &cr);
    CHECK((wr.right - wr.left) == 1280 && (wr.bottom - wr.top) == 720 &&
          (cr.right - cr.left) == 1280 && (cr.bottom - cr.top) == 720,
          "fullscreen rect mismatch: wr=%ldx%ld cr=%ldx%ld",
          (long)(wr.right - wr.left), (long)(wr.bottom - wr.top),
          (long)(cr.right - cr.left), (long)(cr.bottom - cr.top));

    /* 4c: Mid-fullscreen mode switch 800x600 must NOT clobber saved windowed state */
    CHECK(pFs(hwnd, 1, 800, 600) == 0, "host_set_fullscreen(switch 800x600) failed");
    memset(&dm1, 0, sizeof(dm1));
    dm1.dmSize = sizeof(dm1);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm1) &&
          dm1.dmPelsWidth == 800 && dm1.dmPelsHeight == 600,
          "mid-fullscreen mode switch not 800x600: got %lux%lu",
          (unsigned long)dm1.dmPelsWidth, (unsigned long)dm1.dmPelsHeight);

    /* 4d: Leave fullscreen -> restores native display mode + exact pre-fullscreen outer RECT + styles + client 800x600 */
    CHECK(pFs(hwnd, 0, 0, 0) == 0, "host_set_fullscreen(leave) failed");
    memset(&dm1, 0, sizeof(dm1));
    dm1.dmSize = sizeof(dm1);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm1) &&
          dm1.dmPelsWidth == dm0.dmPelsWidth && dm1.dmPelsHeight == dm0.dmPelsHeight,
          "display mode not restored after leave: got %lux%lu (want %lux%lu)",
          (unsigned long)dm1.dmPelsWidth, (unsigned long)dm1.dmPelsHeight,
          (unsigned long)dm0.dmPelsWidth, (unsigned long)dm0.dmPelsHeight);
    CHECK(GetWindowLongW(hwnd, GWL_STYLE) == pre_style && GetWindowLongW(hwnd, GWL_EXSTYLE) == pre_exstyle,
          "styles not restored: got style=0x%08lx ex=0x%08lx (want 0x%08lx / 0x%08lx)",
          (unsigned long)GetWindowLongW(hwnd, GWL_STYLE), (unsigned long)GetWindowLongW(hwnd, GWL_EXSTYLE),
          (unsigned long)pre_style, (unsigned long)pre_exstyle);
    GetWindowRect(hwnd, &wr);
    GetClientRect(hwnd, &cr);
    CHECK(wr.left == pre_wr.left && wr.top == pre_wr.top && wr.right == pre_wr.right && wr.bottom == pre_wr.bottom,
          "outer RECT not restored: got (%ld,%ld,%ld,%ld) want (%ld,%ld,%ld,%ld)",
          (long)wr.left, (long)wr.top, (long)wr.right, (long)wr.bottom,
          (long)pre_wr.left, (long)pre_wr.top, (long)pre_wr.right, (long)pre_wr.bottom);
    CHECK((cr.right - cr.left) == (pre_cr.right - pre_cr.left) &&
          (cr.bottom - cr.top) == (pre_cr.bottom - pre_cr.top),
          "client RECT shrunk after leave: got %ldx%ld want %ldx%ld",
          (long)(cr.right - cr.left), (long)(cr.bottom - cr.top),
          (long)(pre_cr.right - pre_cr.left), (long)(pre_cr.bottom - pre_cr.top));

    /* 4e: restoreDisplayMode path: host_set_fullscreen(NULL, false, 0, 0) restores emulated display mode */
    DEVMODEW dm_set = dm0;
    dm_set.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
    dm_set.dmPelsWidth = 1024;
    dm_set.dmPelsHeight = 768;
    dm_set.dmBitsPerPel = 32;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm_set, NULL, CDS_FULLSCREEN, NULL) == DISP_CHANGE_SUCCESSFUL,
          "ChangeDisplaySettingsExW(1024x768) failed");
    CHECK(pFs(NULL, 0, 0, 0) == 0, "host_set_fullscreen(NULL, false) restoreDisplayMode failed");
    memset(&dm1, 0, sizeof(dm1));
    dm1.dmSize = sizeof(dm1);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm1) &&
          dm1.dmPelsWidth == dm0.dmPelsWidth && dm1.dmPelsHeight == dm0.dmPelsHeight,
          "restoreDisplayMode did not restore desktop mode: got %lux%lu",
          (unsigned long)dm1.dmPelsWidth, (unsigned long)dm1.dmPelsHeight);

    /* 4f: modeSwitch=false (w=0,h=0) must NOT alter display mode and must leave existing mode untouched on exit */
    CHECK(ChangeDisplaySettingsExW(NULL, &dm_set, NULL, CDS_FULLSCREEN, NULL) == DISP_CHANGE_SUCCESSFUL,
          "ChangeDisplaySettingsExW(1024x768) for 4f failed");
    CHECK(pFs(hwnd, 1, 0, 0) == 0, "host_set_fullscreen(enter, 0, 0) failed");
    memset(&dm1, 0, sizeof(dm1));
    dm1.dmSize = sizeof(dm1);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm1) &&
          dm1.dmPelsWidth == 1024 && dm1.dmPelsHeight == 768,
          "modeSwitch=false enter altered display mode: got %lux%lu (want 1024x768)",
          (unsigned long)dm1.dmPelsWidth, (unsigned long)dm1.dmPelsHeight);
    CHECK(pFs(hwnd, 0, 0, 0) == 0, "host_set_fullscreen(leave after modeSwitch=false) failed");
    memset(&dm1, 0, sizeof(dm1));
    dm1.dmSize = sizeof(dm1);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm1) &&
          dm1.dmPelsWidth == 1024 && dm1.dmPelsHeight == 768,
          "modeSwitch=false leave unexpectedly reset display mode: got %lux%lu (want 1024x768)",
          (unsigned long)dm1.dmPelsWidth, (unsigned long)dm1.dmPelsHeight);
    CHECK(pFs(NULL, 0, 0, 0) == 0, "cleanup restoreDisplayMode failed");

    DestroyWindow(hwnd);

    /* 4g: WS_EX_DLGMODALFRAME (fix_exstyle forces WS_EX_WINDOWEDGE) + initially-hidden window style restore */
    HWND hw_dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, wc.lpszClassName, L"H64 DlgFrame",
                                  WS_OVERLAPPEDWINDOW, /* initially hidden */
                                  100, 100, 500, 400, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw_dlg != NULL, "CreateWindowExW(WS_EX_DLGMODALFRAME) failed");
    if (hw_dlg) {
        LONG dlg_ex0 = GetWindowLongW(hw_dlg, GWL_EXSTYLE);
        CHECK(pFs(hw_dlg, 1, 1280, 720) == 0, "dlg enter fullscreen failed");
        CHECK((GetWindowLongW(hw_dlg, GWL_STYLE) & WS_OVERLAPPEDWINDOW) == 0, "dlg fullscreen did not strip style");
        CHECK(pFs(hw_dlg, 0, 0, 0) == 0, "dlg leave fullscreen failed");
        LONG dlg_st_after = GetWindowLongW(hw_dlg, GWL_STYLE);
        LONG dlg_ex_after = GetWindowLongW(hw_dlg, GWL_EXSTYLE);
        CHECK((dlg_st_after & WS_OVERLAPPEDWINDOW) == WS_OVERLAPPEDWINDOW,
              "WS_EX_DLGMODALFRAME broke style restore: style=0x%08lx", (unsigned long)dlg_st_after);
        CHECK((dlg_st_after & WS_VISIBLE) != 0,
              "leave hid initially-hidden window that was shown in fullscreen: style=0x%08lx", (unsigned long)dlg_st_after);
        CHECK(dlg_ex_after == dlg_ex0,
              "WS_EX_DLGMODALFRAME exstyle mismatch: got 0x%08lx want 0x%08lx",
              (unsigned long)dlg_ex_after, (unsigned long)dlg_ex0);
        DestroyWindow(hw_dlg);
    }

    /* 4h: DestroyWindow while fullscreen -> leaveFullscreenMode(destroyed_hwnd) must still restore display mode */
    HWND hw_kill = CreateWindowExW(0, wc.lpszClassName, L"H64 DestroyFS",
                                   WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                   80, 80, 500, 400, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw_kill != NULL, "CreateWindowExW(DestroyFS) failed");
    if (hw_kill) {
        CHECK(pFs(hw_kill, 1, 1280, 720) == 0, "DestroyFS enter fullscreen failed");
        DestroyWindow(hw_kill);
        /* Expected to return non-zero (invalid HWND), while still restoring the emulated display mode! */
        (void)pFs(hw_kill, 0, 0, 0);
        memset(&dm1, 0, sizeof(dm1));
        dm1.dmSize = sizeof(dm1);
        CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm1) &&
              dm1.dmPelsWidth == dm0.dmPelsWidth && dm1.dmPelsHeight == dm0.dmPelsHeight,
              "DestroyWindow-while-fullscreen leaked emulated display mode: got %lux%lu (want %lux%lu)",
              (unsigned long)dm1.dmPelsWidth, (unsigned long)dm1.dmPelsHeight,
              (unsigned long)dm0.dmPelsWidth, (unsigned long)dm0.dmPelsHeight);
    }
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx failed");
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    g_audio_hook = mm ? (LONGLONG (WINAPI *)(int))GetProcAddress(mm, "TitaniaAudioTest") : NULL;

    test_winmm_timer_fibers();
    test_xaudio2_fibers();
    test_dsound_fibers();
    test_h64_wsi_bridge();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_H64_WSI_AUDIO_1440 FAILED (%ld fails / %ld checks)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H64_WSI_AUDIO_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
