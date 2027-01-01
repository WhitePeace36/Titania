/*
 * Regression test for Hunt 70 Domain-1 + Sibling audio/XAudio2 fixes (dual-arch x64 + i386):
 *   1. H70-DLK-02 (src/audio.cpp): TerminateThread during initial MMDevices registry open /
 *      CoCreateInstance(CLSID_MMDeviceEnumerator) and during notify_main callback dispatch must
 *      not permanently deadlock be.init_lock, be.lock, be.vlock, g_reg_sync_mu, or static mu.
 *   2. H70-DLK-09 (src/audio.cpp): Terminating notify_main while holding an AudioCbState<T>
 *      retires guest COM Release() onto g_audio_retire_items; unrelated CloseHandle/ReadFile
 *      calls (global tt_retire_obj_drain) MUST NOT invoke guest COM Release(), while unlocked
 *      WASAPI/MMDevice entry points drain it cleanly.
 *   3. scan-xaudio2-snap Bugs 1 & 2 (src/xaudio2_internal.h): Concurrent CreateSourceVoice,
 *      CreateSubmixVoice, SetOutputVoices (growing send count & flattened matrix), and
 *      SetEffectChain (on source and destination submix voices) while the engine thread runs
 *      unlocked mix_to_sends_unlocked must not UAF snap_sends/snap_mat or destination Voice::in.
 */
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <xaudio2.h>
#include <xapo.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks;
static volatile LONG g_fails;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* =========================================================================
 * 1A. H70-DLK-02: TerminateThread during first MMDevices / Enumerator init
 * ========================================================================= */
static HANDLE g_init_go;

static DWORD WINAPI init_reg_racer(LPVOID arg)
{
    int kind = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WaitForSingleObject(g_init_go, INFINITE);
    for (int i = 0; i < 8; i++) {
        if (kind & 1) {
            HKEY hk = NULL;
            LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                                   L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render",
                                   0, KEY_READ, &hk);
            if (r == ERROR_SUCCESS && hk) RegCloseKey(hk);
        } else {
            IMMDeviceEnumerator *en = NULL;
            if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                 &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en) {
                IMMDevice *dev = NULL;
                if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev)
                    IMMDevice_Release(dev);
                IMMDeviceEnumerator_Release(en);
            }
        }
    }
    CoUninitialize();
    return 0;
}

static void test_h70_dlk_02_init_terminate(void)
{
    g_init_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, init_reg_racer, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread init racer %d", i);
    }
    SetEvent(g_init_go);
    Sleep(1);
    /* Terminate two racers mid-startup (one registry opener, one enumerator creator). */
    if (th[0]) CHECK(TerminateThread(th[0], 11) != 0, "TerminateThread init racer 0");
    if (th[1]) CHECK(TerminateThread(th[1], 12) != 0, "TerminateThread init racer 1");
    for (int i = 0; i < 4; i++) {
        if (!th[i]) continue;
        DWORD w = WaitForSingleObject(th[i], 5000);
        CHECK(w == WAIT_OBJECT_0, "init racer %d finished without deadlock (w=%lu)", i, (unsigned long)w);
        CloseHandle(th[i]);
    }
    CloseHandle(g_init_go);

    /* Subsequent MMDevices registry open and IMMDeviceEnumerator calls must not deadlock. */
    HKEY hk = NULL;
    LONG rr = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render",
                            0, KEY_READ, &hk);
    CHECK(rr == ERROR_SUCCESS && hk != NULL, "post-terminate MMDevices RegOpenKeyExW rr=%ld", (long)rr);
    if (hk) RegCloseKey(hk);

    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                  &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "post-terminate CoCreateInstance MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (en) {
        IMMDevice *dev = NULL;
        hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
        CHECK(hr == S_OK && dev != NULL, "post-terminate GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
        if (dev) IMMDevice_Release(dev);
        IMMDeviceEnumerator_Release(en);
    }
}

/* =========================================================================
 * 1B & 2. H70-DLK-02 (notify_main terminate) + H70-DLK-09 (retire drain)
 * ========================================================================= */
typedef struct {
    IAudioEndpointVolumeCallback iface;
    volatile LONG refs;
    volatile LONG releases;
    volatile LONG notify_hits;
    volatile DWORD notify_tid;
    volatile LONG block_in_notify;
    volatile DWORD last_release_tid;
    HANDLE ev_entered;
    HANDLE ev_gate;
} TrackedVolCb;

static HRESULT STDMETHODCALLTYPE tvcb_qi(IAudioEndpointVolumeCallback *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAudioEndpointVolumeCallback)) {
        *out = This;
        IAudioEndpointVolumeCallback_AddRef(This);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE tvcb_addref(IAudioEndpointVolumeCallback *This)
{
    return (ULONG)InterlockedIncrement(&((TrackedVolCb *)This)->refs);
}

static ULONG STDMETHODCALLTYPE tvcb_release(IAudioEndpointVolumeCallback *This)
{
    TrackedVolCb *c = (TrackedVolCb *)This;
    c->last_release_tid = GetCurrentThreadId();
    InterlockedIncrement(&c->releases);
    return (ULONG)InterlockedDecrement(&c->refs);
}

static HRESULT STDMETHODCALLTYPE tvcb_notify(IAudioEndpointVolumeCallback *This, PAUDIO_VOLUME_NOTIFICATION_DATA d)
{
    (void)d;
    TrackedVolCb *c = (TrackedVolCb *)This;
    c->notify_tid = GetCurrentThreadId();
    InterlockedIncrement(&c->notify_hits);
    if (c->ev_entered) SetEvent(c->ev_entered);
    if (InterlockedCompareExchange(&c->block_in_notify, 0, 0) != 0 && c->ev_gate) {
        WaitForSingleObject(c->ev_gate, 10000);
    }
    return S_OK;
}

static IAudioEndpointVolumeCallbackVtbl g_tvcb_vtbl = { tvcb_qi, tvcb_addref, tvcb_release, tvcb_notify };

static DWORD WINAPI unrelated_io_thread(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 16; i++) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (ev) CloseHandle(ev);
        HANDLE pr = NULL, pw = NULL;
        if (CreatePipe(&pr, &pw, NULL, 256)) {
            char msg[4] = { 'o', 'k', '!', 0 }, buf[4] = { 0 };
            DWORD nw = 0, nr = 0;
            WriteFile(pw, msg, 4, &nw, NULL);
            ReadFile(pr, buf, 4, &nr, NULL);
            CloseHandle(pw);
            CloseHandle(pr);
        }
    }
    return 0;
}

static void test_h70_dlk_09_and_notify_terminate(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                  &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "DLK-09 CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "DLK-09 GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    IAudioEndpointVolume *vol = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&vol);
    CHECK(hr == S_OK && vol != NULL, "DLK-09 Activate IAudioEndpointVolume hr=0x%08lx", (unsigned long)hr);
    if (!vol) { IMMDevice_Release(dev); IMMDeviceEnumerator_Release(en); return; }

    TrackedVolCb cb;
    memset(&cb, 0, sizeof cb);
    cb.iface.lpVtbl = &g_tvcb_vtbl;
    cb.refs = 1;
    cb.block_in_notify = 1;
    cb.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    cb.ev_gate = CreateEventW(NULL, TRUE, FALSE, NULL);

    hr = IAudioEndpointVolume_RegisterControlChangeNotify(vol, &cb.iface);
    CHECK(hr == S_OK, "RegisterControlChangeNotify hr=0x%08lx", (unsigned long)hr);
    CHECK(cb.refs == 2, "RegisterControlChangeNotify AddRef'd cb (refs=%ld)", (long)cb.refs);

    /* Change volume so post_volume_event dispatches OnNotify on notify_main. */
    float cur_v = 0.5f;
    IAudioEndpointVolume_GetMasterVolumeLevelScalar(vol, &cur_v);
    float next_v = cur_v > 0.6f ? 0.35f : 0.75f;
    hr = IAudioEndpointVolume_SetMasterVolumeLevelScalar(vol, next_v, NULL);
    CHECK(hr == S_OK, "SetMasterVolumeLevelScalar hr=0x%08lx", (unsigned long)hr);

    DWORD w = WaitForSingleObject(cb.ev_entered, 5000);
    CHECK(w == WAIT_OBJECT_0 && cb.notify_tid != 0 && cb.notify_tid != GetCurrentThreadId(),
          "notify_main entered OnNotify (w=%lu tid=%lu)", (unsigned long)w, (unsigned long)cb.notify_tid);

    if (w == WAIT_OBJECT_0 && cb.notify_tid != 0) {
        /* Unregister while notify_main is blocked in OnNotify: drops the list's box ref, leaving
         * AudioCbState on notify_main's stack holding the last ref on cb's ComBoxNode. */
        hr = IAudioEndpointVolume_UnregisterControlChangeNotify(vol, &cb.iface);
        CHECK(hr == S_OK, "UnregisterControlChangeNotify while in-flight hr=0x%08lx", (unsigned long)hr);
        CHECK(cb.releases == 0, "cb not yet released while notify_main pins it (releases=%ld)", (long)cb.releases);

        HANDLE hNotify = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb.notify_tid);
        CHECK(hNotify != NULL, "OpenThread notify_main tid=%lu err=%lu",
              (unsigned long)cb.notify_tid, (unsigned long)GetLastError());
        if (hNotify) {
            CHECK(TerminateThread(hNotify, 9) != 0, "TerminateThread notify_main");
            DWORD tw = WaitForSingleObject(hNotify, 5000);
            CHECK(tw == WAIT_OBJECT_0, "notify_main exited after TerminateThread (w=%lu)", (unsigned long)tw);
            CloseHandle(hNotify);
        }

        /* H70-DLK-09 check 1: TerminateThread + CloseHandle + ReadFile/WriteFile on unrelated thread
         * trigger global tt_retire_obj_drain(), which MUST NOT invoke guest cb->Release()! */
        HANDLE uio = CreateThread(NULL, 0, unrelated_io_thread, NULL, 0, NULL);
        CHECK(uio != NULL, "CreateThread unrelated_io_thread");
        if (uio) {
            WaitForSingleObject(uio, 5000);
            CloseHandle(uio);
        }
        for (int i = 0; i < 8; i++) {
            HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
            if (ev) CloseHandle(ev);
        }
        CHECK(cb.releases == 0, "H70-DLK-09: CloseHandle/ReadFile/TerminateThread did NOT drain guest Release (releases=%ld)",
              (long)cb.releases);

        /* H70-DLK-09 check 2: Unlocked WASAPI/MMDevice entry point MUST drain g_audio_retire_items cleanly! */
        IMMDeviceCollection *col = NULL;
        hr = IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &col);
        CHECK(hr == S_OK && col != NULL, "EnumAudioEndpoints post-terminate hr=0x%08lx", (unsigned long)hr);
        if (col) IMMDeviceCollection_Release(col);
        CHECK(cb.releases == 1 && cb.refs == 1 && cb.last_release_tid == GetCurrentThreadId(),
              "H70-DLK-09: WASAPI entry drained retired Release on caller (releases=%ld refs=%ld)",
              (long)cb.releases, (long)cb.refs);

        /* H70-DLK-02 check: notify_main restarts cleanly and delivers subsequent notifications. */
        TrackedVolCb cb2;
        memset(&cb2, 0, sizeof cb2);
        cb2.iface.lpVtbl = &g_tvcb_vtbl;
        cb2.refs = 1;
        cb2.block_in_notify = 0;
        cb2.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        hr = IAudioEndpointVolume_RegisterControlChangeNotify(vol, &cb2.iface);
        CHECK(hr == S_OK, "re-register volume callback after notify_main kill hr=0x%08lx", (unsigned long)hr);
        float next_v2 = next_v > 0.5f ? 0.25f : 0.85f;
        hr = IAudioEndpointVolume_SetMasterVolumeLevelScalar(vol, next_v2, NULL);
        CHECK(hr == S_OK, "post-kill SetMasterVolumeLevelScalar hr=0x%08lx", (unsigned long)hr);
        DWORD w2 = WaitForSingleObject(cb2.ev_entered, 5000);
        CHECK(w2 == WAIT_OBJECT_0 && cb2.notify_hits >= 1,
              "restarted notify_main delivered volume event (w=%lu hits=%ld)",
              (unsigned long)w2, (long)cb2.notify_hits);
        hr = IAudioEndpointVolume_UnregisterControlChangeNotify(vol, &cb2.iface);
        CHECK(hr == S_OK, "unregister cb2 hr=0x%08lx", (unsigned long)hr);
        CloseHandle(cb2.ev_entered);
    }

    CloseHandle(cb.ev_entered);
    CloseHandle(cb.ev_gate);
    IAudioEndpointVolume_Release(vol);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* =========================================================================
 * 3. scan-xaudio2-snap Bugs 1 & 2: concurrent reserve_snap & presize_dsp UAF
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

typedef struct {
    IXAPO iface;
    volatile LONG locks;
    volatile LONG procs;
} SnapXapo;

static HRESULT WINAPI sx_qi(IXAPO *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sx_ref(IXAPO *This) { (void)This; return 1; }
static HRESULT WINAPI sx_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof **p);
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = 1;
    (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI sx_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI sx_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI sx_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI sx_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in,
                              UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{ (void)ni; (void)in; (void)no; (void)out; InterlockedIncrement(&((SnapXapo *)This)->locks); return S_OK; }
static void WINAPI sx_unlock(IXAPO *This) { InterlockedDecrement(&((SnapXapo *)This)->locks); }
static void WINAPI sx_proc(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                           UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    (void)ni; (void)no; (void)en;
    InterlockedIncrement(&((SnapXapo *)This)->procs);
    out->ValidFrameCount = in->ValidFrameCount;
    out->BufferFlags = in->BufferFlags;
}
static UINT32 WINAPI sx_calc(IXAPO *This, UINT32 n) { (void)This; return n; }
static IXAPOVtbl g_sx_vtbl = { sx_qi, sx_ref, sx_ref, sx_props, sx_fmt, sx_fmt, sx_init, sx_reset, sx_lock, sx_unlock, sx_proc, sx_calc, sx_calc };

#define NUM_SUBS 16

typedef struct {
    IXAudio2 *xa;
    IXAudio2SubmixVoice *subs[NUM_SUBS];
    IXAudio2SourceVoice *mut_src;
    IXAudio2SubmixVoice *mut_sub;
    SnapXapo fx_src;
    SnapXapo fx_sub;
    volatile LONG stop;
    volatile LONG ops;
    volatile LONG errs;
} Xa2SnapCtx;

static DWORD WINAPI xa2_create_destroy_worker(LPVOID arg)
{
    Xa2SnapCtx *ctx = (Xa2SnapCtx *)arg;
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;
    int iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        /* Grow send list up to NUM_SUBS (16) with high-channel submixes to exercise reserve_snap. */
        UINT32 n = (UINT32)(1 + (iter % NUM_SUBS));
        XAUDIO2_SEND_DESCRIPTOR sds[NUM_SUBS];
        for (UINT32 i = 0; i < n; i++) {
            sds[i].Flags = (i & 1) ? XAUDIO2_SEND_USEFILTER : 0;
            sds[i].pOutputVoice = (IXAudio2Voice *)ctx->subs[i];
        }
        XAUDIO2_VOICE_SENDS sends = { n, sds };
        IXAudio2SourceVoice *sv = NULL;
        HRESULT hr = IXAudio2_CreateSourceVoice(ctx->xa, &sv, &wf, 0, 2.0f, NULL, &sends, NULL);
        if (hr == S_OK && sv) {
            IXAudio2SourceVoice_DestroyVoice(sv);
            InterlockedIncrement(&ctx->ops);
        } else {
            InterlockedIncrement(&ctx->errs);
        }
        iter++;
    }
    return 0;
}

static DWORD WINAPI xa2_sends_worker(LPVOID arg)
{
    Xa2SnapCtx *ctx = (Xa2SnapCtx *)arg;
    int iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        UINT32 n = (UINT32)(1 + ((iter * 3) % NUM_SUBS));
        XAUDIO2_SEND_DESCRIPTOR sds[NUM_SUBS];
        for (UINT32 i = 0; i < n; i++) {
            sds[i].Flags = XAUDIO2_SEND_USEFILTER;
            sds[i].pOutputVoice = (IXAudio2Voice *)ctx->subs[i];
        }
        XAUDIO2_VOICE_SENDS sends = { n, sds };
        HRESULT hr = IXAudio2SourceVoice_SetOutputVoices(ctx->mut_src, &sends);
        if (hr == S_OK) InterlockedIncrement(&ctx->ops);
        else InterlockedIncrement(&ctx->errs);
        iter++;
    }
    return 0;
}

static DWORD WINAPI xa2_fx_worker(LPVOID arg)
{
    Xa2SnapCtx *ctx = (Xa2SnapCtx *)arg;
    XAUDIO2_EFFECT_DESCRIPTOR dsrc = { (IUnknown *)&ctx->fx_src.iface, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN csrc = { 1, &dsrc };
    XAUDIO2_EFFECT_DESCRIPTOR dsub = { (IUnknown *)&ctx->fx_sub.iface, TRUE, 8 };
    XAUDIO2_EFFECT_CHAIN csub = { 1, &dsub };
    int iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HRESULT h1 = IXAudio2SourceVoice_SetEffectChain(ctx->mut_src, (iter & 1) ? &csrc : NULL);
        HRESULT h2 = IXAudio2SubmixVoice_SetEffectChain(ctx->mut_sub, (iter & 1) ? &csub : NULL);
        if (h1 == S_OK && h2 == S_OK) InterlockedIncrement(&ctx->ops);
        else InterlockedIncrement(&ctx->errs);
        iter++;
    }
    return 0;
}

static void test_xaudio2_snap_race(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibrary xaudio2_9.dll");
    if (!mod) return;
    pfn_XAudio2Create pCreate = (pfn_XAudio2Create)GetProcAddress(mod, "XAudio2Create");
    CHECK(pCreate != NULL, "GetProcAddress XAudio2Create");
    if (!pCreate) { FreeLibrary(mod); return; }

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (!xa) { FreeLibrary(mod); return; }

    IXAudio2MasteringVoice *mv = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);
    if (!mv) { IXAudio2_Release(xa); FreeLibrary(mod); return; }

    Xa2SnapCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.xa = xa;
    ctx.fx_src.iface.lpVtbl = &g_sx_vtbl;
    ctx.fx_sub.iface.lpVtbl = &g_sx_vtbl;

    /* Create 16 submixes with 8 channels each so send matrices are large (2x8 = 16 floats per send). */
    for (int i = 0; i < NUM_SUBS; i++) {
        hr = IXAudio2_CreateSubmixVoice(xa, &ctx.subs[i], 8, 48000, 0, 0, NULL, NULL);
        CHECK(hr == S_OK && ctx.subs[i] != NULL, "CreateSubmixVoice[%d] hr=0x%08lx", i, (unsigned long)hr);
    }
    ctx.mut_sub = ctx.subs[0];

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    /* 4 looping active source voices sending with filters to submixes so mix_to_sends_unlocked runs heavily. */
    static short tone[4800 * 2];
    for (int i = 0; i < 4800 * 2; i++) tone[i] = (short)((i & 31) * 100);
    IXAudio2SourceVoice *active[4] = { 0 };
    XAUDIO2_SEND_DESCRIPTOR act_sds[4];
    for (int i = 0; i < 4; i++) {
        act_sds[i].Flags = XAUDIO2_SEND_USEFILTER;
        act_sds[i].pOutputVoice = (IXAudio2Voice *)ctx.subs[i];
    }
    XAUDIO2_VOICE_SENDS act_sends = { 4, act_sds };
    for (int i = 0; i < 4; i++) {
        hr = IXAudio2_CreateSourceVoice(xa, &active[i], &wf, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL, &act_sends, NULL);
        CHECK(hr == S_OK && active[i] != NULL, "CreateSourceVoice active[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (active[i]) {
            XAUDIO2_BUFFER buf;
            memset(&buf, 0, sizeof buf);
            buf.AudioBytes = sizeof tone;
            buf.pAudioData = (const BYTE *)tone;
            buf.LoopCount = XAUDIO2_LOOP_INFINITE;
            CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(active[i], &buf, NULL) == S_OK, "SubmitSourceBuffer active[%d]", i);
            CHECK(IXAudio2SourceVoice_Start(active[i], 0, XAUDIO2_COMMIT_NOW) == S_OK, "Start active[%d]", i);
        }
    }

    hr = IXAudio2_CreateSourceVoice(xa, &ctx.mut_src, &wf, 0, 2.0f, NULL, NULL, NULL);
    CHECK(hr == S_OK && ctx.mut_src != NULL, "CreateSourceVoice mut_src hr=0x%08lx", (unsigned long)hr);

    CHECK(IXAudio2_StartEngine(xa) == S_OK, "StartEngine");

    HANDLE workers[3] = {
        CreateThread(NULL, 0, xa2_create_destroy_worker, &ctx, 0, NULL),
        CreateThread(NULL, 0, xa2_sends_worker, &ctx, 0, NULL),
        CreateThread(NULL, 0, xa2_fx_worker, &ctx, 0, NULL),
    };
    Sleep(350);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (workers[i]) {
            DWORD w = WaitForSingleObject(workers[i], 5000);
            CHECK(w == WAIT_OBJECT_0, "xa2 snap worker %d exited cleanly (w=%lu)", i, (unsigned long)w);
            CloseHandle(workers[i]);
        }
    }
    CHECK(ctx.ops >= 50 && ctx.errs == 0, "xa2 concurrent reserve_snap/presize_dsp ops=%ld errs=%ld",
          (long)ctx.ops, (long)ctx.errs);

    if (ctx.mut_src) IXAudio2SourceVoice_DestroyVoice(ctx.mut_src);
    for (int i = 0; i < 4; i++) if (active[i]) IXAudio2SourceVoice_DestroyVoice(active[i]);
    for (int i = 0; i < NUM_SUBS; i++) if (ctx.subs[i]) IXAudio2SubmixVoice_DestroyVoice(ctx.subs[i]);
    IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
    FreeLibrary(mod);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_h70_dlk_02_init_terminate();
    test_h70_dlk_09_and_notify_terminate();
    test_xaudio2_snap_race();
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H70_P1_DLK_AUDIO_1440 FAILED (%ld/%ld checks failed)\n",
                (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H70_P1_DLK_AUDIO_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
