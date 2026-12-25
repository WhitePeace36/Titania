/*
 * Hunt-10 Wave 1B Regression Test (H10M-1, H10M-2, H10M-4, H10M-5):
 *   1. H10M-1 (src/audio_pw.cpp): PipeWire RT PwStream::process() NULL-deref race during
 *      pw_stream_destroy() (rapid stream create/start/destroy + disconnect + destroy-race hook).
 *   2. H10M-2 (src/mfbuffer.cpp): i386 32-bit size_t wraparound in MFCreate2DMediaBuffer
 *      (max = 0xFFFFFFF0u / 0xFFFFFF80u -> calloc wrap) + MFCreateMediaBufferFromMediaType
 *      uint64_t rate*duration overflow rejection.
 *   3. H10M-4 (src/mfengine.cpp, src/mfplay.cpp): Engine::worker() & MediaPlayer::worker()
 *      tt::UnwindUndo cleanup on guest ExitThread / TerminateThread inside callbacks ->
 *      prompt Shutdown() (< 1.5s, no 10s stall) and zero player/callback/cmd ref leaks.
 *   4. H10M-5 (src/xaudio2_fx.cpp): Non-blocking RT Process() across VolumeMeter, Reverb,
 *      FXEQ, FXEcho, FXMasteringLimiter, FXReverb under concurrent SetParameters/GetParameters
 *      contention and simulated game-thread lock hold (no RT priority-inversion stall).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfmediaengine.h>
#include <mfplay.h>
#include <xaudio2.h>
#include <xapo.h>
#include <xapofx.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0, g_checks = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define FCC4(a, b, c, d) ((DWORD)(BYTE)(a) | ((DWORD)(BYTE)(b) << 8) | ((DWORD)(BYTE)(c) << 16) | ((DWORD)(BYTE)(d) << 24))

/* ------------------------------------------------------------------ H10M-1: PipeWire stream destroy race */

typedef INT64 (WINAPI *fn_TitaniaAudioTest)(int);

static void make_f32_wf(WAVEFORMATEX *wf, UINT32 rate, WORD ch)
{
    memset(wf, 0, sizeof *wf);
    wf->wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
    wf->nChannels = ch;
    wf->nSamplesPerSec = rate;
    wf->wBitsPerSample = 32;
    wf->nBlockAlign = (WORD)(ch * 4);
    wf->nAvgBytesPerSec = rate * wf->nBlockAlign;
}

typedef struct {
    IMMDevice *dev;
    volatile LONG ok_cycles;
    volatile LONG stop;
} PwWorkerCtx;

static DWORD WINAPI pw_churn_thread(void *arg)
{
    PwWorkerCtx *ctx = (PwWorkerCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WAVEFORMATEX wf;
    make_f32_wf(&wf, 48000, 2);

    for (int i = 0; i < 16 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        IAudioClient *ac = NULL;
        if (FAILED(IMMDevice_Activate(ctx->dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac)) || !ac)
            continue;
        HRESULT hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, &wf, NULL);
        if (SUCCEEDED(hr)) {
            IAudioRenderClient *rc = NULL;
            if (SUCCEEDED(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc)) && rc) {
                BYTE *buf = NULL;
                if (SUCCEEDED(IAudioRenderClient_GetBuffer(rc, 240, &buf)) && buf) {
                    memset(buf, 0, 240 * wf.nBlockAlign);
                    IAudioRenderClient_ReleaseBuffer(rc, 240, 0);
                }
                IAudioClient_Start(ac);
                Sleep(2);
                IAudioRenderClient_Release(rc);
                InterlockedIncrement(&ctx->ok_cycles);
            }
        }
        /* Rapid Release while RT stream is active exercises ~PwStream() -> pw_stream_destroy() */
        IAudioClient_Release(ac);
    }
    CoUninitialize();
    return 0;
}

static void test_h10m1_pw_destroy_race(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "H10M-1 CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "H10M-1 GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    /* Two concurrent threads rapidly open, start, feed, and destroy active streams. */
    PwWorkerCtx ctx = { dev, 0, 0 };
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, pw_churn_thread, &ctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, pw_churn_thread, &ctx, 0, NULL);
    CHECK(th[0] && th[1], "H10M-1 CreateThread");
    if (th[0]) { CHECK(WaitForSingleObject(th[0], 4000) == WAIT_OBJECT_0, "H10M-1 th[0] wait"); CloseHandle(th[0]); }
    if (th[1]) { CHECK(WaitForSingleObject(th[1], 4000) == WAIT_OBJECT_0, "H10M-1 th[1] wait"); CloseHandle(th[1]); }
    CHECK(ctx.ok_cycles > 0, "H10M-1 completed %ld stream cycles", (long)ctx.ok_cycles);

    /* Also exercise destroy_stream_locked() via simulated PipeWire disconnect (TitaniaAudioTest(4))
     * while an active low-latency stream is running. */
    HMODULE hmm = LoadLibraryA("mmdevapi.dll");
    fn_TitaniaAudioTest pAudioTest = hmm ? (fn_TitaniaAudioTest)(void *)GetProcAddress(hmm, "TitaniaAudioTest") : NULL;
    if (pAudioTest) {
        IAudioClient *ac = NULL;
        if (SUCCEEDED(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac)) && ac) {
            WAVEFORMATEX wf;
            make_f32_wf(&wf, 48000, 2);
            if (SUCCEEDED(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, &wf, NULL))) {
                IAudioClient_Start(ac);
                Sleep(5);
                (void)pAudioTest(4);
                Sleep(5);
            }
            IAudioClient_Release(ac);
        }
    }

    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ------------------------------------------------------------------ H10M-2: MFBuffer 32-bit size_t wrap */

typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_MFShutdown)(void);
typedef HRESULT (WINAPI *fn_MFCreate2DMediaBuffer)(DWORD, DWORD, DWORD, BOOL, IMFMediaBuffer **);
typedef HRESULT (WINAPI *fn_MFCreateMediaBufferFromMediaType)(IMFMediaType *, LONGLONG, DWORD, DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *fn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *fn_MFCreateAttributes)(IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *fn_MFPCreateMediaPlayer)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);

static fn_MFStartup pMFStartup;
static fn_MFShutdown pMFShutdown;
static fn_MFCreate2DMediaBuffer pMFCreate2DMediaBuffer;
static fn_MFCreateMediaBufferFromMediaType pMFCreateMediaBufferFromMediaType;
static fn_MFCreateMediaType pMFCreateMediaType;
static fn_MFCreateAttributes pMFCreateAttributes;
static fn_MFPCreateMediaPlayer pMFPCreateMediaPlayer;

static int load_mf_procs(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    HMODULE hplay = LoadLibraryA("mfplay.dll");
    if (!hplat || !hplay) return 0;
    pMFStartup = (fn_MFStartup)(void *)GetProcAddress(hplat, "MFStartup");
    pMFShutdown = (fn_MFShutdown)(void *)GetProcAddress(hplat, "MFShutdown");
    pMFCreate2DMediaBuffer = (fn_MFCreate2DMediaBuffer)(void *)GetProcAddress(hplat, "MFCreate2DMediaBuffer");
    pMFCreateMediaBufferFromMediaType = (fn_MFCreateMediaBufferFromMediaType)(void *)GetProcAddress(hplat, "MFCreateMediaBufferFromMediaType");
    pMFCreateMediaType = (fn_MFCreateMediaType)(void *)GetProcAddress(hplat, "MFCreateMediaType");
    pMFCreateAttributes = (fn_MFCreateAttributes)(void *)GetProcAddress(hplat, "MFCreateAttributes");
    pMFPCreateMediaPlayer = (fn_MFPCreateMediaPlayer)(void *)GetProcAddress(hplay, "MFPCreateMediaPlayer");
    return pMFStartup && pMFShutdown && pMFCreate2DMediaBuffer && pMFCreateMediaBufferFromMediaType &&
           pMFCreateMediaType && pMFCreateAttributes && pMFPCreateMediaPlayer;
}

static void test_h10m2_mfbuffer_overflow(void)
{
    IMFMediaBuffer *buf = (IMFMediaBuffer *)(ULONG_PTR)0xdeadbeef;
    HRESULT hr;

    /* Exceeds 0xFFFFFFF0u on both x64 and i386: NV12, h=2, w=0x55555580 -> max=0x100000080 -> E_INVALIDARG */
    hr = pMFCreate2DMediaBuffer(0x55555580u, 2, FCC4('N','V','1','2'), FALSE, &buf);
    CHECK(hr == E_INVALIDARG && buf == NULL, "H10M-2 >0xFFFFFFF0u hr=0x%08lx buf=%p", (unsigned long)hr, (void *)buf);

    /* i386 32-bit size_t wraparound cases: (size_t)max + 128 wraps to 112 / 0 bytes on i386! */
    if (sizeof(void *) == 4) {
        buf = (IMFMediaBuffer *)(ULONG_PTR)0xdeadbeef;
        hr = pMFCreate2DMediaBuffer(0x55555540u, 2, FCC4('N','V','1','2'), FALSE, &buf);
        CHECK((hr == E_OUTOFMEMORY || hr == E_INVALIDARG) && buf == NULL,
              "H10M-2 i386 max=0xFFFFFFF0u wrap hr=0x%08lx buf=%p (must fail, not wrap to 112B)",
              (unsigned long)hr, (void *)buf);
        if (buf) IMFMediaBuffer_Release(buf);

        buf = (IMFMediaBuffer *)(ULONG_PTR)0xdeadbeef;
        hr = pMFCreate2DMediaBuffer(0x7FFFFFC0u, 1, FCC4('I','M','C','1'), FALSE, &buf);
        CHECK((hr == E_OUTOFMEMORY || hr == E_INVALIDARG) && buf == NULL,
              "H10M-2 i386 max=0xFFFFFF80u wrap-to-0 hr=0x%08lx buf=%p",
              (unsigned long)hr, (void *)buf);
        if (buf) IMFMediaBuffer_Release(buf);

        buf = (IMFMediaBuffer *)(ULONG_PTR)0xdeadbeef;
        hr = pMFCreate2DMediaBuffer(0x55555500u, 2, FCC4('N','V','1','2'), FALSE, &buf);
        CHECK((hr == E_OUTOFMEMORY || hr == E_INVALIDARG) && buf == NULL,
              "H10M-2 i386 max=0xFFFFFF00u OOM hr=0x%08lx buf=%p",
              (unsigned long)hr, (void *)buf);
        if (buf) IMFMediaBuffer_Release(buf);
    }

    /* Sibling check in MFCreateMediaBufferFromMediaType: uint64_t rate * duration wraparound (both arches) */
    IMFMediaType *mt = NULL;
    hr = pMFCreateMediaType(&mt);
    CHECK(hr == S_OK && mt != NULL, "H10M-2 MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (mt) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 0x80000000u);
        buf = (IMFMediaBuffer *)(ULONG_PTR)0xdeadbeef;
        hr = pMFCreateMediaBufferFromMediaType(mt, 0x200000000LL, 0, 16, &buf);
        CHECK(hr == E_INVALIDARG && buf == NULL,
              "H10M-2 MFCreateMediaBufferFromMediaType rate*duration overflow hr=0x%08lx buf=%p",
              (unsigned long)hr, (void *)buf);
        if (buf) IMFMediaBuffer_Release(buf);
        IMFMediaType_Release(mt);
    }

    /* Sanity: valid 2D buffer still works */
    buf = NULL;
    hr = pMFCreate2DMediaBuffer(64, 64, FCC4('N','V','1','2'), FALSE, &buf);
    CHECK(hr == S_OK && buf != NULL, "H10M-2 valid 64x64 NV12 hr=0x%08lx", (unsigned long)hr);
    if (buf) {
        DWORD max_len = 0;
        CHECK(IMFMediaBuffer_GetMaxLength(buf, &max_len) == S_OK && max_len >= 64 * 64 * 3 / 2,
              "H10M-2 valid NV12 GetMaxLength=%lu", (unsigned long)max_len);
        IMFMediaBuffer_Release(buf);
    }
}

/* ------------------------------------------------------------------ H10M-4: MFEngine & MFPlay worker unwind */

typedef struct {
    IMFMediaEngineNotify iface;
    volatile LONG refs;
    HANDLE ev_hit;
    HANDLE ev_block;
    volatile DWORD worker_tid;
    IMFMediaEngine *eng;
    HRESULT reentrant_hr;
    int mode; /* 1 = ExitThread(0), 2 = block for TerminateThread, 3 = re-entrant Shutdown + ExitThread(0) */
} UnwindEngineNotify;

static HRESULT WINAPI uen_qi(IMFMediaEngineNotify *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) {
        *out = self;
        IMFMediaEngineNotify_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI uen_addref(IMFMediaEngineNotify *self) { return (ULONG)InterlockedIncrement(&((UnwindEngineNotify *)self)->refs); }
static ULONG WINAPI uen_release(IMFMediaEngineNotify *self) { return (ULONG)InterlockedDecrement(&((UnwindEngineNotify *)self)->refs); }
static HRESULT WINAPI uen_event(IMFMediaEngineNotify *self, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    UnwindEngineNotify *n = (UnwindEngineNotify *)self;
    (void)ev; (void)p1; (void)p2;
    InterlockedExchange((volatile LONG *)&n->worker_tid, (LONG)GetCurrentThreadId());
    SetEvent(n->ev_hit);
    if (n->mode == 1) {
        ExitThread(0);
    } else if (n->mode == 2) {
        WaitForSingleObject(n->ev_block, 5000);
    } else if (n->mode == 3) {
        if (n->eng) n->reentrant_hr = IMFMediaEngine_Shutdown(n->eng);
        ExitThread(0);
    }
    return S_OK;
}
static IMFMediaEngineNotifyVtbl g_uen_vtbl = { uen_qi, uen_addref, uen_release, uen_event };

static void test_h10m4_mfengine_case(int mode, const char *label)
{
    IMFMediaEngineClassFactory *f = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&f);
    CHECK(hr == S_OK && f != NULL, "H10M-4 %s CoCreateInstance(MFMediaEngineClassFactory) hr=0x%08lx", label, (unsigned long)hr);
    if (!f) return;

    UnwindEngineNotify n;
    memset(&n, 0, sizeof n);
    n.iface.lpVtbl = &g_uen_vtbl;
    n.refs = 1;
    n.ev_hit = CreateEventW(NULL, TRUE, FALSE, NULL);
    n.ev_block = CreateEventW(NULL, TRUE, FALSE, NULL);
    n.mode = mode;

    IMFAttributes *a = NULL;
    CHECK(pMFCreateAttributes(&a, 2) == S_OK && a != NULL, "H10M-4 %s MFCreateAttributes", label);
    IMFMediaEngine *eng = NULL;
    if (a) {
        IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&n.iface);
        hr = IMFMediaEngineClassFactory_CreateInstance(f, 0, a, &eng);
        CHECK(hr == S_OK && eng != NULL, "H10M-4 %s CreateInstance hr=0x%08lx", label, (unsigned long)hr);
        IMFAttributes_Release(a);
    }
    IMFMediaEngineClassFactory_Release(f);

    if (eng) {
        n.eng = eng;
        n.reentrant_hr = E_FAIL;
        /* SetVolume queues C_VOLUME -> worker invokes notify(EV_VOLUMECHANGE) */
        CHECK(IMFMediaEngine_SetVolume(eng, 0.5) == S_OK, "H10M-4 %s SetVolume", label);
        CHECK(WaitForSingleObject(n.ev_hit, 3000) == WAIT_OBJECT_0, "H10M-4 %s callback hit", label);

        if (mode == 2 && n.worker_tid) {
            HANDLE hth = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, n.worker_tid);
            CHECK(hth != NULL, "H10M-4 %s OpenThread(%lu)", label, (unsigned long)n.worker_tid);
            if (hth) {
                CHECK(TerminateThread(hth, 0) != 0, "H10M-4 %s TerminateThread", label);
                CHECK(WaitForSingleObject(hth, 2000) == WAIT_OBJECT_0, "H10M-4 %s Wait terminated worker", label);
                CloseHandle(hth);
            }
        } else {
            Sleep(30);
        }

        if (mode == 3) {
            CHECK(n.reentrant_hr == S_OK, "H10M-4 %s re-entrant Shutdown hr=0x%08lx", label, (unsigned long)n.reentrant_hr);
            ULONGLONG t0 = GetTickCount64();
            IMFMediaEngine_Release(eng);
            ULONGLONG elapsed = GetTickCount64() - t0;
            CHECK(elapsed < 1500, "H10M-4 %s Release after re-entrant Shutdown+ExitThread stalled %llu ms",
                  label, (unsigned long long)elapsed);
        } else {
            ULONGLONG t0 = GetTickCount64();
            hr = IMFMediaEngine_Shutdown(eng);
            ULONGLONG elapsed = GetTickCount64() - t0;
            CHECK(hr == S_OK, "H10M-4 %s Shutdown hr=0x%08lx", label, (unsigned long)hr);
            CHECK(elapsed < 1500, "H10M-4 %s Shutdown stalled %llu ms (must not hit 10s worker_done timeout)",
                  label, (unsigned long long)elapsed);
            IMFMediaEngine_Release(eng);
        }
        CHECK(InterlockedCompareExchange(&n.refs, 0, 0) == 1,
              "H10M-4 %s notify refs=%ld after Shutdown+Release (expected 1, leaked)",
              label, (long)n.refs);
    }

    SetEvent(n.ev_block);
    CloseHandle(n.ev_hit);
    CloseHandle(n.ev_block);
}

typedef struct {
    IUnknown iface;
    volatile LONG refs;
} TrackedUnk;

static HRESULT WINAPI tu_qi(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) {
        *out = self;
        IUnknown_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((TrackedUnk *)self)->refs); }
static ULONG WINAPI tu_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((TrackedUnk *)self)->refs); }
static IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

typedef struct {
    IMFPMediaPlayerCallback iface;
    volatile LONG refs;
    HANDLE ev_entered;
    HANDLE ev_proceed;
} UnwindMfpCb;

static HRESULT WINAPI umc_qi(IMFPMediaPlayerCallback *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFPMediaPlayerCallback)) {
        *out = self;
        IMFPMediaPlayerCallback_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI umc_addref(IMFPMediaPlayerCallback *self) { return (ULONG)InterlockedIncrement(&((UnwindMfpCb *)self)->refs); }
static ULONG WINAPI umc_release(IMFPMediaPlayerCallback *self) { return (ULONG)InterlockedDecrement(&((UnwindMfpCb *)self)->refs); }
static void WINAPI umc_event(IMFPMediaPlayerCallback *self, MFP_EVENT_HEADER *hdr)
{
    UnwindMfpCb *cb = (UnwindMfpCb *)self;
    (void)hdr;
    SetEvent(cb->ev_entered);
    WaitForSingleObject(cb->ev_proceed, 3000);
    ExitThread(0);
}
static IMFPMediaPlayerCallbackVtbl g_umc_vtbl = { umc_qi, umc_addref, umc_release, umc_event };

static void test_h10m4_mfplay_exitthread(void)
{
    UnwindMfpCb cb;
    memset(&cb, 0, sizeof cb);
    cb.iface.lpVtbl = &g_umc_vtbl;
    cb.refs = 1;
    cb.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    cb.ev_proceed = CreateEventW(NULL, TRUE, FALSE, NULL);

    TrackedUnk obj1 = { { &g_tu_vtbl }, 1 };
    TrackedUnk obj2 = { { &g_tu_vtbl }, 1 };

    IMFPMediaPlayer *player = NULL;
    /* MFP_OPTION_FREE_THREADED_CALLBACK (1): delivers events directly on MediaPlayer::worker() */
    HRESULT hr = pMFPCreateMediaPlayer(NULL, FALSE, MFP_OPTION_FREE_THREADED_CALLBACK, &cb.iface, NULL, &player);
    CHECK(hr == S_OK && player != NULL, "H10M-4 MFPlay Create hr=0x%08lx", (unsigned long)hr);
    if (player) {
        hr = IMFPMediaPlayer_CreateMediaItemFromObject(player, &obj1.iface, FALSE, 0, NULL);
        CHECK(hr == S_OK, "H10M-4 MFPlay CreateMediaItemFromObject #1 hr=0x%08lx", (unsigned long)hr);
        CHECK(WaitForSingleObject(cb.ev_entered, 3000) == WAIT_OBJECT_0, "H10M-4 MFPlay callback entered");

        /* Queue a second command holding obj2 while worker is paused inside callback #1 */
        hr = IMFPMediaPlayer_CreateMediaItemFromObject(player, &obj2.iface, FALSE, 0, NULL);
        CHECK(hr == S_OK, "H10M-4 MFPlay CreateMediaItemFromObject #2 hr=0x%08lx", (unsigned long)hr);
        CHECK(InterlockedCompareExchange(&obj2.refs, 0, 0) >= 2, "H10M-4 MFPlay obj2 queued refs=%ld", (long)obj2.refs);

        /* Let worker ExitThread(0) out of callback #1 */
        SetEvent(cb.ev_proceed);
        Sleep(40);

        CHECK(IMFPMediaPlayer_Shutdown(player) == S_OK, "H10M-4 MFPlay Shutdown");
        IMFPMediaPlayer_Release(player);

        /* If worker's UnwindUndo cleared worker_started_ and dropped worker's ref,
         * Shutdown() drained cmds_ (releasing obj2) and Release() freed MediaPlayer. */
        CHECK(InterlockedCompareExchange(&obj2.refs, 0, 0) == 1,
              "H10M-4 MFPlay obj2 refs=%ld after Shutdown+Release (expected 1; cmds_ leaked!)", (long)obj2.refs);
        CHECK(InterlockedCompareExchange(&obj1.refs, 0, 0) == 1,
              "H10M-4 MFPlay obj1 refs=%ld after Shutdown+Release (expected 1)", (long)obj1.refs);
        CHECK(InterlockedCompareExchange(&cb.refs, 0, 0) == 1,
              "H10M-4 MFPlay cb refs=%ld after Shutdown+Release (expected 1)", (long)cb.refs);
    }
    CloseHandle(cb.ev_entered);
    CloseHandle(cb.ev_proceed);
}

static void test_h10m4_mfplay_shutdown_during_cb(void)
{
    UnwindMfpCb cb;
    memset(&cb, 0, sizeof cb);
    cb.iface.lpVtbl = &g_umc_vtbl;
    cb.refs = 1;
    cb.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    cb.ev_proceed = CreateEventW(NULL, TRUE, FALSE, NULL);

    TrackedUnk obj1 = { { &g_tu_vtbl }, 1 };
    TrackedUnk obj2 = { { &g_tu_vtbl }, 1 };

    IMFPMediaPlayer *player = NULL;
    HRESULT hr = pMFPCreateMediaPlayer(NULL, FALSE, MFP_OPTION_FREE_THREADED_CALLBACK, &cb.iface, NULL, &player);
    CHECK(hr == S_OK && player != NULL, "H10M-4 MFPlay(ShutdownDuringCb) Create hr=0x%08lx", (unsigned long)hr);
    if (player) {
        CHECK(IMFPMediaPlayer_CreateMediaItemFromObject(player, &obj1.iface, FALSE, 0, NULL) == S_OK,
              "H10M-4 MFPlay(ShutdownDuringCb) obj1");
        CHECK(WaitForSingleObject(cb.ev_entered, 3000) == WAIT_OBJECT_0,
              "H10M-4 MFPlay(ShutdownDuringCb) callback entered");

        /* Queue obj2 while worker is parked inside callback, then call Shutdown() BEFORE ExitThread! */
        CHECK(IMFPMediaPlayer_CreateMediaItemFromObject(player, &obj2.iface, FALSE, 0, NULL) == S_OK,
              "H10M-4 MFPlay(ShutdownDuringCb) obj2");
        CHECK(IMFPMediaPlayer_Shutdown(player) == S_OK, "H10M-4 MFPlay(ShutdownDuringCb) Shutdown");

        /* Now let worker ExitThread(0) out of callback, then Release() on app thread. */
        SetEvent(cb.ev_proceed);
        Sleep(40);
        IMFPMediaPlayer_Release(player);

        CHECK(InterlockedCompareExchange(&obj1.refs, 0, 0) == 1,
              "H10M-4 MFPlay(ShutdownDuringCb) obj1 refs=%ld (expected 1)", (long)obj1.refs);
        CHECK(InterlockedCompareExchange(&obj2.refs, 0, 0) == 1,
              "H10M-4 MFPlay(ShutdownDuringCb) obj2 refs=%ld (expected 1)", (long)obj2.refs);
        CHECK(InterlockedCompareExchange(&cb.refs, 0, 0) == 1,
              "H10M-4 MFPlay(ShutdownDuringCb) cb refs=%ld (expected 1)", (long)cb.refs);
    }
    CloseHandle(cb.ev_entered);
    CloseHandle(cb.ev_proceed);
}

/* ------------------------------------------------------------------ H10M-5: Non-blocking XAudio2 FX Process() */

typedef HRESULT (WINAPI *fn_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef HRESULT (WINAPI *fn_CreateAudioVolumeMeter)(IUnknown **);
typedef HRESULT (WINAPI *fn_CreateAudioReverb)(IUnknown **);
typedef HRESULT (__cdecl *fn_CreateFX)(REFCLSID, IUnknown **, const void *, UINT32);

#pragma pack(push, 1)
typedef struct {
    float WetDryMix;
    UINT32 ReflectionsDelay;
    BYTE ReverbDelay, RearDelay, SideDelay;
    BYTE PositionLeft, PositionRight, PositionMatrixLeft, PositionMatrixRight;
    BYTE EarlyDiffusion, LateDiffusion;
    BYTE LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF;
    float ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
    BOOL DisableLateField;
} REV_P29;
#pragma pack(pop)

typedef struct { float f0, g0, b0, f1, g1, b1, f2, g2, b2, f3, g3, b3; } FXEQ_P;
typedef struct { UINT32 Release, Loudness; } FXLIM_P;
typedef struct { float Diffusion, RoomSize; } FXREV_P;
typedef struct { float WetDryMix, Feedback, Delay; } FXECHO_P;
typedef struct { float *pPeakLevels, *pRMSLevels; UINT32 ChannelCount; } VM_LEVELS;

DEFINE_GUID(CLSID_FXEQ_, 0xF5E01117, 0xD6C4, 0x485A, 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA);
DEFINE_GUID(CLSID_FXMasteringLimiter_, 0xC4137916, 0x2BE1, 0x46FD, 0x85, 0x99, 0x44, 0x15, 0x36, 0xF4, 0x98, 0x56);
DEFINE_GUID(CLSID_FXReverb_, 0x7D9ACA56, 0xCB68, 0x4807, 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96);
DEFINE_GUID(CLSID_FXEcho_, 0x5039D740, 0xF736, 0x449A, 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87);

typedef struct {
    IXAPOParameters *params;
    const void *pA;
    const void *pB;
    UINT32 size;
    volatile LONG stop;
    HANDLE ev_started;
} FxHoldCtx;

static DWORD WINAPI fx_hold_thread(void *arg)
{
    FxHoldCtx *c = (FxHoldCtx *)arg;
    SetEvent(c->ev_started);
    /* Under TITANIA_TEST_FX_HOLD_MS=60, this SetParameters holds lock_ for 60 ms. */
    IXAPOParameters_SetParameters(c->params, c->pB, c->size);
    return 0;
}

static DWORD WINAPI fx_hammer_thread(void *arg)
{
    FxHoldCtx *c = (FxHoldCtx *)arg;
    BYTE tmp[64];
    int flip = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IXAPOParameters_SetParameters(c->params, (flip++ & 1) ? c->pA : c->pB, c->size);
        IXAPOParameters_GetParameters(c->params, tmp, c->size);
    }
    return 0;
}

static void check_xapo_nonblocking(const char *name, IUnknown *unk, const void *pA, const void *pB, UINT32 sz, int test_hold)
{
    IXAPO *xapo = NULL;
    IXAPOParameters *params = NULL;
    CHECK(IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo) == S_OK && xapo, "H10M-5 %s QI IXAPO", name);
    CHECK(IUnknown_QueryInterface(unk, &IID_IXAPOParameters, (void **)&params) == S_OK && params, "H10M-5 %s QI IXAPOParameters", name);
    if (!xapo || !params) {
        if (xapo) IXAPO_Release(xapo);
        if (params) IXAPOParameters_Release(params);
        return;
    }

    WAVEFORMATEX wf;
    make_f32_wf(&wf, 48000, 2);
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 256 };
    CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == S_OK, "H10M-5 %s LockForProcess", name);

    /* Initial params & readback */
    IXAPOParameters_SetParameters(params, pA, sz);
    BYTE readback[64];
    memset(readback, 0, sizeof readback);
    IXAPOParameters_GetParameters(params, readback, sz);
    CHECK(memcmp(readback, pA, sz) == 0, "H10M-5 %s SetParameters/GetParameters round-trip", name);

    float in_buf[256 * 2], out_buf[256 * 2];
    for (int i = 0; i < 256; i++) {
        float v = 0.4f * sinf(2.0f * 3.14159265f * 440.0f * (float)i / 48000.0f);
        in_buf[2 * i] = v;
        in_buf[2 * i + 1] = -v;
    }
    XAPO_PROCESS_BUFFER_PARAMETERS pin = { in_buf, XAPO_BUFFER_VALID, 256 };
    XAPO_PROCESS_BUFFER_PARAMETERS pout = { out_buf, XAPO_BUFFER_VALID, 256 };

    /* 1. Deterministic non-blocking test under simulated game-thread lock hold (TITANIA_TEST_FX_HOLD_MS=60). */
    if (test_hold) {
        FxHoldCtx hctx = { params, pA, pB, sz, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, fx_hold_thread, &hctx, 0, NULL);
        CHECK(th != NULL, "H10M-5 %s hold thread", name);
        WaitForSingleObject(hctx.ev_started, 1000);
        Sleep(10); /* let fx_hold_thread enter SetParameters and hold lock_ */

        ULONGLONG t0 = GetTickCount64();
        for (int i = 0; i < 10; i++) {
            IXAPO_Process(xapo, 1, &pin, 1, &pout, TRUE);
        }
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(dt < 30, "H10M-5 %s RT Process() blocked %llu ms while SetParameters held lock_ (expected < 30 ms)",
              name, (unsigned long long)dt);

        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(hctx.ev_started);

        /* Verify new params pB took effect after hold released */
        memset(readback, 0, sizeof readback);
        IXAPOParameters_GetParameters(params, readback, sz);
        CHECK(memcmp(readback, pB, sz) == 0, "H10M-5 %s pB persisted after hold", name);
        IXAPO_Process(xapo, 1, &pin, 1, &pout, TRUE);
    }

    /* 2. Concurrent hammer stress: 2 game threads hammering Set/Get while RT thread runs Process() */
    FxHoldCtx mctx = { params, pA, pB, sz, 0, NULL };
    HANDLE h1 = CreateThread(NULL, 0, fx_hammer_thread, &mctx, 0, NULL);
    HANDLE h2 = CreateThread(NULL, 0, fx_hammer_thread, &mctx, 0, NULL);
    int all_finite = 1;
    for (int iter = 0; iter < 60; iter++) {
        IXAPO_Process(xapo, 1, &pin, 1, &pout, TRUE);
        for (int s = 0; s < 256 * 2; s++) {
            if (!isfinite(out_buf[s])) { all_finite = 0; break; }
        }
    }
    InterlockedExchange(&mctx.stop, 1);
    if (h1) { WaitForSingleObject(h1, 2000); CloseHandle(h1); }
    if (h2) { WaitForSingleObject(h2, 2000); CloseHandle(h2); }
    CHECK(all_finite, "H10M-5 %s outputs remained finite under Set/Get contention", name);

    IXAPO_UnlockForProcess(xapo);
    IXAPOParameters_Release(params);
    IXAPO_Release(xapo);
}

static DWORD WINAPI vm_reader_thread(void *arg)
{
    FxHoldCtx *c = (FxHoldCtx *)arg;
    float pk[2] = { 0, 0 }, rms[2] = { 0, 0 };
    VM_LEVELS lv = { pk, rms, 2 };
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IXAPOParameters_GetParameters(c->params, &lv, sizeof lv);
    }
    return 0;
}

static void test_h10m5_xaudio2_fx(void)
{
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    CHECK(hxa != NULL, "H10M-5 LoadLibrary(xaudio2_9.dll)");
    if (!hxa) return;

    fn_XAudio2Create pXAudio2Create = (fn_XAudio2Create)(void *)GetProcAddress(hxa, "XAudio2Create");
    fn_CreateAudioVolumeMeter pCreateVM = (fn_CreateAudioVolumeMeter)(void *)GetProcAddress(hxa, "CreateAudioVolumeMeter");
    fn_CreateAudioReverb pCreateRev = (fn_CreateAudioReverb)(void *)GetProcAddress(hxa, "CreateAudioReverb");
    fn_CreateFX pCreateFX = (fn_CreateFX)(void *)GetProcAddress(hxa, "CreateFX");
    CHECK(pXAudio2Create && pCreateVM && pCreateRev && pCreateFX, "H10M-5 xaudio2_9 exports");
    if (!pXAudio2Create || !pCreateVM || !pCreateRev || !pCreateFX) return;

    const char *hold_env = getenv("TITANIA_TEST_FX_HOLD_MS");
    int test_hold = hold_env && atoi(hold_env) >= 40;

    /* VolumeMeter: wait-free atomic peak/RMS under concurrent GetParameters */
    IUnknown *vm_unk = NULL;
    CHECK(pCreateVM(&vm_unk) == S_OK && vm_unk, "H10M-5 CreateAudioVolumeMeter");
    if (vm_unk) {
        IXAPO *xapo = NULL;
        IXAPOParameters *params = NULL;
        IUnknown_QueryInterface(vm_unk, &IID_IXAPO, (void **)&xapo);
        IUnknown_QueryInterface(vm_unk, &IID_IXAPOParameters, (void **)&params);
        if (xapo && params) {
            WAVEFORMATEX wf;
            make_f32_wf(&wf, 48000, 2);
            XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 256 };
            CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == S_OK, "H10M-5 VolumeMeter LockForProcess");
            float buf[256 * 2];
            for (int i = 0; i < 256; i++) {
                buf[2 * i] = 0.5f;
                buf[2 * i + 1] = -0.25f;
            }
            XAPO_PROCESS_BUFFER_PARAMETERS pbuf = { buf, XAPO_BUFFER_VALID, 256 };
            FxHoldCtx rctx = { params, NULL, NULL, 0, 0, NULL };
            HANDLE r1 = CreateThread(NULL, 0, vm_reader_thread, &rctx, 0, NULL);
            HANDLE r2 = CreateThread(NULL, 0, vm_reader_thread, &rctx, 0, NULL);
            for (int i = 0; i < 120; i++) IXAPO_Process(xapo, 1, &pbuf, 1, &pbuf, TRUE);
            InterlockedExchange(&rctx.stop, 1);
            if (r1) { WaitForSingleObject(r1, 2000); CloseHandle(r1); }
            if (r2) { WaitForSingleObject(r2, 2000); CloseHandle(r2); }
            float pk[2] = { 0, 0 }, rms[2] = { 0, 0 };
            VM_LEVELS lv = { pk, rms, 2 };
            IXAPOParameters_GetParameters(params, &lv, sizeof lv);
            CHECK(fabsf(pk[0] - 0.5f) < 1e-4f && fabsf(pk[1] - 0.25f) < 1e-4f &&
                  fabsf(rms[0] - 0.5f) < 1e-4f && fabsf(rms[1] - 0.25f) < 1e-4f,
                  "H10M-5 VolumeMeter levels pk=(%.3f,%.3f) rms=(%.3f,%.3f)", pk[0], pk[1], rms[0], rms[1]);
            IXAPO_UnlockForProcess(xapo);
        }
        if (params) IXAPOParameters_Release(params);
        if (xapo) IXAPO_Release(xapo);
        IUnknown_Release(vm_unk);
    }

    /* AudioReverb */
    IUnknown *rev_unk = NULL;
    CHECK(pCreateRev(&rev_unk) == S_OK && rev_unk, "H10M-5 CreateAudioReverb");
    if (rev_unk) {
        REV_P29 a, b;
        memset(&a, 0, sizeof a);
        a.WetDryMix = 60.0f; a.ReflectionsDelay = 5; a.ReverbDelay = 5; a.RearDelay = 5; a.SideDelay = 5;
        a.PositionLeft = 6; a.PositionRight = 6; a.PositionMatrixLeft = 27; a.PositionMatrixRight = 27;
        a.EarlyDiffusion = 8; a.LateDiffusion = 8; a.LowEQGain = 8; a.LowEQCutoff = 4; a.HighEQGain = 8; a.HighEQCutoff = 4;
        a.RoomFilterFreq = 5000.0f; a.DecayTime = 1.2f; a.Density = 100.0f; a.RoomSize = 80.0f;
        b = a;
        b.WetDryMix = 90.0f; b.DecayTime = 2.5f; b.RoomSize = 40.0f; b.LowEQGain = 10; b.HighEQGain = 4;
        check_xapo_nonblocking("AudioReverb", rev_unk, &a, &b, sizeof a, test_hold);
        IUnknown_Release(rev_unk);
    }

    /* FXEQ */
    IUnknown *eq_unk = NULL;
    CHECK(pCreateFX(&CLSID_FXEQ_, &eq_unk, NULL, 0) == S_OK && eq_unk, "H10M-5 CreateFX(FXEQ)");
    if (eq_unk) {
        FXEQ_P a = { 100, 1.0f, 1.0f, 800, 2.0f, 1.0f, 2000, 1.0f, 1.0f, 10000, 1.0f, 1.0f };
        FXEQ_P b = { 120, 1.5f, 0.8f, 1000, 0.5f, 1.2f, 3000, 2.5f, 0.9f, 8000, 0.8f, 1.1f };
        check_xapo_nonblocking("FXEQ", eq_unk, &a, &b, sizeof a, test_hold);
        IUnknown_Release(eq_unk);
    }

    /* FXEcho */
    IUnknown *echo_unk = NULL;
    CHECK(pCreateFX(&CLSID_FXEcho_, &echo_unk, NULL, 0) == S_OK && echo_unk, "H10M-5 CreateFX(FXEcho)");
    if (echo_unk) {
        FXECHO_P a = { 0.4f, 0.3f, 100.0f };
        FXECHO_P b = { 0.7f, 0.6f, 250.0f };
        check_xapo_nonblocking("FXEcho", echo_unk, &a, &b, sizeof a, test_hold);
        IUnknown_Release(echo_unk);
    }

    /* FXMasteringLimiter */
    IUnknown *lim_unk = NULL;
    CHECK(pCreateFX(&CLSID_FXMasteringLimiter_, &lim_unk, NULL, 0) == S_OK && lim_unk, "H10M-5 CreateFX(FXMasteringLimiter)");
    if (lim_unk) {
        FXLIM_P a = { 6, 1000 };
        FXLIM_P b = { 12, 1500 };
        check_xapo_nonblocking("FXMasteringLimiter", lim_unk, &a, &b, sizeof a, test_hold);
        IUnknown_Release(lim_unk);
    }

    /* FXReverb */
    IUnknown *fxr_unk = NULL;
    CHECK(pCreateFX(&CLSID_FXReverb_, &fxr_unk, NULL, 0) == S_OK && fxr_unk, "H10M-5 CreateFX(FXReverb)");
    if (fxr_unk) {
        FXREV_P a = { 0.8f, 0.5f };
        FXREV_P b = { 0.4f, 0.9f };
        check_xapo_nonblocking("FXReverb", fxr_unk, &a, &b, sizeof a, test_hold);
        IUnknown_Release(fxr_unk);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    if (!load_mf_procs()) {
        printf("FAIL: could not load mfplat/mfplay exports\n");
        return 1;
    }
    CHECK(pMFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    test_h10m1_pw_destroy_race();
    test_h10m2_mfbuffer_overflow();
    test_h10m4_mfengine_case(1, "ExitThread");
    test_h10m4_mfengine_case(2, "TerminateThread");
    test_h10m4_mfengine_case(3, "ReentrantShutdownExitThread");
    test_h10m4_mfplay_exitthread();
    test_h10m4_mfplay_shutdown_during_cb();
    test_h10m5_xaudio2_fx();

    pMFShutdown();
    CoUninitialize();

    if (g_fails) {
        printf("TEST_H10_W1B_MEDIA_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H10_W1B_MEDIA_1440 OK (%d checks)\n", g_checks);
    return 0;
}
