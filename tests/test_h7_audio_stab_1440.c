/*
 * Regression tests for H7-B2-AUDIO-STAB-PERF:
 *  - DLS-1  (P1): AudioClient::Initialize pthread_create failure deletes stream_ under g_clients_lock (no UAF vs lose_all_clients/wake)
 *  - HPP-1  (P1): SpatialAudioObjectRenderStream::EndUpdatingAudioObjects steady-state mix, compaction, clamping & concurrency
 *  - DLS-6  (P1): XAudio2 Engine::free_voice/drain_doomed/run_pending off-lock AudioClient & XAPO teardown + AppCall on guest XAPO calls
 *  - HPP-12 (P3): XAudio2 VoiceImpl::GetOutputMatrix SBO (<=64 floats) & >64-float heap fallback
 *  - H7S-10 (P3): IMMDevice read-only PropertyStore::Commit returns E_ACCESSDENIED (matching SetValue & Win11 26100)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <spatialaudioclient.h>
#include <propsys.h>
#include <xaudio2.h>
#include <xapo.h>
#include <math.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef LONGLONG (WINAPI *audio_test_hook_t)(int);

static IMMDevice *get_default_render(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                  &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (!en) return NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    IMMDeviceEnumerator_Release(en);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    return dev;
}

/* ------------------------------------------------------------------ 1. H7S-10: PropertyStore::Commit */

static void test_h7s10_propstore_commit(void)
{
    IMMDevice *dev = get_default_render();
    if (!dev) return;

    PROPERTYKEY pk = { { 0x1da5d803, 0xd492, 0x4edd, { 0x8c, 0x23, 0xe0, 0xc0, 0xff, 0xee, 0x7f, 0x00 } }, 0x7f };
    PROPVARIANT pv;
    PropVariantInit(&pv);
    pv.vt = VT_UI4;
    pv.ulVal = 0x42;

    IPropertyStore *ps = NULL;
    HRESULT hr = IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps);
    CHECK(hr == S_OK && ps != NULL, "OpenPropertyStore(STGM_READ) hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        hr = IPropertyStore_SetValue(ps, &pk, &pv);
        CHECK(hr == E_ACCESSDENIED, "PropertyStore::SetValue(STGM_READ) expected E_ACCESSDENIED, got 0x%08lx", (unsigned long)hr);
        hr = IPropertyStore_Commit(ps);
        CHECK(hr == E_ACCESSDENIED, "PropertyStore::Commit(STGM_READ) expected E_ACCESSDENIED, got 0x%08lx", (unsigned long)hr);
        IPropertyStore_Release(ps);
    }

    IPropertyStore *ps2 = NULL;
    hr = IMMDevice_OpenPropertyStore(dev, STGM_READWRITE, &ps2);
    CHECK(hr == S_OK && ps2 != NULL, "OpenPropertyStore(STGM_READWRITE) hr=0x%08lx", (unsigned long)hr);
    if (ps2) {
        hr = IPropertyStore_SetValue(ps2, &pk, &pv);
        CHECK(hr == E_ACCESSDENIED, "PropertyStore::SetValue(STGM_READWRITE) expected E_ACCESSDENIED, got 0x%08lx", (unsigned long)hr);
        hr = IPropertyStore_Commit(ps2);
        CHECK(hr == E_ACCESSDENIED, "PropertyStore::Commit(STGM_READWRITE) expected E_ACCESSDENIED, got 0x%08lx", (unsigned long)hr);
        IPropertyStore_Release(ps2);
    }

    IMMDevice_Release(dev);
}

/* ------------------------------------------------------------------ 2. HPP-12: XAudio2 GetOutputMatrix SBO + fallback */

static void test_hpp12_get_output_matrix(xa2_create_t xa2_create)
{
    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *mv = NULL;
    CHECK(xa2_create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "XAudio2Create");
    if (!xa) return;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv, "CreateMasteringVoice");
    if (!mv) { IXAudio2_Release(xa); return; }

    /* Submixes of 8 ch (SBO boundary 8x8=64) and 16 ch (heap fallback 10x8=80, 16x8=128) */
    IXAudio2SubmixVoice *sub8 = NULL;
    CHECK(IXAudio2_CreateSubmixVoice(xa, &sub8, 8, 48000, 0, 0, NULL, NULL) == S_OK && sub8, "CreateSubmixVoice(8ch)");

    /* 2x2 default send (dst == NULL and explicit dst) */
    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    IXAudio2SourceVoice *sv2 = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &sv2, &wf, 0, 2.0f, NULL, NULL, NULL) == S_OK && sv2, "CreateSourceVoice(2ch)");
    if (sv2) {
        float in22[4] = { 0.25f, 0.5f, 0.75f, 1.25f };
        float out22[4] = { -1, -1, -1, -1 };
        CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv2, NULL, 2, 2, in22, XAUDIO2_COMMIT_NOW) == S_OK, "SetOutputMatrix 2x2");
        IXAudio2SourceVoice_GetOutputMatrix(sv2, NULL, 2, 2, out22);
        CHECK(memcmp(in22, out22, sizeof in22) == 0, "GetOutputMatrix 2x2 NULL dst");

        memset(out22, 0, sizeof out22);
        IXAudio2SourceVoice_GetOutputMatrix(sv2, (IXAudio2Voice *)mv, 2, 2, out22);
        CHECK(memcmp(in22, out22, sizeof in22) == 0, "GetOutputMatrix 2x2 explicit dst");

        /* Mismatched channel dimensions must leave output untouched */
        float guard[4] = { 9.0f, 9.0f, 9.0f, 9.0f };
        IXAudio2SourceVoice_GetOutputMatrix(sv2, NULL, 1, 2, guard);
        CHECK(guard[0] == 9.0f && guard[1] == 9.0f, "GetOutputMatrix bad sch leaves output untouched");
        IXAudio2SourceVoice_GetOutputMatrix(sv2, NULL, 2, 2, NULL);
        IXAudio2SourceVoice_GetOutputMatrix(sv2, NULL, 0, 2, guard);

        /* Hot loop to exercise SBO path */
        for (int i = 0; i < 2000; i++) {
            IXAudio2SourceVoice_GetOutputMatrix(sv2, NULL, 2, 2, out22);
        }
        CHECK(out22[0] == 0.25f && out22[3] == 1.25f, "GetOutputMatrix 2x2 hot loop");
        IXAudio2SourceVoice_DestroyVoice(sv2);
    }

    if (sub8) {
        XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)sub8 };
        XAUDIO2_VOICE_SENDS sends = { 1, &sd };

        /* Exact SBO boundary: 8x8 = 64 floats */
        WAVEFORMATEX wf8 = { WAVE_FORMAT_IEEE_FLOAT, 8, 48000, 48000 * 32, 32, 32, 0 };
        IXAudio2SourceVoice *sv8 = NULL;
        CHECK(IXAudio2_CreateSourceVoice(xa, &sv8, &wf8, 0, 2.0f, NULL, &sends, NULL) == S_OK && sv8, "CreateSourceVoice(8ch)");
        if (sv8) {
            float in64[64], out64[64];
            for (int i = 0; i < 64; i++) in64[i] = (float)(i + 1) * 0.01f;
            memset(out64, 0, sizeof out64);
            CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv8, (IXAudio2Voice *)sub8, 8, 8, in64, XAUDIO2_COMMIT_NOW) == S_OK, "SetOutputMatrix 8x8");
            for (int r = 0; r < 1000; r++)
                IXAudio2SourceVoice_GetOutputMatrix(sv8, (IXAudio2Voice *)sub8, 8, 8, out64);
            CHECK(memcmp(in64, out64, sizeof in64) == 0, "GetOutputMatrix 8x8 SBO boundary");
            IXAudio2SourceVoice_DestroyVoice(sv8);
        }

        /* Heap fallback: 10x8 = 80 floats (> 64) and 16x8 = 128 floats */
        WAVEFORMATEX wf10 = { WAVE_FORMAT_IEEE_FLOAT, 10, 48000, 48000 * 40, 40, 32, 0 };
        IXAudio2SourceVoice *sv10 = NULL;
        CHECK(IXAudio2_CreateSourceVoice(xa, &sv10, &wf10, 0, 2.0f, NULL, &sends, NULL) == S_OK && sv10, "CreateSourceVoice(10ch)");
        if (sv10) {
            float in80[80], out80[80];
            for (int i = 0; i < 80; i++) in80[i] = (float)(i + 1) * 0.005f;
            memset(out80, 0, sizeof out80);
            CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv10, (IXAudio2Voice *)sub8, 10, 8, in80, XAUDIO2_COMMIT_NOW) == S_OK, "SetOutputMatrix 10x8");
            IXAudio2SourceVoice_GetOutputMatrix(sv10, (IXAudio2Voice *)sub8, 10, 8, out80);
            CHECK(memcmp(in80, out80, sizeof in80) == 0, "GetOutputMatrix 10x8 (>64 heap fallback)");
            IXAudio2SourceVoice_DestroyVoice(sv10);
        }

        WAVEFORMATEX wf16 = { WAVE_FORMAT_IEEE_FLOAT, 16, 48000, 48000 * 64, 64, 32, 0 };
        IXAudio2SourceVoice *sv16 = NULL;
        CHECK(IXAudio2_CreateSourceVoice(xa, &sv16, &wf16, 0, 2.0f, NULL, &sends, NULL) == S_OK && sv16, "CreateSourceVoice(16ch)");
        if (sv16) {
            float in128[128], out128[128];
            for (int i = 0; i < 128; i++) in128[i] = (float)(i + 1) * 0.0025f;
            memset(out128, 0, sizeof out128);
            CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv16, (IXAudio2Voice *)sub8, 16, 8, in128, XAUDIO2_COMMIT_NOW) == S_OK, "SetOutputMatrix 16x8");
            IXAudio2SourceVoice_GetOutputMatrix(sv16, (IXAudio2Voice *)sub8, 16, 8, out128);
            CHECK(memcmp(in128, out128, sizeof in128) == 0, "GetOutputMatrix 16x8 (>64 heap fallback)");
            IXAudio2SourceVoice_DestroyVoice(sv16);
        }

        IXAudio2SubmixVoice_DestroyVoice(sub8);
    }

    IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
}

/* ------------------------------------------------------------------ 3. HPP-1: SpatialAudio steady-state & concurrency */

typedef struct {
    ISpatialAudioObjectRenderStream *stream;
    volatile LONG stop;
    volatile LONG iters;
} SpatialStressCtx;

static DWORD WINAPI spatial_reader_thread(void *arg)
{
    SpatialStressCtx *ctx = (SpatialStressCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        UINT32 avail = 0;
        HRESULT hr = ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(ctx->stream, &avail);
        if (hr != S_OK || avail > 8) return 1;
        /* Concurrent EndUpdatingAudioObjects must serialize cleanly on submit_lock_ (either S_OK or OUT_OF_ORDER) */
        hr = ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(ctx->stream);
        if (hr != S_OK && hr != SPTLAUDCLNT_E_OUT_OF_ORDER) return 2;
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_hpp1_spatial_audio_mix(void)
{
    IMMDevice *dev = get_default_render();
    if (!dev) return;

    ISpatialAudioClient *sac = NULL;
    IAudioFormatEnumerator *afe = NULL;
    WAVEFORMATEX *fmt = NULL;
    ISpatialAudioObjectRenderStream *s = NULL;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");

    HRESULT hr = IMMDevice_Activate(dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac);
    CHECK(hr == S_OK && sac, "Activate ISpatialAudioClient hr=0x%08lx", (unsigned long)hr);
    if (!sac) { CloseHandle(ev); IMMDevice_Release(dev); return; }

    hr = ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(sac, &afe);
    CHECK(hr == S_OK && afe && IAudioFormatEnumerator_GetFormat(afe, 0, &fmt) == S_OK && fmt, "GetFormat");
    if (!fmt) { if (afe) IAudioFormatEnumerator_Release(afe); ISpatialAudioClient_Release(sac); CloseHandle(ev); IMMDevice_Release(dev); return; }

    SpatialAudioObjectRenderStreamActivationParams ap;
    memset(&ap, 0, sizeof ap);
    ap.ObjectFormat = fmt;
    ap.StaticObjectTypeMask = AudioObjectType_FrontLeft | AudioObjectType_FrontRight;
    ap.MaxDynamicObjectCount = 8;
    ap.Category = AudioCategory_GameEffects;
    ap.EventHandle = ev;

    PROPVARIANT pv;
    PropVariantInit(&pv);
    pv.vt = VT_BLOB;
    pv.blob.cbSize = sizeof ap;
    pv.blob.pBlobData = (BYTE *)&ap;

    hr = ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&s);
    CHECK(hr == S_OK && s, "ActivateSpatialAudioStream hr=0x%08lx", (unsigned long)hr);
    if (!s) goto done;

    CHECK(ISpatialAudioObjectRenderStream_Start(s) == S_OK, "Spatial Start");

    /* Phase A: verify object compaction (keep active, drop un-updated & EOS) + NaN/clamp + silent quantums */
    ISpatialAudioObject *fl = NULL, *d1 = NULL, *d2 = NULL, *d3 = NULL;
    CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_FrontLeft, &fl) == S_OK && fl, "Activate FL");
    CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_Dynamic, &d1) == S_OK && d1, "Activate d1");
    CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_Dynamic, &d2) == S_OK && d2, "Activate d2");
    CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_Dynamic, &d3) == S_OK && d3, "Activate d3");

    UINT32 avail = 0, frames = 0;
    CHECK(ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(s, &avail) == S_OK && avail == 5, "avail==5 got %u", avail);

    CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, &avail, &frames) == S_OK && frames > 0, "Begin q1");
    BYTE *buf = NULL;
    UINT32 bytes = 0;
    /* Update fl (with clamping & NaN), update d1 (keep alive), EOS d2, leave d3 un-updated */
    if (fl && ISpatialAudioObject_GetBuffer(fl, &buf, &bytes) == S_OK && buf) {
        float *f = (float *)buf;
        UINT32 n = bytes / sizeof(float);
        for (UINT32 i = 0; i < n; i++) f[i] = (i == 0) ? 2.5f : (i == 1) ? -2.5f : (i == 2) ? NAN : 0.25f;
    }
    if (d1) {
        ISpatialAudioObject_SetPosition(d1, -0.5f, 0.2f, -1.0f);
        ISpatialAudioObject_SetVolume(d1, 0.8f);
        if (ISpatialAudioObject_GetBuffer(d1, &buf, &bytes) == S_OK && buf) {
            float *f = (float *)buf;
            UINT32 n = bytes / sizeof(float);
            for (UINT32 i = 0; i < n; i++) f[i] = 0.5f;
        }
    }
    if (d2) {
        if (ISpatialAudioObject_GetBuffer(d2, &buf, &bytes) == S_OK && buf) {
            float *f = (float *)buf;
            UINT32 n = bytes / sizeof(float);
            for (UINT32 i = 0; i < n; i++) f[i] = 0.25f;
        }
        CHECK(ISpatialAudioObject_SetEndOfStream(d2, frames / 2) == S_OK, "d2 SetEndOfStream");
    }
    CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(s) == S_OK, "End q1");

    /* Check exact compaction results */
    BOOL act = FALSE;
    CHECK(ISpatialAudioObject_IsActive(fl, &act) == S_OK && act == TRUE, "fl stays active");
    CHECK(ISpatialAudioObject_IsActive(d1, &act) == S_OK && act == TRUE, "d1 stays active");
    CHECK(ISpatialAudioObject_IsActive(d2, &act) == S_OK && act == FALSE, "d2 deactivated by EOS");
    CHECK(ISpatialAudioObject_IsActive(d3, &act) == S_OK && act == FALSE, "d3 deactivated because un-updated");
    CHECK(ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(s, &avail) == S_OK && avail == 7, "avail==7 after compaction, got %u", avail);
    ISpatialAudioObject_Release(d2);
    ISpatialAudioObject_Release(d3);

    /* Phase B: 200 steady-state quantums (mix + silent) */
    for (int q = 0; q < 200; q++) {
        CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, &avail, &frames) == S_OK && frames > 0, "Begin q=%d", q);
        if (fl && ISpatialAudioObject_GetBuffer(fl, &buf, &bytes) == S_OK && buf) {
            float *f = (float *)buf;
            f[0] = 0.1f;
        }
        if (d1 && ISpatialAudioObject_GetBuffer(d1, &buf, &bytes) == S_OK && buf) {
            float *f = (float *)buf;
            f[0] = -0.1f;
        }
        CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(s) == S_OK, "End q=%d", q);
    }

    /* Silent quantum drops fl and d1 -> avail returns to 8 */
    CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, &avail, &frames) == S_OK, "Begin silent");
    CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(s) == S_OK, "End silent");
    CHECK(ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(s, &avail) == S_OK && avail == 8, "avail==8 after silent quantum, got %u", avail);
    ISpatialAudioObject_Release(fl);
    ISpatialAudioObject_Release(d1);

    /* Phase C: concurrent submit_lock_ stress (no race on reusable mix_buf_) */
    SpatialStressCtx sctx = { s, 0, 0 };
    HANDLE rt = CreateThread(NULL, 0, spatial_reader_thread, &sctx, 0, NULL);
    CHECK(rt != NULL, "CreateThread spatial_reader");
    for (int q = 0; q < 100; q++) {
        ISpatialAudioObject *dyn = NULL;
        if (ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_Dynamic, &dyn) == S_OK && dyn) {
            if (ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, &avail, &frames) == S_OK) {
                if (ISpatialAudioObject_GetBuffer(dyn, &buf, &bytes) == S_OK && buf)
                    ((float *)buf)[0] = 0.5f;
                ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(s);
            }
            ISpatialAudioObject_Release(dyn);
        }
    }
    InterlockedExchange(&sctx.stop, 1);
    DWORD rc = 99;
    CHECK(WaitForSingleObject(rt, 3000) == WAIT_OBJECT_0, "spatial_reader join");
    GetExitCodeThread(rt, &rc);
    CloseHandle(rt);
    CHECK(rc == 0, "spatial_reader exit=%lu", (unsigned long)rc);

    ISpatialAudioObjectRenderStream_Stop(s);
    ISpatialAudioObjectRenderStream_Release(s);
done:
    IAudioFormatEnumerator_Release(afe);
    ISpatialAudioClient_Release(sac);
    CloseHandle(ev);
    IMMDevice_Release(dev);
}

/* ------------------------------------------------------------------ 4. DLS-6: XAudio2 off-lock teardown & AppCall */

static jmp_buf g_jb;
static volatile LONG g_av_armed;
static DWORD g_av_tid;

static LONG CALLBACK dls6_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        GetCurrentThreadId() != g_av_tid || !g_av_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    longjmp(g_jb, 1);
}

typedef struct TestXapo {
    const IXAPOVtbl *xapo_vtbl;
    const IXAPOParametersVtbl *params_vtbl;
    volatile LONG refs;
    volatile LONG unlocked;
    volatile LONG set_calls;
    volatile LONG get_calls;
    volatile LONG last_param;
    /* Probe controls */
    HANDLE hit_ev;
    volatile LONG go_flag;
    volatile LONG spin_cnt;
    volatile LONG ran_while_suspended;
    volatile LONG check_lock_free;
    volatile LONG probe_addref;
    volatile LONG probe_setparams;
    volatile LONG probe_release;
    volatile LONG probe_unlock;
    volatile LONG probe_xapo_release;
    volatile LONG probe_timed_out;
    /* Re-entrant CommitChanges (lock.depth > 1) */
    volatile LONG recurse_commit;
    IXAudio2 *xa;
    IXAudio2SourceVoice *sv;
    /* Fault injection */
    volatile LONG fault_addref;
    volatile LONG fault_setparams;
} TestXapo;

static TestXapo *xapo_from_params(IXAPOParameters *p)
{
    return (TestXapo *)((char *)p - offsetof(TestXapo, params_vtbl));
}

static void trigger_suspend_probe(TestXapo *x, LONG lock_free)
{
    InterlockedExchange(&x->go_flag, 0);
    InterlockedExchange(&x->check_lock_free, lock_free);
    SetEvent(x->hit_ev);
    /* Spin in user mode (no blocking syscall) so tt_nosuspend > 0 genuinely prevents SuspendThread from stopping us! */
    ULONGLONG t0 = GetTickCount64();
    while (!InterlockedCompareExchange(&x->go_flag, 0, 0)) {
        InterlockedIncrement(&x->spin_cnt);
        if (GetTickCount64() - t0 >= 500) {
            InterlockedIncrement(&x->probe_timed_out);
            break;
        }
        YieldProcessor();
    }
}

static void trigger_av_now(void)
{
    volatile int *bad = (volatile int *)(uintptr_t)0x10;
    (void)*bad;
}

/* IXAPO methods */
static HRESULT WINAPI tx_qi(IXAPO *This, REFIID iid, void **out)
{
    TestXapo *x = (TestXapo *)This;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IXAPO)) {
        InterlockedIncrement(&x->refs);
        *out = &x->xapo_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_IXAPOParameters)) {
        InterlockedIncrement(&x->refs);
        *out = &x->params_vtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tx_addref(IXAPO *This)
{
    TestXapo *x = (TestXapo *)This;
    return (ULONG)InterlockedIncrement(&x->refs);
}
static ULONG WINAPI tx_release(IXAPO *This)
{
    TestXapo *x = (TestXapo *)This;
    if (InterlockedCompareExchange(&x->probe_xapo_release, 0, 1) == 1) {
        trigger_suspend_probe(x, 1);
    }
    return (ULONG)InterlockedDecrement(&x->refs);
}
static HRESULT WINAPI tx_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **pp)
{
    (void)This;
    XAPO_REGISTRATION_PROPERTIES *rp = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof *rp);
    if (!rp) return E_OUTOFMEMORY;
    memset(rp, 0, sizeof *rp);
    rp->Flags = XAPO_FLAG_INPLACE_SUPPORTED | XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_FRAMERATE_MUST_MATCH;
    rp->MinInputBufferCount = rp->MaxInputBufferCount = 1;
    rp->MinOutputBufferCount = rp->MaxOutputBufferCount = 1;
    *pp = rp;
    return S_OK;
}
static HRESULT WINAPI tx_fmt(IXAPO *This, const WAVEFORMATEX *o, const WAVEFORMATEX *i, WAVEFORMATEX **s)
{ (void)This; (void)o; (void)i; if (s) *s = NULL; return S_OK; }
static HRESULT WINAPI tx_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI tx_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI tx_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *i,
                              UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *o)
{ (void)This; (void)ni; (void)i; (void)no; (void)o; return S_OK; }
static void WINAPI tx_unlock(IXAPO *This)
{
    TestXapo *x = (TestXapo *)This;
    InterlockedIncrement(&x->unlocked);
    if (InterlockedCompareExchange(&x->probe_unlock, 0, 1) == 1) {
        trigger_suspend_probe(x, 1);
    }
}
static void WINAPI tx_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                              UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    (void)This; (void)ni; (void)no; (void)en;
    out->ValidFrameCount = in->ValidFrameCount;
    out->BufferFlags = in->BufferFlags;
}
static UINT32 WINAPI tx_calc(IXAPO *This, UINT32 n) { (void)This; return n; }

/* IXAPOParameters methods */
static HRESULT WINAPI tp_qi(IXAPOParameters *This, REFIID iid, void **out)
{
    return tx_qi((IXAPO *)xapo_from_params(This), iid, out);
}
static ULONG WINAPI tp_addref(IXAPOParameters *This)
{
    TestXapo *x = xapo_from_params(This);
    ULONG r = (ULONG)InterlockedIncrement(&x->refs);
    if (InterlockedCompareExchange(&x->probe_addref, 0, 1) == 1) {
        /* Engine::lock is held during AddRef, so test SuspendThread only (not GetPerformanceData) */
        trigger_suspend_probe(x, 0);
    }
    if (InterlockedCompareExchange(&x->recurse_commit, 0, 1) == 1) {
        /* Re-enter CommitChanges while outer Engine::lock is held (lock.depth == 2!) */
        LONG v = 777;
        IXAudio2SourceVoice_SetEffectParameters(x->sv, 0, &v, sizeof v, 2);
        InterlockedExchange(&x->probe_setparams, 1);
        InterlockedExchange(&x->probe_release, 1);
        IXAudio2_CommitChanges(x->xa, 2);
    }
    if (InterlockedCompareExchange(&x->fault_addref, 0, 1) == 1) {
        trigger_av_now();
    }
    return r;
}
static ULONG WINAPI tp_release(IXAPOParameters *This)
{
    TestXapo *x = xapo_from_params(This);
    if (InterlockedCompareExchange(&x->probe_release, 0, 1) == 1) {
        /* Inside recursive commit lock.depth>1, Engine::lock may still be held; only probe SuspendThread */
        trigger_suspend_probe(x, 0);
    }
    return (ULONG)InterlockedDecrement(&x->refs);
}
static void WINAPI tp_set(IXAPOParameters *This, const void *p, UINT32 sz)
{
    TestXapo *x = xapo_from_params(This);
    InterlockedIncrement(&x->set_calls);
    if (p && sz >= sizeof(LONG)) InterlockedExchange(&x->last_param, *(const LONG *)p);
    if (InterlockedCompareExchange(&x->probe_setparams, 0, 1) == 1) {
        /* If called from recurse_commit (depth>1), lock is held; caller chooses check_lock_free */
        trigger_suspend_probe(x, InterlockedCompareExchange(&x->check_lock_free, 0, 0));
    }
    if (InterlockedCompareExchange(&x->fault_setparams, 0, 1) == 1) {
        trigger_av_now();
    }
}
static void WINAPI tp_get(IXAPOParameters *This, void *p, UINT32 sz)
{
    TestXapo *x = xapo_from_params(This);
    InterlockedIncrement(&x->get_calls);
    if (p && sz >= sizeof(LONG)) *(LONG *)p = InterlockedCompareExchange(&x->last_param, 0, 0);
}

static const IXAPOVtbl g_tx_vtbl = {
    tx_qi, tx_addref, tx_release, tx_props, tx_fmt, tx_fmt,
    tx_init, tx_reset, tx_lock, tx_unlock, tx_process, tx_calc, tx_calc
};
static const IXAPOParametersVtbl g_tp_vtbl = {
    tp_qi, tp_addref, tp_release, tp_set, tp_get
};

typedef struct {
    TestXapo *x;
    HANDLE target_thread;
    volatile LONG stop;
    volatile LONG susp_fails;
    volatile LONG perf_ok;
} ProbeThreadCtx;

static DWORD WINAPI probe_worker(void *arg)
{
    ProbeThreadCtx *ctx = (ProbeThreadCtx *)arg;
    for (;;) {
        DWORD w = WaitForSingleObject(ctx->x->hit_ev, 50);
        if (w == WAIT_TIMEOUT) {
            if (InterlockedCompareExchange(&ctx->stop, 0, 0)) break;
            continue;
        }
        if (InterlockedCompareExchange(&ctx->stop, 0, 0)) break;
        if (InterlockedCompareExchange(&ctx->x->check_lock_free, 0, 0)) {
            XAUDIO2_PERFORMANCE_DATA pd;
            memset(&pd, 0, sizeof pd);
            IXAudio2_GetPerformanceData(ctx->x->xa, &pd);
            InterlockedIncrement(&ctx->perf_ok);
        }
        DWORD sc = SuspendThread(ctx->target_thread);
        if (sc == (DWORD)-1) {
            InterlockedIncrement(&ctx->susp_fails);
        } else {
            LONG c0 = InterlockedCompareExchange(&ctx->x->spin_cnt, 0, 0);
            Sleep(25);
            LONG c1 = InterlockedCompareExchange(&ctx->x->spin_cnt, 0, 0);
            if (c1 != c0) InterlockedIncrement(&ctx->x->ran_while_suspended);
            ResumeThread(ctx->target_thread);
        }
        InterlockedExchange(&ctx->x->go_flag, 1);
    }
    return 0;
}

static DWORD WINAPI perf_check_thread(void *arg)
{
    IXAudio2 *xa = (IXAudio2 *)arg;
    XAUDIO2_PERFORMANCE_DATA pd;
    memset(&pd, 0, sizeof pd);
    IXAudio2_GetPerformanceData(xa, &pd);
    return 0;
}

/* Engine callback that destroys voices during OnProcessingPassEnd (exercises Engine::drain_doomed) */
typedef struct {
    const IXAudio2EngineCallbackVtbl *lpVtbl;
    volatile LONG armed;
    IXAudio2SourceVoice *sv;
    IXAudio2MasteringVoice *mv;
    HANDLE done_ev;
} DoomEngineCb;

static void WINAPI doom_start(IXAudio2EngineCallback *This) { (void)This; }
static void WINAPI doom_end(IXAudio2EngineCallback *This)
{
    DoomEngineCb *c = (DoomEngineCb *)This;
    if (InterlockedCompareExchange(&c->armed, 0, 1) == 1) {
        if (c->sv) IXAudio2SourceVoice_DestroyVoice(c->sv);
        if (c->mv) IXAudio2MasteringVoice_DestroyVoice(c->mv);
        SetEvent(c->done_ev);
    }
}
static void WINAPI doom_err(IXAudio2EngineCallback *This, HRESULT hr) { (void)This; (void)hr; }
static const IXAudio2EngineCallbackVtbl g_doom_vtbl = { doom_start, doom_end, doom_err };

typedef struct {
    IXAudio2 *xa;
    HANDLE main_thread;
    volatile LONG stop;
    volatile LONG loops;
} TeardownStressCtx;

static DWORD WINAPI teardown_stress_worker(void *arg)
{
    TeardownStressCtx *ctx = (TeardownStressCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        XAUDIO2_PERFORMANCE_DATA pd;
        IXAudio2_GetPerformanceData(ctx->xa, &pd);
        DWORD sc = SuspendThread(ctx->main_thread);
        if (sc != (DWORD)-1) ResumeThread(ctx->main_thread);
        InterlockedIncrement(&ctx->loops);
        Sleep(1);
    }
    return 0;
}

static void test_dls6_xaudio2_lock_appcall_and_teardown(xa2_create_t xa2_create)
{
    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *mv = NULL;
    CHECK(xa2_create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "DLS-6 XAudio2Create");
    if (!xa) return;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv, "DLS-6 CreateMasteringVoice");
    if (!mv) { IXAudio2_Release(xa); return; }

    TestXapo tx;
    memset(&tx, 0, sizeof tx);
    tx.xapo_vtbl = &g_tx_vtbl;
    tx.params_vtbl = &g_tp_vtbl;
    tx.refs = 1;
    tx.hit_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    tx.xa = xa;

    HANDLE cur_h = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_h,
                    THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, 0);
    CHECK(cur_h != NULL, "DuplicateHandle(GetCurrentThread)");

    ProbeThreadCtx pctx = { &tx, cur_h, 0, 0, 0 };
    HANDLE pt = CreateThread(NULL, 0, probe_worker, &pctx, 0, NULL);
    CHECK(pt != NULL, "CreateThread(probe_worker)");

    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&tx.xapo_vtbl, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN chain = { 1, &ed };
    IXAudio2SourceVoice *sv = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, &chain) == S_OK && sv, "DLS-6 CreateSourceVoice with TestXapo");
    tx.sv = sv;

    if (sv) {
        /* 4a-1: CommitChanges(OP_FX_PARAMS) -> params->AddRef() must allow SuspendThread (AppCall) */
        LONG val = 111;
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, &val, sizeof val, 1) == S_OK, "Queue OP_FX_PARAMS");
        InterlockedExchange(&tx.probe_addref, 1);
        CHECK(IXAudio2_CommitChanges(xa, 1) == S_OK, "CommitChanges(1)");
        CHECK(tx.probe_timed_out == 0 && tx.ran_while_suspended == 0,
              "DLS-6: CommitChanges OP_FX_PARAMS AddRef not suspendable (timeouts=%ld ran=%ld)", (long)tx.probe_timed_out, (long)tx.ran_while_suspended);
        InterlockedExchange(&tx.ran_while_suspended, 0);
        CHECK(tx.last_param == 111, "CommitChanges(1) applied param=%ld", (long)tx.last_param);

        /* 4a-2: CommitChanges(OP_FX_PARAMS, depth==1) -> SetParameters runs OFF Engine::lock & allows SuspendThread */
        val = 222;
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, &val, sizeof val, 1) == S_OK, "Queue OP_FX_PARAMS 2");
        InterlockedExchange(&tx.check_lock_free, 1);
        InterlockedExchange(&tx.probe_setparams, 1);
        LONG perf0 = pctx.perf_ok;
        CHECK(IXAudio2_CommitChanges(xa, 1) == S_OK, "CommitChanges(1) off-lock SetParameters");
        CHECK(tx.probe_timed_out == 0 && tx.ran_while_suspended == 0,
              "DLS-6: SetParameters off-lock/SuspendThread failed (timeouts=%ld ran=%ld)", (long)tx.probe_timed_out, (long)tx.ran_while_suspended);
        InterlockedExchange(&tx.ran_while_suspended, 0);
        CHECK(pctx.perf_ok > perf0, "DLS-6: GetPerformanceData ran concurrently during SetParameters");

        /* 4a-3: SetEffectParameters(COMMIT_NOW) & GetEffectParameters -> AddRef must allow SuspendThread (AppCall) */
        val = 333;
        InterlockedExchange(&tx.probe_addref, 1);
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, &val, sizeof val, XAUDIO2_COMMIT_NOW) == S_OK, "SetEffectParameters COMMIT_NOW");
        CHECK(tx.probe_timed_out == 0 && tx.ran_while_suspended == 0,
              "DLS-6: SetEffectParameters(COMMIT_NOW) AddRef not suspendable (timeouts=%ld ran=%ld)", (long)tx.probe_timed_out, (long)tx.ran_while_suspended);
        InterlockedExchange(&tx.ran_while_suspended, 0);

        LONG got = 0;
        InterlockedExchange(&tx.probe_addref, 1);
        CHECK(IXAudio2SourceVoice_GetEffectParameters(sv, 0, &got, sizeof got) == S_OK && got == 333, "GetEffectParameters got=%ld", (long)got);
        CHECK(tx.probe_timed_out == 0 && tx.ran_while_suspended == 0,
              "DLS-6: GetEffectParameters AddRef not suspendable (timeouts=%ld ran=%ld)", (long)tx.probe_timed_out, (long)tx.ran_while_suspended);
        InterlockedExchange(&tx.ran_while_suspended, 0);

        /* 4a-4: Recursive CommitChanges (lock.depth == 2 from inside AddRef) -> inner SetParameters & Release must use AppCall */
        val = 444;
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, &val, sizeof val, 1) == S_OK, "Queue outer OP_FX_PARAMS");
        InterlockedExchange(&tx.check_lock_free, 0);
        InterlockedExchange(&tx.recurse_commit, 1);
        CHECK(IXAudio2_CommitChanges(xa, 1) == S_OK, "Recursive CommitChanges");
        CHECK(tx.probe_timed_out == 0 && tx.ran_while_suspended == 0,
              "DLS-6: recursive CommitChanges (lock.depth>1) SetParameters/Release not suspendable (timeouts=%ld ran=%ld)", (long)tx.probe_timed_out, (long)tx.ran_while_suspended);
        InterlockedExchange(&tx.ran_while_suspended, 0);

        /* 4b: Guest AV inside params->AddRef() and SetParameters() must unwind cleanly without leaving Engine::lock held */
        g_av_tid = GetCurrentThreadId();
        void *vh = AddVectoredExceptionHandler(1, dls6_veh);
        val = 555;
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, &val, sizeof val, 3) == S_OK, "Queue AV AddRef");
        InterlockedExchange(&tx.fault_addref, 1);
        int caught = 0;
        if (!setjmp(g_jb)) { g_av_armed = 1; IXAudio2_CommitChanges(xa, 3); } else caught = 1;
        g_av_armed = 0;
        CHECK(caught == 1, "DLS-6: guest AV in OP_FX_PARAMS AddRef caught by VEH");

        /* Verify Engine::lock was unwound and is not stuck */
        HANDLE chk1 = CreateThread(NULL, 0, perf_check_thread, xa, 0, NULL);
        CHECK(WaitForSingleObject(chk1, 2000) == WAIT_OBJECT_0, "DLS-6: Engine::lock held after AddRef AV!");
        CloseHandle(chk1);

        val = 666;
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, &val, sizeof val, 4) == S_OK, "Queue AV SetParameters");
        InterlockedExchange(&tx.fault_setparams, 1);
        caught = 0;
        if (!setjmp(g_jb)) { g_av_armed = 1; IXAudio2_CommitChanges(xa, 4); } else caught = 1;
        g_av_armed = 0;
        CHECK(caught == 1, "DLS-6: guest AV in OP_FX_PARAMS SetParameters caught by VEH");

        HANDLE chk2 = CreateThread(NULL, 0, perf_check_thread, xa, 0, NULL);
        CHECK(WaitForSingleObject(chk2, 2000) == WAIT_OBJECT_0, "DLS-6: Engine::lock held after SetParameters AV!");
        CloseHandle(chk2);
        RemoveVectoredExceptionHandler(vh);

        /* 4c-1: DestroyVoice runs UnlockForProcess & Release OFF Engine::lock */
        InterlockedExchange(&tx.probe_unlock, 1);
        InterlockedExchange(&tx.probe_xapo_release, 1);
        perf0 = pctx.perf_ok;
        IXAudio2SourceVoice_DestroyVoice(sv);
        CHECK(tx.probe_timed_out == 0 && tx.ran_while_suspended == 0,
              "DLS-6: DestroyVoice UnlockForProcess/Release not suspendable (timeouts=%ld ran=%ld)", (long)tx.probe_timed_out, (long)tx.ran_while_suspended);
        CHECK(pctx.perf_ok >= perf0 + 2, "DLS-6: DestroyVoice ran UnlockForProcess & Release off Engine::lock (perf_ok delta=%ld)", (long)(pctx.perf_ok - perf0));
        CHECK(tx.unlocked >= 1, "DLS-6: UnlockForProcess called");
    }

    /* Stop probe thread for main thread before testing drain_doomed on engine thread */
    InterlockedExchange(&pctx.stop, 1);
    SetEvent(tx.hit_ev);
    WaitForSingleObject(pt, 2000);
    CloseHandle(pt);
    CHECK(pctx.susp_fails == 0, "DLS-6: SuspendThread failed %ld times", (long)pctx.susp_fails);

    /* 4c-2: drain_doomed (destroy source+XAPO & mastering voice from OnProcessingPassEnd callback) */
    TestXapo tx2;
    memset(&tx2, 0, sizeof tx2);
    tx2.xapo_vtbl = &g_tx_vtbl;
    tx2.params_vtbl = &g_tp_vtbl;
    tx2.refs = 1;
    tx2.xa = xa;

    XAUDIO2_EFFECT_DESCRIPTOR ed2 = { (IUnknown *)&tx2.xapo_vtbl, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN chain2 = { 1, &ed2 };
    IXAudio2SourceVoice *sv2 = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &sv2, &wf, 0, 2.0f, NULL, NULL, &chain2) == S_OK && sv2, "DLS-6 drain_doomed CreateSourceVoice");

    DoomEngineCb dcb = { &g_doom_vtbl, 0, sv2, mv, CreateEventW(NULL, FALSE, FALSE, NULL) };
    CHECK(IXAudio2_RegisterForCallbacks(xa, (IXAudio2EngineCallback *)&dcb) == S_OK, "RegisterForCallbacks");
    InterlockedExchange(&dcb.armed, 1);
    CHECK(IXAudio2_StartEngine(xa) == S_OK, "StartEngine");
    CHECK(WaitForSingleObject(dcb.done_ev, 3000) == WAIT_OBJECT_0, "OnProcessingPassEnd doomed voices");

    /* Wait until drain_doomed finishes unlocking/releasing tx2 (off Engine::lock!) */
    for (int i = 0; i < 100 && tx2.refs > 1; i++) Sleep(5);
    CHECK(tx2.unlocked == 1 && tx2.refs == 1, "DLS-6 drain_doomed released XAPO (unlocked=%ld refs=%ld)", (long)tx2.unlocked, (long)tx2.refs);
    IXAudio2_UnregisterForCallbacks(xa, (IXAudio2EngineCallback *)&dcb);
    CloseHandle(dcb.done_ev);

    /* 4c-3: Mastering voice DestroyVoice + IXAudio2_Release under concurrent GetPerformanceData & SuspendThread */
    TeardownStressCtx tctx = { xa, cur_h, 0, 0 };
    HANDLE st = CreateThread(NULL, 0, teardown_stress_worker, &tctx, 0, NULL);
    CHECK(st != NULL, "CreateThread teardown_stress");
    for (int i = 0; i < 8; i++) {
        IXAudio2MasteringVoice *m = NULL;
        HRESULT hr = IXAudio2_CreateMasteringVoice(xa, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
        CHECK(hr == S_OK && m != NULL, "stress CreateMasteringVoice iter=%d hr=0x%08lx", i, (unsigned long)hr);
        if (m) IXAudio2MasteringVoice_DestroyVoice(m);
    }
    InterlockedExchange(&tctx.stop, 1);
    CHECK(WaitForSingleObject(st, 3000) == WAIT_OBJECT_0, "teardown_stress join");
    CloseHandle(st);
    CHECK(tctx.loops > 0, "teardown_stress ran %ld loops", (long)tctx.loops);

    /* Also test Engine::~Engine() destroying an active mastering voice */
    IXAudio2MasteringVoice *m_final = NULL;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &m_final, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && m_final, "final CreateMasteringVoice");
    IXAudio2_Release(xa);

    CloseHandle(cur_h);
    CloseHandle(tx.hit_ev);
}

/* ------------------------------------------------------------------ 5. DLS-1: AudioClient::Initialize fail vs g_clients */

typedef struct {
    audio_test_hook_t hook;
    volatile LONG stop;
    volatile LONG calls;
} WakeStormCtx;

static DWORD WINAPI wake_storm_thread(void *arg)
{
    WakeStormCtx *ctx = (WakeStormCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->hook(18); /* lose_all_clients() under g_clients_lock -> wake_for_invalidation() -> s->wake() */
        InterlockedIncrement(&ctx->calls);
    }
    return 0;
}

static void test_dls1_audioclient_init_fail_race(void)
{
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    CHECK(mm != NULL, "LoadLibraryA(mmdevapi.dll)");
    audio_test_hook_t hook = mm ? (audio_test_hook_t)(void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    CHECK(hook != NULL, "GetProcAddress(TitaniaAudioTest)");
    if (!hook) return;

    IMMDevice *dev = get_default_render();
    if (!dev) return;

    /* Sanity: hook 21 causes Initialize to fail E_OUTOFMEMORY, retry succeeds */
    IAudioClient *ac = NULL;
    WAVEFORMATEX *mix = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "DLS-1 Activate");
    if (ac) {
        CHECK(IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix, "DLS-1 GetMixFormat");
        if (mix) {
            CHECK(hook(21) == 0, "hook(21)");
            HRESULT hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 300000, 0, mix, NULL);
            CHECK(hr == E_OUTOFMEMORY, "DLS-1 hook(21) expected E_OUTOFMEMORY, got 0x%08lx", (unsigned long)hr);
            /* Retry Initialize on same client must succeed cleanly */
            hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 300000, 0, mix, NULL);
            CHECK(hr == S_OK, "DLS-1 retry Initialize expected S_OK, got 0x%08lx", (unsigned long)hr);
            CoTaskMemFree(mix);
        }
        IAudioClient_Release(ac);
    }

    /* Concurrent race: virt MockAudioStream (wake() locks mu_, ~MockAudioStream destroys mu_ & frees immediately)
     * vs hook(18) lose_all_clients() hammering g_clients_lock */
    CHECK(hook(0x30001) == 0, "hook(0x30001) virt=1");
    WakeStormCtx wctx = { hook, 0, 0 };
    HANDLE wt = CreateThread(NULL, 0, wake_storm_thread, &wctx, 0, NULL);
    CHECK(wt != NULL, "CreateThread wake_storm");

    WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    for (int i = 0; i < 300; i++) {
        IAudioClient *c = NULL;
        if (IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&c) == S_OK && c) {
            hook(21);
            HRESULT hr = IAudioClient_Initialize(c, AUDCLNT_SHAREMODE_SHARED, 0, 300000, 0, &wf, NULL);
            CHECK(hr == E_OUTOFMEMORY || hr == AUDCLNT_E_DEVICE_INVALIDATED,
                  "DLS-1 race iter=%d unexpected hr=0x%08lx", i, (unsigned long)hr);
            IAudioClient_Release(c);
        }
    }

    InterlockedExchange(&wctx.stop, 1);
    CHECK(WaitForSingleObject(wt, 3000) == WAIT_OBJECT_0, "wake_storm join");
    CloseHandle(wt);
    CHECK(wctx.calls > 0, "wake_storm calls=%ld", (long)wctx.calls);
    hook(0x30000); /* restore virt=0 */
    IMMDevice_Release(dev);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    HMODULE xa_mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa_mod != NULL, "LoadLibraryA(xaudio2_9.dll)");
    xa2_create_t xa2_create = xa_mod ? (xa2_create_t)(void *)GetProcAddress(xa_mod, "XAudio2Create") : NULL;
    CHECK(xa2_create != NULL, "GetProcAddress(XAudio2Create)");

    test_h7s10_propstore_commit();
    if (xa2_create) test_hpp12_get_output_matrix(xa2_create);
    test_hpp1_spatial_audio_mix();
    if (xa2_create) test_dls6_xaudio2_lock_appcall_and_teardown(xa2_create);
    test_dls1_audioclient_init_fail_race();

    CoUninitialize();
    if (fails) {
        printf("H7 AUDIO STAB 1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("H7 AUDIO STAB 1440 OK\n");
    return 0;
}
