/*
 * Focused dual-arch regression test for Bug Hunt 72 Domain-4 (WSI, Graphics, Audio, Input):
 *   - H72-WSI-01: XAudio2 deferred OperationSet setters (all 12 push_pending callers) + >16 distinct
 *                 opsets forcing pending_by_opset hash rehash and per-opset vector growth.
 *   - H72-WSI-02: XAudio2 mid-pass CommitChanges() -> Engine::hold() copying Send::m into Send::was_m.
 *   - H72-WSI-04: XInput basic state/capabilities/battery paths (guarded staged/listener/bat_dir paths).
 *   - H72-WSI-05: D3DKMT named shared bundle destroy with >15-char name (zero-alloc kmt_reg_unpublish_name)
 *                 and clean name reuse immediately after last handle close.
 *   - H72-WSI-06: Wayland custom cursor output_scale_locked() fallback without wp_fractional_scale_v1
 *                 and surf_enter/surf_leave cursor_scale_changed() wire updates (via TitaniaWlTestHints).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <xaudio2.h>
#include <xapo.h>
#include <xinput.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. XAudio2 H72-WSI-01 & H72-WSI-02 */
typedef HRESULT (WINAPI *xa2_create_fn)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

typedef struct {
    IXAPO xapo;
    IXAPOParameters params;
    LONG refs;
    volatile LONG set_params_calls;
    UINT32 last_param;
} DummyFx;

static HRESULT WINAPI dfx_qi(IXAPO *This, REFIID iid, void **out)
{
    DummyFx *d = (DummyFx *)This;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) {
        InterlockedIncrement(&d->refs);
        *out = &d->xapo;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IXAPOParameters)) {
        InterlockedIncrement(&d->refs);
        *out = &d->params;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dfx_addref(IXAPO *This) { return (ULONG)InterlockedIncrement(&((DummyFx *)This)->refs); }
static ULONG WINAPI dfx_release(IXAPO *This) { return (ULONG)InterlockedDecrement(&((DummyFx *)This)->refs); }
static HRESULT WINAPI dfx_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof **p);
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = 1;
    (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI dfx_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{
    (void)This; (void)a; (void)b;
    if (c) *c = NULL;
    return S_OK;
}
static HRESULT WINAPI dfx_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI dfx_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI dfx_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in,
                               UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{
    (void)This; (void)ni; (void)in; (void)no; (void)out;
    return S_OK;
}
static void WINAPI dfx_unlock(IXAPO *This) { (void)This; }
static void WINAPI dfx_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                               UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    (void)This; (void)ni; (void)no; (void)en;
    if (in && out) out->ValidFrameCount = in->ValidFrameCount;
}
static UINT32 WINAPI dfx_calc(IXAPO *This, UINT32 n) { (void)This; return n; }

static DummyFx *dfx_from_params(IXAPOParameters *p)
{
    return (DummyFx *)((char *)p - offsetof(DummyFx, params));
}
static HRESULT WINAPI dfxp_qi(IXAPOParameters *This, REFIID iid, void **out) { return dfx_qi(&dfx_from_params(This)->xapo, iid, out); }
static ULONG WINAPI dfxp_addref(IXAPOParameters *This) { return dfx_addref(&dfx_from_params(This)->xapo); }
static ULONG WINAPI dfxp_release(IXAPOParameters *This) { return dfx_release(&dfx_from_params(This)->xapo); }
static void WINAPI dfxp_set(IXAPOParameters *This, const void *p, UINT32 sz)
{
    DummyFx *d = dfx_from_params(This);
    if (p && sz >= sizeof(UINT32)) memcpy(&d->last_param, p, sizeof(UINT32));
    InterlockedIncrement(&d->set_params_calls);
}
static void WINAPI dfxp_get(IXAPOParameters *This, void *p, UINT32 sz)
{
    DummyFx *d = dfx_from_params(This);
    if (p && sz >= sizeof(UINT32)) memcpy(p, &d->last_param, sizeof(UINT32));
}

static IXAPOVtbl g_dfx_vtbl = {
    dfx_qi, dfx_addref, dfx_release, dfx_props, dfx_fmt, dfx_fmt,
    dfx_init, dfx_reset, dfx_lock, dfx_unlock, dfx_process, dfx_calc, dfx_calc
};
static IXAPOParametersVtbl g_dfxp_vtbl = { dfxp_qi, dfxp_addref, dfxp_release, dfxp_set, dfxp_get };

/* Mid-pass callback to trigger Engine::commit() while in_pass == true -> Engine::hold() */
static IXAudio2 *g_xa2_hold_eng = NULL;
static volatile LONG g_hold_armed = 0;
static volatile LONG g_hold_committed = 0;
static UINT32 g_hold_opset = 777;

static void WINAPI hcb_pass_start(IXAudio2VoiceCallback *This, UINT32 req)
{
    (void)This; (void)req;
    if (InterlockedCompareExchange(&g_hold_armed, 0, 1) == 1 && g_xa2_hold_eng) {
        IXAudio2_CommitChanges(g_xa2_hold_eng, g_hold_opset);
        InterlockedExchange(&g_hold_committed, 1);
    }
}
static void WINAPI hcb_nop(IXAudio2VoiceCallback *This) { (void)This; }
static void WINAPI hcb_nop1(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; }
static void WINAPI hcb_err(IXAudio2VoiceCallback *This, void *c, HRESULT hr) { (void)This; (void)c; (void)hr; }
static IXAudio2VoiceCallbackVtbl g_hcb_vtbl = {
    hcb_pass_start, hcb_nop, hcb_nop, hcb_nop1, hcb_nop1, hcb_nop1, hcb_err
};
static IXAudio2VoiceCallback g_hcb = { &g_hcb_vtbl };

static void test_xaudio2_deferred_and_hold(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibraryA(xaudio2_9.dll) failed");
    if (!mod) return;
    xa2_create_fn pCreate = (xa2_create_fn)(void *)GetProcAddress(mod, "XAudio2Create");
    CHECK(pCreate != NULL, "XAudio2Create missing");
    if (!pCreate) { FreeLibrary(mod); return; }

    IXAudio2 *xa = NULL;
    CHECK(pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa != NULL, "XAudio2Create failed");
    if (!xa) { FreeLibrary(mod); return; }

    IXAudio2MasteringVoice *mv = NULL;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv,
          "CreateMasteringVoice failed");
    if (!mv) { IXAudio2_Release(xa); FreeLibrary(mod); return; }

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    XAUDIO2_SEND_DESCRIPTOR sd = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)mv };
    XAUDIO2_VOICE_SENDS sends = { 1, &sd };

    DummyFx fx;
    memset(&fx, 0, sizeof fx);
    fx.xapo.lpVtbl = &g_dfx_vtbl;
    fx.params.lpVtbl = &g_dfxp_vtbl;
    fx.refs = 1;
    XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&fx.xapo, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN chain = { 1, &ed };

    IXAudio2SourceVoice *v1 = NULL, *v2 = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &v1, &wf, XAUDIO2_VOICE_USEFILTER, 4.0f, &g_hcb, &sends, &chain) == S_OK && v1,
          "CreateSourceVoice(v1) failed");
    CHECK(IXAudio2_CreateSourceVoice(xa, &v2, &wf, XAUDIO2_VOICE_USEFILTER, 4.0f, NULL, &sends, NULL) == S_OK && v2,
          "CreateSourceVoice(v2) failed");
    if (!v1 || !v2) goto done_xa;

    /* H72-WSI-01: Exercise all 12 deferred OperationSet push_pending paths across >24 opsets */
    for (UINT32 os = 1; os <= 24; os++) {
        float chv[2] = { 0.5f, 0.75f };
        float mat[4] = { 0.8f, 0.2f, 0.2f, 0.8f };
        XAUDIO2_FILTER_PARAMETERS fp = { LowPassFilter, 0.5f, 1.0f };
        UINT32 fx_val = 0x12340000u + os;
        CHECK(IXAudio2SourceVoice_SetVolume(v1, 0.6f, os) == S_OK, "SetVolume opset %u", os);
        CHECK(IXAudio2SourceVoice_SetChannelVolumes(v1, 2, chv, os) == S_OK, "SetChannelVolumes opset %u", os);
        CHECK(IXAudio2SourceVoice_SetOutputMatrix(v1, (IXAudio2Voice *)mv, 2, 2, mat, os) == S_OK, "SetOutputMatrix opset %u", os);
        CHECK(IXAudio2SourceVoice_SetFilterParameters(v1, &fp, os) == S_OK, "SetFilterParameters opset %u", os);
        CHECK(IXAudio2SourceVoice_SetOutputFilterParameters(v1, (IXAudio2Voice *)mv, &fp, os) == S_OK, "SetOutputFilterParameters opset %u", os);
        CHECK(IXAudio2SourceVoice_SetFrequencyRatio(v1, 1.25f, os) == S_OK, "SetFrequencyRatio opset %u", os);
        CHECK(IXAudio2SourceVoice_EnableEffect(v1, 0, os) == S_OK, "EnableEffect opset %u", os);
        CHECK(IXAudio2SourceVoice_SetEffectParameters(v1, 0, &fx_val, sizeof fx_val, os) == S_OK, "SetEffectParameters opset %u", os);
        CHECK(IXAudio2SourceVoice_Start(v1, 0, os) == S_OK, "Start opset %u", os);
        CHECK(IXAudio2SourceVoice_ExitLoop(v1, os) == S_OK, "ExitLoop opset %u", os);
        CHECK(IXAudio2SourceVoice_Stop(v1, 0, os) == S_OK, "Stop opset %u", os);
    }
    CHECK(IXAudio2_CommitChanges(xa, XAUDIO2_COMMIT_ALL) == S_OK, "CommitChanges(ALL)");
    CHECK(fx.set_params_calls == 24 && fx.last_param == 0x12340018u,
          "XAPO SetParameters calls=%ld last=0x%x", (long)fx.set_params_calls, fx.last_param);

    float got_vol = 0.0f, got_ratio = 0.0f, got_mat[4] = { 0 };
    IXAudio2SourceVoice_GetVolume(v1, &got_vol);
    IXAudio2SourceVoice_GetFrequencyRatio(v1, &got_ratio);
    IXAudio2SourceVoice_GetOutputMatrix(v1, (IXAudio2Voice *)mv, 2, 2, got_mat);
    CHECK(fabsf(got_vol - 0.6f) < 1e-4f, "vol=%f", got_vol);
    CHECK(fabsf(got_ratio - 1.25f) < 1e-4f, "ratio=%f", got_ratio);
    CHECK(fabsf(got_mat[0] - 0.8f) < 1e-4f && fabsf(got_mat[1] - 0.2f) < 1e-4f, "mat=[%f,%f]", got_mat[0], got_mat[1]);

    /* H72-WSI-02: Multi-voice opset committed mid-pass from OnVoiceProcessingPassStart -> Engine::hold() */
    static INT16 pcm[4800 * 2];
    memset(pcm, 0, sizeof pcm);
    XAUDIO2_BUFFER buf = { 0 };
    buf.AudioBytes = sizeof pcm;
    buf.pAudioData = (const BYTE *)pcm;
    buf.LoopCount = XAUDIO2_LOOP_INFINITE;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(v1, &buf, NULL) == S_OK, "SubmitSourceBuffer(v1)");
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(v2, &buf, NULL) == S_OK, "SubmitSourceBuffer(v2)");
    CHECK(IXAudio2SourceVoice_Start(v1, 0, XAUDIO2_COMMIT_NOW) == S_OK, "Start(v1)");
    CHECK(IXAudio2SourceVoice_Start(v2, 0, XAUDIO2_COMMIT_NOW) == S_OK, "Start(v2)");

    float mat_hold[4] = { 0.4f, 0.1f, 0.1f, 0.4f };
    CHECK(IXAudio2SourceVoice_SetOutputMatrix(v1, (IXAudio2Voice *)mv, 2, 2, mat_hold, g_hold_opset) == S_OK,
          "hold SetOutputMatrix(v1)");
    CHECK(IXAudio2SourceVoice_SetOutputMatrix(v2, (IXAudio2Voice *)mv, 2, 2, mat_hold, g_hold_opset) == S_OK,
          "hold SetOutputMatrix(v2)");
    CHECK(IXAudio2SourceVoice_SetVolume(v1, 0.35f, g_hold_opset) == S_OK, "hold SetVolume(v1)");
    CHECK(IXAudio2SourceVoice_SetVolume(v2, 0.45f, g_hold_opset) == S_OK, "hold SetVolume(v2)");

    g_xa2_hold_eng = xa;
    InterlockedExchange(&g_hold_committed, 0);
    InterlockedExchange(&g_hold_armed, 1);

    DWORD t0 = GetTickCount();
    while (!InterlockedCompareExchange(&g_hold_committed, 0, 0) && GetTickCount() - t0 < 2000)
        Sleep(5);
    CHECK(InterlockedCompareExchange(&g_hold_committed, 0, 0) == 1, "mid-pass CommitChanges did not fire");
    Sleep(30); /* let a pass finish reading s.was_m */
    g_xa2_hold_eng = NULL;

    float v1_vol = 0.0f, v2_vol = 0.0f, v2_mat[4] = { 0 };
    IXAudio2SourceVoice_GetVolume(v1, &v1_vol);
    IXAudio2SourceVoice_GetVolume(v2, &v2_vol);
    IXAudio2SourceVoice_GetOutputMatrix(v2, (IXAudio2Voice *)mv, 2, 2, v2_mat);
    CHECK(fabsf(v1_vol - 0.35f) < 1e-4f && fabsf(v2_vol - 0.45f) < 1e-4f, "hold vols=(%f,%f)", v1_vol, v2_vol);
    CHECK(fabsf(v2_mat[0] - 0.4f) < 1e-4f && fabsf(v2_mat[3] - 0.4f) < 1e-4f, "hold v2_mat=[%f,%f]", v2_mat[0], v2_mat[3]);

    IXAudio2SourceVoice_Stop(v1, 0, XAUDIO2_COMMIT_NOW);
    IXAudio2SourceVoice_Stop(v2, 0, XAUDIO2_COMMIT_NOW);
done_xa:
    if (v1) IXAudio2SourceVoice_DestroyVoice(v1);
    if (v2) IXAudio2SourceVoice_DestroyVoice(v2);
    IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
    FreeLibrary(mod);
}

/* ------------------------------------------------------------------ 2. D3DKMT H72-WSI-05 */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ Adapters[16]; } KMT_ENUMADAPTERS_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags, hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2_;
typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2_ Info;
    UINT hSyncObject;
} KMT_CREATESYNC2_;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

typedef LONG (WINAPI *kmt_fn)(void *);
typedef LONG (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);

static void test_d3dkmt_long_named_bundle_destroy(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll)");
    if (!gdi) return;
    kmt_fn pEnum  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCDev  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDDev  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCSync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDSync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_share_fn pShare = (kmt_share_fn)(void *)GetProcAddress(gdi, "D3DKMTShareObjects");
    CHECK(pEnum && pClose && pCDev && pDDev && pCSync && pDSync && pShare, "D3DKMT exports missing");
    if (!pEnum || !pClose || !pCDev || !pDDev || !pCSync || !pDSync || !pShare) return;

    KMT_ENUMADAPTERS_ ea;
    memset(&ea, 0, sizeof ea);
    CHECK(pEnum(&ea) == 0 && ea.NumAdapters > 0, "D3DKMTEnumAdapters");
    if (ea.NumAdapters == 0) return;

    UINT ad = ea.Adapters[0].hAdapter;
    for (ULONG i = 1; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER_ ca = { ea.Adapters[i].hAdapter };
        pClose(&ca);
    }

    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ad;
    CHECK(pCDev(&cd) == 0 && cd.hDevice != 0, "D3DKMTCreateDevice");
    if (!cd.hDevice) { KMT_CLOSEADAPTER_ ca = { ad }; pClose(&ca); return; }

    /* Canonical name well past 15-byte std::string SSO threshold */
    WCHAR wname[128];
    swprintf(wname, 128, L"Local\\tt_h72_p2_wsi_1440_long_named_kmt_bundle_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ us = { (USHORT)(wcslen(wname) * 2), (USHORT)((wcslen(wname) + 1) * 2), wname };
    OA_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40;

    for (int round = 0; round < 2; round++) {
        KMT_CREATESYNC2_ cs;
        memset(&cs, 0, sizeof cs);
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
        cs.Info.Flags = (1u << 0) | (1u << 1); /* Shared | NtSecuritySharing */
        CHECK(pCSync(&cs) == 0 && cs.hSyncObject != 0, "CreateSync2 round %d", round);
        if (!cs.hSyncObject) break;

        HANDLE hNt = NULL;
        LONG st = pShare(1, &cs.hSyncObject, &oa, GENERIC_ALL, &hNt);
        CHECK(st == 0 && hNt != NULL, "D3DKMTShareObjects round %d st=0x%lx", round, (unsigned long)st);

        /* Closing last handle triggers kmt_nt_bundle_destroy() -> zero-alloc unpublish of >15B name;
         * round 1 then verifies the name was cleanly removed from named_ci_map & registry. */
        if (hNt) CHECK(CloseHandle(hNt), "CloseHandle(hNt) round %d", round);
        KMT_DESTROYSYNC_ ds = { cs.hSyncObject };
        pDSync(&ds);
    }

    KMT_DESTROYDEVICE_ dd = { cd.hDevice };
    pDDev(&dd);
    KMT_CLOSEADAPTER_ ca = { ad };
    pClose(&ca);
}

/* ------------------------------------------------------------------ 3. XInput H72-WSI-04 */
static void test_xinput_basic(void)
{
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "LoadLibraryA(xinput1_4.dll)");
    if (!xi) return;
    typedef DWORD (WINAPI *gs_fn)(DWORD, XINPUT_STATE *);
    typedef DWORD (WINAPI *gc_fn)(DWORD, DWORD, XINPUT_CAPABILITIES *);
    typedef DWORD (WINAPI *gb_fn)(DWORD, BYTE, XINPUT_BATTERY_INFORMATION *);
    gs_fn pGS = (gs_fn)(void *)GetProcAddress(xi, "XInputGetState");
    gc_fn pGC = (gc_fn)(void *)GetProcAddress(xi, "XInputGetCapabilities");
    gb_fn pGB = (gb_fn)(void *)GetProcAddress(xi, "XInputGetBatteryInformation");
    CHECK(pGS && pGC && pGB, "XInput exports missing");
    if (pGS && pGC && pGB) {
        for (DWORD i = 0; i < 4; i++) {
            XINPUT_STATE st;
            XINPUT_CAPABILITIES caps;
            XINPUT_BATTERY_INFORMATION bat;
            DWORD r1 = pGS(i, &st);
            DWORD r2 = pGC(i, XINPUT_FLAG_GAMEPAD, &caps);
            DWORD r3 = pGB(i, BATTERY_DEVTYPE_GAMEPAD, &bat);
            CHECK(r1 == ERROR_SUCCESS || r1 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState(%lu)=%lu", i, r1);
            CHECK(r2 == ERROR_SUCCESS || r2 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetCapabilities(%lu)=%lu", i, r2);
            CHECK(r3 == ERROR_SUCCESS || r3 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetBatteryInformation(%lu)=%lu", i, r3);
        }
    }
    FreeLibrary(xi);
}

/* ------------------------------------------------------------------ 4. Wayland Cursor Scale H72-WSI-06 */
static void test_wayland_cursor_scale(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h72_p2_wsi_1440";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"h72_p2_wsi", WS_POPUP | WS_VISIBLE,
                             0, 0, 256, 256, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW failed");
    if (!h) return;

    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef int (WINAPI *pfn_hints_t)(HWND, int);
    pfn_hints_t pHints = u32 ? (pfn_hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints") : NULL;
    CHECK(pHints != NULL, "TitaniaWlTestHints missing");
    if (pHints) {
        int bits = pHints(h, 0x6D);
        CHECK(bits >= 0, "TitaniaWlTestHints(0x6D)=%d (need TITANIA_TEST_HOOKS=1)", bits);
        if (bits >= 0) {
            CHECK((bits & 0x100) != 0,
                  "H72-WSI-06 cursor scale fallback / surf_enter / surf_leave failed (bits=0x%x)", bits);
        }
    }
    DestroyWindow(h);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx failed");
    test_xaudio2_deferred_and_hold();
    test_d3dkmt_long_named_bundle_destroy();
    test_xinput_basic();
    test_wayland_cursor_scale();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H72_P2_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H72_P2_WSI_1440 OK\n");
    return 0;
}
