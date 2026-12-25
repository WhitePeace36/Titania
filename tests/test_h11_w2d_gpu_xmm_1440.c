/*
 * Focused dual-arch regression test for Hunt-11 Wave 2D (H11G-7..H11G-13):
 *   H11G-7  (P2): 0-spill hot XAudio2 voice controls & D3DKMT sync/vblank/query exports (XMM6-15 preservation + functional parity)
 *   H11G-8  (P2): amd_adl.cpp refcounted ADLContextImpl, non-recursive adl_lock, off-lock alloc/destroy re-entrancy & probes
 *   H11G-9  (P2): xaudio2 SubmitSourceBuffer validates xWMA/PacketCount before fallible dpds_copy (no OOM abort / huge alloc)
 *   H11G-10 (P2): dplay.cpp off-lock guest reads/writes (concurrent PAGE_NOACCESS race) & AppCall callbacks
 *   H11G-11 (P2): d3drm.cpp fallible ReserveSpace/AddGroup OOM (no SIGABRT) & off-lock guest reads/writes + AppCall callbacks
 *   H11G-12 (P2): dinput.cpp EnumDevices/EnumObjects/EnumDevicesBySemantics/EnumCreatedEffectObjects AppCall + UnwindUndo
 *   H11G-13 (P3): wayland_input.cpp refcounted cursor_buf::busy across rapid A->B->A SetCursor swaps & DestroyCursor
 */
#define COBJMACROS
#define INITGUID
#define DIRECTINPUT_VERSION 0x0800
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <xaudio2.h>
#include <d3drm.h>
#include <dinput.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); } \
} while (0)

/* ---- VEH + setjmp helper for safe guest fault catching on concurrent VirtualProtect races ---- */
static __thread jmp_buf t_jb;
static __thread volatile LONG t_in_try = 0;
static __thread volatile LONG t_faults = 0;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep)
{
    if (t_in_try && ep && ep->ExceptionRecord &&
        (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_IN_PAGE_ERROR)) {
        t_in_try = 0;
        t_faults++;
        longjmp(t_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- x64 XMM6-15 canary helper ---- */
#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};

static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}

static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered by %s", label); \
} while (0)
#define XMM_TEST_FN __attribute__((noinline, optimize("O0")))
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#define XMM_TEST_FN
#endif

/* ==================================================================
 * 1. H11G-7 + H11G-9: XAudio2 voice controls & SubmitSourceBuffer
 * ================================================================== */
typedef HRESULT (WINAPI *pfn_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

static XMM_TEST_FN void test_xaudio2(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibraryA(xaudio2_9.dll)");
    if (!mod) return;
    pfn_XAudio2Create pCreate = (pfn_XAudio2Create)GetProcAddress(mod, "XAudio2Create");
    CHECK(pCreate != NULL, "GetProcAddress(XAudio2Create)");
    if (!pCreate) return;

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=%#lx", (unsigned long)hr);
    if (!xa) return;

    IXAudio2MasteringVoice *mv = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=%#lx", (unsigned long)hr);

    IXAudio2SubmixVoice *sub = NULL;
    hr = IXAudio2_CreateSubmixVoice(xa, &sub, 2, 48000, XAUDIO2_VOICE_USEFILTER, 0, NULL, NULL);
    CHECK(hr == S_OK && sub != NULL, "CreateSubmixVoice hr=%#lx", (unsigned long)hr);

    XAUDIO2_SEND_DESCRIPTOR sdesc = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)sub };
    XAUDIO2_VOICE_SENDS sends = { 1, &sdesc };
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    IXAudio2SourceVoice *sv = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &sv, &wfx, XAUDIO2_VOICE_USEFILTER, 4.0f, NULL, &sends, NULL);
    CHECK(hr == S_OK && sv != NULL, "CreateSourceVoice hr=%#lx", (unsigned long)hr);
    if (!mv || !sub || !sv) goto done;

    /* Hot voice controls + XMM6-15 preservation */
    float vol = 0.0f;
    XMM_CHECK("SetVolume", hr = IXAudio2SourceVoice_SetVolume(sv, 0.5f, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "SetVolume hr=%#lx", (unsigned long)hr);
    XMM_CHECK("GetVolume", IXAudio2SourceVoice_GetVolume(sv, &vol));
    CHECK(vol == 0.5f, "GetVolume=%f", vol);

    float chv_in[2] = { 0.25f, 0.75f }, chv_out[2] = { 0, 0 };
    XMM_CHECK("SetChannelVolumes", hr = IXAudio2SourceVoice_SetChannelVolumes(sv, 2, chv_in, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "SetChannelVolumes hr=%#lx", (unsigned long)hr);
    XMM_CHECK("GetChannelVolumes", IXAudio2SourceVoice_GetChannelVolumes(sv, 2, chv_out));
    CHECK(chv_out[0] == 0.25f && chv_out[1] == 0.75f, "GetChannelVolumes=(%f,%f)", chv_out[0], chv_out[1]);

    float mat_in[4] = { 0.9f, 0.1f, 0.2f, 0.8f }, mat_out[4] = { 0 };
    XMM_CHECK("SetOutputMatrix", hr = IXAudio2SourceVoice_SetOutputMatrix(sv, (IXAudio2Voice *)sub, 2, 2, mat_in, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "SetOutputMatrix hr=%#lx", (unsigned long)hr);
    XMM_CHECK("GetOutputMatrix", IXAudio2SourceVoice_GetOutputMatrix(sv, (IXAudio2Voice *)sub, 2, 2, mat_out));
    CHECK(mat_out[0] == 0.9f && mat_out[3] == 0.8f, "GetOutputMatrix=(%f,%f)", mat_out[0], mat_out[3]);

    XAUDIO2_FILTER_PARAMETERS fin = { BandPassFilter, 0.5f, 1.0f }, fout = { 0 };
    XMM_CHECK("SetFilterParameters", hr = IXAudio2SourceVoice_SetFilterParameters(sv, &fin, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "SetFilterParameters hr=%#lx", (unsigned long)hr);
    XMM_CHECK("GetFilterParameters", IXAudio2SourceVoice_GetFilterParameters(sv, &fout));
    CHECK(fout.Type == BandPassFilter && fout.Frequency == 0.5f && fout.OneOverQ == 1.0f, "GetFilterParameters");

    XAUDIO2_FILTER_PARAMETERS ofin = { HighPassFilter, 0.25f, 1.25f }, ofout = { 0 };
    XMM_CHECK("SetOutputFilterParameters", hr = IXAudio2SourceVoice_SetOutputFilterParameters(sv, (IXAudio2Voice *)sub, &ofin, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "SetOutputFilterParameters hr=%#lx", (unsigned long)hr);
    XMM_CHECK("GetOutputFilterParameters", IXAudio2SourceVoice_GetOutputFilterParameters(sv, (IXAudio2Voice *)sub, &ofout));
    CHECK(ofout.Type == HighPassFilter && ofout.Frequency == 0.25f && ofout.OneOverQ == 1.25f, "GetOutputFilterParameters");

    float ratio = 0.0f;
    XMM_CHECK("SetFrequencyRatio", hr = IXAudio2SourceVoice_SetFrequencyRatio(sv, 1.5f, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "SetFrequencyRatio hr=%#lx", (unsigned long)hr);
    XMM_CHECK("GetFrequencyRatio", IXAudio2SourceVoice_GetFrequencyRatio(sv, &ratio));
    CHECK(ratio == 1.5f, "GetFrequencyRatio=%f", ratio);

    /* Deferred opset path */
    hr = IXAudio2SourceVoice_SetVolume(sv, 0.8f, 7);
    CHECK(hr == S_OK, "deferred SetVolume hr=%#lx", (unsigned long)hr);
    hr = IXAudio2_CommitChanges(xa, 7);
    CHECK(hr == S_OK, "CommitChanges hr=%#lx", (unsigned long)hr);
    IXAudio2SourceVoice_GetVolume(sv, &vol);
    CHECK(vol == 0.8f, "committed vol=%f", vol);

    /* SubmitSourceBuffer fast PCM path + Start/Stop/Discontinuity/ExitLoop/GetState */
    static BYTE pcm[4096];
    memset(pcm, 0, sizeof(pcm));
    XAUDIO2_BUFFER buf = { 0 };
    buf.AudioBytes = sizeof(pcm);
    buf.pAudioData = pcm;
    buf.pContext = (void *)(uintptr_t)0x1234;
    buf.LoopCount = 1;
    XMM_CHECK("SubmitSourceBuffer", hr = IXAudio2SourceVoice_SubmitSourceBuffer(sv, &buf, NULL));
    CHECK(hr == S_OK, "SubmitSourceBuffer PCM hr=%#lx", (unsigned long)hr);

    XAUDIO2_VOICE_STATE st = { 0 };
    XMM_CHECK("GetState", IXAudio2SourceVoice_GetState(sv, &st, 0));
    CHECK(st.BuffersQueued == 1 && st.pCurrentBufferContext == (void *)(uintptr_t)0x1234,
          "GetState q=%u ctx=%p", st.BuffersQueued, st.pCurrentBufferContext);

    XMM_CHECK("ExitLoop", hr = IXAudio2SourceVoice_ExitLoop(sv, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "ExitLoop hr=%#lx", (unsigned long)hr);
    XMM_CHECK("Discontinuity", hr = IXAudio2SourceVoice_Discontinuity(sv));
    CHECK(hr == S_OK, "Discontinuity hr=%#lx", (unsigned long)hr);
    XMM_CHECK("Start", hr = IXAudio2SourceVoice_Start(sv, 0, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "Start hr=%#lx", (unsigned long)hr);
    XMM_CHECK("Stop", hr = IXAudio2SourceVoice_Stop(sv, 0, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "Stop hr=%#lx", (unsigned long)hr);

    /* H11G-9: passing non-NULL XAUDIO2_BUFFER_WMA to PCM voice (incl. huge PacketCount that
     * overflows size_t on i386 or would allocate huge dpds_copy before !!wma == xwma check) */
    UINT32 dpds_dummy[2] = { 4096, 8192 };
    XAUDIO2_BUFFER_WMA wma_huge = { dpds_dummy, 0x40000000u };
    hr = IXAudio2SourceVoice_SubmitSourceBuffer(sv, &buf, &wma_huge);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "H11G-9 PCM+huge wma hr=%#lx", (unsigned long)hr);

    XAUDIO2_BUFFER_WMA wma_small = { dpds_dummy, 1 };
    hr = IXAudio2SourceVoice_SubmitSourceBuffer(sv, &buf, &wma_small);
    CHECK(hr == XAUDIO2_E_INVALID_CALL, "H11G-9 PCM+small wma hr=%#lx", (unsigned long)hr);

    /* Submix & Mastering hot setters */
    XMM_CHECK("Submix SetVolume", hr = IXAudio2SubmixVoice_SetVolume(sub, 0.6f, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "Submix SetVolume");
    XMM_CHECK("Master SetVolume", hr = IXAudio2MasteringVoice_SetVolume(mv, 0.7f, XAUDIO2_COMMIT_NOW));
    CHECK(hr == S_OK, "Master SetVolume");

done:
    if (sv) IXAudio2SourceVoice_DestroyVoice(sv);
    if (sub) IXAudio2SubmixVoice_DestroyVoice(sub);
    if (mv) IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
}

/* ==================================================================
 * 2. H11G-7: D3DKMT hot sync/vblank/query exports
 * ================================================================== */
typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);
typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QUERYADAPTERINFO_;
typedef struct { UINT hAdapter; UINT VidPnSourceId; BOOL InVerticalBlank; UINT ScanLine; } KMT_GETSCANLINE_;
typedef struct { UINT hAdapter; UINT hDevice; UINT VidPnSourceId; } KMT_WAITVBLANK_;
typedef struct { UINT hAdapter; UINT hDevice; UINT VidPnSourceId; UINT NumObjects; HANDLE ObjectHandleArray[8]; } KMT_WAITVBLANK2_;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;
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
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNAL_CPU_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAIT_CPU_;

struct kmt_sig_arg {
    kmt_fn pSignal;
    UINT hDevice;
    UINT hSync;
    UINT64 val;
    HANDLE go_ev;
};
static DWORD WINAPI kmt_signal_thread(void *arg)
{
    struct kmt_sig_arg *a = (struct kmt_sig_arg *)arg;
    WaitForSingleObject(a->go_ev, 2000);
    Sleep(15);
    KMT_SIGNAL_CPU_ sc = { a->hDevice, 1, &a->hSync, &a->val, 0 };
    a->pSignal(&sc);
    return 0;
}

struct kmt_rw_stress_arg {
    kmt_fn pQAI, pScan, pWait, pCreSync, pDesSync;
    UINT hAd, hDev, hSync;
    volatile LONG stop;
    volatile LONG ops;
};
static DWORD WINAPI kmt_rw_reader_thread(void *arg)
{
    struct kmt_rw_stress_arg *a = (struct kmt_rw_stress_arg *)arg;
    while (!a->stop) {
        DWORD atype = 0;
        KMT_QUERYADAPTERINFO_ qai = { a->hAd, 15, &atype, sizeof(atype) };
        a->pQAI(&qai);
        KMT_GETSCANLINE_ sl = { a->hAd, 0, FALSE, 0 };
        a->pScan(&sl);
        UINT64 wv = 1;
        KMT_WAIT_CPU_ wc = { a->hDev, 1, &a->hSync, &wv, NULL, 0 };
        a->pWait(&wc);
        InterlockedIncrement(&a->ops);
    }
    return 0;
}
static DWORD WINAPI kmt_rw_writer_thread(void *arg)
{
    struct kmt_rw_stress_arg *a = (struct kmt_rw_stress_arg *)arg;
    while (!a->stop) {
        KMT_CREATESYNC2_ cs;
        memset(&cs, 0, sizeof(cs));
        cs.hDevice = a->hDev; cs.Info.Type = 5;
        cs.Info.MonitoredFence.InitialFenceValue = 1;
        if (a->pCreSync(&cs) == 0 && cs.hSyncObject) {
            KMT_DESTROYSYNC_ ds = { cs.hSyncObject };
            a->pDesSync(&ds);
        }
        InterlockedIncrement(&a->ops);
    }
    return 0;
}

static XMM_TEST_FN void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll)");
    if (!gdi) return;

    kmt_fn pEnum2   = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn pClose   = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCreDev  = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDesDev  = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCreSync = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDesSync = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pQAI     = (kmt_fn)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    kmt_fn pScan    = (kmt_fn)GetProcAddress(gdi, "D3DKMTGetScanLine");
    kmt_fn pVbl     = (kmt_fn)GetProcAddress(gdi, "D3DKMTWaitForVerticalBlankEvent");
    kmt_fn pVbl2    = (kmt_fn)GetProcAddress(gdi, "D3DKMTWaitForVerticalBlankEvent2");
    kmt_fn pSig     = (kmt_fn)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWait    = (kmt_fn)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    CHECK(pEnum2 && pClose && pCreDev && pDesDev && pCreSync && pDesSync &&
          pQAI && pScan && pVbl && pVbl2 && pSig && pWait, "all D3DKMT exports present");
    if (!pEnum2 || !pCreDev || !pCreSync || !pQAI || !pScan || !pSig || !pWait) return;

    KMT_ADAPTERINFO_ ad[8];
    memset(ad, 0, sizeof(ad));
    KMT_ENUMADAPTERS2_ ea = { 8, ad };
    NTSTATUS_ st = pEnum2(&ea);
    CHECK(st == 0 && ea.NumAdapters >= 1, "D3DKMTEnumAdapters2 st=%#lx n=%lu", (unsigned long)st, (unsigned long)ea.NumAdapters);
    if (st != 0 || ea.NumAdapters == 0) return;

    UINT hAd = ad[0].hAdapter;
    KMT_CREATEDEVICE_ cd = { 0 };
    cd.hAdapter = hAd;
    st = pCreDev(&cd);
    CHECK(st == 0 && cd.hDevice != 0, "D3DKMTCreateDevice st=%#lx", (unsigned long)st);
    UINT hDev = cd.hDevice;

    /* QueryAdapterInfo: KMTQAITYPE_ADAPTERTYPE (15) */
    DWORD atype = 0;
    KMT_QUERYADAPTERINFO_ qai = { hAd, 15, &atype, sizeof(atype) };
    XMM_CHECK("D3DKMTQueryAdapterInfo", st = pQAI(&qai));
    CHECK(st == 0, "D3DKMTQueryAdapterInfo(ADAPTERTYPE) st=%#lx", (unsigned long)st);

    /* GetScanLine */
    KMT_GETSCANLINE_ sl = { hAd, 0, FALSE, 0 };
    XMM_CHECK("D3DKMTGetScanLine", st = pScan(&sl));
    CHECK(st == 0, "D3DKMTGetScanLine st=%#lx", (unsigned long)st);

    /* Invalid adapter returns non-zero cleanly */
    KMT_GETSCANLINE_ bad_sl = { 0xdeadbeefu, 0, FALSE, 0 };
    st = pScan(&bad_sl);
    CHECK(st != 0, "D3DKMTGetScanLine(bad) st=%#lx", (unsigned long)st);

    /* Monitored fences */
    KMT_CREATESYNC2_ cs1, cs2;
    memset(&cs1, 0, sizeof(cs1));
    memset(&cs2, 0, sizeof(cs2));
    cs1.hDevice = hDev; cs1.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
    cs1.Info.MonitoredFence.InitialFenceValue = 10;
    st = pCreSync(&cs1);
    CHECK(st == 0 && cs1.hSyncObject != 0 && cs1.Info.MonitoredFence.FenceValueCPUVirtualAddress != NULL,
          "CreateSync2 #1 st=%#lx h=%u", (unsigned long)st, cs1.hSyncObject);

    cs2.hDevice = hDev; cs2.Info.Type = 5;
    cs2.Info.MonitoredFence.InitialFenceValue = 100;
    st = pCreSync(&cs2);
    CHECK(st == 0 && cs2.hSyncObject != 0, "CreateSync2 #2 st=%#lx h=%u", (unsigned long)st, cs2.hSyncObject);

    if (cs1.hSyncObject && cs2.hSyncObject) {
        volatile UINT64 *va1 = (volatile UINT64 *)cs1.Info.MonitoredFence.FenceValueCPUVirtualAddress;
        CHECK(*va1 == 10, "initial fence VA=%llu", (unsigned long long)*va1);

        /* Fast already-signaled wait */
        UINT64 wv = 10;
        KMT_WAIT_CPU_ wc = { hDev, 1, &cs1.hSyncObject, &wv, NULL, 0 };
        XMM_CHECK("D3DKMTWaitForSync(fast)", st = pWait(&wc));
        CHECK(st == 0, "Wait fast st=%#lx", (unsigned long)st);

        /* Signal -> 20 and wait */
        UINT64 sv = 20;
        KMT_SIGNAL_CPU_ sc = { hDev, 1, &cs1.hSyncObject, &sv, 0 };
        XMM_CHECK("D3DKMTSignalFromCpu", st = pSig(&sc));
        CHECK(st == 0 && *va1 == 20, "Signal 20 st=%#lx va=%llu", (unsigned long)st, (unsigned long long)*va1);

        wv = 20;
        XMM_CHECK("D3DKMTWaitForSync(20)", st = pWait(&wc));
        CHECK(st == 0, "Wait 20 st=%#lx", (unsigned long)st);

        /* Blocking wait woken by background signal thread */
        if (st == 0) {
            HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            struct kmt_sig_arg sarg = { pSig, hDev, cs1.hSyncObject, 30, go_ev };
            HANDLE th = CreateThread(NULL, 0, kmt_signal_thread, &sarg, 0, NULL);
            SetEvent(go_ev);
            wv = 30;
            XMM_CHECK("D3DKMTWaitForSync(block)", st = pWait(&wc));
            CHECK(st == 0 && *va1 == 30, "Blocking wait 30 st=%#lx va=%llu", (unsigned long)st, (unsigned long long)*va1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            CloseHandle(go_ev);
        }

        /* Async event wait */
        HANDLE aev = CreateEventA(NULL, TRUE, FALSE, NULL);
        wv = 40;
        KMT_WAIT_CPU_ awc = { hDev, 1, &cs1.hSyncObject, &wv, aev, 0 };
        XMM_CHECK("D3DKMTWaitForSync(async)", st = pWait(&awc));
        CHECK(st == 0, "Async wait 40 st=%#lx", (unsigned long)st);
        CHECK(WaitForSingleObject(aev, 0) == WAIT_TIMEOUT, "async event initially unsignaled");
        sv = 40;
        st = pSig(&sc);
        CHECK(st == 0 && WaitForSingleObject(aev, 2000) == WAIT_OBJECT_0, "async event signaled on 40");
        CloseHandle(aev);

        /* Wait-any across 2 fences (fence2 already at 100 >= 50) */
        UINT handles[2] = { cs1.hSyncObject, cs2.hSyncObject };
        UINT64 vals[2] = { 999, 50 };
        KMT_WAIT_CPU_ wany = { hDev, 2, handles, vals, NULL, 1 /* WaitAny */ };
        XMM_CHECK("D3DKMTWaitForSync(any)", st = pWait(&wany));
        CHECK(st == 0, "WaitAny st=%#lx", (unsigned long)st);

        /* Rewind flag (KMT_SIGNAL_FLAG_ALLOW_REWIND = 1u << 2 = 4) */
        sv = 15;
        KMT_SIGNAL_CPU_ scr = { hDev, 1, &cs1.hSyncObject, &sv, 4 };
        st = pSig(&scr);
        CHECK(st == 0 && *va1 == 15, "Rewind 15 st=%#lx va=%llu", (unsigned long)st, (unsigned long long)*va1);

        KMT_DESTROYSYNC_ ds1 = { cs1.hSyncObject }, ds2 = { cs2.hSyncObject };
        pDesSync(&ds1);
        pDesSync(&ds2);
    }

    /* WaitForVerticalBlankEvent / 2 (1 frame max, verify XMM6-15 preserved) */
    KMT_WAITVBLANK_ vb = { hAd, hDev, 0 };
    XMM_CHECK("D3DKMTWaitForVerticalBlankEvent", st = pVbl(&vb));
    CHECK(st == 0, "WaitForVerticalBlankEvent st=%#lx", (unsigned long)st);

    KMT_WAITVBLANK2_ vb2;
    memset(&vb2, 0, sizeof(vb2));
    vb2.hAdapter = hAd; vb2.hDevice = hDev; vb2.VidPnSourceId = 0; vb2.NumObjects = 0;
    XMM_CHECK("D3DKMTWaitForVerticalBlankEvent2", st = pVbl2(&vb2));
    CHECK(st == 0, "WaitForVerticalBlankEvent2 st=%#lx", (unsigned long)st);

    /* KmtFastRwLock concurrent reader + writer stress (would deadlock on first contention before fix) */
    {
        KMT_CREATESYNC2_ cs;
        memset(&cs, 0, sizeof(cs));
        cs.hDevice = hDev; cs.Info.Type = 5; cs.Info.MonitoredFence.InitialFenceValue = 1;
        if (pCreSync(&cs) == 0 && cs.hSyncObject) {
            struct kmt_rw_stress_arg rw = { pQAI, pScan, pWait, pCreSync, pDesSync, hAd, hDev, cs.hSyncObject, 0, 0 };
            HANDLE r1 = CreateThread(NULL, 0, kmt_rw_reader_thread, &rw, 0, NULL);
            HANDLE r2 = CreateThread(NULL, 0, kmt_rw_reader_thread, &rw, 0, NULL);
            HANDLE w1 = CreateThread(NULL, 0, kmt_rw_writer_thread, &rw, 0, NULL);
            Sleep(120);
            InterlockedExchange(&rw.stop, 1);
            HANDLE hs[3] = { r1, r2, w1 };
            DWORD wr = WaitForMultipleObjects(3, hs, TRUE, 3000);
            CHECK(wr == WAIT_OBJECT_0 && rw.ops > 10, "KmtFastRwLock rw stress wr=%lu ops=%ld", (unsigned long)wr, (long)rw.ops);
            CloseHandle(r1); CloseHandle(r2); CloseHandle(w1);
            KMT_DESTROYSYNC_ ds = { cs.hSyncObject };
            pDesSync(&ds);
        }
    }

    if (hDev) { KMT_DESTROYDEVICE_ dd = { hDev }; pDesDev(&dd); }
    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER_ ca = { ad[i].hAdapter };
        pClose(&ca);
    }
}

/* ==================================================================
 * 3. H11G-8: amd_adl.cpp refcounted context & off-lock alloc re-entrancy
 * ================================================================== */
typedef void *(__stdcall *adl_malloc_t)(int);
typedef int (__cdecl *pfn_ADL2_Create)(adl_malloc_t, int, void **);
typedef int (__cdecl *pfn_ADL2_Destroy)(void *);
typedef int (__cdecl *pfn_ADL2_NumAdapters)(void *, int *);
typedef int (__cdecl *pfn_ADL2_X4_Get)(void *, int, int *, void **);
typedef int (__cdecl *pfn_ADL2_OD6_State)(void *, int, int, void *);
typedef int (__cdecl *pfn_ADL2_SrcAttr)(void *, int, int, const void *);

static pfn_ADL2_NumAdapters g_adl_num = NULL;
static pfn_ADL2_Destroy g_adl_destroy = NULL;
static void *g_adl_reent_ctx = NULL;
static int g_adl_reent_ok = 0;
static int g_adl_destroy_in_alloc = 0;
static void *g_adl_ro_page = NULL;

static void *__stdcall adl_reent_alloc(int size)
{
    if (g_adl_reent_ctx && g_adl_num) {
        int n = -1;
        if (g_adl_num(g_adl_reent_ctx, &n) == 0 && n > 0) g_adl_reent_ok++;
    }
    if (g_adl_destroy_in_alloc && g_adl_reent_ctx && g_adl_destroy) {
        void *c = g_adl_reent_ctx;
        g_adl_reent_ctx = NULL;
        g_adl_destroy(c); /* destroys ctx WHILE outer ADL2_* call is still executing! */
    }
    return malloc((size_t)size);
}

static void *__stdcall adl_ro_alloc(int size)
{
    (void)size;
    return g_adl_ro_page;
}

static void test_amd_adl(void)
{
#ifdef _WIN64
    HMODULE h = LoadLibraryA("atiadlxx.dll");
#else
    HMODULE h = LoadLibraryA("atiadlxy.dll");
    if (!h) h = LoadLibraryA("atiadlxx.dll");
#endif
    if (!h) {
        printf("skip H11G-8 ADL: no AMD GPU present (atiadl not loaded)\n");
        return;
    }
    pfn_ADL2_Create pCreate = (pfn_ADL2_Create)GetProcAddress(h, "ADL2_Main_Control_Create");
    g_adl_destroy = (pfn_ADL2_Destroy)GetProcAddress(h, "ADL2_Main_Control_Destroy");
    g_adl_num = (pfn_ADL2_NumAdapters)GetProcAddress(h, "ADL2_Adapter_NumberOfAdapters_Get");
    pfn_ADL2_X4_Get pX4 = (pfn_ADL2_X4_Get)GetProcAddress(h, "ADL2_Adapter_AdapterInfoX4_Get");
    pfn_ADL2_OD6_State pOd6 = (pfn_ADL2_OD6_State)GetProcAddress(h, "ADL2_Overdrive6_StateInfo_Get");
    pfn_ADL2_SrcAttr pSrc = (pfn_ADL2_SrcAttr)GetProcAddress(h, "ADL2_Display_SourceContentAttribute_Set");
    CHECK(pCreate && g_adl_destroy && g_adl_num && pX4, "ADL exports present");
    if (!pCreate || !g_adl_destroy || !g_adl_num || !pX4) { FreeLibrary(h); return; }

    /* Re-entrant ADL call + self-destroy inside alloc callback */
    void *ctx = NULL;
    int r = pCreate(adl_reent_alloc, 1, &ctx);
    CHECK(r == 0 && ctx != NULL, "ADL2_Main_Control_Create r=%d", r);
    if (r == 0 && ctx) {
        g_adl_reent_ctx = ctx;
        g_adl_reent_ok = 0;
        g_adl_destroy_in_alloc = 1;
        int cnt = -1;
        void *buf = NULL;
        r = pX4(ctx, -1, &cnt, &buf);
        CHECK(r == 0 && cnt > 0 && buf != NULL && g_adl_reent_ok > 0,
              "H11G-8 ADL re-entrant + self-destroy in alloc: r=%d cnt=%d reent=%d", r, cnt, g_adl_reent_ok);
        free(buf);
        /* ctx was already destroyed inside alloc; calling destroy again must fail cleanly */
        CHECK(g_adl_destroy(ctx) != 0, "double destroy rejected");
    }

    /* Unwritable buffer returned from alloc callback must not crash */
    g_adl_ro_page = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (g_adl_ro_page) {
        void *ctx2 = NULL;
        if (pCreate(adl_ro_alloc, 1, &ctx2) == 0 && ctx2) {
            int cnt = -1;
            void *buf = NULL;
            r = pX4(ctx2, -1, &cnt, &buf);
            CHECK(r != 0, "H11G-8 unwritable alloc returned error r=%d", r);
            if (pOd6) CHECK(pOd6(ctx2, 0, 0, g_adl_ro_page) != 0, "H11G-8 OD6 unwritable rejected");
            if (pSrc) CHECK(pSrc(ctx2, 0, 0, (const void *)(uintptr_t)0x1000) != 0, "H11G-8 SrcAttr bad ptr rejected");
            g_adl_destroy(ctx2);
        }
        VirtualFree(g_adl_ro_page, 0, MEM_RELEASE);
        g_adl_ro_page = NULL;
    }

    FreeLibrary(h);
}

/* ==================================================================
 * 4. H11G-10: dplay.cpp off-lock guest reads/writes & AppCall
 * ================================================================== */
static const GUID kCLSID_DirectPlay8Address = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kIID_IDirectPlay8Address  = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };

typedef struct DP8Addr_ DP8Addr_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DP8Addr_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DP8Addr_ *);
    ULONG   (WINAPI *Release)(DP8Addr_ *);
    HRESULT (WINAPI *BuildFromURLW)(DP8Addr_ *, WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(DP8Addr_ *, CHAR *);
    HRESULT (WINAPI *Duplicate)(DP8Addr_ *, DP8Addr_ **);
    HRESULT (WINAPI *SetEqual)(DP8Addr_ *, DP8Addr_ *);
    HRESULT (WINAPI *IsEqual)(DP8Addr_ *, DP8Addr_ *);
    HRESULT (WINAPI *Clear)(DP8Addr_ *);
    HRESULT (WINAPI *GetURLW)(DP8Addr_ *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetURLA)(DP8Addr_ *, CHAR *, DWORD *);
    HRESULT (WINAPI *GetSP)(DP8Addr_ *, GUID *);
    HRESULT (WINAPI *GetUserData)(DP8Addr_ *, void *, DWORD *);
    HRESULT (WINAPI *SetSP)(DP8Addr_ *, const GUID *);
    HRESULT (WINAPI *SetUserData)(DP8Addr_ *, const void *, DWORD);
} DP8AddrVtbl_;
struct DP8Addr_ { const DP8AddrVtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef BOOL (WINAPI *pfn_DPEnumCB)(LPGUID, LPSTR, DWORD, DWORD, LPVOID);
typedef HRESULT (WINAPI *pfn_DirectPlayEnumerateA)(pfn_DPEnumCB, LPVOID);

struct prot_race_arg {
    void *page;
    volatile LONG stop;
};
static DWORD WINAPI prot_race_thread(void *arg)
{
    struct prot_race_arg *a = (struct prot_race_arg *)arg;
    DWORD oldp = 0;
    while (!a->stop) {
        VirtualProtect(a->page, 4096, PAGE_NOACCESS, &oldp);
        Sleep(0);
        VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
        Sleep(0);
    }
    VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static int g_dp_enum_hits = 0;
static BOOL WINAPI dp_enum_cb(LPGUID g, LPSTR name, DWORD maj, DWORD min, LPVOID ctx)
{
    (void)g; (void)name; (void)maj; (void)min; (void)ctx;
    g_dp_enum_hits++;
    /* Invoke a Win32 API inside AppCall to verify no lock/nosuspend hazard */
    GetCurrentThreadId();
    return TRUE;
}

static void test_dplay(void)
{
    HMODULE dpnet = LoadLibraryA("dpnet.dll");
    CHECK(dpnet != NULL, "LoadLibraryA(dpnet.dll)");
    if (dpnet) {
        pfn_DllGetClassObject pGCO = (pfn_DllGetClassObject)GetProcAddress(dpnet, "DllGetClassObject");
        IClassFactory *cf = NULL;
        DP8Addr_ *addr = NULL;
        if (pGCO && pGCO(&kCLSID_DirectPlay8Address, &IID_IClassFactory, (void **)&cf) == S_OK && cf) {
            IClassFactory_CreateInstance(cf, NULL, &kIID_IDirectPlay8Address, (void **)&addr);
            IClassFactory_Release(cf);
        }
        CHECK(addr != NULL, "DirectPlay8Address created");
        if (addr) {
            BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "VirtualAlloc dplay race page");
            if (page) {
                memset(page, 0x5A, 4096);
                struct prot_race_arg ra = { page, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_race_thread, &ra, 0, NULL);
                DWORD t0 = GetTickCount();
                int ok_ops = 0;
                t_faults = 0;
                while ((DWORD)(GetTickCount() - t0) < 120) {
                    if (setjmp(t_jb) == 0) {
                        t_in_try = 1;
                        if (addr->lpVtbl->SetUserData(addr, page, 2048) == S_OK) ok_ops++;
                        DWORD sz = 2048;
                        if (addr->lpVtbl->GetUserData(addr, page, &sz) == S_OK) ok_ops++;
                        t_in_try = 0;
                    }
                }
                InterlockedExchange(&ra.stop, 1);
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
                VirtualFree(page, 0, MEM_RELEASE);
                /* Verify object lock is still healthy after concurrent faults */
                BYTE check_buf[16] = { 1, 2, 3, 4 };
                BYTE out_buf[16] = { 0 };
                DWORD osz = sizeof(out_buf);
                CHECK(addr->lpVtbl->SetUserData(addr, check_buf, 4) == S_OK &&
                      addr->lpVtbl->GetUserData(addr, out_buf, &osz) == S_OK &&
                      osz == 4 && memcmp(out_buf, check_buf, 4) == 0,
                      "H11G-10 DP8Address healthy after PAGE_NOACCESS race (ok=%d faults=%ld)", ok_ops, (long)t_faults);
            }
            addr->lpVtbl->Release(addr);
        }
    }

    HMODULE dpx = LoadLibraryA("dplayx.dll");
    if (dpx) {
        pfn_DirectPlayEnumerateA pEnumA = (pfn_DirectPlayEnumerateA)GetProcAddress(dpx, "DirectPlayEnumerateA");
        if (pEnumA) {
            g_dp_enum_hits = 0;
            HRESULT hr = pEnumA(dp_enum_cb, NULL);
            CHECK(hr == S_OK && g_dp_enum_hits >= 1, "H11G-10 DirectPlayEnumerateA hr=%#lx hits=%d", (unsigned long)hr, g_dp_enum_hits);
        }
        /* dp4_receive_impl regression: bad buf on uninitialized/empty inbox + page-end buf with oversized *psz */
        pfn_DllGetClassObject pGCO4 = (pfn_DllGetClassObject)GetProcAddress(dpx, "DllGetClassObject");
        static const GUID kCLSID_DP  = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d,0x97,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
        static const GUID kIID_DP4A  = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
        static const GUID kSP_TCPIP  = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
        typedef struct DP4A_ DP4A_;
        typedef struct {
            void *qi, *addref;
            ULONG   (WINAPI *Release)(DP4A_ *);
            void *addp2g, *close_fn, *cregrp;
            HRESULT (WINAPI *CreatePlayer)(DP4A_ *, DWORD *, void *, HANDLE, void *, DWORD, DWORD);
            void *delfg, *desg, *desp, *engp, *eng, *enp, *ens, *gcaps, *ggd, *ggn, *gmc, *gpa, *gpc, *gpd, *gpn, *gsd;
            HRESULT (WINAPI *Initialize)(DP4A_ *, const GUID *);
            HRESULT (WINAPI *Open)(DP4A_ *, const void *, DWORD);
            HRESULT (WINAPI *Receive)(DP4A_ *, DWORD *, DWORD *, DWORD, void *, DWORD *);
            HRESULT (WINAPI *Send)(DP4A_ *, DWORD, DWORD, DWORD, void *, DWORD);
        } DP4AVtbl_;
        struct DP4A_ { const DP4AVtbl_ *lpVtbl; };
        IClassFactory *cf4 = NULL;
        DP4A_ *dp4 = NULL;
        if (pGCO4 && pGCO4(&kCLSID_DP, &IID_IClassFactory, (void **)&cf4) == S_OK && cf4) {
            IClassFactory_CreateInstance(cf4, NULL, &kIID_DP4A, (void **)&dp4);
            IClassFactory_Release(cf4);
        }
        CHECK(dp4 != NULL, "IDirectPlay4A created");
        if (dp4) {
            DWORD from = 0, to = 0, sz = 4096;
            const HRESULT DPERR_UNINIT = (HRESULT)0x88770140u;
            const HRESULT DPERR_NOMSG  = (HRESULT)0x887700BEu;
            /* Uninitialized + bad buf must return DPERR_UNINITIALIZED, not E_POINTER */
            HRESULT hr = dp4->lpVtbl->Receive(dp4, &from, &to, 0, (void *)(uintptr_t)0x1000, &sz);
            CHECK(hr == DPERR_UNINIT, "dp4 Receive uninit+badbuf hr=%#lx", (unsigned long)hr);

            hr = dp4->lpVtbl->Initialize(dp4, &kSP_TCPIP);
            CHECK(hr == S_OK, "dp4 Initialize hr=%#lx", (unsigned long)hr);
            /* Empty inbox + bad buf must return DPERR_NOMESSAGES, not E_POINTER */
            hr = dp4->lpVtbl->Receive(dp4, &from, &to, 0, (void *)(uintptr_t)0x1000, &sz);
            CHECK(hr == DPERR_NOMSG, "dp4 Receive empty+badbuf hr=%#lx", (unsigned long)hr);

            /* Open session + create player + send self message */
            typedef struct {
                DWORD dwSize, dwFlags;
                GUID guidInstance, guidApplication;
                DWORD dwMaxPlayers, dwCurrentPlayers;
                void *lpszSessionNameA, *lpszPasswordA;
                DWORD dwReserved1, dwReserved2, dwUser1, dwUser2, dwUser3, dwUser4;
            } DPSDESC2_;
            DPSDESC2_ sd;
            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.guidApplication = kCLSID_DP;
            sd.dwMaxPlayers = 4;
            hr = dp4->lpVtbl->Open(dp4, &sd, 2 /* DPOPEN_CREATE */);
            CHECK(hr == S_OK, "dp4 Open hr=%#lx", (unsigned long)hr);
            DWORD pid1 = 0, pid2 = 0;
            hr = dp4->lpVtbl->CreatePlayer(dp4, &pid1, NULL, NULL, NULL, 0, 0);
            CHECK(hr == S_OK && pid1 != 0, "dp4 CreatePlayer1 hr=%#lx pid=%lu", (unsigned long)hr, (unsigned long)pid1);
            hr = dp4->lpVtbl->CreatePlayer(dp4, &pid2, NULL, NULL, NULL, 0, 0);
            CHECK(hr == S_OK && pid2 != 0 && pid2 != pid1, "dp4 CreatePlayer2 hr=%#lx pid=%lu", (unsigned long)hr, (unsigned long)pid2);
            /* Drain any system messages so our test payload is at front */
            BYTE drain[512];
            for (int k = 0; k < 16; k++) { DWORD dsz = sizeof(drain); if (dp4->lpVtbl->Receive(dp4, &from, &to, 0, drain, &dsz) != S_OK) break; }

            char payload[16] = "DP4_PAGE_END_OK";
            hr = dp4->lpVtbl->Send(dp4, pid1, pid2, 0, payload, 16);
            CHECK(hr == S_OK, "dp4 Send pid1->pid2 hr=%#lx", (unsigned long)hr);

            /* 2-page buffer: page 0 RW, page 1 PAGE_NOACCESS; buf = page0 + 4096 - 64 with *psz = 4096 */
            BYTE *twopg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (twopg) {
                DWORD oldp = 0;
                VirtualProtect(twopg + 4096, 4096, PAGE_NOACCESS, &oldp);
                /* First: Receive into PAGE_NOACCESS must return E_POINTER and NOT lose the message */
                sz = 4096;
                hr = dp4->lpVtbl->Receive(dp4, &from, &to, 0, twopg + 4096, &sz);
                CHECK(hr == E_POINTER && sz == 16, "dp4 Receive unwritable hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)sz);
                /* Next: Receive into page-end buf (64 bytes valid) with oversized *psz=4096 must succeed! */
                BYTE *endbuf = twopg + 4096 - 64;
                memset(endbuf, 0, 64);
                sz = 4096;
                hr = dp4->lpVtbl->Receive(dp4, &from, &to, 0, endbuf, &sz);
                CHECK(hr == S_OK && sz == 16 && memcmp(endbuf, payload, 16) == 0,
                      "dp4 Receive page-end oversized *psz hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)sz);
                VirtualFree(twopg, 0, MEM_RELEASE);
            }
            dp4->lpVtbl->Release(dp4);
        }
    }
}

/* ==================================================================
 * 5. H11G-11: d3drm.cpp fallible allocs & off-lock guest reads/writes
 * ================================================================== */
typedef HRESULT (WINAPI *pfn_Direct3DRMCreate)(IDirect3DRM **);

static int g_d3drm_destroy_hits = 0;
static void __cdecl d3drm_on_destroy(IDirect3DRMObject *obj, void *ctx)
{
    (void)obj; (void)ctx;
    g_d3drm_destroy_hits++;
    GetCurrentThreadId();
}

static void test_d3drm(void)
{
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibraryA(d3drm.dll)");
    if (!h) return;
    pfn_Direct3DRMCreate pCreate = (pfn_Direct3DRMCreate)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "GetProcAddress(Direct3DRMCreate)");
    if (!pCreate) return;

    IDirect3DRM *drm = NULL;
    HRESULT hr = pCreate(&drm);
    CHECK(hr == D3DRM_OK && drm != NULL, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (!drm) return;

    /* Fallible OOM check on MeshBuilder::ReserveSpace & Mesh::AddGroup (must NOT SIGABRT!) */
    IDirect3DRMMeshBuilder *mb = NULL;
    hr = IDirect3DRM_CreateMeshBuilder(drm, &mb);
    CHECK(hr == D3DRM_OK && mb != NULL, "CreateMeshBuilder hr=%#lx", (unsigned long)hr);
    if (mb) {
        hr = IDirect3DRMMeshBuilder_ReserveSpace(mb, 0x7FFFFFFFu, 0, 0);
        CHECK(hr == E_OUTOFMEMORY, "H11G-11 ReserveSpace(0x7FFFFFFF) hr=%#lx (want E_OUTOFMEMORY)", (unsigned long)hr);

        hr = IDirect3DRMMeshBuilder_SetName(mb, "Wave2DMesh");
        CHECK(hr == D3DRM_OK, "MeshBuilder::SetName hr=%#lx", (unsigned long)hr);
        IDirect3DRMMeshBuilder_AddDestroyCallback(mb, d3drm_on_destroy, NULL);

        /* Off-lock guest memory race on GetName */
        char *page = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (page) {
            struct prot_race_arg ra = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_race_thread, &ra, 0, NULL);
            DWORD t0 = GetTickCount();
            while ((DWORD)(GetTickCount() - t0) < 120) {
                if (setjmp(t_jb) == 0) {
                    t_in_try = 1;
                    DWORD sz = 64;
                    IDirect3DRMMeshBuilder_GetName(mb, &sz, page);
                    t_in_try = 0;
                }
            }
            InterlockedExchange(&ra.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        char nbuf[64] = { 0 };
        DWORD nsz = sizeof(nbuf);
        hr = IDirect3DRMMeshBuilder_GetName(mb, &nsz, nbuf);
        CHECK(hr == D3DRM_OK && strcmp(nbuf, "Wave2DMesh") == 0, "H11G-11 GetName after race=%s", nbuf);

        g_d3drm_destroy_hits = 0;
        IDirect3DRMMeshBuilder_Release(mb);
        CHECK(g_d3drm_destroy_hits == 1, "H11G-11 destroy callback fired=%d", g_d3drm_destroy_hits);
    }

    IDirect3DRMMesh *mesh = NULL;
    hr = IDirect3DRM_CreateMesh(drm, &mesh);
    CHECK(hr == D3DRM_OK && mesh != NULL, "CreateMesh hr=%#lx", (unsigned long)hr);
    if (mesh) {
        D3DRMGROUPINDEX gid = 0;
        hr = IDirect3DRMMesh_AddGroup(mesh, 0x7FFFFFFFu, 0, 3, NULL, &gid);
        CHECK(hr == E_OUTOFMEMORY, "H11G-11 AddGroup(0x7FFFFFFF) hr=%#lx (want E_OUTOFMEMORY)", (unsigned long)hr);
        /* In-cap AddGroup + SetVertices/GetVertices round-trip via TryVec */
        unsigned fd[3] = { 0, 1, 2 };
        hr = IDirect3DRMMesh_AddGroup(mesh, 3, 1, 3, fd, &gid);
        CHECK(hr == D3DRM_OK && gid == 0, "H11G-11 AddGroup valid hr=%#lx gid=%ld", (unsigned long)hr, (long)gid);
        IDirect3DRMMesh_Release(mesh);
    }

    /* H11G-11 R1 review #4/#5: TryVec SetVertices/SetNormals growth + off-lock PAGE_NOACCESS race on Frame3::GetSceneFogMethod & RegisterClient */
    static const GUID kIID_DRM3 = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
    static const GUID kIID_MB3  = { 0x4516ec82, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
    static const GUID kIID_FR3  = { 0xff6b7f70, 0xa40e, 0x11d1, { 0x91, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0x8e, 0x66 } };
    IDirect3DRM3 *drm3 = NULL;
    if (IDirect3DRM_QueryInterface(drm, &kIID_DRM3, (void **)&drm3) == D3DRM_OK && drm3) {
        IDirect3DRMMeshBuilder3 *mb3 = NULL;
        if (IDirect3DRM3_CreateMeshBuilder(drm3, &mb3) == D3DRM_OK && mb3) {
            D3DVECTOR v_in[4] = { {1,2,3}, {4,5,6}, {7,8,9}, {10,11,12} }, v_out[4];
            CHECK(IDirect3DRMMeshBuilder3_ReserveSpace(mb3, 16, 16, 4) == D3DRM_OK, "MB3 ReserveSpace(16)");
            CHECK(IDirect3DRMMeshBuilder3_SetVertices(mb3, 0, 4, v_in) == D3DRM_OK, "MB3 SetVertices(0..4)");
            /* Growth past reserved capacity (16 -> 64) and overwrite inside capacity */
            CHECK(IDirect3DRMMeshBuilder3_SetVertices(mb3, 60, 4, v_in) == D3DRM_OK, "MB3 SetVertices(60..64) grow");
            CHECK(IDirect3DRMMeshBuilder3_SetVertices(mb3, 2, 2, v_in) == D3DRM_OK, "MB3 SetVertices(2..4) in-cap");
            DWORD cnt = 4;
            memset(v_out, 0, sizeof(v_out));
            CHECK(IDirect3DRMMeshBuilder3_GetVertices(mb3, 60, &cnt, v_out) == D3DRM_OK && cnt == 4 && v_out[3].z == 12.0f,
                  "MB3 GetVertices(60) cnt=%lu z=%f", (unsigned long)cnt, v_out[3].z);
            CHECK(IDirect3DRMMeshBuilder3_SetNormals(mb3, 32, 4, v_in) == D3DRM_OK, "MB3 SetNormals(32..36)");
            cnt = 4;
            memset(v_out, 0, sizeof(v_out));
            CHECK(IDirect3DRMMeshBuilder3_GetNormals(mb3, 32, &cnt, v_out) == D3DRM_OK && cnt == 4 && v_out[0].x == 1.0f,
                  "MB3 GetNormals(32) cnt=%lu", (unsigned long)cnt);
            IDirect3DRMMeshBuilder3_Release(mb3);
        }

        IDirect3DRMFrame3 *fr3 = NULL;
        if (IDirect3DRM3_CreateFrame(drm3, NULL, &fr3) == D3DRM_OK && fr3) {
            IDirect3DRMFrame3_SetSceneFogMethod(fr3, 2);
            DWORD *page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (page) {
                struct prot_race_arg ra = { page, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_race_thread, &ra, 0, NULL);
                DWORD t0 = GetTickCount();
                while ((DWORD)(GetTickCount() - t0) < 80) {
                    if (setjmp(t_jb) == 0) {
                        t_in_try = 1;
                        IDirect3DRMFrame3_GetSceneFogMethod(fr3, page);
                        IDirect3DRM3_RegisterClient(drm3, &kIID_MB3, page);
                        t_in_try = 0;
                    }
                }
                InterlockedExchange(&ra.stop, 1);
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
                VirtualFree(page, 0, MEM_RELEASE);
            }
            DWORD fm = 0, cid = 0;
            CHECK(IDirect3DRMFrame3_GetSceneFogMethod(fr3, &fm) == D3DRM_OK && fm == 2,
                  "H11G-11 GetSceneFogMethod after race=%lu", (unsigned long)fm);
            CHECK(IDirect3DRM3_RegisterClient(drm3, &kIID_FR3, &cid) == D3DRM_OK && cid != 0,
                  "H11G-11 RegisterClient after race cid=%lu", (unsigned long)cid);
            IDirect3DRM3_UnregisterClient(drm3, &kIID_FR3);
            IDirect3DRMFrame3_Release(fr3);
        }
        IDirect3DRM3_Release(drm3);
    }

    IDirect3DRM_Release(drm);
}

/* ==================================================================
 * 6. H11G-12: dinput.cpp callback AppCall + UnwindUndo
 * ================================================================== */
typedef HRESULT (WINAPI *pfn_DirectInput8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);

static jmp_buf g_di_jb;
static int g_di_seen = 0;

static BOOL CALLBACK di_enum_dev_jmp(const DIDEVICEINSTANCEA *d, void *ctx)
{
    (void)d;
    g_di_seen++;
    if (ctx) longjmp(g_di_jb, 1);
    return DIENUM_CONTINUE;
}

static BOOL CALLBACK di_enum_obj_jmp(const DIDEVICEOBJECTINSTANCEA *o, void *ctx)
{
    (void)o;
    g_di_seen++;
    if (ctx) longjmp(g_di_jb, 1);
    return DIENUM_CONTINUE;
}

static BOOL CALLBACK di_enum_sem_jmp(const DIDEVICEINSTANCEA *d, IDirectInputDevice8A *dev, DWORD fl, DWORD rem, void *ctx)
{
    (void)d; (void)dev; (void)fl; (void)rem;
    g_di_seen++;
    if (ctx) longjmp(g_di_jb, 1);
    return DIENUM_CONTINUE;
}

static void test_dinput(void)
{
    HMODULE h = LoadLibraryA("dinput8.dll");
    CHECK(h != NULL, "LoadLibraryA(dinput8.dll)");
    if (!h) return;
    pfn_DirectInput8Create pCreate = (pfn_DirectInput8Create)GetProcAddress(h, "DirectInput8Create");
    CHECK(pCreate != NULL, "GetProcAddress(DirectInput8Create)");
    if (!pCreate) return;

    IDirectInput8A *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL, "DirectInput8Create hr=%#lx", (unsigned long)hr);
    if (!di) return;

    /* EnumDevices longjmp unwind -> subsequent EnumDevices still works */
    g_di_seen = 0;
    if (setjmp(g_di_jb) == 0)
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_ALL, di_enum_dev_jmp, (void *)1, DIEDFL_ALLDEVICES);
    CHECK(g_di_seen == 1, "H11G-12 EnumDevices jumped on 1st dev (%d)", g_di_seen);
    g_di_seen = 0;
    hr = IDirectInput8_EnumDevices(di, DI8DEVCLASS_ALL, di_enum_dev_jmp, NULL, DIEDFL_ALLDEVICES);
    CHECK(hr == DI_OK && g_di_seen >= 2, "H11G-12 EnumDevices post-jmp hr=%#lx seen=%d", (unsigned long)hr, g_di_seen);

    /* EnumDevicesBySemantics longjmp unwind -> temporary device released via UnwindUndo */
    DIACTIONA act = { 0 };
    act.uAppData = 1;
    act.dwSemantic = DIKEYBOARD_SPACE;
    act.lptszActionName = "Jump";
    DIACTIONFORMATA af = { 0 };
    af.dwSize = sizeof(af);
    af.dwActionSize = sizeof(act);
    af.dwDataSize = 4;
    af.dwNumActions = 1;
    af.rgoAction = &act;
    af.guidActionMap = IID_IDirectInput8A;
    af.dwGenre = 0x01000000u;
    g_di_seen = 0;
    if (setjmp(g_di_jb) == 0)
        IDirectInput8_EnumDevicesBySemantics(di, NULL, &af, di_enum_sem_jmp, (void *)1, DIEDBSFL_ATTACHEDONLY);
    CHECK(g_di_seen >= 1, "H11G-12 EnumDevicesBySemantics jumped (%d)", g_di_seen);

    /* EnumObjects longjmp unwind */
    IDirectInputDevice8A *kbd = NULL;
    hr = IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kbd, NULL);
    CHECK(hr == DI_OK && kbd != NULL, "CreateDevice(SysKeyboard) hr=%#lx", (unsigned long)hr);
    if (kbd) {
        g_di_seen = 0;
        if (setjmp(g_di_jb) == 0)
            IDirectInputDevice8_EnumObjects(kbd, di_enum_obj_jmp, (void *)1, DIDFT_ALL);
        CHECK(g_di_seen == 1, "H11G-12 EnumObjects jumped (%d)", g_di_seen);
        g_di_seen = 0;
        hr = IDirectInputDevice8_EnumObjects(kbd, di_enum_obj_jmp, NULL, DIDFT_ALL);
        CHECK(hr == DI_OK && g_di_seen > 10, "H11G-12 EnumObjects post-jmp hr=%#lx seen=%d", (unsigned long)hr, g_di_seen);

        /* EnumCreatedEffectObjects NULL callback rejected cleanly */
        hr = IDirectInputDevice8_EnumCreatedEffectObjects(kbd, NULL, NULL, 0);
        CHECK(hr == E_POINTER || hr == DIERR_INVALIDPARAM || hr == DI_OK, "EnumCreatedEffectObjects(NULL) hr=%#lx", (unsigned long)hr);
        IDirectInputDevice8_Release(kbd);
    }

    IDirectInput8_Release(di);
}

/* ==================================================================
 * 7. H11G-13: Rapid SetCursor A->B->A swaps & DestroyCursor
 * ================================================================== */
static HCURSOR make_cursor(BYTE pattern)
{
    BYTE and_bits[128], xor_bits[128];
    memset(and_bits, 0xFF, sizeof(and_bits));
    memset(xor_bits, pattern, sizeof(xor_bits));
    return CreateCursor(GetModuleHandleA(NULL), 4, 4, 32, 32, and_bits, xor_bits);
}

static void test_cursor_swap(void)
{
    HCURSOR c1 = make_cursor(0xAA);
    HCURSOR c2 = make_cursor(0x55);
    CHECK(c1 != NULL && c2 != NULL, "H11G-13 CreateCursor c1=%p c2=%p", c1, c2);
    if (!c1 || !c2) return;
    for (int i = 0; i < 100; i++) {
        SetCursor(c1);
        SetCursor(c2);
        SetCursor(c1);
    }
    SetCursor(NULL);
    CHECK(DestroyCursor(c1) && DestroyCursor(c2), "H11G-13 DestroyCursor");
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_xaudio2();
    test_d3dkmt();
    test_amd_adl();
    test_dplay();
    test_d3drm();
    test_dinput();
    test_cursor_swap();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "TEST_H11_W2D_GPU_XMM_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H11_W2D_GPU_XMM_1440 OK (%d checks)\n", g_pass);
    return 0;
}
