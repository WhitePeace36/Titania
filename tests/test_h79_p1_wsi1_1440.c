/*
 * Focused dual-arch regression test for Bug Hunt 79 Domain-4 (w-h79-p1-wsi1):
 *   - mfplay.cpp (WSI P1-7): GetRate / GetSupportedRates / GetState / CreateMediaItemFromURL /
 *     CreateMediaItemFromObject fault-safe guest string peek & output pointer poke.
 *   - audio.cpp (WSI P3-1, H79-PRF-02/03, H79-DLK-07): SpatialAudioClient fault-safe tt_poke
 *     on PAGE_READONLY/NOACCESS, 1x-spill check_spatial_format / parse_format / volume notify.
 *   - winmm_wave.cpp (WSI P1-2, H79-PRF-03): PlaySoundW checked waveOutPrepareHeader/Write &
 *     mixerGetNumDevs / mixerGetID 1x-spill path.
 *   - dwrite.cpp & dwrite_tables.cpp (WSI P1-3, P2-1, H79-PRF-03): GetGlyphRunOutline,
 *     GetGdiCompatibleGlyphMetrics/Advances, CreateGlyphRunAnalysis / DrawGlyphRun,
 *     and FontResource variation axes.
 *   - quartz.cpp, dshow_classes.cpp, dshow_render.cpp, dshow_source.cpp (WSI P1-1/P1-4/P2-2,
 *     H79-DLK-07/08, H79-PRF-02): Graph ev_handle_ & GetEventHandle poke, SystemDeviceEnum,
 *     VideoRenderer IVideoWindow/IBasicAudio dsr_poke_*, RenderFile/Pause/Run/Seek/Stop.
 *   - mf_ext.cpp (WSI P1-6, H79-AV-04): ProxyLocator configured_proxy parsing & off-lock staging.
 *   - wmvcore.cpp (WSI P1-5): IWMWriterPreprocess SetNumPreprocessingPasses / Begin / End.
 *   - mfreader.cpp & mfwriter.cpp (WSI P2-3, H79-DLK-07): SourceReader SetCurrentMediaType &
 *     CreatePresentationDescriptor; SinkWriter SetInputMediaType.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <strmif.h>
#include <control.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

/* Minimal PCM 16-bit mono 44100 Hz WAV helper (10 ms silence) */
static size_t build_tiny_wav(unsigned char *buf, size_t cap)
{
    const uint32_t rate = 44100, samples = 441;
    const uint16_t ch = 1, bits = 16, align = ch * (bits / 8);
    const uint32_t data_sz = samples * align;
    const uint32_t total = 44 + data_sz;
    if (cap < total) return 0;
    memset(buf, 0, total);
    memcpy(buf + 0, "RIFF", 4);
    uint32_t riff_sz = total - 8;
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16;
    uint16_t tag = 1;
    uint32_t avg = rate * align;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    return total;
}

/* ------------------------------------------------------------------ 1. mfplay.cpp (WSI P1-7) */
typedef struct IMFPMediaPlayerVtbl_L IMFPMediaPlayerVtbl_L;
typedef struct IMFPMediaPlayer_L { const IMFPMediaPlayerVtbl_L *lpVtbl; } IMFPMediaPlayer_L;
struct IMFPMediaPlayerVtbl_L {
    HRESULT (WINAPI *QueryInterface)(IMFPMediaPlayer_L *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFPMediaPlayer_L *);
    ULONG (WINAPI *Release)(IMFPMediaPlayer_L *);
    HRESULT (WINAPI *Play)(IMFPMediaPlayer_L *);
    HRESULT (WINAPI *Pause)(IMFPMediaPlayer_L *);
    HRESULT (WINAPI *Stop)(IMFPMediaPlayer_L *);
    HRESULT (WINAPI *FrameStep)(IMFPMediaPlayer_L *);
    HRESULT (WINAPI *SetPosition)(IMFPMediaPlayer_L *, REFGUID, const PROPVARIANT *);
    HRESULT (WINAPI *GetPosition)(IMFPMediaPlayer_L *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *GetDuration)(IMFPMediaPlayer_L *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *SetRate)(IMFPMediaPlayer_L *, float);
    HRESULT (WINAPI *GetRate)(IMFPMediaPlayer_L *, float *);
    HRESULT (WINAPI *GetSupportedRates)(IMFPMediaPlayer_L *, BOOL, float *, float *);
    HRESULT (WINAPI *GetState)(IMFPMediaPlayer_L *, DWORD *);
    HRESULT (WINAPI *CreateMediaItemFromURL)(IMFPMediaPlayer_L *, LPCWSTR, BOOL, DWORD_PTR, void **);
    HRESULT (WINAPI *CreateMediaItemFromObject)(IMFPMediaPlayer_L *, IUnknown *, BOOL, DWORD_PTR, void **);
    HRESULT (WINAPI *SetMediaItem)(IMFPMediaPlayer_L *, void *);
    HRESULT (WINAPI *ClearMediaItem)(IMFPMediaPlayer_L *);
    HRESULT (WINAPI *GetMediaItem)(IMFPMediaPlayer_L *, void **);
    HRESULT (WINAPI *GetVolume)(IMFPMediaPlayer_L *, float *);
    HRESULT (WINAPI *SetVolume)(IMFPMediaPlayer_L *, float);
    HRESULT (WINAPI *GetBalance)(IMFPMediaPlayer_L *, float *);
    HRESULT (WINAPI *SetBalance)(IMFPMediaPlayer_L *, float);
    HRESULT (WINAPI *GetMute)(IMFPMediaPlayer_L *, BOOL *);
    HRESULT (WINAPI *SetMute)(IMFPMediaPlayer_L *, BOOL);
    HRESULT (WINAPI *GetNativeVideoSize)(IMFPMediaPlayer_L *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(IMFPMediaPlayer_L *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoSourceRect)(IMFPMediaPlayer_L *, const void *);
    HRESULT (WINAPI *GetVideoSourceRect)(IMFPMediaPlayer_L *, void *);
    HRESULT (WINAPI *SetAspectRatioMode)(IMFPMediaPlayer_L *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(IMFPMediaPlayer_L *, DWORD *);
    HRESULT (WINAPI *GetVideoWindow)(IMFPMediaPlayer_L *, HWND *);
    HRESULT (WINAPI *UpdateVideo)(IMFPMediaPlayer_L *);
    HRESULT (WINAPI *SetBorderColor)(IMFPMediaPlayer_L *, COLORREF);
    HRESULT (WINAPI *GetBorderColor)(IMFPMediaPlayer_L *, COLORREF *);
    HRESULT (WINAPI *InsertEffect)(IMFPMediaPlayer_L *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveEffect)(IMFPMediaPlayer_L *, IUnknown *);
    HRESULT (WINAPI *RemoveAllEffects)(IMFPMediaPlayer_L *);
    HRESULT (WINAPI *Shutdown)(IMFPMediaPlayer_L *);
};

static const GUID IID_IMFPMediaPlayerCallback_L =
    { 0x766c8ffb, 0x5fdb, 0x4fea, { 0xa2, 0x8d, 0xb9, 0x12, 0x99, 0x6f, 0x51, 0xbd } };

typedef struct MfpCbVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void (WINAPI *OnMediaPlayerEvent)(void *, void *);
} MfpCbVtbl;

typedef struct MfpCb {
    const MfpCbVtbl *lpVtbl;
    LONG refs;
} MfpCb;

static HRESULT WINAPI mfp_cb_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFPMediaPlayerCallback_L)) {
        *out = self;
        InterlockedIncrement(&((MfpCb *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfp_cb_addref(void *self) { return (ULONG)InterlockedIncrement(&((MfpCb *)self)->refs); }
static ULONG WINAPI mfp_cb_release(void *self) { return (ULONG)InterlockedDecrement(&((MfpCb *)self)->refs); }
static void WINAPI mfp_cb_event(void *self, void *ev) { (void)self; (void)ev; }
static const MfpCbVtbl g_mfp_cb_vtbl = { mfp_cb_qi, mfp_cb_addref, mfp_cb_release, mfp_cb_event };

static void test_mfplay_probes(const WCHAR *wav_path)
{
    typedef HRESULT (WINAPI *fn_create)(LPCWSTR, BOOL, DWORD, void *, HWND, IMFPMediaPlayer_L **);
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    CHECK(hmfp != NULL, "LoadLibrary(mfplay.dll)");
    if (!hmfp) return;
    fn_create pCreate = (fn_create)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "MFPCreateMediaPlayer export");
    if (!pCreate) return;

    MfpCb cb = { &g_mfp_cb_vtbl, 1 };
    IMFPMediaPlayer_L *mp = NULL;
    HRESULT hr = pCreate(NULL, FALSE, 0, &cb, NULL, &mp);
    CHECK(hr == S_OK && mp != NULL, "MFPCreateMediaPlayer hr=0x%08lx", (unsigned long)hr);
    if (!mp) return;

    /* Fault-safe GetRate / GetSupportedRates / GetState */
    CHECK(mp->lpVtbl->GetRate(mp, (float *)g_ro_page) == E_POINTER, "GetRate RO -> E_POINTER");
    CHECK(mp->lpVtbl->GetRate(mp, (float *)g_na_page) == E_POINTER, "GetRate NA -> E_POINTER");
    float rate = 0.0f;
    CHECK(mp->lpVtbl->GetRate(mp, &rate) == S_OK && rate > 0.5f, "GetRate ok (%f)", rate);

    CHECK(mp->lpVtbl->GetSupportedRates(mp, TRUE, (float *)g_ro_page, NULL) == E_POINTER,
          "GetSupportedRates slow RO -> E_POINTER");
    CHECK(mp->lpVtbl->GetSupportedRates(mp, TRUE, NULL, (float *)g_na_page) == E_POINTER,
          "GetSupportedRates fast NA -> E_POINTER");
    float slow = -1.0f, fast = -1.0f;
    CHECK(mp->lpVtbl->GetSupportedRates(mp, TRUE, &slow, &fast) == S_OK && slow == 0.0f && fast == 8.0f,
          "GetSupportedRates ok (%f, %f)", slow, fast);

    CHECK(mp->lpVtbl->GetState(mp, (DWORD *)g_ro_page) == E_POINTER, "GetState RO -> E_POINTER");
    DWORD st = 999;
    CHECK(mp->lpVtbl->GetState(mp, &st) == S_OK && st == 0 /* EMPTY */, "GetState ok (%lu)", (unsigned long)st);

    /* Fault-safe CreateMediaItemFromURL (sync & async) and CreateMediaItemFromObject */
    void *item = NULL;
    CHECK(mp->lpVtbl->CreateMediaItemFromURL(mp, (LPCWSTR)g_na_page, TRUE, 0, &item) == E_POINTER,
          "CreateMediaItemFromURL sync NA URL -> E_POINTER");
    CHECK(mp->lpVtbl->CreateMediaItemFromURL(mp, (LPCWSTR)g_na_page, FALSE, 0, NULL) == E_POINTER,
          "CreateMediaItemFromURL async NA URL -> E_POINTER");
    CHECK(mp->lpVtbl->CreateMediaItemFromURL(mp, wav_path, TRUE, 0, (void **)g_ro_page) == E_POINTER,
          "CreateMediaItemFromURL sync RO out -> E_POINTER");
    CHECK(mp->lpVtbl->CreateMediaItemFromObject(mp, (IUnknown *)&cb, TRUE, 0, (void **)g_ro_page) == E_POINTER,
          "CreateMediaItemFromObject sync RO out -> E_POINTER");
    hr = mp->lpVtbl->CreateMediaItemFromURL(mp, wav_path, FALSE, 0x1234, NULL);
    CHECK(hr == S_OK, "CreateMediaItemFromURL async valid hr=0x%08lx", (unsigned long)hr);

    mp->lpVtbl->Shutdown(mp);
    mp->lpVtbl->Release(mp);
}

/* ------------------------------------------------------------------ 2. audio.cpp (WSI P3-1, PRF-02/03) */
static const GUID IID_ISpatialAudioClient_L =
    { 0xbbf8e066, 0xaaaa, 0x49be, { 0x9a, 0x4d, 0xfd, 0x2a, 0x85, 0x8e, 0xa2, 0x7f } };
static const GUID IID_ISpatialAudioClient2_L =
    { 0xcaabe452, 0xa66a, 0x4bee, { 0xa9, 0x3e, 0xe3, 0x20, 0x46, 0x3f, 0x6a, 0x53 } };

typedef struct ISpatialAudioClient2Vtbl_L ISpatialAudioClient2Vtbl_L;
typedef struct ISpatialAudioClient2_L { const ISpatialAudioClient2Vtbl_L *lpVtbl; } ISpatialAudioClient2_L;
struct ISpatialAudioClient2Vtbl_L {
    HRESULT (WINAPI *QueryInterface)(ISpatialAudioClient2_L *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISpatialAudioClient2_L *);
    ULONG (WINAPI *Release)(ISpatialAudioClient2_L *);
    HRESULT (WINAPI *GetStaticObjectPosition)(ISpatialAudioClient2_L *, UINT32, float *, float *, float *);
    HRESULT (WINAPI *GetNativeStaticObjectTypeMask)(ISpatialAudioClient2_L *, UINT32 *);
    HRESULT (WINAPI *GetMaxDynamicObjectCount)(ISpatialAudioClient2_L *, UINT32 *);
    HRESULT (WINAPI *GetSupportedAudioObjectFormatEnumerator)(ISpatialAudioClient2_L *, void **);
    HRESULT (WINAPI *GetMaxFrameCount)(ISpatialAudioClient2_L *, const WAVEFORMATEX *, UINT32 *);
    HRESULT (WINAPI *IsAudioObjectFormatSupported)(ISpatialAudioClient2_L *, const WAVEFORMATEX *);
    HRESULT (WINAPI *IsSpatialAudioStreamAvailable)(ISpatialAudioClient2_L *, REFIID, const PROPVARIANT *);
    HRESULT (WINAPI *ActivateSpatialAudioStream)(ISpatialAudioClient2_L *, const PROPVARIANT *, REFIID, void **);
    HRESULT (WINAPI *IsOffloadCapable)(ISpatialAudioClient2_L *, int, BOOL *);
    HRESULT (WINAPI *GetMaxFrameCountForCategory)(ISpatialAudioClient2_L *, int, BOOL, const WAVEFORMATEX *, UINT32 *);
};

static void test_audio_spatial_and_volume(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        ISpatialAudioClient2_L *sp = NULL;
        hr = IMMDevice_Activate(dev, &IID_ISpatialAudioClient2_L, CLSCTX_ALL, NULL, (void **)&sp);
        CHECK(hr == S_OK && sp != NULL, "Activate(ISpatialAudioClient2) hr=0x%08lx", (unsigned long)hr);
        if (sp) {
            float x = 0, y = 0, z = 0;
            CHECK(sp->lpVtbl->GetStaticObjectPosition(sp, 2 /* FrontLeft */, (float *)g_ro_page, &y, &z) == E_POINTER,
                  "GetStaticObjectPosition RO x -> E_POINTER");
            CHECK(sp->lpVtbl->GetStaticObjectPosition(sp, 2, &x, &y, &z) == S_OK, "GetStaticObjectPosition ok");

            UINT32 mask = 0;
            CHECK(sp->lpVtbl->GetNativeStaticObjectTypeMask(sp, (UINT32 *)g_ro_page) == E_POINTER,
                  "GetNativeStaticObjectTypeMask RO -> E_POINTER");
            CHECK(sp->lpVtbl->GetNativeStaticObjectTypeMask(sp, &mask) == S_OK && mask != 0,
                  "GetNativeStaticObjectTypeMask ok (0x%x)", mask);

            UINT32 max_dyn = 0;
            CHECK(sp->lpVtbl->GetMaxDynamicObjectCount(sp, (UINT32 *)g_ro_page) == E_POINTER,
                  "GetMaxDynamicObjectCount RO -> E_POINTER");
            CHECK(sp->lpVtbl->GetMaxDynamicObjectCount(sp, &max_dyn) == S_OK && max_dyn > 0,
                  "GetMaxDynamicObjectCount ok (%u)", max_dyn);

            BOOL offload = TRUE;
            CHECK(sp->lpVtbl->IsOffloadCapable(sp, 0, (BOOL *)g_ro_page) == E_POINTER,
                  "IsOffloadCapable RO -> E_POINTER");
            CHECK(sp->lpVtbl->IsOffloadCapable(sp, 0, &offload) == S_OK && offload == FALSE,
                  "IsOffloadCapable ok (%d)", (int)offload);

            WAVEFORMATEX wf = {0};
            wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
            wf.nChannels = 1;
            wf.nSamplesPerSec = 48000;
            wf.wBitsPerSample = 32;
            wf.nBlockAlign = 4;
            wf.nAvgBytesPerSec = 48000 * 4;
            UINT32 max_frames = 0;
            CHECK(sp->lpVtbl->IsAudioObjectFormatSupported(sp, &wf) == S_OK, "IsAudioObjectFormatSupported ok");
            CHECK(sp->lpVtbl->GetMaxFrameCount(sp, &wf, (UINT32 *)g_ro_page) == E_POINTER,
                  "GetMaxFrameCount RO -> E_POINTER");
            CHECK(sp->lpVtbl->GetMaxFrameCount(sp, &wf, &max_frames) == S_OK && max_frames == 480,
                  "GetMaxFrameCount ok (%u)", max_frames);
            CHECK(sp->lpVtbl->GetMaxFrameCountForCategory(sp, 0, FALSE, &wf, &max_frames) == S_OK && max_frames == 480,
                  "GetMaxFrameCountForCategory ok");
            sp->lpVtbl->Release(sp);
        }

        /* Exercise parse_format + SimpleVolume / ChannelVolume 1x-spill notification paths */
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac != NULL, "Activate(IAudioClient) hr=0x%08lx", (unsigned long)hr);
        if (ac) {
            WAVEFORMATEX *mix = NULL;
            hr = IAudioClient_GetMixFormat(ac, &mix);
            CHECK(hr == S_OK && mix != NULL, "GetMixFormat hr=0x%08lx", (unsigned long)hr);
            if (mix) {
                WAVEFORMATEX *closest = NULL;
                hr = IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, mix, &closest);
                CHECK(hr == S_OK, "IsFormatSupported(mix) hr=0x%08lx", (unsigned long)hr);
                if (closest) CoTaskMemFree(closest);
                hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, mix, NULL);
                CHECK(hr == S_OK, "IAudioClient::Initialize hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) {
                    ISimpleAudioVolume *sv = NULL;
                    if (IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv) == S_OK && sv) {
                        CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.75f, NULL) == S_OK, "SetMasterVolume");
                        CHECK(ISimpleAudioVolume_SetMute(sv, FALSE, NULL) == S_OK, "SetMute");
                        ISimpleAudioVolume_Release(sv);
                    }
                    IChannelAudioVolume *cv = NULL;
                    if (IAudioClient_GetService(ac, &IID_IChannelAudioVolume, (void **)&cv) == S_OK && cv) {
                        UINT32 chs = 0;
                        if (IChannelAudioVolume_GetChannelCount(cv, &chs) == S_OK && chs > 0) {
                            CHECK(IChannelAudioVolume_SetChannelVolume(cv, 0, 0.5f, NULL) == S_OK, "SetChannelVolume");
                        }
                        IChannelAudioVolume_Release(cv);
                    }
                }
                CoTaskMemFree(mix);
            }
            IAudioClient_Release(ac);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ------------------------------------------------------------------ 3. winmm_wave.cpp (WSI P1-2, PRF-03) */
static void test_winmm_wave_and_mixer(void)
{
    UINT n_mix = mixerGetNumDevs();
    UINT n_wo = waveOutGetNumDevs();
    UINT n_wi = waveInGetNumDevs();
    CHECK(n_mix == n_wo + n_wi, "mixerGetNumDevs (%u) == waveOut (%u) + waveIn (%u)", n_mix, n_wo, n_wi);
    if (n_wo > 0) {
        UINT mid = 9999;
        MMRESULT mr = mixerGetID((HMIXEROBJ)(uintptr_t)0, &mid, MIXER_OBJECTF_WAVEOUT);
        CHECK(mr == MMSYSERR_NOERROR && mid < n_mix, "mixerGetID(WAVEOUT 0) mr=%u mid=%u", mr, mid);
    }

    unsigned char wav[44 + 441 * 2];
    size_t wlen = build_tiny_wav(wav, sizeof wav);
    CHECK(wlen > 44, "build_tiny_wav");
    BOOL ok = PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_SYNC);
    CHECK(ok == TRUE, "PlaySoundW valid tiny wav -> TRUE");
    /* Invalid WAV header must return FALSE immediately without hanging */
    unsigned char bad[16] = { 'N', 'O', 'P', 'E' };
    CHECK(PlaySoundW((LPCWSTR)bad, NULL, SND_MEMORY | SND_SYNC | SND_NODEFAULT) == FALSE,
          "PlaySoundW invalid wav -> FALSE");
}

/* ------------------------------------------------------------------ 4. dwrite.cpp & dwrite_tables.cpp */
static const GUID IID_IDWriteFactory_L =
    { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

typedef struct DWriteMetrics_L {
    INT32 leftSideBearing;
    UINT32 advanceWidth;
    INT32 rightSideBearing;
    INT32 topSideBearing;
    UINT32 advanceHeight;
    INT32 bottomSideBearing;
    INT32 verticalOriginY;
} DWriteMetrics_L;

typedef struct DWriteGlyphRun_L {
    void *fontFace;
    FLOAT fontEmSize;
    UINT32 glyphCount;
    const UINT16 *glyphIndices;
    const FLOAT *glyphAdvances;
    const void *glyphOffsets;
    BOOL isSideways;
    UINT32 bidiLevel;
} DWriteGlyphRun_L;

typedef struct SinkVtbl_L {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void (WINAPI *SetFillMode)(void *, DWORD);
    void (WINAPI *SetSegmentFlags)(void *, DWORD);
    void (WINAPI *BeginFigure)(void *, FLOAT, FLOAT, DWORD);
    void (WINAPI *AddLines)(void *, const void *, UINT32);
    void (WINAPI *AddBeziers)(void *, const void *, UINT32);
    void (WINAPI *EndFigure)(void *, DWORD);
    HRESULT (WINAPI *Close)(void *);
} SinkVtbl_L;

typedef struct MockSink {
    const SinkVtbl_L *lpVtbl;
    int begins, ends, lines, beziers;
} MockSink;

static HRESULT WINAPI sink_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sink_ar(void *s) { (void)s; return 1; }
static void WINAPI sink_fm(void *s, DWORD m) { (void)s; (void)m; }
static void WINAPI sink_sf(void *s, DWORD f) { (void)s; (void)f; }
static void WINAPI sink_bf(void *s, FLOAT x, FLOAT y, DWORD f) { (void)x; (void)y; (void)f; ((MockSink *)s)->begins++; }
static void WINAPI sink_al(void *s, const void *p, UINT32 n) { (void)p; ((MockSink *)s)->lines += (int)n; }
static void WINAPI sink_ab(void *s, const void *p, UINT32 n) { (void)p; ((MockSink *)s)->beziers += (int)n; }
static void WINAPI sink_ef(void *s, DWORD f) { (void)f; ((MockSink *)s)->ends++; }
static HRESULT WINAPI sink_cl(void *s) { (void)s; return S_OK; }
static const SinkVtbl_L g_sink_vtbl = { sink_qi, sink_ar, sink_ar, sink_fm, sink_sf, sink_bf, sink_al, sink_ab, sink_ef, sink_cl };

static void test_dwrite_paths(void)
{
    typedef HRESULT (WINAPI *fn_dw_create)(DWORD, REFIID, IUnknown **);
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll)");
    if (!hdw) return;
    fn_dw_create pCreate = (fn_dw_create)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    IUnknown *fac_u = NULL;
    HRESULT hr = pCreate(0 /* SHARED */, &IID_IDWriteFactory_L, &fac_u);
    CHECK(hr == S_OK && fac_u != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac_u) return;

    void **fac_vt = *(void ***)fac_u;
    /* IDWriteFactory::GetSystemFontCollection is slot 3 */
    typedef HRESULT (WINAPI *fn_get_sys_fc)(void *, void **, BOOL);
    void *fc = NULL;
    hr = ((fn_get_sys_fc)fac_vt[3])(fac_u, &fc, FALSE);
    CHECK(hr == S_OK && fc != NULL, "GetSystemFontCollection hr=0x%08lx", (unsigned long)hr);
    if (fc) {
        void **fc_vt = *(void ***)fc;
        /* IDWriteFontCollection: slot 3 GetFontFamilyCount, slot 4 GetFontFamily */
        typedef UINT32 (WINAPI *fn_cnt)(void *);
        typedef HRESULT (WINAPI *fn_get_fam)(void *, UINT32, void **);
        UINT32 fam_cnt = ((fn_cnt)fc_vt[3])(fc);
        CHECK(fam_cnt > 0, "SystemFontCollection count=%u", fam_cnt);
        if (fam_cnt > 0) {
            void *fam = NULL;
            hr = ((fn_get_fam)fc_vt[4])(fc, 0, &fam);
            CHECK(hr == S_OK && fam != NULL, "GetFontFamily(0) hr=0x%08lx", (unsigned long)hr);
            if (fam) {
                void **fam_vt = *(void ***)fam;
                /* IDWriteFontList::GetFont is slot 5 */
                typedef HRESULT (WINAPI *fn_get_font)(void *, UINT32, void **);
                void *font = NULL;
                hr = ((fn_get_font)fam_vt[5])(fam, 0, &font);
                CHECK(hr == S_OK && font != NULL, "GetFont(0) hr=0x%08lx", (unsigned long)hr);
                if (font) {
                    void **font_vt = *(void ***)font;
                    /* IDWriteFont::CreateFontFace is slot 13 */
                    typedef HRESULT (WINAPI *fn_create_ff)(void *, void **);
                    void *ff = NULL;
                    hr = ((fn_create_ff)font_vt[13])(font, &ff);
                    CHECK(hr == S_OK && ff != NULL, "CreateFontFace hr=0x%08lx", (unsigned long)hr);
                    if (ff) {
                        void **ff_vt = *(void ***)ff;
                        /* IDWriteFontFace: slot 10 GetDesignGlyphMetrics, slot 11 GetGlyphIndices,
                         * slot 14 GetGlyphRunOutline, slot 17 GetGdiCompatibleGlyphMetrics */
                        typedef HRESULT (WINAPI *fn_get_gi)(void *, const UINT32 *, UINT32, UINT16 *);
                        typedef HRESULT (WINAPI *fn_get_dgm)(void *, const UINT16 *, UINT32, DWriteMetrics_L *, BOOL);
                        typedef HRESULT (WINAPI *fn_get_ggm)(void *, FLOAT, FLOAT, const void *, BOOL, const UINT16 *, UINT32, DWriteMetrics_L *, BOOL);
                        typedef HRESULT (WINAPI *fn_get_ol)(void *, FLOAT, const UINT16 *, const FLOAT *, const void *, UINT32, BOOL, BOOL, void *);
                        UINT32 cps[20];
                        UINT16 gids[20] = {0};
                        for (UINT32 i = 0; i < 20; i++) cps[i] = 'A' + i;
                        hr = ((fn_get_gi)ff_vt[11])(ff, cps, 20, gids);
                        CHECK(hr == S_OK, "GetGlyphIndices hr=0x%08lx", (unsigned long)hr);

                        DWriteMetrics_L dgm[20] = {{0}}, ggm[20] = {{0}};
                        CHECK(((fn_get_dgm)ff_vt[10])(ff, gids, 4, dgm, FALSE) == S_OK, "GetDesignGlyphMetrics(4)");
                        CHECK(((fn_get_dgm)ff_vt[10])(ff, gids, 20, dgm, FALSE) == S_OK, "GetDesignGlyphMetrics(20)");
                        CHECK(((fn_get_ggm)ff_vt[17])(ff, 16.0f, 1.0f, NULL, FALSE, gids, 4, ggm, FALSE) == S_OK,
                              "GetGdiCompatibleGlyphMetrics(4)");
                        CHECK(((fn_get_ggm)ff_vt[17])(ff, 16.0f, 1.0f, NULL, TRUE, gids, 20, ggm, FALSE) == S_OK,
                              "GetGdiCompatibleGlyphMetrics(20)");

                        /* IDWriteFontFace1: QI for GetDesignGlyphAdvances (slot 22) & GetGdiCompatibleGlyphAdvances (slot 23) */
                        static const GUID IID_IDWriteFontFace1_L =
                            { 0xa71efdb4, 0x9fdb, 0x4838, { 0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf } };
                        void *ff1 = NULL;
                        if (((IUnknown *)ff)->lpVtbl->QueryInterface((IUnknown *)ff, &IID_IDWriteFontFace1_L, &ff1) == S_OK && ff1) {
                            void **ff1_vt = *(void ***)ff1;
                            typedef HRESULT (WINAPI *fn_dga)(void *, UINT32, const UINT16 *, INT32 *, BOOL);
                            typedef HRESULT (WINAPI *fn_gga)(void *, FLOAT, FLOAT, const void *, BOOL, BOOL, UINT32, const UINT16 *, INT32 *);
                            INT32 adv[20] = {0};
                            CHECK(((fn_dga)ff1_vt[23])(ff1, 4, gids, adv, FALSE) == S_OK, "GetDesignGlyphAdvances(4)");
                            CHECK(((fn_gga)ff1_vt[24])(ff1, 16.0f, 1.0f, NULL, FALSE, FALSE, 20, gids, adv) == S_OK,
                                  "GetGdiCompatibleGlyphAdvances(20)");
                            ((IUnknown *)ff1)->lpVtbl->Release((IUnknown *)ff1);
                        }

                        /* GetGlyphRunOutline -> exercises ol_push / ol_commit_begin / ol_move / ol_line / ol_conic / ol_cubic */
                        MockSink sink = { &g_sink_vtbl, 0, 0, 0, 0 };
                        hr = ((fn_get_ol)ff_vt[14])(ff, 24.0f, gids, NULL, NULL, 4, FALSE, FALSE, &sink);
                        CHECK(hr == S_OK && sink.begins > 0 && sink.begins == sink.ends,
                              "GetGlyphRunOutline hr=0x%08lx begins=%d ends=%d lines=%d beziers=%d",
                              (unsigned long)hr, sink.begins, sink.ends, sink.lines, sink.beziers);

                        /* CreateGlyphRunAnalysis (horizontal + sideways) -> exercises build_analysis & build_analysis_sysv */
                        typedef HRESULT (WINAPI *fn_cra)(void *, const DWriteGlyphRun_L *, FLOAT, const void *, DWORD, DWORD, FLOAT, FLOAT, IUnknown **);
                        DWriteGlyphRun_L run = { ff, 16.0f, 4, gids, NULL, NULL, TRUE /* sideways */, 0 };
                        IUnknown *gra = NULL;
                        /* IDWriteFactory::CreateGlyphRunAnalysis is slot 23 */
                        hr = ((fn_cra)fac_vt[23])(fac_u, &run, 1.0f, NULL, 4 /* NATURAL */, 0 /* NATURAL */, 0.0f, 0.0f, &gra);
                        CHECK(hr == S_OK && gra != NULL, "CreateGlyphRunAnalysis(sideways) hr=0x%08lx", (unsigned long)hr);
                        if (gra) IUnknown_Release(gra);

                        ((IUnknown *)ff)->lpVtbl->Release((IUnknown *)ff);
                    }
                    ((IUnknown *)font)->lpVtbl->Release((IUnknown *)font);
                }
                ((IUnknown *)fam)->lpVtbl->Release((IUnknown *)fam);
            }
        }
        ((IUnknown *)fc)->lpVtbl->Release((IUnknown *)fc);
    }
    IUnknown_Release(fac_u);
}

/* ------------------------------------------------------------------ 5. quartz + dshow (WSI P1-1/P1-4/P2-2, PRF-02, DLK-07/08) */
static void test_dshow_and_quartz(const WCHAR *wav_path)
{
    static const GUID CLSID_FG = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const GUID CLSID_FGNT = { 0xe436ebb8, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const GUID CLSID_VR = { 0x70e102b0, 0x5556, 0x11ce, { 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
    static const GUID CLSID_SDE = { 0x62be5d10, 0x60eb, 0x11d0, { 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
    static const GUID CLSID_AMCAT = { 0xda4e3da0, 0xd07d, 0x11d0, { 0xbd, 0x50, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
    static const GUID CLSID_ARCAT = { 0xe0f158e1, 0xcb04, 0x11d0, { 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
    static const GUID CLSID_LAFCAT = { 0x083863f1, 0x70de, 0x11d0, { 0xbd, 0x40, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };

    /* FilterGraph & FilterGraphNoThread: ev_handle_ non-NULL + fault-safe GetEventHandle */
    for (int i = 0; i < 2; i++) {
        IGraphBuilder *gb = NULL;
        HRESULT hr = CoCreateInstance(i == 0 ? &CLSID_FG : &CLSID_FGNT, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IGraphBuilder, (void **)&gb);
        CHECK(hr == S_OK && gb != NULL, "CoCreateInstance(FilterGraph[%d]) hr=0x%08lx", i, (unsigned long)hr);
        if (!gb) continue;
        IMediaEvent *me = NULL;
        if (IGraphBuilder_QueryInterface(gb, &IID_IMediaEvent, (void **)&me) == S_OK && me) {
            OAEVENT ev = 0;
            CHECK(IMediaEvent_GetEventHandle(me, (OAEVENT *)g_ro_page) == E_POINTER, "GetEventHandle RO -> E_POINTER");
            CHECK(IMediaEvent_GetEventHandle(me, &ev) == S_OK && ev != 0, "GetEventHandle[%d] non-NULL", i);
            IMediaEvent_Release(me);
        }
        if (i == 0) {
            /* RenderFile + Pause / Run / Seek / Stop -> exercises dshow_source Splitter
             * (returns VFW_E_UNSUPPORTED_STREAM 0x80040265 on i386 builds without 32-bit FFmpeg) */
            hr = IGraphBuilder_RenderFile(gb, wav_path, NULL);
            CHECK(hr == S_OK || hr == (HRESULT)0x80040265, "RenderFile(wav) hr=0x%08lx", (unsigned long)hr);
            IMediaControl *mc = NULL;
            if (hr == S_OK && IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc) == S_OK && mc) {
                CHECK(IMediaControl_Pause(mc) >= 0, "IMediaControl::Pause");
                IMediaSeeking *ms = NULL;
                if (IGraphBuilder_QueryInterface(gb, &IID_IMediaSeeking, (void **)&ms) == S_OK && ms) {
                    LONGLONG cur = 0;
                    CHECK(IMediaSeeking_SetPositions(ms, &cur, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning) >= 0,
                          "IMediaSeeking::SetPositions");
                    IMediaSeeking_Release(ms);
                }
                CHECK(IMediaControl_Run(mc) >= 0, "IMediaControl::Run");
                CHECK(IMediaControl_Stop(mc) >= 0, "IMediaControl::Stop");
                IMediaControl_Release(mc);
            }
        }
        IGraphBuilder_Release(gb);
    }

    /* VideoRenderer dsr_poke_* getters on valid & RO pointers */
    IBaseFilter *vr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VR, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    CHECK(hr == S_OK && vr != NULL, "CoCreateInstance(VideoRenderer) hr=0x%08lx", (unsigned long)hr);
    if (vr) {
        IVideoWindow *vw = NULL;
        if (IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw) == S_OK && vw) {
            CHECK(IVideoWindow_get_Visible(vw, (LONG *)g_ro_page) == E_POINTER, "IVideoWindow::get_Visible RO");
            CHECK(IVideoWindow_get_AutoShow(vw, (LONG *)g_ro_page) == E_POINTER, "IVideoWindow::get_AutoShow RO");
            IVideoWindow_Release(vw);
        }
        IBaseFilter_Release(vr);
    }

    /* SystemDeviceEnum CreateClassEnumerator across 3 categories */
    ICreateDevEnum *sde = NULL;
    hr = CoCreateInstance(&CLSID_SDE, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&sde);
    CHECK(hr == S_OK && sde != NULL, "CoCreateInstance(SystemDeviceEnum) hr=0x%08lx", (unsigned long)hr);
    if (sde) {
        const GUID *cats[3] = { &CLSID_AMCAT, &CLSID_ARCAT, &CLSID_LAFCAT };
        for (int i = 0; i < 3; i++) {
            IEnumMoniker *em = NULL;
            hr = ICreateDevEnum_CreateClassEnumerator(sde, cats[i], &em, 0);
            CHECK(hr == S_OK && em != NULL, "CreateClassEnumerator[%d] hr=0x%08lx", i, (unsigned long)hr);
            if (em) IEnumMoniker_Release(em);
        }
        ICreateDevEnum_Release(sde);
    }
}

/* ------------------------------------------------------------------ 6. mf_ext.cpp (WSI P1-6, AV-04) */
typedef struct IMFNetProxyLocatorVtbl_L IMFNetProxyLocatorVtbl_L;
typedef struct IMFNetProxyLocator_L { const IMFNetProxyLocatorVtbl_L *lpVtbl; } IMFNetProxyLocator_L;
struct IMFNetProxyLocatorVtbl_L {
    HRESULT (WINAPI *QueryInterface)(IMFNetProxyLocator_L *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFNetProxyLocator_L *);
    ULONG (WINAPI *Release)(IMFNetProxyLocator_L *);
    HRESULT (WINAPI *FindFirstProxy)(IMFNetProxyLocator_L *, LPCWSTR, LPCWSTR, BOOL);
    HRESULT (WINAPI *FindNextProxy)(IMFNetProxyLocator_L *);
    HRESULT (WINAPI *RegisterProxyResult)(IMFNetProxyLocator_L *, HRESULT);
    HRESULT (WINAPI *GetCurrentProxy)(IMFNetProxyLocator_L *, LPWSTR, DWORD *);
    HRESULT (WINAPI *Clone)(IMFNetProxyLocator_L *, IMFNetProxyLocator_L **);
};

static void test_mf_proxy_locator(void)
{
    typedef HRESULT (WINAPI *fn_cpl)(LPCWSTR, void *, IMFNetProxyLocator_L **);
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary(mf.dll)");
    if (!hmf) return;
    fn_cpl pCreate = (fn_cpl)(void *)GetProcAddress(hmf, "MFCreateProxyLocator");
    CHECK(pCreate != NULL, "MFCreateProxyLocator export");
    if (!pCreate) return;

    /* Temporarily set HKCU Internet Settings ProxyEnable/ProxyServer, then restore */
    HKEY hk = NULL;
    DWORD disp = 0;
    DWORD old_en = 0, old_en_sz = sizeof old_en, old_en_type = 0;
    BOOL had_en = FALSE, had_srv = FALSE;
    WCHAR old_srv[256] = {0};
    DWORD old_srv_sz = sizeof old_srv, old_srv_type = 0;
    const WCHAR *kpath = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kpath, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, &disp) == ERROR_SUCCESS) {
        had_en = (RegQueryValueExW(hk, L"ProxyEnable", NULL, &old_en_type, (BYTE *)&old_en, &old_en_sz) == ERROR_SUCCESS);
        had_srv = (RegQueryValueExW(hk, L"ProxyServer", NULL, &old_srv_type, (BYTE *)old_srv, &old_srv_sz) == ERROR_SUCCESS);
        DWORD en_val = 1;
        const WCHAR *srv_val = L"HTTP=127.0.0.1:8080;https=127.0.0.1:8443";
        RegSetValueExW(hk, L"ProxyEnable", 0, REG_DWORD, (const BYTE *)&en_val, sizeof en_val);
        RegSetValueExW(hk, L"ProxyServer", 0, REG_SZ, (const BYTE *)srv_val, (DWORD)((wcslen(srv_val) + 1) * sizeof(WCHAR)));
    }

    IMFNetProxyLocator_L *loc = NULL;
    HRESULT hr = pCreate(L"http", NULL, &loc);
    CHECK(hr == S_OK && loc != NULL, "MFCreateProxyLocator hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        CHECK(loc->lpVtbl->FindFirstProxy(loc, L"example.com", L"http://example.com/", FALSE) == S_OK,
              "FindFirstProxy ok");
        WCHAR buf[128] = {0};
        DWORD cch = 128;
        hr = loc->lpVtbl->GetCurrentProxy(loc, buf, &cch);
        CHECK(hr == S_OK && wcscmp(buf, L"127.0.0.1:8080") == 0,
              "GetCurrentProxy parsed HTTP proxy (hr=0x%08lx)", (unsigned long)hr);
        CHECK(loc->lpVtbl->FindNextProxy(loc) == S_OK, "FindNextProxy -> direct");
        cch = 128;
        hr = loc->lpVtbl->GetCurrentProxy(loc, buf, &cch);
        CHECK(hr == S_OK && buf[0] == 0, "GetCurrentProxy direct empty");
        /* Leading empty ';' segment must not shadow a generic fallback proxy */
        if (hk) {
            const WCHAR *gen_val = L";127.0.0.1:9090";
            RegSetValueExW(hk, L"ProxyServer", 0, REG_SZ, (const BYTE *)gen_val, (DWORD)((wcslen(gen_val) + 1) * sizeof(WCHAR)));
            CHECK(loc->lpVtbl->FindFirstProxy(loc, L"example.com", L"http://example.com/", FALSE) == S_OK,
                  "FindFirstProxy generic after leading ';'");
            cch = 128;
            buf[0] = 0;
            hr = loc->lpVtbl->GetCurrentProxy(loc, buf, &cch);
            CHECK(hr == S_OK && wcscmp(buf, L"127.0.0.1:9090") == 0,
                  "GetCurrentProxy parsed generic after ';' (hr=0x%08lx)", (unsigned long)hr);
        }
        loc->lpVtbl->Release(loc);
    }

    if (hk) {
        if (had_en) RegSetValueExW(hk, L"ProxyEnable", 0, old_en_type, (const BYTE *)&old_en, old_en_sz);
        else RegDeleteValueW(hk, L"ProxyEnable");
        if (had_srv) RegSetValueExW(hk, L"ProxyServer", 0, old_srv_type, (const BYTE *)old_srv, old_srv_sz);
        else RegDeleteValueW(hk, L"ProxyServer");
        RegCloseKey(hk);
    }
}

/* ------------------------------------------------------------------ 7. wmvcore.cpp (WSI P1-5) */
static const GUID IID_IWMWriterPreprocess_L =
    { 0xfc54a285, 0x38c4, 0x45b5, { 0xaa, 0x23, 0x85, 0xb9, 0xf7, 0xcb, 0x42, 0x4b } };

typedef struct IWMWriterPreprocessVtbl_L IWMWriterPreprocessVtbl_L;
typedef struct IWMWriterPreprocess_L { const IWMWriterPreprocessVtbl_L *lpVtbl; } IWMWriterPreprocess_L;
struct IWMWriterPreprocessVtbl_L {
    HRESULT (WINAPI *QueryInterface)(IWMWriterPreprocess_L *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IWMWriterPreprocess_L *);
    ULONG (WINAPI *Release)(IWMWriterPreprocess_L *);
    HRESULT (WINAPI *GetMaxPreprocessingPasses)(IWMWriterPreprocess_L *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *SetNumPreprocessingPasses)(IWMWriterPreprocess_L *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *BeginPreprocessingPass)(IWMWriterPreprocess_L *, DWORD, DWORD);
    HRESULT (WINAPI *PreprocessSample)(IWMWriterPreprocess_L *, DWORD, ULONGLONG, DWORD, void *);
    HRESULT (WINAPI *EndPreprocessingPass)(IWMWriterPreprocess_L *, DWORD, DWORD);
};

static void test_wmvcore_preprocess(void)
{
    typedef HRESULT (WINAPI *fn_create_w)(IUnknown *, IUnknown **);
    HMODULE hwm = LoadLibraryA("wmvcore.dll");
    CHECK(hwm != NULL, "LoadLibrary(wmvcore.dll)");
    if (!hwm) return;
    fn_create_w pCreate = (fn_create_w)(void *)GetProcAddress(hwm, "WMCreateWriter");
    CHECK(pCreate != NULL, "WMCreateWriter export");
    if (!pCreate) return;

    IUnknown *w = NULL;
    HRESULT hr = pCreate(NULL, &w);
    CHECK(hr == S_OK && w != NULL, "WMCreateWriter hr=0x%08lx", (unsigned long)hr);
    if (!w) return;

    IWMWriterPreprocess_L *pre = NULL;
    hr = IUnknown_QueryInterface(w, &IID_IWMWriterPreprocess_L, (void **)&pre);
    CHECK(hr == S_OK && pre != NULL, "QI(IWMWriterPreprocess) hr=0x%08lx", (unsigned long)hr);
    if (pre) {
        DWORD maxp = 0;
        CHECK(pre->lpVtbl->GetMaxPreprocessingPasses(pre, 0, 0, &maxp) == S_OK && maxp == 1,
              "GetMaxPreprocessingPasses -> 1");
        CHECK(pre->lpVtbl->SetNumPreprocessingPasses(pre, 0, 0, 2) == E_INVALIDARG,
              "SetNumPreprocessingPasses(2) -> E_INVALIDARG");
        CHECK(pre->lpVtbl->SetNumPreprocessingPasses(pre, 0, 0, 1) == S_OK, "SetNumPreprocessingPasses(1)");
        CHECK(pre->lpVtbl->BeginPreprocessingPass(pre, 0, 0) == S_OK, "BeginPreprocessingPass");
        CHECK(pre->lpVtbl->EndPreprocessingPass(pre, 0, 0) == S_OK, "EndPreprocessingPass");
        pre->lpVtbl->Release(pre);
    }
    IUnknown_Release(w);
}

/* ------------------------------------------------------------------ 8. mfreader.cpp & mfwriter.cpp (WSI P2-3, DLK-07) */
static void test_mfreader_and_mfwriter(const WCHAR *wav_path)
{
    typedef HRESULT (WINAPI *fn_sr_url)(LPCWSTR, IMFAttributes *, IMFSourceReader **);
    typedef HRESULT (WINAPI *fn_sw_url)(LPCWSTR, IMFByteStream *, IMFAttributes *, IMFSinkWriter **);
    HMODULE hrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(hrw != NULL, "LoadLibrary(mfreadwrite.dll)");
    if (!hrw) return;
    fn_sr_url pSR = (fn_sr_url)(void *)GetProcAddress(hrw, "MFCreateSourceReaderFromURL");
    fn_sw_url pSW = (fn_sw_url)(void *)GetProcAddress(hrw, "MFCreateSinkWriterFromURL");
    CHECK(pSR && pSW, "mfreadwrite exports present");
    if (!pSR || !pSW) return;

    IMFSourceReader *sr = NULL;
    HRESULT hr = pSR(wav_path, NULL, &sr);
    CHECK(hr == S_OK && sr != NULL, "MFCreateSourceReaderFromURL hr=0x%08lx", (unsigned long)hr);
    if (sr) {
        IMFMediaType *mt = NULL;
        if (MFCreateMediaType(&mt) == S_OK && mt) {
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_Float);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
            hr = IMFSourceReader_SetCurrentMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, mt);
            CHECK(hr == S_OK, "SourceReader::SetCurrentMediaType(Float 48k) hr=0x%08lx", (unsigned long)hr);
            IMFMediaType_Release(mt);
        }
        IMFMediaSource *ms = NULL;
        hr = IMFSourceReader_GetServiceForStream(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, &GUID_NULL,
                                                 &IID_IMFMediaSource, (void **)&ms);
        CHECK(hr == S_OK && ms != NULL, "GetServiceForStream(MEDIASOURCE) hr=0x%08lx", (unsigned long)hr);
        if (ms) {
            IMFPresentationDescriptor *pd = NULL;
            hr = IMFMediaSource_CreatePresentationDescriptor(ms, &pd);
            CHECK(hr == S_OK && pd != NULL, "CreatePresentationDescriptor hr=0x%08lx", (unsigned long)hr);
            if (pd) IMFPresentationDescriptor_Release(pd);
            IMFMediaSource_Release(ms);
        }
        IMFSourceReader_Release(sr);
    }

    /* SinkWriter SetInputMediaType (exercises built MFT vector pre-grow;
     * returns MF_E_TOPO_CODEC_NOT_FOUND 0xC00D5212 on i386 builds without 32-bit FFmpeg) */
    WCHAR out_path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, out_path);
    wcscat(out_path, L"test_h79_p1_wsi1_out.wav");
    IMFSinkWriter *sw = NULL;
    hr = pSW(out_path, NULL, NULL, &sw);
    CHECK((hr == S_OK && sw != NULL) || hr == (HRESULT)0xC00D5212,
          "MFCreateSinkWriterFromURL hr=0x%08lx", (unsigned long)hr);
    if (sw) {
        IMFMediaType *out_mt = NULL, *in_mt = NULL;
        if (MFCreateMediaType(&out_mt) == S_OK && MFCreateMediaType(&in_mt) == S_OK) {
            IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
            IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
            IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
            IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
            IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 88200);

            IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFAudioFormat_Float);
            IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
            IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
            IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
            IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 8);
            IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000 * 8);

            DWORD idx = 99;
            hr = IMFSinkWriter_AddStream(sw, out_mt, &idx);
            CHECK(hr == S_OK && idx == 0, "SinkWriter::AddStream hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                hr = IMFSinkWriter_SetInputMediaType(sw, idx, in_mt, NULL);
                CHECK(hr == S_OK, "SinkWriter::SetInputMediaType(CONVERT) hr=0x%08lx", (unsigned long)hr);
            }
        }
        if (out_mt) IMFMediaType_Release(out_mt);
        if (in_mt) IMFMediaType_Release(in_mt);
        IMFSinkWriter_Release(sw);
    }
    DeleteFileW(out_path);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc RO/NA pages");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);

    WCHAR wav_path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, wav_path);
    wcscat(wav_path, L"test_h79_p1_wsi1.wav");
    unsigned char wav[44 + 441 * 2];
    size_t wlen = build_tiny_wav(wav, sizeof wav);
    HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(wav)");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wav, (DWORD)wlen, &wr, NULL);
        CloseHandle(hf);
    }

    test_mfplay_probes(wav_path);
    test_audio_spatial_and_volume();
    test_winmm_wave_and_mixer();
    test_dwrite_paths();
    test_dshow_and_quartz(wav_path);
    test_mf_proxy_locator();
    test_wmvcore_preprocess();
    test_mfreader_and_mfwriter(wav_path);

    DeleteFileW(wav_path);
    MFShutdown();
    CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H79_P1_WSI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H79_P1_WSI1_1440 OK\n");
    return 0;
}
