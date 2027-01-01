/*
 * Regression test for Bug Hunt 71 Domain-4 + overlapping Domain-2 fixes:
 *   - H71-WSI-01: DPI-unaware fullscreen games re-run placement on preferred_scale/dpi_cb_after
 *                 and surf_enter/output_scale_changed_locked (1:1 native snap + opaque cover),
 *                 without resizing DPI-unaware non-fullscreen windows.
 *   - H71-WSI-02: OpenGL guarded map insertions (win_format/win_format_dc, dc_format, surfaces,
 *                 contexts, dbg_slots via wglSetPixelFormat/wglCreateContext/wglCopyContext/
 *                 glDebugMessageCallback*).
 *   - H71-WSI-03: DirectComposition IDCompositionAnimation COW (edit_cow) and multi-segment
 *                 AddCubic/AddSinusoidal/AddRepeat/End/SetAbsoluteBeginTime growth.
 *   - H71-WSI-04: DirectSound FX Delay::init / ReverbTank::init / FxCore::configure / DmoState::flush
 *                 across all delay/reverb DMOs (SetInputType, Flush, Clone, Process, SetFX).
 *   - H71-AV-03:  DirectSound FX IMediaParamInfo fault-safe outputs (NULL, PAGE_READONLY,
 *                 PAGE_NOACCESS, page-straddling) and GetParamText rollback.
 *   - H71-WSI-05: XAudio2 HrtfApo LockForProcess comb_ growth across sample rates & Process.
 *   - H71-WSI-06: d3d_native load_stack_if_enabled path computation off g_native_lock.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmreg.h>
#include <GL/gl.h>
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

/* ------------------------------------------------------------------ GUIDs */
static const GUID CLSID_DSFX_Chorus_     = { 0xEFE6629C, 0x81F7, 0x4281, { 0xBD,0x91,0xC9,0xD6,0x04,0xA9,0x5A,0xF6 } };
static const GUID CLSID_DSFX_Flanger_    = { 0xEFCA3D92, 0xDFD8, 0x4672, { 0xA6,0x03,0x74,0x20,0x89,0x4B,0xAD,0x98 } };
static const GUID CLSID_DSFX_Echo_       = { 0xEF3E932C, 0xD40B, 0x4F51, { 0x8C,0xCF,0x3F,0x98,0xF1,0xB2,0x9D,0x5D } };
static const GUID CLSID_DSFX_Compressor_ = { 0xEF011F79, 0x4000, 0x406D, { 0x87,0xAF,0xBF,0xFB,0x3F,0xC3,0x9D,0x57 } };
static const GUID CLSID_DSFX_WavesRev_   = { 0x87FC0268, 0x9A55, 0x4360, { 0x95,0xAA,0x00,0x4A,0x1D,0x9D,0xE2,0x6C } };
static const GUID CLSID_DSFX_I3DL2Rev_   = { 0xEF985E71, 0xD5C7, 0x42D4, { 0xBA,0x4D,0x2D,0x07,0x3E,0x2E,0x96,0xF4 } };

static const GUID IID_IMediaObject_t       = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97,0xC5,0xEC,0x79,0x8E,0x59,0xBC,0xF4 } };
static const GUID IID_IMediaObjectInPlace_t= { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95,0x38,0xD8,0x99,0x31,0x01,0x07,0x41 } };
static const GUID IID_IMediaParamInfo_t    = { 0x6D6CBB60, 0xA223, 0x44AA, { 0x84,0x2F,0xA2,0xF0,0x67,0x50,0xBE,0x6D } };
static const GUID GUID_TIME_REFERENCE_t    = { 0x93AD712B, 0xDAA0, 0x4FFE, { 0xBC,0x81,0xB0,0xCE,0x50,0x0F,0xCD,0xD9 } };
static const GUID MEDIATYPE_Audio_t        = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const GUID MEDIASUBTYPE_PCM_t       = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const GUID MEDIASUBTYPE_IEEE_FLT_t  = { 0x00000003, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const GUID FORMAT_WaveFormatEx_t    = { 0x05589F81, 0xC356, 0x11CE, { 0xBF,0x01,0x00,0xAA,0x00,0x55,0x59,0x5A } };

static const GUID IID_IDirectSoundBuffer8_t = { 0x6825A449, 0x7524, 0x4D82, { 0x92,0x0F,0x50,0xE3,0x6A,0xB3,0xAB,0x1E } };
static const GUID IID_IDCompositionDevice_t = { 0xC37EA93A, 0xE7AA, 0x450D, { 0xB1,0x6F,0x97,0x46,0xCB,0x04,0x07,0xF3 } };
static const GUID IID_IXAPO_t               = { 0xA410B984, 0x9839, 0x4819, { 0xA0,0xBE,0x28,0x56,0xAE,0x6B,0x3A,0xDB } };

/* ------------------------------------------------------------------ DMO / DirectSound COM definitions */
typedef struct {
    int mpType;
    DWORD mopCaps;
    float mpdMinValue, mpdMaxValue, mpdNeutralValue;
    WCHAR szUnitText[32], szLabel[32];
} MP_PARAMINFO_t;

typedef struct IMediaParamInfo_t IMediaParamInfo_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaParamInfo_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaParamInfo_t *);
    ULONG   (WINAPI *Release)(IMediaParamInfo_t *);
    HRESULT (WINAPI *GetParamCount)(IMediaParamInfo_t *, DWORD *);
    HRESULT (WINAPI *GetParamInfo)(IMediaParamInfo_t *, DWORD, MP_PARAMINFO_t *);
    HRESULT (WINAPI *GetParamText)(IMediaParamInfo_t *, DWORD, WCHAR **);
    HRESULT (WINAPI *GetNumTimeFormats)(IMediaParamInfo_t *, DWORD *);
    HRESULT (WINAPI *GetSupportedTimeFormat)(IMediaParamInfo_t *, DWORD, GUID *);
    HRESULT (WINAPI *GetCurrentTimeFormat)(IMediaParamInfo_t *, GUID *, DWORD *);
} IMediaParamInfoV_t;
struct IMediaParamInfo_t { const IMediaParamInfoV_t *vtbl; };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MEDIA_TYPE_t;

typedef struct IMediaObject_t IMediaObject_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaObject_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaObject_t *);
    ULONG   (WINAPI *Release)(IMediaObject_t *);
    HRESULT (WINAPI *GetStreamCount)(IMediaObject_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(IMediaObject_t *, DWORD, DWORD, DMO_MEDIA_TYPE_t *);
    HRESULT (WINAPI *GetOutputType)(IMediaObject_t *, DWORD, DWORD, DMO_MEDIA_TYPE_t *);
    HRESULT (WINAPI *SetInputType)(IMediaObject_t *, DWORD, const DMO_MEDIA_TYPE_t *, DWORD);
    HRESULT (WINAPI *SetOutputType)(IMediaObject_t *, DWORD, const DMO_MEDIA_TYPE_t *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(IMediaObject_t *, DWORD, DMO_MEDIA_TYPE_t *);
    HRESULT (WINAPI *GetOutputCurrentType)(IMediaObject_t *, DWORD, DMO_MEDIA_TYPE_t *);
    HRESULT (WINAPI *GetInputSizeInfo)(IMediaObject_t *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(IMediaObject_t *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(IMediaObject_t *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(IMediaObject_t *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(IMediaObject_t *);
    HRESULT (WINAPI *Discontinuity)(IMediaObject_t *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(IMediaObject_t *);
    HRESULT (WINAPI *FreeStreamingResources)(IMediaObject_t *);
    HRESULT (WINAPI *GetInputStatus)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(IMediaObject_t *, DWORD, void *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(IMediaObject_t *, DWORD, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Lock)(IMediaObject_t *, LONG);
} IMediaObjectV_t;
struct IMediaObject_t { const IMediaObjectV_t *vtbl; };

typedef struct IMediaObjectInPlace_t IMediaObjectInPlace_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaObjectInPlace_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaObjectInPlace_t *);
    ULONG   (WINAPI *Release)(IMediaObjectInPlace_t *);
    HRESULT (WINAPI *Process)(IMediaObjectInPlace_t *, ULONG, BYTE *, LONGLONG, DWORD);
    HRESULT (WINAPI *Clone)(IMediaObjectInPlace_t *, IMediaObjectInPlace_t **);
    HRESULT (WINAPI *GetLatency)(IMediaObjectInPlace_t *, LONGLONG *);
} IMediaObjectInPlaceV_t;
struct IMediaObjectInPlace_t { const IMediaObjectInPlaceV_t *vtbl; };

typedef struct { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; WAVEFORMATEX *lpwfxFormat; GUID guid3DAlgorithm; } DSBUFFERDESC_t;
typedef struct { DWORD dwSize, dwFlags; GUID guidDSFXClass; DWORD_PTR dwReserved1, dwReserved2; } DSEFFECTDESC_t;

typedef struct IDSBuf8_t IDSBuf8_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDSBuf8_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDSBuf8_t *);
    ULONG   (WINAPI *Release)(IDSBuf8_t *);
    void *pad[18];
    HRESULT (WINAPI *SetFX)(IDSBuf8_t *, DWORD, DSEFFECTDESC_t *, DWORD *);
    HRESULT (WINAPI *AcquireResources)(IDSBuf8_t *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *GetObjectInPath)(IDSBuf8_t *, REFGUID, DWORD, REFIID, void **);
} IDSBuf8V_t;
struct IDSBuf8_t { const IDSBuf8V_t *vtbl; };

typedef struct IDS8_t IDS8_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDS8_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDS8_t *);
    ULONG   (WINAPI *Release)(IDS8_t *);
    HRESULT (WINAPI *CreateSoundBuffer)(IDS8_t *, const DSBUFFERDESC_t *, IDSBuf8_t **, IUnknown *);
    void *pad1;
    void *pad2;
    HRESULT (WINAPI *SetCooperativeLevel)(IDS8_t *, HWND, DWORD);
} IDS8V_t;
struct IDS8_t { const IDS8V_t *vtbl; };

/* ------------------------------------------------------------------ 1 & 2. H71-AV-03 + H71-WSI-04 */
static void test_dsound_fx_and_paraminfo(void)
{
    /* Allocate a 2-page region: page 0 = RW, page 1 = PAGE_READONLY, plus a PAGE_NOACCESS page */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pair != NULL && noacc != NULL, "VirtualAlloc failed");
    if (!pair || !noacc) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect(RO) failed");
    BYTE *ro = pair + 4096;

    IMediaParamInfo_t *mpi = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DSFX_Echo_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaParamInfo_t, (void **)&mpi);
    CHECK(hr == S_OK && mpi != NULL, "CoCreateInstance(Echo, IMediaParamInfo) hr=0x%lx", (unsigned long)hr);
    if (mpi) {
        DWORD cnt = 0;
        CHECK(mpi->vtbl->GetParamCount(mpi, &cnt) == S_OK && cnt == 5, "GetParamCount=%lu", (unsigned long)cnt);
        CHECK(mpi->vtbl->GetParamCount(mpi, NULL) == E_POINTER, "GetParamCount(NULL)");
        CHECK(mpi->vtbl->GetParamCount(mpi, (DWORD *)ro) == E_POINTER, "GetParamCount(RO)");
        CHECK(mpi->vtbl->GetParamCount(mpi, (DWORD *)noacc) == E_POINTER, "GetParamCount(NOACCESS)");

        MP_PARAMINFO_t info;
        memset(&info, 0xCC, sizeof info);
        CHECK(mpi->vtbl->GetParamInfo(mpi, 0, &info) == S_OK && info.szLabel[0] == L'W', "GetParamInfo(0) failed");
        CHECK(mpi->vtbl->GetParamInfo(mpi, 99, &info) == E_INVALIDARG, "GetParamInfo(99)");
        CHECK(mpi->vtbl->GetParamInfo(mpi, 0, NULL) == E_POINTER, "GetParamInfo(NULL)");
        CHECK(mpi->vtbl->GetParamInfo(mpi, 0, (MP_PARAMINFO_t *)ro) == E_POINTER, "GetParamInfo(RO)");
        CHECK(mpi->vtbl->GetParamInfo(mpi, 0, (MP_PARAMINFO_t *)noacc) == E_POINTER, "GetParamInfo(NOACCESS)");
        /* Page-straddling MP_PARAMINFO_t (starts in RW, crosses into RO) */
        CHECK(mpi->vtbl->GetParamInfo(mpi, 0, (MP_PARAMINFO_t *)(ro - 16)) == E_POINTER, "GetParamInfo(straddle RW->RO)");

        WCHAR *txt = NULL;
        CHECK(mpi->vtbl->GetParamText(mpi, 0, &txt) == S_OK && txt != NULL && txt[0] == L'W', "GetParamText(0)");
        if (txt) CoTaskMemFree(txt);
        txt = (WCHAR *)(uintptr_t)0x1234;
        CHECK(mpi->vtbl->GetParamText(mpi, 99, &txt) == E_INVALIDARG && txt == NULL, "GetParamText(99) resets *text");
        CHECK(mpi->vtbl->GetParamText(mpi, 0, NULL) == E_POINTER, "GetParamText(NULL)");
        CHECK(mpi->vtbl->GetParamText(mpi, 0, (WCHAR **)ro) == E_POINTER, "GetParamText(RO)");
        CHECK(mpi->vtbl->GetParamText(mpi, 0, (WCHAR **)noacc) == E_POINTER, "GetParamText(NOACCESS)");
        /* Straddling pointer across RW->RO boundary */
        CHECK(mpi->vtbl->GetParamText(mpi, 0, (WCHAR **)(ro - 2)) == E_POINTER, "GetParamText(straddle RW->RO)");

        DWORD nfmt = 0;
        CHECK(mpi->vtbl->GetNumTimeFormats(mpi, &nfmt) == S_OK && nfmt == 1, "GetNumTimeFormats=%lu", (unsigned long)nfmt);
        CHECK(mpi->vtbl->GetNumTimeFormats(mpi, NULL) == E_POINTER, "GetNumTimeFormats(NULL)");
        CHECK(mpi->vtbl->GetNumTimeFormats(mpi, (DWORD *)ro) == E_POINTER, "GetNumTimeFormats(RO)");
        CHECK(mpi->vtbl->GetNumTimeFormats(mpi, (DWORD *)noacc) == E_POINTER, "GetNumTimeFormats(NOACCESS)");

        GUID g = { 0 };
        CHECK(mpi->vtbl->GetSupportedTimeFormat(mpi, 0, &g) == S_OK && IsEqualGUID(&g, &GUID_TIME_REFERENCE_t), "GetSupportedTimeFormat(0)");
        CHECK(mpi->vtbl->GetSupportedTimeFormat(mpi, 1, &g) == E_INVALIDARG, "GetSupportedTimeFormat(1)");
        CHECK(mpi->vtbl->GetSupportedTimeFormat(mpi, 0, NULL) == E_POINTER, "GetSupportedTimeFormat(NULL)");
        CHECK(mpi->vtbl->GetSupportedTimeFormat(mpi, 0, (GUID *)ro) == E_POINTER, "GetSupportedTimeFormat(RO)");
        CHECK(mpi->vtbl->GetSupportedTimeFormat(mpi, 0, (GUID *)noacc) == E_POINTER, "GetSupportedTimeFormat(NOACCESS)");

        DWORD unit = 0xDEADBEEFu;
        memset(&g, 0x5A, sizeof g);
        CHECK(mpi->vtbl->GetCurrentTimeFormat(mpi, &g, (DWORD *)ro) == E_POINTER, "GetCurrentTimeFormat(valid, RO)");
        CHECK(((BYTE *)&g)[0] == 0x5A && ((BYTE *)&g)[15] == 0x5A, "GetCurrentTimeFormat clobbered fmt when unit was RO");
        CHECK(mpi->vtbl->GetCurrentTimeFormat(mpi, (GUID *)ro, &unit) == E_POINTER, "GetCurrentTimeFormat(RO, valid)");
        CHECK(mpi->vtbl->GetCurrentTimeFormat(mpi, NULL, &unit) == E_POINTER, "GetCurrentTimeFormat(NULL, valid)");
        CHECK(mpi->vtbl->GetCurrentTimeFormat(mpi, &g, NULL) == E_POINTER, "GetCurrentTimeFormat(valid, NULL)");
        CHECK(mpi->vtbl->GetCurrentTimeFormat(mpi, &g, &unit) == S_OK && IsEqualGUID(&g, &GUID_TIME_REFERENCE_t) && unit == 0,
              "GetCurrentTimeFormat(valid, valid)");

        mpi->vtbl->Release(mpi);
    }

    /* H71-WSI-04: Exercise SetInputType, SetOutputType, Process, Clone, Flush on all delay/reverb DMOs */
    const GUID *clsids[] = {
        &CLSID_DSFX_Chorus_, &CLSID_DSFX_Flanger_, &CLSID_DSFX_Echo_,
        &CLSID_DSFX_Compressor_, &CLSID_DSFX_WavesRev_, &CLSID_DSFX_I3DL2Rev_
    };
    WAVEFORMATEX wfx = { 0 };
    wfx.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 32;
    wfx.nBlockAlign = 8;
    wfx.nAvgBytesPerSec = 48000 * 8;
    DMO_MEDIA_TYPE_t mt = { 0 };
    mt.majortype = MEDIATYPE_Audio_t;
    mt.subtype = MEDIASUBTYPE_IEEE_FLT_t;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 8;
    mt.formattype = FORMAT_WaveFormatEx_t;
    mt.cbFormat = sizeof wfx;
    mt.pbFormat = (BYTE *)&wfx;

    for (size_t i = 0; i < sizeof(clsids) / sizeof(clsids[0]); i++) {
        IMediaObject_t *mo = NULL;
        hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_t, (void **)&mo);
        CHECK(hr == S_OK && mo != NULL, "CoCreateInstance(fx[%zu]) hr=0x%lx", i, (unsigned long)hr);
        if (!mo) continue;
        CHECK(mo->vtbl->SetInputType(mo, 0, &mt, 0) == S_OK, "fx[%zu] SetInputType(48k float)", i);
        CHECK(mo->vtbl->SetOutputType(mo, 0, &mt, 0) == S_OK, "fx[%zu] SetOutputType(48k float)", i);
        IMediaObjectInPlace_t *ip = NULL;
        CHECK(mo->vtbl->QueryInterface(mo, &IID_IMediaObjectInPlace_t, (void **)&ip) == S_OK && ip, "fx[%zu] QI InPlace", i);
        if (ip) {
            float buf[128];
            for (int k = 0; k < 128; k++) buf[k] = (k == 0 || k == 1) ? 0.5f : 0.0f;
            CHECK(ip->vtbl->Process(ip, sizeof buf, (BYTE *)buf, 0, 0) == S_OK, "fx[%zu] Process", i);
            IMediaObjectInPlace_t *cl = NULL;
            CHECK(ip->vtbl->Clone(ip, &cl) == S_OK && cl != NULL, "fx[%zu] Clone", i);
            if (cl) {
                CHECK(cl->vtbl->Process(cl, sizeof buf, (BYTE *)buf, 0, 0) == S_OK, "fx[%zu] Clone Process", i);
                cl->vtbl->Release(cl);
            }
            ip->vtbl->Release(ip);
        }
        CHECK(mo->vtbl->Flush(mo) == S_OK, "fx[%zu] Flush", i);
        mo->vtbl->Release(mo);
    }

    /* DirectSound8 Buffer::SetFX configure path */
    HMODULE ds = LoadLibraryA("dsound.dll");
    if (ds) {
        typedef HRESULT (WINAPI *dsc8_t)(const GUID *, IDS8_t **, IUnknown *);
        dsc8_t pDSC8 = (dsc8_t)(void *)GetProcAddress(ds, "DirectSoundCreate8");
        IDS8_t *ds8 = NULL;
        if (pDSC8 && pDSC8(NULL, &ds8, NULL) == S_OK && ds8) {
            ds8->vtbl->SetCooperativeLevel(ds8, GetDesktopWindow(), 2 /* DSSCL_PRIORITY */);
            WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
            DSBUFFERDESC_t bd = { 0 };
            bd.dwSize = sizeof bd;
            bd.dwFlags = 0x200 | 0x8000; /* DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS */
            bd.dwBufferBytes = 48000 * 4;
            bd.lpwfxFormat = &pcm;
            IDSBuf8_t *b = NULL, *b8 = NULL;
            if (ds8->vtbl->CreateSoundBuffer(ds8, &bd, &b, NULL) == S_OK && b) {
                if (b->vtbl->QueryInterface(b, &IID_IDirectSoundBuffer8_t, (void **)&b8) == S_OK && b8) {
                    DSEFFECTDESC_t fx[3] = {
                        { sizeof(DSEFFECTDESC_t), 0, CLSID_DSFX_Echo_, 0, 0 },
                        { sizeof(DSEFFECTDESC_t), 0, CLSID_DSFX_WavesRev_, 0, 0 },
                        { sizeof(DSEFFECTDESC_t), 0, CLSID_DSFX_I3DL2Rev_, 0, 0 },
                    };
                    DWORD res[3] = { 0, 0, 0 };
                    hr = b8->vtbl->SetFX(b8, 3, fx, res);
                    CHECK(hr == S_OK && res[0] == 2 && res[1] == 2 && res[2] == 2,
                          "SetFX(3) hr=0x%lx res=%lu,%lu,%lu", (unsigned long)hr,
                          (unsigned long)res[0], (unsigned long)res[1], (unsigned long)res[2]);
                    IMediaParamInfo_t *pi = NULL;
                    hr = b8->vtbl->GetObjectInPath(b8, &CLSID_DSFX_I3DL2Rev_, 0, &IID_IMediaParamInfo_t, (void **)&pi);
                    CHECK(hr == S_OK && pi != NULL, "GetObjectInPath(I3DL2, IMediaParamInfo) hr=0x%lx", (unsigned long)hr);
                    if (pi) {
                        CHECK(pi->vtbl->GetParamCount(pi, (DWORD *)ro) == E_POINTER, "attached ParamInfo RO");
                        pi->vtbl->Release(pi);
                    }
                    CHECK(b8->vtbl->SetFX(b8, 0, NULL, NULL) == S_OK, "SetFX(0) clear");
                    b8->vtbl->Release(b8);
                }
                b->vtbl->Release(b);
            }
            ds8->vtbl->Release(ds8);
        }
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(pair, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 3. H71-WSI-03: DComp Animation COW + segs growth */
typedef struct IDCompAnim_t IDCompAnim_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompAnim_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDCompAnim_t *);
    ULONG   (WINAPI *Release)(IDCompAnim_t *);
    HRESULT (WINAPI *Reset)(IDCompAnim_t *);
    HRESULT (WINAPI *SetAbsoluteBeginTime)(IDCompAnim_t *, LONGLONG);
    HRESULT (WINAPI *AddCubic)(IDCompAnim_t *, double, float, float, float, float);
    HRESULT (WINAPI *AddSinusoidal)(IDCompAnim_t *, double, float, float, float, float);
    HRESULT (WINAPI *AddRepeat)(IDCompAnim_t *, double, double);
    HRESULT (WINAPI *End)(IDCompAnim_t *, double, float);
} IDCompAnimV_t;
struct IDCompAnim_t { const IDCompAnimV_t *vtbl; };

typedef struct IDCompTrans_t IDCompTrans_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompTrans_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDCompTrans_t *);
    ULONG   (WINAPI *Release)(IDCompTrans_t *);
    HRESULT (WINAPI *SetOffsetXA)(IDCompTrans_t *, void *);
    HRESULT (WINAPI *SetOffsetX)(IDCompTrans_t *, float);
    HRESULT (WINAPI *SetOffsetYA)(IDCompTrans_t *, void *);
    HRESULT (WINAPI *SetOffsetY)(IDCompTrans_t *, float);
} IDCompTransV_t;
struct IDCompTrans_t { const IDCompTransV_t *vtbl; };

typedef struct IDCompDev1_t IDCompDev1_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDCompDev1_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDCompDev1_t *);
    ULONG   (WINAPI *Release)(IDCompDev1_t *);
    HRESULT (WINAPI *Commit)(IDCompDev1_t *);
    void *pad[8];
    HRESULT (WINAPI *CreateTranslateTransform)(IDCompDev1_t *, void **);
    void *pad2[12];
    HRESULT (WINAPI *CreateAnimation)(IDCompDev1_t *, void **);
} IDCompDev1V_t;
struct IDCompDev1_t { const IDCompDev1V_t *vtbl; };

static void test_dcomp_animation_cow(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "LoadLibraryA(dcomp.dll) failed");
    if (!dc) return;
    typedef HRESULT (WINAPI *dc_create_t)(void *, REFIID, void **);
    dc_create_t pCreate = (dc_create_t)(void *)GetProcAddress(dc, "DCompositionCreateDevice");
    CHECK(pCreate != NULL, "GetProcAddress(DCompositionCreateDevice) failed");
    if (!pCreate) return;

    IDCompDev1_t *dev = NULL;
    HRESULT hr = pCreate(NULL, &IID_IDCompositionDevice_t, (void **)&dev);
    CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice hr=0x%lx", (unsigned long)hr);
    if (!dev) return;

    IDCompAnim_t *anim = NULL;
    IDCompTrans_t *tr = NULL;
    CHECK(dev->vtbl->CreateAnimation(dev, (void **)&anim) == S_OK && anim, "CreateAnimation");
    CHECK(dev->vtbl->CreateTranslateTransform(dev, (void **)&tr) == S_OK && tr, "CreateTranslateTransform");
    if (anim && tr) {
        /* Grow segs past multiple vector doublings */
        for (int i = 0; i < 64; i++) {
            hr = anim->vtbl->AddCubic(anim, (double)i * 0.1, (float)i, 1.0f, 0.0f, 0.0f);
            CHECK(hr == S_OK, "AddCubic(%d) hr=0x%lx", i, (unsigned long)hr);
        }
        /* Bind animation to transform so Curve shared_ptr has use_count() > 1 */
        CHECK(tr->vtbl->SetOffsetXA(tr, anim) == S_OK, "SetOffsetXA(anim)");
        CHECK(dev->vtbl->Commit(dev) == S_OK, "Commit");

        /* Trigger edit_cow(0) via SetAbsoluteBeginTime while shared */
        CHECK(anim->vtbl->SetAbsoluteBeginTime(anim, 1000000LL) == S_OK, "SetAbsoluteBeginTime COW");
        /* Re-share and trigger edit_cow(1) via AddCubic + AddSinusoidal + AddRepeat + End */
        CHECK(tr->vtbl->SetOffsetYA(tr, anim) == S_OK, "SetOffsetYA(anim)");
        CHECK(anim->vtbl->AddCubic(anim, 10.0, 64.0f, 0.0f, 0.0f, 0.0f) == S_OK, "AddCubic COW");
        CHECK(anim->vtbl->AddSinusoidal(anim, 11.0, 1.0f, 2.0f, 1.0f, 0.0f) == S_OK, "AddSinusoidal");
        CHECK(anim->vtbl->AddRepeat(anim, 12.0, 1.0) == S_OK, "AddRepeat");
        CHECK(anim->vtbl->End(anim, 15.0, 0.0f) == S_OK, "End");
        CHECK(anim->vtbl->AddCubic(anim, 16.0, 0.0f, 0.0f, 0.0f, 0.0f) == E_INVALIDARG, "AddCubic after End");
        CHECK(anim->vtbl->Reset(anim) == S_OK, "Reset");
        CHECK(dev->vtbl->Commit(dev) == S_OK, "Commit 2");
    }
    if (tr) tr->vtbl->Release(tr);
    if (anim) anim->vtbl->Release(anim);
    dev->vtbl->Release(dev);
}

/* ------------------------------------------------------------------ 4. H71-WSI-05: XAudio2 HrtfApo */
typedef struct { const WAVEFORMATEX *pFormat; UINT32 MaxFrameCount; } XAPO_LFP_t;
typedef struct { void *pBuffer; UINT32 BufferFlags; UINT32 ValidFrameCount; } XAPO_PROC_t;
typedef struct IXAPO_t IXAPO_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXAPO_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXAPO_t *);
    ULONG   (WINAPI *Release)(IXAPO_t *);
    HRESULT (WINAPI *GetRegistrationProperties)(IXAPO_t *, void **);
    HRESULT (WINAPI *IsInputFormatSupported)(IXAPO_t *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *IsOutputFormatSupported)(IXAPO_t *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *Initialize)(IXAPO_t *, const void *, UINT32);
    void    (WINAPI *Reset)(IXAPO_t *);
    HRESULT (WINAPI *LockForProcess)(IXAPO_t *, UINT32, const XAPO_LFP_t *, UINT32, const XAPO_LFP_t *);
    void    (WINAPI *UnlockForProcess)(IXAPO_t *);
    void    (WINAPI *Process)(IXAPO_t *, UINT32, const XAPO_PROC_t *, UINT32, XAPO_PROC_t *, BOOL);
} IXAPOV_t;
struct IXAPO_t { const IXAPOV_t *vtbl; };

static void test_xaudio2_hrtf(void)
{
    HMODULE hm = LoadLibraryA("hrtfapo.dll");
    CHECK(hm != NULL, "LoadLibraryA(hrtfapo.dll) failed");
    if (!hm) return;
    typedef HRESULT (WINAPI *create_hrtf_t)(const void *, IXAPO_t **);
    create_hrtf_t pCreate = (create_hrtf_t)(void *)GetProcAddress(hm, "CreateHrtfApo");
    CHECK(pCreate != NULL, "GetProcAddress(CreateHrtfApo) failed");
    if (!pCreate) return;

    IXAPO_t *apo = NULL;
    HRESULT hr = pCreate(NULL, &apo);
    CHECK(hr == S_OK && apo != NULL, "CreateHrtfApo hr=0x%lx", (unsigned long)hr);
    if (!apo) return;

    const DWORD rates[2] = { 48000, 96000 };
    for (int r = 0; r < 2; r++) {
        WAVEFORMATEX in_f  = { WAVE_FORMAT_IEEE_FLOAT, 1, rates[r], rates[r] * 4, 4, 32, 0 };
        WAVEFORMATEX out_f = { WAVE_FORMAT_IEEE_FLOAT, 2, rates[r], rates[r] * 8, 8, 32, 0 };
        XAPO_LFP_t in_p = { &in_f, 256 }, out_p = { &out_f, 256 };
        hr = apo->vtbl->LockForProcess(apo, 1, &in_p, 1, &out_p);
        CHECK(hr == S_OK, "HrtfApo::LockForProcess(%lu Hz) hr=0x%lx", (unsigned long)rates[r], (unsigned long)hr);
        float src[256], dst[512];
        for (int i = 0; i < 256; i++) src[i] = sinf((float)i * 0.1f);
        memset(dst, 0, sizeof dst);
        XAPO_PROC_t ib = { src, 1 /* XAPO_BUFFER_VALID */, 256 };
        XAPO_PROC_t ob = { dst, 1, 256 };
        apo->vtbl->Process(apo, 1, &ib, 1, &ob, TRUE);
        float energy = 0.0f;
        for (int i = 0; i < 512; i++) energy += fabsf(dst[i]);
        CHECK(energy > 0.1f, "HrtfApo::Process(%lu Hz) produced silent output", (unsigned long)rates[r]);
        apo->vtbl->UnlockForProcess(apo);
    }
    apo->vtbl->Release(apo);
}

/* ------------------------------------------------------------------ 5. H71-WSI-02: OpenGL maps & debug callbacks */
static void APIENTRY dummy_gl_dbg(GLenum s, GLenum t, GLuint id, GLenum sev, GLsizei len, const char *msg, const void *u)
{
    (void)s; (void)t; (void)id; (void)sev; (void)len; (void)msg; (void)u;
}
static void APIENTRY dummy_gl_dbg_amd(GLuint id, GLenum cat, GLenum sev, GLsizei len, const char *msg, void *u)
{
    (void)id; (void)cat; (void)sev; (void)len; (void)msg; (void)u;
}

static void test_opengl_maps(HWND h)
{
    HDC dc = GetDC(h);
    CHECK(dc != NULL, "GetDC failed");
    if (!dc) return;

    PIXELFORMATDESCRIPTOR pfd = { 0 };
    pfd.nSize = sizeof pfd;
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int fmt = ChoosePixelFormat(dc, &pfd);
    if (fmt > 0) {
        CHECK(SetPixelFormat(dc, fmt, &pfd), "SetPixelFormat(win, %d)", fmt);
        CHECK(GetPixelFormat(dc) == fmt, "GetPixelFormat(win)");
        /* Re-setting same pixel format succeeds (hits existing key path in win_format/win_format_dc) */
        CHECK(SetPixelFormat(dc, fmt, &pfd), "SetPixelFormat(win, repeat same)");
        if (fmt > 1) {
            SetLastError(0);
            CHECK(!SetPixelFormat(dc, fmt - 1, &pfd), "SetPixelFormat(win, different) should fail");
            CHECK(GetLastError() == ERROR_INVALID_PIXEL_FORMAT, "expected ERROR_INVALID_PIXEL_FORMAT");
        }

        /* Also exercise bitmap DC (dc_format map) */
        HDC memdc = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, 32, 32);
        if (memdc && bmp) {
            HGDIOBJ old = SelectObject(memdc, bmp);
            PIXELFORMATDESCRIPTOR bpfd = pfd;
            bpfd.dwFlags = PFD_DRAW_TO_BITMAP | PFD_SUPPORT_OPENGL;
            int bfmt = ChoosePixelFormat(memdc, &bpfd);
            if (bfmt > 0) {
                CHECK(SetPixelFormat(memdc, bfmt, &bpfd), "SetPixelFormat(bmp, %d)", bfmt);
                CHECK(GetPixelFormat(memdc) == bfmt, "GetPixelFormat(bmp)");
                CHECK(SetPixelFormat(memdc, bfmt, &bpfd), "SetPixelFormat(bmp, repeat)");
            }
            SelectObject(memdc, old);
        }
        if (bmp) DeleteObject(bmp);
        if (memdc) DeleteDC(memdc);

        HGLRC rc1 = wglCreateContext(dc);
        HGLRC rc2 = wglCreateContext(dc);
        if (rc1 && rc2) {
            CHECK(wglMakeCurrent(dc, rc1), "wglMakeCurrent(rc1)");
            typedef void (APIENTRY *pfn_dbg_t)(void (APIENTRY *)(GLenum, GLenum, GLuint, GLenum, GLsizei, const char *, const void *), const void *);
            typedef void (APIENTRY *pfn_dbg_amd_t)(void (APIENTRY *)(GLuint, GLenum, GLenum, GLsizei, const char *, void *), void *);
            pfn_dbg_t pDbg = (pfn_dbg_t)(void *)wglGetProcAddress("glDebugMessageCallback");
            pfn_dbg_t pDbgArb = (pfn_dbg_t)(void *)wglGetProcAddress("glDebugMessageCallbackARB");
            pfn_dbg_amd_t pDbgAmd = (pfn_dbg_amd_t)(void *)wglGetProcAddress("glDebugMessageCallbackAMD");
            if (pDbg) { pDbg(NULL, NULL); pDbg(dummy_gl_dbg, (void *)0x11); }
            if (pDbgArb) { pDbgArb(dummy_gl_dbg, (void *)0x22); }
            if (pDbgAmd) { pDbgAmd(dummy_gl_dbg_amd, (void *)0x33); }
            CHECK(wglCopyContext(rc1, rc2, GL_ENABLE_BIT), "wglCopyContext(rc1 -> rc2 with dbg_slot)");
            if (pDbg) pDbg(NULL, NULL);
            if (pDbgArb) pDbgArb(NULL, NULL);
            if (pDbgAmd) pDbgAmd(NULL, NULL);
            wglMakeCurrent(NULL, NULL);
        }
        if (rc2) wglDeleteContext(rc2);
        if (rc1) wglDeleteContext(rc1);
    }
    ReleaseDC(h, dc);
}

/* ------------------------------------------------------------------ 6. H71-WSI-01: DPI-unaware fullscreen scale */
static void test_wayland_fullscreen_scale(HWND h)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef int (WINAPI *pfn_hints_t)(HWND, int);
    pfn_hints_t pHints = u32 ? (pfn_hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints") : NULL;
    CHECK(pHints != NULL, "TitaniaWlTestHints missing");
    if (!pHints) return;
    int bits = pHints(h, 0x6D);
    CHECK(bits >= 0, "TitaniaWlTestHints(0x6D)=%d (need TITANIA_TEST_HOOKS=1)", bits);
    if (bits >= 0) {
        CHECK((bits & 0x010) != 0, "SJ-WSI-07 compute_placement regression (bits=0x%x)", bits);
        CHECK((bits & 0x080) != 0, "H71-WSI-01 DPI-unaware fullscreen fscale_preferred/surf_enter snap failed (bits=0x%x)", bits);
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx failed");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h71_p1_wsi_1440";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"h71_p1_wsi", WS_POPUP | WS_VISIBLE,
                             0, 0, 256, 256, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW failed");

    test_dsound_fx_and_paraminfo();
    test_dcomp_animation_cow();
    test_xaudio2_hrtf();
    if (h) {
        test_opengl_maps(h);
        test_wayland_fullscreen_scale(h);
        DestroyWindow(h);
    }

    /* H71-WSI-06: load d3d11.dll (exercises d3d_native load_stack_if_enabled) */
    HMODULE d3d = LoadLibraryA("d3d11.dll");
    if (d3d) FreeLibrary(d3d);

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H71_P1_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H71_P1_WSI_1440 OK\n");
    return 0;
}
