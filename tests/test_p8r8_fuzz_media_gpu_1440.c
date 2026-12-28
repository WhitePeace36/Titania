/*
 * Phase 8 Pass 2 Differential Fuzzer Suite 8 (p8r8) — Media / Audio-VFW / Legacy-GPU & Print
 *
 * 3-stage Win11 26100 vs Titania dual-arch (x64 & i386) differential fuzzer
 * covering 21 target src/ files across 3 pools (strictly headless-safe, zero modal UI):
 *   1. mf_rw  : mfbuffer, mfformat, mfreader, mfwriter, mftransform,
 *               mf_ext_asf, mf_video_classes, rtworkq
 *   2. ds_vfw : dshow_classes, dsound_fx, xaudio2_hrtf, msacm_choose,
 *               vfw_codecs, winmm_driver, winmm_joy, winmm_timer
 *   3. dx_leg : ddraw, dx8vb, dxva2, prntvpt, wintab32
 *
 * Stages:
 *   Stage 1  : Deterministic parameter & boundary sweeps (seed=0), SF_TRY-wrapped
 *   Stage 2  : Stateful multi-step lifecycles (default 16 seeds x 24 steps), 0 leaks
 *   Stage 3A : Mutated self-contained binary blobs (WAV/MF, ASF, WAVEFORMATEX,
 *              VFW CVID/MSVC/MRLE/I420 frames, PrintTicket XML)
 *   Stage 3B : Short MT concurrency bursts (3 threads, <=120ms, 1 summary DIFF line)
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#define COBJMACROS
#define __WINESRC__
#include "seq_fuzz_common.h"

#include <objbase.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mferror.h>
#include <wmcontainer.h>
#include <dshow.h>
#include <ddraw.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <vfw.h>
#include <rtworkq.h>
#include <math.h>
#include <wchar.h>

/* ============================================================================
 * Local GUID Definitions (self-contained: compiles with $(TEST_LIBS) only)
 * ============================================================================ */

static const GUID kIID_IUnknown_l               = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMF2DBuffer2_l           = { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d,0xdd,0xd7,0x3d,0x22,0xf8,0x29,0xec } };
static const GUID kIID_IMFTransform_l           = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };
static const GUID kIID_IMFReadWriteClassFact_l  = { 0xe7fe2e12, 0x661c, 0x40da, { 0x92,0xf9,0x4f,0x00,0x2a,0xb6,0x76,0x27 } };
static const GUID kIID_IRtwqAsyncCallback_l     = { 0xa27003cf, 0x2354, 0x4f2a, { 0x8d,0x6a,0xab,0x7c,0xff,0x15,0x43,0x7e } };

static const GUID kMFMediaType_Audio_l          = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFMediaType_Video_l          = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFAudioFormat_PCM_l          = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFAudioFormat_Float_l        = { 0x00000003, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFVideoFormat_RGB32_l        = { 0x00000016, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFVideoFormat_NV12_l         = { 0x3231564e, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMF_MT_MAJOR_TYPE_l           = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID kMF_MT_SUBTYPE_l              = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID kMF_MT_FRAME_SIZE_l           = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8,0x34,0x72,0x03,0x08,0x49,0xa3,0x7d } };
static const GUID kMF_MT_FRAME_RATE_l           = { 0xc459a2e8, 0x3d2c, 0x4e44, { 0xb1,0x32,0xfe,0xe5,0x15,0x6c,0x7b,0xb0 } };
static const GUID kMF_MT_INTERLACE_MODE_l       = { 0xe2724bb8, 0xe676, 0x4806, { 0xb4,0xb2,0xa8,0xd6,0xef,0xb4,0x4c,0xcf } };
static const GUID kMF_MT_AUDIO_NUM_CHANNELS_l   = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89,0xde,0xad,0xa9,0xe2,0x9b,0x69,0x6a } };
static const GUID kMF_MT_AUDIO_SAMPLES_PER_SEC_l= { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e,0x8a,0xc5,0x34,0xf6,0x8d,0x9d,0xba } };
static const GUID kMF_MT_AUDIO_BITS_PER_SAMPLE_l= { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa,0x33,0xed,0x4f,0x2d,0x1f,0xf6,0x69 } };
static const GUID kMF_MT_AUDIO_BLOCK_ALIGN_l    = { 0x322de230, 0x9eeb, 0x43bd, { 0xab,0x7a,0xff,0x41,0x22,0x51,0x54,0x1d } };
static const GUID kMF_MT_AUDIO_AVG_BPS_l        = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab,0x95,0xac,0x03,0x4b,0x8e,0x17,0x31 } };
static const GUID kMFT_CATEGORY_AUDIO_EFFECT_l  = { 0x11064c48, 0x3648, 0x4ed0, { 0x93,0x2e,0x05,0xce,0x8a,0xc8,0x11,0xb7 } };

static const GUID kCLSID_CResamplerMediaObject_l= { 0xf447b69e, 0x1884, 0x4a7e, { 0x80,0x55,0x34,0x6f,0x74,0xd6,0xed,0xb3 } };
static const GUID kCLSID_CColorConvertDMO_l     = { 0x98230571, 0x0087, 0x4204, { 0xb0,0x20,0x32,0x82,0x53,0x8e,0x57,0xd3 } };
static const GUID kCLSID_MFReadWriteClassFact_l = { 0x48e2ed0f, 0x98c2, 0x4a37, { 0xbe,0xd5,0x16,0x63,0x12,0xdd,0xd8,0x3f } };
static const GUID kCLSID_FileSchemePlugin_l     = { 0x477ec299, 0x1421, 0x4bdd, { 0x97,0x1f,0x7c,0xcb,0x93,0x3f,0x21,0xad } };
static const GUID kCLSID_WAVByteStreamPlugin_l  = { 0x42c9b9f5, 0x16fc, 0x47ef, { 0xaf,0x22,0xda,0x05,0xf7,0xc8,0x42,0xe3 } };
static const GUID kCLSID_AsfByteStreamPlugin_l  = { 0x41457294, 0x644c, 0x4298, { 0xa2,0x8a,0xbd,0x69,0xf2,0xc0,0xcf,0x3b } };
static const GUID kCLSID_MFSourceReader_l       = { 0x1777133c, 0x0881, 0x411b, { 0xa5,0x77,0xad,0x54,0x5f,0x07,0x14,0xc4 } };

static const GUID kCLSID_FilterGraph_l          = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kCLSID_FilterGraphNoThread_l  = { 0xe436ebb8, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kCLSID_AudioRender_l          = { 0xe30629d1, 0x27e5, 0x11ce, { 0x87,0x5d, 0x00,0x60,0x8c,0xb7,0x80,0x66 } };
static const GUID kCLSID_SystemDeviceEnum_l     = { 0x62be5d10, 0x60eb, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kCLSID_AudioRendererCat_l     = { 0xe0f158e1, 0xcb04, 0x11d0, { 0xbd,0x4e,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kCLSID_FilterMapper2_l        = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd,0x4e,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kIID_IGraphBuilder_l          = { 0x56a868a9, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IBaseFilter_l            = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_ICreateDevEnum_l         = { 0x29840822, 0x5b84, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kIID_IMediaControl_l          = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

static const GUID kCLSID_DSFXChorus_l           = { 0xefe6629c, 0x81f7, 0x4281, { 0xbd,0x91,0xc9,0xd6,0x04,0xa9,0x5a,0xf6 } };
static const GUID kCLSID_DSFXFlanger_l          = { 0xefca3d92, 0xdfd8, 0x4672, { 0xa6,0x03,0x74,0x20,0x89,0x4b,0xad,0x98 } };
static const GUID kCLSID_DSFXEcho_l             = { 0xef3e932c, 0xd40b, 0x4f51, { 0x8c,0xcf,0x3f,0x98,0xf1,0xb2,0x9d,0x5d } };
static const GUID kCLSID_DSFXWavesReverb_l      = { 0x87fc0268, 0x9a55, 0x4360, { 0x95,0xaa,0x00,0x4a,0x1d,0x9d,0xe2,0x6c } };
static const GUID kCLSID_DSFXParamEq_l          = { 0x120ced89, 0x3bf4, 0x4173, { 0xa1,0x32,0x3c,0xb4,0x06,0xcf,0x32,0x31 } };
static const GUID kIID_IDirectSoundFXChorus_l   = { 0x880842e3, 0x145f, 0x43e6, { 0xa9,0x34,0xa7,0x18,0x06,0xe5,0x05,0x47 } };
static const GUID kIID_IDirectSoundFXFlanger_l  = { 0x903e9878, 0x2c92, 0x4072, { 0x9b,0x2c,0xea,0x68,0xf5,0x39,0x67,0x83 } };
static const GUID kIID_IDirectSoundFXEcho_l     = { 0x8bd28edf, 0x50db, 0x4e92, { 0xa2,0xbd,0x44,0x54,0x88,0xd1,0xed,0x42 } };
static const GUID kIID_IDirectSoundFXWavesRev_l = { 0x46858c3a, 0x0dc6, 0x45e3, { 0xb7,0x60,0xd4,0xee,0xf1,0x6c,0xb3,0x25 } };
static const GUID kIID_IDirectSoundFXParamEq_l  = { 0xc03ca9fe, 0xfe90, 0x4204, { 0x80,0x78,0x82,0x33,0x4c,0xd1,0x77,0xda } };
static const GUID kIID_IXAPOHrtfParameters_l    = { 0x15b3cd66, 0xe9de, 0x4464, { 0xb6,0xe6,0x2b,0xc3,0xcf,0x63,0xd4,0x55 } };

static const GUID kIID_IDirectDraw7_l           = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9,0x2f,0x00,0x60,0x97,0x97,0xea,0x5b } };
static const GUID kIID_IDirectDraw_l            = { 0x6c14db80, 0xa733, 0x11ce, { 0xa5,0x21,0x00,0x20,0xaf,0x0b,0xe5,0x60 } };
static const GUID kIID_IDirect3DDevice9_l       = { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92,0xbd,0xa4,0x3b,0x0d,0x82,0xb9,0xeb } };
static const GUID kIID_IDirect3DDevice9Ex_l     = { 0xb18b10ce, 0x2649, 0x405a, { 0x87,0x0f,0x95,0xf7,0x77,0xd4,0x31,0x3a } };
static const GUID kIID_IDirectXVideoProcSvc_l   = { 0xfc51a552, 0xd5e7, 0x11d9, { 0xaf,0x55,0x00,0x05,0x4e,0x43,0xff,0x02 } };
static const GUID kDXVA2_VideoProcSwDev_l       = { 0x4553d47f, 0xee7e, 0x4e3f, { 0x94,0x75,0xdb,0xf1,0x37,0x6c,0x48,0x10 } };

/* ============================================================================
 * Minimal Local ABI Structs & COM Interfaces
 * ============================================================================ */

typedef struct { float fWetDryMix, fDepth, fFeedback, fFrequency; LONG lWaveform; float fDelay; LONG lPhase; } LocalDSFXChorus;
typedef struct { float fWetDryMix, fFeedback, fLeftDelay, fRightDelay; LONG lPanDelay; } LocalDSFXEcho;
typedef struct { float fInGain, fReverbMix, fReverbTime, fHighFreqRTRatio; } LocalDSFXWavesReverb;
typedef struct { float fCenter, fBandwidth, fGain; } LocalDSFXParamEq;

typedef struct LocalIFxParam LocalIFxParam;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(LocalIFxParam *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(LocalIFxParam *);
    ULONG   (WINAPI *Release)(LocalIFxParam *);
    HRESULT (WINAPI *SetAllParameters)(LocalIFxParam *, const void *);
    HRESULT (WINAPI *GetAllParameters)(LocalIFxParam *, void *);
} LocalIFxParamVtbl;
struct LocalIFxParam { const LocalIFxParamVtbl *lpVtbl; };

typedef struct { float x, y, z; } LocalHrtfPos;
typedef struct { float element[9]; } LocalHrtfOrient;
typedef struct { int type; float scaling; } LocalHrtfDirectivity;
typedef struct { int type; float maxGain, minGain, unityGainDistance, cutoffDistance; } LocalHrtfDecay;
typedef struct { LocalHrtfDecay *distanceDecay; LocalHrtfDirectivity *directivity; } LocalHrtfInit;

typedef struct LocalIHrtfParams LocalIHrtfParams;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(LocalIHrtfParams *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(LocalIHrtfParams *);
    ULONG   (WINAPI *Release)(LocalIHrtfParams *);
    HRESULT (WINAPI *SetSourcePosition)(LocalIHrtfParams *, const LocalHrtfPos *);
    HRESULT (WINAPI *SetSourceOrientation)(LocalIHrtfParams *, const LocalHrtfOrient *);
    HRESULT (WINAPI *SetSourceGain)(LocalIHrtfParams *, float);
    HRESULT (WINAPI *SetEnvironment)(LocalIHrtfParams *, int);
} LocalIHrtfParamsVtbl;
struct LocalIHrtfParams { const LocalIHrtfParamsVtbl *lpVtbl; };

#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct, fdwStyle;
    HWND hwndOwner;
    void *pwfx;
    DWORD cbwfx;
    const WCHAR *pszTitle;
    WCHAR szTag[48], szItem[128];
    WCHAR *pszName;
    DWORD cchName, fdwEnum;
    void *pwfxEnum;
    HINSTANCE hInstance;
    const WCHAR *pszTemplateName;
    LPARAM lCustData;
    void *pfnHook;
} LocalAcmChooseW;

typedef struct {
    DWORD cbStruct, fdwStyle;
    HWND hwndOwner;
    void *pwfx;
    DWORD cbwfx;
    const char *pszTitle;
    char szTag[48], szItem[128];
    char *pszName;
    DWORD cchName, fdwEnum;
    void *pwfxEnum;
    HINSTANCE hInstance;
    const char *pszTemplateName;
    LPARAM lCustData;
    void *pfnHook;
} LocalAcmChooseA;
#pragma pack(pop)

typedef struct { float x, y; } LocalVec2;
typedef struct { float x, y, z; } LocalVec3;
typedef struct { float m[16]; } LocalMat4;
typedef struct { float x, y, z, w; } LocalQuat;

/* ============================================================================
 * Dynamic API Table (ZERO unused fields!)
 * ============================================================================ */

typedef struct {
    HMODULE mfplat, mf, mfreadwrite, rtworkq;
    HMODULE hrtfapo, msacm32, msvfw32, winmm;
    HMODULE ddraw, dx8vb, dxva2, prntvpt, wintab32;

    /* mfplat.dll */
    HRESULT  (WINAPI *MFStartup)(ULONG, DWORD);
    HRESULT  (WINAPI *MFShutdown)(void);
    HRESULT  (WINAPI *MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);
    HRESULT  (WINAPI *MFCreate2DMediaBuffer)(DWORD, DWORD, DWORD, BOOL, IMFMediaBuffer **);
    HRESULT  (WINAPI *MFCreateMediaBufferFromMediaType)(IMFMediaType *, LONGLONG, DWORD, DWORD, IMFMediaBuffer **);
    HRESULT  (WINAPI *MFCreateMediaType)(IMFMediaType **);
    HRESULT  (WINAPI *MFCreateSample)(IMFSample **);
    HRESULT  (WINAPI *MFCreateAttributes)(IMFAttributes **, UINT32);
    HRESULT  (WINAPI *MFInitMediaTypeFromWaveFormatEx)(IMFMediaType *, const WAVEFORMATEX *, UINT32);
    HRESULT  (WINAPI *MFCreateWaveFormatExFromMFMediaType)(IMFMediaType *, WAVEFORMATEX **, UINT32 *, UINT32);
    BOOL     (WINAPI *MFCompareFullToPartialMediaType)(IMFMediaType *, IMFMediaType *);
    HRESULT  (WINAPI *MFGetAttributesAsBlobSize)(IMFAttributes *, UINT32 *);
    HRESULT  (WINAPI *MFGetAttributesAsBlob)(IMFAttributes *, UINT8 *, UINT32);
    HRESULT  (WINAPI *MFInitAttributesFromBlob)(IMFAttributes *, const UINT8 *, UINT32);
    HRESULT  (WINAPI *MFWrapMediaType)(IMFMediaType *, REFGUID, REFGUID, IMFMediaType **);
    HRESULT  (WINAPI *MFUnwrapMediaType)(IMFMediaType *, IMFMediaType **);
    HRESULT  (WINAPI *MFGetStrideForBitmapInfoHeader)(DWORD, DWORD, LONG *);
    HRESULT  (WINAPI *MFCalculateImageSize)(REFGUID, UINT32, UINT32, UINT32 *);
    HRESULT  (WINAPI *MFGetPlaneSize)(DWORD, DWORD, DWORD, DWORD *);
    HRESULT  (WINAPI *MFCopyImage)(BYTE *, LONG, const BYTE *, LONG, DWORD, DWORD);
    HRESULT  (WINAPI *MFFrameRateToAverageTimePerFrame)(UINT32, UINT32, UINT64 *);
    HRESULT  (WINAPI *MFAverageTimePerFrameToFrameRate)(UINT64, UINT32 *, UINT32 *);
    LONGLONG (WINAPI *MFllMulDiv)(LONGLONG, LONGLONG, LONGLONG, LONGLONG);
    DWORD    (WINAPI *MFMapDXGIFormatToDX9Format)(DWORD);
    DWORD    (WINAPI *MFMapDX9FormatToDXGIFormat)(DWORD);
    HRESULT  (WINAPI *MFCreateMFByteStreamOnStream)(IStream *, IMFByteStream **);
    HRESULT  (WINAPI *MFTEnumEx)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *, const MFT_REGISTER_TYPE_INFO *, IMFActivate ***, UINT32 *);
    HRESULT  (WINAPI *MFTGetInfo)(CLSID, LPWSTR *, MFT_REGISTER_TYPE_INFO **, UINT32 *, MFT_REGISTER_TYPE_INFO **, UINT32 *, IMFAttributes **);
    HRESULT  (WINAPI *MFCreateTransformActivate)(IMFActivate **);

    /* mf.dll (mf_ext_asf) */
    HRESULT  (WINAPI *MFCreateASFContentInfo)(IMFASFContentInfo **);
    HRESULT  (WINAPI *MFCreateASFProfile)(IMFASFProfile **);
    HRESULT  (WINAPI *MFCreateASFSplitter)(IMFASFSplitter **);

    /* mfreadwrite.dll */
    HRESULT  (WINAPI *MFCreateSourceReaderFromByteStream)(IMFByteStream *, IMFAttributes *, IMFSourceReader **);
    HRESULT  (WINAPI *MFCreateSourceReaderFromURL)(LPCWSTR, IMFAttributes *, IMFSourceReader **);
    HRESULT  (WINAPI *MFCreateSinkWriterFromURL)(LPCWSTR, IMFByteStream *, IMFAttributes *, IMFSinkWriter **);

    /* rtworkq.dll */
    HRESULT  (WINAPI *RtwqStartup)(void);
    HRESULT  (WINAPI *RtwqShutdown)(void);
    HRESULT  (WINAPI *RtwqAllocateWorkQueue)(RTWQ_WORKQUEUE_TYPE, DWORD *);
    HRESULT  (WINAPI *RtwqAllocateSerialWorkQueue)(DWORD, DWORD *);
    HRESULT  (WINAPI *RtwqCreateAsyncResult)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **);
    HRESULT  (WINAPI *RtwqPutWorkItem)(DWORD, LONG, IRtwqAsyncResult *);
    HRESULT  (WINAPI *RtwqScheduleWorkItem)(IRtwqAsyncResult *, INT64, RTWQWORKITEM_KEY *);
    HRESULT  (WINAPI *RtwqCancelWorkItem)(RTWQWORKITEM_KEY);
    HRESULT  (WINAPI *RtwqLockWorkQueue)(DWORD);
    HRESULT  (WINAPI *RtwqUnlockWorkQueue)(DWORD);
    HRESULT  (WINAPI *RtwqSetLongRunning)(DWORD, BOOL);

    /* hrtfapo.dll (optional on Win11 CI) */
    HRESULT  (WINAPI *CreateHrtfApo)(const LocalHrtfInit *, IUnknown **);
    HRESULT  (WINAPI *CreateHrtfApoWithDatasetType)(const LocalHrtfInit *, UINT32, IUnknown **);
    UINT32   (WINAPI *GetHrtfEngineMinFrameCount)(void);
    BOOL     (WINAPI *IsHrtfApoAvailable)(void);

    /* msacm32.dll (non-UI boundary only!) */
    MMRESULT (WINAPI *acmFormatChooseW)(LocalAcmChooseW *);
    MMRESULT (WINAPI *acmFormatChooseA)(LocalAcmChooseA *);
    MMRESULT (WINAPI *acmFilterChooseW)(LocalAcmChooseW *);
    MMRESULT (WINAPI *acmFilterChooseA)(LocalAcmChooseA *);

    /* msvfw32.dll (NOTE: ICCompress & ICDecompress are __cdecl!) */
    BOOL     (WINAPI *ICInfo)(DWORD, DWORD, ICINFO *);
    HIC      (WINAPI *ICOpen)(DWORD, DWORD, UINT);
    LRESULT  (WINAPI *ICClose)(HIC);
    LRESULT  (WINAPI *ICSendMessage)(HIC, UINT, DWORD_PTR, DWORD_PTR);
    LRESULT  (WINAPI *ICGetInfo)(HIC, ICINFO *, DWORD);
    DWORD    (__cdecl *ICCompress)(HIC, DWORD, BITMAPINFOHEADER *, void *, BITMAPINFOHEADER *, void *,
                                   DWORD *, DWORD *, LONG, DWORD, DWORD, BITMAPINFOHEADER *, void *);
    DWORD    (__cdecl *ICDecompress)(HIC, DWORD, BITMAPINFOHEADER *, void *, BITMAPINFOHEADER *, void *);

    /* winmm.dll (driver / joy / timer) */
    HDRVR    (WINAPI *OpenDriver)(LPCWSTR, LPCWSTR, LPARAM);
    LRESULT  (WINAPI *SendDriverMessage)(HDRVR, UINT, LPARAM, LPARAM);
    LRESULT  (WINAPI *CloseDriver)(HDRVR, LPARAM, LPARAM);
    HMODULE  (WINAPI *GetDriverModuleHandle)(HDRVR);
    LRESULT  (WINAPI *DefDriverProc)(DWORD_PTR, HDRVR, UINT, LPARAM, LPARAM);
    UINT     (WINAPI *mmsystemGetVersion)(void);

    /* ddraw.dll */
    HRESULT  (WINAPI *DirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);
    HRESULT  (WINAPI *DirectDrawCreateClipper)(DWORD, IDirectDrawClipper **, IUnknown *);
    HRESULT  (WINAPI *DirectDrawEnumerateW)(void *, void *);
    HRESULT  (WINAPI *DirectDrawEnumerateExW)(void *, void *, DWORD);
    void     (WINAPI *AcquireDDThreadLock)(void);
    void     (WINAPI *ReleaseDDThreadLock)(void);

    /* dx8vb.dll (optional on stock Win11 26100) */
    float    (WINAPI *VB_D3DXVec2Length)(const LocalVec2 *);
    float    (WINAPI *VB_D3DXVec3Dot)(const LocalVec3 *, const LocalVec3 *);
    BOOL     (WINAPI *VB_D3DXMatrixIsIdentity)(const LocalMat4 *);
    float    (WINAPI *VB_D3DXMatrixfDeterminant)(const LocalMat4 *);
    BOOL     (WINAPI *VB_D3DXQuaternionIsIdentity)(const LocalQuat *);
    DWORD    (WINAPI *VB_D3DColorRGBA)(LONG, LONG, LONG, LONG);
    HRESULT  (WINAPI *DXCopyMemory)(void *, const void *, LONG);

    /* dxva2.dll */
    HRESULT  (WINAPI *DXVA2CreateDirect3DDeviceManager9)(UINT *, IDirect3DDeviceManager9 **);
    HRESULT  (WINAPI *DXVA2CreateVideoService)(IDirect3DDevice9 *, REFIID, void **);
    BOOL     (WINAPI *GetNumberOfPhysicalMonitorsFromHMONITOR)(HMONITOR, DWORD *);
    BOOL     (WINAPI *DestroyPhysicalMonitor)(HANDLE);

    /* prntvpt.dll */
    HRESULT  (WINAPI *PTQuerySchemaVersionSupport)(PCWSTR, DWORD *);
    HRESULT  (WINAPI *PTOpenProvider)(PCWSTR, DWORD, HANDLE *);
    HRESULT  (WINAPI *PTOpenProviderEx)(PCWSTR, DWORD, DWORD, HANDLE *, DWORD *);
    HRESULT  (WINAPI *PTCloseProvider)(HANDLE);
    HRESULT  (WINAPI *PTReleaseMemory)(PVOID);
    HRESULT  (WINAPI *PTConvertDevModeToPrintTicket)(HANDLE, ULONG, DEVMODEW *, DWORD, IStream *);
    HRESULT  (WINAPI *PTConvertPrintTicketToDevMode)(HANDLE, IStream *, DWORD, DWORD, ULONG *, DEVMODEW **, BSTR *);
    HRESULT  (WINAPI *PTGetPrintCapabilities)(HANDLE, IStream *, IStream *, BSTR *);
    HRESULT  (WINAPI *PTMergeAndValidatePrintTicket)(HANDLE, IStream *, IStream *, DWORD, IStream *, BSTR *);

    /* wintab32.dll (optional on stock Win11 26100) */
    UINT     (WINAPI *WTInfoW)(UINT, UINT, void *);
    UINT     (WINAPI *WTInfoA)(UINT, UINT, void *);
    BOOL     (WINAPI *WTClose)(void *);
    int      (WINAPI *WTQueueSizeGet)(void *);
} ApiTable;

static ApiTable g_api;
static WCHAR g_tmp_root[MAX_PATH];

#define LOAD_SYM(mod, name) do { \
    if (g_api.mod) g_api.name = (void *)GetProcAddress(g_api.mod, #name); \
} while (0)

static void init_apis(void) {
    g_api.mfplat      = LoadLibraryA("mfplat.dll");
    g_api.mf          = LoadLibraryA("mf.dll");
    g_api.mfreadwrite = LoadLibraryA("mfreadwrite.dll");
    g_api.rtworkq     = LoadLibraryA("rtworkq.dll");
    g_api.hrtfapo     = LoadLibraryA("hrtfapo.dll");
    g_api.msacm32     = LoadLibraryA("msacm32.dll");
    g_api.msvfw32     = LoadLibraryA("msvfw32.dll");
    g_api.winmm       = LoadLibraryA("winmm.dll");
    g_api.ddraw       = LoadLibraryA("ddraw.dll");
    g_api.dx8vb       = LoadLibraryA("dx8vb.dll");
    g_api.dxva2       = LoadLibraryA("dxva2.dll");
    g_api.prntvpt     = LoadLibraryA("prntvpt.dll");
    g_api.wintab32    = LoadLibraryA("wintab32.dll");

    LOAD_SYM(mfplat, MFStartup);
    LOAD_SYM(mfplat, MFShutdown);
    LOAD_SYM(mfplat, MFCreateMemoryBuffer);
    LOAD_SYM(mfplat, MFCreate2DMediaBuffer);
    LOAD_SYM(mfplat, MFCreateMediaBufferFromMediaType);
    LOAD_SYM(mfplat, MFCreateMediaType);
    LOAD_SYM(mfplat, MFCreateSample);
    LOAD_SYM(mfplat, MFCreateAttributes);
    LOAD_SYM(mfplat, MFInitMediaTypeFromWaveFormatEx);
    LOAD_SYM(mfplat, MFCreateWaveFormatExFromMFMediaType);
    LOAD_SYM(mfplat, MFCompareFullToPartialMediaType);
    LOAD_SYM(mfplat, MFGetAttributesAsBlobSize);
    LOAD_SYM(mfplat, MFGetAttributesAsBlob);
    LOAD_SYM(mfplat, MFInitAttributesFromBlob);
    LOAD_SYM(mfplat, MFWrapMediaType);
    LOAD_SYM(mfplat, MFUnwrapMediaType);
    LOAD_SYM(mfplat, MFGetStrideForBitmapInfoHeader);
    LOAD_SYM(mfplat, MFCalculateImageSize);
    LOAD_SYM(mfplat, MFGetPlaneSize);
    LOAD_SYM(mfplat, MFCopyImage);
    LOAD_SYM(mfplat, MFFrameRateToAverageTimePerFrame);
    LOAD_SYM(mfplat, MFAverageTimePerFrameToFrameRate);
    LOAD_SYM(mfplat, MFllMulDiv);
    LOAD_SYM(mfplat, MFMapDXGIFormatToDX9Format);
    LOAD_SYM(mfplat, MFMapDX9FormatToDXGIFormat);
    LOAD_SYM(mfplat, MFCreateMFByteStreamOnStream);
    LOAD_SYM(mfplat, MFTEnumEx);
    LOAD_SYM(mfplat, MFTGetInfo);
    LOAD_SYM(mfplat, MFCreateTransformActivate);

    LOAD_SYM(mf, MFCreateASFContentInfo);
    LOAD_SYM(mf, MFCreateASFProfile);
    LOAD_SYM(mf, MFCreateASFSplitter);

    LOAD_SYM(mfreadwrite, MFCreateSourceReaderFromByteStream);
    LOAD_SYM(mfreadwrite, MFCreateSourceReaderFromURL);
    LOAD_SYM(mfreadwrite, MFCreateSinkWriterFromURL);

    LOAD_SYM(rtworkq, RtwqStartup);
    LOAD_SYM(rtworkq, RtwqShutdown);
    LOAD_SYM(rtworkq, RtwqAllocateWorkQueue);
    LOAD_SYM(rtworkq, RtwqAllocateSerialWorkQueue);
    LOAD_SYM(rtworkq, RtwqCreateAsyncResult);
    LOAD_SYM(rtworkq, RtwqPutWorkItem);
    LOAD_SYM(rtworkq, RtwqScheduleWorkItem);
    LOAD_SYM(rtworkq, RtwqCancelWorkItem);
    LOAD_SYM(rtworkq, RtwqLockWorkQueue);
    LOAD_SYM(rtworkq, RtwqUnlockWorkQueue);
    LOAD_SYM(rtworkq, RtwqSetLongRunning);

    LOAD_SYM(hrtfapo, CreateHrtfApo);
    LOAD_SYM(hrtfapo, CreateHrtfApoWithDatasetType);
    LOAD_SYM(hrtfapo, GetHrtfEngineMinFrameCount);
    LOAD_SYM(hrtfapo, IsHrtfApoAvailable);

    LOAD_SYM(msacm32, acmFormatChooseW);
    LOAD_SYM(msacm32, acmFormatChooseA);
    LOAD_SYM(msacm32, acmFilterChooseW);
    LOAD_SYM(msacm32, acmFilterChooseA);

    LOAD_SYM(msvfw32, ICInfo);
    LOAD_SYM(msvfw32, ICOpen);
    LOAD_SYM(msvfw32, ICClose);
    LOAD_SYM(msvfw32, ICSendMessage);
    LOAD_SYM(msvfw32, ICGetInfo);
    LOAD_SYM(msvfw32, ICCompress);
    LOAD_SYM(msvfw32, ICDecompress);

    LOAD_SYM(winmm, OpenDriver);
    LOAD_SYM(winmm, SendDriverMessage);
    LOAD_SYM(winmm, CloseDriver);
    LOAD_SYM(winmm, GetDriverModuleHandle);
    LOAD_SYM(winmm, DefDriverProc);
    LOAD_SYM(winmm, mmsystemGetVersion);

    LOAD_SYM(ddraw, DirectDrawCreateEx);
    LOAD_SYM(ddraw, DirectDrawCreateClipper);
    LOAD_SYM(ddraw, DirectDrawEnumerateW);
    LOAD_SYM(ddraw, DirectDrawEnumerateExW);
    LOAD_SYM(ddraw, AcquireDDThreadLock);
    LOAD_SYM(ddraw, ReleaseDDThreadLock);

    LOAD_SYM(dx8vb, VB_D3DXVec2Length);
    LOAD_SYM(dx8vb, VB_D3DXVec3Dot);
    LOAD_SYM(dx8vb, VB_D3DXMatrixIsIdentity);
    LOAD_SYM(dx8vb, VB_D3DXMatrixfDeterminant);
    LOAD_SYM(dx8vb, VB_D3DXQuaternionIsIdentity);
    LOAD_SYM(dx8vb, VB_D3DColorRGBA);
    LOAD_SYM(dx8vb, DXCopyMemory);

    LOAD_SYM(dxva2, DXVA2CreateDirect3DDeviceManager9);
    LOAD_SYM(dxva2, DXVA2CreateVideoService);
    LOAD_SYM(dxva2, GetNumberOfPhysicalMonitorsFromHMONITOR);
    LOAD_SYM(dxva2, DestroyPhysicalMonitor);

    LOAD_SYM(prntvpt, PTQuerySchemaVersionSupport);
    LOAD_SYM(prntvpt, PTOpenProvider);
    LOAD_SYM(prntvpt, PTOpenProviderEx);
    LOAD_SYM(prntvpt, PTCloseProvider);
    LOAD_SYM(prntvpt, PTReleaseMemory);
    LOAD_SYM(prntvpt, PTConvertDevModeToPrintTicket);
    LOAD_SYM(prntvpt, PTConvertPrintTicketToDevMode);
    LOAD_SYM(prntvpt, PTGetPrintCapabilities);
    LOAD_SYM(prntvpt, PTMergeAndValidatePrintTicket);

    LOAD_SYM(wintab32, WTInfoW);
    LOAD_SYM(wintab32, WTInfoA);
    LOAD_SYM(wintab32, WTClose);
    LOAD_SYM(wintab32, WTQueueSizeGet);
}

/* ============================================================================
 * Self-Contained Deterministic Seed Blobs (Stage 3A)
 * ============================================================================ */

/* Valid 8 kHz 16-bit mono PCM WAV (44B header + 160B = 10ms) */
static const uint8_t kSeedWav[44 + 160] = {
    'R','I','F','F', 196,0,0,0, 'W','A','V','E',
    'f','m','t',' ', 16,0,0,0,
    1,0, 1,0, 0x40,0x1F,0,0, 0x80,0x3E,0,0, 2,0, 16,0,
    'd','a','t','a', 160,0,0,0,
    0x00,0x00,0x00,0x10,0x00,0x20,0x00,0x30, 0x00,0x20,0x00,0x10,0x00,0x00,0x00,0xF0,
    0x00,0xE0,0x00,0xD0,0x00,0xE0,0x00,0xF0, 0x00,0x00,0x00,0x10,0x00,0x20,0x00,0x30
};

/* Minimal valid ASF Header + File Properties + Stream Properties + Data */
static const uint8_t kSeedAsf[] = {
    /* Header Object (30B + 104B = 134B) */
    0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C,
    134,0,0,0,0,0,0,0, 1,0,0,0, 1,2,
    /* File Properties Object (104B) */
    0xA1,0xDC,0xAB,0x8C,0x47,0xA9,0xCF,0x11,0x8E,0xE4,0x00,0xC0,0x0C,0x20,0x53,0x65,
    104,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    200,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    1,0,0,0,0,0,0,0, 0x80,0x96,0x98,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0, 0,4,0,0, 0,4,0,0, 0x00,0xFA,0,0,
    /* Data Object (66B) */
    0x36,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C,
    66,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    1,0,0,0,0,0,0,0, 1,1,
    1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
};

/* Minimal Cinepak (CVID) 16x16 keyframe header */
static const uint8_t kSeedCvid[48] = {
    0x00, 0x00, 0x00, 0x30, /* flags=0 (keyframe), len=48 */
    0x00, 0x10, 0x00, 0x10, /* w=16, h=16 */
    0x00, 0x01,             /* 1 strip */
    0x10, 0x00, 0x00, 0x26, /* strip id=0x1000, size=38 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, /* rect 0,0,16,16 */
    0x20, 0x00, 0x00, 0x0A, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00, /* V4 codebook */
    0x30, 0x00, 0x00, 0x10, 0,0,0,0, 0,0,0,0, 0,0,0,0
};

/* Minimal Microsoft Video 1 (MSVC) 16x16 frame */
static const uint8_t kSeedMsvc[32] = {
    0x10, 0x80, 0x1F, 0x00, 0xE0, 0x07, 0x00, 0xF8,
    0x10, 0x80, 0xFF, 0x7F, 0x00, 0x00, 0x00, 0x00,
    0x10, 0x80, 0x1F, 0x00, 0xE0, 0x07, 0x00, 0xF8,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* Minimal PrintTicket XML */
static const char kSeedPrintTicketXml[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
    "<psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\" "
    "xmlns:psk=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords\" "
    "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
    "xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" version=\"1\">"
    "<psf:Feature name=\"psk:PageOrientation\"><psf:Option name=\"psk:Portrait\"/></psf:Feature>"
    "<psf:Feature name=\"psk:PageMediaSize\"><psf:Option name=\"psk:NorthAmericaLetter\"/></psf:Feature>"
    "<psf:ParameterInit name=\"psk:JobCopiesAllDocuments\"><psf:Value xsi:type=\"xsd:integer\">1</psf:Value></psf:ParameterInit>"
    "</psf:PrintTicket>";

/* Helper: create a read-ready IStream populated from bytes */
static IStream *make_mem_stream(const void *data, ULONG len) {
    IStream *stm = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) || !stm) return NULL;
    if (data && len > 0) {
        ULONG wr = 0;
        if (FAILED(IStream_Write(stm, data, len, &wr))) {
            IStream_Release(stm);
            return NULL;
        }
        LARGE_INTEGER z = {{0}};
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    }
    return stm;
}

static IMFMediaType *make_pcm_mt(UINT32 rate, UINT32 ch, UINT32 bits) {
    IMFMediaType *mt = NULL;
    if (!g_api.MFCreateMediaType || FAILED(g_api.MFCreateMediaType(&mt)) || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &kMF_MT_MAJOR_TYPE_l, &kMFMediaType_Audio_l);
    IMFMediaType_SetGUID(mt, &kMF_MT_SUBTYPE_l, &kMFAudioFormat_PCM_l);
    IMFMediaType_SetUINT32(mt, &kMF_MT_AUDIO_SAMPLES_PER_SEC_l, rate);
    IMFMediaType_SetUINT32(mt, &kMF_MT_AUDIO_NUM_CHANNELS_l, ch);
    IMFMediaType_SetUINT32(mt, &kMF_MT_AUDIO_BITS_PER_SAMPLE_l, bits);
    UINT32 ba = ch * (bits / 8u);
    IMFMediaType_SetUINT32(mt, &kMF_MT_AUDIO_BLOCK_ALIGN_l, ba);
    IMFMediaType_SetUINT32(mt, &kMF_MT_AUDIO_AVG_BPS_l, rate * ba);
    return mt;
}

static IMFMediaType *make_video_mt(const GUID *sub, UINT32 w, UINT32 h) {
    IMFMediaType *mt = NULL;
    if (!g_api.MFCreateMediaType || FAILED(g_api.MFCreateMediaType(&mt)) || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &kMF_MT_MAJOR_TYPE_l, &kMFMediaType_Video_l);
    IMFMediaType_SetGUID(mt, &kMF_MT_SUBTYPE_l, sub);
    IMFMediaType_SetUINT64(mt, &kMF_MT_FRAME_SIZE_l, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT64(mt, &kMF_MT_FRAME_RATE_l, ((UINT64)30 << 32) | 1);
    IMFMediaType_SetUINT32(mt, &kMF_MT_INTERLACE_MODE_l, MFVideoInterlace_Progressive);
    return mt;
}

/* ============================================================================
 * Minimal RTWQ Async Callback Object (for rtworkq pool)
 * ============================================================================ */

typedef struct {
    IRtwqAsyncCallback iface;
    volatile LONG ref;
    HANDLE ev;
    volatile LONG calls;
} RtwqCb;

static HRESULT WINAPI rtwq_cb_qi(IRtwqAsyncCallback *t, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown_l) || IsEqualGUID(iid, &kIID_IRtwqAsyncCallback_l)) {
        *out = t;
        InterlockedIncrement(&((RtwqCb *)t)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rtwq_cb_addref(IRtwqAsyncCallback *t) {
    return (ULONG)InterlockedIncrement(&((RtwqCb *)t)->ref);
}
static ULONG WINAPI rtwq_cb_release(IRtwqAsyncCallback *t) {
    return (ULONG)InterlockedDecrement(&((RtwqCb *)t)->ref);
}
static HRESULT WINAPI rtwq_cb_getparams(IRtwqAsyncCallback *t, DWORD *flags, DWORD *q) {
    (void)t;
    if (flags) *flags = 0;
    if (q) *q = 0;
    return E_NOTIMPL;
}
static HRESULT WINAPI rtwq_cb_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *res) {
    (void)res;
    RtwqCb *c = (RtwqCb *)t;
    InterlockedIncrement(&c->calls);
    if (c->ev) SetEvent(c->ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl kRtwqCbVtbl = {
    rtwq_cb_qi, rtwq_cb_addref, rtwq_cb_release, rtwq_cb_getparams, rtwq_cb_invoke
};

static void wait_ref_drop(volatile LONG *ref, LONG target) {
    for (int i = 0; i < 2000 && InterlockedCompareExchange(ref, 0, 0) > target; i++)
        Sleep(1);
}

/* ============================================================================
 * POOL 1: mf_rw (mfbuffer, mfformat, mfreader, mfwriter, mftransform,
 *                mf_ext_asf, mf_video_classes, rtworkq)
 * ============================================================================ */

static void mf_rw_stage1(sf_config_t *cfg) {
    const char *P = "mf_rw";
    uint32_t step = 0;
    DWORD seh = 0;

    /* 1. mfbuffer: MFCreateMemoryBuffer / MFCreate2DMediaBuffer / MFCreateMediaBufferFromMediaType */
    if (g_api.MFCreateMemoryBuffer && g_api.MFCreate2DMediaBuffer && g_api.MFCreateMediaBufferFromMediaType) {
        HRESULT hr = E_FAIL;
        seh = 0;
        SF_TRY { hr = g_api.MFCreateMemoryBuffer(64, NULL); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mf_membuf_null", hr, 0, "seh=0x%08lx", (unsigned long)seh);

        IMFMediaBuffer *b = NULL;
        hr = g_api.MFCreateMemoryBuffer(0, &b);
        DWORD mx = 0, cur = 0;
        if (SUCCEEDED(hr) && b) {
            IMFMediaBuffer_GetMaxLength(b, &mx);
            IMFMediaBuffer_GetCurrentLength(b, &cur);
            IMFMediaBuffer_Release(b);
        }
        sf_log_step(cfg, P, 0, step++, "mf_membuf_zero", hr, 0, "mx=%lu,cur=%lu", (unsigned long)mx, (unsigned long)cur);

        hr = E_FAIL; seh = 0;
        SF_TRY { hr = g_api.MFCreate2DMediaBuffer(4, 4, D3DFMT_X8R8G8B8, FALSE, NULL); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mf_2dbuf_null", hr, 0, "seh=0x%08lx", (unsigned long)seh);

        b = NULL;
        hr = g_api.MFCreate2DMediaBuffer(4, 4, MAKEFOURCC('Z','Z','Z','Z'), FALSE, &b);
        if (b) IMFMediaBuffer_Release(b);
        sf_log_step(cfg, P, 0, step++, "mf_2dbuf_badfcc", hr, 0, "ok=%d", b != NULL);

        b = NULL;
        hr = g_api.MFCreate2DMediaBuffer(4, 4, MAKEFOURCC('N','V','1','2'), TRUE, &b);
        if (b) IMFMediaBuffer_Release(b);
        sf_log_step(cfg, P, 0, step++, "mf_2dbuf_nv12_bu", hr, 0, "ok=%d", b != NULL);

        b = NULL;
        hr = g_api.MFCreate2DMediaBuffer(8, 4, D3DFMT_X8R8G8B8, FALSE, &b);
        DWORD clen = 0;
        if (SUCCEEDED(hr) && b) {
            IMF2DBuffer2 *b2 = NULL;
            if (SUCCEEDED(IMFMediaBuffer_QueryInterface(b, &kIID_IMF2DBuffer2_l, (void **)&b2)) && b2) {
                IMF2DBuffer2_GetContiguousLength(b2, &clen);
                IMF2DBuffer2_Release(b2);
            }
            IMFMediaBuffer_Release(b);
        }
        sf_log_step(cfg, P, 0, step++, "mf_2dbuf_rgb32", hr, 0, "clen=%lu", (unsigned long)clen);

        hr = E_FAIL; seh = 0;
        SF_TRY { hr = g_api.MFCreateMediaBufferFromMediaType(NULL, 0, 0, 0, &b); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mf_buf_from_mt_null", hr, 0, "seh=0x%08lx", (unsigned long)seh);

        IMFMediaType *amt = make_pcm_mt(16000, 1, 16);
        b = NULL; mx = 0;
        hr = amt ? g_api.MFCreateMediaBufferFromMediaType(amt, 100000LL, 0, 0, &b) : E_FAIL;
        if (SUCCEEDED(hr) && b) { IMFMediaBuffer_GetMaxLength(b, &mx); IMFMediaBuffer_Release(b); }
        if (amt) IMFMediaType_Release(amt);
        sf_log_step(cfg, P, 0, step++, "mf_buf_from_mt_pcm", hr, 0, "mx=%lu", (unsigned long)mx);
    } else {
        for (int i = 0; i < 8; i++) sf_log_step(cfg, P, 0, step++, "mf_buf_skip", 0, 0, "skip=1");
    }

    /* 2. mfformat: WaveFormatEx / CompareFullToPartial / Blob / Wrap / Image / FrameRate / llMulDiv / DXGI-DX9 */
    if (g_api.MFCreateMediaType && g_api.MFCreateAttributes &&
        g_api.MFInitMediaTypeFromWaveFormatEx && g_api.MFCreateWaveFormatExFromMFMediaType &&
        g_api.MFCompareFullToPartialMediaType && g_api.MFGetAttributesAsBlobSize &&
        g_api.MFGetAttributesAsBlob && g_api.MFInitAttributesFromBlob &&
        g_api.MFWrapMediaType && g_api.MFUnwrapMediaType &&
        g_api.MFGetStrideForBitmapInfoHeader && g_api.MFCalculateImageSize &&
        g_api.MFGetPlaneSize && g_api.MFCopyImage &&
        g_api.MFFrameRateToAverageTimePerFrame && g_api.MFAverageTimePerFrameToFrameRate &&
        g_api.MFllMulDiv && g_api.MFMapDXGIFormatToDX9Format && g_api.MFMapDX9FormatToDXGIFormat) {
        WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
        IMFMediaType *mt = NULL, *part = NULL, *wrap = NULL, *unw = NULL;
        HRESULT hrmt = g_api.MFCreateMediaType(&mt);
        HRESULT hr1 = (SUCCEEDED(hrmt) && mt) ? g_api.MFInitMediaTypeFromWaveFormatEx(mt, &wfx, sizeof(wfx)) : hrmt;
        WAVEFORMATEX *wout = NULL; UINT32 wsz = 0;
        HRESULT hr2 = (SUCCEEDED(hr1) && mt) ? g_api.MFCreateWaveFormatExFromMFMediaType(mt, &wout, &wsz, 0) : E_FAIL;
        uint64_t wh = (SUCCEEDED(hr2) && wout && wsz >= sizeof(WAVEFORMATEX)) ? sf_hash_bytes(wout, sizeof(WAVEFORMATEX)) : 0;
        if (wout) CoTaskMemFree(wout);
        sf_log_step(cfg, P, 0, step++, "mf_wfx_roundtrip", hr1 | hr2, 0, "wsz=%u,h=%016llx", (unsigned)wsz, (unsigned long long)wh);

        /* NULL probes under SF_TRY */
        HRESULT hrn = E_FAIL; seh = 0;
        SF_TRY { hrn = g_api.MFInitMediaTypeFromWaveFormatEx(mt, NULL, 0); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mf_wfx_init_null", hrn, 0, "seh=0x%08lx", (unsigned long)seh);

        /* CompareFullToPartial */
        g_api.MFCreateMediaType(&part);
        BOOL cmp1 = FALSE, cmp2 = FALSE;
        if (mt && part) {
            IMFMediaType_SetGUID(part, &kMF_MT_MAJOR_TYPE_l, &kMFMediaType_Audio_l);
            cmp1 = g_api.MFCompareFullToPartialMediaType(mt, part);
            IMFMediaType_SetGUID(part, &kMF_MT_SUBTYPE_l, &kMFAudioFormat_Float_l);
            cmp2 = g_api.MFCompareFullToPartialMediaType(mt, part);
        }
        sf_log_step(cfg, P, 0, step++, "mf_cmp_partial", cmp1, 0, "c2=%d", (int)cmp2);

        /* Attributes blob roundtrip */
        UINT32 bsz = 0;
        HRESULT hrb = mt ? g_api.MFGetAttributesAsBlobSize((IMFAttributes *)mt, &bsz) : E_FAIL;
        HRESULT hri = E_FAIL;
        if (SUCCEEDED(hrb) && mt && bsz > 0 && bsz <= 4096) {
            uint8_t *ab = (uint8_t *)calloc(1, bsz);
            IMFAttributes *dst = NULL;
            if (ab && SUCCEEDED(g_api.MFGetAttributesAsBlob((IMFAttributes *)mt, ab, bsz)) &&
                SUCCEEDED(g_api.MFCreateAttributes(&dst, 4)) && dst) {
                hri = g_api.MFInitAttributesFromBlob(dst, ab, bsz);
                IMFAttributes_Release(dst);
            }
            free(ab);
        }
        sf_log_step(cfg, P, 0, step++, "mf_attr_blob_rt", hrb, 0, "init=0x%08lx,ok=%d", (unsigned long)hri, bsz > 0);

        /* Wrap / Unwrap MediaType */
        HRESULT hrw = mt ? g_api.MFWrapMediaType(mt, &kMFMediaType_Audio_l, &kMFAudioFormat_PCM_l, &wrap) : E_FAIL;
        HRESULT hru = (SUCCEEDED(hrw) && wrap) ? g_api.MFUnwrapMediaType(wrap, &unw) : E_FAIL;
        if (unw) IMFMediaType_Release(unw);
        if (wrap) IMFMediaType_Release(wrap);
        sf_log_step(cfg, P, 0, step++, "mf_wrap_unwrap", hrw, 0, "unw=0x%08lx", (unsigned long)hru);

        /* Stride / ImageSize / PlaneSize / CopyImage */
        LONG stride = 0;
        HRESULT hrs = g_api.MFGetStrideForBitmapInfoHeader(MAKEFOURCC('N','V','1','2'), 320, &stride);
        UINT32 isz = 0;
        HRESULT hris = g_api.MFCalculateImageSize(&kMFVideoFormat_NV12_l, 320, 240, &isz);
        DWORD psz = 0;
        HRESULT hrp = g_api.MFGetPlaneSize(MAKEFOURCC('N','V','1','2'), 320, 240, &psz);
        uint8_t src_px[64], dst_px[64];
        for (int i = 0; i < 64; i++) src_px[i] = (uint8_t)(i * 3 + 1);
        memset(dst_px, 0, sizeof(dst_px));
        HRESULT hrc = g_api.MFCopyImage(dst_px, 16, src_px, 16, 16, 4);
        sf_log_step(cfg, P, 0, step++, "mf_img_math", hrs | hris | hrp | hrc, 0,
                    "st=%ld,isz=%u,psz=%lu,h=%016llx", (long)stride, (unsigned)isz, (unsigned long)psz,
                    (unsigned long long)sf_hash_bytes(dst_px, 64));

        /* FrameRate / llMulDiv / DXGI<->DX9 */
        UINT64 avg = 0; UINT32 rn = 0, rd = 0;
        HRESULT hrfr1 = g_api.MFFrameRateToAverageTimePerFrame(30, 1, &avg);
        HRESULT hrfr2 = g_api.MFAverageTimePerFrameToFrameRate(avg, &rn, &rd);
        LONGLONG md = g_api.MFllMulDiv(10000000LL, 30000LL, 1001LL, 0LL);
        DWORD d9 = g_api.MFMapDXGIFormatToDX9Format(87 /* DXGI_FORMAT_B8G8R8A8_UNORM */);
        DWORD dg = g_api.MFMapDX9FormatToDXGIFormat(21 /* D3DFMT_A8R8G8B8 */);
        sf_log_step(cfg, P, 0, step++, "mf_rate_dxgi", hrfr1 | hrfr2, 0,
                    "avg=%llu,r=%u/%u,md=%lld,d9=%lu,dg=%lu",
                    (unsigned long long)avg, (unsigned)rn, (unsigned)rd, (long long)md,
                    (unsigned long)d9, (unsigned long)dg);

        if (part) IMFMediaType_Release(part);
        if (mt) IMFMediaType_Release(mt);
    } else {
        for (int i = 0; i < 7; i++) sf_log_step(cfg, P, 0, step++, "mf_fmt_skip", 0, 0, "skip=1");
    }

    /* 3. mfreader / mfwriter: boundary probes + PCM WAV byte-stream read + SinkWriter URL probe */
    if (g_api.MFCreateSourceReaderFromByteStream && g_api.MFCreateSourceReaderFromURL &&
        g_api.MFCreateSinkWriterFromURL && g_api.MFCreateMFByteStreamOnStream &&
        g_api.MFCreateSample && g_api.MFCreateMemoryBuffer && g_api.MFCreateMediaType) {
        IMFSourceReader *sr = NULL;
        HRESULT hr = E_FAIL; seh = 0;
        SF_TRY { hr = g_api.MFCreateSourceReaderFromByteStream(NULL, NULL, &sr); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mf_sr_null_bs", hr, 0, "seh=0x%08lx", (unsigned long)seh);

        hr = E_FAIL; seh = 0;
        SF_TRY { hr = g_api.MFCreateSourceReaderFromURL(L"C:\\nonexistent_p8r8_1440.wav", NULL, &sr); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mf_sr_bad_url", FAILED(hr) ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);

        /* Valid WAV from in-memory IStream -> IMFByteStream -> IMFSourceReader */
        IStream *wstm = make_mem_stream(kSeedWav, (ULONG)sizeof(kSeedWav));
        IMFByteStream *bs = NULL;
        int got_sample = 0;
        hr = wstm ? g_api.MFCreateMFByteStreamOnStream(wstm, &bs) : E_FAIL;
        if (SUCCEEDED(hr) && bs) {
            hr = g_api.MFCreateSourceReaderFromByteStream(bs, NULL, &sr);
            if (SUCCEEDED(hr) && sr) {
                DWORD sidx = 0, sflags = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
                HRESULT rhr = IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM,
                                                         0, &sidx, &sflags, &ts, &smp);
                if (SUCCEEDED(rhr) && smp) {
                    got_sample = 1;
                    IMFSample_Release(smp);
                }
                IMFSourceReader_Release(sr);
            }
            IMFByteStream_Release(bs);
        }
        if (wstm) IStream_Release(wstm);
        sf_log_step(cfg, P, 0, step++, "mf_sr_wav_bs", SUCCEEDED(hr) ? 1 : 0, 0, "smp=%d", got_sample);

        /* SinkWriter boundary probes */
        IMFSinkWriter *sw = NULL;
        hr = E_FAIL; seh = 0;
        SF_TRY { hr = g_api.MFCreateSinkWriterFromURL(NULL, NULL, NULL, &sw); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mf_sw_null", hr, 0, "seh=0x%08lx", (unsigned long)seh);

        hr = E_FAIL; seh = 0;
        SF_TRY { hr = g_api.MFCreateSinkWriterFromURL(L"bad_ext.zzz", NULL, NULL, &sw); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mf_sw_bad_ext", FAILED(hr) ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);

        /* SinkWriter WAV write roundtrip (temp dir) */
        WCHAR wav_path[MAX_PATH];
        _snwprintf(wav_path, MAX_PATH, L"%ls\\p8r8_sw.wav", g_tmp_root);
        sw = NULL;
        hr = g_api.MFCreateSinkWriterFromURL(wav_path, NULL, NULL, &sw);
        int wrote_ok = 0;
        if (SUCCEEDED(hr) && sw) {
            IMFMediaType *mt = make_pcm_mt(8000, 1, 16);
            DWORD st_idx = 0;
            if (mt && SUCCEEDED(IMFSinkWriter_AddStream(sw, mt, &st_idx)) &&
                SUCCEEDED(IMFSinkWriter_SetInputMediaType(sw, st_idx, mt, NULL)) &&
                SUCCEEDED(IMFSinkWriter_BeginWriting(sw))) {
                IMFSample *smp = NULL; IMFMediaBuffer *mb = NULL;
                if (SUCCEEDED(g_api.MFCreateSample(&smp)) && SUCCEEDED(g_api.MFCreateMemoryBuffer(160, &mb))) {
                    BYTE *p = NULL;
                    if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, NULL)) && p) {
                        memset(p, 0x11, 160);
                        IMFMediaBuffer_Unlock(mb);
                        IMFMediaBuffer_SetCurrentLength(mb, 160);
                        IMFSample_AddBuffer(smp, mb);
                        IMFSample_SetSampleTime(smp, 0);
                        IMFSample_SetSampleDuration(smp, 100000LL);
                        if (SUCCEEDED(IMFSinkWriter_WriteSample(sw, st_idx, smp)) &&
                            SUCCEEDED(IMFSinkWriter_Finalize(sw)))
                            wrote_ok = 1;
                    }
                }
                if (mb) IMFMediaBuffer_Release(mb);
                if (smp) IMFSample_Release(smp);
            }
            if (mt) IMFMediaType_Release(mt);
            IMFSinkWriter_Release(sw);
        }
        DeleteFileW(wav_path);
        if (SUCCEEDED(hr)) {
            sf_log_step(cfg, P, 0, step++, "mf_sw_wav_rt", 1, 0, "w=%d", wrote_ok);
        } else {
            /* Win11 26100 MF and some 32-bit FFmpeg builds lack a WAV SinkWriter muxer */
            sf_log_step(cfg, P, 0, step++, "mf_sw_wav_rt", 0, 0, "skip=1");
        }
    } else {
        for (int i = 0; i < 6; i++) sf_log_step(cfg, P, 0, step++, "mf_rw_skip", 0, 0, "skip=1");
    }

    /* 4. mftransform + mf_ext_asf + mf_video_classes */
    {
        /* MFTEnumEx / MFTGetInfo / MFCreateTransformActivate */
        if (g_api.MFTEnumEx && g_api.MFTGetInfo && g_api.MFCreateTransformActivate) {
            IMFActivate **acts = NULL; UINT32 cnt = 0;
            HRESULT hr = g_api.MFTEnumEx(kMFT_CATEGORY_AUDIO_EFFECT_l, 0x00000001u /* MFT_ENUM_FLAG_SYNCMFT */,
                                         NULL, NULL, &acts, &cnt);
            if (SUCCEEDED(hr) && acts) {
                for (UINT32 i = 0; i < cnt; i++) if (acts[i]) IMFActivate_Release(acts[i]);
                CoTaskMemFree(acts);
            }
            LPWSTR mname = NULL; MFT_REGISTER_TYPE_INFO *in_t = NULL, *out_t = NULL;
            UINT32 nin = 0, nout = 0;
            HRESULT hri = g_api.MFTGetInfo(kCLSID_CResamplerMediaObject_l, &mname, &in_t, &nin, &out_t, &nout, NULL);
            if (mname) CoTaskMemFree(mname);
            if (in_t) CoTaskMemFree(in_t);
            if (out_t) CoTaskMemFree(out_t);
            IMFActivate *ta = NULL;
            HRESULT hra = g_api.MFCreateTransformActivate(&ta);
            if (ta) IMFActivate_Release(ta);
            sf_log_step(cfg, P, 0, step++, "mf_mft_enum_info", SUCCEEDED(hr) ? 1 : 0, 0,
                        "any=%d,gi=%d,act=%d", cnt > 0, SUCCEEDED(hri) ? 1 : 0, SUCCEEDED(hra) ? 1 : 0);
        } else {
            sf_log_step(cfg, P, 0, step++, "mf_mft_enum_info", 0, 0, "skip=1");
        }

        /* CLSID_CResamplerMediaObject & CLSID_CColorConvertDMO COM IMFTransform probes */
        static const GUID *const kMftClsids[2] = { &kCLSID_CResamplerMediaObject_l, &kCLSID_CColorConvertDMO_l };
        for (int i = 0; i < 2; i++) {
            IMFTransform *mft = NULL;
            HRESULT hr = CoCreateInstance(kMftClsids[i], NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform_l, (void **)&mft);
            DWORD nin = 0, nout = 0;
            HRESULT hrc = E_FAIL;
            if (SUCCEEDED(hr) && mft) {
                hrc = IMFTransform_GetStreamCount(mft, &nin, &nout);
                IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0);
                IMFTransform_Release(mft);
            }
            sf_log_step(cfg, P, 0, step++, i == 0 ? "mft_resampler_s1" : "mft_colorconv_s1",
                        SUCCEEDED(hr) ? 1 : 0, 0, "sc=0x%08lx,in=%lu,out=%lu",
                        (unsigned long)hrc, (unsigned long)nin, (unsigned long)nout);
        }

        /* mf_ext_asf: MFCreateASFContentInfo / Profile / Splitter */
        if (g_api.MFCreateASFContentInfo && g_api.MFCreateASFProfile && g_api.MFCreateASFSplitter) {
            IMFASFContentInfo *ci = NULL;
            HRESULT hr = E_FAIL; seh = 0;
            SF_TRY { hr = g_api.MFCreateASFContentInfo(NULL); } SF_CATCH(seh) {} SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "mf_asf_ci_null", hr, 0, "seh=0x%08lx", (unsigned long)seh);

            hr = g_api.MFCreateASFContentInfo(&ci);
            QWORD hsz = 0; HRESULT hrgs = E_FAIL;
            if (SUCCEEDED(hr) && ci && g_api.MFCreateMemoryBuffer) {
                IMFMediaBuffer *mb = NULL;
                if (SUCCEEDED(g_api.MFCreateMemoryBuffer((DWORD)sizeof(kSeedAsf), &mb)) && mb) {
                    BYTE *p = NULL;
                    if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, NULL)) && p) {
                        memcpy(p, kSeedAsf, sizeof(kSeedAsf));
                        IMFMediaBuffer_Unlock(mb);
                        IMFMediaBuffer_SetCurrentLength(mb, (DWORD)sizeof(kSeedAsf));
                        hrgs = IMFASFContentInfo_GetHeaderSize(ci, mb, &hsz);
                    }
                    IMFMediaBuffer_Release(mb);
                }
                IMFASFContentInfo_Release(ci);
            }
            IMFASFProfile *prof = NULL;
            HRESULT hrp = g_api.MFCreateASFProfile(&prof);
            DWORD sc = 0;
            if (SUCCEEDED(hrp) && prof) {
                IMFASFProfile_GetStreamCount(prof, &sc);
                IMFASFProfile_Release(prof);
            }
            IMFASFSplitter *spl = NULL;
            HRESULT hrs = g_api.MFCreateASFSplitter(&spl);
            if (spl) IMFASFSplitter_Release(spl);
            sf_log_step(cfg, P, 0, step++, "mf_asf_objs", hr | hrp | hrs, 0,
                        "gs=0x%08lx,hsz=%llu,sc=%lu", (unsigned long)hrgs, (unsigned long long)hsz, (unsigned long)sc);
        } else {
            sf_log_step(cfg, P, 0, step++, "mf_asf_ci_null", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, step++, "mf_asf_objs", 0, 0, "skip=1");
        }

        /* mf_video_classes: CLSID_MFReadWriteClassFactory + scheme/bytestream plugins */
        {
            IMFReadWriteClassFactory *rwcf = NULL;
            HRESULT hr = CoCreateInstance(&kCLSID_MFReadWriteClassFact_l, NULL, CLSCTX_INPROC_SERVER,
                                          &kIID_IMFReadWriteClassFact_l, (void **)&rwcf);
            HRESULT hru = E_FAIL; seh = 0;
            if (SUCCEEDED(hr) && rwcf) {
                void *obj = NULL;
                SF_TRY {
                    hru = IMFReadWriteClassFactory_CreateInstanceFromURL(rwcf, &kCLSID_MFSourceReader_l,
                                                                         NULL, NULL, &kIID_IUnknown_l, &obj);
                } SF_CATCH(seh) {} SF_TRY_END;
                if (obj) IUnknown_Release((IUnknown *)obj);
                IMFReadWriteClassFactory_Release(rwcf);
            }
            static const GUID *const kPlugs[3] = {
                &kCLSID_FileSchemePlugin_l, &kCLSID_WAVByteStreamPlugin_l, &kCLSID_AsfByteStreamPlugin_l
            };
            int pmask = 0;
            for (int i = 0; i < 3; i++) {
                IUnknown *u = NULL;
                if (SUCCEEDED(CoCreateInstance(kPlugs[i], NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown_l, (void **)&u)) && u) {
                    pmask |= (1 << i);
                    IUnknown_Release(u);
                }
            }
            sf_log_step(cfg, P, 0, step++, "mf_vid_classes", SUCCEEDED(hr) ? 1 : 0, 0,
                        "url_fail=%d,pm=0x%x,seh=0x%08lx", FAILED(hru) ? 1 : 0, pmask, (unsigned long)seh);
        }
    }

    /* 5. rtworkq: Startup / AllocateWorkQueue / PutWorkItem / Schedule / Cancel / Unlock / Shutdown */
    if (g_api.RtwqStartup && g_api.RtwqShutdown && g_api.RtwqAllocateWorkQueue &&
        g_api.RtwqAllocateSerialWorkQueue && g_api.RtwqCreateAsyncResult &&
        g_api.RtwqPutWorkItem && g_api.RtwqScheduleWorkItem && g_api.RtwqCancelWorkItem &&
        g_api.RtwqLockWorkQueue && g_api.RtwqUnlockWorkQueue && g_api.RtwqSetLongRunning) {
        HRESULT hr_up = g_api.RtwqStartup();
        DWORD qid = 0, sqid = 0;
        HRESULT hr_null = E_FAIL; seh = 0;
        SF_TRY { hr_null = g_api.RtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, NULL); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "rtwq_alloc_null", hr_null, 0, "seh=0x%08lx", (unsigned long)seh);

        HRESULT hr_q = g_api.RtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &qid);
        HRESULT hr_sq = SUCCEEDED(hr_q) ? g_api.RtwqAllocateSerialWorkQueue(qid, &sqid) : E_FAIL;
        HRESULT hr_lr = SUCCEEDED(hr_q) ? g_api.RtwqSetLongRunning(qid, TRUE) : E_FAIL;

        RtwqCb cb = { { &kRtwqCbVtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
        IRtwqAsyncResult *ar = NULL;
        HRESULT hr_ar = g_api.RtwqCreateAsyncResult(NULL, &cb.iface, NULL, &ar);
        HRESULT hr_put = (SUCCEEDED(hr_q) && SUCCEEDED(hr_ar) && ar) ? g_api.RtwqPutWorkItem(qid, 0, ar) : E_FAIL;
        int signaled = 0;
        if (SUCCEEDED(hr_put) && cb.ev) {
            signaled = (WaitForSingleObject(cb.ev, 2000) == WAIT_OBJECT_0) ? 1 : 0;
        }
        /* Schedule far-future work item & immediately cancel it */
        RTWQWORKITEM_KEY skey = 0;
        HRESULT hr_sch = (SUCCEEDED(hr_ar) && ar) ? g_api.RtwqScheduleWorkItem(ar, -5000LL, &skey) : E_FAIL;
        HRESULT hr_can = SUCCEEDED(hr_sch) ? g_api.RtwqCancelWorkItem(skey) : E_FAIL;

        if (ar) IRtwqAsyncResult_Release(ar);
        if (SUCCEEDED(hr_sq)) g_api.RtwqUnlockWorkQueue(sqid);
        if (SUCCEEDED(hr_q)) g_api.RtwqUnlockWorkQueue(qid);
        /* Shutdown before draining stack cb/event so no worker can fire after close */
        HRESULT hr_dn = SUCCEEDED(hr_up) ? g_api.RtwqShutdown() : S_OK;
        wait_ref_drop(&cb.ref, 1);
        if (cb.ev) CloseHandle(cb.ev);
        sf_log_step(cfg, P, 0, step++, "rtwq_lifecycle", hr_up | hr_q | hr_sq | hr_ar | hr_put | hr_dn, 0,
                    "sig=%d,lr=%d,sch=%d,can=%d", signaled, SUCCEEDED(hr_lr) ? 1 : 0,
                    SUCCEEDED(hr_sch) ? 1 : 0, SUCCEEDED(hr_can) ? 1 : 0);
    } else {
        sf_log_step(cfg, P, 0, step++, "rtwq_alloc_null", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, step++, "rtwq_lifecycle", 0, 0, "skip=1");
    }
}

static void mf_rw_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "mf_rw";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x11110008ULL);

    IMFMediaBuffer *bufs[4] = {0};
    IMFMediaType   *mts[4]  = {0};
    IMFTransform   *mfts[2] = {0};
    DWORD           qids[2] = {0};
    int             qvalid[2] = {0};
    int             rtwq_up = 0;

    if (g_api.RtwqStartup && SUCCEEDED(g_api.RtwqStartup())) rtwq_up = 1;

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 8u;
        uint32_t slot = sf_rng_u32(&rng) & 3u;
        uint32_t arg = sf_rng_u32(&rng);
        sf_set_ctx(cfg, P, seed, step, "mf_s2");

        if (op == 0) {
            if (g_api.MFCreateMemoryBuffer && g_api.MFCreate2DMediaBuffer) {
                if (bufs[slot]) { IMFMediaBuffer_Release(bufs[slot]); bufs[slot] = NULL; }
                HRESULT hr;
                if (arg & 1u) {
                    DWORD sz = 16u + (arg % 512u);
                    hr = g_api.MFCreateMemoryBuffer(sz, &bufs[slot]);
                } else {
                    DWORD w = 4u + ((arg >> 2) % 4u) * 4u;
                    DWORD h = 4u + ((arg >> 5) % 4u) * 4u;
                    hr = g_api.MFCreate2DMediaBuffer(w, h, (arg & 2u) ? D3DFMT_X8R8G8B8 : MAKEFOURCC('N','V','1','2'),
                                                     FALSE, &bufs[slot]);
                }
                sf_log_step(cfg, P, seed, step, "buf_new", hr, 0, "ok=%d", bufs[slot] != NULL);
            } else {
                sf_log_step(cfg, P, seed, step, "buf_new", 0, 0, "skip=1");
            }
        } else if (op == 1) {
            HRESULT hr = S_FALSE; uint64_t h = 0;
            if (bufs[slot]) {
                BYTE *p = NULL; DWORD mx = 0, cur = 0;
                hr = IMFMediaBuffer_Lock(bufs[slot], &p, &mx, &cur);
                if (SUCCEEDED(hr) && p) {
                    DWORD wlen = mx < 32u ? mx : 32u;
                    for (DWORD i = 0; i < wlen; i++) p[i] = (BYTE)((arg + i) & 0xFFu);
                    h = sf_hash_bytes(p, wlen);
                    IMFMediaBuffer_Unlock(bufs[slot]);
                    IMFMediaBuffer_SetCurrentLength(bufs[slot], wlen);
                }
            }
            sf_log_step(cfg, P, seed, step, "buf_rw", hr, 0, "h=%016llx", (unsigned long long)h);
        } else if (op == 2) {
            if (g_api.MFCreateMediaType) {
                if (mts[slot]) { IMFMediaType_Release(mts[slot]); mts[slot] = NULL; }
                mts[slot] = (arg & 1u)
                    ? make_pcm_mt((arg & 2u) ? 44100u : 16000u, (arg & 4u) ? 2u : 1u, 16u)
                    : make_video_mt((arg & 2u) ? &kMFVideoFormat_RGB32_l : &kMFVideoFormat_NV12_l, 16u, 16u);
                sf_log_step(cfg, P, seed, step, "mt_new", mts[slot] ? S_OK : E_FAIL, 0, "a=%u", arg & 1u);
            } else {
                sf_log_step(cfg, P, seed, step, "mt_new", 0, 0, "skip=1");
            }
        } else if (op == 3) {
            if (g_api.MFCompareFullToPartialMediaType) {
                uint32_t s2 = arg & 3u;
                int eq = -1;
                if (mts[slot] && mts[s2])
                    eq = g_api.MFCompareFullToPartialMediaType(mts[slot], mts[s2]) ? 1 : 0;
                sf_log_step(cfg, P, seed, step, "mt_cmp", eq, 0, "");
            } else {
                sf_log_step(cfg, P, seed, step, "mt_cmp", 0, 0, "skip=1");
            }
        } else if (op == 4) {
            uint32_t ms = slot & 1u;
            if (!mfts[ms]) {
                const GUID *clsid = (ms == 0) ? &kCLSID_CResamplerMediaObject_l : &kCLSID_CColorConvertDMO_l;
                HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform_l, (void **)&mfts[ms]);
                sf_log_step(cfg, P, seed, step, "mft_new", SUCCEEDED(hr) ? 1 : 0, 0, "k=%u", ms);
            } else {
                HRESULT hr = IMFTransform_ProcessMessage(mfts[ms], (arg & 1u) ? MFT_MESSAGE_COMMAND_FLUSH : MFT_MESSAGE_COMMAND_DRAIN, 0);
                sf_log_step(cfg, P, seed, step, "mft_msg", SUCCEEDED(hr) ? 1 : 0, 0, "k=%u", ms);
            }
        } else if (op == 5) {
            uint32_t ms = slot & 1u;
            if (mfts[ms]) {
                IMFMediaType *mt = (ms == 0) ? make_pcm_mt(44100, 2, 16) : make_video_mt(&kMFVideoFormat_RGB32_l, 16, 16);
                HRESULT hri = mt ? IMFTransform_SetInputType(mfts[ms], 0, mt, 0) : E_FAIL;
                if (mt) IMFMediaType_Release(mt);
                sf_log_step(cfg, P, seed, step, "mft_setin", SUCCEEDED(hri) ? 1 : 0, 0, "k=%u", ms);
            } else {
                sf_log_step(cfg, P, seed, step, "mft_setin", -1, 0, "k=%u", ms);
            }
        } else if (op == 6) {
            if (rtwq_up && g_api.RtwqAllocateWorkQueue && g_api.RtwqLockWorkQueue && g_api.RtwqUnlockWorkQueue) {
                uint32_t qs = slot & 1u;
                HRESULT hr = S_FALSE;
                if (!qvalid[qs]) {
                    hr = g_api.RtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &qids[qs]);
                    if (SUCCEEDED(hr)) qvalid[qs] = 1;
                } else if (arg & 1u) {
                    hr = g_api.RtwqLockWorkQueue(qids[qs]);
                    if (SUCCEEDED(hr)) g_api.RtwqUnlockWorkQueue(qids[qs]);
                } else {
                    hr = g_api.RtwqUnlockWorkQueue(qids[qs]);
                    qvalid[qs] = 0;
                    qids[qs] = 0;
                }
                sf_log_step(cfg, P, seed, step, "rtwq_op", SUCCEEDED(hr) ? 1 : 0, 0, "v=%d", qvalid[qs]);
            } else {
                sf_log_step(cfg, P, seed, step, "rtwq_op", 0, 0, "skip=1");
            }
        } else {
            /* Release a random slot */
            int did = 0;
            if (bufs[slot]) { IMFMediaBuffer_Release(bufs[slot]); bufs[slot] = NULL; did = 1; }
            else if (mts[slot]) { IMFMediaType_Release(mts[slot]); mts[slot] = NULL; did = 2; }
            sf_log_step(cfg, P, seed, step, "mf_rel", did, 0, "");
        }
    }

    for (int i = 0; i < 4; i++) {
        if (bufs[i]) IMFMediaBuffer_Release(bufs[i]);
        if (mts[i]) IMFMediaType_Release(mts[i]);
    }
    for (int i = 0; i < 2; i++) {
        if (mfts[i]) IMFTransform_Release(mfts[i]);
        if (qvalid[i] && g_api.RtwqUnlockWorkQueue) g_api.RtwqUnlockWorkQueue(qids[i]);
    }
    if (rtwq_up && g_api.RtwqShutdown) g_api.RtwqShutdown();
}

static void mf_rw_stage3a(sf_config_t *cfg) {
    const char *P = "mf_rw";
    uint32_t step = 5000;

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A110008ULL);

        /* 1. Mutated WAV blob -> MFCreateSourceReaderFromByteStream */
        {
            uint8_t buf[512];
            memset(buf, 0, sizeof(buf));
            memcpy(buf, kSeedWav, sizeof(kSeedWav));
            size_t mlen = sf_mutate_blob(&rng, buf, sizeof(kSeedWav), 384);
            if (g_api.MFCreateMFByteStreamOnStream && g_api.MFCreateSourceReaderFromByteStream) {
                IStream *stm = make_mem_stream(buf, (ULONG)mlen);
                IMFByteStream *bs = NULL;
                IMFSourceReader *sr = NULL;
                HRESULT hr = E_FAIL; DWORD seh = 0;
                SF_TRY {
                    if (stm && SUCCEEDED(g_api.MFCreateMFByteStreamOnStream(stm, &bs)) && bs)
                        hr = g_api.MFCreateSourceReaderFromByteStream(bs, NULL, &sr);
                } SF_CATCH(seh) {} SF_TRY_END;
                if (sr) IMFSourceReader_Release(sr);
                if (bs) IMFByteStream_Release(bs);
                if (stm) IStream_Release(stm);
                sf_log_step(cfg, P, seed, step++, "blob_wav_sr", SUCCEEDED(hr) ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_wav_sr", 0, 0, "skip=1");
            }
        }

        /* 2. Mutated ASF header -> IMFASFContentInfo::GetHeaderSize + ParseHeader */
        {
            uint8_t buf[512];
            memset(buf, 0, sizeof(buf));
            memcpy(buf, kSeedAsf, sizeof(kSeedAsf));
            size_t mlen = sf_mutate_blob(&rng, buf, sizeof(kSeedAsf), 384);
            if (g_api.MFCreateASFContentInfo && g_api.MFCreateMemoryBuffer) {
                IMFASFContentInfo *ci = NULL;
                IMFMediaBuffer *mb = NULL;
                HRESULT hr = E_FAIL; DWORD seh = 0;
                SF_TRY {
                    if (SUCCEEDED(g_api.MFCreateASFContentInfo(&ci)) && ci &&
                        SUCCEEDED(g_api.MFCreateMemoryBuffer((DWORD)(mlen ? mlen : 1), &mb)) && mb) {
                        BYTE *p = NULL;
                        if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, NULL)) && p) {
                            if (mlen) memcpy(p, buf, mlen);
                            IMFMediaBuffer_Unlock(mb);
                            IMFMediaBuffer_SetCurrentLength(mb, (DWORD)mlen);
                            QWORD hsz = 0;
                            hr = IMFASFContentInfo_GetHeaderSize(ci, mb, &hsz);
                            if (SUCCEEDED(hr)) IMFASFContentInfo_ParseHeader(ci, mb, 0);
                        }
                    }
                } SF_CATCH(seh) {} SF_TRY_END;
                if (mb) IMFMediaBuffer_Release(mb);
                if (ci) IMFASFContentInfo_Release(ci);
                sf_log_step(cfg, P, seed, step++, "blob_asf_hdr", SUCCEEDED(hr) ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_asf_hdr", 0, 0, "skip=1");
            }
        }

        /* 3. Mutated WAVEFORMATEX blob -> MFInitMediaTypeFromWaveFormatEx */
        {
            uint8_t buf[128];
            memset(buf, 0, sizeof(buf));
            WAVEFORMATEX base = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
            memcpy(buf, &base, sizeof(base));
            size_t mlen = sf_mutate_blob(&rng, buf, sizeof(base), 96);
            if (g_api.MFCreateMediaType && g_api.MFInitMediaTypeFromWaveFormatEx) {
                IMFMediaType *mt = NULL;
                HRESULT hr = E_FAIL; DWORD seh = 0;
                SF_TRY {
                    if (SUCCEEDED(g_api.MFCreateMediaType(&mt)) && mt)
                        hr = g_api.MFInitMediaTypeFromWaveFormatEx(mt, (const WAVEFORMATEX *)buf, (UINT32)mlen);
                } SF_CATCH(seh) {} SF_TRY_END;
                if (mt) IMFMediaType_Release(mt);
                sf_log_step(cfg, P, seed, step++, "blob_wfx_mt", SUCCEEDED(hr) ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_wfx_mt", 0, 0, "skip=1");
            }
        }
    }
}

static DWORD WINAPI mf_rw_mt_worker(void *arg) {
    DWORD idx = (DWORD)(uintptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD t0 = GetTickCount();
    while ((DWORD)(GetTickCount() - t0) < 100u) {
        if (idx == 0 && g_api.MFCreate2DMediaBuffer) {
            IMFMediaBuffer *b = NULL;
            if (SUCCEEDED(g_api.MFCreate2DMediaBuffer(16, 16, D3DFMT_X8R8G8B8, FALSE, &b)) && b) {
                BYTE *p = NULL; DWORD mx = 0;
                if (SUCCEEDED(IMFMediaBuffer_Lock(b, &p, &mx, NULL)) && p) {
                    p[0] = 0x5A;
                    IMFMediaBuffer_Unlock(b);
                }
                IMFMediaBuffer_Release(b);
            }
        } else if (idx == 1 && g_api.MFCreateMediaType && g_api.MFInitMediaTypeFromWaveFormatEx) {
            IMFMediaType *mt = NULL;
            if (SUCCEEDED(g_api.MFCreateMediaType(&mt)) && mt) {
                WAVEFORMATEX w = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
                g_api.MFInitMediaTypeFromWaveFormatEx(mt, &w, sizeof(w));
                IMFMediaType_Release(mt);
            }
        } else if (g_api.RtwqStartup && g_api.RtwqAllocateWorkQueue && g_api.RtwqUnlockWorkQueue && g_api.RtwqShutdown) {
            if (SUCCEEDED(g_api.RtwqStartup())) {
                DWORD q = 0;
                if (SUCCEEDED(g_api.RtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q)))
                    g_api.RtwqUnlockWorkQueue(q);
                g_api.RtwqShutdown();
            }
        } else {
            Sleep(1);
        }
    }
    CoUninitialize();
    return 0;
}

static void mf_rw_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, mf_rw_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "mf_rw", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 2: ds_vfw (dshow_classes, dsound_fx, xaudio2_hrtf, msacm_choose,
 *                 vfw_codecs, winmm_driver, winmm_joy, winmm_timer)
 * ============================================================================ */

static void ds_vfw_stage1(sf_config_t *cfg) {
    const char *P = "ds_vfw";
    uint32_t step = 0;
    DWORD seh = 0;

    /* 1. dshow_classes: FilterGraph / AudioRender / SystemDeviceEnum / FilterMapper2 */
    {
        IGraphBuilder *gb = NULL;
        HRESULT hrg = CoCreateInstance(&kCLSID_FilterGraph_l, NULL, CLSCTX_INPROC_SERVER, &kIID_IGraphBuilder_l, (void **)&gb);
        int mc_ok = 0;
        if (SUCCEEDED(hrg) && gb) {
            IMediaControl *mc = NULL;
            if (SUCCEEDED(IGraphBuilder_QueryInterface(gb, &kIID_IMediaControl_l, (void **)&mc)) && mc) {
                mc_ok = 1;
                IMediaControl_Release(mc);
            }
        }
        IBaseFilter *ar = NULL;
        HRESULT hra = CoCreateInstance(&kCLSID_AudioRender_l, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter_l, (void **)&ar);
        int has_pin = 0, added = 0;
        if (SUCCEEDED(hra) && ar) {
            IEnumPins *ep = NULL;
            if (SUCCEEDED(IBaseFilter_EnumPins(ar, &ep)) && ep) {
                IPin *pin = NULL; ULONG got = 0;
                if (IEnumPins_Next(ep, 1, &pin, &got) == S_OK && pin) {
                    has_pin = 1;
                    IPin_Release(pin);
                }
                IEnumPins_Release(ep);
            }
            if (gb && SUCCEEDED(IGraphBuilder_AddFilter(gb, ar, L"AR"))) {
                added = 1;
                IGraphBuilder_RemoveFilter(gb, ar);
            }
            IBaseFilter_Release(ar);
        }
        if (gb) IGraphBuilder_Release(gb);
        sf_log_step(cfg, P, 0, step++, "dshow_graph_ar", SUCCEEDED(hrg) ? 1 : 0, 0,
                    "mc=%d,ar=%d,pin=%d,add=%d", mc_ok, SUCCEEDED(hra) ? 1 : 0, has_pin, added);

        /* SystemDeviceEnum + FilterMapper2 + FilterGraphNoThread */
        ICreateDevEnum *de = NULL;
        HRESULT hrd = CoCreateInstance(&kCLSID_SystemDeviceEnum_l, NULL, CLSCTX_INPROC_SERVER, &kIID_ICreateDevEnum_l, (void **)&de);
        HRESULT hre = E_FAIL;
        if (SUCCEEDED(hrd) && de) {
            IEnumMoniker *em = NULL;
            hre = ICreateDevEnum_CreateClassEnumerator(de, &kCLSID_AudioRendererCat_l, &em, 0);
            if (em) IEnumMoniker_Release(em);
            ICreateDevEnum_Release(de);
        }
        IUnknown *fm = NULL, *fgnt = NULL;
        HRESULT hrfm = CoCreateInstance(&kCLSID_FilterMapper2_l, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown_l, (void **)&fm);
        HRESULT hrnt = CoCreateInstance(&kCLSID_FilterGraphNoThread_l, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown_l, (void **)&fgnt);
        if (fm) IUnknown_Release(fm);
        if (fgnt) IUnknown_Release(fgnt);
        sf_log_step(cfg, P, 0, step++, "dshow_devenum_fm", SUCCEEDED(hrd) ? 1 : 0, 0,
                    "enum_ok=%d,fm=%d,nt=%d", SUCCEEDED(hre) ? 1 : 0, SUCCEEDED(hrfm) ? 1 : 0, SUCCEEDED(hrnt) ? 1 : 0);
    }

    /* 2. dsound_fx: Chorus, Echo, Flanger, WavesReverb, ParamEq COM get/set/boundary */
    {
        static const struct {
            const char *name;
            const GUID *clsid;
            const GUID *iid;
            size_t sz;
        } kFx[5] = {
            { "dsfx_chorus",  &kCLSID_DSFXChorus_l,      &kIID_IDirectSoundFXChorus_l,   sizeof(LocalDSFXChorus) },
            { "dsfx_echo",    &kCLSID_DSFXEcho_l,        &kIID_IDirectSoundFXEcho_l,     sizeof(LocalDSFXEcho) },
            { "dsfx_flanger", &kCLSID_DSFXFlanger_l,     &kIID_IDirectSoundFXFlanger_l,  sizeof(LocalDSFXChorus) },
            { "dsfx_reverb",  &kCLSID_DSFXWavesReverb_l, &kIID_IDirectSoundFXWavesRev_l, sizeof(LocalDSFXWavesReverb) },
            { "dsfx_parameq", &kCLSID_DSFXParamEq_l,     &kIID_IDirectSoundFXParamEq_l,  sizeof(LocalDSFXParamEq) },
        };
        for (int i = 0; i < 5; i++) {
            LocalIFxParam *fx = NULL;
            HRESULT hr = CoCreateInstance(kFx[i].clsid, NULL, CLSCTX_INPROC_SERVER, kFx[i].iid, (void **)&fx);
            if (SUCCEEDED(hr) && fx) {
                uint8_t cur[64];
                memset(cur, 0, sizeof(cur));
                HRESULT hrg = fx->lpVtbl->GetAllParameters(fx, cur);
                uint64_t h = SUCCEEDED(hrg) ? sf_hash_bytes(cur, kFx[i].sz) : 0;
                HRESULT hrs_ok = SUCCEEDED(hrg) ? fx->lpVtbl->SetAllParameters(fx, cur) : E_FAIL;
                HRESULT hrs_null = E_FAIL; seh = 0;
                SF_TRY { hrs_null = fx->lpVtbl->SetAllParameters(fx, NULL); } SF_CATCH(seh) {} SF_TRY_END;
                /* Out-of-range float param test */
                float bad[16];
                for (int k = 0; k < 16; k++) bad[k] = 999999.0f;
                HRESULT hrs_bad = fx->lpVtbl->SetAllParameters(fx, bad);
                fx->lpVtbl->Release(fx);
                sf_log_step(cfg, P, 0, step++, kFx[i].name, hrg | hrs_ok, 0,
                            "null=0x%08lx,bad=0x%08lx,seh=0x%08lx,h=%016llx",
                            (unsigned long)hrs_null, (unsigned long)hrs_bad, (unsigned long)seh, (unsigned long long)h);
            } else {
                sf_log_step(cfg, P, 0, step++, kFx[i].name, 0, 0, "skip=1");
            }
        }
    }

    /* 3. xaudio2_hrtf: hrtfapo.dll CreateHrtfApo + IXAPOHrtfParameters (skip=1 if absent) */
    if (g_api.CreateHrtfApo && g_api.GetHrtfEngineMinFrameCount && g_api.IsHrtfApoAvailable) {
        UINT32 minf = g_api.GetHrtfEngineMinFrameCount();
        BOOL avail = g_api.IsHrtfApoAvailable();
        IUnknown *apo = NULL;
        HRESULT hr_null = E_FAIL; seh = 0;
        SF_TRY { hr_null = g_api.CreateHrtfApo(NULL, NULL); } SF_CATCH(seh) {} SF_TRY_END;

        LocalHrtfInit init = { NULL, NULL };
        HRESULT hr_ok = g_api.CreateHrtfApo(&init, &apo);
        HRESULT hr_pos = E_FAIL, hr_env_bad = E_FAIL;
        if (SUCCEEDED(hr_ok) && apo) {
            LocalIHrtfParams *hp = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(apo, &kIID_IXAPOHrtfParameters_l, (void **)&hp)) && hp) {
                LocalHrtfPos pos = { 1.0f, 0.0f, -2.0f };
                LocalHrtfOrient ori = {{ 1,0,0, 0,1,0, 0,0,1 }};
                hr_pos = hp->lpVtbl->SetSourcePosition(hp, &pos);
                hp->lpVtbl->SetSourceOrientation(hp, &ori);
                hp->lpVtbl->SetSourceGain(hp, -6.0f);
                hp->lpVtbl->SetEnvironment(hp, 1);
                hr_env_bad = hp->lpVtbl->SetEnvironment(hp, 99);
                hp->lpVtbl->Release(hp);
            }
            IUnknown_Release(apo);
        }
        IUnknown *apo2 = NULL;
        HRESULT hr_ds = g_api.CreateHrtfApoWithDatasetType ? g_api.CreateHrtfApoWithDatasetType(&init, 0, &apo2) : E_NOTIMPL;
        if (apo2) IUnknown_Release(apo2);
        sf_log_step(cfg, P, 0, step++, "hrtf_apo_s1", hr_ok, 0,
                    "minf=%u,av=%d,null=0x%08lx,pos=0x%08lx,eb=0x%08lx,ds=%d,seh=0x%08lx",
                    (unsigned)minf, avail ? 1 : 0, (unsigned long)hr_null, (unsigned long)hr_pos,
                    (unsigned long)hr_env_bad, SUCCEEDED(hr_ds) ? 1 : 0, (unsigned long)seh);
    } else {
        sf_log_step(cfg, P, 0, step++, "hrtf_apo_s1", 0, 0, "skip=1");
    }

    /* 4. msacm_choose: STRICTLY NON-UI invalid-struct / NULL / bad-cbStruct / bad-flags ONLY! */
    if (g_api.acmFormatChooseW && g_api.acmFormatChooseA && g_api.acmFilterChooseW && g_api.acmFilterChooseA) {
        MMRESULT r1 = 0, r2 = 0, r3 = 0, r4 = 0, r5 = 0, rf1 = 0, rf2 = 0;
        DWORD seh1 = 0, seh2 = 0, seh3 = 0;
        SF_TRY { r1 = g_api.acmFormatChooseW(NULL); } SF_CATCH(seh1) {} SF_TRY_END;
        LocalAcmChooseW cw;
        memset(&cw, 0, sizeof(cw));
        cw.cbStruct = 4; /* too small -> immediate MMSYSERR_INVALPARAM, never opens UI */
        r2 = g_api.acmFormatChooseW(&cw);
        cw.cbStruct = sizeof(cw);
        cw.pwfx = NULL; /* NULL pwfx -> immediate MMSYSERR_INVALPARAM, never opens UI */
        r3 = g_api.acmFormatChooseW(&cw);
        WAVEFORMATEX dummy_wfx = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
        cw.pwfx = &dummy_wfx;
        cw.cbwfx = sizeof(dummy_wfx);
        cw.fdwStyle = 0x80000000u; /* invalid style bit -> immediate MMSYSERR_INVALFLAG, never opens UI */
        r4 = g_api.acmFormatChooseW(&cw);
        LocalAcmChooseA ca;
        memset(&ca, 0, sizeof(ca));
        ca.cbStruct = 0;
        r5 = g_api.acmFormatChooseA(&ca);
        SF_TRY { rf1 = g_api.acmFilterChooseW(NULL); } SF_CATCH(seh2) {} SF_TRY_END;
        SF_TRY { rf2 = g_api.acmFilterChooseA(NULL); } SF_CATCH(seh3) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "acm_choose_nonui", r1, 0,
                    "r2=%u,r3=%u,r4=%u,r5=%u,f1=%u,f2=%u,seh=0x%08lx",
                    (unsigned)r2, (unsigned)r3, (unsigned)r4, (unsigned)r5,
                    (unsigned)rf1, (unsigned)rf2, (unsigned long)(seh1 | seh2 | seh3));
    } else {
        sf_log_step(cfg, P, 0, step++, "acm_choose_nonui", 0, 0, "skip=1");
    }

    /* 5. vfw_codecs: direct codec DLL DriverProc via OpenDriver/SendDriverMessage + msvfw32 IC* */
    if (g_api.ICInfo && g_api.ICOpen && g_api.ICClose && g_api.ICSendMessage &&
        g_api.ICGetInfo && g_api.ICCompress && g_api.ICDecompress) {
        ICINFO ici;
        memset(&ici, 0, sizeof(ici));
        ici.dwSize = sizeof(ici);
        BOOL any_ic = g_api.ICInfo(ICTYPE_VIDEO, 0, &ici);
        BOOL bad_ic = g_api.ICInfo(MAKEFOURCC('Z','Z','Z','Z'), 99999u, &ici);
        LRESULT cls_null = 0; seh = 0;
        SF_TRY { cls_null = g_api.ICClose(NULL); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "vfw_icinfo_null", any_ic ? 1 : 0, 0,
                    "bad=%d,cls=%ld,seh=0x%08lx", bad_ic ? 1 : 0, (long)cls_null, (unsigned long)seh);

        static const DWORD kFccs[4] = {
            MAKEFOURCC('I','4','2','0'), MAKEFOURCC('C','V','I','D'),
            MAKEFOURCC('M','S','V','C'), MAKEFOURCC('M','R','L','E')
        };
        static const WCHAR *const kCodecDlls[4] = {
            L"iyuv_32.dll", L"iccvid.dll", L"msvidc32.dll", L"msrle32.dll"
        };
        for (int i = 0; i < 4; i++) {
            HIC hic = g_api.ICOpen(ICTYPE_VIDEO, kFccs[i], ICMODE_DECOMPRESS);
            if (hic) {
                ICINFO info;
                memset(&info, 0, sizeof(info));
                info.dwSize = sizeof(info);
                LRESULT gi = g_api.ICGetInfo(hic, &info, sizeof(info));
                BITMAPINFOHEADER biIn, biOut;
                memset(&biIn, 0, sizeof(biIn));
                memset(&biOut, 0, sizeof(biOut));
                biIn.biSize = sizeof(biIn); biIn.biWidth = 16; biIn.biHeight = 16; biIn.biPlanes = 1;
                biIn.biBitCount = (i == 0) ? 12 : (i == 3 ? 8 : (i == 2 ? 16 : 24));
                biIn.biCompression = (i == 3) ? BI_RLE8 : kFccs[i];
                biOut.biSize = sizeof(biOut); biOut.biWidth = 16; biOut.biHeight = 16; biOut.biPlanes = 1;
                biOut.biBitCount = 24; biOut.biCompression = BI_RGB;
                LRESULT qd = g_api.ICSendMessage(hic, ICM_DECOMPRESS_QUERY, (DWORD_PTR)&biIn, (DWORD_PTR)&biOut);
                g_api.ICClose(hic);
                sf_log_step(cfg, P, 0, step++, "vfw_codec_probe", gi > 0 ? 1 : 0, 0, "idx=%d,qd=%ld", i, (long)qd);
            } else {
                sf_log_step(cfg, P, 0, step++, "vfw_codec_probe", 0, 0, "idx=%d,skip=1", i);
            }

            /* Direct vfw_codecs.cpp DriverProc + winmm_driver.cpp OpenDriver/SendDriverMessage/CloseDriver */
            if (g_api.OpenDriver && g_api.SendDriverMessage && g_api.CloseDriver && g_api.GetDriverModuleHandle) {
                ICOPEN ico;
                memset(&ico, 0, sizeof(ico));
                ico.dwSize = sizeof(ico);
                ico.fccType = ICTYPE_VIDEO;
                ico.fccHandler = kFccs[i];
                ico.dwFlags = ICMODE_DECOMPRESS;
                HDRVR hd = g_api.OpenDriver(kCodecDlls[i], NULL, (LPARAM)&ico);
                if (hd) {
                    HMODULE dhm = g_api.GetDriverModuleHandle(hd);
                    ICINFO dinfo;
                    memset(&dinfo, 0, sizeof(dinfo));
                    dinfo.dwSize = sizeof(dinfo);
                    LRESULT dgi = g_api.SendDriverMessage(hd, ICM_GETINFO, (LPARAM)&dinfo, (LPARAM)sizeof(dinfo));
                    BITMAPINFOHEADER biIn, biOut;
                    memset(&biIn, 0, sizeof(biIn));
                    memset(&biOut, 0, sizeof(biOut));
                    biIn.biSize = sizeof(biIn); biIn.biWidth = 16; biIn.biHeight = 16; biIn.biPlanes = 1;
                    biIn.biBitCount = (i == 0) ? 12 : (i == 3 ? 8 : (i == 2 ? 16 : 24));
                    biIn.biCompression = (i == 3) ? BI_RLE8 : kFccs[i];
                    biOut.biSize = sizeof(biOut); biOut.biWidth = 16; biOut.biHeight = 16; biOut.biPlanes = 1;
                    biOut.biBitCount = (i == 3) ? 8 : 24; biOut.biCompression = BI_RGB;
                    LRESULT dqd = g_api.SendDriverMessage(hd, ICM_DECOMPRESS_QUERY, (LPARAM)&biIn, (LPARAM)&biOut);
                    g_api.CloseDriver(hd, 0, 0);
                    sf_log_step(cfg, P, 0, step++, "vfw_drv_probe", dgi > 0 ? 1 : 0, 0,
                                "idx=%d,hm=%d,qd=%ld", i, dhm != NULL, (long)dqd);
                } else {
                    sf_log_step(cfg, P, 0, step++, "vfw_drv_probe", 0, 0, "idx=%d,skip=1", i);
                }
            } else {
                sf_log_step(cfg, P, 0, step++, "vfw_drv_probe", 0, 0, "idx=%d,skip=1", i);
            }
        }
    } else {
        for (int i = 0; i < 9; i++) sf_log_step(cfg, P, 0, step++, "vfw_skip", 0, 0, "skip=1");
    }

    /* 6. winmm_driver / winmm_joy / winmm_timer */
    {
        if (g_api.OpenDriver && g_api.SendDriverMessage && g_api.CloseDriver &&
            g_api.GetDriverModuleHandle && g_api.DefDriverProc) {
            HDRVR d = g_api.OpenDriver(L"nonexistent_p8r8_drv_1440.dll", NULL, 0);
            LRESULT sm = 0, cd = 0; HMODULE hm = NULL;
            DWORD s1 = 0, s2 = 0, s3 = 0;
            SF_TRY { sm = g_api.SendDriverMessage(NULL, DRV_LOAD, 0, 0); } SF_CATCH(s1) {} SF_TRY_END;
            SF_TRY { cd = g_api.CloseDriver(NULL, 0, 0); } SF_CATCH(s2) {} SF_TRY_END;
            SF_TRY { hm = g_api.GetDriverModuleHandle(NULL); } SF_CATCH(s3) {} SF_TRY_END;
            LRESULT dp1 = g_api.DefDriverProc(0, NULL, DRV_LOAD, 0, 0);
            LRESULT dp2 = g_api.DefDriverProc(0, NULL, DRV_QUERYCONFIGURE, 0, 0);
            sf_log_step(cfg, P, 0, step++, "winmm_drv_s1", d == NULL ? 1 : 0, 0,
                        "sm=%ld,cd=%ld,hm=%d,dp1=%ld,dp2=%ld,seh=0x%08lx",
                        (long)sm, (long)cd, hm != NULL, (long)dp1, (long)dp2, (unsigned long)(s1 | s2 | s3));
        } else {
            sf_log_step(cfg, P, 0, step++, "winmm_drv_s1", 0, 0, "skip=1");
        }

        /* winmm_joy: boundary probes only (no physical joystick required!) */
        UINT nj = joyGetNumDevs();
        JOYCAPSW jc;
        memset(&jc, 0, sizeof(jc));
        MMRESULT j_badid = joyGetDevCapsW(0xFFFFu, &jc, sizeof(jc));
        MMRESULT j_null = 0, j_posbad = 0;
        DWORD sj1 = 0, sj2 = 0;
        SF_TRY { j_null = joyGetDevCapsW(0, NULL, sizeof(jc)); } SF_CATCH(sj1) {} SF_TRY_END;
        JOYINFOEX jix;
        memset(&jix, 0, sizeof(jix));
        jix.dwSize = 4; /* bad size */
        MMRESULT j_badsz = joyGetPosEx(0, &jix);
        SF_TRY { j_posbad = joyGetPos(0xFFFFu, NULL); } SF_CATCH(sj2) {} SF_TRY_END;
        UINT thr = 0;
        MMRESULT j_thr = joyGetThreshold(0xFFFFu, &thr);
        MMRESULT j_sthr = joySetThreshold(0xFFFFu, 10);
        MMRESULT j_cfg0 = joyConfigChanged(0);
        MMRESULT j_cfg1 = joyConfigChanged(1);
        sf_log_step(cfg, P, 0, step++, "winmm_joy_s1", nj > 0 ? 1 : 0, 0,
                    "bi=%u,nl=%u,bs=%u,pb=%u,th=%u,st=%u,c0=%u,c1=%u,seh=0x%08lx",
                    (unsigned)j_badid, (unsigned)j_null, (unsigned)j_badsz, (unsigned)j_posbad,
                    (unsigned)j_thr, (unsigned)j_sthr, (unsigned)j_cfg0, (unsigned)j_cfg1,
                    (unsigned long)(sj1 | sj2));

        /* winmm_timer: timeGetDevCaps / timeBeginPeriod / timeEndPeriod / timeSetEvent / timeGetSystemTime */
        TIMECAPS tc;
        memset(&tc, 0, sizeof(tc));
        MMRESULT tc_ok = timeGetDevCaps(&tc, sizeof(tc));
        MMRESULT tc_bad = 0, gst_bad = 0;
        DWORD st1 = 0, st2 = 0;
        SF_TRY { tc_bad = timeGetDevCaps(NULL, sizeof(tc)); } SF_CATCH(st1) {} SF_TRY_END;
        MMRESULT tc_sh = timeGetDevCaps(&tc, 2);
        MMRESULT bp0 = timeBeginPeriod(0);
        MMRESULT bp1 = timeBeginPeriod(1);
        MMRESULT ep1 = (bp1 == TIMERR_NOERROR) ? timeEndPeriod(1) : TIMERR_NOCANDO;
        MMRESULT ep_bad = timeEndPeriod(0);
        MMTIME mmt;
        memset(&mmt, 0, sizeof(mmt));
        mmt.wType = TIME_MS;
        MMRESULT gst = timeGetSystemTime(&mmt, sizeof(mmt));
        SF_TRY { gst_bad = timeGetSystemTime(NULL, sizeof(mmt)); } SF_CATCH(st2) {} SF_TRY_END;
        MMRESULT ke_bad = timeKillEvent(0);
        UINT ver = g_api.mmsystemGetVersion ? g_api.mmsystemGetVersion() : 0;
        /* One-shot event timer (1ms) */
        HANDLE tev = CreateEventW(NULL, TRUE, FALSE, NULL);
        MMRESULT tid = tev ? timeSetEvent(1, 1, (LPTIMECALLBACK)tev, 0, TIME_ONESHOT | TIME_CALLBACK_EVENT_SET) : 0;
        int tsig = 0;
        if (tid) {
            tsig = (WaitForSingleObject(tev, 2000) == WAIT_OBJECT_0) ? 1 : 0;
            timeKillEvent(tid);
        }
        if (tev) CloseHandle(tev);
        sf_log_step(cfg, P, 0, step++, "winmm_timer_s1", tc_ok, 0,
                    "okc=%d,tb=%u,ts=%u,bp0=%u,bp1=%u,ep1=%u,epb=%u,gs=%u/%u,ke=%u,v=0x%x,sig=%d,seh=0x%08lx",
                    (tc.wPeriodMin >= 1 && tc.wPeriodMax >= tc.wPeriodMin) ? 1 : 0,
                    (unsigned)tc_bad, (unsigned)tc_sh, (unsigned)bp0, (unsigned)bp1, (unsigned)ep1,
                    (unsigned)ep_bad, (unsigned)gst, (unsigned)gst_bad, (unsigned)ke_bad, (unsigned)ver, tsig,
                    (unsigned long)(st1 | st2));
    }
}

static void ds_vfw_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "ds_vfw";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x22220008ULL);

    LocalIFxParam *fxs[3] = {0};
    int            fx_kind[3] = {0};
    HDRVR          drvs[2] = {0};
    int            drv_is_iyuv[2] = {0};
    int            vfw_drv_avail = 0;

    if (g_api.OpenDriver && g_api.SendDriverMessage && g_api.CloseDriver) {
        ICOPEN probe_ico;
        memset(&probe_ico, 0, sizeof(probe_ico));
        probe_ico.dwSize = sizeof(probe_ico);
        probe_ico.fccType = ICTYPE_VIDEO;
        probe_ico.fccHandler = MAKEFOURCC('I','Y','U','V');
        probe_ico.dwFlags = ICMODE_DECOMPRESS;
        HDRVR ph = g_api.OpenDriver(L"iyuv_32.dll", NULL, (LPARAM)&probe_ico);
        if (ph) { vfw_drv_avail = 1; g_api.CloseDriver(ph, 0, 0); }
    }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 6u;
        uint32_t arg = sf_rng_u32(&rng);
        sf_set_ctx(cfg, P, seed, step, "ds_s2");

        if (op == 0) {
            /* Create/replace a DSound FX object */
            uint32_t s = arg % 3u;
            uint32_t k = (arg >> 2) % 3u;
            if (fxs[s]) { fxs[s]->lpVtbl->Release(fxs[s]); fxs[s] = NULL; }
            const GUID *clsid = (k == 0) ? &kCLSID_DSFXChorus_l : (k == 1 ? &kCLSID_DSFXEcho_l : &kCLSID_DSFXParamEq_l);
            const GUID *iid   = (k == 0) ? &kIID_IDirectSoundFXChorus_l : (k == 1 ? &kIID_IDirectSoundFXEcho_l : &kIID_IDirectSoundFXParamEq_l);
            HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, iid, (void **)&fxs[s]);
            if (SUCCEEDED(hr) && fxs[s]) fx_kind[s] = (int)k;
            sf_log_step(cfg, P, seed, step, "dsfx_new", SUCCEEDED(hr) ? 1 : 0, 0, "k=%u", k);
        } else if (op == 1) {
            /* Mutate DSound FX params validly or out-of-bounds */
            uint32_t s = arg % 3u;
            HRESULT hr = S_FALSE;
            if (fxs[s]) {
                int valid = (arg & 4u) != 0;
                if (fx_kind[s] == 0) {
                    LocalDSFXChorus c = { valid ? (float)(arg % 100u) : 150.0f, 25.0f, 10.0f, 2.0f, 1, 8.0f, 2 };
                    hr = fxs[s]->lpVtbl->SetAllParameters(fxs[s], &c);
                } else if (fx_kind[s] == 1) {
                    LocalDSFXEcho e = { 50.0f, valid ? (float)(arg % 100u) : -5.0f, 100.0f, 200.0f, 0 };
                    hr = fxs[s]->lpVtbl->SetAllParameters(fxs[s], &e);
                } else {
                    LocalDSFXParamEq q = { valid ? (100.0f + (float)(arg % 4000u)) : 10.0f, 12.0f, 0.0f };
                    hr = fxs[s]->lpVtbl->SetAllParameters(fxs[s], &q);
                }
            }
            sf_log_step(cfg, P, seed, step, "dsfx_set", hr, 0, "");
        } else if (op == 2) {
            /* Read back DSound FX params */
            uint32_t s = arg % 3u;
            uint8_t buf[64];
            memset(buf, 0, sizeof(buf));
            HRESULT hr = fxs[s] ? fxs[s]->lpVtbl->GetAllParameters(fxs[s], buf) : S_FALSE;
            size_t sz = (fx_kind[s] == 0) ? sizeof(LocalDSFXChorus) : (fx_kind[s] == 1 ? sizeof(LocalDSFXEcho) : sizeof(LocalDSFXParamEq));
            sf_log_step(cfg, P, seed, step, "dsfx_get", hr, 0, "h=%016llx",
                        (unsigned long long)(SUCCEEDED(hr) && fxs[s] ? sf_hash_bytes(buf, sz) : 0));
        } else if (op == 3) {
            /* Open/close vfw_codecs.cpp DLL via winmm OpenDriver/CloseDriver */
            if (vfw_drv_avail) {
                uint32_t s = arg & 1u;
                int want_iyuv = (arg & 2u) != 0;
                if (drvs[s]) { g_api.CloseDriver(drvs[s], 0, 0); drvs[s] = NULL; drv_is_iyuv[s] = 0; }
                ICOPEN ico;
                memset(&ico, 0, sizeof(ico));
                ico.dwSize = sizeof(ico);
                ico.fccType = ICTYPE_VIDEO;
                ico.fccHandler = want_iyuv ? MAKEFOURCC('I','Y','U','V') : MAKEFOURCC('M','R','L','E');
                ico.dwFlags = ICMODE_DECOMPRESS;
                drvs[s] = g_api.OpenDriver(want_iyuv ? L"iyuv_32.dll" : L"msrle32.dll", NULL, (LPARAM)&ico);
                if (drvs[s]) drv_is_iyuv[s] = want_iyuv;
                sf_log_step(cfg, P, seed, step, "vfw_open", drvs[s] ? 1 : 0, 0, "r=%d", want_iyuv);
            } else {
                sf_log_step(cfg, P, seed, step, "vfw_open", 0, 0, "skip=1");
            }
        } else if (op == 4) {
            /* Decompress a tiny valid IYUV frame directly through iyuv_32.dll DriverProc */
            if (vfw_drv_avail) {
                uint32_t s = arg & 1u;
                if (drvs[s] && drv_is_iyuv[s]) {
                    BITMAPINFOHEADER biIn, biOut;
                    memset(&biIn, 0, sizeof(biIn)); memset(&biOut, 0, sizeof(biOut));
                    biIn.biSize = sizeof(biIn); biIn.biWidth = 8; biIn.biHeight = 8; biIn.biPlanes = 1;
                    biIn.biBitCount = 12; biIn.biCompression = MAKEFOURCC('I','Y','U','V'); biIn.biSizeImage = 96;
                    biOut.biSize = sizeof(biOut); biOut.biWidth = 8; biOut.biHeight = 8; biOut.biPlanes = 1;
                    biOut.biBitCount = 24; biOut.biCompression = BI_RGB; biOut.biSizeImage = 192;
                    uint8_t yuv[96], rgb[256];
                    memset(yuv, (int)(0x40 + (arg & 0x3Fu)), sizeof(yuv));
                    memset(rgb, 0, sizeof(rgb));
                    ICDECOMPRESS icd;
                    memset(&icd, 0, sizeof(icd));
                    icd.lpbiInput = &biIn; icd.lpInput = yuv;
                    icd.lpbiOutput = &biOut; icd.lpOutput = rgb;
                    LRESULT r = g_api.SendDriverMessage(drvs[s], ICM_DECOMPRESS, (LPARAM)&icd, (LPARAM)sizeof(icd));
                    sf_log_step(cfg, P, seed, step, "vfw_dec_iyuv", (int64_t)r, 0, "ok=%d", r == ICERR_OK);
                } else {
                    sf_log_step(cfg, P, seed, step, "vfw_dec_iyuv", -1, 0, "empty=1");
                }
            } else {
                sf_log_step(cfg, P, seed, step, "vfw_dec_iyuv", 0, 0, "skip=1");
            }
        } else {
            /* winmm timeBeginPeriod / timeEndPeriod balanced pair */
            UINT p = 1u + (arg % 4u);
            MMRESULT r1 = timeBeginPeriod(p);
            MMRESULT r2 = (r1 == TIMERR_NOERROR) ? timeEndPeriod(p) : TIMERR_NOCANDO;
            sf_log_step(cfg, P, seed, step, "winmm_period", r1, 0, "r2=%u", (unsigned)r2);
        }
    }

    for (int i = 0; i < 3; i++) if (fxs[i]) fxs[i]->lpVtbl->Release(fxs[i]);
    for (int i = 0; i < 2; i++) if (drvs[i] && g_api.CloseDriver) g_api.CloseDriver(drvs[i], 0, 0);
}

static void ds_vfw_stage3a(sf_config_t *cfg) {
    const char *P = "ds_vfw";
    uint32_t step = 5000;

    HIC h_cvid = (g_api.ICOpen && g_api.ICDecompress) ? g_api.ICOpen(ICTYPE_VIDEO, MAKEFOURCC('C','V','I','D'), ICMODE_DECOMPRESS) : NULL;
    HIC h_msvc = (g_api.ICOpen && g_api.ICDecompress) ? g_api.ICOpen(ICTYPE_VIDEO, MAKEFOURCC('M','S','V','C'), ICMODE_DECOMPRESS) : NULL;
    HIC h_i420 = (g_api.ICOpen && g_api.ICCompress)   ? g_api.ICOpen(ICTYPE_VIDEO, MAKEFOURCC('I','4','2','0'), ICMODE_COMPRESS)   : NULL;
    HDRVR d_mrle = NULL, d_iyuv = NULL;
    if (g_api.OpenDriver && g_api.SendDriverMessage && g_api.CloseDriver) {
        ICOPEN ico_r, ico_y;
        memset(&ico_r, 0, sizeof(ico_r));
        ico_r.dwSize = sizeof(ico_r); ico_r.fccType = ICTYPE_VIDEO;
        ico_r.fccHandler = MAKEFOURCC('M','R','L','E'); ico_r.dwFlags = ICMODE_DECOMPRESS;
        d_mrle = g_api.OpenDriver(L"msrle32.dll", NULL, (LPARAM)&ico_r);
        memset(&ico_y, 0, sizeof(ico_y));
        ico_y.dwSize = sizeof(ico_y); ico_y.fccType = ICTYPE_VIDEO;
        ico_y.fccHandler = MAKEFOURCC('I','Y','U','V'); ico_y.dwFlags = ICMODE_DECOMPRESS;
        d_iyuv = g_api.OpenDriver(L"iyuv_32.dll", NULL, (LPARAM)&ico_y);
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A220008ULL);

        /* 1. Mutated CVID compressed frame */
        {
            uint8_t in_buf[256], out_buf[16 * 16 * 4 + 64];
            memset(in_buf, 0, sizeof(in_buf));
            memset(out_buf, 0, sizeof(out_buf));
            memcpy(in_buf, kSeedCvid, sizeof(kSeedCvid));
            size_t mlen = sf_mutate_blob(&rng, in_buf, sizeof(kSeedCvid), 192);
            if (h_cvid) {
                BITMAPINFOHEADER biIn, biOut;
                memset(&biIn, 0, sizeof(biIn)); memset(&biOut, 0, sizeof(biOut));
                biIn.biSize = sizeof(biIn); biIn.biWidth = 16; biIn.biHeight = 16; biIn.biPlanes = 1;
                biIn.biBitCount = 24; biIn.biCompression = MAKEFOURCC('C','V','I','D'); biIn.biSizeImage = (DWORD)mlen;
                biOut.biSize = sizeof(biOut); biOut.biWidth = 16; biOut.biHeight = 16; biOut.biPlanes = 1;
                biOut.biBitCount = 24; biOut.biCompression = BI_RGB; biOut.biSizeImage = 16 * 16 * 3;
                DWORD r = (DWORD)-1, seh = 0;
                SF_TRY { r = g_api.ICDecompress(h_cvid, 0, &biIn, in_buf, &biOut, out_buf); } SF_CATCH(seh) {} SF_TRY_END;
                sf_log_step(cfg, P, seed, step++, "blob_vfw_cvid", r == ICERR_OK ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_vfw_cvid", 0, 0, "skip=1");
            }
        }

        /* 2. Mutated MSVC compressed frame */
        {
            uint8_t in_buf[256], out_buf[16 * 16 * 4 + 64];
            memset(in_buf, 0, sizeof(in_buf));
            memset(out_buf, 0, sizeof(out_buf));
            memcpy(in_buf, kSeedMsvc, sizeof(kSeedMsvc));
            size_t mlen = sf_mutate_blob(&rng, in_buf, sizeof(kSeedMsvc), 192);
            if (h_msvc) {
                BITMAPINFOHEADER biIn, biOut;
                memset(&biIn, 0, sizeof(biIn)); memset(&biOut, 0, sizeof(biOut));
                biIn.biSize = sizeof(biIn); biIn.biWidth = 16; biIn.biHeight = 16; biIn.biPlanes = 1;
                biIn.biBitCount = 16; biIn.biCompression = MAKEFOURCC('M','S','V','C'); biIn.biSizeImage = (DWORD)mlen;
                biOut.biSize = sizeof(biOut); biOut.biWidth = 16; biOut.biHeight = 16; biOut.biPlanes = 1;
                biOut.biBitCount = 24; biOut.biCompression = BI_RGB; biOut.biSizeImage = 16 * 16 * 3;
                DWORD r = (DWORD)-1, seh = 0;
                SF_TRY { r = g_api.ICDecompress(h_msvc, 0, &biIn, in_buf, &biOut, out_buf); } SF_CATCH(seh) {} SF_TRY_END;
                sf_log_step(cfg, P, seed, step++, "blob_vfw_msvc", r == ICERR_OK ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_vfw_msvc", 0, 0, "skip=1");
            }
        }

        /* 3. Mutated I420 ICCompress (__cdecl 13-arg ABI coverage) */
        {
            uint8_t in_buf[16 * 16 * 3 / 2 + 64], out_buf[16 * 16 * 3 / 2 + 64];
            memset(in_buf, 0x80, sizeof(in_buf));
            memset(out_buf, 0, sizeof(out_buf));
            sf_mutate_blob(&rng, in_buf, 384, 384);
            if (h_i420) {
                BITMAPINFOHEADER biIn, biOut;
                memset(&biIn, 0, sizeof(biIn)); memset(&biOut, 0, sizeof(biOut));
                biIn.biSize = sizeof(biIn); biIn.biWidth = 16; biIn.biHeight = 16; biIn.biPlanes = 1;
                biIn.biBitCount = 12; biIn.biCompression = MAKEFOURCC('I','4','2','0'); biIn.biSizeImage = 384;
                biOut = biIn;
                DWORD ckid = 0, flg = 0, r = (DWORD)-1, seh = 0;
                SF_TRY {
                    r = g_api.ICCompress(h_i420, 0, &biOut, out_buf, &biIn, in_buf, &ckid, &flg, 0, 384, 7500, NULL, NULL);
                } SF_CATCH(seh) {} SF_TRY_END;
                sf_log_step(cfg, P, seed, step++, "blob_vfw_i420_cmp", r == ICERR_OK ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_vfw_i420_cmp", 0, 0, "skip=1");
            }
        }

        /* 4. Mutated RLE8 frame directly to msrle32.dll DriverProc (src/vfw_codecs.cpp) */
        {
            static const uint8_t kSeedRle8[16] = { 16, 0x2A, 0, 0, 16, 0x55, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
            uint8_t in_buf[128], out_buf[16 * 16 + 64];
            memset(in_buf, 0, sizeof(in_buf));
            memset(out_buf, 0, sizeof(out_buf));
            memcpy(in_buf, kSeedRle8, sizeof(kSeedRle8));
            size_t mlen = sf_mutate_blob(&rng, in_buf, sizeof(kSeedRle8), 96);
            if (d_mrle) {
                BITMAPINFOHEADER biIn, biOut;
                memset(&biIn, 0, sizeof(biIn)); memset(&biOut, 0, sizeof(biOut));
                biIn.biSize = sizeof(biIn); biIn.biWidth = 16; biIn.biHeight = 16; biIn.biPlanes = 1;
                biIn.biBitCount = 8; biIn.biCompression = BI_RLE8; biIn.biSizeImage = (DWORD)mlen;
                biOut.biSize = sizeof(biOut); biOut.biWidth = 16; biOut.biHeight = 16; biOut.biPlanes = 1;
                biOut.biBitCount = 8; biOut.biCompression = BI_RGB; biOut.biSizeImage = 256;
                ICDECOMPRESS icd;
                memset(&icd, 0, sizeof(icd));
                icd.lpbiInput = &biIn; icd.lpInput = in_buf;
                icd.lpbiOutput = &biOut; icd.lpOutput = out_buf;
                LRESULT r = -1; DWORD seh = 0;
                SF_TRY { r = g_api.SendDriverMessage(d_mrle, ICM_DECOMPRESS, (LPARAM)&icd, (LPARAM)sizeof(icd)); } SF_CATCH(seh) {} SF_TRY_END;
                sf_log_step(cfg, P, seed, step++, "blob_vfw_mrle_drv", r == ICERR_OK ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_vfw_mrle_drv", 0, 0, "skip=1");
            }
        }

        /* 5. Mutated IYUV frame directly to iyuv_32.dll DriverProc (src/vfw_codecs.cpp) */
        {
            uint8_t in_buf[16 * 16 * 3 / 2 + 64], out_buf[16 * 16 * 3 + 64];
            memset(in_buf, 0x80, sizeof(in_buf));
            memset(out_buf, 0, sizeof(out_buf));
            size_t mlen = sf_mutate_blob(&rng, in_buf, 384, 384);
            if (d_iyuv) {
                BITMAPINFOHEADER biIn, biOut;
                memset(&biIn, 0, sizeof(biIn)); memset(&biOut, 0, sizeof(biOut));
                biIn.biSize = sizeof(biIn); biIn.biWidth = 16; biIn.biHeight = 16; biIn.biPlanes = 1;
                biIn.biBitCount = 12; biIn.biCompression = MAKEFOURCC('I','Y','U','V'); biIn.biSizeImage = (DWORD)mlen;
                biOut.biSize = sizeof(biOut); biOut.biWidth = 16; biOut.biHeight = 16; biOut.biPlanes = 1;
                biOut.biBitCount = 24; biOut.biCompression = BI_RGB; biOut.biSizeImage = 16 * 16 * 3;
                ICDECOMPRESS icd;
                memset(&icd, 0, sizeof(icd));
                icd.lpbiInput = &biIn; icd.lpInput = in_buf;
                icd.lpbiOutput = &biOut; icd.lpOutput = out_buf;
                LRESULT r = -1; DWORD seh = 0;
                SF_TRY { r = g_api.SendDriverMessage(d_iyuv, ICM_DECOMPRESS, (LPARAM)&icd, (LPARAM)sizeof(icd)); } SF_CATCH(seh) {} SF_TRY_END;
                sf_log_step(cfg, P, seed, step++, "blob_vfw_iyuv_drv", r == ICERR_OK ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_vfw_iyuv_drv", 0, 0, "skip=1");
            }
        }
    }

    if (d_mrle && g_api.CloseDriver) g_api.CloseDriver(d_mrle, 0, 0);
    if (d_iyuv && g_api.CloseDriver) g_api.CloseDriver(d_iyuv, 0, 0);
    if (h_cvid && g_api.ICClose) g_api.ICClose(h_cvid);
    if (h_msvc && g_api.ICClose) g_api.ICClose(h_msvc);
    if (h_i420 && g_api.ICClose) g_api.ICClose(h_i420);
}

static DWORD WINAPI ds_vfw_mt_worker(void *arg) {
    DWORD idx = (DWORD)(uintptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD t0 = GetTickCount();
    while ((DWORD)(GetTickCount() - t0) < 100u) {
        if (idx == 0) {
            LocalIFxParam *fx = NULL;
            if (SUCCEEDED(CoCreateInstance(&kCLSID_DSFXChorus_l, NULL, CLSCTX_INPROC_SERVER,
                                           &kIID_IDirectSoundFXChorus_l, (void **)&fx)) && fx) {
                LocalDSFXChorus c;
                if (SUCCEEDED(fx->lpVtbl->GetAllParameters(fx, &c)))
                    fx->lpVtbl->SetAllParameters(fx, &c);
                fx->lpVtbl->Release(fx);
            }
        } else if (idx == 1 && g_api.ICOpen && g_api.ICClose) {
            HIC h = g_api.ICOpen(ICTYPE_VIDEO, MAKEFOURCC('I','4','2','0'), ICMODE_DECOMPRESS);
            if (h) g_api.ICClose(h);
        } else {
            TIMECAPS tc;
            timeGetDevCaps(&tc, sizeof(tc));
            JOYCAPSW jc;
            joyGetDevCapsW(0xFFFFu, &jc, sizeof(jc));
        }
    }
    CoUninitialize();
    return 0;
}

static void ds_vfw_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, ds_vfw_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "ds_vfw", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 3: dx_leg (ddraw, dx8vb, dxva2, prntvpt, wintab32)
 * ============================================================================ */

/* Minimal stand-in IDirect3DDevice9(Ex) for headless DXVA2CreateVideoService probing */
typedef struct { void **vtbl; volatile LONG refs; } StubD3D9;
static void *g_stub_d3d9_vtbl[119];

static HRESULT WINAPI stub_d3d9_qi(StubD3D9 *o, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown_l) || IsEqualGUID(iid, &kIID_IDirect3DDevice9_l) ||
        IsEqualGUID(iid, &kIID_IDirect3DDevice9Ex_l)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI stub_d3d9_addref(StubD3D9 *o)  { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI stub_d3d9_release(StubD3D9 *o) { return (ULONG)InterlockedDecrement(&o->refs); }
/* Exact-arity i386-safe stand-in IDirect3DDevice9(Ex) stubs for DXVA2CreateVideoService */
static HRESULT WINAPI stub_d3d9_get_d3d(StubD3D9 *o, IDirect3D9 **out) { (void)o; if (out) *out = NULL; return E_FAIL; }
static HRESULT WINAPI stub_d3d9_get_caps(StubD3D9 *o, D3DCAPS9 *caps) { (void)o; (void)caps; return E_FAIL; }
static HRESULT WINAPI stub_d3d9_get_params(StubD3D9 *o, D3DDEVICE_CREATION_PARAMETERS *p) {
    (void)o; if (p) memset(p, 0, sizeof(*p)); return S_OK;
}
static HRESULT WINAPI stub_d3d9_create_rt(StubD3D9 *o, UINT w, UINT h, D3DFORMAT f, D3DMULTISAMPLE_TYPE m,
                                          DWORD q, BOOL l, IDirect3DSurface9 **s, HANDLE *sh) {
    (void)o; (void)w; (void)h; (void)f; (void)m; (void)q; (void)l; (void)sh;
    if (s) *s = NULL;
    return E_FAIL;
}
static HRESULT WINAPI stub_d3d9_stretch(StubD3D9 *o, IDirect3DSurface9 *src, const RECT *sr,
                                        IDirect3DSurface9 *dst, const RECT *dr, D3DTEXTUREFILTERTYPE f) {
    (void)o; (void)src; (void)sr; (void)dst; (void)dr; (void)f; return E_FAIL;
}
static HRESULT WINAPI stub_d3d9_create_plain(StubD3D9 *o, UINT w, UINT h, D3DFORMAT f, D3DPOOL p,
                                             IDirect3DSurface9 **s, HANDLE *sh) {
    (void)o; (void)w; (void)h; (void)f; (void)p; (void)sh;
    if (s) *s = NULL;
    return E_FAIL;
}
static HRESULT WINAPI stub_d3d9_create_sb(StubD3D9 *o, D3DSTATEBLOCKTYPE t, IDirect3DStateBlock9 **out) {
    (void)o; (void)t; if (out) *out = NULL; return E_FAIL;
}

static void init_stub_d3d9(void) {
    memset(g_stub_d3d9_vtbl, 0, sizeof(g_stub_d3d9_vtbl));
    g_stub_d3d9_vtbl[0]  = (void *)stub_d3d9_qi;
    g_stub_d3d9_vtbl[1]  = (void *)stub_d3d9_addref;
    g_stub_d3d9_vtbl[2]  = (void *)stub_d3d9_release;
    g_stub_d3d9_vtbl[6]  = (void *)stub_d3d9_get_d3d;
    g_stub_d3d9_vtbl[7]  = (void *)stub_d3d9_get_caps;
    g_stub_d3d9_vtbl[9]  = (void *)stub_d3d9_get_params;
    g_stub_d3d9_vtbl[28] = (void *)stub_d3d9_create_rt;
    g_stub_d3d9_vtbl[34] = (void *)stub_d3d9_stretch;
    g_stub_d3d9_vtbl[36] = (void *)stub_d3d9_create_plain;
    g_stub_d3d9_vtbl[59] = (void *)stub_d3d9_create_sb;
}

static void dx_leg_stage1(sf_config_t *cfg) {
    const char *P = "dx_leg";
    uint32_t step = 0;
    DWORD seh = 0;

    /* 1. ddraw: DirectDrawCreateClipper / DirectDrawCreateEx / Palette / Offscreen Surface */
    if (g_api.DirectDrawCreateEx && g_api.DirectDrawCreateClipper &&
        g_api.DirectDrawEnumerateW && g_api.DirectDrawEnumerateExW &&
        g_api.AcquireDDThreadLock && g_api.ReleaseDDThreadLock) {
        /* Deterministic EnumW / EnumExW + thread lock */
        HRESULT hr_ew = E_FAIL, hr_eew = E_FAIL;
        DWORD se1 = 0, se2 = 0;
        SF_TRY { hr_ew = g_api.DirectDrawEnumerateW(NULL, NULL); } SF_CATCH(se1) {} SF_TRY_END;
        SF_TRY { hr_eew = g_api.DirectDrawEnumerateExW(NULL, NULL, 0); } SF_CATCH(se2) {} SF_TRY_END;
        g_api.AcquireDDThreadLock();
        g_api.ReleaseDDThreadLock();
        sf_log_step(cfg, P, 0, step++, "ddraw_enum_lock", hr_ew, 0,
                    "eew=0x%08lx,seh=0x%08lx", (unsigned long)hr_eew, (unsigned long)(se1 | se2));

        /* DirectDrawCreateClipper (always headless-safe!) */
        IDirectDrawClipper *clip = NULL;
        HRESULT hr_cnull = E_FAIL; seh = 0;
        SF_TRY { hr_cnull = g_api.DirectDrawCreateClipper(0, NULL, NULL); } SF_CATCH(seh) {} SF_TRY_END;
        HRESULT hr_c = g_api.DirectDrawCreateClipper(0, &clip, NULL);
        HRESULT hr_scl = E_FAIL; DWORD rsz = 0;
        if (SUCCEEDED(hr_c) && clip) {
            struct { RGNDATAHEADER hdr; RECT rc; } rd;
            memset(&rd, 0, sizeof(rd));
            rd.hdr.dwSize = sizeof(RGNDATAHEADER);
            rd.hdr.iType = RDH_RECTANGLES;
            rd.hdr.nCount = 1;
            rd.hdr.nRgnSize = sizeof(RECT);
            rd.hdr.rcBound.right = 16; rd.hdr.rcBound.bottom = 16;
            rd.rc.right = 16; rd.rc.bottom = 16;
            hr_scl = IDirectDrawClipper_SetClipList(clip, (LPRGNDATA)&rd, 0);
            IDirectDrawClipper_GetClipList(clip, NULL, NULL, &rsz);
            IDirectDrawClipper_Release(clip);
        }
        sf_log_step(cfg, P, 0, step++, "ddraw_clipper", hr_c, 0,
                    "null=0x%08lx,scl=0x%08lx,rsz=%lu,seh=0x%08lx",
                    (unsigned long)hr_cnull, (unsigned long)hr_scl, (unsigned long)rsz, (unsigned long)seh);

        /* DirectDrawCreateEx boundary + IID_IDirectDraw7 offscreen surface + palette */
        void *ddp = NULL;
        HRESULT hr_bad = g_api.DirectDrawCreateEx(NULL, &ddp, &kIID_IDirectDraw_l, NULL);
        if (SUCCEEDED(hr_bad) && ddp) { IUnknown_Release((IUnknown *)ddp); ddp = NULL; }
        HRESULT hr_dd = g_api.DirectDrawCreateEx(NULL, &ddp, &kIID_IDirectDraw7_l, NULL);
        if (SUCCEEDED(hr_dd) && ddp) {
            IDirectDraw7 *dd7 = (IDirectDraw7 *)ddp;
            HRESULT hr_scl2 = IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL);
            IDirectDrawPalette *pal = NULL;
            PALETTEENTRY pe[256];
            for (int i = 0; i < 256; i++) { pe[i].peRed = (BYTE)i; pe[i].peGreen = (BYTE)(255 - i); pe[i].peBlue = 0x40; pe[i].peFlags = 0; }
            HRESULT hr_pal = IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal, NULL);
            DDSURFACEDESC2 sd;
            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
            sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
            sd.dwWidth = 16; sd.dwHeight = 16;
            sd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
            sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
            sd.ddpfPixelFormat.dwRGBBitCount = 8;
            IDirectDrawSurface7 *surf = NULL;
            HRESULT hr_sf = IDirectDraw7_CreateSurface(dd7, &sd, &surf, NULL);
            HRESULT hr_sp = E_FAIL, hr_lk = E_FAIL;
            if (SUCCEEDED(hr_sf) && surf) {
                if (pal) hr_sp = IDirectDrawSurface7_SetPalette(surf, pal);
                DDSURFACEDESC2 lsd;
                memset(&lsd, 0, sizeof(lsd));
                lsd.dwSize = sizeof(lsd);
                hr_lk = IDirectDrawSurface7_Lock(surf, NULL, &lsd, DDLOCK_WAIT, NULL);
                if (SUCCEEDED(hr_lk) && lsd.lpSurface) {
                    memset(lsd.lpSurface, 0x2A, 16);
                    IDirectDrawSurface7_Unlock(surf, NULL);
                }
                IDirectDrawSurface7_Release(surf);
            }
            if (pal) IDirectDrawPalette_Release(pal);
            IDirectDraw7_Release(dd7);
            sf_log_step(cfg, P, 0, step++, "ddraw7_surf_pal", hr_dd, 0,
                        "bad=0x%08lx,cl=0x%08lx,pal=%d,sf=%d,sp=%d,lk=%d",
                        (unsigned long)hr_bad, (unsigned long)hr_scl2, SUCCEEDED(hr_pal) ? 1 : 0,
                        SUCCEEDED(hr_sf) ? 1 : 0, SUCCEEDED(hr_sp) ? 1 : 0, SUCCEEDED(hr_lk) ? 1 : 0);
        } else {
            sf_log_step(cfg, P, 0, step++, "ddraw7_surf_pal", 0, 0, "skip=1");
        }
    } else {
        for (int i = 0; i < 3; i++) sf_log_step(cfg, P, 0, step++, "ddraw_skip", 0, 0, "skip=1");
    }

    /* 2. dx8vb: math & copy boundary probes (skip=1 if dx8vb.dll absent on Win11 26100) */
    if (g_api.VB_D3DXVec2Length && g_api.VB_D3DXVec3Dot && g_api.VB_D3DXMatrixIsIdentity &&
        g_api.VB_D3DXMatrixfDeterminant && g_api.VB_D3DXQuaternionIsIdentity &&
        g_api.VB_D3DColorRGBA && g_api.DXCopyMemory) {
        LocalVec2 v2 = { 3.0f, 4.0f };
        LocalVec3 a3 = { 1.0f, 2.0f, 3.0f }, b3 = { 4.0f, 5.0f, 6.0f };
        LocalMat4 m;
        memset(&m, 0, sizeof(m));
        m.m[0] = m.m[5] = m.m[10] = m.m[15] = 1.0f;
        LocalQuat q = { 0.0f, 0.0f, 0.0f, 1.0f };
        float l2 = g_api.VB_D3DXVec2Length(&v2);
        float d3 = g_api.VB_D3DXVec3Dot(&a3, &b3);
        BOOL mid = g_api.VB_D3DXMatrixIsIdentity(&m);
        float det = g_api.VB_D3DXMatrixfDeterminant(&m);
        BOOL qid = g_api.VB_D3DXQuaternionIsIdentity(&q);
        DWORD col = g_api.VB_D3DColorRGBA(10, 20, 30, 255);
        uint8_t sbuf[8] = { 1,2,3,4,5,6,7,8 }, dbuf[8] = {0};
        HRESULT hrc = g_api.DXCopyMemory(dbuf, sbuf, 8);
        sf_log_step(cfg, P, 0, step++, "dx8vb_math", hrc, 0,
                    "l2=%d,d3=%d,mid=%d,det=%d,qid=%d,col=0x%08lx,h=%016llx",
                    (int)(l2 + 0.5f), (int)(d3 + 0.5f), mid ? 1 : 0, (int)(det + 0.5f), qid ? 1 : 0,
                    (unsigned long)col, (unsigned long long)sf_hash_bytes(dbuf, 8));
    } else {
        sf_log_step(cfg, P, 0, step++, "dx8vb_math", 0, 0, "skip=1");
    }

    /* 3. dxva2: DeviceManager9 / VideoService / SW VideoProc desc / PhysicalMonitor boundary */
    if (g_api.DXVA2CreateDirect3DDeviceManager9 && g_api.DXVA2CreateVideoService &&
        g_api.GetNumberOfPhysicalMonitorsFromHMONITOR && g_api.DestroyPhysicalMonitor) {
        UINT tok = 0; IDirect3DDeviceManager9 *dm = NULL;
        HRESULT hr_null = E_FAIL; seh = 0;
        SF_TRY { hr_null = g_api.DXVA2CreateDirect3DDeviceManager9(NULL, NULL); } SF_CATCH(seh) {} SF_TRY_END;
        HRESULT hr_dm = g_api.DXVA2CreateDirect3DDeviceManager9(&tok, &dm);
        HRESULT hr_open = E_FAIL; HANDLE hdev = NULL;
        if (SUCCEEDED(hr_dm) && dm) {
            hr_open = IDirect3DDeviceManager9_OpenDeviceHandle(dm, &hdev);
            if (SUCCEEDED(hr_open) && hdev) IDirect3DDeviceManager9_CloseDeviceHandle(dm, hdev);
            IDirect3DDeviceManager9_Release(dm);
        }
        /* Do NOT log raw tok (differs per process!) — only tok != 0 */
        sf_log_step(cfg, P, 0, step++, "dxva2_devmgr", hr_dm, 0,
                    "null=0x%08lx,tok=%d,open=0x%08lx,seh=0x%08lx",
                    (unsigned long)hr_null, tok != 0, (unsigned long)hr_open, (unsigned long)seh);

        /* DXVA2CreateVideoService(NULL) -> AV on Win11 & Titania, caught cleanly by SF_TRY! */
        void *vs = NULL;
        HRESULT hr_vs_null = E_FAIL; seh = 0;
        SF_TRY { hr_vs_null = g_api.DXVA2CreateVideoService(NULL, &kIID_IDirectXVideoProcSvc_l, &vs); } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "dxva2_vs_null", hr_vs_null, 0, "seh=0x%08lx", (unsigned long)seh);

        /* Stand-in D3D9 device -> software video processor desc boundary probes */
        StubD3D9 sdev = { g_stub_d3d9_vtbl, 1 };
        IDirectXVideoProcessorService *vps = NULL;
        HRESULT hr_vs = E_FAIL; seh = 0;
        SF_TRY {
            hr_vs = g_api.DXVA2CreateVideoService((IDirect3DDevice9 *)&sdev, &kIID_IDirectXVideoProcSvc_l, (void **)&vps);
        } SF_CATCH(seh) {} SF_TRY_END;
        if (SUCCEEDED(hr_vs) && vps) {
            DXVA2_VideoDesc vd;
            memset(&vd, 0, sizeof(vd));
            vd.SampleWidth = 640; vd.SampleHeight = 480; vd.Format = D3DFMT_X8R8G8B8;
            UINT gcnt = 0; GUID *guids = NULL;
            HRESULT hr_gg = IDirectXVideoProcessorService_GetVideoProcessorDeviceGuids(vps, &vd, &gcnt, &guids);
            if (guids) CoTaskMemFree(guids);
            DXVA2_VideoProcessorCaps caps;
            memset(&caps, 0, sizeof(caps));
            HRESULT hr_gc = IDirectXVideoProcessorService_GetVideoProcessorCaps(vps, &kDXVA2_VideoProcSwDev_l, &vd, D3DFMT_X8R8G8B8, &caps);
            DXVA2_ValueRange vr;
            memset(&vr, 0, sizeof(vr));
            HRESULT hr_pr = IDirectXVideoProcessorService_GetProcAmpRange(vps, &kDXVA2_VideoProcSwDev_l, &vd, D3DFMT_X8R8G8B8, DXVA2_ProcAmp_Brightness, &vr);
            IDirectXVideoProcessorService_Release(vps);
            sf_log_step(cfg, P, 0, step++, "dxva2_vp_desc", hr_gg | hr_gc | hr_pr, 0,
                        "any=%d,dc=%u", gcnt > 0 ? 1 : 0, (unsigned)caps.DeviceCaps);
        } else {
            sf_log_step(cfg, P, 0, step++, "dxva2_vp_desc", 0, 0, "skip=1");
        }

        /* Physical monitor invalid handle boundary */
        DWORD nmon = 0, sp1 = 0, sp2 = 0;
        BOOL pm1 = FALSE, pm2 = FALSE;
        sf_gle_arm();
        SF_TRY { pm1 = g_api.GetNumberOfPhysicalMonitorsFromHMONITOR(NULL, &nmon); } SF_CATCH(sp1) {} SF_TRY_END;
        DWORD g1 = sf_gle_read();
        sf_gle_arm();
        SF_TRY { pm2 = g_api.DestroyPhysicalMonitor(NULL); } SF_CATCH(sp2) {} SF_TRY_END;
        DWORD g2 = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "dxva2_physmon_null", pm1 ? 1 : 0, g1,
                    "d=%d,g2=%lu,seh=0x%08lx", pm2 ? 1 : 0, (unsigned long)g2, (unsigned long)(sp1 | sp2));
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, P, 0, step++, "dxva2_skip", 0, 0, "skip=1");
    }

    /* 4. prntvpt: QuerySchemaVersionSupport / Open / MergeAndValidate / Convert / Close */
    if (g_api.PTQuerySchemaVersionSupport && g_api.PTOpenProvider && g_api.PTOpenProviderEx &&
        g_api.PTCloseProvider && g_api.PTReleaseMemory && g_api.PTConvertDevModeToPrintTicket &&
        g_api.PTConvertPrintTicketToDevMode && g_api.PTGetPrintCapabilities && g_api.PTMergeAndValidatePrintTicket) {
        DWORD ver = 0, spt1 = 0, spt2 = 0, spt3 = 0;
        HRESULT hr_qnull = E_FAIL, hr_cnull = E_FAIL, hr_rnull = E_FAIL;
        SF_TRY { hr_qnull = g_api.PTQuerySchemaVersionSupport(NULL, &ver); } SF_CATCH(spt1) {} SF_TRY_END;
        HRESULT hr_qbad  = g_api.PTQuerySchemaVersionSupport(L"NoSuchPrinter_p8r8_1440", &ver);
        HRESULT hr_qpdf  = g_api.PTQuerySchemaVersionSupport(L"Microsoft Print to PDF", &ver);
        SF_TRY { hr_cnull = g_api.PTCloseProvider(NULL); } SF_CATCH(spt2) {} SF_TRY_END;
        SF_TRY { hr_rnull = g_api.PTReleaseMemory(NULL); } SF_CATCH(spt3) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "prntvpt_bound", hr_qnull, 0,
                    "qbad=0x%08lx,qpdf=%d,v=%lu,cn=0x%08lx,rn=0x%08lx,seh=0x%08lx",
                    (unsigned long)hr_qbad, SUCCEEDED(hr_qpdf) ? 1 : 0, (unsigned long)ver,
                    (unsigned long)hr_cnull, (unsigned long)hr_rnull, (unsigned long)(spt1 | spt2 | spt3));

        HANDLE hpt = NULL;
        DWORD used_v = 0;
        HRESULT hr_op = g_api.PTOpenProviderEx(L"Microsoft Print to PDF", 1, 1, &hpt, &used_v);
        if (SUCCEEDED(hr_op) && hpt) {
            DEVMODEW dm;
            memset(&dm, 0, sizeof(dm));
            dm.dmSize = sizeof(dm);
            dm.dmFields = DM_PAPERSIZE | DM_ORIENTATION | DM_COPIES;
            dm.dmPaperSize = DMPAPER_LETTER;
            dm.dmOrientation = DMORIENT_LANDSCAPE;
            dm.dmCopies = 2;

            IStream *pt_stm = make_mem_stream(NULL, 0);
            IStream *res_stm = make_mem_stream(NULL, 0);
            IStream *cap_stm = make_mem_stream(NULL, 0);
            HRESULT hr_d2p = pt_stm ? g_api.PTConvertDevModeToPrintTicket(hpt, sizeof(dm), &dm, 2, pt_stm) : E_FAIL;
            LARGE_INTEGER z = {{0}};
            if (pt_stm) IStream_Seek(pt_stm, z, STREAM_SEEK_SET, NULL);
            BSTR err = NULL;
            HRESULT hr_mrg = (pt_stm && res_stm) ? g_api.PTMergeAndValidatePrintTicket(hpt, pt_stm, NULL, 2, res_stm, &err) : E_FAIL;
            if (err) { SysFreeString(err); err = NULL; }
            if (res_stm) IStream_Seek(res_stm, z, STREAM_SEEK_SET, NULL);
            ULONG cbdm = 0; DEVMODEW *dm_out = NULL;
            HRESULT hr_p2d = res_stm ? g_api.PTConvertPrintTicketToDevMode(hpt, res_stm, 0, 2, &cbdm, &dm_out, &err) : E_FAIL;
            int orient = (SUCCEEDED(hr_p2d) && dm_out) ? (int)dm_out->dmOrientation : 0;
            if (dm_out) g_api.PTReleaseMemory(dm_out);
            if (err) { SysFreeString(err); err = NULL; }
            HRESULT hr_cap = cap_stm ? g_api.PTGetPrintCapabilities(hpt, NULL, cap_stm, &err) : E_FAIL;
            if (err) { SysFreeString(err); err = NULL; }

            if (cap_stm) IStream_Release(cap_stm);
            if (res_stm) IStream_Release(res_stm);
            if (pt_stm) IStream_Release(pt_stm);
            HRESULT hr_cl = g_api.PTCloseProvider(hpt);
            sf_log_step(cfg, P, 0, step++, "prntvpt_rt", hr_d2p | hr_p2d | hr_cap | hr_cl, 0,
                        "mrg=0x%08lx,or=%d", (unsigned long)hr_mrg, orient);
        } else {
            sf_log_step(cfg, P, 0, step++, "prntvpt_rt", 0, 0, "skip=1");
        }
    } else {
        sf_log_step(cfg, P, 0, step++, "prntvpt_bound", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, step++, "prntvpt_rt", 0, 0, "skip=1");
    }

    /* 5. wintab32: WTInfoW/A + invalid handle boundary (skip=1 if absent on stock Win11 26100) */
    if (g_api.WTInfoW && g_api.WTInfoA && g_api.WTClose && g_api.WTQueueSizeGet) {
        UINT r0 = g_api.WTInfoW(0, 0, NULL);
        UINT rbad = g_api.WTInfoW(0xFFFFu, 0xFFFFu, NULL);
        UINT ra = g_api.WTInfoA(1 /* WTI_INTERFACE */, 0, NULL);
        BOOL cl = FALSE; int qs = 0;
        DWORD sw1 = 0, sw2 = 0;
        SF_TRY { cl = g_api.WTClose(NULL); } SF_CATCH(sw1) {} SF_TRY_END;
        SF_TRY { qs = g_api.WTQueueSizeGet(NULL); } SF_CATCH(sw2) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "wintab_s1", r0 > 0 ? 1 : 0, 0,
                    "bad=%u,ra=%d,cl=%d,qs=%d,seh=0x%08lx",
                    (unsigned)rbad, ra > 0 ? 1 : 0, cl ? 1 : 0, qs, (unsigned long)(sw1 | sw2));
    } else {
        sf_log_step(cfg, P, 0, step++, "wintab_s1", 0, 0, "skip=1");
    }
}

static void dx_leg_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "dx_leg";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x33330008ULL);

    IDirectDrawClipper *clips[4] = {0};
    HANDLE              hpts[2]  = {0};
    IDirect3DDeviceManager9 *dms[2] = {0};
    int pt_avail = 0;

    if (g_api.PTOpenProvider && g_api.PTCloseProvider) {
        HANDLE ph = NULL;
        if (SUCCEEDED(g_api.PTOpenProvider(L"Microsoft Print to PDF", 1, &ph)) && ph) {
            pt_avail = 1;
            g_api.PTCloseProvider(ph);
        }
    }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 6u;
        uint32_t arg = sf_rng_u32(&rng);
        sf_set_ctx(cfg, P, seed, step, "dx_s2");

        if (op == 0) {
            if (g_api.DirectDrawCreateClipper) {
                uint32_t s = arg & 3u;
                if (clips[s]) { IDirectDrawClipper_Release(clips[s]); clips[s] = NULL; }
                HRESULT hr = g_api.DirectDrawCreateClipper(0, &clips[s], NULL);
                sf_log_step(cfg, P, seed, step, "dd_clip_new", hr, 0, "ok=%d", clips[s] != NULL);
            } else {
                sf_log_step(cfg, P, seed, step, "dd_clip_new", 0, 0, "skip=1");
            }
        } else if (op == 1) {
            uint32_t s = arg & 3u;
            HRESULT hr = S_FALSE; DWORD rsz = 0;
            if (clips[s]) {
                if (arg & 4u) {
                    struct { RGNDATAHEADER hdr; RECT rc; } rd;
                    memset(&rd, 0, sizeof(rd));
                    rd.hdr.dwSize = sizeof(RGNDATAHEADER);
                    rd.hdr.iType = RDH_RECTANGLES;
                    rd.hdr.nCount = 1;
                    rd.hdr.nRgnSize = sizeof(RECT);
                    rd.rc.left = (LONG)(arg % 16u);
                    rd.rc.top = (LONG)((arg >> 4) % 16u);
                    rd.rc.right = rd.rc.left + 8;
                    rd.rc.bottom = rd.rc.top + 8;
                    rd.hdr.rcBound = rd.rc;
                    hr = IDirectDrawClipper_SetClipList(clips[s], (LPRGNDATA)&rd, 0);
                } else {
                    hr = IDirectDrawClipper_SetClipList(clips[s], NULL, 0);
                }
                IDirectDrawClipper_GetClipList(clips[s], NULL, NULL, &rsz);
            }
            sf_log_step(cfg, P, seed, step, "dd_clip_set", hr, 0, "rsz=%lu", (unsigned long)rsz);
        } else if (op == 2) {
            if (pt_avail && g_api.PTOpenProvider && g_api.PTCloseProvider) {
                uint32_t s = arg & 1u;
                if (hpts[s]) { g_api.PTCloseProvider(hpts[s]); hpts[s] = NULL; }
                const WCHAR *name = (arg & 2u) ? L"Microsoft Print to PDF" : L"BogusPrinter_p8r8";
                HRESULT hr = g_api.PTOpenProvider(name, 1, &hpts[s]);
                sf_log_step(cfg, P, seed, step, "pt_open", SUCCEEDED(hr) ? 1 : 0, 0, "v=%u", (arg >> 1) & 1u);
            } else {
                sf_log_step(cfg, P, seed, step, "pt_open", 0, 0, "skip=1");
            }
        } else if (op == 3) {
            if (pt_avail && g_api.PTConvertDevModeToPrintTicket && g_api.PTMergeAndValidatePrintTicket) {
                uint32_t s = arg & 1u;
                if (hpts[s]) {
                    DEVMODEW dm;
                    memset(&dm, 0, sizeof(dm));
                    dm.dmSize = sizeof(dm);
                    dm.dmFields = DM_ORIENTATION | DM_COPIES;
                    dm.dmOrientation = (arg & 4u) ? DMORIENT_LANDSCAPE : DMORIENT_PORTRAIT;
                    dm.dmCopies = (short)(1 + (arg % 5u));
                    IStream *st1 = make_mem_stream(NULL, 0);
                    IStream *st2 = make_mem_stream(NULL, 0);
                    HRESULT hr1 = st1 ? g_api.PTConvertDevModeToPrintTicket(hpts[s], sizeof(dm), &dm, arg % 3u, st1) : E_FAIL;
                    LARGE_INTEGER z = {{0}};
                    if (st1) IStream_Seek(st1, z, STREAM_SEEK_SET, NULL);
                    BSTR err = NULL;
                    HRESULT hr2 = (st1 && st2) ? g_api.PTMergeAndValidatePrintTicket(hpts[s], st1, NULL, arg % 3u, st2, &err) : E_FAIL;
                    if (err) SysFreeString(err);
                    if (st1) IStream_Release(st1);
                    if (st2) IStream_Release(st2);
                    sf_log_step(cfg, P, seed, step, "pt_dm_mrg", hr1, 0, "mrg=0x%08lx", (unsigned long)hr2);
                } else {
                    sf_log_step(cfg, P, seed, step, "pt_dm_mrg", -1, 0, "empty=1");
                }
            } else {
                sf_log_step(cfg, P, seed, step, "pt_dm_mrg", 0, 0, "skip=1");
            }
        } else if (op == 4) {
            if (g_api.DXVA2CreateDirect3DDeviceManager9) {
                uint32_t s = arg & 1u;
                if (dms[s]) { IDirect3DDeviceManager9_Release(dms[s]); dms[s] = NULL; }
                UINT tok = 0;
                HRESULT hr = g_api.DXVA2CreateDirect3DDeviceManager9(&tok, &dms[s]);
                sf_log_step(cfg, P, seed, step, "dxva2_dm_new", hr, 0, "tok=%d", tok != 0);
            } else {
                sf_log_step(cfg, P, seed, step, "dxva2_dm_new", 0, 0, "skip=1");
            }
        } else {
            uint32_t s = arg & 3u;
            int did = 0;
            if (clips[s]) { IDirectDrawClipper_Release(clips[s]); clips[s] = NULL; did = 1; }
            else if (hpts[s & 1u] && g_api.PTCloseProvider) { g_api.PTCloseProvider(hpts[s & 1u]); hpts[s & 1u] = NULL; did = 2; }
            sf_log_step(cfg, P, seed, step, "dx_rel", did, 0, "");
        }
    }

    for (int i = 0; i < 4; i++) if (clips[i]) IDirectDrawClipper_Release(clips[i]);
    for (int i = 0; i < 2; i++) {
        if (hpts[i] && g_api.PTCloseProvider) g_api.PTCloseProvider(hpts[i]);
        if (dms[i]) IDirect3DDeviceManager9_Release(dms[i]);
    }
}

static void dx_leg_stage3a(sf_config_t *cfg) {
    const char *P = "dx_leg";
    uint32_t step = 5000;

    HANDLE hpt = NULL;
    if (g_api.PTOpenProvider)
        g_api.PTOpenProvider(L"Microsoft Print to PDF", 1, &hpt);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A330008ULL);

        /* 1. Mutated PrintTicket XML -> PTMergeAndValidatePrintTicket */
        {
            uint8_t buf[1024];
            memset(buf, 0, sizeof(buf));
            size_t slen = sizeof(kSeedPrintTicketXml) - 1;
            memcpy(buf, kSeedPrintTicketXml, slen);
            size_t mlen = sf_mutate_blob(&rng, buf, slen, 768);
            if (hpt && g_api.PTMergeAndValidatePrintTicket) {
                IStream *base_s = make_mem_stream(buf, (ULONG)mlen);
                IStream *res_s = make_mem_stream(NULL, 0);
                BSTR volatile err = NULL;
                volatile HRESULT hr = E_FAIL; volatile DWORD seh = 0;
                SF_TRY {
                    BSTR lerr = NULL;
                    if (base_s && res_s)
                        hr = g_api.PTMergeAndValidatePrintTicket(hpt, base_s, NULL, 2, res_s, &lerr);
                    err = lerr;
                } SF_CATCH(seh) {} SF_TRY_END;
                if (err) SysFreeString(err);
                if (res_s) IStream_Release(res_s);
                if (base_s) IStream_Release(base_s);
                sf_log_step(cfg, P, seed, step++, "blob_pt_merge", SUCCEEDED(hr) ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_pt_merge", 0, 0, "skip=1");
            }
        }

        /* 2. Mutated PrintTicket XML -> PTConvertPrintTicketToDevMode */
        {
            uint8_t buf[1024];
            memset(buf, 0, sizeof(buf));
            size_t slen = sizeof(kSeedPrintTicketXml) - 1;
            memcpy(buf, kSeedPrintTicketXml, slen);
            size_t mlen = sf_mutate_blob(&rng, buf, slen, 768);
            if (hpt && g_api.PTConvertPrintTicketToDevMode && g_api.PTReleaseMemory) {
                IStream *pt_s = make_mem_stream(buf, (ULONG)mlen);
                ULONG cbdm = 0; DEVMODEW *volatile dm_out = NULL; BSTR volatile err = NULL;
                volatile HRESULT hr = E_FAIL; volatile DWORD seh = 0;
                SF_TRY {
                    DEVMODEW *ldm = NULL; BSTR lerr = NULL;
                    if (pt_s)
                        hr = g_api.PTConvertPrintTicketToDevMode(hpt, pt_s, 0, 2, &cbdm, &ldm, &lerr);
                    dm_out = ldm; err = lerr;
                } SF_CATCH(seh) {} SF_TRY_END;
                if (dm_out) g_api.PTReleaseMemory(dm_out);
                if (err) SysFreeString(err);
                if (pt_s) IStream_Release(pt_s);
                sf_log_step(cfg, P, seed, step++, "blob_pt_to_dm", SUCCEEDED(hr) ? 1 : 0, 0, "seh=0x%08lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, P, seed, step++, "blob_pt_to_dm", 0, 0, "skip=1");
            }
        }
    }

    if (hpt && g_api.PTCloseProvider) g_api.PTCloseProvider(hpt);
}

static DWORD WINAPI dx_leg_mt_worker(void *arg) {
    DWORD idx = (DWORD)(uintptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD t0 = GetTickCount();
    /* Omit PTOpenProvider from tight MTA stress: Print Spooler COM/RPC deadlocks on Win11. */
    for (int it = 0; it < 64 && (DWORD)(GetTickCount() - t0) < 100u; it++) {
        if ((idx == 0 || (idx == 2 && (it & 1) == 0)) && g_api.DirectDrawCreateClipper) {
            IDirectDrawClipper *c = NULL;
            if (SUCCEEDED(g_api.DirectDrawCreateClipper(0, &c, NULL)) && c)
                IDirectDrawClipper_Release(c);
        } else if (g_api.DXVA2CreateDirect3DDeviceManager9) {
            UINT tok = 0; IDirect3DDeviceManager9 *dm = NULL;
            if (SUCCEEDED(g_api.DXVA2CreateDirect3DDeviceManager9(&tok, &dm)) && dm)
                IDirect3DDeviceManager9_Release(dm);
        } else {
            Sleep(1);
        }
    }
    CoUninitialize();
    return 0;
}

static void dx_leg_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, dx_leg_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "dx_leg", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * Main Entry Point
 * ============================================================================ */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int prc = sf_parse_args(&cfg, argc, argv);
    if (prc > 0) return 0;
    if (prc < 0) return 2;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_apis();
    init_stub_d3d9();
    int mf_up = 0;
    if (g_api.MFStartup && SUCCEEDED(g_api.MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET)))
        mf_up = 1;
    sf_veh_begin();

    if (!sf_make_temp_dir(g_tmp_root, MAX_PATH, L"p8r8_fuzz")) {
        fprintf(stderr, "FAIL: sf_make_temp_dir failed\n");
        return 1;
    }

    HANDLE wd_h = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "mf_rw")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) mf_rw_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                mf_rw_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            mf_rw_stage3a(&cfg);
            mf_rw_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "ds_vfw")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) ds_vfw_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                ds_vfw_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            ds_vfw_stage3a(&cfg);
            ds_vfw_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "dx_leg")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) dx_leg_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                dx_leg_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            dx_leg_stage3a(&cfg);
            dx_leg_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd_h);
    sf_veh_end();
    sf_rm_tree(g_tmp_root);
    if (mf_up && g_api.MFShutdown) g_api.MFShutdown();
    CoUninitialize();

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8R8_FUZZ_MEDIA_GPU_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds,
                   (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8R8_FUZZ_MEDIA_GPU_1440 FAILED (%u failures)\n", cfg.failures);
    return 1;
}
