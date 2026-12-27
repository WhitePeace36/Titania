/*
 * Wave 1436 regression test: SAPI i386 ABI & COM hardening, Audio Resampler MFT
 * (Win11 26100 64-tap filter / upsampling drain boundary / duration rounding /
 * INCOMPLETE flag parity), VideoProcessorMFT no-FFmpeg passthrough 2D copy, and
 * ASF Extended Stream Properties (14e6a5cb) bitrate parsing in qasf/WMAsfReader.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmreg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <math.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- GUIDs ---- */
static const GUID kIID_IUnknown               = {0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};

/* SAPI */
static const GUID kCLSID_SpMMAudioOut         = {0xa8c680eb,0x3d32,0x11d2,{0x9e,0xe7,0x00,0xc0,0x4f,0x79,0x73,0x96}};
static const GUID kCLSID_SpVoice              = {0x96749377,0x3391,0x11d2,{0x9e,0xe3,0x00,0xc0,0x4f,0x79,0x73,0x96}};
static const GUID kCLSID_SpSharedRecognizer   = {0x3bee4890,0x4fe9,0x4a37,{0x8c,0x1e,0x5e,0x7e,0x12,0x79,0x1c,0x1f}};
static const GUID kCLSID_SpObjectTokenEnum    = {0x3918d75f,0x0acb,0x41f2,{0xb7,0x33,0xef,0xde,0xaa,0x2b,0xc6,0x55}};
static const GUID kCLSID_SpResourceManager    = {0x96749373,0x3391,0x11d2,{0x9e,0xe3,0x00,0xc0,0x4f,0x79,0x73,0x96}};
static const GUID kIID_ISpAudio               = {0xc05c768f,0xfae8,0x4ec2,{0x8e,0x07,0x33,0x83,0x21,0xc1,0x24,0x52}};
static const GUID kIID_ISpEventSource         = {0xbe7a9cce,0x5f9e,0x11d2,{0x96,0x0f,0x00,0xc0,0x4f,0x8e,0xe6,0x28}};
static const GUID kIID_ISpVoice               = {0x6c44df74,0x72b9,0x4992,{0xa1,0xec,0xef,0x99,0x6e,0x04,0x22,0xd4}};
static const GUID kIID_ISpRecognizer          = {0xc2b5f241,0xdaa0,0x4507,{0x9e,0x16,0x5a,0x1e,0xaa,0x2b,0x7a,0x5c}};
static const GUID kIID_ISpObjectTokenEnumBldr = {0x06b64f9f,0x7fda,0x11d2,{0xb4,0xf2,0x00,0xc0,0x4f,0x79,0x73,0x96}};
static const GUID kIID_ISpResourceManager     = {0x93384e18,0x5014,0x43d5,{0xad,0xbb,0xa7,0x8e,0x05,0x59,0x26,0xbd}};
static const GUID kSPDFID_WaveFormatEx        = {0xc31adbae,0x527f,0x4ff5,{0xa2,0x30,0xf6,0x2b,0xb6,0x1f,0xf7,0x0c}};

/* MF */
static const GUID kCLSID_CResamplerMediaObject = {0xf447b69e,0x1884,0x4a7e,{0x80,0x55,0x34,0x6f,0x74,0xd6,0xed,0xb3}};
static const GUID kCLSID_VideoProcessorMFT     = {0x88753b26,0x5b24,0x49bd,{0xb2,0xe7,0x0c,0x44,0x5c,0x78,0xc9,0x82}};
static const GUID kCLSID_MSH264DecoderMFT      = {0x62ce7e72,0x4c71,0x4d20,{0xb1,0x5d,0x45,0x28,0x31,0xa8,0x7d,0x9d}};
static const GUID kIID_IMFTransform            = {0xbf94c121,0x5b05,0x4e6f,{0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d}};
static const GUID kIID_IMF2DBuffer             = {0x7dc9d5f9,0x9ed9,0x44ec,{0x9b,0xbf,0x06,0x00,0xbb,0x58,0x9f,0xbb}};
static const GUID kMFMediaType_Audio           = {0x73647561,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMFMediaType_Video           = {0x73646976,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMFAudioFormat_PCM           = {0x00000001,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMFAudioFormat_Float         = {0x00000003,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMFVideoFormat_RGB32         = {0x00000016,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMF_MT_MAJOR_TYPE            = {0x48eba18e,0xf8c9,0x4687,{0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f}};
static const GUID kMF_MT_SUBTYPE               = {0xf7e34c9a,0x42e8,0x4714,{0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5}};
static const GUID kMF_MT_FRAME_SIZE            = {0x1652c33d,0xd6b2,0x4012,{0xb8,0x34,0x72,0x03,0x08,0x49,0xa3,0x7d}};
static const GUID kMF_MT_AUDIO_CH              = {0x37e48bf5,0x645e,0x4c5b,{0x89,0xde,0xad,0xa9,0xe2,0x9b,0x69,0x6a}};
static const GUID kMF_MT_AUDIO_RATE            = {0x5faeeae7,0x0290,0x4c31,{0x9e,0x8a,0xc5,0x34,0xf6,0x8d,0x9d,0xba}};
static const GUID kMF_MT_AUDIO_BITS            = {0xf2deb57f,0x40fa,0x4764,{0xaa,0x33,0xed,0x4f,0x2d,0x1f,0xf6,0x69}};
static const GUID kMF_MT_AUDIO_ALIGN           = {0x322de230,0x9eeb,0x43bd,{0xab,0x7a,0xff,0x41,0x22,0x51,0x54,0x1d}};
static const GUID kMF_MT_AUDIO_BPS             = {0x1aab75c8,0xcfef,0x451c,{0xab,0x95,0xac,0x03,0x4b,0x8e,0x17,0x31}};
static const GUID kMF_MT_MIN_DISP_APERTURE     = {0xd7388766,0x18fe,0x48c6,{0xa1,0x77,0xee,0x89,0x48,0x67,0xc8,0xc4}};

/* DirectShow / qasf */
static const GUID kCLSID_FilterGraph           = {0xe436ebb3,0x524f,0x11ce,{0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kCLSID_WMAsfReader           = {0x187463a0,0x5bb7,0x11d3,{0xac,0xbe,0x00,0x80,0xc7,0x5e,0x24,0x6e}};
static const GUID kIID_IFilterGraph            = {0x56a8689f,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IBaseFilter             = {0x56a86895,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IFileSourceFilter       = {0x56a868a6,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kFORMAT_VideoInfo            = {0x05589f80,0xc356,0x11ce,{0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a}};
static const GUID kFORMAT_VideoInfo2           = {0xf72a76a0,0xeb0a,0x11d0,{0xac,0xe4,0x00,0x00,0xc0,0xcc,0x16,0xba}};

/* ---- 1. SAPI ABI layout & COM hardening ---- */
typedef struct {
    LONG cbFreeBuffSpace;
    ULONG cbNonBlockingIO;
    DWORD State;
    ULONGLONG CurSeekPos;
    ULONGLONG CurDevicePos;
    DWORD dwAudioLevel;
    DWORD dwReserved2;
} SPAUDIOSTATUS_t;

typedef struct {
    ULONG ulMsMinNotification;
    ULONG ulMsBufferSize;
    ULONG ulMsEventBias;
} SPAUDIOBUFFERINFO_t;

typedef struct {
    ULONGLONG ullEventInterest;
    ULONGLONG ullQueuedInterest;
    ULONG ulCount;
} SPEVENTSOURCEINFO_t;

typedef struct {
    ULONG ulCurrentStream;
    ULONG ulLastStreamQueued;
    HRESULT hrLastResult;
    DWORD dwRunningState;
    ULONG ulInputWordPos;
    ULONG ulInputWordLen;
    ULONG ulInputSentPos;
    ULONG ulInputSentLen;
    LONG lBookmarkId;
    USHORT PhonemeId;
    DWORD VisemeId;
    DWORD dwReserved1;
    DWORD dwReserved2;
} SPVOICESTATUS_t;

typedef struct {
    SPAUDIOSTATUS_t AudioStatus;
    ULONGLONG ullRecognitionStreamPos;
    ULONG ulStreamNumber;
    ULONG ulNumActive;
    GUID clsidEngine;
    ULONG cLangIDs;
    WORD aLangID[20];
    ULONGLONG ullRecognitionStreamTime;
} SPRECOGNIZERSTATUS_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(void *, IStream *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *Revert)(void *);
    HRESULT (WINAPI *LockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(void *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(void *, IStream **);
    HRESULT (WINAPI *GetFormat)(void *, GUID *, WAVEFORMATEX **);
    HRESULT (WINAPI *SetState)(void *, DWORD, ULONGLONG);
    HRESULT (WINAPI *SetFormat)(void *, const GUID *, const WAVEFORMATEX *);
    HRESULT (WINAPI *GetStatus)(void *, SPAUDIOSTATUS_t *);
    HRESULT (WINAPI *SetBufferInfo)(void *, const SPAUDIOBUFFERINFO_t *);
    HRESULT (WINAPI *GetBufferInfo)(void *, SPAUDIOBUFFERINFO_t *);
    HRESULT (WINAPI *GetDefaultFormat)(void *, GUID *, WAVEFORMATEX **);
    HANDLE  (WINAPI *EventHandle)(void *);
    HRESULT (WINAPI *GetVolumeLevel)(void *, ULONG *);
    HRESULT (WINAPI *SetVolumeLevel)(void *, ULONG);
    HRESULT (WINAPI *GetBufferNotifySize)(void *, ULONG *);
    HRESULT (WINAPI *SetBufferNotifySize)(void *, ULONG);
} ISpAudio_v;
typedef struct { const ISpAudio_v *vt; } ISpAudio_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetNotifySink)(void *, void *);
    HRESULT (WINAPI *SetNotifyWindowMessage)(void *, HANDLE, UINT, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackFunction)(void *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackInterface)(void *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyWin32Event)(void *);
    HRESULT (WINAPI *WaitForNotifyEvent)(void *, DWORD);
    HANDLE  (WINAPI *GetNotifyEventHandle)(void *);
    HRESULT (WINAPI *SetInterest)(void *, ULONGLONG, ULONGLONG);
    HRESULT (WINAPI *GetEvents)(void *, ULONG, void *, ULONG *);
    HRESULT (WINAPI *GetInfo)(void *, SPEVENTSOURCEINFO_t *);
} ISpEventSource_v;
typedef struct { const ISpEventSource_v *vt; } ISpEventSource_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetNotifySink)(void *, void *);
    HRESULT (WINAPI *SetNotifyWindowMessage)(void *, HANDLE, UINT, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackFunction)(void *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackInterface)(void *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyWin32Event)(void *);
    HRESULT (WINAPI *WaitForNotifyEvent)(void *, DWORD);
    HANDLE  (WINAPI *GetNotifyEventHandle)(void *);
    HRESULT (WINAPI *SetInterest)(void *, ULONGLONG, ULONGLONG);
    HRESULT (WINAPI *GetEvents)(void *, ULONG, void *, ULONG *);
    HRESULT (WINAPI *GetInfo)(void *, SPEVENTSOURCEINFO_t *);
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetOutputObjectToken)(void *, void **);
    HRESULT (WINAPI *GetOutputStream)(void *, void **);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *SetVoice)(void *, void *);
    HRESULT (WINAPI *GetVoice)(void *, void **);
    HRESULT (WINAPI *Speak)(void *, const WCHAR *, DWORD, ULONG *);
    HRESULT (WINAPI *SpeakStream)(void *, IStream *, DWORD, ULONG *);
    HRESULT (WINAPI *GetStatus)(void *, SPVOICESTATUS_t *, WCHAR **);
} ISpVoice_v;
typedef struct { const ISpVoice_v *vt; } ISpVoice_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetPropertyNum)(void *, const WCHAR *, LONG);
    HRESULT (WINAPI *GetPropertyNum)(void *, const WCHAR *, LONG *);
    HRESULT (WINAPI *SetPropertyString)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetPropertyString)(void *, const WCHAR *, WCHAR **);
    HRESULT (WINAPI *SetRecognizer)(void *, void *);
    HRESULT (WINAPI *GetRecognizer)(void *, void **);
    HRESULT (WINAPI *SetInput)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetInputObjectToken)(void *, void **);
    HRESULT (WINAPI *GetInputStream)(void *, void **);
    HRESULT (WINAPI *CreateRecoContext)(void *, IUnknown **);
    HRESULT (WINAPI *GetRecoProfile)(void *, void **);
    HRESULT (WINAPI *SetRecoProfile)(void *, void *);
    HRESULT (WINAPI *IsSharedInstance)(void *);
    HRESULT (WINAPI *GetRecoState)(void *, DWORD *);
    HRESULT (WINAPI *SetRecoState)(void *, DWORD);
    HRESULT (WINAPI *GetStatus)(void *, SPRECOGNIZERSTATUS_t *);
} ISpRecognizer_v;
typedef struct { const ISpRecognizer_v *vt; } ISpRecognizer_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *Item)(void *, ULONG, void **);
    HRESULT (WINAPI *GetCount)(void *, ULONG *);
    HRESULT (WINAPI *SetAttribs)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *AddTokens)(void *, ULONG, void **);
    HRESULT (WINAPI *AddTokensFromDataKey)(void *, void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *AddTokensFromTokenEnum)(void *, void *);
} ISpTokEnumBldr_v;
typedef struct { const ISpTokEnumBldr_v *vt; } ISpTokEnumBldr_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryService)(void *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *SetObject)(void *, const GUID *, IUnknown *);
} ISpResMgr_v;
typedef struct { const ISpResMgr_v *vt; } ISpResMgr_t;

/* Fake IUnknown whose QI returns a broken COM pointer to verify SetInput probing */
typedef struct {
    const IUnknownVtbl *vt;
    void *bad_target;
} BadQiUnk_t;
static HRESULT WINAPI bad_qi_fn(IUnknown *self, REFIID riid, void **ppv)
{
    BadQiUnk_t *b = (BadQiUnk_t *)self;
    if (IsEqualGUID(riid, &kIID_IUnknown)) { *ppv = self; return S_OK; }
    *ppv = b->bad_target;
    return S_OK;
}
static ULONG WINAPI bad_addref_fn(IUnknown *self) { (void)self; return 2; }
static ULONG WINAPI bad_rel_fn(IUnknown *self) { (void)self; return 1; }
static const IUnknownVtbl kBadQiUnkVt = { bad_qi_fn, bad_addref_fn, bad_rel_fn };

static void test_sapi_abi_and_hardening(void)
{
    CHECK(sizeof(SPAUDIOSTATUS_t) == 40, "sizeof(SPAUDIOSTATUS)=%u (expect 40)", (unsigned)sizeof(SPAUDIOSTATUS_t));
    CHECK(sizeof(SPEVENTSOURCEINFO_t) == 24, "sizeof(SPEVENTSOURCEINFO)=%u (expect 24)", (unsigned)sizeof(SPEVENTSOURCEINFO_t));
    CHECK(sizeof(SPRECOGNIZERSTATUS_t) == 128, "sizeof(SPRECOGNIZERSTATUS)=%u (expect 128)", (unsigned)sizeof(SPRECOGNIZERSTATUS_t));

    /* SpMMAudioOut: GetStatus, SetBufferInfo/GetBufferInfo, SetFormat/GetFormat, EventSource GetInfo */
    ISpAudio_t *aud = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpMMAudioOut, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpAudio, (void **)&aud);
    CHECK(hr == S_OK && aud != NULL, "SpMMAudioOut CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (aud) {
        SPAUDIOSTATUS_t st;
        memset(&st, 0xAA, sizeof(st));
        CHECK(aud->vt->GetStatus(aud, &st) == S_OK, "SpMMAudioOut GetStatus");
        CHECK(st.cbFreeBuffSpace == 65536 && st.CurSeekPos == 0 && st.CurDevicePos == 0 && st.dwReserved2 == 0,
              "SPAUDIOSTATUS fields at Win11 offsets (free=%ld seek=%llu dev=%llu res=%lu)",
              (long)st.cbFreeBuffSpace, (unsigned long long)st.CurSeekPos,
              (unsigned long long)st.CurDevicePos, (unsigned long)st.dwReserved2);

        SPAUDIOBUFFERINFO_t bi = { 50, 500, 10 }, bi2 = { 0, 0, 0 };
        CHECK(aud->vt->SetBufferInfo(aud, &bi) == S_OK && aud->vt->GetBufferInfo(aud, &bi2) == S_OK &&
              bi2.ulMsMinNotification == 50 && bi2.ulMsBufferSize == 500 && bi2.ulMsEventBias == 10,
              "SpMMAudioOut Set/GetBufferInfo");

        WAVEFORMATEX wfx = {0};
        wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 2; wfx.nSamplesPerSec = 44100;
        wfx.wBitsPerSample = 16; wfx.nBlockAlign = 4; wfx.nAvgBytesPerSec = 176400;
        CHECK(aud->vt->SetFormat(aud, &kSPDFID_WaveFormatEx, &wfx) == S_OK, "SpMMAudioOut SetFormat");
        GUID fg = {0}; WAVEFORMATEX *pwfx = NULL;
        CHECK(aud->vt->GetFormat(aud, &fg, &pwfx) == S_OK && pwfx != NULL && pwfx->nSamplesPerSec == 44100,
              "SpMMAudioOut GetFormat");
        if (pwfx) CoTaskMemFree(pwfx);

        ISpEventSource_t *es = NULL;
        if (aud->vt->QI(aud, &kIID_ISpEventSource, (void **)&es) == S_OK && es) {
            const ULONGLONG fc = (1ULL << 30) | (1ULL << 33); /* SPFEI_FLAGCHECK */
            const ULONGLONG evm = 0x123456789abcdef0ULL | fc, qm = 0xfedcba9876543210ULL | fc;
            CHECK(es->vt->SetInterest(es, evm, qm) == S_OK, "SetInterest");
            SPEVENTSOURCEINFO_t ei;
            memset(&ei, 0x55, sizeof(ei));
            CHECK(es->vt->GetInfo(es, &ei) == S_OK &&
                  ei.ullEventInterest == evm &&
                  ei.ullQueuedInterest == qm &&
                  ei.ulCount == 0, "SPEVENTSOURCEINFO layout");
            es->vt->Release(es);
        }
        aud->vt->Release(aud);
    }

    /* SpSharedRecognizer::GetStatus -> 128B SPRECOGNIZERSTATUS with aligned tail */
    ISpRecognizer_t *reco = NULL;
    hr = CoCreateInstance(&kCLSID_SpSharedRecognizer, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpRecognizer, (void **)&reco);
    CHECK(hr == S_OK && reco != NULL, "SpSharedRecognizer CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (reco) {
        SPRECOGNIZERSTATUS_t rst;
        memset(&rst, 0xBB, sizeof(rst));
        CHECK(reco->vt->GetStatus(reco, &rst) == S_OK &&
              rst.cLangIDs == 1 && rst.aLangID[0] == 0x0409 && rst.ullRecognitionStreamTime == 0,
              "SPRECOGNIZERSTATUS layout (cLang=%lu lang0=0x%x time=%llu)",
              (unsigned long)rst.cLangIDs, (unsigned)rst.aLangID[0], (unsigned long long)rst.ullRecognitionStreamTime);
        reco->vt->Release(reco);
    }

    /* Hardening: reject null-slot / truncated fake COM vtables safely */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(page != NULL, "VirtualAlloc 2-page guard region");
    if (page) {
        VirtualAlloc(page, 4096, MEM_COMMIT, PAGE_READWRITE);
        /* Place a 3-slot vtable with NULL slot 2 right at the end of page 0 (followed by unmapped page 1) */
        void **null_vt = (void **)(page + 64);
        null_vt[0] = (void *)test_sapi_abi_and_hardening;
        null_vt[1] = (void *)test_sapi_abi_and_hardening;
        null_vt[2] = NULL; /* Release slot NULL -> rejected by check_slots_nonnull=true */
        void *null_obj = (void *)page;
        *(void **)null_obj = null_vt;

        /* 3-slot non-null vtable placed right before the unmapped guard page -> fails >3-slot probes */
        void **trunc_vt = (void **)(page + 4096 - 3 * sizeof(void *));
        trunc_vt[0] = (void *)test_sapi_abi_and_hardening;
        trunc_vt[1] = (void *)test_sapi_abi_and_hardening;
        trunc_vt[2] = (void *)test_sapi_abi_and_hardening;
        void *trunc_obj = (void *)(page + 16);
        *(void **)trunc_obj = trunc_vt;

        ISpVoice_t *voice = NULL;
        if (CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, (void **)&voice) == S_OK && voice) {
            const ULONGLONG fc = (1ULL << 30) | (1ULL << 33); /* SPFEI_FLAGCHECK */
            const ULONGLONG evm = 0x1122334455667788ULL | fc, qm = 0x8877665544332211ULL | fc;
            CHECK(voice->vt->SetInterest(voice, evm, qm) == S_OK,
                  "SpVoice::SetInterest");
            SPEVENTSOURCEINFO_t vei;
            memset(&vei, 0x55, sizeof(vei));
            CHECK(voice->vt->GetInfo(voice, &vei) == S_OK &&
                  vei.ullEventInterest == evm &&
                  vei.ullQueuedInterest == qm &&
                  vei.ulCount == 0,
                  "SpVoice::GetInfo does not deadlock and returns expected interests");
            SPVOICESTATUS_t vst;
            memset(&vst, 0xCC, sizeof(vst));
            CHECK(voice->vt->GetStatus(voice, &vst, NULL) == S_OK &&
                  vst.dwRunningState == 1 && vst.ulCurrentStream == 0,
                  "SpVoice::GetStatus returns SPRS_DONE (state=%lu cur=%lu)",
                  (unsigned long)vst.dwRunningState, (unsigned long)vst.ulCurrentStream);
            CHECK(voice->vt->SetOutput(voice, (IUnknown *)null_obj, FALSE) == E_INVALIDARG,
                  "SpVoice::SetOutput rejects NULL-slot vtable");
            CHECK(voice->vt->SetVoice(voice, trunc_obj) == E_INVALIDARG,
                  "SpVoice::SetVoice rejects truncated <19-slot vtable");
            voice->vt->Release(voice);
        }
        ISpRecognizer_t *reco2 = NULL;
        if (CoCreateInstance(&kCLSID_SpSharedRecognizer, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpRecognizer, (void **)&reco2) == S_OK && reco2) {
            BadQiUnk_t bad_unk = { &kBadQiUnkVt, null_obj };
            CHECK(reco2->vt->SetInput(reco2, (IUnknown *)&bad_unk, FALSE) == E_INVALIDARG,
                  "SpSharedRecognizer::SetInput rejects bad QI target vtable");
            reco2->vt->Release(reco2);
        }
        ISpResMgr_t *rm = NULL;
        if (CoCreateInstance(&kCLSID_SpResourceManager, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpResourceManager, (void **)&rm) == S_OK && rm) {
            CHECK(rm->vt->SetObject(rm, &kIID_IUnknown, (IUnknown *)null_obj) == E_INVALIDARG,
                  "SpResourceManager::SetObject rejects NULL-slot vtable");
            rm->vt->Release(rm);
        }
        ISpTokEnumBldr_t *eb = NULL;
        if (CoCreateInstance(&kCLSID_SpObjectTokenEnum, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpObjectTokenEnumBldr, (void **)&eb) == S_OK && eb) {
            eb->vt->SetAttribs(eb, L"Gender=Female", NULL);
            void *arr[1] = { trunc_obj };
            CHECK(eb->vt->AddTokens(eb, 1, arr) == E_INVALIDARG,
                  "SpObjectTokenEnum::AddTokens rejects truncated <25-slot vtable");
            CHECK(eb->vt->AddTokensFromTokenEnum(eb, trunc_obj) == E_INVALIDARG,
                  "SpObjectTokenEnum::AddTokensFromTokenEnum rejects truncated <9-slot vtable");
            eb->vt->Release(eb);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

/* ---- 2. MF Audio Resampler MFT & VideoProcessorMFT passthrough ---- */
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetItem)(void *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetItemType)(void *, const GUID *, DWORD *);
    HRESULT (WINAPI *CompareItem)(void *, const GUID *, const PROPVARIANT *, BOOL *);
    HRESULT (WINAPI *Compare)(void *, void *, DWORD, BOOL *);
    HRESULT (WINAPI *GetUINT32)(void *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(void *, const GUID *, UINT64 *);
    HRESULT (WINAPI *GetDouble)(void *, const GUID *, double *);
    HRESULT (WINAPI *GetGUID)(void *, const GUID *, GUID *);
    HRESULT (WINAPI *GetStringLength)(void *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetString)(void *, const GUID *, LPWSTR, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(void *, const GUID *, LPWSTR *, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(void *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetBlob)(void *, const GUID *, UINT8 *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(void *, const GUID *, UINT8 **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(void *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *SetItem)(void *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *DeleteItem)(void *, const GUID *);
    HRESULT (WINAPI *DeleteAllItems)(void *);
    HRESULT (WINAPI *SetUINT32)(void *, const GUID *, UINT32);
    HRESULT (WINAPI *SetUINT64)(void *, const GUID *, UINT64);
    HRESULT (WINAPI *SetDouble)(void *, const GUID *, double);
    HRESULT (WINAPI *SetGUID)(void *, const GUID *, const GUID *);
    HRESULT (WINAPI *SetString)(void *, const GUID *, LPCWSTR);
    HRESULT (WINAPI *SetBlob)(void *, const GUID *, const UINT8 *, UINT32);
} IMFAttributes_v;
typedef struct { const IMFAttributes_v *vt; } IMFAttributes_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock)(void *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(void *);
    HRESULT (WINAPI *GetCurrentLength)(void *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(void *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(void *, DWORD *);
} IMFMediaBuffer_v;
typedef struct { const IMFMediaBuffer_v *vt; } IMFMediaBuffer_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock2D)(void *, BYTE **, LONG *);
    HRESULT (WINAPI *Unlock2D)(void *);
    HRESULT (WINAPI *GetScanline0AndPitch)(void *, BYTE **, LONG *);
    HRESULT (WINAPI *IsContiguousFormat)(void *, BOOL *);
    HRESULT (WINAPI *GetContiguousLength)(void *, DWORD *);
    HRESULT (WINAPI *ContiguousCopyTo)(void *, BYTE *, DWORD);
    HRESULT (WINAPI *ContiguousCopyFrom)(void *, const BYTE *, DWORD);
} IMF2DBuffer_v;
typedef struct { const IMF2DBuffer_v *vt; } IMF2DBuffer_t;

static const GUID kIID_IMFMediaBuffer = {0x045fa593,0x8799,0x42b8,{0xbc,0x8d,0x89,0x68,0xc6,0x45,0x35,0x07}};

typedef struct {
    const IMFMediaBuffer_v *vt;
    const IMF2DBuffer_v *vt2d;
    LONG ref;
    BYTE data[16 * 128];
} Padded2DBuf_t;

static HRESULT WINAPI pad1d_qi(void *self, const GUID *riid, void **ppv)
{
    Padded2DBuf_t *b = (Padded2DBuf_t *)self;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IMFMediaBuffer)) {
        b->ref++; *ppv = &b->vt; return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IMF2DBuffer)) {
        b->ref++; *ppv = &b->vt2d; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pad1d_addref(void *self) { return (ULONG)++((Padded2DBuf_t *)self)->ref; }
static ULONG WINAPI pad1d_rel(void *self) { return (ULONG)--((Padded2DBuf_t *)self)->ref; }
static HRESULT WINAPI pad1d_lock(void *self, BYTE **p, DWORD *maxl, DWORD *curl)
{
    Padded2DBuf_t *b = (Padded2DBuf_t *)self;
    if (p) *p = b->data;
    if (maxl) *maxl = sizeof(b->data);
    if (curl) *curl = sizeof(b->data);
    return S_OK;
}
static HRESULT WINAPI pad1d_unlock(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI pad1d_getlen(void *self, DWORD *l) { *l = sizeof(((Padded2DBuf_t *)self)->data); return S_OK; }
static HRESULT WINAPI pad1d_setlen(void *self, DWORD l) { (void)self; (void)l; return S_OK; }
static HRESULT WINAPI pad1d_getmax(void *self, DWORD *l) { *l = sizeof(((Padded2DBuf_t *)self)->data); return S_OK; }
static const IMFMediaBuffer_v kPad1DVt = {
    pad1d_qi, pad1d_addref, pad1d_rel, pad1d_lock, pad1d_unlock, pad1d_getlen, pad1d_setlen, pad1d_getmax
};

static Padded2DBuf_t *pad2d_owner(void *self) { return (Padded2DBuf_t *)((BYTE *)self - offsetof(Padded2DBuf_t, vt2d)); }
static HRESULT WINAPI pad2d_qi(void *self, const GUID *riid, void **ppv) { return pad1d_qi(pad2d_owner(self), riid, ppv); }
static ULONG WINAPI pad2d_addref(void *self) { return pad1d_addref(pad2d_owner(self)); }
static ULONG WINAPI pad2d_rel(void *self) { return pad1d_rel(pad2d_owner(self)); }
static HRESULT WINAPI pad2d_lock2d(void *self, BYTE **s0, LONG *pitch)
{
    Padded2DBuf_t *b = pad2d_owner(self);
    *s0 = b->data; *pitch = 128; return S_OK;
}
static HRESULT WINAPI pad2d_unlock2d(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI pad2d_getsp(void *self, BYTE **s0, LONG *pitch) { return pad2d_lock2d(self, s0, pitch); }
static HRESULT WINAPI pad2d_iscontig(void *self, BOOL *c) { (void)self; *c = FALSE; return S_OK; }
static HRESULT WINAPI pad2d_contiglen(void *self, DWORD *l) { (void)self; *l = 16 * 64; return S_OK; }
static HRESULT WINAPI pad2d_copyto(void *self, BYTE *d, DWORD cb) { (void)self; (void)d; (void)cb; return E_NOTIMPL; }
static HRESULT WINAPI pad2d_copyfrom(void *self, const BYTE *s, DWORD cb) { (void)self; (void)s; (void)cb; return E_NOTIMPL; }
static const IMF2DBuffer_v kPad2DVt = {
    pad2d_qi, pad2d_addref, pad2d_rel, pad2d_lock2d, pad2d_unlock2d,
    pad2d_getsp, pad2d_iscontig, pad2d_contiglen, pad2d_copyto, pad2d_copyfrom
};

typedef struct {
    IMFAttributes_v a;
    HRESULT (WINAPI *SetUnknown)(void *, const GUID *, IUnknown *);
    HRESULT (WINAPI *LockStore)(void *);
    HRESULT (WINAPI *UnlockStore)(void *);
    HRESULT (WINAPI *GetCount)(void *, UINT32 *);
    HRESULT (WINAPI *GetItemByIndex)(void *, UINT32, GUID *, PROPVARIANT *);
    HRESULT (WINAPI *CopyAllItems)(void *, void *);
    HRESULT (WINAPI *GetSampleFlags)(void *, DWORD *);
    HRESULT (WINAPI *SetSampleFlags)(void *, DWORD);
    HRESULT (WINAPI *GetSampleTime)(void *, LONGLONG *);
    HRESULT (WINAPI *SetSampleTime)(void *, LONGLONG);
    HRESULT (WINAPI *GetSampleDuration)(void *, LONGLONG *);
    HRESULT (WINAPI *SetSampleDuration)(void *, LONGLONG);
    HRESULT (WINAPI *GetBufferCount)(void *, DWORD *);
    HRESULT (WINAPI *GetBufferByIndex)(void *, DWORD, IMFMediaBuffer_t **);
    HRESULT (WINAPI *ConvertToContiguousBuffer)(void *, IMFMediaBuffer_t **);
    HRESULT (WINAPI *AddBuffer)(void *, IMFMediaBuffer_t *);
    HRESULT (WINAPI *RemoveBufferByIndex)(void *, DWORD);
    HRESULT (WINAPI *RemoveAllBuffers)(void *);
    HRESULT (WINAPI *GetTotalLength)(void *, DWORD *);
} IMFSample_v;
typedef struct { const IMFSample_v *vt; } IMFSample_t;

typedef struct {
    DWORD dwStreamID;
    IMFSample_t *pSample;
    DWORD dwStatus;
    void *pEvents;
} MFT_OUT_BUF_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamLimits)(void *, DWORD *, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetStreamCount)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetStreamIDs)(void *, DWORD, DWORD *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(void *, DWORD, void *);
    HRESULT (WINAPI *GetOutputStreamInfo)(void *, DWORD, void *);
    HRESULT (WINAPI *GetAttributes)(void *, void **);
    HRESULT (WINAPI *GetInputStreamAttributes)(void *, DWORD, void **);
    HRESULT (WINAPI *GetOutputStreamAttributes)(void *, DWORD, void **);
    HRESULT (WINAPI *DeleteInputStream)(void *, DWORD);
    HRESULT (WINAPI *AddInputStreams)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputAvailableType)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetOutputAvailableType)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *SetInputType)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(void *, DWORD, void **);
    HRESULT (WINAPI *GetOutputCurrentType)(void *, DWORD, void **);
    HRESULT (WINAPI *GetInputStatus)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStatus)(void *, DWORD *);
    HRESULT (WINAPI *SetOutputBounds)(void *, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessEvent)(void *, DWORD, void *);
    HRESULT (WINAPI *ProcessMessage)(void *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, IMFSample_t *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, MFT_OUT_BUF_t *, DWORD *);
} IMFTransform_v;
typedef struct { const IMFTransform_v *vt; } IMFTransform_t;

typedef struct { WORD fract; short value; } MFOffset_t;
typedef struct { MFOffset_t OffsetX, OffsetY; SIZE Area; } MFVideoArea_t;

static void test_mf_resampler_and_videoproc(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    CHECK(hplat != NULL, "LoadLibrary mfplat");
    if (!hplat) return;

    typedef HRESULT (WINAPI *fn_startup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown)(void);
    typedef HRESULT (WINAPI *fn_create_mt)(void **);
    typedef HRESULT (WINAPI *fn_create_sample)(void **);
    typedef HRESULT (WINAPI *fn_create_buf)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_buf_from_mt)(DWORD, DWORD, DWORD, BOOL, void **);
    fn_startup pStartup = (fn_startup)GetProcAddress(hplat, "MFStartup");
    fn_shutdown pShutdown = (fn_shutdown)GetProcAddress(hplat, "MFShutdown");
    fn_create_mt pCreateMT = (fn_create_mt)GetProcAddress(hplat, "MFCreateMediaType");
    fn_create_sample pCreateSample = (fn_create_sample)GetProcAddress(hplat, "MFCreateSample");
    fn_create_buf pCreateBuf = (fn_create_buf)GetProcAddress(hplat, "MFCreateMemoryBuffer");
    fn_buf_from_mt pBufFromMT = (fn_buf_from_mt)GetProcAddress(hplat, "MFCreate2DMediaBuffer");
    if (pStartup) pStartup(0x00020070, 0);

    /* 2a. VideoProcessorMFT 2D aperture copy (must work on BOTH x64 and i386 even without 32-bit FFmpeg) */
    IMFTransform_t *vp = NULL;
    if (CoCreateInstance(&kCLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&vp) == S_OK && vp) {
        IMFAttributes_t *imt = NULL, *omt = NULL;
        pCreateMT((void **)&imt);
        pCreateMT((void **)&omt);
        if (imt && omt) {
            imt->vt->SetGUID(imt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Video);
            imt->vt->SetGUID(imt, &kMF_MT_SUBTYPE, &kMFVideoFormat_RGB32);
            imt->vt->SetUINT64(imt, &kMF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
            omt->vt->SetGUID(omt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Video);
            omt->vt->SetGUID(omt, &kMF_MT_SUBTYPE, &kMFVideoFormat_RGB32);
            omt->vt->SetUINT64(omt, &kMF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
            MFVideoArea_t area = {{0, 0}, {0, 0}, {8, 8}};
            omt->vt->SetBlob(omt, &kMF_MT_MIN_DISP_APERTURE, (const BYTE *)&area, sizeof(area));
            CHECK(vp->vt->SetInputType(vp, 0, imt, 0) == S_OK && vp->vt->SetOutputType(vp, 0, omt, 0) == S_OK,
                  "VideoProcMFT SetInput/OutputType");
            IMFMediaBuffer_t *ib = NULL, *ob = NULL;
            IMFSample_t *is = NULL, *os = NULL;
            pBufFromMT(16, 16, 0x16, FALSE, (void **)&ib);
            pBufFromMT(16, 16, 0x16, FALSE, (void **)&ob);
            pCreateSample((void **)&is);
            pCreateSample((void **)&os);
            if (!ib) pCreateBuf(16 * 16 * 4, (void **)&ib);
            if (!ob) pCreateBuf(16 * 16 * 4, (void **)&ob);
            if (ib && ob && is && os) {
                BYTE *p = NULL;
                ib->vt->Lock(ib, &p, NULL, NULL);
                memset(p, 0x42, 16 * 16 * 4);
                ib->vt->Unlock(ib);
                ib->vt->SetCurrentLength(ib, 16 * 16 * 4);
                ob->vt->Lock(ob, &p, NULL, NULL);
                memset(p, 0xCD, 16 * 16 * 4);
                ob->vt->Unlock(ob);
                is->vt->AddBuffer(is, ib);
                is->vt->SetSampleTime(is, 0);
                is->vt->SetSampleDuration(is, 10000000);
                os->vt->AddBuffer(os, ob);
                MFT_OUT_BUF_t obuf = { 0, os, 0, NULL };
                DWORD status = 0;
                CHECK(vp->vt->ProcessInput(vp, 0, is, 0) == S_OK &&
                      vp->vt->ProcessOutput(vp, 0, 1, &obuf, &status) == S_OK,
                      "VideoProcMFT ProcessInput/Output (including no-FFmpeg i386 fallback)");
                IMF2DBuffer_t *b2 = NULL;
                if (ob->vt->QI(ob, &kIID_IMF2DBuffer, (void **)&b2) == S_OK && b2) {
                    BYTE *s0 = NULL; LONG pitch = 0;
                    if (b2->vt->Lock2D(b2, &s0, &pitch) == S_OK && s0) {
                        CHECK(s0[0] == 0x42 && s0[8 * 4] == 0xCD && s0[8 * pitch] == 0xCD,
                              "VideoProcMFT 2D aperture preserved (0=0x%02x r=0x%02x b=0x%02x)",
                              s0[0], s0[8 * 4], s0[8 * pitch]);
                        b2->vt->Unlock2D(b2);
                    }
                    b2->vt->Release(b2);
                }
            }
            if (is) is->vt->a.Release(is);
            if (os) os->vt->a.Release(os);
            if (ib) ib->vt->Release(ib);
            if (ob) ob->vt->Release(ob);

            /* Padded non-packed IMF2DBuffer (stride 128 > row_bytes 64): verify row-by-row copy with zero padding bleed */
            omt->vt->DeleteItem(omt, &kMF_MT_MIN_DISP_APERTURE);
            CHECK(vp->vt->SetOutputType(vp, 0, omt, 0) == S_OK, "VideoProcMFT SetOutputType full-frame");
            Padded2DBuf_t pad;
            pad.vt = &kPad1DVt; pad.vt2d = &kPad2DVt; pad.ref = 1;
            for (int y = 0; y < 16; y++) {
                memset(pad.data + y * 128, 0x42, 64);
                memset(pad.data + y * 128 + 64, 0x99, 64);
            }
            IMFSample_t *pis = NULL, *pos = NULL;
            IMFMediaBuffer_t *pob = NULL;
            pCreateSample((void **)&pis);
            pCreateSample((void **)&pos);
            pCreateBuf(16 * 16 * 4, (void **)&pob);
            if (pis && pos && pob) {
                BYTE *dp = NULL;
                pob->vt->Lock(pob, &dp, NULL, NULL);
                memset(dp, 0xCD, 16 * 16 * 4);
                pob->vt->Unlock(pob);
                pis->vt->AddBuffer(pis, (IMFMediaBuffer_t *)&pad);
                pis->vt->SetSampleTime(pis, 10000000);
                pis->vt->SetSampleDuration(pis, 10000000);
                pos->vt->AddBuffer(pos, pob);
                MFT_OUT_BUF_t obuf2 = { 0, pos, 0, NULL };
                DWORD st2 = 0;
                CHECK(vp->vt->ProcessInput(vp, 0, pis, 0) == S_OK &&
                      vp->vt->ProcessOutput(vp, 0, 1, &obuf2, &st2) == S_OK,
                      "VideoProcMFT padded IMF2DBuffer ProcessInput/Output");
                DWORD curlen = 0;
                pob->vt->Lock(pob, &dp, NULL, &curlen);
                /* Check row 0 pixel 0 and row 1 pixel 0 (offset 64): must be 0x42, NOT 0x99 padding */
                CHECK(curlen == 16 * 16 * 4 && dp[0] == 0x42 && dp[64] == 0x42 && dp[15 * 64 + 63] == 0x42,
                      "VideoProcMFT padded 2D stride respected (len=%lu r0=0x%02x r1=0x%02x last=0x%02x)",
                      (unsigned long)curlen, dp[0], dp[64], dp[15 * 64 + 63]);
                pob->vt->Unlock(pob);
            }
            if (pis) pis->vt->a.Release(pis);
            if (pos) pos->vt->a.Release(pos);
            if (pob) pob->vt->Release(pob);
        }
        if (imt) imt->vt->Release(imt);
        if (omt) omt->vt->Release(omt);
        vp->vt->Release(vp);
    }

    /* 2b. Audio Resampler MFT (when FFmpeg is available — always true on x86_64) */
    IUnknown *h264 = NULL;
    BOOL has_ffmpeg = (CoCreateInstance(&kCLSID_MSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown, (void **)&h264) == S_OK);
    if (h264) IUnknown_Release(h264);
#ifdef _WIN64
    CHECK(has_ffmpeg, "x86_64 must have FFmpeg available");
#endif
    if (has_ffmpeg) {
        IMFTransform_t *rs = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_CResamplerMediaObject, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&rs);
        CHECK(hr == S_OK && rs != NULL, "CResamplerMediaObject CoCreateInstance");
        if (rs) {
            IMFAttributes_t *imt = NULL, *omt = NULL;
            pCreateMT((void **)&imt);
            pCreateMT((void **)&omt);
            imt->vt->SetGUID(imt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio);
            imt->vt->SetGUID(imt, &kMF_MT_SUBTYPE, &kMFAudioFormat_Float);
            imt->vt->SetUINT32(imt, &kMF_MT_AUDIO_CH, 2);
            imt->vt->SetUINT32(imt, &kMF_MT_AUDIO_BITS, 32);
            imt->vt->SetUINT32(imt, &kMF_MT_AUDIO_RATE, 22050);
            imt->vt->SetUINT32(imt, &kMF_MT_AUDIO_ALIGN, 8);
            imt->vt->SetUINT32(imt, &kMF_MT_AUDIO_BPS, 22050 * 8);

            omt->vt->SetGUID(omt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio);
            omt->vt->SetGUID(omt, &kMF_MT_SUBTYPE, &kMFAudioFormat_PCM);
            omt->vt->SetUINT32(omt, &kMF_MT_AUDIO_CH, 2);
            omt->vt->SetUINT32(omt, &kMF_MT_AUDIO_BITS, 16);
            omt->vt->SetUINT32(omt, &kMF_MT_AUDIO_RATE, 44100);
            omt->vt->SetUINT32(omt, &kMF_MT_AUDIO_ALIGN, 4);
            omt->vt->SetUINT32(omt, &kMF_MT_AUDIO_BPS, 44100 * 4);

            CHECK(rs->vt->SetInputType(rs, 0, imt, 0) == S_OK && rs->vt->SetOutputType(rs, 0, omt, 0) == S_OK,
                  "Resampler SetInput/OutputType");

            /* Feed 22491 stereo float32 frames (179928 bytes) + DRAIN, read 0x4000 chunks */
            const DWORD in_frames = 22491;
            const DWORD in_bytes = in_frames * 8;
            IMFMediaBuffer_t *ib = NULL;
            IMFSample_t *is = NULL;
            pCreateBuf(in_bytes, (void **)&ib);
            pCreateSample((void **)&is);
            BYTE *ip = NULL;
            ib->vt->Lock(ib, &ip, NULL, NULL);
            float *fp = (float *)ip;
            for (DWORD k = 0; k < in_frames; k++) {
                float v = (float)(0.25 * sin((double)k * 0.05));
                fp[2 * k] = v;
                fp[2 * k + 1] = v;
            }
            ib->vt->Unlock(ib);
            ib->vt->SetCurrentLength(ib, in_bytes);
            is->vt->AddBuffer(is, ib);
            is->vt->SetSampleTime(is, 0);
            is->vt->SetSampleDuration(is, 10000000);

            CHECK(rs->vt->ProcessInput(rs, 0, is, 0) == S_OK, "Resampler ProcessInput");
            CHECK(rs->vt->ProcessMessage(rs, 1 /* MFT_MESSAGE_COMMAND_DRAIN */, 0) == S_OK, "Resampler DRAIN");

            DWORD total_bytes = 0, count = 0;
            DWORD len10 = 0, len11 = 0, st10 = 0, st11 = 0;
            LONGLONG t10 = 0, d10 = 0, t11 = 0, d11 = 0;
            for (;;) {
                IMFMediaBuffer_t *ob = NULL;
                IMFSample_t *os = NULL;
                pCreateBuf(0x4000, (void **)&ob);
                pCreateSample((void **)&os);
                os->vt->AddBuffer(os, ob);
                MFT_OUT_BUF_t obuf = { 0, os, 0, NULL };
                DWORD st = 0;
                hr = rs->vt->ProcessOutput(rs, 0, 1, &obuf, &st);
                if (hr != S_OK) {
                    os->vt->a.Release(os);
                    ob->vt->Release(ob);
                    break;
                }
                DWORD cur = 0;
                os->vt->GetTotalLength(os, &cur);
                LONGLONG ts = 0, dur = 0;
                os->vt->GetSampleTime(os, &ts);
                os->vt->GetSampleDuration(os, &dur);
                if (count == 10) { len10 = cur; st10 = obuf.dwStatus; t10 = ts; d10 = dur; }
                if (count == 11) { len11 = cur; st11 = obuf.dwStatus; t11 = ts; d11 = dur; }
                total_bytes += cur;
                count++;
                os->vt->a.Release(os);
                ob->vt->Release(ob);
                if (count > 20) break;
            }
            CHECK(count == 12, "Resampler output sample count=%lu (expect 12)", (unsigned long)count);
            CHECK(total_bytes == 179924, "Resampler total bytes=%lu (expect 179924)", (unsigned long)total_bytes);
            CHECK(len10 == 15832 && t10 == 9287980 && d10 == 897506 && st10 == 0,
                  "Resampler sample 10 len=%lu t=%lld d=%lld st=0x%lx",
                  (unsigned long)len10, (long long)t10, (long long)d10, (unsigned long)st10);
            CHECK(len11 == 252 && t11 == 10185486 && d11 == 14286 && st11 == 0x1000000u,
                  "Resampler sample 11 len=%lu t=%lld d=%lld st=0x%lx",
                  (unsigned long)len11, (long long)t11, (long long)d11, (unsigned long)st11);

            /* Double-drain check: feed a second sample + DRAIN and confirm counters reset cleanly */
            CHECK(rs->vt->ProcessInput(rs, 0, is, 0) == S_OK, "Resampler 2nd ProcessInput");
            CHECK(rs->vt->ProcessMessage(rs, 1 /* MFT_MESSAGE_COMMAND_DRAIN */, 0) == S_OK, "Resampler 2nd DRAIN");
            DWORD total_bytes2 = 0, count2 = 0;
            for (;;) {
                IMFMediaBuffer_t *ob = NULL;
                IMFSample_t *os = NULL;
                pCreateBuf(0x4000, (void **)&ob);
                pCreateSample((void **)&os);
                os->vt->AddBuffer(os, ob);
                MFT_OUT_BUF_t obuf = { 0, os, 0, NULL };
                DWORD st = 0;
                hr = rs->vt->ProcessOutput(rs, 0, 1, &obuf, &st);
                if (hr != S_OK) {
                    os->vt->a.Release(os);
                    ob->vt->Release(ob);
                    break;
                }
                DWORD cur = 0;
                os->vt->GetTotalLength(os, &cur);
                total_bytes2 += cur;
                count2++;
                os->vt->a.Release(os);
                ob->vt->Release(ob);
                if (count2 > 20) break;
            }
            CHECK(count2 == 12 && total_bytes2 == 179924,
                  "Resampler 2nd drain count=%lu bytes=%lu (expect 12 / 179924)",
                  (unsigned long)count2, (unsigned long)total_bytes2);

            is->vt->a.Release(is);
            ib->vt->Release(ib);
            imt->vt->Release(imt);
            omt->vt->Release(omt);
            rs->vt->Release(rs);
        }
    }

    if (pShutdown) pShutdown();
    FreeLibrary(hplat);
}

/* ---- 3. qasf WMAsfReader ASF Extended Stream Properties (14e6a5cb) bitrate ---- */
typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_t;

typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} VIDEOINFOHEADER_t;

typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    DWORD dwInterlaceFlags, dwCopyProtectFlags, dwPictAspectRatioX, dwPictAspectRatioY;
    DWORD dwControlFlags, dwReserved2;
    BITMAPINFOHEADER bmiHeader;
} VIDEOINFOHEADER2_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, AM_MEDIA_TYPE_t **, ULONG *);
} IEnumMediaTypes_v;
typedef struct { const IEnumMediaTypes_v *vt; } IEnumMediaTypes_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Connect)(void *, void *, const void *);
    HRESULT (WINAPI *ReceiveConnection)(void *, void *, const void *);
    HRESULT (WINAPI *Disconnect)(void *);
    HRESULT (WINAPI *ConnectedTo)(void *, void **);
    HRESULT (WINAPI *ConnectionMediaType)(void *, void *);
    HRESULT (WINAPI *QueryPinInfo)(void *, void *);
    HRESULT (WINAPI *QueryDirection)(void *, DWORD *);
    HRESULT (WINAPI *QueryId)(void *, WCHAR **);
    HRESULT (WINAPI *QueryAccept)(void *, const void *);
    HRESULT (WINAPI *EnumMediaTypes)(void *, IEnumMediaTypes_t **);
} IPin_v;
typedef struct { const IPin_v *vt; } IPin_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, IPin_t **, ULONG *);
} IEnumPins_v;
typedef struct { const IEnumPins_v *vt; } IEnumPins_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, LONGLONG);
    HRESULT (WINAPI *GetState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(void *, void *);
    HRESULT (WINAPI *GetSyncSource)(void *, void **);
    HRESULT (WINAPI *EnumPins)(void *, IEnumPins_t **);
} IBaseFilter_v;
typedef struct { const IBaseFilter_v *vt; } IBaseFilter_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, IBaseFilter_t *, const WCHAR *);
} IFilterGraph_v;
typedef struct { const IFilterGraph_v *vt; } IFilterGraph_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Load)(void *, const WCHAR *, const void *);
} IFileSourceFilter_v;
typedef struct { const IFileSourceFilter_v *vt; } IFileSourceFilter_t;

static void write_u16(BYTE *p, WORD v) { memcpy(p, &v, 2); }
static void write_u32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }
static void write_u64(BYTE *p, ULONGLONG v) { memcpy(p, &v, 8); }

static void test_qasf_ext_stream_bitrate(void)
{
    static const GUID kAsfHeader    = {0x75b22630,0x668e,0x11cf,{0xa6,0xd9,0x00,0xaa,0x00,0x62,0xce,0x6c}};
    static const GUID kAsfHdrExt    = {0x5fbf03b5,0xa92e,0x11cf,{0x8e,0xe3,0x00,0xc0,0x0c,0x20,0x53,0x65}};
    static const GUID kAsfExtStream = {0x14e6a5cb,0xc672,0x4332,{0x83,0x99,0xa9,0x69,0x52,0x06,0x5b,0x5a}};
    static const GUID kAsfStreamProp= {0xb7dc0791,0xa9b7,0x11cf,{0x8e,0xe6,0x00,0xc0,0x0c,0x20,0x53,0x65}};
    static const GUID kAsfVideoMedia= {0xbc19efc0,0x5b4d,0x11cf,{0xa8,0xfd,0x00,0x80,0x5f,0x5c,0x44,0x2b}};

    /* Build a minimal valid ASF Header with Header Extension -> Extended Stream Properties (bitrate=245760)
     * and Stream Properties (stream 1 = 64x48 WMV1). */
    const DWORD ext_obj_sz = 88;
    const DWORD hdr_ext_sz = 46 + ext_obj_sz;
    const DWORD strm_prop_sz = 78 + 11 + sizeof(BITMAPINFOHEADER);
    const DWORD hdr_sz = 30 + hdr_ext_sz + strm_prop_sz;
    BYTE asf[512];
    memset(asf, 0, sizeof(asf));
    /* Header Object */
    memcpy(asf + 0, &kAsfHeader, 16);
    write_u64(asf + 16, hdr_sz);
    write_u32(asf + 24, 2); /* 2 child objects */
    asf[28] = 1; asf[29] = 2;
    /* Child 1: Header Extension Object */
    BYTE *he = asf + 30;
    memcpy(he + 0, &kAsfHdrExt, 16);
    write_u64(he + 16, hdr_ext_sz);
    write_u32(he + 42, ext_obj_sz);
    /* Nested Extended Stream Properties Object */
    BYTE *es = he + 46;
    memcpy(es + 0, &kAsfExtStream, 16);
    write_u64(es + 16, ext_obj_sz);
    write_u32(es + 40, 245760u); /* Data Bitrate */
    write_u16(es + 72, 1u);      /* Stream Number 1 */
    /* Child 2: Stream Properties Object (Video WMV1 64x48) */
    BYTE *sp = he + hdr_ext_sz;
    memcpy(sp + 0, &kAsfStreamProp, 16);
    write_u64(sp + 16, strm_prop_sz);
    memcpy(sp + 24, &kAsfVideoMedia, 16);
    write_u32(sp + 64, 11 + sizeof(BITMAPINFOHEADER));
    write_u16(sp + 72, 1u); /* stream 1 */
    BYTE *td = sp + 78;
    write_u32(td + 0, 64); write_u32(td + 4, 48); td[8] = 2;
    write_u16(td + 9, sizeof(BITMAPINFOHEADER));
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih); bih.biWidth = 64; bih.biHeight = 48;
    bih.biPlanes = 1; bih.biBitCount = 24;
    bih.biCompression = 0x31564d57u; /* WMV1 */
    bih.biSizeImage = 64 * 48 * 3;
    memcpy(td + 11, &bih, sizeof(bih));

    WCHAR path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, path);
    wcscat(path, L"titania_1436_extbr.wmv");
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW synthetic ASF");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, asf, hdr_sz, &wr, NULL);
        CloseHandle(hf);
    }

    IFilterGraph_t *fg = NULL;
    IBaseFilter_t *flt = NULL;
    IFileSourceFilter_t *fsf = NULL;
    if (CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, (void **)&fg) == S_OK && fg &&
        CoCreateInstance(&kCLSID_WMAsfReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt) == S_OK && flt) {
        CHECK(fg->vt->AddFilter(fg, flt, L"ASF") == S_OK, "AddFilter WMAsfReader");
        if (flt->vt->QI(flt, &kIID_IFileSourceFilter, (void **)&fsf) == S_OK && fsf) {
            CHECK(fsf->vt->Load(fsf, path, NULL) == S_OK, "WMAsfReader::Load synthetic ASF");
            IEnumPins_t *ep = NULL;
            if (flt->vt->EnumPins(flt, &ep) == S_OK && ep) {
                IPin_t *pin = NULL;
                if (ep->vt->Next(ep, 1, &pin, NULL) == S_OK && pin) {
                    IEnumMediaTypes_t *emt = NULL;
                    if (pin->vt->EnumMediaTypes(pin, &emt) == S_OK && emt) {
                        AM_MEDIA_TYPE_t *mt = NULL;
                        DWORD br_v2 = 0, br_v1 = 0;
                        while (emt->vt->Next(emt, 1, &mt, NULL) == S_OK && mt) {
                            if (memcmp(&mt->formattype, &kFORMAT_VideoInfo2, sizeof(GUID)) == 0 && mt->cbFormat >= sizeof(VIDEOINFOHEADER2_t))
                                br_v2 = ((const VIDEOINFOHEADER2_t *)mt->pbFormat)->dwBitRate;
                            else if (memcmp(&mt->formattype, &kFORMAT_VideoInfo, sizeof(GUID)) == 0 && mt->cbFormat >= sizeof(VIDEOINFOHEADER_t))
                                br_v1 = ((const VIDEOINFOHEADER_t *)mt->pbFormat)->dwBitRate;
                            if (mt->pbFormat) CoTaskMemFree(mt->pbFormat);
                            CoTaskMemFree(mt);
                        }
                        CHECK(br_v2 == 245760u && br_v1 == 245760u,
                              "WMAsfReader Extended Stream Properties bitrate v2=%lu v1=%lu (expect 245760)",
                              (unsigned long)br_v2, (unsigned long)br_v1);
                        emt->vt->Release(emt);
                    }
                    pin->vt->Release(pin);
                }
                ep->vt->Release(ep);
            }
            fsf->vt->Release(fsf);
        }
    }
    if (flt) flt->vt->Release(flt);
    if (fg) fg->vt->Release(fg);
    DeleteFileW(path);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_sapi_abi_and_hardening();
    test_mf_resampler_and_videoproc();
    test_qasf_ext_stream_bitrate();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "CONF_COMBASE_MEDIA_1436 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("CONF_COMBASE_MEDIA_1436 OK (%d passed)\n", g_pass);
    return 0;
}
