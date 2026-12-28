/*
 * Wave 1434 regression test: Win11 10.0.26100 Media / DirectShow / SAPI conformance fixes.
 * Covers:
 *  1. SAPI SpStream lifecycle (Uninitialized/Open/Closed, SPERR_STREAM_CLOSED, CopyTo/Lock/Unlock)
 *     and SpMMAudioOut (STG_E_ACCESSDENIED on Read/CopyTo, E_NOTIMPL on Lock/Unlock).
 *  2. MFPlay player/item shutdown, async without callback, video controls without hwnd/item, SetRate.
 *  3. MFCreateWAVEMediaSink E_POINTER, stream ID 1, IMFMediaEventGenerator, post-shutdown type handler.
 *  4. MFMediaEngine IMFGetService, default eMultimedia role, MF_MEDIA_ENGINE_EXTENSION CanPlayType,
 *     InsertVideoEffect/InsertAudioEffect/RemoveAllEffects refcounts & shutdown, single non-null
 *     process WASAPI session GUID across multiple engines.
 *  5. Quartz VMR-7 accept (BI_RGB 32/24/0, RGB8/unknown FourCC reject, UYVY/YUY2) & VMR-9 renderless mode.
 *  6. VideoProcessorMFT 2D buffer aperture preservation (0xCD) and signed-int overflow guard.
 *  7. Review hardening: DmoWrapperFilter multi-thread Stop/Receive sync, AvIo short-read seekable stream,
 *     MediaSource post-Shutdown SourceReader safety, SpStream >64MiB Write & 14-slot IStream probe,
 *     MFMediaEngine bad-vtable extension probe, WMVCore StreamBytes Read clamping.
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

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- GUIDs ---- */
static const GUID kIID_IUnknown            = {0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID kIID_IStream             = {0x0000000c,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};

/* SAPI */
static const GUID kCLSID_SpStream          = {0x715d9c59,0x4442,0x11d2,{0x96,0x05,0x00,0xc0,0x4f,0x8e,0xe6,0x28}};
static const GUID kCLSID_SpMMAudioOut      = {0xa8c680eb,0x3d32,0x11d2,{0x9e,0xe7,0x00,0xc0,0x4f,0x79,0x73,0x96}};
static const GUID kIID_ISpStreamFormat     = {0xbed530be,0x2606,0x4f4d,{0xa1,0xc0,0x54,0xc5,0xcd,0xa5,0x56,0x6f}};
static const GUID kIID_ISpStream           = {0x12e3cca9,0x7518,0x44c5,{0xa5,0xe7,0xba,0x5a,0x79,0xcb,0x92,0x9e}};
static const GUID kSPDFID_WaveFormatEx     = {0xc31adbae,0x527f,0x4ff5,{0xa2,0x30,0xf6,0x2b,0xb6,0x1f,0xf7,0x0c}};

/* MF / MFPlay / MFMediaEngine */
static const GUID kCLSID_MFMediaEngineCF   = {0xb44392da,0x499b,0x446b,{0xa4,0xcb,0x00,0x5f,0xea,0xd0,0xe6,0xd5}};
static const GUID kIID_IMFMediaEngineCF    = {0x4d645ace,0x26aa,0x4688,{0x9b,0xe1,0xdf,0x35,0x16,0x99,0x0b,0x93}};
static const GUID kIID_IMFMediaEngineEx    = {0x83015ead,0xb1e6,0x40d0,{0xa9,0x8a,0x37,0x14,0x5f,0xfe,0x1a,0xd1}};
static const GUID kIID_IMFMediaEngineNotify= {0xfee7c112,0xe776,0x42b5,{0x9b,0xbf,0x00,0x48,0x52,0x4e,0x2b,0xd5}};
static const GUID kIID_IMFMediaEngineExt   = {0x2f69d622,0x20b5,0x41e9,{0xaf,0xdf,0x89,0xce,0xd1,0xdd,0xa0,0x4e}};
static const GUID kIID_IMFGetService       = {0xfa993888,0x4383,0x415a,{0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7}};
static const GUID kIID_IMFMediaEventGen    = {0x2cd0bd52,0xbcd5,0x4b89,{0xb6,0x2c,0xea,0xdc,0x0c,0x03,0x1e,0x7d}};
static const GUID kIID_IMFTransform        = {0xbf94c121,0x5b05,0x4e6f,{0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d}};
static const GUID kIID_IMF2DBuffer         = {0x7dc9d5f9,0x9ed9,0x44ec,{0x9b,0xbf,0x06,0x00,0xbb,0x58,0x9f,0xbb}};
static const GUID kCLSID_VideoProcessorMFT = {0x88753b26,0x5b24,0x49bd,{0xb2,0xe7,0x0c,0x44,0x5c,0x78,0xc9,0x82}};
static const GUID kMF_ME_CALLBACK          = {0xc60381b8,0x83a4,0x41f8,{0xa3,0xd0,0xde,0x05,0x07,0x68,0x49,0xa9}};
static const GUID kMF_ME_EXTENSION         = {0x3109fd46,0x060d,0x4b62,{0x8d,0xcf,0xfa,0xff,0x81,0x13,0x18,0xd2}};
static const GUID kMFMediaType_Audio       = {0x73647561,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMFMediaType_Video       = {0x73646976,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMFAudioFormat_PCM       = {0x00000001,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMFVideoFormat_RGB32     = {0x00000016,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMF_MT_MAJOR_TYPE        = {0x48eba18e,0xf8c9,0x4687,{0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f}};
static const GUID kMF_MT_SUBTYPE           = {0xf7e34c9a,0x42e8,0x4714,{0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5}};
static const GUID kMF_MT_FRAME_SIZE        = {0x1652c33d,0xd6b2,0x4012,{0xb8,0x34,0x72,0x03,0x08,0x49,0xa3,0x7d}};
static const GUID kMF_MT_AUDIO_CH          = {0x37e48bf5,0x645e,0x4c5b,{0x89,0xde,0xad,0xa9,0xe2,0x9b,0x69,0x6a}};
static const GUID kMF_MT_AUDIO_RATE        = {0x5faeeae7,0x0290,0x4c31,{0x9e,0x8a,0xc5,0x34,0xf6,0x8d,0x9d,0xba}};
static const GUID kMF_MT_AUDIO_BITS        = {0xf2deb57f,0x40fa,0x4764,{0xaa,0x33,0xed,0x4f,0x2d,0x1f,0xf6,0x69}};
static const GUID kMF_MT_AUDIO_ALIGN       = {0x322de230,0x9eeb,0x43bd,{0xab,0x7a,0xff,0x41,0x22,0x51,0x54,0x1d}};
static const GUID kMF_MT_AUDIO_BPS         = {0x1aab75c8,0xcfef,0x451c,{0xab,0x95,0xac,0x03,0x4b,0x8e,0x17,0x31}};
static const GUID kMF_MT_MIN_DISP_APERTURE = {0xd7388766,0x18fe,0x48c6,{0xa1,0x77,0xee,0x89,0x48,0x67,0xc8,0xc4}};

/* MMDevAPI */
static const GUID kCLSID_MMDeviceEnum      = {0xbcde0395,0xe52f,0x467c,{0x8e,0x3d,0xc4,0x57,0x92,0x91,0x69,0x2e}};
static const GUID kIID_IMMDeviceEnum       = {0xa95664d2,0x9614,0x4f35,{0xa7,0x46,0xde,0x8d,0xb6,0x36,0x17,0xe6}};
static const GUID kIID_IAudioSessMgr2      = {0x77aa99a0,0x1bd6,0x484f,{0x8b,0xc7,0x2c,0x65,0x4c,0x9a,0x9b,0x6f}};
static const GUID kIID_IAudioSessCtrl2     = {0xbfb7ff88,0x7239,0x4fc9,{0x8f,0xa2,0x07,0xc9,0x50,0xbe,0x9c,0x6d}};

/* DirectShow */
static const GUID kCLSID_VMR7              = {0xb87beb7b,0x8d29,0x423f,{0xae,0x4d,0x65,0x82,0xc1,0x01,0x75,0xac}};
static const GUID kCLSID_VMR9              = {0x51b4abf3,0x748f,0x4e3b,{0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a}};
static const GUID kIID_IBaseFilter         = {0x56a86895,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IVMRFilterConfig    = {0x9e5530c5,0x7034,0x48b4,{0xbb,0x46,0x0b,0x8a,0x6e,0xfc,0x8e,0x36}};
static const GUID kIID_IVMRFilterConfig9   = {0x5a804648,0x4f66,0x4867,{0x9c,0x43,0x4f,0x5c,0x82,0x2c,0xf1,0xb8}};
static const GUID kMEDIATYPE_Video         = {0x73646976,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMEDIASUBTYPE_RGB32      = {0xe436eb7e,0x524f,0x11ce,{0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kMEDIASUBTYPE_RGB8       = {0xe436eb7a,0x524f,0x11ce,{0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kMEDIASUBTYPE_UYVY       = {0x59565955,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMEDIASUBTYPE_YUY2       = {0x32595559,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kFORMAT_VideoInfo        = {0x05589f80,0xc356,0x11ce,{0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a}};

/* ---- minimal vtable helpers ---- */
typedef struct ISpStream_v {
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
    HRESULT (WINAPI *SetBaseStream)(void *, IStream *, const GUID *, const WAVEFORMATEX *);
    HRESULT (WINAPI *GetBaseStream)(void *, IStream **);
    HRESULT (WINAPI *BindToFile)(void *, const WCHAR *, DWORD, const GUID *, const WAVEFORMATEX *, ULONGLONG);
    HRESULT (WINAPI *Close)(void *);
} ISpStream_v;
typedef struct { const ISpStream_v *vt; } ISpStream_t;

static void test_sapi(void)
{
    ISpStream_t *sp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStream, (void **)&sp);
    CHECK(hr == S_OK && sp != NULL, "SpStream CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!sp) return;

    BYTE buf[16] = {0};
    ULONG cb = 0;
    LARGE_INTEGER li0 = {{0, 0}};
    ULARGE_INTEGER u0 = {{0, 0}}, u1 = {{4, 0}};
    STATSTG st = {0};
    GUID fmt_id = {0};
    WAVEFORMATEX *pwfx = NULL;

    /* Uninitialized state */
    CHECK(sp->vt->Read(sp, buf, 4, &cb) == (HRESULT)0x80045001, "uninit Read");
    CHECK(sp->vt->Write(sp, buf, 4, &cb) == (HRESULT)0x80045001, "uninit Write");
    CHECK(sp->vt->Seek(sp, li0, STREAM_SEEK_SET, NULL) == (HRESULT)0x80045001, "uninit Seek");
    CHECK(sp->vt->Stat(sp, &st, STATFLAG_NONAME) == (HRESULT)0x80045001, "uninit Stat");
    CHECK(sp->vt->Close(sp) == (HRESULT)0x80045001, "uninit Close");
    CHECK(sp->vt->GetFormat(sp, &fmt_id, &pwfx) == (HRESULT)0x80045001, "uninit GetFormat");

    IStream *base = NULL, *dst = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &base) == S_OK && base != NULL, "CreateStreamOnHGlobal base");
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &dst) == S_OK && dst != NULL, "CreateStreamOnHGlobal dst");

    /* NULL wfx with SPDFID_WaveFormatEx -> E_INVALIDARG */
    CHECK(sp->vt->SetBaseStream(sp, base, &kSPDFID_WaveFormatEx, NULL) == E_INVALIDARG, "SetBaseStream NULL wfx");

    WAVEFORMATEX wfx = {0};
    wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 1; wfx.nSamplesPerSec = 16000;
    wfx.wBitsPerSample = 16; wfx.nBlockAlign = 2; wfx.nAvgBytesPerSec = 32000;
    CHECK(sp->vt->SetBaseStream(sp, base, &kSPDFID_WaveFormatEx, &wfx) == S_OK, "SetBaseStream valid");
    CHECK(sp->vt->SetBaseStream(sp, base, &kSPDFID_WaveFormatEx, &wfx) == (HRESULT)0x80045002, "SetBaseStream twice -> SPERR_ALREADY_INITIALIZED");

    /* Open state */
    CHECK(sp->vt->Write(sp, "TEST", 4, &cb) == S_OK && cb == 4, "SpStream Write");
    CHECK(sp->vt->Seek(sp, li0, STREAM_SEEK_SET, NULL) == S_OK, "SpStream Seek");
    CHECK(sp->vt->Read(sp, buf, 4, &cb) == S_OK && cb == 4 && memcmp(buf, "TEST", 4) == 0, "SpStream Read");
    CHECK(sp->vt->Seek(sp, li0, STREAM_SEEK_SET, NULL) == S_OK, "SpStream Seek2");
    CHECK(sp->vt->CopyTo(sp, dst, u1, NULL, NULL) == S_OK, "SpStream CopyTo");
    CHECK(sp->vt->GetFormat(sp, &fmt_id, &pwfx) == S_OK && pwfx != NULL, "SpStream GetFormat");
    if (pwfx) CoTaskMemFree(pwfx);

    /* Close state -> SPERR_STREAM_CLOSED (0x80045038), SetBaseStream -> SPERR_ALREADY_INITIALIZED, Clone -> E_NOTIMPL */
    CHECK(sp->vt->Close(sp) == S_OK, "SpStream Close");
    CHECK(sp->vt->Read(sp, buf, 4, &cb) == (HRESULT)0x80045038, "closed Read");
    CHECK(sp->vt->Write(sp, buf, 4, &cb) == (HRESULT)0x80045038, "closed Write");
    CHECK(sp->vt->Seek(sp, li0, STREAM_SEEK_SET, NULL) == (HRESULT)0x80045038, "closed Seek");
    CHECK(sp->vt->Close(sp) == (HRESULT)0x80045038, "closed Close");
    CHECK(sp->vt->SetBaseStream(sp, base, &kSPDFID_WaveFormatEx, &wfx) == (HRESULT)0x80045002, "closed SetBaseStream");
    IStream *cloned = NULL;
    CHECK(sp->vt->Clone(sp, &cloned) == E_NOTIMPL, "closed Clone -> E_NOTIMPL");

    /* SpMMAudioOut: Read/CopyTo -> STG_E_ACCESSDENIED (0x80030005), Lock/Unlock -> E_NOTIMPL */
    ISpStream_t *mmout = NULL;
    hr = CoCreateInstance(&kCLSID_SpMMAudioOut, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStreamFormat, (void **)&mmout);
    CHECK(hr == S_OK && mmout != NULL, "SpMMAudioOut CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (mmout) {
        CHECK(mmout->vt->Read(mmout, buf, 4, &cb) == (HRESULT)0x80030005, "SpMMAudioOut Read -> STG_E_ACCESSDENIED");
        CHECK(mmout->vt->CopyTo(mmout, dst, u1, NULL, NULL) == (HRESULT)0x80030005, "SpMMAudioOut CopyTo -> STG_E_ACCESSDENIED");
        CHECK(mmout->vt->LockRegion(mmout, u0, u1, 1) == E_NOTIMPL, "SpMMAudioOut LockRegion -> E_NOTIMPL");
        CHECK(mmout->vt->UnlockRegion(mmout, u0, u1, 1) == E_NOTIMPL, "SpMMAudioOut UnlockRegion -> E_NOTIMPL");
        mmout->vt->Release(mmout);
    }

    /* Finding 5: SpStreamObj::Write() > 64 MiB succeeds (no artificial 64 MiB cap) */
    {
        ISpStream_t *sp2 = NULL;
        if (CoCreateInstance(&kCLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStream, (void **)&sp2) == S_OK && sp2) {
            WCHAR tmp_path[MAX_PATH] = {0};
            GetTempPathW(MAX_PATH, tmp_path);
            wcscat(tmp_path, L"titania_sapi_1434_oom.wav");
            if (sp2->vt->BindToFile(sp2, tmp_path, 3 /* SPFM_CREATE_ALWAYS */, &kSPDFID_WaveFormatEx, &wfx, 0) == S_OK) {
                DWORD big_sz = 65u * 1024u * 1024u;
                void *big_buf = VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
                if (big_buf) {
                    ULONG wr = 0;
                    HRESULT whr = sp2->vt->Write(sp2, big_buf, big_sz, &wr);
                    CHECK(whr == S_OK && wr == big_sz, "SpStream Write > 64 MiB -> S_OK (hr=0x%lx wr=%lu)", (unsigned long)whr, (unsigned long)wr);
                    VirtualFree(big_buf, 0, MEM_RELEASE);
                }
                sp2->vt->Close(sp2);
            }
            DeleteFileW(tmp_path);
            sp2->vt->Release(sp2);
        }
    }

    /* Finding 6: SpStreamObj::SetBaseStream() rejects truncated/bad-vtable IStream (14-slot probe) */
    {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, const GUID *, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void   *bad_slots[11];
        } BadIStream_v;
        static const BadIStream_v bad_vt = {
            NULL, NULL, NULL,
            { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL }
        };
        struct { const BadIStream_v *vt; } bad_obj = { &bad_vt };
        ISpStream_t *sp3 = NULL;
        if (CoCreateInstance(&kCLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStream, (void **)&sp3) == S_OK && sp3) {
            CHECK(sp3->vt->SetBaseStream(sp3, (IStream *)&bad_obj, &kSPDFID_WaveFormatEx, &wfx) == E_INVALIDARG,
                  "SpStream SetBaseStream rejects bad-vtable IStream");
            sp3->vt->Release(sp3);
        }
    }

    IStream_Release(dst);
    IStream_Release(base);
    sp->vt->Release(sp);
}

/* ---- MFPlay ---- */
typedef struct IMFPMediaPlayer_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Play)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *FrameStep)(void *);
    HRESULT (WINAPI *SetPosition)(void *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *GetPosition)(void *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetDuration)(void *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *SetRate)(void *, float);
    HRESULT (WINAPI *GetRate)(void *, float *);
    HRESULT (WINAPI *GetSupportedRates)(void *, BOOL, float *, float *);
    HRESULT (WINAPI *GetState)(void *, DWORD *);
    HRESULT (WINAPI *CreateMediaItemFromURL)(void *, const WCHAR *, BOOL, DWORD_PTR, void **);
    HRESULT (WINAPI *CreateMediaItemFromObject)(void *, IUnknown *, BOOL, DWORD_PTR, void **);
    HRESULT (WINAPI *SetMediaItem)(void *, void *);
    HRESULT (WINAPI *ClearMediaItem)(void *);
    HRESULT (WINAPI *GetMediaItem)(void *, void **);
    HRESULT (WINAPI *GetVolume)(void *, float *);
    HRESULT (WINAPI *SetVolume)(void *, float);
    HRESULT (WINAPI *GetBalance)(void *, float *);
    HRESULT (WINAPI *SetBalance)(void *, float);
    HRESULT (WINAPI *GetMute)(void *, BOOL *);
    HRESULT (WINAPI *SetMute)(void *, BOOL);
    HRESULT (WINAPI *GetNativeVideoSize)(void *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(void *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoSourceRect)(void *, const void *);
    HRESULT (WINAPI *GetVideoSourceRect)(void *, void *);
    HRESULT (WINAPI *SetAspectRatioMode)(void *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(void *, DWORD *);
    HRESULT (WINAPI *GetVideoWindow)(void *, HWND *);
    HRESULT (WINAPI *UpdateVideo)(void *);
    HRESULT (WINAPI *SetBorderColor)(void *, COLORREF);
    HRESULT (WINAPI *GetBorderColor)(void *, COLORREF *);
    HRESULT (WINAPI *InsertEffect)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveEffect)(void *, IUnknown *);
    HRESULT (WINAPI *RemoveAllEffects)(void *);
    HRESULT (WINAPI *Shutdown)(void *);
} IMFPMediaPlayer_v;
typedef struct { const IMFPMediaPlayer_v *vt; } IMFPMediaPlayer_t;

static void test_mfplay(void)
{
    HMODULE h = LoadLibraryA("mfplay.dll");
    CHECK(h != NULL, "LoadLibrary mfplay.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_create_t)(const WCHAR *, BOOL, DWORD, void *, HWND, void **);
    fn_create_t fn = (fn_create_t)GetProcAddress(h, "MFPCreateMediaPlayer");
    CHECK(fn != NULL, "GetProcAddress MFPCreateMediaPlayer");
    if (!fn) { FreeLibrary(h); return; }

    IMFPMediaPlayer_t *p = NULL;
    HRESULT hr = fn(NULL, FALSE, 0, NULL, NULL, (void **)&p);
    CHECK(hr == S_OK && p != NULL, "MFPCreateMediaPlayer hr=0x%08lx", (unsigned long)hr);
    if (!p) { FreeLibrary(h); return; }

    /* Async without callback -> MF_E_INVALIDREQUEST (0xC00D36B2) */
    CHECK(p->vt->CreateMediaItemFromURL(p, L"nonexistent.wav", FALSE, 0, NULL) == (HRESULT)0xC00D36B2, "async URL without cb");
    /* SetVideoSourceRect without hwnd -> HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE) = 0x80070578 */
    CHECK(p->vt->SetVideoSourceRect(p, NULL) == (HRESULT)0x80070578, "SetVideoSourceRect no hwnd");
    /* Video controls without item -> MF_E_INVALIDREQUEST */
    SIZE sz = {0}; COLORREF col = 0;
    CHECK(p->vt->GetNativeVideoSize(p, &sz, NULL) == (HRESULT)0xC00D36B2, "GetNativeVideoSize no item");
    CHECK(p->vt->GetBorderColor(p, &col) == (HRESULT)0xC00D36B2, "GetBorderColor no item");
    CHECK(p->vt->SetBorderColor(p, 0) == (HRESULT)0xC00D36B2, "SetBorderColor no item");
    CHECK(p->vt->UpdateVideo(p) == (HRESULT)0xC00D36B2, "UpdateVideo no item");
    /* SetRate(0.0f) -> MF_E_OUT_OF_RANGE (0xC00D3702); SetRate without item does not mutate rate */
    CHECK(p->vt->SetRate(p, 0.0f) == (HRESULT)0xC00D3702, "SetRate(0.0f)");
    float rate = 0.0f;
    p->vt->SetRate(p, 2.0f);
    CHECK(p->vt->GetRate(p, &rate) == S_OK && rate == 1.0f, "GetRate stayed 1.0f (got %f)", rate);
    /* Shutdown -> GetVideoWindow still returns S_OK */
    CHECK(p->vt->Shutdown(p) == S_OK, "MFPlay Shutdown");
    HWND hw = (HWND)(intptr_t)1;
    CHECK(p->vt->GetVideoWindow(p, &hw) == S_OK && hw == NULL, "GetVideoWindow after Shutdown");

    p->vt->Release(p);
    FreeLibrary(h);
}

/* ---- MFCreateWAVEMediaSink + MFMediaEngine + VideoProcessorMFT ---- */
typedef struct IMFAttributes_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad_get[15];
    HRESULT (WINAPI *SetItem)(void *, const GUID *, const PROPVARIANT *);
    void *pad_del[2];
    HRESULT (WINAPI *SetUINT32)(void *, const GUID *, UINT32);
    HRESULT (WINAPI *SetUINT64)(void *, const GUID *, UINT64);
    HRESULT (WINAPI *SetDouble)(void *, const GUID *, double);
    HRESULT (WINAPI *SetGUID)(void *, const GUID *, const GUID *);
    HRESULT (WINAPI *SetString)(void *, const GUID *, const WCHAR *);
    HRESULT (WINAPI *SetBlob)(void *, const GUID *, const BYTE *, UINT32);
    HRESULT (WINAPI *SetUnknown)(void *, const GUID *, IUnknown *);
} IMFAttributes_v;
typedef struct { const IMFAttributes_v *vt; } IMFAttributes_t;

typedef struct IMFMediaSink_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCharacteristics)(void *, DWORD *);
    HRESULT (WINAPI *AddStreamSink)(void *, DWORD, void *, void **);
    HRESULT (WINAPI *RemoveStreamSink)(void *, DWORD);
    HRESULT (WINAPI *GetStreamSinkCount)(void *, DWORD *);
    HRESULT (WINAPI *GetStreamSinkByIndex)(void *, DWORD, void **);
    HRESULT (WINAPI *GetStreamSinkById)(void *, DWORD, void **);
    HRESULT (WINAPI *SetPresentationClock)(void *, void *);
    HRESULT (WINAPI *GetPresentationClock)(void *, void **);
    HRESULT (WINAPI *Shutdown)(void *);
} IMFMediaSink_v;
typedef struct { const IMFMediaSink_v *vt; } IMFMediaSink_t;

typedef struct IMFStreamSink_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *ev[4];
    HRESULT (WINAPI *GetMediaSink)(void *, void **);
    HRESULT (WINAPI *GetIdentifier)(void *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeHandler)(void *, void **);
} IMFStreamSink_v;
typedef struct { const IMFStreamSink_v *vt; } IMFStreamSink_t;

typedef struct IMFMediaTypeHandler_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *IsMediaTypeSupported)(void *, void *, void **);
    HRESULT (WINAPI *GetMediaTypeCount)(void *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeByIndex)(void *, DWORD, void **);
    HRESULT (WINAPI *SetCurrentMediaType)(void *, void *);
    HRESULT (WINAPI *GetCurrentMediaType)(void *, void **);
    HRESULT (WINAPI *GetMajorType)(void *, GUID *);
} IMFMediaTypeHandler_v;
typedef struct { const IMFMediaTypeHandler_v *vt; } IMFMediaTypeHandler_t;

/* Dummy COM objects for MFMediaEngine tests */
typedef struct { const void *vt; LONG ref; } DummyNotify;
static HRESULT WINAPI dn_qi(void *s, const GUID *iid, void **out) {
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFMediaEngineNotify)) {
        *out = s; InterlockedIncrement(&((DummyNotify *)s)->ref); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dn_addref(void *s) { return (ULONG)InterlockedIncrement(&((DummyNotify *)s)->ref); }
static ULONG WINAPI dn_release(void *s) { return (ULONG)InterlockedDecrement(&((DummyNotify *)s)->ref); }
static HRESULT WINAPI dn_notify(void *s, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)s;(void)ev;(void)p1;(void)p2; return S_OK; }
static const void *const dn_vt[] = { (void *)dn_qi, (void *)dn_addref, (void *)dn_release, (void *)dn_notify };

typedef struct { const void *vt; LONG ref; } DummyExt;
static HRESULT WINAPI de_qi(void *s, const GUID *iid, void **out) {
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFMediaEngineExt)) {
        *out = s; InterlockedIncrement(&((DummyExt *)s)->ref); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI de_addref(void *s) { return (ULONG)InterlockedIncrement(&((DummyExt *)s)->ref); }
static ULONG WINAPI de_release(void *s) { return (ULONG)InterlockedDecrement(&((DummyExt *)s)->ref); }
static HRESULT WINAPI de_canplay(void *s, BOOL ao, BSTR mime, DWORD *ans) { (void)s;(void)ao;(void)mime;(void)ans; return (HRESULT)0x80001234; }
static HRESULT WINAPI de_bco(void *s, BSTR u, void *bs, DWORD t, void **c, void *cb, void *st) { (void)s;(void)u;(void)bs;(void)t;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI de_coc(void *s, void *c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI de_eco(void *s, void *r, void **o) { (void)s;(void)r;(void)o; return E_NOTIMPL; }
static const void *const de_vt[] = { (void *)de_qi, (void *)de_addref, (void *)de_release, (void *)de_canplay, (void *)de_bco, (void *)de_coc, (void *)de_eco };

typedef struct { const void *vt; LONG ref; } DummyEffect;
static HRESULT WINAPI fx_qi(void *s, const GUID *iid, void **out) {
    if (IsEqualGUID(iid, &kIID_IUnknown)) { *out = s; InterlockedIncrement(&((DummyEffect *)s)->ref); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fx_addref(void *s) { return (ULONG)InterlockedIncrement(&((DummyEffect *)s)->ref); }
static ULONG WINAPI fx_release(void *s) { return (ULONG)InterlockedDecrement(&((DummyEffect *)s)->ref); }
static const void *const fx_vt[] = { (void *)fx_qi, (void *)fx_addref, (void *)fx_release };

typedef struct IMFMediaEngineCF_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateInstance)(void *, DWORD, void *, void **);
} IMFMediaEngineCF_v;
typedef struct { const IMFMediaEngineCF_v *vt; } IMFMediaEngineCF_t;

typedef struct IMFMediaEngineEx_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad0[10];
    HRESULT (WINAPI *CanPlayType)(void *, BSTR, DWORD *);
    void *pad1[28];
    HRESULT (WINAPI *Shutdown)(void *);
    void *pad2[17];
    HRESULT (WINAPI *InsertVideoEffect)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *InsertAudioEffect)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveAllEffects)(void *);
    void *pad3[13];
    HRESULT (WINAPI *GetAudioEndpointRole)(void *, UINT *);
} IMFMediaEngineEx_v;
typedef struct { const IMFMediaEngineEx_v *vt; } IMFMediaEngineEx_t;

typedef struct IMMDevEnum_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *EnumAudioEndpoints;
    HRESULT (WINAPI *GetDefaultAudioEndpoint)(void *, int, int, void **);
} IMMDevEnum_v;
typedef struct { const IMMDevEnum_v *vt; } IMMDevEnum_t;

typedef struct IMMDev_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Activate)(void *, const GUID *, DWORD, void *, void **);
} IMMDev_v;
typedef struct { const IMMDev_v *vt; } IMMDev_t;

typedef struct IAudioSessMgr2_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *GetAudioSessionControl;
    void *GetSimpleAudioVolume;
    HRESULT (WINAPI *GetSessionEnumerator)(void *, void **);
} IAudioSessMgr2_v;
typedef struct { const IAudioSessMgr2_v *vt; } IAudioSessMgr2_t;

typedef struct IAudioSessEnum_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, int *);
    HRESULT (WINAPI *GetSession)(void *, int, void **);
} IAudioSessEnum_v;
typedef struct { const IAudioSessEnum_v *vt; } IAudioSessEnum_t;

typedef struct IAudioSessCtrl2_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[9];
    HRESULT (WINAPI *GetSessionIdentifier)(void *, WCHAR **);
    HRESULT (WINAPI *GetSessionInstanceIdentifier)(void *, WCHAR **);
    HRESULT (WINAPI *GetProcessId)(void *, DWORD *);
} IAudioSessCtrl2_v;
typedef struct { const IAudioSessCtrl2_v *vt; } IAudioSessCtrl2_t;

static void test_mf_wave_sink_and_engine(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    HMODULE hsrcsnk = LoadLibraryA("mfsrcsnk.dll");
    CHECK(hplat != NULL, "LoadLibrary mfplat.dll");
    if (!hplat) return;

    typedef HRESULT (WINAPI *fn_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown_t)(void);
    typedef HRESULT (WINAPI *fn_attrs_t)(void **, UINT32);
    typedef HRESULT (WINAPI *fn_mt_t)(void **);
    typedef HRESULT (WINAPI *fn_bs_on_stm_t)(IStream *, void **);
    typedef HRESULT (WINAPI *fn_wave_sink_t)(void *, void *, void **);
    fn_startup_t pStartup = (fn_startup_t)GetProcAddress(hplat, "MFStartup");
    fn_shutdown_t pShutdown = (fn_shutdown_t)GetProcAddress(hplat, "MFShutdown");
    fn_attrs_t pCreateAttrs = (fn_attrs_t)GetProcAddress(hplat, "MFCreateAttributes");
    fn_mt_t pCreateMT = (fn_mt_t)GetProcAddress(hplat, "MFCreateMediaType");
    fn_bs_on_stm_t pBSOnStm = (fn_bs_on_stm_t)GetProcAddress(hplat, "MFCreateMFByteStreamOnStream");
    fn_wave_sink_t pWaveSink = hsrcsnk ? (fn_wave_sink_t)GetProcAddress(hsrcsnk, "MFCreateWAVEMediaSink") : NULL;

    CHECK(pStartup && pStartup(0x20070, 0) == S_OK, "MFStartup");

    /* MFCreateWAVEMediaSink checks */
    if (pWaveSink && pBSOnStm && pCreateMT) {
        IMFMediaSink_t *sink = NULL;
        CHECK(pWaveSink(NULL, NULL, (void **)&sink) == E_POINTER, "MFCreateWAVEMediaSink NULL -> E_POINTER");

        IStream *stm = NULL;
        void *bs = NULL;
        IMFAttributes_t *mt = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "wave sink IStream");
        CHECK(pBSOnStm(stm, &bs) == S_OK && bs, "MFCreateMFByteStreamOnStream");
        CHECK(pCreateMT((void **)&mt) == S_OK && mt, "MFCreateMediaType");
        mt->vt->SetGUID(mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio);
        mt->vt->SetGUID(mt, &kMF_MT_SUBTYPE, &kMFAudioFormat_PCM);
        mt->vt->SetUINT32(mt, &kMF_MT_AUDIO_CH, 2);
        mt->vt->SetUINT32(mt, &kMF_MT_AUDIO_RATE, 44100);
        mt->vt->SetUINT32(mt, &kMF_MT_AUDIO_BITS, 16);
        mt->vt->SetUINT32(mt, &kMF_MT_AUDIO_ALIGN, 4);
        mt->vt->SetUINT32(mt, &kMF_MT_AUDIO_BPS, 176400);

        CHECK(pWaveSink(bs, NULL, (void **)&sink) == E_POINTER, "MFCreateWAVEMediaSink NULL mt -> E_POINTER");
        CHECK(pWaveSink(bs, mt, (void **)&sink) == S_OK && sink != NULL, "MFCreateWAVEMediaSink valid");
        if (sink) {
            IUnknown *evg = NULL;
            CHECK(sink->vt->QI(sink, &kIID_IMFMediaEventGen, (void **)&evg) == S_OK && evg != NULL, "WAVEMediaSink QI IMFMediaEventGenerator");
            if (evg) IUnknown_Release(evg);

            IMFStreamSink_t *ss = NULL;
            CHECK(sink->vt->GetStreamSinkById(sink, 0, (void **)&ss) == (HRESULT)0xC00D36B3, "WAVEMediaSink ID 0 -> INVALIDSTREAMNUMBER");
            CHECK(sink->vt->GetStreamSinkById(sink, 1, (void **)&ss) == S_OK && ss != NULL, "WAVEMediaSink ID 1 -> S_OK");
            IMFMediaTypeHandler_t *th = NULL;
            if (ss) {
                CHECK(ss->vt->GetMediaTypeHandler(ss, (void **)&th) == S_OK && th != NULL, "WAVEMediaSink GetMediaTypeHandler");
                ss->vt->Release(ss);
            }
            CHECK(sink->vt->Shutdown(sink) == S_OK, "WAVEMediaSink Shutdown");
            if (th) {
                GUID maj = {0};
                CHECK(th->vt->GetMajorType(th, &maj) == (HRESULT)0xC00D4A38, "WAVEMediaSink type handler after Shutdown -> MF_E_STREAMSINK_REMOVED");
                th->vt->Release(th);
            }
            sink->vt->Release(sink);
        }
        mt->vt->Release(mt);
        IUnknown_Release((IUnknown *)bs);
        IStream_Release(stm);
    }

    /* MFMediaEngine checks */
    IMFMediaEngineCF_t *cf = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MFMediaEngineCF, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFMediaEngineCF, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "MFMediaEngineClassFactory CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (cf && pCreateAttrs) {
        DummyNotify dn = { dn_vt, 1 };
        DummyExt de = { de_vt, 1 };
        IMFAttributes_t *attrs = NULL;
        CHECK(pCreateAttrs((void **)&attrs, 4) == S_OK && attrs, "MFCreateAttributes");
        attrs->vt->SetUnknown(attrs, &kMF_ME_CALLBACK, (IUnknown *)&dn);
        attrs->vt->SetUnknown(attrs, &kMF_ME_EXTENSION, (IUnknown *)&de);

        IMFMediaEngineEx_t *e1 = NULL, *e2 = NULL;
        hr = cf->vt->CreateInstance(cf, 0, attrs, (void **)&e1);
        CHECK(hr == S_OK && e1 != NULL, "CreateInstance e1 hr=0x%08lx", (unsigned long)hr);
        hr = cf->vt->CreateInstance(cf, 0, attrs, (void **)&e2);
        CHECK(hr == S_OK && e2 != NULL, "CreateInstance e2 hr=0x%08lx", (unsigned long)hr);
        if (e1) {
            IUnknown *gs = NULL;
            CHECK(e1->vt->QI(e1, &kIID_IMFGetService, (void **)&gs) == S_OK && gs != NULL, "MFMediaEngine QI IMFGetService");
            if (gs) IUnknown_Release(gs);

            UINT role = 99;
            CHECK(e1->vt->GetAudioEndpointRole(e1, &role) == S_OK && role == 1, "default AudioEndpointRole == eMultimedia (got %u)", role);

            BSTR mime = SysAllocString(L"doesnotexist");
            DWORD ans = 99;
            CHECK(e1->vt->CanPlayType(e1, mime, &ans) == (HRESULT)0x80001234, "CanPlayType delegates to MF_MEDIA_ENGINE_EXTENSION");
            SysFreeString(mime);

            DummyEffect vfx = { fx_vt, 1 }, afx = { fx_vt, 1 };
            CHECK(e1->vt->InsertVideoEffect(e1, (IUnknown *)&vfx, FALSE) == S_OK && vfx.ref == 2, "InsertVideoEffect ref=2");
            CHECK(e1->vt->InsertAudioEffect(e1, (IUnknown *)&afx, FALSE) == S_OK && afx.ref == 2, "InsertAudioEffect ref=2");
            CHECK(e1->vt->RemoveAllEffects(e1) == S_OK && vfx.ref == 1 && afx.ref == 1, "RemoveAllEffects ref=1");

            /* Verify single non-null process WASAPI session across e1 + e2 */
            IMMDevEnum_t *mme = NULL;
            if (CoCreateInstance(&kCLSID_MMDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &kIID_IMMDeviceEnum, (void **)&mme) == S_OK && mme) {
                IMMDev_t *dev = NULL;
                if (mme->vt->GetDefaultAudioEndpoint(mme, 0, 1, (void **)&dev) == S_OK && dev) {
                    IAudioSessMgr2_t *sm = NULL;
                    if (dev->vt->Activate(dev, &kIID_IAudioSessMgr2, CLSCTX_INPROC_SERVER, NULL, (void **)&sm) == S_OK && sm) {
                        IAudioSessEnum_t *se = NULL;
                        if (sm->vt->GetSessionEnumerator(sm, (void **)&se) == S_OK && se) {
                            int cnt = 0, mine = 0, non_null = 0;
                            se->vt->GetCount(se, &cnt);
                            DWORD mypid = GetCurrentProcessId();
                            for (int i = 0; i < cnt; i++) {
                                IUnknown *sc = NULL;
                                if (se->vt->GetSession(se, i, (void **)&sc) == S_OK && sc) {
                                    IAudioSessCtrl2_t *sc2 = NULL;
                                    if (IUnknown_QueryInterface(sc, &kIID_IAudioSessCtrl2, (void **)&sc2) == S_OK && sc2) {
                                        DWORD pid = 0;
                                        if (sc2->vt->GetProcessId(sc2, &pid) == S_OK && pid == mypid) {
                                            mine++;
                                            WCHAR *sid = NULL;
                                            if (sc2->vt->GetSessionIdentifier(sc2, &sid) == S_OK && sid) {
                                                if (!wcsstr(sid, L"00000000-0000-0000-0000-000000000000")) non_null++;
                                                CoTaskMemFree(sid);
                                            }
                                        }
                                        sc2->vt->Release(sc2);
                                    }
                                    IUnknown_Release(sc);
                                }
                            }
                            CHECK(mine == 1 && non_null == 1, "process WASAPI session count=%d non_null=%d", mine, non_null);
                            se->vt->Release(se);
                        }
                        sm->vt->Release(sm);
                    }
                    dev->vt->Release(dev);
                }
                mme->vt->Release(mme);
            }

            CHECK(e1->vt->Shutdown(e1) == S_OK, "e1 Shutdown");
            CHECK(e1->vt->RemoveAllEffects(e1) == (HRESULT)0xC00D3E85, "RemoveAllEffects after Shutdown -> MF_E_SHUTDOWN");
            e1->vt->Release(e1);
        }
        if (e2) { e2->vt->Shutdown(e2); e2->vt->Release(e2); }

        /* Finding 4: bad-vtable IMFMediaEngineExtension (slot 3 = NULL) rejected cleanly without crash */
        {
            typedef struct {
                HRESULT (WINAPI *QI)(void *, const GUID *, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                void   *CanPlayType;
            } BadExt_v;
            static const BadExt_v bad_ext_vt = { de_qi, de_addref, de_release, NULL };
            struct { const BadExt_v *vt; LONG ref; } bad_ext = { &bad_ext_vt, 1 };
            IMFAttributes_t *a3 = NULL;
            if (pCreateAttrs((void **)&a3, 4) == S_OK && a3) {
                a3->vt->SetUnknown(a3, &kMF_ME_CALLBACK, (IUnknown *)&dn);
                a3->vt->SetUnknown(a3, &kMF_ME_EXTENSION, (IUnknown *)&bad_ext);
                IMFMediaEngineEx_t *e3 = NULL;
                if (cf->vt->CreateInstance(cf, 0, a3, (void **)&e3) == S_OK && e3) {
                    DWORD ans = 99;
                    BSTR b = SysAllocString(L"video/mp4");
                    CHECK(e3->vt->CanPlayType(e3, b, NULL) == E_POINTER, "CanPlayType NULL answer -> E_POINTER");
                    CHECK(e3->vt->CanPlayType(e3, b, &ans) == E_INVALIDARG, "CanPlayType bad-vtable ext -> E_INVALIDARG");
                    SysFreeString(b);
                    e3->vt->Shutdown(e3);
                    e3->vt->Release(e3);
                }
                a3->vt->Release(a3);
            }
        }

        attrs->vt->Release(attrs);
        cf->vt->Release(cf);
    }

    if (pShutdown) pShutdown();
    if (hsrcsnk) FreeLibrary(hsrcsnk);
    FreeLibrary(hplat);
}

/* ---- DirectShow VMR-7 & VMR-9 ---- */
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

typedef struct IPin_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[8];
    HRESULT (WINAPI *QueryAccept)(void *, const AM_MEDIA_TYPE_t *);
} IPin_v;
typedef struct { const IPin_v *vt; } IPin_t;

typedef struct IBaseFilter_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[8];
    HRESULT (WINAPI *FindPin)(void *, const WCHAR *, void **);
} IBaseFilter_v;
typedef struct { const IBaseFilter_v *vt; } IBaseFilter_t;

typedef struct IVMRFilterConfig9_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[5];
    HRESULT (WINAPI *SetRenderingMode)(void *, DWORD);
    HRESULT (WINAPI *GetRenderingMode)(void *, DWORD *);
} IVMRFilterConfig9_v;
typedef struct { const IVMRFilterConfig9_v *vt; } IVMRFilterConfig9_t;

static void test_dshow_vmr(void)
{
    IBaseFilter_t *vmr7 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VMR7, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&vmr7);
    CHECK(hr == S_OK && vmr7 != NULL, "VMR7 CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (vmr7) {
        IPin_t *pin = NULL;
        CHECK(vmr7->vt->FindPin(vmr7, L"VMR Input0", (void **)&pin) == S_OK && pin != NULL, "VMR7 FindPin");
        if (pin) {
            VIDEOINFOHEADER_t vih = {0};
            vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            vih.bmiHeader.biWidth = 32; vih.bmiHeader.biHeight = 16; vih.bmiHeader.biPlanes = 1;
            AM_MEDIA_TYPE_t mt = {0};
            mt.majortype = kMEDIATYPE_Video;
            mt.formattype = kFORMAT_VideoInfo;
            mt.cbFormat = sizeof(vih);
            mt.pbFormat = (BYTE *)&vih;

            mt.subtype = kMEDIASUBTYPE_RGB32; vih.bmiHeader.biBitCount = 32; vih.bmiHeader.biCompression = BI_RGB;
            CHECK(pin->vt->QueryAccept(pin, &mt) == S_OK, "VMR7 QueryAccept RGB32");

            vih.bmiHeader.biBitCount = 0;
            CHECK(pin->vt->QueryAccept(pin, &mt) == S_OK, "VMR7 QueryAccept RGB32 biBitCount=0");

            mt.subtype = kMEDIASUBTYPE_RGB8; vih.bmiHeader.biBitCount = 8;
            CHECK(pin->vt->QueryAccept(pin, &mt) == S_FALSE, "VMR7 QueryAccept rejects RGB8");

            mt.subtype = kMEDIASUBTYPE_RGB32; vih.bmiHeader.biBitCount = 16; vih.bmiHeader.biCompression = 0x45564157; /* WAVE */
            CHECK(pin->vt->QueryAccept(pin, &mt) == S_FALSE, "VMR7 QueryAccept rejects unknown FourCC WAVE");

            mt.subtype = kMEDIASUBTYPE_UYVY; vih.bmiHeader.biBitCount = 16; vih.bmiHeader.biCompression = 0x59565955; /* UYVY */
            CHECK(pin->vt->QueryAccept(pin, &mt) == S_OK, "VMR7 windowed accepts UYVY");

            mt.subtype = kMEDIASUBTYPE_YUY2; vih.bmiHeader.biBitCount = 16; vih.bmiHeader.biCompression = 0x32595559; /* YUY2 */
            CHECK(pin->vt->QueryAccept(pin, &mt) == S_FALSE, "VMR7 windowed rejects YUY2");

            IVMRFilterConfig9_t *cfg7 = NULL;
            if (vmr7->vt->QI(vmr7, &kIID_IVMRFilterConfig, (void **)&cfg7) == S_OK && cfg7) {
                CHECK(cfg7->vt->SetRenderingMode(cfg7, 4 /* VMRMode_Renderless */) == S_OK, "VMR7 SetRenderingMode Renderless");
                CHECK(pin->vt->QueryAccept(pin, &mt) == S_OK, "VMR7 renderless accepts YUY2");
                cfg7->vt->Release(cfg7);
            }
            pin->vt->Release(pin);
        }
        vmr7->vt->Release(vmr7);
    }

    IBaseFilter_t *vmr9 = NULL;
    hr = CoCreateInstance(&kCLSID_VMR9, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&vmr9);
    CHECK(hr == S_OK && vmr9 != NULL, "VMR9 CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (vmr9) {
        IVMRFilterConfig9_t *cfg = NULL;
        CHECK(vmr9->vt->QI(vmr9, &kIID_IVMRFilterConfig9, (void **)&cfg) == S_OK && cfg != NULL, "VMR9 QI FilterConfig9");
        if (cfg) {
            DWORD mode = 0;
            CHECK(cfg->vt->SetRenderingMode(cfg, 4 /* VMR9Mode_Renderless */) == S_OK, "VMR9 SetRenderingMode Renderless");
            CHECK(cfg->vt->GetRenderingMode(cfg, &mode) == S_OK && mode == 4, "VMR9 GetRenderingMode == 4");
            cfg->vt->Release(cfg);
        }
        vmr9->vt->Release(vmr9);
    }
}

/* ---- VideoProcessorMFT RGB32->RGB555 exact shift & 2D aperture preservation ---- */
typedef struct IMFTransform_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad0[12];
    HRESULT (WINAPI *SetInputType)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, void *, DWORD);
    void *pad1[7];
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, void *, DWORD *);
} IMFTransform_v;
typedef struct { const IMFTransform_v *vt; } IMFTransform_t;

typedef struct IMFMediaBuffer_v {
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

typedef struct IMF2DBuffer_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock2D)(void *, BYTE **, LONG *);
    HRESULT (WINAPI *Unlock2D)(void *);
} IMF2DBuffer_v;
typedef struct { const IMF2DBuffer_v *vt; } IMF2DBuffer_t;

typedef struct IMFSample_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *attrs[30];
    void *pad[3];
    HRESULT (WINAPI *SetSampleTime)(void *, LONGLONG);
    void *GetSampleDuration;
    HRESULT (WINAPI *SetSampleDuration)(void *, LONGLONG);
    void *GetBufferCount;
    void *GetBufferByIndex;
    void *ConvertToContiguousBuffer;
    HRESULT (WINAPI *AddBuffer)(void *, void *);
} IMFSample_v;
typedef struct { const IMFSample_v *vt; } IMFSample_t;

typedef struct { DWORD dwStreamID; void *pSample; DWORD dwStatus; void *pEvents; } MFT_OUT_BUF_t;
typedef struct { WORD fract; short value; } MFOffset_t;
typedef struct { MFOffset_t OffsetX, OffsetY; SIZE Area; } MFVideoArea_t;

static void test_videoproc_mft(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    CHECK(hplat != NULL, "LoadLibraryA(mfplat.dll) gle=%lu", (unsigned long)GetLastError());
    if (!hplat) return;
    typedef HRESULT (WINAPI *fn_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown_t)(void);
    typedef HRESULT (WINAPI *fn_mt_t)(void **);
    typedef HRESULT (WINAPI *fn_smp_t)(void **);
    typedef HRESULT (WINAPI *fn_buf_mt_t)(void *, LONGLONG, DWORD, DWORD, void **);
    fn_startup_t pStartup = (fn_startup_t)GetProcAddress(hplat, "MFStartup");
    fn_shutdown_t pShutdown = (fn_shutdown_t)GetProcAddress(hplat, "MFShutdown");
    fn_mt_t pCreateMT = (fn_mt_t)GetProcAddress(hplat, "MFCreateMediaType");
    fn_smp_t pCreateSample = (fn_smp_t)GetProcAddress(hplat, "MFCreateSample");
    fn_buf_mt_t pBufFromMT = (fn_buf_mt_t)GetProcAddress(hplat, "MFCreateMediaBufferFromMediaType");
    CHECK(pStartup && pCreateMT && pCreateSample && pBufFromMT, "mfplat.dll exports");
    if (!pStartup || !pCreateMT || !pCreateSample || !pBufFromMT) { FreeLibrary(hplat); return; }
    pStartup(0x20070, 0);

    IMFTransform_t *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&mft);
    if (hr == S_OK && mft) {
        /* 2D buffer aperture preservation: 16x16 RGB32 with 8x8 aperture leaves rows 8..15 at 0xCD */
        IMFAttributes_t *imt = NULL, *omt = NULL;
        pCreateMT((void **)&imt);
        pCreateMT((void **)&omt);
        MFVideoArea_t area = {{0, 0}, {0, 0}, {8, 8}};
        imt->vt->SetGUID(imt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Video);
        imt->vt->SetGUID(imt, &kMF_MT_SUBTYPE, &kMFVideoFormat_RGB32);
        imt->vt->SetUINT64(imt, &kMF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
        imt->vt->SetBlob(imt, &kMF_MT_MIN_DISP_APERTURE, (const BYTE *)&area, sizeof(area));

        omt->vt->SetGUID(omt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Video);
        omt->vt->SetGUID(omt, &kMF_MT_SUBTYPE, &kMFVideoFormat_RGB32);
        omt->vt->SetUINT64(omt, &kMF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
        omt->vt->SetBlob(omt, &kMF_MT_MIN_DISP_APERTURE, (const BYTE *)&area, sizeof(area));

        hr = mft->vt->SetInputType(mft, 0, imt, 0);
        CHECK(hr == S_OK, "VideoProcMFT SetInputType hr=0x%08lx", (unsigned long)hr);
        HRESULT hr_out = mft->vt->SetOutputType(mft, 0, omt, 0);
        CHECK(hr_out == S_OK, "VideoProcMFT SetOutputType hr=0x%08lx", (unsigned long)hr_out);
        if (hr == S_OK && hr_out == S_OK) {
            IMFMediaBuffer_t *ib = NULL, *ob = NULL;
            IMFSample_t *is = NULL, *os = NULL;
            pBufFromMT(imt, 0, 0, 0, (void **)&ib);
            pBufFromMT(omt, 0, 0, 0, (void **)&ob);
            pCreateSample((void **)&is);
            pCreateSample((void **)&os);
            BYTE *p = NULL;
            if (ib && ob && is && os) {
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
                if (mft->vt->ProcessInput(mft, 0, is, 0) == S_OK &&
                    mft->vt->ProcessOutput(mft, 0, 1, &obuf, &status) == S_OK) {
                    IMF2DBuffer_t *b2 = NULL;
                    if (ob->vt->QI(ob, &kIID_IMF2DBuffer, (void **)&b2) == S_OK && b2) {
                        BYTE *scan0 = NULL; LONG pitch = 0;
                        if (b2->vt->Lock2D(b2, &scan0, &pitch) == S_OK && scan0) {
                            CHECK(scan0[0] == 0x42, "2D aperture inside pixel=0x%02x (expect 0x42)", scan0[0]);
                            CHECK(scan0[8 * 4] == 0xCD, "2D aperture right border=0x%02x (expect 0xCD)", scan0[8 * 4]);
                            CHECK(scan0[8 * pitch] == 0xCD, "2D aperture bottom border=0x%02x (expect 0xCD)", scan0[8 * pitch]);
                            b2->vt->Unlock2D(b2);
                        }
                        b2->vt->Release(b2);
                    }
                }

                /* Finding 7: signed int overflow aperture (dx=1, dw=INT32_MAX) must not crash or OOB */
                MFVideoArea_t ovf_area = {{0, 1}, {0, 0}, {0x7fffffff, 8}};
                omt->vt->SetBlob(omt, &kMF_MT_MIN_DISP_APERTURE, (const BYTE *)&ovf_area, sizeof(ovf_area));
                if (mft->vt->SetOutputType(mft, 0, omt, 0) == S_OK) {
                    ob->vt->Lock(ob, &p, NULL, NULL);
                    memset(p, 0xCC, 16 * 16 * 4);
                    ob->vt->Unlock(ob);
                    MFT_OUT_BUF_t obuf2 = { 0, os, 0, NULL };
                    DWORD st2 = 0;
                    CHECK(mft->vt->ProcessInput(mft, 0, is, 0) == S_OK &&
                          mft->vt->ProcessOutput(mft, 0, 1, &obuf2, &st2) == S_OK,
                          "VideoProcMFT overflow aperture ProcessOutput succeeds safely");
                    IMF2DBuffer_t *b2 = NULL;
                    if (ob->vt->QI(ob, &kIID_IMF2DBuffer, (void **)&b2) == S_OK && b2) {
                        BYTE *scan0 = NULL; LONG pitch = 0;
                        if (b2->vt->Lock2D(b2, &scan0, &pitch) == S_OK && scan0) {
                            CHECK(scan0[0] == 0x42 && scan0[15 * pitch + 15 * 4] == 0x42,
                                  "VideoProcMFT overflow aperture falls back to full copy");
                            b2->vt->Unlock2D(b2);
                        }
                        b2->vt->Release(b2);
                    }
                }
            }
            if (is) is->vt->Release(is);
            if (os) os->vt->Release(os);
            if (ib) ib->vt->Release(ib);
            if (ob) ob->vt->Release(ob);
        }
        imt->vt->Release(imt);
        omt->vt->Release(omt);
        mft->vt->Release(mft);
    }

    if (pShutdown) pShutdown();
    FreeLibrary(hplat);
}

/* ---- Findings 2 & 3: AvIo short-read seekable stream (>256 KiB in 64 KiB chunks) & MediaSource post-Shutdown ---- */
static const GUID kIID_IMFByteStream       = {0xad4c1b00,0x4bf7,0x422f,{0x91,0x75,0x75,0x66,0x93,0xd9,0x13,0x0d}};
static const GUID kIID_IMFMediaSource      = {0x279a808d,0xaec7,0x40c8,{0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66}};
static const GUID kIID_IMFSourceReader     = {0x70ae66f2,0xc809,0x4e4f,{0x89,0x15,0xbd,0xcb,0x40,0x6b,0x79,0x93}};

typedef struct IMFByteStream_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCapabilities)(void *, DWORD *);
    HRESULT (WINAPI *GetLength)(void *, UINT64 *);
    HRESULT (WINAPI *SetLength)(void *, UINT64);
    HRESULT (WINAPI *GetCurrentPosition)(void *, UINT64 *);
    HRESULT (WINAPI *SetCurrentPosition)(void *, UINT64);
    HRESULT (WINAPI *IsEndOfStream)(void *, BOOL *);
    HRESULT (WINAPI *Read)(void *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(void *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndRead)(void *, void *, ULONG *);
    HRESULT (WINAPI *Write)(void *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(void *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(void *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(void *, int, LONGLONG, DWORD, UINT64 *);
    HRESULT (WINAPI *Flush)(void *);
    HRESULT (WINAPI *Close)(void *);
} IMFByteStream_v;

typedef struct {
    const IMFByteStream_v *vt;
    LONG ref;
    const BYTE *data;
    ULONG len;
    ULONG pos;
    ULONG max_chunk;
} ShortReadBS;

static HRESULT WINAPI sr_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFByteStream)) {
        InterlockedIncrement(&((ShortReadBS *)self)->ref);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sr_addref(void *self) { return InterlockedIncrement(&((ShortReadBS *)self)->ref); }
static ULONG WINAPI sr_release(void *self) { return InterlockedDecrement(&((ShortReadBS *)self)->ref); }
static HRESULT WINAPI sr_caps(void *self, DWORD *c) { (void)self; *c = 1 | 4; return S_OK; }
static HRESULT WINAPI sr_getlen(void *self, UINT64 *l) { *l = ((ShortReadBS *)self)->len; return S_OK; }
static HRESULT WINAPI sr_setlen(void *self, UINT64 l) { (void)self; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI sr_getpos(void *self, UINT64 *p) { *p = ((ShortReadBS *)self)->pos; return S_OK; }
static HRESULT WINAPI sr_setpos(void *self, UINT64 p)
{
    ShortReadBS *b = (ShortReadBS *)self;
    if (p > b->len) p = b->len;
    b->pos = (ULONG)p;
    return S_OK;
}
static HRESULT WINAPI sr_iseos(void *self, BOOL *e)
{
    ShortReadBS *b = (ShortReadBS *)self;
    *e = (b->pos >= b->len);
    return S_OK;
}
static HRESULT WINAPI sr_read(void *self, BYTE *buf, ULONG cb, ULONG *got)
{
    ShortReadBS *b = (ShortReadBS *)self;
    ULONG rem = b->pos < b->len ? b->len - b->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (b->max_chunk && take > b->max_chunk) take = b->max_chunk;
    if (take > 0) memcpy(buf, b->data + b->pos, take);
    b->pos += take;
    if (got) *got = take;
    return S_OK;
}
static HRESULT WINAPI sr_notimpl_br(void *s, BYTE *b, ULONG c, void *cb, IUnknown *st) { (void)s;(void)b;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI sr_notimpl_er(void *s, void *r, ULONG *g) { (void)s;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI sr_notimpl_w(void *s, const BYTE *b, ULONG c, ULONG *g) { (void)s;(void)b;(void)c;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI sr_notimpl_bw(void *s, const BYTE *b, ULONG c, void *cb, IUnknown *st) { (void)s;(void)b;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI sr_seek(void *self, int origin, LONGLONG off, DWORD flags, UINT64 *pos)
{
    ShortReadBS *b = (ShortReadBS *)self;
    (void)flags;
    LONGLONG base = origin == 0 ? 0 : (LONGLONG)b->pos;
    LONGLONG np = base + off;
    if (np < 0) np = 0;
    if ((ULONG)np > b->len) np = b->len;
    b->pos = (ULONG)np;
    if (pos) *pos = b->pos;
    return S_OK;
}
static HRESULT WINAPI sr_ok(void *self) { (void)self; return S_OK; }

static const IMFByteStream_v kShortReadVT = {
    sr_qi, sr_addref, sr_release,
    sr_caps, sr_getlen, sr_setlen, sr_getpos, sr_setpos, sr_iseos,
    sr_read, sr_notimpl_br, sr_notimpl_er, sr_notimpl_w, sr_notimpl_bw, sr_notimpl_er,
    sr_seek, sr_ok, sr_ok
};

typedef struct IMFSourceReader_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[6];
    HRESULT (WINAPI *ReadSample)(void *, DWORD, DWORD, DWORD *, DWORD *, LONGLONG *, void **);
} IMFSourceReader_v;
typedef struct { const IMFSourceReader_v *vt; } IMFSourceReader_t;

typedef struct IMFSourceResolver_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *CreateObjectFromURL;
    HRESULT (WINAPI *CreateObjectFromByteStream)(void *, void *, const WCHAR *, DWORD, void *, DWORD *, IUnknown **);
} IMFSourceResolver_v;
typedef struct { const IMFSourceResolver_v *vt; } IMFSourceResolver_t;

typedef struct IMFMediaSource_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *ev[4];
    void *ms[5];
    HRESULT (WINAPI *Shutdown)(void *);
} IMFMediaSource_v;
typedef struct { const IMFMediaSource_v *vt; } IMFMediaSource_t;

static void test_short_read_and_shutdown(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    CHECK(hplat != NULL, "LoadLibraryA(mfplat.dll) gle=%lu", (unsigned long)GetLastError());
    HMODULE hrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(hrw != NULL, "LoadLibraryA(mfreadwrite.dll) gle=%lu", (unsigned long)GetLastError());
    if (!hplat || !hrw) { if (hrw) FreeLibrary(hrw); if (hplat) FreeLibrary(hplat); return; }
    typedef HRESULT (WINAPI *fn_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown_t)(void);
    typedef HRESULT (WINAPI *fn_res_t)(void **);
    typedef HRESULT (WINAPI *fn_sr_bs_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_sr_ms_t)(void *, void *, void **);
    fn_startup_t pStartup = (fn_startup_t)GetProcAddress(hplat, "MFStartup");
    fn_shutdown_t pShutdown = (fn_shutdown_t)GetProcAddress(hplat, "MFShutdown");
    fn_res_t pCreateRes = (fn_res_t)GetProcAddress(hplat, "MFCreateSourceResolver");
    fn_sr_bs_t pFromBS = (fn_sr_bs_t)GetProcAddress(hrw, "MFCreateSourceReaderFromByteStream");
    fn_sr_ms_t pFromMS = (fn_sr_ms_t)GetProcAddress(hrw, "MFCreateSourceReaderFromMediaSource");
    CHECK(pStartup && pFromBS && pFromMS, "mfplat/mfreadwrite exports");
    if (!pStartup || !pFromBS || !pFromMS) { FreeLibrary(hrw); FreeLibrary(hplat); return; }
    pStartup(0x20070, 0);

    /* Build a valid 300,044-byte PCM WAV (> 256 KiB AvIo block) */
    const ULONG pcm_bytes = 300000;
    const ULONG wav_bytes = 44 + pcm_bytes;
    BYTE *wav = (BYTE *)calloc(1, wav_bytes);
    if (wav) {
        memcpy(wav + 0, "RIFF", 4);
        *(DWORD *)(wav + 4) = wav_bytes - 8;
        memcpy(wav + 8, "WAVEfmt ", 8);
        *(DWORD *)(wav + 16) = 16;
        *(WORD  *)(wav + 20) = 1;     /* PCM */
        *(WORD  *)(wav + 22) = 1;     /* mono */
        *(DWORD *)(wav + 24) = 8000;  /* 8 kHz */
        *(DWORD *)(wav + 28) = 16000; /* byte rate */
        *(WORD  *)(wav + 32) = 2;     /* block align */
        *(WORD  *)(wav + 34) = 16;    /* bits */
        memcpy(wav + 36, "data", 4);
        *(DWORD *)(wav + 40) = pcm_bytes;
        memset(wav + 44, 0x11, pcm_bytes);

        /* Finding 3: 64 KiB short-read cap on a 300 KiB WAV must read all 300,000 PCM bytes */
        ShortReadBS bs = { &kShortReadVT, 1, wav, wav_bytes, 0, 65536 };
        IMFSourceReader_t *rdr = NULL;
        HRESULT hr = pFromBS(&bs, NULL, (void **)&rdr);
        CHECK(hr == S_OK && rdr != NULL, "Short-read WAV MFCreateSourceReaderFromByteStream hr=0x%08lx", (unsigned long)hr);
        if (rdr) {
            ULONG total_pcm = 0;
            for (int iter = 0; iter < 2000; iter++) {
                DWORD idx = 0, flags = 0; LONGLONG ts = 0; IMFSample_t *smp = NULL;
                hr = rdr->vt->ReadSample(rdr, 0xFFFFFFFDu /* MF_SOURCE_READER_FIRST_AUDIO_STREAM */, 0, &idx, &flags, &ts, (void **)&smp);
                if (hr < 0) break;
                if (smp) {
                    /* IMFSample::GetTotalLength is slot 39 (3 IUnknown + 30 IMFAttributes + 6 before? Use ConvertToContiguousBuffer instead) */
                    typedef HRESULT (WINAPI *fn_contig_t)(void *, void **);
                    IMFMediaBuffer_t *mb = NULL;
                    if (((fn_contig_t)smp->vt->ConvertToContiguousBuffer)(smp, (void **)&mb) == S_OK && mb) {
                        DWORD clen = 0;
                        if (mb->vt->GetCurrentLength(mb, &clen) == S_OK) total_pcm += clen;
                        mb->vt->Release(mb);
                    }
                    smp->vt->Release(smp);
                }
                if (flags & 2 /* MF_SOURCE_READERF_ENDOFSTREAM */) break;
            }
            CHECK(total_pcm == pcm_bytes, "AvIo short-read full PCM=%lu (expect %lu)", (unsigned long)total_pcm, (unsigned long)pcm_bytes);
            rdr->vt->Release(rdr);
        }

        /* Finding 2: MediaSource::Shutdown() + MFCreateSourceReaderFromMediaSource post-shutdown safety */
        if (pCreateRes) {
            IMFSourceResolver_t *res = NULL;
            if (pCreateRes((void **)&res) == S_OK && res) {
                bs.pos = 0;
                DWORD obj_type = 0;
                IUnknown *unk = NULL;
                hr = res->vt->CreateObjectFromByteStream(res, &bs, L"test.wav", 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &obj_type, &unk);
                CHECK(hr == S_OK && unk != NULL, "SourceResolver CreateObjectFromByteStream hr=0x%08lx", (unsigned long)hr);
                if (unk) {
                    IMFMediaSource_t *ms = NULL;
                    if (IUnknown_QueryInterface(unk, &kIID_IMFMediaSource, (void **)&ms) == S_OK && ms) {
                        CHECK(ms->vt->Shutdown(ms) == S_OK, "MediaSource Shutdown");
                        IMFSourceReader_t *rdr2 = NULL;
                        HRESULT hr2 = pFromMS(ms, NULL, (void **)&rdr2);
                        CHECK(hr2 < 0 && rdr2 == NULL, "SourceReader from shut-down MediaSource fails safely hr=0x%08lx", (unsigned long)hr2);
                        if (rdr2) rdr2->vt->Release(rdr2);
                        ms->vt->Release(ms);
                    }
                    IUnknown_Release(unk);
                }
                res->vt->Release(res);
            }
        }
        free(wav);
    }

    if (pShutdown) pShutdown();
    FreeLibrary(hrw);
    FreeLibrary(hplat);
}

/* ---- Finding 8: WMVCore StreamBytes::Read clamping when IStream reports g > n ---- */
typedef struct IWMSyncReader_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, const WCHAR *);
    HRESULT (WINAPI *Close)(void *);
    void *pad[15];
    HRESULT (WINAPI *OpenStream)(void *, IStream *);
} IWMSyncReader_v;
typedef struct { const IWMSyncReader_v *vt; } IWMSyncReader_t;

typedef struct {
    const IStreamVtbl *vt;
    LONG ref;
    int reads;
} BogusIStream;

static HRESULT WINAPI bi_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IStream)) {
        InterlockedIncrement(&((BogusIStream *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bi_addref(IStream *s) { return InterlockedIncrement(&((BogusIStream *)s)->ref); }
static ULONG WINAPI bi_release(IStream *s) { return InterlockedDecrement(&((BogusIStream *)s)->ref); }
static HRESULT WINAPI bi_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    BogusIStream *b = (BogusIStream *)s;
    if (b->reads++ >= 2) { if (pcbRead) *pcbRead = 0; return S_FALSE; }
    if (pv && cb) memset(pv, 0, cb);
    /* Maliciously report far more bytes read than cb */
    if (pcbRead) *pcbRead = cb + 131072u;
    return S_OK;
}
static HRESULT WINAPI bi_write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s;(void)pv;(void)cb;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI bi_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    (void)s; (void)move; (void)origin;
    if (np) np->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI bi_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s;(void)sz; return E_NOTIMPL; }
static HRESULT WINAPI bi_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)d;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI bi_commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI bi_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bi_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI bi_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = 4096;
    return S_OK;
}
static HRESULT WINAPI bi_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static const IStreamVtbl kBogusStreamVT = {
    bi_qi, bi_addref, bi_release,
    bi_read, bi_write, bi_seek, bi_setsize, bi_copyto, bi_commit, bi_revert, bi_lock, bi_lock, bi_stat, bi_clone
};

static void test_wmvcore_clamp(void)
{
    HMODULE h = LoadLibraryA("wmvcore.dll");
    CHECK(h != NULL, "LoadLibraryA(wmvcore.dll) gle=%lu", (unsigned long)GetLastError());
    if (!h) return;
    typedef HRESULT (WINAPI *fn_sync_t)(IUnknown *, DWORD, void **);
    fn_sync_t pCreate = (fn_sync_t)GetProcAddress(h, "WMCreateSyncReader");
    CHECK(pCreate != NULL, "GetProcAddress(WMCreateSyncReader)");
    if (!pCreate) { FreeLibrary(h); return; }
    IWMSyncReader_t *r = NULL;
    if (pCreate(NULL, 0, (void **)&r) == S_OK && r) {
        BogusIStream bs = { &kBogusStreamVT, 1, 0 };
        HRESULT hr = r->vt->OpenStream(r, (IStream *)&bs);
        CHECK(hr < 0, "WMVCore OpenStream with bogus g>n stream fails safely without crash (hr=0x%08lx)", (unsigned long)hr);
        r->vt->Release(r);
    }
    FreeLibrary(h);
}

/* ---- Finding 1: DmoWrapperFilter multi-thread Receive() + Stop() synchronization ---- */
static const GUID kCLSID_DMOWrapperFilter  = {0x94297043,0xbd82,0x4dfd,{0xb0,0xde,0x81,0x77,0x73,0x9c,0x6d,0x20}};
static const GUID kIID_IDMOWrapperFilter   = {0x52d6f586,0x9f0f,0x4824,{0x8f,0xc8,0xe3,0x2c,0xa0,0x49,0x30,0xc2}};
static const GUID kIID_IMediaObject        = {0xd8ad0f58,0x5494,0x4102,{0x97,0xc5,0xec,0x79,0x8e,0x59,0xbc,0xf4}};
static const GUID kIID_IMemInputPin        = {0x56a8689d,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IMemAllocator       = {0x56a8689c,0x0ad4,0x11ce,{0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kCLSID_MemoryAllocator   = {0x1e651cc0,0xb199,0x11d0,{0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45}};
static const GUID kCLSID_TestDMO1434       = {0x14341434,0x5678,0x4abc,{0x90,0x12,0x34,0x56,0x78,0x9a,0xbc,0xde}};
static const GUID kGUID_NULL_1434          = {0,0,0,{0,0,0,0,0,0,0,0}};

typedef struct IDMOWrapperFilter_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, const GUID *, const GUID *);
} IDMOWrapperFilter_v;
typedef struct { const IDMOWrapperFilter_v *vt; } IDMOWrapperFilter_t;

typedef struct IBaseFilterFull_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, LONGLONG);
    void *pad[4];
    HRESULT (WINAPI *FindPin)(void *, const WCHAR *, void **);
} IBaseFilterFull_v;
typedef struct { const IBaseFilterFull_v *vt; } IBaseFilterFull_t;

typedef struct IMemInputPin_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[3];
    HRESULT (WINAPI *Receive)(void *, void *);
} IMemInputPin_v;
typedef struct { const IMemInputPin_v *vt; } IMemInputPin_t;

typedef struct { LONG cBuffers, cbBuffer, cbAlign, cbPrefix; } ALLOC_PROPS_t;
typedef struct IMemAllocator_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperties)(void *, ALLOC_PROPS_t *, ALLOC_PROPS_t *);
    HRESULT (WINAPI *GetProperties)(void *, ALLOC_PROPS_t *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *Decommit)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, void **, LONGLONG *, LONGLONG *, DWORD);
} IMemAllocator_v;
typedef struct { const IMemAllocator_v *vt; } IMemAllocator_t;

typedef struct IMediaObject_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamCount)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(void *, DWORD, DWORD, void *);
    HRESULT (WINAPI *GetOutputType)(void *, DWORD, DWORD, void *);
    HRESULT (WINAPI *SetInputType)(void *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(void *, DWORD, void *);
    HRESULT (WINAPI *GetOutputCurrentType)(void *, DWORD, void *);
    HRESULT (WINAPI *GetInputSizeInfo)(void *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(void *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(void *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(void *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(void *);
    HRESULT (WINAPI *Discontinuity)(void *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(void *);
    HRESULT (WINAPI *FreeStreamingResources)(void *);
    HRESULT (WINAPI *GetInputStatus)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, void *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Lock)(void *, LONG);
} IMediaObject_v;

typedef struct {
    const IMediaObject_v *vt;
    LONG ref;
    HANDLE ev_entered;
    HANDLE ev_gate;
} TestDMO;

static TestDMO g_dmo;
static HRESULT WINAPI dmo_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMediaObject)) {
        InterlockedIncrement(&((TestDMO *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmo_addref(void *s) { return InterlockedIncrement(&((TestDMO *)s)->ref); }
static ULONG WINAPI dmo_release(void *s) { return InterlockedDecrement(&((TestDMO *)s)->ref); }
static HRESULT WINAPI dmo_getsc(void *s, DWORD *in, DWORD *out) { (void)s; *in = 1; *out = 0; return S_OK; }
static HRESULT WINAPI dmo_sinfo(void *s, DWORD i, DWORD *f) { (void)s;(void)i; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_gtype(void *s, DWORD i, DWORD t, void *mt) { (void)s;(void)i;(void)t;(void)mt; return (HRESULT)0x80040206; }
static HRESULT WINAPI dmo_stype(void *s, DWORD i, const void *mt, DWORD f) { (void)s;(void)i;(void)mt;(void)f; return S_OK; }
static HRESULT WINAPI dmo_gctype(void *s, DWORD i, void *mt) { (void)s;(void)i;(void)mt; return (HRESULT)0x80040204; }
static HRESULT WINAPI dmo_isize(void *s, DWORD i, DWORD *sz, DWORD *la, DWORD *al) { (void)s;(void)i; *sz = 16; *la = 0; *al = 1; return S_OK; }
static HRESULT WINAPI dmo_osize(void *s, DWORD i, DWORD *sz, DWORD *al) { (void)s;(void)i; *sz = 16; *al = 1; return S_OK; }
static HRESULT WINAPI dmo_glat(void *s, DWORD i, LONGLONG *l) { (void)s;(void)i; *l = 0; return S_OK; }
static HRESULT WINAPI dmo_slat(void *s, DWORD i, LONGLONG l) { (void)s;(void)i;(void)l; return S_OK; }
static HRESULT WINAPI dmo_ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dmo_ok1(void *s, DWORD i) { (void)s;(void)i; return S_OK; }
static HRESULT WINAPI dmo_istat(void *s, DWORD i, DWORD *f) { (void)s;(void)i; *f = 1; return S_OK; }
static HRESULT WINAPI dmo_pin(void *s, DWORD i, void *buf, DWORD f, LONGLONG t, LONGLONG d)
{
    TestDMO *m = (TestDMO *)s;
    (void)i;(void)buf;(void)f;(void)t;(void)d;
    SetEvent(m->ev_entered);
    WaitForSingleObject(m->ev_gate, 3000);
    return S_OK;
}
static HRESULT WINAPI dmo_pout(void *s, DWORD f, DWORD c, void *b, DWORD *st) { (void)s;(void)f;(void)c;(void)b; if (st) *st = 0; return S_FALSE; }
static HRESULT WINAPI dmo_lock(void *s, LONG l) { (void)s;(void)l; return S_OK; }

static const IMediaObject_v kTestDMOVT = {
    dmo_qi, dmo_addref, dmo_release,
    dmo_getsc, dmo_sinfo, dmo_sinfo, dmo_gtype, dmo_gtype, dmo_stype, dmo_stype,
    dmo_gctype, dmo_gctype, dmo_isize, dmo_osize, dmo_glat, dmo_slat,
    dmo_ok0, dmo_ok1, dmo_ok0, dmo_ok0, dmo_istat, dmo_pin, dmo_pout, dmo_lock
};

static HRESULT WINAPI dmocf_qi(IClassFactory *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dmocf_ref(IClassFactory *s) { (void)s; return 1; }
static HRESULT WINAPI dmocf_create(IClassFactory *s, IUnknown *outer, REFIID iid, void **out)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return g_dmo.vt->QI(&g_dmo, iid, out);
}
static HRESULT WINAPI dmocf_lock(IClassFactory *s, BOOL f) { (void)s;(void)f; return S_OK; }
static const IClassFactoryVtbl kDMOCFVT = { dmocf_qi, dmocf_ref, dmocf_ref, dmocf_create, dmocf_lock };
static struct { const IClassFactoryVtbl *vt; } g_dmo_cf = { &kDMOCFVT };

typedef struct { IMemInputPin_t *mip; IUnknown *smp; HRESULT hr; } RecvArgs;
static DWORD WINAPI recv_thread(void *p) { RecvArgs *a = (RecvArgs *)p; a->hr = a->mip->vt->Receive(a->mip, a->smp); return 0; }
typedef struct { IBaseFilterFull_t *flt; HRESULT hr; } StopArgs;
static DWORD WINAPI stop_thread(void *p) { StopArgs *a = (StopArgs *)p; a->hr = a->flt->vt->Stop(a->flt); return 0; }

static void test_dmo_wrapper_stop_race(void)
{
    g_dmo.vt = &kTestDMOVT;
    g_dmo.ref = 1;
    g_dmo.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_dmo.ev_gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_TestDMO1434, (IUnknown *)&g_dmo_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject TestDMO hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        IBaseFilterFull_t *flt = NULL;
        hr = CoCreateInstance(&kCLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt);
        CHECK(hr == S_OK && flt != NULL, "CoCreateInstance DMOWrapperFilter hr=0x%08lx", (unsigned long)hr);
        if (flt) {
            IDMOWrapperFilter_t *wrap = NULL;
            if (flt->vt->QI(flt, &kIID_IDMOWrapperFilter, (void **)&wrap) == S_OK && wrap) {
                CHECK(wrap->vt->Init(wrap, &kCLSID_TestDMO1434, &kGUID_NULL_1434) == S_OK, "DMOWrapper Init");
                wrap->vt->Release(wrap);
            }
            IPin_t *in_pin = NULL;
            IMemInputPin_t *mip = NULL;
            if (flt->vt->FindPin(flt, L"in0", (void **)&in_pin) == S_OK && in_pin) {
                in_pin->vt->QI(in_pin, &kIID_IMemInputPin, (void **)&mip);
                in_pin->vt->Release(in_pin);
            }
            IMemAllocator_t *alloc = NULL;
            IUnknown *smp = NULL;
            if (CoCreateInstance(&kCLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &kIID_IMemAllocator, (void **)&alloc) == S_OK && alloc) {
                ALLOC_PROPS_t req = { 2, 64, 1, 0 }, act = {0};
                alloc->vt->SetProperties(alloc, &req, &act);
                alloc->vt->Commit(alloc);
                alloc->vt->GetBuffer(alloc, (void **)&smp, NULL, NULL, 0);
            }
            if (mip && smp && flt->vt->Pause(flt) == S_OK) {
                RecvArgs ra1 = { mip, smp, E_FAIL }, ra2 = { mip, smp, E_FAIL };
                StopArgs sa = { flt, E_FAIL };
                HANDLE t1 = CreateThread(NULL, 0, recv_thread, &ra1, 0, NULL);
                CHECK(WaitForSingleObject(g_dmo.ev_entered, 2000) == WAIT_OBJECT_0, "DMO thread 1 entered ProcessInput");
                HANDLE t2 = CreateThread(NULL, 0, recv_thread, &ra2, 0, NULL);
                Sleep(30);
                HANDLE ts = CreateThread(NULL, 0, stop_thread, &sa, 0, NULL);
                CHECK(WaitForSingleObject(ts, 40) == WAIT_TIMEOUT, "DMOWrapper Stop waits for concurrent Receive threads");
                SetEvent(g_dmo.ev_gate);
                HANDLE all[3] = { t1, t2, ts };
                CHECK(WaitForMultipleObjects(3, all, TRUE, 3000) == WAIT_OBJECT_0, "DMOWrapper Stop + 2 Receive threads complete cleanly");
                CHECK(sa.hr == S_OK, "DMOWrapper Stop returned S_OK (hr=0x%08lx)", (unsigned long)sa.hr);
                CloseHandle(t1); CloseHandle(t2); CloseHandle(ts);
            }
            if (smp) IUnknown_Release(smp);
            if (alloc) { alloc->vt->Decommit(alloc); alloc->vt->Release(alloc); }
            if (mip) mip->vt->Release(mip);
            flt->vt->Release(flt);
        }
        CoRevokeClassObject(cookie);
    }
    CloseHandle(g_dmo.ev_entered);
    CloseHandle(g_dmo.ev_gate);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_sapi();
    test_mfplay();
    test_mf_wave_sink_and_engine();
    test_dshow_vmr();
    test_videoproc_mft();
    test_short_read_and_shutdown();
    test_wmvcore_clamp();
    test_dmo_wrapper_stop_race();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "CONF_MEDIA_SAPI_1434 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("CONF_MEDIA_SAPI_1434 OK (%d checks)\n", g_pass);
    return 0;
}
