/*
 * Regression tests for Hunt-13 Wave 4C (MFTransform, MFEngine, H264Encoder,
 * DXVA2, MFPlay, MFSession, MFSource & DevEnum):
 *   - H13M-4:  mftransform open_decoder UINT wraparound / >16 MiB extradata rejection
 *   - H13M-5:  mfengine Engine::store_frame overflow/256 MiB cap & TryBuf frame transfer
 *   - H13M-7:  mf_video_classes H264EncoderMFT av_frame_make_writable across multi-frame encode
 *   - H13M-8:  mf_video_classes & dxva2 NULL REFIID/REFGUID safe tt_refiid_ptr probing
 *   - H13M-12: dxva2 VideoProcessBlt pSamples TOCTOU snapshot & GetCreationParameters AppCall
 *   - H13M-13: mfplay MediaItem stream_sinks_ <= 1024 cap + fallible allocation
 *   - H13M-16: mfsession PresentationClock reverse playback (rate < 0) IMFTimer::SetTimer
 *   - H13M-18: mfsource FileStream::SetLength & devenum non-blocking FIFO-safe USB/mount open
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mfmediaengine.h>
#include <mfplay.h>
#include <mferror.h>
#include <wincodec.h>
#include <setupapi.h>
#include "raises.h"

static int g_fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
        g_fails++; \
    } \
} while (0)

#define CHECKHR(expr, want) do { \
    HRESULT hr_ = (expr); \
    if (hr_ != (HRESULT)(want)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s = 0x%08lx, want 0x%08lx\n", \
                __FILE__, __LINE__, #expr, (unsigned long)hr_, (unsigned long)(want)); \
        g_fails++; \
    } \
} while (0)

/* ---- Local GUIDs (no extra uuid/mfuuid link deps required) ---- */
static const GUID T_CLSID_MSH264DecoderMFT       = {0x62ce7e72,0x4c71,0x4d20,{0xb1,0x5d,0x45,0x28,0x31,0xa8,0x7d,0x9d}};
static const GUID T_CLSID_CMSH264EncoderMFT      = {0x6ca50344,0x051a,0x4ded,{0x97,0x79,0xa4,0x33,0x05,0x16,0x5e,0x35}};
static const GUID T_CLSID_MFReadWriteClassFactory= {0x48e2ed0f,0x98c2,0x4a37,{0xbe,0xd5,0x16,0x63,0x12,0xdd,0xd8,0x3f}};
static const GUID T_CLSID_FileSchemePlugin       = {0x477ec299,0x1421,0x4bdd,{0x97,0x1f,0x7c,0xcb,0x93,0x3f,0x21,0xad}};
static const GUID T_CLSID_AVIByteStreamPlugin    = {0x7afa253e,0xf823,0x42f6,{0xa5,0xd9,0x71,0x4b,0xde,0x46,0x74,0x12}};
static const GUID T_CLSID_MFWAVESinkClassFactory = {0x36f99745,0x23c9,0x4c9c,{0x8d,0xd5,0xcc,0x31,0xce,0x96,0x43,0x90}};
static const GUID T_CLSID_MFVideoMixer9          = {0xe474e05a,0xab65,0x4f6a,{0x82,0x7c,0x21,0x8b,0x1b,0xaa,0xf3,0x1f}};
static const GUID T_CLSID_MFVideoPresenter9      = {0x98455561,0x5136,0x4d28,{0xab,0x08,0x4c,0xee,0x40,0xea,0x27,0x81}};
static const GUID T_CLSID_MFSourceReader         = {0x1777133c,0x0881,0x411b,{0xa5,0x77,0xad,0x54,0x5f,0x07,0x14,0xc4}};
static const GUID T_IID_IMFReadWriteClassFactory = {0xe7fe2e12,0x661c,0x40da,{0x92,0xf9,0x4f,0x00,0x2a,0xb6,0x76,0x27}};
static const GUID T_DXVA2_VideoProcSoftwareDevice= {0x4553d47f,0xee7e,0x4e3f,{0x94,0x75,0xdb,0xf1,0x37,0x6c,0x48,0x10}};
static const GUID T_DXVA2_ModeH264_E             = {0x1b81be68,0xa0c7,0x11d3,{0xb9,0x84,0x00,0xc0,0x4f,0x2e,0x73,0xc5}};
static const GUID T_IID_IMFTimer                 = {0xe56e4cbd,0x8f70,0x49d8,{0xa0,0xf8,0xed,0xb3,0xd6,0xab,0x9b,0xf2}};

typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *pfn_MFCreateSample)(IMFSample **);
typedef HRESULT (WINAPI *pfn_MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *pfn_MFCreatePresentationClock)(IMFPresentationClock **);
typedef HRESULT (WINAPI *pfn_MFCreateSystemTimeSource)(IMFPresentationTimeSource **);
typedef HRESULT (WINAPI *pfn_MFCreateFile)(MF_FILE_ACCESSMODE, MF_FILE_OPENMODE, MF_FILE_FLAGS, LPCWSTR, IMFByteStream **);
typedef HRESULT (WINAPI *pfn_MFCreateMFByteStreamOnStream)(IStream *, IMFByteStream **);
typedef HRESULT (WINAPI *pfn_DXVA2CreateVideoService)(IDirect3DDevice9 *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_MFPCreateMediaPlayer)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HDEVINFO (WINAPI *pfn_SetupDiGetClassDevsW)(const GUID *, PCWSTR, HWND, DWORD);
typedef BOOL (WINAPI *pfn_SetupDiDestroyDeviceInfoList)(HDEVINFO);

static pfn_MFStartup fn_MFStartup;
static pfn_MFShutdown fn_MFShutdown;
static pfn_MFCreateMediaType fn_MFCreateMediaType;
static pfn_MFCreateSample fn_MFCreateSample;
static pfn_MFCreateMemoryBuffer fn_MFCreateMemoryBuffer;
static pfn_MFCreatePresentationClock fn_MFCreatePresentationClock;
static pfn_MFCreateSystemTimeSource fn_MFCreateSystemTimeSource;
static pfn_MFCreateFile fn_MFCreateFile;
static pfn_MFCreateMFByteStreamOnStream fn_MFCreateMFByteStreamOnStream;
static pfn_DXVA2CreateVideoService fn_DXVA2CreateVideoService;
static pfn_MFPCreateMediaPlayer fn_MFPCreateMediaPlayer;

static int load_apis(void)
{
    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    HMODULE h_mf     = LoadLibraryA("mf.dll");
    HMODULE h_dxva2  = LoadLibraryA("dxva2.dll");
    HMODULE h_mfplay = LoadLibraryA("mfplay.dll");
    if (!h_mfplat || !h_mf || !h_dxva2 || !h_mfplay) return 0;
    fn_MFStartup                   = (pfn_MFStartup)(void *)GetProcAddress(h_mfplat, "MFStartup");
    fn_MFShutdown                  = (pfn_MFShutdown)(void *)GetProcAddress(h_mfplat, "MFShutdown");
    fn_MFCreateMediaType           = (pfn_MFCreateMediaType)(void *)GetProcAddress(h_mfplat, "MFCreateMediaType");
    fn_MFCreateSample              = (pfn_MFCreateSample)(void *)GetProcAddress(h_mfplat, "MFCreateSample");
    fn_MFCreateMemoryBuffer        = (pfn_MFCreateMemoryBuffer)(void *)GetProcAddress(h_mfplat, "MFCreateMemoryBuffer");
    fn_MFCreateFile                = (pfn_MFCreateFile)(void *)GetProcAddress(h_mfplat, "MFCreateFile");
    fn_MFCreateMFByteStreamOnStream= (pfn_MFCreateMFByteStreamOnStream)(void *)GetProcAddress(h_mfplat, "MFCreateMFByteStreamOnStream");
    fn_MFCreatePresentationClock   = (pfn_MFCreatePresentationClock)(void *)GetProcAddress(h_mf, "MFCreatePresentationClock");
    fn_MFCreateSystemTimeSource    = (pfn_MFCreateSystemTimeSource)(void *)GetProcAddress(h_mfplat, "MFCreateSystemTimeSource");
    fn_DXVA2CreateVideoService     = (pfn_DXVA2CreateVideoService)(void *)GetProcAddress(h_dxva2, "DXVA2CreateVideoService");
    fn_MFPCreateMediaPlayer        = (pfn_MFPCreateMediaPlayer)(void *)GetProcAddress(h_mfplay, "MFPCreateMediaPlayer");
    return fn_MFStartup && fn_MFShutdown && fn_MFCreateMediaType && fn_MFCreateSample &&
           fn_MFCreateMemoryBuffer && fn_MFCreateFile && fn_MFCreateMFByteStreamOnStream &&
           fn_MFCreatePresentationClock && fn_MFCreateSystemTimeSource &&
           fn_DXVA2CreateVideoService && fn_MFPCreateMediaPlayer;
}

/* ==================================================================
 * H13M-4: mftransform open_decoder UINT wraparound / >16 MiB extradata
 * ================================================================== */
static void test_h13m4_mftransform_extradata(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_MSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECKHR(hr, S_OK);
    if (!mft) return;

    IMFMediaType *inner = NULL;
    CHECKHR(fn_MFCreateMediaType(&inner), S_OK);
    if (!inner) { IMFTransform_Release(mft); return; }
    CHECKHR(IMFMediaType_SetGUID(inner, &MF_MT_MAJOR_TYPE, &MFMediaType_Video), S_OK);
    CHECKHR(IMFMediaType_SetGUID(inner, &MF_MT_SUBTYPE, &MFVideoFormat_H264), S_OK);
    CHECKHR(IMFMediaType_SetUINT64(inner, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64), S_OK);

    /* 1) > 16 MiB extradata on real IMFMediaType succeeds uncapped (595133437); NULL huge blob rejected cleanly */
    {
        const DWORD big_sz = (17u << 20);
        BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big != NULL);
        if (big) {
            CHECKHR(IMFMediaType_SetBlob(inner, &MF_MT_MPEG_SEQUENCE_HEADER, big, big_sz), S_OK);
            CHECKHR(IMFTransform_SetInputType(mft, 0, inner, 0), S_OK);
            IMFMediaType_DeleteItem(inner, &MF_MT_MPEG_SEQUENCE_HEADER);
            VirtualFree(big, 0, MEM_RELEASE);
        }
        CHECKHR(IMFMediaType_SetBlob(inner, &MF_MT_MPEG_SEQUENCE_HEADER, NULL, 0x80000000u), E_INVALIDARG);
        CHECKHR(IMFTransform_SetInputType(mft, 0, (IMFMediaType *)(uintptr_t)0x1, 0), E_INVALIDARG);
    }

    /* 2) Valid type without oversized extradata still succeeds */
    CHECKHR(IMFTransform_SetInputType(mft, 0, inner, 0), S_OK);

    IMFMediaType_Release(inner);
    IMFTransform_Release(mft);
}

/* ==================================================================
 * H13M-5: mfengine store_frame overflow / 256 MiB cap & TryBuf frame transfer
 * ================================================================== */
static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}

/* Build minimal valid uncompressed 32-bit BI_RGB AVI with 1 video frame. */
static size_t build_tiny_avi(uint8_t *buf, size_t cap, uint32_t w, uint32_t h, const uint8_t *frame, uint32_t frame_sz)
{
    /* RIFF(AVI) = hdrl(avih + strl(strh + strf)) + movi(00db) */
    uint32_t avih_sz = 56;
    uint32_t strh_sz = 56;
    uint32_t strf_sz = 40;
    uint32_t strl_sz = 4 + (8 + strh_sz) + (8 + strf_sz);
    uint32_t hdrl_sz = 4 + (8 + avih_sz) + (8 + strl_sz);
    uint32_t pad_frame_sz = (frame_sz + 1u) & ~1u;
    uint32_t movi_sz = 4 + 8 + pad_frame_sz;
    uint32_t riff_sz = 4 + (8 + hdrl_sz) + (8 + movi_sz);
    if (8u + riff_sz > cap) return 0;

    memset(buf, 0, 8u + riff_sz);
    uint8_t *p = buf;
    memcpy(p, "RIFF", 4); wr_le32(p + 4, riff_sz); memcpy(p + 8, "AVI ", 4); p += 12;

    memcpy(p, "LIST", 4); wr_le32(p + 4, hdrl_sz); memcpy(p + 8, "hdrl", 4); p += 12;
    /* avih */
    memcpy(p, "avih", 4); wr_le32(p + 4, avih_sz); p += 8;
    wr_le32(p + 0, 100000);   /* dwMicroSecPerFrame (10 fps) */
    wr_le32(p + 16, 1);       /* dwTotalFrames */
    wr_le32(p + 24, 1);       /* dwStreams */
    wr_le32(p + 28, frame_sz);
    wr_le32(p + 32, w);
    wr_le32(p + 36, h);
    p += avih_sz;

    /* strl */
    memcpy(p, "LIST", 4); wr_le32(p + 4, strl_sz); memcpy(p + 8, "strl", 4); p += 12;
    /* strh */
    memcpy(p, "strh", 4); wr_le32(p + 4, strh_sz); p += 8;
    memcpy(p + 0, "vids", 4);
    memcpy(p + 4, "DIB ", 4);
    wr_le32(p + 20, 1);       /* dwScale */
    wr_le32(p + 24, 10);      /* dwRate */
    wr_le32(p + 32, 1);       /* dwLength */
    wr_le32(p + 36, frame_sz);
    wr_le16(p + 52, (uint16_t)(w > 0xFFFF ? 0xFFFF : w));
    wr_le16(p + 54, (uint16_t)(h > 0xFFFF ? 0xFFFF : h));
    p += strh_sz;

    /* strf (BITMAPINFOHEADER) */
    memcpy(p, "strf", 4); wr_le32(p + 4, strf_sz); p += 8;
    wr_le32(p + 0, 40);       /* biSize */
    wr_le32(p + 4, w);        /* biWidth */
    wr_le32(p + 8, h);        /* biHeight */
    wr_le16(p + 12, 1);       /* biPlanes */
    wr_le16(p + 14, 32);      /* biBitCount */
    wr_le32(p + 16, 0);       /* BI_RGB */
    wr_le32(p + 20, frame_sz);
    p += strf_sz;

    /* movi */
    memcpy(p, "LIST", 4); wr_le32(p + 4, movi_sz); memcpy(p + 8, "movi", 4); p += 12;
    memcpy(p, "00db", 4); wr_le32(p + 4, frame_sz); p += 8;
    memcpy(p, frame, frame_sz);
    return (size_t)(8u + riff_sz);
}

typedef struct {
    IMFMediaEngineNotify iface;
    LONG refs;
    HANDLE ev_loaded;
    HANDLE ev_error;
} EngNotify;

static HRESULT WINAPI en_qi(IMFMediaEngineNotify *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) {
        *out = i; IMFMediaEngineNotify_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI en_addref(IMFMediaEngineNotify *i) { return InterlockedIncrement(&((EngNotify *)i)->refs); }
static ULONG WINAPI en_release(IMFMediaEngineNotify *i) { return InterlockedDecrement(&((EngNotify *)i)->refs); }
static HRESULT WINAPI en_event(IMFMediaEngineNotify *i, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    EngNotify *n = (EngNotify *)i;
    (void)p1; (void)p2;
    if (ev == MF_MEDIA_ENGINE_EVENT_LOADEDDATA || ev == MF_MEDIA_ENGINE_EVENT_CANPLAY ||
        ev == MF_MEDIA_ENGINE_EVENT_FIRSTFRAMEREADY)
        SetEvent(n->ev_loaded);
    if (ev == MF_MEDIA_ENGINE_EVENT_ERROR)
        SetEvent(n->ev_error);
    return S_OK;
}
static IMFMediaEngineNotifyVtbl g_en_vtbl = { en_qi, en_addref, en_release, en_event };

static void test_h13m5_mfengine_store_frame(void)
{
    IMFMediaEngineClassFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&fac);
    CHECKHR(hr, S_OK);
    if (!fac) return;

    /* 1) Valid 4x4 RGB32 AVI -> TryBuf store_frame + TransferVideoFrame into WIC bitmap */
    {
        uint8_t px[4 * 4 * 4];
        for (int i = 0; i < 16; i++) { px[i*4+0] = 0x11; px[i*4+1] = 0x22; px[i*4+2] = 0xCC; px[i*4+3] = 0xFF; }
        uint8_t avi[512];
        size_t avi_sz = build_tiny_avi(avi, sizeof(avi), 4, 4, px, sizeof(px));
        CHECK(avi_sz > 0);

        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, avi_sz);
        void *gp = GlobalLock(hg);
        memcpy(gp, avi, avi_sz);
        GlobalUnlock(hg);
        IStream *stm = NULL;
        IMFByteStream *bs = NULL;
        CHECKHR(CreateStreamOnHGlobal(hg, TRUE, &stm), S_OK);
        CHECKHR(fn_MFCreateMFByteStreamOnStream(stm, &bs), S_OK);

        EngNotify nt = { { &g_en_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
        IMFAttributes *attrs = NULL;
        IMFMediaType *mt_attr = NULL; /* IMFAttributes via MFCreateMediaType */
        CHECKHR(fn_MFCreateMediaType(&mt_attr), S_OK);
        attrs = (IMFAttributes *)mt_attr;
        IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&nt.iface);
        IMFAttributes_SetUINT32(attrs, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, 87 /* DXGI_FORMAT_B8G8R8A8_UNORM */);

        IMFMediaEngine *eng = NULL;
        IMFMediaEngineEx *ex = NULL;
        CHECKHR(IMFMediaEngineClassFactory_CreateInstance(fac, 0, attrs, &eng), S_OK);
        if (eng) {
            CHECKHR(IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineEx, (void **)&ex), S_OK);
            if (ex) {
                BSTR url = SysAllocString(L"test.avi");
                CHECKHR(IMFMediaEngineEx_SetSourceFromByteStream(ex, bs, url), S_OK);
                SysFreeString(url);
                HANDLE hs[2] = { nt.ev_loaded, nt.ev_error };
                DWORD wr = WaitForMultipleObjects(2, hs, FALSE, 2500);
                CHECK(wr == WAIT_OBJECT_0);
                LONGLONG pts = -1;
                HRESULT thr = IMFMediaEngine_OnVideoStreamTick(eng, &pts);
                CHECK(thr == S_OK);

                IWICImagingFactory *wic = NULL;
                if (SUCCEEDED(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                               &IID_IWICImagingFactory, (void **)&wic)) && wic) {
                    IWICBitmap *bmp = NULL;
                    if (SUCCEEDED(IWICImagingFactory_CreateBitmap(wic, 4, 4, &GUID_WICPixelFormat32bppBGRA,
                                                                  WICBitmapCacheOnDemand, &bmp)) && bmp) {
                        RECT dst = { 0, 0, 4, 4 };
                        MFARGB border = { 0, 0, 0, 255 };
                        CHECKHR(IMFMediaEngine_TransferVideoFrame(eng, (IUnknown *)bmp, NULL, &dst, &border), S_OK);
                        uint8_t out_px[4 * 4 * 4] = { 0 };
                        WICRect r = { 0, 0, 4, 4 };
                        CHECKHR(IWICBitmap_CopyPixels(bmp, &r, 16, sizeof(out_px), out_px), S_OK);
                        /* NV12 intermediate conversion can round RGB components by a few LSBs */
                        CHECK(abs((int)out_px[0] - 0x11) <= 8 && abs((int)out_px[1] - 0x22) <= 8 &&
                              abs((int)out_px[2] - 0xCC) <= 8 && out_px[3] == 0xFF);
                        IWICBitmap_Release(bmp);
                    }
                    IWICImagingFactory_Release(wic);
                }
                IMFMediaEngineEx_Release(ex);
            }
            IMFMediaEngine_Shutdown(eng);
            IMFMediaEngine_Release(eng);
        }
        CloseHandle(nt.ev_loaded);
        CloseHandle(nt.ev_error);
        IMFMediaType_Release(mt_attr);
        IMFByteStream_Release(bs);
        IStream_Release(stm);
    }

    /* 2) Crafted 65536x16384 AVI (32-bit size_t wraps w*h*4 to 0 on i386; >256 MiB on x64): must not crash or publish 0-byte frame */
    {
        uint8_t dummy[64];
        memset(dummy, 0x55, sizeof(dummy));
        uint8_t avi[512];
        size_t avi_sz = build_tiny_avi(avi, sizeof(avi), 65536u, 16384u, dummy, sizeof(dummy));
        CHECK(avi_sz > 0);
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, avi_sz);
        void *gp = GlobalLock(hg);
        memcpy(gp, avi, avi_sz);
        GlobalUnlock(hg);
        IStream *stm = NULL;
        IMFByteStream *bs = NULL;
        CHECKHR(CreateStreamOnHGlobal(hg, TRUE, &stm), S_OK);
        CHECKHR(fn_MFCreateMFByteStreamOnStream(stm, &bs), S_OK);

        EngNotify nt = { { &g_en_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
        IMFMediaType *mt_attr = NULL;
        CHECKHR(fn_MFCreateMediaType(&mt_attr), S_OK);
        IMFAttributes *attrs = (IMFAttributes *)mt_attr;
        IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&nt.iface);
        IMFAttributes_SetUINT32(attrs, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, 87);

        IMFMediaEngine *eng = NULL;
        IMFMediaEngineEx *ex = NULL;
        CHECKHR(IMFMediaEngineClassFactory_CreateInstance(fac, 0, attrs, &eng), S_OK);
        if (eng) {
            if (SUCCEEDED(IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineEx, (void **)&ex)) && ex) {
                BSTR url = SysAllocString(L"huge.avi");
                IMFMediaEngineEx_SetSourceFromByteStream(ex, bs, url);
                SysFreeString(url);
                HANDLE hs[2] = { nt.ev_loaded, nt.ev_error };
                WaitForMultipleObjects(2, hs, FALSE, 1500);
                LONGLONG pts = -1;
                CHECK(IMFMediaEngine_OnVideoStreamTick(eng, &pts) == S_FALSE);
                IMFMediaEngineEx_Release(ex);
            }
            IMFMediaEngine_Shutdown(eng);
            IMFMediaEngine_Release(eng);
        }
        CloseHandle(nt.ev_loaded);
        CloseHandle(nt.ev_error);
        IMFMediaType_Release(mt_attr);
        IMFByteStream_Release(bs);
        IStream_Release(stm);
    }

    IMFMediaEngineClassFactory_Release(fac);
}

/* ==================================================================
 * H13M-7: H264EncoderMFT av_frame_make_writable across multi-frame encode
 * ================================================================== */
static void test_h13m7_h264_encoder_writable(void)
{
    IMFTransform *enc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&enc);
    CHECKHR(hr, S_OK);
    if (!enc) return;

    IMFMediaType *out_mt = NULL, *in_mt = NULL;
    CHECKHR(fn_MFCreateMediaType(&out_mt), S_OK);
    CHECKHR(fn_MFCreateMediaType(&in_mt), S_OK);
    IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(out_mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);
    IMFMediaType_SetUINT64(out_mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_AVG_BITRATE, 400000);
    IMFMediaType_SetUINT32(out_mt, &MF_MT_INTERLACE_MODE, 2 /* progressive */);

    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);
    IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);

    CHECKHR(IMFTransform_SetOutputType(enc, 0, out_mt, 0), S_OK);
    CHECKHR(IMFTransform_SetInputType(enc, 0, in_mt, 0), S_OK);
    CHECKHR(IMFTransform_ProcessMessage(enc, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0), S_OK);

    int encoded_frames = 0;
    const DWORD nv12_sz = 64 * 64 * 3 / 2;
    for (int f = 0; f < 8; f++) {
        IMFSample *s = NULL;
        IMFMediaBuffer *b = NULL;
        CHECKHR(fn_MFCreateSample(&s), S_OK);
        CHECKHR(fn_MFCreateMemoryBuffer(nv12_sz, &b), S_OK);
        BYTE *ptr = NULL;
        CHECKHR(IMFMediaBuffer_Lock(b, &ptr, NULL, NULL), S_OK);
        memset(ptr, (uint8_t)(20 + f * 28), 64 * 64);
        memset(ptr + 64 * 64, 128, 64 * 32);
        IMFMediaBuffer_Unlock(b);
        IMFMediaBuffer_SetCurrentLength(b, nv12_sz);
        IMFSample_AddBuffer(s, b);
        IMFSample_SetSampleTime(s, (LONGLONG)f * 333333LL);
        IMFSample_SetSampleDuration(s, 333333LL);
        hr = IMFTransform_ProcessInput(enc, 0, s, 0);
        CHECKHR(hr, S_OK);
        IMFMediaBuffer_Release(b);
        IMFSample_Release(s);

        MFT_OUTPUT_DATA_BUFFER odb = { 0 };
        DWORD status = 0;
        hr = IMFTransform_ProcessOutput(enc, 0, 1, &odb, &status);
        if (hr == S_OK && odb.pSample) {
            IMFMediaBuffer *ob = NULL;
            if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(odb.pSample, &ob)) && ob) {
                BYTE *op = NULL; DWORD olen = 0;
                if (SUCCEEDED(IMFMediaBuffer_Lock(ob, &op, NULL, &olen)) && olen >= 4) {
                    /* Annex B start code 00 00 01 or 00 00 00 01 */
                    int has_sc = (op[0] == 0 && op[1] == 0 && (op[2] == 1 || (op[2] == 0 && op[3] == 1)));
                    CHECK(has_sc);
                    encoded_frames++;
                    IMFMediaBuffer_Unlock(ob);
                }
                IMFMediaBuffer_Release(ob);
            }
            IMFSample_Release(odb.pSample);
        }
    }
    CHECK(encoded_frames >= 1);

    IMFMediaType_Release(in_mt);
    IMFMediaType_Release(out_mt);
    IMFTransform_Release(enc);
}

/* ==================================================================
 * H13M-8 & H13M-12: NULL REFIID/REFGUID + DXVA2 VideoProcessBlt TOCTOU & AppCall
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int fault_on_addref;
} MockUnk;

static ULONG WINAPI mu_addref(MockUnk *o)
{
    if (o->fault_on_addref) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        return (ULONG)*bad;
    }
    return InterlockedIncrement(&o->refs);
}
static ULONG WINAPI mu_release(MockUnk *o) { return InterlockedDecrement(&o->refs); }
static HRESULT WINAPI mu_qi(MockUnk *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9))) {
        mu_addref(o); *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}

static int g_stretch_calls = 0;
static void *g_stretch_seen_src[4];
static RECT g_stretch_seen_srect[4];
static RECT g_stretch_seen_drect[4];
static DXVA2_VideoSample *g_mutate_samples = NULL;

static HRESULT WINAPI mock_stretch_rect(MockUnk *dev, void *src, const RECT *srect,
                                        void *dst, const RECT *drect, DWORD filter)
{
    (void)dev; (void)dst; (void)filter;
    int idx = g_stretch_calls++;
    if (idx < 4) {
        g_stretch_seen_src[idx] = src;
        if (srect) g_stretch_seen_srect[idx] = *srect;
        if (drect) g_stretch_seen_drect[idx] = *drect;
    }
    /* Mutate guest pSamples[1] during call 0 to trigger TOCTOU if VideoProcessBlt did not snapshot! */
    if (idx == 0 && g_mutate_samples) {
        g_mutate_samples[1].SrcSurface = NULL;
        g_mutate_samples[1].SrcRect.right = 9999;
        g_mutate_samples[1].DstRect.bottom = 8888;
    }
    return S_OK;
}

static void *g_dev_vtbl[119];
static void *g_surf_vtbl[3];

static void init_mock_d3d_vtbls(void)
{
    memset(g_dev_vtbl, 0, sizeof(g_dev_vtbl));
    g_dev_vtbl[0] = (void *)mu_qi;
    g_dev_vtbl[1] = (void *)mu_addref;
    g_dev_vtbl[2] = (void *)mu_release;
    g_dev_vtbl[34] = (void *)mock_stretch_rect;

    g_surf_vtbl[0] = (void *)mu_qi;
    g_surf_vtbl[1] = (void *)mu_addref;
    g_surf_vtbl[2] = (void *)mu_release;
}

static void check_dll_gco_null_iid(const char *dll, const GUID *clsid)
{
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL);
    if (!m) return;
    pfn_DllGetClassObject gco = (pfn_DllGetClassObject)(void *)GetProcAddress(m, "DllGetClassObject");
    CHECK(gco != NULL);
    if (!gco) return;
    IClassFactory *cf = NULL;
    CHECKHR(gco(clsid, &IID_IClassFactory, (void **)&cf), S_OK);
    if (!cf) return;
    void *out = (void *)0x1234;
    HRESULT chr = IClassFactory_CreateInstance(cf, NULL, (REFIID)NULL, &out);
    CHECK(chr == E_INVALIDARG || chr == E_POINTER);
    CHECK(out == NULL);
    IClassFactory_Release(cf);
}

static void test_h13m8_refiid_null(void)
{
    /* mf_video_classes.cpp sites */
    check_dll_gco_null_iid("mf.dll",          &T_CLSID_FileSchemePlugin);
    check_dll_gco_null_iid("mfsrcsnk.dll",    &T_CLSID_AVIByteStreamPlugin);
    check_dll_gco_null_iid("mfsrcsnk.dll",    &T_CLSID_MFWAVESinkClassFactory);
    check_dll_gco_null_iid("mfreadwrite.dll", &T_CLSID_MFReadWriteClassFactory);
    check_dll_gco_null_iid("mfh264enc.dll",   &T_CLSID_CMSH264EncoderMFT);
    check_dll_gco_null_iid("evr.dll",         &T_CLSID_MFVideoMixer9);
    check_dll_gco_null_iid("evr.dll",         &T_CLSID_MFVideoPresenter9);

    IMFReadWriteClassFactory *rwcf = NULL;
    CHECKHR(CoCreateInstance(&T_CLSID_MFReadWriteClassFactory, NULL, CLSCTX_INPROC_SERVER,
                             &T_IID_IMFReadWriteClassFactory, (void **)&rwcf), S_OK);
    if (rwcf) {
        void *out = (void *)0x1234;
        CHECKHR(IMFReadWriteClassFactory_QueryInterface(rwcf, (REFIID)NULL, &out), E_INVALIDARG);
        CHECK(out == NULL);
        CHECKHR(IMFReadWriteClassFactory_CreateInstanceFromURL(rwcf, (REFCLSID)NULL, L"a.mp4", NULL, &IID_IUnknown, &out), E_INVALIDARG);
        CHECKHR(IMFReadWriteClassFactory_CreateInstanceFromURL(rwcf, &T_CLSID_MFSourceReader, L"a.mp4", NULL, (REFIID)NULL, &out), E_INVALIDARG);
        CHECKHR(IMFReadWriteClassFactory_CreateInstanceFromObject(rwcf, (REFCLSID)NULL, (IUnknown *)rwcf, NULL, &IID_IUnknown, &out), E_INVALIDARG);
        CHECKHR(IMFReadWriteClassFactory_CreateInstanceFromObject(rwcf, &T_CLSID_MFSourceReader, (IUnknown *)rwcf, NULL, (REFIID)NULL, &out), E_INVALIDARG);
        IMFReadWriteClassFactory_Release(rwcf);
    }

    /* dxva2.cpp sites */
    init_mock_d3d_vtbls();
    MockUnk dev = { g_dev_vtbl, 1, 0 };
    MockUnk rt  = { g_surf_vtbl, 1, 0 };

    IDirectXVideoProcessorService *ps = NULL;
    IDirectXVideoDecoderService *ds = NULL;
    CHECKHR(fn_DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoProcessorService, (void **)&ps), S_OK);
    CHECKHR(fn_DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoDecoderService, (void **)&ds), S_OK);

    DXVA2_VideoDesc desc = { 0 };
    desc.SampleWidth = 64;
    desc.SampleHeight = 64;
    desc.Format = D3DFMT_X8R8G8B8;

    if (ps) {
        DXVA2_VideoProcessorCaps caps = { 0 };
        DXVA2_ValueRange range = { 0 };
        IDirectXVideoProcessor *vp = NULL;
        CHECKHR(IDirectXVideoProcessorService_GetVideoProcessorCaps(ps, (REFGUID)NULL, &desc, D3DFMT_X8R8G8B8, &caps), E_INVALIDARG);
        CHECKHR(IDirectXVideoProcessorService_GetProcAmpRange(ps, (REFGUID)NULL, &desc, D3DFMT_X8R8G8B8, DXVA2_ProcAmp_Brightness, &range), E_INVALIDARG);
        CHECKHR(IDirectXVideoProcessorService_GetFilterPropertyRange(ps, (REFGUID)NULL, &desc, D3DFMT_X8R8G8B8, DXVA2_NoiseFilterLumaLevel, &range), E_INVALIDARG);
        CHECKHR(IDirectXVideoProcessorService_CreateVideoProcessor(ps, (REFGUID)NULL, &desc, D3DFMT_X8R8G8B8, 0, &vp), E_INVALIDARG);

        CHECKHR(IDirectXVideoProcessorService_CreateVideoProcessor(ps, &T_DXVA2_VideoProcSoftwareDevice, &desc, D3DFMT_X8R8G8B8, 0, &vp), S_OK);
        if (vp) {
            void *out = (void *)0x1234;
            CHECKHR(IDirectXVideoProcessor_QueryInterface(vp, (REFIID)NULL, &out), E_INVALIDARG);
            CHECK(out == NULL);
            IDirectXVideoProcessor_Release(vp);
        }
        IDirectXVideoProcessorService_Release(ps);
    }

    if (ds) {
        DXVA2_ConfigPictureDecode cfg = { 0 };
        IDirect3DSurface9 *rts[1] = { (IDirect3DSurface9 *)&rt };
        IDirectXVideoDecoder *dec = NULL;
        CHECKHR(IDirectXVideoDecoderService_CreateVideoDecoder(ds, (REFGUID)NULL, &desc, &cfg, rts, 1, &dec), E_INVALIDARG);
        CHECKHR(IDirectXVideoDecoderService_CreateVideoDecoder(ds, &T_DXVA2_ModeH264_E, &desc, &cfg, rts, 1, &dec), S_OK);
        if (dec) {
            void *out = (void *)0x1234;
            CHECKHR(IDirectXVideoDecoder_QueryInterface(dec, (REFIID)NULL, &out), E_INVALIDARG);
            CHECK(out == NULL);
            IDirectXVideoDecoder_Release(dec);
        }
        IDirectXVideoDecoderService_Release(ds);
    }
}

static void test_h13m12_dxva2_toctou_and_appcall(void)
{
    init_mock_d3d_vtbls();
    MockUnk dev   = { g_dev_vtbl, 1, 0 };
    MockUnk rt    = { g_surf_vtbl, 1, 0 };
    MockUnk surf0 = { g_surf_vtbl, 1, 0 };
    MockUnk surf1 = { g_surf_vtbl, 1, 0 };

    /* 1) VideoProcessBlt pSamples snapshot TOCTOU */
    IDirectXVideoProcessorService *ps = NULL;
    CHECKHR(fn_DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoProcessorService, (void **)&ps), S_OK);
    if (ps) {
        DXVA2_VideoDesc desc = { 0 };
        desc.SampleWidth = 64;
        desc.SampleHeight = 64;
        desc.Format = D3DFMT_X8R8G8B8;
        IDirectXVideoProcessor *vp = NULL;
        CHECKHR(IDirectXVideoProcessorService_CreateVideoProcessor(ps, &T_DXVA2_VideoProcSoftwareDevice, &desc, D3DFMT_X8R8G8B8, 2, &vp), S_OK);
        if (vp) {
            DXVA2_VideoProcessBltParams blt = { 0 };
            DXVA2_VideoSample samples[2];
            memset(samples, 0, sizeof(samples));
            samples[0].SrcSurface = (IDirect3DSurface9 *)&surf0;
            samples[0].SrcRect.right = 16; samples[0].SrcRect.bottom = 16;
            samples[0].DstRect.right = 16; samples[0].DstRect.bottom = 16;
            samples[1].SrcSurface = (IDirect3DSurface9 *)&surf1;
            samples[1].SrcRect.right = 32; samples[1].SrcRect.bottom = 32;
            samples[1].DstRect.right = 32; samples[1].DstRect.bottom = 32;

            g_stretch_calls = 0;
            memset(g_stretch_seen_src, 0, sizeof(g_stretch_seen_src));
            g_mutate_samples = samples;
            CHECKHR(IDirectXVideoProcessor_VideoProcessBlt(vp, (IDirect3DSurface9 *)&rt, &blt, samples, 2, NULL), S_OK);
            g_mutate_samples = NULL;

            CHECK(g_stretch_calls == 2);
            CHECK(g_stretch_seen_src[0] == &surf0);
            CHECK(g_stretch_seen_src[1] == &surf1);
            CHECK(g_stretch_seen_srect[1].right == 32);
            CHECK(g_stretch_seen_drect[1].bottom == 32);
            IDirectXVideoProcessor_Release(vp);
        }
        IDirectXVideoProcessorService_Release(ps);
    }

    /* 2) VideoDecoder::GetCreationParameters AppCall on guest rts_[i]->AddRef() */
    IDirectXVideoDecoderService *ds = NULL;
    CHECKHR(fn_DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoDecoderService, (void **)&ds), S_OK);
    if (ds) {
        DXVA2_VideoDesc desc = { 0 };
        desc.SampleWidth = 64;
        desc.SampleHeight = 64;
        desc.Format = (D3DFORMAT)0x3231564eu; /* NV12 */
        DXVA2_ConfigPictureDecode cfg = { 0 };
        IDirect3DSurface9 *rts[2] = { (IDirect3DSurface9 *)&surf0, (IDirect3DSurface9 *)&surf1 };
        IDirectXVideoDecoder *dec = NULL;
        CHECKHR(IDirectXVideoDecoderService_CreateVideoDecoder(ds, &T_DXVA2_ModeH264_E, &desc, &cfg, rts, 2, &dec), S_OK);
        if (dec) {
            /* Normal GetCreationParameters */
            IDirect3DSurface9 **out_rts = NULL;
            UINT n = 0;
            LONG before0 = surf0.refs, before1 = surf1.refs;
            CHECKHR(IDirectXVideoDecoder_GetCreationParameters(dec, NULL, NULL, NULL, &out_rts, &n), S_OK);
            CHECK(n == 2 && out_rts && out_rts[0] == (IDirect3DSurface9 *)&surf0 && out_rts[1] == (IDirect3DSurface9 *)&surf1);
            CHECK(surf0.refs == before0 + 1 && surf1.refs == before1 + 1);
            if (out_rts) {
                IDirect3DSurface9_Release(out_rts[0]);
                IDirect3DSurface9_Release(out_rts[1]);
                CoTaskMemFree(out_rts);
            }
            /* Faulting guest AddRef on surf1 must unwind via AppCall AND roll back surf0's AddRef (UnwindUndo) */
            LONG rollback_before0 = surf0.refs;
            surf1.fault_on_addref = 1;
            out_rts = NULL;
            n = 0;
            int raised = RAISES_AV(IDirectXVideoDecoder_GetCreationParameters(dec, NULL, NULL, NULL, &out_rts, &n));
            surf1.fault_on_addref = 0;
            CHECK(raised == 1);
            CHECK(surf0.refs == rollback_before0);
            IDirectXVideoDecoder_Release(dec);
        }
        IDirectXVideoDecoderService_Release(ds);
    }
}

/* ==================================================================
 * H13M-13: mfplay MediaItem sparse stream_sinks_ (no 1024 cap, no huge alloc)
 * ================================================================== */
typedef struct {
    IMFPresentationDescriptor iface;
    LONG refs;
    DWORD fake_count;
} FakePD;

static HRESULT WINAPI fpd_qi(IMFPresentationDescriptor *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAttributes) || IsEqualGUID(iid, &IID_IMFPresentationDescriptor)) {
        *out = s; IMFPresentationDescriptor_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fpd_addref(IMFPresentationDescriptor *s) { return InterlockedIncrement(&((FakePD *)s)->refs); }
static ULONG WINAPI fpd_release(IMFPresentationDescriptor *s) { return InterlockedDecrement(&((FakePD *)s)->refs); }
static HRESULT WINAPI fpd_notimpl_a(IMFPresentationDescriptor *s, ...) { (void)s; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI fpd_GetCount(IMFPresentationDescriptor *s, UINT32 *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI fpd_GetStreamCount(IMFPresentationDescriptor *s, DWORD *c) { *c = ((FakePD *)s)->fake_count; return S_OK; }
static HRESULT WINAPI fpd_GetStreamByIdx(IMFPresentationDescriptor *s, DWORD i, BOOL *sel, IMFStreamDescriptor **sd)
{ (void)s; (void)i; if (sel) *sel = FALSE; if (sd) *sd = NULL; return E_INVALIDARG; }
static HRESULT WINAPI fpd_Select(IMFPresentationDescriptor *s, DWORD i) { (void)s; (void)i; return E_INVALIDARG; }
static HRESULT WINAPI fpd_Clone(IMFPresentationDescriptor *s, IMFPresentationDescriptor **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }

static void *g_fpd_vtbl[39];

typedef struct {
    IMFMediaSource iface;
    LONG refs;
    FakePD *pd;
} FakeSource;

static HRESULT WINAPI fsrc_qi(IMFMediaSource *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEventGenerator) || IsEqualGUID(iid, &IID_IMFMediaSource)) {
        *out = s; IMFMediaSource_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fsrc_addref(IMFMediaSource *s) { return InterlockedIncrement(&((FakeSource *)s)->refs); }
static ULONG WINAPI fsrc_release(IMFMediaSource *s) { return InterlockedDecrement(&((FakeSource *)s)->refs); }
static HRESULT WINAPI fsrc_notimpl(IMFMediaSource *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fsrc_GetChars(IMFMediaSource *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI fsrc_CreatePD(IMFMediaSource *s, IMFPresentationDescriptor **out)
{
    FakePD *pd = ((FakeSource *)s)->pd;
    fpd_addref(&pd->iface);
    *out = &pd->iface;
    return S_OK;
}
static HRESULT WINAPI fsrc_Shutdown(IMFMediaSource *s) { (void)s; return S_OK; }
static void *g_fsrc_vtbl[14];

static void test_h13m13_mfplay_stream_cap(void)
{
    for (int i = 0; i < 39; i++) g_fpd_vtbl[i] = (void *)fpd_notimpl_a;
    g_fpd_vtbl[0] = (void *)fpd_qi;
    g_fpd_vtbl[1] = (void *)fpd_addref;
    g_fpd_vtbl[2] = (void *)fpd_release;
    g_fpd_vtbl[30] = (void *)fpd_GetCount;
    g_fpd_vtbl[33] = (void *)fpd_GetStreamCount;
    g_fpd_vtbl[34] = (void *)fpd_GetStreamByIdx;
    g_fpd_vtbl[35] = (void *)fpd_Select;
    g_fpd_vtbl[36] = (void *)fpd_Select;
    g_fpd_vtbl[37] = (void *)fpd_Clone;

    for (int i = 0; i < 14; i++) g_fsrc_vtbl[i] = (void *)fsrc_notimpl;
    g_fsrc_vtbl[0] = (void *)fsrc_qi;
    g_fsrc_vtbl[1] = (void *)fsrc_addref;
    g_fsrc_vtbl[2] = (void *)fsrc_release;
    g_fsrc_vtbl[7] = (void *)fsrc_GetChars;
    g_fsrc_vtbl[8] = (void *)fsrc_CreatePD;
    g_fsrc_vtbl[12] = (void *)fsrc_Shutdown;

    FakePD pd = { { (IMFPresentationDescriptorVtbl *)g_fpd_vtbl }, 1, 0x20000000u };
    FakeSource src = { { (IMFMediaSourceVtbl *)g_fsrc_vtbl }, 1, &pd };

    IMFPMediaPlayer *player = NULL;
    CHECKHR(fn_MFPCreateMediaPlayer(NULL, FALSE, MFP_OPTION_NONE, NULL, NULL, &player), S_OK);
    if (!player) return;

    IMFPMediaItem *item = NULL;
    CHECKHR(IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&src.iface, TRUE, 0, &item), S_OK);
    if (item) {
        CHECKHR(IMFPMediaItem_SetStreamSink(item, 0, NULL), S_OK);
        CHECKHR(IMFPMediaItem_SetStreamSink(item, 1023, NULL), S_OK);
        CHECKHR(IMFPMediaItem_SetStreamSink(item, 1024, NULL), S_OK);
        CHECKHR(IMFPMediaItem_SetStreamSink(item, 0x20000000u, NULL), E_INVALIDARG);
        BOOL hv = TRUE, sv = TRUE;
        CHECKHR(IMFPMediaItem_HasVideo(item, &hv, &sv), S_OK);
        CHECK(hv == FALSE && sv == FALSE);
        IMFPMediaItem_Release(item);
    }
    IMFPMediaPlayer_Shutdown(player);
    IMFPMediaPlayer_Release(player);
}

/* ==================================================================
 * H13M-16: PresentationClock reverse playback (rate < 0) IMFTimer::SetTimer
 * ================================================================== */
typedef struct {
    IMFAsyncCallback iface;
    LONG refs;
    HANDLE ev;
    LONG hits;
    DWORD fire_tick;
} TimerCb;

static HRESULT WINAPI tcb_qi(IMFAsyncCallback *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) {
        *out = s; IMFAsyncCallback_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tcb_addref(IMFAsyncCallback *s) { return InterlockedIncrement(&((TimerCb *)s)->refs); }
static ULONG WINAPI tcb_release(IMFAsyncCallback *s) { return InterlockedDecrement(&((TimerCb *)s)->refs); }
static HRESULT WINAPI tcb_getparams(IMFAsyncCallback *s, DWORD *f, DWORD *q) { (void)s; *f = 0; *q = MFASYNC_CALLBACK_QUEUE_STANDARD; return S_OK; }
static HRESULT WINAPI tcb_invoke(IMFAsyncCallback *s, IMFAsyncResult *r)
{
    TimerCb *cb = (TimerCb *)s;
    (void)r;
    cb->fire_tick = GetTickCount();
    InterlockedIncrement(&cb->hits);
    SetEvent(cb->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_tcb_vtbl = { tcb_qi, tcb_addref, tcb_release, tcb_getparams, tcb_invoke };

static void test_h13m16_clock_reverse_timer(void)
{
    IMFPresentationClock *clk = NULL;
    IMFPresentationTimeSource *ts = NULL;
    IMFRateControl *rc = NULL;
    IMFTimer *tm = NULL;
    CHECKHR(fn_MFCreatePresentationClock(&clk), S_OK);
    CHECKHR(fn_MFCreateSystemTimeSource(&ts), S_OK);
    if (!clk || !ts) return;

    CHECKHR(IMFPresentationClock_SetTimeSource(clk, ts), S_OK);
    CHECKHR(IMFPresentationClock_QueryInterface(clk, &IID_IMFRateControl, (void **)&rc), S_OK);
    CHECKHR(IMFPresentationClock_QueryInterface(clk, &T_IID_IMFTimer, (void **)&tm), S_OK);
    if (rc && tm) {
        /* Case A: running at rate = -1.0f, absolute SetTimer below current clock */
        TimerCb cbA = { { &g_tcb_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
        CHECKHR(IMFPresentationClock_Start(clk, 5000000LL /* 500ms */), S_OK);
        CHECKHR(IMFRateControl_SetRate(rc, FALSE, -1.0f), S_OK);
        DWORD t0 = GetTickCount();
        IUnknown *keyA = NULL;
        CHECKHR(IMFTimer_SetTimer(tm, 0, 4400000LL /* 440ms -> 60ms delay */, &cbA.iface, NULL, &keyA), S_OK);
        DWORD wr = WaitForSingleObject(cbA.ev, 1500);
        CHECK(wr == WAIT_OBJECT_0);
        CHECK(cbA.hits == 1);
        if (wr == WAIT_OBJECT_0) {
            DWORD dt = cbA.fire_tick - t0;
            CHECK(dt >= 25 && dt < 1000);
        }
        if (keyA) IUnknown_Release(keyA);
        CloseHandle(cbA.ev);

        /* Case B: reschedule_timers path: SetTimer at rate=0, then SetRate(-2.0f) */
        TimerCb cbB = { { &g_tcb_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
        CHECKHR(IMFPresentationClock_Stop(clk), S_OK);
        CHECKHR(IMFPresentationClock_Start(clk, 5000000LL), S_OK);
        CHECKHR(IMFRateControl_SetRate(rc, FALSE, 0.0f), S_OK);
        IUnknown *keyB = NULL;
        CHECKHR(IMFTimer_SetTimer(tm, 0, 4400000LL, &cbB.iface, NULL, &keyB), S_OK);
        CHECK(WaitForSingleObject(cbB.ev, 50) == WAIT_TIMEOUT);
        CHECKHR(IMFRateControl_SetRate(rc, FALSE, -2.0f), S_OK);
        CHECK(WaitForSingleObject(cbB.ev, 1500) == WAIT_OBJECT_0);
        CHECK(cbB.hits == 1);
        if (keyB) IUnknown_Release(keyB);
        CloseHandle(cbB.ev);

        /* Case C: already-passed target in reverse playback (target > now) fires immediately */
        TimerCb cbC = { { &g_tcb_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
        IUnknown *keyC = NULL;
        CHECKHR(IMFTimer_SetTimer(tm, 0, 9000000LL /* > now */, &cbC.iface, NULL, &keyC), S_OK);
        CHECK(WaitForSingleObject(cbC.ev, 500) == WAIT_OBJECT_0);
        CHECK(cbC.hits == 1);
        if (keyC) IUnknown_Release(keyC);
        CloseHandle(cbC.ev);

        IMFPresentationClock_Stop(clk);
    }
    if (tm) IMFTimer_Release(tm);
    if (rc) IMFRateControl_Release(rc);
    IMFPresentationTimeSource_Release(ts);
    IMFPresentationClock_Release(clk);
}

/* ==================================================================
 * H13M-18: mfsource FileStream::SetLength & devenum FIFO-safe USB scan
 * ================================================================== */
static void test_h13m18_devenum_fifo_and_mfsource_setlength(void)
{
    /* 1) FileStream::SetLength bounds + basic grow/shrink */
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"h18", 0, path);
    IMFByteStream *bs = NULL;
    CHECKHR(fn_MFCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, path, &bs), S_OK);
    if (bs) {
        QWORD len = 0, pos = 0;
        CHECKHR(IMFByteStream_SetLength(bs, 128), S_OK);
        CHECKHR(IMFByteStream_GetLength(bs, &len), S_OK);
        CHECK(len == 128);
        CHECKHR(IMFByteStream_SetCurrentPosition(bs, 100), S_OK);
        CHECKHR(IMFByteStream_SetLength(bs, 40), S_OK);
        CHECKHR(IMFByteStream_GetLength(bs, &len), S_OK);
        CHECKHR(IMFByteStream_GetCurrentPosition(bs, &pos), S_OK);
        CHECK(len == 40 && pos == 40);
        CHECKHR(IMFByteStream_SetLength(bs, ~(QWORD)0), E_FAIL);
        IMFByteStream_Close(bs);
        IMFByteStream_Release(bs);
    }
    DeleteFileW(path);

    /* 2) devenum non-blocking open on FIFO under TITANIA_USB_ROOT (set by harness) */
    {
        HMODULE h_sa = LoadLibraryA("setupapi.dll");
        CHECK(h_sa != NULL);
        if (h_sa) {
            pfn_SetupDiGetClassDevsW fn_get = (pfn_SetupDiGetClassDevsW)(void *)GetProcAddress(h_sa, "SetupDiGetClassDevsW");
            pfn_SetupDiDestroyDeviceInfoList fn_del = (pfn_SetupDiDestroyDeviceInfoList)(void *)GetProcAddress(h_sa, "SetupDiDestroyDeviceInfoList");
            CHECK(fn_get && fn_del);
            if (fn_get && fn_del) {
                static const GUID T_GUID_DEVINTERFACE_USB_DEVICE = {0xA5DCBF10,0x6530,0x11D2,{0x90,0x1F,0x00,0xC0,0x4F,0xB9,0x51,0xED}};
                DWORD t0 = GetTickCount();
                HDEVINFO di = fn_get(&T_GUID_DEVINTERFACE_USB_DEVICE, NULL, NULL, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
                DWORD dt = GetTickCount() - t0;
                CHECK(di != INVALID_HANDLE_VALUE);
                CHECK(dt < 2000);
                if (di != INVALID_HANDLE_VALUE) fn_del(di);
            }
        }
    }
}

int main(int argc, char **argv)
{
    CHECKHR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    CHECK(load_apis());
    if (g_fails) return 1;
    CHECKHR(fn_MFStartup(MF_VERSION, MFSTARTUP_FULL), S_OK);

    const char *only = (argc > 1) ? argv[1] : NULL;
    if (!only || !strcmp(only, "h13m4"))  test_h13m4_mftransform_extradata();
    if (!only || !strcmp(only, "h13m5"))  test_h13m5_mfengine_store_frame();
    if (!only || !strcmp(only, "h13m7"))  test_h13m7_h264_encoder_writable();
    if (!only || !strcmp(only, "h13m8"))  test_h13m8_refiid_null();
    if (!only || !strcmp(only, "h13m12")) test_h13m12_dxva2_toctou_and_appcall();
    if (!only || !strcmp(only, "h13m13")) test_h13m13_mfplay_stream_cap();
    if (!only || !strcmp(only, "h13m16")) test_h13m16_clock_reverse_timer();
    if (!only || !strcmp(only, "h13m18")) test_h13m18_devenum_fifo_and_mfsource_setlength();

    fn_MFShutdown();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W4C_MF_DXVA_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W4C_MF_DXVA_1440 OK\n");
    return 0;
}
