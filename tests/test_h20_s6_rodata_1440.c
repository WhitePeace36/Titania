/*
 * Bug Hunt 20 Slice 6 (H20-S6-38) + Slice 2 (H20-S2-42) regression tests:
 *   - H20-S2-42 (src/dxva2.cpp): remove artificial 64/128 caps on DXVA2 decode
 *     buffers, video samples, and render targets + remove ~3.1 KiB stack array.
 *   - H20-S6-38 (dxva2, mfbuffer, mfplat, mf_video_classes, mfplay, quartz,
 *     mfsession, mfav, mfdxgi, mfengine, dshow_base, mfreader, misc, dsound_fx,
 *     mf_d3d.h, mfsinks, p2_launcher_ui_classes): every GUID/IID pointer passed
 *     into guest COM AppCalls must be stack-staged (never host ELF .rodata).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static int ptr_on_current_stack(const void *p)
{
    volatile char anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t x = (uintptr_t)p;
    uintptr_t diff = (x > a) ? (x - a) : (a - x);
    return diff < (1u << 20);
}

/* ==================================================================
 * Shared GUID constants
 * ================================================================== */
static const GUID G_IID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_IDirect3DDevice9 =
    { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };
static const GUID G_IID_IDirect3DDevice9Ex =
    { 0xb18b10ce, 0x2649, 0x405a, { 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a } };
static const GUID G_IID_IDirect3DSurface9 =
    { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99, 0xb3, 0xa2, 0x79, 0x6a, 0xf8, 0xb8, 0x9b } };
static const GUID G_IID_IDirectXVideoDecoderService =
    { 0xfc51a551, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
static const GUID G_IID_IDirectXVideoProcessorService =
    { 0xfc51a552, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
static const GUID G_DXVA2_ModeH264_E =
    { 0x1b81be68, 0xa0c7, 0x11d3, { 0xb9, 0x84, 0x00, 0xc0, 0x4f, 0x2e, 0x73, 0xc5 } };
static const GUID G_DXVA2_VideoProcSoftwareDevice =
    { 0x4553d47f, 0xee7e, 0x4e3f, { 0x94, 0x75, 0xdb, 0xf1, 0x37, 0x6c, 0x48, 0x10 } };
static const GUID G_IID_ID3D11Device =
    { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID G_IID_ID3D10Multithread =
    { 0x9b7e4e00, 0x342c, 0x4106, { 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0 } };
static const GUID G_IID_ID3D11Texture2D =
    { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID G_IID_ID3D12Device =
    { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID G_IID_ID3D12Fence =
    { 0x0a753dcf, 0xc4d8, 0x4b91, { 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76 } };
static const GUID G_IID_IMFDXGIDeviceManager =
    { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07 } };
static const GUID G_IID_IDirect3DDeviceManager9 =
    { 0xa0cade0f, 0x06d5, 0x4cf4, { 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75 } };
static const GUID G_IID_IMFVideoSampleAllocatorEx =
    { 0x545b3a48, 0x3283, 0x4f62, { 0x86, 0x6f, 0xa6, 0x2d, 0x8f, 0x59, 0x8f, 0x9f } };
static const GUID G_IID_IInitializeSpy =
    { 0x00000034, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_IRunnableObject =
    { 0x00000126, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_CLSID_FilterGraph =
    { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_IID_IFilterGraph2 =
    { 0x36b73882, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
static const GUID G_IID_IMoniker =
    { 0x0000000f, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_IBaseFilter =
    { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_CLSID_NullRenderer =
    { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID G_CLSID_CMSH264EncoderMFT =
    { 0x6ca50344, 0x051a, 0x4ded, { 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35 } };
static const GUID G_IID_IMFTransform =
    { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID G_MF_MT_MAJOR_TYPE =
    { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID G_MF_MT_SUBTYPE =
    { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID G_MF_MT_FRAME_SIZE =
    { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID G_MF_MT_DEFAULT_STRIDE =
    { 0x644b4e48, 0x1e02, 0x4516, { 0xb0, 0xeb, 0xc0, 0x1c, 0xa9, 0xd4, 0x9a, 0xc6 } };
static const GUID G_MF_MT_AUDIO_NUM_CHANNELS =
    { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID G_MF_MT_AUDIO_SAMPLES_PER_SECOND =
    { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID G_MF_MT_AUDIO_BITS_PER_SAMPLE =
    { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID G_MF_MT_AUDIO_BLOCK_ALIGNMENT =
    { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID G_MF_MT_AUDIO_AVG_BYTES_PER_SECOND =
    { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };
static const GUID G_MF_MT_USER_DATA =
    { 0xb6bc765f, 0x4c3b, 0x40a4, { 0xbd, 0x51, 0x25, 0x35, 0xb6, 0x6f, 0xe0, 0x9d } };
static const GUID G_MFMediaType_Audio =
    { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFMediaType_Video =
    { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFAudioFormat_PCM =
    { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFAudioFormat_Float =
    { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFVideoFormat_RGB32 =
    { 0x00000016, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFVideoFormat_NV12 =
    { 0x3231564e, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MFVideoFormat_H264 =
    { 0x34363248, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_IID_IMediaSeeking =
    { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
static const GUID G_IID_IAMFilterMiscFlags =
    { 0x2dd74950, 0xa890, 0x11d1, { 0xab, 0xe8, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75 } };
static const GUID G_TIME_FORMAT_MEDIA_TIME =
    { 0x7b785574, 0x8c82, 0x11cf, { 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6 } };
static const GUID G_IID_IMFMediaSource =
    { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };
static const GUID G_MF_TOPONODE_SOURCE =
    { 0x835c58ec, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID G_MF_TOPONODE_PRESENTATION_DESCRIPTOR =
    { 0x835c58ed, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID G_MF_TOPONODE_STREAM_DESCRIPTOR =
    { 0x835c58ee, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID G_GUID_NULL =
    { 0x00000000, 0x0000, 0x0000, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };

/* ==================================================================
 * 1. H20-S2-42 + H20-S6-38 (dxva2.cpp)
 * ================================================================== */
typedef struct {
    UINT SampleWidth;
    UINT SampleHeight;
    UINT SampleFormat;
    UINT Format;
    UINT InputSampleFreqNum;
    UINT InputSampleFreqDen;
    UINT OutputFrameFreqNum;
    UINT OutputFrameFreqDen;
    UINT UABProtectionLevel;
    UINT Reserved;
} T_DXVA2_VideoDesc;

typedef struct {
    GUID guidConfigBitstreamEncryption;
    GUID guidConfigMBcontrolEncryption;
    GUID guidConfigResidDiffEncryption;
    UINT ConfigBitstreamRaw;
    UINT ConfigMBcontrolRasterOrder;
    UINT ConfigResidDiffHost;
    UINT ConfigSpatialResid8;
    UINT ConfigResid8Subtraction;
    UINT ConfigSpatialHost8or9Clipping;
    UINT ConfigSpatialResidInterleaved;
    UINT ConfigIntraResidUnsigned;
    UINT ConfigResidDiffAccelerator;
    UINT ConfigHostInverseScan;
    UINT ConfigSpecificIDCT;
    UINT Config4GroupedCoefs;
    USHORT ConfigMinRenderTargetBuffCount;
    USHORT ConfigDecoderSpecific;
} T_DXVA2_ConfigPictureDecode;

typedef struct {
    DWORD CompressedBufferType;
    UINT BufferIndex;
    UINT DataOffset;
    UINT DataSize;
    UINT FirstMBaddress;
    UINT NumMBsInBuffer;
    UINT Width;
    UINT Height;
    UINT Stride;
    UINT ReservedBits;
    void *pvPVPState;
} T_DXVA2_DecodeBufferDesc;

typedef struct {
    UINT NumCompBuffers;
    T_DXVA2_DecodeBufferDesc *pCompressedBuffers;
    void *pExtensionData;
} T_DXVA2_DecodeExecuteParams;

typedef struct {
    UINT InputFrameFormat;
    UINT InputFrameRateNum, InputFrameRateDen;
    UINT InputWidth, InputHeight;
    UINT OutputFrameRateNum, OutputFrameRateDen;
    UINT OutputWidth, OutputHeight;
} T_DXVAHD_CONTENT_DESC;

typedef struct {
    void **vtbl;
    LONG refs;
    int qi_calls;
    int qi_all_on_stack;
    int accept_d3d9;
    int accept_d3d9ex;
} MockD3D9;

static HRESULT WINAPI md3d9_qi(MockD3D9 *self, const GUID *riid, void **ppv)
{
    self->qi_calls++;
    if (!riid || !ptr_on_current_stack(riid)) self->qi_all_on_stack = 0;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (riid && ((self->accept_d3d9 && memcmp(riid, &G_IID_IDirect3DDevice9, sizeof(GUID)) == 0) ||
                 (self->accept_d3d9ex && memcmp(riid, &G_IID_IDirect3DDevice9Ex, sizeof(GUID)) == 0) ||
                 memcmp(riid, &G_IID_IUnknown, sizeof(GUID)) == 0)) {
        *ppv = self;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI md3d9_addref(MockD3D9 *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI md3d9_release(MockD3D9 *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI md3d9_stretch(MockD3D9 *self, void *a, const RECT *b, void *c, const RECT *d, UINT e)
{
    (void)self; (void)a; (void)b; (void)c; (void)d; (void)e;
    return S_OK;
}
static HRESULT WINAPI md3d9_stub(MockD3D9 *self) { (void)self; return E_NOTIMPL; }

static void *kMockD3D9Vtbl[64];

typedef struct {
    void **vtbl;
    LONG refs;
} MockSurf;

static HRESULT WINAPI msurf_qi(MockSurf *self, const GUID *riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI msurf_addref(MockSurf *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI msurf_release(MockSurf *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static void *kMockSurfVtbl[8] = { (void *)msurf_qi, (void *)msurf_addref, (void *)msurf_release,
                                  (void *)msurf_release, (void *)msurf_release, (void *)msurf_release,
                                  (void *)msurf_release, (void *)msurf_release };

static void test_dxva2(void)
{
    for (int i = 0; i < 64; i++) kMockD3D9Vtbl[i] = (void *)md3d9_stub;
    kMockD3D9Vtbl[0] = (void *)md3d9_qi;
    kMockD3D9Vtbl[1] = (void *)md3d9_addref;
    kMockD3D9Vtbl[2] = (void *)md3d9_release;
    kMockD3D9Vtbl[34] = (void *)md3d9_stretch;

    HMODULE h = LoadLibraryA("dxva2.dll");
    CHECK(h != NULL, "LoadLibrary(dxva2.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_create_dm9)(UINT *, void **);
    typedef HRESULT (WINAPI *fn_create_vs)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_dxvahd_create)(void *, const T_DXVAHD_CONTENT_DESC *, UINT, void *, void **);
    typedef HRESULT (WINAPI *fn_opm_get)(void *, UINT, ULONG *, void ***);

    fn_create_dm9 pCreateDM9 = (fn_create_dm9)GetProcAddress(h, "DXVA2CreateDirect3DDeviceManager9");
    fn_create_vs pCreateVS = (fn_create_vs)GetProcAddress(h, "DXVA2CreateVideoService");
    fn_dxvahd_create pCreateHD = (fn_dxvahd_create)GetProcAddress(h, "DXVAHD_CreateDevice");
    fn_opm_get pOpmGet = (fn_opm_get)GetProcAddress(h, "OPMGetVideoOutputsFromIDirect3DDevice9Object");
    CHECK(pCreateDM9 && pCreateVS && pCreateHD && pOpmGet, "dxva2 exports resolved");
    if (!pCreateDM9 || !pCreateVS || !pCreateHD || !pOpmGet) return;

    /* 1a. H20-S6-38: dxva2.cpp ResetDevice / DXVAHD_CreateDevice / OPMGetVideoOutputsFromIDirect3DDevice9Object */
    MockD3D9 dev = { kMockD3D9Vtbl, 1, 0, 1, 1, 0 };
    UINT token = 0;
    void *dm9 = NULL;
    CHECK(pCreateDM9(&token, &dm9) == S_OK && dm9 != NULL, "DXVA2CreateDirect3DDeviceManager9");
    if (dm9) {
        typedef HRESULT (WINAPI *fn_reset)(void *, void *, UINT);
        void **vt = *(void ***)dm9;
        HRESULT hr = ((fn_reset)vt[3])(dm9, &dev, token);
        CHECK(hr == S_OK, "ResetDevice hr=0x%08lx", (unsigned long)hr);
        CHECK(dev.qi_calls >= 1 && dev.qi_all_on_stack,
              "dxva2 ResetDevice QI iid on stack (calls=%d ok=%d)", dev.qi_calls, dev.qi_all_on_stack);
        ((ULONG (WINAPI *)(void *))vt[2])(dm9);
    }

    dev.qi_calls = 0; dev.qi_all_on_stack = 1; dev.accept_d3d9ex = 0;
    T_DXVAHD_CONTENT_DESC hd_desc;
    memset(&hd_desc, 0, sizeof(hd_desc));
    hd_desc.InputWidth = 640; hd_desc.InputHeight = 480;
    hd_desc.OutputWidth = 640; hd_desc.OutputHeight = 480;
    void *hd_dev = NULL;
    HRESULT hd_hr = pCreateHD(&dev, &hd_desc, 0, NULL, &hd_dev);
    CHECK(hd_hr == E_NOINTERFACE && !hd_dev, "DXVAHD_CreateDevice hr=0x%08lx", (unsigned long)hd_hr);
    CHECK(dev.qi_calls >= 1 && dev.qi_all_on_stack,
          "dxva2 DXVAHD_CreateDevice QI iid on stack (calls=%d ok=%d)", dev.qi_calls, dev.qi_all_on_stack);

    dev.qi_calls = 0; dev.qi_all_on_stack = 1; dev.accept_d3d9 = 0;
    ULONG opm_n = 0; void **opm_arr = NULL;
    HRESULT opm_hr = pOpmGet(&dev, 1, &opm_n, &opm_arr);
    CHECK(opm_hr == E_NOINTERFACE, "OPMGetVideoOutputs hr=0x%08lx", (unsigned long)opm_hr);
    CHECK(dev.qi_calls >= 1 && dev.qi_all_on_stack,
          "dxva2 OPMGetVideoOutputs QI iid on stack (calls=%d ok=%d)", dev.qi_calls, dev.qi_all_on_stack);

    /* 1b. H20-S2-42: >128 render targets & >64 decode buffers without artificial caps */
    dev.accept_d3d9 = 1;
    void *ds = NULL;
    CHECK(pCreateVS(&dev, &G_IID_IDirectXVideoDecoderService, &ds) == S_OK && ds != NULL,
          "DXVA2CreateVideoService(DecoderService)");
    if (ds) {
        enum { N_RTS = 140, N_BUFS = 80 };
        MockSurf surfs[N_RTS];
        void *rt_ptrs[N_RTS];
        for (int i = 0; i < N_RTS; i++) {
            surfs[i].vtbl = kMockSurfVtbl;
            surfs[i].refs = 1;
            rt_ptrs[i] = &surfs[i];
        }
        T_DXVA2_VideoDesc desc;
        memset(&desc, 0, sizeof(desc));
        desc.SampleWidth = 1920; desc.SampleHeight = 1080; desc.Format = 0x3231564eu; /* NV12 */
        T_DXVA2_ConfigPictureDecode cfg;
        memset(&cfg, 0, sizeof(cfg));

        void **dsvt = *(void ***)ds;
        typedef HRESULT (WINAPI *fn_create_dec)(void *, const GUID *, const void *, const void *, void **, UINT, void **);
        void *dec = NULL;
        HRESULT hr = ((fn_create_dec)dsvt[7])(ds, &G_DXVA2_ModeH264_E, &desc, &cfg, rt_ptrs, N_RTS, &dec);
        CHECK(hr == S_OK && dec != NULL, "CreateVideoDecoder(140 RTs > 128) hr=0x%08lx", (unsigned long)hr);
        if (dec) {
            void **decvt = *(void ***)dec;
            typedef HRESULT (WINAPI *fn_get_cp)(void *, GUID *, void *, void *, void ***, UINT *);
            typedef HRESULT (WINAPI *fn_begin)(void *, void *, void *);
            typedef HRESULT (WINAPI *fn_end)(void *, HANDLE *);
            typedef HRESULT (WINAPI *fn_exec)(void *, const T_DXVA2_DecodeExecuteParams *);

            void **out_rts = NULL;
            UINT out_n = 0;
            hr = ((fn_get_cp)decvt[4])(dec, NULL, NULL, NULL, &out_rts, &out_n);
            CHECK(hr == S_OK && out_n == N_RTS && out_rts != NULL,
                  "GetCreationParameters n=%u hr=0x%08lx", out_n, (unsigned long)hr);
            if (out_rts) {
                int match = 1;
                for (UINT i = 0; i < out_n; i++) {
                    if (out_rts[i] != rt_ptrs[i]) match = 0;
                    ((ULONG (WINAPI *)(void *))kMockSurfVtbl[2])(out_rts[i]);
                }
                CHECK(match, "GetCreationParameters returned all 140 render targets intact");
                CoTaskMemFree(out_rts);
            }

            hr = ((fn_begin)decvt[7])(dec, rt_ptrs[0], NULL);
            CHECK(hr == S_OK, "BeginFrame hr=0x%08lx", (unsigned long)hr);

            T_DXVA2_DecodeBufferDesc bufs[N_BUFS];
            memset(bufs, 0, sizeof(bufs));
            for (int i = 0; i < N_BUFS; i++) bufs[i].CompressedBufferType = (DWORD)(i % 8);
            T_DXVA2_DecodeExecuteParams ep = { N_BUFS, bufs, NULL };
            hr = ((fn_exec)decvt[9])(dec, &ep);
            CHECK(hr == S_OK, "Execute(80 buffers > 64) hr=0x%08lx", (unsigned long)hr);

            /* Verify validation still checks entries beyond index 64 */
            bufs[75].CompressedBufferType = 99;
            hr = ((fn_exec)decvt[9])(dec, &ep);
            CHECK(hr == E_INVALIDARG, "Execute(invalid type at idx 75) hr=0x%08lx", (unsigned long)hr);

            hr = ((fn_end)decvt[8])(dec, NULL);
            CHECK(hr == S_OK, "EndFrame hr=0x%08lx", (unsigned long)hr);
            ((ULONG (WINAPI *)(void *))decvt[2])(dec);
        }
        int leaked = 0;
        for (int i = 0; i < N_RTS; i++) if (surfs[i].refs != 1) leaked++;
        CHECK(leaked == 0, "no leaked render target refs (leaked=%d)", leaked);
        ((ULONG (WINAPI *)(void *))dsvt[2])(ds);
    }

    /* 1c. H20-S2-42: VideoProcessBlt overflow/bounds check */
    void *ps = NULL;
    CHECK(pCreateVS(&dev, &G_IID_IDirectXVideoProcessorService, &ps) == S_OK && ps != NULL,
          "DXVA2CreateVideoService(ProcessorService)");
    if (ps) {
        T_DXVA2_VideoDesc desc;
        memset(&desc, 0, sizeof(desc));
        desc.SampleWidth = 640; desc.SampleHeight = 480; desc.Format = 22; /* X8R8G8B8 */
        void **psvt = *(void ***)ps;
        typedef HRESULT (WINAPI *fn_create_vp)(void *, const GUID *, const void *, UINT, UINT, void **);
        void *vp = NULL;
        HRESULT hr = ((fn_create_vp)psvt[11])(ps, &G_DXVA2_VideoProcSoftwareDevice, &desc, 22, 4, &vp);
        CHECK(hr == S_OK && vp != NULL, "CreateVideoProcessor hr=0x%08lx", (unsigned long)hr);
        if (vp) {
            void **vpvt = *(void ***)vp;
            typedef HRESULT (WINAPI *fn_blt)(void *, void *, const void *, const void *, UINT, HANDLE *);
            BYTE blt_params[128];
            memset(blt_params, 0, sizeof(blt_params));
            MockSurf rt = { kMockSurfVtbl, 1 };
            hr = ((fn_blt)vpvt[8])(vp, &rt, blt_params, NULL, 0, NULL);
            CHECK(hr == S_OK, "VideoProcessBlt(0 samples) hr=0x%08lx", (unsigned long)hr);
            /* Huge NumSamples that would wrap 32-bit size_t multiplication must fail cleanly */
            hr = ((fn_blt)vpvt[8])(vp, &rt, blt_params, blt_params, 0x40000000u, NULL);
            CHECK(hr == E_INVALIDARG, "VideoProcessBlt(huge NumSamples) hr=0x%08lx", (unsigned long)hr);
            ((ULONG (WINAPI *)(void *))vpvt[2])(vp);
        }
        ((ULONG (WINAPI *)(void *))psvt[2])(ps);
    }
    CHECK(dev.refs == 1, "dxva2 MockD3D9 refs=%ld", (long)dev.refs);
}

/* ==================================================================
 * 2. Reusable Guest Mock IMFMediaType / IMFAttributes
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int key_calls;
    int all_guids_on_stack;
    int is_video;
} MockMT;

static void mt_check_guid(MockMT *self, const GUID *g)
{
    self->key_calls++;
    if (!g || !ptr_on_current_stack(g)) self->all_guids_on_stack = 0;
}

static HRESULT WINAPI mmt_qi(MockMT *self, const GUID *riid, void **ppv)
{
    mt_check_guid(self, riid);
    if (!ppv) return E_POINTER;
    *ppv = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI mmt_addref(MockMT *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mmt_release(MockMT *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mmt_stub(MockMT *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mmt_get_u32(MockMT *self, const GUID *key, UINT32 *val)
{
    mt_check_guid(self, key);
    if (!val || !key) return E_POINTER;
    if (memcmp(key, &G_MF_MT_AUDIO_NUM_CHANNELS, sizeof(GUID)) == 0) { *val = 2; return S_OK; }
    if (memcmp(key, &G_MF_MT_AUDIO_SAMPLES_PER_SECOND, sizeof(GUID)) == 0) { *val = 48000; return S_OK; }
    if (memcmp(key, &G_MF_MT_AUDIO_BITS_PER_SAMPLE, sizeof(GUID)) == 0) { *val = 16; return S_OK; }
    if (memcmp(key, &G_MF_MT_AUDIO_BLOCK_ALIGNMENT, sizeof(GUID)) == 0) { *val = 4; return S_OK; }
    if (memcmp(key, &G_MF_MT_AUDIO_AVG_BYTES_PER_SECOND, sizeof(GUID)) == 0) { *val = 192000; return S_OK; }
    if (memcmp(key, &G_MF_MT_DEFAULT_STRIDE, sizeof(GUID)) == 0) { *val = 256; return S_OK; }
    return (HRESULT)0xC00D36E6u; /* MF_E_ATTRIBUTENOTFOUND */
}
static HRESULT WINAPI mmt_get_u64(MockMT *self, const GUID *key, UINT64 *val)
{
    mt_check_guid(self, key);
    if (!val || !key) return E_POINTER;
    if (memcmp(key, &G_MF_MT_FRAME_SIZE, sizeof(GUID)) == 0) {
        *val = ((UINT64)64 << 32) | 48u;
        return S_OK;
    }
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI mmt_get_guid(MockMT *self, const GUID *key, GUID *val)
{
    mt_check_guid(self, key);
    if (!val || !key) return E_POINTER;
    if (memcmp(key, &G_MF_MT_MAJOR_TYPE, sizeof(GUID)) == 0) {
        *val = self->is_video ? G_MFMediaType_Video : G_MFMediaType_Audio;
        return S_OK;
    }
    if (memcmp(key, &G_MF_MT_SUBTYPE, sizeof(GUID)) == 0) {
        *val = self->is_video ? G_MFVideoFormat_RGB32 : G_MFAudioFormat_PCM;
        return S_OK;
    }
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI mmt_get_alloc_str(MockMT *self, const GUID *key, WCHAR **val, UINT32 *len)
{
    mt_check_guid(self, key);
    if (val) *val = NULL;
    if (len) *len = 0;
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI mmt_get_blob_size(MockMT *self, const GUID *key, UINT32 *sz)
{
    mt_check_guid(self, key);
    if (sz) *sz = 4;
    if (key && memcmp(key, &G_MF_MT_USER_DATA, sizeof(GUID)) == 0) return S_OK;
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI mmt_get_blob(MockMT *self, const GUID *key, BYTE *buf, UINT32 sz, UINT32 *got)
{
    mt_check_guid(self, key);
    if (buf && sz >= 4) memset(buf, 0x5a, 4);
    if (got) *got = 4;
    return S_OK;
}
static HRESULT WINAPI mmt_del_all(MockMT *self) { (void)self; return S_OK; }
static HRESULT WINAPI mmt_set_u32(MockMT *self, const GUID *key, UINT32 val)
{
    (void)val;
    mt_check_guid(self, key);
    return S_OK;
}
static HRESULT WINAPI mmt_set_u64(MockMT *self, const GUID *key, UINT64 val)
{
    (void)val;
    mt_check_guid(self, key);
    return S_OK;
}
static HRESULT WINAPI mmt_set_guid(MockMT *self, const GUID *key, const GUID *val)
{
    mt_check_guid(self, key);
    mt_check_guid(self, val);
    return S_OK;
}
static HRESULT WINAPI mmt_set_blob(MockMT *self, const GUID *key, const BYTE *buf, UINT32 sz)
{
    (void)buf; (void)sz;
    mt_check_guid(self, key);
    return S_OK;
}
static HRESULT WINAPI mmt_get_count(MockMT *self, UINT32 *c) { (void)self; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI mmt_get_major(MockMT *self, GUID *g)
{
    if (!g) return E_POINTER;
    *g = self->is_video ? G_MFMediaType_Video : G_MFMediaType_Audio;
    return S_OK;
}

static void *kMockMTVtbl[38];

static void init_mock_mt_vtbl(void)
{
    for (int i = 0; i < 38; i++) kMockMTVtbl[i] = (void *)mmt_stub;
    kMockMTVtbl[0] = (void *)mmt_qi;
    kMockMTVtbl[1] = (void *)mmt_addref;
    kMockMTVtbl[2] = (void *)mmt_release;
    kMockMTVtbl[7] = (void *)mmt_get_u32;
    kMockMTVtbl[8] = (void *)mmt_get_u64;
    kMockMTVtbl[10] = (void *)mmt_get_guid;
    kMockMTVtbl[13] = (void *)mmt_get_alloc_str;
    kMockMTVtbl[14] = (void *)mmt_get_blob_size;
    kMockMTVtbl[15] = (void *)mmt_get_blob;
    kMockMTVtbl[20] = (void *)mmt_del_all;
    kMockMTVtbl[21] = (void *)mmt_set_u32;
    kMockMTVtbl[22] = (void *)mmt_set_u64;
    kMockMTVtbl[24] = (void *)mmt_set_guid;
    kMockMTVtbl[26] = (void *)mmt_set_blob;
    kMockMTVtbl[30] = (void *)mmt_get_count;
    kMockMTVtbl[33] = (void *)mmt_get_major;
}

/* ==================================================================
 * 3. Reusable Generic Guest IUnknown (records QI IIDs on stack)
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int qi_calls;
    int qi_all_on_stack;
    int create_fence_calls;
    int fence_iid_on_stack;
    const GUID *accept_iid;
} MockUnk;

static HRESULT WINAPI munk_qi(MockUnk *self, const GUID *riid, void **ppv)
{
    self->qi_calls++;
    if (!riid || !ptr_on_current_stack(riid)) self->qi_all_on_stack = 0;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (riid && self->accept_iid && memcmp(riid, self->accept_iid, sizeof(GUID)) == 0) {
        *ppv = self;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI munk_addref(MockUnk *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI munk_release(MockUnk *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI munk_stub(MockUnk *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI munk_create_fence(MockUnk *self, UINT64 init, UINT flags, const GUID *riid, void **out)
{
    (void)init; (void)flags;
    self->create_fence_calls++;
    if (!riid || !ptr_on_current_stack(riid)) self->fence_iid_on_stack = 0;
    if (out) *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI munk_bind_to_obj(MockUnk *self, void *pbc, void *left, const GUID *riid, void **out)
{
    (void)pbc; (void)left;
    self->qi_calls++;
    if (!riid || !ptr_on_current_stack(riid)) self->qi_all_on_stack = 0;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}

static void *kMockUnkVtbl[40];

static void init_mock_unk_vtbl(void)
{
    for (int i = 0; i < 40; i++) kMockUnkVtbl[i] = (void *)munk_stub;
    kMockUnkVtbl[0] = (void *)munk_qi;
    kMockUnkVtbl[1] = (void *)munk_addref;
    kMockUnkVtbl[2] = (void *)munk_release;
    kMockUnkVtbl[8] = (void *)munk_bind_to_obj;
    kMockUnkVtbl[36] = (void *)munk_create_fence;
}

/* ==================================================================
 * 4. H20-S6-38: mfplat.cpp + mfbuffer.cpp + mfdxgi.cpp + mf_d3d.h
 * ================================================================== */
static void test_mfplat_mfbuffer_mfdxgi(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat.dll)");
    if (!hmf) return;

    typedef HRESULT (WINAPI *fn_startup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown)(void);
    typedef HRESULT (WINAPI *fn_create_mt)(void **);
    typedef HRESULT (WINAPI *fn_init_wfx)(void *, const void *, UINT);
    typedef HRESULT (WINAPI *fn_wfx_from_mt)(void *, void **, UINT *, UINT);
    typedef HRESULT (WINAPI *fn_d3d12_sync)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_buf_from_mt)(void *, LONGLONG, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *fn_dx_surf_buf)(const GUID *, void *, BOOL, void **);
    typedef HRESULT (WINAPI *fn_dxgi_surf_buf)(const GUID *, void *, UINT, BOOL, void **);
    typedef HRESULT (WINAPI *fn_create_dxgi_dm)(UINT *, void **);
    typedef HRESULT (WINAPI *fn_create_vsa_ex)(const GUID *, void **);

    fn_startup pStartup = (fn_startup)GetProcAddress(hmf, "MFStartup");
    fn_shutdown pShutdown = (fn_shutdown)GetProcAddress(hmf, "MFShutdown");
    fn_create_mt pCreateMT = (fn_create_mt)GetProcAddress(hmf, "MFCreateMediaType");
    fn_init_wfx pInitWfx = (fn_init_wfx)GetProcAddress(hmf, "MFInitMediaTypeFromWaveFormatEx");
    fn_wfx_from_mt pWfxFromMt = (fn_wfx_from_mt)GetProcAddress(hmf, "MFCreateWaveFormatExFromMFMediaType");
    fn_d3d12_sync pD3d12Sync = (fn_d3d12_sync)GetProcAddress(hmf, "MFCreateD3D12SynchronizationObject");
    fn_buf_from_mt pBufFromMt = (fn_buf_from_mt)GetProcAddress(hmf, "MFCreateMediaBufferFromMediaType");
    fn_dx_surf_buf pDxSurfBuf = (fn_dx_surf_buf)GetProcAddress(hmf, "MFCreateDXSurfaceBuffer");
    fn_dxgi_surf_buf pDxgiSurfBuf = (fn_dxgi_surf_buf)GetProcAddress(hmf, "MFCreateDXGISurfaceBuffer");
    fn_create_dxgi_dm pCreateDxgiDm = (fn_create_dxgi_dm)GetProcAddress(hmf, "MFCreateDXGIDeviceManager");
    fn_create_vsa_ex pCreateVsaEx = (fn_create_vsa_ex)GetProcAddress(hmf, "MFCreateVideoSampleAllocatorEx");

    CHECK(pStartup && pShutdown && pCreateMT && pInitWfx && pWfxFromMt &&
          pD3d12Sync && pBufFromMt && pDxSurfBuf && pDxgiSurfBuf && pCreateDxgiDm && pCreateVsaEx,
          "mfplat exports resolved");
    if (!pStartup || !pShutdown) return;
    CHECK(pStartup(0x00020070u, 0) == S_OK, "MFStartup");

    /* 4a. mfplat.cpp: MFInitMediaTypeFromWaveFormatEx */
    if (pInitWfx) {
        struct {
            WORD tag, ch;
            DWORD rate, avg;
            WORD align, bits, cb;
            BYTE extra[4];
        } wfx = { 1, 2, 48000, 192000, 4, 16, 4, { 1, 2, 3, 4 } };
        MockMT mt = { kMockMTVtbl, 1, 0, 1, 0 };
        HRESULT hr = pInitWfx(&mt, &wfx, sizeof(wfx));
        CHECK(hr == S_OK, "MFInitMediaTypeFromWaveFormatEx hr=0x%08lx", (unsigned long)hr);
        CHECK(mt.key_calls >= 8 && mt.all_guids_on_stack,
              "mfplat MFInitMediaTypeFromWaveFormatEx all GUIDs on stack (calls=%d ok=%d)",
              mt.key_calls, mt.all_guids_on_stack);
    }

    /* 4b. mfplat.cpp: MFCreateWaveFormatExFromMFMediaType */
    if (pWfxFromMt) {
        MockMT mt = { kMockMTVtbl, 1, 0, 1, 0 };
        void *wfx_out = NULL;
        UINT sz = 0;
        HRESULT hr = pWfxFromMt(&mt, &wfx_out, &sz, 0);
        CHECK(hr == S_OK && wfx_out != NULL, "MFCreateWaveFormatExFromMFMediaType hr=0x%08lx", (unsigned long)hr);
        if (wfx_out) CoTaskMemFree(wfx_out);
        CHECK(mt.key_calls >= 10 && mt.all_guids_on_stack,
              "mfplat MFCreateWaveFormatExFromMFMediaType all GUIDs on stack (calls=%d ok=%d)",
              mt.key_calls, mt.all_guids_on_stack);
    }

    /* 4c. mfplat.cpp: IMFMediaType::IsEqual against guest IMFMediaType */
    if (pCreateMT) {
        void *host_mt = NULL;
        CHECK(pCreateMT(&host_mt) == S_OK && host_mt != NULL, "MFCreateMediaType");
        if (host_mt) {
            void **vt = *(void ***)host_mt;
            typedef HRESULT (WINAPI *fn_set_guid)(void *, const GUID *, const GUID *);
            typedef HRESULT (WINAPI *fn_set_blob)(void *, const GUID *, const BYTE *, UINT);
            typedef HRESULT (WINAPI *fn_is_equal)(void *, void *, DWORD *);
            BYTE ud[4] = { 0x5a, 0x5a, 0x5a, 0x5a };
            ((fn_set_guid)vt[24])(host_mt, &G_MF_MT_MAJOR_TYPE, &G_MFMediaType_Audio);
            ((fn_set_guid)vt[24])(host_mt, &G_MF_MT_SUBTYPE, &G_MFAudioFormat_PCM);
            ((fn_set_blob)vt[26])(host_mt, &G_MF_MT_USER_DATA, ud, 4);
            MockMT guest_mt = { kMockMTVtbl, 1, 0, 1, 0 };
            DWORD flags = 0;
            HRESULT hr = ((fn_is_equal)vt[35])(host_mt, &guest_mt, &flags);
            CHECK(hr == S_OK || hr == S_FALSE, "IMFMediaType::IsEqual hr=0x%08lx", (unsigned long)hr);
            CHECK(guest_mt.key_calls >= 4 && guest_mt.all_guids_on_stack,
                  "mfplat IMFMediaType::IsEqual all GUIDs on stack (calls=%d ok=%d)",
                  guest_mt.key_calls, guest_mt.all_guids_on_stack);
            ((ULONG (WINAPI *)(void *))vt[2])(host_mt);
        }
    }

    /* 4d. mfplat.cpp: MFCreateD3D12SynchronizationObject + d3d12_create_fence */
    if (pD3d12Sync) {
        MockUnk d12 = { kMockUnkVtbl, 1, 0, 1, 0, 1, &G_IID_ID3D12Device };
        void *sync = NULL;
        HRESULT hr = pD3d12Sync(&d12, &G_IID_IUnknown, &sync);
        CHECK(hr == E_FAIL && !sync, "MFCreateD3D12SynchronizationObject hr=0x%08lx", (unsigned long)hr);
        CHECK(d12.qi_calls >= 1 && d12.qi_all_on_stack,
              "mfplat MFCreateD3D12SynchronizationObject QI iid on stack (calls=%d ok=%d)",
              d12.qi_calls, d12.qi_all_on_stack);
        CHECK(d12.create_fence_calls >= 1 && d12.fence_iid_on_stack,
              "mfplat d3d12_create_fence iid on stack (calls=%d ok=%d)",
              d12.create_fence_calls, d12.fence_iid_on_stack);
    }

    /* 4e. mfbuffer.cpp: MFCreateMediaBufferFromMediaType (audio + video) */
    if (pBufFromMt) {
        MockMT amt = { kMockMTVtbl, 1, 0, 1, 0 };
        void *buf = NULL;
        HRESULT hr = pBufFromMt(&amt, 10000000LL, 0, 16, &buf);
        CHECK(hr == S_OK && buf != NULL, "MFCreateMediaBufferFromMediaType(audio) hr=0x%08lx", (unsigned long)hr);
        if (buf) ((ULONG (WINAPI *)(void *))(*(void ***)buf)[2])(buf);
        CHECK(amt.key_calls >= 2 && amt.all_guids_on_stack,
              "mfbuffer audio GetUINT32 keys on stack (calls=%d ok=%d)", amt.key_calls, amt.all_guids_on_stack);

        MockMT vmt = { kMockMTVtbl, 1, 0, 1, 1 };
        buf = NULL;
        hr = pBufFromMt(&vmt, 0, 0, 0, &buf);
        CHECK(hr == S_OK && buf != NULL, "MFCreateMediaBufferFromMediaType(video) hr=0x%08lx", (unsigned long)hr);
        if (buf) ((ULONG (WINAPI *)(void *))(*(void ***)buf)[2])(buf);
        CHECK(vmt.key_calls >= 3 && vmt.all_guids_on_stack,
              "mfbuffer video GetGUID/GetUINT64/GetUINT32 keys on stack (calls=%d ok=%d)",
              vmt.key_calls, vmt.all_guids_on_stack);
    }

    /* 4f. mfbuffer.cpp: MFCreateDXSurfaceBuffer + VideoSampleAllocatorEx */
    if (pDxSurfBuf) {
        MockUnk surf = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
        void *buf = NULL;
        HRESULT hr = pDxSurfBuf(&G_IID_IDirect3DSurface9, &surf, FALSE, &buf);
        CHECK(hr == E_NOINTERFACE && !buf, "MFCreateDXSurfaceBuffer hr=0x%08lx", (unsigned long)hr);
        CHECK(surf.qi_calls >= 1 && surf.qi_all_on_stack,
              "mfbuffer MFCreateDXSurfaceBuffer QI iid on stack (calls=%d ok=%d)",
              surf.qi_calls, surf.qi_all_on_stack);
    }
    if (pCreateVsaEx) {
        void *vsa = NULL;
        CHECK(pCreateVsaEx(&G_IID_IMFVideoSampleAllocatorEx, &vsa) == S_OK && vsa != NULL,
              "MFCreateVideoSampleAllocatorEx");
        if (vsa) {
            void **vt = *(void ***)vsa;
            typedef HRESULT (WINAPI *fn_set_dm)(void *, void *);
            typedef HRESULT (WINAPI *fn_init_ex)(void *, DWORD, DWORD, void *, void *);
            MockUnk dm = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
            HRESULT hr = ((fn_set_dm)vt[3])(vsa, &dm);
            CHECK(hr == E_NOINTERFACE, "VSA::SetDirectXManager hr=0x%08lx", (unsigned long)hr);
            CHECK(dm.qi_calls >= 2 && dm.qi_all_on_stack,
                  "mfbuffer VSA::SetDirectXManager QI iids on stack (calls=%d ok=%d)",
                  dm.qi_calls, dm.qi_all_on_stack);

            MockMT vmt = { kMockMTVtbl, 1, 0, 1, 1 };
            MockMT attrs = { kMockMTVtbl, 1, 0, 1, 0 };
            hr = ((fn_init_ex)vt[7])(vsa, 1, 2, &attrs, &vmt);
            CHECK(hr == S_OK, "VSA::InitializeSampleAllocatorEx hr=0x%08lx", (unsigned long)hr);
            CHECK(vmt.key_calls >= 3 && vmt.all_guids_on_stack,
                  "mfbuffer VSA::InitEx type GUIDs on stack (calls=%d ok=%d)",
                  vmt.key_calls, vmt.all_guids_on_stack);
            CHECK(attrs.key_calls >= 3 && attrs.all_guids_on_stack,
                  "mfbuffer VSA::InitEx attr GUIDs on stack (calls=%d ok=%d)",
                  attrs.key_calls, attrs.all_guids_on_stack);
            ((ULONG (WINAPI *)(void *))vt[2])(vsa);
        }
    }

    /* 4g. mfdxgi.cpp + mf_d3d.h: IMFDXGIDeviceManager::ResetDevice & MFCreateDXGISurfaceBuffer */
    if (pCreateDxgiDm) {
        UINT tok = 0;
        void *dm = NULL;
        CHECK(pCreateDxgiDm(&tok, &dm) == S_OK && dm != NULL, "MFCreateDXGIDeviceManager");
        if (dm) {
            void **vt = *(void ***)dm;
            typedef HRESULT (WINAPI *fn_reset)(void *, void *, UINT);
            /* Reject both D3D11 and D3D12 -> verifies both QI IIDs */
            MockUnk u1 = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
            HRESULT hr = ((fn_reset)vt[7])(dm, &u1, tok);
            CHECK(hr == E_INVALIDARG, "DXGI ResetDevice(reject) hr=0x%08lx", (unsigned long)hr);
            CHECK(u1.qi_calls >= 2 && u1.qi_all_on_stack,
                  "mfdxgi ResetDevice D3D11+D3D12 QI iids on stack (calls=%d ok=%d)",
                  u1.qi_calls, u1.qi_all_on_stack);

            /* Accept D3D11 -> verifies QI(IID_ID3D11Device) succeeds with stack-staged IID */
            MockUnk u2 = { kMockUnkVtbl, 1, 0, 1, 0, 1, &G_IID_ID3D11Device };
            hr = ((fn_reset)vt[7])(dm, &u2, tok);
            CHECK(hr == S_OK, "DXGI ResetDevice(accept D3D11) hr=0x%08lx", (unsigned long)hr);
            CHECK(u2.qi_calls >= 1 && u2.qi_all_on_stack,
                  "mfdxgi ResetDevice(D3D11) QI iid on stack (calls=%d ok=%d)",
                  u2.qi_calls, u2.qi_all_on_stack);
            ((ULONG (WINAPI *)(void *))vt[2])(dm);
        }
    }
    if (pDxgiSurfBuf) {
        MockUnk surf = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
        void *buf = NULL;
        HRESULT hr = pDxgiSurfBuf(&G_IID_ID3D11Texture2D, &surf, 0, FALSE, &buf);
        CHECK(hr == E_NOINTERFACE && !buf, "MFCreateDXGISurfaceBuffer hr=0x%08lx", (unsigned long)hr);
        CHECK(surf.qi_calls >= 1 && surf.qi_all_on_stack,
              "mfdxgi MFCreateDXGISurfaceBuffer QI iid on stack (calls=%d ok=%d)",
              surf.qi_calls, surf.qi_all_on_stack);
    }

    pShutdown();
}

/* ==================================================================
 * 5. H20-S6-38: misc.cpp + quartz.cpp + dshow_base.cpp + mf_video_classes.cpp + mfplay.cpp + mfsinks.cpp
 * ================================================================== */
static void test_com_dshow_mf_rest(void)
{
    /* 5a. misc.cpp: CoRegisterInitializeSpy & OleRun */
    {
        MockUnk spy = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
        ULARGE_INTEGER cookie = { 0 };
        typedef HRESULT (WINAPI *fn_reg_spy)(void *, ULARGE_INTEGER *);
        HMODULE hole = GetModuleHandleA("ole32.dll");
        if (!hole) hole = LoadLibraryA("ole32.dll");
        fn_reg_spy pRegSpy = hole ? (fn_reg_spy)GetProcAddress(hole, "CoRegisterInitializeSpy") : NULL;
        CHECK(pRegSpy != NULL, "CoRegisterInitializeSpy resolved");
        if (pRegSpy) {
            HRESULT hr = pRegSpy(&spy, &cookie);
            CHECK(hr == E_NOINTERFACE, "CoRegisterInitializeSpy hr=0x%08lx", (unsigned long)hr);
            CHECK(spy.qi_calls >= 1 && spy.qi_all_on_stack,
                  "misc.cpp CoRegisterInitializeSpy QI iid on stack (calls=%d ok=%d)",
                  spy.qi_calls, spy.qi_all_on_stack);
        }

        MockUnk robj = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
        HRESULT rhr = OleLockRunning((LPUNKNOWN)&robj, TRUE, FALSE);
        CHECK(rhr == S_OK, "OleLockRunning hr=0x%08lx", (unsigned long)rhr);
        CHECK(robj.qi_calls >= 1 && robj.qi_all_on_stack,
              "misc.cpp OleLockRunning QI iid on stack (calls=%d ok=%d)",
              robj.qi_calls, robj.qi_all_on_stack);
    }

    /* 5b. quartz.cpp: IFilterGraph2::AddSourceFilterForMoniker (QI IMoniker + BindToObject IBaseFilter) */
    {
        void *fg2 = NULL;
        HRESULT hr = CoCreateInstance(&G_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &G_IID_IFilterGraph2, &fg2);
        CHECK(hr == S_OK && fg2 != NULL, "CoCreateInstance(FilterGraph) hr=0x%08lx", (unsigned long)hr);
        if (fg2) {
            MockUnk mk = { kMockUnkVtbl, 1, 0, 1, 0, 1, &G_IID_IMoniker };
            void *flt = NULL;
            void **vt = *(void ***)fg2;
            typedef HRESULT (WINAPI *fn_add_mk)(void *, void *, void *, LPCWSTR, void **);
            hr = ((fn_add_mk)vt[18])(fg2, &mk, NULL, L"test_mk", &flt);
            CHECK(FAILED(hr) && !flt, "AddSourceFilterForMoniker hr=0x%08lx", (unsigned long)hr);
            CHECK(mk.qi_calls >= 2 && mk.qi_all_on_stack,
                  "quartz.cpp AddSourceFilterForMoniker QI+BindToObject iids on stack (calls=%d ok=%d)",
                  mk.qi_calls, mk.qi_all_on_stack);
            ((ULONG (WINAPI *)(void *))vt[2])(fg2);
        }
    }

    /* 5c. dshow_base.cpp: BaseFilter::JoinFilterGraph -> QI(IID_IMediaEventSink) */
    {
        void *nr = NULL;
        HRESULT hr = CoCreateInstance(&G_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &G_IID_IBaseFilter, &nr);
        CHECK(hr == S_OK && nr != NULL, "CoCreateInstance(NullRenderer) hr=0x%08lx", (unsigned long)hr);
        if (nr) {
            MockUnk graph = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
            void **vt = *(void ***)nr;
            typedef HRESULT (WINAPI *fn_join)(void *, void *, LPCWSTR);
            hr = ((fn_join)vt[13])(nr, &graph, L"nr");
            CHECK(hr == S_OK, "NullRenderer::JoinFilterGraph hr=0x%08lx", (unsigned long)hr);
            CHECK(graph.qi_calls >= 1 && graph.qi_all_on_stack,
                  "dshow_base.cpp JoinFilterGraph QI iid on stack (calls=%d ok=%d)",
                  graph.qi_calls, graph.qi_all_on_stack);
            ((fn_join)vt[13])(nr, NULL, NULL);
            ((ULONG (WINAPI *)(void *))vt[2])(nr);
        }
    }

    /* 5d. mf_video_classes.cpp: H264EncoderMFT SetInputType / SetOutputType / ProcessMessage(SET_D3D_MANAGER) */
    {
        void *mft = NULL;
        HRESULT hr = CoCreateInstance(&G_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &G_IID_IMFTransform, &mft);
        CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(CMSH264EncoderMFT) hr=0x%08lx", (unsigned long)hr);
        if (mft) {
            void **vt = *(void ***)mft;
            typedef HRESULT (WINAPI *fn_set_type)(void *, DWORD, void *, DWORD);
            typedef HRESULT (WINAPI *fn_proc_msg)(void *, DWORD, ULONG_PTR);

            MockMT imt = { kMockMTVtbl, 1, 0, 1, 1 };
            (void)((fn_set_type)vt[15])(mft, 0, &imt, 1 /* MFT_SET_TYPE_TEST_ONLY */);
            CHECK(imt.key_calls >= 2 && imt.all_guids_on_stack,
                  "mf_video_classes SetInputType GUIDs on stack (calls=%d ok=%d)",
                  imt.key_calls, imt.all_guids_on_stack);

            MockMT omt = { kMockMTVtbl, 1, 0, 1, 1 };
            (void)((fn_set_type)vt[16])(mft, 0, &omt, 1 /* MFT_SET_TYPE_TEST_ONLY */);
            CHECK(omt.key_calls >= 2 && omt.all_guids_on_stack,
                  "mf_video_classes SetOutputType GUIDs on stack (calls=%d ok=%d)",
                  omt.key_calls, omt.all_guids_on_stack);

            MockUnk dm = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
            hr = ((fn_proc_msg)vt[23])(mft, 2 /* MFT_MESSAGE_SET_D3D_MANAGER */, (ULONG_PTR)&dm);
            CHECK(hr == E_NOINTERFACE, "H264Encoder ProcessMessage(SET_D3D_MANAGER) hr=0x%08lx", (unsigned long)hr);
            CHECK(dm.qi_calls >= 1 && dm.qi_all_on_stack,
                  "mf_video_classes SET_D3D_MANAGER QI iid on stack (calls=%d ok=%d)",
                  dm.qi_calls, dm.qi_all_on_stack);
            ((ULONG (WINAPI *)(void *))vt[2])(mft);
        }
    }

    /* 5e. mfplay.cpp: MFPCreateMediaPlayer -> CreateMediaItemFromObject */
    {
        HMODULE hmfp = LoadLibraryA("mfplay.dll");
        CHECK(hmfp != NULL, "LoadLibrary(mfplay.dll)");
        if (hmfp) {
            typedef HRESULT (WINAPI *fn_create_mp)(LPCWSTR, BOOL, DWORD, void *, HWND, void **);
            fn_create_mp pCreateMP = (fn_create_mp)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
            CHECK(pCreateMP != NULL, "MFPCreateMediaPlayer resolved");
            if (pCreateMP) {
                void *mp = NULL;
                HRESULT hr = pCreateMP(NULL, FALSE, 0, NULL, NULL, &mp);
                CHECK(hr == S_OK && mp != NULL, "MFPCreateMediaPlayer hr=0x%08lx", (unsigned long)hr);
                if (mp) {
                    void **vt = *(void ***)mp;
                    typedef HRESULT (WINAPI *fn_from_obj)(void *, void *, BOOL, DWORD_PTR, void **);
                    typedef HRESULT (WINAPI *fn_shutdown)(void *);
                    MockUnk obj = { kMockUnkVtbl, 1, 0, 1, 0, 1, NULL };
                    void *item = NULL;
                    hr = ((fn_from_obj)vt[15])(mp, &obj, TRUE, 0, &item);
                    CHECK(FAILED(hr) && !item, "CreateMediaItemFromObject hr=0x%08lx", (unsigned long)hr);
                    CHECK(obj.qi_calls >= 2 && obj.qi_all_on_stack,
                          "mfplay CreateMediaItemFromObject QI iids on stack (calls=%d ok=%d)",
                          obj.qi_calls, obj.qi_all_on_stack);
                    ((fn_shutdown)vt[38])(mp);
                    ((ULONG (WINAPI *)(void *))vt[2])(mp);
                }
            }
        }
    }

    /* 5f. mfsinks.cpp: MFCreateAudioRenderer(guest_attrs, &sink) */
    {
        HMODULE hmf = LoadLibraryA("mf.dll");
        CHECK(hmf != NULL, "LoadLibrary(mf.dll)");
        if (hmf) {
            typedef HRESULT (WINAPI *fn_create_ar)(void *, void **);
            fn_create_ar pCreateAR = (fn_create_ar)GetProcAddress(hmf, "MFCreateAudioRenderer");
            CHECK(pCreateAR != NULL, "MFCreateAudioRenderer resolved");
            if (pCreateAR) {
                MockMT attrs = { kMockMTVtbl, 1, 0, 1, 0 };
                void *sink = NULL;
                HRESULT hr = pCreateAR(&attrs, &sink);
                if (SUCCEEDED(hr) && sink) {
                    void **vt = *(void ***)sink;
                    ((HRESULT (WINAPI *)(void *))vt[11])(sink); /* Shutdown */
                    ((ULONG (WINAPI *)(void *))vt[2])(sink);
                }
                CHECK(attrs.key_calls >= 2 && attrs.all_guids_on_stack,
                      "mfsinks MFCreateAudioRenderer attr GUIDs on stack (calls=%d ok=%d)",
                      attrs.key_calls, attrs.all_guids_on_stack);
            }
        }
    }
}

/* ==================================================================
 * 6. R1 Review Regression: quartz IMediaSeeking::SetTimeFormat + mfsession GetUnknown/Start
 * ================================================================== */
typedef struct MockSeekFilter MockSeekFilter;
typedef struct { void **vtbl; MockSeekFilter *owner; } SubIface;
struct MockSeekFilter {
    void **vtbl;
    SubIface seek_iface;
    SubIface misc_iface;
    LONG refs;
    int qi_calls;
    int qi_all_on_stack;
    int fmt_calls;
    int fmt_all_on_stack;
};

static HRESULT WINAPI msf_qi(MockSeekFilter *self, const GUID *riid, void **ppv)
{
    self->qi_calls++;
    if (!riid || !ptr_on_current_stack(riid)) self->qi_all_on_stack = 0;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (!riid) return E_INVALIDARG;
    if (memcmp(riid, &G_IID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(riid, &G_IID_IBaseFilter, sizeof(GUID)) == 0) {
        *ppv = self; InterlockedIncrement(&self->refs); return S_OK;
    }
    if (memcmp(riid, &G_IID_IMediaSeeking, sizeof(GUID)) == 0) {
        *ppv = &self->seek_iface; InterlockedIncrement(&self->refs); return S_OK;
    }
    if (memcmp(riid, &G_IID_IAMFilterMiscFlags, sizeof(GUID)) == 0) {
        *ppv = &self->misc_iface; InterlockedIncrement(&self->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msf_addref(MockSeekFilter *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI msf_release(MockSeekFilter *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI msf_join(MockSeekFilter *self, void *g, LPCWSTR n) { (void)self; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI msf_stub(MockSeekFilter *self) { (void)self; return S_OK; }

static HRESULT WINAPI sub_qi(SubIface *s, const GUID *riid, void **ppv) { return msf_qi(s->owner, riid, ppv); }
static ULONG WINAPI sub_addref(SubIface *s) { return msf_addref(s->owner); }
static ULONG WINAPI sub_release(SubIface *s) { return msf_release(s->owner); }
static ULONG WINAPI sub_misc_flags(SubIface *s) { (void)s; return 1; /* AM_FILTER_MISC_FLAGS_IS_RENDERER */ }
static HRESULT WINAPI sub_is_fmt(SubIface *s, const GUID *fmt)
{
    s->owner->fmt_calls++;
    if (!fmt || !ptr_on_current_stack(fmt)) s->owner->fmt_all_on_stack = 0;
    return S_OK;
}
static HRESULT WINAPI sub_set_fmt(SubIface *s, const GUID *fmt)
{
    s->owner->fmt_calls++;
    if (!fmt || !ptr_on_current_stack(fmt)) s->owner->fmt_all_on_stack = 0;
    return S_OK;
}
static HRESULT WINAPI sub_stub(SubIface *s) { (void)s; return E_NOTIMPL; }

static void *kMockSeekFilterVtbl[16];
static void *kMockSeekIfaceVtbl[20];
static void *kMockMiscIfaceVtbl[4];

typedef struct {
    void **vtbl;
    LONG refs;
    void *q;
    int qi_calls;
    int qi_all_on_stack;
    int start_calls;
    int start_fmt_on_stack;
    HANDLE start_ev;
} MockMediaSrc;

static HRESULT WINAPI mms_qi(MockMediaSrc *self, const GUID *riid, void **ppv)
{
    self->qi_calls++;
    if (!riid || !ptr_on_current_stack(riid)) self->qi_all_on_stack = 0;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (riid && (memcmp(riid, &G_IID_IUnknown, sizeof(GUID)) == 0 ||
                 memcmp(riid, &G_IID_IMFMediaSource, sizeof(GUID)) == 0)) {
        *ppv = self; InterlockedIncrement(&self->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mms_addref(MockMediaSrc *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mms_release(MockMediaSrc *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mms_get_ev(MockMediaSrc *self, DWORD fl, void **ev)
{
    void **vt = *(void ***)self->q;
    return ((HRESULT (WINAPI *)(void *, DWORD, void **))vt[3])(self->q, fl, ev);
}
static HRESULT WINAPI mms_begin_ev(MockMediaSrc *self, void *cb, void *st)
{
    void **vt = *(void ***)self->q;
    return ((HRESULT (WINAPI *)(void *, void *, void *))vt[4])(self->q, cb, st);
}
static HRESULT WINAPI mms_end_ev(MockMediaSrc *self, void *res, void **ev)
{
    void **vt = *(void ***)self->q;
    return ((HRESULT (WINAPI *)(void *, void *, void **))vt[5])(self->q, res, ev);
}
static HRESULT WINAPI mms_queue_ev(MockMediaSrc *self, DWORD t, const GUID *ext, HRESULT hr, const void *v)
{
    void **vt = *(void ***)self->q;
    return ((HRESULT (WINAPI *)(void *, DWORD, const GUID *, HRESULT, const void *))vt[6])(self->q, t, ext, hr, v);
}
static HRESULT WINAPI mms_get_chars(MockMediaSrc *self, DWORD *c) { (void)self; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI mms_create_pd(MockMediaSrc *self, void **out) { (void)self; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mms_start(MockMediaSrc *self, void *pd, const GUID *fmt, const void *pos)
{
    (void)pd; (void)pos;
    self->start_calls++;
    if (!fmt || !ptr_on_current_stack(fmt)) self->start_fmt_on_stack = 0;
    if (self->start_ev) SetEvent(self->start_ev);
    return E_FAIL;
}
static HRESULT WINAPI mms_stop(MockMediaSrc *self) { (void)self; return S_OK; }
static HRESULT WINAPI mms_pause(MockMediaSrc *self) { (void)self; return S_OK; }
static HRESULT WINAPI mms_shutdown(MockMediaSrc *self) { (void)self; return S_OK; }

static void *kMockMediaSrcVtbl[13] = {
    (void *)mms_qi, (void *)mms_addref, (void *)mms_release,
    (void *)mms_get_ev, (void *)mms_begin_ev, (void *)mms_end_ev, (void *)mms_queue_ev,
    (void *)mms_get_chars, (void *)mms_create_pd, (void *)mms_start,
    (void *)mms_stop, (void *)mms_pause, (void *)mms_shutdown
};

static void test_quartz_seeking_and_mfsession_start(void)
{
    /* 6a. quartz.cpp: IMediaSeeking::SetTimeFormat(&TIME_FORMAT_MEDIA_TIME) */
    for (int i = 0; i < 16; i++) kMockSeekFilterVtbl[i] = (void *)msf_stub;
    kMockSeekFilterVtbl[0] = (void *)msf_qi;
    kMockSeekFilterVtbl[1] = (void *)msf_addref;
    kMockSeekFilterVtbl[2] = (void *)msf_release;
    kMockSeekFilterVtbl[13] = (void *)msf_join;

    for (int i = 0; i < 20; i++) kMockSeekIfaceVtbl[i] = (void *)sub_stub;
    kMockSeekIfaceVtbl[0] = (void *)sub_qi;
    kMockSeekIfaceVtbl[1] = (void *)sub_addref;
    kMockSeekIfaceVtbl[2] = (void *)sub_release;
    kMockSeekIfaceVtbl[5] = (void *)sub_is_fmt;
    kMockSeekIfaceVtbl[9] = (void *)sub_set_fmt;

    kMockMiscIfaceVtbl[0] = (void *)sub_qi;
    kMockMiscIfaceVtbl[1] = (void *)sub_addref;
    kMockMiscIfaceVtbl[2] = (void *)sub_release;
    kMockMiscIfaceVtbl[3] = (void *)sub_misc_flags;

    void *fg2 = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &G_IID_IFilterGraph2, &fg2);
    CHECK(hr == S_OK && fg2 != NULL, "quartz seek CoCreateInstance(FilterGraph)");
    if (fg2) {
        MockSeekFilter flt;
        memset(&flt, 0, sizeof(flt));
        flt.vtbl = kMockSeekFilterVtbl;
        flt.seek_iface.vtbl = kMockSeekIfaceVtbl;
        flt.seek_iface.owner = &flt;
        flt.misc_iface.vtbl = kMockMiscIfaceVtbl;
        flt.misc_iface.owner = &flt;
        flt.refs = 1;
        flt.qi_all_on_stack = 1;
        flt.fmt_all_on_stack = 1;

        void **fvt = *(void ***)fg2;
        typedef HRESULT (WINAPI *fn_add_flt)(void *, void *, LPCWSTR);
        typedef HRESULT (WINAPI *fn_rem_flt)(void *, void *);
        typedef HRESULT (WINAPI *fn_qi)(void *, const GUID *, void **);
        CHECK(((fn_add_flt)fvt[3])(fg2, &flt, L"guest_rnd") == S_OK, "AddFilter(guest_rnd)");

        void *ms = NULL;
        CHECK(((fn_qi)fvt[0])(fg2, &G_IID_IMediaSeeking, &ms) == S_OK && ms != NULL, "QI(IMediaSeeking)");
        if (ms) {
            void **svt = *(void ***)ms;
            typedef HRESULT (WINAPI *fn_set_tf)(void *, const GUID *);
            hr = ((fn_set_tf)svt[9])(ms, &G_TIME_FORMAT_MEDIA_TIME);
            CHECK(hr == S_OK, "Graph::SetTimeFormat(MEDIA_TIME) hr=0x%08lx", (unsigned long)hr);
            CHECK(flt.qi_calls >= 2 && flt.qi_all_on_stack,
                  "quartz seeking QI iids on stack (calls=%d ok=%d)", flt.qi_calls, flt.qi_all_on_stack);
            CHECK(flt.fmt_calls >= 2 && flt.fmt_all_on_stack,
                  "quartz IsFormatSupported+SetTimeFormat GUIDs on stack (calls=%d ok=%d)",
                  flt.fmt_calls, flt.fmt_all_on_stack);
            ((ULONG (WINAPI *)(void *))svt[2])(ms);
        }
        ((fn_rem_flt)fvt[4])(fg2, &flt);
        ((ULONG (WINAPI *)(void *))fvt[2])(fg2);
    }

    /* 6b. mfsession.cpp: Node::GetUnknown QI + Session::start_sources Start(&null_fmt) */
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    CHECK(hmf && hmfp, "LoadLibrary(mf.dll, mfplat.dll)");
    if (hmf && hmfp) {
        typedef HRESULT (WINAPI *fn_startup)(ULONG, DWORD);
        typedef HRESULT (WINAPI *fn_shutdown)(void);
        typedef HRESULT (WINAPI *fn_create_eq)(void **);
        typedef HRESULT (WINAPI *fn_create_mt)(void **);
        typedef HRESULT (WINAPI *fn_create_sd)(DWORD, DWORD, void **, void **);
        typedef HRESULT (WINAPI *fn_create_pd)(DWORD, void **, void **);
        typedef HRESULT (WINAPI *fn_create_sess)(void *, void **);
        typedef HRESULT (WINAPI *fn_create_topo)(void **);
        typedef HRESULT (WINAPI *fn_create_node)(DWORD, void **);
        typedef HRESULT (WINAPI *fn_create_ar)(void *, void **);

        fn_startup pStartup = (fn_startup)GetProcAddress(hmfp, "MFStartup");
        fn_shutdown pShutdown = (fn_shutdown)GetProcAddress(hmfp, "MFShutdown");
        fn_create_eq pCreateEQ = (fn_create_eq)GetProcAddress(hmfp, "MFCreateEventQueue");
        fn_create_mt pCreateMT = (fn_create_mt)GetProcAddress(hmfp, "MFCreateMediaType");
        fn_create_sd pCreateSD = (fn_create_sd)GetProcAddress(hmfp, "MFCreateStreamDescriptor");
        fn_create_pd pCreatePD = (fn_create_pd)GetProcAddress(hmfp, "MFCreatePresentationDescriptor");
        fn_create_sess pCreateSess = (fn_create_sess)GetProcAddress(hmf, "MFCreateMediaSession");
        fn_create_topo pCreateTopo = (fn_create_topo)GetProcAddress(hmf, "MFCreateTopology");
        fn_create_node pCreateNode = (fn_create_node)GetProcAddress(hmf, "MFCreateTopologyNode");
        fn_create_ar pCreateAR = (fn_create_ar)GetProcAddress(hmf, "MFCreateAudioRenderer");

        if (pStartup && pShutdown && pCreateEQ && pCreateMT && pCreateSD && pCreatePD &&
            pCreateSess && pCreateTopo && pCreateNode && pCreateAR && pStartup(0x00020070u, 0) == S_OK) {
            void *eq = NULL, *mt = NULL, *sd = NULL, *pd = NULL, *sink = NULL, *ss = NULL;
            void *sess = NULL, *topo = NULL, *snode = NULL, *onode = NULL;
            if (pCreateEQ(&eq) == S_OK && pCreateMT(&mt) == S_OK) {
                void **mtvt = *(void ***)mt;
                ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))mtvt[24])(mt, &G_MF_MT_MAJOR_TYPE, &G_MFMediaType_Audio);
                ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))mtvt[24])(mt, &G_MF_MT_SUBTYPE, &G_MFAudioFormat_Float);
                ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))mtvt[21])(mt, &G_MF_MT_AUDIO_NUM_CHANNELS, 2);
                ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))mtvt[21])(mt, &G_MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
                ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))mtvt[21])(mt, &G_MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
                ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))mtvt[21])(mt, &G_MF_MT_AUDIO_BLOCK_ALIGNMENT, 8);
                ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))mtvt[21])(mt, &G_MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 384000);
                if (pCreateSD(0, 1, &mt, &sd) == S_OK && pCreatePD(1, &sd, &pd) == S_OK &&
                    pCreateAR(NULL, &sink) == S_OK && pCreateSess(NULL, &sess) == S_OK &&
                    pCreateTopo(&topo) == S_OK && pCreateNode(1 /* SOURCESTREAM */, &snode) == S_OK &&
                    pCreateNode(0 /* OUTPUT */, &onode) == S_OK) {
                    /* Select stream 0 on PD (slot 35) */
                    ((HRESULT (WINAPI *)(void *, DWORD))(*(void ***)pd)[35])(pd, 0);
                    /* GetStreamSinkByIndex(0) (slot 7) and set its current media type (slot 9 = GetMediaTypeHandler, slot 6 = SetCurrentMediaType) */
                    ((HRESULT (WINAPI *)(void *, DWORD, void **))(*(void ***)sink)[7])(sink, 0, &ss);
                    if (ss) {
                        void *th = NULL;
                        if (((HRESULT (WINAPI *)(void *, void **))(*(void ***)ss)[9])(ss, &th) == S_OK && th) {
                            ((HRESULT (WINAPI *)(void *, void *))(*(void ***)th)[6])(th, mt);
                            ((ULONG (WINAPI *)(void *))(*(void ***)th)[2])(th);
                        }
                    }

                    MockMediaSrc src;
                    memset(&src, 0, sizeof(src));
                    src.vtbl = kMockMediaSrcVtbl;
                    src.refs = 1;
                    src.q = eq;
                    src.qi_all_on_stack = 1;
                    src.start_fmt_on_stack = 1;
                    src.start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

                    void **snvt = *(void ***)snode;
                    void **onvt = *(void ***)onode;
                    void **tvt = *(void ***)topo;
                    void **svt = *(void ***)sess;
                    ((HRESULT (WINAPI *)(void *, const GUID *, void *))snvt[27])(snode, &G_MF_TOPONODE_SOURCE, &src);
                    ((HRESULT (WINAPI *)(void *, const GUID *, void *))snvt[27])(snode, &G_MF_TOPONODE_PRESENTATION_DESCRIPTOR, pd);
                    ((HRESULT (WINAPI *)(void *, const GUID *, void *))snvt[27])(snode, &G_MF_TOPONODE_STREAM_DESCRIPTOR, sd);
                    ((HRESULT (WINAPI *)(void *, void *))onvt[33])(onode, ss); /* SetObject */
                    ((HRESULT (WINAPI *)(void *, void *))tvt[34])(topo, snode); /* AddNode */
                    ((HRESULT (WINAPI *)(void *, void *))tvt[34])(topo, onode); /* AddNode */
                    ((HRESULT (WINAPI *)(void *, DWORD, void *, DWORD))snvt[40])(snode, 0, onode, 0); /* ConnectOutput */

                    hr = ((HRESULT (WINAPI *)(void *, DWORD, void *))svt[7])(sess, 4 /* NORESOLUTION */, topo);
                    CHECK(hr == S_OK, "Session::SetTopology hr=0x%08lx", (unsigned long)hr);
                    /* Wait for MESessionTopologySet so topology is attached before Start */
                    void *ev = NULL;
                    if (((HRESULT (WINAPI *)(void *, DWORD, void **))svt[3])(sess, 0, &ev) == S_OK && ev)
                        ((ULONG (WINAPI *)(void *))(*(void ***)ev)[2])(ev);

                    PROPVARIANT pv;
                    PropVariantInit(&pv);
                    hr = ((HRESULT (WINAPI *)(void *, const GUID *, const PROPVARIANT *))svt[9])(sess, &G_GUID_NULL, &pv);
                    CHECK(hr == S_OK, "Session::Start hr=0x%08lx", (unsigned long)hr);
                    CHECK(WaitForSingleObject(src.start_ev, 3000) == WAIT_OBJECT_0, "MockMediaSrc::Start invoked");
                    CHECK(src.qi_calls >= 1 && src.qi_all_on_stack,
                          "mfsession GetUnknown QI(IID_IMFMediaSource) on stack (calls=%d ok=%d)",
                          src.qi_calls, src.qi_all_on_stack);
                    CHECK(src.start_calls >= 1 && src.start_fmt_on_stack,
                          "mfsession Start(&null_fmt) GUID on stack (calls=%d ok=%d)",
                          src.start_calls, src.start_fmt_on_stack);

                    ((HRESULT (WINAPI *)(void *))svt[13])(sess); /* Shutdown */
                    ((HRESULT (WINAPI *)(void *))(*(void ***)eq)[9])(eq); /* Queue Shutdown */
                    CloseHandle(src.start_ev);
                }
            }
            if (onode) ((ULONG (WINAPI *)(void *))(*(void ***)onode)[2])(onode);
            if (snode) ((ULONG (WINAPI *)(void *))(*(void ***)snode)[2])(snode);
            if (topo) ((ULONG (WINAPI *)(void *))(*(void ***)topo)[2])(topo);
            if (sess) ((ULONG (WINAPI *)(void *))(*(void ***)sess)[2])(sess);
            if (ss) ((ULONG (WINAPI *)(void *))(*(void ***)ss)[2])(ss);
            if (sink) { ((HRESULT (WINAPI *)(void *))(*(void ***)sink)[11])(sink); ((ULONG (WINAPI *)(void *))(*(void ***)sink)[2])(sink); }
            if (pd) ((ULONG (WINAPI *)(void *))(*(void ***)pd)[2])(pd);
            if (sd) ((ULONG (WINAPI *)(void *))(*(void ***)sd)[2])(sd);
            if (mt) ((ULONG (WINAPI *)(void *))(*(void ***)mt)[2])(mt);
            if (eq) ((ULONG (WINAPI *)(void *))(*(void ***)eq)[2])(eq);
            pShutdown();
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    init_mock_mt_vtbl();
    init_mock_unk_vtbl();

    test_dxva2();
    test_mfplat_mfbuffer_mfdxgi();
    test_com_dshow_mf_rest();
    test_quartz_seeking_and_mfsession_start();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H20_S6_RODATA_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H20_S6_RODATA_1440 OK\n");
    return 0;
}
