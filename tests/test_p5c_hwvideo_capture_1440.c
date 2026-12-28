/*
 * Phase 5 Wave 5C dual-arch regression test (test_p5c_hwvideo_capture_1440):
 *  1. Hardware Video Decode/Encode (VA-API / Vulkan Video -> MF / DXVA2):
 *     - IMFDXGIDeviceManager lifecycle + bad-pointer probing
 *     - MF H.264/HEVC/VPx/AV1 decoder & H.264 encoder MF_SA_D3D11_AWARE + MFT_MESSAGE_SET_D3D_MANAGER
 *     - Real H.264 encode -> H.264 decode round-trip (VA-API or FFmpeg software fallback)
 *     - DXVA2CreateDirect3DDeviceManager9 + IDirectXVideoDecoderService / ProcessorService probing
 *  2. Webcam Capture (V4L2 -> MF / DirectShow):
 *     - Headless clean 0-device behavior (default mode) + bad-pointer probing
 *     - Synthetic webcam capture end-to-end (--synth with TITANIA_TEST_HOOKS=1 TITANIA_TEST_WEBCAM=1)
 *  3. Screen Capture (Windows.Graphics.Capture via PipeWire / portal):
 *     - GraphicsCaptureSession::IsSupported, Direct3D11CaptureFramePool (Create/CreateFreeThreaded/
 *       Recreate/TryGetNextFrame/FrameArrived/Close), GraphicsCaptureItem (Interop CreateForMonitor/
 *       CreateForWindow), GraphicsCapturePicker, off-lock FrameArrived callback re-entrancy (--synth)
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <strmif.h>
#include <uuids.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- GUIDs ---- */
static const GUID MY_CLSID_MSH264DecoderMFT   = { 0x62ce7e72, 0x4c71, 0x4d20, { 0xb1,0x5d,0x45,0x28,0x31,0xa8,0x7d,0x9d } };
static const GUID MY_CLSID_MSH265DecoderMFT   = { 0x420a51a3, 0xd605, 0x430c, { 0xb4,0xfc,0x45,0x27,0x4f,0xa6,0xc5,0x62 } };
static const GUID MY_CLSID_MSVPxDecoder       = { 0xe3aaf548, 0xc9a4, 0x4c6e, { 0x23,0x4d,0x5a,0xda,0x37,0x4b,0x00,0x00 } };
static const GUID MY_CLSID_MSAV1Decoder       = { 0x1487312c, 0x84d2, 0x4d30, { 0xa1,0xd4,0x22,0x4d,0x85,0x1f,0x2c,0xf8 } };
static const GUID MY_CLSID_CMSH264EncoderMFT  = { 0x6ca50344, 0x051a, 0x4ded, { 0x97,0x79,0xa4,0x33,0x05,0x16,0x5e,0x35 } };
static const GUID MY_IID_IMFDXGIDeviceManager = { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97,0xa9,0x49,0x46,0x92,0x01,0x4f,0x07 } };
static const GUID MY_IID_ID3D11Device         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82,0x53,0x81,0x9d,0xf9,0xbb,0xf1,0x40 } };
static const GUID MY_MF_SA_D3D11_AWARE        = { 0x206b4fc8, 0xfcf9, 0x4c51, { 0xaf,0xe3,0x97,0x64,0x36,0x9e,0x33,0xa0 } };
static const GUID MY_DEVSOURCE_TYPE           = { 0xc60ac5fe, 0x252a, 0x478f, { 0xa0,0xef,0xbc,0x8f,0xa5,0xf7,0xca,0xd3 } };
static const GUID MY_DEVSOURCE_VIDCAP         = { 0x8ac3587a, 0x4ae7, 0x42d8, { 0x99,0xe0,0x0a,0x60,0x13,0xee,0xf9,0x0f } };
static const GUID MY_DEVSOURCE_FRIENDLY_NAME  = { 0x60d0e559, 0x52f8, 0x4fa2, { 0xbb,0xce,0xac,0xdb,0x34,0xa8,0xec,0x01 } };
static const GUID MY_DEVSOURCE_VIDCAP_SYMLINK = { 0x58f0aad8, 0x22bf, 0x4f8a, { 0xbb,0x3d,0xd2,0xc4,0x97,0x8c,0x6e,0x2f } };

/* WinRT WGC IIDs */
static const GUID MY_IID_IActivationFactory              = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_IID_IClosable                       = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
static const GUID MY_IID_IGraphicsCaptureSession         = { 0x814e42a9, 0xf70f, 0x4ad7, { 0x93,0x9b,0xfd,0xdc,0xc6,0xeb,0x88,0x0d } };
static const GUID MY_IID_IGraphicsCaptureSession2        = { 0x2c39ae40, 0x7d2e, 0x5044, { 0x80,0x4e,0x8b,0x67,0x99,0xd4,0xcf,0x9e } };
static const GUID MY_IID_IGraphicsCaptureSession3        = { 0xf2cdd966, 0x22ae, 0x5ea1, { 0x95,0x96,0x3a,0x28,0x93,0x44,0xc3,0xbe } };
static const GUID MY_IID_IGraphicsCaptureSessionStatics  = { 0x2224a540, 0x5974, 0x49aa, { 0xb2,0x32,0x08,0x82,0x53,0x6f,0x4c,0xb5 } };
static const GUID MY_IID_IDirect3D11CaptureFramePool     = { 0x24eb6d22, 0x1975, 0x422e, { 0x82,0xe7,0x78,0x0d,0xbd,0x8d,0xdf,0x24 } };
static const GUID MY_IID_IDirect3D11CaptureFramePoolStat = { 0x7784056a, 0x67aa, 0x4d53, { 0xae,0x54,0x10,0x88,0xd5,0xa8,0xca,0x21 } };
static const GUID MY_IID_IDirect3D11CaptureFramePoolStat2= { 0x589b103f, 0x6bbc, 0x5df5, { 0xa9,0x91,0x02,0xe2,0x8b,0x3b,0x66,0xd5 } };
static const GUID MY_IID_IGraphicsCaptureItem            = { 0x79c3f95b, 0x31f7, 0x4ec2, { 0xa4,0x64,0x63,0x2e,0xf5,0xd3,0x07,0x60 } };
static const GUID MY_IID_IGraphicsCaptureItemInterop     = { 0x3628e81b, 0x3cac, 0x4c60, { 0xb7,0xf4,0x23,0xce,0x0e,0x0c,0x33,0x56 } };
static const GUID MY_IID_IGraphicsCaptureItemStatics2    = { 0x3b92acc9, 0xe584, 0x5862, { 0xbf,0x5c,0x9c,0x31,0x6c,0x6d,0x2d,0xbb } };
static const GUID MY_IID_IGraphicsCapturePicker          = { 0x5a1711b3, 0xad79, 0x4b4a, { 0x93,0x36,0x13,0x18,0xfd,0xde,0x35,0x39 } };
static const GUID MY_IID_IInitializeWithWindow           = { 0x3e68d4bd, 0x7135, 0x4d10, { 0x80,0x18,0x9f,0xb6,0xd9,0xf3,0x3f,0xa1 } };
static const GUID MY_IID_IDirect3D11CaptureFrame2        = { 0x37869cfa, 0x2b48, 0x5ebf, { 0x9a,0xfb,0xdf,0xfd,0x80,0x5d,0xef,0xdb } };
static const GUID MY_IID_IAsyncOp_GraphicsCaptureItem    = { 0x01ccf2ae, 0x1059, 0x5d57, { 0xa8,0x05,0x0a,0x1d,0xfc,0x54,0xca,0xb9 } };

/* ---- Stand-in COM objects (fake ID3D11Device & IDirect3DDevice9) ---- */
typedef struct { void **vtbl; LONG refs; } FakeObj;
static ULONG WINAPI fake_addref(FakeObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI fake_release(FakeObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }

static HRESULT WINAPI fake_d3d11_qi(FakeObj *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &MY_IID_ID3D11Device)) {
        fake_addref(o); *out = o; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI fake_d3d9_qi(FakeObj *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9)) {
        fake_addref(o); *out = o; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static void *g_d3d11_vtbl[44] = { fake_d3d11_qi, fake_addref, fake_release };
static void *g_d3d9_vtbl[64]  = { fake_d3d9_qi,  fake_addref, fake_release };
static FakeObj g_d3d11 = { g_d3d11_vtbl, 1 };
static FakeObj g_d3d9  = { g_d3d9_vtbl, 1 };

/* ---- Dynamic MF / WinRT function pointers ---- */
typedef HRESULT (WINAPI *fn_MFCreateDXGIDeviceManager)(UINT *, IUnknown **);
typedef HRESULT (WINAPI *fn_MFLockDXGIDeviceManager)(UINT *, IUnknown **);
typedef HRESULT (WINAPI *fn_MFUnlockDXGIDeviceManager)(void);
typedef HRESULT (WINAPI *fn_MFEnumDeviceSources)(IMFAttributes *, IMFActivate ***, UINT32 *);
typedef HRESULT (WINAPI *fn_MFCreateDeviceSource)(IMFAttributes *, IMFMediaSource **);

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CloseDeviceHandle)(void *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(void *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(void *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(void *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(void *, IUnknown *, UINT);
    HRESULT (WINAPI *TestDevice)(void *, HANDLE);
    HRESULT (WINAPI *UnlockDevice)(void *, HANDLE, BOOL);
} MyDxgiMgrVtbl;
typedef struct { MyDxgiMgrVtbl *lpVtbl; } MyDxgiMgr;

static void test_dxgi_manager_and_mfts(void)
{
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    CHECK(hmfplat != NULL);
    fn_MFCreateDXGIDeviceManager pCreate = (fn_MFCreateDXGIDeviceManager)GetProcAddress(hmfplat, "MFCreateDXGIDeviceManager");
    fn_MFLockDXGIDeviceManager   pLock   = (fn_MFLockDXGIDeviceManager)GetProcAddress(hmfplat, "MFLockDXGIDeviceManager");
    fn_MFUnlockDXGIDeviceManager pUnlock = (fn_MFUnlockDXGIDeviceManager)GetProcAddress(hmfplat, "MFUnlockDXGIDeviceManager");
    CHECK(pCreate && pLock && pUnlock);

    UINT tok = 0;
    MyDxgiMgr *mgr = NULL;
    CHECK(pCreate(NULL, (IUnknown **)&mgr) == E_POINTER);
    CHECK(pCreate(&tok, NULL) == E_POINTER);
    CHECK(pCreate((UINT *)0x1234, (IUnknown **)&mgr) == E_POINTER);
    CHECK(pCreate(&tok, (IUnknown **)&mgr) == S_OK && mgr && tok != 0);

    /* Bad-pointer & invalid-arg probing on IMFDXGIDeviceManager */
    CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, NULL) == E_POINTER);
    CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, (HANDLE *)0x1234) == E_POINTER);
    CHECK(mgr->lpVtbl->ResetDevice(mgr, NULL, tok) == E_INVALIDARG);
    CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)0x1234, tok) == E_INVALIDARG);
    CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&g_d3d11, tok + 1) == E_INVALIDARG);

    /* Valid D3D11 ResetDevice + handle open/test/lock/unlock/getservice/close */
    CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&g_d3d11, tok) == S_OK);
    HANDLE hdev = NULL;
    CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &hdev) == S_OK && hdev != NULL);
    CHECK(mgr->lpVtbl->TestDevice(mgr, hdev) == S_OK);

    void *svc = NULL;
    CHECK(mgr->lpVtbl->GetVideoService(mgr, hdev, &MY_IID_ID3D11Device, NULL) == E_POINTER);
    CHECK(mgr->lpVtbl->GetVideoService(mgr, hdev, &MY_IID_ID3D11Device, &svc) == S_OK && svc == &g_d3d11);
    if (svc) IUnknown_Release((IUnknown *)svc);

    void *locked = NULL;
    CHECK(mgr->lpVtbl->LockDevice(mgr, hdev, &MY_IID_ID3D11Device, NULL, FALSE) == E_POINTER);
    CHECK(mgr->lpVtbl->LockDevice(mgr, hdev, &MY_IID_ID3D11Device, &locked, FALSE) == S_OK && locked == &g_d3d11);
    if (locked) IUnknown_Release((IUnknown *)locked);
    CHECK(mgr->lpVtbl->UnlockDevice(mgr, hdev, FALSE) == S_OK);

    /* ResetDevice invalidates previous handle */
    CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&g_d3d11, tok) == S_OK);
    CHECK(mgr->lpVtbl->TestDevice(mgr, hdev) == (HRESULT)0x80041001 /* MF_E_DXGI_NEW_VIDEO_DEVICE */);
    CHECK(mgr->lpVtbl->CloseDeviceHandle(mgr, hdev) == S_OK);

    /* Shared manager lock/unlock */
    IUnknown *smgr = NULL;
    UINT stok = 0;
    CHECK(pLock(&stok, &smgr) == S_OK && smgr && stok != 0);
    if (smgr) IUnknown_Release(smgr);
    CHECK(pUnlock() == S_OK);

    /* Check MF_SA_D3D11_AWARE + MFT_MESSAGE_SET_D3D_MANAGER on H264/HEVC/VPx/AV1 decoders & H264 encoder */
    const GUID *clsids[] = {
        &MY_CLSID_MSH264DecoderMFT,
        &MY_CLSID_MSH265DecoderMFT,
        &MY_CLSID_MSVPxDecoder,
        &MY_CLSID_MSAV1Decoder,
        &MY_CLSID_CMSH264EncoderMFT,
    };
    for (size_t i = 0; i < sizeof(clsids) / sizeof(clsids[0]); i++) {
        IMFTransform *mft = NULL;
        HRESULT hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
        CHECK(hr == S_OK && mft != NULL);
        if (!mft) continue;
        IMFAttributes *attrs = NULL;
        UINT32 aware = 0;
        CHECK(IMFTransform_GetAttributes(mft, &attrs) == S_OK && attrs != NULL);
        if (attrs) {
            CHECK(IMFAttributes_GetUINT32(attrs, &MY_MF_SA_D3D11_AWARE, &aware) == S_OK && aware == 1);
            IMFAttributes_Release(attrs);
        }
        /* Non-manager COM object -> E_NOINTERFACE; valid IMFDXGIDeviceManager -> S_OK; 0 -> S_OK */
        CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)mft) == E_NOINTERFACE);
        CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)mgr) == S_OK);
        CHECK(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_SET_D3D_MANAGER, 0) == S_OK);
        IMFTransform_Release(mft);
    }

    mgr->lpVtbl->Release(mgr);
    CHECK(g_d3d11.refs == 1);
}

/* ---- Real H.264 encode (CMSH264EncoderMFT) -> H.264 decode (MSH264DecoderMFT) round-trip ---- */
static void test_h264_encode_decode_roundtrip(void)
{
    const UINT32 W = 64, H = 64;
    IMFTransform *enc = NULL, *dec = NULL;
    CHECK(CoCreateInstance(&MY_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&enc) == S_OK && enc);
    CHECK(CoCreateInstance(&MY_CLSID_MSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&dec) == S_OK && dec);
    if (!enc || !dec) { if (enc) IMFTransform_Release(enc); if (dec) IMFTransform_Release(dec); return; }

    IMFMediaType *in_mt = NULL, *h264_mt = NULL;
    CHECK(MFCreateMediaType(&in_mt) == S_OK);
    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_SIZE, ((UINT64)W << 32) | H);
    IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);

    CHECK(MFCreateMediaType(&h264_mt) == S_OK);
    IMFMediaType_SetGUID(h264_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(h264_mt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(h264_mt, &MF_MT_FRAME_SIZE, ((UINT64)W << 32) | H);
    IMFMediaType_SetUINT64(h264_mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
    IMFMediaType_SetUINT32(h264_mt, &MF_MT_AVG_BITRATE, 400000);

    CHECK(IMFTransform_SetOutputType(enc, 0, h264_mt, 0) == S_OK);
    CHECK(IMFTransform_SetInputType(enc, 0, in_mt, 0) == S_OK);

    /* Build a 64x64 NV12 gradient frame */
    DWORD nv12_sz = W * H * 3 / 2;
    IMFMediaBuffer *ibuf = NULL;
    IMFSample *isamp = NULL;
    CHECK(MFCreateMemoryBuffer(nv12_sz, &ibuf) == S_OK && ibuf);
    BYTE *p = NULL;
    CHECK(IMFMediaBuffer_Lock(ibuf, &p, NULL, NULL) == S_OK && p);
    for (UINT32 y = 0; y < H; y++)
        for (UINT32 x = 0; x < W; x++)
            p[y * W + x] = (BYTE)(32 + ((x * 2 + y * 2) & 0x7f));
    memset(p + W * H, 128, W * H / 2);
    IMFMediaBuffer_Unlock(ibuf);
    IMFMediaBuffer_SetCurrentLength(ibuf, nv12_sz);
    CHECK(MFCreateSample(&isamp) == S_OK && isamp);
    IMFSample_AddBuffer(isamp, ibuf);
    IMFSample_SetSampleTime(isamp, 1000000);
    IMFSample_SetSampleDuration(isamp, 333333);
    IMFMediaBuffer_Release(ibuf);

    CHECK(IMFTransform_ProcessInput(enc, 0, isamp, 0) == S_OK);
    IMFSample_Release(isamp);

    /* Review regression pin #10: caller buffer too small -> MF_E_BUFFERTOOSMALL must NOT drop the encoded packet! */
    {
        IMFMediaBuffer *tiny_b = NULL;
        IMFSample *tiny_s = NULL;
        CHECK(MFCreateMemoryBuffer(8, &tiny_b) == S_OK && tiny_b);
        CHECK(MFCreateSample(&tiny_s) == S_OK && tiny_s);
        IMFSample_AddBuffer(tiny_s, tiny_b);
        IMFMediaBuffer_Release(tiny_b);
        MFT_OUTPUT_DATA_BUFFER tob = { 0 };
        tob.pSample = tiny_s;
        DWORD tst = 0;
        CHECK(IMFTransform_ProcessOutput(enc, 0, 1, &tob, &tst) == MF_E_BUFFERTOOSMALL);
        IMFSample_Release(tiny_s);
    }

    /* Retry with transform-allocated sample: must still receive the preserved Annex-B keyframe */
    MFT_OUTPUT_DATA_BUFFER ob = { 0 };
    DWORD st = 0;
    HRESULT hr = IMFTransform_ProcessOutput(enc, 0, 1, &ob, &st);
    CHECK(hr == S_OK && ob.pSample != NULL);

    BYTE *enc_bytes = NULL;
    DWORD enc_len = 0;
    IMFMediaBuffer *ebuf = NULL;
    if (ob.pSample) {
        CHECK(IMFSample_ConvertToContiguousBuffer(ob.pSample, &ebuf) == S_OK && ebuf);
        if (ebuf) {
            CHECK(IMFMediaBuffer_Lock(ebuf, &enc_bytes, NULL, &enc_len) == S_OK && enc_bytes);
            /* Real libx264/VA-API output must have Annex-B start code and > 16 bytes (not dummy 6-byte AUD) */
            CHECK(enc_len > 16);
            int has_start = (enc_len >= 4 && enc_bytes[0] == 0 && enc_bytes[1] == 0 &&
                             ((enc_bytes[2] == 0 && enc_bytes[3] == 1) || enc_bytes[2] == 1));
            CHECK(has_start);
            IMFMediaBuffer_Unlock(ebuf);
            IMFMediaBuffer_Release(ebuf);
        }
    }

    /* Decode the encoded H.264 sample with MSH264DecoderMFT */
    if (ob.pSample) {
        CHECK(IMFTransform_SetInputType(dec, 0, h264_mt, 0) == S_OK);
        CHECK(IMFTransform_SetOutputType(dec, 0, in_mt, 0) == S_OK);
        CHECK(IMFTransform_ProcessInput(dec, 0, ob.pSample, 0) == S_OK);
        CHECK(IMFTransform_ProcessMessage(dec, MFT_MESSAGE_COMMAND_DRAIN, 0) == S_OK);

        IMFMediaBuffer *dbuf = NULL;
        IMFSample *dsamp = NULL;
        CHECK(MFCreateMemoryBuffer(W * H * 4, &dbuf) == S_OK);
        CHECK(MFCreateSample(&dsamp) == S_OK);
        IMFSample_AddBuffer(dsamp, dbuf);
        IMFMediaBuffer_Release(dbuf);

        MFT_OUTPUT_DATA_BUFFER dob = { 0 };
        dob.pSample = dsamp;
        hr = IMFTransform_ProcessOutput(dec, 0, 1, &dob, &st);
        if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
            IMFMediaType *avail = NULL;
            CHECK(IMFTransform_GetOutputAvailableType(dec, 0, 0, &avail) == S_OK && avail);
            if (avail) {
                CHECK(IMFTransform_SetOutputType(dec, 0, avail, 0) == S_OK);
                IMFMediaType_Release(avail);
            }
            dob.dwStatus = 0;
            hr = IMFTransform_ProcessOutput(dec, 0, 1, &dob, &st);
        }
        CHECK(hr == S_OK);
        if (hr == S_OK) {
            IMFMediaBuffer *outb = NULL;
            CHECK(IMFSample_ConvertToContiguousBuffer(dsamp, &outb) == S_OK && outb);
            if (outb) {
                BYTE *dp = NULL; DWORD dlen = 0;
                CHECK(IMFMediaBuffer_Lock(outb, &dp, NULL, &dlen) == S_OK && dlen >= nv12_sz);
                /* Check decoded luma is non-zero */
                int nonzero = 0;
                for (DWORD k = 0; k < W * H && k < dlen; k++) if (dp[k]) { nonzero = 1; break; }
                CHECK(nonzero);
                IMFMediaBuffer_Unlock(outb);
                IMFMediaBuffer_Release(outb);
            }
        }
        IMFSample_Release(dsamp);
        IMFSample_Release(ob.pSample);
    }

    /* Review regression pin #13: consecutive odd-dimension (65x65) frames reuse clamped encoder cleanly */
    {
        IMFMediaType *odd_in = NULL, *odd_out = NULL;
        CHECK(MFCreateMediaType(&odd_in) == S_OK && MFCreateMediaType(&odd_out) == S_OK);
        IMFMediaType_SetGUID(odd_in, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(odd_in, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        IMFMediaType_SetUINT64(odd_in, &MF_MT_FRAME_SIZE, ((UINT64)65 << 32) | 65);
        IMFMediaType_SetGUID(odd_out, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(odd_out, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
        IMFMediaType_SetUINT64(odd_out, &MF_MT_FRAME_SIZE, ((UINT64)65 << 32) | 65);
        CHECK(IMFTransform_SetOutputType(enc, 0, odd_out, 0) == S_OK);
        CHECK(IMFTransform_SetInputType(enc, 0, odd_in, 0) == S_OK);
        for (int k = 0; k < 2; k++) {
            IMFMediaBuffer *b = NULL; IMFSample *s = NULL;
            CHECK(MFCreateMemoryBuffer(66 * 66 * 2, &b) == S_OK);
            BYTE *bp = NULL;
            if (IMFMediaBuffer_Lock(b, &bp, NULL, NULL) == S_OK && bp) {
                memset(bp, 64 + k * 20, 64 * 64 * 3 / 2);
                IMFMediaBuffer_Unlock(b);
                IMFMediaBuffer_SetCurrentLength(b, 64 * 64 * 3 / 2);
            }
            CHECK(MFCreateSample(&s) == S_OK);
            IMFSample_AddBuffer(s, b);
            IMFMediaBuffer_Release(b);
            CHECK(IMFTransform_ProcessInput(enc, 0, s, 0) == S_OK);
            IMFSample_Release(s);
            MFT_OUTPUT_DATA_BUFFER o2 = { 0 }; DWORD st2 = 0;
            CHECK(IMFTransform_ProcessOutput(enc, 0, 1, &o2, &st2) == S_OK && o2.pSample != NULL);
            if (o2.pSample) IMFSample_Release(o2.pSample);
        }
        IMFMediaType_Release(odd_in);
        IMFMediaType_Release(odd_out);
    }

    IMFMediaType_Release(in_mt);
    IMFMediaType_Release(h264_mt);
    IMFTransform_Release(enc);
    IMFTransform_Release(dec);
}

/* ---- DXVA2 device manager & decoder/processor service probing ---- */
static void test_dxva2_probing(void)
{
    UINT tok = 0;
    IDirect3DDeviceManager9 *dm = NULL;
    CHECK(DXVA2CreateDirect3DDeviceManager9(NULL, &dm) == E_POINTER);
    CHECK(DXVA2CreateDirect3DDeviceManager9(&tok, NULL) == E_POINTER);
    CHECK(DXVA2CreateDirect3DDeviceManager9((UINT *)0x1234, &dm) == E_POINTER);
    CHECK(DXVA2CreateDirect3DDeviceManager9(&tok, &dm) == S_OK && dm && tok);

    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(dm, (HANDLE *)0x1234) == E_POINTER);
    CHECK(IDirect3DDeviceManager9_ResetDevice(dm, (IDirect3DDevice9 *)0x1234, tok) == E_INVALIDARG);
    CHECK(IDirect3DDeviceManager9_ResetDevice(dm, (IDirect3DDevice9 *)&g_d3d9, tok) == S_OK);

    HANDLE h = NULL;
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(dm, &h) == S_OK && h != NULL);
    IDirectXVideoDecoderService *ds = NULL;
    IDirectXVideoProcessorService *ps = NULL;
    CHECK(IDirect3DDeviceManager9_GetVideoService(dm, h, &IID_IDirectXVideoDecoderService, NULL) == E_POINTER);
    CHECK(IDirect3DDeviceManager9_GetVideoService(dm, h, &IID_IDirectXVideoDecoderService, (void **)&ds) == S_OK && ds);
    CHECK(IDirect3DDeviceManager9_GetVideoService(dm, h, &IID_IDirectXVideoProcessorService, (void **)&ps) == S_OK && ps);

    if (ds) {
        UINT n = 77; GUID *guids = (GUID *)1; D3DFORMAT *fmts = (D3DFORMAT *)1;
        CHECK(IDirectXVideoDecoderService_GetDecoderDeviceGuids(ds, (UINT *)0x1234, &guids) == E_POINTER);
        CHECK(IDirectXVideoDecoderService_GetDecoderDeviceGuids(ds, &n, &guids) == S_OK && n == 0 && guids == NULL);
        CHECK(IDirectXVideoDecoderService_GetDecoderRenderTargets(ds, (const GUID *)0x1234, &n, &fmts) == E_INVALIDARG);
        CHECK(IDirectXVideoDecoderService_GetDecoderRenderTargets(ds, &DXVA2_ModeH264_E, &n, &fmts) == E_INVALIDARG && n == 0 && fmts == NULL);
        IDirectXVideoDecoderService_Release(ds);
    }
    if (ps) {
        DXVA2_VideoDesc vd = { 0 };
        vd.SampleWidth = 640; vd.SampleHeight = 480; vd.Format = (D3DFORMAT)MAKEFOURCC('N','V','1','2');
        UINT n = 0; GUID *guids = NULL;
        CHECK(IDirectXVideoProcessorService_GetVideoProcessorDeviceGuids(ps, &vd, &n, &guids) == S_OK && n == 1 && guids != NULL);
        if (guids) CoTaskMemFree(guids);
        IDirectXVideoProcessorService_Release(ps);
    }

    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(dm, h) == S_OK);
    IDirect3DDeviceManager9_Release(dm);
    CHECK(g_d3d9.refs == 1);
}

/* ---- Webcam capture (MF + DirectShow) ---- */
static void test_webcam_capture(int synth)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL);
    fn_MFEnumDeviceSources pEnum = (fn_MFEnumDeviceSources)GetProcAddress(hmf, "MFEnumDeviceSources");
    fn_MFCreateDeviceSource pCreate = (fn_MFCreateDeviceSource)GetProcAddress(hmf, "MFCreateDeviceSource");
    CHECK(pEnum && pCreate);

    IMFActivate **srcs = NULL;
    UINT32 cnt = 99;
    CHECK(pEnum(NULL, &srcs, &cnt) == E_INVALIDARG);
    CHECK(pEnum((IMFAttributes *)0x1234, &srcs, &cnt) == E_INVALIDARG);
    CHECK(pCreate(NULL, NULL) == E_INVALIDARG);

    IMFAttributes *attrs = NULL;
    CHECK(MFCreateAttributes(&attrs, 2) == S_OK && attrs);
    CHECK(IMFAttributes_SetGUID(attrs, &MY_DEVSOURCE_TYPE, &MY_DEVSOURCE_VIDCAP) == S_OK);
    CHECK(pEnum(attrs, (IMFActivate ***)0x1234, &cnt) == E_POINTER);
    CHECK(pEnum(attrs, &srcs, (UINT32 *)0x1234) == E_POINTER);

    DWORD t0 = GetTickCount();
    CHECK(pEnum(attrs, &srcs, &cnt) == S_OK);
    DWORD elapsed = GetTickCount() - t0;
    CHECK(elapsed < 1000);

    if (!synth) {
        CHECK(cnt == 0 && srcs == NULL);
        IMFMediaSource *ms = (IMFMediaSource *)0x1;
        CHECK(pCreate(attrs, &ms) == (HRESULT)0x80070490 /* E_NOTFOUND */ && ms == NULL);
    } else {
        CHECK(cnt >= 1 && srcs != NULL && srcs[0] != NULL);
        if (cnt >= 1 && srcs && srcs[0]) {
            WCHAR name[128] = { 0 }, sym[256] = { 0 };
            CHECK(IMFActivate_GetString(srcs[0], &MY_DEVSOURCE_FRIENDLY_NAME, name, 128, NULL) == S_OK && name[0] != 0);
            CHECK(IMFActivate_GetString(srcs[0], &MY_DEVSOURCE_VIDCAP_SYMLINK, sym, 256, NULL) == S_OK && sym[0] != 0);

            IMFMediaSource *ms = NULL;
            CHECK(IMFActivate_ActivateObject(srcs[0], &IID_IMFMediaSource, (void **)&ms) == S_OK && ms != NULL);
            if (ms) {
                DWORD caps = 0;
                CHECK(IMFMediaSource_GetCharacteristics(ms, &caps) == S_OK && (caps & 1 /* MFMEDIASOURCE_IS_LIVE */));
                IMFPresentationDescriptor *pd = NULL;
                CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, &pd) == S_OK && pd != NULL);
                if (pd) {
                    PROPVARIANT pos; PropVariantInit(&pos);
                    static const GUID zero_guid = { 0 };
                    CHECK(IMFMediaSource_Start(ms, pd, &zero_guid, &pos) == S_OK);

                    IMFMediaEvent *ev = NULL;
                    MediaEventType mt = 0;
                    IMFMediaStream *stream = NULL;
                    for (int k = 0; k < 4; k++) {
                        if (IMFMediaSource_GetEvent(ms, 0, &ev) < 0 || !ev) break;
                        IMFMediaEvent_GetType(ev, &mt);
                        if (mt == MENewStream) {
                            PROPVARIANT pv; PropVariantInit(&pv);
                            if (IMFMediaEvent_GetValue(ev, &pv) >= 0 && pv.vt == VT_UNKNOWN && pv.punkVal)
                                IUnknown_QueryInterface(pv.punkVal, &IID_IMFMediaStream, (void **)&stream);
                            PropVariantClear(&pv);
                        }
                        IMFMediaEvent_Release(ev);
                        if (mt == MESourceStarted) break;
                    }
                    CHECK(stream != NULL);
                    if (stream) {
                        /* Drain MEStreamStarted */
                        if (IMFMediaStream_GetEvent(stream, 0, &ev) == S_OK && ev) IMFMediaEvent_Release(ev);
                        LONGLONG ts1 = -1, ts2 = -1;
                        for (int f = 0; f < 2; f++) {
                            CHECK(IMFMediaStream_RequestSample(stream, NULL) == S_OK);
                            ev = NULL;
                            CHECK(IMFMediaStream_GetEvent(stream, 0, &ev) == S_OK && ev);
                            if (ev) {
                                IMFMediaEvent_GetType(ev, &mt);
                                CHECK(mt == MEMediaSample);
                                PROPVARIANT pv; PropVariantInit(&pv);
                                CHECK(IMFMediaEvent_GetValue(ev, &pv) == S_OK && pv.vt == VT_UNKNOWN && pv.punkVal);
                                IMFSample *smp = NULL;
                                if (pv.vt == VT_UNKNOWN && pv.punkVal)
                                    IUnknown_QueryInterface(pv.punkVal, &IID_IMFSample, (void **)&smp);
                                PropVariantClear(&pv);
                                CHECK(smp != NULL);
                                if (smp) {
                                    LONGLONG ts = 0;
                                    CHECK(IMFSample_GetSampleTime(smp, &ts) == S_OK);
                                    if (f == 0) ts1 = ts; else ts2 = ts;
                                    IMFMediaBuffer *b = NULL;
                                    CHECK(IMFSample_ConvertToContiguousBuffer(smp, &b) == S_OK && b);
                                    if (b) {
                                        DWORD len = 0;
                                        CHECK(IMFMediaBuffer_GetCurrentLength(b, &len) == S_OK && len == 320u * 240u * 3u / 2u);
                                        IMFMediaBuffer_Release(b);
                                    }
                                    IMFSample_Release(smp);
                                }
                                IMFMediaEvent_Release(ev);
                            }
                        }
                        CHECK(ts2 > ts1);
                        IMFMediaStream_Release(stream);
                    }
                    CHECK(IMFMediaSource_Stop(ms) == S_OK);
                    IMFPresentationDescriptor_Release(pd);
                }
                CHECK(IMFMediaSource_Shutdown(ms) == S_OK);
                IMFMediaSource_Release(ms);
            }
        }
        for (UINT32 i = 0; i < cnt; i++) if (srcs[i]) IMFActivate_Release(srcs[i]);
        CoTaskMemFree(srcs);
    }
    IMFAttributes_Release(attrs);

    /* DirectShow CLSID_VideoInputDeviceCategory */
    ICreateDevEnum *de = NULL;
    CHECK(CoCreateInstance(&CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&de) == S_OK && de);
    if (de) {
        IEnumMoniker *em = NULL;
        CHECK(ICreateDevEnum_CreateClassEnumerator(de, &CLSID_VideoInputDeviceCategory, NULL, 0) == E_POINTER);
        HRESULT hr = ICreateDevEnum_CreateClassEnumerator(de, &CLSID_VideoInputDeviceCategory, &em, 0);
        if (!synth) {
            CHECK(hr == S_FALSE && em == NULL);
        } else {
            CHECK(hr == S_OK && em != NULL);
            if (em) {
                IMoniker *mon = NULL; ULONG got = 0;
                CHECK(IEnumMoniker_Next(em, 1, &mon, &got) == S_OK && got == 1 && mon != NULL);
                if (mon) {
                    IPropertyBag *bag = NULL;
                    CHECK(IMoniker_BindToStorage(mon, NULL, NULL, &IID_IPropertyBag, (void **)&bag) == S_OK && bag != NULL);
                    if (bag) {
                        VARIANT v; VariantInit(&v);
                        CHECK(IPropertyBag_Read(bag, L"FriendlyName", &v, NULL) == S_OK && v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0]);
                        VariantClear(&v);
                        CHECK(IPropertyBag_Read(bag, L"DevicePath", &v, NULL) == S_OK && v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0]);
                        VariantClear(&v);
                        IPropertyBag_Release(bag);
                    }
                    IBaseFilter *flt = NULL;
                    CHECK(IMoniker_BindToObject(mon, NULL, NULL, &IID_IBaseFilter, (void **)&flt) == S_OK && flt != NULL);
                    if (flt) IBaseFilter_Release(flt);
                    IMoniker_Release(mon);
                }
                IEnumMoniker_Release(em);
            }
        }
        ICreateDevEnum_Release(de);
    }
}

/* ---- Windows.Graphics.Capture (WinRT ABI + off-lock FrameArrived) ---- */
typedef void *MY_HSTRING;
typedef struct { int32_t Width; int32_t Height; } MySizeInt32;
typedef struct { int64_t Duration; } MyTimeSpan;
typedef struct { int64_t value; } MyEventToken;
typedef struct { int32_t Width, Height, Format, SampleCount, SampleQuality; } MySurfaceDesc;

typedef HRESULT (WINAPI *fn_RoInitialize)(int);
typedef void    (WINAPI *fn_RoUninitialize)(void);
typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, MY_HSTRING *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(MY_HSTRING);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(MY_HSTRING, REFIID, void **);
typedef HRESULT (WINAPI *fn_RoActivateInstance)(MY_HSTRING, void **);

/* Minimal WinRT vtable wrappers */
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *IsSupported)(void *, uint8_t *);
} WgcSessStatVtbl;
typedef struct { WgcSessStatVtbl *v; } WgcSessStat;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Close)(void *);
} WgcClosableVtbl;
typedef struct { WgcClosableVtbl *v; } WgcClosable;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateForWindow)(void *, HWND, REFIID, void **);
    HRESULT (WINAPI *CreateForMonitor)(void *, HMONITOR, REFIID, void **);
} WgcInteropVtbl;
typedef struct { WgcInteropVtbl *v; } WgcInterop;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_DisplayName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *get_Size)(void *, MySizeInt32 *);
    HRESULT (WINAPI *add_Closed)(void *, IUnknown *, MyEventToken *);
    HRESULT (WINAPI *remove_Closed)(void *, MyEventToken);
} WgcItemVtbl;
typedef struct { WgcItemVtbl *v; } WgcItem;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Description)(void *, MySurfaceDesc *);
} WgcSurfVtbl;
typedef struct { WgcSurfVtbl *v; } WgcSurf;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Surface)(void *, WgcSurf **);
    HRESULT (WINAPI *get_SystemRelativeTime)(void *, MyTimeSpan *);
    HRESULT (WINAPI *get_ContentSize)(void *, MySizeInt32 *);
} WgcFrameVtbl;
typedef struct { WgcFrameVtbl *v; } WgcFrame;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *StartCapture)(void *);
} WgcSessVtbl;
typedef struct { WgcSessVtbl *v; } WgcSess;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Bool)(void *, uint8_t *);
    HRESULT (WINAPI *put_Bool)(void *, uint8_t);
} WgcSessBoolVtbl;
typedef struct { WgcSessBoolVtbl *v; } WgcSessBool;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Recreate)(void *, void *, int32_t, int32_t, MySizeInt32);
    HRESULT (WINAPI *TryGetNextFrame)(void *, WgcFrame **);
    HRESULT (WINAPI *add_FrameArrived)(void *, IUnknown *, MyEventToken *);
    HRESULT (WINAPI *remove_FrameArrived)(void *, MyEventToken);
    HRESULT (WINAPI *CreateCaptureSession)(void *, WgcItem *, WgcSess **);
    HRESULT (WINAPI *get_DispatcherQueue)(void *, void **);
} WgcPoolVtbl;
typedef struct { WgcPoolVtbl *v; } WgcPool;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Create)(void *, void *, int32_t, int32_t, MySizeInt32, WgcPool **);
} WgcPoolStatVtbl;
typedef struct { WgcPoolStatVtbl *v; } WgcPoolStat;

/* FrameArrived handler verifying off-lock delivery by calling TryGetNextFrame re-entrantly */
typedef struct {
    void **vtbl;
    LONG refs;
    int calls;
    int got_frame;
    MySizeInt32 got_size;
    int64_t got_ts;
    DWORD invoke_tid;
    HANDLE done_ev;
} FrameArrivedHandler;

static HRESULT WINAPI fah_qi(FrameArrivedHandler *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fah_addref(FrameArrivedHandler *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI fah_release(FrameArrivedHandler *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI fah_invoke(FrameArrivedHandler *o, WgcPool *sender, void *args)
{
    (void)args;
    o->invoke_tid = GetCurrentThreadId();
    o->calls++;
    if (sender) {
        WgcFrame *fr = NULL;
        if (sender->v->TryGetNextFrame(sender, &fr) == S_OK && fr) {
            o->got_frame = 1;
            MyTimeSpan ts = { 0 };
            fr->v->get_ContentSize(fr, &o->got_size);
            fr->v->get_SystemRelativeTime(fr, &ts);
            o->got_ts = ts.Duration;
            WgcSurf *sf = NULL;
            if (fr->v->get_Surface(fr, &sf) == S_OK && sf) {
                MySurfaceDesc sd = { 0 };
                CHECK(sf->v->get_Description(sf, &sd) == S_OK && sd.Width == o->got_size.Width && sd.Height == o->got_size.Height);
                /* Review regression pin #14: closing surface returns RO_E_CLOSED on subsequent get_Description */
                WgcClosable *scl = NULL;
                if (sf->v->QI(sf, &MY_IID_IClosable, (void **)&scl) == S_OK && scl) {
                    CHECK(scl->v->Close(scl) == S_OK);
                    scl->v->Release(scl);
                    CHECK(sf->v->get_Description(sf, &sd) == (HRESULT)0x80000013);
                }
                sf->v->Release(sf);
            }
            /* IDirect3D11CaptureFrame2::get_DirtyRegions + get_DirtyRegionMode (exact SDK UUIDv5 + RO_E_CLOSED) */
            {
                typedef struct { int32_t X, Y, Width, Height; } MyRectInt32;
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
                    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                    HRESULT (WINAPI *get_Current)(void *, MyRectInt32 *);
                    HRESULT (WINAPI *get_HasCurrent)(void *, uint8_t *);
                    HRESULT (WINAPI *MoveNext)(void *, uint8_t *);
                    HRESULT (WINAPI *GetMany)(void *, uint32_t, MyRectInt32 *, uint32_t *);
                } RectItorVtbl;
                typedef struct { RectItorVtbl *v; } RectItor;
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
                    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                    HRESULT (WINAPI *First)(void *, RectItor **);
                } RectIterVtbl;
                typedef struct { RectIterVtbl *v; } RectIter;
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
                    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                    HRESULT (WINAPI *GetAt)(void *, uint32_t, MyRectInt32 *);
                    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
                    HRESULT (WINAPI *IndexOf)(void *, MyRectInt32, uint32_t *, uint8_t *);
                    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, MyRectInt32 *, uint32_t *);
                } RectVecViewVtbl;
                typedef struct { RectVecViewVtbl *v; } RectVecView;
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
                    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                    HRESULT (WINAPI *get_DirtyRegions)(void *, void **);
                    HRESULT (WINAPI *get_DirtyRegionMode)(void *, int32_t *);
                } WgcFrame2Vtbl;
                typedef struct { WgcFrame2Vtbl *v; } WgcFrame2;
                static const GUID IID_IVecView_Rect32 = { 0x4f5e243f, 0x3812, 0x5200, { 0xb7,0x0c,0x30,0xdc,0xfc,0x61,0x71,0x7b } };
                static const GUID IID_IIter_Rect32    = { 0xd6222360, 0xb82e, 0x5eed, { 0x9e,0xab,0x2e,0x27,0x5b,0x36,0xe4,0x7e } };
                static const GUID IID_IItor_Rect32    = { 0x1abdf3f6, 0x23f1, 0x55ad, { 0xba,0xbd,0xf4,0xcd,0x90,0x84,0x06,0xe7 } };
                WgcFrame2 *f2 = NULL;
                if (fr->v->QI(fr, &MY_IID_IDirect3D11CaptureFrame2, (void **)&f2) == S_OK && f2) {
                    int32_t mode = -1;
                    CHECK(f2->v->get_DirtyRegionMode(f2, NULL) == E_POINTER);
                    CHECK(f2->v->get_DirtyRegionMode(f2, &mode) == S_OK && mode == 0);
                    CHECK(f2->v->get_DirtyRegions(f2, NULL) == E_POINTER);
                    IUnknown *dr = NULL;
                    CHECK(f2->v->get_DirtyRegions(f2, (void **)&dr) == S_OK && dr != NULL);
                    if (dr) {
                        RectVecView *vv = NULL;
                        CHECK(IUnknown_QueryInterface(dr, &IID_IVecView_Rect32, (void **)&vv) == S_OK && vv != NULL);
                        if (vv) {
                            uint32_t cnt = 0, idx = 99, got = 99;
                            uint8_t found = 99;
                            MyRectInt32 r = { -1, -1, -1, -1 };
                            CHECK(vv->v->get_Size(vv, &cnt) == S_OK && cnt == 1);
                            CHECK(vv->v->GetAt(vv, 0, &r) == S_OK && r.X == 0 && r.Y == 0 && r.Width == o->got_size.Width && r.Height == o->got_size.Height);
                            CHECK(vv->v->GetAt(vv, 1, &r) == (HRESULT)0x8000000B /* E_BOUNDS */ && r.Width == 0 && r.Height == 0);
                            MyRectInt32 want = { 0, 0, o->got_size.Width, o->got_size.Height };
                            MyRectInt32 miss = { 1, 0, o->got_size.Width, o->got_size.Height };
                            CHECK(vv->v->IndexOf(vv, want, &idx, &found) == S_OK && found == 1 && idx == 0);
                            CHECK(vv->v->IndexOf(vv, miss, &idx, &found) == S_OK && found == 0);
                            MyRectInt32 many[2] = { { 7, 7, 7, 7 }, { 9, 9, 9, 9 } };
                            CHECK(vv->v->GetMany(vv, 0, 1, NULL, &got) == E_POINTER);
                            CHECK(vv->v->GetMany(vv, 0, 0x40000000u, many, &got) == E_POINTER);
                            CHECK(vv->v->GetMany(vv, 0, 2, many, &got) == S_OK && got == 1 &&
                                  many[0].Width == o->got_size.Width && many[0].Height == o->got_size.Height &&
                                  many[1].Width == 0 && many[1].Height == 0);
                            vv->v->Release(vv);
                        }
                        RectIter *ib = NULL;
                        CHECK(IUnknown_QueryInterface(dr, &IID_IIter_Rect32, (void **)&ib) == S_OK && ib != NULL);
                        if (ib) {
                            RectItor *it = NULL;
                            CHECK(ib->v->First(ib, &it) == S_OK && it != NULL);
                            if (it) {
                                RectItor *it2 = NULL;
                                CHECK(it->v->QI(it, &IID_IItor_Rect32, (void **)&it2) == S_OK && it2 != NULL);
                                if (it2) it2->v->Release(it2);
                                uint8_t has = 0;
                                MyRectInt32 cur = { -1, -1, -1, -1 };
                                CHECK(it->v->get_HasCurrent(it, &has) == S_OK && has == 1);
                                CHECK(it->v->get_Current(it, &cur) == S_OK && cur.X == 0 && cur.Y == 0 && cur.Width == o->got_size.Width && cur.Height == o->got_size.Height);
                                CHECK(it->v->MoveNext(it, &has) == S_OK && has == 0);
                                CHECK(it->v->get_HasCurrent(it, &has) == S_OK && has == 0);
                                CHECK(it->v->get_Current(it, &cur) == (HRESULT)0x8000000B && cur.Width == 0 && cur.Height == 0);
                                it->v->Release(it);
                            }
                            it = NULL;
                            CHECK(ib->v->First(ib, &it) == S_OK && it != NULL);
                            if (it) {
                                uint32_t got = 99;
                                uint8_t has = 0;
                                MyRectInt32 many[2] = { { 7, 7, 7, 7 }, { 9, 9, 9, 9 } };
                                CHECK(it->v->GetMany(it, 0, NULL, &got) == S_OK && got == 0);
                                CHECK(it->v->get_HasCurrent(it, &has) == S_OK && has == 1);
                                CHECK(it->v->GetMany(it, 1, NULL, &got) == E_POINTER);
                                CHECK(it->v->GetMany(it, 2, many, &got) == S_OK && got == 1 &&
                                      many[0].Width == o->got_size.Width && many[1].Width == 0);
                                CHECK(it->v->GetMany(it, 2, many, &got) == S_OK && got == 0 && many[0].Width == 0);
                                it->v->Release(it);
                            }
                            ib->v->Release(ib);
                        }
                        IUnknown_Release(dr);
                    }
                    f2->v->Release(f2);
                }
            }
            WgcClosable *cl = NULL;
            if (fr->v->QI(fr, &MY_IID_IClosable, (void **)&cl) == S_OK && cl) {
                CHECK(cl->v->Close(cl) == S_OK);
                cl->v->Release(cl);
            }
            /* Closed frame returns RO_E_CLOSED (0x80000013) on all Frame / Frame2 properties */
            MySizeInt32 dummy = { 0, 0 };
            CHECK(fr->v->get_ContentSize(fr, &dummy) == (HRESULT)0x80000013);
            {
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
                    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                    HRESULT (WINAPI *get_DirtyRegions)(void *, void **);
                    HRESULT (WINAPI *get_DirtyRegionMode)(void *, int32_t *);
                } WgcFrame2ClosedVtbl;
                typedef struct { WgcFrame2ClosedVtbl *v; } WgcFrame2Closed;
                WgcFrame2Closed *f2c = NULL;
                if (fr->v->QI(fr, &MY_IID_IDirect3D11CaptureFrame2, (void **)&f2c) == S_OK && f2c) {
                    void *dr_c = (void *)0x1;
                    int32_t mode_c = 7;
                    CHECK(f2c->v->get_DirtyRegions(f2c, &dr_c) == (HRESULT)0x80000013 && dr_c == NULL);
                    CHECK(f2c->v->get_DirtyRegionMode(f2c, &mode_c) == (HRESULT)0x80000013);
                    f2c->v->Release(f2c);
                }
            }
            fr->v->Release(fr);
        }
    }
    if (o->done_ev) SetEvent(o->done_ev);
    return S_OK;
}
static void *g_fah_vtbl[4] = { fah_qi, fah_addref, fah_release, fah_invoke };

/* Re-review regression pin #1: reentrant remove_FrameArrived + Close + final Release inside FrameArrived on dispatcher thread */
typedef struct {
    void **vtbl;
    LONG refs;
    MyEventToken tok;
    HANDLE go_ev;
    HANDLE done_ev;
    int ran;
    HRESULT rm_hr;
    HRESULT close_hr;
    DWORD close_ms;
    DWORD invoke_tid;
} ReentrantCloseHandler;

static HRESULT WINAPI rch_invoke(ReentrantCloseHandler *o, WgcPool *sender, void *args)
{
    (void)args;
    o->invoke_tid = GetCurrentThreadId();
    if (o->go_ev) WaitForSingleObject(o->go_ev, 2000);
    if (sender) {
        o->rm_hr = sender->v->remove_FrameArrived(sender, o->tok);
        WgcClosable *cl = NULL;
        DWORD t0 = GetTickCount();
        if (sender->v->QI(sender, &MY_IID_IClosable, (void **)&cl) == S_OK && cl) {
            o->close_hr = cl->v->Close(cl);
            cl->v->Release(cl);
        }
        o->close_ms = GetTickCount() - t0;
        /* Drop guest's sole remaining ref from inside the dispatcher callback */
        sender->v->Release(sender);
    }
    o->ran = 1;
    if (o->done_ev) SetEvent(o->done_ev);
    return S_OK;
}
static void *g_rch_vtbl[4] = { fah_qi, fah_addref, fah_release, rch_invoke };

/* Review regression pin #7: custom guest IGraphicsCaptureItem returning huge dimensions */
static HRESULT WINAPI huge_item_qi(FakeObj *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &MY_IID_IGraphicsCaptureItem)) {
        fake_addref(o); *out = o; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI huge_item_stub(void *o, ...) { (void)o; return E_NOTIMPL; }
static HRESULT WINAPI huge_item_get_size(FakeObj *o, MySizeInt32 *sz)
{
    (void)o;
    if (!sz) return E_POINTER;
    sz->Width = 0x40000;
    sz->Height = 0x40000;
    return S_OK;
}
static void *g_huge_item_vtbl[10] = {
    huge_item_qi, fake_addref, fake_release,
    huge_item_stub, huge_item_stub, huge_item_stub,
    huge_item_stub, huge_item_get_size, huge_item_stub, huge_item_stub
};

static void test_wgc_screen_capture(int synth)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL);
    fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(hcb, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)GetProcAddress(hcb, "RoUninitialize");
    fn_WindowsCreateString pWcs = (fn_WindowsCreateString)GetProcAddress(hcb, "WindowsCreateString");
    fn_WindowsDeleteString pWds = (fn_WindowsDeleteString)GetProcAddress(hcb, "WindowsDeleteString");
    fn_RoGetActivationFactory pRoFactory = (fn_RoGetActivationFactory)GetProcAddress(hcb, "RoGetActivationFactory");
    fn_RoActivateInstance pRoInst = (fn_RoActivateInstance)GetProcAddress(hcb, "RoActivateInstance");
    CHECK(pRoInit && pRoUninit && pWcs && pWds && pRoFactory && pRoInst);

    HRESULT rhr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    CHECK(rhr == S_OK || rhr == S_FALSE || rhr == RPC_E_CHANGED_MODE);

    /* 1. GraphicsCaptureSession::IsSupported */
    MY_HSTRING hs = NULL;
    WgcSessStat *sstat = NULL;
    const WCHAR *s_sess = L"Windows.Graphics.Capture.GraphicsCaptureSession";
    CHECK(pWcs(s_sess, (UINT32)wcslen(s_sess), &hs) == S_OK);
    CHECK(pRoFactory(hs, &MY_IID_IGraphicsCaptureSessionStatics, (void **)&sstat) == S_OK && sstat);
    pWds(hs);
    if (sstat) {
        uint8_t sup = 0;
        CHECK(sstat->v->IsSupported(sstat, NULL) == E_POINTER);
        CHECK(sstat->v->IsSupported(sstat, (uint8_t *)0x1234) == E_POINTER);
        CHECK(sstat->v->IsSupported(sstat, &sup) == S_OK && sup == 1);
        sstat->v->Release(sstat);
    }

    /* 2. GraphicsCaptureItem via IGraphicsCaptureItemInterop::CreateForMonitor */
    const WCHAR *s_item = L"Windows.Graphics.Capture.GraphicsCaptureItem";
    CHECK(pWcs(s_item, (UINT32)wcslen(s_item), &hs) == S_OK);
    WgcInterop *interop = NULL;
    CHECK(pRoFactory(hs, &MY_IID_IGraphicsCaptureItemInterop, (void **)&interop) == S_OK && interop);
    pWds(hs);

    POINT pt = { 0, 0 };
    HMONITOR hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hmon != NULL);

    WgcItem *item = NULL;
    if (interop) {
        CHECK(interop->v->CreateForMonitor(interop, NULL, &MY_IID_IGraphicsCaptureItem, (void **)&item) == E_INVALIDARG);
        CHECK(interop->v->CreateForMonitor(interop, hmon, &MY_IID_IGraphicsCaptureItem, NULL) == E_POINTER);
        CHECK(interop->v->CreateForMonitor(interop, hmon, &MY_IID_IGraphicsCaptureItem, (void **)&item) == S_OK && item);
        interop->v->Release(interop);
    }
    MySizeInt32 item_sz = { 0, 0 };
    if (item) {
        MY_HSTRING dn = NULL;
        CHECK(item->v->get_DisplayName(item, &dn) == S_OK && dn != NULL);
        if (dn) pWds(dn);
        CHECK(item->v->get_Size(item, NULL) == E_POINTER);
        CHECK(item->v->get_Size(item, &item_sz) == S_OK && item_sz.Width > 0 && item_sz.Height > 0);
    }

    /* 3. Direct3D11CaptureFramePool::CreateFreeThreaded -> Recreate -> CreateCaptureSession -> StartCapture -> Close */
    const WCHAR *s_pool = L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    CHECK(pWcs(s_pool, (UINT32)wcslen(s_pool), &hs) == S_OK);
    WgcPoolStat *pstat2 = NULL;
    CHECK(pRoFactory(hs, &MY_IID_IDirect3D11CaptureFramePoolStat2, (void **)&pstat2) == S_OK && pstat2);
    pWds(hs);

    WgcPool *pool = NULL;
    if (pstat2) {
        MySizeInt32 bad_sz  = { 0, 100 };
        MySizeInt32 huge_sz = { 0x40000, 0x40000 };
        MySizeInt32 ok_sz   = { 320, 240 };
        CHECK(pstat2->v->Create(pstat2, NULL, 87, 0, ok_sz, &pool) == E_INVALIDARG);
        CHECK(pstat2->v->Create(pstat2, NULL, 87, 2, bad_sz, &pool) == E_INVALIDARG);
        /* Review regression pin #7: huge dimensions rejected cleanly without integer wrap / OOM */
        CHECK(pstat2->v->Create(pstat2, NULL, 87, 2, huge_sz, &pool) == E_INVALIDARG);
        CHECK(pstat2->v->Create(pstat2, NULL, 87, 2, ok_sz, NULL) == E_POINTER);
        CHECK(pstat2->v->Create(pstat2, NULL, 87, 2, ok_sz, &pool) == S_OK && pool);
        pstat2->v->Release(pstat2);
    }

    if (pool && item) {
        MySizeInt32 sz2 = { 640, 480 };
        CHECK(pool->v->Recreate(pool, NULL, 87, 3, sz2) == S_OK);
        WgcFrame *empty_fr = (WgcFrame *)0x1;
        CHECK(pool->v->TryGetNextFrame(pool, NULL) == E_POINTER);
        CHECK(pool->v->TryGetNextFrame(pool, &empty_fr) == S_OK && empty_fr == NULL);

        HANDLE fah_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(fah_ev != NULL);
        FrameArrivedHandler fah = { g_fah_vtbl, 1, 0, 0, { 0, 0 }, 0, 0, fah_ev };
        MyEventToken tok = { 0 };
        CHECK(pool->v->add_FrameArrived(pool, (IUnknown *)&fah, NULL) == E_POINTER);
        CHECK(pool->v->add_FrameArrived(pool, (IUnknown *)0x1234, &tok) == E_INVALIDARG);
        CHECK(pool->v->add_FrameArrived(pool, (IUnknown *)&fah, &tok) == S_OK && tok.value != 0);

        WgcSess *sess = NULL;
        CHECK(pool->v->CreateCaptureSession(pool, NULL, &sess) == E_INVALIDARG);
        CHECK(pool->v->CreateCaptureSession(pool, item, NULL) == E_POINTER);
        CHECK(pool->v->CreateCaptureSession(pool, item, &sess) == S_OK && sess);
        if (sess) {
            WgcSessBool *s2 = NULL, *s3 = NULL;
            uint8_t b = 0;
            CHECK(sess->v->QI(sess, &MY_IID_IGraphicsCaptureSession2, (void **)&s2) == S_OK && s2);
            if (s2) {
                CHECK(s2->v->get_Bool(s2, &b) == S_OK && b == 1);
                CHECK(s2->v->put_Bool(s2, 0) == S_OK);
                CHECK(s2->v->get_Bool(s2, &b) == S_OK && b == 0);
                s2->v->Release(s2);
            }
            CHECK(sess->v->QI(sess, &MY_IID_IGraphicsCaptureSession3, (void **)&s3) == S_OK && s3);
            if (s3) {
                CHECK(s3->v->get_Bool(s3, &b) == S_OK && b == 1);
                CHECK(s3->v->put_Bool(s3, 0) == S_OK);
                CHECK(s3->v->get_Bool(s3, &b) == S_OK && b == 0);
                s3->v->Release(s3);
            }

            DWORD t0 = GetTickCount();
            CHECK(sess->v->StartCapture(sess) == S_OK);
            CHECK((GetTickCount() - t0) < 1000);

            if (synth) {
                CHECK(WaitForSingleObject(fah_ev, 2000) == WAIT_OBJECT_0);
                CHECK(fah.calls == 1 && fah.got_frame == 1);
                CHECK(fah.invoke_tid != 0 && fah.invoke_tid != GetCurrentThreadId());
                CHECK(fah.got_size.Width == item_sz.Width && fah.got_size.Height == item_sz.Height);
                CHECK(fah.got_ts > 0);
            } else {
                CHECK(fah.calls == 0);
            }

            WgcClosable *scl = NULL;
            CHECK(sess->v->QI(sess, &MY_IID_IClosable, (void **)&scl) == S_OK && scl);
            if (scl) { CHECK(scl->v->Close(scl) == S_OK); scl->v->Release(scl); }
            CHECK(sess->v->StartCapture(sess) == (HRESULT)0x80000013 /* RO_E_CLOSED */);
            sess->v->Release(sess);
        }

        CHECK(pool->v->remove_FrameArrived(pool, tok) == S_OK);
        for (int wi = 0; wi < 200 && InterlockedCompareExchange(&fah.refs, 1, 1) > 1; wi++) Sleep(5);
        if (fah_ev) CloseHandle(fah_ev);
        CHECK(fah.refs == 1);

        /* Review regression pin #7: huge guest IGraphicsCaptureItem::get_Size must be clamped/ignored without OOM/wrap */
        {
            FakeObj huge_item = { g_huge_item_vtbl, 1 };
            WgcSess *hsess = NULL;
            CHECK(pool->v->CreateCaptureSession(pool, (WgcItem *)&huge_item, &hsess) == S_OK && hsess);
            if (hsess) {
                CHECK(hsess->v->StartCapture(hsess) == S_OK);
                WgcClosable *hcl = NULL;
                if (hsess->v->QI(hsess, &MY_IID_IClosable, (void **)&hcl) == S_OK && hcl) {
                    CHECK(hcl->v->Close(hcl) == S_OK);
                    hcl->v->Release(hcl);
                }
                hsess->v->Release(hsess);
            }
            CHECK(huge_item.refs == 1);
            /* Drain any synthetic frame produced for huge_item */
            WgcFrame *dfr = NULL;
            if (pool->v->TryGetNextFrame(pool, &dfr) == S_OK && dfr) {
                MySizeInt32 dsz = { 0, 0 };
                CHECK(dfr->v->get_ContentSize(dfr, &dsz) == S_OK && dsz.Width <= 7680 && dsz.Height <= 4320);
                dfr->v->Release(dfr);
            }
        }

        WgcClosable *pcl = NULL;
        CHECK(pool->v->QI(pool, &MY_IID_IClosable, (void **)&pcl) == S_OK && pcl);
        if (pcl) { CHECK(pcl->v->Close(pcl) == S_OK); pcl->v->Release(pcl); }
        CHECK(pool->v->TryGetNextFrame(pool, &empty_fr) == (HRESULT)0x80000013 /* RO_E_CLOSED */);
    }
    if (pool) pool->v->Release(pool);

    /* Re-review regression pin #1: reentrant remove_FrameArrived + Close + final Release inside dispatcher FrameArrived */
    if (synth && item) {
        WgcPoolStat *pstat_r = NULL;
        CHECK(pWcs(s_pool, (UINT32)wcslen(s_pool), &hs) == S_OK);
        CHECK(pRoFactory(hs, &MY_IID_IDirect3D11CaptureFramePoolStat2, (void **)&pstat_r) == S_OK && pstat_r);
        pWds(hs);
        if (pstat_r) {
            MySizeInt32 ok_sz = { 160, 120 };
            WgcPool *pool2 = NULL;
            CHECK(pstat_r->v->Create(pstat_r, NULL, 87, 2, ok_sz, &pool2) == S_OK && pool2);
            if (pool2) {
                HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                ReentrantCloseHandler rch = { g_rch_vtbl, 1, { 0 }, go_ev, done_ev, 0, E_FAIL, E_FAIL, 99999, 0 };
                CHECK(pool2->v->add_FrameArrived(pool2, (IUnknown *)&rch, &rch.tok) == S_OK && rch.tok.value != 0);
                WgcSess *sess2 = NULL;
                CHECK(pool2->v->CreateCaptureSession(pool2, item, &sess2) == S_OK && sess2);
                if (sess2) {
                    CHECK(sess2->v->StartCapture(sess2) == S_OK);
                    WgcClosable *scl2 = NULL;
                    if (sess2->v->QI(sess2, &MY_IID_IClosable, (void **)&scl2) == S_OK && scl2) {
                        CHECK(scl2->v->Close(scl2) == S_OK);
                        scl2->v->Release(scl2);
                    }
                    sess2->v->Release(sess2);
                }
                /* Now pool2 has only the guest ref + dispatcher's try_grab() ref; let callback run Close+Release */
                SetEvent(go_ev);
                DWORD t0 = GetTickCount();
                CHECK(WaitForSingleObject(done_ev, 2000) == WAIT_OBJECT_0);
                CHECK((GetTickCount() - t0) < 1000);
                CHECK(rch.ran == 1 && rch.rm_hr == S_OK && rch.close_hr == S_OK && rch.close_ms < 1000);
                CHECK(rch.invoke_tid != 0 && rch.invoke_tid != GetCurrentThreadId());
                for (int wi = 0; wi < 200 && InterlockedCompareExchange(&rch.refs, 1, 1) > 1; wi++) Sleep(5);
                CHECK(rch.refs == 1);
                CloseHandle(go_ev);
                CloseHandle(done_ev);
            }
            /* Also test Release() without Close() while dispatcher is parked sleeping on dispatch_cv_ */
            WgcPool *pool3 = NULL;
            CHECK(pstat_r->v->Create(pstat_r, NULL, 87, 2, ok_sz, &pool3) == S_OK && pool3);
            if (pool3) {
                WgcSess *sess3 = NULL;
                CHECK(pool3->v->CreateCaptureSession(pool3, item, &sess3) == S_OK && sess3);
                if (sess3) {
                    CHECK(sess3->v->StartCapture(sess3) == S_OK);
                    sess3->v->Release(sess3);
                }
                DWORD t0 = GetTickCount();
                pool3->v->Release(pool3);
                CHECK((GetTickCount() - t0) < 1000);
            }
            pstat_r->v->Release(pstat_r);
        }
    }
    if (item) item->v->Release(item);

    /* 4. GraphicsCapturePicker activation */
    const WCHAR *s_pick = L"Windows.Graphics.Capture.GraphicsCapturePicker";
    CHECK(pWcs(s_pick, (UINT32)wcslen(s_pick), &hs) == S_OK);
    IUnknown *picker = NULL;
    CHECK(pRoInst(hs, (void **)&picker) == S_OK && picker != NULL);
    pWds(hs);
    if (picker) {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
            HRESULT (WINAPI *GetTrustLevel)(void *, int *);
            HRESULT (WINAPI *PickSingleItemAsync)(void *, IUnknown **);
        } WgcPickVtbl;
        typedef struct { WgcPickVtbl *v; } WgcPick;
        WgcPick *p2 = NULL;
        IUnknown *iw = NULL;
        CHECK(IUnknown_QueryInterface(picker, &MY_IID_IGraphicsCapturePicker, (void **)&p2) == S_OK && p2);
        if (p2) {
            /* Review regression pin #6: PickSingleItemAsync returns IAsyncOperation<GraphicsCaptureItem> with exact WinRT UUIDv5 */
            IUnknown *op = NULL;
            CHECK(p2->v->PickSingleItemAsync(p2, &op) == S_OK && op != NULL);
            if (op) {
                IUnknown *aop = NULL;
                CHECK(IUnknown_QueryInterface(op, &MY_IID_IAsyncOp_GraphicsCaptureItem, (void **)&aop) == S_OK && aop != NULL);
                if (aop) IUnknown_Release(aop);
                IUnknown_Release(op);
            }
            p2->v->Release(p2);
        }
        CHECK(IUnknown_QueryInterface(picker, &MY_IID_IInitializeWithWindow, (void **)&iw) == S_OK && iw);
        if (iw) IUnknown_Release(iw);
        IUnknown_Release(picker);
    }

    if (rhr == S_OK || rhr == S_FALSE) pRoUninit();
}

int main(int argc, char **argv)
{
    int synth = (argc > 1 && strcmp(argv[1], "--synth") == 0);
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);

    test_dxgi_manager_and_mfts();
    test_h264_encode_decode_roundtrip();
    test_dxva2_probing();
    test_webcam_capture(synth);
    test_wgc_screen_capture(synth);

    MFShutdown();
    CoUninitialize();

    if (fails) {
        printf("TEST_P5C_HWVIDEO_CAPTURE_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_P5C_HWVIDEO_CAPTURE_1440 %s OK\n", synth ? "SYNTH" : "HEADLESS");
    return 0;
}
