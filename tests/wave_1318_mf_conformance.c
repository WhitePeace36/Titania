/*
 * wave_1318_mf_conformance: Dual-arch regression test for Wave 1318 MF transform & topology fixes:
 *   - DMOGetName / DMOGetTypes builtin DMO fallbacks (msdmo.cpp)
 *   - CWMAudioAEC 0-in/1-out source MFT, MFPKEY_WMAAECMA_* defaults & range errors, ProcessOutput (p4_com_classes.cpp)
 *   - CResizerDMO IMFTransform + IMediaObject + IWMResizerProps crop & same-subtype enforcement (mftransform.cpp, dshow_classes.cpp)
 *   - MSH264DecoderMFT attributes, stream info, GetInputStatus, YUV-only output & frame rate propagation (mftransform.cpp)
 *   - CWMVDecMediaObject attributes, MF_E_TRANSFORM_TYPE_NOT_SET/dwFlags=0xB, DMO VIDEOINFOHEADER & RGB8 1112B format (mftransform.cpp)
 *   - CMP3DecMediaObject sr/ch enforcement + CColorConvertDMO RGB8 index 12 & MF_MT_INTERLACE_MODE preservation (mftransform.cpp)
 *   - MFCreateTopoLoader 2-hop MP3+Resampler, H264+ColorConv vs XVP (no OBJECTID), MF_CONNECT_AS_OPTIONAL removal +
 *     MF_OPTIONAL_NODE_REJECTED_MEDIA_TYPE, optional sink rejection, and SampleCopierMFT dynamic format attr (mfsession.cpp)
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <propsys.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mftransform.h>
#include <dmo.h>
#include <wmcodecdsp.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* GUIDs / keys verified against Win11 10.0.26100 */
static const GUID g_CLSID_CWMAudioAEC = { 0x745057c7, 0xf353, 0x4f2d, { 0xa7,0xee,0x58,0x43,0x44,0x77,0x73,0x0e } };
static const GUID g_CLSID_CResampler  = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80,0x55,0x34,0x6f,0x74,0xd6,0xed,0xb3 } };
static const GUID g_CLSID_CMP3Dec     = { 0xbbeea841, 0x0a63, 0x4f52, { 0xa7,0xab,0xa9,0xb3,0xa8,0x4e,0xd3,0x8a } };
static const GUID g_CLSID_CWMADec     = { 0x2eeb4adf, 0x4578, 0x4d10, { 0xbc,0xa7,0xbb,0x95,0x5f,0x56,0x32,0x0a } };
static const GUID g_CLSID_CWMVDec     = { 0x82d353df, 0x90bd, 0x4382, { 0x8b,0xc2,0x3f,0x61,0x92,0xb7,0x6e,0x34 } };
static const GUID g_CLSID_CColorConv  = { 0x98230571, 0x0087, 0x4204, { 0xb0,0x20,0x32,0x82,0x53,0x8e,0x57,0xd3 } };
static const GUID g_CLSID_CResizer    = { 0x1ea1ea14, 0x48f4, 0x4054, { 0xad,0x1a,0xe8,0xae,0xe1,0x0a,0xc8,0x05 } };
static const GUID g_CLSID_MSH264Dec   = { 0x62ce7e72, 0x4c71, 0x4d20, { 0xb1,0x5d,0x45,0x28,0x31,0xa8,0x7d,0x9d } };
static const GUID g_CLSID_VideoProc   = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2,0xe7,0x0c,0x44,0x5c,0x78,0xc9,0x82 } };
static const GUID g_CLSID_MSOpusDec   = { 0x63e17c10, 0x2d43, 0x4c42, { 0x8f,0xe3,0x8d,0x8b,0x63,0xe4,0x6a,0x6a } };
static const GUID g_MFAudioFormat_Opus = { 0x0000704f, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID g_MFVideoFormat_Y41P = { 0x50313459, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };

static const GUID g_FORMAT_VideoInfo  = { 0x05589f80, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID g_MEDIASUBTYPE_RGB8 = { 0xe436eb7a, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID g_MEDIASUBTYPE_WMV3 = { 0x33564d57, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID g_MF_SA_D3D_AWARE   = { 0xeaa35c29, 0x775e, 0x488e, { 0x9b,0x61,0xb3,0x28,0x3e,0x49,0x58,0x3b } };
static const GUID g_MF_SA_D3D11_AWARE = { 0x206b4fc8, 0xfcf9, 0x4c51, { 0xaf,0xe3,0x97,0x64,0x36,0x9e,0x33,0xa0 } };
static const GUID g_MF_LOW_LATENCY    = { 0x9c27891a, 0xed7a, 0x40e1, { 0x88,0xe8,0xb2,0x27,0x27,0xa0,0x24,0xee } };
static const GUID g_MFT_DECODER_NATIVE = { 0xef80833f, 0xf8fa, 0x44d9, { 0x80,0xd8,0x41,0xed,0x62,0x32,0x67,0x0c } };
static const GUID g_MFT_DYN_FMT       = { 0x53476a11, 0x3f13, 0x49fb, { 0xac,0x42,0xee,0x27,0x33,0xc9,0x67,0x41 } };
static const GUID g_MF_TOPO_XVP       = { 0x1967731f, 0xcd78, 0x42fc, { 0xb0,0x26,0x09,0x92,0xa5,0x6e,0x56,0x93 } };
static const GUID g_IID_IWMResizerProps = { 0x57665d4c, 0x0414, 0x4faa, { 0x90,0x5b,0x10,0xe5,0x46,0xf8,0x1c,0x33 } };

typedef struct MyWMResizerProps MyWMResizerProps;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MyWMResizerProps *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyWMResizerProps *);
    ULONG   (WINAPI *Release)(MyWMResizerProps *);
    HRESULT (WINAPI *SetQuality)(MyWMResizerProps *, LONG);
    HRESULT (WINAPI *SetInterlaceMode)(MyWMResizerProps *, LONG);
    HRESULT (WINAPI *SetClipRegion)(MyWMResizerProps *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *SetFullCropRegion)(MyWMResizerProps *, LONG, LONG, LONG, LONG, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *GetFullCropRegion)(MyWMResizerProps *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *);
} MyWMResizerPropsVtbl;
struct MyWMResizerProps { const MyWMResizerPropsVtbl *lpVtbl; };

static const PROPERTYKEY g_PKEY_SYSTEM_MODE     = { { 0x6f52c567, 0x0360, 0x4bd2, { 0x96,0x17,0xcc,0xbf,0x14,0x21,0xc9,0x39 } }, 2 };
static const PROPERTYKEY g_PKEY_SOURCE_MODE     = { { 0x6f52c567, 0x0360, 0x4bd2, { 0x96,0x17,0xcc,0xbf,0x14,0x21,0xc9,0x39 } }, 3 };
static const PROPERTYKEY g_PKEY_CENTER_CLIP     = { { 0x6f52c567, 0x0360, 0x4bd2, { 0x96,0x17,0xcc,0xbf,0x14,0x21,0xc9,0x39 } }, 12 };
static const PROPERTYKEY g_PKEY_UNKNOWN         = { { 0x6f52c567, 0x0360, 0x4bd2, { 0x96,0x17,0xcc,0xbf,0x14,0x21,0xc9,0x39 } }, 999 };

typedef struct {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    int64_t AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} MY_VIDEOINFOHEADER;

static void set_u64_pair(IMFMediaType *mt, const GUID *key, UINT32 hi, UINT32 lo)
{
    IMFMediaType_SetUINT64(mt, key, ((UINT64)hi << 32) | lo);
}

/* ================================================================ 1. DMOGetName / DMOGetTypes */

static void test_msdmo_builtins(void)
{
    static const GUID *const clsids[] = {
        &g_CLSID_CWMAudioAEC, &g_CLSID_CResampler, &g_CLSID_CMP3Dec,
        &g_CLSID_CWMADec, &g_CLSID_CWMVDec, &g_CLSID_CColorConv, &g_CLSID_CResizer
    };
    for (size_t i = 0; i < sizeof(clsids) / sizeof(clsids[0]); i++) {
        WCHAR name[80] = { 0 };
        HRESULT hr = DMOGetName(clsids[i], name);
        CHECK(hr == S_OK && name[0] != 0, "DMOGetName[%zu] hr=0x%08lx", i, (unsigned long)hr);

        DMO_PARTIAL_MEDIATYPE in_t[16], out_t[16];
        ULONG ni = 0, no = 0;
        memset(in_t, 0, sizeof(in_t));
        memset(out_t, 0, sizeof(out_t));
        hr = DMOGetTypes(clsids[i], 16, &ni, in_t, 16, &no, out_t);
        CHECK(hr == S_OK && no > 0 && ni > 0, "DMOGetTypes[%zu] hr=0x%08lx ni=%lu no=%lu",
              i, (unsigned long)hr, (unsigned long)ni, (unsigned long)no);
    }
}

/* ================================================================ 2. CWMAudioAEC */

static void test_wmaudio_aec(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&g_CLSID_CWMAudioAEC, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(CWMAudioAEC) hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;

    DWORD in_c = 99, out_c = 99;
    hr = IMFTransform_GetStreamCount(mft, &in_c, &out_c);
    CHECK(hr == S_OK && in_c == 0 && out_c == 1, "AEC GetStreamCount hr=0x%08lx in=%lu out=%lu",
          (unsigned long)hr, (unsigned long)in_c, (unsigned long)out_c);

    DWORD imin = 9, imax = 9, omin = 9, omax = 9;
    hr = IMFTransform_GetStreamLimits(mft, &imin, &imax, &omin, &omax);
    CHECK(hr == S_OK && imin == 0 && imax == 0 && omin == 1 && omax == 1,
          "AEC GetStreamLimits (%lu,%lu,%lu,%lu)", (unsigned long)imin, (unsigned long)imax, (unsigned long)omin, (unsigned long)omax);

    IPropertyStore *ps = NULL;
    hr = IMFTransform_QueryInterface(mft, &IID_IPropertyStore, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "AEC QI IPropertyStore hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        PROPVARIANT pv;
        PropVariantInit(&pv);
        hr = IPropertyStore_GetValue(ps, &g_PKEY_SYSTEM_MODE, &pv);
        CHECK(hr == S_OK && pv.vt == VT_I4 && pv.lVal == 0, "AEC SYSTEM_MODE default hr=0x%08lx vt=%u v=%ld",
              (unsigned long)hr, pv.vt, (long)pv.lVal);
        PropVariantClear(&pv);

        pv.vt = VT_I4;
        pv.lVal = 99;
        hr = IPropertyStore_SetValue(ps, &g_PKEY_UNKNOWN, &pv);
        CHECK(hr == (HRESULT)0xC00D6D66, "AEC unknown PID -> 0x%08lx", (unsigned long)hr);

        pv.vt = VT_BOOL;
        pv.boolVal = VARIANT_TRUE;
        hr = IPropertyStore_SetValue(ps, &g_PKEY_SYSTEM_MODE, &pv);
        CHECK(hr == (HRESULT)0xC00D6D67, "AEC SYSTEM_MODE wrong vt -> 0x%08lx", (unsigned long)hr);

        PropVariantInit(&pv);
        hr = IPropertyStore_GetValue(ps, &g_PKEY_SOURCE_MODE, &pv);
        CHECK(hr == S_OK && pv.vt == VT_BOOL && pv.boolVal == VARIANT_TRUE,
              "AEC SOURCE_MODE default hr=0x%08lx vt=%u v=%d", (unsigned long)hr, pv.vt, (int)pv.boolVal);
        PropVariantClear(&pv);

        PropVariantInit(&pv);
        hr = IPropertyStore_GetValue(ps, &g_PKEY_CENTER_CLIP, &pv);
        CHECK(hr == S_OK && pv.vt == VT_BOOL && pv.boolVal == VARIANT_TRUE,
              "AEC CENTER_CLIP default hr=0x%08lx vt=%u v=%d", (unsigned long)hr, pv.vt, (int)pv.boolVal);
        PropVariantClear(&pv);

        IPropertyStore_Release(ps);
    }

    IMFMediaType *mt = NULL;
    CHECK(IMFTransform_GetOutputAvailableType(mft, 0, 0, NULL) == E_POINTER, "AEC GetOutputAvailableType(NULL) -> E_POINTER");
    hr = IMFTransform_GetOutputAvailableType(mft, 0, 0, &mt);
    CHECK(hr == S_OK && mt != NULL, "AEC GetOutputAvailableType(0) hr=0x%08lx", (unsigned long)hr);
    if (mt) {
        UINT32 sr = 0, ch = 0;
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &sr);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch);
        CHECK(sr == 8000 && ch == 1, "AEC avail type sr=%u ch=%u", sr, ch);
        hr = IMFTransform_SetOutputType(mft, 0, mt, 0);
        CHECK(hr == S_OK, "AEC SetOutputType(avail) hr=0x%08lx", (unsigned long)hr);
        IMFMediaType_Release(mt);
    }

    IMFMediaType *bad_mt = NULL;
    MFCreateMediaType(&bad_mt);
    IMFMediaType_SetGUID(bad_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(bad_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    hr = IMFTransform_SetOutputType(mft, 0, bad_mt, 0);
    CHECK(hr == MF_E_INVALIDMEDIATYPE, "AEC SetOutputType(Video) -> 0x%08lx", (unsigned long)hr);
    IMFMediaType_Release(bad_mt);

    MFT_OUTPUT_STREAM_INFO osi = { 0 };
    hr = IMFTransform_GetOutputStreamInfo(mft, 0, &osi);
    CHECK(hr == S_OK && osi.cbSize > 0, "AEC GetOutputStreamInfo hr=0x%08lx cbSize=%lu", (unsigned long)hr, (unsigned long)osi.cbSize);
    IMFTransform_Release(mft);
}

/* ================================================================ 3. CResizerDMO */

static void test_resizer_dmo(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&g_CLSID_CResizer, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(CResizerDMO) hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;

    IMediaObject *dmo = NULL;
    hr = IMFTransform_QueryInterface(mft, &IID_IMediaObject, (void **)&dmo);
    CHECK(hr == S_OK && dmo != NULL, "Resizer QI IMediaObject hr=0x%08lx", (unsigned long)hr);
    if (dmo) IMediaObject_Release(dmo);

    MyWMResizerProps *props = NULL;
    hr = IMFTransform_QueryInterface(mft, &g_IID_IWMResizerProps, (void **)&props);
    CHECK(hr == S_OK && props != NULL, "Resizer QI IWMResizerProps hr=0x%08lx", (unsigned long)hr);
    if (props) {
        hr = props->lpVtbl->SetFullCropRegion(props, 0, 0, 64, 64, 0, 0, 32, 32);
        CHECK(hr == S_OK, "Resizer SetFullCropRegion hr=0x%08lx", (unsigned long)hr);
        props->lpVtbl->Release(props);
    }

    IMFMediaType *in_mt = NULL, *bad_out = NULL, *out_mt = NULL;
    MFCreateMediaType(&in_mt);
    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    set_u64_pair(in_mt, &MF_MT_FRAME_SIZE, 64, 64);
    hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
    CHECK(hr == S_OK, "Resizer SetInputType(RGB32 64x64) hr=0x%08lx", (unsigned long)hr);

    /* Same-subtype enforcement: NV12 output must be rejected when input is RGB32 */
    MFCreateMediaType(&bad_out);
    IMFMediaType_SetGUID(bad_out, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(bad_out, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    set_u64_pair(bad_out, &MF_MT_FRAME_SIZE, 32, 32);
    hr = IMFTransform_SetOutputType(mft, 0, bad_out, 0);
    CHECK(hr == MF_E_INVALIDMEDIATYPE, "Resizer SetOutputType(NV12!=RGB32) -> 0x%08lx", (unsigned long)hr);

    MFCreateMediaType(&out_mt);
    IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    set_u64_pair(out_mt, &MF_MT_FRAME_SIZE, 32, 32);
    hr = IMFTransform_SetOutputType(mft, 0, out_mt, 0);
    CHECK(hr == S_OK, "Resizer SetOutputType(RGB32 32x32) hr=0x%08lx", (unsigned long)hr);

    /* Process 64x64 solid frame -> 32x32 */
    IMFSample *in_s = NULL, *out_s = NULL;
    IMFMediaBuffer *in_b = NULL, *out_b = NULL;
    MFCreateSample(&in_s);
    MFCreateMemoryBuffer(64 * 64 * 4, &in_b);
    BYTE *p = NULL;
    IMFMediaBuffer_Lock(in_b, &p, NULL, NULL);
    memset(p, 0x40, 64 * 64 * 4);
    IMFMediaBuffer_Unlock(in_b);
    IMFMediaBuffer_SetCurrentLength(in_b, 64 * 64 * 4);
    IMFSample_AddBuffer(in_s, in_b);

    hr = IMFTransform_ProcessInput(mft, 0, in_s, 0);
    CHECK(hr == S_OK, "Resizer ProcessInput hr=0x%08lx", (unsigned long)hr);

    MFCreateSample(&out_s);
    MFCreateMemoryBuffer(32 * 32 * 4, &out_b);
    IMFSample_AddBuffer(out_s, out_b);
    MFT_OUTPUT_DATA_BUFFER odb = { 0, out_s, 0, NULL };
    DWORD st = 0;
    hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st);
    CHECK(hr == S_OK, "Resizer ProcessOutput hr=0x%08lx", (unsigned long)hr);
    DWORD cur_len = 0;
    IMFMediaBuffer_GetCurrentLength(out_b, &cur_len);
    CHECK(cur_len == 32 * 32 * 4, "Resizer output len=%lu (expected %u)", (unsigned long)cur_len, 32 * 32 * 4);

    IMFMediaBuffer_Release(in_b);
    IMFMediaBuffer_Release(out_b);
    IMFSample_Release(in_s);
    IMFSample_Release(out_s);
    IMFMediaType_Release(in_mt);
    IMFMediaType_Release(bad_out);
    IMFMediaType_Release(out_mt);
    IMFTransform_Release(mft);
}

/* ================================================================ 4. MSH264DecoderMFT */

static void test_h264_decoder(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&g_CLSID_MSH264Dec, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(MSH264Dec) hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;

    IMFAttributes *attrs = NULL;
    hr = IMFTransform_GetAttributes(mft, &attrs);
    CHECK(hr == S_OK && attrs != NULL, "H264 GetAttributes hr=0x%08lx", (unsigned long)hr);
    if (attrs) {
        UINT32 v = 99;
        CHECK(IMFAttributes_GetUINT32(attrs, &g_MF_SA_D3D_AWARE, &v) == S_OK && v == 1, "H264 D3D_AWARE=%u", v);
        CHECK(IMFAttributes_GetUINT32(attrs, &g_MF_SA_D3D11_AWARE, &v) == S_OK && v == 1, "H264 D3D11_AWARE=%u", v);
        CHECK(IMFAttributes_GetUINT32(attrs, &g_MF_LOW_LATENCY, &v) == S_OK && v == 0, "H264 LOW_LATENCY=%u", v);
        CHECK(IMFAttributes_GetUINT32(attrs, &g_MFT_DECODER_NATIVE, &v) == S_OK && v == 0, "H264 NATIVE_ORDER=%u", v);
        IMFAttributes_Release(attrs);
    }

    MFT_INPUT_STREAM_INFO isi = { 0 };
    MFT_OUTPUT_STREAM_INFO osi = { 0 };
    CHECK(IMFTransform_GetInputStreamInfo(mft, 0, &isi) == S_OK && isi.dwFlags == 0x7,
          "H264 GetInputStreamInfo flags=0x%lx", (unsigned long)isi.dwFlags);
    CHECK(IMFTransform_GetOutputStreamInfo(mft, 0, &osi) == S_OK && osi.dwFlags == 0x7,
          "H264 GetOutputStreamInfo flags=0x%lx", (unsigned long)osi.dwFlags);

    IMFMediaType *in_mt = NULL;
    MFCreateMediaType(&in_mt);
    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    set_u64_pair(in_mt, &MF_MT_FRAME_SIZE, 320, 240);
    set_u64_pair(in_mt, &MF_MT_FRAME_RATE, 30, 1);
    hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
    CHECK(hr == S_OK, "H264 SetInputType hr=0x%08lx", (unsigned long)hr);

    DWORD istat = 0;
    CHECK(IMFTransform_GetInputStatus(mft, 0, &istat) == S_OK && istat == MFT_INPUT_STATUS_ACCEPT_DATA,
          "H264 GetInputStatus=0x%lx", (unsigned long)istat);

    IMFMediaType *av_mt = NULL;
    hr = IMFTransform_GetOutputAvailableType(mft, 0, 0, &av_mt);
    CHECK(hr == S_OK && av_mt != NULL, "H264 GetOutputAvailableType(0) hr=0x%08lx", (unsigned long)hr);
    if (av_mt) {
        UINT64 fr = 0;
        CHECK(IMFMediaType_GetUINT64(av_mt, &MF_MT_FRAME_RATE, &fr) == S_OK && (fr >> 32) == 30 && (UINT32)fr == 1,
              "H264 avail output frame rate=%llu/%llu", (unsigned long long)(fr >> 32), (unsigned long long)(UINT32)fr);
        IMFMediaType_Release(av_mt);
    }

    IMFMediaType *rgb_mt = NULL, *nv12_mt = NULL;
    MFCreateMediaType(&rgb_mt);
    IMFMediaType_SetGUID(rgb_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(rgb_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    set_u64_pair(rgb_mt, &MF_MT_FRAME_SIZE, 320, 240);
    CHECK(IMFTransform_SetOutputType(mft, 0, rgb_mt, 0) == MF_E_INVALIDMEDIATYPE, "H264 rejects RGB32 output");

    MFCreateMediaType(&nv12_mt);
    IMFMediaType_SetGUID(nv12_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(nv12_mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    set_u64_pair(nv12_mt, &MF_MT_FRAME_SIZE, 320, 240);
    CHECK(IMFTransform_SetOutputType(mft, 0, nv12_mt, 0) == S_OK, "H264 accepts NV12 output");

    IMFMediaType_Release(in_mt);
    IMFMediaType_Release(rgb_mt);
    IMFMediaType_Release(nv12_mt);
    IMFTransform_Release(mft);
}

/* ================================================================ 5. CWMVDecMediaObject */

static void test_wmv_decoder(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&g_CLSID_CWMVDec, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(CWMVDec) hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;

    IMFAttributes *attrs = NULL;
    hr = IMFTransform_GetAttributes(mft, &attrs);
    CHECK(hr == S_OK && attrs != NULL, "WMV GetAttributes hr=0x%08lx", (unsigned long)hr);
    if (attrs) {
        UINT32 v = 0;
        CHECK(IMFAttributes_GetUINT32(attrs, &g_MF_SA_D3D11_AWARE, &v) == S_OK && v == 1, "WMV D3D11_AWARE=%u", v);
        CHECK(IMFAttributes_GetUINT32(attrs, &g_MF_SA_D3D_AWARE, &v) == S_OK && v == 1, "WMV D3D_AWARE=%u", v);
        IMFAttributes_Release(attrs);
    }

    MFT_INPUT_STREAM_INFO isi = { 0 };
    MFT_OUTPUT_STREAM_INFO osi = { 0 };
    CHECK(IMFTransform_GetInputStreamInfo(mft, 0, &isi) == MF_E_TRANSFORM_TYPE_NOT_SET, "WMV GetInputStreamInfo before type");
    CHECK(IMFTransform_GetOutputStreamInfo(mft, 0, &osi) == MF_E_TRANSFORM_TYPE_NOT_SET, "WMV GetOutputStreamInfo before type");

    IMediaObject *dmo = NULL;
    hr = IMFTransform_QueryInterface(mft, &IID_IMediaObject, (void **)&dmo);
    CHECK(hr == S_OK && dmo != NULL, "WMV QI IMediaObject hr=0x%08lx", (unsigned long)hr);
    if (dmo) {
        MY_VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof(vih));
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 64;
        vih.bmiHeader.biHeight = 64;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 24;
        vih.bmiHeader.biCompression = 0x33564D57; /* WMV3 */

        /* Invalid cbFormat too small must be rejected */
        DMO_MEDIA_TYPE bad_dmt;
        memset(&bad_dmt, 0, sizeof(bad_dmt));
        bad_dmt.majortype = MFMediaType_Video;
        bad_dmt.subtype = g_MEDIASUBTYPE_WMV3;
        bad_dmt.formattype = g_FORMAT_VideoInfo;
        bad_dmt.cbFormat = 16;
        bad_dmt.pbFormat = (BYTE *)&vih;
        hr = IMediaObject_SetInputType(dmo, 0, &bad_dmt, 0);
        CHECK(hr == DMO_E_TYPE_NOT_ACCEPTED, "WMV DMO short cbFormat -> 0x%08lx", (unsigned long)hr);

        /* Valid WMV3 VIDEOINFOHEADER */
        DMO_MEDIA_TYPE dmt;
        memset(&dmt, 0, sizeof(dmt));
        dmt.majortype = MFMediaType_Video;
        dmt.subtype = g_MEDIASUBTYPE_WMV3;
        dmt.formattype = g_FORMAT_VideoInfo;
        dmt.cbFormat = sizeof(vih);
        dmt.pbFormat = (BYTE *)&vih;
        hr = IMediaObject_SetInputType(dmo, 0, &dmt, 0);
        CHECK(hr == S_OK, "WMV DMO SetInputType(WMV3) hr=0x%08lx", (unsigned long)hr);

        /* RGB8 output type must carry 1024-byte palette (88 + 1024 = 1112 bytes) */
        int found_rgb8 = 0;
        for (DWORD idx = 0; idx < 20; idx++) {
            DMO_MEDIA_TYPE omt;
            memset(&omt, 0, sizeof(omt));
            if (IMediaObject_GetOutputType(dmo, 0, idx, &omt) != S_OK) break;
            if (idx == 0) {
                CHECK(IMediaObject_SetOutputType(dmo, 0, &omt, 0) == S_OK, "WMV DMO SetOutputType(0)");
                CHECK(IMFTransform_GetInputStreamInfo(mft, 0, &isi) == S_OK && isi.dwFlags == 0,
                      "WMV GetInputStreamInfo after type flags=0x%lx", (unsigned long)isi.dwFlags);
                CHECK(IMFTransform_GetOutputStreamInfo(mft, 0, &osi) == S_OK && osi.dwFlags == 0xB,
                      "WMV GetOutputStreamInfo after type flags=0x%lx", (unsigned long)osi.dwFlags);
            }
            if (IsEqualGUID(&omt.subtype, &g_MEDIASUBTYPE_RGB8)) {
                found_rgb8 = 1;
                CHECK(omt.cbFormat == 1112, "WMV DMO RGB8 cbFormat=%lu (expected 1112)", (unsigned long)omt.cbFormat);
            }
            if (omt.pbFormat) CoTaskMemFree(omt.pbFormat);
        }
        CHECK(found_rgb8, "WMV DMO GetOutputType exposes MEDIASUBTYPE_RGB8");
        /* Win11 26100 parity: GetOutputType(0, any, NULL) == S_OK while non-NULL past end returns DMO_E_NO_MORE_ITEMS */
        CHECK(IMediaObject_GetOutputType(dmo, 0, 0xdeadbeef, NULL) == S_OK, "WMV DMO GetOutputType(NULL) Win11 S_OK");
        DMO_MEDIA_TYPE end_mt;
        memset(&end_mt, 0, sizeof(end_mt));
        CHECK(IMediaObject_GetOutputType(dmo, 0, 13, &end_mt) == (HRESULT)0x80040206, "WMV DMO GetOutputType(13, &mt) past end");

        IMediaObject_Release(dmo);
    }
    IMFTransform_Release(mft);
}

/* ================================================================ 6. MP3 & ColorConv */

static void test_mp3_and_colorconv(void)
{
    /* MP3: sample-rate enforcement on SetOutputType */
    IMFTransform *mp3 = NULL;
    HRESULT hr = CoCreateInstance(&g_CLSID_CMP3Dec, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mp3);
    CHECK(hr == S_OK && mp3 != NULL, "CoCreateInstance(CMP3Dec) hr=0x%08lx", (unsigned long)hr);
    if (mp3) {
        IMFMediaType *in_mt = NULL, *ok_mt = NULL, *bad_sr = NULL;
        MFCreateMediaType(&in_mt);
        IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFAudioFormat_MP3);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        CHECK(IMFTransform_SetInputType(mp3, 0, in_mt, 0) == S_OK, "MP3 SetInputType(44.1k 2ch)");

        MFCreateMediaType(&bad_sr);
        IMFMediaType_SetGUID(bad_sr, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(bad_sr, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(bad_sr, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
        IMFMediaType_SetUINT32(bad_sr, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(bad_sr, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(bad_sr, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(bad_sr, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000 * 4);
        CHECK(IMFTransform_SetOutputType(mp3, 0, bad_sr, 0) == MF_E_INVALIDMEDIATYPE, "MP3 rejects 48kHz output");

        MFCreateMediaType(&ok_mt);
        IMFMediaType_SetGUID(ok_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(ok_mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(ok_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(ok_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(ok_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(ok_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(ok_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 44100 * 4);
        CHECK(IMFTransform_SetOutputType(mp3, 0, ok_mt, 0) == S_OK, "MP3 accepts 44.1kHz output");

        IMFMediaType_Release(in_mt);
        IMFMediaType_Release(bad_sr);
        IMFMediaType_Release(ok_mt);
        IMFTransform_Release(mp3);
    }

    /* ColorConv: index 12 is MEDIASUBTYPE_RGB8, preserves explicit MF_MT_INTERLACE_MODE */
    IMFTransform *cc = NULL;
    hr = CoCreateInstance(&g_CLSID_CColorConv, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&cc);
    CHECK(hr == S_OK && cc != NULL, "CoCreateInstance(CColorConv) hr=0x%08lx", (unsigned long)hr);
    if (cc) {
        IMFMediaType *av12 = NULL;
        hr = IMFTransform_GetInputAvailableType(cc, 0, 12, &av12);
        CHECK(hr == S_OK && av12 != NULL, "ColorConv GetInputAvailableType(12) hr=0x%08lx", (unsigned long)hr);
        if (av12) {
            GUID sub = { 0 };
            IMFMediaType_GetGUID(av12, &MF_MT_SUBTYPE, &sub);
            CHECK(IsEqualGUID(&sub, &g_MEDIASUBTYPE_RGB8), "ColorConv index 12 is MEDIASUBTYPE_RGB8");
            IMFMediaType_Release(av12);
        }

        IMFMediaType *in_mt = NULL, *out_mt = NULL, *cur_mt = NULL;
        MFCreateMediaType(&in_mt);
        IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        set_u64_pair(in_mt, &MF_MT_FRAME_SIZE, 64, 64);
        CHECK(IMFTransform_SetInputType(cc, 0, in_mt, 0) == S_OK, "ColorConv SetInputType(NV12)");

        MFCreateMediaType(&out_mt);
        IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        set_u64_pair(out_mt, &MF_MT_FRAME_SIZE, 64, 64);
        IMFMediaType_SetUINT32(out_mt, &MF_MT_INTERLACE_MODE, MFVideoInterlace_MixedInterlaceOrProgressive);
        CHECK(IMFTransform_SetOutputType(cc, 0, out_mt, 0) == S_OK, "ColorConv SetOutputType(RGB32)");

        if (IMFTransform_GetOutputCurrentType(cc, 0, &cur_mt) == S_OK && cur_mt) {
            UINT32 il = 0;
            IMFMediaType_GetUINT32(cur_mt, &MF_MT_INTERLACE_MODE, &il);
            CHECK(il == MFVideoInterlace_MixedInterlaceOrProgressive, "ColorConv preserves interlace=%u", il);
            IMFMediaType_Release(cur_mt);
        }
        IMFMediaType_Release(in_mt);
        IMFMediaType_Release(out_mt);
        IMFTransform_Release(cc);
    }
}

/* ================================================================ 7. TopoLoader + SampleCopierMFT */

typedef struct {
    IMFStreamSink iface;
    LONG ref;
    IMFMediaTypeHandler *handler;
} MiniSink;

static HRESULT WINAPI ms_QI(IMFStreamSink *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFStreamSink)) {
        *out = self;
        IMFStreamSink_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_AddRef(IMFStreamSink *self) { return InterlockedIncrement(&((MiniSink *)self)->ref); }
static ULONG WINAPI ms_Release(IMFStreamSink *self)
{
    MiniSink *m = (MiniSink *)self;
    LONG r = InterlockedDecrement(&m->ref);
    if (!r) { if (m->handler) IMFMediaTypeHandler_Release(m->handler); free(m); }
    return r;
}
static HRESULT WINAPI ms_GetEvent(IMFStreamSink *s, DWORD f, IMFMediaEvent **e) { (void)s;(void)f;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI ms_BeginGetEvent(IMFStreamSink *s, IMFAsyncCallback *cb, IUnknown *st) { (void)s;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI ms_EndGetEvent(IMFStreamSink *s, IMFAsyncResult *r, IMFMediaEvent **e) { (void)s;(void)r;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI ms_QueueEvent(IMFStreamSink *s, MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT *v) { (void)s;(void)m;(void)g;(void)hr;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI ms_GetMediaSink(IMFStreamSink *s, IMFMediaSink **ms) { (void)s;(void)ms; return E_NOTIMPL; }
static HRESULT WINAPI ms_GetIdentifier(IMFStreamSink *s, DWORD *id) { (void)s; *id = 0; return S_OK; }
static HRESULT WINAPI ms_GetMediaTypeHandler(IMFStreamSink *self, IMFMediaTypeHandler **out)
{
    MiniSink *m = (MiniSink *)self;
    *out = m->handler;
    IMFMediaTypeHandler_AddRef(*out);
    return S_OK;
}
static HRESULT WINAPI ms_ProcessSample(IMFStreamSink *s, IMFSample *smp) { (void)s;(void)smp; return S_OK; }
static HRESULT WINAPI ms_PlaceMarker(IMFStreamSink *s, MFSTREAMSINK_MARKER_TYPE t, const PROPVARIANT *v, const PROPVARIANT *c) { (void)s;(void)t;(void)v;(void)c; return S_OK; }
static HRESULT WINAPI ms_Flush(IMFStreamSink *s) { (void)s; return S_OK; }

static IMFStreamSinkVtbl g_ms_vtbl = {
    ms_QI, ms_AddRef, ms_Release,
    ms_GetEvent, ms_BeginGetEvent, ms_EndGetEvent, ms_QueueEvent,
    ms_GetMediaSink, ms_GetIdentifier, ms_GetMediaTypeHandler,
    ms_ProcessSample, ms_PlaceMarker, ms_Flush
};

static IMFStreamSink *make_mini_sink(IMFMediaType *mt)
{
    MiniSink *m = (MiniSink *)calloc(1, sizeof(MiniSink));
    m->iface.lpVtbl = &g_ms_vtbl;
    m->ref = 1;
    MFCreateSimpleTypeHandler(&m->handler);
    IMFMediaTypeHandler_SetCurrentMediaType(m->handler, mt);
    return &m->iface;
}

/* Minimal rejecting MFT (accepts NV12, outputs YUY2) for optional-node rejection test */
typedef struct {
    IMFTransform iface;
    LONG ref;
    IMFMediaType *in_mt, *out_mt;
} OptMft;

static HRESULT WINAPI om_QI(IMFTransform *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFTransform)) {
        *out = self;
        IMFTransform_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI om_AddRef(IMFTransform *self) { return InterlockedIncrement(&((OptMft *)self)->ref); }
static ULONG WINAPI om_Release(IMFTransform *self)
{
    OptMft *m = (OptMft *)self;
    LONG r = InterlockedDecrement(&m->ref);
    if (!r) {
        if (m->in_mt) IMFMediaType_Release(m->in_mt);
        if (m->out_mt) IMFMediaType_Release(m->out_mt);
        free(m);
    }
    return r;
}
static HRESULT WINAPI om_GetStreamLimits(IMFTransform *s, DWORD *a, DWORD *b, DWORD *c, DWORD *d) { (void)s; *a=*b=*c=*d=1; return S_OK; }
static HRESULT WINAPI om_GetStreamCount(IMFTransform *s, DWORD *a, DWORD *b) { (void)s; *a=*b=1; return S_OK; }
static HRESULT WINAPI om_GetStreamIDs(IMFTransform *s, DWORD a, DWORD *b, DWORD c, DWORD *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI om_GetInputStreamInfo(IMFTransform *s, DWORD id, MFT_INPUT_STREAM_INFO *i) { (void)s;(void)id; memset(i,0,sizeof(*i)); return S_OK; }
static HRESULT WINAPI om_GetOutputStreamInfo(IMFTransform *s, DWORD id, MFT_OUTPUT_STREAM_INFO *i) { (void)s;(void)id; memset(i,0,sizeof(*i)); return S_OK; }
static HRESULT WINAPI om_GetAttributes(IMFTransform *s, IMFAttributes **a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI om_GetInAttrs(IMFTransform *s, DWORD id, IMFAttributes **a) { (void)s;(void)id;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI om_GetOutAttrs(IMFTransform *s, DWORD id, IMFAttributes **a) { (void)s;(void)id;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI om_DelIn(IMFTransform *s, DWORD id) { (void)s;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI om_AddIn(IMFTransform *s, DWORD c, DWORD *id) { (void)s;(void)c;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI om_GetInAvail(IMFTransform *self, DWORD id, DWORD idx, IMFMediaType **out)
{
    OptMft *m = (OptMft *)self;
    if (id || idx) return MF_E_NO_MORE_TYPES;
    *out = m->in_mt; IMFMediaType_AddRef(*out); return S_OK;
}
static HRESULT WINAPI om_GetOutAvail(IMFTransform *self, DWORD id, DWORD idx, IMFMediaType **out)
{
    OptMft *m = (OptMft *)self;
    if (id || idx) return MF_E_NO_MORE_TYPES;
    *out = m->out_mt; IMFMediaType_AddRef(*out); return S_OK;
}
static HRESULT WINAPI om_SetIn(IMFTransform *self, DWORD id, IMFMediaType *mt, DWORD f)
{
    OptMft *m = (OptMft *)self;
    (void)f;
    if (id) return MF_E_INVALIDSTREAMNUMBER;
    if (!mt) return S_OK;
    GUID sub = { 0 }, want = { 0 };
    IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub);
    IMFMediaType_GetGUID(m->in_mt, &MF_MT_SUBTYPE, &want);
    return IsEqualGUID(&sub, &want) ? S_OK : MF_E_INVALIDMEDIATYPE;
}
static HRESULT WINAPI om_SetOut(IMFTransform *self, DWORD id, IMFMediaType *mt, DWORD f)
{
    OptMft *m = (OptMft *)self;
    (void)f;
    if (id) return MF_E_INVALIDSTREAMNUMBER;
    if (!mt) return S_OK;
    GUID sub = { 0 }, want = { 0 };
    IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub);
    IMFMediaType_GetGUID(m->out_mt, &MF_MT_SUBTYPE, &want);
    return IsEqualGUID(&sub, &want) ? S_OK : MF_E_INVALIDMEDIATYPE;
}
static HRESULT WINAPI om_GetInCur(IMFTransform *s, DWORD id, IMFMediaType **out) { (void)s;(void)id;(void)out; return MF_E_TRANSFORM_TYPE_NOT_SET; }
static HRESULT WINAPI om_GetOutCur(IMFTransform *s, DWORD id, IMFMediaType **out) { (void)s;(void)id;(void)out; return MF_E_TRANSFORM_TYPE_NOT_SET; }
static HRESULT WINAPI om_GetInSt(IMFTransform *s, DWORD id, DWORD *st) { (void)s;(void)id; *st=1; return S_OK; }
static HRESULT WINAPI om_GetOutSt(IMFTransform *s, DWORD *st) { (void)s; *st=0; return S_OK; }
static HRESULT WINAPI om_SetOutBnd(IMFTransform *s, LONGLONG a, LONGLONG b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI om_ProcEv(IMFTransform *s, DWORD id, IMFMediaEvent *e) { (void)s;(void)id;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI om_ProcMsg(IMFTransform *s, MFT_MESSAGE_TYPE m, ULONG_PTR p) { (void)s;(void)m;(void)p; return S_OK; }
static HRESULT WINAPI om_ProcIn(IMFTransform *s, DWORD id, IMFSample *smp, DWORD f) { (void)s;(void)id;(void)smp;(void)f; return S_OK; }
static HRESULT WINAPI om_ProcOut(IMFTransform *s, DWORD f, DWORD c, MFT_OUTPUT_DATA_BUFFER *b, DWORD *st) { (void)s;(void)f;(void)c;(void)b;(void)st; return MF_E_TRANSFORM_NEED_MORE_INPUT; }

static IMFTransformVtbl g_om_vtbl = {
    om_QI, om_AddRef, om_Release,
    om_GetStreamLimits, om_GetStreamCount, om_GetStreamIDs,
    om_GetInputStreamInfo, om_GetOutputStreamInfo,
    om_GetAttributes, om_GetInAttrs, om_GetOutAttrs,
    om_DelIn, om_AddIn, om_GetInAvail, om_GetOutAvail,
    om_SetIn, om_SetOut, om_GetInCur, om_GetOutCur,
    om_GetInSt, om_GetOutSt, om_SetOutBnd,
    om_ProcEv, om_ProcMsg, om_ProcIn, om_ProcOut
};

static IMFTransform *make_opt_mft(IMFMediaType *in_mt, IMFMediaType *out_mt)
{
    OptMft *m = (OptMft *)calloc(1, sizeof(OptMft));
    m->iface.lpVtbl = &g_om_vtbl;
    m->ref = 1;
    m->in_mt = in_mt; IMFMediaType_AddRef(in_mt);
    m->out_mt = out_mt; IMFMediaType_AddRef(out_mt);
    return &m->iface;
}

static IMFTopology *build_src_sink_topo(IMFMediaType *src_mt, IMFMediaType *sink_mt,
                                        INT32 sink_method, IMFTransform *opt_mft)
{
    IMFTopology *topo = NULL;
    IMFTopologyNode *src_n = NULL, *sink_n = NULL;
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    IMFMediaTypeHandler *sh = NULL;

    MFCreateStreamDescriptor(0, 1, &src_mt, &sd);
    IMFStreamDescriptor_GetMediaTypeHandler(sd, &sh);
    IMFMediaTypeHandler_SetCurrentMediaType(sh, src_mt);
    IMFMediaTypeHandler_Release(sh);
    MFCreatePresentationDescriptor(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    MFCreateTopology(&topo);
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src_n);
    IMFTopologyNode_SetUnknown(src_n, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
    IMFTopologyNode_SetUnknown(src_n, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
    IMFTopology_AddNode(topo, src_n);

    IMFStreamSink *ss = make_mini_sink(sink_mt);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &sink_n);
    IMFTopologyNode_SetObject(sink_n, (IUnknown *)ss);
    if (sink_method >= 0)
        IMFTopologyNode_SetUINT32(sink_n, &MF_TOPONODE_CONNECT_METHOD, (UINT32)sink_method);
    IMFTopology_AddNode(topo, sink_n);

    if (opt_mft) {
        IMFTopologyNode *on = NULL;
        MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &on);
        IMFTopologyNode_SetObject(on, (IUnknown *)opt_mft);
        IMFTopologyNode_SetUINT32(on, &MF_TOPONODE_CONNECT_METHOD, MF_CONNECT_ALLOW_DECODER | MF_CONNECT_AS_OPTIONAL);
        IMFTopology_AddNode(topo, on);
        IMFTopologyNode_ConnectOutput(src_n, 0, on, 0);
        IMFTopologyNode_ConnectOutput(on, 0, sink_n, 0);
        IMFTopologyNode_Release(on);
    } else {
        IMFTopologyNode_ConnectOutput(src_n, 0, sink_n, 0);
    }

    IMFStreamSink_Release(ss);
    IMFTopologyNode_Release(src_n);
    IMFTopologyNode_Release(sink_n);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    return topo;
}

static void test_topoloader_and_copier(void)
{
    /* SampleCopierMFT dynamic format change attribute */
    IMFTransform *copier = NULL;
    HRESULT hr = MFCreateSampleCopierMFT(&copier);
    CHECK(hr == S_OK && copier != NULL, "MFCreateSampleCopierMFT hr=0x%08lx", (unsigned long)hr);
    if (copier) {
        IMFAttributes *a = NULL;
        hr = IMFTransform_GetAttributes(copier, &a);
        CHECK(hr == S_OK && a != NULL, "SampleCopierMFT GetAttributes hr=0x%08lx", (unsigned long)hr);
        if (a) {
            UINT32 v = 0;
            CHECK(IMFAttributes_GetUINT32(a, &g_MFT_DYN_FMT, &v) == S_OK && v == 1,
                  "SampleCopierMFT MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE=%u", v);
            IMFAttributes_Release(a);
        }
        IMFTransform_Release(copier);
    }

    IMFTopoLoader *loader = NULL;
    hr = MFCreateTopoLoader(&loader);
    CHECK(hr == S_OK && loader != NULL, "MFCreateTopoLoader hr=0x%08lx", (unsigned long)hr);
    if (!loader) return;

    /* 7a. 2-hop MP3 44.1kHz -> PCM 48kHz (CMP3DecMediaObject + CResamplerMediaObject) */
    IMFMediaType *mp3_mt = NULL, *pcm48_mt = NULL;
    MFCreateMediaType(&mp3_mt);
    IMFMediaType_SetGUID(mp3_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mp3_mt, &MF_MT_SUBTYPE, &MFAudioFormat_MP3);
    IMFMediaType_SetUINT32(mp3_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(mp3_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);

    MFCreateMediaType(&pcm48_mt);
    IMFMediaType_SetGUID(pcm48_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(pcm48_mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(pcm48_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(pcm48_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(pcm48_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(pcm48_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(pcm48_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000 * 4);

    IMFTopology *topo = build_src_sink_topo(mp3_mt, pcm48_mt, -1, NULL);
    IMFTopology *full = NULL;
    hr = IMFTopoLoader_Load(loader, topo, &full, NULL);
    CHECK(hr == S_OK && full != NULL, "TopoLoader 2-hop MP3->PCM48 hr=0x%08lx", (unsigned long)hr);
    if (full) {
        WORD n = 0;
        IMFTopology_GetNodeCount(full, &n);
        CHECK(n == 4, "2-hop MP3->PCM48 node_count=%u (expected 4)", n);
        int saw_mp3 = 0, saw_resamp = 0;
        for (WORD i = 0; i < n; i++) {
            IMFTopologyNode *nd = NULL;
            IMFTopology_GetNode(full, i, &nd);
            MF_TOPOLOGY_TYPE nt = MF_TOPOLOGY_OUTPUT_NODE;
            IMFTopologyNode_GetNodeType(nd, &nt);
            if (nt == MF_TOPOLOGY_TRANSFORM_NODE) {
                GUID cid = { 0 };
                if (IMFTopologyNode_GetGUID(nd, &MF_TOPONODE_TRANSFORM_OBJECTID, &cid) == S_OK) {
                    if (IsEqualGUID(&cid, &g_CLSID_CMP3Dec)) {
                        UINT32 dec = 0;
                        IMFTopologyNode_GetUINT32(nd, &MF_TOPONODE_DECODER, &dec);
                        CHECK(dec == 1, "MP3 node MF_TOPONODE_DECODER=%u", dec);
                        saw_mp3 = 1;
                    } else if (IsEqualGUID(&cid, &g_CLSID_CResampler)) {
                        saw_resamp = 1;
                    }
                }
            }
            IMFTopologyNode_Release(nd);
        }
        CHECK(saw_mp3 && saw_resamp, "2-hop MP3->PCM48 saw_mp3=%d saw_resamp=%d", saw_mp3, saw_resamp);
        IMFTopology_Release(full);
    }
    IMFTopology_Release(topo);
    IMFMediaType_Release(mp3_mt);
    IMFMediaType_Release(pcm48_mt);

    /* 7b. 2-hop H264 -> RGB32 (default ColorConv vs XVP_FOR_PLAYBACK omitting OBJECTID) */
    IMFMediaType *h264_mt = NULL, *rgb_mt = NULL, *nv12_mt = NULL, *yuy2_mt = NULL;
    MFCreateMediaType(&h264_mt);
    IMFMediaType_SetGUID(h264_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(h264_mt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    set_u64_pair(h264_mt, &MF_MT_FRAME_SIZE, 320, 240);

    MFCreateMediaType(&rgb_mt);
    IMFMediaType_SetGUID(rgb_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(rgb_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    set_u64_pair(rgb_mt, &MF_MT_FRAME_SIZE, 320, 240);

    MFCreateMediaType(&nv12_mt);
    IMFMediaType_SetGUID(nv12_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(nv12_mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    set_u64_pair(nv12_mt, &MF_MT_FRAME_SIZE, 320, 240);

    MFCreateMediaType(&yuy2_mt);
    IMFMediaType_SetGUID(yuy2_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(yuy2_mt, &MF_MT_SUBTYPE, &MFVideoFormat_YUY2);
    set_u64_pair(yuy2_mt, &MF_MT_FRAME_SIZE, 320, 240);

    topo = build_src_sink_topo(h264_mt, rgb_mt, -1, NULL);
    full = NULL;
    hr = IMFTopoLoader_Load(loader, topo, &full, NULL);
    CHECK(hr == S_OK && full != NULL, "TopoLoader H264->RGB32 default hr=0x%08lx", (unsigned long)hr);
    if (full) {
        WORD n = 0;
        IMFTopology_GetNodeCount(full, &n);
        CHECK(n == 4, "H264->RGB32 default node_count=%u", n);
        int saw_cc = 0;
        for (WORD i = 0; i < n; i++) {
            IMFTopologyNode *nd = NULL;
            IMFTopology_GetNode(full, i, &nd);
            GUID cid = { 0 };
            if (IMFTopologyNode_GetGUID(nd, &MF_TOPONODE_TRANSFORM_OBJECTID, &cid) == S_OK &&
                IsEqualGUID(&cid, &g_CLSID_CColorConv))
                saw_cc = 1;
            IMFTopologyNode_Release(nd);
        }
        CHECK(saw_cc, "H264->RGB32 default uses CColorConvertDMO");
        IMFTopology_Release(full);
    }

    /* With MF_TOPOLOGY_ENABLE_XVP_FOR_PLAYBACK = 1: converter omits MF_TOPONODE_TRANSFORM_OBJECTID */
    IMFTopology_SetUINT32(topo, &g_MF_TOPO_XVP, 1);
    full = NULL;
    hr = IMFTopoLoader_Load(loader, topo, &full, NULL);
    CHECK(hr == S_OK && full != NULL, "TopoLoader H264->RGB32 XVP hr=0x%08lx", (unsigned long)hr);
    if (full) {
        WORD n = 0;
        IMFTopology_GetNodeCount(full, &n);
        CHECK(n == 4, "H264->RGB32 XVP node_count=%u", n);
        int xvp_no_objid = 0;
        for (WORD i = 0; i < n; i++) {
            IMFTopologyNode *nd = NULL;
            IMFTopology_GetNode(full, i, &nd);
            MF_TOPOLOGY_TYPE nt = MF_TOPOLOGY_OUTPUT_NODE;
            IMFTopologyNode_GetNodeType(nd, &nt);
            if (nt == MF_TOPOLOGY_TRANSFORM_NODE) {
                UINT32 dec = 0;
                if (IMFTopologyNode_GetUINT32(nd, &MF_TOPONODE_DECODER, &dec) != S_OK) {
                    GUID cid = { 0 };
                    HRESULT ghr = IMFTopologyNode_GetGUID(nd, &MF_TOPONODE_TRANSFORM_OBJECTID, &cid);
                    CHECK(ghr == MF_E_ATTRIBUTENOTFOUND, "XVP node OBJECTID hr=0x%08lx (expected NOTFOUND)", (unsigned long)ghr);
                    if (ghr == MF_E_ATTRIBUTENOTFOUND) xvp_no_objid = 1;
                }
            }
            IMFTopologyNode_Release(nd);
        }
        CHECK(xvp_no_objid, "H264->RGB32 XVP node omits MF_TOPONODE_TRANSFORM_OBJECTID");
        IMFTopology_Release(full);
    }
    IMFTopology_Release(topo);

    /* 7c. Optional sink node returns MF_E_TOPO_UNSUPPORTED */
    topo = build_src_sink_topo(nv12_mt, nv12_mt, MF_CONNECT_AS_OPTIONAL, NULL);
    full = NULL;
    hr = IMFTopoLoader_Load(loader, topo, &full, NULL);
    CHECK(hr == MF_E_TOPO_UNSUPPORTED, "TopoLoader optional sink -> 0x%08lx", (unsigned long)hr);
    if (full) IMFTopology_Release(full);
    IMFTopology_Release(topo);

    /* 7d. Unconnectable optional transform removed & sets MF_OPTIONAL_NODE_REJECTED_MEDIA_TYPE on input topology */
    IMFTransform *opt = make_opt_mft(nv12_mt, yuy2_mt);
    topo = build_src_sink_topo(nv12_mt, nv12_mt, MF_CONNECT_DIRECT, opt);
    full = NULL;
    hr = IMFTopoLoader_Load(loader, topo, &full, NULL);
    CHECK(hr == S_OK && full != NULL, "TopoLoader unconnectable optional MFT hr=0x%08lx", (unsigned long)hr);
    if (full) {
        WORD n = 0;
        IMFTopology_GetNodeCount(full, &n);
        CHECK(n == 2, "Unconnectable optional MFT removed: node_count=%u (expected 2)", n);
        UINT32 rej = 0;
        hr = IMFTopology_GetUINT32(full, &MF_TOPOLOGY_RESOLUTION_STATUS, &rej);
        CHECK(hr == S_OK && rej == 1, "MF_TOPOLOGY_RESOLUTION_STATUS hr=0x%08lx val=%u", (unsigned long)hr, rej);
        IMFTopology_Release(full);
    }
    IMFTopology_Release(topo);
    IMFTransform_Release(opt);

    IMFMediaType_Release(h264_mt);
    IMFMediaType_Release(rgb_mt);
    IMFMediaType_Release(nv12_mt);
    IMFMediaType_Release(yuy2_mt);
    IMFTopoLoader_Release(loader);
}

/* ================================================================ 8. Review regression catches */

static void test_review_regressions(void)
{
    /* #1: Generic decoder (MSOpusDecoder) GetOutputAvailableType terminates cleanly with MF_E_NO_MORE_TYPES */
    IMFTransform *opus = NULL;
    HRESULT hr = CoCreateInstance(&g_CLSID_MSOpusDec, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&opus);
    CHECK(hr == S_OK && opus != NULL, "CoCreateInstance(MSOpusDec) hr=0x%08lx", (unsigned long)hr);
    if (opus) {
        IMFMediaType *in_mt = NULL;
        MFCreateMediaType(&in_mt);
        IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &g_MFAudioFormat_Opus);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        CHECK(IMFTransform_SetInputType(opus, 0, in_mt, 0) == S_OK, "Opus SetInputType");
        DWORD cnt = 0;
        for (; cnt < 32; cnt++) {
            IMFMediaType *out_mt = NULL;
            hr = IMFTransform_GetOutputAvailableType(opus, 0, cnt, &out_mt);
            if (hr != S_OK) break;
            if (out_mt) IMFMediaType_Release(out_mt);
        }
        CHECK(cnt > 0 && cnt < 32 && hr == MF_E_NO_MORE_TYPES,
              "Opus GetOutputAvailableType terminates cnt=%lu hr=0x%08lx", (unsigned long)cnt, (unsigned long)hr);
        IMFMediaType_Release(in_mt);
        IMFTransform_Release(opus);
    }

    /* #5: H.264 0/1 FPS does not divide-by-zero */
    IMFTransform *h264 = NULL;
    if (CoCreateInstance(&g_CLSID_MSH264Dec, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&h264) == S_OK && h264) {
        IMFMediaType *in_mt = NULL, *out_mt = NULL;
        MFCreateMediaType(&in_mt);
        IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
        set_u64_pair(in_mt, &MF_MT_FRAME_SIZE, 64, 64);
        set_u64_pair(in_mt, &MF_MT_FRAME_RATE, 0, 1);
        CHECK(IMFTransform_SetInputType(h264, 0, in_mt, 0) == S_OK, "H264 0/1 fps SetInputType");
        MFCreateMediaType(&out_mt);
        IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        set_u64_pair(out_mt, &MF_MT_FRAME_SIZE, 64, 64);
        CHECK(IMFTransform_SetOutputType(h264, 0, out_mt, 0) == S_OK, "H264 0/1 fps SetOutputType");
        IMFMediaType_Release(in_mt);
        IMFMediaType_Release(out_mt);
        IMFTransform_Release(h264);
    }

    /* #8: Y41P MFCalculateImageSize uses 12 bpp (12 bytes per 8 pixels) */
    UINT32 y41p_sz = 0;
    hr = MFCalculateImageSize(&g_MFVideoFormat_Y41P, 640, 480, &y41p_sz);
    CHECK(hr == S_OK && y41p_sz == 640u * 480u * 12u / 8u, "Y41P 640x480 size=%u (want %u)", y41p_sz, 640u * 480u * 12u / 8u);
    y41p_sz = 0;
    hr = MFCalculateImageSize(&g_MFVideoFormat_Y41P, 1, 2, &y41p_sz);
    CHECK(hr == S_OK && y41p_sz == 24u, "Y41P 1x2 size=%u (want 24)", y41p_sz);

    /* #9: Cyclic topologies (optional cycle + required transform cycle) fail cleanly without hanging */
    IMFTopoLoader *loader = NULL;
    if (MFCreateTopoLoader(&loader) == S_OK && loader) {
        IMFMediaType *nv12 = NULL;
        MFCreateMediaType(&nv12);
        IMFMediaType_SetGUID(nv12, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(nv12, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        set_u64_pair(nv12, &MF_MT_FRAME_SIZE, 64, 64);

        for (int opt_cycle = 0; opt_cycle < 2; opt_cycle++) {
            IMFTopology *topo = NULL, *full = NULL;
            IMFTopologyNode *src_n = NULL, *m1_n = NULL, *m2_n = NULL;
            IMFStreamDescriptor *sd = NULL;
            IMFPresentationDescriptor *pd = NULL;
            IMFMediaTypeHandler *sh = NULL;

            MFCreateStreamDescriptor(0, 1, &nv12, &sd);
            IMFStreamDescriptor_GetMediaTypeHandler(sd, &sh);
            IMFMediaTypeHandler_SetCurrentMediaType(sh, nv12);
            IMFMediaTypeHandler_Release(sh);
            MFCreatePresentationDescriptor(1, &sd, &pd);
            IMFPresentationDescriptor_SelectStream(pd, 0);

            MFCreateTopology(&topo);
            MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src_n);
            IMFTopologyNode_SetUnknown(src_n, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
            IMFTopologyNode_SetUnknown(src_n, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
            IMFTopology_AddNode(topo, src_n);

            IMFTransform *t1 = make_opt_mft(nv12, nv12);
            IMFTransform *t2 = make_opt_mft(nv12, nv12);
            MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &m1_n);
            IMFTopologyNode_SetObject(m1_n, (IUnknown *)t1);
            MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &m2_n);
            IMFTopologyNode_SetObject(m2_n, (IUnknown *)t2);
            if (opt_cycle) {
                IMFTopologyNode_SetUINT32(m1_n, &MF_TOPONODE_CONNECT_METHOD, MF_CONNECT_DIRECT | MF_CONNECT_AS_OPTIONAL);
                IMFTopologyNode_SetUINT32(m2_n, &MF_TOPONODE_CONNECT_METHOD, MF_CONNECT_DIRECT | MF_CONNECT_AS_OPTIONAL);
            }
            IMFTopology_AddNode(topo, m1_n);
            IMFTopology_AddNode(topo, m2_n);
            IMFTopologyNode_ConnectOutput(src_n, 0, m1_n, 0);
            IMFTopologyNode_ConnectOutput(m1_n, 0, m2_n, 0);
            IMFTopologyNode_ConnectOutput(m2_n, 0, m1_n, 0);

            hr = IMFTopoLoader_Load(loader, topo, &full, NULL);
            CHECK(FAILED(hr) && full == NULL, "Cyclic topology (opt=%d) fails cleanly hr=0x%08lx", opt_cycle, (unsigned long)hr);
            if (full) IMFTopology_Release(full);
            IMFTopology_Release(topo);
            IMFTopologyNode_Release(src_n);
            IMFTopologyNode_Release(m1_n);
            IMFTopologyNode_Release(m2_n);
            IMFTransform_Release(t1);
            IMFTransform_Release(t2);
            IMFPresentationDescriptor_Release(pd);
            IMFStreamDescriptor_Release(sd);
        }
        IMFMediaType_Release(nv12);
        IMFTopoLoader_Release(loader);
    }

    /* #12: IWMResizerProps GetFullCropRegion probes invalid pointer -> E_POINTER */
    IMFTransform *res = NULL;
    if (CoCreateInstance(&g_CLSID_CResizer, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&res) == S_OK && res) {
        MyWMResizerProps *rp = NULL;
        if (IMFTransform_QueryInterface(res, &g_IID_IWMResizerProps, (void **)&rp) == S_OK && rp) {
            LONG dummy = 0;
            hr = rp->lpVtbl->GetFullCropRegion(rp, (LONG *)(uintptr_t)0x1, &dummy, &dummy, &dummy, &dummy, &dummy, &dummy, &dummy);
            CHECK(hr == E_POINTER, "Resizer GetFullCropRegion bad ptr -> 0x%08lx", (unsigned long)hr);
            rp->lpVtbl->Release(rp);
        }
        IMFTransform_Release(res);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);

    test_msdmo_builtins();
    test_wmaudio_aec();
    test_resizer_dmo();
    test_h264_decoder();
    test_wmv_decoder();
    test_mp3_and_colorconv();
    test_topoloader_and_copier();
    test_review_regressions();

    MFShutdown();
    CoUninitialize();

    if (g_fails) {
        printf("WAVE_1318_MF_CONFORMANCE FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1318_MF_CONFORMANCE OK\n");
    return 0;
}
