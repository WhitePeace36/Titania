/*
 * Focused dual-arch regression test for Bug Hunt 83 Domain-4 Part A (w-h83-p0-wsi1):
 *   - H83-WSI-01 (P0): mfreader.cpp (MFCreateSourceReaderFromURL/FromByteStream/FromMediaSource)
 *     and mfwriter.cpp (MFCreateSinkWriterFromURL) fault-safe out poke & single guest URL snapshot.
 *   - H83-WSI-02 (P0) + H83-WSI-03 (P0) + H83-WSI-05 (P1): mfsource.cpp (SourceResolver
 *     CreateObjectFromURL/FromByteStream/Begin/End fault-safe URL/out/type, MediaSource::open
 *     OOM-guarded url_/hdr_buf).
 *   - H83-WSI-05 + H83-WSI-06 #6 + H83-AV-01 #15 + H83-DLK-13: wmvcore.cpp (Buffer::destroy
 *     safe Unlock/Release, StreamConfig/OutputProps/MutualExclusionObj/BandwidthSharingObj/
 *     Profile/SyncReader/Writer fault-safe peek/poke & SetInputSetting/GetInputSetting).
 *   - H83-WSI-06 #3/#4/#5: mftransform.cpp (MFTRegisterLocal), dshow_source.cpp
 *     (AsyncPin::Connect), mf_video_classes.cpp (MFCreate Scheme/ByteStreamPlugin,
 *     mp3dmod CreateInstance, wmasf ASFGet, ASFGUID, ASFGetDataUnitInfo).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <dshow.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

DEFINE_GUID(T_IID_IWMProfileManager,       0xd16679f2, 0x6ca0, 0x472d, 0x8d, 0x31, 0x2f, 0x5d, 0x55, 0xae, 0xee, 0xe7);
DEFINE_GUID(T_IID_IWMStreamConfig,         0x96406bdc, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(T_IID_IWMMediaProps,           0x96406bce, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(T_IID_IWMMutualExclusion,      0x96406bde, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(T_IID_IWMBandwidthSharing,     0xad694af1, 0xf8d9, 0x42f8, 0xbc, 0x47, 0x70, 0x31, 0x1b, 0x0c, 0x4f, 0x9e);
DEFINE_GUID(T_IID_IWMWriter,               0x96406bd4, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(T_IID_IWMWriterAdvanced3,      0x2cd6492d, 0x7c37, 0x4e76, 0x9d, 0x3b, 0x59, 0x26, 0x11, 0x83, 0xa2, 0x2e);
DEFINE_GUID(T_IID_IWMSyncReader,           0x9397f121, 0x7705, 0x4dc9, 0xb0, 0x49, 0x98, 0xb6, 0x98, 0x18, 0x84, 0x14);
DEFINE_GUID(T_WMMEDIATYPE_Audio,           0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_CLSID_H83_TestMFT,           0x83011440, 0x1234, 0x4567, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67);
DEFINE_GUID(T_MFT_CATEGORY_AUDIO_EFFECT,   0x11064c48, 0x3648, 0x4ed0, 0x93, 0x2e, 0x05, 0xce, 0x8a, 0xc8, 0x11, 0xb7);
DEFINE_GUID(T_ASF_Header_Object,           0x75b22630, 0x668e, 0x11cf, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c);
DEFINE_GUID(T_ASF_Stream_Props_Object,     0xb7dc0791, 0xa9b7, 0x11cf, 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65);
DEFINE_GUID(T_CLSID_AsyncReader,           0xe436ebb5, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);

static size_t build_wav(unsigned char *buf, size_t cap, uint16_t ch, uint32_t rate, uint16_t bits, uint32_t frames)
{
    uint16_t align = ch * (bits / 8);
    uint32_t data_sz = frames * align;
    uint32_t total = 44 + data_sz;
    if (cap < total) return 0;
    memset(buf, 0, total);
    memcpy(buf + 0, "RIFF", 4);
    uint32_t riff_sz = total - 8;
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16, avg = rate * align;
    uint16_t tag = 1;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    for (uint32_t i = 0; i < data_sz; i++) buf[44 + i] = (unsigned char)((i * 13 + 5) & 0xFF);
    return total;
}

static IMFByteStream *make_mem_bytestream(const void *data, size_t sz)
{
    IStream *stm = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) || !stm) return NULL;
    if (sz) {
        ULONG wr = 0;
        IStream_Write(stm, data, (ULONG)sz, &wr);
        LARGE_INTEGER z = { 0 };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    }
    IMFByteStream *bs = NULL;
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *bs_on_stm_t)(IStream *, IMFByteStream **);
    bs_on_stm_t fn = hmf ? (bs_on_stm_t)(void *)GetProcAddress(hmf, "MFCreateMFByteStreamOnStream") : NULL;
    HRESULT hr = fn ? fn(stm, &bs) : E_FAIL;
    if (hmf) FreeLibrary(hmf);
    IStream_Release(stm);
    return SUCCEEDED(hr) ? bs : NULL;
}

/* Minimal dummy IMFAsyncCallback for BeginCreateObjectFromURL/ByteStream tests */
typedef struct {
    const IMFAsyncCallbackVtbl *lpVtbl;
    LONG refs;
} DummyCb;

static HRESULT WINAPI dcb_qi(IMFAsyncCallback *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = self;
        InterlockedIncrement(&((DummyCb *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dcb_addref(IMFAsyncCallback *self) { return (ULONG)InterlockedIncrement(&((DummyCb *)self)->refs); }
static ULONG WINAPI dcb_release(IMFAsyncCallback *self) { return (ULONG)InterlockedDecrement(&((DummyCb *)self)->refs); }
static HRESULT WINAPI dcb_getparams(IMFAsyncCallback *self, DWORD *f, DWORD *q) { (void)self; *f = 0; *q = 0; return S_OK; }
static HRESULT WINAPI dcb_invoke(IMFAsyncCallback *self, IMFAsyncResult *r) { (void)self; (void)r; return S_OK; }
static const IMFAsyncCallbackVtbl g_dcb_vtbl = { dcb_qi, dcb_addref, dcb_release, dcb_getparams, dcb_invoke };

/* Minimal dummy IUnknown for MFTRegisterLocal / MFGetMultipleServiceProviders tests */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;
static HRESULT WINAPI dunk_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; InterlockedIncrement(&((DummyUnk *)s)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dunk_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyUnk *)s)->refs); }
static ULONG WINAPI dunk_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyUnk *)s)->refs); }
static const IUnknownVtbl g_dunk_vtbl = { dunk_qi, dunk_addref, dunk_release };

/* ================================================================ 1. H83-WSI-01 */
static void test_wsi01_reader_writer(const WCHAR *wav_path, IMFByteStream *bs)
{
    HMODULE hrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(hrw != NULL, "LoadLibrary(mfreadwrite) failed");
    if (!hrw) return;

    typedef HRESULT (WINAPI *from_url_t)(LPCWSTR, IMFAttributes *, IMFSourceReader **);
    typedef HRESULT (WINAPI *from_bs_t)(IMFByteStream *, IMFAttributes *, IMFSourceReader **);
    typedef HRESULT (WINAPI *from_ms_t)(IMFMediaSource *, IMFAttributes *, IMFSourceReader **);
    typedef HRESULT (WINAPI *sw_url_t)(LPCWSTR, IMFByteStream *, IMFAttributes *, IMFSinkWriter **);

    from_url_t pFromUrl = (from_url_t)(void *)GetProcAddress(hrw, "MFCreateSourceReaderFromURL");
    from_bs_t  pFromBs  = (from_bs_t)(void *)GetProcAddress(hrw, "MFCreateSourceReaderFromByteStream");
    from_ms_t  pFromMs  = (from_ms_t)(void *)GetProcAddress(hrw, "MFCreateSourceReaderFromMediaSource");
    sw_url_t   pSwUrl   = (sw_url_t)(void *)GetProcAddress(hrw, "MFCreateSinkWriterFromURL");
    CHECK(pFromUrl && pFromBs && pFromMs && pSwUrl, "mfreadwrite exports missing");
    if (!pFromUrl || !pFromBs || !pFromMs || !pSwUrl) { FreeLibrary(hrw); return; }

    IMFSourceReader *sr = NULL;
    HRESULT hr = pFromUrl((LPCWSTR)g_na_page, NULL, &sr);
    CHECK(hr == E_INVALIDARG && sr == NULL, "FromURL(na_url) hr=0x%08lx sr=%p", (unsigned long)hr, (void *)sr);
    hr = pFromUrl(wav_path, NULL, (IMFSourceReader **)g_ro_page);
    CHECK(hr == E_POINTER, "FromURL(ro_out) hr=0x%08lx", (unsigned long)hr);
    hr = pFromUrl(wav_path, NULL, (IMFSourceReader **)g_na_page);
    CHECK(hr == E_POINTER, "FromURL(na_out) hr=0x%08lx", (unsigned long)hr);

    hr = pFromUrl(wav_path, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "FromURL(valid) hr=0x%08lx sr=%p", (unsigned long)hr, (void *)sr);
    if (sr) IMFSourceReader_Release(sr);

    hr = pFromBs(bs, NULL, (IMFSourceReader **)g_ro_page);
    CHECK(hr == E_POINTER, "FromByteStream(ro_out) hr=0x%08lx", (unsigned long)hr);
    hr = pFromBs(bs, NULL, (IMFSourceReader **)g_na_page);
    CHECK(hr == E_POINTER, "FromByteStream(na_out) hr=0x%08lx", (unsigned long)hr);
    sr = NULL;
    hr = pFromBs(bs, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "FromByteStream(valid) hr=0x%08lx", (unsigned long)hr);
    if (sr) IMFSourceReader_Release(sr);

    /* FromMediaSource bad out pointer */
    IMFSourceResolver *res = NULL;
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *mk_res_t)(IMFSourceResolver **);
    mk_res_t pMkRes = hmf ? (mk_res_t)(void *)GetProcAddress(hmf, "MFCreateSourceResolver") : NULL;
    if (pMkRes && SUCCEEDED(pMkRes(&res)) && res) {
        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
        if (SUCCEEDED(hr) && unk) {
            IMFMediaSource *ms = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms)) && ms) {
                hr = pFromMs(ms, NULL, (IMFSourceReader **)g_ro_page);
                CHECK(hr == E_POINTER, "FromMediaSource(ro_out) hr=0x%08lx", (unsigned long)hr);
                sr = NULL;
                hr = pFromMs(ms, NULL, &sr);
                CHECK(SUCCEEDED(hr) && sr != NULL, "FromMediaSource(valid) hr=0x%08lx", (unsigned long)hr);
                if (sr) IMFSourceReader_Release(sr);
                IMFMediaSource_Shutdown(ms);
                IMFMediaSource_Release(ms);
            }
            IUnknown_Release(unk);
        }
        IMFSourceResolver_Release(res);
    }
    if (hmf) FreeLibrary(hmf);

    /* SinkWriterFromURL: unmapped URL and RO out */
    IMFSinkWriter *sw = NULL;
    hr = pSwUrl((LPCWSTR)g_na_page, NULL, NULL, &sw);
    CHECK(hr == E_INVALIDARG && sw == NULL, "SinkWriterFromURL(na_url) hr=0x%08lx", (unsigned long)hr);
    hr = pSwUrl((LPCWSTR)g_na_page, bs, NULL, &sw);
    CHECK(hr == E_INVALIDARG && sw == NULL, "SinkWriterFromURL(na_url,bs) hr=0x%08lx", (unsigned long)hr);
    hr = pSwUrl(L"C:\\tmp.wav", NULL, NULL, (IMFSinkWriter **)g_ro_page);
    CHECK(hr == E_POINTER, "SinkWriterFromURL(ro_out) hr=0x%08lx", (unsigned long)hr);

    WCHAR tmpdir[MAX_PATH] = { 0 }, outwav[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(outwav, L"%sh83_wsi1_sw_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
    sw = NULL;
    hr = pSwUrl(outwav, NULL, NULL, &sw);
    CHECK(SUCCEEDED(hr) && sw != NULL, "SinkWriterFromURL(valid wav) hr=0x%08lx", (unsigned long)hr);
    if (sw) IMFSinkWriter_Release(sw);
    DeleteFileW(outwav);

    FreeLibrary(hrw);
}

/* ================================================================ 2. H83-WSI-02/03/05 */
static void test_wsi02_05_source_resolver(const WCHAR *wav_path, IMFByteStream *bs)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *mk_res_t)(IMFSourceResolver **);
    mk_res_t pMkRes = hmf ? (mk_res_t)(void *)GetProcAddress(hmf, "MFCreateSourceResolver") : NULL;
    CHECK(pMkRes != NULL, "MFCreateSourceResolver missing");
    if (!pMkRes) { if (hmf) FreeLibrary(hmf); return; }

    IMFSourceResolver *res = NULL;
    HRESULT hr = pMkRes(&res);
    CHECK(SUCCEEDED(hr) && res != NULL, "MFCreateSourceResolver hr=0x%08lx", (unsigned long)hr);
    if (!res) { if (hmf) FreeLibrary(hmf); return; }

    MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
    IUnknown *unk = NULL;

    /* CreateObjectFromURL bad url / type / out */
    hr = IMFSourceResolver_CreateObjectFromURL(res, (LPCWSTR)g_na_page, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
    CHECK(hr == E_POINTER && unk == NULL, "CreateObjectFromURL(na_url) hr=0x%08lx", (unsigned long)hr);
    hr = IMFSourceResolver_CreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, (MF_OBJECT_TYPE *)g_ro_page, &unk);
    CHECK(hr == E_POINTER, "CreateObjectFromURL(ro_type) hr=0x%08lx", (unsigned long)hr);
    hr = IMFSourceResolver_CreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, (IUnknown **)g_ro_page);
    CHECK(hr == E_POINTER, "CreateObjectFromURL(ro_out) hr=0x%08lx", (unsigned long)hr);

    /* CreateObjectFromByteStream bad optional url */
    hr = IMFSourceResolver_CreateObjectFromByteStream(res, bs, (LPCWSTR)g_na_page, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
    CHECK(hr == E_POINTER && unk == NULL, "CreateObjectFromByteStream(na_url) hr=0x%08lx", (unsigned long)hr);
    hr = IMFSourceResolver_CreateObjectFromByteStream(res, bs, NULL, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
    CHECK(SUCCEEDED(hr) && unk != NULL && otype == MF_OBJECT_MEDIASOURCE, "CreateObjectFromByteStream(valid) hr=0x%08lx", (unsigned long)hr);
    if (unk) {
        IMFMediaSource *ms = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms)) && ms) {
            IMFMediaSource_Shutdown(ms);
            IMFMediaSource_Release(ms);
        }
        IUnknown_Release(unk);
    }

    /* BeginCreateObjectFromURL / FromByteStream bad url & ro cancel */
    DummyCb cb = { &g_dcb_vtbl, 1 };
    IUnknown *cancel = NULL;
    hr = IMFSourceResolver_BeginCreateObjectFromURL(res, (LPCWSTR)g_na_page, MF_RESOLUTION_MEDIASOURCE, NULL, &cancel, (IMFAsyncCallback *)&cb, NULL);
    CHECK(hr == E_POINTER && cancel == NULL, "BeginCreateObjectFromURL(na_url) hr=0x%08lx", (unsigned long)hr);
    hr = IMFSourceResolver_BeginCreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, (IUnknown **)g_ro_page, (IMFAsyncCallback *)&cb, NULL);
    CHECK(hr == E_POINTER, "BeginCreateObjectFromURL(ro_cancel) hr=0x%08lx", (unsigned long)hr);
    hr = IMFSourceResolver_BeginCreateObjectFromByteStream(res, bs, (LPCWSTR)g_na_page, MF_RESOLUTION_MEDIASOURCE, NULL, &cancel, (IMFAsyncCallback *)&cb, NULL);
    CHECK(hr == E_POINTER && cancel == NULL, "BeginCreateObjectFromByteStream(na_url) hr=0x%08lx", (unsigned long)hr);

    /* EndCreateObjectFromURL bad type/out */
    hr = IMFSourceResolver_EndCreateObjectFromURL(res, (IMFAsyncResult *)g_na_page, (MF_OBJECT_TYPE *)g_ro_page, &unk);
    CHECK(hr == E_POINTER, "EndCreateObjectFromURL(ro_type) hr=0x%08lx", (unsigned long)hr);

    /* Happy path CreateObjectFromURL */
    unk = NULL; otype = MF_OBJECT_INVALID;
    hr = IMFSourceResolver_CreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
    CHECK(SUCCEEDED(hr) && unk != NULL && otype == MF_OBJECT_MEDIASOURCE, "CreateObjectFromURL(valid) hr=0x%08lx", (unsigned long)hr);
    if (unk) {
        IMFMediaSource *ms = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms)) && ms) {
            IMFMediaSource_Shutdown(ms);
            IMFMediaSource_Release(ms);
        }
        IUnknown_Release(unk);
    }

    IMFSourceResolver_Release(res);
    if (hmf) FreeLibrary(hmf);
}

/* ================================================================ 3. WMVCore */
/* Minimal COM vtable structs for wmvcore interfaces */
typedef struct IWMMediaProps_t IWMMediaProps_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMMediaProps_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMMediaProps_t *);
    ULONG   (WINAPI *Release)(IWMMediaProps_t *);
    HRESULT (WINAPI *GetType)(IWMMediaProps_t *, GUID *);
    HRESULT (WINAPI *GetMediaType)(IWMMediaProps_t *, void *, DWORD *);
    HRESULT (WINAPI *SetMediaType)(IWMMediaProps_t *, void *);
} IWMMediaPropsVtbl_t;
struct IWMMediaProps_t { const IWMMediaPropsVtbl_t *lpVtbl; };

typedef struct IWMStreamConfig_t IWMStreamConfig_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMStreamConfig_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMStreamConfig_t *);
    ULONG   (WINAPI *Release)(IWMStreamConfig_t *);
    HRESULT (WINAPI *GetStreamType)(IWMStreamConfig_t *, GUID *);
    HRESULT (WINAPI *GetStreamNumber)(IWMStreamConfig_t *, WORD *);
    HRESULT (WINAPI *SetStreamNumber)(IWMStreamConfig_t *, WORD);
    HRESULT (WINAPI *GetStreamName)(IWMStreamConfig_t *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetStreamName)(IWMStreamConfig_t *, const WCHAR *);
    HRESULT (WINAPI *GetConnectionName)(IWMStreamConfig_t *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetConnectionName)(IWMStreamConfig_t *, const WCHAR *);
    HRESULT (WINAPI *GetBitrate)(IWMStreamConfig_t *, DWORD *);
    HRESULT (WINAPI *SetBitrate)(IWMStreamConfig_t *, DWORD);
    HRESULT (WINAPI *GetBufferWindow)(IWMStreamConfig_t *, DWORD *);
    HRESULT (WINAPI *SetBufferWindow)(IWMStreamConfig_t *, DWORD);
} IWMStreamConfigVtbl_t;
struct IWMStreamConfig_t { const IWMStreamConfigVtbl_t *lpVtbl; };

typedef struct IWMMutualExclusion_t IWMMutualExclusion_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMMutualExclusion_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMMutualExclusion_t *);
    ULONG   (WINAPI *Release)(IWMMutualExclusion_t *);
    HRESULT (WINAPI *GetStreams)(IWMMutualExclusion_t *, WORD *, WORD *);
    HRESULT (WINAPI *AddStream)(IWMMutualExclusion_t *, WORD);
    HRESULT (WINAPI *RemoveStream)(IWMMutualExclusion_t *, WORD);
    HRESULT (WINAPI *GetType)(IWMMutualExclusion_t *, GUID *);
    HRESULT (WINAPI *SetType)(IWMMutualExclusion_t *, REFGUID);
} IWMMutualExclusionVtbl_t;
struct IWMMutualExclusion_t { const IWMMutualExclusionVtbl_t *lpVtbl; };

typedef struct IWMBandwidthSharing_t IWMBandwidthSharing_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMBandwidthSharing_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMBandwidthSharing_t *);
    ULONG   (WINAPI *Release)(IWMBandwidthSharing_t *);
    HRESULT (WINAPI *GetStreams)(IWMBandwidthSharing_t *, WORD *, WORD *);
    HRESULT (WINAPI *AddStream)(IWMBandwidthSharing_t *, WORD);
    HRESULT (WINAPI *RemoveStream)(IWMBandwidthSharing_t *, WORD);
    HRESULT (WINAPI *GetType)(IWMBandwidthSharing_t *, GUID *);
    HRESULT (WINAPI *SetType)(IWMBandwidthSharing_t *, REFGUID);
    HRESULT (WINAPI *GetBandwidth)(IWMBandwidthSharing_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *SetBandwidth)(IWMBandwidthSharing_t *, DWORD, DWORD);
} IWMBandwidthSharingVtbl_t;
struct IWMBandwidthSharing_t { const IWMBandwidthSharingVtbl_t *lpVtbl; };

typedef struct IWMProfile3_t IWMProfile3_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMProfile3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMProfile3_t *);
    ULONG   (WINAPI *Release)(IWMProfile3_t *);
    HRESULT (WINAPI *GetVersion)(IWMProfile3_t *, DWORD *);
    HRESULT (WINAPI *GetName)(IWMProfile3_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetName)(IWMProfile3_t *, const WCHAR *);
    HRESULT (WINAPI *GetDescription)(IWMProfile3_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetDescription)(IWMProfile3_t *, const WCHAR *);
    HRESULT (WINAPI *GetStreamCount)(IWMProfile3_t *, DWORD *);
    HRESULT (WINAPI *GetStream)(IWMProfile3_t *, DWORD, IWMStreamConfig_t **);
    HRESULT (WINAPI *GetStreamByNumber)(IWMProfile3_t *, WORD, IWMStreamConfig_t **);
    HRESULT (WINAPI *RemoveStream)(IWMProfile3_t *, IWMStreamConfig_t *);
    HRESULT (WINAPI *RemoveStreamByNumber)(IWMProfile3_t *, WORD);
    HRESULT (WINAPI *AddStream)(IWMProfile3_t *, IWMStreamConfig_t *);
    HRESULT (WINAPI *ReconfigStream)(IWMProfile3_t *, IWMStreamConfig_t *);
    HRESULT (WINAPI *CreateNewStream)(IWMProfile3_t *, REFGUID, IWMStreamConfig_t **);
    HRESULT (WINAPI *GetMutualExclusionCount)(IWMProfile3_t *, DWORD *);
    HRESULT (WINAPI *GetMutualExclusion)(IWMProfile3_t *, DWORD, IWMMutualExclusion_t **);
    HRESULT (WINAPI *RemoveMutualExclusion)(IWMProfile3_t *, IWMMutualExclusion_t *);
    HRESULT (WINAPI *AddMutualExclusion)(IWMProfile3_t *, IWMMutualExclusion_t *);
    HRESULT (WINAPI *CreateNewMutualExclusion)(IWMProfile3_t *, IWMMutualExclusion_t **);
    HRESULT (WINAPI *GetProfileID)(IWMProfile3_t *, GUID *);
    HRESULT (WINAPI *GetStorageFormat)(IWMProfile3_t *, DWORD *);
    HRESULT (WINAPI *SetStorageFormat)(IWMProfile3_t *, DWORD);
    HRESULT (WINAPI *GetBandwidthSharingCount)(IWMProfile3_t *, DWORD *);
    HRESULT (WINAPI *GetBandwidthSharing)(IWMProfile3_t *, DWORD, IWMBandwidthSharing_t **);
    HRESULT (WINAPI *RemoveBandwidthSharing)(IWMProfile3_t *, IWMBandwidthSharing_t *);
    HRESULT (WINAPI *AddBandwidthSharing)(IWMProfile3_t *, IWMBandwidthSharing_t *);
    HRESULT (WINAPI *CreateNewBandwidthSharing)(IWMProfile3_t *, IWMBandwidthSharing_t **);
} IWMProfile3Vtbl_t;
struct IWMProfile3_t { const IWMProfile3Vtbl_t *lpVtbl; };

typedef struct IWMProfileManager_t IWMProfileManager_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMProfileManager_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMProfileManager_t *);
    ULONG   (WINAPI *Release)(IWMProfileManager_t *);
    HRESULT (WINAPI *CreateEmptyProfile)(IWMProfileManager_t *, DWORD, IWMProfile3_t **);
    HRESULT (WINAPI *LoadProfileByID)(IWMProfileManager_t *, REFGUID, IWMProfile3_t **);
    HRESULT (WINAPI *LoadProfileByData)(IWMProfileManager_t *, const WCHAR *, IWMProfile3_t **);
} IWMProfileManagerVtbl_t;
struct IWMProfileManager_t { const IWMProfileManagerVtbl_t *lpVtbl; };

typedef struct IWMWriterAdvanced3_t IWMWriterAdvanced3_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMWriterAdvanced3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMWriterAdvanced3_t *);
    ULONG   (WINAPI *Release)(IWMWriterAdvanced3_t *);
    void *pad[11]; /* slots 3..13 */
    HRESULT (WINAPI *GetInputSetting)(IWMWriterAdvanced3_t *, DWORD, const WCHAR *, int *, BYTE *, WORD *);
    HRESULT (WINAPI *SetInputSetting)(IWMWriterAdvanced3_t *, DWORD, const WCHAR *, int, const BYTE *, WORD);
    HRESULT (WINAPI *GetStatisticsEx)(IWMWriterAdvanced3_t *, WORD, void *);
    HRESULT (WINAPI *SetNonBlocking)(IWMWriterAdvanced3_t *);
} IWMWriterAdvanced3Vtbl_t;
struct IWMWriterAdvanced3_t { const IWMWriterAdvanced3Vtbl_t *lpVtbl; };

typedef struct INSSBuffer_t INSSBuffer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(INSSBuffer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INSSBuffer_t *);
    ULONG   (WINAPI *Release)(INSSBuffer_t *);
    HRESULT (WINAPI *GetLength)(INSSBuffer_t *, DWORD *);
    HRESULT (WINAPI *SetLength)(INSSBuffer_t *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(INSSBuffer_t *, DWORD *);
    HRESULT (WINAPI *GetBuffer)(INSSBuffer_t *, BYTE **);
    HRESULT (WINAPI *GetBufferAndLength)(INSSBuffer_t *, BYTE **, DWORD *);
} INSSBufferVtbl_t;
struct INSSBuffer_t { const INSSBufferVtbl_t *lpVtbl; };

typedef struct IWMSyncReader_t IWMSyncReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMSyncReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMSyncReader_t *);
    ULONG   (WINAPI *Release)(IWMSyncReader_t *);
    HRESULT (WINAPI *Open)(IWMSyncReader_t *, const WCHAR *);
    HRESULT (WINAPI *Close)(IWMSyncReader_t *);
    HRESULT (WINAPI *SetRange)(IWMSyncReader_t *, uint64_t, int64_t);
    HRESULT (WINAPI *SetRangeByFrame)(IWMSyncReader_t *, WORD, uint64_t, int64_t);
    HRESULT (WINAPI *GetNextSample)(IWMSyncReader_t *, WORD, INSSBuffer_t **, uint64_t *, uint64_t *, DWORD *, DWORD *, WORD *);
} IWMSyncReaderVtbl_t;
struct IWMSyncReader_t { const IWMSyncReaderVtbl_t *lpVtbl; };

static void test_wmvcore_all(const WCHAR *wav_path)
{
    HMODULE hwm = LoadLibraryA("wmvcore.dll");
    CHECK(hwm != NULL, "LoadLibrary(wmvcore) failed");
    if (!hwm) return;

    typedef HRESULT (WINAPI *mk_pm_t)(IWMProfileManager_t **);
    typedef HRESULT (WINAPI *mk_wr_t)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *mk_sr_t)(IUnknown *, DWORD, IWMSyncReader_t **);
    mk_pm_t pMkPm = (mk_pm_t)(void *)GetProcAddress(hwm, "WMCreateProfileManager");
    mk_wr_t pMkWr = (mk_wr_t)(void *)GetProcAddress(hwm, "WMCreateWriter");
    mk_sr_t pMkSr = (mk_sr_t)(void *)GetProcAddress(hwm, "WMCreateSyncReader");
    CHECK(pMkPm && pMkWr && pMkSr, "wmvcore exports missing");

    if (pMkPm) {
        IWMProfileManager_t *pm = NULL;
        HRESULT hr = pMkPm(&pm);
        CHECK(SUCCEEDED(hr) && pm != NULL, "WMCreateProfileManager hr=0x%08lx", (unsigned long)hr);
        if (pm) {
            IWMProfile3_t *prof = NULL;
            hr = pm->lpVtbl->CreateEmptyProfile(pm, 0x90000, (IWMProfile3_t **)g_ro_page);
            CHECK(hr == E_POINTER, "CreateEmptyProfile(ro_out) hr=0x%08lx", (unsigned long)hr);
            hr = pm->lpVtbl->LoadProfileByID(pm, (REFGUID)g_na_page, &prof);
            CHECK(hr == E_INVALIDARG && prof == NULL, "LoadProfileByID(na_guid) hr=0x%08lx", (unsigned long)hr);
            hr = pm->lpVtbl->CreateEmptyProfile(pm, 0x90000, &prof);
            CHECK(SUCCEEDED(hr) && prof != NULL, "CreateEmptyProfile(valid) hr=0x%08lx", (unsigned long)hr);
            if (prof) {
                IWMStreamConfig_t *sc = NULL;
                hr = prof->lpVtbl->CreateNewStream(prof, (REFGUID)g_na_page, &sc);
                CHECK(hr == E_INVALIDARG && sc == NULL, "CreateNewStream(na_guid) hr=0x%08lx", (unsigned long)hr);
                hr = prof->lpVtbl->CreateNewStream(prof, &T_WMMEDIATYPE_Audio, (IWMStreamConfig_t **)g_ro_page);
                CHECK(hr == E_POINTER, "CreateNewStream(ro_out) hr=0x%08lx", (unsigned long)hr);
                hr = prof->lpVtbl->CreateNewStream(prof, &T_WMMEDIATYPE_Audio, &sc);
                CHECK(SUCCEEDED(hr) && sc != NULL, "CreateNewStream(valid) hr=0x%08lx", (unsigned long)hr);
                if (sc) {
                    void *pvoid = NULL;
                    hr = sc->lpVtbl->QueryInterface(sc, (REFIID)g_na_page, &pvoid);
                    CHECK(hr == E_POINTER && pvoid == NULL, "StreamConfig::QI(na_iid) hr=0x%08lx", (unsigned long)hr);
                    hr = sc->lpVtbl->QueryInterface(sc, &T_IID_IWMMediaProps, (void **)g_ro_page);
                    CHECK(hr == E_POINTER, "StreamConfig::QI(ro_out) hr=0x%08lx", (unsigned long)hr);
                    hr = sc->lpVtbl->SetStreamName(sc, (const WCHAR *)g_na_page);
                    CHECK(hr == E_POINTER, "SetStreamName(na) hr=0x%08lx", (unsigned long)hr);
                    hr = sc->lpVtbl->SetConnectionName(sc, (const WCHAR *)g_na_page);
                    CHECK(hr == E_POINTER, "SetConnectionName(na) hr=0x%08lx", (unsigned long)hr);
                    hr = sc->lpVtbl->SetStreamName(sc, L"H83Audio");
                    CHECK(SUCCEEDED(hr), "SetStreamName(valid) hr=0x%08lx", (unsigned long)hr);
                    hr = sc->lpVtbl->SetConnectionName(sc, L"Conn83");
                    CHECK(SUCCEEDED(hr), "SetConnectionName(valid) hr=0x%08lx", (unsigned long)hr);
                    WCHAR buf[32] = { 0 }; WORD cch = 32;
                    hr = sc->lpVtbl->GetStreamName(sc, buf, &cch);
                    CHECK(SUCCEEDED(hr) && wcscmp(buf, L"H83Audio") == 0, "GetStreamName round-trip hr=0x%08lx", (unsigned long)hr);
                    IWMMediaProps_t *mp = NULL;
                    hr = sc->lpVtbl->QueryInterface(sc, &T_IID_IWMMediaProps, (void **)&mp);
                    CHECK(SUCCEEDED(hr) && mp != NULL, "StreamConfig::QI(IWMMediaProps) hr=0x%08lx", (unsigned long)hr);
                    if (mp) {
                        hr = mp->lpVtbl->SetMediaType(mp, g_na_page);
                        CHECK(hr == E_POINTER, "MediaProps::SetMediaType(na) hr=0x%08lx", (unsigned long)hr);
                        mp->lpVtbl->Release(mp);
                    }
                    sc->lpVtbl->Release(sc);
                }
                IWMMutualExclusion_t *me = NULL;
                hr = prof->lpVtbl->CreateNewMutualExclusion(prof, &me);
                CHECK(SUCCEEDED(hr) && me != NULL, "CreateNewMutualExclusion hr=0x%08lx", (unsigned long)hr);
                if (me) {
                    hr = me->lpVtbl->SetType(me, (REFGUID)g_na_page);
                    CHECK(hr == E_INVALIDARG, "MutualExclusion::SetType(na) hr=0x%08lx", (unsigned long)hr);
                    hr = me->lpVtbl->GetType(me, (GUID *)g_ro_page);
                    CHECK(hr == E_POINTER, "MutualExclusion::GetType(ro) hr=0x%08lx", (unsigned long)hr);
                    hr = me->lpVtbl->SetType(me, &T_WMMEDIATYPE_Audio);
                    CHECK(SUCCEEDED(hr), "MutualExclusion::SetType(valid) hr=0x%08lx", (unsigned long)hr);
                    GUID g = { 0 };
                    hr = me->lpVtbl->GetType(me, &g);
                    CHECK(SUCCEEDED(hr) && IsEqualGUID(&g, &T_WMMEDIATYPE_Audio), "MutualExclusion::GetType round-trip");
                    me->lpVtbl->Release(me);
                }
                IWMBandwidthSharing_t *bs = NULL;
                hr = prof->lpVtbl->CreateNewBandwidthSharing(prof, &bs);
                CHECK(SUCCEEDED(hr) && bs != NULL, "CreateNewBandwidthSharing hr=0x%08lx", (unsigned long)hr);
                if (bs) {
                    hr = bs->lpVtbl->SetType(bs, (REFGUID)g_na_page);
                    CHECK(hr == E_INVALIDARG, "BandwidthSharing::SetType(na) hr=0x%08lx", (unsigned long)hr);
                    hr = bs->lpVtbl->GetType(bs, (GUID *)g_ro_page);
                    CHECK(hr == E_POINTER, "BandwidthSharing::GetType(ro) hr=0x%08lx", (unsigned long)hr);
                    DWORD br = 0, bw = 0;
                    hr = bs->lpVtbl->GetBandwidth(bs, (DWORD *)g_ro_page, &bw);
                    CHECK(hr == E_POINTER, "BandwidthSharing::GetBandwidth(ro) hr=0x%08lx", (unsigned long)hr);
                    bs->lpVtbl->SetBandwidth(bs, 128000, 3000);
                    hr = bs->lpVtbl->GetBandwidth(bs, &br, &bw);
                    CHECK(SUCCEEDED(hr) && br == 128000 && bw == 3000, "GetBandwidth round-trip");
                    bs->lpVtbl->Release(bs);
                }
                prof->lpVtbl->Release(prof);
            }
            pm->lpVtbl->Release(pm);
        }
    }

    if (pMkWr) {
        IUnknown *wr = NULL;
        HRESULT hr = pMkWr(NULL, &wr);
        CHECK(SUCCEEDED(hr) && wr != NULL, "WMCreateWriter hr=0x%08lx", (unsigned long)hr);
        if (wr) {
            void *pvoid = NULL;
            hr = IUnknown_QueryInterface(wr, (REFIID)g_na_page, &pvoid);
            CHECK(hr == E_POINTER && pvoid == NULL, "Writer::QI(na_iid) hr=0x%08lx", (unsigned long)hr);
            hr = IUnknown_QueryInterface(wr, &T_IID_IWMWriterAdvanced3, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "Writer::QI(ro_out) hr=0x%08lx", (unsigned long)hr);
            /* Also exercise Buffer(DWORD) + Buffer::destroy() without requiring FFmpeg */
            typedef struct {
                void *pad[13]; /* slots 0..12 */
                HRESULT (WINAPI *AllocateSample)(IUnknown *, DWORD, INSSBuffer_t **);
            } IWMWriterAllocVtbl_t;
            INSSBuffer_t *abuf = NULL;
            hr = (*(const IWMWriterAllocVtbl_t *const *)wr)->AllocateSample(wr, 128, &abuf);
            CHECK(SUCCEEDED(hr) && abuf != NULL, "Writer::AllocateSample hr=0x%08lx", (unsigned long)hr);
            if (abuf) {
                BYTE *aptr = NULL; DWORD alen = 0;
                CHECK(abuf->lpVtbl->GetBufferAndLength(abuf, (BYTE **)g_ro_page, &alen) == E_POINTER, "Buffer(own)::GetBufferAndLength(ro)");
                CHECK(SUCCEEDED(abuf->lpVtbl->GetBufferAndLength(abuf, &aptr, &alen)) && aptr && alen == 128, "Buffer(own)::GetBufferAndLength(valid)");
                abuf->lpVtbl->Release(abuf);
            }
            IWMWriterAdvanced3_t *adv = NULL;
            hr = IUnknown_QueryInterface(wr, &T_IID_IWMWriterAdvanced3, (void **)&adv);
            CHECK(SUCCEEDED(hr) && adv != NULL, "Writer::QI(IWMWriterAdvanced3) hr=0x%08lx", (unsigned long)hr);
            if (adv) {
                /* H83-AV-01 #15 SetInputSetting + GetInputSetting + GetStatisticsEx */
                hr = adv->lpVtbl->SetInputSetting(adv, 0, L"VBREnabled", 0, (const BYTE *)g_na_page, 4);
                CHECK(hr == E_INVALIDARG, "SetInputSetting(na_val) hr=0x%08lx", (unsigned long)hr);
                DWORD v = 1;
                hr = adv->lpVtbl->SetInputSetting(adv, 0, L"VBREnabled", 0, (const BYTE *)&v, sizeof(v));
                CHECK(SUCCEEDED(hr), "SetInputSetting(valid) hr=0x%08lx", (unsigned long)hr);
                int rtype = -1; DWORD rval = 0; WORD rlen = sizeof(rval);
                hr = adv->lpVtbl->GetInputSetting(adv, 0, L"VBREnabled", (int *)g_ro_page, (BYTE *)&rval, &rlen);
                CHECK(hr == E_POINTER, "GetInputSetting(ro_type) hr=0x%08lx", (unsigned long)hr);
                hr = adv->lpVtbl->GetInputSetting(adv, 0, L"VBREnabled", &rtype, (BYTE *)g_ro_page, &rlen);
                CHECK(hr == E_POINTER, "GetInputSetting(ro_val) hr=0x%08lx", (unsigned long)hr);
                hr = adv->lpVtbl->GetInputSetting(adv, 0, L"VBREnabled", &rtype, (BYTE *)&rval, &rlen);
                CHECK(SUCCEEDED(hr) && rtype == 0 && rlen == 4 && rval == 1,
                      "GetInputSetting round-trip hr=0x%08lx t=%d len=%u val=%lu", (unsigned long)hr, rtype, rlen, (unsigned long)rval);
                hr = adv->lpVtbl->GetStatisticsEx(adv, 0, g_ro_page);
                CHECK(hr == E_POINTER, "GetStatisticsEx(ro) hr=0x%08lx", (unsigned long)hr);
                BYTE stats[64] = { 0 };
                hr = adv->lpVtbl->GetStatisticsEx(adv, 0, stats);
                CHECK(SUCCEEDED(hr), "GetStatisticsEx(valid) hr=0x%08lx", (unsigned long)hr);
                adv->lpVtbl->Release(adv);
            }
            IUnknown_Release(wr);
        }
    }

    if (pMkSr) {
        IWMSyncReader_t *sr = NULL;
        HRESULT hr = pMkSr(NULL, 0, &sr);
        CHECK(SUCCEEDED(hr) && sr != NULL, "WMCreateSyncReader hr=0x%08lx", (unsigned long)hr);
        if (sr) {
            void *pvoid = NULL;
            hr = sr->lpVtbl->QueryInterface(sr, (REFIID)g_na_page, &pvoid);
            CHECK(hr == E_POINTER && pvoid == NULL, "SyncReader::QI(na_iid) hr=0x%08lx", (unsigned long)hr);
            hr = sr->lpVtbl->QueryInterface(sr, &T_IID_IWMSyncReader, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "SyncReader::QI(ro_out) hr=0x%08lx", (unsigned long)hr);
            hr = sr->lpVtbl->Open(sr, wav_path);
            if (SUCCEEDED(hr)) {
                INSSBuffer_t *buf = NULL;
                uint64_t ts = 0, dur = 0; DWORD flags = 0, out_num = 0; WORD snum = 0;
                hr = sr->lpVtbl->GetNextSample(sr, 0, &buf, &ts, &dur, &flags, &out_num, &snum);
                CHECK(SUCCEEDED(hr) && buf != NULL, "SyncReader::GetNextSample hr=0x%08lx buf=%p", (unsigned long)hr, (void *)buf);
                if (buf) {
                    /* H83-DLK-13: exercises Buffer(IMFMediaBuffer*) + Buffer::destroy() on Release() */
                    BYTE *ptr = NULL; DWORD len = 0;
                    hr = buf->lpVtbl->GetBufferAndLength(buf, (BYTE **)g_ro_page, &len);
                    CHECK(hr == E_POINTER, "Buffer::GetBufferAndLength(ro_buf) hr=0x%08lx", (unsigned long)hr);
                    hr = buf->lpVtbl->GetBufferAndLength(buf, &ptr, &len);
                    CHECK(SUCCEEDED(hr) && ptr != NULL && len > 0, "Buffer::GetBufferAndLength(valid) hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)len);
                    buf->lpVtbl->Release(buf);
                }
                sr->lpVtbl->Close(sr);
            } else {
                CHECK(hr == (HRESULT)0xC00D0026u, "SyncReader::Open(wav) unexpected hr=0x%08lx", (unsigned long)hr);
            }
            sr->lpVtbl->Release(sr);
        }
    }

    FreeLibrary(hwm);
}

/* ================================================================ 4. H83-WSI-06 #3 mftransform */
static void test_wsi06_mftransform(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat) failed");
    if (!hmf) return;

    typedef HRESULT (WINAPI *reg_loc_t)(IUnknown *, REFGUID, LPCWSTR, UINT32, UINT32, const void *, UINT32, const void *);
    typedef HRESULT (WINAPI *reg_clsid_t)(REFCLSID, REFGUID, LPCWSTR, UINT32, UINT32, const void *, UINT32, const void *);
    typedef HRESULT (WINAPI *unreg_clsid_t)(CLSID);
    reg_loc_t pRegLoc = (reg_loc_t)(void *)GetProcAddress(hmf, "MFTRegisterLocal");
    reg_clsid_t pRegClsid = (reg_clsid_t)(void *)GetProcAddress(hmf, "MFTRegisterLocalByCLSID");
    unreg_clsid_t pUnregClsid = (unreg_clsid_t)(void *)GetProcAddress(hmf, "MFTUnregisterLocalByCLSID");
    CHECK(pRegLoc && pRegClsid && pUnregClsid, "MFTRegisterLocal* missing");
    if (!pRegLoc || !pRegClsid || !pUnregClsid) { FreeLibrary(hmf); return; }

    DummyUnk fac = { &g_dunk_vtbl, 1 };
    HRESULT hr = pRegLoc((IUnknown *)&fac, (REFGUID)g_na_page, L"Test", 0, 0, NULL, 0, NULL);
    CHECK(hr == E_INVALIDARG, "MFTRegisterLocal(na_cat) hr=0x%08lx", (unsigned long)hr);
    hr = pRegLoc((IUnknown *)&fac, &T_MFT_CATEGORY_AUDIO_EFFECT, (LPCWSTR)g_na_page, 0, 0, NULL, 0, NULL);
    CHECK(hr == E_INVALIDARG, "MFTRegisterLocal(na_name) hr=0x%08lx", (unsigned long)hr);
    hr = pRegLoc((IUnknown *)&fac, &T_MFT_CATEGORY_AUDIO_EFFECT, L"Test", 0, 1, g_na_page, 0, NULL);
    CHECK(hr == E_INVALIDARG, "MFTRegisterLocal(na_in) hr=0x%08lx", (unsigned long)hr);
    CHECK(fac.refs == 1, "MFTRegisterLocal leaked ref on failure: %ld", (long)fac.refs);

    hr = pRegClsid((REFCLSID)g_na_page, &T_MFT_CATEGORY_AUDIO_EFFECT, L"Test", 0, 0, NULL, 0, NULL);
    CHECK(hr == E_POINTER, "MFTRegisterLocalByCLSID(na_clsid) hr=0x%08lx", (unsigned long)hr);
    hr = pRegClsid(&T_CLSID_H83_TestMFT, (REFGUID)g_na_page, L"Test", 0, 0, NULL, 0, NULL);
    CHECK(hr == E_POINTER, "MFTRegisterLocalByCLSID(na_cat) hr=0x%08lx", (unsigned long)hr);
    hr = pRegClsid(&T_CLSID_H83_TestMFT, &T_MFT_CATEGORY_AUDIO_EFFECT, (LPCWSTR)g_na_page, 0, 0, NULL, 0, NULL);
    CHECK(hr == E_INVALIDARG, "MFTRegisterLocalByCLSID(na_name) hr=0x%08lx", (unsigned long)hr);

    MFT_REGISTER_TYPE_INFO ti = { T_WMMEDIATYPE_Audio, T_WMMEDIATYPE_Audio };
    hr = pRegClsid(&T_CLSID_H83_TestMFT, &T_MFT_CATEGORY_AUDIO_EFFECT, L"H83TestMFT", 0, 1, &ti, 1, &ti);
    CHECK(SUCCEEDED(hr), "MFTRegisterLocalByCLSID(valid) hr=0x%08lx", (unsigned long)hr);
    hr = pUnregClsid(T_CLSID_H83_TestMFT);
    CHECK(SUCCEEDED(hr), "MFTUnregisterLocalByCLSID(valid) hr=0x%08lx", (unsigned long)hr);

    FreeLibrary(hmf);
}

/* ================================================================ 5. H83-WSI-06 #4 dshow_source */
static void test_wsi06_dshow_async_pin(const WCHAR *wav_path)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(CLSID_AsyncReader) hr=0x%08lx", (unsigned long)hr);
    if (!flt) return;

    IFileSourceFilter *fsf = NULL;
    hr = IBaseFilter_QueryInterface(flt, &IID_IFileSourceFilter, (void **)&fsf);
    CHECK(SUCCEEDED(hr) && fsf != NULL, "QI(IFileSourceFilter) hr=0x%08lx", (unsigned long)hr);
    if (fsf) {
        hr = IFileSourceFilter_Load(fsf, wav_path, NULL);
        CHECK(SUCCEEDED(hr), "IFileSourceFilter::Load hr=0x%08lx", (unsigned long)hr);
        IFileSourceFilter_Release(fsf);
    }

    IEnumPins *ep = NULL;
    hr = IBaseFilter_EnumPins(flt, &ep);
    CHECK(SUCCEEDED(hr) && ep != NULL, "EnumPins hr=0x%08lx", (unsigned long)hr);
    if (ep) {
        IPin *pin = NULL;
        ULONG got = 0;
        if (IEnumPins_Next(ep, 1, &pin, &got) == S_OK && pin) {
            hr = IPin_Connect(pin, NULL, (const AM_MEDIA_TYPE *)g_na_page);
            CHECK(hr == E_POINTER, "AsyncPin::Connect(na_mt) hr=0x%08lx", (unsigned long)hr);
            IPin_Release(pin);
        } else {
            CHECK(0, "AsyncReader has no pin");
        }
        IEnumPins_Release(ep);
    }
    IBaseFilter_Release(flt);
}

/* ================================================================ 6. H83-WSI-06 #5 mf_video_classes */
static void test_wsi06_mf_video_classes(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary(mf.dll) failed");
    if (hmf) {
        typedef HRESULT (WINAPI *mk_plug_t)(REFIID, void **);
        const char *plugs[] = {
            "MFCreateFileSchemePlugin", "MFCreateHttpSchemePlugin",
            "MFCreateASFByteStreamPlugin", "MFCreateMP3ByteStreamPlugin",
            "MFCreateCacheManager"
        };
        for (size_t i = 0; i < sizeof(plugs) / sizeof(plugs[0]); i++) {
            mk_plug_t fn = (mk_plug_t)(void *)GetProcAddress(hmf, plugs[i]);
            CHECK(fn != NULL, "mf!%s missing", plugs[i]);
            if (!fn) continue;
            void *p = (void *)0x1234;
            HRESULT hr = fn(&IID_IUnknown, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "%s(ro_out) hr=0x%08lx", plugs[i], (unsigned long)hr);
            hr = fn((REFIID)g_na_page, &p);
            CHECK(hr == E_INVALIDARG && p == NULL, "%s(na_riid) hr=0x%08lx p=%p", plugs[i], (unsigned long)hr, p);
            hr = fn(&IID_IUnknown, &p);
            CHECK(SUCCEEDED(hr) && p != NULL, "%s(valid) hr=0x%08lx", plugs[i], (unsigned long)hr);
            if (p) IUnknown_Release((IUnknown *)p);
        }
        typedef HRESULT (WINAPI *mult_svc_t)(IUnknown *, DWORD, const GUID *, IUnknown **);
        mult_svc_t pMult = (mult_svc_t)(void *)GetProcAddress(hmf, "MFGetMultipleServiceProviders");
        if (pMult) {
            DummyUnk u = { &g_dunk_vtbl, 1 };
            HRESULT hr = pMult((IUnknown *)&u, 1, &IID_IUnknown, (IUnknown **)g_ro_page);
            CHECK(hr == E_POINTER, "MFGetMultipleServiceProviders(ro_out) hr=0x%08lx", (unsigned long)hr);
        }
        FreeLibrary(hmf);
    }

    HMODULE hmp3 = LoadLibraryA("mp3dmod.dll");
    if (hmp3) {
        typedef HRESULT (WINAPI *ci_t)(IUnknown *, REFIID, void **);
        ci_t pCi = (ci_t)(void *)GetProcAddress(hmp3, "CreateInstance");
        CHECK(pCi != NULL, "mp3dmod!CreateInstance missing");
        if (pCi) {
            void *p = (void *)0x1234;
            HRESULT hr = pCi(NULL, &IID_IUnknown, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "mp3dmod!CreateInstance(ro_out) hr=0x%08lx", (unsigned long)hr);
            hr = pCi(NULL, (REFIID)g_na_page, &p);
            CHECK(hr == E_INVALIDARG && p == NULL, "mp3dmod!CreateInstance(na_riid) hr=0x%08lx", (unsigned long)hr);
            hr = pCi(NULL, &IID_IUnknown, &p);
            CHECK((SUCCEEDED(hr) && p != NULL) || hr == REGDB_E_CLASSNOTREG || hr == CLASS_E_CLASSNOTAVAILABLE,
                  "mp3dmod!CreateInstance(valid) hr=0x%08lx", (unsigned long)hr);
            if (p) IUnknown_Release((IUnknown *)p);
        }
        FreeLibrary(hmp3);
    }

    HMODULE hasf = LoadLibraryA("wmasf.dll");
    CHECK(hasf != NULL, "LoadLibrary(wmasf.dll) failed");
    if (hasf) {
        typedef HRESULT (WINAPI *asf_find_t)(const BYTE *, DWORD, const GUID *, const BYTE **, DWORD *);
        typedef HRESULT (WINAPI *asf_sp_t)(const BYTE *, DWORD, WORD, const BYTE **, DWORD *);
        typedef HRESULT (WINAPI *asf_g2c_t)(const GUID *, DWORD *);
        typedef HRESULT (WINAPI *asf_c2g_t)(DWORD, GUID *);
        typedef HRESULT (WINAPI *asf_du_t)(void *, void *, DWORD);
        asf_find_t pRoot = (asf_find_t)(void *)GetProcAddress(hasf, "ASFGetRootObject");
        asf_find_t pHdr  = (asf_find_t)(void *)GetProcAddress(hasf, "ASFGetHeaderObject");
        asf_sp_t   pSp   = (asf_sp_t)(void *)GetProcAddress(hasf, "ASFGetStreamPropertiesObject");
        asf_c2g_t  pC2g  = (asf_c2g_t)(void *)GetProcAddress(hasf, "ASFGUIDFromCodecID");
        asf_g2c_t  pG2c  = (asf_g2c_t)(void *)GetProcAddress(hasf, "ASFGUIDToCodecID");
        asf_du_t   pDu   = (asf_du_t)(void *)GetProcAddress(hasf, "ASFGetDataUnitInfo");
        CHECK(pRoot && pHdr && pSp && pC2g && pG2c && pDu, "wmasf exports missing");

        /* Build minimal valid ASF Header Object (30 bytes) + Stream Properties Object (78 bytes) = 108 bytes */
        BYTE asf[108];
        memset(asf, 0, sizeof(asf));
        uint64_t root_sz = 108, sp_sz = 78;
        uint32_t obj_cnt = 1;
        uint16_t sflags = 3; /* stream number 3 */
        memcpy(asf + 0, &T_ASF_Header_Object, 16);
        memcpy(asf + 16, &root_sz, 8);
        memcpy(asf + 24, &obj_cnt, 4);
        memcpy(asf + 30, &T_ASF_Stream_Props_Object, 16);
        memcpy(asf + 46, &sp_sz, 8);
        memcpy(asf + 30 + 72, &sflags, 2);

        const BYTE *found = NULL;
        DWORD fsz = 0;
        if (pRoot) {
            CHECK(pRoot(asf, sizeof(asf), &T_ASF_Header_Object, (const BYTE **)g_ro_page, &fsz) == E_POINTER, "ASFGetRootObject(ro_out)");
            CHECK(pRoot(asf, sizeof(asf), (const GUID *)g_na_page, &found, &fsz) == E_INVALIDARG && found == NULL, "ASFGetRootObject(na_tgt)");
            HRESULT hr = pRoot(asf, sizeof(asf), &T_ASF_Header_Object, &found, &fsz);
            CHECK(SUCCEEDED(hr) && found == asf && fsz == 108, "ASFGetRootObject(valid) hr=0x%08lx fsz=%lu", (unsigned long)hr, (unsigned long)fsz);
        }
        if (pHdr) {
            CHECK(pHdr(asf, sizeof(asf), &T_ASF_Stream_Props_Object, (const BYTE **)g_ro_page, &fsz) == E_POINTER, "ASFGetHeaderObject(ro_out)");
            found = NULL; fsz = 0;
            HRESULT hr = pHdr(asf, sizeof(asf), &T_ASF_Stream_Props_Object, &found, &fsz);
            CHECK(SUCCEEDED(hr) && found == asf + 30 && fsz == 78, "ASFGetHeaderObject(valid) hr=0x%08lx fsz=%lu", (unsigned long)hr, (unsigned long)fsz);
        }
        if (pSp) {
            CHECK(pSp(asf, sizeof(asf), 3, (const BYTE **)g_ro_page, &fsz) == E_POINTER, "ASFGetStreamPropertiesObject(ro_out)");
            found = NULL; fsz = 0;
            HRESULT hr = pSp(asf, sizeof(asf), 3, &found, &fsz);
            CHECK(SUCCEEDED(hr) && found == asf + 30 && fsz == 78, "ASFGetStreamPropertiesObject(valid) hr=0x%08lx fsz=%lu", (unsigned long)hr, (unsigned long)fsz);
        }
        if (pC2g && pG2c) {
            GUID cg = { 0 }; DWORD cid = 0;
            CHECK(pC2g(0x0161, (GUID *)g_ro_page) == E_POINTER, "ASFGUIDFromCodecID(ro)");
            CHECK(pG2c((const GUID *)g_na_page, &cid) == E_INVALIDARG, "ASFGUIDToCodecID(na_guid)");
            CHECK(pG2c(&cg, (DWORD *)g_ro_page) == E_POINTER, "ASFGUIDToCodecID(ro_out)");
            CHECK(SUCCEEDED(pC2g(0x0161, &cg)) && SUCCEEDED(pG2c(&cg, &cid)) && cid == 0x0161, "ASFGUID<->CodecID round-trip");
        }
        if (pDu) {
            void *unit = (void *)&sflags;
            CHECK(pDu(unit, g_ro_page, 16) == E_POINTER, "ASFGetDataUnitInfo(ro)");
            BYTE du[16]; memset(du, 0xAA, sizeof(du));
            CHECK(SUCCEEDED(pDu(unit, du, sizeof(du))) && du[0] == 0 && du[15] == 0, "ASFGetDataUnitInfo(valid)");
        }
        FreeLibrary(hasf);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages failed");
    if (!g_ro_page || !g_na_page) return 1;

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *mf_start_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shut_t)(void);
    mf_start_t pStart = hmf ? (mf_start_t)(void *)GetProcAddress(hmf, "MFStartup") : NULL;
    mf_shut_t  pShut  = hmf ? (mf_shut_t)(void *)GetProcAddress(hmf, "MFShutdown") : NULL;
    CHECK(pStart && pShut, "MFStartup/MFShutdown missing");
    if (pStart) CHECK(SUCCEEDED(pStart(MF_VERSION, 0)), "MFStartup failed");

    unsigned char wav[44 + 4096];
    size_t wav_len = build_wav(wav, sizeof(wav), 2, 44100, 16, 1024);
    CHECK(wav_len > 44, "build_wav failed");

    WCHAR tmpdir[MAX_PATH] = { 0 }, wav_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(wav_path, L"%sh83_wsi1_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(wav) failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wav, (DWORD)wav_len, &wr, NULL);
        CloseHandle(hf);
    }

    IMFByteStream *bs = make_mem_bytestream(wav, wav_len);
    CHECK(bs != NULL, "make_mem_bytestream failed");
    if (bs) {
        test_wsi01_reader_writer(wav_path, bs);
        test_wsi02_05_source_resolver(wav_path, bs);
        IMFByteStream_Release(bs);
    }
    test_wmvcore_all(wav_path);
    test_wsi06_mftransform();
    test_wsi06_dshow_async_pin(wav_path);
    test_wsi06_mf_video_classes();

    DeleteFileW(wav_path);
    if (pShut) pShut();
    if (hmf) FreeLibrary(hmf);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H83_P0_WSI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H83_P0_WSI1_1440 OK\n");
    return 0;
}
