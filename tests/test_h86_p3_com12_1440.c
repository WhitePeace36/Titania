/* Regression test for Bug Hunt 86 P3 COM12 (H84-AV-12 Part 12):
 * Fault-safe COM/PROPVARIANT/scalar out-parameter clears & publishes + safe
 * SysvScopedLock sweep across src/mfreader.cpp and src/mftransform.cpp.
 *
 * Verifies:
 *   1. mftransform.cpp: MFCreateTransformActivate, MFTEnumEx/MFTEnum2/MFTEnum,
 *      MFTGetInfo, MFTRegisterLocal/ByCLSID + Unregister/Clear, msvproc exports,
 *      Transform (VideoProcessorMFT, CColorConvertDMO, CResizerDMO, CResamplerMediaObject),
 *      IMediaObject / IPropertyStore / IPropertyBag / IWMResizerProps tear-offs.
 *   2. mfreader.cpp: MFCreateSourceReaderFromURL/ByteStream/MediaSource,
 *      SourceReader/WavSourceReader + ReaderMediaSource/WavMediaSource +
 *      ReaderGetService/ReaderRateControl/ReaderRateSupport, GenericSourceReader.
 *   3. NULL, PAGE_READONLY, PAGE_NOACCESS out-params, multi-out-param non-clobber,
 *      zero COM refcount leaks on publish fault, RO page untouched, and x64 XMM6-15
 *      preservation.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ---- Local GUID definitions ---- */
static const GUID T_CLSID_VideoProcessorMFT = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82 } };
static const GUID T_CLSID_CColorConvertDMO  = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
static const GUID T_CLSID_CResamplerDMO     = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3 } };
static const GUID T_CLSID_CResizerDMO       = { 0x1ea1ea14, 0x48f4, 0x4054, { 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05 } };
static const GUID T_IID_IMediaObject        = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID T_IID_IPropertyStore      = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
static const GUID T_IID_IPropertyBag        = { 0x55272a00, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
static const GUID T_IID_IWMResizerProps     = { 0x57665d4c, 0x0414, 0x4faa, { 0x90, 0x5b, 0x10, 0xe5, 0x46, 0xf8, 0x1c, 0x33 } };
static const GUID T_IID_IMFSourceReaderEx   = { 0x7b981cf0, 0x560e, 0x4116, { 0x98, 0x75, 0xb0, 0x99, 0x89, 0x5f, 0x23, 0xd7 } };
static const GUID T_GUID_NULL               = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
static const GUID T_MF_RATE_CONTROL_SERVICE = { 0x866fa297, 0xb802, 0x4bf8, { 0x9d, 0xc9, 0x5e, 0x3b, 0x6a, 0x9f, 0x53, 0xc9 } };

/* ---- Minimal COM vtables for DMO / PropertyStore / ResizerProps / SourceReaderEx ---- */
typedef struct T_DMO_OUT_BUF {
    void *pBuffer;
    DWORD dwStatus;
    LONGLONG rtTimestamp;
    LONGLONG rtTimelength;
} T_DMO_OUT_BUF;

typedef struct T_IMediaObjectVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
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
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, T_DMO_OUT_BUF *, DWORD *);
    HRESULT (WINAPI *Lock)(void *, LONG);
} T_IMediaObjectVtbl;
typedef struct { const T_IMediaObjectVtbl *lpVtbl; } T_IMediaObject;

typedef struct T_IPropertyStoreVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, DWORD *);
    HRESULT (WINAPI *GetAt)(void *, DWORD, void *);
    HRESULT (WINAPI *GetValue)(void *, const void *, void *);
    HRESULT (WINAPI *SetValue)(void *, const void *, const void *);
    HRESULT (WINAPI *Commit)(void *);
} T_IPropertyStoreVtbl;
typedef struct { const T_IPropertyStoreVtbl *lpVtbl; } T_IPropertyStore;

typedef struct T_IWMResizerPropsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetResizerQuality)(void *, LONG);
    HRESULT (WINAPI *SetInterlaceMode)(void *, LONG);
    HRESULT (WINAPI *SetClipRegion)(void *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *SetFullCropRegion)(void *, LONG, LONG, LONG, LONG, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *GetFullCropRegion)(void *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *);
} T_IWMResizerPropsVtbl;
typedef struct { const T_IWMResizerPropsVtbl *lpVtbl; } T_IWMResizerProps;

typedef struct T_IMFSourceReaderExVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamSelection)(void *, DWORD, BOOL *);
    HRESULT (WINAPI *SetStreamSelection)(void *, DWORD, BOOL);
    HRESULT (WINAPI *GetNativeMediaType)(void *, DWORD, DWORD, IMFMediaType **);
    HRESULT (WINAPI *GetCurrentMediaType)(void *, DWORD, IMFMediaType **);
    HRESULT (WINAPI *SetCurrentMediaType)(void *, DWORD, DWORD *, IMFMediaType *);
    HRESULT (WINAPI *SetCurrentPosition)(void *, REFGUID, REFPROPVARIANT);
    HRESULT (WINAPI *ReadSample)(void *, DWORD, DWORD, DWORD *, DWORD *, LONGLONG *, IMFSample **);
    HRESULT (WINAPI *Flush)(void *, DWORD);
    HRESULT (WINAPI *GetServiceForStream)(void *, DWORD, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetPresentationAttribute)(void *, DWORD, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *SetNativeMediaType)(void *, DWORD, IMFMediaType *, DWORD *);
    HRESULT (WINAPI *AddTransformForStream)(void *, DWORD, IUnknown *);
    HRESULT (WINAPI *RemoveAllTransformsForStream)(void *, DWORD);
    HRESULT (WINAPI *GetTransformForStream)(void *, DWORD, DWORD, GUID *, IMFTransform **);
} T_IMFSourceReaderExVtbl;
typedef struct { const T_IMFSourceReaderExVtbl *lpVtbl; } T_IMFSourceReaderEx;

/* ---- Tracking mock factory + MFT for MFTRegisterLocal / ActivateObject leak test ---- */
typedef struct MockMftFactory {
    IClassFactory iface;
    LONG refs;
    LONG created_refs;
} MockMftFactory;

typedef struct MockUnk {
    IUnknown iface;
    LONG *counter;
} MockUnk;

static HRESULT WINAPI mock_unk_qi(IUnknown *u, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFTransform)) {
        *ppv = u;
        IUnknown_AddRef(u);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_unk_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(((MockUnk *)u)->counter); }
static ULONG WINAPI mock_unk_release(IUnknown *u) { return (ULONG)InterlockedDecrement(((MockUnk *)u)->counter); }
static IUnknownVtbl g_mock_unk_vtbl = { mock_unk_qi, mock_unk_addref, mock_unk_release };
static MockUnk g_mock_mft_obj;

static HRESULT WINAPI mock_cf_qi(IClassFactory *cf, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) {
        *ppv = cf;
        IClassFactory_AddRef(cf);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_cf_addref(IClassFactory *cf) { return (ULONG)InterlockedIncrement(&((MockMftFactory *)cf)->refs); }
static ULONG WINAPI mock_cf_release(IClassFactory *cf) { return (ULONG)InterlockedDecrement(&((MockMftFactory *)cf)->refs); }
static HRESULT WINAPI mock_cf_create(IClassFactory *cf, IUnknown *outer, REFIID riid, void **ppv)
{
    MockMftFactory *self = (MockMftFactory *)cf;
    (void)outer;
    if (!ppv) return E_POINTER;
    g_mock_mft_obj.iface.lpVtbl = &g_mock_unk_vtbl;
    g_mock_mft_obj.counter = &self->created_refs;
    return mock_unk_qi(&g_mock_mft_obj.iface, riid, ppv);
}
static HRESULT WINAPI mock_cf_lock(IClassFactory *cf, BOOL lock) { (void)cf; (void)lock; return S_OK; }
static IClassFactoryVtbl g_mock_cf_vtbl = {
    mock_cf_qi, mock_cf_addref, mock_cf_release, mock_cf_create, mock_cf_lock
};

/* ---- Minimal custom guest IMFMediaSource for GenericSourceReader tests ---- */
typedef struct FakeMediaSource {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaEventQueue *evq;
    IMFPresentationDescriptor *pd;
} FakeMediaSource;

static HRESULT WINAPI fms_qi(IMFMediaSource *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualGUID(riid, &IID_IMFMediaSource)) {
        *ppv = s;
        IMFMediaSource_AddRef(s);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fms_addref(IMFMediaSource *s) { return (ULONG)InterlockedIncrement(&((FakeMediaSource *)s)->refs); }
static ULONG WINAPI fms_release(IMFMediaSource *s) { return (ULONG)InterlockedDecrement(&((FakeMediaSource *)s)->refs); }
static HRESULT WINAPI fms_get_event(IMFMediaSource *s, DWORD f, IMFMediaEvent **ev)
{
    return IMFMediaEventQueue_GetEvent(((FakeMediaSource *)s)->evq, f, ev);
}
static HRESULT WINAPI fms_begin_get_event(IMFMediaSource *s, IMFAsyncCallback *cb, IUnknown *st)
{
    return IMFMediaEventQueue_BeginGetEvent(((FakeMediaSource *)s)->evq, cb, st);
}
static HRESULT WINAPI fms_end_get_event(IMFMediaSource *s, IMFAsyncResult *res, IMFMediaEvent **ev)
{
    return IMFMediaEventQueue_EndGetEvent(((FakeMediaSource *)s)->evq, res, ev);
}
static HRESULT WINAPI fms_queue_event(IMFMediaSource *s, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v)
{
    return IMFMediaEventQueue_QueueEventParamVar(((FakeMediaSource *)s)->evq, t, ext, hr, v);
}
static HRESULT WINAPI fms_get_chars(IMFMediaSource *s, DWORD *caps)
{
    (void)s;
    if (!caps) return E_POINTER;
    *caps = MFMEDIASOURCE_CAN_SEEK | MFMEDIASOURCE_CAN_PAUSE;
    return S_OK;
}
static HRESULT WINAPI fms_create_pd(IMFMediaSource *s, IMFPresentationDescriptor **out)
{
    FakeMediaSource *self = (FakeMediaSource *)s;
    return IMFPresentationDescriptor_Clone(self->pd, out);
}
static HRESULT WINAPI fms_start(IMFMediaSource *s, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)s; (void)pd; (void)fmt; (void)pos;
    return S_OK;
}
static HRESULT WINAPI fms_stop(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT WINAPI fms_pause(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT WINAPI fms_shutdown(IMFMediaSource *s) { (void)s; return S_OK; }
static IMFMediaSourceVtbl g_fms_vtbl = {
    fms_qi, fms_addref, fms_release,
    fms_get_event, fms_begin_get_event, fms_end_get_event, fms_queue_event,
    fms_get_chars, fms_create_pd, fms_start, fms_stop, fms_pause, fms_shutdown
};

/* ---- Dynamically loaded MF entry points ---- */
typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown_t)(void);
typedef HRESULT (WINAPI *pMFCreateMediaType_t)(IMFMediaType **);
typedef HRESULT (WINAPI *pMFCreateMFByteStreamOnStream_t)(IStream *, IMFByteStream **);
typedef HRESULT (WINAPI *pMFCreateStreamDescriptor_t)(DWORD, DWORD, IMFMediaType **, IMFStreamDescriptor **);
typedef HRESULT (WINAPI *pMFCreatePresentationDescriptor_t)(DWORD, IMFStreamDescriptor **, IMFPresentationDescriptor **);
typedef HRESULT (WINAPI *pMFCreateEventQueue_t)(IMFMediaEventQueue **);
typedef HRESULT (WINAPI *pMFCreateSourceReaderFromURL_t)(LPCWSTR, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *pMFCreateSourceReaderFromByteStream_t)(IMFByteStream *, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *pMFCreateSourceReaderFromMediaSource_t)(IMFMediaSource *, IMFAttributes *, IMFSourceReader **);

static pMFStartup_t g_MFStartup;
static pMFShutdown_t g_MFShutdown;
static pMFCreateMediaType_t g_MFCreateMediaType;
static pMFCreateMFByteStreamOnStream_t g_MFCreateMFByteStreamOnStream;
static pMFCreateStreamDescriptor_t g_MFCreateStreamDescriptor;
static pMFCreatePresentationDescriptor_t g_MFCreatePresentationDescriptor;
static pMFCreateEventQueue_t g_MFCreateEventQueue;
static pMFCreateSourceReaderFromURL_t g_MFCreateSourceReaderFromURL;
static pMFCreateSourceReaderFromByteStream_t g_MFCreateSourceReaderFromByteStream;
static pMFCreateSourceReaderFromMediaSource_t g_MFCreateSourceReaderFromMediaSource;

/* ---- Tiny 16-bit mono 44.1 kHz PCM WAV builder ---- */
static void build_wav(BYTE *buf, size_t total)
{
    DWORD data_sz = (DWORD)(total - 44);
    DWORD riff_sz = (DWORD)(total - 8);
    memset(buf, 0, total);
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    DWORD fmt_sz = 16; WORD tag = 1, ch = 1, align = 2, bps = 16;
    DWORD rate = 44100, abps = 88200;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &abps, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bps, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
}

typedef HRESULT (WINAPI *pMFTEnumEx_t)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *, const MFT_REGISTER_TYPE_INFO *, IMFActivate ***, UINT32 *);
typedef HRESULT (WINAPI *pMFTGetInfo_t)(CLSID, LPWSTR *, MFT_REGISTER_TYPE_INFO **, UINT32 *, MFT_REGISTER_TYPE_INFO **, UINT32 *, IMFAttributes **);

static __attribute__((noinline)) HRESULT call_mft_enum_ex_xmm(pMFTEnumEx_t fn, const GUID *cat, UINT32 flags, IMFActivate ***acts, UINT32 *cnt, const char *tag)
{
    GUID g = *cat;
    XMM_BEGIN();
    HRESULT hr = fn(g, flags, NULL, NULL, acts, cnt);
    XMM_CHECK(tag);
    return hr;
}

static __attribute__((noinline)) HRESULT call_mft_get_info_xmm(pMFTGetInfo_t fn, const CLSID *clsid, LPWSTR *name, MFT_REGISTER_TYPE_INFO **in_t, UINT32 *nin, MFT_REGISTER_TYPE_INFO **out_t, UINT32 *nout, IMFAttributes **attrs, const char *tag)
{
    CLSID c = *clsid;
    XMM_BEGIN();
    HRESULT hr = fn(c, name, in_t, nin, out_t, nout, attrs);
    XMM_CHECK(tag);
    return hr;
}

static void test_mftransform(void *ro_page, void *na_page)
{
    HMODULE hmfplat = GetModuleHandleA("mfplat.dll");
    if (!hmfplat) hmfplat = LoadLibraryA("mfplat.dll");
    CHECK(hmfplat != NULL, "LoadLibrary(mfplat.dll)");

    typedef HRESULT (WINAPI *pMFCreateTransformActivate_t)(IMFActivate **);
    typedef HRESULT (WINAPI *pMFTEnum2_t)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *, const MFT_REGISTER_TYPE_INFO *, IMFAttributes *, IMFActivate ***, UINT32 *);
    typedef HRESULT (WINAPI *pMFTEnum_t)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *, const MFT_REGISTER_TYPE_INFO *, IMFAttributes *, CLSID **, UINT32 *);
    typedef HRESULT (WINAPI *pMFTRegisterLocal_t)(IUnknown *, const GUID *, LPCWSTR, UINT32, UINT32, const MFT_REGISTER_TYPE_INFO *, UINT32, const MFT_REGISTER_TYPE_INFO *);
    typedef HRESULT (WINAPI *pMFTUnregisterLocal_t)(IUnknown *);

    pMFCreateTransformActivate_t fnCreateAct = (pMFCreateTransformActivate_t)GetProcAddress(hmfplat, "MFCreateTransformActivate");
    pMFTEnumEx_t fnEnumEx = (pMFTEnumEx_t)GetProcAddress(hmfplat, "MFTEnumEx");
    pMFTEnum2_t fnEnum2 = (pMFTEnum2_t)GetProcAddress(hmfplat, "MFTEnum2");
    pMFTEnum_t fnEnum = (pMFTEnum_t)GetProcAddress(hmfplat, "MFTEnum");
    pMFTGetInfo_t fnGetInfo = (pMFTGetInfo_t)GetProcAddress(hmfplat, "MFTGetInfo");
    pMFTRegisterLocal_t fnRegLocal = (pMFTRegisterLocal_t)GetProcAddress(hmfplat, "MFTRegisterLocal");
    pMFTUnregisterLocal_t fnUnregLocal = (pMFTUnregisterLocal_t)GetProcAddress(hmfplat, "MFTUnregisterLocal");
    CHECK(fnCreateAct && fnEnumEx && fnEnum2 && fnEnum && fnGetInfo && fnRegLocal && fnUnregLocal, "mfplat MFT exports");

    /* 1. MFCreateTransformActivate */
    if (fnCreateAct) {
        IMFActivate *act = NULL;
        XMM_BEGIN();
        CHECK(fnCreateAct(NULL) == E_POINTER, "MFCreateTransformActivate(NULL)");
        CHECK(fnCreateAct((IMFActivate **)ro_page) == E_POINTER, "MFCreateTransformActivate(RO)");
        CHECK(fnCreateAct((IMFActivate **)na_page) == E_POINTER, "MFCreateTransformActivate(NA)");
        CHECK(fnCreateAct(&act) == S_OK && act != NULL, "MFCreateTransformActivate(valid)");
        XMM_CHECK("MFCreateTransformActivate");
        if (act) {
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFTransform, NULL) == E_POINTER, "ActivateObject(NULL)");
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)ro_page) == E_POINTER, "ActivateObject(RO)");
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)na_page) == E_POINTER, "ActivateObject(NA)");
            IMFActivate_Release(act);
        }
    }

    /* 2. MFTEnumEx / MFTEnum2 / MFTEnum multi-out-param non-clobber */
    if (fnEnumEx && fnEnum2 && fnEnum) {
        IMFActivate **acts = (IMFActivate **)(uintptr_t)0xCAFEBABE;
        UINT32 cnt = 0xDEADBEEF;
        CHECK(call_mft_enum_ex_xmm(fnEnumEx, &MFT_CATEGORY_VIDEO_PROCESSOR, MFT_ENUM_FLAG_SYNCMFT, NULL, &cnt, "MFTEnumEx(NULL)") == E_POINTER && cnt == 0xDEADBEEF,
              "MFTEnumEx(NULL acts) non-clobber");
        CHECK(call_mft_enum_ex_xmm(fnEnumEx, &MFT_CATEGORY_VIDEO_PROCESSOR, MFT_ENUM_FLAG_SYNCMFT, &acts, NULL, "MFTEnumEx(NULL cnt)") == E_POINTER && acts == (IMFActivate **)(uintptr_t)0xCAFEBABE,
              "MFTEnumEx(NULL cnt) non-clobber");
        CHECK(call_mft_enum_ex_xmm(fnEnumEx, &MFT_CATEGORY_VIDEO_PROCESSOR, MFT_ENUM_FLAG_SYNCMFT, (IMFActivate ***)ro_page, &cnt, "MFTEnumEx(RO)") == E_POINTER && cnt == 0xDEADBEEF,
              "MFTEnumEx(RO acts) non-clobber");
        CHECK(call_mft_enum_ex_xmm(fnEnumEx, &MFT_CATEGORY_VIDEO_PROCESSOR, MFT_ENUM_FLAG_SYNCMFT, &acts, (UINT32 *)na_page, "MFTEnumEx(NA)") == E_POINTER && acts == (IMFActivate **)(uintptr_t)0xCAFEBABE,
              "MFTEnumEx(NA cnt) non-clobber");
        CHECK(fnEnum2(MFT_CATEGORY_VIDEO_PROCESSOR, MFT_ENUM_FLAG_SYNCMFT, NULL, NULL, NULL, (IMFActivate ***)ro_page, &cnt) == E_POINTER && cnt == 0xDEADBEEF,
              "MFTEnum2(RO acts) non-clobber");
        CHECK(call_mft_enum_ex_xmm(fnEnumEx, &MFT_CATEGORY_VIDEO_PROCESSOR, MFT_ENUM_FLAG_SYNCMFT, &acts, &cnt, "MFTEnumEx(valid)") == S_OK && cnt >= 1 && acts != NULL,
              "MFTEnumEx(valid)");
        if (acts) {
            for (UINT32 i = 0; i < cnt; i++) if (acts[i]) IMFActivate_Release(acts[i]);
            CoTaskMemFree(acts);
        }

        CLSID *clsids = (CLSID *)(uintptr_t)0xCAFEBABE;
        cnt = 0xDEADBEEF;
        CHECK(fnEnum(MFT_CATEGORY_VIDEO_PROCESSOR, 0, NULL, NULL, NULL, (CLSID **)ro_page, &cnt) == E_POINTER && cnt == 0xDEADBEEF,
              "MFTEnum(RO clsids) non-clobber");
        CHECK(fnEnum(MFT_CATEGORY_VIDEO_PROCESSOR, 0, NULL, NULL, NULL, &clsids, (UINT32 *)na_page) == E_POINTER && clsids == (CLSID *)(uintptr_t)0xCAFEBABE,
              "MFTEnum(NA cnt) non-clobber");
        CHECK(fnEnum(MFT_CATEGORY_VIDEO_PROCESSOR, 0, NULL, NULL, NULL, &clsids, &cnt) == S_OK && cnt >= 1 && clsids != NULL,
              "MFTEnum(valid)");
        if (clsids) CoTaskMemFree(clsids);
    }

    /* 3. MFTGetInfo 6-out-param non-clobber */
    if (fnGetInfo) {
        LPWSTR name = (LPWSTR)(uintptr_t)0xCAFEBABE;
        MFT_REGISTER_TYPE_INFO *in_t = (MFT_REGISTER_TYPE_INFO *)(uintptr_t)0x11112222;
        MFT_REGISTER_TYPE_INFO *out_t = (MFT_REGISTER_TYPE_INFO *)(uintptr_t)0x33334444;
        UINT32 nin = 0xAAAA5555, nout = 0xBBBB6666;
        IMFAttributes *attrs = (IMFAttributes *)(uintptr_t)0x55556666;
        CHECK(call_mft_get_info_xmm(fnGetInfo, &T_CLSID_VideoProcessorMFT, &name, &in_t, &nin, &out_t, &nout, (IMFAttributes **)ro_page, "MFTGetInfo(RO)") == E_POINTER,
              "MFTGetInfo(RO attrs)");
        CHECK(name == (LPWSTR)(uintptr_t)0xCAFEBABE && in_t == (MFT_REGISTER_TYPE_INFO *)(uintptr_t)0x11112222 &&
              nin == 0xAAAA5555 && out_t == (MFT_REGISTER_TYPE_INFO *)(uintptr_t)0x33334444 && nout == 0xBBBB6666,
              "MFTGetInfo non-clobber on RO attrs");
        CHECK(call_mft_get_info_xmm(fnGetInfo, &T_CLSID_VideoProcessorMFT, (LPWSTR *)na_page, &in_t, &nin, &out_t, &nout, &attrs, "MFTGetInfo(NA)") == E_POINTER &&
              attrs == (IMFAttributes *)(uintptr_t)0x55556666, "MFTGetInfo non-clobber on NA name");
        CHECK(call_mft_get_info_xmm(fnGetInfo, &T_CLSID_VideoProcessorMFT, &name, &in_t, &nin, &out_t, &nout, &attrs, "MFTGetInfo(valid)") == S_OK &&
              name != NULL && nin > 0 && nout > 0 && attrs != NULL, "MFTGetInfo(valid)");
        if (name) CoTaskMemFree(name);
        if (in_t) CoTaskMemFree(in_t);
        if (out_t) CoTaskMemFree(out_t);
        if (attrs) IMFAttributes_Release(attrs);
    }

    /* 4. MFTRegisterLocal + ActivateObject publish fault zero-leak + SysvScopedLock on local_lock */
    if (fnRegLocal && fnUnregLocal && fnEnumEx) {
        MockMftFactory mf = { { &g_mock_cf_vtbl }, 1, 0 };
        static const GUID kLocalCat = { 0x77112233, 0x4455, 0x6677, { 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff } };
        CHECK(fnRegLocal((IUnknown *)&mf.iface, &kLocalCat, L"MockLocalMFT", MFT_ENUM_FLAG_LOCALMFT, 0, NULL, 0, NULL) == S_OK,
              "MFTRegisterLocal");
        IMFActivate **acts = NULL; UINT32 cnt = 0;
        CHECK(fnEnumEx(kLocalCat, MFT_ENUM_FLAG_LOCALMFT, NULL, NULL, &acts, &cnt) == S_OK && cnt == 1 && acts && acts[0],
              "MFTEnumEx(local)");
        if (acts && cnt == 1 && acts[0]) {
            void *out_obj = NULL;
            CHECK(IMFActivate_ActivateObject(acts[0], &IID_IMFTransform, (void **)ro_page) == E_POINTER, "Local ActivateObject(RO)");
            CHECK(IMFActivate_ActivateObject(acts[0], &IID_IMFTransform, (void **)na_page) == E_POINTER, "Local ActivateObject(NA)");
            CHECK(mf.created_refs == 0, "Local ActivateObject RO/NA leaked created_refs=%ld", mf.created_refs);
            CHECK(IMFActivate_ActivateObject(acts[0], &IID_IMFTransform, &out_obj) == S_OK && out_obj == &g_mock_mft_obj,
                  "Local ActivateObject(valid)");
            CHECK(mf.created_refs == 2, "Local ActivateObject live refs=%ld (want 2: box + caller)", mf.created_refs);
            if (out_obj) IUnknown_Release((IUnknown *)out_obj);
            IMFActivate_ShutdownObject(acts[0]);
            IMFActivate_Release(acts[0]);
        }
        if (acts) CoTaskMemFree(acts);
        CHECK(fnUnregLocal((IUnknown *)&mf.iface) == S_OK, "MFTUnregisterLocal");
        CHECK(mf.refs == 1 && mf.created_refs == 0, "Local MFT zero-leak refs=%ld created=%ld", mf.refs, mf.created_refs);
    }

    /* 5. msvproc.dll exports */
    {
        HMODULE hvp = LoadLibraryA("msvproc.dll");
        CHECK(hvp != NULL, "LoadLibrary(msvproc.dll)");
        if (hvp) {
            typedef HRESULT (WINAPI *pCanUnload_t)(void);
            typedef HRESULT (WINAPI *pGetAct_t)(void *, void **);
            typedef HRESULT (WINAPI *pGetCO_t)(const GUID *, const GUID *, void **);
            pCanUnload_t fnCU = (pCanUnload_t)GetProcAddress(hvp, "DllCanUnloadNow");
            pGetAct_t fnGA = (pGetAct_t)GetProcAddress(hvp, "DllGetActivationFactory");
            pGetCO_t fnGCO = (pGetCO_t)GetProcAddress(hvp, "DllGetClassObject");
            CHECK(fnCU && fnCU() == S_FALSE, "msvproc DllCanUnloadNow");
            if (fnGA) {
                void *f = (void *)(uintptr_t)0x1234;
                XMM_BEGIN();
                CHECK(fnGA(NULL, NULL) == E_POINTER, "msvproc DllGetActivationFactory(NULL)");
                CHECK(fnGA(NULL, (void **)ro_page) == E_POINTER, "msvproc DllGetActivationFactory(RO)");
                CHECK(fnGA(NULL, (void **)na_page) == E_POINTER, "msvproc DllGetActivationFactory(NA)");
                CHECK(fnGA(NULL, &f) == CLASS_E_CLASSNOTAVAILABLE && f == NULL, "msvproc DllGetActivationFactory(valid)");
                XMM_CHECK("msvproc DllGetActivationFactory");
            }
            if (fnGCO) {
                void *cf = (void *)(uintptr_t)0x1234;
                XMM_BEGIN();
                CHECK(fnGCO(&T_CLSID_VideoProcessorMFT, &IID_IClassFactory, NULL) == E_POINTER, "msvproc DllGetClassObject(NULL)");
                CHECK(fnGCO(&T_CLSID_VideoProcessorMFT, &IID_IClassFactory, (void **)ro_page) == E_POINTER, "msvproc DllGetClassObject(RO)");
                CHECK(fnGCO(&T_CLSID_VideoProcessorMFT, &IID_IClassFactory, (void **)na_page) == E_POINTER, "msvproc DllGetClassObject(NA)");
                CHECK(fnGCO(&T_CLSID_VideoProcessorMFT, &IID_IClassFactory, &cf) == S_OK && cf != NULL, "msvproc DllGetClassObject(valid)");
                XMM_CHECK("msvproc DllGetClassObject");
                if (cf) IUnknown_Release((IUnknown *)cf);
            }
            FreeLibrary(hvp);
        }
    }

    /* 6. Transform (VideoProcessorMFT): GetStreamLimits/Count, GetAttributes/OutputStreamAttributes zero-leak,
     *    GetInput/OutputAvailableType, GetInput/OutputCurrentType, GetInput/OutputStatus, ProcessOutput */
    {
        IMFTransform *vp = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp);
        CHECK(hr == S_OK && vp != NULL, "CoCreateInstance(VideoProcessorMFT) hr=0x%08lx", (unsigned long)hr);
        if (vp) {
            DWORD a = 0x11, b = 0x22, c = 0x33, d = 0x44;
            XMM_BEGIN();
            CHECK(IMFTransform_GetStreamLimits(vp, &a, &b, &c, (DWORD *)ro_page) == E_POINTER &&
                  a == 0x11 && b == 0x22 && c == 0x33, "VP GetStreamLimits(RO) non-clobber");
            CHECK(IMFTransform_GetStreamLimits(vp, (DWORD *)na_page, &b, &c, &d) == E_POINTER &&
                  b == 0x22 && c == 0x33 && d == 0x44, "VP GetStreamLimits(NA) non-clobber");
            CHECK(IMFTransform_GetStreamLimits(vp, &a, &b, &c, &d) == S_OK && a == 1 && b == 1 && c == 1 && d == 1,
                  "VP GetStreamLimits(valid)");

            a = 0x11; b = 0x22;
            CHECK(IMFTransform_GetStreamCount(vp, &a, (DWORD *)ro_page) == E_POINTER && a == 0x11, "VP GetStreamCount(RO) non-clobber");
            CHECK(IMFTransform_GetStreamCount(vp, (DWORD *)na_page, &b) == E_POINTER && b == 0x22, "VP GetStreamCount(NA) non-clobber");
            CHECK(IMFTransform_GetStreamCount(vp, &a, &b) == S_OK && a == 1 && b == 1, "VP GetStreamCount(valid)");

            MFT_INPUT_STREAM_INFO isi = { 0 };
            MFT_OUTPUT_STREAM_INFO osi = { 0 };
            CHECK(IMFTransform_GetInputStreamInfo(vp, 0, (MFT_INPUT_STREAM_INFO *)ro_page) == E_POINTER, "VP GetInputStreamInfo(RO)");
            CHECK(IMFTransform_GetInputStreamInfo(vp, 0, (MFT_INPUT_STREAM_INFO *)na_page) == E_POINTER, "VP GetInputStreamInfo(NA)");
            CHECK(IMFTransform_GetInputStreamInfo(vp, 0, &isi) == S_OK, "VP GetInputStreamInfo(valid)");
            CHECK(IMFTransform_GetOutputStreamInfo(vp, 0, (MFT_OUTPUT_STREAM_INFO *)ro_page) == E_POINTER, "VP GetOutputStreamInfo(RO)");
            CHECK(IMFTransform_GetOutputStreamInfo(vp, 0, (MFT_OUTPUT_STREAM_INFO *)na_page) == E_POINTER, "VP GetOutputStreamInfo(NA)");
            CHECK(IMFTransform_GetOutputStreamInfo(vp, 0, &osi) == S_OK, "VP GetOutputStreamInfo(valid)");

            IMFAttributes *ma = NULL, *osa = NULL;
            CHECK(IMFTransform_GetAttributes(vp, &ma) == S_OK && ma != NULL, "VP GetAttributes(valid)");
            if (ma) {
                ULONG r0 = com_refcount((IUnknown *)ma);
                CHECK(IMFTransform_GetAttributes(vp, NULL) == E_POINTER, "VP GetAttributes(NULL)");
                CHECK(IMFTransform_GetAttributes(vp, (IMFAttributes **)ro_page) == E_POINTER, "VP GetAttributes(RO)");
                CHECK(IMFTransform_GetAttributes(vp, (IMFAttributes **)na_page) == E_POINTER, "VP GetAttributes(NA)");
                CHECK(com_refcount((IUnknown *)ma) == r0, "VP GetAttributes RO/NA refcount leak");
                IMFAttributes_Release(ma);
            }
            CHECK(IMFTransform_GetOutputStreamAttributes(vp, 0, &osa) == S_OK && osa != NULL, "VP GetOutputStreamAttributes(valid)");
            if (osa) {
                ULONG r0 = com_refcount((IUnknown *)osa);
                CHECK(IMFTransform_GetOutputStreamAttributes(vp, 0, NULL) == E_POINTER, "VP GetOutputStreamAttributes(NULL)");
                CHECK(IMFTransform_GetOutputStreamAttributes(vp, 0, (IMFAttributes **)ro_page) == E_POINTER, "VP GetOutputStreamAttributes(RO)");
                CHECK(IMFTransform_GetOutputStreamAttributes(vp, 0, (IMFAttributes **)na_page) == E_POINTER, "VP GetOutputStreamAttributes(NA)");
                CHECK(com_refcount((IUnknown *)osa) == r0, "VP GetOutputStreamAttributes RO/NA refcount leak");
                IMFAttributes_Release(osa);
            }

            IMFMediaType *mt = NULL;
            CHECK(IMFTransform_GetInputAvailableType(vp, 0, 0, NULL) == E_POINTER, "VP GetInputAvailableType(NULL)");
            CHECK(IMFTransform_GetInputAvailableType(vp, 0, 0, (IMFMediaType **)ro_page) == E_POINTER, "VP GetInputAvailableType(RO)");
            CHECK(IMFTransform_GetInputAvailableType(vp, 0, 0, (IMFMediaType **)na_page) == E_POINTER, "VP GetInputAvailableType(NA)");
            CHECK(IMFTransform_GetInputAvailableType(vp, 0, 0, &mt) == S_OK && mt != NULL, "VP GetInputAvailableType(valid)");
            if (mt) IMFMediaType_Release(mt);
            CHECK(IMFTransform_GetOutputAvailableType(vp, 0, 0, (IMFMediaType **)ro_page) == E_POINTER, "VP GetOutputAvailableType(RO)");
            CHECK(IMFTransform_GetInputCurrentType(vp, 0, (IMFMediaType **)ro_page) == E_POINTER, "VP GetInputCurrentType(RO)");
            CHECK(IMFTransform_GetOutputCurrentType(vp, 0, (IMFMediaType **)na_page) == E_POINTER, "VP GetOutputCurrentType(NA)");
            CHECK(IMFTransform_GetInputStatus(vp, 0, (DWORD *)ro_page) == E_POINTER, "VP GetInputStatus(RO)");
            CHECK(IMFTransform_GetOutputStatus(vp, (DWORD *)na_page) == E_POINTER, "VP GetOutputStatus(NA)");

            MFT_OUTPUT_DATA_BUFFER ob = { 0 };
            DWORD st = 0x7777;
            CHECK(IMFTransform_ProcessOutput(vp, 0, 1, (MFT_OUTPUT_DATA_BUFFER *)ro_page, &st) == E_POINTER && st == 0x7777,
                  "VP ProcessOutput(RO bufs) non-clobber");
            CHECK(IMFTransform_ProcessOutput(vp, 0, 1, &ob, (DWORD *)na_page) == E_POINTER, "VP ProcessOutput(NA status)");
            XMM_CHECK("VideoProcessorMFT");
            IMFTransform_Release(vp);
        }
    }

    /* 7. Transform tear-offs (CColorConvertDMO -> IMediaObject + IPropertyStore, CResizerDMO -> IWMResizerProps) */
    {
        IMFTransform *cc = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_CColorConvertDMO, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&cc);
        CHECK(hr == S_OK && cc != NULL, "CoCreateInstance(CColorConvertDMO) hr=0x%08lx", (unsigned long)hr);
        if (cc) {
            ULONG r0 = com_refcount((IUnknown *)cc);
            XMM_BEGIN();
            CHECK(IMFTransform_QueryInterface(cc, &T_IID_IMediaObject, (void **)ro_page) == E_POINTER, "CC QI(IMediaObject, RO)");
            CHECK(IMFTransform_QueryInterface(cc, &T_IID_IPropertyStore, (void **)na_page) == E_POINTER, "CC QI(IPropertyStore, NA)");
            CHECK(com_refcount((IUnknown *)cc) == r0, "CC tear-off QI RO/NA refcount leak");

            T_IMediaObject *dmo = NULL;
            CHECK(IMFTransform_QueryInterface(cc, &T_IID_IMediaObject, (void **)&dmo) == S_OK && dmo != NULL, "CC QI(IMediaObject)");
            if (dmo) {
                DWORD s1 = 0xA1, s2 = 0xA2, s3 = 0xA3;
                CHECK(dmo->lpVtbl->GetInputStreamInfo(dmo, 0, (DWORD *)ro_page) == E_POINTER, "DMO GetInputStreamInfo(RO)");
                CHECK(dmo->lpVtbl->GetOutputStreamInfo(dmo, 0, (DWORD *)na_page) == E_POINTER, "DMO GetOutputStreamInfo(NA)");
                CHECK(dmo->lpVtbl->GetInputStreamInfo(dmo, 0, &s1) == S_OK, "DMO GetInputStreamInfo(valid)");
                CHECK(dmo->lpVtbl->GetOutputStreamInfo(dmo, 0, &s2) == S_OK, "DMO GetOutputStreamInfo(valid)");

                s1 = 0xA1; s2 = 0xA2; s3 = 0xA3;
                CHECK(dmo->lpVtbl->GetInputSizeInfo(dmo, 0, &s1, &s2, (DWORD *)ro_page) == E_POINTER &&
                      s1 == 0xA1 && s2 == 0xA2, "DMO GetInputSizeInfo(RO) non-clobber");
                CHECK(dmo->lpVtbl->GetOutputSizeInfo(dmo, 0, &s1, (DWORD *)na_page) == E_POINTER &&
                      s1 == 0xA1, "DMO GetOutputSizeInfo(NA) non-clobber");

                LONGLONG lat = 0;
                CHECK(dmo->lpVtbl->SetInputMaxLatency(dmo, 0, 0x123456789ABCDEF0LL) == S_OK, "DMO SetInputMaxLatency");
                CHECK(dmo->lpVtbl->GetInputMaxLatency(dmo, 0, (LONGLONG *)ro_page) == E_POINTER, "DMO GetInputMaxLatency(RO)");
                CHECK(dmo->lpVtbl->GetInputMaxLatency(dmo, 0, (LONGLONG *)na_page) == E_POINTER, "DMO GetInputMaxLatency(NA)");
                CHECK(dmo->lpVtbl->GetInputMaxLatency(dmo, 0, &lat) == S_OK && lat == 0x123456789ABCDEF0LL,
                      "DMO GetInputMaxLatency(valid) got 0x%llx", (unsigned long long)lat);

                DWORD st = 0x9999;
                T_DMO_OUT_BUF dob = { 0 };
                CHECK(dmo->lpVtbl->ProcessOutput(dmo, 0, 1, (T_DMO_OUT_BUF *)ro_page, &st) == E_POINTER && st == 0x9999,
                      "DMO ProcessOutput(RO bufs) non-clobber");
                CHECK(dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &dob, (DWORD *)na_page) == E_POINTER, "DMO ProcessOutput(NA status)");
                dmo->lpVtbl->Release(dmo);
            }

            T_IPropertyStore *ps = NULL;
            CHECK(IMFTransform_QueryInterface(cc, &T_IID_IPropertyStore, (void **)&ps) == S_OK && ps != NULL, "CC QI(IPropertyStore)");
            if (ps) {
                DWORD cprops = 0xDEAD;
                CHECK(ps->lpVtbl->GetCount(ps, NULL) == E_POINTER, "PropStore GetCount(NULL)");
                CHECK(ps->lpVtbl->GetCount(ps, (DWORD *)ro_page) == E_POINTER, "PropStore GetCount(RO)");
                CHECK(ps->lpVtbl->GetCount(ps, (DWORD *)na_page) == E_POINTER, "PropStore GetCount(NA)");
                CHECK(ps->lpVtbl->GetCount(ps, &cprops) == S_OK, "PropStore GetCount(valid)");
                ps->lpVtbl->Release(ps);
            }
            XMM_CHECK("CColorConvertDMO tear-offs");
            IMFTransform_Release(cc);
        }

        /* Resizer DMO -> IWMResizerProps 8-out-param non-clobber */
        IMFTransform *rz = NULL;
        hr = CoCreateInstance(&T_CLSID_CResizerDMO, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&rz);
        if (hr == S_OK && rz) {
            ULONG r0 = com_refcount((IUnknown *)rz);
            XMM_BEGIN();
            CHECK(IMFTransform_QueryInterface(rz, &T_IID_IWMResizerProps, (void **)ro_page) == E_POINTER, "Resizer QI(RO)");
            CHECK(com_refcount((IUnknown *)rz) == r0, "Resizer QI(RO) refcount leak");
            T_IWMResizerProps *rp = NULL;
            CHECK(IMFTransform_QueryInterface(rz, &T_IID_IWMResizerProps, (void **)&rp) == S_OK && rp != NULL, "Resizer QI(valid)");
            if (rp) {
                CHECK(rp->lpVtbl->SetFullCropRegion(rp, 1, 2, 3, 4, 5, 6, 7, 8) == S_OK, "Resizer SetFullCropRegion");
                LONG v[8] = { 10, 20, 30, 40, 50, 60, 70, 80 };
                CHECK(rp->lpVtbl->GetFullCropRegion(rp, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], (LONG *)ro_page) == E_POINTER,
                      "Resizer GetFullCropRegion(RO 8th)");
                CHECK(v[0] == 10 && v[1] == 20 && v[2] == 30 && v[3] == 40 && v[4] == 50 && v[5] == 60 && v[6] == 70,
                      "Resizer GetFullCropRegion non-clobber");
                CHECK(rp->lpVtbl->GetFullCropRegion(rp, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]) == S_OK,
                      "Resizer GetFullCropRegion(valid)");
                CHECK(v[0] == 1 && v[1] == 2 && v[2] == 3 && v[3] == 4 && v[4] == 5 && v[5] == 6 && v[6] == 7 && v[7] == 8,
                      "Resizer GetFullCropRegion values");
                rp->lpVtbl->Release(rp);
            }
            XMM_CHECK("CResizerDMO");
            IMFTransform_Release(rz);
        }
    }
}

static void test_mfreader_wav(void *ro_page, void *na_page)
{
    BYTE wav[44 + 4410 * 2];
    build_wav(wav, sizeof(wav));
    IStream *stm = SHCreateMemStream(wav, sizeof(wav));
    CHECK(stm != NULL, "SHCreateMemStream");
    if (!stm) return;
    IMFByteStream *bs = NULL;
    CHECK(g_MFCreateMFByteStreamOnStream(stm, &bs) == S_OK && bs != NULL, "MFCreateMFByteStreamOnStream");
    if (!bs) { IStream_Release(stm); return; }

    /* Export fault safety */
    XMM_BEGIN();
    CHECK(g_MFCreateSourceReaderFromURL(L"C:\\nonexistent.wav", NULL, NULL) == E_POINTER, "FromURL(NULL)");
    CHECK(g_MFCreateSourceReaderFromURL(L"C:\\nonexistent.wav", NULL, (IMFSourceReader **)ro_page) == E_POINTER, "FromURL(RO)");
    CHECK(g_MFCreateSourceReaderFromURL(L"C:\\nonexistent.wav", NULL, (IMFSourceReader **)na_page) == E_POINTER, "FromURL(NA)");
    CHECK(g_MFCreateSourceReaderFromByteStream(bs, NULL, NULL) == E_POINTER, "FromBS(NULL)");
    CHECK(g_MFCreateSourceReaderFromByteStream(bs, NULL, (IMFSourceReader **)ro_page) == E_POINTER, "FromBS(RO)");
    CHECK(g_MFCreateSourceReaderFromByteStream(bs, NULL, (IMFSourceReader **)na_page) == E_POINTER, "FromBS(NA)");
    XMM_CHECK("MFCreateSourceReader exports");

    IMFSourceReader *sr = NULL;
    HRESULT hr = g_MFCreateSourceReaderFromByteStream(bs, NULL, &sr);
    CHECK(hr == S_OK && sr != NULL, "MFCreateSourceReaderFromByteStream(valid) hr=0x%08lx", (unsigned long)hr);
    if (!sr) { IMFByteStream_Release(bs); IStream_Release(stm); return; }

    /* Basic reader out-params + refcount zero-leak */
    ULONG sr_r0 = com_refcount((IUnknown *)sr);
    XMM_BEGIN();
    CHECK(IMFSourceReader_QueryInterface(sr, &IID_IMFSourceReader, NULL) == E_POINTER, "SR QI(NULL)");
    CHECK(IMFSourceReader_QueryInterface(sr, &IID_IMFSourceReader, (void **)ro_page) == E_POINTER, "SR QI(RO)");
    CHECK(IMFSourceReader_QueryInterface(sr, &IID_IMFSourceReader, (void **)na_page) == E_POINTER, "SR QI(NA)");
    CHECK(com_refcount((IUnknown *)sr) == sr_r0, "SR QI RO/NA refcount leak");

    CHECK(IMFSourceReader_GetNativeMediaType(sr, 0, 0, NULL) == E_POINTER, "SR GetNativeMediaType(NULL)");
    CHECK(IMFSourceReader_GetNativeMediaType(sr, 0, 0, (IMFMediaType **)ro_page) == E_POINTER, "SR GetNativeMediaType(RO)");
    CHECK(IMFSourceReader_GetNativeMediaType(sr, 0, 0, (IMFMediaType **)na_page) == E_POINTER, "SR GetNativeMediaType(NA)");
    CHECK(IMFSourceReader_GetCurrentMediaType(sr, 0, NULL) == E_POINTER, "SR GetCurrentMediaType(NULL)");
    CHECK(IMFSourceReader_GetCurrentMediaType(sr, 0, (IMFMediaType **)ro_page) == E_POINTER, "SR GetCurrentMediaType(RO)");
    CHECK(IMFSourceReader_GetCurrentMediaType(sr, 0, (IMFMediaType **)na_page) == E_POINTER, "SR GetCurrentMediaType(NA)");

    IMFMediaType *mt = NULL;
    CHECK(IMFSourceReader_GetCurrentMediaType(sr, 0, &mt) == S_OK && mt != NULL, "SR GetCurrentMediaType(valid)");
    if (mt) IMFMediaType_Release(mt);

    CHECK(IMFSourceReader_GetPresentationAttribute(sr, MF_SOURCE_READER_MEDIASOURCE, &MF_PD_DURATION, NULL) == E_POINTER, "SR GetPresAttr(NULL)");
    CHECK(IMFSourceReader_GetPresentationAttribute(sr, MF_SOURCE_READER_MEDIASOURCE, &MF_PD_DURATION, (PROPVARIANT *)ro_page) == E_POINTER, "SR GetPresAttr(RO)");
    CHECK(IMFSourceReader_GetPresentationAttribute(sr, MF_SOURCE_READER_MEDIASOURCE, &MF_PD_DURATION, (PROPVARIANT *)na_page) == E_POINTER, "SR GetPresAttr(NA)");
    PROPVARIANT pv; PropVariantInit(&pv);
    CHECK(IMFSourceReader_GetPresentationAttribute(sr, MF_SOURCE_READER_MEDIASOURCE, &MF_PD_DURATION, &pv) == S_OK && pv.vt == VT_UI8, "SR GetPresAttr(valid)");
    PropVariantClear(&pv);

    /* ReaderMediaSource / WavMediaSource + ReaderGetService + ReaderRateControl/Support */
    sr_r0 = com_refcount((IUnknown *)sr);
    CHECK(IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &T_GUID_NULL, &IID_IMFMediaSource, (void **)ro_page) == E_POINTER,
          "SR GetServiceForStream(RO)");
    CHECK(IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &T_MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)na_page) == E_POINTER,
          "SR GetServiceForStream(RateControl, NA)");
    CHECK(com_refcount((IUnknown *)sr) == sr_r0, "SR GetServiceForStream RO/NA leaked sr refcount");

    IMFMediaSource *ms = NULL;
    CHECK(IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &T_GUID_NULL, &IID_IMFMediaSource, (void **)&ms) == S_OK && ms != NULL,
          "SR GetServiceForStream(IMFMediaSource)");
    if (ms) {
        ULONG ms_r0 = com_refcount((IUnknown *)ms);
        CHECK(IMFMediaSource_QueryInterface(ms, &IID_IMFGetService, (void **)ro_page) == E_POINTER, "ReaderMS QI(GetService, RO)");
        CHECK(IMFMediaSource_QueryInterface(ms, &IID_IMFGetService, (void **)na_page) == E_POINTER, "ReaderMS QI(GetService, NA)");
        CHECK(com_refcount((IUnknown *)ms) == ms_r0, "ReaderMS QI RO/NA refcount leak");
        DWORD caps = 0;
        CHECK(IMFMediaSource_GetCharacteristics(ms, NULL) == E_POINTER, "ReaderMS GetChars(NULL)");
        CHECK(IMFMediaSource_GetCharacteristics(ms, (DWORD *)ro_page) == E_POINTER, "ReaderMS GetChars(RO)");
        CHECK(IMFMediaSource_GetCharacteristics(ms, &caps) == S_OK && (caps & MFMEDIASOURCE_CAN_PAUSE), "ReaderMS GetChars(valid)");
        IMFPresentationDescriptor *pd = NULL;
        CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, (IMFPresentationDescriptor **)ro_page) == E_POINTER, "ReaderMS CreatePD(RO)");
        CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, (IMFPresentationDescriptor **)na_page) == E_POINTER, "ReaderMS CreatePD(NA)");
        CHECK(IMFMediaSource_CreatePresentationDescriptor(ms, &pd) == S_OK && pd != NULL, "ReaderMS CreatePD(valid)");
        if (pd) IMFPresentationDescriptor_Release(pd);

        IMFGetService *gs = NULL;
        CHECK(IMFMediaSource_QueryInterface(ms, &IID_IMFGetService, (void **)&gs) == S_OK && gs != NULL, "ReaderMS QI(IMFGetService)");
        if (gs) {
            CHECK(IMFGetService_GetService(gs, &T_MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)ro_page) == E_POINTER,
                  "ReaderGS GetService(RO)");
            IMFRateControl *rc = NULL;
            IMFRateSupport *rs = NULL;
            CHECK(IMFGetService_GetService(gs, &T_MF_RATE_CONTROL_SERVICE, &IID_IMFRateControl, (void **)&rc) == S_OK && rc != NULL,
                  "ReaderGS GetService(IMFRateControl)");
            CHECK(IMFGetService_GetService(gs, &T_MF_RATE_CONTROL_SERVICE, &IID_IMFRateSupport, (void **)&rs) == S_OK && rs != NULL,
                  "ReaderGS GetService(IMFRateSupport)");
            if (rc) {
                BOOL thin = (BOOL)0x1357;
                float rate = 42.5f;
                CHECK(IMFRateControl_SetRate(rc, TRUE, 2.0f) == S_OK, "RC SetRate(TRUE, 2.0)");
                CHECK(IMFRateControl_GetRate(rc, &thin, NULL) == E_POINTER && thin == (BOOL)0x1357, "RC GetRate(NULL rate) non-clobber");
                CHECK(IMFRateControl_GetRate(rc, &thin, (float *)ro_page) == E_POINTER && thin == (BOOL)0x1357, "RC GetRate(RO rate) non-clobber");
                CHECK(IMFRateControl_GetRate(rc, (BOOL *)na_page, &rate) == E_POINTER && rate == 42.5f, "RC GetRate(NA thin) non-clobber");
                CHECK(IMFRateControl_GetRate(rc, &thin, &rate) == S_OK && thin == TRUE && rate == 2.0f, "RC GetRate(valid)");
                IMFRateControl_Release(rc);
            }
            if (rs) {
                float r = -1.0f;
                CHECK(IMFRateSupport_GetSlowestRate(rs, MFRATE_FORWARD, FALSE, (float *)ro_page) == E_POINTER, "RS GetSlowestRate(RO)");
                CHECK(IMFRateSupport_GetSlowestRate(rs, MFRATE_FORWARD, FALSE, &r) == S_OK && r == 0.0f, "RS GetSlowestRate(valid)");
                CHECK(IMFRateSupport_GetFastestRate(rs, MFRATE_FORWARD, FALSE, (float *)na_page) == E_POINTER, "RS GetFastestRate(NA)");
                CHECK(IMFRateSupport_GetFastestRate(rs, MFRATE_FORWARD, FALSE, &r) == S_OK && r == 16.0f, "RS GetFastestRate(valid)");
                CHECK(IMFRateSupport_IsRateSupported(rs, FALSE, 2.0f, (float *)ro_page) == E_POINTER, "RS IsRateSupported(RO)");
                CHECK(IMFRateSupport_IsRateSupported(rs, FALSE, 2.0f, &r) == S_OK && r == 2.0f, "RS IsRateSupported(valid)");
                CHECK(IMFRateSupport_IsRateSupported(rs, FALSE, 32.0f, &r) == MF_E_UNSUPPORTED_RATE && r == 16.0f, "RS IsRateSupported(>16)");
                IMFRateSupport_Release(rs);
            }
            IMFGetService_Release(gs);
        }
        IMFMediaSource_Release(ms);
    }

    /* IMFSourceReaderEx: SetNativeMediaType + AddTransformForStream + GetTransformForStream multi-out-param non-clobber & zero-leak */
    T_IMFSourceReaderEx *srex = NULL;
    CHECK(IMFSourceReader_QueryInterface(sr, &T_IID_IMFSourceReaderEx, (void **)&srex) == S_OK && srex != NULL, "SR QI(IMFSourceReaderEx)");
    if (srex) {
        IMFMediaType *nat = NULL;
        CHECK(IMFSourceReader_GetNativeMediaType(sr, 0, 0, &nat) == S_OK && nat != NULL, "SR GetNativeMediaType(valid)");
        if (nat) {
            DWORD sf = 0x5555;
            CHECK(srex->lpVtbl->SetNativeMediaType(srex, 0, nat, (DWORD *)ro_page) == E_POINTER, "SR SetNativeMediaType(RO flags)");
            CHECK(srex->lpVtbl->SetNativeMediaType(srex, 0, nat, &sf) == S_OK && sf == 0, "SR SetNativeMediaType(valid)");
            IMFMediaType_Release(nat);
        }
        IMFTransform *resamp = NULL;
        if (CoCreateInstance(&T_CLSID_CResamplerDMO, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&resamp) == S_OK && resamp) {
            CHECK(srex->lpVtbl->AddTransformForStream(srex, 0, (IUnknown *)resamp) == S_OK, "SR AddTransformForStream");
            ULONG tr0 = com_refcount((IUnknown *)resamp);
            GUID cat = { 0x12345678, 0, 0, { 0 } };
            IMFTransform *got = (IMFTransform *)(uintptr_t)0xCAFEBABE;
            CHECK(srex->lpVtbl->GetTransformForStream(srex, 0, 0, (GUID *)ro_page, &got) == E_POINTER &&
                  got == (IMFTransform *)(uintptr_t)0xCAFEBABE, "SR GetTransformForStream(RO cat) non-clobber");
            CHECK(srex->lpVtbl->GetTransformForStream(srex, 0, 0, &cat, (IMFTransform **)na_page) == E_POINTER &&
                  cat.Data1 == 0x12345678, "SR GetTransformForStream(NA mft) non-clobber");
            CHECK(com_refcount((IUnknown *)resamp) == tr0, "SR GetTransformForStream RO/NA refcount leak");
            CHECK(srex->lpVtbl->GetTransformForStream(srex, 0, 0, &cat, &got) == S_OK && got == resamp,
                  "SR GetTransformForStream(valid)");
            if (got) IMFTransform_Release(got);
            CHECK(srex->lpVtbl->RemoveAllTransformsForStream(srex, 0) == S_OK, "SR RemoveAllTransformsForStream");
            IMFTransform_Release(resamp);
        }
        srex->lpVtbl->Release(srex);
    }

    /* ReadSample valid */
    DWORD actual = 0, sflags = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
    CHECK(IMFSourceReader_ReadSample(sr, 0, 0, &actual, &sflags, &ts, &smp) == S_OK && smp != NULL, "SR ReadSample(valid)");
    if (smp) IMFSample_Release(smp);
    XMM_CHECK("mfreader_wav");

    IMFSourceReader_Release(sr);
    IMFByteStream_Release(bs);
    IStream_Release(stm);
}

static void test_mfreader_generic(void *ro_page, void *na_page)
{
    /* Build a minimal 1-stream audio IMFPresentationDescriptor for FakeMediaSource */
    IMFMediaType *mt = NULL;
    CHECK(g_MFCreateMediaType(&mt) == S_OK && mt != NULL, "MFCreateMediaType");
    if (!mt) return;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 88200);

    IMFStreamDescriptor *sd = NULL;
    CHECK(g_MFCreateStreamDescriptor(0, 1, &mt, &sd) == S_OK && sd != NULL, "MFCreateStreamDescriptor");
    if (!sd) { IMFMediaType_Release(mt); return; }
    IMFMediaTypeHandler *mth = NULL;
    if (IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth) == S_OK && mth) {
        IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
        IMFMediaTypeHandler_Release(mth);
    }
    IMFPresentationDescriptor *pd = NULL;
    CHECK(g_MFCreatePresentationDescriptor(1, &sd, &pd) == S_OK && pd != NULL, "MFCreatePresentationDescriptor");
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
    if (!pd) return;
    IMFPresentationDescriptor_SelectStream(pd, 0);

    FakeMediaSource fms = { { &g_fms_vtbl }, 1, NULL, pd };
    CHECK(g_MFCreateEventQueue(&fms.evq) == S_OK && fms.evq != NULL, "MFCreateEventQueue");

    /* Export fault safety */
    XMM_BEGIN();
    CHECK(g_MFCreateSourceReaderFromMediaSource((IMFMediaSource *)&fms.iface, NULL, NULL) == E_INVALIDARG, "FromMS(NULL)");
    CHECK(g_MFCreateSourceReaderFromMediaSource((IMFMediaSource *)&fms.iface, NULL, (IMFSourceReader **)ro_page) == E_POINTER, "FromMS(RO)");
    CHECK(g_MFCreateSourceReaderFromMediaSource((IMFMediaSource *)&fms.iface, NULL, (IMFSourceReader **)na_page) == E_POINTER, "FromMS(NA)");

    IMFSourceReader *sr = NULL;
    CHECK(g_MFCreateSourceReaderFromMediaSource((IMFMediaSource *)&fms.iface, NULL, &sr) == S_OK && sr != NULL,
          "MFCreateSourceReaderFromMediaSource(valid)");
    if (sr) {
        ULONG r0 = com_refcount((IUnknown *)sr);
        CHECK(IMFSourceReader_QueryInterface(sr, &IID_IMFSourceReader, (void **)ro_page) == E_POINTER, "GSR QI(RO)");
        CHECK(com_refcount((IUnknown *)sr) == r0, "GSR QI(RO) refcount leak");

        CHECK(IMFSourceReader_GetNativeMediaType(sr, 0, 0, (IMFMediaType **)ro_page) == E_POINTER, "GSR GetNativeMT(RO)");
        CHECK(IMFSourceReader_GetCurrentMediaType(sr, 0, (IMFMediaType **)na_page) == E_POINTER, "GSR GetCurrentMT(NA)");

        /* GetServiceForStream(MEDIASOURCE) RO/NA must not leak fms.refs */
        LONG fms_r0 = fms.refs;
        CHECK(IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &T_GUID_NULL, &IID_IMFMediaSource, (void **)ro_page) == E_POINTER,
              "GSR GetService(RO)");
        CHECK(IMFSourceReader_GetServiceForStream(sr, MF_SOURCE_READER_MEDIASOURCE, &T_GUID_NULL, &IID_IMFMediaSource, (void **)na_page) == E_POINTER,
              "GSR GetService(NA)");
        CHECK(fms.refs == fms_r0, "GSR GetService RO/NA leaked fms.refs (%ld vs %ld)", fms.refs, fms_r0);

        /* ReadSample multi-out-param non-clobber on GenericSourceReader */
        DWORD act = 0x1111, sfl = 0x2222;
        LONGLONG ts = 0x3333;
        IMFSample *smp = (IMFSample *)(uintptr_t)0xCAFEBABE;
        CHECK(IMFSourceReader_ReadSample(sr, 0, 0, &act, &sfl, &ts, (IMFSample **)ro_page) == E_POINTER &&
              act == 0x1111 && sfl == 0x2222 && ts == 0x3333, "GSR ReadSample(RO sample) non-clobber");
        CHECK(IMFSourceReader_ReadSample(sr, 0, 0, (DWORD *)na_page, &sfl, &ts, &smp) == E_POINTER &&
              sfl == 0x2222 && ts == 0x3333 && smp == (IMFSample *)(uintptr_t)0xCAFEBABE, "GSR ReadSample(NA actual) non-clobber");

        /* IMFSourceReaderEx GetTransformForStream multi-out-param non-clobber & refcount zero-leak */
        T_IMFSourceReaderEx *srex = NULL;
        CHECK(IMFSourceReader_QueryInterface(sr, &T_IID_IMFSourceReaderEx, (void **)&srex) == S_OK && srex != NULL, "GSR QI(Ex)");
        if (srex) {
            IMFTransform *resamp = NULL;
            if (CoCreateInstance(&T_CLSID_CResamplerDMO, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&resamp) == S_OK && resamp) {
                CHECK(srex->lpVtbl->AddTransformForStream(srex, 0, (IUnknown *)resamp) == S_OK, "GSR AddTransform");
                ULONG tr0 = com_refcount((IUnknown *)resamp);
                GUID cat = { 0x87654321, 0, 0, { 0 } };
                IMFTransform *got = (IMFTransform *)(uintptr_t)0xDEADBEEF;
                CHECK(srex->lpVtbl->GetTransformForStream(srex, 0, 0, (GUID *)ro_page, &got) == E_POINTER &&
                      got == (IMFTransform *)(uintptr_t)0xDEADBEEF, "GSR GetTransform(RO cat) non-clobber");
                CHECK(srex->lpVtbl->GetTransformForStream(srex, 0, 0, &cat, (IMFTransform **)na_page) == E_POINTER &&
                      cat.Data1 == 0x87654321, "GSR GetTransform(NA mft) non-clobber");
                CHECK(com_refcount((IUnknown *)resamp) == tr0, "GSR GetTransform RO/NA refcount leak");
                CHECK(srex->lpVtbl->GetTransformForStream(srex, 0, 0, &cat, &got) == S_OK && got == resamp, "GSR GetTransform(valid)");
                if (got) IMFTransform_Release(got);
                CHECK(srex->lpVtbl->RemoveAllTransformsForStream(srex, 0) == S_OK, "GSR RemoveAllTransforms");
                IMFTransform_Release(resamp);
            }
            srex->lpVtbl->Release(srex);
        }

        BOOL sel = FALSE;
        CHECK(IMFSourceReader_SetStreamSelection(sr, 0, FALSE) == S_OK, "GSR SetStreamSelection(FALSE)");
        CHECK(IMFSourceReader_GetStreamSelection(sr, 0, &sel) == S_OK && sel == FALSE, "GSR GetStreamSelection(FALSE)");
        CHECK(IMFSourceReader_Flush(sr, 0) == S_OK, "GSR Flush");
        IMFSourceReader_Release(sr);
    }
    XMM_CHECK("mfreader_generic");

    CHECK(fms.refs == 1, "FakeMediaSource leaked refs=%ld", fms.refs);
    if (fms.evq) { IMFMediaEventQueue_Shutdown(fms.evq); IMFMediaEventQueue_Release(fms.evq); }
    IMFPresentationDescriptor_Release(pd);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(hmfplat != NULL && hmfrw != NULL, "LoadLibrary(mfplat/mfreadwrite)");
    if (!hmfplat || !hmfrw) return 1;
    g_MFStartup = (pMFStartup_t)GetProcAddress(hmfplat, "MFStartup");
    g_MFShutdown = (pMFShutdown_t)GetProcAddress(hmfplat, "MFShutdown");
    g_MFCreateMediaType = (pMFCreateMediaType_t)GetProcAddress(hmfplat, "MFCreateMediaType");
    g_MFCreateMFByteStreamOnStream = (pMFCreateMFByteStreamOnStream_t)GetProcAddress(hmfplat, "MFCreateMFByteStreamOnStream");
    g_MFCreateStreamDescriptor = (pMFCreateStreamDescriptor_t)GetProcAddress(hmfplat, "MFCreateStreamDescriptor");
    g_MFCreatePresentationDescriptor = (pMFCreatePresentationDescriptor_t)GetProcAddress(hmfplat, "MFCreatePresentationDescriptor");
    g_MFCreateEventQueue = (pMFCreateEventQueue_t)GetProcAddress(hmfplat, "MFCreateEventQueue");
    g_MFCreateSourceReaderFromURL = (pMFCreateSourceReaderFromURL_t)GetProcAddress(hmfrw, "MFCreateSourceReaderFromURL");
    g_MFCreateSourceReaderFromByteStream = (pMFCreateSourceReaderFromByteStream_t)GetProcAddress(hmfrw, "MFCreateSourceReaderFromByteStream");
    g_MFCreateSourceReaderFromMediaSource = (pMFCreateSourceReaderFromMediaSource_t)GetProcAddress(hmfrw, "MFCreateSourceReaderFromMediaSource");
    CHECK(g_MFStartup && g_MFShutdown && g_MFCreateMediaType && g_MFCreateMFByteStreamOnStream &&
          g_MFCreateStreamDescriptor && g_MFCreatePresentationDescriptor && g_MFCreateEventQueue &&
          g_MFCreateSourceReaderFromURL && g_MFCreateSourceReaderFromByteStream && g_MFCreateSourceReaderFromMediaSource,
          "MF entry points");
    if (g_fail) return 1;
    CHECK(g_MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc guard pages");
    if (ro_page && na_page) {
        memset(ro_page, 0x5A, 4096);
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect(RO)");

        test_mftransform(ro_page, na_page);
        test_mfreader_wav(ro_page, na_page);
        test_mfreader_generic(ro_page, na_page);

        /* Verify RO page was never modified */
        int ro_ok = 1;
        for (size_t i = 0; i < 4096; i++) if (ro_page[i] != 0x5A) { ro_ok = 0; break; }
        CHECK(ro_ok, "PAGE_READONLY sentinel modified");
    }
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);

    g_MFShutdown();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H86_P3_COM12_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H86_P3_COM12_1440 OK\n");
    return 0;
}
