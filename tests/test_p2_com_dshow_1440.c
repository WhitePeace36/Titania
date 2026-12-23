/*
 * Regression tests for Phase 2 Wave 1C: Deep COM/DirectShow E_NOTIMPL Burn-Down (Wave 1440).
 *
 * Covers newly implemented COM methods across:
 *   - src/quartz.cpp: IGraphConfig (all 10 methods), IFilterGraph2::AddSourceFilterForMoniker,
 *     IMediaControl::{AddSourceFilter,get_FilterCollection,get_RegFilterCollection}
 *   - src/dshow_base.cpp: DsDispatchTypeInfo Win11 ITypeInfo parity
 *   - src/dshow_render.cpp: IOverlay, IDirectDrawVideo, IQualProp, IKsPropertySet, IPinConnection,
 *     IVMRFilterConfig9::SetImageCompositor, IVMRMixerControl9 ProcAmp, IVMRDeinterlaceControl9,
 *     IVMRMixerBitmap(9), IVMRMonitorConfig(7/9), AudioRenderer IReferenceClock Advise/Unadvise,
 *     IAMDirectSound, IDirectSound3DBuffer (all 18 methods)
 *   - src/dshow_classes.cpp: IMpegAudioDecoder (13), IAMStreamControl, AviMuxInPin IPropertyBag,
 *     AllocPresenter IVMRWindowlessControl, FileWriter/DMOWrapper IPersistStream,
 *     CaptureGraphBuilder2::CopyCaptureFile, DVDNavigator IDvdState/GetCmdFromEvent,
 *     AMTimeline GetGroupIBelongTo + SmartRecompressFormat, MediaDet GetBitmapBits/WriteBitmapBits,
 *     AMMultiMediaStream::OpenMoniker, WMP EnumConnectionPoints/EnumConnections/sub-objects
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dshow.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---- GUIDs ---- */
DEFINE_GUID(T_CLSID_FilterGraph,         0xe436ebb3, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_VideoRenderer,       0x70e102b0, 0x5556, 0x11ce, 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(T_CLSID_VMR7,                0xb87beb7b, 0x8d29, 0x423f, 0xae, 0x4d, 0x65, 0x82, 0xc1, 0x01, 0x75, 0xac);
DEFINE_GUID(T_CLSID_VMR9,                0x51b4abf3, 0x748f, 0x4e3b, 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a);
DEFINE_GUID(T_CLSID_DSoundRender,        0x79376820, 0x07d0, 0x11cf, 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67);
DEFINE_GUID(T_CLSID_NullRenderer,        0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(T_CLSID_SampleGrabber,       0xc1f400a0, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(T_CLSID_CMpegAudioCodec,     0x4a2286e0, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_CLSID_AviDest,             0xe2510970, 0xf137, 0x11ce, 0x8b, 0x67, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6);
DEFINE_GUID(T_CLSID_FileWriter,          0x8596e5f0, 0x0da5, 0x11d0, 0xbd, 0x21, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_CaptureGraphBuilder2,0xbf87b6e1, 0x8c27, 0x11d0, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
DEFINE_GUID(T_CLSID_DMOWrapperFilter,    0x94297043, 0xbd82, 0x4dfd, 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20);
DEFINE_GUID(T_CLSID_DVDNavigator,        0x9b8c4620, 0x2c1a, 0x11d0, 0x84, 0x93, 0x00, 0xa0, 0x24, 0x38, 0xad, 0x48);
DEFINE_GUID(T_CLSID_AMTimeline,          0x78530b75, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
DEFINE_GUID(T_CLSID_MediaDet,            0x65bd0711, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
DEFINE_GUID(T_CLSID_AllocPresenter,      0x99d54f63, 0x1a69, 0x41ae, 0xaa, 0x4d, 0xc9, 0x76, 0xeb, 0x3f, 0x07, 0x13);
DEFINE_GUID(T_CLSID_AMMultiMediaStream,  0x49c47ce5, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_CLSID_AudioRecord,         0xe30629d2, 0x27e5, 0x11ce, 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66);
DEFINE_GUID(T_CLSID_WindowsMediaPlayer,  0x6bf52a52, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);

DEFINE_GUID(T_IID_IGraphConfig,          0x03a1eb8e, 0x32bf, 0x4245, 0x85, 0x02, 0x11, 0x4d, 0x08, 0xa9, 0xcb, 0x88);
DEFINE_GUID(T_IID_IAMCollection,         0x56a868b9, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IFilterInfo,           0x56a868ba, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IOverlay,              0x56a868a1, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IDirectDrawVideo,      0x36d39eb0, 0xdd75, 0x11ce, 0xbf, 0x0e, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(T_IID_IQualProp,             0x1bd0ecb0, 0xf8e2, 0x11ce, 0xaa, 0xc6, 0x00, 0x20, 0xaf, 0x0b, 0x99, 0xa3);
DEFINE_GUID(T_IID_IKsPropertySet,        0x31efac30, 0x515c, 0x11d0, 0xa9, 0xaa, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93);
DEFINE_GUID(T_IID_IPinConnection,        0x4a9a62d3, 0x27d4, 0x403d, 0x91, 0xe9, 0x89, 0xf5, 0x40, 0xe5, 0x55, 0x34);
DEFINE_GUID(T_IID_IVMRFilterConfig9,     0x5a804648, 0x4f66, 0x4867, 0x9c, 0x43, 0x4f, 0x5c, 0x82, 0x2c, 0xf1, 0xb8);
DEFINE_GUID(T_IID_IVMRMixerControl9,     0x1a777eaa, 0x47c8, 0x4930, 0xb2, 0xc9, 0x8f, 0xee, 0x1c, 0x1b, 0x0f, 0x3b);
DEFINE_GUID(T_IID_IVMRDeinterlaceCtrl9,  0xa215fb8d, 0x13c2, 0x4f7f, 0x99, 0x3c, 0x00, 0x3d, 0x62, 0x71, 0xa4, 0x59);
DEFINE_GUID(T_IID_IVMRMixerBitmap9,      0xced175e5, 0x1935, 0x4820, 0x81, 0xbd, 0xff, 0x6a, 0xd0, 0x0c, 0x91, 0x08);
DEFINE_GUID(T_IID_IVMRMonitorConfig9,    0x46c2e457, 0x8ba0, 0x4eef, 0xb8, 0x0b, 0x06, 0x80, 0xf0, 0x97, 0x87, 0x49);
DEFINE_GUID(T_IID_IVMRMonitorConfig7,    0x9cf0b1b6, 0xfbba, 0x4d85, 0x99, 0xa8, 0x85, 0x9c, 0x3d, 0x6e, 0x4b, 0xa5);
DEFINE_GUID(T_IID_IVMRMixerBitmap7,      0x1e673275, 0x0257, 0x40aa, 0xaf, 0x20, 0x7c, 0x60, 0x8d, 0x4a, 0x04, 0x28);
DEFINE_GUID(T_IID_IVMRWindowlessControl, 0x0eb1088c, 0x4dcd, 0x46f0, 0x87, 0x8f, 0x39, 0xda, 0xe8, 0x6a, 0x51, 0xb7);
DEFINE_GUID(T_IID_IAMDirectSound,        0x546f4260, 0xd53e, 0x11cf, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
DEFINE_GUID(T_IID_IDirectSound3DBuffer,  0x279afa86, 0x4981, 0x11ce, 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60);
DEFINE_GUID(T_IID_IMpegAudioDecoder,     0xb45dd570, 0x3c77, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
DEFINE_GUID(T_IID_IAMStreamControl,      0x36b73881, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
DEFINE_GUID(T_IID_IPropertyBag,          0x55272a00, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
DEFINE_GUID(T_IID_IDvdControl2,          0x33bc7430, 0xeec0, 0x11d2, 0x82, 0x01, 0x00, 0xa0, 0xc9, 0xd7, 0x48, 0x42);
DEFINE_GUID(T_IID_IDvdInfo2,             0x34151510, 0xeec0, 0x11d2, 0x82, 0x01, 0x00, 0xa0, 0xc9, 0xd7, 0x48, 0x42);
DEFINE_GUID(T_IID_IDvdState,             0x86303d6d, 0x1c4a, 0x4087, 0xab, 0x42, 0xf7, 0x11, 0x16, 0x70, 0x48, 0xef);
DEFINE_GUID(T_IID_IAMTimeline,           0x78530b74, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
DEFINE_GUID(T_IID_IAMTimelineGroup,      0x9eed4f00, 0xb8a6, 0x11d2, 0x80, 0x23, 0x00, 0xc0, 0xdf, 0x10, 0xd4, 0x34);
DEFINE_GUID(T_IID_IMediaDet,             0x65bd0710, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
DEFINE_GUID(T_IID_IAMMultiMediaStream,   0xbebe595c, 0x9a6f, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(T_IID_IWMPPlayer4,           0x6c497d62, 0x8919, 0x413c, 0x82, 0xdb, 0xe9, 0x35, 0xfb, 0x3e, 0xc5, 0x84);
DEFINE_GUID(T_IID_IWMPError,             0xa12dcf7d, 0x14ab, 0x4c1b, 0xa8, 0xcd, 0x63, 0x90, 0x9f, 0x06, 0x02, 0x5b);
DEFINE_GUID(T_IID_IWMPClosedCaption,     0x4f2df574, 0xc588, 0x11d3, 0x9e, 0xd0, 0x00, 0xc0, 0x4f, 0xb6, 0xe9, 0x37);
DEFINE_GUID(T_IID_IWMPCdromCollection,   0xee4c8fe2, 0x34b2, 0x11d3, 0xa3, 0xbf, 0x00, 0x60, 0x97, 0xc9, 0xb3, 0x44);
DEFINE_GUID(T_IID_IWMPMediaCollection,   0x8363bc22, 0xb4b4, 0x4b19, 0x98, 0x9d, 0x1c, 0xd7, 0x65, 0x74, 0x9d, 0xd1);
DEFINE_GUID(T_IID_IWMPPlaylistCollection,0x10a13217, 0x23a7, 0x439b, 0xb1, 0xc0, 0xd8, 0x47, 0xc7, 0x9b, 0x77, 0x74);
DEFINE_GUID(T_IID_IWMPDVD,               0x8da61686, 0x4668, 0x4a5c, 0xae, 0x5d, 0x80, 0x31, 0x93, 0x29, 0x3d, 0xbe);
DEFINE_GUID(T_IID_IWMPPlayerApplication, 0x40897764, 0xceab, 0x47be, 0xad, 0x4a, 0x8e, 0x28, 0x53, 0x7f, 0x9b, 0xbf);
DEFINE_GUID(T_IID__WMPOCXEvents,         0x6bf52a51, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_IID_DummyPropSet,          0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00);

/* ---- Minimal C vtables for interfaces ---- */
typedef struct T_IGraphConfig T_IGraphConfig;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGraphConfig *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IGraphConfig *);
    ULONG   (WINAPI *Release)(T_IGraphConfig *);
    HRESULT (WINAPI *Reconnect)(T_IGraphConfig *, IPin *, IPin *, const AM_MEDIA_TYPE *, IBaseFilter *, HANDLE, DWORD);
    HRESULT (WINAPI *Reconfigure)(T_IGraphConfig *, void *, void *, DWORD, HANDLE);
    HRESULT (WINAPI *AddFilterToCache)(T_IGraphConfig *, IBaseFilter *);
    HRESULT (WINAPI *EnumCacheFilter)(T_IGraphConfig *, IEnumFilters **);
    HRESULT (WINAPI *RemoveFilterFromCache)(T_IGraphConfig *, IBaseFilter *);
    HRESULT (WINAPI *GetStartTime)(T_IGraphConfig *, REFERENCE_TIME *);
    HRESULT (WINAPI *PushThroughData)(T_IGraphConfig *, IPin *, void *, HANDLE);
    HRESULT (WINAPI *SetFilterFlags)(T_IGraphConfig *, IBaseFilter *, DWORD);
    HRESULT (WINAPI *GetFilterFlags)(T_IGraphConfig *, IBaseFilter *, DWORD *);
    HRESULT (WINAPI *RemoveFilterEx)(T_IGraphConfig *, IBaseFilter *, DWORD);
} T_IGraphConfigVtbl;
struct T_IGraphConfig { const T_IGraphConfigVtbl *lpVtbl; };

/* Guest IGraphConfigCallback mock */
typedef struct T_ReconfigCb {
    const void *lpVtbl;
    LONG refs;
    int called;
    void *got_ctx;
    DWORD got_flags;
} T_ReconfigCb;
static HRESULT WINAPI reconfig_qi(T_ReconfigCb *s, REFIID riid, void **out)
{
    (void)riid; *out = s; s->refs++; return S_OK;
}
static ULONG WINAPI reconfig_addref(T_ReconfigCb *s) { return (ULONG)++s->refs; }
static ULONG WINAPI reconfig_release(T_ReconfigCb *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI reconfig_cb(T_ReconfigCb *s, void *ctx, DWORD flags)
{
    s->called++; s->got_ctx = ctx; s->got_flags = flags; return S_OK;
}
static const void *g_reconfig_vtbl[] = { (void *)reconfig_qi, (void *)reconfig_addref, (void *)reconfig_release, (void *)reconfig_cb };

/* Guest IMoniker mock returning a CLSID_NullRenderer */
typedef struct T_FilterMoniker {
    const void *lpVtbl;
    LONG refs;
    int bound;
} T_FilterMoniker;
static HRESULT WINAPI fmk_qi(T_FilterMoniker *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMoniker)) { *out = s; s->refs++; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fmk_addref(T_FilterMoniker *s) { return (ULONG)++s->refs; }
static ULONG WINAPI fmk_release(T_FilterMoniker *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI fmk_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fmk_bind(T_FilterMoniker *s, IBindCtx *ctx, IMoniker *left, REFIID riid, void **out)
{
    (void)ctx; (void)left;
    s->bound++;
    return CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, riid, out);
}
static const void *g_fmk_vtbl[] = {
    (void *)fmk_qi, (void *)fmk_addref, (void *)fmk_release,
    (void *)fmk_stub, (void *)fmk_stub, (void *)fmk_stub, (void *)fmk_stub, (void *)fmk_stub,
    (void *)fmk_bind
};

/* Guest IAMCopyCaptureFileProgress mock */
typedef struct T_CopyProg {
    const void *lpVtbl;
    LONG refs;
    int calls;
    int last_pct;
} T_CopyProg;
static HRESULT WINAPI cprog_qi(T_CopyProg *s, REFIID riid, void **out) { (void)riid; *out = s; s->refs++; return S_OK; }
static ULONG WINAPI cprog_addref(T_CopyProg *s) { return (ULONG)++s->refs; }
static ULONG WINAPI cprog_release(T_CopyProg *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI cprog_progress(T_CopyProg *s, int pct) { s->calls++; s->last_pct = pct; return S_OK; }
static const void *g_cprog_vtbl[] = { (void *)cprog_qi, (void *)cprog_addref, (void *)cprog_release, (void *)cprog_progress };

/* Guest IDispatch sink mock for WMP events */
typedef struct T_DispSink {
    const void *lpVtbl;
    LONG refs;
} T_DispSink;
static HRESULT WINAPI dsink_qi(T_DispSink *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &T_IID__WMPOCXEvents)) {
        *out = s; s->refs++; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dsink_addref(T_DispSink *s) { return (ULONG)++s->refs; }
static ULONG WINAPI dsink_release(T_DispSink *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI dsink_stub(void *s) { (void)s; return S_OK; }
static const void *g_dsink_vtbl[] = {
    (void *)dsink_qi, (void *)dsink_addref, (void *)dsink_release,
    (void *)dsink_stub, (void *)dsink_stub, (void *)dsink_stub, (void *)dsink_stub
};

/* Guest ISequentialStream mock simulating a short write (returns S_OK with wr < cb) */
typedef struct T_ShortStream {
    const void *lpVtbl;
    LONG refs;
    int writes;
} T_ShortStream;
static HRESULT WINAPI sstm_qi(T_ShortStream *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = s; s->refs++; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sstm_addref(T_ShortStream *s) { return (ULONG)++s->refs; }
static ULONG WINAPI sstm_release(T_ShortStream *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI sstm_read(T_ShortStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)s; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI sstm_write(T_ShortStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)pv;
    s->writes++;
    if (pcbWritten) *pcbWritten = cb > 1 ? cb - 1 : 0;
    return S_OK;
}
static const void *g_sstm_vtbl[] = {
    (void *)sstm_qi, (void *)sstm_addref, (void *)sstm_release, (void *)sstm_read, (void *)sstm_write
};

/* Minimal guest output IPin mock for PushThroughData & DynamicDisconnect tests */
typedef struct T_MockOutPin {
    const void *lpVtbl;
    LONG refs;
    IPin *peer;
} T_MockOutPin;
static HRESULT WINAPI mpin_qi(T_MockOutPin *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) { *out = s; s->refs++; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mpin_addref(T_MockOutPin *s) { return (ULONG)++s->refs; }
static ULONG WINAPI mpin_release(T_MockOutPin *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI mpin_connect(T_MockOutPin *s, IPin *rx, const AM_MEDIA_TYPE *mt) { (void)s; (void)rx; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mpin_rxconn(T_MockOutPin *s, IPin *c, const AM_MEDIA_TYPE *mt) { (void)s; (void)c; (void)mt; return E_UNEXPECTED; }
static HRESULT WINAPI mpin_disc(T_MockOutPin *s) { s->peer = NULL; return S_OK; }
static HRESULT WINAPI mpin_connto(T_MockOutPin *s, IPin **pp)
{
    if (!pp) return E_POINTER;
    *pp = s->peer;
    if (!s->peer) return VFW_E_NOT_CONNECTED;
    IPin_AddRef(s->peer);
    return S_OK;
}
static HRESULT WINAPI mpin_connmt(T_MockOutPin *s, AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mpin_qinfo(T_MockOutPin *s, PIN_INFO *pi)
{
    (void)s;
    if (!pi) return E_POINTER;
    memset(pi, 0, sizeof(*pi));
    pi->dir = PINDIR_OUTPUT;
    wcscpy(pi->achName, L"MockOut");
    return S_OK;
}
static HRESULT WINAPI mpin_qdir(T_MockOutPin *s, PIN_DIRECTION *d) { (void)s; if (!d) return E_POINTER; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mpin_qid(T_MockOutPin *s, LPWSTR *id) { (void)s; if (!id) return E_POINTER; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mpin_qacc(T_MockOutPin *s, const AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI mpin_enum(T_MockOutPin *s, IEnumMediaTypes **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mpin_qic(T_MockOutPin *s, IPin **p, ULONG *n) { (void)s; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mpin_eos(T_MockOutPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI mpin_bf(T_MockOutPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI mpin_ef(T_MockOutPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI mpin_ns(T_MockOutPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }
static const void *g_mpin_vtbl[] = {
    (void *)mpin_qi, (void *)mpin_addref, (void *)mpin_release,
    (void *)mpin_connect, (void *)mpin_rxconn, (void *)mpin_disc, (void *)mpin_connto,
    (void *)mpin_connmt, (void *)mpin_qinfo, (void *)mpin_qdir, (void *)mpin_qid,
    (void *)mpin_qacc, (void *)mpin_enum, (void *)mpin_qic,
    (void *)mpin_eos, (void *)mpin_bf, (void *)mpin_ef, (void *)mpin_ns
};

/* ---- Section 1: quartz.cpp (IGraphConfig, AddSourceFilterForMoniker, MediaControl collections, TypeInfo) ---- */
static void test_quartz_graph_config(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "CoCreateInstance FilterGraph hr=0x%lx", (unsigned long)hr);
    if (!gb) return;

    T_IGraphConfig *gc = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &T_IID_IGraphConfig, (void **)&gc);
    CHECK(hr == S_OK && gc != NULL, "QI IGraphConfig hr=0x%lx", (unsigned long)hr);

    IBaseFilter *flt1 = NULL, *flt2 = NULL;
    CHECK(CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt1) == S_OK, "create NullRenderer 1");
    CHECK(CoCreateInstance(&T_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt2) == S_OK, "create SampleGrabber");

    if (gc && flt1 && flt2) {
        /* SetFilterFlags / GetFilterFlags */
        DWORD flags = 0xDEADBEEF;
        CHECK(gc->lpVtbl->GetFilterFlags(gc, flt1, &flags) == VFW_E_NOT_IN_GRAPH && flags == 0, "GetFilterFlags not in graph");
        CHECK(gc->lpVtbl->SetFilterFlags(gc, flt1, 1) == VFW_E_NOT_IN_GRAPH, "SetFilterFlags not in graph");
        CHECK(gc->lpVtbl->SetFilterFlags(gc, NULL, 0) == E_POINTER, "SetFilterFlags NULL");
        CHECK(gc->lpVtbl->GetFilterFlags(gc, flt1, NULL) == E_POINTER, "GetFilterFlags NULL out");

        CHECK(IGraphBuilder_AddFilter(gb, flt1, L"Null1") == S_OK, "AddFilter flt1");
        CHECK(gc->lpVtbl->SetFilterFlags(gc, flt1, 0xFF) == E_INVALIDARG, "SetFilterFlags invalid bits");
        CHECK(gc->lpVtbl->SetFilterFlags(gc, flt1, 1) == S_OK, "SetFilterFlags REMOVABLE");
        CHECK(gc->lpVtbl->GetFilterFlags(gc, flt1, &flags) == S_OK && flags == 1, "GetFilterFlags round-trip=%lu", (unsigned long)flags);

        /* AddFilterToCache / EnumCacheFilter / RemoveFilterFromCache */
        CHECK(gc->lpVtbl->AddFilterToCache(gc, NULL) == E_POINTER, "AddFilterToCache NULL");
        CHECK(gc->lpVtbl->AddFilterToCache(gc, flt1) == S_OK, "AddFilterToCache flt1 (removes from graph)");
        /* flt1 should now be out of graph */
        CHECK(gc->lpVtbl->GetFilterFlags(gc, flt1, &flags) == VFW_E_NOT_IN_GRAPH, "cached filter removed from graph");
        CHECK(gc->lpVtbl->AddFilterToCache(gc, flt2) == S_OK, "AddFilterToCache flt2");

        IEnumFilters *ef = NULL;
        CHECK(gc->lpVtbl->EnumCacheFilter(gc, NULL) == E_POINTER, "EnumCacheFilter NULL");
        CHECK(gc->lpVtbl->EnumCacheFilter(gc, &ef) == S_OK && ef != NULL, "EnumCacheFilter");
        if (ef) {
            IBaseFilter *arr[4] = {0};
            ULONG got = 0;
            CHECK(IEnumFilters_Next(ef, 4, arr, &got) == S_FALSE && got == 2, "EnumCacheFilter got=%lu", (unsigned long)got);
            for (ULONG i = 0; i < got; ++i) IBaseFilter_Release(arr[i]);
            IEnumFilters_Release(ef);
        }
        CHECK(gc->lpVtbl->RemoveFilterFromCache(gc, flt1) == S_OK, "RemoveFilterFromCache flt1");
        CHECK(gc->lpVtbl->RemoveFilterFromCache(gc, flt1) == S_FALSE, "RemoveFilterFromCache missing -> S_FALSE");
        CHECK(gc->lpVtbl->RemoveFilterFromCache(gc, flt2) == S_OK, "RemoveFilterFromCache flt2");

        /* Reconfigure callback */
        T_ReconfigCb cb = { g_reconfig_vtbl, 1, 0, NULL, 0 };
        CHECK(gc->lpVtbl->Reconfigure(gc, NULL, NULL, 0, NULL) == E_POINTER, "Reconfigure NULL");
        CHECK(gc->lpVtbl->Reconfigure(gc, &cb, (void *)(uintptr_t)0x1234, 7, NULL) == S_OK &&
              cb.called == 1 && cb.got_ctx == (void *)(uintptr_t)0x1234 && cb.got_flags == 7,
              "Reconfigure callback called=%d flags=%lu", cb.called, (unsigned long)cb.got_flags);
        HANDLE ab = CreateEventW(NULL, TRUE, TRUE, NULL);
        CHECK(gc->lpVtbl->Reconfigure(gc, &cb, NULL, 0, ab) == E_ABORT && cb.called == 1, "Reconfigure signaled abort");
        CloseHandle(ab);

        /* GetStartTime */
        REFERENCE_TIME st = 0;
        CHECK(gc->lpVtbl->GetStartTime(gc, NULL) == E_POINTER, "GetStartTime NULL");
        CHECK(gc->lpVtbl->GetStartTime(gc, &st) == VFW_E_WRONG_STATE, "GetStartTime stopped");

        IMediaControl *mc = NULL;
        CHECK(IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc) == S_OK && mc != NULL, "QI IMediaControl");
        if (mc) {
            CHECK(IGraphBuilder_AddFilter(gb, flt1, L"NullRun") == S_OK, "AddFilter for Run");
            CHECK(IMediaControl_Run(mc) >= 0, "MediaControl Run");
            CHECK(gc->lpVtbl->GetStartTime(gc, &st) == S_OK, "GetStartTime running");
            CHECK(IMediaControl_Stop(mc) == S_OK, "MediaControl Stop");

            /* MediaControl get_FilterCollection & get_RegFilterCollection */
            IDispatch *col_d = NULL;
            CHECK(IMediaControl_get_FilterCollection(mc, &col_d) == S_OK && col_d != NULL, "get_FilterCollection");
            if (col_d) {
                typedef struct T_IAMCollection T_IAMCollection;
                typedef struct {
                    HRESULT (WINAPI *QI)(T_IAMCollection *, REFIID, void **);
                    ULONG (WINAPI *AR)(T_IAMCollection *);
                    ULONG (WINAPI *Rel)(T_IAMCollection *);
                    HRESULT (WINAPI *GTIC)(T_IAMCollection *, UINT *);
                    HRESULT (WINAPI *GTI)(T_IAMCollection *, UINT, LCID, ITypeInfo **);
                    HRESULT (WINAPI *GION)(T_IAMCollection *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
                    HRESULT (WINAPI *Inv)(T_IAMCollection *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
                    HRESULT (WINAPI *get_Count)(T_IAMCollection *, LONG *);
                    HRESULT (WINAPI *Item)(T_IAMCollection *, LONG, IUnknown **);
                    HRESULT (WINAPI *get__NewEnum)(T_IAMCollection *, IUnknown **);
                } T_IAMColVtbl;
                struct T_IAMCollection { const T_IAMColVtbl *lpVtbl; };
                T_IAMCollection *col = NULL;
                CHECK(IDispatch_QueryInterface(col_d, &T_IID_IAMCollection, (void **)&col) == S_OK && col != NULL, "QI IAMCollection");
                if (col) {
                    LONG cnt = -1;
                    CHECK(col->lpVtbl->get_Count(col, &cnt) == S_OK && cnt == 1, "FilterCollection count=%ld", (long)cnt);
                    IUnknown *item = NULL;
                    CHECK(col->lpVtbl->Item(col, 0, &item) == S_OK && item != NULL, "FilterCollection Item(0)");
                    if (item) IUnknown_Release(item);
                    col->lpVtbl->Rel(col);
                }
                IDispatch_Release(col_d);
            }
            IDispatch *rcol = NULL;
            CHECK(IMediaControl_get_RegFilterCollection(mc, &rcol) == S_OK && rcol != NULL, "get_RegFilterCollection");
            if (rcol) IDispatch_Release(rcol);

            /* DsDispatchTypeInfo Win11 parity (src/dshow_base.cpp) */
            ITypeInfo *ti = NULL;
            CHECK(IMediaControl_GetTypeInfo(mc, 0, 0, &ti) == S_OK && ti != NULL, "IMediaControl GetTypeInfo");
            if (ti) {
                BSTR nm = NULL, mops = (BSTR)(uintptr_t)1;
                CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &nm, NULL, NULL, NULL) == S_OK && nm != NULL && wcscmp(nm, L"IMediaControl") == 0,
                      "DsDispatchTypeInfo GetDocumentation");
                if (nm) SysFreeString(nm);
                CHECK(ITypeInfo_GetDocumentation(ti, 42, NULL, NULL, NULL, NULL) == TYPE_E_ELEMENTNOTFOUND, "GetDocumentation bad memid");
                FUNCDESC *fd = NULL;
                CHECK(ITypeInfo_GetFuncDesc(ti, 0, &fd) == TYPE_E_ELEMENTNOTFOUND && fd == NULL, "GetFuncDesc TYPE_E_ELEMENTNOTFOUND");
                CHECK(ITypeInfo_GetMops(ti, 1, &mops) == TYPE_E_ELEMENTNOTFOUND && mops == NULL, "GetMops bad memid");
                LPOLESTR names[1] = { L"Run" };
                MEMBERID mids[1] = { 0 };
                CHECK(ITypeInfo_GetIDsOfNames(ti, names, 1, mids) == DISP_E_UNKNOWNNAME && mids[0] == DISPID_UNKNOWN, "GetIDsOfNames DISP_E_UNKNOWNNAME");
                ITypeInfo_Release(ti);
            }
            IMediaControl_Release(mc);
        }

        /* RemoveFilterEx + Reconnect validation + PushThroughData validation */
        CHECK(gc->lpVtbl->RemoveFilterEx(gc, flt1, 0xFF) == E_INVALIDARG, "RemoveFilterEx bad flags");
        CHECK(gc->lpVtbl->RemoveFilterEx(gc, flt1, 1 /* REMFILTERF_LEAVECONNECTED */) == S_OK, "RemoveFilterEx LEAVECONNECTED");
        CHECK(gc->lpVtbl->Reconnect(gc, NULL, NULL, NULL, NULL, NULL, 0) == E_INVALIDARG, "Reconnect NULL+NULL");
        CHECK(gc->lpVtbl->PushThroughData(gc, NULL, NULL, NULL) == E_POINTER, "PushThroughData NULL");

        /* PushThroughData: pre-signaled hAbort -> E_ABORT; connected VR pin + unsignaled hAbort -> S_OK & hAbort untouched */
        {
            IBaseFilter *vr_pt = NULL;
            if (CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr_pt) == S_OK && vr_pt) {
                IPin *vr_in = NULL;
                if (IBaseFilter_FindPin(vr_pt, L"In", &vr_in) == S_OK && vr_in) {
                    VIDEOINFOHEADER vih;
                    memset(&vih, 0, sizeof(vih));
                    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                    vih.bmiHeader.biWidth = 16;
                    vih.bmiHeader.biHeight = 16;
                    vih.bmiHeader.biPlanes = 1;
                    vih.bmiHeader.biBitCount = 32;
                    vih.bmiHeader.biSizeImage = 16 * 16 * 4;
                    AM_MEDIA_TYPE mt;
                    memset(&mt, 0, sizeof(mt));
                    mt.majortype = MEDIATYPE_Video;
                    mt.subtype = MEDIASUBTYPE_RGB32;
                    mt.bFixedSizeSamples = TRUE;
                    mt.lSampleSize = 16 * 16 * 4;
                    mt.formattype = FORMAT_VideoInfo;
                    mt.cbFormat = sizeof(vih);
                    mt.pbFormat = (BYTE *)&vih;

                    T_MockOutPin mout = { g_mpin_vtbl, 1, NULL };
                    HRESULT rhr = IPin_ReceiveConnection(vr_in, (IPin *)&mout, &mt);
                    CHECK(rhr == S_OK, "PushThroughData ReceiveConnection hr=0x%lx", (unsigned long)rhr);
                    if (rhr == S_OK) {
                        mout.peer = vr_in;
                        IOverlay *cov = NULL;
                        CHECK(IPin_QueryInterface(vr_in, &T_IID_IOverlay, (void **)&cov) == S_OK && cov != NULL, "QI IOverlay, pin connected");
                        if (cov) {
                            COLORKEY ck = { CK_RGB, 0, 0x00112233, 0x00112233 }, ck2 = {0};
                            CHECK(IOverlay_SetColorKey(cov, &ck) == S_OK, "Overlay SetColorKey, pin connected");
                            CHECK(IOverlay_GetColorKey(cov, &ck2) == S_OK && ck2.KeyType == CK_RGB && ck2.LowColorValue == 0x00112233 && ck2.HighColorValue == 0x00112233, "Overlay GetColorKey round-trip");
                            IOverlay_Release(cov);
                        }
                        HANDLE ab_sig = CreateEventW(NULL, TRUE, TRUE, NULL);
                        CHECK(gc->lpVtbl->PushThroughData(gc, (IPin *)&mout, NULL, ab_sig) == E_ABORT, "PushThroughData signaled hAbort -> E_ABORT");
                        CloseHandle(ab_sig);

                        HANDLE ab_unsig = CreateEventW(NULL, TRUE, FALSE, NULL);
                        CHECK(gc->lpVtbl->PushThroughData(gc, (IPin *)&mout, NULL, ab_unsig) == S_OK, "PushThroughData connected VR pin");
                        CHECK(WaitForSingleObject(ab_unsig, 0) == WAIT_TIMEOUT, "PushThroughData leaves caller hAbort unsignaled");
                        CloseHandle(ab_unsig);

                        /* Also pin IPinConnection::DynamicDisconnect while VideoRenderer is paused */
                        typedef struct T_IPinConnQ T_IPinConnQ;
                        typedef struct {
                            HRESULT (WINAPI *QI)(T_IPinConnQ *, REFIID, void **);
                            ULONG (WINAPI *AR)(T_IPinConnQ *);
                            ULONG (WINAPI *Rel)(T_IPinConnQ *);
                            HRESULT (WINAPI *DQA)(T_IPinConnQ *, const AM_MEDIA_TYPE *);
                            HRESULT (WINAPI *NEOS)(T_IPinConnQ *, HANDLE);
                            HRESULT (WINAPI *IEP)(T_IPinConnQ *);
                            HRESULT (WINAPI *DynamicDisconnect)(T_IPinConnQ *);
                        } T_IPinConnQVtbl;
                        struct T_IPinConnQ { const T_IPinConnQVtbl *lpVtbl; };
                        T_IPinConnQ *pc = NULL;
                        CHECK(IPin_QueryInterface(vr_in, &T_IID_IPinConnection, (void **)&pc) == S_OK && pc != NULL, "VR QI IPinConnection for DynamicDisconnect");
                        if (pc) {
                            CHECK(IBaseFilter_Pause(vr_pt) >= 0, "VR Pause before DynamicDisconnect");
                            CHECK(IPin_Disconnect(vr_in) == VFW_E_NOT_STOPPED, "VR regular Disconnect while paused -> VFW_E_NOT_STOPPED");
                            CHECK(pc->lpVtbl->DynamicDisconnect(pc) == S_OK, "VR DynamicDisconnect while paused -> S_OK");
                            IPin *chk_peer = NULL;
                            CHECK(IPin_ConnectedTo(vr_in, &chk_peer) == VFW_E_NOT_CONNECTED && chk_peer == NULL, "VR disconnected after DynamicDisconnect");
                            IBaseFilter_Stop(vr_pt);
                            pc->lpVtbl->Rel(pc);
                        } else {
                            IPin_Disconnect(vr_in);
                        }
                        mout.peer = NULL;
                    }
                    IPin_Release(vr_in);
                }
                IBaseFilter_Release(vr_pt);
            }
        }

        /* AddSourceFilterForMoniker */
        IFilterGraph2 *fg2 = NULL;
        CHECK(IGraphBuilder_QueryInterface(gb, &IID_IFilterGraph2, (void **)&fg2) == S_OK && fg2 != NULL, "QI IFilterGraph2");
        if (fg2) {
            T_FilterMoniker mk = { g_fmk_vtbl, 1, 0 };
            IBaseFilter *bound = NULL;
            CHECK(IFilterGraph2_AddSourceFilterForMoniker(fg2, NULL, NULL, L"X", &bound) == E_POINTER, "AddSourceFilterForMoniker NULL mk");
            CHECK(IFilterGraph2_AddSourceFilterForMoniker(fg2, (IMoniker *)&mk, NULL, L"MonSrc", &bound) == S_OK && bound != NULL && mk.bound == 1,
                  "AddSourceFilterForMoniker bound=%d", mk.bound);
            if (bound) {
                IGraphBuilder_RemoveFilter(gb, bound);
                IBaseFilter_Release(bound);
            }
            IFilterGraph2_Release(fg2);
        }
    }
    if (flt2) IBaseFilter_Release(flt2);
    if (flt1) IBaseFilter_Release(flt1);
    if (gc) gc->lpVtbl->Release(gc);
    IGraphBuilder_Release(gb);
}

/* ---- Section 2: dshow_render.cpp (VideoRenderer, VMR9, VMR7, DSoundRender) ---- */
static void test_dshow_renderers(void)
{
    /* VideoRenderer: IOverlay, IDirectDrawVideo, IQualProp, IKsPropertySet, IPinConnection */
    IBaseFilter *vr = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    CHECK(hr == S_OK && vr != NULL, "CoCreateInstance VideoRenderer hr=0x%lx", (unsigned long)hr);
    if (vr) {
        IPin *pin = NULL;
        CHECK(IBaseFilter_FindPin(vr, L"In", &pin) == S_OK && pin != NULL, "VR FindPin In");
        if (pin) {
            /* IOverlay */
            IOverlay *ov = NULL;
            CHECK(IPin_QueryInterface(pin, &T_IID_IOverlay, (void **)&ov) == S_OK && ov != NULL, "QI IOverlay");
            if (ov) {
                COLORKEY ck = {0};
                CHECK(IOverlay_GetDefaultColorKey(ov, &ck) == S_OK && ck.KeyType == (CK_INDEX | CK_RGB), "Overlay GetDefaultColorKey");
                CHECK(IOverlay_GetColorKey(ov, &ck) == VFW_E_NO_COLOR_KEY_SET, "Overlay GetColorKey unset");
                ck.KeyType = CK_RGB; ck.LowColorValue = 0x00112233; ck.HighColorValue = 0x00112233;
                CHECK(IOverlay_SetColorKey(ov, &ck) == VFW_E_NOT_CONNECTED, "Overlay SetColorKey, pin not connected");
                COLORKEY ck2 = {0};
                CHECK(IOverlay_GetColorKey(ov, &ck2) == VFW_E_NO_COLOR_KEY_SET && ck2.LowColorValue == 0x00100010, "Overlay GetColorKey: no key was set");

                PALETTEENTRY pal[2] = { { 10, 20, 30, 0 }, { 40, 50, 60, 0 } };
                CHECK(IOverlay_SetPalette(ov, 2, pal) == S_OK, "Overlay SetPalette");
                DWORD pn = 0; PALETTEENTRY *pout = NULL;
                CHECK(IOverlay_GetPalette(ov, &pn, &pout) == S_OK && pn == 2 && pout && pout[1].peRed == 40, "Overlay GetPalette round-trip");
                if (pout) CoTaskMemFree(pout);

                RECT s = {0}, d = {0}; RGNDATA *rgn = NULL;
                CHECK(IOverlay_GetVideoPosition(ov, &s, &d) == S_OK, "Overlay GetVideoPosition");
                CHECK(IOverlay_GetClipList(ov, &s, &d, &rgn) == S_OK && rgn != NULL && rgn->rdh.nCount == 1, "Overlay GetClipList");
                if (rgn) CoTaskMemFree(rgn);

                T_DispSink notify = { g_dsink_vtbl, 1 };
                CHECK(IOverlay_Advise(ov, (IOverlayNotify *)&notify, 1) == S_OK, "Overlay Advise");
                CHECK(IOverlay_Advise(ov, (IOverlayNotify *)&notify, 1) == VFW_E_ADVISE_ALREADY_SET, "Overlay double Advise");
                CHECK(IOverlay_Unadvise(ov) == S_OK, "Overlay Unadvise");
                CHECK(IOverlay_Unadvise(ov) == VFW_E_NO_ADVISE_SET, "Overlay double Unadvise");
                IOverlay_Release(ov);
            }
            /* IPinConnection */
            typedef struct T_IPinConn T_IPinConn;
            typedef struct {
                HRESULT (WINAPI *QI)(T_IPinConn *, REFIID, void **);
                ULONG (WINAPI *AR)(T_IPinConn *);
                ULONG (WINAPI *Rel)(T_IPinConn *);
                HRESULT (WINAPI *DynamicQueryAccept)(T_IPinConn *, const AM_MEDIA_TYPE *);
                HRESULT (WINAPI *NotifyEndOfStream)(T_IPinConn *, HANDLE);
                HRESULT (WINAPI *IsEndPin)(T_IPinConn *);
                HRESULT (WINAPI *DynamicDisconnect)(T_IPinConn *);
            } T_IPinConnVtbl;
            struct T_IPinConn { const T_IPinConnVtbl *lpVtbl; };
            T_IPinConn *pc = NULL;
            CHECK(IPin_QueryInterface(pin, &T_IID_IPinConnection, (void **)&pc) == S_OK && pc != NULL, "QI IPinConnection");
            if (pc) {
                CHECK(pc->lpVtbl->IsEndPin(pc) == S_OK, "PinConnection IsEndPin");
                CHECK(pc->lpVtbl->DynamicQueryAccept(pc, NULL) == E_POINTER, "PinConnection DynamicQueryAccept NULL");
                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                CHECK(pc->lpVtbl->NotifyEndOfStream(pc, ev) == S_OK, "PinConnection NotifyEndOfStream");
                CHECK(pc->lpVtbl->DynamicDisconnect(pc) == S_FALSE, "PinConnection DynamicDisconnect unconnected");
                CloseHandle(ev);
                pc->lpVtbl->Rel(pc);
            }
            IPin_Release(pin);
        }

        /* IDirectDrawVideo */
        typedef struct T_IDDV T_IDDV;
        typedef struct {
            HRESULT (WINAPI *QI)(T_IDDV *, REFIID, void **);
            ULONG (WINAPI *AR)(T_IDDV *);
            ULONG (WINAPI *Rel)(T_IDDV *);
            HRESULT (WINAPI *GetSwitches)(T_IDDV *, DWORD *);
            HRESULT (WINAPI *SetSwitches)(T_IDDV *, DWORD);
            HRESULT (WINAPI *GetCaps)(T_IDDV *, void *);
            HRESULT (WINAPI *GetEmulatedCaps)(T_IDDV *, void *);
            HRESULT (WINAPI *GetSurfaceDesc)(T_IDDV *, void *);
            HRESULT (WINAPI *GetFourCCCodes)(T_IDDV *, DWORD *, DWORD *);
            HRESULT (WINAPI *SetDirectDraw)(T_IDDV *, void *);
            HRESULT (WINAPI *GetDirectDraw)(T_IDDV *, void **);
            HRESULT (WINAPI *GetSurfaceType)(T_IDDV *, DWORD *);
            HRESULT (WINAPI *SetDefault)(T_IDDV *);
            HRESULT (WINAPI *UseScanLine)(T_IDDV *, LONG);
            HRESULT (WINAPI *CanUseScanLine)(T_IDDV *, LONG *);
            HRESULT (WINAPI *UseOverlayStretch)(T_IDDV *, LONG);
            HRESULT (WINAPI *CanUseOverlayStretch)(T_IDDV *, LONG *);
            HRESULT (WINAPI *UseWhenFullScreen)(T_IDDV *, LONG);
            HRESULT (WINAPI *WillUseFullScreen)(T_IDDV *, LONG *);
        } T_IDDVVtbl;
        struct T_IDDV { const T_IDDVVtbl *lpVtbl; };
        T_IDDV *ddv = NULL;
        CHECK(IBaseFilter_QueryInterface(vr, &T_IID_IDirectDrawVideo, (void **)&ddv) == S_OK && ddv != NULL, "QI IDirectDrawVideo");
        if (ddv) {
            DWORD sw = 0, st = 99, cnt = 0, codes[4] = {0};
            LONG v = 0;
            CHECK(ddv->lpVtbl->SetSwitches(ddv, 0x04) == S_OK && ddv->lpVtbl->GetSwitches(ddv, &sw) == S_OK && sw == 0x04, "DDV Switches");
            CHECK(ddv->lpVtbl->SetSwitches(ddv, 0x1000) == E_INVALIDARG, "DDV SetSwitches invalid");
            CHECK(ddv->lpVtbl->UseScanLine(ddv, 0) == S_OK && ddv->lpVtbl->CanUseScanLine(ddv, &v) == S_OK && v == 0, "DDV ScanLine");
            CHECK(ddv->lpVtbl->UseOverlayStretch(ddv, 0) == S_OK && ddv->lpVtbl->CanUseOverlayStretch(ddv, &v) == S_OK && v == 0, "DDV OverlayStretch");
            CHECK(ddv->lpVtbl->UseWhenFullScreen(ddv, -1) == S_OK && ddv->lpVtbl->WillUseFullScreen(ddv, &v) == S_OK && v == -1, "DDV FullScreen");
            CHECK(ddv->lpVtbl->SetDefault(ddv) == S_OK && ddv->lpVtbl->GetSwitches(ddv, &sw) == S_OK && sw == 0xFF, "DDV SetDefault");
            CHECK(ddv->lpVtbl->GetFourCCCodes(ddv, &cnt, NULL) == S_OK && cnt == 2, "DDV GetFourCCCodes count");
            CHECK(ddv->lpVtbl->GetFourCCCodes(ddv, &cnt, codes) == S_OK && cnt == 2 && codes[0] != 0, "DDV GetFourCCCodes fill");
            CHECK(ddv->lpVtbl->GetSurfaceType(ddv, &st) == S_OK && st == 0, "DDV GetSurfaceType unconnected");
            DWORD caps[16] = { sizeof(caps) };
            CHECK(ddv->lpVtbl->GetCaps(ddv, caps) == S_OK && caps[0] == sizeof(caps), "DDV GetCaps");
            CHECK(ddv->lpVtbl->GetEmulatedCaps(ddv, caps) == S_OK, "DDV GetEmulatedCaps");
            ddv->lpVtbl->Rel(ddv);
        }

        /* IQualProp & IKsPropertySet */
        typedef struct T_IQualProp T_IQualProp;
        typedef struct {
            HRESULT (WINAPI *QI)(T_IQualProp *, REFIID, void **);
            ULONG (WINAPI *AR)(T_IQualProp *);
            ULONG (WINAPI *Rel)(T_IQualProp *);
            HRESULT (WINAPI *get_Dropped)(T_IQualProp *, int *);
            HRESULT (WINAPI *get_Drawn)(T_IQualProp *, int *);
            HRESULT (WINAPI *get_AvgFps)(T_IQualProp *, int *);
            HRESULT (WINAPI *get_Jitter)(T_IQualProp *, int *);
            HRESULT (WINAPI *get_AvgSync)(T_IQualProp *, int *);
            HRESULT (WINAPI *get_DevSync)(T_IQualProp *, int *);
        } T_IQualPropVtbl;
        struct T_IQualProp { const T_IQualPropVtbl *lpVtbl; };
        T_IQualProp *qp = NULL;
        CHECK(IBaseFilter_QueryInterface(vr, &T_IID_IQualProp, (void **)&qp) == S_OK && qp != NULL, "QI IQualProp");
        if (qp) {
            int val = -1;
            CHECK(qp->lpVtbl->get_Dropped(qp, &val) == S_OK && val == 0, "IQualProp Dropped");
            CHECK(qp->lpVtbl->get_Drawn(qp, &val) == S_OK && val == 0, "IQualProp Drawn");
            CHECK(qp->lpVtbl->get_AvgFps(qp, &val) == S_OK && val == 0, "IQualProp AvgFps");
            CHECK(qp->lpVtbl->get_Jitter(qp, &val) == S_OK && val == 0, "IQualProp Jitter");
            CHECK(qp->lpVtbl->get_AvgSync(qp, &val) == S_OK && val == 0, "IQualProp AvgSync");
            CHECK(qp->lpVtbl->get_DevSync(qp, &val) == S_OK && val == 0, "IQualProp DevSync");
            CHECK(qp->lpVtbl->get_Drawn(qp, NULL) == E_POINTER, "IQualProp NULL");
            qp->lpVtbl->Rel(qp);
        }
        IKsPropertySet *ks = NULL;
        CHECK(IBaseFilter_QueryInterface(vr, &T_IID_IKsPropertySet, (void **)&ks) == S_OK && ks != NULL, "QI IKsPropertySet");
        if (ks) {
            DWORD sup = 99;
            CHECK(IKsPropertySet_QuerySupported(ks, &T_IID_DummyPropSet, 0, &sup) == (HRESULT)0x80070492u && sup == 0, "VR KsProp QuerySupported");
            IKsPropertySet_Release(ks);
        }
        IBaseFilter_Release(vr);
    }

    /* VMR9: SetImageCompositor, ProcAmp, Deinterlace, MixerBitmap, MonitorConfig9 */
    IBaseFilter *vmr9 = NULL;
    hr = CoCreateInstance(&T_CLSID_VMR9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr9);
    CHECK(hr == S_OK && vmr9 != NULL, "CoCreateInstance VMR9 hr=0x%lx", (unsigned long)hr);
    if (vmr9) {
        typedef struct T_VmrCfg9 T_VmrCfg9;
        typedef struct {
            HRESULT (WINAPI *QI)(T_VmrCfg9 *, REFIID, void **);
            ULONG (WINAPI *AR)(T_VmrCfg9 *);
            ULONG (WINAPI *Rel)(T_VmrCfg9 *);
            HRESULT (WINAPI *SetImageCompositor)(T_VmrCfg9 *, IUnknown *);
            HRESULT (WINAPI *SetNumberOfStreams)(T_VmrCfg9 *, DWORD);
            HRESULT (WINAPI *GetNumberOfStreams)(T_VmrCfg9 *, DWORD *);
        } T_VmrCfg9Vtbl;
        struct T_VmrCfg9 { const T_VmrCfg9Vtbl *lpVtbl; };
        T_VmrCfg9 *cfg = NULL;
        CHECK(IBaseFilter_QueryInterface(vmr9, &T_IID_IVMRFilterConfig9, (void **)&cfg) == S_OK && cfg != NULL, "QI IVMRFilterConfig9");
        if (cfg) {
            T_DispSink comp = { g_dsink_vtbl, 1 };
            CHECK(cfg->lpVtbl->SetImageCompositor(cfg, NULL) == E_POINTER, "SetImageCompositor NULL");
            CHECK(cfg->lpVtbl->SetImageCompositor(cfg, (IUnknown *)&comp) == S_OK && comp.refs == 2, "SetImageCompositor refs=%ld", (long)comp.refs);
            CHECK(cfg->lpVtbl->SetNumberOfStreams(cfg, 2) == S_OK, "VMR9 SetNumberOfStreams(2)");
            cfg->lpVtbl->Rel(cfg);
        }

        /* ProcAmp on IVMRMixerControl9 */
        typedef struct { DWORD dwSize, dwFlags; float Brightness, Contrast, Hue, Saturation; } T_ProcAmp;
        typedef struct { DWORD dwSize, dwProperty; float MinValue, MaxValue, DefaultValue, StepSize; } T_ProcAmpRng;
        typedef struct T_Mix9 T_Mix9;
        typedef struct {
            HRESULT (WINAPI *QI)(T_Mix9 *, REFIID, void **);
            ULONG (WINAPI *AR)(T_Mix9 *);
            ULONG (WINAPI *Rel)(T_Mix9 *);
            void *pad[10];
            HRESULT (WINAPI *SetProcAmp)(T_Mix9 *, DWORD, T_ProcAmp *);
            HRESULT (WINAPI *GetProcAmp)(T_Mix9 *, DWORD, T_ProcAmp *);
            HRESULT (WINAPI *GetProcAmpRng)(T_Mix9 *, DWORD, T_ProcAmpRng *);
        } T_Mix9Vtbl;
        struct T_Mix9 { const T_Mix9Vtbl *lpVtbl; };
        T_Mix9 *mix = NULL;
        CHECK(IBaseFilter_QueryInterface(vmr9, &T_IID_IVMRMixerControl9, (void **)&mix) == S_OK && mix != NULL, "QI IVMRMixerControl9");
        if (mix) {
            T_ProcAmpRng rng = { sizeof(rng), 1, 0, 0, 0, 0 };
            CHECK(mix->lpVtbl->GetProcAmpRng(mix, 0, &rng) == S_OK && rng.MinValue == -100.0f && rng.MaxValue == 100.0f, "VMR9 GetProcAmpRange");
            T_ProcAmp pa = { sizeof(pa), 1 | 2, 25.0f, 1.5f, 0.0f, 1.0f };
            CHECK(mix->lpVtbl->SetProcAmp(mix, 0, &pa) == S_OK, "VMR9 SetProcAmp");
            T_ProcAmp out = { sizeof(out), 0, 0, 0, 0, 0 };
            CHECK(mix->lpVtbl->GetProcAmp(mix, 0, &out) == S_OK && out.Brightness == 25.0f && out.Contrast == 1.5f, "VMR9 GetProcAmp round-trip");
            pa.Brightness = 999.0f;
            CHECK(mix->lpVtbl->SetProcAmp(mix, 0, &pa) == E_INVALIDARG, "VMR9 SetProcAmp OOB");
            mix->lpVtbl->Rel(mix);
        }

        /* IVMRDeinterlaceControl9 */
        typedef struct T_Deint9 T_Deint9;
        typedef struct {
            HRESULT (WINAPI *QI)(T_Deint9 *, REFIID, void **);
            ULONG (WINAPI *AR)(T_Deint9 *);
            ULONG (WINAPI *Rel)(T_Deint9 *);
            HRESULT (WINAPI *GetNum)(T_Deint9 *, void *, DWORD *, GUID *);
            HRESULT (WINAPI *GetCaps)(T_Deint9 *, GUID *, void *, void *);
            HRESULT (WINAPI *GetMode)(T_Deint9 *, DWORD, GUID *);
            HRESULT (WINAPI *SetMode)(T_Deint9 *, DWORD, GUID *);
            HRESULT (WINAPI *GetPrefs)(T_Deint9 *, DWORD *);
            HRESULT (WINAPI *SetPrefs)(T_Deint9 *, DWORD);
            HRESULT (WINAPI *GetActual)(T_Deint9 *, DWORD, GUID *);
        } T_Deint9Vtbl;
        struct T_Deint9 { const T_Deint9Vtbl *lpVtbl; };
        T_Deint9 *di = NULL;
        CHECK(IBaseFilter_QueryInterface(vmr9, &T_IID_IVMRDeinterlaceCtrl9, (void **)&di) == S_OK && di != NULL, "QI IVMRDeinterlaceControl9");
        if (di) {
            DWORD dummy_desc = 4, num = 99, prefs = 0;
            CHECK(di->lpVtbl->GetNum(di, &dummy_desc, &num, NULL) == S_OK && num == 0, "Deint GetNumberOfDeinterlaceModes");
            DWORD caps[5] = { 20, 0, 0, 0, 0 };
            GUID g = T_IID_DummyPropSet, out_g = {0};
            CHECK(di->lpVtbl->GetCaps(di, &g, &dummy_desc, caps) == S_OK && caps[4] == 1, "Deint GetCaps");
            CHECK(di->lpVtbl->SetMode(di, 0, &g) == S_OK && di->lpVtbl->GetMode(di, 0, &out_g) == S_OK && IsEqualGUID(&g, &out_g), "Deint Set/GetMode");
            CHECK(di->lpVtbl->SetPrefs(di, 2) == S_OK && di->lpVtbl->GetPrefs(di, &prefs) == S_OK && prefs == 2, "Deint Set/GetPrefs");
            CHECK(di->lpVtbl->GetActual(di, 0, &out_g) == S_OK && IsEqualGUID(&g, &out_g), "Deint GetActualMode");
            di->lpVtbl->Rel(di);
        }

        /* IVMRMixerBitmap9 & IVMRMonitorConfig9 */
        typedef struct { DWORD dwFlags; HDC hdc; void *pDDS; RECT rSrc; float l,t,r,b; float fAlpha; DWORD clrSrcKey; DWORD dwFilterMode; } T_Bmp9;
        typedef struct T_BmpI T_BmpI;
        typedef struct {
            HRESULT (WINAPI *QI)(T_BmpI *, REFIID, void **);
            ULONG (WINAPI *AR)(T_BmpI *);
            ULONG (WINAPI *Rel)(T_BmpI *);
            HRESULT (WINAPI *Set)(T_BmpI *, const void *);
            HRESULT (WINAPI *Upd)(T_BmpI *, const void *);
            HRESULT (WINAPI *Get)(T_BmpI *, void *);
        } T_BmpIVtbl;
        struct T_BmpI { const T_BmpIVtbl *lpVtbl; };
        T_BmpI *bmp = NULL;
        CHECK(IBaseFilter_QueryInterface(vmr9, &T_IID_IVMRMixerBitmap9, (void **)&bmp) == S_OK && bmp != NULL, "QI IVMRMixerBitmap9");
        if (bmp) {
            T_Bmp9 b = { 0, NULL, NULL, {0,0,10,10}, 0,0,1,1, 0.5f, 0x00FF00, 1 };
            T_Bmp9 b2 = {0};
            CHECK(bmp->lpVtbl->Set(bmp, &b) == S_OK && bmp->lpVtbl->Get(bmp, &b2) == S_OK && b2.fAlpha == 0.5f && b2.clrSrcKey == 0x00FF00, "VMR9 MixerBitmap round-trip");
            b.fAlpha = 2.0f;
            CHECK(bmp->lpVtbl->Upd(bmp, &b) == E_INVALIDARG, "VMR9 MixerBitmap bad alpha");
            bmp->lpVtbl->Rel(bmp);
        }

        typedef struct T_Mon9 T_Mon9;
        typedef struct {
            HRESULT (WINAPI *QI)(T_Mon9 *, REFIID, void **);
            ULONG (WINAPI *AR)(T_Mon9 *);
            ULONG (WINAPI *Rel)(T_Mon9 *);
            HRESULT (WINAPI *SetMon)(T_Mon9 *, UINT);
            HRESULT (WINAPI *GetMon)(T_Mon9 *, UINT *);
            HRESULT (WINAPI *SetDef)(T_Mon9 *, UINT);
            HRESULT (WINAPI *GetDef)(T_Mon9 *, UINT *);
            HRESULT (WINAPI *GetAvail)(T_Mon9 *, void *, DWORD, DWORD *);
        } T_Mon9Vtbl;
        struct T_Mon9 { const T_Mon9Vtbl *lpVtbl; };
        T_Mon9 *m9 = NULL;
        CHECK(IBaseFilter_QueryInterface(vmr9, &T_IID_IVMRMonitorConfig9, (void **)&m9) == S_OK && m9 != NULL, "QI IVMRMonitorConfig9");
        if (m9) {
            UINT dev = 99; DWORD n = 0;
            CHECK(m9->lpVtbl->SetMon(m9, 0) == S_OK && m9->lpVtbl->GetMon(m9, &dev) == S_OK && dev == 0, "VMR9 Mon Set/Get");
            CHECK(m9->lpVtbl->SetMon(m9, 5) == E_INVALIDARG, "VMR9 Mon invalid dev");
            CHECK(m9->lpVtbl->GetAvail(m9, NULL, 0, &n) == S_OK && n == 1, "VMR9 Mon GetAvailable count");
            BYTE mon_buf[1200] = {0};
            CHECK(m9->lpVtbl->GetAvail(m9, mon_buf, 1, &n) == S_OK && n == 1, "VMR9 Mon GetAvailable fill");
            m9->lpVtbl->Rel(m9);
        }
        IBaseFilter_Release(vmr9);
    }

    /* AudioRenderer (CLSID_DSoundRender): IReferenceClock Advise/Unadvise, IAMDirectSound, IDirectSound3DBuffer */
    IBaseFilter *ar = NULL;
    hr = CoCreateInstance(&T_CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar);
    CHECK(hr == S_OK && ar != NULL, "CoCreateInstance DSoundRender hr=0x%lx", (unsigned long)hr);
    if (ar) {
        IReferenceClock *clk = NULL;
        CHECK(IBaseFilter_QueryInterface(ar, &IID_IReferenceClock, (void **)&clk) == S_OK && clk != NULL, "QI Audio IReferenceClock");
        if (clk) {
            REFERENCE_TIME now = 0;
            CHECK(IReferenceClock_GetTime(clk, &now) == S_OK, "AudioClock GetTime");
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD_PTR cookie = 0;
            CHECK(IReferenceClock_AdviseTime(clk, now, 5000000, (HEVENT)(uintptr_t)ev, &cookie) == S_OK && cookie != 0, "AudioClock AdviseTime");
            CHECK(IReferenceClock_Unadvise(clk, cookie) == S_OK, "AudioClock Unadvise");
            /* Verify GetTime and AdviseTime share the exact same epoch: 40 ms offset must not fire immediately, must fire within 500 ms */
            ResetEvent(ev);
            HRESULT ghr = IReferenceClock_GetTime(clk, &now);
            CHECK(ghr == S_OK || ghr == S_FALSE, "AudioClock GetTime 2 hr=0x%lx", (unsigned long)ghr);
            cookie = 0;
            CHECK(IReferenceClock_AdviseTime(clk, now, 400000 /* 40 ms */, (HEVENT)(uintptr_t)ev, &cookie) == S_OK && cookie != 0, "AudioClock AdviseTime 40ms");
            CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "AudioClock AdviseTime 40ms does not fire immediately");
            CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "AudioClock AdviseTime 40ms fires within 500ms");
            IReferenceClock_Unadvise(clk, cookie);
            CloseHandle(ev);
            IReferenceClock_Release(clk);
        }

        typedef struct T_IAMDS T_IAMDS;
        typedef struct {
            HRESULT (WINAPI *QI)(T_IAMDS *, REFIID, void **);
            ULONG (WINAPI *AR)(T_IAMDS *);
            ULONG (WINAPI *Rel)(T_IAMDS *);
            HRESULT (WINAPI *GetDS)(T_IAMDS *, void **);
            HRESULT (WINAPI *GetPri)(T_IAMDS *, void **);
            HRESULT (WINAPI *GetSec)(T_IAMDS *, void **);
            HRESULT (WINAPI *RelDS)(T_IAMDS *, void *);
            HRESULT (WINAPI *RelPri)(T_IAMDS *, void *);
            HRESULT (WINAPI *RelSec)(T_IAMDS *, void *);
            HRESULT (WINAPI *SetFocus)(T_IAMDS *, HWND, BOOL);
            HRESULT (WINAPI *GetFocus)(T_IAMDS *, HWND *, BOOL *);
        } T_IAMDSVtbl;
        struct T_IAMDS { const T_IAMDSVtbl *lpVtbl; };
        T_IAMDS *amds = NULL;
        CHECK(IBaseFilter_QueryInterface(ar, &T_IID_IAMDirectSound, (void **)&amds) == S_OK && amds != NULL, "QI IAMDirectSound");
        if (amds) {
            void *p = (void *)(uintptr_t)1;
            CHECK(amds->lpVtbl->GetDS(amds, &p) == VFW_E_NOT_CONNECTED && p == NULL, "IAMDS GetDS unconnected");
            CHECK(amds->lpVtbl->GetSec(amds, &p) == VFW_E_NOT_CONNECTED && p == NULL, "IAMDS GetSec unconnected");
            CHECK(amds->lpVtbl->RelDS(amds, NULL) == E_POINTER, "IAMDS RelDS NULL");
            HWND hw = (HWND)(uintptr_t)0x1234, hw2 = NULL; BOOL mix = FALSE;
            CHECK(amds->lpVtbl->SetFocus(amds, hw, TRUE) == S_OK && amds->lpVtbl->GetFocus(amds, &hw2, &mix) == S_OK && hw2 == hw && mix == TRUE, "IAMDS FocusWindow");
            amds->lpVtbl->Rel(amds);
        }

        typedef struct { float x, y, z; } T_Vec3;
        typedef struct { DWORD dwSize; T_Vec3 pos, vel; DWORD inA, outA; T_Vec3 orient; LONG outVol; float minD, maxD; DWORD mode; } T_DS3D;
        typedef struct T_IDS3D T_IDS3D;
        typedef struct {
            HRESULT (WINAPI *QI)(T_IDS3D *, REFIID, void **);
            ULONG (WINAPI *AR)(T_IDS3D *);
            ULONG (WINAPI *Rel)(T_IDS3D *);
            HRESULT (WINAPI *GetAll)(T_IDS3D *, T_DS3D *);
            HRESULT (WINAPI *GetConeAngles)(T_IDS3D *, DWORD *, DWORD *);
            HRESULT (WINAPI *GetConeOrient)(T_IDS3D *, T_Vec3 *);
            HRESULT (WINAPI *GetConeVol)(T_IDS3D *, LONG *);
            HRESULT (WINAPI *GetMaxD)(T_IDS3D *, float *);
            HRESULT (WINAPI *GetMinD)(T_IDS3D *, float *);
            HRESULT (WINAPI *GetMode)(T_IDS3D *, DWORD *);
            HRESULT (WINAPI *GetPos)(T_IDS3D *, T_Vec3 *);
            HRESULT (WINAPI *GetVel)(T_IDS3D *, T_Vec3 *);
            HRESULT (WINAPI *SetAll)(T_IDS3D *, const T_DS3D *, DWORD);
            HRESULT (WINAPI *SetConeAngles)(T_IDS3D *, DWORD, DWORD, DWORD);
            HRESULT (WINAPI *SetConeOrient)(T_IDS3D *, float, float, float, DWORD);
            HRESULT (WINAPI *SetConeVol)(T_IDS3D *, LONG, DWORD);
            HRESULT (WINAPI *SetMaxD)(T_IDS3D *, float, DWORD);
            HRESULT (WINAPI *SetMinD)(T_IDS3D *, float, DWORD);
            HRESULT (WINAPI *SetMode)(T_IDS3D *, DWORD, DWORD);
            HRESULT (WINAPI *SetPos)(T_IDS3D *, float, float, float, DWORD);
            HRESULT (WINAPI *SetVel)(T_IDS3D *, float, float, float, DWORD);
        } T_IDS3DVtbl;
        struct T_IDS3D { const T_IDS3DVtbl *lpVtbl; };
        T_IDS3D *ds3d = NULL;
        CHECK(IBaseFilter_QueryInterface(ar, &T_IID_IDirectSound3DBuffer, (void **)&ds3d) == S_OK && ds3d != NULL, "QI IDirectSound3DBuffer");
        if (ds3d) {
            T_Vec3 v = {0}; DWORD a1 = 0, a2 = 0, m = 99; LONG vol = 1; float d = 0;
            CHECK(ds3d->lpVtbl->SetPos(ds3d, 1.0f, 2.0f, 3.0f, 0) == S_OK && ds3d->lpVtbl->GetPos(ds3d, &v) == S_OK && v.x == 1.0f && v.z == 3.0f, "DS3D Pos");
            CHECK(ds3d->lpVtbl->SetVel(ds3d, 4.0f, 5.0f, 6.0f, 0) == S_OK && ds3d->lpVtbl->GetVel(ds3d, &v) == S_OK && v.y == 5.0f, "DS3D Vel");
            CHECK(ds3d->lpVtbl->SetConeAngles(ds3d, 45, 90, 0) == S_OK && ds3d->lpVtbl->GetConeAngles(ds3d, &a1, &a2) == S_OK && a1 == 45 && a2 == 90, "DS3D ConeAngles");
            CHECK(ds3d->lpVtbl->SetConeAngles(ds3d, 120, 60, 0) == E_INVALIDARG, "DS3D ConeAngles inverted");
            CHECK(ds3d->lpVtbl->SetConeOrient(ds3d, 0.0f, 1.0f, 0.0f, 0) == S_OK && ds3d->lpVtbl->GetConeOrient(ds3d, &v) == S_OK && v.y == 1.0f, "DS3D ConeOrient");
            CHECK(ds3d->lpVtbl->SetConeOrient(ds3d, 0.0f, 0.0f, 0.0f, 0) == E_INVALIDARG, "DS3D ConeOrient zero");
            CHECK(ds3d->lpVtbl->SetConeVol(ds3d, -500, 0) == S_OK && ds3d->lpVtbl->GetConeVol(ds3d, &vol) == S_OK && vol == -500, "DS3D ConeVol");
            CHECK(ds3d->lpVtbl->SetConeVol(ds3d, 10, 0) == E_INVALIDARG, "DS3D ConeVol > 0");
            CHECK(ds3d->lpVtbl->SetMinD(ds3d, 2.5f, 0) == S_OK && ds3d->lpVtbl->GetMinD(ds3d, &d) == S_OK && d == 2.5f, "DS3D MinDist");
            CHECK(ds3d->lpVtbl->SetMaxD(ds3d, 50.0f, 0) == S_OK && ds3d->lpVtbl->GetMaxD(ds3d, &d) == S_OK && d == 50.0f, "DS3D MaxDist");
            CHECK(ds3d->lpVtbl->SetMode(ds3d, 1, 0) == S_OK && ds3d->lpVtbl->GetMode(ds3d, &m) == S_OK && m == 1, "DS3D Mode");
            CHECK(ds3d->lpVtbl->SetMode(ds3d, 9, 0) == E_INVALIDARG, "DS3D Mode OOB");
            T_DS3D all = { sizeof(all) };
            CHECK(ds3d->lpVtbl->GetAll(ds3d, &all) == S_OK && all.pos.x == 1.0f && all.minD == 2.5f && all.mode == 1, "DS3D GetAllParameters");
            all.minD = 3.0f;
            CHECK(ds3d->lpVtbl->SetAll(ds3d, &all, 0) == S_OK && ds3d->lpVtbl->GetMinD(ds3d, &d) == S_OK && d == 3.0f, "DS3D SetAllParameters");
            ds3d->lpVtbl->Rel(ds3d);
        }
        IBaseFilter_Release(ar);
    }
}

/* ---- Section 3: dshow_classes.cpp ---- */
static void test_dshow_classes(void)
{
    /* IMpegAudioDecoder */
    IBaseFilter *mad = NULL;
    CHECK(CoCreateInstance(&T_CLSID_CMpegAudioCodec, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mad) == S_OK && mad, "create CMpegAudioCodec");
    if (mad) {
        typedef struct T_IMAD T_IMAD;
        typedef struct {
            HRESULT (WINAPI *QI)(T_IMAD *, REFIID, void **);
            ULONG (WINAPI *AR)(T_IMAD *);
            ULONG (WINAPI *Rel)(T_IMAD *);
            HRESULT (WINAPI *get_FD)(T_IMAD *, ULONG *);
            HRESULT (WINAPI *put_FD)(T_IMAD *, ULONG);
            HRESULT (WINAPI *get_Acc)(T_IMAD *, ULONG *);
            HRESULT (WINAPI *put_Acc)(T_IMAD *, ULONG);
            HRESULT (WINAPI *get_St)(T_IMAD *, ULONG *);
            HRESULT (WINAPI *put_St)(T_IMAD *, ULONG);
            HRESULT (WINAPI *get_WS)(T_IMAD *, ULONG *);
            HRESULT (WINAPI *put_WS)(T_IMAD *, ULONG);
            HRESULT (WINAPI *get_ID)(T_IMAD *, ULONG *);
            HRESULT (WINAPI *put_ID)(T_IMAD *, ULONG);
            HRESULT (WINAPI *get_DM)(T_IMAD *, ULONG *);
            HRESULT (WINAPI *put_DM)(T_IMAD *, ULONG);
            HRESULT (WINAPI *get_AF)(T_IMAD *, void *);
        } T_IMADVtbl;
        struct T_IMAD { const T_IMADVtbl *lpVtbl; };
        T_IMAD *dec = NULL;
        CHECK(IBaseFilter_QueryInterface(mad, &T_IID_IMpegAudioDecoder, (void **)&dec) == S_OK && dec, "QI IMpegAudioDecoder");
        if (dec) {
            ULONG v = 0; BYTE fmt[40] = {0};
            CHECK(dec->lpVtbl->put_FD(dec, 2) == S_OK && dec->lpVtbl->get_FD(dec, &v) == S_OK && v == 2, "MpegAud FreqDiv");
            CHECK(dec->lpVtbl->put_FD(dec, 3) == E_INVALIDARG, "MpegAud FreqDiv bad");
            CHECK(dec->lpVtbl->put_Acc(dec, 1) == S_OK && dec->lpVtbl->get_Acc(dec, &v) == S_OK && v == 1, "MpegAud Acc");
            CHECK(dec->lpVtbl->put_St(dec, 1) == S_OK && dec->lpVtbl->get_St(dec, &v) == S_OK && v == 1, "MpegAud Stereo");
            CHECK(dec->lpVtbl->put_WS(dec, 8) == S_OK && dec->lpVtbl->get_WS(dec, &v) == S_OK && v == 8, "MpegAud WordSize");
            CHECK(dec->lpVtbl->put_ID(dec, 1) == S_OK && dec->lpVtbl->get_ID(dec, &v) == S_OK && v == 1, "MpegAud IntDecode");
            CHECK(dec->lpVtbl->put_DM(dec, 2) == S_OK && dec->lpVtbl->get_DM(dec, &v) == S_OK && v == 2, "MpegAud DualMode");
            CHECK(dec->lpVtbl->get_AF(dec, fmt) == VFW_E_NOT_CONNECTED, "MpegAud get_AudioFormat unconnected");
            dec->lpVtbl->Rel(dec);
        }
        IBaseFilter_Release(mad);
    }

    /* AviDest input pin: IAMStreamControl + IPropertyBag */
    IBaseFilter *avi = NULL;
    CHECK(CoCreateInstance(&T_CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&avi) == S_OK && avi, "create AviDest");
    if (avi) {
        IPin *in_pin = NULL;
        CHECK(IBaseFilter_FindPin(avi, L"Input 01", &in_pin) == S_OK && in_pin, "AviDest FindPin Input 01");
        if (in_pin) {
            IAMStreamControl *sc = NULL;
            CHECK(IPin_QueryInterface(in_pin, &T_IID_IAMStreamControl, (void **)&sc) == S_OK && sc, "QI IAMStreamControl");
            if (sc) {
                REFERENCE_TIME t1 = 1000000, t2 = 5000000;
                AM_STREAM_INFO info;
                memset(&info, 0, sizeof(info));
                CHECK(IAMStreamControl_StartAt(sc, &t1, 11) == S_OK, "StreamCtrl StartAt");
                CHECK(IAMStreamControl_StopAt(sc, &t2, TRUE, 22) == S_OK, "StreamCtrl StopAt");
                CHECK(IAMStreamControl_GetInfo(sc, &info) == S_OK && info.tStart == t1 && info.tStop == t2 &&
                      info.dwStartCookie == 11 && info.dwStopCookie == 22 && (info.dwFlags & 0x13) == 0x13,
                      "StreamCtrl GetInfo flags=0x%lx", (unsigned long)info.dwFlags);
                IAMStreamControl_Release(sc);
            }
            IPropertyBag *bag = NULL;
            CHECK(IPin_QueryInterface(in_pin, &T_IID_IPropertyBag, (void **)&bag) == S_OK && bag, "QI AviMuxInPin IPropertyBag");
            if (bag) {
                VARIANT vw, vr;
                VariantInit(&vw); VariantInit(&vr);
                vw.vt = VT_I4; vw.lVal = 42;
                CHECK(IPropertyBag_Write(bag, L"dwRate", &vw) == S_OK, "AviMux PropBag Write");
                CHECK(IPropertyBag_Read(bag, L"dwRate", &vr, NULL) == S_OK && vr.vt == VT_I4 && vr.lVal == 42, "AviMux PropBag Read");
                CHECK(IPropertyBag_Read(bag, L"Missing", &vr, NULL) == E_INVALIDARG, "AviMux PropBag missing");
                VariantClear(&vr);
                /* VT_UNKNOWN refcount & overwrite test (off-lock VariantCopy/VariantClear) */
                T_DispSink obj1 = { g_dsink_vtbl, 1 }, obj2 = { g_dsink_vtbl, 1 };
                VARIANT vu1, vu2, vout;
                VariantInit(&vu1); VariantInit(&vu2); VariantInit(&vout);
                vu1.vt = VT_UNKNOWN; vu1.punkVal = (IUnknown *)&obj1;
                vu2.vt = VT_UNKNOWN; vu2.punkVal = (IUnknown *)&obj2;
                CHECK(IPropertyBag_Write(bag, L"ObjKey", &vu1) == S_OK && obj1.refs == 2, "AviMux PropBag Write VT_UNKNOWN refs=%ld", (long)obj1.refs);
                CHECK(IPropertyBag_Read(bag, L"ObjKey", &vout, NULL) == S_OK && vout.vt == VT_UNKNOWN && vout.punkVal == (IUnknown *)&obj1 && obj1.refs == 3,
                      "AviMux PropBag Read VT_UNKNOWN refs=%ld", (long)obj1.refs);
                VariantClear(&vout);
                CHECK(obj1.refs == 2, "AviMux PropBag VariantClear refs=%ld", (long)obj1.refs);
                CHECK(IPropertyBag_Write(bag, L"ObjKey", &vu2) == S_OK && obj1.refs == 1 && obj2.refs == 2,
                      "AviMux PropBag overwrite VT_UNKNOWN obj1=%ld obj2=%ld", (long)obj1.refs, (long)obj2.refs);
                IPropertyBag_Release(bag);
                IPin_Release(in_pin);
                in_pin = NULL;
                IBaseFilter_Release(avi);
                avi = NULL;
                CHECK(obj2.refs == 1, "AviMux PropBag destroy releases VT_UNKNOWN refs=%ld", (long)obj2.refs);
            }
            if (in_pin) IPin_Release(in_pin);
        }
        if (avi) IBaseFilter_Release(avi);
    }

    /* AllocPresenter IVMRWindowlessControl */
    IUnknown *ap = NULL;
    CHECK(CoCreateInstance(&T_CLSID_AllocPresenter, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&ap) == S_OK && ap, "create AllocPresenter");
    if (ap) {
        typedef struct T_WL T_WL;
        typedef struct {
            HRESULT (WINAPI *QI)(T_WL *, REFIID, void **);
            ULONG (WINAPI *AR)(T_WL *);
            ULONG (WINAPI *Rel)(T_WL *);
            void *pad[3];
            HRESULT (WINAPI *SetPos)(T_WL *, const RECT *, const RECT *);
            HRESULT (WINAPI *GetPos)(T_WL *, RECT *, RECT *);
            HRESULT (WINAPI *GetAR)(T_WL *, DWORD *);
            HRESULT (WINAPI *SetAR)(T_WL *, DWORD);
            void *pad2[3];
            HRESULT (WINAPI *GetImg)(T_WL *, BYTE **);
            HRESULT (WINAPI *SetBdr)(T_WL *, DWORD);
            HRESULT (WINAPI *GetBdr)(T_WL *, DWORD *);
        } T_WLVtbl;
        struct T_WL { const T_WLVtbl *lpVtbl; };
        T_WL *wl = NULL;
        CHECK(IUnknown_QueryInterface(ap, &T_IID_IVMRWindowlessControl, (void **)&wl) == S_OK && wl, "QI AllocPresenter Windowless");
        if (wl) {
            RECT s = { 1, 2, 100, 80 }, d = { 5, 6, 320, 240 }, s2 = {0}, d2 = {0};
            CHECK(wl->lpVtbl->SetPos(wl, &s, &d) == S_OK && wl->lpVtbl->GetPos(wl, &s2, &d2) == S_OK && s2.right == 100 && d2.bottom == 240, "AP VideoPos");
            DWORD ar = 0, bdr = 0;
            CHECK(wl->lpVtbl->SetAR(wl, 1) == S_OK && wl->lpVtbl->GetAR(wl, &ar) == S_OK && ar == 1, "AP ARMode");
            CHECK(wl->lpVtbl->SetBdr(wl, 0x00112233) == S_OK && wl->lpVtbl->GetBdr(wl, &bdr) == S_OK && bdr == 0x00112233, "AP BorderColor");
            BYTE *img = (BYTE *)(uintptr_t)1;
            CHECK(wl->lpVtbl->GetImg(wl, &img) == E_FAIL && img == NULL, "AP GetCurrentImage before alloc");
            wl->lpVtbl->Rel(wl);
        }
        IUnknown_Release(ap);
    }

    /* FileWriter & DMOWrapper IPersistStream */
    IBaseFilter *fw1 = NULL, *fw2 = NULL;
    CHECK(CoCreateInstance(&T_CLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&fw1) == S_OK && fw1, "create FileWriter 1");
    CHECK(CoCreateInstance(&T_CLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&fw2) == S_OK && fw2, "create FileWriter 2");
    if (fw1 && fw2) {
        IFileSinkFilter2 *fs1 = NULL, *fs2 = NULL;
        IPersistStream *ps1 = NULL, *ps2 = NULL;
        IStream *stm = NULL;
        CHECK(IBaseFilter_QueryInterface(fw1, &IID_IFileSinkFilter2, (void **)&fs1) == S_OK, "QI FileSink 1");
        CHECK(IBaseFilter_QueryInterface(fw2, &IID_IFileSinkFilter2, (void **)&fs2) == S_OK, "QI FileSink 2");
        CHECK(IBaseFilter_QueryInterface(fw1, &IID_IPersistStream, (void **)&ps1) == S_OK, "QI FW PersistStream 1");
        CHECK(IBaseFilter_QueryInterface(fw2, &IID_IPersistStream, (void **)&ps2) == S_OK, "QI FW PersistStream 2");
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
        if (fs1 && fs2 && ps1 && ps2 && stm) {
            CHECK(IFileSinkFilter2_SetFileName(fs1, L"C:\\test_fw.avi", NULL) == S_OK, "FW SetFileName");
            CHECK(IFileSinkFilter2_SetMode(fs1, 1) == S_OK, "FW SetMode");
            CHECK(IPersistStream_IsDirty(ps1) == S_OK, "FW IsDirty");
            ULARGE_INTEGER sz = {0};
            CHECK(IPersistStream_GetSizeMax(ps1, &sz) == S_OK && sz.QuadPart > 12, "FW GetSizeMax");
            CHECK(IPersistStream_Save(ps1, stm, TRUE) == S_OK && IPersistStream_IsDirty(ps1) == S_FALSE, "FW Save");
            /* SetMode alone marks dirty, and short-write Save fails without clearing dirty */
            CHECK(IFileSinkFilter2_SetMode(fs1, 0) == S_OK && IPersistStream_IsDirty(ps1) == S_OK, "FW SetMode marks IsDirty");
            T_ShortStream sstm = { g_sstm_vtbl, 1, 0 };
            CHECK(FAILED(IPersistStream_Save(ps1, (IStream *)&sstm, TRUE)) && sstm.writes >= 1 && IPersistStream_IsDirty(ps1) == S_OK,
                  "FW Save short write fails & preserves dirty (writes=%d)", sstm.writes);
            LARGE_INTEGER zero = {0};
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            CHECK(IPersistStream_Load(ps2, stm) == S_OK, "FW Load");
            LPOLESTR fn = NULL; DWORD mode = 0;
            CHECK(IFileSinkFilter2_GetCurFile(fs2, &fn, NULL) == S_OK && fn && wcscmp(fn, L"C:\\test_fw.avi") == 0, "FW Load filename");
            CHECK(IFileSinkFilter2_GetMode(fs2, &mode) == S_OK && mode == 1, "FW Load mode");
            if (fn) CoTaskMemFree(fn);
        }
        if (stm) IStream_Release(stm);
        if (ps2) IPersistStream_Release(ps2);
        if (ps1) IPersistStream_Release(ps1);
        if (fs2) IFileSinkFilter2_Release(fs2);
        if (fs1) IFileSinkFilter2_Release(fs1);
    }
    if (fw2) IBaseFilter_Release(fw2);
    if (fw1) IBaseFilter_Release(fw1);

    /* DMOWrapper IPersistStream */
    IBaseFilter *dmo = NULL;
    CHECK(CoCreateInstance(&T_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&dmo) == S_OK && dmo, "create DMOWrapper");
    if (dmo) {
        IPersistStream *ps = NULL; IStream *stm = NULL;
        CHECK(IBaseFilter_QueryInterface(dmo, &IID_IPersistStream, (void **)&ps) == S_OK && ps, "QI DMO PersistStream");
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal DMO");
        if (ps && stm) {
            ULARGE_INTEGER sz = {0};
            CHECK(IPersistStream_GetSizeMax(ps, &sz) == S_OK && sz.QuadPart == 32, "DMO GetSizeMax=32");
            CHECK(IPersistStream_Save(ps, stm, TRUE) == S_OK, "DMO Save");
            LARGE_INTEGER zero = {0}; IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            CHECK(IPersistStream_Load(ps, stm) == S_OK, "DMO Load empty GUID");
        }
        if (stm) IStream_Release(stm);
        if (ps) IPersistStream_Release(ps);
        IBaseFilter_Release(dmo);
    }

    /* CaptureGraphBuilder2::CopyCaptureFile */
    ICaptureGraphBuilder2 *cgb = NULL;
    CHECK(CoCreateInstance(&T_CLSID_CaptureGraphBuilder2, NULL, CLSCTX_INPROC_SERVER, &IID_ICaptureGraphBuilder2, (void **)&cgb) == S_OK && cgb, "create CGB2");
    if (cgb) {
        WCHAR tmpdir[MAX_PATH], src_path[MAX_PATH], dst_path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(src_path, L"%s\\p2_cap_src.bin", tmpdir);
        wsprintfW(dst_path, L"%s\\p2_cap_dst.bin", tmpdir);
        HANDLE hf = CreateFileW(src_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        const char payload[] = "TITANIA_CAPTURE_FILE_COPY_TEST_1440";
        DWORD wr = 0;
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, payload, (DWORD)sizeof(payload), &wr, NULL); CloseHandle(hf); }
        T_CopyProg prog = { g_cprog_vtbl, 1, 0, -1 };
        CHECK(ICaptureGraphBuilder2_CopyCaptureFile(cgb, src_path, dst_path, FALSE, (IAMCopyCaptureFileProgress *)&prog) == S_OK &&
              prog.calls >= 1 && prog.last_pct == 100, "CopyCaptureFile prog calls=%d pct=%d", prog.calls, prog.last_pct);
        HANDLE h2 = CreateFileW(dst_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        char rbuf[64] = {0}; DWORD rd = 0;
        if (h2 != INVALID_HANDLE_VALUE) { ReadFile(h2, rbuf, sizeof(rbuf), &rd, NULL); CloseHandle(h2); }
        CHECK(rd == sizeof(payload) && memcmp(rbuf, payload, sizeof(payload)) == 0, "CopyCaptureFile bytes match");
        DeleteFileW(src_path); DeleteFileW(dst_path);
        ICaptureGraphBuilder2_Release(cgb);
    }

    /* DVDNavigator IDvdInfo2::GetState / IDvdControl2::SetState / GetCmdFromEvent */
    IBaseFilter *dvd = NULL;
    CHECK(CoCreateInstance(&T_CLSID_DVDNavigator, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&dvd) == S_OK && dvd, "create DVDNavigator");
    if (dvd) {
        typedef struct T_IDvdState T_IDvdState;
        typedef struct {
            HRESULT (WINAPI *QI)(T_IDvdState *, REFIID, void **);
            ULONG (WINAPI *AR)(T_IDvdState *);
            ULONG (WINAPI *Rel)(T_IDvdState *);
            HRESULT (WINAPI *GetDiscID)(T_IDvdState *, ULONGLONG *);
            HRESULT (WINAPI *GetParentalLevel)(T_IDvdState *, ULONG *);
        } T_IDvdStateVtbl;
        struct T_IDvdState { const T_IDvdStateVtbl *lpVtbl; };

        IDvdControl2 *dc2 = NULL; IDvdInfo2 *di2 = NULL;
        CHECK(IBaseFilter_QueryInterface(dvd, &T_IID_IDvdControl2, (void **)&dc2) == S_OK && dc2, "QI IDvdControl2");
        CHECK(IBaseFilter_QueryInterface(dvd, &T_IID_IDvdInfo2, (void **)&di2) == S_OK && di2, "QI IDvdInfo2");
        if (dc2 && di2) {
            CHECK(IDvdControl2_SelectParentalLevel(dc2, 5) == S_OK, "DVD SelectParentalLevel(5)");
            IDvdState *st = NULL;
            CHECK(IDvdInfo2_GetState(di2, &st) == S_OK && st != NULL, "DVD GetState");
            if (st) {
                T_IDvdState *ts = (T_IDvdState *)st;
                ULONG lvl = 0; ULONGLONG did = 123;
                CHECK(ts->lpVtbl->GetParentalLevel(ts, &lvl) == S_OK && lvl == 5, "DVD State parental=%lu", (unsigned long)lvl);
                CHECK(ts->lpVtbl->GetDiscID(ts, &did) == S_OK && did == 0, "DVD State discID");
                CHECK(IDvdControl2_SelectParentalLevel(dc2, 8) == S_OK, "DVD SelectParentalLevel(8)");
                CHECK(IDvdControl2_SetState(dc2, st, 0, NULL) == S_OK, "DVD SetState");
                ULONG lvl2 = 0; BYTE cc[2] = {0};
                CHECK(IDvdInfo2_GetPlayerParentalLevel(di2, &lvl2, cc) == S_OK && lvl2 == 5, "DVD restored parental=%lu", (unsigned long)lvl2);
                IDvdState_Release(st);
            }
            IDvdCmd *cmd = (IDvdCmd *)(uintptr_t)1;
            CHECK(IDvdInfo2_GetCmdFromEvent(di2, 0, &cmd) == E_INVALIDARG && cmd == NULL, "DVD GetCmdFromEvent(0)");
        }
        if (di2) IDvdInfo2_Release(di2);
        if (dc2) IDvdControl2_Release(dc2);
        IBaseFilter_Release(dvd);
    }

    /* AMTimeline: GetGroupIBelongTo + SmartRecompressFormat */
    typedef struct T_IAMTimeline T_IAMTimeline;
    typedef struct {
        HRESULT (WINAPI *QI)(T_IAMTimeline *, REFIID, void **);
        ULONG (WINAPI *AR)(T_IAMTimeline *);
        ULONG (WINAPI *Rel)(T_IAMTimeline *);
        HRESULT (WINAPI *CreateEmptyNode)(T_IAMTimeline *, IUnknown **, DWORD);
    } T_IAMTimelineVtbl;
    struct T_IAMTimeline { const T_IAMTimelineVtbl *lpVtbl; };
    T_IAMTimeline *tl = NULL;
    CHECK(CoCreateInstance(&T_CLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMTimeline, (void **)&tl) == S_OK && tl, "create AMTimeline");
    if (tl) {
        IUnknown *grp_u = NULL;
        CHECK(tl->lpVtbl->CreateEmptyNode(tl, &grp_u, 128 /* TIMELINE_MAJOR_TYPE_GROUP */) == S_OK && grp_u, "CreateEmptyNode GROUP");
        if (grp_u) {
            typedef struct T_TLObj T_TLObj;
            typedef struct {
                HRESULT (WINAPI *QI)(T_TLObj *, REFIID, void **);
                ULONG (WINAPI *AR)(T_TLObj *);
                ULONG (WINAPI *Rel)(T_TLObj *);
                void *pad[36];
                HRESULT (WINAPI *GetGroupIBelongTo)(T_TLObj *, IUnknown **);
            } T_TLObjVtbl;
            struct T_TLObj { const T_TLObjVtbl *lpVtbl; };
            T_TLObj *obj = (T_TLObj *)grp_u;
            IUnknown *gbelong = NULL;
            CHECK(obj->lpVtbl->GetGroupIBelongTo(obj, &gbelong) == S_OK && gbelong != NULL, "AMTimelineObj GetGroupIBelongTo");
            if (gbelong) IUnknown_Release(gbelong);

            typedef struct T_TLGrp T_TLGrp;
            typedef struct {
                HRESULT (WINAPI *QI)(T_TLGrp *, REFIID, void **);
                ULONG (WINAPI *AR)(T_TLGrp *);
                ULONG (WINAPI *Rel)(T_TLGrp *);
                void *pad[14];
                HRESULT (WINAPI *SetSmart)(T_TLGrp *, LONG *);
                HRESULT (WINAPI *GetSmart)(T_TLGrp *, LONG **);
                HRESULT (WINAPI *IsSmartSet)(T_TLGrp *, BOOL *);
                HRESULT (WINAPI *IsDirty)(T_TLGrp *, BOOL *);
                HRESULT (WINAPI *ClearDirty)(T_TLGrp *);
                HRESULT (WINAPI *SetFromSrc)(T_TLGrp *, IUnknown *);
            } T_TLGrpVtbl;
            struct T_TLGrp { const T_TLGrpVtbl *lpVtbl; };
            T_TLGrp *grp = NULL;
            CHECK(IUnknown_QueryInterface(grp_u, &T_IID_IAMTimelineGroup, (void **)&grp) == S_OK && grp, "QI IAMTimelineGroup");
            if (grp) {
                struct { LONG nFormatId; AM_MEDIA_TYPE mt; } fmt;
                memset(&fmt, 0, sizeof(fmt));
                fmt.nFormatId = 0;
                fmt.mt.majortype = MEDIATYPE_Video;
                fmt.mt.subtype = MEDIASUBTYPE_RGB24;
                BOOL b = FALSE;
                CHECK(grp->lpVtbl->SetSmart(grp, &fmt.nFormatId) == S_OK, "SetSmartRecompressFormat");
                CHECK(grp->lpVtbl->IsSmartSet(grp, &b) == S_OK && b == TRUE, "IsSmartRecompressFormatSet");
                CHECK(grp->lpVtbl->IsDirty(grp, &b) == S_OK && b == TRUE, "IsRecompressFormatDirty");
                CHECK(grp->lpVtbl->ClearDirty(grp) == S_OK && grp->lpVtbl->IsDirty(grp, &b) == S_OK && b == FALSE, "ClearRecompressFormatDirty");
                LONG *out_fmt = NULL;
                CHECK(grp->lpVtbl->GetSmart(grp, &out_fmt) == S_OK && out_fmt != NULL && *out_fmt == 0, "GetSmartRecompressFormat");
                if (out_fmt) CoTaskMemFree(out_fmt);
                CHECK(grp->lpVtbl->SetFromSrc(grp, NULL) == E_POINTER, "SetRecompFormatFromSource NULL");
                CHECK(grp->lpVtbl->SetFromSrc(grp, grp_u) == S_OK, "SetRecompFormatFromSource valid");
                grp->lpVtbl->Rel(grp);
            }
            IUnknown_Release(grp_u);
        }
        tl->lpVtbl->Rel(tl);
    }

    /* MediaDet: GetBitmapBits & WriteBitmapBits */
    typedef struct T_IMediaDet T_IMediaDet;
    typedef struct {
        HRESULT (WINAPI *QI)(T_IMediaDet *, REFIID, void **);
        ULONG (WINAPI *AR)(T_IMediaDet *);
        ULONG (WINAPI *Rel)(T_IMediaDet *);
        void *pad[10];
        HRESULT (WINAPI *GetBitmapBits)(T_IMediaDet *, double, LONG *, char *, LONG, LONG);
        HRESULT (WINAPI *WriteBitmapBits)(T_IMediaDet *, double, LONG, LONG, BSTR);
    } T_IMediaDetVtbl;
    struct T_IMediaDet { const T_IMediaDetVtbl *lpVtbl; };
    T_IMediaDet *md = NULL;
    CHECK(CoCreateInstance(&T_CLSID_MediaDet, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaDet, (void **)&md) == S_OK && md, "create MediaDet");
    if (md) {
        LONG bsz = 0;
        CHECK(md->lpVtbl->GetBitmapBits(md, 0.0, &bsz, NULL, 16, 8) == S_OK && bsz == (LONG)(40 + 16 * 3 * 8), "MediaDet GetBitmapBits size=%ld", (long)bsz);
        char buf[512] = {0};
        CHECK(md->lpVtbl->GetBitmapBits(md, 0.0, &bsz, buf, 16, 8) == S_OK && ((BITMAPINFOHEADER *)buf)->biWidth == 16 && ((BITMAPINFOHEADER *)buf)->biBitCount == 24, "MediaDet GetBitmapBits fill");
        WCHAR tmpdir[MAX_PATH], bmp_path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(bmp_path, L"%s\\p2_mediadet_1440.bmp", tmpdir);
        BSTR bpath = SysAllocString(bmp_path);
        CHECK(md->lpVtbl->WriteBitmapBits(md, 0.0, 16, 8, bpath) == S_OK, "MediaDet WriteBitmapBits");
        SysFreeString(bpath);
        HANDLE hf = CreateFileW(bmp_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        WORD sig = 0; DWORD rd = 0;
        if (hf != INVALID_HANDLE_VALUE) { ReadFile(hf, &sig, 2, &rd, NULL); CloseHandle(hf); }
        CHECK(rd == 2 && sig == 0x4D42, "MediaDet BMP signature=0x%x", (unsigned)sig);
        DeleteFileW(bmp_path);
        md->lpVtbl->Rel(md);
    }

    /* AMMultiMediaStream::OpenMoniker */
    typedef struct T_IAMMS T_IAMMS;
    typedef struct {
        HRESULT (WINAPI *QI)(T_IAMMS *, REFIID, void **);
        ULONG (WINAPI *AR)(T_IAMMS *);
        ULONG (WINAPI *Rel)(T_IAMMS *);
        void *pad[13];
        HRESULT (WINAPI *OpenFile)(T_IAMMS *, LPCWSTR, DWORD);
        HRESULT (WINAPI *OpenMoniker)(T_IAMMS *, IBindCtx *, IMoniker *, DWORD);
    } T_IAMMSVtbl;
    struct T_IAMMS { const T_IAMMSVtbl *lpVtbl; };
    T_IAMMS *mms = NULL;
    CHECK(CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMMultiMediaStream, (void **)&mms) == S_OK && mms, "create AMMultiMediaStream");
    if (mms) {
        T_FilterMoniker mk = { g_fmk_vtbl, 1, 0 };
        CHECK(mms->lpVtbl->OpenMoniker(mms, NULL, NULL, 0) == E_POINTER, "AMMS OpenMoniker NULL");
        CHECK(mms->lpVtbl->OpenMoniker(mms, NULL, (IMoniker *)&mk, 2 /* AMMSF_NORENDER */) == S_OK && mk.bound == 1, "AMMS OpenMoniker bound=%d", mk.bound);
        mms->lpVtbl->Rel(mms);
    }

    /* AudioRecord Run -> Pause -> Stop detached worker join regression (no lingering refcount on downstream pin) */
    {
        IGraphBuilder *gb = NULL;
        IBaseFilter *arec = NULL, *nullr = NULL;
        CHECK(CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb) == S_OK && gb, "ARec FilterGraph");
        CHECK(CoCreateInstance(&T_CLSID_AudioRecord, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&arec) == S_OK && arec, "ARec create");
        CHECK(CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nullr) == S_OK && nullr, "ARec NullRenderer");
        if (gb && arec && nullr) {
            IPin *out_p = NULL, *in_p = NULL;
            IMediaControl *mc = NULL;
            IGraphBuilder_AddFilter(gb, arec, L"ARec");
            IGraphBuilder_AddFilter(gb, nullr, L"Null");
            IBaseFilter_FindPin(arec, L"Capture", &out_p);
            IBaseFilter_FindPin(nullr, L"In", &in_p);
            IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc);
            if (out_p && in_p && mc) {
                CHECK(IGraphBuilder_ConnectDirect(gb, out_p, in_p, NULL) == S_OK, "ARec ConnectDirect");
                for (int r = 0; r < 5; ++r) {
                    IMediaControl_Run(mc);
                    Sleep(5);
                    IMediaControl_Pause(mc);
                    IMediaControl_Stop(mc);
                }
                IGraphBuilder_Disconnect(gb, out_p);
                IGraphBuilder_Disconnect(gb, in_p);
                IGraphBuilder_RemoveFilter(gb, arec);
                IGraphBuilder_RemoveFilter(gb, nullr);
            }
            if (mc) IMediaControl_Release(mc);
            if (in_p) IPin_Release(in_p);
            if (out_p) IPin_Release(out_p);
        }
        if (nullr) CHECK(IBaseFilter_Release(nullr) == 0, "ARec NullRenderer refcount == 0 after Run->Pause->Stop");
        if (arec) CHECK(IBaseFilter_Release(arec) == 0, "ARec filter refcount == 0 after Run->Pause->Stop");
        if (gb) IGraphBuilder_Release(gb);
    }
}

/* ---- Section 4: WMP (EnumConnectionPoints, EnumConnections, GetSizeMax, sub-objects) ---- */
static void test_wmp_interfaces(void)
{
    typedef struct T_IWMP4 T_IWMP4;
    typedef struct {
        HRESULT (WINAPI *QI)(T_IWMP4 *, REFIID, void **);
        ULONG (WINAPI *AR)(T_IWMP4 *);
        ULONG (WINAPI *Rel)(T_IWMP4 *);
        void *disp[4];
        HRESULT (WINAPI *close)(T_IWMP4 *);
        HRESULT (WINAPI *get_URL)(T_IWMP4 *, BSTR *);
        HRESULT (WINAPI *put_URL)(T_IWMP4 *, BSTR);
        void *pad1[6];
        HRESULT (WINAPI *get_mediaCollection)(T_IWMP4 *, IDispatch **);
        HRESULT (WINAPI *get_playlistCollection)(T_IWMP4 *, IDispatch **);
        HRESULT (WINAPI *get_versionInfo)(T_IWMP4 *, BSTR *);
        HRESULT (WINAPI *launchURL)(T_IWMP4 *, BSTR);
        void *pad2[3];
        HRESULT (WINAPI *get_cdromCollection)(T_IWMP4 *, IDispatch **);
        HRESULT (WINAPI *get_closedCaption)(T_IWMP4 *, IDispatch **);
        void *pad3[1];
        HRESULT (WINAPI *get_Error)(T_IWMP4 *, IDispatch **);
        void *pad4[1];
        HRESULT (WINAPI *get_dvd)(T_IWMP4 *, IDispatch **);
        void *pad5[15];
        HRESULT (WINAPI *get_playerApplication)(T_IWMP4 *, IDispatch **);
        HRESULT (WINAPI *openPlayer)(T_IWMP4 *, BSTR);
    } T_IWMP4Vtbl;
    struct T_IWMP4 { const T_IWMP4Vtbl *lpVtbl; };

    T_IWMP4 *wmp = NULL;
    CHECK(CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWMPPlayer4, (void **)&wmp) == S_OK && wmp, "create WMP");
    if (!wmp) return;

    /* IConnectionPointContainer::EnumConnectionPoints + IConnectionPoint::EnumConnections */
    IConnectionPointContainer *cpc = NULL;
    CHECK(wmp->lpVtbl->QI(wmp, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "QI WMP CPC");
    if (cpc) {
        IEnumConnectionPoints *ecp = NULL;
        CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp) == S_OK && ecp, "WMP EnumConnectionPoints");
        if (ecp) {
            IConnectionPoint *cps[8] = {0}; ULONG got = 0;
            CHECK(IEnumConnectionPoints_Next(ecp, 8, cps, &got) == S_FALSE && got == 5, "WMP EnumCP got=%lu", (unsigned long)got);
            for (ULONG i = 0; i < got; ++i) IConnectionPoint_Release(cps[i]);
            IEnumConnectionPoints_Release(ecp);
        }
        IConnectionPoint *cp = NULL;
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &T_IID__WMPOCXEvents, &cp) == S_OK && cp, "WMP FindCP");
        if (cp) {
            T_DispSink sink = { g_dsink_vtbl, 1 };
            DWORD cookie = 0;
            CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie) == S_OK && cookie != 0, "WMP Advise");
            IEnumConnections *ec = NULL;
            CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec, "WMP EnumConnections");
            if (ec) {
                CONNECTDATA cd = {0}; ULONG got = 0;
                CHECK(IEnumConnections_Next(ec, 1, &cd, &got) == S_OK && got == 1 && cd.dwCookie == cookie && cd.pUnk != NULL, "WMP EnumConnections Next");
                if (cd.pUnk) IUnknown_Release(cd.pUnk);
                IEnumConnections_Release(ec);
            }
            CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK, "WMP Unadvise");
            IConnectionPoint_Release(cp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    /* IPersistStreamInit::GetSizeMax */
    IPersistStreamInit *psi = NULL;
    CHECK(wmp->lpVtbl->QI(wmp, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi, "QI WMP IPersistStreamInit");
    if (psi) {
        ULARGE_INTEGER sz = { .QuadPart = 99 };
        CHECK(IPersistStreamInit_GetSizeMax(psi, &sz) == S_OK && sz.QuadPart == 0, "WMP GetSizeMax");
        IPersistStreamInit_Release(psi);
    }

    /* WMP sub-objects */
    IDispatch *d = NULL;
    CHECK(wmp->lpVtbl->get_Error(wmp, &d) == S_OK && d, "WMP get_Error");
    if (d) { IUnknown *u = NULL; CHECK(IDispatch_QueryInterface(d, &T_IID_IWMPError, (void **)&u) == S_OK && u, "QI IWMPError"); if (u) IUnknown_Release(u); IDispatch_Release(d); }

    CHECK(wmp->lpVtbl->get_cdromCollection(wmp, &d) == S_OK && d, "WMP get_cdromCollection");
    if (d) { IUnknown *u = NULL; CHECK(IDispatch_QueryInterface(d, &T_IID_IWMPCdromCollection, (void **)&u) == S_OK && u, "QI IWMPCdromCollection"); if (u) IUnknown_Release(u); IDispatch_Release(d); }

    CHECK(wmp->lpVtbl->get_dvd(wmp, &d) == S_OK && d, "WMP get_dvd");
    if (d) { IUnknown *u = NULL; CHECK(IDispatch_QueryInterface(d, &T_IID_IWMPDVD, (void **)&u) == S_OK && u, "QI IWMPDVD"); if (u) IUnknown_Release(u); IDispatch_Release(d); }

    CHECK(wmp->lpVtbl->get_playerApplication(wmp, &d) == S_OK && d, "WMP get_playerApplication");
    if (d) { IUnknown *u = NULL; CHECK(IDispatch_QueryInterface(d, &T_IID_IWMPPlayerApplication, (void **)&u) == S_OK && u, "QI IWMPPlayerApplication"); if (u) IUnknown_Release(u); IDispatch_Release(d); }

    CHECK(wmp->lpVtbl->get_mediaCollection(wmp, &d) == S_OK && d, "WMP get_mediaCollection");
    if (d) { IUnknown *u = NULL; CHECK(IDispatch_QueryInterface(d, &T_IID_IWMPMediaCollection, (void **)&u) == S_OK && u, "QI IWMPMediaCollection"); if (u) IUnknown_Release(u); IDispatch_Release(d); }

    CHECK(wmp->lpVtbl->get_playlistCollection(wmp, &d) == S_OK && d, "WMP get_playlistCollection");
    if (d) { IUnknown *u = NULL; CHECK(IDispatch_QueryInterface(d, &T_IID_IWMPPlaylistCollection, (void **)&u) == S_OK && u, "QI IWMPPlaylistCollection"); if (u) IUnknown_Release(u); IDispatch_Release(d); }

    /* ClosedCaption persistence across repeated get_closedCaption calls */
    typedef struct T_CC T_CC;
    typedef struct {
        HRESULT (WINAPI *QI)(T_CC *, REFIID, void **);
        ULONG (WINAPI *AR)(T_CC *);
        ULONG (WINAPI *Rel)(T_CC *);
        void *disp[4];
        HRESULT (WINAPI *get_SAMIStyle)(T_CC *, BSTR *);
        HRESULT (WINAPI *put_SAMIStyle)(T_CC *, BSTR);
    } T_CCVtbl;
    struct T_CC { const T_CCVtbl *lpVtbl; };
    IDispatch *cc1_d = NULL, *cc2_d = NULL;
    CHECK(wmp->lpVtbl->get_closedCaption(wmp, &cc1_d) == S_OK && cc1_d, "WMP get_closedCaption 1");
    CHECK(wmp->lpVtbl->get_closedCaption(wmp, &cc2_d) == S_OK && cc2_d, "WMP get_closedCaption 2");
    if (cc1_d && cc2_d) {
        T_CC *cc1 = NULL, *cc2 = NULL;
        CHECK(IDispatch_QueryInterface(cc1_d, &T_IID_IWMPClosedCaption, (void **)&cc1) == S_OK && cc1, "QI CC1");
        CHECK(IDispatch_QueryInterface(cc2_d, &T_IID_IWMPClosedCaption, (void **)&cc2) == S_OK && cc2, "QI CC2");
        if (cc1 && cc2) {
            BSTR s = SysAllocString(L"Large"), s2 = NULL;
            CHECK(cc1->lpVtbl->put_SAMIStyle(cc1, s) == S_OK, "CC put_SAMIStyle");
            CHECK(cc2->lpVtbl->get_SAMIStyle(cc2, &s2) == S_OK && s2 && wcscmp(s2, L"Large") == 0, "CC persistent SAMIStyle");
            SysFreeString(s);
            if (s2) SysFreeString(s2);
        }
        if (cc2) cc2->lpVtbl->Rel(cc2);
        if (cc1) cc1->lpVtbl->Rel(cc1);
    }
    if (cc2_d) IDispatch_Release(cc2_d);
    if (cc1_d) IDispatch_Release(cc1_d);

    BSTR url = SysAllocString(L"https://example.invalid/test.mp3");
    CHECK(wmp->lpVtbl->launchURL(wmp, NULL) == E_INVALIDARG, "WMP launchURL NULL");
    CHECK(wmp->lpVtbl->launchURL(wmp, url) == S_OK, "WMP launchURL valid");
    CHECK(wmp->lpVtbl->openPlayer(wmp, url) == S_OK, "WMP openPlayer");
    SysFreeString(url);

    wmp->lpVtbl->Rel(wmp);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_quartz_graph_config();
    test_dshow_renderers();
    test_dshow_classes();
    test_wmp_interfaces();
    CoUninitialize();

    printf("test_p2_com_dshow_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P2_COM_DSHOW_1440 OK\n");
    return g_fail ? 1 : 0;
}
