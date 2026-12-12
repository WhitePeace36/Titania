/*
 * Regression tests for DirectShow / EVR conformance crash fixes (Topic 600):
 *   - COM aggregation (E_NOINTERFACE for non-IUnknown outer QI, independent inner IUnknown,
 *     outer delegation of QI/AddRef/Release) across quartz, qcap, qedit, qasf, devenum, amstream, evr
 *   - Separate pin IDs (QueryId/FindPin "In"/"Out") vs display names (PIN_INFO::achName)
 *   - IMemAllocator::GetBuffer preserving lActual while resetting flags/timestamps/mediatype
 *   - IFilterGraph2: IObjectWithSite, IGraphVersion, IVideoFrameStep
 *   - DeviceMoniker: GetClassID(NULL) == E_INVALIDARG, cached BindToStorage IPropertyBag, FilterData blob
 *   - IAMFilterData: ParseFilterData, CreateFilterData, malformed/overflow bounds rejection
 *   - AMMultiMediaStream::GetFilter before Initialize
 *   - AviDest pin enumeration order (AVI Out before Input 01) and allocator requirements
 *   - SystemDeviceEnum VFW video compressor enumeration (CLSID_VideoCompressorCategory)
 *   - DMOWrapperFilter aggregated DMO creation via CoRegisterClassObject
 *   - AudioRecord -> Null Renderer Run/Pause/Stop without a Pause deadlock
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dshow.h>
#include <vfw.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---- Local GUIDs not always in older mingw strmiids ---- */
DEFINE_GUID(T_CLSID_AviSplitter,        0x1b544c20, 0xfd0b, 0x11ce, 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e);
DEFINE_GUID(T_CLSID_ACMWrapper,         0x6a08cf80, 0x0e18, 0x11cf, 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67);
DEFINE_GUID(T_CLSID_AVIDec,             0xcf49d4e0, 0x1115, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_CMpegAudioCodec,    0x4a2286e0, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_CLSID_CMpegVideoCodec,    0xfeb50740, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_CLSID_MPEGLayer3Decoder,  0x38be3000, 0xdbf4, 0x11d0, 0x86, 0x0e, 0x00, 0xa0, 0x24, 0xcf, 0xef, 0x6d);
DEFINE_GUID(T_CLSID_Colour,             0x1643e180, 0x90f5, 0x11ce, 0x97, 0xd5, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(T_CLSID_WAVEParser,         0xd51bd5a1, 0x7548, 0x11cf, 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a);
DEFINE_GUID(T_CLSID_SeekingPassThru,    0x060af76c, 0x68dd, 0x11d0, 0x8f, 0xc1, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(T_CLSID_AudioRecord,        0xe30629d2, 0x27e5, 0x11ce, 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66);
DEFINE_GUID(T_CLSID_AviDest,            0xe2510970, 0xf137, 0x11ce, 0x8b, 0x67, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6);
DEFINE_GUID(T_CLSID_FileWriter,         0x8596e5f0, 0x0da5, 0x11d0, 0xbd, 0x21, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_SmartTee,           0xcc58e280, 0x8aa1, 0x11d1, 0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
DEFINE_GUID(T_CLSID_AVICo,              0xd76e2820, 0x1563, 0x11cf, 0xac, 0x98, 0x00, 0xaa, 0x00, 0x4c, 0x0f, 0xa9);
DEFINE_GUID(T_CLSID_SampleGrabber,      0xc1f400a0, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(T_CLSID_NullRenderer,       0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(T_CLSID_MediaDet,           0x65bd0711, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
DEFINE_GUID(T_CLSID_AMTimeline,         0x78530b75, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
DEFINE_GUID(T_CLSID_WMAsfReader,        0x187463a0, 0x5bb7, 0x11d3, 0xac, 0xbe, 0x00, 0x80, 0xc7, 0x5e, 0x24, 0x6e);
DEFINE_GUID(T_CLSID_DMOWrapperFilter,   0x94297043, 0xbd82, 0x4dfd, 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20);
DEFINE_GUID(T_CLSID_AMMultiMediaStream, 0x49c47ce5, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_CLSID_DeviceMoniker,      0x4315d437, 0x5b8c, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_EnhancedVideoRenderer, 0xfa10746c, 0x9b63, 0x4b6c, 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56);
DEFINE_GUID(T_CLSID_MFVideoMixer9,      0xe474e05a, 0xab65, 0x4f6a, 0x82, 0x7c, 0x21, 0x8b, 0x1b, 0xaa, 0xf3, 0x1f);
DEFINE_GUID(T_CLSID_MFVideoPresenter9,  0x98455561, 0x5136, 0x4d28, 0xab, 0x08, 0x4c, 0xee, 0x40, 0xea, 0x27, 0x81);
DEFINE_GUID(T_CLSID_TestDMO,            0x60060001, 0x1234, 0x4321, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11);

DEFINE_GUID(T_IID_IAMFilterData,        0x97f7c4d4, 0x547b, 0x4a5f, 0x83, 0x32, 0x53, 0x64, 0x30, 0xad, 0x2e, 0x4d);
DEFINE_GUID(T_IID_IObjectWithSite,      0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
DEFINE_GUID(T_IID_IGraphVersion,        0x56a868ab, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IVideoFrameStep,      0xe46a9787, 0x2b71, 0x444d, 0xa4, 0xb5, 0x1f, 0xab, 0x7b, 0x70, 0x8d, 0x6a);
DEFINE_GUID(T_IID_ISeekingPassThru,     0x36b73883, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
DEFINE_GUID(T_IID_IMediaDet,            0x65bd0710, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
DEFINE_GUID(T_IID_IAMTimeline,          0x78530b74, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
DEFINE_GUID(T_IID_IAMMultiMediaStream,  0xbebe595c, 0x9a6f, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(T_IID_IMediaStreamFilter,   0xbebe595e, 0x9a6f, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(T_IID_IDMOWrapperFilter,    0x52d6f586, 0x9f0f, 0x4824, 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2);
DEFINE_GUID(T_IID_IMediaObject,         0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(T_IID_IMFTransform,         0xbf94c121, 0x5b05, 0x4e6f, 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d);
DEFINE_GUID(T_IID_IMFVideoPresenter,    0x29aff080, 0x182a, 0x4a5d, 0xaf, 0x3b, 0x44, 0x8f, 0x3a, 0x63, 0x46, 0xcb);
DEFINE_GUID(T_IID_TestCustom,           0x33333333, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa);

/* ---- Minimal local COM vtable definitions for interfaces without mingw C macros ---- */
typedef struct T_IAMMultiMediaStream T_IAMMultiMediaStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAMMultiMediaStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAMMultiMediaStream *);
    ULONG   (WINAPI *Release)(T_IAMMultiMediaStream *);
    HRESULT (WINAPI *GetInformation)(T_IAMMultiMediaStream *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetMediaStream)(T_IAMMultiMediaStream *, REFCLSID, void **);
    HRESULT (WINAPI *EnumMediaStreams)(T_IAMMultiMediaStream *, LONG, void **);
    HRESULT (WINAPI *GetState)(T_IAMMultiMediaStream *, DWORD *);
    HRESULT (WINAPI *SetState)(T_IAMMultiMediaStream *, DWORD);
    HRESULT (WINAPI *GetTime)(T_IAMMultiMediaStream *, LONGLONG *);
    HRESULT (WINAPI *GetDuration)(T_IAMMultiMediaStream *, LONGLONG *);
    HRESULT (WINAPI *Seek)(T_IAMMultiMediaStream *, LONGLONG);
    HRESULT (WINAPI *GetEndOfStreamEventHandle)(T_IAMMultiMediaStream *, HANDLE *);
    HRESULT (WINAPI *Initialize)(T_IAMMultiMediaStream *, DWORD, DWORD, IGraphBuilder *);
    HRESULT (WINAPI *GetFilterGraph)(T_IAMMultiMediaStream *, IGraphBuilder **);
    HRESULT (WINAPI *GetFilter)(T_IAMMultiMediaStream *, IBaseFilter **);
} T_IAMMultiMediaStreamVtbl;
struct T_IAMMultiMediaStream { const T_IAMMultiMediaStreamVtbl *lpVtbl; };

typedef struct T_IDMOWrapperFilter T_IDMOWrapperFilter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDMOWrapperFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDMOWrapperFilter *);
    ULONG   (WINAPI *Release)(T_IDMOWrapperFilter *);
    HRESULT (WINAPI *Init)(T_IDMOWrapperFilter *, REFCLSID, REFCLSID);
} T_IDMOWrapperFilterVtbl;
struct T_IDMOWrapperFilter { const T_IDMOWrapperFilterVtbl *lpVtbl; };

typedef struct T_IMediaObject T_IMediaObject;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaObject *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaObject *);
    ULONG   (WINAPI *Release)(T_IMediaObject *);
    HRESULT (WINAPI *GetStreamCount)(T_IMediaObject *, DWORD *, DWORD *);
} T_IMediaObjectVtbl;
struct T_IMediaObject { const T_IMediaObjectVtbl *lpVtbl; };

typedef struct T_IAMFilterData T_IAMFilterData;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAMFilterData *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAMFilterData *);
    ULONG   (WINAPI *Release)(T_IAMFilterData *);
    HRESULT (WINAPI *ParseFilterData)(T_IAMFilterData *, BYTE *, ULONG, BYTE **);
    HRESULT (WINAPI *CreateFilterData)(T_IAMFilterData *, REGFILTER2 *, BYTE **, ULONG *);
} T_IAMFilterDataVtbl;
struct T_IAMFilterData { const T_IAMFilterDataVtbl *lpVtbl; };

/* ================================================================== 1. COM Aggregation */
static LONG g_outer_ref = 1;
static int g_outer_qi_calls = 0;

static HRESULT WINAPI test_outer_qi(IUnknown *iface, REFIID iid, void **out)
{
    (void)iface;
    g_outer_qi_calls++;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_TestCustom) ||
        IsEqualGUID(iid, &IID_IBaseFilter) || IsEqualGUID(iid, &IID_IReferenceClock) ||
        IsEqualGUID(iid, &IID_IFilterMapper3) || IsEqualGUID(iid, &T_IID_ISeekingPassThru) ||
        IsEqualGUID(iid, &T_IID_IMediaDet) || IsEqualGUID(iid, &T_IID_IAMTimeline) ||
        IsEqualGUID(iid, &IID_IMemAllocator) || IsEqualGUID(iid, &IID_IFilterGraph2) ||
        IsEqualGUID(iid, &T_IID_IMFTransform) || IsEqualGUID(iid, &T_IID_IMFVideoPresenter)) {
        *out = (void *)(ULONG_PTR)0xdeadbeef;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI test_outer_addref(IUnknown *iface) { (void)iface; return InterlockedIncrement(&g_outer_ref); }
static ULONG WINAPI test_outer_release(IUnknown *iface) { (void)iface; return InterlockedDecrement(&g_outer_ref); }
static const IUnknownVtbl g_outer_vtbl = { test_outer_qi, test_outer_addref, test_outer_release };
static IUnknown g_test_outer = { (IUnknownVtbl *)&g_outer_vtbl };

static ULONG get_refcount(IUnknown *u) { IUnknown_AddRef(u); return IUnknown_Release(u); }

static void check_agg(const char *name, REFCLSID clsid, REFIID primary_iid)
{
    IUnknown *unk = NULL, *unk2 = NULL, *iface = NULL;
    void *bad = (void *)(ULONG_PTR)0xdeadbeef;
    HRESULT hr;
    ULONG ref;

    g_outer_ref = 1;
    g_outer_qi_calls = 0;

    /* Non-IUnknown with outer MUST return E_NOINTERFACE and clear out ptr */
    hr = CoCreateInstance(clsid, &g_test_outer, CLSCTX_INPROC_SERVER, primary_iid, &bad);
    CHECK(hr == E_NOINTERFACE && bad == NULL, "%s: non-IUnknown agg hr=%#lx bad=%p", name, (unsigned long)hr, bad);

    /* IID_IUnknown with outer MUST succeed, not AddRef outer, return inner IUnknown */
    hr = CoCreateInstance(clsid, &g_test_outer, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL && unk != &g_test_outer, "%s: IUnknown agg hr=%#lx unk=%p", name, (unsigned long)hr, unk);
    CHECK(g_outer_ref == 1, "%s: outer_ref after create = %ld", name, g_outer_ref);
    if (!unk) return;

    CHECK(get_refcount(unk) == 1, "%s: inner ref = %lu", name, get_refcount(unk));
    CHECK(IUnknown_AddRef(unk) == 2 && g_outer_ref == 1, "%s: inner AddRef", name);
    CHECK(IUnknown_Release(unk) == 1 && g_outer_ref == 1, "%s: inner Release", name);

    /* Inner QI(IUnknown) returns same inner unknown */
    hr = IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&unk2);
    CHECK(hr == S_OK && unk2 == unk, "%s: inner QI(IUnknown) hr=%#lx", name, (unsigned long)hr);
    if (unk2) IUnknown_Release(unk2);

    /* Inner QI(unknown IID) does not delegate to outer */
    unk2 = (IUnknown *)(ULONG_PTR)0x1234;
    hr = IUnknown_QueryInterface(unk, &T_IID_TestCustom, (void **)&unk2);
    CHECK(hr == E_NOINTERFACE && unk2 == NULL, "%s: inner QI(custom) hr=%#lx unk2=%p", name, (unsigned long)hr, unk2);

    /* Inner QI(primary_iid) returns delegating interface and AddRefs outer */
    hr = IUnknown_QueryInterface(unk, primary_iid, (void **)&iface);
    CHECK(hr == S_OK && iface != NULL && g_outer_ref == 2, "%s: inner QI(primary) hr=%#lx outer_ref=%ld", name, (unsigned long)hr, g_outer_ref);
    if (iface) {
        /* QI on exposed interface delegates to outer */
        unk2 = NULL;
        hr = IUnknown_QueryInterface(iface, &IID_IUnknown, (void **)&unk2);
        CHECK(hr == S_OK && unk2 == (IUnknown *)(ULONG_PTR)0xdeadbeef, "%s: delegating QI(IUnknown) hr=%#lx ptr=%p", name, (unsigned long)hr, unk2);
        unk2 = NULL;
        hr = IUnknown_QueryInterface(iface, &T_IID_TestCustom, (void **)&unk2);
        CHECK(hr == S_OK && unk2 == (IUnknown *)(ULONG_PTR)0xdeadbeef, "%s: delegating QI(custom) hr=%#lx ptr=%p", name, (unsigned long)hr, unk2);
        IUnknown_Release(iface);
        CHECK(g_outer_ref == 1, "%s: outer_ref after iface Release = %ld", name, g_outer_ref);
    }

    ref = IUnknown_Release(unk);
    CHECK(ref == 0 && g_outer_ref == 1, "%s: final inner Release=%lu outer_ref=%ld", name, ref, g_outer_ref);
}

static void test_aggregation(void)
{
    check_agg("AviSplitter",       &T_CLSID_AviSplitter,        &IID_IBaseFilter);
    check_agg("SystemClock",       &CLSID_SystemClock,          &IID_IReferenceClock);
    check_agg("MemoryAllocator",   &CLSID_MemoryAllocator,      &IID_IMemAllocator);
    check_agg("DSoundRender",      &CLSID_DSoundRender,         &IID_IBaseFilter);
    check_agg("AsyncReader",       &CLSID_AsyncReader,          &IID_IBaseFilter);
    check_agg("FilterMapper2",     &CLSID_FilterMapper2,        &IID_IFilterMapper3);
    check_agg("SeekingPassThru",   &T_CLSID_SeekingPassThru,    &T_IID_ISeekingPassThru);
    check_agg("VMR7",              &CLSID_VideoMixingRenderer,  &IID_IBaseFilter);
    check_agg("VMR9",              &CLSID_VideoMixingRenderer9, &IID_IBaseFilter);
    check_agg("WAVEParser",        &T_CLSID_WAVEParser,         &IID_IBaseFilter);
    check_agg("AudioRecord",       &T_CLSID_AudioRecord,        &IID_IBaseFilter);
    check_agg("AviDest",           &T_CLSID_AviDest,            &IID_IBaseFilter);
    check_agg("FileWriter",        &T_CLSID_FileWriter,         &IID_IBaseFilter);
    check_agg("SmartTee",          &T_CLSID_SmartTee,           &IID_IBaseFilter);
    check_agg("MediaDet",          &T_CLSID_MediaDet,           &T_IID_IMediaDet);
    check_agg("NullRenderer",      &T_CLSID_NullRenderer,       &IID_IBaseFilter);
    check_agg("AMTimeline",        &T_CLSID_AMTimeline,         &T_IID_IAMTimeline);
    check_agg("SampleGrabber",     &T_CLSID_SampleGrabber,      &IID_IBaseFilter);
    check_agg("WMAsfReader",       &T_CLSID_WMAsfReader,        &IID_IBaseFilter);
    check_agg("FilterGraph",       &CLSID_FilterGraph,          &IID_IFilterGraph2);
    check_agg("EVR",               &T_CLSID_EnhancedVideoRenderer, &IID_IBaseFilter);
    check_agg("MFVideoMixer9",     &T_CLSID_MFVideoMixer9,      &T_IID_IMFTransform);
    check_agg("MFVideoPresenter9", &T_CLSID_MFVideoPresenter9,  &T_IID_IMFVideoPresenter);
}

/* ================================================================== 2. Pin IDs vs Names */
static void check_transform_pins(const char *name, REFCLSID clsid, const WCHAR *in_name, const WCHAR *out_name)
{
    IBaseFilter *f = NULL;
    IPin *pin = NULL;
    WCHAR *id = NULL;
    PIN_INFO pi;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
    CHECK(hr == S_OK && f != NULL, "%s: create hr=%#lx", name, (unsigned long)hr);
    if (!f) return;

    hr = IBaseFilter_FindPin(f, L"In", &pin);
    CHECK(hr == S_OK && pin != NULL, "%s: FindPin(In) hr=%#lx", name, (unsigned long)hr);
    if (pin) {
        CHECK(IPin_QueryId(pin, &id) == S_OK && id && wcscmp(id, L"In") == 0, "%s: In QueryId", name);
        CoTaskMemFree(id); id = NULL;
        memset(&pi, 0, sizeof(pi));
        CHECK(IPin_QueryPinInfo(pin, &pi) == S_OK && wcscmp(pi.achName, in_name) == 0, "%s: In achName", name);
        if (pi.pFilter) IBaseFilter_Release(pi.pFilter);
        IPin_Release(pin); pin = NULL;
    }

    hr = IBaseFilter_FindPin(f, in_name, &pin);
    CHECK(hr == VFW_E_NOT_FOUND && pin == NULL, "%s: FindPin(display name) should fail hr=%#lx", name, (unsigned long)hr);

    if (out_name) {
        hr = IBaseFilter_FindPin(f, L"Out", &pin);
        CHECK(hr == S_OK && pin != NULL, "%s: FindPin(Out) hr=%#lx", name, (unsigned long)hr);
        if (pin) {
            CHECK(IPin_QueryId(pin, &id) == S_OK && id && wcscmp(id, L"Out") == 0, "%s: Out QueryId", name);
            CoTaskMemFree(id); id = NULL;
            memset(&pi, 0, sizeof(pi));
            CHECK(IPin_QueryPinInfo(pin, &pi) == S_OK && wcscmp(pi.achName, out_name) == 0, "%s: Out achName", name);
            if (pi.pFilter) IBaseFilter_Release(pi.pFilter);
            IPin_Release(pin); pin = NULL;
        }
    }
    IBaseFilter_Release(f);
}

static void test_pin_ids(void)
{
    check_transform_pins("ACMWrapper",        &T_CLSID_ACMWrapper,        L"Input",    L"Output");
    check_transform_pins("AVIDec",            &T_CLSID_AVIDec,            L"XForm In", L"XForm Out");
    check_transform_pins("CMpegAudioCodec",   &T_CLSID_CMpegAudioCodec,   L"XForm In", L"XForm Out");
    check_transform_pins("CMpegVideoCodec",   &T_CLSID_CMpegVideoCodec,   L"Input",    L"Output");
    check_transform_pins("MPEGLayer3Decoder", &T_CLSID_MPEGLayer3Decoder, L"XForm In", L"XForm Out");
    check_transform_pins("Colour",            &T_CLSID_Colour,            L"XForm In", L"XForm Out");
    check_transform_pins("AVICo",             &T_CLSID_AVICo,             L"Input",    L"Output");
    check_transform_pins("SampleGrabber",     &T_CLSID_SampleGrabber,     L"Input",    L"Output");
    check_transform_pins("VideoRenderer",     &CLSID_VideoRenderer,       L"Input",    NULL);
}

/* ================================================================== 3. MemAllocator lActual */
static void test_memallocator(void)
{
    IMemAllocator *alloc = NULL;
    IMediaSample *s = NULL;
    IMediaSample2 *s2 = NULL;
    ALLOCATOR_PROPERTIES req = { 1, 65536, 1, 0 }, act = { 0 };
    AM_SAMPLE2_PROPERTIES props;
    REFERENCE_TIME t1 = 1000, t2 = 2000;
    AM_MEDIA_TYPE mt;
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc);
    CHECK(hr == S_OK && alloc != NULL, "MemAllocator create hr=%#lx", (unsigned long)hr);
    if (!alloc) return;

    CHECK(IMemAllocator_SetProperties(alloc, &req, &act) == S_OK, "SetProperties");
    CHECK(IMemAllocator_Commit(alloc) == S_OK, "Commit");
    CHECK(IMemAllocator_GetBuffer(alloc, &s, NULL, NULL, 0) == S_OK && s != NULL, "GetBuffer 1");
    if (s) {
        CHECK(IMediaSample_GetActualDataLength(s) == 65536, "initial lActual = %ld", IMediaSample_GetActualDataLength(s));
        CHECK(IMediaSample_SetActualDataLength(s, 123) == S_OK, "SetActualDataLength(123)");
        CHECK(IMediaSample_SetDiscontinuity(s, TRUE) == S_OK, "SetDiscontinuity");
        CHECK(IMediaSample_SetTime(s, &t1, &t2) == S_OK, "SetTime");
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Video;
        CHECK(IMediaSample_SetMediaType(s, &mt) == S_OK, "SetMediaType");
        IMediaSample_Release(s); s = NULL;
    }
    CHECK(IMemAllocator_GetBuffer(alloc, &s, NULL, NULL, 0) == S_OK && s != NULL, "GetBuffer 2");
    if (s) {
        CHECK(IMediaSample_QueryInterface(s, &IID_IMediaSample2, (void **)&s2) == S_OK && s2 != NULL, "QI IMediaSample2");
        if (s2) {
            memset(&props, 0xCC, sizeof(props));
            CHECK(IMediaSample2_GetProperties(s2, sizeof(props), (BYTE *)&props) == S_OK, "GetProperties");
            CHECK(props.lActual == 123, "recycled lActual=%ld expected 123", props.lActual);
            CHECK(props.dwSampleFlags == 0, "recycled flags=%#lx", props.dwSampleFlags);
            CHECK(props.tStart == 0 && props.tStop == 0, "recycled times reset");
            CHECK(props.pMediaType == NULL, "recycled mediatype reset");
            CHECK(props.cbBuffer == 65536, "recycled cbBuffer=%ld", props.cbBuffer);
            IMediaSample2_Release(s2);
        }
        IMediaSample_Release(s);
    }
    IMemAllocator_Decommit(alloc);
    IMemAllocator_Release(alloc);
}

/* ================================================================== 4. FilterGraph interfaces */
static void test_filtergraph_ifaces(void)
{
    IFilterGraph2 *g = NULL;
    IObjectWithSite *ows = NULL;
    IGraphVersion *gv = NULL;
    IVideoFrameStep *vfs = NULL;
    IUnknown *site = NULL;
    LONG v1 = -1, v2 = -1;
    IBaseFilter *nr = NULL;
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&g);
    CHECK(hr == S_OK && g != NULL, "FilterGraph create hr=%#lx", (unsigned long)hr);
    if (!g) return;

    hr = IFilterGraph2_QueryInterface(g, &T_IID_IObjectWithSite, (void **)&ows);
    CHECK(hr == S_OK && ows != NULL, "QI IObjectWithSite hr=%#lx", (unsigned long)hr);
    if (ows) {
        CHECK(IObjectWithSite_GetSite(ows, &IID_IUnknown, (void **)&site) == E_NOINTERFACE, "GetSite unset -> E_NOINTERFACE");
        CHECK(IObjectWithSite_GetSite(ows, &IID_IUnknown, NULL) == E_POINTER, "GetSite NULL -> E_POINTER");
        CHECK(IObjectWithSite_SetSite(ows, NULL) == S_OK, "SetSite(NULL)");
        CHECK(IObjectWithSite_GetSite(ows, &IID_IUnknown, (void **)&site) == E_NOINTERFACE, "GetSite after NULL");
        IObjectWithSite_Release(ows);
    }

    hr = IFilterGraph2_QueryInterface(g, &T_IID_IGraphVersion, (void **)&gv);
    CHECK(hr == S_OK && gv != NULL, "QI IGraphVersion hr=%#lx", (unsigned long)hr);
    if (gv) {
        CHECK(IGraphVersion_QueryVersion(gv, NULL) == E_POINTER, "QueryVersion NULL");
        CHECK(IGraphVersion_QueryVersion(gv, &v1) == S_OK, "QueryVersion 1");
        if (CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr) == S_OK && nr) {
            IFilterGraph2_AddFilter(g, nr, L"NR");
            CHECK(IGraphVersion_QueryVersion(gv, &v2) == S_OK && v2 > v1, "QueryVersion incremented");
            IFilterGraph2_RemoveFilter(g, nr);
            IBaseFilter_Release(nr);
        }
        IGraphVersion_Release(gv);
    }

    hr = IFilterGraph2_QueryInterface(g, &T_IID_IVideoFrameStep, (void **)&vfs);
    CHECK(hr == S_OK && vfs != NULL, "QI IVideoFrameStep hr=%#lx", (unsigned long)hr);
    if (vfs) {
        CHECK(IVideoFrameStep_Step(vfs, 0, NULL) == E_INVALIDARG, "Step(0) -> E_INVALIDARG");
        CHECK(IVideoFrameStep_Step(vfs, 1, NULL) == S_OK, "Step(1) -> S_OK");
        CHECK(IVideoFrameStep_CanStep(vfs, 0, NULL) == S_OK, "CanStep -> S_OK");
        CHECK(IVideoFrameStep_CancelStep(vfs) == S_OK, "CancelStep -> S_OK");
        IVideoFrameStep_Release(vfs);
    }

    IFilterGraph2_Release(g);
}

/* ================================================================== 5 & 6. DeviceMoniker + IAMFilterData */
static void test_devenum_and_filterdata(void)
{
    ICreateDevEnum *de = NULL;
    IEnumMoniker *em = NULL;
    IMoniker *mon = NULL;
    IFilterMapper2 *fm = NULL;
    T_IAMFilterData *fd = NULL;
    BOOL found_color = FALSE;
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&de);
    CHECK(hr == S_OK && de != NULL, "SystemDeviceEnum hr=%#lx", (unsigned long)hr);
    if (!de) return;

    hr = CoCreateInstance(&CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&fm);
    CHECK(hr == S_OK && fm != NULL, "FilterMapper2 hr=%#lx", (unsigned long)hr);
    if (fm) {
        hr = IFilterMapper2_QueryInterface(fm, &T_IID_IAMFilterData, (void **)&fd);
        CHECK(hr == S_OK && fd != NULL, "QI IAMFilterData hr=%#lx", (unsigned long)hr);
    }

    hr = ICreateDevEnum_CreateClassEnumerator(de, &CLSID_LegacyAmFilterCategory, &em, 0);
    CHECK(hr == S_OK && em != NULL, "CreateClassEnumerator(Legacy) hr=%#lx", (unsigned long)hr);
    if (em) {
        BOOL checked_mon = FALSE;
        while (IEnumMoniker_Next(em, 1, &mon, NULL) == S_OK && mon) {
            IPropertyBag *bag1 = NULL, *bag2 = NULL;
            CLSID clsid;
            VARIANT var;
            if (!checked_mon) {
                checked_mon = TRUE;
                CHECK(IMoniker_GetClassID(mon, NULL) == E_INVALIDARG, "DeviceMoniker::GetClassID(NULL) == E_INVALIDARG");
                CHECK(IMoniker_GetClassID(mon, &clsid) == S_OK && IsEqualGUID(&clsid, &T_CLSID_DeviceMoniker), "DeviceMoniker::GetClassID");
                /* Double BindToStorage returns same cached IPropertyBag (prevents devenum double-release UAF) */
                CHECK(IMoniker_BindToStorage(mon, NULL, NULL, &IID_IPropertyBag, (void **)&bag1) == S_OK && bag1, "BindToStorage 1");
                CHECK(IMoniker_BindToStorage(mon, NULL, NULL, &IID_IPropertyBag, (void **)&bag2) == S_OK && bag2 == bag1, "BindToStorage 2 cached");
                if (bag2) IPropertyBag_Release(bag2);
                if (bag1) IPropertyBag_Release(bag1);
                bag1 = bag2 = NULL;
            }
            if (IMoniker_BindToStorage(mon, NULL, NULL, &IID_IPropertyBag, (void **)&bag1) == S_OK && bag1) {
                VariantInit(&var);
                if (IPropertyBag_Read(bag1, L"FriendlyName", &var, NULL) == S_OK && var.vt == VT_BSTR &&
                    var.bstrVal && wcscmp(var.bstrVal, L"Color Space Converter") == 0) {
                    VARIANT fdv;
                    found_color = TRUE;
                    VariantInit(&fdv);
                    hr = IPropertyBag_Read(bag1, L"FilterData", &fdv, NULL);
                    CHECK(hr == S_OK && fdv.vt == (VT_ARRAY | VT_UI1) && fdv.parray != NULL, "Color FilterData hr=%#lx vt=%u", (unsigned long)hr, fdv.vt);
                    if (hr == S_OK && fdv.parray && fd) {
                        BYTE *data = NULL;
                        ULONG len = fdv.parray->rgsabound[0].cElements;
                        CHECK(len == 368, "Color FilterData len=%lu expected 368", len);
                        if (SafeArrayAccessData(fdv.parray, (void **)&data) == S_OK && data) {
                            BYTE *raw_ret = NULL;
                            hr = fd->lpVtbl->ParseFilterData(fd, data, len, &raw_ret);
                            CHECK(hr == S_OK && raw_ret != NULL, "ParseFilterData hr=%#lx", (unsigned long)hr);
                            if (hr == S_OK && raw_ret) {
                                REGFILTER2 *rf = *(REGFILTER2 **)raw_ret;
                                CHECK(rf && rf->dwVersion == 2 && rf->dwMerit == 0x400001 && rf->cPins2 == 2, "Parsed Color REGFILTER2");
                                if (rf && rf->rgPins2) {
                                    CHECK(rf->rgPins2[0].nMediaTypes == 6 && rf->rgPins2[1].nMediaTypes == 6, "Color 6 subtypes per pin");
                                    /* Round-trip via CreateFilterData */
                                    BYTE *rebuf = NULL;
                                    ULONG relen = 0;
                                    hr = fd->lpVtbl->CreateFilterData(fd, rf, &rebuf, &relen);
                                    CHECK(hr == S_OK && rebuf != NULL && relen == 368, "CreateFilterData roundtrip hr=%#lx len=%lu", (unsigned long)hr, relen);
                                    if (rebuf) CoTaskMemFree(rebuf);
                                }
                                CoTaskMemFree(rf);
                            }
                            /* Regression (rev-600 H1): back-to-back ParseFilterData + release IAMFilterData
                             * before dereferencing *ppRegFilter2 must neither clobber nor UAF. */
                            {
                                IFilterMapper2 *fm2 = NULL;
                                T_IAMFilterData *fd2 = NULL;
                                if (CoCreateInstance(&CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&fm2) == S_OK && fm2 &&
                                    IFilterMapper2_QueryInterface(fm2, &T_IID_IAMFilterData, (void **)&fd2) == S_OK && fd2) {
                                    REGFILTER2 rf_in;
                                    BYTE *blob2 = NULL;
                                    ULONG len2 = 0;
                                    BYTE *raw1 = NULL, *raw2 = NULL;
                                    memset(&rf_in, 0, sizeof(rf_in));
                                    rf_in.dwVersion = 2;
                                    rf_in.dwMerit = 0x600002;
                                    hr = fd2->lpVtbl->CreateFilterData(fd2, &rf_in, &blob2, &len2);
                                    CHECK(hr == S_OK && blob2 != NULL && len2 >= 16, "H1 CreateFilterData blob2 hr=%#lx len=%lu", (unsigned long)hr, len2);
                                    if (hr == S_OK && blob2) {
                                        HRESULT hr1 = fd2->lpVtbl->ParseFilterData(fd2, data, len, &raw1);
                                        HRESULT hr2 = fd2->lpVtbl->ParseFilterData(fd2, blob2, len2, &raw2);
                                        CHECK(hr1 == S_OK && raw1 != NULL && hr2 == S_OK && raw2 != NULL && raw1 != raw2,
                                              "H1 back-to-back ParseFilterData hr1=%#lx hr2=%#lx raw1=%p raw2=%p",
                                              (unsigned long)hr1, (unsigned long)hr2, raw1, raw2);
                                        /* Release parser + FilterMapper2 BEFORE reading *raw1 and *raw2 */
                                        fd2->lpVtbl->Release(fd2); fd2 = NULL;
                                        IFilterMapper2_Release(fm2); fm2 = NULL;
                                        if (hr1 == S_OK && raw1 && hr2 == S_OK && raw2) {
                                            REGFILTER2 *rf1 = *(REGFILTER2 **)raw1;
                                            REGFILTER2 *rf2 = *(REGFILTER2 **)raw2;
                                            CHECK(rf1 && rf2 && rf1 != rf2, "H1 distinct REGFILTER2 pointers after parser release");
                                            if (rf1) {
                                                CHECK(rf1->dwVersion == 2 && rf1->dwMerit == 0x400001 && rf1->cPins2 == 2,
                                                      "H1 rf1 intact after second parse + parser release (merit=%#lx pins=%lu)",
                                                      rf1->dwMerit, rf1->cPins2);
                                                CoTaskMemFree(rf1);
                                            }
                                            if (rf2) {
                                                CHECK(rf2->dwVersion == 2 && rf2->dwMerit == 0x600002 && rf2->cPins2 == 0,
                                                      "H1 rf2 intact after parser release (merit=%#lx pins=%lu)",
                                                      rf2->dwMerit, rf2->cPins2);
                                                CoTaskMemFree(rf2);
                                            }
                                        }
                                        CoTaskMemFree(blob2);
                                    }
                                }
                                if (fd2) fd2->lpVtbl->Release(fd2);
                                if (fm2) IFilterMapper2_Release(fm2);
                            }
                            SafeArrayUnaccessData(fdv.parray);
                        }
                    }
                    VariantClear(&fdv);
                }
                VariantClear(&var);
                IPropertyBag_Release(bag1);
            }
            IMoniker_Release(mon);
        }
        IEnumMoniker_Release(em);
    }
    CHECK(found_color, "Found Color Space Converter in LegacyAmFilterCategory");

    /* Malformed FilterData bounds checks */
    if (fd) {
        BYTE *raw_ret = NULL;
        BYTE trunc[8] = { 2, 0, 0, 0 };
        BYTE bad_off[40] = { 0 };
        bad_off[0] = 2; bad_off[8] = 1; /* version 2, 1 pin, catOff = 0xFFFFFFF0 */
        bad_off[36] = 0xF0; bad_off[37] = 0xFF; bad_off[38] = 0xFF; bad_off[39] = 0xFF;
        CHECK(fd->lpVtbl->ParseFilterData(fd, NULL, 16, &raw_ret) == E_INVALIDARG, "ParseFilterData NULL");
        CHECK(fd->lpVtbl->ParseFilterData(fd, trunc, sizeof(trunc), &raw_ret) == E_INVALIDARG, "ParseFilterData truncated");
        CHECK(fd->lpVtbl->ParseFilterData(fd, bad_off, sizeof(bad_off), &raw_ret) == E_INVALIDARG, "ParseFilterData OOB offset");
        CHECK(fd->lpVtbl->ParseFilterData(fd, bad_off, sizeof(bad_off), NULL) == E_POINTER, "ParseFilterData NULL out");
        fd->lpVtbl->Release(fd);
    }
    if (fm) IFilterMapper2_Release(fm);
    ICreateDevEnum_Release(de);
}

/* ================================================================== 7. AMMultiMediaStream::GetFilter */
static void test_amstream(void)
{
    T_IAMMultiMediaStream *mm = NULL;
    IBaseFilter *flt = NULL;
    IUnknown *u = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMMultiMediaStream, (void **)&mm);
    CHECK(hr == S_OK && mm != NULL, "AMMultiMediaStream create hr=%#lx", (unsigned long)hr);
    if (!mm) return;

    CHECK(mm->lpVtbl->GetFilter(mm, NULL) == E_POINTER, "GetFilter(NULL) == E_POINTER");
    hr = mm->lpVtbl->GetFilter(mm, &flt);
    CHECK(hr == S_OK && flt != NULL, "GetFilter before Initialize hr=%#lx flt=%p", (unsigned long)hr, flt);
    if (flt) {
        CHECK(IBaseFilter_QueryInterface(flt, &IID_IBaseFilter, (void **)&u) == S_OK && u, "MediaStreamFilter QI IBaseFilter");
        if (u) { IUnknown_Release(u); u = NULL; }
        CHECK(IBaseFilter_QueryInterface(flt, &T_IID_IMediaStreamFilter, (void **)&u) == S_OK && u, "MediaStreamFilter QI IMediaStreamFilter");
        if (u) { IUnknown_Release(u); u = NULL; }
        IBaseFilter_Release(flt);
    }
    mm->lpVtbl->Release(mm);
}

/* ================================================================== 8. AviDest pin order & allocator reqs */
static void test_avimux(void)
{
    IBaseFilter *mux = NULL;
    IEnumPins *ep = NULL;
    IPin *p0 = NULL, *p1 = NULL;
    IMemInputPin *memin = NULL;
    PIN_DIRECTION d0 = (PIN_DIRECTION)-1, d1 = (PIN_DIRECTION)-1;
    ALLOCATOR_PROPERTIES props;
    HRESULT hr;

    hr = CoCreateInstance(&T_CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mux);
    CHECK(hr == S_OK && mux != NULL, "AviDest create hr=%#lx", (unsigned long)hr);
    if (!mux) return;

    CHECK(IBaseFilter_EnumPins(mux, &ep) == S_OK && ep != NULL, "AviDest EnumPins");
    if (ep) {
        CHECK(IEnumPins_Next(ep, 1, &p0, NULL) == S_OK && p0, "AviDest pin 0");
        CHECK(IEnumPins_Next(ep, 1, &p1, NULL) == S_OK && p1, "AviDest pin 1");
        if (p0) CHECK(IPin_QueryDirection(p0, &d0) == S_OK && d0 == PINDIR_OUTPUT, "AviDest pin 0 dir=%d expected OUTPUT", d0);
        if (p1) CHECK(IPin_QueryDirection(p1, &d1) == S_OK && d1 == PINDIR_INPUT, "AviDest pin 1 dir=%d expected INPUT", d1);
        if (p0 && p1) {
            CHECK(IPin_ReceiveConnection(p1, p0, NULL) == E_POINTER, "AviDest ReceiveConnection(NULL mt) == E_POINTER");
            CHECK(IPin_Connect(p0, p0, NULL) == VFW_E_INVALID_DIRECTION, "AviDest Connect(out->out) == VFW_E_INVALID_DIRECTION");
            CHECK(IPin_QueryInterface(p1, &IID_IMemInputPin, (void **)&memin) == S_OK && memin, "AviDest in QI IMemInputPin");
            if (memin) {
                props.cBuffers = 0x1111; props.cbBuffer = 0x2222; props.cbAlign = 0x3333; props.cbPrefix = 0x4444;
                hr = IMemInputPin_GetAllocatorRequirements(memin, &props);
                CHECK(hr == S_OK && props.cbAlign == 1 && props.cbPrefix == 8, "AviDest AllocatorReqs hr=%#lx align=%ld prefix=%ld", (unsigned long)hr, props.cbAlign, props.cbPrefix);
                IMemInputPin_Release(memin);
            }
        }
        if (p0) IPin_Release(p0);
        if (p1) IPin_Release(p1);
        IEnumPins_Release(ep);
    }
    IBaseFilter_Release(mux);
}

/* ================================================================== 9. VFW VideoCompressor enumeration */
static LRESULT CALLBACK dummy_vfw_drv(DWORD_PTR id, HDRVR hdrvr, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)hdrvr; (void)l2;
    if (msg == DRV_OPEN) return 1;
    if (msg == DRV_CLOSE || msg == DRV_LOAD || msg == DRV_FREE) return 1;
    if (msg == ICM_GETINFO && l1) {
        ICINFO *info = (ICINFO *)l1;
        info->fccType = ICTYPE_VIDEO;
        info->fccHandler = mmioFOURCC('w','t','s','t');
        wcscpy(info->szName, L"wtst");
        wcscpy(info->szDescription, L"Test VFW Codec");
        return sizeof(ICINFO);
    }
    return 0;
}

static void test_vfw_compressor_enum(void)
{
    const DWORD fourcc = mmioFOURCC('w','t','s','t');
    ICreateDevEnum *de = NULL;
    IEnumMoniker *em = NULL;
    IMoniker *mon = NULL;
    BOOL found = FALSE;
    BOOL inst = ICInstall(ICTYPE_VIDEO, fourcc, (LPARAM)dummy_vfw_drv, NULL, ICINSTALL_FUNCTION);
    CHECK(inst, "ICInstall test VFW driver");
    if (!inst) return;

    if (CoCreateInstance(&CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&de) == S_OK && de) {
        HRESULT hr = ICreateDevEnum_CreateClassEnumerator(de, &CLSID_VideoCompressorCategory, &em, 0);
        CHECK(hr == S_OK && em != NULL, "CreateClassEnumerator(VideoCompressor) hr=%#lx", (unsigned long)hr);
        if (em) {
            while (IEnumMoniker_Next(em, 1, &mon, NULL) == S_OK && mon) {
                WCHAR *dn = NULL;
                if (IMoniker_GetDisplayName(mon, NULL, NULL, &dn) == S_OK && dn) {
                    if (wcscmp(dn, L"@device:cm:{33D9A760-90C8-11D0-BD43-00A0C911CE86}\\wtst") == 0) {
                        IBaseFilter *f = NULL;
                        found = TRUE;
                        hr = IMoniker_BindToObject(mon, NULL, NULL, &IID_IBaseFilter, (void **)&f);
                        CHECK(hr == S_OK && f != NULL, "BindToObject AVICo hr=%#lx", (unsigned long)hr);
                        if (f) IBaseFilter_Release(f);
                    }
                    CoTaskMemFree(dn);
                }
                IMoniker_Release(mon);
            }
            IEnumMoniker_Release(em);
        }
        ICreateDevEnum_Release(de);
    }
    CHECK(found, "Found wtst VFW compressor moniker");
    ICRemove(ICTYPE_VIDEO, fourcc, 0);
}

/* ================================================================== 10. DMOWrapperFilter aggregated DMO */
static LONG g_dmo_inner_refs = 0;
static IUnknown *g_dmo_outer = NULL;
static BOOL g_dmo_saw_agg = FALSE;
static BOOL g_dmo_saw_iunk = FALSE;

static HRESULT WINAPI testdmo_mo_qi(T_IMediaObject *i, REFIID iid, void **out) { (void)i; return IUnknown_QueryInterface(g_dmo_outer, iid, out); }
static ULONG WINAPI testdmo_mo_addref(T_IMediaObject *i) { (void)i; return IUnknown_AddRef(g_dmo_outer); }
static ULONG WINAPI testdmo_mo_release(T_IMediaObject *i) { (void)i; return IUnknown_Release(g_dmo_outer); }
static HRESULT WINAPI testdmo_mo_get_streams(T_IMediaObject *i, DWORD *nin, DWORD *nout) { (void)i; *nin = 1; *nout = 1; return S_OK; }
static const T_IMediaObjectVtbl g_testdmo_mo_vtbl = { testdmo_mo_qi, testdmo_mo_addref, testdmo_mo_release, testdmo_mo_get_streams };
static T_IMediaObject g_testdmo_mo = { &g_testdmo_mo_vtbl };

static HRESULT WINAPI testdmo_inner_qi(IUnknown *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&g_dmo_inner_refs); *out = i; return S_OK; }
    if (IsEqualGUID(iid, &T_IID_IMediaObject) || IsEqualGUID(iid, &T_IID_TestCustom)) {
        IUnknown_AddRef(g_dmo_outer);
        *out = &g_testdmo_mo;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI testdmo_inner_addref(IUnknown *i) { (void)i; return InterlockedIncrement(&g_dmo_inner_refs); }
static ULONG WINAPI testdmo_inner_release(IUnknown *i) { (void)i; return InterlockedDecrement(&g_dmo_inner_refs); }
static const IUnknownVtbl g_testdmo_inner_vtbl = { testdmo_inner_qi, testdmo_inner_addref, testdmo_inner_release };
static IUnknown g_testdmo_inner = { (IUnknownVtbl *)&g_testdmo_inner_vtbl };

static HRESULT WINAPI testdmo_cf_qi(IClassFactory *f, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) { *out = f; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI testdmo_cf_addref(IClassFactory *f) { (void)f; return 2; }
static ULONG WINAPI testdmo_cf_release(IClassFactory *f) { (void)f; return 1; }
static HRESULT WINAPI testdmo_cf_create(IClassFactory *f, IUnknown *outer, REFIID iid, void **out)
{
    (void)f;
    g_dmo_saw_agg = (outer != NULL);
    g_dmo_saw_iunk = IsEqualGUID(iid, &IID_IUnknown);
    g_dmo_outer = outer;
    g_dmo_inner_refs = 1;
    *out = &g_testdmo_inner;
    return S_OK;
}
static HRESULT WINAPI testdmo_cf_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; return S_OK; }
static const IClassFactoryVtbl g_testdmo_cf_vtbl = { testdmo_cf_qi, testdmo_cf_addref, testdmo_cf_release, testdmo_cf_create, testdmo_cf_lock };
static IClassFactory g_testdmo_cf = { (IClassFactoryVtbl *)&g_testdmo_cf_vtbl };

typedef struct {
    IUnknown unk;
    LONG refs;
    LONG destroyed;
    LONG destroy_reentered;
    IUnknown *inner_wrapper;
} AggDmoOuter;

static HRESULT WINAPI agg_dmo_outer_qi(IUnknown *i, REFIID iid, void **out)
{
    AggDmoOuter *self = (AggDmoOuter *)i;
    if (IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&self->refs);
        *out = &self->unk;
        return S_OK;
    }
    if (self->inner_wrapper)
        return IUnknown_QueryInterface(self->inner_wrapper, iid, out);
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI agg_dmo_outer_addref(IUnknown *i)
{
    AggDmoOuter *self = (AggDmoOuter *)i;
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI agg_dmo_outer_release(IUnknown *i)
{
    AggDmoOuter *self = (AggDmoOuter *)i;
    LONG r = InterlockedDecrement(&self->refs);
    if (r == 0) {
        LONG d = InterlockedIncrement(&self->destroyed);
        if (d > 1) {
            InterlockedIncrement(&self->destroy_reentered);
            return 0;
        }
        if (self->inner_wrapper) {
            IUnknown *w = self->inner_wrapper;
            self->inner_wrapper = NULL;
            IUnknown_Release(w);
        }
    }
    return (ULONG)r;
}
static const IUnknownVtbl g_agg_dmo_outer_vtbl = {
    agg_dmo_outer_qi, agg_dmo_outer_addref, agg_dmo_outer_release
};

static void test_dmowrapper(void)
{
    DWORD cookie = 0;
    IBaseFilter *flt = NULL;
    T_IDMOWrapperFilter *wrap = NULL;
    IUnknown *custom = NULL;
    IPin *pin = NULL;
    HRESULT hr;

    hr = CoRegisterClassObject(&T_CLSID_TestDMO, (IUnknown *)&g_testdmo_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject TestDMO hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    hr = CoCreateInstance(&T_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "DMOWrapperFilter create hr=%#lx", (unsigned long)hr);
    if (flt) {
        hr = IBaseFilter_QueryInterface(flt, &T_IID_IDMOWrapperFilter, (void **)&wrap);
        CHECK(hr == S_OK && wrap != NULL, "QI IDMOWrapperFilter hr=%#lx", (unsigned long)hr);
        if (wrap) {
            static const GUID kNullGuid = { 0 };
            hr = wrap->lpVtbl->Init(wrap, &T_CLSID_TestDMO, &kNullGuid);
            CHECK(hr == S_OK, "DMOWrapperFilter::Init hr=%#lx", (unsigned long)hr);
            CHECK(g_dmo_saw_agg && g_dmo_saw_iunk, "DMO created aggregated with IID_IUnknown");
            CHECK(IBaseFilter_FindPin(flt, L"in0", &pin) == S_OK && pin, "DMOWrapper in0 pin");
            if (pin) { IPin_Release(pin); pin = NULL; }
            CHECK(IBaseFilter_FindPin(flt, L"out0", &pin) == S_OK && pin, "DMOWrapper out0 pin");
            if (pin) { IPin_Release(pin); pin = NULL; }
            hr = IBaseFilter_QueryInterface(flt, &T_IID_TestCustom, (void **)&custom);
            CHECK(hr == S_OK && custom == (IUnknown *)&g_testdmo_mo, "DMOWrapper forwards custom DMO QI hr=%#lx", (unsigned long)hr);
            if (custom) IUnknown_Release(custom);
            wrap->lpVtbl->Release(wrap);
        }
        ULONG rem = IBaseFilter_Release(flt);
        CHECK(rem == 0 && g_dmo_inner_refs == 0, "DMOWrapper Release=%lu inner_refs=%ld (zero cycle)", rem, g_dmo_inner_refs);
    }

    /* Regression (rev-600 H2): aggregating DMOWrapperFilter inside a custom outer IUnknown
     * and calling Init() must destroy cleanly with zero recursive outer AddRef/Release. */
    {
        AggDmoOuter outer;
        static const GUID kNullGuid = { 0 };
        outer.unk.lpVtbl = (IUnknownVtbl *)&g_agg_dmo_outer_vtbl;
        outer.refs = 1;
        outer.destroyed = 0;
        outer.destroy_reentered = 0;
        outer.inner_wrapper = NULL;
        g_dmo_saw_agg = FALSE;
        g_dmo_saw_iunk = FALSE;
        g_dmo_outer = NULL;
        g_dmo_inner_refs = 0;

        /* Real Windows DMOWrapperFilter (Wine qasf/tests/dmowrapper.c:641-648):
         * rejects non-IUnknown with outer (E_NOINTERFACE), accepts IID_IUnknown
         * with outer, and does not delegate to outer. */
        hr = CoCreateInstance(&T_CLSID_DMOWrapperFilter, &outer.unk, CLSCTX_INPROC_SERVER,
                              &T_IID_IDMOWrapperFilter, (void **)&outer.inner_wrapper);
        CHECK(hr == E_NOINTERFACE && outer.inner_wrapper == NULL && outer.refs == 1,
              "H2 agg DMOWrapper non-IUnknown rejected hr=%#lx refs=%ld", (unsigned long)hr, outer.refs);

        hr = CoCreateInstance(&T_CLSID_DMOWrapperFilter, &outer.unk, CLSCTX_INPROC_SERVER,
                              &IID_IUnknown, (void **)&outer.inner_wrapper);
        CHECK(hr == S_OK && outer.inner_wrapper != NULL && outer.refs == 1,
              "H2 agg DMOWrapper create hr=%#lx refs=%ld", (unsigned long)hr, outer.refs);
        if (hr == S_OK && outer.inner_wrapper) {
            T_IDMOWrapperFilter *awrap = NULL;
            hr = IUnknown_QueryInterface(outer.inner_wrapper, &T_IID_IDMOWrapperFilter, (void **)&awrap);
            CHECK(hr == S_OK && awrap != NULL && outer.refs == 1,
                  "H2 agg QI IDMOWrapperFilter hr=%#lx refs=%ld", (unsigned long)hr, outer.refs);
            if (awrap) {
                hr = awrap->lpVtbl->Init(awrap, &T_CLSID_TestDMO, &kNullGuid);
                CHECK(hr == S_OK && g_dmo_saw_agg && g_dmo_saw_iunk && outer.refs == 1,
                      "H2 agg DMOWrapper::Init hr=%#lx outer_match=%d refs=%ld",
                      (unsigned long)hr, (int)(g_dmo_outer == &outer.unk), outer.refs);
                custom = NULL;
                hr = IUnknown_QueryInterface(outer.inner_wrapper, &T_IID_TestCustom, (void **)&custom);
                CHECK(hr == S_OK && custom == (IUnknown *)&g_testdmo_mo && outer.refs == 1,
                      "H2 agg inner QI custom DMO hr=%#lx refs=%ld", (unsigned long)hr, outer.refs);
                if (custom) IUnknown_Release(custom);
                awrap->lpVtbl->Release(awrap);
                CHECK(outer.refs == 1, "H2 outer refs after releasing wrap=%ld", outer.refs);
            }
        }
        IUnknown_Release(&outer.unk);
        CHECK(outer.refs == 0 && outer.destroyed == 1 && outer.destroy_reentered == 0 && g_dmo_inner_refs == 0,
              "H2 agg DMOWrapper clean destroy refs=%ld destroyed=%ld reentered=%ld dmo_refs=%ld",
              outer.refs, outer.destroyed, outer.destroy_reentered, g_dmo_inner_refs);
    }

    CoRevokeClassObject(cookie);
}

/* ================================================================== AudioRecord -> Null Renderer Run/Pause/Stop
 * The graph pauses the renderer first; its Receive then blocks the capture worker until Run or Stop, so the
 * AudioRecord's own Pause must not wait for that worker (a deadlock before). A watchdog fails a hang. */
static DWORD WINAPI audiorecord_watchdog(void *arg)
{
    if (WaitForSingleObject((HANDLE)arg, 10000) == WAIT_TIMEOUT) {
        printf("FAIL: AudioRecord -> NullRenderer Run/Pause/Stop hung\n");
        fflush(stdout);
        ExitProcess(1);
    }
    return 0;
}
static IPin *first_pin(IBaseFilter *f, PIN_DIRECTION want)
{
    IEnumPins *e = NULL;
    IPin *p = NULL, *found = NULL;
    if (IBaseFilter_EnumPins(f, &e) != S_OK) return NULL;
    while (!found && IEnumPins_Next(e, 1, &p, NULL) == S_OK) {
        PIN_DIRECTION d;
        if (IPin_QueryDirection(p, &d) == S_OK && d == want) found = p;
        else IPin_Release(p);
    }
    IEnumPins_Release(e);
    return found;
}
static void test_audiorecord_pause(void)
{
    IFilterGraph2 *g = NULL;
    IMediaControl *mc = NULL;
    IBaseFilter *ar = NULL, *nr = NULL;
    IPin *out = NULL, *in = NULL;
    if (CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&g) != S_OK) return;
    HRESULT hr = CoCreateInstance(&T_CLSID_AudioRecord, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar);
    CHECK(hr == S_OK && ar, "AudioRecord create hr=%#lx", (unsigned long)hr);
    hr = CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr);
    CHECK(hr == S_OK && nr, "NullRenderer create hr=%#lx", (unsigned long)hr);
    if (ar && nr) {
        CHECK(IFilterGraph2_AddFilter(g, ar, L"rec") == S_OK, "AddFilter rec");
        CHECK(IFilterGraph2_AddFilter(g, nr, L"null") == S_OK, "AddFilter null");
        out = first_pin(ar, PINDIR_OUTPUT);
        in = first_pin(nr, PINDIR_INPUT);
        CHECK(out && in, "AudioRecord/NullRenderer pins");
        hr = out && in ? IFilterGraph2_ConnectDirect(g, out, in, NULL) : E_FAIL;
        CHECK(hr == S_OK, "ConnectDirect hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && IFilterGraph2_QueryInterface(g, &IID_IMediaControl, (void **)&mc) == S_OK) {
            HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE wd = CreateThread(NULL, 0, audiorecord_watchdog, done, 0, NULL);
            for (int i = 0; i < 3; i++) {
                CHECK(SUCCEEDED(IMediaControl_Run(mc)), "Run %d", i);
                Sleep(100);   /* the worker fills the renderer, which then holds it in Receive once paused */
                DWORD t0 = GetTickCount();
                if (i == 2) {
                    /* pause only the renderer first so the worker is surely blocked inside Receive */
                    CHECK(SUCCEEDED(IBaseFilter_Pause(nr)), "renderer Pause");
                    Sleep(60);
                    t0 = GetTickCount();
                    CHECK(SUCCEEDED(IBaseFilter_Pause(ar)), "AudioRecord Pause");
                    CHECK(GetTickCount() - t0 < 2000, "AudioRecord Pause returned promptly (%lu ms)", GetTickCount() - t0);
                    break;
                }
                CHECK(SUCCEEDED(IMediaControl_Pause(mc)), "Pause %d", i);
                CHECK(GetTickCount() - t0 < 2000, "Pause %d returned promptly (%lu ms)", i, GetTickCount() - t0);
                Sleep(50);
            }
            DWORD t1 = GetTickCount();
            CHECK(SUCCEEDED(IMediaControl_Stop(mc)), "Stop");
            CHECK(GetTickCount() - t1 < 2000, "Stop returned promptly (%lu ms)", GetTickCount() - t1);
            SetEvent(done);
            WaitForSingleObject(wd, INFINITE);
            CloseHandle(wd);
            CloseHandle(done);
            IMediaControl_Release(mc);
        }
    }
    if (in) IPin_Release(in);
    if (out) IPin_Release(out);
    if (nr) IBaseFilter_Release(nr);
    if (ar) IBaseFilter_Release(ar);
    IFilterGraph2_Release(g);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_aggregation();
    test_pin_ids();
    test_memallocator();
    test_filtergraph_ifaces();
    test_devenum_and_filterdata();
    test_amstream();
    test_avimux();
    test_vfw_compressor_enum();
    test_dmowrapper();
    test_audiorecord_pause();

    CoUninitialize();
    printf("dshow_conf_600: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("DSHOW_CONF_600 OK\n");
    return g_fail ? 1 : 0;
}
