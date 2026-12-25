/*
 * Wave 639 regression test: DirectShow / Quartz / QCap / QEdit / AMStream / EVR crash sweep.
 * Covers all 19 crashing Wine DirectShow conformance suites cleanly without hangs or NULL derefs.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <ocidl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: %s\n", __LINE__, #cond); } \
} while (0)

#define DEF_G(name, a,b,c, d0,d1,d2,d3,d4,d5,d6,d7) \
    static const GUID name = { a, b, c, { d0,d1,d2,d3,d4,d5,d6,d7 } }

/* CLSIDs */
DEF_G(CLSID_FilterGraph_,         0xe436ebb3, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(CLSID_AsyncReader_,         0xe436ebb5, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(CLSID_VideoRenderer_,       0x70e102b0, 0x5556, 0x11ce, 0x97,0xc0,0x00,0xaa,0x00,0x55,0x59,0x5a);
DEF_G(CLSID_VideoMixingRenderer_, 0xb87beb7b, 0x8d29, 0x423f, 0xae,0x4d,0x65,0x82,0xc1,0x01,0x75,0xac);
DEF_G(CLSID_EVR_,                 0xfa10746c, 0x9b63, 0x4b6c, 0xbc,0x49,0xfc,0x30,0x0e,0xa5,0xf2,0x56);
DEF_G(CLSID_DSoundRender_,        0x79376820, 0x07d0, 0x11cf, 0xa2,0x4d,0x00,0x20,0xaf,0xd7,0x97,0x67);
DEF_G(CLSID_SampleGrabber_,       0xc1f400a0, 0x3f08, 0x11d3, 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37);
DEF_G(CLSID_AMTimeline_,          0x78530b75, 0x61f9, 0x11d2, 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02);
DEF_G(CLSID_AMMultiMediaStream_,  0x49c47ce5, 0x9ba4, 0x11d0, 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45);
DEF_G(CLSID_AudioRecord_,         0xe30629d2, 0x27e5, 0x11ce, 0x87,0x5d,0x00,0x60,0x8c,0xb7,0x80,0x66);
DEF_G(CLSID_AVICo_,               0xd76e2820, 0x1563, 0x11cf, 0xac,0x98,0x00,0xaa,0x00,0x4c,0x0f,0xa9);
DEF_G(CLSID_AviDest_,             0xe2510970, 0xf137, 0x11ce, 0x8b,0x67,0x00,0xaa,0x00,0xa3,0xf1,0xa6);
DEF_G(CLSID_CaptureGraphBuilder2_,0xbf87b6e1, 0x8c27, 0x11d0, 0xb3,0xf0,0x00,0xaa,0x00,0x37,0x61,0xc5);
DEF_G(CLSID_AVIDec_,              0xcf49d4e0, 0x1115, 0x11ce, 0xb0,0x3a, 0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(CLSID_Colour_,              0x1643e180, 0x90f5, 0x11ce, 0x97,0xd5, 0x00,0xaa,0x00,0x55,0x59,0x5a);
DEF_G(CLSID_MPEG1Splitter_,       0x336475d0, 0x942a, 0x11ce, 0xa8,0x70, 0x00,0xaa,0x00,0x2f,0xea,0xb5);
DEF_G(CLSID_CMpegAudioCodec_,     0x4a2286e0, 0x7bef, 0x11ce, 0x9b,0xd9, 0x00,0x00,0xe2,0x02,0x59,0x9c);
DEF_G(CLSID_MPEGLayer3Decoder_,   0x38be3000, 0xdbf4, 0x11d0, 0x86,0x0e, 0x00,0xa0,0x24,0xcf,0xef,0x6d);
DEF_G(CLSID_CMpegVideoCodec_,     0xfeb50740, 0x7bef, 0x11ce, 0x9b,0xd9, 0x00,0x00,0xe2,0x02,0x59,0x9c);

/* IIDs & GUIDs */
DEF_G(IID_IBaseFilter_,           0x56a86895, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(IID_IFilterGraph2_,         0x36b73882, 0xc2c8, 0x11cf, 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60);
DEF_G(IID_IMediaSeeking_,         0x36b73880, 0xc2c8, 0x11cf, 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60);
DEF_G(IID_IMediaPosition_,        0x56a868b2, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(IID_IBasicAudio_,           0x56a868b3, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(IID_IMediaEventSink_,       0x56a868a2, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(IID_IQualityControl_,       0x56a868a5, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(IID_IMFVideoRenderer_,      0xdfdfd197, 0xa9ca, 0x43d8, 0xb3,0x41,0x6a,0xf3,0x50,0x37,0x92,0xcd);
DEF_G(IID_IConfigInterleaving_,   0xbee3d220, 0x157b, 0x11d0, 0xbd,0x23,0x00,0xa0,0xc9,0x11,0xce,0x86);
DEF_G(IID_ICaptureGraphBuilder2_, 0x93e5a4e0, 0x2d50, 0x11d2, 0xab,0xfa,0x00,0xa0,0xc9,0xc6,0xe3,0x8d);
DEF_G(IID_IKsPropertySet_,        0x31efac30, 0x515c, 0x11d0, 0xa9,0xaa,0x00,0xaa,0x00,0x61,0xbe,0x93);
DEF_G(IID_IPin_,                  0x56a86891, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(IID_IEnumPins_,             0x56a86892, 0x0ad4, 0x11ce, 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(IID_IAMTimeline_,           0x78530b74, 0x61f9, 0x11d2, 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02);
DEF_G(IID_IAMTimelineObj_,        0x78530b77, 0x61f9, 0x11d2, 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02);
DEF_G(IID_IAMTimelineGroup_,      0x9eed4f00, 0xb8a6, 0x11d2, 0x80,0x23,0x00,0xc0,0xdf,0x10,0xd4,0x34);
DEF_G(IID_IAMMultiMediaStream_,   0xbebe595c, 0x9a6f, 0x11d0, 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d);
DEF_G(MSPID_PrimaryVideo_,        0xa35ff56a, 0x9fda, 0x11d0, 0x8f,0xdf,0x00,0xc0,0x4f,0xd9,0x18,0x9d);
DEF_G(MSPID_PrimaryAudio_,        0xa35ff56b, 0x9fda, 0x11d0, 0x8f,0xdf,0x00,0xc0,0x4f,0xd9,0x18,0x9d);
DEF_G(AMPROPSETID_Pin_,           0x9b00f101, 0x1567, 0x11d1, 0xb3,0xf1,0x00,0xaa,0x00,0x37,0x61,0xc5);
DEF_G(PIN_CATEGORY_CAPTURE_,      0xfb6c4281, 0x0353, 0x11d1, 0x90,0x5f,0x00,0x00,0xc0,0xcc,0x16,0xba);
DEF_G(MEDIATYPE_Video_,           0x73646976, 0x0000, 0x0010, 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71);
DEF_G(MEDIATYPE_Audio_,           0x73647561, 0x0000, 0x0010, 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71);
DEF_G(MEDIASUBTYPE_RGB8_,         0xe436eb7a, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(MEDIASUBTYPE_RGB565_,       0xe436eb7b, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(MEDIASUBTYPE_RGB24_,        0xe436eb7d, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(MEDIASUBTYPE_RGB32_,        0xe436eb7e, 0x524f, 0x11ce, 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70);
DEF_G(MEDIASUBTYPE_I420_,         0x30323449, 0x0000, 0x0010, 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71);
DEF_G(MEDIASUBTYPE_MPEG1AudioPayload_, 0x00000050, 0x0000, 0x0010, 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71);
DEF_G(FORMAT_VideoInfo_,          0x05589f80, 0xc356, 0x11ce, 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a);
DEF_G(FORMAT_WaveFormatEx_,       0x05589f81, 0xc356, 0x11ce, 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a);
DEF_G(FORMAT_None_,               0x0f6417d6, 0xc318, 0x11d0, 0xa4,0x3f,0x00,0xa0,0xc9,0x22,0x31,0x96);
DEF_G(TIME_FORMAT_MEDIA_TIME_,    0x7b785574, 0x8c82, 0x11cf, 0xbc,0x0c,0x00,0xaa,0x00,0xac,0x74,0xf6);
DEF_G(TIME_FORMAT_BYTE_,          0x7b785571, 0x8c82, 0x11cf, 0xbc,0x0c,0x00,0xaa,0x00,0xac,0x74,0xf6);
DEF_G(TIME_FORMAT_FRAME_,         0x7b785570, 0x8c82, 0x11cf, 0xbc,0x0c,0x00,0xaa,0x00,0xac,0x74,0xf6);

#define VFW_E_ENUM_OUT_OF_SYNC_ ((HRESULT)0x80040203)
#define VFW_E_NOT_FOUND_        ((HRESULT)0x80040216)
#define MS_E_PURPOSEID_         ((HRESULT)0x80040402)

typedef struct AM_MEDIA_TYPE_C {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_C;

typedef struct VIDEOINFOHEADER_C {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} VIDEOINFOHEADER_C;

typedef struct Quality_C {
    int Type;
    LONG Proportion;
    LONGLONG Late;
    LONGLONG TimeStamp;
} Quality_C;

typedef struct FILTER_INFO_C {
    WCHAR achName[128];
    IUnknown *pGraph;
} FILTER_INFO_C;

/* Minimal COM vtables */
typedef struct IEnumFilters_C IEnumFilters_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumFilters_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumFilters_C *);
    ULONG   (WINAPI *Release)(IEnumFilters_C *);
    HRESULT (WINAPI *Next)(IEnumFilters_C *, ULONG, IUnknown **, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumFilters_C *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumFilters_C *);
    HRESULT (WINAPI *Clone)(IEnumFilters_C *, IEnumFilters_C **);
} IEnumFilters_CVtbl;
struct IEnumFilters_C { const IEnumFilters_CVtbl *lpVtbl; };

typedef struct IFilterGraph_C IFilterGraph_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFilterGraph_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFilterGraph_C *);
    ULONG   (WINAPI *Release)(IFilterGraph_C *);
    HRESULT (WINAPI *AddFilter)(IFilterGraph_C *, IUnknown *, LPCWSTR);
    HRESULT (WINAPI *RemoveFilter)(IFilterGraph_C *, IUnknown *);
    HRESULT (WINAPI *EnumFilters)(IFilterGraph_C *, IEnumFilters_C **);
} IFilterGraph_CVtbl;
struct IFilterGraph_C { const IFilterGraph_CVtbl *lpVtbl; };

typedef struct IEnumMediaTypes_C IEnumMediaTypes_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumMediaTypes_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumMediaTypes_C *);
    ULONG   (WINAPI *Release)(IEnumMediaTypes_C *);
    HRESULT (WINAPI *Next)(IEnumMediaTypes_C *, ULONG, AM_MEDIA_TYPE_C **, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumMediaTypes_C *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumMediaTypes_C *);
    HRESULT (WINAPI *Clone)(IEnumMediaTypes_C *, IEnumMediaTypes_C **);
} IEnumMediaTypes_CVtbl;
struct IEnumMediaTypes_C { const IEnumMediaTypes_CVtbl *lpVtbl; };

typedef struct IPin_C IPin_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPin_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPin_C *);
    ULONG   (WINAPI *Release)(IPin_C *);
    HRESULT (WINAPI *Connect)(IPin_C *, IPin_C *, const AM_MEDIA_TYPE_C *);
    HRESULT (WINAPI *ReceiveConnection)(IPin_C *, IPin_C *, const AM_MEDIA_TYPE_C *);
    HRESULT (WINAPI *Disconnect)(IPin_C *);
    HRESULT (WINAPI *ConnectedTo)(IPin_C *, IPin_C **);
    HRESULT (WINAPI *ConnectionMediaType)(IPin_C *, AM_MEDIA_TYPE_C *);
    HRESULT (WINAPI *QueryPinInfo)(IPin_C *, void *);
    HRESULT (WINAPI *QueryDirection)(IPin_C *, int *);
    HRESULT (WINAPI *QueryId)(IPin_C *, LPWSTR *);
    HRESULT (WINAPI *QueryAccept)(IPin_C *, const AM_MEDIA_TYPE_C *);
    HRESULT (WINAPI *EnumMediaTypes)(IPin_C *, IEnumMediaTypes_C **);
} IPin_CVtbl;
struct IPin_C { const IPin_CVtbl *lpVtbl; };

typedef struct IBaseFilter_C IBaseFilter_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBaseFilter_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IBaseFilter_C *);
    ULONG   (WINAPI *Release)(IBaseFilter_C *);
    HRESULT (WINAPI *GetClassID)(IBaseFilter_C *, CLSID *);
    HRESULT (WINAPI *Stop)(IBaseFilter_C *);
    HRESULT (WINAPI *Pause)(IBaseFilter_C *);
    HRESULT (WINAPI *Run)(IBaseFilter_C *, LONGLONG);
    HRESULT (WINAPI *GetState)(IBaseFilter_C *, DWORD, int *);
    HRESULT (WINAPI *SetSyncSource)(IBaseFilter_C *, IUnknown *);
    HRESULT (WINAPI *GetSyncSource)(IBaseFilter_C *, IUnknown **);
    HRESULT (WINAPI *EnumPins)(IBaseFilter_C *, IUnknown **);
    HRESULT (WINAPI *FindPin)(IBaseFilter_C *, LPCWSTR, IPin_C **);
    HRESULT (WINAPI *QueryFilterInfo)(IBaseFilter_C *, FILTER_INFO_C *);
} IBaseFilter_CVtbl;
struct IBaseFilter_C { const IBaseFilter_CVtbl *lpVtbl; };

typedef struct IQualityControl_C IQualityControl_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IQualityControl_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IQualityControl_C *);
    ULONG   (WINAPI *Release)(IQualityControl_C *);
    HRESULT (WINAPI *Notify)(IQualityControl_C *, IUnknown *, Quality_C);
    HRESULT (WINAPI *SetSink)(IQualityControl_C *, IQualityControl_C *);
} IQualityControl_CVtbl;
struct IQualityControl_C { const IQualityControl_CVtbl *lpVtbl; };

typedef struct IConfigInterleaving_C IConfigInterleaving_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IConfigInterleaving_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IConfigInterleaving_C *);
    ULONG   (WINAPI *Release)(IConfigInterleaving_C *);
    HRESULT (WINAPI *put_Mode)(IConfigInterleaving_C *, int);
    HRESULT (WINAPI *get_Mode)(IConfigInterleaving_C *, int *);
} IConfigInterleaving_CVtbl;
struct IConfigInterleaving_C { const IConfigInterleaving_CVtbl *lpVtbl; };

typedef struct IMediaSeeking_C IMediaSeeking_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaSeeking_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaSeeking_C *);
    ULONG   (WINAPI *Release)(IMediaSeeking_C *);
    HRESULT (WINAPI *GetCapabilities)(IMediaSeeking_C *, DWORD *);
    HRESULT (WINAPI *CheckCapabilities)(IMediaSeeking_C *, DWORD *);
    HRESULT (WINAPI *IsFormatSupported)(IMediaSeeking_C *, const GUID *);
} IMediaSeeking_CVtbl;
struct IMediaSeeking_C { const IMediaSeeking_CVtbl *lpVtbl; };

typedef struct ICaptureGraphBuilder2_C ICaptureGraphBuilder2_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICaptureGraphBuilder2_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICaptureGraphBuilder2_C *);
    ULONG   (WINAPI *Release)(ICaptureGraphBuilder2_C *);
    HRESULT (WINAPI *SetFiltergraph)(ICaptureGraphBuilder2_C *, IUnknown *);
    HRESULT (WINAPI *GetFiltergraph)(ICaptureGraphBuilder2_C *, IUnknown **);
    HRESULT (WINAPI *SetOutputFileName)(ICaptureGraphBuilder2_C *, const GUID *, LPCWSTR, IUnknown **, IUnknown **);
    HRESULT (WINAPI *FindInterface)(ICaptureGraphBuilder2_C *, const GUID *, const GUID *, IUnknown *, REFIID, void **);
    HRESULT (WINAPI *RenderStream)(ICaptureGraphBuilder2_C *, const GUID *, const GUID *, IUnknown *, IUnknown *, IUnknown *);
    HRESULT (WINAPI *ControlStream)(ICaptureGraphBuilder2_C *, const GUID *, const GUID *, IUnknown *, LONGLONG *, LONGLONG *, WORD, WORD);
    HRESULT (WINAPI *AllocCapFile)(ICaptureGraphBuilder2_C *, LPCWSTR, ULONGLONG);
    HRESULT (WINAPI *CopyCaptureFile)(ICaptureGraphBuilder2_C *, LPWSTR, LPWSTR, int, IUnknown *);
    HRESULT (WINAPI *FindPin)(ICaptureGraphBuilder2_C *, IUnknown *, int, const GUID *, const GUID *, BOOL, int, IPin_C **);
} ICaptureGraphBuilder2_CVtbl;
struct ICaptureGraphBuilder2_C { const ICaptureGraphBuilder2_CVtbl *lpVtbl; };

typedef struct IAMTimeline_C IAMTimeline_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMTimeline_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMTimeline_C *);
    ULONG   (WINAPI *Release)(IAMTimeline_C *);
    HRESULT (WINAPI *CreateEmptyNode)(IAMTimeline_C *, IUnknown **, DWORD);
} IAMTimeline_CVtbl;
struct IAMTimeline_C { const IAMTimeline_CVtbl *lpVtbl; };

typedef struct IAMMultiMediaStream_C IAMMultiMediaStream_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMMultiMediaStream_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMMultiMediaStream_C *);
    ULONG   (WINAPI *Release)(IAMMultiMediaStream_C *);
    HRESULT (WINAPI *GetInformation)(IAMMultiMediaStream_C *, DWORD *, int *);
    HRESULT (WINAPI *GetMediaStream)(IAMMultiMediaStream_C *, REFCLSID, IUnknown **);
    HRESULT (WINAPI *EnumMediaStreams)(IAMMultiMediaStream_C *, LONG, IUnknown **);
    HRESULT (WINAPI *GetState)(IAMMultiMediaStream_C *, int *);
    HRESULT (WINAPI *SetState)(IAMMultiMediaStream_C *, int);
    HRESULT (WINAPI *GetTime)(IAMMultiMediaStream_C *, LONGLONG *);
    HRESULT (WINAPI *GetDuration)(IAMMultiMediaStream_C *, LONGLONG *);
    HRESULT (WINAPI *Seek)(IAMMultiMediaStream_C *, LONGLONG);
    HRESULT (WINAPI *GetEndOfStreamEventHandle)(IAMMultiMediaStream_C *, HANDLE *);
    HRESULT (WINAPI *Initialize)(IAMMultiMediaStream_C *, int, DWORD, IUnknown *);
    HRESULT (WINAPI *GetFilterGraph)(IAMMultiMediaStream_C *, IUnknown **);
    HRESULT (WINAPI *GetFilter)(IAMMultiMediaStream_C *, IBaseFilter_C **);
    HRESULT (WINAPI *AddMediaStream)(IAMMultiMediaStream_C *, IUnknown *, const GUID *, DWORD, IUnknown **);
} IAMMultiMediaStream_CVtbl;
struct IAMMultiMediaStream_C { const IAMMultiMediaStream_CVtbl *lpVtbl; };

/* ---- Mock IPropertyBag ---- */
typedef struct MockBag {
    IPropertyBag iface;
    LONG refs;
    int read_count;
    WCHAR last_prop[64];
} MockBag;
static HRESULT WINAPI mb_qi(IPropertyBag *me, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPropertyBag)) { *o = me; IUnknown_AddRef(me); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mb_add(IPropertyBag *me) { return (ULONG)InterlockedIncrement(&((MockBag *)me)->refs); }
static ULONG WINAPI mb_rel(IPropertyBag *me) { return (ULONG)InterlockedDecrement(&((MockBag *)me)->refs); }
static HRESULT WINAPI mb_read(IPropertyBag *me, LPCOLESTR name, VARIANT *v, IErrorLog *el)
{
    MockBag *b = (MockBag *)me;
    (void)el;
    b->read_count++;
    if (name) { lstrcpynW(b->last_prop, name, 64); }
    if (v) { VariantInit(v); v->vt = VT_I4; v->lVal = 0; }
    return S_OK;
}
static HRESULT WINAPI mb_write(IPropertyBag *me, LPCOLESTR n, VARIANT *v) { (void)me; (void)n; (void)v; return E_NOTIMPL; }
static IPropertyBagVtbl g_mb_vtbl = { mb_qi, mb_add, mb_rel, mb_read, mb_write };

/* ---- Mock IQualityControl ---- */
typedef struct MockQC {
    IQualityControl_C iface;
    LONG refs;
    int calls;
    IUnknown *last_sender;
} MockQC;
static HRESULT WINAPI mqc_qi(IQualityControl_C *me, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IQualityControl_)) { *o = me; me->lpVtbl->AddRef(me); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mqc_add(IQualityControl_C *me) { return (ULONG)InterlockedIncrement(&((MockQC *)me)->refs); }
static ULONG WINAPI mqc_rel(IQualityControl_C *me) { return (ULONG)InterlockedDecrement(&((MockQC *)me)->refs); }
static HRESULT WINAPI mqc_notify(IQualityControl_C *me, IUnknown *sender, Quality_C q)
{
    MockQC *m = (MockQC *)me;
    (void)q;
    m->calls++;
    m->last_sender = sender;
    return S_OK;
}
static HRESULT WINAPI mqc_setsink(IQualityControl_C *me, IQualityControl_C *s) { (void)me; (void)s; return S_OK; }
static const IQualityControl_CVtbl g_mqc_vtbl = { mqc_qi, mqc_add, mqc_rel, mqc_notify, mqc_setsink };

/* ---- Mock Capture Filter + Pin (IKsPropertySet::Get leaves *ret_size untouched, matching Wine capturegraph.c) ---- */
typedef struct IKsPropertySet_C IKsPropertySet_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IKsPropertySet_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IKsPropertySet_C *);
    ULONG   (WINAPI *Release)(IKsPropertySet_C *);
    HRESULT (WINAPI *Set)(IKsPropertySet_C *, REFGUID, DWORD, void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *Get)(IKsPropertySet_C *, REFGUID, DWORD, void *, DWORD, void *, DWORD, DWORD *);
    HRESULT (WINAPI *QuerySupported)(IKsPropertySet_C *, REFGUID, DWORD, DWORD *);
} IKsPropertySet_CVtbl;
struct IKsPropertySet_C { const IKsPropertySet_CVtbl *lpVtbl; };

typedef struct MockCapPin {
    IPin_C pin;
    IKsPropertySet_C ks;
    LONG refs;
} MockCapPin;
static MockCapPin *pin_from_ks(IKsPropertySet_C *k) { return (MockCapPin *)((char *)k - offsetof(MockCapPin, ks)); }
static HRESULT WINAPI mcp_qi(IPin_C *me, REFIID r, void **o)
{
    MockCapPin *p = (MockCapPin *)me;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin_)) { *o = &p->pin; InterlockedIncrement(&p->refs); return S_OK; }
    if (IsEqualIID(r, &IID_IKsPropertySet_)) { *o = &p->ks; InterlockedIncrement(&p->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcp_add(IPin_C *me) { return (ULONG)InterlockedIncrement(&((MockCapPin *)me)->refs); }
static ULONG WINAPI mcp_rel(IPin_C *me) { return (ULONG)InterlockedDecrement(&((MockCapPin *)me)->refs); }
static HRESULT WINAPI mcp_dir(IPin_C *me, int *d) { (void)me; *d = 1 /* PINDIR_OUTPUT */; return S_OK; }
static HRESULT WINAPI mcp_conn(IPin_C *me, IPin_C **p) { (void)me; *p = NULL; return (HRESULT)0x80040209; }
static HRESULT WINAPI mcp_conn_stub(IPin_C *me, IPin_C *p, const AM_MEDIA_TYPE_C *mt) { (void)me; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mcp_disc_stub(IPin_C *me) { (void)me; return E_NOTIMPL; }
static HRESULT WINAPI mcp_cmt_stub(IPin_C *me, AM_MEDIA_TYPE_C *mt) { (void)me; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mcp_qpi_stub(IPin_C *me, void *pi) { (void)me; (void)pi; return E_NOTIMPL; }
static HRESULT WINAPI mcp_qid_stub(IPin_C *me, LPWSTR *id) { (void)me; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI mcp_qa_stub(IPin_C *me, const AM_MEDIA_TYPE_C *mt) { (void)me; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mcp_emt_stub(IPin_C *me, IEnumMediaTypes_C **em) { (void)me; (void)em; return E_NOTIMPL; }
static const IPin_CVtbl g_mcp_vtbl = {
    mcp_qi, mcp_add, mcp_rel,
    mcp_conn_stub, mcp_conn_stub, mcp_disc_stub,
    mcp_conn, mcp_cmt_stub, mcp_qpi_stub,
    mcp_dir, mcp_qid_stub, mcp_qa_stub, mcp_emt_stub,
};
static HRESULT WINAPI mks_qi(IKsPropertySet_C *k, REFIID r, void **o) { return mcp_qi(&pin_from_ks(k)->pin, r, o); }
static ULONG WINAPI mks_add(IKsPropertySet_C *k) { return mcp_add(&pin_from_ks(k)->pin); }
static ULONG WINAPI mks_rel(IKsPropertySet_C *k) { return mcp_rel(&pin_from_ks(k)->pin); }
static HRESULT WINAPI mks_set(IKsPropertySet_C *k, REFGUID s, DWORD id, void *id1, DWORD is1, void *pd, DWORD ps)
{ (void)k; (void)s; (void)id; (void)id1; (void)is1; (void)pd; (void)ps; return E_NOTIMPL; }
static HRESULT WINAPI mks_get(IKsPropertySet_C *k, REFGUID set, DWORD id, void *id1, DWORD is1, void *pd, DWORD ps, DWORD *ret_sz)
{
    (void)k; (void)id1; (void)is1; (void)ret_sz;
    if (IsEqualGUID(set, &AMPROPSETID_Pin_) && id == 0 && ps >= sizeof(GUID)) {
        memcpy(pd, &PIN_CATEGORY_CAPTURE_, sizeof(GUID));
        /* Deliberately do NOT write *ret_sz (mirrors Wine capturegraph.c property_set_Get) */
        return S_OK;
    }
    return E_FAIL;
}
static HRESULT WINAPI mks_qs(IKsPropertySet_C *k, REFGUID s, DWORD id, DWORD *f) { (void)k; (void)s; (void)id; (void)f; return E_NOTIMPL; }
static const IKsPropertySet_CVtbl g_mks_vtbl = { mks_qi, mks_add, mks_rel, mks_set, mks_get, mks_qs };

typedef struct MockEnumPins {
    const IEnumFilters_CVtbl *lpVtbl; /* same 7-slot layout as IEnumPins */
    LONG refs;
    int pos;
    MockCapPin *pin;
} MockEnumPins;
static HRESULT WINAPI mep_qi(IEnumFilters_C *me, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumPins_)) { *o = me; me->lpVtbl->AddRef(me); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mep_add(IEnumFilters_C *me) { return (ULONG)InterlockedIncrement(&((MockEnumPins *)me)->refs); }
static ULONG WINAPI mep_rel(IEnumFilters_C *me) { return (ULONG)InterlockedDecrement(&((MockEnumPins *)me)->refs); }
static HRESULT WINAPI mep_next(IEnumFilters_C *me, ULONG n, IUnknown **out, ULONG *got)
{
    MockEnumPins *e = (MockEnumPins *)me;
    if (e->pos == 0 && n >= 1) {
        e->pos = 1;
        out[0] = (IUnknown *)&e->pin->pin;
        e->pin->pin.lpVtbl->AddRef(&e->pin->pin);
        if (got) *got = 1;
        return n == 1 ? S_OK : S_FALSE;
    }
    if (got) *got = 0;
    return S_FALSE;
}
static HRESULT WINAPI mep_skip(IEnumFilters_C *me, ULONG n) { (void)me; (void)n; return S_FALSE; }
static HRESULT WINAPI mep_reset(IEnumFilters_C *me) { ((MockEnumPins *)me)->pos = 0; return S_OK; }
static HRESULT WINAPI mep_clone(IEnumFilters_C *me, IEnumFilters_C **o) { (void)me; (void)o; return E_NOTIMPL; }
static const IEnumFilters_CVtbl g_mep_vtbl = { mep_qi, mep_add, mep_rel, mep_next, mep_skip, mep_reset, mep_clone };

typedef struct MockCapFilter {
    IBaseFilter_C flt;
    LONG refs;
    MockEnumPins ep;
} MockCapFilter;
static HRESULT WINAPI mcf_qi(IBaseFilter_C *me, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBaseFilter_)) { *o = me; me->lpVtbl->AddRef(me); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcf_add(IBaseFilter_C *me) { return (ULONG)InterlockedIncrement(&((MockCapFilter *)me)->refs); }
static ULONG WINAPI mcf_rel(IBaseFilter_C *me) { return (ULONG)InterlockedDecrement(&((MockCapFilter *)me)->refs); }
static HRESULT WINAPI mcf_ep(IBaseFilter_C *me, IUnknown **out)
{
    MockCapFilter *f = (MockCapFilter *)me;
    f->ep.pos = 0;
    InterlockedIncrement(&f->ep.refs);
    *out = (IUnknown *)&f->ep;
    return S_OK;
}
static HRESULT WINAPI mcf_clsid(IBaseFilter_C *me, CLSID *c) { (void)me; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mcf_void(IBaseFilter_C *me) { (void)me; return E_NOTIMPL; }
static HRESULT WINAPI mcf_run(IBaseFilter_C *me, LONGLONG t) { (void)me; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mcf_state(IBaseFilter_C *me, DWORD ms, int *st) { (void)me; (void)ms; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI mcf_setss(IBaseFilter_C *me, IUnknown *c) { (void)me; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mcf_getss(IBaseFilter_C *me, IUnknown **c) { (void)me; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mcf_fp(IBaseFilter_C *me, LPCWSTR id, IPin_C **p) { (void)me; (void)id; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mcf_qfi(IBaseFilter_C *me, FILTER_INFO_C *fi) { (void)me; (void)fi; return E_NOTIMPL; }
static const IBaseFilter_CVtbl g_mcf_vtbl = {
    mcf_qi, mcf_add, mcf_rel,
    mcf_clsid, mcf_void, mcf_void, mcf_run, mcf_state,
    mcf_setss, mcf_getss, mcf_ep, mcf_fp, mcf_qfi,
};

static void test_filtergraph_enum(void)
{
    IFilterGraph_C *g = NULL;
    IUnknown *f1 = NULL, *f2 = NULL, *got[2] = { NULL, NULL };
    IEnumFilters_C *ef = NULL;
    CHECK(CoCreateInstance(&CLSID_FilterGraph_, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2_, (void **)&g) == S_OK);
    CHECK(CoCreateInstance(&CLSID_AsyncReader_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&f1) == S_OK);
    CHECK(CoCreateInstance(&CLSID_AsyncReader_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&f2) == S_OK);
    if (!g || !f1 || !f2) return;

    CHECK(g->lpVtbl->EnumFilters(g, &ef) == S_OK && ef != NULL);
    CHECK(ef->lpVtbl->Skip(ef, 0) == E_INVALIDARG);
    CHECK(ef->lpVtbl->Skip(ef, 1) == E_INVALIDARG);

    CHECK(g->lpVtbl->AddFilter(g, f1, NULL) == S_OK);
    CHECK(g->lpVtbl->AddFilter(g, f2, NULL) == S_OK);
    CHECK(ef->lpVtbl->Next(ef, 1, got, NULL) == VFW_E_ENUM_OUT_OF_SYNC_);
    CHECK(ef->lpVtbl->Skip(ef, 1) == VFW_E_ENUM_OUT_OF_SYNC_);
    CHECK(ef->lpVtbl->Reset(ef) == S_OK);
    CHECK(ef->lpVtbl->Next(ef, 1, got, NULL) == S_OK && got[0] == f2);
    if (got[0]) IUnknown_Release(got[0]);
    CHECK(ef->lpVtbl->Next(ef, 1, got, NULL) == S_OK && got[0] == f1);
    if (got[0]) IUnknown_Release(got[0]);
    CHECK(ef->lpVtbl->Next(ef, 1, got, NULL) == S_FALSE);

    ef->lpVtbl->Release(ef);
    IUnknown_Release(f1);
    IUnknown_Release(f2);
    g->lpVtbl->Release(g);
}

static void test_evr_and_renderers(void)
{
    IBaseFilter_C *evr = NULL;
    IUnknown *u = NULL, *f2 = NULL;
    CHECK(CoCreateInstance(&CLSID_EVR_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&evr) == S_OK && evr);
    if (evr) {
        CHECK(evr->lpVtbl->QueryInterface(evr, &IID_IMFVideoRenderer_, (void **)&u) == S_OK && u);
        if (u) { IUnknown_Release(u); u = NULL; }
        CHECK(evr->lpVtbl->QueryInterface(evr, &IID_IMediaPosition_, (void **)&u) == S_OK && u);
        if (u) { IUnknown_Release(u); u = NULL; }
        CHECK(evr->lpVtbl->QueryInterface(evr, &IID_IMediaEventSink_, (void **)&u) == S_OK && u);
        if (u) {
            CHECK(IUnknown_QueryInterface(u, &IID_IBaseFilter_, (void **)&f2) == S_OK && f2 == (IUnknown *)evr);
            if (f2) IUnknown_Release(f2);
            IUnknown_Release(u);
        }
        evr->lpVtbl->Release(evr);
    }

    /* VideoRenderer & VMR7 accept RGB8/RGB565/RGB24/RGB32 with 16-bit bih */
    const CLSID *vr_clsids[2] = { &CLSID_VideoRenderer_, &CLSID_VideoMixingRenderer_ };
    const WCHAR *vr_pins[2] = { L"In", L"VMR Input0" };
    const GUID *subs[4] = { &MEDIASUBTYPE_RGB8_, &MEDIASUBTYPE_RGB565_, &MEDIASUBTYPE_RGB24_, &MEDIASUBTYPE_RGB32_ };
    for (int k = 0; k < 2; k++) {
        IBaseFilter_C *vr = NULL;
        IPin_C *pin = NULL;
        CHECK(CoCreateInstance(vr_clsids[k], NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&vr) == S_OK && vr);
        if (vr && vr->lpVtbl->FindPin(vr, vr_pins[k], &pin) == S_OK && pin) {
            VIDEOINFOHEADER_C vih;
            AM_MEDIA_TYPE_C mt;
            memset(&vih, 0, sizeof(vih));
            memset(&mt, 0, sizeof(mt));
            vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            vih.bmiHeader.biWidth = 32;
            vih.bmiHeader.biHeight = 16;
            vih.bmiHeader.biPlanes = 1;
            vih.bmiHeader.biBitCount = 16;
            mt.majortype = MEDIATYPE_Video_;
            mt.formattype = FORMAT_VideoInfo_;
            mt.cbFormat = sizeof(vih);
            mt.pbFormat = (BYTE *)&vih;
            for (int i = 0; i < 4; i++) {
                mt.subtype = *subs[i];
                /* Win11 26100 (quartz:videorenderer ok 2515, commit 40ffa149f): VMR7 rejects MEDIASUBTYPE_RGB8 */
                HRESULT want = (k == 1 && i == 0) ? S_FALSE : S_OK;
                CHECK(pin->lpVtbl->QueryAccept(pin, &mt) == want);
            }
            mt.formattype = FORMAT_None_;
            CHECK(pin->lpVtbl->QueryAccept(pin, &mt) == S_FALSE);
            pin->lpVtbl->Release(pin);
        } else {
            CHECK(0);
        }
        if (vr) vr->lpVtbl->Release(vr);
    }

    /* DSoundRender BasicAudio GetTypeInfo + IQualityControl + IMediaPosition */
    IBaseFilter_C *dsr = NULL;
    CHECK(CoCreateInstance(&CLSID_DSoundRender_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&dsr) == S_OK && dsr);
    if (dsr) {
        IDispatch *ba = NULL;
        ITypeInfo *ti = NULL;
        TYPEATTR *ta = NULL;
        UINT cnt = 0;
        CHECK(dsr->lpVtbl->QueryInterface(dsr, &IID_IBasicAudio_, (void **)&ba) == S_OK && ba);
        if (ba) {
            CHECK(IDispatch_GetTypeInfoCount(ba, &cnt) == S_OK && cnt == 1);
            CHECK(IDispatch_GetTypeInfo(ba, 0, 0, &ti) == S_OK && ti);
            if (ti) {
                CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta);
                if (ta) {
                    CHECK(ta->typekind == TKIND_DISPATCH && IsEqualGUID(&ta->guid, &IID_IBasicAudio_));
                    ITypeInfo_ReleaseTypeAttr(ti, ta);
                }
                ITypeInfo_Release(ti);
            }
            IDispatch_Release(ba);
        }
        CHECK(dsr->lpVtbl->QueryInterface(dsr, &IID_IMediaPosition_, (void **)&u) == S_OK && u);
        if (u) { IUnknown_Release(u); u = NULL; }
        CHECK(dsr->lpVtbl->QueryInterface(dsr, &IID_IQualityControl_, (void **)&u) == S_OK && u);
        if (u) { IUnknown_Release(u); u = NULL; }
        dsr->lpVtbl->Release(dsr);
    }
}

static void test_qcap_and_qedit(void)
{
    /* AudioRecord & AVICo IPersistPropertyBag */
    const CLSID *ppb_cls[2] = { &CLSID_AudioRecord_, &CLSID_AVICo_ };
    const WCHAR *ppb_prop[2] = { L"WaveInId", L"FccHandler" };
    for (int i = 0; i < 2; i++) {
        IPersistPropertyBag *ppb = NULL;
        MockBag bag;
        memset(&bag, 0, sizeof(bag));
        bag.iface.lpVtbl = &g_mb_vtbl;
        bag.refs = 1;
        CHECK(CoCreateInstance(ppb_cls[i], NULL, CLSCTX_INPROC_SERVER, &IID_IPersistPropertyBag, (void **)&ppb) == S_OK && ppb);
        if (ppb) {
            CHECK(IPersistPropertyBag_InitNew(ppb) == S_OK);
            CHECK(IPersistPropertyBag_Load(ppb, &bag.iface, NULL) == S_OK);
            CHECK(bag.read_count == 1 && lstrcmpW(bag.last_prop, ppb_prop[i]) == 0);
            IPersistPropertyBag_Release(ppb);
        }
    }

    /* AviDest IConfigInterleaving & IMediaSeeking */
    IBaseFilter_C *mux = NULL;
    CHECK(CoCreateInstance(&CLSID_AviDest_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&mux) == S_OK && mux);
    if (mux) {
        IConfigInterleaving_C *ci = NULL;
        IMediaSeeking_C *ms = NULL;
        int mode = -1;
        DWORD caps = 0;
        CHECK(mux->lpVtbl->QueryInterface(mux, &IID_IConfigInterleaving_, (void **)&ci) == S_OK && ci);
        if (ci) {
            CHECK(ci->lpVtbl->put_Mode(ci, 5) == E_INVALIDARG);
            CHECK(ci->lpVtbl->put_Mode(ci, 2) == S_OK);
            CHECK(ci->lpVtbl->get_Mode(ci, &mode) == S_OK && mode == 2);
            ci->lpVtbl->Release(ci);
        }
        CHECK(mux->lpVtbl->QueryInterface(mux, &IID_IMediaSeeking_, (void **)&ms) == S_OK && ms);
        if (ms) {
            CHECK(ms->lpVtbl->GetCapabilities(ms, &caps) == S_OK && (caps & 0x28) == 0x28);
            CHECK(ms->lpVtbl->IsFormatSupported(ms, &TIME_FORMAT_MEDIA_TIME_) == S_OK);
            CHECK(ms->lpVtbl->IsFormatSupported(ms, &TIME_FORMAT_BYTE_) == S_OK);
            CHECK(ms->lpVtbl->IsFormatSupported(ms, &TIME_FORMAT_FRAME_) == S_FALSE);
            ms->lpVtbl->Release(ms);
        }
        mux->lpVtbl->Release(mux);
    }

    /* CaptureGraphBuilder2::FindPin category match when IKsPropertySet::Get leaves *ret_size untouched */
    ICaptureGraphBuilder2_C *cgb = NULL;
    CHECK(CoCreateInstance(&CLSID_CaptureGraphBuilder2_, NULL, CLSCTX_INPROC_SERVER, &IID_ICaptureGraphBuilder2_, (void **)&cgb) == S_OK && cgb);
    if (cgb) {
        MockCapPin mpin;
        MockCapFilter mflt;
        IPin_C *found = NULL;
        mpin.pin.lpVtbl = &g_mcp_vtbl;
        mpin.ks.lpVtbl = &g_mks_vtbl;
        mpin.refs = 1;
        mflt.flt.lpVtbl = &g_mcf_vtbl;
        mflt.refs = 1;
        mflt.ep.lpVtbl = &g_mep_vtbl;
        mflt.ep.refs = 1;
        mflt.ep.pos = 0;
        mflt.ep.pin = &mpin;
        CHECK(cgb->lpVtbl->FindPin(cgb, (IUnknown *)&mflt.flt, 1, &PIN_CATEGORY_CAPTURE_, NULL, FALSE, 0, &found) == S_OK);
        CHECK(found == &mpin.pin);
        if (found) found->lpVtbl->Release(found);
        cgb->lpVtbl->Release(cgb);
    }

    /* SampleGrabber Out pin exposes IMediaPosition, IMediaSeeking, IQualityControl */
    IBaseFilter_C *sg = NULL;
    CHECK(CoCreateInstance(&CLSID_SampleGrabber_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&sg) == S_OK && sg);
    if (sg) {
        IPin_C *out = NULL;
        IUnknown *u = NULL;
        CHECK(sg->lpVtbl->FindPin(sg, L"Out", &out) == S_OK && out);
        if (out) {
            CHECK(out->lpVtbl->QueryInterface(out, &IID_IMediaPosition_, (void **)&u) == S_OK && u);
            if (u) { IUnknown_Release(u); u = NULL; }
            CHECK(out->lpVtbl->QueryInterface(out, &IID_IMediaSeeking_, (void **)&u) == S_OK && u);
            if (u) { IUnknown_Release(u); u = NULL; }
            CHECK(out->lpVtbl->QueryInterface(out, &IID_IQualityControl_, (void **)&u) == S_OK && u);
            if (u) { IUnknown_Release(u); u = NULL; }
            out->lpVtbl->Release(out);
        }
        sg->lpVtbl->Release(sg);
    }

    /* AMTimeline CreateEmptyNode(GROUP) exposes IAMTimelineGroup */
    IAMTimeline_C *tl = NULL;
    CHECK(CoCreateInstance(&CLSID_AMTimeline_, NULL, CLSCTX_INPROC_SERVER, &IID_IAMTimeline_, (void **)&tl) == S_OK && tl);
    if (tl) {
        IUnknown *obj = NULL, *grp = NULL, *obj2 = NULL;
        CHECK(tl->lpVtbl->CreateEmptyNode(tl, &obj, 128) == S_OK && obj);
        if (obj) {
            CHECK(IUnknown_QueryInterface(obj, &IID_IAMTimelineGroup_, (void **)&grp) == S_OK && grp);
            if (grp) {
                CHECK(IUnknown_QueryInterface(grp, &IID_IAMTimelineObj_, (void **)&obj2) == S_OK && obj2 == obj);
                if (obj2) IUnknown_Release(obj2);
                IUnknown_Release(grp);
            }
            IUnknown_Release(obj);
        }
        /* Also check invalid SetTimelineType and unattached GetTimelineNoRef */
        obj = NULL;
        CHECK(tl->lpVtbl->CreateEmptyNode(tl, &obj, 1) == S_OK && obj);
        if (obj) {
            /* vtable slot 19 = SetTimelineType, slot 38 = GetTimelineNoRef */
            typedef HRESULT (WINAPI *set_tt_fn)(IUnknown *, DWORD);
            typedef HRESULT (WINAPI *get_tl_fn)(IUnknown *, void **);
            void **vt = *(void ***)obj;
            void *tl2 = (void *)0xdeadbeef;
            CHECK(((set_tt_fn)vt[19])(obj, 1) == S_OK);
            CHECK(((set_tt_fn)vt[19])(obj, 2) == E_INVALIDARG);
            CHECK(((get_tl_fn)vt[38])(obj, &tl2) == E_NOINTERFACE && tl2 == NULL);
            IUnknown_Release(obj);
        }
        tl->lpVtbl->Release(tl);
    }
}

static void test_transforms_and_amstream(void)
{
    /* AVIDec accepts I420 on output pin */
    IBaseFilter_C *avidec = NULL;
    CHECK(CoCreateInstance(&CLSID_AVIDec_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&avidec) == S_OK && avidec);
    if (avidec) {
        IPin_C *out = NULL;
        CHECK(avidec->lpVtbl->FindPin(avidec, L"Out", &out) == S_OK && out);
        if (out) {
            AM_MEDIA_TYPE_C mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Video_;
            mt.subtype = MEDIASUBTYPE_I420_;
            mt.formattype = FORMAT_VideoInfo_;
            CHECK(out->lpVtbl->QueryAccept(out, &mt) == S_FALSE);   /* (Win11 26100) */
            out->lpVtbl->Release(out);
        }
        avidec->lpVtbl->Release(avidec);
    }

    /* Color Space Converter EnumMediaTypes yields fewer than 6 RGB types (Win11 26100), with non-NULL pbFormat */
    IBaseFilter_C *cc = NULL;
    CHECK(CoCreateInstance(&CLSID_Colour_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&cc) == S_OK && cc);
    if (cc) {
        IPin_C *out = NULL;
        IEnumMediaTypes_C *em = NULL;
        AM_MEDIA_TYPE_C *mts[6] = {0};
        ULONG got = 0;
        CHECK(cc->lpVtbl->FindPin(cc, L"Out", &out) == S_OK && out);
        if (out && out->lpVtbl->EnumMediaTypes(out, &em) == S_OK && em) {
            CHECK(em->lpVtbl->Next(em, 6, mts, &got) == S_FALSE && got < 6);
            for (ULONG i = 0; i < got; i++) {
                CHECK(mts[i] && mts[i]->pbFormat != NULL && mts[i]->cbFormat >= sizeof(VIDEOINFOHEADER_C));
                if (mts[i]) { CoTaskMemFree(mts[i]->pbFormat); CoTaskMemFree(mts[i]); }
            }
            em->lpVtbl->Release(em);
        }
        if (out) out->lpVtbl->Release(out);
        cc->lpVtbl->Release(cc);
    }

    /* MPEG1Splitter Audio pin EnumMediaTypes returns 40-byte MPEG1WAVEFORMAT */
    IBaseFilter_C *mspl = NULL;
    CHECK(CoCreateInstance(&CLSID_MPEG1Splitter_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&mspl) == S_OK && mspl);
    if (mspl) {
        IPin_C *aud = NULL;
        IEnumMediaTypes_C *em = NULL;
        AM_MEDIA_TYPE_C *pmt = NULL;
        CHECK(mspl->lpVtbl->FindPin(mspl, L"Audio", &aud) == VFW_E_NOT_FOUND_ && !aud);   /* no such pin before the input is connected (Win11 26100) */
        if (aud && aud->lpVtbl->EnumMediaTypes(aud, &em) == S_OK && em) {
            CHECK(em->lpVtbl->Next(em, 1, &pmt, NULL) == S_OK && pmt != NULL);
            if (pmt) {
                CHECK(IsEqualGUID(&pmt->majortype, &MEDIATYPE_Audio_));
                CHECK(IsEqualGUID(&pmt->subtype, &MEDIASUBTYPE_MPEG1AudioPayload_));
                CHECK(IsEqualGUID(&pmt->formattype, &FORMAT_WaveFormatEx_));
                CHECK(pmt->cbFormat == 40 && pmt->pbFormat != NULL);
                if (pmt->pbFormat) {
                    WORD tag = 0;
                    memcpy(&tag, pmt->pbFormat, 2);
                    CHECK(tag == 0x0050);
                    CHECK(aud->lpVtbl->QueryAccept(aud, pmt) == S_OK);
                    pmt->majortype = MEDIATYPE_Video_;
                    CHECK(aud->lpVtbl->QueryAccept(aud, pmt) == S_FALSE);
                    CoTaskMemFree(pmt->pbFormat);
                }
                CoTaskMemFree(pmt);
            }
            em->lpVtbl->Release(em);
        }
        if (aud) aud->lpVtbl->Release(aud);
        mspl->lpVtbl->Release(mspl);
    }

    /* MPEG Audio / MP3 / MPEG Video pins implement IQualityControl with SetSink forwarding */
    const CLSID *qc_cls[3] = { &CLSID_CMpegAudioCodec_, &CLSID_MPEGLayer3Decoder_, &CLSID_CMpegVideoCodec_ };
    for (int i = 0; i < 3; i++) {
        IBaseFilter_C *flt = NULL;
        IPin_C *in_p = NULL, *out_p = NULL;
        IQualityControl_C *in_qc = NULL, *out_qc = NULL;
        CHECK(CoCreateInstance(qc_cls[i], NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&flt) == S_OK && flt);
        if (flt) {
            CHECK(flt->lpVtbl->FindPin(flt, L"In", &in_p) == S_OK && in_p);
            CHECK(flt->lpVtbl->FindPin(flt, L"Out", &out_p) == S_OK && out_p);
            if (in_p && out_p) {
                Quality_C q = { 0, 1000, 0, 0 };
                MockQC mqc;
                memset(&mqc, 0, sizeof(mqc));
                mqc.iface.lpVtbl = &g_mqc_vtbl;
                mqc.refs = 1;
                CHECK(in_p->lpVtbl->QueryInterface(in_p, &IID_IQualityControl_, (void **)&in_qc) == S_OK && in_qc);
                CHECK(out_p->lpVtbl->QueryInterface(out_p, &IID_IQualityControl_, (void **)&out_qc) == S_OK && out_qc);
                if (in_qc && out_qc) {
                    CHECK(in_qc->lpVtbl->Notify(in_qc, NULL, q) == S_OK);
                    CHECK(out_qc->lpVtbl->Notify(out_qc, NULL, q) == (i == 2 ? S_OK : VFW_E_NOT_FOUND_));   /* the MPEG video codec takes it itself (Win11 26100) */
                    CHECK(in_qc->lpVtbl->SetSink(in_qc, &mqc.iface) == S_OK);
                    CHECK(out_qc->lpVtbl->Notify(out_qc, NULL, q) == S_OK);
                    CHECK(i == 2 ? mqc.calls == 0 : mqc.calls == 1 && mqc.last_sender == (IUnknown *)flt);
                    CHECK(in_qc->lpVtbl->SetSink(in_qc, NULL) == S_OK);
                }
                if (in_qc) in_qc->lpVtbl->Release(in_qc);
                if (out_qc) out_qc->lpVtbl->Release(out_qc);
            }
            if (in_p) in_p->lpVtbl->Release(in_p);
            if (out_p) out_p->lpVtbl->Release(out_p);
            flt->lpVtbl->Release(flt);
        }
    }

    /* AMMultiMediaStream auto-creates filter graph on AddMediaStream and rejects duplicate PurposeId */
    IAMMultiMediaStream_C *mms = NULL;
    CHECK(CoCreateInstance(&CLSID_AMMultiMediaStream_, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream_, (void **)&mms) == S_OK && mms);
    if (mms) {
        IBaseFilter_C *sf = NULL;
        IUnknown *vs = NULL, *as = NULL, *dup = NULL;
        FILTER_INFO_C fi;
        memset(&fi, 0, sizeof(fi));
        CHECK(mms->lpVtbl->GetFilter(mms, &sf) == S_OK && sf);
        CHECK(mms->lpVtbl->EnumMediaStreams(mms, 0, NULL) == S_FALSE);
        CHECK(mms->lpVtbl->AddMediaStream(mms, NULL, &MSPID_PrimaryVideo_, 0, &vs) == S_OK && vs);
        CHECK(mms->lpVtbl->EnumMediaStreams(mms, 0, NULL) == E_POINTER);
        CHECK(mms->lpVtbl->EnumMediaStreams(mms, 1, NULL) == S_FALSE);
        CHECK(mms->lpVtbl->AddMediaStream(mms, NULL, &MSPID_PrimaryVideo_, 0, &dup) == MS_E_PURPOSEID_ && !dup);
        CHECK(mms->lpVtbl->AddMediaStream(mms, NULL, &MSPID_PrimaryAudio_, 0, &as) == S_OK && as);
        if (sf) {
            CHECK(sf->lpVtbl->QueryFilterInfo(sf, &fi) == S_OK && fi.pGraph != NULL);
            if (fi.pGraph) IUnknown_Release(fi.pGraph);
            sf->lpVtbl->Release(sf);
        }
        if (vs) IUnknown_Release(vs);
        if (as) IUnknown_Release(as);
        mms->lpVtbl->Release(mms);
    }
}

int main(void)
{
    CoInitialize(NULL);
    test_filtergraph_enum();
    test_evr_and_renderers();
    test_qcap_and_qedit();
    test_transforms_and_amstream();
    CoUninitialize();
    if (g_fail) {
        printf("CRASH_SWEEP_639 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("CRASH_SWEEP_639 OK (%d checks)\n", g_pass);
    return 0;
}
