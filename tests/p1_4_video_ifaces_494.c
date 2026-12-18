/*
 * Comprehensive tests for ALL 55 remaining P1-4 video COM interfaces:
 *   - 2 DXVA2 interfaces: IDirectXVideoDecoder, IDirectXVideoProcessor
 *   - 53 Media Foundation interfaces:
 *       Work queues & topology (9), Timed Text (10), MSE & EME (9),
 *       MediaEngine / SourceReader / MediaSource / ByteStream / Sink /
 *       VideoProcessor / Quality / Metadata / Clock / AllocatorNotify (25).
 *
 * Verifies QueryInterface, exact vtable dispatch on x86_64 and i386,
 * stateful method round-trips, guest callback notifications, pointer probing,
 * and clean COM refcount teardown.
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mfmediaengine.h>
#include <evr.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
/* a stack callback: the work queue drops its last reference after Invoke returns, so wait before leaving scope */
static void wait_refs1(LONG *refs) { for (int i = 0; i < 10000 && InterlockedCompareExchange(refs, 0, 0) > 1; i++) Sleep(1); }
#define CHECKHR(expr, want) do { HRESULT _hr = (expr); if (_hr != (want)) { printf("FAIL line %d: %s = 0x%08lx (want 0x%08lx)\n", __LINE__, #expr, (unsigned long)_hr, (unsigned long)(want)); fails++; } } while (0)

/* ---- Service & CLSID GUIDs ---- */
DEFINE_GUID(T_CLSID_MFMediaEngineClassFactory,  0xb44392da, 0x499b, 0x446b, 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5);
DEFINE_GUID(T_CLSID_VideoProcessorMFT,          0x88753b26, 0x5b24, 0x49bd, 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82);
DEFINE_GUID(T_CLSID_CResamplerMediaObject,      0xf447b69e, 0x1884, 0x4a7e, 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3);
DEFINE_GUID(T_MF_WORKQUEUE_SERVICES,            0x8e37d489, 0x41e0, 0x413a, 0x90, 0x68, 0x28, 0x7c, 0x88, 0x6d, 0x8d, 0xda);
DEFINE_GUID(T_MF_TOPONODE_ATTR_EDITOR_SVC,      0x65656e1a, 0x077f, 0x4472, 0x83, 0xef, 0x31, 0x6f, 0x11, 0xd5, 0x08, 0x7a);
DEFINE_GUID(T_MF_LOCAL_MFT_REG_SVC,             0xddf5cf9c, 0x4506, 0x45aa, 0xab, 0xf0, 0x6d, 0x5d, 0x94, 0xdd, 0x1b, 0x4a);
DEFINE_GUID(T_MF_METADATA_PROVIDER_SVC,         0xdb214084, 0x58a4, 0x4d2e, 0xb8, 0x4f, 0x6f, 0x75, 0x5b, 0x2f, 0x7a, 0x0d);
DEFINE_GUID(T_MR_AUDIO_POLICY_SVC,              0x911fd737, 0x6775, 0x4ab0, 0xa6, 0x14, 0x29, 0x78, 0x62, 0xfd, 0xac, 0x88);
DEFINE_GUID(T_MF_SESSION_QUALITY_MANAGER,       0x1e83d482, 0x1f1c, 0x4571, 0x84, 0x05, 0x88, 0xf4, 0xb2, 0x18, 0x1f, 0x73);
DEFINE_GUID(T_MR_VIDEO_RENDER_SVC,              0x1092a86c, 0xab1a, 0x459a, 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff);
DEFINE_GUID(T_MR_VIDEO_MIXER_SVC,               0x073cd2fc, 0x6cf4, 0x40b7, 0x88, 0x59, 0xe8, 0x95, 0x52, 0xc8, 0x41, 0xf8);

/* ---- IIDs for the 25 interfaces absent from MinGW headers ---- */
DEFINE_GUID(T_IID_IMFWorkQueueServices,         0x35fe1bb8, 0xa3a9, 0x40fe, 0xbb, 0xec, 0xeb, 0x56, 0x9c, 0x9c, 0xcc, 0xa3);
DEFINE_GUID(T_IID_IMFWorkQueueServicesEx,       0x96bf961b, 0x40fe, 0x42f1, 0xba, 0x9d, 0x32, 0x02, 0x38, 0xb4, 0x97, 0x00);
DEFINE_GUID(T_IID_IMFTopologyNodeAttributeEditor,0x676aa6dd,0x238a, 0x410d, 0xbb, 0x99, 0x65, 0x66, 0x8d, 0x01, 0x60, 0x5a);
DEFINE_GUID(T_IID_IMFMediaSourceTopologyProvider,0x0e1d6009,0xc9f3, 0x442d, 0x8c, 0x51, 0xa4, 0x2d, 0x2d, 0x49, 0x45, 0x2f);
DEFINE_GUID(T_IID_IMFRealTimeClient,            0x2347d60b, 0x3fb5, 0x480c, 0x88, 0x03, 0x8d, 0xf3, 0xad, 0xcd, 0x3e, 0xf0);
DEFINE_GUID(T_IID_IMFRealTimeClientEx,          0x03910848, 0xab16, 0x4611, 0xb1, 0x00, 0x17, 0xb8, 0x8a, 0xe2, 0xf2, 0x48);
DEFINE_GUID(T_IID_IMFLocalMFTRegistration,      0x149c4d73, 0xb4be, 0x4f8d, 0x8b, 0x87, 0x07, 0x9e, 0x92, 0x6b, 0x6a, 0xdd);
DEFINE_GUID(T_IID_IMFTimedText,                 0x1f2a94c9, 0xa3df, 0x430d, 0x9d, 0x0f, 0xac, 0xd8, 0x5d, 0xdc, 0x29, 0xaf);
DEFINE_GUID(T_IID_IMFTimedTextStyle,            0x09b2455d, 0xb834, 0x4f01, 0xa3, 0x47, 0x90, 0x52, 0xe2, 0x1c, 0x45, 0x0e);
DEFINE_GUID(T_IID_IMFTimedTextTrack,            0x8822c32d, 0x654e, 0x4233, 0xbf, 0x21, 0xd7, 0xf2, 0xe6, 0x7d, 0x30, 0xd4);
DEFINE_GUID(T_IID_IMFTimedTextTrackList,        0x23ff334c, 0x442c, 0x445f, 0xbc, 0xcc, 0xed, 0xc4, 0x38, 0xaa, 0x11, 0xe2);
DEFINE_GUID(T_IID_IMFTimedTextRegion,           0xc8d22afc, 0xbc47, 0x4bdf, 0x9b, 0x04, 0x78, 0x7e, 0x49, 0xce, 0x3f, 0x58);
DEFINE_GUID(T_IID_IMFTimedTextCue,              0x1e560447, 0x9a2b, 0x43e1, 0xa9, 0x4c, 0xb0, 0xaa, 0xab, 0xfb, 0xfb, 0xc9);
DEFINE_GUID(T_IID_IMFTimedTextCueList,          0xad128745, 0x211b, 0x40a0, 0x99, 0x81, 0xfe, 0x65, 0xf1, 0x66, 0xd0, 0xfd);
DEFINE_GUID(T_IID_IMFTimedTextNotify,           0xdf6b87b6, 0xce12, 0x45db, 0xab, 0xa7, 0x43, 0x2f, 0xe0, 0x54, 0xe5, 0x7d);
DEFINE_GUID(T_IID_IMFTimedTextFormattedText,    0xe13af3c1, 0x4d47, 0x4354, 0xb1, 0xf5, 0xe8, 0x3a, 0xe0, 0xec, 0xae, 0x60);
DEFINE_GUID(T_IID_IMFTimedTextBinary,           0x4ae3a412, 0x0545, 0x43c4, 0xbf, 0x6f, 0x6b, 0x97, 0xa5, 0xc6, 0xc4, 0x32);
DEFINE_GUID(T_IID_IMFByteStreamTimeSeek,        0x64976bfa, 0xfb61, 0x4041, 0x90, 0x69, 0x8c, 0x9a, 0x5f, 0x65, 0x9b, 0xeb);
DEFINE_GUID(T_IID_IMFByteStreamCacheControl,    0xf5042ea4, 0x7a96, 0x4a75, 0xaa, 0x7b, 0x2b, 0xe1, 0xef, 0x7f, 0x88, 0xd5);
DEFINE_GUID(T_IID_IMFStreamingSinkConfig,       0x9db7aa41, 0x3cc5, 0x40d4, 0x85, 0x09, 0x55, 0x58, 0x04, 0xad, 0x34, 0xcc);
DEFINE_GUID(T_IID_IMFAudioPolicy,               0xa0638c2b, 0x6465, 0x4395, 0x9a, 0xe7, 0xa3, 0x21, 0xa9, 0xfd, 0x28, 0x56);
DEFINE_GUID(T_IID_IMFQualityAdvise,             0xec15e2e9, 0xe36b, 0x4f7c, 0x87, 0x58, 0x77, 0xd4, 0x52, 0xef, 0x4c, 0xe7);
DEFINE_GUID(T_IID_IMFQualityAdvise2,            0xf3706f0d, 0x8ea2, 0x4886, 0x80, 0x00, 0x71, 0x55, 0xe9, 0xec, 0x2e, 0xae);
DEFINE_GUID(T_IID_IMFQualityAdviseLimits,       0xdfcd8e4d, 0x30b5, 0x4567, 0xac, 0xaa, 0x8e, 0xb5, 0xb7, 0x85, 0x3d, 0xc9);
DEFINE_GUID(T_IID_IMFClockConsumer,             0x6ef2a662, 0x47c0, 0x4666, 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c);

/* ---- Exact SDK C vtable structs for interfaces not in MinGW ---- */
typedef struct T_WorkQueueServicesEx T_WorkQueueServicesEx;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_WorkQueueServicesEx *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_WorkQueueServicesEx *);
    ULONG (STDMETHODCALLTYPE *Release)(T_WorkQueueServicesEx *);
    HRESULT (STDMETHODCALLTYPE *BeginRegisterTopologyWorkQueuesWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndRegisterTopologyWorkQueuesWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncResult *);
    HRESULT (STDMETHODCALLTYPE *BeginUnregisterTopologyWorkQueuesWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndUnregisterTopologyWorkQueuesWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncResult *);
    HRESULT (STDMETHODCALLTYPE *GetTopologyWorkQueueMMCSSClass)(T_WorkQueueServicesEx *, DWORD, LPWSTR, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetTopologyWorkQueueMMCSSTaskId)(T_WorkQueueServicesEx *, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *BeginRegisterPlatformWorkQueueWithMMCSS)(T_WorkQueueServicesEx *, DWORD, LPCWSTR, DWORD, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndRegisterPlatformWorkQueueWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncResult *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *BeginUnregisterPlatformWorkQueueWithMMCSS)(T_WorkQueueServicesEx *, DWORD, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndUnregisterPlatformWorkQueueWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncResult *);
    HRESULT (STDMETHODCALLTYPE *GetPlaftormWorkQueueMMCSSClass)(T_WorkQueueServicesEx *, DWORD, LPWSTR, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetPlatformWorkQueueMMCSSTaskId)(T_WorkQueueServicesEx *, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetTopologyWorkQueueMMCSSPriority)(T_WorkQueueServicesEx *, DWORD, LONG *);
    HRESULT (STDMETHODCALLTYPE *BeginRegisterPlatformWorkQueueWithMMCSSEx)(T_WorkQueueServicesEx *, DWORD, LPCWSTR, DWORD, LONG, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetPlatformWorkQueueMMCSSPriority)(T_WorkQueueServicesEx *, DWORD, LONG *);
} T_WorkQueueServicesExVtbl;
struct T_WorkQueueServicesEx { T_WorkQueueServicesExVtbl *lpVtbl; };

typedef struct {
    ULONGLONG NodeId;
    GUID guidAttributeKey;
    DWORD attrType;
    union { UINT32 u32; ULONGLONG u64; double d; };
} T_MFTOPONODE_ATTR_UPDATE;
typedef struct T_TopoNodeAttrEditor T_TopoNodeAttrEditor;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TopoNodeAttrEditor *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TopoNodeAttrEditor *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TopoNodeAttrEditor *);
    HRESULT (STDMETHODCALLTYPE *UpdateNodeAttributes)(T_TopoNodeAttrEditor *, ULONGLONG, DWORD, T_MFTOPONODE_ATTR_UPDATE *);
} T_TopoNodeAttrEditorVtbl;
struct T_TopoNodeAttrEditor { T_TopoNodeAttrEditorVtbl *lpVtbl; };

typedef struct T_SourceTopoProvider T_SourceTopoProvider;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_SourceTopoProvider *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_SourceTopoProvider *);
    ULONG (STDMETHODCALLTYPE *Release)(T_SourceTopoProvider *);
    HRESULT (STDMETHODCALLTYPE *GetMediaSourceTopology)(T_SourceTopoProvider *, IMFPresentationDescriptor *, IMFTopology **);
} T_SourceTopoProviderVtbl;
struct T_SourceTopoProvider { T_SourceTopoProviderVtbl *lpVtbl; };

typedef struct T_RealTimeClient T_RealTimeClient;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_RealTimeClient *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_RealTimeClient *);
    ULONG (STDMETHODCALLTYPE *Release)(T_RealTimeClient *);
    HRESULT (STDMETHODCALLTYPE *RegisterThreads)(T_RealTimeClient *, DWORD, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *UnregisterThreads)(T_RealTimeClient *);
    HRESULT (STDMETHODCALLTYPE *SetWorkQueue)(T_RealTimeClient *, DWORD);
} T_RealTimeClientVtbl;
struct T_RealTimeClient { T_RealTimeClientVtbl *lpVtbl; };

typedef struct T_RealTimeClientEx T_RealTimeClientEx;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_RealTimeClientEx *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_RealTimeClientEx *);
    ULONG (STDMETHODCALLTYPE *Release)(T_RealTimeClientEx *);
    HRESULT (STDMETHODCALLTYPE *RegisterThreadsEx)(T_RealTimeClientEx *, DWORD *, LPCWSTR, LONG);
    HRESULT (STDMETHODCALLTYPE *UnregisterThreads)(T_RealTimeClientEx *);
    HRESULT (STDMETHODCALLTYPE *SetWorkQueueEx)(T_RealTimeClientEx *, DWORD, LONG);
} T_RealTimeClientExVtbl;
struct T_RealTimeClientEx { T_RealTimeClientExVtbl *lpVtbl; };

typedef struct {
    CLSID clsid;
    GUID guidCategory;
    UINT32 uiFlags;
    LPCWSTR pszName;
    DWORD cInTypes;
    MFT_REGISTER_TYPE_INFO *pInTypes;
    DWORD cOutTypes;
    MFT_REGISTER_TYPE_INFO *pOutTypes;
} T_MFT_REG_INFO;
typedef struct T_LocalMftReg T_LocalMftReg;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_LocalMftReg *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_LocalMftReg *);
    ULONG (STDMETHODCALLTYPE *Release)(T_LocalMftReg *);
    HRESULT (STDMETHODCALLTYPE *RegisterMFTs)(T_LocalMftReg *, T_MFT_REG_INFO *, DWORD);
} T_LocalMftRegVtbl;
struct T_LocalMftReg { T_LocalMftRegVtbl *lpVtbl; };

/* TimedText C vtables */
typedef struct T_TTBinary T_TTBinary;
typedef struct T_TTStyle T_TTStyle;
typedef struct T_TTRegion T_TTRegion;
typedef struct T_TTFmtText T_TTFmtText;
typedef struct T_TTCue T_TTCue;
typedef struct T_TTCueList T_TTCueList;
typedef struct T_TTTrack T_TTTrack;
typedef struct T_TTTrackList T_TTTrackList;
typedef struct T_TTNotify T_TTNotify;
typedef struct T_TimedText T_TimedText;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTBinary *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTBinary *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTBinary *);
    HRESULT (STDMETHODCALLTYPE *GetData)(T_TTBinary *, const BYTE **, DWORD *);
} T_TTBinaryVtbl;
struct T_TTBinary { T_TTBinaryVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTStyle *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTStyle *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTStyle *);
    HRESULT (STDMETHODCALLTYPE *GetName)(T_TTStyle *, LPWSTR *);
    BOOL (STDMETHODCALLTYPE *IsExternal)(T_TTStyle *);
    HRESULT (STDMETHODCALLTYPE *GetFontFamily)(T_TTStyle *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetFontSize)(T_TTStyle *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetColor)(T_TTStyle *, MFARGB *);
    HRESULT (STDMETHODCALLTYPE *GetBackgroundColor)(T_TTStyle *, MFARGB *);
    HRESULT (STDMETHODCALLTYPE *GetShowBackgroundAlways)(T_TTStyle *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetFontStyle)(T_TTStyle *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetBold)(T_TTStyle *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetRightToLeft)(T_TTStyle *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetTextAlignment)(T_TTStyle *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetTextDecoration)(T_TTStyle *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetTextOutline)(T_TTStyle *, MFARGB *, double *, double *, DWORD *);
} T_TTStyleVtbl;
struct T_TTStyle { T_TTStyleVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTRegion *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTRegion *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTRegion *);
    HRESULT (STDMETHODCALLTYPE *GetName)(T_TTRegion *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetPosition)(T_TTRegion *, double *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetExtent)(T_TTRegion *, double *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetBackgroundColor)(T_TTRegion *, MFARGB *);
    HRESULT (STDMETHODCALLTYPE *GetWritingMode)(T_TTRegion *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetDisplayAlignment)(T_TTRegion *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetLineHeight)(T_TTRegion *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetClipOverflow)(T_TTRegion *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetPadding)(T_TTRegion *, double *, double *, double *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetWrap)(T_TTRegion *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetZIndex)(T_TTRegion *, INT32 *);
    HRESULT (STDMETHODCALLTYPE *GetScrollMode)(T_TTRegion *, DWORD *);
} T_TTRegionVtbl;
struct T_TTRegion { T_TTRegionVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTFmtText *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTFmtText *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTFmtText *);
    HRESULT (STDMETHODCALLTYPE *GetText)(T_TTFmtText *, LPWSTR *);
    DWORD (STDMETHODCALLTYPE *GetSubformattingCount)(T_TTFmtText *);
    HRESULT (STDMETHODCALLTYPE *GetSubformatting)(T_TTFmtText *, DWORD, DWORD *, DWORD *, T_TTStyle **);
} T_TTFmtTextVtbl;
struct T_TTFmtText { T_TTFmtTextVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTCue *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTCue *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTCue *);
    DWORD (STDMETHODCALLTYPE *GetId)(T_TTCue *);
    HRESULT (STDMETHODCALLTYPE *GetOriginalId)(T_TTCue *, LPWSTR *);
    DWORD (STDMETHODCALLTYPE *GetCueKind)(T_TTCue *);
    double (STDMETHODCALLTYPE *GetStartTime)(T_TTCue *);
    double (STDMETHODCALLTYPE *GetDuration)(T_TTCue *);
    DWORD (STDMETHODCALLTYPE *GetTrackId)(T_TTCue *);
    HRESULT (STDMETHODCALLTYPE *GetData)(T_TTCue *, T_TTBinary **);
    HRESULT (STDMETHODCALLTYPE *GetRegion)(T_TTCue *, T_TTRegion **);
    HRESULT (STDMETHODCALLTYPE *GetStyle)(T_TTCue *, T_TTStyle **);
    DWORD (STDMETHODCALLTYPE *GetLineCount)(T_TTCue *);
    HRESULT (STDMETHODCALLTYPE *GetLine)(T_TTCue *, DWORD, T_TTFmtText **);
} T_TTCueVtbl;
struct T_TTCue { T_TTCueVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTCueList *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTCueList *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTCueList *);
    DWORD (STDMETHODCALLTYPE *GetLength)(T_TTCueList *);
    HRESULT (STDMETHODCALLTYPE *GetCueByIndex)(T_TTCueList *, DWORD, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *GetCueById)(T_TTCueList *, DWORD, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *GetCueByOriginalId)(T_TTCueList *, LPCWSTR, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *AddTextCue)(T_TTCueList *, double, double, LPCWSTR, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *AddDataCue)(T_TTCueList *, double, double, const BYTE *, DWORD, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *RemoveCue)(T_TTCueList *, T_TTCue *);
} T_TTCueListVtbl;
struct T_TTCueList { T_TTCueListVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTTrack *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTTrack *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTTrack *);
    DWORD (STDMETHODCALLTYPE *GetId)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetLabel)(T_TTTrack *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetLabel)(T_TTTrack *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetLanguage)(T_TTTrack *, LPWSTR *);
    DWORD (STDMETHODCALLTYPE *GetTrackKind)(T_TTTrack *);
    BOOL (STDMETHODCALLTYPE *IsInBand)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetInBandMetadataTrackDispatchType)(T_TTTrack *, LPWSTR *);
    BOOL (STDMETHODCALLTYPE *IsActive)(T_TTTrack *);
    DWORD (STDMETHODCALLTYPE *GetErrorCode)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetExtendedErrorCode)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetDataFormat)(T_TTTrack *, GUID *);
    DWORD (STDMETHODCALLTYPE *GetReadyState)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetCueList)(T_TTTrack *, T_TTCueList **);
} T_TTTrackVtbl;
struct T_TTTrack { T_TTTrackVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTTrackList *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTTrackList *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTTrackList *);
    DWORD (STDMETHODCALLTYPE *GetLength)(T_TTTrackList *);
    HRESULT (STDMETHODCALLTYPE *GetTrack)(T_TTTrackList *, DWORD, T_TTTrack **);
    HRESULT (STDMETHODCALLTYPE *GetTrackById)(T_TTTrackList *, DWORD, T_TTTrack **);
} T_TTTrackListVtbl;
struct T_TTTrackList { T_TTTrackListVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTNotify *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTNotify *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTNotify *);
    void (STDMETHODCALLTYPE *TrackAdded)(T_TTNotify *, DWORD);
    void (STDMETHODCALLTYPE *TrackRemoved)(T_TTNotify *, DWORD);
    void (STDMETHODCALLTYPE *TrackSelected)(T_TTNotify *, DWORD, BOOL);
    void (STDMETHODCALLTYPE *TrackReadyStateChanged)(T_TTNotify *, DWORD);
    void (STDMETHODCALLTYPE *Error)(T_TTNotify *, DWORD, HRESULT, DWORD);
    void (STDMETHODCALLTYPE *Cue)(T_TTNotify *, DWORD, double, T_TTCue *);
    void (STDMETHODCALLTYPE *Reset)(T_TTNotify *);
} T_TTNotifyVtbl;
struct T_TTNotify { T_TTNotifyVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TimedText *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TimedText *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TimedText *);
    HRESULT (STDMETHODCALLTYPE *RegisterNotifications)(T_TimedText *, T_TTNotify *);
    HRESULT (STDMETHODCALLTYPE *SelectTrack)(T_TimedText *, DWORD, BOOL);
    HRESULT (STDMETHODCALLTYPE *AddDataSource)(T_TimedText *, IMFByteStream *, LPCWSTR, LPCWSTR, DWORD, BOOL, DWORD *);
    HRESULT (STDMETHODCALLTYPE *AddDataSourceFromUrl)(T_TimedText *, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, BOOL, DWORD *);
    HRESULT (STDMETHODCALLTYPE *AddTrack)(T_TimedText *, LPCWSTR, LPCWSTR, DWORD, T_TTTrack **);
    HRESULT (STDMETHODCALLTYPE *RemoveTrack)(T_TimedText *, T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetCueTimeOffset)(T_TimedText *, double *);
    HRESULT (STDMETHODCALLTYPE *SetCueTimeOffset)(T_TimedText *, double);
    HRESULT (STDMETHODCALLTYPE *GetTracks)(T_TimedText *, T_TTTrackList **);
    HRESULT (STDMETHODCALLTYPE *GetActiveTracks)(T_TimedText *, T_TTTrackList **);
    HRESULT (STDMETHODCALLTYPE *GetTextTracks)(T_TimedText *, T_TTTrackList **);
    HRESULT (STDMETHODCALLTYPE *GetMetadataTracks)(T_TimedText *, T_TTTrackList **);
    HRESULT (STDMETHODCALLTYPE *SetInBandEnabled)(T_TimedText *, BOOL);
    BOOL (STDMETHODCALLTYPE *IsInBandEnabled)(T_TimedText *);
} T_TimedTextVtbl;
struct T_TimedText { T_TimedTextVtbl *lpVtbl; };

typedef struct T_ByteStreamTimeSeek T_ByteStreamTimeSeek;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_ByteStreamTimeSeek *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_ByteStreamTimeSeek *);
    ULONG (STDMETHODCALLTYPE *Release)(T_ByteStreamTimeSeek *);
    HRESULT (STDMETHODCALLTYPE *IsTimeSeekSupported)(T_ByteStreamTimeSeek *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *TimeSeek)(T_ByteStreamTimeSeek *, QWORD);
    HRESULT (STDMETHODCALLTYPE *GetTimeSeekResult)(T_ByteStreamTimeSeek *, QWORD *, QWORD *, QWORD *);
} T_ByteStreamTimeSeekVtbl;
struct T_ByteStreamTimeSeek { T_ByteStreamTimeSeekVtbl *lpVtbl; };

typedef struct T_ByteStreamCacheControl T_ByteStreamCacheControl;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_ByteStreamCacheControl *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_ByteStreamCacheControl *);
    ULONG (STDMETHODCALLTYPE *Release)(T_ByteStreamCacheControl *);
    HRESULT (STDMETHODCALLTYPE *StopBackgroundTransfer)(T_ByteStreamCacheControl *);
} T_ByteStreamCacheControlVtbl;
struct T_ByteStreamCacheControl { T_ByteStreamCacheControlVtbl *lpVtbl; };

typedef struct T_StreamingSinkConfig T_StreamingSinkConfig;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_StreamingSinkConfig *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_StreamingSinkConfig *);
    ULONG (STDMETHODCALLTYPE *Release)(T_StreamingSinkConfig *);
    HRESULT (STDMETHODCALLTYPE *StartStreaming)(T_StreamingSinkConfig *, BOOL, QWORD);
} T_StreamingSinkConfigVtbl;
struct T_StreamingSinkConfig { T_StreamingSinkConfigVtbl *lpVtbl; };

typedef struct T_AudioPolicy T_AudioPolicy;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_AudioPolicy *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_AudioPolicy *);
    ULONG (STDMETHODCALLTYPE *Release)(T_AudioPolicy *);
    HRESULT (STDMETHODCALLTYPE *SetGroupingParam)(T_AudioPolicy *, REFGUID);
    HRESULT (STDMETHODCALLTYPE *GetGroupingParam)(T_AudioPolicy *, GUID *);
    HRESULT (STDMETHODCALLTYPE *SetDisplayName)(T_AudioPolicy *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetDisplayName)(T_AudioPolicy *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetIconPath)(T_AudioPolicy *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetIconPath)(T_AudioPolicy *, LPWSTR *);
} T_AudioPolicyVtbl;
struct T_AudioPolicy { T_AudioPolicyVtbl *lpVtbl; };

typedef struct T_QualityAdvise2 T_QualityAdvise2;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_QualityAdvise2 *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_QualityAdvise2 *);
    ULONG (STDMETHODCALLTYPE *Release)(T_QualityAdvise2 *);
    HRESULT (STDMETHODCALLTYPE *SetDropMode)(T_QualityAdvise2 *, DWORD);
    HRESULT (STDMETHODCALLTYPE *SetQualityLevel)(T_QualityAdvise2 *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetDropMode)(T_QualityAdvise2 *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetQualityLevel)(T_QualityAdvise2 *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *DropTime)(T_QualityAdvise2 *, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *NotifyQualityEvent)(T_QualityAdvise2 *, IMFMediaEvent *, DWORD *);
} T_QualityAdvise2Vtbl;
struct T_QualityAdvise2 { T_QualityAdvise2Vtbl *lpVtbl; };

typedef struct T_QualityAdviseLimits T_QualityAdviseLimits;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_QualityAdviseLimits *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_QualityAdviseLimits *);
    ULONG (STDMETHODCALLTYPE *Release)(T_QualityAdviseLimits *);
    HRESULT (STDMETHODCALLTYPE *GetMaximumDropMode)(T_QualityAdviseLimits *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetMinimumQualityLevel)(T_QualityAdviseLimits *, DWORD *);
} T_QualityAdviseLimitsVtbl;
struct T_QualityAdviseLimits { T_QualityAdviseLimitsVtbl *lpVtbl; };

typedef struct T_ClockConsumer T_ClockConsumer;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_ClockConsumer *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_ClockConsumer *);
    ULONG (STDMETHODCALLTYPE *Release)(T_ClockConsumer *);
    HRESULT (STDMETHODCALLTYPE *SetPresentationClock)(T_ClockConsumer *, IMFPresentationClock *);
    HRESULT (STDMETHODCALLTYPE *GetPresentationClock)(T_ClockConsumer *, IMFPresentationClock **);
} T_ClockConsumerVtbl;
struct T_ClockConsumer { T_ClockConsumerVtbl *lpVtbl; };

/* ================================================================== Helpers: Stand-in D3D9 Device & Async Callback */

typedef struct { void **vtbl; LONG refs; } MockObj;
static void *g_dev_vtbl[119], *g_surf_vtbl[3];
static LONG g_stretch_calls = 0;
static MockObj g_dev = { g_dev_vtbl, 1 };
static MockObj g_surf1 = { g_surf_vtbl, 1 }, g_surf2 = { g_surf_vtbl, 1 };

static HRESULT WINAPI mock_qi(MockObj *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9)) {
        InterlockedIncrement(&o->refs); *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(MockObj *o) { return InterlockedIncrement(&o->refs); }
static ULONG WINAPI mock_release(MockObj *o) { return InterlockedDecrement(&o->refs); }
static HRESULT WINAPI mock_stretch(MockObj *o, MockObj *s, const RECT *sr, MockObj *d, const RECT *dr, D3DTEXTUREFILTERTYPE f)
{
    (void)o; (void)sr; (void)dr; (void)f;
    InterlockedIncrement(&g_stretch_calls);
    return (s && d) ? S_OK : D3DERR_INVALIDCALL;
}
static void init_mock_d3d9(void)
{
    g_dev_vtbl[0] = mock_qi; g_dev_vtbl[1] = mock_addref; g_dev_vtbl[2] = mock_release;
    g_dev_vtbl[34] = mock_stretch;
    g_surf_vtbl[0] = mock_qi; g_surf_vtbl[1] = mock_addref; g_surf_vtbl[2] = mock_release;
}

typedef struct {
    IMFAsyncCallback iface;
    LONG refs;
    HANDLE ev;
    IMFAsyncResult *res;
} SyncCb;
static HRESULT WINAPI scb_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) {
        InterlockedIncrement(&((SyncCb *)i)->refs); *out = i; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI scb_addref(IMFAsyncCallback *i) { return InterlockedIncrement(&((SyncCb *)i)->refs); }
static ULONG WINAPI scb_release(IMFAsyncCallback *i) { return InterlockedDecrement(&((SyncCb *)i)->refs); }
static HRESULT WINAPI scb_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; *f = 0; *q = MFASYNC_CALLBACK_QUEUE_MULTITHREADED; return S_OK; }
static HRESULT WINAPI scb_invoke(IMFAsyncCallback *i, IMFAsyncResult *r)
{
    SyncCb *c = (SyncCb *)i;
    if (c->res) IMFAsyncResult_Release(c->res);
    c->res = r;
    if (r) IMFAsyncResult_AddRef(r);
    SetEvent(c->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_scb_vtbl = { scb_qi, scb_addref, scb_release, scb_params, scb_invoke };

/* Mock buggy IMFByteStream returning got > want in Read to verify B1 stack over-read guard */
typedef struct { IMFByteStream iface; LONG refs; } BadReadBs;
static HRESULT WINAPI brb_qi(IMFByteStream *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFByteStream)) { InterlockedIncrement(&((BadReadBs *)i)->refs); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI brb_ar(IMFByteStream *i) { return InterlockedIncrement(&((BadReadBs *)i)->refs); }
static ULONG WINAPI brb_rl(IMFByteStream *i) { return InterlockedDecrement(&((BadReadBs *)i)->refs); }
static HRESULT WINAPI brb_caps(IMFByteStream *i, DWORD *c) { (void)i; *c = MFBYTESTREAM_IS_READABLE; return S_OK; }
static HRESULT WINAPI brb_len(IMFByteStream *i, QWORD *l) { (void)i; *l = 16; return S_OK; }
static HRESULT WINAPI brb_slen(IMFByteStream *i, QWORD l) { (void)i; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI brb_pos(IMFByteStream *i, QWORD *p) { (void)i; *p = 0; return S_OK; }
static HRESULT WINAPI brb_spos(IMFByteStream *i, QWORD p) { (void)i; (void)p; return S_OK; }
static HRESULT WINAPI brb_eos(IMFByteStream *i, BOOL *e) { (void)i; *e = FALSE; return S_OK; }
static HRESULT WINAPI brb_read(IMFByteStream *i, BYTE *b, ULONG cb, ULONG *got) { (void)i; (void)b; *got = cb + 8192; return S_OK; }
static HRESULT WINAPI brb_bread(IMFByteStream *i, BYTE *b, ULONG cb, IMFAsyncCallback *c, IUnknown *s) { (void)i; (void)b; (void)cb; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI brb_eread(IMFByteStream *i, IMFAsyncResult *r, ULONG *g) { (void)i; (void)r; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI brb_write(IMFByteStream *i, const BYTE *b, ULONG cb, ULONG *w) { (void)i; (void)b; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI brb_bwrite(IMFByteStream *i, const BYTE *b, ULONG cb, IMFAsyncCallback *c, IUnknown *s) { (void)i; (void)b; (void)cb; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI brb_ewrite(IMFByteStream *i, IMFAsyncResult *r, ULONG *w) { (void)i; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI brb_seek(IMFByteStream *i, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *p) { (void)i; (void)o; (void)off; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI brb_flush(IMFByteStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI brb_close(IMFByteStream *i) { (void)i; return S_OK; }
static IMFByteStreamVtbl g_brb_vtbl = {
    brb_qi, brb_ar, brb_rl, brb_caps, brb_len, brb_slen, brb_pos, brb_spos, brb_eos,
    brb_read, brb_bread, brb_eread, brb_write, brb_bwrite, brb_ewrite, brb_seek, brb_flush, brb_close
};

/* Create a valid in-memory 16-bit PCM WAV IMFByteStream (44100 Hz, mono, 4410 samples) */
static IMFByteStream *make_wav_bytestream(void)
{
    DWORD samples = 4410;
    DWORD data_sz = samples * 2;
    DWORD total = 44 + data_sz;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, total);
    if (!hg) return NULL;
    BYTE *p = (BYTE *)GlobalLock(hg);
    memset(p, 0, total);
    memcpy(p + 0, "RIFF", 4);
    *(DWORD *)(p + 4) = total - 8;
    memcpy(p + 8, "WAVEfmt ", 8);
    *(DWORD *)(p + 16) = 16;
    *(WORD *)(p + 20) = 1;      /* PCM */
    *(WORD *)(p + 22) = 1;      /* mono */
    *(DWORD *)(p + 24) = 44100;
    *(DWORD *)(p + 28) = 88200;
    *(WORD *)(p + 32) = 2;
    *(WORD *)(p + 34) = 16;
    memcpy(p + 36, "data", 4);
    *(DWORD *)(p + 40) = data_sz;
    GlobalUnlock(hg);
    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(hg, TRUE, &stm) != S_OK) { GlobalFree(hg); return NULL; }
    typedef HRESULT (WINAPI *bs_on_stm_t)(IStream *, IMFByteStream **);
    bs_on_stm_t pBsOnStm = (bs_on_stm_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
    if (!pBsOnStm) { IStream_Release(stm); return NULL; }
    IMFByteStream *bs = NULL;
    HRESULT hr = pBsOnStm(stm, &bs);
    IStream_Release(stm);
    return hr == S_OK ? bs : NULL;
}

/* ================================================================== 1. DXVA2 (2 interfaces) */

static void test_dxva2_ifaces(void)
{
    init_mock_d3d9();
    IDirectXVideoDecoderService *ds = NULL;
    IDirectXVideoProcessorService *ps = NULL;
    CHECKHR(DXVA2CreateVideoService((IDirect3DDevice9 *)&g_dev, &IID_IDirectXVideoDecoderService, (void **)&ds), S_OK);
    CHECKHR(DXVA2CreateVideoService((IDirect3DDevice9 *)&g_dev, &IID_IDirectXVideoProcessorService, (void **)&ps), S_OK);
    if (!ds || !ps) return;

    /* IDirectXVideoDecoder */
    DXVA2_VideoDesc desc;
    memset(&desc, 0, sizeof(desc));
    desc.SampleWidth = 320; desc.SampleHeight = 240; desc.Format = (D3DFORMAT)MAKEFOURCC('N','V','1','2');
    DXVA2_ConfigPictureDecode cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.ConfigBitstreamRaw = 1;
    IDirect3DSurface9 *rts[2] = { (IDirect3DSurface9 *)&g_surf1, (IDirect3DSurface9 *)&g_surf2 };
    IDirectXVideoDecoder *dec = NULL;

    CHECKHR(IDirectXVideoDecoderService_CreateVideoDecoder(ds, &DXVA2_ModeH264_E, &desc, &cfg, rts, 2, NULL), E_POINTER);
    CHECKHR(IDirectXVideoDecoderService_CreateVideoDecoder(ds, &DXVA2_ModeH264_E, &desc, &cfg, rts, 0, &dec), E_INVALIDARG);
    CHECKHR(IDirectXVideoDecoderService_CreateVideoDecoder(ds, &DXVA2_ModeH264_E, &desc, &cfg, rts, 2, &dec), S_OK);
    CHECK(dec != NULL);
    if (dec) {
        IDirectXVideoDecoderService *ds2 = NULL;
        CHECKHR(IDirectXVideoDecoder_GetVideoDecoderService(dec, &ds2), S_OK);
        CHECK(ds2 == ds);
        if (ds2) IDirectXVideoDecoderService_Release(ds2);

        GUID g = { 0 };
        DXVA2_VideoDesc d_out = { 0 };
        DXVA2_ConfigPictureDecode c_out = { 0 };
        IDirect3DSurface9 **rts_out = NULL;
        UINT num_out = 0;
        CHECKHR(IDirectXVideoDecoder_GetCreationParameters(dec, &g, &d_out, &c_out, &rts_out, &num_out), S_OK);
        CHECK(IsEqualGUID(&g, &DXVA2_ModeH264_E) && d_out.SampleWidth == 320 && c_out.ConfigBitstreamRaw == 1 && num_out == 2 && rts_out != NULL);
        if (rts_out) {
            for (UINT i = 0; i < num_out; i++) IDirect3DSurface9_Release(rts_out[i]);
            CoTaskMemFree(rts_out);
        }

        void *buf = NULL;
        UINT bsz = 0;
        CHECK(FAILED(IDirectXVideoDecoder_GetBuffer(dec, DXVA2_PictureParametersBufferType, &buf, &bsz))); /* before BeginFrame */
        CHECKHR(IDirectXVideoDecoder_BeginFrame(dec, rts[0], NULL), S_OK);
        CHECKHR(IDirectXVideoDecoder_GetBuffer(dec, DXVA2_PictureParametersBufferType, &buf, &bsz), S_OK);
        CHECK(buf != NULL && bsz >= 4096);
        CHECKHR(IDirectXVideoDecoder_ReleaseBuffer(dec, DXVA2_PictureParametersBufferType), S_OK);
        DXVA2_DecodeBufferDesc bd;
        memset(&bd, 0, sizeof(bd));
        bd.CompressedBufferType = DXVA2_PictureParametersBufferType;
        DXVA2_DecodeExecuteParams ep = { 1, &bd, NULL };
        CHECKHR(IDirectXVideoDecoder_Execute(dec, &ep), S_OK);
        HANDLE hdone = (HANDLE)1;
        CHECKHR(IDirectXVideoDecoder_EndFrame(dec, &hdone), S_OK);
        CHECK(hdone == NULL);
        CHECKHR(IDirectXVideoDecoder_GetBuffer(dec, DXVA2_PictureParametersBufferType, (void **)0x1000, &bsz), E_POINTER);
        IDirectXVideoDecoder_Release(dec);
    }

    /* IDirectXVideoProcessor */
    IDirectXVideoProcessor *vp = NULL;
    CHECKHR(IDirectXVideoProcessorService_CreateVideoProcessor(ps, &DXVA2_VideoProcSoftwareDevice, &desc, D3DFMT_X8R8G8B8, 2, NULL), E_POINTER);
    CHECKHR(IDirectXVideoProcessorService_CreateVideoProcessor(ps, &DXVA2_VideoProcSoftwareDevice, &desc, D3DFMT_X8R8G8B8, 2, &vp), S_OK);
    CHECK(vp != NULL);
    if (vp) {
        IDirectXVideoProcessorService *ps2 = NULL;
        CHECKHR(IDirectXVideoProcessor_GetVideoProcessorService(vp, &ps2), S_OK);
        CHECK(ps2 == ps);
        if (ps2) IDirectXVideoProcessorService_Release(ps2);

        GUID g = { 0 };
        DXVA2_VideoDesc d_out = { 0 };
        D3DFORMAT fmt_out = 0;
        UINT sub_out = 99;
        CHECKHR(IDirectXVideoProcessor_GetCreationParameters(vp, &g, &d_out, &fmt_out, &sub_out), S_OK);
        CHECK(IsEqualGUID(&g, &DXVA2_VideoProcSoftwareDevice) && fmt_out == D3DFMT_X8R8G8B8 && sub_out == 2);

        DXVA2_VideoProcessorCaps caps = { 0 };
        CHECKHR(IDirectXVideoProcessor_GetVideoProcessorCaps(vp, &caps), S_OK);
        CHECK((caps.DeviceCaps & DXVA2_VPDev_SoftwareDevice) != 0);

        DXVA2_ValueRange rng = { { 0 } };
        CHECKHR(IDirectXVideoProcessor_GetProcAmpRange(vp, DXVA2_ProcAmp_Brightness, &rng), S_OK);
        CHECK(rng.MinValue.Value == -100 && rng.MaxValue.Value == 100);
        CHECKHR(IDirectXVideoProcessor_GetProcAmpRange(vp, 0x999, &rng), E_INVALIDARG);
        CHECKHR(IDirectXVideoProcessor_GetFilterPropertyRange(vp, DXVA2_NoiseFilterLumaLevel, &rng), S_OK);
        CHECKHR(IDirectXVideoProcessor_GetFilterPropertyRange(vp, 99, &rng), E_INVALIDARG);

        DXVA2_VideoProcessBltParams blt;
        memset(&blt, 0, sizeof(blt));
        DXVA2_VideoSample smp;
        memset(&smp, 0, sizeof(smp));
        smp.SrcSurface = (IDirect3DSurface9 *)&g_surf1;
        g_stretch_calls = 0;
        HANDLE hdone = (HANDLE)1;
        CHECKHR(IDirectXVideoProcessor_VideoProcessBlt(vp, (IDirect3DSurface9 *)&g_surf2, &blt, &smp, 1, &hdone), S_OK);
        CHECK(g_stretch_calls == 1 && hdone == NULL);
        IDirectXVideoProcessor_Release(vp);
    }

    IDirectXVideoDecoderService_Release(ds);
    IDirectXVideoProcessorService_Release(ps);
    CHECK(g_surf1.refs == 1 && g_surf2.refs == 1 && g_dev.refs == 1);
}

/* ================================================================== 2. Work Queues, Topology, RealTime, Local MFT, Remote Async, Metadata, AudioPolicy, Quality, Clock, VideoProc */

static void test_session_and_transform_ifaces(void)
{
    IMFMediaSession *sess = NULL;
    CHECKHR(MFCreateMediaSession(NULL, &sess), S_OK);
    if (!sess) return;

    /* IMFWorkQueueServices + IMFWorkQueueServicesEx */
    T_WorkQueueServicesEx *wqs = NULL;
    CHECKHR(MFGetService((IUnknown *)sess, &T_MF_WORKQUEUE_SERVICES, &T_IID_IMFWorkQueueServicesEx, (void **)&wqs), S_OK);
    if (wqs) {
        IUnknown *u1 = NULL;
        CHECKHR(wqs->lpVtbl->QueryInterface(wqs, &T_IID_IMFWorkQueueServices, (void **)&u1), S_OK);
        if (u1) IUnknown_Release(u1);

        SyncCb cb = { { &g_scb_vtbl }, 1, CreateEventA(NULL, FALSE, FALSE, NULL), NULL };
        CHECKHR(wqs->lpVtbl->BeginRegisterTopologyWorkQueuesWithMMCSS(wqs, &cb.iface, NULL), S_OK);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        CHECKHR(wqs->lpVtbl->EndRegisterTopologyWorkQueuesWithMMCSS(wqs, cb.res), S_OK);

        WCHAR wbuf[64] = { 0 };
        DWORD wlen = 0;
        CHECKHR(wqs->lpVtbl->GetTopologyWorkQueueMMCSSClass(wqs, 0, NULL, &wlen), S_OK);
        CHECK(wlen > 1 && wlen < 64);
        DWORD small_len = 1;
        CHECKHR(wqs->lpVtbl->GetTopologyWorkQueueMMCSSClass(wqs, 0, wbuf, &small_len), MF_E_BUFFERTOOSMALL);
        wlen = 64;
        CHECKHR(wqs->lpVtbl->GetTopologyWorkQueueMMCSSClass(wqs, 0, wbuf, &wlen), S_OK);
        CHECK(wcscmp(wbuf, L"Playback") == 0);
        DWORD tid = 0;
        CHECKHR(wqs->lpVtbl->GetTopologyWorkQueueMMCSSTaskId(wqs, 0, &tid), S_OK);
        CHECK(tid != 0);
        LONG prio = -99;
        CHECKHR(wqs->lpVtbl->GetTopologyWorkQueueMMCSSPriority(wqs, 0, &prio), S_OK);
        CHECK(prio == 0);

        CHECKHR(wqs->lpVtbl->BeginRegisterPlatformWorkQueueWithMMCSSEx(wqs, MFASYNC_CALLBACK_QUEUE_STANDARD, L"Pro Audio", 0, 2, &cb.iface, NULL), S_OK);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        DWORD ptid = 0;
        CHECKHR(wqs->lpVtbl->EndRegisterPlatformWorkQueueWithMMCSS(wqs, cb.res, &ptid), S_OK);
        CHECK(ptid != 0);
        wlen = 64;
        CHECKHR(wqs->lpVtbl->GetPlaftormWorkQueueMMCSSClass(wqs, MFASYNC_CALLBACK_QUEUE_STANDARD, wbuf, &wlen), S_OK);
        CHECK(wcscmp(wbuf, L"Pro Audio") == 0);
        DWORD ptid2 = 0;
        CHECKHR(wqs->lpVtbl->GetPlatformWorkQueueMMCSSTaskId(wqs, MFASYNC_CALLBACK_QUEUE_STANDARD, &ptid2), S_OK);
        CHECK(ptid2 == ptid);
        CHECKHR(wqs->lpVtbl->GetPlatformWorkQueueMMCSSPriority(wqs, MFASYNC_CALLBACK_QUEUE_STANDARD, &prio), S_OK);
        CHECK(prio == 2);

        CHECKHR(wqs->lpVtbl->BeginUnregisterPlatformWorkQueueWithMMCSS(wqs, MFASYNC_CALLBACK_QUEUE_STANDARD, &cb.iface, NULL), S_OK);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        CHECKHR(wqs->lpVtbl->EndUnregisterPlatformWorkQueueWithMMCSS(wqs, cb.res), S_OK);

        CHECKHR(wqs->lpVtbl->BeginUnregisterTopologyWorkQueuesWithMMCSS(wqs, &cb.iface, NULL), S_OK);
        CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
        CHECKHR(wqs->lpVtbl->EndUnregisterTopologyWorkQueuesWithMMCSS(wqs, cb.res), S_OK);

        if (cb.res) IMFAsyncResult_Release(cb.res);
        wait_refs1(&cb.refs); CloseHandle(cb.ev);
        wqs->lpVtbl->Release(wqs);
    }

    /* IMFRemoteAsyncCallback */
    IMFRemoteAsyncCallback *rac = NULL;
    CHECKHR(MFGetService((IUnknown *)sess, &T_MF_WORKQUEUE_SERVICES, &IID_IMFRemoteAsyncCallback, (void **)&rac), S_OK);
    if (rac) {
        CHECKHR(IMFRemoteAsyncCallback_Invoke(rac, S_OK, NULL), S_OK);
        IMFRemoteAsyncCallback_Release(rac);
    }

    /* IMFTopologyNodeAttributeEditor (on IMFTopology) */
    IMFTopology *topo = NULL;
    IMFTopologyNode *node = NULL;
    CHECKHR(MFCreateTopology(&topo), S_OK);
    CHECKHR(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &node), S_OK);
    if (topo && node) {
        CHECKHR(IMFTopology_AddNode(topo, node), S_OK);
        TOPOID nid = 0, tid = 0;
        CHECKHR(IMFTopologyNode_GetTopoNodeID(node, &nid), S_OK);
        CHECKHR(IMFTopology_GetTopologyID(topo, &tid), S_OK);
        T_TopoNodeAttrEditor *ed = NULL;
        CHECKHR(IMFTopology_QueryInterface(topo, &T_IID_IMFTopologyNodeAttributeEditor, (void **)&ed), S_OK);
        if (ed) {
            /* B4 regression: canonical COM IUnknown identity & QI back to IMFTopology */
            IUnknown *u_topo = NULL, *u_ed = NULL;
            IMFTopology *t_back = NULL;
            CHECKHR(IMFTopology_QueryInterface(topo, &IID_IUnknown, (void **)&u_topo), S_OK);
            CHECKHR(ed->lpVtbl->QueryInterface(ed, &IID_IUnknown, (void **)&u_ed), S_OK);
            CHECK(u_topo != NULL && u_topo == u_ed);
            CHECKHR(ed->lpVtbl->QueryInterface(ed, &IID_IMFTopology, (void **)&t_back), S_OK);
            CHECK(t_back == topo);
            if (u_topo) IUnknown_Release(u_topo);
            if (u_ed) IUnknown_Release(u_ed);
            if (t_back) IMFTopology_Release(t_back);
            CHECKHR(IMFTopology_QueryInterface(topo, &T_IID_IMFTopologyNodeAttributeEditor, (void **)0x1000), E_POINTER);

            T_MFTOPONODE_ATTR_UPDATE upd;
            memset(&upd, 0, sizeof(upd));
            upd.NodeId = nid;
            upd.guidAttributeKey = MF_TOPONODE_DECODER;
            upd.attrType = MF_ATTRIBUTE_UINT32;
            upd.u32 = 1;
            CHECKHR(ed->lpVtbl->UpdateNodeAttributes(ed, tid, 1, &upd), S_OK);
            UINT32 val = 0;
            CHECKHR(IMFTopologyNode_GetUINT32(node, &MF_TOPONODE_DECODER, &val), S_OK);
            CHECK(val == 1);
            ed->lpVtbl->Release(ed);
        }
    }
    if (node) IMFTopologyNode_Release(node);
    if (topo) IMFTopology_Release(topo);

    /* IMFTopologyServiceLookup */
    IMFTopologyServiceLookup *tsl = NULL;
    CHECKHR(MFGetService((IUnknown *)sess, &T_MR_VIDEO_RENDER_SVC, &IID_IMFTopologyServiceLookup, (void **)&tsl), S_OK);
    if (tsl) {
        void *obj = NULL;
        DWORD n = 1;
        CHECKHR(IMFTopologyServiceLookup_LookupService(tsl, MF_SERVICE_LOOKUP_ALL, 0, &T_MR_AUDIO_POLICY_SVC, &T_IID_IMFAudioPolicy, &obj, &n), S_OK);
        CHECK(n == 1 && obj != NULL);
        if (obj) IUnknown_Release((IUnknown *)obj);
        IMFTopologyServiceLookup_Release(tsl);
    }

    /* IMFLocalMFTRegistration */
    T_LocalMftReg *lmr = NULL;
    CHECKHR(MFGetService((IUnknown *)sess, &T_MF_LOCAL_MFT_REG_SVC, &T_IID_IMFLocalMFTRegistration, (void **)&lmr), S_OK);
    if (lmr) {
        T_MFT_REG_INFO ri;
        memset(&ri, 0, sizeof(ri));
        ri.clsid = T_CLSID_VideoProcessorMFT;
        ri.guidCategory = MFT_CATEGORY_VIDEO_PROCESSOR;
        ri.pszName = L"Custom Video Processor";
        CHECKHR(lmr->lpVtbl->RegisterMFTs(lmr, &ri, 1), S_OK);
        CHECKHR(lmr->lpVtbl->RegisterMFTs(lmr, NULL, 1), E_POINTER);
        lmr->lpVtbl->Release(lmr);
    }

    /* IMFMetadataProvider & IMFMetadata */
    IMFMetadataProvider *mp = NULL;
    CHECKHR(MFGetService((IUnknown *)sess, &T_MF_METADATA_PROVIDER_SVC, &IID_IMFMetadataProvider, (void **)&mp), S_OK);
    if (mp) {
        IMFMetadata *md = NULL;
        CHECKHR(IMFMetadataProvider_GetMFMetadata(mp, NULL, 0, 0, &md), S_OK);
        if (md) {
            CHECKHR(IMFMetadata_SetLanguage(md, L"en-US"), S_OK);
            LPWSTR lang = NULL;
            CHECKHR(IMFMetadata_GetLanguage(md, &lang), S_OK);
            CHECK(lang && wcscmp(lang, L"en-US") == 0);
            CoTaskMemFree(lang);

            PROPVARIANT pv_in, pv_out;
            PropVariantInit(&pv_in); PropVariantInit(&pv_out);
            pv_in.vt = VT_LPWSTR; pv_in.pwszVal = L"Test Title";
            CHECKHR(IMFMetadata_SetProperty(md, L"Title", &pv_in), S_OK);
            CHECKHR(IMFMetadata_GetProperty(md, L"Title", &pv_out), S_OK);
            CHECK(pv_out.vt == VT_LPWSTR && pv_out.pwszVal && wcscmp(pv_out.pwszVal, L"Test Title") == 0);
            PropVariantClear(&pv_out);

            PROPVARIANT names, langs;
            PropVariantInit(&names); PropVariantInit(&langs);
            CHECKHR(IMFMetadata_GetAllPropertyNames(md, &names), S_OK);
            CHECK(names.vt == (VT_VECTOR | VT_LPWSTR) && names.calpwstr.cElems == 1);
            PropVariantClear(&names);
            CHECKHR(IMFMetadata_GetAllLanguages(md, &langs), S_OK);
            CHECK(langs.vt == (VT_VECTOR | VT_LPWSTR) && langs.calpwstr.cElems >= 1);
            PropVariantClear(&langs);

            CHECKHR(IMFMetadata_DeleteProperty(md, L"Title"), S_OK);
            CHECKHR(IMFMetadata_GetProperty(md, L"Title", &pv_out), MF_E_NOT_FOUND);
            /* B3 regression: probe PROPVARIANT payloads & reject COM-object VTs */
            PROPVARIANT pv_bad;
            PropVariantInit(&pv_bad);
            pv_bad.vt = VT_LPWSTR; pv_bad.pwszVal = (LPWSTR)0x1000;
            CHECKHR(IMFMetadata_SetProperty(md, L"BadStr", &pv_bad), E_POINTER);
            pv_bad.vt = VT_UNKNOWN; pv_bad.punkVal = (IUnknown *)md;
            CHECKHR(IMFMetadata_SetProperty(md, L"BadUnk", &pv_bad), E_INVALIDARG);
            IMFMetadata_Release(md);
        }
        IMFMetadataProvider_Release(mp);
    }

    /* IMFAudioPolicy */
    T_AudioPolicy *ap = NULL;
    CHECKHR(MFGetService((IUnknown *)sess, &T_MR_AUDIO_POLICY_SVC, &T_IID_IMFAudioPolicy, (void **)&ap), S_OK);
    if (ap) {
        GUID g_in = T_MR_AUDIO_POLICY_SVC, g_out = { 0 };
        CHECKHR(ap->lpVtbl->SetGroupingParam(ap, &g_in), S_OK);
        CHECKHR(ap->lpVtbl->GetGroupingParam(ap, &g_out), S_OK);
        CHECK(IsEqualGUID(&g_in, &g_out));
        CHECKHR(ap->lpVtbl->SetDisplayName(ap, L"Game Audio"), S_OK);
        LPWSTR dn = NULL;
        CHECKHR(ap->lpVtbl->GetDisplayName(ap, &dn), S_OK);
        CHECK(dn && wcscmp(dn, L"Game Audio") == 0);
        CoTaskMemFree(dn);
        CHECKHR(ap->lpVtbl->SetIconPath(ap, L"C:\\app.ico"), S_OK);
        LPWSTR ip = NULL;
        CHECKHR(ap->lpVtbl->GetIconPath(ap, &ip), S_OK);
        CHECK(ip && wcscmp(ip, L"C:\\app.ico") == 0);
        CoTaskMemFree(ip);
        ap->lpVtbl->Release(ap);
    }

    /* IMFQualityAdvise, IMFQualityAdvise2, IMFQualityAdviseLimits */
    T_QualityAdvise2 *qa = NULL;
    CHECKHR(MFGetService((IUnknown *)sess, &T_MF_SESSION_QUALITY_MANAGER, &T_IID_IMFQualityAdvise2, (void **)&qa), S_OK);
    if (qa) {
        IUnknown *qa1 = NULL;
        CHECKHR(qa->lpVtbl->QueryInterface(qa, &T_IID_IMFQualityAdvise, (void **)&qa1), S_OK);
        if (qa1) IUnknown_Release(qa1);
        CHECKHR(qa->lpVtbl->SetDropMode(qa, 2), S_OK);
        DWORD dm = 0, ql = 0;
        CHECKHR(qa->lpVtbl->GetDropMode(qa, &dm), S_OK);
        CHECK(dm == 2);
        CHECKHR(qa->lpVtbl->SetQualityLevel(qa, 1), S_OK);
        CHECKHR(qa->lpVtbl->GetQualityLevel(qa, &ql), S_OK);
        CHECK(ql == 1);
        CHECKHR(qa->lpVtbl->DropTime(qa, 100000), S_OK);
        IMFMediaEvent *ev = NULL;
        static const GUID kNullGuid = { 0 };
        CHECKHR(MFCreateMediaEvent(MEQualityNotify, &kNullGuid, S_OK, NULL, &ev), S_OK);
        DWORD flags = 99;
        CHECKHR(qa->lpVtbl->NotifyQualityEvent(qa, ev, &flags), S_OK);
        CHECK(flags == 0);
        IMFMediaEvent_Release(ev);

        T_QualityAdviseLimits *lim = NULL;
        CHECKHR(qa->lpVtbl->QueryInterface(qa, &T_IID_IMFQualityAdviseLimits, (void **)&lim), S_OK);
        if (lim) {
            DWORD max_dm = 0, min_ql = 0;
            CHECKHR(lim->lpVtbl->GetMaximumDropMode(lim, &max_dm), S_OK);
            CHECKHR(lim->lpVtbl->GetMinimumQualityLevel(lim, &min_ql), S_OK);
            CHECK(max_dm == 5 && min_ql == 5);
            lim->lpVtbl->Release(lim);
        }
        qa->lpVtbl->Release(qa);
    }

    /* IMFClockConsumer */
    T_ClockConsumer *cc = NULL;
    CHECKHR(MFGetService((IUnknown *)sess, &T_MR_VIDEO_RENDER_SVC, &T_IID_IMFClockConsumer, (void **)&cc), S_OK);
    if (cc) {
        IMFPresentationClock *clk = NULL, *clk_out = NULL;
        CHECKHR(MFCreatePresentationClock(&clk), S_OK);
        CHECKHR(cc->lpVtbl->SetPresentationClock(cc, clk), S_OK);
        CHECKHR(cc->lpVtbl->GetPresentationClock(cc, &clk_out), S_OK);
        CHECK(clk_out == clk);
        if (clk_out) IMFPresentationClock_Release(clk_out);
        CHECKHR(cc->lpVtbl->SetPresentationClock(cc, NULL), S_OK);
        CHECKHR(cc->lpVtbl->GetPresentationClock(cc, &clk_out), MF_E_NO_CLOCK);
        IMFPresentationClock_Release(clk);
        cc->lpVtbl->Release(cc);
    }

    /* IMFVideoProcessorControl, 2, 3 (via Session MR_VIDEO_MIXER_SERVICE, works with or without FFmpeg,
     * plus CLSID_VideoProcessorMFT when FFmpeg is loaded) + IMFRealTimeClient, Ex on AudioSink */
    IMFVideoProcessorControl3 *vpc3 = NULL;
    IMFTransform *vpmft = NULL;
    HRESULT vpmft_hr = CoCreateInstance(&T_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vpmft);
#ifdef _WIN64
    CHECKHR(vpmft_hr, S_OK);
#else
    CHECK(vpmft_hr == S_OK || vpmft_hr == REGDB_E_CLASSNOTREG);
#endif
    if (vpmft) {
        CHECKHR(IMFTransform_QueryInterface(vpmft, &IID_IMFVideoProcessorControl3, (void **)&vpc3), S_OK);
    } else {
        CHECKHR(MFGetService((IUnknown *)sess, &T_MR_VIDEO_MIXER_SVC, &IID_IMFVideoProcessorControl3, (void **)&vpc3), S_OK);
    }
    if (vpc3) {
        IUnknown *v1 = NULL, *v2 = NULL;
        CHECKHR(IMFVideoProcessorControl3_QueryInterface(vpc3, &IID_IMFVideoProcessorControl, (void **)&v1), S_OK);
        CHECKHR(IMFVideoProcessorControl3_QueryInterface(vpc3, &IID_IMFVideoProcessorControl2, (void **)&v2), S_OK);
        if (v1) IUnknown_Release(v1);
        if (v2) IUnknown_Release(v2);

        MFARGB col = { 0, 0, 0, 255 };
        RECT r = { 0, 0, 1280, 720 };
        SIZE sz = { 640, 360 };
        CHECKHR(IMFVideoProcessorControl3_SetBorderColor(vpc3, &col), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetSourceRectangle(vpc3, &r), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetDestinationRectangle(vpc3, &r), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetMirror(vpc3, MIRROR_HORIZONTAL), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetRotation(vpc3, ROTATION_NORMAL), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetConstrictionSize(vpc3, &sz), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetRotationOverride(vpc3, 90), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetRotationOverride(vpc3, 45), E_INVALIDARG);
        CHECKHR(IMFVideoProcessorControl3_EnableHardwareEffects(vpc3, TRUE), S_OK);
        UINT sup = 99;
        CHECKHR(IMFVideoProcessorControl3_GetSupportedHardwareEffects(vpc3, &sup), S_OK);
        IMFMediaType *nat = NULL;
        CHECKHR(IMFVideoProcessorControl3_GetNaturalOutputType(vpc3, &nat), S_OK);
        CHECK(nat != NULL);
        if (nat) IMFMediaType_Release(nat);
        CHECKHR(IMFVideoProcessorControl3_EnableSphericalVideoProcessing(vpc3, TRUE, MFVideoSphericalFormat_Equirectangular, MFVideoSphericalProjectionMode_Spherical), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetSphericalVideoProperties(vpc3, 0.0f, 0.0f, 0.0f, 1.0f, 90.0f), S_OK);
        CHECKHR(IMFVideoProcessorControl3_SetOutputDevice(vpc3, NULL), S_OK);
        IMFVideoProcessorControl3_Release(vpc3);
    }
    if (vpmft) IMFTransform_Release(vpmft);

    /* IMFMediaSinkPreroll, IMFStreamingSinkConfig, IMFRealTimeClient & Ex on AudioSink */
    IMFMediaSink *asink = NULL;
    CHECKHR(MFCreateAudioRenderer(NULL, &asink), S_OK);
    if (asink) {
        IMFMediaSinkPreroll *pr = NULL;
        T_StreamingSinkConfig *ssc = NULL;
        T_RealTimeClient *rtc = NULL;
        T_RealTimeClientEx *rtcx = NULL;
        CHECKHR(IMFMediaSink_QueryInterface(asink, &IID_IMFMediaSinkPreroll, (void **)&pr), S_OK);
        CHECKHR(IMFMediaSink_QueryInterface(asink, &T_IID_IMFStreamingSinkConfig, (void **)&ssc), S_OK);
        CHECKHR(IMFMediaSink_QueryInterface(asink, &T_IID_IMFRealTimeClient, (void **)&rtc), S_OK);
        CHECKHR(IMFMediaSink_QueryInterface(asink, &T_IID_IMFRealTimeClientEx, (void **)&rtcx), S_OK);
        if (pr) { CHECKHR(IMFMediaSinkPreroll_NotifyPreroll(pr, 10000), S_OK); IMFMediaSinkPreroll_Release(pr); }
        if (ssc) { CHECKHR(ssc->lpVtbl->StartStreaming(ssc, FALSE, 0), S_OK); ssc->lpVtbl->Release(ssc); }
        if (rtc && rtcx) {
            CHECKHR(rtc->lpVtbl->RegisterThreads(rtc, 7, L"Playback"), S_OK);
            CHECKHR(rtc->lpVtbl->SetWorkQueue(rtc, MFASYNC_CALLBACK_QUEUE_STANDARD), S_OK);
            CHECKHR(rtc->lpVtbl->UnregisterThreads(rtc), S_OK);
            DWORD idx = 0;
            CHECKHR(rtcx->lpVtbl->RegisterThreadsEx(rtcx, &idx, L"Pro Audio", 1), S_OK);
            CHECK(idx != 0);
            CHECKHR(rtcx->lpVtbl->SetWorkQueueEx(rtcx, MFASYNC_CALLBACK_QUEUE_STANDARD, 1), S_OK);
            CHECKHR(rtcx->lpVtbl->UnregisterThreads(rtcx), S_OK);
        }
        if (rtc) rtc->lpVtbl->Release(rtc);
        if (rtcx) rtcx->lpVtbl->Release(rtcx);
        IMFMediaSink_Shutdown(asink);
        IMFMediaSink_Release(asink);
    }

    IMFMediaSession_Shutdown(sess);
    IMFMediaSession_Release(sess);
}

/* ================================================================== 3. Timed Text (10) + MSE (5) + EME (4) + MediaEngine (4) */

typedef struct { IMFMediaEngineNotify iface; LONG refs; } MeNotify;
static HRESULT WINAPI men_qi(IMFMediaEngineNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((MeNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI men_ar(IMFMediaEngineNotify *i) { return InterlockedIncrement(&((MeNotify *)i)->refs); }
static ULONG WINAPI men_rl(IMFMediaEngineNotify *i) { return InterlockedDecrement(&((MeNotify *)i)->refs); }
static HRESULT WINAPI men_ev(IMFMediaEngineNotify *i, DWORD e, DWORD_PTR p1, DWORD p2) { (void)i; (void)e; (void)p1; (void)p2; return S_OK; }
static IMFMediaEngineNotifyVtbl g_men_vtbl = { men_qi, men_ar, men_rl, men_ev };

typedef struct {
    T_TTNotify iface; LONG refs;
    int added, removed, selected, ready;
} GuestTTNotify;
static HRESULT WINAPI ttn_qi(T_TTNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFTimedTextNotify)) {
        InterlockedIncrement(&((GuestTTNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ttn_ar(T_TTNotify *i) { return InterlockedIncrement(&((GuestTTNotify *)i)->refs); }
static ULONG WINAPI ttn_rl(T_TTNotify *i) { return InterlockedDecrement(&((GuestTTNotify *)i)->refs); }
static void WINAPI ttn_added(T_TTNotify *i, DWORD id) { (void)id; ((GuestTTNotify *)i)->added++; }
static void WINAPI ttn_removed(T_TTNotify *i, DWORD id) { (void)id; ((GuestTTNotify *)i)->removed++; }
static void WINAPI ttn_selected(T_TTNotify *i, DWORD id, BOOL sel) { (void)id; (void)sel; ((GuestTTNotify *)i)->selected++; }
static void WINAPI ttn_ready(T_TTNotify *i, DWORD id) { (void)id; ((GuestTTNotify *)i)->ready++; }
static void WINAPI ttn_err(T_TTNotify *i, DWORD c, HRESULT hr, DWORD id) { (void)i; (void)c; (void)hr; (void)id; }
static void WINAPI ttn_cue(T_TTNotify *i, DWORD ev, double t, T_TTCue *cue) { (void)i; (void)ev; (void)t; (void)cue; }
static void WINAPI ttn_reset(T_TTNotify *i) { (void)i; }
static T_TTNotifyVtbl g_ttn_vtbl = { ttn_qi, ttn_ar, ttn_rl, ttn_added, ttn_removed, ttn_selected, ttn_ready, ttn_err, ttn_cue, ttn_reset };

typedef struct { IMFMediaSourceExtensionNotify iface; LONG refs; int open_c, ended_c, close_c; } GuestMseNotify;
static HRESULT WINAPI msen_qi(IMFMediaSourceExtensionNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaSourceExtensionNotify)) {
        InterlockedIncrement(&((GuestMseNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msen_ar(IMFMediaSourceExtensionNotify *i) { return InterlockedIncrement(&((GuestMseNotify *)i)->refs); }
static ULONG WINAPI msen_rl(IMFMediaSourceExtensionNotify *i) { return InterlockedDecrement(&((GuestMseNotify *)i)->refs); }
static void WINAPI msen_open(IMFMediaSourceExtensionNotify *i) { ((GuestMseNotify *)i)->open_c++; }
static void WINAPI msen_ended(IMFMediaSourceExtensionNotify *i) { ((GuestMseNotify *)i)->ended_c++; }
static void WINAPI msen_close(IMFMediaSourceExtensionNotify *i) { ((GuestMseNotify *)i)->close_c++; }
static IMFMediaSourceExtensionNotifyVtbl g_msen_vtbl = { msen_qi, msen_ar, msen_rl, msen_open, msen_ended, msen_close };

typedef struct { IMFSourceBufferNotify iface; LONG refs; int start_c, abort_c, err_c, upd_c, end_c; } GuestSbNotify;
static HRESULT WINAPI sbn_qi(IMFSourceBufferNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFSourceBufferNotify)) {
        InterlockedIncrement(&((GuestSbNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sbn_ar(IMFSourceBufferNotify *i) { return InterlockedIncrement(&((GuestSbNotify *)i)->refs); }
static ULONG WINAPI sbn_rl(IMFSourceBufferNotify *i) { return InterlockedDecrement(&((GuestSbNotify *)i)->refs); }
static void WINAPI sbn_start(IMFSourceBufferNotify *i) { ((GuestSbNotify *)i)->start_c++; }
static void WINAPI sbn_abort(IMFSourceBufferNotify *i) { ((GuestSbNotify *)i)->abort_c++; }
static void WINAPI sbn_err(IMFSourceBufferNotify *i, HRESULT hr) { (void)hr; ((GuestSbNotify *)i)->err_c++; }
static void WINAPI sbn_upd(IMFSourceBufferNotify *i) { ((GuestSbNotify *)i)->upd_c++; }
static void WINAPI sbn_end(IMFSourceBufferNotify *i) { ((GuestSbNotify *)i)->end_c++; }
static IMFSourceBufferNotifyVtbl g_sbn_vtbl = { sbn_qi, sbn_ar, sbn_rl, sbn_start, sbn_abort, sbn_err, sbn_upd, sbn_end };

typedef struct { IMFMediaKeySessionNotify iface; LONG refs; int msg_c, added_c, err_c; } GuestMksNotify;
static HRESULT WINAPI mksn_qi(IMFMediaKeySessionNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaKeySessionNotify)) {
        InterlockedIncrement(&((GuestMksNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mksn_ar(IMFMediaKeySessionNotify *i) { return InterlockedIncrement(&((GuestMksNotify *)i)->refs); }
static ULONG WINAPI mksn_rl(IMFMediaKeySessionNotify *i) { return InterlockedDecrement(&((GuestMksNotify *)i)->refs); }
static void WINAPI mksn_msg(IMFMediaKeySessionNotify *i, BSTR u, const BYTE *m, DWORD n) { (void)u; (void)m; (void)n; ((GuestMksNotify *)i)->msg_c++; }
static void WINAPI mksn_added(IMFMediaKeySessionNotify *i) { ((GuestMksNotify *)i)->added_c++; }
static void WINAPI mksn_err(IMFMediaKeySessionNotify *i, USHORT c, DWORD s) { (void)c; (void)s; ((GuestMksNotify *)i)->err_c++; }
static IMFMediaKeySessionNotifyVtbl g_mksn_vtbl = { mksn_qi, mksn_ar, mksn_rl, mksn_msg, mksn_added, mksn_err };

static void test_media_engine_mse_eme_timedtext(void)
{
    IMFMediaEngineClassFactoryEx *cfx = NULL;
    IMFMediaEngineClassFactory2 *cf2 = NULL;
    CHECKHR(CoCreateInstance(&T_CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactoryEx, (void **)&cfx), S_OK);
    if (!cfx) return;
    CHECKHR(IMFMediaEngineClassFactoryEx_QueryInterface(cfx, &IID_IMFMediaEngineClassFactory2, (void **)&cf2), S_OK);

    /* MSE: IMFMediaSourceExtension, IMFMediaSourceExtensionNotify, IMFSourceBufferList, IMFSourceBuffer, IMFSourceBufferNotify */
    GuestMseNotify msen = { { &g_msen_vtbl }, 1, 0, 0, 0 };
    IMFAttributes *mse_attr = NULL;
    CHECKHR(MFCreateAttributes(&mse_attr, 1), S_OK);
    CHECKHR(IMFAttributes_SetUnknown(mse_attr, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&msen.iface), S_OK);
    IMFMediaSourceExtension *mse = NULL;
    CHECKHR(IMFMediaEngineClassFactoryEx_CreateMediaSourceExtension(cfx, 0, mse_attr, &mse), S_OK);
    IMFAttributes_Release(mse_attr);
    CHECK(mse != NULL && msen.open_c == 1);
    if (mse) {
        CHECK(IMFMediaSourceExtension_GetReadyState(mse) == MF_MSE_READY_OPEN);
        CHECKHR(IMFMediaSourceExtension_SetDuration(mse, 12.5), S_OK);
        CHECK(fabs(IMFMediaSourceExtension_GetDuration(mse) - 12.5) < 1e-6);
        BSTR mime = SysAllocString(L"video/mp4");
        BSTR bad_mime = SysAllocString(L"application/x-unknown-codec");
        CHECK(IMFMediaSourceExtension_IsTypeSupported(mse, mime) == TRUE);
        CHECK(IMFMediaSourceExtension_IsTypeSupported(mse, bad_mime) == FALSE);

        GuestSbNotify sbn = { { &g_sbn_vtbl }, 1, 0, 0, 0, 0, 0 };
        IMFSourceBuffer *sb = NULL;
        CHECKHR(IMFMediaSourceExtension_AddSourceBuffer(mse, mime, &sbn.iface, &sb), S_OK);
        CHECK(sb != NULL);
        if (sb) {
            CHECK(IMFSourceBuffer_GetUpdating(sb) == FALSE);
            CHECKHR(IMFSourceBuffer_SetTimeStampOffset(sb, 1.0), S_OK);
            CHECK(fabs(IMFSourceBuffer_GetTimeStampOffset(sb) - 1.0) < 1e-6);
            CHECKHR(IMFSourceBuffer_SetAppendWindowStart(sb, 0.5), S_OK);
            CHECK(fabs(IMFSourceBuffer_GetAppendWindowStart(sb) - 0.5) < 1e-6);
            CHECKHR(IMFSourceBuffer_SetAppendWindowEnd(sb, 100.0), S_OK);
            CHECK(fabs(IMFSourceBuffer_GetAppendWindowEnd(sb) - 100.0) < 1e-6);

            BYTE payload[64];
            memset(payload, 0xAB, sizeof(payload));
            CHECKHR(IMFSourceBuffer_Append(sb, payload, sizeof(payload)), S_OK);
            CHECK(sbn.start_c == 1 && sbn.upd_c == 1 && sbn.end_c == 1);

            IMFMediaTimeRange *rng = NULL;
            CHECKHR(IMFSourceBuffer_GetBuffered(sb, &rng), S_OK);
            CHECK(rng != NULL && IMFMediaTimeRange_GetLength(rng) >= 1);
            if (rng) IMFMediaTimeRange_Release(rng);

            IMFByteStream *bs = make_wav_bytestream();
            if (bs) {
                DWORDLONG maxl = 128;
                CHECKHR(IMFSourceBuffer_AppendByteStream(sb, bs, &maxl), S_OK);
                IMFByteStream_Release(bs);
            }
            /* B1 regression: hostile guest IMFByteStream::Read returning got > want must fail cleanly */
            {
                BadReadBs brb = { { &g_brb_vtbl }, 1 };
                DWORDLONG maxl = 64;
                CHECKHR(IMFSourceBuffer_AppendByteStream(sb, &brb.iface, &maxl), E_FAIL);
            }
            CHECKHR(IMFSourceBuffer_Remove(sb, 0.0, 2.0), S_OK);
            CHECKHR(IMFSourceBuffer_Abort(sb), S_OK);
            CHECK(sbn.abort_c == 1);

            IMFSourceBufferList *sbl = IMFMediaSourceExtension_GetSourceBuffers(mse);
            IMFSourceBufferList *asbl = IMFMediaSourceExtension_GetActiveSourceBuffers(mse);
            CHECK(sbl != NULL && IMFSourceBufferList_GetLength(sbl) == 1);
            CHECK(asbl != NULL && IMFSourceBufferList_GetLength(asbl) == 1);
            IMFSourceBuffer *sb0 = IMFSourceBufferList_GetSourceBuffer(sbl, 0);
            CHECK(sb0 == sb);
            if (sb0) IMFSourceBuffer_Release(sb0);
            if (sbl) IMFSourceBufferList_Release(sbl);
            if (asbl) IMFSourceBufferList_Release(asbl);

            IMFSourceBuffer *sb_idx = IMFMediaSourceExtension_GetSourceBuffer(mse, 0);
            CHECK(sb_idx == sb);
            if (sb_idx) IMFSourceBuffer_Release(sb_idx);

            CHECKHR(IMFMediaSourceExtension_RemoveSourceBuffer(mse, sb), S_OK);
            IMFSourceBuffer_Release(sb);
        }
        CHECKHR(IMFMediaSourceExtension_SetEndOfStream(mse, MF_MSE_ERROR_NOERROR), S_OK);
        CHECK(IMFMediaSourceExtension_GetReadyState(mse) == MF_MSE_READY_ENDED && msen.ended_c == 1);
        SysFreeString(mime);
        SysFreeString(bad_mime);
        IMFMediaSourceExtension_Release(mse);
    }

    /* EME: IMFMediaEngineClassFactory2, IMFMediaKeys, IMFMediaKeySession, IMFMediaKeySessionNotify, IMFCdmSuspendNotify */
    if (cf2) {
        BSTR ks = SysAllocString(L"org.w3.clearkey");
        IMFMediaKeys *mk = NULL;
        CHECKHR(IMFMediaEngineClassFactory2_CreateMediaKeys2(cf2, ks, NULL, NULL, &mk), S_OK);
        if (mk) {
            BSTR ks_out = NULL;
            CHECKHR(IMFMediaKeys_get_KeySystem(mk, &ks_out), S_OK);
            CHECK(ks_out && wcscmp(ks_out, L"org.w3.clearkey") == 0);
            SysFreeString(ks_out);

            IMFCdmSuspendNotify *sn = NULL;
            CHECKHR(IMFMediaKeys_GetSuspendNotify(mk, &sn), S_OK);
            if (sn) {
                CHECKHR(IMFCdmSuspendNotify_Begin(sn), S_OK);
                CHECKHR(IMFCdmSuspendNotify_End(sn), S_OK);
                IMFCdmSuspendNotify_Release(sn);
            }

            GuestMksNotify mksn = { { &g_mksn_vtbl }, 1, 0, 0, 0 };
            IMFMediaKeySession *mks = NULL;
            BSTR mtype = SysAllocString(L"video/mp4");
            BYTE initd[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            CHECKHR(IMFMediaKeys_CreateSession(mk, mtype, initd, sizeof(initd), NULL, 0, &mksn.iface, &mks), S_OK);
            CHECK(mks != NULL && mksn.msg_c == 1);
            if (mks) {
                USHORT ec = 99; DWORD sc = 99;
                CHECKHR(IMFMediaKeySession_GetError(mks, &ec, &sc), S_OK);
                CHECK(ec == 0 && sc == 0);
                BSTR sid = NULL, mks_ks = NULL;
                CHECKHR(IMFMediaKeySession_get_SessionId(mks, &sid), S_OK);
                CHECKHR(IMFMediaKeySession_get_KeySystem(mks, &mks_ks), S_OK);
                CHECK(sid && wcslen(sid) > 0 && mks_ks && wcscmp(mks_ks, L"org.w3.clearkey") == 0);
                SysFreeString(sid); SysFreeString(mks_ks);
                BYTE key[16] = { 0x11 };
                CHECKHR(IMFMediaKeySession_Update(mks, key, sizeof(key)), S_OK);
                CHECK(mksn.added_c == 1);
                CHECKHR(IMFMediaKeySession_Close(mks), S_OK);
                IMFMediaKeySession_Release(mks);
            }
            SysFreeString(mtype);
            CHECKHR(IMFMediaKeys_Shutdown(mk), S_OK);
            /* N3 regression: E_POINTER precedence over MF_E_SHUTDOWN */
            CHECKHR(IMFMediaKeys_get_KeySystem(mk, NULL), E_POINTER);
            IMFMediaKeys_Release(mk);
        }
        SysFreeString(ks);
        /* N6 regression: ClassFactory::IsTypeSupported out-ptr probing */
        CHECKHR(IMFMediaEngineClassFactoryEx_IsTypeSupported(cfx, NULL, NULL, (BOOL *)0x1000), E_POINTER);
        IMFMediaEngineClassFactory2_Release(cf2);
    }

    /* IMFMediaEngine: TimedText (10) + Extension + SrcElements + AudioEndpointId */
    MeNotify men = { { &g_men_vtbl }, 1 };
    IMFAttributes *me_attr = NULL;
    CHECKHR(MFCreateAttributes(&me_attr, 1), S_OK);
    CHECKHR(IMFAttributes_SetUnknown(me_attr, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&men.iface), S_OK);
    IMFMediaEngine *eng = NULL;
    CHECKHR(IMFMediaEngineClassFactoryEx_CreateInstance(cfx, MF_MEDIA_ENGINE_AUDIOONLY, me_attr, &eng), S_OK);
    IMFAttributes_Release(me_attr);
    if (eng) {
        /* IMFMediaEngineAudioEndpointId */
        IMFMediaEngineAudioEndpointId *aeid = NULL;
        CHECKHR(IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineAudioEndpointId, (void **)&aeid), S_OK);
        if (aeid) {
            CHECKHR(IMFMediaEngineAudioEndpointId_SetAudioEndpointId(aeid, L"{0.0.0.00000000}.{dev1}"), S_OK);
            LPWSTR ep = NULL;
            CHECKHR(IMFMediaEngineAudioEndpointId_GetAudioEndpointId(aeid, &ep), S_OK);
            CHECK(ep && wcscmp(ep, L"{0.0.0.00000000}.{dev1}") == 0);
            CoTaskMemFree(ep);
            IMFMediaEngineAudioEndpointId_Release(aeid);
        }

        /* IMFMediaEngineSrcElements */
        IMFMediaEngineSrcElements *se = NULL;
        CHECKHR(IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineSrcElements, (void **)&se), S_OK);
        if (se) {
            BSTR u = SysAllocString(L"https://example.com/a.mp4"), t = SysAllocString(L"video/mp4"), m = SysAllocString(L"screen");
            CHECKHR(IMFMediaEngineSrcElements_AddElement(se, u, t, m), S_OK);
            CHECK(IMFMediaEngineSrcElements_GetLength(se) == 1);
            BSTR uo = NULL, to = NULL, mo = NULL;
            CHECKHR(IMFMediaEngineSrcElements_GetURL(se, 0, &uo), S_OK);
            CHECKHR(IMFMediaEngineSrcElements_GetType(se, 0, &to), S_OK);
            CHECKHR(IMFMediaEngineSrcElements_GetMedia(se, 0, &mo), S_OK);
            CHECK(uo && wcscmp(uo, L"https://example.com/a.mp4") == 0);
            CHECK(to && wcscmp(to, L"video/mp4") == 0);
            CHECK(mo && wcscmp(mo, L"screen") == 0);
            SysFreeString(uo); SysFreeString(to); SysFreeString(mo);
            CHECKHR(IMFMediaEngineSrcElements_RemoveAllElements(se), S_OK);
            CHECK(IMFMediaEngineSrcElements_GetLength(se) == 0);
            /* N3 regression: E_POINTER precedence over out-of-range index */
            CHECKHR(IMFMediaEngineSrcElements_GetURL(se, 99, NULL), E_POINTER);
            CHECKHR(IMFMediaEngineSrcElements_GetType(se, 99, NULL), E_POINTER);
            CHECKHR(IMFMediaEngineSrcElements_GetMedia(se, 99, NULL), E_POINTER);
            SysFreeString(u); SysFreeString(t); SysFreeString(m);
            IMFMediaEngineSrcElements_Release(se);
        }

        /* IMFMediaEngineExtension */
        IMFMediaEngineExtension *ext = NULL;
        CHECKHR(IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineExtension, (void **)&ext), S_OK);
        if (ext) {
            MF_MEDIA_ENGINE_CANPLAY cp = MF_MEDIA_ENGINE_CANPLAY_NOT_SUPPORTED;
            BSTR m = SysAllocString(L"video/mp4");
            CHECKHR(IMFMediaEngineExtension_CanPlayType(ext, FALSE, m, &cp), S_OK);
            CHECK(cp != MF_MEDIA_ENGINE_CANPLAY_NOT_SUPPORTED);
            IMFByteStream *bs = make_wav_bytestream();
            if (bs) {
                SyncCb cb = { { &g_scb_vtbl }, 1, CreateEventA(NULL, FALSE, FALSE, NULL), NULL };
                IUnknown *cookie = NULL;
                CHECKHR(IMFMediaEngineExtension_BeginCreateObject(ext, m, bs, MF_OBJECT_BYTESTREAM, &cookie, &cb.iface, NULL), S_OK);
                CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
                IUnknown *obj = NULL;
                CHECKHR(IMFMediaEngineExtension_EndCreateObject(ext, cb.res, &obj), S_OK);
                CHECK(obj != NULL);
                if (obj) IUnknown_Release(obj);
                CHECKHR(IMFMediaEngineExtension_CancelObjectCreation(ext, cookie), S_OK);
                if (cb.res) IMFAsyncResult_Release(cb.res);
                wait_refs1(&cb.refs); CloseHandle(cb.ev);
                IMFByteStream_Release(bs);
            }
            SysFreeString(m);
            IMFMediaEngineExtension_Release(ext);
        }

        /* Timed Text (all 10 interfaces) */
        T_TimedText *tt = NULL;
        CHECKHR(IMFMediaEngine_QueryInterface(eng, &T_IID_IMFTimedText, (void **)&tt), S_OK);
        if (tt) {
            GuestTTNotify ttn = { { &g_ttn_vtbl }, 1, 0, 0, 0, 0 };
            CHECKHR(tt->lpVtbl->RegisterNotifications(tt, &ttn.iface), S_OK);
            CHECKHR(tt->lpVtbl->SetCueTimeOffset(tt, 0.25), S_OK);
            double off = 0.0;
            CHECKHR(tt->lpVtbl->GetCueTimeOffset(tt, &off), S_OK);
            CHECK(fabs(off - 0.25) < 1e-6);
            CHECKHR(tt->lpVtbl->SetInBandEnabled(tt, TRUE), S_OK);
            CHECK(tt->lpVtbl->IsInBandEnabled(tt) == TRUE);

            T_TTTrack *trk = NULL;
            CHECKHR(tt->lpVtbl->AddTrack(tt, L"English", L"en", 1 /* SUBTITLES */, &trk), S_OK);
            CHECK(trk != NULL && ttn.added == 1);
            if (trk) {
                DWORD tid = trk->lpVtbl->GetId(trk);
                CHECKHR(tt->lpVtbl->SelectTrack(tt, tid, TRUE), S_OK);
                CHECK(trk->lpVtbl->IsActive(trk) == TRUE && ttn.selected == 1);
                CHECKHR(trk->lpVtbl->SetLabel(trk, L"English (CC)"), S_OK);
                LPWSTR lbl = NULL, lng = NULL, dt = NULL;
                CHECKHR(trk->lpVtbl->GetLabel(trk, &lbl), S_OK);
                CHECKHR(trk->lpVtbl->GetLanguage(trk, &lng), S_OK);
                CHECKHR(trk->lpVtbl->GetInBandMetadataTrackDispatchType(trk, &dt), S_OK);
                CHECK(lbl && wcscmp(lbl, L"English (CC)") == 0 && lng && wcscmp(lng, L"en") == 0 && dt != NULL);
                CoTaskMemFree(lbl); CoTaskMemFree(lng); CoTaskMemFree(dt);
                CHECK(trk->lpVtbl->GetTrackKind(trk) == 1 && trk->lpVtbl->IsInBand(trk) == FALSE);
                CHECK(trk->lpVtbl->GetErrorCode(trk) == 0 && trk->lpVtbl->GetExtendedErrorCode(trk) == S_OK);
                CHECK(trk->lpVtbl->GetReadyState(trk) == 2 /* LOADED */);
                GUID fmt = { 0 };
                CHECKHR(trk->lpVtbl->GetDataFormat(trk, &fmt), S_OK);

                T_TTCueList *cl = NULL;
                CHECKHR(trk->lpVtbl->GetCueList(trk, &cl), S_OK);
                if (cl) {
                    T_TTCue *tcue = NULL, *dcue = NULL;
                    CHECKHR(cl->lpVtbl->AddTextCue(cl, 1.0, 3.0, L"Line 1\nLine 2", &tcue), S_OK);
                    BYTE bin[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
                    CHECKHR(cl->lpVtbl->AddDataCue(cl, 5.0, 2.0, bin, 4, &dcue), S_OK);
                    CHECK(cl->lpVtbl->GetLength(cl) == 2);
                    if (tcue) {
                        CHECK(tcue->lpVtbl->GetTrackId(tcue) == tid);
                        CHECK(fabs(tcue->lpVtbl->GetStartTime(tcue) - 1.0) < 1e-6);
                        CHECK(fabs(tcue->lpVtbl->GetDuration(tcue) - 3.0) < 1e-6);
                        CHECK(tcue->lpVtbl->GetLineCount(tcue) == 2);
                        LPWSTR oid = NULL;
                        CHECKHR(tcue->lpVtbl->GetOriginalId(tcue, &oid), S_OK);
                        if (oid) {
                            T_TTCue *found = NULL;
                            CHECKHR(cl->lpVtbl->GetCueByOriginalId(cl, oid, &found), S_OK);
                            CHECK(found == tcue);
                            if (found) found->lpVtbl->Release(found);
                            CoTaskMemFree(oid);
                        }
                        T_TTRegion *reg = NULL;
                        CHECKHR(tcue->lpVtbl->GetRegion(tcue, &reg), S_OK);
                        if (reg) {
                            LPWSTR rn = NULL; double x, y, w, h, lh, b, st, a, e; DWORD u; MFARGB bg; BOOL clip, wrap; INT32 z;
                            CHECKHR(reg->lpVtbl->GetName(reg, &rn), S_OK); CoTaskMemFree(rn);
                            CHECKHR(reg->lpVtbl->GetPosition(reg, &x, &y, &u), S_OK);
                            CHECKHR(reg->lpVtbl->GetExtent(reg, &w, &h, &u), S_OK);
                            CHECKHR(reg->lpVtbl->GetBackgroundColor(reg, &bg), S_OK);
                            CHECKHR(reg->lpVtbl->GetWritingMode(reg, &u), S_OK);
                            CHECKHR(reg->lpVtbl->GetDisplayAlignment(reg, &u), S_OK);
                            CHECKHR(reg->lpVtbl->GetLineHeight(reg, &lh, &u), S_OK);
                            CHECKHR(reg->lpVtbl->GetClipOverflow(reg, &clip), S_OK);
                            CHECKHR(reg->lpVtbl->GetPadding(reg, &b, &st, &a, &e, &u), S_OK);
                            CHECKHR(reg->lpVtbl->GetWrap(reg, &wrap), S_OK);
                            CHECKHR(reg->lpVtbl->GetZIndex(reg, &z), S_OK);
                            CHECKHR(reg->lpVtbl->GetScrollMode(reg, &u), S_OK);
                            reg->lpVtbl->Release(reg);
                        }
                        T_TTStyle *sty = NULL;
                        CHECKHR(tcue->lpVtbl->GetStyle(tcue, &sty), S_OK);
                        if (sty) {
                            LPWSTR sn = NULL, ff = NULL; double fsz, th, bl; DWORD u; MFARGB c; BOOL bv;
                            CHECKHR(sty->lpVtbl->GetName(sty, &sn), S_OK); CoTaskMemFree(sn);
                            CHECK(sty->lpVtbl->IsExternal(sty) == FALSE);
                            CHECKHR(sty->lpVtbl->GetFontFamily(sty, &ff), S_OK); CoTaskMemFree(ff);
                            CHECKHR(sty->lpVtbl->GetFontSize(sty, &fsz, &u), S_OK);
                            CHECKHR(sty->lpVtbl->GetColor(sty, &c), S_OK);
                            CHECKHR(sty->lpVtbl->GetBackgroundColor(sty, &c), S_OK);
                            CHECKHR(sty->lpVtbl->GetShowBackgroundAlways(sty, &bv), S_OK);
                            CHECKHR(sty->lpVtbl->GetFontStyle(sty, &u), S_OK);
                            CHECKHR(sty->lpVtbl->GetBold(sty, &bv), S_OK);
                            CHECKHR(sty->lpVtbl->GetRightToLeft(sty, &bv), S_OK);
                            CHECKHR(sty->lpVtbl->GetTextAlignment(sty, &u), S_OK);
                            CHECKHR(sty->lpVtbl->GetTextDecoration(sty, &u), S_OK);
                            CHECKHR(sty->lpVtbl->GetTextOutline(sty, &c, &th, &bl, &u), S_OK);
                            sty->lpVtbl->Release(sty);
                        }
                        T_TTFmtText *ft = NULL;
                        CHECKHR(tcue->lpVtbl->GetLine(tcue, 0, &ft), S_OK);
                        if (ft) {
                            LPWSTR ltxt = NULL;
                            CHECKHR(ft->lpVtbl->GetText(ft, &ltxt), S_OK);
                            CHECK(ltxt && wcscmp(ltxt, L"Line 1") == 0);
                            CoTaskMemFree(ltxt);
                            CHECK(ft->lpVtbl->GetSubformattingCount(ft) == 1);
                            DWORD fc = 99, fl = 0; T_TTStyle *s2 = NULL;
                            CHECKHR(ft->lpVtbl->GetSubformatting(ft, 0, &fc, &fl, &s2), S_OK);
                            CHECK(fc == 0 && fl == 6 && s2 != NULL);
                            if (s2) s2->lpVtbl->Release(s2);
                            ft->lpVtbl->Release(ft);
                        }
                        tcue->lpVtbl->Release(tcue);
                    }
                    if (dcue) {
                        T_TTBinary *tb = NULL;
                        CHECKHR(dcue->lpVtbl->GetData(dcue, &tb), S_OK);
                        if (tb) {
                            const BYTE *dp = NULL; DWORD dl = 0;
                            CHECKHR(tb->lpVtbl->GetData(tb, &dp, &dl), S_OK);
                            CHECK(dl == 4 && dp && dp[0] == 0xDE && dp[3] == 0xEF);
                            tb->lpVtbl->Release(tb);
                        }
                        CHECKHR(cl->lpVtbl->RemoveCue(cl, dcue), S_OK);
                        dcue->lpVtbl->Release(dcue);
                    }
                    cl->lpVtbl->Release(cl);
                }

                DWORD url_tid = 0;
                CHECKHR(tt->lpVtbl->AddDataSourceFromUrl(tt, L"https://example.com/sub.vtt", L"French", L"fr", 3 /* METADATA */, FALSE, &url_tid), S_OK);
                CHECK(url_tid != 0 && ttn.ready == 1);
                IMFByteStream *bs = make_wav_bytestream();
                if (bs) {
                    DWORD bs_tid = 0;
                    CHECKHR(tt->lpVtbl->AddDataSource(tt, bs, L"Spanish", L"es", 1, FALSE, &bs_tid), S_OK);
                    CHECK(bs_tid != 0);
                    IMFByteStream_Release(bs);
                }

                T_TTTrackList *tl = NULL, *atl = NULL, *ttl = NULL, *mtl = NULL;
                CHECKHR(tt->lpVtbl->GetTracks(tt, &tl), S_OK);
                CHECKHR(tt->lpVtbl->GetActiveTracks(tt, &atl), S_OK);
                CHECKHR(tt->lpVtbl->GetTextTracks(tt, &ttl), S_OK);
                CHECKHR(tt->lpVtbl->GetMetadataTracks(tt, &mtl), S_OK);
                CHECK(tl && tl->lpVtbl->GetLength(tl) == 3);
                CHECK(atl && atl->lpVtbl->GetLength(atl) == 1);
                CHECK(ttl && ttl->lpVtbl->GetLength(ttl) == 2);
                CHECK(mtl && mtl->lpVtbl->GetLength(mtl) == 1);
                T_TTTrack *t0 = NULL;
                CHECKHR(tl->lpVtbl->GetTrackById(tl, tid, &t0), S_OK);
                CHECK(t0 == trk);
                if (t0) t0->lpVtbl->Release(t0);
                if (tl) tl->lpVtbl->Release(tl);
                if (atl) atl->lpVtbl->Release(atl);
                if (ttl) ttl->lpVtbl->Release(ttl);
                if (mtl) mtl->lpVtbl->Release(mtl);

                CHECKHR(tt->lpVtbl->RemoveTrack(tt, trk), S_OK);
                CHECK(ttn.removed == 1);
                trk->lpVtbl->Release(trk);
            }
            CHECKHR(tt->lpVtbl->RegisterNotifications(tt, NULL), S_OK);
            tt->lpVtbl->Release(tt);
        }

        IMFMediaEngine_Shutdown(eng);
        IMFMediaEngine_Release(eng);
    }

    IMFMediaEngineClassFactoryEx_Release(cfx);
}

/* ================================================================== 4. SourceReaderEx + Callback2, MediaSourceEx + TopoProvider, ByteStream (4), AllocatorNotifyEx */

typedef struct {
    IMFSourceReaderCallback2 iface;
    LONG refs;
    LONG xform_changes;
    LONG stream_errs;
} ReaderCb2;
static HRESULT WINAPI rcb2_qi(IMFSourceReaderCallback2 *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFSourceReaderCallback) || IsEqualGUID(iid, &IID_IMFSourceReaderCallback2)) {
        InterlockedIncrement(&((ReaderCb2 *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rcb2_ar(IMFSourceReaderCallback2 *i) { return InterlockedIncrement(&((ReaderCb2 *)i)->refs); }
static ULONG WINAPI rcb2_rl(IMFSourceReaderCallback2 *i) { return InterlockedDecrement(&((ReaderCb2 *)i)->refs); }
static HRESULT WINAPI rcb2_read(IMFSourceReaderCallback2 *i, HRESULT hr, DWORD s, DWORD f, LONGLONG ts, IMFSample *smp) { (void)i; (void)hr; (void)s; (void)f; (void)ts; (void)smp; return S_OK; }
static HRESULT WINAPI rcb2_flush(IMFSourceReaderCallback2 *i, DWORD s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI rcb2_ev(IMFSourceReaderCallback2 *i, DWORD s, IMFMediaEvent *e) { (void)i; (void)s; (void)e; return S_OK; }
static HRESULT WINAPI rcb2_xform(IMFSourceReaderCallback2 *i) { InterlockedIncrement(&((ReaderCb2 *)i)->xform_changes); return S_OK; }
static HRESULT WINAPI rcb2_serr(IMFSourceReaderCallback2 *i, DWORD s, HRESULT hr) { (void)s; (void)hr; InterlockedIncrement(&((ReaderCb2 *)i)->stream_errs); return S_OK; }
static IMFSourceReaderCallback2Vtbl g_rcb2_vtbl = { rcb2_qi, rcb2_ar, rcb2_rl, rcb2_read, rcb2_flush, rcb2_ev, rcb2_xform, rcb2_serr };

typedef struct {
    IMFVideoSampleAllocatorNotifyEx iface;
    LONG refs;
    LONG releases;
    LONG prunes;
    HANDLE rel_ev;
} AllocNotifyEx;
static HRESULT WINAPI anx_qi(IMFVideoSampleAllocatorNotifyEx *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFVideoSampleAllocatorNotify) || IsEqualGUID(iid, &IID_IMFVideoSampleAllocatorNotifyEx)) {
        InterlockedIncrement(&((AllocNotifyEx *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI anx_ar(IMFVideoSampleAllocatorNotifyEx *i) { return InterlockedIncrement(&((AllocNotifyEx *)i)->refs); }
static ULONG WINAPI anx_rl(IMFVideoSampleAllocatorNotifyEx *i) { return InterlockedDecrement(&((AllocNotifyEx *)i)->refs); }
static HRESULT WINAPI anx_rel(IMFVideoSampleAllocatorNotifyEx *i)
{
    AllocNotifyEx *a = (AllocNotifyEx *)i;
    InterlockedIncrement(&a->releases);
    if (a->rel_ev) SetEvent(a->rel_ev);
    return S_OK;
}
static HRESULT WINAPI anx_prune(IMFVideoSampleAllocatorNotifyEx *i, IMFSample *s) { (void)s; InterlockedIncrement(&((AllocNotifyEx *)i)->prunes); return S_OK; }
static IMFVideoSampleAllocatorNotifyExVtbl g_anx_vtbl = { anx_qi, anx_ar, anx_rl, anx_rel, anx_prune };

static void test_reader_source_bytestream_allocator(void)
{
    /* ByteStream companion interfaces (4): Buffering, TimeSeek, CacheControl, SampleOutputStream */
    IMFByteStream *bs = make_wav_bytestream();
    CHECK(bs != NULL);
    if (bs) {
        IMFByteStreamBuffering *buf = NULL;
        T_ByteStreamTimeSeek *ts = NULL;
        T_ByteStreamCacheControl *cc = NULL;
        IMFSampleOutputStream *sos = NULL;
        CHECKHR(IMFByteStream_QueryInterface(bs, &IID_IMFByteStreamBuffering, (void **)&buf), S_OK);
        CHECKHR(IMFByteStream_QueryInterface(bs, &T_IID_IMFByteStreamTimeSeek, (void **)&ts), S_OK);
        CHECKHR(IMFByteStream_QueryInterface(bs, &T_IID_IMFByteStreamCacheControl, (void **)&cc), S_OK);
        CHECKHR(IMFByteStream_QueryInterface(bs, &IID_IMFSampleOutputStream, (void **)&sos), S_OK);

        if (buf) {
            MFBYTESTREAM_BUFFERING_PARAMS bp;
            memset(&bp, 0, sizeof(bp));
            bp.cbTotalFileSize = 1024; bp.dRate = 1.0f;
            CHECKHR(IMFByteStreamBuffering_SetBufferingParams(buf, &bp), S_OK);
            CHECKHR(IMFByteStreamBuffering_EnableBuffering(buf, TRUE), S_OK);
            CHECKHR(IMFByteStreamBuffering_StopBuffering(buf), S_OK);
            IMFByteStreamBuffering_Release(buf);
        }
        if (ts) {
            BOOL sup = TRUE;
            CHECKHR(ts->lpVtbl->IsTimeSeekSupported(ts, &sup), S_OK);
            CHECK(sup == FALSE);
            CHECKHR(ts->lpVtbl->TimeSeek(ts, 50000), S_OK);
            QWORD st = 0, sp = 0, du = 0;
            CHECKHR(ts->lpVtbl->GetTimeSeekResult(ts, &st, &sp, &du), S_OK);
            CHECK(st == 50000);
            ts->lpVtbl->Release(ts);
        }
        if (cc) {
            CHECKHR(cc->lpVtbl->StopBackgroundTransfer(cc), S_OK);
            cc->lpVtbl->Release(cc);
        }
        if (sos) {
            IMFSample *smp = NULL;
            IMFMediaBuffer *mb = NULL;
            CHECKHR(MFCreateSample(&smp), S_OK);
            CHECKHR(MFCreateMemoryBuffer(16, &mb), S_OK);
            IMFMediaBuffer_SetCurrentLength(mb, 4);
            IMFSample_AddBuffer(smp, mb);
            IMFMediaBuffer_Release(mb);
            SyncCb cb = { { &g_scb_vtbl }, 1, CreateEventA(NULL, FALSE, FALSE, NULL), NULL };
            CHECKHR(IMFSampleOutputStream_BeginWriteSample(sos, smp, &cb.iface, NULL), S_OK);
            CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
            CHECKHR(IMFSampleOutputStream_EndWriteSample(sos, cb.res), S_OK);
            CHECKHR(IMFSampleOutputStream_Close(sos), S_OK);
            CHECKHR(IMFSampleOutputStream_BeginWriteSample(sos, smp, &cb.iface, NULL), MF_E_SHUTDOWN);
            if (cb.res) IMFAsyncResult_Release(cb.res);
            wait_refs1(&cb.refs); CloseHandle(cb.ev);
            IMFSample_Release(smp);
            IMFSampleOutputStream_Release(sos);
        }
        IMFByteStream_Release(bs);
    }

    /* IMFSourceReaderEx + IMFSourceReaderCallback2 */
    IMFByteStream *wav_bs = make_wav_bytestream();
    if (wav_bs) {
        ReaderCb2 rcb = { { &g_rcb2_vtbl }, 1, 0, 0 };
        IMFAttributes *ra = NULL;
        CHECKHR(MFCreateAttributes(&ra, 1), S_OK);
        CHECKHR(IMFAttributes_SetUnknown(ra, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&rcb.iface), S_OK);
        IMFSourceReader *sr = NULL;
        HRESULT sr_hr = MFCreateSourceReaderFromByteStream(wav_bs, ra, &sr);
#ifdef _WIN64
        CHECKHR(sr_hr, S_OK);
#else
        CHECK(sr_hr == S_OK || sr_hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE);
#endif
        IMFAttributes_Release(ra);
        if (sr) {
            IMFSourceReaderEx *srx = NULL;
            CHECKHR(IMFSourceReader_QueryInterface(sr, &IID_IMFSourceReaderEx, (void **)&srx), S_OK);
            if (srx) {
                IMFMediaType *nat = NULL;
                CHECKHR(IMFSourceReaderEx_GetNativeMediaType(srx, 0, 0, &nat), S_OK);
                DWORD sflags = 99;
                CHECKHR(IMFSourceReaderEx_SetNativeMediaType(srx, 0, nat, &sflags), S_OK);
                CHECK(sflags == 0);
                IMFMediaType_Release(nat);

                IMFTransform *resamp = NULL;
                CHECKHR(CoCreateInstance(&T_CLSID_CResamplerMediaObject, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&resamp), S_OK);
                if (resamp) {
                    CHECKHR(IMFSourceReaderEx_AddTransformForStream(srx, 0, (IUnknown *)resamp), S_OK);
                    CHECK(rcb.xform_changes == 1);
                    GUID cat = { 0 };
                    IMFTransform *got = NULL;
                    CHECKHR(IMFSourceReaderEx_GetTransformForStream(srx, 0, 0, &cat, &got), S_OK);
                    CHECK(got == resamp);
                    if (got) IMFTransform_Release(got);
                    CHECKHR(IMFSourceReaderEx_RemoveAllTransformsForStream(srx, 0), S_OK);
                    CHECK(rcb.xform_changes == 2);
                    IMFTransform_Release(resamp);
                }
                IMFSourceReaderEx_Release(srx);
            }
            IMFSourceReader_Release(sr);
        }
        IMFByteStream_Release(wav_bs);
    }

    /* IMFMediaSourceEx + IMFMediaSourceTopologyProvider */
    IMFByteStream *wav_bs2 = make_wav_bytestream();
    if (wav_bs2) {
        IMFSourceResolver *res = NULL;
        CHECKHR(MFCreateSourceResolver(&res), S_OK);
        if (res) {
            MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
            IUnknown *unk = NULL;
            HRESULT res_hr = IMFSourceResolver_CreateObjectFromByteStream(res, wav_bs2, L"test.wav", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
#ifdef _WIN64
            CHECKHR(res_hr, S_OK);
#else
            CHECK(res_hr == S_OK || res_hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE);
#endif
            if (unk) {
                IMFMediaSourceEx *msx = NULL;
                CHECKHR(IUnknown_QueryInterface(unk, &IID_IMFMediaSourceEx, (void **)&msx), S_OK);
                if (msx) {
                    IMFAttributes *sa = NULL, *sta = NULL;
                    CHECKHR(IMFMediaSourceEx_GetSourceAttributes(msx, &sa), S_OK);
                    CHECK(sa != NULL);
                    if (sa) IMFAttributes_Release(sa);

                    IMFPresentationDescriptor *pd = NULL;
                    CHECKHR(IMFMediaSourceEx_CreatePresentationDescriptor(msx, &pd), S_OK);
                    if (pd) {
                        BOOL sel = FALSE;
                        IMFStreamDescriptor *sd = NULL;
                        DWORD sid = 0;
                        CHECKHR(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd), S_OK);
                        if (sd) {
                            CHECKHR(IMFStreamDescriptor_GetStreamIdentifier(sd, &sid), S_OK);
                            IMFStreamDescriptor_Release(sd);
                        }
                        CHECKHR(IMFMediaSourceEx_GetStreamAttributes(msx, sid, &sta), S_OK);
                        CHECK(sta != NULL);
                        if (sta) IMFAttributes_Release(sta);
                        CHECKHR(IMFMediaSourceEx_SetD3DManager(msx, NULL), S_OK);

                        T_SourceTopoProvider *stp = NULL;
                        CHECKHR(IMFMediaSourceEx_QueryInterface(msx, &T_IID_IMFMediaSourceTopologyProvider, (void **)&stp), S_OK);
                        if (stp) {
                            /* B4 regression: canonical IUnknown identity + persistent IMFMetadataProvider across QIs */
                            IUnknown *u_ms = NULL, *u_stp = NULL;
                            CHECKHR(IMFMediaSourceEx_QueryInterface(msx, &IID_IUnknown, (void **)&u_ms), S_OK);
                            CHECKHR(stp->lpVtbl->QueryInterface(stp, &IID_IUnknown, (void **)&u_stp), S_OK);
                            CHECK(u_ms != NULL && u_ms == u_stp);
                            if (u_ms) IUnknown_Release(u_ms);
                            if (u_stp) IUnknown_Release(u_stp);

                            IMFMetadataProvider *mp1 = NULL, *mp2 = NULL;
                            CHECKHR(IMFMediaSourceEx_QueryInterface(msx, &IID_IMFMetadataProvider, (void **)&mp1), S_OK);
                            if (mp1) {
                                IMFMetadata *md1 = NULL;
                                CHECKHR(IMFMetadataProvider_GetMFMetadata(mp1, pd, 0, 0, &md1), S_OK);
                                if (md1) {
                                    PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_LPWSTR; pv.pwszVal = L"Persisted";
                                    CHECKHR(IMFMetadata_SetProperty(md1, L"Author", &pv), S_OK);
                                    IMFMetadata_Release(md1);
                                }
                                IMFMetadataProvider_Release(mp1);
                            }
                            CHECKHR(IMFMediaSourceEx_QueryInterface(msx, &IID_IMFMetadataProvider, (void **)&mp2), S_OK);
                            if (mp2) {
                                IMFMetadata *md2 = NULL;
                                CHECKHR(IMFMetadataProvider_GetMFMetadata(mp2, pd, 0, 0, &md2), S_OK);
                                if (md2) {
                                    PROPVARIANT pvo; PropVariantInit(&pvo);
                                    CHECKHR(IMFMetadata_GetProperty(md2, L"Author", &pvo), S_OK);
                                    CHECK(pvo.vt == VT_LPWSTR && pvo.pwszVal && wcscmp(pvo.pwszVal, L"Persisted") == 0);
                                    PropVariantClear(&pvo);
                                    IMFMetadata_Release(md2);
                                }
                                IMFMetadataProvider_Release(mp2);
                            }

                            IMFTopology *topo = NULL;
                            CHECKHR(stp->lpVtbl->GetMediaSourceTopology(stp, pd, &topo), S_OK);
                            WORD ncount = 0;
                            CHECK(topo != NULL && IMFTopology_GetNodeCount(topo, &ncount) == S_OK && ncount >= 1);
                            if (topo) IMFTopology_Release(topo);
                            stp->lpVtbl->Release(stp);
                        }
                        IMFPresentationDescriptor_Release(pd);
                    }
                    IMFMediaSourceEx_Shutdown(msx);
                    IMFMediaSourceEx_Release(msx);
                }
                IUnknown_Release(unk);
            }
            IMFSourceResolver_Release(res);
        }
        IMFByteStream_Release(wav_bs2);
    }

    /* IMFVideoSampleAllocatorNotify & IMFVideoSampleAllocatorNotifyEx */
    IMFVideoSampleAllocatorEx *alloc = NULL;
    typedef HRESULT (WINAPI *alloc_ex_t)(REFIID, void **);
    alloc_ex_t pAllocEx = (alloc_ex_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateVideoSampleAllocatorEx");
    CHECK(pAllocEx != NULL);
    if (pAllocEx && pAllocEx(&IID_IMFVideoSampleAllocatorEx, (void **)&alloc) == S_OK && alloc) {
        IMFVideoSampleAllocatorCallback *cb = NULL;
        CHECKHR(IMFVideoSampleAllocatorEx_QueryInterface(alloc, &IID_IMFVideoSampleAllocatorCallback, (void **)&cb), S_OK);
        IMFMediaType *mt = NULL;
        CHECKHR(MFCreateMediaType(&mt), S_OK);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 48);

        AllocNotifyEx anx = { { &g_anx_vtbl }, 1, 0, 0, CreateEventA(NULL, FALSE, FALSE, NULL) };
        if (cb) {
            CHECKHR(IMFVideoSampleAllocatorCallback_SetCallback(cb, (IMFVideoSampleAllocatorNotify *)&anx.iface), S_OK);
            CHECKHR(IMFVideoSampleAllocatorEx_InitializeSampleAllocator(alloc, 2, mt), S_OK);
            IMFSample *s1 = NULL;
            CHECKHR(IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s1), S_OK);
            if (s1) IMFSample_Release(s1);
            CHECK(WaitForSingleObject(anx.rel_ev, 3000) == WAIT_OBJECT_0);
            CHECK(anx.releases >= 1);
            CHECKHR(IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(alloc), S_OK);
            CHECK(anx.prunes == 2);
            CHECKHR(IMFVideoSampleAllocatorCallback_SetCallback(cb, NULL), S_OK);
            IMFVideoSampleAllocatorCallback_Release(cb);
        }
        CloseHandle(anx.rel_ev);
        IMFMediaType_Release(mt);
        IMFVideoSampleAllocatorEx_Release(alloc);
    }
}

int main(void)
{
    CHECKHR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    CHECKHR(MFStartup(MF_VERSION, MFSTARTUP_FULL), S_OK);

    test_dxva2_ifaces();
    test_session_and_transform_ifaces();
    test_media_engine_mse_eme_timedtext();
    test_reader_source_bytestream_allocator();

    MFShutdown();
    CoUninitialize();

    if (fails) {
        printf("P1_4_VIDEO_IFACES_494 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("P1_4_VIDEO_IFACES_494 OK\n");
    return 0;
}
