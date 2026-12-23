/*
 * Phase 2 Wave 1D (1440): Deep COM/Media Foundation + WMVCore E_NOTIMPL burn-down regression tests.
 *
 * Covers every newly implemented COM method (positive round-trips, refcounts, NULL/bad arg validation):
 *   1. mf_video_classes.cpp: CMSH264EncoderMFT::GetOutputStreamAttributes, SetOutputBounds
 *   2. mfformat.cpp: MFInitAMMediaTypeFromMFMediaType (non-AV major types),
 *      EVR VideoMixer::SetOutputBounds, IMFVideoProcessor (GetAvailableVideoProcessorModes,
 *      Get/SetVideoProcessorMode, GetVideoProcessorCaps, GetProcAmpRange, Get/SetProcAmpValues,
 *      GetFilteringRange, Get/SetFilteringValue)
 *   3. mfsession.cpp: SampleCopierMFT::SetOutputBounds
 *   4. mfwriter.cpp: FileMediaSink::GetStreamSinkByIndex / GetStreamSinkById (+ IMFStreamSink &
 *      IMFMediaTypeHandler), SinkEncoderMft::SetOutputBounds / ProcessInput / ProcessOutput / GetAttributes
 *   5. mftransform.cpp: Transform::SetOutputBounds, IMediaObject::Get/SetInputMaxLatency,
 *      IPropertyStore (GetCount, GetAt, GetValue, SetValue, Commit)
 *   6. wmvcore.cpp: IWMProfile3 (Name/Desc/StorageFormat/Streams/MutualExclusion/BandwidthSharing/
 *      StreamPrioritization/GetExpectedPacketCount), IWMProfileManager (SaveProfile/LoadProfileByData/
 *      LoadProfileByID), IWMHeaderInfo3 (Set/Add/Modify/DeleteAttribute, Add/RemoveMarker,
 *      Add/Remove/GetScript, Add/GetCodecInfo), IWMLanguageList, IWMReaderTimecode,
 *      IReferenceClock (GetTime/AdviseTime/AdvisePeriodic/Unadvise), IWMReaderStreamClock,
 *      IWMReaderTypeNegotiation, IWMReaderNetworkConfig2 (UDP ranges, proxy config, logging URLs),
 *      IWMSyncReader2::SetRangeByTimecode, IWMReaderAdvanced2..4 (GetURL, StopNetStreaming,
 *      StartAtPosition, SaveFileAs), IWMWriter/Advanced3/Preprocess (GetStatistics/Ex,
 *      Get/SetInputSetting, Preprocess passes, SetProfileByID, GetInputCount),
 *      IWMIndexer2::StartIndexing, IWMWriterNetworkSink::Open, IWMWriterPushSink::Connect.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <d3d9.h>
#include <evr.h>
#include <evr9.h>
#include <dxva2api.h>
#include <dshow.h>
#include <propsys.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- GUIDs ---- */
DEFINE_GUID(kCLSID_CMSH264EncoderMFT,  0x6ca50344, 0x051a, 0x4ded, 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35);
DEFINE_GUID(kCLSID_CResamplerMediaObj, 0xf447b69e, 0x1884, 0x4a7e, 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3);
DEFINE_GUID(kIID_IMediaObject,         0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(kDXVA2_SoftwareVP,         0x4553d47f, 0xee7e, 0x4e3f, 0x94, 0x75, 0xdb, 0xf1, 0x37, 0x6c, 0x48, 0x10);
DEFINE_GUID(kMFMediaType_Binary,       0x72178c25, 0xe45b, 0x11d5, 0xbc, 0x2a, 0x00, 0xb0, 0xd0, 0xf3, 0xf4, 0xab);
DEFINE_GUID(kFORMAT_None,              0x0f6417d6, 0xc318, 0x11d0, 0xa4, 0x3f, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96);
DEFINE_GUID(kTestKeyFmt,               0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01);
DEFINE_GUID(kUnknownGuid,              0xdeadbeef, 0x1234, 0x5678, 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67);
static const GUID kGUID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

/* WMVCore IIDs */
DEFINE_GUID(kIID_IWMProfile,              0x96406bdb, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(kIID_IWMProfile3,             0x00ef96cc, 0xa461, 0x4546, 0x8b, 0xcd, 0xc9, 0xa2, 0x8f, 0x0e, 0x06, 0xf5);
DEFINE_GUID(kIID_IWMStreamConfig,         0x96406bdc, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(kIID_IWMMutualExclusion,      0x96406bde, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(kIID_IWMBandwidthSharing,     0xad694af1, 0xf8d9, 0x42f8, 0xbc, 0x47, 0x70, 0x31, 0x1b, 0x0c, 0x4f, 0x9e);
DEFINE_GUID(kIID_IWMStreamPrioritization, 0x8c1c6090, 0xf9a8, 0x4748, 0x8e, 0xc3, 0xdd, 0x11, 0x08, 0xba, 0x1e, 0x77);
DEFINE_GUID(kIID_IWMHeaderInfo3,          0x15cc68e3, 0x27cc, 0x4ecd, 0xb2, 0x22, 0x3f, 0x5d, 0x02, 0xd8, 0x0b, 0xd5);
DEFINE_GUID(kIID_IWMLanguageList,         0xdf683f00, 0x2d49, 0x4d8e, 0x92, 0xb7, 0xfb, 0x19, 0xf6, 0xa0, 0xdc, 0x57);
DEFINE_GUID(kIID_IWMReaderTimecode,       0xf369e2f0, 0xe081, 0x4fe6, 0x84, 0x50, 0xb8, 0x10, 0xb2, 0xf4, 0x10, 0xd1);
DEFINE_GUID(kIID_IReferenceClock,         0x56a86897, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(kIID_IWMReaderStreamClock,    0x96406bed, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(kIID_IWMReaderTypeNegotiation,0xfdbe5592, 0x81a1, 0x41ea, 0x93, 0xbd, 0x73, 0x5c, 0xad, 0x1a, 0xdc, 0x05);
DEFINE_GUID(kIID_IWMReaderNetworkConfig2, 0xd979a853, 0x042b, 0x4050, 0x83, 0x87, 0xc9, 0x39, 0xdb, 0x22, 0x01, 0x3f);
DEFINE_GUID(kIID_IWMSyncReader2,          0xfaed3d21, 0x1b6b, 0x4af7, 0x8c, 0xb6, 0x3e, 0x18, 0x9b, 0xbc, 0x18, 0x7b);
DEFINE_GUID(kIID_IWMReaderAdvanced4,      0x945a76a2, 0x12ae, 0x4d48, 0xbd, 0x3c, 0xcd, 0x1d, 0x90, 0x39, 0x9b, 0x85);
DEFINE_GUID(kIID_IWMWriterAdvanced3,      0x2cd6492d, 0x7c37, 0x4e76, 0x9d, 0x3b, 0x59, 0x26, 0x11, 0x83, 0xa2, 0x2e);
DEFINE_GUID(kIID_IWMWriterPreprocess,     0xfc54a285, 0x38c4, 0x45b5, 0xaa, 0x23, 0x85, 0xb9, 0xf7, 0xcb, 0x42, 0x4b);
DEFINE_GUID(kIID_IWMStatusCallback,       0x6d7cdc70, 0x9888, 0x11d3, 0x8e, 0xdc, 0x00, 0xc0, 0x4f, 0x61, 0x09, 0xcf);

#define kNS_E_INVALID_REQUEST ((HRESULT)0xC00D002BL)
#define kNS_E_NO_STREAM       ((HRESULT)0xC00D0033L)
#define kASF_E_BUFFERTOOSMALL ((HRESULT)0xC00D07D1L)
#define kASF_E_NOTFOUND       ((HRESULT)0xC00D07F0L)
#define kDMO_E_INVALIDSTREAM  ((HRESULT)0x80040201L)

/* ---- Minimal COM vtable structs for DMO + WMVCore ---- */
typedef struct IMediaObject_t IMediaObject_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaObject_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaObject_t *);
    ULONG   (WINAPI *Release)(IMediaObject_t *);
    HRESULT (WINAPI *GetStreamCount)(IMediaObject_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(IMediaObject_t *, DWORD, DWORD, void *);
    HRESULT (WINAPI *GetOutputType)(IMediaObject_t *, DWORD, DWORD, void *);
    HRESULT (WINAPI *SetInputType)(IMediaObject_t *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(IMediaObject_t *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(IMediaObject_t *, DWORD, void *);
    HRESULT (WINAPI *GetOutputCurrentType)(IMediaObject_t *, DWORD, void *);
    HRESULT (WINAPI *GetInputSizeInfo)(IMediaObject_t *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(IMediaObject_t *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(IMediaObject_t *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(IMediaObject_t *, DWORD, LONGLONG);
} IMediaObject_v;
struct IMediaObject_t { const IMediaObject_v *v; };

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
} INSSBuffer_v;
struct INSSBuffer_t { const INSSBuffer_v *v; };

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
} IWMStreamConfig_v;
struct IWMStreamConfig_t { const IWMStreamConfig_v *v; };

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
} IWMMutualExclusion_v;
struct IWMMutualExclusion_t { const IWMMutualExclusion_v *v; };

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
} IWMBandwidthSharing_v;
struct IWMBandwidthSharing_t { const IWMBandwidthSharing_v *v; };

#pragma pack(push, 2)
typedef struct { WORD wStreamNumber; BOOL fMandatory; } WM_PRIO_REC_t;
typedef struct { WORD wRange; DWORD dwTimecode, dwUserbits, dwAmFlags; } WMT_TC_EXT_t;
#pragma pack(pop)
typedef struct { WORD wPortBegin, wPortEnd; } WM_PORT_RANGE_t;
typedef struct {
    ULONGLONG qwSampleCount, qwByteCount, qwDroppedSampleCount, qwDroppedByteCount;
    DWORD dwCurrentBitrate, dwAverageBitrate, dwExpectedBitrate;
    DWORD dwCurrentSampleRate, dwAverageSampleRate, dwExpectedSampleRate;
} WM_WRITER_STATS_t;
typedef struct {
    DWORD dwBitratePlusOverhead, a, b, c, d, e, f;
} WM_WRITER_STATS_EX_t;

typedef struct IWMStreamPrio_t IWMStreamPrio_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMStreamPrio_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMStreamPrio_t *);
    ULONG   (WINAPI *Release)(IWMStreamPrio_t *);
    HRESULT (WINAPI *GetPriorityRecords)(IWMStreamPrio_t *, WM_PRIO_REC_t *, WORD *);
    HRESULT (WINAPI *SetPriorityRecords)(IWMStreamPrio_t *, WM_PRIO_REC_t *, WORD);
} IWMStreamPrio_v;
struct IWMStreamPrio_t { const IWMStreamPrio_v *v; };

typedef struct IWMProfile3_t IWMProfile3_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMProfile3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMProfile3_t *);
    ULONG   (WINAPI *Release)(IWMProfile3_t *);
    HRESULT (WINAPI *GetVersion)(IWMProfile3_t *, int *);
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
    HRESULT (WINAPI *GetMutualExclusion)(IWMProfile3_t *, DWORD, IUnknown **);
    HRESULT (WINAPI *RemoveMutualExclusion)(IWMProfile3_t *, IUnknown *);
    HRESULT (WINAPI *AddMutualExclusion)(IWMProfile3_t *, IUnknown *);
    HRESULT (WINAPI *CreateNewMutualExclusion)(IWMProfile3_t *, IUnknown **);
    HRESULT (WINAPI *GetProfileID)(IWMProfile3_t *, GUID *);
    HRESULT (WINAPI *GetStorageFormat)(IWMProfile3_t *, int *);
    HRESULT (WINAPI *SetStorageFormat)(IWMProfile3_t *, int);
    HRESULT (WINAPI *GetBandwidthSharingCount)(IWMProfile3_t *, DWORD *);
    HRESULT (WINAPI *GetBandwidthSharing)(IWMProfile3_t *, DWORD, IUnknown **);
    HRESULT (WINAPI *RemoveBandwidthSharing)(IWMProfile3_t *, IUnknown *);
    HRESULT (WINAPI *AddBandwidthSharing)(IWMProfile3_t *, IUnknown *);
    HRESULT (WINAPI *CreateNewBandwidthSharing)(IWMProfile3_t *, IUnknown **);
    HRESULT (WINAPI *GetStreamPrioritization)(IWMProfile3_t *, IUnknown **);
    HRESULT (WINAPI *SetStreamPrioritization)(IWMProfile3_t *, IUnknown *);
    HRESULT (WINAPI *RemoveStreamPrioritization)(IWMProfile3_t *);
    HRESULT (WINAPI *CreateNewStreamPrioritization)(IWMProfile3_t *, IUnknown **);
    HRESULT (WINAPI *GetExpectedPacketCount)(IWMProfile3_t *, ULONGLONG, ULONGLONG *);
} IWMProfile3_v;
struct IWMProfile3_t { const IWMProfile3_v *v; };

typedef struct IWMProfileMgr_t IWMProfileMgr_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMProfileMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMProfileMgr_t *);
    ULONG   (WINAPI *Release)(IWMProfileMgr_t *);
    HRESULT (WINAPI *CreateEmptyProfile)(IWMProfileMgr_t *, int, IWMProfile3_t **);
    HRESULT (WINAPI *LoadProfileByID)(IWMProfileMgr_t *, REFGUID, IWMProfile3_t **);
    HRESULT (WINAPI *LoadProfileByData)(IWMProfileMgr_t *, const WCHAR *, IWMProfile3_t **);
    HRESULT (WINAPI *SaveProfile)(IWMProfileMgr_t *, IWMProfile3_t *, WCHAR *, DWORD *);
} IWMProfileMgr_v;
struct IWMProfileMgr_t { const IWMProfileMgr_v *v; };

typedef struct IWMHeaderInfo3_t IWMHeaderInfo3_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMHeaderInfo3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMHeaderInfo3_t *);
    ULONG   (WINAPI *Release)(IWMHeaderInfo3_t *);
    HRESULT (WINAPI *GetAttributeCount)(IWMHeaderInfo3_t *, WORD, WORD *);
    HRESULT (WINAPI *GetAttributeByIndex)(IWMHeaderInfo3_t *, WORD, WORD *, WCHAR *, WORD *, int *, BYTE *, WORD *);
    HRESULT (WINAPI *GetAttributeByName)(IWMHeaderInfo3_t *, WORD *, const WCHAR *, int *, BYTE *, WORD *);
    HRESULT (WINAPI *SetAttribute)(IWMHeaderInfo3_t *, WORD, const WCHAR *, int, const BYTE *, WORD);
    HRESULT (WINAPI *GetMarkerCount)(IWMHeaderInfo3_t *, WORD *);
    HRESULT (WINAPI *GetMarker)(IWMHeaderInfo3_t *, WORD, WCHAR *, WORD *, ULONGLONG *);
    HRESULT (WINAPI *AddMarker)(IWMHeaderInfo3_t *, const WCHAR *, ULONGLONG);
    HRESULT (WINAPI *RemoveMarker)(IWMHeaderInfo3_t *, WORD);
    HRESULT (WINAPI *GetScriptCount)(IWMHeaderInfo3_t *, WORD *);
    HRESULT (WINAPI *GetScript)(IWMHeaderInfo3_t *, WORD, WCHAR *, WORD *, WCHAR *, WORD *, ULONGLONG *);
    HRESULT (WINAPI *AddScript)(IWMHeaderInfo3_t *, const WCHAR *, const WCHAR *, ULONGLONG);
    HRESULT (WINAPI *RemoveScript)(IWMHeaderInfo3_t *, WORD);
    HRESULT (WINAPI *GetCodecInfoCount)(IWMHeaderInfo3_t *, DWORD *);
    HRESULT (WINAPI *GetCodecInfo)(IWMHeaderInfo3_t *, DWORD, WORD *, WCHAR *, WORD *, WCHAR *, int *, WORD *, BYTE *);
    HRESULT (WINAPI *GetAttributeCountEx)(IWMHeaderInfo3_t *, WORD, WORD *);
    HRESULT (WINAPI *GetAttributeIndices)(IWMHeaderInfo3_t *, WORD, const WCHAR *, WORD *, WORD *, WORD *);
    HRESULT (WINAPI *GetAttributeByIndexEx)(IWMHeaderInfo3_t *, WORD, WORD, WCHAR *, WORD *, int *, WORD *, BYTE *, DWORD *);
    HRESULT (WINAPI *ModifyAttribute)(IWMHeaderInfo3_t *, WORD, WORD, int, WORD, const BYTE *, DWORD);
    HRESULT (WINAPI *AddAttribute)(IWMHeaderInfo3_t *, WORD, const WCHAR *, WORD *, int, WORD, const BYTE *, DWORD);
    HRESULT (WINAPI *DeleteAttribute)(IWMHeaderInfo3_t *, WORD, WORD);
    HRESULT (WINAPI *AddCodecInfo)(IWMHeaderInfo3_t *, const WCHAR *, const WCHAR *, int, WORD, BYTE *);
} IWMHeaderInfo3_v;
struct IWMHeaderInfo3_t { const IWMHeaderInfo3_v *v; };

typedef struct IWMLangList_t IWMLangList_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMLangList_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMLangList_t *);
    ULONG   (WINAPI *Release)(IWMLangList_t *);
    HRESULT (WINAPI *GetLanguageCount)(IWMLangList_t *, WORD *);
    HRESULT (WINAPI *GetLanguageDetails)(IWMLangList_t *, WORD, WCHAR *, WORD *);
    HRESULT (WINAPI *AddLanguageByRFC1766String)(IWMLangList_t *, const WCHAR *, WORD *);
} IWMLangList_v;
struct IWMLangList_t { const IWMLangList_v *v; };

typedef struct IWMTimecode_t IWMTimecode_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMTimecode_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMTimecode_t *);
    ULONG   (WINAPI *Release)(IWMTimecode_t *);
    HRESULT (WINAPI *GetTimecodeRangeCount)(IWMTimecode_t *, WORD, WORD *);
    HRESULT (WINAPI *GetTimecodeRangeBounds)(IWMTimecode_t *, WORD, WORD, DWORD *, DWORD *);
} IWMTimecode_v;
struct IWMTimecode_t { const IWMTimecode_v *v; };

typedef struct IWMStreamClock_t IWMStreamClock_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMStreamClock_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMStreamClock_t *);
    ULONG   (WINAPI *Release)(IWMStreamClock_t *);
    HRESULT (WINAPI *GetTime)(IWMStreamClock_t *, ULONGLONG *);
    HRESULT (WINAPI *SetTimer)(IWMStreamClock_t *, ULONGLONG, void *, DWORD *);
    HRESULT (WINAPI *KillTimer)(IWMStreamClock_t *, DWORD);
} IWMStreamClock_v;
struct IWMStreamClock_t { const IWMStreamClock_v *v; };

typedef struct IWMTypeNeg_t IWMTypeNeg_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMTypeNeg_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMTypeNeg_t *);
    ULONG   (WINAPI *Release)(IWMTypeNeg_t *);
    HRESULT (WINAPI *TryOutputProps)(IWMTypeNeg_t *, DWORD, IUnknown *);
} IWMTypeNeg_v;
struct IWMTypeNeg_t { const IWMTypeNeg_v *v; };

typedef struct IWMNetCfg2_t IWMNetCfg2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMNetCfg2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMNetCfg2_t *);
    ULONG   (WINAPI *Release)(IWMNetCfg2_t *);
    HRESULT (WINAPI *GetBufferingTime)(IWMNetCfg2_t *, ULONGLONG *);
    HRESULT (WINAPI *SetBufferingTime)(IWMNetCfg2_t *, ULONGLONG);
    HRESULT (WINAPI *GetUDPPortRanges)(IWMNetCfg2_t *, WM_PORT_RANGE_t *, DWORD *);
    HRESULT (WINAPI *SetUDPPortRanges)(IWMNetCfg2_t *, WM_PORT_RANGE_t *, DWORD);
    HRESULT (WINAPI *GetProxySettings)(IWMNetCfg2_t *, const WCHAR *, int *);
    HRESULT (WINAPI *SetProxySettings)(IWMNetCfg2_t *, const WCHAR *, int);
    HRESULT (WINAPI *GetProxyHostName)(IWMNetCfg2_t *, const WCHAR *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetProxyHostName)(IWMNetCfg2_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetProxyPort)(IWMNetCfg2_t *, const WCHAR *, DWORD *);
    HRESULT (WINAPI *SetProxyPort)(IWMNetCfg2_t *, const WCHAR *, DWORD);
    HRESULT (WINAPI *GetProxyExceptionList)(IWMNetCfg2_t *, const WCHAR *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetProxyExceptionList)(IWMNetCfg2_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetProxyBypassForLocal)(IWMNetCfg2_t *, const WCHAR *, BOOL *);
    HRESULT (WINAPI *SetProxyBypassForLocal)(IWMNetCfg2_t *, const WCHAR *, BOOL);
    HRESULT (WINAPI *GetForceRerunAutoProxyDetection)(IWMNetCfg2_t *, BOOL *);
    HRESULT (WINAPI *SetForceRerunAutoProxyDetection)(IWMNetCfg2_t *, BOOL);
    HRESULT (WINAPI *GetEnableMulticast)(IWMNetCfg2_t *, BOOL *);
    HRESULT (WINAPI *SetEnableMulticast)(IWMNetCfg2_t *, BOOL);
    HRESULT (WINAPI *GetEnableHTTP)(IWMNetCfg2_t *, BOOL *);
    HRESULT (WINAPI *SetEnableHTTP)(IWMNetCfg2_t *, BOOL);
    HRESULT (WINAPI *GetEnableUDP)(IWMNetCfg2_t *, BOOL *);
    HRESULT (WINAPI *SetEnableUDP)(IWMNetCfg2_t *, BOOL);
    HRESULT (WINAPI *GetEnableTCP)(IWMNetCfg2_t *, BOOL *);
    HRESULT (WINAPI *SetEnableTCP)(IWMNetCfg2_t *, BOOL);
    HRESULT (WINAPI *ResetProtocolRollover)(IWMNetCfg2_t *);
    HRESULT (WINAPI *GetConnectionBandwidth)(IWMNetCfg2_t *, DWORD *);
    HRESULT (WINAPI *SetConnectionBandwidth)(IWMNetCfg2_t *, DWORD);
    HRESULT (WINAPI *GetNumProtocolsSupported)(IWMNetCfg2_t *, DWORD *);
    HRESULT (WINAPI *GetSupportedProtocolName)(IWMNetCfg2_t *, DWORD, WCHAR *, DWORD *);
    HRESULT (WINAPI *AddLoggingUrl)(IWMNetCfg2_t *, const WCHAR *);
    HRESULT (WINAPI *GetLoggingUrl)(IWMNetCfg2_t *, DWORD, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetLoggingUrlCount)(IWMNetCfg2_t *, DWORD *);
    HRESULT (WINAPI *ResetLoggingUrlList)(IWMNetCfg2_t *);
} IWMNetCfg2_v;
struct IWMNetCfg2_t { const IWMNetCfg2_v *v; };

typedef struct IWMWriter_t IWMWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMWriter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMWriter_t *);
    ULONG   (WINAPI *Release)(IWMWriter_t *);
    HRESULT (WINAPI *SetProfileByID)(IWMWriter_t *, REFGUID);
    HRESULT (WINAPI *SetProfile)(IWMWriter_t *, IWMProfile3_t *);
    HRESULT (WINAPI *SetOutputFilename)(IWMWriter_t *, const WCHAR *);
    HRESULT (WINAPI *GetInputCount)(IWMWriter_t *, DWORD *);
    HRESULT (WINAPI *GetInputProps)(IWMWriter_t *, DWORD, void **);
    HRESULT (WINAPI *SetInputProps)(IWMWriter_t *, DWORD, void *);
    HRESULT (WINAPI *GetInputFormatCount)(IWMWriter_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputFormat)(IWMWriter_t *, DWORD, DWORD, void **);
    HRESULT (WINAPI *BeginWriting)(IWMWriter_t *);
    HRESULT (WINAPI *EndWriting)(IWMWriter_t *);
    HRESULT (WINAPI *AllocateSample)(IWMWriter_t *, DWORD, INSSBuffer_t **);
    HRESULT (WINAPI *WriteSample)(IWMWriter_t *, DWORD, ULONGLONG, DWORD, INSSBuffer_t *);
    HRESULT (WINAPI *Flush)(IWMWriter_t *);
} IWMWriter_v;
struct IWMWriter_t { const IWMWriter_v *v; };

typedef struct IWMWriterAdv3_t IWMWriterAdv3_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMWriterAdv3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMWriterAdv3_t *);
    ULONG   (WINAPI *Release)(IWMWriterAdv3_t *);
    HRESULT (WINAPI *GetSinkCount)(IWMWriterAdv3_t *, DWORD *);
    HRESULT (WINAPI *GetSink)(IWMWriterAdv3_t *, DWORD, IUnknown **);
    HRESULT (WINAPI *AddSink)(IWMWriterAdv3_t *, IUnknown *);
    HRESULT (WINAPI *RemoveSink)(IWMWriterAdv3_t *, IUnknown *);
    HRESULT (WINAPI *WriteStreamSample)(IWMWriterAdv3_t *, WORD, ULONGLONG, DWORD, ULONGLONG, DWORD, INSSBuffer_t *);
    HRESULT (WINAPI *SetLiveSource)(IWMWriterAdv3_t *, BOOL);
    HRESULT (WINAPI *IsRealTime)(IWMWriterAdv3_t *, BOOL *);
    HRESULT (WINAPI *GetWriterTime)(IWMWriterAdv3_t *, ULONGLONG *);
    HRESULT (WINAPI *GetStatistics)(IWMWriterAdv3_t *, WORD, WM_WRITER_STATS_t *);
    HRESULT (WINAPI *SetSyncTolerance)(IWMWriterAdv3_t *, DWORD);
    HRESULT (WINAPI *GetSyncTolerance)(IWMWriterAdv3_t *, DWORD *);
    HRESULT (WINAPI *GetInputSetting)(IWMWriterAdv3_t *, DWORD, const WCHAR *, int *, BYTE *, WORD *);
    HRESULT (WINAPI *SetInputSetting)(IWMWriterAdv3_t *, DWORD, const WCHAR *, int, const BYTE *, WORD);
    HRESULT (WINAPI *GetStatisticsEx)(IWMWriterAdv3_t *, WORD, WM_WRITER_STATS_EX_t *);
    HRESULT (WINAPI *SetNonBlocking)(IWMWriterAdv3_t *);
} IWMWriterAdv3_v;
struct IWMWriterAdv3_t { const IWMWriterAdv3_v *v; };

typedef struct IWMWriterPre_t IWMWriterPre_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMWriterPre_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMWriterPre_t *);
    ULONG   (WINAPI *Release)(IWMWriterPre_t *);
    HRESULT (WINAPI *GetMaxPreprocessingPasses)(IWMWriterPre_t *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *SetNumPreprocessingPasses)(IWMWriterPre_t *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *BeginPreprocessingPass)(IWMWriterPre_t *, DWORD, DWORD);
    HRESULT (WINAPI *PreprocessSample)(IWMWriterPre_t *, DWORD, ULONGLONG, DWORD, INSSBuffer_t *);
    HRESULT (WINAPI *EndPreprocessingPass)(IWMWriterPre_t *, DWORD, DWORD);
} IWMWriterPre_v;
struct IWMWriterPre_t { const IWMWriterPre_v *v; };

typedef struct IWMIndexer_t IWMIndexer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMIndexer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMIndexer_t *);
    ULONG   (WINAPI *Release)(IWMIndexer_t *);
    HRESULT (WINAPI *StartIndexing)(IWMIndexer_t *, const WCHAR *, IUnknown *, void *);
    HRESULT (WINAPI *Cancel)(IWMIndexer_t *);
} IWMIndexer_v;
struct IWMIndexer_t { const IWMIndexer_v *v; };

typedef struct IWMNetSink_t IWMNetSink_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMNetSink_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMNetSink_t *);
    ULONG   (WINAPI *Release)(IWMNetSink_t *);
    HRESULT (WINAPI *OnHeader)(IWMNetSink_t *, INSSBuffer_t *);
    HRESULT (WINAPI *IsRealTime)(IWMNetSink_t *, BOOL *);
    HRESULT (WINAPI *AllocateDataUnit)(IWMNetSink_t *, DWORD, INSSBuffer_t **);
    HRESULT (WINAPI *OnDataUnit)(IWMNetSink_t *, INSSBuffer_t *);
    HRESULT (WINAPI *OnEndWriting)(IWMNetSink_t *);
    HRESULT (WINAPI *SetMaximumClients)(IWMNetSink_t *, DWORD);
    HRESULT (WINAPI *GetMaximumClients)(IWMNetSink_t *, DWORD *);
    HRESULT (WINAPI *SetNetworkProtocol)(IWMNetSink_t *, int);
    HRESULT (WINAPI *GetNetworkProtocol)(IWMNetSink_t *, int *);
    HRESULT (WINAPI *GetHostURL)(IWMNetSink_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *Open)(IWMNetSink_t *, DWORD *);
    HRESULT (WINAPI *Disconnect)(IWMNetSink_t *);
    HRESULT (WINAPI *Close)(IWMNetSink_t *);
} IWMNetSink_v;
struct IWMNetSink_t { const IWMNetSink_v *v; };

typedef struct IWMPushSink_t IWMPushSink_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMPushSink_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMPushSink_t *);
    ULONG   (WINAPI *Release)(IWMPushSink_t *);
    HRESULT (WINAPI *OnHeader)(IWMPushSink_t *, INSSBuffer_t *);
    HRESULT (WINAPI *IsRealTime)(IWMPushSink_t *, BOOL *);
    HRESULT (WINAPI *AllocateDataUnit)(IWMPushSink_t *, DWORD, INSSBuffer_t **);
    HRESULT (WINAPI *OnDataUnit)(IWMPushSink_t *, INSSBuffer_t *);
    HRESULT (WINAPI *OnEndWriting)(IWMPushSink_t *);
    HRESULT (WINAPI *Connect)(IWMPushSink_t *, const WCHAR *, const WCHAR *, BOOL);
    HRESULT (WINAPI *Disconnect)(IWMPushSink_t *);
    HRESULT (WINAPI *EndSession)(IWMPushSink_t *);
} IWMPushSink_v;
struct IWMPushSink_t { const IWMPushSink_v *v; };

typedef struct IWMSyncReader2_t IWMSyncReader2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMSyncReader2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMSyncReader2_t *);
    ULONG   (WINAPI *Release)(IWMSyncReader2_t *);
    HRESULT (WINAPI *Open)(IWMSyncReader2_t *, const WCHAR *);
    HRESULT (WINAPI *Close)(IWMSyncReader2_t *);
    HRESULT (WINAPI *SetRange)(IWMSyncReader2_t *, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *SetRangeByFrame)(IWMSyncReader2_t *, WORD, ULONGLONG, LONGLONG);
    void *pad[17];
    HRESULT (WINAPI *SetRangeByTimecode)(IWMSyncReader2_t *, WORD, void *, void *);
} IWMSyncReader2_v;
struct IWMSyncReader2_t { const IWMSyncReader2_v *v; };

typedef struct IWMReaderAdv4_t IWMReaderAdv4_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMReaderAdv4_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMReaderAdv4_t *);
    ULONG   (WINAPI *Release)(IWMReaderAdv4_t *);
    void *adv1[20];
    void *adv2[5];
    HRESULT (WINAPI *SaveFileAs)(IWMReaderAdv4_t *, const WCHAR *);
    void *adv2b[9];
    HRESULT (WINAPI *StopNetStreaming)(IWMReaderAdv4_t *);
    HRESULT (WINAPI *StartAtPosition)(IWMReaderAdv4_t *, WORD, void *, void *, int, float, void *);
    void *adv4[8];
    HRESULT (WINAPI *GetURL)(IWMReaderAdv4_t *, WCHAR *, DWORD *);
} IWMReaderAdv4_v;
struct IWMReaderAdv4_t { const IWMReaderAdv4_v *v; };

typedef struct IWMReader_t IWMReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMReader_t *);
    ULONG   (WINAPI *Release)(IWMReader_t *);
    HRESULT (WINAPI *Open)(IWMReader_t *, const WCHAR *, IUnknown *, void *);
    HRESULT (WINAPI *Close)(IWMReader_t *);
} IWMReader_v;
struct IWMReader_t { const IWMReader_v *v; };

typedef struct {
    const void *lpVtbl;
    LONG refs;
    HANDLE opened_ev;
    HANDLE closed_ev;
} MockReaderCb;
static HRESULT WINAPI mrc_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IWMStatusCallback)) {
        InterlockedIncrement(&((MockReaderCb *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mrc_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockReaderCb *)s)->refs); }
static ULONG WINAPI mrc_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockReaderCb *)s)->refs); }
static HRESULT WINAPI mrc_onstatus(IUnknown *s, int st, HRESULT hr, int type, BYTE *val, void *ctx)
{
    MockReaderCb *m = (MockReaderCb *)s;
    (void)hr; (void)type; (void)val; (void)ctx;
    if (st == 1 && m->opened_ev) SetEvent(m->opened_ev);
    if (st == 13 && m->closed_ev) SetEvent(m->closed_ev);
    return S_OK;
}
static HRESULT WINAPI mrc_onsample(IUnknown *s, DWORD o, ULONGLONG t, ULONGLONG d, DWORD f, void *b, void *c)
{
    (void)s; (void)o; (void)t; (void)d; (void)f; (void)b; (void)c;
    return S_OK;
}
static const void *const mrc_vtbl[] = { (void *)mrc_qi, (void *)mrc_ar, (void *)mrc_rl, (void *)mrc_onstatus, (void *)mrc_onsample };

static DWORD write_tiny_wav(const WCHAR *path)
{
    BYTE wav[44 + 64];
    memset(wav, 0, sizeof wav);
    memcpy(wav + 0, "RIFF", 4);
    *(DWORD *)(wav + 4) = 36 + 64;
    memcpy(wav + 8, "WAVEfmt ", 8);
    *(DWORD *)(wav + 16) = 16;
    *(WORD  *)(wav + 20) = 1;
    *(WORD  *)(wav + 22) = 1;
    *(DWORD *)(wav + 24) = 8000;
    *(DWORD *)(wav + 28) = 16000;
    *(WORD  *)(wav + 32) = 2;
    *(WORD  *)(wav + 34) = 16;
    memcpy(wav + 36, "data", 4);
    *(DWORD *)(wav + 40) = 64;
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    WriteFile(hf, wav, sizeof wav, &wr, NULL);
    CloseHandle(hf);
    return wr;
}

/* Mock IWMStatusCallback for Indexer::StartIndexing */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int got_started, got_progress, got_closed;
    DWORD last_pct;
} MockStatusCb;
static HRESULT WINAPI msc_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IWMStatusCallback)) {
        InterlockedIncrement(&((MockStatusCb *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msc_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockStatusCb *)s)->refs); }
static ULONG WINAPI msc_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockStatusCb *)s)->refs); }
static HRESULT WINAPI msc_onstatus(IUnknown *s, int st, HRESULT hr, int type, BYTE *val, void *ctx)
{
    MockStatusCb *m = (MockStatusCb *)s;
    (void)hr; (void)type; (void)ctx;
    if (st == 11) m->got_started++;
    else if (st == 16) { m->got_progress++; if (val) memcpy(&m->last_pct, val, 4); }
    else if (st == 13) m->got_closed++;
    return S_OK;
}
static const void *const msc_vtbl[] = { (void *)msc_qi, (void *)msc_ar, (void *)msc_rl, (void *)msc_onstatus };

/* ---- 1. CMSH264EncoderMFT (mf_video_classes.cpp) ---- */
static void test_h264_encoder_mft(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance CMSH264EncoderMFT hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;

    IMFAttributes *oa = NULL, *oa2 = NULL;
    CHECK(IMFTransform_GetOutputStreamAttributes(mft, 0, NULL) == E_POINTER, "H264 GetOutputStreamAttributes NULL");
    CHECK(IMFTransform_GetOutputStreamAttributes(mft, 1, &oa) == MF_E_INVALIDSTREAMNUMBER && oa == NULL, "H264 GetOutputStreamAttributes bad stream");
    hr = IMFTransform_GetOutputStreamAttributes(mft, 0, &oa);
    CHECK(hr == S_OK && oa != NULL, "H264 GetOutputStreamAttributes(0) hr=0x%08lx", (unsigned long)hr);
    if (oa) {
        CHECK(IMFAttributes_SetUINT32(oa, &MF_MT_SAMPLE_SIZE, 4096) == S_OK, "H264 out attrs SetUINT32");
        CHECK(IMFTransform_GetOutputStreamAttributes(mft, 0, &oa2) == S_OK && oa2 == oa, "H264 out attrs same ptr");
        UINT32 v = 0;
        CHECK(IMFAttributes_GetUINT32(oa2, &MF_MT_SAMPLE_SIZE, &v) == S_OK && v == 4096, "H264 out attrs round-trip v=%u", v);
        IMFAttributes_Release(oa2);
        IMFAttributes_Release(oa);
    }
    CHECK(IMFTransform_SetOutputBounds(mft, 100, 500) == S_OK, "H264 SetOutputBounds");
    /* Win11 fixed-stream MFT methods remain E_NOTIMPL */
    DWORD in_id = 0, out_id = 0;
    CHECK(IMFTransform_GetStreamIDs(mft, 1, &in_id, 1, &out_id) == E_NOTIMPL, "H264 GetStreamIDs==E_NOTIMPL");
    CHECK(IMFTransform_DeleteInputStream(mft, 0) == E_NOTIMPL, "H264 DeleteInputStream==E_NOTIMPL");
    CHECK(IMFTransform_AddInputStreams(mft, 1, &in_id) == E_NOTIMPL, "H264 AddInputStreams==E_NOTIMPL");
    CHECK(IMFTransform_Release(mft) == 0, "H264 refcount 0");
}

/* ---- 2. mfformat.cpp (MFInitAMMediaType + EVR VideoMixer + IMFVideoProcessor) ---- */
static void test_mfformat_and_evr(void)
{
    /* MFInitAMMediaTypeFromMFMediaType on non-Audio/Video major type */
    IMFMediaType *mt = NULL;
    CHECK(MFCreateMediaType(&mt) == S_OK && mt, "MFCreateMediaType");
    if (mt) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &kMFMediaType_Binary);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &kUnknownGuid);
        AM_MEDIA_TYPE am;
        memset(&am, 0xcc, sizeof am);
        HRESULT hr = MFInitAMMediaTypeFromMFMediaType(mt, kGUID_NULL, &am);
        CHECK(hr == S_OK && am.cbFormat == 0 && am.pbFormat == NULL && IsEqualGUID(&am.majortype, &kMFMediaType_Binary),
              "MFInitAMMediaType Binary GUID_NULL hr=0x%08lx", (unsigned long)hr);
        hr = MFInitAMMediaTypeFromMFMediaType(mt, kFORMAT_None, &am);
        CHECK(hr == S_OK && IsEqualGUID(&am.formattype, &kFORMAT_None),
              "MFInitAMMediaType Binary FORMAT_None hr=0x%08lx", (unsigned long)hr);
        hr = MFInitAMMediaTypeFromMFMediaType(mt, FORMAT_WaveFormatEx, &am);
        CHECK(hr == E_INVALIDARG, "MFInitAMMediaType Binary bad format hr=0x%08lx", (unsigned long)hr);
        IMFMediaType_Release(mt);
    }

    /* EVR VideoMixer SetOutputBounds + IMFVideoProcessor */
    HMODULE hevr = LoadLibraryW(L"evr.dll");
    CHECK(hevr != NULL, "LoadLibrary evr.dll");
    if (!hevr) return;
    typedef HRESULT (WINAPI *pMFCreateVideoMixer_t)(IUnknown *, REFIID, REFIID, void **);
    pMFCreateVideoMixer_t fn = (pMFCreateVideoMixer_t)GetProcAddress(hevr, "MFCreateVideoMixer");
    CHECK(fn != NULL, "GetProcAddress MFCreateVideoMixer");
    if (!fn) return;

    IMFTransform *mixer = NULL;
    HRESULT hr = fn(NULL, &IID_IDirect3DDevice9, &IID_IMFTransform, (void **)&mixer);
    CHECK(hr == S_OK && mixer, "MFCreateVideoMixer hr=0x%08lx", (unsigned long)hr);
    if (!mixer) return;

    CHECK(IMFTransform_SetOutputBounds(mixer, 100, 10) == S_OK, "VideoMixer SetOutputBounds == S_OK");

    IMFVideoProcessor *vp = NULL;
    hr = IMFTransform_QueryInterface(mixer, &IID_IMFVideoProcessor, (void **)&vp);
    CHECK(hr == S_OK && vp, "QI IMFVideoProcessor hr=0x%08lx", (unsigned long)hr);
    if (vp) {
        UINT mcnt = 0; GUID *modes = NULL, g = {0};
        DXVA2_VideoProcessorCaps caps;
        DXVA2_ValueRange vr;
        DXVA2_ProcAmpValues pav;
        DXVA2_Fixed32 fv;

        /* Before output type set -> MF_E_TRANSFORM_TYPE_NOT_SET */
        CHECK(IMFVideoProcessor_GetAvailableVideoProcessorModes(vp, NULL, &modes) == E_POINTER, "VP GetModes NULL");
        CHECK(IMFVideoProcessor_GetAvailableVideoProcessorModes(vp, &mcnt, &modes) == MF_E_TRANSFORM_TYPE_NOT_SET, "VP GetModes unset");
        CHECK(IMFVideoProcessor_GetVideoProcessorMode(vp, &g) == MF_E_TRANSFORM_TYPE_NOT_SET, "VP GetMode unset");
        CHECK(IMFVideoProcessor_GetVideoProcessorCaps(vp, (GUID *)&kDXVA2_SoftwareVP, &caps) == MF_E_TRANSFORM_TYPE_NOT_SET, "VP GetCaps unset");
        CHECK(IMFVideoProcessor_GetProcAmpRange(vp, DXVA2_ProcAmp_Brightness, &vr) == MF_E_TRANSFORM_TYPE_NOT_SET, "VP GetProcAmpRange unset");
        CHECK(IMFVideoProcessor_GetFilteringRange(vp, DXVA2_DetailFilterChromaLevel, &vr) == MF_E_TRANSFORM_TYPE_NOT_SET, "VP GetFilterRange unset");

        /* Attach presenter's D3D9 device manager (required by Win11 EVR mixer before SetInputType) */
        typedef HRESULT (WINAPI *pMFCreateVideoPresenter_t)(IUnknown *, REFIID, REFIID, void **);
        pMFCreateVideoPresenter_t fn_pres = (pMFCreateVideoPresenter_t)GetProcAddress(hevr, "MFCreateVideoPresenter");
        IUnknown *pres_unk = NULL;
        if (fn_pres && SUCCEEDED(fn_pres(NULL, &IID_IDirect3DDevice9, &IID_IUnknown, (void **)&pres_unk)) && pres_unk) {
            IMFGetService *pgs = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(pres_unk, &IID_IMFGetService, (void **)&pgs)) && pgs) {
                static const GUID kMR_VIDEO_ACCEL = {0xefef5175,0x5c7d,0x4ce2,{0xbb,0xbd,0x34,0xff,0x8b,0xca,0x65,0x54}};
                static const GUID kIID_ID3DDevMgr9 = {0xa0cade0f,0x06d5,0x4cf4,{0xa1,0xc7,0xf3,0xcd,0xd7,0x25,0xaa,0x75}};
                IUnknown *dm9 = NULL;
                if (SUCCEEDED(IMFGetService_GetService(pgs, &kMR_VIDEO_ACCEL, &kIID_ID3DDevMgr9, (void **)&dm9)) && dm9) {
                    IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)dm9);
                    IUnknown_Release(dm9);
                }
                IMFGetService_Release(pgs);
            }
            IUnknown_Release(pres_unk);
        }

        /* Configure RGB32 input + output types */
        IMFMediaType *vt = NULL;
        MFCreateMediaType(&vt);
        IMFMediaType_SetGUID(vt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(vt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(vt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);
        IMFMediaType_SetUINT32(vt, &MF_MT_ALL_SAMPLES_INDEPENDENT, TRUE);
        CHECK(IMFTransform_SetInputType(mixer, 0, vt, 0) == S_OK, "VideoMixer SetInputType");
        CHECK(IMFTransform_SetOutputType(mixer, 0, vt, 0) == S_OK, "VideoMixer SetOutputType");
        IMFMediaType_Release(vt);

        /* Modes + Caps */
        CHECK(IMFVideoProcessor_GetVideoProcessorMode(vp, &g) == S_FALSE, "VP GetMode before Set == S_FALSE");
        hr = IMFVideoProcessor_GetAvailableVideoProcessorModes(vp, &mcnt, &modes);
        CHECK(hr == S_OK && mcnt == 1 && modes && IsEqualGUID(&modes[0], &kDXVA2_SoftwareVP),
              "VP GetModes hr=0x%08lx cnt=%u", (unsigned long)hr, mcnt);
        if (modes) CoTaskMemFree(modes);

        CHECK(IMFVideoProcessor_SetVideoProcessorMode(vp, (GUID *)&kDXVA2_SoftwareVP) == S_OK, "VP SetMode");
        memset(&g, 0, sizeof g);
        CHECK(IMFVideoProcessor_GetVideoProcessorMode(vp, &g) == S_OK && IsEqualGUID(&g, &kDXVA2_SoftwareVP), "VP GetMode after Set");

        memset(&caps, 0, sizeof caps);
        CHECK(IMFVideoProcessor_GetVideoProcessorCaps(vp, (GUID *)&kDXVA2_SoftwareVP, &caps) == S_OK &&
              caps.DeviceCaps == 4 && caps.ProcAmpControlCaps == 0xF && caps.VideoProcessorOperations != 0,
              "VP GetCaps dev=%u pa=0x%x ops=0x%x", caps.DeviceCaps, caps.ProcAmpControlCaps, caps.VideoProcessorOperations);
        CHECK(IMFVideoProcessor_GetVideoProcessorCaps(vp, (GUID *)&kUnknownGuid, &caps) == E_INVALIDARG, "VP GetCaps bad GUID");

        /* ProcAmp round-trip */
        memset(&vr, 0, sizeof vr);
        CHECK(IMFVideoProcessor_GetProcAmpRange(vp, DXVA2_ProcAmp_Brightness, &vr) == S_OK &&
              vr.MinValue.Value == -100 && vr.MaxValue.Value == 100 && vr.DefaultValue.Value == 0,
              "VP Brightness range %d..%d", vr.MinValue.Value, vr.MaxValue.Value);
        CHECK(IMFVideoProcessor_GetProcAmpRange(vp, 0x100, &vr) == E_INVALIDARG, "VP bad ProcAmp prop");

        memset(&pav, 0, sizeof pav);
        pav.Brightness.Value = 15; pav.Contrast.Value = 2; pav.Hue.Value = -10; pav.Saturation.Value = 3;
        CHECK(IMFVideoProcessor_SetProcAmpValues(vp, 0xF, &pav) == S_OK, "VP SetProcAmpValues");
        memset(&pav, 0, sizeof pav);
        CHECK(IMFVideoProcessor_GetProcAmpValues(vp, 0xF, &pav) == S_OK &&
              pav.Brightness.Value == 15 && pav.Contrast.Value == 2 && pav.Hue.Value == -10 && pav.Saturation.Value == 3,
              "VP GetProcAmpValues round-trip b=%d c=%d h=%d s=%d",
              pav.Brightness.Value, pav.Contrast.Value, pav.Hue.Value, pav.Saturation.Value);
        CHECK(IMFVideoProcessor_SetProcAmpValues(vp, 0x100, &pav) == E_INVALIDARG, "VP SetProcAmpValues bad flags");

        /* Filtering round-trip */
        CHECK(IMFVideoProcessor_GetFilteringRange(vp, DXVA2_DetailFilterChromaLevel, &vr) == S_OK && vr.MaxValue.Value == 100, "VP GetFilterRange");
        CHECK(IMFVideoProcessor_GetFilteringRange(vp, 99, &vr) == E_INVALIDARG, "VP GetFilterRange bad prop");
        fv.Fraction = 0; fv.Value = 42;
        CHECK(IMFVideoProcessor_SetFilteringValue(vp, DXVA2_DetailFilterChromaLevel, &fv) == S_OK, "VP SetFilterVal");
        fv.Value = 0;
        CHECK(IMFVideoProcessor_GetFilteringValue(vp, DXVA2_DetailFilterChromaLevel, &fv) == S_OK && fv.Value == 42, "VP GetFilterVal == 42");
        IMFVideoProcessor_Release(vp);
    }
    CHECK(IMFTransform_Release(mixer) == 0, "VideoMixer refcount 0");
}

/* ---- 3. mfsession.cpp (SampleCopierMFT) ---- */
static void test_sample_copier(void)
{
    HMODULE hmf = LoadLibraryW(L"mf.dll");
    CHECK(hmf != NULL, "LoadLibrary mf.dll");
    if (!hmf) return;
    typedef HRESULT (WINAPI *pCreateCopier_t)(IMFTransform **);
    pCreateCopier_t fn = (pCreateCopier_t)GetProcAddress(hmf, "MFCreateSampleCopierMFT");
    CHECK(fn != NULL, "GetProcAddress MFCreateSampleCopierMFT");
    if (!fn) return;
    IMFTransform *mft = NULL;
    CHECK(fn(&mft) == S_OK && mft, "MFCreateSampleCopierMFT");
    if (mft) {
        CHECK(IMFTransform_SetOutputBounds(mft, 0, 10000) == S_OK, "SampleCopier SetOutputBounds");
        CHECK(IMFTransform_Release(mft) == 0, "SampleCopier refcount 0");
    }
}

/* ---- 4. mfwriter.cpp (FileMediaSink::GetStreamSinkByIndex/Id + SinkEncoderMft) ---- */
static void test_mfwriter_sink_and_mft(void)
{
    WCHAR tmp_dir[MAX_PATH], wav_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(wav_path, MAX_PATH, L"%sp2_mfwriter_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());

    IMFSinkWriter *sw = NULL;
    HRESULT hr = MFCreateSinkWriterFromURL(wav_path, NULL, NULL, &sw);
    if (hr != S_OK || !sw) {
        /* On i386 builds without FFmpeg muxer, MFCreateSinkWriterFromURL may fail with MF_E_INVALIDMEDIATYPE/E_FAIL; skip file-mux part cleanly only if no FFmpeg */
        printf("INFO: MFCreateSinkWriterFromURL(.wav) hr=0x%08lx (no muxer on this arch)\n", (unsigned long)hr);
        return;
    }

    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);

    DWORD sidx = 99;
    CHECK(IMFSinkWriter_AddStream(sw, mt, &sidx) == S_OK && sidx == 0, "SinkWriter AddStream");
    CHECK(IMFSinkWriter_SetInputMediaType(sw, 0, mt, NULL) == S_OK, "SinkWriter SetInputMediaType");
    IMFMediaType_Release(mt);

    CHECK(IMFSinkWriter_BeginWriting(sw) == S_OK, "SinkWriter BeginWriting");

    IMFMediaSink *ms = NULL;
    hr = IMFSinkWriter_GetServiceForStream(sw, MF_SINK_WRITER_MEDIASINK, &kGUID_NULL, &IID_IMFMediaSink, (void **)&ms);
    CHECK(hr == S_OK && ms, "SinkWriter GetServiceForStream(MEDIASINK) hr=0x%08lx", (unsigned long)hr);
    if (ms) {
        DWORD scnt = 0, sch = 0;
        CHECK(IMFMediaSink_GetCharacteristics(ms, &sch) == S_OK && sch == 4 /* MEDIASINK_RATELESS (CONST-75: 8) */, "FileMediaSink characteristics 0x%lx", (unsigned long)sch);
        CHECK(IMFMediaSink_GetStreamSinkCount(ms, &scnt) == S_OK && scnt == 1, "FileMediaSink GetStreamSinkCount == 1");
        IMFStreamSink *ss = NULL;
        CHECK(IMFMediaSink_GetStreamSinkByIndex(ms, 0, NULL) == E_POINTER, "FileMediaSink GetStreamSinkByIndex NULL");
        CHECK(IMFMediaSink_GetStreamSinkByIndex(ms, 1, &ss) == MF_E_INVALIDINDEX && !ss, "FileMediaSink GetStreamSinkByIndex OOB");
        CHECK(IMFMediaSink_GetStreamSinkByIndex(ms, 0, &ss) == S_OK && ss, "FileMediaSink GetStreamSinkByIndex(0)");
        if (ss) {
            DWORD sid = 99;
            CHECK(IMFStreamSink_GetIdentifier(ss, &sid) == S_OK && sid == 0, "FileStreamSink GetIdentifier == 0");
            IMFMediaSink *ms2 = NULL;
            CHECK(IMFStreamSink_GetMediaSink(ss, &ms2) == S_OK && ms2, "FileStreamSink GetMediaSink");
            if (ms2) IMFMediaSink_Release(ms2);
            IMFMediaTypeHandler *mth = NULL;
            CHECK(IMFStreamSink_GetMediaTypeHandler(ss, &mth) == S_OK && mth, "FileStreamSink GetMediaTypeHandler");
            if (mth) {
                GUID maj = {0};
                DWORD mcnt = 0;
                IMFMediaType *cur = NULL;
                CHECK(IMFMediaTypeHandler_GetMajorType(mth, &maj) == S_OK && IsEqualGUID(&maj, &MFMediaType_Audio), "FileStreamSink major==Audio");
                CHECK(IMFMediaTypeHandler_GetMediaTypeCount(mth, &mcnt) == S_OK && mcnt == 1, "FileStreamSink GetMediaTypeCount==1");
                CHECK(IMFMediaTypeHandler_GetCurrentMediaType(mth, &cur) == S_OK && cur, "FileStreamSink GetCurrentMediaType");
                if (cur) IMFMediaType_Release(cur);
                IMFMediaTypeHandler_Release(mth);
            }
            /* Finding 6: PlaceMarker queues MEStreamSinkMarker(306) with copied PROPVARIANT */
            PROPVARIANT mctx;
            PropVariantInit(&mctx);
            mctx.vt = VT_UI4;
            mctx.ulVal = 0x13579BDFu;
            CHECK(IMFStreamSink_PlaceMarker(ss, MFSTREAMSINK_MARKER_DEFAULT, NULL, &mctx) == S_OK, "FileStreamSink PlaceMarker");
            IMFMediaEvent *mev = NULL;
            hr = IMFStreamSink_GetEvent(ss, MF_EVENT_FLAG_NO_WAIT, &mev);
            CHECK(hr == S_OK && mev != NULL, "FileStreamSink GetEvent(marker) hr=0x%08lx", (unsigned long)hr);
            if (mev) {
                MediaEventType et = 0;
                PROPVARIANT evv; PropVariantInit(&evv);
                IMFMediaEvent_GetType(mev, &et);
                IMFMediaEvent_GetValue(mev, &evv);
                CHECK(et == 306 /* MEStreamSinkMarker */ && evv.vt == VT_UI4 && evv.ulVal == 0x13579BDFu,
                      "FileStreamSink marker event type=%lu val=0x%lx", (unsigned long)et, (unsigned long)evv.ulVal);
                PropVariantClear(&evv);
                IMFMediaEvent_Release(mev);
            }
            IMFStreamSink_Release(ss);
        }
        CHECK(IMFMediaSink_GetStreamSinkById(ms, 0, &ss) == S_OK && ss, "FileMediaSink GetStreamSinkById(0)");
        if (ss) IMFStreamSink_Release(ss);
        CHECK(IMFMediaSink_GetStreamSinkById(ms, 99, &ss) == MF_E_INVALIDSTREAMNUMBER && !ss, "FileMediaSink GetStreamSinkById OOB");
        IMFMediaSink_Release(ms);
    }

    IMFSinkWriter_Finalize(sw);
    IMFSinkWriter_Release(sw);
    DeleteFileW(wav_path);

    /* Finding 7: SinkEncoderMft ProcessInput / ProcessOutput / undersized buffer preservation */
    WCHAR mp4_path[MAX_PATH];
    swprintf(mp4_path, MAX_PATH, L"%sp2_mfwriter_%lu.mp4", tmp_dir, (unsigned long)GetCurrentProcessId());
    IMFSinkWriter *sw2 = NULL;
    if (MFCreateSinkWriterFromURL(mp4_path, NULL, NULL, &sw2) == S_OK && sw2) {
        IMFMediaType *aac = NULL, *pcm = NULL;
        MFCreateMediaType(&aac);
        IMFMediaType_SetGUID(aac, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(aac, &MF_MT_SUBTYPE, &MFAudioFormat_AAC);
        IMFMediaType_SetUINT32(aac, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(aac, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(aac, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(aac, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
        MFCreateMediaType(&pcm);
        IMFMediaType_SetGUID(pcm, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(pcm, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);

        DWORD sidx2 = 99;
        if (IMFSinkWriter_AddStream(sw2, aac, &sidx2) == S_OK &&
            IMFSinkWriter_SetInputMediaType(sw2, 0, pcm, NULL) == S_OK) {
            IMFSinkWriterEx *swex = NULL;
            if (IMFSinkWriter_QueryInterface(sw2, &IID_IMFSinkWriterEx, (void **)&swex) == S_OK && swex) {
                GUID cat = {0}; IMFTransform *enc = NULL;
                hr = IMFSinkWriterEx_GetTransformForStream(swex, 0, 0, &cat, &enc);
                CHECK(hr == S_OK && enc != NULL, "SinkWriterEx GetTransformForStream(0,0) hr=0x%08lx", (unsigned long)hr);
                if (enc) {
                    IMFAttributes *ea = NULL;
                    CHECK(IMFTransform_GetAttributes(enc, &ea) == S_OK && ea, "SinkEncoderMft GetAttributes");
                    if (ea) IMFAttributes_Release(ea);
                    CHECK(IMFTransform_SetOutputBounds(enc, 0, 5000) == S_OK, "SinkEncoderMft SetOutputBounds");

                    /* Bad guest COM sample pointer -> E_INVALIDARG (no crash) */
                    void *bad_vtbl = (void *)(ULONG_PTR)0x1;
                    CHECK(IMFTransform_ProcessInput(enc, 0, (IMFSample *)&bad_vtbl, 0) == E_INVALIDARG, "SinkEncoderMft ProcessInput bad COM");

                    /* Real 64-byte sample round-trip + undersized output preservation */
                    IMFSample *in_s = NULL, *small_s = NULL, *ok_s = NULL;
                    IMFMediaBuffer *in_b = NULL, *small_b = NULL, *ok_b = NULL;
                    MFCreateSample(&in_s); MFCreateMemoryBuffer(64, &in_b);
                    BYTE *p = NULL;
                    IMFMediaBuffer_Lock(in_b, &p, NULL, NULL);
                    memset(p, 0x5A, 64);
                    IMFMediaBuffer_Unlock(in_b);
                    IMFMediaBuffer_SetCurrentLength(in_b, 64);
                    IMFSample_AddBuffer(in_s, in_b);
                    IMFSample_SetSampleTime(in_s, 123456);
                    IMFMediaBuffer_Release(in_b);

                    CHECK(IMFTransform_ProcessInput(enc, 0, in_s, 0) == S_OK, "SinkEncoderMft ProcessInput");
                    DWORD ost = 0;
                    CHECK(IMFTransform_GetOutputStatus(enc, &ost) == S_OK && ost == 1, "SinkEncoderMft GetOutputStatus==1");

                    /* Undersized 4-byte output buffer must fail AND preserve pending sample */
                    MFCreateSample(&small_s); MFCreateMemoryBuffer(4, &small_b);
                    IMFSample_AddBuffer(small_s, small_b); IMFMediaBuffer_Release(small_b);
                    MFT_OUTPUT_DATA_BUFFER odb = { 0, small_s, 0, NULL };
                    DWORD pstat = 0;
                    hr = IMFTransform_ProcessOutput(enc, 0, 1, &odb, &pstat);
                    CHECK(FAILED(hr), "SinkEncoderMft ProcessOutput undersized fails (hr=0x%08lx)", (unsigned long)hr);
                    CHECK(IMFTransform_GetOutputStatus(enc, &ost) == S_OK && ost == 1, "SinkEncoderMft sample preserved after failed copy");
                    IMFSample_Release(small_s);

                    /* Properly sized 64-byte output buffer succeeds with exact bytes & timestamp */
                    MFCreateSample(&ok_s); MFCreateMemoryBuffer(64, &ok_b);
                    IMFSample_AddBuffer(ok_s, ok_b);
                    odb.pSample = ok_s; odb.dwStatus = 0; odb.pEvents = NULL;
                    CHECK(IMFTransform_ProcessOutput(enc, 0, 1, &odb, &pstat) == S_OK, "SinkEncoderMft ProcessOutput retry S_OK");
                    DWORD got_len = 0; LONGLONG got_ts = 0;
                    IMFMediaBuffer_GetCurrentLength(ok_b, &got_len);
                    IMFSample_GetSampleTime(ok_s, &got_ts);
                    CHECK(got_len == 64 && got_ts == 123456, "SinkEncoderMft copied len=%lu ts=%lld", (unsigned long)got_len, (long long)got_ts);
                    IMFMediaBuffer_Release(ok_b);
                    IMFSample_Release(ok_s);

                    /* Now empty -> MF_E_TRANSFORM_NEED_MORE_INPUT */
                    odb.pSample = NULL;
                    CHECK(IMFTransform_ProcessOutput(enc, 0, 1, &odb, &pstat) == MF_E_TRANSFORM_NEED_MORE_INPUT, "SinkEncoderMft NEED_MORE_INPUT");
                    IMFSample_Release(in_s);
                    IMFTransform_Release(enc);
                }
                IMFSinkWriterEx_Release(swex);
            }
        }
        IMFMediaType_Release(aac);
        IMFMediaType_Release(pcm);
        IMFSinkWriter_Release(sw2);
        DeleteFileW(mp4_path);
    }
}

/* ---- 5. mftransform.cpp (SetOutputBounds, DMO Get/SetInputMaxLatency, IPropertyStore) ---- */
static void test_mftransform_dmo_and_propstore(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CResamplerMediaObj, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    if (hr != S_OK || !mft) {
        printf("INFO: Resampler MFT unavailable on this arch (hr=0x%08lx)\n", (unsigned long)hr);
        return;
    }
    CHECK(IMFTransform_SetOutputBounds(mft, 10, 200) == S_OK, "Transform::SetOutputBounds");

    IMediaObject_t *dmo = NULL;
    hr = IMFTransform_QueryInterface(mft, &kIID_IMediaObject, (void **)&dmo);
    CHECK(hr == S_OK && dmo, "QI IMediaObject hr=0x%08lx", (unsigned long)hr);
    if (dmo) {
        LONGLONG lat = -1;
        CHECK(dmo->v->GetInputMaxLatency(dmo, 0, NULL) == E_POINTER, "DMO GetInputMaxLatency NULL");
        CHECK(dmo->v->GetInputMaxLatency(dmo, 1, &lat) == kDMO_E_INVALIDSTREAM, "DMO GetInputMaxLatency bad idx");
        CHECK(dmo->v->GetInputMaxLatency(dmo, 0, &lat) == S_OK && lat == 0, "DMO GetInputMaxLatency init==0");
        CHECK(dmo->v->SetInputMaxLatency(dmo, 1, 500) == kDMO_E_INVALIDSTREAM, "DMO SetInputMaxLatency bad idx");
        CHECK(dmo->v->SetInputMaxLatency(dmo, 0, 123456) == S_OK, "DMO SetInputMaxLatency");
        CHECK(dmo->v->GetInputMaxLatency(dmo, 0, &lat) == S_OK && lat == 123456, "DMO GetInputMaxLatency round-trip");
        dmo->v->Release(dmo);
    }

    IPropertyStore *ps = NULL;
    hr = IMFTransform_QueryInterface(mft, &IID_IPropertyStore, (void **)&ps);
    CHECK(hr == S_OK && ps, "QI IPropertyStore hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        DWORD cnt = 99;
        CHECK(IPropertyStore_GetCount(ps, NULL) == E_POINTER, "PropStore GetCount NULL");
        CHECK(IPropertyStore_GetCount(ps, &cnt) == S_OK && cnt == 0, "PropStore GetCount init==0");
        PROPERTYKEY k = { kTestKeyFmt, 7 }, kout;
        PROPVARIANT pv, pv2;
        PropVariantInit(&pv); PropVariantInit(&pv2);
        pv.vt = VT_UI4; pv.ulVal = 0xCAFEBABEu;
        CHECK(IPropertyStore_SetValue(ps, NULL, &pv) == E_POINTER, "PropStore SetValue NULL key");
        CHECK(IPropertyStore_GetValue(ps, NULL, &pv2) == E_POINTER, "PropStore GetValue NULL key");
        CHECK(IPropertyStore_SetValue(ps, &k, &pv) == S_OK, "PropStore SetValue");
        CHECK(IPropertyStore_GetCount(ps, &cnt) == S_OK && cnt == 1, "PropStore GetCount==1");
        CHECK(IPropertyStore_GetAt(ps, 0, &kout) == S_OK && kout.pid == 7 && IsEqualGUID(&kout.fmtid, &kTestKeyFmt), "PropStore GetAt(0)");
        CHECK(IPropertyStore_GetValue(ps, &k, &pv2) == S_OK && pv2.vt == VT_UI4 && pv2.ulVal == 0xCAFEBABEu, "PropStore GetValue round-trip");
        CHECK(IPropertyStore_Commit(ps) == S_OK, "PropStore Commit");
        PropVariantClear(&pv2);
        IPropertyStore_Release(ps);
    }
    CHECK(IMFTransform_Release(mft) == 0, "Resampler refcount 0");
}

/* ---- 6. wmvcore.cpp ---- */
static void test_wmvcore_all(void)
{
    HMODULE hw = LoadLibraryW(L"wmvcore.dll");
    CHECK(hw != NULL, "LoadLibrary wmvcore.dll");
    if (!hw) return;

    typedef HRESULT (WINAPI *pWMCreateSyncReader_t)(IUnknown *, DWORD, IUnknown **);
    typedef HRESULT (WINAPI *pWMCreateReader_t)(IUnknown *, DWORD, IUnknown **);
    typedef HRESULT (WINAPI *pWMCreateProfileManager_t)(IWMProfileMgr_t **);
    typedef HRESULT (WINAPI *pWMCreateWriter_t)(IUnknown *, IWMWriter_t **);
    typedef HRESULT (WINAPI *pWMCreateIndexer_t)(IWMIndexer_t **);
    typedef HRESULT (WINAPI *pWMCreateWriterNetworkSink_t)(IWMNetSink_t **);
    typedef HRESULT (WINAPI *pWMCreateWriterPushSink_t)(IWMPushSink_t **);

    pWMCreateSyncReader_t fSync = (pWMCreateSyncReader_t)GetProcAddress(hw, "WMCreateSyncReader");
    pWMCreateReader_t fAsync = (pWMCreateReader_t)GetProcAddress(hw, "WMCreateReader");
    pWMCreateProfileManager_t fPM = (pWMCreateProfileManager_t)GetProcAddress(hw, "WMCreateProfileManager");
    pWMCreateWriter_t fWriter = (pWMCreateWriter_t)GetProcAddress(hw, "WMCreateWriter");
    pWMCreateIndexer_t fIdx = (pWMCreateIndexer_t)GetProcAddress(hw, "WMCreateIndexer");
    pWMCreateWriterNetworkSink_t fNetSink = (pWMCreateWriterNetworkSink_t)GetProcAddress(hw, "WMCreateWriterNetworkSink");
    pWMCreateWriterPushSink_t fPushSink = (pWMCreateWriterPushSink_t)GetProcAddress(hw, "WMCreateWriterPushSink");
    CHECK(fSync && fAsync && fPM && fWriter && fIdx && fNetSink && fPushSink, "All WMVCore exports present");
    if (!fSync || !fAsync || !fPM || !fWriter || !fIdx || !fNetSink || !fPushSink) return;

    /* 6A. IWMProfile3 + IWMProfileManager (SaveProfile / LoadProfileByData / LoadProfileByID) */
    IUnknown *sr_unk = NULL;
    CHECK(fSync(NULL, 0, &sr_unk) == S_OK && sr_unk, "WMCreateSyncReader");
    IWMProfile3_t *prof = NULL;
    CHECK(IUnknown_QueryInterface(sr_unk, &kIID_IWMProfile3, (void **)&prof) == S_OK && prof, "QI IWMProfile3");
    if (prof) {
        WCHAR buf[256]; DWORD len = 256;
        CHECK(prof->v->SetName(prof, L"TestProfile") == S_OK, "Profile SetName");
        CHECK(prof->v->GetName(prof, buf, &len) == S_OK && !wcscmp(buf, L"TestProfile"), "Profile GetName");
        /* Finding 1: bad output string buffer returns E_POINTER instead of faulting */
        len = 64;
        CHECK(prof->v->GetName(prof, (WCHAR *)(ULONG_PTR)0x1, &len) == E_POINTER, "copy_wstr bad buf -> E_POINTER");
        /* Finding 2: hostile COM pointer with bad vtable returns E_INVALIDARG (no crash) */
        void *hostile_com = (void *)(ULONG_PTR)0x1;
        CHECK(prof->v->AddStream(prof, (IWMStreamConfig_t *)&hostile_com) == E_INVALIDARG, "Profile AddStream hostile COM");
        CHECK(prof->v->SetDescription(prof, L"TestDesc") == S_OK, "Profile SetDescription");
        len = 256;
        CHECK(prof->v->GetDescription(prof, buf, &len) == S_OK && !wcscmp(buf, L"TestDesc"), "Profile GetDescription");
        CHECK(prof->v->SetStorageFormat(prof, 99) == E_INVALIDARG, "Profile SetStorageFormat bad");
        CHECK(prof->v->SetStorageFormat(prof, 0) == S_OK, "Profile SetStorageFormat(0)");
        int sf = -1;
        CHECK(prof->v->GetStorageFormat(prof, &sf) == S_OK && sf == 0, "Profile GetStorageFormat==0");

        /* Streams: CreateNewStream, AddStream, ReconfigStream, RemoveStream */
        IWMStreamConfig_t *sc = NULL, *sc2 = NULL;
        CHECK(prof->v->CreateNewStream(prof, &MFMediaType_Audio, &sc) == S_OK && sc, "Profile CreateNewStream(Audio)");
        sc->v->SetStreamNumber(sc, 2);
        sc->v->SetBitrate(sc, 128000);
        sc->v->SetStreamName(sc, L"AudioMain");
        CHECK(prof->v->AddStream(prof, sc) == S_OK, "Profile AddStream");
        DWORD scnt = 0;
        CHECK(prof->v->GetStreamCount(prof, &scnt) == S_OK && scnt == 1, "Profile GetStreamCount==1");
        CHECK(prof->v->GetStreamByNumber(prof, 2, &sc2) == S_OK && sc2, "Profile GetStreamByNumber(2)");
        if (sc2) {
            DWORD br = 0;
            CHECK(sc2->v->GetBitrate(sc2, &br) == S_OK && br == 128000, "StreamConfig bitrate==128000");
            sc2->v->SetBitrate(sc2, 192000);
            CHECK(prof->v->ReconfigStream(prof, sc2) == S_OK, "Profile ReconfigStream");
            sc2->v->Release(sc2);
        }

        /* Expected packet count */
        ULONGLONG pkts = 99;
        CHECK(prof->v->GetExpectedPacketCount(prof, 0, &pkts) == S_OK && pkts == 0, "GetExpectedPacketCount(0)==0");
        CHECK(prof->v->GetExpectedPacketCount(prof, 10000, &pkts) == S_OK && pkts > 0, "GetExpectedPacketCount(10s)>0 (%llu)", (unsigned long long)pkts);
        /* Finding 9: huge duration doesn't wrap to small number */
        CHECK(prof->v->GetExpectedPacketCount(prof, 0xFFFFFFFFFFFFFFFFULL, &pkts) == S_OK && pkts > 1000000000ULL,
              "GetExpectedPacketCount(MAX) no wrap (%llu)", (unsigned long long)pkts);

        /* MutualExclusion */
        IUnknown *me_u = NULL;
        CHECK(prof->v->CreateNewMutualExclusion(prof, &me_u) == S_OK && me_u, "CreateNewMutualExclusion");
        if (me_u) {
            IWMMutualExclusion_t *me = NULL;
            CHECK(IUnknown_QueryInterface(me_u, &kIID_IWMMutualExclusion, (void **)&me) == S_OK && me, "QI IWMMutualExclusion");
            if (me) {
                CHECK(me->v->AddStream(me, 2) == S_OK, "ME AddStream(2)");
                WORD sarr[4] = {0}, sc2n = 4;
                CHECK(me->v->GetStreams(me, sarr, &sc2n) == S_OK && sc2n == 1 && sarr[0] == 2, "ME GetStreams");
                CHECK(me->v->SetType(me, &kTestKeyFmt) == S_OK, "ME SetType");
                GUID tg = {0};
                CHECK(me->v->GetType(me, &tg) == S_OK && IsEqualGUID(&tg, &kTestKeyFmt), "ME GetType");
                me->v->Release(me);
            }
            CHECK(prof->v->AddMutualExclusion(prof, me_u) == S_OK, "Profile AddMutualExclusion");
            DWORD mc = 0; IUnknown *me2 = NULL;
            CHECK(prof->v->GetMutualExclusionCount(prof, &mc) == S_OK && mc == 1, "ME count==1");
            CHECK(prof->v->GetMutualExclusion(prof, 0, &me2) == S_OK && me2 == me_u, "ME Get(0)");
            if (me2) IUnknown_Release(me2);
            CHECK(prof->v->RemoveMutualExclusion(prof, me_u) == S_OK, "ME Remove");
            IUnknown_Release(me_u);
        }

        /* BandwidthSharing */
        IUnknown *bs_u = NULL;
        CHECK(prof->v->CreateNewBandwidthSharing(prof, &bs_u) == S_OK && bs_u, "CreateNewBandwidthSharing");
        if (bs_u) {
            IWMBandwidthSharing_t *bs = NULL;
            CHECK(IUnknown_QueryInterface(bs_u, &kIID_IWMBandwidthSharing, (void **)&bs) == S_OK && bs, "QI IWMBandwidthSharing");
            if (bs) {
                DWORD br = 0, bw = 0;
                CHECK(bs->v->SetBandwidth(bs, 256000, 5000) == S_OK, "BS SetBandwidth");
                CHECK(bs->v->GetBandwidth(bs, &br, &bw) == S_OK && br == 256000 && bw == 5000, "BS GetBandwidth");
                bs->v->Release(bs);
            }
            CHECK(prof->v->AddBandwidthSharing(prof, bs_u) == S_OK, "Profile AddBandwidthSharing");
            DWORD bc = 0;
            CHECK(prof->v->GetBandwidthSharingCount(prof, &bc) == S_OK && bc == 1, "BS count==1");
            CHECK(prof->v->RemoveBandwidthSharing(prof, bs_u) == S_OK, "BS Remove");
            IUnknown_Release(bs_u);
        }

        /* StreamPrioritization */
        IUnknown *sp_u = NULL;
        CHECK(prof->v->CreateNewStreamPrioritization(prof, &sp_u) == S_OK && sp_u, "CreateNewStreamPrioritization");
        if (sp_u) {
            IWMStreamPrio_t *sp = NULL;
            CHECK(IUnknown_QueryInterface(sp_u, &kIID_IWMStreamPrioritization, (void **)&sp) == S_OK && sp, "QI IWMStreamPrioritization");
            if (sp) {
                WM_PRIO_REC_t rec = { 2, TRUE }, outr = { 0, FALSE };
                WORD rc = 1;
                CHECK(sp->v->SetPriorityRecords(sp, &rec, 1) == S_OK, "SP SetPriorityRecords");
                CHECK(sp->v->GetPriorityRecords(sp, &outr, &rc) == S_OK && rc == 1 && outr.wStreamNumber == 2 && outr.fMandatory, "SP GetPriorityRecords");
                sp->v->Release(sp);
            }
            CHECK(prof->v->SetStreamPrioritization(prof, sp_u) == S_OK, "Profile SetStreamPrioritization");
            IUnknown *sp2 = NULL;
            CHECK(prof->v->GetStreamPrioritization(prof, &sp2) == S_OK && sp2 == sp_u, "Profile GetStreamPrioritization");
            if (sp2) IUnknown_Release(sp2);
            CHECK(prof->v->RemoveStreamPrioritization(prof) == S_OK, "Profile RemoveStreamPrioritization");
            CHECK(prof->v->GetStreamPrioritization(prof, &sp2) == kNS_E_NO_STREAM, "Profile GetStreamPrioritization after remove");
            IUnknown_Release(sp_u);
        }

        /* ProfileManager SaveProfile -> LoadProfileByData round-trip */
        IWMProfileMgr_t *pm = NULL;
        CHECK(fPM(&pm) == S_OK && pm, "WMCreateProfileManager");
        if (pm) {
            IWMProfile3_t *badp = (IWMProfile3_t *)0x1;
            CHECK(pm->v->LoadProfileByID(pm, &kUnknownGuid, &badp) == E_INVALIDARG && !badp, "LoadProfileByID unknown");
            CHECK(pm->v->LoadProfileByData(pm, L"garbage", &badp) == E_INVALIDARG && !badp, "LoadProfileByData bad xml");

            DWORD xlen = 0;
            CHECK(pm->v->SaveProfile(pm, prof, NULL, &xlen) == S_OK && xlen > 20, "SaveProfile size query (%lu)", (unsigned long)xlen);
            WCHAR *xml = (WCHAR *)calloc(xlen + 1, sizeof(WCHAR));
            DWORD small_len = 4;
            CHECK(pm->v->SaveProfile(pm, prof, xml, &small_len) == kASF_E_BUFFERTOOSMALL, "SaveProfile buffer too small");
            CHECK(pm->v->SaveProfile(pm, prof, xml, &xlen) == S_OK, "SaveProfile copy");

            IWMProfile3_t *loaded = NULL;
            CHECK(pm->v->LoadProfileByData(pm, xml, &loaded) == S_OK && loaded, "LoadProfileByData round-trip");
            free(xml);
            if (loaded) {
                WCHAR lname[64]; DWORD ln = 64; DWORD lcnt = 0;
                CHECK(loaded->v->GetName(loaded, lname, &ln) == S_OK && !wcscmp(lname, L"TestProfile"), "Loaded name");
                CHECK(loaded->v->GetStreamCount(loaded, &lcnt) == S_OK && lcnt == 1, "Loaded stream count==1");
                IWMStreamConfig_t *lsc = NULL;
                CHECK(loaded->v->GetStreamByNumber(loaded, 2, &lsc) == S_OK && lsc, "Loaded stream 2");
                if (lsc) {
                    DWORD lbr = 0;
                    CHECK(lsc->v->GetBitrate(lsc, &lbr) == S_OK && lbr == 192000, "Loaded stream 2 bitrate==192000");
                    lsc->v->Release(lsc);
                }

                /* Attach loaded profile to Writer -> check GetInputCount */
                IWMWriter_t *wr = NULL;
                CHECK(fWriter(NULL, &wr) == S_OK && wr, "WMCreateWriter");
                if (wr) {
                    DWORD icnt = 99;
                    CHECK(wr->v->SetProfileByID(wr, &kUnknownGuid) == E_INVALIDARG, "Writer SetProfileByID bad");
                    CHECK(wr->v->SetProfile(wr, loaded) == S_OK, "Writer SetProfile");
                    CHECK(wr->v->GetInputCount(wr, &icnt) == S_OK && icnt == 1, "Writer GetInputCount==1");

                    /* 6B. IWMHeaderInfo3 full mutation on Writer */
                    IWMHeaderInfo3_t *hi = NULL;
                    CHECK(wr->v->QueryInterface(wr, &kIID_IWMHeaderInfo3, (void **)&hi) == S_OK && hi, "Writer QI IWMHeaderInfo3");
                    if (hi) {
                        DWORD dval = 0x12345678u, gout = 0;
                        WORD st0 = 0, vlen = 4, acnt = 0, aidx = 99;
                        int atype = -1;
                        CHECK(hi->v->SetAttribute(hi, 0, L"CustomNum", 0 /* T_DWORD */, (const BYTE *)&dval, 4) == S_OK, "HeaderInfo SetAttribute");
                        CHECK(hi->v->GetAttributeByName(hi, &st0, L"CustomNum", &atype, (BYTE *)&gout, &vlen) == S_OK && atype == 0 && gout == 0x12345678u,
                              "HeaderInfo GetAttributeByName round-trip");
                        DWORD dval2 = 0xAABBCCDDu;
                        CHECK(hi->v->AddAttribute(hi, 1, L"StreamTag", &aidx, 0, 1033, (const BYTE *)&dval2, 4) == S_OK && aidx == 0, "HeaderInfo AddAttribute stream 1");
                        CHECK(hi->v->GetAttributeCountEx(hi, 1, &acnt) == S_OK && acnt == 1, "HeaderInfo GetAttributeCountEx(1)==1");
                        DWORD dval3 = 0x55667788u;
                        CHECK(hi->v->ModifyAttribute(hi, 1, 0, 0, 1033, (const BYTE *)&dval3, 4) == S_OK, "HeaderInfo ModifyAttribute");
                        WCHAR aname[64]; WORD anlen = 64, alang = 0; DWORD avlen = 4; gout = 0;
                        CHECK(hi->v->GetAttributeByIndexEx(hi, 1, 0, aname, &anlen, &atype, &alang, (BYTE *)&gout, &avlen) == S_OK &&
                              !wcscmp(aname, L"StreamTag") && alang == 1033 && gout == 0x55667788u, "HeaderInfo GetAttributeByIndexEx");
                        CHECK(hi->v->DeleteAttribute(hi, 1, 0) == S_OK, "HeaderInfo DeleteAttribute");
                        CHECK(hi->v->GetAttributeCountEx(hi, 1, &acnt) == S_OK && acnt == 0, "HeaderInfo count==0 after delete");

                        /* Markers */
                        WORD mcnt = 0; WCHAR mname[64]; WORD mlen = 64; ULONGLONG mt = 0;
                        CHECK(hi->v->AddMarker(hi, L"Chapter1", 50000000ULL) == S_OK, "HeaderInfo AddMarker");
                        CHECK(hi->v->GetMarkerCount(hi, &mcnt) == S_OK && mcnt == 1, "HeaderInfo GetMarkerCount==1");
                        CHECK(hi->v->GetMarker(hi, 0, mname, &mlen, &mt) == S_OK && !wcscmp(mname, L"Chapter1") && mt == 50000000ULL, "HeaderInfo GetMarker");
                        CHECK(hi->v->RemoveMarker(hi, 0) == S_OK, "HeaderInfo RemoveMarker");
                        CHECK(hi->v->GetMarkerCount(hi, &mcnt) == S_OK && mcnt == 0, "HeaderInfo marker count==0");

                        /* Scripts */
                        WORD scnt2 = 0, tlen = 64, clen = 64; WCHAR stype[64], scmd[64]; ULONGLONG stime = 0;
                        CHECK(hi->v->AddScript(hi, L"URL", L"https://example.test", 12345ULL) == S_OK, "HeaderInfo AddScript");
                        CHECK(hi->v->GetScriptCount(hi, &scnt2) == S_OK && scnt2 == 1, "HeaderInfo GetScriptCount==1");
                        CHECK(hi->v->GetScript(hi, 0, stype, &tlen, scmd, &clen, &stime) == S_OK &&
                              !wcscmp(stype, L"URL") && !wcscmp(scmd, L"https://example.test") && stime == 12345ULL, "HeaderInfo GetScript");
                        CHECK(hi->v->RemoveScript(hi, 0) == S_OK, "HeaderInfo RemoveScript");
                        CHECK(hi->v->GetScriptCount(hi, &scnt2) == S_OK && scnt2 == 0, "HeaderInfo script count==0");

                        /* CodecInfo */
                        BYTE fcc[4] = { 'W', 'M', 'V', '3' };
                        CHECK(hi->v->AddCodecInfo(hi, L"WMV9", L"Video Codec", 1, 4, fcc) == S_OK, "HeaderInfo AddCodecInfo");
                        DWORD cicnt = 0;
                        CHECK(hi->v->GetCodecInfoCount(hi, &cicnt) == S_OK && cicnt == 1, "HeaderInfo GetCodecInfoCount==1");
                        WCHAR cn[64], cd[64]; WORD cnl = 64, cdl = 64, cil = 4; int ct = -1; BYTE ci[4] = {0};
                        CHECK(hi->v->GetCodecInfo(hi, 0, &cnl, cn, &cdl, cd, &ct, &cil, ci) == S_OK &&
                              !wcscmp(cn, L"WMV9") && !wcscmp(cd, L"Video Codec") && ct == 1 && cil == 4 && !memcmp(ci, fcc, 4),
                              "HeaderInfo GetCodecInfo round-trip");
                        hi->v->Release(hi);
                    }

                    /* 6C. IWMWriterAdvanced3 + IWMWriterPreprocess */
                    IWMWriterAdv3_t *wa = NULL;
                    CHECK(wr->v->QueryInterface(wr, &kIID_IWMWriterAdvanced3, (void **)&wa) == S_OK && wa, "Writer QI Advanced3");
                    if (wa) {
                        INSSBuffer_t *sb = NULL;
                        CHECK(wr->v->BeginWriting(wr) == S_OK, "Writer BeginWriting");
                        CHECK(wr->v->AllocateSample(wr, 512, &sb) == S_OK && sb, "Writer AllocateSample");
                        CHECK(wr->v->WriteSample(wr, 0, 10000000ULL, 0, sb) == S_OK, "Writer WriteSample");
                        ULONGLONG wt = 0;
                        CHECK(wa->v->GetWriterTime(wa, &wt) == S_OK && wt == 10000000ULL, "Writer GetWriterTime");
                        WM_WRITER_STATS_t st; memset(&st, 0, sizeof st);
                        CHECK(wa->v->GetStatistics(wa, 0, &st) == S_OK && st.qwSampleCount == 1 && st.qwByteCount == 512 && st.dwCurrentBitrate > 0,
                              "Writer GetStatistics sc=%llu bc=%llu br=%lu",
                              (unsigned long long)st.qwSampleCount, (unsigned long long)st.qwByteCount, (unsigned long)st.dwCurrentBitrate);
                        WM_WRITER_STATS_EX_t stx; memset(&stx, 0, sizeof stx);
                        CHECK(wa->v->GetStatisticsEx(wa, 0, &stx) == S_OK && stx.dwBitratePlusOverhead > 0, "Writer GetStatisticsEx");
                        DWORD sval = 77, sout = 0; WORD slen = 4; int stype = -1;
                        CHECK(wa->v->GetInputSetting(wa, 0, L"Missing", &stype, (BYTE *)&sout, &slen) == kASF_E_NOTFOUND, "Writer GetInputSetting missing");
                        CHECK(wa->v->SetInputSetting(wa, 0, L"Quality", 0, (const BYTE *)&sval, 4) == S_OK, "Writer SetInputSetting");
                        CHECK(wa->v->GetInputSetting(wa, 0, L"Quality", &stype, (BYTE *)&sout, &slen) == S_OK && stype == 0 && sout == 77, "Writer GetInputSetting round-trip");
                        sb->v->Release(sb);
                        CHECK(wr->v->EndWriting(wr) == S_OK, "Writer EndWriting");
                        wa->v->Release(wa);
                    }
                    IWMWriterPre_t *wp = NULL;
                    CHECK(wr->v->QueryInterface(wr, &kIID_IWMWriterPreprocess, (void **)&wp) == S_OK && wp, "Writer QI Preprocess");
                    if (wp) {
                        DWORD mp = 0; INSSBuffer_t *sb = NULL;
                        wr->v->AllocateSample(wr, 64, &sb);
                        CHECK(wp->v->GetMaxPreprocessingPasses(wp, 0, 0, &mp) == S_OK && mp == 1, "Preprocess GetMax==1");
                        CHECK(wp->v->SetNumPreprocessingPasses(wp, 0, 0, 2) == E_INVALIDARG, "Preprocess passes>max");
                        CHECK(wp->v->SetNumPreprocessingPasses(wp, 0, 0, 1) == S_OK, "Preprocess SetNum(1)");
                        CHECK(wp->v->BeginPreprocessingPass(wp, 0, 0) == S_OK, "Preprocess Begin");
                        CHECK(wp->v->PreprocessSample(wp, 0, 0, 0, sb) == S_OK, "Preprocess Sample");
                        CHECK(wp->v->EndPreprocessingPass(wp, 0, 0) == S_OK, "Preprocess End");
                        CHECK(wp->v->EndPreprocessingPass(wp, 0, 0) == kNS_E_INVALID_REQUEST, "Preprocess double End");
                        if (sb) sb->v->Release(sb);
                        wp->v->Release(wp);
                    }
                    wr->v->Release(wr);
                }
                loaded->v->Release(loaded);
            }
            pm->v->Release(pm);
        }

        CHECK(prof->v->RemoveStream(prof, sc) == S_OK, "Profile RemoveStream");
        CHECK(prof->v->GetStreamCount(prof, &scnt) == S_OK && scnt == 0, "Profile count==0 after remove");
        sc->v->Release(sc);
        prof->v->Release(prof);
    }

    /* 6D. SyncReader IWMLanguageList, IWMReaderTimecode, SetRangeByTimecode */
    IWMLangList_t *ll = NULL;
    CHECK(IUnknown_QueryInterface(sr_unk, &kIID_IWMLanguageList, (void **)&ll) == S_OK && ll, "QI IWMLanguageList");
    if (ll) {
        WORD idx = 99, cnt = 0, dlen = 32; WCHAR lbuf[32];
        CHECK(ll->v->AddLanguageByRFC1766String(ll, L"en-US", &idx) == S_OK && idx == 0, "LangList Add en-US");
        CHECK(ll->v->AddLanguageByRFC1766String(ll, L"EN-US", &idx) == S_OK && idx == 0, "LangList dedup EN-US");
        CHECK(ll->v->AddLanguageByRFC1766String(ll, L"de-DE", &idx) == S_OK && idx == 1, "LangList Add de-DE");
        CHECK(ll->v->GetLanguageCount(ll, &cnt) == S_OK && cnt == 2, "LangList count==2");
        CHECK(ll->v->GetLanguageDetails(ll, 1, lbuf, &dlen) == S_OK && !wcscmp(lbuf, L"de-DE"), "LangList GetDetails(1)");
        ll->v->Release(ll);
    }
    IWMTimecode_t *tc = NULL;
    CHECK(IUnknown_QueryInterface(sr_unk, &kIID_IWMReaderTimecode, (void **)&tc) == S_OK && tc, "QI IWMReaderTimecode");
    if (tc) {
        DWORD s = 1, e = 1;
        CHECK(tc->v->GetTimecodeRangeBounds(tc, 1, 0, NULL, &e) == E_POINTER, "Timecode NULL");
        CHECK(tc->v->GetTimecodeRangeBounds(tc, 1, 0, &s, &e) == E_INVALIDARG && s == 0 && e == 0, "Timecode OOB");
        tc->v->Release(tc);
    }
    IWMSyncReader2_t *sr2 = NULL;
    CHECK(IUnknown_QueryInterface(sr_unk, &kIID_IWMSyncReader2, (void **)&sr2) == S_OK && sr2, "QI IWMSyncReader2");
    if (sr2) {
        WMT_TC_EXT_t tce = { 0, 0x00000100u, 0, 0 };
        CHECK(sr2->v->SetRangeByTimecode(sr2, 1, NULL, NULL) == E_INVALIDARG, "SetRangeByTimecode NULL");
        CHECK(sr2->v->SetRangeByTimecode(sr2, 1, &tce, NULL) == kNS_E_INVALID_REQUEST, "SetRangeByTimecode closed");
        sr2->v->Release(sr2);
    }
    CHECK(IUnknown_Release(sr_unk) == 0, "SyncReader refcount 0");

    /* 6E. AsyncReader IReferenceClock, IWMReaderStreamClock, IWMReaderTypeNegotiation, IWMReaderNetworkConfig2, IWMReaderAdvanced4 */
    IUnknown *ar_unk = NULL;
    CHECK(fAsync(NULL, 0, &ar_unk) == S_OK && ar_unk, "WMCreateReader");
    if (ar_unk) {
        IReferenceClock *rc = NULL;
        CHECK(IUnknown_QueryInterface(ar_unk, &kIID_IReferenceClock, (void **)&rc) == S_OK && rc, "QI IReferenceClock");
        if (rc) {
            REFERENCE_TIME t1 = 0; DWORD_PTR c1 = 0, c2 = 0;
            CHECK(IReferenceClock_GetTime(rc, &t1) == S_OK && t1 > 0, "RefClock GetTime > 0");
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(IReferenceClock_AdviseTime(rc, t1, 100000LL /* 10ms */, (HEVENT)(ULONG_PTR)ev, &c1) == S_OK && c1 != 0, "RefClock AdviseTime");
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "RefClock AdviseTime fired");
            CloseHandle(ev);
            HANDLE sem = CreateSemaphoreW(NULL, 0, 10, NULL);
            CHECK(IReferenceClock_AdvisePeriodic(rc, t1, 100000LL, (HSEMAPHORE)(ULONG_PTR)sem, &c2) == S_OK && c2 != 0, "RefClock AdvisePeriodic");
            CHECK(WaitForSingleObject(sem, 2000) == WAIT_OBJECT_0, "RefClock AdvisePeriodic fired");
            CHECK(IReferenceClock_Unadvise(rc, c2) == S_OK, "RefClock Unadvise");
            CHECK(IReferenceClock_Unadvise(rc, c2) == S_FALSE, "RefClock double Unadvise");
            /* Finding 3: signed 64-bit overflow and far-future (>32-bit time_t) deadlines don't spin or fire early */
            HANDLE ev_far = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD_PTR c_ovf = 0, c_far = 0;
            CHECK(IReferenceClock_AdviseTime(rc, 0x7FFFFFFFFFFFF000LL, 0x100000LL, (HEVENT)(ULONG_PTR)ev_far, &c_ovf) == S_OK && c_ovf != 0, "RefClock AdviseTime overflow sat");
            CHECK(IReferenceClock_AdviseTime(rc, t1, 0x7000000000000000LL, (HEVENT)(ULONG_PTR)ev_far, &c_far) == S_OK && c_far != 0, "RefClock AdviseTime far future");
            CHECK(WaitForSingleObject(ev_far, 30) == WAIT_TIMEOUT, "RefClock far-future did not fire early");
            CHECK(IReferenceClock_Unadvise(rc, c_ovf) == S_OK, "RefClock Unadvise overflow");
            CHECK(IReferenceClock_Unadvise(rc, c_far) == S_OK, "RefClock Unadvise far-future");
            CloseHandle(ev_far);
            CloseHandle(sem);
            IReferenceClock_Release(rc);
        }

        IWMStreamClock_t *sc = NULL;
        CHECK(IUnknown_QueryInterface(ar_unk, &kIID_IWMReaderStreamClock, (void **)&sc) == S_OK && sc, "QI IWMReaderStreamClock");
        if (sc) {
            ULONGLONG t = 99; DWORD tid = 0;
            CHECK(sc->v->GetTime(sc, &t) == S_OK, "StreamClock GetTime");
            CHECK(sc->v->SetTimer(sc, 1000, NULL, &tid) == S_OK && tid != 0, "StreamClock SetTimer");
            CHECK(sc->v->KillTimer(sc, tid) == S_OK, "StreamClock KillTimer");
            CHECK(sc->v->KillTimer(sc, tid) == E_INVALIDARG, "StreamClock double KillTimer");
            sc->v->Release(sc);
        }

        IWMTypeNeg_t *tn = NULL;
        CHECK(IUnknown_QueryInterface(ar_unk, &kIID_IWMReaderTypeNegotiation, (void **)&tn) == S_OK && tn, "QI TypeNegotiation");
        if (tn) {
            void *hostile_com2 = (void *)(ULONG_PTR)0x1;
            CHECK(tn->v->TryOutputProps(tn, 0, NULL) == E_INVALIDARG, "TryOutputProps NULL");
            CHECK(tn->v->TryOutputProps(tn, 0, (IUnknown *)&hostile_com2) == E_INVALIDARG, "TryOutputProps hostile COM");
            tn->v->Release(tn);
        }

        IWMNetCfg2_t *nc = NULL;
        CHECK(IUnknown_QueryInterface(ar_unk, &kIID_IWMReaderNetworkConfig2, (void **)&nc) == S_OK && nc, "QI NetConfig2");
        if (nc) {
            WM_PORT_RANGE_t r[2] = { { 7000, 7010 }, { 8000, 8005 } }, ro[2];
            DWORD rcnt = 2;
            WM_PORT_RANGE_t badr = { 9000, 8000 };
            CHECK(nc->v->SetUDPPortRanges(nc, &badr, 1) == E_INVALIDARG, "NetCfg bad UDP range");
            CHECK(nc->v->SetUDPPortRanges(nc, r, 2) == S_OK, "NetCfg SetUDPPortRanges");
            CHECK(nc->v->GetUDPPortRanges(nc, ro, &rcnt) == S_OK && rcnt == 2 && ro[0].wPortBegin == 7000 && ro[1].wPortEnd == 8005, "NetCfg GetUDPPortRanges");
            /* Finding 4: huge cap (0x40000001 wraps 32-bit size_t*4 to 4 on i386) must fail probe with E_POINTER */
            DWORD ovf_cap = 0x40000001u;
            CHECK(nc->v->GetUDPPortRanges(nc, ro, &ovf_cap) == E_POINTER, "NetCfg GetUDPPortRanges overflow cap -> E_POINTER");

            int ps = -1; DWORD port = 0, blen = 64; WCHAR sbuf[64]; BOOL byp = FALSE, rerun = FALSE;
            CHECK(nc->v->SetProxySettings(nc, L"HTTP", 2) == S_OK, "NetCfg SetProxySettings");
            CHECK(nc->v->GetProxySettings(nc, L"http", &ps) == S_OK && ps == 2, "NetCfg GetProxySettings ci");
            CHECK(nc->v->SetProxyHostName(nc, L"http", L"proxy.local") == S_OK, "NetCfg SetProxyHost");
            CHECK(nc->v->GetProxyHostName(nc, L"HTTP", sbuf, &blen) == S_OK && !wcscmp(sbuf, L"proxy.local"), "NetCfg GetProxyHost");
            CHECK(nc->v->SetProxyPort(nc, L"http", 8080) == S_OK, "NetCfg SetProxyPort");
            CHECK(nc->v->GetProxyPort(nc, L"http", &port) == S_OK && port == 8080, "NetCfg GetProxyPort");
            CHECK(nc->v->SetProxyExceptionList(nc, L"http", L"*.local;127.0.0.1") == S_OK, "NetCfg SetProxyExceptions");
            blen = 64;
            CHECK(nc->v->GetProxyExceptionList(nc, L"http", sbuf, &blen) == S_OK && !wcscmp(sbuf, L"*.local;127.0.0.1"), "NetCfg GetProxyExceptions");
            CHECK(nc->v->SetProxyBypassForLocal(nc, L"http", TRUE) == S_OK, "NetCfg SetProxyBypass");
            CHECK(nc->v->GetProxyBypassForLocal(nc, L"http", &byp) == S_OK && byp == TRUE, "NetCfg GetProxyBypass");
            CHECK(nc->v->SetForceRerunAutoProxyDetection(nc, TRUE) == S_OK, "NetCfg SetForceRerun");
            CHECK(nc->v->GetForceRerunAutoProxyDetection(nc, &rerun) == S_OK && rerun == TRUE, "NetCfg GetForceRerun");
            CHECK(nc->v->AddLoggingUrl(nc, L"http://log.example/") == S_OK, "NetCfg AddLoggingUrl");
            DWORD lcnt = 0; blen = 64;
            CHECK(nc->v->GetLoggingUrlCount(nc, &lcnt) == S_OK && lcnt == 1, "NetCfg GetLoggingUrlCount");
            CHECK(nc->v->GetLoggingUrl(nc, 0, sbuf, &blen) == S_OK && !wcscmp(sbuf, L"http://log.example/"), "NetCfg GetLoggingUrl");
            CHECK(nc->v->ResetLoggingUrlList(nc) == S_OK, "NetCfg ResetLoggingUrlList");
            nc->v->Release(nc);
        }

        IWMReaderAdv4_t *a4 = NULL;
        CHECK(IUnknown_QueryInterface(ar_unk, &kIID_IWMReaderAdvanced4, (void **)&a4) == S_OK && a4, "QI IWMReaderAdvanced4");
        if (a4) {
            DWORD ulen = 64; WCHAR ubuf[64]; ULONGLONG z = 0;
            CHECK(a4->v->GetURL(a4, ubuf, &ulen) == kNS_E_INVALID_REQUEST, "Adv4 GetURL closed");
            CHECK(a4->v->StopNetStreaming(a4) == kNS_E_INVALID_REQUEST, "Adv4 StopNetStreaming closed");
            CHECK(a4->v->StartAtPosition(a4, 1, &z, &z, 99, 1.0f, NULL) == E_INVALIDARG, "Adv4 StartAtPosition bad fmt");
            CHECK(a4->v->SaveFileAs(a4, L"C:\\out.wmv") == kNS_E_INVALID_REQUEST, "Adv4 SaveFileAs closed");

            /* Finding 5: unprobed Open URL -> E_POINTER; SaveFileAs onto same file preserves contents */
            IWMReader_t *rdr = (IWMReader_t *)ar_unk;
            MockReaderCb rcb = { mrc_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
            CHECK(rdr->v->Open(rdr, (const WCHAR *)(ULONG_PTR)0x1, (IUnknown *)&rcb, NULL) == E_POINTER, "AsyncReader Open bad URL -> E_POINTER");

            WCHAR tmp_dir[MAX_PATH], wav_in[MAX_PATH], wav_out[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp_dir);
            swprintf(wav_in, MAX_PATH, L"%sp2_saveas_in_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
            swprintf(wav_out, MAX_PATH, L"%sp2_saveas_out_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
            DWORD orig_sz = write_tiny_wav(wav_in);
            if (orig_sz > 0 && rdr->v->Open(rdr, wav_in, (IUnknown *)&rcb, NULL) == S_OK) {
                CHECK(WaitForSingleObject(rcb.opened_ev, 5000) == WAIT_OBJECT_0, "AsyncReader WMT_OPENED");
                WCHAR got_url[MAX_PATH]; DWORD gl = MAX_PATH;
                CHECK(a4->v->GetURL(a4, got_url, &gl) == S_OK && !wcscmp(got_url, wav_in), "Adv4 GetURL open");
                CHECK(a4->v->SaveFileAs(a4, wav_in) == S_OK, "Adv4 SaveFileAs same path");
                WIN32_FILE_ATTRIBUTE_DATA fad;
                CHECK(GetFileAttributesExW(wav_in, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == orig_sz,
                      "SaveFileAs same-file preserved size (%lu vs %lu)", (unsigned long)fad.nFileSizeLow, (unsigned long)orig_sz);
                CHECK(a4->v->SaveFileAs(a4, wav_out) == S_OK, "Adv4 SaveFileAs copy path");
                CHECK(GetFileAttributesExW(wav_out, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == orig_sz,
                      "SaveFileAs copy size (%lu vs %lu)", (unsigned long)fad.nFileSizeLow, (unsigned long)orig_sz);
                rdr->v->Close(rdr);
                WaitForSingleObject(rcb.closed_ev, 5000);
            }
            CloseHandle(rcb.opened_ev);
            CloseHandle(rcb.closed_ev);
            DeleteFileW(wav_in);
            DeleteFileW(wav_out);
            a4->v->Release(a4);
        }
        CHECK(IUnknown_Release(ar_unk) == 0, "AsyncReader refcount 0");
    }

    /* 6F. IWMIndexer2::StartIndexing, IWMWriterNetworkSink::Open, IWMWriterPushSink::Connect */
    IWMIndexer_t *idx = NULL;
    CHECK(fIdx(&idx) == S_OK && idx, "WMCreateIndexer");
    if (idx) {
        WCHAR tmp_dir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        swprintf(fpath, MAX_PATH, L"%sp2_idx_%lu.wmv", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        MockStatusCb cb = { msc_vtbl, 1, 0, 0, 0, 0 };
        CHECK(idx->v->StartIndexing(idx, L"C:\\no_such_file_1440.wmv", (IUnknown *)&cb, NULL) == (HRESULT)0x80070002L, "Indexer missing file");
        CHECK(idx->v->StartIndexing(idx, fpath, (IUnknown *)&cb, NULL) == S_OK &&
              cb.got_started == 1 && cb.got_progress == 1 && cb.last_pct == 100 && cb.got_closed == 1 && cb.refs == 1,
              "Indexer StartIndexing callbacks s=%d p=%d(%lu) c=%d r=%ld",
              cb.got_started, cb.got_progress, (unsigned long)cb.last_pct, cb.got_closed, cb.refs);
        DeleteFileW(fpath);
        idx->v->Release(idx);
    }

    IWMNetSink_t *ns = NULL;
    CHECK(fNetSink(&ns) == S_OK && ns, "WMCreateWriterNetworkSink");
    if (ns) {
        DWORD port = 0, ulen = 64; WCHAR ubuf[64];
        CHECK(ns->v->Open(ns, NULL) == E_POINTER, "NetSink Open NULL");
        CHECK(ns->v->Open(ns, &port) == S_OK && port == 8080, "NetSink Open(0)->8080");
        CHECK(ns->v->GetHostURL(ns, ubuf, (DWORD *)(ULONG_PTR)0x1) == E_POINTER, "NetSink GetHostURL bad len -> E_POINTER");
        CHECK(ns->v->GetHostURL(ns, ubuf, &ulen) == S_OK && !wcscmp(ubuf, L"http://localhost:8080/"), "NetSink GetHostURL");
        CHECK(ns->v->Close(ns) == S_OK, "NetSink Close");
        ns->v->Release(ns);
    }

    IWMPushSink_t *ps = NULL;
    CHECK(fPushSink(&ps) == S_OK && ps, "WMCreateWriterPushSink");
    if (ps) {
        CHECK(ps->v->Connect(ps, NULL, NULL, FALSE) == E_INVALIDARG, "PushSink Connect NULL");
        CHECK(ps->v->Connect(ps, L"http://push.local/pub", NULL, FALSE) == S_OK, "PushSink Connect");
        CHECK(ps->v->Disconnect(ps) == S_OK, "PushSink Disconnect");
        CHECK(ps->v->EndSession(ps) == S_OK, "PushSink EndSession");
        ps->v->Release(ps);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_h264_encoder_mft();
    test_mfformat_and_evr();
    test_sample_copier();
    test_mfwriter_sink_and_mft();
    test_mftransform_dmo_and_propstore();
    test_wmvcore_all();

    MFShutdown();
    CoUninitialize();

    printf("test_p2_com_mf_wmv_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P2_COM_MF_WMV_1440 OK\n");
    return g_fail ? 1 : 0;
}
