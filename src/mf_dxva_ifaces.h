/*
 * Media Foundation extended COM interfaces (all 53 remaining P1-4 MF interfaces).
 *
 * All COM interface declarations and concrete implementations live in named namespace
 * tt_mf_ifaces (NEVER anonymous namespace) to prevent GCC -O2 IPA devirtualization hazards
 * on guest-visible COM objects.
 *
 * Every IID, base interface, vtable slot order, and struct layout is verified against
 * Wine / Windows SDK IDLs (mfidl.idl, mfobjects.idl, mfreadwrite.idl, mfmediaengine.idl, evr.idl)
 * on both x86_64 and i386.
 */
#pragma once
#include "mf.h"
#include "oleauto.h"
#include "util/com_box.h"
#include <new>
#include <stdint.h>

namespace tt_mf_ifaces {

/* ================================================================== Service & Attribute GUIDs */

TT_GUID(MF_WORKQUEUE_SERVICES_,                 0x8e37d489, 0x41e0, 0x413a, 0x90, 0x68, 0x28, 0x7c, 0x88, 0x6d, 0x8d, 0xda);
TT_GUID(MF_TOPONODE_ATTRIBUTE_EDITOR_SERVICE_,  0x65656e1a, 0x077f, 0x4472, 0x83, 0xef, 0x31, 0x6f, 0x11, 0xd5, 0x08, 0x7a);
TT_GUID(MF_LOCAL_MFT_REGISTRATION_SERVICE_,     0xddf5cf9c, 0x4506, 0x45aa, 0xab, 0xf0, 0x6d, 0x5d, 0x94, 0xdd, 0x1b, 0x4a);
TT_GUID(MF_METADATA_PROVIDER_SERVICE_,          0xdb214084, 0x58a4, 0x4d2e, 0xb8, 0x4f, 0x6f, 0x75, 0x5b, 0x2f, 0x7a, 0x0d);
TT_GUID(MF_SESSION_QUALITY_MANAGER_,            0x1e83d482, 0x1f1c, 0x4571, 0x84, 0x05, 0x88, 0xf4, 0xb2, 0x18, 0x1f, 0x73);
TT_GUID(MR_VIDEO_MIXER_SERVICE_,                0x073cd2fc, 0x6cf4, 0x40b7, 0x88, 0x59, 0xe8, 0x95, 0x52, 0xc8, 0x41, 0xf8);
TT_GUID(MF_MEDIA_ENGINE_EXTENSION_,             0x3109fd46, 0x060d, 0x4b62, 0x8d, 0xcf, 0xfa, 0xff, 0x81, 0x13, 0x18, 0xd2);
TT_GUID(MF_MEDIA_ENGINE_CALLBACK_,              0xc60381b8, 0x83a4, 0x41f8, 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9);
TT_GUID(IID_IMFMediaTimeRange_,                 0xdb71a2fc, 0x078a, 0x414e, 0x9d, 0xf9, 0x8c, 0x25, 0x31, 0xb0, 0xaa, 0x6c);

/* ================================================================== All 53 Interface IIDs */

/* Work queues, topology, realtime & local MFT (9) */
TT_GUID(IID_IMFWorkQueueServices,               0x35fe1bb8, 0xa3a9, 0x40fe, 0xbb, 0xec, 0xeb, 0x56, 0x9c, 0x9c, 0xcc, 0xa3);
TT_GUID(IID_IMFWorkQueueServicesEx,             0x96bf961b, 0x40fe, 0x42f1, 0xba, 0x9d, 0x32, 0x02, 0x38, 0xb4, 0x97, 0x00);
TT_GUID(IID_IMFTopologyNodeAttributeEditor,     0x676aa6dd, 0x238a, 0x410d, 0xbb, 0x99, 0x65, 0x66, 0x8d, 0x01, 0x60, 0x5a);
TT_GUID(IID_IMFTopologyServiceLookup,           0xfa993889, 0x4383, 0x415a, 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7);
TT_GUID(IID_IMFMediaSourceTopologyProvider,     0x0e1d6009, 0xc9f3, 0x442d, 0x8c, 0x51, 0xa4, 0x2d, 0x2d, 0x49, 0x45, 0x2f);
TT_GUID(IID_IMFRealTimeClient,                  0x2347d60b, 0x3fb5, 0x480c, 0x88, 0x03, 0x8d, 0xf3, 0xad, 0xcd, 0x3e, 0xf0);
TT_GUID(IID_IMFRealTimeClientEx,                0x03910848, 0xab16, 0x4611, 0xb1, 0x00, 0x17, 0xb8, 0x8a, 0xe2, 0xf2, 0x48);
TT_GUID(IID_IMFLocalMFTRegistration,            0x149c4d73, 0xb4be, 0x4f8d, 0x8b, 0x87, 0x07, 0x9e, 0x92, 0x6b, 0x6a, 0xdd);
TT_GUID(IID_IMFRemoteAsyncCallback,             0xa27003d0, 0x2354, 0x4f2a, 0x8d, 0x6a, 0xab, 0x7c, 0xff, 0x15, 0x43, 0x7e);

/* Timed Text (10) */
TT_GUID(IID_IMFTimedText,                       0x1f2a94c9, 0xa3df, 0x430d, 0x9d, 0x0f, 0xac, 0xd8, 0x5d, 0xdc, 0x29, 0xaf);
TT_GUID(IID_IMFTimedTextStyle,                  0x09b2455d, 0xb834, 0x4f01, 0xa3, 0x47, 0x90, 0x52, 0xe2, 0x1c, 0x45, 0x0e);
TT_GUID(IID_IMFTimedTextTrack,                  0x8822c32d, 0x654e, 0x4233, 0xbf, 0x21, 0xd7, 0xf2, 0xe6, 0x7d, 0x30, 0xd4);
TT_GUID(IID_IMFTimedTextTrackList,              0x23ff334c, 0x442c, 0x445f, 0xbc, 0xcc, 0xed, 0xc4, 0x38, 0xaa, 0x11, 0xe2);
TT_GUID(IID_IMFTimedTextRegion,                 0xc8d22afc, 0xbc47, 0x4bdf, 0x9b, 0x04, 0x78, 0x7e, 0x49, 0xce, 0x3f, 0x58);
TT_GUID(IID_IMFTimedTextCue,                    0x1e560447, 0x9a2b, 0x43e1, 0xa9, 0x4c, 0xb0, 0xaa, 0xab, 0xfb, 0xfb, 0xc9);
TT_GUID(IID_IMFTimedTextCueList,                0xad128745, 0x211b, 0x40a0, 0x99, 0x81, 0xfe, 0x65, 0xf1, 0x66, 0xd0, 0xfd);
TT_GUID(IID_IMFTimedTextNotify,                 0xdf6b87b6, 0xce12, 0x45db, 0xab, 0xa7, 0x43, 0x2f, 0xe0, 0x54, 0xe5, 0x7d);
TT_GUID(IID_IMFTimedTextFormattedText,          0xe13af3c1, 0x4d47, 0x4354, 0xb1, 0xf5, 0xe8, 0x3a, 0xe0, 0xec, 0xae, 0x60);
TT_GUID(IID_IMFTimedTextBinary,                 0x4ae3a412, 0x0545, 0x43c4, 0xbf, 0x6f, 0x6b, 0x97, 0xa5, 0xc6, 0xc4, 0x32);

/* MSE & EME (9) */
TT_GUID(IID_IMFMediaSourceExtension,            0xe467b94e, 0xa713, 0x4562, 0xa8, 0x02, 0x81, 0x6a, 0x42, 0xe9, 0x00, 0x8a);
TT_GUID(IID_IMFMediaSourceExtensionNotify,      0xa7901327, 0x05dd, 0x4469, 0xa7, 0xb7, 0x0e, 0x01, 0x97, 0x9e, 0x36, 0x1d);
TT_GUID(IID_IMFSourceBuffer,                    0xe2cd3a4b, 0xaf25, 0x4d3d, 0x91, 0x10, 0xda, 0x0e, 0x6f, 0x8e, 0xe8, 0x77);
TT_GUID(IID_IMFSourceBufferList,                0x249981f8, 0x8325, 0x41f3, 0xb8, 0x0c, 0x3b, 0x9e, 0x3a, 0xad, 0x0c, 0xbe);
TT_GUID(IID_IMFSourceBufferNotify,              0x87e47623, 0x2ceb, 0x45d6, 0x9b, 0x88, 0xd8, 0x52, 0x0c, 0x4d, 0xcb, 0xbc);
TT_GUID(IID_IMFMediaKeys,                       0x5cb31c05, 0x61ff, 0x418f, 0xaf, 0xda, 0xca, 0xaf, 0x41, 0x42, 0x1a, 0x38);
TT_GUID(IID_IMFMediaKeySession,                 0x24fa67d5, 0xd1d0, 0x4dc5, 0x99, 0x5c, 0xc0, 0xef, 0xdc, 0x19, 0x1f, 0xb5);
TT_GUID(IID_IMFMediaKeySessionNotify,           0x6a0083f9, 0x8947, 0x4c1d, 0x9c, 0xe0, 0xcd, 0xee, 0x22, 0xb2, 0x31, 0x35);
TT_GUID(IID_IMFCdmSuspendNotify,                0x7a5645d2, 0x43bd, 0x47fd, 0x87, 0xb7, 0xdc, 0xd2, 0x4c, 0xc7, 0xd6, 0x92);

/* MediaEngine / SourceReader / Source / ByteStream / Sink / VideoProc / Quality / Metadata / Clock / AllocNotify (25) */
TT_GUID(IID_IMFMediaEngineClassFactory2,        0x09083cef, 0x867f, 0x4bf6, 0x87, 0x76, 0xde, 0xe3, 0xa7, 0xb4, 0x2f, 0xca);
TT_GUID(IID_IMFMediaEngineExtension,            0x2f69d622, 0x20b5, 0x41e9, 0xaf, 0xdf, 0x89, 0xce, 0xd1, 0xdd, 0xa0, 0x4e);
TT_GUID(IID_IMFMediaEngineSrcElements,          0x7a5e5354, 0xb114, 0x4c72, 0xb9, 0x91, 0x31, 0x31, 0xd7, 0x50, 0x32, 0xea);
TT_GUID(IID_IMFMediaEngineAudioEndpointId,      0x7a3bac98, 0x0e76, 0x49fb, 0x8c, 0x20, 0x8a, 0x86, 0xfd, 0x98, 0xea, 0xf2);
TT_GUID(IID_IMFSourceReaderEx,                  0x7b981cf0, 0x560e, 0x4116, 0x98, 0x75, 0xb0, 0x99, 0x89, 0x5f, 0x23, 0xd7);
TT_GUID(IID_IMFSourceReaderCallback2,           0xcf839fe6, 0x8c2a, 0x4dd2, 0xb6, 0xea, 0xc2, 0x2d, 0x69, 0x61, 0xaf, 0x05);
TT_GUID(IID_IMFMediaSourceEx,                   0x3c9b2eb9, 0x86d5, 0x4514, 0xa3, 0x94, 0xf5, 0x66, 0x64, 0xf9, 0xf0, 0xd8);
TT_GUID(IID_IMFByteStreamBuffering,             0x6d66d782, 0x1d4f, 0x4db7, 0x8c, 0x63, 0xcb, 0x8c, 0x77, 0xf1, 0xef, 0x5e);
TT_GUID(IID_IMFByteStreamTimeSeek,              0x64976bfa, 0xfb61, 0x4041, 0x90, 0x69, 0x8c, 0x9a, 0x5f, 0x65, 0x9b, 0xeb);
TT_GUID(IID_IMFByteStreamCacheControl,          0xf5042ea4, 0x7a96, 0x4a75, 0xaa, 0x7b, 0x2b, 0xe1, 0xef, 0x7f, 0x88, 0xd5);
TT_GUID(IID_IMFSampleOutputStream,              0x8feed468, 0x6f7e, 0x440d, 0x86, 0x9a, 0x49, 0xbd, 0xd2, 0x83, 0xad, 0x0d);
TT_GUID(IID_IMFMediaSinkPreroll,                0x5dfd4b2a, 0x7674, 0x4110, 0xa4, 0xe6, 0x8a, 0x68, 0xfd, 0x5f, 0x36, 0x88);
TT_GUID(IID_IMFStreamingSinkConfig,             0x9db7aa41, 0x3cc5, 0x40d4, 0x85, 0x09, 0x55, 0x58, 0x04, 0xad, 0x34, 0xcc);
TT_GUID(IID_IMFMetadata,                        0xf88cfb8c, 0xef16, 0x4991, 0xb4, 0x50, 0xcb, 0x8c, 0x69, 0xe5, 0x17, 0x04);
TT_GUID(IID_IMFMetadataProvider,                0x56181d2d, 0xe221, 0x4adb, 0xb1, 0xc8, 0x3c, 0xee, 0x6a, 0x53, 0xf7, 0x6f);
TT_GUID(IID_IMFAudioPolicy,                     0xa0638c2b, 0x6465, 0x4395, 0x9a, 0xe7, 0xa3, 0x21, 0xa9, 0xfd, 0x28, 0x56);
TT_GUID(IID_IMFVideoProcessorControl,           0xa3f675d5, 0x6119, 0x4f7f, 0xa1, 0x00, 0x1d, 0x8b, 0x28, 0x0f, 0x0e, 0xfb);
TT_GUID(IID_IMFVideoProcessorControl2,          0xbde633d3, 0xe1dc, 0x4a7f, 0xa6, 0x93, 0xbb, 0xae, 0x39, 0x9c, 0x4a, 0x20);
TT_GUID(IID_IMFVideoProcessorControl3,          0x2424b3f2, 0xeb23, 0x40f1, 0x91, 0xaa, 0x74, 0xbd, 0xde, 0xea, 0x08, 0x83);
TT_GUID(IID_IMFQualityAdvise,                   0xec15e2e9, 0xe36b, 0x4f7c, 0x87, 0x58, 0x77, 0xd4, 0x52, 0xef, 0x4c, 0xe7);
TT_GUID(IID_IMFQualityAdvise2,                  0xf3706f0d, 0x8ea2, 0x4886, 0x80, 0x00, 0x71, 0x55, 0xe9, 0xec, 0x2e, 0xae);
TT_GUID(IID_IMFQualityAdviseLimits,             0xdfcd8e4d, 0x30b5, 0x4567, 0xac, 0xaa, 0x8e, 0xb5, 0xb7, 0x85, 0x3d, 0xc9);
TT_GUID(IID_IMFClockConsumer,                   0x6ef2a662, 0x47c0, 0x4666, 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c);
TT_GUID(IID_IMFVideoSampleAllocatorNotify,      0xa792cdbe, 0xc374, 0x4e89, 0x83, 0x35, 0x27, 0x8e, 0x7b, 0x99, 0x56, 0xa4);
TT_GUID(IID_IMFVideoSampleAllocatorNotifyEx,    0x3978aa1a, 0x6d5b, 0x4b7f, 0xa3, 0x40, 0x90, 0x89, 0x91, 0x89, 0xae, 0x34);

/* ================================================================== SDK Struct Layouts */

struct MFARGB_ { BYTE rgbBlue, rgbGreen, rgbRed, rgbAlpha; };
static_assert(sizeof(MFARGB_) == 4, "MFARGB layout");

struct alignas(8) MFTOPONODE_ATTRIBUTE_UPDATE_ {
    alignas(8) ULONGLONG NodeId;
    GUID guidAttributeKey;
    DWORD attrType;
    union alignas(8) {
        UINT32 u32;
        ULONGLONG u64;
        double d;
    };
};
static_assert(sizeof(MFTOPONODE_ATTRIBUTE_UPDATE_) == 40, "MFTOPONODE_ATTRIBUTE_UPDATE layout");

struct MFT_REGISTER_TYPE_INFO_ { GUID guidMajorType, guidSubtype; };
struct MFT_REGISTRATION_INFO_ {
    GUID clsid;
    GUID guidCategory;
    UINT32 uiFlags;
    const WCHAR *pszName;
    DWORD cInTypes;
    MFT_REGISTER_TYPE_INFO_ *pInTypes;
    DWORD cOutTypes;
    MFT_REGISTER_TYPE_INFO_ *pOutTypes;
};
static_assert(sizeof(MFT_REGISTRATION_INFO_) == (TT_64 ? 80 : 56), "MFT_REGISTRATION_INFO layout");

struct MF_LEAKY_BUCKET_PAIR_ { DWORD dwBitrate, msBufferWindow; };
struct alignas(8) MFBYTESTREAM_BUFFERING_PARAMS_ {
    alignas(8) QWORD cbTotalFileSize;
    alignas(8) QWORD cbPlayableDataSize;
    MF_LEAKY_BUCKET_PAIR_ *prgBuckets;
    DWORD cBuckets;
    alignas(8) QWORD qwNetBufferingTime;
    alignas(8) QWORD qwExtraBufferingTimeDuringSeek;
    alignas(8) QWORD qwPlayDuration;
    float dRate;
};
static_assert(sizeof(MFBYTESTREAM_BUFFERING_PARAMS_) == (TT_64 ? 64 : 56), "MFBYTESTREAM_BUFFERING_PARAMS layout");

/* ================================================================== COM Interface Vtables */

struct IMFMediaTimeRange_ : tt::IUnknown {
    virtual DWORD WINAPI GetLength() = 0;
    virtual HRESULT WINAPI GetStart(DWORD i, double *start) = 0;
    virtual HRESULT WINAPI GetEnd(DWORD i, double *end) = 0;
    virtual BOOL WINAPI ContainsTime(double t) = 0;
    virtual HRESULT WINAPI AddRange(double start, double end) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};

/* --- Work Queues, Topology, RealTime & MFT Registration --- */

struct IMFWorkQueueServices_ : tt::IUnknown {
    virtual HRESULT WINAPI BeginRegisterTopologyWorkQueuesWithMMCSS(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndRegisterTopologyWorkQueuesWithMMCSS(IMFAsyncResult_ *result) = 0;
    virtual HRESULT WINAPI BeginUnregisterTopologyWorkQueuesWithMMCSS(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndUnregisterTopologyWorkQueuesWithMMCSS(IMFAsyncResult_ *result) = 0;
    virtual HRESULT WINAPI GetTopologyWorkQueueMMCSSClass(DWORD queue, WCHAR *classname, DWORD *classname_len) = 0;
    virtual HRESULT WINAPI GetTopologyWorkQueueMMCSSTaskId(DWORD queue, DWORD *taskid) = 0;
    virtual HRESULT WINAPI BeginRegisterPlatformWorkQueueWithMMCSS(DWORD platform_queue, const WCHAR *classname, DWORD taskid,
                                                                   IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndRegisterPlatformWorkQueueWithMMCSS(IMFAsyncResult_ *result, DWORD *taskid) = 0;
    virtual HRESULT WINAPI BeginUnregisterPlatformWorkQueueWithMMCSS(DWORD platform_queue, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndUnregisterPlatformWorkQueueWithMMCSS(IMFAsyncResult_ *result) = 0;
    virtual HRESULT WINAPI GetPlaftormWorkQueueMMCSSClass(DWORD platform_queue, WCHAR *classname, DWORD *classname_len) = 0;
    virtual HRESULT WINAPI GetPlatformWorkQueueMMCSSTaskId(DWORD platform_queue, DWORD *taskid) = 0;
};

struct IMFWorkQueueServicesEx_ : IMFWorkQueueServices_ {
    virtual HRESULT WINAPI GetTopologyWorkQueueMMCSSPriority(DWORD queueid, LONG *priority) = 0;
    virtual HRESULT WINAPI BeginRegisterPlatformWorkQueueWithMMCSSEx(DWORD platform_queue, const WCHAR *classname,
                                                                     DWORD taskid, LONG priority,
                                                                     IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI GetPlatformWorkQueueMMCSSPriority(DWORD platform_queue, LONG *priority) = 0;
};

struct IMFTopologyNodeAttributeEditor_ : tt::IUnknown {
    virtual HRESULT WINAPI UpdateNodeAttributes(ULONGLONG id, DWORD count, MFTOPONODE_ATTRIBUTE_UPDATE_ *attr_updates) = 0;
};

struct IMFTopologyServiceLookup_ : tt::IUnknown {
    virtual HRESULT WINAPI LookupService(DWORD lookup_type, DWORD index, const GUID &service, const GUID &riid,
                                         void **objects, DWORD *num_objects) = 0;
};

struct IMFMediaSourceTopologyProvider_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMediaSourceTopology(IMFPresentationDescriptor_ *pd, IMFTopology_ **topology) = 0;
};

struct IMFRealTimeClient_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterThreads(DWORD task_index, const WCHAR *classname) = 0;
    virtual HRESULT WINAPI UnregisterThreads() = 0;
    virtual HRESULT WINAPI SetWorkQueue(DWORD queue_id) = 0;
};

struct IMFRealTimeClientEx_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterThreadsEx(DWORD *task_index, const WCHAR *classname, LONG basepriority) = 0;
    virtual HRESULT WINAPI UnregisterThreads() = 0;
    virtual HRESULT WINAPI SetWorkQueueEx(DWORD mtqueue_id, LONG base_priority) = 0;
};

struct IMFLocalMFTRegistration_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterMFTs(MFT_REGISTRATION_INFO_ *info, DWORD count) = 0;
};

struct IMFRemoteAsyncCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(HRESULT hr, tt::IUnknown *pRemoteResult) = 0;
};

/* --- Timed Text --- */

struct IMFTimedTextBinary_ : tt::IUnknown {
    virtual HRESULT WINAPI GetData(const BYTE **data, DWORD *length) = 0;
};

struct IMFTimedTextStyle_ : tt::IUnknown {
    virtual HRESULT WINAPI GetName(WCHAR **name) = 0;
    virtual BOOL WINAPI IsExternal() = 0;
    virtual HRESULT WINAPI GetFontFamily(WCHAR **family) = 0;
    virtual HRESULT WINAPI GetFontSize(double *size, DWORD *unit_type) = 0;
    virtual HRESULT WINAPI GetColor(MFARGB_ *color) = 0;
    virtual HRESULT WINAPI GetBackgroundColor(MFARGB_ *color) = 0;
    virtual HRESULT WINAPI GetShowBackgroundAlways(BOOL *value) = 0;
    virtual HRESULT WINAPI GetFontStyle(DWORD *style) = 0;
    virtual HRESULT WINAPI GetBold(BOOL *bold) = 0;
    virtual HRESULT WINAPI GetRightToLeft(BOOL *rtl) = 0;
    virtual HRESULT WINAPI GetTextAlignment(DWORD *alignment) = 0;
    virtual HRESULT WINAPI GetTextDecoration(DWORD *value) = 0;
    virtual HRESULT WINAPI GetTextOutline(MFARGB_ *color, double *thickness, double *blur_radius, DWORD *unit_type) = 0;
};

struct IMFTimedTextRegion_ : tt::IUnknown {
    virtual HRESULT WINAPI GetName(WCHAR **name) = 0;
    virtual HRESULT WINAPI GetPosition(double *x, double *y, DWORD *unit_type) = 0;
    virtual HRESULT WINAPI GetExtent(double *width, double *height, DWORD *unit_type) = 0;
    virtual HRESULT WINAPI GetBackgroundColor(MFARGB_ *color) = 0;
    virtual HRESULT WINAPI GetWritingMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI GetDisplayAlignment(DWORD *alignment) = 0;
    virtual HRESULT WINAPI GetLineHeight(double *height, DWORD *unit_type) = 0;
    virtual HRESULT WINAPI GetClipOverflow(BOOL *clip) = 0;
    virtual HRESULT WINAPI GetPadding(double *before, double *start, double *after, double *end, DWORD *unit_type) = 0;
    virtual HRESULT WINAPI GetWrap(BOOL *wrap) = 0;
    virtual HRESULT WINAPI GetZIndex(int32_t *index) = 0;
    virtual HRESULT WINAPI GetScrollMode(DWORD *mode) = 0;
};

struct IMFTimedTextFormattedText_ : tt::IUnknown {
    virtual HRESULT WINAPI GetText(WCHAR **text) = 0;
    virtual DWORD WINAPI GetSubformattingCount() = 0;
    virtual HRESULT WINAPI GetSubformatting(DWORD index, DWORD *first_char, DWORD *length, IMFTimedTextStyle_ **style) = 0;
};

struct IMFTimedTextCue_ : tt::IUnknown {
    virtual DWORD WINAPI GetId() = 0;
    virtual HRESULT WINAPI GetOriginalId(WCHAR **id) = 0;
    virtual DWORD WINAPI GetCueKind() = 0;
    virtual double WINAPI GetStartTime() = 0;
    virtual double WINAPI GetDuration() = 0;
    virtual DWORD WINAPI GetTrackId() = 0;
    virtual HRESULT WINAPI GetData(IMFTimedTextBinary_ **data) = 0;
    virtual HRESULT WINAPI GetRegion(IMFTimedTextRegion_ **region) = 0;
    virtual HRESULT WINAPI GetStyle(IMFTimedTextStyle_ **style) = 0;
    virtual DWORD WINAPI GetLineCount() = 0;
    virtual HRESULT WINAPI GetLine(DWORD index, IMFTimedTextFormattedText_ **line) = 0;
};

struct IMFTimedTextCueList_ : tt::IUnknown {
    virtual DWORD WINAPI GetLength() = 0;
    virtual HRESULT WINAPI GetCueByIndex(DWORD index, IMFTimedTextCue_ **cue) = 0;
    virtual HRESULT WINAPI GetCueById(DWORD id, IMFTimedTextCue_ **cue) = 0;
    virtual HRESULT WINAPI GetCueByOriginalId(const WCHAR *id, IMFTimedTextCue_ **cue) = 0;
    virtual HRESULT WINAPI AddTextCue(double start, double duration, const WCHAR *text, IMFTimedTextCue_ **cue) = 0;
    virtual HRESULT WINAPI AddDataCue(double start, double duration, const BYTE *data, DWORD data_size, IMFTimedTextCue_ **cue) = 0;
    virtual HRESULT WINAPI RemoveCue(IMFTimedTextCue_ *cue) = 0;
};

struct IMFTimedTextTrack_ : tt::IUnknown {
    virtual DWORD WINAPI GetId() = 0;
    virtual HRESULT WINAPI GetLabel(WCHAR **label) = 0;
    virtual HRESULT WINAPI SetLabel(const WCHAR *label) = 0;
    virtual HRESULT WINAPI GetLanguage(WCHAR **language) = 0;
    virtual DWORD WINAPI GetTrackKind() = 0;
    virtual BOOL WINAPI IsInBand() = 0;
    virtual HRESULT WINAPI GetInBandMetadataTrackDispatchType(WCHAR **dispatch_type) = 0;
    virtual BOOL WINAPI IsActive() = 0;
    virtual DWORD WINAPI GetErrorCode() = 0;
    virtual HRESULT WINAPI GetExtendedErrorCode() = 0;
    virtual HRESULT WINAPI GetDataFormat(GUID *format) = 0;
    virtual DWORD WINAPI GetReadyState() = 0;
    virtual HRESULT WINAPI GetCueList(IMFTimedTextCueList_ **cues) = 0;
};

struct IMFTimedTextTrackList_ : tt::IUnknown {
    virtual DWORD WINAPI GetLength() = 0;
    virtual HRESULT WINAPI GetTrack(DWORD index, IMFTimedTextTrack_ **track) = 0;
    virtual HRESULT WINAPI GetTrackById(DWORD id, IMFTimedTextTrack_ **track) = 0;
};

struct IMFTimedTextNotify_ : tt::IUnknown {
    virtual void WINAPI TrackAdded(DWORD id) = 0;
    virtual void WINAPI TrackRemoved(DWORD id) = 0;
    virtual void WINAPI TrackSelected(DWORD id, BOOL selected) = 0;
    virtual void WINAPI TrackReadyStateChanged(DWORD id) = 0;
    virtual void WINAPI Error(DWORD code, HRESULT extended_code, DWORD id) = 0;
    virtual void WINAPI Cue(DWORD event, double time, IMFTimedTextCue_ *cue) = 0;
    virtual void WINAPI Reset() = 0;
};

struct IMFTimedText_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterNotifications(IMFTimedTextNotify_ *notify) = 0;
    virtual HRESULT WINAPI SelectTrack(DWORD id, BOOL selected) = 0;
    virtual HRESULT WINAPI AddDataSource(IMFByteStream_ *stream, const WCHAR *label, const WCHAR *language,
                                         DWORD kind, BOOL is_default, DWORD *id) = 0;
    virtual HRESULT WINAPI AddDataSourceFromUrl(const WCHAR *url, const WCHAR *label, const WCHAR *language,
                                                DWORD kind, BOOL is_default, DWORD *id) = 0;
    virtual HRESULT WINAPI AddTrack(const WCHAR *label, const WCHAR *language, DWORD kind, IMFTimedTextTrack_ **track) = 0;
    virtual HRESULT WINAPI RemoveTrack(IMFTimedTextTrack_ *track) = 0;
    virtual HRESULT WINAPI GetCueTimeOffset(double *offset) = 0;
    virtual HRESULT WINAPI SetCueTimeOffset(double offset) = 0;
    virtual HRESULT WINAPI GetTracks(IMFTimedTextTrackList_ **tracks) = 0;
    virtual HRESULT WINAPI GetActiveTracks(IMFTimedTextTrackList_ **tracks) = 0;
    virtual HRESULT WINAPI GetTextTracks(IMFTimedTextTrackList_ **tracks) = 0;
    virtual HRESULT WINAPI GetMetadataTracks(IMFTimedTextTrackList_ **tracks) = 0;
    virtual HRESULT WINAPI SetInBandEnabled(BOOL enabled) = 0;
    virtual BOOL WINAPI IsInBandEnabled() = 0;
};

/* --- MSE & EME --- */

struct IMFSourceBufferNotify_ : tt::IUnknown {
    virtual void WINAPI OnUpdateStart() = 0;
    virtual void WINAPI OnAbort() = 0;
    virtual void WINAPI OnError(HRESULT hr) = 0;
    virtual void WINAPI OnUpdate() = 0;
    virtual void WINAPI OnUpdateEnd() = 0;
};

struct IMFSourceBuffer_ : tt::IUnknown {
    virtual BOOL WINAPI GetUpdating() = 0;
    virtual HRESULT WINAPI GetBuffered(IMFMediaTimeRange_ **buffered) = 0;
    virtual double WINAPI GetTimeStampOffset() = 0;
    virtual HRESULT WINAPI SetTimeStampOffset(double offset) = 0;
    virtual double WINAPI GetAppendWindowStart() = 0;
    virtual HRESULT WINAPI SetAppendWindowStart(double time) = 0;
    virtual double WINAPI GetAppendWindowEnd() = 0;
    virtual HRESULT WINAPI SetAppendWindowEnd(double time) = 0;
    virtual HRESULT WINAPI Append(const BYTE *data, DWORD len) = 0;
    virtual HRESULT WINAPI AppendByteStream(IMFByteStream_ *stream, ULONGLONG *max_len) = 0;
    virtual HRESULT WINAPI Abort() = 0;
    virtual HRESULT WINAPI Remove(double start, double end) = 0;
};

struct IMFSourceBufferList_ : tt::IUnknown {
    virtual DWORD WINAPI GetLength() = 0;
    virtual IMFSourceBuffer_ *WINAPI GetSourceBuffer(DWORD index) = 0;
};

struct IMFMediaSourceExtensionNotify_ : tt::IUnknown {
    virtual void WINAPI OnSourceOpen() = 0;
    virtual void WINAPI OnSourceEnded() = 0;
    virtual void WINAPI OnSourceClose() = 0;
};

struct IMFMediaSourceExtension_ : tt::IUnknown {
    virtual IMFSourceBufferList_ *WINAPI GetSourceBuffers() = 0;
    virtual IMFSourceBufferList_ *WINAPI GetActiveSourceBuffers() = 0;
    virtual DWORD WINAPI GetReadyState() = 0;
    virtual double WINAPI GetDuration() = 0;
    virtual HRESULT WINAPI SetDuration(double duration) = 0;
    virtual HRESULT WINAPI AddSourceBuffer(BSTR type, IMFSourceBufferNotify_ *notify, IMFSourceBuffer_ **source_buffer) = 0;
    virtual HRESULT WINAPI RemoveSourceBuffer(IMFSourceBuffer_ *source_buffer) = 0;
    virtual HRESULT WINAPI SetEndOfStream(DWORD error) = 0;
    virtual BOOL WINAPI IsTypeSupported(BSTR type) = 0;
    virtual IMFSourceBuffer_ *WINAPI GetSourceBuffer(DWORD stream_index) = 0;
};

struct IMFCdmSuspendNotify_ : tt::IUnknown {
    virtual HRESULT WINAPI Begin() = 0;
    virtual HRESULT WINAPI End() = 0;
};

struct IMFMediaKeySessionNotify_ : tt::IUnknown {
    virtual void WINAPI KeyMessage(BSTR destination_url, const BYTE *message, DWORD message_len) = 0;
    virtual void WINAPI KeyAdded() = 0;
    virtual void WINAPI KeyError(USHORT code, DWORD system_code) = 0;
};

struct IMFMediaKeySession_ : tt::IUnknown {
    virtual HRESULT WINAPI GetError(USHORT *code, DWORD *system_code) = 0;
    virtual HRESULT WINAPI get_KeySystem(BSTR *key_system) = 0;
    virtual HRESULT WINAPI get_SessionId(BSTR *session_id) = 0;
    virtual HRESULT WINAPI Update(const BYTE *key, DWORD key_len) = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct IMFMediaKeys_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateSession(BSTR mime_type, const BYTE *init_data, DWORD init_data_len,
                                         const BYTE *custom_data, DWORD custom_data_len,
                                         IMFMediaKeySessionNotify_ *notify, IMFMediaKeySession_ **session) = 0;
    virtual HRESULT WINAPI get_KeySystem(BSTR *key_system) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
    virtual HRESULT WINAPI GetSuspendNotify(IMFCdmSuspendNotify_ **notify) = 0;
};

/* --- MediaEngine / SourceReader / MediaSource / ByteStream / Sink / VideoProc / Quality / Metadata / Clock / AllocNotify --- */

struct IMFMediaEngineClassFactory2_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateMediaKeys2(BSTR key_system, BSTR default_cdm_store_path,
                                            BSTR inprivate_cdm_store_path, IMFMediaKeys_ **keys) = 0;
};

struct IMFMediaEngineExtension_ : tt::IUnknown {
    virtual HRESULT WINAPI CanPlayType(BOOL audio_only, BSTR mime_type, DWORD *answer) = 0;
    virtual HRESULT WINAPI BeginCreateObject(BSTR url, IMFByteStream_ *bytestream, DWORD type,
                                             tt::IUnknown **cancel_cookie, IMFAsyncCallback_ *callback, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI CancelObjectCreation(tt::IUnknown *cancel_cookie) = 0;
    virtual HRESULT WINAPI EndCreateObject(IMFAsyncResult_ *result, tt::IUnknown **object) = 0;
};

struct IMFMediaEngineSrcElements_ : tt::IUnknown {
    virtual DWORD WINAPI GetLength() = 0;
    virtual HRESULT WINAPI GetURL(DWORD index, BSTR *url) = 0;
    virtual HRESULT WINAPI GetType(DWORD index, BSTR *type) = 0;
    virtual HRESULT WINAPI GetMedia(DWORD index, BSTR *media) = 0;
    virtual HRESULT WINAPI AddElement(BSTR url, BSTR type, BSTR media) = 0;
    virtual HRESULT WINAPI RemoveAllElements() = 0;
};

struct IMFMediaEngineAudioEndpointId_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAudioEndpointId(const WCHAR *id) = 0;
    virtual HRESULT WINAPI GetAudioEndpointId(WCHAR **id) = 0;
};

struct IMFSourceReaderEx_ : IMFSourceReader_ {
    virtual HRESULT WINAPI SetNativeMediaType(DWORD stream_index, IMFMediaType_ *media_type, DWORD *stream_flags) = 0;
    virtual HRESULT WINAPI AddTransformForStream(DWORD stream_index, tt::IUnknown *transform) = 0;
    virtual HRESULT WINAPI RemoveAllTransformsForStream(DWORD stream_index) = 0;
    virtual HRESULT WINAPI GetTransformForStream(DWORD stream_index, DWORD transform_index, GUID *category, IMFTransform_ **transform) = 0;
};

struct IMFSourceReaderCallback2_ : IMFSourceReaderCallback_ {
    virtual HRESULT WINAPI OnTransformChange() = 0;
    virtual HRESULT WINAPI OnStreamError(DWORD stream_index, HRESULT status) = 0;
};

struct IMFMediaSourceEx_ : IMFMediaSource_ {
    virtual HRESULT WINAPI GetSourceAttributes(IMFAttributes_ **attributes) = 0;
    virtual HRESULT WINAPI GetStreamAttributes(DWORD streamid, IMFAttributes_ **attributes) = 0;
    virtual HRESULT WINAPI SetD3DManager(tt::IUnknown *manager) = 0;
};

struct IMFByteStreamBuffering_ : tt::IUnknown {
    virtual HRESULT WINAPI SetBufferingParams(MFBYTESTREAM_BUFFERING_PARAMS_ *params) = 0;
    virtual HRESULT WINAPI EnableBuffering(BOOL enable) = 0;
    virtual HRESULT WINAPI StopBuffering() = 0;
};

struct IMFByteStreamTimeSeek_ : tt::IUnknown {
    virtual HRESULT WINAPI IsTimeSeekSupported(BOOL *is_supported) = 0;
    virtual HRESULT WINAPI TimeSeek(QWORD position) = 0;
    virtual HRESULT WINAPI GetTimeSeekResult(QWORD *start_time, QWORD *stop_time, QWORD *duration) = 0;
};

struct IMFByteStreamCacheControl_ : tt::IUnknown {
    virtual HRESULT WINAPI StopBackgroundTransfer() = 0;
};

struct IMFSampleOutputStream_ : tt::IUnknown {
    virtual HRESULT WINAPI BeginWriteSample(IMFSample_ *sample, IMFAsyncCallback_ *callback, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndWriteSample(IMFAsyncResult_ *result) = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct IMFMediaSinkPreroll_ : tt::IUnknown {
    virtual HRESULT WINAPI NotifyPreroll(LONGLONG start_time) = 0;
};

struct IMFStreamingSinkConfig_ : tt::IUnknown {
    virtual HRESULT WINAPI StartStreaming(BOOL is_byte_offset, QWORD seek_offset) = 0;
};

struct IMFMetadata_ : tt::IUnknown {
    virtual HRESULT WINAPI SetLanguage(const WCHAR *lang) = 0;
    virtual HRESULT WINAPI GetLanguage(WCHAR **lang) = 0;
    virtual HRESULT WINAPI GetAllLanguages(PROPVARIANT *languages) = 0;
    virtual HRESULT WINAPI SetProperty(const WCHAR *name, const PROPVARIANT *values) = 0;
    virtual HRESULT WINAPI GetProperty(const WCHAR *name, PROPVARIANT *values) = 0;
    virtual HRESULT WINAPI DeleteProperty(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetAllPropertyNames(PROPVARIANT *names) = 0;
};

struct IMFMetadataProvider_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMFMetadata(IMFPresentationDescriptor_ *descriptor, DWORD identifier, DWORD flags, IMFMetadata_ **metadata) = 0;
};

struct IMFAudioPolicy_ : tt::IUnknown {
    virtual HRESULT WINAPI SetGroupingParam(const GUID &param) = 0;
    virtual HRESULT WINAPI GetGroupingParam(GUID *param) = 0;
    virtual HRESULT WINAPI SetDisplayName(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetDisplayName(WCHAR **name) = 0;
    virtual HRESULT WINAPI SetIconPath(const WCHAR *path) = 0;
    virtual HRESULT WINAPI GetIconPath(WCHAR **path) = 0;
};

struct IMFVideoProcessorControl_ : tt::IUnknown {
    virtual HRESULT WINAPI SetBorderColor(MFARGB_ *color) = 0;
    virtual HRESULT WINAPI SetSourceRectangle(RECT *rect) = 0;
    virtual HRESULT WINAPI SetDestinationRectangle(RECT *rect) = 0;
    virtual HRESULT WINAPI SetMirror(DWORD mirror) = 0;
    virtual HRESULT WINAPI SetRotation(DWORD rotation) = 0;
    virtual HRESULT WINAPI SetConstrictionSize(SIZE *size) = 0;
};

struct IMFVideoProcessorControl2_ : IMFVideoProcessorControl_ {
    virtual HRESULT WINAPI SetRotationOverride(UINT rotation) = 0;
    virtual HRESULT WINAPI EnableHardwareEffects(BOOL enabled) = 0;
    virtual HRESULT WINAPI GetSupportedHardwareEffects(UINT *support) = 0;
};

struct IMFVideoProcessorControl3_ : IMFVideoProcessorControl2_ {
    virtual HRESULT WINAPI GetNaturalOutputType(IMFMediaType_ **media_type) = 0;
    virtual HRESULT WINAPI EnableSphericalVideoProcessing(BOOL enable, DWORD format, DWORD projection_mode) = 0;
    virtual HRESULT WINAPI SetSphericalVideoProperties(float x, float y, float z, float w, float fov) = 0;
    virtual HRESULT WINAPI SetOutputDevice(tt::IUnknown *output_device) = 0;
};

struct IMFQualityAdvise_ : tt::IUnknown {
    virtual HRESULT WINAPI SetDropMode(DWORD mode) = 0;
    virtual HRESULT WINAPI SetQualityLevel(DWORD level) = 0;
    virtual HRESULT WINAPI GetDropMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI GetQualityLevel(DWORD *level) = 0;
    virtual HRESULT WINAPI DropTime(LONGLONG interval) = 0;
};

struct IMFQualityAdvise2_ : IMFQualityAdvise_ {
    virtual HRESULT WINAPI NotifyQualityEvent(IMFMediaEvent_ *event, DWORD *flags) = 0;
};

struct IMFQualityAdviseLimits_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMaximumDropMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI GetMinimumQualityLevel(DWORD *level) = 0;
};

struct IMFClockConsumer_ : tt::IUnknown {
    virtual HRESULT WINAPI SetPresentationClock(IMFPresentationClock_ *clock) = 0;
    virtual HRESULT WINAPI GetPresentationClock(IMFPresentationClock_ **clock) = 0;
};

struct IMFVideoSampleAllocatorNotify_ : tt::IUnknown {
    virtual HRESULT WINAPI NotifyRelease() = 0;
};

struct IMFVideoSampleAllocatorNotifyEx_ : IMFVideoSampleAllocatorNotify_ {
    virtual HRESULT WINAPI NotifyPrune(IMFSample_ *sample) = 0;
};

/* ================================================================== Factory / Wiring Hooks */

/* Safe guest COM vtable probe: checks object pointer + vtable + `slots` non-null entries */
bool probe_vtable(const void *obj, size_t slots);

/* Lock-free atomic ref-wrapper around a guest COM pointer so mutexes NEVER wrap guest AddRef/Release */
template <class T>
struct ComRef {
    LONG refs = 1;
    T *ptr;
    explicit ComRef(T *p, bool addref = true) : ptr(p)
    {
        if (ptr && addref && !tt::com_addref_safe(ptr)) ptr = nullptr;
    }
    static ComRef *adopt(T *p)
    {
        if (!p) return nullptr;
        ComRef *r = new (std::nothrow) ComRef(p, false);
        if (!r) tt::com_release_safe(p);
        return r;
    }
    void grab() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            T *p = ptr;
            delete this;
            tt::com_release_safe(p);
        }
    }
};

/* Work queues & topology */
HRESULT create_work_queue_services(const GUID &iid, void **out);
HRESULT create_topo_node_attr_editor(IMFTopology_ *topo, const GUID &iid, void **out);
HRESULT create_topo_service_lookup(IMFGetService_ *host, const GUID &iid, void **out);
HRESULT create_source_topo_provider(IMFMediaSource_ *src, const GUID &iid, void **out);
HRESULT create_realtime_client(const GUID &iid, void **out);
HRESULT create_local_mft_registration(const GUID &iid, void **out);
HRESULT create_remote_async_callback(IMFAsyncCallback_ *inner, const GUID &iid, void **out);

/* Topology aggregated extension state (IMFTopologyNodeAttributeEditor) */
struct TopoExtState;
TopoExtState *new_topo_ext_state(tt::IUnknown *owner, IMFTopology_ *topo);
void delete_topo_ext_state(TopoExtState *st);
HRESULT qi_topo_ext(TopoExtState *st, const GUID &iid, void **out);

/* MediaSource aggregated extension state (IMFMediaSourceTopologyProvider, IMFMetadataProvider) */
struct SourceExtState;
SourceExtState *new_source_ext_state(tt::IUnknown *owner, IMFMediaSource_ *src);
void delete_source_ext_state(SourceExtState *st);
HRESULT qi_source_ext(SourceExtState *st, const GUID &iid, void **out);

/* Timed text (owned/standalone) */
struct TimedTextState;
TimedTextState *new_timed_text_state(tt::IUnknown *owner);
void delete_timed_text_state(TimedTextState *st);
HRESULT qi_timed_text(TimedTextState *st, const GUID &iid, void **out);

/* MSE & EME */
HRESULT create_media_source_extension(DWORD flags, IMFAttributes_ *attrs, const GUID &iid, void **out);
HRESULT create_media_keys(BSTR key_system, BSTR default_store, BSTR inprivate_store, const GUID &iid, void **out);

/* MediaEngine companion interfaces */
struct EngineExtState;
EngineExtState *new_engine_ext_state(tt::IUnknown *owner);
void delete_engine_ext_state(EngineExtState *st);
HRESULT qi_engine_ext(EngineExtState *st, const GUID &iid, void **out);

/* ByteStream companion interfaces (Buffering, TimeSeek, CacheControl, SampleOutputStream) */
struct ByteStreamExtState;
ByteStreamExtState *new_bytestream_ext_state(tt::IUnknown *owner, IMFByteStream_ *bs);
void delete_bytestream_ext_state(ByteStreamExtState *st);
HRESULT qi_bytestream_ext(ByteStreamExtState *st, const GUID &iid, void **out);

/* MediaSink companion interfaces (Preroll, StreamingSinkConfig, RealTimeClient, QualityAdvise, AudioPolicy, ClockConsumer) */
struct SinkExtState;
SinkExtState *new_sink_ext_state(tt::IUnknown *owner);
void delete_sink_ext_state(SinkExtState *st);
HRESULT qi_sink_ext(SinkExtState *st, const GUID &iid, void **out);

/* VideoProcessorControl 1/2/3 + QualityAdvise 1/2/Limits + ClockConsumer */
struct VideoProcExtState;
VideoProcExtState *new_videoproc_ext_state(tt::IUnknown *owner);
void delete_videoproc_ext_state(VideoProcExtState *st);
HRESULT qi_videoproc_ext(VideoProcExtState *st, const GUID &iid, void **out);

/* Metadata / Quality / AudioPolicy / ClockConsumer / AllocatorNotify standalone services */
HRESULT create_metadata_provider(const GUID &iid, void **out);
HRESULT create_audio_policy(const GUID &iid, void **out);
HRESULT create_quality_advise(const GUID &iid, void **out);
HRESULT create_clock_consumer(const GUID &iid, void **out);
HRESULT create_video_sample_allocator_notify(const GUID &iid, void **out);

/* Session service dispatcher (called from SessionServices::GetService for extended services) */
struct SessionExtState;
SessionExtState *new_session_ext_state(IMFTopology_ *topo);
void delete_session_ext_state(SessionExtState *st);
void session_ext_set_topology(SessionExtState *st, IMFTopology_ *topo);
HRESULT session_ext_get_service(SessionExtState *st, IMFGetService_ *host, const GUID &service, const GUID &iid, void **out);

}   /* namespace tt_mf_ifaces */
