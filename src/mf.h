/*
 * Media Foundation interfaces (mfobjects.h, mfidl.h, mfreadwrite.h layouts) shared by src/mfplat.cpp
 * (attributes, media types, buffers, samples, async results, events) and src/mfreader.cpp (the
 * source reader). Interfaces Titania calls on application objects (callbacks, byte streams) live
 * outside anonymous namespaces (CLAUDE.md).
 */
#pragma once
#include "com.h"
#include "mf_guids.h"

typedef ULONGLONG QWORD;
typedef DWORD MediaEventType;

constexpr HRESULT MF_E_ATTRIBUTENOTFOUND = (HRESULT)0xC00D36E6, MF_E_INVALIDTYPE = (HRESULT)0xC00D36BD,
    MF_E_INVALIDMEDIATYPE = (HRESULT)0xC00D36B4, MF_E_BAD_STARTUP_VERSION = (HRESULT)0xC00D36E3,
    MF_E_NO_SAMPLE_TIMESTAMP = (HRESULT)0xC00D36C8, MF_E_NO_SAMPLE_DURATION = (HRESULT)0xC00D36C9,
    MF_E_BUFFERTOOSMALL = (HRESULT)0xC00D36B1, MF_E_SHUTDOWN = (HRESULT)0xC00D3E85,
    MF_E_NO_EVENTS_AVAILABLE = (HRESULT)0xC00D3E80, MF_E_MULTIPLE_BEGIN = (HRESULT)0xC00D36D9,
    MF_E_INVALID_WORKQUEUE = (HRESULT)0xC00D36FF, MF_E_INVALIDSTREAMNUMBER = (HRESULT)0xC00D36B3,
    MF_E_NO_MORE_TYPES = (HRESULT)0xC00D36B9, MF_E_UNSUPPORTED_BYTESTREAM_TYPE = (HRESULT)0xC00D36C4,
    MF_E_INVALIDREQUEST = (HRESULT)0xC00D36B2, MF_E_UNSUPPORTED_REPRESENTATION = (HRESULT)0xC00D36B7,
    MF_E_NOTACCEPTING = (HRESULT)0xC00D36B5, MF_E_PLATFORM_NOT_INITIALIZED = (HRESULT)0xC00D36B0,
    MF_E_TOPO_CODEC_NOT_FOUND = (HRESULT)0xC00D5212, E_NOT_SUFFICIENT_BUFFER = (HRESULT)0x8007007A,
    E_UNEXPECTED_ = (HRESULT)0x8000FFFF;

struct IMFAttributes_ : tt::IUnknown {
    virtual HRESULT WINAPI GetItem(const GUID &key, PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI GetItemType(const GUID &key, DWORD *type) = 0;
    virtual HRESULT WINAPI CompareItem(const GUID &key, const PROPVARIANT &value, BOOL *result) = 0;
    virtual HRESULT WINAPI Compare(IMFAttributes_ *theirs, int match, BOOL *result) = 0;
    virtual HRESULT WINAPI GetUINT32(const GUID &key, UINT *value) = 0;
    virtual HRESULT WINAPI GetUINT64(const GUID &key, ULONGLONG *value) = 0;
    virtual HRESULT WINAPI GetDouble(const GUID &key, double *value) = 0;
    virtual HRESULT WINAPI GetGUID(const GUID &key, GUID *value) = 0;
    virtual HRESULT WINAPI GetStringLength(const GUID &key, UINT *length) = 0;
    virtual HRESULT WINAPI GetString(const GUID &key, WCHAR *value, UINT size, UINT *length) = 0;
    virtual HRESULT WINAPI GetAllocatedString(const GUID &key, WCHAR **value, UINT *length) = 0;
    virtual HRESULT WINAPI GetBlobSize(const GUID &key, UINT *size) = 0;
    virtual HRESULT WINAPI GetBlob(const GUID &key, BYTE *buf, UINT size, UINT *got) = 0;
    virtual HRESULT WINAPI GetAllocatedBlob(const GUID &key, BYTE **buf, UINT *size) = 0;
    virtual HRESULT WINAPI GetUnknown(const GUID &key, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI SetItem(const GUID &key, const PROPVARIANT &value) = 0;
    virtual HRESULT WINAPI DeleteItem(const GUID &key) = 0;
    virtual HRESULT WINAPI DeleteAllItems() = 0;
    virtual HRESULT WINAPI SetUINT32(const GUID &key, UINT value) = 0;
    virtual HRESULT WINAPI SetUINT64(const GUID &key, ULONGLONG value) = 0;
    virtual HRESULT WINAPI SetDouble(const GUID &key, double value) = 0;
    virtual HRESULT WINAPI SetGUID(const GUID &key, const GUID &value) = 0;
    virtual HRESULT WINAPI SetString(const GUID &key, const WCHAR *value) = 0;
    virtual HRESULT WINAPI SetBlob(const GUID &key, const BYTE *buf, UINT size) = 0;
    virtual HRESULT WINAPI SetUnknown(const GUID &key, tt::IUnknown *unk) = 0;
    virtual HRESULT WINAPI LockStore() = 0;
    virtual HRESULT WINAPI UnlockStore() = 0;
    virtual HRESULT WINAPI GetCount(UINT *count) = 0;
    virtual HRESULT WINAPI GetItemByIndex(UINT index, GUID *key, PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI CopyAllItems(IMFAttributes_ *dest) = 0;
};
struct IMFMediaType_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetMajorType(GUID *major) = 0;
    virtual HRESULT WINAPI IsCompressedFormat(BOOL *compressed) = 0;
    virtual HRESULT WINAPI IsEqual(IMFMediaType_ *other, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetRepresentation(GUID repr, void **out) = 0;
    virtual HRESULT WINAPI FreeRepresentation(GUID repr, void *p) = 0;
};
/* IMFVideoMediaType (GetVideoFormat, GetVideoRepresentation) and IMFAudioMediaType (GetAudioFormat) both
 * extend IMFMediaType by a format getter in the same slot: Titania's media types answer the one their
 * major type names, and GetFormat returns that major type's structure */
struct IMFFormatMediaType_ : IMFMediaType_ {
    virtual const void *WINAPI GetFormat() = 0;
    virtual HRESULT WINAPI GetVideoRepresentation(GUID repr, void **out, LONG stride) = 0;
};
struct IMFMediaBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) = 0;
    virtual HRESULT WINAPI Unlock() = 0;
    virtual HRESULT WINAPI GetCurrentLength(DWORD *len) = 0;
    virtual HRESULT WINAPI SetCurrentLength(DWORD len) = 0;
    virtual HRESULT WINAPI GetMaxLength(DWORD *len) = 0;
};
struct IMFSample_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetSampleFlags(DWORD *flags) = 0;
    virtual HRESULT WINAPI SetSampleFlags(DWORD flags) = 0;
    virtual HRESULT WINAPI GetSampleTime(LONGLONG *t) = 0;
    virtual HRESULT WINAPI SetSampleTime(LONGLONG t) = 0;
    virtual HRESULT WINAPI GetSampleDuration(LONGLONG *d) = 0;
    virtual HRESULT WINAPI SetSampleDuration(LONGLONG d) = 0;
    virtual HRESULT WINAPI GetBufferCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetBufferByIndex(DWORD i, IMFMediaBuffer_ **out) = 0;
    virtual HRESULT WINAPI ConvertToContiguousBuffer(IMFMediaBuffer_ **out) = 0;
    virtual HRESULT WINAPI AddBuffer(IMFMediaBuffer_ *b) = 0;
    virtual HRESULT WINAPI RemoveBufferByIndex(DWORD i) = 0;
    virtual HRESULT WINAPI RemoveAllBuffers() = 0;
    virtual HRESULT WINAPI GetTotalLength(DWORD *len) = 0;
    virtual HRESULT WINAPI CopyToBuffer(IMFMediaBuffer_ *dst) = 0;
};
struct IMFAsyncResult_ : tt::IUnknown {
    virtual HRESULT WINAPI GetState(tt::IUnknown **state) = 0;
    virtual HRESULT WINAPI GetStatus() = 0;
    virtual HRESULT WINAPI SetStatus(HRESULT hr) = 0;
    virtual HRESULT WINAPI GetObject(tt::IUnknown **obj) = 0;
    virtual tt::IUnknown *WINAPI GetStateNoAddRef() = 0;
};
struct IMFAsyncCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI GetParameters(DWORD *flags, DWORD *queue) = 0;
    virtual HRESULT WINAPI Invoke(IMFAsyncResult_ *result) = 0;
};
struct IMFMediaEvent_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetType(MediaEventType *type) = 0;
    virtual HRESULT WINAPI GetExtendedType(GUID *ext) = 0;
    virtual HRESULT WINAPI GetStatus(HRESULT *status) = 0;
    virtual HRESULT WINAPI GetValue(PROPVARIANT *value) = 0;
};
struct IMFMediaEventQueue_ : tt::IUnknown {
    virtual HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) = 0;
    virtual HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) = 0;
    virtual HRESULT WINAPI QueueEvent(IMFMediaEvent_ *ev) = 0;
    virtual HRESULT WINAPI QueueEventParamVar(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) = 0;
    virtual HRESULT WINAPI QueueEventParamUnk(MediaEventType type, const GUID &ext, HRESULT status, tt::IUnknown *unk) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};
struct IMFByteStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCapabilities(DWORD *caps) = 0;
    virtual HRESULT WINAPI GetLength(QWORD *len) = 0;
    virtual HRESULT WINAPI SetLength(QWORD len) = 0;
    virtual HRESULT WINAPI GetCurrentPosition(QWORD *pos) = 0;
    virtual HRESULT WINAPI SetCurrentPosition(QWORD pos) = 0;
    virtual HRESULT WINAPI IsEndOfStream(BOOL *eos) = 0;
    virtual HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) = 0;
    virtual HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndRead(IMFAsyncResult_ *r, ULONG *got) = 0;
    virtual HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *written) = 0;
    virtual HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndWrite(IMFAsyncResult_ *r, ULONG *written) = 0;
    virtual HRESULT WINAPI Seek(int origin, LONGLONG offset, DWORD flags, QWORD *pos) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI Close() = 0;
};
struct IMFSourceReader_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamSelection(DWORD stream, BOOL *selected) = 0;
    virtual HRESULT WINAPI SetStreamSelection(DWORD stream, BOOL selected) = 0;
    virtual HRESULT WINAPI GetNativeMediaType(DWORD stream, DWORD index, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI GetCurrentMediaType(DWORD stream, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI SetCurrentMediaType(DWORD stream, DWORD *reserved, IMFMediaType_ *type) = 0;
    virtual HRESULT WINAPI SetCurrentPosition(const GUID &format, const PROPVARIANT &pos) = 0;
    virtual HRESULT WINAPI ReadSample(DWORD stream, DWORD flags, DWORD *actual, DWORD *stream_flags, LONGLONG *ts, IMFSample_ **sample) = 0;
    virtual HRESULT WINAPI Flush(DWORD stream) = 0;
    virtual HRESULT WINAPI GetServiceForStream(DWORD stream, const GUID &service, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetPresentationAttribute(DWORD stream, const GUID &attr, PROPVARIANT *value) = 0;
};
struct IMFSourceReaderCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI OnReadSample(HRESULT hr, DWORD stream, DWORD flags, LONGLONG ts, IMFSample_ *sample) = 0;
    virtual HRESULT WINAPI OnFlush(DWORD stream) = 0;
    virtual HRESULT WINAPI OnEvent(DWORD stream, IMFMediaEvent_ *ev) = 0;
};
struct IMediaBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI SetLength(DWORD len) = 0;
    virtual HRESULT WINAPI GetMaxLength(DWORD *len) = 0;
    virtual HRESULT WINAPI GetBufferAndLength(BYTE **buf, DWORD *len) = 0;
};

/* mfplat.cpp constructors for mfreader.cpp */
HRESULT tt_mf_create_media_type(IMFMediaType_ **out);
HRESULT tt_mf_create_sample(IMFSample_ **out);
HRESULT tt_mf_create_memory_buffer(DWORD max, IMFMediaBuffer_ **out);
HRESULT tt_mf_create_media_event(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value, IMFMediaEvent_ **out);
bool tt_mf_started(void);
/* MFCreateMFVideoFormatFromMFMediaType (src/mfformat.cpp): an MFVIDEOFORMAT from tt_heap_alloc */
HRESULT tt_mf_video_format(IMFMediaType_ *t, void **out, UINT *size);
/* runs fn(ctx) on a work queue thread (a Windows thread) */
void tt_mf_queue_work(void (*fn)(void *), void *ctx);

/* ================================================================== media sources, topologies, the
 * media session, sinks and transforms (mfidl.h, mftransform.h, evr.h layouts), shared by
 * src/mfsource.cpp, src/mftransform.cpp, src/mfsession.cpp and src/mfsinks.cpp. Titania calls all of
 * them on objects applications may implement (custom sources, sinks, MFTs, grabber callbacks). */
#include "user.h"

constexpr HRESULT MF_E_NOT_INITIALIZED = (HRESULT)0xC00D36B6, MF_E_INVALIDINDEX = (HRESULT)0xC00D36BF,
    MF_E_UNSUPPORTED_SCHEME = (HRESULT)0xC00D36C3, MF_E_UNSUPPORTED_TIME_FORMAT = (HRESULT)0xC00D36C5,
    MF_E_UNSUPPORTED_RATE = (HRESULT)0xC00D36D0, MF_E_NOT_FOUND = (HRESULT)0xC00D36D5, MF_E_NO_CLOCK = (HRESULT)0xC00D36D7,
    MF_E_UNSUPPORTED_SERVICE = (HRESULT)0xC00D36BA, MF_E_SOURCERESOLVER_MUTUALLY_EXCLUSIVE_FLAGS = (HRESULT)0xC00D36F1,
    MF_E_SESSION_PAUSEWHILESTOPPED = (HRESULT)0xC00D36FC, MF_E_OUT_OF_RANGE = (HRESULT)0xC00D3702,
    MF_E_INVALID_STATE_TRANSITION = (HRESULT)0xC00D3E82, MF_E_MEDIA_SOURCE_WRONGSTATE = (HRESULT)0xC00D3E9B,
    MF_E_STREAMSINK_REMOVED = (HRESULT)0xC00D4A38, MF_E_STREAMSINKS_FIXED = (HRESULT)0xC00D4A3B,
    MF_E_NO_VIDEO_SAMPLE_AVAILABLE = (HRESULT)0xC00D4E26, MF_E_TOPO_CANNOT_CONNECT = (HRESULT)0xC00D5213,
    MF_E_TOPO_UNSUPPORTED = (HRESULT)0xC00D5214, MF_E_TOPO_MISSING_PRESENTATION_DESCRIPTOR = (HRESULT)0xC00D5217,
    MF_E_TOPO_MISSING_STREAM_DESCRIPTOR = (HRESULT)0xC00D5218, MF_E_TOPO_MISSING_SOURCE = (HRESULT)0xC00D521A,
    MF_E_TOPO_SINK_ACTIVATES_UNSUPPORTED = (HRESULT)0xC00D521B,
    MF_E_TRANSFORM_TYPE_NOT_SET = (HRESULT)0xC00D6D60, MF_E_TRANSFORM_STREAM_CHANGE = (HRESULT)0xC00D6D61,
    MF_E_TRANSFORM_NEED_MORE_INPUT = (HRESULT)0xC00D6D72, MF_E_CLOCK_NO_TIME_SOURCE = (HRESULT)0xC00D9C41,
    MF_E_CLOCK_STATE_ALREADY_SET = (HRESULT)0xC00D9C42, MF_E_TRANSCODE_NO_MATCHING_ENCODER = (HRESULT)0xC00DA412;

enum : DWORD { MESessionTopologySet = 101, MESessionTopologiesCleared, MESessionStarted, MESessionPaused, MESessionStopped,
               MESessionClosed, MESessionEnded, MESessionRateChanged, MESessionScrubSampleComplete, MESessionCapabilitiesChanged,
               MESessionTopologyStatus, MESessionNotifyPresentationTime, MENewPresentation,
               MESourceStarted = 201, MEStreamStarted, MESourceSeeked, MEStreamSeeked, MENewStream, MEUpdatedStream, MESourceStopped,
               MEStreamStopped, MESourcePaused, MEStreamPaused, MEEndOfPresentation, MEEndOfStream, MEMediaSample, MEStreamTick,
               MEStreamSinkStarted = 301, MEStreamSinkStopped, MEStreamSinkPaused, MEStreamSinkRateChanged, MEStreamSinkRequestSample,
               MEStreamSinkMarker, MEStreamSinkPrerolled, MEError_ = 1 };
enum : DWORD { MF_TOPOSTATUS_READY = 100, MF_TOPOSTATUS_STARTED_SOURCE = 200, MF_TOPOSTATUS_ENDED = 400 };
enum : DWORD { MF_TOPOLOGY_OUTPUT_NODE, MF_TOPOLOGY_SOURCESTREAM_NODE, MF_TOPOLOGY_TRANSFORM_NODE, MF_TOPOLOGY_TEE_NODE };
enum : DWORD { MFCLOCK_STATE_INVALID, MFCLOCK_STATE_RUNNING, MFCLOCK_STATE_STOPPED, MFCLOCK_STATE_PAUSED };
enum : DWORD { MFSTREAMSINK_MARKER_DEFAULT, MFSTREAMSINK_MARKER_ENDOFSEGMENT, MFSTREAMSINK_MARKER_TICK, MFSTREAMSINK_MARKER_EVENT };
constexpr LONGLONG PRESENTATION_CURRENT_POSITION = 0x7FFFFFFFFFFFFFFFLL;

struct MFCLOCK_PROPERTIES_ { ULONGLONG qwCorrelationRate; GUID guidClockId; DWORD dwClockFlags; ULONGLONG qwClockFrequency; DWORD dwClockTolerance, dwClockJitter; };
struct MFT_INPUT_STREAM_INFO_ { LONGLONG hnsMaxLatency; DWORD dwFlags, cbSize, cbMaxLookahead, cbAlignment; };
struct MFT_OUTPUT_STREAM_INFO_ { DWORD dwFlags, cbSize, cbAlignment; };
struct IMFCollection_;
struct MFT_OUTPUT_DATA_BUFFER_ { DWORD dwStreamID; IMFSample_ *pSample; DWORD dwStatus; IMFCollection_ *pEvents; };
struct MFVideoNormalizedRect_ { float left, top, right, bottom; };
struct BITMAPINFOHEADER_ { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; };

struct IMFMediaEventGenerator_ : tt::IUnknown {
    virtual HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) = 0;
    virtual HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) = 0;
    virtual HRESULT WINAPI QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) = 0;
};
struct IMFCollection_ : tt::IUnknown {
    virtual HRESULT WINAPI GetElementCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetElement(DWORD i, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI AddElement(tt::IUnknown *e) = 0;
    virtual HRESULT WINAPI RemoveElement(DWORD i, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI InsertElementAt(DWORD i, tt::IUnknown *e) = 0;
    virtual HRESULT WINAPI RemoveAllElements() = 0;
};
struct IMFMediaTypeHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI IsMediaTypeSupported(IMFMediaType_ *type, IMFMediaType_ **closest) = 0;
    virtual HRESULT WINAPI GetMediaTypeCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetMediaTypeByIndex(DWORD i, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI SetCurrentMediaType(IMFMediaType_ *type) = 0;
    virtual HRESULT WINAPI GetCurrentMediaType(IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI GetMajorType(GUID *major) = 0;
};
struct IMFStreamDescriptor_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetStreamIdentifier(DWORD *id) = 0;
    virtual HRESULT WINAPI GetMediaTypeHandler(IMFMediaTypeHandler_ **out) = 0;
};
struct IMFPresentationDescriptor_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetStreamDescriptorCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetStreamDescriptorByIndex(DWORD i, BOOL *selected, IMFStreamDescriptor_ **out) = 0;
    virtual HRESULT WINAPI SelectStream(DWORD i) = 0;
    virtual HRESULT WINAPI DeselectStream(DWORD i) = 0;
    virtual HRESULT WINAPI Clone(IMFPresentationDescriptor_ **out) = 0;
};
struct IMFMediaSource_ : IMFMediaEventGenerator_ {
    virtual HRESULT WINAPI GetCharacteristics(DWORD *caps) = 0;
    virtual HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) = 0;
    virtual HRESULT WINAPI Start(IMFPresentationDescriptor_ *pd, const GUID *format, const PROPVARIANT *pos) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};
struct IMFMediaStream_ : IMFMediaEventGenerator_ {
    virtual HRESULT WINAPI GetMediaSource(IMFMediaSource_ **out) = 0;
    virtual HRESULT WINAPI GetStreamDescriptor(IMFStreamDescriptor_ **out) = 0;
    virtual HRESULT WINAPI RequestSample(tt::IUnknown *token) = 0;
};
struct IMFSourceResolver_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateObjectFromURL(const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CreateObjectFromByteStream(IMFByteStream_ *bs, const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI BeginCreateObjectFromURL(const WCHAR *url, DWORD flags, tt::IUnknown *props, tt::IUnknown **cancel, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndCreateObjectFromURL(IMFAsyncResult_ *result, DWORD *type, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI BeginCreateObjectFromByteStream(IMFByteStream_ *bs, const WCHAR *url, DWORD flags, tt::IUnknown *props, tt::IUnknown **cancel, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndCreateObjectFromByteStream(IMFAsyncResult_ *result, DWORD *type, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI CancelObjectCreation(tt::IUnknown *cancel) = 0;
};
TT_GUID(IID_IMFByteStreamHandler, 0xbb420aa4, 0x765b, 0x4a1f, 0x91, 0xfe, 0xd6, 0xa8, 0xa1, 0x43, 0x92, 0x4c);
TT_GUID(IID_IMFSchemeHandler, 0x6d4c7b74, 0x52a0, 0x4bb7, 0xb0, 0xdb, 0x55, 0xf2, 0x9f, 0x47, 0xa6, 0x68);
struct IMFByteStreamHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI BeginCreateObject(IMFByteStream_ *stream, const WCHAR *url, DWORD flags, tt::IUnknown *props, tt::IUnknown **cancel, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndCreateObject(IMFAsyncResult_ *result, DWORD *obj_type, tt::IUnknown **object) = 0;
    virtual HRESULT WINAPI CancelObjectCreation(tt::IUnknown *cancel) = 0;
    virtual HRESULT WINAPI GetMaxNumberOfBytesRequiredForResolution(QWORD *bytes) = 0;
};
struct IMFSchemeHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI BeginCreateObject(const WCHAR *url, DWORD flags, tt::IUnknown *props, tt::IUnknown **cancel, IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndCreateObject(IMFAsyncResult_ *result, DWORD *obj_type, tt::IUnknown **object) = 0;
    virtual HRESULT WINAPI CancelObjectCreation(tt::IUnknown *cancel) = 0;
};
struct IMFTopologyNode_ : IMFAttributes_ {
    virtual HRESULT WINAPI SetObject(tt::IUnknown *obj) = 0;
    virtual HRESULT WINAPI GetObject(tt::IUnknown **obj) = 0;
    virtual HRESULT WINAPI GetNodeType(DWORD *type) = 0;
    virtual HRESULT WINAPI GetTopoNodeID(ULONGLONG *id) = 0;
    virtual HRESULT WINAPI SetTopoNodeID(ULONGLONG id) = 0;
    virtual HRESULT WINAPI GetInputCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetOutputCount(DWORD *n) = 0;
    virtual HRESULT WINAPI ConnectOutput(DWORD out, IMFTopologyNode_ *down, DWORD in) = 0;
    virtual HRESULT WINAPI DisconnectOutput(DWORD out) = 0;
    virtual HRESULT WINAPI GetInput(DWORD in, IMFTopologyNode_ **up, DWORD *out) = 0;
    virtual HRESULT WINAPI GetOutput(DWORD out, IMFTopologyNode_ **down, DWORD *in) = 0;
    virtual HRESULT WINAPI SetOutputPrefType(DWORD out, IMFMediaType_ *type) = 0;
    virtual HRESULT WINAPI GetOutputPrefType(DWORD out, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI SetInputPrefType(DWORD in, IMFMediaType_ *type) = 0;
    virtual HRESULT WINAPI GetInputPrefType(DWORD in, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI CloneFrom(IMFTopologyNode_ *node) = 0;
};
struct IMFTopology_ : IMFAttributes_ {
    virtual HRESULT WINAPI GetTopologyID(ULONGLONG *id) = 0;
    virtual HRESULT WINAPI AddNode(IMFTopologyNode_ *node) = 0;
    virtual HRESULT WINAPI RemoveNode(IMFTopologyNode_ *node) = 0;
    virtual HRESULT WINAPI GetNodeCount(WORD *n) = 0;
    virtual HRESULT WINAPI GetNode(WORD i, IMFTopologyNode_ **node) = 0;
    virtual HRESULT WINAPI Clear() = 0;
    virtual HRESULT WINAPI CloneFrom(IMFTopology_ *topo) = 0;
    virtual HRESULT WINAPI GetNodeByID(ULONGLONG id, IMFTopologyNode_ **node) = 0;
    virtual HRESULT WINAPI GetSourceNodeCollection(IMFCollection_ **out) = 0;
    virtual HRESULT WINAPI GetOutputNodeCollection(IMFCollection_ **out) = 0;
};
struct IMFTopoLoader_ : tt::IUnknown {
    virtual HRESULT WINAPI Load(IMFTopology_ *in, IMFTopology_ **out, IMFTopology_ *current) = 0;
};
struct IMFClock_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClockCharacteristics(DWORD *caps) = 0;
    virtual HRESULT WINAPI GetCorrelatedTime(DWORD reserved, LONGLONG *clock, LONGLONG *system) = 0;
    virtual HRESULT WINAPI GetContinuityKey(DWORD *key) = 0;
    virtual HRESULT WINAPI GetState(DWORD reserved, DWORD *state) = 0;
    virtual HRESULT WINAPI GetProperties(MFCLOCK_PROPERTIES_ *props) = 0;
};
struct IMFPresentationTimeSource_ : IMFClock_ {
    virtual HRESULT WINAPI GetUnderlyingClock(IMFClock_ **out) = 0;
};
struct IMFClockStateSink_ : tt::IUnknown {
    virtual HRESULT WINAPI OnClockStart(LONGLONG system, LONGLONG offset) = 0;
    virtual HRESULT WINAPI OnClockStop(LONGLONG system) = 0;
    virtual HRESULT WINAPI OnClockPause(LONGLONG system) = 0;
    virtual HRESULT WINAPI OnClockRestart(LONGLONG system) = 0;
    virtual HRESULT WINAPI OnClockSetRate(LONGLONG system, float rate) = 0;
};
struct IMFPresentationClock_ : IMFClock_ {
    virtual HRESULT WINAPI SetTimeSource(IMFPresentationTimeSource_ *src) = 0;
    virtual HRESULT WINAPI GetTimeSource(IMFPresentationTimeSource_ **src) = 0;
    virtual HRESULT WINAPI GetTime(LONGLONG *t) = 0;
    virtual HRESULT WINAPI AddClockStateSink(IMFClockStateSink_ *sink) = 0;
    virtual HRESULT WINAPI RemoveClockStateSink(IMFClockStateSink_ *sink) = 0;
    virtual HRESULT WINAPI Start(LONGLONG offset) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Pause() = 0;
};
struct IMFMediaSession_ : IMFMediaEventGenerator_ {
    virtual HRESULT WINAPI SetTopology(DWORD flags, IMFTopology_ *topo) = 0;
    virtual HRESULT WINAPI ClearTopologies() = 0;
    virtual HRESULT WINAPI Start(const GUID *format, const PROPVARIANT *pos) = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
    virtual HRESULT WINAPI GetClock(IMFClock_ **clock) = 0;
    virtual HRESULT WINAPI GetSessionCapabilities(DWORD *caps) = 0;
    virtual HRESULT WINAPI GetFullTopology(DWORD flags, ULONGLONG id, IMFTopology_ **topo) = 0;
};
struct IMFActivate_ : IMFAttributes_ {
    virtual HRESULT WINAPI ActivateObject(const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI ShutdownObject() = 0;
    virtual HRESULT WINAPI DetachObject() = 0;
};
struct IMFGetService_ : tt::IUnknown {
    virtual HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) = 0;
};
struct IMFRateControl_ : tt::IUnknown {
    virtual HRESULT WINAPI SetRate(BOOL thin, float rate) = 0;
    virtual HRESULT WINAPI GetRate(BOOL *thin, float *rate) = 0;
};
struct IMFRateSupport_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSlowestRate(int dir, BOOL thin, float *rate) = 0;
    virtual HRESULT WINAPI GetFastestRate(int dir, BOOL thin, float *rate) = 0;
    virtual HRESULT WINAPI IsRateSupported(BOOL thin, float rate, float *nearest) = 0;
};
struct IMFSimpleAudioVolume_ : tt::IUnknown {
    virtual HRESULT WINAPI SetMasterVolume(float v) = 0;
    virtual HRESULT WINAPI GetMasterVolume(float *v) = 0;
    virtual HRESULT WINAPI SetMute(BOOL mute) = 0;
    virtual HRESULT WINAPI GetMute(BOOL *mute) = 0;
};
struct IMFAudioStreamVolume_ : tt::IUnknown {
    virtual HRESULT WINAPI GetChannelCount(UINT *n) = 0;
    virtual HRESULT WINAPI SetChannelVolume(UINT i, float v) = 0;
    virtual HRESULT WINAPI GetChannelVolume(UINT i, float *v) = 0;
    virtual HRESULT WINAPI SetAllVolumes(UINT n, const float *v) = 0;
    virtual HRESULT WINAPI GetAllVolumes(UINT n, float *v) = 0;
};
struct IMFStreamSink_;
struct IMFMediaSink_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCharacteristics(DWORD *caps) = 0;
    virtual HRESULT WINAPI AddStreamSink(DWORD id, IMFMediaType_ *type, IMFStreamSink_ **out) = 0;
    virtual HRESULT WINAPI RemoveStreamSink(DWORD id) = 0;
    virtual HRESULT WINAPI GetStreamSinkCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetStreamSinkByIndex(DWORD i, IMFStreamSink_ **out) = 0;
    virtual HRESULT WINAPI GetStreamSinkById(DWORD id, IMFStreamSink_ **out) = 0;
    virtual HRESULT WINAPI SetPresentationClock(IMFPresentationClock_ *clock) = 0;
    virtual HRESULT WINAPI GetPresentationClock(IMFPresentationClock_ **clock) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};
struct IMFStreamSink_ : IMFMediaEventGenerator_ {
    virtual HRESULT WINAPI GetMediaSink(IMFMediaSink_ **out) = 0;
    virtual HRESULT WINAPI GetIdentifier(DWORD *id) = 0;
    virtual HRESULT WINAPI GetMediaTypeHandler(IMFMediaTypeHandler_ **out) = 0;
    virtual HRESULT WINAPI ProcessSample(IMFSample_ *sample) = 0;
    virtual HRESULT WINAPI PlaceMarker(DWORD type, const PROPVARIANT *value, const PROPVARIANT *context) = 0;
    virtual HRESULT WINAPI Flush() = 0;
};
struct IMFSampleGrabberSinkCallback_ : IMFClockStateSink_ {
    virtual HRESULT WINAPI OnSetPresentationClock(IMFPresentationClock_ *clock) = 0;
    virtual HRESULT WINAPI OnProcessSample(const GUID &major, DWORD flags, LONGLONG time, LONGLONG duration, const BYTE *buf, DWORD size) = 0;
    virtual HRESULT WINAPI OnShutdown() = 0;
};
struct IMFSampleGrabberSinkCallback2_ : IMFSampleGrabberSinkCallback_ {
    virtual HRESULT WINAPI OnProcessSampleEx(const GUID &major, DWORD flags, LONGLONG time, LONGLONG duration, const BYTE *buf, DWORD size, IMFAttributes_ *attrs) = 0;
};
struct IMFVideoDisplayControl_ : tt::IUnknown {
    virtual HRESULT WINAPI GetNativeVideoSize(SIZE *video, SIZE *ar) = 0;
    virtual HRESULT WINAPI GetIdealVideoSize(SIZE *min, SIZE *max) = 0;
    virtual HRESULT WINAPI SetVideoPosition(const MFVideoNormalizedRect_ *src, const RECT *dst) = 0;
    virtual HRESULT WINAPI GetVideoPosition(MFVideoNormalizedRect_ *src, RECT *dst) = 0;
    virtual HRESULT WINAPI SetAspectRatioMode(DWORD mode) = 0;
    virtual HRESULT WINAPI GetAspectRatioMode(DWORD *mode) = 0;
    virtual HRESULT WINAPI SetVideoWindow(HWND hwnd) = 0;
    virtual HRESULT WINAPI GetVideoWindow(HWND *hwnd) = 0;
    virtual HRESULT WINAPI RepaintVideo() = 0;
    virtual HRESULT WINAPI GetCurrentImage(BITMAPINFOHEADER_ *bih, BYTE **dib, DWORD *size, LONGLONG *time) = 0;
    virtual HRESULT WINAPI SetBorderColor(DWORD color) = 0;
    virtual HRESULT WINAPI GetBorderColor(DWORD *color) = 0;
    virtual HRESULT WINAPI SetRenderingPrefs(DWORD flags) = 0;
    virtual HRESULT WINAPI GetRenderingPrefs(DWORD *flags) = 0;
    virtual HRESULT WINAPI SetFullscreen(BOOL full) = 0;
    virtual HRESULT WINAPI GetFullscreen(BOOL *full) = 0;
};
struct IMFTransform_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamLimits(DWORD *in_min, DWORD *in_max, DWORD *out_min, DWORD *out_max) = 0;
    virtual HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) = 0;
    virtual HRESULT WINAPI GetStreamIDs(DWORD in_size, DWORD *in, DWORD out_size, DWORD *out) = 0;
    virtual HRESULT WINAPI GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) = 0;
    virtual HRESULT WINAPI GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) = 0;
    virtual HRESULT WINAPI GetAttributes(IMFAttributes_ **out) = 0;
    virtual HRESULT WINAPI GetInputStreamAttributes(DWORD id, IMFAttributes_ **out) = 0;
    virtual HRESULT WINAPI GetOutputStreamAttributes(DWORD id, IMFAttributes_ **out) = 0;
    virtual HRESULT WINAPI DeleteInputStream(DWORD id) = 0;
    virtual HRESULT WINAPI AddInputStreams(DWORD n, DWORD *ids) = 0;
    virtual HRESULT WINAPI GetInputAvailableType(DWORD id, DWORD i, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI GetOutputAvailableType(DWORD id, DWORD i, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI SetInputType(DWORD id, IMFMediaType_ *type, DWORD flags) = 0;
    virtual HRESULT WINAPI SetOutputType(DWORD id, IMFMediaType_ *type, DWORD flags) = 0;
    virtual HRESULT WINAPI GetInputCurrentType(DWORD id, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI GetOutputCurrentType(DWORD id, IMFMediaType_ **type) = 0;
    virtual HRESULT WINAPI GetInputStatus(DWORD id, DWORD *flags) = 0;
    virtual HRESULT WINAPI GetOutputStatus(DWORD *flags) = 0;
    virtual HRESULT WINAPI SetOutputBounds(LONGLONG lower, LONGLONG upper) = 0;
    virtual HRESULT WINAPI ProcessEvent(DWORD id, IMFMediaEvent_ *ev) = 0;
    virtual HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR param) = 0;
    virtual HRESULT WINAPI ProcessInput(DWORD id, IMFSample_ *sample, DWORD flags) = 0;
    virtual HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, MFT_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) = 0;
};

TT_GUID(IID_IMFTrackedSample, 0x245bf8e9, 0x0755, 0x40f7, 0x88, 0xa5, 0xae, 0x0f, 0x18, 0xd5, 0x5e, 0x17);
struct IMFTrackedSample_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAllocator(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
};
struct IMFPluginControl_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPreferredClsid(DWORD plugin_type, const WCHAR *selector, GUID *clsid) = 0;
    virtual HRESULT WINAPI GetPreferredClsidByIndex(DWORD plugin_type, DWORD index, WCHAR **selector, GUID *clsid) = 0;
    virtual HRESULT WINAPI SetPreferredClsid(DWORD plugin_type, const WCHAR *selector, const GUID *clsid) = 0;
    virtual HRESULT WINAPI IsDisabled(DWORD plugin_type, const GUID *clsid) = 0;
    virtual HRESULT WINAPI GetDisabledByIndex(DWORD plugin_type, DWORD index, GUID *clsid) = 0;
    virtual HRESULT WINAPI SetDisabled(DWORD plugin_type, const GUID *clsid, BOOL disabled) = 0;
};
struct IMFQualityManager_ : tt::IUnknown {
    virtual HRESULT WINAPI NotifyTopology(IMFTopology_ *topology) = 0;
    virtual HRESULT WINAPI NotifyPresentationClock(IMFPresentationClock_ *clock) = 0;
    virtual HRESULT WINAPI NotifyProcessInput(IMFTopologyNode_ *node, LONG input_index, IMFSample_ *sample) = 0;
    virtual HRESULT WINAPI NotifyProcessOutput(IMFTopologyNode_ *node, LONG output_index, IMFSample_ *sample) = 0;
    virtual HRESULT WINAPI NotifyQualityEvent(tt::IUnknown *object, IMFMediaEvent_ *event) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};
struct IMFShutdown_ : tt::IUnknown {
    virtual HRESULT WINAPI Shutdown() = 0;
    virtual HRESULT WINAPI GetShutdownStatus(DWORD *status) = 0;
};

/* mfplat.cpp */
HRESULT tt_mf_create_attributes(IMFAttributes_ **out);
bool tt_mf_plugin_is_disabled(DWORD plugin_type, const GUID &clsid);
/* mfsource.cpp */
void tt_mf_copy_local_handlers(bool schemes, void (*cb)(const WCHAR *, void *), void *ctx);
/* MFCreateTrackedSample, as its IMFSample */
HRESULT tt_mf_create_tracked_sample(IMFSample_ **out);
/* mfformat.cpp: bytes of the first plane's row of an uncompressed fourcc/D3DFORMAT video format (0: not
 * one); *yuv tells whether it is a YUV format */
UINT tt_mf_video_stride(DWORD code, UINT width, bool *yuv);
uint64_t tt_mf_video_stride64(DWORD code, UINT width, bool *yuv);
/* mfbuffer.cpp: MFCreate2DMediaBuffer (MF_E_INVALIDMEDIATYPE for unknown formats and bottom-up YUV) */
HRESULT tt_mf_create_2d_buffer(DWORD width, DWORD height, DWORD fourcc, bool bottom_up, IMFMediaBuffer_ **out);
struct IMFPresentationTimeSource_;
IMFPresentationTimeSource_ *tt_mf_audio_time_source(void);   /* mfsession.cpp */
HRESULT tt_mf_create_event_queue(IMFMediaEventQueue_ **out);
HRESULT tt_mf_create_async_result(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out);
HRESULT tt_mf_invoke(IMFAsyncResult_ *r);   /* runs the result's callback on a work queue thread */
HRESULT tt_mf_create_collection(IMFCollection_ **out);
/* mfsource.cpp */
HRESULT tt_mf_create_stream_descriptor(DWORD id, DWORD ntypes, IMFMediaType_ **types, IMFStreamDescriptor_ **out);
HRESULT tt_mf_create_presentation_descriptor(DWORD n, IMFStreamDescriptor_ **sds, IMFPresentationDescriptor_ **out);
/* if `source` is a Titania media source: its URL (malloc'ed) or byte stream, to open a reader on */
bool tt_mf_source_origin(tt::IUnknown *source, char **url, IMFByteStream_ **bs);
/* MFCreateFile (MF_ACCESSMODE_*, MF_OPENMODE_*) */
HRESULT tt_mf_create_file(DWORD access, DWORD mode, const WCHAR *url, IMFByteStream_ **out);
/* mfreader.cpp: "file:///C:/a.mp4", "C:\\a.mp4" or a network URL -> what FFmpeg opens (malloc'ed) */
char *tt_mf_unix_url(const WCHAR *url);
/* a source reader on a Unix path/URL or a byte stream without MFStartup (wmvcore); its streams are the
 * container's audio and video streams in order. MF_E_UNSUPPORTED_BYTESTREAM_TYPE without FFmpeg. */
HRESULT tt_mf_create_reader(const char *url, IMFByteStream_ *bs, IMFSourceReader_ **out);
/* mftransform.cpp: a Titania FFmpeg decoder (compressed `in`) or converter (uncompressed `in`) */
HRESULT tt_mf_create_transform(IMFMediaType_ *in, IMFTransform_ **out);
/* runs fn(ctx) on a new Windows thread (it may call Windows-facing functions); false on failure */
bool tt_mf_thread(void (*fn)(void *), void *ctx);
