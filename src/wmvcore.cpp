/*
 * Windows Media Format SDK readers (wmvcore.dll) on the FFmpeg-backed source reader (src/mfreader.cpp).
 *
 * WMCreateSyncReader gives IWMSyncReader(2): Open (a path) or OpenStream (an IStream), outputs with
 * WM_MEDIA_TYPE output types (RGB24/RGB32 bottom-up or top-down DIBs, YV12/YUY2/NV12/I420/IYUV video;
 * PCM/float audio at another rate or fewer channels), GetNextSample per stream or in time order across
 * streams, compressed stream samples (SetReadStreamSamples), stream selection, SetRange/SetRangeByFrame
 * (seek), output settings and application allocators (IWMReaderAllocatorEx). WMCreateReader gives the
 * asynchronous IWMReader with IWMReaderAdvanced(2): a delivery thread per open reader sends
 * IWMReaderCallback::OnStatus (WMT_OPENED, WMT_STARTED, WMT_STOPPED, WMT_END_OF_STREAMING, WMT_EOF,
 * WMT_CLOSED) and OnSample at presentation time (or as far as IWMReaderAdvanced::DeliverTime allows with
 * a user-provided clock, then IWMReaderCallbackAdvanced::OnTime), compressed samples through
 * OnStreamSample, callback allocation (AllocateForOutput/AllocateForStream). Both readers answer
 * IWMProfile(3) (streams as IWMStreamConfig + IWMMediaProps with the compressed type) and
 * IWMHeaderInfo(3) (Duration, Seekable, Bitrate, Title, Author, ... from the container; markers from
 * its chapters). WMCreateEditor is a metadata editor (IWMHeaderInfo3); WMCreateProfileManager
 * supports SaveProfile/LoadProfileByData (no system profiles); DRM hooks return E_NOTIMPL.
 *
 * Output numbers list audio streams before video ones and the default video output is RGB24, as on
 * Windows (Wine's wmvcore tests). Stream numbers are the ASF stream numbers. Without FFmpeg (32-bit
 * builds today) opening fails with NS_E_UNRECOGNIZED_STREAM_TYPE.
 */
#include "mf_ffmpeg.h"
#include "util/sysv_lock.h"
#include "istream.h"
#include "util/asf_bitrate.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/close_error.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/fiber_tls.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_save.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/str_conv.h"
#include "util/xml_esc.h"
#include "util/io_threads.h"
#include "util/locked_copy.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {
static inline HRESULT wmv_qi(tt::IUnknown *u, const GUID &iid, void **out)
{
    tt::StackGuid sg(iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return u->QueryInterface(sg, out);
}
}
#include <algorithm>
#include <deque>
#include <limits>
#include <string>
#include <unordered_map>
#include <vector>


/* ================================================================== SDK layouts (wmsdkidl.h, wmsbuffer.h) */

enum : HRESULT {
    NS_E_NO_MORE_SAMPLES = (HRESULT)0xC00D0BCF, NS_E_INVALID_REQUEST = (HRESULT)0xC00D002B,
    NS_E_INVALID_OUTPUT_FORMAT = (HRESULT)0xC00D0BBB, NS_E_AUDIO_CODEC_NOT_INSTALLED = (HRESULT)0xC00D0BC2,
    NS_E_VIDEO_CODEC_NOT_INSTALLED = (HRESULT)0xC00D0BC4, NS_E_INCOMPATIBLE_FORMAT = (HRESULT)0xC00D0041,
    NS_E_FILE_READ = (HRESULT)0xC00D0019,
    NS_E_INVALID_NAME = (HRESULT)0xC00D001C, NS_E_FILE_OPEN_FAILED = (HRESULT)0xC00D001D,
    NS_E_NO_STREAM = (HRESULT)0xC00D0033,
    NS_E_UNRECOGNIZED_STREAM_TYPE = (HRESULT)0xC00D0026,
    NS_E_INVALID_DATA = (HRESULT)0xC00D002F,
    ASF_E_BUFFERTOOSMALL = (HRESULT)0xC00D07D1, ASF_E_INVALIDHEADER = (HRESULT)0xC00D07E2,
    ASF_E_NOTFOUND = (HRESULT)0xC00D07F0, ASF_E_BADMEDIATYPE = (HRESULT)0xC00D0807,
};
enum : int { T_DWORD = 0, T_STRING = 1, T_BINARY = 2, T_BOOL = 3, T_QWORD = 4, T_WORD = 5, T_GUID = 6 };
enum : int { WMT_OPENED = 1, WMT_EOF = 4, WMT_END_OF_STREAMING = 6, WMT_STARTED = 11, WMT_STOPPED = 12, WMT_CLOSED = 13, WMT_INDEX_PROGRESS = 16 };
enum : int { WMT_OFF = 0, WMT_CLEANPOINT_ONLY = 1, WMT_ON = 2 };
enum : DWORD { WM_SF_CLEANPOINT = 1, WM_SF_DISCONTINUITY = 2 };
constexpr QWORD WM_START_CURRENTPOSITION = ~(QWORD)0;

struct WM_MEDIA_TYPE_ {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    tt::IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
};
static_assert(sizeof(WM_MEDIA_TYPE_) == (TT_64 ? 88 : 72));
struct RECT_ { LONG left, top, right, bottom; };
struct VIDEOINFOHEADER_ { RECT_ rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; LONGLONG AvgTimePerFrame; BITMAPINFOHEADER_ bmiHeader; };
static_assert(sizeof(VIDEOINFOHEADER_) == 88);
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; } __attribute__((packed));
static_assert(sizeof(WAVEFORMATEX_) == 18);
struct WM_WRITER_STATISTICS_ {
    alignas(8) QWORD qwSampleCount, qwByteCount, qwDroppedSampleCount, qwDroppedByteCount;
    DWORD dwCurrentBitrate, dwAverageBitrate, dwExpectedBitrate;
    DWORD dwCurrentSampleRate, dwAverageSampleRate, dwExpectedSampleRate;
};
static_assert(sizeof(WM_WRITER_STATISTICS_) == 56);
struct WM_WRITER_STATISTICS_EX_ {
    DWORD dwBitratePlusOverhead, dwCurrentSampleDropRateInQueue, dwCurrentSampleDropRateInCodec;
    DWORD dwCurrentSampleDropRateInMultiplexer, dwTotalSampleDropsInQueue;
    DWORD dwTotalSampleDropsInCodec, dwTotalSampleDropsInMultiplexer;
};
static_assert(sizeof(WM_WRITER_STATISTICS_EX_) == 28);
#pragma pack(push, 2)
struct WM_STREAM_PRIORITY_RECORD_ { WORD wStreamNumber; BOOL fMandatory; };
struct WMT_TIMECODE_EXTENSION_DATA_ { WORD wRange; DWORD dwTimecode, dwUserbits, dwAmFlags; };
#pragma pack(pop)
static_assert(sizeof(WM_STREAM_PRIORITY_RECORD_) == 6);
static_assert(sizeof(WMT_TIMECODE_EXTENSION_DATA_) == 14);
struct WM_PORT_NUMBER_RANGE_ { WORD wPortBegin, wPortEnd; };
static_assert(sizeof(WM_PORT_NUMBER_RANGE_) == 4);

/* interfaces Titania calls on application objects have external linkage (CLAUDE.md, known gotchas) */
struct INSSBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI GetLength(DWORD *len) = 0;
    virtual HRESULT WINAPI SetLength(DWORD len) = 0;
    virtual HRESULT WINAPI GetMaxLength(DWORD *len) = 0;
    virtual HRESULT WINAPI GetBuffer(BYTE **buf) = 0;
    virtual HRESULT WINAPI GetBufferAndLength(BYTE **buf, DWORD *len) = 0;
};
struct IWMMediaProps_ : tt::IUnknown {
    virtual HRESULT WINAPI GetType(GUID *type) = 0;
    virtual HRESULT WINAPI GetMediaType(WM_MEDIA_TYPE_ *mt, DWORD *size) = 0;
    virtual HRESULT WINAPI SetMediaType(WM_MEDIA_TYPE_ *mt) = 0;
};
struct IWMOutputMediaProps_ : IWMMediaProps_ {
    virtual HRESULT WINAPI GetStreamGroupName(WCHAR *name, WORD *len) = 0;
    virtual HRESULT WINAPI GetConnectionName(WCHAR *name, WORD *len) = 0;
};
struct IWMStreamConfig_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStreamType(GUID *type) = 0;
    virtual HRESULT WINAPI GetStreamNumber(WORD *num) = 0;
    virtual HRESULT WINAPI SetStreamNumber(WORD num) = 0;
    virtual HRESULT WINAPI GetStreamName(WCHAR *name, WORD *len) = 0;
    virtual HRESULT WINAPI SetStreamName(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetConnectionName(WCHAR *name, WORD *len) = 0;
    virtual HRESULT WINAPI SetConnectionName(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetBitrate(DWORD *rate) = 0;
    virtual HRESULT WINAPI SetBitrate(DWORD rate) = 0;
    virtual HRESULT WINAPI GetBufferWindow(DWORD *ms) = 0;
    virtual HRESULT WINAPI SetBufferWindow(DWORD ms) = 0;
};
struct GuardedZeroBuf {
    BYTE *p = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit GuardedZeroBuf(size_t n)
        : p(n ? (BYTE *)calloc(1, n) : nullptr), undo(p, free) {}
    __attribute__((always_inline)) ~GuardedZeroBuf() { undo.end(); free(p); }
    GuardedZeroBuf(const GuardedZeroBuf &) = delete;
    GuardedZeroBuf &operator=(const GuardedZeroBuf &) = delete;
};

struct IWMStreamList_ : tt::IUnknown {
    virtual HRESULT WINAPI GetStreams(WORD *streams, WORD *count) = 0;
    virtual HRESULT WINAPI AddStream(WORD num) = 0;
    virtual HRESULT WINAPI RemoveStream(WORD num) = 0;
};
struct IWMMutualExclusion_ : IWMStreamList_ {
    virtual HRESULT WINAPI GetType(GUID *type) = 0;
    virtual HRESULT WINAPI SetType(const GUID &type) = 0;
};
struct IWMBandwidthSharing_ : IWMStreamList_ {
    virtual HRESULT WINAPI GetType(GUID *type) = 0;
    virtual HRESULT WINAPI SetType(const GUID &type) = 0;
    virtual HRESULT WINAPI GetBandwidth(DWORD *bitrate, DWORD *buffer) = 0;
    virtual HRESULT WINAPI SetBandwidth(DWORD bitrate, DWORD buffer) = 0;
};
struct IWMStreamPrioritization_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPriorityRecords(WM_STREAM_PRIORITY_RECORD_ *arr, WORD *count) = 0;
    virtual HRESULT WINAPI SetPriorityRecords(WM_STREAM_PRIORITY_RECORD_ *arr, WORD count) = 0;
};
struct IWMProfile_ : tt::IUnknown {
    virtual HRESULT WINAPI GetVersion(int *version) = 0;
    virtual HRESULT WINAPI GetName(WCHAR *name, DWORD *len) = 0;
    virtual HRESULT WINAPI SetName(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetDescription(WCHAR *desc, DWORD *len) = 0;
    virtual HRESULT WINAPI SetDescription(const WCHAR *desc) = 0;
    virtual HRESULT WINAPI GetStreamCount(DWORD *count) = 0;
    virtual HRESULT WINAPI GetStream(DWORD index, IWMStreamConfig_ **config) = 0;
    virtual HRESULT WINAPI GetStreamByNumber(WORD num, IWMStreamConfig_ **config) = 0;
    virtual HRESULT WINAPI RemoveStream(IWMStreamConfig_ *config) = 0;
    virtual HRESULT WINAPI RemoveStreamByNumber(WORD num) = 0;
    virtual HRESULT WINAPI AddStream(IWMStreamConfig_ *config) = 0;
    virtual HRESULT WINAPI ReconfigStream(IWMStreamConfig_ *config) = 0;
    virtual HRESULT WINAPI CreateNewStream(const GUID &type, IWMStreamConfig_ **config) = 0;
    virtual HRESULT WINAPI GetMutualExclusionCount(DWORD *count) = 0;
    virtual HRESULT WINAPI GetMutualExclusion(DWORD index, tt::IUnknown **me) = 0;
    virtual HRESULT WINAPI RemoveMutualExclusion(tt::IUnknown *me) = 0;
    virtual HRESULT WINAPI AddMutualExclusion(tt::IUnknown *me) = 0;
    virtual HRESULT WINAPI CreateNewMutualExclusion(tt::IUnknown **me) = 0;
};
struct IWMProfile2_ : IWMProfile_ {
    virtual HRESULT WINAPI GetProfileID(GUID *id) = 0;
};
struct IWMProfile3_ : IWMProfile2_ {
    virtual HRESULT WINAPI GetStorageFormat(int *format) = 0;
    virtual HRESULT WINAPI SetStorageFormat(int format) = 0;
    virtual HRESULT WINAPI GetBandwidthSharingCount(DWORD *count) = 0;
    virtual HRESULT WINAPI GetBandwidthSharing(DWORD index, tt::IUnknown **bs) = 0;
    virtual HRESULT WINAPI RemoveBandwidthSharing(tt::IUnknown *bs) = 0;
    virtual HRESULT WINAPI AddBandwidthSharing(tt::IUnknown *bs) = 0;
    virtual HRESULT WINAPI CreateNewBandwidthSharing(tt::IUnknown **bs) = 0;
    virtual HRESULT WINAPI GetStreamPrioritization(tt::IUnknown **sp) = 0;
    virtual HRESULT WINAPI SetStreamPrioritization(tt::IUnknown *sp) = 0;
    virtual HRESULT WINAPI RemoveStreamPrioritization() = 0;
    virtual HRESULT WINAPI CreateNewStreamPrioritization(tt::IUnknown **sp) = 0;
    virtual HRESULT WINAPI GetExpectedPacketCount(QWORD duration, QWORD *packets) = 0;
};
struct IWMHeaderInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetAttributeCount(WORD stream, WORD *count) = 0;
    virtual HRESULT WINAPI GetAttributeByIndex(WORD index, WORD *stream, WCHAR *name, WORD *name_len, int *type, BYTE *value, WORD *len) = 0;
    virtual HRESULT WINAPI GetAttributeByName(WORD *stream, const WCHAR *name, int *type, BYTE *value, WORD *len) = 0;
    virtual HRESULT WINAPI SetAttribute(WORD stream, const WCHAR *name, int type, const BYTE *value, WORD len) = 0;
    virtual HRESULT WINAPI GetMarkerCount(WORD *count) = 0;
    virtual HRESULT WINAPI GetMarker(WORD index, WCHAR *name, WORD *name_len, QWORD *time) = 0;
    virtual HRESULT WINAPI AddMarker(const WCHAR *name, QWORD time) = 0;
    virtual HRESULT WINAPI RemoveMarker(WORD index) = 0;
    virtual HRESULT WINAPI GetScriptCount(WORD *count) = 0;
    virtual HRESULT WINAPI GetScript(WORD index, WCHAR *type, WORD *type_len, WCHAR *cmd, WORD *cmd_len, QWORD *time) = 0;
    virtual HRESULT WINAPI AddScript(const WCHAR *type, const WCHAR *cmd, QWORD time) = 0;
    virtual HRESULT WINAPI RemoveScript(WORD index) = 0;
};
struct IWMHeaderInfo2_ : IWMHeaderInfo_ {
    virtual HRESULT WINAPI GetCodecInfoCount(DWORD *count) = 0;
    virtual HRESULT WINAPI GetCodecInfo(DWORD index, WORD *name_len, WCHAR *name, WORD *desc_len, WCHAR *desc, int *type, WORD *info_len, BYTE *info) = 0;
};
struct IWMHeaderInfo3_ : IWMHeaderInfo2_ {
    virtual HRESULT WINAPI GetAttributeCountEx(WORD stream, WORD *count) = 0;
    virtual HRESULT WINAPI GetAttributeIndices(WORD stream, const WCHAR *name, WORD *lang, WORD *indices, WORD *count) = 0;
    virtual HRESULT WINAPI GetAttributeByIndexEx(WORD stream, WORD index, WCHAR *name, WORD *name_len, int *type, WORD *lang, BYTE *value, DWORD *len) = 0;
    virtual HRESULT WINAPI ModifyAttribute(WORD stream, WORD index, int type, WORD lang, const BYTE *value, DWORD len) = 0;
    virtual HRESULT WINAPI AddAttribute(WORD stream, const WCHAR *name, WORD *index, int type, WORD lang, const BYTE *value, DWORD len) = 0;
    virtual HRESULT WINAPI DeleteAttribute(WORD stream, WORD index) = 0;
    virtual HRESULT WINAPI AddCodecInfo(const WCHAR *name, const WCHAR *desc, int type, WORD info_len, BYTE *info) = 0;
};
struct IWMReaderAllocatorEx_ : tt::IUnknown {
    virtual HRESULT WINAPI AllocateForStreamEx(WORD stream, DWORD size, INSSBuffer_ **buf, DWORD flags, QWORD time, QWORD duration, void *ctx) = 0;
    virtual HRESULT WINAPI AllocateForOutputEx(DWORD output, DWORD size, INSSBuffer_ **buf, DWORD flags, QWORD time, QWORD duration, void *ctx) = 0;
};
struct IWMReaderCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI OnStatus(int status, HRESULT hr, int type, BYTE *value, void *ctx) = 0;
    virtual HRESULT WINAPI OnSample(DWORD output, QWORD time, QWORD duration, DWORD flags, INSSBuffer_ *sample, void *ctx) = 0;
};
struct IWMReaderCallbackAdvanced_ : tt::IUnknown {
    virtual HRESULT WINAPI OnStreamSample(WORD stream, QWORD time, QWORD duration, DWORD flags, INSSBuffer_ *sample, void *ctx) = 0;
    virtual HRESULT WINAPI OnTime(QWORD time, void *ctx) = 0;
    virtual HRESULT WINAPI OnStreamSelection(WORD count, WORD *streams, int *selections, void *ctx) = 0;
    virtual HRESULT WINAPI OnOutputPropsChanged(DWORD output, WM_MEDIA_TYPE_ *mt, void *ctx) = 0;
    virtual HRESULT WINAPI AllocateForStream(WORD stream, DWORD size, INSSBuffer_ **buf, void *ctx) = 0;
    virtual HRESULT WINAPI AllocateForOutput(DWORD output, DWORD size, INSSBuffer_ **buf, void *ctx) = 0;
};
struct IWMSyncReader_ : tt::IUnknown {
    virtual HRESULT WINAPI Open(const WCHAR *path) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI SetRange(QWORD start, LONGLONG duration) = 0;
    virtual HRESULT WINAPI SetRangeByFrame(WORD stream, QWORD frame, LONGLONG frames) = 0;
    virtual HRESULT WINAPI GetNextSample(WORD stream, INSSBuffer_ **sample, QWORD *time, QWORD *duration, DWORD *flags, DWORD *output, WORD *stream_out) = 0;
    virtual HRESULT WINAPI SetStreamsSelected(WORD count, WORD *streams, int *selections) = 0;
    virtual HRESULT WINAPI GetStreamSelected(WORD stream, int *selection) = 0;
    virtual HRESULT WINAPI SetReadStreamSamples(WORD stream, BOOL compressed) = 0;
    virtual HRESULT WINAPI GetReadStreamSamples(WORD stream, BOOL *compressed) = 0;
    virtual HRESULT WINAPI GetOutputSetting(DWORD output, const WCHAR *name, int *type, BYTE *value, WORD *len) = 0;
    virtual HRESULT WINAPI SetOutputSetting(DWORD output, const WCHAR *name, int type, const BYTE *value, WORD len) = 0;
    virtual HRESULT WINAPI GetOutputCount(DWORD *count) = 0;
    virtual HRESULT WINAPI GetOutputProps(DWORD output, IWMOutputMediaProps_ **props) = 0;
    virtual HRESULT WINAPI SetOutputProps(DWORD output, IWMOutputMediaProps_ *props) = 0;
    virtual HRESULT WINAPI GetOutputFormatCount(DWORD output, DWORD *count) = 0;
    virtual HRESULT WINAPI GetOutputFormat(DWORD output, DWORD index, IWMOutputMediaProps_ **props) = 0;
    virtual HRESULT WINAPI GetOutputNumberForStream(WORD stream, DWORD *output) = 0;
    virtual HRESULT WINAPI GetStreamNumberForOutput(DWORD output, WORD *stream) = 0;
    virtual HRESULT WINAPI GetMaxOutputSampleSize(DWORD output, DWORD *max) = 0;
    virtual HRESULT WINAPI GetMaxStreamSampleSize(WORD stream, DWORD *max) = 0;
    virtual HRESULT WINAPI OpenStream(IStream_ *stream) = 0;
};
struct IWMSyncReader2_ : IWMSyncReader_ {
    virtual HRESULT WINAPI SetRangeByTimecode(WORD stream, void *start, void *end) = 0;
    virtual HRESULT WINAPI SetRangeByFrameEx(WORD stream, QWORD frame, LONGLONG frames, QWORD *start) = 0;
    virtual HRESULT WINAPI SetAllocateForOutput(DWORD output, IWMReaderAllocatorEx_ *alloc) = 0;
    virtual HRESULT WINAPI GetAllocateForOutput(DWORD output, IWMReaderAllocatorEx_ **alloc) = 0;
    virtual HRESULT WINAPI SetAllocateForStream(DWORD stream, IWMReaderAllocatorEx_ *alloc) = 0;
    virtual HRESULT WINAPI GetAllocateForStream(DWORD stream, IWMReaderAllocatorEx_ **alloc) = 0;
};
struct IWMReader_ : tt::IUnknown {
    virtual HRESULT WINAPI Open(const WCHAR *url, IWMReaderCallback_ *cb, void *ctx) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI GetOutputCount(DWORD *count) = 0;
    virtual HRESULT WINAPI GetOutputProps(DWORD output, IWMOutputMediaProps_ **props) = 0;
    virtual HRESULT WINAPI SetOutputProps(DWORD output, IWMOutputMediaProps_ *props) = 0;
    virtual HRESULT WINAPI GetOutputFormatCount(DWORD output, DWORD *count) = 0;
    virtual HRESULT WINAPI GetOutputFormat(DWORD output, DWORD index, IWMOutputMediaProps_ **props) = 0;
    virtual HRESULT WINAPI Start(QWORD start, QWORD duration, float rate, void *ctx) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Resume() = 0;
};
struct IWMReaderAdvanced_ : tt::IUnknown {
    virtual HRESULT WINAPI SetUserProvidedClock(BOOL user) = 0;
    virtual HRESULT WINAPI GetUserProvidedClock(BOOL *user) = 0;
    virtual HRESULT WINAPI DeliverTime(QWORD time) = 0;
    virtual HRESULT WINAPI SetManualStreamSelection(BOOL manual) = 0;
    virtual HRESULT WINAPI GetManualStreamSelection(BOOL *manual) = 0;
    virtual HRESULT WINAPI SetStreamsSelected(WORD count, WORD *streams, int *selections) = 0;
    virtual HRESULT WINAPI GetStreamSelected(WORD stream, int *selection) = 0;
    virtual HRESULT WINAPI SetReceiveSelectionCallbacks(BOOL get) = 0;
    virtual HRESULT WINAPI GetReceiveSelectionCallbacks(BOOL *get) = 0;
    virtual HRESULT WINAPI SetReceiveStreamSamples(WORD stream, BOOL receive) = 0;
    virtual HRESULT WINAPI GetReceiveStreamSamples(WORD stream, BOOL *receive) = 0;
    virtual HRESULT WINAPI SetAllocateForOutput(DWORD output, BOOL allocate) = 0;
    virtual HRESULT WINAPI GetAllocateForOutput(DWORD output, BOOL *allocate) = 0;
    virtual HRESULT WINAPI SetAllocateForStream(WORD stream, BOOL allocate) = 0;
    virtual HRESULT WINAPI GetAllocateForStream(WORD stream, BOOL *allocate) = 0;
    virtual HRESULT WINAPI GetStatistics(void *stats) = 0;
    virtual HRESULT WINAPI SetClientInfo(void *info) = 0;
    virtual HRESULT WINAPI GetMaxOutputSampleSize(DWORD output, DWORD *max) = 0;
    virtual HRESULT WINAPI GetMaxStreamSampleSize(WORD stream, DWORD *max) = 0;
    virtual HRESULT WINAPI NotifyLateDelivery(QWORD lateness) = 0;
};
struct IWMReaderAdvanced2_ : IWMReaderAdvanced_ {
    virtual HRESULT WINAPI SetPlayMode(int mode) = 0;
    virtual HRESULT WINAPI GetPlayMode(int *mode) = 0;
    virtual HRESULT WINAPI GetBufferProgress(DWORD *percent, QWORD *buffering) = 0;
    virtual HRESULT WINAPI GetDownloadProgress(DWORD *percent, QWORD *bytes, QWORD *download) = 0;
    virtual HRESULT WINAPI GetSaveAsProgress(DWORD *percent) = 0;
    virtual HRESULT WINAPI SaveFileAs(const WCHAR *path) = 0;
    virtual HRESULT WINAPI GetProtocolName(WCHAR *name, DWORD *len) = 0;
    virtual HRESULT WINAPI StartAtMarker(WORD marker, QWORD duration, float rate, void *ctx) = 0;
    virtual HRESULT WINAPI GetOutputSetting(DWORD output, const WCHAR *name, int *type, BYTE *value, WORD *len) = 0;
    virtual HRESULT WINAPI SetOutputSetting(DWORD output, const WCHAR *name, int type, const BYTE *value, WORD len) = 0;
    virtual HRESULT WINAPI Preroll(QWORD start, QWORD duration, float rate) = 0;
    virtual HRESULT WINAPI SetLogClientID(BOOL log) = 0;
    virtual HRESULT WINAPI GetLogClientID(BOOL *log) = 0;
    virtual HRESULT WINAPI StopBuffering() = 0;
    virtual HRESULT WINAPI OpenStream(IStream_ *stream, IWMReaderCallback_ *cb, void *ctx) = 0;
};
struct IWMReaderAdvanced3_ : IWMReaderAdvanced2_ {
    virtual HRESULT WINAPI StopNetStreaming() = 0;
    virtual HRESULT WINAPI StartAtPosition(WORD stream, void *start, void *dur, int fmt, float rate, void *ctx) = 0;
};
struct IWMReaderAdvanced4_ : IWMReaderAdvanced3_ {
    virtual HRESULT WINAPI GetLanguageCount(DWORD out, WORD *count) = 0;
    virtual HRESULT WINAPI GetLanguage(DWORD out, WORD lang, WCHAR *str, WORD *len) = 0;
    virtual HRESULT WINAPI GetMaxSpeedFactor(double *factor) = 0;
    virtual HRESULT WINAPI IsUsingFastCache(BOOL *fast) = 0;
    virtual HRESULT WINAPI AddLogParam(const WCHAR *ns, const WCHAR *name, const WCHAR *val) = 0;
    virtual HRESULT WINAPI SendLogParams() = 0;
    virtual HRESULT WINAPI CanSaveFileAs(BOOL *can) = 0;
    virtual HRESULT WINAPI CancelSaveFileAs() = 0;
    virtual HRESULT WINAPI GetURL(WCHAR *url, DWORD *len) = 0;
};
struct IWMReaderAdvanced5_ : IWMReaderAdvanced4_ {
    virtual HRESULT WINAPI SetPlayerHook(DWORD out, tt::IUnknown *hook) = 0;
};
struct IWMReaderAdvanced6_ : IWMReaderAdvanced5_ {
    virtual HRESULT WINAPI SetProtectStreamSamples(BYTE *cert, DWORD cert_len, DWORD cert_type, DWORD flags, BYTE *iv, DWORD *iv_len) = 0;
};
struct IReferenceClock_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTime(LONGLONG *t) = 0;
    virtual HRESULT WINAPI AdviseTime(LONGLONG base, LONGLONG off, HANDLE ev, DWORD_PTR *cookie) = 0;
    virtual HRESULT WINAPI AdvisePeriodic(LONGLONG start, LONGLONG period, HANDLE sem, DWORD_PTR *cookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD_PTR cookie) = 0;
};
struct IWMLanguageList_ : tt::IUnknown {
    virtual HRESULT WINAPI GetLanguageCount(WORD *count) = 0;
    virtual HRESULT WINAPI GetLanguageDetails(WORD idx, WCHAR *lang, WORD *len) = 0;
    virtual HRESULT WINAPI AddLanguageByRFC1766String(const WCHAR *lang, WORD *idx) = 0;
};
struct IWMPacketSize_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMaxPacketSize(DWORD *size) = 0;
    virtual HRESULT WINAPI SetMaxPacketSize(DWORD size) = 0;
};
struct IWMPacketSize2_ : IWMPacketSize_ {
    virtual HRESULT WINAPI GetMinPacketSize(DWORD *size) = 0;
    virtual HRESULT WINAPI SetMinPacketSize(DWORD size) = 0;
};
struct IWMReaderPlaylistBurn_ : tt::IUnknown {
    virtual HRESULT WINAPI InitPlaylistBurn(DWORD count, const WCHAR **files, tt::IUnknown *cb, void *ctx) = 0;
    virtual HRESULT WINAPI GetInitResults(DWORD count, HRESULT *stat) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI EndPlaylistBurn(HRESULT hr) = 0;
};
struct IWMReaderTimecode_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTimecodeRangeCount(WORD num, WORD *count) = 0;
    virtual HRESULT WINAPI GetTimecodeRangeBounds(WORD stream, WORD range, DWORD *start, DWORD *end) = 0;
};
struct IWMReaderAccelerator_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCodecInterface(DWORD out, const GUID &riid, void **codec) = 0;
    virtual HRESULT WINAPI Notify(DWORD out, WM_MEDIA_TYPE_ *mt) = 0;
};
struct IWMReaderStreamClock_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTime(QWORD *now) = 0;
    virtual HRESULT WINAPI SetTimer(QWORD when, void *param, DWORD *id) = 0;
    virtual HRESULT WINAPI KillTimer(DWORD id) = 0;
};
struct IWMReaderTypeNegotiation_ : tt::IUnknown {
    virtual HRESULT WINAPI TryOutputProps(DWORD out, IWMOutputMediaProps_ *props) = 0;
};
struct IWMReaderNetworkConfig_ : tt::IUnknown {
    virtual HRESULT WINAPI GetBufferingTime(QWORD *t) = 0;
    virtual HRESULT WINAPI SetBufferingTime(QWORD t) = 0;
    virtual HRESULT WINAPI GetUDPPortRanges(void *arr, DWORD *n) = 0;
    virtual HRESULT WINAPI SetUDPPortRanges(void *arr, DWORD n) = 0;
    virtual HRESULT WINAPI GetProxySettings(const WCHAR *proto, int *proxy) = 0;
    virtual HRESULT WINAPI SetProxySettings(const WCHAR *proto, int proxy) = 0;
    virtual HRESULT WINAPI GetProxyHostName(const WCHAR *proto, WCHAR *host, DWORD *sz) = 0;
    virtual HRESULT WINAPI SetProxyHostName(const WCHAR *proto, const WCHAR *host) = 0;
    virtual HRESULT WINAPI GetProxyPort(const WCHAR *proto, DWORD *port) = 0;
    virtual HRESULT WINAPI SetProxyPort(const WCHAR *proto, DWORD port) = 0;
    virtual HRESULT WINAPI GetProxyExceptionList(const WCHAR *proto, WCHAR *exc, DWORD *cnt) = 0;
    virtual HRESULT WINAPI SetProxyExceptionList(const WCHAR *proto, const WCHAR *exc) = 0;
    virtual HRESULT WINAPI GetProxyBypassForLocal(const WCHAR *proto, BOOL *bypass) = 0;
    virtual HRESULT WINAPI SetProxyBypassForLocal(const WCHAR *proto, BOOL bypass) = 0;
    virtual HRESULT WINAPI GetForceRerunAutoProxyDetection(BOOL *det) = 0;
    virtual HRESULT WINAPI SetForceRerunAutoProxyDetection(BOOL det) = 0;
    virtual HRESULT WINAPI GetEnableMulticast(BOOL *m) = 0;
    virtual HRESULT WINAPI SetEnableMulticast(BOOL m) = 0;
    virtual HRESULT WINAPI GetEnableHTTP(BOOL *e) = 0;
    virtual HRESULT WINAPI SetEnableHTTP(BOOL e) = 0;
    virtual HRESULT WINAPI GetEnableUDP(BOOL *e) = 0;
    virtual HRESULT WINAPI SetEnableUDP(BOOL e) = 0;
    virtual HRESULT WINAPI GetEnableTCP(BOOL *e) = 0;
    virtual HRESULT WINAPI SetEnableTCP(BOOL e) = 0;
    virtual HRESULT WINAPI ResetProtocolRollover() = 0;
    virtual HRESULT WINAPI GetConnectionBandwidth(DWORD *bw) = 0;
    virtual HRESULT WINAPI SetConnectionBandwidth(DWORD bw) = 0;
    virtual HRESULT WINAPI GetNumProtocolsSupported(DWORD *n) = 0;
    virtual HRESULT WINAPI GetSupportedProtocolName(DWORD i, WCHAR *p, DWORD *sz) = 0;
    virtual HRESULT WINAPI AddLoggingUrl(const WCHAR *url) = 0;
    virtual HRESULT WINAPI GetLoggingUrl(DWORD i, WCHAR *url, DWORD *sz) = 0;
    virtual HRESULT WINAPI GetLoggingUrlCount(DWORD *n) = 0;
    virtual HRESULT WINAPI ResetLoggingUrlList() = 0;
};
struct IWMReaderNetworkConfig2_ : IWMReaderNetworkConfig_ {
    virtual HRESULT WINAPI GetEnableContentCaching(BOOL *e) = 0;
    virtual HRESULT WINAPI SetEnableContentCaching(BOOL e) = 0;
    virtual HRESULT WINAPI GetEnableFastCache(BOOL *e) = 0;
    virtual HRESULT WINAPI SetEnableFastCache(BOOL e) = 0;
    virtual HRESULT WINAPI GetAcceleratedStreamingDuration(QWORD *d) = 0;
    virtual HRESULT WINAPI SetAcceleratedStreamingDuration(QWORD d) = 0;
    virtual HRESULT WINAPI GetAutoReconnectLimit(DWORD *l) = 0;
    virtual HRESULT WINAPI SetAutoReconnectLimit(DWORD l) = 0;
    virtual HRESULT WINAPI GetEnableResends(BOOL *e) = 0;
    virtual HRESULT WINAPI SetEnableResends(BOOL e) = 0;
    virtual HRESULT WINAPI GetEnableThinning(BOOL *e) = 0;
    virtual HRESULT WINAPI SetEnableThinning(BOOL e) = 0;
    virtual HRESULT WINAPI GetMaxNetPacketSize(DWORD *sz) = 0;
};
struct IWMProfileManager_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateEmptyProfile(int version, IWMProfile_ **profile) = 0;
    virtual HRESULT WINAPI LoadProfileByID(const GUID &id, IWMProfile_ **profile) = 0;
    virtual HRESULT WINAPI LoadProfileByData(const WCHAR *data, IWMProfile_ **profile) = 0;
    virtual HRESULT WINAPI SaveProfile(IWMProfile_ *profile, WCHAR *data, DWORD *len) = 0;
    virtual HRESULT WINAPI GetSystemProfileCount(DWORD *count) = 0;
    virtual HRESULT WINAPI LoadSystemProfile(DWORD index, IWMProfile_ **profile) = 0;
};
struct IWMProfileManager2_ : IWMProfileManager_ {
    virtual HRESULT WINAPI GetSystemProfileVersion(int *version) = 0;
    virtual HRESULT WINAPI SetSystemProfileVersion(int version) = 0;
};
struct IWMMetadataEditor_ : tt::IUnknown {
    virtual HRESULT WINAPI Open(const WCHAR *path) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI Flush() = 0;
};
struct IWMMetadataEditor2_ : IWMMetadataEditor_ {
    virtual HRESULT WINAPI OpenEx(const WCHAR *path, DWORD access, DWORD share) = 0;
};
struct IWMWriter_ : tt::IUnknown {
    virtual HRESULT WINAPI SetProfileByID(const GUID &guidProfile) = 0;
    virtual HRESULT WINAPI SetProfile(IWMProfile_ *pProfile) = 0;
    virtual HRESULT WINAPI SetOutputFilename(const WCHAR *pwszFilename) = 0;
    virtual HRESULT WINAPI GetInputCount(DWORD *pcInputs) = 0;
    virtual HRESULT WINAPI GetInputProps(DWORD dwInputNum, IWMMediaProps_ **ppInput) = 0;
    virtual HRESULT WINAPI SetInputProps(DWORD dwInputNum, IWMMediaProps_ *pInput) = 0;
    virtual HRESULT WINAPI GetInputFormatCount(DWORD dwInputNumber, DWORD *pcFormats) = 0;
    virtual HRESULT WINAPI GetInputFormat(DWORD dwInputNumber, DWORD dwFormatNumber, IWMMediaProps_ **pProps) = 0;
    virtual HRESULT WINAPI BeginWriting() = 0;
    virtual HRESULT WINAPI EndWriting() = 0;
    virtual HRESULT WINAPI AllocateSample(DWORD dwSampleSize, INSSBuffer_ **ppSample) = 0;
    virtual HRESULT WINAPI WriteSample(DWORD dwInputNum, QWORD cnsSampleTime, DWORD dwFlags, INSSBuffer_ *pSample) = 0;
    virtual HRESULT WINAPI Flush() = 0;
};
struct IWMWriterAdvanced_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSinkCount(DWORD *pcSinks) = 0;
    virtual HRESULT WINAPI GetSink(DWORD dwSinkNum, tt::IUnknown **ppSink) = 0;
    virtual HRESULT WINAPI AddSink(tt::IUnknown *pSink) = 0;
    virtual HRESULT WINAPI RemoveSink(tt::IUnknown *pSink) = 0;
    virtual HRESULT WINAPI WriteStreamSample(WORD wStreamNum, QWORD cnsSampleTime, DWORD msSampleSendTime, QWORD cnsSampleDuration, DWORD dwFlags, INSSBuffer_ *pSample) = 0;
    virtual HRESULT WINAPI SetLiveSource(BOOL fIsLiveSource) = 0;
    virtual HRESULT WINAPI IsRealTime(BOOL *pfRealTime) = 0;
    virtual HRESULT WINAPI GetWriterTime(QWORD *pCurrentTime) = 0;
    virtual HRESULT WINAPI GetStatistics(WORD wStreamNum, void *pStats) = 0;
    virtual HRESULT WINAPI SetSyncTolerance(DWORD msWindow) = 0;
    virtual HRESULT WINAPI GetSyncTolerance(DWORD *pmsWindow) = 0;
};
struct IWMWriterAdvanced2_ : IWMWriterAdvanced_ {
    virtual HRESULT WINAPI GetInputSetting(DWORD dwInputNum, const WCHAR *pszName, int *pType, BYTE *pValue, WORD *pcbLength) = 0;
    virtual HRESULT WINAPI SetInputSetting(DWORD dwInputNum, const WCHAR *pszName, int Type, const BYTE *pValue, WORD cbLength) = 0;
};
struct IWMWriterAdvanced3_ : IWMWriterAdvanced2_ {
    virtual HRESULT WINAPI GetStatisticsEx(WORD wStreamNum, void *pStats) = 0;
    virtual HRESULT WINAPI SetNonBlocking() = 0;
};
struct IWMWriterPreprocess_ : tt::IUnknown {
    virtual HRESULT WINAPI GetMaxPreprocessingPasses(DWORD input, DWORD flags, DWORD *passes) = 0;
    virtual HRESULT WINAPI SetNumPreprocessingPasses(DWORD input, DWORD flags, DWORD passes) = 0;
    virtual HRESULT WINAPI BeginPreprocessingPass(DWORD input, DWORD flags) = 0;
    virtual HRESULT WINAPI PreprocessSample(DWORD input, QWORD sample_time, DWORD flags, INSSBuffer_ *sample) = 0;
    virtual HRESULT WINAPI EndPreprocessingPass(DWORD input, DWORD flags) = 0;
};
struct IWMIndexer_ : tt::IUnknown {
    virtual HRESULT WINAPI StartIndexing(const WCHAR *url, tt::IUnknown *cb, void *ctx) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
};
struct IWMIndexer2_ : IWMIndexer_ {
    virtual HRESULT WINAPI Configure(WORD stream, int index_type, void *interval, void *type) = 0;
};
struct IWMWriterSink_ : tt::IUnknown {
    virtual HRESULT WINAPI OnHeader(INSSBuffer_ *header) = 0;
    virtual HRESULT WINAPI IsRealTime(BOOL *real_time) = 0;
    virtual HRESULT WINAPI AllocateDataUnit(DWORD size, INSSBuffer_ **unit) = 0;
    virtual HRESULT WINAPI OnDataUnit(INSSBuffer_ *unit) = 0;
    virtual HRESULT WINAPI OnEndWriting() = 0;
};
struct IWMWriterFileSink_ : IWMWriterSink_ {
    virtual HRESULT WINAPI Open(const WCHAR *filename) = 0;
};
struct IWMWriterNetworkSink_ : IWMWriterSink_ {
    virtual HRESULT WINAPI SetMaximumClients(DWORD max_clients) = 0;
    virtual HRESULT WINAPI GetMaximumClients(DWORD *max_clients) = 0;
    virtual HRESULT WINAPI SetNetworkProtocol(int proto) = 0;
    virtual HRESULT WINAPI GetNetworkProtocol(int *proto) = 0;
    virtual HRESULT WINAPI GetHostURL(WCHAR *url, DWORD *len) = 0;
    virtual HRESULT WINAPI Open(DWORD *port) = 0;
    virtual HRESULT WINAPI Disconnect() = 0;
    virtual HRESULT WINAPI Close() = 0;
};
struct IWMWriterPushSink_ : IWMWriterSink_ {
    virtual HRESULT WINAPI Connect(const WCHAR *url, const WCHAR *tmpl, BOOL auto_destroy) = 0;
    virtual HRESULT WINAPI Disconnect() = 0;
    virtual HRESULT WINAPI EndSession() = 0;
};

#define WM_IID(name, a) TT_GUID(name, a, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff)
WM_IID(IID_IWMReaderCallback, 0x96406bd8); WM_IID(IID_IWMReaderCallbackAdvanced, 0x96406beb);
WM_IID(IID_IWMStreamConfig, 0x96406bdc); WM_IID(IID_IWMProfile, 0x96406bdb); WM_IID(IID_IWMMediaProps, 0x96406bce);
WM_IID(IID_IWMStreamList, 0x96406bdd); WM_IID(IID_IWMMutualExclusion, 0x96406bde);
TT_GUID(IID_IWMBandwidthSharing, 0xad694af1, 0xf8d9, 0x42f8, 0xbc, 0x47, 0x70, 0x31, 0x1b, 0x0c, 0x4f, 0x9e);
TT_GUID(IID_IWMStreamPrioritization, 0x8c1c6090, 0xf9a8, 0x4748, 0x8e, 0xc3, 0xdd, 0x11, 0x08, 0xba, 0x1e, 0x77);
WM_IID(IID_IWMOutputMediaProps, 0x96406bd7); WM_IID(IID_IWMMetadataEditor, 0x96406bd9); WM_IID(IID_IWMReader, 0x96406bd6);
WM_IID(IID_IWMReaderAdvanced, 0x96406bea); WM_IID(IID_IWMHeaderInfo, 0x96406bda);
WM_IID(IID_IWMWriter, 0x96406bd4); WM_IID(IID_IWMWriterAdvanced, 0x96406be3);
WM_IID(IID_IWMWriterSink, 0x96406be4); WM_IID(IID_IWMWriterFileSink, 0x96406be5); WM_IID(IID_IWMWriterNetworkSink, 0x96406be7);
TT_GUID(IID_IWMIndexer, 0x6d7cdc71, 0x9888, 0x11d3, 0x8e, 0xdc, 0x00, 0xc0, 0x4f, 0x61, 0x09, 0xcf);
TT_GUID(IID_IWMIndexer2, 0xb70f1e42, 0x6255, 0x4df0, 0xa6, 0xb9, 0x02, 0xb2, 0x12, 0xd9, 0xe2, 0xbb);
TT_GUID(IID_IWMWriterPushSink, 0xdc10e6a5, 0x072c, 0x467d, 0xbf, 0x57, 0x63, 0x30, 0xa9, 0xdd, 0xe1, 0x2a);
TT_GUID(IID_IWMWriterAdvanced2, 0x962dc1ec, 0xc046, 0x4db8, 0x9c, 0xc7, 0x26, 0xce, 0xae, 0x50, 0x08, 0x17);
TT_GUID(IID_IWMWriterAdvanced3, 0x2cd6492d, 0x7c37, 0x4e76, 0x9d, 0x3b, 0x59, 0x26, 0x11, 0x83, 0xa2, 0x2e);
TT_GUID(IID_IWMWriterPreprocess, 0xfc54a285, 0x38c4, 0x45b5, 0xaa, 0x23, 0x85, 0xb9, 0xf7, 0xcb, 0x42, 0x4b);
TT_GUID(IID_IWMStatusCallback, 0x6d7cdc70, 0x9888, 0x11d3, 0x8e, 0xdc, 0x00, 0xc0, 0x4f, 0x61, 0x09, 0xcf);
TT_GUID(IID_IWMProfile2, 0x07e72d33, 0xd94e, 0x4be7, 0x88, 0x43, 0x60, 0xae, 0x5f, 0xf7, 0xe5, 0xf5);
TT_GUID(IID_IWMProfile3, 0x00ef96cc, 0xa461, 0x4546, 0x8b, 0xcd, 0xc9, 0xa2, 0x8f, 0x0e, 0x06, 0xf5);
TT_GUID(IID_IWMProfileManager, 0xd16679f2, 0x6ca0, 0x472d, 0x8d, 0x31, 0x2f, 0x5d, 0x55, 0xae, 0xe1, 0x55);
TT_GUID(IID_IWMProfileManager2, 0x7a924e51, 0x73c1, 0x494d, 0x80, 0x19, 0x23, 0xd3, 0x7e, 0xd9, 0xb8, 0x9a);
TT_GUID(IID_IWMReaderAdvanced2, 0xae14a945, 0xb90c, 0x4d0d, 0x91, 0x27, 0x80, 0xd6, 0x65, 0xf7, 0xd7, 0x3e);
TT_GUID(IID_IWMReaderAdvanced3, 0x5dc0674b, 0xf04b, 0x4a4e, 0x9f, 0x2a, 0xb1, 0xaf, 0xde, 0x2c, 0x81, 0x00);
TT_GUID(IID_IWMReaderAdvanced4, 0x945a76a2, 0x12ae, 0x4d48, 0xbd, 0x3c, 0xcd, 0x1d, 0x90, 0x39, 0x9b, 0x85);
TT_GUID(IID_IWMReaderAdvanced5, 0x24c44db0, 0x55d1, 0x49ae, 0xa5, 0xcc, 0xf1, 0x38, 0x15, 0xe3, 0x63, 0x63);
TT_GUID(IID_IWMReaderAdvanced6, 0x18a2e7f8, 0x428f, 0x4acd, 0x8a, 0x00, 0xe6, 0x46, 0x39, 0xbc, 0x93, 0xde);
TT_GUID(IID_IReferenceClock, 0x56a86897, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(IID_IWMLanguageList, 0xdf683f00, 0x2d49, 0x4d8e, 0x92, 0xb7, 0xfb, 0x19, 0xf6, 0xa0, 0xdc, 0x57);
TT_GUID(IID_IWMPacketSize, 0xcdfb97ab, 0x188f, 0x40b3, 0xb6, 0x43, 0x5b, 0x79, 0x03, 0x97, 0x5c, 0x59);
TT_GUID(IID_IWMPacketSize2, 0x8bfc2b9e, 0xb646, 0x4233, 0xa8, 0x77, 0x1c, 0x6a, 0x07, 0x96, 0x69, 0xdc);
TT_GUID(IID_IWMReaderPlaylistBurn, 0xf28c0300, 0x9baa, 0x4477, 0xa8, 0x46, 0x17, 0x44, 0xd9, 0xcb, 0xf5, 0x33);
TT_GUID(IID_IWMReaderTimecode, 0xf369e2f0, 0xe081, 0x4fe6, 0x84, 0x50, 0xb8, 0x10, 0xb2, 0xf4, 0x10, 0xd1);
TT_GUID(IID_IWMReaderAccelerator, 0xbddc4d08, 0x944d, 0x4d52, 0xa6, 0x12, 0x46, 0xc3, 0xfd, 0xa0, 0x7d, 0xd4);
WM_IID(IID_IWMReaderNetworkConfig, 0x96406bec);
TT_GUID(IID_IWMReaderNetworkConfig2, 0xd979a853, 0x042b, 0x4050, 0x83, 0x87, 0xc9, 0x39, 0xdb, 0x22, 0x01, 0x3f);
WM_IID(IID_IWMReaderStreamClock, 0x96406bed);
TT_GUID(IID_IWMReaderTypeNegotiation, 0xfdbe5592, 0x81a1, 0x41ea, 0x93, 0xbd, 0x73, 0x5c, 0xad, 0x1a, 0xdc, 0x05);
TT_GUID(IID_IWMSyncReader, 0x9397f121, 0x7705, 0x4dc9, 0xb0, 0x49, 0x98, 0xb6, 0x98, 0x18, 0x84, 0x14);
TT_GUID(IID_IWMSyncReader2, 0xfaed3d21, 0x1b6b, 0x4af7, 0x8c, 0xb6, 0x3e, 0x18, 0x9b, 0xbc, 0x18, 0x7b);
TT_GUID(IID_IWMHeaderInfo2, 0x15cf9781, 0x454e, 0x482e, 0xb3, 0x93, 0x85, 0xfa, 0xe4, 0x87, 0xa8, 0x10);
TT_GUID(IID_IWMHeaderInfo3, 0x15cc68e3, 0x27cc, 0x4ecd, 0xb2, 0x22, 0x3f, 0x5d, 0x02, 0xd8, 0x0b, 0xd5);
TT_GUID(IID_IWMMetadataEditor2, 0x203cffe3, 0x2e18, 0x4fdf, 0xb5, 0x9d, 0x6e, 0x71, 0x53, 0x05, 0x34, 0xcf);
TT_GUID(IID_INSSBuffer, 0xe1cd3524, 0x03d7, 0x11d2, 0x9e, 0xed, 0x00, 0x60, 0x97, 0xd2, 0xd7, 0xcf);
/* DirectShow types (uuids.h) */
TT_GUID(FORMAT_VideoInfo, 0x05589f80, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(MEDIASUBTYPE_RGB24, 0xe436eb7d, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_RGB32, 0xe436eb7e, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);

namespace {

/* a FOURCC/format-tag media subtype ({XXXXXXXX-0000-0010-8000-00AA00389B71}) */
GUID fourcc_guid(DWORD fcc) { GUID g = MFAudioFormat_PCM; g.d1 = fcc; return g; }

/* UTF-16 copy-out with the SDK's size protocol: NULL buffer asks for the size (characters with the NUL) */
template <class N> HRESULT copy_wstr(const std::string &s, WCHAR *buf, N *len)
{
    if (!len) return E_INVALIDARG;
    N cap = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&cap, len, sizeof(cap))) return E_POINTER;
    asm volatile("" : "+r"(cap));
    tt::U16 w(s.c_str());
    if (!w.c_str()) return E_OUTOFMEMORY;
    size_t n = tt_wcslen(w.c_str()) + 1;
    if (n > (size_t)std::numeric_limits<N>::max()) return ASF_E_BUFFERTOOSMALL;
    N nn = (N)n;
    if (!buf) return tt_poke_copy(len, &nn, sizeof(nn)) ? S_OK : E_POINTER;
    if ((size_t)cap < n) return tt_poke_copy(len, &nn, sizeof(nn)) ? ASF_E_BUFFERTOOSMALL : E_POINTER;
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(n, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes) ||
        !tt_poke_copy(buf, w.c_str(), bytes))
        return E_POINTER;
    return tt_poke_copy(len, &nn, sizeof(nn)) ? S_OK : E_POINTER;
}

static int wmv_open_regular_out(const char *path, int flags, mode_t mode)
{
    bool trunc = (flags & O_TRUNC) != 0;
    int oflags = (flags & ~O_TRUNC) | O_NONBLOCK | O_CLOEXEC;
    int fd = tt_open_eintr(path, oflags, mode);
    if (fd < 0) return -1;
    struct stat st{};
    if (fstat(fd, &st) != 0) { int e = errno; ::close(fd); errno = e; return -1; }
    if (!S_ISREG(st.st_mode)) { ::close(fd); errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; return -1; }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    if (trunc && tt_ftruncate_eintr(fd, 0) != 0) { int e = errno; ::close(fd); errno = e; return -1; }
    return fd;
}

/* ================================================================== media types */

struct MediaType {
    struct Bytes {
        BYTE *p = nullptr;
        size_t n = 0;
        Bytes() = default;
        ~Bytes() { free(p); }
        Bytes(const Bytes &o) { if (o.n && (p = (BYTE *)malloc(o.n))) { memcpy(p, o.p, o.n); n = o.n; } }
        Bytes(Bytes &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
        Bytes &operator=(const Bytes &o) { if (this != &o) { Bytes t(o); swap(t); } return *this; }
        Bytes &operator=(Bytes &&o) noexcept { if (this != &o) { free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; } return *this; }
        void swap(Bytes &o) noexcept { std::swap(p, o.p); std::swap(n, o.n); }
        BYTE *data() { return p; }
        const BYTE *data() const { return p; }
        size_t size() const { return n; }
        bool empty() const { return n == 0; }
    };
    WM_MEDIA_TYPE_ mt{};
    Bytes fmt;
    HRESULT set(const WM_MEDIA_TYPE_ &m)
    {
        ULONG len = m.pbFormat ? m.cbFormat : 0;
        DWORD total_sz = 0;
        if (!tt::checked_add((DWORD)sizeof(WM_MEDIA_TYPE_), (DWORD)len, &total_sz)) return E_INVALIDARG;
        if (len && !tt_mem_readable(m.pbFormat, len)) return E_POINTER;
        Bytes next;
        if (len) {
            if (!tt::can_alloc_hw(len)) return E_OUTOFMEMORY;
            next.p = (BYTE *)malloc(len);
            if (!next.p) return E_OUTOFMEMORY;
            if (!tt_peek_copy(next.p, m.pbFormat, len)) return E_POINTER;
            next.n = len;
        }
        mt = m;
        mt.pUnk = nullptr;
        fmt.swap(next);
        mt.cbFormat = (ULONG)fmt.size();
        mt.pbFormat = nullptr;
        return S_OK;
    }
    HRESULT get(WM_MEDIA_TYPE_ *out, DWORD *size) const
    {
        if (!size) return E_POINTER;
        DWORD cap = 0;
        if (!tt_mem_writable(size, sizeof(*size)) || !tt_peek_copy(&cap, size, sizeof(cap))) return E_POINTER;
        DWORD need = 0;
        if (fmt.size() > 0xFFFFFFFFu || !tt::checked_add((DWORD)sizeof(WM_MEDIA_TYPE_), (DWORD)fmt.size(), &need))
            return E_OUTOFMEMORY;
        if (!out) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), need) ? S_OK : E_POINTER;
        if (cap < need) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), need) ? ASF_E_BUFFERTOOSMALL : E_POINTER;
        if (!tt_mem_writable(out, need)) return E_POINTER;
        WM_MEDIA_TYPE_ tmp = mt;
        tmp.cbFormat = (ULONG)fmt.size();
        tmp.pbFormat = fmt.empty() ? nullptr : (BYTE *)(out + 1);
        if (!tt_poke_copy(out, &tmp, sizeof(tmp))) return E_POINTER;
        if (!fmt.empty() && !tt_poke_copy(out + 1, fmt.data(), fmt.size())) return E_POINTER;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), need) ? S_OK : E_POINTER;
    }
    template <class T> const T *format() const { return fmt.size() >= sizeof(T) ? (const T *)fmt.data() : nullptr; }
    /* WAVEFORMATEX or PCMWAVEFORMAT (16 bytes, no cbSize: only the fields before it are read) */
    const WAVEFORMATEX_ *wave() const { return fmt.size() >= 16 ? (const WAVEFORMATEX_ *)fmt.data() : nullptr; }
};

/* the uncompressed video outputs, in GetOutputFormat order */
struct VideoFormat { const GUID *sub, *mf; WORD bits; DWORD fourcc; bool rgb; };
const VideoFormat video_formats[] = {
    { &MFVideoFormat_YV12, &MFVideoFormat_YV12, 12, 0x32315659, false },
    { &MFVideoFormat_YUY2, &MFVideoFormat_YUY2, 16, 0x32595559, false },
    { &MFVideoFormat_I420, &MFVideoFormat_I420, 12, 0x30323449, false },
    { &MFVideoFormat_IYUV, &MFVideoFormat_IYUV, 12, 0x56555949, false },
    { &MEDIASUBTYPE_RGB32, &MFVideoFormat_RGB32, 32, 0, true },
    { &MEDIASUBTYPE_RGB24, &MFVideoFormat_RGB24, 24, 0, true },
};
const VideoFormat *video_format(const GUID &sub)
{
    for (auto &f : video_formats) if (*f.sub == sub) return &f;
    return nullptr;
}
/* overflow-safe frame sizes bounded only by DWORD biSizeImage ABI */
DWORD rgb_stride(int w, int bits)
{
    if (w <= 0 || bits <= 0) return 0;
    uint64_t st = (((uint64_t)(unsigned)w * (unsigned)bits / 8u) + 3u) & ~(uint64_t)3u;
    return st > UINT32_MAX ? 0 : (DWORD)st;
}
DWORD video_size(const VideoFormat &f, int w, int h)
{
    if (w <= 0 || h <= 0) return 0;
    uint64_t W = (unsigned)w, H = (unsigned)h, n = 0;
    if (f.rgb) {
        DWORD st = rgb_stride(w, f.bits);
        if (!st || !tt::checked_mul<uint64_t>(st, H, &n)) return UINT32_MAX;
    } else if (f.bits == 16) {
        uint64_t row = ((W + 1u) & ~(uint64_t)1u) * 2u;
        if (!tt::checked_mul<uint64_t>(row, H, &n)) return UINT32_MAX;
    } else {
        uint64_t y = 0, uv = 0, uv2 = 0;
        if (!tt::checked_mul<uint64_t>(W, H, &y) ||
            !tt::checked_mul<uint64_t>((W + 1u) / 2u, (H + 1u) / 2u, &uv) ||
            !tt::checked_mul<uint64_t>(uv, 2u, &uv2) ||
            !tt::checked_add<uint64_t>(y, uv2, &n))
            return UINT32_MAX;
    }
    return n > UINT32_MAX ? UINT32_MAX : (DWORD)n;
}

/* ================================================================== output settings */

/* per output kind and direction (get/set); defaults as Windows reports them */
struct SettingDef { const char *name; int type; signed char get_a, get_v, set_a, set_v; DWORD def_audio, def_video; };
/* codes: 1=ok, 0=E_INVALIDARG, -1=sync:NS_E_INVALID_REQUEST/async:ok, -2=NS_E_INVALID_REQUEST, -3=sync:NS_E_INVALID_REQUEST/async:E_INVALIDARG */
const SettingDef setting_defs[] = {
    { "AllowInterlacedOutput",    T_BOOL,   0,  1,  0,  1, 0, 0 },
    { "DedicatedDeliveryThread",  T_BOOL,  -3, -3, -1, -1, 0, 0 },
    { "DeliverOnReceive",         T_BOOL,   1,  1,  1,  1, 0, 0 },
    { "EnableDiscreteOutput",     T_BOOL,   1,  0,  1,  0, 0, 0 },
    { "EnableFrameInterpolation", T_BOOL,   0,  1,  0,  1, 0, 0 },
    { "JustInTimeDecode",         T_BOOL,  -1, -1, -1, -1, 0, 0 },
    { "NeedsPreviousSample",      T_BOOL,   0, -2,  0,  0, 0, 0 },
    { "SingleOutputBuffer",       T_BOOL,  -1, -1, -1, -1, 0, 0 },
    { "SoftwareScaling",          T_BOOL,   0,  1,  0,  1, 0, 1 },
    { "VideoSampleDurations",     T_BOOL,   0,  1,  0,  1, 0, 0 },
    { "EnableWMAProSPDIFOutput",  T_BOOL,   0,  0,  1,  0, 0, 0 },
    { "StreamLanguage",           T_WORD,  -2, -2,  1,  1, 0, 0 },
    { "DynamicRangeControl",      T_DWORD,  1,  0,  1,  0, 0xFFFFFFFF, 0 },
    { "EarlyDataDelivery",        T_DWORD,  1,  1,  1,  1, 0, 0 },
    { "SpeakerConfig",            T_DWORD,  1,  0,  1,  0, 0xFFFFFFFF, 0 },
};
constexpr size_t SETTING_VIDEO_SAMPLE_DURATIONS = 9;
constexpr size_t NSETTINGS = sizeof setting_defs / sizeof setting_defs[0];
WORD setting_size(int type) { return type == T_WORD ? 2 : 4; }
static HRESULT setting_access_hr(signed char code, bool async)
{
    if (code == 1) return S_OK;
    if (code == 0) return E_INVALIDARG;
    if (code == -1) return async ? S_OK : NS_E_INVALID_REQUEST;
    if (code == -2) return NS_E_INVALID_REQUEST;
    if (code == -3) return async ? E_INVALIDARG : NS_E_INVALID_REQUEST;
    return E_INVALIDARG;
}

/* ================================================================== stream and attribute tables */

struct AllocBox {
    IWMReaderAllocatorEx_ *p;
    LONG refs;
    AllocBox *drop_next = nullptr;
    static AllocBox *make(IWMReaderAllocatorEx_ *a)
    {
        if (!a || !tt::com_addref_safe(a)) return nullptr;
        AllocBox *b = new (std::nothrow) AllocBox{ a, 1, nullptr };
        if (!b) tt::com_release_safe(a);
        return b;
    }
    void retain() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IWMReaderAllocatorEx_ *raw = p;
            delete this;
            if (raw) tt::com_release_safe(raw);
        }
    }
    static void drain_list(void *p)
    {
        auto *head = static_cast<AllocBox *>(p);
        if (!head || tt_unwind_ending) return;
        while (head) {
            AllocBox *b = head;
            head = b->drop_next;
            b->drop_next = nullptr;
            if (head) {
                tt::UnwindUndo rest(head, drain_list);
                b->release();
                rest.end();
            } else {
                b->release();
            }
        }
    }
};

struct WmStream {
    DWORD index = 0;                 /* the source reader's stream */
    WORD number = 0;                 /* the ASF stream number */
    bool video = false;
    MediaType native, output;
    int width = 0, height = 0, channels = 0, rate = 0;
    LONGLONG frame_dur = 0;          /* video, 100 ns */
    LONGLONG start_ts = 0;           /* the first timestamp (frame 1) */
    DWORD bitrate = 0, max_stream_size = 0, out_size = 0;
    int selection = WMT_ON;
    bool compressed = false;         /* SetReadStreamSamples / SetReceiveStreamSamples */
    bool rgb = false, topdown = false;
    int bits = 0;                    /* RGB output bits per pixel */
    HRESULT type_hr = S_OK;          /* the output type could not be set up (no decoder) */
    bool eos = false, discont = true;
    LONGLONG next_ts = 0;
    DWORD out_num = 0;            /* its output number */
    AllocBox *alloc_stream = nullptr, *alloc_output = nullptr;   /* IWMSyncReader2 */
    bool cb_alloc_stream = false, cb_alloc_output = false;                   /* IWMReaderAdvanced */
    DWORD settings[NSETTINGS];
    std::string codec_name;
    unsigned gen = 0;                /* bumped when the output type or compressed mode changes */
    IMFSample_ *peek_smp = nullptr;
    LONGLONG peek_ts = 0, peek_dur = 0;
    UINT peek_key = 0;
    unsigned peek_gen = 0;
    IMFSample_ *take_peek() { IMFSample_ *p = peek_smp; peek_smp = nullptr; return p; }
    void clear_peek() { if (peek_smp) { peek_smp->Release(); peek_smp = nullptr; } }
};

struct Attr { WORD stream = 0; WORD lang = 0; std::string name; int type = 0; std::vector<BYTE> value; };
struct Marker { std::string name; QWORD time = 0; };
struct Script { std::string type, cmd; QWORD time = 0; };
struct CodecInfo { std::string name, desc; int type = 0; std::vector<BYTE> info; };

/* ================================================================== INSSBuffer */

class Buffer final : public tt::Com<Buffer, INSSBuffer_> {
    LONG own_refs_ = 1;
    BYTE *data_ = nullptr;
    DWORD len_ = 0, max_ = 0;
    IMFMediaBuffer_ *mb_ = nullptr;   /* a locked decoder buffer (no copy) */
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *b = static_cast<Buffer *>(p);
        if (!b) return;
        if (b->mb_) {
            if (!tt_unwind_ending) {
                tt::UnwindUndo retry(b, destroy);
                IMFMediaBuffer_ *mb = b->mb_;
                if (b->data_) {
                    b->data_ = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (tt_probe_com_iface(mb, 5, true)) { tt::AppCall app; mb->Unlock(); }
                }
                b->mb_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(mb);
                retry.end();
            }
        } else {
            BYTE *d = b->data_;
            b->data_ = nullptr;
            free(d);
        }
        delete b;
    }
public:
    Buffer(DWORD max) : data_((BYTE *)malloc(max ? max : 1)), len_(max), max_(max) {}
    Buffer(IMFMediaBuffer_ *mb)
    {
        DWORD max = 0, cur = 0;
        mb_ = mb;
        { tt::AppCall app; mb->AddRef(); }
        HRESULT hr;
        { tt::AppCall app; hr = mb->Lock(&data_, &max, &cur); }
        if (hr < 0) data_ = nullptr;
        len_ = cur; max_ = max;
    }
    ~Buffer() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy(this); return 0; }
        return (ULONG)r;
    }
    bool ok() const { return data_ != nullptr; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_INSSBuffer }); }
    HRESULT WINAPI GetLength(DWORD *len) override { if (!len) return E_INVALIDARG; return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), len_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetLength(DWORD len) override { if (len > max_) return E_INVALIDARG; len_ = len; return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *len) override { if (!len) return E_INVALIDARG; return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), max_) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetBuffer(BYTE **buf) override { if (!buf) return E_INVALIDARG; return tt::com_poke_ptr_ms(reinterpret_cast<void **>(buf), data_) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetBufferAndLength(BYTE **buf, DWORD *len) override
    {
        if (!buf || !len) return E_INVALIDARG;
        if (!tt_mem_writable(buf, sizeof(*buf)) || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        return (tt::com_poke_ptr_ms(reinterpret_cast<void **>(buf), data_) &&
                tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), len_)) ? S_OK : E_POINTER;
    }
};

/* ================================================================== IStream as an IMFByteStream (OpenStream) */

class StreamBytes final : public tt::Com<StreamBytes, IMFByteStream_> {
    struct IoDone final : tt::Com<IoDone, tt::IUnknown> {
        static constexpr GUID IID_IoDone = { 0x7b3f9a12, 0x4c1d, 0x4e8a, { 0x92, 0x10, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f } };
        ULONG bytes = 0;
        explicit IoDone(ULONG b) : bytes(b) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IoDone }); }
    };
    LONG own_refs_ = 1;
    IStream_ *s_;
    QWORD pos_ = 0;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *b = static_cast<StreamBytes *>(p);
        if (!b) return;
        if (!tt_unwind_ending && b->s_) {
            tt::UnwindUndo retry(b, destroy);
            IStream_ *s = b->s_;
            b->s_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(s);
            retry.end();
        }
        delete b;
    }
public:
    std::vector<BYTE> head;
    explicit StreamBytes(IStream_ *s) : s_(s) {}
    void detach()
    {
        IStream_ *s = s_;
        s_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (s) tt::com_release_safe(s);
    }
    ~StreamBytes() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy(this); return 0; }
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
    HRESULT WINAPI GetCapabilities(DWORD *caps) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(caps), 1u | 2u | 4u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetLength(QWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        if (!s_) return E_UNEXPECTED_;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        STATSTG_ st{};
        if (tt_istream_stat(s_, &st, sizeof(st), 1 /* STATFLAG_NONAME */, true) >= 0)
            return tt_poke_copy(len, &st.cbSize, sizeof(*len)) ? S_OK : E_POINTER;
        uint64_t pos = 0, end = 0;
        if (tt_istream_seek(s_, 0, 1, &pos, true) < 0) return E_FAIL;
        if (tt_istream_seek(s_, 0, 2, &end, true) < 0) return E_FAIL;
        tt_istream_seek(s_, (int64_t)pos, 0, nullptr, true);
        return tt_poke_copy(len, &end, sizeof(*len)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetLength(QWORD len) override { if (!s_) return E_UNEXPECTED_; tt::AppCall app; return s_->SetSize(len); }
    HRESULT WINAPI GetCurrentPosition(QWORD *pos) override
    {
        if (!pos || !tt_mem_writable(pos, sizeof(*pos))) return E_POINTER;
        if (!s_) return E_UNEXPECTED_;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        uint64_t p = 0;
        HRESULT hr = tt_istream_seek(s_, 0, 1, &p, true);
        if (!tt_poke_copy(pos, &p, sizeof(*pos))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI SetCurrentPosition(QWORD pos) override
    {
        if (!s_) return E_UNEXPECTED_;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        HRESULT hr = tt_istream_seek(s_, (int64_t)pos, 0, nullptr, true);
        if (hr >= 0) pos_ = pos;
        return hr;
    }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override
    {
        if (!eos || !tt_mem_writable(eos, sizeof(*eos))) return E_POINTER;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        QWORD p = 0, l = 0;
        GetCurrentPosition(&p); GetLength(&l);
        BOOL val = p >= l;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(eos), static_cast<uint32_t>(val)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override
    {
        if (got && !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        if (n && (!buf || !tt_mem_writable(buf, n))) return E_POINTER;
        if (!s_) return E_UNEXPECTED_;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        size_t g_sz = 0;
        HRESULT hr = tt_istream_read_exact(s_, buf, n, &g_sz, S_OK, true, true);
        ULONG g = (ULONG)g_sz;
        if (g > n) g = n;
        if (hr >= 0 && g > 0 && pos_ < 65536) {
            size_t end = (size_t)std::min<QWORD>(pos_ + g, 65536);
            if (head.size() < end && tt::try_vec_grow(head, end)) head.resize(end);
            if (head.size() >= end) tt_peek_copy(head.data() + pos_, buf, end - (size_t)pos_);
        }
        if (hr >= 0) pos_ += g;
        if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), g)) return E_POINTER;
        return hr < 0 ? hr : S_OK;
    }
    HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb || !tt_probe_com_iface(cb, 5, true)) return E_INVALIDARG;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        ULONG got = 0;
        HRESULT hr = Read(buf, n, &got);
        auto *done = new (std::nothrow) IoDone(got);
        if (!done) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(done);
        IMFAsyncResult_ *ar = nullptr;
        HRESULT rhr = tt_mf_create_async_result(done, cb, state, &ar);
        refs.undo(done);
        if (rhr < 0 || !ar) return rhr < 0 ? rhr : E_OUTOFMEMORY;
        refs.hold(ar);
        ar->SetStatus(hr);
        { tt::AppCall app; cb->Invoke(ar); }
        return S_OK;
    }
    HRESULT WINAPI EndRead(IMFAsyncResult_ *res, ULONG *got) override
    {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u)) return E_POINTER;
        if (!res || !tt_probe_com_iface(res, 7, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        tt::IUnknown *obj = nullptr;
        HRESULT obj_hr = E_FAIL, st_hr = E_FAIL;
        { tt::AppCall app; obj_hr = res->GetObject(&obj); }
        if (obj_hr >= 0 && obj && tt_probe_com_iface(obj, 3, true)) {
            refs.hold(obj, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
            void *p = nullptr;
            HRESULT qhr = wmv_qi(obj, IoDone::IID_IoDone, &p);
            if (qhr >= 0 && p && tt_probe_com_iface(p, 3, true)) {
                refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                ULONG bytes = static_cast<IoDone *>(p)->bytes;
                refs.undo(p);
                if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), bytes)) return E_POINTER;
            }
            refs.undo(obj);
        }
        { tt::AppCall app; st_hr = res->GetStatus(); }
        return st_hr;
    }
    HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *written) override
    {
        if (written && !tt_mem_writable(written, sizeof(*written))) return E_POINTER;
        if (n && (!buf || !tt_mem_readable(buf, n))) return E_POINTER;
        if (!s_) return E_UNEXPECTED_;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        size_t w_sz = 0;
        HRESULT hr = tt_istream_write_exact(s_, buf, n, &w_sz, S_OK, true, true);
        ULONG w = (ULONG)w_sz;
        if (w > n) w = n;
        if (hr >= 0) pos_ += w;
        if (written && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(written), w)) return E_POINTER;
        return hr < 0 ? hr : S_OK;
    }
    HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb || !tt_probe_com_iface(cb, 5, true)) return E_INVALIDARG;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        ULONG written = 0;
        HRESULT hr = Write(buf, n, &written);
        auto *done = new (std::nothrow) IoDone(written);
        if (!done) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(done);
        IMFAsyncResult_ *ar = nullptr;
        HRESULT rhr = tt_mf_create_async_result(done, cb, state, &ar);
        refs.undo(done);
        if (rhr < 0 || !ar) return rhr < 0 ? rhr : E_OUTOFMEMORY;
        refs.hold(ar);
        ar->SetStatus(hr);
        { tt::AppCall app; cb->Invoke(ar); }
        return S_OK;
    }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *res, ULONG *written) override
    {
        return EndRead(res, written);
    }
    HRESULT WINAPI Seek(int origin, LONGLONG off, DWORD, QWORD *pos) override
    {
        if (pos && !tt_mem_writable(pos, sizeof(*pos))) return E_POINTER;
        if (!s_) return E_UNEXPECTED_;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        uint64_t p = 0;
        HRESULT hr = tt_istream_seek(s_, off, origin ? 1 : 0, &p, true);
        if (hr >= 0) pos_ = p;
        if (pos && !tt_poke_copy(pos, &p, sizeof(*pos))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI Flush() override { return S_OK; }
    HRESULT WINAPI Close() override { return S_OK; }
};

/* ================================================================== the reader core (shared by both readers and the editor) */

struct RawSample { IMFSample_ *smp = nullptr; WmStream *s = nullptr; LONGLONG ts = 0, dur = 0; DWORD flags = 0; unsigned gen = 0; };

/* what make_buffer needs from a stream, copied under the core lock: the application's allocator runs
 * without it and may change the stream (SetOutputProps) */
struct OutFmt { bool compressed = false, rgb = false, topdown = false; int width = 0, height = 0, bits = 0; DWORD out_size = 0, out_num = 0; WORD number = 0; };

/* how a sample buffer is obtained: from an application allocator or ours */
struct Allocator {
    HRESULT (*fn)(void *ctx, const OutFmt &f, const RawSample &r, DWORD size, INSSBuffer_ **out);
    void *ctx;
};

class WmCore {
public:
    /* Lock order: io_lock -> lock. lock is short-hold state only (never held across
     * SourceReader::ReadSample / SetCurrentPosition or guest IStream callbacks). */
    tt::CallMutex io_lock;
    tt::CallMutex lock;
    uint64_t open_gen = 0;
    IMFSourceReader_ *mf = nullptr;
    std::vector<WmStream> streams;   /* in stream-number order */
    std::vector<size_t> outputs;     /* output number -> index in streams */
    std::vector<Attr> attrs;         /* header attributes */
    std::unordered_map<WORD, size_t> attr_stream_counts;
    std::vector<Marker> markers;
    std::vector<Script> scripts;
    std::vector<CodecInfo> extra_codecs;
    LONGLONG duration = 0, range_start = 0, range_end = -1;
    tt_asf_header_rates asf_rates{};
    bool seekable = false, async = false, editor_open = false;
    bool moved = false;              /* the source left its start since open (read or seeked): a seek to 0 is needed */
    bool alloc_locked = false;       /* sync reader: allocator cannot be changed once samples have been read */

    ~WmCore() { if (!tt_unwind_ending) close(); }
    bool has_com_refs() const
    {
        if (mf) return true;
        for (const auto &s : streams)
            if (s.peek_smp || s.alloc_stream || s.alloc_output) return true;
        return false;
    }
    void drain_com_refs()
    {
        for (auto &s : streams) {
            if (s.peek_smp) {
                IMFSample_ *p = s.peek_smp;
                s.peek_smp = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(p);
            }
            if (s.alloc_stream) {
                AllocBox *a = s.alloc_stream;
                s.alloc_stream = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                a->release();
            }
            if (s.alloc_output) {
                AllocBox *a = s.alloc_output;
                s.alloc_output = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                a->release();
            }
        }
        if (mf) {
            IMFSourceReader_ *m = mf;
            mf = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(m);
        }
    }
    bool is_open() const { return mf != nullptr || editor_open; }
    WmStream *by_number(WORD n) { for (auto &s : streams) if (s.number == n) return &s; return nullptr; }
    WmStream *by_output(DWORD o) { return o < outputs.size() ? &streams[outputs[o]] : nullptr; }

    void close() { if (IMFSourceReader_ *m = close_detach()) tt::com_release_safe(m); }
    void close_off_lock()
    {
        IMFSourceReader_ *old_mf = nullptr;
        {
            tt::UnwindLock l(lock);
            if (is_open()) old_mf = close_detach();
        }
        if (old_mf) tt::com_release_safe(old_mf);
    }
    /* detaches mf and stream refs under lock so caller releases mf (and guest IStream) off lock */
    IMFSourceReader_ *close_detach()
    {
        open_gen++;
        for (auto &s : streams) {
            s.clear_peek();
            if (s.alloc_stream) s.alloc_stream->release();
            if (s.alloc_output) s.alloc_output->release();
        }
        streams.clear(); outputs.clear(); attrs.clear(); attr_stream_counts.clear(); markers.clear(); scripts.clear(); extra_codecs.clear();
        IMFSourceReader_ *old_mf = mf;
        mf = nullptr;
        editor_open = false;
        duration = range_start = 0; range_end = -1; seekable = false; moved = false; alloc_locked = false;
        asf_rates = {};
        return old_mf;
    }

    void adopt_staged(WmCore &src)
    {
        mf = src.mf; src.mf = nullptr;
        streams = std::move(src.streams);
        outputs = std::move(src.outputs);
        attrs = std::move(src.attrs);
        attr_stream_counts = std::move(src.attr_stream_counts);
        markers = std::move(src.markers);
        scripts = std::move(src.scripts);
        extra_codecs = std::move(src.extra_codecs);
        duration = src.duration;
        range_start = src.range_start;
        range_end = src.range_end;
        asf_rates = src.asf_rates;
        seekable = src.seekable;
        moved = false;
        alloc_locked = false;
    }

    /* stages into a local unshared WmCore completely off io_lock and lock */
    HRESULT open_staged_body(const char *path, IStream_ *stm, bool decode, tt::CallRefs &open_refs)
    {
        asf_rates = {};
        if (path && *path) {
            int fd = tt_open_regular_ro(path);
            if (fd < 0) {
                if (errno == EISDIR || errno == EINVAL) return NS_E_UNRECOGNIZED_STREAM_TYPE;
            } else {
                std::vector<BYTE> buf;
                if (!tt::try_vec_grow(buf, 65536)) { ::close(fd); return E_OUTOFMEMORY; }
                buf.resize(65536);
                ssize_t r;
                do { r = ::read(fd, buf.data(), buf.size()); } while (r < 0 && errno == EINTR);
                ::close(fd);
                if (r > 0) tt_asf_parse_header_rates(buf.data(), (size_t)r, &asf_rates);
            }
        }
        StreamBytes *sb = nullptr;
        if (stm) {
            { tt::AppCall app; stm->AddRef(); }
            open_refs.hold(stm, [](void *p) { tt::com_release_safe(static_cast<IStream_ *>(p)); });
            sb = new (std::nothrow) StreamBytes(stm);
            if (!sb) return E_OUTOFMEMORY;
            open_refs.give(stm);
            open_refs.hold(sb, [](void *p) { auto *b = static_cast<StreamBytes *>(p); b->detach(); b->Release(); });
        }
        HRESULT hr;
        { tt::AppCall app; hr = tt_mf_create_reader(path, sb, &mf); }
        if (sb) {
            if (hr >= 0 && !asf_rates.valid && !sb->head.empty())
                tt_asf_parse_header_rates(sb->head.data(), sb->head.size(), &asf_rates);
            open_refs.give(sb);
            open_refs.hold(sb, [](void *p) { static_cast<StreamBytes *>(p)->Release(); });
        }
        if (hr < 0) { mf = nullptr; return hr == (HRESULT)0x80070002 ? hr : NS_E_UNRECOGNIZED_STREAM_TYPE; }
        if (!scan()) { close(); return NS_E_UNRECOGNIZED_STREAM_TYPE; }
        if (!tt::try_vec_grow(outputs, streams.size())) { close(); return E_OUTOFMEMORY; }
        /* outputs: audio streams first, then video (Windows' numbering) */
        for (int pass = 0; pass < 2; pass++)
            for (size_t i = 0; i < streams.size(); i++)
                if (streams[i].video == (pass == 1)) { streams[i].out_num = (DWORD)outputs.size(); outputs.push_back(i); }
        for (auto &s : streams) {
            for (size_t k = 0; k < NSETTINGS; k++) s.settings[k] = s.video ? setting_defs[k].def_video : setting_defs[k].def_audio;
            if (s.video) default_video(s); else default_audio(s);
            if (decode) apply(s);
        }
        return S_OK;
    }

    /* a path (Unix, from tt_mf_unix_url) or an application stream; stages completely off lock */
    HRESULT open(const char *path, IStream_ *stm, bool decode, HRESULT already_open_hr = E_UNEXPECTED_)
    {
        {
            tt::UnwindLock l(lock);
            if (is_open()) return already_open_hr;
        }
        tt::CallRefs open_refs;
        WmCore *staged = new (std::nothrow) WmCore();
        if (!staged) return E_OUTOFMEMORY;
        open_refs.hold(staged, [](void *p) {
            auto *c = static_cast<WmCore *>(p);
            if (!tt_unwind_ending) c->drain_com_refs();
            delete c;
        });
        staged->async = async;
        HRESULT hr = staged->open_staged_body(path, stm, decode, open_refs);
        if (hr < 0) return hr;
        IMFSourceReader_ *drop_mf = nullptr;
        {
            tt::UnwindLock iol(io_lock);
            tt::UnwindLock l(lock);
            if (is_open()) {
                drop_mf = staged->close_detach();
                hr = already_open_hr;
            } else {
                adopt_staged(*staged);
                hr = S_OK;
            }
        }
        if (drop_mf) tt::com_release_safe(drop_mf);
        return hr;
    }

    /* ---- output types ---- */
    void default_video(WmStream &s)
    {
        WM_MEDIA_TYPE_ m{};
        std::vector<BYTE> f;
        make_video(s, video_formats[5], false, &m, &f);   /* RGB24, bottom-up */
        m.pbFormat = f.data();
        s.output.set(m);
        derive(s);
    }
    void default_audio(WmStream &s)
    {
        WM_MEDIA_TYPE_ m{};
        WAVEFORMATEX_ w{};
        make_audio(s, 16, s.channels, s.rate, false, &m, &w);
        m.pbFormat = (BYTE *)&w;
        s.output.set(m);
        derive(s);
    }
    static void make_video(const WmStream &s, const VideoFormat &f, bool topdown, WM_MEDIA_TYPE_ *m, std::vector<BYTE> *fmt)
    {
        VIDEOINFOHEADER_ v{};
        v.rcSource = v.rcTarget = { 0, 0, s.width, s.height };
        v.AvgTimePerFrame = s.frame_dur;
        v.bmiHeader.biSize = sizeof(BITMAPINFOHEADER_);
        v.bmiHeader.biWidth = s.width;
        v.bmiHeader.biHeight = topdown ? -s.height : s.height;
        v.bmiHeader.biPlanes = 1;
        v.bmiHeader.biBitCount = f.bits;
        v.bmiHeader.biCompression = f.fourcc;
        v.bmiHeader.biSizeImage = video_size(f, s.width, s.height);
        fmt->assign((BYTE *)&v, (BYTE *)(&v + 1));
        *m = {};
        m->majortype = MFMediaType_Video; m->subtype = *f.sub;
        m->bFixedSizeSamples = 1; m->lSampleSize = v.bmiHeader.biSizeImage;
        m->formattype = FORMAT_VideoInfo; m->cbFormat = sizeof v;
    }
    static void make_audio(const WmStream &, int bits, int ch, int rate, bool fl, WM_MEDIA_TYPE_ *m, WAVEFORMATEX_ *w)
    {
        *w = {};
        w->wFormatTag = fl ? 3 : 1; w->nChannels = (WORD)ch; w->nSamplesPerSec = (DWORD)rate;
        w->nBlockAlign = (WORD)(ch * bits / 8); w->nAvgBytesPerSec = (DWORD)rate * w->nBlockAlign; w->wBitsPerSample = (WORD)bits;
        *m = {};
        m->majortype = MFMediaType_Audio; m->subtype = fourcc_guid(w->wFormatTag);
        m->bFixedSizeSamples = 1; m->lSampleSize = w->nBlockAlign;
        m->formattype = FORMAT_WaveFormatEx; m->cbFormat = sizeof *w;
    }
    /* the output format details the copy path needs */
    static void derive(WmStream &s)
    {
        if (!s.video) { s.rgb = false; return; }
        const VIDEOINFOHEADER_ *v = s.output.format<VIDEOINFOHEADER_>();
        const VideoFormat *f = video_format(s.output.mt.subtype);
        s.rgb = f && f->rgb;
        s.bits = f ? f->bits : 0;
        s.topdown = v && v->bmiHeader.biHeight < 0;
        s.out_size = f ? video_size(*f, s.width, s.height) : 0;
    }
    /* checks an output type for a stream: S_OK or the error SetOutputProps returns */
    static HRESULT check_output(const WmStream &s, const MediaType &t, bool async)
    {
        bool tv = t.mt.majortype == MFMediaType_Video, ta = t.mt.majortype == MFMediaType_Audio;
        if (s.video && ta) return NS_E_INCOMPATIBLE_FORMAT;
        if (!s.video && tv) return async ? NS_E_INVALID_REQUEST : ASF_E_BADMEDIATYPE;
        if (!tv && !ta) return ASF_E_BADMEDIATYPE;
        if (s.video) {
            const VIDEOINFOHEADER_ *v = t.format<VIDEOINFOHEADER_>();
            if (!video_format(t.mt.subtype) || !(t.mt.formattype == FORMAT_VideoInfo) || !v) return NS_E_INVALID_OUTPUT_FORMAT;
            /* no scaling: the frame size is the stream's */
            if (v->bmiHeader.biWidth != s.width || (v->bmiHeader.biHeight != s.height && v->bmiHeader.biHeight != -s.height)) return NS_E_INVALID_OUTPUT_FORMAT;
            return S_OK;
        }
        const WAVEFORMATEX_ *w = t.wave();
        if (!(t.mt.formattype == FORMAT_WaveFormatEx) || !w) return NS_E_INVALID_OUTPUT_FORMAT;
        bool fl = t.mt.subtype == MFAudioFormat_Float;
        if (!fl && !(t.mt.subtype == MFAudioFormat_PCM)) return NS_E_AUDIO_CODEC_NOT_INSTALLED;
        int bits = w->wBitsPerSample;
        if (fl ? bits != 32 : (bits != 8 && bits != 16 && bits != 32)) return NS_E_AUDIO_CODEC_NOT_INSTALLED;
        /* the decoders down-mix but do not up-mix (Windows: a mono stream refuses a stereo output) */
        if (!w->nChannels || w->nChannels > s.channels || !w->nSamplesPerSec || w->nSamplesPerSec > 384000) return NS_E_AUDIO_CODEC_NOT_INSTALLED;
        return S_OK;
    }
    /* sets the source reader's type for a stream: the compressed one or the output */
    HRESULT apply(WmStream &s)
    {
        IMFMediaType_ *t = nullptr;
        if (s.compressed) {
            mf->GetNativeMediaType(s.index, 0, &t);
        } else {
            if (tt_mf_create_media_type(&t) < 0 || !t) {
                s.type_hr = E_OUTOFMEMORY;
                return s.type_hr;
            }
            if (s.video) {
                const VideoFormat *f = video_format(s.output.mt.subtype);
                if (!f) { t->Release(); s.type_hr = NS_E_VIDEO_CODEC_NOT_INSTALLED; return s.type_hr; }
                t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                t->SetGUID(MF_MT_SUBTYPE, *f->mf);
                t->SetUINT64(MF_MT_FRAME_SIZE, (ULONGLONG)s.width << 32 | (UINT)s.height);
            } else {
                const WAVEFORMATEX_ *w = s.output.wave();
                if (!w) { t->Release(); s.type_hr = NS_E_AUDIO_CODEC_NOT_INSTALLED; return s.type_hr; }
                t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
                t->SetGUID(MF_MT_SUBTYPE, s.output.mt.subtype == MFAudioFormat_Float ? MFAudioFormat_Float : MFAudioFormat_PCM);
                t->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, w->wBitsPerSample);
                t->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, w->nChannels);
                t->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, w->nSamplesPerSec);
            }
        }
        HRESULT hr = t ? mf->SetCurrentMediaType(s.index, nullptr, t) : E_FAIL;
        if (t) t->Release();
        s.type_hr = hr < 0 ? (s.video ? NS_E_VIDEO_CODEC_NOT_INSTALLED : NS_E_AUDIO_CODEC_NOT_INSTALLED) : S_OK;
        return s.type_hr;
    }
    HRESULT set_output_type(DWORD o, const MediaType &t)
    {
        WmStream *s = by_output(o);
        if (!s) return E_INVALIDARG;
        HRESULT hr;
        if ((hr = check_output(*s, t, async)) < 0) return hr;
        MediaType old = s->output;
        s->output = t;
        derive(*s);
        if (s->compressed) {
            s->gen++;   /* takes effect when the stream is read uncompressed again */
            return S_OK;
        }
        if (apply(*s) < 0) {
            HRESULT err = s->type_hr;
            s->output = old; derive(*s); apply(*s);
            return err == NS_E_VIDEO_CODEC_NOT_INSTALLED ? NS_E_INVALID_OUTPUT_FORMAT : err;
        }
        s->gen++;   /* samples read in the old type are not delivered (AsyncState::deliver) */
        s->clear_peek();
        return S_OK;
    }
    DWORD format_count(const WmStream &s) const { return s.video ? (DWORD)(sizeof video_formats / sizeof video_formats[0]) : 2; }
    void format_at(const WmStream &s, DWORD i, MediaType *out) const
    {
        WM_MEDIA_TYPE_ m{};
        if (s.video) {
            std::vector<BYTE> f;
            make_video(s, video_formats[i], false, &m, &f);
            m.pbFormat = f.data();
            out->set(m);
        } else {
            WAVEFORMATEX_ w{};
            make_audio(s, i ? 8 : 16, s.channels, s.rate, false, &m, &w);
            m.pbFormat = (BYTE *)&w;
            out->set(m);
        }
    }
    DWORD max_output_size(const WmStream &s) const
    {
        if (s.video) return s.out_size;
        const WAVEFORMATEX_ *w = s.output.wave();
        return w ? std::max<DWORD>(w->nAvgBytesPerSec, 4096) : 65536;   /* one second: more than any decoded frame */
    }

    /* ---- selection, ranges ---- */
    HRESULT select(WORD count, const WORD *nums, const int *sel)
    {
        if (!count || !nums || !sel) return E_INVALIDARG;
        for (WORD i = 0; i < count; i++) {
            if (!by_number(nums[i])) return NS_E_INVALID_REQUEST;
            if (sel[i] != WMT_OFF && sel[i] != WMT_CLEANPOINT_ONLY && sel[i] != WMT_ON) return E_INVALIDARG;
        }
        for (WORD i = 0; i < count; i++) {
            WmStream *s = by_number(nums[i]);
            s->selection = sel[i];
            mf->SetStreamSelection(s->index, sel[i] != WMT_OFF);
        }
        return S_OK;
    }
    /* takes io_lock -> lock; drops both across rdr_ref.hold and mf->SetCurrentPosition */
    HRESULT seek(LONGLONG start, LONGLONG dur)
    {
        if (start < 0 || dur < 0) return E_INVALIDARG;
        tt::CallRefs rdr_ref;
        bool ok = false;
        IMFSourceReader_ *rdr = nullptr;
        uint64_t ogen = 0;
        {
            tt::UnwindLock io(io_lock);
            tt::UnwindLock l(lock);
            if (!is_open()) return NS_E_INVALID_REQUEST;
            /* never read or seeked: already at the start (a source that cannot seek still plays from 0) */
            ok = !start && !moved;
            if (!ok) {
                moved = true;
                if (mf) { rdr = mf; rdr->AddRef(); }
            }
            ogen = open_gen;
        }
        if (rdr) {
            rdr_ref.hold(rdr, [](void *p) { tt::com_release_safe(static_cast<IMFSourceReader_ *>(p)); });
            PROPVARIANT pv{};
            pv.vt = VT_I8; pv.hVal = start;
            static const GUID null_guid = {};
            { tt::AppCall app; ok = rdr->SetCurrentPosition(null_guid, pv) >= 0; }
        }
        tt::UnwindLock io(io_lock);
        tt::UnwindLock l(lock);
        if (!is_open() || open_gen != ogen) return NS_E_INVALID_REQUEST;
        range_start = start;
        range_end = dur && dur <= INT64_MAX - start ? start + dur : -1;
        for (auto &s : streams) { s.clear_peek(); s.eos = !ok; s.discont = true; s.next_ts = start; }
        return S_OK;
    }
    /* where playback is: the earliest next sample of the streams still playing */
    LONGLONG position() const
    {
        LONGLONG p = -1;
        for (auto &s : streams)
            if (s.selection != WMT_OFF && !s.eos && s.type_hr >= 0 && (p < 0 || s.next_ts < p)) p = s.next_ts;
        return p < 0 ? range_start : p;
    }

    /* ---- reading (io_lock held, lock NOT held on entry; caller hoists rdr_ref off io_lock) ---- */
    HRESULT fill_peek_idx(size_t si, uint64_t ogen, tt::CallRefs &rdr_ref, IMFSourceReader_ *&held_rdr)
    {
        for (;;) {
            DWORD mf_idx = 0, gen = 0;
            bool compressed = false, video = false;
            int sel = 0;
            LONGLONG rstart = 0, rend = -1, asf_dur = 0;
            IMFSourceReader_ *rdr = nullptr;
            bool added_ref = false;
            {
                tt::UnwindLock l(lock);
                if (!is_open() || open_gen != ogen || !mf || si >= streams.size()) return NS_E_NO_MORE_SAMPLES;
                WmStream &x = streams[si];
                if (x.peek_smp && (x.peek_gen != x.gen || (x.compressed && x.selection == WMT_CLEANPOINT_ONLY && !x.peek_key)))
                    x.clear_peek();
                if (x.peek_smp) return S_OK;
                if (x.eos) return NS_E_NO_MORE_SAMPLES;
                if (x.type_hr < 0) return x.type_hr;
                moved = true;
                mf_idx = x.index;
                gen = x.gen;
                compressed = x.compressed;
                video = x.video;
                sel = x.selection;
                rstart = range_start;
                rend = range_end;
                asf_dur = asf_rates.duration_100ns;
                rdr = mf;
                if (rdr != held_rdr) {
                    rdr->AddRef();
                    added_ref = true;
                }
            }
            if (added_ref) {
                rdr_ref.hold(rdr, [](void *p) { tt::com_release_safe(static_cast<IMFSourceReader_ *>(p)); });
                held_rdr = rdr;
            }
            DWORD actual = 0, fl = 0;
            LONGLONG ts = 0;
            IMFSample_ *smp = nullptr;
            HRESULT hr = E_FAIL;
            {
                tt::AppCall app;
                hr = rdr->ReadSample(mf_idx, 0, &actual, &fl, &ts, &smp);
            }
            if (hr < 0 || (fl & 2 /* ENDOFSTREAM */) || !smp) {
                if (smp) smp->Release();
                tt::UnwindLock l(lock);
                if (is_open() && open_gen == ogen && si < streams.size()) streams[si].eos = true;
                return NS_E_NO_MORE_SAMPLES;
            }
            LONGLONG dur = 0;
            smp->GetSampleDuration(&dur);
            UINT key = 0;
            smp->GetUINT32(MFSampleExtension_CleanPoint, &key);
            if (rend >= 0 && ts >= rend) {
                smp->Release();
                tt::UnwindLock l(lock);
                if (is_open() && open_gen == ogen && si < streams.size()) streams[si].eos = true;
                return NS_E_NO_MORE_SAMPLES;
            }
            if (!compressed && !video && asf_dur > 0 && dur > 0 && ts + (dur / 10000) * 10000 > asf_dur) {
                smp->Release();
                tt::UnwindLock l(lock);
                if (is_open() && open_gen == ogen && si < streams.size()) streams[si].eos = true;
                return NS_E_NO_MORE_SAMPLES;
            }
            bool drop = false;
            if (!compressed && ts + std::max<LONGLONG>(dur, 1) <= rstart) drop = true;
            if (compressed && sel == WMT_CLEANPOINT_ONLY && !key) drop = true;
            if (drop) { smp->Release(); continue; }
            tt::UnwindLock l(lock);
            if (!is_open() || open_gen != ogen || si >= streams.size()) { smp->Release(); return NS_E_NO_MORE_SAMPLES; }
            WmStream &x = streams[si];
            if (x.gen != gen) { smp->Release(); continue; }
            x.clear_peek();
            x.peek_smp = smp; x.peek_ts = ts; x.peek_dur = dur; x.peek_key = key; x.peek_gen = gen;
            x.next_ts = ts;
            return S_OK;
        }
    }
    /* the next sample of `stream_num`, or of the stream with the earliest actual timestamp (stream_num == 0);
       acquires io_lock -> lock internally and drops lock across SourceReader::ReadSample */
    HRESULT read(WORD stream_num, RawSample *out, OutFmt *fmt_out = nullptr, AllocBox **alloc_out = nullptr, bool lock_alloc = false)
    {
        tt::CallRefs rdr_ref;
        IMFSourceReader_ *held_rdr = nullptr;
        tt::UnwindLock io(io_lock);
        size_t want_idx = (size_t)-1;
        size_t n_streams = 0;
        uint64_t ogen = 0;
        {
            tt::UnwindLock l(lock);
            if (!is_open()) return NS_E_INVALID_REQUEST;
            ogen = open_gen;
            n_streams = streams.size();
            if (stream_num) {
                WmStream *w = by_number(stream_num);
                if (!w) return E_INVALIDARG;
                if (w->selection == WMT_OFF) return NS_E_INVALID_REQUEST;
                want_idx = (size_t)(w - streams.data());
            }
        }
        if (want_idx != (size_t)-1) {
            HRESULT hr = fill_peek_idx(want_idx, ogen, rdr_ref, held_rdr);
            if (hr < 0) return hr;
        } else {
            for (size_t i = 0; i < n_streams; i++) {
                bool need = false;
                {
                    tt::UnwindLock l(lock);
                    if (!is_open() || open_gen != ogen || i >= streams.size()) break;
                    const WmStream &x = streams[i];
                    need = x.selection != WMT_OFF && !x.eos && x.type_hr >= 0;
                }
                if (need) (void)fill_peek_idx(i, ogen, rdr_ref, held_rdr);
            }
        }
        tt::UnwindLock l(lock);
        if (!is_open() || open_gen != ogen) return NS_E_INVALID_REQUEST;
        WmStream *s = nullptr;
        if (want_idx != (size_t)-1) {
            if (want_idx >= streams.size() || !streams[want_idx].peek_smp) return NS_E_NO_MORE_SAMPLES;
            s = &streams[want_idx];
        } else {
            for (auto &x : streams) {
                if (x.selection == WMT_OFF || !x.peek_smp) continue;
                if (!s || x.peek_ts < s->peek_ts || (x.peek_ts == s->peek_ts && x.number < s->number))
                    s = &x;
            }
            if (!s) return NS_E_NO_MORE_SAMPLES;
        }
        out->smp = s->take_peek(); out->s = s; out->ts = s->peek_ts; out->dur = s->peek_dur; out->gen = s->peek_gen;
        if (s->video && !s->settings[SETTING_VIDEO_SAMPLE_DURATIONS]) out->dur = 10000;
        else if (!s->video && out->dur > 0) out->dur = (out->dur / 10000) * 10000;
        s->next_ts = s->peek_ts + (s->peek_dur > 0 ? s->peek_dur : 1);
        out->flags = s->compressed ? (s->peek_key ? (DWORD)WM_SF_CLEANPOINT : 0u) : (DWORD)WM_SF_CLEANPOINT;
        if (s->discont) { out->flags |= WM_SF_DISCONTINUITY; s->discont = false; }
        if (lock_alloc) alloc_locked = true;
        if (fmt_out) *fmt_out = out_fmt(*s);
        if (alloc_out) {
            AllocBox *ab = (fmt_out ? fmt_out->compressed : s->compressed) ? s->alloc_stream : s->alloc_output;
            if (ab) ab->retain();
            *alloc_out = ab;
        }
        return S_OK;
    }
    static OutFmt out_fmt(const WmStream &s)
    {
        OutFmt f;
        f.compressed = s.compressed; f.rgb = !s.compressed && s.rgb; f.topdown = s.topdown;
        f.width = s.width; f.height = s.height; f.bits = s.bits; f.out_size = s.out_size;
        f.out_num = s.out_num; f.number = s.number;
        return f;
    }
    /* the sample as an INSSBuffer: RGB rows are flipped (bottom-up DIBs) and padded to DWORDs; uses only
     * `f` (the stream may change while the application's allocator runs) */
    static HRESULT make_buffer(RawSample &r, const OutFmt &f, Allocator *a, INSSBuffer_ **out)
    {
        *out = nullptr;
        IMFMediaBuffer_ *mb = nullptr;
        if (r.smp->ConvertToContiguousBuffer(&mb) < 0 || !mb) return E_FAIL;
        if (!f.rgb && !a) {   /* no copy */
            Buffer *b = new (std::nothrow) Buffer(mb);
            mb->Release();
            if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }
            *out = b;
            return S_OK;
        }
        BYTE *src = nullptr; DWORD max = 0, cur = 0;
        if (mb->Lock(&src, &max, &cur) < 0 || !src) { mb->Release(); return E_OUTOFMEMORY; }
        tt::CallRefs refs;
        refs.hold(mb);
        refs.locked(mb);
        DWORD size = f.rgb ? f.out_size : cur;
        INSSBuffer_ *b = nullptr;
        HRESULT hr;
        if (a) hr = a->fn(a->ctx, f, r, size, &b);
        else { Buffer *own = new (std::nothrow) Buffer(size); hr = (own && own->ok()) ? S_OK : E_OUTOFMEMORY; b = own; }
        if (b) refs.hold(b, [](void *p) { tt::com_release_safe(static_cast<INSSBuffer_ *>(p)); });
        BYTE *dst = nullptr; DWORD cap = 0;
        if (hr >= 0) {
            if (!b || (a && !tt_probe_com_iface(b, 8, true))) {
                hr = E_INVALIDARG;
            } else {
                HRESULT h1, h2;
                if (a) { tt::AppCall app; h1 = b->GetBuffer(&dst); h2 = h1 >= 0 ? b->GetMaxLength(&cap) : h1; }
                else { h1 = b->GetBuffer(&dst); h2 = h1 >= 0 ? b->GetMaxLength(&cap) : h1; }
                if (h1 < 0 || h2 < 0 || !dst || cap < size || (a && size && !tt_mem_writable(dst, size)))
                    hr = E_INVALIDARG;
            }
        }
        if (hr >= 0) {
            auto poke_zero = [&](BYTE *p, size_t n) -> bool {
                if (!n) return true;
                if (!a) { memset(p, 0, n); return true; }
                static const BYTE zeros[256] = {};
                while (n) {
                    size_t k = n < sizeof(zeros) ? n : sizeof(zeros);
                    if (!tt_poke_copy(p, zeros, k)) return false;
                    p += k; n -= k;
                }
                return true;
            };
            if (f.rgb) {
                uint64_t sstride64 = (uint64_t)(unsigned)f.width * (unsigned)f.bits / 8u;
                DWORD dstride = rgb_stride(f.width, f.bits);
                uint64_t sbytes = 0, dbytes = 0;
                if (sstride64 > UINT32_MAX || !dstride ||
                    !tt::checked_mul<uint64_t>(sstride64, (DWORD)f.height, &sbytes) || sbytes > cur ||
                    !tt::checked_mul<uint64_t>(dstride, (DWORD)f.height, &dbytes) || dbytes > size) {
                    if (!poke_zero(dst, size)) hr = E_INVALIDARG;
                } else {
                    DWORD sstride = (DWORD)sstride64;
                    for (int y = 0; y < f.height; y++) {
                        BYTE *d = dst + (size_t)(f.topdown ? y : f.height - 1 - y) * dstride;
                        if (a) {
                            if (sstride && !tt_poke_copy(d, src + (size_t)y * sstride, sstride)) { hr = E_INVALIDARG; break; }
                        } else if (sstride) {
                            memcpy(d, src + (size_t)y * sstride, sstride);
                        }
                        if (dstride > sstride && !poke_zero(d + sstride, dstride - sstride)) { hr = E_INVALIDARG; break; }
                    }
                }
            } else if (size) {
                if (a) { if (!tt_poke_copy(dst, src, size)) hr = E_INVALIDARG; }
                else memcpy(dst, src, size);
            }
            if (hr >= 0) {
                if (a) { tt::AppCall app; b->SetLength(size); }
                else b->SetLength(size);
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) return E_POINTER;
                refs.give(b);
            }
        }
        return hr;
    }

    /* ---- output settings (takes lock internally; never touches guest memory under lock) ---- */
    HRESULT get_setting(DWORD o, const WCHAR *name, int *type, BYTE *value, WORD *len)
    {
        if (!name || !type || !len) {
            tt::UnwindLock l(lock);
            return is_open() ? E_INVALIDARG : E_UNEXPECTED_;
        }
        WORD cap = 0;
        if (!tt_mem_writable(type, sizeof(*type)) || !tt_mem_writable(len, sizeof(*len)) ||
            !tt_peek_copy(&cap, len, sizeof(cap)))
            return E_POINTER;
        asm volatile("" : "+r"(cap));
        std::u16string name_w;
        std::string key;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, name_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (value && cap && !tt_mem_writable(value, cap)) return E_POINTER;
        if (!tt_u16_to_utf8(name_w, key)) return E_OUTOFMEMORY;
        int dtype = 0;
        WORD sz = 0;
        DWORD val = 0;
        {
            tt::UnwindLock l(lock);
            if (!is_open()) return E_UNEXPECTED_;
            WmStream *s = by_output(o);
            if (!s) return E_INVALIDARG;
            size_t found = NSETTINGS;
            for (size_t k = 0; k < NSETTINGS; k++) {
                if (!strcmp(setting_defs[k].name, key.c_str())) { found = k; break; }
            }
            if (found == NSETTINGS) return E_INVALIDARG;
            const SettingDef &d = setting_defs[found];
            HRESULT ahr = setting_access_hr(s->video ? d.get_v : d.get_a, async);
            if (ahr < 0) return ahr;
            dtype = d.type;
            sz = setting_size(d.type);
            val = s->settings[found];
        }
        if (value && cap < sz) return tt_poke_copy(len, &sz, sizeof(sz)) ? ASF_E_BUFFERTOOSMALL : E_POINTER;
        if (!tt_poke_copy(type, &dtype, sizeof(dtype)) || !tt_poke_copy(len, &sz, sizeof(sz))) return E_POINTER;
        if (value) {
            if (sz == 2) { WORD w = (WORD)val; if (!tt_poke_copy(value, &w, 2)) return E_POINTER; }
            else if (!tt_poke_copy(value, &val, 4)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT set_setting(DWORD o, const WCHAR *name, int type, const BYTE *value, WORD len)
    {
        if (!name || !value) {
            tt::UnwindLock l(lock);
            return is_open() ? E_INVALIDARG : E_UNEXPECTED_;
        }
        std::u16string name_w;
        std::string key;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, name_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (len && !tt_mem_readable(value, len)) return E_POINTER;
        if (!tt_u16_to_utf8(name_w, key)) return E_OUTOFMEMORY;
        DWORD v4 = 0; WORD v2 = 0;
        if (len >= 2 && !tt_peek_copy(&v2, value, 2)) return E_POINTER;
        if (len >= 4 && !tt_peek_copy(&v4, value, 4)) return E_POINTER;
        tt::UnwindLock l(lock);
        if (!is_open()) return E_UNEXPECTED_;
        WmStream *s = by_output(o);
        if (!s) return E_INVALIDARG;
        for (size_t k = 0; k < NSETTINGS; k++) {
            const SettingDef &d = setting_defs[k];
            if (strcmp(d.name, key.c_str())) continue;
            HRESULT ahr = setting_access_hr(s->video ? d.set_v : d.set_a, async);
            if (ahr < 0) return ahr;
            if (type != d.type || len < setting_size(d.type)) return E_INVALIDARG;
            s->settings[k] = (len == 2 || d.type == T_WORD) ? (DWORD)v2 : v4;
            return S_OK;
        }
        return E_INVALIDARG;
    }

    /* ---- header attributes ---- */
    const Attr *find_attr(const char *name, WORD stream = 0) const
    {
        for (auto &a : attrs) if (a.stream == stream && a.name == name) return &a;
        return nullptr;
    }
    Attr *find_attr_mut(const char *name, WORD stream = 0)
    {
        for (auto &a : attrs) if (a.stream == stream && a.name == name) return &a;
        return nullptr;
    }
    bool push_attr(Attr &&a)
    {
        WORD s = a.stream;
        if (!tt::try_vec_grow(attrs, attrs.size() + 1)) return false;
        if (attr_stream_counts.find(s) == attr_stream_counts.end() &&
            !tt::try_hash_insert_probe(attr_stream_counts))
            return false;
        attrs.push_back(std::move(a));
        attr_stream_counts[s]++;
        return true;
    }
    void erase_attr(size_t raw)
    {
        WORD s = attrs[raw].stream;
        attrs.erase(attrs.begin() + (ptrdiff_t)raw);
        auto it = attr_stream_counts.find(s);
        if (it != attr_stream_counts.end() && it->second > 0) it->second--;
    }
    size_t stream_attr_count(WORD stream) const
    {
        auto it = attr_stream_counts.find(stream);
        return it != attr_stream_counts.end() ? it->second : 0;
    }
    void add_attr(const char *name, int type, const void *v, size_t n, WORD stream = 0, WORD lang = 0)
    {
        push_attr({ stream, lang, name, type, std::vector<BYTE>((const BYTE *)v, (const BYTE *)v + n) });
    }
    void add_dword(const char *name, int type, DWORD v) { add_attr(name, type, &v, 4); }
    void add_string(const char *name, const char *v)
    {
        tt::U16 w(v ? v : "");
        if (!w.c_str()) return;
        add_attr(name, T_STRING, w.c_str(), (tt_wcslen(w.c_str()) + 1) * sizeof(WCHAR));
    }

private:
#ifdef TT_HAVE_FFMPEG
    /* the streams and file attributes from the container */
    bool scan()
    {
        AVFormatContext *fc = tt_mf_reader_format(mf);
        for (DWORD i = 0;; i++) {
            AVStream *st = tt_mf_reader_stream(mf, i);
            if (!st) break;
            AVCodecParameters *cp = st->codecpar;
            WmStream s;
            s.index = i;
            s.video = cp->codec_type == AVMEDIA_TYPE_VIDEO;
            s.number = (WORD)st->id;
            s.bitrate = (DWORD)std::max<int64_t>(cp->bit_rate, 0);
            if (!s.bitrate && s.number < 128 && asf_rates.bitrates[s.number])
                s.bitrate = asf_rates.bitrates[s.number];
            if (st->start_time != AV_NOPTS_VALUE) s.start_ts = std::max<LONGLONG>(tt_av_to_100ns(st->start_time, st->time_base), 0);
            WM_MEDIA_TYPE_ m{};
            std::vector<BYTE> f;
            const uint8_t *extra = cp->extradata;
            size_t nextra = (cp->extradata && cp->extradata_size > 0) ? (size_t)cp->extradata_size : 0;
            if (s.video) {
                s.width = cp->width; s.height = cp->height;
                if (s.width <= 0 || s.height <= 0) { mf->SetStreamSelection(i, FALSE); continue; }
                if (nextra > 0xFFFFFFFFu - sizeof(VIDEOINFOHEADER_)) nextra = 0xFFFFFFFFu - sizeof(VIDEOINFOHEADER_);
                AVRational fr = st->avg_frame_rate.num ? st->avg_frame_rate : st->r_frame_rate;
                s.frame_dur = fr.num && fr.den ? (LONGLONG)(1e7 * fr.den / fr.num) : 0;
                DWORD fcc = cp->codec_tag;
                GUID sub = fcc ? fourcc_guid(fcc) : tt_av_video_subtype(cp->codec_id, 0);
                VIDEOINFOHEADER_ v{};
                v.rcSource = v.rcTarget = { 0, 0, s.width, s.height };
                v.dwBitRate = s.bitrate; v.AvgTimePerFrame = 0;
                v.bmiHeader.biSize = (DWORD)(sizeof(BITMAPINFOHEADER_) + nextra);
                v.bmiHeader.biWidth = s.width; v.bmiHeader.biHeight = s.height; v.bmiHeader.biPlanes = 1;
                v.bmiHeader.biBitCount = (WORD)(cp->bits_per_coded_sample ? cp->bits_per_coded_sample : 24);
                v.bmiHeader.biCompression = fcc ? fcc : sub.d1;
                f.assign((BYTE *)&v, (BYTE *)(&v + 1));
                m.majortype = MFMediaType_Video; m.subtype = sub; m.bTemporalCompression = 1; m.formattype = FORMAT_VideoInfo;
                uint64_t frame4 = 0;
                if (!tt::checked_mul<uint64_t>((uint64_t)s.width, (uint64_t)s.height, &frame4) ||
                    !tt::checked_mul<uint64_t>(frame4, 4ull, &frame4) || frame4 > UINT32_MAX)
                    frame4 = UINT32_MAX;
                s.max_stream_size = (DWORD)std::max<uint64_t>(frame4, 65536ull);
            } else {
                s.channels = cp->ch_layout.nb_channels; s.rate = cp->sample_rate;
                if (nextra > 0xFFFFu) nextra = 0xFFFFu;
                int bits;
                WORD tag = (WORD)(cp->codec_tag ? cp->codec_tag : tt_av_audio_subtype(cp->codec_id, &bits).d1);
                WAVEFORMATEX_ w{};
                w.wFormatTag = tag; w.nChannels = (WORD)s.channels; w.nSamplesPerSec = (DWORD)s.rate;
                w.nAvgBytesPerSec = s.bitrate / 8; w.nBlockAlign = (WORD)cp->block_align;
                w.wBitsPerSample = (WORD)(cp->bits_per_coded_sample ? cp->bits_per_coded_sample : 16);
                w.cbSize = (WORD)nextra;
                f.assign((BYTE *)&w, (BYTE *)(&w + 1));
                m.majortype = MFMediaType_Audio; m.subtype = fourcc_guid(tag); m.bFixedSizeSamples = 1;
                m.lSampleSize = (ULONG)cp->block_align; m.formattype = FORMAT_WaveFormatEx;
                s.max_stream_size = (DWORD)std::clamp<int64_t>((int64_t)cp->block_align * 16, 65536, UINT32_MAX);
                if (!s.channels || !s.rate) { mf->SetStreamSelection(i, FALSE); continue; }   /* not demuxed for nothing */
            }
            if (nextra) f.insert(f.end(), extra, extra + nextra);
            m.cbFormat = (ULONG)f.size(); m.pbFormat = f.data();
            s.native.set(m);
            static const struct { AVCodecID id; const char *name; } names[] = {
                { AV_CODEC_ID_WMV1, "Windows Media Video 7" }, { AV_CODEC_ID_WMV2, "Windows Media Video 8" },
                { AV_CODEC_ID_WMV3, "Windows Media Video 9" }, { AV_CODEC_ID_VC1, "Windows Media Video 9 Advanced Profile" },
                { AV_CODEC_ID_WMAV1, "Windows Media Audio" }, { AV_CODEC_ID_WMAV2, "Windows Media Audio 9.2" },
                { AV_CODEC_ID_WMAPRO, "Windows Media Audio 10 Professional" }, { AV_CODEC_ID_WMAVOICE, "Windows Media Audio Voice" },
                { AV_CODEC_ID_WMALOSSLESS, "Windows Media Audio 10 Lossless" }, { AV_CODEC_ID_MP3, "MPEG Layer-3" },
            };
            for (auto &n : names) if (n.id == cp->codec_id) s.codec_name = n.name;
            streams.push_back(std::move(s));
        }
        if (streams.empty()) return false;
        /* the ASF stream numbers (1..127); other containers number their streams from 1 */
        bool ok = true;
        for (size_t i = 0; i < streams.size(); i++) {
            if (!streams[i].number || streams[i].number > 127) ok = false;
            for (size_t j = 0; j < i; j++) if (streams[j].number == streams[i].number) ok = false;
        }
        if (!ok) for (size_t i = 0; i < streams.size(); i++) streams[i].number = (WORD)(i + 1);
        std::stable_sort(streams.begin(), streams.end(), [](const WmStream &a, const WmStream &b) { return a.number < b.number; });
        /* Fallback if any stream still lacks a bitrate when File Properties max_bitrate is known. */
        if (asf_rates.file_max_bitrate) {
            uint64_t known = 0;
            size_t missing = 0;
            for (const auto &s : streams) {
                if (s.bitrate) known += s.bitrate;
                else missing++;
            }
            if (missing && asf_rates.file_max_bitrate > known) {
                DWORD est = (DWORD)((asf_rates.file_max_bitrate - known) / missing);
                for (auto &s : streams) {
                    if (s.bitrate) continue;
                    s.bitrate = est;
                    if (s.video && s.native.fmt.size() >= sizeof(VIDEOINFOHEADER_)) {
                        VIDEOINFOHEADER_ v{};
                        memcpy(&v, s.native.fmt.data(), sizeof v);
                        v.dwBitRate = est;
                        memcpy(s.native.fmt.data(), &v, sizeof v);
                    }
                }
            }
        }

        duration = asf_rates.duration_100ns > 0 ? asf_rates.duration_100ns : (fc->duration != AV_NOPTS_VALUE ? fc->duration * 10 : 0);
        seekable = fc->pb && (fc->pb->seekable & AVIO_SEEKABLE_NORMAL) && duration > 0;
        bool audio = false, video = false;
        for (auto &s : streams) (s.video ? video : audio) = true;
        QWORD d = (QWORD)duration;
        add_attr("Duration", T_QWORD, &d, 8);
        add_dword("Bitrate", T_DWORD, (DWORD)std::max<int64_t>(fc->bit_rate, 0));
        add_dword("Seekable", T_BOOL, seekable);
        add_dword("Stridable", T_BOOL, 0);
        add_dword("Broadcast", T_BOOL, 0);
        add_dword("Is_Protected", T_BOOL, 0);
        add_dword("Is_Trusted", T_BOOL, 0);
        add_dword("HasAudio", T_BOOL, audio);
        add_dword("HasVideo", T_BOOL, video);
        add_dword("HasImage", T_BOOL, 0);
        /* FFmpeg's names for the ASF content description and the WM/ attributes (ff_asf_metadata_conv) */
        static const char *const conv[][3] = {
            { "Title", "title", nullptr }, { "Author", "artist", "author" }, { "Copyright", "copyright", nullptr },
            { "Description", "comment", nullptr }, { "Rating", "rating", nullptr },
            { "WM/AlbumArtist", "album_artist", nullptr }, { "WM/AlbumTitle", "album", nullptr }, { "WM/Composer", "composer", nullptr },
            { "WM/EncodedBy", "encoded_by", nullptr }, { "WM/ToolName", "encoder", nullptr }, { "WM/Genre", "genre", nullptr },
            { "WM/Language", "language", nullptr }, { "WM/OriginalFilename", "filename", nullptr }, { "WM/PartOfSet", "disc", nullptr },
            { "WM/Publisher", "publisher", nullptr }, { "WM/TrackNumber", "track", nullptr },
        };
        std::vector<const char *> used;
        for (size_t i = 0; i < sizeof conv / sizeof conv[0]; i++) {
            AVDictionaryEntry *e = av.av_dict_get(fc->metadata, conv[i][1], nullptr, 0);
            if (!e && conv[i][2]) e = av.av_dict_get(fc->metadata, conv[i][2], nullptr, 0);
            if (e) used.push_back(e->key);
            if (e || i < 5) add_string(conv[i][0], e ? e->value : "");   /* the content description is always there */
        }
        for (AVDictionaryEntry *e = nullptr; (e = av.av_dict_get(fc->metadata, "", e, AV_DICT_IGNORE_SUFFIX));) {
            if (std::find(used.begin(), used.end(), (const char *)e->key) != used.end()) continue;
            if (!strcmp(e->key, "author")) continue;
            add_string(e->key, e->value);
        }
        for (unsigned i = 0; i < fc->nb_chapters; i++) {
            AVChapter *c = fc->chapters[i];
            AVDictionaryEntry *e = av.av_dict_get(c->metadata, "title", nullptr, 0);
            markers.push_back({ e ? e->value : "", (QWORD)std::max<LONGLONG>(tt_av_to_100ns(c->start, c->time_base), 0) });
        }
        return true;
    }
#else
    bool scan() { return false; }
#endif
};

/* ================================================================== tear-offs (members of their object) */

template <class I> class TearOff : public I {
protected:
    tt::IUnknown *outer_;
public:
    explicit TearOff(tt::IUnknown *o) : outer_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return outer_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return outer_->AddRef(); }
    ULONG WINAPI Release() override { return outer_->Release(); }
};

/* ---- IWMStreamConfig + IWMMediaProps: a copy of a stream's description ---- */
class StreamConfig final : public tt::Com<StreamConfig, IWMStreamConfig_> {
    class Props final : public TearOff<IWMMediaProps_> {
    public:
        using TearOff::TearOff;
        MediaType type;
        HRESULT WINAPI GetType(GUID *t) override { if (!t || !tt_probe_poke_copy(t, &type.mt.majortype, sizeof(*t))) return E_POINTER; return S_OK; }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetMediaType(WM_MEDIA_TYPE_ *mt, DWORD *size) override { return type.get(mt, size); }
        HRESULT WINAPI SetMediaType(WM_MEDIA_TYPE_ *mt) override
        {
            WM_MEDIA_TYPE_ snap{};
            if (!mt || !tt_peek_copy(&snap, mt, sizeof(snap))) return E_POINTER;
            return type.set(snap);
        }
    } props_{ this };
    WORD number_;
    std::string name_, conn_;
    DWORD bitrate_, window_ = 3000;
public:
    StreamConfig(const WmStream &s) : number_(s.number), conn_(std::to_string(s.number)), bitrate_(s.bitrate) { props_.type = s.native; }
    explicit StreamConfig(const GUID &major) : number_(1), conn_("1"), bitrate_(64000) { props_.type.mt.majortype = major; }
    StreamConfig(const GUID &major, WORD num, const std::string &name, const std::string &conn, DWORD bitrate, DWORD win)
        : number_(num), name_(name), conn_(conn), bitrate_(bitrate), window_(win)
    {
        props_.type.mt.majortype = major;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        if (g == IID_IWMMediaProps)
            return tt::com_publish(out, static_cast<IWMMediaProps_ *>(&props_), this);
        return qi(g, out, { &IID_IWMStreamConfig });
    }
    HRESULT WINAPI GetStreamType(GUID *t) override { if (!t || !tt_probe_poke_copy(t, &props_.type.mt.majortype, sizeof(*t))) return E_POINTER; return S_OK; }
    HRESULT WINAPI GetStreamNumber(WORD *n) override { if (!n || !tt_probe_poke_copy(n, &number_, sizeof(*n))) return E_POINTER; return S_OK; }
    HRESULT WINAPI SetStreamNumber(WORD n) override { if (!n || n > 63) return E_INVALIDARG; number_ = n; return S_OK; }
    HRESULT WINAPI GetStreamName(WCHAR *name, WORD *len) override { return copy_wstr(name_, name, len); }
    HRESULT WINAPI SetStreamName(const WCHAR *name) override
    {
        if (!name) return E_POINTER;
        std::u16string ws;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        std::string tmp;
        if (!tt_u16_to_utf8(ws, tmp)) return E_OUTOFMEMORY;
        name_ = std::move(tmp);
        return S_OK;
    }
    HRESULT WINAPI GetConnectionName(WCHAR *name, WORD *len) override { return copy_wstr(conn_, name, len); }
    HRESULT WINAPI SetConnectionName(const WCHAR *name) override
    {
        if (!name) return E_POINTER;
        std::u16string ws;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        std::string tmp;
        if (!tt_u16_to_utf8(ws, tmp)) return E_OUTOFMEMORY;
        conn_ = std::move(tmp);
        return S_OK;
    }
    HRESULT WINAPI GetBitrate(DWORD *r) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(r), bitrate_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetBitrate(DWORD r) override { bitrate_ = r; return S_OK; }
    HRESULT WINAPI GetBufferWindow(DWORD *ms) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ms), window_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetBufferWindow(DWORD ms) override { window_ = ms; return S_OK; }
};

/* ---- IWMOutputMediaProps: a copy of an output type ---- */
class OutputProps final : public tt::Com<OutputProps, IWMOutputMediaProps_> {
    GUID major_;
    MediaType type_;
    std::string conn_;
public:
    OutputProps(const MediaType &t, WORD stream) : major_(t.mt.majortype), type_(t), conn_(std::to_string(stream)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMMediaProps, &IID_IWMOutputMediaProps }); }
    HRESULT WINAPI GetType(GUID *t) override { if (!t || !tt_probe_poke_copy(t, &major_, sizeof(*t))) return E_POINTER; return S_OK; }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetMediaType(WM_MEDIA_TYPE_ *mt, DWORD *size) override { return type_.get(mt, size); }
    HRESULT WINAPI SetMediaType(WM_MEDIA_TYPE_ *mt) override
    {
        WM_MEDIA_TYPE_ snap{};
        if (!mt || !tt_peek_copy(&snap, mt, sizeof(snap))) return E_POINTER;
        if (!(snap.majortype == major_)) return E_FAIL;   /* an output keeps its major type */
        return type_.set(snap);
    }
    HRESULT WINAPI GetStreamGroupName(WCHAR *name, WORD *len) override { return copy_wstr("", name, len); }
    HRESULT WINAPI GetConnectionName(WCHAR *name, WORD *len) override { return copy_wstr(conn_, name, len); }
};

class MutualExclusionObj final : public tt::Com<MutualExclusionObj, IWMMutualExclusion_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    GUID type_{};
    std::vector<WORD> streams_;
public:
    ~MutualExclusionObj() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMStreamList, &IID_IWMMutualExclusion }); }
    HRESULT WINAPI GetStreams(WORD *arr, WORD *count) override
    {
        WORD cap = 0;
        if (!count || !tt_mem_writable(count, sizeof(*count)) || !tt_peek_copy(&cap, count, sizeof(cap))) return E_INVALIDARG;
        asm volatile("" : "+r"(cap));
        if (arr && cap && !tt_mem_writable(arr, (size_t)cap * sizeof(WORD))) return E_POINTER;
        std::vector<WORD> snap;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(snap, streams_.size())) return E_OUTOFMEMORY;
            snap.assign(streams_.begin(), streams_.end());
        }
        WORD cnt = (WORD)snap.size();
        if (arr && cap < snap.size()) return tt_poke_copy(count, &cnt, sizeof(cnt)) ? ASF_E_BUFFERTOOSMALL : E_INVALIDARG;
        if (arr && !snap.empty() && !tt_poke_copy(arr, snap.data(), snap.size() * sizeof(WORD))) return E_POINTER;
        return tt_poke_copy(count, &cnt, sizeof(cnt)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI AddStream(WORD num) override
    {
        if (!num || num > 63) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        if (std::find(streams_.begin(), streams_.end(), num) == streams_.end()) {
            if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) return E_OUTOFMEMORY;
            streams_.push_back(num);
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveStream(WORD num) override
    {
        tt::SysvScopedLock l(lock_);
        auto it = std::find(streams_.begin(), streams_.end(), num);
        if (it == streams_.end()) return NS_E_NO_STREAM;
        streams_.erase(it);
        return S_OK;
    }
    HRESULT WINAPI GetType(GUID *t) override
    {
        GUID g{};
        { tt::SysvScopedLock l(lock_); g = type_; }
        if (!t || !tt_probe_poke_copy(t, &g, sizeof(g))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetType(const GUID &t) override
    {
        GUID g{};
        if (!tt_probe_guid_ref(t, &g)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        type_ = g;
        return S_OK;
    }
};

class BandwidthSharingObj final : public tt::Com<BandwidthSharingObj, IWMBandwidthSharing_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    GUID type_{};
    DWORD bitrate_ = 0, buffer_ = 0;
    std::vector<WORD> streams_;
public:
    ~BandwidthSharingObj() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMStreamList, &IID_IWMBandwidthSharing }); }
    HRESULT WINAPI GetStreams(WORD *arr, WORD *count) override
    {
        WORD cap = 0;
        if (!count || !tt_mem_writable(count, sizeof(*count)) || !tt_peek_copy(&cap, count, sizeof(cap))) return E_INVALIDARG;
        asm volatile("" : "+r"(cap));
        if (arr && cap && !tt_mem_writable(arr, (size_t)cap * sizeof(WORD))) return E_POINTER;
        std::vector<WORD> snap;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(snap, streams_.size())) return E_OUTOFMEMORY;
            snap.assign(streams_.begin(), streams_.end());
        }
        WORD cnt = (WORD)snap.size();
        if (arr && cap < snap.size()) return tt_poke_copy(count, &cnt, sizeof(cnt)) ? ASF_E_BUFFERTOOSMALL : E_INVALIDARG;
        if (arr && !snap.empty() && !tt_poke_copy(arr, snap.data(), snap.size() * sizeof(WORD))) return E_POINTER;
        return tt_poke_copy(count, &cnt, sizeof(cnt)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI AddStream(WORD num) override
    {
        if (!num || num > 63) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        if (std::find(streams_.begin(), streams_.end(), num) == streams_.end()) {
            if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) return E_OUTOFMEMORY;
            streams_.push_back(num);
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveStream(WORD num) override
    {
        tt::SysvScopedLock l(lock_);
        auto it = std::find(streams_.begin(), streams_.end(), num);
        if (it == streams_.end()) return NS_E_NO_STREAM;
        streams_.erase(it);
        return S_OK;
    }
    HRESULT WINAPI GetType(GUID *t) override
    {
        GUID g{};
        { tt::SysvScopedLock l(lock_); g = type_; }
        if (!t || !tt_probe_poke_copy(t, &g, sizeof(g))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetType(const GUID &t) override
    {
        GUID g{};
        if (!tt_probe_guid_ref(t, &g)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        type_ = g;
        return S_OK;
    }
    HRESULT WINAPI GetBandwidth(DWORD *br, DWORD *buf) override
    {
        if (!br || !buf || !tt_mem_writable(br, sizeof(*br)) || !tt_mem_writable(buf, sizeof(*buf))) return E_POINTER;
        DWORD br_v = 0, buf_v = 0;
        { tt::ScopedLock l(lock_); br_v = bitrate_; buf_v = buffer_; }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(br), br_v) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(buf), buf_v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetBandwidth(DWORD br, DWORD buf) override
    {
        tt::ScopedLock l(lock_);
        bitrate_ = br; buffer_ = buf;
        return S_OK;
    }
};

class StreamPrioObj final : public tt::Com<StreamPrioObj, IWMStreamPrioritization_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<WM_STREAM_PRIORITY_RECORD_> recs_;
public:
    ~StreamPrioObj() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMStreamPrioritization }); }
    HRESULT WINAPI GetPriorityRecords(WM_STREAM_PRIORITY_RECORD_ *arr, WORD *count) override
    {
        WORD cap = 0;
        if (!count || !tt_mem_writable(count, sizeof(*count)) || !tt_peek_copy(&cap, count, sizeof(cap))) return E_INVALIDARG;
        asm volatile("" : "+r"(cap));
        if (arr && cap && !tt_mem_writable(arr, (size_t)cap * sizeof(*arr))) return E_POINTER;
        std::vector<WM_STREAM_PRIORITY_RECORD_> snap;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(snap, recs_.size())) return E_OUTOFMEMORY;
            snap = recs_;
        }
        WORD cnt = (WORD)snap.size();
        if (arr && cap < snap.size()) return tt_poke_copy(count, &cnt, sizeof(cnt)) ? ASF_E_BUFFERTOOSMALL : E_INVALIDARG;
        if (arr && !snap.empty() && !tt_poke_copy(arr, snap.data(), snap.size() * sizeof(*arr))) return E_POINTER;
        return tt_poke_copy(count, &cnt, sizeof(cnt)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetPriorityRecords(WM_STREAM_PRIORITY_RECORD_ *arr, WORD count) override
    {
        if (count && (!arr || !tt_mem_readable(arr, (size_t)count * sizeof(*arr)))) return E_INVALIDARG;
        std::vector<WM_STREAM_PRIORITY_RECORD_> tmp;
        if (count) {
            if (!tt::try_vec_grow(tmp, (size_t)count)) return E_OUTOFMEMORY;
            tmp.resize(count);
            if (!tt_peek_copy(tmp.data(), arr, (size_t)count * sizeof(*arr))) return E_INVALIDARG;
        }
        tt::SysvScopedLock l(lock_);
        recs_.swap(tmp);
        return S_OK;
    }
};

/* ---- IWMProfile3 shared implementation (reader tear-off or standalone) ---- */
class ProfileImpl {
    tt::IUnknown *self_;
    WmCore *c_;
    pthread_mutex_t plock_ = PTHREAD_MUTEX_INITIALIZER;
    int version_ = 0x90000;
    int storage_fmt_ = 1;
    std::string name_, desc_;
    GUID id_{};
    std::vector<tt::ComBoxNode<IWMStreamConfig_> *> extra_streams_;
    std::vector<WORD> removed_core_streams_;
    std::vector<tt::ComBoxNode<tt::IUnknown> *> mutexes_;
    std::vector<tt::ComBoxNode<tt::IUnknown> *> bw_shares_;
    tt::ComBoxNode<tt::IUnknown> *prio_ = nullptr;

    static WORD stream_num_of(IWMStreamConfig_ *cfg)
    {
        if (!cfg || !tt_probe_com_iface(cfg, 5, true)) return 0;
        WORD n = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = cfg->GetStreamNumber(&n); }
        return hr >= 0 ? n : 0;
    }
public:
    explicit ProfileImpl(tt::IUnknown *self, WmCore *c, int ver = 0x90000) : self_(self), c_(c), version_(ver) {}
    bool has_com_refs() const
    {
        return !extra_streams_.empty() || !mutexes_.empty() || !bw_shares_.empty() || prio_ != nullptr;
    }
    void drain_com_refs()
    {
        while (!extra_streams_.empty()) {
            auto *b = extra_streams_.back();
            extra_streams_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b) b->unpin();
        }
        while (!mutexes_.empty()) {
            auto *b = mutexes_.back();
            mutexes_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b) b->unpin();
        }
        while (!bw_shares_.empty()) {
            auto *b = bw_shares_.back();
            bw_shares_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b) b->unpin();
        }
        if (prio_) {
            auto *b = prio_;
            prio_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            b->unpin();
        }
    }
    ~ProfileImpl()
    {
        pthread_mutex_destroy(&plock_);
    }
    void set_meta(int ver, int sf, const std::string &name, const std::string &desc)
    {
        tt::SysvScopedLock l(plock_);
        version_ = ver; storage_fmt_ = sf; name_ = name; desc_ = desc;
    }
    HRESULT get_version(int *v)
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        int val = tt::locked_copy(plock_, version_);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), static_cast<uint32_t>(val)) ? S_OK : E_POINTER;
    }
    HRESULT get_name(WCHAR *name, DWORD *len)
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
        std::string s; { tt::SysvScopedLock l(plock_); s = name_; }
        return copy_wstr(s, name, len);
    }
    HRESULT set_name(const WCHAR *name)
    {
        if (!name) return E_INVALIDARG;
        std::u16string ws;
        std::string s;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (!tt_u16_to_utf8(ws, s)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(plock_);
        name_ = std::move(s);
        return S_OK;
    }
    HRESULT get_desc(WCHAR *desc, DWORD *len)
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
        std::string s; { tt::SysvScopedLock l(plock_); s = desc_; }
        return copy_wstr(s, desc, len);
    }
    HRESULT set_desc(const WCHAR *desc)
    {
        if (!desc) return E_INVALIDARG;
        std::u16string ws;
        std::string s;
        bool oom = false;
        if (!tt_peek_guest_wstr(desc, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (!tt_u16_to_utf8(ws, s)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(plock_);
        desc_ = std::move(s);
        return S_OK;
    }
    HRESULT get_stream_count(DWORD *count)
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        DWORD total = 0;
        std::vector<WORD> rem;
        {
            tt::SysvScopedLock l(plock_);
            rem = removed_core_streams_;
            total = (DWORD)extra_streams_.size();
        }
        if (c_) {
            tt::UnwindLock l(c_->lock);
            for (const auto &s : c_->streams)
                if (std::find(rem.begin(), rem.end(), s.number) == rem.end()) total++;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), total) ? S_OK : E_POINTER;
    }
    HRESULT get_stream(DWORD i, IWMStreamConfig_ **config)
    {
        if (!config) return E_INVALIDARG;
        if (!tt::com_clear(config)) return E_POINTER;
        DWORD core_idx = 0;
        if (c_) {
            std::vector<WORD> rem;
            {
                tt::SysvScopedLock l(plock_);
                if (!tt::try_vec_grow(rem, removed_core_streams_.size())) return E_OUTOFMEMORY;
                rem.assign(removed_core_streams_.begin(), removed_core_streams_.end());
            }
            StreamConfig *sc = nullptr;
            bool matched = false;
            {
                tt::UnwindLock l(c_->lock);
                for (const auto &s : c_->streams) {
                    if (std::find(rem.begin(), rem.end(), s.number) != rem.end()) continue;
                    if (core_idx == i) {
                        sc = new (std::nothrow) StreamConfig(s);
                        matched = true;
                        break;
                    }
                    core_idx++;
                }
            }
            if (matched) return tt::com_publish_owned(config, static_cast<IWMStreamConfig_ *>(sc), sc);
        }
        DWORD ei = i - core_idx;
        tt::CallRefs refs;
        tt::ComBoxNode<IWMStreamConfig_> *box = nullptr;
        {
            tt::SysvScopedLock l(plock_);
            if (ei >= extra_streams_.size()) return E_INVALIDARG;
            box = extra_streams_[ei];
            box->pin();
        }
        refs.hold(box, [](void *x) { static_cast<tt::ComBoxNode<IWMStreamConfig_> *>(x)->unpin(); });
        if (!tt::com_addref_safe(box->ptr)) return E_FAIL;
        return tt::com_publish_guest_owned(config, box->ptr);
    }
    HRESULT get_stream_by_number(WORD n, IWMStreamConfig_ **config)
    {
        if (!config) return E_INVALIDARG;
        if (!tt::com_clear(config)) return E_POINTER;
        tt::CallRefs refs;
        self_->AddRef();
        refs.hold(self_);
        auto *snap = new (std::nothrow) std::vector<tt::ComBoxNode<IWMStreamConfig_> *>();
        if (!snap) return E_OUTOFMEMORY;
        refs.hold(snap, [](void *x) { delete static_cast<std::vector<tt::ComBoxNode<IWMStreamConfig_> *> *>(x); });
        bool core_removed = false;
        {
            tt::SysvScopedLock l(plock_);
            core_removed = std::find(removed_core_streams_.begin(), removed_core_streams_.end(), n) != removed_core_streams_.end();
            *snap = extra_streams_;
            for (auto *b : *snap) b->pin();
        }
        for (auto *b : *snap) refs.hold(b, [](void *x) { static_cast<tt::ComBoxNode<IWMStreamConfig_> *>(x)->unpin(); });
        IWMStreamConfig_ *found_cfg = nullptr;
        for (auto *b : *snap) {
            if (stream_num_of(b->ptr) == n && tt::com_addref_safe(b->ptr)) {
                found_cfg = b->ptr;
                break;
            }
        }
        if (found_cfg) return tt::com_publish_guest_owned(config, found_cfg);
        if (c_ && !core_removed) {
            StreamConfig *sc = nullptr;
            bool matched = false;
            {
                tt::UnwindLock l(c_->lock);
                WmStream *s = c_->by_number(n);
                if (s) {
                    sc = new (std::nothrow) StreamConfig(*s);
                    matched = true;
                }
            }
            if (matched) return tt::com_publish_owned(config, static_cast<IWMStreamConfig_ *>(sc), sc);
        }
        return NS_E_NO_STREAM;
    }
    HRESULT remove_stream_by_number(WORD n)
    {
        if (!n || n > 63) return E_INVALIDARG;
        tt::CallRefs refs;
        self_->AddRef();
        refs.hold(self_);
        auto *snap = new (std::nothrow) std::vector<tt::ComBoxNode<IWMStreamConfig_> *>();
        if (!snap) return E_OUTOFMEMORY;
        refs.hold(snap, [](void *x) { delete static_cast<std::vector<tt::ComBoxNode<IWMStreamConfig_> *> *>(x); });
        {
            tt::SysvScopedLock l(plock_);
            *snap = extra_streams_;
            for (auto *b : *snap) b->pin();
        }
        for (auto *b : *snap) refs.hold(b, [](void *x) { static_cast<tt::ComBoxNode<IWMStreamConfig_> *>(x)->unpin(); });
        tt::ComBoxNode<IWMStreamConfig_> *match = nullptr;
        for (auto *b : *snap) {
            if (stream_num_of(b->ptr) == n) { match = b; break; }
        }
        if (match) {
            tt::ComBoxNode<IWMStreamConfig_> *drop = nullptr;
            {
                tt::SysvScopedLock l(plock_);
                for (auto it = extra_streams_.begin(); it != extra_streams_.end(); ++it) {
                    if (*it == match) { drop = *it; extra_streams_.erase(it); break; }
                }
            }
            if (drop) { drop->unpin(); return S_OK; }
        }
        if (c_) {
            bool found = false;
            { tt::UnwindLock l(c_->lock); found = c_->by_number(n) != nullptr; }
            if (found) {
                tt::SysvScopedLock l(plock_);
                if (std::find(removed_core_streams_.begin(), removed_core_streams_.end(), n) == removed_core_streams_.end()) {
                    if (!tt::try_vec_grow(removed_core_streams_, removed_core_streams_.size() + 1u)) return E_OUTOFMEMORY;
                    removed_core_streams_.push_back(n);
                    return S_OK;
                }
            }
        }
        return NS_E_NO_STREAM;
    }
    HRESULT remove_stream(IWMStreamConfig_ *cfg)
    {
        if (!cfg || !tt_probe_com_iface(cfg, 14, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        self_->AddRef();
        self_pin.hold(self_);
        WORD n = stream_num_of(cfg);
        return n ? remove_stream_by_number(n) : NS_E_NO_STREAM;
    }
    HRESULT add_stream(IWMStreamConfig_ *cfg)
    {
        if (!cfg || !tt_probe_com_iface(cfg, 14, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        self_->AddRef();
        self_pin.hold(self_);
        auto *box = tt::ComBoxNode<IWMStreamConfig_>::retain(cfg);
        if (!box) return E_OUTOFMEMORY;
        bool ok = false;
        {
            tt::SysvScopedLock l(plock_);
            if (tt::try_vec_grow(extra_streams_, extra_streams_.size() + 1u)) {
                extra_streams_.push_back(box);
                ok = true;
            }
        }
        if (!ok) { box->unpin(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT reconfig_stream(IWMStreamConfig_ *cfg)
    {
        if (!cfg || !tt_probe_com_iface(cfg, 14, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        self_->AddRef();
        self_pin.hold(self_);
        WORD n = stream_num_of(cfg);
        if (!n) return E_INVALIDARG;
        HRESULT hr = remove_stream_by_number(n);
        if (hr < 0) return hr;
        return add_stream(cfg);
    }
    HRESULT create_new_stream(const GUID &type, IWMStreamConfig_ **c)
    {
        if (!c) return E_POINTER;
        if (!tt::com_clear(c)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(type, &g)) return E_INVALIDARG;
        auto *obj = new (std::nothrow) StreamConfig(g);
        return tt::com_publish_owned(c, static_cast<IWMStreamConfig_ *>(obj), obj);
    }
    HRESULT get_mutex_count(DWORD *n) { if (!n || !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG; DWORD c = 0; { tt::ScopedLock l(plock_); c = (DWORD)mutexes_.size(); } return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), c) ? S_OK : E_POINTER; }
    HRESULT get_mutex(DWORD i, tt::IUnknown **me)
    {
        if (!me) return E_INVALIDARG;
        if (!tt_mem_writable(me, sizeof(*me))) return E_INVALIDARG;
        if (!tt::com_clear(me)) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBoxNode<tt::IUnknown> *b = nullptr;
        { tt::SysvScopedLock l(plock_); if (i >= mutexes_.size()) return E_INVALIDARG; b = mutexes_[i]; b->pin(); }
        refs.hold(b, [](void *x) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(x)->unpin(); });
        if (!tt::com_addref_safe(b->ptr)) return E_FAIL;
        return tt::com_publish_guest_owned(me, b->ptr);
    }
    HRESULT add_mutex(tt::IUnknown *me)
    {
        if (!me || !tt_probe_com_iface(me, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        self_->AddRef();
        self_pin.hold(self_);
        auto *b = tt::ComBoxNode<tt::IUnknown>::retain(me);
        if (!b) return E_OUTOFMEMORY;
        bool ok = false;
        {
            tt::SysvScopedLock l(plock_);
            if (tt::try_vec_grow(mutexes_, mutexes_.size() + 1u)) {
                mutexes_.push_back(b);
                ok = true;
            }
        }
        if (!ok) { b->unpin(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT remove_mutex(tt::IUnknown *me)
    {
        if (!me) return E_INVALIDARG;
        tt::ComBoxNode<tt::IUnknown> *drop = nullptr;
        {
            tt::SysvScopedLock l(plock_);
            for (auto it = mutexes_.begin(); it != mutexes_.end(); ++it)
                if ((*it)->ptr == me) { drop = *it; mutexes_.erase(it); break; }
        }
        if (!drop) return E_INVALIDARG;
        drop->unpin();
        return S_OK;
    }
    HRESULT create_new_mutex(tt::IUnknown **me)
    {
        if (!me) return E_POINTER;
        if (!tt::com_clear(me)) return E_POINTER;
        auto *obj = new (std::nothrow) MutualExclusionObj;
        return tt::com_publish_owned(me, static_cast<tt::IUnknown *>(obj), obj);
    }
    HRESULT get_profile_id(GUID *id)
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_INVALIDARG;
        GUID g = tt::locked_copy(plock_, id_);
        return tt_poke_copy(id, &g, sizeof(g)) ? S_OK : E_POINTER;
    }
    HRESULT get_storage_format(int *f)
    {
        if (!f || !tt_mem_writable(f, sizeof(*f))) return E_INVALIDARG;
        int val = tt::locked_copy(plock_, storage_fmt_);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(f), static_cast<uint32_t>(val)) ? S_OK : E_POINTER;
    }
    HRESULT set_storage_format(int f) { if (f != 0 && f != 1) return E_INVALIDARG; tt::ScopedLock l(plock_); storage_fmt_ = f; return S_OK; }
    HRESULT get_bw_count(DWORD *n) { if (!n || !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG; DWORD c = 0; { tt::ScopedLock l(plock_); c = (DWORD)bw_shares_.size(); } return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), c) ? S_OK : E_POINTER; }
    HRESULT get_bw(DWORD i, tt::IUnknown **bs)
    {
        if (!bs || !tt_mem_writable(bs, sizeof(*bs))) return E_INVALIDARG;
        if (!tt::com_clear(bs)) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBoxNode<tt::IUnknown> *b = nullptr;
        { tt::SysvScopedLock l(plock_); if (i >= bw_shares_.size()) return E_INVALIDARG; b = bw_shares_[i]; b->pin(); }
        refs.hold(b, [](void *x) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(x)->unpin(); });
        if (!tt::com_addref_safe(b->ptr)) return E_FAIL;
        return tt::com_publish_guest_owned(bs, b->ptr);
    }
    HRESULT add_bw(tt::IUnknown *bs)
    {
        if (!bs || !tt_probe_com_iface(bs, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        self_->AddRef();
        self_pin.hold(self_);
        auto *b = tt::ComBoxNode<tt::IUnknown>::retain(bs);
        if (!b) return E_OUTOFMEMORY;
        bool ok = false;
        {
            tt::SysvScopedLock l(plock_);
            if (tt::try_vec_grow(bw_shares_, bw_shares_.size() + 1u)) {
                bw_shares_.push_back(b);
                ok = true;
            }
        }
        if (!ok) { b->unpin(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT remove_bw(tt::IUnknown *bs)
    {
        if (!bs) return E_INVALIDARG;
        tt::ComBoxNode<tt::IUnknown> *drop = nullptr;
        {
            tt::SysvScopedLock l(plock_);
            for (auto it = bw_shares_.begin(); it != bw_shares_.end(); ++it)
                if ((*it)->ptr == bs) { drop = *it; bw_shares_.erase(it); break; }
        }
        if (!drop) return E_INVALIDARG;
        drop->unpin();
        return S_OK;
    }
    HRESULT create_new_bw(tt::IUnknown **bs)
    {
        if (!bs) return E_POINTER;
        if (!tt::com_clear(bs)) return E_POINTER;
        auto *obj = new (std::nothrow) BandwidthSharingObj;
        return tt::com_publish_owned(bs, static_cast<tt::IUnknown *>(obj), obj);
    }
    HRESULT get_prio(tt::IUnknown **sp)
    {
        if (!sp || !tt_mem_writable(sp, sizeof(*sp))) return E_INVALIDARG;
        if (!tt::com_clear(sp)) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBoxNode<tt::IUnknown> *b = nullptr;
        { tt::SysvScopedLock l(plock_); b = prio_; if (b) b->pin(); }
        if (!b) return NS_E_NO_STREAM;
        refs.hold(b, [](void *x) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(x)->unpin(); });
        if (!tt::com_addref_safe(b->ptr)) return E_FAIL;
        return tt::com_publish_guest_owned(sp, b->ptr);
    }
    HRESULT set_prio(tt::IUnknown *sp)
    {
        if (!sp || !tt_probe_com_iface(sp, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        self_->AddRef();
        self_pin.hold(self_);
        auto *b = tt::ComBoxNode<tt::IUnknown>::retain(sp);
        if (!b) return E_OUTOFMEMORY;
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        { tt::SysvScopedLock l(plock_); old = prio_; prio_ = b; }
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT remove_prio()
    {
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        { tt::ScopedLock l(plock_); old = prio_; prio_ = nullptr; }
        if (!old) return NS_E_NO_STREAM;
        old->unpin();
        return S_OK;
    }
    HRESULT create_new_prio(tt::IUnknown **sp)
    {
        if (!sp) return E_POINTER;
        if (!tt::com_clear(sp)) return E_POINTER;
        auto *obj = new (std::nothrow) StreamPrioObj;
        return tt::com_publish_owned(sp, static_cast<tt::IUnknown *>(obj), obj);
    }
    HRESULT get_expected_packets(QWORD ms_dur, QWORD *n)
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG;
        if (!ms_dur) { QWORD z = 0; return tt_probe_poke_copy(n, &z, sizeof(z)) ? S_OK : E_POINTER; }
        uint64_t total_bps = 0;
        tt::CallRefs refs;
        self_->AddRef();
        refs.hold(self_);
        tt::BoxVec<tt::ComBoxNode<IWMStreamConfig_> *> snap;
        tt::BoxVec<WORD> rem;
        if (!snap.v || !rem.v) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(plock_);
            if (!tt::try_vec_grow(*rem.v, removed_core_streams_.size()) ||
                !tt::try_vec_grow(*snap.v, extra_streams_.size()))
                return E_OUTOFMEMORY;
            *rem.v = removed_core_streams_;
            *snap.v = extra_streams_;
            for (auto *b : *snap.v) b->pin();
        }
        for (auto *b : *snap.v) refs.hold(b, [](void *x) { static_cast<tt::ComBoxNode<IWMStreamConfig_> *>(x)->unpin(); });
        for (auto *b : *snap.v) {
            DWORD br = 0;
            if (tt_probe_com_iface(b->ptr, 12, true)) {
                HRESULT hr = E_FAIL;
                { tt::AppCall app; hr = b->ptr->GetBitrate(&br); }
                if (hr >= 0) total_bps += br;
            }
        }
        if (c_) {
            tt::UnwindLock l(c_->lock);
            for (const auto &s : c_->streams)
                if (std::find(rem.v->begin(), rem.v->end(), s.number) == rem.v->end()) total_bps += s.bitrate;
        }
        if (!total_bps) total_bps = 64000;
        double bytes = ((double)total_bps / 8.0) * ((double)ms_dur / 1000.0);
        double pkts_d = (bytes + 7999.0) / 8000.0;
        QWORD out = pkts_d < 1.0 ? 1 : (pkts_d >= 18446744073709551616.0 ? UINT64_MAX : (QWORD)pkts_d);
        return tt_probe_poke_copy(n, &out, sizeof(out)) ? S_OK : E_POINTER;
    }
};

/* ---- IWMProfile3 on an open reader ---- */
class Profile final : public TearOff<IWMProfile3_> {
    ProfileImpl impl_;
public:
    Profile(tt::IUnknown *o, WmCore *c) : TearOff(o), impl_(o, c) {}
    bool has_com_refs() const { return impl_.has_com_refs(); }
    void drain_com_refs() { impl_.drain_com_refs(); }
    HRESULT WINAPI GetVersion(int *v) override { return impl_.get_version(v); }
    HRESULT WINAPI GetName(WCHAR *name, DWORD *len) override { return impl_.get_name(name, len); }
    HRESULT WINAPI SetName(const WCHAR *name) override { return impl_.set_name(name); }
    HRESULT WINAPI GetDescription(WCHAR *desc, DWORD *len) override { return impl_.get_desc(desc, len); }
    HRESULT WINAPI SetDescription(const WCHAR *desc) override { return impl_.set_desc(desc); }
    HRESULT WINAPI GetStreamCount(DWORD *count) override { return impl_.get_stream_count(count); }
    HRESULT WINAPI GetStream(DWORD i, IWMStreamConfig_ **config) override { return impl_.get_stream(i, config); }
    HRESULT WINAPI GetStreamByNumber(WORD n, IWMStreamConfig_ **config) override { return impl_.get_stream_by_number(n, config); }
    HRESULT WINAPI RemoveStream(IWMStreamConfig_ *c) override { return impl_.remove_stream(c); }
    HRESULT WINAPI RemoveStreamByNumber(WORD n) override { return impl_.remove_stream_by_number(n); }
    HRESULT WINAPI AddStream(IWMStreamConfig_ *c) override { return impl_.add_stream(c); }
    HRESULT WINAPI ReconfigStream(IWMStreamConfig_ *c) override { return impl_.reconfig_stream(c); }
    HRESULT WINAPI CreateNewStream(const GUID &t, IWMStreamConfig_ **c) override { return impl_.create_new_stream(t, c); }
    HRESULT WINAPI GetMutualExclusionCount(DWORD *n) override { return impl_.get_mutex_count(n); }
    HRESULT WINAPI GetMutualExclusion(DWORD i, tt::IUnknown **me) override { if (!me) return E_INVALIDARG; return impl_.get_mutex(i, me); }
    HRESULT WINAPI RemoveMutualExclusion(tt::IUnknown *me) override { return impl_.remove_mutex(me); }
    HRESULT WINAPI AddMutualExclusion(tt::IUnknown *me) override { return impl_.add_mutex(me); }
    HRESULT WINAPI CreateNewMutualExclusion(tt::IUnknown **me) override { return impl_.create_new_mutex(me); }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetProfileID(GUID *id) override { return impl_.get_profile_id(id); }
    HRESULT WINAPI GetStorageFormat(int *f) override { return impl_.get_storage_format(f); }
    HRESULT WINAPI SetStorageFormat(int f) override { return impl_.set_storage_format(f); }
    HRESULT WINAPI GetBandwidthSharingCount(DWORD *n) override { return impl_.get_bw_count(n); }
    HRESULT WINAPI GetBandwidthSharing(DWORD i, tt::IUnknown **bs) override { return impl_.get_bw(i, bs); }
    HRESULT WINAPI RemoveBandwidthSharing(tt::IUnknown *bs) override { return impl_.remove_bw(bs); }
    HRESULT WINAPI AddBandwidthSharing(tt::IUnknown *bs) override { return impl_.add_bw(bs); }
    HRESULT WINAPI CreateNewBandwidthSharing(tt::IUnknown **bs) override { return impl_.create_new_bw(bs); }
    HRESULT WINAPI GetStreamPrioritization(tt::IUnknown **sp) override { return impl_.get_prio(sp); }
    HRESULT WINAPI SetStreamPrioritization(tt::IUnknown *sp) override { return impl_.set_prio(sp); }
    HRESULT WINAPI RemoveStreamPrioritization() override { return impl_.remove_prio(); }
    HRESULT WINAPI CreateNewStreamPrioritization(tt::IUnknown **sp) override { return impl_.create_new_prio(sp); }
    HRESULT WINAPI GetExpectedPacketCount(QWORD dur, QWORD *n) override { return impl_.get_expected_packets(dur, n); }
};

class StandaloneProfile final : public tt::Com<StandaloneProfile, IWMProfile3_> {
    LONG own_refs_ = 1;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *sp = static_cast<StandaloneProfile *>(p);
        if (!sp) return;
        if (!tt_unwind_ending && sp->impl_.has_com_refs()) {
            tt::UnwindUndo retry(sp, destroy);
            sp->impl_.drain_com_refs();
            retry.end();
        }
        delete sp;
    }
public:
    ProfileImpl impl_;
    explicit StandaloneProfile(int ver = 0x90000) : impl_(this, nullptr, ver) {}
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy(this); return 0; }
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMProfile, &IID_IWMProfile2, &IID_IWMProfile3 }); }
    HRESULT WINAPI GetVersion(int *v) override { return impl_.get_version(v); }
    HRESULT WINAPI GetName(WCHAR *name, DWORD *len) override { return impl_.get_name(name, len); }
    HRESULT WINAPI SetName(const WCHAR *name) override { return impl_.set_name(name); }
    HRESULT WINAPI GetDescription(WCHAR *desc, DWORD *len) override { return impl_.get_desc(desc, len); }
    HRESULT WINAPI SetDescription(const WCHAR *desc) override { return impl_.set_desc(desc); }
    HRESULT WINAPI GetStreamCount(DWORD *count) override { return impl_.get_stream_count(count); }
    HRESULT WINAPI GetStream(DWORD i, IWMStreamConfig_ **config) override { return impl_.get_stream(i, config); }
    HRESULT WINAPI GetStreamByNumber(WORD n, IWMStreamConfig_ **config) override { return impl_.get_stream_by_number(n, config); }
    HRESULT WINAPI RemoveStream(IWMStreamConfig_ *c) override { return impl_.remove_stream(c); }
    HRESULT WINAPI RemoveStreamByNumber(WORD n) override { return impl_.remove_stream_by_number(n); }
    HRESULT WINAPI AddStream(IWMStreamConfig_ *c) override { return impl_.add_stream(c); }
    HRESULT WINAPI ReconfigStream(IWMStreamConfig_ *c) override { return impl_.reconfig_stream(c); }
    HRESULT WINAPI CreateNewStream(const GUID &t, IWMStreamConfig_ **c) override { return impl_.create_new_stream(t, c); }
    HRESULT WINAPI GetMutualExclusionCount(DWORD *n) override { return impl_.get_mutex_count(n); }
    HRESULT WINAPI GetMutualExclusion(DWORD i, tt::IUnknown **me) override { if (!me) return E_INVALIDARG; return impl_.get_mutex(i, me); }
    HRESULT WINAPI RemoveMutualExclusion(tt::IUnknown *me) override { return impl_.remove_mutex(me); }
    HRESULT WINAPI AddMutualExclusion(tt::IUnknown *me) override { return impl_.add_mutex(me); }
    HRESULT WINAPI CreateNewMutualExclusion(tt::IUnknown **me) override { return impl_.create_new_mutex(me); }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetProfileID(GUID *id) override { return impl_.get_profile_id(id); }
    HRESULT WINAPI GetStorageFormat(int *f) override { return impl_.get_storage_format(f); }
    HRESULT WINAPI SetStorageFormat(int f) override { return impl_.set_storage_format(f); }
    HRESULT WINAPI GetBandwidthSharingCount(DWORD *n) override { return impl_.get_bw_count(n); }
    HRESULT WINAPI GetBandwidthSharing(DWORD i, tt::IUnknown **bs) override { return impl_.get_bw(i, bs); }
    HRESULT WINAPI RemoveBandwidthSharing(tt::IUnknown *bs) override { return impl_.remove_bw(bs); }
    HRESULT WINAPI AddBandwidthSharing(tt::IUnknown *bs) override { return impl_.add_bw(bs); }
    HRESULT WINAPI CreateNewBandwidthSharing(tt::IUnknown **bs) override { return impl_.create_new_bw(bs); }
    HRESULT WINAPI GetStreamPrioritization(tt::IUnknown **sp) override { return impl_.get_prio(sp); }
    HRESULT WINAPI SetStreamPrioritization(tt::IUnknown *sp) override { return impl_.set_prio(sp); }
    HRESULT WINAPI RemoveStreamPrioritization() override { return impl_.remove_prio(); }
    HRESULT WINAPI CreateNewStreamPrioritization(tt::IUnknown **sp) override { return impl_.create_new_prio(sp); }
    HRESULT WINAPI GetExpectedPacketCount(QWORD dur, QWORD *n) override { return impl_.get_expected_packets(dur, n); }
};

/* ---- IWMHeaderInfo3 on a reader, editor, or writer ---- */
class HeaderInfo final : public TearOff<IWMHeaderInfo3_> {
    WmCore *c_;
    bool always_open_;
    bool open_ok() const { return always_open_ || c_->is_open(); }
    Attr *nth_stream_attr(WORD stream, WORD index, size_t *raw_idx = nullptr)
    {
        WORD seen = 0;
        for (size_t i = 0; i < c_->attrs.size(); i++) {
            if (c_->attrs[i].stream != stream) continue;
            if (seen == index) { if (raw_idx) *raw_idx = i; return &c_->attrs[i]; }
            seen++;
        }
        return nullptr;
    }
    static HRESULT peek_guest_u8(const WCHAR *p, std::string &out, bool non_empty, HRESULT bad_ptr_hr)
    {
        std::u16string w;
        bool oom = false;
        if (!tt_peek_guest_wstr(p, w, false, &oom)) return oom ? E_OUTOFMEMORY : bad_ptr_hr;
        if (non_empty && w.empty()) return E_INVALIDARG;
        if (w.empty()) { out.clear(); return S_OK; }
        char *u = tt_w2u((const WCHAR *)w.c_str(), (int)w.size());
        if (!u) return E_OUTOFMEMORY;
        size_t ulen = strlen(u);
        if (!tt::try_str_reserve(out, ulen)) { free(u); return E_OUTOFMEMORY; }
        out.assign(u, ulen);
        free(u);
        return S_OK;
    }
    static HRESULT copy_guest_bytes(const BYTE *value, DWORD len, std::vector<BYTE> &out)
    {
        out.clear();
        if (!len) return S_OK;
        if (!value || !tt_mem_readable(value, len)) return E_INVALIDARG;
        if (!tt::try_vec_grow(out, len)) return E_OUTOFMEMORY;
        out.resize(len);
        if (!tt_probe_peek_copy(out.data(), value, len)) { out.clear(); return E_INVALIDARG; }
        return S_OK;
    }
    /* copies a value with the size protocol (NULL value: the size) */
    template <class N> static HRESULT value_out(const Attr &a, int *type, BYTE *value, N *len)
    {
        if (a.value.size() > (N)~(N)0) return ASF_E_BUFFERTOOSMALL;
        if (value && *len < a.value.size()) { *len = (N)a.value.size(); return ASF_E_BUFFERTOOSMALL; }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(type), static_cast<uint32_t>(a.type))) return E_POINTER;
        if (value && !a.value.empty() && !tt_poke_copy(value, a.value.data(), a.value.size())) return E_POINTER;
        *len = (N)a.value.size();
        return S_OK;
    }
public:
    HeaderInfo(tt::IUnknown *o, WmCore *c, bool always_open = false) : TearOff(o), c_(c), always_open_(always_open) {}
    HRESULT WINAPI __attribute__((no_stack_protector)) GetAttributeCount(WORD stream, WORD *count) override
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        WORD n = 0;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            if (stream && !always_open_ && !c_->by_number(stream)) return E_INVALIDARG;
            n = (WORD)c_->stream_attr_count(stream);
        }
        return tt_poke_copy(count, &n, sizeof(n)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetAttributeByIndex(WORD index, WORD *stream, WCHAR *name, WORD *name_len, int *type, BYTE *value, WORD *len) override
    {
        if (!stream || !name_len || !type || !len) return E_INVALIDARG;
        WORD stream_val = 0, ncap = 0, vcap = 0;
        if (!tt_peek_copy(&stream_val, stream, sizeof(stream_val)) ||
            !tt_mem_writable(name_len, sizeof(*name_len)) || !tt_peek_copy(&ncap, name_len, sizeof(ncap)) ||
            !tt_mem_writable(type, sizeof(*type)) ||
            !tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&vcap, len, sizeof(vcap))) return E_POINTER;
        asm volatile("" : "+r"(stream_val), "+r"(ncap), "+r"(vcap));
        if (name && ncap && !tt_mem_writable(name, (size_t)ncap * sizeof(WCHAR))) return E_POINTER;
        if (value && vcap && !tt_mem_writable(value, vcap)) return E_POINTER;
        Attr snap;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            const Attr *a = nth_stream_attr(stream_val, index);
            if (!a) return E_INVALIDARG;
            snap = *a;
        }
        HRESULT hr = copy_wstr(snap.name, name, &ncap);
        if (!tt_poke_copy(name_len, &ncap, sizeof(ncap))) return E_POINTER;
        if (hr < 0) return hr;
        hr = value_out(snap, type, value, &vcap);
        if (!tt_poke_copy(len, &vcap, sizeof(vcap))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI GetAttributeByName(WORD *stream, const WCHAR *name, int *type, BYTE *value, WORD *len) override
    {
        if (!stream || !name || !type || !len) return E_INVALIDARG;
        WORD stream_val = 0, vcap = 0;
        if (!tt_peek_copy(&stream_val, stream, sizeof(stream_val)) ||
            !tt_mem_writable(type, sizeof(*type)) ||
            !tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&vcap, len, sizeof(vcap))) return E_POINTER;
        std::string key;
        HRESULT khr = peek_guest_u8(name, key, false, E_POINTER);
        if (khr < 0) return khr;
        asm volatile("" : "+r"(stream_val), "+r"(vcap));
        if (value && vcap && !tt_mem_writable(value, vcap)) return E_POINTER;
        Attr snap;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            const Attr *a = c_->find_attr(key.c_str(), stream_val);
            if (!a) return ASF_E_NOTFOUND;
            snap = *a;
        }
        HRESULT hr = value_out(snap, type, value, &vcap);
        if (!tt_poke_copy(len, &vcap, sizeof(vcap))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI SetAttribute(WORD stream, const WCHAR *name, int type, const BYTE *value, WORD len) override
    {
        if (!name || type < T_DWORD || type > T_GUID) return E_INVALIDARG;
        std::string key;
        HRESULT khr = peek_guest_u8(name, key, true, E_INVALIDARG);
        if (khr < 0) return khr;
        std::vector<BYTE> data;
        HRESULT dhr = copy_guest_bytes(value, len, data);
        if (dhr < 0) return dhr;
        tt::UnwindLock l(c_->lock);
        if (!open_ok()) return NS_E_INVALID_REQUEST;
        if (Attr *a = c_->find_attr_mut(key.c_str(), stream)) {
            a->type = type;
            a->value = std::move(data);
        } else if (!c_->push_attr({ stream, 0, std::move(key), type, std::move(data) })) {
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetMarkerCount(WORD *count) override
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        WORD n = 0;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            n = (WORD)c_->markers.size();
        }
        return tt_poke_copy(count, &n, sizeof(n)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMarker(WORD index, WCHAR *name, WORD *name_len, QWORD *time) override
    {
        if (!name_len || !time) return E_INVALIDARG;
        WORD ncap = 0;
        if (!tt_mem_writable(name_len, sizeof(*name_len)) || !tt_peek_copy(&ncap, name_len, sizeof(ncap)) ||
            !tt_mem_writable(time, sizeof(*time))) return E_POINTER;
        asm volatile("" : "+r"(ncap));
        if (name && ncap && !tt_mem_writable(name, (size_t)ncap * sizeof(WCHAR))) return E_POINTER;
        Marker m;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            if (index >= c_->markers.size()) return E_INVALIDARG;
            m = c_->markers[index];
        }
        HRESULT hr = copy_wstr(m.name, name, &ncap);
        if (!tt_poke_copy(name_len, &ncap, sizeof(ncap))) return E_POINTER;
        if (hr >= 0 && !tt_poke_copy(time, &m.time, sizeof(m.time))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI AddMarker(const WCHAR *name, QWORD time) override
    {
        if (!name) return E_INVALIDARG;
        std::u16string ws;
        std::string s;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (!tt_u16_to_utf8(ws, s)) return E_OUTOFMEMORY;
        tt::UnwindLock l(c_->lock);
        if (!open_ok()) return NS_E_INVALID_REQUEST;
        if (!tt::try_vec_grow(c_->markers, c_->markers.size() + 1)) return E_OUTOFMEMORY;
        c_->markers.push_back({ std::move(s), time });
        return S_OK;
    }
    HRESULT WINAPI RemoveMarker(WORD index) override
    {
        tt::UnwindLock l(c_->lock);
        if (!open_ok()) return NS_E_INVALID_REQUEST;
        if (index >= c_->markers.size()) return E_INVALIDARG;
        c_->markers.erase(c_->markers.begin() + index);
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetScriptCount(WORD *count) override
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        WORD n = 0;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            n = (WORD)c_->scripts.size();
        }
        return tt_poke_copy(count, &n, sizeof(n)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetScript(WORD index, WCHAR *type, WORD *type_len, WCHAR *cmd, WORD *cmd_len, QWORD *time) override
    {
        if (!type_len || !cmd_len || !time) return E_INVALIDARG;
        WORD tcap = 0, ccap = 0;
        if (!tt_mem_writable(type_len, sizeof(*type_len)) || !tt_peek_copy(&tcap, type_len, sizeof(tcap)) ||
            !tt_mem_writable(cmd_len, sizeof(*cmd_len)) || !tt_peek_copy(&ccap, cmd_len, sizeof(ccap)) ||
            !tt_mem_writable(time, sizeof(*time)))
            return E_POINTER;
        asm volatile("" : "+r"(tcap), "+r"(ccap));
        if (type && tcap && !tt_mem_writable(type, (size_t)tcap * sizeof(WCHAR))) return E_POINTER;
        if (cmd && ccap && !tt_mem_writable(cmd, (size_t)ccap * sizeof(WCHAR))) return E_POINTER;
        Script sc;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            if (index >= c_->scripts.size()) return E_INVALIDARG;
            sc = c_->scripts[index];
        }
        HRESULT hr = copy_wstr(sc.type, type, &tcap);
        if (!tt_poke_copy(type_len, &tcap, sizeof(tcap))) return E_POINTER;
        if (hr < 0) return hr;
        hr = copy_wstr(sc.cmd, cmd, &ccap);
        if (!tt_poke_copy(cmd_len, &ccap, sizeof(ccap))) return E_POINTER;
        if (hr >= 0 && !tt_poke_copy(time, &sc.time, sizeof(sc.time))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI AddScript(const WCHAR *type, const WCHAR *cmd, QWORD time) override
    {
        if (!type || !cmd) return E_INVALIDARG;
        std::u16string tw, cw;
        std::string ts, cs;
        bool oom = false;
        if (!tt_peek_guest_wstr(type, tw, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (!tt_peek_guest_wstr(cmd, cw, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (!tt_u16_to_utf8(tw, ts) || !tt_u16_to_utf8(cw, cs)) return E_OUTOFMEMORY;
        tt::UnwindLock l(c_->lock);
        if (!open_ok()) return NS_E_INVALID_REQUEST;
        if (!tt::try_vec_grow(c_->scripts, c_->scripts.size() + 1)) return E_OUTOFMEMORY;
        c_->scripts.push_back({ std::move(ts), std::move(cs), time });
        return S_OK;
    }
    HRESULT WINAPI RemoveScript(WORD index) override
    {
        tt::UnwindLock l(c_->lock);
        if (!open_ok()) return NS_E_INVALID_REQUEST;
        if (index >= c_->scripts.size()) return E_INVALIDARG;
        c_->scripts.erase(c_->scripts.begin() + index);
        return S_OK;
    }
    HRESULT WINAPI GetCodecInfoCount(DWORD *count) override
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        DWORD n = 0;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            n = (DWORD)(c_->streams.size() + c_->extra_codecs.size());
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetCodecInfo(DWORD index, WORD *name_len, WCHAR *name, WORD *desc_len, WCHAR *desc, int *type, WORD *info_len, BYTE *info) override
    {
        if (!name_len || !desc_len || !type || !info_len) return E_INVALIDARG;
        WORD ncap = 0, dcap = 0, icap = 0;
        if (!tt_mem_writable(name_len, sizeof(*name_len)) || !tt_peek_copy(&ncap, name_len, sizeof(ncap)) ||
            !tt_mem_writable(desc_len, sizeof(*desc_len)) || !tt_peek_copy(&dcap, desc_len, sizeof(dcap)) ||
            !tt_mem_writable(type, sizeof(*type)) ||
            !tt_mem_writable(info_len, sizeof(*info_len)) || !tt_peek_copy(&icap, info_len, sizeof(icap))) return E_POINTER;
        asm volatile("" : "+r"(ncap), "+r"(dcap), "+r"(icap));
        if (name && ncap && !tt_mem_writable(name, (size_t)ncap * sizeof(WCHAR))) return E_POINTER;
        if (desc && dcap && !tt_mem_writable(desc, (size_t)dcap * sizeof(WCHAR))) return E_POINTER;
        if (info && icap && !tt_mem_writable(info, icap)) return E_POINTER;
        CodecInfo ci;
        bool from_stream = false;
        bool s_video = false;
        DWORD s_w = 0, s_h = 0, s_br = 0, s_rate = 0, s_ch = 0;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            if (index >= c_->streams.size()) {
                size_t ei = index - c_->streams.size();
                if (ei >= c_->extra_codecs.size()) return E_INVALIDARG;
                const CodecInfo &src = c_->extra_codecs[ei];
                if (!tt::try_str_reserve(ci.name, src.name.size()) ||
                    !tt::try_str_reserve(ci.desc, src.desc.size()) ||
                    !tt::try_vec_grow(ci.info, src.info.size()))
                    return E_OUTOFMEMORY;
                ci.name.assign(src.name);
                ci.desc.assign(src.desc);
                ci.type = src.type;
                ci.info.assign(src.info.begin(), src.info.end());
            } else {
                const WmStream &s = c_->streams[index];
                const char *cname = s.codec_name.empty() ? "Unknown" : s.codec_name.c_str();
                size_t clen = s.codec_name.empty() ? 7u : s.codec_name.size();
                WORD n = s.video ? 4 : 2;
                if (!tt::try_str_reserve(ci.name, clen) || !tt::try_vec_grow(ci.info, n))
                    return E_OUTOFMEMORY;
                ci.name.assign(cname, clen);
                ci.type = s.video ? 1 /* WMT_CODECINFO_VIDEO */ : 0 /* WMT_CODECINFO_AUDIO */;
                DWORD id = s.video ? s.native.format<VIDEOINFOHEADER_>()->bmiHeader.biCompression : s.native.format<WAVEFORMATEX_>()->wFormatTag;
                ci.info.assign((const BYTE *)&id, (const BYTE *)&id + n);
                from_stream = true;
                s_video = s.video;
                s_w = s.width; s_h = s.height; s_br = s.bitrate; s_rate = s.rate; s_ch = s.channels;
            }
        }
        if (from_stream) {
            char dbuf[128];
            int dn = s_video
                ? snprintf(dbuf, sizeof dbuf, "%ux%u", (unsigned)s_w, (unsigned)s_h)
                : (s_ch == 1 ? snprintf(dbuf, sizeof dbuf, "%u kbps, %u kHz, mono", (unsigned)(s_br / 1000), (unsigned)(s_rate / 1000))
                   : s_ch == 2 ? snprintf(dbuf, sizeof dbuf, "%u kbps, %u kHz, stereo", (unsigned)(s_br / 1000), (unsigned)(s_rate / 1000))
                               : snprintf(dbuf, sizeof dbuf, "%u kbps, %u kHz, %u channels", (unsigned)(s_br / 1000), (unsigned)(s_rate / 1000), (unsigned)s_ch));
            if (dn > 0) {
                size_t dlen = (size_t)dn < sizeof(dbuf) ? (size_t)dn : sizeof(dbuf) - 1u;
                if (!tt::try_str_reserve(ci.desc, dlen)) return E_OUTOFMEMORY;
                ci.desc.assign(dbuf, dlen);
            }
        }
        HRESULT hr = copy_wstr(ci.name, name, &ncap);
        if (!tt_poke_copy(name_len, &ncap, sizeof(ncap))) return E_POINTER;
        if (hr < 0) return hr;
        hr = copy_wstr(ci.desc, desc, &dcap);
        if (!tt_poke_copy(desc_len, &dcap, sizeof(dcap))) return E_POINTER;
        if (hr < 0) return hr;
        WORD n = (WORD)ci.info.size();
        if (info && icap < n) return tt_poke_copy(info_len, &n, sizeof(n)) ? ASF_E_BUFFERTOOSMALL : E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(type), static_cast<uint32_t>(ci.type)) ||
            !tt_poke_copy(info_len, &n, sizeof(n))) return E_POINTER;
        if (info && n && !tt_poke_copy(info, ci.info.data(), n)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetAttributeCountEx(WORD stream, WORD *count) override { return GetAttributeCount(stream, count); }
    HRESULT WINAPI GetAttributeIndices(WORD stream, const WCHAR *name, WORD *lang, WORD *indices, WORD *count) override
    {
        if (!count) return E_INVALIDARG;
        WORD lang_val = 0, icap = 0;
        if (!tt_mem_writable(count, sizeof(*count)) || !tt_peek_copy(&icap, count, sizeof(icap))) return E_POINTER;
        if (lang && !tt_peek_copy(&lang_val, lang, sizeof(lang_val))) return E_POINTER;
        asm volatile("" : "+r"(icap));
        if (indices && icap && !tt_mem_writable(indices, (size_t)icap * sizeof(WORD))) return E_POINTER;
        std::string n;
        if (name) {
            HRESULT nhr = peek_guest_u8(name, n, false, E_POINTER);
            if (nhr < 0) return nhr;
        }
        std::vector<WORD> found;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            if (stream && !always_open_ && !c_->by_number(stream)) return E_INVALIDARG;
            WORD sidx = 0;
            for (size_t i = 0; i < c_->attrs.size(); i++) {
                if (c_->attrs[i].stream != stream) continue;
                if ((!name || c_->attrs[i].name == n) && (!lang || c_->attrs[i].lang == lang_val)) {
                    if (!tt::try_vec_grow(found, found.size() + 1u)) return E_OUTOFMEMORY;
                    found.push_back(sidx);
                }
                sidx++;
            }
        }
        WORD fcnt = (WORD)found.size();
        if (indices && icap < found.size()) return tt_poke_copy(count, &fcnt, sizeof(fcnt)) ? ASF_E_BUFFERTOOSMALL : E_POINTER;
        if (!tt_poke_copy(count, &fcnt, sizeof(fcnt))) return E_POINTER;
        if (indices && !found.empty() && !tt_poke_copy(indices, found.data(), found.size() * sizeof(WORD))) return E_POINTER;
        return found.empty() ? ASF_E_NOTFOUND : S_OK;
    }
    HRESULT WINAPI GetAttributeByIndexEx(WORD stream, WORD index, WCHAR *name, WORD *name_len, int *type, WORD *lang, BYTE *value, DWORD *len) override
    {
        if (!name_len || !type || !len) return E_INVALIDARG;
        WORD ncap = 0;
        DWORD vcap = 0;
        if (!tt_mem_writable(name_len, sizeof(*name_len)) || !tt_peek_copy(&ncap, name_len, sizeof(ncap)) ||
            !tt_mem_writable(type, sizeof(*type)) ||
            !tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&vcap, len, sizeof(vcap))) return E_POINTER;
        if (lang && !tt_mem_writable(lang, sizeof(*lang))) return E_POINTER;
        asm volatile("" : "+r"(ncap), "+r"(vcap));
        if (name && ncap && !tt_mem_writable(name, (size_t)ncap * sizeof(WCHAR))) return E_POINTER;
        if (value && vcap && !tt_mem_writable(value, vcap)) return E_POINTER;
        Attr snap;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            const Attr *a = nth_stream_attr(stream, index);
            if (!a) return E_INVALIDARG;
            snap = *a;
        }
        HRESULT hr = copy_wstr(snap.name, name, &ncap);
        if (!tt_poke_copy(name_len, &ncap, sizeof(ncap))) return E_POINTER;
        if (hr < 0) return hr;
        if (lang && !tt_poke_copy(lang, &snap.lang, sizeof(snap.lang))) return E_POINTER;
        hr = value_out(snap, type, value, &vcap);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), vcap)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI ModifyAttribute(WORD stream, WORD index, int type, WORD lang, const BYTE *value, DWORD len) override
    {
        if (type < T_DWORD || type > T_GUID) return E_INVALIDARG;
        std::vector<BYTE> data;
        HRESULT dhr = copy_guest_bytes(value, len, data);
        if (dhr < 0) return dhr;
        tt::UnwindLock l(c_->lock);
        if (!open_ok()) return NS_E_INVALID_REQUEST;
        Attr *a = nth_stream_attr(stream, index);
        if (!a) return E_INVALIDARG;
        a->type = type;
        a->lang = lang;
        a->value = std::move(data);
        return S_OK;
    }
    HRESULT WINAPI AddAttribute(WORD stream, const WCHAR *name, WORD *index, int type, WORD lang, const BYTE *value, DWORD len) override
    {
        if (!name || type < T_DWORD || type > T_GUID) return E_INVALIDARG;
        if (index && !tt_mem_writable(index, sizeof(*index))) return E_POINTER;
        std::string key;
        HRESULT khr = peek_guest_u8(name, key, true, E_INVALIDARG);
        if (khr < 0) return khr;
        std::vector<BYTE> data;
        HRESULT dhr = copy_guest_bytes(value, len, data);
        if (dhr < 0) return dhr;
        WORD idx = 0;
        {
            tt::UnwindLock l(c_->lock);
            if (!open_ok()) return NS_E_INVALID_REQUEST;
            idx = (WORD)c_->stream_attr_count(stream);
            if (!c_->push_attr({ stream, lang, std::move(key), type, std::move(data) })) return E_OUTOFMEMORY;
        }
        if (index && !tt_poke_copy(index, &idx, sizeof(idx))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI DeleteAttribute(WORD stream, WORD index) override
    {
        tt::UnwindLock l(c_->lock);
        if (!open_ok()) return NS_E_INVALID_REQUEST;
        size_t raw = 0;
        if (!nth_stream_attr(stream, index, &raw)) return E_INVALIDARG;
        c_->erase_attr(raw);
        return S_OK;
    }
    HRESULT WINAPI AddCodecInfo(const WCHAR *name, const WCHAR *desc, int type, WORD info_len, BYTE *info) override
    {
        if (!name || !desc) return E_INVALIDARG;
        std::string ns, ds;
        HRESULT nhr = peek_guest_u8(name, ns, false, E_POINTER);
        if (nhr < 0) return nhr;
        HRESULT dhr = peek_guest_u8(desc, ds, false, E_POINTER);
        if (dhr < 0) return dhr;
        std::vector<BYTE> idata;
        HRESULT ihr = copy_guest_bytes(info, info_len, idata);
        if (ihr < 0) return ihr;
        tt::UnwindLock l(c_->lock);
        if (!open_ok()) return NS_E_INVALID_REQUEST;
        if (!tt::try_vec_grow(c_->extra_codecs, c_->extra_codecs.size() + 1)) return E_OUTOFMEMORY;
        c_->extra_codecs.push_back({ std::move(ns), std::move(ds), type, std::move(idata) });
        return S_OK;
    }
};

/* the reader methods both readers share (output props, selection, sizes) */
struct ReaderCommon {
    static HRESULT output_count(WmCore &c, DWORD *count)
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        DWORD n = 0;
        {
            tt::UnwindLock l(c.lock);
            if (!c.is_open()) return NS_E_INVALID_REQUEST;
            n = (DWORD)c.outputs.size();
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), n) ? S_OK : E_POINTER;
    }
    static HRESULT get_props(WmCore &c, DWORD o, IWMOutputMediaProps_ **props)
    {
        if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
        MediaType mt;
        WORD num = 0;
        {
            tt::UnwindLock l(c.lock);
            WmStream *s = c.by_output(o);
            if (!s) return c.is_open() ? E_INVALIDARG : NS_E_INVALID_REQUEST;
            mt = s->output;
            num = s->number;
        }
        auto *p = new (std::nothrow) OutputProps(mt, num);
        return tt::com_publish_owned(props, static_cast<IWMOutputMediaProps_ *>(p), p);
    }
    static HRESULT set_props(WmCore &c, DWORD o, IWMOutputMediaProps_ *props)
    {
        {
            tt::UnwindLock l(c.lock);
            if (!c.is_open()) return NS_E_INVALID_REQUEST;
            if (!c.by_output(o)) return E_INVALIDARG;
        }
        if (!props || !tt_probe_com_iface(props, 6, true)) return E_INVALIDARG;
        DWORD size = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = props->GetMediaType(nullptr, &size); }
        if (hr < 0) return hr;
        if (size < sizeof(WM_MEDIA_TYPE_)) return E_INVALIDARG;
        if (!tt::can_alloc_hw(size)) return E_OUTOFMEMORY;
        GuardedZeroBuf buf(size);
        if (!buf.p) return E_OUTOFMEMORY;
        DWORD size2 = size;
        { tt::AppCall app; hr = props->GetMediaType((WM_MEDIA_TYPE_ *)buf.p, &size2); }
        if (hr < 0) return hr;
        if (size2 < sizeof(WM_MEDIA_TYPE_) || size2 > size) return E_INVALIDARG;
        const WM_MEDIA_TYPE_ *m = (const WM_MEDIA_TYPE_ *)buf.p;
        if (m->cbFormat && (!m->pbFormat || !tt_mem_readable(m->pbFormat, m->cbFormat)))
            return E_INVALIDARG;
        MediaType t;
        HRESULT shr = t.set(*m);
        if (shr < 0) return shr;
        tt::UnwindLock io(c.io_lock);
        tt::UnwindLock l(c.lock);
        if (!c.is_open()) return NS_E_INVALID_REQUEST;
        return c.set_output_type(o, t);
    }
    static HRESULT format_count(WmCore &c, DWORD o, DWORD *count)
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        DWORD n = 0;
        {
            tt::UnwindLock l(c.lock);
            WmStream *s = c.by_output(o);
            if (!s) return c.is_open() ? E_INVALIDARG : NS_E_INVALID_REQUEST;
            n = c.format_count(*s);
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), n) ? S_OK : E_POINTER;
    }
    static HRESULT get_format(WmCore &c, DWORD o, DWORD i, IWMOutputMediaProps_ **props)
    {
        if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
        MediaType t;
        WORD num = 0;
        {
            tt::UnwindLock l(c.lock);
            WmStream *s = c.by_output(o);
            if (!s) return c.is_open() ? E_INVALIDARG : NS_E_INVALID_REQUEST;
            if (i >= c.format_count(*s)) return NS_E_INVALID_OUTPUT_FORMAT;
            c.format_at(*s, i, &t);
            num = s->number;
        }
        auto *p = new (std::nothrow) OutputProps(t, num);
        return tt::com_publish_owned(props, static_cast<IWMOutputMediaProps_ *>(p), p);
    }
    static HRESULT get_selected(WmCore &c, WORD n, int *sel)
    {
        if (!sel || !tt_mem_writable(sel, sizeof(*sel))) return E_POINTER;
        int v = 0;
        {
            tt::UnwindLock l(c.lock);
            WmStream *s = c.by_number(n);
            if (!s) return E_INVALIDARG;
            v = s->selection;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(sel), static_cast<uint32_t>(v)) ? S_OK : E_POINTER;
    }
    static HRESULT set_selected(WmCore &c, WORD count, WORD *nums, int *sels)
    {
        if (count && (!nums || !sels)) return E_INVALIDARG;
        std::vector<WORD> nsnap;
        std::vector<int> ssnap;
        if (count) {
            if (!tt::try_vec_grow(nsnap, count) || !tt::try_vec_grow(ssnap, count)) return E_OUTOFMEMORY;
            nsnap.resize(count);
            ssnap.resize(count);
            if (!tt_peek_copy(nsnap.data(), nums, (size_t)count * sizeof(*nums)) ||
                !tt_peek_copy(ssnap.data(), sels, (size_t)count * sizeof(*sels)))
                return E_INVALIDARG;
        }
        tt::UnwindLock l(c.lock);
        if (!c.is_open()) return NS_E_INVALID_REQUEST;
        return c.select(count, count ? nsnap.data() : nullptr, count ? ssnap.data() : nullptr);
    }
    static HRESULT set_compressed(WmCore &c, WORD n, BOOL compressed)
    {
        IMFSample_ *drop = nullptr;
        {
            tt::UnwindLock io(c.io_lock);
            tt::UnwindLock l(c.lock);
            WmStream *s = c.by_number(n);
            if (!s) return E_INVALIDARG;
            if (s->compressed == !!compressed) return S_OK;
            s->compressed = !!compressed;
            s->gen++;
            drop = s->take_peek();
            c.apply(*s);
        }
        if (drop) drop->Release();
        return S_OK;
    }
    static HRESULT get_compressed(WmCore &c, WORD n, BOOL *compressed)
    {
        if (!compressed) return E_INVALIDARG;
        if (!tt_mem_writable(compressed, sizeof(*compressed))) return E_POINTER;
        BOOL v = FALSE;
        {
            tt::UnwindLock l(c.lock);
            WmStream *s = c.by_number(n);
            if (!s) return E_INVALIDARG;
            v = s->compressed;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(compressed), static_cast<uint32_t>(v)) ? S_OK : E_POINTER;
    }
    static HRESULT max_output(WmCore &c, DWORD o, DWORD *max)
    {
        if (!max) return E_INVALIDARG;
        if (!tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        DWORD v = 0;
        {
            tt::UnwindLock l(c.lock);
            WmStream *s = c.by_output(o);
            if (!s) return E_INVALIDARG;
            v = c.max_output_size(*s);
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(max), v) ? S_OK : E_POINTER;
    }
    static HRESULT max_stream(WmCore &c, WORD n, DWORD *max)
    {
        if (!max) return E_INVALIDARG;
        if (!tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        DWORD v = 0;
        {
            tt::UnwindLock l(c.lock);
            WmStream *s = c.by_number(n);
            if (!s) return E_INVALIDARG;
            v = s->max_stream_size;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(max), v) ? S_OK : E_POINTER;
    }
};

class LangListStub final : public TearOff<IWMLanguageList_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::string> langs_;
    static bool ieq(const std::string &a, const std::string &b)
    {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); i++) {
            unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
            if (ca != cb) return false;
        }
        return true;
    }
public:
    using TearOff::TearOff;
    ~LangListStub() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetLanguageCount(WORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG;
        WORD cnt = 0;
        { tt::ScopedLock l(lock_); cnt = (WORD)langs_.size(); }
        return tt_poke_copy(n, &cnt, sizeof(cnt)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetLanguageDetails(WORD idx, WCHAR *lang, WORD *len) override
    {
        WORD cap = 0;
        if (!len || !tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&cap, len, sizeof(cap))) return E_INVALIDARG;
        asm volatile("" : "+r"(cap));
        if (lang && cap && !tt_mem_writable(lang, (size_t)cap * sizeof(WCHAR))) return E_POINTER;
        std::string s;
        {
            tt::SysvScopedLock l(lock_);
            if (idx >= langs_.size()) return E_INVALIDARG;
            s = langs_[idx];
        }
        HRESULT hr = copy_wstr(s, lang, &cap);
        if (!tt_poke_copy(len, &cap, sizeof(cap))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI AddLanguageByRFC1766String(const WCHAR *lang, WORD *idx) override
    {
        if (!lang) return E_INVALIDARG;
        if (idx && !tt_mem_writable(idx, sizeof(*idx))) return E_POINTER;
        std::u16string ws;
        std::string s;
        bool oom = false;
        if (!tt_peek_guest_wstr(lang, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (ws.empty()) return E_INVALIDARG;
        if (!tt_u16_to_utf8(ws, s)) return E_OUTOFMEMORY;
        WORD pos = 0;
        {
            tt::SysvScopedLock l(lock_);
            bool found = false;
            for (size_t i = 0; i < langs_.size(); i++) {
                if (ieq(langs_[i], s)) { pos = (WORD)i; found = true; break; }
            }
            if (!found) {
                if (!tt::try_vec_grow(langs_, langs_.size() + 1)) return E_OUTOFMEMORY;
                pos = (WORD)langs_.size();
                langs_.push_back(std::move(s));
            }
        }
        if (idx && !tt_poke_copy(idx, &pos, sizeof(pos))) return E_POINTER;
        return S_OK;
    }
};
class PacketSizeStub final : public TearOff<IWMPacketSize2_> {
    DWORD max_sz_ = 0, min_sz_ = 0;
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetMaxPacketSize(DWORD *s) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(s), max_sz_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetMaxPacketSize(DWORD s) override { max_sz_ = s; return S_OK; }
    HRESULT WINAPI GetMinPacketSize(DWORD *s) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(s), min_sz_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetMinPacketSize(DWORD s) override { min_sz_ = s; return S_OK; }
};
class PlaylistBurnStub final : public TearOff<IWMReaderPlaylistBurn_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI InitPlaylistBurn(DWORD, const WCHAR **, tt::IUnknown *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetInitResults(DWORD, HRESULT *) override { return E_NOTIMPL; }
    HRESULT WINAPI Cancel() override { return S_OK; }
    HRESULT WINAPI EndPlaylistBurn(HRESULT) override { return S_OK; }
};
class TimecodeStub final : public TearOff<IWMReaderTimecode_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI __attribute__((no_stack_protector)) GetTimecodeRangeCount(WORD, WORD *c) override
    {
        WORD z = 0;
        return (c && tt_poke_copy(c, &z, sizeof(z))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTimecodeRangeBounds(WORD, WORD, DWORD *start, DWORD *end) override
    {
        if (!start || !end || !tt_mem_writable(start, sizeof(*start)) || !tt_mem_writable(end, sizeof(*end))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(start), 0u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(end), 0u)) return E_POINTER;
        return E_INVALIDARG;
    }
};
struct RefClockState {
    struct Advise { DWORD_PTR cookie; LONGLONG due; LONGLONG period; HANDLE h; bool periodic; };
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv;
    std::vector<Advise> items;
    DWORD_PTR next_cookie = 1;
    bool running = false, stop_req = false, signaling = false;
    uint32_t alive_refs = 1; /* 1 for RefClockStub, +1 while worker_entry runs */
    RefClockState *next_retired = nullptr;
    RefClockState()
    {
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_cond_init(&cv, &a);
        pthread_condattr_destroy(&a);
    }
    ~RefClockState()
    {
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&lock);
    }
};
static RefClockState *g_wmv_refclock_retired_head = nullptr;
static void wmv_drain_retired_refclocks(void);
TT_RETIRE_DRAIN_HOOK(g_wmv_refclock_drain_hook, wmv_drain_retired_refclocks)
static void wmv_repush_retired_refclocks(void *p)
{
    auto *rem = static_cast<RefClockState *>(p);
    if (!rem) return;
    RefClockState *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    RefClockState *h = __atomic_load_n(&g_wmv_refclock_retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_wmv_refclock_retired_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_wmv_refclock_drain_hook);
}
static void wmv_drain_retired_refclocks(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_wmv_refclock_retired_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_wmv_refclock_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, wmv_repush_retired_refclocks, /*at_end=*/true);
    RefClockState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_wmv_refclock_retired_head, (RefClockState *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        RefClockState *nx = nullptr;
        {
            tt::NoStop ns;
            nx = list->next_retired;
            repush.held(nx);
            list->next_retired = nullptr;
        }
        delete list;
        list = nx;
    }
    repush.end();
}
static void wmv_retire_refclock(RefClockState *st)
{
    RefClockState *h = __atomic_load_n(&g_wmv_refclock_retired_head, __ATOMIC_RELAXED);
    do { st->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_wmv_refclock_retired_head, &h, st, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_wmv_refclock_drain_hook);
}
class RefClockStub final : public TearOff<IReferenceClock_> {
    RefClockState *st_ = nullptr;

    static LONGLONG sat_add(LONGLONG a, LONGLONG b)
    {
        if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
        if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
        return a + b;
    }
    static LONGLONG now_100ns()
    {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (LONGLONG)ts.tv_sec * 10000000LL + (LONGLONG)(ts.tv_nsec / 100L);
    }
    static void signal_handle(HANDLE h, bool periodic)
    {
        if (periodic) {
            typedef BOOL (WINAPI *rs_t)(HANDLE, LONG, LONG *);
            static void *fn_s;
            const rs_t fn = (rs_t)tt_cached_builtin(&fn_s, "kernel32", "ReleaseSemaphore");
            if (fn) fn(h, 1, nullptr);
        } else {
            typedef BOOL (WINAPI *se_t)(HANDLE);
            static void *fn_s;
            const se_t fn = (se_t)tt_cached_builtin(&fn_s, "kernel32", "SetEvent");
            if (fn) fn(h);
        }
    }
    static void worker_end_host(void *p)
    {
        RefClockState *st = static_cast<RefClockState *>(p);
        if (!st) return;
        {
            tt::PlainLock l(st->lock);
            st->signaling = false;
            st->running = false;
            pthread_cond_broadcast(&st->cv);
        }
        if (__atomic_sub_fetch(&st->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u)
            wmv_retire_refclock(st);
    }
    static void worker_entry(void *p)
    {
        RefClockState *st = static_cast<RefClockState *>(p);
        tt::UnwindUndo worker_guard(st, worker_end_host, /*at_end=*/true);
        bool retire_self = false;
        for (;;) {
            std::vector<std::pair<HANDLE, bool>> fire;
            bool exit_loop = false;
            {
                tt::SysvScopedLock l(st->lock);
                for (;;) {
                    if (st->stop_req || tt_process_only_exiter()) {
                        worker_guard.end();
                        st->running = false;
                        pthread_cond_broadcast(&st->cv);
                        retire_self = (__atomic_sub_fetch(&st->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u);
                        exit_loop = true;
                        break;
                    }
                    if (st->items.empty()) {
                        tt_cond_wait_look(&st->cv, &st->lock);
                        continue;
                    }
                    LONGLONG now = now_100ns();
                    LONGLONG earliest = INT64_MAX;
                    bool fire_oom = false;
                    for (size_t i = 0; i < st->items.size(); ) {
                        RefClockState::Advise &a = st->items[i];
                        if (a.due <= now) {
                            if (!tt::try_vec_grow(fire, fire.size() + 1u)) {
                                fire_oom = true;
                                break;
                            }
                            fire.push_back({ a.h, a.periodic });
                            if (a.periodic) {
                                if (a.period > 0) {
                                    uint64_t behind = (uint64_t)now - (uint64_t)a.due;
                                    uint64_t per = (uint64_t)a.period;
                                    uint64_t q = behind / per;
                                    if (q < (uint64_t)INT64_MAX / per)
                                        a.due = sat_add(a.due, (LONGLONG)((q + 1) * per));
                                    else
                                        a.due = sat_add(now, a.period);
                                } else {
                                    a.due = INT64_MAX;
                                }
                                if (a.due < earliest) earliest = a.due;
                                i++;
                            } else {
                                st->items.erase(st->items.begin() + (ptrdiff_t)i);
                            }
                        } else {
                            if (a.due < earliest) earliest = a.due;
                            i++;
                        }
                    }
                    if (!fire.empty()) {
                        st->signaling = true;
                        break;
                    }
                    int64_t dl_ns = fire_oom ? (now < INT64_MAX / 100LL - 10000LL ? (now * 100LL + 1000000LL) : -1)
                        : (earliest <= 0) ? 0
                        : (earliest >= INT64_MAX / 100LL) ? -1
                        : (earliest * 100LL);
                    tt_cond_wait_look(&st->cv, &st->lock, dl_ns);
                }
            }
            if (exit_loop) break;
            for (auto &f : fire) signal_handle(f.first, f.second);
            {
                tt::SysvScopedLock l(st->lock);
                st->signaling = false;
                pthread_cond_broadcast(&st->cv);
            }
        }
        if (retire_self) delete st;
    }
    bool ensure_thread_locked()
    {
        if (st_->running) return true;
        st_->stop_req = false;
        st_->running = true;
        __atomic_add_fetch(&st_->alive_refs, 1u, __ATOMIC_RELAXED);
        if (!tt_mf_thread(worker_entry, st_)) {
            st_->running = false;
            __atomic_sub_fetch(&st_->alive_refs, 1u, __ATOMIC_ACQ_REL);
            return false;
        }
        return true;
    }
public:
    explicit RefClockStub(tt::IUnknown *o) : TearOff(o), st_(new (std::nothrow) RefClockState()) {}
    ~RefClockStub()
    {
        if (st_) {
            bool retire_self = false;
            {
                tt::SysvScopedLock l(st_->lock);
                if (st_->running) {
                    st_->stop_req = true;
                    pthread_cond_broadcast(&st_->cv);
                    while (st_->running && !tt_process_only_exiter()) tt_cond_wait_look(&st_->cv, &st_->lock);
                }
                retire_self = (__atomic_sub_fetch(&st_->alive_refs, 1u, __ATOMIC_ACQ_REL) == 0u);
            }
            if (retire_self) delete st_;
            st_ = nullptr;
        }
        wmv_drain_retired_refclocks();
    }
    HRESULT WINAPI GetTime(LONGLONG *t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
        LONGLONG now = now_100ns();
        return tt_poke_copy(t, &now, sizeof(now)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AdviseTime(LONGLONG base, LONGLONG off, HANDLE ev, DWORD_PTR *cookie) override
    {
        if (!tt::com_clear(reinterpret_cast<void **>(cookie))) return E_POINTER;
        if (!ev) return E_INVALIDARG;
        if (!st_) return E_OUTOFMEMORY;
        LONGLONG due = sat_add(base, off);
        DWORD_PTR c = 0;
        if (due <= now_100ns()) {
            signal_handle(ev, false);
            { tt::SysvScopedLock l(st_->lock); c = st_->next_cookie++; }
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(cookie), reinterpret_cast<void *>(c)) ? S_OK : E_POINTER;
        }
        {
            tt::SysvScopedLock l(st_->lock);
            if (!ensure_thread_locked()) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(st_->items, st_->items.size() + 1)) return E_OUTOFMEMORY;
            c = st_->next_cookie++;
            st_->items.push_back({ c, due, 0, ev, false });
            pthread_cond_broadcast(&st_->cv);
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(cookie), reinterpret_cast<void *>(c))) {
            tt::SysvScopedLock l(st_->lock);
            for (auto it = st_->items.begin(); it != st_->items.end(); ++it) {
                if (it->cookie == c) {
                    st_->items.erase(it);
                    pthread_cond_broadcast(&st_->cv);
                    break;
                }
            }
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI AdvisePeriodic(LONGLONG start, LONGLONG period, HANDLE sem, DWORD_PTR *cookie) override
    {
        if (!tt::com_clear(reinterpret_cast<void **>(cookie))) return E_POINTER;
        if (!sem || period <= 0) return E_INVALIDARG;
        if (!st_) return E_OUTOFMEMORY;
        DWORD_PTR c = 0;
        {
            tt::SysvScopedLock l(st_->lock);
            if (!ensure_thread_locked()) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(st_->items, st_->items.size() + 1)) return E_OUTOFMEMORY;
            c = st_->next_cookie++;
            st_->items.push_back({ c, start, period, sem, true });
            pthread_cond_broadcast(&st_->cv);
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(cookie), reinterpret_cast<void *>(c))) {
            tt::SysvScopedLock l(st_->lock);
            for (auto it = st_->items.begin(); it != st_->items.end(); ++it) {
                if (it->cookie == c) {
                    st_->items.erase(it);
                    pthread_cond_broadcast(&st_->cv);
                    break;
                }
            }
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD_PTR cookie) override
    {
        if (!st_) return S_FALSE;
        tt::SysvScopedLock l(st_->lock);
        bool found = false;
        for (auto it = st_->items.begin(); it != st_->items.end(); ++it) {
            if (it->cookie == cookie) {
                st_->items.erase(it);
                pthread_cond_broadcast(&st_->cv);
                found = true;
                break;
            }
        }
        while (st_->signaling && !tt_process_only_exiter()) tt_cond_wait_look(&st_->cv, &st_->lock);
        return found ? S_OK : S_FALSE;
    }
};
class AcceleratorStub final : public TearOff<IWMReaderAccelerator_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetCodecInterface(DWORD, const GUID &, void **p) override { if (p) (void)tt::com_clear(p); return E_NOTIMPL; }
    HRESULT WINAPI Notify(DWORD, WM_MEDIA_TYPE_ *) override { return E_NOTIMPL; }
};
class StreamClockStub final : public TearOff<IWMReaderStreamClock_> {
    struct TimerEntry { DWORD id; QWORD when; void *param; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    QWORD origin_100ns_ = 0;
    DWORD next_id_ = 1;
    std::vector<TimerEntry> timers_;
    static QWORD mono_100ns()
    {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (QWORD)ts.tv_sec * 10000000ULL + (QWORD)(ts.tv_nsec / 100L);
    }
public:
    explicit StreamClockStub(tt::IUnknown *o) : TearOff(o), origin_100ns_(mono_100ns()) {}
    ~StreamClockStub() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI GetTime(QWORD *t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
        QWORD v = mono_100ns() - origin_100ns_;
        return tt_poke_copy(t, &v, sizeof(v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetTimer(QWORD when, void *param, DWORD *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        DWORD tid = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(timers_, timers_.size() + 1u)) return E_OUTOFMEMORY;
            tid = next_id_++;
            timers_.push_back({ tid, when, param });
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(id), tid)) {
            tt::SysvScopedLock l(lock_);
            for (auto it = timers_.begin(); it != timers_.end(); ++it) {
                if (it->id == tid && it->when == when && it->param == param) {
                    timers_.erase(it);
                    break;
                }
            }
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI KillTimer(DWORD id) override
    {
        tt::SysvScopedLock l(lock_);
        for (auto it = timers_.begin(); it != timers_.end(); ++it) {
            if (it->id == id) { timers_.erase(it); return S_OK; }
        }
        return E_INVALIDARG;
    }
};
class TypeNegStub final : public TearOff<IWMReaderTypeNegotiation_> {
    WmCore *c_;
public:
    TypeNegStub(tt::IUnknown *o, WmCore *c) : TearOff(o), c_(c) {}
    HRESULT WINAPI TryOutputProps(DWORD o, IWMOutputMediaProps_ *props) override
    {
        if (!props || !tt_probe_com_iface(props, 8, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IWMReaderTypeNegotiation_ *>(this));
        DWORD sz = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = props->GetMediaType(nullptr, &sz); }
        if (hr < 0 || sz < sizeof(WM_MEDIA_TYPE_)) return E_INVALIDARG;
        if (!tt::can_alloc_hw(sz)) return E_OUTOFMEMORY;
        GuardedZeroBuf buf(sz);
        if (!buf.p) return E_OUTOFMEMORY;
        DWORD sz2 = sz;
        { tt::AppCall app; hr = props->GetMediaType((WM_MEDIA_TYPE_ *)buf.p, &sz2); }
        if (hr < 0) return hr;
        if (sz2 < sizeof(WM_MEDIA_TYPE_) || sz2 > sz) return E_INVALIDARG;
        const WM_MEDIA_TYPE_ *mt = (const WM_MEDIA_TYPE_ *)buf.p;
        tt::UnwindLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        WmStream *s = c_->by_output(o);
        if (!s) return E_INVALIDARG;
        if (s->video) {
            if (!(mt->majortype == MFMediaType_Video)) return NS_E_INVALID_OUTPUT_FORMAT;
            return video_format(mt->subtype) ? S_OK : NS_E_INVALID_OUTPUT_FORMAT;
        }
        if (!(mt->majortype == MFMediaType_Audio)) return NS_E_INVALID_OUTPUT_FORMAT;
        return (mt->subtype == MFAudioFormat_PCM || mt->subtype == MFAudioFormat_Float) ? S_OK : NS_E_INVALID_OUTPUT_FORMAT;
    }
};
class NetConfigStub final : public TearOff<IWMReaderNetworkConfig2_> {
    struct ProxyCfg {
        std::string proto;
        int setting = 0;
        std::string host;
        DWORD port = 0;
        std::string exceptions;
        BOOL bypass_local = FALSE;
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    QWORD buf_time_ = 50000000;
    std::vector<WM_PORT_NUMBER_RANGE_> udp_ranges_;
    std::vector<ProxyCfg> proxies_;
    BOOL force_rerun_auto_proxy_ = FALSE;
    BOOL multicast_ = FALSE, http_ = TRUE, udp_ = FALSE, tcp_ = TRUE;
    DWORD bandwidth_ = 0;
    std::vector<std::string> log_urls_;
    BOOL content_cache_ = FALSE, fast_cache_ = FALSE, resends_ = FALSE, thinning_ = FALSE;
    QWORD accel_dur_ = 0;
    DWORD reconnect_limit_ = 0;

    static HRESULT peek_lower_proto(const WCHAR *p, std::string &out)
    {
        std::u16string ws;
        bool oom = false;
        if (!p || !tt_peek_guest_wstr(p, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (ws.empty()) return E_INVALIDARG;
        if (!tt_u16_to_utf8(ws, out)) return E_OUTOFMEMORY;
        for (char &c : out) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        return S_OK;
    }
    ProxyCfg *proxy_for(std::string &&proto)
    {
        for (auto &x : proxies_) if (x.proto == proto) return &x;
        if (!tt::try_vec_grow(proxies_, proxies_.size() + 1)) return nullptr;
        proxies_.push_back({ std::move(proto) });
        return &proxies_.back();
    }
    const ProxyCfg *find_proxy(const std::string &proto) const
    {
        for (const auto &x : proxies_) if (x.proto == proto) return &x;
        return nullptr;
    }
public:
    using TearOff::TearOff;
    ~NetConfigStub() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetBufferingTime(QWORD *t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
        QWORD v = tt::locked_copy(lock_, buf_time_);
        return tt_poke_copy(t, &v, sizeof(v)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetBufferingTime(QWORD t) override { tt::ScopedLock l(lock_); buf_time_ = t; return S_OK; }
    [[gnu::noinline]] HRESULT get_udp_port_ranges_body(void *arr, DWORD *n)
    {
        DWORD cap = 0;
        if (!tt_mem_writable(n, sizeof(*n)) || !tt_peek_copy(&cap, n, sizeof(cap))) return E_POINTER;
        asm volatile("" : "+r"(cap));
        if (arr && cap) {
            size_t bytes = 0;
            if (!tt::checked_mul<size_t>(cap, sizeof(WM_PORT_NUMBER_RANGE_), &bytes) || !tt_mem_writable(arr, bytes))
                return E_POINTER;
        }
        size_t cnt = 0;
        std::vector<WM_PORT_NUMBER_RANGE_> snap;
        {
            tt::SysvScopedLock l(lock_);
            cnt = udp_ranges_.size();
            if (arr && cnt && cap >= cnt) {
                size_t sbytes = 0;
                if (!tt::checked_mul<size_t>(cnt, sizeof(WM_PORT_NUMBER_RANGE_), &sbytes) ||
                    !tt::try_alloc_probe(sbytes))
                    return E_OUTOFMEMORY;
                snap = udp_ranges_;
            }
        }
        if (arr && cap < cnt) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), (DWORD)cnt) ? ASF_E_BUFFERTOOSMALL : E_POINTER;
        if (arr && !snap.empty() && !tt_poke_copy(arr, snap.data(), snap.size() * sizeof(WM_PORT_NUMBER_RANGE_))) return E_POINTER;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), (DWORD)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetUDPPortRanges(void *arr, DWORD *n) override
    {
        if (!n) return E_POINTER;
        return get_udp_port_ranges_body(arr, n);
    }
    HRESULT WINAPI SetUDPPortRanges(void *arr, DWORD n) override
    {
        size_t bytes = 0;
        if (n && (!arr || !tt::checked_mul<size_t>(n, sizeof(WM_PORT_NUMBER_RANGE_), &bytes) ||
                  !tt_mem_readable(arr, bytes)))
            return E_INVALIDARG;
        std::vector<WM_PORT_NUMBER_RANGE_> v;
        if (n) {
            if ((size_t)n > v.max_size() || !tt::try_alloc_probe(bytes)) return E_OUTOFMEMORY;
            v.resize(n);
            if (!tt_peek_copy(v.data(), arr, bytes)) return E_INVALIDARG;
        }
        for (const auto &r : v) if (r.wPortBegin > r.wPortEnd) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        udp_ranges_.swap(v);
        return S_OK;
    }
    HRESULT WINAPI GetProxySettings(const WCHAR *proto, int *setting) override
    {
        if (!proto || !setting || !tt_mem_writable(setting, sizeof(*setting))) return E_INVALIDARG;
        std::string p;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        int val = 0;
        { tt::SysvScopedLock l(lock_); const ProxyCfg *c = find_proxy(p); val = c ? c->setting : 0; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(setting), static_cast<uint32_t>(val)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetProxySettings(const WCHAR *proto, int setting) override
    {
        if (!proto || setting < 0 || setting > 4) return E_INVALIDARG;
        std::string p;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        tt::SysvScopedLock l(lock_);
        ProxyCfg *c = proxy_for(std::move(p));
        if (!c) return E_OUTOFMEMORY;
        c->setting = setting;
        return S_OK;
    }
    HRESULT WINAPI GetProxyHostName(const WCHAR *proto, WCHAR *host, DWORD *len) override
    {
        if (!proto || !len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
        std::string p, h;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        { tt::SysvScopedLock l(lock_); if (const ProxyCfg *c = find_proxy(p)) h = c->host; }
        return copy_wstr(h, host, len);
    }
    HRESULT WINAPI SetProxyHostName(const WCHAR *proto, const WCHAR *host) override
    {
        if (!proto || !host) return E_INVALIDARG;
        std::string p, h;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        std::u16string hw;
        bool oom = false;
        if (!tt_peek_guest_wstr(host, hw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (!tt_u16_to_utf8(hw, h)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(lock_);
        ProxyCfg *c = proxy_for(std::move(p));
        if (!c) return E_OUTOFMEMORY;
        c->host = std::move(h);
        return S_OK;
    }
    HRESULT WINAPI GetProxyPort(const WCHAR *proto, DWORD *port) override
    {
        if (!proto || !port || !tt_mem_writable(port, sizeof(*port))) return E_INVALIDARG;
        std::string p;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        DWORD val = 0;
        { tt::SysvScopedLock l(lock_); const ProxyCfg *c = find_proxy(p); val = c ? c->port : 0; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(port), val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetProxyPort(const WCHAR *proto, DWORD port) override
    {
        if (!proto || port > 65535) return E_INVALIDARG;
        std::string p;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        tt::SysvScopedLock l(lock_);
        ProxyCfg *c = proxy_for(std::move(p));
        if (!c) return E_OUTOFMEMORY;
        c->port = port;
        return S_OK;
    }
    HRESULT WINAPI GetProxyExceptionList(const WCHAR *proto, WCHAR *list, DWORD *len) override
    {
        if (!proto || !len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
        std::string p, ex;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        { tt::SysvScopedLock l(lock_); if (const ProxyCfg *c = find_proxy(p)) ex = c->exceptions; }
        return copy_wstr(ex, list, len);
    }
    HRESULT WINAPI SetProxyExceptionList(const WCHAR *proto, const WCHAR *list) override
    {
        if (!proto || !list) return E_INVALIDARG;
        std::string p, ex;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        std::u16string lw;
        bool oom = false;
        if (!tt_peek_guest_wstr(list, lw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (!tt_u16_to_utf8(lw, ex)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(lock_);
        ProxyCfg *c = proxy_for(std::move(p));
        if (!c) return E_OUTOFMEMORY;
        c->exceptions = std::move(ex);
        return S_OK;
    }
    HRESULT WINAPI GetProxyBypassForLocal(const WCHAR *proto, BOOL *bypass) override
    {
        if (!proto || !bypass || !tt_mem_writable(bypass, sizeof(*bypass))) return E_INVALIDARG;
        std::string p;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        BOOL val = FALSE;
        { tt::SysvScopedLock l(lock_); const ProxyCfg *c = find_proxy(p); val = c ? c->bypass_local : FALSE; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(bypass), static_cast<uint32_t>(val)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetProxyBypassForLocal(const WCHAR *proto, BOOL bypass) override
    {
        if (!proto) return E_INVALIDARG;
        std::string p;
        HRESULT hr = peek_lower_proto(proto, p);
        if (hr < 0) return hr;
        tt::SysvScopedLock l(lock_);
        ProxyCfg *c = proxy_for(std::move(p));
        if (!c) return E_OUTOFMEMORY;
        c->bypass_local = bypass ? TRUE : FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetForceRerunAutoProxyDetection(BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        BOOL val = tt::locked_copy(lock_, force_rerun_auto_proxy_);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), static_cast<uint32_t>(val)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetForceRerunAutoProxyDetection(BOOL v) override
    {
        tt::ScopedLock l(lock_);
        force_rerun_auto_proxy_ = v ? TRUE : FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetEnableMulticast(BOOL *m) override { if (!m || !tt_mem_writable(m, sizeof(*m))) return E_POINTER; BOOL v = tt::locked_copy(lock_, multicast_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(m), static_cast<uint32_t>(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetEnableMulticast(BOOL m) override { tt::ScopedLock l(lock_); multicast_ = m ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI GetEnableHTTP(BOOL *e) override { if (!e || !tt_mem_writable(e, sizeof(*e))) return E_POINTER; BOOL v = tt::locked_copy(lock_, http_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), static_cast<uint32_t>(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetEnableHTTP(BOOL e) override { tt::ScopedLock l(lock_); http_ = e ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI GetEnableUDP(BOOL *e) override { if (!e || !tt_mem_writable(e, sizeof(*e))) return E_POINTER; BOOL v = tt::locked_copy(lock_, udp_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), static_cast<uint32_t>(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetEnableUDP(BOOL e) override { tt::ScopedLock l(lock_); udp_ = e ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI GetEnableTCP(BOOL *e) override { if (!e || !tt_mem_writable(e, sizeof(*e))) return E_POINTER; BOOL v = tt::locked_copy(lock_, tcp_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), static_cast<uint32_t>(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetEnableTCP(BOOL e) override { tt::ScopedLock l(lock_); tcp_ = e ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI ResetProtocolRollover() override { return S_OK; }
    HRESULT WINAPI GetConnectionBandwidth(DWORD *b) override { if (!b || !tt_mem_writable(b, sizeof(*b))) return E_POINTER; DWORD v = tt::locked_copy(lock_, bandwidth_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(b), v) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetConnectionBandwidth(DWORD b) override { tt::ScopedLock l(lock_); bandwidth_ = b; return S_OK; }
    HRESULT WINAPI GetNumProtocolsSupported(DWORD *n) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 2u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetSupportedProtocolName(DWORD i, WCHAR *name, DWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
        if (i == 0) return copy_wstr("HTTP", name, len);
        if (i == 1) return copy_wstr("TCP", name, len);
        return E_INVALIDARG;
    }
    HRESULT WINAPI AddLoggingUrl(const WCHAR *u) override
    {
        if (!u) return E_INVALIDARG;
        std::u16string ws;
        std::string s;
        bool oom = false;
        if (!tt_peek_guest_wstr(u, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (ws.empty()) return E_INVALIDARG;
        if (!tt_u16_to_utf8(ws, s)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(lock_);
        if (!tt::try_vec_grow(log_urls_, log_urls_.size() + 1)) return E_OUTOFMEMORY;
        log_urls_.push_back(std::move(s));
        return S_OK;
    }
    HRESULT WINAPI GetLoggingUrl(DWORD i, WCHAR *u, DWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
        std::string s;
        { tt::SysvScopedLock l(lock_); if (i >= log_urls_.size()) return E_INVALIDARG; s = log_urls_[i]; }
        return copy_wstr(s, u, len);
    }
    HRESULT WINAPI GetLoggingUrlCount(DWORD *n) override { if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER; DWORD c = 0; { tt::ScopedLock l(lock_); c = (DWORD)log_urls_.size(); } return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), c) ? S_OK : E_POINTER; }
    HRESULT WINAPI ResetLoggingUrlList() override { tt::SysvScopedLock l(lock_); log_urls_.clear(); return S_OK; }
    HRESULT WINAPI GetEnableContentCaching(BOOL *e) override { if (!e || !tt_mem_writable(e, sizeof(*e))) return E_POINTER; BOOL v = tt::locked_copy(lock_, content_cache_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), static_cast<uint32_t>(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetEnableContentCaching(BOOL e) override { tt::ScopedLock l(lock_); content_cache_ = e ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI GetEnableFastCache(BOOL *e) override { if (!e || !tt_mem_writable(e, sizeof(*e))) return E_POINTER; BOOL v = tt::locked_copy(lock_, fast_cache_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), static_cast<uint32_t>(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetEnableFastCache(BOOL e) override { tt::ScopedLock l(lock_); fast_cache_ = e ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetAcceleratedStreamingDuration(QWORD *d) override { if (!d || !tt_mem_writable(d, sizeof(*d))) return E_POINTER; QWORD v = tt::locked_copy(lock_, accel_dur_); return tt_poke_copy(d, &v, sizeof(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetAcceleratedStreamingDuration(QWORD d) override { tt::ScopedLock l(lock_); accel_dur_ = d; return S_OK; }
    HRESULT WINAPI GetAutoReconnectLimit(DWORD *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; DWORD v = tt::locked_copy(lock_, reconnect_limit_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(l), v) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetAutoReconnectLimit(DWORD l) override { tt::ScopedLock lk(lock_); reconnect_limit_ = l; return S_OK; }
    HRESULT WINAPI GetEnableResends(BOOL *e) override { if (!e || !tt_mem_writable(e, sizeof(*e))) return E_POINTER; BOOL v = tt::locked_copy(lock_, resends_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), static_cast<uint32_t>(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetEnableResends(BOOL e) override { tt::ScopedLock l(lock_); resends_ = e ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI GetEnableThinning(BOOL *e) override { if (!e || !tt_mem_writable(e, sizeof(*e))) return E_POINTER; BOOL v = tt::locked_copy(lock_, thinning_); return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(e), static_cast<uint32_t>(v)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetEnableThinning(BOOL e) override { tt::ScopedLock l(lock_); thinning_ = e ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI GetMaxNetPacketSize(DWORD *s) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(s), 65535u) ? S_OK : E_POINTER; }
};

/* ================================================================== IWMSyncReader2 */

class SyncReader final : public tt::Com<SyncReader, IWMSyncReader2_> {
    LONG own_refs_ = 1;
    WmCore core_;
    Profile profile_{ this, &core_ };
    HeaderInfo header_{ this, &core_ };
    LangListStub lang_{ this };
    PacketSizeStub pkt_size_{ this };
    PlaylistBurnStub burn_{ this };
    TimecodeStub timecode_{ this };

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *r = static_cast<SyncReader *>(p);
        if (!r) return;
        if (!tt_unwind_ending && (r->profile_.has_com_refs() || r->core_.has_com_refs())) {
            tt::UnwindUndo retry(r, destroy);
            r->profile_.drain_com_refs();
            r->core_.drain_com_refs();
            retry.end();
        }
        delete r;
    }

    static HRESULT alloc(void *ctx, const OutFmt &f, const RawSample &, DWORD size, INSSBuffer_ **out)
    {
        IWMReaderAllocatorEx_ *a = (IWMReaderAllocatorEx_ *)ctx;
        tt::AppCall app;
        if (f.compressed) return a->AllocateForStreamEx(f.number, size, out, 0, 0, 0, nullptr);
        return a->AllocateForOutputEx(f.out_num, size, out, 0, 0, 0, nullptr);
    }
    [[gnu::noinline]] HRESULT open(const WCHAR *path, IStream_ *stm)
    {
        std::string url_s;
        if (path) {
            std::u16string pw;
            bool oom = false;
            if (!tt_peek_guest_wstr(path, pw, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
            if (char *u = tt_mf_unix_url((const WCHAR *)pw.c_str())) { url_s = u; free(u); }
        }
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        return core_.open(path ? url_s.c_str() : nullptr, stm, true);
    }
public:
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy(this); return 0; }
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        void *res = nullptr;
        if (g == IID_IWMProfile || g == IID_IWMProfile2 || g == IID_IWMProfile3) res = static_cast<IWMProfile3_ *>(&profile_);
        else if (g == IID_IWMHeaderInfo || g == IID_IWMHeaderInfo2 || g == IID_IWMHeaderInfo3) res = static_cast<IWMHeaderInfo3_ *>(&header_);
        else if (g == IID_IWMLanguageList) res = static_cast<IWMLanguageList_ *>(&lang_);
        else if (g == IID_IWMPacketSize || g == IID_IWMPacketSize2) res = static_cast<IWMPacketSize2_ *>(&pkt_size_);
        else if (g == IID_IWMReaderPlaylistBurn) res = static_cast<IWMReaderPlaylistBurn_ *>(&burn_);
        else if (g == IID_IWMReaderTimecode) res = static_cast<IWMReaderTimecode_ *>(&timecode_);
        if (res) {
            AddRef();
            if (!tt::com_poke_ptr_ms(out, res)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return qi(g, out, { &IID_IWMSyncReader, &IID_IWMSyncReader2 });
    }
    HRESULT WINAPI Open(const WCHAR *path) override { if (!path) return E_INVALIDARG; return open(path, nullptr); }
    HRESULT WINAPI OpenStream(IStream_ *stm) override { if (!stm) return E_INVALIDARG; return open(nullptr, stm); }
    HRESULT WINAPI Close() override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        AllocBox *old_allocs = nullptr;
        IMFSourceReader_ *old_mf = nullptr;
        {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return NS_E_INVALID_REQUEST;
            for (auto &s : core_.streams) {
                if (s.alloc_stream) { s.alloc_stream->drop_next = old_allocs; old_allocs = s.alloc_stream; s.alloc_stream = nullptr; }
                if (s.alloc_output) { s.alloc_output->drop_next = old_allocs; old_allocs = s.alloc_output; s.alloc_output = nullptr; }
            }
            old_mf = core_.close_detach();
        }
        if (old_allocs) {
            tt::UnwindUndo alloc_u(old_allocs, AllocBox::drain_list);
            if (old_mf) tt::com_release_safe(old_mf);
            alloc_u.end();
            AllocBox::drain_list(old_allocs);
        } else if (old_mf) {
            tt::com_release_safe(old_mf);
        }
        return S_OK;
    }
    HRESULT WINAPI SetRange(QWORD start, LONGLONG duration) override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        if ((LONGLONG)start < 0) {
            tt::UnwindLock l(core_.lock);
            return core_.is_open() ? E_INVALIDARG : NS_E_INVALID_REQUEST;
        }
        return core_.seek((LONGLONG)start, duration);
    }
    HRESULT WINAPI SetRangeByFrameEx(WORD stream, QWORD frame, LONGLONG frames, QWORD *start) override
    {
        if (start && !tt_mem_writable(start, sizeof(*start))) return E_POINTER;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        LONGLONG t = 0, dur = 0;
        {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return NS_E_INVALID_REQUEST;
            WmStream *s = core_.by_number(stream);
            /* frames count from 1 at the stream's first timestamp; times come from the frame rate */
            if (!s || !s->video || !frame || frames < 0) return E_INVALIDARG;
            if (!s->frame_dur) return NS_E_INVALID_REQUEST;
            if (frame - 1 > (QWORD)((INT64_MAX - s->start_ts) / s->frame_dur)) return E_INVALIDARG;
            if (frames > INT64_MAX / s->frame_dur) frames = 0;   /* to the end */
            t = s->start_ts + (LONGLONG)(frame - 1) * s->frame_dur;
            dur = frames * s->frame_dur;
        }
        HRESULT hr = core_.seek(t, dur);
        if (hr >= 0 && start) {
            QWORD sv = (QWORD)t;
            if (!tt_poke_copy(start, &sv, sizeof(*start))) return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI SetRangeByFrame(WORD stream, QWORD frame, LONGLONG frames) override { return SetRangeByFrameEx(stream, frame, frames, nullptr); }
    static LONGLONG timecode_to_100ns(DWORD bcd, LONGLONG frame_dur)
    {
        auto bcd2 = [](DWORD v) -> LONGLONG { return (LONGLONG)(((v >> 4) & 0xFu) * 10u + (v & 0xFu)); };
        LONGLONG hh = bcd2(bcd >> 24), mm = bcd2(bcd >> 16), ss = bcd2(bcd >> 8), ff = bcd2(bcd);
        LONGLONG fd = frame_dur > 0 ? frame_dur : 333333LL;
        return ((hh * 3600LL + mm * 60LL + ss) * 10000000LL) + ff * fd;
    }
    HRESULT WINAPI SetRangeByTimecode(WORD stream, void *pstart, void *pend) override
    {
        WMT_TIMECODE_EXTENSION_DATA_ st{}, en{};
        if (!pstart || !tt_peek_copy(&st, pstart, sizeof st)) return E_INVALIDARG;
        bool has_end = false;
        if (pend) {
            if (!tt_peek_copy(&en, pend, sizeof en)) return E_INVALIDARG;
            has_end = true;
        }
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        LONGLONG t0 = 0, dur = 0;
        {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return NS_E_INVALID_REQUEST;
            WmStream *s = core_.by_number(stream);
            if (!s) return E_INVALIDARG;
            t0 = timecode_to_100ns(st.dwTimecode, s->frame_dur);
            if (has_end) {
                LONGLONG t1 = timecode_to_100ns(en.dwTimecode, s->frame_dur);
                if (t1 < t0) return E_INVALIDARG;
                dur = t1 - t0;
            }
        }
        return core_.seek(t0, dur);
    }
    HRESULT WINAPI GetNextSample(WORD stream, INSSBuffer_ **sample, QWORD *time, QWORD *duration, DWORD *flags, DWORD *output, WORD *stream_out) override
    {
        if (!sample || !time || !duration || !flags) return E_INVALIDARG;
        if (!tt_mem_writable(sample, sizeof(*sample)) || !tt_mem_writable(time, sizeof(*time)) ||
            !tt_mem_writable(duration, sizeof(*duration)) || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (output && !tt_mem_writable(output, sizeof(*output))) return E_POINTER;
        if (stream_out && !tt_mem_writable(stream_out, sizeof(*stream_out))) return E_POINTER;
        if (!tt_poke_zero(sample, sizeof(*sample))) return E_POINTER;
        if (!stream && !output && !stream_out) return E_INVALIDARG;   /* the caller would not know what it got */
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        RawSample r;
        OutFmt f = {};
        AllocBox *app_box = nullptr;
        bool set_sout = false;
        if (stream) {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return NS_E_INVALID_REQUEST;
            WmStream *want = core_.by_number(stream);
            if (!want) return E_INVALIDARG;
            if (want->selection == WMT_OFF) return NS_E_INVALID_REQUEST;
            set_sout = true;
        }
        HRESULT read_hr = core_.read(stream, &r, &f, &app_box, /*lock_alloc=*/true);
        tt::CallRefs refs;
        if (read_hr >= 0) {
            refs.hold(r.smp);
            if (app_box) refs.hold(app_box, [](void *x) { static_cast<AllocBox *>(x)->release(); });
        }
        if (set_sout && stream_out && !tt_poke_copy(stream_out, &stream, sizeof(*stream_out))) return E_POINTER;
        if (read_hr < 0) return read_hr;
        IWMReaderAllocatorEx_ *app = app_box ? app_box->p : nullptr;
        Allocator a{ alloc, app };
        INSSBuffer_ *out_buf = nullptr;
        HRESULT hr = WmCore::make_buffer(r, f, app ? &a : nullptr, &out_buf);
        if (hr < 0) return app ? NS_E_NO_MORE_SAMPLES : hr;
        if (out_buf) refs.hold(out_buf, [](void *x) { tt::com_release_safe(static_cast<INSSBuffer_ *>(x)); });
        QWORD ts_v = (QWORD)r.ts, dur_v = (QWORD)std::max<LONGLONG>(r.dur, 0);
        if (!tt_poke_copy(time, &ts_v, sizeof(*time)) || !tt_poke_copy(duration, &dur_v, sizeof(*duration)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), r.flags) ||
            (output && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(output), f.out_num)) ||
            (stream_out && !tt_poke_copy(stream_out, &f.number, sizeof(*stream_out))) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(sample), out_buf))
            return E_POINTER;
        if (out_buf) refs.give(out_buf);
        return S_OK;
    }
    HRESULT WINAPI SetStreamsSelected(WORD count, WORD *nums, int *sels) override { return ReaderCommon::set_selected(core_, count, nums, sels); }
    HRESULT WINAPI GetStreamSelected(WORD n, int *sel) override { return ReaderCommon::get_selected(core_, n, sel); }
    HRESULT WINAPI SetReadStreamSamples(WORD n, BOOL c) override { return ReaderCommon::set_compressed(core_, n, c); }
    HRESULT WINAPI GetReadStreamSamples(WORD n, BOOL *c) override { return ReaderCommon::get_compressed(core_, n, c); }
    HRESULT WINAPI GetOutputSetting(DWORD o, const WCHAR *name, int *type, BYTE *value, WORD *len) override
    {
        return core_.get_setting(o, name, type, value, len);
    }
    HRESULT WINAPI SetOutputSetting(DWORD o, const WCHAR *name, int type, const BYTE *value, WORD len) override
    {
        return core_.set_setting(o, name, type, value, len);
    }
    HRESULT WINAPI GetOutputCount(DWORD *count) override { return ReaderCommon::output_count(core_, count); }
    HRESULT WINAPI GetOutputProps(DWORD o, IWMOutputMediaProps_ **p) override { return ReaderCommon::get_props(core_, o, p); }
    HRESULT WINAPI SetOutputProps(DWORD o, IWMOutputMediaProps_ *p) override { return ReaderCommon::set_props(core_, o, p); }
    HRESULT WINAPI GetOutputFormatCount(DWORD o, DWORD *n) override { return ReaderCommon::format_count(core_, o, n); }
    HRESULT WINAPI GetOutputFormat(DWORD o, DWORD i, IWMOutputMediaProps_ **p) override { return ReaderCommon::get_format(core_, o, i, p); }
    HRESULT WINAPI GetOutputNumberForStream(WORD n, DWORD *o) override
    {
        if (!o) return E_INVALIDARG;
        if (!tt_mem_writable(o, sizeof(*o))) return E_POINTER;
        DWORD out_n = 0;
        {
            tt::UnwindLock l(core_.lock);
            WmStream *s = core_.by_number(n);
            if (!s) return E_INVALIDARG;
            out_n = s->out_num;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(o), out_n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetStreamNumberForOutput(DWORD o, WORD *n) override
    {
        if (!n) return E_INVALIDARG;
        if (!tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        WORD s_n = 0;
        {
            tt::UnwindLock l(core_.lock);
            WmStream *s = core_.by_output(o);
            if (!s) return E_INVALIDARG;
            s_n = s->number;
        }
        return tt_poke_copy(n, &s_n, sizeof(s_n)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMaxOutputSampleSize(DWORD o, DWORD *max) override { return ReaderCommon::max_output(core_, o, max); }
    HRESULT WINAPI GetMaxStreamSampleSize(WORD n, DWORD *max) override { return ReaderCommon::max_stream(core_, n, max); }
    HRESULT WINAPI SetAllocateForOutput(DWORD o, IWMReaderAllocatorEx_ *a) override
    {
        if (a && !tt_probe_com_iface(a, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        AllocBox *nb = a ? AllocBox::make(a) : nullptr;
        if (a && !nb) return E_OUTOFMEMORY;
        AllocBox *old = nullptr;
        HRESULT hr = S_OK;
        {
            tt::UnwindLock l(core_.lock);
            WmStream *s = core_.by_output(o);
            if (!s) hr = E_INVALIDARG;
            else if (core_.alloc_locked) hr = NS_E_INVALID_REQUEST;
            else {
                old = s->alloc_output;
                s->alloc_output = nb;
            }
        }
        if (hr < 0) {
            if (nb) nb->release();
            return hr;
        }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI GetAllocateForOutput(DWORD o, IWMReaderAllocatorEx_ **a) override
    {
        if (!a) return E_INVALIDARG;
        if (!tt_poke_zero(a, sizeof(*a))) return E_POINTER;
        tt::CallRefs refs;
        AllocBox *b = nullptr;
        {
            tt::UnwindLock l(core_.lock);
            WmStream *s = core_.by_output(o);
            if (!s) return E_INVALIDARG;
            b = s->alloc_output;
            if (b) b->retain();
        }
        if (b) {
            refs.hold(b, [](void *x) { static_cast<AllocBox *>(x)->release(); });
            if (b->p) { tt::AppCall app; b->p->AddRef(); }
            return tt::com_publish_guest_owned(a, b->p);
        }
        return S_OK;
    }
    HRESULT WINAPI SetAllocateForStream(DWORD n, IWMReaderAllocatorEx_ *a) override
    {
        if (a && !tt_probe_com_iface(a, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        AllocBox *nb = a ? AllocBox::make(a) : nullptr;
        if (a && !nb) return E_OUTOFMEMORY;
        AllocBox *old = nullptr;
        HRESULT hr = S_OK;
        {
            tt::UnwindLock l(core_.lock);
            WmStream *s = n <= 0xFFFF ? core_.by_number((WORD)n) : nullptr;
            if (!s) hr = E_INVALIDARG;
            else if (core_.alloc_locked) hr = NS_E_INVALID_REQUEST;
            else {
                old = s->alloc_stream;
                s->alloc_stream = nb;
            }
        }
        if (hr < 0) {
            if (nb) nb->release();
            return hr;
        }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI GetAllocateForStream(DWORD n, IWMReaderAllocatorEx_ **a) override
    {
        if (!a) return E_INVALIDARG;
        if (!tt_poke_zero(a, sizeof(*a))) return E_POINTER;
        tt::CallRefs refs;
        AllocBox *b = nullptr;
        {
            tt::UnwindLock l(core_.lock);
            WmStream *s = n <= 0xFFFF ? core_.by_number((WORD)n) : nullptr;
            if (!s) return E_INVALIDARG;
            b = s->alloc_stream;
            if (b) b->retain();
        }
        if (b) {
            refs.hold(b, [](void *x) { static_cast<AllocBox *>(x)->release(); });
            if (b->p) { tt::AppCall app; b->p->AddRef(); }
            return tt::com_publish_guest_owned(a, b->p);
        }
        return S_OK;
    }
};

/* ================================================================== IWMReader: the delivery thread */

double now_seconds()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

enum OpType { OP_OPENED, OP_START, OP_STOP, OP_PAUSE, OP_RESUME, OP_DELIVER, OP_CLOSE };
struct Op { OpType type; LONGLONG pos = 0, dur = 0; float rate = 1; void *ctx = nullptr; };

constexpr size_t SETTING_DEDICATED = 1;   /* setting_defs[1]: DedicatedDeliveryThread */
/* the state the reader object and its delivery thread share; the thread holds a reference while it runs */
struct AsyncState {
    struct RpcJobBase {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
        void (*run)(RpcJobBase *) = nullptr;
        void (*destroy)(RpcJobBase *) = nullptr;
        bool done = false;
        int refs = 1;
        RpcJobBase *next_retired = nullptr;
        ~RpcJobBase() { pthread_cond_destroy(&cv); pthread_mutex_destroy(&mu); }
        static void retire(RpcJobBase *j);
        static void drain_retired();
        static void drop_at_end(void *p)
        {
            auto *j = static_cast<RpcJobBase *>(p);
            if (!j) return;
            if (__atomic_sub_fetch(&j->refs, 1, __ATOMIC_ACQ_REL) == 0)
                retire(j);
        }
    };
    template <class Fn> struct RpcVoidJob : RpcJobBase {
        Fn fn;
        explicit RpcVoidJob(Fn &&f) : fn(std::move(f))
        {
            run = [](RpcJobBase *b) { static_cast<RpcVoidJob *>(b)->fn(); };
            destroy = [](RpcJobBase *b) { delete static_cast<RpcVoidJob *>(b); };
        }
    };
    template <class Fn, class Out> struct RpcOutJob : RpcJobBase {
        Fn fn;
        Out out;
        RpcOutJob(Fn &&f, const Out &init) : fn(std::move(f)), out(init)
        {
            run = [](RpcJobBase *b) { auto *self = static_cast<RpcOutJob *>(b); self->fn(self->out); };
            destroy = [](RpcJobBase *b) { delete static_cast<RpcOutJob *>(b); };
        }
    };
    struct RpcWorker {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
        RpcJobBase *job = nullptr;
        bool running = false;
        bool stop_req = false;
        pid_t tid = 0;
        uint64_t run_id = 0;
        AsyncState *owner = nullptr;

        ~RpcWorker() { stop(); pthread_cond_destroy(&cv); pthread_mutex_destroy(&mu); }
        static void entry_unwound(void *p)
        {
            RpcWorker *w = (RpcWorker *)p;
            if (!w) return;
            RpcJobBase *cur = nullptr;
            {
                tt::PlainLock l(w->mu);
                cur = w->job;
                w->job = nullptr;
                w->running = false;
                __atomic_store_n(&w->tid, (pid_t)0, __ATOMIC_RELEASE);
                pthread_cond_broadcast(&w->cv);
            }
            if (w->run_id && AsyncState::tl_thr_run_id == w->run_id) AsyncState::tl_thr_run_id = 0;
            if (cur) {
                {
                    tt::PlainLock jl(cur->mu);
                    cur->done = true;
                    pthread_cond_broadcast(&cur->cv);
                }
                RpcJobBase::drop_at_end(cur);
            }
        }
        static void entry(void *p)
        {
            RpcWorker *w = (RpcWorker *)p;
            uint64_t rid = w->run_id;
            tt::UnwindUndo worker_guard(w, entry_unwound, /*at_end=*/true);
            tt::UnwindUndo tl_guard(w, [](void *x) {
                auto *rw = static_cast<RpcWorker *>(x);
                AsyncState::tl_state.set(nullptr);
                if (rw->run_id && AsyncState::tl_thr_run_id == rw->run_id) AsyncState::tl_thr_run_id = 0;
            }, /*at_end=*/false);
            AsyncState::tl_state.set(w->owner);
            AsyncState::tl_thr_run_id = rid;
            {
                tt::SysvScopedLock l(w->mu);
                __atomic_store_n(&w->tid, tt_current()->tid, __ATOMIC_RELEASE);
            }
            for (;;) {
                RpcJobBase *j = nullptr;
                {
                    tt::SysvScopedLock l(w->mu);
                    while (!w->job && !w->stop_req && !tt_process_only_exiter()) tt_cond_wait_look(&w->cv, &w->mu);
                    if (!w->job && (w->stop_req || tt_process_only_exiter())) {
                        worker_guard.end();
                        w->running = false;
                        __atomic_store_n(&w->tid, (pid_t)0, __ATOMIC_RELEASE);
                        pthread_cond_broadcast(&w->cv);
                        break;
                    }
                    j = w->job;
                }
                j->run(j);
                {
                    tt::SysvScopedLock jl(j->mu);
                    j->done = true;
                    pthread_cond_broadcast(&j->cv);
                }
                bool drop_now = false;
                {
                    tt::SysvScopedLock l(w->mu);
                    {
                        tt::NoStop ns;
                        w->job = nullptr;
                        if (__atomic_sub_fetch(&j->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                            RpcJobBase::retire(j);
                            drop_now = true;
                        }
                    }
                    pthread_cond_broadcast(&w->cv);
                }
                if (drop_now) RpcJobBase::drain_retired();
            }
            tl_guard.end();
            AsyncState::tl_state.set(nullptr);
            if (rid && AsyncState::tl_thr_run_id == rid) AsyncState::tl_thr_run_id = 0;
        }
        bool start(AsyncState *o)
        {
            tt::SysvScopedLock l(mu);
            if (running) return true;
            owner = o; run_id = __atomic_load_n(&o->run_id, __ATOMIC_ACQUIRE); stop_req = false; job = nullptr; running = true;
            __atomic_store_n(&tid, (pid_t)0, __ATOMIC_RELEASE);
            if (!tt_mf_thread(entry, this)) { running = false; return false; }
            return true;
        }
        static void finish_caller(RpcJobBase *j, tt::UnwindUndo &job_undo)
        {
            bool drop_now = false;
            {
                tt::NoStop ns;
                job_undo.end();
                if (__atomic_sub_fetch(&j->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                    RpcJobBase::retire(j);
                    drop_now = true;
                }
            }
            if (drop_now) RpcJobBase::drain_retired();
        }
        bool mark_stopped_locked(RpcJobBase *drop_j)
        {
            pid_t wtid = __atomic_load_n(&tid, __ATOMIC_ACQUIRE);
            if (!wtid || !tt_thread_tid_stopped(wtid, false)) return false;
            running = false;
            __atomic_store_n(&tid, (pid_t)0, __ATOMIC_RELEASE);
            if (drop_j && job == drop_j) {
                tt::NoStop ns;
                job = nullptr;
                RpcJobBase::drop_at_end(drop_j);
            }
            pthread_cond_broadcast(&cv);
            return true;
        }
        template <class F> bool call(F &&f)
        {
            using Fn = typename std::decay<F>::type;
            RpcJobBase::drain_retired();
            auto *j = new (std::nothrow) RpcVoidJob<Fn>(Fn(std::forward<F>(f)));
            if (!j) return false;
            tt::UnwindUndo job_undo(j, RpcJobBase::drop_at_end, /*at_end=*/true);
            bool submitted = false;
            {
                tt::SysvScopedLock l(mu);
                while (job && running && !stop_req && !tt_process_only_exiter()) {
                    if (mark_stopped_locked(nullptr)) break;
                    tt_cond_wait_look(&cv, &mu);
                }
                if (running && !stop_req && !tt_process_only_exiter()) {
                    {
                        tt::NoStop ns;
                        __atomic_add_fetch(&j->refs, 1, __ATOMIC_ACQ_REL);
                        job = j;
                    }
                    submitted = true;
                    pthread_cond_broadcast(&cv);
                }
            }
            if (!submitted) {
                finish_caller(j, job_undo);
                return false;
            }
            bool done = false, worker_dead = false;
            {
                tt::SysvScopedLock jl(j->mu);
                while (!j->done && !tt_process_only_exiter()) {
                    pid_t wtid = __atomic_load_n(&tid, __ATOMIC_ACQUIRE);
                    if (wtid && tt_thread_tid_stopped(wtid, false)) { worker_dead = true; break; }
                    tt_cond_wait_look(&j->cv, &j->mu);
                }
                done = j->done;
            }
            if (worker_dead && !done) {
                tt::SysvScopedLock l(mu);
                mark_stopped_locked(j);
            }
            finish_caller(j, job_undo);
            return done;
        }
        template <class Out, class F> bool call(F &&f, Out &out_dst)
        {
            using Fn = typename std::decay<F>::type;
            RpcJobBase::drain_retired();
            auto *j = new (std::nothrow) RpcOutJob<Fn, Out>(Fn(std::forward<F>(f)), out_dst);
            if (!j) return false;
            tt::UnwindUndo job_undo(j, RpcJobBase::drop_at_end, /*at_end=*/true);
            bool submitted = false;
            {
                tt::SysvScopedLock l(mu);
                while (job && running && !stop_req && !tt_process_only_exiter()) {
                    if (mark_stopped_locked(nullptr)) break;
                    tt_cond_wait_look(&cv, &mu);
                }
                if (running && !stop_req && !tt_process_only_exiter()) {
                    {
                        tt::NoStop ns;
                        __atomic_add_fetch(&j->refs, 1, __ATOMIC_ACQ_REL);
                        job = j;
                    }
                    submitted = true;
                    pthread_cond_broadcast(&cv);
                }
            }
            if (!submitted) {
                finish_caller(j, job_undo);
                return false;
            }
            bool done = false, worker_dead = false;
            {
                tt::SysvScopedLock jl(j->mu);
                while (!j->done && !tt_process_only_exiter()) {
                    pid_t wtid = __atomic_load_n(&tid, __ATOMIC_ACQUIRE);
                    if (wtid && tt_thread_tid_stopped(wtid, false)) { worker_dead = true; break; }
                    tt_cond_wait_look(&j->cv, &j->mu);
                }
                done = j->done;
            }
            if (worker_dead && !done) {
                tt::SysvScopedLock l(mu);
                mark_stopped_locked(j);
            }
            if (done) out_dst = j->out;
            finish_caller(j, job_undo);
            return done;
        }
        void stop()
        {
            tt::SysvScopedLock l(mu);
            if (!running) return;
            stop_req = true;
            pthread_cond_broadcast(&cv);
            while (running && !tt_process_only_exiter()) {
                if (mark_stopped_locked(nullptr)) break;
                tt_cond_wait_look(&cv, &mu);
            }
        }
    };

    LONG refs = 1;
    AsyncState *next_retired = nullptr;
    static void retire_state(AsyncState *s);
    static void drain_retired_states();
    static void unref_at_end(void *p)
    {
        auto *s = static_cast<AsyncState *>(p);
        if (!s) return;
        if (__atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0)
            retire_state(s);
    }
    static void retire_self_at_end(void *p)
    {
        auto *s = static_cast<AsyncState *>(p);
        if (!s || !tt_unwind_ending) return;
        retire_state(s);
    }
    WmCore core;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* below: never held while core.lock is taken */
    pthread_cond_t cond;
    std::deque<Op> ops;
    IWMReaderCallback_ *cb = nullptr;
    IWMReaderCallbackAdvanced_ *cba = nullptr;
    void *open_ctx = nullptr;                /* Open's context (for WMT_OPENED) */
    void *ctx = nullptr;                     /* Start's context (for WMT_STARTED/STOPPED/CLOSED/samples) */
    bool opening = false;                    /* Open is in progress */
    bool thread = false;                     /* a delivery thread runs for this open */
    pid_t thread_tid = 0;                    /* OS TID of the delivery thread */
    uint64_t run_id = 0;                     /* monotonic non-zero token for this open (prevents tl_thr_run_id ABA) */
    bool closing = false;                    /* Close was called; the thread is ending */
    bool close_pending = false;              /* OOM fallback when OP_CLOSE cannot be queued */
    bool running = false, paused = false, eof = false;
    double clock_base = 0, paused_at = 0;    /* the real clock (seconds) at the start position */
    LONGLONG start_pos = 0;
    float rate = 1;
    bool user_clock = false, ontime_due = false;
    LONGLONG user_time = -1;                 /* DeliverTime's limit (-1: none yet) */
    RawSample pending;                       /* read, waiting for its time */
    RpcWorker io_worker;                     /* dedicated input/demux/allocator thread */
    std::vector<RpcWorker *> out_workers;    /* per-output dedicated delivery threads */
    std::string open_url;                    /* URL passed to Open() */
    std::string open_path;                   /* host path for local SaveFileAs */

    AsyncState()
    {
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_cond_init(&cond, &a);
        pthread_condattr_destroy(&a);
        core.async = true;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *s = static_cast<AsyncState *>(p);
        if (!s) return;
        if (tt_unwind_ending) return;
        s->stop_out_workers();
        s->io_worker.stop();
        if (s->pending.smp || s->cb || s->cba || s->core.has_com_refs()) {
            tt::UnwindUndo retry(s, destroy);
            tt::UnwindUndo end_retire(s, retire_self_at_end, /*at_end=*/true);
            if (s->pending.smp) {
                auto *smp = s->pending.smp;
                s->pending = RawSample();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(smp);
            }
            if (s->cb) {
                auto *c = s->cb;
                s->cb = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(c);
            }
            if (s->cba) {
                auto *ca = s->cba;
                s->cba = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(ca);
            }
            s->core.drain_com_refs();
            {
                tt::NoStop ns;
                end_retire.held(nullptr);
                end_retire.end();
                retry.end();
            }
        }
        delete s;
    }
    ~AsyncState()
    {
        pthread_cond_destroy(&cond);
        pthread_mutex_destroy(&lock);
    }
    void stop_out_workers()
    {
        for (RpcWorker *w : out_workers) {
            if (w) { w->stop(); delete w; }
        }
        out_workers.clear();
    }
    RpcWorker *get_out_worker(DWORD out_num)
    {
        if (out_num >= 127) return nullptr;
        if (out_num >= out_workers.size()) out_workers.resize(out_num + 1, nullptr);
        if (!out_workers[out_num]) {
            RpcWorker *w = new (std::nothrow) RpcWorker();
            if (!w || !w->start(this)) { delete w; return nullptr; }
            out_workers[out_num] = w;
        }
        return out_workers[out_num];
    }
    void ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unref() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) destroy(this); }
    void drop_pending()
    {
        auto *smp = pending.smp;
        pending = RawSample();
        if (smp) tt::com_release_safe(smp);
    }

    static HRESULT alloc(void *p, const OutFmt &f, const RawSample &, DWORD size, INSSBuffer_ **out)
    {
        AsyncState *st = (AsyncState *)p;
        if (!st->cba) return E_UNEXPECTED_;
        tt::AppCall app;
        if (f.compressed) return st->cba->AllocateForStream(f.number, size, out, nullptr);
        return st->cba->AllocateForOutput(f.out_num, size, out, nullptr);
    }
    void status(int st, void *c)
    {
        DWORD zero = 0;
        if (cb) { tt::AppCall app; cb->OnStatus(st, S_OK, T_DWORD, (BYTE *)&zero, c); }
    }
    /* runs one operation (lock not held); false: the thread ends */
    bool handle(const Op &op)
    {
        switch (op.type) {
        case OP_OPENED: status(WMT_OPENED, open_ctx); break;
        case OP_START: {
            /* WM_START_CURRENTPOSITION goes on where playback stopped: the clock starts at that position
             * and the sample already read (pending) is kept */
            bool here = op.pos == (LONGLONG)WM_START_CURRENTPOSITION;
            if (!here) drop_pending();
            auto do_seek = [self = this, here, pos = op.pos, dur = op.dur]() {
                if (!here) {
                    self->core.seek(pos, dur);
                    self->start_pos = pos;
                } else {
                    tt::UnwindLock c(self->core.lock);
                    self->start_pos = self->pending.smp ? std::min(self->pending.ts, self->core.position()) : self->core.position();
                    self->core.range_end = dur && dur <= INT64_MAX - self->start_pos ? self->start_pos + dur : -1;
                    if (self->pending.smp && self->core.range_end >= 0 && self->pending.ts >= self->core.range_end) {
                        self->pending.s->eos = true;
                        self->drop_pending();
                    }
                }
            };
            if (!io_worker.call(do_seek)) do_seek();
            {
                tt::SysvScopedLock l(lock);
                ctx = op.ctx; rate = op.rate; running = true; paused = false; eof = false;
                clock_base = now_seconds(); user_time = -1; ontime_due = false;
            }
            status(WMT_STARTED, op.ctx);
            break;
        }
        case OP_STOP:   /* the pending sample stays for Start(WM_START_CURRENTPOSITION) */
            { tt::SysvScopedLock l(lock); running = false; paused = false; }
            status(WMT_STOPPED, ctx);
            break;
        case OP_PAUSE: {
            bool was;
            { tt::SysvScopedLock l(lock); was = running && !paused; if (was) { paused = true; paused_at = now_seconds(); } }
            if (was) status(WMT_STOPPED, ctx);
            break;
        }
        case OP_RESUME: {
            bool was;
            { tt::SysvScopedLock l(lock); was = running && paused; if (was) { paused = false; clock_base += now_seconds() - paused_at; } }
            if (was) status(WMT_STARTED, ctx);
            break;
        }
        case OP_DELIVER: { tt::SysvScopedLock l(lock); user_time = op.pos; ontime_due = true; break; }
        case OP_CLOSE:
            drop_pending();
            status(WMT_CLOSED, ctx);
            return false;
        }
        return true;
    }
    /* delivers a due sample (no lock held: the application's allocator and callbacks may call the reader
     * from any thread, as on Windows) */
    void deliver(RawSample &r)
    {
        tt::CallRefs refs;
        IMFSample_ *smp = r.smp;
        if (smp) refs.hold(smp);
        INSSBuffer_ *b = nullptr;
        OutFmt f;
        bool app, stale, dedicated;
        {
            tt::UnwindLock c(core.lock);
            const WmStream &s = *r.s;
            f = WmCore::out_fmt(s);
            stale = r.gen != s.gen;   /* read before SetOutputProps/SetReceiveStreamSamples: dropped */
            app = cba && (f.compressed ? s.cb_alloc_stream : s.cb_alloc_output);
            dedicated = s.settings[SETTING_DEDICATED] != 0;
        }
        HRESULT hr = E_FAIL;
        if (!stale && (!f.compressed || cba)) {
            struct AllocOut { HRESULT hr = E_FAIL; INSSBuffer_ *b = nullptr; };
            Allocator a{ alloc, this };
            auto do_alloc = [r, f, app, a](AllocOut &out) {
                RawSample rs = r;
                Allocator al = a;
                out.hr = WmCore::make_buffer(rs, f, app ? &al : nullptr, &out.b);
            };
            AllocOut aout;
            if (!app || !io_worker.call(do_alloc, aout)) do_alloc(aout);
            hr = aout.hr;
            b = aout.b;
        }
        if (hr >= 0 && b) {
            refs.hold(b, [](void *p) { tt::com_release_safe(static_cast<INSSBuffer_ *>(p)); });
            QWORD dur = (QWORD)std::max<LONGLONG>(r.dur, 0);
            auto do_cb = [f, ts = (QWORD)r.ts, dur, flags = r.flags, b, cb = this->cb, cba = this->cba, ctx = this->ctx]() {
                tt::AppCall ac;
                if (f.compressed) { if (cba) cba->OnStreamSample(f.number, ts, dur, flags, b, ctx); }
                else if (cb) cb->OnSample(f.out_num, ts, dur, flags, b, ctx);
            };
            RpcWorker *ow = dedicated ? get_out_worker(f.out_num) : nullptr;
            if (!ow || !ow->call(do_cb)) do_cb();
        }
        r = RawSample();
    }
    void run()
    {
        enum Action { ACT_NONE, ACT_OP, ACT_READ, ACT_DELIVER, ACT_ONTIME, ACT_BREAK };
        for (;;) {
            Action act = ACT_NONE;
            Op op{};
            RawSample to_deliver;
            LONGLONG ontime_t = 0;
            void *ontime_ctx = nullptr;
            {
                tt::SysvScopedLock l(lock);
                if (!ops.empty()) {
                    op = ops.front();
                    ops.pop_front();
                    act = ACT_OP;
                } else if (close_pending) {
                    close_pending = false;
                    op = { OP_CLOSE };
                    act = ACT_OP;
                } else if (running && !paused && !eof) {
                    if (!pending.smp) {
                        act = ACT_READ;
                    } else {
                        /* due at its presentation time on the real clock, or within DeliverTime's limit */
                        double wait = 0;
                        bool due;
                        if (user_clock) due = pending.ts <= user_time;
                        else {
                            double at = (double)(pending.ts - start_pos) / 1e7 / rate;
                            wait = at - (now_seconds() - clock_base);
                            due = wait <= 0;
                        }
                        if (due) {
                            to_deliver = pending;
                            pending = RawSample();
                            act = ACT_DELIVER;
                        } else if (user_clock) {
                            if (ontime_due && user_time >= 0) {
                                ontime_due = false;
                                ontime_t = user_time;
                                ontime_ctx = ctx;
                                act = ACT_ONTIME;
                            } else if (tt_process_only_exiter()) {
                                act = ACT_BREAK;
                            } else {
                                tt_cond_wait_look(&cond, &lock);
                            }
                        } else {
                            struct timespec ts;
                            clock_gettime(CLOCK_MONOTONIC, &ts);
                            double clamped = std::min(wait, 1.0);
                            int64_t add_ns = clamped > 0.0 ? (int64_t)(clamped * 1e9) : 0;
                            int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec + add_ns;
                            tt_cond_wait_look(&cond, &lock, deadline_ns);
                        }
                    }
                } else if (running && eof && user_clock && ontime_due && user_time >= 0) {
                    ontime_due = false;
                    ontime_t = user_time;
                    ontime_ctx = ctx;
                    act = ACT_ONTIME;
                } else if (tt_process_only_exiter()) {
                    act = ACT_BREAK;
                } else {
                    tt_cond_wait_look(&cond, &lock);
                }
            }
            if (act == ACT_BREAK) break;
            if (act == ACT_OP) {
                if (!handle(op)) break;
            } else if (act == ACT_READ) {
                struct ReadOut { RawSample r; HRESULT hr = E_FAIL; };
                auto do_read = [self = this](ReadOut &out) {
                    out.hr = self->core.read(0, &out.r);
                };
                ReadOut rout;
                if (!io_worker.call(do_read, rout)) do_read(rout);
                RawSample r = rout.r;
                HRESULT hr = rout.hr;
                if (hr < 0) {
                    status(WMT_END_OF_STREAMING, ctx);
                    status(WMT_EOF, ctx);
                    tt::SysvScopedLock l(lock);
                    eof = true;
                } else {
                    tt::SysvScopedLock l(lock);
                    pending = r;
                }
            } else if (act == ACT_DELIVER) {
                deliver(to_deliver);
            } else if (act == ACT_ONTIME) {
                if (cba) { tt::AppCall app; cba->OnTime((QWORD)ontime_t, ontime_ctx); }
            }
        }
        /* closed: stop helper threads and close core before releasing callbacks */
        stop_out_workers();
        auto do_close = [self = this]() { self->core.close_off_lock(); };
        if (!io_worker.call(do_close)) do_close();
        io_worker.stop();
        drop_pending();
        IWMReaderCallback_ *c1 = nullptr;
        IWMReaderCallbackAdvanced_ *c2 = nullptr;
        {
            tt::SysvScopedLock l(lock);
            c1 = cb; c2 = cba;
            cba = nullptr; cb = nullptr;
        }
        {
            tt::CallRefs cbrels;
            if (c1) cbrels.hold(c1, [](void *p) { tt::com_release_safe(static_cast<IWMReaderCallback_ *>(p)); });
            if (c2) cbrels.hold(c2, [](void *p) { tt::com_release_safe(static_cast<IWMReaderCallbackAdvanced_ *>(p)); });
            if (c2) cbrels.undo(c2);
            if (c1) cbrels.undo(c1);
        }
    }
    static void thread_end_host(void *p)
    {
        AsyncState *s = (AsyncState *)p;
        if (!s) return;
        bool last = false;
        {
            tt::PlainLock l(s->lock);
            uint64_t rid = __atomic_exchange_n(&s->run_id, (uint64_t)0, __ATOMIC_ACQ_REL);
            s->thread = s->closing = false;
            s->thread_tid = 0;
            if (rid && tl_thr_run_id == rid) tl_thr_run_id = 0;
            last = (__atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0);
            pthread_cond_broadcast(&s->cond);
        }
        if (last) retire_state(s);
    }
    static void thread_unwind_guest(void *p)
    {
        AsyncState *s = (AsyncState *)p;
        if (!s || tt_unwind_ending) return;
        tt::UnwindUndo retry(s, thread_unwind_guest, /*at_end=*/false);
        tl_state.set(nullptr);
        uint64_t rid = __atomic_load_n(&s->run_id, __ATOMIC_ACQUIRE);
        if (rid && tl_thr_run_id == rid) tl_thr_run_id = 0;
        s->stop_out_workers();
        {
            auto do_close = [s]() { s->core.close_off_lock(); };
            if (!s->io_worker.call(do_close)) do_close();
        }
        s->io_worker.stop();
        s->drop_pending();
        for (;;) {
            IWMReaderCallback_ *c1 = nullptr;
            IWMReaderCallbackAdvanced_ *c2 = nullptr;
            {
                tt::SysvScopedLock l(s->lock);
                if (s->cb) { c1 = s->cb; s->cb = nullptr; }
                else if (s->cba) { c2 = s->cba; s->cba = nullptr; }
            }
            if (c1) tt::com_release_safe(c1);
            else if (c2) tt::com_release_safe(c2);
            else break;
        }
        retry.end();
    }
    static void thread_main(void *p)
    {
        AsyncState *s = (AsyncState *)p;
        uint64_t rid = __atomic_load_n(&s->run_id, __ATOMIC_ACQUIRE);
        tt::UnwindUndo host_guard(s, thread_end_host, /*at_end=*/true);
        tt::UnwindUndo guest_guard(s, thread_unwind_guest, /*at_end=*/false);
        tl_state.set(s);
        tl_thr_run_id = rid;
        {
            tt::SysvScopedLock l(s->lock);
            s->thread_tid = tt_current()->tid;
        }
        s->run();
        bool last = false;
        {
            tt::SysvScopedLock l(s->lock);
            tt::NoStop ns;
            tl_state.set(nullptr);
            if (rid && tl_thr_run_id == rid) tl_thr_run_id = 0;
            guest_guard.end();
            host_guard.end();
            s->thread = s->closing = false;
            s->thread_tid = 0;
            __atomic_store_n(&s->run_id, (uint64_t)0, __ATOMIC_RELEASE);
            last = (__atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0);
            pthread_cond_broadcast(&s->cond);
        }
        if (last) delete s;
    }
    static uint64_t alloc_run_id()
    {
        static uint64_t seq = 0;
        for (;;) {
            uint64_t id = __atomic_add_fetch(&seq, 1u, __ATOMIC_RELAXED);
            if (id) return id;
        }
    }
    static bool is_self(const AsyncState *s)
    {
        uint64_t rid = __atomic_load_n(&s->run_id, __ATOMIC_ACQUIRE);
        return tl_state.get() == s || (rid && tl_thr_run_id == rid) || (s->thread_tid && s->thread_tid == tt_current()->tid);
    }
    static tt::FiberVal<AsyncState *> tl_state;   /* the delivery fiber's reader (calls from callbacks) */
    static __thread uint64_t tl_thr_run_id;       /* OS-thread monotonic run token for same-thread cross-fiber calls */
};
tt::FiberVal<AsyncState *> AsyncState::tl_state;
__thread uint64_t AsyncState::tl_thr_run_id;
/* Drained strictly at unlocked wmvcore entry points (never inside TT_RETIRE_DRAIN_HOOK:
 * AsyncState::destroy joins worker threads and invokes guest COM Release). */
static AsyncState *g_retired_wmv_states = nullptr;
static void wmv_repush_retired_states(void *p)
{
    auto *list = static_cast<AsyncState *>(p);
    if (!list) return;
    AsyncState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    AsyncState *head = __atomic_load_n(&g_retired_wmv_states, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_wmv_states, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
void AsyncState::retire_state(AsyncState *s)
{
    AsyncState *head = __atomic_load_n(&g_retired_wmv_states, __ATOMIC_RELAXED);
    do { s->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_wmv_states, &head, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
void AsyncState::drain_retired_states()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_wmv_states, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush(nullptr, wmv_repush_retired_states, /*at_end=*/true);
    AsyncState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_wmv_states, (AsyncState *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        AsyncState *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        AsyncState::destroy(cur);
    }
    repush.end();
}
static AsyncState::RpcJobBase *g_retired_wmv_rpc_jobs = nullptr;
static void wmv_drain_retired_rpc_jobs() { AsyncState::RpcJobBase::drain_retired(); }
TT_RETIRE_DRAIN_HOOK(g_wmv_rpc_job_drain_hook, wmv_drain_retired_rpc_jobs)
void AsyncState::RpcJobBase::retire(RpcJobBase *j)
{
    RpcJobBase *head = __atomic_load_n(&g_retired_wmv_rpc_jobs, __ATOMIC_RELAXED);
    do { j->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_wmv_rpc_jobs, &head, j, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_wmv_rpc_job_drain_hook);
}
static void wmv_repush_retired_rpc_jobs(void *p)
{
    auto *rem = static_cast<AsyncState::RpcJobBase *>(p);
    if (!rem) return;
    AsyncState::RpcJobBase *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    AsyncState::RpcJobBase *head = __atomic_load_n(&g_retired_wmv_rpc_jobs, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_wmv_rpc_jobs, &head, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_wmv_rpc_job_drain_hook);
}
void AsyncState::RpcJobBase::drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_wmv_rpc_jobs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_wmv_rpc_job_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, wmv_repush_retired_rpc_jobs, /*at_end=*/true);
    RpcJobBase *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_wmv_rpc_jobs, (RpcJobBase *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        RpcJobBase *next = nullptr;
        {
            tt::NoStop ns;
            next = list->next_retired;
            repush.held(next);
            list->next_retired = nullptr;
        }
        list->destroy(list);
        list = next;
    }
    repush.end();
}

class AsyncReader final : public tt::Com<AsyncReader, IWMReader_> {
    LONG own_refs_ = 1;
    AsyncState *st_;
    class Advanced final : public TearOff<IWMReaderAdvanced6_> {
        AsyncState *s_;
        BOOL manual_ = 0, sel_callbacks_ = 0, log_ = 0;
        int mode_ = 0;
    public:
        Advanced(tt::IUnknown *o, AsyncState *s) : TearOff(o), s_(s) {}
        HRESULT WINAPI SetUserProvidedClock(BOOL user) override
        {
            tt::ScopedLock l(s_->lock);
            s_->user_clock = !!user;
            pthread_cond_broadcast(&s_->cond);
            return S_OK;
        }
        HRESULT WINAPI GetUserProvidedClock(BOOL *user) override
        {
            if (!user) return E_INVALIDARG;
            if (!tt_mem_writable(user, sizeof(*user))) return E_POINTER;
            return tt::com_poke_u32_ms((uint32_t *)user, (uint32_t)tt::locked_copy(s_->lock, s_->user_clock)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI DeliverTime(QWORD t) override
        {
            tt::SysvScopedLock l(s_->lock);
            if (!s_->user_clock || !s_->thread || s_->closing) return E_UNEXPECTED_;
            if ((LONGLONG)t < 0) t = (QWORD)INT64_MAX;
            else if (t <= (QWORD)INT64_MAX - 9999) t = ((t + 9999) / 10000) * 10000;
            Op op{ OP_DELIVER };
            op.pos = (LONGLONG)t;
            if (!tt::try_deque_push_ok(s_->ops)) return E_OUTOFMEMORY;
            s_->ops.push_back(op);
            pthread_cond_broadcast(&s_->cond);
            return S_OK;
        }
        HRESULT WINAPI SetManualStreamSelection(BOOL m) override { manual_ = m; return S_OK; }
        HRESULT WINAPI GetManualStreamSelection(BOOL *m) override { if (!m) return E_INVALIDARG; return tt::com_poke_u32_ms((uint32_t *)m, (uint32_t)manual_) ? S_OK : E_POINTER; }
        HRESULT WINAPI SetStreamsSelected(WORD count, WORD *nums, int *sels) override { return ReaderCommon::set_selected(s_->core, count, nums, sels); }
        HRESULT WINAPI GetStreamSelected(WORD n, int *sel) override { return ReaderCommon::get_selected(s_->core, n, sel); }
        HRESULT WINAPI SetReceiveSelectionCallbacks(BOOL g) override { sel_callbacks_ = g; return S_OK; }
        HRESULT WINAPI GetReceiveSelectionCallbacks(BOOL *g) override { if (!g) return E_INVALIDARG; return tt::com_poke_u32_ms((uint32_t *)g, (uint32_t)sel_callbacks_) ? S_OK : E_POINTER; }
        HRESULT WINAPI SetReceiveStreamSamples(WORD n, BOOL r) override { return ReaderCommon::set_compressed(s_->core, n, r); }
        HRESULT WINAPI GetReceiveStreamSamples(WORD n, BOOL *r) override { return ReaderCommon::get_compressed(s_->core, n, r); }
        HRESULT WINAPI SetAllocateForOutput(DWORD o, BOOL a) override
        {
            bool busy = false;
            { tt::SysvScopedLock sl(s_->lock); busy = s_->running && !s_->eof; }
            if (busy) return E_UNEXPECTED_;
            tt::UnwindLock l(s_->core.lock);
            WmStream *s = s_->core.by_output(o);
            if (!s) return E_INVALIDARG;
            s->cb_alloc_output = !!a;
            return S_OK;
        }
        HRESULT WINAPI GetAllocateForOutput(DWORD o, BOOL *a) override
        {
            if (!a) return E_INVALIDARG;
            if (!tt_mem_writable(a, sizeof(*a))) return E_POINTER;
            BOOL v = FALSE;
            {
                tt::UnwindLock l(s_->core.lock);
                WmStream *s = s_->core.by_output(o);
                if (!s) return E_INVALIDARG;
                v = s->cb_alloc_output;
            }
            return tt::com_poke_u32_ms((uint32_t *)a, (uint32_t)v) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI SetAllocateForStream(WORD n, BOOL a) override
        {
            bool busy = false;
            { tt::ScopedLock sl(s_->lock); busy = s_->running && !s_->eof; }
            if (busy) return E_UNEXPECTED_;
            tt::UnwindLock l(s_->core.lock);
            WmStream *s = s_->core.by_number(n);
            if (!s) return E_INVALIDARG;
            s->cb_alloc_stream = !!a;
            return S_OK;
        }
        HRESULT WINAPI GetAllocateForStream(WORD n, BOOL *a) override
        {
            if (!a) return E_INVALIDARG;
            if (!tt_mem_writable(a, sizeof(*a))) return E_POINTER;
            BOOL v = FALSE;
            {
                tt::UnwindLock l(s_->core.lock);
                WmStream *s = s_->core.by_number(n);
                if (!s) return E_INVALIDARG;
                v = s->cb_alloc_stream;
            }
            return tt::com_poke_u32_ms((uint32_t *)a, (uint32_t)v) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetStatistics(void *p) override
        {
            /* WM_READER_STATISTICS: cbSize, bandwidth, packets received/recovered/lost, quality */
            struct Stats { DWORD cbSize, dwBandwidth, cPacketsReceived, cPacketsRecovered, cPacketsLost; WORD wQuality; };
            if (!p) return E_INVALIDARG;
            DWORD cb = 0;
            if (!tt_peek_copy(&cb, p, sizeof(cb))) return E_POINTER;
            if (cb != sizeof(Stats)) return E_INVALIDARG;
            Stats out{ sizeof(Stats), 0, 0, 0, 0, 100 };
            return tt_poke_copy(p, &out, sizeof(out)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI SetClientInfo(void *) override { return S_OK; }
        HRESULT WINAPI GetMaxOutputSampleSize(DWORD o, DWORD *max) override { return ReaderCommon::max_output(s_->core, o, max); }
        HRESULT WINAPI GetMaxStreamSampleSize(WORD n, DWORD *max) override { return ReaderCommon::max_stream(s_->core, n, max); }
        HRESULT WINAPI NotifyLateDelivery(QWORD) override { return S_OK; }
        HRESULT WINAPI SetPlayMode(int m) override { if (m < 0 || m > 3) return E_INVALIDARG; mode_ = m; return S_OK; }
        HRESULT WINAPI GetPlayMode(int *m) override { if (!m) return E_INVALIDARG; return tt::com_poke_u32_ms((uint32_t *)m, (uint32_t)mode_) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetBufferProgress(DWORD *pct, QWORD *buffering) override
        {
            if (!pct || !buffering) return E_INVALIDARG;
            if (!tt_mem_writable(pct, sizeof(*pct)) || !tt_mem_writable(buffering, sizeof(*buffering))) return E_POINTER;
            if (!tt::com_poke_u32_ms(pct, 100u) || !tt_poke_zero(buffering, sizeof(*buffering))) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI GetDownloadProgress(DWORD *pct, QWORD *bytes, QWORD *dl) override
        {
            if (!pct || !bytes || !dl) return E_INVALIDARG;
            if (!tt_mem_writable(pct, sizeof(*pct)) || !tt_mem_writable(bytes, sizeof(*bytes)) ||
                !tt_mem_writable(dl, sizeof(*dl)))
                return E_POINTER;
            if (!tt::com_poke_u32_ms(pct, 100u) || !tt_poke_zero(bytes, sizeof(*bytes)) ||
                !tt_poke_zero(dl, sizeof(*dl)))
                return E_POINTER;
            return S_OK;
        }
        DWORD save_pct_ = 0;
        HRESULT WINAPI GetSaveAsProgress(DWORD *pct) override
        {
            if (!pct) return E_INVALIDARG;
            return tt::com_poke_u32_ms(pct, __atomic_load_n(&save_pct_, __ATOMIC_ACQUIRE)) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI SaveFileAs(const WCHAR *path) override
        {
            if (!path) return E_INVALIDARG;
            std::u16string pw;
            bool oom = false;
            if (!tt_peek_guest_wstr(path, pw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (pw.empty()) return E_INVALIDARG;
            std::string src_path;
            {
                tt::SysvScopedLock l(s_->lock);
                if (!s_->thread || s_->closing) return NS_E_INVALID_REQUEST;
                if (!tt::try_str_reserve(src_path, s_->open_path.size())) return E_OUTOFMEMORY;
                src_path.assign(s_->open_path);
            }
            if (src_path.empty()) return NS_E_INVALID_REQUEST;
            char *dst_path = tt_mf_unix_url((const WCHAR *)pw.c_str());
            if (!dst_path) return E_INVALIDARG;
            struct stat in_st{}, dst_st{};
            int in_fd = tt_open_regular_ro(src_path.c_str(), &in_st);
            if (in_fd < 0) { free(dst_path); return (HRESULT)0x80070002; }
            if (stat(dst_path, &dst_st) == 0 &&
                in_st.st_dev == dst_st.st_dev && in_st.st_ino == dst_st.st_ino) {
                free(dst_path);
                ::close(in_fd);
                __atomic_store_n(&save_pct_, 100u, __ATOMIC_RELEASE);
                return S_OK;
            }
            if (DWORD e = tt_save_share_check(dst_path)) { free(dst_path); ::close(in_fd); return (HRESULT)(0x80070000u | e); }   /* (inferred) */
            int out_fd = wmv_open_regular_out(dst_path, O_WRONLY | O_CREAT, 0644);
            free(dst_path);
            if (out_fd < 0) { ::close(in_fd); return E_FAIL; }
            BYTE buf[2048];
            HRESULT hr = S_OK;
            /* the space first: a full disk leaves the file that is there */
            if (fstat(out_fd, &dst_st) || tt_file_grow(out_fd, (uint64_t)dst_st.st_size, (uint64_t)in_st.st_size)) {
                if (tt_ftruncate_eintr(out_fd, dst_st.st_size) != 0) {}
                hr = E_FAIL;
            }
            uint64_t total = 0;
            while (hr >= 0) {
                ssize_t r;
                do { r = ::read(in_fd, buf, sizeof buf); } while (r < 0 && errno == EINTR);
                if (r < 0) { hr = E_FAIL; break; }
                if (r == 0) break;
                size_t off = 0;
                while (off < (size_t)r) {
                    ssize_t w;
                    do { w = ::write(out_fd, buf + off, (size_t)r - off); } while (w < 0 && errno == EINTR);
                    if (w <= 0) { hr = E_FAIL; break; }
                    off += (size_t)w;
                }
                total += (uint64_t)r;
            }
            if (hr >= 0 && tt_ftruncate_eintr(out_fd, (off_t)total) != 0) hr = E_FAIL;
            if (tt_fd_close_error(out_fd) && hr >= 0) hr = E_FAIL;
            ::close(out_fd);
            ::close(in_fd);
            if (hr >= 0) __atomic_store_n(&save_pct_, 100u, __ATOMIC_RELEASE);
            return hr;
        }
        HRESULT WINAPI GetProtocolName(WCHAR *name, DWORD *len) override { return copy_wstr("file", name, len); }
        HRESULT WINAPI StartAtMarker(WORD m, QWORD dur, float rate, void *ctx) override
        {
            QWORD t;
            {
                tt::UnwindLock l(s_->core.lock);
                if (!s_->core.is_open()) return NS_E_INVALID_REQUEST;
                if (m >= s_->core.markers.size()) return E_INVALIDARG;
                t = s_->core.markers[m].time;
            }
            return start(t, dur, rate, ctx);
        }
        HRESULT start(QWORD t, QWORD dur, float rate, void *ctx);
        HRESULT WINAPI GetOutputSetting(DWORD o, const WCHAR *name, int *type, BYTE *value, WORD *len) override
        {
            return s_->core.get_setting(o, name, type, value, len);
        }
        HRESULT WINAPI SetOutputSetting(DWORD o, const WCHAR *name, int type, const BYTE *value, WORD len) override
        {
            return s_->core.set_setting(o, name, type, value, len);
        }
        HRESULT WINAPI Preroll(QWORD, QWORD, float) override { return S_OK; }
        HRESULT WINAPI SetLogClientID(BOOL l) override { log_ = l; return S_OK; }
        HRESULT WINAPI GetLogClientID(BOOL *l) override { if (!l) return E_INVALIDARG; return tt::com_poke_u32_ms((uint32_t *)l, (uint32_t)log_) ? S_OK : E_POINTER; }
        HRESULT WINAPI StopBuffering() override { return S_OK; }
        HRESULT WINAPI OpenStream(IStream_ *stm, IWMReaderCallback_ *cb, void *ctx) override;
        /* IWMReaderAdvanced3..6 */
        HRESULT WINAPI StopNetStreaming() override
        {
            tt::SysvScopedLock l(s_->lock);
            if (!s_->thread || s_->closing) return NS_E_INVALID_REQUEST;
            if (!tt::try_deque_push_ok(s_->ops)) return E_OUTOFMEMORY;
            s_->ops.push_back({ OP_STOP });
            pthread_cond_broadcast(&s_->cond);
            return S_OK;
        }
        HRESULT WINAPI StartAtPosition(WORD stream, void *pstart, void *pdur, int fmt, float rate, void *ctx) override
        {
            if (fmt != 0 && fmt != 1 && fmt != 4) return E_INVALIDARG;
            QWORD start_val = 0, dur_val = 0;
            if (pstart && !tt_peek_copy(&start_val, pstart, sizeof(start_val))) return E_POINTER;
            if (pdur && !tt_peek_copy(&dur_val, pdur, sizeof(dur_val))) return E_POINTER;
            if (fmt == 1 /* WMT_OFFSET_FORMAT_FRAME_NUMBERS */) {
                tt::UnwindLock l(s_->core.lock);
                if (!s_->core.is_open()) return NS_E_INVALID_REQUEST;
                WmStream *st = s_->core.by_number(stream);
                if (!st || !st->video || !start_val || st->frame_dur <= 0) return E_INVALIDARG;
                uint64_t off = 0, total_start = 0, total_dur = 0;
                uint64_t base_ts = st->start_ts > 0 ? (uint64_t)st->start_ts : 0u;
                uint64_t fdur = (uint64_t)st->frame_dur;
                if (!tt::checked_mul((uint64_t)(start_val - 1), fdur, &off) ||
                    !tt::checked_add(base_ts, off, &total_start) ||
                    total_start > (uint64_t)INT64_MAX ||
                    !tt::checked_mul((uint64_t)dur_val, fdur, &total_dur) ||
                    total_dur > (uint64_t)INT64_MAX)
                    return E_INVALIDARG;
                start_val = (QWORD)total_start;
                dur_val = (QWORD)total_dur;
            }
            return start(start_val, dur_val, rate, ctx);
        }
        HRESULT WINAPI GetLanguageCount(DWORD, WORD *c) override { if (!c) return E_POINTER; return tt_poke_zero(c, sizeof(*c)) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetLanguage(DWORD, WORD, WCHAR *, WORD *) override { return E_INVALIDARG; }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetMaxSpeedFactor(double *f) override { if (!f) return E_POINTER; double v = 1.0; return tt_poke_copy(f, &v, sizeof(v)) ? S_OK : E_POINTER; }
        HRESULT WINAPI IsUsingFastCache(BOOL *b) override { if (!b) return E_POINTER; return tt::com_poke_u32_ms((uint32_t *)b, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI AddLogParam(const WCHAR *, const WCHAR *, const WCHAR *) override { return S_OK; }
        HRESULT WINAPI SendLogParams() override { return S_OK; }
        HRESULT WINAPI CanSaveFileAs(BOOL *b) override
        {
            if (!b || !tt_mem_writable(b, sizeof(*b))) return E_POINTER;
            BOOL can = FALSE;
            {
                tt::ScopedLock l(s_->lock);
                can = (!s_->open_path.empty() && s_->thread && !s_->closing) ? TRUE : FALSE;
            }
            return tt::com_poke_u32_ms((uint32_t *)b, (uint32_t)can) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI CancelSaveFileAs() override { __atomic_store_n(&save_pct_, 0u, __ATOMIC_RELEASE); return S_OK; }
        HRESULT WINAPI GetURL(WCHAR *url, DWORD *len) override
        {
            if (!len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
            std::string u;
            {
                tt::SysvScopedLock l(s_->lock);
                if (!s_->thread || s_->closing) return NS_E_INVALID_REQUEST;
                u = s_->open_url;
            }
            return copy_wstr(u, url, len);
        }
        HRESULT WINAPI SetPlayerHook(DWORD, tt::IUnknown *) override { return E_NOTIMPL; }
        HRESULT WINAPI SetProtectStreamSamples(BYTE *, DWORD, DWORD, DWORD, BYTE *, DWORD *) override { return E_NOTIMPL; }
    } adv_{ this, st_ };
    Profile profile_{ this, &st_->core };
    HeaderInfo header_{ this, &st_->core };
    RefClockStub ref_clock_{ this };
    LangListStub lang_{ this };
    PacketSizeStub pkt_size_{ this };
    PlaylistBurnStub burn_{ this };
    TimecodeStub timecode_{ this };
    AcceleratorStub accel_{ this };
    StreamClockStub stream_clock_{ this };
    TypeNegStub type_neg_{ this, &st_->core };
    NetConfigStub net_cfg_{ this };

    static void open_end_host(void *p)
    {
        AsyncState *s = (AsyncState *)p;
        if (!s) return;
        tt::PlainLock l(s->lock);
        s->opening = false;
        __atomic_store_n(&s->run_id, (uint64_t)0, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&s->cond);
    }
    static void open_fail_host(void *p)
    {
        AsyncState *s = (AsyncState *)p;
        if (!s) return;
        tt::PlainLock l(s->lock);
        s->thread = s->closing = s->opening = false;
        s->thread_tid = 0;
        __atomic_store_n(&s->run_id, (uint64_t)0, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&s->cond);
    }
    static void open_unwind_guest(void *p)
    {
        AsyncState *s = (AsyncState *)p;
        if (!s) return;
        s->stop_out_workers();
        auto do_close = [s]() { s->core.close_off_lock(); };
        if (!s->io_worker.call(do_close)) do_close();
        s->io_worker.stop();
    }
public:
    explicit AsyncReader(AsyncState *st) : st_(st) {}
    HRESULT open(const WCHAR *url, IStream_ *stm, IWMReaderCallback_ *cb, void *ctx)
    {
        AsyncState::drain_retired_states();
        if ((!url && !stm) || !cb) return E_INVALIDARG;
        std::u16string url_w;
        std::string saved_url;
        if (url) {
            bool oom = false;
            if (!tt_peek_guest_wstr(url, url_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
            if (url_w.empty()) return E_INVALIDARG;
            if (!tt_u16_to_utf8(url_w, saved_url)) return E_OUTOFMEMORY;
        }
        if (!tt_probe_com_iface(cb, 5, true)) return E_INVALIDARG;
        if (stm && !tt_probe_com_iface(stm, 14, true)) return E_INVALIDARG;
        tt::UnwindUndo host_guard((void *)nullptr, open_end_host, /*at_end=*/true);
        tt::UnwindUndo guest_guard((void *)nullptr, open_unwind_guest, /*at_end=*/false);
        tt::CallRefs refs;
        {
            /* after a Close from a callback the thread is still ending: wait for it (not on that thread) */
            tt::SysvScopedLock l(st_->lock);
            if (st_->opening || (st_->thread && (!st_->closing || AsyncState::is_self(st_)))) return E_UNEXPECTED_;
            while (st_->thread && !tt_process_only_exiter()) {
                if (st_->thread_tid && tt_thread_tid_stopped(st_->thread_tid, false)) {
                    st_->thread = st_->closing = false;
                    st_->thread_tid = 0;
                    __atomic_store_n(&st_->run_id, (uint64_t)0, __ATOMIC_RELEASE);
                    break;
                }
                tt_cond_wait_look(&st_->cond, &st_->lock);
            }
            if (st_->opening || st_->thread) return E_UNEXPECTED_;
            st_->opening = true;
            __atomic_store_n(&st_->run_id, AsyncState::alloc_run_id(), __ATOMIC_RELEASE);
            host_guard.held(st_);
        }
        guest_guard.held(st_);
        /* stop any leftover workers and close core BEFORE extracting/releasing stale callbacks */
        st_->stop_out_workers();
        {
            auto do_close = [st = st_]() { st->core.close_off_lock(); };
            if (!st_->io_worker.call(do_close)) do_close();
        }
        st_->io_worker.stop();
        st_->drop_pending();
        IWMReaderCallback_ *stale_cb = nullptr;
        IWMReaderCallbackAdvanced_ *stale_cba = nullptr;
        {
            tt::SysvScopedLock l(st_->lock);
            stale_cb = st_->cb; st_->cb = nullptr;
            stale_cba = st_->cba; st_->cba = nullptr;
        }
        if (stale_cb) refs.hold(stale_cb, [](void *p) { tt::com_release_safe(static_cast<IWMReaderCallback_ *>(p)); });
        if (stale_cba) refs.hold(stale_cba, [](void *p) { tt::com_release_safe(static_cast<IWMReaderCallbackAdvanced_ *>(p)); });
        if (stale_cba) refs.undo(stale_cba);
        if (stale_cb) refs.undo(stale_cb);

        std::string saved_path;
        if (url) {
            char *u = tt_mf_unix_url((const WCHAR *)url_w.c_str());
            if (u) { saved_path = u; free(u); }
        }
        HRESULT hr = E_OUTOFMEMORY;
        if (st_->io_worker.start(st_)) {
            auto do_open = [st = st_, path = saved_path, stm](HRESULT &out_hr) {
                out_hr = st->core.open(path.empty() ? nullptr : path.c_str(), stm, true);
            };
            if (!st_->io_worker.call(do_open, hr)) do_open(hr);
        }
        if (hr < 0) {
            {
                auto do_close = [st = st_]() { st->core.close_off_lock(); };
                if (!st_->io_worker.call(do_close)) do_close();
            }
            guest_guard.end();
            st_->io_worker.stop();
            tt::SysvScopedLock l(st_->lock);
            host_guard.end();
            st_->opening = false;
            __atomic_store_n(&st_->run_id, (uint64_t)0, __ATOMIC_RELEASE);
            pthread_cond_broadcast(&st_->cond);
            return hr;
        }
        IWMReaderCallbackAdvanced_ *cba = nullptr;
        if (wmv_qi(cb, IID_IWMReaderCallbackAdvanced, (void **)&cba) < 0) cba = nullptr;
        if (cba) {
            if (!tt_probe_com_iface(cba, 9, true)) {
                tt::com_release_safe(cba);
                cba = nullptr;
            } else {
                refs.hold(cba, [](void *p) { tt::com_release_safe(static_cast<IWMReaderCallbackAdvanced_ *>(p)); });
            }
        }
        { tt::AppCall app; cb->AddRef(); }
        refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IWMReaderCallback_ *>(p)); });
        tt::UnwindUndo fail_host((void *)nullptr, open_fail_host, /*at_end=*/true);
        bool op_ok = false;
        {
            tt::SysvScopedLock l(st_->lock);
            op_ok = tt::try_deque_push_ok(st_->ops);
            if (op_ok) {
                guest_guard.end();
                fail_host.held(st_);
                host_guard.end();
                refs.give(cb);
                if (cba) refs.give(cba);
                st_->cb = cb; st_->cba = cba; st_->open_ctx = ctx; st_->ctx = nullptr;
                st_->open_url = std::move(saved_url);
                st_->open_path = std::move(saved_path);
                st_->running = st_->paused = st_->eof = st_->close_pending = false;
                st_->user_time = -1; st_->ontime_due = false;
                st_->ops.clear();
                st_->ops.push_back({ OP_OPENED });
                st_->thread = true;
                st_->thread_tid = 0;
                st_->opening = false;
                pthread_cond_broadcast(&st_->cond);
            }
        }
        if (!op_ok) {
            if (cba) refs.undo(cba);
            if (cb) refs.undo(cb);
            auto do_close = [st = st_]() { st->core.close_off_lock(); };
            if (!st_->io_worker.call(do_close)) do_close();
            guest_guard.end();
            st_->io_worker.stop();
            tt::SysvScopedLock l(st_->lock);
            host_guard.end();
            st_->opening = false;
            __atomic_store_n(&st_->run_id, (uint64_t)0, __ATOMIC_RELEASE);
            pthread_cond_broadcast(&st_->cond);
            return E_OUTOFMEMORY;
        }
        bool started = false;
        {
            tt::NoStop ns;
            st_->ref();
            started = tt_mf_thread(AsyncState::thread_main, st_);
            if (started) fail_host.end();
            else st_->unref();
        }
        if (!started) {
            tt::UnwindUndo fail_guest(st_, open_unwind_guest, /*at_end=*/false);
            {
                tt::SysvScopedLock l(st_->lock);
                st_->opening = true; st_->cb = nullptr; st_->cba = nullptr;
            }
            if (cb) refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IWMReaderCallback_ *>(p)); });
            if (cba) refs.hold(cba, [](void *p) { tt::com_release_safe(static_cast<IWMReaderCallbackAdvanced_ *>(p)); });
            if (cba) refs.undo(cba);
            if (cb) refs.undo(cb);
            fail_guest.end();
            auto do_close = [st = st_]() { st->core.close_off_lock(); };
            if (!st_->io_worker.call(do_close)) do_close();
            st_->io_worker.stop();
            {
                tt::SysvScopedLock l(st_->lock);
                fail_host.end();
                st_->thread = st_->closing = st_->opening = false;
                st_->thread_tid = 0;
                __atomic_store_n(&st_->run_id, (uint64_t)0, __ATOMIC_RELEASE);
                pthread_cond_broadcast(&st_->cond);
            }
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT start(QWORD t, QWORD dur, float rate, void *ctx)
    {
        AsyncState::drain_retired_states();
        if (!(rate > 0)) return E_INVALIDARG;
        if ((LONGLONG)t < 0 && t != WM_START_CURRENTPOSITION) return E_INVALIDARG;
        if ((LONGLONG)dur < 0) dur = 0;   /* past any end: to the end */
        tt::SysvScopedLock l(st_->lock);
        if (!st_->thread || st_->closing) return NS_E_INVALID_REQUEST;
        Op op{ OP_START };
        op.pos = (LONGLONG)t; op.dur = (LONGLONG)dur; op.rate = rate; op.ctx = ctx;
        if (!tt::try_deque_push_ok(st_->ops)) return E_OUTOFMEMORY;
        st_->ops.push_back(op);
        pthread_cond_broadcast(&st_->cond);
        return S_OK;
    }
    /* stops the delivery thread: waits for WMT_CLOSED unless called from the thread itself */
    HRESULT close()
    {
        AsyncState::drain_retired_states();
        AsyncState *st = st_;   /* the program may release this reader in WMT_CLOSED */
        tt::UnwindUndo st_undo(nullptr, AsyncState::unref_at_end, /*at_end=*/true);
        {
            tt::NoStop ns;
            st->ref();
            st_undo.held(st);
        }
        bool again;
        {
            tt::SysvScopedLock l(st->lock);
            again = st->closing || !st->thread;
            if (st->thread && !again) {
                st->closing = true;
                if (tt::try_deque_push_ok(st->ops)) st->ops.push_back({ OP_CLOSE });
                else st->close_pending = true;
                pthread_cond_broadcast(&st->cond);
            }
            if (!AsyncState::is_self(st)) {
                while (st->thread && !tt_process_only_exiter()) {
                    if (st->thread_tid && tt_thread_tid_stopped(st->thread_tid, false)) {
                        st->thread = st->closing = false;
                        st->thread_tid = 0;
                        __atomic_store_n(&st->run_id, (uint64_t)0, __ATOMIC_RELEASE);
                        break;
                    }
                    tt_cond_wait_look(&st->cond, &st->lock);
                }
            }
        }
        bool last = false;
        {
            tt::NoStop ns;
            st_undo.held(nullptr);
            st_undo.end();
            last = (__atomic_sub_fetch(&st->refs, 1, __ATOMIC_ACQ_REL) == 0);
        }
        if (last) AsyncState::destroy(st);
        return again ? NS_E_INVALID_REQUEST : S_OK;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *r = static_cast<AsyncReader *>(p);
        if (!r) return;
        if (!tt_unwind_ending && r->profile_.has_com_refs()) {
            tt::UnwindUndo retry(r, destroy);
            r->profile_.drain_com_refs();
            retry.end();
        }
        if (!tt_unwind_ending && r->st_) {
            tt::UnwindUndo retry(r, destroy);
            r->close();
            AsyncState *st = r->st_;
            r->st_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            st->unref();
            retry.end();
        }
        delete r;
    }
    ~AsyncReader() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy(this); return 0; }
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        void *res = nullptr;
        if (g == IID_IWMReaderAdvanced || g == IID_IWMReaderAdvanced2 || g == IID_IWMReaderAdvanced3 ||
            g == IID_IWMReaderAdvanced4 || g == IID_IWMReaderAdvanced5 || g == IID_IWMReaderAdvanced6) res = static_cast<IWMReaderAdvanced6_ *>(&adv_);
        else if (g == IID_IWMProfile || g == IID_IWMProfile2 || g == IID_IWMProfile3) res = static_cast<IWMProfile3_ *>(&profile_);
        else if (g == IID_IWMHeaderInfo || g == IID_IWMHeaderInfo2 || g == IID_IWMHeaderInfo3) res = static_cast<IWMHeaderInfo3_ *>(&header_);
        else if (g == IID_IReferenceClock) res = static_cast<IReferenceClock_ *>(&ref_clock_);
        else if (g == IID_IWMLanguageList) res = static_cast<IWMLanguageList_ *>(&lang_);
        else if (g == IID_IWMPacketSize || g == IID_IWMPacketSize2) res = static_cast<IWMPacketSize2_ *>(&pkt_size_);
        else if (g == IID_IWMReaderPlaylistBurn) res = static_cast<IWMReaderPlaylistBurn_ *>(&burn_);
        else if (g == IID_IWMReaderTimecode) res = static_cast<IWMReaderTimecode_ *>(&timecode_);
        else if (g == IID_IWMReaderAccelerator) res = static_cast<IWMReaderAccelerator_ *>(&accel_);
        else if (g == IID_IWMReaderStreamClock) res = static_cast<IWMReaderStreamClock_ *>(&stream_clock_);
        else if (g == IID_IWMReaderTypeNegotiation) res = static_cast<IWMReaderTypeNegotiation_ *>(&type_neg_);
        else if (g == IID_IWMReaderNetworkConfig || g == IID_IWMReaderNetworkConfig2) res = static_cast<IWMReaderNetworkConfig2_ *>(&net_cfg_);
        if (res) {
            AddRef();
            if (!tt::com_poke_ptr_ms(out, res)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return qi(g, out, { &IID_IWMReader });
    }
    HRESULT WINAPI Open(const WCHAR *url, IWMReaderCallback_ *cb, void *ctx) override { if (!url) return E_INVALIDARG; return open(url, nullptr, cb, ctx); }
    HRESULT WINAPI Close() override { return close(); }
    HRESULT WINAPI GetOutputCount(DWORD *count) override { return ReaderCommon::output_count(st_->core, count); }
    HRESULT WINAPI GetOutputProps(DWORD o, IWMOutputMediaProps_ **p) override { return ReaderCommon::get_props(st_->core, o, p); }
    HRESULT WINAPI SetOutputProps(DWORD o, IWMOutputMediaProps_ *p) override { return ReaderCommon::set_props(st_->core, o, p); }
    HRESULT WINAPI GetOutputFormatCount(DWORD o, DWORD *n) override { return ReaderCommon::format_count(st_->core, o, n); }
    HRESULT WINAPI GetOutputFormat(DWORD o, DWORD i, IWMOutputMediaProps_ **p) override { return ReaderCommon::get_format(st_->core, o, i, p); }
    HRESULT WINAPI Start(QWORD t, QWORD dur, float rate, void *ctx) override { return start(t, dur, rate, ctx); }
    HRESULT post(OpType t)
    {
        tt::SysvScopedLock l(st_->lock);
        if (!st_->thread || st_->closing) return E_UNEXPECTED_;
        if (!tt::try_deque_push_ok(st_->ops)) return E_OUTOFMEMORY;
        st_->ops.push_back({ t });
        pthread_cond_broadcast(&st_->cond);
        return S_OK;
    }
    HRESULT WINAPI Stop() override { return post(OP_STOP); }
    HRESULT WINAPI Pause() override { return post(OP_PAUSE); }
    HRESULT WINAPI Resume() override { return post(OP_RESUME); }
};
HRESULT AsyncReader::Advanced::start(QWORD t, QWORD dur, float rate, void *ctx) { return static_cast<AsyncReader *>(static_cast<IWMReader_ *>(outer_))->start(t, dur, rate, ctx); }
HRESULT AsyncReader::Advanced::OpenStream(IStream_ *stm, IWMReaderCallback_ *cb, void *ctx)
{
    if (!stm) return E_INVALIDARG;
    return static_cast<AsyncReader *>(static_cast<IWMReader_ *>(outer_))->open(nullptr, stm, cb, ctx);
}

/* ================================================================== profile manager and metadata editor */

class ProfileManager final : public tt::Com<ProfileManager, IWMProfileManager2_> {
    int version_ = 0x80000;   /* WMT_VER_8_0 */
    static std::string xml_escape(const std::string &in)
    {
        return tt_xml_escape_u8(in, TT_XML_ESC_ATTR | TT_XML_ESC_STRIP_CTRL);
    }
    static std::string xml_unescape(const std::string &in)
    {
        return tt_xml_unescape_u8(in);
    }
    static bool xml_attr(const std::string &tag, const char *key, std::string *val)
    {
        std::string pat = std::string(" ") + key + "=\"";
        size_t pos = tag.find(pat);
        if (pos == std::string::npos) return false;
        pos += pat.size();
        size_t end = tag.find('"', pos);
        if (end == std::string::npos) return false;
        *val = xml_unescape(tag.substr(pos, end - pos));
        return true;
    }
    template <class F> static std::string read_wstr_prop(F &&fn)
    {
        DWORD n = 0;
        if (fn(nullptr, &n) < 0 || !n) return "";
        size_t orig_n = (size_t)n, bytes = 0;
        if (!tt::checked_mul<size_t>(orig_n, sizeof(WCHAR), &bytes)) return "";
        WCHAR *buf = (WCHAR *)calloc(orig_n, sizeof(WCHAR));
        if (!buf) return "";
        tt::CallRefs refs;
        refs.hold(buf, free);
        if (fn(buf, &n) < 0) return "";
        buf[orig_n - 1] = 0;
        tt::U8 u8(buf);
        const char *cs = u8.c_str();
        if (!cs) return "";
        size_t slen = strlen(cs);
        std::string out;
        if (!tt::try_str_reset_resize(out, slen)) return "";
        if (slen) memcpy(out.data(), cs, slen);
        return out;
    }
    template <class F> static std::string read_wstr_prop_w(F &&fn)
    {
        WORD n = 0;
        if (fn(nullptr, &n) < 0 || !n) return "";
        size_t orig_n = (size_t)n;
        WCHAR *buf = (WCHAR *)calloc(orig_n, sizeof(WCHAR));
        if (!buf) return "";
        tt::CallRefs refs;
        refs.hold(buf, free);
        if (fn(buf, &n) < 0) return "";
        buf[orig_n - 1] = 0;
        tt::U8 u8(buf);
        const char *cs = u8.c_str();
        if (!cs) return "";
        size_t slen = strlen(cs);
        std::string out;
        if (!tt::try_str_reset_resize(out, slen)) return "";
        if (slen) memcpy(out.data(), cs, slen);
        return out;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMProfileManager, &IID_IWMProfileManager2 }); }
    HRESULT WINAPI CreateEmptyProfile(int ver, IWMProfile_ **p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_poke_zero(p, sizeof(*p))) return E_POINTER;
        if (ver != 0x40000 && ver != 0x70000 && ver != 0x80000 && ver != 0x90000) return E_INVALIDARG;
        auto *prof = new (std::nothrow) StandaloneProfile(ver);
        if (!prof) return E_OUTOFMEMORY;
        return tt::com_publish_owned(p, static_cast<IWMProfile_ *>(prof));
    }
    HRESULT WINAPI LoadProfileByID(const GUID &id, IWMProfile_ **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        if (!tt_probe_guid_ref(id)) return E_INVALIDARG;
        return E_INVALIDARG; /* 0 system profiles */
    }
    [[gnu::noinline]] static WINAPI HRESULT load_profile_by_data_body(const WCHAR *data, IWMProfile_ **p)
    {
        std::u16string data_w;
        std::string xml;
        bool oom = false;
        if (!tt_peek_guest_wstr(data, data_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (data_w.size() < 8) return E_INVALIDARG;
        if (!tt_u16_to_utf8(data_w, xml)) return E_OUTOFMEMORY;
        size_t pstart = xml.find("<profile");
        if (pstart == std::string::npos) return E_INVALIDARG;
        size_t pend = xml.find('>', pstart);
        if (pend == std::string::npos) return E_INVALIDARG;
        std::string ptag = xml.substr(pstart, pend - pstart + 1);
        std::string vstr, sfstr, name, desc;
        int ver = 0x90000, sf = 1;
        if (xml_attr(ptag, "version", &vstr)) {
            int parsed = (int)strtol(vstr.c_str(), nullptr, 0);
            if (parsed == 0x40000 || parsed == 0x70000 || parsed == 0x80000 || parsed == 0x90000) ver = parsed;
        }
        if (xml_attr(ptag, "storageformat", &sfstr)) sf = (strtol(sfstr.c_str(), nullptr, 10) == 0) ? 0 : 1;
        xml_attr(ptag, "name", &name);
        xml_attr(ptag, "description", &desc);
        auto *prof = new (std::nothrow) StandaloneProfile(ver);
        if (!prof) return E_OUTOFMEMORY;
        prof->impl_.set_meta(ver, sf, name, desc);
        size_t pos = pend + 1;
        DWORD added_streams = 0;
        while (added_streams < 128 && (pos = xml.find("<streamconfig", pos)) != std::string::npos) {
            added_streams++;
            size_t send = xml.find('>', pos);
            if (send == std::string::npos) break;
            std::string stag = xml.substr(pos, send - pos + 1);
            pos = send + 1;
            std::string mstr, snum, sname, cname, br, win;
            GUID major = MFMediaType_Audio;
            if (xml_attr(stag, "majortype", &mstr) && mstr == "video") major = MFMediaType_Video;
            WORD num = 1;
            if (xml_attr(stag, "streamnumber", &snum)) {
                long v = strtol(snum.c_str(), nullptr, 10);
                if (v >= 1 && v <= 63) num = (WORD)v;
            }
            xml_attr(stag, "streamname", &sname);
            xml_attr(stag, "connectionname", &cname);
            if (cname.empty()) cname = std::to_string(num);
            DWORD bitrate = 64000, window = 3000;
            if (xml_attr(stag, "bitrate", &br)) bitrate = (DWORD)strtoul(br.c_str(), nullptr, 10);
            if (xml_attr(stag, "bufferwindow", &win)) window = (DWORD)strtoul(win.c_str(), nullptr, 10);
            auto *sc = new (std::nothrow) StreamConfig(major, num, sname, cname, bitrate, window);
            if (sc) { prof->AddStream(sc); sc->Release(); }
        }
        return tt::com_publish_owned(p, static_cast<IWMProfile_ *>(prof));
    }
    HRESULT WINAPI LoadProfileByData(const WCHAR *data, IWMProfile_ **p) override
    {
        if (!p || !tt::com_clear(p)) return E_POINTER;
        if (!data) return E_INVALIDARG;
        return load_profile_by_data_body(data, p);
    }
    HRESULT WINAPI SaveProfile(IWMProfile_ *prof, WCHAR *buf, DWORD *len) override
    {
        if (!prof || !tt_probe_com_iface(prof, 21, true) || !len) return E_INVALIDARG;
        if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        tt::CallRefs refs;
        int ver = 0x90000, sf = 1;
        { tt::AppCall app; prof->GetVersion(&ver); }
        IWMProfile3_ *p3 = nullptr;
        HRESULT qhr = wmv_qi(prof, IID_IWMProfile3, (void **)&p3);
        if (qhr >= 0 && p3) {
            refs.hold(p3, [](void *x) { tt::com_release_safe(static_cast<IWMProfile3_ *>(x)); });
            if (tt_probe_com_iface(p3, 24, true)) { tt::AppCall app; p3->GetStorageFormat(&sf); }
            refs.undo(p3);
        }
        auto *xml = new (std::nothrow) std::string();
        if (!xml) return E_OUTOFMEMORY;
        refs.hold(xml, [](void *x) { delete static_cast<std::string *>(x); });
        *xml = "<profile version=\"" + std::to_string(ver) + "\" storageformat=\"" + std::to_string(sf) + "\" name=\"";
        {
            std::string name = read_wstr_prop([&](WCHAR *b, DWORD *l) { tt::AppCall app; return prof->GetName(b, l); });
            *xml += xml_escape(name);
        }
        *xml += "\" description=\"";
        {
            std::string desc = read_wstr_prop([&](WCHAR *b, DWORD *l) { tt::AppCall app; return prof->GetDescription(b, l); });
            *xml += xml_escape(desc);
        }
        *xml += "\">";
        DWORD cnt = 0;
        HRESULT chr = E_FAIL;
        { tt::AppCall app; chr = prof->GetStreamCount(&cnt); }
        if (chr >= 0) {
            for (DWORD i = 0; i < cnt && i < 128; i++) {
                IWMStreamConfig_ *sc = nullptr;
                HRESULT ghr = E_FAIL;
                { tt::AppCall app; ghr = prof->GetStream(i, &sc); }
                if (ghr < 0 || !sc) continue;
                refs.hold(sc, [](void *x) { tt::com_release_safe(static_cast<IWMStreamConfig_ *>(x)); });
                if (!tt_probe_com_iface(sc, 14, true)) { refs.undo(sc); continue; }
                GUID major{}; WORD snum = 1; DWORD br = 0, win = 3000;
                {
                    tt::AppCall app;
                    sc->GetStreamType(&major);
                    sc->GetStreamNumber(&snum);
                    sc->GetBitrate(&br);
                    sc->GetBufferWindow(&win);
                }
                *xml += "<streamconfig majortype=\"";
                *xml += (major == MFMediaType_Video) ? "video" : "audio";
                *xml += "\" streamnumber=\"" + std::to_string(snum) + "\" streamname=\"";
                {
                    std::string sname = read_wstr_prop_w([&](WCHAR *b, WORD *l) { tt::AppCall app; return sc->GetStreamName(b, l); });
                    *xml += xml_escape(sname);
                }
                *xml += "\" connectionname=\"";
                {
                    std::string cname = read_wstr_prop_w([&](WCHAR *b, WORD *l) { tt::AppCall app; return sc->GetConnectionName(b, l); });
                    *xml += xml_escape(cname);
                }
                *xml += "\" bitrate=\"" + std::to_string(br) + "\" bufferwindow=\"" + std::to_string(win) + "\"/>";
                refs.undo(sc);
            }
        }
        *xml += "</profile>";
        return copy_wstr(*xml, buf, len);
    }
    HRESULT WINAPI GetSystemProfileCount(DWORD *n) override { if (!n) return E_INVALIDARG; return tt::com_poke_u32_ms(n, 0u) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI LoadSystemProfile(DWORD, IWMProfile_ **p) override { if (!tt::com_clear(p)) return E_POINTER; return E_INVALIDARG; }
    HRESULT WINAPI GetSystemProfileVersion(int *v) override { if (!v) return E_POINTER; return tt::com_poke_u32_ms((uint32_t *)v, (uint32_t)version_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetSystemProfileVersion(int v) override
    {
        if (v != 0x40000 && v != 0x70000 && v != 0x80000 && v != 0x90000) return E_INVALIDARG;
        version_ = v;
        return S_OK;
    }
};

/* ASF header metadata parser & serializer for IWMMetadataEditor::Open / Flush */
static const BYTE kAsfHdrGuid[16]     = { 0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C };
static const BYTE kAsfDataGuid[16]    = { 0x36,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C };
static const BYTE kAsfFPropGuid[16]   = { 0xA1,0xDC,0xAB,0x8C,0x47,0xA9,0xCF,0x11,0x8E,0xE4,0x00,0xC0,0x0C,0x20,0x53,0x65 };
static const BYTE kAsfCDescGuid[16]   = { 0x33,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C };
static const BYTE kAsfExtDescGuid[16] = { 0x40,0xA4,0xD0,0xD2,0x07,0xE3,0xD2,0x11,0x97,0xF0,0x00,0xA0,0xC9,0x5E,0xA8,0x50 };
static const BYTE kAsfHdrExtGuid[16]  = { 0xB5,0x03,0xBF,0x5F,0x2E,0xA9,0xCF,0x11,0x8E,0xE3,0x00,0xC0,0x0C,0x20,0x53,0x65 };
static const BYTE kAsfMetaGuid[16]    = { 0xEA,0xCB,0xF8,0xC5,0xAF,0x5B,0x77,0x48,0x84,0x67,0xAA,0x8C,0x44,0xFA,0x4C,0xCA };
static const BYTE kAsfMetaLibGuid[16] = { 0x94,0x1C,0x23,0x44,0x98,0x94,0xD1,0x49,0xA1,0x41,0x1D,0x13,0x4E,0x45,0x70,0x54 };
static const BYTE kAsfHdrExtRes1[16]  = { 0x11,0xD2,0xD3,0xAB,0xBA,0xA9,0xCF,0x11,0x8E,0xE6,0x00,0xC0,0x0C,0x20,0x53,0x65 };

static std::string asf_u16_bytes_to_u8(const BYTE *p, size_t bytes)
{
    size_t n = bytes / 2;
    while (n > 0 && p[(n - 1) * 2] == 0 && p[(n - 1) * 2 + 1] == 0) n--;
    if (!n) return "";
    std::vector<WCHAR> w(n + 1, 0);
    memcpy(w.data(), p, n * 2);
    tt::U8 u(w.data());
    return u.c_str() ? std::string(u.c_str()) : std::string();
}

static void asf_upsert_attr(WmCore &core, WORD stream, WORD lang, const std::string &name, int type, const BYTE *val, size_t vlen)
{
    if (name.empty()) return;
    std::vector<BYTE> data(val, val + vlen);
    for (auto &a : core.attrs) {
        if (a.stream == stream && a.lang == lang && !strcasecmp(a.name.c_str(), name.c_str())) {
            a.type = type;
            a.value = std::move(data);
            return;
        }
    }
    core.push_attr({ stream, lang, name, type, std::move(data) });
}

static int asf_ext_to_wm_type(uint16_t t)
{
    switch (t) {
    case 0: return T_STRING;
    case 1: return T_BINARY;
    case 2: return T_BOOL;
    case 3: return T_DWORD;
    case 4: return T_QWORD;
    case 5: return T_WORD;
    case 6: return T_GUID;
    default: return T_BINARY;
    }
}

static uint16_t wm_to_asf_ext_type(int t)
{
    switch (t) {
    case T_STRING: return 0;
    case T_BINARY: return 1;
    case T_BOOL:   return 2;
    case T_DWORD:  return 3;
    case T_QWORD:  return 4;
    case T_WORD:   return 5;
    case T_GUID:   return 6;
    default:       return 1;
    }
}

static bool asf_is_computed_attr(const std::string &n)
{
    static const char *const kRo[] = {
        "Duration", "Bitrate", "Seekable", "Stridable", "Broadcast",
        "Is_Protected", "Is_Trusted", "HasAudio", "HasVideo", "HasImage"
    };
    for (const char *r : kRo) if (!strcasecmp(n.c_str(), r)) return true;
    return false;
}

static int asf_cdesc_slot(const std::string &n)
{
    static const char *const kSlots[5] = { "Title", "Author", "Copyright", "Description", "Rating" };
    for (int i = 0; i < 5; i++) if (!strcasecmp(n.c_str(), kSlots[i])) return i;
    return -1;
}

static void asf_parse_header_metadata(const BYTE *hdr, size_t hdr_sz, WmCore &core)
{
    if (hdr_sz < 30 || memcmp(hdr, kAsfHdrGuid, 16) != 0) return;
    uint32_t nobj = tt_rd32_le(hdr + 24);
    size_t pos = 30;
    static const char *const kCdNames[5] = { "Title", "Author", "Copyright", "Description", "Rating" };
    for (uint32_t oi = 0; oi < nobj && pos + 24 <= hdr_sz; oi++) {
        const BYTE *obj = hdr + pos;
        uint64_t osz = tt_rd64_le(obj + 16);
        if (osz < 24 || osz > hdr_sz - pos) break;
        const BYTE *body = obj + 24;
        size_t blen = (size_t)(osz - 24);
        if (memcmp(obj, kAsfCDescGuid, 16) == 0 && blen >= 10) {
            uint16_t lens[5];
            for (int k = 0; k < 5; k++) lens[k] = tt_rd16_le(body + k * 2);
            size_t off = 10;
            for (int k = 0; k < 5; k++) {
                if (lens[k] > blen - off) break;
                if (lens[k] >= 2) {
                    asf_upsert_attr(core, 0, 0, kCdNames[k], T_STRING, body + off, lens[k]);
                } else {
                    WCHAR z = 0;
                    asf_upsert_attr(core, 0, 0, kCdNames[k], T_STRING, (const BYTE *)&z, 2);
                }
                off += lens[k];
            }
        } else if (memcmp(obj, kAsfExtDescGuid, 16) == 0 && blen >= 2) {
            uint16_t cnt = tt_rd16_le(body);
            size_t off = 2;
            for (uint16_t k = 0; k < cnt && off + 2 <= blen; k++) {
                uint16_t nlen = tt_rd16_le(body + off); off += 2;
                if (nlen > blen - off) break;
                std::string nm = asf_u16_bytes_to_u8(body + off, nlen); off += nlen;
                if (blen - off < 4) break;
                uint16_t dt = tt_rd16_le(body + off); off += 2;
                uint16_t vlen = tt_rd16_le(body + off); off += 2;
                if (vlen > blen - off) break;
                asf_upsert_attr(core, 0, 0, nm, asf_ext_to_wm_type(dt), body + off, vlen);
                off += vlen;
            }
        } else if (memcmp(obj, kAsfHdrExtGuid, 16) == 0 && blen >= 22) {
            uint32_t ext_sz = tt_rd32_le(body + 18);
            size_t epos = 22, eend = (size_t)std::min<uint64_t>((uint64_t)blen, 22ull + (uint64_t)ext_sz);
            while (epos + 24 <= eend) {
                const BYTE *so = body + epos;
                uint64_t ssz = tt_rd64_le(so + 16);
                if (ssz < 24 || ssz > eend - epos) break;
                if (memcmp(so, kAsfMetaGuid, 16) == 0 || memcmp(so, kAsfMetaLibGuid, 16) == 0) {
                    const BYTE *mb = so + 24;
                    size_t mlen = (size_t)(ssz - 24);
                    if (mlen >= 2) {
                        uint16_t cnt = tt_rd16_le(mb);
                        size_t off = 2;
                        for (uint16_t k = 0; k < cnt && off + 12 <= mlen; k++) {
                            uint16_t lang = tt_rd16_le(mb + off);
                            uint16_t strm = tt_rd16_le(mb + off + 2);
                            uint16_t nlen = tt_rd16_le(mb + off + 4);
                            uint16_t dt   = tt_rd16_le(mb + off + 6);
                            uint32_t vlen = tt_rd32_le(mb + off + 8);
                            off += 12;
                            if (nlen > mlen - off) break;
                            std::string nm = asf_u16_bytes_to_u8(mb + off, nlen); off += nlen;
                            if (vlen > mlen - off) break;
                            asf_upsert_attr(core, strm, lang, nm, asf_ext_to_wm_type(dt), mb + off, vlen);
                            off += vlen;
                        }
                    }
                }
                epos += (size_t)ssz;
            }
        }
        pos += (size_t)osz;
    }
}

static bool asf_append_bytes(std::vector<BYTE> &dst, const void *src, size_t n)
{
    if (!n) return true;
    size_t old = dst.size(), need = 0;
    if (!tt::checked_add<size_t>(old, n, &need)) return false;
    if (need > dst.capacity()) {
        size_t cap = std::max(need, dst.capacity() <= SIZE_MAX / 2 ? dst.capacity() * 2 : need);
        if (!tt::try_alloc_probe(cap)) {
            if (!tt::try_alloc_probe(need)) return false;
            cap = need;
        }
        dst.reserve(cap);
    }
    dst.resize(need);
    memcpy(dst.data() + old, src, n);
    return true;
}

static bool asf_append_u16(std::vector<BYTE> &dst, uint16_t v) { BYTE b[2]; tt_wr16_le(b, v); return asf_append_bytes(dst, b, 2); }
static bool asf_append_u32(std::vector<BYTE> &dst, uint32_t v) { BYTE b[4]; tt_wr32_le(b, v); return asf_append_bytes(dst, b, 4); }
static bool asf_append_u64(std::vector<BYTE> &dst, uint64_t v) { BYTE b[8]; tt_wr64_le(b, v); return asf_append_bytes(dst, b, 8); }

static HRESULT asf_flush_file(const std::string &path, const std::vector<Attr> &attrs)
{
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return errno == ENOENT ? NS_E_FILE_OPEN_FAILED : E_FAIL;
    struct stat sb{};
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 30) { ::close(fd); return NS_E_INVALID_DATA; }
    uint64_t orig_file_sz = (uint64_t)sb.st_size;
    BYTE head30[30];
    if (!tt_pread_all(fd, head30, 30, 0) || memcmp(head30, kAsfHdrGuid, 16) != 0) { ::close(fd); return NS_E_INVALID_DATA; }
    uint64_t orig_hdr_sz = tt_rd64_le(head30 + 16);
    uint32_t orig_nobj = tt_rd32_le(head30 + 24);
    if (orig_hdr_sz < 30 || orig_hdr_sz > orig_file_sz || orig_hdr_sz > (uint64_t)SIZE_MAX) { ::close(fd); return NS_E_INVALID_DATA; }

    std::vector<BYTE> orig_hdr;
    if (!tt::try_alloc_probe((size_t)orig_hdr_sz)) { ::close(fd); return E_OUTOFMEMORY; }
    orig_hdr.resize((size_t)orig_hdr_sz);
    if (!tt_pread_all(fd, orig_hdr.data(), orig_hdr.size(), 0)) { ::close(fd); return E_FAIL; }

    std::vector<BYTE> kept_objs, kept_ext_subs;
    bool had_hdr_ext = false;
    size_t fprop_off = SIZE_MAX;
    uint32_t new_nobj = 0;

    size_t pos = 30;
    for (uint32_t oi = 0; oi < orig_nobj && pos + 24 <= orig_hdr.size(); oi++) {
        const BYTE *obj = orig_hdr.data() + pos;
        uint64_t osz = tt_rd64_le(obj + 16);
        if (osz < 24 || osz > orig_hdr.size() - pos) break;
        if (memcmp(obj, kAsfCDescGuid, 16) == 0 || memcmp(obj, kAsfExtDescGuid, 16) == 0) {
            /* Regenerated below */
        } else if (memcmp(obj, kAsfHdrExtGuid, 16) == 0 && osz >= 46) {
            had_hdr_ext = true;
            uint32_t ext_sz = tt_rd32_le(obj + 42);
            size_t epos = 46, eend = (size_t)std::min<uint64_t>(osz, 46ull + (uint64_t)ext_sz);
            while (epos + 24 <= eend) {
                const BYTE *so = obj + epos;
                uint64_t ssz = tt_rd64_le(so + 16);
                if (ssz < 24 || ssz > eend - epos) break;
                if (memcmp(so, kAsfMetaGuid, 16) != 0 && memcmp(so, kAsfMetaLibGuid, 16) != 0) {
                    if (!asf_append_bytes(kept_ext_subs, so, (size_t)ssz)) { ::close(fd); return E_OUTOFMEMORY; }
                }
                epos += (size_t)ssz;
            }
        } else {
            if (memcmp(obj, kAsfFPropGuid, 16) == 0 && osz >= 48) fprop_off = 30 + kept_objs.size();
            if (!asf_append_bytes(kept_objs, obj, (size_t)osz)) { ::close(fd); return E_OUTOFMEMORY; }
            new_nobj++;
        }
        pos += (size_t)osz;
    }

    /* Partition attrs into Content Description, Extended Content Description, and Metadata Library */
    std::vector<BYTE> cd_vals[5];
    bool has_cd = false;
    std::vector<const Attr *> ext_attrs, lib_attrs;
    for (const auto &a : attrs) {
        if (a.name.empty()) continue;
        if (a.stream == 0 && a.lang == 0 && asf_is_computed_attr(a.name)) continue;
        int slot = (a.stream == 0 && a.lang == 0 && a.type == T_STRING) ? asf_cdesc_slot(a.name) : -1;
        if (slot >= 0 && a.value.size() <= 0xFFFFu) {
            cd_vals[slot] = a.value;
            if (cd_vals[slot].size() >= 2 && (cd_vals[slot][0] != 0 || cd_vals[slot][1] != 0)) has_cd = true;
            continue;
        }
        if (a.stream == 0 && a.lang == 0 && a.type != T_GUID && a.value.size() <= 0xFFFFu && ext_attrs.size() < 0xFFFFu)
            ext_attrs.push_back(&a);
        else if (lib_attrs.size() < 0xFFFFu)
            lib_attrs.push_back(&a);
    }

    std::vector<BYTE> new_hdr;
    if (!asf_append_bytes(new_hdr, kAsfHdrGuid, 16) || !asf_append_u64(new_hdr, 0) ||
        !asf_append_u32(new_hdr, 0) || !asf_append_bytes(new_hdr, head30 + 28, 2) ||
        !asf_append_bytes(new_hdr, kept_objs.data(), kept_objs.size())) {
        ::close(fd); return E_OUTOFMEMORY;
    }

    /* 1. Content Description Object */
    if (has_cd) {
        std::vector<BYTE> cobj;
        uint64_t csz = 24 + 10;
        for (int k = 0; k < 5; k++) csz += cd_vals[k].size();
        if (!asf_append_bytes(cobj, kAsfCDescGuid, 16) || !asf_append_u64(cobj, csz)) { ::close(fd); return E_OUTOFMEMORY; }
        for (int k = 0; k < 5; k++) if (!asf_append_u16(cobj, (uint16_t)cd_vals[k].size())) { ::close(fd); return E_OUTOFMEMORY; }
        for (int k = 0; k < 5; k++) if (!asf_append_bytes(cobj, cd_vals[k].data(), cd_vals[k].size())) { ::close(fd); return E_OUTOFMEMORY; }
        if (!asf_append_bytes(new_hdr, cobj.data(), cobj.size())) { ::close(fd); return E_OUTOFMEMORY; }
        new_nobj++;
    }

    /* 2. Extended Content Description Object */
    if (!ext_attrs.empty()) {
        std::vector<BYTE> ebody;
        if (!asf_append_u16(ebody, 0)) { ::close(fd); return E_OUTOFMEMORY; }
        uint16_t ext_written = 0;
        for (const Attr *a : ext_attrs) {
            tt::U16 wn(a->name.c_str());
            if (!wn.c_str()) { ::close(fd); return E_OUTOFMEMORY; }
            size_t nb = (tt_wcslen(wn.c_str()) + 1) * sizeof(WCHAR);
            if (nb > 0xFFFFu || ext_written == 0xFFFFu) continue;
            if (!asf_append_u16(ebody, (uint16_t)nb) || !asf_append_bytes(ebody, wn.c_str(), nb) ||
                !asf_append_u16(ebody, wm_to_asf_ext_type(a->type)) || !asf_append_u16(ebody, (uint16_t)a->value.size()) ||
                !asf_append_bytes(ebody, a->value.data(), a->value.size())) {
                ::close(fd); return E_OUTOFMEMORY;
            }
            ext_written++;
        }
        if (ext_written > 0) {
            tt_wr16_le(ebody.data(), ext_written);
            if (!asf_append_bytes(new_hdr, kAsfExtDescGuid, 16) || !asf_append_u64(new_hdr, 24u + ebody.size()) ||
                !asf_append_bytes(new_hdr, ebody.data(), ebody.size())) {
                ::close(fd); return E_OUTOFMEMORY;
            }
            new_nobj++;
        }
    }

    /* 3. Header Extension Object (kept sub-objects + Metadata Library Object) */
    if (had_hdr_ext || !lib_attrs.empty()) {
        if (!lib_attrs.empty()) {
            std::vector<BYTE> mbody;
            if (!asf_append_u16(mbody, 0)) { ::close(fd); return E_OUTOFMEMORY; }
            uint16_t lib_written = 0;
            for (const Attr *a : lib_attrs) {
                tt::U16 wn(a->name.c_str());
                if (!wn.c_str()) { ::close(fd); return E_OUTOFMEMORY; }
                size_t nb = (tt_wcslen(wn.c_str()) + 1) * sizeof(WCHAR);
                if (nb > 0xFFFFu || a->value.size() > 0xFFFFFFFFu || lib_written == 0xFFFFu) continue;
                if (!asf_append_u16(mbody, a->lang) || !asf_append_u16(mbody, a->stream) ||
                    !asf_append_u16(mbody, (uint16_t)nb) || !asf_append_u16(mbody, wm_to_asf_ext_type(a->type)) ||
                    !asf_append_u32(mbody, (uint32_t)a->value.size()) ||
                    !asf_append_bytes(mbody, wn.c_str(), nb) ||
                    !asf_append_bytes(mbody, a->value.data(), a->value.size())) {
                    ::close(fd); return E_OUTOFMEMORY;
                }
                lib_written++;
            }
            if (lib_written > 0) {
                tt_wr16_le(mbody.data(), lib_written);
                if (!asf_append_bytes(kept_ext_subs, kAsfMetaLibGuid, 16) ||
                    !asf_append_u64(kept_ext_subs, 24u + mbody.size()) ||
                    !asf_append_bytes(kept_ext_subs, mbody.data(), mbody.size())) {
                    ::close(fd); return E_OUTOFMEMORY;
                }
            }
        }
        if (kept_ext_subs.size() > 0xFFFFFFFFu) { ::close(fd); return E_OUTOFMEMORY; }
        uint32_t ext_sz = (uint32_t)kept_ext_subs.size();
        if (!asf_append_bytes(new_hdr, kAsfHdrExtGuid, 16) || !asf_append_u64(new_hdr, 46ull + (uint64_t)ext_sz) ||
            !asf_append_bytes(new_hdr, kAsfHdrExtRes1, 16) || !asf_append_u16(new_hdr, 6) ||
            !asf_append_u32(new_hdr, ext_sz) ||
            !asf_append_bytes(new_hdr, kept_ext_subs.data(), kept_ext_subs.size())) {
            ::close(fd); return E_OUTOFMEMORY;
        }
        new_nobj++;
    }

    tt_wr64_le(new_hdr.data() + 16, new_hdr.size());
    tt_wr32_le(new_hdr.data() + 24, new_nobj);
    uint64_t tail_sz = orig_file_sz - orig_hdr_sz;
    uint64_t new_file_sz = (uint64_t)new_hdr.size() + tail_sz;
    if (fprop_off != SIZE_MAX && fprop_off + 48 <= new_hdr.size())
        tt_wr64_le(new_hdr.data() + fprop_off + 40, new_file_sz);

    /* Stream new header + original Data/Index tail in 64 KiB chunks into a sibling temp file, then atomic rename */
    static std::atomic<uint64_t> s_asf_tmp_seq{0};
    uint64_t seq = s_asf_tmp_seq.fetch_add(1, std::memory_order_relaxed);
    std::string tmp_path = path + ".ttasf." + std::to_string((unsigned long)getpid()) + "." +
                           std::to_string((unsigned long long)seq) + "." + std::to_string((unsigned long long)tt_monotonic_100ns());
    int out_fd;
    do { out_fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, sb.st_mode & 0777); } while (out_fd < 0 && errno == EINTR);
    if (out_fd < 0) { ::close(fd); return (HRESULT)0x80070005u /* E_ACCESSDENIED */; }

    bool ok = tt_write_all_fd(out_fd, new_hdr.data(), new_hdr.size());
    if (ok && tail_sz > 0) {
        std::vector<BYTE> chunk(65536);
        uint64_t off = orig_hdr_sz;
        while (off < orig_file_sz) {
            size_t want = (size_t)std::min<uint64_t>(chunk.size(), orig_file_sz - off);
            if (!tt_pread_all(fd, chunk.data(), want, (off_t)off) || !tt_write_all_fd(out_fd, chunk.data(), want)) {
                ok = false;
                break;
            }
            off += want;
        }
    }
    ::close(fd);
    if (ok && tt_fd_sync(out_fd, false) != 0) ok = false;
    int cerr = tt_fd_close_error(out_fd);
    if (::close(out_fd) != 0 || cerr != 0) ok = false;
    if (!ok || ::rename(tmp_path.c_str(), path.c_str()) != 0) {
        ::unlink(tmp_path.c_str());
        return E_FAIL;
    }
    {
        const char *sl = strrchr(path.c_str(), '/');
        std::string dir = sl ? std::string(path.c_str(), (size_t)(sl - path.c_str() + 1)) : std::string(".");
        int dfd;
        do { dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (dfd < 0 && errno == EINTR);
        if (dfd >= 0) {
            int de = tt_fd_sync(dfd, false);
            ::close(dfd);
            if (de && de != EROFS) return E_FAIL;
        }
    }
    return S_OK;
}

class Editor final : public tt::Com<Editor, IWMMetadataEditor2_> {
    WmCore core_;
    HeaderInfo header_{ this, &core_ };
    std::string edit_path_;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        if (g == IID_IWMHeaderInfo || g == IID_IWMHeaderInfo2 || g == IID_IWMHeaderInfo3) {
            AddRef();
            if (!tt::com_poke_ptr_ms(out, (void *)static_cast<IWMHeaderInfo3_ *>(&header_))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return qi(g, out, { &IID_IWMMetadataEditor, &IID_IWMMetadataEditor2 });
    }
    HRESULT WINAPI Open(const WCHAR *path) override
    {
        if (!path) return E_POINTER;
        char *u = nullptr;
        {
            std::u16string pw;
            bool oom = false;
            if (!tt_peek_guest_wstr(path, pw, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
            u = tt_mf_unix_url((const WCHAR *)pw.c_str());
        }
        if (!u) return E_OUTOFMEMORY;
        {
            tt::UnwindLock l(core_.lock);
            if (core_.is_open()) { free(u); return NS_E_INVALID_REQUEST; }
        }
        int fd = tt_open_regular_ro(u);
        if (fd < 0) {
            int e = errno;
            free(u);
            return (e == ENOENT || e == ENOTDIR) ? NS_E_FILE_OPEN_FAILED : NS_E_INVALID_DATA;
        }
        struct stat sb{};
        if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
            ::close(fd);
            free(u);
            return NS_E_INVALID_DATA;
        }
        uint64_t file_sz = (uint64_t)sb.st_size;
        if (file_sz < 16) {
            ::close(fd);
            free(u);
            return NS_E_FILE_READ;
        }
        BYTE head30[30];
        if (!tt_pread_all(fd, head30, 16, 0)) {
            ::close(fd);
            free(u);
            return NS_E_FILE_READ;
        }
        if (memcmp(head30, kAsfHdrGuid, 16) != 0) {
            ::close(fd);
            free(u);
            return NS_E_UNRECOGNIZED_STREAM_TYPE;
        }
        if (file_sz < 30 || !tt_pread_all(fd, head30 + 16, 14, 16)) {
            ::close(fd);
            free(u);
            return ASF_E_INVALIDHEADER;
        }
        uint64_t hdr_sz = tt_rd64_le(head30 + 16);
        if (hdr_sz < 30 || hdr_sz > file_sz || hdr_sz > (uint64_t)SIZE_MAX) {
            ::close(fd);
            free(u);
            return ASF_E_INVALIDHEADER;
        }
        tt::BoxVec<BYTE> hdr;
        if (!hdr.v || !tt::try_vec_grow(*hdr.v, (size_t)hdr_sz)) {
            ::close(fd);
            free(u);
            return E_OUTOFMEMORY;
        }
        hdr.v->resize((size_t)hdr_sz);
        bool rd_ok = tt_pread_all(fd, hdr.v->data(), hdr.v->size(), 0);
        if (!rd_ok) { ::close(fd); free(u); return NS_E_FILE_READ; }
        /* Validate ASF Header sub-objects, Data Object, and any trailing top-level objects (Win11 26100 parity). */
        uint32_t nobj = tt_rd32_le(hdr.v->data() + 24);
        size_t pos = 30;
        bool broadcast = false;
        for (uint32_t oi = 0; oi < nobj; oi++) {
            if (pos + 24 > hdr.v->size()) { ::close(fd); free(u); return ASF_E_BUFFERTOOSMALL; }
            uint64_t osz = tt_rd64_le(hdr.v->data() + pos + 16);
            if (osz < 24 || osz > hdr.v->size() - pos) { ::close(fd); free(u); return ASF_E_BUFFERTOOSMALL; }
            if (memcmp(hdr.v->data() + pos, kAsfFPropGuid, 16) == 0 && osz >= 104)
                broadcast = (tt_rd32_le(hdr.v->data() + pos + 88) & 1u) != 0;
            pos += (size_t)osz;
        }
        if (file_sz - hdr_sz < 50) { ::close(fd); free(u); return ASF_E_INVALIDHEADER; }
        BYTE obj24[24];
        if (!tt_pread_all(fd, obj24, 24, (off_t)hdr_sz) || memcmp(obj24, kAsfDataGuid, 16) != 0) {
            ::close(fd);
            free(u);
            return ASF_E_INVALIDHEADER;
        }
        uint64_t dsz = tt_rd64_le(obj24 + 16);
        uint64_t top_pos = file_sz;
        if (dsz == 0 && broadcast) {
            top_pos = file_sz;
        } else if (dsz < 50 || dsz > file_sz - hdr_sz) {
            ::close(fd);
            free(u);
            return ASF_E_INVALIDHEADER;
        } else {
            top_pos = hdr_sz + dsz;
        }
        while (top_pos < file_sz) {
            if (file_sz - top_pos < 24 || !tt_pread_all(fd, obj24, 24, (off_t)top_pos)) {
                ::close(fd);
                free(u);
                return ASF_E_INVALIDHEADER;
            }
            uint64_t osz = tt_rd64_le(obj24 + 16);
            if (osz < 24 || osz > file_sz - top_pos) {
                ::close(fd);
                free(u);
                return ASF_E_INVALIDHEADER;
            }
            top_pos += osz;
        }
        ::close(fd);
        /* Stage FFmpeg core and exact ASF metadata off core_.lock, then publish briefly under io_lock -> lock. */
        tt::Box<std::string> edit_path_copy;
        size_t ulen = strlen(u);
        if (!edit_path_copy || !tt::try_str_reserve(*edit_path_copy, ulen)) { free(u); return E_OUTOFMEMORY; }
        edit_path_copy->assign(u, ulen);
        free(u);
        tt::CallRefs open_refs;
        WmCore *staged = new (std::nothrow) WmCore();
        if (!staged) return E_OUTOFMEMORY;
        open_refs.hold(staged, [](void *p) {
            auto *c = static_cast<WmCore *>(p);
            if (!tt_unwind_ending) c->drain_com_refs();
            delete c;
        });
        (void)staged->open_staged_body(edit_path_copy->c_str(), nullptr, false, open_refs);
        asf_parse_header_metadata(hdr.v->data(), hdr.v->size(), *staged);
        std::vector<BYTE>().swap(*hdr.v);
        IMFSourceReader_ *drop_mf = nullptr;
        HRESULT res = S_OK;
        {
            tt::UnwindLock iol(core_.io_lock);
            tt::UnwindLock l(core_.lock);
            if (core_.is_open()) {
                drop_mf = staged->close_detach();
                res = NS_E_INVALID_REQUEST;
            } else {
                core_.adopt_staged(*staged);
                core_.editor_open = true;
                edit_path_.swap(*edit_path_copy);
            }
        }
        std::string().swap(*edit_path_copy);
        if (drop_mf) tt::com_release_safe(drop_mf);
        return res;
    }
    HRESULT WINAPI OpenEx(const WCHAR *path, DWORD, DWORD) override { return Open(path); }
    HRESULT WINAPI Close() override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        AllocBox *old_allocs = nullptr;
        IMFSourceReader_ *old_mf = nullptr;
        {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return S_OK;
            for (auto &s : core_.streams) {
                if (s.alloc_stream) { s.alloc_stream->drop_next = old_allocs; old_allocs = s.alloc_stream; s.alloc_stream = nullptr; }
                if (s.alloc_output) { s.alloc_output->drop_next = old_allocs; old_allocs = s.alloc_output; s.alloc_output = nullptr; }
            }
            old_mf = core_.close_detach();
            edit_path_.clear();
        }
        if (old_allocs) {
            tt::UnwindUndo alloc_u(old_allocs, AllocBox::drain_list);
            if (old_mf) tt::com_release_safe(old_mf);
            alloc_u.end();
            AllocBox::drain_list(old_allocs);
        } else if (old_mf) {
            tt::com_release_safe(old_mf);
        }
        return S_OK;
    }
    HRESULT WINAPI Flush() override
    {
        std::string path;
        std::vector<Attr> snap;
        {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return S_OK;
            if (edit_path_.empty()) return NS_E_INVALID_REQUEST;
            path = edit_path_;
            snap = core_.attrs;
        }
        return asf_flush_file(path, snap);
    }
};

class Writer final : public IWMWriter_ {
    LONG refs_ = 1;
    struct InputSetting { DWORD input; std::string name; int type; std::vector<BYTE> val; };
    struct PreState { DWORD input; DWORD passes = 0; bool in_pass = false; };
    WmCore core_;
    HeaderInfo header_{ this, &core_, true };
    bool live_ = false;
    bool writing_ = false;
    bool starting_ = false;
    DWORD sync_tol_ = 3000;
    QWORD sample_count_ = 0, byte_count_ = 0, last_ts_ = 0;
    std::vector<InputSetting> input_settings_;
    std::vector<PreState> pre_states_;
    std::vector<tt::IUnknown *> sinks_;
    /* H1: a sink removed while GetSink is between its copy and its AddRef waits here for the last such reader */
    uint32_t sink_readers_ = 0;
    std::vector<tt::IUnknown *> sink_retired_;
    tt::ComBoxNode<IWMProfile_> *profile_ = nullptr;
    std::u16string output_path_;
    std::vector<MediaType> input_types_;
    pthread_mutex_t mux_lock_ = PTHREAD_MUTEX_INITIALIZER;
    struct MuxIo { int fd = -1; bool err = false; } mux_io_state_;
#ifdef TT_HAVE_FFMPEG
    struct MuxStream {
        int av_idx = -1;
        bool is_video = false;
        WORD stream_num = 0;
        AVCodecContext *enc = nullptr;
        SwsContext *sws = nullptr;
        int w = 0, h = 0;
        AVPixelFormat in_pix = AV_PIX_FMT_NONE;
        bool flip = false;
    };
    AVFormatContext *mux_fmt_ = nullptr;
    AVIOContext *mux_io_ = nullptr;
    std::vector<MuxStream> mux_streams_;

    static int mux_write_cb(void *opaque, const uint8_t *buf, int size)
    {
        auto *st = (MuxIo *)opaque;
        if (!st || st->fd < 0 || size < 0) return AVERROR(EINVAL);
        if (!size) return 0;
        if (!tt_write_all_fd(st->fd, buf, (size_t)size)) { st->err = true; return AVERROR(EIO); }
        return size;
    }
    static int64_t mux_seek_cb(void *opaque, int64_t off, int whence)
    {
        auto *st = (MuxIo *)opaque;
        if (!st || st->fd < 0) return -1;
        if (whence & AVSEEK_SIZE) {
            struct stat sb{};
            return fstat(st->fd, &sb) == 0 ? (int64_t)sb.st_size : -1;
        }
        off_t r = lseek(st->fd, (off_t)off, whence & ~AVSEEK_FORCE);
        return r < 0 ? -1 : (int64_t)r;
    }
    void free_mux_locked(bool write_trailer, bool *had_err)
    {
        if (had_err) *had_err = false;
        if (mux_fmt_) {
            if (write_trailer) {
                AVPacket *pkt = av.av_packet_alloc();
                for (auto &ms : mux_streams_) {
                    if (!ms.enc || !pkt) continue;
                    av.avcodec_send_frame(ms.enc, nullptr);
                    while (av.avcodec_receive_packet(ms.enc, pkt) >= 0) {
                        AVStream *st = mux_fmt_->streams[ms.av_idx];
                        pkt->stream_index = ms.av_idx;
                        av.av_packet_rescale_ts(pkt, ms.enc->time_base, st->time_base);
                        if (av.av_interleaved_write_frame(mux_fmt_, pkt) < 0) mux_io_state_.err = true;
                        av.av_packet_unref(pkt);
                    }
                }
                if (pkt) av.av_packet_free(&pkt);
                if (av.av_write_trailer(mux_fmt_) < 0) mux_io_state_.err = true;
            }
            for (auto &ms : mux_streams_) {
                if (ms.sws) av.sws_freeContext(ms.sws);
                if (ms.enc) av.avcodec_free_context(&ms.enc);
            }
            mux_streams_.clear();
            av.avformat_free_context(mux_fmt_);
            mux_fmt_ = nullptr;
        }
        if (mux_io_) {
            av.av_free(mux_io_->buffer);
            av.avio_context_free(&mux_io_);
            mux_io_ = nullptr;
        }
        if (mux_io_state_.fd >= 0) {
            int ce = write_trailer ? tt_fd_close_error(mux_io_state_.fd) : 0;
            if (close(mux_io_state_.fd) != 0 && write_trailer) mux_io_state_.err = true;
            if (ce != 0) mux_io_state_.err = true;
            mux_io_state_.fd = -1;
        }
        if (had_err) *had_err = mux_io_state_.err;
        mux_io_state_.err = false;
    }
    static AVCodecID audio_codec_for(const MediaType &mt, WAVEFORMATEX_ &wfx)
    {
        wfx = { 1, 2, 44100, 44100 * 4, 4, 16, 0 };
        if (mt.mt.formattype == FORMAT_WaveFormatEx && mt.fmt.size() >= 16) {
            memcpy(&wfx, mt.fmt.data(), std::min<size_t>(mt.fmt.size(), sizeof(wfx)));
            if (!wfx.nSamplesPerSec) wfx.nSamplesPerSec = 44100;
            if (!wfx.nChannels) wfx.nChannels = 2;
            if (!wfx.wBitsPerSample) wfx.wBitsPerSample = 16;
            if (!wfx.nBlockAlign) wfx.nBlockAlign = (WORD)(wfx.nChannels * (wfx.wBitsPerSample / 8));
            if (!wfx.nAvgBytesPerSec) wfx.nAvgBytesPerSec = wfx.nSamplesPerSec * wfx.nBlockAlign;
        }
        if (wfx.wFormatTag == 0x161) return AV_CODEC_ID_WMAV2;
        if (wfx.wFormatTag == 0x160) return AV_CODEC_ID_WMAV1;
        if (wfx.wFormatTag == 0x55)  return AV_CODEC_ID_MP3;
        if (wfx.wFormatTag == 0xFF || wfx.wFormatTag == 0x1610) return AV_CODEC_ID_AAC;
        if (wfx.wBitsPerSample == 8) return AV_CODEC_ID_PCM_U8;
        return AV_CODEC_ID_PCM_S16LE;
    }
    HRESULT add_mux_stream_locked(const MediaType &mt, DWORD bitrate, WORD snum)
    {
        AVStream *st = av.avformat_new_stream(mux_fmt_, nullptr);
        if (!st) return E_OUTOFMEMORY;
        st->time_base = { 1, 1000 };
        MuxStream ms{};
        ms.av_idx = st->index;
        ms.stream_num = snum ? snum : (WORD)(st->index + 1);
        if (mt.mt.majortype == MFMediaType_Video) {
            ms.is_video = true;
            int w = 320, h = 240;
            DWORD comp = 0;
            WORD bpp = 24;
            LONGLONG atpf = 333333;
            if (mt.mt.formattype == FORMAT_VideoInfo && mt.fmt.size() >= sizeof(VIDEOINFOHEADER_)) {
                VIDEOINFOHEADER_ vh{};
                memcpy(&vh, mt.fmt.data(), sizeof(vh));
                if (vh.bmiHeader.biWidth > 0 && vh.bmiHeader.biWidth <= 8192) w = vh.bmiHeader.biWidth;
                int64_t bh = vh.bmiHeader.biHeight;
                int64_t abh = bh < 0 ? -bh : bh;
                if (abh > 0 && abh <= 8192) {
                    ms.flip = bh > 0;
                    h = (int)abh;
                }
                comp = vh.bmiHeader.biCompression;
                bpp = vh.bmiHeader.biBitCount;
                if (vh.AvgTimePerFrame > 0) atpf = vh.AvgTimePerFrame;
            }
            ms.w = w; ms.h = h;
            st->codecpar->codec_type = AVMEDIA_TYPE_VIDEO;
            st->codecpar->width = w;
            st->codecpar->height = h;
            st->codecpar->bit_rate = bitrate ? (int64_t)bitrate : 500000;
            if (comp == 0 || comp == 3) {
                ms.in_pix = (bpp == 32) ? AV_PIX_FMT_BGRA : AV_PIX_FMT_BGR24;
                const AVCodec *enc = av.avcodec_find_encoder(AV_CODEC_ID_MPEG4);
                if (!enc) return E_FAIL;
                ms.enc = av.avcodec_alloc_context3(enc);
                if (!ms.enc) return E_OUTOFMEMORY;
                ms.enc->width = w; ms.enc->height = h;
                ms.enc->pix_fmt = AV_PIX_FMT_YUV420P;
                int fps = atpf > 0 ? (int)std::clamp<LONGLONG>(10000000 / atpf, 1, 120) : 30;
                ms.enc->time_base = { 1, 1000 };
                ms.enc->framerate = { fps, 1 };
                ms.enc->bit_rate = st->codecpar->bit_rate;
                ms.enc->gop_size = 12;
                if (mux_fmt_->oformat->flags & AVFMT_GLOBALHEADER) ms.enc->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
                if (av.avcodec_open2(ms.enc, enc, nullptr) < 0 ||
                    av.avcodec_parameters_from_context(st->codecpar, ms.enc) < 0) {
                    av.avcodec_free_context(&ms.enc);
                    return E_FAIL;
                }
                ms.sws = av.sws_getContext(w, h, ms.in_pix, w, h, AV_PIX_FMT_YUV420P, SWS_BILINEAR, nullptr, nullptr, nullptr);
                if (!ms.sws) {
                    av.avcodec_free_context(&ms.enc);
                    return E_FAIL;
                }
            } else {
                st->codecpar->codec_tag = comp;
                if (comp == 0x31564D57u) st->codecpar->codec_id = AV_CODEC_ID_WMV1;
                else if (comp == 0x32564D57u) st->codecpar->codec_id = AV_CODEC_ID_WMV2;
                else if (comp == 0x33564D57u) st->codecpar->codec_id = AV_CODEC_ID_WMV3;
                else if (comp == 0x34363248u || comp == 0x31435641u) st->codecpar->codec_id = AV_CODEC_ID_H264;
                else if (comp == 0x47504A4Du) st->codecpar->codec_id = AV_CODEC_ID_MJPEG;
                else st->codecpar->codec_id = AV_CODEC_ID_MPEG4;
            }
        } else {
            WAVEFORMATEX_ wfx{};
            AVCodecID cid = audio_codec_for(mt, wfx);
            st->codecpar->codec_type = AVMEDIA_TYPE_AUDIO;
            st->codecpar->codec_id = cid;
            st->codecpar->sample_rate = (int)wfx.nSamplesPerSec;
            av.av_channel_layout_default(&st->codecpar->ch_layout, std::clamp<int>(wfx.nChannels, 1, 8));
            st->codecpar->bits_per_coded_sample = wfx.wBitsPerSample;
            st->codecpar->block_align = wfx.nBlockAlign;
            st->codecpar->bit_rate = bitrate ? (int64_t)bitrate : (int64_t)wfx.nAvgBytesPerSec * 8;
        }
        if (!tt::try_vec_grow(mux_streams_, mux_streams_.size() + 1u)) {
            if (ms.sws) av.sws_freeContext(ms.sws);
            if (ms.enc) av.avcodec_free_context(&ms.enc);
            return E_OUTOFMEMORY;
        }
        mux_streams_.push_back(ms);
        return S_OK;
    }
    HRESULT write_mux_sample(DWORD input_idx, WORD stream_num, QWORD ts, DWORD flags, const BYTE *data, DWORD len)
    {
        tt::SysvScopedLock ml(mux_lock_);
        if (!mux_fmt_) return S_OK;
        if (mux_streams_.empty()) return S_OK;
        size_t idx = (size_t)input_idx;
        if (stream_num) {
            for (size_t i = 0; i < mux_streams_.size(); i++)
                if (mux_streams_[i].stream_num == stream_num) { idx = i; break; }
        }
        if (idx >= mux_streams_.size()) idx = 0;
        MuxStream &ms = mux_streams_[idx];
        AVStream *st = mux_fmt_->streams[ms.av_idx];
        if (ms.enc && ms.sws) {
            int bpp = (ms.in_pix == AV_PIX_FMT_BGRA) ? 4 : 3;
            int stride = (ms.w * bpp + 3) & ~3;
            if ((uint64_t)stride * (uint64_t)ms.h > (uint64_t)len) return E_INVALIDARG;
            AVFrame *fr = av.av_frame_alloc();
            if (!fr) return E_OUTOFMEMORY;
            fr->format = AV_PIX_FMT_YUV420P;
            fr->width = ms.w;
            fr->height = ms.h;
            if (av.av_frame_get_buffer(fr, 32) < 0) { av.av_frame_free(&fr); return E_OUTOFMEMORY; }
            const uint8_t *src[4] = { ms.flip ? (data + (size_t)stride * (size_t)(ms.h - 1)) : data, nullptr, nullptr, nullptr };
            int slines[4] = { ms.flip ? -stride : stride, 0, 0, 0 };
            av.sws_scale(ms.sws, src, slines, 0, ms.h, fr->data, fr->linesize);
            fr->pts = (int64_t)(ts / 10000ULL);
            int sret = av.avcodec_send_frame(ms.enc, fr);
            av.av_frame_free(&fr);
            if (sret < 0) return E_FAIL;
            AVPacket *pkt = av.av_packet_alloc();
            if (!pkt) return E_OUTOFMEMORY;
            HRESULT hr = S_OK;
            while (av.avcodec_receive_packet(ms.enc, pkt) >= 0) {
                pkt->stream_index = ms.av_idx;
                av.av_packet_rescale_ts(pkt, ms.enc->time_base, st->time_base);
                if (av.av_interleaved_write_frame(mux_fmt_, pkt) < 0) { hr = E_FAIL; break; }
                av.av_packet_unref(pkt);
            }
            av.av_packet_free(&pkt);
            return mux_io_state_.err ? E_FAIL : hr;
        }
        AVPacket *pkt = av.av_packet_alloc();
        if (!pkt) return E_OUTOFMEMORY;
        if (len > (DWORD)INT_MAX || av.av_new_packet(pkt, (int)len) < 0) { av.av_packet_free(&pkt); return E_OUTOFMEMORY; }
        if (len && data) memcpy(pkt->data, data, len);
        pkt->stream_index = ms.av_idx;
        int64_t pts = av.av_rescale_q((int64_t)ts, { 1, 10000000 }, st->time_base);
        pkt->pts = pts;
        pkt->dts = pts;
        if ((flags & WM_SF_CLEANPOINT) || !ms.is_video) pkt->flags |= AV_PKT_FLAG_KEY;
        int r = av.av_interleaved_write_frame(mux_fmt_, pkt);
        av.av_packet_free(&pkt);
        return (r < 0 || mux_io_state_.err) ? E_FAIL : S_OK;
    }
#endif

    HRESULT record_and_write(DWORD input_idx, WORD stream_num, QWORD ts, DWORD flags, INSSBuffer_ *s)
    {
        if (!s || !tt_probe_com_iface(s, 8, true)) return E_INVALIDARG;
        { tt::UnwindLock l(core_.lock); if (!writing_) return NS_E_INVALID_REQUEST; }
        BYTE *buf = nullptr;
        DWORD len = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = s->GetBufferAndLength(&buf, &len); }
        if (hr < 0) {
            { tt::AppCall app; hr = s->GetLength(&len); }
            if (hr < 0) return hr;
        }
        if (len && (!buf || !tt_mem_readable(buf, len))) return E_POINTER;
#ifdef TT_HAVE_FFMPEG
        tt::TryBuf snap;
        if (len && !snap.append(buf, len)) return E_OUTOFMEMORY;
#endif
        {
            tt::UnwindLock l(core_.lock);
            if (!writing_) return NS_E_INVALID_REQUEST;
            sample_count_++;
            byte_count_ += len;
            if (ts > last_ts_) last_ts_ = ts;
        }
#ifdef TT_HAVE_FFMPEG
        return write_mux_sample(input_idx, stream_num, ts, flags, len ? (const BYTE *)snap.data() : nullptr, len);
#else
        (void)input_idx; (void)stream_num; (void)flags;
        return S_OK;
#endif
    }

    static bool safe_copy_media_type(const WM_MEDIA_TYPE_ &m, MediaType &out)
    {
        if (m.cbFormat && (!m.pbFormat || !tt_mem_readable(m.pbFormat, m.cbFormat))) return false;
        return out.set(m) >= 0;
    }

    static bool read_stream_media_type(IWMStreamConfig_ *sc, MediaType &out, DWORD *bitrate, WORD *snum)
    {
        if (!sc) return false;
        if (bitrate) { DWORD br = 0; { tt::AppCall app; sc->GetBitrate(&br); } *bitrate = br; }
        if (snum) { WORD sn = 0; { tt::AppCall app; sc->GetStreamNumber(&sn); } *snum = sn; }
        GUID major{};
        { tt::AppCall app; sc->GetStreamType(&major); }
        out.mt.majortype = major;
        IWMMediaProps_ *mp = nullptr;
        HRESULT hr = wmv_qi(sc, IID_IWMMediaProps, (void **)&mp);
        if (hr >= 0 && mp) {
            tt::UnwindUndo mp_guard(mp, [](void *p) { if (p) tt::com_release_safe(static_cast<IWMMediaProps_ *>(p)); }, /*at_end=*/false);
            if (tt_probe_com_iface(mp, 6, true)) {
                DWORD sz = 0;
                { tt::AppCall app; hr = mp->GetMediaType(nullptr, &sz); }
                if (hr >= 0 && sz >= sizeof(WM_MEDIA_TYPE_)) {
                    GuardedZeroBuf raw(sz);
                    if (raw.p) {
                        DWORD sz2 = sz;
                        { tt::AppCall app; hr = mp->GetMediaType((WM_MEDIA_TYPE_ *)raw.p, &sz2); }
                        if (hr >= 0 && sz2 >= sizeof(WM_MEDIA_TYPE_) && sz2 <= sz)
                            safe_copy_media_type(*(const WM_MEDIA_TYPE_ *)raw.p, out);
                    }
                }
            }
            mp_guard.end();
            tt::com_release_safe(mp);
        }
        return true;
    }

    /* Pin Writer across guest COM calls: normal/SEH Release() when !tt_unwind_ending, host-only CAS unpin on TerminateThread. */
    struct WriterPin {
        Writer *w_;
        tt::UnwindUndo rel_u_;
        tt::UnwindUndo end_u_;
        static void rel_undo(void *p) { if (p) static_cast<Writer *>(p)->Release(); }
        static void end_undo(void *p) { if (p && tt_unwind_ending) static_cast<Writer *>(p)->unpin_if_shared(); }
        __attribute__((always_inline)) explicit WriterPin(Writer *w)
            : w_(w), rel_u_(nullptr, rel_undo, /*at_end=*/false), end_u_(nullptr, end_undo, /*at_end=*/true)
        {
            tt::NoStop s;
            w_->AddRef();
            rel_u_.held(w_);
            end_u_.held(w_);
        }
        __attribute__((always_inline)) ~WriterPin()
        {
            end_u_.back();
            bool need_rel = false;
            {
                tt::NoStop s;
                end_u_.end();
                rel_u_.end();
                need_rel = !w_->unpin_if_shared();
            }
            if (need_rel) w_->Release();
        }
        WriterPin(const WriterPin &) = delete;
        WriterPin &operator=(const WriterPin &) = delete;
    };

    class Advanced final : public TearOff<IWMWriterAdvanced3_> {
        Writer *w_;
    public:
        explicit Advanced(Writer *w) : TearOff(w), w_(w) {}
        HRESULT WINAPI GetSinkCount(DWORD *pc) override
        {
            if (!pc || !tt_mem_writable(pc, sizeof(*pc))) return E_POINTER;
            DWORD n = 0;
            { tt::UnwindLock l(w_->core_.lock); n = (DWORD)w_->sinks_.size(); }
            return tt::com_poke_u32_ms(pc, n) ? S_OK : E_POINTER;
        }
        static void sink_reader_host_undo(void *p)
        {
            Writer *w = (Writer *)p;
            if (!w) return;
            tt::PlainAnyLock l(w->core_.lock);
            if (w->sink_readers_) --w->sink_readers_;
        }
        static void sink_retired_drain_undo(void *p)
        {
            Writer *w = (Writer *)p;
            if (!w || tt_unwind_ending) return;
            tt::UnwindUndo retry(w, sink_retired_drain_undo, /*at_end=*/false);
            for (;;) {
                tt::IUnknown *r = nullptr;
                {
                    tt::UnwindLock l(w->core_.lock);
                    if (w->sink_readers_ || w->sink_retired_.empty()) break;
                    r = w->sink_retired_.back();
                    w->sink_retired_.pop_back();
                }
                if (r) tt::com_release_safe(r);
            }
            retry.end();
        }
        HRESULT WINAPI GetSink(DWORD idx, tt::IUnknown **pp) override
        {
            if (!tt::com_clear(pp)) return E_POINTER;
            WriterPin self_pin(w_);
            tt::IUnknown *s = nullptr;
            tt::UnwindUndo drain_guard((void *)nullptr, sink_retired_drain_undo, /*at_end=*/false);
            tt::UnwindUndo reader_guard((void *)nullptr, sink_reader_host_undo, /*at_end=*/true);
            {
                tt::NoStop ns;
                tt::UnwindLock l(w_->core_.lock);
                if (idx >= w_->sinks_.size()) return E_INVALIDARG;
                s = w_->sinks_[idx];
                w_->sink_readers_++;
                drain_guard.held(w_);
                reader_guard.held(w_);
            }
            tt::CallRefs sref;
            if (s && tt::com_addref_safe(s))
                sref.hold(s, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
            else
                s = nullptr;
            bool need_drain = false;
            {
                tt::NoStop ns;
                tt::UnwindLock l(w_->core_.lock);
                reader_guard.end();
                drain_guard.end();
                need_drain = (!--w_->sink_readers_) && !w_->sink_retired_.empty();
            }
            if (need_drain) sink_retired_drain_undo(w_);
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), s)) return E_POINTER;
            if (s) sref.give(s);
            return S_OK;
        }
        HRESULT WINAPI AddSink(tt::IUnknown *s) override
        {
            if (!s || !tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
            WriterPin self_pin(w_);
            tt::CallRefs refs;
            { tt::AppCall app; s->AddRef(); }
            refs.hold(s, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            bool need_drain = false;
            {
                tt::UnwindLock l(w_->core_.lock);
                if (!tt::try_vec_grow(w_->sinks_, w_->sinks_.size() + 1)) return E_OUTOFMEMORY;
                w_->sinks_.push_back(s);
                refs.give(s);
                need_drain = !w_->sink_readers_ && !w_->sink_retired_.empty();
            }
            if (need_drain) sink_retired_drain_undo(w_);
            return S_OK;
        }
        HRESULT WINAPI RemoveSink(tt::IUnknown *s) override
        {
            if (!s) return E_INVALIDARG;
            WriterPin self_pin(w_);
            tt::IUnknown *removed = nullptr;
            bool retired = false;
            bool need_drain = false;
            {
                tt::UnwindLock l(w_->core_.lock);
                for (auto it = w_->sinks_.begin(); it != w_->sinks_.end(); ++it) {
                    if (*it == s) {
                        if (w_->sink_readers_) {
                            if (!tt::try_vec_grow(w_->sink_retired_, w_->sink_retired_.size() + 1u))
                                return E_OUTOFMEMORY;
                            removed = *it;
                            w_->sinks_.erase(it);
                            w_->sink_retired_.push_back(removed);
                            retired = true;
                        } else {
                            removed = *it;
                            w_->sinks_.erase(it);
                        }
                        break;
                    }
                }
                need_drain = !w_->sink_readers_ && !w_->sink_retired_.empty();
            }
            if (!removed) {
                if (need_drain) sink_retired_drain_undo(w_);
                return E_INVALIDARG;
            }
            tt::CallRefs rels;
            if (!retired) rels.hold(removed, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
            if (need_drain) sink_retired_drain_undo(w_);
            return S_OK;
        }
        HRESULT WINAPI WriteStreamSample(WORD snum, QWORD ts, DWORD, QWORD, DWORD flags, INSSBuffer_ *s) override
        {
            return w_->record_and_write(0, snum, ts, flags, s);
        }
        HRESULT WINAPI SetLiveSource(BOOL f) override { tt::UnwindLock l(w_->core_.lock); w_->live_ = f != 0; return S_OK; }
        HRESULT WINAPI IsRealTime(BOOL *f) override { if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER; BOOL v; { tt::UnwindLock l(w_->core_.lock); v = w_->live_; } return tt::com_poke_u32_ms((uint32_t *)f, (uint32_t)v) ? S_OK : E_POINTER; }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetWriterTime(QWORD *t) override { if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER; QWORD v; { tt::UnwindLock l(w_->core_.lock); v = w_->last_ts_; } return tt_poke_copy(t, &v, sizeof(v)) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetStatistics(WORD, void *st) override
        {
            if (!st || !tt_mem_writable(st, sizeof(WM_WRITER_STATISTICS_))) return E_POINTER;
            WM_WRITER_STATISTICS_ out{};
            {
                tt::UnwindLock l(w_->core_.lock);
                out.qwSampleCount = w_->sample_count_;
                out.qwByteCount = w_->byte_count_;
                if (w_->last_ts_ > 0) {
                    double sec = (double)w_->last_ts_ / 10000000.0;
                    double bps = ((double)w_->byte_count_ * 8.0) / sec;
                    double sps = ((double)w_->sample_count_ * 1000.0) / sec;
                    out.dwCurrentBitrate = out.dwAverageBitrate = bps >= (double)UINT32_MAX ? UINT32_MAX : (DWORD)bps;
                    out.dwCurrentSampleRate = out.dwAverageSampleRate = sps >= (double)UINT32_MAX ? UINT32_MAX : (DWORD)sps;
                }
            }
            return tt_poke_copy(st, &out, sizeof out) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI SetSyncTolerance(DWORD ms) override { tt::UnwindLock l(w_->core_.lock); w_->sync_tol_ = ms; return S_OK; }
        HRESULT WINAPI GetSyncTolerance(DWORD *ms) override { if (!ms || !tt_mem_writable(ms, sizeof(*ms))) return E_POINTER; DWORD v; { tt::UnwindLock l(w_->core_.lock); v = w_->sync_tol_; } return tt::com_poke_u32_ms(ms, v) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetInputSetting(DWORD input, const WCHAR *name, int *type, BYTE *val, WORD *len) override
        {
            if (!name || !type || !len) return E_INVALIDARG;
            WORD cap = 0;
            if (!tt_mem_writable(type, sizeof(*type)) || !tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&cap, len, sizeof(cap))) return E_POINTER;
            std::u16string nw;
            std::string key;
            bool oom = false;
            if (!tt_peek_guest_wstr(name, nw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (nw.empty()) return E_INVALIDARG;
            asm volatile("" : "+r"(cap));
            if (val && cap && !tt_mem_writable(val, cap)) return E_POINTER;
            if (!tt_u16_to_utf8(nw, key)) return E_OUTOFMEMORY;
            int snap_type = 0;
            std::vector<BYTE> snap_val;
            bool found = false;
            {
                tt::UnwindLock l(w_->core_.lock);
                for (const auto &is : w_->input_settings_) {
                    if (is.input != input || is.name != key) continue;
                    snap_type = is.type;
                    if (!tt::try_vec_grow(snap_val, is.val.size())) return E_OUTOFMEMORY;
                    snap_val.assign(is.val.begin(), is.val.end());
                    found = true;
                    break;
                }
            }
            if (!found) return ASF_E_NOTFOUND;
            WORD out_len = (WORD)snap_val.size();
            if (val && cap < snap_val.size()) return tt_poke_copy(len, &out_len, sizeof(out_len)) ? ASF_E_BUFFERTOOSMALL : E_POINTER;
            if (!tt_poke_copy(type, &snap_type, sizeof(snap_type)) || !tt_poke_copy(len, &out_len, sizeof(out_len))) return E_POINTER;
            if (val && !snap_val.empty() && !tt_poke_copy(val, snap_val.data(), snap_val.size())) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI SetInputSetting(DWORD input, const WCHAR *name, int type, const BYTE *val, WORD len) override
        {
            if (!name || type < T_DWORD || type > T_GUID) return E_INVALIDARG;
            std::u16string nw;
            std::string key;
            bool oom = false;
            if (!tt_peek_guest_wstr(name, nw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (nw.empty()) return E_INVALIDARG;
            if (len && (!val || !tt_mem_readable(val, len))) return E_INVALIDARG;
            if (!tt_u16_to_utf8(nw, key)) return E_OUTOFMEMORY;
            std::vector<BYTE> data;
            if (len) {
                if (!tt::try_vec_grow(data, len)) return E_OUTOFMEMORY;
                data.resize(len);
                if (!tt_peek_copy(data.data(), val, len)) return E_INVALIDARG;
            }
            tt::UnwindLock l(w_->core_.lock);
            for (auto &is : w_->input_settings_) {
                if (is.input == input && is.name == key) { is.type = type; is.val = std::move(data); return S_OK; }
            }
            if (!tt::try_vec_grow(w_->input_settings_, w_->input_settings_.size() + 1)) return E_OUTOFMEMORY;
            w_->input_settings_.push_back({ input, std::move(key), type, std::move(data) });
            return S_OK;
        }
        HRESULT WINAPI GetStatisticsEx(WORD, void *st) override
        {
            if (!st || !tt_mem_writable(st, sizeof(WM_WRITER_STATISTICS_EX_))) return E_POINTER;
            WM_WRITER_STATISTICS_EX_ out{};
            {
                tt::UnwindLock l(w_->core_.lock);
                if (w_->last_ts_ > 0) {
                    double sec = (double)w_->last_ts_ / 10000000.0;
                    double bps = ((double)w_->byte_count_ * 8.0) / sec;
                    out.dwBitratePlusOverhead = bps >= (double)UINT32_MAX ? UINT32_MAX : (DWORD)bps;
                }
            }
            return tt_poke_copy(st, &out, sizeof out) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI SetNonBlocking() override { return S_OK; }
    } adv_{ this };

    class Preprocess final : public TearOff<IWMWriterPreprocess_> {
        Writer *w_;
        PreState *find_pre(DWORD input, bool create)
        {
            for (auto &p : w_->pre_states_) if (p.input == input) return &p;
            if (!create) return nullptr;
            if (!tt::try_vec_grow(w_->pre_states_, w_->pre_states_.size() + 1u)) return nullptr;
            w_->pre_states_.push_back({ input, 0, false });
            return &w_->pre_states_.back();
        }
    public:
        explicit Preprocess(Writer *w) : TearOff(w), w_(w) {}
        HRESULT WINAPI GetMaxPreprocessingPasses(DWORD, DWORD, DWORD *p) override { if (!p) return E_POINTER; return tt::com_poke_u32_ms(p, 1u) ? S_OK : E_POINTER; }
        HRESULT WINAPI SetNumPreprocessingPasses(DWORD input, DWORD, DWORD passes) override
        {
            if (passes > 1) return E_INVALIDARG;
            tt::UnwindLock l(w_->core_.lock);
            PreState *ps = find_pre(input, true);
            if (!ps) return E_OUTOFMEMORY;
            ps->passes = passes;
            return S_OK;
        }
        HRESULT WINAPI BeginPreprocessingPass(DWORD input, DWORD) override
        {
            tt::UnwindLock l(w_->core_.lock);
            PreState *ps = find_pre(input, false);
            if (!ps || !ps->passes || ps->in_pass) return NS_E_INVALID_REQUEST;
            ps->in_pass = true;
            return S_OK;
        }
        HRESULT WINAPI PreprocessSample(DWORD input, QWORD, DWORD, INSSBuffer_ *sample) override
        {
            if (!sample || !tt_probe_com_iface(sample, 8, true)) return E_INVALIDARG;
            tt::UnwindLock l(w_->core_.lock);
            PreState *ps = find_pre(input, false);
            if (!ps || !ps->in_pass) return NS_E_INVALID_REQUEST;
            return S_OK;
        }
        HRESULT WINAPI EndPreprocessingPass(DWORD input, DWORD) override
        {
            tt::UnwindLock l(w_->core_.lock);
            PreState *ps = find_pre(input, false);
            if (!ps || !ps->in_pass) return NS_E_INVALID_REQUEST;
            ps->in_pass = false;
            return S_OK;
        }
    } pre_{ this };

public:
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<Writer *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            for (;;) {
                tt::IUnknown *s = nullptr;
                tt::ComBoxNode<IWMProfile_> *prof = nullptr;
                {
                    tt::UnwindLock l(self->core_.lock);
                    if (!self->sinks_.empty()) {
                        s = self->sinks_.back();
                        self->sinks_.pop_back();
                    } else if (!self->sink_retired_.empty()) {
                        s = self->sink_retired_.back();
                        self->sink_retired_.pop_back();
                    } else if (self->profile_) {
                        prof = self->profile_;
                        self->profile_ = nullptr;
                    }
                }
                if (s) tt::com_release_safe(s);
                else if (prof) prof->unpin();
                else break;
            }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(Writer *p) { destroy_cb(p); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }
    bool unpin_if_shared()
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 1) {
            if (__atomic_compare_exchange_n(&refs_, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ~Writer()
    {
#ifdef TT_HAVE_FFMPEG
        { tt::SysvScopedLock ml(mux_lock_); free_mux_locked(false, nullptr); }
#endif
        pthread_mutex_destroy(&mux_lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        void *res = nullptr;
        if (g == IID_IUnknown || g == IID_IWMWriter) res = static_cast<IWMWriter_ *>(this);
        else if (g == IID_IWMWriterAdvanced || g == IID_IWMWriterAdvanced2 || g == IID_IWMWriterAdvanced3) res = static_cast<IWMWriterAdvanced3_ *>(&adv_);
        else if (g == IID_IWMWriterPreprocess) res = static_cast<IWMWriterPreprocess_ *>(&pre_);
        else if (g == IID_IWMHeaderInfo || g == IID_IWMHeaderInfo2 || g == IID_IWMHeaderInfo3) res = static_cast<IWMHeaderInfo3_ *>(&header_);
        if (res) {
            AddRef();
            if (!tt::com_poke_ptr_ms(out, res)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI SetProfileByID(const GUID &id) override
    {
        if (!tt_probe_guid_ref(id)) return E_INVALIDARG;
        return E_INVALIDARG; /* 0 system profiles */
    }
    HRESULT WINAPI SetProfile(IWMProfile_ *p) override
    {
        if (!p || !tt_probe_com_iface(p, 21, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        auto *box = tt::ComBoxNode<IWMProfile_>::retain(p);
        if (!box) return E_OUTOFMEMORY;
        tt::ComBoxNode<IWMProfile_> *old = nullptr;
        { tt::UnwindLock l(core_.lock); old = profile_; profile_ = box; input_types_.clear(); }
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI SetOutputFilename(const WCHAR *fn) override
    {
        if (!fn) return E_INVALIDARG;
        std::u16string path;
        bool oom = false;
        if (!tt_peek_guest_wstr(fn, path, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (path.empty()) return E_INVALIDARG;
        tt::UnwindLock l(core_.lock);
        output_path_ = std::move(path);
        return S_OK;
    }
    static void unpin_prof_unwind(void *p) { if (p) static_cast<tt::ComBoxNode<IWMProfile_> *>(p)->unpin(); }
    static void release_sc_unwind(void *p) { if (p) tt::com_release_safe(static_cast<IWMStreamConfig_ *>(p)); }
    static void writer_start_undo(void *p)
    {
        Writer *w = (Writer *)p;
        if (!w) return;
        tt::PlainAnyLock l(w->core_.lock);
        w->starting_ = false;
    }
    HRESULT WINAPI GetInputCount(DWORD *pc) override
    {
        if (!pc || !tt_mem_writable(pc, sizeof(*pc))) return E_POINTER;
        tt::UnwindUndo prof_guard((void *)nullptr, unpin_prof_unwind, /*at_end=*/false);
        tt::ComBoxNode<IWMProfile_> *p = nullptr;
        {
            tt::UnwindLock l(core_.lock);
            p = profile_;
            if (p) { p->pin(); prof_guard.held(p); }
        }
        if (!p) return NS_E_INVALID_REQUEST;
        DWORD cnt = 0;
        { tt::AppCall app; p->ptr->GetStreamCount(&cnt); }
        prof_guard.end();
        p->unpin();
        return tt::com_poke_u32_ms(pc, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetInputProps(DWORD idx, IWMMediaProps_ **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        tt::UnwindUndo prof_guard((void *)nullptr, unpin_prof_unwind, /*at_end=*/false);
        tt::ComBoxNode<IWMProfile_> *p = nullptr;
        MediaType cached;
        bool has_cached = false;
        {
            tt::UnwindLock l(core_.lock);
            p = profile_;
            if (p) { p->pin(); prof_guard.held(p); }
            if (idx < input_types_.size() && !(input_types_[idx].mt.majortype == GUID{})) {
                cached = input_types_[idx];
                has_cached = true;
            }
        }
        if (!p) return NS_E_INVALID_REQUEST;
        DWORD cnt = 0;
        { tt::AppCall app; p->ptr->GetStreamCount(&cnt); }
        if (idx >= cnt) { prof_guard.end(); p->unpin(); return E_INVALIDARG; }
        WORD snum = (WORD)(idx + 1);
        if (!has_cached) {
            IWMStreamConfig_ *sc = nullptr;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = p->ptr->GetStream(idx, &sc); }
            if (hr >= 0 && sc) {
                tt::UnwindUndo sc_guard(sc, release_sc_unwind, /*at_end=*/false);
                if (tt_probe_com_iface(sc, 14, true))
                    read_stream_media_type(sc, cached, nullptr, &snum);
                sc_guard.end();
                tt::com_release_safe(sc);
            }
        }
        prof_guard.end();
        p->unpin();
        auto *op = new (std::nothrow) OutputProps(cached, snum);
        if (!op) return E_OUTOFMEMORY;
        return tt::com_publish_owned(pp, static_cast<IWMMediaProps_ *>(op));
    }
    HRESULT WINAPI SetInputProps(DWORD idx, IWMMediaProps_ *props) override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        tt::UnwindUndo prof_guard((void *)nullptr, unpin_prof_unwind, /*at_end=*/false);
        tt::ComBoxNode<IWMProfile_> *p = nullptr;
        {
            tt::UnwindLock l(core_.lock);
            p = profile_;
            if (p) { p->pin(); prof_guard.held(p); }
        }
        if (!p) return NS_E_INVALID_REQUEST;
        DWORD cnt = 0;
        { tt::AppCall app; p->ptr->GetStreamCount(&cnt); }
        prof_guard.end();
        p->unpin();
        cnt = std::min<DWORD>(cnt, 127u);
        if (idx >= cnt) return E_INVALIDARG;
        if (!props) return S_OK;
        if (!tt_probe_com_iface(props, 6, true)) return E_INVALIDARG;
        DWORD sz = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = props->GetMediaType(nullptr, &sz); }
        if (hr < 0 || sz < sizeof(WM_MEDIA_TYPE_)) return E_INVALIDARG;
        GuardedZeroBuf raw(sz);
        if (!raw.p) return E_OUTOFMEMORY;
        DWORD sz2 = sz;
        { tt::AppCall app; hr = props->GetMediaType((WM_MEDIA_TYPE_ *)raw.p, &sz2); }
        if (hr < 0) return hr;
        if (sz2 < sizeof(WM_MEDIA_TYPE_) || sz2 > sz) return E_INVALIDARG;
        MediaType mt;
        if (!safe_copy_media_type(*(const WM_MEDIA_TYPE_ *)raw.p, mt)) return E_INVALIDARG;
        tt::UnwindLock l(core_.lock);
        if (input_types_.size() <= idx) {
            if (!tt::try_vec_grow(input_types_, (size_t)idx + 1u)) return E_OUTOFMEMORY;
            input_types_.resize(idx + 1);
        }
        input_types_[idx] = std::move(mt);
        return S_OK;
    }
    HRESULT WINAPI GetInputFormatCount(DWORD idx, DWORD *pc) override
    {
        if (!pc || !tt::com_poke_u32_ms(pc, 0u)) return E_POINTER;
        DWORD cnt = 0;
        HRESULT hr = GetInputCount(&cnt);
        if (hr < 0) return hr;
        if (idx >= cnt) return E_INVALIDARG;
        return tt::com_poke_u32_ms(pc, 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetInputFormat(DWORD idx, DWORD fmt_idx, IWMMediaProps_ **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        if (fmt_idx != 0) return E_INVALIDARG;
        return GetInputProps(idx, pp);
    }
    HRESULT WINAPI BeginWriting() override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        tt::UnwindUndo prof_guard((void *)nullptr, unpin_prof_unwind, /*at_end=*/false);
        tt::UnwindUndo start_guard((void *)nullptr, writer_start_undo, /*at_end=*/true);
        struct StreamDesc { MediaType mt; DWORD bitrate = 0; WORD snum = 0; };
        struct BeginCtx {
            std::u16string out_path;
            std::vector<MediaType> overrides;
            std::vector<StreamDesc> descs;
        };
        auto *ctx = new (std::nothrow) BeginCtx();
        if (!ctx) return E_OUTOFMEMORY;
        self_pin.hold(ctx, [](void *p) { delete static_cast<BeginCtx *>(p); });
        tt::ComBoxNode<IWMProfile_> *prof = nullptr;
        {
            tt::NoStop ns;
            tt::UnwindLock l(core_.lock);
            if (writing_ || starting_) return NS_E_INVALID_REQUEST;
            if (!tt::try_str_reserve(ctx->out_path, output_path_.size()) ||
                !tt::try_vec_grow(ctx->overrides, input_types_.size()))
                return E_OUTOFMEMORY;
            for (const auto &src_mt : input_types_) {
                MediaType cp = src_mt;
                if (!src_mt.fmt.empty() && cp.fmt.empty()) return E_OUTOFMEMORY;
                ctx->overrides.push_back(std::move(cp));
            }
            ctx->out_path.assign(output_path_);
            starting_ = true;
            start_guard.held(this);
            prof = profile_;
            if (prof) { prof->pin(); prof_guard.held(prof); }
        }
        auto cancel_start = [&] { tt::NoStop ns; tt::UnwindLock l(core_.lock); start_guard.end(); starting_ = false; };
        if (prof) {
            DWORD cnt = 0;
            { tt::AppCall app; prof->ptr->GetStreamCount(&cnt); }
            cnt = std::min<DWORD>(cnt, 127u);
            for (DWORD i = 0; i < cnt; i++) {
                ctx->descs.emplace_back();
                StreamDesc &sd = ctx->descs.back();
                IWMStreamConfig_ *sc = nullptr;
                HRESULT hr = E_FAIL;
                { tt::AppCall app; hr = prof->ptr->GetStream(i, &sc); }
                if (hr >= 0 && sc) {
                    tt::UnwindUndo sc_guard(sc, release_sc_unwind, /*at_end=*/false);
                    if (tt_probe_com_iface(sc, 14, true))
                        read_stream_media_type(sc, sd.mt, &sd.bitrate, &sd.snum);
                    sc_guard.end();
                    tt::com_release_safe(sc);
                }
                if (i < ctx->overrides.size() && !(ctx->overrides[i].mt.majortype == GUID{}))
                    sd.mt = ctx->overrides[i];
                if (sd.mt.mt.majortype == GUID{}) sd.mt.mt.majortype = MFMediaType_Audio;
            }
            prof_guard.end();
            prof->unpin();
        }
        if (!ctx->out_path.empty()) {
            char *upath = tt_mf_unix_url((const WCHAR *)ctx->out_path.c_str());
            if (!upath) { cancel_start(); return E_INVALIDARG; }
            int fd = wmv_open_regular_out(upath, O_RDWR | O_CREAT | O_TRUNC, 0666);
            int saved = errno;
            free(upath);
            if (fd < 0) { cancel_start(); return (HRESULT)(0x80070000u | tt_errno_to_win(saved)); }
#ifdef TT_HAVE_FFMPEG
            if (!tt_av_load()) { close(fd); cancel_start(); return E_FAIL; }
            HRESULT mhr = S_OK;
            {
                tt::SysvScopedLock ml(mux_lock_);
                free_mux_locked(false, nullptr);
                mux_io_state_.fd = fd;
                mux_io_state_.err = false;
                if (av.avformat_alloc_output_context2(&mux_fmt_, nullptr, "asf", nullptr) < 0 || !mux_fmt_) {
                    mux_fmt_ = nullptr;
                    free_mux_locked(false, nullptr);
                    mhr = E_FAIL;
                }
                if (mhr == S_OK) {
                    unsigned char *iobuf = (unsigned char *)av.av_malloc(65536);
                    if (!iobuf) { free_mux_locked(false, nullptr); mhr = E_OUTOFMEMORY; }
                    else {
                        mux_io_ = av.avio_alloc_context(iobuf, 65536, 1, &mux_io_state_, nullptr,
                                                        (decltype(AVIOContext::write_packet))mux_write_cb, mux_seek_cb);
                        if (!mux_io_) { av.av_free(iobuf); free_mux_locked(false, nullptr); mhr = E_OUTOFMEMORY; }
                    }
                }
                if (mhr == S_OK) {
                    mux_fmt_->pb = mux_io_;
                    mux_fmt_->flags |= AVFMT_FLAG_CUSTOM_IO;
                    if (ctx->descs.empty()) {
                        if (!tt::try_vec_grow(ctx->descs, 1u)) {
                            free_mux_locked(false, nullptr);
                            mhr = E_OUTOFMEMORY;
                        } else {
                            StreamDesc def{};
                            def.mt.mt.majortype = MFMediaType_Audio;
                            def.snum = 1;
                            ctx->descs.push_back(std::move(def));
                        }
                    }
                    if (mhr == S_OK) for (const auto &sd : ctx->descs) {
                        HRESULT shr = add_mux_stream_locked(sd.mt, sd.bitrate, sd.snum);
                        if (shr < 0) { free_mux_locked(false, nullptr); mhr = shr; break; }
                    }
                }
                if (mhr == S_OK && (av.avformat_write_header(mux_fmt_, nullptr) < 0 || mux_io_state_.err)) {
                    free_mux_locked(false, nullptr);
                    mhr = E_FAIL;
                }
            }
            if (mhr < 0) { cancel_start(); return mhr; }
#else
            close(fd);
            cancel_start();
            return E_NOTIMPL;
#endif
        }
        tt::NoStop ns;
        tt::UnwindLock l(core_.lock);
        start_guard.end();
        starting_ = false;
        writing_ = true;
        sample_count_ = byte_count_ = last_ts_ = 0;
        return S_OK;
    }
    HRESULT WINAPI EndWriting() override
    {
        WriterPin self_pin(this);
        tt::CallRefs sink_refs;
        tt::BoxVec<tt::IUnknown *> sink_snap_b;
        tt::BoxVec<tt::IUnknown *> live_sinks_b;
        if (!sink_snap_b.v || !live_sinks_b.v) return E_OUTOFMEMORY;
        auto &sink_snap = *sink_snap_b.v;
        auto &live_sinks = *live_sinks_b.v;
        tt::UnwindUndo drain_guard((void *)nullptr, Advanced::sink_retired_drain_undo, /*at_end=*/false);
        tt::UnwindUndo reader_guard((void *)nullptr, Advanced::sink_reader_host_undo, /*at_end=*/true);
        for (;;) {
            size_t need = 0;
            {
                tt::NoStop ns;
                tt::UnwindLock l(core_.lock);
                if (!writing_) return NS_E_INVALID_REQUEST;
                if (sink_snap.capacity() < sinks_.size()) {
                    need = sinks_.size();
                } else {
                    writing_ = false;
                    sink_snap.assign(sinks_.begin(), sinks_.end());
                    if (!sink_snap.empty()) {
                        sink_readers_++;
                        drain_guard.held(this);
                        reader_guard.held(this);
                    }
                    break;
                }
            }
            if (!tt::try_vec_grow(sink_snap, need)) return E_OUTOFMEMORY;
        }
        if (!sink_snap.empty()) {
            for (tt::IUnknown *s : sink_snap) {
                if (s && tt::com_addref_safe(s)) {
                    sink_refs.hold(s, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                    if (tt::try_vec_grow(live_sinks, live_sinks.size() + 1)) live_sinks.push_back(s);
                }
            }
            bool need_drain = false;
            {
                tt::NoStop ns;
                tt::UnwindLock l(core_.lock);
                reader_guard.end();
                drain_guard.end();
                need_drain = (!--sink_readers_) && !sink_retired_.empty();
            }
            if (need_drain) Advanced::sink_retired_drain_undo(this);
        }
        bool io_err = false;
#ifdef TT_HAVE_FFMPEG
        { tt::SysvScopedLock ml(mux_lock_); free_mux_locked(true, &io_err); }
#endif
        for (tt::IUnknown *s : live_sinks) {
            IWMWriterSink_ *ws = nullptr;
            HRESULT qhr = wmv_qi(s, IID_IWMWriterSink, (void **)&ws);
            if (qhr >= 0 && ws && tt_probe_com_iface(ws, 8, true)) {
                sink_refs.hold(ws, [](void *x) { tt::com_release_safe(static_cast<IWMWriterSink_ *>(x)); });
                { tt::AppCall app; ws->OnEndWriting(); }
                sink_refs.undo(ws);
            }
        }
        return io_err ? E_FAIL : S_OK;
    }
    HRESULT WINAPI AllocateSample(DWORD sz, INSSBuffer_ **pp) override
    {
        if (!pp) return E_POINTER;
        if (!tt::com_clear(pp)) return E_POINTER;
        auto *b = new (std::nothrow) Buffer(sz);
        if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }   /* M2: the payload malloc too */
        return tt::com_publish_owned(pp, static_cast<INSSBuffer_ *>(b));
    }
    HRESULT WINAPI WriteSample(DWORD input, QWORD ts, DWORD flags, INSSBuffer_ *s) override
    {
        return record_and_write(input, 0, ts, flags, s);
    }
    HRESULT WINAPI Flush() override
    {
        int dup_fd = -1;
        int sync_err = 0;
        bool had_err = false;
        tt::UnwindUndo fd_undo((void *)nullptr, [](void *p) {
            if (!p) return;
            int saved = errno;
            close((int)(intptr_t)p - 1);
            errno = saved;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock ml(mux_lock_);
#ifdef TT_HAVE_FFMPEG
            if (mux_fmt_ && av.av_interleaved_write_frame(mux_fmt_, nullptr) < 0) return E_FAIL;
#endif
            if (mux_io_state_.fd >= 0) {
                dup_fd = fcntl(mux_io_state_.fd, F_DUPFD_CLOEXEC, 0);
                if (dup_fd >= 0) fd_undo.held((void *)(intptr_t)(dup_fd + 1));
                else sync_err = tt_fd_sync(mux_io_state_.fd, true);   /* no free descriptor */
            }
            had_err = mux_io_state_.err;
        }
        if (dup_fd >= 0) {
            sync_err = tt_fd_sync(dup_fd, true);
            tt_nosuspend_enter();
            fd_undo.end();
            close(dup_fd);
            tt_nosuspend_leave();
        }
        return (sync_err != 0 || had_err) ? E_FAIL : S_OK;
    }
};

class Indexer final : public tt::Com<Indexer, IWMIndexer2_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMIndexer, &IID_IWMIndexer2 }); }
    HRESULT WINAPI StartIndexing(const WCHAR *url, tt::IUnknown *cb, void *ctx) override
    {
        if (!url || !cb || !tt_probe_com_iface(cb, 3, true)) return E_INVALIDARG;
        std::u16string uw;
        bool oom = false;
        if (!tt_peek_guest_wstr(url, uw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (uw.empty()) return E_INVALIDARG;
        char *u = tt_mf_unix_url((const WCHAR *)uw.c_str());
        if (!u) return E_INVALIDARG;
        struct stat st{};
        bool exists = (stat(u, &st) == 0);
        free(u);
        if (!exists) return (HRESULT)0x80070002;
        IWMReaderCallback_ *scb = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        qhr = wmv_qi(cb, IID_IWMStatusCallback, (void **)&scb);
        if (qhr < 0 || !scb) qhr = wmv_qi(cb, IID_IWMReaderCallback, (void **)&scb);
        if (qhr >= 0 && scb && tt_probe_com_iface(scb, 4, true)) {
            tt::CallRefs refs;
            refs.hold(scb, [](void *x) { tt::com_release_safe(static_cast<IWMReaderCallback_ *>(x)); });
            DWORD zero = 0, pct = 100;
            {
                tt::AppCall app;
                scb->OnStatus(WMT_STARTED, S_OK, T_DWORD, (BYTE *)&zero, ctx);
                scb->OnStatus(WMT_INDEX_PROGRESS, S_OK, T_DWORD, (BYTE *)&pct, ctx);
                scb->OnStatus(WMT_CLOSED, S_OK, T_DWORD, (BYTE *)&zero, ctx);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Cancel() override { return S_OK; }
    HRESULT WINAPI Configure(WORD, int, void *, void *) override { return S_OK; }
};

class WriterFileSink final : public tt::Com<WriterFileSink, IWMWriterFileSink_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    int fd_ = -1;
    bool write_err_ = false;
public:
    ~WriterFileSink()
    {
        if (fd_ >= 0) close(fd_);
        pthread_mutex_destroy(&lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMWriterSink, &IID_IWMWriterFileSink }); }
    HRESULT WINAPI OnHeader(INSSBuffer_ *hdr) override
    {
        if (!hdr) return S_OK;
        if (!tt_probe_com_iface(hdr, 8, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        BYTE *buf = nullptr; DWORD len = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = hdr->GetBufferAndLength(&buf, &len); }
        if (hr < 0) return hr;
        if (len && (!buf || !tt_mem_readable(buf, len))) return E_POINTER;
        tt::SysvScopedLock l(lock_);
        if (fd_ < 0 || !len) return S_OK;
        struct stat st{};
        bool empty = (fstat(fd_, &st) == 0 && st.st_size == 0);
        if (!tt_pwrite_all(fd_, buf, len, 0)) { write_err_ = true; return E_FAIL; }
        if (empty) lseek(fd_, (off_t)len, SEEK_SET);
        return S_OK;
    }
    HRESULT WINAPI IsRealTime(BOOL *rt) override { if (!rt) return E_POINTER; return tt::com_poke_u32_ms((uint32_t *)rt, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI AllocateDataUnit(DWORD sz, INSSBuffer_ **u) override
    {
        if (!u) return E_POINTER;
        if (!tt::com_clear(u)) return E_POINTER;
        auto *b = new (std::nothrow) Buffer(sz);
        if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(u, static_cast<INSSBuffer_ *>(b));
    }
    HRESULT WINAPI OnDataUnit(INSSBuffer_ *u) override
    {
        if (!u || !tt_probe_com_iface(u, 8, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        BYTE *buf = nullptr; DWORD len = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = u->GetBufferAndLength(&buf, &len); }
        if (hr < 0) return hr;
        if (len && (!buf || !tt_mem_readable(buf, len))) return E_POINTER;
        tt::SysvScopedLock l(lock_);
        if (fd_ < 0 || !len) return S_OK;
        if (!tt_write_all_fd(fd_, buf, len)) { write_err_ = true; return E_FAIL; }
        return S_OK;
    }
    HRESULT WINAPI OnEndWriting() override
    {
        int fd = -1;
        bool err = false;
        {
            tt::SysvScopedLock l(lock_);
            fd = fd_; fd_ = -1;
            err = write_err_;
            write_err_ = false;
        }
        if (fd >= 0) {
            int ce = tt_fd_close_error(fd);
            if (close(fd) != 0 || ce != 0) err = true;
        }
        return err ? E_FAIL : S_OK;
    }
    HRESULT WINAPI Open(const WCHAR *fn) override
    {
        if (!fn) return E_INVALIDARG;
        std::u16string fw;
        bool oom = false;
        if (!tt_peek_guest_wstr(fn, fw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (fw.empty()) return E_INVALIDARG;
        char *u = tt_mf_unix_url((const WCHAR *)fw.c_str());
        if (!u) return E_INVALIDARG;
        int fd = wmv_open_regular_out(u, O_WRONLY | O_CREAT | O_TRUNC, 0666);
        int saved = errno;
        free(u);
        if (fd < 0) return (HRESULT)(0x80070000u | tt_errno_to_win(saved));
        int old = -1;
        {
            tt::SysvScopedLock l(lock_);
            old = fd_; fd_ = fd;
            write_err_ = false;
        }
        if (old >= 0) close(old);
        return S_OK;
    }
};

class WriterNetworkSink final : public tt::Com<WriterNetworkSink, IWMWriterNetworkSink_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD max_clients_ = 5;
    int proto_ = 0;
    DWORD port_ = 0;
    bool open_ = false;
public:
    ~WriterNetworkSink() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMWriterSink, &IID_IWMWriterNetworkSink }); }
    HRESULT WINAPI OnHeader(INSSBuffer_ *) override { return S_OK; }
    HRESULT WINAPI IsRealTime(BOOL *rt) override { if (!rt) return E_POINTER; return tt::com_poke_u32_ms((uint32_t *)rt, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI AllocateDataUnit(DWORD sz, INSSBuffer_ **u) override
    {
        if (!u) return E_POINTER;
        if (!tt::com_clear(u)) return E_POINTER;
        auto *b = new (std::nothrow) Buffer(sz);
        if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(u, static_cast<INSSBuffer_ *>(b));
    }
    HRESULT WINAPI OnDataUnit(INSSBuffer_ *u) override { return u ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI OnEndWriting() override { return S_OK; }
    HRESULT WINAPI SetMaximumClients(DWORD m) override { tt::ScopedLock l(lock_); max_clients_ = m; return S_OK; }
    HRESULT WINAPI GetMaximumClients(DWORD *m) override { if (!m || !tt_mem_writable(m, sizeof(*m))) return E_POINTER; return tt::com_poke_u32_ms(m, tt::locked_copy(lock_, max_clients_)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetNetworkProtocol(int p) override { tt::ScopedLock l(lock_); proto_ = p; return S_OK; }
    HRESULT WINAPI GetNetworkProtocol(int *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; return tt::com_poke_u32_ms((uint32_t *)p, (uint32_t)tt::locked_copy(lock_, proto_)) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetHostURL(WCHAR *url, DWORD *len) override
    {
        std::string u;
        {
            tt::SysvScopedLock l(lock_);
            u = open_ ? ("http://localhost:" + std::to_string(port_) + "/") : "http://localhost/";
        }
        return copy_wstr(u, url, len);
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) Open(DWORD *port) override
    {
        if (!port || !tt_mem_writable(port, sizeof(*port))) return E_POINTER;
        DWORD p = 0;
        if (!tt_peek_copy(&p, port, sizeof(p))) return E_POINTER;
        if (p > 65535) return E_INVALIDARG;
        if (p == 0) p = 8080;
        if (!tt::com_poke_u32_ms(port, p)) return E_POINTER;
        tt::ScopedLock l(lock_);
        port_ = p;
        open_ = true;
        return S_OK;
    }
    HRESULT WINAPI Disconnect() override { return S_OK; }
    HRESULT WINAPI Close() override { tt::ScopedLock l(lock_); open_ = false; port_ = 0; return S_OK; }
};

class WriterPushSink final : public tt::Com<WriterPushSink, IWMWriterPushSink_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::string url_;
    bool connected_ = false;
public:
    ~WriterPushSink() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMWriterSink, &IID_IWMWriterPushSink }); }
    HRESULT WINAPI OnHeader(INSSBuffer_ *) override { return S_OK; }
    HRESULT WINAPI IsRealTime(BOOL *rt) override { if (!rt) return E_POINTER; return tt::com_poke_u32_ms((uint32_t *)rt, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI AllocateDataUnit(DWORD sz, INSSBuffer_ **u) override
    {
        if (!u) return E_POINTER;
        if (!tt::com_clear(u)) return E_POINTER;
        auto *b = new (std::nothrow) Buffer(sz);
        if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(u, static_cast<INSSBuffer_ *>(b));
    }
    HRESULT WINAPI OnDataUnit(INSSBuffer_ *u) override { return u ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI OnEndWriting() override { return S_OK; }
    HRESULT WINAPI Connect(const WCHAR *url, const WCHAR *, BOOL) override
    {
        if (!url) return E_INVALIDARG;
        std::u16string uw;
        std::string u;
        bool oom = false;
        if (!tt_peek_guest_wstr(url, uw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (uw.empty()) return E_INVALIDARG;
        if (!tt_u16_to_utf8(uw, u)) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(lock_);
        url_ = std::move(u);
        connected_ = true;
        return S_OK;
    }
    HRESULT WINAPI Disconnect() override { tt::ScopedLock l(lock_); connected_ = false; return S_OK; }
    HRESULT WINAPI EndSession() override { tt::ScopedLock l(lock_); connected_ = false; url_.clear(); return S_OK; }
};

}   /* namespace */

/* ================================================================== exports */

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static void wmv_raise_av(ULONG_PTR write, ULONG_PTR addr)
{
    ULONG_PTR info[2] = { write, addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

static WINAPI HRESULT tt_WMCreateSyncReader(tt::IUnknown *, DWORD, IWMSyncReader_ **out)
{
    AsyncState::drain_retired_states();
    if (!out || !tt_mem_writable(out, sizeof(*out))) { wmv_raise_av(1, (ULONG_PTR)out); return E_POINTER; }
    auto *obj = new (std::nothrow) SyncReader;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMSyncReader_ *>(obj))) { obj->Release(); wmv_raise_av(1, (ULONG_PTR)out); return E_POINTER; }
    tt_set_last_error(ERROR_SUCCESS);
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateSyncReaderPriv(IWMSyncReader_ **out) { return tt_WMCreateSyncReader(nullptr, 0, out); }
static WINAPI HRESULT tt_WMCreateReader(tt::IUnknown *, DWORD, IWMReader_ **out)
{
    AsyncState::drain_retired_states();
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    constexpr size_t st_probe = sizeof(AsyncState) + ((sizeof(Op) > 512u ? sizeof(Op) : 512u) + 16u * sizeof(void *));
    AsyncState *st = tt::try_alloc_probe(st_probe) ? new (std::nothrow) AsyncState : nullptr;
    if (!st) return E_OUTOFMEMORY;
    AsyncReader *r = new (std::nothrow) AsyncReader(st);
    if (!r) { st->unref(); return E_OUTOFMEMORY; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMReader_ *>(r))) { r->Release(); return E_POINTER; }
    tt_set_last_error(ERROR_SUCCESS);
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateReaderPriv(IWMReader_ **out) { return tt_WMCreateReader(nullptr, 0, out); }
static WINAPI HRESULT tt_WMCreateProfileManager(IWMProfileManager_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    auto *obj = new (std::nothrow) ProfileManager;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMProfileManager_ *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateEditor(IWMMetadataEditor_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    auto *obj = new (std::nothrow) Editor;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMMetadataEditor_ *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateWriter(tt::IUnknown *, IWMWriter_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) { wmv_raise_av(1, (ULONG_PTR)out); return E_POINTER; }
    auto *obj = new (std::nothrow) Writer;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMWriter_ *>(obj))) { obj->Release(); wmv_raise_av(1, (ULONG_PTR)out); return E_POINTER; }
    tt_set_last_error(ERROR_SUCCESS);
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateWriterPriv(IWMWriter_ **out) { return tt_WMCreateWriter(nullptr, out); }
static WINAPI HRESULT tt_WMCreateIndexer(IWMIndexer_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    auto *obj = new (std::nothrow) Indexer;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMIndexer_ *>(obj))) { obj->Release(); return E_INVALIDARG; }
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateWriterFileSink(IWMWriterFileSink_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return (HRESULT)0x8000FFFFu; /* E_UNEXPECTED (Win11 26100) */
    auto *obj = new (std::nothrow) WriterFileSink;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMWriterFileSink_ *>(obj))) { obj->Release(); return (HRESULT)0x8000FFFFu; }
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateWriterNetworkSink(IWMWriterNetworkSink_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    auto *obj = new (std::nothrow) WriterNetworkSink;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMWriterNetworkSink_ *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateWriterPushSink(IWMWriterPushSink_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    auto *obj = new (std::nothrow) WriterPushSink;
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWMWriterPushSink_ *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateBackupRestorer(tt::IUnknown *, void **)
{
    return (HRESULT)0xC00D271Du; /* NS_E_DRM_INVALID_APPLICATION (Win10/11) */
}
static WINAPI HRESULT tt_WMCreateBackupRestorerPrivate(tt::IUnknown *cb, void **out)
{
    return tt_WMCreateBackupRestorer(cb, out);
}
/* no DRM: fail-closed *prot = TRUE before opening, Win32 file/path errors match Win11 26100 */
static WINAPI HRESULT tt_WMIsContentProtected(const WCHAR *path, BOOL *prot)
{
    if (!path || !prot || !tt::com_poke_u32_ms((uint32_t *)prot, (uint32_t)TRUE)) return E_INVALIDARG;
    std::u16string pw;
    bool oom = false;
    if (!tt_peek_guest_wstr(path, pw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (pw.empty()) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (HRESULT)0x80070003u;
    }
    bool has_dir = false;
    for (char16_t ch : pw) {
        if (ch == u'\\' || ch == u'/' || ch == u':') { has_dir = true; break; }
    }
    if (has_dir) {
        typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
        static void *s_gfa = nullptr;
        auto gfa = (gfa_t)tt_cached_builtin(&s_gfa, "kernel32", "GetFileAttributesW");
        if (gfa && gfa(path) == 0xFFFFFFFFu) {
            DWORD e = tt_get_last_error();
            if (!e) e = ERROR_FILE_NOT_FOUND;
            tt_set_last_error(e);
            return (HRESULT)(0x80070000u | (e & 0xFFFFu));
        }
    }
    if (!tt::com_poke_u32_ms((uint32_t *)prot, (uint32_t)FALSE)) return E_INVALIDARG;
    return S_FALSE;
}
/* S_OK when the URL has no extension or names a supported media extension (Win11 26100) */
static WINAPI HRESULT tt_WMCheckURLExtension(const WCHAR *url)
{
    if (!url) return E_INVALIDARG;
    std::u16string ws;
    bool oom = false;
    if (!tt_peek_guest_wstr(url, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    tt::U8 u8((const WCHAR *)ws.c_str());
    if (!u8.c_str()) return E_OUTOFMEMORY;
    static const char *const exts[] = { "asf", "wma", "wmv", "wm", "asx", "wax", "wvx", "wmx", "wpl", "dvr-ms", "wmd", "mp3", nullptr };
    std::string u = u8.c_str();
    for (char &c : u) c = (char)tolower((unsigned char)c);
    if (u.find('.') == std::string::npos) return S_OK;
    for (size_t p = u.find('.'); p != std::string::npos; p = u.find('.', p + 1)) {
        size_t e = p + 1;
        while (e < u.size() && (isalnum((unsigned char)u[e]) || u[e] == '-')) e++;
        std::string ext = u.substr(p + 1, e - p - 1);
        for (int i = 0; exts[i]; i++) if (ext == exts[i]) return S_OK;
    }
    return NS_E_INVALID_NAME;
}
static WINAPI HRESULT tt_WMCheckURLScheme(const WCHAR *scheme)
{
    if (!scheme) return NS_E_INVALID_NAME;
    std::u16string ws;
    bool oom = false;
    if (!tt_peek_guest_wstr(scheme, ws, false, &oom)) return oom ? E_OUTOFMEMORY : NS_E_INVALID_NAME;
    tt::U8 u8((const WCHAR *)ws.c_str());
    if (!u8.c_str()) return E_OUTOFMEMORY;
    static const char *const ok[] = { "http", "https", "mms", "mmsu", "mmst", "rtsp", "rtspu", "rtspt", "file", nullptr };
    std::string s = u8.c_str();
    for (char &c : s) c = (char)tolower((unsigned char)c);
    if (!s.empty() && s.back() == ':') s.pop_back();
    for (int i = 0; ok[i]; i++) if (s == ok[i]) return S_OK;
    return NS_E_INVALID_NAME;
}
static WINAPI HRESULT tt_WMIsAvailableOffline(const WCHAR *url, const WCHAR *, BOOL *offline)
{
    if (!url || !offline || !tt_mem_writable(offline, sizeof(*offline))) return E_INVALIDARG;
    std::u16string w;
    bool oom = false;
    if (!tt_peek_guest_wstr(url, w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    BOOL val = (w.empty() || tt_file_url_to_win_path(w, nullptr)) ? TRUE : FALSE;
    if (!tt::com_poke_u32_ms((uint32_t *)offline, (uint32_t)val)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI __attribute__((no_stack_protector)) HRESULT tt_WMValidateData(BYTE *pbData, DWORD *pdwDataSize)
{
    if (!pdwDataSize) return E_INVALIDARG;
    if (!tt_mem_writable(pdwDataSize, sizeof(*pdwDataSize))) return E_INVALIDARG;
    static const BYTE asf_hdr_guid[16] = {
        0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11,
        0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C
    };
    constexpr DWORD MIN_VALIDATE_BYTES = 512;
    if (!pbData)
        return tt::com_poke_u32_ms(pdwDataSize, MIN_VALIDATE_BYTES) ? S_OK : E_INVALIDARG;
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, pdwDataSize, sizeof(sz))) return E_INVALIDARG;
    if (sz == 0)
        return tt::com_poke_u32_ms(pdwDataSize, MIN_VALIDATE_BYTES) ? ASF_E_BUFFERTOOSMALL : E_INVALIDARG;
    if (!tt_mem_readable(pbData, sz)) return E_INVALIDARG;
    BYTE hdr[30]{};
    DWORD copy_n = sz < sizeof(hdr) ? sz : (DWORD)sizeof(hdr);
    if (!tt_peek_copy(hdr, pbData, copy_n)) return E_INVALIDARG;
    /* ASF Header Object: 16-byte GUID + 8-byte little-endian size (>= 30) + 4-byte count + 2-byte reserved */
    if (sz >= 30 && memcmp(hdr, asf_hdr_guid, 16) == 0) {
        uint64_t obj_sz = 0;
        memcpy(&obj_sz, hdr + 16, 8);
        if (obj_sz >= 30) return S_OK;
        return NS_E_UNRECOGNIZED_STREAM_TYPE;
    }
    if (sz < 30 && memcmp(hdr, asf_hdr_guid, sz < 16 ? sz : 16) == 0)
        return tt::com_poke_u32_ms(pdwDataSize, MIN_VALIDATE_BYTES) ? ASF_E_BUFFERTOOSMALL : E_INVALIDARG;
    /* MP3 ID3v2 header or MPEG audio frame sync */
    if (sz >= 10 && hdr[0] == 'I' && hdr[1] == 'D' && hdr[2] == '3' && hdr[3] <= 4)
        return S_OK;
    if (sz >= 4 && hdr[0] == 0xFF && (hdr[1] & 0xE0) == 0xE0)
        return S_OK;
    return NS_E_UNRECOGNIZED_STREAM_TYPE;
}

static WINAPI HRESULT tt_wmvcore_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("wmvcore", wmvcore,
    TT_X(WMCreateSyncReader), TT_X(WMCreateSyncReaderPriv), TT_X(WMCreateReader), TT_X(WMCreateReaderPriv),
    TT_X(WMCreateProfileManager), TT_X(WMCreateEditor), TT_X(WMCreateWriter), TT_X(WMCreateWriterPriv),
    TT_X(WMCreateIndexer), TT_X(WMCreateWriterFileSink), TT_X(WMCreateWriterNetworkSink), TT_X(WMCreateWriterPushSink),
    TT_X(WMCreateBackupRestorer), TT_X(WMCreateBackupRestorerPrivate), TT_X(WMIsContentProtected), TT_X(WMCheckURLExtension), TT_X(WMCheckURLScheme),
    TT_X(WMIsAvailableOffline), TT_X(WMValidateData),
    { "DllRegisterServer", (void *)tt_wmvcore_DllRegisterServer })
