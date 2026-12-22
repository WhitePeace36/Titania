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
 * its chapters). WMCreateEditor is a read-only metadata editor (IWMHeaderInfo3); WMCreateProfileManager
 * has no system profiles; there is no writer, indexer or DRM (E_NOTIMPL).
 *
 * Output numbers list audio streams before video ones and the default video output is RGB24, as on
 * Windows (Wine's wmvcore tests). Stream numbers are the ASF stream numbers. Without FFmpeg (32-bit
 * builds today) opening fails with NS_E_UNRECOGNIZED_STREAM_TYPE.
 */
#include "mf_ffmpeg.h"
#include "istream.h"
#include "util/file_url.h"
#include "util/unwind_lock.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <deque>
#include <string>
#include <vector>

/* ================================================================== SDK layouts (wmsdkidl.h, wmsbuffer.h) */

enum : HRESULT {
    NS_E_NO_MORE_SAMPLES = (HRESULT)0xC00D0BCF, NS_E_INVALID_REQUEST = (HRESULT)0xC00D002B,
    NS_E_INVALID_OUTPUT_FORMAT = (HRESULT)0xC00D0BBB, NS_E_AUDIO_CODEC_NOT_INSTALLED = (HRESULT)0xC00D0BC2,
    NS_E_VIDEO_CODEC_NOT_INSTALLED = (HRESULT)0xC00D0BC4, NS_E_INCOMPATIBLE_FORMAT = (HRESULT)0xC00D0041,
    NS_E_INVALID_NAME = (HRESULT)0xC00D001C, NS_E_NO_STREAM = (HRESULT)0xC00D0033,
    NS_E_UNRECOGNIZED_STREAM_TYPE = (HRESULT)0xC00D0026,
    ASF_E_BUFFERTOOSMALL = (HRESULT)0xC00D07D1, ASF_E_NOTFOUND = (HRESULT)0xC00D07F0, ASF_E_BADMEDIATYPE = (HRESULT)0xC00D0807,
};
enum : int { T_DWORD = 0, T_STRING = 1, T_BINARY = 2, T_BOOL = 3, T_QWORD = 4, T_WORD = 5, T_GUID = 6 };
enum : int { WMT_OPENED = 1, WMT_EOF = 4, WMT_END_OF_STREAMING = 6, WMT_STARTED = 11, WMT_STOPPED = 12, WMT_CLOSED = 13 };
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
    tt::U16 w(s.c_str());
    size_t n = tt_wcslen(w.c_str()) + 1;
    if (!buf) { *len = (N)n; return S_OK; }
    if (*len < n) { *len = (N)n; return ASF_E_BUFFERTOOSMALL; }
    memcpy(buf, w.c_str(), n * sizeof(WCHAR));
    *len = (N)n;
    return S_OK;
}

/* ================================================================== media types */

struct MediaType {
    WM_MEDIA_TYPE_ mt{};
    std::vector<BYTE> fmt;
    void set(const WM_MEDIA_TYPE_ &m)
    {
        mt = m;
        mt.pUnk = nullptr;
        fmt.assign(m.pbFormat, m.pbFormat + (m.pbFormat ? m.cbFormat : 0));
        mt.cbFormat = (ULONG)fmt.size();
        mt.pbFormat = nullptr;
    }
    HRESULT get(WM_MEDIA_TYPE_ *out, DWORD *size) const
    {
        if (!size) return E_POINTER;
        DWORD need = (DWORD)(sizeof(WM_MEDIA_TYPE_) + fmt.size());
        if (!out) { *size = need; return S_OK; }
        if (*size < need) { *size = need; return ASF_E_BUFFERTOOSMALL; }
        *out = mt;
        out->cbFormat = (ULONG)fmt.size();
        out->pbFormat = fmt.empty() ? nullptr : (BYTE *)(out + 1);
        if (!fmt.empty()) memcpy(out + 1, fmt.data(), fmt.size());
        *size = need;
        return S_OK;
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
/* frame sizes; scan() limits streams to MAX_DIM (no overflow in 32 bits) */
constexpr int MAX_DIM = 16384;
DWORD rgb_stride(int w, int bits) { return (DWORD)((((uint64_t)w * (unsigned)bits / 8) + 3) & ~(uint64_t)3); }
DWORD video_size(const VideoFormat &f, int w, int h)
{
    uint64_t W = (unsigned)w, H = (unsigned)h, n;
    if (f.rgb) n = (uint64_t)rgb_stride(w, f.bits) * H;
    else if (f.bits == 16) n = ((W + 1) & ~(uint64_t)1) * 2 * H;
    else n = W * H + 2 * ((W + 1) / 2) * ((H + 1) / 2);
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
    static AllocBox *make(IWMReaderAllocatorEx_ *a)
    {
        if (!a) return nullptr;
        AllocBox *b = new (std::nothrow) AllocBox{ a, 1 };
        if (b) { tt::AppCall app; a->AddRef(); }
        return b;
    }
    void retain() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IWMReaderAllocatorEx_ *raw = p;
            delete this;
            if (raw) { tt::AppCall app; raw->Release(); }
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

struct Attr { std::string name; int type; std::vector<BYTE> value; };
struct Marker { std::string name; QWORD time; };

/* ================================================================== INSSBuffer */

class Buffer final : public tt::Com<Buffer, INSSBuffer_> {
    BYTE *data_ = nullptr;
    DWORD len_ = 0, max_ = 0;
    IMFMediaBuffer_ *mb_ = nullptr;   /* a locked decoder buffer (no copy) */
public:
    Buffer(DWORD max) : data_((BYTE *)malloc(max ? max : 1)), len_(max), max_(max) {}
    Buffer(IMFMediaBuffer_ *mb)
    {
        DWORD max = 0, cur = 0;
        mb_ = mb; mb->AddRef();
        if (mb->Lock(&data_, &max, &cur) < 0) data_ = nullptr;
        len_ = cur; max_ = max;
    }
    ~Buffer() { if (mb_) { if (data_) mb_->Unlock(); mb_->Release(); } else free(data_); }
    bool ok() const { return data_ != nullptr; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_INSSBuffer }); }
    HRESULT WINAPI GetLength(DWORD *len) override { if (!len) return E_INVALIDARG; *len = len_; return S_OK; }
    HRESULT WINAPI SetLength(DWORD len) override { if (len > max_) return E_INVALIDARG; len_ = len; return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *len) override { if (!len) return E_INVALIDARG; *len = max_; return S_OK; }
    HRESULT WINAPI GetBuffer(BYTE **buf) override { if (!buf) return E_INVALIDARG; *buf = data_; return S_OK; }
    HRESULT WINAPI GetBufferAndLength(BYTE **buf, DWORD *len) override
    {
        if (!buf || !len) return E_INVALIDARG;
        *buf = data_; *len = len_;
        return S_OK;
    }
};

/* ================================================================== IStream as an IMFByteStream (OpenStream) */

class StreamBytes final : public tt::Com<StreamBytes, IMFByteStream_> {
    IStream_ *s_;
    QWORD pos_ = 0;
public:
    std::vector<BYTE> head;
    explicit StreamBytes(IStream_ *s) : s_(s) { s->AddRef(); }
    ~StreamBytes() { s_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
    HRESULT WINAPI GetCapabilities(DWORD *caps) override { *caps = 1 | 4; return S_OK; }
    HRESULT WINAPI GetLength(QWORD *len) override
    {
        STATSTG_ st{};
        if (s_->Stat(&st, 1 /* STATFLAG_NONAME */) >= 0) { *len = st.cbSize; return S_OK; }
        uint64_t pos, end;
        if (s_->Seek(0, 1, &pos) < 0 || s_->Seek(0, 2, &end) < 0) return E_FAIL;
        s_->Seek((int64_t)pos, 0, nullptr);
        *len = end;
        return S_OK;
    }
    HRESULT WINAPI SetLength(QWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetCurrentPosition(QWORD *pos) override { uint64_t p = 0; HRESULT hr = s_->Seek(0, 1, &p); *pos = p; return hr; }
    HRESULT WINAPI SetCurrentPosition(QWORD pos) override
    {
        HRESULT hr = s_->Seek((int64_t)pos, 0, nullptr);
        if (hr >= 0) pos_ = pos;
        return hr;
    }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override
    {
        QWORD p = 0, l = 0;
        GetCurrentPosition(&p); GetLength(&l);
        *eos = p >= l;
        return S_OK;
    }
    HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override
    {
        ULONG g = 0;
        HRESULT hr = s_->Read(buf, n, &g);
        if (g > n) g = n;
        if (hr >= 0 && g > 0 && pos_ < 65536) {
            size_t end = (size_t)std::min<QWORD>(pos_ + g, 65536);
            if (head.size() < end) head.resize(end);
            memcpy(head.data() + pos_, buf, end - (size_t)pos_);
        }
        if (hr >= 0) pos_ += g;
        if (got) *got = g;
        return hr < 0 ? hr : S_OK;
    }
    HRESULT WINAPI BeginRead(BYTE *, ULONG, IMFAsyncCallback_ *, tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI EndRead(IMFAsyncResult_ *, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI Write(const BYTE *, ULONG, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI BeginWrite(const BYTE *, ULONG, IMFAsyncCallback_ *, tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI Seek(int origin, LONGLONG off, DWORD, QWORD *pos) override
    {
        uint64_t p = 0;
        HRESULT hr = s_->Seek(off, origin ? 1 : 0, &p);
        if (hr >= 0) pos_ = p;
        if (pos) *pos = p;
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
    pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    IMFSourceReader_ *mf = nullptr;
    std::vector<WmStream> streams;   /* in stream-number order */
    std::vector<size_t> outputs;     /* output number -> index in streams */
    std::vector<Attr> attrs;         /* file attributes (stream 0) */
    std::vector<Marker> markers;
    LONGLONG duration = 0, asf_duration = 0, range_start = 0, range_end = -1;
    DWORD asf_bitrates[128] = {}, asf_max_bitrate = 0;
    bool seekable = false, async = false;
    bool moved = false;              /* the source left its start since open (read or seeked): a seek to 0 is needed */
    bool alloc_locked = false;       /* sync reader: allocator cannot be changed once samples have been read */

    ~WmCore() { close(); pthread_mutex_destroy(&lock); }
    bool is_open() const { return mf != nullptr; }
    WmStream *by_number(WORD n) { for (auto &s : streams) if (s.number == n) return &s; return nullptr; }
    WmStream *by_output(DWORD o) { return o < outputs.size() ? &streams[outputs[o]] : nullptr; }

    void close()
    {
        for (auto &s : streams) {
            s.clear_peek();
            if (s.alloc_stream) s.alloc_stream->release();
            if (s.alloc_output) s.alloc_output->release();
        }
        streams.clear(); outputs.clear(); attrs.clear(); markers.clear();
        if (mf) mf->Release();
        mf = nullptr;
        duration = asf_duration = range_start = 0; range_end = -1; seekable = false; moved = false; alloc_locked = false;
        memset(asf_bitrates, 0, sizeof(asf_bitrates));
        asf_max_bitrate = 0;
    }

    static void parse_asf_header(const std::vector<BYTE> &buf, LONGLONG *out_dur, DWORD out_bitrates[128], DWORD *out_max_br)
    {
        static const GUID kAsfHeader    = { 0x75b22630, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };
        static const GUID kAsfFileProps = { 0x8cabdca1, 0xa947, 0x11cf, { 0x8e, 0xe4, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
        static const GUID kAsfBitrate   = { 0x7bf875ce, 0x468d, 0x11d1, { 0x8d, 0x82, 0x00, 0x60, 0x97, 0xc9, 0xa2, 0xb2 } };
        static const GUID kAsfHdrExt    = { 0x5fbf03b5, 0xa92e, 0x11cf, { 0x8e, 0xe3, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
        static const GUID kAsfExtStream = { 0x14e6a5cb, 0xc672, 0x4332, { 0x83, 0x99, 0xa9, 0x69, 0x52, 0x06, 0x5b, 0x5a } };
        if (buf.size() < 30) return;
        GUID top{};
        memcpy(&top, buf.data(), 16);
        if (!(top == kAsfHeader)) return;
        uint64_t hdr_sz = 0;
        memcpy(&hdr_sz, buf.data() + 16, 8);
        if (hdr_sz < 30) return;
        size_t hdr_end = hdr_sz < buf.size() ? (size_t)hdr_sz : buf.size();
        for (size_t pos = 30; pos + 24 <= hdr_end; ) {
            GUID g{};
            uint64_t osz = 0;
            memcpy(&g, buf.data() + pos, 16);
            memcpy(&osz, buf.data() + pos + 16, 8);
            if (osz < 24 || osz > hdr_end - pos) break;
            if (g == kAsfFileProps && osz >= 104) {
                uint64_t play_dur = 0, preroll_ms = 0;
                DWORD max_br = 0;
                memcpy(&play_dur, buf.data() + pos + 64, 8);
                memcpy(&preroll_ms, buf.data() + pos + 80, 8);
                memcpy(&max_br, buf.data() + pos + 100, 4);
                uint64_t pre_100ns = preroll_ms <= UINT64_MAX / 10000 ? preroll_ms * 10000 : UINT64_MAX;
                if (play_dur > pre_100ns && play_dur - pre_100ns <= (uint64_t)INT64_MAX)
                    *out_dur = (LONGLONG)(play_dur - pre_100ns);
                if (out_max_br && max_br) *out_max_br = max_br;
            } else if (g == kAsfBitrate && osz >= 26) {
                WORD cnt = 0;
                memcpy(&cnt, buf.data() + pos + 24, 2);
                size_t rec = pos + 26;
                for (WORD k = 0; k < cnt && rec + 6 <= pos + (size_t)osz; ++k, rec += 6) {
                    WORD fl = 0; DWORD br = 0;
                    memcpy(&fl, buf.data() + rec, 2);
                    memcpy(&br, buf.data() + rec + 2, 4);
                    if (br) out_bitrates[fl & 0x7Fu] = br;
                }
            } else if (g == kAsfHdrExt && osz >= 46) {
                DWORD ext_sz = 0;
                memcpy(&ext_sz, buf.data() + pos + 42, 4);
                size_t ext_end = pos + 46 + (ext_sz <= (size_t)osz - 46 ? (size_t)ext_sz : (size_t)osz - 46);
                for (size_t ep = pos + 46; ep + 24 <= ext_end; ) {
                    GUID eg{}; uint64_t eosz = 0;
                    memcpy(&eg, buf.data() + ep, 16);
                    memcpy(&eosz, buf.data() + ep + 16, 8);
                    if (eosz < 24 || eosz > ext_end - ep) break;
                    if (eg == kAsfExtStream && eosz >= 88) {
                        DWORD br = 0; WORD snum = 0;
                        memcpy(&br, buf.data() + ep + 40, 4);
                        memcpy(&snum, buf.data() + ep + 72, 2);
                        if (br && !out_bitrates[snum & 0x7Fu]) out_bitrates[snum & 0x7Fu] = br;
                    }
                    ep += (size_t)eosz;
                }
            }
            pos += (size_t)osz;
        }
    }

    /* a path (Unix, from tt_mf_unix_url) or an application stream; `decode` sets up the default outputs */
    HRESULT open(const char *path, IStream_ *stm, bool decode)
    {
        asf_duration = 0;
        memset(asf_bitrates, 0, sizeof(asf_bitrates));
        asf_max_bitrate = 0;
        if (path && *path) {
            int fd = ::open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                std::vector<BYTE> buf(65536);
                ssize_t r;
                do { r = ::read(fd, buf.data(), buf.size()); } while (r < 0 && errno == EINTR);
                ::close(fd);
                if (r > 0) { buf.resize((size_t)r); parse_asf_header(buf, &asf_duration, asf_bitrates, &asf_max_bitrate); }
            }
        }
        StreamBytes *sb = stm ? new StreamBytes(stm) : nullptr;
        HRESULT hr = tt_mf_create_reader(path, sb, &mf);
        if (sb) {
            if (hr >= 0 && !asf_duration && !sb->head.empty()) parse_asf_header(sb->head, &asf_duration, asf_bitrates, &asf_max_bitrate);
            sb->Release();
        }
        if (hr < 0) { mf = nullptr; return hr == (HRESULT)0x80070002 ? hr : NS_E_UNRECOGNIZED_STREAM_TYPE; }
        if (!scan()) { close(); return NS_E_UNRECOGNIZED_STREAM_TYPE; }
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
            tt_mf_create_media_type(&t);
            if (s.video) {
                const VideoFormat *f = video_format(s.output.mt.subtype);
                t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                t->SetGUID(MF_MT_SUBTYPE, *f->mf);
                t->SetUINT64(MF_MT_FRAME_SIZE, (ULONGLONG)s.width << 32 | (UINT)s.height);
            } else {
                const WAVEFORMATEX_ *w = s.output.wave();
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
    HRESULT set_output(DWORD o, IWMOutputMediaProps_ *props)
    {
        WmStream *s = by_output(o);
        if (!s || !props) return E_INVALIDARG;
        DWORD size = 0;
        HRESULT hr = props->GetMediaType(nullptr, &size);
        if (hr < 0) return hr;
        if (size < sizeof(WM_MEDIA_TYPE_) || size > (1u << 20)) return E_INVALIDARG;
        std::vector<uint64_t> buf((size + 7) / 8);
        if ((hr = props->GetMediaType((WM_MEDIA_TYPE_ *)buf.data(), &size)) < 0) return hr;
        MediaType t;
        t.set(*(WM_MEDIA_TYPE_ *)buf.data());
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
    HRESULT seek(LONGLONG start, LONGLONG dur)
    {
        if (start < 0 || dur < 0) return E_INVALIDARG;
        PROPVARIANT pv{};
        pv.vt = VT_I8; pv.hVal = start;
        static const GUID null_guid = {};
        /* never read or seeked: already at the start (a source that cannot seek still plays from 0) */
        bool ok = !start && !moved;
        if (!ok) { moved = true; ok = mf->SetCurrentPosition(null_guid, pv) >= 0; }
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

    /* ---- reading ---- */
    HRESULT fill_peek(WmStream &x)
    {
        if (x.peek_smp && (x.peek_gen != x.gen || (x.compressed && x.selection == WMT_CLEANPOINT_ONLY && !x.peek_key)))
            x.clear_peek();
        if (x.peek_smp) return S_OK;
        if (x.eos) return NS_E_NO_MORE_SAMPLES;
        if (x.type_hr < 0) return x.type_hr;
        for (;;) {
            DWORD actual, fl = 0; LONGLONG ts = 0;
            IMFSample_ *smp = nullptr;
            moved = true;
            HRESULT hr = mf->ReadSample(x.index, 0, &actual, &fl, &ts, &smp);
            if (hr < 0 || (fl & 2 /* ENDOFSTREAM */) || !smp) {
                if (smp) smp->Release();
                x.eos = true;
                return NS_E_NO_MORE_SAMPLES;
            }
            LONGLONG dur = 0;
            smp->GetSampleDuration(&dur);
            UINT key = 0;
            smp->GetUINT32(MFSampleExtension_CleanPoint, &key);
            if (range_end >= 0 && ts >= range_end) { x.eos = true; smp->Release(); return NS_E_NO_MORE_SAMPLES; }
            if (!x.compressed && !x.video && asf_duration > 0 && dur > 0 && ts + (dur / 10000) * 10000 > asf_duration) {
                x.eos = true; smp->Release(); return NS_E_NO_MORE_SAMPLES;
            }
            bool drop = false;
            if (!x.compressed && ts + std::max<LONGLONG>(dur, 1) <= range_start) drop = true;
            if (x.compressed && x.selection == WMT_CLEANPOINT_ONLY && !key) drop = true;
            if (drop) { smp->Release(); continue; }
            x.peek_smp = smp; x.peek_ts = ts; x.peek_dur = dur; x.peek_key = key; x.peek_gen = x.gen;
            x.next_ts = ts;
            return S_OK;
        }
    }
    /* the next sample of a stream, or of the stream with the earliest actual timestamp (want == nullptr) */
    HRESULT read(WmStream *want, RawSample *out)
    {
        WmStream *s = want;
        if (s) {
            HRESULT hr = fill_peek(*s);
            if (hr < 0) return hr;
        } else {
            for (auto &x : streams)
                if (x.selection != WMT_OFF && !x.eos && x.type_hr >= 0) (void)fill_peek(x);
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
            Buffer *b = new Buffer(mb);
            mb->Release();
            if (!b->ok()) { b->Release(); return E_OUTOFMEMORY; }
            *out = b;
            return S_OK;
        }
        BYTE *src = nullptr; DWORD max = 0, cur = 0;
        if (mb->Lock(&src, &max, &cur) < 0 || !src) { mb->Release(); return E_OUTOFMEMORY; }
        DWORD size = f.rgb ? f.out_size : cur;
        INSSBuffer_ *b = nullptr;
        HRESULT hr;
        if (a) hr = a->fn(a->ctx, f, r, size, &b);
        else { Buffer *own = new Buffer(size); hr = own->ok() ? S_OK : E_OUTOFMEMORY; b = own; }
        BYTE *dst = nullptr; DWORD cap = 0;
        if (hr >= 0 && (!b || b->GetBuffer(&dst) < 0 || !dst || b->GetMaxLength(&cap) < 0 || cap < size)) hr = E_INVALIDARG;
        if (hr >= 0) {
            if (f.rgb) {
                DWORD sstride = (DWORD)((uint64_t)f.width * (unsigned)f.bits / 8), dstride = rgb_stride(f.width, f.bits);
                if ((uint64_t)sstride * (DWORD)f.height > cur || (uint64_t)dstride * (DWORD)f.height > size) { memset(dst, 0, size); }
                else for (int y = 0; y < f.height; y++) {
                    BYTE *d = dst + (size_t)(f.topdown ? y : f.height - 1 - y) * dstride;
                    memcpy(d, src + (size_t)y * sstride, sstride);
                    if (dstride > sstride) memset(d + sstride, 0, dstride - sstride);
                }
            } else memcpy(dst, src, size);
            b->SetLength(size);
            *out = b;
        } else if (b) b->Release();
        mb->Unlock();
        mb->Release();
        return hr;
    }

    /* ---- output settings ---- */
    HRESULT get_setting(DWORD o, const WCHAR *name, int *type, BYTE *value, WORD *len)
    {
        if (!is_open()) return E_UNEXPECTED_;
        WmStream *s = by_output(o);
        if (!s || !name || !type || !len) return E_INVALIDARG;
        tt::U8 n(name);
        for (size_t k = 0; k < NSETTINGS; k++) {
            const SettingDef &d = setting_defs[k];
            if (strcmp(d.name, n.c_str())) continue;
            HRESULT ahr = setting_access_hr(s->video ? d.get_v : d.get_a, async);
            if (ahr < 0) return ahr;
            WORD sz = setting_size(d.type);
            if (value && *len < sz) { *len = sz; return ASF_E_BUFFERTOOSMALL; }
            *type = d.type;
            *len = sz;
            if (value) { if (sz == 2) { WORD w = (WORD)s->settings[k]; memcpy(value, &w, 2); } else memcpy(value, &s->settings[k], 4); }
            return S_OK;
        }
        return E_INVALIDARG;
    }
    HRESULT set_setting(DWORD o, const WCHAR *name, int type, const BYTE *value, WORD len)
    {
        if (!is_open()) return E_UNEXPECTED_;
        WmStream *s = by_output(o);
        if (!s || !name || !value) return E_INVALIDARG;
        tt::U8 n(name);
        for (size_t k = 0; k < NSETTINGS; k++) {
            const SettingDef &d = setting_defs[k];
            if (strcmp(d.name, n.c_str())) continue;
            HRESULT ahr = setting_access_hr(s->video ? d.set_v : d.set_a, async);
            if (ahr < 0) return ahr;
            if (type != d.type || len < setting_size(d.type)) return E_INVALIDARG;
            if (len == 2 || d.type == T_WORD) { WORD w; memcpy(&w, value, 2); s->settings[k] = w; }
            else memcpy(&s->settings[k], value, 4);
            return S_OK;
        }
        return E_INVALIDARG;
    }

    /* ---- header attributes ---- */
    const Attr *find_attr(const char *name) const
    {
        for (auto &a : attrs) if (a.name == name) return &a;
        return nullptr;
    }
    void add_attr(const char *name, int type, const void *v, size_t n)
    {
        attrs.push_back({ name, type, std::vector<BYTE>((const BYTE *)v, (const BYTE *)v + n) });
    }
    void add_dword(const char *name, int type, DWORD v) { add_attr(name, type, &v, 4); }
    void add_string(const char *name, const char *v)
    {
        tt::U16 w(v ? v : "");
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
            if (!s.bitrate && s.number < 128 && asf_bitrates[s.number])
                s.bitrate = asf_bitrates[s.number];
            if (st->start_time != AV_NOPTS_VALUE) s.start_ts = std::max<LONGLONG>(tt_av_to_100ns(st->start_time, st->time_base), 0);
            WM_MEDIA_TYPE_ m{};
            std::vector<BYTE> f;
            const uint8_t *extra = cp->extradata;
            size_t nextra = cp->extradata ? (size_t)cp->extradata_size : 0;
            if (s.video) {
                s.width = cp->width; s.height = cp->height;
                if (s.width <= 0 || s.height <= 0 || s.width > MAX_DIM || s.height > MAX_DIM) { mf->SetStreamSelection(i, FALSE); continue; }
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
                s.max_stream_size = (DWORD)std::max<uint64_t>((uint64_t)s.width * (uint64_t)s.height * 4, 65536);
            } else {
                s.channels = cp->ch_layout.nb_channels; s.rate = cp->sample_rate;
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
        /* When ASF lacks a Stream Bitrate Properties object, derive missing stream bitrates from File Properties max_bitrate. */
        if (asf_max_bitrate) {
            uint64_t known = 0;
            size_t missing = 0;
            for (const auto &s : streams) {
                if (s.bitrate) known += s.bitrate;
                else missing++;
            }
            if (missing && asf_max_bitrate > known) {
                DWORD est = (DWORD)((asf_max_bitrate - known) / missing);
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

        duration = asf_duration > 0 ? asf_duration : (fc->duration != AV_NOPTS_VALUE ? fc->duration * 10 : 0);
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
        HRESULT WINAPI GetType(GUID *t) override { if (!t) return E_POINTER; *t = type.mt.majortype; return S_OK; }
        HRESULT WINAPI GetMediaType(WM_MEDIA_TYPE_ *mt, DWORD *size) override { return type.get(mt, size); }
        HRESULT WINAPI SetMediaType(WM_MEDIA_TYPE_ *mt) override { if (!mt) return E_POINTER; type.set(*mt); return S_OK; }
    } props_{ this };
    WORD number_;
    std::string name_, conn_;
    DWORD bitrate_, window_ = 3000;
public:
    StreamConfig(const WmStream &s) : number_(s.number), conn_(std::to_string(s.number)), bitrate_(s.bitrate) { props_.type = s.native; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IWMMediaProps) { AddRef(); *out = static_cast<IWMMediaProps_ *>(&props_); return S_OK; }
        return qi(g, out, { &IID_IWMStreamConfig });
    }
    HRESULT WINAPI GetStreamType(GUID *t) override { if (!t) return E_POINTER; *t = props_.type.mt.majortype; return S_OK; }
    HRESULT WINAPI GetStreamNumber(WORD *n) override { if (!n) return E_POINTER; *n = number_; return S_OK; }
    HRESULT WINAPI SetStreamNumber(WORD n) override { if (!n || n > 63) return E_INVALIDARG; number_ = n; return S_OK; }
    HRESULT WINAPI GetStreamName(WCHAR *name, WORD *len) override { return copy_wstr(name_, name, len); }
    HRESULT WINAPI SetStreamName(const WCHAR *name) override { if (!name) return E_POINTER; name_ = tt::U8(name).c_str(); return S_OK; }
    HRESULT WINAPI GetConnectionName(WCHAR *name, WORD *len) override { return copy_wstr(conn_, name, len); }
    HRESULT WINAPI SetConnectionName(const WCHAR *name) override { if (!name) return E_POINTER; conn_ = tt::U8(name).c_str(); return S_OK; }
    HRESULT WINAPI GetBitrate(DWORD *r) override { if (!r) return E_POINTER; *r = bitrate_; return S_OK; }
    HRESULT WINAPI SetBitrate(DWORD r) override { bitrate_ = r; return S_OK; }
    HRESULT WINAPI GetBufferWindow(DWORD *ms) override { if (!ms) return E_POINTER; *ms = window_; return S_OK; }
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
    HRESULT WINAPI GetType(GUID *t) override { if (!t) return E_POINTER; *t = major_; return S_OK; }
    HRESULT WINAPI GetMediaType(WM_MEDIA_TYPE_ *mt, DWORD *size) override { return type_.get(mt, size); }
    HRESULT WINAPI SetMediaType(WM_MEDIA_TYPE_ *mt) override
    {
        if (!mt) return E_POINTER;
        if (!(mt->majortype == major_)) return E_FAIL;   /* an output keeps its major type */
        type_.set(*mt);
        return S_OK;
    }
    HRESULT WINAPI GetStreamGroupName(WCHAR *name, WORD *len) override { return copy_wstr("", name, len); }
    HRESULT WINAPI GetConnectionName(WCHAR *name, WORD *len) override { return copy_wstr(conn_, name, len); }
};

/* ---- IWMProfile3 on an open reader (read-only) ---- */
class Profile final : public TearOff<IWMProfile3_> {
    WmCore *c_;
public:
    Profile(tt::IUnknown *o, WmCore *c) : TearOff(o), c_(c) {}
    HRESULT WINAPI GetVersion(int *v) override { if (!v) return E_POINTER; *v = 0x90000 /* WMT_VER_9_0 */; return S_OK; }
    HRESULT WINAPI GetName(WCHAR *name, DWORD *len) override { return copy_wstr("", name, len); }
    HRESULT WINAPI SetName(const WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDescription(WCHAR *desc, DWORD *len) override { return copy_wstr("", desc, len); }
    HRESULT WINAPI SetDescription(const WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetStreamCount(DWORD *count) override
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        tt::ScopedLock l(c_->lock);
        *count = (DWORD)c_->streams.size();
        return S_OK;
    }
    HRESULT WINAPI GetStream(DWORD i, IWMStreamConfig_ **config) override
    {
        if (!config) return E_INVALIDARG;
        if (!tt_mem_writable(config, sizeof(*config))) return E_POINTER;
        *config = nullptr;
        tt::ScopedLock l(c_->lock);
        if (i >= c_->streams.size()) return E_INVALIDARG;
        *config = new (std::nothrow) StreamConfig(c_->streams[i]);
        return *config ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetStreamByNumber(WORD n, IWMStreamConfig_ **config) override
    {
        if (!config) return E_INVALIDARG;
        if (!tt_mem_writable(config, sizeof(*config))) return E_POINTER;
        *config = nullptr;
        tt::ScopedLock l(c_->lock);
        WmStream *s = c_->by_number(n);
        if (!s) return NS_E_NO_STREAM;
        *config = new (std::nothrow) StreamConfig(*s);
        return *config ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI RemoveStream(IWMStreamConfig_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI RemoveStreamByNumber(WORD) override { return E_NOTIMPL; }
    HRESULT WINAPI AddStream(IWMStreamConfig_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI ReconfigStream(IWMStreamConfig_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI CreateNewStream(const GUID &, IWMStreamConfig_ **c) override { if (c) *c = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetMutualExclusionCount(DWORD *n) override { if (!n) return E_INVALIDARG; *n = 0; return S_OK; }
    HRESULT WINAPI GetMutualExclusion(DWORD, tt::IUnknown **me) override { if (me) *me = nullptr; return E_INVALIDARG; }
    HRESULT WINAPI RemoveMutualExclusion(tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI AddMutualExclusion(tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI CreateNewMutualExclusion(tt::IUnknown **me) override { if (me) *me = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetProfileID(GUID *id) override { if (!id) return E_INVALIDARG; *id = GUID{}; return S_OK; }
    HRESULT WINAPI GetStorageFormat(int *f) override { if (!f) return E_INVALIDARG; *f = 1 /* WMT_Storage_Format_V1 */; return S_OK; }
    HRESULT WINAPI SetStorageFormat(int) override { return E_NOTIMPL; }
    HRESULT WINAPI GetBandwidthSharingCount(DWORD *n) override { if (!n) return E_INVALIDARG; *n = 0; return S_OK; }
    HRESULT WINAPI GetBandwidthSharing(DWORD, tt::IUnknown **bs) override { if (bs) *bs = nullptr; return E_INVALIDARG; }
    HRESULT WINAPI RemoveBandwidthSharing(tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI AddBandwidthSharing(tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI CreateNewBandwidthSharing(tt::IUnknown **bs) override { if (bs) *bs = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetStreamPrioritization(tt::IUnknown **sp) override { if (!sp) return E_INVALIDARG; *sp = nullptr; return NS_E_NO_STREAM; }
    HRESULT WINAPI SetStreamPrioritization(tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI RemoveStreamPrioritization() override { return E_NOTIMPL; }
    HRESULT WINAPI CreateNewStreamPrioritization(tt::IUnknown **sp) override { if (sp) *sp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetExpectedPacketCount(QWORD, QWORD *n) override { if (!n) return E_INVALIDARG; *n = 0; return E_NOTIMPL; }
};

/* ---- IWMHeaderInfo3 on an open reader or editor (read-only) ---- */
class HeaderInfo final : public TearOff<IWMHeaderInfo3_> {
    WmCore *c_;
    /* copies a value with the size protocol (NULL value: the size) */
    template <class N> static HRESULT value_out(const Attr &a, int *type, BYTE *value, N *len)
    {
        if (a.value.size() > (N)~(N)0) return ASF_E_BUFFERTOOSMALL;
        if (value && *len < a.value.size()) { *len = (N)a.value.size(); return ASF_E_BUFFERTOOSMALL; }
        *type = a.type;
        *len = (N)a.value.size();
        if (value) memcpy(value, a.value.data(), a.value.size());
        return S_OK;
    }
public:
    HeaderInfo(tt::IUnknown *o, WmCore *c) : TearOff(o), c_(c) {}
    HRESULT WINAPI GetAttributeCount(WORD stream, WORD *count) override
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        if (stream && !c_->by_number(stream)) return E_INVALIDARG;
        *count = stream ? 0 : (WORD)c_->attrs.size();
        return S_OK;
    }
    HRESULT WINAPI GetAttributeByIndex(WORD index, WORD *stream, WCHAR *name, WORD *name_len, int *type, BYTE *value, WORD *len) override
    {
        if (!stream || !name_len || !type || !len) return E_INVALIDARG;
        if (!tt_mem_readable(stream, sizeof(*stream)) || !tt_mem_writable(name_len, sizeof(*name_len)) ||
            !tt_mem_writable(type, sizeof(*type)) || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        WORD stream_val = *stream, ncap = *name_len, vcap = *len;
        asm volatile("" : "+r"(stream_val), "+r"(ncap), "+r"(vcap));
        if (name && ncap && !tt_mem_writable(name, (size_t)ncap * sizeof(WCHAR))) return E_POINTER;
        if (value && vcap && !tt_mem_writable(value, vcap)) return E_POINTER;
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        if (stream_val || index >= c_->attrs.size()) return E_INVALIDARG;
        const Attr &a = c_->attrs[index];
        HRESULT hr = copy_wstr(a.name, name, &ncap);
        *name_len = ncap;
        if (hr < 0) return hr;
        hr = value_out(a, type, value, &vcap);
        *len = vcap;
        return hr;
    }
    HRESULT WINAPI GetAttributeByName(WORD *stream, const WCHAR *name, int *type, BYTE *value, WORD *len) override
    {
        if (!stream || !name || !type || !len) return E_INVALIDARG;
        if (!tt_mem_readable(stream, sizeof(*stream)) || !tt_mem_writable(type, sizeof(*type)) || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        size_t nlen = 0;
        if (!tt_safe_cwcsnlen(name, 4096, &nlen)) return E_POINTER;
        WORD stream_val = *stream, vcap = *len;
        asm volatile("" : "+r"(stream_val), "+r"(vcap));
        if (value && vcap && !tt_mem_writable(value, vcap)) return E_POINTER;
        std::string key = tt::U8(name).c_str();
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        if (stream_val) return ASF_E_NOTFOUND;   /* no per-stream attributes */
        const Attr *a = c_->find_attr(key.c_str());
        if (!a) return ASF_E_NOTFOUND;
        HRESULT hr = value_out(*a, type, value, &vcap);
        *len = vcap;
        return hr;
    }
    HRESULT WINAPI SetAttribute(WORD, const WCHAR *, int, const BYTE *, WORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMarkerCount(WORD *count) override
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        *count = (WORD)c_->markers.size();
        return S_OK;
    }
    HRESULT WINAPI GetMarker(WORD index, WCHAR *name, WORD *name_len, QWORD *time) override
    {
        if (!name_len || !time) return E_INVALIDARG;
        if (!tt_mem_writable(name_len, sizeof(*name_len)) || !tt_mem_writable(time, sizeof(*time))) return E_POINTER;
        WORD ncap = *name_len;
        asm volatile("" : "+r"(ncap));
        if (name && ncap && !tt_mem_writable(name, (size_t)ncap * sizeof(WCHAR))) return E_POINTER;
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        if (index >= c_->markers.size()) return E_INVALIDARG;
        HRESULT hr = copy_wstr(c_->markers[index].name, name, &ncap);
        *name_len = ncap;
        if (hr >= 0) *time = c_->markers[index].time;
        return hr;
    }
    HRESULT WINAPI AddMarker(const WCHAR *, QWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI RemoveMarker(WORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetScriptCount(WORD *count) override { if (!count) return E_INVALIDARG; *count = 0; return S_OK; }
    HRESULT WINAPI GetScript(WORD, WCHAR *, WORD *, WCHAR *, WORD *, QWORD *) override { return E_INVALIDARG; }
    HRESULT WINAPI AddScript(const WCHAR *, const WCHAR *, QWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI RemoveScript(WORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetCodecInfoCount(DWORD *count) override
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        *count = (DWORD)c_->streams.size();
        return S_OK;
    }
    HRESULT WINAPI GetCodecInfo(DWORD index, WORD *name_len, WCHAR *name, WORD *desc_len, WCHAR *desc, int *type, WORD *info_len, BYTE *info) override
    {
        if (!name_len || !desc_len || !type || !info_len) return E_INVALIDARG;
        if (!tt_mem_writable(name_len, sizeof(*name_len)) || !tt_mem_writable(desc_len, sizeof(*desc_len)) ||
            !tt_mem_writable(type, sizeof(*type)) || !tt_mem_writable(info_len, sizeof(*info_len))) return E_POINTER;
        WORD ncap = *name_len, dcap = *desc_len, icap = *info_len;
        asm volatile("" : "+r"(ncap), "+r"(dcap), "+r"(icap));
        if (name && ncap && !tt_mem_writable(name, (size_t)ncap * sizeof(WCHAR))) return E_POINTER;
        if (desc && dcap && !tt_mem_writable(desc, (size_t)dcap * sizeof(WCHAR))) return E_POINTER;
        if (info && icap && !tt_mem_writable(info, icap)) return E_POINTER;
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        if (index >= c_->streams.size()) return E_INVALIDARG;
        const WmStream &s = c_->streams[index];
        std::string d = s.video ? std::to_string(s.width) + "x" + std::to_string(s.height)
                                : std::to_string(s.bitrate / 1000) + " kbps, " + std::to_string(s.rate / 1000) + " kHz, " + (s.channels == 1 ? "mono" : s.channels == 2 ? "stereo" : std::to_string(s.channels) + " channels");
        HRESULT hr = copy_wstr(s.codec_name.empty() ? std::string("Unknown") : s.codec_name, name, &ncap);
        *name_len = ncap;
        if (hr < 0) return hr;
        hr = copy_wstr(d, desc, &dcap);
        *desc_len = dcap;
        if (hr < 0) return hr;
        /* the codec's identifier: the video FOURCC, the audio format tag */
        WORD n = s.video ? 4 : 2;
        DWORD id = s.video ? s.native.format<VIDEOINFOHEADER_>()->bmiHeader.biCompression : s.native.format<WAVEFORMATEX_>()->wFormatTag;
        if (info && icap < n) { *info_len = n; return ASF_E_BUFFERTOOSMALL; }
        *type = s.video ? 1 /* WMT_CODECINFO_VIDEO */ : 0 /* WMT_CODECINFO_AUDIO */;
        *info_len = n;
        if (info) memcpy(info, &id, n);
        return S_OK;
    }
    HRESULT WINAPI GetAttributeCountEx(WORD stream, WORD *count) override { return GetAttributeCount(stream, count); }
    HRESULT WINAPI GetAttributeIndices(WORD stream, const WCHAR *name, WORD *lang, WORD *indices, WORD *count) override
    {
        (void)lang;
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        WORD icap = *count;
        asm volatile("" : "+r"(icap));
        if (indices && icap && !tt_mem_writable(indices, (size_t)icap * sizeof(WORD))) return E_POINTER;
        std::string n;
        if (name) {
            size_t nlen = 0;
            if (!tt_safe_cwcsnlen(name, 4096, &nlen)) return E_POINTER;
            n = tt::U8(name).c_str();
        }
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        if (stream && !c_->by_number(stream)) return E_INVALIDARG;
        std::vector<WORD> found;
        if (!stream) {
            for (size_t i = 0; i < c_->attrs.size(); i++) if (!name || c_->attrs[i].name == n) found.push_back((WORD)i);
        }
        if (indices && icap < found.size()) { *count = (WORD)found.size(); return ASF_E_BUFFERTOOSMALL; }
        *count = (WORD)found.size();
        if (indices && !found.empty()) memcpy(indices, found.data(), found.size() * sizeof(WORD));
        return found.empty() ? ASF_E_NOTFOUND : S_OK;
    }
    HRESULT WINAPI GetAttributeByIndexEx(WORD stream, WORD index, WCHAR *name, WORD *name_len, int *type, WORD *lang, BYTE *value, DWORD *len) override
    {
        if (!name_len || !type || !len) return E_INVALIDARG;
        if (!tt_mem_writable(name_len, sizeof(*name_len)) || !tt_mem_writable(type, sizeof(*type)) || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        if (lang && !tt_mem_writable(lang, sizeof(*lang))) return E_POINTER;
        WORD ncap = *name_len;
        DWORD vcap = *len;
        asm volatile("" : "+r"(ncap), "+r"(vcap));
        if (name && ncap && !tt_mem_writable(name, (size_t)ncap * sizeof(WCHAR))) return E_POINTER;
        if (value && vcap && !tt_mem_writable(value, vcap)) return E_POINTER;
        tt::ScopedLock l(c_->lock);
        if (!c_->is_open()) return NS_E_INVALID_REQUEST;
        if (stream || index >= c_->attrs.size()) return E_INVALIDARG;
        const Attr &a = c_->attrs[index];
        HRESULT hr = copy_wstr(a.name, name, &ncap);
        *name_len = ncap;
        if (hr < 0) return hr;
        if (lang) *lang = 0;
        hr = value_out(a, type, value, &vcap);
        *len = vcap;
        return hr;
    }
    HRESULT WINAPI ModifyAttribute(WORD, WORD, int, WORD, const BYTE *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI AddAttribute(WORD, const WCHAR *, WORD *, int, WORD, const BYTE *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteAttribute(WORD, WORD) override { return E_NOTIMPL; }
    HRESULT WINAPI AddCodecInfo(const WCHAR *, const WCHAR *, int, WORD, BYTE *) override { return E_NOTIMPL; }
};

/* the reader methods both readers share (output props, selection, sizes) */
struct ReaderCommon {
    static HRESULT output_count(WmCore &c, DWORD *count)
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        tt::ScopedLock l(c.lock);
        if (!c.is_open()) return NS_E_INVALID_REQUEST;
        *count = (DWORD)c.outputs.size();
        return S_OK;
    }
    static HRESULT get_props(WmCore &c, DWORD o, IWMOutputMediaProps_ **props)
    {
        if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
        tt::ScopedLock l(c.lock);
        WmStream *s = c.by_output(o);
        if (!s) return c.is_open() ? E_INVALIDARG : NS_E_INVALID_REQUEST;
        *props = new OutputProps(s->output, s->number);
        return S_OK;
    }
    static HRESULT set_props(WmCore &c, DWORD o, IWMOutputMediaProps_ *props)
    {
        tt::ScopedLock l(c.lock);
        if (!c.is_open()) return NS_E_INVALID_REQUEST;
        return c.set_output(o, props);
    }
    static HRESULT format_count(WmCore &c, DWORD o, DWORD *count)
    {
        if (!count) return E_INVALIDARG;
        if (!tt_mem_writable(count, sizeof(*count))) return E_POINTER;
        tt::ScopedLock l(c.lock);
        WmStream *s = c.by_output(o);
        if (!s) return c.is_open() ? E_INVALIDARG : NS_E_INVALID_REQUEST;
        *count = c.format_count(*s);
        return S_OK;
    }
    static HRESULT get_format(WmCore &c, DWORD o, DWORD i, IWMOutputMediaProps_ **props)
    {
        if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
        tt::ScopedLock l(c.lock);
        WmStream *s = c.by_output(o);
        if (!s) return c.is_open() ? E_INVALIDARG : NS_E_INVALID_REQUEST;
        if (i >= c.format_count(*s)) return NS_E_INVALID_OUTPUT_FORMAT;
        MediaType t;
        c.format_at(*s, i, &t);
        *props = new OutputProps(t, s->number);
        return S_OK;
    }
    static HRESULT get_selected(WmCore &c, WORD n, int *sel)
    {
        if (!sel || !tt_mem_writable(sel, sizeof(*sel))) return E_POINTER;
        tt::ScopedLock l(c.lock);
        WmStream *s = c.by_number(n);
        if (!s) return E_INVALIDARG;
        *sel = s->selection;
        return S_OK;
    }
    static HRESULT set_selected(WmCore &c, WORD count, WORD *nums, int *sels)
    {
        if (count && (!nums || !sels || !tt_mem_readable(nums, (size_t)count * sizeof(*nums)) ||
                      !tt_mem_readable(sels, (size_t)count * sizeof(*sels))))
            return E_INVALIDARG;
        tt::ScopedLock l(c.lock);
        if (!c.is_open()) return NS_E_INVALID_REQUEST;
        return c.select(count, nums, sels);
    }
    static HRESULT set_compressed(WmCore &c, WORD n, BOOL compressed)
    {
        IMFSample_ *drop = nullptr;
        {
            tt::ScopedLock l(c.lock);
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
        tt::ScopedLock l(c.lock);
        WmStream *s = c.by_number(n);
        if (!s) return E_INVALIDARG;
        *compressed = s->compressed;
        return S_OK;
    }
    static HRESULT max_output(WmCore &c, DWORD o, DWORD *max)
    {
        if (!max) return E_INVALIDARG;
        if (!tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        tt::ScopedLock l(c.lock);
        WmStream *s = c.by_output(o);
        if (!s) return E_INVALIDARG;
        *max = c.max_output_size(*s);
        return S_OK;
    }
    static HRESULT max_stream(WmCore &c, WORD n, DWORD *max)
    {
        if (!max) return E_INVALIDARG;
        if (!tt_mem_writable(max, sizeof(*max))) return E_POINTER;
        tt::ScopedLock l(c.lock);
        WmStream *s = c.by_number(n);
        if (!s) return E_INVALIDARG;
        *max = s->max_stream_size;
        return S_OK;
    }
};

class LangListStub final : public TearOff<IWMLanguageList_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetLanguageCount(WORD *n) override { if (!n) return E_INVALIDARG; *n = 0; return S_OK; }
    HRESULT WINAPI GetLanguageDetails(WORD, WCHAR *, WORD *) override { return E_INVALIDARG; }
    HRESULT WINAPI AddLanguageByRFC1766String(const WCHAR *, WORD *) override { return E_NOTIMPL; }
};
class PacketSizeStub final : public TearOff<IWMPacketSize2_> {
    DWORD max_sz_ = 0, min_sz_ = 0;
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetMaxPacketSize(DWORD *s) override { if (!s) return E_POINTER; *s = max_sz_; return S_OK; }
    HRESULT WINAPI SetMaxPacketSize(DWORD s) override { max_sz_ = s; return S_OK; }
    HRESULT WINAPI GetMinPacketSize(DWORD *s) override { if (!s) return E_POINTER; *s = min_sz_; return S_OK; }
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
    HRESULT WINAPI GetTimecodeRangeCount(WORD, WORD *c) override { if (!c) return E_POINTER; *c = 0; return S_OK; }
    HRESULT WINAPI GetTimecodeRangeBounds(WORD, WORD, DWORD *, DWORD *) override { return E_NOTIMPL; }
};
class RefClockStub final : public TearOff<IReferenceClock_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetTime(LONGLONG *t) override { if (!t) return E_POINTER; *t = 0; return S_OK; }
    HRESULT WINAPI AdviseTime(LONGLONG, LONGLONG, HANDLE, DWORD_PTR *) override { return E_NOTIMPL; }
    HRESULT WINAPI AdvisePeriodic(LONGLONG, LONGLONG, HANDLE, DWORD_PTR *) override { return E_NOTIMPL; }
    HRESULT WINAPI Unadvise(DWORD_PTR) override { return S_OK; }
};
class AcceleratorStub final : public TearOff<IWMReaderAccelerator_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetCodecInterface(DWORD, const GUID &, void **p) override { if (p) *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI Notify(DWORD, WM_MEDIA_TYPE_ *) override { return E_NOTIMPL; }
};
class StreamClockStub final : public TearOff<IWMReaderStreamClock_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetTime(QWORD *t) override { if (!t) return E_POINTER; *t = 0; return S_OK; }
    HRESULT WINAPI SetTimer(QWORD, void *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI KillTimer(DWORD) override { return E_NOTIMPL; }
};
class TypeNegStub final : public TearOff<IWMReaderTypeNegotiation_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI TryOutputProps(DWORD, IWMOutputMediaProps_ *) override { return E_NOTIMPL; }
};
class NetConfigStub final : public TearOff<IWMReaderNetworkConfig2_> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI GetBufferingTime(QWORD *t) override { if (!t) return E_POINTER; *t = 50000000; return S_OK; }
    HRESULT WINAPI SetBufferingTime(QWORD) override { return S_OK; }
    HRESULT WINAPI GetUDPPortRanges(void *, DWORD *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI SetUDPPortRanges(void *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetProxySettings(const WCHAR *, int *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetProxySettings(const WCHAR *, int) override { return E_NOTIMPL; }
    HRESULT WINAPI GetProxyHostName(const WCHAR *, WCHAR *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetProxyHostName(const WCHAR *, const WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetProxyPort(const WCHAR *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetProxyPort(const WCHAR *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetProxyExceptionList(const WCHAR *, WCHAR *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetProxyExceptionList(const WCHAR *, const WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetProxyBypassForLocal(const WCHAR *, BOOL *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetProxyBypassForLocal(const WCHAR *, BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI GetForceRerunAutoProxyDetection(BOOL *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetForceRerunAutoProxyDetection(BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI GetEnableMulticast(BOOL *m) override { if (!m) return E_POINTER; *m = FALSE; return S_OK; }
    HRESULT WINAPI SetEnableMulticast(BOOL) override { return S_OK; }
    HRESULT WINAPI GetEnableHTTP(BOOL *e) override { if (!e) return E_POINTER; *e = TRUE; return S_OK; }
    HRESULT WINAPI SetEnableHTTP(BOOL) override { return S_OK; }
    HRESULT WINAPI GetEnableUDP(BOOL *e) override { if (!e) return E_POINTER; *e = FALSE; return S_OK; }
    HRESULT WINAPI SetEnableUDP(BOOL) override { return S_OK; }
    HRESULT WINAPI GetEnableTCP(BOOL *e) override { if (!e) return E_POINTER; *e = TRUE; return S_OK; }
    HRESULT WINAPI SetEnableTCP(BOOL) override { return S_OK; }
    HRESULT WINAPI ResetProtocolRollover() override { return S_OK; }
    HRESULT WINAPI GetConnectionBandwidth(DWORD *b) override { if (!b) return E_POINTER; *b = 0; return S_OK; }
    HRESULT WINAPI SetConnectionBandwidth(DWORD) override { return S_OK; }
    HRESULT WINAPI GetNumProtocolsSupported(DWORD *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetSupportedProtocolName(DWORD, WCHAR *, DWORD *) override { return E_INVALIDARG; }
    HRESULT WINAPI AddLoggingUrl(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI GetLoggingUrl(DWORD, WCHAR *, DWORD *) override { return E_INVALIDARG; }
    HRESULT WINAPI GetLoggingUrlCount(DWORD *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI ResetLoggingUrlList() override { return S_OK; }
    HRESULT WINAPI GetEnableContentCaching(BOOL *e) override { if (!e) return E_POINTER; *e = FALSE; return S_OK; }
    HRESULT WINAPI SetEnableContentCaching(BOOL) override { return S_OK; }
    HRESULT WINAPI GetEnableFastCache(BOOL *e) override { if (!e) return E_POINTER; *e = FALSE; return S_OK; }
    HRESULT WINAPI SetEnableFastCache(BOOL) override { return S_OK; }
    HRESULT WINAPI GetAcceleratedStreamingDuration(QWORD *d) override { if (!d) return E_POINTER; *d = 0; return S_OK; }
    HRESULT WINAPI SetAcceleratedStreamingDuration(QWORD) override { return S_OK; }
    HRESULT WINAPI GetAutoReconnectLimit(DWORD *l) override { if (!l) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI SetAutoReconnectLimit(DWORD) override { return S_OK; }
    HRESULT WINAPI GetEnableResends(BOOL *e) override { if (!e) return E_POINTER; *e = FALSE; return S_OK; }
    HRESULT WINAPI SetEnableResends(BOOL) override { return S_OK; }
    HRESULT WINAPI GetEnableThinning(BOOL *e) override { if (!e) return E_POINTER; *e = FALSE; return S_OK; }
    HRESULT WINAPI SetEnableThinning(BOOL) override { return S_OK; }
    HRESULT WINAPI GetMaxNetPacketSize(DWORD *s) override { if (!s) return E_POINTER; *s = 0; return S_OK; }
};

/* ================================================================== IWMSyncReader2 */

class SyncReader final : public tt::Com<SyncReader, IWMSyncReader2_> {
    WmCore core_;
    Profile profile_{ this, &core_ };
    HeaderInfo header_{ this, &core_ };
    LangListStub lang_{ this };
    PacketSizeStub pkt_size_{ this };
    PlaylistBurnStub burn_{ this };
    TimecodeStub timecode_{ this };

    static HRESULT alloc(void *ctx, const OutFmt &f, const RawSample &, DWORD size, INSSBuffer_ **out)
    {
        IWMReaderAllocatorEx_ *a = (IWMReaderAllocatorEx_ *)ctx;
        if (f.compressed) return a->AllocateForStreamEx(f.number, size, out, 0, 0, 0, nullptr);
        return a->AllocateForOutputEx(f.out_num, size, out, 0, 0, 0, nullptr);
    }
    HRESULT open(const WCHAR *path, IStream_ *stm)
    {
        tt::UnwindLock l(core_.lock);
        if (core_.is_open()) return E_UNEXPECTED_;
        char *u = path ? tt_mf_unix_url(path) : nullptr;
        HRESULT hr = core_.open(u, stm, true);
        free(u);
        return hr;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IWMProfile || g == IID_IWMProfile2 || g == IID_IWMProfile3) { AddRef(); *out = static_cast<IWMProfile3_ *>(&profile_); return S_OK; }
        if (g == IID_IWMHeaderInfo || g == IID_IWMHeaderInfo2 || g == IID_IWMHeaderInfo3) { AddRef(); *out = static_cast<IWMHeaderInfo3_ *>(&header_); return S_OK; }
        if (g == IID_IWMLanguageList) { AddRef(); *out = static_cast<IWMLanguageList_ *>(&lang_); return S_OK; }
        if (g == IID_IWMPacketSize || g == IID_IWMPacketSize2) { AddRef(); *out = static_cast<IWMPacketSize2_ *>(&pkt_size_); return S_OK; }
        if (g == IID_IWMReaderPlaylistBurn) { AddRef(); *out = static_cast<IWMReaderPlaylistBurn_ *>(&burn_); return S_OK; }
        if (g == IID_IWMReaderTimecode) { AddRef(); *out = static_cast<IWMReaderTimecode_ *>(&timecode_); return S_OK; }
        return qi(g, out, { &IID_IWMSyncReader, &IID_IWMSyncReader2 });
    }
    HRESULT WINAPI Open(const WCHAR *path) override { if (!path) return E_INVALIDARG; return open(path, nullptr); }
    HRESULT WINAPI OpenStream(IStream_ *stm) override { if (!stm) return E_INVALIDARG; return open(nullptr, stm); }
    HRESULT WINAPI Close() override
    {
        std::vector<AllocBox *> old_allocs;
        {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return NS_E_INVALID_REQUEST;
            for (auto &s : core_.streams) {
                if (s.alloc_stream) { old_allocs.push_back(s.alloc_stream); s.alloc_stream = nullptr; }
                if (s.alloc_output) { old_allocs.push_back(s.alloc_output); s.alloc_output = nullptr; }
            }
            core_.close();
        }
        for (AllocBox *b : old_allocs) b->release();
        return S_OK;
    }
    HRESULT WINAPI SetRange(QWORD start, LONGLONG duration) override
    {
        tt::UnwindLock l(core_.lock);
        if (!core_.is_open()) return NS_E_INVALID_REQUEST;
        if ((LONGLONG)start < 0) return E_INVALIDARG;
        return core_.seek((LONGLONG)start, duration);
    }
    HRESULT WINAPI SetRangeByFrameEx(WORD stream, QWORD frame, LONGLONG frames, QWORD *start) override
    {
        if (start && !tt_mem_writable(start, sizeof(*start))) return E_POINTER;
        tt::UnwindLock l(core_.lock);
        if (!core_.is_open()) return NS_E_INVALID_REQUEST;
        WmStream *s = core_.by_number(stream);
        /* frames count from 1 at the stream's first timestamp; times come from the frame rate */
        if (!s || !s->video || !frame || frames < 0) return E_INVALIDARG;
        if (!s->frame_dur) return NS_E_INVALID_REQUEST;
        if (frame - 1 > (QWORD)((INT64_MAX - s->start_ts) / s->frame_dur)) return E_INVALIDARG;
        if (frames > INT64_MAX / s->frame_dur) frames = 0;   /* to the end */
        LONGLONG t = s->start_ts + (LONGLONG)(frame - 1) * s->frame_dur;
        HRESULT hr = core_.seek(t, frames * s->frame_dur);
        if (hr >= 0 && start) *start = (QWORD)t;
        return hr;
    }
    HRESULT WINAPI SetRangeByFrame(WORD stream, QWORD frame, LONGLONG frames) override { return SetRangeByFrameEx(stream, frame, frames, nullptr); }
    HRESULT WINAPI SetRangeByTimecode(WORD, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetNextSample(WORD stream, INSSBuffer_ **sample, QWORD *time, QWORD *duration, DWORD *flags, DWORD *output, WORD *stream_out) override
    {
        if (!sample || !time || !duration || !flags) return E_INVALIDARG;
        if (!tt_mem_writable(sample, sizeof(*sample)) || !tt_mem_writable(time, sizeof(*time)) ||
            !tt_mem_writable(duration, sizeof(*duration)) || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (output && !tt_mem_writable(output, sizeof(*output))) return E_POINTER;
        if (stream_out && !tt_mem_writable(stream_out, sizeof(*stream_out))) return E_POINTER;
        *sample = nullptr;
        if (!stream && !output && !stream_out) return E_INVALIDARG;   /* the caller would not know what it got */
        RawSample r;
        OutFmt f = {};
        AllocBox *app_box = nullptr;
        {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return NS_E_INVALID_REQUEST;
            WmStream *want = nullptr;
            if (stream) {
                if (!(want = core_.by_number(stream))) return E_INVALIDARG;
                if (want->selection == WMT_OFF) return NS_E_INVALID_REQUEST;
                if (stream_out) *stream_out = stream;
            }
            HRESULT hr = core_.read(want, &r);
            if (hr < 0) return hr;
            core_.alloc_locked = true;
            f = WmCore::out_fmt(*r.s);
            app_box = f.compressed ? r.s->alloc_stream : r.s->alloc_output;
            if (app_box) app_box->retain();
        }
        IWMReaderAllocatorEx_ *app = app_box ? app_box->p : nullptr;
        Allocator a{ alloc, app };
        HRESULT hr = WmCore::make_buffer(r, f, app ? &a : nullptr, sample);
        if (app_box) app_box->release();
        r.smp->Release();
        if (hr < 0) return app ? NS_E_NO_MORE_SAMPLES : hr;
        *time = (QWORD)r.ts; *duration = (QWORD)std::max<LONGLONG>(r.dur, 0); *flags = r.flags;
        if (output) *output = f.out_num;
        if (stream_out) *stream_out = f.number;
        return S_OK;
    }
    HRESULT WINAPI SetStreamsSelected(WORD count, WORD *nums, int *sels) override { return ReaderCommon::set_selected(core_, count, nums, sels); }
    HRESULT WINAPI GetStreamSelected(WORD n, int *sel) override { return ReaderCommon::get_selected(core_, n, sel); }
    HRESULT WINAPI SetReadStreamSamples(WORD n, BOOL c) override { return ReaderCommon::set_compressed(core_, n, c); }
    HRESULT WINAPI GetReadStreamSamples(WORD n, BOOL *c) override { return ReaderCommon::get_compressed(core_, n, c); }
    HRESULT WINAPI GetOutputSetting(DWORD o, const WCHAR *name, int *type, BYTE *value, WORD *len) override
    {
        tt::ScopedLock l(core_.lock);
        return core_.get_setting(o, name, type, value, len);
    }
    HRESULT WINAPI SetOutputSetting(DWORD o, const WCHAR *name, int type, const BYTE *value, WORD len) override
    {
        tt::ScopedLock l(core_.lock);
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
        tt::ScopedLock l(core_.lock);
        WmStream *s = core_.by_number(n);
        if (!s) return E_INVALIDARG;
        *o = s->out_num;
        return S_OK;
    }
    HRESULT WINAPI GetStreamNumberForOutput(DWORD o, WORD *n) override
    {
        if (!n) return E_INVALIDARG;
        if (!tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        tt::ScopedLock l(core_.lock);
        WmStream *s = core_.by_output(o);
        if (!s) return E_INVALIDARG;
        *n = s->number;
        return S_OK;
    }
    HRESULT WINAPI GetMaxOutputSampleSize(DWORD o, DWORD *max) override { return ReaderCommon::max_output(core_, o, max); }
    HRESULT WINAPI GetMaxStreamSampleSize(WORD n, DWORD *max) override { return ReaderCommon::max_stream(core_, n, max); }
    HRESULT WINAPI SetAllocateForOutput(DWORD o, IWMReaderAllocatorEx_ *a) override
    {
        AllocBox *nb = a ? AllocBox::make(a) : nullptr;
        if (a && !nb) return E_OUTOFMEMORY;
        AllocBox *old = nullptr;
        HRESULT hr = S_OK;
        {
            tt::ScopedLock l(core_.lock);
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
        *a = nullptr;
        AllocBox *b = nullptr;
        {
            tt::ScopedLock l(core_.lock);
            WmStream *s = core_.by_output(o);
            if (!s) return E_INVALIDARG;
            b = s->alloc_output;
            if (b) b->retain();
        }
        *a = b ? b->p : nullptr;
        if (*a) (*a)->AddRef();
        if (b) b->release();
        return S_OK;
    }
    HRESULT WINAPI SetAllocateForStream(DWORD n, IWMReaderAllocatorEx_ *a) override
    {
        AllocBox *nb = a ? AllocBox::make(a) : nullptr;
        if (a && !nb) return E_OUTOFMEMORY;
        AllocBox *old = nullptr;
        HRESULT hr = S_OK;
        {
            tt::ScopedLock l(core_.lock);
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
        *a = nullptr;
        AllocBox *b = nullptr;
        {
            tt::ScopedLock l(core_.lock);
            WmStream *s = n <= 0xFFFF ? core_.by_number((WORD)n) : nullptr;
            if (!s) return E_INVALIDARG;
            b = s->alloc_stream;
            if (b) b->retain();
        }
        *a = b ? b->p : nullptr;
        if (*a) (*a)->AddRef();
        if (b) b->release();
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
    struct RpcWorker {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
        void (*fn)(void *) = nullptr;
        void *arg = nullptr;
        bool running = false;
        bool stop_req = false;
        bool has_work = false;
        AsyncState *owner = nullptr;

        ~RpcWorker() { stop(); pthread_cond_destroy(&cv); pthread_mutex_destroy(&mu); }
        static void entry(void *p)
        {
            RpcWorker *w = (RpcWorker *)p;
            AsyncState::tl_state = w->owner;
            pthread_mutex_lock(&w->mu);
            for (;;) {
                while (!w->has_work && !w->stop_req) pthread_cond_wait(&w->cv, &w->mu);
                if (!w->has_work && w->stop_req) break;
                auto f = w->fn; void *a = w->arg;
                pthread_mutex_unlock(&w->mu);
                f(a);
                pthread_mutex_lock(&w->mu);
                w->fn = nullptr; w->arg = nullptr; w->has_work = false;
                pthread_cond_broadcast(&w->cv);
            }
            w->running = false;
            pthread_cond_broadcast(&w->cv);
            pthread_mutex_unlock(&w->mu);
            AsyncState::tl_state = nullptr;
        }
        bool start(AsyncState *o)
        {
            tt::ScopedLock l(mu);
            if (running) return true;
            owner = o; stop_req = false; has_work = false; running = true;
            if (!tt_mf_thread(entry, this)) { running = false; return false; }
            return true;
        }
        template <class F> bool call(F &&f)
        {
            using Fn = typename std::remove_reference<F>::type;
            tt::ScopedLock l(mu);
            while (has_work && running && !stop_req) pthread_cond_wait(&cv, &mu);
            if (!running || stop_req) return false;
            auto thunk = [](void *p) { (*static_cast<Fn *>(p))(); };
            fn = thunk; arg = &f; has_work = true;
            pthread_cond_broadcast(&cv);
            while (has_work) pthread_cond_wait(&cv, &mu);
            return true;
        }
        void stop()
        {
            tt::ScopedLock l(mu);
            if (!running) return;
            stop_req = true;
            pthread_cond_broadcast(&cv);
            while (running) pthread_cond_wait(&cv, &mu);
        }
    };

    LONG refs = 1;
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
    bool closing = false;                    /* Close was called; the thread is ending */
    bool running = false, paused = false, eof = false;
    double clock_base = 0, paused_at = 0;    /* the real clock (seconds) at the start position */
    LONGLONG start_pos = 0;
    float rate = 1;
    bool user_clock = false, ontime_due = false;
    LONGLONG user_time = -1;                 /* DeliverTime's limit (-1: none yet) */
    RawSample pending;                       /* read, waiting for its time */
    RpcWorker io_worker;                     /* dedicated input/demux/allocator thread */
    std::vector<RpcWorker *> out_workers;    /* per-output dedicated delivery threads */

    AsyncState()
    {
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_cond_init(&cond, &a);
        pthread_condattr_destroy(&a);
        core.async = true;
    }
    ~AsyncState()
    {
        stop_out_workers();
        io_worker.stop();
        drop_pending();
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
        if (out_num >= 64) return nullptr;
        if (out_num >= out_workers.size()) out_workers.resize(out_num + 1, nullptr);
        if (!out_workers[out_num]) {
            RpcWorker *w = new (std::nothrow) RpcWorker();
            if (!w || !w->start(this)) { delete w; return nullptr; }
            out_workers[out_num] = w;
        }
        return out_workers[out_num];
    }
    void ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unref() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) delete this; }
    void drop_pending() { if (pending.smp) pending.smp->Release(); pending = RawSample(); }
    void post(const Op &op) { tt::ScopedLock l(lock); ops.push_back(op); pthread_cond_broadcast(&cond); }

    static HRESULT alloc(void *p, const OutFmt &f, const RawSample &, DWORD size, INSSBuffer_ **out)
    {
        AsyncState *st = (AsyncState *)p;
        if (f.compressed) return st->cba->AllocateForStream(f.number, size, out, nullptr);
        return st->cba->AllocateForOutput(f.out_num, size, out, nullptr);
    }
    void status(int st, void *c)
    {
        DWORD zero = 0;
        cb->OnStatus(st, S_OK, T_DWORD, (BYTE *)&zero, c);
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
            auto do_seek = [&]() {
                tt::UnwindLock c(core.lock);
                if (!here) { core.seek(op.pos, op.dur); start_pos = op.pos; }
                else {
                    start_pos = pending.smp ? std::min(pending.ts, core.position()) : core.position();
                    core.range_end = op.dur && op.dur <= INT64_MAX - start_pos ? start_pos + op.dur : -1;
                    if (pending.smp && core.range_end >= 0 && pending.ts >= core.range_end) { pending.s->eos = true; drop_pending(); }
                }
            };
            if (!io_worker.call(do_seek)) do_seek();
            {
                tt::ScopedLock l(lock);
                ctx = op.ctx; rate = op.rate; running = true; paused = false; eof = false;
                clock_base = now_seconds(); user_time = -1; ontime_due = false;
            }
            status(WMT_STARTED, op.ctx);
            break;
        }
        case OP_STOP:   /* the pending sample stays for Start(WM_START_CURRENTPOSITION) */
            { tt::ScopedLock l(lock); running = false; paused = false; }
            status(WMT_STOPPED, ctx);
            break;
        case OP_PAUSE: {
            bool was;
            { tt::ScopedLock l(lock); was = running && !paused; if (was) { paused = true; paused_at = now_seconds(); } }
            if (was) status(WMT_STOPPED, ctx);
            break;
        }
        case OP_RESUME: {
            bool was;
            { tt::ScopedLock l(lock); was = running && paused; if (was) { paused = false; clock_base += now_seconds() - paused_at; } }
            if (was) status(WMT_STARTED, ctx);
            break;
        }
        case OP_DELIVER: { tt::ScopedLock l(lock); user_time = op.pos; ontime_due = true; break; }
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
        INSSBuffer_ *b = nullptr;
        OutFmt f;
        bool app, stale, dedicated;
        {
            tt::ScopedLock c(core.lock);
            const WmStream &s = *r.s;
            f = WmCore::out_fmt(s);
            stale = r.gen != s.gen;   /* read before SetOutputProps/SetReceiveStreamSamples: dropped */
            app = cba && (f.compressed ? s.cb_alloc_stream : s.cb_alloc_output);
            dedicated = s.settings[SETTING_DEDICATED] != 0;
        }
        HRESULT hr = E_FAIL;
        if (!stale && (!f.compressed || cba)) {
            Allocator a{ alloc, this };
            auto do_alloc = [&]() { hr = WmCore::make_buffer(r, f, app ? &a : nullptr, &b); };
            if (!app || !io_worker.call(do_alloc)) do_alloc();
        }
        if (hr >= 0) {
            QWORD dur = (QWORD)std::max<LONGLONG>(r.dur, 0);
            auto do_cb = [&]() {
                if (f.compressed) cba->OnStreamSample(f.number, (QWORD)r.ts, dur, r.flags, b, ctx);
                else cb->OnSample(f.out_num, (QWORD)r.ts, dur, r.flags, b, ctx);
            };
            RpcWorker *ow = dedicated ? get_out_worker(f.out_num) : nullptr;
            if (!ow || !ow->call(do_cb)) do_cb();
            b->Release();
        }
        r.smp->Release();
        r = RawSample();
    }
    void run()
    {
        pthread_mutex_lock(&lock);
        for (;;) {
            if (!ops.empty()) {
                Op op = ops.front();
                ops.pop_front();
                pthread_mutex_unlock(&lock);
                bool more = handle(op);
                pthread_mutex_lock(&lock);
                if (!more) break;
                continue;
            }
            if (running && !paused && !eof) {
                if (!pending.smp) {
                    pthread_mutex_unlock(&lock);
                    RawSample r;
                    HRESULT hr = E_FAIL;
                    auto do_read = [&]() { tt::UnwindLock c(core.lock); hr = core.read(nullptr, &r); };
                    if (!io_worker.call(do_read)) do_read();
                    if (hr < 0) {
                        status(WMT_END_OF_STREAMING, ctx);
                        status(WMT_EOF, ctx);
                        pthread_mutex_lock(&lock);
                        eof = true;
                    } else {
                        pthread_mutex_lock(&lock);
                        pending = r;
                    }
                    continue;
                }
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
                    RawSample r = pending;
                    pending = RawSample();
                    pthread_mutex_unlock(&lock);
                    deliver(r);
                    pthread_mutex_lock(&lock);
                    continue;
                }
                if (user_clock) {
                    if (send_ontime()) continue;
                    pthread_cond_wait(&cond, &lock);
                } else {
                    struct timespec ts;
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    double clamped = std::min(wait, 1.0);
                    int64_t add_ns = clamped > 0.0 ? (int64_t)(clamped * 1e9) : 0;
                    int64_t nsec = (int64_t)ts.tv_nsec + add_ns;
                    ts.tv_sec += (time_t)(nsec / 1000000000LL);
                    ts.tv_nsec = (long)(nsec % 1000000000LL);
                    pthread_cond_clockwait(&cond, &lock, CLOCK_MONOTONIC, &ts);   /* (bug: a timedwait, on CLOCK_REALTIME: spun) */
                }
                continue;
            }
            if (running && eof && user_clock && send_ontime()) continue;
            pthread_cond_wait(&cond, &lock);
        }
        /* closed: stop helper threads and release callbacks before Close returns */
        IWMReaderCallback_ *c1 = cb;
        IWMReaderCallbackAdvanced_ *c2 = cba;
        cba = nullptr; cb = nullptr;
        pthread_mutex_unlock(&lock);
        stop_out_workers();
        if (c2) c2->Release();
        c1->Release();
        auto do_close = [&]() { tt::UnwindLock c(core.lock); core.close(); };
        if (!io_worker.call(do_close)) do_close();
        io_worker.stop();
        pthread_mutex_lock(&lock);
        thread = closing = false;
        pthread_cond_broadcast(&cond);
        pthread_mutex_unlock(&lock);
    }
    /* OnTime after DeliverTime once the samples up to its time are out (lock held; dropped around the call) */
    bool send_ontime()
    {
        if (!ontime_due || user_time < 0) return false;
        ontime_due = false;
        LONGLONG t = user_time;
        void *c = ctx;
        pthread_mutex_unlock(&lock);
        if (cba) cba->OnTime((QWORD)t, c);
        pthread_mutex_lock(&lock);
        return true;
    }
    static void thread_main(void *p)
    {
        AsyncState *s = (AsyncState *)p;
        tl_state = s;
        s->run();
        tl_state = nullptr;
        s->unref();
    }
    static __thread AsyncState *tl_state;   /* the delivery thread's reader (calls from callbacks) */
};
__thread AsyncState *AsyncState::tl_state;

class AsyncReader final : public tt::Com<AsyncReader, IWMReader_> {
    AsyncState *st_ = new AsyncState;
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
            tt::ScopedLock l(s_->lock);
            *user = s_->user_clock;
            return S_OK;
        }
        HRESULT WINAPI DeliverTime(QWORD t) override
        {
            tt::ScopedLock l(s_->lock);
            if (!s_->user_clock || !s_->thread || s_->closing) return E_UNEXPECTED_;
            if ((LONGLONG)t < 0) t = (QWORD)INT64_MAX;
            else if (t <= (QWORD)INT64_MAX - 9999) t = ((t + 9999) / 10000) * 10000;
            Op op{ OP_DELIVER };
            op.pos = (LONGLONG)t;
            s_->ops.push_back(op);
            pthread_cond_broadcast(&s_->cond);
            return S_OK;
        }
        HRESULT WINAPI SetManualStreamSelection(BOOL m) override { manual_ = m; return S_OK; }
        HRESULT WINAPI GetManualStreamSelection(BOOL *m) override { if (!m) return E_INVALIDARG; *m = manual_; return S_OK; }
        HRESULT WINAPI SetStreamsSelected(WORD count, WORD *nums, int *sels) override { return ReaderCommon::set_selected(s_->core, count, nums, sels); }
        HRESULT WINAPI GetStreamSelected(WORD n, int *sel) override { return ReaderCommon::get_selected(s_->core, n, sel); }
        HRESULT WINAPI SetReceiveSelectionCallbacks(BOOL g) override { sel_callbacks_ = g; return S_OK; }
        HRESULT WINAPI GetReceiveSelectionCallbacks(BOOL *g) override { if (!g) return E_INVALIDARG; *g = sel_callbacks_; return S_OK; }
        HRESULT WINAPI SetReceiveStreamSamples(WORD n, BOOL r) override { return ReaderCommon::set_compressed(s_->core, n, r); }
        HRESULT WINAPI GetReceiveStreamSamples(WORD n, BOOL *r) override { return ReaderCommon::get_compressed(s_->core, n, r); }
        HRESULT WINAPI SetAllocateForOutput(DWORD o, BOOL a) override
        {
            bool busy = false;
            { tt::ScopedLock sl(s_->lock); busy = s_->running && !s_->eof; }
            if (busy) return E_UNEXPECTED_;
            tt::ScopedLock l(s_->core.lock);
            WmStream *s = s_->core.by_output(o);
            if (!s) return E_INVALIDARG;
            s->cb_alloc_output = !!a;
            return S_OK;
        }
        HRESULT WINAPI GetAllocateForOutput(DWORD o, BOOL *a) override
        {
            if (!a) return E_INVALIDARG;
            if (!tt_mem_writable(a, sizeof(*a))) return E_POINTER;
            tt::ScopedLock l(s_->core.lock);
            WmStream *s = s_->core.by_output(o);
            if (!s) return E_INVALIDARG;
            *a = s->cb_alloc_output;
            return S_OK;
        }
        HRESULT WINAPI SetAllocateForStream(WORD n, BOOL a) override
        {
            bool busy = false;
            { tt::ScopedLock sl(s_->lock); busy = s_->running && !s_->eof; }
            if (busy) return E_UNEXPECTED_;
            tt::ScopedLock l(s_->core.lock);
            WmStream *s = s_->core.by_number(n);
            if (!s) return E_INVALIDARG;
            s->cb_alloc_stream = !!a;
            return S_OK;
        }
        HRESULT WINAPI GetAllocateForStream(WORD n, BOOL *a) override
        {
            if (!a) return E_INVALIDARG;
            if (!tt_mem_writable(a, sizeof(*a))) return E_POINTER;
            tt::ScopedLock l(s_->core.lock);
            WmStream *s = s_->core.by_number(n);
            if (!s) return E_INVALIDARG;
            *a = s->cb_alloc_stream;
            return S_OK;
        }
        HRESULT WINAPI GetStatistics(void *p) override
        {
            /* WM_READER_STATISTICS: cbSize, bandwidth, packets received/recovered/lost, quality */
            struct Stats { DWORD cbSize, dwBandwidth, cPacketsReceived, cPacketsRecovered, cPacketsLost; WORD wQuality; };
            Stats *s = (Stats *)p;
            if (!s || s->cbSize != sizeof(Stats)) return E_INVALIDARG;
            *s = { sizeof(Stats), 0, 0, 0, 0, 100 };
            return S_OK;
        }
        HRESULT WINAPI SetClientInfo(void *) override { return S_OK; }
        HRESULT WINAPI GetMaxOutputSampleSize(DWORD o, DWORD *max) override { return ReaderCommon::max_output(s_->core, o, max); }
        HRESULT WINAPI GetMaxStreamSampleSize(WORD n, DWORD *max) override { return ReaderCommon::max_stream(s_->core, n, max); }
        HRESULT WINAPI NotifyLateDelivery(QWORD) override { return S_OK; }
        HRESULT WINAPI SetPlayMode(int m) override { if (m < 0 || m > 3) return E_INVALIDARG; mode_ = m; return S_OK; }
        HRESULT WINAPI GetPlayMode(int *m) override { if (!m) return E_INVALIDARG; *m = mode_; return S_OK; }
        HRESULT WINAPI GetBufferProgress(DWORD *pct, QWORD *buffering) override
        {
            if (!pct || !buffering) return E_INVALIDARG;
            *pct = 100; *buffering = 0;
            return S_OK;
        }
        HRESULT WINAPI GetDownloadProgress(DWORD *pct, QWORD *bytes, QWORD *dl) override
        {
            if (!pct || !bytes || !dl) return E_INVALIDARG;
            *pct = 100; *bytes = 0; *dl = 0;
            return S_OK;
        }
        HRESULT WINAPI GetSaveAsProgress(DWORD *pct) override { if (!pct) return E_INVALIDARG; *pct = 0; return S_OK; }
        HRESULT WINAPI SaveFileAs(const WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetProtocolName(WCHAR *name, DWORD *len) override { return copy_wstr("file", name, len); }
        HRESULT WINAPI StartAtMarker(WORD m, QWORD dur, float rate, void *ctx) override
        {
            QWORD t;
            {
                tt::ScopedLock l(s_->core.lock);
                if (!s_->core.is_open()) return NS_E_INVALID_REQUEST;
                if (m >= s_->core.markers.size()) return E_INVALIDARG;
                t = s_->core.markers[m].time;
            }
            return start(t, dur, rate, ctx);
        }
        HRESULT start(QWORD t, QWORD dur, float rate, void *ctx);
        HRESULT WINAPI GetOutputSetting(DWORD o, const WCHAR *name, int *type, BYTE *value, WORD *len) override
        {
            tt::ScopedLock l(s_->core.lock);
            return s_->core.get_setting(o, name, type, value, len);
        }
        HRESULT WINAPI SetOutputSetting(DWORD o, const WCHAR *name, int type, const BYTE *value, WORD len) override
        {
            tt::ScopedLock l(s_->core.lock);
            return s_->core.set_setting(o, name, type, value, len);
        }
        HRESULT WINAPI Preroll(QWORD, QWORD, float) override { return S_OK; }
        HRESULT WINAPI SetLogClientID(BOOL l) override { log_ = l; return S_OK; }
        HRESULT WINAPI GetLogClientID(BOOL *l) override { if (!l) return E_INVALIDARG; *l = log_; return S_OK; }
        HRESULT WINAPI StopBuffering() override { return S_OK; }
        HRESULT WINAPI OpenStream(IStream_ *stm, IWMReaderCallback_ *cb, void *ctx) override;
        /* IWMReaderAdvanced3..6 */
        HRESULT WINAPI StopNetStreaming() override { return E_NOTIMPL; }
        HRESULT WINAPI StartAtPosition(WORD, void *, void *, int, float, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetLanguageCount(DWORD, WORD *c) override { if (!c) return E_POINTER; *c = 0; return S_OK; }
        HRESULT WINAPI GetLanguage(DWORD, WORD, WCHAR *, WORD *) override { return E_INVALIDARG; }
        HRESULT WINAPI GetMaxSpeedFactor(double *f) override { if (!f) return E_POINTER; *f = 1.0; return S_OK; }
        HRESULT WINAPI IsUsingFastCache(BOOL *b) override { if (!b) return E_POINTER; *b = FALSE; return S_OK; }
        HRESULT WINAPI AddLogParam(const WCHAR *, const WCHAR *, const WCHAR *) override { return S_OK; }
        HRESULT WINAPI SendLogParams() override { return S_OK; }
        HRESULT WINAPI CanSaveFileAs(BOOL *b) override { if (!b) return E_POINTER; *b = FALSE; return S_OK; }
        HRESULT WINAPI CancelSaveFileAs() override { return S_OK; }
        HRESULT WINAPI GetURL(WCHAR *, DWORD *) override { return E_NOTIMPL; }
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
    TypeNegStub type_neg_{ this };
    NetConfigStub net_cfg_{ this };

public:
    HRESULT open(const WCHAR *url, IStream_ *stm, IWMReaderCallback_ *cb, void *ctx)
    {
        if ((!url && !stm) || !cb) return E_INVALIDARG;
        {
            /* after a Close from a callback the thread is still ending: wait for it (not on that thread) */
            tt::ScopedLock l(st_->lock);
            if (st_->opening || (st_->thread && (!st_->closing || AsyncState::tl_state == st_))) return E_UNEXPECTED_;
            while (st_->thread) pthread_cond_wait(&st_->cond, &st_->lock);
            if (st_->opening) return E_UNEXPECTED_;
            st_->opening = true;
        }
        HRESULT hr = E_OUTOFMEMORY;
        if (st_->io_worker.start(st_)) {
            char *u = url ? tt_mf_unix_url(url) : nullptr;
            auto do_open = [&]() {
                tt::UnwindLock c(st_->core.lock);
                if (st_->core.is_open()) { hr = E_UNEXPECTED_; return; }
                hr = st_->core.open(u, stm, true);
            };
            if (!st_->io_worker.call(do_open)) do_open();
            free(u);
        }
        if (hr < 0) {
            st_->io_worker.stop();
            tt::ScopedLock l(st_->lock);
            st_->opening = false;
            return hr;
        }
        IWMReaderCallbackAdvanced_ *cba = nullptr;
        if (cb->QueryInterface(IID_IWMReaderCallbackAdvanced, (void **)&cba) < 0) cba = nullptr;
        cb->AddRef();
        {
            tt::ScopedLock l(st_->lock);
            st_->cb = cb; st_->cba = cba; st_->open_ctx = ctx; st_->ctx = nullptr;
            st_->running = st_->paused = st_->eof = false;
            st_->user_time = -1; st_->ontime_due = false;
            st_->ops.clear();
            st_->ops.push_back({ OP_OPENED });
            st_->thread = true;
            st_->opening = false;
        }
        st_->ref();
        if (!tt_mf_thread(AsyncState::thread_main, st_)) {
            st_->unref();
            {
                tt::ScopedLock l(st_->lock);
                st_->opening = true; st_->cb = nullptr; st_->cba = nullptr;
            }
            if (cba) cba->Release();
            cb->Release();
            auto do_close = [&]() { tt::UnwindLock c(st_->core.lock); st_->core.close(); };
            if (!st_->io_worker.call(do_close)) do_close();
            st_->io_worker.stop();
            {
                tt::ScopedLock l(st_->lock);
                st_->thread = st_->closing = st_->opening = false;
                pthread_cond_broadcast(&st_->cond);
            }
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT start(QWORD t, QWORD dur, float rate, void *ctx)
    {
        if (!(rate > 0)) return E_INVALIDARG;
        if ((LONGLONG)t < 0 && t != WM_START_CURRENTPOSITION) return E_INVALIDARG;
        if ((LONGLONG)dur < 0) dur = 0;   /* past any end: to the end */
        tt::ScopedLock l(st_->lock);
        if (!st_->thread || st_->closing) return NS_E_INVALID_REQUEST;
        Op op{ OP_START };
        op.pos = (LONGLONG)t; op.dur = (LONGLONG)dur; op.rate = rate; op.ctx = ctx;
        st_->ops.push_back(op);
        pthread_cond_broadcast(&st_->cond);
        return S_OK;
    }
    /* stops the delivery thread: waits for WMT_CLOSED unless called from the thread itself */
    HRESULT close()
    {
        tt::ScopedLock l(st_->lock);
        if (!st_->thread) return NS_E_INVALID_REQUEST;
        bool again = st_->closing;
        if (!again) {
            st_->closing = true;
            st_->ops.push_back({ OP_CLOSE });
            pthread_cond_broadcast(&st_->cond);
        }
        if (AsyncState::tl_state != st_) while (st_->thread) pthread_cond_wait(&st_->cond, &st_->lock);
        return again ? NS_E_INVALID_REQUEST : S_OK;
    }
    ~AsyncReader()
    {
        close();
        st_->unref();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IWMReaderAdvanced || g == IID_IWMReaderAdvanced2 || g == IID_IWMReaderAdvanced3 ||
            g == IID_IWMReaderAdvanced4 || g == IID_IWMReaderAdvanced5 || g == IID_IWMReaderAdvanced6) { AddRef(); *out = static_cast<IWMReaderAdvanced6_ *>(&adv_); return S_OK; }
        if (g == IID_IWMProfile || g == IID_IWMProfile2 || g == IID_IWMProfile3) { AddRef(); *out = static_cast<IWMProfile3_ *>(&profile_); return S_OK; }
        if (g == IID_IWMHeaderInfo || g == IID_IWMHeaderInfo2 || g == IID_IWMHeaderInfo3) { AddRef(); *out = static_cast<IWMHeaderInfo3_ *>(&header_); return S_OK; }
        if (g == IID_IReferenceClock) { AddRef(); *out = static_cast<IReferenceClock_ *>(&ref_clock_); return S_OK; }
        if (g == IID_IWMLanguageList) { AddRef(); *out = static_cast<IWMLanguageList_ *>(&lang_); return S_OK; }
        if (g == IID_IWMPacketSize || g == IID_IWMPacketSize2) { AddRef(); *out = static_cast<IWMPacketSize2_ *>(&pkt_size_); return S_OK; }
        if (g == IID_IWMReaderPlaylistBurn) { AddRef(); *out = static_cast<IWMReaderPlaylistBurn_ *>(&burn_); return S_OK; }
        if (g == IID_IWMReaderTimecode) { AddRef(); *out = static_cast<IWMReaderTimecode_ *>(&timecode_); return S_OK; }
        if (g == IID_IWMReaderAccelerator) { AddRef(); *out = static_cast<IWMReaderAccelerator_ *>(&accel_); return S_OK; }
        if (g == IID_IWMReaderStreamClock) { AddRef(); *out = static_cast<IWMReaderStreamClock_ *>(&stream_clock_); return S_OK; }
        if (g == IID_IWMReaderTypeNegotiation) { AddRef(); *out = static_cast<IWMReaderTypeNegotiation_ *>(&type_neg_); return S_OK; }
        if (g == IID_IWMReaderNetworkConfig || g == IID_IWMReaderNetworkConfig2) { AddRef(); *out = static_cast<IWMReaderNetworkConfig2_ *>(&net_cfg_); return S_OK; }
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
        tt::ScopedLock l(st_->lock);
        if (!st_->thread || st_->closing) return E_UNEXPECTED_;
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
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMProfileManager, &IID_IWMProfileManager2 }); }
    /* no writer: there is nothing to build a profile for */
    HRESULT WINAPI CreateEmptyProfile(int, IWMProfile_ **p) override { if (!p) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI LoadProfileByID(const GUID &, IWMProfile_ **p) override { if (!p) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI LoadProfileByData(const WCHAR *, IWMProfile_ **p) override { if (!p) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI SaveProfile(IWMProfile_ *, WCHAR *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetSystemProfileCount(DWORD *n) override { if (!n) return E_INVALIDARG; *n = 0; return S_OK; }
    HRESULT WINAPI LoadSystemProfile(DWORD, IWMProfile_ **p) override { if (!p) return E_POINTER; *p = nullptr; return E_INVALIDARG; }
    HRESULT WINAPI GetSystemProfileVersion(int *v) override { if (!v) return E_POINTER; *v = version_; return S_OK; }
    HRESULT WINAPI SetSystemProfileVersion(int v) override
    {
        if (v != 0x40000 && v != 0x70000 && v != 0x80000 && v != 0x90000) return E_INVALIDARG;
        version_ = v;
        return S_OK;
    }
};

/* reads the header attributes; writing them back (Flush) is not supported */
class Editor final : public tt::Com<Editor, IWMMetadataEditor2_> {
    WmCore core_;
    HeaderInfo header_{ this, &core_ };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IWMHeaderInfo || g == IID_IWMHeaderInfo2 || g == IID_IWMHeaderInfo3) { AddRef(); *out = static_cast<IWMHeaderInfo3_ *>(&header_); return S_OK; }
        return qi(g, out, { &IID_IWMMetadataEditor, &IID_IWMMetadataEditor2 });
    }
    HRESULT WINAPI Open(const WCHAR *path) override
    {
        if (!path) return E_INVALIDARG;
        tt::UnwindLock l(core_.lock);
        if (core_.is_open()) return NS_E_INVALID_REQUEST;
        char *u = tt_mf_unix_url(path);
        HRESULT hr = core_.open(u, nullptr, false);
        free(u);
        return hr;
    }
    HRESULT WINAPI OpenEx(const WCHAR *path, DWORD, DWORD) override { return Open(path); }
    HRESULT WINAPI Close() override
    {
        std::vector<AllocBox *> old_allocs;
        {
            tt::UnwindLock l(core_.lock);
            if (!core_.is_open()) return NS_E_INVALID_REQUEST;
            for (auto &s : core_.streams) {
                if (s.alloc_stream) { old_allocs.push_back(s.alloc_stream); s.alloc_stream = nullptr; }
                if (s.alloc_output) { old_allocs.push_back(s.alloc_output); s.alloc_output = nullptr; }
            }
            core_.close();
        }
        for (AllocBox *b : old_allocs) b->release();
        return S_OK;
    }
    HRESULT WINAPI Flush() override
    {
        tt::ScopedLock l(core_.lock);
        if (!core_.is_open()) return NS_E_INVALID_REQUEST;
        TT_FIXME("wmvcore: IWMMetadataEditor::Flush (writing attributes)\n");
        return E_NOTIMPL;
    }
};

class Writer final : public tt::Com<Writer, IWMWriter_> {
    WmCore core_;
    HeaderInfo header_{ this, &core_ };
    bool live_ = false;
    bool writing_ = false;
    DWORD sync_tol_ = 3000;
    std::vector<tt::IUnknown *> sinks_;
    /* H1: a sink removed while GetSink is between its copy and its AddRef waits here for the last such reader */
    uint32_t sink_readers_ = 0;
    std::vector<tt::IUnknown *> sink_retired_;
    IWMProfile_ *profile_ = nullptr;

    class Advanced final : public TearOff<IWMWriterAdvanced3_> {
        Writer *w_;
    public:
        explicit Advanced(Writer *w) : TearOff(w), w_(w) {}
        HRESULT WINAPI GetSinkCount(DWORD *pc) override
        {
            if (!pc || !tt_mem_writable(pc, sizeof(*pc))) return E_POINTER;
            tt::ScopedLock l(w_->core_.lock);
            *pc = (DWORD)w_->sinks_.size();
            return S_OK;
        }
        HRESULT WINAPI GetSink(DWORD idx, tt::IUnknown **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
            *pp = nullptr;
            tt::IUnknown *s = nullptr;
            {
                tt::ScopedLock l(w_->core_.lock);
                if (idx >= w_->sinks_.size()) return E_INVALIDARG;
                s = w_->sinks_[idx];
                w_->sink_readers_++;
            }
            if (s) s->AddRef();
            std::vector<tt::IUnknown *> drain;
            { tt::ScopedLock l(w_->core_.lock); if (!--w_->sink_readers_) drain.swap(w_->sink_retired_); }
            for (tt::IUnknown *r : drain) r->Release();
            *pp = s;
            return S_OK;
        }
        HRESULT WINAPI AddSink(tt::IUnknown *s) override
        {
            if (!s || !tt_mem_readable(s, sizeof(void *))) return E_INVALIDARG;
            s->AddRef();
            tt::ScopedLock l(w_->core_.lock);
            w_->sinks_.push_back(s);
            return S_OK;
        }
        HRESULT WINAPI RemoveSink(tt::IUnknown *s) override
        {
            if (!s) return E_INVALIDARG;
            tt::IUnknown *removed = nullptr;
            bool retired = false;
            {
                tt::ScopedLock l(w_->core_.lock);
                for (auto it = w_->sinks_.begin(); it != w_->sinks_.end(); ++it) {
                    if (*it == s) { removed = *it; w_->sinks_.erase(it); break; }
                }
                if (removed && w_->sink_readers_) { w_->sink_retired_.push_back(removed); retired = true; }
            }
            if (!removed) return E_INVALIDARG;
            if (!retired) removed->Release();
            return S_OK;
        }
        HRESULT WINAPI WriteStreamSample(WORD, QWORD, DWORD, QWORD, DWORD, INSSBuffer_ *s) override
        {
            if (!s) return E_INVALIDARG;
            tt::ScopedLock l(w_->core_.lock);
            return w_->writing_ ? S_OK : NS_E_INVALID_REQUEST;
        }
        HRESULT WINAPI SetLiveSource(BOOL f) override { tt::ScopedLock l(w_->core_.lock); w_->live_ = f != 0; return S_OK; }
        HRESULT WINAPI IsRealTime(BOOL *f) override { if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER; tt::ScopedLock l(w_->core_.lock); *f = w_->live_; return S_OK; }
        HRESULT WINAPI GetWriterTime(QWORD *t) override { if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER; *t = 0; return S_OK; }
        HRESULT WINAPI GetStatistics(WORD, void *st) override { if (!st) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI SetSyncTolerance(DWORD ms) override { tt::ScopedLock l(w_->core_.lock); w_->sync_tol_ = ms; return S_OK; }
        HRESULT WINAPI GetSyncTolerance(DWORD *ms) override { if (!ms || !tt_mem_writable(ms, sizeof(*ms))) return E_POINTER; tt::ScopedLock l(w_->core_.lock); *ms = w_->sync_tol_; return S_OK; }
        HRESULT WINAPI GetInputSetting(DWORD, const WCHAR *, int *, BYTE *, WORD *) override { return E_NOTIMPL; }
        HRESULT WINAPI SetInputSetting(DWORD, const WCHAR *, int, const BYTE *, WORD) override { return E_NOTIMPL; }
        HRESULT WINAPI GetStatisticsEx(WORD, void *st) override { if (!st) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI SetNonBlocking() override { return S_OK; }
    } adv_{ this };

    class Preprocess final : public TearOff<IWMWriterPreprocess_> {
    public:
        using TearOff::TearOff;
        HRESULT WINAPI GetMaxPreprocessingPasses(DWORD, DWORD, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI SetNumPreprocessingPasses(DWORD, DWORD, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI BeginPreprocessingPass(DWORD, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI PreprocessSample(DWORD, QWORD, DWORD, INSSBuffer_ *) override { return E_NOTIMPL; }
        HRESULT WINAPI EndPreprocessingPass(DWORD, DWORD) override { return E_NOTIMPL; }
    } pre_{ this };

public:
    ~Writer()
    {
        std::vector<tt::IUnknown *> old_sinks;
        IWMProfile_ *old_prof = nullptr;
        {
            tt::ScopedLock l(core_.lock);
            old_sinks.swap(sinks_);
            old_sinks.insert(old_sinks.end(), sink_retired_.begin(), sink_retired_.end());
            sink_retired_.clear();
            old_prof = profile_;
            profile_ = nullptr;
        }
        for (tt::IUnknown *s : old_sinks) if (s) s->Release();
        if (old_prof) old_prof->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g{};
        memcpy(&g, p, sizeof(GUID));
        if (g == IID_IUnknown || g == IID_IWMWriter) { AddRef(); *out = static_cast<IWMWriter_ *>(this); return S_OK; }
        if (g == IID_IWMWriterAdvanced || g == IID_IWMWriterAdvanced2 || g == IID_IWMWriterAdvanced3) { AddRef(); *out = static_cast<IWMWriterAdvanced3_ *>(&adv_); return S_OK; }
        if (g == IID_IWMWriterPreprocess) { AddRef(); *out = static_cast<IWMWriterPreprocess_ *>(&pre_); return S_OK; }
        if (g == IID_IWMHeaderInfo || g == IID_IWMHeaderInfo2 || g == IID_IWMHeaderInfo3) { AddRef(); *out = static_cast<IWMHeaderInfo3_ *>(&header_); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI SetProfileByID(const GUID &) override { return E_NOTIMPL; }
    HRESULT WINAPI SetProfile(IWMProfile_ *p) override
    {
        if (!p || !tt_mem_readable(p, sizeof(void *))) return E_INVALIDARG;
        p->AddRef();
        IWMProfile_ *old = nullptr;
        { tt::ScopedLock l(core_.lock); old = profile_; profile_ = p; }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI SetOutputFilename(const WCHAR *fn) override { if (!fn) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI GetInputCount(DWORD *pc) override
    {
        if (!pc || !tt_mem_writable(pc, sizeof(*pc))) return E_POINTER;
        IWMProfile_ *p = nullptr;
        { tt::ScopedLock l(core_.lock); p = profile_; }
        if (!p) return NS_E_INVALID_REQUEST;
        *pc = 0;
        return S_OK;
    }
    HRESULT WINAPI GetInputProps(DWORD, IWMMediaProps_ **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return NS_E_INVALID_REQUEST; }
    HRESULT WINAPI SetInputProps(DWORD, IWMMediaProps_ *) override { return NS_E_INVALID_REQUEST; }
    HRESULT WINAPI GetInputFormatCount(DWORD, DWORD *pc) override { if (!pc || !tt_mem_writable(pc, sizeof(*pc))) return E_POINTER; *pc = 0; return NS_E_INVALID_REQUEST; }
    HRESULT WINAPI GetInputFormat(DWORD, DWORD, IWMMediaProps_ **pp) override { if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; return NS_E_INVALID_REQUEST; }
    HRESULT WINAPI BeginWriting() override { tt::ScopedLock l(core_.lock); writing_ = true; return S_OK; }
    HRESULT WINAPI EndWriting() override { tt::ScopedLock l(core_.lock); if (!writing_) return NS_E_INVALID_REQUEST; writing_ = false; return S_OK; }
    HRESULT WINAPI AllocateSample(DWORD sz, INSSBuffer_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (sz > 64u * 1024u * 1024u) return E_OUTOFMEMORY;
        auto *b = new (std::nothrow) Buffer(sz);
        if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }   /* M2: the payload malloc too */
        *pp = b;
        return S_OK;
    }
    HRESULT WINAPI WriteSample(DWORD, QWORD, DWORD, INSSBuffer_ *s) override
    {
        if (!s) return E_INVALIDARG;
        tt::ScopedLock l(core_.lock);
        return writing_ ? S_OK : NS_E_INVALID_REQUEST;
    }
    HRESULT WINAPI Flush() override { return S_OK; }
};

class Indexer final : public tt::Com<Indexer, IWMIndexer2_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMIndexer, &IID_IWMIndexer2 }); }
    HRESULT WINAPI StartIndexing(const WCHAR *url, tt::IUnknown *cb, void *) override { return (url && cb) ? E_NOTIMPL : E_INVALIDARG; }
    HRESULT WINAPI Cancel() override { return S_OK; }
    HRESULT WINAPI Configure(WORD, int, void *, void *) override { return S_OK; }
};

class WriterFileSink final : public tt::Com<WriterFileSink, IWMWriterFileSink_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMWriterSink, &IID_IWMWriterFileSink }); }
    HRESULT WINAPI OnHeader(INSSBuffer_ *) override { return S_OK; }
    HRESULT WINAPI IsRealTime(BOOL *rt) override { if (!rt || !tt_mem_writable(rt, sizeof(*rt))) return E_POINTER; *rt = FALSE; return S_OK; }
    HRESULT WINAPI AllocateDataUnit(DWORD sz, INSSBuffer_ **u) override
    {
        if (!u || !tt_mem_writable(u, sizeof(*u))) return E_POINTER;
        *u = nullptr;
        auto *b = new (std::nothrow) Buffer(sz);
        if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }
        *u = b;
        return S_OK;
    }
    HRESULT WINAPI OnDataUnit(INSSBuffer_ *u) override { return u ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI OnEndWriting() override { return S_OK; }
    HRESULT WINAPI Open(const WCHAR *fn) override { return fn ? S_OK : E_INVALIDARG; }
};

class WriterNetworkSink final : public tt::Com<WriterNetworkSink, IWMWriterNetworkSink_> {
    DWORD max_clients_ = 5;
    int proto_ = 0;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMWriterSink, &IID_IWMWriterNetworkSink }); }
    HRESULT WINAPI OnHeader(INSSBuffer_ *) override { return S_OK; }
    HRESULT WINAPI IsRealTime(BOOL *rt) override { if (!rt || !tt_mem_writable(rt, sizeof(*rt))) return E_POINTER; *rt = TRUE; return S_OK; }
    HRESULT WINAPI AllocateDataUnit(DWORD sz, INSSBuffer_ **u) override
    {
        if (!u || !tt_mem_writable(u, sizeof(*u))) return E_POINTER;
        *u = nullptr;
        auto *b = new (std::nothrow) Buffer(sz);
        if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }
        *u = b;
        return S_OK;
    }
    HRESULT WINAPI OnDataUnit(INSSBuffer_ *u) override { return u ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI OnEndWriting() override { return S_OK; }
    HRESULT WINAPI SetMaximumClients(DWORD m) override { max_clients_ = m; return S_OK; }
    HRESULT WINAPI GetMaximumClients(DWORD *m) override { if (!m || !tt_mem_writable(m, sizeof(*m))) return E_POINTER; *m = max_clients_; return S_OK; }
    HRESULT WINAPI SetNetworkProtocol(int p) override { proto_ = p; return S_OK; }
    HRESULT WINAPI GetNetworkProtocol(int *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = proto_; return S_OK; }
    HRESULT WINAPI GetHostURL(WCHAR *url, DWORD *len) override { return copy_wstr("http://localhost/", url, len); }
    HRESULT WINAPI Open(DWORD *port) override { if (!port || !tt_mem_writable(port, sizeof(*port))) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI Disconnect() override { return S_OK; }
    HRESULT WINAPI Close() override { return S_OK; }
};

class WriterPushSink final : public tt::Com<WriterPushSink, IWMWriterPushSink_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWMWriterSink, &IID_IWMWriterPushSink }); }
    HRESULT WINAPI OnHeader(INSSBuffer_ *) override { return S_OK; }
    HRESULT WINAPI IsRealTime(BOOL *rt) override { if (!rt || !tt_mem_writable(rt, sizeof(*rt))) return E_POINTER; *rt = TRUE; return S_OK; }
    HRESULT WINAPI AllocateDataUnit(DWORD sz, INSSBuffer_ **u) override
    {
        if (!u || !tt_mem_writable(u, sizeof(*u))) return E_POINTER;
        *u = nullptr;
        auto *b = new (std::nothrow) Buffer(sz);
        if (!b || !b->ok()) { if (b) b->Release(); return E_OUTOFMEMORY; }
        *u = b;
        return S_OK;
    }
    HRESULT WINAPI OnDataUnit(INSSBuffer_ *u) override { return u ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI OnEndWriting() override { return S_OK; }
    HRESULT WINAPI Connect(const WCHAR *url, const WCHAR *, BOOL) override { return url ? E_NOTIMPL : E_INVALIDARG; }
    HRESULT WINAPI Disconnect() override { return S_OK; }
    HRESULT WINAPI EndSession() override { return S_OK; }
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
    if (!out || !tt_mem_writable(out, sizeof(*out))) { wmv_raise_av(1, (ULONG_PTR)out); return E_POINTER; }
    *out = new (std::nothrow) SyncReader;
    if (!*out) return E_OUTOFMEMORY;
    tt_set_last_error(ERROR_SUCCESS);
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateSyncReaderPriv(IWMSyncReader_ **out) { return tt_WMCreateSyncReader(nullptr, 0, out); }
static WINAPI HRESULT tt_WMCreateReader(tt::IUnknown *, DWORD, IWMReader_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = new (std::nothrow) AsyncReader;
    if (!*out) return E_OUTOFMEMORY;
    tt_set_last_error(ERROR_SUCCESS);
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateReaderPriv(IWMReader_ **out) { return tt_WMCreateReader(nullptr, 0, out); }
static WINAPI HRESULT tt_WMCreateProfileManager(IWMProfileManager_ **out)
{
    if (!out) return E_INVALIDARG;
    *out = new (std::nothrow) ProfileManager;
    return *out ? S_OK : E_OUTOFMEMORY;
}
static WINAPI HRESULT tt_WMCreateEditor(IWMMetadataEditor_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = new (std::nothrow) Editor;
    return *out ? S_OK : E_OUTOFMEMORY;
}
static WINAPI HRESULT tt_WMCreateWriter(tt::IUnknown *, IWMWriter_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) { wmv_raise_av(1, (ULONG_PTR)out); return E_POINTER; }
    *out = new (std::nothrow) Writer;
    if (!*out) return E_OUTOFMEMORY;
    tt_set_last_error(ERROR_SUCCESS);
    return S_OK;
}
static WINAPI HRESULT tt_WMCreateWriterPriv(IWMWriter_ **out) { return tt_WMCreateWriter(nullptr, out); }
static WINAPI HRESULT tt_WMCreateIndexer(IWMIndexer_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = new (std::nothrow) Indexer;
    return *out ? S_OK : E_OUTOFMEMORY;
}
static WINAPI HRESULT tt_WMCreateWriterFileSink(IWMWriterFileSink_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return (HRESULT)0x8000FFFFu; /* E_UNEXPECTED (Win11 26100) */
    *out = new (std::nothrow) WriterFileSink;
    return *out ? S_OK : E_OUTOFMEMORY;
}
static WINAPI HRESULT tt_WMCreateWriterNetworkSink(IWMWriterNetworkSink_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = new (std::nothrow) WriterNetworkSink;
    return *out ? S_OK : E_OUTOFMEMORY;
}
static WINAPI HRESULT tt_WMCreateWriterPushSink(IWMWriterPushSink_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = new (std::nothrow) WriterPushSink;
    return *out ? S_OK : E_OUTOFMEMORY;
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
    if (!path || !prot || !tt_mem_writable(prot, sizeof(*prot))) return E_INVALIDARG;
    *prot = TRUE;
    size_t plen = 0;
    if (!tt_safe_cwcsnlen(path, 32768, &plen)) return E_INVALIDARG;
    if (plen == 0) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (HRESULT)0x80070003u;
    }
    bool has_dir = false;
    for (size_t i = 0; i < plen; i++) {
        if (path[i] == '\\' || path[i] == '/' || path[i] == ':') { has_dir = true; break; }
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
    *prot = FALSE;
    return S_FALSE;
}
/* S_OK when the URL has no extension or names a supported media extension (Win11 26100) */
static WINAPI HRESULT tt_WMCheckURLExtension(const WCHAR *url)
{
    if (!url) return E_INVALIDARG;
    static const char *const exts[] = { "asf", "wma", "wmv", "wm", "asx", "wax", "wvx", "wmx", "wpl", "dvr-ms", "wmd", "mp3", nullptr };
    std::string u = tt::U8(url).c_str();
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
    static const char *const ok[] = { "http", "https", "mms", "mmsu", "mmst", "rtsp", "rtspu", "rtspt", "file", nullptr };
    std::string s = tt::U8(scheme).c_str();
    for (char &c : s) c = (char)tolower((unsigned char)c);
    if (!s.empty() && s.back() == ':') s.pop_back();
    for (int i = 0; ok[i]; i++) if (s == ok[i]) return S_OK;
    return NS_E_INVALID_NAME;
}
static WINAPI HRESULT tt_WMIsAvailableOffline(const WCHAR *url, const WCHAR *, BOOL *offline)
{
    if (!url || !offline) return E_INVALIDARG;
    std::u16string w(reinterpret_cast<const char16_t *>(url));
    *offline = (w.empty() || tt_file_url_to_win_path(w, nullptr)) ? TRUE : FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_WMValidateData(BYTE *pbData, DWORD *pdwDataSize)
{
    if (!pdwDataSize || !tt_mem_writable(pdwDataSize, sizeof(*pdwDataSize))) return E_INVALIDARG;
    static const BYTE asf_hdr_guid[16] = {
        0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11,
        0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C
    };
    constexpr DWORD MIN_VALIDATE_BYTES = 512;
    if (!pbData) {
        *pdwDataSize = MIN_VALIDATE_BYTES;
        return S_OK;
    }
    DWORD sz = *pdwDataSize;
    if (sz == 0) {
        *pdwDataSize = MIN_VALIDATE_BYTES;
        return ASF_E_BUFFERTOOSMALL;
    }
    if (!tt_mem_readable(pbData, sz)) return E_INVALIDARG;
    /* ASF Header Object: 16-byte GUID + 8-byte little-endian size (>= 30) + 4-byte count + 2-byte reserved */
    if (sz >= 30 && memcmp(pbData, asf_hdr_guid, 16) == 0) {
        uint64_t obj_sz = 0;
        memcpy(&obj_sz, pbData + 16, 8);
        if (obj_sz >= 30) return S_OK;
        return NS_E_UNRECOGNIZED_STREAM_TYPE;
    }
    if (sz < 30 && memcmp(pbData, asf_hdr_guid, sz < 16 ? sz : 16) == 0) {
        *pdwDataSize = MIN_VALIDATE_BYTES;
        return ASF_E_BUFFERTOOSMALL;
    }
    /* MP3 ID3v2 header or MPEG audio frame sync */
    if (sz >= 10 && pbData[0] == 'I' && pbData[1] == 'D' && pbData[2] == '3' && pbData[3] <= 4)
        return S_OK;
    if (sz >= 4 && pbData[0] == 0xFF && (pbData[1] & 0xE0) == 0xE0)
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
