/*
 * Media Foundation sink writer (mfreadwrite.dll) on FFmpeg: MFCreateSinkWriterFromURL writes a
 * container libavformat muxes (MP4/M4A/3GP, ASF, MP3, ADTS, WAV, AVI, FLAC, AC3; from
 * MF_TRANSCODE_CONTAINERTYPE or the URL's extension) to the URL's file or the application's byte
 * stream; MFCreateSinkWriterFromMediaSink delivers to the stream sinks of an application's media sink
 * (on their MEStreamSinkRequestSample, under a presentation clock the writer runs, finalizing
 * IMFFinalizableMediaSink sinks). Each stream takes its input type as is (passthrough), encodes it
 * with libavcodec (H.264 with libx264/OpenH264, HEVC, MPEG-4, AAC, MP3, FLAC, Opus, PCM: what the
 * FFmpeg at hand provides; MF_E_TOPO_CODEC_NOT_FOUND otherwise) after converting it with
 * libswscale/libswresample (RGB32/ARGB32/RGB24/NV12/YUY2/I420/IYUV/YV12, PCM/float), or, for a media
 * sink that takes uncompressed samples, only converts it.
 *
 * Samples are queued to a worker thread (a Windows thread) that converts, encodes and muxes them in
 * order, so WriteSample costs the game a copy at most; it blocks while a stream has more than a few
 * samples queued unless MF_SINK_WRITER_DISABLE_THROTTLING is set. With MF_SINK_WRITER_ASYNC_CALLBACK
 * markers and DoFinalize complete through IMFSinkWriterCallback (IMFSinkWriterCallback2's
 * OnStreamError on encoding errors). Encoding parameters: MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE,
 * MF_MT_MPEG2_PROFILE, CODECAPI_AVEncCommonRateControlMode/MeanBitRate/Quality, AVEncMPVGOPSize,
 * AVEncMPVDefaultBPictureCount, MF_LOW_LATENCY/CODECAPI_AVLowLatencyMode.
 */
#include "mf_ffmpeg.h"
#define MFWRITER_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include "mf_d3d.h"
#include "util/box_vec.h"
#include "util/try_alloc.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/istream_read.h"
#include "util/io_threads.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"
#include <pthread.h>
#include <dlfcn.h>
#include <deque>
#include <string>
#include <vector>
#include <time.h>
#include <new>


TT_GUID(IID_IMFSinkWriter, 0x3137f1cd, 0xfe5e, 0x4805, 0xa5, 0xd8, 0xfb, 0x47, 0x74, 0x48, 0xcb, 0x3d);
TT_GUID(IID_IMFSinkWriterEx, 0x588d72ab, 0x5bc1, 0x496a, 0x87, 0x14, 0xb7, 0x06, 0x17, 0x14, 0x1b, 0x25);
TT_GUID(IID_IMFSinkWriterEncoderConfig, 0x17c3779e, 0x3cde, 0x4ede, 0x8c, 0x60, 0x38, 0x99, 0xf5, 0xf5, 0x3a, 0xd6);
TT_GUID(IID_IMFSinkWriterCallback, 0x666f76de, 0x33d2, 0x41b9, 0xa4, 0x58, 0x29, 0xed, 0x0a, 0x97, 0x2c, 0x58);
TT_GUID(IID_IMFSinkWriterCallback2, 0x2456bd58, 0xc067, 0x4513, 0x84, 0xfe, 0x8d, 0x0c, 0x88, 0xff, 0xdc, 0x61);
TT_GUID(IID_IMFFinalizableMediaSink, 0xeaecb74a, 0x9a50, 0x42ce, 0x95, 0x41, 0x6a, 0x7f, 0x57, 0xaa, 0x4a, 0xd7);
TT_GUID(MF_SINK_WRITER_ASYNC_CALLBACK, 0x48cb183e, 0x7b0b, 0x46f4, 0x82, 0x2e, 0x5e, 0x1d, 0x2d, 0xda, 0x43, 0x54);
TT_GUID(MF_SINK_WRITER_DISABLE_THROTTLING, 0x08b845d8, 0x2b74, 0x4afe, 0x9d, 0x53, 0xbe, 0x16, 0xd2, 0xd5, 0xae, 0x4f);
TT_GUID(MF_READWRITE_DISABLE_CONVERTERS, 0x98d5b065, 0x1374, 0x4847, 0x8d, 0x5d, 0x31, 0x52, 0x0f, 0xee, 0x71, 0x56);
TT_GUID(MF_TRANSCODE_CONTAINERTYPE, 0x150ff23f, 0x4abc, 0x478b, 0xac, 0x4f, 0xe1, 0x91, 0x6f, 0xba, 0x1c, 0xca);
TT_GUID(MFTranscodeContainerType_ASF, 0x430f6f6e, 0xb6bf, 0x4fc1, 0xa0, 0xbd, 0x9e, 0xe4, 0x6e, 0xee, 0x2a, 0xfb);
TT_GUID(MFTranscodeContainerType_MPEG4, 0xdc6cd05d, 0xb9d0, 0x40ef, 0xbd, 0x35, 0xfa, 0x62, 0x2c, 0x1a, 0xb2, 0x8a);
TT_GUID(MFTranscodeContainerType_MP3, 0xe438b912, 0x83f1, 0x4de6, 0x9e, 0x3a, 0x9f, 0xfb, 0xc6, 0xdd, 0x24, 0xd1);
TT_GUID(MFTranscodeContainerType_FLAC, 0x31344aa3, 0x05a9, 0x42b5, 0x90, 0x1b, 0x8e, 0x9d, 0x42, 0x57, 0xf7, 0x5e);
TT_GUID(MFTranscodeContainerType_3GP, 0x34c50167, 0x4472, 0x4f34, 0x9e, 0xa0, 0xc4, 0x9f, 0xba, 0xcf, 0x03, 0x7d);
TT_GUID(MFTranscodeContainerType_AC3, 0x6d8d91c3, 0x8c91, 0x4ed1, 0x87, 0x42, 0x8c, 0x34, 0x7d, 0x5b, 0x44, 0xd0);
TT_GUID(MFTranscodeContainerType_ADTS, 0x132fd27d, 0x0f02, 0x43de, 0xa3, 0x01, 0x38, 0xfb, 0xbb, 0xb3, 0x83, 0x4e);
TT_GUID(MFTranscodeContainerType_WAVE, 0x64c3453c, 0x0f26, 0x4741, 0xbe, 0x63, 0x87, 0xbd, 0xf8, 0xbb, 0x93, 0x5b);
TT_GUID(MFTranscodeContainerType_AVI, 0x7edfe8af, 0x402f, 0x4d76, 0xa3, 0x3c, 0x61, 0x9f, 0xd1, 0x57, 0xd0, 0xf1);
TT_GUID(MFTranscodeContainerType_FMPEG4, 0x9ba876f1, 0x419f, 0x4b77, 0xa1, 0xe0, 0x35, 0x95, 0x9d, 0x9d, 0x40, 0x04);
TT_GUID(CODECAPI_AVEncCommonRateControlMode, 0x1c0608e9, 0x370c, 0x4710, 0x8a, 0x58, 0xcb, 0x61, 0x81, 0xc4, 0x24, 0x23);
TT_GUID(CODECAPI_AVEncCommonQuality, 0xfcbf57a3, 0x7ea5, 0x4b0c, 0x96, 0x44, 0x69, 0xb4, 0x0c, 0x39, 0xc3, 0x91);
TT_GUID(CODECAPI_AVEncCommonMeanBitRate, 0xf7222374, 0x2144, 0x4815, 0xb5, 0x50, 0xa3, 0x7f, 0x8e, 0x12, 0xee, 0x52);
TT_GUID(CODECAPI_AVEncMPVGOPSize, 0x95f31b26, 0x95a4, 0x41aa, 0x93, 0x03, 0x24, 0x6a, 0x7f, 0xc6, 0xee, 0xf1);
TT_GUID(CODECAPI_AVEncMPVDefaultBPictureCount, 0x8d390aac, 0xdc5c, 0x4200, 0xb5, 0x7f, 0x81, 0x4d, 0x04, 0xba, 0xba, 0xb2);
TT_GUID(CODECAPI_AVLowLatencyMode, 0x9c27891a, 0xed7a, 0x40e1, 0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee);

constexpr DWORD ALL_STREAMS = 0xFFFFFFFE, MEDIASINK = 0xFFFFFFFF;
enum : DWORD { MF_ACCESSMODE_READWRITE = 3, MF_OPENMODE_DELETE_IF_EXIST = 4 };

/* mfreadwrite.h / mfidl.h layouts; the callbacks are the application's (outside anonymous namespaces) */
struct MF_SINK_WRITER_STATISTICS_ {
    DWORD cb;
    alignas(8) LONGLONG llLastTimestampReceived, llLastTimestampEncoded, llLastTimestampProcessed, llLastStreamTickReceived,
        llLastSinkSampleRequest;
    alignas(8) QWORD qwNumSamplesReceived, qwNumSamplesEncoded, qwNumSamplesProcessed, qwNumStreamTicksReceived;
    DWORD dwByteCountQueued;
    alignas(8) QWORD qwByteCountProcessed;
    DWORD dwNumOutstandingSinkSampleRequests, dwAverageSampleRateReceived, dwAverageSampleRateEncoded, dwAverageSampleRateProcessed;
};
struct IMFSinkWriterCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI OnFinalize(HRESULT status) = 0;
    virtual HRESULT WINAPI OnMarker(DWORD index, void *context) = 0;
};
struct IMFSinkWriterCallback2_ : IMFSinkWriterCallback_ {
    virtual HRESULT WINAPI OnTransformChange() = 0;
    virtual HRESULT WINAPI OnStreamError(DWORD index, HRESULT status) = 0;
};
struct IMFFinalizableMediaSink_ : IMFMediaSink_ {
    virtual HRESULT WINAPI BeginFinalize(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndFinalize(IMFAsyncResult_ *result) = 0;
};
struct IMFSinkWriter_ : tt::IUnknown {
    virtual HRESULT WINAPI AddStream(IMFMediaType_ *type, DWORD *index) = 0;
    virtual HRESULT WINAPI SetInputMediaType(DWORD index, IMFMediaType_ *type, IMFAttributes_ *params) = 0;
    virtual HRESULT WINAPI BeginWriting() = 0;
    virtual HRESULT WINAPI WriteSample(DWORD index, IMFSample_ *sample) = 0;
    virtual HRESULT WINAPI SendStreamTick(DWORD index, LONGLONG time) = 0;
    virtual HRESULT WINAPI PlaceMarker(DWORD index, void *context) = 0;
    virtual HRESULT WINAPI NotifyEndOfSegment(DWORD index) = 0;
    virtual HRESULT WINAPI Flush(DWORD index) = 0;
    virtual HRESULT WINAPI DoFinalize() = 0;
    virtual HRESULT WINAPI GetServiceForStream(DWORD index, const GUID &service, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetStatistics(DWORD index, MF_SINK_WRITER_STATISTICS_ *stats) = 0;
};
struct IMFSinkWriterEx_ : IMFSinkWriter_ {
    virtual HRESULT WINAPI GetTransformForStream(DWORD index, DWORD tindex, GUID *category, IMFTransform_ **out) = 0;
};
struct IMFSinkWriterEncoderConfig_ : tt::IUnknown {
    virtual HRESULT WINAPI SetTargetMediaType(DWORD index, IMFMediaType_ *type, IMFAttributes_ *params) = 0;
    virtual HRESULT WINAPI PlaceEncodingParameters(DWORD index, IMFAttributes_ *params) = 0;
};

/* the muxer of a container type: the FFmpeg name, nullptr if Windows has no sink for it */
static const char *container_muxer(const GUID &c)
{
    static const struct { const GUID *g; const char *name; } map[] = {
        { &MFTranscodeContainerType_MPEG4, "mp4" }, { &MFTranscodeContainerType_FMPEG4, "mp4" }, { &MFTranscodeContainerType_3GP, "3gp" },
        { &MFTranscodeContainerType_ASF, "asf" }, { &MFTranscodeContainerType_MP3, "mp3" }, { &MFTranscodeContainerType_ADTS, "adts" },
        { &MFTranscodeContainerType_WAVE, "wav" }, { &MFTranscodeContainerType_AVI, "avi" }, { &MFTranscodeContainerType_FLAC, "flac" },
        { &MFTranscodeContainerType_AC3, "ac3" },
    };
    for (auto &m : map) if (tt_guid_eq(*m.g, c)) return m.name;
    return nullptr;
}
/* the container type of a file name's extension (Windows' sink class map) */
static const GUID *extension_container(const WCHAR *url)
{
    const WCHAR *dot = nullptr;
    for (const WCHAR *p = url; *p; p++) {
        if (*p == '.') dot = p;
        else if (*p == '\\' || *p == '/') dot = nullptr;
    }
    if (!dot || !dot[1]) return nullptr;
    char ext[8] = {};
    for (int i = 0; i < 7; i++) {
        WCHAR c = dot[1 + i];
        if (!c) break;
        if (c > 127) return nullptr;
        ext[i] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
        if (i == 6 && dot[8]) return nullptr;
    }
    static const struct { const char *ext; const GUID *g; } map[] = {
        { "mp4", &MFTranscodeContainerType_MPEG4 }, { "m4a", &MFTranscodeContainerType_MPEG4 }, { "m4v", &MFTranscodeContainerType_MPEG4 },
        { "mp4v", &MFTranscodeContainerType_MPEG4 }, { "3gp", &MFTranscodeContainerType_3GP }, { "3gpp", &MFTranscodeContainerType_3GP },
        { "3g2", &MFTranscodeContainerType_3GP }, { "3gp2", &MFTranscodeContainerType_3GP }, { "asf", &MFTranscodeContainerType_ASF },
        { "wma", &MFTranscodeContainerType_ASF }, { "wmv", &MFTranscodeContainerType_ASF }, { "mp3", &MFTranscodeContainerType_MP3 },
        { "aac", &MFTranscodeContainerType_ADTS }, { "adts", &MFTranscodeContainerType_ADTS }, { "wav", &MFTranscodeContainerType_WAVE },
        { "avi", &MFTranscodeContainerType_AVI }, { "flac", &MFTranscodeContainerType_FLAC }, { "ac3", &MFTranscodeContainerType_AC3 },
    };
    for (auto &m : map) if (!strcmp(m.ext, ext)) return m.g;
    return nullptr;
}

namespace {
constexpr DWORD THROTTLE = 4;   /* samples a stream may have queued before WriteSample waits */

#ifdef TT_HAVE_FFMPEG
constexpr AVRational TB_100NS = { 1, 10000000 };

/* avcodec_get_supported_config (FFmpeg 7.1+); older ones list the formats in AVCodec */
typedef int (*supported_config_t)(const AVCodecContext *, const AVCodec *, int, unsigned, const void **, int *);
static uint8_t g_supported_config_init = 0;
static supported_config_t g_supported_config_fn = nullptr;
static WINAPI __attribute__((noinline, cold)) supported_config_t supported_config_init_slow()
{
    void *const *l = tt_av_libs(TT_AV_NLIBS);
    supported_config_t fn = l ? (supported_config_t)dlsym(l[TT_AVC], "avcodec_get_supported_config") : nullptr;
    __atomic_store_n(&g_supported_config_fn, fn, __ATOMIC_RELAXED);
    __atomic_store_n(&g_supported_config_init, 1, __ATOMIC_RELEASE);
    return fn;
}
supported_config_t supported_config()
{
    if (__builtin_expect(__atomic_load_n(&g_supported_config_init, __ATOMIC_ACQUIRE) != 0, 1))
        return __atomic_load_n(&g_supported_config_fn, __ATOMIC_RELAXED);
    return supported_config_init_slow();
}
template <class T> bool config_has(AVCodecContext *c, int what, T v, T end, T *first)
{
    const void *list = nullptr;
    int n = 0;
    if (!supported_config() || supported_config()(c, nullptr, what, 0, &list, &n) < 0 || !list) return false;
    const T *p = (const T *)list;
    if (n > 0) *first = p[0];
    for (int i = 0; i < n && p[i] != end; i++) if (p[i] == v) return true;
    return false;
}

const AVCodec *find_encoder(AVCodecID id)
{
    static const struct { AVCodecID id; const char *names[3]; } prefer[] = {
        { AV_CODEC_ID_H264, { "libx264", "libopenh264", nullptr } }, { AV_CODEC_ID_HEVC, { "libx265", nullptr, nullptr } },
        { AV_CODEC_ID_AAC, { "aac", "libfdk_aac", nullptr } }, { AV_CODEC_ID_MP3, { "libmp3lame", nullptr, nullptr } },
        { AV_CODEC_ID_OPUS, { "libopus", "opus", nullptr } }, { AV_CODEC_ID_VP9, { "libvpx-vp9", nullptr, nullptr } },
    };
    for (auto &p : prefer)
        if (p.id == id)
            for (const char *n : p.names)
                if (n) if (const AVCodec *c = av.avcodec_find_encoder_by_name(n)) return c;
    return av.avcodec_find_encoder(id);
}
AVCodecID pcm_codec(const GUID &sub, UINT bits)
{
    if (tt_guid_eq(sub, MFAudioFormat_Float)) return bits == 64 ? AV_CODEC_ID_PCM_F64LE : AV_CODEC_ID_PCM_F32LE;
    if (!tt_guid_eq(sub, MFAudioFormat_PCM)) return AV_CODEC_ID_NONE;
    return bits == 8 ? AV_CODEC_ID_PCM_U8 : bits == 24 ? AV_CODEC_ID_PCM_S24LE : bits == 32 ? AV_CODEC_ID_PCM_S32LE : AV_CODEC_ID_PCM_S16LE;
}
AVSampleFormat pcm_format(const GUID &sub, UINT bits)
{
    if (tt_guid_eq(sub, MFAudioFormat_Float)) return bits == 64 ? AV_SAMPLE_FMT_DBL : bits == 32 || !bits ? AV_SAMPLE_FMT_FLT : AV_SAMPLE_FMT_NONE;
    if (!tt_guid_eq(sub, MFAudioFormat_PCM)) return AV_SAMPLE_FMT_NONE;
    return bits == 8 ? AV_SAMPLE_FMT_U8 : bits == 16 || !bits ? AV_SAMPLE_FMT_S16 : bits == 32 ? AV_SAMPLE_FMT_S32 : AV_SAMPLE_FMT_NONE;
}
#endif
UINT get_u32(IMFAttributes_ *a, const GUID &k, UINT def)
{
    if (!a) return def;
    tt::StackGuid sg(k);
    if (!sg) return def;
    UINT v = 0;
    HRESULT hr;
    { tt::AppCall app; hr = a->GetUINT32(sg, &v); }
    return hr >= 0 ? v : def;
}

#ifdef TT_HAVE_FFMPEG
/* the planes of an uncompressed frame whose first row is at scan0, `pitch` bytes apart (negative:
 * bottom-up, single-plane formats only) */
void fill_planes(AVPixelFormat pix, bool swap_uv, BYTE *scan0, LONG pitch, int h, uint8_t *data[4], int lines[4])
{
    memset(data, 0, 4 * sizeof *data); memset(lines, 0, 4 * sizeof *lines);
    data[0] = scan0; lines[0] = (int)pitch;
    if (pix == AV_PIX_FMT_NV12 && pitch > 0) { data[1] = scan0 + (size_t)pitch * h; lines[1] = (int)pitch; }
    else if (pix == AV_PIX_FMT_YUV420P && pitch > 0) {
        data[1] = scan0 + (size_t)pitch * h; lines[1] = (int)pitch / 2;
        data[2] = data[1] + (size_t)(pitch / 2) * ((h + 1) / 2); lines[2] = (int)pitch / 2;
        if (swap_uv) { uint8_t *x = data[1]; data[1] = data[2]; data[2] = x; }
    }
}
#endif

enum OpKind { OP_SAMPLE, OP_TICK, OP_MARKER, OP_ENDSEG, OP_FLUSH, OP_FINALIZE, OP_QUIT };
struct Op { OpKind kind; DWORD stream; IMFSample_ *sample; LONGLONG time; void *ctx; DWORD len = 0; };

class Writer;
/* a stream sink's events, for the writer while it lives */
class SinkEvents final : public tt::Com<SinkEvents, IMFAsyncCallback_> {
public:
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    Writer *w_;
    IMFStreamSink_ *sink_;
    DWORD index_;
    SinkEvents(Writer *w, IMFStreamSink_ *s, DWORD i) : w_(w), sink_(s), index_(i) { s->AddRef(); }
    ~SinkEvents() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SinkEvents *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *s = self->sink_) {
            self->sink_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy, false, true);
            tt::com_release_safe(s);
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(SinkEvents *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    void detach() { tt::SysvScopedLock l(lock_); w_ = nullptr; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAsyncCallback }); }
    HRESULT WINAPI GetParameters(DWORD *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *r) override;
};
/* waits for an IMFFinalizableMediaSink's BeginFinalize */
class FinalizeWait final : public tt::Com<FinalizeWait, IMFAsyncCallback_> {
public:
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond_ = PTHREAD_COND_INITIALIZER;
    IMFAsyncResult_ *result_ = nullptr;
    ~FinalizeWait() { pthread_cond_destroy(&cond_); pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<FinalizeWait *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *r = self->result_) {
            self->result_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy, false, true);
            tt::com_release_safe(r);
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(FinalizeWait *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAsyncCallback }); }
    HRESULT WINAPI GetParameters(DWORD *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *r) override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFAsyncCallback_ *>(this));
        if (r) {
            if (!tt_probe_com_iface(r, 3, true)) return E_INVALIDARG;
            { tt::AppCall app; r->AddRef(); }
            refs.hold(r, [](void *p) { tt::com_release_safe(static_cast<IMFAsyncResult_ *>(p)); });
        }
        IMFAsyncResult_ *old = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            old = result_;
            result_ = r;
            if (r) refs.give(r);
            pthread_cond_broadcast(&cond_);
        }
        tt::com_release_safe(old);
        return S_OK;
    }
};

struct SinkEncoderMft final : tt::Com<SinkEncoderMft, IMFTransform_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFMediaType_ *in_ = nullptr, *out_ = nullptr;
    IMFAttributes_ *attrs_ = nullptr;
    IMFSample_ *pending_ = nullptr;
    LONGLONG out_lower_ = 0, out_upper_ = 0;
    SinkEncoderMft(IMFMediaType_ *in, IMFMediaType_ *out) : in_(in), out_(out)
    {
        if (in_) in_->AddRef();
        if (out_) out_->AddRef();
        tt_mf_create_attributes(&attrs_);
    }
    ~SinkEncoderMft() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SinkEncoderMft *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *s = self->pending_) { self->pending_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(s); }
        if (auto *in = self->in_) { self->in_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(in); }
        if (auto *out = self->out_) { self->out_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(out); }
        if (auto *a = self->attrs_) { self->attrs_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(a); }
        retry.end();
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(SinkEncoderMft *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFTransform }); }
    HRESULT WINAPI GetStreamLimits(DWORD *a, DWORD *b, DWORD *c, DWORD *d) override
    {
        if (!a || !b || !c || !d ||
            !tt_mem_writable(a, sizeof(*a)) || !tt_mem_writable(b, sizeof(*b)) ||
            !tt_mem_writable(c, sizeof(*c)) || !tt_mem_writable(d, sizeof(*d)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(a), 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(b), 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(d), 1u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetStreamCount(DWORD *a, DWORD *b) override
    {
        if (!a || !b || !tt_mem_writable(a, sizeof(*a)) || !tt_mem_writable(b, sizeof(*b))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(a), 1u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(b), 1u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetStreamIDs(DWORD, DWORD *, DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) override { if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER; if (id) return MF_E_INVALIDSTREAMNUMBER; return tt_poke_zero(info, sizeof(*info)) ? S_OK : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) override { if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER; if (id) return MF_E_INVALIDSTREAMNUMBER; MFT_OUTPUT_STREAM_INFO_ out{}; out.dwFlags = 0x200u /* MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES */; return tt_poke_copy(info, &out, sizeof(out)) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetAttributes(IMFAttributes_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!attrs_) return E_OUTOFMEMORY;
        return tt::com_publish(out, attrs_);
    }
    HRESULT WINAPI GetInputStreamAttributes(DWORD, IMFAttributes_ **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetOutputStreamAttributes(DWORD, IMFAttributes_ **) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteInputStream(DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI AddInputStreams(DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetInputAvailableType(DWORD id, DWORD idx, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (idx) return MF_E_NO_MORE_TYPES;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0 || !copy) return hr < 0 ? hr : E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_) hr = MF_E_NO_MORE_TYPES;
            else hr = in_->CopyAllItems(copy);
        }
        if (hr < 0) { copy->Release(); return hr; }
        return tt::com_publish_owned(type, copy);
    }
    HRESULT WINAPI GetOutputAvailableType(DWORD id, DWORD idx, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (idx) return MF_E_NO_MORE_TYPES;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0 || !copy) return hr < 0 ? hr : E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            if (!out_) hr = MF_E_NO_MORE_TYPES;
            else hr = out_->CopyAllItems(copy);
        }
        if (hr < 0) { copy->Release(); return hr; }
        return tt::com_publish_owned(type, copy);
    }
    HRESULT WINAPI SetInputType(DWORD id, IMFMediaType_ *t, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (flags & ~1u) return E_INVALIDARG;
        tt::SelfPin<SinkEncoderMft> self_pin(this);
        IMFMediaType_ *clone = nullptr;
        if (t) {
            if (!tt_probe_com_iface(t, 33, true)) return E_INVALIDARG;
            if (flags & 1u) return S_OK;
            HRESULT hr = tt_mf_create_media_type(&clone);
            if (hr < 0 || !clone) return hr < 0 ? hr : E_OUTOFMEMORY;
            tt::UnwindUndo clone_undo(clone, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMFMediaType_ *>(p)->Release(); });
            { tt::AppCall app; hr = t->CopyAllItems(clone); }
            clone_undo.end();
            if (hr < 0) { clone->Release(); return hr; }
        } else if (flags & 1u) {
            return S_OK;
        }
        IMFMediaType_ *old = nullptr;
        { tt::SysvScopedLock l(lock_); old = in_; in_ = clone; }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI SetOutputType(DWORD id, IMFMediaType_ *t, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (flags & ~1u) return E_INVALIDARG;
        tt::SelfPin<SinkEncoderMft> self_pin(this);
        IMFMediaType_ *clone = nullptr;
        if (t) {
            if (!tt_probe_com_iface(t, 33, true)) return E_INVALIDARG;
            if (flags & 1u) return S_OK;
            HRESULT hr = tt_mf_create_media_type(&clone);
            if (hr < 0 || !clone) return hr < 0 ? hr : E_OUTOFMEMORY;
            tt::UnwindUndo clone_undo(clone, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMFMediaType_ *>(p)->Release(); });
            { tt::AppCall app; hr = t->CopyAllItems(clone); }
            clone_undo.end();
            if (hr < 0) { clone->Release(); return hr; }
        } else if (flags & 1u) {
            return S_OK;
        }
        IMFMediaType_ *old = nullptr;
        { tt::SysvScopedLock l(lock_); old = out_; out_ = clone; }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI GetInputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0 || !copy) return hr < 0 ? hr : E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            else hr = in_->CopyAllItems(copy);
        }
        if (hr < 0) { copy->Release(); return hr; }
        return tt::com_publish_owned(type, copy);
    }
    HRESULT WINAPI GetOutputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr < 0 || !copy) return hr < 0 ? hr : E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            if (!out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            else hr = out_->CopyAllItems(copy);
        }
        if (hr < 0) { copy->Release(); return hr; }
        return tt::com_publish_owned(type, copy);
    }
    HRESULT WINAPI GetInputStatus(DWORD id, DWORD *f) override
    {
        if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER;
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        DWORD st = 0;
        {
            tt::ScopedLock l(lock_);
            if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            st = pending_ ? 0u : 1u;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(f), st) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetOutputStatus(DWORD *f) override
    {
        if (!f || !tt_mem_writable(f, sizeof(*f))) return E_POINTER;
        DWORD st = 0;
        {
            tt::ScopedLock l(lock_);
            if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            st = pending_ ? 1u : 0u;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(f), st) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetOutputBounds(LONGLONG lo, LONGLONG hi) override { tt::ScopedLock l(lock_); out_lower_ = lo; out_upper_ = hi; return S_OK; }
    HRESULT WINAPI ProcessEvent(DWORD, IMFMediaEvent_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR) override
    {
        if (msg == 0 /* MFT_MESSAGE_COMMAND_FLUSH */) {
            IMFSample_ *drop = nullptr;
            { tt::ScopedLock l(lock_); drop = pending_; pending_ = nullptr; }
            if (drop) tt::com_release_safe(drop);
        }
        return S_OK;
    }
    HRESULT WINAPI ProcessInput(DWORD id, IMFSample_ *sample, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!sample) return E_POINTER;
        if (!tt_probe_com_iface(sample, 45, true)) return E_INVALIDARG;
        if (flags) return E_INVALIDARG;
        tt::SelfPin<SinkEncoderMft> self_pin(this);
        if (!tt::com_addref_safe(sample)) return E_INVALIDARG;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_ || !out_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            else if (pending_) hr = MF_E_NOTACCEPTING;
            else pending_ = sample;
        }
        if (hr < 0) tt::com_release_safe(sample);
        return hr;
    }
    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, MFT_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        if (!bufs || !status || !tt_mem_writable(status, sizeof(*status)) || !tt_mem_writable(bufs, sizeof(*bufs)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), 0u)) return E_POINTER;
        if (flags || n < 1) return E_INVALIDARG;
        MFT_OUTPUT_DATA_BUFFER_ b0{};
        if (!tt_peek_copy(&b0, bufs, sizeof(b0))) return E_POINTER;
        if (b0.dwStreamID != 0) return MF_E_INVALIDSTREAMNUMBER;
        IMFSample_ *out_sample = b0.pSample;
        if (out_sample && !tt_probe_com_iface(out_sample, 45, true)) return E_INVALIDARG;
        IMFSample_ *src = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_ || !out_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            if (!pending_) return MF_E_TRANSFORM_NEED_MORE_INPUT;
            src = pending_;
            pending_ = nullptr;
        }
        auto restore_src_raw = [&]() {
            bool kept = false;
            {
                tt::SysvScopedLock l(lock_);
                if (!pending_) { pending_ = src; kept = true; }
            }
            if (!kept) tt::com_release_safe(src);
        };
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bufs[0].dwStatus), 0u) ||
            !tt::com_clear(&bufs[0].pEvents)) {
            restore_src_raw();
            return E_POINTER;
        }
        if (out_sample) {
            tt::CallRefs refs;
            AddRef();
            refs.hold(static_cast<IMFTransform_ *>(this));
            refs.hold(src, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
            auto restore_src = [&]() {
                refs.give(src);
                restore_src_raw();
            };
            DWORD cnt = 0;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = out_sample->GetBufferCount(&cnt); }
            if (hr < 0 || cnt == 0) {
                restore_src();
                return hr < 0 ? hr : MF_E_BUFFERTOOSMALL;
            }
            IMFMediaBuffer_ *dst = nullptr;
            { tt::AppCall app; hr = out_sample->GetBufferByIndex(0, &dst); }
            if (hr < 0 || !dst) {
                restore_src();
                return hr < 0 ? hr : MF_E_BUFFERTOOSMALL;
            }
            if (!tt_probe_com_iface(dst, 8, true)) {
                restore_src();
                return E_INVALIDARG;
            }
            refs.hold(dst, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
            { tt::AppCall app; hr = src->CopyToBuffer(dst); }
            refs.undo(dst);
            if (hr < 0) {
                restore_src();
                return hr;
            }
            LONGLONG ts = 0, dur = 0; DWORD sf = 0;
            {
                tt::AppCall app;
                if (src->GetSampleTime(&ts) >= 0) out_sample->SetSampleTime(ts);
                if (src->GetSampleDuration(&dur) >= 0) out_sample->SetSampleDuration(dur);
                if (src->GetSampleFlags(&sf) >= 0) out_sample->SetSampleFlags(sf);
            }
        } else {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(&bufs[0].pSample), src)) {
                restore_src_raw();
                return E_POINTER;
            }
        }
        return S_OK;
    }
};

struct MftBox {
    IMFTransform_ *p;
    LONG refs = 1;
    explicit MftBox(IMFTransform_ *m) : p(m) {}
    void grab() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IMFTransform_ *m = p;
            delete this;
            if (m && !tt_unwind_ending) tt::com_release_safe(m);
        }
    }
};

struct Stream {
    IMFMediaType_ *target = nullptr, *input = nullptr;
    IMFAttributes_ *params = nullptr;
    bool video = false;
    enum Mode { NONE, PASS, ENCODE, CONVERT } mode = NONE;
    struct MftEntry { GUID cat; MftBox *box; };
    std::vector<MftEntry> mfts;
#ifdef TT_HAVE_FFMPEG
    AVCodecContext *enc = nullptr;
    AVStream *st = nullptr;
    /* input layout */
    AVPixelFormat in_pix = AV_PIX_FMT_NONE; bool in_swap = false;
    AVSampleFormat in_sfmt = AV_SAMPLE_FMT_NONE;
    AVRational fps = { 30, 1 };
    SwsContext *sws = nullptr;
    SwrContext *swr = nullptr;
    AVAudioFifo *fifo = nullptr;
    int64_t next_apts = AV_NOPTS_VALUE, last_vpts = AV_NOPTS_VALUE;
    int64_t apts_floor = AV_NOPTS_VALUE;   /* after a Flush: where the audio written so far ends */
    int64_t last_dts = AV_NOPTS_VALUE;     /* PASS into a file: the muxer needs increasing DTS */
    TtAvOut conv;                   /* CONVERT */
    std::vector<uint8_t> src_copy;  /* tt_av_guard_2d */
#endif
    int in_w = 0, in_h = 0; LONG in_stride = 0;
    int in_rate = 0, in_ch = 0, in_block = 0; UINT in_mask = 0;
    bool resync = false;                   /* a tick or discontinuity: audio restarts at the next sample's time */
    MF_SINK_WRITER_STATISTICS_ stats = {};
    DWORD queued = 0;               /* samples waiting for the worker */
    DWORD throttled = 0;            /* WriteSample threads waiting on throttle_cond */
    pthread_cond_t throttle_cond = PTHREAD_COND_INITIALIZER;
    /* media sink */
    IMFStreamSink_ *sink = nullptr;
    SinkEvents *events = nullptr;
    DWORD requests = 0;
    std::deque<IMFSample_ *> out;
    bool marker_seen = false;

    void close_codec()
    {
#ifdef TT_HAVE_FFMPEG
        if (enc) av.avcodec_free_context(&enc);
        if (sws) { av.sws_freeContext(sws); sws = nullptr; }
        if (swr) av.swr_free(&swr);
        if (fifo) { av.av_audio_fifo_free(fifo); fifo = nullptr; }
        conv.reset();
        next_apts = last_vpts = AV_NOPTS_VALUE;
#endif
        mode = NONE;
    }
    void drain_guest()
    {
        close_codec();
        while (!mfts.empty()) {
            MftBox *b = mfts.back().box;
            mfts.pop_back();
            if (b) b->drop();
        }
        while (!out.empty()) {
            IMFSample_ *x = out.back();
            out.pop_back();
            tt::com_release_safe(x);
        }
        if (auto *x = target) { target = nullptr; tt::com_release_safe(x); }
        if (auto *x = input) { input = nullptr; tt::com_release_safe(x); }
        if (auto *x = params) { params = nullptr; tt::com_release_safe(x); }
        if (auto *x = sink) { sink = nullptr; tt::com_release_safe(x); }
    }
    ~Stream()
    {
        close_codec();
        pthread_cond_destroy(&throttle_cond);
    }
};

class Writer;
class EncoderConfig final : public IMFSinkWriterEncoderConfig_ {
public:
    Writer *w;
    explicit EncoderConfig(Writer *o) : w(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetTargetMediaType(DWORD index, IMFMediaType_ *type, IMFAttributes_ *params) override;
    HRESULT WINAPI PlaceEncodingParameters(DWORD index, IMFAttributes_ *params) override;
};

class FileMediaSink final : public IMFMediaSink_ {
public:
    Writer *w;
    explicit FileMediaSink(Writer *o) : w(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetCharacteristics(DWORD *caps) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(caps), 0x4u /* MEDIASINK_RATELESS */) ? S_OK : E_POINTER; }
    HRESULT WINAPI AddStreamSink(DWORD, IMFMediaType_ *, IMFStreamSink_ **out) override { if (out && !tt::com_clear(out)) return E_POINTER; return MF_E_STREAMSINKS_FIXED; }
    HRESULT WINAPI RemoveStreamSink(DWORD) override { return MF_E_STREAMSINKS_FIXED; }
    HRESULT WINAPI GetStreamSinkCount(DWORD *n) override;
    HRESULT WINAPI GetStreamSinkByIndex(DWORD i, IMFStreamSink_ **out) override;
    HRESULT WINAPI GetStreamSinkById(DWORD id, IMFStreamSink_ **out) override;
    HRESULT WINAPI SetPresentationClock(IMFPresentationClock_ *) override { return S_OK; }
    HRESULT WINAPI GetPresentationClock(IMFPresentationClock_ **out) override { if (out && !tt::com_clear(out)) return E_POINTER; return MF_E_NO_CLOCK; }
    HRESULT WINAPI Shutdown() override { return S_OK; }
};

class Writer final : public tt::Com<Writer, IMFSinkWriterEx_> {
public:
    enum State { INITIAL, STARTING, WRITING, FINALIZING, FINALIZED, FAILED };   /* FAILED: BeginWriting failed halfway */
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond_ = PTHREAD_COND_INITIALIZER;        /* finalization / worker exit waiters */
    pthread_cond_t worker_cond_ = PTHREAD_COND_INITIALIZER; /* single-consumer worker ops / sink requests / markers */
    EncoderConfig config_{ this };
    FileMediaSink file_sink_{ this };
    State state_ = INITIAL;
    std::vector<Stream *> streams_;
    DWORD next_stream_id_ = 1;
    std::deque<Op> ops_;
    HRESULT error_ = S_OK, final_hr_ = S_OK;
    LONG app_refs_ = 1, int_refs_ = 1;   /* external COM refs; internal refs (+1 while app_refs_ > 0, +1 for worker) */
    bool worker_ = false, exited_ = false, quit_ = false, worker_tid_set_ = false, worker_pinned_ = false;
    pthread_t worker_tid_{};
    IMFSinkWriterCallback_ *callback_ = nullptr;
    IMFSinkWriterCallback2_ *callback2_ = nullptr;
    bool throttle_ = true, low_latency_ = false, no_converters_ = false;
    /* file */
#ifdef TT_HAVE_FFMPEG
    AVFormatContext *fmt_ = nullptr;
    AVIOContext *io_ = nullptr;
#endif
    IMFByteStream_ *bs_ = nullptr;
    bool own_bs_ = false;
    bool wav_sink_mode_ = false;
    /* media sink */
    IMFMediaSink_ *sink_ = nullptr;
    IMFPresentationClock_ *clock_ = nullptr;
    bool clock_stopped_ = false;

    void ref() { __atomic_add_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL); }
    void unref() { if (!__atomic_sub_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL)) destroy_cb(this); }
    bool is_quit() { tt::SysvScopedLock l(lock_); return quit_; }

    void wake_throttled_all_locked()
    {
        for (auto *s : streams_)
            if (s->throttled) pthread_cond_broadcast(&s->throttle_cond);
    }

    void release_last()
    {
        bool wait_worker = false;
        pthread_mutex_lock(&lock_);
        if (worker_ && !exited_ && state_ != FINALIZING) {
            quit_ = true;
            if (tt::try_deque_push_ok(ops_)) ops_.push_front(Op{ OP_QUIT, 0, nullptr, 0, nullptr });
            pthread_cond_signal(&worker_cond_);
            wake_throttled_all_locked();
            pthread_cond_broadcast(&cond_);
            if (!on_worker()) wait_worker = true;
        }
        if (wait_worker) {
            while (!exited_ && !tt_process_only_exiter()) tt_cond_wait_look(&cond_, &lock_);
        }
        pthread_mutex_unlock(&lock_);
        unref();
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(release_last());
        return (ULONG)r;
    }

    static void destroy_cb(void *p)
    {
        auto *self = static_cast<Writer *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb, false, true);
            while (!self->ops_.empty()) {
                IMFSample_ *x = self->ops_.back().sample;
                self->ops_.pop_back();
                tt::com_release_safe(x);
            }
            while (!self->streams_.empty()) {
                Stream *s = self->streams_.back();
                if (auto *ev = s->events) { s->events = nullptr; ev->detach(); ev->Release(); }
                s->drain_guest();
                self->streams_.pop_back();
                delete s;
            }
#ifdef TT_HAVE_FFMPEG
            if (self->fmt_) { av.avformat_free_context(self->fmt_); self->fmt_ = nullptr; }
            if (self->io_) { av.av_free(self->io_->buffer); av.avio_context_free(&self->io_); }
#endif
            if (self->clock_ && !self->clock_stopped_) {
                self->clock_stopped_ = true;
                self->clock_->Stop();
            }
            if (auto *x = self->clock_) { self->clock_ = nullptr; x->Release(); }
            if (auto *x = self->sink_) { self->sink_ = nullptr; tt::com_release_safe(x); }
            if (self->bs_ && self->own_bs_) {
                self->own_bs_ = false;
                if (tt_probe_com_iface(self->bs_, 15, true)) { tt::AppCall app; self->bs_->Close(); }
            }
            if (auto *x = self->bs_) { self->bs_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->callback2_) { self->callback2_ = nullptr; tt::com_release_safe(x); }
            if (auto *x = self->callback_) { self->callback_ = nullptr; tt::com_release_safe(x); }
            cont.end();
        } else {
            while (!self->streams_.empty()) {
                Stream *s = self->streams_.back();
                self->streams_.pop_back();
                delete s;
            }
#ifdef TT_HAVE_FFMPEG
            if (self->fmt_) { av.avformat_free_context(self->fmt_); self->fmt_ = nullptr; }
            if (self->io_) { av.av_free(self->io_->buffer); av.avio_context_free(&self->io_); }
#endif
        }
        delete self;
    }

    ~Writer()
    {
        pthread_cond_destroy(&worker_cond_);
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&lock_);
    }

    /* ---------------------------------------------------------------- creation */
    void read_attributes(IMFAttributes_ *attrs)
    {
        if (!attrs) return;
        IMFSinkWriterCallback_ *cb = nullptr;
        HRESULT ghr = E_OUTOFMEMORY;
        {
            tt::StackGuid sg_key(MF_SINK_WRITER_ASYNC_CALLBACK);
            tt::StackGuid sg_iid(IID_IMFSinkWriterCallback);
            if (sg_key && sg_iid) {
                tt::AppCall app;
                ghr = attrs->GetUnknown(sg_key, sg_iid, (void **)&cb);
            }
        }
        if (ghr >= 0 && cb) {
            if (tt_probe_com_iface(cb, 5, true)) callback_ = cb;
            else tt::com_release_safe(cb);
        }
        if (callback_) {
            IMFSinkWriterCallback2_ *cb2 = nullptr;
            HRESULT qhr = E_OUTOFMEMORY;
            {
                tt::StackGuid sg_cb2(IID_IMFSinkWriterCallback2);
                if (sg_cb2) { tt::AppCall app; qhr = callback_->QueryInterface(sg_cb2, (void **)&cb2); }
            }
            if (qhr >= 0 && cb2) {
                if (tt_probe_com_iface(cb2, 7, true)) callback2_ = cb2;
                else tt::com_release_safe(cb2);
            }
        }
        throttle_ = !get_u32(attrs, MF_SINK_WRITER_DISABLE_THROTTLING, 0);
        low_latency_ = get_u32(attrs, MF_LOW_LATENCY, 0) != 0;
        no_converters_ = get_u32(attrs, MF_READWRITE_DISABLE_CONVERTERS, 0) != 0;
    }
#ifdef TT_HAVE_FFMPEG
    static int io_write(void *opaque, const uint8_t *buf, int n)
    {
        if (!opaque || n < 0 || (n > 0 && !buf)) return AVERROR(EINVAL);
        if (n == 0) return 0;
        if (!tt_probe_com_iface(opaque, 13, true)) return AVERROR(EIO);
        HRESULT hr = tt_bytestream_write_exact(opaque, buf, (size_t)n);
        return hr >= 0 ? n : AVERROR(EIO);
    }
    static int64_t io_seek(void *opaque, int64_t off, int whence)
    {
        if (!opaque || !tt_probe_com_iface(opaque, 13, true)) return -1;
        auto *b = static_cast<IMFByteStream_ *>(opaque);
        auto call_qword_slot = [b](size_t slot, QWORD *out) -> HRESULT {
            void *fn_ptr = nullptr;
            if (!tt_peek_com_slot(b, slot, &fn_ptr, true)) return E_POINTER;
            alignas(8) tt::GuestScratch<uint64_t> st;
            if (!st) return E_OUTOFMEMORY;
            *st.ptr = 0;
            tt::UnwindUndo st_undo(st.heap ? (void *)st.get() : nullptr,
                                   [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
            HRESULT hr = E_FAIL;
            {
                tt::AppCall app;
                hr = reinterpret_cast<HRESULT (WINAPI *)(void *, QWORD *)>(fn_ptr)(b, reinterpret_cast<QWORD *>(st.get()));
            }
            if (hr >= 0) *out = *st.ptr;
            st_undo.end();
            return hr;
        };
        QWORD len = 0, pos = 0;
        if (whence & AVSEEK_SIZE) return call_qword_slot(4, &len) >= 0 ? (int64_t)len : -1;
        whence &= ~AVSEEK_FORCE;
        if (whence == SEEK_CUR) {
            if (call_qword_slot(6, &pos) < 0) return -1;
            off += (int64_t)pos;
        } else if (whence == SEEK_END) {
            if (call_qword_slot(4, &len) < 0) return -1;
            off += (int64_t)len;
        }
        if (off < 0) return -1;
        void *set_fn = nullptr;
        if (!tt_peek_com_slot(b, 7, &set_fn, true)) return -1;
        HRESULT shr = E_FAIL;
        {
            tt::AppCall app;
            shr = reinterpret_cast<HRESULT (WINAPI *)(void *, QWORD)>(set_fn)(b, (QWORD)off);
        }
        return shr >= 0 ? off : -1;
    }
    HRESULT open_file(const char *muxer, const GUID &container, IMFByteStream_ *bs, bool own)
    {
        bs_ = bs; own_bs_ = own;
        if (av.avformat_alloc_output_context2(&fmt_, nullptr, muxer, nullptr) < 0 || !fmt_) { fmt_ = nullptr; return MF_E_TOPO_CODEC_NOT_FOUND; }
        unsigned char *buf = (unsigned char *)av.av_malloc(65536);
        if (!buf) { av.avformat_free_context(fmt_); fmt_ = nullptr; return E_OUTOFMEMORY; }
        io_ = av.avio_alloc_context(buf, 65536, 1, bs, nullptr, (decltype(AVIOContext::write_packet))io_write, io_seek);
        if (!io_) { av.av_free(buf); av.avformat_free_context(fmt_); fmt_ = nullptr; return E_OUTOFMEMORY; }
        fmt_->pb = io_;
        fmt_->flags |= AVFMT_FLAG_CUSTOM_IO;
        if (tt_guid_eq(container, MFTranscodeContainerType_FMPEG4)) av.av_opt_set(fmt_->priv_data, "movflags", "frag_keyframe+empty_moov+default_base_moof", 0);
        return S_OK;
    }
#endif
    HRESULT open_wav(IMFByteStream_ *bs, bool own)
    {
        bs_ = bs; own_bs_ = own; wav_sink_mode_ = true;
        return S_OK;
    }
    HRESULT open_sink(IMFMediaSink_ *sink)
    {
        if (!tt_probe_com_iface(sink, 10, true)) return E_INVALIDARG;
        { tt::AppCall app; sink->AddRef(); }
        sink_ = sink;
        DWORD n = 0;
        { tt::AppCall app; sink->GetStreamSinkCount(&n); }   /* the streams the sink has are the writer's first ones, also if it takes more */
        for (DWORD i = 0; i < n; i++) {
            tt::CallRefs srefs;
            IMFStreamSink_ *ss = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = sink->GetStreamSinkByIndex(i, &ss); }
            if (ghr < 0 || !ss) continue;
            if (!tt_probe_com_iface(ss, 13, true)) { tt::com_release_safe(ss); continue; }
            srefs.hold(ss, [](void *p) { tt::com_release_safe(static_cast<IMFStreamSink_ *>(p)); });
            constexpr size_t st_probe = sizeof(Stream) + ((sizeof(IMFSample_ *) > 512u ? sizeof(IMFSample_ *) : 512u) + 16u * sizeof(void *));
            Stream *s = tt::try_alloc_probe(st_probe) ? new (std::nothrow) Stream : nullptr;
            if (!s) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) { delete s; return E_OUTOFMEMORY; }
            s->sink = ss;
            srefs.give(ss);
            streams_.push_back(s);
            DWORD id = 0;
            HRESULT ihr;
            { tt::AppCall app; ihr = ss->GetIdentifier(&id); }
            if (ihr >= 0 && id + 1 > next_stream_id_) next_stream_id_ = id + 1;
            IMFMediaTypeHandler_ *h = nullptr;
            HRESULT hhr;
            { tt::AppCall app; hhr = ss->GetMediaTypeHandler(&h); }
            IMFMediaType_ *raw_target = nullptr;
            if (hhr >= 0 && h) {   /* the current type, else the first it takes */
                srefs.hold(h, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
                if (tt_probe_com_iface(h, 8, true)) {
                    HRESULT mhr;
                    { tt::AppCall app; mhr = h->GetCurrentMediaType(&raw_target); }
                    if (mhr < 0) {
                        raw_target = nullptr;
                        { tt::AppCall app; mhr = h->GetMediaTypeByIndex(0, &raw_target); }
                        if (mhr >= 0 && raw_target) {
                            srefs.hold(raw_target, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                            { tt::AppCall app; h->SetCurrentMediaType(raw_target); }
                        } else {
                            raw_target = nullptr;
                        }
                    } else if (raw_target) {
                        srefs.hold(raw_target, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    }
                }
                srefs.undo(h);
            }
            if (raw_target) {
                if (tt_probe_com_iface(raw_target, 33, true)) {
                    IMFMediaType_ *cloned = nullptr;
                    if (tt_mf_create_media_type(&cloned) >= 0 && cloned) {
                        srefs.hold(cloned);
                        { tt::AppCall app; raw_target->CopyAllItems(cloned); }
                        srefs.give(cloned);
                        s->target = cloned;
                    }
                }
                srefs.undo(raw_target);
            }
            GUID major;
            s->video = s->target && s->target->GetGUID(MF_MT_MAJOR_TYPE, &major) >= 0 && tt_guid_eq(major, MFMediaType_Video);
        }
        return S_OK;
    }

    Stream *stream(DWORD i) { return i < streams_.size() ? streams_[i] : nullptr; }
    /* on the worker fiber/thread (lock_ held): application callbacks run there */
    bool on_worker() const
    {
        return worker_pinned_ ? (tt_pin_count(&worker_cond_) != 0)
                              : (worker_tid_set_ && pthread_equal(pthread_self(), worker_tid_));
    }

    /* ---------------------------------------------------------------- stream configuration */
    /* sets up `s` to take `in` (stream locked, state INITIAL); takes ownership of pre-AddRef'd `params`
     * when `params != s->params`, returning the replaced params in `*dropped_params` to release outside lock_ */
    HRESULT configure(Stream *s, IMFMediaType_ *in, IMFAttributes_ *params, IMFAttributes_ **dropped_params = nullptr)
    {
        GUID tmajor, tsub, imajor, isub;
        if (!s->target || s->target->GetGUID(MF_MT_MAJOR_TYPE, &tmajor) < 0 || s->target->GetGUID(MF_MT_SUBTYPE, &tsub) < 0) return MF_E_INVALIDMEDIATYPE;
        if (in->GetGUID(MF_MT_MAJOR_TYPE, &imajor) < 0 || in->GetGUID(MF_MT_SUBTYPE, &isub) < 0) return MF_E_INVALIDMEDIATYPE;
        if (!tt_guid_eq(tmajor, imajor)) return MF_E_INVALIDMEDIATYPE;
        bool video = tt_guid_eq(tmajor, MFMediaType_Video);
        if (!video && !tt_guid_eq(tmajor, MFMediaType_Audio)) return MF_E_INVALIDMEDIATYPE;
        s->close_codec();
        s->video = video;
        if (params != s->params) {
            if (dropped_params) *dropped_params = s->params;
            else if (s->params) s->params->Release();
            s->params = params;
        }
        HRESULT hr = S_OK;
#ifdef TT_HAVE_FFMPEG
        ULONGLONG fs = 0, fr = 0;
        if (s->target->GetUINT64(MF_MT_FRAME_RATE, &fr) >= 0 || in->GetUINT64(MF_MT_FRAME_RATE, &fr) >= 0)
            if ((UINT)fr && (fr >> 32)) s->fps = AVRational{ (int)(fr >> 32), (int)(UINT)fr };
#endif
        UINT tbits = get_u32(s->target, MF_MT_AUDIO_BITS_PER_SAMPLE, 0);
        UINT in_mask = video ? 0 : get_u32(in, MF_MT_AUDIO_CHANNEL_MASK, 0);
        UINT tgt_mask = video ? 0 : get_u32(s->target, MF_MT_AUDIO_CHANNEL_MASK, 0);
        bool same_mask = !in_mask || !tgt_mask || in_mask == tgt_mask;
        bool same = video || (get_u32(in, MF_MT_AUDIO_BITS_PER_SAMPLE, 0) == tbits
                              && get_u32(in, MF_MT_AUDIO_SAMPLES_PER_SECOND, 0) == get_u32(s->target, MF_MT_AUDIO_SAMPLES_PER_SECOND, 0)
                              && get_u32(in, MF_MT_AUDIO_NUM_CHANNELS, 0) == get_u32(s->target, MF_MT_AUDIO_NUM_CHANNELS, 0)
                              && same_mask);
        if (tt_guid_eq(tsub, isub) && same) {
            if (!video) {
                s->in_ch = (int)get_u32(in, MF_MT_AUDIO_NUM_CHANNELS, 0);
                s->in_mask = in_mask;
            }
            s->mode = Stream::PASS;
#ifdef TT_HAVE_FFMPEG
            if (fmt_ && video && tt_av_pixel_format(tsub, &s->in_swap) != AV_PIX_FMT_NONE) return MF_E_TOPO_CODEC_NOT_FOUND;   /* no raw video in the containers Windows writes */
#endif
            return S_OK;
        }
#ifndef TT_HAVE_FFMPEG
        (void)hr;
        return MF_E_TOPO_CODEC_NOT_FOUND;
#else
        if (!tt_av_load()) return MF_E_TOPO_CODEC_NOT_FOUND;
        bool target_pcm = !video && pcm_format(tsub, tbits) != AV_SAMPLE_FMT_NONE;
        bool target_raw = video ? tt_av_pixel_format(tsub, &s->in_swap) != AV_PIX_FMT_NONE : target_pcm;
        /* the input must be uncompressed */
        if (video) {
            s->in_pix = tt_av_pixel_format(isub, &s->in_swap);
            if (s->in_pix == AV_PIX_FMT_NONE) return MF_E_INVALIDMEDIATYPE;
            if (in->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0 || !(fs >> 32) || !(UINT)fs) return MF_E_INVALIDMEDIATYPE;
            s->in_w = (int)(fs >> 32); s->in_h = (int)(UINT)fs;
            s->in_stride = (LONG)get_u32(in, MF_MT_DEFAULT_STRIDE, 0);
        } else {
            UINT bits = get_u32(in, MF_MT_AUDIO_BITS_PER_SAMPLE, tt_guid_eq(isub, MFAudioFormat_Float) ? 32 : 16);
            s->in_sfmt = pcm_format(isub, bits);
            s->in_rate = (int)get_u32(in, MF_MT_AUDIO_SAMPLES_PER_SECOND, 0);
            s->in_ch = (int)get_u32(in, MF_MT_AUDIO_NUM_CHANNELS, 0);
            s->in_mask = in_mask;
            if (s->in_sfmt == AV_SAMPLE_FMT_NONE || !s->in_rate || !s->in_ch || s->in_ch > 64) return MF_E_INVALIDMEDIATYPE;
            s->in_block = (int)get_u32(in, MF_MT_AUDIO_BLOCK_ALIGNMENT, (UINT)(bits / 8 * s->in_ch));
            if (!s->in_block || s->in_block != (int)(bits / 8) * s->in_ch) return MF_E_INVALIDMEDIATYPE;   /* 0: len / in_block faulted */
        }
        if (target_raw && !(fmt_ && target_pcm)) {
            if (fmt_) return MF_E_TOPO_CODEC_NOT_FOUND;
            if (no_converters_) return MF_E_TOPO_CODEC_NOT_FOUND;
            /* a media sink taking another uncompressed format: only convert */
            IMFMediaType_ *full = nullptr;
            if ((hr = tt_av_output_type(s->target, in, &s->conv, &full)) < 0) return hr;
            full->Release();
            s->mode = Stream::CONVERT;
            return S_OK;
        }
        if ((hr = open_encoder(s, tsub, tbits, in)) < 0) { s->close_codec(); return hr; }
        s->mode = Stream::ENCODE;
        return S_OK;
#endif
    }

#ifdef TT_HAVE_FFMPEG
    HRESULT open_encoder(Stream *s, const GUID &tsub, UINT tbits, IMFMediaType_ *in)
    {
        AVCodecID id = s->video ? tt_av_codec_of(MFMediaType_Video, tsub)
                                : pcm_codec(tsub, tbits) != AV_CODEC_ID_NONE ? pcm_codec(tsub, tbits) : tt_av_codec_of(MFMediaType_Audio, tsub);
        if (id == AV_CODEC_ID_NONE) return MF_E_TOPO_CODEC_NOT_FOUND;
        const AVCodec *codec = find_encoder(id);
        if (!codec) return MF_E_TOPO_CODEC_NOT_FOUND;
        AVCodecContext *c = s->enc = av.avcodec_alloc_context3(codec);
        if (!c) return E_OUTOFMEMORY;
        IMFAttributes_ *p = s->params;
        UINT bitrate = get_u32(s->target, MF_MT_AVG_BITRATE, 0);
        bitrate = get_u32(p, CODECAPI_AVEncCommonMeanBitRate, bitrate);
        if (fmt_ && (fmt_->oformat->flags & AVFMT_GLOBALHEADER)) c->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
        if (s->video) {
            ULONGLONG fs = 0;
            if (s->target->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0 || !(fs >> 32) || !(UINT)fs) fs = (ULONGLONG)s->in_w << 32 | (UINT)s->in_h;
            c->width = (int)(fs >> 32); c->height = (int)(UINT)fs;
            c->framerate = s->fps;
            c->time_base = id == AV_CODEC_ID_MPEG4 ? AVRational{ 1, 30000 } : AVRational{ 1, 90000 };   /* MPEG-4 part 2: < 2^16 */
            ULONGLONG par = 0;
            if (s->target->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &par) >= 0 && (UINT)par && (par >> 32)) c->sample_aspect_ratio = AVRational{ (int)(par >> 32), (int)(UINT)par };
            /* the input's own format when the encoder takes it, else 4:2:0 */
            AVPixelFormat first = AV_PIX_FMT_YUV420P;
            c->pix_fmt = config_has<AVPixelFormat>(c, AV_CODEC_CONFIG_PIX_FORMAT, s->in_pix, AV_PIX_FMT_NONE, &first) && !s->in_swap ? s->in_pix
                       : config_has<AVPixelFormat>(c, AV_CODEC_CONFIG_PIX_FORMAT, AV_PIX_FMT_YUV420P, AV_PIX_FMT_NONE, &first) ? AV_PIX_FMT_YUV420P : first;
            if (no_converters_ && (c->pix_fmt != s->in_pix || s->in_w != c->width || s->in_h != c->height)) {
                /* Windows' encoders take YUV only: RGB needs the converter the application disabled */
                bool yuv = s->in_pix == AV_PIX_FMT_NV12 || s->in_pix == AV_PIX_FMT_YUV420P || s->in_pix == AV_PIX_FMT_YUYV422;
                if (!yuv || s->in_w != c->width || s->in_h != c->height) return MF_E_TOPO_CODEC_NOT_FOUND;
            }
            UINT gop = get_u32(p, CODECAPI_AVEncMPVGOPSize, 0);
            if (gop) c->gop_size = (int)gop;
            else if (s->fps.den) c->gop_size = (s->fps.num + s->fps.den - 1) / s->fps.den * 2;   /* a key frame every 2 s: seekable captures */
            c->max_b_frames = (int)get_u32(p, CODECAPI_AVEncMPVDefaultBPictureCount, 0);
            UINT rc = get_u32(p, CODECAPI_AVEncCommonRateControlMode, 1);
            if (rc == 3 /* eAVEncCommonRateControlMode_Quality */) {
                UINT q = get_u32(p, CODECAPI_AVEncCommonQuality, 70);
                if (q > 100) q = 100;
                av.av_opt_set(c->priv_data, "crf", q >= 100 ? "0" : std::to_string(51 - (int)q * 51 / 100).c_str(), 0);
            } else if (bitrate) {
                c->bit_rate = bitrate;
                if (rc == 0 /* CBR */) { c->rc_max_rate = bitrate; c->rc_buffer_size = (int)bitrate; }
            }
            if (id == AV_CODEC_ID_H264) {
                UINT profile = get_u32(s->target, MF_MT_MPEG2_PROFILE, 0);
                const char *name = profile == 66 || profile == 256 ? "baseline" : profile == 77 ? "main" : profile == 100 ? "high" : nullptr;
                if (name) av.av_opt_set(c->priv_data, "profile", name, 0);
                av.av_opt_set(c->priv_data, "preset", "veryfast", 0);   /* real time, like the hardware encoders Windows uses */
            }
            if (low_latency_ || get_u32(p, CODECAPI_AVLowLatencyMode, 0)) {
                av.av_opt_set(c->priv_data, "tune", "zerolatency", 0);
                c->max_b_frames = 0;
            }
        } else {
            UINT rate = get_u32(s->target, MF_MT_AUDIO_SAMPLES_PER_SECOND, (UINT)s->in_rate);
            UINT ch = get_u32(s->target, MF_MT_AUDIO_NUM_CHANNELS, (UINT)s->in_ch);
            if (!rate || !ch || ch > 64) return MF_E_INVALIDMEDIATYPE;
            c->sample_rate = (int)rate;
            UINT ch_mask = get_u32(s->target, MF_MT_AUDIO_CHANNEL_MASK, 0);
            if (!ch_mask && ch == (UINT)s->in_ch) ch_mask = s->in_mask;
            tt_av_set_ch_layout(&c->ch_layout, (int)ch, ch_mask);
            c->time_base = AVRational{ 1, (int)rate };
            UINT bytes = get_u32(s->target, MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 0);
            if (bytes && !bitrate) bitrate = bytes * 8;
            if (bitrate && pcm_format(tsub, tbits) == AV_SAMPLE_FMT_NONE) c->bit_rate = bitrate;   /* AAC types carry 16 bits too */
            AVSampleFormat want = pcm_format(tsub, tbits), first = AV_SAMPLE_FMT_NONE;
            if (want == AV_SAMPLE_FMT_NONE) want = id == AV_CODEC_ID_AAC || id == AV_CODEC_ID_OPUS ? AV_SAMPLE_FMT_FLTP : AV_SAMPLE_FMT_S16;
            if (!config_has<AVSampleFormat>(c, AV_CODEC_CONFIG_SAMPLE_FORMAT, want, AV_SAMPLE_FMT_NONE, &first) && first != AV_SAMPLE_FMT_NONE) want = first;
            c->sample_fmt = want;
        }
        if (av.avcodec_open2(c, codec, nullptr) < 0) return MF_E_INVALIDMEDIATYPE;
        if (!s->video) {
            AVChannelLayout in_layout;
            tt_av_set_ch_layout(&in_layout, s->in_ch, s->in_mask);
            int r = av.swr_alloc_set_opts2(&s->swr, &c->ch_layout, c->sample_fmt, c->sample_rate, &in_layout, s->in_sfmt, s->in_rate, 0, nullptr);
            av.av_channel_layout_uninit(&in_layout);
            if (r < 0 || av.swr_init(s->swr) < 0) return MF_E_INVALIDMEDIATYPE;
            s->fifo = av.av_audio_fifo_alloc(c->sample_fmt, c->ch_layout.nb_channels, 4096);
            if (!s->fifo) return E_OUTOFMEMORY;
        }
        return S_OK;
    }

    /* the muxer's stream for a passthrough stream: the codec from the target type */
    HRESULT pass_stream(Stream *s, AVStream *st)
    {
        GUID major, sub;
        s->target->GetGUID(MF_MT_MAJOR_TYPE, &major);
        s->target->GetGUID(MF_MT_SUBTYPE, &sub);
        AVCodecParameters *cp = st->codecpar;
        UINT bits = get_u32(s->target, MF_MT_AUDIO_BITS_PER_SAMPLE, 0);
        cp->codec_type = s->video ? AVMEDIA_TYPE_VIDEO : AVMEDIA_TYPE_AUDIO;
        cp->codec_id = s->video ? tt_av_codec_of(major, sub) : pcm_codec(sub, bits) != AV_CODEC_ID_NONE ? pcm_codec(sub, bits) : tt_av_codec_of(major, sub);
        if (cp->codec_id == AV_CODEC_ID_NONE) return MF_E_INVALIDMEDIATYPE;
        UINT32 size = 0;
        const GUID &key = s->video && (cp->codec_id == AV_CODEC_ID_H264 || cp->codec_id == AV_CODEC_ID_HEVC) ? MF_MT_MPEG_SEQUENCE_HEADER : MF_MT_USER_DATA;
        if (s->target->GetBlobSize(key, &size) >= 0 && size) {
            std::unique_ptr<BYTE[]> blob(new (std::nothrow) BYTE[size]);
            if (!blob) return E_OUTOFMEMORY;
            if (s->target->GetBlob(key, blob.get(), size, &size) >= 0 && size) {
                UINT skip = cp->codec_id == AV_CODEC_ID_AAC && size > 12 ? 12 : 0;   /* HEAACWAVEINFO's fields, then AudioSpecificConfig */
                size_t extra_len = (size_t)(size - skip);
                if (extra_len > (size_t)INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE) return E_OUTOFMEMORY;
                cp->extradata = (uint8_t *)av.av_mallocz(extra_len + AV_INPUT_BUFFER_PADDING_SIZE);
                if (!cp->extradata) return E_OUTOFMEMORY;
                memcpy(cp->extradata, blob.get() + skip, extra_len);
                cp->extradata_size = (int)extra_len;
            }
        }
        if (s->video) {
            ULONGLONG fs = 0;
            s->target->GetUINT64(MF_MT_FRAME_SIZE, &fs);
            cp->width = (int)(fs >> 32); cp->height = (int)(UINT)fs;
            st->avg_frame_rate = s->fps;
        } else {
            cp->sample_rate = (int)get_u32(s->target, MF_MT_AUDIO_SAMPLES_PER_SECOND, 0);
            UINT ch = get_u32(s->target, MF_MT_AUDIO_NUM_CHANNELS, 0);
            UINT ch_mask = get_u32(s->target, MF_MT_AUDIO_CHANNEL_MASK, 0);
            if (!ch_mask && ch == (UINT)s->in_ch) ch_mask = s->in_mask;
            tt_av_set_ch_layout(&cp->ch_layout, (int)ch, ch_mask);
            cp->block_align = (int)get_u32(s->target, MF_MT_AUDIO_BLOCK_ALIGNMENT, 0);
            if (bits) cp->bits_per_coded_sample = (int)bits;
        }
        cp->bit_rate = get_u32(s->target, MF_MT_AVG_BITRATE, get_u32(s->target, MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 0) * 8);
        st->time_base = s->video ? AVRational{ 1, 90000 } : AVRational{ 1, cp->sample_rate ? cp->sample_rate : 1 };
        return S_OK;
    }
#endif

    /* ---------------------------------------------------------------- the worker */
    static void unwind_worker(void *p)
    {
        if (!p) return;
        auto *w = (Writer *)p;
        tt::PlainLock l(w->lock_);
        if (w->worker_pinned_) { tt_pin_drop(&w->worker_cond_); w->worker_pinned_ = false; }
        if (w->error_ >= 0) w->error_ = E_FAIL;
        if (w->state_ == FINALIZING) {
            w->final_hr_ = E_FAIL;
            w->state_ = FINALIZED;
        }
        w->exited_ = true;
        w->wake_throttled_all_locked();
        pthread_cond_broadcast(&w->cond_);
    }
    static void unwind_worker_ref(void *p)
    {
        if (p && !tt_unwind_ending) ((Writer *)p)->unref();
    }
    static void unwind_drop_samples(void *p)
    {
        if (!p) return;
        auto *v = static_cast<std::vector<IMFSample_ *> *>(p);
        if (!tt_unwind_ending && !v->empty()) {
            tt::UnwindUndo rearm(v, unwind_drop_samples);
            while (!v->empty()) {
                IMFSample_ *sp = v->back();
                v->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(sp);
            }
            rearm.end();
        }
        delete v;
    }
    static void worker_thunk(void *p)
    {
        Writer *w = (Writer *)p;
        tt::UnwindUndo ref_undo((void *)w, unwind_worker_ref);
        w->worker();
        ref_undo.end();
        w->unref();
    }
    void worker()
    {
        tt::UnwindUndo worker_undo((void *)this, unwind_worker, /*at_end=*/true);
        bool pinned = tt_pin_add(&worker_cond_);
        pthread_mutex_lock(&lock_);
        worker_tid_ = pthread_self();
        worker_tid_set_ = true;
        worker_pinned_ = pinned;
        pthread_mutex_unlock(&lock_);
        for (;;) {
            pthread_mutex_lock(&lock_);
            while (ops_.empty() && !quit_ && !tt_process_only_exiter()) tt_cond_wait_look(&worker_cond_, &lock_);
            if (quit_ || ops_.empty()) {
                if (worker_pinned_) { tt_pin_drop(&worker_cond_); worker_pinned_ = false; }
                exited_ = true;
                worker_undo.end();
                wake_throttled_all_locked();
                pthread_cond_broadcast(&cond_);
                pthread_mutex_unlock(&lock_);
                return;
            }
            Op op = ops_.front();
            ops_.pop_front();
            if (op.kind == OP_QUIT) {
                if (worker_pinned_) { tt_pin_drop(&worker_cond_); worker_pinned_ = false; }
                exited_ = true;
                worker_undo.end();
                wake_throttled_all_locked();
                pthread_cond_broadcast(&cond_);
                pthread_mutex_unlock(&lock_);
                return;
            }
            Stream *s = op.kind == OP_FINALIZE || op.kind == OP_FLUSH ? nullptr : stream(op.stream);
            if (op.kind == OP_SAMPLE && s) {
                s->queued--;
                s->stats.dwByteCountQueued -= op.len < s->stats.dwByteCountQueued ? op.len : s->stats.dwByteCountQueued;
                if (s->throttled) pthread_cond_signal(&s->throttle_cond);
            }
            HRESULT err = error_;
            pthread_mutex_unlock(&lock_);
            HRESULT hr = S_OK;
            switch (op.kind) {
            case OP_SAMPLE: {
                tt::UnwindUndo smp_undo((void *)op.sample, [](void *sp) {
                    if (sp && !tt_unwind_ending) tt::com_release_safe(static_cast<IMFSample_ *>(sp));
                });
                if (err >= 0 && s) { tt::AppCall app; hr = process_sample(s, op.sample); }
                smp_undo.end();
                tt::com_release_safe(op.sample);
                break;
            }
            case OP_TICK:
                if (s && s->mode == Stream::ENCODE && !s->video) s->resync = true;   /* a gap: the next sample's time counts */
                if (s && s->sink && (hr = deliver(s, true)) >= 0 && !is_quit()) {
                    PROPVARIANT v = {}; v.vt = VT_I8; v.hVal = op.time;
                    tt::AppCall app;
                    s->sink->PlaceMarker(MFSTREAMSINK_MARKER_TICK, &v, nullptr);
                }
                break;
            case OP_MARKER:
                if (s && s->sink) hr = deliver(s, true);
                if (callback_ && !is_quit()) { tt::AppCall app; callback_->OnMarker(op.stream, op.ctx); }
                break;
            case OP_FLUSH:
                for (DWORD i = 0; i < streams_.size(); i++)
                    if (op.stream == ALL_STREAMS || op.stream == i) flush_stream(streams_[i]);
                break;
            case OP_ENDSEG:
                if (s && s->sink) {
                    if ((hr = deliver(s, true)) >= 0 && !is_quit()) {
                        tt::AppCall app;
                        s->sink->PlaceMarker(MFSTREAMSINK_MARKER_ENDOFSEGMENT, nullptr, nullptr);
                    }
                }
                break;
            case OP_FINALIZE: {
                hr = err < 0 ? err : finish();
                {
                    auto *drop_v = new (std::nothrow) std::vector<IMFSample_ *>();
                    tt::UnwindUndo drop_undo((void *)drop_v, unwind_drop_samples);
                    /* Drain queued samples under armed UnwindUndo; fall back to off-lock single release on OOM. */
                    for (;;) {
                        IMFSample_ *one = nullptr;
                        pthread_mutex_lock(&lock_);
                        size_t n_smp = 0;
                        for (const auto &o : ops_) if (o.sample) n_smp++;
                        if (n_smp && (!drop_v || !tt::try_vec_grow(*drop_v, drop_v->size() + n_smp))) {
                            for (auto &o : ops_) {
                                if (o.sample) { one = o.sample; o.sample = nullptr; break; }
                            }
                            pthread_mutex_unlock(&lock_);
                            if (one) {
                                tt::com_release_safe(one);
                                continue;
                            }
                        } else {
                            final_hr_ = hr;
                            state_ = FINALIZED;
                            if (n_smp) {
                                for (auto &o : ops_) if (o.sample) {
                                    drop_v->push_back(o.sample);
                                    o.sample = nullptr;
                                }
                            }
                            ops_.clear();
                            exited_ = true;   /* worker_thunk's internal ref keeps the writer alive until after OnFinalize */
                            worker_undo.end();
                            wake_throttled_all_locked();
                            pthread_cond_broadcast(&cond_);
                            pthread_mutex_unlock(&lock_);
                            break;
                        }
                    }
                    drop_undo.end();
                    unwind_drop_samples(drop_v);
                }
                if (callback_) { tt::AppCall app; callback_->OnFinalize(hr); }
                return;
            }
            default: break;
            }
            if (hr < 0 && op.kind != OP_FINALIZE) {
                pthread_mutex_lock(&lock_);
                bool first = !quit_ && error_ >= 0;
                if (first) { error_ = hr; wake_throttled_all_locked(); }
                pthread_mutex_unlock(&lock_);
                if (first && callback2_) { tt::AppCall app; callback2_->OnStreamError(op.stream, hr); }
            }
        }
    }

    static void guest_rel_unk(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
    static void guest_unlock_buf(void *p) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(p)->Unlock(); }
    static void guest_unlock_2d(void *p) { tt::AppCall app; static_cast<IMF2DBuffer_ *>(p)->Unlock2D(); }

    /* the samples of one buffer, locked as a 2D image where it is one */
    HRESULT process_sample(Stream *s, IMFSample_ *smp)
    {
        LONGLONG t = 0, d = 0;
        {
            tt::AppCall app;
            smp->GetSampleTime(&t);
            if (smp->GetSampleDuration(&d) < 0) d = 0;
        }
        if (s->mode == Stream::PASS || s->mode == Stream::NONE) return pass(s, smp, t, d);
#ifndef TT_HAVE_FFMPEG
        return MF_E_TOPO_CODEC_NOT_FOUND;
#else
        UINT disc = 0;
        if (!s->video) {
            tt::StackGuid sg_disc(MFSampleExtension_Discontinuity);
            if (!sg_disc) return E_OUTOFMEMORY;
            HRESULT dhr;
            { tt::AppCall app; dhr = smp->GetUINT32(sg_disc, &disc); }
            if (dhr >= 0 && disc) s->resync = true;
        }
        tt::CallRefs refs;
        IMFMediaBuffer_ *b = nullptr;
        DWORD n = 0;
        HRESULT hr;
        {
            tt::AppCall app;
            smp->GetBufferCount(&n);
            hr = n == 1 ? smp->GetBufferByIndex(0, &b) : smp->ConvertToContiguousBuffer(&b);
        }
        if (hr < 0 || !b) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(b, 8, true)) { tt::com_release_safe(b); return E_INVALIDARG; }
        refs.hold(b, guest_rel_unk);
        if (s->video) hr = video_sample(s, b, t, d);
        else hr = audio_sample(s, b, t, d);
        refs.undo(b);
        if (hr >= 0) { tt::SysvScopedLock l(lock_); s->stats.llLastTimestampEncoded = t; s->stats.qwNumSamplesEncoded++; }
        return hr;
#endif
    }
    HRESULT pass(Stream *s, IMFSample_ *smp, LONGLONG t, LONGLONG d)
    {
        if (s->sink) {
            { tt::AppCall app; smp->AddRef(); }
            bool pushed = false;
            {
                tt::SysvScopedLock l(lock_);
                if (tt::try_deque_push_ok(s->out)) { s->out.push_back(smp); pushed = true; }
            }
            if (!pushed) { tt::com_release_safe(smp); return E_OUTOFMEMORY; }
            return deliver(s, false);
        }
#ifndef TT_HAVE_FFMPEG
        (void)t; (void)d;
        return MF_E_TOPO_CODEC_NOT_FOUND;
#else
        tt::CallRefs refs;
        IMFMediaBuffer_ *b = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = smp->ConvertToContiguousBuffer(&b); }
        if (hr < 0 || !b) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(b, 8, true)) { tt::com_release_safe(b); return E_INVALIDARG; }
        refs.hold(b, guest_rel_unk);
        BYTE *p = nullptr; DWORD len = 0;
        { tt::AppCall app; hr = b->Lock(&p, nullptr, &len); }
        if (hr < 0) return hr;
        refs.hold(b, guest_unlock_buf);
        if (len && (!p || !tt_mem_readable(p, len))) return E_POINTER;
        AVPacket *pkt = av.av_packet_alloc();
        tt::UnwindUndo pkt_undo(pkt, [](void *x) { AVPacket *q = (AVPacket *)x; av.av_packet_free(&q); });
        if (pkt && av.av_new_packet(pkt, (int)len) >= 0) {
            if (len && !tt_peek_copy(pkt->data, p, len)) hr = E_POINTER;
            UINT clean = 0;
            HRESULT chr = E_FAIL;
            if (hr >= 0 && s->video) {
                tt::StackGuid sg_cp(MFSampleExtension_CleanPoint);
                if (!sg_cp) hr = E_OUTOFMEMORY;
                else { tt::AppCall app; chr = smp->GetUINT32(sg_cp, &clean); }
            }
            if (hr >= 0 && (!s->video || (chr >= 0 && clean))) pkt->flags |= AV_PKT_FLAG_KEY;
            /* B-frames: the encoder's decode time (hardware MFTs set it), increasing; never after the PTS */
            UINT64 dt = 0;
            HRESULT dthr = E_FAIL;
            if (hr >= 0) {
                tt::StackGuid sg_dt(MFSampleExtension_DecodeTimestamp);
                if (!sg_dt) hr = E_OUTOFMEMORY;
                else { tt::AppCall app; dthr = smp->GetUINT64(sg_dt, &dt); }
            }
            if (hr >= 0) {
                pkt->pts = av.av_rescale_q(t, TB_100NS, s->st->time_base);
                pkt->dts = dthr >= 0 ? av.av_rescale_q((LONGLONG)dt, TB_100NS, s->st->time_base) : pkt->pts;
                if (s->last_dts != AV_NOPTS_VALUE && pkt->dts <= s->last_dts) pkt->dts = s->last_dts + 1;
                if (pkt->pts < pkt->dts) pkt->pts = pkt->dts;
                s->last_dts = pkt->dts;
                pkt->duration = av.av_rescale_q(d, TB_100NS, s->st->time_base);
                pkt->stream_index = s->st->index;
                if (av.av_interleaved_write_frame(fmt_, pkt) < 0) hr = E_FAIL;
            }
        } else hr = E_OUTOFMEMORY;
        pkt_undo.end();
        if (pkt) av.av_packet_free(&pkt);
        refs.undo(b);   /* Unlock */
        refs.undo(b);   /* Release */
        if (hr >= 0) processed(s, t, len);
        return hr;
#endif
    }
    void processed(Stream *s, LONGLONG t, DWORD bytes)
    {
        tt::SysvScopedLock l(lock_);
        s->stats.llLastTimestampProcessed = t;
        s->stats.qwNumSamplesProcessed++;
        s->stats.qwByteCountProcessed += bytes;
    }
#ifdef TT_HAVE_FFMPEG
    HRESULT video_sample(Stream *s, IMFMediaBuffer_ *b, LONGLONG t, LONGLONG d)
    {
        tt::CallRefs refs;
        IMF2DBuffer_ *b2 = nullptr;
        BYTE *scan0 = nullptr; LONG pitch = 0;
        tt::StackGuid sg_2d(IID_IMF2DBuffer);
        if (!sg_2d) return E_OUTOFMEMORY;
        HRESULT qhr;
        { tt::AppCall app; qhr = b->QueryInterface(sg_2d, (void **)&b2); }
        if (qhr < 0) b2 = nullptr;
        if (b2) {
            if (!tt_probe_com_iface(b2, 10, true)) { tt::com_release_safe(b2); b2 = nullptr; }
            else refs.hold(b2, guest_rel_unk);
        }
        HRESULT l2hr = E_FAIL;
        if (b2) { tt::AppCall app; l2hr = b2->Lock2D(&scan0, &pitch); }
        bool locked2d = b2 && l2hr >= 0;
        HRESULT hr;
        if (locked2d) {   /* a buffer of another frame size (an allocator for another type) */
            refs.hold(b2, guest_unlock_2d);
            int lines[4];
            DWORD clen = 0;
            av.av_image_fill_linesizes(lines, s->in_pix, s->in_w);
            bool planar = (s->in_pix == AV_PIX_FMT_NV12 || s->in_pix == AV_PIX_FMT_YUV420P);
            uint64_t want = (uint64_t)lines[0] * s->in_h;
            if (planar) want = want * 3 / 2;
            int64_t abs_pitch = pitch < 0 ? -(int64_t)pitch : (int64_t)pitch;
            HRESULT gchr;
            { tt::AppCall app; gchr = b2->GetContiguousLength(&clen); }
            if (gchr < 0 || clen < want ||
                pitch == 0 || pitch == (LONG)INT32_MIN || (planar && pitch < 0) ||
                abs_pitch < lines[0])
                return E_INVALIDARG;
        }
        if (!locked2d) {
            BYTE *p = nullptr; DWORD len = 0;
            { tt::AppCall app; hr = b->Lock(&p, nullptr, &len); }
            if (hr < 0) return hr;
            refs.hold(b, guest_unlock_buf);
            int lines[4];
            av.av_image_fill_linesizes(lines, s->in_pix, s->in_w);
            if (s->in_stride == (LONG)INT32_MIN) return E_INVALIDARG;
            int64_t stride64 = s->in_stride ? (s->in_stride < 0 ? -(int64_t)s->in_stride : (int64_t)s->in_stride) : lines[0];
            if (stride64 > INT32_MAX) return E_INVALIDARG;
            LONG stride = (LONG)stride64;
            int need = av.av_image_get_buffer_size(s->in_pix, s->in_w, s->in_h, 1);
            /* what fill_planes reads at this stride: the chroma planes of 4:2:0 too */
            uint64_t rows = (uint64_t)s->in_h + (s->in_pix == AV_PIX_FMT_NV12 || s->in_pix == AV_PIX_FMT_YUV420P ? (s->in_h + 1) / 2 : 0);
            if (!p || stride < lines[0] || need < 0 || (DWORD)need > len || (uint64_t)stride * rows > len || !tt_mem_readable(p, len)) return E_INVALIDARG;
            scan0 = p; pitch = stride;
            if (s->in_stride < 0 && s->in_pix != AV_PIX_FMT_NV12 && s->in_pix != AV_PIX_FMT_YUV420P) { scan0 = p + (size_t)stride * (s->in_h - 1); pitch = -stride; }
        }
        scan0 = tt_av_guard_2d(s->in_pix, s->in_w, s->in_h, scan0, pitch, s->src_copy);
        if (!scan0) return E_INVALIDARG;
        uint8_t *data[4]; int lines[4];
        fill_planes(s->in_pix, s->in_swap, scan0, pitch, s->in_h, data, lines);
        AVFrame *f = av.av_frame_alloc();
        if (!f) return E_OUTOFMEMORY;
        tt::UnwindUndo f_undo(f, [](void *x) { AVFrame *q = (AVFrame *)x; av.av_frame_free(&q); });
        if (s->mode == Stream::CONVERT) {
            for (int i = 0; i < 4; i++) { f->data[i] = data[i]; f->linesize[i] = lines[i]; }
            f->width = s->in_w; f->height = s->in_h; f->format = s->in_pix; f->pts = t; f->duration = d;
            IMFSample_ *out = nullptr;
            hr = tt_av_convert(s->conv, f, TB_100NS, s->fps, &out);
            if (hr >= 0) {
                if (d > 0) out->SetSampleDuration(d);
                bool pushed = false;
                {
                    tt::SysvScopedLock l(lock_);
                    if (tt::try_deque_push_ok(s->out)) { s->out.push_back(out); pushed = true; }
                }
                if (!pushed) { tt::com_release_safe(out); hr = E_OUTOFMEMORY; }
            }
        } else {
            AVCodecContext *c = s->enc;
            bool direct = s->in_pix == c->pix_fmt && s->in_w == c->width && s->in_h == c->height && pitch > 0;
            if (direct) {   /* the encoder copies non-refcounted frames itself */
                for (int i = 0; i < 4; i++) { f->data[i] = data[i]; f->linesize[i] = lines[i]; }
                hr = S_OK;
            } else {
                f->format = c->pix_fmt; f->width = c->width; f->height = c->height;
                hr = av.av_frame_get_buffer(f, 0) < 0 ? E_OUTOFMEMORY : S_OK;
                if (hr >= 0 && !s->sws)
                    s->sws = av.sws_getContext(s->in_w, s->in_h, s->in_pix, c->width, c->height, c->pix_fmt, SWS_BILINEAR, nullptr, nullptr, nullptr);
                if (hr >= 0 && !s->sws) hr = E_FAIL;
                if (hr >= 0) av.sws_scale(s->sws, data, lines, 0, s->in_h, f->data, f->linesize);
            }
            f->format = c->pix_fmt; f->width = c->width; f->height = c->height;
            int64_t pts = av.av_rescale_q(t, TB_100NS, c->time_base);
            if (s->last_vpts != AV_NOPTS_VALUE && pts <= s->last_vpts) pts = s->last_vpts + 1;   /* strictly increasing */
            s->last_vpts = pts;
            f->pts = pts;
            if (d > 0) f->duration = av.av_rescale_q(d, TB_100NS, c->time_base);
            if (hr >= 0 && av.avcodec_send_frame(c, f) < 0) hr = E_FAIL;
        }
        f_undo.end();
        av.av_frame_free(&f);
        if (locked2d) refs.undo(b2); else refs.undo(b);
        if (b2) refs.undo(b2);
        if (hr < 0) return hr;
        return s->mode == Stream::CONVERT ? deliver(s, false) : drain(s, false);
    }
    HRESULT audio_sample(Stream *s, IMFMediaBuffer_ *b, LONGLONG t, LONGLONG d)
    {
        tt::CallRefs refs;
        BYTE *p = nullptr; DWORD len = 0;
        HRESULT hr;
        { tt::AppCall app; hr = b->Lock(&p, nullptr, &len); }
        if (hr < 0) return hr;
        refs.hold(b, guest_unlock_buf);
        if (len && (!p || !tt_mem_readable(p, len))) return E_POINTER;
        int n = (int)(len / (DWORD)s->in_block);
        if (s->mode == Stream::CONVERT) {
            AVFrame *f = av.av_frame_alloc();
            if (!f) return E_OUTOFMEMORY;
            tt::UnwindUndo f_undo(f, [](void *x) {
                AVFrame *q = (AVFrame *)x;
                av.av_channel_layout_uninit(&q->ch_layout);
                q->extended_data = nullptr;
                av.av_frame_free(&q);
            });
            f->data[0] = p; f->extended_data = f->data; f->linesize[0] = (int)len;
            f->nb_samples = n; f->format = s->in_sfmt; f->sample_rate = s->in_rate; f->pts = t;
            tt_av_set_ch_layout(&f->ch_layout, s->in_ch, s->in_mask);
            IMFSample_ *out = nullptr;
            hr = n ? tt_av_convert(s->conv, f, TB_100NS, AVRational{ 0, 1 }, &out) : S_OK;
            f_undo.end();
            av.av_channel_layout_uninit(&f->ch_layout);
            f->extended_data = nullptr;
            av.av_frame_free(&f);
            refs.undo(b);
            if (hr < 0) return hr;
            if (out) {
                bool pushed = false;
                {
                    tt::SysvScopedLock l(lock_);
                    if (tt::try_deque_push_ok(s->out)) { s->out.push_back(out); pushed = true; }
                }
                if (!pushed) { tt::com_release_safe(out); return E_OUTOFMEMORY; }
            }
            return deliver(s, false);
        }
        AVCodecContext *c = s->enc;
        int64_t tin = av.av_rescale_q(t, TB_100NS, c->time_base);
        (void)d;
        if (s->next_apts == AV_NOPTS_VALUE) s->next_apts = s->apts_floor != AV_NOPTS_VALUE && s->apts_floor > tin ? s->apts_floor : tin;
        else {
            /* where this sample starts by the samples counted so far; a gap (loopback capture is silent
             * while nothing plays, ticks) or an overlap of more than a frame resyncs to its own time */
            int fs = c->frame_size > 0 ? c->frame_size : 1024;
            int64_t cur = s->next_apts + av.av_audio_fifo_size(s->fifo) + av.swr_get_delay(s->swr, c->sample_rate);
            if (tin > cur) {
                uint64_t gap = (uint64_t)tin - (uint64_t)cur;
                if (gap > (uint64_t)fs || s->resync) hr = fill_gap(s, tin);
            } else if (tin < cur) {
                uint64_t abs_diff = (uint64_t)cur - (uint64_t)tin;
                if (abs_diff > (uint64_t)fs) {   /* already covered: drop what overlaps */
                    uint64_t sr = c->sample_rate > 0 ? (uint64_t)c->sample_rate : 0;
                    uint64_t ir = s->in_rate > 0 ? (uint64_t)s->in_rate : 0;
                    uint64_t prod = 0, drop = 0;
                    if (!sr || !ir || !tt::checked_mul(abs_diff / sr, ir, &prod) ||
                        !tt::checked_add(prod, ((abs_diff % sr) * ir) / sr, &drop) || drop >= (uint64_t)n) {
                        n = 0;
                    } else {
                        p += (size_t)drop * (size_t)s->in_block;
                        n -= (int)drop;
                    }
                }
            }
        }
        s->resync = false;
        if (hr >= 0 && n) hr = resample(s, (const uint8_t **)&p, n);
        refs.undo(b);
        if (hr < 0) return hr;
        return pump_audio(s, false);
    }
    /* ends the audio before a gap: the resampler's rest and silence to a whole encoder frame (only
     * the last frame may be short), then the next one starts at `tin` */
    HRESULT fill_gap(Stream *s, int64_t tin)
    {
        AVCodecContext *c = s->enc;
        int fs = c->frame_size > 0 ? c->frame_size : 1024;
        HRESULT hr = resample(s, nullptr, 0);
        int left = av.av_audio_fifo_size(s->fifo) % fs;
        if (hr >= 0 && left) {
            AVFrame *f = av.av_frame_alloc();
            if (!f) return E_OUTOFMEMORY;
            f->format = c->sample_fmt; f->nb_samples = fs - left;
            av.av_channel_layout_copy(&f->ch_layout, &c->ch_layout);
            if (av.av_frame_get_buffer(f, 0) < 0) hr = E_OUTOFMEMORY;
            else {
                av.av_samples_set_silence(f->extended_data, 0, fs - left, c->ch_layout.nb_channels, c->sample_fmt);
                if (av.av_audio_fifo_write(s->fifo, (void **)f->extended_data, fs - left) < fs - left) hr = E_OUTOFMEMORY;
            }
            av.av_frame_free(&f);
        }
        if (hr >= 0) hr = pump_audio(s, false);
        if (s->next_apts < tin) s->next_apts = tin;
        return hr;
    }
    /* Flush on the worker: the samples not yet given to the sink, and a new encoder (its buffered
     * frames, the resampler and the FIFO are dropped); the timestamps written stay the floor */
#endif
    static void drain_sample_deque(void *p)
    {
        auto *dq = static_cast<std::deque<IMFSample_ *> *>(p);
        if (!dq) return;
        if (!tt_unwind_ending && !dq->empty()) {
            tt::UnwindUndo retry(dq, drain_sample_deque, false, true);
            while (!dq->empty()) {
                IMFSample_ *smp = dq->back();
                dq->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (smp) tt::com_release_safe(smp);
            }
            retry.end();
        }
        delete dq;
    }
    void flush_stream(Stream *s)
    {
        if (auto *drop = new (std::nothrow) std::deque<IMFSample_ *>()) {
            tt::UnwindUndo du(drop, drain_sample_deque, false, true);
            {
                tt::SysvScopedLock l(lock_);
                drop->swap(s->out);
            }
            du.end();
            drain_sample_deque(drop);
        } else {
            for (;;) {
                IMFSample_ *smp = nullptr;
                {
                    tt::SysvScopedLock l(lock_);
                    if (s->out.empty()) break;
                    smp = s->out.back();
                    s->out.pop_back();
                }
                if (smp) tt::com_release_safe(smp);
            }
        }
        if (s->sink && tt_probe_com_iface(s->sink, 13, true)) { tt::AppCall app; s->sink->Flush(); }
#ifdef TT_HAVE_FFMPEG
        tt::SysvScopedLock l(lock_);   /* against PlaceEncodingParameters */
        if (s->mode != Stream::ENCODE || !s->input) return;
        int64_t vpts = s->last_vpts, end = s->next_apts != AV_NOPTS_VALUE ? s->next_apts : s->apts_floor;
        HRESULT hr = configure(s, s->input, s->params);
        s->last_vpts = vpts;
        s->apts_floor = end;
        s->resync = false;
        if (hr < 0 && error_ >= 0) { error_ = hr; wake_throttled_all_locked(); }
#endif
    }
#ifdef TT_HAVE_FFMPEG
    /* converts n input samples (none: the resampler's rest) into the FIFO */
    HRESULT resample(Stream *s, const uint8_t **in, int n)
    {
        AVCodecContext *c = s->enc;
        int max = av.swr_get_out_samples(s->swr, n) + 32;
        AVFrame *tmp = av.av_frame_alloc();
        if (!tmp) return E_OUTOFMEMORY;
        tmp->format = c->sample_fmt; tmp->nb_samples = max;
        av.av_channel_layout_copy(&tmp->ch_layout, &c->ch_layout);
        HRESULT hr = S_OK;
        if (av.av_frame_get_buffer(tmp, 0) < 0) hr = E_OUTOFMEMORY;
        else {
            int got = av.swr_convert(s->swr, tmp->extended_data, max, n ? in : nullptr, n);
            if (got < 0) hr = E_FAIL;
            else if (got && av.av_audio_fifo_write(s->fifo, (void **)tmp->extended_data, got) < got) hr = E_OUTOFMEMORY;
        }
        av.av_frame_free(&tmp);
        return hr;
    }
    /* whole encoder frames from the FIFO (at the end also the last, shorter one) */
    HRESULT pump_audio(Stream *s, bool end)
    {
        AVCodecContext *c = s->enc;
        int fs = c->frame_size > 0 ? c->frame_size : 1024;
        while (av.av_audio_fifo_size(s->fifo) >= fs || (end && av.av_audio_fifo_size(s->fifo) > 0)) {
            int n = av.av_audio_fifo_size(s->fifo);
            if (n > fs) n = fs;
            AVFrame *f = av.av_frame_alloc();
            if (!f) return E_OUTOFMEMORY;
            f->format = c->sample_fmt; f->nb_samples = n; f->sample_rate = c->sample_rate;
            av.av_channel_layout_copy(&f->ch_layout, &c->ch_layout);
            HRESULT hr = S_OK;
            if (av.av_frame_get_buffer(f, 0) < 0) hr = E_OUTOFMEMORY;
            else {
                av.av_audio_fifo_read(s->fifo, (void **)f->extended_data, n);
                f->pts = s->next_apts;
                s->next_apts += n;
                if (av.avcodec_send_frame(c, f) < 0) hr = E_FAIL;
            }
            av.av_frame_free(&f);
            if (hr < 0) return hr;
            if ((hr = drain(s, false)) < 0) return hr;
        }
        return S_OK;
    }
    /* the encoder's packets into the muxer or the stream sink's queue */
    HRESULT drain(Stream *s, bool end)
    {
        AVCodecContext *c = s->enc;
        if (end && av.avcodec_send_frame(c, nullptr) < 0) return E_FAIL;
        AVPacket *pkt = av.av_packet_alloc();
        if (!pkt) return E_OUTOFMEMORY;
        tt::UnwindUndo pkt_undo(pkt, [](void *x) { AVPacket *q = (AVPacket *)x; av.av_packet_free(&q); });
        HRESULT hr = S_OK;
        for (;;) {
            int r = av.avcodec_receive_packet(c, pkt);
            if (r == AVERROR(EAGAIN) || r == AVERROR_EOF) break;
            if (r < 0) { hr = E_FAIL; break; }
            LONGLONG t = av.av_rescale_q(pkt->pts, c->time_base, TB_100NS);
            DWORD bytes = (DWORD)pkt->size;
            if (s->sink) {
                IMFSample_ *out = nullptr;
                hr = tt_av_sample(pkt->data, (size_t)pkt->size, t, av.av_rescale_q(pkt->duration, c->time_base, TB_100NS), &out);
                if (hr < 0 || !out) { hr = hr < 0 ? hr : E_OUTOFMEMORY; break; }
                if (pkt->flags & AV_PKT_FLAG_KEY) out->SetUINT32(MFSampleExtension_CleanPoint, 1);
                if (pkt->dts != AV_NOPTS_VALUE && pkt->dts != pkt->pts)
                    out->SetUINT64(MFSampleExtension_DecodeTimestamp, (UINT64)av.av_rescale_q(pkt->dts, c->time_base, TB_100NS));
                av.av_packet_unref(pkt);
                tt::SysvScopedLock l(lock_);
                if (!tt::try_deque_push_ok(s->out)) {
                    l.unlock();
                    tt::com_release_safe(out);
                    hr = E_OUTOFMEMORY;
                    break;
                }
                s->out.push_back(out);
            } else {
                av.av_packet_rescale_ts(pkt, c->time_base, s->st->time_base);
                pkt->stream_index = s->st->index;
                if (av.av_interleaved_write_frame(fmt_, pkt) < 0) { hr = E_FAIL; break; }
                processed(s, t, bytes);
            }
        }
        pkt_undo.end();
        av.av_packet_free(&pkt);
        if (hr >= 0 && s->sink) hr = deliver(s, end);
        return hr;
    }
#endif
    /* hands queued samples to the stream sink as it requests them; `all`: waits until none is left */
    HRESULT deliver(Stream *s, bool all)
    {
        struct timespec until = {};
        pthread_mutex_lock(&lock_);
        for (;;) {
            while (!quit_ && s->requests && !s->out.empty()) {
                IMFSample_ *smp = s->out.front();
                s->out.pop_front();
                s->requests--;
                pthread_mutex_unlock(&lock_);
                LONGLONG t = 0;
                DWORD n = 0;
                HRESULT hr;
                {
                    tt::CallRefs refs;
                    refs.hold(smp);
                    tt::AppCall app;
                    smp->GetSampleTime(&t);
                    smp->GetTotalLength(&n);
                    hr = s->sink->ProcessSample(smp);
                }
                if (hr < 0) return hr;
                processed(s, t, n);
                pthread_mutex_lock(&lock_);
            }
            /* without requests: wait unless enough is queued to throttle the application anyway */
            if (quit_ || s->out.empty() || (!all && s->out.size() < THROTTLE)) break;
            if (!s->sink || tt_process_only_exiter()) break;
            if (!all) { tt_cond_wait_look(&worker_cond_, &lock_); continue; }
            if (!until.tv_sec) { clock_gettime(CLOCK_MONOTONIC, &until); until.tv_sec += 10; }   /* a sink that stopped requesting */
            int64_t dl_ns = (int64_t)until.tv_sec * 1000000000LL + (int64_t)until.tv_nsec;
            if (!tt_cond_wait_look(&worker_cond_, &lock_, dl_ns)) break;
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    void on_sink_event(DWORD index, MediaEventType type)
    {
        tt::SysvScopedLock l(lock_);
        Stream *s = stream(index);
        if (!s) return;
        if (type == MEStreamSinkRequestSample) { s->requests++; s->stats.dwNumOutstandingSinkSampleRequests = s->requests; }
        else if (type == MEStreamSinkMarker) s->marker_seen = true;
        pthread_cond_signal(&worker_cond_);
    }
    /* DoFinalize on the worker: drain every stream, then the trailer or the sink's end */
    HRESULT finish()
    {
        HRESULT hr = S_OK;
        for (auto *s : streams_) {
            HRESULT r = S_OK;
#ifdef TT_HAVE_FFMPEG
            if (s->mode == Stream::ENCODE) {
                if (!s->video) {
                    if ((r = resample(s, nullptr, 0)) >= 0) r = pump_audio(s, true);
                }
                if (r >= 0) r = drain(s, true);
            } else
#endif
            if (s->sink) r = deliver(s, true);
            if (r < 0 && hr >= 0) hr = r;
        }
#ifdef TT_HAVE_FFMPEG
        if (fmt_) {
            if (av.av_write_trailer(fmt_) < 0 && hr >= 0) hr = E_FAIL;
            if (bs_) { { tt::AppCall app; own_bs_ ? bs_->Close() : bs_->Flush(); } own_bs_ = false; }
            return hr;
        }
#endif
        /* a media sink: end the segment of each stream, wait for the sink to answer, finalize it */
        for (auto *s : streams_) {
            { tt::SysvScopedLock l(lock_); s->marker_seen = false; }
            { tt::AppCall app; s->sink->PlaceMarker(MFSTREAMSINK_MARKER_ENDOFSEGMENT, nullptr, nullptr); }
        }
        pthread_mutex_lock(&lock_);
        struct timespec until;
        clock_gettime(CLOCK_MONOTONIC, &until);
        int64_t dl_ns = (int64_t)(until.tv_sec + 10) * 1000000000LL + (int64_t)until.tv_nsec;
        for (;;) {
            bool all = true;
            for (auto *s : streams_) all = all && s->marker_seen;
            if (all || quit_ || tt_process_only_exiter() || !tt_cond_wait_look(&worker_cond_, &lock_, dl_ns)) break;
        }
        pthread_mutex_unlock(&lock_);
        IMFFinalizableMediaSink_ *fin = nullptr;
        tt::StackGuid sg_fin(IID_IMFFinalizableMediaSink);
        if (!sg_fin) return E_OUTOFMEMORY;
        HRESULT qhr;
        { tt::AppCall app; qhr = sink_->QueryInterface(sg_fin, (void **)&fin); }
        if (qhr >= 0 && fin) {
            tt::CallRefs refs;
            refs.hold(fin, guest_rel_unk);
            if (!tt_probe_com_slots(fin, { 12, 13 })) {
                if (hr >= 0) hr = E_INVALIDARG;
            } else {
                FinalizeWait *wait = new (std::nothrow) FinalizeWait;
                if (!wait) {
                    if (hr >= 0) hr = E_OUTOFMEMORY;
                } else {
                    refs.hold(wait);
                    HRESULT r;
                    { tt::AppCall app; r = fin->BeginFinalize(wait, nullptr); }
                    if (r >= 0) {
                        pthread_mutex_lock(&wait->lock_);
                        while (!wait->result_ && !tt_process_only_exiter()) tt_cond_wait_look(&wait->cond_, &wait->lock_);
                        IMFAsyncResult_ *res = wait->result_;
                        pthread_mutex_unlock(&wait->lock_);
                        if (res) { tt::AppCall app; r = fin->EndFinalize(res); }
                        else r = (HRESULT)0x80004004u /* E_ABORT */;
                    }
                    if (r < 0 && hr >= 0) hr = r;
                }
            }
        }
        if (clock_) clock_->Stop();
        if (wav_sink_mode_ && bs_) { { tt::AppCall app; own_bs_ ? bs_->Close() : bs_->Flush(); } own_bs_ = false; }
        return hr;
    }

    HRESULT check_writing(DWORD index, Stream **s)
    {
        if (state_ != WRITING) return MF_E_INVALIDREQUEST;
        if (!(*s = stream(index))) return MF_E_INVALIDSTREAMNUMBER;
        return S_OK;
    }
    bool enqueue(const Op &op)
    {
        if (!tt::try_deque_push_ok(ops_)) return false;
        ops_.push_back(op);
        pthread_cond_signal(&worker_cond_);
        return true;
    }

    /* ---------------------------------------------------------------- IMFSinkWriter */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (tt_guid_eq(*piid, IID_IMFSinkWriterEncoderConfig))
            return tt::com_publish(out, static_cast<IMFSinkWriterEncoderConfig_ *>(&config_), this);
        return qi(*piid, out, { &IID_IMFSinkWriter, &IID_IMFSinkWriterEx });
    }
    HRESULT WINAPI AddStream(IMFMediaType_ *type, DWORD *index) override
    {
        if (!type) return E_INVALIDARG;
        if (!index || !tt_mem_writable(index, sizeof(*index))) return E_POINTER;
        {
            tt::SysvScopedLock l(lock_);
            if (state_ != INITIAL) return MF_E_INVALIDREQUEST;
        }
        if (!tt_probe_com_iface(type, 33, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        GUID major, sub;
        tt::StackGuid sg_maj(MF_MT_MAJOR_TYPE);
        tt::StackGuid sg_sub(MF_MT_SUBTYPE);
        if (!sg_maj || !sg_sub) return E_OUTOFMEMORY;
        HRESULT mhr, shr = E_FAIL;
        { tt::AppCall app; mhr = type->GetGUID(sg_maj, &major); if (mhr >= 0) shr = type->GetGUID(sg_sub, &sub); }
        if (mhr < 0 || shr < 0) return MF_E_INVALIDMEDIATYPE;
        bool video = tt_guid_eq(major, MFMediaType_Video);
        if (!video && !tt_guid_eq(major, MFMediaType_Audio)) return MF_E_INVALIDMEDIATYPE;
        UINT32 bps = get_u32(type, MF_MT_AUDIO_BITS_PER_SAMPLE, 0);
        IMFMediaType_ *target = nullptr;
        HRESULT thr = tt_mf_create_media_type(&target);
        if (thr < 0 || !target) return thr < 0 ? thr : E_OUTOFMEMORY;
        refs.hold(target);
        { tt::AppCall app; type->CopyAllItems(target); }
        DWORD stream_id = 0;
        bool need_wav_sink = false;
        {
            tt::SysvScopedLock l(lock_);
            if (state_ != INITIAL) return MF_E_INVALIDREQUEST;
            if (wav_sink_mode_) {
                if (video) return MF_E_INVALIDMEDIATYPE;
                if (sink_ || !streams_.empty()) return MF_E_STREAMSINKS_FIXED;
                need_wav_sink = true;
            } else if (sink_) {
                stream_id = next_stream_id_++;
            }
#ifdef TT_HAVE_FFMPEG
            else if (tt_av_codec_of(major, sub) == AV_CODEC_ID_NONE && pcm_codec(sub, bps) == AV_CODEC_ID_NONE) {
                return MF_E_INVALIDMEDIATYPE;   /* nothing a container can hold */
            }
#else
            else {
                (void)bps;
                return MF_E_TOPO_CODEC_NOT_FOUND;
            }
#endif
        }
        IMFMediaSink_ *wav_ms = nullptr;
        IMFStreamSink_ *ss = nullptr;
        if (need_wav_sink) {
            typedef HRESULT (WINAPI *wave_sink_t)(IMFByteStream_ *, IMFMediaType_ *, IMFMediaSink_ **);
            auto create_wav = (wave_sink_t)MFWRITER_CACHED_BUILTIN("mfsrcsnk", "MFCreateWAVEMediaSink");
            if (!create_wav) return MF_E_TOPO_CODEC_NOT_FOUND;
            HRESULT hr = create_wav(bs_, target, &wav_ms);
            if (hr < 0 || !wav_ms) return hr < 0 ? hr : E_FAIL;
            refs.hold(wav_ms, [](void *p) { tt::com_release_safe(static_cast<IMFMediaSink_ *>(p)); });
            { tt::AppCall app; hr = wav_ms->GetStreamSinkByIndex(0, &ss); }
            if (hr < 0 || !ss) return hr < 0 ? hr : E_FAIL;
            refs.hold(ss, [](void *p) { tt::com_release_safe(static_cast<IMFStreamSink_ *>(p)); });
            if (!tt_probe_com_iface(ss, 13, true)) return E_INVALIDARG;
        } else if (sink_) {   /* sink_ is immutable for Writer's lifetime */
            HRESULT hr;
            { tt::AppCall app; hr = sink_->AddStreamSink(stream_id, target, &ss); }
            if (hr < 0) return hr;
            if (ss) refs.hold(ss, [](void *p) { tt::com_release_safe(static_cast<IMFStreamSink_ *>(p)); });
            if (!ss || !tt_probe_com_iface(ss, 13, true)) return E_INVALIDARG;
        }
        constexpr size_t st_probe = sizeof(Stream) + ((sizeof(IMFSample_ *) > 512u ? sizeof(IMFSample_ *) : 512u) + 16u * sizeof(void *));
        Stream *s = tt::try_alloc_probe(st_probe) ? new (std::nothrow) Stream : nullptr;
        if (!s) return E_OUTOFMEMORY;
        s->video = video;
        s->sink = ss;
        s->target = target;
        DWORD idx = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (state_ != INITIAL || (need_wav_sink && (sink_ || !streams_.empty()))) {
                l.unlock();
                delete s;
                return (need_wav_sink && state_ == INITIAL) ? MF_E_STREAMSINKS_FIXED : MF_E_INVALIDREQUEST;
            }
            if (!tt::try_vec_grow(streams_, streams_.size() + 1)) {
                l.unlock();
                delete s;
                return E_OUTOFMEMORY;
            }
            if (need_wav_sink) {
                sink_ = wav_ms;
                refs.give(wav_ms);
            }
            idx = (DWORD)streams_.size();
            streams_.push_back(s);
            refs.give(target);
            if (ss) refs.give(ss);
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(index), idx) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetInputMediaType(DWORD index, IMFMediaType_ *type, IMFAttributes_ *params) override
    {
        if (!type || !tt_probe_com_iface(type, 33, true)) return E_INVALIDARG;
        if (params && !tt_probe_com_iface(params, 33, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IMFAttributes_ *cloned_params = nullptr;
        if (params) {
            if (tt_mf_create_attributes(&cloned_params) < 0 || !cloned_params) return E_OUTOFMEMORY;
            refs.hold(cloned_params);
            tt::AppCall app;
            params->CopyAllItems(cloned_params);
        }
        IMFMediaType_ *old = nullptr;
        IMFAttributes_ *old_params = nullptr;
        std::vector<Stream::MftEntry> old_mfts;
        bool params_taken = false;
        Stream::Mode new_mode = Stream::NONE;
        bool is_video = false, need_vp = false;
        IMFMediaType_ *new_in = nullptr, *snap_in = nullptr, *snap_target = nullptr;
        if (tt_mf_create_media_type(&new_in) < 0 || !new_in) return E_OUTOFMEMORY;
        refs.hold(new_in);
        { tt::AppCall app; type->CopyAllItems(new_in); }
        if (cloned_params) refs.give(cloned_params);
        refs.give(new_in);
        tt_mf_create_media_type(&snap_in);
        if (snap_in) new_in->CopyAllItems(snap_in);
        tt_mf_create_media_type(&snap_target);
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            Stream *s = stream(index);
            if (!s) hr = MF_E_INVALIDSTREAMNUMBER;
            else if (state_ != INITIAL) hr = MF_E_INVALIDREQUEST;
            else {
                hr = configure(s, new_in, cloned_params, &old_params);
                if (cloned_params && s->params == cloned_params) params_taken = true;
                if (hr < 0) {
                    s->close_codec();
                    old_mfts.swap(s->mfts);
                } else {
                    old = s->input;
                    s->input = new_in;
                    new_in = nullptr;
                    old_mfts.swap(s->mfts);
                    new_mode = s->mode;
                    is_video = s->video;
#ifdef TT_HAVE_FFMPEG
                    if (new_mode == Stream::ENCODE && is_video) {
                        bool yuv = s->in_pix == AV_PIX_FMT_NV12 || s->in_pix == AV_PIX_FMT_YUV420P || s->in_pix == AV_PIX_FMT_YUYV422;
                        need_vp = !yuv;
                    }
#endif
                    if (s->target && snap_target) s->target->CopyAllItems(snap_target);
                }
            }
        }
        if (hr >= 0 && (new_mode == Stream::CONVERT || new_mode == Stream::ENCODE)) {
            std::vector<Stream::MftEntry> built;
            size_t want_mfts = (new_mode == Stream::CONVERT) ? 1u : (need_vp ? 2u : 1u);
            if (tt::try_vec_grow(built, want_mfts)) {
                if (new_mode == Stream::CONVERT) {
                    IMFTransform_ *m = nullptr;
                    const GUID &clsid = is_video ? CLSID_VideoProcessorMFT : CLSID_CResamplerMediaObject;
                    const GUID &cat = is_video ? MFT_CATEGORY_VIDEO_PROCESSOR : MFT_CATEGORY_AUDIO_EFFECT;
                    if (tt_com_create(clsid, IID_IMFTransform, (void **)&m) >= 0 && m) {
                        auto *b = new (std::nothrow) MftBox(m);
                        if (b) built.push_back({ cat, b }); else m->Release();
                    }
                } else {
                    if (need_vp) {
                        IMFTransform_ *vp = nullptr;
                        if (tt_com_create(CLSID_VideoProcessorMFT, IID_IMFTransform, (void **)&vp) >= 0 && vp) {
                            auto *b = new (std::nothrow) MftBox(vp);
                            if (b) built.push_back({ MFT_CATEGORY_VIDEO_PROCESSOR, b }); else vp->Release();
                        }
                    }
                    auto *enc = new (std::nothrow) SinkEncoderMft(snap_in, snap_target);
                    if (enc) {
                        auto *b = new (std::nothrow) MftBox(enc);
                        if (b) built.push_back({ is_video ? MFT_CATEGORY_VIDEO_ENCODER : MFT_CATEGORY_AUDIO_ENCODER, b });
                        else enc->Release();
                    }
                }
            }
            {
                tt::SysvScopedLock l(lock_);
                Stream *s = stream(index);
                if (s && state_ == INITIAL) {
                    s->mfts.swap(built);
                }
            }
            for (auto &e : built) if (e.box) e.box->drop();
        }
        for (auto &e : old_mfts) if (e.box) e.box->drop();
        if (new_in) new_in->Release();
        if (snap_in) snap_in->Release();
        if (snap_target) snap_target->Release();
        if (cloned_params && !params_taken) cloned_params->Release();
        if (old_params) old_params->Release();
        if (old) old->Release();
        return hr;
    }
    HRESULT WINAPI BeginWriting() override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        {
            tt::SysvScopedLock l(lock_);
            if (streams_.empty() || state_ != INITIAL) return MF_E_INVALIDREQUEST;
            for (auto *s : streams_) if (s->mode == Stream::NONE && !s->target) return MF_E_INVALIDMEDIATYPE;
            state_ = STARTING;
        }
        HRESULT hr = begin();
        tt::SysvScopedLock l(lock_);
        if (hr < 0) {
            state_ = FAILED;   /* the muxer's streams or the sink subscriptions are half set up: no retry */
            return hr;
        }
        ref();   /* worker_thunk's internal ref until thread exit */
        if (!tt_mf_thread(worker_thunk, this)) {
            unref();
            state_ = FAILED;
            return E_OUTOFMEMORY;
        }
        worker_ = true;
        state_ = WRITING;
        return S_OK;
    }
    HRESULT begin()
    {
        HRESULT hr = S_OK;
        for (auto *s : streams_)
            if (s->mode == Stream::NONE) s->mode = Stream::PASS;   /* no input type: the samples are already in the target type */
#ifdef TT_HAVE_FFMPEG
        if (fmt_) {
            for (auto *s : streams_) {
                s->st = av.avformat_new_stream(fmt_, nullptr);
                if (!s->st) return E_OUTOFMEMORY;
                if (s->mode == Stream::ENCODE) {
                    av.avcodec_parameters_from_context(s->st->codecpar, s->enc);
                    s->st->time_base = s->enc->time_base;
                    if (s->video) s->st->avg_frame_rate = s->fps;
                } else if ((hr = pass_stream(s, s->st)) < 0) return hr;
            }
            if (av.avformat_write_header(fmt_, nullptr) < 0) return MF_E_INVALIDMEDIATYPE;   /* a codec the container does not hold */
        } else
#endif
        {
            /* the writer's clock on the sink's own time source, or the system's */
            typedef HRESULT (WINAPI *clock_t_)(IMFPresentationClock_ **);
            typedef HRESULT (WINAPI *source_t)(IMFPresentationTimeSource_ **);
            clock_t_ create_clock = (clock_t_)MFWRITER_CACHED_BUILTIN("mf", "MFCreatePresentationClock");
            source_t create_source = (source_t)MFWRITER_CACHED_BUILTIN("mfplat", "MFCreateSystemTimeSource");
            IMFPresentationTimeSource_ *ts = nullptr;
            if (!create_clock || (hr = create_clock(&clock_)) < 0) return hr < 0 ? hr : E_FAIL;
            tt::StackGuid sg_ts(IID_IMFPresentationTimeSource);
            if (!sg_ts) return E_OUTOFMEMORY;
            HRESULT qhr;
            { tt::AppCall app; qhr = sink_->QueryInterface(sg_ts, (void **)&ts); }
            if (qhr < 0) ts = nullptr;
            if (!ts && create_source && create_source(&ts) < 0) ts = nullptr;
            if (ts) { clock_->SetTimeSource(ts); tt::com_release_safe(ts); }
            { tt::AppCall app; hr = sink_->SetPresentationClock(clock_); }
            if (hr < 0) return hr;
            for (DWORD i = 0; i < streams_.size(); i++) {
                tt::CallRefs srefs;
                Stream *s = streams_[i];
                IMFMediaTypeHandler_ *h = nullptr;
                HRESULT hhr = E_FAIL;
                if (s->target) { tt::AppCall app; hhr = s->sink->GetMediaTypeHandler(&h); }
                if (s->target && hhr >= 0 && h) {
                    srefs.hold(h, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
                    if (tt_probe_com_iface(h, 8, true)) { tt::AppCall app; h->SetCurrentMediaType(s->target); }
                    srefs.undo(h);
                }
                s->events = new (std::nothrow) SinkEvents(this, s->sink, i);
                if (!s->events) return E_OUTOFMEMORY;
                s->events->AddRef();   /* one for the pending request, one for the writer */
                srefs.hold(s->events);
                HRESULT bhr;
                { tt::AppCall app; bhr = s->sink->BeginGetEvent(s->events, nullptr); }
                if (bhr >= 0) srefs.give(s->events);
            }
            if ((hr = clock_->Start(0)) < 0) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI WriteSample(DWORD index, IMFSample_ *sample) override
    {
        if (!sample || !tt_probe_com_iface(sample, 46, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        { tt::AppCall app; sample->AddRef(); }
        refs.hold(sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
        LONGLONG t = 0;
        DWORD len = 0, n = 0;
        HRESULT hr_meta;
        {
            tt::AppCall app;
            hr_meta = sample->GetSampleTime(&t);
            if (hr_meta >= 0) {
                sample->GetBufferCount(&n);
                sample->GetTotalLength(&len);
                if (!n || !len) hr_meta = E_INVALIDARG;
            }
        }
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            Stream *s;
            hr = check_writing(index, &s);
            if (hr >= 0 && error_ < 0) hr = error_;
            if (hr >= 0) hr = hr_meta;
            if (hr >= 0) {
                s->stats.llLastTimestampReceived = t;
                s->stats.qwNumSamplesReceived++;
                /* never on the worker (WriteSample from OnMarker): it would wait for itself */
                if (throttle_ && !on_worker() && s->queued >= THROTTLE && state_ == WRITING && error_ >= 0 && !quit_ && !exited_ && !tt_process_only_exiter()) {
                    s->throttled++;
                    while (throttle_ && s->queued >= THROTTLE && state_ == WRITING && error_ >= 0 && !quit_ && !exited_ && !tt_process_only_exiter())
                        tt_cond_wait_look(&s->throttle_cond, &lock_);
                    s->throttled--;
                }
                if (state_ != WRITING || quit_ || exited_) hr = error_ < 0 ? error_ : MF_E_INVALIDREQUEST;
                else if (error_ < 0) hr = error_;
                else if (!enqueue(Op{ OP_SAMPLE, index, sample, t, nullptr, len })) hr = E_OUTOFMEMORY;
                else {
                    s->queued++;
                    s->stats.dwByteCountQueued += len;
                    refs.give(sample);
                }
            }
        }
        return hr;
    }
    HRESULT WINAPI SendStreamTick(DWORD index, LONGLONG time) override
    {
        tt::SysvScopedLock l(lock_);
        Stream *s;
        HRESULT hr = check_writing(index, &s);
        if (hr < 0) return hr;
        if (!enqueue(Op{ OP_TICK, index, nullptr, time, nullptr })) return E_OUTOFMEMORY;
        s->stats.llLastStreamTickReceived = time;
        s->stats.qwNumStreamTicksReceived++;
        return S_OK;
    }
    HRESULT WINAPI PlaceMarker(DWORD index, void *context) override
    {
        tt::SysvScopedLock l(lock_);
        if (!callback_) return MF_E_INVALIDREQUEST;   /* the marker is answered through the callback */
        Stream *s;
        HRESULT hr = check_writing(index, &s);
        if (hr < 0) return hr;
        if (!enqueue(Op{ OP_MARKER, index, nullptr, 0, context })) return E_OUTOFMEMORY;
        return S_OK;
    }
    HRESULT WINAPI NotifyEndOfSegment(DWORD index) override
    {
        tt::SysvScopedLock l(lock_);
        if (state_ != WRITING) return MF_E_INVALIDREQUEST;
        if (index == ALL_STREAMS) {
            if (!streams_.empty()) {
                if (!tt::try_deque_push_n_ok(ops_, streams_.size())) return E_OUTOFMEMORY;
                for (DWORD i = 0; i < streams_.size(); i++) ops_.push_back(Op{ OP_ENDSEG, i, nullptr, 0, nullptr });
                pthread_cond_signal(&worker_cond_);
            }
            return S_OK;
        }
        if (!stream(index)) return MF_E_INVALIDSTREAMNUMBER;
        if (!enqueue(Op{ OP_ENDSEG, index, nullptr, 0, nullptr })) return E_OUTOFMEMORY;
        return S_OK;
    }
    /* drops the samples still queued, then (on the worker) what the encoders and sinks hold */
    HRESULT WINAPI Flush(DWORD index) override
    {
        auto *drop = new (std::nothrow) std::vector<IMFSample_ *>();
        tt::UnwindUndo drop_undo((void *)drop, unwind_drop_samples);
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (state_ != WRITING) hr = MF_E_INVALIDREQUEST;
            else if (index != ALL_STREAMS && !stream(index)) hr = MF_E_INVALIDSTREAMNUMBER;
            else {
                size_t n_smp = 0;
                for (const auto &op : ops_)
                    if (op.kind == OP_SAMPLE && (index == ALL_STREAMS || op.stream == index)) n_smp++;
                if ((n_smp && (!drop || !tt::try_vec_grow(*drop, drop->size() + n_smp))) ||
                    !tt::try_deque_push_ok(ops_)) {
                    hr = E_OUTOFMEMORY;
                } else {
                    for (auto it = ops_.begin(); it != ops_.end();) {
                        if (it->kind == OP_SAMPLE && (index == ALL_STREAMS || it->stream == index)) {
                            Stream *s = stream(it->stream);
                            s->queued--;
                            s->stats.dwByteCountQueued -= it->len < s->stats.dwByteCountQueued ? it->len : s->stats.dwByteCountQueued;
                            drop->push_back(it->sample);
                            it = ops_.erase(it);
                        } else ++it;
                    }
                    if (drop && !drop->empty()) wake_throttled_all_locked();
                    ops_.push_back(Op{ OP_FLUSH, index, nullptr, 0, nullptr });   /* after the sample the worker may be on */
                    pthread_cond_signal(&worker_cond_);
                }
            }
        }
        drop_undo.end();
        unwind_drop_samples(drop);
        return hr;
    }
    HRESULT WINAPI DoFinalize() override
    {
        pthread_mutex_lock(&lock_);
        if (state_ != WRITING || quit_ || exited_) {
            HRESULT hr = (error_ < 0 && (quit_ || exited_)) ? error_ : MF_E_INVALIDREQUEST;
            pthread_mutex_unlock(&lock_);
            return hr;
        }
        if (!enqueue(Op{ OP_FINALIZE, 0, nullptr, 0, nullptr })) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY;
        }
        state_ = FINALIZING;
        wake_throttled_all_locked();
        if (callback_) { pthread_mutex_unlock(&lock_); return S_OK; }   /* OnFinalize tells the result */
        while (state_ != FINALIZED && !exited_ && !quit_ && !tt_process_only_exiter())
            tt_cond_wait_look(&cond_, &lock_);
        HRESULT hr = (state_ == FINALIZED) ? final_hr_ : (error_ < 0 ? error_ : (HRESULT)0x80004004u /* E_ABORT */);
        pthread_mutex_unlock(&lock_);
        return hr;
    }
    HRESULT WINAPI GetServiceForStream(DWORD index, const GUID &service, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *ps = tt_refiid_ptr(service);
        const GUID *pi = tt_refiid_ptr(iid);
        if (!ps || !tt_mem_readable(ps, sizeof(GUID)) || !pi || !tt_mem_readable(pi, sizeof(GUID))) return E_POINTER;
        GUID svc = *ps, giid = *pi;
        asm volatile("" : "+m"(svc), "+m"(giid));
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        IMFMediaSink_ *sk = nullptr;
        bool use_file_sink = false;
        if (index == MEDIASINK) {
            {
                tt::SysvScopedLock l(lock_);
                sk = sink_;
                if (!sk) {
#ifdef TT_HAVE_FFMPEG
                    if (fmt_ && state_ >= WRITING && tt_guid_eq(svc, GUID_NULL_)) use_file_sink = true;
                    else
#endif
                    return MF_E_UNSUPPORTED_SERVICE;
                }
            }
            if (sk) {
                if (!tt::com_addref_safe(sk)) return E_INVALIDARG;
                self_refs.hold(sk, [](void *p) { tt::com_release_safe(static_cast<IMFMediaSink_ *>(p)); });
            }
        } else {
            MftBox *box = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                Stream *s = stream(index);
                if (!s) return MF_E_INVALIDSTREAMNUMBER;
                if (tt_guid_eq(svc, GUID_NULL_) && !s->mfts.empty()) {
                    box = s->mfts.back().box;
                    if (box) box->grab();
                }
            }
            if (box) {
                self_refs.hold(box, [](void *p) { static_cast<MftBox *>(p)->drop(); });
                HRESULT hr = MF_E_UNSUPPORTED_SERVICE;
                void *res = nullptr;
                if (box->p && tt_probe_com_slots(box->p, { 0 }, true)) {
                    tt::AppCall app;
                    hr = box->p->QueryInterface(giid, &res);
                }
                if (hr >= 0 && res) {
                    HRESULT phr = tt::com_publish_guest_owned(out, static_cast<tt::IUnknown *>(res));
                    if (phr < 0) return phr;
                }
                return hr;
            }
            return MF_E_UNSUPPORTED_SERVICE;
        }
        if (use_file_sink) return file_sink_.QueryInterface(giid, out);
        if (!tt_probe_com_slots(sk, { 0 }, true)) return E_INVALIDARG;
        HRESULT hr = MF_E_UNSUPPORTED_SERVICE;
        void *res = nullptr;
        if (tt_guid_eq(svc, GUID_NULL_)) {
            tt::AppCall app;
            hr = sk->QueryInterface(giid, &res);
        } else {
            IMFGetService_ *gs = nullptr;
            tt::StackGuid sg_gs(IID_IMFGetService);
            if (!sg_gs) return E_OUTOFMEMORY;
            { tt::AppCall app; hr = sk->QueryInterface(sg_gs, (void **)&gs); }
            if (hr >= 0 && gs) {
                self_refs.hold(gs, [](void *p) { tt::com_release_safe(static_cast<IMFGetService_ *>(p)); });
                if (!tt_probe_com_slots(gs, { 3 }, true)) return E_INVALIDARG;
                tt::AppCall app;
                hr = gs->GetService(svc, giid, &res);
            }
        }
        if (hr >= 0 && res) {
            HRESULT phr = tt::com_publish_guest_owned(out, static_cast<tt::IUnknown *>(res));
            if (phr < 0) return phr;
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetStatistics(DWORD index, MF_SINK_WRITER_STATISTICS_ *stats) override
    {
        if (!stats || !tt_mem_writable(stats, sizeof(*stats))) return E_POINTER;
        DWORD cb = 0;
        if (!tt_peek_u32(&stats->cb, &cb)) return E_POINTER;
        if (cb != sizeof *stats) return E_INVALIDARG;
        MF_SINK_WRITER_STATISTICS_ out = {};
        {
            tt::ScopedLock l(lock_);
            if (index == ALL_STREAMS) {
                for (auto *s : streams_) {
                    const auto &x = s->stats;
                    out.qwNumSamplesReceived += x.qwNumSamplesReceived; out.qwNumSamplesEncoded += x.qwNumSamplesEncoded;
                    out.qwNumSamplesProcessed += x.qwNumSamplesProcessed; out.qwNumStreamTicksReceived += x.qwNumStreamTicksReceived;
                    out.dwByteCountQueued += x.dwByteCountQueued; out.qwByteCountProcessed += x.qwByteCountProcessed;
                    out.dwNumOutstandingSinkSampleRequests += x.dwNumOutstandingSinkSampleRequests;
                }
                out.cb = sizeof out;
            } else {
                Stream *s = stream(index);
                if (!s) return MF_E_INVALIDSTREAMNUMBER;
                out = s->stats;
                out.cb = sizeof out;
                out.dwNumOutstandingSinkSampleRequests = s->requests;
            }
        }
        return tt_poke_copy(stats, &out, sizeof(out)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTransformForStream(DWORD index, DWORD tindex, GUID *category, IMFTransform_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (category && !tt_mem_writable(category, sizeof(*category))) return E_POINTER;
        if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        if (category && !tt_poke_zero(category, sizeof(*category))) return E_POINTER;
        MftBox *box = nullptr;
        GUID cat = {};
        {
            tt::SysvScopedLock l(lock_);
            Stream *s = stream(index);
            if (!s) return MF_E_INVALIDSTREAMNUMBER;
            if (tindex >= s->mfts.size()) return MF_E_INVALIDINDEX;
            cat = s->mfts[tindex].cat;
            box = s->mfts[tindex].box;
            if (box) box->grab();
        }
        if (!box || !box->p) { if (box) box->drop(); return MF_E_INVALIDINDEX; }
        IMFTransform_ *mft = box->p;
        tt::CallRefs refs;
        refs.hold(box, [](void *p) { static_cast<MftBox *>(p)->drop(); });
        if (!tt::com_addref_safe(mft)) return E_FAIL;
        refs.hold(mft, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
        refs.undo(box);
        if (category && !tt_poke_copy(category, &cat, sizeof(cat))) return E_POINTER;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), mft)) {
            if (category) (void)tt_poke_zero(category, sizeof(*category));
            return E_POINTER;
        }
        refs.give(mft);
        return S_OK;
    }

    /* IMFSinkWriterEncoderConfig */
    HRESULT set_target(DWORD index, IMFMediaType_ *type, IMFAttributes_ *params)
    {
        if (!type || !tt_probe_com_iface(type, 33, true)) return E_INVALIDARG;
        if (params && !tt_probe_com_iface(params, 33, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        IMFMediaType_ *cloned = nullptr;
        HRESULT hr = tt_mf_create_media_type(&cloned);
        if (hr < 0 || !cloned) return hr < 0 ? hr : E_OUTOFMEMORY;
        refs.hold(cloned);
        { tt::AppCall app; type->CopyAllItems(cloned); }
        IMFAttributes_ *cloned_params = nullptr;
        if (params) {
            if (tt_mf_create_attributes(&cloned_params) < 0 || !cloned_params) return E_OUTOFMEMORY;
            refs.hold(cloned_params);
            tt::AppCall app;
            params->CopyAllItems(cloned_params);
        }
        refs.give(cloned);
        if (cloned_params) refs.give(cloned_params);
        IMFMediaType_ *drop_type = cloned;
        IMFAttributes_ *drop_params = cloned_params;
        {
            tt::SysvScopedLock l(lock_);
            Stream *s = stream(index);
            if (!s) hr = MF_E_INVALIDSTREAMNUMBER;
            else if (state_ != INITIAL) hr = MF_E_INVALIDREQUEST;
            else {
                GUID a, b;
                if (cloned->GetGUID(MF_MT_MAJOR_TYPE, &a) < 0 || !s->target || s->target->GetGUID(MF_MT_MAJOR_TYPE, &b) < 0 || !tt_guid_eq(a, b)) {
                    hr = MF_E_INVALIDMEDIATYPE;
                } else {
                    IMFMediaType_ *old = s->target;
                    IMFAttributes_ *old_params = s->params;
                    IMFAttributes_ *use_params = cloned_params ? cloned_params : old_params;
                    IMFAttributes_ *replaced_params = nullptr;
                    s->target = cloned;
                    hr = s->input ? configure(s, s->input, use_params, &replaced_params) : S_OK;
                    if (hr < 0) {
                        /* back to the old type with the old parameters */
                        s->target = old;
                        s->params = old_params;
                        if (s->input) configure(s, s->input, old_params);
                        drop_type = cloned;
                        drop_params = cloned_params;
                    } else {
                        drop_type = old;
                        if (cloned_params) {
                            if (!s->input) { replaced_params = old_params; s->params = cloned_params; }
                            drop_params = replaced_params;
                        } else {
                            drop_params = nullptr;
                        }
                    }
                }
            }
        }
        if (drop_type) drop_type->Release();
        if (drop_params) drop_params->Release();
        return hr;
    }
    HRESULT place_params(DWORD index, IMFAttributes_ *params)
    {
        if (!params || !tt_probe_com_iface(params, 33, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        IMFAttributes_ *cloned_params = nullptr;
        if (tt_mf_create_attributes(&cloned_params) < 0 || !cloned_params) return E_OUTOFMEMORY;
        refs.hold(cloned_params);
        { tt::AppCall app; params->CopyAllItems(cloned_params); }
        refs.give(cloned_params);
        IMFAttributes_ *drop_params = cloned_params;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            Stream *s = stream(index);
            if (!s) {
                hr = MF_E_INVALIDSTREAMNUMBER;
            } else if (state_ == INITIAL && s->input) {
                IMFAttributes_ *replaced = nullptr;
                hr = configure(s, s->input, cloned_params, &replaced);
                drop_params = (s->params == cloned_params) ? replaced : cloned_params;
            } else {
                drop_params = s->params;
                s->params = cloned_params;   /* FFmpeg's encoders take no parameter changes mid-stream */
            }
        }
        if (drop_params) drop_params->Release();
        return hr;
    }
};

HRESULT WINAPI EncoderConfig::QueryInterface(const GUID &iid, void **out) { return w->QueryInterface(iid, out); }
ULONG WINAPI EncoderConfig::AddRef() { return w->AddRef(); }
ULONG WINAPI TT_NOSP EncoderConfig::Release() { return w->Release(); }
HRESULT WINAPI EncoderConfig::SetTargetMediaType(DWORD index, IMFMediaType_ *type, IMFAttributes_ *params) { return w->set_target(index, type, params); }
HRESULT WINAPI EncoderConfig::PlaceEncodingParameters(DWORD index, IMFAttributes_ *params) { return w->place_params(index, params); }

HRESULT WINAPI SinkEvents::Invoke(IMFAsyncResult_ *r)
{
    IMFMediaEvent_ *ev = nullptr;
    HRESULT ehr = E_POINTER;
    if (tt_probe_com_slots(sink_, { 5 }, true)) {
        tt::AppCall app;
        ehr = sink_->EndGetEvent(r, &ev);
    }
    if (ehr < 0 || !ev) { Release(); return S_OK; }
    MediaEventType type = 0;
    {
        tt::CallRefs ev_refs;
        ev_refs.hold(ev, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
        if (tt_probe_com_iface(ev, 34, true)) { tt::AppCall app; ev->GetType(&type); }
    }
    bool alive;
    {
        tt::SysvScopedLock l(lock_);
        alive = w_ != nullptr;
        if (alive) w_->on_sink_event(index_, type);
    }
    HRESULT bhr = E_FAIL;
    if (alive && tt_probe_com_slots(sink_, { 4 }, true)) {
        tt::AppCall app;
        bhr = sink_->BeginGetEvent(this, nullptr);
    }
    if (!alive || bhr < 0) Release();   /* the pending request's reference */
    return S_OK;
}
HRESULT WINAPI FileMediaSink::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (tt_guid_eq(*piid, IID_IUnknown) || tt_guid_eq(*piid, IID_IMFMediaSink))
        return tt::com_publish(out, static_cast<IMFMediaSink_ *>(this), w);
    return E_NOINTERFACE;
}
ULONG WINAPI FileMediaSink::AddRef() { return w->AddRef(); }
ULONG WINAPI TT_NOSP FileMediaSink::Release() { return w->Release(); }
HRESULT WINAPI FileMediaSink::GetStreamSinkCount(DWORD *n)
{
    if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
    DWORD cnt = 0;
    { tt::ScopedLock l(w->lock_); cnt = (DWORD)w->streams_.size(); }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), cnt) ? S_OK : E_POINTER;
}
namespace {
class FileStreamSink final : public tt::Com<FileStreamSink, IMFStreamSink_> {
    class TypeHandler final : public IMFMediaTypeHandler_ {
        FileStreamSink *s_;
    public:
        explicit TypeHandler(FileStreamSink *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return s_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI IsMediaTypeSupported(IMFMediaType_ *t, IMFMediaType_ **closest) override
        {
            if (closest && !tt::com_clear(closest)) return E_POINTER;
            if (!t) return E_POINTER;
            if (!tt_probe_com_iface(t, 34, true)) return E_INVALIDARG;
            IMFMediaType_ *cur = nullptr;
            HRESULT hr = GetCurrentMediaType(&cur);
            if (hr < 0 || !cur) return MF_E_INVALIDMEDIATYPE;
            GUID m1{}, m2{};
            HRESULT hr2 = E_FAIL;
            if (cur->GetMajorType(&m1) >= 0) { tt::AppCall app; hr2 = t->GetMajorType(&m2); }
            bool ok = hr2 >= 0 && tt_guid_eq(m1, m2);
            cur->Release();
            return ok ? S_OK : MF_E_INVALIDMEDIATYPE;
        }
        HRESULT WINAPI GetMediaTypeCount(DWORD *n) override
        {
            if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
            IMFMediaType_ *cur = nullptr;
            bool has = GetCurrentMediaType(&cur) >= 0 && cur;
            if (cur) cur->Release();
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), has ? 1u : 0u) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetMediaTypeByIndex(DWORD i, IMFMediaType_ **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            if (i != 0) return MF_E_NO_MORE_TYPES;
            HRESULT hr = GetCurrentMediaType(out);
            return hr >= 0 ? S_OK : MF_E_NO_MORE_TYPES;
        }
        HRESULT WINAPI SetCurrentMediaType(IMFMediaType_ *t) override
        {
            if (!t) return E_POINTER;
            if (!tt_probe_com_iface(t, 34, true)) return E_INVALIDARG;
            return s_->w_->set_target(s_->index_, t, nullptr);
        }
        HRESULT WINAPI GetCurrentMediaType(IMFMediaType_ **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            IMFMediaType_ *copy = nullptr;
            HRESULT hr = tt_mf_create_media_type(&copy);
            if (hr < 0 || !copy) return hr < 0 ? hr : E_OUTOFMEMORY;
            {
                tt::SysvScopedLock l(s_->w_->lock_);
                if (s_->index_ >= s_->w_->streams_.size()) {
                    hr = MF_E_INVALIDSTREAMNUMBER;
                } else {
                    Stream *st = s_->w_->streams_[s_->index_];
                    IMFMediaType_ *src = st->target ? st->target : st->input;
                    if (!src) hr = MF_E_NOT_INITIALIZED;
                    else hr = src->CopyAllItems(copy);
                }
            }
            if (hr < 0) { copy->Release(); return hr; }
            return tt::com_publish_owned(out, copy);
        }
        HRESULT WINAPI GetMajorType(GUID *major) override
        {
            if (!major || !tt_mem_writable(major, sizeof(*major))) return E_POINTER;
            IMFMediaType_ *cur = nullptr;
            HRESULT hr = GetCurrentMediaType(&cur);
            if (hr < 0 || !cur) return hr < 0 ? hr : MF_E_NOT_INITIALIZED;
            GUID g{};
            hr = cur->GetMajorType(&g);
            cur->Release();
            if (hr < 0) return hr;
            return tt_poke_copy(major, &g, sizeof(g)) ? S_OK : E_POINTER;
        }
    } handler_{ this };
public:
    Writer *w_;
    DWORD index_;
    IMFMediaEventQueue_ *eq_ = nullptr;
    FileStreamSink(Writer *w, DWORD idx) : w_(w), index_(idx)
    {
        w_->AddRef();
        tt_mf_create_event_queue(&eq_);
    }
    ~FileStreamSink()
    {
        if (eq_) { eq_->Shutdown(); eq_->Release(); }
        w_->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        if (tt_guid_eq(*p, IID_IMFMediaTypeHandler))
            return tt::com_publish(out, static_cast<IMFMediaTypeHandler_ *>(&handler_), this);
        return qi(*p, out, { &IID_IMFMediaEventGenerator, &IID_IMFStreamSink });
    }
    HRESULT WINAPI GetEvent(DWORD f, IMFMediaEvent_ **ev) override { return eq_ ? eq_->GetEvent(f, ev) : MF_E_SHUTDOWN; }
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *st) override { return eq_ ? eq_->BeginGetEvent(cb, st) : MF_E_SHUTDOWN; }
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *r, IMFMediaEvent_ **ev) override { return eq_ ? eq_->EndGetEvent(r, ev) : MF_E_SHUTDOWN; }
    HRESULT WINAPI QueueEvent(MediaEventType t, const GUID &ext, HRESULT hr, const PROPVARIANT *v) override { return eq_ ? eq_->QueueEventParamVar(t, ext, hr, v) : MF_E_SHUTDOWN; }
    HRESULT WINAPI GetMediaSink(IMFMediaSink_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return w_->file_sink_.QueryInterface(IID_IMFMediaSink, (void **)out);
    }
    HRESULT WINAPI GetIdentifier(DWORD *id) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(id), index_) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMediaTypeHandler(IMFMediaTypeHandler_ **out) override
    {
        return tt::com_publish(out, static_cast<IMFMediaTypeHandler_ *>(&handler_), this);
    }
    HRESULT WINAPI ProcessSample(IMFSample_ *s) override { return w_->WriteSample(index_, s); }
    HRESULT WINAPI PlaceMarker(DWORD, const PROPVARIANT *, const PROPVARIANT *ctx) override
    {
        if (ctx && !tt_mem_readable(ctx, sizeof(PROPVARIANT))) return E_POINTER;
        return eq_ ? eq_->QueueEventParamVar(306 /* MEStreamSinkMarker */, GUID_NULL_, S_OK, ctx) : MF_E_SHUTDOWN;
    }
    HRESULT WINAPI Flush() override { return w_->Flush(index_); }
};
}
HRESULT WINAPI FileMediaSink::GetStreamSinkByIndex(DWORD i, IMFStreamSink_ **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    {
        tt::SysvScopedLock l(w->lock_);
        if (i >= w->streams_.size()) return MF_E_INVALIDINDEX;
    }
    auto *ss = new (std::nothrow) FileStreamSink(w, i);
    return tt::com_publish_owned(out, static_cast<IMFStreamSink_ *>(ss), ss);
}
HRESULT WINAPI FileMediaSink::GetStreamSinkById(DWORD id, IMFStreamSink_ **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    {
        tt::SysvScopedLock l(w->lock_);
        if (id >= w->streams_.size()) return MF_E_INVALIDSTREAMNUMBER;
    }
    auto *ss = new (std::nothrow) FileStreamSink(w, id);
    return tt::com_publish_owned(out, static_cast<IMFStreamSink_ *>(ss), ss);
}
}   /* namespace */

static HRESULT create_writer(const WCHAR *url, IMFByteStream_ *bs, IMFMediaSink_ *sink, IMFAttributes_ *attrs, IMFSinkWriter_ **out)
{
    if (!tt_mf_started()) return MF_E_PLATFORM_NOT_INITIALIZED;
    constexpr size_t wr_probe = sizeof(Writer) +
        (sizeof(Op) > 512u ? sizeof(Op) : 512u) + 32u * sizeof(void *);
    Writer *w = tt::try_alloc_probe(wr_probe) ? new (std::nothrow) Writer : nullptr;
    if (!w) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(w);
    w->read_attributes(attrs);
    HRESULT hr;
    if (sink) hr = w->open_sink(sink);
    else {
        GUID container;
        HRESULT ghr = E_FAIL;
        if (attrs) {
            tt::StackGuid sg_ct(MF_TRANSCODE_CONTAINERTYPE);
            if (!sg_ct) return E_OUTOFMEMORY;
            tt::AppCall app;
            ghr = attrs->GetGUID(sg_ct, &container);
        }
        const GUID *c = ghr >= 0 ? &container : url ? extension_container(url) : nullptr;
        const char *muxer = c ? container_muxer(*c) : nullptr;
        if (!muxer) return E_INVALIDARG;
        bool is_wav = tt_guid_eq(*c, MFTranscodeContainerType_WAVE);
        bool use_ffmpeg = false;
#ifdef TT_HAVE_FFMPEG
        if (tt_av_load()) {
            if (av.av_guess_format(muxer, nullptr, nullptr)) use_ffmpeg = true;
            else if (!is_wav) {
                tt_log("mfwriter: this FFmpeg has no '%s' muxer\n", muxer);
                return MF_E_TOPO_CODEC_NOT_FOUND;
            }
        }
#endif
        if (!use_ffmpeg && !is_wav) return MF_E_TOPO_CODEC_NOT_FOUND;
        bool own = !bs;
        if (own && (hr = tt_mf_create_file(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, url, &bs)) < 0) return hr;
        if (!own) { tt::AppCall app; bs->AddRef(); }
#ifdef TT_HAVE_FFMPEG
        if (use_ffmpeg) hr = w->open_file(muxer, *c, bs, own);
        else
#endif
        hr = w->open_wav(bs, own);
    }
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFSinkWriter_ *>(w))) return E_POINTER;
    refs.give(w);
    return S_OK;
}

static WINAPI HRESULT tt_MFCreateSinkWriterFromURL(const WCHAR *url, IMFByteStream_ *bs, IMFAttributes_ *attrs, IMFSinkWriter_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!url && !bs) return E_INVALIDARG;
    tt::Box<std::u16string> url_w;
    const WCHAR *surl = nullptr;
    if (url) {
        if (!url_w) return E_OUTOFMEMORY;
        bool oom = false;
        if (!tt_peek_guest_wstr(url, *url_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        surl = reinterpret_cast<const WCHAR *>(url_w->c_str());
    }
    if (bs && !tt_probe_com_iface(bs, 17, true)) return E_INVALIDARG;
    if (attrs && !tt_probe_com_iface(attrs, 18, true)) return E_INVALIDARG;
    GUID container;
    HRESULT ghr = E_FAIL;
    if (attrs) {
        tt::StackGuid sg_ct(MF_TRANSCODE_CONTAINERTYPE);
        if (!sg_ct) return E_OUTOFMEMORY;
        tt::AppCall app;
        ghr = attrs->GetGUID(sg_ct, &container);
    }
    const GUID *c = ghr >= 0 ? &container : surl ? extension_container(surl) : nullptr;
    if (!c || !container_muxer(*c))
        return E_INVALIDARG;   /* no sink for that container (or nothing to tell it) */
    return create_writer(surl, bs, nullptr, attrs, out);
}
static WINAPI HRESULT tt_MFCreateSinkWriterFromMediaSink(IMFMediaSink_ *sink, IMFAttributes_ *attrs, IMFSinkWriter_ **out)
{
    if (out && !tt::com_clear(out)) return E_POINTER;
    if (!sink || !out) return E_INVALIDARG;
    if (!tt_probe_com_iface(sink, 10, true)) return E_INVALIDARG;
    if (attrs && !tt_probe_com_iface(attrs, 18, true)) return E_INVALIDARG;
    return create_writer(nullptr, nullptr, sink, attrs, out);
}

TT_EXPORTS("mfreadwrite", mfreadwrite_writer, TT_X(MFCreateSinkWriterFromURL), TT_X(MFCreateSinkWriterFromMediaSink))
