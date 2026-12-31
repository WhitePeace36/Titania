/*
 * FFmpeg for Media Foundation: run-time loading and the helpers in src/mf_ffmpeg.h.
 */
#include "mf_ffmpeg.h"
#include "util/guid.h"
#include "util/com_slots.h"
#include "util/istream_read.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#ifdef TT_HAVE_FFMPEG
extern "C" {
#include <libavutil/pixdesc.h>
}
#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>
#include <limits.h>

std::string tt_bundled_path(const char *sub);   /* proton.cpp: Titania's own copy next to the runtime, or "" */

#define STR_(x) #x
#define STR(x) STR_(x)

namespace {
static inline HRESULT mfav_get_guid(IMFAttributes_ *a, const GUID &k, GUID *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetGUID(sg, out);
}
static inline HRESULT mfav_get_u64(IMFAttributes_ *a, const GUID &k, ULONGLONG *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetUINT64(sg, out);
}
static inline HRESULT mfav_get_u32(IMFAttributes_ *a, const GUID &k, UINT *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetUINT32(sg, out);
}
}

/* ---- the libraries ---- */
/* dependency order: each one's DT_NEEDED are open before it (and found by soname) */
static const char *const av_sonames[TT_AV_NLIBS] = {
    "libavutil.so." STR(LIBAVUTIL_VERSION_MAJOR), "libswresample.so." STR(LIBSWRESAMPLE_VERSION_MAJOR),
    "libavcodec.so." STR(LIBAVCODEC_VERSION_MAJOR), "libavformat.so." STR(LIBAVFORMAT_VERSION_MAJOR),
    "libswscale.so." STR(LIBSWSCALE_VERSION_MAJOR),
};
static const char *const av_version_fn[TT_AV_NLIBS] = {
    "avutil_version", "swresample_version", "avcodec_version", "avformat_version", "swscale_version",
};
/* the headers Titania was built with: a library must have their major and at least their minor.micro
 * (FFmpeg is only backward compatible: an older minor can lack fields and functions) */
static const unsigned av_built[TT_AV_NLIBS] = {
    LIBAVUTIL_VERSION_INT, LIBSWRESAMPLE_VERSION_INT, LIBAVCODEC_VERSION_INT, LIBAVFORMAT_VERSION_INT, LIBSWSCALE_VERSION_INT,
};
static void *av_handles[TT_AV_NLIBS];
static int av_count;   /* how many of av_sonames (in order) are open: 0, TT_AV_CODEC or TT_AV_NLIBS */
static char av_where[PATH_MAX];
static pthread_once_t libs_once = PTHREAD_ONCE_INIT;
/* the first n libraries from `dir` ("": the system's library path), all from one directory and new enough,
 * else none (*why: the reason). Called only inside libs_once: static buffers (it may run on a small
 * program thread stack). */
static char lib_first[PATH_MAX], lib_path[PATH_MAX], lib_origin[PATH_MAX];
static bool libs_from(const char *dir, int n, char *why, size_t why_len)
{
    void *h[TT_AV_NLIBS] = {};
    lib_first[0] = 0;
    *why = 0;
    for (int i = 0; i < n && !*why; i++) {
        const char *name = av_sonames[i];
        if (*dir) name = snprintf(lib_path, sizeof lib_path, "%s/%s", dir, name) < (int)sizeof lib_path ? lib_path : nullptr;
        if (!name) { snprintf(why, why_len, "%s: path too long", av_sonames[i]); break; }
        if (!(h[i] = dlopen(name, RTLD_NOW | RTLD_LOCAL))) { const char *e = dlerror(); snprintf(why, why_len, "%s", e ? e : name); break; }
        unsigned (*ver)(void) = (unsigned (*)(void))dlsym(h[i], av_version_fn[i]);
        unsigned v = ver ? ver() : 0, b = av_built[i];
        if (v >> 16 != b >> 16 || v < b)
            snprintf(why, why_len, "%s is %u.%u.%u, Titania was built for %u.%u.%u or newer", av_sonames[i],
                     v >> 16, (v >> 8) & 0xff, v & 0xff, b >> 16, (b >> 8) & 0xff, b & 0xff);
        /* one directory: LD_LIBRARY_PATH or a half install must not mix builds */
        else if (dlinfo(h[i], RTLD_DI_ORIGIN, lib_origin)) snprintf(why, why_len, "%s: no origin", av_sonames[i]);
        else if (!i) snprintf(lib_first, sizeof lib_first, "%s", lib_origin);
        else if (strcmp(lib_first, lib_origin)) snprintf(why, why_len, "%s is in %s, %s in %s", av_sonames[0], lib_first, av_sonames[i], lib_origin);
    }
    if (*why) {
        for (int i = n; i--;) if (h[i]) dlclose(h[i]);
        return false;
    }
    memcpy(av_handles, h, sizeof h);
    av_count = n;
    snprintf(av_where, sizeof av_where, "%s", lib_first);
    return true;
}
/* TITANIA_FFMPEG=0: none. Else TITANIA_FFMPEG_PATH (an absolute directory), Titania's own build next to the
 * runtime (packaging/ffmpeg.sh: <libdir>/titania/ffmpeg/<arch> installed, deps/ffmpeg/<arch> in the build tree: the
 * build it was compiled and tested against), the distribution's (for i386 its multilib FFmpeg). The sonames are those
 * of the headers Titania was built with: FFmpeg's structures change with them. A place with all five
 * wins; only when none has them, the first with libavutil, libswresample and libavcodec (XAudio2's
 * compressed voices: split distribution packages). */
static void libs_load()
{
    const char *arch = TT_64 ? "x86_64" : "i386";
    const char *off = getenv("TITANIA_FFMPEG");
    if (off && !strcmp(off, "0")) { tt_log("FFmpeg disabled (TITANIA_FFMPEG=0): no video or compressed audio\n"); return; }
    static char dirs[3][PATH_MAX], why[PATH_MAX * 2 + 128];
    int nd = 0, explicit_dir = -1;
    const char *env = getenv("TITANIA_FFMPEG_PATH");
    if (env && *env) {
        /* relative: it would follow the program's current directory (SetCurrentDirectory), so a game
         * directory could supply the libraries */
        if (env[0] != '/') tt_log("TITANIA_FFMPEG_PATH=%s is not an absolute path: ignored\n", env);
        else if (snprintf(dirs[nd], PATH_MAX, "%s", env) < PATH_MAX) explicit_dir = nd++;
    }
    std::string own = tt_bundled_path(TT_64 ? "ffmpeg/x86_64" : "ffmpeg/i386");
    if (!own.empty() && snprintf(dirs[nd], PATH_MAX, "%s", own.c_str()) < PATH_MAX) nd++;
    dirs[nd++][0] = 0;
    for (int want : { (int)TT_AV_NLIBS, (int)TT_AV_CODEC })
        for (int d = 0; d < nd; d++) {
            if (libs_from(dirs[d], want, why, sizeof why)) {
                TT_TRACE("FFmpeg: %d libraries from %s\n", want, av_where);
                if (want < TT_AV_NLIBS)
                    tt_log("FFmpeg: only libavcodec (%s) is usable: compressed XAudio2 voices only, no media files or video\n", av_where);
                return;
            }
            if (d == explicit_dir && want == TT_AV_NLIBS) tt_log("TITANIA_FFMPEG_PATH=%s: not used: %s\n", dirs[d], why);
            else TT_TRACE("FFmpeg: %s: not used: %s\n", *dirs[d] ? dirs[d] : "system", why);
        }
    tt_log("FFmpeg (%s %u.%u or newer) not found for %s: no video or compressed audio (install the distribution's%s FFmpeg, "
           "or Titania's own: make deps)\n", av_sonames[TT_AVC], av_built[TT_AVC] >> 16, (av_built[TT_AVC] >> 8) & 0xff, arch,
           TT_64 ? "" : " 32-bit");
}
void *const *tt_av_libs(int need)
{
    pthread_once(&libs_once, libs_load);
    return av_count >= need ? av_handles : nullptr;
}
/* titania --ffmpeg: where this runtime's FFmpeg comes from (0: all five libraries), or that it has none
 * or only libavcodec (1) */
int tt_av_report(void)
{
    if (!tt_av_libs(TT_AV_CODEC)) return 1;
    printf("FFmpeg %s ... (%s) from %s\n", av_sonames[TT_AVC], av_count == TT_AV_NLIBS ? "all" : "libavcodec only", av_where);
    return av_count == TT_AV_NLIBS ? 0 : 1;
}

TtAv av;
static const AVPixFmtDescriptor *(*av_pix_fmt_desc_get_fn)(AVPixelFormat);
static int (*av_opt_get_int_fn)(void *, const char *, int, int64_t *);
static int (*av_opt_get_sample_fmt_fn)(void *, const char *, int, AVSampleFormat *);
static int (*av_opt_get_chlayout_fn)(void *, const char *, int, AVChannelLayout *);
static int (*av_channel_layout_compare_fn)(const AVChannelLayout *, const AVChannelLayout *);
static pthread_once_t av_once = PTHREAD_ONCE_INIT;
static void av_load()
{
    void *const *l = tt_av_libs(TT_AV_NLIBS);
    if (!l) return;
    void *avu = l[TT_AVU], *avc = l[TT_AVC], *avf = l[TT_AVF], *sws = l[TT_SWS], *swr = l[TT_SWR];
    bool all = true;
#define LOAD(lib, fn) av.fn = (decltype(av.fn))dlsym(lib, #fn); if (!av.fn) { TT_TRACE("mf: no %s\n", #fn); all = false; }
    TT_AV_FUNCS(LOAD)
#undef LOAD
    bool hw_all = true;
#define LOAD_HW(lib, fn) av.fn = (decltype(av.fn))dlsym(lib, #fn); if (!av.fn) { hw_all = false; }
    TT_AV_HW_FUNCS(LOAD_HW)
#undef LOAD_HW
    av_pix_fmt_desc_get_fn = (decltype(av_pix_fmt_desc_get_fn))dlsym(avu, "av_pix_fmt_desc_get");
    av_opt_get_int_fn = (decltype(av_opt_get_int_fn))dlsym(avu, "av_opt_get_int");
    av_opt_get_sample_fmt_fn = (decltype(av_opt_get_sample_fmt_fn))dlsym(avu, "av_opt_get_sample_fmt");
    av_opt_get_chlayout_fn = (decltype(av_opt_get_chlayout_fn))dlsym(avu, "av_opt_get_chlayout");
    av_channel_layout_compare_fn = (decltype(av_channel_layout_compare_fn))dlsym(avu, "av_channel_layout_compare");
    if (all && !tt_debug) av.av_log_set_level(AV_LOG_ERROR);   /* FFmpeg warnings are not the app's output */
    av.ok = all;
    av.hw_ok = all && hw_all;
}
bool tt_av_load(void) { pthread_once(&av_once, av_load); return av.ok; }

/* ---- VA-API / Vulkan Video hardware device probing & frame transfer ---- */
namespace {
pthread_once_t hw_once = PTHREAD_ONCE_INIT;
AVBufferRef *hw_dev_ctx = nullptr;
AVHWDeviceType hw_dev_type = AV_HWDEVICE_TYPE_NONE;

bool find_dri_render_node(char *out, size_t out_len)
{
    for (int i = 128; i < 136; i++) {
        snprintf(out, out_len, "/dev/dri/renderD%d", i);
        if (access(out, R_OK | W_OK) == 0) return true;
    }
    return false;
}

void hw_probe_once()
{
    if (!tt_av_load() || !av.hw_ok) return;
    const char *env = getenv("TITANIA_HWVIDEO");
    if (env && !strcmp(env, "0")) return;
    char node[64] = {};
    if (!find_dri_render_node(node, sizeof(node))) return;   /* instant fast-fail in headless bwrap */

    bool want_vulkan = env && !strcmp(env, "vulkan");
    if (!want_vulkan) {
        AVBufferRef *ctx = nullptr;
        if (av.av_hwdevice_ctx_create(&ctx, AV_HWDEVICE_TYPE_VAAPI, node, nullptr, 0) == 0 && ctx) {
            hw_dev_ctx = ctx;
            hw_dev_type = AV_HWDEVICE_TYPE_VAAPI;
            TT_TRACE("mf: VA-API hardware video active on %s\n", node);
            return;
        }
    }
    if (want_vulkan || (env && !strcmp(env, "auto"))) {
        AVBufferRef *ctx = nullptr;
        if (av.av_hwdevice_ctx_create(&ctx, AV_HWDEVICE_TYPE_VULKAN, nullptr, nullptr, 0) == 0 && ctx) {
            hw_dev_ctx = ctx;
            hw_dev_type = AV_HWDEVICE_TYPE_VULKAN;
            TT_TRACE("mf: Vulkan Video hardware decode active\n");
            return;
        }
    }
}

enum AVPixelFormat hw_get_format(AVCodecContext *ctx, const enum AVPixelFormat *pix_fmts)
{
    AVPixelFormat want = (AVPixelFormat)(intptr_t)ctx->opaque;
    for (const enum AVPixelFormat *p = pix_fmts; p && *p != AV_PIX_FMT_NONE; p++) {
        if (*p == want) return *p;
    }
    /* Transparent fallback to the first software format offered by FFmpeg */
    for (const enum AVPixelFormat *p = pix_fmts; p && *p != AV_PIX_FMT_NONE; p++) {
        if (*p != AV_PIX_FMT_VAAPI && *p != AV_PIX_FMT_VULKAN) return *p;
    }
    return pix_fmts ? pix_fmts[0] : AV_PIX_FMT_NONE;
}
}   /* namespace */

AVBufferRef *tt_av_hw_device(AVHWDeviceType *type_out)
{
    pthread_once(&hw_once, hw_probe_once);
    if (type_out) *type_out = hw_dev_type;
    return hw_dev_ctx;
}

bool tt_av_hw_attach_decoder(AVCodecContext *c, const AVCodec *codec)
{
    if (!c || !codec) return false;
    AVHWDeviceType dtype = AV_HWDEVICE_TYPE_NONE;
    AVBufferRef *dev = tt_av_hw_device(&dtype);
    if (!dev || dtype == AV_HWDEVICE_TYPE_NONE) return false;
    AVPixelFormat hw_fmt = AV_PIX_FMT_NONE;
    for (int i = 0;; i++) {
        const AVCodecHWConfig *cfg = av.avcodec_get_hw_config(codec, i);
        if (!cfg) break;
        if ((cfg->methods & AV_CODEC_HW_CONFIG_METHOD_HW_DEVICE_CTX) && cfg->device_type == dtype) {
            hw_fmt = cfg->pix_fmt;
            break;
        }
    }
    if (hw_fmt == AV_PIX_FMT_NONE) return false;
    AVBufferRef *ref = av.av_buffer_ref(dev);
    if (!ref) return false;
    c->hw_device_ctx = ref;
    c->opaque = (void *)(intptr_t)hw_fmt;
    c->get_format = hw_get_format;
    return true;
}

void tt_av_hw_detach_decoder(AVCodecContext *c)
{
    if (!c) return;
    if (c->hw_device_ctx && av.av_buffer_unref) av.av_buffer_unref(&c->hw_device_ctx);
    c->get_format = nullptr;
    c->opaque = nullptr;
}

bool tt_av_hw_download_frame(AVFrame *f, AVFrame *sw_tmp)
{
    if (!f || !f->hw_frames_ctx) return true;
    if (!sw_tmp || !av.hw_ok) return false;
    av.av_frame_unref(sw_tmp);
    sw_tmp->format = AV_PIX_FMT_NV12;
    if (av.av_hwframe_transfer_data(sw_tmp, f, 0) < 0) {
        av.av_frame_unref(sw_tmp);
        if (av.av_hwframe_transfer_data(sw_tmp, f, 0) < 0) return false;
    }
    av.av_frame_copy_props(sw_tmp, f);
    sw_tmp->pts = f->pts;
    sw_tmp->best_effort_timestamp = f->best_effort_timestamp;
    sw_tmp->duration = f->duration;
    sw_tmp->sample_aspect_ratio = f->sample_aspect_ratio;
    av.av_frame_unref(f);
    if (av.av_frame_ref(f, sw_tmp) < 0) return false;
    av.av_frame_unref(sw_tmp);
    return true;
}

const AVCodec *tt_av_hw_find_encoder(AVCodecID id, bool *is_vaapi)
{
    if (is_vaapi) *is_vaapi = false;
    AVHWDeviceType dtype = AV_HWDEVICE_TYPE_NONE;
    if (!tt_av_hw_device(&dtype) || dtype != AV_HWDEVICE_TYPE_VAAPI) return nullptr;
    const char *name = nullptr;
    switch (id) {
    case AV_CODEC_ID_H264: name = "h264_vaapi"; break;
    case AV_CODEC_ID_HEVC: name = "hevc_vaapi"; break;
    case AV_CODEC_ID_VP9:  name = "vp9_vaapi"; break;
    case AV_CODEC_ID_AV1:  name = "av1_vaapi"; break;
    default: return nullptr;
    }
    const AVCodec *enc = av.avcodec_find_encoder_by_name(name);
    if (enc && is_vaapi) *is_vaapi = true;
    return enc;
}

bool tt_av_hw_init_vaapi_encoder(AVCodecContext *c, int w, int h)
{
    AVHWDeviceType dtype = AV_HWDEVICE_TYPE_NONE;
    AVBufferRef *dev = tt_av_hw_device(&dtype);
    if (!c || !dev || dtype != AV_HWDEVICE_TYPE_VAAPI || !av.hw_ok) return false;
    AVBufferRef *fref = av.av_hwframe_ctx_alloc(dev);
    if (!fref) return false;
    auto *fc = (AVHWFramesContext *)fref->data;
    fc->format = AV_PIX_FMT_VAAPI;
    fc->sw_format = AV_PIX_FMT_NV12;
    fc->width = w;
    fc->height = h;
    fc->initial_pool_size = 8;
    if (av.av_hwframe_ctx_init(fref) < 0) {
        av.av_buffer_unref(&fref);
        return false;
    }
    c->hw_frames_ctx = fref;
    c->pix_fmt = AV_PIX_FMT_VAAPI;
    return true;
}

bool tt_av_hw_upload_frame(AVCodecContext *c, AVFrame *sw_nv12, AVFrame *hw_out)
{
    if (!c || !c->hw_frames_ctx || !sw_nv12 || !hw_out || !av.hw_ok) return false;
    av.av_frame_unref(hw_out);
    if (av.av_hwframe_get_buffer(c->hw_frames_ctx, hw_out, 0) < 0) return false;
    if (av.av_hwframe_transfer_data(hw_out, sw_nv12, 0) < 0) {
        av.av_frame_unref(hw_out);
        return false;
    }
    hw_out->pts = sw_nv12->pts;
    hw_out->duration = sw_nv12->duration;
    return true;
}

/* ---- containers ---- */
/* FFmpeg's I/O over the program's IMFByteStream. Windows' media sources read box/packet-exact ranges inside the
 * stream's length and never at or past its end; FFmpeg asks for whole 64 KiB buffers and takes a 0-byte read as the
 * end. Games wrap their pak files in their own byte streams (Unity, UE4's MF player) whose reads may assert at the end
 * of the range, as Guild Wars 2's IStream did (wic.cpp). So reads are clamped to GetLength and the end is answered
 * without calling the stream; seeks past the end only move our position. An unknown length (GetLength failing or
 * -1, a network or growing stream) reads until a Read returns nothing and tries again on the next request, as before.
 * A stream that cannot seek (SetCurrentPosition(0) fails at open: a live or pipe wrapper) is read straight through
 * from where it is, as before; FFmpeg is told so and only jumps by reading. */
namespace {
constexpr QWORD kAvIoBlock = 0x40000ull; /* 256 KiB alignment matching Windows MF media source byte-stream reads */
struct AvIo {
    IMFByteStream_ *bs;
    QWORD len;            /* where reads stop: the reported length, or the shorter end a Read found (~0: unknown) */
    QWORD reported;       /* the last length GetLength reported (~0: unknown) */
    QWORD pos;            /* FFmpeg's position */
    QWORD stream_pos;     /* where the program's stream is (~0: unknown) */
    bool seekable;
    QWORD blk_off = ~0ull;
    ULONG blk_len = 0;
    uint8_t *blk = nullptr;   /* guest-heap staging buffer (< tt_probe_user_max()): kAvIoBlock bytes + ULONG got slot */
    ~AvIo() { tt_heap_free(blk); }
};
}
static QWORD io_length(IMFByteStream_ *b)
{
    if (!tt_probe_com_slots(b, { 4 })) return ~0ull;
    auto *len_p = static_cast<QWORD *>(tt_heap_alloc(sizeof(QWORD), true));
    if (!len_p) return ~0ull;
    tt::UnwindUndo u(len_p, [](void *x) { if (!tt_unwind_ending) tt_heap_free(x); }, false);
    HRESULT hr;
    { tt::AppCall app; hr = b->GetLength(len_p); }
    QWORD len = hr >= 0 ? *len_p : ~0ull;
    u.end();
    tt_heap_free(len_p);
    return len;
}
static void io_relength(AvIo *io)
{
    QWORD len = io_length(io->bs);
    /* a new report (grown, or a fresh one after a short read) moves the end; the same one keeps the end found */
    if (len != ~0ull && len != io->reported) io->len = len;
    io->reported = len;
}
static int io_read(void *opaque, uint8_t *buf, int n)
{
    AvIo *io = (AvIo *)opaque;
    if (n <= 0) return 0;
    if (io->len != ~0ull && io->pos >= io->len) {
        io_relength(io);   /* it may have grown (a stream still being written or downloaded) */
        if (io->len != ~0ull && io->pos >= io->len) return AVERROR_EOF;
    }
    ULONG want = (ULONG)n;
    if (io->len != ~0ull && want > io->len - io->pos) want = (ULONG)(io->len - io->pos);
    if (io->seekable && io->len != ~0ull) {
        QWORD b_off = io->pos & ~(kAvIoBlock - 1ull);
        QWORD in_blk = io->pos - b_off;
        if (io->blk_off != b_off || in_blk >= io->blk_len) {
            if (!io->blk) {
                io->blk = (uint8_t *)tt_heap_alloc((size_t)kAvIoBlock, false);
                if (!io->blk) return AVERROR(ENOMEM);
            }
            if (io->stream_pos != b_off) {
                if (!tt_probe_com_slots(io->bs, { 7 })) { io->stream_pos = ~0ull; return AVERROR(EIO); }
                HRESULT shr;
                { tt::AppCall app; shr = io->bs->SetCurrentPosition(b_off); }
                if (shr < 0) { io->stream_pos = ~0ull; return AVERROR(EIO); }
                io->stream_pos = b_off;
            }
            ULONG req = (ULONG)kAvIoBlock;
            if (io->len != ~0ull && io->len > b_off && io->len - b_off < req) req = (ULONG)(io->len - b_off);
            size_t got_sz = 0;
            HRESULT hr = tt_bytestream_read_exact(io->bs, io->blk, req, &got_sz, S_FALSE, false, true, true);
            if (hr < 0) { io->stream_pos = ~0ull; io->blk_off = ~0ull; io->blk_len = 0; return AVERROR(EIO); }
            ULONG total = (ULONG)got_sz;
            bool hit_eof = (total < req);
            io->stream_pos = b_off + total;
            io->blk_off = b_off;
            io->blk_len = total;
            if (hit_eof && io->len != ~0ull && b_off + total < io->len) io->len = b_off + total;
            if (in_blk >= total) return AVERROR_EOF;
        }
        ULONG avail = io->blk_len - (ULONG)in_blk;
        ULONG take = want < avail ? want : avail;
        memcpy(buf, io->blk + in_blk, take);
        io->pos += take;
        return (int)take;
    }
    if (io->stream_pos != io->pos) {
        if (!io->seekable) return AVERROR(EIO);   /* a real jump on a stream that cannot seek */
        if (!tt_probe_com_slots(io->bs, { 7 })) { io->stream_pos = ~0ull; return AVERROR(EIO); }
        HRESULT shr;
        { tt::AppCall app; shr = io->bs->SetCurrentPosition(io->pos); }
        if (shr < 0) { io->stream_pos = ~0ull; return AVERROR(EIO); }
        io->stream_pos = io->pos;
    }
    if (want > (ULONG)kAvIoBlock) want = (ULONG)kAvIoBlock;
    size_t got_sz = 0;
    HRESULT hr = tt_bytestream_read_exact(io->bs, buf, want, &got_sz, S_FALSE, false, true, false);
    if (hr < 0) { io->stream_pos = ~0ull; return AVERROR(EIO); }
    ULONG got = (ULONG)got_sz;
    io->pos += got; io->stream_pos = io->pos;
    if (!got) {
        if (io->len != ~0ull) io->len = io->pos;   /* shorter than it claimed: no Read here again unless it reports anew */
        return AVERROR_EOF;                         /* unknown length: the next request reads again (it may grow) */
    }
    return (int)got;
}
static int64_t io_seek(void *opaque, int64_t off, int whence)
{
    AvIo *io = (AvIo *)opaque;
    if (whence & AVSEEK_SIZE) {
        io_relength(io);
        return io->len == ~0ull || io->len > (QWORD)INT64_MAX ? -1 : (int64_t)io->len;
    }
    whence &= ~AVSEEK_FORCE;
    if (whence == SEEK_CUR) off += (int64_t)io->pos;
    else if (whence == SEEK_END) {
        io_relength(io);
        if (io->len == ~0ull || io->len > (QWORD)INT64_MAX) return -1;
        off += (int64_t)io->len;
    } else if (whence != SEEK_SET) return -1;
    if (off < 0) return -1;
    if (!io->seekable && (QWORD)off != io->stream_pos) return -1;   /* FFmpeg reads forward instead */
    io->pos = (QWORD)off;   /* the stream itself moves on the next read inside it */
    return off;
}
HRESULT tt_av_open(const char *url, IMFByteStream_ *bs, AVFormatContext **fmt, AVIOContext **io)
{
    *fmt = nullptr;
    *io = nullptr;
    bool seekable = false;
    QWORD len = ~0ull;
    if (bs) {
        if (!tt_probe_com_slots(bs, { 3, 4, 7, 9 })) return E_INVALIDARG;
        /* the container starts at the beginning, wherever the stream was left; one that cannot seek starts where it is */
        auto *caps_p = static_cast<DWORD *>(tt_heap_alloc(sizeof(DWORD), true));
        if (!caps_p) return E_OUTOFMEMORY;
        tt::UnwindUndo cu(caps_p, [](void *x) { if (!tt_unwind_ending) tt_heap_free(x); }, false);
        HRESULT chr, shr;
        { tt::AppCall app; chr = bs->GetCapabilities(caps_p); }
        DWORD bscaps = *caps_p;
        cu.end();
        tt_heap_free(caps_p);
        bool cap_seek = chr < 0 || (bscaps & 4 /* MFBYTESTREAM_IS_SEEKABLE */) != 0;
        { tt::AppCall app; shr = bs->SetCurrentPosition(0); }
        seekable = (shr >= 0) && cap_seek;
        len = io_length(bs);
    }
    *fmt = av.avformat_alloc_context();
    if (!*fmt) return E_OUTOFMEMORY;
    if (bs) {
        AvIo *ctx = new (std::nothrow) AvIo{ bs, len, len, 0, 0, seekable };
        unsigned char *buf = ctx ? (unsigned char *)av.av_malloc(65536) : nullptr;
        *io = buf ? av.avio_alloc_context(buf, 65536, 0, ctx, io_read, nullptr, io_seek) : nullptr;
        if (!*io) {
            if (buf) av.av_free(buf);
            delete ctx;
            av.avformat_free_context(*fmt);
            *fmt = nullptr;
            return E_OUTOFMEMORY;
        }
        if (!seekable) (*io)->seekable = 0;
        (*fmt)->pb = *io;
    }
    int r = av.avformat_open_input(fmt, bs ? nullptr : url, nullptr, nullptr);   /* frees *fmt on failure */
    if (r < 0) { *fmt = nullptr; tt_av_close(fmt, io); return r == AVERROR(ENOENT) ? (HRESULT)0x80070002 : MF_E_UNSUPPORTED_BYTESTREAM_TYPE; }
    if (av.avformat_find_stream_info(*fmt, nullptr) < 0) { tt_av_close(fmt, io); return MF_E_UNSUPPORTED_BYTESTREAM_TYPE; }
    return S_OK;
}
void tt_av_close(AVFormatContext **fmt, AVIOContext **io)
{
    if (*fmt) av.avformat_close_input(fmt);
    if (*io) {
        if ((*io)->read_packet == io_read) delete (AvIo *)(*io)->opaque;   /* DirectShow's splitter brings its own */
        av.av_free((*io)->buffer); av.avio_context_free(io);
    }
}

/* ---- codecs <-> media types ---- */
static GUID fourcc_type(uint32_t fcc) { GUID g = MFVideoFormat_H264; g.d1 = fcc; return g; }
static const struct { AVCodecID id; const GUID *sub; } video_codecs[] = {
    { AV_CODEC_ID_H264, &MFVideoFormat_H264 }, { AV_CODEC_ID_HEVC, &MFVideoFormat_HEVC }, { AV_CODEC_ID_MPEG4, &MFVideoFormat_MP4V },
    { AV_CODEC_ID_VP8, &MFVideoFormat_VP80 }, { AV_CODEC_ID_VP9, &MFVideoFormat_VP90 }, { AV_CODEC_ID_AV1, &MFVideoFormat_AV1 },
    { AV_CODEC_ID_WMV3, &MFVideoFormat_WMV3 }, { AV_CODEC_ID_MPEG2VIDEO, &MFVideoFormat_MPEG2 }, { AV_CODEC_ID_MJPEG, &MFVideoFormat_MJPG },
};
static const struct { AVCodecID id; const GUID *sub; } audio_codecs[] = {
    { AV_CODEC_ID_AAC, &MFAudioFormat_AAC }, { AV_CODEC_ID_MP3, &MFAudioFormat_MP3 }, { AV_CODEC_ID_FLAC, &MFAudioFormat_FLAC },
    { AV_CODEC_ID_OPUS, &MFAudioFormat_Opus }, { AV_CODEC_ID_VORBIS, &MFAudioFormat_Vorbis }, { AV_CODEC_ID_WMAV2, &MFAudioFormat_WMAudioV8 },
};
GUID tt_av_video_subtype(AVCodecID id, uint32_t tag)
{
    if (id == AV_CODEC_ID_MPEG1VIDEO) id = AV_CODEC_ID_MPEG2VIDEO;
    for (auto &c : video_codecs) if (c.id == id) return *c.sub;
    return fourcc_type(tag ? tag : 0x3f3f3f3f /* '????' */);
}
GUID tt_av_audio_subtype(AVCodecID id, int *bits)
{
    *bits = 0;
    switch (id) {
    case AV_CODEC_ID_MP2: return MFAudioFormat_MP3;
    case AV_CODEC_ID_WMAV1: return MFAudioFormat_WMAudioV8;
    case AV_CODEC_ID_PCM_S16LE: *bits = 16; return MFAudioFormat_PCM;
    case AV_CODEC_ID_PCM_U8: *bits = 8; return MFAudioFormat_PCM;
    case AV_CODEC_ID_PCM_S24LE: *bits = 24; return MFAudioFormat_PCM;
    case AV_CODEC_ID_PCM_S32LE: *bits = 32; return MFAudioFormat_PCM;
    case AV_CODEC_ID_PCM_F32LE: *bits = 32; return MFAudioFormat_Float;
    default: break;
    }
    for (auto &c : audio_codecs) if (c.id == id) return *c.sub;
    GUID g = MFAudioFormat_PCM; g.d1 = 0xFFFF; return g;
}
AVCodecID tt_av_codec_of(const GUID &major, const GUID &sub)
{
    if (tt_guid_eq(major, MFMediaType_Video)) { for (auto &c : video_codecs) if (tt_guid_eq(*c.sub, sub)) return c.id; }
    else if (tt_guid_eq(major, MFMediaType_Audio)) {
        for (auto &c : audio_codecs) if (tt_guid_eq(*c.sub, sub)) return c.id;
        GUID mp3_mpeg = MFAudioFormat_PCM; mp3_mpeg.d1 = 0x50;   /* MFAudioFormat_MPEG (MPEG-1 layer 1/2) */
        if (tt_guid_eq(sub, mp3_mpeg)) return AV_CODEC_ID_MP2;
        GUID raw_aac1 = MFAudioFormat_PCM; raw_aac1.d1 = 0xff;   /* MFAudioFormat_RAW_AAC1 */
        if (tt_guid_eq(sub, raw_aac1)) return AV_CODEC_ID_AAC;
        GUID adts = MFAudioFormat_PCM; adts.d1 = 0x1600;         /* MFAudioFormat_ADTS */
        if (tt_guid_eq(sub, adts)) return AV_CODEC_ID_AAC;
        GUID wma9 = MFAudioFormat_PCM; wma9.d1 = 0x162;           /* MFAudioFormat_WMAudioV9 */
        if (tt_guid_eq(sub, wma9)) return AV_CODEC_ID_WMAPRO;
    }
    return AV_CODEC_ID_NONE;
}
AVPixelFormat tt_av_pixel_format(const GUID &sub, bool *swap_uv)
{
    *swap_uv = false;
    static constexpr GUID MF_RGB565 = { 0x17, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_RGB555 = { 0x18, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_RGB8   = { 0x29, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID DS_RGB8   = { 0xe436eb7a, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static constexpr GUID MF_UYVY   = { 0x59565955, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_YVYU   = { 0x55595659, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_AYUV   = { 0x56555941, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_P208   = { 0x38303250, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_420O   = { 0x4f303234, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_Y42T   = { 0x54323459, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_Y216   = { 0x36313259, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static constexpr GUID MF_YVU9   = { 0x39555659, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    if (tt_guid_eq(sub, MFVideoFormat_RGB32)) return AV_PIX_FMT_BGR0;
    if (tt_guid_eq(sub, MFVideoFormat_ARGB32)) return AV_PIX_FMT_BGRA;
    if (tt_guid_eq(sub, MFVideoFormat_RGB24)) return AV_PIX_FMT_BGR24;
    if (tt_guid_eq(sub, MF_RGB565)) return AV_PIX_FMT_RGB565LE;
    if (tt_guid_eq(sub, MF_RGB555)) return AV_PIX_FMT_RGB555LE;
    if (tt_guid_eq(sub, MF_RGB8) || tt_guid_eq(sub, DS_RGB8)) return AV_PIX_FMT_GRAY8;
    if (tt_guid_eq(sub, MFVideoFormat_NV12)) return AV_PIX_FMT_NV12;
    if (tt_guid_eq(sub, MF_P208)) return AV_PIX_FMT_NV16;
    if (tt_guid_eq(sub, MFVideoFormat_YUY2)) return AV_PIX_FMT_YUYV422;
    if (tt_guid_eq(sub, MF_UYVY) || tt_guid_eq(sub, MF_Y42T)) return AV_PIX_FMT_UYVY422;
    if (tt_guid_eq(sub, MF_YVYU)) return AV_PIX_FMT_YVYU422;
#if LIBAVUTIL_VERSION_INT >= AV_VERSION_INT(57, 30, 100)
    if (tt_guid_eq(sub, MF_AYUV)) return AV_PIX_FMT_VUYA;
#endif
#if LIBAVUTIL_VERSION_INT >= AV_VERSION_INT(59, 0, 100)
    if (tt_guid_eq(sub, MF_Y216)) return AV_PIX_FMT_Y216LE;
#endif
    if (tt_guid_eq(sub, MFVideoFormat_I420) || tt_guid_eq(sub, MFVideoFormat_IYUV) || tt_guid_eq(sub, MF_420O)) return AV_PIX_FMT_YUV420P;
    if (tt_guid_eq(sub, MFVideoFormat_YV12)) { *swap_uv = true; return AV_PIX_FMT_YUV420P; }
    if (tt_guid_eq(sub, MF_YVU9)) { *swap_uv = true; return AV_PIX_FMT_YUV410P; }
    return AV_PIX_FMT_NONE;
}

/* ---- uncompressed video ---- */
static constexpr uint32_t fcc(char a, char b, char c, char d) { return (uint8_t)a | (uint32_t)(uint8_t)b << 8 | (uint32_t)(uint8_t)c << 16 | (uint32_t)(uint8_t)d << 24; }
AVPixelFormat tt_av_raw_format(const AVCodecParameters *cp, bool *swap_uv)
{
    if (swap_uv) *swap_uv = false;
    if (cp->codec_type != AVMEDIA_TYPE_VIDEO || cp->codec_id != AV_CODEC_ID_RAWVIDEO) return AV_PIX_FMT_NONE;
    switch (cp->codec_tag) {
    case 0:   /* BI_RGB: 16 bits are 5-5-5 on Windows; 8 bits and less (palettes) are not handled */
        return cp->bits_per_coded_sample == 15 || cp->bits_per_coded_sample == 16 ? AV_PIX_FMT_RGB555LE
             : cp->bits_per_coded_sample == 24 ? AV_PIX_FMT_BGR24 : cp->bits_per_coded_sample == 32 ? AV_PIX_FMT_BGR0 : AV_PIX_FMT_NONE;
    case fcc('Y','U','Y','2'): case fcc('Y','U','Y','V'): return AV_PIX_FMT_YUYV422;
    case fcc('U','Y','V','Y'): return AV_PIX_FMT_UYVY422;
    case fcc('Y','V','Y','U'): return AV_PIX_FMT_YVYU422;
    case fcc('I','4','2','0'): case fcc('I','Y','U','V'): return AV_PIX_FMT_YUV420P;
    case fcc('Y','V','1','2'): if (swap_uv) *swap_uv = true; return AV_PIX_FMT_YUV420P;
    case fcc('N','V','1','2'): return AV_PIX_FMT_NV12;
    default: return AV_PIX_FMT_NONE;
    }
}
bool tt_av_raw_frame(const AVCodecParameters *cp, const AVPacket *pkt, AVFrame *f)
{
    bool swap_uv;
    AVPixelFormat pix = tt_av_raw_format(cp, &swap_uv);
    if (pix == AV_PIX_FMT_NONE || !pkt || !pkt->data || cp->width <= 0 || cp->height <= 0) return false;
    uint8_t *data[4]; int lines[4];
    int need = av.av_image_fill_arrays(data, lines, pkt->data, pix, cp->width, cp->height, 1);
    if (need <= 0 || pkt->size < need) return false;   /* truncated, or a dropped frame (an empty chunk) */
    if (cp->codec_tag == 0) {
        /* DIB rows are DWORD aligned; like FFmpeg's rawvideo decoder, packed rows when the packet is too short for that */
        int64_t aligned = ((int64_t)lines[0] + 3) & ~(int64_t)3;   /* lines[0] * height <= need: no overflow */
        if (aligned * cp->height <= pkt->size) lines[0] = (int)aligned;
        /* the AVI demuxer keeps |biHeight| and marks a bottom-up DIB (biHeight > 0) as rawvideo reads it */
        if (cp->extradata && cp->extradata_size >= 9 && !memcmp(cp->extradata + cp->extradata_size - 9, "BottomUp", 9)) {
            data[0] += (ptrdiff_t)lines[0] * (cp->height - 1);
            lines[0] = -lines[0];
        }
    }
    if (swap_uv) { uint8_t *x = data[1]; data[1] = data[2]; data[2] = x; }
    for (int i = 0; i < 4; i++) { f->data[i] = data[i]; f->linesize[i] = lines[i]; }
    f->extended_data = f->data;
    f->format = pix; f->width = cp->width; f->height = cp->height;
    f->pts = pkt->pts;
    f->best_effort_timestamp = pkt->pts != AV_NOPTS_VALUE ? pkt->pts : pkt->dts;
    f->duration = pkt->duration;
    return true;
}

/* ---- Annex B ---- */
static const uint8_t start_code[4] = { 0, 0, 0, 1 };
static void put_nal(std::vector<uint8_t> *out, const uint8_t *p, size_t n) { out->insert(out->end(), start_code, start_code + 4); out->insert(out->end(), p, p + n); }
void TtAvAnnexB::init(AVCodecID id, const uint8_t *e, int size)
{
    nal_len = 0; header.clear();
    if (!e || size <= 0) return;
    if (e[0] != 1) { header.assign(e, e + size); return; }   /* already Annex B */
    int i;
    if (id == AV_CODEC_ID_H264 && size >= 7) {
        nal_len = (e[4] & 3) + 1;
        i = 5;
        for (int set = 0; set < 2 && i < size; set++) {
            int n = set ? e[i] : e[i] & 0x1f;
            i++;
            while (n-- > 0 && size - i >= 2) {
                int len = e[i] << 8 | e[i + 1];
                i += 2;
                if (len > size - i) break;
                put_nal(&header, e + i, (size_t)len);
                i += len;
            }
        }
    } else if (id == AV_CODEC_ID_HEVC && size >= 23) {
        nal_len = (e[21] & 3) + 1;
        int arrays = e[22];
        i = 23;
        while (arrays-- > 0 && size - i >= 3) {
            int n = e[i + 1] << 8 | e[i + 2];
            i += 3;
            while (n-- > 0 && size - i >= 2) {
                int len = e[i] << 8 | e[i + 1];
                i += 2;
                if (len > size - i) break;
                put_nal(&header, e + i, (size_t)len);
                i += len;
            }
        }
    }
}
void TtAvAnnexB::convert(const uint8_t *p, int n, std::vector<uint8_t> *out, bool key) const
{
    out->clear();
    if (!p || n <= 0) return;
    if (!nal_len) { out->assign(p, p + n); return; }
    if (key) out->insert(out->end(), header.begin(), header.end());   /* parameter sets before each IDR frame */
    int i = 0;
    while (nal_len <= n - i) {
        uint32_t len = 0;
        for (int k = 0; k < nal_len; k++) len = len << 8 | p[i + k];
        i += nal_len;
        if (len > (uint32_t)(n - i)) break;
        put_nal(out, p + i, len);
        i += (int)len;
    }
}

IMFMediaType_ *tt_av_native_type(AVStream *st, const TtAvAnnexB *annexb)
{
    AVCodecParameters *cp = st->codecpar;
    IMFMediaType_ *t = nullptr;
    if (tt_mf_create_media_type(&t) < 0 || !t) return nullptr;
    if (cp->codec_type == AVMEDIA_TYPE_VIDEO) {
        GUID sub = tt_av_video_subtype(cp->codec_id, cp->codec_tag);
        t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        t->SetGUID(MF_MT_SUBTYPE, sub);
        t->SetUINT64(MF_MT_FRAME_SIZE, (ULONGLONG)cp->width << 32 | (UINT)cp->height);
        AVRational fr = st->avg_frame_rate.num ? st->avg_frame_rate : st->r_frame_rate;
        if (fr.num && fr.den) t->SetUINT64(MF_MT_FRAME_RATE, (ULONGLONG)fr.num << 32 | (UINT)fr.den);
        AVRational par = st->sample_aspect_ratio.num ? st->sample_aspect_ratio
                       : (cp->sample_aspect_ratio.num ? cp->sample_aspect_ratio : AVRational{ 1, 1 });
        t->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, (ULONGLONG)par.num << 32 | (UINT)par.den);
        t->SetUINT32(MF_MT_INTERLACE_MODE, 2 /* MFVideoInterlace_Progressive */);
        if (cp->codec_id == AV_CODEC_ID_H264 || cp->codec_id == AV_CODEC_ID_HEVC) {
            if (annexb && !annexb->header.empty()) t->SetBlob(MF_MT_MPEG_SEQUENCE_HEADER, annexb->header.data(), (UINT)annexb->header.size());
            if (cp->profile > 0) t->SetUINT32(MF_MT_MPEG2_PROFILE, (UINT)cp->profile);
            if (cp->level > 0) t->SetUINT32(MF_MT_MPEG2_LEVEL, (UINT)cp->level);
        } else if (cp->extradata && cp->extradata_size > 0) t->SetBlob(MF_MT_USER_DATA, cp->extradata, (UINT)cp->extradata_size);
    } else {
        int bits;
        GUID sub = tt_av_audio_subtype(cp->codec_id, &bits);
        UINT ch = (UINT)cp->ch_layout.nb_channels;
        t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
        t->SetGUID(MF_MT_SUBTYPE, sub);
        t->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
        t->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, (UINT)cp->sample_rate);
        if (cp->ch_layout.order == AV_CHANNEL_ORDER_NATIVE && cp->ch_layout.u.mask && cp->ch_layout.u.mask <= 0xFFFFFFFFULL)
            t->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, (UINT)cp->ch_layout.u.mask);
        if (bits) {
            t->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, (UINT)bits);
            t->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, (UINT)(bits / 8 * ch));
            t->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (UINT)(bits / 8 * ch * cp->sample_rate));
            t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        } else if (cp->codec_id == AV_CODEC_ID_AAC) {
            /* Windows' layout: the HEAACWAVEINFO fields after WAVEFORMATEX, then AudioSpecificConfig */
            std::vector<uint8_t> ud(12, 0);
            ud[2] = 0xFE;   /* wAudioProfileLevelIndication: unknown */
            if (cp->extradata && cp->extradata_size > 0)
                ud.insert(ud.end(), cp->extradata, cp->extradata + cp->extradata_size);
            t->SetBlob(MF_MT_USER_DATA, ud.data(), (UINT)ud.size());
            t->SetUINT32(MF_MT_AAC_PAYLOAD_TYPE, 0);
            t->SetUINT32(MF_MT_AAC_AUDIO_PROFILE_LEVEL_INDICATION, 0xFE);
            t->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            t->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, 1);
            if (cp->bit_rate) t->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (UINT)(cp->bit_rate / 8));
        } else {
            if (cp->extradata && cp->extradata_size > 0) t->SetBlob(MF_MT_USER_DATA, cp->extradata, (UINT)cp->extradata_size);
            if (cp->block_align) t->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, (UINT)cp->block_align);
            if (cp->bit_rate) t->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (UINT)(cp->bit_rate / 8));
        }
    }
    if (cp->bit_rate) t->SetUINT32(MF_MT_AVG_BITRATE, (UINT)cp->bit_rate);
    return t;
}

/* ---- uncompressed output ---- */
void TtAvOut::reset()
{
    if (sws) { if (av.sws_freeContext) av.sws_freeContext(sws); sws = nullptr; }
    if (swr) { if (av.swr_free) av.swr_free(&swr); else swr = nullptr; }
    sws_w = sws_h = sws_dw = sws_dh = 0;
    sws_fmt = -1;
    next_ts = -1;
}

static bool pix_stride_and_size(AVPixelFormat pix, UINT w, UINT h, UINT *stride_out, UINT *size_out)
{
    *stride_out = 0; *size_out = 0;
    if (!w || !h || w > (UINT)INT_MAX || h > (UINT)INT_MAX) return false;
    if (tt_av_load()) {
        int lines[4] = {};
        if (av.av_image_fill_linesizes(lines, pix, (int)w) < 0 || lines[0] <= 0) return false;
        int sz = av.av_image_get_buffer_size(pix, (int)w, (int)h, 1);
        if (sz <= 0) return false;
        *stride_out = (UINT)lines[0];
        *size_out = (UINT)sz;
        return true;
    }
    uint64_t stride = 0, size = 0;
    uint64_t wh = (uint64_t)w * h;
    switch (pix) {
    case AV_PIX_FMT_NV12:
    case AV_PIX_FMT_YUV420P:
        stride = w;
        size = wh + (((uint64_t)w + 1) / 2) * (((uint64_t)h + 1) / 2) * 2;
        break;
    case AV_PIX_FMT_NV16:
        stride = w;
        size = wh + (((uint64_t)w + 1) / 2) * h * 2;
        break;
    case AV_PIX_FMT_YUV410P:
        stride = w;
        size = wh + (((uint64_t)w + 3) / 4) * (((uint64_t)h + 3) / 4) * 2;
        break;
    case AV_PIX_FMT_GRAY8:
        stride = w; size = wh; break;
    case AV_PIX_FMT_YUYV422:
    case AV_PIX_FMT_UYVY422:
    case AV_PIX_FMT_YVYU422:
    case AV_PIX_FMT_RGB565LE:
    case AV_PIX_FMT_RGB555LE:
        stride = (uint64_t)w * 2; size = wh * 2; break;
    case AV_PIX_FMT_BGR24:
    case AV_PIX_FMT_RGB24:
        stride = (uint64_t)w * 3; size = wh * 3; break;
    default:
        stride = (uint64_t)w * 4; size = wh * 4; break;
    }
    if (!stride || !size || stride > UINT32_MAX || size > UINT32_MAX) return false;
    *stride_out = (UINT)stride;
    *size_out = (UINT)size;
    return true;
}

HRESULT tt_av_output_type(IMFMediaType_ *want, IMFMediaType_ *native, TtAvOut *o, IMFMediaType_ **full)
{
    if (!full || !o) return E_POINTER;
    *full = nullptr;
    if (!want || !native || !tt_probe_com_slots(want, { 10, 32 }, true) || !tt_probe_com_slots(native, { 7, 8, 10 }, true))
        return E_INVALIDARG;
    GUID major{}, sub{}, nmajor{};
    {
        HRESULT hr1 = mfav_get_guid(want, MF_MT_MAJOR_TYPE, &major);
        if (hr1 == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (hr1 < 0) return MF_E_INVALIDMEDIATYPE;
        HRESULT hr2 = mfav_get_guid(want, MF_MT_SUBTYPE, &sub);
        if (hr2 == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (hr2 < 0) return MF_E_INVALIDMEDIATYPE;
        HRESULT hr3 = mfav_get_guid(native, MF_MT_MAJOR_TYPE, &nmajor);
        if (hr3 == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (hr3 < 0 || !tt_guid_eq(major, nmajor)) return MF_E_INVALIDMEDIATYPE;
    }
    IMFMediaType_ *t = nullptr;
    if (tt_mf_create_media_type(&t) < 0 || !t) return E_OUTOFMEMORY;
    tt::UnwindUndo t_unwind(t, [](void *p) { static_cast<IMFMediaType_ *>(p)->Release(); });
    { tt::AppCall app; want->CopyAllItems(t); }
    o->set_format(TtAvOut{});
    if (tt_guid_eq(major, MFMediaType_Video)) {
        bool swap;
        AVPixelFormat pix = tt_av_pixel_format(sub, &swap);
        if (pix == AV_PIX_FMT_NONE) { t_unwind.end(); t->Release(); return MF_E_INVALIDMEDIATYPE; }
        ULONGLONG fs = 0, v = 0;
        if (t->GetUINT64(MF_MT_FRAME_SIZE, &fs) < 0 || !fs) {
            HRESULT ghr = mfav_get_u64(native, MF_MT_FRAME_SIZE, &fs);
            if (ghr == E_OUTOFMEMORY) { t_unwind.end(); t->Release(); return E_OUTOFMEMORY; }
            if (ghr >= 0) t->SetUINT64(MF_MT_FRAME_SIZE, fs);
        }
        UINT w = (UINT)(fs >> 32), h = (UINT)fs;
        if (!w || !h) { t_unwind.end(); t->Release(); return MF_E_INVALIDMEDIATYPE; }
        if (t->GetUINT64(MF_MT_FRAME_RATE, &v) < 0) {
            HRESULT ghr = mfav_get_u64(native, MF_MT_FRAME_RATE, &v);
            if (ghr == E_OUTOFMEMORY) { t_unwind.end(); t->Release(); return E_OUTOFMEMORY; }
            if (ghr >= 0) t->SetUINT64(MF_MT_FRAME_RATE, v);
        }
        if (t->GetUINT64(MF_MT_PIXEL_ASPECT_RATIO, &v) < 0) t->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, (ULONGLONG)1 << 32 | 1);
        UINT stride = 0, size = 0;
        if (!pix_stride_and_size(pix, w, h, &stride, &size)) { t_unwind.end(); t->Release(); return MF_E_INVALIDMEDIATYPE; }
        UINT existing_stride = 0;
        bool have_stride = t->GetUINT32(MF_MT_DEFAULT_STRIDE, &existing_stride) >= 0 && existing_stride != 0;
        if (!have_stride) t->SetUINT32(MF_MT_DEFAULT_STRIDE, stride);
        t->SetUINT32(MF_MT_SAMPLE_SIZE, size);
        t->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
        t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        t->SetUINT32(MF_MT_INTERLACE_MODE, 2);
        o->video = true; o->pix = pix; o->swap_uv = swap; o->w = (int)w; o->h = (int)h;
        o->flip_out = have_stride && ((int32_t)existing_stride < 0);
        o->src_x = o->src_y = o->src_w = o->src_h = 0;
        o->dst_x = o->dst_y = o->dst_w = o->dst_h = 0;
    } else if (tt_guid_eq(major, MFMediaType_Audio)) {
        UINT bits = 0, ch = 0, rate = 0;
        bool fl = tt_guid_eq(sub, MFAudioFormat_Float);
        if (!fl && !tt_guid_eq(sub, MFAudioFormat_PCM)) { t_unwind.end(); t->Release(); return MF_E_INVALIDMEDIATYPE; }
        if (t->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bits) < 0 || !bits) bits = fl ? 32 : 16;
        AVSampleFormat sfmt = fl ? (bits == 64 ? AV_SAMPLE_FMT_DBL : bits == 32 ? AV_SAMPLE_FMT_FLT : AV_SAMPLE_FMT_NONE)
                                 : bits == 8 ? AV_SAMPLE_FMT_U8 : bits == 32 ? AV_SAMPLE_FMT_S32 : bits == 16 ? AV_SAMPLE_FMT_S16 : AV_SAMPLE_FMT_NONE;
        if (sfmt == AV_SAMPLE_FMT_NONE) { t_unwind.end(); t->Release(); return MF_E_INVALIDMEDIATYPE; }
        if (t->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch) < 0 || !ch) {
            if (mfav_get_u32(native, MF_MT_AUDIO_NUM_CHANNELS, &ch) == E_OUTOFMEMORY) { t_unwind.end(); t->Release(); return E_OUTOFMEMORY; }
        }
        if (t->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) < 0 || !rate) {
            if (mfav_get_u32(native, MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate) == E_OUTOFMEMORY) { t_unwind.end(); t->Release(); return E_OUTOFMEMORY; }
        }
        if (!ch || !rate || ch > 64) { t_unwind.end(); t->Release(); return MF_E_INVALIDMEDIATYPE; }
        uint64_t ba = (uint64_t)(bits / 8) * ch;
        uint64_t avg = ba * rate;
        if (!ba || ba > UINT32_MAX || avg > UINT32_MAX) { t_unwind.end(); t->Release(); return MF_E_INVALIDMEDIATYPE; }
        UINT mask = 0;
        if (t->GetUINT32(MF_MT_AUDIO_CHANNEL_MASK, &mask) < 0 || !mask) {
            UINT nch = 0, nmask = 0;
            HRESULT nhr = mfav_get_u32(native, MF_MT_AUDIO_NUM_CHANNELS, &nch);
            if (nhr == E_OUTOFMEMORY) { t_unwind.end(); t->Release(); return E_OUTOFMEMORY; }
            if (nhr >= 0 && nch == ch) {
                if (mfav_get_u32(native, MF_MT_AUDIO_CHANNEL_MASK, &nmask) == E_OUTOFMEMORY) { t_unwind.end(); t->Release(); return E_OUTOFMEMORY; }
            }
            mask = nmask;
        }
        if (mask && (UINT)__builtin_popcount(mask) == ch) t->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, mask);
        else mask = 0;
        t->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
        t->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
        t->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
        t->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, (UINT)ba);
        t->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (UINT)avg);
        t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        o->video = false; o->sfmt = sfmt; o->rate = (int)rate; o->channels = (int)ch; o->channel_mask = mask;
    } else { t_unwind.end(); t->Release(); return MF_E_INVALIDMEDIATYPE; }
    t_unwind.end();
    *full = t;
    return S_OK;
}

LONGLONG tt_av_to_100ns(int64_t t, AVRational tb)
{
    if (t == AV_NOPTS_VALUE || !tb.den) return 0;
    return (LONGLONG)(t * (double)tb.num * 1e7 / tb.den);
}
HRESULT tt_av_sample(const uint8_t *data, size_t n, LONGLONG ts, LONGLONG dur, IMFSample_ **out)
{
    if (n != (DWORD)n) return E_INVALIDARG;   /* the buffer length is a DWORD */
    IMFMediaBuffer_ *b = nullptr;
    HRESULT hr = tt_mf_create_memory_buffer((DWORD)n, &b);
    if (hr < 0) return hr;   /* E_OUTOFMEMORY: a big packet in a 32-bit process */
    BYTE *p = nullptr;
    if (b->Lock(&p, nullptr, nullptr) < 0) { b->Release(); return E_FAIL; }
    if (n) memcpy(p, data, n);
    b->Unlock();
    b->SetCurrentLength((DWORD)n);
    IMFSample_ *smp = nullptr;
    hr = tt_mf_create_sample(&smp);
    if (hr < 0) { b->Release(); return hr; }
    smp->AddBuffer(b);
    b->Release();
    smp->SetSampleTime(ts);
    if (dur > 0) smp->SetSampleDuration(dur);
    *out = smp;
    return S_OK;
}

void tt_av_scale(SwsContext *c, const uint8_t *const src[4], const int src_lines[4], int src_h,
                 AVPixelFormat pix, int dw, int dh, uint8_t *const dst[4], const int dst_lines[4],
                 std::vector<uint8_t> *scratch)
{
    /* The SIMD writers of 8-bit planes store 16 bytes at a time and are exact only in the last two rows: they spill
     * into what follows a narrow row, a border, or (bottom-up) the row above. Packed formats are written exactly. */
    bool planes = dst[1] || pix == AV_PIX_FMT_GRAY8;
    if (!planes || (dst_lines[0] == dw && dw >= 64 && !(dw & 3) /* 4:1:0 to 4:2:0 doubles whole chroma bytes */ && pix != AV_PIX_FMT_YUV410P /* chroma rows end 4 lines early */)) {
        av.sws_scale(c, src, src_lines, 0, src_h, dst, dst_lines);
        return;
    }
    if (dw <= 0 || dh <= 0) return;
    int row[4] = {}, lines[4] = {}, rows[4] = {};
    if (av.av_image_fill_linesizes(row, pix, dw) < 0) return;
    int vs = pix == AV_PIX_FMT_NV12 || pix == AV_PIX_FMT_YUV420P ? 2 : pix == AV_PIX_FMT_YUV410P ? 4 : 1;
    size_t off[4] = {}, size = 0;
    for (int i = 0; i < 4 && dst[i]; i++) {
        if (row[i] < 0 || row[i] > INT_MAX - 79) return;
        lines[i] = (row[i] + 16 + 63) & ~63;
        rows[i] = i ? (int)(((int64_t)dh + vs - 1) / vs) : dh;
        off[i] = size;
        size_t plane_sz = 0;
        if (!tt::checked_mul((size_t)lines[i], (size_t)rows[i], &plane_sz) || !tt::checked_add(size, plane_sz, &size)) return;
    }
    size_t alloc_sz = size ? size : 1;
    uint8_t *img = nullptr;
    bool own_img = false;
    if (scratch) {
        if (scratch->size() < alloc_sz) {
            if (!tt::try_vec_grow(*scratch, alloc_sz)) return;
            scratch->resize(alloc_sz);
        }
        img = scratch->data();
    } else {
        img = (uint8_t *)malloc(alloc_sz);
        if (!img) return;
        own_img = true;
    }
    uint8_t *tmp[4] = {};
    for (int i = 0; i < 4 && dst[i]; i++) tmp[i] = img + off[i];
    av.sws_scale(c, src, src_lines, 0, src_h, tmp, lines);
    for (int i = 0; i < 4 && dst[i]; i++)
        for (int y = 0; y < rows[i]; y++)
            memcpy(dst[i] + (ptrdiff_t)y * dst_lines[i], tmp[i] + (size_t)y * (size_t)lines[i], (size_t)row[i]);
    if (own_img) free(img);
}
BYTE *tt_av_guard_2d(AVPixelFormat pix, int w, int h, BYTE *scan0, LONG pitch, std::vector<uint8_t> &keep)
{
    if (!scan0 || w <= 0 || h <= 0 || pitch == 0 || pitch == (LONG)INT32_MIN) return nullptr;
    if (pitch < 0 && (pix == AV_PIX_FMT_NV12 || pix == AV_PIX_FMT_YUV420P)) return nullptr;
    int row[4] = {};
    if (av.av_image_fill_linesizes(row, pix, w) < 0 || row[0] < 0 || row[1] < 0) return nullptr;
    uint64_t line = pitch < 0 ? (uint64_t)(-(int64_t)pitch) : (uint64_t)pitch;
    uint64_t ch = ((uint64_t)h + 1) / 2;
    uint64_t n = 0, tmp1 = 0, tmp2 = 0;
    /* up to the last row's last pixel: the rest of that line need not exist */
    if (pix == AV_PIX_FMT_NV12) {
        if (!tt::checked_mul(line, (uint64_t)h + ch - 1, &tmp1) || !tt::checked_add(tmp1, (uint64_t)row[1], &n)) return nullptr;
    } else if (pix == AV_PIX_FMT_YUV420P) {
        if (!tt::checked_mul(line, (uint64_t)h, &tmp1) || !tt::checked_mul(line / 2, 2 * ch - 1, &tmp2) ||
            !tt::checked_add(tmp1, tmp2, &tmp1) || !tt::checked_add(tmp1, (uint64_t)row[1], &n)) return nullptr;
    } else {
        if (!tt::checked_mul(line, (uint64_t)(h - 1), &tmp1) || !tt::checked_add(tmp1, (uint64_t)row[0], &n)) return nullptr;
    }
    uint64_t top64 = 0;
    if (pitch < 0 && !tt::checked_mul(line, (uint64_t)(h - 1), &top64)) return nullptr;
    if (n > (uint64_t)SIZE_MAX || top64 > (uint64_t)PTRDIFF_MAX || (uintptr_t)scan0 < (uintptr_t)top64) return nullptr;
    ptrdiff_t top = (ptrdiff_t)top64;   /* bottom-up: scan0 is the last row in memory */
    if (!tt_mem_readable(scan0 - top, (size_t)n)) return nullptr;
    return (BYTE *)tt_overread_guard(scan0 - top, (size_t)n, keep) + top;
}
template <typename P>
static void shift_video_planes(AVPixelFormat fmt, P *planes[4], const int lines[4], int x, int y, int frame_w)
{
    if (!x && !y) return;
    const AVPixFmtDescriptor *desc = av_pix_fmt_desc_get_fn ? av_pix_fmt_desc_get_fn(fmt) : nullptr;
    if (desc && !(desc->flags & AV_PIX_FMT_FLAG_BITSTREAM)) {
        if (!planes[1]) {
            int step = desc->comp[0].step;
            if (step <= 0 && frame_w > 0) step = (lines[0] >= 0 ? lines[0] : -lines[0]) / frame_w;
            int ax = desc->log2_chroma_w ? (x & ~((1 << desc->log2_chroma_w) - 1)) : x;
            planes[0] += (ptrdiff_t)y * lines[0] + (ptrdiff_t)ax * step;
            return;
        }
        bool shifted[4] = {};
        for (int c = 0; c < desc->nb_components; c++) {
            int p = desc->comp[c].plane;
            if (p < 0 || p >= 4 || shifted[p] || !planes[p]) continue;
            shifted[p] = true;
            bool is_chroma = !(desc->flags & AV_PIX_FMT_FLAG_RGB) && (c == 1 || c == 2);
            int px = is_chroma ? (x >> desc->log2_chroma_w) : x;
            int py = is_chroma ? (y >> desc->log2_chroma_h) : y;
            planes[p] += (ptrdiff_t)py * lines[p] + (ptrdiff_t)px * desc->comp[c].step;
        }
        return;
    }
    if (!planes[1] && frame_w > 0) {
        int bpp = (lines[0] >= 0 ? lines[0] : -lines[0]) / frame_w;
        planes[0] += (ptrdiff_t)y * lines[0] + (ptrdiff_t)x * bpp;
    }
}
static bool av_swr_input_matches(SwrContext *swr, const AVFrame *f)
{
    if (!swr || !av_opt_get_int_fn || !av_opt_get_sample_fmt_fn || !av_opt_get_chlayout_fn || !av_channel_layout_compare_fn)
        return false;
    int64_t rate = 0;
    AVSampleFormat fmt = AV_SAMPLE_FMT_NONE;
    AVChannelLayout ch = {};
    if (av_opt_get_int_fn(swr, "in_sample_rate", 0, &rate) < 0 || rate != f->sample_rate) return false;
    if (av_opt_get_sample_fmt_fn(swr, "in_sample_fmt", 0, &fmt) < 0 || fmt != (AVSampleFormat)f->format) return false;
    if (av_opt_get_chlayout_fn(swr, "in_chlayout", 0, &ch) < 0) return false;
    bool same = av_channel_layout_compare_fn(&ch, &f->ch_layout) == 0;
    av.av_channel_layout_uninit(&ch);
    return same;
}
static bool try_direct_plane_copy(AVPixelFormat pix, int dw, int dh,
                                  const uint8_t *const src[4], const int src_lines[4],
                                  uint8_t *const dst[4], const int dst_lines[4])
{
    int row[4] = {};
    if (av.av_image_fill_linesizes(row, pix, dw) < 0) return false;
    const AVPixFmtDescriptor *desc = av_pix_fmt_desc_get_fn ? av_pix_fmt_desc_get_fn(pix) : nullptr;
    if (desc && (desc->flags & AV_PIX_FMT_FLAG_BITSTREAM)) return false;
    int vs = 1;
    if (desc && !(desc->flags & AV_PIX_FMT_FLAG_RGB)) vs = 1 << desc->log2_chroma_h;
    else if (pix == AV_PIX_FMT_NV12 || pix == AV_PIX_FMT_YUV420P) vs = 2;
    else if (pix == AV_PIX_FMT_YUV410P) vs = 4;
    for (int i = 0; i < 4 && dst[i]; i++) {
        if (!src[i] || row[i] <= 0) return false;
        int rows = (i == 1 || i == 2) ? (int)(((int64_t)dh + vs - 1) / vs) : dh;
        if (src_lines[i] == dst_lines[i] && dst_lines[i] == row[i]) {
            memcpy(dst[i], src[i], (size_t)row[i] * (size_t)rows);
        } else {
            for (int y = 0; y < rows; y++)
                memcpy(dst[i] + (ptrdiff_t)y * dst_lines[i], src[i] + (ptrdiff_t)y * src_lines[i], (size_t)row[i]);
        }
    }
    return true;
}

static HRESULT av_convert_video_into(TtAvOut &o, AVFrame *f, BYTE *p, int size, bool flip)
{
    auto is_422 = [](int pf) {
        if (const AVPixFmtDescriptor *d = av_pix_fmt_desc_get_fn ? av_pix_fmt_desc_get_fn((AVPixelFormat)pf) : nullptr)
            return d->log2_chroma_w == 1 && d->log2_chroma_h == 0;
        return pf == AV_PIX_FMT_YUYV422 || pf == AV_PIX_FMT_UYVY422 || pf == AV_PIX_FMT_YVYU422 || pf == AV_PIX_FMT_NV16
#if LIBAVUTIL_VERSION_INT >= AV_VERSION_INT(59, 0, 100)
            || pf == AV_PIX_FMT_Y216LE
#endif
            ;
    };
    int sx = o.src_x, sy = o.src_y, sw = o.src_w ? o.src_w : f->width, sh = o.src_h ? o.src_h : f->height;
    if (sx < 0 || sy < 0 || sw <= 0 || sh <= 0 || (int64_t)sx + sw > f->width || (int64_t)sy + sh > f->height) {
        sx = 0; sy = 0; sw = f->width; sh = f->height;
    }
    if (is_422(f->format)) {
        sx &= ~1;
        sw &= ~1;
        if (sw <= 0 || (int64_t)sx + sw > f->width) { sx = 0; sw = f->width & ~1; }
        if (sw <= 0) return E_FAIL;
    }
    int dx = o.dst_x, dy = o.dst_y, dw = o.dst_w ? o.dst_w : o.w, dh = o.dst_h ? o.dst_h : o.h;
    if (dx < 0 || dy < 0 || dw <= 0 || dh <= 0 || (int64_t)dx + dw > o.w || (int64_t)dy + dh > o.h) {
        dx = 0; dy = 0; dw = o.w; dh = o.h;
    }
    if (is_422(o.pix)) {
        dx &= ~1;
        dw &= ~1;
        if (dw <= 0 || (int64_t)dx + dw > o.w) { dx = 0; dw = o.w & ~1; }
        if (dw <= 0) return E_FAIL;
    }
    if (dx != 0 || dy != 0 || dw != o.w || dh != o.h) memset(p, 0, (size_t)size);
    uint8_t *planes[4] = {}; int lines[4] = {};
    av.av_image_fill_arrays(planes, lines, p, o.pix, o.w, o.h, 1);
    if (o.swap_uv) { uint8_t *x = planes[1]; planes[1] = planes[2]; planes[2] = x; }
    if (flip && planes[0] && !planes[1]) {
        planes[0] += (ptrdiff_t)lines[0] * (o.h - 1);
        lines[0] = -lines[0];
    }
    shift_video_planes(o.pix, planes, lines, dx, dy, o.w);
    const uint8_t *src_planes[4] = { f->data[0], f->data[1], f->data[2], f->data[3] };
    int src_lines[4] = { f->linesize[0], f->linesize[1], f->linesize[2], f->linesize[3] };
    shift_video_planes((AVPixelFormat)f->format, src_planes, src_lines, sx, sy, f->width);

    /* Fast path: identical pixel format & dimensions with aligned offsets bypasses sws_scale completely. */
    bool direct_ok = ((AVPixelFormat)f->format == o.pix && sw == dw && sh == dh &&
                      (!planes[1] || ((!sx && !sy) || (o.pix != AV_PIX_FMT_YUV410P && !(sx & 1) && !(sy & 1)))));
    if (direct_ok && try_direct_plane_copy(o.pix, dw, dh, src_planes, src_lines, planes, lines))
        return S_OK;

    if (o.sws && (o.sws_w != sw || o.sws_h != sh || o.sws_dw != dw || o.sws_dh != dh || o.sws_fmt != f->format)) {
        av.sws_freeContext(o.sws); o.sws = nullptr;
    }
    if (!o.sws) {
        bool unscaled_to_rgb = (sw == dw && sh == dh) &&
            (o.pix == AV_PIX_FMT_BGRA || o.pix == AV_PIX_FMT_BGR0 || o.pix == AV_PIX_FMT_RGBA ||
             o.pix == AV_PIX_FMT_RGB0 || o.pix == AV_PIX_FMT_BGR24 || o.pix == AV_PIX_FMT_RGB24 ||
             o.pix == AV_PIX_FMT_RGB555LE || o.pix == AV_PIX_FMT_RGB565LE);
        o.sws = av.sws_getContext(sw, sh, (AVPixelFormat)f->format, dw, dh, o.pix,
            unscaled_to_rgb ? SWS_POINT : SWS_BILINEAR, nullptr, nullptr, nullptr);
        o.sws_w = sw; o.sws_h = sh; o.sws_dw = dw; o.sws_dh = dh; o.sws_fmt = f->format;
    }
    if (!o.sws) return E_FAIL;
    tt_av_scale(o.sws, src_planes, src_lines, sh, o.pix, dw, dh, planes, lines, &o.scale_tmp);
    return S_OK;
}

static void av_video_timing(AVFrame *f, AVRational tb, AVRational fps, LONGLONG *ts_out, LONGLONG *dur_out)
{
    int64_t pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
    *ts_out = tt_av_to_100ns(pts, tb);
    if (f->duration > 0) *dur_out = tt_av_to_100ns(f->duration, tb);
    else if (fps.num > 0 && fps.den > 0) *dur_out = (LONGLONG)((10000000ULL * (uint64_t)fps.den + (uint64_t)fps.num / 2) / (uint64_t)fps.num);
    else *dur_out = 0;
}

HRESULT tt_av_convert_video_raw(TtAvOut &o, AVFrame *f, AVRational tb, AVRational fps, tt::TryBuf &dst_buf, LONGLONG *ts_out, LONGLONG *dur_out, bool flip)
{
    if (!o.video || f->width <= 0 || f->height <= 0 || o.w <= 0 || o.h <= 0 || o.pix == AV_PIX_FMT_NONE) return E_FAIL;
    int size = av.av_image_get_buffer_size(o.pix, o.w, o.h, 1);
    if (size <= 0) return E_FAIL;
    if (!dst_buf.resize((size_t)size)) return E_OUTOFMEMORY;
    HRESULT hr = av_convert_video_into(o, f, dst_buf.bytes(), size, flip);
    if (hr < 0) return hr;
    av_video_timing(f, tb, fps, ts_out, dur_out);
    return S_OK;
}

HRESULT tt_av_convert(TtAvOut &o, AVFrame *f, AVRational tb, AVRational fps, IMFSample_ **out, bool flip)
{
    *out = nullptr;
    int64_t pts = f->best_effort_timestamp != AV_NOPTS_VALUE ? f->best_effort_timestamp : f->pts;
    if (o.video) {
        if (f->width <= 0 || f->height <= 0 || o.w <= 0 || o.h <= 0 || o.pix == AV_PIX_FMT_NONE) return E_FAIL;
        int size = av.av_image_get_buffer_size(o.pix, o.w, o.h, 1);
        if (size <= 0) return E_FAIL;
        IMFMediaBuffer_ *b = nullptr;
        HRESULT hr = tt_mf_create_memory_buffer((DWORD)size, &b);
        if (hr < 0) return hr;
        BYTE *p = nullptr;
        if (b->Lock(&p, nullptr, nullptr) < 0) { b->Release(); return E_FAIL; }
        hr = av_convert_video_into(o, f, p, size, flip);
        b->Unlock();
        if (hr < 0) { b->Release(); return hr; }
        b->SetCurrentLength((DWORD)size);
        IMFSample_ *smp = nullptr;
        hr = tt_mf_create_sample(&smp);
        if (hr < 0) { b->Release(); return hr; }
        smp->AddBuffer(b);
        b->Release();
        LONGLONG ts = 0, dur = 0;
        av_video_timing(f, tb, fps, &ts, &dur);
        smp->SetSampleTime(ts);
        if (dur > 0) smp->SetSampleDuration(dur);
        smp->SetUINT32(MFSampleExtension_CleanPoint, 1);
        *out = smp;
        return S_OK;
    }
    if (f->sample_rate <= 0 || f->ch_layout.nb_channels <= 0 || f->format < 0) return E_FAIL;
    if (o.swr && !av_swr_input_matches(o.swr, f)) av.swr_free(&o.swr);
    if (!o.swr) {
        AVChannelLayout out_layout;
        tt_av_set_ch_layout(&out_layout, o.channels, o.channel_mask);
        int r = av.swr_alloc_set_opts2(&o.swr, &out_layout, o.sfmt, o.rate, &f->ch_layout, (AVSampleFormat)f->format, f->sample_rate, 0, nullptr);
        av.av_channel_layout_uninit(&out_layout);
        if (r < 0 || av.swr_init(o.swr) < 0) { if (o.swr) av.swr_free(&o.swr); return E_FAIL; }
    }
    int bps = av.av_get_bytes_per_sample(o.sfmt) * o.channels;
    int out_n = av.swr_get_out_samples(o.swr, f->nb_samples);
    if (bps <= 0 || o.rate <= 0 || out_n < 0 || out_n > INT_MAX - 32) return E_FAIL;
    int max = out_n + 32;
    if ((size_t)max > SIZE_MAX / (size_t)bps) return E_FAIL;
    size_t need = (size_t)max * (size_t)bps;
    if (need > 0xFFFFFFFFu) return E_OUTOFMEMORY;
    IMFMediaBuffer_ *b = nullptr;
    HRESULT hr = tt_mf_create_memory_buffer((DWORD)need, &b);
    if (hr < 0) return hr;
    BYTE *p = nullptr;
    if (b->Lock(&p, nullptr, nullptr) < 0) { b->Release(); return E_FAIL; }
    uint8_t *outp = p;
    int got = av.swr_convert(o.swr, &outp, max, (const uint8_t **)f->extended_data, f->nb_samples);
    b->Unlock();
    if (got < 0) { b->Release(); return E_FAIL; }
    b->SetCurrentLength((DWORD)((size_t)got * (size_t)bps));
    IMFSample_ *smp = nullptr;
    hr = tt_mf_create_sample(&smp);
    if (hr < 0) { b->Release(); return hr; }
    smp->AddBuffer(b);
    b->Release();
    LONGLONG ts = pts != AV_NOPTS_VALUE ? tt_av_to_100ns(pts, tb) : o.next_ts >= 0 ? o.next_ts : 0;
    LONGLONG dur = (LONGLONG)((double)got * 1e7 / o.rate);
    o.next_ts = ts + dur;
    smp->SetSampleTime(ts);
    if (dur > 0) smp->SetSampleDuration(dur);
    smp->SetUINT32(MFSampleExtension_CleanPoint, 1);
    *out = smp;
    return S_OK;
}
#endif
