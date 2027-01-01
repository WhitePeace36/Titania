/*
 * Shared PipeWire ScreenCast video stream client (src/util/screencast_pw.h),
 * usable by both Windows.Graphics.Capture (src/winrt_classes_ext.cpp) and
 * DXGI IDXGIOutputDuplication (src/dxgi*.cpp).
 *
 * Pure Wayland + PipeWire (libpipewire-0.3.so.0 loaded via dlopen): ZERO X11.
 * Fast-fails in 0ms when headless / inside bwrap (PIPEWIRE_REMOTE=titania-no-such-server
 * or missing libpipewire).
 */
#pragma once
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <vector>
#include "titania.h"
#include "nested_suspend.h"
#include "try_alloc.h"
#include <pipewire/pipewire.h>
#include <spa/param/video/format-utils.h>

namespace tt_screencast {

struct PwApi {
    void (*pw_init)(int *, char ***);
    struct pw_thread_loop *(*pw_thread_loop_new)(const char *, const struct spa_dict *);
    void (*pw_thread_loop_destroy)(struct pw_thread_loop *);
    int (*pw_thread_loop_start)(struct pw_thread_loop *);
    void (*pw_thread_loop_stop)(struct pw_thread_loop *);
    void (*pw_thread_loop_lock)(struct pw_thread_loop *);
    void (*pw_thread_loop_unlock)(struct pw_thread_loop *);
    struct pw_loop *(*pw_thread_loop_get_loop)(struct pw_thread_loop *);
    struct pw_context *(*pw_context_new)(struct pw_loop *, struct pw_properties *, size_t);
    void (*pw_context_destroy)(struct pw_context *);
    struct pw_core *(*pw_context_connect_fd)(struct pw_context *, int, struct pw_properties *, size_t);
    int (*pw_core_disconnect)(struct pw_core *);
    struct pw_properties *(*pw_properties_new)(const char *, ...);
    struct pw_stream *(*pw_stream_new)(struct pw_core *, const char *, struct pw_properties *);
    void (*pw_stream_add_listener)(struct pw_stream *, struct spa_hook *, const struct pw_stream_events *, void *);
    int (*pw_stream_connect)(struct pw_stream *, enum spa_direction, uint32_t, enum pw_stream_flags,
                             const struct spa_pod **, uint32_t);
    void (*pw_stream_destroy)(struct pw_stream *);
    struct pw_buffer *(*pw_stream_dequeue_buffer)(struct pw_stream *);
    int (*pw_stream_queue_buffer)(struct pw_stream *, struct pw_buffer *);
    bool ok = false;
};

static inline bool pw_env_headless()
{
    const char *rem = getenv("PIPEWIRE_REMOTE");
    return rem && !strcmp(rem, "titania-no-such-server");
}

static inline const PwApi *pw_load()
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    static PwApi api;
#define TT_SC_LOAD_PW(fn) do { api.fn = (decltype(api.fn))dlsym(h, #fn); if (!api.fn) { dlclose(h); return; } } while (0)
    pthread_once(&once, []() {
        if (pw_env_headless()) return;
        void *h = dlopen("libpipewire-0.3.so.0", RTLD_NOW | RTLD_LOCAL);
        if (!h) return;
        TT_SC_LOAD_PW(pw_init);
        TT_SC_LOAD_PW(pw_thread_loop_new);
        TT_SC_LOAD_PW(pw_thread_loop_destroy);
        TT_SC_LOAD_PW(pw_thread_loop_start);
        TT_SC_LOAD_PW(pw_thread_loop_stop);
        TT_SC_LOAD_PW(pw_thread_loop_lock);
        TT_SC_LOAD_PW(pw_thread_loop_unlock);
        TT_SC_LOAD_PW(pw_thread_loop_get_loop);
        TT_SC_LOAD_PW(pw_context_new);
        TT_SC_LOAD_PW(pw_context_destroy);
        TT_SC_LOAD_PW(pw_context_connect_fd);
        TT_SC_LOAD_PW(pw_core_disconnect);
        TT_SC_LOAD_PW(pw_properties_new);
        TT_SC_LOAD_PW(pw_stream_new);
        TT_SC_LOAD_PW(pw_stream_add_listener);
        TT_SC_LOAD_PW(pw_stream_connect);
        TT_SC_LOAD_PW(pw_stream_destroy);
        TT_SC_LOAD_PW(pw_stream_dequeue_buffer);
        TT_SC_LOAD_PW(pw_stream_queue_buffer);
        api.pw_init(nullptr, nullptr);
        api.ok = true;
    });
#undef TT_SC_LOAD_PW
    return api.ok ? &api : nullptr;
}

using FrameReadyCb = void (*)(void *ctx, uint32_t width, uint32_t height, uint64_t ts_100ns);

class PwStream {
    const PwApi *pw_ = nullptr;
    struct pw_thread_loop *loop_ = nullptr;
    struct pw_context *ctx_ = nullptr;
    struct pw_core *core_ = nullptr;
    struct pw_stream *stream_ = nullptr;
    struct spa_hook listener_ = {};
    struct spa_video_info_raw fmt_ = {};
    pthread_mutex_t frame_lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> bgra_;
    uint32_t w_ = 0, h_ = 0;
    uint64_t ts_100ns_ = 0;
    uint64_t seq_ = 0;
    FrameReadyCb cb_ = nullptr;
    void *cb_ctx_ = nullptr;

    static void on_param_changed(void *ud, uint32_t id, const struct spa_pod *param)
    {
        auto *self = static_cast<PwStream *>(ud);
        if (!param || id != SPA_PARAM_Format) return;
        uint32_t mtype = 0, msub = 0;
        if (spa_format_parse(param, &mtype, &msub) < 0) return;
        if (mtype != SPA_MEDIA_TYPE_video || msub != SPA_MEDIA_SUBTYPE_raw) return;
        struct spa_video_info_raw info = {};
        if (spa_format_video_raw_parse(param, &info) < 0) return;
        pthread_mutex_lock(&self->frame_lock_);
        self->fmt_ = info;
        pthread_mutex_unlock(&self->frame_lock_);
    }

    static void on_process(void *ud)
    {
        auto *self = static_cast<PwStream *>(ud);
        if (!self->pw_ || !self->stream_) return;
        struct pw_buffer *b = self->pw_->pw_stream_dequeue_buffer(self->stream_);
        if (!b) return;
        struct spa_buffer *sb = b->buffer;
        if (sb && sb->n_datas > 0 && sb->datas[0].data && sb->datas[0].chunk && sb->datas[0].chunk->size > 0) {
            uint32_t w = 0, h = 0, format = 0;
            pthread_mutex_lock(&self->frame_lock_);
            w = self->fmt_.size.width;
            h = self->fmt_.size.height;
            format = self->fmt_.format;
            pthread_mutex_unlock(&self->frame_lock_);
            size_t row_bytes = 0, total_bytes = 0;
            if (w > 0 && h > 0 &&
                tt::checked_mul((size_t)w, (size_t)4u, &row_bytes) &&
                tt::checked_mul(row_bytes, (size_t)h, &total_bytes)) {
                uint32_t maxsz = sb->datas[0].maxsize;
                uint32_t off = sb->datas[0].chunk->offset;
                uint32_t avail = sb->datas[0].chunk->size;
                size_t stride = sb->datas[0].chunk->stride > 0 ? (size_t)sb->datas[0].chunk->stride : row_bytes;
                size_t src_bytes = 0;
                if (off <= maxsz && avail <= maxsz - off && stride >= row_bytes &&
                    tt::checked_mul(stride, (size_t)h, &src_bytes) && src_bytes <= avail &&
                    total_bytes <= self->bgra_.max_size()) {
                    const uint8_t *src = (const uint8_t *)sb->datas[0].data + off;
                    timespec ts = {};
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    uint64_t t100 = (uint64_t)ts.tv_sec * 10000000ull + (uint64_t)ts.tv_nsec / 100ull;
                    FrameReadyCb cb = nullptr;
                    void *cb_ctx = nullptr;
                    pthread_mutex_lock(&self->frame_lock_);
                    bool alloc_ok = true;
                    if (total_bytes > self->bgra_.capacity()) {
                        if (!tt::try_alloc_probe(total_bytes)) {
                            alloc_ok = false;
                        } else {
                            std::vector<uint8_t> tmp;
                            tmp.reserve(total_bytes);
                            tmp.resize(total_bytes);
                            self->bgra_.swap(tmp);
                        }
                    } else {
                        self->bgra_.resize(total_bytes);
                    }
                    if (alloc_ok) {
                        bool swap_rb = (format == SPA_VIDEO_FORMAT_RGBA || format == SPA_VIDEO_FORMAT_RGBx);
                        for (uint32_t y = 0; y < h; y++) {
                            const uint8_t *srow = src + (size_t)y * stride;
                            uint8_t *drow = self->bgra_.data() + (size_t)y * row_bytes;
                            if (!swap_rb) {
                                memcpy(drow, srow, row_bytes);
                            } else {
                                for (uint32_t x = 0; x < w; x++) {
                                    size_t xo = (size_t)x * 4u;
                                    drow[xo + 0] = srow[xo + 2];
                                    drow[xo + 1] = srow[xo + 1];
                                    drow[xo + 2] = srow[xo + 0];
                                    drow[xo + 3] = srow[xo + 3];
                                }
                            }
                        }
                        self->w_ = w;
                        self->h_ = h;
                        self->ts_100ns_ = t100;
                        self->seq_++;
                        cb = self->cb_;
                        cb_ctx = self->cb_ctx_;
                    }
                    pthread_mutex_unlock(&self->frame_lock_);
                    if (cb) cb(cb_ctx, w, h, t100);
                }
            }
        }
        self->pw_->pw_stream_queue_buffer(self->stream_, b);
    }

public:
    PwStream() = default;
    ~PwStream() { stop(); pthread_mutex_destroy(&frame_lock_); }
    PwStream(const PwStream &) = delete;
    PwStream &operator=(const PwStream &) = delete;

    /* Always takes ownership of pw_fd (closes it on error before PipeWire adopts it;
     * pw_context_connect_fd unconditionally owns and closes pw_fd on both success and error). */
    bool start(int pw_fd, uint32_t node_id, FrameReadyCb cb, void *cb_ctx)
    {
        stop();
        if (pw_fd < 0) return false;
        if (pw_env_headless()) { ::close(pw_fd); return false; }
        pw_ = pw_load();
        if (!pw_) { ::close(pw_fd); return false; }
        cb_ = cb;
        cb_ctx_ = cb_ctx;

        loop_ = pw_->pw_thread_loop_new("titania-screencast", nullptr);
        if (!loop_) { ::close(pw_fd); return false; }
        ctx_ = pw_->pw_context_new(pw_->pw_thread_loop_get_loop(loop_), nullptr, 0);
        if (!ctx_) { ::close(pw_fd); stop(); return false; }

        if (pw_->pw_thread_loop_start(loop_) < 0) { ::close(pw_fd); stop(); return false; }
        tt_nosuspend_enter();
        /* Nest nosuspend (>= 2) around pw_thread_loop_lock matching audio_pw.cpp:pw_loop_lock(). */
        tt_nosuspend_enter();
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_promote_nested_suspend();
        pw_->pw_thread_loop_lock(loop_);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        tt_nosuspend_leave();

        core_ = pw_->pw_context_connect_fd(ctx_, pw_fd, nullptr, 0);
        if (!core_) {
            pw_->pw_thread_loop_unlock(loop_);
            tt_nosuspend_leave();
            stop();
            return false;
        }
        struct pw_properties *props = pw_->pw_properties_new(
            PW_KEY_MEDIA_TYPE, "Video",
            PW_KEY_MEDIA_CATEGORY, "Capture",
            PW_KEY_MEDIA_ROLE, "Screen",
            nullptr);
        stream_ = pw_->pw_stream_new(core_, "Titania ScreenCast", props);
        if (!stream_) {
            pw_->pw_thread_loop_unlock(loop_);
            tt_nosuspend_leave();
            stop();
            return false;
        }

        static const struct pw_stream_events kEvents = []() {
            struct pw_stream_events e = {};
            e.version = PW_VERSION_STREAM_EVENTS;
            e.param_changed = on_param_changed;
            e.process = on_process;
            return e;
        }();
        pw_->pw_stream_add_listener(stream_, &listener_, &kEvents, this);

        uint8_t pod_buf[1024];
        struct spa_pod_builder b = SPA_POD_BUILDER_INIT(pod_buf, sizeof(pod_buf));
        struct spa_rectangle def_sz = SPA_RECTANGLE(1920, 1080);
        struct spa_rectangle min_sz = SPA_RECTANGLE(1, 1);
        struct spa_rectangle max_sz = SPA_RECTANGLE(INT32_MAX, INT32_MAX);
        struct spa_fraction def_fps = SPA_FRACTION(60, 1);
        struct spa_fraction min_fps = SPA_FRACTION(0, 1);
        struct spa_fraction max_fps = SPA_FRACTION(240, 1);
        const struct spa_pod *params[1];
        params[0] = (const struct spa_pod *)spa_pod_builder_add_object(
            &b, SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat,
            SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
            SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
            SPA_FORMAT_VIDEO_format, SPA_POD_CHOICE_ENUM_Id(5,
                SPA_VIDEO_FORMAT_BGRA,
                SPA_VIDEO_FORMAT_BGRA, SPA_VIDEO_FORMAT_BGRx,
                SPA_VIDEO_FORMAT_RGBA, SPA_VIDEO_FORMAT_RGBx),
            SPA_FORMAT_VIDEO_size, SPA_POD_CHOICE_RANGE_Rectangle(&def_sz, &min_sz, &max_sz),
            SPA_FORMAT_VIDEO_framerate, SPA_POD_CHOICE_RANGE_Fraction(&def_fps, &min_fps, &max_fps));

        int cr = pw_->pw_stream_connect(stream_, PW_DIRECTION_INPUT, node_id,
                                        (enum pw_stream_flags)(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS),
                                        params, 1);
        pw_->pw_thread_loop_unlock(loop_);
        tt_nosuspend_leave();
        if (cr < 0) { stop(); return false; }
        return true;
    }

    bool copy_latest(std::vector<uint8_t> &out, uint32_t *w, uint32_t *h, uint64_t *ts_100ns, uint64_t *seq)
    {
        pthread_mutex_lock(&frame_lock_);
        bool have = !bgra_.empty() && w_ > 0 && h_ > 0;
        if (have) {
            if (bgra_.size() > out.capacity()) {
                std::vector<uint8_t>().swap(out);
                if (!tt::try_alloc_probe(bgra_.size())) {
                    pthread_mutex_unlock(&frame_lock_);
                    return false;
                }
                out.reserve(bgra_.size());
            }
            out.assign(bgra_.begin(), bgra_.end());
            if (w) *w = w_;
            if (h) *h = h_;
            if (ts_100ns) *ts_100ns = ts_100ns_;
            if (seq) *seq = seq_;
        }
        pthread_mutex_unlock(&frame_lock_);
        return have;
    }

    void stop()
    {
        if (loop_ && pw_) pw_->pw_thread_loop_stop(loop_);
        if (stream_ && pw_) { pw_->pw_stream_destroy(stream_); stream_ = nullptr; }
        if (core_ && pw_) { pw_->pw_core_disconnect(core_); core_ = nullptr; }
        if (ctx_ && pw_) { pw_->pw_context_destroy(ctx_); ctx_ = nullptr; }
        if (loop_ && pw_) { pw_->pw_thread_loop_destroy(loop_); loop_ = nullptr; }
        cb_ = nullptr;
        cb_ctx_ = nullptr;
    }
};

}   /* namespace tt_screencast */
