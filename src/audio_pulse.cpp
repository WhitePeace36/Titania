/*
 * The PulseAudio-protocol backend of WASAPI (src/audio_be.h): libpulse's threaded mainloop. Used
 * with PulseAudio, and with PipeWire when native PipeWire is unavailable or TITANIA_AUDIO=pulse
 * (pipewire-pulse serves the protocol). Render streams target three periods and restart after an
 * underrun once two are queued; the audible clock is the server's interpolated timing.
 */
#include "audio_be.h"
#include <pulse/pulseaudio.h>

using namespace tt_audio_be;

namespace {

const pa_channel_position_t speaker_pos[] = {
    PA_CHANNEL_POSITION_FRONT_LEFT, PA_CHANNEL_POSITION_FRONT_RIGHT, PA_CHANNEL_POSITION_FRONT_CENTER, PA_CHANNEL_POSITION_LFE,
    PA_CHANNEL_POSITION_REAR_LEFT, PA_CHANNEL_POSITION_REAR_RIGHT, PA_CHANNEL_POSITION_FRONT_LEFT_OF_CENTER,
    PA_CHANNEL_POSITION_FRONT_RIGHT_OF_CENTER, PA_CHANNEL_POSITION_REAR_CENTER, PA_CHANNEL_POSITION_SIDE_LEFT,
    PA_CHANNEL_POSITION_SIDE_RIGHT, PA_CHANNEL_POSITION_TOP_CENTER, PA_CHANNEL_POSITION_TOP_FRONT_LEFT,
    PA_CHANNEL_POSITION_TOP_FRONT_CENTER, PA_CHANNEL_POSITION_TOP_FRONT_RIGHT, PA_CHANNEL_POSITION_TOP_REAR_LEFT,
    PA_CHANNEL_POSITION_TOP_REAR_CENTER, PA_CHANNEL_POSITION_TOP_REAR_RIGHT };

DWORD map_mask(const pa_channel_map &m, unsigned ch)
{
    DWORD mask = 0;
    for (unsigned c = 0; c < ch && c < m.channels; c++)
        for (unsigned b = 0; b < 18; b++) if (speaker_pos[b] == m.map[c]) mask |= 1u << b;
    if ((unsigned)__builtin_popcount(mask) != ch) mask = be_default_mask(ch);
    return mask;
}
Volume to_vol(const pa_cvolume &cv)
{
    Volume v = {};
    v.channels = cv.channels > 32 ? 32 : cv.channels;
    for (unsigned c = 0; c < v.channels; c++) v.v[c] = cv.values[c];   /* PA_VOLUME_NORM == VOL_NORM */
    return v;
}

pa_threaded_mainloop *ml;
pa_context *ctx;
void ml_signal() { pa_threaded_mainloop_signal(ml, 0); }
void wait_op(pa_operation *o)
{
    if (!o) return;
    while (pa_operation_get_state(o) == PA_OPERATION_RUNNING) pa_threaded_mainloop_wait(ml);
    pa_operation_unref(o);
}
struct MlLock { MlLock() { pa_threaded_mainloop_lock(ml); } ~MlLock() { pa_threaded_mainloop_unlock(ml); } };

void report_sink(const pa_sink_info *i)
{
    unsigned ch = i->sample_spec.channels > 8 ? 8 : i->sample_spec.channels;
    Volume v = to_vol(i->volume);
    be_device_update(0, i->name, i->description, i->index, i->sample_spec.rate, ch, map_mask(i->channel_map, ch), &v, i->mute);
}
void report_source(const pa_source_info *i)
{
    if (i->monitor_of_sink != PA_INVALID_INDEX) return;   /* monitors are reached through loopback */
    unsigned ch = i->sample_spec.channels > 8 ? 8 : i->sample_spec.channels;
    Volume v = to_vol(i->volume);
    be_device_update(1, i->name, i->description, i->index, i->sample_spec.rate, ch, map_mask(i->channel_map, ch), &v, i->mute);
}
void sink_cb(pa_context *, const pa_sink_info *i, int eol, void *) { if (eol) { ml_signal(); return; } report_sink(i); }
void source_cb(pa_context *, const pa_source_info *i, int eol, void *) { if (eol) { ml_signal(); return; } report_source(i); }
void server_cb(pa_context *, const pa_server_info *i, void *)
{
    if (i) be_defaults(i->default_sink_name, i->default_source_name);
    ml_signal();
}
void subscribe_cb(pa_context *c, pa_subscription_event_type_t t, uint32_t idx, void *)
{
    unsigned fac = t & PA_SUBSCRIPTION_EVENT_FACILITY_MASK, type = t & PA_SUBSCRIPTION_EVENT_TYPE_MASK;
    pa_operation *o = nullptr;
    if (fac == PA_SUBSCRIPTION_EVENT_SINK) {
        if (type == PA_SUBSCRIPTION_EVENT_REMOVE) be_device_removed(0, idx);
        else o = pa_context_get_sink_info_by_index(c, idx, [](pa_context *, const pa_sink_info *i, int eol, void *) { if (!eol && i) report_sink(i); }, nullptr);
    } else if (fac == PA_SUBSCRIPTION_EVENT_SOURCE) {
        if (type == PA_SUBSCRIPTION_EVENT_REMOVE) be_device_removed(1, idx);
        else o = pa_context_get_source_info_by_index(c, idx, [](pa_context *, const pa_source_info *i, int eol, void *) { if (!eol && i) report_source(i); }, nullptr);
    } else if (fac == PA_SUBSCRIPTION_EVENT_SERVER) {
        o = pa_context_get_server_info(c, server_cb, nullptr);
    }
    if (o) pa_operation_unref(o);
}

pa_sample_format_t pa_fmt(SampleFmt f)
{
    switch (f) {
    case FMT_U8: return PA_SAMPLE_U8;
    case FMT_S16: return PA_SAMPLE_S16LE;
    case FMT_S24: return PA_SAMPLE_S24LE;
    case FMT_S24_32: return PA_SAMPLE_S24_32LE;
    case FMT_S32: return PA_SAMPLE_S32LE;
    default: return PA_SAMPLE_FLOAT32LE;
    }
}

class PulseStream final : public Stream {
    pa_stream *s_;
    unsigned block_, rate_;
    bool capture_;
    uint64_t last_played_ = 0;
    const BYTE *frag_ = nullptr;   /* capture: the fragment being read */
    size_t frag_len_ = 0, frag_off_ = 0;
    bool frag_hole_ = false, have_frag_ = false;
public:
    PulseStream(pa_stream *s, const StreamFormat &f, bool capture) : s_(s), block_(f.block), rate_(f.rate), capture_(capture) {}
    ~PulseStream()
    {
        MlLock l;
        if (have_frag_) pa_stream_drop(s_);
        pa_stream_disconnect(s_);
        pa_stream_unref(s_);
    }
    void set_active(bool on) override
    {
        MlLock l;
        pa_operation *o = pa_stream_cork(s_, !on, nullptr, nullptr);
        if (o) pa_operation_unref(o);
    }
    void flush() override
    {
        MlLock l;
        if (have_frag_) { pa_stream_drop(s_); have_frag_ = false; }
        wait_op(pa_stream_flush(s_, [](pa_stream *, int, void *) { ml_signal(); }, nullptr));
    }
    uint32_t writable() override
    {
        MlLock l;
        size_t w = pa_stream_writable_size(s_);   /* the server's demand paces us to the sink clock */
        return w == (size_t)-1 ? 0 : (uint32_t)(w / block_);
    }
    void write(const void *data, uint32_t frames) override
    {
        MlLock l;
        pa_stream_write(s_, data, (size_t)frames * block_, nullptr, 0, PA_SEEK_RELATIVE);
    }
    uint32_t read(void *data, uint32_t max) override
    {
        MlLock l;
        size_t want = (size_t)max * block_, got = 0;
        while (got < want) {
            if (!have_frag_) {
                size_t r = pa_stream_readable_size(s_);
                if (!r || r == (size_t)-1) break;
                const void *d = nullptr; size_t nb = 0;
                if (pa_stream_peek(s_, &d, &nb) < 0 || !nb) break;
                frag_ = (const BYTE *)d; frag_len_ = nb; frag_off_ = 0; frag_hole_ = !d; have_frag_ = true;
            }
            size_t k = frag_len_ - frag_off_ < want - got ? frag_len_ - frag_off_ : want - got;
            if (frag_hole_) memset((BYTE *)data + got, 0, k);   /* a hole in the recording: silence */
            else memcpy((BYTE *)data + got, frag_ + frag_off_, k);
            got += k; frag_off_ += k;
            if (frag_off_ == frag_len_) { pa_stream_drop(s_); have_frag_ = false; }
        }
        return (uint32_t)(got / block_);
    }
    uint64_t played_frames() override
    {
        MlLock l;
        pa_usec_t t;
        if (pa_stream_get_time(s_, &t) >= 0) last_played_ = t * rate_ / 1000000;
        return last_played_;
    }
    uint64_t latency_frames() override
    {
        MlLock l;
        const pa_timing_info *ti = pa_stream_get_timing_info(s_);
        return ti ? (capture_ ? ti->source_usec : ti->sink_usec) * rate_ / 1000000 : 0;
    }
};

class PulseBackend final : public Backend {
public:
    PulseBackend() { name = "pulse"; }
    bool init() override
    {
        ml = pa_threaded_mainloop_new();
        pa_proplist *pl = pa_proplist_new();
        const char *app = tt_main_module && tt_main_module->name[0] ? tt_main_module->name : "Titania";
        pa_proplist_sets(pl, PA_PROP_APPLICATION_NAME, app);
        pa_proplist_sets(pl, PA_PROP_APPLICATION_ICON_NAME, "applications-games");
        ctx = pa_context_new_with_proplist(pa_threaded_mainloop_get_api(ml), app, pl);
        pa_proplist_free(pl);
        pa_context_set_state_callback(ctx, [](pa_context *, void *) { ml_signal(); }, nullptr);
        bool ok = false;
        if (pa_context_connect(ctx, nullptr, PA_CONTEXT_NOAUTOSPAWN, nullptr) >= 0) {
            pa_threaded_mainloop_lock(ml);
            pa_threaded_mainloop_start(ml);
            for (;;) {
                pa_context_state_t st = pa_context_get_state(ctx);
                if (st == PA_CONTEXT_READY) { ok = true; break; }
                if (!PA_CONTEXT_IS_GOOD(st)) break;
                pa_threaded_mainloop_wait(ml);
            }
            if (ok) {
                wait_op(pa_context_get_server_info(ctx, server_cb, nullptr));
                wait_op(pa_context_get_sink_info_list(ctx, sink_cb, nullptr));
                wait_op(pa_context_get_source_info_list(ctx, source_cb, nullptr));
                pa_context_set_subscribe_callback(ctx, subscribe_cb, nullptr);
                pa_operation *o = pa_context_subscribe(ctx, (pa_subscription_mask_t)(PA_SUBSCRIPTION_MASK_SINK | PA_SUBSCRIPTION_MASK_SOURCE |
                                                       PA_SUBSCRIPTION_MASK_SERVER), nullptr, nullptr);
                if (o) pa_operation_unref(o);
            }
            pa_threaded_mainloop_unlock(ml);
        }
        if (!ok) {
            tt_log("audio: no PulseAudio server reachable (%s)\n", pa_strerror(pa_context_errno(ctx)));
            pa_threaded_mainloop_stop(ml);
            pa_context_unref(ctx); ctx = nullptr;
            pa_threaded_mainloop_free(ml); ml = nullptr;
        }
        return ok;
    }
    Stream *open(const std::string &device, int flow, bool follow_default, bool loopback, const StreamFormat &f, uint32_t period, const char *) override
    {
        pa_sample_spec ss = { pa_fmt(f.fmt), f.rate, (uint8_t)f.channels };
        pa_channel_map map;
        pa_channel_map_init(&map);
        DWORD mask = f.mask;
        if (mask && (unsigned)__builtin_popcount(mask) == f.channels) {
            map.channels = (uint8_t)f.channels;
            unsigned c = 0;
            for (unsigned b = 0; b < 18 && c < f.channels; b++) if (mask & (1u << b)) map.map[c++] = speaker_pos[b];
        } else pa_channel_map_init_extend(&map, f.channels, PA_CHANNEL_MAP_WAVEEX);
        bool capture = loopback || flow == 1;
        MlLock l;
        pa_stream *s = pa_stream_new(ctx, capture ? (loopback ? "WASAPI loopback" : "WASAPI capture") : "WASAPI stream", &ss, &map);
        if (!s) return nullptr;
        pa_stream_set_state_callback(s, [](pa_stream *, void *) { ml_signal(); }, nullptr);
        pa_buffer_attr a;
        a.maxlength = (uint32_t)-1;
        a.tlength = 3 * period * f.block;
        a.prebuf = 2 * period * f.block;   /* (re)start once two periods are queued: no data is lost on underrun */
        a.minreq = period * f.block;
        a.fragsize = period * f.block;
        int fl = PA_STREAM_START_CORKED | PA_STREAM_INTERPOLATE_TIMING | PA_STREAM_AUTO_TIMING_UPDATE;
        int r;
        if (capture) {
            std::string src;
            const char *dev = nullptr;   /* NULL follows the desktop's default */
            if (loopback) { src = follow_default ? std::string("@DEFAULT_MONITOR@") : device + ".monitor"; dev = src.c_str(); }
            else if (!follow_default) dev = device.c_str();
            r = pa_stream_connect_record(s, dev, &a, (pa_stream_flags_t)(fl | PA_STREAM_ADJUST_LATENCY));
        } else r = pa_stream_connect_playback(s, follow_default ? nullptr : device.c_str(), &a, (pa_stream_flags_t)fl, nullptr, nullptr);
        bool ready = false;
        if (r >= 0) {
            for (;;) {
                pa_stream_state_t st = pa_stream_get_state(s);
                if (st == PA_STREAM_READY) { ready = true; break; }
                if (!PA_STREAM_IS_GOOD(st)) break;
                pa_threaded_mainloop_wait(ml);
            }
        }
        if (!ready) {
            tt_log("audio: could not open a server stream (%s)\n", pa_strerror(pa_context_errno(ctx)));
            pa_stream_unref(s);
            return nullptr;
        }
        return new PulseStream(s, f, capture);
    }
    void set_volume(const std::string &device, int flow, const Volume &v) override
    {
        pa_cvolume cv;
        cv.channels = (uint8_t)v.channels;
        for (unsigned c = 0; c < v.channels; c++) cv.values[c] = v.v[c];
        MlLock l;
        pa_operation *o = flow == 0 ? pa_context_set_sink_volume_by_name(ctx, device.c_str(), &cv, nullptr, nullptr)
                                    : pa_context_set_source_volume_by_name(ctx, device.c_str(), &cv, nullptr, nullptr);
        if (o) pa_operation_unref(o);
    }
    void set_mute(const std::string &device, int flow, bool mute) override
    {
        MlLock l;
        pa_operation *o = flow == 0 ? pa_context_set_sink_mute_by_name(ctx, device.c_str(), mute, nullptr, nullptr)
                                    : pa_context_set_source_mute_by_name(ctx, device.c_str(), mute, nullptr, nullptr);
        if (o) pa_operation_unref(o);
    }
};

} // namespace

Backend *tt_audio_be::make_pulse_backend() { return new PulseBackend(); }

#ifndef TT_HAVE_PIPEWIRE
Backend *tt_audio_be::make_pipewire_backend() { return nullptr; }   /* built without the PipeWire headers */
#endif
