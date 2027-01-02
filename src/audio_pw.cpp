/*
 * The PipeWire backend of WASAPI (src/audio_be.h), Titania's only sound-server backend. libpipewire
 * is loaded with dlopen: without it, or without a server, WASAPI has the null endpoint.
 *
 * Devices are the registry's Audio/Sink and Audio/Source nodes, keyed by node.name (stable across
 * restarts and the name the desktop's mixers show, so endpoint ids stay the same). The "default"
 * metadata (default.audio.sink/source) names the defaults. Volume and mute are the nodes' Props
 * (channelVolumes is linear; the desktop's percentage, and our scale, is its cube root). The mix
 * format's rate is the node's negotiated Format when it has one (audio.rate, else 48 kHz).
 *
 * Streams: pw_stream uses PipeWire's current graph quantum for standard 10 ms shared streams (so
 * opening or closing a game never re-clocks other desktop apps) and sets node.latency only for
 * low-latency streams (IAudioClient3 < 10 ms or exclusive mode). WASAPI's period thread and the stream's
 * process callback meet in a lock-free single-producer/single-consumer ring; the process
 * callback runs on PipeWire's real-time data thread (PW_STREAM_FLAG_RT_PROCESS): it only copies
 * between the ring and PipeWire's buffers, never locks, allocates or touches a TEB. Render keeps
 * about one period plus one quantum queued.
 */
#include "audio_be.h"
#include "util/nested_suspend.h"
#include "util/leaf.h"
#include "util/try_alloc.h"
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <math.h>
#include <new>
#include <pipewire/pipewire.h>
#include <pipewire/extensions/metadata.h>
#include <pthread.h>
#include <signal.h>
#include <spa/param/audio/format-utils.h>
#include <spa/param/props.h>
#include <spa/pod/builder.h>
#include <spa/utils/json.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

using namespace tt_audio_be;

namespace {

/* libpipewire, resolved at run time */
#define PW_FUNCS(X) X(pw_init) X(pw_thread_loop_new) X(pw_thread_loop_start) X(pw_thread_loop_lock) X(pw_thread_loop_unlock) \
    X(pw_thread_loop_signal) X(pw_thread_loop_wait) X(pw_thread_loop_timed_wait_full) X(pw_thread_loop_get_time) X(pw_thread_loop_get_loop) X(pw_thread_loop_in_thread) X(pw_thread_loop_stop) \
    X(pw_thread_loop_destroy) X(pw_context_new) X(pw_context_connect) X(pw_context_destroy) X(pw_core_disconnect) X(pw_proxy_destroy) \
    X(pw_stream_new) X(pw_stream_add_listener) X(pw_stream_connect) X(pw_stream_destroy) X(pw_stream_dequeue_buffer) \
    X(pw_stream_queue_buffer) X(pw_stream_set_active) X(pw_stream_flush) X(pw_stream_get_time_n) X(pw_stream_get_state) \
    X(pw_properties_new) X(pw_properties_set) X(pw_properties_setf) X(pw_deinit)
#define PW_DECL(n) decltype(&::n) p_##n;
struct { PW_FUNCS(PW_DECL) } pw;
/* nullptr, or why libpipewire is unusable */
void *pw_lib;
extern "C" void tt_nostop_refresh(void);
extern "C" void tt_audio_signal_arm(void);
const char *load_pw()
{
    void *h = dlopen("libpipewire-0.3.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!h) return "libpipewire-0.3.so.0 not found (install PipeWire)";
#define PW_LOAD(n) if (!(pw.p_##n = (decltype(pw.p_##n))dlsym(h, #n))) { dlclose(h); return "libpipewire-0.3.so.0 lacks " #n; }
    PW_FUNCS(PW_LOAD)
    pw_lib = h;
    tt_nostop_refresh();
    return nullptr;
}

pw_thread_loop *loop;
pw_context *context;
pw_core *core;
pw_registry *registry;
spa_hook registry_listener, core_listener;
int sync_seq, syncs_left;

enum CoreState { CORE_CONNECTED = 0, CORE_CONNECTING = 1, CORE_DEAD = 2 };
int core_state = CORE_DEAD;
uint32_t core_gen = 0;
bool had_server;                   /* a connection worked once */
bool pw_shutting_down;             /* process exiting: disconnect once and refuse new streams/reconnects */
uint64_t last_reconnect_ns = 0;    /* the last try by a program's call that failed */
constexpr uint64_t RECONNECT_BACKOFF_NS = 1500000000ULL;   /* 1.5 s bounded backoff between failed reconnects */
uint64_t connect_started_ns;       /* guarded by LoopLock */
spa_source *retry_timer;           /* guarded by LoopLock; armed only while there is no server */

class PwStream;
std::vector<PwStream *> active_streams;   /* guarded by LoopLock */
void invalidate_stream(PwStream *s);
void invalidate_pinned_streams(int flow, const std::string &name);
void destroy_stream_locked(PwStream *s);

uint64_t mono_ns()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

bool is_fatal_core_error(int res)
{
    return res == -EPIPE || res == -ECONNRESET || res == -ESHUTDOWN ||
           res == -EIO || res == -ENOTCONN || res == -ECONNABORTED ||
           res == -EHOSTDOWN;
}

__thread int pw_loop_depth;
void pw_loop_lock()
{
    tt_nosuspend_enter();
    /* Nest nosuspend (>= 2) around pw_thread_loop_lock so SuspendThread cannot park inside
     * libpipewire after acquiring the loop mutex (e.g. during post-lock pw_log syscalls). */
    tt_nosuspend_enter();
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    pw.p_pw_thread_loop_lock(loop);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    tt_nosuspend_leave();
    pw_loop_depth++;
}
void pw_loop_unlock()
{
    pw_loop_depth--;
    pw.p_pw_thread_loop_unlock(loop);
    tt_nosuspend_leave();
}
int pw_loop_timed_wait(const timespec *until)
{
    /* Nest nosuspend (>= 2) around glibc pthread_cond_timedwait so SuspendThread/TerminateThread
     * cannot park or kill while holding the PipeWire loop mutex (tt_nosuspend == 1). */
    tt_nosuspend_enter();
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    int r = pw.p_pw_thread_loop_timed_wait_full(loop, until);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    tt_nosuspend_leave();
    return r;
}
struct LoopLock { LoopLock() { pw_loop_lock(); } ~LoopLock() { pw_loop_unlock(); } };

/* Windows speaker bits <-> SPA positions */
const uint32_t spa_pos[18] = { SPA_AUDIO_CHANNEL_FL, SPA_AUDIO_CHANNEL_FR, SPA_AUDIO_CHANNEL_FC, SPA_AUDIO_CHANNEL_LFE, SPA_AUDIO_CHANNEL_RL,
    SPA_AUDIO_CHANNEL_RR, SPA_AUDIO_CHANNEL_FLC, SPA_AUDIO_CHANNEL_FRC, SPA_AUDIO_CHANNEL_RC, SPA_AUDIO_CHANNEL_SL, SPA_AUDIO_CHANNEL_SR,
    SPA_AUDIO_CHANNEL_TC, SPA_AUDIO_CHANNEL_TFL, SPA_AUDIO_CHANNEL_TFC, SPA_AUDIO_CHANNEL_TFR, SPA_AUDIO_CHANNEL_TRL, SPA_AUDIO_CHANNEL_TRC,
    SPA_AUDIO_CHANNEL_TRR };
DWORD mask_of(const uint32_t *pos, unsigned n)
{
    DWORD m = 0;
    for (unsigned c = 0; c < n; c++) for (unsigned b = 0; b < 18; b++) if (spa_pos[b] == pos[c]) m |= 1u << b;
    return (unsigned)__builtin_popcount(m) == n ? m : be_default_mask(n);
}
/* "FL,FR" or "[ FL FR ]" (audio.position) -> positions */
unsigned parse_positions(const char *s, uint32_t *pos)
{
    static const struct { const char *n; uint32_t p; } names[] = { { "FL", SPA_AUDIO_CHANNEL_FL }, { "FR", SPA_AUDIO_CHANNEL_FR },
        { "FC", SPA_AUDIO_CHANNEL_FC }, { "LFE", SPA_AUDIO_CHANNEL_LFE }, { "RL", SPA_AUDIO_CHANNEL_RL }, { "RR", SPA_AUDIO_CHANNEL_RR },
        { "FLC", SPA_AUDIO_CHANNEL_FLC }, { "FRC", SPA_AUDIO_CHANNEL_FRC }, { "RC", SPA_AUDIO_CHANNEL_RC }, { "SL", SPA_AUDIO_CHANNEL_SL },
        { "SR", SPA_AUDIO_CHANNEL_SR }, { "MONO", SPA_AUDIO_CHANNEL_MONO } };
    unsigned n = 0;
    while (s && *s && n < 32) {
        while (*s && (*s == ',' || *s == ' ' || *s == '[' || *s == ']')) s++;
        const char *e = s;
        while (*e && *e != ',' && *e != ' ' && *e != ']') e++;
        if (e == s) break;
        for (auto &x : names) if ((size_t)(e - s) == strlen(x.n) && !strncmp(s, x.n, e - s)) { pos[n++] = x.p == (uint32_t)SPA_AUDIO_CHANNEL_MONO ? (uint32_t)SPA_AUDIO_CHANNEL_FC : x.p; break; }
        s = e;
    }
    return n;
}

/* ------------------------------------------------------------------ devices */

struct Node {
    uint32_t id;
    int flow;
    std::string name, desc;
    unsigned rate = 48000, channels = 2;
    unsigned fmt_rate = 0, prop_rate = 0;   /* the negotiated Format's rate (0: none yet), audio.rate (0: unset) */
    DWORD mask = 0x3;
    pw_proxy *proxy = nullptr;
    spa_hook listener;
    bool have_vol = false;
    bool have_mute = false;
    Volume vol = {};
    bool mute = false;
};
std::vector<Node *> nodes;   /* loop thread only */
pw_proxy *metadata, *settings;
uint32_t metadata_id = SPA_ID_INVALID, settings_id = SPA_ID_INVALID;
spa_hook metadata_listener, settings_listener;
unsigned clock_rate;          /* the graph's clock.rate ("settings" metadata), 0: not known */
uint32_t clock_quantum;       /* the graph's clock.quantum ("settings" metadata), 0: not known */
uint32_t clock_min_quantum;   /* the graph's clock.min-quantum ("settings" metadata), 0: not known */
uint32_t clock_max_quantum;   /* the graph's clock.max-quantum ("settings" metadata), 0: not known */
uint32_t clock_force_quantum; /* the graph's clock.force-quantum ("settings" metadata), 0: unset */

uint32_t parse_u32(const char *value, uint32_t min_v, uint32_t max_v)
{
    if (!value) return 0;
    while (*value == ' ' || *value == '\t') value++;
    if (*value < '0' || *value > '9') return 0;
    errno = 0;
    char *end = nullptr;
    unsigned long v = strtoul(value, &end, 10);
    if (errno || end == value) return 0;
    while (*end == ' ' || *end == '\t') end++;
    if (*end != '\0') return 0;
    if (v < min_v || v > max_v) return 0;
    return (uint32_t)v;
}
void reset_clock_settings()
{
    __atomic_store_n(&clock_rate, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&clock_quantum, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&clock_min_quantum, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&clock_max_quantum, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&clock_force_quantum, 0u, __ATOMIC_RELEASE);
}
uint32_t scale_graph_quantum(uint32_t gq, unsigned stream_rate)
{
    if (!gq || !stream_rate) return 0;
    uint32_t gr = __atomic_load_n(&clock_rate, __ATOMIC_ACQUIRE);
    if (gr < 8000 || gr > 384000) gr = 48000;
    uint64_t scaled = ((uint64_t)gq * stream_rate + gr - 1) / gr;
    if (scaled > 65536ULL) scaled = 65536ULL;
    return (uint32_t)scaled;
}
/* Seed PwStream::quantum_ from PipeWire's "settings" metadata before the first process() callback
 * so buffered_frames() and GetStreamLatency() already account for clock.quantum / min-quantum / force-quantum. */
uint32_t seed_quantum(uint32_t period, unsigned stream_rate, bool low_latency)
{
    uint32_t fq = __atomic_load_n(&clock_force_quantum, __ATOMIC_ACQUIRE);
    if (fq) return scale_graph_quantum(fq, stream_rate);
    uint32_t minq = scale_graph_quantum(__atomic_load_n(&clock_min_quantum, __ATOMIC_ACQUIRE), stream_rate);
    uint32_t maxq = scale_graph_quantum(__atomic_load_n(&clock_max_quantum, __ATOMIC_ACQUIRE), stream_rate);
    uint32_t defq = scale_graph_quantum(__atomic_load_n(&clock_quantum, __ATOMIC_ACQUIRE), stream_rate);
    uint32_t req = (low_latency && period) ? period : (defq ? defq : period);
    if (minq && req < minq) req = minq;
    if (maxq && req > maxq) req = maxq;
    if (req > 65536u) req = 65536u;
    return req;
}

void report(Node *n) { be_device_update(n->flow, n->name.c_str(), n->desc.c_str(), n->id, n->rate, n->channels, n->mask, n->have_vol ? &n->vol : nullptr, n->have_mute ? (int)n->mute : -1); }
/* The mix rate: the negotiated Format while the device runs; a suspended device has none, so then
 * audio.rate, else the graph's clock.rate, else 48 kHz (bug: an idle sink on a 44.1/96 kHz graph
 * showed 48000 until it first ran). True when it changed. */
bool update_rate(Node *n)
{
    unsigned r = n->fmt_rate ? n->fmt_rate : n->prop_rate ? n->prop_rate : clock_rate ? clock_rate : 48000;
    if (r == n->rate) return false;
    n->rate = r;
    return true;
}

void node_param(void *data, int, uint32_t id, uint32_t, uint32_t, const spa_pod *param)
{
    if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) return;
    Node *n = (Node *)data;
    if (!param || !spa_pod_is_object(param)) return;
    if (id == SPA_PARAM_Format) {   /* the device's negotiated format: its real rate */
        uint32_t mt, mst;
        spa_audio_info_raw info = {};
        if (spa_format_parse(param, &mt, &mst) >= 0 && mt == SPA_MEDIA_TYPE_audio && mst == SPA_MEDIA_SUBTYPE_raw &&
            spa_format_audio_raw_parse(param, &info) >= 0 && info.rate) { n->fmt_rate = info.rate; if (update_rate(n)) report(n); }
        return;
    }
    if (id != SPA_PARAM_Props) return;
    const spa_pod_prop *prop;
    const spa_pod_object *obj = (const spa_pod_object *)param;
    bool got_vol = false, got_mute = false, got_map = false;
    SPA_POD_OBJECT_FOREACH(obj, prop) {
        if (prop->key == SPA_PROP_channelVolumes) {
            float v[32];
            uint32_t cnt = spa_pod_copy_array(&prop->value, SPA_TYPE_Float, v, 32);
            if (!cnt) continue;
            n->vol.channels = cnt;
            for (uint32_t c = 0; c < cnt; c++) n->vol.v[c] = (uint32_t)lrint(cbrt(v[c] > 0 ? v[c] : 0) * VOL_NORM);   /* linear -> cubic scale */
            n->have_vol = true;
            got_vol = true;
        } else if (prop->key == SPA_PROP_mute) {
            bool m;
            if (spa_pod_get_bool(&prop->value, &m) == 0) { n->mute = m; n->have_mute = true; got_mute = true; }
        } else if (prop->key == SPA_PROP_channelMap) {
            uint32_t pos[32];
            uint32_t cnt = spa_pod_copy_array(&prop->value, SPA_TYPE_Id, pos, 32);
            if (cnt) { n->channels = cnt > 8 ? 8 : cnt; n->mask = mask_of(pos, n->channels); got_map = true; }
        }
    }
    if (got_vol || got_mute || got_map) report(n);
}
const pw_node_events node_events = { PW_VERSION_NODE_EVENTS, nullptr, node_param };

/* default.audio.sink = { "name": "..." } */
int metadata_property(void *, uint32_t subject, const char *key, const char *, const char *value)
{
    if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) return 0;
    if (subject != PW_ID_CORE || !key) return 0;
    bool sink = !strcmp(key, "default.audio.sink"), source = !strcmp(key, "default.audio.source");
    if (!sink && !source) return 0;
    char name[512] = "";
    if (value) {
        spa_json it[2];
        char k[64];
        spa_json_init(&it[0], value, strlen(value));
        if (spa_json_enter_object(&it[0], &it[1]) > 0)
            while (spa_json_get_string(&it[1], k, sizeof k) > 0) {
                if (!strcmp(k, "name")) { spa_json_get_string(&it[1], name, sizeof name); break; }
                const char *v;
                if (spa_json_next(&it[1], &v) <= 0) break;
            }
    }
    be_defaults(sink ? name : nullptr, source ? name : nullptr);
    return 0;
}
const pw_metadata_events metadata_events = { PW_VERSION_METADATA_EVENTS, metadata_property };
/* settings: clock.rate, clock.quantum, clock.min-quantum, clock.max-quantum, clock.force-quantum */
int settings_property(void *, uint32_t subject, const char *key, const char *, const char *value)
{
    if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) return 0;
    if (subject != PW_ID_CORE || !key) return 0;
    if (!strcmp(key, "clock.rate")) {
        unsigned r = parse_u32(value, 8000, 384000);
        if (r == clock_rate) return 0;
        __atomic_store_n(&clock_rate, r, __ATOMIC_RELEASE);
        for (Node *n : nodes) if (update_rate(n)) report(n);
    } else if (!strcmp(key, "clock.quantum")) {
        __atomic_store_n(&clock_quantum, parse_u32(value, 1, 65536), __ATOMIC_RELEASE);
    } else if (!strcmp(key, "clock.min-quantum")) {
        __atomic_store_n(&clock_min_quantum, parse_u32(value, 1, 65536), __ATOMIC_RELEASE);
    } else if (!strcmp(key, "clock.max-quantum")) {
        __atomic_store_n(&clock_max_quantum, parse_u32(value, 1, 65536), __ATOMIC_RELEASE);
    } else if (!strcmp(key, "clock.force-quantum")) {
        __atomic_store_n(&clock_force_quantum, parse_u32(value, 1, 65536), __ATOMIC_RELEASE);
    }
    return 0;
}
const pw_metadata_events settings_events = { PW_VERSION_METADATA_EVENTS, settings_property };

void registry_global(void *, uint32_t id, uint32_t, const char *type, uint32_t, const spa_dict *props)
{
    if (!props || __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_DEAD) return;
    if (!strcmp(type, PW_TYPE_INTERFACE_Metadata)) {
        const char *mn = spa_dict_lookup(props, PW_KEY_METADATA_NAME);
        if (mn && !strcmp(mn, "default") && !metadata) {
            metadata = (pw_proxy *)pw_registry_bind(registry, id, PW_TYPE_INTERFACE_Metadata, PW_VERSION_METADATA, 0);
            if (metadata) {
                metadata_id = id;
                metadata_listener = {};
                pw_metadata_add_listener((pw_metadata *)metadata, &metadata_listener, &metadata_events, nullptr);
            }
        } else if (mn && !strcmp(mn, "settings") && !settings) {
            settings = (pw_proxy *)pw_registry_bind(registry, id, PW_TYPE_INTERFACE_Metadata, PW_VERSION_METADATA, 0);
            if (settings) {
                settings_id = id;
                settings_listener = {};
                pw_metadata_add_listener((pw_metadata *)settings, &settings_listener, &settings_events, nullptr);
            }
        }
        return;
    }
    if (strcmp(type, PW_TYPE_INTERFACE_Node)) return;
    const char *cls = spa_dict_lookup(props, PW_KEY_MEDIA_CLASS), *name = spa_dict_lookup(props, PW_KEY_NODE_NAME);
    if (!cls || !name) return;
    int flow;
    if (!strcmp(cls, "Audio/Sink") || !strcmp(cls, "Audio/Sink/Virtual")) flow = 0;
    else if (!strcmp(cls, "Audio/Source") || !strcmp(cls, "Audio/Source/Virtual")) flow = 1;
    else return;
    Node *n = new (std::nothrow) Node();
    if (!n) return;
    const char *d = spa_dict_lookup(props, PW_KEY_NODE_DESCRIPTION);
    const char *desc = d ? d : name;
    const size_t name_len = strlen(name), desc_len = strlen(desc);
    if (!tt::try_str_reserve(n->name, name_len) || !tt::try_str_reserve(n->desc, desc_len)) {
        delete n;
        return;
    }
    n->id = id; n->flow = flow;
    n->name.assign(name, name_len);
    n->desc.assign(desc, desc_len);
    if (const char *ch = spa_dict_lookup(props, PW_KEY_AUDIO_CHANNELS)) { unsigned c = atoi(ch); if (c) n->channels = c > 8 ? 8 : c; }
    if (const char *r = spa_dict_lookup(props, PW_KEY_AUDIO_RATE)) n->prop_rate = (unsigned)atoi(r);
    update_rate(n);
    uint32_t pos[32];
    unsigned np = parse_positions(spa_dict_lookup(props, SPA_KEY_AUDIO_POSITION), pos);
    if (np) { n->channels = np > 8 ? 8 : np; n->mask = mask_of(pos, n->channels); }
    else n->mask = be_default_mask(n->channels);
    if (!tt::try_vec_grow(nodes, nodes.size() + 1)) { delete n; return; }
    nodes.push_back(n);
    report(n);
    n->proxy = (pw_proxy *)pw_registry_bind(registry, id, PW_TYPE_INTERFACE_Node, PW_VERSION_NODE, 0);
    if (n->proxy) {
        pw_node_add_listener((pw_node *)n->proxy, &n->listener, &node_events, n);
        uint32_t ids[2] = { SPA_PARAM_Props, SPA_PARAM_Format };
        pw_node_subscribe_params((pw_node *)n->proxy, ids, 2);
    }
}
void registry_global_remove(void *, uint32_t id)
{
    if (__atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_DEAD) return;
    if (metadata && id == metadata_id) {
        spa_hook_remove(&metadata_listener);
        pw.p_pw_proxy_destroy(metadata);
        metadata = nullptr;
        metadata_id = SPA_ID_INVALID;
        return;
    }
    if (settings && id == settings_id) {
        spa_hook_remove(&settings_listener);
        pw.p_pw_proxy_destroy(settings);
        settings = nullptr;
        settings_id = SPA_ID_INVALID;
        reset_clock_settings();
        return;
    }
    for (size_t i = 0; i < nodes.size(); i++)
        if (nodes[i]->id == id) {
            Node *n = nodes[i];
            nodes[i] = nodes.back();
            nodes.pop_back();
            /* Immediately invalidate any pinned stream targeting this node so wait_event() wakes right away. */
            invalidate_pinned_streams(n->flow, n->name);
            be_device_removed(n->flow, id);
            if (n->proxy) { spa_hook_remove(&n->listener); pw.p_pw_proxy_destroy(n->proxy); }
            delete n;
            return;
        }
}
const pw_registry_events registry_events = { PW_VERSION_REGISTRY_EVENTS, registry_global, registry_global_remove };

/* devices, defaults and settings of the server are gone (outside their own callbacks). The devices first: while the metadata
 * is there a default picked among those that go next is not told to the program (be_device_removed) */
void drop_globals_locked()
{
    std::vector<Node *> dead_nodes;
    dead_nodes.swap(nodes);
    for (Node *n : dead_nodes) {
        if (n->proxy) spa_hook_remove(&n->listener);
        be_device_removed(n->flow, n->id);
        delete n;
    }
    if (metadata) { spa_hook_remove(&metadata_listener); metadata = nullptr; metadata_id = SPA_ID_INVALID; }
    if (settings) { spa_hook_remove(&settings_listener); settings = nullptr; settings_id = SPA_ID_INVALID; }
    reset_clock_settings();
}
void on_retry(void *, uint64_t);
/* once a second while there is no server, nothing otherwise */
void set_retry_locked(bool on)
{
    pw_loop *l = pw.p_pw_thread_loop_get_loop(loop);
    if (!retry_timer && (!on || !(retry_timer = pw_loop_add_timer(l, on_retry, nullptr)))) return;
    timespec t = { on ? 1 : 0, 0 };
    pw_loop_update_timer(l, retry_timer, &t, &t, false);
}
void core_done(void *, uint32_t id, int seq)
{
    if (id != PW_ID_CORE || seq != sync_seq || __atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) != CORE_CONNECTING) return;
    /* the first answer comes after the globals, the second after the bound nodes' Props and the metadata */
    if (--syncs_left) { sync_seq = pw_core_sync(core, PW_ID_CORE, 0); return; }
    __atomic_store_n(&core_state, CORE_CONNECTED, __ATOMIC_RELEASE);
    __atomic_store_n(&last_reconnect_ns, 0, __ATOMIC_RELEASE);
    if (had_server || retry_timer) tt_log("audio: %sconnected to PipeWire\n", had_server ? "re" : "");
    __atomic_store_n(&had_server, true, __ATOMIC_RELEASE);
    pw.p_pw_thread_loop_signal(loop, false);
}
void core_error(void *, uint32_t id, int, int res, const char *msg)
{
    if (id != PW_ID_CORE || __atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) return;
    int st = __atomic_load_n(&core_state, __ATOMIC_ACQUIRE);
    if (!retry_timer || st == CORE_CONNECTED) tt_log("audio: PipeWire error %d: %s\n", res, msg ? msg : "");   /* (not at every new try) */
    if (is_fatal_core_error(res) && st != CORE_DEAD) {
        __atomic_store_n(&core_state, CORE_DEAD, __ATOMIC_RELEASE);
        __atomic_add_fetch(&core_gen, 1, __ATOMIC_RELEASE);
        /* Mark every active stream invalidated and wake its WASAPI pump thread.
         * Never destroy pw_stream or mutate its listener_list here: with PW_STREAM_FLAG_RT_PROCESS
         * PipeWire's RT thread may still be draining; ~PwStream() runs pw_stream_destroy() under LoopLock. */
        for (PwStream *s : active_streams) invalidate_stream(s);
        /* Report all nodes gone so IMMNotificationClient sees DEVICE_STATE_NOTPRESENT promptly. Actual pw_core_disconnect(core)
         * runs outside core_error dispatch under LoopLock on the next cleanup/reconnect: the program's next call, or on_retry. */
        drop_globals_locked();
        if (!__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) set_retry_locked(true);
    }
    pw.p_pw_thread_loop_signal(loop, false);
}
const pw_core_events core_events = { PW_VERSION_CORE_EVENTS, nullptr, core_done, nullptr, core_error, nullptr, nullptr, nullptr };

/* the absolute time `sec` seconds from now, for waits bounded as a whole: any signal of the loop
 * (another stream's state change, a core error) wakes a waiter, which then must not start a new
 * timeout (bug: a relative 2 s per wakeup) */
timespec deadline(int sec)
{
    timespec t = {};
    pw.p_pw_thread_loop_get_time(loop, &t, (int64_t)sec * SPA_NSEC_PER_SEC);
    return t;
}
/* Tear down the current pw_core / registry / metadata / settings / nodes while keeping loop and
 * context alive (LoopLock held, called outside core_error dispatch). */
void cleanup_dead_core_locked()
{
    drop_globals_locked();
    if (core) {
        std::vector<PwStream *> dead_streams;
        dead_streams.swap(active_streams);
        for (PwStream *s : dead_streams) destroy_stream_locked(s);
        if (registry) spa_hook_remove(&registry_listener);
        spa_hook_remove(&core_listener);
        pw.p_pw_core_disconnect(core);   /* destroys registry & bound proxies */
        core = nullptr;
        registry = nullptr;
    }
}
/* Start a connection on the existing context (LoopLock held, core_state DEAD); core_done() ends it. False: no server, at once. */
bool start_connect_locked()
{
    if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) return false;
    cleanup_dead_core_locked();
    __atomic_store_n(&core_state, CORE_CONNECTING, __ATOMIC_RELEASE);
    connect_started_ns = mono_ns();
    core_listener = {};
    registry_listener = {};
    core = pw.p_pw_context_connect(context, nullptr, 0);   /* nullptr: no server (fails at once) */
    if (core) {
        pw_core_add_listener(core, &core_listener, &core_events, nullptr);
        registry = pw_core_get_registry(core, PW_VERSION_REGISTRY, 0);
        if (registry) {
            pw_registry_add_listener(registry, &registry_listener, &registry_events, nullptr);
            syncs_left = 2;
            sync_seq = pw_core_sync(core, PW_ID_CORE, 0);
            return true;
        }
    }
    __atomic_store_n(&core_state, CORE_DEAD, __ATOMIC_RELEASE);
    cleanup_dead_core_locked();
    return false;
}
/* the retry timer (loop thread): a program that waits for IMMNotificationClient asks for nothing meanwhile. A server that
 * accepts and does not answer yet keeps its connection, however long it takes. */
void on_retry(void *, uint64_t)
{
    if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) { set_retry_locked(false); return; }
    if (__atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_DEAD) start_connect_locked();
    if (__atomic_load_n(&core_state, __ATOMIC_ACQUIRE) != CORE_DEAD) set_retry_locked(false);
}
/* for a program's call (LoopLock held): 2 s in all from the start of the connection, also when it is not ours: a server that
 * accepts but never answers must not stall every MMDevAPI call (bug: 4 s, then success with no devices and no log line) */
bool connect_locked()
{
    if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) return false;
    if (__atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_DEAD) {
        uint64_t last = __atomic_load_n(&last_reconnect_ns, __ATOMIC_ACQUIRE);
        if (last && mono_ns() - last < RECONNECT_BACKOFF_NS) return false;
        start_connect_locked();
    }
    int64_t left = (int64_t)(connect_started_ns + 2 * SPA_NSEC_PER_SEC - mono_ns());
    timespec until = {};
    pw.p_pw_thread_loop_get_time(loop, &until, left > 0 ? left : 0);
    while (left > 0 && __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_CONNECTING &&
           !__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE))
        if (pw_loop_timed_wait(&until) != 0) break;
    int st = __atomic_load_n(&core_state, __ATOMIC_ACQUIRE);
    if (st == CORE_DEAD && !__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&last_reconnect_ns, mono_ns(), __ATOMIC_RELEASE);
        set_retry_locked(true);
    }
    return st == CORE_CONNECTED && !__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE);
}
/* init failed before there was a connection (loop unpublished and unlocked): the thread, the context and the library go */
void teardown(pw_thread_loop *lp, pw_context *ctx)
{
    if (lp) pw.p_pw_thread_loop_stop(lp);
    if (ctx) pw.p_pw_context_destroy(ctx);
    if (lp) pw.p_pw_thread_loop_destroy(lp);
    pw.p_pw_deinit();
    dlclose(pw_lib);
    pw_lib = nullptr;
}

Node *find_node(const std::string &name, int flow)
{
    for (Node *n : nodes) if (n->name == name && n->flow == flow) return n;
    return nullptr;
}

/* ------------------------------------------------------------------ streams */

spa_audio_format spa_fmt(SampleFmt f)
{
    switch (f) {
    case FMT_U8: return SPA_AUDIO_FORMAT_U8;
    case FMT_S16: return SPA_AUDIO_FORMAT_S16_LE;
    case FMT_S24: return SPA_AUDIO_FORMAT_S24_LE;
    case FMT_S24_32: return SPA_AUDIO_FORMAT_S24_32_LE;
    case FMT_S32: return SPA_AUDIO_FORMAT_S32_LE;
    default: return SPA_AUDIO_FORMAT_F32_LE;
    }
}

class PwStream final : public Stream {
public:
    pw_stream *s_ = nullptr;
    spa_hook listener_ = {};
    int flow_ = 0;
    bool follow_default_ = true;
    std::string target_name_;
    bool capture_;
    unsigned block_, rate_;
    uint32_t period_;
    /* the ring: frames; separate producer, consumer, RT-notify, and waiter hot atomics onto distinct 64B cache lines */
    BYTE *ring_ = nullptr;
    uint32_t cap_;
    BYTE silence_;
    bool rest_ = false;           /* atomic: see Stream::rest */
    bool invalidated_ = false;    /* atomic: true after core_error / stream error / unexpected disconnect */
    bool connected_ = false;      /* loop thread: stream reached PAUSED or STREAMING */
    bool registered_ = false;     /* loop thread: added to active_streams */
    bool destroying_ = false;     /* loop thread: ~PwStream() is tearing down s_ */
    pw_stream_state state_ = PW_STREAM_STATE_CONNECTING;

    alignas(64) uint64_t w_ = 0;  /* producer cursor */
    uint64_t drop_to_ = 0;        /* render flush: the consumer skips to this write position */
    uint32_t flush_seq_ = 0;

    alignas(64) uint64_t r_ = 0;  /* consumer cursor */
    uint32_t flush_done_ = 0;

    alignas(64) uint32_t wake_seq_ = 0;   /* futex word: bumped on RT process(), invalidate(), or wake() */
    uint32_t rt_seq_ = 0;                 /* bumped ONLY on RT process() */
    uint32_t underrun_seq_ = 0;           /* bumped on RT render underrun (avail < quantum) */
    uint32_t quantum_ = 0;
    uint64_t delay_ = 0;                  /* server thread: from the stream to the device, as it was told last */

    alignas(64) uint32_t waiters_ = 0;    /* sleeper count for waiter-gated futex_wake */

    StreamClock clock_;

    PwStream(bool capture, const StreamFormat &f, uint32_t period, bool low_latency)
        : capture_(capture), block_(f.block), rate_(f.rate), period_(period),
          silence_(f.fmt == FMT_U8 ? 0x80 : 0), quantum_(seed_quantum(period, f.rate, low_latency))
    {
        uint32_t cap_q = quantum_;
        uint32_t maxq = scale_graph_quantum(__atomic_load_n(&clock_max_quantum, __ATOMIC_ACQUIRE), f.rate);
        if (maxq > cap_q) cap_q = maxq;
        cap_ = 16384;
        while (cap_ < 262144u && ((uint64_t)cap_ < 8ULL * period || (uint64_t)cap_ < 4ULL * cap_q)) cap_ *= 2;
    }
    bool init_ring()
    {
        size_t n = (size_t)cap_ * block_;
        ring_ = (BYTE *)malloc(n);
        if (!ring_) return false;
        memset(ring_, silence_, n);
        return true;
    }
    ~PwStream()
    {
        if (loop && registered_) {
            LoopLock l;
            for (size_t i = 0; i < active_streams.size(); i++)
                if (active_streams[i] == this) { active_streams[i] = active_streams.back(); active_streams.pop_back(); break; }
            if (s_) {
                destroying_ = true;
                pw_stream *ps = s_;
                /* Do not remove listener_ before pw_stream_destroy(): with PW_STREAM_FLAG_RT_PROCESS,
                 * PipeWire's RT data thread walks the listener list without holding the thread-loop lock.
                 * pw_stream_destroy() disconnects, synchronizes with the RT loop, and cleans listeners.
                 * Clear s_ only after pw_stream_destroy() returns so a draining process() never sees null. */
                pw.p_pw_stream_destroy(ps);
                __atomic_store_n(&s_, nullptr, __ATOMIC_RELEASE);
            }
        }
        free(ring_);
    }
    static uint64_t ld(const uint64_t *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
    static void st(uint64_t *p, uint64_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }

    /* RT-safe, lock-free waiter-gated wakeup (no allocations, no mutexes, no TEB) */
    void notify_waiter(bool from_rt)
    {
        if (from_rt && __atomic_load_n(&rest_, __ATOMIC_RELAXED)) return;
        if (from_rt) __atomic_add_fetch(&rt_seq_, 1, __ATOMIC_RELEASE);
        __atomic_add_fetch(&wake_seq_, 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&waiters_, __ATOMIC_SEQ_CST) != 0)
            tt_futex_wake(&wake_seq_, INT_MAX);
    }
    WINAPI __attribute__((noinline, cold)) void wake_futex_ms()
    {
        tt_futex_wake(&wake_seq_, INT_MAX);
    }
    void invalidate()
    {
        __atomic_store_n(&invalidated_flag_, true, __ATOMIC_RELEASE);
        if (!__atomic_exchange_n(&invalidated_, true, __ATOMIC_ACQ_REL))
            notify_waiter(false);
    }
    bool is_invalidated() const override { return __atomic_load_n(&invalidated_, __ATOMIC_ACQUIRE); }
    bool ready() const override
    {
        pw_stream_state st = __atomic_load_n(&state_, __ATOMIC_ACQUIRE);
        return st == PW_STREAM_STATE_PAUSED || st == PW_STREAM_STATE_STREAMING;
    }
    uint32_t wake_seq() const override { return __atomic_load_n(&wake_seq_, __ATOMIC_ACQUIRE); }
    void WINAPI TT_NOSP wake() override
    {
        __atomic_add_fetch(&wake_seq_, 1, __ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&waiters_, __ATOMIC_SEQ_CST) != 0, 0))
            wake_futex_ms();
    }
    void rest(bool on) override { __atomic_store_n(&rest_, on, __ATOMIC_RELAXED); }
    int wait_event(uint32_t &last_rt_seq, uint32_t expected_wseq, const struct timespec *abs_mono) override
    {
        uint32_t rt = __atomic_load_n(&rt_seq_, __ATOMIC_ACQUIRE);
        if (rt != last_rt_seq) { last_rt_seq = rt; return 1; }
        if (is_invalidated() || __atomic_load_n(&wake_seq_, __ATOMIC_ACQUIRE) != expected_wseq) return -1;

        __atomic_add_fetch(&waiters_, 1, __ATOMIC_SEQ_CST);
        rt = __atomic_load_n(&rt_seq_, __ATOMIC_SEQ_CST);
        if (rt != last_rt_seq) {
            __atomic_sub_fetch(&waiters_, 1, __ATOMIC_RELEASE);
            last_rt_seq = rt;
            return 1;
        }
        if (is_invalidated() || __atomic_load_n(&wake_seq_, __ATOMIC_SEQ_CST) != expected_wseq) {
            __atomic_sub_fetch(&waiters_, 1, __ATOMIC_RELEASE);
            return -1;
        }
#ifdef SYS_futex_time64
        long nr = sizeof(abs_mono->tv_sec) > sizeof(long) ? SYS_futex_time64 : SYS_futex;
#else
        long nr = SYS_futex;
#endif
        long r = syscall(nr, &wake_seq_, FUTEX_WAIT_BITSET_PRIVATE, expected_wseq, abs_mono, nullptr, FUTEX_BITSET_MATCH_ANY);
        int err = r < 0 ? errno : 0;
        __atomic_sub_fetch(&waiters_, 1, __ATOMIC_RELEASE);

        rt = __atomic_load_n(&rt_seq_, __ATOMIC_ACQUIRE);
        if (rt != last_rt_seq) { last_rt_seq = rt; return 1; }
        if (r < 0 && (err == ETIMEDOUT || err == EINVAL)) return 0;
        return -1;
    }

    /* real-time data thread: lock-free, no allocation, no TEB */
    void process()
    {
        pw_stream *ps = __atomic_load_n(&s_, __ATOMIC_ACQUIRE);
        if (!ps) return;
        pw_buffer *b = pw.p_pw_stream_dequeue_buffer(ps);
        if (!b) return;
        spa_data *d = &b->buffer->datas[0];
        if (!d->data) { pw.p_pw_stream_queue_buffer(ps, b); return; }
        uint32_t n, k = 0;
        uint64_t index = 0;
        if (!capture_) {
            n = d->maxsize / block_;
            if (b->requested && b->requested < n) n = (uint32_t)b->requested;
            if (n) __atomic_store_n(&quantum_, n, __ATOMIC_RELAXED);
            uint32_t fs = __atomic_load_n(&flush_seq_, __ATOMIC_ACQUIRE);
            if (fs != flush_done_) {
                uint64_t dt = ld(&drop_to_);
                if (dt > r_) st(&r_, dt);
                flush_done_ = fs;
            }
            uint64_t r = index = r_, avail = ld(&w_) - r;
            k = avail < n ? (uint32_t)avail : n;
            BYTE *dst = (BYTE *)d->data;
            uint32_t mask = cap_ - 1;
            for (uint32_t done = 0; done < k;) {
                uint32_t at = (uint32_t)(r + done) & mask, run = cap_ - at < k - done ? cap_ - at : k - done;
                memcpy(dst + (size_t)done * block_, ring_ + (size_t)at * block_, (size_t)run * block_);
                done += run;
            }
            if (k < n) memset(dst + (size_t)k * block_, silence_, (size_t)(n - k) * block_);   /* underrun: silence */
            st(&r_, r + k);
            if (k < n) __atomic_add_fetch(&underrun_seq_, 1, __ATOMIC_RELEASE);
            d->chunk->offset = 0;
            d->chunk->stride = block_;
            d->chunk->size = n * block_;
        } else {
            uint32_t off = d->chunk->offset < d->maxsize ? d->chunk->offset : 0;
            uint32_t size = d->chunk->size < d->maxsize - off ? d->chunk->size : d->maxsize - off;
            n = size / block_;
            if (n) __atomic_store_n(&quantum_, n, __ATOMIC_RELAXED);
            uint64_t w = w_, freef = cap_ - (w - ld(&r_));
            if (n > freef) n = (uint32_t)freef;   /* the reader fell behind: drop the newest */
            if (n) {
                const BYTE *src = (const BYTE *)d->data + off;
                uint32_t mask = cap_ - 1;
                for (uint32_t done = 0; done < n;) {
                    uint32_t at = (uint32_t)(w + done) & mask, run = cap_ - at < n - done ? cap_ - at : n - done;
                    memcpy(ring_ + (size_t)at * block_, src + (size_t)done * block_, (size_t)run * block_);
                    done += run;
                }
                clock_.got(w + n, tt_host_boottime_100ns());   /* publish timestamp before w_ so read_time() never sees t == 0 */
                st(&w_, w + n);
            }
        }
        pw.p_pw_stream_queue_buffer(ps, b);
        if (!capture_) {
            pw_time t = {};
            if (pw.p_pw_stream_get_time_n(ps, &t, sizeof t) >= 0) delay_ = delay_frames(t) + t.queued / block_ + t.buffered;
            clock_.gave(index, k, n, delay_, tt_host_boottime_100ns());
        }
        notify_waiter(true);
    }

    void set_active(bool on) override
    {
        if (is_invalidated()) return;
        LoopLock l;
        if (!s_ || is_invalidated() || __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) != CORE_CONNECTED) return;
        if (on) clock_.start(tt_host_boottime_100ns());
        pw.p_pw_stream_set_active(s_, on);
    }
    void flush() override
    {
        if (is_invalidated()) return;
        if (capture_) {
            st(&r_, ld(&w_));
            LoopLock l;
            if (s_ && !is_invalidated() && __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_CONNECTED)
                pw.p_pw_stream_flush(s_, false);
            return;
        }
        st(&drop_to_, ld(&w_));
        __atomic_add_fetch(&flush_seq_, 1, __ATOMIC_ACQ_REL);
        LoopLock l;
        if (s_ && !is_invalidated() && __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_CONNECTED)
            pw.p_pw_stream_flush(s_, false);
        static const int test_hold_ms = []() {
            const char *h = getenv("TITANIA_TEST_HOOKS"), *v = getenv("TITANIA_TEST_PW_HOLD_LOCK_MS");
            return (h && !strcmp(h, "1") && v) ? atoi(v) : 0;
        }();
        if (__builtin_expect(test_hold_ms > 0, 0)) {
            struct timespec ts = { test_hold_ms / 1000, (long)(test_hold_ms % 1000) * 1000000L }, rem = {};
            while (nanosleep(&ts, &rem) < 0 && errno == EINTR) ts = rem;
        }
    }
    uint32_t WINAPI TT_NOSP buffered_frames(uint32_t period) override
    {
        TT_LEAF();
        uint32_t q = __atomic_load_n(&quantum_, __ATOMIC_RELAXED);
        return period + (q > period ? q : period);   /* one period ahead of the next quantum */
    }
    uint32_t queued_frames() const override
    {
        uint64_t w = ld(&w_), r = ld(&r_), dt = ld(&drop_to_);
        uint64_t eff_r = dt > r ? dt : r;
        return w > eff_r ? (uint32_t)(w - eff_r) : 0;
    }
    uint32_t underrun_seq() const override { return __atomic_load_n(&underrun_seq_, __ATOMIC_ACQUIRE); }
    uint32_t WINAPI TT_NOSP writable() override
    {
        TT_LEAF();
        uint32_t q = __atomic_load_n(&quantum_, __ATOMIC_RELAXED);
        uint64_t target = (uint64_t)period_ + (q > period_ ? q : period_);
        if (target > cap_) target = cap_;
        uint64_t w = ld(&w_), r = ld(&r_), dt = ld(&drop_to_);
        uint64_t eff_r = dt > r ? dt : r;
        uint64_t fill = w > eff_r ? w - eff_r : 0;
        uint64_t want = fill >= target ? 0 : target - fill;
        uint64_t phys_used = w > r ? w - r : 0;
        uint64_t phys_free = cap_ > phys_used ? cap_ - phys_used : 0;
        if (want > phys_free) want = phys_free;
        return (uint32_t)want;
    }
    void write(const void *data, uint32_t frames) override
    {
        uint64_t w = w_, freef = cap_ - (w - ld(&r_));
        if (frames > freef) frames = (uint32_t)freef;
        uint32_t mask = cap_ - 1;
        for (uint32_t done = 0; done < frames;) {
            uint32_t at = (uint32_t)(w + done) & mask, run = cap_ - at < frames - done ? cap_ - at : frames - done;
            memcpy(ring_ + (size_t)at * block_, (const BYTE *)data + (size_t)done * block_, (size_t)run * block_);
            done += run;
        }
        st(&w_, w + frames);
    }
    uint32_t read(void *data, uint32_t max) override
    {
        uint64_t r = r_, avail = ld(&w_) - r;
        uint32_t k = avail < max ? (uint32_t)avail : max;
        uint32_t mask = cap_ - 1;
        for (uint32_t done = 0; done < k;) {
            uint32_t at = (uint32_t)(r + done) & mask, run = cap_ - at < k - done ? cap_ - at : k - done;
            memcpy((BYTE *)data + (size_t)done * block_, ring_ + (size_t)at * block_, (size_t)run * block_);
            done += run;
        }
        st(&r_, r + k);
        return k;
    }
    /* delay to the device in stream frames */
    uint64_t delay_frames(const pw_time &t)
    {
        if (t.delay <= 0 || !t.rate.denom) return 0;
        return (uint64_t)t.delay * t.rate.num * rate_ / t.rate.denom;
    }
    uint64_t WINAPI TT_NOSP heard(uint64_t now) override { return clock_.heard(now, rate_, __atomic_load_n(&quantum_, __ATOMIC_RELAXED)); }
    uint64_t TT_NOSP total_frames(uint64_t *time) override { return clock_.total_since_start(time); }
    uint64_t TT_NOSP read_time() override
    {
        uint64_t t, n = clock_.total(&t);
        return t + (int64_t)(r_ - n) * 10000000 / (int)rate_;
    }
    uint64_t latency_frames() override
    {
        if (is_invalidated()) return 0;
        LoopLock l;
        if (!s_ || is_invalidated()) return 0;
        pw_time t = {};
        if (pw.p_pw_stream_get_time_n(s_, &t, sizeof t) < 0) return 0;
        return delay_frames(t);
    }
    uint32_t quantum_frames() override
    {
        uint32_t q = __atomic_load_n(&quantum_, __ATOMIC_RELAXED);
        if (q) return q;
        if (!is_invalidated()) {
            LoopLock l;
            if (s_ && !is_invalidated()) {
                pw_time t = {};
                if (pw.p_pw_stream_get_time_n(s_, &t, sizeof t) >= 0 && t.size) return (uint32_t)t.size;
            }
        }
        return 0;
    }
};
static_assert(alignof(StreamClock) >= 64, "StreamClock must be cache-line aligned");
static_assert(alignof(PwStream) >= 64, "PwStream must be cache-line aligned");

void invalidate_stream(PwStream *s) { s->invalidate(); }
void invalidate_pinned_streams(int flow, const std::string &name)
{
    for (PwStream *s : active_streams)
        if (!s->follow_default_ && s->flow_ == flow && s->target_name_ == name)
            s->invalidate();
}
void destroy_stream_locked(PwStream *s)
{
    s->invalidate();
    if (!s->s_) return;
    s->destroying_ = true;
    pw_stream *ps = s->s_;
    pw.p_pw_stream_destroy(ps);
    __atomic_store_n(&s->s_, nullptr, __ATOMIC_RELEASE);
}

void on_stream_destroy(void *data)
{
    PwStream *s = (PwStream *)data;
    for (size_t i = 0; i < active_streams.size(); i++)
        if (active_streams[i] == s) { active_streams[i] = active_streams.back(); active_streams.pop_back(); break; }
    /* pw_stream_destroy() emits destroy listeners before stream_disconnect() drains the RT thread;
     * keep s_ intact while destroying_ is set (cleared only after pw_stream_destroy() returns). */
    if (!s->destroying_) {
        __atomic_store_n(&s->s_, nullptr, __ATOMIC_RELEASE);
        s->invalidate();
    }
    static const bool test_race = []() {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *r = getenv("TITANIA_TEST_PW_DESTROY_RACE");
        return h && !strcmp(h, "1") && r && !strcmp(r, "1");
    }();
    if (__builtin_expect(test_race, 0)) s->process();
}
void on_process(void *data) { ((PwStream *)data)->process(); }
void on_state(void *data, pw_stream_state, pw_stream_state state, const char *err)
{
    PwStream *s = (PwStream *)data;
    __atomic_store_n(&s->state_, state, __ATOMIC_RELEASE);
    if (state == PW_STREAM_STATE_PAUSED || state == PW_STREAM_STATE_STREAMING) {
        s->connected_ = true;
    } else if (state == PW_STREAM_STATE_ERROR) {
        tt_log("audio: PipeWire stream error: %s\n", err ? err : "");
        s->invalidate();
    } else if (state == PW_STREAM_STATE_UNCONNECTED && s->connected_ && !s->destroying_) {
        s->invalidate();
    }
    pw.p_pw_thread_loop_signal(loop, false);
}
pw_stream_events stream_events()
{
    pw_stream_events e = {};
    e.version = PW_VERSION_STREAM_EVENTS;
    e.destroy = on_stream_destroy;
    e.state_changed = on_state;
    e.process = on_process;
    return e;
}
const pw_stream_events the_stream_events = stream_events();

class PwBackend final : public Backend {
public:
    PwBackend() { name = "pipewire"; }
    bool init() override
    {
        if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) { fail = "process exiting"; return false; }
        if ((fail = load_pw())) return false;
        pw.p_pw_init(nullptr, nullptr);
        pw_thread_loop *lp = pw.p_pw_thread_loop_new("titania-pw", nullptr);
        pw_context *ctx = lp ? pw.p_pw_context_new(pw.p_pw_thread_loop_get_loop(lp), nullptr, 0) : nullptr;
        if (!ctx || pw.p_pw_thread_loop_start(lp) < 0) { fail = "cannot start a PipeWire client loop"; teardown(lp, ctx); return false; }
        context = ctx;
        __atomic_store_n(&loop, lp, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&pw_shutting_down, __ATOMIC_SEQ_CST)) { fail = "process exiting"; return false; }
        tt_audio_signal_arm();
        LoopLock l;
        if (connect_locked()) return true;
        if (__atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_CONNECTING) fail = "the PipeWire server does not answer";
        return false;
    }
    bool keeps_trying() const override { return loop && !__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE); }
    bool ensure_connected() override
    {
        if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) return false;
        int st = __atomic_load_n(&core_state, __ATOMIC_ACQUIRE);
        if (st == CORE_CONNECTED) return true;
        if (st == CORE_DEAD) {
            uint64_t last = __atomic_load_n(&last_reconnect_ns, __ATOMIC_ACQUIRE);
            if (last && mono_ns() - last < RECONNECT_BACKOFF_NS) return false;
        }
        LoopLock l;
        return connect_locked();
    }
    bool is_disconnected() const override { return !online() && __atomic_load_n(&had_server, __ATOMIC_ACQUIRE); }
    bool online() const override { return __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) != CORE_DEAD; }
    bool names_defaults() const override
    { return __atomic_load_n(&metadata, __ATOMIC_ACQUIRE) || __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) == CORE_CONNECTING; }
    uint32_t generation() const override { return __atomic_load_n(&core_gen, __ATOMIC_ACQUIRE); }
    bool simulate_disconnect() override
    {
        if (!loop) return false;
        LoopLock l;
        if (__atomic_load_n(&core_state, __ATOMIC_ACQUIRE) != CORE_CONNECTED) return false;
        core_error(nullptr, PW_ID_CORE, 0, -EPIPE, "simulated disconnect");
        return true;
    }
    Stream *open(const std::string &device, int flow, bool follow_default, bool loopback, const StreamFormat &f, uint32_t period,
                 const char *app, bool low_latency, bool wait) override
    {
        if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE)) return nullptr;
        if (wait && !ensure_connected()) return nullptr;
        bool capture = loopback || flow == 1;
        BYTE buf[1024];
        spa_pod_builder b = SPA_POD_BUILDER_INIT(buf, sizeof buf);
        spa_audio_info_raw info = {};
        info.format = spa_fmt(f.fmt);
        info.rate = f.rate;
        info.channels = f.channels;
        unsigned c = 0;
        if (f.mask && (unsigned)__builtin_popcount(f.mask) == f.channels)
            for (unsigned bit = 0; bit < 18 && c < f.channels; bit++) if (f.mask & (1u << bit)) info.position[c++] = spa_pos[bit];
        for (; c < f.channels && c < SPA_AUDIO_MAX_CHANNELS; c++) info.position[c] = SPA_AUDIO_CHANNEL_AUX0 + c;
        const spa_pod *params[1] = { spa_format_audio_raw_build(&b, SPA_PARAM_EnumFormat, &info) };
        LoopLock l;
        if (__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE) || !core || __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) != CORE_CONNECTED) return nullptr;
        pw_properties *props = pw.p_pw_properties_new(PW_KEY_MEDIA_TYPE, "Audio", PW_KEY_MEDIA_CATEGORY, capture ? "Capture" : "Playback",
                                                      PW_KEY_MEDIA_ROLE, "Game", PW_KEY_APP_NAME, app, PW_KEY_NODE_NAME, app,
                                                      PW_KEY_APP_ICON_NAME, "applications-games", nullptr);
        if (!props) return nullptr;
        /* Request period/rate only when the app explicitly asks for low latency (exclusive or IAudioClient3 < 10 ms).
         * For standard 10 ms shared streams, request the graph's existing clock.quantum (scaled to f.rate) so we
         * never lower/re-clock desktop audio, while also preventing PipeWire from floating up to clock.max-quantum
         * (e.g. 8192 frames / 42.7 ms at 192 kHz, exceeding a 40 ms WASAPI buffer and causing fill-to-padding bursts). */
        if (low_latency) {
            uint32_t req = period < 32u ? 32u : period;
            uint32_t minq = scale_graph_quantum(__atomic_load_n(&clock_min_quantum, __ATOMIC_ACQUIRE), f.rate);
            uint32_t maxq = scale_graph_quantum(__atomic_load_n(&clock_max_quantum, __ATOMIC_ACQUIRE), f.rate);
            if (minq && req < minq) req = minq;
            if (maxq && req > maxq) req = maxq;
            pw.p_pw_properties_setf(props, PW_KEY_NODE_LATENCY, "%u/%u", req, f.rate);
        } else if (uint32_t gq = __atomic_load_n(&clock_quantum, __ATOMIC_ACQUIRE)) {
            uint32_t dq = scale_graph_quantum(gq, f.rate);
            uint32_t minq = scale_graph_quantum(__atomic_load_n(&clock_min_quantum, __ATOMIC_ACQUIRE), f.rate);
            uint32_t maxq = scale_graph_quantum(__atomic_load_n(&clock_max_quantum, __ATOMIC_ACQUIRE), f.rate);
            if (minq && dq < minq) dq = minq;
            if (maxq && dq > maxq) dq = maxq;
            if (dq) pw.p_pw_properties_setf(props, PW_KEY_NODE_LATENCY, "%u/%u", dq, f.rate);
        }
        pw.p_pw_properties_set(props, PW_KEY_NODE_DESCRIPTION, loopback ? "WASAPI loopback" : capture ? "WASAPI capture" : "WASAPI stream");
        if (loopback) pw.p_pw_properties_set(props, PW_KEY_STREAM_CAPTURE_SINK, "true");
        if (!follow_default && !device.empty()) pw.p_pw_properties_set(props, PW_KEY_TARGET_OBJECT, device.c_str());
        pw_stream *ps = pw.p_pw_stream_new(core, "WASAPI", props);
        if (!ps) return nullptr;
        PwStream *s = new (std::nothrow) PwStream(capture, f, period, low_latency);
        if (!s || !s->init_ring()) {
            delete s;
            pw.p_pw_stream_destroy(ps);
            return nullptr;
        }
        if (!tt::try_vec_grow(active_streams, active_streams.size() + 1) ||
            !tt::try_str_reserve(s->target_name_, device.size())) {
            delete s;
            pw.p_pw_stream_destroy(ps);
            return nullptr;
        }
        __atomic_store_n(&s->s_, ps, __ATOMIC_RELEASE);
        s->flow_ = flow;
        s->follow_default_ = follow_default;
        s->target_name_ = device;
        s->registered_ = true;
        active_streams.push_back(s);
        pw.p_pw_stream_add_listener(s->s_, &s->listener_, &the_stream_events, s);
        int r = pw.p_pw_stream_connect(s->s_, capture ? PW_DIRECTION_INPUT : PW_DIRECTION_OUTPUT, PW_ID_ANY,
                                       (pw_stream_flags)(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS | PW_STREAM_FLAG_RT_PROCESS |
                                                         PW_STREAM_FLAG_INACTIVE), params, 1);
        timespec until = deadline(2);   /* in all: other streams' state changes wake this wait too */
        while (wait && r >= 0 && !s->is_invalidated() && !s->ready() && !__atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE))
            if (pw_loop_timed_wait(&until) != 0) break;
        if (r < 0) s->invalidate();   /* without wait: a refusal, not "still connecting" */
        if (wait && (s->is_invalidated() || !s->ready())) {
            pw_loop_unlock();
            delete s;
            pw_loop_lock();
            return nullptr;
        }
        return s;
    }
    void set_props(const std::string &device, int flow, const Volume *v, int mute)
    {
        if (__atomic_load_n(&core_state, __ATOMIC_ACQUIRE) != CORE_CONNECTED) return;
        LoopLock l;
        if (!core || __atomic_load_n(&core_state, __ATOMIC_ACQUIRE) != CORE_CONNECTED) return;
        Node *n = find_node(device, flow);
        if (!n || !n->proxy) return;
        BYTE buf[1024];
        spa_pod_builder b = SPA_POD_BUILDER_INIT(buf, sizeof buf);
        spa_pod_frame fr;
        spa_pod_builder_push_object(&b, &fr, SPA_TYPE_OBJECT_Props, SPA_PARAM_Props);
        bool any = false;
        if (v && v->channels > 0) {
            float lin[32];
            unsigned ch = v->channels > 32 ? 32 : v->channels;
            for (unsigned c = 0; c < ch; c++) { double x = (double)v->v[c] / VOL_NORM; lin[c] = (float)(x * x * x); }
            spa_pod_builder_prop(&b, SPA_PROP_channelVolumes, 0);
            spa_pod_builder_array(&b, sizeof(float), SPA_TYPE_Float, ch, lin);
            any = true;
        }
        if (mute >= 0) {
            spa_pod_builder_prop(&b, SPA_PROP_mute, 0);
            spa_pod_builder_bool(&b, mute);
            any = true;
        }
        const spa_pod *pod = (const spa_pod *)spa_pod_builder_pop(&b, &fr);
        if (any) pw_node_set_param((pw_node *)n->proxy, SPA_PARAM_Props, 0, pod);
    }
    void set_volume(const std::string &device, int flow, const Volume &v) override { set_props(device, flow, &v, -1); }
    void set_mute(const std::string &device, int flow, bool mute) override { set_props(device, flow, nullptr, mute); }
};

uint32_t pw_exit_done = 0;

void *audio_exit_worker(void *)
{
    pw_thread_loop *lp = __atomic_load_n(&loop, __ATOMIC_ACQUIRE);
    if (lp) {
        LoopLock l;
        __atomic_store_n(&core_state, CORE_DEAD, __ATOMIC_RELEASE);
        set_retry_locked(false);
        std::vector<PwStream *> dead_streams;
        dead_streams.swap(active_streams);
        for (PwStream *s : dead_streams) destroy_stream_locked(s);
        for (Node *n : nodes)
            if (n->proxy) spa_hook_remove(&n->listener);
        nodes.clear();
        if (metadata) { spa_hook_remove(&metadata_listener); metadata = nullptr; metadata_id = SPA_ID_INVALID; }
        if (settings) { spa_hook_remove(&settings_listener); settings = nullptr; settings_id = SPA_ID_INVALID; }
        if (core) {
            if (registry) spa_hook_remove(&registry_listener);
            spa_hook_remove(&core_listener);
            pw.p_pw_core_disconnect(core);   /* destroys registry & bound proxies, closes PipeWire socket */
            core = nullptr;
            registry = nullptr;
        }
        pw.p_pw_thread_loop_signal(lp, false);
    }
    __atomic_store_n(&pw_exit_done, 1u, __ATOMIC_RELEASE);
    tt_futex_wake(&pw_exit_done, INT_MAX);
    return nullptr;
}

} // namespace

Backend *tt_audio_be::make_pipewire_backend() { return new (std::nothrow) PwBackend(); }

extern "C" volatile int tt_process_exiting;
extern "C" bool tt_audio_exiting(void)
{
    return __atomic_load_n(&pw_shutting_down, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) != 0;
}

/* Disconnect active PipeWire streams and core before _exit() / exit_mm() so the server drops
 * our PW_STREAM_FLAG_RT_PROCESS node immediately instead of xrunning the shared sink while the
 * kernel tears down the process address space. Runs locked teardown on a detached helper thread
 * with a bounded 200 ms wait so a wedged/dead holder of LoopLock or audio locks can never hang
 * exit, and racing exiters wait for the in-flight teardown rather than exiting prematurely. */
extern "C" void tt_audio_process_exit(void)
{
    bool first = !__atomic_exchange_n(&pw_shutting_down, true, __ATOMIC_SEQ_CST);
    __atomic_store_n(&core_state, CORE_DEAD, __ATOMIC_RELEASE);
    pw_thread_loop *lp = __atomic_load_n(&loop, __ATOMIC_SEQ_CST);
    if (!lp) {
        if (first) {
            __atomic_store_n(&pw_exit_done, 1u, __ATOMIC_RELEASE);
            tt_futex_wake(&pw_exit_done, INT_MAX);
        }
        return;
    }
    if (first) {
        if (pw_loop_depth > 0 || pw.p_pw_thread_loop_in_thread(lp)) {
            __atomic_store_n(&pw_exit_done, 1u, __ATOMIC_RELEASE);
            tt_futex_wake(&pw_exit_done, INT_MAX);
            return;
        }
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        long min_stk = sysconf(_SC_THREAD_STACK_MIN);
        size_t stk_sz = (min_stk > 0 && (size_t)min_stk > (128u << 10)) ? (size_t)min_stk : (128u << 10);
        pthread_attr_setstacksize(&attr, stk_sz);
        sigset_t all, prev;
        sigfillset(&all);
        sigdelset(&all, SIGSEGV);
        sigdelset(&all, SIGBUS);
        sigdelset(&all, SIGFPE);
        sigdelset(&all, SIGILL);
        sigdelset(&all, SIGABRT);
        pthread_sigmask(SIG_SETMASK, &all, &prev);
        pthread_t th;
        int rc = pthread_create(&th, &attr, audio_exit_worker, nullptr);
        pthread_sigmask(SIG_SETMASK, &prev, nullptr);
        pthread_attr_destroy(&attr);
        if (rc != 0) {
            __atomic_store_n(&pw_exit_done, 1u, __ATOMIC_RELEASE);
            tt_futex_wake(&pw_exit_done, INT_MAX);
            return;
        }
    }
    struct timespec dl = {};
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_nsec += 200000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec += 1; dl.tv_nsec -= 1000000000L; }
    while (!__atomic_load_n(&pw_exit_done, __ATOMIC_ACQUIRE)) {
        struct timespec now = {};
        clock_gettime(CLOCK_MONOTONIC, &now);
        int64_t rem_ns = (int64_t)(dl.tv_sec - now.tv_sec) * 1000000000LL + (dl.tv_nsec - now.tv_nsec);
        if (rem_ns <= 0) break;
        struct timespec rel = { (time_t)(rem_ns / 1000000000LL), (long)(rem_ns % 1000000000LL) };
        if (tt_futex_wait(&pw_exit_done, 0u, &rel) < 0 && errno == ETIMEDOUT) break;
    }
}

/* H89 P2-3 headless self-test (TITANIA_TEST_HOOKS=1): PwStream::process capture overrun & 0-frame quantum preservation. */
uint32_t tt_audio_pw_test_h89(void)
{
    if (loop) return 0x0Fu;   /* skip when a live PipeWire thread is active */
    StreamFormat fmt = { FMT_S16, 2, 48000, 0, 4 };
    PwStream s(true, fmt, 480, false);
    if (!s.init_ring()) return 0;
    s.s_ = (pw_stream *)(uintptr_t)0x1;   /* non-null sentinel; registered_ is false so ~PwStream never calls pw_stream_destroy */

    std::vector<BYTE> src((size_t)s.cap_ * fmt.block, 0x5Au);
    spa_chunk chunk = {};
    spa_data sdata = {};
    sdata.data = src.data();
    sdata.maxsize = (uint32_t)src.size();
    sdata.chunk = &chunk;
    spa_buffer sbuf = {};
    sbuf.n_datas = 1;
    sbuf.datas = &sdata;
    pw_buffer pbuf = {};
    pbuf.buffer = &sbuf;

    static pw_buffer *cur_buf;
    cur_buf = &pbuf;
    auto saved_deq = pw.p_pw_stream_dequeue_buffer;
    auto saved_que = pw.p_pw_stream_queue_buffer;
    pw.p_pw_stream_dequeue_buffer = [](pw_stream *) -> pw_buffer * { return cur_buf; };
    pw.p_pw_stream_queue_buffer = [](pw_stream *, pw_buffer *) -> int { return 0; };

    uint32_t bits = 0;
    /* 1. Fill capture ring completely (n == cap_) */
    chunk.offset = 0;
    chunk.size = s.cap_ * fmt.block;
    s.process();
    uint64_t t1 = s.read_time();
    if (s.queued_frames() == s.cap_ && __atomic_load_n(&s.quantum_, __ATOMIC_RELAXED) == s.cap_ && t1 != 0)
        bits |= 0x01u;

    /* 2. Sleep 20 ms, then deliver overrun chunk (freef == 0): quantum updates to 256, read_time() stays exact t1 */
    struct timespec ts = { 0, 20000000L }, rem = {};
    while (nanosleep(&ts, &rem) < 0 && errno == EINTR) ts = rem;
    chunk.size = 256u * fmt.block;
    s.process();
    uint64_t t2 = s.read_time();
    if (t2 == t1 && s.queued_frames() == s.cap_ && __atomic_load_n(&s.quantum_, __ATOMIC_RELAXED) == 256u)
        bits |= 0x02u;

    /* 3. Deliver 0-frame chunk (size < block_): quantum stays 256, read_time() stays t1 */
    chunk.size = 2u;
    s.process();
    if (s.read_time() == t1 && __atomic_load_n(&s.quantum_, __ATOMIC_RELAXED) == 256u)
        bits |= 0x04u;

    /* 4. Drain half the ring and capture 128 new frames: w_ advances, quantum updates to 128, read_time advances */
    std::vector<BYTE> sink((size_t)(s.cap_ / 2) * fmt.block);
    uint32_t got = s.read(sink.data(), s.cap_ / 2);
    chunk.size = 128u * fmt.block;
    s.process();
    if (got == s.cap_ / 2 && s.queued_frames() == s.cap_ / 2 + 128u &&
        __atomic_load_n(&s.quantum_, __ATOMIC_RELAXED) == 128u && s.read_time() > t1)
        bits |= 0x08u;

    pw.p_pw_stream_dequeue_buffer = saved_deq;
    pw.p_pw_stream_queue_buffer = saved_que;
    s.s_ = nullptr;
    return bits;
}
