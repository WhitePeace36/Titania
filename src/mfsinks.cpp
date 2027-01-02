/*
 * Media Foundation sinks (mf.dll, evr.dll): the sample grabber sink (MFCreateSampleGrabberSinkActivate),
 * the streaming audio renderer on Titania's WASAPI (MFCreateAudioRenderer, MFCreateAudioRendererActivate)
 * and the enhanced video renderer drawing into the application's window with GDI
 * (MFCreateVideoRendererActivate, MFCreateVideoRenderer).
 *
 * Each is a media sink with one fixed stream sink and a presenter thread (a Windows thread) that
 * renders the queued samples against the presentation clock: the grabber hands each sample to the
 * application's callback at its presentation time (at once with MF_SAMPLEGRABBERSINK_IGNORE_CLOCK),
 * the audio renderer writes PCM so it is heard at its time (volume and per-channel volume applied
 * here; other rates than 1 are muted), the video renderer paints the newest due frame and drops late
 * ones. The stream sink requests samples (MEStreamSinkRequestSample) to keep a few queued and
 * answers end-of-segment markers once everything before them was rendered.
 */
#include "mf_ext.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#define TT_BUILTIN_CACHED(dll, name) __extension__ ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "com.h"
#include "util/audio_keep.h"
#include "util/clock_sync.h"
#include "util/endian.h"
#include "util/fiber_tls.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/istream_read.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/io_threads.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "mf_ffmpeg.h"
#include "mf_dxva_ifaces.h"
#include "wasapi_com.h"
#include "gdi.h"
#include "util/com_cold.h"
#include <cfloat>
#include <climits>
#include <deque>
#include <new>
#include <unordered_set>

extern bool tt_process_is_shutting_down(void);

using namespace tt_mfattr;

namespace {
using tt::StackGuid;
static inline __attribute__((always_inline)) bool zero_out(auto **p) { return tt::com_clear(p); }
template <class Fn>
static inline HRESULT with_sg(const GUID &src, Fn &&fn)
{
    StackGuid sg(src);
    if (!sg) return E_OUTOFMEMORY;
    return fn(static_cast<const GUID &>(sg));
}
}

extern WINAPI long tt_com_apartment(void); /* src/misc.cpp */

constexpr HRESULT MF_E_NO_AUDIO_PLAYBACK_DEVICE = (HRESULT)0xC00D4E84, MF_E_STATE_TRANSITION_PENDING = (HRESULT)0xC00D36DC, E_ABORT_ = (HRESULT)0x80004004;
enum : DWORD { MEDIASINK_FIXED_STREAMS = 1, MEDIASINK_RATELESS = 4, MEDIASINK_CAN_PREROLL = 16, MEStreamSinkScrubSampleComplete_ = 308 };

namespace {
template <class T> static tt::ComBoxNode<T> *hold_comref(tt::CallRefs &refs, tt::ComBox<T> &r)
{
    tt::ComBoxNode<T> *b = r.detach();
    if (b) refs.hold(b, [](void *p) { if (p && !tt_unwind_ending) static_cast<tt::ComBoxNode<T> *>(p)->release(); });
    return b;
}
}   /* namespace */

TT_GUID(IID_IMFFinalizableMediaSink, 0xeaecb74a, 0x9a50, 0x42ce, 0x95, 0x41, 0x6a, 0x7f, 0x57, 0xaa, 0x4a, 0xd7);
struct IMFFinalizableMediaSink_ : IMFMediaSink_ {
    virtual HRESULT WINAPI BeginFinalize(IMFAsyncCallback_ *cb, tt::IUnknown *state) = 0;
    virtual HRESULT WINAPI EndFinalize(IMFAsyncResult_ *result) = 0;
};
TT_GUID(IID_IMFTimer_, 0xe56e4cbd, 0x8f70, 0x49d8, 0xa0, 0xf8, 0xed, 0xb3, 0xd6, 0xab, 0x9b, 0xf2);
struct IMFTimer_ : tt::IUnknown {
    virtual HRESULT WINAPI SetTimer(DWORD flags, LONGLONG time, IMFAsyncCallback_ *cb, tt::IUnknown *state, tt::IUnknown **key) = 0;
    virtual HRESULT WINAPI CancelTimer(tt::IUnknown *key) = 0;
};
static pthread_mutex_t sink_timer_live_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const void *> live_sink_timers;
struct SinkTimerState final : tt::Com<SinkTimerState, tt::IUnknown> {
    LONG own_refs_ = 1;
    uint64_t gen;
    bool fired = false; /* guarded by sink->lock_ */
    explicit SinkTimerState(uint64_t g) : gen(g) {}
    bool reg()
    {
        tt::SysvScopedLock l(sink_timer_live_lock);
        if (!tt::try_hash_insert_probe(live_sink_timers)) return false;
        live_sink_timers.insert(static_cast<tt::IUnknown *>(this));
        return true;
    }
    void unreg()
    {
        tt::SysvScopedLock l(sink_timer_live_lock);
        live_sink_timers.erase(static_cast<tt::IUnknown *>(this));
    }
    ~SinkTimerState() { unreg(); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(unreg(); delete this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return qi(*piid, out, {});
    }
};
static SinkTimerState *acquire_own_sink_timer_state(tt::IUnknown *st)
{
    if (!st) return nullptr;
    tt::SysvScopedLock l(sink_timer_live_lock);
    if (!live_sink_timers.count(st)) return nullptr;
    SinkTimerState *s = static_cast<SinkTimerState *>(st);
    return s->try_addref() ? s : nullptr;
}

/* Canonical WASAPI / MMDevAPI COM definitions from src/wasapi_com.h */
using WAVEFORMATEX_ = tt_wasapi::WAVEFORMATEX;
using WAVEFORMATEXTENSIBLE_ = tt_wasapi::WAVEFORMATEXTENSIBLE;
using IAudioClient_ = tt_wasapi::IAudioClient;
using IAudioRenderClient_ = tt_wasapi::IAudioRenderClient;
using IAudioClock_ = tt_wasapi::IAudioClock;
using IMMDevice_ = tt_wasapi::IMMDevice;
using IMMDeviceEnumerator_ = tt_wasapi::IMMDeviceEnumerator;
constexpr const GUID &CLSID_MMDeviceEnumerator_mf = tt_wasapi::CLSID_MMDeviceEnumerator;
constexpr const GUID &IID_IMMDeviceEnumerator_mf = tt_wasapi::IID_IMMDeviceEnumerator;
constexpr const GUID &IID_IAudioClient_mf = tt_wasapi::IID_IAudioClient;
constexpr const GUID &IID_IAudioRenderClient_mf = tt_wasapi::IID_IAudioRenderClient;
constexpr const GUID &IID_IAudioClock_mf = tt_wasapi::IID_IAudioClock;

/* ================================================================== the sink framework */

namespace tt_mfsinks {
class Sink;
constexpr DWORD MEAudioSessionDeviceRemoved = 315;

/* what differs between the sinks */
class Renderer {
public:
    Sink *sink = nullptr;
    virtual ~Renderer() {}
    virtual void release_com_refs() {}
    virtual bool supports(IMFMediaType_ *type) = 0;
    virtual DWORD type_count() = 0;
    virtual void type_at(DWORD i, IMFMediaType_ *t) = 0;
    virtual IMFMediaType_ *type_at_ref(DWORD) { return nullptr; }
    virtual size_t target() = 0;                       /* samples to keep queued */
    virtual bool rateless() { return false; }
    virtual bool is_grabber() { return false; }
    virtual bool rate_support() { return false; }
    virtual bool has_default_type() { return false; }
    virtual bool use_clock_timer() { return false; }
    virtual bool fixed_major_type(GUID *) { return false; }
    virtual void on_eos_marker() {}
    virtual DWORD audio_clock_state() { return MFCLOCK_STATE_INVALID; }
    virtual void WINAPI audio_clock_time(LONGLONG *clock, LONGLONG *sys) { *clock = 0; *sys = 0; }
    virtual LONGLONG sample_due_time(IMFSample_ *s) { LONGLONG t = 0; { tt::AppCall app; s->GetSampleTime(&t); } return t; }
    enum Due { RENDER, WAIT, DROP };
    virtual Due due(IMFSample_ *s, LONGLONG now, DWORD *wait_ms) = 0;
    virtual void render(IMFSample_ *s) = 0;            /* called without the sink lock */
    /* may an end-of-segment marker be answered: everything rendered before it is presented */
    virtual bool marker_ready(LONGLONG now, DWORD *wait_ms) { (void)now; (void)wait_ms; return true; }
    virtual void set_type(IMFMediaType_ *) {}
    /* The clock's changes: a time source gets them under the sink lock together with the sink's new state, or the
     * presenter renders for the old one in between. The grabber calls the program and gets them after it. */
    virtual void clock_start(LONGLONG, LONGLONG) {}
    virtual void clock_stop() {}
    virtual void clock_pause() {}
    virtual void clock_restart() {}
    virtual void clock_rate(float) {}
    virtual void clock_set(IMFPresentationClock_ *) {}
    virtual bool time_source() { return false; }       /* the sink is a presentation time source (the audio renderer) */
    virtual void shutdown() {}
    virtual void abort() {}   /* Shutdown began (sink lock held): end an in-flight render() promptly */
    virtual HRESULT service(const GUID &, const GUID &, void **out) { if (out) (void)tt::com_clear(out); return MF_E_UNSUPPORTED_SERVICE; }
};

class StreamSink;
class TypeHandler final : public IMFMediaTypeHandler_ {
public:
    Sink *sink;
    explicit TypeHandler(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI IsMediaTypeSupported(IMFMediaType_ *type, IMFMediaType_ **closest) override;
    HRESULT WINAPI GetMediaTypeCount(DWORD *n) override;
    HRESULT WINAPI GetMediaTypeByIndex(DWORD i, IMFMediaType_ **type) override;
    HRESULT WINAPI SetCurrentMediaType(IMFMediaType_ *type) override;
    HRESULT WINAPI GetCurrentMediaType(IMFMediaType_ **type) override;
    HRESULT WINAPI GetMajorType(GUID *major) override;
};

class SinkRateSupport final : public IMFRateSupport_ {
public:
    Sink *sink;
    explicit SinkRateSupport(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetSlowestRate(int dir, BOOL thin, float *rate) override;
    HRESULT WINAPI GetFastestRate(int dir, BOOL thin, float *rate) override;
    HRESULT WINAPI IsRateSupported(BOOL thin, float rate, float *nearest) override;
};

class StreamSink final : public EventGen<StreamSink, IMFStreamSink_> {
public:
    Sink *sink;   /* not a reference: the sink owns the stream sink */
    explicit StreamSink(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override;
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) override;
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev) override;
    HRESULT WINAPI QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *v) override;
    HRESULT WINAPI GetMediaSink(IMFMediaSink_ **out) override;
    HRESULT WINAPI GetIdentifier(DWORD *id) override;
    HRESULT WINAPI GetMediaTypeHandler(IMFMediaTypeHandler_ **out) override;
    HRESULT WINAPI ProcessSample(IMFSample_ *sample) override;
    HRESULT WINAPI PlaceMarker(DWORD type, const PROPVARIANT *value, const PROPVARIANT *context) override;
    HRESULT WINAPI Flush() override;
    IMFMediaEventQueue_ *queue() { return queue_; }
};

class ClockSink final : public tt::Com<ClockSink, IMFClockStateSink_> {
public:
    Sink *sink;
    explicit ClockSink(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI OnClockStart(LONGLONG system, LONGLONG offset) override;
    HRESULT WINAPI OnClockStop(LONGLONG system) override;
    HRESULT WINAPI OnClockPause(LONGLONG system) override;
    HRESULT WINAPI OnClockRestart(LONGLONG system) override;
    HRESULT WINAPI OnClockSetRate(LONGLONG system, float rate) override;
};
class PrerollSink final : public tt::Com<PrerollSink, tt_mf_ifaces::IMFMediaSinkPreroll_> {
public:
    Sink *sink;
    explicit PrerollSink(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI NotifyPreroll(LONGLONG start_time) override;
};
class Services final : public tt::Com<Services, IMFGetService_> {
public:
    Sink *sink;
    explicit Services(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};
class StreamServices final : public tt::Com<StreamServices, IMFGetService_> {
public:
    Sink *sink;
    explicit StreamServices(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};
class SinkEventGen final : public EventGen<SinkEventGen, IMFMediaEventGenerator_> {
public:
    Sink *sink;
    explicit SinkEventGen(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    IMFMediaEventQueue_ *queue() { return queue_; }
};

class SinkTimerCb final : public IMFAsyncCallback_ {
public:
    Sink *sink;
    explicit SinkTimerCb(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetParameters(DWORD *flags, DWORD *queue) override
    {
        if (!flags || !queue || !tt_mem_writable(flags, sizeof(*flags)) || !tt_mem_writable(queue, sizeof(*queue))) return E_POINTER;
        if (!tt::com_poke_u32_ms((uint32_t *)flags, 0u) || !tt::com_poke_u32_ms((uint32_t *)queue, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *result) override;
};

class SinkTimeSource final : public IMFPresentationTimeSource_ {
public:
    Sink *sink;
    explicit SinkTimeSource(Sink *s) : sink(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClockCharacteristics(DWORD *caps) override;
    HRESULT WINAPI GetCorrelatedTime(DWORD reserved, LONGLONG *clock, LONGLONG *system) override;
    HRESULT WINAPI GetContinuityKey(DWORD *key) override;
    HRESULT WINAPI GetState(DWORD reserved, DWORD *state) override;
    HRESULT WINAPI GetProperties(MFCLOCK_PROPERTIES_ *props) override;
    HRESULT WINAPI GetUnderlyingClock(IMFClock_ **clock) override;
};

struct Item { IMFSample_ *sample; PROPVARIANT context; DWORD marker_type = 0; LONGLONG due_time = 0; };

class Sink final : public tt::Com<Sink, IMFMediaSink_> {
public:
    /* recursive like Windows' critical section: a queued event asks the program's callback for its work queue
     * (GetParameters) under it, and samples and marker contexts are the program's too */
    tt::CallMutex lock_;
    pthread_mutex_t cond_mu_ = PTHREAD_MUTEX_INITIALIZER; /* non-recursive leaf lock paired with cond_ */
    pthread_cond_t cond_ = PTHREAD_COND_INITIALIZER;
    uint64_t cond_gen_ = 0;
    void cond_broadcast()
    {
        tt::SysvScopedLock cl(cond_mu_);
        cond_gen_++;
        pthread_cond_broadcast(&cond_);
    }
    void cond_broadcast_plain()
    {
        tt_mutex_lock_plain(&cond_mu_);
        cond_gen_++;
        pthread_cond_broadcast(&cond_);
        tt_mutex_unlock_plain(&cond_mu_);
    }
    using RecursiveUnwindUnlock = tt::CallMutexTempUnlock;
    /* lock_ held (any recursion depth >= 1): unwinds lock_ completely while waiting on non-recursive cond_mu_ */
    void cond_wait_until(int64_t deadline_ns)
    {
        RecursiveUnwindUnlock u;
        {
            tt::SysvScopedLock cl(cond_mu_);
            uint64_t gen = cond_gen_;
            u.unlock(&lock_);
            while (cond_gen_ == gen && !tt_process_only_exiter()) {
                if (!tt_cond_wait_look(&cond_, &cond_mu_, deadline_ns)) break;
            }
        }
        u.relock();
    }
    Renderer *r_;
    StreamSink stream_{ this };
    TypeHandler type_handler_{ this };
    SinkRateSupport rate_support_{ this };
    SinkTimeSource ts_iface_{ this };
    ClockSink clock_sink_{ this };
    PrerollSink preroll_{ this };
    Services services_{ this };
    StreamServices stream_services_{ this };
    SinkEventGen events_{ this };
    SinkTimerCb timer_cb_{ this };
    tt::ComBox<IMFPresentationClock_> clock_;
    tt::ComBox<IMFTimer_> timer_;
    tt::ComBox<tt::IUnknown> timer_key_;
    bool timer_active_ = false;
    bool timer_scheduling_ = false;
    uint64_t timer_gen_ = 0;
    uint64_t timer_sched_gen_ = 0;
    tt::ComBox<IMFMediaType_> current_;
    std::deque<Item> items_;
    enum State { STOPPED, PREROLLING, PREROLLED, RUNNING, PAUSED } state_ = STOPPED;
    bool shutdown_ = false, thread_running_ = false, has_presenter_tid_ = false;
    bool eos_pending_ = false;
    float clock_rate_ = 1.0f;
    int scrub_samples_ = 0;
    int preroll_samples_ = 0;
    LONGLONG preroll_dur_ = 0;
    bool preroll_has_dur_ = false;
    uint64_t presenter_tid_ = 0;
    struct RenderToken {
        Sink *sink = nullptr;
        uint64_t tid = 0;
        bool removed = false;
        RenderToken *next_retired = nullptr;
        static constexpr unsigned POOL_CAP = 64;
        static inline RenderToken *pool[POOL_CAP] = {};
        static inline int32_t pool_n = 0;
        static inline uint32_t pool_hint = 0;
        static inline RenderToken *retired_head = nullptr;
        static void mark_drain_hook();
        static void repush_list(void *p);
        static RenderToken *pool_try_pop()
        {
            if (__atomic_load_n(&pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
            unsigned start = __atomic_load_n(&pool_hint, __ATOMIC_RELAXED);
            for (unsigned i = 0; i < POOL_CAP; i++) {
                unsigned idx = (start + i) & (POOL_CAP - 1u);
                if (!__atomic_load_n(&pool[idx], __ATOMIC_RELAXED)) continue;
                tt::NoStop ns;
                if (RenderToken *t = __atomic_exchange_n(&pool[idx], (RenderToken *)nullptr, __ATOMIC_ACQ_REL)) {
                    __atomic_sub_fetch(&pool_n, 1, __ATOMIC_RELEASE);
                    __atomic_store_n(&pool_hint, idx, __ATOMIC_RELAXED);
                    return t;
                }
            }
            return nullptr;
        }
        static bool pool_try_push(RenderToken *t)
        {
            if (!t || tt_process_is_shutting_down()) return false;
            if (__atomic_load_n(&pool_n, __ATOMIC_RELAXED) >= (int32_t)POOL_CAP) return false;
            t->sink = nullptr;
            t->tid = 0;
            t->removed = false;
            t->next_retired = nullptr;
            unsigned start = __atomic_load_n(&pool_hint, __ATOMIC_RELAXED);
            for (unsigned i = 0; i < POOL_CAP; i++) {
                unsigned idx = (start + i) & (POOL_CAP - 1u);
                if (__atomic_load_n(&pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
                RenderToken *exp = nullptr;
                tt::NoStop ns;
                if (__atomic_compare_exchange_n(&pool[idx], &exp, t, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                    __atomic_add_fetch(&pool_n, 1, __ATOMIC_RELEASE);
                    __atomic_store_n(&pool_hint, idx, __ATOMIC_RELAXED);
                    return true;
                }
            }
            return false;
        }
        static void unwind_recycle(void *p)
        {
            auto *t = static_cast<RenderToken *>(p);
            if (!t) return;
            if (pool_try_push(t)) return;
            if (tt_unwind_ending || tt_nosuspend) {
                t->sink = nullptr;
                t->tid = 0;
                t->removed = true;
                t->retire();
                return;
            }
            delete t;
        }
        static void drain_retired()
        {
            if (__builtin_expect(!__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE), 1)) return;
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
                mark_drain_hook();
                return;
            }
            tt::UnwindUndo repush(nullptr, repush_list, /*at_end=*/true);
            RenderToken *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_head, (RenderToken *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                RenderToken *cur = list;
                Sink *s = nullptr;
                bool pushed = false;
                {
                    tt::NoStop ns;
                    list = cur->next_retired;
                    cur->next_retired = nullptr;
                    repush.held(list);
                    s = cur->sink;
                    pushed = pool_try_push(cur);
                }
                if (!pushed) delete cur;
                if (s) s->unref();
            }
            repush.end();
        }
        static void drain_retired_host_only()
        {
            if (__builtin_expect(!__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE), 1)) return;
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
                mark_drain_hook();
                return;
            }
            tt::UnwindUndo repush_req(nullptr, repush_list, /*at_end=*/true);
            tt::UnwindUndo repush_cur(nullptr, repush_list, /*at_end=*/true);
            RenderToken *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_head, (RenderToken *)nullptr, __ATOMIC_ACQ_REL);
                repush_cur.held(list);
            }
            RenderToken *requeue = nullptr;
            while (list) {
                RenderToken *cur = nullptr;
                {
                    tt::NoStop ns;
                    cur = list;
                    list = cur->next_retired;
                    cur->next_retired = nullptr;
                    repush_cur.held(list);
                    Sink *s = cur->sink;
                    if (s) {
                        LONG refs = __atomic_load_n(&s->int_refs_, __ATOMIC_ACQUIRE);
                        while (refs > 1 && !__atomic_compare_exchange_n(&s->int_refs_, &refs, refs - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                        if (refs == 1) {
                            /* Defer final ~Sink() (may invoke guest COM Release) off TT_RETIRE_DRAIN_HOOK to normal MF entry. */
                            cur->next_retired = requeue;
                            requeue = cur;
                            repush_req.held(requeue);
                            cur = nullptr;
                        }
                    }
                    if (cur && pool_try_push(cur)) cur = nullptr;
                }
                if (cur) delete cur;
            }
            repush_cur.end();
            {
                tt::NoStop ns;
                RenderToken *rq = requeue;
                requeue = nullptr;
                repush_req.end();
                if (rq) repush_list(rq);
            }
        }
        void retire();
    };
    std::vector<uint64_t> render_tids_;   /* fibers currently inside r_->render() */
    void render_over_locked(uint64_t tid, bool plain = false)
    {
        for (size_t i = 0; i < render_tids_.size(); i++) {
            if (render_tids_[i] == tid) {
                render_tids_.erase(render_tids_.begin() + (long)i);
                break;
            }
        }
        if (shutdown_) {
            if (plain || tt_unwind_ending) cond_broadcast_plain();
            else cond_broadcast();
        }
    }
    /* at_end=true safe: an exception, longjmp, or TerminateThread left r_->render() */
    static void render_unwound(void *p)
    {
        auto *tok = static_cast<RenderToken *>(p);
        if (!tok) return;
        if (!tok->removed) {
            if (Sink *s = tok->sink) {
                tt::PlainAnyLock l(s->lock_);
                s->render_over_locked(tok->tid, /*plain=*/true);
            }
        }
        tok->retire();
    }
    int outstanding_ = 0;   /* sample requests not yet answered */
    tt_mf_ifaces::SinkExtState *ext_ = nullptr;

    LONG app_refs_ = 1, int_refs_ = 1;   /* external COM refs; internal refs (+1 while app_refs_ > 0, +1 per presenter/timer/stream) */
    ULONG stream_refs_ = 0;              /* external COM refs on stream_/type_handler_ (guarded by lock_) */
    bool stream_holds_app_ = false;      /* stream_ holds 1 app_ref_ on Sink until Shutdown() or stream_refs_==0 */
    void ref() { __atomic_add_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Sink *>(p);
        if (!self || tt_unwind_ending) return;
        { tt::UnwindLock l(self->lock_); }   /* the presenter is out of its unlock */
        tt::UnwindUndo retry(self, destroy);
        while (!self->items_.empty()) {
            Item item = std::move(self->items_.front());
            self->items_.pop_front();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (item.sample) tt::com_release_safe(item.sample);
            else self->marker_done(item, S_OK);
        }
        if (auto *n = self->current_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->timer_key_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->timer_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *n = self->clock_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
        if (auto *ex = self->ext_) {
            self->ext_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_mf_ifaces::delete_sink_ext_state(ex);
        }
        self->stream_.drain_queue();
        self->events_.drain_queue();
        if (self->r_) self->r_->release_com_refs();
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(Sink *p) { destroy(p); }
    void unref() { if (!__atomic_sub_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL)) destroy_cold(this); }
    ULONG stream_addref_locked()
    {
        ref();
        ULONG r = ++stream_refs_;
        if (r == 1 && !shutdown_ && !stream_holds_app_) {
            AddRef();
            stream_holds_app_ = true;
        }
        return r;
    }
    WINAPI ULONG stream_addref()
    {
        tt::UnwindLock l(lock_);
        return stream_addref_locked();
    }
    WINAPI ULONG stream_release()
    {
        bool drop_app = false;
        ULONG r = 0;
        {
            tt::UnwindLock l(lock_);
            r = --stream_refs_;
            if (r == 0 && stream_holds_app_) {
                stream_holds_app_ = false;
                drop_app = true;
            }
        }
        if (drop_app) Release();
        unref();
        return r;
    }
    [[gnu::noinline, gnu::cold]] void WINAPI release_zero_cold()
    {
        Shutdown();
        unref();
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) release_zero_cold();
        return (ULONG)r;
    }
    void grab_ref() { AddRef(); }

    explicit Sink(Renderer *r) : r_(r)
    {
        r->sink = this;
        ref();   /* the presenter thread's internal ref (doesn't keep app_refs_ alive) */
        thread_running_ = true;
        if (!tt_mf_thread(presenter, this)) { thread_running_ = false; unref(); }
    }
    ~Sink()
    {
        delete r_;
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&cond_mu_);
    }
    size_t queued_samples() { size_t n = 0; for (auto &i : items_) if (i.sample) n++; return n; }
    void request_more()
    {
        if (shutdown_ || state_ != RUNNING || eos_pending_) return;
        if (r_->time_source() && clock_rate_ == 0.0f) return;
        if (r_->is_grabber()) {
            while (outstanding_ < (int)r_->target()) {
                outstanding_++;
                stream_.event(MEStreamSinkRequestSample);
            }
            return;
        }
        while ((size_t)outstanding_ + queued_samples() < r_->target()) {
            outstanding_++;
            stream_.event(MEStreamSinkRequestSample);
        }
    }
    void device_removed()
    {
        stream_.event(MEAudioSessionDeviceRemoved);
    }
    void marker_done(Item &i, HRESULT status)
    {
        stream_.event(MEStreamSinkMarker, status, &i.context);
        prop_clear(&i.context);
    }
    void drop_items(std::vector<Item> &dropped, HRESULT marker_status, bool emit_markers = true)
    {
        for (auto &i : dropped) {
            if (i.sample) i.sample->Release();
            else if (emit_markers) marker_done(i, marker_status);
            else prop_clear(&i.context);
        }
        dropped.clear();
    }
    static void timer_sched_unwound(void *p)
    {
        if (!p) return;
        Sink *s = static_cast<Sink *>(p);
        tt::PlainAnyLock l(s->lock_);
        if (s->timer_scheduling_ && s->timer_gen_ == s->timer_sched_gen_) s->timer_active_ = false;
        s->timer_scheduling_ = false;
    }
    void schedule_timer()
    {
        tt::ComBox<IMFTimer_> t;
        LONGLONG due_t = 0;
        uint64_t gen = 0;
        tt::UnwindUndo pin_undo(nullptr, [](void *p) { if (p) static_cast<Sink *>(p)->Release(); });
        tt::UnwindUndo timer_undo(nullptr, timer_sched_unwound, /*at_end=*/true);
        {
            tt::UnwindLock l(lock_);
            if (shutdown_ || (state_ != RUNNING && state_ != PAUSED) || !r_->use_clock_timer() || !timer_ || timer_active_) return;
            while (!items_.empty() && !items_.front().sample) {
                Item m = items_.front();
                items_.pop_front();
                marker_done(m, S_OK);
            }
            if (items_.empty()) return;
            t = timer_;
            due_t = items_.front().due_time;
            {
                tt::NoStop ns;
                timer_active_ = true;
                timer_scheduling_ = true;
                gen = ++timer_gen_;
                timer_sched_gen_ = gen;
                grab_ref();
                pin_undo.held(this);
                timer_undo.held(this);
            }
        }
        {
            tt::CallRefs refs;
            auto *tbox = t.detach();
            if (tbox) refs.hold(tbox, [](void *p) { static_cast<tt::ComBoxNode<IMFTimer_> *>(p)->release(); });
            SinkTimerState *st = new (std::nothrow) SinkTimerState(gen);
            if (st && !st->reg()) { delete st; st = nullptr; }
            if (!st) {
                tt::NoStop ns;
                tt::UnwindLock l(lock_);
                if (gen == timer_gen_) timer_active_ = false;
                timer_scheduling_ = false;
                timer_undo.end();
            } else {
                refs.hold(st);
                tt::IUnknown *key = nullptr;
                HRESULT hr = E_FAIL;
                if (tbox) { tt::AppCall app; hr = tbox->ptr->SetTimer(0, due_t, &timer_cb_, st, &key); }
                if (hr >= 0 && key) refs.hold(key, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                tt::ComBox<tt::IUnknown> adopted;
                if (hr >= 0 && key) {
                    if (tt::ComBox<tt::IUnknown>::adopt(key, adopted)) refs.give(key);
                    else key = nullptr;
                }
                bool need_cancel = false;
                {
                    tt::NoStop ns;
                    tt::UnwindLock l(lock_);
                    timer_scheduling_ = false;
                    timer_undo.end();
                    if (hr < 0) {
                        if (gen == timer_gen_) timer_active_ = false;
                    } else if (shutdown_ || gen != timer_gen_ || !timer_active_) {
                        need_cancel = (bool)adopted && !st->fired;
                    } else {
                        timer_key_.swap(adopted);
                    }
                }
                refs.undo(st);
                auto *kbox = adopted.detach();
                if (kbox) refs.hold(kbox, [](void *p) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(p)->release(); });
                if (need_cancel && kbox && tbox) { tt::AppCall app; tbox->ptr->CancelTimer(kbox->ptr); }
            }
        }
        pin_undo.end();
        Release();
    }
    void wait_cond_ms(DWORD wait_ms)
    {
        if (wait_ms == 0xFFFFFFFFu /* INFINITE */) {
            if (!tt_process_only_exiter()) cond_wait_until(-1);
            return;
        }
        if (wait_ms > 3600000u) wait_ms = 3600000u;
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + (int64_t)(wait_ms ? wait_ms : 1) * 1000000LL;
        cond_wait_until(deadline_ns);
    }
    /* presenter thread exited/unwound in a guest COM callback: unblock Shutdown() and drop ref */
    static void presenter_unwound(void *p)
    {
        if (!p) return;
        Sink *s = static_cast<Sink *>(p);
        tt::PlainAnyLock l(s->lock_);
        if (s->has_presenter_tid_) {
            for (size_t i = 0; i < s->render_tids_.size(); i++) {
                if (s->render_tids_[i] == s->presenter_tid_) {
                    s->render_tids_.erase(s->render_tids_.begin() + (long)i);
                    break;
                }
            }
            s->has_presenter_tid_ = false;
            s->presenter_tid_ = 0;
        }
        LONG cur = __atomic_load_n(&s->int_refs_, __ATOMIC_ACQUIRE);
        while (cur > 1 && !__atomic_compare_exchange_n(&s->int_refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        s->thread_running_ = false;
        s->cond_broadcast_plain();
    }
    static void release_sample_unwind(void *p)
    {
        if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IMFSample_ *>(p));
    }
    static void release_clock_unwind(void *p)
    {
        if (p && !tt_unwind_ending) static_cast<tt::ComBoxNode<IMFPresentationClock_> *>(p)->release();
    }
    [[gnu::noinline]] bool presenter_loop(tt::UnwindUndo &pres_undo)
    {
        const uint64_t pres_fid = tt_fiber_id();
        {
            tt::UnwindLock l(lock_);
            presenter_tid_ = pres_fid;
            has_presenter_tid_ = true;
        }
        for (;;) {
            LONGLONG now = 0;
            {
                tt::ComBox<IMFPresentationClock_> clock;
                {
                    tt::UnwindLock l(lock_);
                    while (!shutdown_ && !tt_process_only_exiter() && (items_.empty() || state_ != RUNNING || timer_))
                        cond_wait_until(-1);
                    if (shutdown_ || tt_process_only_exiter()) {
                        /* the reference first: Shutdown waits for thread_running_, and after it the caller's last Release has to be the
                         * end of the sink and of what it holds of the program */
                        tt::NoStop ns;
                        pres_undo.end();
                        bool last = !__atomic_sub_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL);
                        thread_running_ = false;
                        has_presenter_tid_ = false;
                        presenter_tid_ = 0;
                        cond_broadcast();
                        return last;
                    }
                    clock = clock_;
                }
                if (clock) {
                    tt::ComBoxNode<IMFPresentationClock_> *cb = clock.detach();
                    tt::UnwindUndo clk_undo(cb, release_clock_unwind);
                    { tt::AppCall app; cb->ptr->GetTime(&now); }
                    clk_undo.end();
                    cb->release();
                }
            }
            IMFSample_ *smp = nullptr;
            Renderer::Due d = Renderer::WAIT;
            {
                tt::UnwindLock l(lock_);
                if (items_.empty() || state_ != RUNNING || shutdown_) continue;
                if (!items_.front().sample) {   /* a marker: everything before it was rendered (and presented) */
                    DWORD wait_ms = 5;
                    if (!r_->rateless() && !r_->marker_ready(now, &wait_ms)) {
                        wait_cond_ms(wait_ms);
                        continue;
                    }
                    Item i = items_.front();
                    items_.pop_front();
                    if (i.marker_type == 1 /* MFSTREAMSINK_MARKER_ENDOFSEGMENT */) r_->on_eos_marker();
                    marker_done(i, S_OK);
                    continue;
                }
                smp = items_.front().sample;
                DWORD wait_ms = 5;
                if (r_->rateless()) {
                    d = Renderer::RENDER;
                } else {
                    d = r_->due(smp, now, &wait_ms);
                }
                if (d == Renderer::WAIT) {
                    wait_cond_ms(wait_ms);
                    continue;
                }
                if (d == Renderer::RENDER && !tt::try_vec_grow(render_tids_, render_tids_.size() + 1)) {
                    wait_cond_ms(5);
                    continue;
                }
                items_.pop_front();
                if (d == Renderer::RENDER) render_tids_.push_back(pres_fid);
            }
            {
                tt::UnwindUndo smp_undo(smp, release_sample_unwind);
                if (d == Renderer::RENDER) r_->render(smp);
                smp_undo.end();
                tt::com_release_safe(smp);
            }
            {
                tt::UnwindLock l(lock_);
                if (d == Renderer::RENDER) render_over_locked(pres_fid);
                request_more();
            }
        }
    }
    /* the presenter thread */
    static void presenter(void *p)
    {
        Sink *s = (Sink *)p;
        tt::UnwindUndo pres_undo(s, presenter_unwound, /*at_end=*/true);
        bool last = s->presenter_loop(pres_undo);
        if (last) Sink::destroy(s);
    }
    void wake() { cond_broadcast(); }

    /* ---- IMFMediaSink ---- */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (__builtin_expect(!out, 0)) return E_POINTER;
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        void *iface = nullptr;
        if (*piid == IID_IMFClockStateSink) iface = &clock_sink_;
        else if (*piid == IID_IMFGetService) iface = &services_;
        else if (*piid == IID_IMFMediaEventGenerator) iface = &events_;
        else if (*piid == IID_IMFRateSupport && r_->rate_support()) iface = &rate_support_;
        else if (*piid == IID_IMFPresentationTimeSource && r_->time_source()) iface = static_cast<IMFPresentationTimeSource_ *>(&ts_iface_);
        else if (*piid == tt_mf_ifaces::IID_IMFMediaSinkPreroll) iface = &preroll_;
        if (iface) return tt::com_publish(out, iface, this);
        if (*piid == tt_mf_ifaces::IID_IMFAudioPolicy) {
            HRESULT hr = r_->service(MR_AUDIO_POLICY_SERVICE, *piid, out);
            if (hr != MF_E_UNSUPPORTED_SERVICE) return hr;
        }
        if (*piid == tt_mf_ifaces::IID_IMFStreamingSinkConfig ||
            *piid == tt_mf_ifaces::IID_IMFRealTimeClient ||
            *piid == tt_mf_ifaces::IID_IMFRealTimeClientEx ||
            *piid == tt_mf_ifaces::IID_IMFQualityAdvise ||
            *piid == tt_mf_ifaces::IID_IMFQualityAdvise2 ||
            *piid == tt_mf_ifaces::IID_IMFQualityAdviseLimits ||
            *piid == tt_mf_ifaces::IID_IMFAudioPolicy ||
            *piid == tt_mf_ifaces::IID_IMFClockConsumer) {
            tt_mf_ifaces::SinkExtState *ext = nullptr;
            {
                tt::UnwindLock l(lock_);
                if (!ext_) ext_ = tt_mf_ifaces::new_sink_ext_state(this);
                ext = ext_;
            }
            return tt_mf_ifaces::qi_sink_ext(ext, *piid, out);
        }
        return qi(*piid, out, { &IID_IMFMediaSink });
    }
    HRESULT WINAPI GetCharacteristics(DWORD *caps) override
    {
        if (!caps) return E_POINTER;
        DWORD c = 0;
        {
            tt::UnwindLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            c = (DWORD)MEDIASINK_FIXED_STREAMS | (r_->rateless() ? (DWORD)MEDIASINK_RATELESS : 0u) |
                (r_->time_source() ? (DWORD)MEDIASINK_CAN_PREROLL : 0u);
        }
        return tt::com_poke_u32_ms((uint32_t *)caps, c) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AddStreamSink(DWORD, IMFMediaType_ *, IMFStreamSink_ **out) override
    {
        if (out && !tt::com_clear(out)) return E_POINTER;
        tt::UnwindLock l(lock_);
        return shutdown_ ? MF_E_SHUTDOWN : MF_E_STREAMSINKS_FIXED;
    }
    HRESULT WINAPI RemoveStreamSink(DWORD) override { tt::UnwindLock l(lock_); return shutdown_ ? MF_E_SHUTDOWN : MF_E_STREAMSINKS_FIXED; }
    HRESULT WINAPI GetStreamSinkCount(DWORD *n) override
    {
        if (!n) return E_POINTER;
        {
            tt::UnwindLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        return tt::com_poke_u32_ms((uint32_t *)n, 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetStreamSinkByIndex(DWORD i, IMFStreamSink_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        {
            tt::UnwindLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (i) return MF_E_INVALIDINDEX;
            stream_addref_locked();
        }
        return tt::com_publish_owned(out, &stream_);
    }
    HRESULT WINAPI GetStreamSinkById(DWORD id, IMFStreamSink_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        {
            tt::UnwindLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (id) return MF_E_INVALIDSTREAMNUMBER;
            stream_addref_locked();
        }
        return tt::com_publish_owned(out, &stream_);
    }
    HRESULT WINAPI SetPresentationClock(IMFPresentationClock_ *clock) override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        {
            tt::UnwindLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        if (clock && !tt_probe_com_iface(clock, 13, true)) return E_INVALIDARG;
        if (clock && r_->time_source()) {
            IMFPresentationTimeSource_ *ts = nullptr;
            HRESULT thr;
            { tt::AppCall app; thr = clock->GetTimeSource(&ts); }
            if (thr < 0 || !ts) return MF_E_CLOCK_NO_TIME_SOURCE;
            tt::com_release_safe(ts);
        }
        IMFTimer_ *raw_t = nullptr;
        if (clock && (r_->use_clock_timer() || r_->is_grabber())) {
            HRESULT qhr = with_sg(IID_IMFTimer_, [&](const GUID &g) { tt::AppCall app; return clock->QueryInterface(g, (void **)&raw_t); });
            if (qhr >= 0 && raw_t) {
                if (tt_probe_com_iface(raw_t, 5, true))
                    refs.hold(raw_t, [](void *p) { tt::com_release_safe(static_cast<IMFTimer_ *>(p)); });
                else { tt::com_release_safe(raw_t); raw_t = nullptr; }
            } else {
                raw_t = nullptr;
            }
        }
        tt::ComBox<IMFPresentationClock_> next, old;
        if (!tt::ComBox<IMFPresentationClock_>::retain(clock, next)) return E_OUTOFMEMORY;
        tt::ComBox<IMFTimer_> next_t, old_t;
        if (raw_t) {
            tt::ComBoxNode<IMFTimer_> *tbox = new (std::nothrow) tt::ComBoxNode<IMFTimer_>(raw_t);
            if (!tbox) return E_OUTOFMEMORY;
            refs.give(raw_t);
            next_t = tt::ComBox<IMFTimer_>(tbox);
        }
        tt::ComBox<tt::IUnknown> old_k;
        {
            tt::UnwindLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            old.swap(clock_);
            clock_.swap(next);
            old_t.swap(timer_);
            timer_.swap(next_t);
            old_k.swap(timer_key_);
            timer_active_ = false;
            timer_gen_++;
            wake();   /* without a timer the presenter's */
        }
        auto *old_box = hold_comref(refs, old);
        auto *old_t_box = hold_comref(refs, old_t);
        auto *old_k_box = hold_comref(refs, old_k);
        if (old_t_box && old_k_box) { tt::AppCall app; old_t_box->ptr->CancelTimer(old_k_box->ptr); }
        if (old_k_box) refs.undo(old_k_box);
        if (old_t_box) refs.undo(old_t_box);
        if (old_box) { { tt::AppCall app; old_box->ptr->RemoveClockStateSink(&clock_sink_); } refs.undo(old_box); }
        if (clock) { tt::AppCall app; clock->AddClockStateSink(&clock_sink_); }
        r_->clock_set(clock);
        return S_OK;
    }
    HRESULT WINAPI GetPresentationClock(IMFPresentationClock_ **clock) override
    {
        if (!tt::com_clear(clock)) return E_POINTER;
        tt::ComBox<IMFPresentationClock_> snap;
        {
            tt::UnwindLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            snap = clock_;
        }
        if (!snap) return MF_E_NO_CLOCK;
        tt::CallRefs refs;
        auto *b = hold_comref(refs, snap);
        if (!b || !tt::com_addref_safe(b->ptr)) return MF_E_NO_CLOCK;
        return tt::com_publish_guest_owned(clock, b->ptr);
    }
    HRESULT WINAPI Shutdown() override
    {
        tt::CallRefs refs;
        ref();
        refs.hold(this, [](void *p) { static_cast<Sink *>(p)->unref(); });
        tt::ComBoxNode<IMFTimer_> *t_box = nullptr;
        tt::ComBoxNode<tt::IUnknown> *k_box = nullptr;
        {
            tt::ComBox<IMFPresentationClock_> clock;
            tt::ComBox<IMFTimer_> t;
            tt::ComBox<tt::IUnknown> k;
            tt::ComBox<IMFMediaType_> old_cur;
            std::vector<Item> dropped;
            bool drop_stream_app = false;
            {
                tt::UnwindLock l(lock_);
                if (shutdown_) return MF_E_SHUTDOWN;
                shutdown_ = true;
                drop_stream_app = stream_holds_app_;
                stream_holds_app_ = false;
                old_cur.swap(current_);
                while (!items_.empty() && tt::try_vec_grow(dropped, dropped.size() + 1u)) {
                    dropped.push_back(std::move(items_.front()));
                    items_.pop_front();
                }
                clock.swap(clock_);
                t.swap(timer_);
                k.swap(timer_key_);
                timer_active_ = false;
                timer_gen_++;
                wake();
                r_->abort();   /* a long chunked render() would otherwise hold this wait for the whole sample */
                uint64_t self_fid = tt_fiber_id();
                auto has_other_render = [&]() -> bool {
                    for (uint64_t fid : render_tids_) if (fid != self_fid) return true;
                    return false;
                };
                bool is_pres = has_presenter_tid_ && presenter_tid_ == self_fid;
                while ((has_other_render() || (thread_running_ && !is_pres)) && !tt_process_only_exiter())
                    cond_wait_until(-1);   /* Win11 sweep170: sent=0; do not hang in DLL_PROCESS_DETACH */
            }
            /* Register LIFO teardown matching original order on both normal return and SEH unwind:
             * CancelTimer -> k/t drop -> queued samples Release -> queues Shutdown ->
             * RemoveClockStateSink + clock drop -> r_->shutdown() -> old_cur drop -> drop_stream_app -> self pin. */
            if (drop_stream_app) refs.hold(this);
            if (auto *cb = old_cur.detach()) refs.hold(cb, [](void *p) { static_cast<tt::ComBoxNode<IMFMediaType_> *>(p)->release(); });
            refs.hold(this, [](void *p) { static_cast<Sink *>(p)->r_->shutdown(); });
            struct ClkDrop { Sink *s; tt::ComBoxNode<IMFPresentationClock_> *box; };
            if (auto *clk_box = clock.detach()) {
                if (auto *cd = new (std::nothrow) ClkDrop{ this, clk_box }) {
                    refs.hold(cd, [](void *p) {
                        auto *d = static_cast<ClkDrop *>(p);
                        auto *b = d->box;
                        auto *s = d->s;
                        delete d;
                        tt::CallRefs crefs;
                        crefs.hold(b, [](void *x) { static_cast<tt::ComBoxNode<IMFPresentationClock_> *>(x)->release(); });
                        { tt::AppCall app; b->ptr->RemoveClockStateSink(&s->clock_sink_); }
                    });
                } else {
                    refs.hold(clk_box, [](void *p) { static_cast<tt::ComBoxNode<IMFPresentationClock_> *>(p)->release(); });
                }
            }
            refs.hold(this, [](void *p) {
                auto *s = static_cast<Sink *>(p);
                s->stream_.shutdown_queue();
                s->events_.shutdown_queue();
            });
            t_box = hold_comref(refs, t);
            k_box = hold_comref(refs, k);
            for (auto &i : dropped)
                if (i.sample) refs.hold(i.sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
            for (auto &i : dropped)
                if (!i.sample) marker_done(i, E_ABORT_);
            dropped.clear();
            for (;;) {
                Item rem{};
                bool got = false;
                {
                    tt::UnwindLock l(lock_);
                    if (!items_.empty()) { rem = std::move(items_.front()); items_.pop_front(); got = true; }
                }
                if (!got) break;
                if (rem.sample) refs.hold(rem.sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
                else marker_done(rem, E_ABORT_);
            }
        }
        if (t_box && k_box) { tt::AppCall app; t_box->ptr->CancelTimer(k_box->ptr); }
        RenderToken::drain_retired();
        return S_OK;
    }
};

HRESULT WINAPI TypeHandler::QueryInterface(const GUID &iid, void **out) { return sink->stream_.QueryInterface(iid, out); }
ULONG WINAPI TypeHandler::AddRef() { return sink->stream_addref(); }
ULONG WINAPI TypeHandler::Release() { return sink->stream_release(); }
HRESULT WINAPI TypeHandler::IsMediaTypeSupported(IMFMediaType_ *type, IMFMediaType_ **closest)
{
    if (closest && !tt_mem_writable(closest, sizeof(*closest))) return E_POINTER;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return sink->r_->is_grabber() ? MF_E_STREAMSINK_REMOVED : MF_E_SHUTDOWN;
    }
    if (!type || !tt_probe_com_iface(type, 33, true)) return E_POINTER;
    tt::CallRefs refs;
    sink->ref();
    refs.hold(sink, [](void *p) { static_cast<Sink *>(p)->unref(); });
    if (sink->r_->supports(type)) return S_OK;
    if (closest && !tt::com_clear(closest)) return E_POINTER;
    return MF_E_INVALIDMEDIATYPE;
}
HRESULT WINAPI TypeHandler::GetMediaTypeCount(DWORD *n)
{
    if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
    DWORD cnt = 0;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_ && !sink->r_->is_grabber()) return MF_E_SHUTDOWN;
        cnt = sink->r_->type_count();
    }
    return tt::com_poke_u32_ms((uint32_t *)n, cnt) ? S_OK : E_POINTER;
}
HRESULT WINAPI TypeHandler::GetMediaTypeByIndex(DWORD i, IMFMediaType_ **type)
{
    if (!tt::com_clear(type)) return E_POINTER;
    IMFMediaType_ *t = nullptr;
    {
        tt::UnwindLock l(sink->lock_);
        if (i >= sink->r_->type_count()) return MF_E_NO_MORE_TYPES;
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        t = sink->r_->type_at_ref(i);
        if (!t) {
            if (tt_mf_create_media_type(&t) < 0 || !t) return E_OUTOFMEMORY;
            sink->r_->type_at(i, t);
        }
    }
    return tt::com_publish_owned(type, t);
}
HRESULT WINAPI TypeHandler::SetCurrentMediaType(IMFMediaType_ *type)
{
    if (type && !tt_probe_com_iface(type, 33, true)) return E_POINTER;
    tt::CallRefs refs;
    sink->ref();
    refs.hold(sink, [](void *p) { static_cast<Sink *>(p)->unref(); });
    tt::ComBox<IMFMediaType_> next, old;
    if (type && !tt::ComBox<IMFMediaType_>::retain(type, next)) return E_OUTOFMEMORY;
    auto *next_box = hold_comref(refs, next);
    bool ok = type ? sink->r_->supports(type) : false;
    HRESULT hr = S_OK;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) hr = sink->r_->is_grabber() ? MF_E_STREAMSINK_REMOVED : MF_E_SHUTDOWN;
        else if (!type) hr = E_POINTER;
        else if (!ok) hr = MF_E_INVALIDMEDIATYPE;
        else {
            old.swap(sink->current_);
            if (next_box) {
                refs.give(next_box);
                sink->current_ = tt::ComBox<IMFMediaType_>(next_box);
            }
        }
    }
    hold_comref(refs, old);
    if (hr >= 0) sink->r_->set_type(type);
    return hr;
}
HRESULT WINAPI TypeHandler::GetCurrentMediaType(IMFMediaType_ **type)
{
    if (!tt::com_clear(type)) return E_POINTER;
    tt::ComBox<IMFMediaType_> snap;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return sink->r_->is_grabber() ? MF_E_STREAMSINK_REMOVED : MF_E_SHUTDOWN;
        if (!sink->current_) return MF_E_NOT_INITIALIZED;
        snap = sink->current_;
    }
    tt::CallRefs refs;
    auto *b = hold_comref(refs, snap);
    if (!b || !tt::com_addref_safe(b->ptr)) return MF_E_NOT_INITIALIZED;
    return tt::com_publish_guest_owned(type, b->ptr);
}
HRESULT WINAPI TypeHandler::GetMajorType(GUID *major)
{
    if (!major || !tt_mem_writable(major, sizeof(*major))) return E_POINTER;
    IMFMediaType_ *t = nullptr;
    tt::ComBox<IMFMediaType_> cur;
    GUID g = {};
    HRESULT hr = S_OK;
    bool fixed = false;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return sink->r_->is_grabber() ? MF_E_STREAMSINK_REMOVED : MF_E_SHUTDOWN;
        if (sink->r_->fixed_major_type(&g)) {
            fixed = true;
        } else if (sink->current_) {
            cur = sink->current_;
        } else {
            if (tt_mf_create_media_type(&t) >= 0 && t) sink->r_->type_at(0, t);
        }
    }
    tt::CallRefs refs;
    sink->ref();
    refs.hold(sink, [](void *p) { static_cast<Sink *>(p)->unref(); });
    if (t) refs.hold(t);
    auto *cb = hold_comref(refs, cur);
    if (!fixed) {
        if (cb) {
            if (!tt_probe_com_iface(cb->ptr, 33, true)) hr = E_INVALIDARG;
            else hr = with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &k) { tt::AppCall app; return cb->ptr->GetGUID(k, &g); });
        } else if (t) hr = t->GetGUID(MF_MT_MAJOR_TYPE, &g);
        else hr = E_OUTOFMEMORY;
    }
    if (hr >= 0 && !tt_poke_copy(major, &g, sizeof(g))) return E_POINTER;
    return hr;
}

HRESULT WINAPI SinkRateSupport::QueryInterface(const GUID &iid, void **out) { return sink->QueryInterface(iid, out); }
ULONG WINAPI SinkRateSupport::AddRef() { return sink->AddRef(); }
ULONG WINAPI SinkRateSupport::Release() { return sink->Release(); }
HRESULT WINAPI SinkRateSupport::GetSlowestRate(int dir, BOOL, float *rate)
{
    if (!rate || !tt_mem_writable(rate, sizeof(*rate))) return E_POINTER;
    float out_rate = 0.0f;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        if (sink->r_->time_source()) {
            if (!sink->current_) return MF_E_NOT_INITIALIZED;
            out_rate = dir ? -0.125f : 0.125f;
        }
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rate), __builtin_bit_cast(uint32_t, out_rate)) ? S_OK : E_POINTER;
}
HRESULT WINAPI SinkRateSupport::GetFastestRate(int dir, BOOL, float *rate)
{
    if (!rate || !tt_mem_writable(rate, sizeof(*rate))) return E_POINTER;
    float out_rate = dir ? -FLT_MAX : FLT_MAX;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        if (sink->r_->time_source()) {
            if (!sink->current_) return MF_E_NOT_INITIALIZED;
            out_rate = dir ? -8.0f : 8.0f;
        }
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rate), __builtin_bit_cast(uint32_t, out_rate)) ? S_OK : E_POINTER;
}
HRESULT WINAPI SinkRateSupport::IsRateSupported(BOOL, float rate, float *nearest)
{
    if (nearest && !tt_mem_writable(nearest, sizeof(*nearest))) return E_POINTER;
    HRESULT hr = S_OK;
    float out_nearest = rate;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        if (sink->r_->time_source()) {
            if (!sink->current_) return MF_E_NOT_INITIALIZED;
            if (rate < 0.125f || rate > 8.0f) {
                out_nearest = rate < 0.125f ? 0.125f : 8.0f;
                hr = MF_E_UNSUPPORTED_RATE;
            }
        }
    }
    if (nearest && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nearest), __builtin_bit_cast(uint32_t, out_nearest)))
        return E_POINTER;
    return hr;
}

HRESULT WINAPI SinkTimeSource::QueryInterface(const GUID &iid, void **out) { return sink->QueryInterface(iid, out); }
ULONG WINAPI SinkTimeSource::AddRef() { return sink->AddRef(); }
ULONG WINAPI SinkTimeSource::Release() { return sink->Release(); }
HRESULT WINAPI SinkTimeSource::GetClockCharacteristics(DWORD *caps)
{
    return tt::com_poke_u32_ms((uint32_t *)caps, 2u /* MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ */) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP SinkTimeSource::GetCorrelatedTime(DWORD, LONGLONG *clock, LONGLONG *system)
{
    if (!clock || !system || !tt_mem_writable(clock, sizeof(*clock)) || !tt_mem_writable(system, sizeof(*system))) return E_POINTER;
    LONGLONG c = 0, s = 0;
    sink->r_->audio_clock_time(&c, &s);
    if (!tt_poke_copy(system, &s, sizeof s) || !tt_poke_copy(clock, &c, sizeof c)) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI SinkTimeSource::GetContinuityKey(DWORD *key)
{
    return tt::com_poke_u32_ms((uint32_t *)key, 0u) ? S_OK : E_POINTER;
}
HRESULT WINAPI SinkTimeSource::GetState(DWORD, DWORD *state)
{
    if (!state || !tt_mem_writable(state, sizeof(*state))) return E_POINTER;
    return tt::com_poke_u32_ms((uint32_t *)state, sink->r_->audio_clock_state()) ? S_OK : E_POINTER;
}
HRESULT WINAPI SinkTimeSource::GetProperties(MFCLOCK_PROPERTIES_ *p)
{
    if (!p) return E_POINTER;
    static constexpr MFCLOCK_PROPERTIES_ props = {
        .qwCorrelationRate = 0,
        .guidClockId = {},
        .dwClockFlags = 0,
        .qwClockFrequency = 10000000,
        .dwClockTolerance = 50000 /* MFCLOCK_TOLERANCE_UNKNOWN */,
        .dwClockJitter = 1,
    };
    return tt_poke_copy(p, &props, sizeof props) ? S_OK : E_POINTER;
}
HRESULT WINAPI SinkTimeSource::GetUnderlyingClock(IMFClock_ **clock)
{
    if (!tt::com_clear(clock)) return E_POINTER;
    return E_NOINTERFACE;
}

HRESULT WINAPI StreamSink::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (*piid == IID_IMFMediaTypeHandler)
        return tt::com_publish(out, static_cast<IMFMediaTypeHandler_ *>(&sink->type_handler_), this);
    if (*piid == IID_IMFGetService)
        return tt::com_publish(out, static_cast<IMFGetService_ *>(&sink->stream_services_), this);
    return qi(*piid, out, { &IID_IMFMediaEventGenerator, &IID_IMFStreamSink });
}
ULONG WINAPI StreamSink::AddRef() { return sink->stream_addref(); }
ULONG WINAPI StreamSink::Release() { return sink->stream_release(); }
HRESULT WINAPI StreamSink::GetEvent(DWORD flags, IMFMediaEvent_ **ev)
{
    if (ev) (void)tt::com_clear(ev);
    { tt::UnwindLock l(sink->lock_); if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED; }
    return EventGen<StreamSink, IMFStreamSink_>::GetEvent(flags, ev);
}
HRESULT WINAPI StreamSink::BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    { tt::UnwindLock l(sink->lock_); if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED; }
    return EventGen<StreamSink, IMFStreamSink_>::BeginGetEvent(cb, state);
}
HRESULT WINAPI StreamSink::EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev)
{
    if (ev) (void)tt::com_clear(ev);
    { tt::UnwindLock l(sink->lock_); if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED; }
    return EventGen<StreamSink, IMFStreamSink_>::EndGetEvent(res, ev);
}
HRESULT WINAPI StreamSink::QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *v)
{
    { tt::UnwindLock l(sink->lock_); if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED; }
    return EventGen<StreamSink, IMFStreamSink_>::QueueEvent(type, ext, status, v);
}
HRESULT WINAPI StreamSink::GetMediaSink(IMFMediaSink_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED;
        sink->grab_ref();
    }
    return tt::com_publish_owned(out, sink);
}
HRESULT WINAPI StreamSink::GetIdentifier(DWORD *id)
{
    if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED;
    }
    return tt::com_poke_u32_ms((uint32_t *)id, 0u) ? S_OK : E_POINTER;
}
HRESULT WINAPI StreamSink::GetMediaTypeHandler(IMFMediaTypeHandler_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (!sink->r_->is_grabber() && !zero_out(out)) return E_POINTER;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED;
        sink->stream_addref_locked();
    }
    return tt::com_publish_owned(out, &sink->type_handler_, &sink->stream_);
}
HRESULT WINAPI StreamSink::ProcessSample(IMFSample_ *sample)
{
    if (!sample) return E_POINTER;
    if (!tt_probe_com_iface(sample, 46, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    sink->ref();
    refs.hold(sink, [](void *p) { static_cast<Sink *>(p)->unref(); });
    Sink::RenderToken::drain_retired();
    tt::UnwindUndo render_u(nullptr, Sink::render_unwound, /*at_end=*/true);
    { tt::AppCall app; sample->AddRef(); }
    refs.hold(sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
    LONGLONG sample_dur = 0;
    HRESULT dhr;
    { tt::AppCall app; dhr = sample->GetSampleDuration(&sample_dur); }
    bool sample_has_dur = (dhr >= 0 && sample_dur > 0);
    LONGLONG due_t = sink->r_->use_clock_timer() ? sink->r_->sample_due_time(sample) : 0;
    tt::UnwindUndo tok_u(nullptr, Sink::RenderToken::unwind_recycle, /*at_end=*/true);
    Sink::RenderToken *tok = nullptr;
    if (sink->r_->rateless()) {
        tt::NoStop ns;
        tok = Sink::RenderToken::pool_try_pop();
        if (!tok) tok = new (std::nothrow) Sink::RenderToken();
        if (tok) {
            *tok = {};
            tok_u.held(tok);
        }
    }
    HRESULT hr = S_OK;
    bool render_sync = false;
    bool drop_stopped = false;
    bool arm_ns = false;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) hr = MF_E_STREAMSINK_REMOVED;
        else if (!sink->current_ && (sink->state_ == Sink::STOPPED || !sink->r_->has_default_type())) hr = MF_E_INVALIDMEDIATYPE;
        else if (sink->state_ == Sink::STOPPED) {
            if (sink->r_->is_grabber() && sink->clock_) drop_stopped = true;
            else hr = MF_E_INVALIDREQUEST;
        }
        else if (sink->state_ == Sink::PREROLLING || sink->state_ == Sink::PREROLLED) {
            if (!tt::try_deque_push_ok(sink->items_)) {
                hr = E_OUTOFMEMORY;
            } else {
                if (sink->outstanding_) sink->outstanding_--;
                refs.give(sample);
                sink->items_.push_back({ sample, {}, 0, due_t });
                if (sink->state_ == Sink::PREROLLING) {
                    if (sample_has_dur) {
                        sink->preroll_has_dur_ = true;
                        sink->preroll_dur_ = (sample_dur >= 2000000LL - sink->preroll_dur_)
                                                 ? 2000000LL
                                                 : sink->preroll_dur_ + sample_dur;
                    }
                    sink->preroll_samples_++;
                    if (!sink->preroll_has_dur_) {
                        if (sink->preroll_samples_ >= 2) {
                            sink->outstanding_++;
                            sink->stream_.event(MEStreamSinkRequestSample);
                            sink->stream_.event(MEStreamSinkPrerolled);
                            sink->state_ = Sink::PREROLLED;
                        }
                    } else if (sink->preroll_samples_ >= 2) {
                        if (sink->preroll_dur_ >= 2000000LL) {
                            sink->stream_.event(MEStreamSinkPrerolled);
                            sink->state_ = Sink::PREROLLED;
                        } else {
                            sink->outstanding_++;
                            sink->stream_.event(MEStreamSinkRequestSample);
                        }
                    }
                }
            }
        } else if (sink->r_->rateless()) {
            /* Rateless sinks (e.g. SampleGrabber with ignore_clock) render synchronously in both
             * RUNNING and PAUSED states (verified: Wine mf.c:6060-6068), while deferring request_more()
             * until RUNNING. Track render_tids_ so Shutdown() waits for any in-flight sync render. */
            if (!tok || !tt::try_vec_grow(sink->render_tids_, sink->render_tids_.size() + 1)) {
                hr = E_OUTOFMEMORY;
            } else {
                if (sink->outstanding_) sink->outstanding_--;
                tt_nosuspend_enter();
                arm_ns = true;
                tok_u.end();
                sink->ref();
                tok->sink = sink;
                tok->tid = tt_fiber_id();
                sink->render_tids_.push_back(tok->tid);
                render_u.held(tok);
                render_sync = true;
            }
        } else {
            if (!tt::try_deque_push_ok(sink->items_)) {
                hr = E_OUTOFMEMORY;
            } else {
                if (sink->outstanding_) sink->outstanding_--;
                refs.give(sample);
                sink->items_.push_back({ sample, {}, 0, due_t });
                if (sink->r_->time_source() && sink->clock_rate_ == 0.0f) {
                    sink->scrub_samples_++;
                    if (sink->scrub_samples_ >= 2) {
                        sink->outstanding_++;
                        sink->stream_.event(MEStreamSinkRequestSample);
                    }
                }
                sink->wake();
            }
        }
    }
    if (arm_ns) tt_nosuspend_leave();
    if (!render_sync && tok) {
        bool pushed = false;
        {
            tt::NoStop ns;
            tok_u.end();
            pushed = Sink::RenderToken::pool_try_push(tok);
        }
        if (!pushed) delete tok;
        tok = nullptr;
    }
    if (hr < 0 || drop_stopped) refs.undo(sample);
    else if (render_sync) {
        sink->r_->render(sample);
        refs.undo(sample);
        {
            tt::UnwindLock l(sink->lock_);
            {
                tt::NoStop ns;
                sink->render_over_locked(tok->tid);
                tok->removed = true;
            }
            if (!sink->shutdown_ && (sink->state_ == Sink::RUNNING || (sink->r_->is_grabber() && sink->state_ == Sink::PAUSED))) {
                if (sink->r_->is_grabber()) {
                    sink->outstanding_++;
                    sink->stream_.event(MEStreamSinkRequestSample);
                } else {
                    sink->request_more();
                }
            }
        }
        bool last_sink = false;
        bool pushed = false;
        {
            tt::NoStop ns;
            render_u.held(nullptr);
            render_u.end();
            LONG cur = __atomic_load_n(&sink->int_refs_, __ATOMIC_ACQUIRE);
            while (cur > 1 && !__atomic_compare_exchange_n(&sink->int_refs_, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (cur == 1) last_sink = true;
            pushed = Sink::RenderToken::pool_try_push(tok);
        }
        if (!pushed) delete tok;
        if (last_sink) sink->unref();
    } else sink->schedule_timer();
    return hr;
}
HRESULT WINAPI StreamSink::PlaceMarker(DWORD type, const PROPVARIANT *value, const PROPVARIANT *context)
{
    (void)value;
    if (type > MFSTREAMSINK_MARKER_EVENT) return E_INVALIDARG;
    Item i = { nullptr, {}, type };
    if (context) {   /* copy off-lock so bad pointers never fault under lock_ */
        if (!tt_mem_readable(context, sizeof(*context))) return E_POINTER;
        HRESULT chr = prop_copy(&i.context, context);
        if (chr < 0) return chr;
    }
    bool need_sched = false;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) { prop_clear(&i.context); return MF_E_STREAMSINK_REMOVED; }
        bool immediate = (sink->state_ == Sink::STOPPED || sink->r_->rateless());
        if (!immediate && !tt::try_deque_push_ok(sink->items_)) { prop_clear(&i.context); return E_OUTOFMEMORY; }
        if (type == 1 /* MFSTREAMSINK_MARKER_ENDOFSEGMENT */) {
            sink->eos_pending_ = true;
            if (sink->state_ == Sink::PREROLLING) {
                sink->state_ = Sink::PREROLLED;
                sink->stream_.event(MEStreamSinkPrerolled);
            }
        }
        if (immediate) {
            if (type == 1) sink->r_->on_eos_marker();
            sink->marker_done(i, S_OK);   /* nothing to wait for */
        } else { sink->items_.push_back(i); sink->wake(); need_sched = true; }
    }
    if (need_sched) sink->schedule_timer();
    return S_OK;
}
HRESULT WINAPI StreamSink::Flush()
{
    std::vector<Item> dropped;
    size_t rem_drain = 0;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED;
        while (!sink->items_.empty() && tt::try_vec_grow(dropped, dropped.size() + 1u)) {
            dropped.push_back(std::move(sink->items_.front()));
            sink->items_.pop_front();
        }
        rem_drain = sink->items_.size();
        sink->wake();
    }
    sink->drop_items(dropped, E_ABORT_);
    while (rem_drain--) {
        Item rem{};
        bool got = false;
        {
            tt::UnwindLock l(sink->lock_);
            if (!sink->items_.empty()) { rem = std::move(sink->items_.front()); sink->items_.pop_front(); got = true; }
        }
        if (!got) break;
        if (rem.sample) rem.sample->Release();
        else sink->marker_done(rem, E_ABORT_);
    }
    return S_OK;
}

HRESULT WINAPI ClockSink::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (*piid == IID_IMFClockStateSink) return tt::com_publish(out, this);
    return sink->QueryInterface(*piid, out);
}
ULONG WINAPI ClockSink::AddRef() { return sink->AddRef(); }
ULONG WINAPI ClockSink::Release() { return sink->Release(); }
HRESULT WINAPI ClockSink::OnClockStart(LONGLONG system, LONGLONG offset)
{
    tt::ComBox<IMFTimer_> t;
    tt::ComBox<tt::IUnknown> k;
    std::vector<Item> dropped;
    size_t rem_drain = 0;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        if (sink->r_->time_source() && !sink->current_) return MF_E_NOT_INITIALIZED;
        if (sink->state_ == Sink::PREROLLING) return MF_E_STATE_TRANSITION_PENDING;
        bool sar_no_clock = sink->r_->time_source() && !sink->clock_;
        bool was_prerolled = (sink->state_ == Sink::PREROLLED);
        int preroll_cnt = sink->preroll_samples_;
        sink->preroll_samples_ = 0;
        sink->preroll_dur_ = 0;
        sink->preroll_has_dur_ = false;
        sink->eos_pending_ = false;
        sink->scrub_samples_ = 0;
        bool is_seek = (sink->state_ == Sink::RUNNING) ||
                       (sink->state_ == Sink::PAUSED && offset != (LONGLONG)0x7fffffffffffffffLL);
        if (is_seek) {
            while (!sink->items_.empty() && tt::try_vec_grow(dropped, dropped.size() + 1u)) {
                dropped.push_back(std::move(sink->items_.front()));
                sink->items_.pop_front();
            }
            rem_drain = sink->items_.size();
            if (sink->timer_active_) {
                t = sink->timer_;
                k.swap(sink->timer_key_);
                sink->timer_active_ = false;
                sink->timer_gen_++;
            }
        }
        if (sink->r_->time_source()) sink->r_->clock_start(system, offset);
        sink->state_ = Sink::RUNNING;
        if (sar_no_clock) {
            sink->stream_.event(MEStreamSinkStarted, MF_E_NOT_INITIALIZED);
        } else if (sink->r_->time_source() && sink->clock_rate_ == 0.0f) {
            sink->stream_.event(MEStreamSinkStarted);
            sink->outstanding_ += 2;
            sink->stream_.event(MEStreamSinkRequestSample);
            sink->stream_.event(MEStreamSinkRequestSample);
            sink->stream_.event(MEStreamSinkScrubSampleComplete_);
        } else if (was_prerolled) {
            for (int i = 0; i < preroll_cnt; ++i) {
                sink->outstanding_++;
                sink->stream_.event(MEStreamSinkRequestSample);
            }
            sink->stream_.event(MEStreamSinkStarted);
        } else if (sink->r_->is_grabber()) {
            sink->request_more();
            sink->stream_.event(MEStreamSinkStarted);
        } else {
            sink->stream_.event(MEStreamSinkStarted);
            sink->request_more();
        }
        sink->wake();
    }
    tt::CallRefs refs;
    sink->ref();
    refs.hold(sink, [](void *p) { static_cast<Sink *>(p)->unref(); });
    for (auto &i : dropped) {
        if (i.sample) refs.hold(i.sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
        else prop_clear(&i.context);
    }
    dropped.clear();
    while (rem_drain--) {
        Item rem{};
        bool got = false;
        {
            tt::UnwindLock l(sink->lock_);
            if (!sink->items_.empty()) { rem = std::move(sink->items_.front()); sink->items_.pop_front(); got = true; }
        }
        if (!got) break;
        if (rem.sample) refs.hold(rem.sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
        else prop_clear(&rem.context);
    }
    auto *tb = hold_comref(refs, t);
    auto *kb = hold_comref(refs, k);
    if (tb && kb) { tt::AppCall app; tb->ptr->CancelTimer(kb->ptr); }
    if (kb) refs.undo(kb);
    if (tb) refs.undo(tb);
    sink->schedule_timer();
    if (!sink->r_->time_source()) sink->r_->clock_start(system, offset);
    return S_OK;
}
HRESULT WINAPI ClockSink::OnClockStop(LONGLONG)
{
    tt::ComBox<IMFTimer_> t;
    tt::ComBox<tt::IUnknown> k;
    std::vector<Item> dropped;
    size_t rem_drain = 0;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        if (sink->r_->time_source() && !sink->current_) return MF_E_NOT_INITIALIZED;
        if (sink->r_->time_source()) sink->r_->clock_stop();
        sink->state_ = Sink::STOPPED;
        sink->preroll_samples_ = 0;
        sink->preroll_dur_ = 0;
        sink->preroll_has_dur_ = false;
        sink->eos_pending_ = false;
        sink->scrub_samples_ = 0;
        while (!sink->items_.empty() && tt::try_vec_grow(dropped, dropped.size() + 1u)) {
            dropped.push_back(std::move(sink->items_.front()));
            sink->items_.pop_front();
        }
        rem_drain = sink->items_.size();
        sink->outstanding_ = 0;
        if (sink->timer_active_) {
            t = sink->timer_;
            k.swap(sink->timer_key_);
            sink->timer_active_ = false;
            sink->timer_gen_++;
        }
        sink->wake();
    }
    tt::CallRefs refs;
    sink->ref();
    refs.hold(sink, [](void *p) { static_cast<Sink *>(p)->unref(); });
    for (auto &i : dropped) {
        if (i.sample) refs.hold(i.sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
        else sink->marker_done(i, E_ABORT_);
    }
    dropped.clear();
    while (rem_drain--) {
        Item rem{};
        bool got = false;
        {
            tt::UnwindLock l(sink->lock_);
            if (!sink->items_.empty()) { rem = std::move(sink->items_.front()); sink->items_.pop_front(); got = true; }
        }
        if (!got) break;
        if (rem.sample) refs.hold(rem.sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
        else sink->marker_done(rem, E_ABORT_);
    }
    auto *tb = hold_comref(refs, t);
    auto *kb = hold_comref(refs, k);
    if (tb && kb) { tt::AppCall app; tb->ptr->CancelTimer(kb->ptr); }
    if (kb) refs.undo(kb);
    if (tb) refs.undo(tb);
    sink->stream_.event(MEStreamSinkStopped);
    if (!sink->r_->time_source()) sink->r_->clock_stop();
    return S_OK;
}
HRESULT WINAPI ClockSink::OnClockPause(LONGLONG)
{
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        if (sink->r_->time_source() && (!sink->current_ || sink->state_ != Sink::RUNNING))
            return MF_E_INVALID_STATE_TRANSITION;
        if (sink->r_->time_source()) sink->r_->clock_pause();
        sink->state_ = Sink::PAUSED;
        sink->stream_.event(MEStreamSinkPaused);
        sink->wake();
    }
    if (!sink->r_->time_source()) sink->r_->clock_pause();
    return S_OK;
}
HRESULT WINAPI ClockSink::OnClockRestart(LONGLONG)
{
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        if (sink->r_->time_source() && !sink->current_) return MF_E_NOT_INITIALIZED;
        int scrub_cnt = sink->scrub_samples_;
        sink->scrub_samples_ = 0;
        if (sink->r_->time_source()) sink->r_->clock_restart();
        sink->state_ = Sink::RUNNING;
        if (sink->r_->time_source() && scrub_cnt > 0) {
            for (int i = 0; i < scrub_cnt; ++i) {
                sink->outstanding_++;
                sink->stream_.event(MEStreamSinkRequestSample);
            }
            sink->stream_.event(MEStreamSinkStarted);
        } else if (sink->r_->is_grabber()) {
            sink->request_more();
            sink->stream_.event(MEStreamSinkStarted);
        } else {
            sink->stream_.event(MEStreamSinkStarted);
            sink->request_more();
        }
        sink->wake();
    }
    sink->schedule_timer();
    if (!sink->r_->time_source()) sink->r_->clock_restart();
    return S_OK;
}
HRESULT WINAPI ClockSink::OnClockSetRate(LONGLONG, float rate)
{
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
        if (sink->r_->time_source()) sink->r_->clock_rate(rate);
        sink->clock_rate_ = rate;
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_R4; pv.fltVal = rate;
        sink->stream_.event(MEStreamSinkRateChanged, S_OK, &pv);
        sink->wake();
    }
    if (!sink->r_->time_source()) sink->r_->clock_rate(rate);
    return S_OK;
}

HRESULT WINAPI PrerollSink::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (*piid == tt_mf_ifaces::IID_IMFMediaSinkPreroll) return tt::com_publish(out, this);
    return sink->QueryInterface(*piid, out);
}
ULONG WINAPI PrerollSink::AddRef() { return sink->AddRef(); }
ULONG WINAPI PrerollSink::Release() { return sink->Release(); }
HRESULT WINAPI PrerollSink::NotifyPreroll(LONGLONG)
{
    tt::UnwindLock l(sink->lock_);
    if (sink->shutdown_) return MF_E_SHUTDOWN;
    if (sink->state_ != Sink::STOPPED) return MF_E_INVALIDREQUEST;
    sink->state_ = Sink::PREROLLING;
    sink->preroll_samples_ = 0;
    sink->preroll_dur_ = 0;
    sink->preroll_has_dur_ = false;
    sink->outstanding_ += 2;
    sink->stream_.event(MEStreamSinkRequestSample);
    sink->stream_.event(MEStreamSinkRequestSample);
    return S_OK;
}
HRESULT WINAPI Services::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (*piid == IID_IMFGetService) return tt::com_publish(out, this);
    return sink->QueryInterface(*piid, out);
}
ULONG WINAPI Services::AddRef() { return sink->AddRef(); }
ULONG WINAPI Services::Release() { return sink->Release(); }

HRESULT WINAPI StreamServices::QueryInterface(const GUID &iid, void **out) { return sink->stream_.QueryInterface(iid, out); }
ULONG WINAPI StreamServices::AddRef() { return sink->stream_addref(); }
ULONG WINAPI StreamServices::Release() { return sink->stream_release(); }
HRESULT WINAPI StreamServices::GetService(const GUID &service, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_STREAMSINK_REMOVED;
        sink->grab_ref();
    }
    HRESULT hr = sink->services_.GetService(service, iid, out);
    sink->Release();
    return hr;
}

HRESULT WINAPI SinkEventGen::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (*piid == IID_IMFMediaEventGenerator) return tt::com_publish(out, this);
    return sink->QueryInterface(*piid, out);
}
ULONG WINAPI SinkEventGen::AddRef() { return sink->AddRef(); }
ULONG WINAPI SinkEventGen::Release() { return sink->Release(); }

HRESULT WINAPI SinkTimerCb::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (*piid == IID_IUnknown || *piid == IID_IMFAsyncCallback) return tt::com_publish(out, this);
    return E_NOINTERFACE;
}
ULONG WINAPI SinkTimerCb::AddRef() { sink->ref(); return 1; }
ULONG WINAPI SinkTimerCb::Release() { sink->unref(); return 0; }
HRESULT WINAPI SinkTimerCb::Invoke(IMFAsyncResult_ *res)
{
    sink->ref();
    tt::CallRefs refs;
    refs.hold(sink, [](void *p) { static_cast<Sink *>(p)->unref(); });
    SinkTimerState *st_obj = nullptr;
    if (res) {
        if (!tt_probe_com_iface(res, 4, true)) return E_INVALIDARG;
        tt::IUnknown *st = nullptr;
        HRESULT shr;
        { tt::AppCall app; shr = res->GetState(&st); }
        if (shr >= 0 && st) {
            st_obj = acquire_own_sink_timer_state(st);
            tt::com_release_safe(st);
        }
    }
    Sink::RenderToken::drain_retired();
    tt::UnwindUndo render_u(nullptr, Sink::render_unwound, /*at_end=*/true);
    if (st_obj) refs.hold(st_obj);
    tt::ComBox<tt::IUnknown> old_key;
    IMFSample_ *smp = nullptr;
    tt::UnwindUndo tok_u(nullptr, Sink::RenderToken::unwind_recycle, /*at_end=*/true);
    Sink::RenderToken *tok = nullptr;
    {
        tt::NoStop ns;
        tok = Sink::RenderToken::pool_try_pop();
        if (!tok) tok = new (std::nothrow) Sink::RenderToken();
        if (tok) {
            *tok = {};
            tok_u.held(tok);
        }
    }
    bool stale = false, resched = false, arm_ns = false;
    {
        tt::UnwindLock l(sink->lock_);
        if (st_obj && st_obj->gen != sink->timer_gen_) {
            stale = true;
        } else {
            if (st_obj) st_obj->fired = true;
            sink->timer_gen_++;
            sink->timer_active_ = false;
            old_key.swap(sink->timer_key_);
            if (!sink->shutdown_ && sink->state_ == Sink::RUNNING) {
                while (!sink->items_.empty() && !sink->items_.front().sample) {
                    Item m = sink->items_.front();
                    sink->items_.pop_front();
                    sink->marker_done(m, S_OK);
                }
                if (!sink->items_.empty()) {
                    if (tok && tt::try_vec_grow(sink->render_tids_, sink->render_tids_.size() + 1)) {
                        smp = sink->items_.front().sample;
                        sink->items_.pop_front();
                        tt_nosuspend_enter();
                        arm_ns = true;
                        tok_u.end();
                        sink->ref();
                        tok->sink = sink;
                        tok->tid = tt_fiber_id();
                        sink->render_tids_.push_back(tok->tid);
                        render_u.held(tok);
                    } else {
                        resched = true;
                    }
                }
            }
        }
    }
    if (arm_ns) tt_nosuspend_leave();
    if (!smp && tok) {
        bool pushed = false;
        {
            tt::NoStop ns;
            tok_u.end();
            pushed = Sink::RenderToken::pool_try_push(tok);
        }
        if (!pushed) delete tok;
        tok = nullptr;
    }
    if (smp) refs.hold(smp, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
    auto *old_kbox = old_key.detach();
    if (old_kbox) refs.hold(old_kbox, [](void *p) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(p)->release(); });
    if (st_obj) refs.undo(st_obj);
    if (stale) return S_OK;
    if (old_kbox) refs.undo(old_kbox);
    if (smp) {
        sink->r_->render(smp);
        refs.undo(smp);
        {
            tt::UnwindLock l(sink->lock_);
            {
                tt::NoStop ns;
                sink->render_over_locked(tok->tid);
                tok->removed = true;
            }
            if (!sink->shutdown_ && sink->state_ == Sink::RUNNING) {
                if (sink->r_->is_grabber()) {
                    sink->outstanding_++;
                    sink->stream_.event(MEStreamSinkRequestSample);
                } else {
                    sink->request_more();
                }
            }
        }
        sink->schedule_timer();
        bool last_sink = false;
        bool pushed = false;
        {
            tt::NoStop ns;
            render_u.held(nullptr);
            render_u.end();
            LONG cur = __atomic_load_n(&sink->int_refs_, __ATOMIC_ACQUIRE);
            while (cur > 1 && !__atomic_compare_exchange_n(&sink->int_refs_, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (cur == 1) last_sink = true;
            pushed = Sink::RenderToken::pool_try_push(tok);
        }
        if (!pushed) delete tok;
        if (last_sink) sink->unref();
    } else if (resched) {
        sink->schedule_timer();
    }
    return S_OK;
}
HRESULT WINAPI Services::GetService(const GUID &service, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *psvc = tt_refiid_ptr(service), *piid = tt_refiid_ptr(iid);
    GUID svc_g, iid_g;
    if (!psvc || !piid || !tt_peek_copy(&svc_g, psvc, sizeof svc_g) || !tt_peek_copy(&iid_g, piid, sizeof iid_g))
        return E_INVALIDARG;
    {
        tt::UnwindLock l(sink->lock_);
        if (sink->shutdown_) return MF_E_SHUTDOWN;
    }
    if (svc_g == MF_RATE_CONTROL_SERVICE && sink->r_->rate_support()) {
        if (iid_g != IID_IMFRateSupport) return E_NOINTERFACE;
        return tt::com_publish(out, &sink->rate_support_, sink);
    }
    void *res = nullptr;
    HRESULT hr = sink->r_->service(svc_g, iid_g, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, static_cast<tt::IUnknown *>(res));
}

/* the activation object every sink comes with */
typedef HRESULT (*sink_factory)(IMFAttributes_ *attrs, IMFMediaSink_ **out);
class SinkActivate final : public Attributes<SinkActivate, IMFActivate_> {
    sink_factory create_;
    bool is_grabber_ = false;
    bool shut_down_ = false;
    tt::ComBox<IMFMediaSink_> sink_;
public:
    tt::ComBox<IMFMediaType_> grabber_type_;
    tt::ComBox<IMFSampleGrabberSinkCallback_> grabber_cb_;
    explicit SinkActivate(sink_factory f, bool is_grabber = false) : create_(f), is_grabber_(is_grabber) {}
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SinkActivate *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->sink_ || self->grabber_type_ || self->grabber_cb_ || !self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->sink_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            if (auto *n = self->grabber_type_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            if (auto *n = self->grabber_cb_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            self->drain_attributes();
            retry.end();
        }
        delete self;
    }
    ~SinkActivate() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFActivate }); }
    HRESULT WINAPI ActivateObject(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt::ComBox<IMFMediaSink_> s;
        {
            tt::CallLock l(&lock_);
            if (is_grabber_ && shut_down_) return MF_E_SHUTDOWN;
            s = sink_;
        }
        if (!s) {
            IMFMediaSink_ *created = nullptr;
            HRESULT hr = create_(this, &created);
            if (hr < 0) return hr;
            tt::ComBox<IMFMediaSink_> nb;
            if (!tt::ComBox<IMFMediaSink_>::adopt(created, nb)) return E_OUTOFMEMORY;
            tt::ComBox<IMFMediaSink_> discard;
            bool shut = false;
            {
                tt::CallLock l(&lock_);
                if (is_grabber_ && shut_down_) {
                    discard = std::move(nb);
                    shut = true;
                } else if (sink_) {
                    discard = std::move(nb);
                    s = sink_;
                } else {
                    sink_ = std::move(nb);
                    s = sink_;
                }
            }
            if (discard && !is_grabber_) discard.get()->Shutdown();
            if (shut) return MF_E_SHUTDOWN;
        }
        return s.get()->QueryInterface(iid, out);
    }
    HRESULT WINAPI ShutdownObject() override
    {
        tt::ComBox<IMFMediaSink_> s;
        {
            tt::CallLock l(&lock_);
            if (is_grabber_) {
                shut_down_ = true;
                s.swap(sink_);
            } else {
                s = sink_;
            }
        }
        if (s && !is_grabber_) s.get()->Shutdown();
        return S_OK;
    }
    HRESULT WINAPI DetachObject() override
    {
        if (is_grabber_) return E_NOTIMPL;
        tt::ComBox<IMFMediaSink_> detached;
        {
            tt::CallLock l(&lock_);
            detached.swap(sink_);
        }
        return S_OK;
    }
};
}   /* namespace tt_mfsinks */
using namespace tt_mfsinks;

static DWORD wait_ms_100ns(LONGLONG d100ns, float rate)
{
    if (!(rate > 0.0f)) return 0xFFFFFFFFu;
    if (d100ns <= 0) return 1u;
    double ms = (double)d100ns / (10000.0 * (double)rate);
    if (!(ms < 3600000.0)) return 3600000u;
    if (ms <= 1.0) return 1u;
    DWORD w = (DWORD)ms;
    return ms > (double)w ? w + 1u : w;
}

/* ================================================================== the sample grabber */

namespace {
class Grabber final : public Renderer {
public:
    pthread_mutex_t cb_lock_ = PTHREAD_MUTEX_INITIALIZER;   /* the callback goes away at Shutdown */
    IMFMediaType_ *type_;
    tt::ComBox<IMFSampleGrabberSinkCallback_> cb_;
    tt::ComBox<IMFSampleGrabberSinkCallback2_> cb2_;
    bool ignore_clock_ = false;
    LONGLONG offset_ = 0;
    GUID major_ = {};
    /* Adopts pre-retained type_/cb_/cb2_ boxes prepared off-ctor so guest SEH unwind never leaks `this` or earlier refs. */
    Grabber(IMFMediaType_ *t, tt::ComBoxNode<IMFSampleGrabberSinkCallback_> *cb_box, tt::ComBoxNode<IMFSampleGrabberSinkCallback2_> *cb2_box,
            bool ignore_clock, LONGLONG offset, const GUID &major)
        : type_(t), cb_(tt::ComBox<IMFSampleGrabberSinkCallback_>(cb_box)),
          cb2_(tt::ComBox<IMFSampleGrabberSinkCallback2_>(cb2_box)),
          ignore_clock_(ignore_clock), offset_(offset), major_(major) {}
    ~Grabber() { pthread_mutex_destroy(&cb_lock_); }
    void release_com_refs() override
    {
        if (tt_unwind_ending) return;
        if (auto *t = type_) { type_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(t); }
        if (auto *n1 = cb_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n1->release(); }
        if (auto *n2 = cb2_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n2->release(); }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Grabber *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            self->release_com_refs();
            rearm.end();
        }
        delete self;
    }
    tt::ComBox<IMFSampleGrabberSinkCallback_> acquire_cb()
    {
        tt::SysvScopedLock l(cb_lock_);
        return cb_;
    }
    /* the application's (partial) type: every attribute it sets must match */
    bool supports(IMFMediaType_ *t) override
    {
        if (!t || !tt_probe_com_iface(type_, 33, true) || !tt_probe_com_iface(t, 33, true)) return false;
        UINT n = 0;
        HRESULT hr = S_OK;
        { tt::AppCall app; hr = type_->GetCount(&n); }
        if (hr < 0) return false;
        if (!n) return true;
        struct GrabberCmpStage { GUID k; PROPVARIANT pv; BOOL eq; };
        tt::CallRefs refs;
        auto *st = static_cast<GrabberCmpStage *>(tt_heap_alloc(sizeof(GrabberCmpStage), true));
        if (!st) return false;
        refs.hold(st, [](void *q) {
            if (!q) return;
            auto *s = static_cast<GrabberCmpStage *>(q);
            prop_clear(&s->pv);
            tt_heap_free(s);
        });
        for (UINT i = 0; i < n; i++) {
            memset(st, 0, sizeof(*st));
            if (!tt_probe_com_iface(type_, 33, true)) return false;
            { tt::AppCall app; hr = type_->GetItemByIndex(i, &st->k, &st->pv); }
            if (hr < 0) return false;
            if (!tt_probe_com_iface(t, 33, true)) return false;
            { tt::AppCall app; hr = t->CompareItem(st->k, st->pv, &st->eq); }
            prop_clear(&st->pv);
            if (hr < 0 || !st->eq) return false;
        }
        return true;
    }
    DWORD type_count() override { return 0; }
    void type_at(DWORD, IMFMediaType_ *t) override
    {
        if (t && tt_probe_com_iface(type_, 33, true)) { tt::AppCall app; type_->CopyAllItems(t); }
    }
    size_t target() override { return 4; }
    bool rateless() override { return ignore_clock_; }
    bool is_grabber() override { return true; }
    bool rate_support() override { return true; }
    bool has_default_type() override { return true; }
    bool use_clock_timer() override { return !ignore_clock_; }
    bool fixed_major_type(GUID *g) override { *g = major_; return true; }
    LONGLONG sample_due_time(IMFSample_ *s) override
    {
        LONGLONG t = 0;
        if (tt_probe_com_iface(s, 36, true)) { tt::AppCall app; s->GetSampleTime(&t); }
        return t + offset_;
    }
    Due due(IMFSample_ *s, LONGLONG now, DWORD *wait) override
    {
        LONGLONG t = 0;
        if (tt_probe_com_iface(s, 36, true)) { tt::AppCall app; s->GetSampleTime(&t); }
        t += offset_;
        if (t <= now) return RENDER;
        *wait = wait_ms_100ns(t - now, sink->clock_rate_);
        return WAIT;
    }
    void render(IMFSample_ *s) override
    {
        if (!tt_probe_com_iface(s, 42, true)) return;
        tt::CallRefs refs;
        IMFMediaBuffer_ *b = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = s->ConvertToContiguousBuffer(&b); }
        if (hr < 0 || !b) return;
        refs.hold(b, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
        if (!tt_probe_com_iface(b, 5, true)) return;
        BYTE *p = nullptr; DWORD len = 0;
        { tt::AppCall app; hr = b->Lock(&p, nullptr, &len); }
        if (hr < 0) return;
        refs.hold(b, [](void *o) { if (!o) return; if (tt_probe_com_iface(o, 5, true)) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(o)->Unlock(); } });
        LONGLONG t = 0, d = 0;
        DWORD flags = 0;
        { tt::AppCall app; s->GetSampleTime(&t); s->GetSampleDuration(&d); s->GetSampleFlags(&flags); }
        tt::ComBox<IMFSampleGrabberSinkCallback2_> c2;
        tt::ComBox<IMFSampleGrabberSinkCallback_> c1;
        {
            tt::SysvScopedLock l(cb_lock_);
            if (cb2_) c2 = cb2_;
            else if (cb_) c1 = cb_;
        }
        if (c2) {
            auto *b2 = c2.detach();
            refs.hold(b2, [](void *o) { static_cast<tt::ComBoxNode<IMFSampleGrabberSinkCallback2_> *>(o)->release(); });
            if (tt_probe_com_iface(b2->ptr, 12, true)) { tt::AppCall app; b2->ptr->OnProcessSampleEx(major_, flags, t, d, p, len, s); }
        } else if (c1) {
            auto *b1 = c1.detach();
            refs.hold(b1, [](void *o) { static_cast<tt::ComBoxNode<IMFSampleGrabberSinkCallback_> *>(o)->release(); });
            if (tt_probe_com_iface(b1->ptr, 11, true)) { tt::AppCall app; b1->ptr->OnProcessSample(major_, flags, t, d, p, len); }
        }
    }
    template <class F> void call_cb(F &&fn)
    {
        tt::ComBox<IMFSampleGrabberSinkCallback_> c = acquire_cb();
        if (!c) return;
        tt::CallRefs refs;
        auto *b = hold_comref(refs, c);
        if (b && tt_probe_com_iface(b->ptr, 11, true)) { tt::AppCall app; fn(b->ptr); }
    }
    void clock_start(LONGLONG sys, LONGLONG off) override { call_cb([&](IMFSampleGrabberSinkCallback_ *cb) { cb->OnClockStart(sys, off); }); }
    void clock_stop() override { call_cb([](IMFSampleGrabberSinkCallback_ *cb) { cb->OnClockStop(0); }); }
    void clock_pause() override { call_cb([](IMFSampleGrabberSinkCallback_ *cb) { cb->OnClockPause(0); }); }
    void clock_restart() override { call_cb([](IMFSampleGrabberSinkCallback_ *cb) { cb->OnClockRestart(0); }); }
    void clock_rate(float r) override { call_cb([&](IMFSampleGrabberSinkCallback_ *cb) { cb->OnClockSetRate(0, r); }); }
    void clock_set(IMFPresentationClock_ *clk) override { call_cb([&](IMFSampleGrabberSinkCallback_ *cb) { cb->OnSetPresentationClock(clk); }); }
    void shutdown() override
    {
        tt::ComBox<IMFSampleGrabberSinkCallback_> c1;
        tt::ComBox<IMFSampleGrabberSinkCallback2_> c2;
        {
            tt::SysvScopedLock l(cb_lock_);
            c1.swap(cb_);
            c2.swap(cb2_);
        }
        tt::CallRefs refs;
        auto *b1 = hold_comref(refs, c1);
        hold_comref(refs, c2);
        if (b1 && tt_probe_com_iface(b1->ptr, 11, true)) { tt::AppCall app; b1->ptr->OnShutdown(); }
    }
};

HRESULT create_grabber(IMFAttributes_ *attrs, IMFMediaSink_ **out)
{
    SinkActivate *act = static_cast<SinkActivate *>(attrs);
    tt::CallRefs refs;
    tt::ComBoxNode<IMFMediaType_> *t_box = nullptr;
    tt::ComBoxNode<IMFSampleGrabberSinkCallback_> *cb_box = nullptr;
    {
        tt::ComBox<IMFMediaType_> t = act->grabber_type_;
        tt::ComBox<IMFSampleGrabberSinkCallback_> cb = act->grabber_cb_;
        t_box = t.detach();
        cb_box = cb.detach();
    }
    if (t_box) refs.hold(t_box, [](void *p) { static_cast<tt::ComBoxNode<IMFMediaType_> *>(p)->release(); });
    if (cb_box) refs.hold(cb_box, [](void *p) { static_cast<tt::ComBoxNode<IMFSampleGrabberSinkCallback_> *>(p)->release(); });
    if (!t_box || !cb_box || !tt_probe_com_iface(t_box->ptr, 33, true) || !tt_probe_com_iface(cb_box->ptr, 3, true))
        return E_UNEXPECTED_;
    IMFMediaType_ *raw_t = t_box->ptr;
    { tt::AppCall app; raw_t->AddRef(); }
    refs.hold(raw_t, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
    tt::ComBoxNode<IMFSampleGrabberSinkCallback_> *b1 = nullptr;
    tt::ComBoxNode<IMFSampleGrabberSinkCallback2_> *b2 = nullptr;
    {
        tt::ComBox<IMFSampleGrabberSinkCallback_> gcb;
        if (!tt::ComBox<IMFSampleGrabberSinkCallback_>::retain(cb_box->ptr, gcb)) return E_OUTOFMEMORY;
        b1 = gcb.detach();
        refs.hold(b1, [](void *p) { static_cast<tt::ComBoxNode<IMFSampleGrabberSinkCallback_> *>(p)->release(); });
        IMFSampleGrabberSinkCallback2_ *c2 = nullptr;
        HRESULT qhr = with_sg(IID_IMFSampleGrabberSinkCallback2, [&](const GUID &g) { tt::AppCall app; return cb_box->ptr->QueryInterface(g, (void **)&c2); });
        if (qhr >= 0 && c2 && tt_probe_com_iface(c2, 12, true)) {
            tt::ComBox<IMFSampleGrabberSinkCallback2_> gcb2;
            if (tt::ComBox<IMFSampleGrabberSinkCallback2_>::adopt(c2, gcb2)) {
                b2 = gcb2.detach();
                refs.hold(b2, [](void *p) { static_cast<tt::ComBoxNode<IMFSampleGrabberSinkCallback2_> *>(p)->release(); });
            }
        } else if (qhr >= 0 && c2 && tt_probe_com_iface(c2, 3, true)) {
            tt::AppCall app;
            c2->Release();
        }
    }
    bool ignore_clock = false;
    UINT v = 0;
    if (attrs && attrs->GetUINT32(MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, &v) >= 0) ignore_clock = v != 0;
    LONGLONG offset = 0;
    ULONGLONG off = 0;
    if (attrs && attrs->GetUINT64(MF_SAMPLEGRABBERSINK_SAMPLE_TIME_OFFSET, &off) >= 0) offset = (LONGLONG)off;
    if (!tt_probe_com_iface(raw_t, 11, true)) return E_UNEXPECTED_;
    GUID major = {};
    (void)with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return raw_t->GetGUID(g, &major); });
    Grabber *g = new (std::nothrow) Grabber(raw_t, b1, b2, ignore_clock, offset, major);
    if (!g) return E_OUTOFMEMORY;
    if (b2) refs.give(b2);
    if (b1) refs.give(b1);
    refs.give(raw_t);
    constexpr size_t sink_probe = sizeof(Sink) + (sizeof(Item) > 512u ? sizeof(Item) : 512u) + 32u * sizeof(void *);
    Sink *s = tt::try_alloc_probe(sink_probe) ? new (std::nothrow) Sink(g) : nullptr;
    if (!s) { Grabber::destroy(g); return E_OUTOFMEMORY; }
    s->current_ = tt::ComBox<IMFMediaType_>(t_box);
    refs.give(t_box);
    *out = s;
    return S_OK;
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateSampleGrabberSinkActivate(IMFMediaType_ *type, IMFSampleGrabberSinkCallback_ *cb, IMFActivate_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    if (!type || !cb || !tt_probe_com_iface(type, 33, true) || !tt_probe_com_iface(cb, 11, true)) return E_POINTER;
    SinkActivate *a = new (std::nothrow) SinkActivate(create_grabber, true);
    if (!a) return E_OUTOFMEMORY;
    if (!tt::ComBox<IMFMediaType_>::retain(type, a->grabber_type_) ||
        !tt::ComBox<IMFSampleGrabberSinkCallback_>::retain(cb, a->grabber_cb_)) {
        a->Release();
        return E_OUTOFMEMORY;
    }
    return tt::com_publish_owned(out, a);
}

/* ================================================================== the audio renderer */

namespace {
class AudioVolume;
class AudioRenderer final : public Renderer {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;   /* serializes WASAPI, playback state, and volume */
    IAudioClient_ *client_ = nullptr;
    IAudioRenderClient_ *render_ = nullptr;
    IAudioClock_ *aud_clk_ = nullptr;
    UINT64 aud_freq_ = 0;
    UINT64 aud_written_ = 0;    /* frames written to the current WASAPI stream since Reset */
    LONGLONG aud_origin_ = 0;   /* presentation time corresponding to WASAPI stream frame 0 */
    LONGLONG last_clock_ = 0;   /* monotonic floor within the current run */
    bool aud_idle_ = false;     /* played caught up to written across a timestamp gap */
    tt::AudioKeep keep_;
    bool lost_ = false;   /* the device went away: the next render() renews the stream */
    UINT32 bufsize_ = 0, rate_ = 48000, channels_ = 2;
    DWORD mask_ = 3;
    bool playing_ = false, shut_down_ = false, eos_seen_ = false, start_in_flight_ = false;
    DWORD ts_state_ = MFCLOCK_STATE_INVALID;
    LONGLONG ts_start_mono_ = 0, ts_start_off_ = 0, ts_paused_ = 0;
    LONGLONG rendered_end_ = 0;   /* the clock waits here for more audio */
    unsigned gen_ = 0, render_gen_ = 0;   /* starts and stops; the one in which due() said RENDER */
    pthread_cond_t cond_ = PTHREAD_COND_INITIALIZER;   /* for a render() that waits out a pause */
    HANDLE wasapi_ev_ = nullptr;   /* AUDCLNT_STREAMFLAGS_EVENTCALLBACK wakeup handle */
    BOOL (WINAPI *fn_set_ev_)(HANDLE) = nullptr;
    DWORD (WINAPI *fn_wait_ev_)(HANDLE, DWORD) = nullptr;
    BOOL (WINAPI *fn_close_ev_)(HANDLE) = nullptr;
    void wake_waiters_locked()
    {
        pthread_cond_broadcast(&cond_);
        if (wasapi_ev_ && fn_set_ev_) fn_set_ev_(wasapi_ev_);
    }
    float clock_rate_ = 1.0f;
    LONGLONG end_ = 0;   /* presentation time at the end of the audio written so far */
    LONGLONG silence_ = 0;   /* before the sample that is due: it follows a gap */
    tt::ComBox<tt_wasapi::ISimpleAudioVolume> vol_;
    tt::ComBox<tt_wasapi::IAudioSessionControl> sess_ctl_;
    std::vector<float> chan_;
    float chan_vol_locked(UINT i) const { return i < chan_.size() ? chan_[i] : 1.0f; }
    bool ensure_chan_locked(UINT n)
    {
        if (chan_.size() >= n) return true;
        if (!tt::try_vec_grow(chan_, n)) return false;
        chan_.resize(n, 1.0f);
        return true;
    }
    bool in_float_ = true; UINT in_bits_ = 32;
    tt::ComBox<IMFMediaType_> cached_type_;
    std::vector<float> tmp_;
    static LONGLONG mono_100ns()
    {
        tt_clock_sample s = tt_clock_sample_now();
        return (LONGLONG)(s.qpc - s.bias_100ns);
    }
    static LONGLONG ticks_to_100ns(UINT64 v, UINT64 freq)
    {
        return (LONGLONG)((v / freq) * 10000000ULL + (v % freq) * 10000000ULL / freq);
    }
    void bind_aud_clock_locked(IAudioClock_ **old_out)
    {
        *old_out = aud_clk_;
        aud_clk_ = nullptr;
        aud_freq_ = 0;
        if (!client_) return;
        IAudioClock_ *c = nullptr;
        UINT64 f = 0;
        if (with_sg(IID_IAudioClock_mf, [&](const GUID &g) { return client_->GetService(g, (void **)&c); }) >= 0 && c) {
            if (c->GetFrequency(&f) >= 0 && f) { aud_clk_ = c; aud_freq_ = f; }
            else c->Release();
        }
    }
    LONGLONG compute_time_locked(LONGLONG mono)
    {
        if (ts_state_ == MFCLOCK_STATE_STOPPED || ts_state_ == MFCLOCK_STATE_INVALID) return 0;
        if (ts_state_ == MFCLOCK_STATE_PAUSED) return ts_paused_;
        if (clock_rate_ == 0.0f) return ts_start_off_;
        LONGLONG t;
        if (clock_rate_ == 1.0f && !eos_seen_ && playing_ && aud_clk_ && aud_freq_ && !lost_ && aud_written_ > 0) {
            UINT64 pos = 0;
            HRESULT hr = aud_clk_->GetPosition(&pos, nullptr);
            if (hr == tt::AUDIO_DEVICE_LOST) {
                lost_ = true;
                ts_start_off_ = last_clock_;
                ts_start_mono_ = mono;
                t = last_clock_;
            } else if (hr >= 0) {
                LONGLONG played = ticks_to_100ns(pos, aud_freq_);
                LONGLONG written = ticks_to_100ns(aud_written_, rate_);
                if (played < written || rendered_end_ <= end_) {
                    aud_idle_ = false;
                    t = aud_origin_ + played;
                    if (t > rendered_end_) t = rendered_end_;
                    ts_start_off_ = std::max(t, last_clock_);
                    ts_start_mono_ = mono;
                } else {
                    /* All written audio played and a future sample lies beyond end_: bridge gap on system clock */
                    if (!aud_idle_) {
                        aud_idle_ = true;
                        ts_start_off_ = std::max(aud_origin_ + written, last_clock_);
                        ts_start_mono_ = mono;
                    }
                    t = ts_start_off_ + (mono - ts_start_mono_);
                    if (t > rendered_end_) t = rendered_end_;
                }
            } else {
                t = ts_start_off_ + (mono - ts_start_mono_);
                if (t > rendered_end_) t = rendered_end_;
            }
        } else {
            t = ts_start_off_ + (LONGLONG)((double)(mono - ts_start_mono_) * clock_rate_);
            if (!eos_seen_ && clock_rate_ == 1.0f && t > rendered_end_) t = rendered_end_;
        }
        if (clock_rate_ > 0.0f && t < last_clock_) t = last_clock_;
        if (clock_rate_ >= 0.0f) last_clock_ = t;
        return t;
    }
    /* a clock that stands at its limit goes on from there when the limit moves or goes */
    void rebase_at_limit_locked()
    {
        LONGLONG mono = mono_100ns();
        if (ts_state_ == MFCLOCK_STATE_RUNNING && clock_rate_ == 1.0f && !eos_seen_ && ts_start_off_ + (mono - ts_start_mono_) > rendered_end_) {
            ts_start_off_ = rendered_end_;
            ts_start_mono_ = mono;
        }
    }
    /* there is audio (or a known gap) up to `end` */
    void extend_locked(LONGLONG end)
    {
        if (end <= rendered_end_) return;
        rebase_at_limit_locked();
        rendered_end_ = end;
    }
    AudioRenderer() = default;
    ~AudioRenderer()
    {
        IAudioClient_ *cl = nullptr;
        IAudioRenderClient_ *rc = nullptr;
        IAudioClock_ *ac = nullptr;
        tt::ComBox<tt_wasapi::ISimpleAudioVolume> sv;
        tt::ComBox<tt_wasapi::IAudioSessionControl> sc;
        {
            tt::SysvScopedLock l(lock_);
            while (start_in_flight_ && !tt_process_only_exiter())
                tt_cond_wait_look(&cond_, &lock_);
            cl = client_; client_ = nullptr;
            rc = render_; render_ = nullptr;
            ac = aud_clk_; aud_clk_ = nullptr;
            sv.swap(vol_);
            sc.swap(sess_ctl_);
        }
        sc.reset();
        sv.reset();
        if (ac) ac->Release();
        if (cl) { cl->Stop(); cl->Release(); }
        if (rc) rc->Release();
        if (wasapi_ev_ && fn_close_ev_) { fn_close_ev_(wasapi_ev_); wasapi_ev_ = nullptr; }
        cached_type_.reset();
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&lock_);
    }
    HRESULT open(IMFAttributes_ *attrs)
    {
        UINT role = 1 /* eMultimedia */;
        bool has_role = false;
        if (attrs) has_role = with_sg(MF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ROLE, [&](const GUID &g) { tt::AppCall app; return attrs->GetUINT32(g, &role); }) >= 0;
        WCHAR *id = nullptr; UINT len = 0;
        bool has_id = false;
        if (attrs) has_id = with_sg(MF_AUDIO_RENDERER_ATTRIBUTE_ENDPOINT_ID, [&](const GUID &g) { tt::AppCall app; return attrs->GetAllocatedString(g, &id, &len); }) >= 0;
        if (has_role && has_id) { tt_CoTaskMemFree(id); return E_INVALIDARG; }
        IMMDeviceEnumerator_ *en = nullptr;
        if (tt_com_create(CLSID_MMDeviceEnumerator_mf, IID_IMMDeviceEnumerator_mf, (void **)&en) < 0 || !en) {
            if (id) tt_CoTaskMemFree(id);
            return MF_E_NO_AUDIO_PLAYBACK_DEVICE;
        }
        IMMDevice_ *dev = nullptr;
        bool pinned_dev = false;
        if (has_id) {
            pinned_dev = !tt_wasapi::is_default_render_device_id(id);
            tt_wasapi::resolve_render_device(en, id, (int)role, &dev);
            tt_CoTaskMemFree(id);
            if (!dev) { en->Release(); return MF_E_NO_AUDIO_PLAYBACK_DEVICE; }
        } else {
            en->GetDefaultAudioEndpoint(0 /* eRender */, (int)role, &dev);
        }
        en->Release();
        if (!dev) return MF_E_NO_AUDIO_PLAYBACK_DEVICE;
        HRESULT hr = with_sg(IID_IAudioClient_mf, [&](const GUID &g) { return dev->Activate(g, 1, nullptr, (void **)&client_); });
        if (pinned_dev) keep_.spec.dev = dev; else { keep_.spec.role = (int)role; dev->Release(); }
        if (hr < 0 || !client_) { client_ = nullptr; return MF_E_NO_AUDIO_PLAYBACK_DEVICE; }
        WAVEFORMATEX_ *mf = nullptr;
        client_->GetMixFormat(&mf);
        if (mf) {
            rate_ = mf->nSamplesPerSec ? mf->nSamplesPerSec : 48000;
            channels_ = mf->nChannels ? mf->nChannels : 2;
            if (mf->wFormatTag == 0xFFFE) mask_ = ((WAVEFORMATEXTENSIBLE_ *)mf)->dwChannelMask;
            tt_CoTaskMemFree(mf);
        }
        /* WAVEFORMATEX::nBlockAlign is 16-bit (4 * channels <= UINT16_MAX). */
        if (channels_ > 16383u) channels_ = 16383u;
        if (!ensure_chan_locked(channels_)) return E_OUTOFMEMORY;
        WAVEFORMATEXTENSIBLE_ f = {};
        f.Format.wFormatTag = 0xFFFE; f.Format.nChannels = (WORD)channels_; f.Format.nSamplesPerSec = rate_; f.Format.wBitsPerSample = 32;
        f.Format.nBlockAlign = (WORD)(4 * channels_); f.Format.nAvgBytesPerSec = rate_ * 4 * channels_; f.Format.cbSize = 22;
        f.wValidBitsPerSample = 32; f.dwChannelMask = mask_; f.SubFormat = MFAudioFormat_Float;
        auto fn_ce = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))TT_BUILTIN_CACHED("kernel32", "CreateEventW");
        fn_set_ev_ = (BOOL (WINAPI *)(HANDLE))TT_BUILTIN_CACHED("kernel32", "SetEvent");
        fn_wait_ev_ = (DWORD (WINAPI *)(HANDLE, DWORD))TT_BUILTIN_CACHED("kernel32", "WaitForSingleObject");
        fn_close_ev_ = (BOOL (WINAPI *)(HANDLE))TT_BUILTIN_CACHED("kernel32", "CloseHandle");
        if (fn_ce && fn_set_ev_ && fn_wait_ev_ && fn_close_ev_)
            wasapi_ev_ = fn_ce(nullptr, FALSE, FALSE, nullptr);
        tt::AudioSpec &spec = keep_.spec;
        spec.flags = 0x80000000u /* AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM */
                   | (wasapi_ev_ ? 0x00040000u /* AUDCLNT_STREAMFLAGS_EVENTCALLBACK */ : 0u);
        spec.dur = 10000000;   /* 1 s */
        spec.fmt = f;
        spec.event = wasapi_ev_;
        spec.rests = true;
        HRESULT shr = E_FAIL;
        if (attrs) shr = with_sg(MF_AUDIO_RENDERER_ATTRIBUTE_SESSION_ID, [&](const GUID &g) { tt::AppCall app; return attrs->GetGUID(g, &spec.session); });
        if (shr < 0) spec.session = GUID{};
        hr = client_->Initialize(0 /* shared */, spec.flags, spec.dur, 0, &f.Format, &spec.session);
        if (hr < 0 && wasapi_ev_) {
            fn_close_ev_(wasapi_ev_);
            wasapi_ev_ = nullptr;
            spec.event = nullptr;
            spec.flags &= ~0x00040000u;
            hr = client_->Initialize(0 /* shared */, spec.flags, spec.dur, 0, &f.Format, &spec.session);
        }
        if (hr >= 0 && wasapi_ev_) hr = client_->SetEventHandle(wasapi_ev_);
        if (hr >= 0) tt_audio_client_rests(client_);
        if (hr >= 0) hr = client_->GetBufferSize(&bufsize_);
        if (hr >= 0) hr = with_sg(IID_IAudioRenderClient_mf, [&](const GUID &g) { return client_->GetService(g, (void **)&render_); });
        if (hr < 0) { tt_log("mf: the audio renderer cannot open its WASAPI stream (0x%08x)\n", (unsigned)hr); return MF_E_NO_AUDIO_PLAYBACK_DEVICE; }
        tt_wasapi::ISimpleAudioVolume *sv = nullptr;
        tt_wasapi::IAudioSessionControl *sc = nullptr;
        (void)with_sg(tt_wasapi::IID_ISimpleAudioVolume, [&](const GUID &g) { return client_->GetService(g, (void **)&sv); });
        (void)with_sg(tt_wasapi::IID_IAudioSessionControl, [&](const GUID &g) { return client_->GetService(g, (void **)&sc); });
        tt::ComBox<tt_wasapi::ISimpleAudioVolume>::adopt(sv, vol_);
        tt::ComBox<tt_wasapi::IAudioSessionControl>::adopt(sc, sess_ctl_);
        IAudioClock_ *drop_clk = nullptr;
        bind_aud_clock_locked(&drop_clk);
        if (drop_clk) drop_clk->Release();
        return S_OK;
    }
    bool supports(IMFMediaType_ *t) override
    {
        GUID major, sub; UINT rate = 0, ch = 0, bits = 0, ba = 0, avg = 0;
        if (with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &major); }) < 0 || !guid_eq(major, MFMediaType_Audio)) return false;
        if (with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &sub); }) < 0) return false;
        if (with_sg(MF_MT_AUDIO_SAMPLES_PER_SECOND, [&](const GUID &g) { tt::AppCall app; return t->GetUINT32(g, &rate); }) < 0) return false;
        if (with_sg(MF_MT_AUDIO_NUM_CHANNELS, [&](const GUID &g) { tt::AppCall app; return t->GetUINT32(g, &ch); }) < 0) return false;
        if (with_sg(MF_MT_AUDIO_BITS_PER_SAMPLE, [&](const GUID &g) { tt::AppCall app; return t->GetUINT32(g, &bits); }) < 0) return false;
        if (with_sg(MF_MT_AUDIO_BLOCK_ALIGNMENT, [&](const GUID &g) { tt::AppCall app; return t->GetUINT32(g, &ba); }) < 0) return false;
        if (with_sg(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, [&](const GUID &g) { tt::AppCall app; return t->GetUINT32(g, &avg); }) < 0) return false;
        if (rate != rate_ || ch != channels_) return false;
        if (!((guid_eq(sub, MFAudioFormat_Float) && bits == 32) || (guid_eq(sub, MFAudioFormat_PCM) && bits == 16))) return false;
        return ba == ch * (bits / 8) && avg == rate * ba;
    }
    DWORD type_count() override { return 1; }
    IMFMediaType_ *type_at_ref(DWORD i) override
    {
        if (i) return nullptr;
        tt::SysvScopedLock l(lock_);
        if (!cached_type_) {
            IMFMediaType_ *t = nullptr;
            if (tt_mf_create_media_type(&t) >= 0 && t) {
                type_at(0, t);
                tt::ComBox<IMFMediaType_>::adopt(t, cached_type_);
            }
        }
        return cached_type_ ? (cached_type_.get()->AddRef(), cached_type_.get()) : nullptr;
    }
    bool rate_support() override { return true; }
    void type_at(DWORD, IMFMediaType_ *t) override
    {
        t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
        t->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_Float);
        t->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, channels_);
        t->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, rate_);
        t->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
        t->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, 4 * channels_);
        t->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 4 * channels_ * rate_);
        t->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, mask_);
        t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    }
    void set_type(IMFMediaType_ *t) override
    {
        GUID sub = {};
        (void)with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &sub); });
        tt::SysvScopedLock l(lock_);
        in_float_ = guid_eq(sub, MFAudioFormat_Float);
        in_bits_ = in_float_ ? 32 : 16;
    }
    size_t target() override { return 16; }
    Due due(IMFSample_ *s, LONGLONG now, DWORD *wait) override
    {
        LONGLONG t = 0, d = 0;
        DWORD len = 0;
        { tt::AppCall app; s->GetSampleTime(&t); s->GetSampleDuration(&d); s->GetTotalLength(&len); }
        tt::SysvScopedLock l(lock_);
        if (shut_down_ || !client_) return DROP;
        if (clock_rate_ == 0.0f || !(clock_rate_ == clock_rate_)) { *wait = 0xFFFFFFFFu; return WAIT; }
        if (clock_rate_ != 1.0f) {   /* other rates play muted */
            if (t <= now) return DROP;
            *wait = wait_ms_100ns(t - now, clock_rate_);
            return WAIT;
        }
        /* no audio up to t (a gap, or a device that took nothing): silence, and the clock goes on */
        extend_locked(t);
        UINT32 pad = 0;
        lost_ = client_->GetCurrentPadding(&pad) == tt::AUDIO_DEVICE_LOST;
        if (lost_) pad = left_locked(now);   /* what it had would play until then: the next sample comes in time */
        LONGLONG lead = (LONGLONG)pad * 10000000 / rate_;   /* what is queued plays before this sample */
        LONGLONG queued = playing_ && !lost_ && end_ > now ? std::max(lead, end_ - now) : lead;
        if (t + d < now - 2000000) return DROP;              /* 200 ms late (after a seek) */
        UINT frames = len / (in_bits_ / 8 * channels_);
        /* a sample bigger than the whole buffer is written in pieces (render): it waits only for an empty buffer */
        if (t > now + queued + 200000 || (frames > bufsize_ ? pad > 0 : pad + frames > bufsize_)) {
            LONGLONG need_100ns = 0;
            /* now + queued stays constant while queued drains, so the sample becomes due at now == t - 200000 */
            if (t > now + queued + 200000) need_100ns = t - now - 200000;
            UINT32 excess = frames > bufsize_ ? pad : (pad + frames > bufsize_ ? pad + frames - bufsize_ : 0u);
            if (excess && rate_) {
                LONGLONG buf_100ns = (LONGLONG)excess * 10000000LL / rate_;
                if (buf_100ns > need_100ns) need_100ns = buf_100ns;
            }
            *wait = wait_ms_100ns(need_100ns, 1.0f);
            return WAIT;
        }
        render_gen_ = gen_;
        silence_ = t > end_ + 10000 && t > now + queued ? t - now - queued : 0;
        return RENDER;
    }
    /* frames written and not yet due at that time */
    UINT32 left_locked(LONGLONG now) const
    {
        return end_ > now ? (UINT32)std::min<LONGLONG>((end_ - now) * rate_ / 10000000, bufsize_) : 0;
    }
    /* The device went away, or it may be back (no lock held; bug: silence to the end, and nobody was told). On the default
     * device the sound goes on where the default is now. The chosen device: "MEAudioSessionDeviceRemoved: raised by the audio
     * renderer when the audio device is removed. The audio renderer is now invalid" (learn.microsoft.com): it stays silent, and
     * its clock, which the video goes by, runs on. */
    void renew()
    {
        IAudioClient_ *c = nullptr;
        void *r = nullptr;
        IAudioClock_ *old_clk = nullptr;
        tt::ComBox<tt_wasapi::ISimpleAudioVolume> old_sv;
        tt::ComBox<tt_wasapi::IAudioSessionControl> old_sc;
        tt_wasapi::ISimpleAudioVolume *drop_nv = nullptr;
        tt_wasapi::IAudioSessionControl *drop_nc = nullptr;
        bool lost;
        {
            tt::SysvScopedLock l(lock_);
            lost = lost_;
            if (shut_down_ || !client_ || !(lost || keep_.active())) return;
            LONGLONG mono = mono_100ns();
            LONGLONG cur = compute_time_locked(mono);
            if (!keep_.renew(lost, playing_, left_locked(cur), bufsize_, &c, &r, !keep_.spec.dev)) return;
            lost_ = false;
            std::swap(c, client_);
            void *old = render_;
            render_ = (IAudioRenderClient_ *)r;
            r = old;
            client_->GetBufferSize(&bufsize_);
            bind_aud_clock_locked(&old_clk);
            if (!lost) {
                tt_wasapi::ISimpleAudioVolume *nv = nullptr;
                tt_wasapi::IAudioSessionControl *nc = nullptr;
                (void)with_sg(tt_wasapi::IID_ISimpleAudioVolume, [&](const GUID &g) { return client_->GetService(g, (void **)&nv); });
                (void)with_sg(tt_wasapi::IID_IAudioSessionControl, [&](const GUID &g) { return client_->GetService(g, (void **)&nc); });
                if (nv) {
                    if (auto *vb = new (std::nothrow) tt::ComBoxNode<tt_wasapi::ISimpleAudioVolume>(nv)) {
                        old_sv.swap(vol_);
                        vol_ = tt::ComBox<tt_wasapi::ISimpleAudioVolume>(vb);
                    } else drop_nv = nv;
                }
                if (nc) {
                    if (auto *cb = new (std::nothrow) tt::ComBoxNode<tt_wasapi::IAudioSessionControl>(nc)) {
                        old_sc.swap(sess_ctl_);
                        sess_ctl_ = tt::ComBox<tt_wasapi::IAudioSessionControl>(cb);
                    } else drop_nc = nc;
                }
            }
            aud_idle_ = false;
            if (aud_clk_) {
                UINT32 pad = 0;
                client_->GetCurrentPadding(&pad);
                aud_written_ = pad;
                aud_origin_ = cur;
            } else {
                aud_written_ = 0;
                ts_start_off_ = cur;
                ts_start_mono_ = mono;
            }
        }
        if (drop_nc) drop_nc->Release();
        if (drop_nv) drop_nv->Release();
        old_sc.reset();
        old_sv.reset();
        if (old_clk) old_clk->Release();
        keep_.drop(c, r, 0);
        if (!lost) return;
        tt_log("mf: the audio device went away%s\n", keep_.spec.dev ? "" : "; opening it again");
        if (keep_.spec.dev) sink->device_removed();
    }
    void render(IMFSample_ *s) override
    {
        if (!tt_probe_com_iface(s, 42, true)) return;
        tt::CallRefs refs;
        IMFMediaBuffer_ *b = nullptr;
        HRESULT bhr;
        { tt::AppCall app; bhr = s->ConvertToContiguousBuffer(&b); }
        if (bhr < 0 || !b) return;
        refs.hold(b, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
        if (!tt_probe_com_iface(b, 5, true)) return;
        BYTE *p = nullptr; DWORD len = 0;
        { tt::AppCall app; bhr = b->Lock(&p, nullptr, &len); }
        if (bhr < 0) return;
        refs.hold(b, [](void *o) { if (!o) return; if (tt_probe_com_iface(o, 5, true)) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(o)->Unlock(); } });
        LONGLONG t = 0;
        { tt::AppCall app; s->GetSampleTime(&t); }
        if (len && (!p || !tt_mem_readable(p, len))) return;
        /* in pieces of the buffer's free room: a sample longer than the buffer (over a second) never fits at once;
         * lock_ is dropped while the queued audio plays so the clock calls are not held up. A pause is waited out; a
         * stop or a new start drops the rest, Shutdown ends the loop through abort(), a device error at once */
        UINT done = 0, frames = 0, bpf = 0;
        alignas(16) uint8_t raw_sbo[4096];
        tt::TryBuf raw_dyn;
        for (;;) {
            renew();
            UINT stage_frames = 0;
            {
                tt::SysvScopedLock l(lock_);
                if (shut_down_ || !client_ || !render_ || !p || gen_ != render_gen_ || tt_process_only_exiter() || tt_audio_exiting()) break;
                if (ts_state_ == MFCLOCK_STATE_PAUSED) {
                    tt_cond_wait_look(&cond_, &lock_);
                    continue;
                }
                if (!bpf) { bpf = (in_bits_ / 8) * channels_; frames = bpf ? len / bpf : 0; }
                else if (bpf != (in_bits_ / 8) * channels_) break;
                if (done < frames) {
                    UINT cap_f = bufsize_ ? std::min<UINT>(bufsize_, 4096u) : 1024u;
                    stage_frames = std::min<UINT>(frames - done, cap_f);
                }
            }
            const uint8_t *staged = nullptr;
            if (stage_frames > 0) {
                size_t stage_bytes = (size_t)stage_frames * bpf;
                uint8_t *dst_raw = raw_sbo;
                if (stage_bytes > sizeof(raw_sbo)) {
                    if (raw_dyn.size() < stage_bytes && !raw_dyn.resize(stage_bytes)) break;
                    dst_raw = raw_dyn.bytes();
                }
                if (!tt_probe_peek_copy(dst_raw, p + (size_t)done * bpf, stage_bytes)) break;
                staged = dst_raw;
            }
            int64_t wait_ns = 0;
            bool stop = false, paused = false, use_event_wait = false;
            IAudioClient_ *start_cl = nullptr;
            unsigned start_gen = 0;
            tt::UnwindUndo start_undo((void *)nullptr, [](void *arg) {
                if (!arg) return;
                auto *self = static_cast<AudioRenderer *>(arg);
                tt::PlainLock pl(self->lock_);
                self->start_in_flight_ = false;
                pthread_cond_broadcast(&self->cond_);
            }, /*at_end=*/true);
            {
                tt::SysvScopedLock l(lock_);
                if (shut_down_ || !client_ || !render_ || !p || gen_ != render_gen_) { stop = true; }
                else if (ts_state_ == MFCLOCK_STATE_PAUSED) { paused = true; }
                else {
                    if (bpf != (in_bits_ / 8) * channels_) { stop = true; }
                    if (!stop) {
                        UINT32 pad = 0;
                        HRESULT hr = client_->GetCurrentPadding(&pad);
                        if (hr == tt::AUDIO_DEVICE_LOST && !lost_) { lost_ = true; paused = true; }
                        else if (hr < 0) { stop = true; }
                        else {
                            BYTE *dst = nullptr;
                            UINT quiet = std::min((UINT)(silence_ * rate_ / 10000000), bufsize_ > pad ? bufsize_ - pad : 0u);
                            silence_ = 0;
                            if (quiet && render_->GetBuffer(quiet, &dst) >= 0) { render_->ReleaseBuffer(quiet, 2 /* AUDCLNT_BUFFERFLAGS_SILENT */); pad += quiet; aud_written_ += quiet; }
                            UINT n = std::min(stage_frames, bufsize_ > pad ? bufsize_ - pad : 0u);
                            if (n && render_->GetBuffer(n, &dst) < 0) { stop = true; }
                            else {
                                if (n) {
                                    float *o = (float *)dst;
                                    float vol_sbo[32];
                                    bool use_sbo = (channels_ <= 32u);
                                    bool unity = true;
                                    if (use_sbo) {
                                        for (UINT c = 0; c < channels_; c++) {
                                            float v = chan_vol_locked(c);
                                            vol_sbo[c] = v;
                                            if (v != 1.0f) unity = false;
                                        }
                                    }
                                    if (in_float_) {
                                        if (use_sbo && unity) {
                                            memcpy(o, staged, (size_t)n * channels_ * sizeof(float));
                                        } else {
                                            const float *srcf = (const float *)staged;
                                            for (UINT i = 0; i < n; i++) {
                                                size_t base = (size_t)i * channels_;
                                                for (UINT c = 0; c < channels_; c++)
                                                    o[base + c] = srcf[base + c] * (use_sbo ? vol_sbo[c] : chan_vol_locked(c));
                                            }
                                        }
                                    } else {
                                        const int16_t *srcs = (const int16_t *)staged;
                                        if (use_sbo) {
                                            for (UINT c = 0; c < channels_; c++) vol_sbo[c] *= (1.0f / 32768.0f);
                                            for (UINT i = 0; i < n; i++) {
                                                size_t base = (size_t)i * channels_;
                                                for (UINT c = 0; c < channels_; c++)
                                                    o[base + c] = (float)srcs[base + c] * vol_sbo[c];
                                            }
                                        } else {
                                            for (UINT i = 0; i < n; i++) {
                                                size_t base = (size_t)i * channels_;
                                                for (UINT c = 0; c < channels_; c++)
                                                    o[base + c] = (float)srcs[base + c] * (chan_vol_locked(c) * (1.0f / 32768.0f));
                                            }
                                        }
                                    }
                                    render_->ReleaseBuffer(n, 0);
                                    aud_written_ += n;
                                    if (!playing_) {
                                        start_cl = client_;
                                        playing_ = true;
                                        start_in_flight_ = true;
                                        start_gen = gen_;
                                        start_undo.held(this);
                                    }
                                    done += n;
                                    end_ = t + (LONGLONG)done * 10000000 / rate_;
                                    aud_origin_ = end_ - ticks_to_100ns(aud_written_, rate_);
                                    aud_idle_ = false;
                                    extend_locked(end_);
                                }
                                if (!stop && done >= frames) { stop = true; }
                                else if (!stop) {
                                    UINT want = std::min(frames - done, std::max<UINT>(bufsize_ / 4, 1u));
                                    wait_ns = rate_ ? (int64_t)want * 1000000000LL / rate_ : 20000000LL;
                                    if (keep_.active() && wait_ns > 200000000LL) wait_ns = 200000000LL;
                                    if (wait_ns < 5000000LL) wait_ns = 5000000LL;
                                    use_event_wait = (wasapi_ev_ != nullptr && fn_wait_ev_ != nullptr && !keep_.active() && playing_);
                                }
                            }
                        }
                    }
                }
            }
            if (start_cl) {
                HRESULT shr = start_cl->Start();
                bool need_stop = false;
                {
                    tt::SysvScopedLock l(lock_);
                    if (shr < 0) {
                        if (gen_ == start_gen && client_ == start_cl) playing_ = false;
                    } else if (shut_down_ || client_ != start_cl || !playing_ || ts_state_ != MFCLOCK_STATE_RUNNING) {
                        need_stop = true;
                    }
                }
                if (need_stop) start_cl->Stop();
                {
                    tt::SysvScopedLock l(lock_);
                    start_in_flight_ = false;
                    pthread_cond_broadcast(&cond_);
                    start_undo.end();
                }
            }
            if (stop) break;
            if (paused) continue;
            if (wait_ns > 0) {
                if (use_event_wait) {
                    DWORD ms = (DWORD)(wait_ns / 1000000LL);
                    if (ms < 10u) ms = 10u;
                    if (ms > 200u) ms = 200u;
                    bool abort_now = false;
                    {
                        tt::SysvScopedLock l(lock_);
                        abort_now = shut_down_ || gen_ != render_gen_ || ts_state_ == MFCLOCK_STATE_PAUSED || tt_process_only_exiter();
                    }
                    if (!abort_now) fn_wait_ev_(wasapi_ev_, ms);
                } else {
                    tt::SysvScopedLock l(lock_);
                    if (shut_down_ || gen_ != render_gen_ || tt_process_only_exiter()) break;
                    if (ts_state_ == MFCLOCK_STATE_PAUSED) continue;
                    struct timespec ts;
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + wait_ns;
                    tt_cond_wait_look(&cond_, &lock_, deadline_ns);
                }
            }
        }
    }
    bool marker_ready(LONGLONG now, DWORD *wait_ms) override
    {
        tt::SysvScopedLock l(lock_);
        if (shut_down_ || !client_) return true;
        UINT32 pad = 0;
        HRESULT hr = client_->GetCurrentPadding(&pad);
        if ((hr == S_OK && !pad) || now >= end_) return true;
        LONGLONG rem_100ns = end_ - now;
        if (hr == S_OK && playing_ && rate_) {
            LONGLONG pad_100ns = (LONGLONG)pad * 10000000LL / rate_;
            if (pad_100ns < rem_100ns) rem_100ns = pad_100ns;
        }
        *wait_ms = wait_ms_100ns(rem_100ns, clock_rate_);
        return false;
    }
    void on_eos_marker() override
    {
        tt::SysvScopedLock l(lock_);
        LONGLONG mono = mono_100ns();
        ts_start_off_ = compute_time_locked(mono);
        ts_start_mono_ = mono;
        aud_idle_ = false;
        eos_seen_ = true;
    }
    DWORD audio_clock_state() override
    {
        tt::SysvScopedLock l(lock_);
        return ts_state_;
    }
    void WINAPI audio_clock_time(LONGLONG *clock, LONGLONG *sys) override
    {
        LONGLONG now, qpc;   /* the program's memory is written without the lock */
        {
            tt::SysvScopedLock l(lock_);
            tt_clock_sample s = tt_clock_sample_now();   /* under the lock: never older than the base */
            qpc = (LONGLONG)s.qpc;
            now = compute_time_locked((LONGLONG)(s.qpc - s.bias_100ns));
        }
        *sys = qpc;
        *clock = now;
    }
    void clock_start(LONGLONG, LONGLONG offset) override
    {
        tt::SysvScopedLock l(lock_);
        const bool is_resume = (offset == (LONGLONG)0x7fffffffffffffffLL);
        if (!shut_down_ && client_) {
            if (!is_resume) {
                if (playing_) { client_->Stop(); playing_ = false; }
                client_->Reset();
            } else if (!playing_) {
                if (client_->Start() >= 0) playing_ = true;
            }
        }
        LONGLONG mono = mono_100ns();
        ts_start_mono_ = mono;
        ts_start_off_ = is_resume ? ts_paused_ : offset;
        ts_state_ = MFCLOCK_STATE_RUNNING;
        eos_seen_ = false;
        aud_idle_ = false;
        last_clock_ = ts_start_off_;
        if (is_resume) {
            rendered_end_ = std::max(rendered_end_, ts_start_off_);
        } else {
            aud_written_ = 0;
            aud_origin_ = ts_start_off_;
            end_ = rendered_end_ = ts_start_off_;
        }
        gen_++;
        wake_waiters_locked();
    }
    void clock_stop() override
    {
        tt::SysvScopedLock l(lock_);
        if (!shut_down_ && client_) {
            if (playing_) client_->Stop();
            playing_ = false;
            client_->Reset();
        }
        ts_state_ = MFCLOCK_STATE_STOPPED;
        ts_paused_ = 0;
        ts_start_off_ = 0;
        eos_seen_ = false;
        aud_written_ = 0;
        aud_origin_ = 0;
        last_clock_ = 0;
        aud_idle_ = false;
        end_ = 0;
        rendered_end_ = 0;
        gen_++;
        wake_waiters_locked();
    }
    void clock_pause() override
    {
        tt::SysvScopedLock l(lock_);
        ts_paused_ = compute_time_locked(mono_100ns());
        ts_state_ = MFCLOCK_STATE_PAUSED;
        if (!shut_down_ && playing_ && client_) client_->Stop();
        playing_ = false;
        wake_waiters_locked();
    }
    void clock_restart() override
    {
        tt::SysvScopedLock l(lock_);
        ts_start_mono_ = mono_100ns();
        ts_start_off_ = ts_paused_;
        last_clock_ = ts_start_off_;
        aud_idle_ = false;
        rendered_end_ = std::max(rendered_end_, ts_start_off_);   /* another rate runs past the audio */
        ts_state_ = MFCLOCK_STATE_RUNNING;
        wake_waiters_locked();
        if (!shut_down_ && client_ && !playing_) {
            if (client_->Start() >= 0) playing_ = true;
        }
    }
    void clock_rate(float r) override
    {
        tt::SysvScopedLock l(lock_);
        LONGLONG mono = mono_100ns();
        if (ts_state_ == MFCLOCK_STATE_RUNNING) {
            ts_start_off_ = compute_time_locked(mono);
            ts_start_mono_ = mono;
            last_clock_ = ts_start_off_;
            rendered_end_ = std::max(rendered_end_, ts_start_off_);   /* another rate runs past the audio */
        }
        if (r != 1.0f && clock_rate_ == 1.0f && !shut_down_ && client_) {
            if (playing_) { client_->Stop(); playing_ = false; }
            client_->Reset();
            aud_written_ = 0;
            gen_++;
        }
        aud_idle_ = false;
        clock_rate_ = r;
        wake_waiters_locked();
    }
    bool time_source() override { return true; }
    void abort() override { tt::SysvScopedLock l(lock_); shut_down_ = true; wake_waiters_locked(); }
    void shutdown() override
    {
        tt::SysvScopedLock l(lock_);
        shut_down_ = true;
        if (playing_ && client_) client_->Stop();
        playing_ = false;
        wake_waiters_locked();
    }
    HRESULT service(const GUID &service, const GUID &iid, void **out) override;
};

class AudioVolume final : public tt::Com<AudioVolume, IMFSimpleAudioVolume_> {
    tt::ComBox<tt_wasapi::ISimpleAudioVolume> get_vol() const
    {
        tt::ScopedLock l(r->lock_);
        if (r->shut_down_) return {};
        return r->vol_;
    }
public:
    Sink *sink; AudioRenderer *r;
    AudioVolume(Sink *s, AudioRenderer *a) : sink(s), r(a) { s->AddRef(); }
    ~AudioVolume() { sink->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFSimpleAudioVolume }); }
    HRESULT WINAPI SetMasterVolume(float v) override
    {
        if (!(v >= 0.0f && v <= 1.0f)) return E_INVALIDARG;
        tt::ComBox<tt_wasapi::ISimpleAudioVolume> sv = get_vol();
        if (!sv) return MF_E_SHUTDOWN;
        return sv.get()->SetMasterVolume(v, nullptr);
    }
    HRESULT WINAPI TT_NOSP GetMasterVolume(float *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER;
        tt::ComBox<tt_wasapi::ISimpleAudioVolume> sv = get_vol();
        if (!sv) return MF_E_SHUTDOWN;
        float val = 1.0f;
        HRESULT hr = sv.get()->GetMasterVolume(&val);
        if (hr >= 0 && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), __builtin_bit_cast(uint32_t, val))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI SetMute(BOOL m) override
    {
        tt::ComBox<tt_wasapi::ISimpleAudioVolume> sv = get_vol();
        if (!sv) return MF_E_SHUTDOWN;
        return sv.get()->SetMute(m ? TRUE : FALSE, nullptr);
    }
    HRESULT WINAPI TT_NOSP GetMute(BOOL *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return E_POINTER;
        tt::ComBox<tt_wasapi::ISimpleAudioVolume> sv = get_vol();
        if (!sv) return MF_E_SHUTDOWN;
        BOOL val = FALSE;
        HRESULT hr = sv.get()->GetMute(&val);
        if (hr >= 0 && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(m), (uint32_t)val)) return E_POINTER;
        return hr;
    }
};
class SarAudioPolicy final : public tt::Com<SarAudioPolicy, tt_mf_ifaces::IMFAudioPolicy_> {
    tt::ComBox<tt_wasapi::IAudioSessionControl> get_ctl() const
    {
        tt::SysvScopedLock l(r->lock_);
        if (r->shut_down_) return {};
        return r->sess_ctl_;
    }
public:
    Sink *sink; AudioRenderer *r;
    SarAudioPolicy(Sink *s, AudioRenderer *a) : sink(s), r(a) { s->AddRef(); }
    ~SarAudioPolicy() { sink->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_mf_ifaces::IID_IMFAudioPolicy }); }
    HRESULT WINAPI SetGroupingParam(const GUID &param) override
    {
        const GUID *gp = tt_refiid_ptr(param);
        GUID g{};
        if (!gp || !tt_peek_copy(&g, gp, sizeof g)) return E_POINTER;
        tt::ComBox<tt_wasapi::IAudioSessionControl> ctl = get_ctl();
        if (!ctl) return MF_E_SHUTDOWN;
        return ctl.get()->SetGroupingParam(&g, nullptr);
    }
    HRESULT WINAPI GetGroupingParam(GUID *param) override
    {
        if (!param || !tt_mem_writable(param, sizeof *param)) return E_POINTER;
        tt::ComBox<tt_wasapi::IAudioSessionControl> ctl = get_ctl();
        if (!ctl) return MF_E_SHUTDOWN;
        GUID g{};
        HRESULT hr = ctl.get()->GetGroupingParam(&g);
        if (hr >= 0 && !tt_poke_copy(param, &g, sizeof g)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI SetDisplayName(const WCHAR *name) override
    {
        if (!name) return E_POINTER;
        std::u16string s;
        if (!tt_read_guest_wstr(name, s, SIZE_MAX)) return E_POINTER;
        tt::ComBox<tt_wasapi::IAudioSessionControl> ctl = get_ctl();
        if (!ctl) return MF_E_SHUTDOWN;
        return ctl.get()->SetDisplayName((const WCHAR *)s.c_str(), nullptr);
    }
    HRESULT WINAPI GetDisplayName(WCHAR **name) override
    {
        if (!tt::com_clear(name)) return E_POINTER;
        tt::ComBox<tt_wasapi::IAudioSessionControl> ctl = get_ctl();
        if (!ctl) return MF_E_SHUTDOWN;
        WCHAR *val = nullptr;
        HRESULT hr = ctl.get()->GetDisplayName(&val);
        if (hr >= 0 && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(name), val)) {
            tt_CoTaskMemFree(val);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI SetIconPath(const WCHAR *path) override
    {
        if (!path) return E_POINTER;
        std::u16string s;
        if (!tt_read_guest_wstr(path, s, SIZE_MAX)) return E_POINTER;
        tt::ComBox<tt_wasapi::IAudioSessionControl> ctl = get_ctl();
        if (!ctl) return MF_E_SHUTDOWN;
        return ctl.get()->SetIconPath((const WCHAR *)s.c_str(), nullptr);
    }
    HRESULT WINAPI GetIconPath(WCHAR **path) override
    {
        if (!tt::com_clear(path)) return E_POINTER;
        tt::ComBox<tt_wasapi::IAudioSessionControl> ctl = get_ctl();
        if (!ctl) return MF_E_SHUTDOWN;
        WCHAR *val = nullptr;
        HRESULT hr = ctl.get()->GetIconPath(&val);
        if (hr >= 0 && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(path), val)) {
            tt_CoTaskMemFree(val);
            return E_POINTER;
        }
        return hr;
    }
};
class StreamVolume final : public tt::Com<StreamVolume, IMFAudioStreamVolume_> {
public:
    Sink *sink; AudioRenderer *r;
    StreamVolume(Sink *s, AudioRenderer *a) : sink(s), r(a) { s->AddRef(); }
    ~StreamVolume() { sink->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAudioStreamVolume }); }
    HRESULT WINAPI GetChannelCount(UINT *n) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), r->channels_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetChannelVolume(UINT i, float v) override
    {
        if (!(v >= 0.0f && v <= 1.0f)) return E_INVALIDARG;
        tt::SysvScopedLock l(r->lock_);
        if (i >= r->channels_) return E_INVALIDARG;
        if (!r->ensure_chan_locked(r->channels_)) return E_OUTOFMEMORY;
        r->chan_[i] = v;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetChannelVolume(UINT i, float *v) override
    {
        if (!v) return E_POINTER;
        float val;
        {
            tt::ScopedLock l(r->lock_);
            if (i >= r->channels_) return E_INVALIDARG;
            val = r->chan_vol_locked(i);
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), __builtin_bit_cast(uint32_t, val)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetAllVolumes(UINT n, const float *v) override
    {
        if (!v) return E_POINTER;
        if (n != r->channels_) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(float), &bytes)) return E_INVALIDARG;
        float sbo[32];
        tt::TryBuf dyn;
        float *tmp = sbo;
        if (n > 32) {
            if (!dyn.resize(bytes)) return E_OUTOFMEMORY;
            tmp = reinterpret_cast<float *>(dyn.data());
        }
        if (bytes && !tt_probe_peek_copy(tmp, v, bytes)) return E_POINTER;
        for (UINT i = 0; i < n; i++) {
            if (!(tmp[i] >= 0.0f && tmp[i] <= 1.0f)) return E_INVALIDARG;
        }
        tt::SysvScopedLock l(r->lock_);
        if (n != r->channels_) return E_INVALIDARG;
        if (!r->ensure_chan_locked(n)) return E_OUTOFMEMORY;
        for (UINT i = 0; i < n; i++) r->chan_[i] = tmp[i];
        return S_OK;
    }
    HRESULT WINAPI GetAllVolumes(UINT n, float *v) override
    {
        if (!v) return E_POINTER;
        if (n != r->channels_) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(float), &bytes)) return E_INVALIDARG;
        float sbo[32];
        tt::TryBuf dyn;
        float *tmp = sbo;
        if (n > 32) {
            if (!dyn.resize(bytes)) return E_OUTOFMEMORY;
            tmp = reinterpret_cast<float *>(dyn.data());
        }
        {
            tt::SysvScopedLock l(r->lock_);
            if (n != r->channels_) return E_INVALIDARG;
            for (UINT i = 0; i < n; i++) tmp[i] = r->chan_vol_locked(i);
        }
        return (!bytes || tt_probe_poke_copy(v, tmp, bytes)) ? S_OK : E_POINTER;
    }
};
HRESULT AudioRenderer::service(const GUID &service, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (service == MR_AUDIO_POLICY_SERVICE) {
        if (iid != tt_mf_ifaces::IID_IMFAudioPolicy) return E_NOINTERFACE;
        SarAudioPolicy *p = new (std::nothrow) SarAudioPolicy(sink, this);
        return tt::com_publish_owned(out, static_cast<tt_mf_ifaces::IMFAudioPolicy_ *>(p), p);
    }
    if (service == MR_POLICY_VOLUME_SERVICE) {
        if (iid != IID_IMFSimpleAudioVolume) return E_NOINTERFACE;
        AudioVolume *v = new (std::nothrow) AudioVolume(sink, this);
        return tt::com_publish_owned(out, static_cast<IMFSimpleAudioVolume_ *>(v), v);
    }
    if (service == MR_STREAM_VOLUME_SERVICE) {
        if (iid != IID_IMFAudioStreamVolume) return E_NOINTERFACE;
        StreamVolume *v = new (std::nothrow) StreamVolume(sink, this);
        return tt::com_publish_owned(out, static_cast<IMFAudioStreamVolume_ *>(v), v);
    }
    return MF_E_UNSUPPORTED_SERVICE;
}

HRESULT create_audio_renderer(IMFAttributes_ *attrs, IMFMediaSink_ **out)
{
    AudioRenderer *r = new (std::nothrow) AudioRenderer;
    if (!r) return E_OUTOFMEMORY;
    HRESULT hr = r->open(attrs);
    if (hr < 0) { delete r; return hr; }
    constexpr size_t sink_probe = sizeof(Sink) + (sizeof(Item) > 512u ? sizeof(Item) : 512u) + 32u * sizeof(void *);
    Sink *s = tt::try_alloc_probe(sink_probe) ? new (std::nothrow) Sink(r) : nullptr;
    if (!s) { delete r; return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFMediaSink_ *>(s), s);
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateAudioRenderer(IMFAttributes_ *attrs, IMFMediaSink_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    return create_audio_renderer(attrs, out);
}
static WINAPI HRESULT tt_MFCreateAudioRendererActivate(IMFActivate_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    SinkActivate *a = new (std::nothrow) SinkActivate(create_audio_renderer);
    return tt::com_publish_owned(out, static_cast<IMFActivate_ *>(a), a);
}

/* ================================================================== the video renderer */

namespace {
struct BITMAPINFO_ { BITMAPINFOHEADER_ h; DWORD colors[3]; };
struct Gdi {
    HDC (WINAPI *GetDC)(HWND);
    int (WINAPI *ReleaseDC)(HWND, HDC);
    BOOL (WINAPI *GetClientRect)(HWND, RECT *);
    int (WINAPI *StretchDIBits)(HDC, int, int, int, int, int, int, int, int, const void *, const BITMAPINFO_ *, UINT, DWORD);
    int (WINAPI *SetStretchBltMode)(HDC, int);
    BOOL (WINAPI *IsWindow)(HWND);
    BOOL (WINAPI *PatBlt)(HDC, int, int, int, int, DWORD);
    void load()
    {
        GetDC = (decltype(GetDC))TT_BUILTIN_CACHED("user32", "GetDC");
        ReleaseDC = (decltype(ReleaseDC))TT_BUILTIN_CACHED("user32", "ReleaseDC");
        GetClientRect = (decltype(GetClientRect))TT_BUILTIN_CACHED("user32", "GetClientRect");
        IsWindow = (decltype(IsWindow))TT_BUILTIN_CACHED("user32", "IsWindow");
        StretchDIBits = (decltype(StretchDIBits))TT_BUILTIN_CACHED("gdi32", "StretchDIBits");
        SetStretchBltMode = (decltype(SetStretchBltMode))TT_BUILTIN_CACHED("gdi32", "SetStretchBltMode");
        PatBlt = (decltype(PatBlt))TT_BUILTIN_CACHED("gdi32", "PatBlt");
    }
};

class VideoRenderer final : public Renderer {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    Gdi gdi_;
    HWND hwnd_ = nullptr;
    UINT w_ = 0, h_ = 0, par_n_ = 1, par_d_ = 1;
    tt::TryBuf frame_;   /* the last frame, top-down 32 bpp */
    LONGLONG frame_time_ = -1;
    MFVideoNormalizedRect_ src_ = { 0, 0, 1, 1 };
    RECT dst_ = {};
    bool dst_set_ = false;
    DWORD ar_mode_ = 1 /* MFVideoARMode_PreservePicture */, border_ = 0, prefs_ = 0;
    static bool valid_size(UINT w, UINT h)
    {
        return w > 0 && h > 0 && w <= 16384 && h <= 16384 && (uint64_t)w * h * 4 <= 0xFFFFFFF0u;
    }
    explicit VideoRenderer(HWND hwnd) : hwnd_(hwnd) { gdi_.load(); }
    bool supports(IMFMediaType_ *t) override
    {
        GUID major, sub; ULONGLONG fs = 0;
        if (with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &major); }) < 0 || !guid_eq(major, MFMediaType_Video)) return false;
        if (with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &sub); }) < 0 || !(guid_eq(sub, MFVideoFormat_RGB32) || guid_eq(sub, MFVideoFormat_ARGB32))) return false;
        return with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return t->GetUINT64(g, &fs); }) >= 0 && valid_size((UINT)(fs >> 32), (UINT)fs);
    }
    DWORD type_count() override { return 2; }
    void type_at(DWORD i, IMFMediaType_ *t) override
    {
        t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        t->SetGUID(MF_MT_SUBTYPE, i ? MFVideoFormat_ARGB32 : MFVideoFormat_RGB32);
    }
    void set_type(IMFMediaType_ *t) override
    {
        ULONGLONG fs = 0, par = 0;
        bool has_par = false;
        (void)with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return t->GetUINT64(g, &fs); });
        has_par = with_sg(MF_MT_PIXEL_ASPECT_RATIO, [&](const GUID &g) { tt::AppCall app; return t->GetUINT64(g, &par); }) >= 0 && (UINT)par && (par >> 32);
        UINT w = (UINT)(fs >> 32), h = (UINT)fs;
        tt::SysvScopedLock l(lock_);
        if (!valid_size(w, h)) { w = 0; h = 0; }
        w_ = w; h_ = h;
        frame_.drop_front(frame_.size());
        frame_time_ = -1;
        if (has_par) { par_n_ = (UINT)(par >> 32); par_d_ = (UINT)par; }
    }
    size_t target() override { return 3; }
    Due due(IMFSample_ *s, LONGLONG now, DWORD *wait) override
    {
        LONGLONG t = 0, d = 0;
        { tt::AppCall app; s->GetSampleTime(&t); s->GetSampleDuration(&d); }
        if (t > now) { *wait = wait_ms_100ns(t - now, sink->clock_rate_); return WAIT; }
        if (d <= 0) d = 333333;
        if (t + d < now - 500000 && frame_time_ >= 0) return DROP;   /* more than a frame and 50 ms late */
        return RENDER;
    }
    void render(IMFSample_ *s) override
    {
        if (!tt_probe_com_iface(s, 42, true)) return;
        tt::CallRefs refs;
        IMFMediaBuffer_ *b = nullptr;
        HRESULT bhr;
        { tt::AppCall app; bhr = s->ConvertToContiguousBuffer(&b); }
        if (bhr < 0 || !b) return;
        refs.hold(b, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
        if (!tt_probe_com_iface(b, 5, true)) return;
        BYTE *p = nullptr; DWORD len = 0;
        { tt::AppCall app; bhr = b->Lock(&p, nullptr, &len); }
        if (bhr < 0) return;
        refs.hold(b, [](void *o) { if (!o) return; if (tt_probe_com_iface(o, 5, true)) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(o)->Unlock(); } });
        LONGLONG t = -1;
        { tt::AppCall app; s->GetSampleTime(&t); }
        UINT w = 0, h = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (valid_size(w_, h_)) { w = w_; h = h_; }
        }
        if (w && h) {
            size_t need = (size_t)w * h * 4;
            if (p && len >= need && tt_mem_readable(p, need)) {
                tt::TryBuf tmp;
                if (tmp.append(p, need)) {
                    tt::SysvScopedLock l(lock_);
                    if (w_ == w && h_ == h) { frame_.swap(tmp); frame_time_ = t; }
                }
            }
        }
        refs.undo(b);
        refs.undo(b);
        paint();
    }
    void paint()
    {
        tt::SysvScopedLock l(lock_);
        if (!hwnd_ || !valid_size(w_, h_) || frame_.size() < (size_t)w_ * h_ * 4 || !gdi_.GetDC || (gdi_.IsWindow && !gdi_.IsWindow(hwnd_))) return;
        RECT rc = dst_;
        if (!dst_set_ || rc.right <= rc.left || rc.bottom <= rc.top) gdi_.GetClientRect(hwnd_, &rc);
        int dw = rc.right - rc.left, dh = rc.bottom - rc.top;
        if (dw <= 0 || dh <= 0) return;
        int sx = (int)(src_.left * w_), sy = (int)(src_.top * h_);
        int sw = (int)((src_.right - src_.left) * w_), sh = (int)((src_.bottom - src_.top) * h_);
        if (sw <= 0 || sh <= 0) return;
        int x = rc.left, y = rc.top, ww = dw, hh = dh;
        if (ar_mode_ & 1) {   /* letterbox to the picture's aspect */
            double pa = (double)sw * par_n_ / par_d_ / sh, da = (double)dw / dh;
            if (pa > da) { hh = (int)(dw / pa + 0.5); y += (dh - hh) / 2; }
            else { ww = (int)(dh * pa + 0.5); x += (dw - ww) / 2; }
        }
        HDC dc = gdi_.GetDC(hwnd_);
        if (!dc) return;
        if (gdi_.PatBlt && (ww != dw || hh != dh)) {   /* the borders */
            gdi_.PatBlt(dc, rc.left, rc.top, dw, y - rc.top, 0x00000042 /* BLACKNESS */);
            gdi_.PatBlt(dc, rc.left, y + hh, dw, rc.bottom - y - hh, 0x00000042);
            gdi_.PatBlt(dc, rc.left, y, x - rc.left, hh, 0x00000042);
            gdi_.PatBlt(dc, x + ww, y, rc.right - x - ww, hh, 0x00000042);
        }
        BITMAPINFO_ bi = {};
        bi.h.biSize = sizeof bi.h; bi.h.biWidth = (LONG)w_; bi.h.biHeight = -(LONG)h_; bi.h.biPlanes = 1; bi.h.biBitCount = 32;
        int old_mode = gdi_.SetStretchBltMode(dc, 3 /* COLORONCOLOR: the DC's own mode makes a smaller picture darker */);
        gdi_.StretchDIBits(dc, x, y, ww, hh, sx, sy, sw, sh, frame_.data(), &bi, 0 /* DIB_RGB_COLORS */, 0x00CC0020 /* SRCCOPY */);
        gdi_.SetStretchBltMode(dc, old_mode);
        gdi_.ReleaseDC(hwnd_, dc);
    }
    HRESULT service(const GUID &service, const GUID &iid, void **out) override;
};

class DisplayControl final : public tt::Com<DisplayControl, IMFVideoDisplayControl_> {
public:
    Sink *sink; VideoRenderer *r;
    DisplayControl(Sink *s, VideoRenderer *v) : sink(s), r(v) { s->AddRef(); }
    ~DisplayControl() { sink->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFVideoDisplayControl }); }
    HRESULT WINAPI TT_NOSP GetNativeVideoSize(SIZE *video, SIZE *ar) override
    {
        if (!video && !ar) return E_POINTER;
        if ((video && !tt_mem_writable(video, sizeof(*video))) || (ar && !tt_mem_writable(ar, sizeof(*ar)))) return E_POINTER;
        UINT w = 0, h = 0, pn = 1, pd = 1;
        { tt::ScopedLock l(r->lock_); w = r->w_; h = r->h_; pn = r->par_n_; pd = r->par_d_; }
        if (video) {
            SIZE vs{ (LONG)w, (LONG)h };
            if (!tt_probe_poke_copy(video, &vs, sizeof vs)) return E_POINTER;
        }
        if (ar) {
            SIZE as{ (LONG)(w * pn), (LONG)(h * pd) };
            if (!tt_probe_poke_copy(ar, &as, sizeof as)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetIdealVideoSize(SIZE *min, SIZE *max) override
    {
        if (!min && !max) return E_POINTER;
        if ((min && !tt_mem_writable(min, sizeof(*min))) || (max && !tt_mem_writable(max, sizeof(*max)))) return E_POINTER;
        UINT w = 0, h = 0;
        { tt::ScopedLock l(r->lock_); w = r->w_; h = r->h_; }
        if (min) {
            SIZE mn{ 1, 1 };
            if (!tt_probe_poke_copy(min, &mn, sizeof mn)) return E_POINTER;
        }
        if (max) {
            SIZE mx{ (LONG)w, (LONG)h };
            if (!tt_probe_poke_copy(max, &mx, sizeof mx)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetVideoPosition(const MFVideoNormalizedRect_ *src, const RECT *dst) override
    {
        if (!src && !dst) return E_POINTER;
        MFVideoNormalizedRect_ sl = {};
        RECT dl = {};
        if (src) {
            if (!tt_peek_copy(&sl, src, sizeof sl)) return E_POINTER;
            if (!(sl.left >= 0 && sl.top >= 0 && sl.right <= 1 && sl.bottom <= 1 && sl.left < sl.right && sl.top < sl.bottom)) return E_INVALIDARG;
        }
        if (dst) {
            if (!tt_peek_copy(&dl, dst, sizeof dl)) return E_POINTER;
            if (dl.left > dl.right || dl.top > dl.bottom) return E_INVALIDARG;
        }
        {
            tt::SysvScopedLock l(r->lock_);
            if (src) r->src_ = sl;
            if (dst) { r->dst_ = dl; r->dst_set_ = true; }
        }
        r->paint();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetVideoPosition(MFVideoNormalizedRect_ *src, RECT *dst) override
    {
        if (!src || !dst || !tt_mem_writable(src, sizeof(*src)) || !tt_mem_writable(dst, sizeof(*dst))) return E_POINTER;
        MFVideoNormalizedRect_ sl = {};
        RECT dl = {};
        { tt::ScopedLock l(r->lock_); sl = r->src_; dl = r->dst_; }
        if (!tt_poke_copy(src, &sl, sizeof sl) || !tt_poke_copy(dst, &dl, sizeof dl)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetAspectRatioMode(DWORD mode) override { if (mode & ~0xFu) return E_INVALIDARG; r->ar_mode_ = mode; return S_OK; }
    HRESULT WINAPI GetAspectRatioMode(DWORD *mode) override { return tt::com_poke_u32_ms((uint32_t *)mode, r->ar_mode_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetVideoWindow(HWND hwnd) override
    {
        if (r->gdi_.IsWindow && hwnd && !r->gdi_.IsWindow(hwnd)) return E_INVALIDARG;
        tt::ScopedLock l(r->lock_);
        r->hwnd_ = hwnd;
        return S_OK;
    }
    HRESULT WINAPI GetVideoWindow(HWND *hwnd) override { return tt::com_poke_ptr_ms(reinterpret_cast<void **>(hwnd), r->hwnd_) ? S_OK : E_POINTER; }
    HRESULT WINAPI RepaintVideo() override { r->paint(); return S_OK; }
    HRESULT WINAPI GetCurrentImage(BITMAPINFOHEADER_ *bih, BYTE **dib, DWORD *size, LONGLONG *time) override
    {
        if (!bih || !dib || !size) return E_POINTER;
        if (!tt_mem_writable(bih, sizeof *bih) || !tt_mem_writable(dib, sizeof *dib) || !tt_mem_writable(size, sizeof *size))
            return E_POINTER;
        if (time && !tt_mem_writable(time, sizeof *time)) return E_POINTER;
        if (!zero_out(dib) || !tt::com_poke_u32_ms((uint32_t *)size, 0u)) return E_POINTER;
        DWORD bih_sz = 0;
        if (!tt_peek_u32(&bih->biSize, &bih_sz)) return E_POINTER;
        if (bih_sz != sizeof *bih) return E_INVALIDARG;
        UINT w = 0, h = 0;
        DWORD img_size = 0;
        LONGLONG ft = -1;
        BYTE *buf = nullptr;
        for (;;) {
            DWORD need = 0;
            bool no_sample = false, copied = false;
            {
                tt::SysvScopedLock l(r->lock_);
                if (!VideoRenderer::valid_size(r->w_, r->h_) || r->frame_.size() < (size_t)r->w_ * r->h_ * 4) {
                    no_sample = true;
                } else {
                    need = r->w_ * r->h_ * 4;
                    if (buf && img_size == need) {
                        w = r->w_;
                        h = r->h_;
                        ft = r->frame_time_;
                        for (UINT y = 0; y < h; y++)   /* a bottom-up DIB */
                            memcpy(buf + (size_t)(h - 1 - y) * w * 4, r->frame_.data() + (size_t)y * w * 4, (size_t)w * 4);
                        copied = true;
                    }
                }
            }
            if (no_sample) {
                if (buf) tt_CoTaskMemFree(buf);
                return MF_E_NO_VIDEO_SAMPLE_AVAILABLE;
            }
            if (copied) break;
            if (buf) { tt_CoTaskMemFree(buf); buf = nullptr; }
            buf = (BYTE *)tt_CoTaskMemAlloc(need);
            if (!buf) return E_OUTOFMEMORY;
            img_size = need;
        }
        BITMAPINFOHEADER_ out_bih = {};
        out_bih.biSize = sizeof out_bih;
        out_bih.biWidth = (LONG)w;
        out_bih.biHeight = (LONG)h;
        out_bih.biPlanes = 1;
        out_bih.biBitCount = 32;
        out_bih.biSizeImage = img_size;
        if (!tt_poke_copy(bih, &out_bih, sizeof out_bih) ||
            !tt::com_poke_u32_ms((uint32_t *)size, img_size) ||
            (time && !tt_poke_copy(time, &ft, sizeof ft)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(dib), buf)) {
            (void)tt::com_poke_u32_ms((uint32_t *)size, 0u);
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetBorderColor(DWORD c) override { r->border_ = c; return S_OK; }
    HRESULT WINAPI GetBorderColor(DWORD *c) override { return tt::com_poke_u32_ms((uint32_t *)c, r->border_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetRenderingPrefs(DWORD f) override { if (f & ~0xFu) return E_INVALIDARG; r->prefs_ = f; return S_OK; }
    HRESULT WINAPI GetRenderingPrefs(DWORD *f) override { return tt::com_poke_u32_ms((uint32_t *)f, r->prefs_) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetFullscreen(BOOL) override { return E_NOTIMPL; }   /* deprecated; the EVR never supported it in MF */
    HRESULT WINAPI GetFullscreen(BOOL *f) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(f), 0u) ? E_NOTIMPL : E_POINTER; }
};
HRESULT VideoRenderer::service(const GUID &service, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (service != MR_VIDEO_RENDER_SERVICE) return MF_E_UNSUPPORTED_SERVICE;
    if (iid != IID_IMFVideoDisplayControl) return E_NOINTERFACE;
    DisplayControl *dc = new (std::nothrow) DisplayControl(sink, this);
    return tt::com_publish_owned(out, static_cast<IMFVideoDisplayControl_ *>(dc), dc);
}

HRESULT create_video_renderer(IMFAttributes_ *attrs, IMFMediaSink_ **out)
{
    ULONGLONG hwnd = 0;
    if (attrs) attrs->GetUINT64(MF_ACTIVATE_VIDEO_WINDOW, &hwnd);
    VideoRenderer *vr = new (std::nothrow) VideoRenderer((HWND)(ULONG_PTR)hwnd);
    if (!vr) return E_OUTOFMEMORY;
    constexpr size_t sink_probe = sizeof(Sink) + (sizeof(Item) > 512u ? sizeof(Item) : 512u) + 32u * sizeof(void *);
    Sink *s = tt::try_alloc_probe(sink_probe) ? new (std::nothrow) Sink(vr) : nullptr;
    if (!s) { delete vr; return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFMediaSink_ *>(s), s);
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateVideoRendererActivate(HWND hwnd, IMFActivate_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    SinkActivate *a = new (std::nothrow) SinkActivate(create_video_renderer);
    if (!a) return E_OUTOFMEMORY;
    a->SetUINT64(MF_ACTIVATE_VIDEO_WINDOW, (ULONGLONG)(ULONG_PTR)hwnd);
    return tt::com_publish_owned(out, static_cast<IMFActivate_ *>(a), a);
}
static WINAPI HRESULT tt_MFCreateVideoRenderer(const GUID *iid, void **out)
{
    tt_set_last_error(0);
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g;
    if (!iid || !tt_probe_read_guid(iid, &g)) return E_INVALIDARG;
    IMFMediaSink_ *s = nullptr;
    HRESULT hr = create_video_renderer(nullptr, &s);
    if (hr < 0 || !s) return hr < 0 ? hr : E_OUTOFMEMORY;
    hr = s->QueryInterface(g, out);
    s->Release();
    return hr;
}

/* ================================================================== archive media sinks (MPEG4 / FMPEG4 / 3GP / MP3 / AC3 / ADTS) */

namespace {
TT_GUID(MFAudioFormat_Dolby_AC3_s, 0xe06d802c, 0xdb46, 0x11cf, 0xb4, 0xd1, 0x00, 0x80, 0x5f, 0x6c, 0xbb, 0xea);
TT_GUID(MFAudioFormat_Dolby_DDPlus_s, 0xa7fb87af, 0x2d02, 0x42fb, 0xa4, 0xd4, 0x05, 0xcd, 0x93, 0x84, 0x3b, 0xdd);
TT_GUID(MFAudioFormat_ADTS_s, 0x00001600, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
TT_GUID(MFVideoFormat_H263_s, 0x33363248, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);

UINT archive_u32(IMFAttributes_ *a, const GUID &k, UINT def)
{
    if (!a) return def;
    UINT v = 0;
    HRESULT hr = with_sg(k, [&](const GUID &g) { tt::AppCall app; return a->GetUINT32(g, &v); });
    return hr >= 0 ? v : def;
}

bool archive_wave_params(IMFMediaType_ *t, WORD *out_tag, WORD *out_ch, DWORD *out_rate,
                         DWORD *out_avg_bps, WORD *out_block_align, WORD *out_bits)
{
    if (!t || !tt_probe_com_iface(t, 11, true)) return false;
    GUID major = {}, sub = {};
    HRESULT ghr = with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &major); });
    if (ghr < 0 || !guid_eq(major, MFMediaType_Audio)) return false;
    ghr = with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &sub); });
    if (ghr < 0) return false;
    WORD tag = 0;
    if (guid_eq(sub, MFAudioFormat_PCM)) tag = 1;           /* WAVE_FORMAT_PCM */
    else if (guid_eq(sub, MFAudioFormat_Float)) tag = 3;    /* WAVE_FORMAT_IEEE_FLOAT */
    else return false;
    UINT ch = 0, rate = 0, bits = 0;
    ghr = with_sg(MF_MT_AUDIO_NUM_CHANNELS, [&](const GUID &g) { tt::AppCall app; return t->GetUINT32(g, &ch); });
    if (ghr < 0 || !ch || ch > 64) return false;
    ghr = with_sg(MF_MT_AUDIO_SAMPLES_PER_SECOND, [&](const GUID &g) { tt::AppCall app; return t->GetUINT32(g, &rate); });
    if (ghr < 0 || !rate || rate > (UINT)INT_MAX) return false;
    ghr = with_sg(MF_MT_AUDIO_BITS_PER_SAMPLE, [&](const GUID &g) { tt::AppCall app; return t->GetUINT32(g, &bits); });
    if (ghr < 0) return false;
    if (tag == 1) {
        if (bits != 8 && bits != 16 && bits != 24 && bits != 32) return false;
    } else {
        if (bits != 32 && bits != 64) return false;
    }
    UINT min_ba = ch * (bits / 8);
    UINT ba = archive_u32(t, MF_MT_AUDIO_BLOCK_ALIGNMENT, 0);
    if (!ba) ba = min_ba;
    if (ba < min_ba || ba > 0xFFFFu) return false;
    UINT avg = archive_u32(t, MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 0);
    if (!avg) {
        uint64_t calc = (uint64_t)rate * (uint64_t)ba;
        if (calc > UINT32_MAX) return false;
        avg = (UINT)calc;
    }
    if (out_tag) *out_tag = tag;
    if (out_ch) *out_ch = (WORD)ch;
    if (out_rate) *out_rate = (DWORD)rate;
    if (out_avg_bps) *out_avg_bps = (DWORD)avg;
    if (out_block_align) *out_block_align = (WORD)ba;
    if (out_bits) *out_bits = (WORD)bits;
    return true;
}

inline void archive_put_le16(uint8_t *p, uint16_t v) { tt_wr16_le(p, v); }
inline void archive_put_le32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }
HRESULT archive_bs_write_all(IMFByteStream_ *bs, const BYTE *buf, ULONG len)
{
    return tt_bytestream_write_all(bs, buf, len);
}

bool archive_is_elementary(ArchiveKind kind)
{
    return kind == ARCHIVE_MP3 || kind == ARCHIVE_AC3 || kind == ARCHIVE_ADTS;
}

bool archive_is_mp4_family(ArchiveKind kind)
{
    return kind == ARCHIVE_MPEG4 || kind == ARCHIVE_FMPEG4 || kind == ARCHIVE_3GP;
}

bool archive_video_subtype_ok(ArchiveKind kind, const GUID &sub)
{
    if (kind == ARCHIVE_MPEG4 || kind == ARCHIVE_FMPEG4) {
        return guid_eq(sub, MFVideoFormat_H264) || guid_eq(sub, MFVideoFormat_HEVC) ||
               guid_eq(sub, MFVideoFormat_MP4V) || guid_eq(sub, MFVideoFormat_MJPG) ||
               guid_eq(sub, MFVideoFormat_MPEG2) || guid_eq(sub, MFVideoFormat_VP90) ||
               guid_eq(sub, MFVideoFormat_AV1);
    }
    if (kind == ARCHIVE_3GP) {
        return guid_eq(sub, MFVideoFormat_H264) || guid_eq(sub, MFVideoFormat_MP4V) ||
               guid_eq(sub, MFVideoFormat_H263_s) || guid_eq(sub, MFVideoFormat_HEVC);
    }
    return false;
}

bool archive_audio_subtype_ok(ArchiveKind kind, const GUID &sub)
{
    switch (kind) {
    case ARCHIVE_MPEG4:
    case ARCHIVE_FMPEG4:
        return guid_eq(sub, MFAudioFormat_AAC) || guid_eq(sub, MFAudioFormat_MP3) ||
               guid_eq(sub, MFAudioFormat_Dolby_AC3_s) || guid_eq(sub, MFAudioFormat_Dolby_DDPlus_s) ||
               guid_eq(sub, MFAudioFormat_FLAC) || guid_eq(sub, MFAudioFormat_Opus) ||
               guid_eq(sub, MFAudioFormat_PCM) || guid_eq(sub, MFAudioFormat_Float);
    case ARCHIVE_3GP:
        return guid_eq(sub, MFAudioFormat_AAC) || guid_eq(sub, MFAudioFormat_MP3);
    case ARCHIVE_MP3:
        return guid_eq(sub, MFAudioFormat_MP3);
    case ARCHIVE_AC3:
        return guid_eq(sub, MFAudioFormat_Dolby_AC3_s) || guid_eq(sub, MFAudioFormat_Dolby_DDPlus_s);
    case ARCHIVE_ADTS:
        return guid_eq(sub, MFAudioFormat_AAC) || guid_eq(sub, MFAudioFormat_ADTS_s);
    case ARCHIVE_WAVE:
        return guid_eq(sub, MFAudioFormat_PCM) || guid_eq(sub, MFAudioFormat_Float);
    }
    return false;
}

bool archive_type_supported(ArchiveKind kind, const GUID &stream_major, IMFMediaType_ *t)
{
    if (!t || !tt_probe_com_iface(t, 11, true)) return false;
    if (kind == ARCHIVE_WAVE) {
        return guid_eq(stream_major, MFMediaType_Audio) &&
               archive_wave_params(t, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    }
    GUID major = {}, sub = {};
    HRESULT ghr = with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &major); });
    if (ghr < 0 || !guid_eq(major, stream_major)) return false;
    ghr = with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return t->GetGUID(g, &sub); });
    if (ghr < 0) return false;
    if (guid_eq(major, MFMediaType_Video)) {
        if (!archive_video_subtype_ok(kind, sub)) return false;
        /* Win11 (RUN18 part J, p19_sweep220): MPEG-4 family rejects bare H.264 / video without frame size. */
        if (archive_is_mp4_family(kind)) {
            UINT64 fs = 0;
            ghr = with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return t->GetUINT64(g, &fs); });
            if (ghr < 0 || !(fs >> 32) || !(fs & 0xFFFFFFFFu)) return false;
        }
        return true;
    }
    if (guid_eq(major, MFMediaType_Audio)) return archive_audio_subtype_ok(kind, sub);
    return false;
}

#ifdef TT_HAVE_FFMPEG
constexpr AVRational ARCHIVE_TB_100NS = { 1, 10000000 };

const char *archive_muxer_name(ArchiveKind kind)
{
    switch (kind) {
    case ARCHIVE_MPEG4:
    case ARCHIVE_FMPEG4: return "mp4";
    case ARCHIVE_3GP:    return "3gp";
    case ARCHIVE_MP3:    return "mp3";
    case ARCHIVE_AC3:    return "ac3";
    case ARCHIVE_ADTS:   return "adts";
    case ARCHIVE_WAVE:   return "wav";
    }
    return nullptr;
}

AVCodecID archive_codec_of(const GUID &major, const GUID &sub, UINT bits)
{
    if (guid_eq(major, MFMediaType_Video)) {
        if (guid_eq(sub, MFVideoFormat_H263_s)) return AV_CODEC_ID_H263;
        return tt_av_codec_of(major, sub);
    }
    if (guid_eq(major, MFMediaType_Audio)) {
        if (guid_eq(sub, MFAudioFormat_Dolby_AC3_s)) return AV_CODEC_ID_AC3;
        if (guid_eq(sub, MFAudioFormat_Dolby_DDPlus_s)) return AV_CODEC_ID_EAC3;
        if (guid_eq(sub, MFAudioFormat_ADTS_s)) return AV_CODEC_ID_AAC;
        if (guid_eq(sub, MFAudioFormat_Float)) return bits == 64 ? AV_CODEC_ID_PCM_F64LE : AV_CODEC_ID_PCM_F32LE;
        if (guid_eq(sub, MFAudioFormat_PCM))
            return bits == 8 ? AV_CODEC_ID_PCM_U8 : bits == 24 ? AV_CODEC_ID_PCM_S24LE : bits == 32 ? AV_CODEC_ID_PCM_S32LE : AV_CODEC_ID_PCM_S16LE;
        return tt_av_codec_of(major, sub);
    }
    return AV_CODEC_ID_NONE;
}

int archive_io_write(void *opaque, const uint8_t *buf, int n)
{
    if (n <= 0) return 0;
    ULONG done = 0;
    HRESULT hr;
    { tt::AppCall app; hr = ((IMFByteStream_ *)opaque)->Write(buf, (ULONG)n, &done); }
    if (hr < 0 || done != (ULONG)n) return AVERROR(EIO);
    return n;
}

int64_t archive_io_seek(void *opaque, int64_t off, int whence)
{
    IMFByteStream_ *b = (IMFByteStream_ *)opaque;
    QWORD len = 0, pos = 0;
    HRESULT hr;
    if (whence & AVSEEK_SIZE) {
        { tt::AppCall app; hr = b->GetLength(&len); }
        if (hr < 0 || len > (QWORD)INT64_MAX) return -1;
        return (int64_t)len;
    }
    whence &= ~AVSEEK_FORCE;
    if (whence == SEEK_CUR) {
        { tt::AppCall app; hr = b->GetCurrentPosition(&pos); }
        if (hr < 0 || pos > (QWORD)INT64_MAX) return -1;
        if (__builtin_add_overflow(off, (int64_t)pos, &off)) return -1;
    } else if (whence == SEEK_END) {
        { tt::AppCall app; hr = b->GetLength(&len); }
        if (hr < 0 || len > (QWORD)INT64_MAX) return -1;
        if (__builtin_add_overflow(off, (int64_t)len, &off)) return -1;
    } else if (whence != SEEK_SET) {
        return -1;
    }
    if (off < 0) return -1;
    { tt::AppCall app; hr = b->SetCurrentPosition((QWORD)off); }
    if (hr < 0) return -1;
    return off;
}

/* Synthesizes a 2-byte ISO 14496-3 AudioSpecificConfig (AAC-LC) when the caller did not supply MF_MT_USER_DATA */
bool archive_aac_asc(UINT sample_rate, UINT channels, uint8_t asc[2])
{
    static const UINT rates[13] = { 96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350 };
    UINT idx = 0xFF;
    for (UINT i = 0; i < 13; i++) if (rates[i] == sample_rate) { idx = i; break; }
    if (idx == 0xFF || !channels || channels > 7) return false;
    asc[0] = (uint8_t)((2u << 3) | (idx >> 1));
    asc[1] = (uint8_t)(((idx & 1u) << 7) | (channels << 3));
    return true;
}

void archive_free_ffmpeg(AVFormatContext *fmt, AVIOContext *io)
{
    if (fmt) av.avformat_free_context(fmt);
    if (io) { av.av_free(io->buffer); av.avio_context_free(&io); }
}
#endif

struct ArchiveSampleData {
    tt::TryBuf bytes;
    LONGLONG time = 0;
    LONGLONG duration = 0;
    bool clean = false;
    bool has_dts = false;
    UINT64 dts = 0;
};

class ArchiveMediaSink;
class ArchiveStreamSink;

/* Embedded tear-off inside ArchiveStreamSink so QI(IMFMediaTypeHandler) <-> QI(IMFStreamSink) <-> QI(IUnknown)
 * preserves strict COM symmetry and canonical IUnknown identity with zero extra heap allocation. */
class ArchiveTypeHandler final : public IMFMediaTypeHandler_ {
public:
    ArchiveStreamSink *stream_;
    explicit ArchiveTypeHandler(ArchiveStreamSink *st) : stream_(st) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI IsMediaTypeSupported(IMFMediaType_ *type, IMFMediaType_ **closest) override;
    HRESULT WINAPI GetMediaTypeCount(DWORD *n) override;
    HRESULT WINAPI GetMediaTypeByIndex(DWORD i, IMFMediaType_ **type) override;
    HRESULT WINAPI SetCurrentMediaType(IMFMediaType_ *type) override;
    HRESULT WINAPI GetCurrentMediaType(IMFMediaType_ **type) override;
    HRESULT WINAPI GetMajorType(GUID *major) override;
};

class ArchiveStreamSink final : public EventGen<ArchiveStreamSink, IMFStreamSink_> {
public:
    ArchiveMediaSink *sink_;   /* owned by sink_, no ref cycle */
    size_t idx_;
    DWORD id_;
    GUID major_;
    bool video_;
    bool removed_ = false;
    tt::ComBox<IMFMediaType_> current_;
    tt::ComBox<IMFMediaEventQueue_> qref_;
    ArchiveTypeHandler type_handler_{ this };
#ifdef TT_HAVE_FFMPEG
    AVStream *av_st_ = nullptr;
    int64_t last_dts_ = AV_NOPTS_VALUE;
#endif
    static tt::ComBox<IMFMediaType_> clone_mt_unlocked(IMFMediaType_ *initial)
    {
        tt::ComBox<IMFMediaType_> out;
        if (!initial || !tt_probe_com_iface(initial, 33, true)) return out;
        IMFMediaType_ *mt = nullptr;
        if (tt_mf_create_media_type(&mt) >= 0 && mt) {
            tt::CallRefs refs;
            refs.hold(mt);
            HRESULT chr;
            { tt::AppCall app; chr = initial->CopyAllItems(mt); }
            if (chr >= 0) {
                refs.give(mt);
                tt::ComBox<IMFMediaType_>::adopt(mt, out);
            }
        }
        return out;
    }
    ArchiveStreamSink(ArchiveMediaSink *s, size_t idx, DWORD id, const GUID &major, tt::ComBox<IMFMediaType_> &&initial_clone)
        : sink_(s), idx_(idx), id_(id), major_(major), video_(guid_eq(major, MFMediaType_Video)), current_(std::move(initial_clone))
    {
        tt::ComBox<IMFMediaEventQueue_>::retain(queue_, qref_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ArchiveStreamSink *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->current_ || self->qref_ || self->queue_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->current_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            if (auto *n = self->qref_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); n->release(); }
            self->drain_queue();
            retry.end();
        }
        delete self;
    }
    ~ArchiveStreamSink() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMediaSink(IMFMediaSink_ **out) override;
    HRESULT WINAPI GetIdentifier(DWORD *id) override;
    HRESULT WINAPI GetMediaTypeHandler(IMFMediaTypeHandler_ **out) override;
    HRESULT WINAPI ProcessSample(IMFSample_ *sample) override;
    HRESULT WINAPI PlaceMarker(DWORD type, const PROPVARIANT *value, const PROPVARIANT *context) override;
    HRESULT WINAPI Flush() override;
    IMFMediaEventQueue_ *queue() { return queue_; }
};

class ArchiveClockSink final : public IMFClockStateSink_ {
public:
    ArchiveMediaSink *sink_;
    explicit ArchiveClockSink(ArchiveMediaSink *s) : sink_(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI OnClockStart(LONGLONG system, LONGLONG offset) override;
    HRESULT WINAPI OnClockStop(LONGLONG system) override;
    HRESULT WINAPI OnClockPause(LONGLONG system) override;
    HRESULT WINAPI OnClockRestart(LONGLONG system) override;
    HRESULT WINAPI OnClockSetRate(LONGLONG system, float rate) override;
};

class ArchiveSinkGetService final : public IMFGetService_ {
public:
    ArchiveMediaSink *sink_;
    explicit ArchiveSinkGetService(ArchiveMediaSink *s) : sink_(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};

class ArchiveSinkEventGen final : public IMFMediaEventGenerator_ {
public:
    ArchiveMediaSink *sink_;
    explicit ArchiveSinkEventGen(ArchiveMediaSink *s) : sink_(s) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override;
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) override;
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev) override;
    HRESULT WINAPI QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *v) override;
};

class ArchiveMediaSink final : public tt::Com<ArchiveMediaSink, IMFFinalizableMediaSink_> {
public:
    LONG own_refs_ = 1;
    enum State { STOPPED, RUNNING, PAUSED };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t io_cond_ = PTHREAD_COND_INITIALIZER;
    ArchiveKind kind_;
    tt::ComBox<IMFByteStream_> bs_;
    tt::ComBox<IMFPresentationClock_> clock_;
    tt::ComBox<IMFMediaEventQueue_> event_queue_;
    ArchiveClockSink clock_sink_{ this };
    ArchiveSinkEventGen event_gen_{ this };
    ArchiveSinkGetService get_service_{ this };
    std::vector<ArchiveStreamSink *> streams_;
    std::vector<ArchiveStreamSink *> removed_streams_;
    State state_ = STOPPED;
    bool shutdown_ = false;
    bool finalized_ = false;
    bool mux_active_ = false;
    bool destroying_ = false;
    void grab_ref() { AddRef(); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    /* Exclusive FFmpeg / IMFByteStream I/O state (never hold lock_ across FFmpeg or COM callbacks) */
    bool io_busy_ = false;
    uint64_t io_tid_ = 0;
    /* what the I/O works on: members, so that they are dropped when the byte stream raises (io_unwound) */
    tt::ComBox<IMFByteStream_> io_bs_;
    std::vector<ArchiveStreamSink *> io_streams_;
    std::vector<tt::ComBox<IMFMediaType_>> io_types_;
    tt::TryBuf io_data_;
    bool close_pending_ = false;
    /* Pure RIFF/WAVE writer state (no external codec / FFmpeg dependency) */
    bool wav_header_written_ = false;
    bool wav_finalized_ = false;
    QWORD wav_base_pos_ = 0;
    uint64_t wav_data_bytes_ = 0;
    DWORD wav_header_size_ = 0;
    DWORD wav_fact_off_ = 0;
    DWORD wav_data_size_off_ = 0;
    WORD wav_block_align_ = 0;
#ifdef TT_HAVE_FFMPEG
    struct ArchiveFfmpegRetire {
        AVPacket *pkt = nullptr;
        AVFormatContext *fmt = nullptr;
        AVIOContext *io = nullptr;
        ArchiveFfmpegRetire *next = nullptr;
    };
    static inline ArchiveFfmpegRetire *g_archive_ffmpeg_retired = nullptr;
    static void mark_drain_hook();
    static void repush_archive_ffmpeg_list(void *p);
    static void drain_retired_archive_ffmpeg()
    {
        if (__builtin_expect(!__atomic_load_n(&g_archive_ffmpeg_retired, __ATOMIC_ACQUIRE), 1)) return;
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
            mark_drain_hook();
            return;
        }
        tt::UnwindUndo repush(nullptr, repush_archive_ffmpeg_list, /*at_end=*/true);
        ArchiveFfmpegRetire *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&g_archive_ffmpeg_retired, (ArchiveFfmpegRetire *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            ArchiveFfmpegRetire *cur = list;
            {
                tt::NoStop ns;
                list = cur->next;
                cur->next = nullptr;
                repush.held(list);
            }
            if (cur->pkt) av.av_packet_free(&cur->pkt);
            archive_free_ffmpeg(cur->fmt, cur->io);
            delete cur;
        }
        repush.end();
    }
    static void retire_archive_ffmpeg(ArchiveFfmpegRetire *n);
    AVFormatContext *fmt_ = nullptr;
    AVIOContext *io_ = nullptr;
    AVFormatContext *io_init_fmt_ = nullptr;
    AVIOContext *io_init_io_ = nullptr;
    AVPacket *io_pkt_ = nullptr;
    ArchiveFfmpegRetire *io_retire_node_ = nullptr;
    bool header_written_ = false;
    bool trailer_written_ = false;
#endif

    ArchiveMediaSink(ArchiveKind kind, IMFByteStream_ *bs) : kind_(kind)
    {
        tt::ComBox<IMFByteStream_>::retain(bs, bs_);
        IMFMediaEventQueue_ *q = nullptr;
        if (tt_mf_create_event_queue(&q) >= 0 && q)
            tt::ComBox<IMFMediaEventQueue_>::adopt(q, event_queue_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ArchiveMediaSink *>(p);
        if (!self || tt_unwind_ending) return;
#ifdef TT_HAVE_FFMPEG
        AVFormatContext *fmt = nullptr;
        AVIOContext *io = nullptr;
#endif
        {
            tt::SysvScopedLock l(self->lock_);
            self->destroying_ = true;
            self->detach_muxer_locked(
#ifdef TT_HAVE_FFMPEG
                &fmt, &io
#endif
            );
        }
#ifdef TT_HAVE_FFMPEG
        archive_free_ffmpeg(fmt, io);
#endif
        tt::UnwindUndo retry(self, destroy);
        while (!self->streams_.empty()) {
            ArchiveStreamSink *s = self->streams_.back();
            self->streams_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ArchiveStreamSink::destroy(s);
        }
        while (!self->removed_streams_.empty()) {
            ArchiveStreamSink *s = self->removed_streams_.back();
            self->removed_streams_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ArchiveStreamSink::destroy(s);
        }
        if (auto *cn = self->clock_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo cn_u(cn, [](void *x) {
                if (x && !tt_unwind_ending) static_cast<tt::ComBoxNode<IMFPresentationClock_> *>(x)->release();
            });
            if (cn->ptr && tt_probe_com_slots(cn->ptr, { 12 })) {
                tt::AppCall app;
                cn->ptr->RemoveClockStateSink(&self->clock_sink_);
            }
            cn_u.end();
            cn->release();
        }
        if (auto *bn = self->bs_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); bn->release(); }
        if (auto *qn = self->event_queue_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); qn->release(); }
        if (auto *ib = self->io_bs_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); ib->release(); }
        while (!self->io_types_.empty()) {
            auto *tn = self->io_types_.back().detach();
            self->io_types_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (tn) tn->release();
        }
        retry.end();
        delete self;
    }
    ~ArchiveMediaSink()
    {
        pthread_cond_destroy(&io_cond_);
        pthread_mutex_destroy(&lock_);
    }

    bool add_fixed_stream(const GUID &major, IMFMediaType_ *initial, DWORD id)
    {
        tt::ComBox<IMFMediaType_> cloned = ArchiveStreamSink::clone_mt_unlocked(initial);
        size_t idx = streams_.size();
        ArchiveStreamSink *st = new (std::nothrow) ArchiveStreamSink(this, idx, id, major, std::move(cloned));
        if (!st) return false;
        streams_.push_back(st);
        return true;
    }

#ifdef TT_HAVE_FFMPEG
    void detach_muxer_locked(AVFormatContext **out_fmt, AVIOContext **out_io)
    {
        *out_fmt = fmt_; fmt_ = nullptr;
        *out_io = io_; io_ = nullptr;
        for (auto *s : streams_) { s->av_st_ = nullptr; s->last_dts_ = AV_NOPTS_VALUE; }
        header_written_ = false;
        trailer_written_ = false;
        wav_header_written_ = false;
        wav_finalized_ = false;
        wav_data_bytes_ = 0;
    }
#else
    void detach_muxer_locked()
    {
        wav_header_written_ = false;
        wav_finalized_ = false;
        wav_data_bytes_ = 0;
    }
#endif

    /* Pure RIFF/WAVE header writer (called with io_busy_ == true and lock_ NOT held; bs is pinned). */
    HRESULT wav_ensure_header_unlocked(IMFByteStream_ *bs, const std::vector<tt::ComBox<IMFMediaType_>> &types)
    {
        if (wav_header_written_) return S_OK;
        if (!bs) return MF_E_SHUTDOWN;
        IMFMediaType_ *mt = types.empty() ? nullptr : types[0].get();
        WORD tag = 0, ch = 0, ba = 0, bits = 0;
        DWORD rate = 0, avg_bps = 0;
        if (!archive_wave_params(mt, &tag, &ch, &rate, &avg_bps, &ba, &bits))
            return MF_E_INVALIDMEDIATYPE;

        QWORD pos = 0;
        HRESULT phr;
        { tt::AppCall app; phr = bs->GetCurrentPosition(&pos); }
        if (phr < 0) pos = 0;
        wav_base_pos_ = pos;

        uint8_t hdr[64] = {};
        DWORD off = 0;
        memcpy(hdr + off, "RIFF", 4); off += 4;
        off += 4;   /* RIFF chunk size, filled below and patched on Finalize */
        memcpy(hdr + off, "WAVE", 4); off += 4;
        memcpy(hdr + off, "fmt ", 4); off += 4;
        DWORD fmt_size = (tag == 3) ? 18u : 16u;
        archive_put_le32(hdr + off, fmt_size); off += 4;
        archive_put_le16(hdr + off, tag); off += 2;
        archive_put_le16(hdr + off, ch); off += 2;
        archive_put_le32(hdr + off, rate); off += 4;
        archive_put_le32(hdr + off, avg_bps); off += 4;
        archive_put_le16(hdr + off, ba); off += 2;
        archive_put_le16(hdr + off, bits); off += 2;
        if (tag == 3) {
            archive_put_le16(hdr + off, 0); off += 2;   /* cbSize = 0 */
            memcpy(hdr + off, "fact", 4); off += 4;
            archive_put_le32(hdr + off, 4u); off += 4;
            wav_fact_off_ = off;
            archive_put_le32(hdr + off, 0u); off += 4;  /* dwSampleLength, patched on Finalize */
        } else {
            wav_fact_off_ = 0;
        }
        memcpy(hdr + off, "data", 4); off += 4;
        wav_data_size_off_ = off;
        archive_put_le32(hdr + off, 0u); off += 4;      /* data chunk size, patched on Finalize */
        wav_header_size_ = off;
        wav_block_align_ = ba;
        archive_put_le32(hdr + 4, wav_header_size_ - 8u);

        HRESULT hr = archive_bs_write_all(bs, hdr, wav_header_size_);
        if (hr < 0) return hr;
        wav_header_written_ = true;
        wav_data_bytes_ = 0;
        return S_OK;
    }

    HRESULT wav_finalize_unlocked(IMFByteStream_ *bs, const std::vector<tt::ComBox<IMFMediaType_>> &types)
    {
        if (!bs) return S_OK;
        HRESULT hr = wav_ensure_header_unlocked(bs, types);
        if (hr < 0) return hr;
        if (wav_finalized_) return S_OK;
        uint32_t pad = (uint32_t)(wav_data_bytes_ & 1u);
        if (pad) {
            BYTE zero = 0;
            hr = archive_bs_write_all(bs, &zero, 1);
            if (hr < 0) return hr;
        }
        if (wav_data_bytes_ > UINT32_MAX ||
            (uint64_t)(wav_header_size_ - 8u) + wav_data_bytes_ + pad > UINT32_MAX)
            return (HRESULT)0x80070216;   /* HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW) */

        uint32_t data_sz = (uint32_t)wav_data_bytes_;
        uint32_t riff_sz = (wav_header_size_ - 8u) + data_sz + pad;
        DWORD caps = 0;
        HRESULT cap_hr;
        { tt::AppCall app; cap_hr = bs->GetCapabilities(&caps); }
        bool explicit_seek = (cap_hr >= 0) && ((caps & 4u /* MFBYTESTREAM_IS_SEEKABLE */) != 0);
        bool seekable = (cap_hr < 0) || !caps || explicit_seek;
        if (seekable) {
            uint8_t le[4];
            archive_put_le32(le, riff_sz);
            HRESULT shr;
            { tt::AppCall app; shr = bs->SetCurrentPosition(wav_base_pos_ + 4); }
            if (shr >= 0) hr = archive_bs_write_all(bs, le, 4);
            else if (explicit_seek) hr = shr;
            if (hr >= 0 && wav_fact_off_) {
                uint32_t samples = wav_block_align_ ? (uint32_t)(wav_data_bytes_ / wav_block_align_) : 0u;
                archive_put_le32(le, samples);
                { tt::AppCall app; shr = bs->SetCurrentPosition(wav_base_pos_ + wav_fact_off_); }
                if (shr >= 0) hr = archive_bs_write_all(bs, le, 4);
                else if (explicit_seek) hr = shr;
            }
            if (hr >= 0) {
                archive_put_le32(le, data_sz);
                { tt::AppCall app; shr = bs->SetCurrentPosition(wav_base_pos_ + wav_data_size_off_); }
                if (shr >= 0) hr = archive_bs_write_all(bs, le, 4);
                else if (explicit_seek) hr = shr;
            }
            if (hr >= 0) {
                { tt::AppCall app; shr = bs->SetCurrentPosition(wav_base_pos_ + wav_header_size_ + wav_data_bytes_ + pad); }
                if (shr < 0 && explicit_seek) hr = shr;
            }
        }
        wav_finalized_ = true;
        return hr;
    }

    std::vector<tt::ComBox<IMFMediaEventQueue_>> snapshot_queues_locked()
    {
        std::vector<tt::ComBox<IMFMediaEventQueue_>> qs;
        if (tt::try_vec_grow(qs, streams_.size())) {
            for (auto *s : streams_) {
                if (s->qref_) qs.push_back(s->qref_);
            }
        }
        return qs;
    }

    /* at_end=true safe: PlainLock only, zero pthread_self(), zero delete/free/FFmpeg teardown (H48-DLK-04). */
    static void io_unwound_host(void *p)
    {
        if (!p || !tt_unwind_ending) return;   /* SEH/longjmp is already handled by inner io_unwound_guest */
        ArchiveMediaSink *s = static_cast<ArchiveMediaSink *>(p);
#ifdef TT_HAVE_FFMPEG
        ArchiveFfmpegRetire *rnode = nullptr;
#endif
        {
            tt::PlainLock l(s->lock_);
            if (!s->io_busy_) return;   /* already released by normal exit or SEH guest unwind */
            /* this thread runs none of the program's code any more: detach I/O state without calling guest Release()/free() */
            new (&s->io_bs_) tt::ComBox<IMFByteStream_>;
            new (&s->io_streams_) std::vector<ArchiveStreamSink *>;
            new (&s->io_types_) std::vector<tt::ComBox<IMFMediaType_>>;
            new (&s->io_data_) tt::TryBuf;
#ifdef TT_HAVE_FFMPEG
            rnode = s->io_retire_node_;
            s->io_retire_node_ = nullptr;
            if (rnode) {
                rnode->pkt = s->io_pkt_;
                rnode->fmt = s->io_init_fmt_;
                rnode->io = s->io_init_io_;
            }
            s->io_pkt_ = nullptr;
            if (s->io_init_fmt_ || s->io_init_io_) {
                for (auto *x : s->streams_) x->av_st_ = nullptr;
                for (auto *x : s->removed_streams_) x->av_st_ = nullptr;
                s->io_init_fmt_ = nullptr;
                s->io_init_io_ = nullptr;
            }
#endif
            s->io_busy_ = false;
            s->io_tid_ = 0;
            pthread_cond_broadcast(&s->io_cond_);
        }
#ifdef TT_HAVE_FFMPEG
        if (rnode) retire_archive_ffmpeg(rnode);
#endif
    }
    /* at_end=false (SEH/longjmp out of guest byte stream callback): release I/O and drop refs cleanly. */
    static void io_unwound_guest(void *p)
    {
        if (!p) return;
        static_cast<ArchiveMediaSink *>(p)->release_io_and_cleanup();
    }
    void release_io_and_cleanup(tt::UnwindUndo *u_guest = nullptr, tt::UnwindUndo *u_host = nullptr)
    {
        tt::ComBox<IMFByteStream_> deferred_bs, bs;
        {
            std::vector<ArchiveStreamSink *> streams;
            std::vector<tt::ComBox<IMFMediaType_>> types;
            tt::TryBuf data;
#ifdef TT_HAVE_FFMPEG
            AVFormatContext *fmt = nullptr, *init_fmt = nullptr;
            AVIOContext *io = nullptr, *init_io = nullptr;
            AVPacket *pkt = nullptr;
            ArchiveFfmpegRetire *rnode = nullptr;
#endif
            {
                tt::SysvScopedLock l(lock_);
                io_busy_ = false;
                io_tid_ = 0;
                if (u_guest) u_guest->end();
                if (u_host) u_host->end();
                bs.swap(io_bs_);
                streams.swap(io_streams_);
                types.swap(io_types_);
                data.swap(io_data_);
#ifdef TT_HAVE_FFMPEG
                rnode = io_retire_node_; io_retire_node_ = nullptr;
                pkt = io_pkt_; io_pkt_ = nullptr;
                if (io_init_fmt_ || io_init_io_) {
                    init_fmt = io_init_fmt_; io_init_fmt_ = nullptr;
                    init_io = io_init_io_; io_init_io_ = nullptr;
                    for (auto *x : streams_) x->av_st_ = nullptr;
                    for (auto *x : removed_streams_) x->av_st_ = nullptr;
                    for (auto *x : streams) x->av_st_ = nullptr;
                }
#endif
                if (close_pending_) {
                    close_pending_ = false;
                    detach_muxer_locked(
#ifdef TT_HAVE_FFMPEG
                        &fmt, &io
#endif
                    );
                    deferred_bs.swap(bs_);
                }
                pthread_cond_broadcast(&io_cond_);
            }
#ifdef TT_HAVE_FFMPEG
            delete rnode;
            if (pkt) av.av_packet_free(&pkt);
            archive_free_ffmpeg(init_fmt, init_io);
            archive_free_ffmpeg(fmt, io);
#endif
        }
        tt::CallRefs refs;
        refs.hold(this);   /* matches AddRef taken when io_busy_ was acquired */
        hold_comref(refs, bs);
        hold_comref(refs, deferred_bs);
    }

#ifdef TT_HAVE_FFMPEG
    static HRESULT configure_av_stream(ArchiveStreamSink *s, IMFMediaType_ *mt, AVStream *st)
    {
        if (!mt) return MF_E_INVALIDMEDIATYPE;
        GUID major = {}, sub = {};
        if (with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { return mt->GetGUID(g, &major); }) < 0 ||
            with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { return mt->GetGUID(g, &sub); }) < 0)
            return MF_E_INVALIDMEDIATYPE;
        UINT bits = archive_u32(mt, MF_MT_AUDIO_BITS_PER_SAMPLE, 0);
        if (bits > (UINT)INT_MAX) return MF_E_INVALIDMEDIATYPE;
        AVCodecParameters *cp = st->codecpar;
        cp->codec_type = s->video_ ? AVMEDIA_TYPE_VIDEO : AVMEDIA_TYPE_AUDIO;
        cp->codec_id = archive_codec_of(major, sub, bits);
        if (cp->codec_id == AV_CODEC_ID_NONE) return MF_E_INVALIDMEDIATYPE;

        UINT32 size = 0;
        StackGuid key(s->video_ && (cp->codec_id == AV_CODEC_ID_H264 || cp->codec_id == AV_CODEC_ID_HEVC)
                      ? MF_MT_MPEG_SEQUENCE_HEADER : MF_MT_USER_DATA);
        if (!key) return E_OUTOFMEMORY;
        if (mt->GetBlobSize(key, &size) >= 0 && size) {
            if ((uint64_t)size > (uint64_t)INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE || !tt::can_alloc_hw(size))
                return E_OUTOFMEMORY;
            std::unique_ptr<BYTE[]> blob(new (std::nothrow) BYTE[size]);
            if (!blob) return E_OUTOFMEMORY;
            if (mt->GetBlob(key, blob.get(), size, &size) >= 0 && size) {
                UINT skip = (cp->codec_id == AV_CODEC_ID_AAC && size >= 12) ? 12 : 0;
                if (size > skip) {
                    cp->extradata = (uint8_t *)av.av_mallocz((size_t)(size - skip) + AV_INPUT_BUFFER_PADDING_SIZE);
                    if (!cp->extradata) return E_OUTOFMEMORY;
                    memcpy(cp->extradata, blob.get() + skip, size - skip);
                    cp->extradata_size = (int)(size - skip);
                }
            }
        }
        if (s->video_) {
            ULONGLONG fs = 0, fr = 0;
            (void)with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { return mt->GetUINT64(g, &fs); });
            UINT w = (UINT)(fs >> 32), h = (UINT)fs;
            if (w > (UINT)INT_MAX || h > (UINT)INT_MAX) return MF_E_INVALIDMEDIATYPE;
            cp->width = (int)w;
            cp->height = (int)h;
            if (with_sg(MF_MT_FRAME_RATE, [&](const GUID &g) { return mt->GetUINT64(g, &fr); }) >= 0 && (UINT)fr && (fr >> 32)) {
                UINT fn = (UINT)(fr >> 32), fd = (UINT)fr;
                if (fn > (UINT)INT_MAX || fd > (UINT)INT_MAX) return MF_E_INVALIDMEDIATYPE;
                st->avg_frame_rate = AVRational{ (int)fn, (int)fd };
            } else {
                st->avg_frame_rate = AVRational{ 30, 1 };
            }
            st->time_base = AVRational{ 1, 90000 };
        } else {
            UINT rate = archive_u32(mt, MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
            UINT ch = archive_u32(mt, MF_MT_AUDIO_NUM_CHANNELS, 2);
            UINT block_align = archive_u32(mt, MF_MT_AUDIO_BLOCK_ALIGNMENT, 0);
            if (!rate) rate = 44100;
            if (rate > (UINT)INT_MAX || block_align > (UINT)INT_MAX) return MF_E_INVALIDMEDIATYPE;
            if (!ch || ch > 64) ch = 2;
            cp->sample_rate = (int)rate;
            av.av_channel_layout_default(&cp->ch_layout, (int)ch);
            cp->block_align = (int)block_align;
            if (bits) cp->bits_per_coded_sample = (int)bits;
            if (cp->codec_id == AV_CODEC_ID_AAC && !cp->extradata) {
                uint8_t asc[2];
                if (archive_aac_asc(rate, ch, asc)) {
                    cp->extradata = (uint8_t *)av.av_mallocz(2 + AV_INPUT_BUFFER_PADDING_SIZE);
                    if (!cp->extradata) return E_OUTOFMEMORY;
                    memcpy(cp->extradata, asc, 2);
                    cp->extradata_size = 2;
                }
            }
            st->time_base = AVRational{ 1, (int)rate };
        }
        UINT avg_br = archive_u32(mt, MF_MT_AVG_BITRATE, 0);
        UINT avg_bytes = archive_u32(mt, MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 0);
        cp->bit_rate = avg_br ? (int64_t)avg_br : (int64_t)avg_bytes * 8;
        return S_OK;
    }

    /* Called with io_busy_ == true and lock_ NOT held; bs and streams are snapshotted. */
    HRESULT ensure_muxer_unlocked(IMFByteStream_ *bs, const std::vector<ArchiveStreamSink *> &streams,
                                  const std::vector<tt::ComBox<IMFMediaType_>> &types)
    {
        if (header_written_) return S_OK;
        if (!bs) return MF_E_SHUTDOWN;
        if (!tt_av_load()) return MF_E_TOPO_CODEC_NOT_FOUND;
        const char *muxer = archive_muxer_name(kind_);
        if (!muxer || !av.av_guess_format(muxer, nullptr, nullptr)) return MF_E_TOPO_CODEC_NOT_FOUND;

        AVFormatContext *fmt = nullptr;
        AVIOContext *io = nullptr;
        if (av.avformat_alloc_output_context2(&fmt, nullptr, muxer, nullptr) < 0 || !fmt)
            return MF_E_TOPO_CODEC_NOT_FOUND;
        unsigned char *buf = (unsigned char *)av.av_malloc(65536);
        if (!buf) { av.avformat_free_context(fmt); return E_OUTOFMEMORY; }
        io = av.avio_alloc_context(buf, 65536, 1, bs, nullptr, (decltype(AVIOContext::write_packet))archive_io_write, archive_io_seek);
        if (!io) { av.av_free(buf); av.avformat_free_context(fmt); return E_OUTOFMEMORY; }
        io_init_fmt_ = fmt;
        io_init_io_ = io;
        DWORD bscaps = 0;
        HRESULT bchr;
        { tt::AppCall app; bchr = bs->GetCapabilities(&bscaps); }
        if (bchr >= 0 && bscaps && !(bscaps & 4u /* MFBYTESTREAM_IS_SEEKABLE */))
            io->seekable = 0;
        fmt->pb = io;
        fmt->flags |= AVFMT_FLAG_CUSTOM_IO;
        if (kind_ == ARCHIVE_FMPEG4)
            av.av_opt_set(fmt->priv_data, "movflags", "frag_keyframe+empty_moov+default_base_moof", 0);

        for (size_t i = 0; i < streams.size(); i++) {
            ArchiveStreamSink *s = streams[i];
            AVStream *st = av.avformat_new_stream(fmt, nullptr);
            if (!st) {
                for (auto *x : streams) x->av_st_ = nullptr;
                io_init_fmt_ = nullptr; io_init_io_ = nullptr;
                archive_free_ffmpeg(fmt, io);
                return E_OUTOFMEMORY;
            }
            s->av_st_ = st;
            HRESULT hr = configure_av_stream(s, i < types.size() ? types[i].get() : nullptr, st);
            if (hr < 0) {
                for (auto *x : streams) x->av_st_ = nullptr;
                io_init_fmt_ = nullptr; io_init_io_ = nullptr;
                archive_free_ffmpeg(fmt, io);
                return hr;
            }
        }
        if (av.avformat_write_header(fmt, nullptr) < 0) {
            for (auto *x : streams) x->av_st_ = nullptr;
            io_init_fmt_ = nullptr; io_init_io_ = nullptr;
            archive_free_ffmpeg(fmt, io);
            return MF_E_INVALIDMEDIATYPE;
        }
        io_init_fmt_ = nullptr;
        io_init_io_ = nullptr;
        fmt_ = fmt;
        io_ = io;
        header_written_ = true;
        return S_OK;
    }
#endif

    HRESULT write_sample(ArchiveStreamSink *s, ArchiveSampleData &data)
    {
#ifdef TT_HAVE_FFMPEG
        drain_retired_archive_ffmpeg();
        ArchiveFfmpegRetire *rnode = new (std::nothrow) ArchiveFfmpegRetire();
        if (!rnode) return E_OUTOFMEMORY;
#endif
        tt::UnwindUndo u_host(nullptr, io_unwound_host, /*at_end=*/true);
        tt::UnwindUndo u_guest(nullptr, io_unwound_guest, /*at_end=*/false);
        {
            tt::SysvScopedLock l(lock_);
            uint64_t self = tt_fiber_id();
            while (io_busy_ && !tt_process_only_exiter()) {
                if (io_tid_ == self) {
#ifdef TT_HAVE_FFMPEG
                    delete rnode;
#endif
                    return MF_E_INVALIDREQUEST;
                }
                tt_cond_wait_look(&io_cond_, &lock_);
            }
            if (io_busy_ || shutdown_ || finalized_ || state_ == STOPPED || !s->current_ || !bs_ ||
                !tt::try_vec_grow(io_streams_, streams_.size()) ||
                !tt::try_vec_grow(io_types_, streams_.size())) {
                HRESULT err = io_busy_ ? MF_E_SHUTDOWN :
                              shutdown_ ? MF_E_STREAMSINK_REMOVED :
                              (finalized_ || state_ == STOPPED) ? MF_E_INVALIDREQUEST :
                              !s->current_ ? MF_E_INVALIDMEDIATYPE :
                              !bs_ ? MF_E_STREAMSINK_REMOVED : E_OUTOFMEMORY;
#ifdef TT_HAVE_FFMPEG
                delete rnode;
#endif
                return err;
            }
            io_busy_ = true;
            io_tid_ = self;
            io_bs_ = bs_;
            io_data_.swap(data.bytes);
#ifdef TT_HAVE_FFMPEG
            io_retire_node_ = rnode;
#endif
            AddRef();
            io_streams_.assign(streams_.begin(), streams_.end());
            io_types_.clear();
            for (auto *st : streams_) io_types_.push_back(st->current_);
            u_host.held(this);
            u_guest.held(this);
        }

        HRESULT hr = S_OK;
        const BYTE *p = io_data_.size() ? (const BYTE *)io_data_.data() : nullptr;
        DWORD len = (DWORD)io_data_.size();

        if (kind_ == ARCHIVE_WAVE) {
            hr = wav_ensure_header_unlocked(io_bs_.get(), io_types_);
            if (hr >= 0) {
                uint64_t new_data = wav_data_bytes_ + len;
                uint64_t pad = new_data & 1u;
                if (new_data > UINT32_MAX ||
                    (uint64_t)(wav_header_size_ - 8u) + new_data + pad > UINT32_MAX) {
                    hr = (HRESULT)0x80070216;
                } else if (len) {
                    hr = archive_bs_write_all(io_bs_.get(), p, len);
                    if (hr >= 0) wav_data_bytes_ = new_data;
                }
            }
        } else {
#ifdef TT_HAVE_FFMPEG
            HRESULT mhr = ensure_muxer_unlocked(io_bs_.get(), io_streams_, io_types_);
            if (mhr >= 0 && fmt_ && s->av_st_) {
                AVPacket *pkt = av.av_packet_alloc();
                if (!pkt || av.av_new_packet(pkt, (int)len) < 0) {
                    if (pkt) av.av_packet_free(&pkt);
                    hr = E_OUTOFMEMORY;
                } else {
                    io_pkt_ = pkt;
                    if (len && p) memcpy(pkt->data, p, len);
                    if (!s->video_ || data.clean) pkt->flags |= AV_PKT_FLAG_KEY;
                    AVRational tb = s->av_st_->time_base;
                    int64_t pts = av.av_rescale_q(data.time, ARCHIVE_TB_100NS, tb);
                    if (pts == AV_NOPTS_VALUE) pts = 0;
                    int64_t dts = data.has_dts ? av.av_rescale_q((LONGLONG)data.dts, ARCHIVE_TB_100NS, tb) : pts;
                    if (dts == AV_NOPTS_VALUE) dts = pts;
                    if (s->last_dts_ != AV_NOPTS_VALUE && dts <= s->last_dts_)
                        dts = (s->last_dts_ < INT64_MAX) ? (s->last_dts_ + 1) : INT64_MAX;
                    if (pts < dts) pts = dts;
                    s->last_dts_ = dts;
                    pkt->pts = pts;
                    pkt->dts = dts;
                    int64_t dur = data.duration > 0 ? av.av_rescale_q(data.duration, ARCHIVE_TB_100NS, tb) : 0;
                    pkt->duration = (dur == AV_NOPTS_VALUE || dur < 0) ? 0 : dur;
                    pkt->stream_index = s->av_st_->index;
                    if (av.av_interleaved_write_frame(fmt_, pkt) < 0) hr = E_FAIL;
                    io_pkt_ = nullptr;
                    av.av_packet_free(&pkt);
                }
            } else if (mhr == MF_E_TOPO_CODEC_NOT_FOUND && archive_is_elementary(kind_)) {
                ULONG written = 0;
                if (len) { tt::AppCall app; hr = io_bs_.get()->Write(p, len, &written); }
                else hr = S_OK;
                if (hr >= 0 && written != len) hr = E_FAIL;
            } else {
                hr = mhr < 0 ? mhr : MF_E_TOPO_CODEC_NOT_FOUND;
            }
#else
            (void)s;
            if (archive_is_elementary(kind_)) {
                ULONG written = 0;
                if (len) { tt::AppCall app; hr = io_bs_.get()->Write(p, len, &written); }
                else hr = S_OK;
                if (hr >= 0 && written != len) hr = E_FAIL;
            } else {
                hr = MF_E_TOPO_CODEC_NOT_FOUND;
            }
#endif
        }

        if (hr >= 0) {
            tt::SysvScopedLock l(lock_);
            mux_active_ = true;
        }
        release_io_and_cleanup(&u_guest, &u_host);
        return hr;
    }

    /* ---- IMFMediaSink ---- */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (guid_eq(*piid, IID_IMFClockStateSink))
            return tt::com_publish(out, static_cast<IMFClockStateSink_ *>(&clock_sink_), this);
        if (guid_eq(*piid, IID_IMFMediaEventGenerator))
            return tt::com_publish(out, static_cast<IMFMediaEventGenerator_ *>(&event_gen_), this);
        if (guid_eq(*piid, IID_IMFGetService))
            return tt::com_publish(out, static_cast<IMFGetService_ *>(&get_service_), this);
        return qi(*piid, out, { &IID_IMFMediaSink, &IID_IMFFinalizableMediaSink });
    }
    HRESULT WINAPI GetCharacteristics(DWORD *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        uint32_t v = archive_is_mp4_family(kind_) ? (uint32_t)MEDIASINK_RATELESS
                                                  : (uint32_t)(MEDIASINK_FIXED_STREAMS | MEDIASINK_RATELESS);
        return tt::com_poke_u32_ms((uint32_t *)caps, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AddStreamSink(DWORD id, IMFMediaType_ *mt, IMFStreamSink_ **out) override
    {
        if (out && !tt::com_clear(out)) return E_POINTER;
        if (!archive_is_mp4_family(kind_)) {
            tt::SysvScopedLock l(lock_);
            return shutdown_ ? MF_E_SHUTDOWN : MF_E_STREAMSINKS_FIXED;
        }
        if (mt && !tt_probe_com_iface(mt, 33, true)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        GUID major = MFMediaType_Video;
        if (mt) {
            HRESULT ghr = with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return mt->GetGUID(g, &major); });
            if (ghr < 0) return MF_E_INVALIDMEDIATYPE;
            if (!archive_type_supported(kind_, major, mt)) return MF_E_INVALIDMEDIATYPE;
        }
        tt::ComBox<IMFMediaType_> cloned = ArchiveStreamSink::clone_mt_unlocked(mt);
        ArchiveStreamSink *s = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (io_busy_ || finalized_ || mux_active_
#ifdef TT_HAVE_FFMPEG
                || header_written_ || fmt_
#endif
            ) return MF_E_INVALIDREQUEST;
            for (auto *cur : streams_) if (cur->id_ == id) return (HRESULT)0xC00D4A3Cu /* MF_E_STREAMSINK_EXISTS */;
            if (!tt::try_vec_grow(streams_, streams_.size() + 1) ||
                (out && !tt::try_vec_grow(removed_streams_, removed_streams_.size() + 1)))
                return E_OUTOFMEMORY;
            size_t idx = streams_.size();
            s = new (std::nothrow) ArchiveStreamSink(this, idx, id, major, std::move(cloned));
            if (!s) return E_OUTOFMEMORY;
            streams_.push_back(s);
            if (out) AddRef();
        }
        if (out && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFStreamSink_ *>(s))) {
            tt::ComBox<IMFMediaEventQueue_> q;
            {
                tt::SysvScopedLock l(lock_);
                for (size_t i = 0; i < streams_.size(); i++) {
                    if (streams_[i] == s) {
                        s->removed_ = true;
                        q = s->qref_;
                        streams_.erase(streams_.begin() + (ptrdiff_t)i);
                        for (size_t j = i; j < streams_.size(); j++) streams_[j]->idx_ = j;
                        if (tt::try_vec_grow(removed_streams_, removed_streams_.size() + 1))
                            removed_streams_.push_back(s);
                        break;
                    }
                }
            }
            if (q) q.get()->Shutdown();
            Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveStreamSink(DWORD id) override
    {
        if (!archive_is_mp4_family(kind_)) {
            tt::SysvScopedLock l(lock_);
            return shutdown_ ? MF_E_SHUTDOWN : MF_E_STREAMSINKS_FIXED;
        }
        tt::ComBox<IMFMediaEventQueue_> q;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (io_busy_ || finalized_ || mux_active_
#ifdef TT_HAVE_FFMPEG
                || header_written_ || fmt_
#endif
            ) return MF_E_INVALIDREQUEST;
            size_t pos = streams_.size();
            for (size_t i = 0; i < streams_.size(); i++) {
                if (streams_[i]->id_ == id) { pos = i; break; }
            }
            if (pos == streams_.size()) return MF_E_INVALIDSTREAMNUMBER;
            if (!tt::try_vec_grow(removed_streams_, removed_streams_.size() + 1)) return E_OUTOFMEMORY;
            ArchiveStreamSink *s = streams_[pos];
            s->removed_ = true;
            q = s->qref_;
            streams_.erase(streams_.begin() + (ptrdiff_t)pos);
            for (size_t i = pos; i < streams_.size(); i++) streams_[i]->idx_ = i;
            removed_streams_.push_back(s);
        }
        if (q) q.get()->Shutdown();
        return S_OK;
    }
    HRESULT WINAPI GetStreamSinkCount(DWORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        DWORD cnt = 0;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            cnt = (DWORD)streams_.size();
        }
        return tt::com_poke_u32_ms((uint32_t *)n, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetStreamSinkByIndex(DWORD i, IMFStreamSink_ **out) override
    {
        if (!archive_is_mp4_family(kind_)) {
            if (!zero_out(out)) return E_POINTER;
        } else if (!out || !tt_mem_writable(out, sizeof(*out))) {
            return E_POINTER;
        }
        ArchiveStreamSink *s = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (i >= streams_.size()) return MF_E_INVALIDINDEX;
            s = streams_[i];
            AddRef();
        }
        return tt::com_publish_owned(out, static_cast<IMFStreamSink_ *>(s), this);
    }
    HRESULT WINAPI GetStreamSinkById(DWORD id, IMFStreamSink_ **out) override
    {
        if (!archive_is_mp4_family(kind_)) {
            if (!zero_out(out)) return E_POINTER;
        } else if (!out || !tt_mem_writable(out, sizeof(*out))) {
            return E_POINTER;
        }
        ArchiveStreamSink *found = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            for (auto *s : streams_) {
                if (s->id_ == id) { found = s; AddRef(); break; }
            }
        }
        if (!found) return MF_E_INVALIDSTREAMNUMBER;
        return tt::com_publish_owned(out, static_cast<IMFStreamSink_ *>(found), this);
    }
    HRESULT WINAPI SetPresentationClock(IMFPresentationClock_ *clock) override
    {
        if (clock && !tt_probe_com_iface(clock, 13, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBox<IMFPresentationClock_> next, old, add;
        if (!tt::ComBox<IMFPresentationClock_>::retain(clock, next)) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (clock_.get() == clock) return S_OK;
            old.swap(clock_);
            clock_.swap(next);
            add = clock_;
        }
        auto *old_b = hold_comref(refs, old);
        auto *add_b = hold_comref(refs, add);
        if (old_b) { { tt::AppCall app; old_b->ptr->RemoveClockStateSink(&clock_sink_); } refs.undo(old_b); }
        HRESULT hr = S_OK;
        if (add_b) {
            { tt::AppCall app; hr = add_b->ptr->AddClockStateSink(&clock_sink_); }
            if (hr < 0) {
                tt::ComBox<IMFPresentationClock_> rollback;
                {
                    tt::SysvScopedLock l(lock_);
                    if (clock_.get() == add_b->ptr) rollback.swap(clock_);
                }
                hold_comref(refs, rollback);
            } else {
                bool stale = false;
                {
                    tt::SysvScopedLock l(lock_);
                    stale = shutdown_ || clock_.get() != add_b->ptr;
                }
                if (stale) { tt::AppCall app; add_b->ptr->RemoveClockStateSink(&clock_sink_); }
            }
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetPresentationClock(IMFPresentationClock_ **clock) override
    {
        if (kind_ != ARCHIVE_MPEG4) {
            if (!zero_out(clock)) return E_POINTER;
        } else if (!clock || !tt_mem_writable(clock, sizeof(*clock))) {
            return E_POINTER;
        }
        tt::ComBox<IMFPresentationClock_> snap;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            snap = clock_;
        }
        if (!snap) return MF_E_NO_CLOCK;
        tt::CallRefs refs;
        auto *b = hold_comref(refs, snap);
        if (!b || !tt::com_addref_safe(b->ptr)) return MF_E_NO_CLOCK;
        return tt::com_publish_guest_owned(clock, b->ptr);
    }
    HRESULT WINAPI Shutdown() override
    {
        tt::ComBox<IMFPresentationClock_> clock;
        tt::ComBox<IMFByteStream_> bs;
        {
            tt::ComBox<IMFMediaEventQueue_> sink_q;
            std::vector<tt::ComBox<IMFMediaEventQueue_>> queues;
#ifdef TT_HAVE_FFMPEG
            AVFormatContext *fmt = nullptr;
            AVIOContext *io = nullptr;
#endif
            {
                tt::SysvScopedLock l(lock_);
                if (shutdown_) return MF_E_SHUTDOWN;
                shutdown_ = true;
                clock.swap(clock_);
                sink_q = event_queue_;
                queues = snapshot_queues_locked();
                if (io_busy_) {
                    if (io_tid_ == tt_fiber_id()) {
                        /* Reentrant Shutdown from inside IMFByteStream callback: defer muxer/bs teardown until FFmpeg unwinds */
                        close_pending_ = true;
                    } else {
                        while (io_busy_ && !tt_process_only_exiter()) tt_cond_wait_look(&io_cond_, &lock_);
                        if (!io_busy_) {
                            detach_muxer_locked(
#ifdef TT_HAVE_FFMPEG
                                &fmt, &io
#endif
                            );
                            bs.swap(bs_);
                        }
                    }
                } else {
                    detach_muxer_locked(
#ifdef TT_HAVE_FFMPEG
                        &fmt, &io
#endif
                    );
                    bs.swap(bs_);
                }
            }
            if (sink_q) { sink_q.get()->Shutdown(); sink_q.reset(); }
            for (const auto &q : queues) q.get()->Shutdown();
#ifdef TT_HAVE_FFMPEG
            archive_free_ffmpeg(fmt, io);
#endif
        }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        hold_comref(refs, bs);
        auto *clk_b = hold_comref(refs, clock);
        if (clk_b) { { tt::AppCall app; clk_b->ptr->RemoveClockStateSink(&clock_sink_); } refs.undo(clk_b); }
        return S_OK;
    }

    /* ---- IMFFinalizableMediaSink ---- */
    HRESULT WINAPI BeginFinalize(IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb) return E_POINTER;
#ifdef TT_HAVE_FFMPEG
        drain_retired_archive_ffmpeg();
        ArchiveFfmpegRetire *rnode = new (std::nothrow) ArchiveFfmpegRetire();
        if (!rnode) return E_OUTOFMEMORY;
#endif
        tt::UnwindUndo u_host(nullptr, io_unwound_host, /*at_end=*/true);
        tt::UnwindUndo u_guest(nullptr, io_unwound_guest, /*at_end=*/false);
        {
            tt::SysvScopedLock l(lock_);
            uint64_t self = tt_fiber_id();
            while (io_busy_ && !tt_process_only_exiter()) {
                if (io_tid_ == self) {
#ifdef TT_HAVE_FFMPEG
                    delete rnode;
#endif
                    return MF_E_INVALIDREQUEST;
                }
                tt_cond_wait_look(&io_cond_, &lock_);
            }
            if (io_busy_ || shutdown_ || finalized_ ||
                (kind_ == ARCHIVE_WAVE && !tt::try_vec_grow(io_types_, streams_.size()))) {
                HRESULT err = (io_busy_ || shutdown_) ? MF_E_SHUTDOWN :
                              finalized_ ? MF_E_INVALIDREQUEST : E_OUTOFMEMORY;
#ifdef TT_HAVE_FFMPEG
                delete rnode;
#endif
                return err;
            }
            finalized_ = true;
            io_busy_ = true;
            io_tid_ = self;
            io_bs_ = bs_;
#ifdef TT_HAVE_FFMPEG
            io_retire_node_ = rnode;
#endif
            if (kind_ == ARCHIVE_WAVE) {
                io_types_.clear();
                for (auto *st : streams_) io_types_.push_back(st->current_);
            }
            AddRef();
            u_host.held(this);
            u_guest.held(this);
        }

        HRESULT fin_hr = S_OK;
        if (kind_ == ARCHIVE_WAVE) {
            fin_hr = wav_finalize_unlocked(io_bs_.get(), io_types_);
        } else {
#ifdef TT_HAVE_FFMPEG
            if (fmt_ && header_written_ && !trailer_written_) {
                if (av.av_write_trailer(fmt_) < 0) fin_hr = E_FAIL;
                trailer_written_ = true;
            }
#endif
        }
        if (io_bs_) { tt::AppCall app; io_bs_.get()->Flush(); }
        release_io_and_cleanup(&u_guest, &u_host);

        IMFAsyncResult_ *res = nullptr;
        HRESULT hr = tt_mf_create_async_result(nullptr, cb, state, &res);
        if (hr < 0) return hr;
        res->SetStatus(fin_hr);
        hr = tt_mf_invoke(res);
        res->Release();
        return hr;
    }
    HRESULT WINAPI EndFinalize(IMFAsyncResult_ *result) override
    {
        if (!result) return E_POINTER;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        if (!tt_probe_com_iface(result, 5, true)) return E_INVALIDARG;
        tt::AppCall app;
        return result->GetStatus();
    }
};

HRESULT WINAPI ArchiveTypeHandler::QueryInterface(const GUID &iid, void **out) { return stream_->QueryInterface(iid, out); }
ULONG WINAPI ArchiveTypeHandler::AddRef() { return stream_->AddRef(); }
ULONG WINAPI TT_NOSP ArchiveTypeHandler::Release() { return stream_->Release(); }

HRESULT WINAPI ArchiveTypeHandler::IsMediaTypeSupported(IMFMediaType_ *type, IMFMediaType_ **closest)
{
    if (closest && !tt::com_clear(closest)) return E_POINTER;
    if (!type) return E_POINTER;
    {
        tt::SysvScopedLock l(stream_->sink_->lock_);
        if (stream_->sink_->shutdown_) return MF_E_SHUTDOWN;
        if (stream_->removed_) return MF_E_STREAMSINK_REMOVED;
    }
    if (!tt_probe_com_iface(type, 11, true)) return E_INVALIDARG;
    return archive_type_supported(stream_->sink_->kind_, stream_->major_, type) ? S_OK : MF_E_INVALIDMEDIATYPE;
}
HRESULT WINAPI ArchiveTypeHandler::GetMediaTypeCount(DWORD *n)
{
    if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
    {
        tt::ScopedLock l(stream_->sink_->lock_);
        if (stream_->sink_->shutdown_) return MF_E_SHUTDOWN;
        if (stream_->removed_) return MF_E_STREAMSINK_REMOVED;
    }
    return tt::com_poke_u32_ms((uint32_t *)n, 1u) ? S_OK : E_POINTER;
}
TT_NOSP HRESULT WINAPI ArchiveTypeHandler::GetMediaTypeByIndex(DWORD i, IMFMediaType_ **type)
{
    if (__builtin_expect(!type, 0)) return E_POINTER;
    if (!tt::com_clear(type)) return E_POINTER;
    tt::ComBox<IMFMediaType_> cur;
    {
        tt::SysvScopedLock l(stream_->sink_->lock_);
        if (stream_->sink_->shutdown_) return MF_E_SHUTDOWN;
        if (stream_->removed_) return MF_E_STREAMSINK_REMOVED;
        if (i > 0) return MF_E_NO_MORE_TYPES;
        cur = stream_->current_;
    }
    if (cur) return tt::com_publish_owned(type, cur.export_ref());
    IMFMediaType_ *mt = nullptr;
    HRESULT hr = tt_mf_create_media_type(&mt);
    if (hr < 0) return hr;
    mt->SetGUID(MF_MT_MAJOR_TYPE, stream_->major_);
    ArchiveKind kind = stream_->sink_->kind_;
    if (kind == ARCHIVE_MP3) mt->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_MP3);
    else if (kind == ARCHIVE_AC3) mt->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_Dolby_AC3_s);
    else if (kind == ARCHIVE_ADTS) mt->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_AAC);
    else if (kind == ARCHIVE_WAVE) mt->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_PCM);
    else if (stream_->video_) mt->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_H264);
    else mt->SetGUID(MF_MT_SUBTYPE, MFAudioFormat_AAC);
    return tt::com_publish_owned(type, mt);
}
HRESULT WINAPI ArchiveTypeHandler::SetCurrentMediaType(IMFMediaType_ *type)
{
    if (!type || !tt_probe_com_iface(type, 33, true)) return E_POINTER;
    if (!archive_type_supported(stream_->sink_->kind_, stream_->major_, type)) return MF_E_INVALIDMEDIATYPE;
    tt::ComBox<IMFMediaType_> next = ArchiveStreamSink::clone_mt_unlocked(type), old;
    if (!next) return E_OUTOFMEMORY;
    HRESULT hr = S_OK;
    {
        tt::SysvScopedLock l(stream_->sink_->lock_);
        if (stream_->sink_->shutdown_) { hr = MF_E_SHUTDOWN; }
        else if (stream_->removed_) { hr = MF_E_STREAMSINK_REMOVED; }
        else if (stream_->sink_->finalized_ || stream_->sink_->mux_active_) { hr = MF_E_INVALIDREQUEST; }
        else {
            old.swap(stream_->current_);
            stream_->current_.swap(next);
        }
    }
    return hr;
}
HRESULT WINAPI ArchiveTypeHandler::GetCurrentMediaType(IMFMediaType_ **type)
{
    if (!tt::com_clear(type)) return E_POINTER;
    tt::ComBox<IMFMediaType_> cur;
    {
        tt::ScopedLock l(stream_->sink_->lock_);
        if (stream_->sink_->shutdown_) return MF_E_SHUTDOWN;
        if (stream_->removed_) return MF_E_STREAMSINK_REMOVED;
        if (!stream_->current_) return MF_E_NOT_INITIALIZED;
        cur = stream_->current_;
    }
    return tt::com_publish_owned(type, cur.export_ref());
}
HRESULT WINAPI TT_NOSP ArchiveTypeHandler::GetMajorType(GUID *major)
{
    if (!major || !tt_mem_writable(major, sizeof(*major))) return E_POINTER;
    GUID g;
    {
        tt::ScopedLock l(stream_->sink_->lock_);
        if (stream_->sink_->shutdown_ || stream_->removed_) return MF_E_STREAMSINK_REMOVED;
        g = stream_->major_;
    }
    return tt_poke_copy(major, &g, sizeof(g)) ? S_OK : E_POINTER;
}

HRESULT WINAPI ArchiveSinkGetService::QueryInterface(const GUID &iid, void **out) { return sink_->QueryInterface(iid, out); }
ULONG WINAPI ArchiveSinkGetService::AddRef() { return sink_->AddRef(); }
ULONG WINAPI TT_NOSP ArchiveSinkGetService::Release() { return sink_->Release(); }
HRESULT WINAPI ArchiveSinkGetService::GetService(const GUID &service, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *pservice = tt_refiid_ptr(service);
    const GUID *piid = tt_refiid_ptr(iid);
    if (!pservice || !piid || !tt_mem_readable(pservice, sizeof(GUID)) || !tt_mem_readable(piid, sizeof(GUID)))
        return E_INVALIDARG;
    {
        tt::ScopedLock l(sink_->lock_);
        if (sink_->shutdown_) return MF_E_SHUTDOWN;
    }
    return MF_E_UNSUPPORTED_SERVICE;
}

HRESULT WINAPI ArchiveSinkEventGen::QueryInterface(const GUID &iid, void **out) { return sink_->QueryInterface(iid, out); }
ULONG WINAPI ArchiveSinkEventGen::AddRef() { return sink_->AddRef(); }
ULONG WINAPI TT_NOSP ArchiveSinkEventGen::Release() { return sink_->Release(); }
HRESULT WINAPI ArchiveSinkEventGen::GetEvent(DWORD flags, IMFMediaEvent_ **ev)
{
    tt::ComBox<IMFMediaEventQueue_> q;
    { tt::ScopedLock l(sink_->lock_); if (sink_->shutdown_) return MF_E_SHUTDOWN; q = sink_->event_queue_; }
    return q ? q.get()->GetEvent(flags, ev) : MF_E_SHUTDOWN;
}
HRESULT WINAPI ArchiveSinkEventGen::BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    tt::ComBox<IMFMediaEventQueue_> q;
    { tt::ScopedLock l(sink_->lock_); if (sink_->shutdown_) return MF_E_SHUTDOWN; q = sink_->event_queue_; }
    return q ? q.get()->BeginGetEvent(cb, state) : MF_E_SHUTDOWN;
}
HRESULT WINAPI ArchiveSinkEventGen::EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev)
{
    tt::ComBox<IMFMediaEventQueue_> q;
    { tt::ScopedLock l(sink_->lock_); if (sink_->shutdown_) return MF_E_SHUTDOWN; q = sink_->event_queue_; }
    return q ? q.get()->EndGetEvent(res, ev) : MF_E_SHUTDOWN;
}
HRESULT WINAPI ArchiveSinkEventGen::QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *v)
{
    tt::ComBox<IMFMediaEventQueue_> q;
    { tt::ScopedLock l(sink_->lock_); if (sink_->shutdown_) return MF_E_SHUTDOWN; q = sink_->event_queue_; }
    return q ? q.get()->QueueEventParamVar(type, ext, status, v) : MF_E_SHUTDOWN;
}

HRESULT WINAPI ArchiveStreamSink::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (guid_eq(*piid, IID_IMFMediaTypeHandler))
        return tt::com_publish(out, static_cast<IMFMediaTypeHandler_ *>(&type_handler_), this);
    return qi(*piid, out, { &IID_IMFMediaEventGenerator, &IID_IMFStreamSink });
}
ULONG WINAPI ArchiveStreamSink::AddRef() { return sink_->AddRef(); }
ULONG WINAPI TT_NOSP ArchiveStreamSink::Release() { return sink_->Release(); }
HRESULT WINAPI ArchiveStreamSink::GetMediaSink(IMFMediaSink_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    {
        tt::ScopedLock l(sink_->lock_);
        if (sink_->shutdown_ || removed_) return MF_E_STREAMSINK_REMOVED;
        sink_->grab_ref();
    }
    return tt::com_publish_owned(out, sink_);
}
HRESULT WINAPI ArchiveStreamSink::GetIdentifier(DWORD *id)
{
    if (!id) return E_POINTER;
    DWORD v;
    {
        tt::ScopedLock l(sink_->lock_);
        if (sink_->shutdown_ || removed_) return MF_E_STREAMSINK_REMOVED;
        v = id_;
    }
    return tt::com_poke_u32_ms((uint32_t *)id, v) ? S_OK : E_POINTER;
}
HRESULT WINAPI ArchiveStreamSink::GetMediaTypeHandler(IMFMediaTypeHandler_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    {
        tt::ScopedLock l(sink_->lock_);
        if (sink_->shutdown_ || removed_) return MF_E_STREAMSINK_REMOVED;
        AddRef();
    }
    return tt::com_publish_owned(out, static_cast<IMFMediaTypeHandler_ *>(&type_handler_), this);
}
HRESULT WINAPI ArchiveStreamSink::ProcessSample(IMFSample_ *sample)
{
    if (!sample) return E_POINTER;
    {
        tt::SysvScopedLock l(sink_->lock_);
        if (sink_->shutdown_ || removed_) return MF_E_STREAMSINK_REMOVED;
        if (sink_->finalized_ || sink_->state_ == ArchiveMediaSink::STOPPED) return MF_E_INVALIDREQUEST;
        if (!current_) return MF_E_INVALIDMEDIATYPE;
    }
    if (!tt_probe_com_iface(sample, 42, true)) return E_INVALIDARG;
    /* Extract sample payload & metadata unlocked before acquiring I/O serialization */
    sink_->AddRef();
    tt::CallRefs refs;
    refs.hold(sink_, [](void *p) { static_cast<ArchiveMediaSink *>(p)->Release(); });
    auto *data = new (std::nothrow) ArchiveSampleData();
    if (!data) return E_OUTOFMEMORY;
    refs.hold(data, [](void *p) { delete static_cast<ArchiveSampleData *>(p); });
    IMFMediaBuffer_ *buf = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = sample->ConvertToContiguousBuffer(&buf); }
    if (hr < 0 || !buf) return hr < 0 ? hr : E_FAIL;
    refs.hold(buf, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
    if (!tt_probe_com_iface(buf, 5, true)) return E_INVALIDARG;
    BYTE *p = nullptr;
    DWORD len = 0;
    { tt::AppCall app; hr = buf->Lock(&p, nullptr, &len); }
    if (hr < 0) return hr;
    refs.hold(buf, [](void *o) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(o)->Unlock(); });
#ifdef TT_HAVE_FFMPEG
    constexpr DWORD MAX_PKT = (DWORD)(INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE);
#else
    constexpr DWORD MAX_PKT = (DWORD)INT_MAX;
#endif
    if ((len && (!p || !tt_mem_readable(p, len))) || len > MAX_PKT) return E_INVALIDARG;
    if (len && !data->bytes.append(p, len)) return E_OUTOFMEMORY;
    refs.undo(buf);
    refs.undo(buf);

    {
        tt::AppCall app;
        sample->GetSampleTime(&data->time);
        if (sample->GetSampleDuration(&data->duration) < 0) data->duration = 0;
    }
    UINT clean = 0;
    data->clean = (with_sg(MFSampleExtension_CleanPoint, [&](const GUID &g) { tt::AppCall app; return sample->GetUINT32(g, &clean); }) >= 0 && clean != 0);
    data->has_dts = (with_sg(MFSampleExtension_DecodeTimestamp, [&](const GUID &g) { tt::AppCall app; return sample->GetUINT64(g, &data->dts); }) >= 0);

    hr = sink_->write_sample(this, *data);
    refs.undo(data);
    if (hr >= 0) {
        tt::ComBox<IMFMediaEventQueue_> q;
        {
            tt::SysvScopedLock l(sink_->lock_);
            if (!sink_->shutdown_ && !sink_->finalized_ && sink_->state_ == ArchiveMediaSink::RUNNING && qref_)
                q = qref_;
        }
        if (q) {
            static const GUID null = {};
            q.get()->QueueEventParamVar(MEStreamSinkRequestSample, null, S_OK, nullptr);
        }
    }
    return hr;
}
HRESULT WINAPI ArchiveStreamSink::PlaceMarker(DWORD type, const PROPVARIANT *value, const PROPVARIANT *context)
{
    (void)value;
    if (type > MFSTREAMSINK_MARKER_EVENT) return E_INVALIDARG;
    PROPVARIANT ctx = {};
    if (context) {
        HRESULT hr = prop_copy(&ctx, context);
        if (hr < 0) return hr;
    }
    tt::ComBox<IMFMediaEventQueue_> q;
    HRESULT hr = S_OK;
    {
        tt::SysvScopedLock l(sink_->lock_);
        if (sink_->shutdown_ || removed_) hr = MF_E_STREAMSINK_REMOVED;
        else if (qref_) q = qref_;
    }
    if (q) {
        static const GUID null = {};
        hr = q.get()->QueueEventParamVar(MEStreamSinkMarker, null, S_OK, context ? &ctx : nullptr);
    }
    if (context) prop_clear(&ctx);
    return hr;
}
HRESULT WINAPI ArchiveStreamSink::Flush()
{
    tt::ScopedLock l(sink_->lock_);
    if (sink_->shutdown_ || removed_) return MF_E_STREAMSINK_REMOVED;
    return S_OK;
}

HRESULT WINAPI ArchiveClockSink::QueryInterface(const GUID &iid, void **out) { return sink_->QueryInterface(iid, out); }
ULONG WINAPI ArchiveClockSink::AddRef() { return sink_->destroying_ ? 1 : sink_->AddRef(); }
ULONG WINAPI TT_NOSP ArchiveClockSink::Release() { return sink_->destroying_ ? 1 : sink_->Release(); }
HRESULT WINAPI ArchiveClockSink::OnClockStart(LONGLONG, LONGLONG)
{
    std::vector<tt::ComBox<IMFMediaEventQueue_>> qs;
    {
        tt::SysvScopedLock l(sink_->lock_);
        if (sink_->shutdown_) return MF_E_SHUTDOWN;
        sink_->state_ = ArchiveMediaSink::RUNNING;
        qs = sink_->snapshot_queues_locked();
    }
    static const GUID null = {};
    for (const auto &q : qs) {
        q.get()->QueueEventParamVar(MEStreamSinkStarted, null, S_OK, nullptr);
        for (int i = 0; i < 4; i++) q.get()->QueueEventParamVar(MEStreamSinkRequestSample, null, S_OK, nullptr);
    }
    return S_OK;
}
HRESULT WINAPI ArchiveClockSink::OnClockStop(LONGLONG)
{
    std::vector<tt::ComBox<IMFMediaEventQueue_>> qs;
    {
        tt::SysvScopedLock l(sink_->lock_);
        if (sink_->shutdown_) return MF_E_SHUTDOWN;
        sink_->state_ = ArchiveMediaSink::STOPPED;
        qs = sink_->snapshot_queues_locked();
    }
    static const GUID null = {};
    for (const auto &q : qs)
        q.get()->QueueEventParamVar(MEStreamSinkStopped, null, S_OK, nullptr);
    return S_OK;
}
HRESULT WINAPI ArchiveClockSink::OnClockPause(LONGLONG)
{
    std::vector<tt::ComBox<IMFMediaEventQueue_>> qs;
    {
        tt::SysvScopedLock l(sink_->lock_);
        if (sink_->shutdown_) return MF_E_SHUTDOWN;
        sink_->state_ = ArchiveMediaSink::PAUSED;
        qs = sink_->snapshot_queues_locked();
    }
    static const GUID null = {};
    for (const auto &q : qs)
        q.get()->QueueEventParamVar(MEStreamSinkPaused, null, S_OK, nullptr);
    return S_OK;
}
HRESULT WINAPI ArchiveClockSink::OnClockRestart(LONGLONG)
{
    std::vector<tt::ComBox<IMFMediaEventQueue_>> qs;
    {
        tt::SysvScopedLock l(sink_->lock_);
        if (sink_->shutdown_) return MF_E_SHUTDOWN;
        sink_->state_ = ArchiveMediaSink::RUNNING;
        qs = sink_->snapshot_queues_locked();
    }
    static const GUID null = {};
    for (const auto &q : qs) {
        q.get()->QueueEventParamVar(MEStreamSinkStarted, null, S_OK, nullptr);
        for (int i = 0; i < 2; i++) q.get()->QueueEventParamVar(MEStreamSinkRequestSample, null, S_OK, nullptr);
    }
    return S_OK;
}
HRESULT WINAPI ArchiveClockSink::OnClockSetRate(LONGLONG, float rate)
{
    std::vector<tt::ComBox<IMFMediaEventQueue_>> qs;
    {
        tt::SysvScopedLock l(sink_->lock_);
        if (sink_->shutdown_) return MF_E_SHUTDOWN;
        qs = sink_->snapshot_queues_locked();
    }
    static const GUID null = {};
    PROPVARIANT pv = {};
    pv.vt = VT_R4;
    pv.fltVal = rate;
    for (const auto &q : qs)
        q.get()->QueueEventParamVar(MEStreamSinkRateChanged, null, S_OK, &pv);
    return S_OK;
}

static bool mf_com_ready()
{
    return tt_mf_started() || tt_com_apartment() >= 0;
}

}   /* namespace */

HRESULT tt_mfx_create_av_sink(ArchiveKind kind, IMFByteStream_ *bs, IMFMediaType_ *video, IMFMediaType_ *audio, bool types_required, IMFMediaSink_ **out)
{
    (void)types_required;
    if (!mf_com_ready()) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    /* Win11 (RUN18 part J, p19_sweep220): every refusal leaves *out untouched; types checked before stream
     * writability; non-writable (memory) byte streams fail with E_INVALIDARG; NULL,NULL on writable stream succeeds. */
    if (!bs) return E_POINTER;
    if (video && !tt_probe_com_iface(video, 11, true)) return E_INVALIDARG;
    if (audio && !tt_probe_com_iface(audio, 11, true)) return E_INVALIDARG;
    if (video && !archive_type_supported(kind, MFMediaType_Video, video)) return MF_E_INVALIDMEDIATYPE;
    if (audio && !archive_type_supported(kind, MFMediaType_Audio, audio)) return MF_E_INVALIDMEDIATYPE;
    if (!tt_probe_com_iface(bs, 17, true)) return E_INVALIDARG;
    DWORD bscaps = 0;
    HRESULT chr;
    { tt::AppCall app; chr = bs->GetCapabilities(&bscaps); }
    if (chr < 0 || !(bscaps & 2u /* MFBYTESTREAM_IS_WRITABLE */)) return E_INVALIDARG;
    ArchiveMediaSink *sink = new (std::nothrow) ArchiveMediaSink(kind, bs);
    if (!sink) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(sink);
    if (video && !sink->add_fixed_stream(MFMediaType_Video, video, 1)) return E_OUTOFMEMORY;
    if (audio && !sink->add_fixed_stream(MFMediaType_Audio, audio, 2)) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFMediaSink_ *>(sink))) return E_POINTER;
    refs.give(sink);
    return S_OK;
}

static HRESULT create_audio_archive_sink(ArchiveKind kind, IMFByteStream_ *bs, IMFMediaType_ *audio, bool audio_required, IMFMediaSink_ **out)
{
    if (!mf_com_ready()) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!bs && kind == ARCHIVE_MP3) tt_raise_av();   /* Win11: the stream is used unchecked */
    if (!bs || (audio_required && !audio)) return kind == ARCHIVE_ADTS ? E_INVALIDARG : E_POINTER;
    if (!tt_probe_com_iface(bs, 17, true)) return E_INVALIDARG;
    if (audio && !tt_probe_com_iface(audio, 11, true)) return E_INVALIDARG;
    if (audio && !archive_type_supported(kind, MFMediaType_Audio, audio)) return MF_E_INVALIDMEDIATYPE;
    ArchiveMediaSink *sink = new (std::nothrow) ArchiveMediaSink(kind, bs);
    if (!sink) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(sink);
    if (!sink->add_fixed_stream(MFMediaType_Audio, audio, kind == ARCHIVE_WAVE ? 1 : 0)) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFMediaSink_ *>(sink))) return E_POINTER;
    refs.give(sink);
    return S_OK;
}

static WINAPI HRESULT tt_MFCreateMPEG4MediaSink(IMFByteStream_ *bs, IMFMediaType_ *video, IMFMediaType_ *audio, IMFMediaSink_ **out)
{
    return tt_mfx_create_av_sink(ARCHIVE_MPEG4, bs, video, audio, true, out);
}
static WINAPI HRESULT tt_MFCreateFMPEG4MediaSink(IMFByteStream_ *bs, IMFMediaType_ *video, IMFMediaType_ *audio, IMFMediaSink_ **out)
{
    return tt_mfx_create_av_sink(ARCHIVE_FMPEG4, bs, video, audio, true, out);
}
static WINAPI HRESULT tt_MFCreate3GPMediaSink(IMFByteStream_ *bs, IMFMediaType_ *video, IMFMediaType_ *audio, IMFMediaSink_ **out)
{
    return tt_mfx_create_av_sink(ARCHIVE_3GP, bs, video, audio, true, out);
}
static WINAPI HRESULT tt_MFCreateMP3MediaSink(IMFByteStream_ *bs, IMFMediaSink_ **out)
{
    return create_audio_archive_sink(ARCHIVE_MP3, bs, nullptr, false, out);
}
static WINAPI HRESULT tt_MFCreateAC3MediaSink(IMFByteStream_ *bs, IMFMediaType_ *audio, IMFMediaSink_ **out)
{
    return create_audio_archive_sink(ARCHIVE_AC3, bs, audio, true, out);
}
static WINAPI HRESULT tt_MFCreateADTSMediaSink(IMFByteStream_ *bs, IMFMediaType_ *audio, IMFMediaSink_ **out)
{
    return create_audio_archive_sink(ARCHIVE_ADTS, bs, audio, true, out);
}
static WINAPI HRESULT tt_MFCreateWAVEMediaSink(IMFByteStream_ *bs, IMFMediaType_ *audio, IMFMediaSink_ **out)
{
    return create_audio_archive_sink(ARCHIVE_WAVE, bs, audio, true, out);
}

static void mfsinks_drain_retired(void)
{
    tt_mfsinks::Sink::RenderToken::drain_retired_host_only();
#ifdef TT_HAVE_FFMPEG
    ArchiveMediaSink::drain_retired_archive_ffmpeg();
#endif
}
TT_RETIRE_DRAIN_HOOK(g_mfsinks_drain_hook, mfsinks_drain_retired)
void tt_mfsinks::Sink::RenderToken::mark_drain_hook()
{
    tt_retire_drain_mark(&g_mfsinks_drain_hook);
}
void tt_mfsinks::Sink::RenderToken::repush_list(void *p)
{
    auto *list = static_cast<RenderToken *>(p);
    if (!list) return;
    RenderToken *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    RenderToken *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_mfsinks_drain_hook);
}
void tt_mfsinks::Sink::RenderToken::retire()
{
    RenderToken *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
    do { next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_head, &h, this, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_mfsinks_drain_hook);
}
#ifdef TT_HAVE_FFMPEG
void ArchiveMediaSink::mark_drain_hook()
{
    tt_retire_drain_mark(&g_mfsinks_drain_hook);
}
void ArchiveMediaSink::repush_archive_ffmpeg_list(void *p)
{
    auto *list = static_cast<ArchiveFfmpegRetire *>(p);
    if (!list) return;
    ArchiveFfmpegRetire *tail = list;
    while (tail->next) tail = tail->next;
    ArchiveFfmpegRetire *h = __atomic_load_n(&g_archive_ffmpeg_retired, __ATOMIC_RELAXED);
    do { tail->next = h; }
    while (!__atomic_compare_exchange_n(&g_archive_ffmpeg_retired, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_mfsinks_drain_hook);
}
void ArchiveMediaSink::retire_archive_ffmpeg(ArchiveFfmpegRetire *n)
{
    if (!n) return;
    ArchiveFfmpegRetire *h = __atomic_load_n(&g_archive_ffmpeg_retired, __ATOMIC_RELAXED);
    do { n->next = h; }
    while (!__atomic_compare_exchange_n(&g_archive_ffmpeg_retired, &h, n, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_mfsinks_drain_hook);
}
#endif

TT_EXPORTS("mf", mf_sinks,
    TT_X(MFCreateSampleGrabberSinkActivate), TT_X(MFCreateAudioRenderer), TT_X(MFCreateAudioRendererActivate),
    TT_X(MFCreateVideoRendererActivate), TT_X(MFCreateVideoRenderer),
    TT_X(MFCreateMPEG4MediaSink), TT_X(MFCreateFMPEG4MediaSink), TT_X(MFCreate3GPMediaSink),
    TT_X(MFCreateMP3MediaSink), TT_X(MFCreateAC3MediaSink), TT_X(MFCreateADTSMediaSink))
TT_EXPORTS("mfsrcsnk", mfsrcsnk_sinks, TT_X(MFCreateWAVEMediaSink))
