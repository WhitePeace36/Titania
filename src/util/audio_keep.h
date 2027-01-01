/*
 * A sound stream that outlives its device, for the APIs above WASAPI whose programs never see AUDCLNT_E_DEVICE_INVALIDATED
 * (DirectSound, waveOut, waveIn, the Media Foundation audio renderer).
 *
 * Windows: "high-level platform APIs that use Core Audio APIs, such as Media Foundation, DirectSound, and Wave APIs, implement
 * the stream routing feature by handling stream switching from an existing device to a new default audio endpoint"
 * (learn.microsoft.com, Core Audio, "Stream Routing Implementation Considerations"). What they do while there is no device, and
 * with a stream on a device the program chose, is not documented. Here: a stand-in plays silence, or records it, by the clock,
 * so that positions, notifications and returned buffers go on in real time, and another thread opens the stream again (that
 * can take seconds when the server hangs): the default device of the moment, or the chosen one once it is there again.
 *
 * The thread that feeds the stream calls renew() after a call answered AUDCLNT_E_DEVICE_INVALIDATED (lost), and then every
 * round while active(): the stand-in signals no event, so that thread wakes by itself every 10 ms.
 */
#ifndef TT_AUDIO_KEEP_H
#define TT_AUDIO_KEEP_H

#include "../wasapi_com.h"
#include "guest_copy.h"
#include "titania.h"
#include <unistd.h>
#include <algorithm>
#include <new>

extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);   /* process.cpp: skips DLL_THREAD_ATTACH/DETACH */
extern "C" bool tt_audio_exiting(void);                                       /* audio_pw.cpp: true once process/audio teardown starts */
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */

namespace tt {

constexpr HRESULT AUDIO_DEVICE_LOST = (HRESULT)0x88890004;   /* AUDCLNT_E_DEVICE_INVALIDATED */

/* how a shared stream is opened, the first time and again */
struct AudioSpec {
    tt_wasapi::IMMDevice *dev = nullptr;   /* the device the program chose (a reference); null: the default one */
    int flow = tt_wasapi::eRender, role = 0;
    DWORD flags = 0;
    REFERENCE_TIME dur = 0;
    tt_wasapi::WAVEFORMATEXTENSIBLE fmt = {};
    GUID session = {};
    HANDLE event = nullptr;
    bool rests = false;                    /* tt_audio_client_rests */

    /* without the event: the thread that opens again may outlive it */
    HRESULT open(tt_wasapi::IAudioClient **client, void **service) const
    {
        if (tt_audio_exiting()) return AUDIO_DEVICE_LOST;
        tt_wasapi::IMMDevice *d = dev;
        tt_wasapi::IAudioClient *c = nullptr;
        if (d) d->AddRef();
        else {
            tt_wasapi::IMMDeviceEnumerator *en = nullptr;
            if (tt_com_create(tt_wasapi::CLSID_MMDeviceEnumerator, tt_wasapi::IID_IMMDeviceEnumerator, (void **)&en) != S_OK || !en) return E_FAIL;
            en->GetDefaultAudioEndpoint(flow, role, &d);
            en->Release();
            if (!d) return E_FAIL;
        }
        GUID iid_ac = tt_wasapi::IID_IAudioClient;
        asm volatile("" : "+m"(iid_ac));
        HRESULT hr = d->Activate(iid_ac, 1 /* CLSCTX_INPROC_SERVER */, nullptr, (void **)&c);
        d->Release();
        if (hr == S_OK) hr = c->Initialize(0 /* shared */, flags, dur, 0, &fmt.Format, &session);
        if (hr == S_OK) {
            GUID iid_svc = flow ? tt_wasapi::IID_IAudioCaptureClient : tt_wasapi::IID_IAudioRenderClient;
            asm volatile("" : "+m"(iid_svc));
            hr = c->GetService(iid_svc, service);
        }
        if (hr == S_OK && rests) tt_audio_client_rests(c);
        if (hr == S_OK) *client = c;
        else if (c) c->Release();
        return hr;
    }
};

/* the client and its render or capture service while there is no device */
class AudioStandIn final : public tt_wasapi::IAudioClient, public tt_wasapi::IAudioRenderClient, public tt_wasapi::IAudioCaptureClient {
    /* shared with the thread that opens the device again: nobody waits for it, it ends by itself */
    struct Opener {
        LONG refs = 2;
        int quit = 0, done = 0;   /* atomic */
        AudioSpec spec;
        tt_wasapi::IAudioClient *client = nullptr;
        void *service = nullptr;
        void unref()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) return;
            drop(client, service, spec.flow);
            if (spec.dev) spec.dev->Release();
            delete this;
        }
    };
    struct StandInLock {
        uint32_t w = 0;   /* 0=free, 1=held, 2=contended */
        static TT_COLD_FN void lock_slow(uint32_t *lk)
        {
            for (int spin = 0; spin < 40; spin++) {
                uint32_t v = __atomic_load_n(lk, __ATOMIC_RELAXED);
                if (v == 0u && __atomic_compare_exchange_n(lk, &v, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                    return;
                __builtin_ia32_pause();
            }
            for (;;) {
                if (__atomic_exchange_n(lk, 2u, __ATOMIC_ACQUIRE) == 0u) return;
                uintptr_t prev_futex = tt_blocked_futex;
                tt_blocked_futex = (uintptr_t)lk;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_blocked_futex = prev_futex;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_nosuspend_leave(); tt_nosuspend_enter();
                    continue;
                }
                if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_thread_has_teb()) {
                    /* Nested region (tt_nosuspend > 1): promote susp_in 2 -> 4 and ack monotonically. */
                    tt_thread *t = tt_current();
                    uint32_t two = 2u;
                    if (__atomic_compare_exchange_n(&t->susp_in, &two, 4u, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {
                        uint32_t req = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
                        uint32_t ack = __atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE);
                        while ((int32_t)(ack - req) < 0 &&
                               !__atomic_compare_exchange_n(&t->susp_ack, &ack, req, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) { }
                        tt_futex_wake(&t->susp_ack, 0x7FFFFFFF);
                    }
                }
                tt_futex_wait(lk, 2u, NULL);
                __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_blocked_futex = prev_futex;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            }
        }
        static TT_COLD_FN void unlock_wake(uint32_t *lk) { tt_futex_wake(lk, 1); }
        static TT_COLD_FN void nosuspend_leave_slow() { tt_nosuspend_leave_slow(); }
        __attribute__((always_inline)) void lock()
        {
            tt_nosuspend_enter();
            uint32_t z = 0;
            if (__builtin_expect(!__atomic_compare_exchange_n(&w, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
                lock_slow(&w);
        }
        __attribute__((always_inline)) void unlock()
        {
            if (__builtin_expect(__atomic_exchange_n(&w, 0u, __ATOMIC_RELEASE) != 1u, 0))
                unlock_wake(&w);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(--tt_nosuspend == 0, 1)) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (__builtin_expect(tt_suspend_pending != 0, 0))
                    nosuspend_leave_slow();
            }
        }
    };
    struct StandInGuard {
        StandInLock &l;
        __attribute__((always_inline)) explicit StandInGuard(StandInLock &m) : l(m) { l.lock(); }
        __attribute__((always_inline)) ~StandInGuard() { l.unlock(); }
        StandInGuard(const StandInGuard &) = delete;
        StandInGuard &operator=(const StandInGuard &) = delete;
    };
    static TT_COLD_FN void destroy(AudioStandIn *a) { delete a; }
    LONG refs_ = 1;
    StandInLock lock_;
    const UINT32 rate_, size_;
    const bool capture_;
    bool running_ = false;
    uint64_t base_ = 0, done_ = 0;   /* since when it runs, and the frames of that time that are in held_ */
    uint64_t held_;                  /* render: written, not yet played; capture: recorded, not yet read */
    BYTE *mem_;
    Opener *opener_ = nullptr;

    AudioStandIn(const AudioSpec &s, UINT32 held, UINT32 size)
        : rate_(s.fmt.Format.nSamplesPerSec), size_(size), capture_(s.flow != 0), held_(held), mem_((BYTE *)calloc(size, s.fmt.Format.nBlockAlign)) {}
    ~AudioStandIn()
    {
        if (opener_) { __atomic_store_n(&opener_->quit, 1, __ATOMIC_RELEASE); opener_->unref(); }
        free(mem_);
    }
    __attribute__((always_inline)) void advance()   /* lock_ held */
    {
        if (!running_) return;
        uint64_t now = tt_kuser_unbiased_time();
        uint64_t dt = now > base_ ? now - base_ : 0;
        uint64_t all = dt * rate_ / 10000000, n = all > done_ ? all - done_ : 0;
        done_ += n;
        held_ = capture_ ? std::min<uint64_t>(held_ + n, size_) : held_ > n ? held_ - n : 0;
    }
    static DWORD WINAPI open_again(void *p)
    {
        Opener *o = (Opener *)p;
        while (!__atomic_load_n(&o->quit, __ATOMIC_ACQUIRE) && !tt_audio_exiting()) {
            if (o->spec.open(&o->client, &o->service) == S_OK) { __atomic_store_n(&o->done, 1, __ATOMIC_RELEASE); break; }
            if (tt_audio_exiting()) break;
            usleep(200000);
        }
        o->unref();
        return 0;
    }

public:
    static void drop(tt_wasapi::IAudioClient *c, void *service, int flow)
    {
        if (service && flow) ((tt_wasapi::IAudioCaptureClient *)service)->Release();
        else if (service) ((tt_wasapi::IAudioRenderClient *)service)->Release();
        if (c) c->Release();
    }
    /* null: no memory or no thread */
    static AudioStandIn *create(const AudioSpec &s, bool again, UINT32 held, UINT32 size)
    {
        AudioStandIn *a = new (std::nothrow) AudioStandIn(s, held, size);
        if (!a) return nullptr;
        if (a->mem_ && !again) return a;
        Opener *o = a->mem_ ? new (std::nothrow) Opener() : nullptr;
        if (o) {
            o->spec = s;
            if (s.dev) s.dev->AddRef();
            DWORD err;
            if (HANDLE t = tt_thread_create_native((void *)open_again, o, &err)) {
                if (tt::Ref ho = tt::handle(t, TT_OBJ_THREAD))
                    tt_handle_close_if(t, ho.get());
                a->opener_ = o;
                return a;
            }
            o->refs = 1;
            o->unref();
        }
        delete a;
        return nullptr;
    }
    /* The device's own client, once it is open: started if this one runs, and with as much silence before the next sound as
     * was still to be played here, so that the position goes on without a step. If it is lost again, its next call says so. */
    bool take(HANDLE event, tt_wasapi::IAudioClient **client, void **service)
    {
        if (!opener_ || !__atomic_load_n(&opener_->done, __ATOMIC_ACQUIRE)) return false;
        std::swap(*client, opener_->client);
        std::swap(*service, opener_->service);
        if (event) (*client)->SetEventHandle(event);
        UINT32 held = 0, size = 0;
        BYTE *p;
        GetCurrentPadding(&held);
        (*client)->GetBufferSize(&size);
        held = std::min(held, size);
        if (!capture_ && held) {
            auto *r = (tt_wasapi::IAudioRenderClient *)*service;
            if (r->GetBuffer(held, &p) == S_OK) r->ReleaseBuffer(held, 2 /* AUDCLNT_BUFFERFLAGS_SILENT */);
        }
        if (running_) (*client)->Start();
        return true;
    }

    HRESULT WINAPI __attribute__((noinline, no_stack_protector)) QueryInterface(const GUID &, void **out) override
    {
        void *nul = nullptr;
        if (!out || !tt_poke_copy(out, &nul, sizeof(nul))) return E_POINTER;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetBufferSize(UINT32 *frames) override
    {
        UINT32 sz = size_;
        return (frames && tt_poke_copy(frames, &sz, sizeof(sz))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetCurrentPadding(UINT32 *frames) override
    {
        if (!frames) return E_POINTER;
        UINT32 h = 0;
        {
            StandInGuard l(lock_);
            advance();
            h = (UINT32)held_;
        }
        return tt_poke_copy(frames, &h, sizeof(h)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) Start() override
    {
        StandInGuard l(lock_);
        if (!running_) { running_ = true; base_ = tt_kuser_unbiased_time(); done_ = 0; }
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) Stop() override { StandInGuard l(lock_); advance(); running_ = false; return S_OK; }
    HRESULT WINAPI __attribute__((no_stack_protector)) Reset() override { StandInGuard l(lock_); held_ = 0; return S_OK; }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetBuffer(UINT32 frames, BYTE **data) override
    {
        StandInGuard l(lock_);
        advance();
        bool fits = frames <= size_ - held_;
        *data = fits ? mem_ : nullptr;
        return fits ? S_OK : (HRESULT)0x88890006 /* AUDCLNT_E_BUFFER_TOO_LARGE */;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) ReleaseBuffer(UINT32 frames, DWORD) override { StandInGuard l(lock_); held_ += frames; return S_OK; }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetNextPacketSize(UINT32 *frames) override   /* 10 ms each, as the engine */
    {
        StandInGuard l(lock_);
        advance();
        UINT32 packet = std::min(rate_ / 100, size_);
        *frames = held_ >= packet ? packet : 0;
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetBuffer(BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *, UINT64 *) override
    {
        GetNextPacketSize(frames);
        *data = mem_;
        *flags = 2 /* AUDCLNT_BUFFERFLAGS_SILENT */;
        return *frames ? S_OK : (HRESULT)0x08890001 /* AUDCLNT_S_BUFFER_EMPTY */;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) ReleaseBuffer(UINT32 frames) override { StandInGuard l(lock_); held_ -= frames; return S_OK; }
    /* not used by the owners of a stream once it is open */
    HRESULT WINAPI Initialize(int, DWORD, REFERENCE_TIME, REFERENCE_TIME, const tt_wasapi::WAVEFORMATEX *, const GUID *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetStreamLatency(REFERENCE_TIME *) override { return E_NOTIMPL; }
    HRESULT WINAPI IsFormatSupported(int, const tt_wasapi::WAVEFORMATEX *, tt_wasapi::WAVEFORMATEX **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMixFormat(tt_wasapi::WAVEFORMATEX **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDevicePeriod(REFERENCE_TIME *, REFERENCE_TIME *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetEventHandle(HANDLE) override { return E_NOTIMPL; }
    HRESULT WINAPI GetService(const GUID &, void **) override { return E_NOTIMPL; }
};

/* what the owner of a stream keeps next to its client and service */
class AudioKeep {
    AudioStandIn *stand_in_ = nullptr;   /* the owner's client now (its references) */
public:
    AudioSpec spec;
    AudioKeep() = default;
    ~AudioKeep() { if (spec.dev) spec.dev->Release(); }
    AudioKeep(const AudioKeep &) = delete;
    AudioKeep &operator=(const AudioKeep &) = delete;

    bool active() const { return stand_in_ != nullptr; }
    /* Lost: the stand-in for the client, with `held` frames to be played. Not lost: the device's client, if it is there.
     * True: the owner uses *client and *service from now on and releases its old ones (drop) without its locks.
     * running: is the stream started; nobody may change that until the new client is in place. again: open it again */
    bool renew(bool lost, bool running, UINT32 held, UINT32 size, tt_wasapi::IAudioClient **client, void **service, bool again = true)
    {
        if (tt_audio_exiting()) return false;
        if (!lost) {
            if (!stand_in_ || !stand_in_->take(spec.event, client, service)) return false;
            stand_in_ = nullptr;
            return true;
        }
        stand_in_ = AudioStandIn::create(spec, again, held, size);
        if (!stand_in_) return false;
        if (running) stand_in_->Start();
        stand_in_->AddRef();
        *client = stand_in_;
        *service = spec.flow ? (void *)static_cast<tt_wasapi::IAudioCaptureClient *>(stand_in_) : (void *)static_cast<tt_wasapi::IAudioRenderClient *>(stand_in_);
        return true;
    }
    static void drop(tt_wasapi::IAudioClient *c, void *service, int flow) { AudioStandIn::drop(c, service, flow); }
};

} // namespace tt

#endif
