/* dsound_capture.cpp: capture, full duplex, the COM classes, DirectSoundPrivate, the exports (split from dsound.cpp) */
#include "dsound_internal.h"
#include "util/sysv_lock.h"
#include "com_server.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_publish.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
#include <new>
#include <utility>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif


namespace tt_ds {

/* ------------------------------------------------------------------ capture */

class CaptureBuffer;
class CaptureNotify final : public TearOff<IDirectSoundNotify, CaptureBuffer> {
public:
    using TearOff::TearOff;
    HRESULT WINAPI SetNotificationPositions(DWORD count, const DSBPOSITIONNOTIFY *pos) override;
};

class CaptureBuffer final : public IDirectSoundCaptureBuffer {
public:
    LONG ref_ = 1, ifaces_ = 1;
    pthread_mutex_t ctrl_lock = PTHREAD_MUTEX_INITIALIZER;   /* serializes WASAPI Start/Stop/Reset; order: ctrl_lock -> lock */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    IAudioClient_ *client = nullptr;
    IAudioCaptureClient_ *cap = nullptr;
    tt::AudioKeep keep;   /* when the device goes away */
    HANDLE event = nullptr, quit = nullptr, thread = nullptr;
    BYTE *mem = nullptr;
    DWORD len = 0, block = 1, flags = 0, pos = 0;
    BYTE silence = 0;
    std::vector<BYTE> wfx;
    bool capturing = false, looping = false, running = false;
    std::vector<DSBPOSITIONNOTIFY> notifies;
    std::vector<HANDLE> pend;
    CaptureNotify notify_if{ this };

    CaptureBuffer() { (void)tt::try_vec_grow(pend, pend.size() + 64); }

    ~CaptureBuffer()
    {
        tt_heap_free(mem);
        pthread_mutex_destroy(&lock);
        pthread_mutex_destroy(&ctrl_lock);
    }
    static void close_handle_cb(void *p) { if (p) k32().CloseHandle((HANDLE)p); }
    static void release_com_cb(void *p) { if (p) static_cast<tt::IUnknown *>(p)->Release(); }
    static __attribute__((noinline, cold)) void WINAPI destroy(CaptureBuffer *b)
    {
        if (!b) return;
        if (b->thread && tt_process_only_exiter()) {
            /* ExitProcess already terminated the capture thread; skip join and teardown of thread-owned state */
            HANDLE th = std::exchange(b->thread, nullptr);
            k32().SetEvent(b->quit);
            k32().CloseHandle(th);
            return;
        }
        tt::UnwindUndo retry(b, [](void *p) { if (p && !tt_unwind_ending) CaptureBuffer::destroy(static_cast<CaptureBuffer *>(p)); });
        if (b->thread) {
            k32().SetEvent(b->quit);
            if (!tt_process_only_exiter())
                k32().WaitForSingleObject(b->thread, INFINITE);
            HANDLE th = std::exchange(b->thread, nullptr);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            k32().CloseHandle(th);
        }
        IAudioClient_ *cl = std::exchange(b->client, nullptr);
        IAudioCaptureClient_ *cp = std::exchange(b->cap, nullptr);
        IMMDevice_ *spec_dev = std::exchange(b->keep.spec.dev, nullptr);
        HANDLE ev = std::exchange(b->event, nullptr);
        HANDLE q = std::exchange(b->quit, nullptr);
        retry.end();
        delete b;
        tt::UnwindUndo u_q(q, close_handle_cb);
        tt::UnwindUndo u_ev(ev, close_handle_cb);
        tt::UnwindUndo u_dev(spec_dev, release_com_cb);
        tt::UnwindUndo u_cl(cl, release_com_cb);
        tt::UnwindUndo u_cp(cp, release_com_cb);
        if (cl) cl->Stop();
        if (cp) { u_cp.end(); cp->Release(); }
        if (cl) { u_cl.end(); cl->Release(); }
        if (spec_dev) { u_dev.end(); spec_dev->Release(); }
        if (ev) { u_ev.end(); k32().CloseHandle(ev); }
        if (q) { u_q.end(); k32().CloseHandle(q); }
    }
    void iface_up() { __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    void iface_down()
    {
        if (__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) return;
        destroy(this);
    }
    void queue(HANDLE h)
    {
        if (!h) return;
        if (pend.size() < pend.capacity() || tt::try_vec_grow(pend, pend.size() + 1)) { pend.push_back(h); return; }
        k32().SetEvent(h);
    }
    void take_pend_locked(std::vector<HANDLE> &out)
    {
        out.clear();
        if (!pend.empty()) out.swap(pend);
    }
    void stop_locked()
    {
        if (!capturing) return;
        capturing = false;
        for (const DSBPOSITIONNOTIFY &x : notifies) { if (x.dwOffset != DSBPN_OFFSETSTOP) break; queue(x.hEventNotify); }
    }
    void store(const BYTE *src, DWORD bytes, bool silent)   /* lock held */
    {
        DWORD from = pos, done = 0;
        bool ended = false;
        while (done < bytes) {
            DWORD n = len - pos < bytes - done ? len - pos : bytes - done;
            if (silent) memset(mem + pos, silence, n); else memcpy(mem + pos, src + done, n);
            done += n;
            pos += n;
            if (pos == len) { pos = 0; if (!looping) { ended = true; break; } }
        }
        Device *none = nullptr;
        (void)none;
        for (const DSBPOSITIONNOTIFY &x : notifies) {
            if (x.dwOffset == DSBPN_OFFSETSTOP) continue;
            uint64_t off = x.dwOffset >= from ? x.dwOffset - from : (uint64_t)x.dwOffset + len - from;
            if (done >= len || off < done) queue(x.hEventNotify);
        }
        if (ended) stop_locked();
    }
    void run()
    {
        HANDLE hs[2] = { quit, event };
        std::vector<HANDLE> hs_out;
        (void)tt::try_vec_grow(hs_out, hs_out.size() + 64);
        bool rests = true;   /* until Start, the last Release or the end of the device */
        for (tt_own_thread own;;) {
            if (k32().WaitForMultipleObjects(2, hs, FALSE, keep.active() ? 10 : rests ? INFINITE : 100) == 0) break;
            bool lost = false;
            hs_out.clear();
            {
                /* Serialize capture drain against Stop()'s Reset() in ctrl_lock -> lock order (H13A-5) */
                tt::SysvScopedLock cl_guard(ctrl_lock);
                IAudioClient_ *cl_stop = nullptr;
                {
                    tt::SysvScopedLock l(lock);
                    for (;;) {
                        BYTE *d = nullptr;
                        UINT32 n = 0;
                        DWORD f = 0;
                        HRESULT hr = cap->GetBuffer(&d, &n, &f, nullptr, nullptr);
                        lost = hr == tt::AUDIO_DEVICE_LOST;
                        if (hr != S_OK || !n) break;
                        if (capturing) store(d, n * block, f & 0x2 /* AUDCLNT_BUFFERFLAGS_SILENT */);
                        cap->ReleaseBuffer(n);
                        /* Non-looping capture ended: stop WASAPI after ReleaseBuffer so Reset() sees no pending packet */
                        if (!capturing && running) { cl_stop = client; break; }
                    }
                    if (!cl_stop) {
                        take_pend_locked(hs_out);
                        rests = !running;
                    }
                }
                if (cl_stop) {
                    cl_stop->Stop();
                    cl_stop->Reset();
                    tt::SysvScopedLock l(lock);
                    running = false;
                    take_pend_locked(hs_out);
                    rests = !running;
                }
            }
            for (HANDLE h : hs_out) k32().SetEvent(h);
            if (lost || keep.active()) renew(lost);
        }
    }
    /* the device went away (bug: the recording stood still for good), or it may be back */
    void renew(bool lost)
    {
        IAudioClient_ *c = nullptr;
        void *s = nullptr;
        {
            tt::SysvScopedLock cl_guard(ctrl_lock);
            if (!keep.renew(lost, running, 0, keep.spec.fmt.Format.nSamplesPerSec / 5 /* 200 ms */, &c, &s)) return;
            tt::SysvScopedLock l(lock);
            std::swap(c, client);
            void *old = cap;
            cap = (IAudioCaptureClient_ *)s;
            s = old;
        }
        if (lost) tt_log("dsound: the recording device went away; opening it again\n");
        keep.drop(c, s, 1);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_INVALIDARG;
        tt::IUnknown *r = nullptr;
        if (g == IID_IUnknown || g == IID_IDirectSoundCaptureBuffer || g == IID_IDirectSoundCaptureBuffer8) r = this;
        else if (g == IID_IDirectSoundNotify) r = &notify_if;
        if (!r) return E_NOINTERFACE;
        r->AddRef();
        if (!tt_com_qi_publish(out, r)) { r->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (r == 1) iface_up(); return (ULONG)r; }
    ULONG WINAPI Release() override
    {
        bool zero = false;
        ULONG r = dec_ref_cas(ref_, &zero);
        if (zero) iface_down();
        return r;
    }
    HRESULT WINAPI TT_NOSP GetCaps(DSCBCAPS *c) override
    {
        DWORD sz = 0;
        if (!c || !tt_peek_copy(&sz, &c->dwSize, sizeof(sz)) || sz < sizeof(DSCBCAPS)) return DSERR_INVALIDPARAM;
        DSCBCAPS out_c = {};
        out_c.dwSize = sz;
        out_c.dwFlags = flags;
        out_c.dwBufferBytes = len;
        out_c.dwReserved = 0;
        return tt_poke_copy(c, &out_c, sizeof(out_c)) ? DS_OK_ : DSERR_INVALIDPARAM;
    }
    [[gnu::noinline]] DWORD WINAPI TT_NOSP read_pos_locked()
    {
        tt::ScopedLock l(lock);
        return pos;
    }
    HRESULT WINAPI TT_NOSP GetCurrentPosition(DWORD *capture, DWORD *read) override
    {
        if ((capture && !tt_mem_writable(capture, sizeof(*capture))) ||
            (read && !tt_mem_writable(read, sizeof(*read))))
            return DSERR_INVALIDPARAM;
        DWORD p = read_pos_locked();
        if (capture && !tt::com_poke_u32_ms(capture, p)) return DSERR_INVALIDPARAM;
        if (read && !tt::com_poke_u32_ms(read, p)) return DSERR_INVALIDPARAM;
        return DS_OK_;
    }
    HRESULT WINAPI TT_NOSP GetFormat(WAVEFORMATEX *f, DWORD size, DWORD *written) override
    {
        return get_format(wfx.data(), (DWORD)wfx.size(), f, size, written);
    }
    HRESULT WINAPI TT_NOSP GetStatus(DWORD *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(*s))) return DSERR_INVALIDPARAM;
        DWORD st;
        {
            tt::ScopedLock l(lock);
            st = capturing ? DSCBSTATUS_CAPTURING | (looping ? (DWORD)DSCBSTATUS_LOOPING : 0u) : 0u;
        }
        return tt::com_poke_u32_ms(s, st) ? DS_OK_ : DSERR_INVALIDPARAM;
    }
    HRESULT WINAPI Initialize(IDirectSoundCapture *, const DSCBUFFERDESC *) override { return DSERR_ALREADYINITIALIZED; }
    HRESULT WINAPI TT_NOSP Lock(DWORD offset, DWORD bytes, void **p1, DWORD *n1, void **p2, DWORD *n2, DWORD lflags) override
    {
        if (!p1 || !n1) return DSERR_INVALIDPARAM;
        if (lflags & DSCBLOCK_ENTIREBUFFER) bytes = len;
        if (offset >= len || !bytes || bytes > len) return DSERR_INVALIDPARAM;
        if (!tt_mem_writable(p1, sizeof(*p1)) || !tt_mem_writable(n1, sizeof(*n1)) ||
            (p2 && !tt_mem_writable(p2, sizeof(*p2))) || (n2 && !tt_mem_writable(n2, sizeof(*n2))))
            return DSERR_INVALIDPARAM;
        void *v1 = mem + offset;
        DWORD s1 = bytes <= len - offset ? bytes : len - offset;
        void *v2 = bytes <= len - offset ? nullptr : mem;
        DWORD s2 = bytes <= len - offset ? 0 : bytes - s1;
        if (!tt::com_poke_ptr_ms(p1, v1) || !tt::com_poke_u32_ms(n1, s1) ||
            (p2 && !tt::com_poke_ptr_ms(p2, v2)) || (n2 && !tt::com_poke_u32_ms(n2, s2)))
            return DSERR_INVALIDPARAM;
        return DS_OK_;
    }
    HRESULT WINAPI Start(DWORD sflags) override
    {
        {
            tt::SysvScopedLock cl_guard(ctrl_lock);
            IAudioClient_ *cl = nullptr;
            {
                tt::SysvScopedLock l(lock);
                looping = sflags & DSCBSTART_LOOPING;
                if (capturing) return DS_OK_;
                if (running) { capturing = true; return DS_OK_; }
                cl = client;
            }
            HRESULT hr = cl ? cl->Start() : E_FAIL;
            if (hr != S_OK && hr != tt::AUDIO_DEVICE_LOST) return DSERR_NODRIVER;   /* lost: the thread is about to renew it */
            tt::SysvScopedLock l(lock);
            running = true;
            capturing = true;
        }
        /* Wake run() from INFINITE rest so it observes running=true and renews on AUDIO_DEVICE_LOST. */
        k32().SetEvent(event);
        return DS_OK_;
    }
    HRESULT WINAPI Stop() override
    {
        std::vector<HANDLE> hs_out;
        {
            tt::SysvScopedLock cl_guard(ctrl_lock);
            IAudioClient_ *cl = nullptr;
            {
                tt::SysvScopedLock l(lock);
                if (running) cl = client;
                stop_locked();
            }
            if (cl) { cl->Stop(); cl->Reset(); }
            {
                tt::SysvScopedLock l(lock);
                if (cl) running = false;
                take_pend_locked(hs_out);
            }
        }
        for (HANDLE h : hs_out) k32().SetEvent(h);
        if (!hs_out.empty()) {
            tt::SysvScopedLock l(lock);
            if (pend.empty()) { hs_out.clear(); pend.swap(hs_out); }
        }
        return DS_OK_;
    }
    HRESULT WINAPI Unlock(void *p1, DWORD n1, void *p2, DWORD n2) override
    {
        if (!p1) return DSERR_INVALIDPARAM;
        auto inside = [&](void *p, DWORD n) { return !p || ((BYTE *)p >= mem && (BYTE *)p < mem + len && (size_t)(mem + len - (BYTE *)p) >= n); };
        if (!inside(p1, n1) || (p2 && !inside(p2, n2))) return DSERR_INVALIDPARAM;
        return DS_OK_;
    }
    HRESULT WINAPI GetObjectInPath(const GUID &, DWORD, const GUID &, void **out) override
    {
        if (!tt::com_clear(out)) return DSERR_INVALIDPARAM;
        return DSERR_CONTROLUNAVAIL;   /* capture buffers carry no effects */
    }
    HRESULT WINAPI GetFXStatus(DWORD count, DWORD *status) override
    {
        if (count && !status) return DSERR_INVALIDPARAM;
        return count ? DSERR_INVALIDPARAM : DS_OK_;
    }
};

HRESULT WINAPI CaptureNotify::SetNotificationPositions(DWORD count, const DSBPOSITIONNOTIFY *pos)
{
    std::vector<DSBPOSITIONNOTIFY> n;
    if (HRESULT hr = notify_positions_sorted(count, pos, n); hr < 0) return hr;
    CaptureBuffer *b = o_;
    tt::SysvScopedLock l(b->lock);
    if (b->capturing) return DSERR_INVALIDCALL;
    for (const DSBPOSITIONNOTIFY &x : n) if (x.dwOffset != DSBPN_OFFSETSTOP && x.dwOffset >= b->len) return DSERR_INVALIDPARAM;
    b->notifies.swap(n);
    return DS_OK_;
}

class DSoundCapture final : public IDirectSoundCapture {
    LONG ref_ = 1, ifaces_ = 1;
    TearOff<tt::IUnknown, DSoundCapture> unk_{ this };
public:
    IMMDevice_ *mm = nullptr;
    GUID guid = {};
    int role = -1;   /* default_role() of the GUID */
    unsigned channels = 2;
    FullDuplex *owner = nullptr;   /* as DSound */
    explicit DSoundCapture(FullDuplex *fd = nullptr) : owner(fd) { if (fd) ref_ = ifaces_ = 0; }
    ~DSoundCapture() = default;
    static void destroy(DSoundCapture *c)
    {
        if (!c) return;
        IMMDevice_ *m = std::exchange(c->mm, nullptr);
        delete c;
        if (m) m->Release();
    }
    WINAPI __attribute__((noinline, cold)) void iface_up_slow() { duplex_iface_up(owner); }
    WINAPI __attribute__((noinline, cold)) void iface_down_slow()
    {
        if (owner) duplex_iface_down(owner);
        else if (!__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) destroy(this);
    }
    void iface_up() { if (owner) iface_up_slow(); else __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    void iface_down() { iface_down_slow(); }
    ULONG WINAPI TT_NOSP AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(r == 1, 0)) iface_up(); return (ULONG)r; }
    ULONG WINAPI TT_NOSP Release() override
    {
        bool zero = false;
        ULONG r = dec_ref_cas(ref_, &zero);
        if (__builtin_expect(zero, 0)) iface_down_slow();
        ds_drain_retired_mta_cookies();
        return r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IDirectSoundCapture) { AddRef(); return tt_com_qi_publish_ref(out, this, static_cast<tt::IUnknown *>(this)); }
        if (g == IID_IUnknown) { tt::IUnknown *u = owner ? duplex_unknown(owner) : &unk_; u->AddRef(); return tt_com_qi_publish_ref(out, u, u); }
        if (owner) return duplex_qi(owner, g, out);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Initialize(const GUID *g) override
    {
        ds_drain_retired_mta_cookies();
        if (mm) return DSERR_ALREADYINITIALIZED;
        GUID g_copy = {};
        const GUID *pg = nullptr;
        if (g) {
            if (!tt_probe_read_guid(g, &g_copy)) return DSERR_INVALIDPARAM;
            pg = &g_copy;
        }
        HRESULT hr = find_endpoint(1 /* eCapture */, pg, &mm, &guid);
        if (hr != DS_OK_) return hr;
        role = default_role(1, pg);
        IAudioClient_ *c = nullptr;
        WAVEFORMATEX *mf = nullptr;
        if (mm->Activate(IID_IAudioClient_, 1, nullptr, (void **)&c) == S_OK) {
            if (c->GetMixFormat(&mf) == S_OK && mf) { channels = mf->nChannels; tt_CoTaskMemFree(mf); }
            c->Release();
        }
        return DS_OK_;
    }
    HRESULT WINAPI TT_NOSP GetCaps(DSCCAPS *c) override
    {
        if (!mm) return DSERR_UNINITIALIZED;
        DWORD sz = 0;
        if (!c || !tt_peek_copy(&sz, &c->dwSize, sizeof(sz)) || sz < sizeof(DSCCAPS)) return DSERR_INVALIDPARAM;
        DSCCAPS out_c = {};
        out_c.dwSize = sz;
        out_c.dwFlags = DSCCAPS_MULTIPLECAPTURE | DSCAPS_CERTIFIED;
        out_c.dwFormats = 0xFFFFF;   /* every WAVE_FORMAT_* rate/size/channel combination (the engine converts) */
        out_c.dwChannels = channels;
        return tt_poke_copy(c, &out_c, sizeof(out_c)) ? DS_OK_ : DSERR_INVALIDPARAM;
    }
    HRESULT WINAPI CreateCaptureBuffer(const DSCBUFFERDESC *desc, IDirectSoundCaptureBuffer **out, tt::IUnknown *outer) override
    {
        if (outer) return DSERR_NOAGGREGATION;
        if (!desc || !tt::com_clear(out)) return DSERR_INVALIDPARAM;
        if (!mm) return DSERR_UNINITIALIZED;
        DWORD dsz = 0;
        if (!tt_peek_copy(&dsz, &desc->dwSize, sizeof(dsz))) return DSERR_INVALIDPARAM;
        if (dsz != sizeof(DSCBUFFERDESC) && dsz != sizeof(DSCBUFFERDESC1)) return DSERR_INVALIDPARAM;
        DSCBUFFERDESC d = {};
        if (!tt_peek_copy(&d, desc, dsz)) return DSERR_INVALIDPARAM;
        d.dwSize = dsz;
        if (!d.dwBufferBytes || !d.lpwfxFormat) return DSERR_INVALIDPARAM;
        std::vector<BYTE> wf_copy;
        HRESULT sh = snapshot_format(d.lpwfxFormat, wf_copy, false);
        if (sh != DS_OK_) return sh;
        const WAVEFORMATEX *w = (const WAVEFORMATEX *)wf_copy.data();
        Fmt f;
        if (parse_format(w, &f) != DS_OK_) return DSERR_BADFORMAT;
        normalize_format(wf_copy);
        if (d.dwSize == sizeof(DSCBUFFERDESC) && d.dwFXCount) return DSERR_FXUNAVAILABLE;   /* no AEC/noise suppression */
        if (d.dwBufferBytes > UINT32_MAX - (f.block - 1)) return DSERR_INVALIDPARAM;
        CaptureBuffer *b = new (std::nothrow) CaptureBuffer();
        if (!b) return DSERR_OUTOFMEMORY;
        b->block = f.block;
        b->len = (d.dwBufferBytes + f.block - 1) / f.block * f.block;
        b->mem = (BYTE *)tt_heap_alloc(b->len, true);
        if (!b->mem) { CaptureBuffer::destroy(b); return DSERR_OUTOFMEMORY; }
        b->silence = f.kind == K_U8 ? 0x80 : 0;
        if (b->silence) memset(b->mem, 0x80, b->len);
        b->flags = d.dwFlags & ~DSCBCAPS_CTRLFX;
        b->wfx = std::move(wf_copy);
        b->event = new_event();
        b->quit = new_event();
        if (!b->event || !b->quit) { CaptureBuffer::destroy(b); return DSERR_OUTOFMEMORY; }
        /* WASAPI rejects a header whose nAvgBytesPerSec does not match the layout (E_INVALIDARG, like
         * Windows' engine); DirectSound capture accepts it and so do we: hand WASAPI a completed copy */
        tt::AudioSpec &spec = b->keep.spec;
        spec.flow = 1;
        spec.flags = 0x80040000u /* AUTOCONVERTPCM | EVENTCALLBACK */;
        spec.rests = true;
        spec.dur = 200000;
        memcpy(&spec.fmt, b->wfx.data(), std::min(b->wfx.size(), sizeof spec.fmt));
        spec.fmt.Format.nAvgBytesPerSec = (DWORD)spec.fmt.Format.nBlockAlign * spec.fmt.Format.nSamplesPerSec;
        spec.event = b->event;
        if (role < 0) { mm->AddRef(); spec.dev = mm; } else spec.role = role;
        HRESULT hr = spec.open(&b->client, (void **)&b->cap);
        if (hr == S_OK) hr = b->client->SetEventHandle(b->event);
        if (hr != S_OK) { CaptureBuffer::destroy(b); return DSERR_BADFORMAT; }
        b->thread = start_thread([](void *p) WINAPI -> DWORD { tt_mmcss_scope mmcss("Capture"); ((CaptureBuffer *)p)->run(); return 0; }, b);
        if (!b->thread) { CaptureBuffer::destroy(b); return DSERR_NODRIVER; }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDirectSoundCaptureBuffer *>(b))) {
            CaptureBuffer::destroy(b);
            return DSERR_INVALIDPARAM;
        }
        return DS_OK_;
    }
};

/* ------------------------------------------------------------------ full duplex */

/* the full-duplex object aggregates a DirectSound8 and a DirectSoundCapture object: each keeps its own
 * interface count, IUnknown is the duplex object's for all of them, and they all live while any of
 * these interfaces has references (Wine's Windows-verified duplex.c) */
class FullDuplex final : public IDirectSoundFullDuplex {
    LONG ref_ = 1, ifaces_ = 1;
public:
    TearOff<tt::IUnknown, FullDuplex> unk_{ this };
    DSound *ds = nullptr;
    DSoundCapture *dsc = nullptr;
    ~FullDuplex() = default;
    static void destroy(FullDuplex *f)
    {
        if (!f) return;
        DSound *d = std::exchange(f->ds, nullptr);
        DSoundCapture *c = std::exchange(f->dsc, nullptr);
        delete f;
        tt::UnwindUndo u_c(c, [](void *p) { DSoundCapture::destroy(static_cast<DSoundCapture *>(p)); });
        DSound::destroy(d);
        u_c.end();
        DSoundCapture::destroy(c);
        ds_drain_retired_mta_cookies();
    }
    void iface_up() { __atomic_add_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL); }
    WINAPI __attribute__((noinline, cold)) void iface_down_slow()
    {
        if (!__atomic_sub_fetch(&ifaces_, 1, __ATOMIC_ACQ_REL)) destroy(this);
    }
    void iface_down() { iface_down_slow(); }
    ULONG WINAPI TT_NOSP AddRef() override { LONG r = __atomic_add_fetch(&ref_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(r == 1, 0)) iface_up(); return (ULONG)r; }
    ULONG WINAPI TT_NOSP Release() override
    {
        bool zero = false;
        ULONG r = dec_ref_cas(ref_, &zero);
        if (__builtin_expect(zero, 0)) iface_down_slow();
        ds_drain_retired_mta_cookies();
        return r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_INVALIDARG;
        if (ds && (g == IID_IDirectSound || g == IID_IDirectSound8)) return ds->QueryInterface(g, out);
        if (dsc && g == IID_IDirectSoundCapture) return dsc->QueryInterface(g, out);
        if (g == IID_IUnknown) { unk_.AddRef(); if (!tt_com_qi_publish(out, &unk_)) { unk_.Release(); return E_INVALIDARG; } return S_OK; }
        if (g == IID_IDirectSoundFullDuplex) { AddRef(); if (!tt_com_qi_publish(out, this)) { Release(); return E_INVALIDARG; } return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Initialize(const GUID *cg, const GUID *rg, const DSCBUFFERDESC *cdesc, const DSBUFFERDESC *rdesc, HWND hwnd,
                              DWORD level, IDirectSoundCaptureBuffer **cbuf, IDirectSoundBuffer **rbuf) override
    {
        ds_drain_retired_mta_cookies();
        if (ds) return DSERR_ALREADYINITIALIZED;
        if (!cdesc || !rdesc || !cbuf || !rbuf ||
            !tt_mem_writable(cbuf, sizeof(*cbuf)) || !tt_mem_writable(rbuf, sizeof(*rbuf))) return E_INVALIDARG;
        if (!tt::com_clear(cbuf) || !tt::com_clear(rbuf)) return E_INVALIDARG;
        GUID cg_copy = {}, rg_copy = {};
        const GUID *pcg = nullptr, *prg = nullptr;
        if (cg) {
            if (!tt_probe_read_guid(cg, &cg_copy)) return E_INVALIDARG;
            pcg = &cg_copy;
        }
        if (rg) {
            if (!tt_probe_read_guid(rg, &rg_copy)) return E_INVALIDARG;
            prg = &rg_copy;
        }
        DSound *r = new (std::nothrow) DSound(true, this);
        if (!r) return DSERR_OUTOFMEMORY;
        DSoundCapture *c = new (std::nothrow) DSoundCapture(this);
        if (!c) { DSound::destroy(r); return DSERR_OUTOFMEMORY; }
        IDirectSoundBuffer *rb = nullptr;
        IDirectSoundCaptureBuffer *cb = nullptr;
        HRESULT hr = r->Initialize(prg);
        if (hr == DS_OK_) hr = r->SetCooperativeLevel(hwnd, level);
        if (hr == DS_OK_) hr = c->Initialize(pcg);
        if (hr == DS_OK_) hr = c->CreateCaptureBuffer(cdesc, &cb, nullptr);
        if (hr >= 0) hr = r->CreateSoundBuffer(rdesc, &rb, nullptr);
        void *rb8 = nullptr, *cb8 = nullptr;
        if (hr >= 0) hr = rb->QueryInterface(IID_IDirectSoundBuffer8, &rb8);
        if (hr >= 0) hr = cb->QueryInterface(IID_IDirectSoundCaptureBuffer8, &cb8);
        if (rb) rb->Release();
        if (cb) cb->Release();
        if (hr < 0) {
            if (rb8) ((IDirectSoundBuffer *)rb8)->Release();
            if (cb8) ((IDirectSoundCaptureBuffer *)cb8)->Release();
            DSound::destroy(r); DSoundCapture::destroy(c);
            ds_drain_retired_mta_cookies();
            return hr;
        }
        IDirectSoundBuffer *rb_out = (IDirectSoundBuffer *)rb8;
        IDirectSoundCaptureBuffer *cb_out = (IDirectSoundCaptureBuffer *)cb8;
        ds = r; dsc = c;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(rbuf), rb_out) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(cbuf), cb_out)) {
            (void)tt::com_clear(rbuf);
            (void)tt::com_clear(cbuf);
            ds = nullptr; dsc = nullptr;
            rb_out->Release();
            cb_out->Release();
            DSound::destroy(r); DSoundCapture::destroy(c);
            ds_drain_retired_mta_cookies();
            return E_INVALIDARG;
        }
        return DS_OK_;
    }
};

void duplex_iface_up(FullDuplex *f) { f->iface_up(); }
void duplex_iface_down(FullDuplex *f) { f->iface_down(); }
tt::IUnknown *WINAPI duplex_unknown(FullDuplex *f) { return &f->unk_; }
HRESULT WINAPI TT_NOSP duplex_qi(FullDuplex *f, const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_INVALIDARG;
    if (g == IID_IDirectSoundFullDuplex) {
        f->AddRef();
        if (!tt_com_qi_publish(out, static_cast<IDirectSoundFullDuplex *>(f))) { f->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    if (g == IID_IDirectSoundCapture && f->dsc) return f->dsc->QueryInterface(g, out);
    if ((g == IID_IDirectSound || g == IID_IDirectSound8) && f->ds) return f->ds->QueryInterface(g, out);
    return E_NOINTERFACE;
}

/* ------------------------------------------------------------------ COM classes */

/* dsound's class factories answer a NULL result pointer with DSERR_INVALIDPARAM (Wine's propset.c) */
template <class T, class... Args> HRESULT make(const GUID &iid, void **out, Args &&...args)
{
    ds_drain_retired_mta_cookies();
    if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
    T *o = new (std::nothrow) T(std::forward<Args>(args)...);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}
HRESULT create_ds(const GUID &iid, void **out) { return make<DSound>(iid, out, false); }
HRESULT create_ds8(const GUID &iid, void **out) { return make<DSound>(iid, out, true); }
HRESULT create_dsc(const GUID &iid, void **out) { return make<DSoundCapture>(iid, out); }
HRESULT create_fd(const GUID &iid, void **out) { return make<FullDuplex>(iid, out); }

/* ------------------------------------------------------------------ DirectSoundPrivate */

/* CLSID_DirectSoundPrivate's IKsPropertySet (DSPROPSETID_DirectSoundDevice, dsconf.h): device
 * descriptions, the wave device <-> DirectSound GUID mapping and device enumeration. Programs use it
 * to find the DirectSound device of a waveOut/waveIn device and the other way round. Strings handed
 * out in DESCRIPTION_A/W data belong to the property set and stay valid until it is released. */
struct DsDevInfo { GUID guid; int flow; UINT wave_id; std::vector<WCHAR> name, id; };
std::vector<DsDevInfo> ds_devices()
{
    std::vector<DsDevInfo> out;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return out;
    for (int flow = 0; flow < 2; flow++) {
        IMMDeviceCollection_ *c = nullptr;
        UINT n = 0;
        if (en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &c) == S_OK && c->GetCount(&n) == S_OK)
            for (UINT i = 0; i < n; i++) {
                IMMDevice_ *d = nullptr;
                if (c->Item(i, &d) != S_OK) continue;
                DsDevInfo e;
                WCHAR *name = nullptr, *id = nullptr;
                if (endpoint_guid(d, &e.guid, &name) && d->GetId(&id) == S_OK) {
                    e.flow = flow; e.wave_id = i;   /* winmm numbers its devices in the same order */
                    const WCHAR *nm = name ? name : (const WCHAR *)u"";
                    size_t nlen = tt_wcslen(nm) + 1;
                    size_t ilen = tt_wcslen(id) + 1;
                    if (tt::try_vec_grow(e.name, nlen) && tt::try_vec_grow(e.id, ilen) &&
                        tt::try_vec_grow(out, out.size() + 1u)) {
                        e.name.assign(nm, nm + nlen);
                        e.id.assign(id, id + ilen);
                        out.push_back(std::move(e));
                    }
                }
                tt_CoTaskMemFree(name);
                tt_CoTaskMemFree(id);
                d->Release();
            }
        if (c) c->Release();
    }
    en->Release();
    return out;
}

TT_GUID(CLSID_DirectSoundPrivate, 0x11AB3EC0, 0x25EC, 0x11D1, 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA);
TT_GUID(DSPROPSETID_DirectSoundDevice, 0x84624F82, 0x25EC, 0x11D1, 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA);
constexpr HRESULT E_PROP_ID_UNSUPPORTED_ = (HRESULT)0x80070490;
struct WaveMapA { char *DeviceName; int DataFlow; GUID DeviceId; };
struct WaveMapW { WCHAR *DeviceName; int DataFlow; GUID DeviceId; };
struct Desc1 { GUID DeviceId; char DescriptionA[0x100]; WCHAR DescriptionW[0x100]; char ModuleA[260]; WCHAR ModuleW[260]; int Type, DataFlow; ULONG WaveDeviceId, Devnode; };
struct DescA { int Type, DataFlow; GUID DeviceId; char *Description, *Module, *Interface; ULONG WaveDeviceId; };
struct DescW { int Type, DataFlow; GUID DeviceId; WCHAR *Description, *Module, *Interface; ULONG WaveDeviceId; };
struct EnumData { void *Callback; void *Context; };
enum { DSDEV_TYPE_WDM = 2 };

class PrivateProps final : public tt::Com<PrivateProps, IKsPropertySet> {
    template <class C> struct GuestStr {
        C *ptr = nullptr;
        size_t len = 0;
        GuestStr() = default;
        GuestStr(C *p, size_t n) : ptr(p), len(n) {}
        GuestStr(GuestStr &&o) noexcept : ptr(o.ptr), len(o.len) { o.ptr = nullptr; o.len = 0; }
        GuestStr &operator=(GuestStr &&o) noexcept
        {
            if (this != &o) { tt_heap_free(ptr); ptr = o.ptr; len = o.len; o.ptr = nullptr; o.len = 0; }
            return *this;
        }
        ~GuestStr() { tt_heap_free(ptr); }
        GuestStr(const GuestStr &) = delete;
        GuestStr &operator=(const GuestStr &) = delete;
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<GuestStr<WCHAR>> wkeep_;
    std::vector<GuestStr<char>> akeep_;
public:
    ~PrivateProps() { pthread_mutex_destroy(&lock_); }
private:
    /* a string the property set keeps in <2 GiB guest heap: the same text is handed out once, so a program that asks
     * again and again does not grow the set (lock_ held) */
    template <class C> static C *keep(std::vector<GuestStr<C>> &store, const C *src, size_t len)
    {
        size_t bytes = 0;
        if (!tt::checked_mul(len, sizeof(C), &bytes)) return nullptr;
        for (const GuestStr<C> &k : store)
            if (k.len == len && (!bytes || !memcmp(k.ptr, src, bytes))) return k.ptr;
        if (!tt::try_vec_grow(store, store.size() + 1)) return nullptr;
        C *p = (C *)tt_heap_alloc(bytes ? bytes : sizeof(C), true);
        if (!p) return nullptr;
        if (bytes) memcpy(p, src, bytes);
        store.emplace_back(p, len);
        return p;
    }
    /* the device interface path Windows reports: \\?\SWD#MMDEVAPI#<endpoint id>#{render/capture interface class} */
    static bool interface_path(const DsDevInfo &d, std::vector<WCHAR> &w)
    {
        w.clear();
        static const char pfx[] = "\\\\?\\SWD#MMDEVAPI#";
        const char *sfx = d.flow ? "#{2eef81be-33fa-4800-9670-1cd474972c3f}" : "#{e6327cad-dcec-4949-ae8a-991e976a79d2}";
        tt::U8 id8(d.id.data());
        if (!id8.c_str()) return false;
        size_t plen = sizeof(pfx) - 1u, ilen = strlen(id8.c_str()), slen = strlen(sfx);
        size_t total = 0;
        if (!tt::checked_add(plen, ilen, &total) || !tt::checked_add(total, slen, &total) ||
            !tt::checked_add(total, (size_t)1u, &total) || !tt::try_vec_grow(w, total))
            return false;
        w.resize(total);
        size_t pos = 0;
        for (size_t i = 0; i < plen; i++) w[pos++] = (WCHAR)(unsigned char)pfx[i];
        for (size_t i = 0; i < ilen; i++) w[pos++] = (WCHAR)(unsigned char)id8.c_str()[i];
        for (size_t i = 0; i < slen; i++) w[pos++] = (WCHAR)(unsigned char)sfx[i];
        w[pos] = 0;
        return true;
    }
    static bool narrow(const std::vector<WCHAR> &w, std::vector<char> &a)
    {
        a.clear();
        int n = k32().WideCharToMultiByte(0 /* CP_ACP */, 0, w.data(), -1, nullptr, 0, nullptr, nullptr);
        size_t sz = n > 0 ? (size_t)n : 1u;
        if (!tt::try_vec_grow(a, sz)) return false;
        a.assign(sz, 0);
        if (n > 0) k32().WideCharToMultiByte(0, 0, w.data(), -1, a.data(), n, nullptr, nullptr);
        return true;
    }
    /* the device a DESCRIPTION asks about: a GUID or a DSDEVID_* alias (GUID_NULL: the default playback device) */
    static bool lookup(const GUID &want, DsDevInfo *out)
    {
        GUID g = want;
        for (int flow = 0; flow < 2; flow++) {
            IMMDevice_ *d = nullptr;
            GUID r;
            if (find_endpoint(flow, &want, &d, &r) == DS_OK_) { d->Release(); g = r; break; }
        }
        for (DsDevInfo &e : ds_devices()) if (e.guid == g) { *out = e; return true; }
        return false;
    }
    bool fill_w(const DsDevInfo &d, DescW *w, bool store)
    {
        std::vector<WCHAR> iface;
        if (store && !interface_path(d, iface)) return false;
        w->Type = DSDEV_TYPE_WDM; w->DataFlow = d.flow; w->DeviceId = d.guid; w->WaveDeviceId = d.wave_id;
        if (store) {
            WCHAR *desc, *mod, *ifc;
            {
                tt::SysvScopedLock l(lock_);
                desc = keep(wkeep_, d.name.data(), d.name.size());
                mod = keep(wkeep_, d.id.data(), d.id.size());
                ifc = keep(wkeep_, iface.data(), iface.size());
            }
            if (!desc || !mod || !ifc) return false;
            w->Description = desc; w->Module = mod; w->Interface = ifc;
        }
        return true;
    }
    bool fill_a(const DsDevInfo &d, DescA *a)
    {
        std::vector<WCHAR> ifc_w;
        std::vector<char> dn, di, ifc_s;
        if (!interface_path(d, ifc_w) || !narrow(d.name, dn) || !narrow(d.id, di) || !narrow(ifc_w, ifc_s))
            return false;
        a->Type = DSDEV_TYPE_WDM; a->DataFlow = d.flow; a->DeviceId = d.guid; a->WaveDeviceId = d.wave_id;
        char *desc, *mod, *ifc;
        {
            tt::SysvScopedLock l(lock_);
            desc = keep(akeep_, dn.data(), dn.size());
            mod = keep(akeep_, di.data(), di.size());
            ifc = keep(akeep_, ifc_s.data(), ifc_s.size());
        }
        if (!desc || !mod || !ifc) return false;
        a->Description = desc; a->Module = mod; a->Interface = ifc;
        return true;
    }
    static void fill_1(const DsDevInfo &d, Desc1 *o)
    {
        memset(o, 0, sizeof *o);
        o->DeviceId = d.guid; o->Type = DSDEV_TYPE_WDM; o->DataFlow = d.flow; o->WaveDeviceId = o->Devnode = d.wave_id;
        for (size_t i = 0; i + 1 < 0x100 && d.name[i]; i++) o->DescriptionW[i] = d.name[i];
        for (size_t i = 0; i + 1 < 260 && d.id[i]; i++) o->ModuleW[i] = d.id[i];
        k32().WideCharToMultiByte(0, 0, o->DescriptionW, -1, o->DescriptionA, sizeof o->DescriptionA - 1, nullptr, nullptr);
        k32().WideCharToMultiByte(0, 0, o->ModuleW, -1, o->ModuleA, sizeof o->ModuleA - 1, nullptr, nullptr);
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IKsPropertySet }); }
    HRESULT WINAPI TT_NOSP QuerySupport(const GUID &set, ULONG id, ULONG *support) override
    {
        if (!support || !tt_mem_writable(support, sizeof(*support))) return E_POINTER;
        GUID ps{};
        if (!tt_probe_read_guid(tt_refiid_ptr(set), &ps)) return E_POINTER;
        if (ps != DSPROPSETID_DirectSoundDevice || id < 1 || id > 8) return E_PROP_ID_UNSUPPORTED_;
        return tt::com_poke_u32_ms(support, 1u /* KSPROPERTY_SUPPORT_GET: read only */) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Set(const GUID &set, ULONG id, void *, ULONG, void *, ULONG) override
    {
        (void)set; (void)id;
        return E_PROP_ID_UNSUPPORTED_;
    }
    HRESULT WINAPI Get(const GUID &set, ULONG id, void *inst, ULONG ninst, void *data, ULONG ndata, ULONG *ret) override
    {
        (void)inst; (void)ninst;
        GUID ps{};
        if (!tt_probe_read_guid(tt_refiid_ptr(set), &ps)) return E_POINTER;
        if (ps != DSPROPSETID_DirectSoundDevice || id < 1 || id > 8) return E_PROP_ID_UNSUPPORTED_;
        static const ULONG sizes[9] = { 0, sizeof(WaveMapA), sizeof(Desc1), sizeof(EnumData), sizeof(WaveMapW), sizeof(DescA), sizeof(DescW),
                                        sizeof(EnumData), sizeof(EnumData) };
        if (ret && !tt::com_poke_u32_ms(ret, sizes[id])) return E_POINTER;
        if (!data || ndata < sizes[id]) return E_INVALIDARG;
        bool writes_data = (id == 1 || id == 2 || id == 4 || id == 5 || id == 6);
        if (writes_data ? !tt_mem_writable(data, sizes[id]) : !tt_mem_readable(data, sizes[id])) return E_INVALIDARG;
        switch (id) {
        case 1: case 4: {   /* WAVEDEVICEMAPPING_A/W: a wave device's name -> its DirectSound GUID */
            int flow;
            std::vector<WCHAR> name;
            if (id == 1) {
                WaveMapA wm;
                if (!tt_probe_peek_copy(&wm, data, sizeof(wm))) return E_INVALIDARG;
                flow = wm.DataFlow;
                std::string a;
                bool oom = false;
                if (!wm.DeviceName || !tt_peek_guest_astr(wm.DeviceName, a, false, &oom))
                    return oom ? E_OUTOFMEMORY : DSERR_INVALIDPARAM;
                if (a.size() > (size_t)INT32_MAX - 1u) return DSERR_INVALIDPARAM;
                int n = k32().MultiByteToWideChar(0, 0, a.c_str(), -1, nullptr, 0);
                size_t want = n > 0 ? (size_t)n : 1u;
                if (!tt::try_vec_grow(name, want)) return E_OUTOFMEMORY;
                name.resize(want, 0);
                if (n > 0) k32().MultiByteToWideChar(0, 0, a.c_str(), -1, name.data(), n);
            } else {
                WaveMapW wm;
                if (!tt_probe_peek_copy(&wm, data, sizeof(wm))) return E_INVALIDARG;
                flow = wm.DataFlow;
                std::u16string w;
                bool oom = false;
                if (!wm.DeviceName || !tt_peek_guest_wstr(wm.DeviceName, w, false, &oom))
                    return oom ? E_OUTOFMEMORY : DSERR_INVALIDPARAM;
                size_t want = 0;
                if (!tt::checked_add(w.size(), (size_t)1u, &want) || !tt::try_vec_grow(name, want))
                    return E_OUTOFMEMORY;
                name.assign(w.begin(), w.end());
                name.push_back(0);
            }
            if (flow != 0 && flow != 1) return DSERR_INVALIDPARAM;
            for (DsDevInfo &e : ds_devices()) {
                if (e.flow != flow) continue;
                size_t len = tt_wcslen(name.data()), full = tt_wcslen(e.name.data());
                /* the full name, or the 31 characters waveOutGetDevCaps reports */
                bool same = (len == full || (len == 31 && full > 31)) && !memcmp(name.data(), e.name.data(), len * sizeof(WCHAR));
                if (!same) continue;
                size_t off = id == 1 ? offsetof(WaveMapA, DeviceId) : offsetof(WaveMapW, DeviceId);
                if (!tt_probe_poke_copy((BYTE *)data + off, &e.guid, sizeof(GUID))) return E_INVALIDARG;
                return S_OK;
            }
            return DSERR_INVALIDPARAM;
        }
        case 2: case 5: case 6: {   /* DESCRIPTION_1/A/W */
            GUID want;
            if (!tt_probe_peek_copy(&want, id == 2 ? (const BYTE *)data : (const BYTE *)data + offsetof(DescA, DeviceId), sizeof(want)))
                return E_INVALIDARG;
            DsDevInfo d;
            if (!lookup(want, &d)) return E_PROP_ID_UNSUPPORTED_;
            if (id == 2) {
                Desc1 o = {}; fill_1(d, &o);
                if (!tt_probe_poke_copy(data, &o, sizeof(o))) return E_INVALIDARG;
            } else if (id == 5) {
                DescA o = {};
                if (!fill_a(d, &o)) return E_OUTOFMEMORY;
                if (!tt_probe_poke_copy(data, &o, sizeof(o))) return E_INVALIDARG;
            } else {
                DescW o = {};
                if (!fill_w(d, &o, true)) return E_OUTOFMEMORY;
                if (!tt_probe_poke_copy(data, &o, sizeof(o))) return E_INVALIDARG;
            }
            return S_OK;
        }
        default: {   /* ENUMERATE_1/A/W: render devices, then capture devices, until the callback says stop */
            EnumData e;
            if (!tt_probe_peek_copy(&e, data, sizeof(e))) return E_INVALIDARG;
            if (!e.Callback || !tt_code_callable(e.Callback)) return E_INVALIDARG;
            struct EnumCtx {
                std::vector<DsDevInfo> devs;
                void *stage = nullptr;
                ~EnumCtx() { tt_heap_free(stage); }
            };
            EnumCtx *ec = new (std::nothrow) EnumCtx();
            if (!ec) return E_OUTOFMEMORY;
            ec->devs = ds_devices();
            tt::UnwindUndo undo(ec, [](void *p) { delete (EnumCtx *)p; });
            HRESULT hr = S_OK;
            for (DsDevInfo &d : ec->devs) {
                BOOL go;
                if (id == 3) {
                    auto *o = (Desc1 *)tt_heap_alloc(sizeof(Desc1), true);
                    if (!o) { hr = E_OUTOFMEMORY; break; }
                    ec->stage = o;
                    fill_1(d, o);
                    { tt::AppCall app; go = ((BOOL (WINAPI *)(Desc1 *, void *))e.Callback)(o, e.Context); }
                } else if (id == 7) {
                    DescA *o = nullptr;
                    {
                        std::vector<WCHAR> ifc_w;
                        std::vector<char> nm, md, ifc_a;
                        if (!interface_path(d, ifc_w) || !narrow(d.name, nm) || !narrow(d.id, md) || !narrow(ifc_w, ifc_a)) {
                            hr = E_OUTOFMEMORY;
                            break;
                        }
                        size_t off_nm = sizeof(DescA), off_md = 0, off_ifc = 0, total = 0;
                        if (!tt::checked_add(off_nm, nm.size(), &off_md) ||
                            !tt::checked_add(off_md, md.size(), &off_ifc) ||
                            !tt::checked_add(off_ifc, ifc_a.size(), &total)) { hr = E_OUTOFMEMORY; break; }
                        BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
                        if (!blk) { hr = E_OUTOFMEMORY; break; }
                        ec->stage = blk;
                        o = (DescA *)blk;
                        o->Type = DSDEV_TYPE_WDM; o->DataFlow = d.flow; o->DeviceId = d.guid; o->WaveDeviceId = d.wave_id;
                        o->Description = (char *)(blk + off_nm); memcpy(o->Description, nm.data(), nm.size());
                        o->Module = (char *)(blk + off_md); memcpy(o->Module, md.data(), md.size());
                        o->Interface = (char *)(blk + off_ifc); memcpy(o->Interface, ifc_a.data(), ifc_a.size());
                    }
                    { tt::AppCall app; go = ((BOOL (WINAPI *)(DescA *, void *))e.Callback)(o, e.Context); }
                } else {
                    DescW *o = nullptr;
                    {
                        std::vector<WCHAR> ifc_w;
                        if (!interface_path(d, ifc_w)) { hr = E_OUTOFMEMORY; break; }
                        size_t sz_nm = 0, sz_md = 0, sz_ifc = 0;
                        size_t off_nm = (sizeof(DescW) + alignof(WCHAR) - 1) & ~(alignof(WCHAR) - 1);
                        size_t off_md = 0, off_ifc = 0, total = 0;
                        if (!tt::checked_mul(d.name.size(), sizeof(WCHAR), &sz_nm) ||
                            !tt::checked_mul(d.id.size(), sizeof(WCHAR), &sz_md) ||
                            !tt::checked_mul(ifc_w.size(), sizeof(WCHAR), &sz_ifc) ||
                            !tt::checked_add(off_nm, sz_nm, &off_md) ||
                            !tt::checked_add(off_md, sz_md, &off_ifc) ||
                            !tt::checked_add(off_ifc, sz_ifc, &total)) { hr = E_OUTOFMEMORY; break; }
                        BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
                        if (!blk) { hr = E_OUTOFMEMORY; break; }
                        ec->stage = blk;
                        o = (DescW *)blk;
                        fill_w(d, o, false);
                        o->Description = (WCHAR *)(blk + off_nm); memcpy(o->Description, d.name.data(), sz_nm);
                        o->Module = (WCHAR *)(blk + off_md); memcpy(o->Module, d.id.data(), sz_md);
                        o->Interface = (WCHAR *)(blk + off_ifc); memcpy(o->Interface, ifc_w.data(), sz_ifc);
                    }
                    { tt::AppCall app; go = ((BOOL (WINAPI *)(DescW *, void *))e.Callback)(o, e.Context); }
                }
                tt_heap_free(ec->stage);
                ec->stage = nullptr;
                if (!go) break;
            }
            undo.end();
            delete ec;
            return hr;
        }
        }
    }
};
HRESULT create_priv(const GUID &iid, void **out) { return make<PrivateProps>(iid, out); }

/* CLSID_DirectSoundPrivate is not registered: only dsound's DllGetClassObject hands out its factory,
 * CoCreateInstance says REGDB_E_CLASSNOTREG (Wine's Windows-verified dsound.c/dsound8.c) */
class PrivFactory final : public tt::Com<PrivFactory, IClassFactory_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
        if (outer) return CLASS_E_NOAGGREGATION;
        return create_priv(iid, out);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
HRESULT priv_class_object(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
    PrivFactory *f = new (std::nothrow) PrivFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}

} // namespace tt_ds

TT_COM_CLASS(DirectSound, CLSID_DirectSound, create_ds)
TT_COM_CLASS(DirectSound8, CLSID_DirectSound8, create_ds8)
TT_COM_CLASS(DirectSoundCapture, CLSID_DirectSoundCapture, create_dsc)
TT_COM_CLASS(DirectSoundCapture8, CLSID_DirectSoundCapture8, create_dsc)
TT_COM_CLASS(DirectSoundFullDuplex, CLSID_DirectSoundFullDuplex, create_fd)

/* ------------------------------------------------------------------ exports */

static HRESULT ds_create(const GUID *guid, IDirectSound **out, tt::IUnknown *outer, bool v8)
{
    ds_drain_retired_mta_cookies();
    if (!tt::com_clear(out)) return DSERR_INVALIDPARAM;
    if (outer) return DSERR_NOAGGREGATION;
    GUID g_copy = {};
    const GUID *pg = nullptr;
    if (guid) {
        if (!tt_probe_read_guid(guid, &g_copy)) return DSERR_INVALIDPARAM;
        pg = &g_copy;
    }
    DSound *d = new (std::nothrow) DSound(v8);
    if (!d) return DSERR_OUTOFMEMORY;
    HRESULT hr = d->Initialize(pg);
    if (hr != DS_OK_) { d->Release(); return hr; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDirectSound *>(d))) { d->Release(); return DSERR_INVALIDPARAM; }
    return DS_OK_;
}
static WINAPI HRESULT tt_DirectSoundCreate(const GUID *guid, IDirectSound **out, tt::IUnknown *outer) { return ds_create(guid, out, outer, false); }
static WINAPI HRESULT tt_DirectSoundCreate8(const GUID *guid, IDirectSound **out, tt::IUnknown *outer) { return ds_create(guid, out, outer, true); }
static WINAPI HRESULT tt_DirectSoundEnumerateW(DSENUMCALLBACKW cb, void *ctx) { return enumerate(0, cb, ctx); }
static WINAPI HRESULT tt_DirectSoundCaptureEnumerateW(DSENUMCALLBACKW cb, void *ctx) { return enumerate(1, cb, ctx); }
static WINAPI HRESULT tt_DirectSoundEnumerateA(DSENUMCALLBACKA cb, void *ctx)
{
    if (!cb || !tt_code_callable((void *)cb)) return DSERR_INVALIDPARAM;
    EnumA e = { cb, ctx };
    return enumerate(0, enum_a, &e);
}
static WINAPI HRESULT tt_DirectSoundCaptureEnumerateA(DSENUMCALLBACKA cb, void *ctx)
{
    if (!cb || !tt_code_callable((void *)cb)) return DSERR_INVALIDPARAM;
    EnumA e = { cb, ctx };
    return enumerate(1, enum_a, &e);
}
static HRESULT dsc_create(const GUID *guid, IDirectSoundCapture **out, tt::IUnknown *outer)
{
    ds_drain_retired_mta_cookies();
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DSERR_INVALIDPARAM;
    /* aggregation is refused before the result is touched (Wine's Windows-verified capture.c test_COM;
     * bug: the pointer was cleared) */
    if (outer) return DSERR_NOAGGREGATION;
    if (!tt::com_clear(out)) return DSERR_INVALIDPARAM;
    DSoundCapture *c = new (std::nothrow) DSoundCapture();
    if (!c) return DSERR_OUTOFMEMORY;
    HRESULT hr = c->Initialize(guid);
    if (hr != DS_OK_) { c->Release(); return hr; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDirectSoundCapture *>(c))) { c->Release(); return DSERR_INVALIDPARAM; }
    return DS_OK_;
}
static WINAPI HRESULT tt_DirectSoundCaptureCreate(const GUID *guid, IDirectSoundCapture **out, tt::IUnknown *outer) { return dsc_create(guid, out, outer); }
static WINAPI HRESULT tt_DirectSoundCaptureCreate8(const GUID *guid, IDirectSoundCapture **out, tt::IUnknown *outer) { return dsc_create(guid, out, outer); }
static WINAPI HRESULT tt_DirectSoundFullDuplexCreate(const GUID *cg, const GUID *rg, const DSCBUFFERDESC *cdesc, const DSBUFFERDESC *rdesc,
                                                     HWND hwnd, DWORD level, IDirectSoundFullDuplex **out, IDirectSoundCaptureBuffer **cbuf,
                                                     IDirectSoundBuffer **rbuf, tt::IUnknown *outer)
{
    ds_drain_retired_mta_cookies();
    if (!out || !tt_mem_writable(out, sizeof(*out))) return DSERR_INVALIDPARAM;
    if (outer) return DSERR_NOAGGREGATION;
    if (!cbuf || !rbuf || !tt_mem_writable(cbuf, sizeof(*cbuf)) || !tt_mem_writable(rbuf, sizeof(*rbuf)))
        return DSERR_INVALIDPARAM;
    if (!tt::com_clear(out) || !tt::com_clear(cbuf) || !tt::com_clear(rbuf))
        return DSERR_INVALIDPARAM;
    FullDuplex *f = new (std::nothrow) FullDuplex();
    if (!f) return DSERR_OUTOFMEMORY;
    IDirectSoundCaptureBuffer *cb_local = nullptr;
    IDirectSoundBuffer *rb_local = nullptr;
    HRESULT hr = f->Initialize(cg, rg, cdesc, rdesc, hwnd, level, &cb_local, &rb_local);
    if (hr != DS_OK_) { f->Release(); return hr; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDirectSoundFullDuplex *>(f)) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(cbuf), cb_local) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(rbuf), rb_local)) {
        (void)tt::com_clear(out);
        (void)tt::com_clear(cbuf);
        (void)tt::com_clear(rbuf);
        if (rb_local) rb_local->Release();
        if (cb_local) cb_local->Release();
        f->Release();
        return DSERR_INVALIDPARAM;
    }
    return DS_OK_;
}
/* a DSDEVID_* alias -> its endpoint GUID; active endpoint GUIDs come back unchanged; GUID_NULL / unknown GUIDs -> DSERR_NODRIVER */
static WINAPI HRESULT tt_GetDeviceID(const GUID *src, GUID *dst)
{
    ds_drain_retired_mta_cookies();
    if (!src || !dst || !tt_mem_writable(dst, sizeof(*dst)))
        return DSERR_INVALIDPARAM;
    GUID want = {};
    if (!tt_probe_read_guid(src, &want)) return DSERR_INVALIDPARAM;
    if (want == GUID_NULL_) return DSERR_NODRIVER;
    int flow = -1;
    if (want == DSDEVID_DefaultPlayback || want == DSDEVID_DefaultVoicePlayback) flow = 0;
    else if (want == DSDEVID_DefaultCapture || want == DSDEVID_DefaultVoiceCapture) flow = 1;
    IMMDevice_ *d = nullptr;
    GUID resolved = {};
    HRESULT hr = DSERR_NODRIVER;
    if (flow >= 0) {
        hr = find_endpoint(flow, &want, &d, &resolved);
    } else {
        hr = find_endpoint(0, &want, &d, &resolved);
        if (hr != DS_OK_) hr = find_endpoint(1, &want, &d, &resolved);
    }
    if (d) d->Release();
    if (hr != DS_OK_) return DSERR_NODRIVER;
    return tt_probe_poke_copy(dst, &resolved, sizeof(resolved)) ? DS_OK_ : DSERR_INVALIDPARAM;
}
static WINAPI HRESULT tt_ds_DllCanUnloadNow(void)
{
    ds_drain_retired_mta_cookies();
    return S_FALSE;
}
static WINAPI HRESULT tt_ds_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    ds_drain_retired_mta_cookies();
    if (!tt_probe_out_ptr(out)) return E_INVALIDARG;   /* DSERR_INVALIDPARAM (Wine's propset.c) */
    GUID c{}, i{};
    if (!tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i)) return E_INVALIDARG;
    if (c == CLSID_DirectSoundPrivate) return priv_class_object(i, out);
    HRESULT hr = tt_dll_get_class_object(&c, &i, out);
    /* a class dsound.dll does not serve: CLASS_E_CLASSNOTAVAILABLE, like every DllGetClassObject
     * (bug: REGDB_E_CLASSNOTREG from the registry lookup) */
    if (hr == (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */) hr = (HRESULT)0x80040111;
    return hr;
}
static WINAPI HRESULT tt_ds_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("dsound", dsound, TT_X(DirectSoundCreate), TT_X(DirectSoundCreate8), TT_X(DirectSoundEnumerateA), TT_X(DirectSoundEnumerateW),
    TT_X(DirectSoundCaptureCreate), TT_X(DirectSoundCaptureCreate8), TT_X(DirectSoundCaptureEnumerateA), TT_X(DirectSoundCaptureEnumerateW),
    TT_X(DirectSoundFullDuplexCreate), TT_X(GetDeviceID), { "DllCanUnloadNow", (void *)tt_ds_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_ds_DllGetClassObject }, { "DllRegisterServer", (void *)tt_ds_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_ds_DllRegisterServer })
