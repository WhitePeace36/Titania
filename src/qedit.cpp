/*
 * The Sample Grabber (qedit.dll: CLSID_SampleGrabber, ISampleGrabber): a transform that passes samples
 * through unchanged and lets the application see them, by a callback (ISampleGrabberCB::SampleCB or
 * BufferCB, on the streaming thread) or by copying the last one (SetBufferSamples, GetCurrentBuffer).
 * SetMediaType restricts what the input accepts (games set MEDIATYPE_Video/RGB24 or RGB32 and get frames
 * from the FFmpeg splitter as bottom-up DIBs); one-shot mode stops after the first sample (Receive
 * returns S_FALSE, the end of stream goes downstream). Samples are copied into the downstream
 * allocator's buffers when the output is connected (Null Renderer, a video renderer).
 */
#include "dshow.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_raise.h"
#include "util/unwind_undo.h"
#include <new>
#include <stdlib.h>

struct ISampleGrabberCB_ : tt::IUnknown {
    virtual HRESULT WINAPI SampleCB(double time, IMediaSample_ *s) = 0;
    virtual HRESULT WINAPI BufferCB(double time, BYTE *buf, LONG len) = 0;
};
struct ISampleGrabber_ : tt::IUnknown {
    virtual HRESULT WINAPI SetOneShot(BOOL one) = 0;
    virtual HRESULT WINAPI SetMediaType(const AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI GetConnectedMediaType(AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI SetBufferSamples(BOOL buffer) = 0;
    virtual HRESULT WINAPI GetCurrentBuffer(LONG *size, LONG *buf) = 0;
    virtual HRESULT WINAPI GetCurrentSample(IMediaSample_ **s) = 0;
    virtual HRESULT WINAPI SetCallback(ISampleGrabberCB_ *cb, LONG which) = 0;
};

namespace ds {
namespace qedit_detail {

struct FilterPin {
    BaseFilter *f;
    tt::UnwindUndo undo;
    static void rel(void *p) { if (p && !tt_unwind_ending) static_cast<BaseFilter *>(p)->inner_release(); }
    __attribute__((always_inline)) explicit FilterPin(BaseFilter *x) : f(x), undo(nullptr, rel)
    {
        f->inner_addref();
        undo.held(f);
    }
    __attribute__((always_inline)) ~FilterPin()
    {
        undo.back();
        undo.end();
        f->inner_release();
    }
    FilterPin(const FilterPin &) = delete;
    FilterPin &operator=(const FilterPin &) = delete;
};

struct GrabCbBox {
    LONG refs = 1;
    ISampleGrabberCB_ *cb;
    LONG which;
    GrabCbBox(ISampleGrabberCB_ *c, LONG w) : cb(c), which(w) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            ISampleGrabberCB_ *c = cb;
            delete this;
            tt::com_release_safe(c);
        }
    }
};

static bool grab_mt_match(const AM_MEDIA_TYPE &want, const AM_MEDIA_TYPE *mt)
{
    if (!mt) return false;
    if (want.majortype == GUID_NULL_) return true;
    if (!(want.majortype == mt->majortype)) return false;
    if (want.subtype == GUID_NULL_) return true;
    if (!(want.subtype == mt->subtype)) return false;
    if (want.formattype == GUID_NULL_) return true;
    return want.formattype == mt->formattype;
}

class Grabber;
class GrabIn;
class GrabMemInput final : public IMemInputPin_ {
    GrabIn *pin_;
public:
    explicit GrabMemInput(GrabIn *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetAllocator(IMemAllocator_ **out) override;
    HRESULT WINAPI NotifyAllocator(IMemAllocator_ *alloc, BOOL readonly) override;
    HRESULT WINAPI GetAllocatorRequirements(ALLOCATOR_PROPERTIES *props) override;
    HRESULT WINAPI Receive(IMediaSample_ *s) override;
    HRESULT WINAPI ReceiveMultiple(IMediaSample_ **s, LONG n, LONG *done) override;
    HRESULT WINAPI ReceiveCanBlock() override;
};
class GrabIn final : public InputPin {
public:
    GrabMemInput grab_mem_{ this };
    explicit GrabIn(BaseFilter *f) : InputPin(f, DSW("Input"), DSW("In")) {}
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override;
    HRESULT on_connect(IPin_ *peer) override;
    HRESULT WINAPI EnumMediaTypes(IEnumMediaTypes_ **out) override;
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IMemInputPin) { AddRef(); *out = static_cast<IMemInputPin_ *>(&grab_mem_); return S_OK; }
        return InputPin::query_extra(iid, out);
    }
};
class GrabOut final : public OutputPin {
public:
    PassThruSeeking seeking_;
    PassThruPosition position_;
    GrabOut(BaseFilter *f, BasePin *in) : OutputPin(f, DSW("Output"), DSW("Out")), seeking_(this, in), position_(this, &seeking_) {}
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override;
    HRESULT on_connect(IPin_ *peer) override;
    void buffer_props(ALLOCATOR_PROPERTIES *p) override;
    HRESULT WINAPI Connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI EnumMediaTypes(IEnumMediaTypes_ **out) override;
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_IMediaSeeking) { AddRef(); *out = &seeking_; return S_OK; }
        if (iid == IID_IMediaPosition) { AddRef(); *out = &position_; return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
};
class GrabberImpl final : public ISampleGrabber_ {
public:
    Grabber *g;
    explicit GrabberImpl(Grabber *x) : g(x) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetOneShot(BOOL one) override;
    HRESULT WINAPI SetMediaType(const AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI GetConnectedMediaType(AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI SetBufferSamples(BOOL buffer) override;
    HRESULT WINAPI GetCurrentBuffer(LONG *size, LONG *buf) override;
    HRESULT WINAPI GetCurrentSample(IMediaSample_ **s) override;
    HRESULT WINAPI SetCallback(ISampleGrabberCB_ *cb, LONG which) override;
};

class GrabSample final : public tt::Com<GrabSample, IMediaSample_> {
    BYTE *buf_ = nullptr;
    LONG cap_ = 0, actual_ = 0;
    REFERENCE_TIME t0_ = 0, t1_ = 0;
    LONGLONG m0_ = 0, m1_ = 0;
    bool has_time_ = false, has_mtime_ = false, sync_ = false, preroll_ = false, discont_ = false;
public:
    GrabSample(BYTE *buf, LONG len, bool ht, REFERENCE_TIME t0, REFERENCE_TIME t1,
               bool hm, LONGLONG m0, LONGLONG m1, bool sync, bool preroll, bool discont)
        : buf_(buf), cap_(len), actual_(len), t0_(t0), t1_(t1), m0_(m0), m1_(m1),
          has_time_(ht), has_mtime_(hm), sync_(sync), preroll_(preroll), discont_(discont) {}
    ~GrabSample() { free(buf_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMediaSample }); }
    HRESULT WINAPI GetPointer(BYTE **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = buf_;
        return S_OK;
    }
    LONG WINAPI GetSize() override { return cap_; }
    HRESULT WINAPI GetTime(REFERENCE_TIME *s, REFERENCE_TIME *e) override
    {
        if (!s || !e || !tt_mem_writable(s, sizeof(*s)) || !tt_mem_writable(e, sizeof(*e))) return E_POINTER;
        if (!has_time_) return VFW_E_SAMPLE_TIME_NOT_SET_;
        *s = t0_; *e = t1_;
        return S_OK;
    }
    HRESULT WINAPI SetTime(REFERENCE_TIME *s, REFERENCE_TIME *e) override
    {
        if (!s) { has_time_ = false; return S_OK; }
        if (!tt_mem_readable(s, sizeof(*s))) return E_POINTER;
        t0_ = *s; t1_ = (e && tt_mem_readable(e, sizeof(*e))) ? *e : t0_;
        has_time_ = true;
        return S_OK;
    }
    HRESULT WINAPI IsSyncPoint() override { return sync_ ? S_OK : S_FALSE; }
    HRESULT WINAPI SetSyncPoint(BOOL v) override { sync_ = v != 0; return S_OK; }
    HRESULT WINAPI IsPreroll() override { return preroll_ ? S_OK : S_FALSE; }
    HRESULT WINAPI SetPreroll(BOOL v) override { preroll_ = v != 0; return S_OK; }
    LONG WINAPI GetActualDataLength() override { return actual_; }
    HRESULT WINAPI SetActualDataLength(LONG n) override { if (n < 0 || n > cap_) return E_INVALIDARG; actual_ = n; return S_OK; }
    HRESULT WINAPI GetMediaType(AM_MEDIA_TYPE **mt) override { if (!mt || !tt_mem_writable(mt, sizeof(*mt))) return E_POINTER; *mt = nullptr; return S_FALSE; }
    HRESULT WINAPI SetMediaType(AM_MEDIA_TYPE *) override { return S_OK; }
    HRESULT WINAPI IsDiscontinuity() override { return discont_ ? S_OK : S_FALSE; }
    HRESULT WINAPI SetDiscontinuity(BOOL v) override { discont_ = v != 0; return S_OK; }
    HRESULT WINAPI GetMediaTime(LONGLONG *s, LONGLONG *e) override
    {
        if (!s || !e || !tt_mem_writable(s, sizeof(*s)) || !tt_mem_writable(e, sizeof(*e))) return E_POINTER;
        if (!has_mtime_) return (HRESULT)0x80040249u /* VFW_E_MEDIA_TIME_NOT_SET */;
        *s = m0_; *e = m1_;
        return S_OK;
    }
    HRESULT WINAPI SetMediaTime(LONGLONG *s, LONGLONG *e) override
    {
        if (!s) { has_mtime_ = false; return S_OK; }
        if (!tt_mem_readable(s, sizeof(*s))) return E_POINTER;
        m0_ = *s; m1_ = (e && tt_mem_readable(e, sizeof(*e))) ? *e : m0_;
        has_mtime_ = true;
        return S_OK;
    }
};

class Grabber final : public BaseFilter {
public:
    GrabIn *in_;
    GrabOut *out_;
    GrabberImpl sg_{ this };
    AM_MEDIA_TYPE want_ = {};
    bool one_shot_ = false, buffer_ = false, done_ = false, have_ = false;
    BYTE *buf_ = nullptr;
    size_t buf_len_ = 0;
    GrabSample *cur_sample_ = nullptr;
    pthread_mutex_t cb_lock_ = PTHREAD_MUTEX_INITIALIZER;
    GrabCbBox *cb_ = nullptr;
    Grabber() : BaseFilter(CLSID_SampleGrabber), in_(new (std::nothrow) GrabIn(this)), out_(in_ ? new (std::nothrow) GrabOut(this, in_) : nullptr)
    {
        if (in_) pins_.push_back(in_);
        if (out_) pins_.push_back(out_);
    }
    ~Grabber()
    {
        mt_free(&want_);
        free(buf_);
        if (cur_sample_) cur_sample_->Release();
        if (cb_) cb_->unpin();
    }
    HRESULT query_extra(const GUID &iid, void **out) override
    {
        if (iid == IID_ISampleGrabber) { AddRef(); *out = static_cast<ISampleGrabber_ *>(&sg_); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT on_pause() override
    {
        if (state_ == State_Stopped) {
            done_ = false;
            IMemAllocator_ *a = (in_->alloc_ && in_->alloc_ != out_->alloc_) ? in_->alloc_ : nullptr;
            if (a && tt::com_addref_safe(a)) {
                tt::CallRefs refs;
                refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
                if (tt_probe_com_slots(a, { 5 })) {
                    tt::AppCall app;
                    a->Commit();
                }
            }
        }
        return S_OK;
    }
    HRESULT on_stop() override
    {
        IMemAllocator_ *a = (in_->alloc_ && in_->alloc_ != out_->alloc_) ? in_->alloc_ : nullptr;
        if (a && tt::com_addref_safe(a)) {
            tt::CallRefs refs;
            refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
            if (tt_probe_com_slots(a, { 6 })) {
                tt::AppCall app;
                a->Decommit();
            }
        }
        return S_OK;
    }
    HRESULT receive(InputPin *, IMediaSample_ *s) override
    {
        if (!tt_probe_com_slots(s, { 3, 5, 11 })) return E_POINTER;
        FilterPin self_pin(this);
        bool do_buf = false;
        {
            tt::ScopedLock l(lock_);
            if (state_ == State_Stopped && out_->connected()) return VFW_E_WRONG_STATE;
            if (done_) return S_FALSE;
            do_buf = buffer_;
        }
        BYTE *p = nullptr;
        LONG n = 0;
        REFERENCE_TIME st = 0, et = 0;
        LONGLONG mt0 = 0, mt1 = 0;
        bool has_time = false, has_mtime = false, is_sync = false, is_preroll = false, is_discont = false;
        HRESULT phr = E_FAIL;
        bool full_meta = do_buf && tt_probe_com_slots(s, { 7, 9, 15, 17 });
        {
            tt::AppCall app;
            phr = s->GetPointer(&p);
            if (phr < 0) p = nullptr;
            n = s->GetActualDataLength();
            REFERENCE_TIME s0 = 0, e0 = 0;
            if (s->GetTime(&s0, &e0) >= 0) { st = s0; et = e0; has_time = true; }
            if (full_meta) {
                is_sync = (s->IsSyncPoint() == S_OK);
                is_preroll = (s->IsPreroll() == S_OK);
                is_discont = (s->IsDiscontinuity() == S_OK);
                LONGLONG ms0 = 0, me0 = 0;
                if (s->GetMediaTime(&ms0, &me0) >= 0) { mt0 = ms0; mt1 = me0; has_mtime = true; }
            }
        }
        if (do_buf && phr >= 0 && p && n >= 0) {
            size_t sz = (size_t)n;
            BYTE *staged = nullptr;
            BYTE *smp_buf = nullptr;
            if (sz) {
                staged = (BYTE *)malloc(sz);
                if (!staged) return E_OUTOFMEMORY;
                tt::UnwindUndo staged_undo(staged, free, false);
                tt_guest_read(staged, p, sz);
                staged_undo.end();
                smp_buf = (BYTE *)malloc(sz);
                if (smp_buf) memcpy(smp_buf, staged, sz);
            }
            GrabSample *nsmp = (sz == 0 || smp_buf) ? new (std::nothrow) GrabSample(
                smp_buf, n, has_time, st, et, has_mtime, mt0, mt1, is_sync, is_preroll, is_discont) : nullptr;
            if (!nsmp) free(smp_buf);
            BYTE *old = nullptr;
            GrabSample *old_smp = nullptr;
            {
                tt::ScopedLock l(lock_);
                if (buffer_) {
                    old = buf_;
                    buf_ = staged;
                    buf_len_ = sz;
                    old_smp = cur_sample_;
                    cur_sample_ = nsmp;
                    have_ = true;
                } else {
                    old = staged;
                    old_smp = nsmp;
                }
            }
            free(old);
            if (old_smp) old_smp->Release();
        }
        GrabCbBox *cbb = nullptr;
        {
            tt::ScopedLock l(cb_lock_);
            cbb = cb_;
            if (cbb) cbb->pin();
        }
        if (cbb) {
            tt::UnwindUndo cb_undo(cbb, [](void *x) { static_cast<GrabCbBox *>(x)->unpin(); }, false);
            size_t slot = cbb->which == 0 ? 3u : 4u;
            if (tt_probe_com_slots(cbb->cb, { slot })) {
                tt::AppCall app;
                if (cbb->which == 0) cbb->cb->SampleCB(st / 1e7, s);
                else cbb->cb->BufferCB(st / 1e7, p, n);
            }
            cb_undo.end();
            cbb->unpin();
        }
        HRESULT hr = S_OK;
        if (out_->connected_locked()) {
            /* CTransInPlaceFilter: pass the upstream sample directly downstream without re-allocating. */
            hr = out_->deliver(s);
        }
        bool do_one_shot = false;
        {
            tt::ScopedLock l(lock_);
            do_one_shot = one_shot_;
            if (do_one_shot) done_ = true;
        }
        if (do_one_shot) {
            if (out_->connected_locked()) out_->deliver_eos();
            else notify(EC_COMPLETE, S_OK, (LONG_PTR)static_cast<IBaseFilter_ *>(this));
            return S_FALSE;
        }
        return hr;
    }
    HRESULT end_of_stream(InputPin *) override { return out_->connected_locked() ? out_->deliver_eos() : S_OK; }
    HRESULT begin_flush(InputPin *) override
    {
        return out_->connected_locked() ? out_->deliver_begin_flush() : S_OK;
    }
    HRESULT end_flush(InputPin *) override
    {
        { tt::ScopedLock l(lock_); done_ = false; }
        return out_->connected_locked() ? out_->deliver_end_flush() : S_OK;
    }
    HRESULT new_segment(InputPin *, REFERENCE_TIME a, REFERENCE_TIME b, double r) override
    {
        return out_->connected_locked() ? out_->deliver_new_segment(a, b, r) : S_OK;
    }
};

HRESULT WINAPI GrabMemInput::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG WINAPI GrabMemInput::AddRef() { return pin_->AddRef(); }
ULONG WINAPI GrabMemInput::Release() { return pin_->Release(); }
HRESULT WINAPI GrabMemInput::GetAllocator(IMemAllocator_ **out) { return pin_->mem_.GetAllocator(out); }
HRESULT WINAPI GrabMemInput::NotifyAllocator(IMemAllocator_ *alloc, BOOL readonly) { return pin_->mem_.NotifyAllocator(alloc, readonly); }
HRESULT WINAPI GrabMemInput::GetAllocatorRequirements(ALLOCATOR_PROPERTIES *props) { return pin_->mem_.GetAllocatorRequirements(props); }
HRESULT WINAPI GrabMemInput::Receive(IMediaSample_ *s)
{
    if (!s) return E_POINTER;
    return pin_->filter_->receive(pin_, s);
}
HRESULT WINAPI GrabMemInput::ReceiveMultiple(IMediaSample_ **s, LONG n, LONG *done)
{
    if (!s || !done) return E_POINTER;
    HRESULT hr = S_OK;
    *done = 0;
    for (LONG i = 0; i < n && hr == S_OK; i++) {
        hr = Receive(s[i]);
        if (hr == S_OK) (*done)++;
    }
    return hr;
}
HRESULT WINAPI GrabMemInput::ReceiveCanBlock() { return pin_->mem_.ReceiveCanBlock(); }

HRESULT GrabIn::check_type(const AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return S_FALSE;
    Grabber *g = (Grabber *)filter_;
    AM_MEDIA_TYPE want = {};
    {
        tt::ScopedLock l(g->lock_);
        want.majortype = g->want_.majortype;
        want.subtype = g->want_.subtype;
        want.formattype = g->want_.formattype;
    }
    if (!grab_mt_match(want, mt)) return S_FALSE;
    IPin_ *out_peer = nullptr;
    if (g->out_->ConnectedTo(&out_peer) >= 0 && out_peer) {
        tt::CallRefs refs;
        refs.hold(out_peer, [](void *p) { tt::com_release_safe(static_cast<IPin_ *>(p)); });
        if (!tt_probe_com_slots(out_peer, { 11 })) return S_FALSE;
        HRESULT hr;
        { tt::AppCall app; hr = out_peer->QueryAccept(mt); }
        if (hr != S_OK) return S_FALSE;
    }
    return S_OK;
}
HRESULT GrabIn::on_connect(IPin_ *) { return S_OK; }
HRESULT WINAPI GrabIn::EnumMediaTypes(IEnumMediaTypes_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    Grabber *g = (Grabber *)filter_;
    IPin_ *out_peer = nullptr;
    if (g->out_->ConnectedTo(&out_peer) < 0 || !out_peer) return VFW_E_NOT_CONNECTED;
    tt::CallRefs refs;
    refs.hold(out_peer, [](void *p) { tt::com_release_safe(static_cast<IPin_ *>(p)); });
    if (!tt_probe_com_slots(out_peer, { 12 })) return E_POINTER;
    HRESULT hr;
    { tt::AppCall app; hr = out_peer->EnumMediaTypes(out); }
    return hr;
}
HRESULT GrabOut::check_type(const AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return S_FALSE;
    Grabber *g = (Grabber *)filter_;
    AM_MEDIA_TYPE want = {};
    {
        tt::ScopedLock l(g->lock_);
        want.majortype = g->want_.majortype;
        want.subtype = g->want_.subtype;
        want.formattype = g->want_.formattype;
    }
    if (!grab_mt_match(want, mt)) return S_FALSE;
    IPin_ *in_peer = nullptr;
    if (g->in_->ConnectedTo(&in_peer) >= 0 && in_peer) {
        tt::CallRefs refs;
        refs.hold(in_peer, [](void *p) { tt::com_release_safe(static_cast<IPin_ *>(p)); });
        if (!tt_probe_com_slots(in_peer, { 11 })) return S_FALSE;
        HRESULT hr;
        { tt::AppCall app; hr = in_peer->QueryAccept(mt); }
        if (hr != S_OK) return S_FALSE;
    }
    return S_OK;
}
HRESULT WINAPI GrabOut::EnumMediaTypes(IEnumMediaTypes_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    Grabber *g = (Grabber *)filter_;
    IPin_ *in_peer = nullptr;
    if (g->in_->ConnectedTo(&in_peer) < 0 || !in_peer) return VFW_E_NOT_CONNECTED;
    tt::CallRefs refs;
    refs.hold(in_peer, [](void *p) { tt::com_release_safe(static_cast<IPin_ *>(p)); });
    if (!tt_probe_com_slots(in_peer, { 12 })) return E_POINTER;
    HRESULT hr;
    { tt::AppCall app; hr = in_peer->EnumMediaTypes(out); }
    return hr;
}
HRESULT GrabOut::on_connect(IPin_ *peer)
{
    if (!peer || !tt_probe_com_iface(peer, 3, true)) return E_POINTER;
    Grabber *g = (Grabber *)filter_;
    FilterPin self_pin(g);
    bool has_up = false;
    BOOL up_ro = FALSE;
    {
        tt::ScopedLock l(g->lock_);
        has_up = (g->in_->alloc_ != nullptr);
        up_ro = g->in_->readonly_ ? TRUE : FALSE;
    }
    IMemAllocator_ *up_alloc = nullptr;
    if (has_up && g->in_->mem_.GetAllocator(&up_alloc) >= 0 && up_alloc) {
        tt::CallRefs refs;
        refs.hold(up_alloc, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
        IMemInputPin_ *in = nullptr;
        HRESULT qhr;
        GUID iid_mem = IID_IMemInputPin;
        { tt::AppCall app; qhr = peer->QueryInterface(iid_mem, (void **)&in); }
        if (qhr < 0 || !in) return E_NOINTERFACE;
        refs.hold(in, [](void *p) { tt::com_release_safe(static_cast<IMemInputPin_ *>(p)); });
        if (!tt_probe_com_slots(in, { 4 })) return E_NOINTERFACE;
        HRESULT nhr;
        { tt::AppCall app; nhr = in->NotifyAllocator(up_alloc, up_ro); }
        if (nhr >= 0) {
            if (!adopt_conn(in, up_alloc, refs)) return VFW_E_NOT_CONNECTED;
            return S_OK;
        }
    }
    return OutputPin::on_connect(peer);
}
HRESULT WINAPI GrabOut::Connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt)
{
    if (!receiver || !tt_probe_com_slots(receiver, { 9 })) return E_POINTER;
    if (mt && !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
    Grabber *g = (Grabber *)filter_;
    FilterPin self_pin(g);
    {
        tt::ScopedLock l(filter_->lock_);
        if (peer_) return VFW_E_ALREADY_CONNECTED;
        if (filter_->state_ != State_Stopped) return VFW_E_NOT_STOPPED;
    }
    PIN_DIRECTION d;
    HRESULT dhr;
    { tt::AppCall app; dhr = receiver->QueryDirection(&d); }
    if (dhr >= 0 && d != PINDIR_INPUT) return VFW_E_INVALID_DIRECTION;
    HRESULT hr = VFW_E_NO_ACCEPTABLE_TYPES;
    if (mt && !(mt->majortype == GUID_NULL_) && !(mt->subtype == GUID_NULL_) && !(mt->formattype == GUID_NULL_)) {
        hr = try_connect(receiver, mt);
    } else {
        auto try_enum = [&](IEnumMediaTypes_ *en) {
            tt::CallRefs erefs;
            erefs.hold(en, [](void *p) { tt::com_release_safe(static_cast<IEnumMediaTypes_ *>(p)); });
            if (!tt_probe_com_slots(en, { 3 })) return;
            for (;;) {
                AM_MEDIA_TYPE *t = nullptr;
                ULONG got = 0;
                HRESULT nhr;
                { tt::AppCall app; nhr = en->Next(1, &t, &got); }
                if (nhr != S_OK || got != 1 || !t) break;
                erefs.hold(t, [](void *p) { mt_delete(static_cast<AM_MEDIA_TYPE *>(p)); });
                HRESULT tr = (tt_mem_readable(t, sizeof(*t)) && mt_match(mt, t) && check_type(t) == S_OK)
                             ? try_connect(receiver, t) : VFW_E_TYPE_NOT_ACCEPTED;
                erefs.undo(t);
                if (tr >= 0) { hr = tr; break; }
            }
        };
        IEnumMediaTypes_ *e = nullptr;
        HRESULT ehr = E_FAIL;
        if (tt_probe_com_slots(receiver, { 12 })) {
            tt::AppCall app;
            ehr = receiver->EnumMediaTypes(&e);
        }
        if (ehr >= 0 && e) try_enum(e);
        IEnumMediaTypes_ *se = nullptr;
        if (hr < 0 && EnumMediaTypes(&se) >= 0 && se) try_enum(se);
    }
    if (hr < 0) return hr;
    IPin_ *in_peer = nullptr;
    if (g->in_->ConnectedTo(&in_peer) >= 0 && in_peer) {
        tt::CallRefs in_refs;
        in_refs.hold(in_peer, [](void *p) { tt::com_release_safe(static_cast<IPin_ *>(p)); });
        auto *out_mt = static_cast<AM_MEDIA_TYPE *>(tt_heap_alloc(sizeof(AM_MEDIA_TYPE), true));
        auto *in_mt = static_cast<AM_MEDIA_TYPE *>(tt_heap_alloc(sizeof(AM_MEDIA_TYPE), true));
        auto free_mt_box = [](void *p) { auto *m = static_cast<AM_MEDIA_TYPE *>(p); AM_MEDIA_TYPE tmp = *m; tt_heap_free(m); mt_free(&tmp); };
        if (out_mt) in_refs.hold(out_mt, free_mt_box);
        if (in_mt) in_refs.hold(in_mt, free_mt_box);
        if (out_mt && in_mt && ConnectionMediaType(out_mt) >= 0 && g->in_->ConnectionMediaType(in_mt) >= 0) {
            bool same = (out_mt->majortype == in_mt->majortype && out_mt->subtype == in_mt->subtype &&
                         out_mt->formattype == in_mt->formattype && out_mt->cbFormat == in_mt->cbFormat &&
                         out_mt->bFixedSizeSamples == in_mt->bFixedSizeSamples &&
                         out_mt->bTemporalCompression == in_mt->bTemporalCompression &&
                         out_mt->lSampleSize == in_mt->lSampleSize &&
                         (!out_mt->cbFormat || (out_mt->pbFormat && in_mt->pbFormat &&
                          memcmp(out_mt->pbFormat, in_mt->pbFormat, out_mt->cbFormat) == 0)));
            if (!same && tt_probe_com_slots(in_peer, { 3, 5 })) {
                { tt::AppCall app; in_peer->Disconnect(); }
                g->in_->Disconnect();
                HRESULT chr;
                { tt::AppCall app; chr = in_peer->Connect(g->in_, out_mt); }
                if (chr < 0) { tt::AppCall app; in_peer->Connect(g->in_, in_mt); }
            }
        }
    }
    return hr;
}
void GrabOut::buffer_props(ALLOCATOR_PROPERTIES *p)
{
    Grabber *g = (Grabber *)filter_;
    p->cBuffers = 2; p->cbAlign = 1; p->cbPrefix = 0;
    p->cbBuffer = (LONG)mt_.lSampleSize;
    const BITMAPINFOHEADER_ *b = mt_bih(&mt_);
    if (b && (LONG)b->biSizeImage > p->cbBuffer) p->cbBuffer = (LONG)b->biSizeImage;
    ALLOCATOR_PROPERTIES up = {};
    bool has_up = false;
    { tt::ScopedLock l(g->lock_); has_up = (g->in_->alloc_ != nullptr); }
    IMemAllocator_ *up_alloc = nullptr;
    if (has_up && g->in_->mem_.GetAllocator(&up_alloc) >= 0 && up_alloc) {
        tt::CallRefs refs;
        refs.hold(up_alloc, [](void *a) { tt::com_release_safe(static_cast<IMemAllocator_ *>(a)); });
        if (tt_probe_com_slots(up_alloc, { 4 })) {
            HRESULT ghr;
            { tt::AppCall app; ghr = up_alloc->GetProperties(&up); }
            if (ghr >= 0) {
                if (up.cbBuffer > p->cbBuffer) p->cbBuffer = up.cbBuffer;
                if (up.cBuffers > p->cBuffers) p->cBuffers = up.cBuffers;
            }
        }
    }
    if (p->cbBuffer < 1) p->cbBuffer = 65536;
}

HRESULT GrabberImpl::QueryInterface(const GUID &iid, void **out) { return g->QueryInterface(iid, out); }
ULONG GrabberImpl::AddRef() { return g->AddRef(); }
ULONG GrabberImpl::Release() { return g->Release(); }
HRESULT GrabberImpl::SetOneShot(BOOL one) { tt::ScopedLock l(g->lock_); g->one_shot_ = one != 0; return S_OK; }
HRESULT GrabberImpl::SetMediaType(const AM_MEDIA_TYPE *mt)
{
    if (!mt) return E_POINTER;
    const AM_MEDIA_TYPE in = *mt;   /* a bad pointer raises (Win11 26100) */
    AM_MEDIA_TYPE nt = {};
    HRESULT hr = mt_copy(&nt, &in);
    {
        tt::ScopedLock l(g->lock_);
        std::swap(nt, g->want_);
    }
    mt_free(&nt);
    return hr;
}
HRESULT GrabberImpl::GetConnectedMediaType(AM_MEDIA_TYPE *mt)
{
    AM_MEDIA_TYPE tmp = {};
    BYTE *raw_fmt = nullptr;
    tt::IUnknown *unk = nullptr;
    tt::UnwindUndo pin_u(nullptr, ds::weak_pin_undo, true);
    ds::WeakStripe *st = nullptr;
    {
        tt::ScopedLock l(g->lock_);
        if (!g->in_->connected()) return VFW_E_NOT_CONNECTED;   /* before the pointer (Win11 26100) */
        if (!mt) return E_POINTER;
        tmp = g->in_->mt_;
        unk = tmp.pUnk;
        tmp.pUnk = nullptr;
        if (tmp.cbFormat && tmp.pbFormat) {
            raw_fmt = (BYTE *)malloc(tmp.cbFormat);
            if (!raw_fmt) return E_OUTOFMEMORY;
            memcpy(raw_fmt, tmp.pbFormat, tmp.cbFormat);
        } else {
            tmp.cbFormat = 0;
        }
        tmp.pbFormat = nullptr;
        if (unk) {
            st = ds::weak_pin_enter(&g->in_->mt_, pin_u);
            if (!st) unk = nullptr;
        }
    }
    if (unk) {
        tt::UnwindUndo raw_undo(raw_fmt, free, false);
        bool ok = tt::com_addref_safe(unk);
        ds::weak_pin_leave(st, pin_u);
        raw_undo.end();
        if (ok) tmp.pUnk = unk;
    }
    if (raw_fmt) {
        tt::UnwindUndo raw_undo(raw_fmt, free, false);
        tt::UnwindUndo unk_undo(tmp.pUnk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }, false);
        BYTE *fmt = (BYTE *)tt_CoTaskMemAlloc(tmp.cbFormat);
        unk_undo.end();
        raw_undo.end();
        if (!fmt) {
            free(raw_fmt);
            if (tmp.pUnk) tt::com_release_safe(tmp.pUnk);
            return E_OUTOFMEMORY;
        }
        memcpy(fmt, raw_fmt, tmp.cbFormat);
        free(raw_fmt);
        tmp.pbFormat = fmt;
    }
    if (!tt_poke_copy(mt, &tmp, sizeof tmp)) {
        if (tmp.pbFormat) tt_CoTaskMemFree(tmp.pbFormat);
        if (tmp.pUnk) tt::com_release_safe(tmp.pUnk);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT GrabberImpl::SetBufferSamples(BOOL buffer)
{
    GrabSample *drop = nullptr;
    {
        tt::ScopedLock l(g->lock_);
        g->buffer_ = buffer != 0;
        if (!g->buffer_) { drop = g->cur_sample_; g->cur_sample_ = nullptr; }
    }
    if (drop) drop->Release();
    return S_OK;
}
HRESULT GrabberImpl::GetCurrentSample(IMediaSample_ **s)
{
    if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER;
    *s = nullptr;
    GrabSample *ret = nullptr;
    {
        tt::ScopedLock l(g->lock_);
        if (!g->buffer_ || !g->cur_sample_ || !g->cur_sample_->try_addref()) return E_NOTIMPL;
        ret = g->cur_sample_;
    }
    *s = ret;
    return S_OK;
}
HRESULT GrabberImpl::GetCurrentBuffer(LONG *size, LONG *buf)
{
    if (!size) return E_POINTER;
    if (!buf) {
        size_t len = 0;
        {
            tt::ScopedLock l(g->lock_);
            if (!g->buffer_) return E_INVALIDARG;
            if (!g->have_) return VFW_E_WRONG_STATE;
            len = g->buf_len_;
        }
        LONG out_sz = (LONG)len;
        tt_guest_write(size, &out_sz, sizeof out_sz);
        return S_OK;
    }
    {
        tt::ScopedLock l(g->lock_);
        if (!g->buffer_) return E_INVALIDARG;
        if (!g->have_) return VFW_E_WRONG_STATE;
    }
    LONG cap = 0;
    tt_guest_read(&cap, size, sizeof cap);
    BYTE *copy = nullptr;
    size_t len = 0;
    {
        tt::ScopedLock l(g->lock_);
        if (!g->buffer_) return E_INVALIDARG;
        if (!g->have_) return VFW_E_WRONG_STATE;
        len = g->buf_len_;
        if (cap < (LONG)len) return E_OUTOFMEMORY;
        if (len) {
            copy = (BYTE *)malloc(len);
            if (!copy) return E_OUTOFMEMORY;
            memcpy(copy, g->buf_, len);
        }
    }
    if (copy) {
        tt::UnwindUndo copy_undo(copy, free, false);
        tt_guest_write(buf, copy, len);
        copy_undo.end();
        free(copy);
    }
    LONG out_sz = (LONG)len;
    tt_guest_write(size, &out_sz, sizeof out_sz);
    return S_OK;
}
HRESULT GrabberImpl::SetCallback(ISampleGrabberCB_ *cb, LONG which)
{
    if (which != 0 && which != 1) return E_INVALIDARG;
    FilterPin self_pin(g);
    GrabCbBox *nb = nullptr;
    if (cb) {
        size_t slot = which == 0 ? 3u : 4u;
        if (!tt_probe_com_slots(cb, { slot })) return E_INVALIDARG;
        nb = new (std::nothrow) GrabCbBox(cb, which);
        if (!nb) return E_OUTOFMEMORY;
        tt::UnwindUndo nb_undo(nb, [](void *x) { delete static_cast<GrabCbBox *>(x); }, false);
        {
            tt::AppCall app;
            cb->AddRef();
        }
        nb_undo.end();
    }
    GrabCbBox *old = nullptr;
    {
        tt::ScopedLock l(g->cb_lock_);
        old = g->cb_;
        g->cb_ = nb;
    }
    if (old) old->unpin();
    return S_OK;
}

} // namespace qedit_detail

static HRESULT create_sample_grabber_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (outer && !(*piid == IID_IUnknown)) return E_NOINTERFACE;
    auto *g = new (std::nothrow) qedit_detail::Grabber();
    if (g && (!g->in_ || !g->out_)) {
        g->inner_release();
        g = nullptr;
    }
    return tt::finish_agg(g, outer, *piid, out);
}

HRESULT create_sample_grabber(const GUID &iid, void **out)
{
    return create_sample_grabber_agg(nullptr, iid, out);
}

} // namespace ds

TT_COM_CLASS_AGG(SampleGrabber, CLSID_SampleGrabber, ds::create_sample_grabber_agg)
