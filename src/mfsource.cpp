/*
 * Media Foundation media sources: the source resolver (MFCreateSourceResolver), file byte streams
 * (MFCreateFile), presentation and stream descriptors with their media type handlers
 * (MFCreatePresentationDescriptor, MFCreateStreamDescriptor) and Titania's media source, which
 * demuxes any container FFmpeg reads (MP4, MKV/WebM, AVI, ASF/WMV, WAV, MP3, Ogg, ...) and delivers
 * the compressed samples through IMFMediaStream (H.264/HEVC as Annex B, like Windows' sources).
 * Decoding happens in the transforms the topology loader inserts (src/mftransform.cpp).
 *
 * Source protocol (as on Windows): Start queues MENewStream/MEUpdatedStream for each selected stream,
 * then MESourceStarted (MESourceSeeked when a running source gets a position) and
 * MEStreamStarted/MEStreamSeeked; each RequestSample is answered with MEMediaSample, and a stream's
 * end with MEEndOfStream, followed by MEEndOfPresentation once every active stream has ended.
 */
#include "mf_ffmpeg.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "mf_attr.h"
#include "mf_dxva_ifaces.h"
#include "http.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/fiber_tls.h"
#include "util/file_url.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/locked_copy.h"
#include "util/retire_drain.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/stream_copy.h"
#include "util/istream_read.h"
#include "util/try_alloc.h"
#include "util/rwlock.h"
#include <algorithm>
#include <deque>
#include <new>
#include <unordered_set>
#include "istream.h"
#include <fcntl.h>
#include <netdb.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include "util/filetime.h"
#include "util/poll_eintr.h"
#include "util/sysv_lock.h"

using namespace tt_mfattr;


constexpr HRESULT MF_E_END_OF_STREAM = (HRESULT)0xC00D3E84, MF_E_OPERATION_CANCELLED = (HRESULT)0xC00D36ED;
constexpr HRESULT NS_E_FILE_NOT_FOUND_ = (HRESULT)0xC00D001Au, NS_E_SERVER_NOT_FOUND_ = (HRESULT)0xC00D0035u;
TT_GUID(MF_BYTESTREAM_EFFECTIVE_URL_,      0x9afa0209, 0x89d1, 0x42af, 0x84, 0x56, 0x1d, 0xe6, 0xb5, 0x62, 0xd6, 0x91);
TT_GUID(MF_BYTESTREAM_LAST_MODIFIED_TIME_, 0xfc35828b, 0x3cb6, 0x460c, 0xa4, 0x24, 0xb6, 0x68, 0x12, 0x60, 0x37, 0x5a);
enum : DWORD { RES_MEDIASOURCE = 1, RES_BYTESTREAM = 2 };
enum : DWORD { OBJ_MEDIASOURCE = 0, OBJ_BYTESTREAM = 1, OBJ_INVALID = 2 };
/* private: identifies Titania's own objects behind an interface pointer */
TT_GUID(IID_TtMediaSource, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x41, 0x01);
TT_GUID(IID_TtResolverResult, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x41, 0x02);
TT_GUID(IID_TtByteCount, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x41, 0x03);

/* ================================================================== descriptors */

namespace {

inline bool probe_com_slot(const void *obj, size_t slot)
{
    void *fn = nullptr;
    return tt_peek_com_slot(obj, slot, &fn, false);
}

inline bool probe_activate(const void *act)
{
    void *fn = nullptr;
    return tt_peek_com_slot(act, 33, &fn, true);
}

template <class T> T *hold_comref(tt::CallRefs &refs, tt::ComBox<T> &&r)
{
    tt::ComBoxNode<T> *b = r.detach();
    if (!b) return nullptr;
    refs.hold(b, [](void *p) { if (p && !tt_unwind_ending) static_cast<tt::ComBoxNode<T> *>(p)->release(); });
    return b->ptr;
}
template <class T> std::vector<T *> *hold_comrefs(tt::CallRefs &refs, std::vector<tt::ComBox<T>> &v)
{
    auto *out = new (std::nothrow) std::vector<T *>();
    if (out) {
        refs.hold(out, [](void *p) { delete static_cast<std::vector<T *> *>(p); });
        if (!tt::try_vec_grow(*out, v.size())) out = nullptr;
    }
    for (auto &r : v) {
        T *p = hold_comref(refs, std::move(r));
        if (out && p) out->push_back(p);
    }
    std::vector<tt::ComBox<T>>().swap(v);
    return out;
}
template <class T> HRESULT poke_comref(tt::ComBox<T> &&r, T **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    tt::CallRefs refs;
    T *p = hold_comref(refs, std::move(r));
    if (p) {
        if (!tt::com_addref_safe(p)) return E_FAIL;
        return tt::com_publish_guest_owned(out, p);
    }
    return S_OK;
}

class TypeHandler final : public tt::Com<TypeHandler, IMFMediaTypeHandler_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::ComBox<IMFMediaType_>> types_;
    tt::ComBox<IMFMediaType_> current_;
    bool ok_ = true;
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TypeHandler *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->types_.empty() || self->current_) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->types_.empty()) {
                auto *n = self->types_.back().detach();
                self->types_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            if (auto *cn = self->current_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                cn->release();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    ~TypeHandler() { pthread_mutex_destroy(&lock_); }
    TypeHandler(DWORD n, IMFMediaType_ *const *types)
    {
        if (n && !tt::try_vec_grow(types_, n)) { ok_ = false; return; }
        for (DWORD i = 0; i < n; i++) {
            tt::ComBox<IMFMediaType_> r;
            if (!tt::ComBox<IMFMediaType_>::retain(types[i], r)) { ok_ = false; return; }
            types_.push_back(std::move(r));
        }
    }
    bool init_ok() const { return ok_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaTypeHandler }); }
    HRESULT WINAPI IsMediaTypeSupported(IMFMediaType_ *type, IMFMediaType_ **closest) override
    {
        if (closest && !tt::com_clear(closest)) return E_POINTER;
        if (!type) return E_POINTER;
        if (!tt_probe_com_iface(type, 33, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        std::vector<tt::ComBox<IMFMediaType_>> snap;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(snap, types_.size())) return E_OUTOFMEMORY;
            snap = types_;
        }
        auto *types_p = hold_comrefs(refs, snap);
        if (types_p) {
            for (IMFMediaType_ *t : *types_p) {
                DWORD f = 0;
                if (!tt_probe_com_iface(t, 36, true)) continue;
                HRESULT ehr;
                { tt::AppCall app; ehr = t->IsEqual(type, &f); }
                if (ehr >= 0 && (f & 7) == 7) return S_OK;   /* major type, subtype and format data */
            }
        }
        return MF_E_INVALIDMEDIATYPE;
    }
    HRESULT WINAPI GetMediaTypeCount(DWORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        DWORD c;
        { tt::ScopedLock l(lock_); c = (DWORD)types_.size(); }
        return tt::com_poke_u32_ms(n, c) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMediaTypeByIndex(DWORD i, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        tt::ComBox<IMFMediaType_> snap;
        {
            tt::SysvScopedLock l(lock_);
            if (i >= types_.size()) return MF_E_NO_MORE_TYPES;
            snap = types_[i];
        }
        return poke_comref(std::move(snap), type);
    }
    HRESULT WINAPI SetCurrentMediaType(IMFMediaType_ *type) override
    {
        if (!type) return E_POINTER;
        if (!tt_probe_com_iface(type, 11, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        tt::ComBox<IMFMediaType_> next, old;
        if (!tt::ComBox<IMFMediaType_>::retain(type, next)) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            old.swap(current_);
            current_.swap(next);
        }
        return S_OK;
    }
    HRESULT WINAPI GetCurrentMediaType(IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        tt::ComBox<IMFMediaType_> snap;
        {
            tt::SysvScopedLock l(lock_);
            snap = current_;
        }
        if (!snap) return MF_E_NOT_INITIALIZED;
        return poke_comref(std::move(snap), type);
    }
    HRESULT WINAPI GetMajorType(GUID *major) override
    {
        if (!major || !tt_mem_writable(major, sizeof(*major))) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBox<IMFMediaType_> snap;
        {
            tt::SysvScopedLock l(lock_);
            snap = current_ ? current_ : (types_.empty() ? tt::ComBox<IMFMediaType_>() : types_[0]);
        }
        IMFMediaType_ *s = hold_comref(refs, std::move(snap));
        if (!s) return MF_E_ATTRIBUTENOTFOUND;
        if (!tt_probe_com_iface(s, 11, true)) return E_INVALIDARG;
        tt::StackGuid sg(MF_MT_MAJOR_TYPE);
        if (!sg) return E_OUTOFMEMORY;
        GUID g{};
        HRESULT hr;
        { tt::AppCall app; hr = s->GetGUID(sg, &g); }
        if (hr < 0) return hr;
        return tt_probe_poke_copy(major, &g, sizeof(g)) ? S_OK : E_POINTER;
    }
};

class StreamDescriptor final : public Attributes<StreamDescriptor, IMFStreamDescriptor_> {
    DWORD id_;
    TypeHandler *handler_;
public:
    StreamDescriptor(DWORD id, TypeHandler *handler) : id_(id), handler_(handler) {}
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StreamDescriptor *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->handler_ || !self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *h = self->handler_) {
                self->handler_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                h->Release();
            }
            self->drain_attributes();
            retry.end();
        }
        delete self;
    }
    ~StreamDescriptor() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFStreamDescriptor }); }
    HRESULT WINAPI GetStreamIdentifier(DWORD *id) override { return tt::com_poke_u32_ms(id, id_) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetMediaTypeHandler(IMFMediaTypeHandler_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish(out, static_cast<IMFMediaTypeHandler_ *>(handler_), handler_);
    }
};

class PresentationDescriptor final : public Attributes<PresentationDescriptor, IMFPresentationDescriptor_> {
    struct Entry { IMFStreamDescriptor_ *sd; bool selected; };
    std::vector<Entry> streams_;
public:
    explicit PresentationDescriptor(std::vector<Entry> &&entries) : streams_(std::move(entries)) {}
    static PresentationDescriptor *create(DWORD n, IMFStreamDescriptor_ *const *sds)
    {
        tt::CallRefs refs;
        std::vector<Entry> entries;
        if (n && !tt::try_vec_grow(entries, n)) return nullptr;
        auto rel_sd = [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); };
        for (DWORD i = 0; i < n; i++) {
            if (!tt::com_addref_safe(sds[i])) return nullptr;
            refs.hold(sds[i], rel_sd);
            entries.push_back({ sds[i], false });
        }
        PresentationDescriptor *pd = new (std::nothrow) PresentationDescriptor(std::move(entries));
        if (!pd) return nullptr;
        for (DWORD i = n; i--;) refs.give(sds[i]);
        return pd;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PresentationDescriptor *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->streams_.empty() || !self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->streams_.empty()) {
                IMFStreamDescriptor_ *sd = self->streams_.back().sd;
                self->streams_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(sd);
            }
            self->drain_attributes();
            retry.end();
        }
        delete self;
    }
    ~PresentationDescriptor() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFPresentationDescriptor }); }
    HRESULT WINAPI GetStreamDescriptorCount(DWORD *n) override { return tt::com_poke_u32_ms(n, (DWORD)streams_.size()) ? S_OK : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetStreamDescriptorByIndex(DWORD i, BOOL *selected, IMFStreamDescriptor_ **out) override
    {
        if (!selected || !out || !tt_mem_writable(selected, sizeof(*selected)) || !tt::com_clear(out)) return E_POINTER;
        BOOL sel = FALSE;
        IMFStreamDescriptor_ *sd = nullptr;
        {
            tt::CallLock l(&lock_);
            if (i >= streams_.size()) return E_INVALIDARG;
            sel = streams_[i].selected;
            sd = streams_[i].sd;   /* streams_ is immutable after construction */
        }
        if (!tt::com_addref_safe(sd)) return E_FAIL;
        BOOL prev_sel = FALSE;
        bool have_prev = tt_probe_peek_copy(&prev_sel, selected, sizeof(prev_sel));
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(selected), (uint32_t)sel) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), sd)) {
            if (have_prev) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(selected), (uint32_t)prev_sel);
            (void)tt::com_clear(out);
            tt::com_release_safe(sd);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SelectStream(DWORD i) override { tt::CallLock l(&lock_); if (i >= streams_.size()) return E_INVALIDARG; streams_[i].selected = true; return S_OK; }
    HRESULT WINAPI DeselectStream(DWORD i) override { tt::CallLock l(&lock_); if (i >= streams_.size()) return E_INVALIDARG; streams_[i].selected = false; return S_OK; }
    HRESULT WINAPI Clone(IMFPresentationDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<Entry> snap;
        {
            tt::CallLock l(&lock_);
            if (!tt::try_vec_grow(snap, streams_.size())) return E_OUTOFMEMORY;
            snap = streams_;
        }
        std::vector<IMFStreamDescriptor_ *> sds;
        if (!tt::try_vec_grow(sds, snap.size())) return E_OUTOFMEMORY;
        for (auto &e : snap) sds.push_back(e.sd);
        PresentationDescriptor *pd = PresentationDescriptor::create((DWORD)sds.size(), sds.data());
        if (!pd) return E_OUTOFMEMORY;
        for (size_t i = 0; i < snap.size(); i++) pd->streams_[i].selected = snap[i].selected;
        CopyAllItems(pd);
        return tt::com_publish_owned(out, static_cast<IMFPresentationDescriptor_ *>(pd), pd);
    }
};
}   /* namespace */

HRESULT tt_mf_create_stream_descriptor(DWORD id, DWORD n, IMFMediaType_ **types, IMFStreamDescriptor_ **out)
{
    bool out_ok = tt::com_clear(out);
    if (!n || !types) return E_INVALIDARG;
    if (!out_ok) return E_POINTER;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(void *), &arr_bytes) || !tt_mem_readable(types, arr_bytes))
        return E_INVALIDARG;
    std::vector<IMFMediaType_ *> snap;
    if (!tt::try_vec_grow(snap, n)) return E_OUTOFMEMORY;
    snap.resize(n);
    if (!tt_peek_copy(snap.data(), types, arr_bytes)) return E_INVALIDARG;
    for (DWORD i = 0; i < n; i++) if (!tt_probe_com_iface(snap[i], 11, true)) return E_INVALIDARG;
    TypeHandler *h = new (std::nothrow) TypeHandler(n, snap.data());
    if (!h || !h->init_ok()) { if (h) h->Release(); return E_OUTOFMEMORY; }
    StreamDescriptor *sd = new (std::nothrow) StreamDescriptor(id, h);
    if (!sd) { h->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFStreamDescriptor_ *>(sd), sd);
}
HRESULT tt_mf_create_presentation_descriptor(DWORD n, IMFStreamDescriptor_ **sds, IMFPresentationDescriptor_ **out)
{
    bool out_ok = tt::com_clear(out);
    if (!n || !sds) return E_INVALIDARG;
    if (!out_ok) return E_POINTER;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(void *), &arr_bytes) || !tt_mem_readable(sds, arr_bytes))
        return E_INVALIDARG;
    std::vector<IMFStreamDescriptor_ *> snap;
    if (!tt::try_vec_grow(snap, n)) return E_OUTOFMEMORY;
    snap.resize(n);
    if (!tt_peek_copy(snap.data(), sds, arr_bytes)) return E_INVALIDARG;
    for (DWORD i = 0; i < n; i++) if (!tt_probe_com_iface(snap[i], 3, true)) return E_INVALIDARG;
    PresentationDescriptor *pd = PresentationDescriptor::create(n, snap.data());
    if (!pd) return E_OUTOFMEMORY;
    return tt::com_publish_owned(out, static_cast<IMFPresentationDescriptor_ *>(pd), pd);
}
static WINAPI HRESULT tt_MFCreateStreamDescriptor(DWORD id, DWORD n, IMFMediaType_ **types, IMFStreamDescriptor_ **out)
{ return tt_mf_create_stream_descriptor(id, n, types, out); }
static WINAPI HRESULT tt_MFCreatePresentationDescriptor(DWORD n, IMFStreamDescriptor_ **sds, IMFPresentationDescriptor_ **out)
{
    /* an application may create one without streams (Win11 26100); the runtime's own sources still need one */
    if (!n && tt::com_clear(out)) {
        PresentationDescriptor *pd = PresentationDescriptor::create(0, nullptr);
        if (!pd) return E_OUTOFMEMORY;
        return tt::com_publish_owned(out, static_cast<IMFPresentationDescriptor_ *>(pd), pd);
    }
    return tt_mf_create_presentation_descriptor(n, sds, out);
}

/* ================================================================== file byte streams */

namespace {
/* the result object of BeginRead/BeginWrite: the byte count */
static pthread_rwlock_t g_mfsrc_live_lock = PTHREAD_RWLOCK_INITIALIZER;
static std::unordered_set<void *> g_live_byte_counts;
static std::unordered_set<void *> g_live_resolver_results;
static pthread_rwlock_t g_sbs_live_lock = PTHREAD_RWLOCK_INITIALIZER;
static std::unordered_set<const void *> g_live_stream_bs;
static pthread_rwlock_t g_bsi_live_lock = PTHREAD_RWLOCK_INITIALIZER;
static std::unordered_set<const void *> g_live_bs_istream;

struct IByteCount : tt::IUnknown { ULONG n; };
class ByteCount final : public tt::Com<ByteCount, IByteCount> {
    LONG live_refs_ = 1;
    explicit ByteCount(ULONG c) { n = c; }
public:
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&live_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&live_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static ByteCount *try_acquire(tt::IUnknown *unk)
    {
        if (!unk) return nullptr;
        tt::SysvScopedRdLock l(g_mfsrc_live_lock);
        if (g_live_byte_counts.find(static_cast<void *>(unk)) == g_live_byte_counts.end()) return nullptr;
        auto *bc = static_cast<ByteCount *>(static_cast<IByteCount *>(unk));
        return bc->try_addref() ? bc : nullptr;
    }
    static ByteCount *create(ULONG c)
    {
        ByteCount *bc = new (std::nothrow) ByteCount(c);
        if (!bc) return nullptr;
        bool ok = false;
        {
            tt::SysvScopedWrLock l(g_mfsrc_live_lock);
            if (tt::try_hash_insert_probe(g_live_byte_counts)) {
                g_live_byte_counts.insert(static_cast<void *>(static_cast<IByteCount *>(bc)));
                ok = true;
            }
        }
        if (!ok) { delete bc; return nullptr; }
        return bc;
    }
    ~ByteCount()
    {
        tt::SysvScopedWrLock l(g_mfsrc_live_lock);
        g_live_byte_counts.erase(static_cast<void *>(static_cast<IByteCount *>(this)));
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_TtByteCount }); }
};
HRESULT end_count(IMFAsyncResult_ *r, ULONG *n)
{
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 0u)) return E_INVALIDARG;
    if (!tt_probe_com_iface(r, 8, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    tt::IUnknown *o = nullptr;
    HRESULT ghr;
    { tt::AppCall app; ghr = r->GetObject(&o); }
    if (ghr < 0 || !o) return E_INVALIDARG;
    refs.hold(o, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    ByteCount *c = ByteCount::try_acquire(o);
    if (c) refs.hold(c);
    refs.undo(o);
    if (!c) return E_INVALIDARG;
    ULONG val = c->n;
    refs.undo(c);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), (uint32_t)val)) return E_POINTER;
    tt::AppCall app;
    return r->GetStatus();
}

class StreamAttrs final : public Attributes<StreamAttrs, IMFAttributes_> {
    tt::IUnknown *owner_;
public:
    explicit StreamAttrs(tt::IUnknown *owner) : owner_(owner) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
};

/* IMFByteStream::Seek of both byte streams: an unknown origin or a position before the start fails with
 * E_INVALIDARG, and the current position is reported either way (Windows 11) */
HRESULT seek_pos(pthread_mutex_t &lock, QWORD &cur, int origin, LONGLONG off, DWORD flags, QWORD *pos)
{
    (void)flags;
    QWORD now;
    HRESULT hr;
    {
        tt::ScopedLock l(lock);
        QWORD base = origin == 0 ? 0 : cur;
        hr = (origin != 0 && origin != 1)
            || (off < 0 && (QWORD)-(off + 1) >= base)   /* before the start */
            || (off > 0 && (QWORD)off > UINT64_MAX - base)   /* past 2^64 */
            ? E_INVALIDARG : S_OK;
        if (hr == S_OK) cur = base + (QWORD)off;
        now = cur;
    }
    /* Intentional off-lock write: preserves Win11 AV parity pinned by wave_1440_media_lock_faults. */
    if (pos) *pos = now;
    return hr;
}

[[gnu::noinline, gnu::cold]] static WINAPI HRESULT bytestream_qi_ext_ms(pthread_mutex_t *lock, tt_mf_ifaces::ByteStreamExtState **extp,
                                                                        tt::IUnknown *owner, IMFByteStream_ *bs, const GUID *piid, void **out)
{
    tt_mf_ifaces::ByteStreamExtState *ext = nullptr;
    {
        tt::SysvScopedLock l(*lock);
        if (!*extp) *extp = tt_mf_ifaces::new_bytestream_ext_state(owner, bs);
        ext = *extp;
    }
    return tt_mf_ifaces::qi_bytestream_ext(ext, *piid, out);
}

class FileStream final : public tt::Com<FileStream, IMFByteStream_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    HANDLE h_;
    tt::Ref file_;   /* h_'s object: fd_ is its descriptor, not a second one, which may not be had once the open has emptied the file */
    int fd_;
    DWORD access_;
    QWORD pos_ = 0;
    void close_file()   /* the last error stays */
    {
        static void *s_close;
        const DWORD kept = tt_get_last_error();
        if (fd_ >= 0 && !file_) close(fd_);
        fd_ = -1;
        file_ = tt::Ref();
        if (h_) ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "kernel32", "CloseHandle"))(h_);
        h_ = nullptr;
        tt_set_last_error(kept);
    }
    StreamAttrs attrs_{ this };
    tt_mf_ifaces::ByteStreamExtState *ext_ = nullptr;
    HRESULT complete(HRESULT hr, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state)
    {
        ByteCount *c = ByteCount::create(n);
        if (!c) return E_OUTOFMEMORY;
        IMFAsyncResult_ *r = nullptr;
        HRESULT cr = tt_mf_create_async_result(c, cb, state, &r);
        c->Release();
        if (cr < 0 || !r) return cr < 0 ? cr : E_OUTOFMEMORY;
        r->SetStatus(hr);
        tt_mf_invoke(r);
        r->Release();
        return S_OK;
    }
public:
    explicit FileStream(int fd, DWORD access) : h_(nullptr), fd_(fd), access_(access) {}   /* takes fd */
    /* takes h, a file open through CreateFileW, which keeps others from it until Close */
    FileStream(HANDLE h, DWORD access) : h_(h), file_(tt::handle(h, TT_OBJ_FILE)), fd_(file_ ? file_->u.file.fd : -1), access_(access) {}
    int fd() const { return fd_; }
    ~FileStream() { close_file(); tt_mf_ifaces::delete_bytestream_ext_state(ext_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IMFAttributes)
            return tt::com_publish(out, static_cast<IMFAttributes_ *>(&attrs_), this);
        if (g == tt_mf_ifaces::IID_IMFByteStreamBuffering ||
            g == tt_mf_ifaces::IID_IMFByteStreamTimeSeek ||
            g == tt_mf_ifaces::IID_IMFByteStreamCacheControl ||
            g == tt_mf_ifaces::IID_IMFSampleOutputStream)
            return bytestream_qi_ext_ms(&lock_, &ext_, this, this, &g, out);
        return qi(g, out, { &IID_IMFByteStream });
    }
    /* after Close (Windows 11): no capabilities, Get/IsEndOfStream/Read/Write MF_E_INVALIDREQUEST, SetLength
     * E_UNEXPECTED, Flush/Close E_INVALIDARG */
    HRESULT WINAPI GetCapabilities(DWORD *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
        const int fd = tt::locked_copy(lock_, fd_);
        DWORD v = fd < 0 ? 0 : 4 /* SEEKABLE */ | ((access_ & 1) ? 1 /* READABLE */ : 0) | ((access_ & 2) ? 2 /* WRITABLE */ : 0);
        return tt::com_poke_u32_ms(caps, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetLength(QWORD *len) override
    {
        if (!len) return E_INVALIDARG;
        if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        struct stat st;
        {
            tt::SysvScopedLock l(lock_);
            if (fd_ < 0 || fstat(fd_, &st) < 0) return MF_E_INVALIDREQUEST;
        }
        QWORD sz = (QWORD)st.st_size;
        return tt_probe_poke_copy(len, &sz, sizeof(sz)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetLength(QWORD len) override
    {
        tt::SysvScopedLock l(lock_);
        if (fd_ < 0) return E_UNEXPECTED_;
        if (!(access_ & 2)) return E_FAIL;   /* Windows: not E_ACCESSDENIED */
        if (len > (QWORD)std::numeric_limits<off_t>::max()) return E_FAIL;
        int rc;
        do { rc = ftruncate(fd_, (off_t)len); } while (rc < 0 && errno == EINTR);
        if (rc < 0) return E_FAIL;
        if (pos_ > len) pos_ = len;   /* Windows 11: a shortened stream pulls the position back to its end */
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCurrentPosition(QWORD *pos) override
    {
        if (!pos) return E_INVALIDARG;
        if (!tt_mem_writable(pos, sizeof(*pos))) return E_POINTER;
        QWORD p = tt::locked_copy(lock_, pos_);
        return tt_probe_poke_copy(pos, &p, sizeof(p)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCurrentPosition(QWORD pos) override { tt::ScopedLock l(lock_); pos_ = pos; return S_OK; }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override
    {
        if (!eos) return E_INVALIDARG;
        if (!tt_mem_writable(eos, sizeof(*eos))) return E_POINTER;
        QWORD len = 0;
        HRESULT hr = GetLength(&len);
        if (hr < 0) return hr;
        QWORD cur = 0;
        { tt::SysvScopedLock l(lock_); cur = pos_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(eos), (uint32_t)(cur >= len ? TRUE : FALSE)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override
    {
        if (!buf) return E_INVALIDARG;
        if (n && !tt_mem_writable(buf, n)) return E_POINTER;
        if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u)) return E_POINTER;
        ssize_t total;
        {
            tt::SysvScopedLock l(lock_);
            if (fd_ < 0) return MF_E_INVALIDREQUEST;
            if (!(access_ & 1)) return (HRESULT)0x80070005;
            total = tt_pread_some(fd_, buf, n, pos_);
            if (total < 0) return E_FAIL;
            pos_ += (QWORD)total;
        }
        if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), (uint32_t)(ULONG)total)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!buf || !tt_probe_com_iface(cb, 5, true) || (state && !tt_probe_com_iface(state, 3, true))) return E_INVALIDARG;
        ULONG got = 0;
        HRESULT hr = Read(buf, n, &got);
        return complete(hr, got, cb, state);
    }
    HRESULT WINAPI EndRead(IMFAsyncResult_ *r, ULONG *got) override { return end_count(r, got); }
    HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *written) override
    {
        if (!buf) return E_INVALIDARG;
        if (n && !tt_mem_readable(buf, n)) return E_POINTER;
        if (written && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(written), 0u)) return E_POINTER;
        {
            tt::SysvScopedLock l(lock_);
            if (fd_ < 0) return MF_E_INVALIDREQUEST;
            if (!(access_ & 2)) return (HRESULT)0x80070005;
            if (!tt_pwrite_all(fd_, buf, n, pos_)) return E_FAIL;
            pos_ += n;
        }
        if (written && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(written), (uint32_t)n)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!buf || !tt_probe_com_iface(cb, 5, true) || (state && !tt_probe_com_iface(state, 3, true))) return E_INVALIDARG;
        ULONG done = 0;
        HRESULT hr = Write(buf, n, &done);
        return complete(hr, done, cb, state);
    }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *r, ULONG *written) override { return end_count(r, written); }
    HRESULT WINAPI TT_NOSP Seek(int origin, LONGLONG off, DWORD flags, QWORD *pos) override { return seek_pos(lock_, pos_, origin, off, flags, pos); }
    HRESULT WINAPI Flush() override
    {
        int dup_fd = -1;
        int e = 0;
        tt::UnwindUndo fd_undo((void *)nullptr, [](void *p) {
            if (!p) return;
            int saved = errno;
            close((int)(intptr_t)p - 1);
            errno = saved;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock_);
            if (fd_ < 0) return E_INVALIDARG;
            if (access_ & 2) {
                dup_fd = fcntl(fd_, F_DUPFD_CLOEXEC, 0);
                if (dup_fd >= 0) fd_undo.held((void *)(intptr_t)(dup_fd + 1));
                else e = tt_fd_sync(fd_, true);   /* no free descriptor */
            }
        }
        if (dup_fd >= 0) {
            e = tt_fd_sync(dup_fd, true);
            tt_nosuspend_enter();
            fd_undo.end();
            close(dup_fd);
            tt_nosuspend_leave();
        }
        return e ? (HRESULT)(0x80070000u | (tt_errno_to_win(e) & 0xFFFFu)) : S_OK;
    }
    HRESULT WINAPI Close() override
    {
        tt::SysvScopedLock l(lock_);
        if (fd_ < 0) return E_INVALIDARG;
        close_file();
        return S_OK;
    }
};
}   /* namespace */

/* nobody else may write to the file while the stream is there; with MF_FILEFLAGS_ALLOW_WRITE_SHARING the stream opens beside
 * someone who writes already (win26100 sweep176 q1440.mf.MFCreateFile.*) */
static HRESULT open_file(const WCHAR *path, DWORD access, DWORD mode, DWORD flags, IMFByteStream_ **out)
{
    static const BYTE disp[] = { 3 /* FAIL_IF_NOT_EXIST: OPEN_EXISTING */, 1 /* FAIL_IF_EXIST: CREATE_NEW */, 5 /* RESET_IF_EXIST: TRUNCATE_EXISTING */,
                                 4 /* APPEND_IF_EXIST: OPEN_ALWAYS */, 2 /* DELETE_IF_EXIST: CREATE_ALWAYS */ };
    if (mode >= sizeof disp || (mode == 2 && !(access & 2))) return E_INVALIDARG;
    static void *s_open;
    const DWORD kept = tt_get_last_error();
    auto open_with = [&](DWORD share) {
        return ((HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_cached_builtin(&s_open, "kernel32", "CreateFileW"))(
            path, ((access & 1) ? 0x80000000u : 0) | ((access & 2) ? 0x40000000u : 0), share, nullptr, disp[mode], 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    };
    HANDLE h = open_with(5 /* FILE_SHARE_READ | FILE_SHARE_DELETE */);
    if (h == INVALID_HANDLE_VALUE && (flags & 2 /* MF_FILEFLAGS_ALLOW_WRITE_SHARING */) && tt_get_last_error() == 32 /* ERROR_SHARING_VIOLATION */)
        h = open_with(7);
    if (h == INVALID_HANDLE_VALUE) return (HRESULT)(0x80070000u | (tt_get_last_error() & 0xFFFF));
    tt_set_last_error(kept);
    FileStream *f = new (std::nothrow) FileStream(h, access & 3);
    if (!f) {
        static void *s_close;
        ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "kernel32", "CloseHandle"))(h);
        return E_OUTOFMEMORY;
    }
    struct stat st;
    if (fstat(f->fd(), &st)) { f->Release(); return E_FAIL; }
    if (mode == 3) f->SetCurrentPosition((QWORD)st.st_size);
    return tt::com_publish_owned(out, static_cast<IMFByteStream_ *>(f), f);
}
static WINAPI HRESULT tt_MFCreateFile(DWORD access, DWORD mode, DWORD flags, const WCHAR *url, IMFByteStream_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!url) return E_POINTER;
    if (!(access & 3) || access > 3) return E_INVALIDARG;
    std::u16string path;
    bool oom = false;
    if (!tt_peek_guest_wstr(url, path, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    if (path.empty()) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (HRESULT)0x80070003u;
    }
    return open_file((const WCHAR *)path.c_str(), access, mode, flags, out);
}

/* (the name for a sink or a source resolver may be a file: URL, which MFCreateFile does not take) */
static HRESULT create_file_url(DWORD access, DWORD mode, DWORD flags, const WCHAR *url, IMFByteStream_ **out)
{
    if (url && out) {
        tt::U8 u(url);
        if (!u.c_str()) return E_OUTOFMEMORY;
        size_t ulen = strlen(u.c_str());
        std::string us, win, raw;
        if (!tt::try_str_reserve(us, ulen)) return E_OUTOFMEMORY;
        us.assign(u.c_str(), ulen);
        bool is_file = false;
        if (tt_file_url_to_win_path_u8(us, &win, &raw, &is_file) && is_file) {
            tt::U16 w(win.c_str());
            if (!w.c_str()) return E_OUTOFMEMORY;
            return tt_MFCreateFile(access, mode, flags, w.c_str(), out);
        }
    }
    return tt_MFCreateFile(access, mode, flags, url, out);
}
HRESULT tt_mf_create_file(DWORD access, DWORD mode, const WCHAR *url, IMFByteStream_ **out) { return create_file_url(access, mode, 0, url, out); }
/* Open a local media file with Win11 share modes (sweep176 q1440.mf.{MFCreateSourceReaderFromURL,CreateObjectFromURL.MEDIASOURCE}):
 * share_0 -> 0x80070020; held by a writer sharing read -> 0xC00D36C4 (MF_E_UNSUPPORTED_BYTESTREAM_TYPE). */
HRESULT tt_mf_open_media_url(const WCHAR *url, IMFByteStream_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    HRESULT hr = create_file_url(1 /* READ */, 0 /* OPEN_EXISTING */, 0, url, out);
    if (hr == (HRESULT)0x80070020u) {
        IMFByteStream_ *probe = nullptr;
        if (create_file_url(1, 0, 2 /* MF_FILEFLAGS_ALLOW_WRITE_SHARING */, url, &probe) >= 0 && probe) {
            probe->Release();
            return (HRESULT)0xC00D36C4u;   /* MF_E_UNSUPPORTED_BYTESTREAM_TYPE */
        }
    }
    return hr;
}

/* ------------------------------------------------------------------ byte streams over an IStream */

namespace {
constexpr HRESULT MF_E_UNEXPECTED_ = (HRESULT)0xC00D36BB, MF_E_OPERATION_CANCELLED_ = (HRESULT)0xC00D36ED;
/* MFCreateMFByteStreamOnStream: the IStream's position is the byte stream's, set before every call */
class StreamByteStream final : public tt::Com<StreamByteStream, IMFByteStream_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    /* the IStream has one position: Seek + Read/Write + the pos_ update are one step, or concurrent
     * (Begin)Read calls read the same bytes twice. Fiber-keyed recursive lock. Taken before lock_. */
    tt::CallMutex io_;
    IStream_ *s_;
    QWORD pos_ = 0;
    bool closed_ = false;
    bool is_closed() const { return __atomic_load_n(&closed_, __ATOMIC_ACQUIRE); }
    StreamAttrs attrs_{ this };
    tt_mf_ifaces::ByteStreamExtState *ext_ = nullptr;
    HRESULT complete(HRESULT hr, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state)
    {
        ByteCount *c = ByteCount::create(n);
        if (!c) return E_OUTOFMEMORY;
        IMFAsyncResult_ *r = nullptr;
        HRESULT cr = tt_mf_create_async_result(c, cb, state, &r);
        c->Release();
        if (cr < 0 || !r) return cr < 0 ? cr : E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(r);
        r->SetStatus(hr);
        tt_mf_invoke(r);
        return S_OK;
    }
    struct AsyncIoJob {
        StreamByteStream *self;
        BYTE *rbuf;
        const BYTE *wbuf;
        ULONG n;
        IMFAsyncCallback_ *cb;
        tt::IUnknown *state;
        bool write;
    };
    static void run_io_job(void *p)
    {
        AsyncIoJob *j = (AsyncIoJob *)p;
        StreamByteStream *self = j->self;
        BYTE *rbuf = j->rbuf;
        const BYTE *wbuf = j->wbuf;
        ULONG n = j->n;
        IMFAsyncCallback_ *cb = j->cb;
        tt::IUnknown *state = j->state;
        bool write = j->write;
        delete j;
        tt::CallRefs refs;
        refs.hold(self);
        if (state) refs.hold(state, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
        if (cb) refs.hold(cb, [](void *x) { tt::com_release_safe(static_cast<IMFAsyncCallback_ *>(x)); });
        ULONG done = 0;
        HRESULT hr = write ? self->Write(wbuf, n, &done) : self->Read(rbuf, n, &done);
        self->complete(hr, done, cb, state);
    }
    explicit StreamByteStream(IStream_ *s) : s_(s) {}
public:
    static StreamByteStream *create(IStream_ *s)
    {
        tt::CallRefs refs;
        { tt::AppCall app; s->AddRef(); }
        refs.hold(s, [](void *p) { tt::com_release_safe(static_cast<IStream_ *>(p)); });
        { tt::AppCall app; s->Seek(0, 0, nullptr); }
        StreamByteStream *obj = new (std::nothrow) StreamByteStream(s);
        if (!obj) return nullptr;
        bool ok = false;
        {
            tt::SysvScopedWrLock l(g_sbs_live_lock);
            if (tt::try_hash_insert_probe(g_live_stream_bs)) {
                g_live_stream_bs.insert(static_cast<const IMFByteStream_ *>(obj));
                ok = true;
            }
        }
        if (!ok) {
            obj->s_ = nullptr;
            delete obj;
            return nullptr;
        }
        refs.give(s);
        return obj;
    }
    /* what holds the bytes: the IStream below one of these, else the byte stream itself (spoof- & UAF-safe) */
    static void *data_of(IMFByteStream_ *bs)
    {
        if (!bs) return nullptr;
        tt::SysvScopedRdLock l(g_sbs_live_lock);
        return g_live_stream_bs.count(bs) ? (void *)static_cast<StreamByteStream *>(bs)->s_ : (void *)bs;
    }
    LONG own_refs_ = 1;
    ~StreamByteStream()
    {
        { tt::SysvScopedWrLock l(g_sbs_live_lock); g_live_stream_bs.erase(static_cast<const IMFByteStream_ *>(this)); }
        tt_mf_ifaces::delete_bytestream_ext_state(ext_);
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StreamByteStream *>(p);
        if (!self || tt_unwind_ending) return;
        IStream_ *s = self->s_;
        self->s_ = nullptr;
        delete self;
        if (s) tt::com_release_safe(s);
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IMFAttributes)
            return tt::com_publish(out, static_cast<IMFAttributes_ *>(&attrs_), this);
        if (g == tt_mf_ifaces::IID_IMFByteStreamBuffering ||
            g == tt_mf_ifaces::IID_IMFByteStreamTimeSeek ||
            g == tt_mf_ifaces::IID_IMFByteStreamCacheControl ||
            g == tt_mf_ifaces::IID_IMFSampleOutputStream)
            return bytestream_qi_ext_ms(&lock_, &ext_, this, this, &g, out);
        return qi(g, out, { &IID_IMFByteStream });
    }
    HRESULT WINAPI GetCapabilities(DWORD *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
        if (is_closed()) return MF_E_INVALIDREQUEST;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        STATSTG_ st = {};
        HRESULT hr = tt_istream_stat(s_, &st, sizeof(st), 1 /* STATFLAG_NONAME */, true);
        if (hr < 0) return hr;
        DWORD val = 1 /* READABLE */ | 4 /* SEEKABLE */ | ((st.grfMode & 3) ? 2 /* WRITABLE: STGM_WRITE or STGM_READWRITE */ : 0);
        return tt::com_poke_u32_ms(caps, val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetLength(QWORD *len) override
    {
        if (!len) return E_INVALIDARG;
        if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        if (is_closed()) return MF_E_INVALIDREQUEST;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        STATSTG_ st = {};
        HRESULT hr = tt_istream_stat(s_, &st, sizeof(st), 1, true);
        if (hr >= 0 && !tt_probe_poke_copy(len, &st.cbSize, sizeof(*len))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI SetLength(QWORD len) override
    {
        if (is_closed()) return MF_E_INVALIDREQUEST;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        HRESULT hr;
        { tt::AppCall app; hr = s_->SetSize(len); }
        if (hr >= 0) {
            tt::SysvScopedLock l(lock_);
            if (pos_ > len) pos_ = len;   /* Windows 11: a shortened stream pulls the position back to its end */
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetCurrentPosition(QWORD *pos) override
    {
        if (!pos) return E_INVALIDARG;
        if (!tt_mem_writable(pos, sizeof(*pos))) return E_POINTER;
        if (is_closed()) return MF_E_INVALIDREQUEST;
        QWORD p = tt::locked_copy(lock_, pos_);
        return tt_probe_poke_copy(pos, &p, sizeof(p)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCurrentPosition(QWORD pos) override
    {
        if (is_closed()) return MF_E_INVALIDREQUEST;
        tt::ScopedLock l(lock_);
        pos_ = pos;
        return S_OK;
    }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override
    {
        if (!eos) return E_INVALIDARG;
        if (!tt_mem_writable(eos, sizeof(*eos))) return E_POINTER;
        if (is_closed()) return MF_E_INVALIDREQUEST;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        QWORD len = 0;
        HRESULT hr = GetLength(&len);
        if (hr < 0) return hr;
        QWORD cur = 0;
        { tt::SysvScopedLock l(lock_); cur = pos_; }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(eos), (uint32_t)(cur >= len ? TRUE : FALSE)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override
    {
        if (!buf || (n && !tt_mem_writable(buf, n))) return E_INVALIDARG;
        if (got && !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        if (is_closed()) { if (got) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u); return MF_E_INVALIDREQUEST; }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        size_t done_sz = 0;
        ULONG done = 0;
        HRESULT hr = MF_E_INVALIDREQUEST;
        {
            tt::UnwindLock io_lock(io_);
            if (!is_closed()) {
                QWORD pos = 0;
                { tt::SysvScopedLock l(lock_); pos = pos_; }
                hr = tt_istream_seek(s_, (int64_t)pos, 0 /* STREAM_SEEK_SET */, nullptr, true);
                if (hr >= 0) hr = tt_istream_read_exact(s_, buf, n, &done_sz, S_OK, true, true);
                done = (ULONG)done_sz;
                if (hr >= 0) {
                    if (done > n) done = n;
                    tt::SysvScopedLock l(lock_);
                    if (pos_ == pos) pos_ = pos + done;
                }
            }
        }
        if (hr < 0) {
            if (got) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u);
            return hr;
        }
        if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), (uint32_t)done)) return E_POINTER;
        return S_OK;   /* a short read (S_FALSE from the stream) is not an error */
    }
    HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!buf || !tt_probe_com_iface(cb, 5, true) || (state && !tt_probe_com_iface(state, 3, true))) return E_INVALIDARG;
        if (is_closed()) return MF_E_INVALIDREQUEST;
        tt::CallRefs refs;
        AsyncIoJob *j = new (std::nothrow) AsyncIoJob{ this, buf, nullptr, n, cb, state, false };
        if (!j) return E_OUTOFMEMORY;
        refs.hold(j, [](void *p) { delete static_cast<AsyncIoJob *>(p); });
        AddRef();
        refs.hold(this);
        { tt::AppCall app; cb->AddRef(); }
        refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IMFAsyncCallback_ *>(p)); });
        if (state) {
            { tt::AppCall app; state->AddRef(); }
            refs.hold(state, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        }
        if (state) refs.give(state);
        refs.give(cb);
        refs.give(this);
        refs.give(j);
        tt_mf_queue_work(run_io_job, j);
        return S_OK;
    }
    HRESULT WINAPI EndRead(IMFAsyncResult_ *r, ULONG *got) override { return end_count(r, got); }
    HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *written) override
    {
        if (!buf || (n && !tt_mem_readable(buf, n))) return E_INVALIDARG;
        if (written && !tt_mem_writable(written, sizeof(*written))) return E_POINTER;
        if (is_closed()) { if (written) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(written), 0u); return MF_E_INVALIDREQUEST; }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        size_t done_sz = 0;
        ULONG done = 0;
        HRESULT hr = MF_E_INVALIDREQUEST;
        {
            tt::UnwindLock io_lock(io_);
            if (!is_closed()) {
                QWORD pos = 0;
                { tt::SysvScopedLock l(lock_); pos = pos_; }
                hr = tt_istream_seek(s_, (int64_t)pos, 0 /* STREAM_SEEK_SET */, nullptr, true);
                if (hr >= 0) hr = tt_istream_write_exact(s_, buf, n, &done_sz, S_OK, true, true);
                done = (ULONG)done_sz;
                if (hr >= 0) {
                    if (done > n) done = n;
                    tt::SysvScopedLock l(lock_);
                    if (pos_ == pos) pos_ = pos + done;
                }
            }
        }
        if (hr < 0) {
            if (written) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(written), 0u);
            return hr;
        }
        if (written && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(written), (uint32_t)done)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!buf || !tt_probe_com_iface(cb, 5, true) || (state && !tt_probe_com_iface(state, 3, true))) return E_INVALIDARG;
        if (is_closed()) return MF_E_INVALIDREQUEST;
        tt::CallRefs refs;
        AsyncIoJob *j = new (std::nothrow) AsyncIoJob{ this, nullptr, buf, n, cb, state, true };
        if (!j) return E_OUTOFMEMORY;
        refs.hold(j, [](void *p) { delete static_cast<AsyncIoJob *>(p); });
        AddRef();
        refs.hold(this);
        { tt::AppCall app; cb->AddRef(); }
        refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IMFAsyncCallback_ *>(p)); });
        if (state) {
            { tt::AppCall app; state->AddRef(); }
            refs.hold(state, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        }
        if (state) refs.give(state);
        refs.give(cb);
        refs.give(this);
        refs.give(j);
        tt_mf_queue_work(run_io_job, j);
        return S_OK;
    }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *r, ULONG *written) override { return end_count(r, written); }
    HRESULT WINAPI TT_NOSP Seek(int origin, LONGLONG off, DWORD flags, QWORD *pos) override
    {
        if (is_closed()) return MF_E_INVALIDREQUEST;
        return seek_pos(lock_, pos_, origin, off, flags, pos);
    }
    HRESULT WINAPI Flush() override
    {
        if (is_closed()) return MF_E_INVALIDREQUEST;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        HRESULT hr = MF_E_INVALIDREQUEST;
        {
            tt::UnwindLock io_lock(io_);
            if (!is_closed()) {
                tt::AppCall app;
                hr = s_->Commit(0);
            }
        }
        return hr;
    }
    HRESULT WINAPI Close() override
    {
        __atomic_store_n(&closed_, true, __ATOMIC_RELEASE);
        return S_OK;
    }
};

/* MFBeginCreateFile requests: the result the caller's callback gets, and the stream once opened */
struct CreateFileJob {
    IMFAsyncResult_ *r;
    IMFByteStream_ *stream;
    DWORD access, mode, flags;
    WCHAR *path;
    bool done, cancelled;
};
pthread_mutex_t create_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<CreateFileJob *> create_jobs;
}   /* namespace */

static WINAPI HRESULT tt_MFCreateMFByteStreamOnStream(IStream_ *stream, IMFByteStream_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!stream) return E_POINTER;
    if (!tt_probe_com_iface(stream, 14, true)) return E_INVALIDARG;
    StreamByteStream *s = StreamByteStream::create(stream);
    if (!s) return E_OUTOFMEMORY;
    return tt::com_publish_owned(out, static_cast<IMFByteStream_ *>(s), s);
}

static WINAPI HRESULT tt_MFCreateMFByteStreamOnStreamEx(tt::IUnknown *punk, IMFByteStream_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
    IStream_ *stream = nullptr;
    tt::StackGuid sg_stm(IID_IStream_);
    if (!sg_stm) return E_OUTOFMEMORY;
    HRESULT hr;
    { tt::AppCall app; hr = punk->QueryInterface(sg_stm, (void **)&stream); }
    if (hr < 0 || !stream) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(stream, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (!tt_probe_com_iface(stream, 14, true)) return E_INVALIDARG;
    return tt_MFCreateMFByteStreamOnStream(stream, out);
}

/* ------------------------------------------------------------------ an IStream over a byte stream */

namespace {
constexpr GUID IID_ISequentialStream_mf = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
constexpr HRESULT STG_E_INVALIDFUNCTION_ = (HRESULT)0x80030001, STG_E_INVALIDPOINTER_ = (HRESULT)0x80030009;
/* MFCreateStreamOnMFByteStream: every call goes to the byte stream (its position is the stream's; a clone is one
 * more wrapper of it). Windows 11: no Commit/Revert/region locks (STG_E_INVALIDFUNCTION), counts are only written
 * on success, the byte stream's errors come back as they are */
class ByteStreamIStream final : public tt::Com<ByteStreamIStream, IStream_> {
    IMFByteStream_ *bs_;
    explicit ByteStreamIStream(IMFByteStream_ *bs) : bs_(bs) {}
public:
    static ByteStreamIStream *create(IMFByteStream_ *bs)
    {
        tt::CallRefs refs;
        { tt::AppCall app; bs->AddRef(); }
        refs.hold(bs, [](void *p) { tt::com_release_safe(static_cast<IMFByteStream_ *>(p)); });
        ByteStreamIStream *s = new (std::nothrow) ByteStreamIStream(bs);
        if (!s) return nullptr;
        bool ok = false;
        {
            tt::SysvScopedWrLock l(g_bsi_live_lock);
            if (tt::try_hash_insert_probe(g_live_bs_istream)) {
                g_live_bs_istream.insert(static_cast<const IStream_ *>(s));
                ok = true;
            }
        }
        if (!ok) {
            s->bs_ = nullptr;
            delete s;
            return nullptr;
        }
        refs.give(bs);
        return s;
    }
    LONG own_refs_ = 1;
    ~ByteStreamIStream()
    {
        { tt::SysvScopedWrLock l(g_bsi_live_lock); g_live_bs_istream.erase(static_cast<const IStream_ *>(this)); }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ByteStreamIStream *>(p);
        if (!self || tt_unwind_ending) return;
        IMFByteStream_ *bs = self->bs_;
        self->bs_ = nullptr;
        delete self;
        if (bs) tt::com_release_safe(bs);
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IStream_, &IID_ISequentialStream_mf }); }
    HRESULT WINAPI TT_NOSP Read(void *buf, ULONG n, ULONG *got) override
    {
        if (!buf || (n && !tt_mem_writable(buf, n)) || (got && !tt_mem_writable(got, sizeof *got))) return STG_E_INVALIDPOINTER_;
        ULONG done = 0;
        HRESULT hr;
        { tt::AppCall app; hr = bs_->Read((BYTE *)buf, n, &done); }
        if (hr < 0) return hr;
        if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), (uint32_t)done)) return STG_E_INVALIDPOINTER_;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP Write(const void *buf, ULONG n, ULONG *written) override
    {
        if (!buf || (n && !tt_mem_readable(buf, n)) || (written && !tt_mem_writable(written, sizeof *written)))
            return STG_E_INVALIDPOINTER_;
        ULONG done = 0;
        HRESULT hr;
        { tt::AppCall app; hr = bs_->Write((const BYTE *)buf, n, &done); }
        if (hr < 0) return hr;
        if (written && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(written), (uint32_t)done)) return STG_E_INVALIDPOINTER_;
        return S_OK;
    }
    /* Seek, Stat and CopyTo make several byte-stream calls: hold a reference so a callback that drops the last one
     * cannot free this object midway (as StreamByteStream does) */
    HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *newpos) override
    {
        if (newpos && !tt_mem_writable(newpos, sizeof *newpos)) return STG_E_INVALIDPOINTER_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        return seek(move, origin, newpos);
    }
    /* Windows 11: the length first (a closed byte stream fails before anything is checked), then E_INVALIDARG for
     * an unknown origin, a position before the start or past the end from STREAM_SEEK_END */
    HRESULT seek(int64_t move, DWORD origin, uint64_t *newpos)
    {
        QWORD base = 0;
        HRESULT hr;
        { tt::AppCall app; hr = bs_->GetLength(&base); }
        if (hr < 0) return hr;
        if (origin > 2 || (origin == 2 && move > 0)) return E_INVALIDARG;
        if (origin == 0 /* STREAM_SEEK_SET */) base = 0;
        else if (origin == 1 /* STREAM_SEEK_CUR */) {
            { tt::AppCall app; hr = bs_->GetCurrentPosition(&base); }
            if (hr < 0) return hr;
        }
        if (move < 0 && (QWORD)-(move + 1) >= base) return E_INVALIDARG;   /* before the start */
        if (move > 0 && (QWORD)move > UINT64_MAX - base) return E_INVALIDARG;   /* past 2^64 */
        QWORD pos = base + (QWORD)move;
        { tt::AppCall app; hr = bs_->SetCurrentPosition(pos); }
        if (hr < 0) return hr;
        if (newpos && (!tt_mem_writable(newpos, sizeof(*newpos)) || !tt_probe_poke_copy(newpos, &pos, sizeof(*newpos)))) return STG_E_INVALIDPOINTER_;
        return S_OK;
    }
    HRESULT WINAPI SetSize(uint64_t size) override { tt::AppCall app; return bs_->SetLength(size); }
    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t cb, uint64_t *read, uint64_t *written) override
    {
        if (!tt_probe_com_iface(dst, 5, true) || (read && !tt_mem_writable(read, sizeof *read))
            || (written && !tt_mem_writable(written, sizeof *written)))
            return STG_E_INVALIDPOINTER_;
        uint64_t zero64 = 0;
        if (read && !tt_probe_poke_copy(read, &zero64, sizeof(zero64))) return STG_E_INVALIDPOINTER_;
        if (written && !tt_probe_poke_copy(written, &zero64, sizeof(zero64))) return STG_E_INVALIDPOINTER_;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        uint64_t total_r = 0, total_w = 0;
        HRESULT hr = S_OK;
        /* a byte stream has one position: to this stream, a clone or another one on it Windows 11 reads and writes 4096 bytes in turn,
         * each piece over those behind it (sweep218 stream2.*). Two byte streams on one IStream are not recorded: every byte arrives */
        bool one = false;
        void *to_data = (void *)dst;
        bool is_live_bsi = false;
        {
            tt::SysvScopedRdLock l(g_bsi_live_lock);
            if (g_live_bs_istream.count(dst)) {
                is_live_bsi = true;
                IMFByteStream_ *to_bs = static_cast<ByteStreamIStream *>(dst)->bs_;
                one = (to_bs == bs_);
                if (!one) to_data = StreamByteStream::data_of(to_bs);
            }
        }
        if (!is_live_bsi) {
            void *dst_vt = nullptr;
            if (!tt_peek_ptr(dst, &dst_vt) || dst_vt == *(void **)static_cast<IStream_ *>(this))
                return STG_E_INVALIDPOINTER_;
        }
        const bool inside = !one && to_data == StreamByteStream::data_of(bs_);
        const uint64_t piece = one ? 4096 : 16384;
        if (inside) hr = tt_copy_in_stream<IStream_>(this, dst, cb, &total_r, &total_w);
        /* Windows 11 writes every chunk read, an empty one too (a failing destination fails the copy), and reports
         * the counts only when the whole copy succeeded */
        BYTE *chunk = nullptr;
        if (!inside && total_r < cb) {
            chunk = (BYTE *)tt_heap_alloc((size_t)piece, false);
            if (!chunk) return E_OUTOFMEMORY;
            refs.hold(chunk, [](void *p) { tt_heap_free(p); });
        }
        while (!inside && total_r < cb) {
            ULONG want = (ULONG)(cb - total_r < piece ? cb - total_r : piece), got = 0, put = 0;
            { tt::AppCall app; hr = bs_->Read(chunk, want, &got); }
            if (hr < 0) break;
            if (got > want) got = want;
            total_r += got;
            { tt::AppCall app; hr = dst->Write(chunk, got, &put); }
            total_w += put < got ? put : got;
            if (hr < 0 || put < got || got < want) break;
        }
        if (hr < 0) return hr;
        if (read && !tt_probe_poke_copy(read, &total_r, sizeof(*read))) return STG_E_INVALIDPOINTER_;
        if (written && !tt_probe_poke_copy(written, &total_w, sizeof(*written))) {
            if (read) (void)tt_probe_poke_copy(read, &zero64, sizeof(zero64));
            return STG_E_INVALIDPOINTER_;
        }
        return S_OK;
    }
    HRESULT WINAPI Commit(DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI Revert() override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI Stat(STATSTG_ *st, DWORD) override
    {
        if (!st || !tt_mem_writable(st, sizeof *st)) return STG_E_INVALIDPOINTER_;
        DWORD caps = 0;
        QWORD len = 0;
        HRESULT hr;
        {
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            tt::AppCall app;
            hr = bs_->GetCapabilities(&caps);
            if (hr >= 0) hr = bs_->GetLength(&len);
        }
        if (hr < 0) return hr;
        STATSTG_ loc{};
        loc.type = 2 /* STGTY_STREAM */;
        loc.cbSize = len;
        loc.grfMode = (caps & 2 /* MFBYTESTREAM_IS_WRITABLE */) ? ((caps & 1) ? 2 /* STGM_READWRITE */ : 1 /* STGM_WRITE */) : 0 /* STGM_READ */;
        return (tt_mem_writable(st, sizeof loc) && tt_probe_poke_copy(st, &loc, sizeof loc)) ? S_OK : STG_E_INVALIDPOINTER_;
    }
    HRESULT WINAPI Clone(IStream_ **out) override
    {
        if (!out || !tt::com_clear(out)) return STG_E_INVALIDPOINTER_;
        ByteStreamIStream *s = ByteStreamIStream::create(bs_);
        if (!s) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IStream_ *>(s))) {
            s->Release();
            return STG_E_INVALIDPOINTER_;
        }
        return S_OK;
    }
};
}   /* namespace */

static WINAPI TT_NOSP HRESULT tt_MFCreateStreamOnMFByteStreamEx(IMFByteStream_ *bs, const GUID *riid, void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!bs || !tt_probe_read_guid(riid, &g)) return E_POINTER;
    if (!tt_probe_com_iface(bs, 18, true)) return E_INVALIDARG;
    ByteStreamIStream *s = ByteStreamIStream::create(bs);
    if (!s) return E_OUTOFMEMORY;
    HRESULT hr = s->QueryInterface(g, out);
    s->Release();
    return hr == E_NOINTERFACE ? E_INVALIDARG : hr;   /* Windows 11: an IID the stream does not have is invalid */
}
static WINAPI HRESULT tt_MFCreateStreamOnMFByteStream(IMFByteStream_ *bs, IStream_ **out)
{
    return tt_MFCreateStreamOnMFByteStreamEx(bs, &IID_IStream_, (void **)out);
}

/* outside anonymous namespace: Titania calls methods on underlying application-supplied property stores */
struct IPropertyStore_bs : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *key) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *v) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *v) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

namespace {
class ByteStreamWrapper;

class WrapAttrs final : public IMFAttributes_ {
    ByteStreamWrapper *w_;
public:
    explicit WrapAttrs(ByteStreamWrapper *w) : w_(w) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetItem(const GUID &k, PROPVARIANT *v) override;
    HRESULT WINAPI GetItemType(const GUID &k, DWORD *t) override;
    HRESULT WINAPI CompareItem(const GUID &k, const PROPVARIANT &v, BOOL *r) override;
    HRESULT WINAPI Compare(IMFAttributes_ *o, int m, BOOL *r) override;
    HRESULT WINAPI GetUINT32(const GUID &k, UINT *v) override;
    HRESULT WINAPI GetUINT64(const GUID &k, ULONGLONG *v) override;
    HRESULT WINAPI GetDouble(const GUID &k, double *v) override;
    HRESULT WINAPI GetGUID(const GUID &k, GUID *v) override;
    HRESULT WINAPI GetStringLength(const GUID &k, UINT *n) override;
    HRESULT WINAPI GetString(const GUID &k, WCHAR *s, UINT c, UINT *n) override;
    HRESULT WINAPI GetAllocatedString(const GUID &k, WCHAR **s, UINT *n) override;
    HRESULT WINAPI GetBlobSize(const GUID &k, UINT *n) override;
    HRESULT WINAPI GetBlob(const GUID &k, BYTE *b, UINT c, UINT *n) override;
    HRESULT WINAPI GetAllocatedBlob(const GUID &k, BYTE **b, UINT *n) override;
    HRESULT WINAPI GetUnknown(const GUID &k, const GUID &iid, void **out) override;
    HRESULT WINAPI SetItem(const GUID &k, const PROPVARIANT &v) override;
    HRESULT WINAPI DeleteItem(const GUID &k) override;
    HRESULT WINAPI DeleteAllItems() override;
    HRESULT WINAPI SetUINT32(const GUID &k, UINT v) override;
    HRESULT WINAPI SetUINT64(const GUID &k, ULONGLONG v) override;
    HRESULT WINAPI SetDouble(const GUID &k, double v) override;
    HRESULT WINAPI SetGUID(const GUID &k, const GUID &v) override;
    HRESULT WINAPI SetString(const GUID &k, const WCHAR *v) override;
    HRESULT WINAPI SetBlob(const GUID &k, const BYTE *b, UINT n) override;
    HRESULT WINAPI SetUnknown(const GUID &k, tt::IUnknown *u) override;
    HRESULT WINAPI LockStore() override;
    HRESULT WINAPI UnlockStore() override;
    HRESULT WINAPI GetCount(UINT *n) override;
    HRESULT WINAPI GetItemByIndex(UINT i, GUID *k, PROPVARIANT *v) override;
    HRESULT WINAPI CopyAllItems(IMFAttributes_ *d) override;
};

class WrapEvents final : public IMFMediaEventGenerator_ {
    ByteStreamWrapper *w_;
public:
    explicit WrapEvents(ByteStreamWrapper *w) : w_(w) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override;
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) override;
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) override;
    HRESULT WINAPI QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) override;
};

class WrapPropStore final : public IPropertyStore_bs {
    ByteStreamWrapper *w_;
public:
    explicit WrapPropStore(ByteStreamWrapper *w) : w_(w) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetCount(DWORD *n) override;
    HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *key) override;
    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *v) override;
    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *v) override;
    HRESULT WINAPI Commit() override;
};

/* MFCreateMFByteStreamWrapper: delegates IMFByteStream (and optional IMFAttributes /
 * IMFMediaEventGenerator / IPropertyStore) to the underlying stream; Close() closes only the wrapper
 * and leaves the underlying stream open (Windows behavior). */
class ByteStreamWrapper final : public tt::Com<ByteStreamWrapper, IMFByteStream_> {
public:
    IMFByteStream_ *stream_;
    IMFAttributes_ *attrs_ = nullptr;
    IMFMediaEventGenerator_ *events_ = nullptr;
    IPropertyStore_bs *propstore_ = nullptr;
    WrapAttrs wrap_attrs_{ this };
    WrapEvents wrap_events_{ this };
    WrapPropStore wrap_propstore_{ this };
    bool closed_ = false;

    LONG bsw_refs_ = 1;
    ByteStreamWrapper(IMFByteStream_ *s, IMFAttributes_ *a, IMFMediaEventGenerator_ *e, IPropertyStore_bs *p)
        : stream_(s), attrs_(a), events_(e), propstore_(p) {}
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<ByteStreamWrapper *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb, false, true);
            if (auto *a = self->attrs_) { self->attrs_ = nullptr; if (probe_com_slot(a, 2)) tt::com_release_safe(a); }
            if (auto *e = self->events_) { self->events_ = nullptr; if (probe_com_slot(e, 2)) tt::com_release_safe(e); }
            if (auto *pr = self->propstore_) { self->propstore_ = nullptr; if (probe_com_slot(pr, 2)) tt::com_release_safe(pr); }
            if (auto *s = self->stream_) { self->stream_ = nullptr; if (probe_com_slot(s, 2)) tt::com_release_safe(s); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(ByteStreamWrapper *p) { destroy_cb(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&bsw_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&bsw_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(this); return 0; }
        return (ULONG)r;
    }
    ~ByteStreamWrapper() = default;
    bool is_closed() const { return __atomic_load_n(&closed_, __ATOMIC_ACQUIRE); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (attrs_ && guid_eq(g, IID_IMFAttributes))
            return tt::com_publish(out, static_cast<IMFAttributes_ *>(&wrap_attrs_), this);
        if (events_ && guid_eq(g, IID_IMFMediaEventGenerator))
            return tt::com_publish(out, static_cast<IMFMediaEventGenerator_ *>(&wrap_events_), this);
        if (propstore_ && guid_eq(g, IID_IPropertyStore_mf))
            return tt::com_publish(out, static_cast<IPropertyStore_bs *>(&wrap_propstore_), this);
        return qi(g, out, { &IID_IMFByteStream });
    }
    HRESULT WINAPI GetCapabilities(DWORD *caps) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->GetCapabilities(caps); }
    HRESULT WINAPI GetLength(QWORD *len) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->GetLength(len); }
    HRESULT WINAPI SetLength(QWORD len) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->SetLength(len); }
    HRESULT WINAPI GetCurrentPosition(QWORD *pos) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->GetCurrentPosition(pos); }
    HRESULT WINAPI SetCurrentPosition(QWORD pos) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->SetCurrentPosition(pos); }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->IsEndOfStream(eos); }
    HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->Read(buf, n, got); }
    HRESULT WINAPI BeginRead(BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->BeginRead(buf, n, cb, state); }
    HRESULT WINAPI EndRead(IMFAsyncResult_ *r, ULONG *got) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->EndRead(r, got); }
    HRESULT WINAPI Write(const BYTE *buf, ULONG n, ULONG *written) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->Write(buf, n, written); }
    HRESULT WINAPI BeginWrite(const BYTE *buf, ULONG n, IMFAsyncCallback_ *cb, tt::IUnknown *state) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->BeginWrite(buf, n, cb, state); }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *r, ULONG *written) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->EndWrite(r, written); }
    HRESULT WINAPI Seek(int origin, LONGLONG off, DWORD flags, QWORD *pos) override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->Seek(origin, off, flags, pos); }
    HRESULT WINAPI Flush() override { if (is_closed()) return MF_E_INVALIDREQUEST; tt::AppCall app; return stream_->Flush(); }
    HRESULT WINAPI Close() override { __atomic_store_n(&closed_, true, __ATOMIC_RELEASE); return S_OK; }
};

HRESULT WINAPI TT_NOSP WrapAttrs::QueryInterface(const GUID &iid, void **out) { return w_->QueryInterface(iid, out); }
ULONG WINAPI WrapAttrs::AddRef() { return w_->AddRef(); }
ULONG WINAPI WrapAttrs::Release() { return w_->Release(); }
HRESULT WINAPI WrapAttrs::GetItem(const GUID &k, PROPVARIANT *v) { tt::AppCall app; return w_->attrs_->GetItem(k, v); }
HRESULT WINAPI WrapAttrs::GetItemType(const GUID &k, DWORD *t) { tt::AppCall app; return w_->attrs_->GetItemType(k, t); }
HRESULT WINAPI WrapAttrs::CompareItem(const GUID &k, const PROPVARIANT &v, BOOL *r) { tt::AppCall app; return w_->attrs_->CompareItem(k, v, r); }
HRESULT WINAPI WrapAttrs::Compare(IMFAttributes_ *o, int m, BOOL *r) { tt::AppCall app; return w_->attrs_->Compare(o, m, r); }
HRESULT WINAPI WrapAttrs::GetUINT32(const GUID &k, UINT *v) { tt::AppCall app; return w_->attrs_->GetUINT32(k, v); }
HRESULT WINAPI WrapAttrs::GetUINT64(const GUID &k, ULONGLONG *v) { tt::AppCall app; return w_->attrs_->GetUINT64(k, v); }
HRESULT WINAPI WrapAttrs::GetDouble(const GUID &k, double *v) { tt::AppCall app; return w_->attrs_->GetDouble(k, v); }
HRESULT WINAPI WrapAttrs::GetGUID(const GUID &k, GUID *v) { tt::AppCall app; return w_->attrs_->GetGUID(k, v); }
HRESULT WINAPI WrapAttrs::GetStringLength(const GUID &k, UINT *n) { tt::AppCall app; return w_->attrs_->GetStringLength(k, n); }
HRESULT WINAPI WrapAttrs::GetString(const GUID &k, WCHAR *s, UINT c, UINT *n) { tt::AppCall app; return w_->attrs_->GetString(k, s, c, n); }
HRESULT WINAPI WrapAttrs::GetAllocatedString(const GUID &k, WCHAR **s, UINT *n) { tt::AppCall app; return w_->attrs_->GetAllocatedString(k, s, n); }
HRESULT WINAPI WrapAttrs::GetBlobSize(const GUID &k, UINT *n) { tt::AppCall app; return w_->attrs_->GetBlobSize(k, n); }
HRESULT WINAPI WrapAttrs::GetBlob(const GUID &k, BYTE *b, UINT c, UINT *n) { tt::AppCall app; return w_->attrs_->GetBlob(k, b, c, n); }
HRESULT WINAPI WrapAttrs::GetAllocatedBlob(const GUID &k, BYTE **b, UINT *n) { tt::AppCall app; return w_->attrs_->GetAllocatedBlob(k, b, n); }
HRESULT WINAPI WrapAttrs::GetUnknown(const GUID &k, const GUID &iid, void **out) { tt::AppCall app; return w_->attrs_->GetUnknown(k, iid, out); }
HRESULT WINAPI WrapAttrs::SetItem(const GUID &k, const PROPVARIANT &v) { tt::AppCall app; return w_->attrs_->SetItem(k, v); }
HRESULT WINAPI WrapAttrs::DeleteItem(const GUID &k) { tt::AppCall app; return w_->attrs_->DeleteItem(k); }
HRESULT WINAPI WrapAttrs::DeleteAllItems() { tt::AppCall app; return w_->attrs_->DeleteAllItems(); }
HRESULT WINAPI WrapAttrs::SetUINT32(const GUID &k, UINT v) { tt::AppCall app; return w_->attrs_->SetUINT32(k, v); }
HRESULT WINAPI WrapAttrs::SetUINT64(const GUID &k, ULONGLONG v) { tt::AppCall app; return w_->attrs_->SetUINT64(k, v); }
HRESULT WINAPI WrapAttrs::SetDouble(const GUID &k, double v) { tt::AppCall app; return w_->attrs_->SetDouble(k, v); }
HRESULT WINAPI WrapAttrs::SetGUID(const GUID &k, const GUID &v) { tt::AppCall app; return w_->attrs_->SetGUID(k, v); }
HRESULT WINAPI WrapAttrs::SetString(const GUID &k, const WCHAR *v) { tt::AppCall app; return w_->attrs_->SetString(k, v); }
HRESULT WINAPI WrapAttrs::SetBlob(const GUID &k, const BYTE *b, UINT n) { tt::AppCall app; return w_->attrs_->SetBlob(k, b, n); }
HRESULT WINAPI WrapAttrs::SetUnknown(const GUID &k, tt::IUnknown *u) { tt::AppCall app; return w_->attrs_->SetUnknown(k, u); }
HRESULT WINAPI WrapAttrs::LockStore() { tt::AppCall app; return w_->attrs_->LockStore(); }
HRESULT WINAPI WrapAttrs::UnlockStore() { tt::AppCall app; return w_->attrs_->UnlockStore(); }
HRESULT WINAPI WrapAttrs::GetCount(UINT *n) { tt::AppCall app; return w_->attrs_->GetCount(n); }
HRESULT WINAPI WrapAttrs::GetItemByIndex(UINT i, GUID *k, PROPVARIANT *v) { tt::AppCall app; return w_->attrs_->GetItemByIndex(i, k, v); }
HRESULT WINAPI WrapAttrs::CopyAllItems(IMFAttributes_ *d) { tt::AppCall app; return w_->attrs_->CopyAllItems(d); }

HRESULT WINAPI TT_NOSP WrapEvents::QueryInterface(const GUID &iid, void **out) { return w_->QueryInterface(iid, out); }
ULONG WINAPI WrapEvents::AddRef() { return w_->AddRef(); }
ULONG WINAPI WrapEvents::Release() { return w_->Release(); }
HRESULT WINAPI WrapEvents::GetEvent(DWORD flags, IMFMediaEvent_ **ev) { tt::AppCall app; return w_->events_->GetEvent(flags, ev); }
HRESULT WINAPI WrapEvents::BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) { tt::AppCall app; return w_->events_->BeginGetEvent(cb, state); }
HRESULT WINAPI WrapEvents::EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) { tt::AppCall app; return w_->events_->EndGetEvent(result, ev); }
HRESULT WINAPI WrapEvents::QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) { tt::AppCall app; return w_->events_->QueueEvent(type, ext, status, value); }

HRESULT WINAPI TT_NOSP WrapPropStore::QueryInterface(const GUID &iid, void **out) { return w_->QueryInterface(iid, out); }
ULONG WINAPI WrapPropStore::AddRef() { return w_->AddRef(); }
ULONG WINAPI WrapPropStore::Release() { return w_->Release(); }
HRESULT WINAPI WrapPropStore::GetCount(DWORD *n) { tt::AppCall app; return w_->propstore_->GetCount(n); }
HRESULT WINAPI WrapPropStore::GetAt(DWORD i, PROPERTYKEY *key) { tt::AppCall app; return w_->propstore_->GetAt(i, key); }
HRESULT WINAPI WrapPropStore::GetValue(const PROPERTYKEY *key, PROPVARIANT *v) { tt::AppCall app; return w_->propstore_->GetValue(key, v); }
HRESULT WINAPI WrapPropStore::SetValue(const PROPERTYKEY *key, const PROPVARIANT *v) { tt::AppCall app; return w_->propstore_->SetValue(key, v); }
HRESULT WINAPI WrapPropStore::Commit() { tt::AppCall app; return w_->propstore_->Commit(); }
}   /* namespace */

template <class T>
static T *wrapper_qi_opt(IMFByteStream_ *stream, const GUID &iid, size_t slots, tt::CallRefs &refs)
{
    T *p = nullptr;
    tt::StackGuid sg(iid);
    if (!sg) return nullptr;
    HRESULT qhr;
    { tt::AppCall app; qhr = stream->QueryInterface(sg, (void **)&p); }
    if (qhr < 0 || !p || !tt_probe_com_iface(p, slots, true)) {
        if (qhr >= 0 && p && probe_com_slot(p, 2)) tt::com_release_safe(p);
        return nullptr;
    }
    refs.hold(p, [](void *x) { auto *q = static_cast<T *>(x); if (probe_com_slot(q, 2)) tt::com_release_safe(q); });
    return p;
}

static WINAPI HRESULT tt_MFCreateMFByteStreamWrapper(IMFByteStream_ *stream, IMFByteStream_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!tt_probe_com_iface(stream, 18, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    { tt::AppCall app; stream->AddRef(); }
    refs.hold(stream, [](void *x) { auto *q = static_cast<IMFByteStream_ *>(x); if (probe_com_slot(q, 2)) tt::com_release_safe(q); });
    IMFAttributes_ *attrs = wrapper_qi_opt<IMFAttributes_>(stream, IID_IMFAttributes, 33, refs);
    IMFMediaEventGenerator_ *events = wrapper_qi_opt<IMFMediaEventGenerator_>(stream, IID_IMFMediaEventGenerator, 7, refs);
    IPropertyStore_bs *propstore = wrapper_qi_opt<IPropertyStore_bs>(stream, IID_IPropertyStore_mf, 8, refs);
    ByteStreamWrapper *w = new (std::nothrow) ByteStreamWrapper(stream, attrs, events, propstore);
    if (!w) return E_OUTOFMEMORY;
    if (propstore) refs.give(propstore);
    if (events) refs.give(events);
    if (attrs) refs.give(attrs);
    refs.give(stream);
    return tt::com_publish_owned(out, static_cast<IMFByteStream_ *>(w), w);
}

/* a file in the temporary directory that goes away when the byte stream is released */
static WINAPI HRESULT tt_MFCreateTempFile(DWORD access, DWORD mode, DWORD flags, IMFByteStream_ **out)
{
    (void)flags;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!(access & 3) || access > 3) {
        tt_set_last_error(0);
        return E_INVALIDARG;
    }
    if (!tt_mf_started()) {
        tt_set_last_error(0x490u /* ERROR_NOT_FOUND */);
        return MF_E_SHUTDOWN;
    }
    typedef DWORD (WINAPI *tmp_t)(DWORD, WCHAR *);
    static void *get_temp_s;
    tmp_t get_temp = (tmp_t)tt_cached_builtin(&get_temp_s, "kernel32", "GetTempPathW");
    if (!get_temp) return E_FAIL;
    std::vector<WCHAR> dir;
    DWORD cap = 260, n = 0;
    for (int attempt = 0; attempt < 4; attempt++) {
        size_t alloc_n = (size_t)cap + 40u;
        if (!tt::try_vec_grow(dir, alloc_n)) return E_OUTOFMEMORY;
        dir.resize(alloc_n);
        n = get_temp(cap, dir.data());
        if (!n) return E_FAIL;
        if (n < cap) break;
        if (n > (DWORD)0x7FFFFFFFu - 40u) return E_OUTOFMEMORY;
        cap = n + 1;
        n = 0;
    }
    if (!n) return E_FAIL;
    ULONGLONG rnd = 0;
    if (getentropy(&rnd, sizeof rnd) < 0) rnd = tt_monotonic_100ns() ^ ((ULONGLONG)getpid() << 32);
    char name[32];
    snprintf(name, sizeof name, "MFP%llX.TMP", (unsigned long long)rnd);
    size_t pos = n;
    for (size_t i = 0; name[i]; i++) dir[pos++] = (WCHAR)name[i];
    dir[pos] = 0;
    char *path = tt_mf_unix_url(dir.data());
    HRESULT hr = open_file(dir.data(), access, mode, 0, out);
    if (hr >= 0 || hr == E_POINTER) unlink(path);   /* delete on close (or clean up orphan on poke fault) */
    else if (hr != E_INVALIDARG && hr != E_POINTER && mode != 0 && mode != 2) {   /* the modes that need an existing file fail */
        int mfd = memfd_create("mf_temp", MFD_CLOEXEC);
        if (mfd >= 0) {
            FileStream *f = new (std::nothrow) FileStream(mfd, access & 3);
            if (f) hr = tt::com_publish_owned(out, static_cast<IMFByteStream_ *>(f), f);
            else { close(mfd); hr = E_OUTOFMEMORY; }
        }
    }
    free(path);
    return hr;
}

static void create_file_job(void *p)
{
    CreateFileJob *j = (CreateFileJob *)p;
    IMFByteStream_ *s = nullptr;
    HRESULT hr = tt_MFCreateFile(j->access, j->mode, j->flags, j->path, &s);
    free(j->path);
    j->path = nullptr;
    IMFByteStream_ *drop = nullptr;
    /* j cannot be freed until j->done = true under create_lock, so taking a ref on j->r here is safe */
    IMFAsyncResult_ *r = j->r;
    r->AddRef();
    {
        tt::SysvScopedLock l(create_lock);
        if (j->cancelled) { drop = s; s = nullptr; hr = MF_E_OPERATION_CANCELLED_; }
        j->stream = s;
        r->SetStatus(hr);
        j->done = true;
    }
    if (drop) drop->Release();
    tt_mf_invoke(r);
    r->Release();
}

static WINAPI HRESULT tt_MFBeginCreateFile(DWORD access, DWORD mode, DWORD flags, const WCHAR *url, IMFAsyncCallback_ *cb,
                                           tt::IUnknown *state, tt::IUnknown **cancel)
{
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    if (cancel && !tt::com_clear(cancel)) return E_POINTER;
    if (!url || !tt_probe_com_iface(cb, 5, true) || (state && !tt_probe_com_iface(state, 3, true))) return E_INVALIDARG;
    std::u16string wurl;
    bool oom = false;
    if (!tt_peek_guest_wstr(url, wurl, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    IMFAsyncResult_ *r = nullptr;
    HRESULT hr = tt_mf_create_async_result(nullptr, cb, state, &r);
    if (hr < 0) return hr;
    size_t ulen = wurl.size(), bytes = 0;
    if (__builtin_add_overflow(ulen, (size_t)1, &bytes) || __builtin_mul_overflow(bytes, sizeof(WCHAR), &bytes)) {
        r->Release();
        return E_OUTOFMEMORY;
    }
    WCHAR *path = (WCHAR *)malloc(bytes);
    if (!path) { r->Release(); return E_OUTOFMEMORY; }
    if (ulen) memcpy(path, wurl.data(), ulen * sizeof(WCHAR));
    path[ulen] = 0;
    CreateFileJob *j = new (std::nothrow) CreateFileJob{ r, nullptr, access, mode, flags, path, false, false };
    if (!j) { free(path); r->Release(); return E_OUTOFMEMORY; }
    {
        tt::SysvScopedLock l(create_lock);
        if (!tt::try_vec_grow(create_jobs, create_jobs.size() + 1)) {
            l.unlock();
            free(j->path);
            delete j;
            r->Release();
            return E_OUTOFMEMORY;
        }
        create_jobs.push_back(j);
    }
    if (cancel) {
        r->AddRef();
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(cancel), static_cast<tt::IUnknown *>(r))) {
            r->Release();
            bool owned = false;
            {
                tt::SysvScopedLock l(create_lock);
                for (size_t i = 0; i < create_jobs.size(); i++) {
                    if (create_jobs[i] == j) {
                        create_jobs.erase(create_jobs.begin() + (long)i);
                        owned = true;
                        break;
                    }
                }
            }
            if (owned) {
                free(j->path);
                delete j;
                r->Release();
            }
            return E_POINTER;
        }
    }
    tt_mf_queue_work(create_file_job, j);
    return S_OK;
}

/* takes the finished job for a result off the list; a pending one stays on it */
static CreateFileJob *take_job(tt::IUnknown *unk)
{
    tt::SysvScopedLock l(create_lock);
    for (size_t i = 0; i < create_jobs.size(); i++) {
        CreateFileJob *j = create_jobs[i];
        if ((tt::IUnknown *)j->r != unk) continue;
        if (!j->done) return nullptr;
        create_jobs.erase(create_jobs.begin() + (long)i);
        return j;
    }
    return nullptr;
}
static void free_job(CreateFileJob *j)
{
    IMFByteStream_ *stream = j->stream;
    IMFAsyncResult_ *r = j->r;
    delete j;
    tt::CallRefs refs;
    auto rel = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    if (r) refs.hold(r, rel);
    if (stream) refs.hold(stream, rel);
}

static WINAPI HRESULT tt_MFEndCreateFile(IMFAsyncResult_ *result, IMFByteStream_ **out)
{
    if (!result || !out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    CreateFileJob *j = take_job(result);
    if (!j) return MF_E_UNEXPECTED_;
    HRESULT hr = j->r->GetStatus();
    IMFByteStream_ *st = j->stream;
    j->stream = nullptr;
    tt::CallRefs refs;
    if (st) refs.hold(st, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    free_job(j);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), st)) return E_POINTER;
    if (st) refs.give(st);
    return hr;
}

/* One lock hold: a pending job is marked (its callback still comes, with MF_E_OPERATION_CANCELLED) and
   stays listed until MFEndCreateFile; an app that never calls End after cancelling leaks the job, as the
   result it holds keeps the callback alive anyway. A finished job is taken off and freed. */
static WINAPI HRESULT tt_MFCancelCreateFile(tt::IUnknown *cookie)
{
    if (!cookie) return E_INVALIDARG;
    CreateFileJob *j = nullptr;
    {
        tt::SysvScopedLock l(create_lock);
        for (size_t i = 0; i < create_jobs.size(); i++) {
            CreateFileJob *c = create_jobs[i];
            if ((tt::IUnknown *)c->r != cookie) continue;
            if (!c->done) { c->cancelled = true; return S_OK; }
            create_jobs.erase(create_jobs.begin() + (long)i);
            j = c;
            break;
        }
    }
    if (!j) return MF_E_UNEXPECTED_;
    free_job(j);
    return S_OK;
}

/* ================================================================== the media source */

namespace {
class MediaSource;
struct IOrigin : tt_mf_ifaces::IMFMediaSourceEx_ { MediaSource *self; };

#ifdef TT_HAVE_FFMPEG
static size_t av_pkt_bytes(const AVPacket *p) { return (p && p->size > 0) ? (size_t)p->size : 0u; }
#endif

class SourceStream final : public EventGen<SourceStream, IMFMediaStream_> {
public:
    pthread_mutex_t source_lock_ = PTHREAD_MUTEX_INITIALIZER;
    MediaSource *owner = nullptr;    /* owning MediaSource (valid for SourceStream's lifetime; delegates COM refs) */
    MediaSource *source = nullptr;   /* active until Shutdown() clears it (guarded by source_lock_, no cyclic ref) */
    IMFStreamDescriptor_ *sd = nullptr;
#ifdef TT_HAVE_FFMPEG
    int av_index = 0;
    AVStream *st = nullptr;
    TtAvAnnexB annexb;
    std::deque<AVPacket *> packets;
    size_t packet_bytes = 0;
#endif
    struct SampleReq {
        tt::IUnknown *token;
        bool thin;
    };
    bool active = false, was_active = false, eos = false, active_thin = false;
    std::deque<SampleReq> requests;   /* tokens (nullptr allowed) + requested thin state */
    ~SourceStream();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SourceStream *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->requests.empty() || self->sd || self->queue_) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->requests.empty()) {
                tt::IUnknown *tok = self->requests.back().token;
                self->requests.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(tok);
            }
            if (auto *d = self->sd) {
                self->sd = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(d);
            }
            self->drain_queue();
            retry.end();
        }
        delete self;
    }
    MediaSource *acquire_source();
    MediaSource *detach_source();
    bool has_source()
    {
        tt::ScopedLock l(source_lock_);
        return source != nullptr;
    }
#ifdef TT_HAVE_FFMPEG
    bool push_packet(AVPacket *p)
    {
        if (!tt::try_deque_push_ok(packets)) return false;
        size_t sz = av_pkt_bytes(p);
        packets.push_back(p);
        packet_bytes += sz;
        return true;
    }
    AVPacket *pop_packet()
    {
        AVPacket *p = packets.front();
        packets.pop_front();
        size_t sz = av_pkt_bytes(p);
        packet_bytes = packet_bytes > sz ? packet_bytes - sz : 0;
        return p;
    }
    void clear_packets()
    {
        for (AVPacket *p : packets) av.av_packet_free(&p);
        packets.clear();
        packet_bytes = 0;
    }
#else
    void clear_packets() {}
#endif
    void clear()
    {
        clear_packets();
        while (!requests.empty()) {
            tt::IUnknown *tok = requests.back().token;
            requests.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(tok);
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaEventGenerator, &IID_IMFMediaStream }); }
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMediaSource(IMFMediaSource_ **out) override;
    HRESULT WINAPI GetStreamDescriptor(IMFStreamDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!has_source()) return MF_E_SHUTDOWN;
        return tt::com_publish(out, sd, sd);
    }
    HRESULT WINAPI RequestSample(tt::IUnknown *token) override;
    void shutdown() { shutdown_queue(); }
};

#ifdef TT_HAVE_FFMPEG
/* Thin wrapper that masks a >= 2^31 Hz WAV sample rate to 48 kHz for FFmpeg's signed-int wavdec. */
class WavSrPatchStream final : public tt::Com<WavSrPatchStream, IMFByteStream_> {
    LONG own_refs_ = 1;
    tt::ComBox<IMFByteStream_> inner_;
    size_t sr_off_;
public:
    WavSrPatchStream(const tt::ComBox<IMFByteStream_> &in, size_t sr_off) : inner_(in), sr_off_(sr_off) {}
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WavSrPatchStream *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->inner_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *in = self->inner_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                in->release();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    ~WavSrPatchStream() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFByteStream }); }
    HRESULT WINAPI GetCapabilities(DWORD *caps) override { tt::AppCall a; return inner_.get()->GetCapabilities(caps); }
    HRESULT WINAPI GetLength(QWORD *len) override { tt::AppCall a; return inner_.get()->GetLength(len); }
    HRESULT WINAPI SetLength(QWORD len) override { tt::AppCall a; return inner_.get()->SetLength(len); }
    HRESULT WINAPI GetCurrentPosition(QWORD *pos) override { tt::AppCall a; return inner_.get()->GetCurrentPosition(pos); }
    HRESULT WINAPI SetCurrentPosition(QWORD pos) override { tt::AppCall a; return inner_.get()->SetCurrentPosition(pos); }
    HRESULT WINAPI IsEndOfStream(BOOL *eos) override { tt::AppCall a; return inner_.get()->IsEndOfStream(eos); }
    HRESULT WINAPI Read(BYTE *buf, ULONG n, ULONG *got) override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFByteStream_ *>(this));
        QWORD pos = 0;
        HRESULT phr;
        { tt::AppCall a; phr = inner_.get()->GetCurrentPosition(&pos); }
        HRESULT hr;
        { tt::AppCall a; hr = inner_.get()->Read(buf, n, got); }
        if (phr >= 0 && hr >= 0 && buf && got && *got > 0) {
            static constexpr BYTE kSafeSr[4] = { 0x80, 0xBB, 0x00, 0x00 }; /* 48000 Hz LE */
            ULONG actual = *got > n ? n : *got;
            for (size_t i = 0; i < 4; ++i) {
                QWORD k = (QWORD)sr_off_ + i;
                if (k >= pos && k - pos < actual) buf[k - pos] = kSafeSr[i];
            }
        }
        return hr;
    }
    HRESULT WINAPI BeginRead(BYTE *, ULONG, IMFAsyncCallback_ *, tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI EndRead(IMFAsyncResult_ *, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI Write(const BYTE *, ULONG, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI BeginWrite(const BYTE *, ULONG, IMFAsyncCallback_ *, tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI EndWrite(IMFAsyncResult_ *, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI Seek(int origin, LONGLONG offset, DWORD flags, QWORD *pos) override { tt::AppCall a; return inner_.get()->Seek(origin, offset, flags, pos); }
    HRESULT WINAPI Flush() override { tt::AppCall a; return inner_.get()->Flush(); }
    HRESULT WINAPI Close() override { tt::AppCall a; return inner_.get()->Close(); }
};
#endif

static HRESULT make_pcm_sample(const uint8_t *data, size_t n, LONGLONG ts, LONGLONG dur, IMFSample_ **out)
{
    if (!out || n > UINT32_MAX) return E_INVALIDARG;
    *out = nullptr;
    IMFSample_ *smp = nullptr;
    IMFMediaBuffer_ *buf = nullptr;
    HRESULT hr = tt_mf_create_sample(&smp);
    if (hr < 0 || !smp) return hr < 0 ? hr : E_OUTOFMEMORY;
    hr = tt_mf_create_memory_buffer((DWORD)n, &buf);
    if (hr < 0 || !buf) { smp->Release(); return hr < 0 ? hr : E_OUTOFMEMORY; }
    BYTE *dst = nullptr;
    hr = buf->Lock(&dst, nullptr, nullptr);
    if (hr >= 0 && dst && n) memcpy(dst, data, n);
    if (hr >= 0) buf->Unlock();
    if (hr >= 0) hr = buf->SetCurrentLength((DWORD)n);
    if (hr >= 0) hr = smp->AddBuffer(buf);
    buf->Release();
    if (hr < 0) { smp->Release(); return hr; }
    smp->SetSampleTime(ts);
    smp->SetSampleDuration(dur);
    *out = smp;
    return S_OK;
}

static bool wav_pread_exact(int fd, uint64_t off, uint8_t *dst, size_t n, size_t *got_out)
{
    size_t done = 0;
    while (done < n) {
        ssize_t r = pread(fd, dst + done, n - done, (off_t)(off + done));
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        done += (size_t)r;
    }
    if (got_out) *got_out = done;
    return done > 0;
}

static bool wav_bs_read_at(IMFByteStream_ *bs, uint64_t off, uint8_t *dst, size_t n, size_t *got_out,
                           tt::CallRefs *refs = nullptr, bool *oom_out = nullptr)
{
    if (got_out) *got_out = 0;
    if (oom_out) *oom_out = false;
    if (!bs || !n || n > UINT32_MAX) return false;
    HRESULT shr;
    { tt::AppCall app; shr = bs->SetCurrentPosition((QWORD)off); }
    if (shr < 0) return false;
    BYTE *gbuf = (BYTE *)tt_heap_alloc(n, false);
    if (!gbuf) { if (oom_out) *oom_out = true; return false; }
    if (refs) {
        refs->hold(gbuf, [](void *p) { tt_heap_free(p); });
        size_t total = 0;
        while (total < n) {
            ULONG got = 0;
            HRESULT rhr;
            { tt::AppCall app; rhr = bs->Read(gbuf + total, (ULONG)(n - total), &got); }
            if (rhr < 0 || got == 0 || got > n - total) break;
            total += got;
        }
        if (total && dst != gbuf) memcpy(dst, gbuf, total);
        refs->undo(gbuf);
        if (got_out) *got_out = total;
        return total > 0;
    }
    tt::CallRefs grefs;
    grefs.hold(gbuf, [](void *p) { tt_heap_free(p); });
    size_t total = 0;
    while (total < n) {
        ULONG got = 0;
        HRESULT rhr;
        { tt::AppCall app; rhr = bs->Read(gbuf + total, (ULONG)(n - total), &got); }
        if (rhr < 0 || got == 0 || got > n - total) break;
        total += got;
    }
    if (total && dst != gbuf) memcpy(dst, gbuf, total);
    if (got_out) *got_out = total;
    return total > 0;
}

static void inspect_pcm_wav_hdr(const std::vector<uint8_t> &buf, bool &bad_pcm, size_t &sr_off, uint32_t &raw_sr)
{
    bad_pcm = false;
    sr_off = SIZE_MAX;
    raw_sr = 0;
    if (buf.size() < 12 || memcmp(buf.data(), "RIFF", 4) != 0 || memcmp(buf.data() + 8, "WAVE", 4) != 0)
        return;
    bool have_fmt = false, have_data = false;
    uint16_t tag = 0, ch = 0, bps = 0;
    uint32_t sr = 0;
    size_t fmt_sr_off = SIZE_MAX;
    for (size_t p = 12; p + 8 <= buf.size(); ) {
        uint32_t csz = tt_rd32_le(buf.data() + p + 4);
        if (memcmp(buf.data() + p, "fmt ", 4) == 0 && csz >= 16 && buf.size() - p >= 24) {
            tag = tt_rd16_le(buf.data() + p + 8);
            ch  = tt_rd16_le(buf.data() + p + 10);
            sr  = tt_rd32_le(buf.data() + p + 12);
            bps = tt_rd16_le(buf.data() + p + 22);
            have_fmt = true;
            fmt_sr_off = p + 12;
        } else if (memcmp(buf.data() + p, "data", 4) == 0) {
            have_data = true;
        }
        uint64_t step = 8ull + (uint64_t)csz + ((uint64_t)csz & 1ull);
        if (step > buf.size() - p) break;
        p += (size_t)step;
    }
    if (have_fmt && tag == 1u /* WAVE_FORMAT_PCM */) {
        if (ch == 0 || sr == 0 || (bps != 8u && bps != 16u && bps != 24u && bps != 32u)) {
            bad_pcm = true;
            return;
        }
        if (have_data && sr > 0x7FFFFFFFu) {
            sr_off = fmt_sr_off;
            raw_sr = sr;
        }
    }
}

using SafeHostLock = tt::HostCallLock;

class MediaSource;

class MediaSource final : public EventGen<MediaSource, IOrigin> {
public:
    /* Lock order: io_lock_ -> lock_. lock_ is short-hold state only (never held across
     * FFmpeg av_read_frame / av_seek_frame or guest IMFByteStream callbacks). */
    tt::CallMutex io_lock_;
    tt::CallMutex lock_;
    enum State { STOPPED, STARTED, PAUSED, SHUTDOWN } state_ = STOPPED;
    std::string url_;
    tt::ComBox<IMFByteStream_> bytes_;
    tt::ComBox<IMFByteStream_> io_bytes_;
#ifdef TT_HAVE_FFMPEG
    AVFormatContext *fmt_ = nullptr;
    AVIOContext *io_ = nullptr;
#endif
    bool wav_mode_ = false;
    bool wav_seekable_ = false;
    int wav_fd_ = -1;
    uint64_t wav_data_off_ = 0;
    uint64_t wav_data_size_ = 0;
    uint64_t wav_pos_ = 0;
    uint32_t wav_sr_ = 0;
    uint32_t wav_block_align_ = 0;
    uint32_t io_active_ = 0;
    bool pending_close_ = false;
    std::vector<SourceStream *> streams_;
    IMFPresentationDescriptor_ *pd_ = nullptr;
    tt::ComBox<IMFAttributes_> src_attrs_;
    tt::IUnknown *d3d_mgr_ = nullptr;
    tt_mf_ifaces::SourceExtState *ext_ = nullptr;
    bool demux_eof_ = false, rewind_ = false, worker_ = false, ended_ = false;
    uint64_t stop_gen_ = 0;
    float rate_ = 1.0f;
    bool thin_ = false;
    class Services;
    class RateControl;
    class RateSupport;

    LONG app_refs_ = 1, int_refs_ = 1;   /* external COM refs (shared with SourceStream); internal refs (+1 while app_refs_ > 0, +1 for worker) */
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<MediaSource *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        while (!self->streams_.empty()) {
            SourceStream *s = self->streams_.back();
            self->streams_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            SourceStream::destroy(s);
        }
        if (auto *pd = self->pd_) {
            self->pd_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(pd);
        }
        if (auto *dm = self->d3d_mgr_) {
            self->d3d_mgr_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(dm);
        }
        if (auto *an = self->src_attrs_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            an->release();
        }
        if (auto *ex = self->ext_) {
            self->ext_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_mf_ifaces::delete_source_ext_state(ex);
        }
#ifdef TT_HAVE_FFMPEG
        tt_av_close(&self->fmt_, &self->io_);
#endif
        if (self->wav_fd_ >= 0) {
            int fd = self->wav_fd_;
            self->wav_fd_ = -1;
            ::close(fd);
        }
        if (auto *in = self->io_bytes_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            in->release();
        }
        if (auto *bn = self->bytes_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            bn->release();
        }
        self->drain_queue();
        retry.end();
        delete self;
    }
    void ref() { __atomic_add_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL); }
    void unref() { if (!__atomic_sub_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL)) destroy(this); }
    void release_last()
    {
        tt::UnwindUndo unref_u(this, [](void *p) {
            if (p && !tt_unwind_ending) static_cast<MediaSource *>(p)->unref();
        });
        Shutdown();
        unref_u.end();
        unref();
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(release_last());
        return (ULONG)r;
    }
    void grab_ref() { AddRef(); }
    MediaSource() { self = this; }
    ~MediaSource() = default;
    HRESULT open_wav_fallback(const char *url, IMFByteStream_ *bs, const std::vector<uint8_t> &hdr_buf, bool bs_seekable, uint64_t file_size)
    {
        if (hdr_buf.size() < 12 || memcmp(hdr_buf.data(), "RIFF", 4) != 0 || memcmp(hdr_buf.data() + 8, "WAVE", 4) != 0)
            return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        int fd = -1;
        if (url && url[0] && !bs) {
            fd = tt_open_regular_ro(url);
            if (fd < 0) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
            struct stat st{};
            if (!fstat(fd, &st) && st.st_size > 0) file_size = (uint64_t)st.st_size;
        }
        auto read_at = [&](uint64_t off, uint8_t *dst, size_t n) -> bool {
            if (off <= hdr_buf.size() && n <= hdr_buf.size() - off) { memcpy(dst, hdr_buf.data() + off, n); return true; }
            size_t got = 0;
            if (fd >= 0) return wav_pread_exact(fd, off, dst, n, &got) && got == n;
            if (bs && bs_seekable) return wav_bs_read_at(bs, off, dst, n, &got) && got == n;
            return false;
        };
        auto fail_close = [&](HRESULT hr) -> HRESULT {
            if (fd >= 0) ::close(fd);
            return hr;
        };
        bool have_fmt = false, have_data = false;
        GUID sub = MFAudioFormat_PCM;
        uint16_t ch = 0, bps = 0, valid_bps = 0, hdr_ba = 0;
        uint32_t sr = 0, ch_mask = 0;
        uint64_t data_off = 0, data_sz = 0;
        uint64_t limit = file_size > hdr_buf.size() ? file_size : (uint64_t)hdr_buf.size();
        for (uint64_t p = 12; p <= limit && limit - p >= 8; ) {
            uint8_t chdr[8];
            if (!read_at(p, chdr, 8)) break;
            uint32_t csz = tt_rd32_le(chdr + 4);
            if (memcmp(chdr, "fmt ", 4) == 0 && csz >= 16) {
                uint8_t fbuf[40] = {};
                size_t want = csz >= 40 ? 40 : 16;
                if (!read_at(p + 8, fbuf, want)) break;
                uint16_t tag = tt_rd16_le(fbuf);
                ch = tt_rd16_le(fbuf + 2);
                sr = tt_rd32_le(fbuf + 4);
                hdr_ba = tt_rd16_le(fbuf + 12);
                bps = tt_rd16_le(fbuf + 14);
                if (tag == 1u /* WAVE_FORMAT_PCM */) {
                    sub = MFAudioFormat_PCM;
                    have_fmt = (ch > 0 && sr > 0 && (bps == 8u || bps == 16u || bps == 24u || bps == 32u));
                } else if (tag == 3u /* WAVE_FORMAT_IEEE_FLOAT */) {
                    sub = MFAudioFormat_Float;
                    have_fmt = (ch > 0 && sr > 0 && (bps == 32u || bps == 64u));
                } else if (tag == 0xFFFEu /* WAVE_FORMAT_EXTENSIBLE */ && want >= 40 && tt_rd16_le(fbuf + 16) >= 22) {
                    valid_bps = tt_rd16_le(fbuf + 18);
                    ch_mask = tt_rd32_le(fbuf + 20);
                    GUID sg{};
                    memcpy(&sg, fbuf + 24, 16);
                    if (guid_eq(sg, MFAudioFormat_PCM) && (bps == 8u || bps == 16u || bps == 24u || bps == 32u)) {
                        sub = MFAudioFormat_PCM; have_fmt = (ch > 0 && sr > 0);
                    } else if (guid_eq(sg, MFAudioFormat_Float) && (bps == 32u || bps == 64u)) {
                        sub = MFAudioFormat_Float; have_fmt = (ch > 0 && sr > 0);
                    }
                }
            } else if (memcmp(chdr, "data", 4) == 0) {
                data_off = p + 8;
                data_sz = csz;
                have_data = true;
                if (have_fmt) break;
            }
            uint64_t step = 8ull + (uint64_t)csz + ((uint64_t)csz & 1ull);
            if (step > limit - p) break;
            p += step;
        }
        if (!have_fmt || !have_data) return fail_close(MF_E_UNSUPPORTED_BYTESTREAM_TYPE);
        uint32_t block_align = (uint32_t)ch * (uint32_t)(bps / 8u);
        if (!block_align || (hdr_ba && hdr_ba != block_align)) return fail_close(MF_E_UNSUPPORTED_BYTESTREAM_TYPE);
        if (file_size >= data_off && (data_sz == 0 || data_sz > file_size - data_off)) data_sz = file_size - data_off;
        data_sz -= data_sz % block_align;
        constexpr size_t ss_probe = sizeof(SourceStream) + 2u * (512u + 32u * sizeof(void *));
        SourceStream *s = tt::try_alloc_probe(ss_probe) ? new (std::nothrow) SourceStream : nullptr;
        if (!s) return fail_close(E_OUTOFMEMORY);
        s->owner = this;
        IMFMediaType_ *t = nullptr;
        if (tt_mf_create_media_type(&t) < 0 || !t) { SourceStream::destroy(s); return fail_close(E_OUTOFMEMORY); }
        t->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
        t->SetGUID(MF_MT_SUBTYPE, sub);
        t->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
        t->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, sr);
        t->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bps);
        t->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, block_align);
        uint64_t abps = (uint64_t)sr * (uint64_t)block_align;
        t->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, abps > UINT32_MAX ? UINT32_MAX : (UINT32)abps);
        t->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        t->SetUINT32(MF_MT_FIXED_SIZE_SAMPLES, 1);
        if (ch_mask) t->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, ch_mask);
        if (valid_bps && valid_bps <= bps) t->SetUINT32(MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, valid_bps);
        if (tt_mf_create_stream_descriptor(0, 1, &t, &s->sd) < 0 || !s->sd) {
            t->Release();
            SourceStream::destroy(s);
            return fail_close(E_OUTOFMEMORY);
        }
        IMFMediaTypeHandler_ *h = nullptr;
        if (s->sd->GetMediaTypeHandler(&h) >= 0 && h) {
            h->SetCurrentMediaType(t);
            h->Release();
        }
        t->Release();
        if (!tt::try_vec_grow(streams_, streams_.size() + 1u)) { SourceStream::destroy(s); return fail_close(E_OUTOFMEMORY); }
        streams_.push_back(s);
        IMFStreamDescriptor_ *sd0 = s->sd;
        HRESULT pd_hr = tt_mf_create_presentation_descriptor(1, &sd0, &pd_);
        if (pd_hr < 0 || !pd_) return fail_close(pd_hr < 0 ? pd_hr : E_OUTOFMEMORY);
        pd_->SelectStream(0);
        uint64_t frames = data_sz / block_align;
        uint64_t dur = (frames / sr) * 10000000ull + ((frames % sr) * 10000000ull) / sr;
        pd_->SetUINT64(MF_PD_DURATION, dur);
        if (file_size) pd_->SetUINT64(MF_PD_TOTAL_FILE_SIZE, file_size);
        pd_->SetString(MF_PD_MIME_TYPE, (const WCHAR *)u"audio/wav");
        wav_mode_ = true;
        wav_fd_ = fd;
        wav_seekable_ = (fd >= 0) || bs_seekable;
        wav_data_off_ = data_off;
        wav_data_size_ = data_sz;
        wav_pos_ = 0;
        wav_sr_ = sr;
        wav_block_align_ = block_align;
        return S_OK;
    }

    HRESULT open(const char *url, IMFByteStream_ *bs)
    {
        tt::CallRefs self_pin;
        grab_ref();
        self_pin.hold(this);
        if (url) {
            size_t ulen = strlen(url);
            if (!tt::try_str_reserve(url_, ulen)) return E_OUTOFMEMORY;
            url_.assign(url, ulen);
        }
        if (bs && !tt_probe_com_iface(bs, 18, true)) return E_INVALIDARG;
        if (bs && !tt::ComBox<IMFByteStream_>::retain(bs, bytes_)) return E_OUTOFMEMORY;
        /* Probe up to 64 KiB at offset 0 BEFORE tt_av_open so byte-stream reads stay 0x40000-aligned and AvIo position stays in sync. */
        tt::BoxVec<uint8_t> hdr_buf_box;
        if (!hdr_buf_box.v) return E_OUTOFMEMORY;
        auto &hdr_buf = *hdr_buf_box.v;
        bool bs_seekable = false;
        QWORD bs_len = 0;
        {
            constexpr size_t kMaxProbe = 65536;
            if (url && url[0]) {
                int fd = tt_open_regular_ro(url);
                if (fd >= 0) {
                    if (!tt::try_vec_grow(hdr_buf, kMaxProbe)) { ::close(fd); return E_OUTOFMEMORY; }
                    hdr_buf.resize(kMaxProbe);
                    ssize_t r = tt_read_some_fd(fd, hdr_buf.data(), kMaxProbe);
                    ::close(fd);
                    hdr_buf.resize(r > 0 ? (size_t)r : 0);
                } else if (errno == EINVAL || errno == EISDIR) {
                    return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
                }
            } else if (bs) {
                DWORD bscaps = 0;
                HRESULT chr;
                { tt::AppCall app; chr = bs->GetCapabilities(&bscaps); }
                bool cap_seek = chr < 0 || (bscaps & 4 /* MFBYTESTREAM_IS_SEEKABLE */) != 0;
                bs_seekable = cap_seek;
                HRESULT lhr = E_FAIL, shr = E_FAIL;
                if (cap_seek) {
                    tt::AppCall app;
                    lhr = bs->GetLength(&bs_len);
                    if (lhr >= 0 && bs_len > 0)
                        shr = bs->SetCurrentPosition(0);
                }
                if (cap_seek && lhr >= 0 && bs_len > 0 && shr >= 0) {
                    ULONG want = (ULONG)(bs_len < kMaxProbe ? bs_len : kMaxProbe), got = 0;
                    BYTE *gbuf = (BYTE *)tt_heap_alloc(want, false);
                    if (gbuf) {
                        tt::CallRefs grefs;
                        grefs.hold(gbuf, [](void *p) { tt_heap_free(p); });
                        HRESULT rhr;
                        { tt::AppCall app; rhr = bs->Read(gbuf, want, &got); }
                        if (rhr >= 0 && got <= want && got) {
                            if (!tt::try_vec_grow(hdr_buf, got)) return E_OUTOFMEMORY;
                            hdr_buf.resize(got);
                            if (!tt_peek_copy(hdr_buf.data(), gbuf, got)) hdr_buf.clear();
                        }
                    }
                }
            }
        }
        bool bad_pcm_wav = false;
        size_t wav_sr_off = SIZE_MAX;
        uint32_t wav_raw_sr = 0;
        inspect_pcm_wav_hdr(hdr_buf, bad_pcm_wav, wav_sr_off, wav_raw_sr);
        if (bad_pcm_wav) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
#ifdef TT_HAVE_FFMPEG
        if (!tt_av_load())
            return open_wav_fallback(url, bs, hdr_buf, bs_seekable, bs_len);
        uint32_t wav_patched_sr = 0;
        HRESULT hr = tt_av_open(url, bs, &fmt_, &io_);
        if (hr == MF_E_UNSUPPORTED_BYTESTREAM_TYPE && wav_sr_off != SIZE_MAX && bytes_) {
            WavSrPatchStream *pbs = new (std::nothrow) WavSrPatchStream(bytes_, wav_sr_off);
            if (pbs && tt::ComBox<IMFByteStream_>::adopt(pbs, io_bytes_)) {
                hr = tt_av_open(nullptr, io_bytes_.get(), &fmt_, &io_);
                if (hr >= 0) wav_patched_sr = wav_raw_sr;
                else io_bytes_.reset();
            }
        }
        if (hr < 0) return hr;
        bool ids_ok = true;
        {
            std::vector<unsigned> ids;
            for (unsigned i = 0; i < fmt_->nb_streams; i++) {
                AVStream *st = fmt_->streams[i];
                if (st->codecpar->codec_type != AVMEDIA_TYPE_VIDEO && st->codecpar->codec_type != AVMEDIA_TYPE_AUDIO) continue;
                if (st->disposition & AV_DISPOSITION_ATTACHED_PIC) continue;
                for (unsigned id : ids) if (id == (unsigned)st->id) ids_ok = false;
                if (st->id <= 0) ids_ok = false;
                if (!tt::try_vec_grow(ids, ids.size() + 1u)) return E_OUTOFMEMORY;
                ids.push_back((unsigned)st->id);
            }
        }
        const char *fmt_name = (fmt_->iformat && fmt_->iformat->name) ? fmt_->iformat->name : "";
        bool is_asf = strstr(fmt_name, "asf") != nullptr;
        bool is_mp4 = tt_av_is_mp4_format(fmt_);
        {
        /* Parse ASF Language List Object & Extended Stream Properties language indices. */
        std::vector<std::u16string> asf_langs;
        std::vector<std::pair<DWORD, WORD>> asf_stream_lang_idx;
        if (is_asf && hdr_buf.size() >= 30) {
            static const GUID kAsfHdr    = { 0x75b22630, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };
            static const GUID kAsfHdrExt = { 0x5fbf03b5, 0xa92e, 0x11cf, { 0x8e, 0xe3, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
            static const GUID kAsfLang   = { 0x7c4346a9, 0xefe0, 0x4bfc, { 0xb2, 0x29, 0x39, 0x3e, 0xde, 0x41, 0x5c, 0x85 } };
            static const GUID kAsfExtSp  = { 0x14e6a5cb, 0xc672, 0x4332, { 0x83, 0x99, 0xa9, 0x69, 0x52, 0x06, 0x5b, 0x5a } };
            GUID top{}; memcpy(&top, hdr_buf.data(), 16);
            uint64_t hsz = 0; memcpy(&hsz, hdr_buf.data() + 16, 8);
            if (top == kAsfHdr && hsz >= 30) {
                size_t hend = hsz < hdr_buf.size() ? (size_t)hsz : hdr_buf.size();
                auto scan_asf_sub = [&](size_t start, size_t end) {
                    for (size_t p = start; p + 24 <= end; ) {
                        GUID g{}; uint64_t osz = 0;
                        memcpy(&g, hdr_buf.data() + p, 16);
                        memcpy(&osz, hdr_buf.data() + p + 16, 8);
                        if (osz < 24 || osz > end - p) break;
                        if (g == kAsfLang && osz >= 26) {
                            WORD cnt = 0; memcpy(&cnt, hdr_buf.data() + p + 24, 2);
                            size_t q = p + 26;
                            for (WORD k = 0; k < cnt && q < p + (size_t)osz; ++k) {
                                uint8_t bl = hdr_buf[q++];
                                if (bl > p + (size_t)osz - q) break;
                                std::u16string s16;
                                for (size_t j = 0; j + 1 < bl; j += 2) {
                                    uint16_t ch = (uint16_t)(hdr_buf[q + j] | (hdr_buf[q + j + 1] << 8));
                                    if (!ch) break;
                                    s16.push_back((char16_t)ch);
                                }
                                asf_langs.push_back(std::move(s16));
                                q += bl;
                            }
                        } else if (g == kAsfExtSp && osz >= 76) {
                            WORD sn = 0, li = 0;
                            memcpy(&sn, hdr_buf.data() + p + 72, 2);
                            memcpy(&li, hdr_buf.data() + p + 74, 2);
                            asf_stream_lang_idx.push_back({ (DWORD)sn, li });
                        }
                        p += (size_t)osz;
                    }
                };
                for (size_t p = 30; p + 24 <= hend; ) {
                    GUID g{}; uint64_t osz = 0;
                    memcpy(&g, hdr_buf.data() + p, 16);
                    memcpy(&osz, hdr_buf.data() + p + 16, 8);
                    if (osz < 24 || osz > hend - p) break;
                    if (g == kAsfHdrExt && osz >= 46) {
                        uint32_t extsz = 0; memcpy(&extsz, hdr_buf.data() + p + 42, 4);
                        size_t eend = (extsz <= osz - 46) ? (p + 46 + extsz) : (p + (size_t)osz);
                        scan_asf_sub(p + 46, eend);
                    }
                    p += (size_t)osz;
                }
            }
        }
        /* Parse MP4 moov/trak/{tkhd, udta/name} for stream names (MF_SD_STREAM_NAME). */
        std::vector<std::pair<DWORD, std::string>> mp4_track_names;
        if (is_mp4 && hdr_buf.size() >= 16) {
            auto be32 = [&](size_t o) -> uint32_t {
                return ((uint32_t)hdr_buf[o] << 24) | ((uint32_t)hdr_buf[o + 1] << 16) |
                       ((uint32_t)hdr_buf[o + 2] << 8) | (uint32_t)hdr_buf[o + 3];
            };
            for (size_t p = 0; p + 8 <= hdr_buf.size(); ) {
                uint32_t bsz = be32(p);
                if (bsz < 8 || bsz > hdr_buf.size() - p) break;
                if (!memcmp(hdr_buf.data() + p + 4, "moov", 4)) {
                    size_t mend = p + bsz;
                    for (size_t tp = p + 8; tp + 8 <= mend; ) {
                        uint32_t tsz = be32(tp);
                        if (tsz < 8 || tsz > mend - tp) break;
                        if (!memcmp(hdr_buf.data() + tp + 4, "trak", 4)) {
                            size_t tend = tp + tsz;
                            DWORD tid = 0;
                            std::string tname;
                            for (size_t cp = tp + 8; cp + 8 <= tend; ) {
                                uint32_t csz = be32(cp);
                                if (csz < 8 || csz > tend - cp) break;
                                if (!memcmp(hdr_buf.data() + cp + 4, "tkhd", 4) && csz >= 24) {
                                    uint8_t ver = hdr_buf[cp + 8];
                                    if (ver == 0 && csz >= 24) tid = be32(cp + 20);
                                    else if (ver == 1 && csz >= 32) tid = be32(cp + 28);
                                } else if (!memcmp(hdr_buf.data() + cp + 4, "udta", 4)) {
                                    size_t uend = cp + csz;
                                    for (size_t up = cp + 8; up + 8 <= uend; ) {
                                        uint32_t usz = be32(up);
                                        if (usz < 8 || usz > uend - up) break;
                                        if (!memcmp(hdr_buf.data() + up + 4, "name", 4) && usz > 8) {
                                            size_t nlen = usz - 8;
                                            while (nlen > 0 && hdr_buf[up + 8 + nlen - 1] == 0) nlen--;
                                            if (nlen > 0) tname.assign((const char *)hdr_buf.data() + up + 8, nlen);
                                        }
                                        up += usz;
                                    }
                                }
                                cp += csz;
                            }
                            if (tid && !tname.empty()) mp4_track_names.push_back({ tid, std::move(tname) });
                        }
                        tp += tsz;
                    }
                }
                p += bsz;
            }
        }
        std::vector<uint8_t>().swap(hdr_buf);
        for (unsigned i = 0, n = 0; i < fmt_->nb_streams; i++) {
            AVStream *st = fmt_->streams[i];
            AVCodecParameters *cp = st->codecpar;
            if (cp->codec_type != AVMEDIA_TYPE_VIDEO && cp->codec_type != AVMEDIA_TYPE_AUDIO) continue;
            if (st->disposition & AV_DISPOSITION_ATTACHED_PIC) continue;
            constexpr size_t ss_probe = sizeof(SourceStream) + 2u * (512u + 32u * sizeof(void *));
            SourceStream *s = tt::try_alloc_probe(ss_probe) ? new (std::nothrow) SourceStream : nullptr;
            if (!s) return E_OUTOFMEMORY;
            s->owner = this;
            s->av_index = (int)i; s->st = st;
            s->annexb.init(cp->codec_id, cp->extradata, cp->extradata_size);
            IMFMediaType_ *t = tt_av_native_type(st, &s->annexb);
            if (!t) { SourceStream::destroy(s); return E_OUTOFMEMORY; }
            if (wav_patched_sr && cp->codec_type == AVMEDIA_TYPE_AUDIO)
                t->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, wav_patched_sr);
            DWORD id = ids_ok ? (DWORD)st->id : n;   /* MP4 track IDs, like Windows' MPEG-4 source */
            if (tt_mf_create_stream_descriptor(id, 1, &t, &s->sd) < 0 || !s->sd) {
                t->Release();
                SourceStream::destroy(s);
                return E_OUTOFMEMORY;
            }
            bool lang_set = false;
            if (is_asf && !asf_langs.empty()) {
                WORD lidx = 0;
                for (const auto &kv : asf_stream_lang_idx) if (kv.first == id) { lidx = kv.second; break; }
                if (lidx < asf_langs.size() && !asf_langs[lidx].empty()) {
                    s->sd->SetString(MF_SD_LANGUAGE, (const WCHAR *)asf_langs[lidx].c_str());
                    lang_set = true;
                }
            }
            if (st->metadata) {
                if (!lang_set) {
                    if (AVDictionaryEntry *le = av.av_dict_get(st->metadata, "language", nullptr, 0)) {
                        if (le->value && le->value[0]) {
                            if (is_asf) {
                                if (WCHAR *w = tt_a2w(le->value, -1, 65001)) { s->sd->SetString(MF_SD_LANGUAGE, w); free(w); }
                            } else if (strcasecmp(le->value, "und") != 0) {
                                /* Windows MP4/MF sources report ISO 639-1 2-letter BCP-47 tags where defined;
                                 * 3-letter codes without an ISO 639-1 mapping (e.g. "ang") are omitted. */
                                static const struct { const char *iso2; const char *iso1; } kLang[] = {
                                    { "eng", "en" }, { "fre", "fr" }, { "fra", "fr" }, { "ger", "de" }, { "deu", "de" },
                                    { "spa", "es" }, { "ita", "it" }, { "jpn", "ja" }, { "kor", "ko" }, { "zho", "zh" },
                                    { "chi", "zh" }, { "rus", "ru" }, { "por", "pt" }, { "nld", "nl" }, { "dut", "nl" },
                                    { "pol", "pl" }, { "swe", "sv" }, { "nor", "no" }, { "dan", "da" }, { "fin", "fi" },
                                    { "ces", "cs" }, { "cze", "cs" }, { "tur", "tr" }, { "ara", "ar" }, { "hin", "hi" },
                                    { "heb", "he" }, { "tha", "th" }, { "vie", "vi" }, { "ukr", "uk" }, { "ell", "el" },
                                    { "gre", "el" }, { "hun", "hu" }, { "ron", "ro" }, { "rum", "ro" }, { "ind", "id" },
                                };
                                const char *tag = nullptr;
                                for (const auto &k : kLang) if (!strcasecmp(le->value, k.iso2)) { tag = k.iso1; break; }
                                if (!tag && strlen(le->value) == 2) tag = le->value;
                                if (!tag && !is_mp4) tag = le->value;
                                if (tag) {
                                    if (WCHAR *w = tt_a2w(tag, -1, 65001)) { s->sd->SetString(MF_SD_LANGUAGE, w); free(w); }
                                }
                            }
                        }
                    }
                }
                bool name_set = false;
                if (is_mp4) {
                    for (const auto &kv : mp4_track_names) {
                        if (kv.first == id) {
                            if (WCHAR *w = tt_a2w(kv.second.c_str(), -1, 65001)) { s->sd->SetString(MF_SD_STREAM_NAME, w); free(w); }
                            name_set = true;
                            break;
                        }
                    }
                }
                if (!name_set) {
                    AVDictionaryEntry *ne = av.av_dict_get(st->metadata, "title", nullptr, 0);
                    if (!is_mp4 && (!ne || !ne->value || !ne->value[0]))
                        ne = av.av_dict_get(st->metadata, "handler_name", nullptr, 0);
                    if (ne && ne->value && ne->value[0]) {
                        if (WCHAR *w = tt_a2w(ne->value, -1, 65001)) { s->sd->SetString(MF_SD_STREAM_NAME, w); free(w); }
                    }
                }
            }
            IMFMediaTypeHandler_ *h;
            s->sd->GetMediaTypeHandler(&h);
            h->SetCurrentMediaType(t);
            h->Release();
            t->Release();
            streams_.push_back(s);
            n++;
        }
        }
        if (streams_.empty()) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
        if (is_mp4) {
            /* Match Win11 MPEG4MediaSource & SourceReader::open(): audio streams before video. */
            std::stable_sort(streams_.begin(), streams_.end(), [](const SourceStream *a, const SourceStream *b) {
                bool av = a->st->codecpar->codec_type == AVMEDIA_TYPE_VIDEO;
                bool bv = b->st->codecpar->codec_type == AVMEDIA_TYPE_VIDEO;
                return !av && bv;
            });
        }
        {
            std::vector<IMFStreamDescriptor_ *> sds;
            sds.reserve(streams_.size());
            for (auto *s : streams_) sds.push_back(s->sd);
            HRESULT pd_hr = tt_mf_create_presentation_descriptor((DWORD)sds.size(), sds.data(), &pd_);
            if (pd_hr < 0 || !pd_) return pd_hr < 0 ? pd_hr : E_OUTOFMEMORY;
        }
        bool have_video = false, have_audio = false;   /* the first stream of each type plays */
        for (size_t i = 0; i < streams_.size(); i++) {
            bool video = streams_[i]->st->codecpar->codec_type == AVMEDIA_TYPE_VIDEO;
            bool &have = video ? have_video : have_audio;
            if (!have) { pd_->SelectStream((DWORD)i); have = true; }
        }
        if (fmt_->duration != AV_NOPTS_VALUE) pd_->SetUINT64(MF_PD_DURATION, (ULONGLONG)fmt_->duration * 10);
        QWORD size = 0;
        struct stat st;
        HRESULT bs_lhr = E_FAIL;
        if (bs) { tt::AppCall app; bs_lhr = bs->GetLength(&size); }
        if (bs && bs_lhr >= 0) pd_->SetUINT64(MF_PD_TOTAL_FILE_SIZE, size);
        else if (url && !stat(url, &st)) pd_->SetUINT64(MF_PD_TOTAL_FILE_SIZE, (ULONGLONG)st.st_size);
        if (fmt_->iformat && fmt_->iformat->mime_type) {
            std::string m = fmt_->iformat->mime_type;
            m = m.substr(0, m.find(','));
            WCHAR *w = tt_u2w(m.c_str(), -1);
            pd_->SetString(MF_PD_MIME_TYPE, w);
            free(w);
        }
        return S_OK;
#else
        (void)wav_sr_off; (void)wav_raw_sr;
        return open_wav_fallback(url, bs, hdr_buf, bs_seekable, bs_len);
#endif
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetSourceAttributes(IMFAttributes_ **attributes) override
    {
        if (!tt::com_clear(attributes)) return E_POINTER;
        tt::ComBox<IMFAttributes_> snap;
        {
            SafeHostLock l(&lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            snap = src_attrs_;
        }
        if (!snap) {
            IMFAttributes_ *raw = nullptr;
            HRESULT hr = tt_mf_create_attributes(&raw);
            if (hr < 0) return hr;
            tt::ComBox<IMFAttributes_> made;
            if (!tt::ComBox<IMFAttributes_>::adopt(raw, made)) return E_OUTOFMEMORY;
            {
                SafeHostLock l(&lock_);
                if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
                if (!src_attrs_) src_attrs_.swap(made);
                snap = src_attrs_;
            }
        }
        IMFAttributes_ *p = snap.export_ref();
        return tt::com_publish_guest_owned(attributes, p);
    }
    HRESULT WINAPI GetStreamAttributes(DWORD streamid, IMFAttributes_ **attributes) override
    {
        if (!tt::com_clear(attributes)) return E_POINTER;
        IMFStreamDescriptor_ *sd = nullptr;
        {
            SafeHostLock l(&lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            SourceStream *s = by_id(streamid);
            if (!s || !s->sd) return MF_E_INVALIDSTREAMNUMBER;
            sd = s->sd;   /* immutable for the lifetime of MediaSource */
        }
        return tt::com_publish(attributes, static_cast<IMFAttributes_ *>(sd), sd);
    }
    HRESULT WINAPI SetD3DManager(tt::IUnknown *manager) override
    {
        if (manager && !tt_probe_com_iface(manager, 3, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaSource_ *>(this));
        if (manager) {
            { tt::AppCall app; manager->AddRef(); }
            refs.hold(manager, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        }
        tt::IUnknown *old = nullptr;
        {
            SafeHostLock l(&lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            old = d3d_mgr_;
            d3d_mgr_ = manager;
            if (manager) refs.give(manager);
        }
        if (old) tt::com_release_safe(old);
        return S_OK;
    }
    HRESULT WINAPI GetCharacteristics(DWORD *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
        DWORD v = 0;
        {
            tt::UnwindLock l(lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            if (wav_mode_) v = 4 /* CAN_PAUSE */ | (wav_seekable_ ? 2 /* CAN_SEEK */ : 0);
#ifdef TT_HAVE_FFMPEG
            else v = 4 /* CAN_PAUSE */ | ((fmt_->pb && (fmt_->pb->seekable & AVIO_SEEKABLE_NORMAL)) || !fmt_->pb ? 2 /* CAN_SEEK */ : 0);
#endif
        }
        return tt::com_poke_u32_ms(caps, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        IMFPresentationDescriptor_ *tmp = nullptr;
        HRESULT hr;
        {
            tt::UnwindLock l(lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            hr = pd_->Clone(&tmp);
        }
        if (hr < 0) return hr;
        return tt::com_publish_owned(out, tmp);
    }
    SourceStream *by_id(DWORD id)
    {
        for (auto *s : streams_) { DWORD x; s->sd->GetStreamIdentifier(&x); if (x == id) return s; }
        return nullptr;
    }
    void drain_pending_close()
    {
#ifdef TT_HAVE_FFMPEG
        AVFormatContext *drop_fmt = nullptr;
        AVIOContext *drop_io = nullptr;
#endif
        int drop_fd = -1;
        tt::ComBox<IMFByteStream_> drop_bs;
        tt::ComBox<IMFByteStream_> drop_io_bs;
        {
            SafeHostLock l(&lock_);
            if (!pending_close_ || io_active_) return;
            pending_close_ = false;
#ifdef TT_HAVE_FFMPEG
            drop_fmt = fmt_; fmt_ = nullptr;
            drop_io = io_; io_ = nullptr;
#endif
            drop_fd = wav_fd_; wav_fd_ = -1;
            drop_bs = std::move(bytes_);
            drop_io_bs = std::move(io_bytes_);
        }
#ifdef TT_HAVE_FFMPEG
        tt_av_close(&drop_fmt, &drop_io);
#endif
        if (drop_fd >= 0) ::close(drop_fd);
    }
    static void io_leave(void *p)
    {
        MediaSource *s = static_cast<MediaSource *>(p);
        if (!s) return;
        tt::PlainAnyLock l(s->lock_);
        if (s->io_active_ > 0) s->io_active_--;
    }
    /* called under io_lock_ with lock_ NOT held */
    void seek_io(LONGLONG t, tt::UnwindUndo &undo)
    {
        if (wav_mode_) {
            tt::UnwindLock l(lock_);
            if (state_ == SHUTDOWN) return;
            uint64_t frames = (t <= 0 || !wav_sr_) ? 0
                : ((uint64_t)t / 10000000ull) * wav_sr_ + (((uint64_t)t % 10000000ull) * wav_sr_) / 10000000ull;
            uint64_t off = (wav_block_align_ && frames <= wav_data_size_ / wav_block_align_)
                ? frames * wav_block_align_ : wav_data_size_;
            wav_pos_ = off;
            for (auto *s : streams_) s->eos = false;
            demux_eof_ = false; ended_ = false;
            return;
        }
#ifdef TT_HAVE_FFMPEG
        AVFormatContext *fc = nullptr;
        {
            tt::UnwindLock l(lock_);
            if (!fmt_ || state_ == SHUTDOWN) return;
            tt::NoStop ns;
            fc = fmt_;
            io_active_++;
            undo.held(this);
        }
        { tt::AppCall app; av.av_seek_frame(fc, -1, t / 10, AVSEEK_FLAG_BACKWARD); }
        {
            tt::UnwindLock l(lock_);
            {
                tt::NoStop ns;
                if (io_active_ > 0) io_active_--;
                undo.end();
            }
            if (state_ == SHUTDOWN) return;
            for (auto *s : streams_) { s->clear_packets(); s->eos = false; }
            demux_eof_ = false; ended_ = false;
        }
#else
        (void)undo;
#endif
    }
    HRESULT WINAPI Start(IMFPresentationDescriptor_ *pd, const GUID *format, const PROPVARIANT *pos) override
    {
        static const GUID null = {};
        if (!pd) return E_INVALIDARG;
        if (format) {
            GUID fmt_snap{};
            if (!tt_peek_copy(&fmt_snap, format, sizeof(fmt_snap))) return E_POINTER;
            if (!guid_eq(fmt_snap, null)) return MF_E_UNSUPPORTED_TIME_FORMAT;
        }
        bool has_pos = false;
        LONGLONG start = 0;
        if (pos) {
            PROPVARIANT pos_snap = {};
            if (!tt_peek_copy(&pos_snap, pos, sizeof(pos_snap))) return E_POINTER;
            if (pos_snap.vt != VT_EMPTY && pos_snap.vt != VT_I8) return MF_E_UNSUPPORTED_TIME_FORMAT;
            if (pos_snap.vt == VT_I8) { has_pos = true; start = pos_snap.hVal; }
        }
        {
            SafeHostLock l(&lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
        }
        if (!tt_probe_com_iface(pd, 35, true)) return E_INVALIDARG;
        HRESULT start_hr = S_OK;
        bool do_kick = false;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFMediaSource_ *>(this));
        tt::BoxVec<std::pair<DWORD, BOOL>> pd_streams;
        if (!pd_streams.v) return E_OUTOFMEMORY;
        /* Snapshot guest IMFPresentationDescriptor streams OFF io_lock_/lock_ to prevent ABBA deadlock. */
        {
            DWORD n = 0;
            { tt::AppCall app; pd->GetStreamDescriptorCount(&n); }
            for (DWORD i = 0; i < n; i++) {
                BOOL sel = FALSE; IMFStreamDescriptor_ *sd = nullptr;
                HRESULT ghr;
                { tt::AppCall app; ghr = pd->GetStreamDescriptorByIndex(i, &sel, &sd); }
                if (ghr < 0 || !sd) continue;
                if (!tt_probe_com_iface(sd, 34, true)) { tt::com_release_safe(sd); continue; }
                refs.hold(sd);
                DWORD id = 0;
                { tt::AppCall app; sd->GetStreamIdentifier(&id); }
                refs.undo(sd);
                if (tt::try_vec_grow(*pd_streams.v, pd_streams.v->size() + 1u))
                    pd_streams.v->push_back({ id, sel });
            }
        }
        tt::UnwindUndo io_undo((void *)nullptr, io_leave, /*at_end=*/true);
        {
            UnwindLock iol(io_lock_);
            bool need_seek = false;
            uint64_t sgen = 0;
            {
                UnwindLock l(lock_);
                if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
                UINT64 pd_dur = 0;
                if (has_pos && start > 0 && pd_ && pd_->GetUINT64(MF_PD_DURATION, &pd_dur) >= 0 && pd_dur > 0 && (UINT64)start > pd_dur)
                    return (HRESULT)0xC00D36E5 /* MF_E_INVALID_POSITION */;
                need_seek = has_pos || (state_ == STOPPED && rewind_);
                sgen = stop_gen_;
            }
            if (need_seek) seek_io(start < 0 ? 0 : start, io_undo);
            {
                UnwindLock l(lock_);
                if (state_ == SHUTDOWN) {
                    start_hr = MF_E_SHUTDOWN;
                } else {
                    State was = state_;
                    bool seeked = has_pos && was != STOPPED;
                    if (stop_gen_ == sgen) rewind_ = false;
                    for (auto *s : streams_) s->was_active = s->active, s->active = false;
                    for (const auto &ps : *pd_streams.v) {
                        SourceStream *s = by_id(ps.first);
                        if (s && ps.second) s->active = true;
                    }
                    for (size_t si = 0; si < streams_.size(); ++si) {
                        SourceStream *s = streams_[si];
                        if (pd_) {
                            if (s->active) pd_->SelectStream((DWORD)si);
                            else pd_->DeselectStream((DWORD)si);
                        }
                        if (!s->active) { s->clear(); continue; }
                        if (was == STOPPED) s->eos = false;
                        { tt::AppCall app; event_unk(s->was_active ? MEUpdatedStream : MENewStream, static_cast<IMFMediaStream_ *>(s)); }   /* on the source's queue */
                    }
                    state_ = STARTED;
                    PROPVARIANT v; memset(&v, 0, sizeof v);
                    if (has_pos || was == STOPPED) { v.vt = VT_I8; v.hVal = start; }
                    {
                        tt::AppCall app;
                        event(seeked ? MESourceSeeked : MESourceStarted, S_OK, &v);
                        for (auto *s : streams_) if (s->active) s->event(seeked ? MEStreamSeeked : MEStreamStarted, S_OK, &v);
                    }
                    do_kick = claim_worker_locked();
                }
            }
        }
        drain_pending_close();
        if (do_kick) tt_mf_queue_work(worker, this);
        return start_hr;
    }
    /* (sample tokens and event callbacks are the program's: they can raise under lock_) */
    HRESULT WINAPI Stop() override
    {
        tt::UnwindLock l(lock_);
        if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
        state_ = STOPPED;
        rewind_ = true;
        stop_gen_++;
        for (auto *s : streams_) if (s->active) { s->clear(); s->event(MEStreamStopped); }
        event(MESourceStopped);
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        tt::UnwindLock l(lock_);
        if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
        if (state_ != STARTED) return MF_E_INVALID_STATE_TRANSITION;
        state_ = PAUSED;
        for (auto *s : streams_) if (s->active) s->event(MEStreamPaused);
        event(MESourcePaused);
        return S_OK;
    }
    HRESULT WINAPI Shutdown() override
    {
#ifdef TT_HAVE_FFMPEG
        AVFormatContext *drop_fmt = nullptr;
        AVIOContext *drop_io = nullptr;
#endif
        int drop_fd = -1;
        tt::ComBoxPin<IMFByteStream_> drop_bs;
        tt::ComBoxPin<IMFByteStream_> drop_io_bs;
        {
            tt::UnwindLock l(lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            state_ = SHUTDOWN;
            shutdown_queue();
            for (auto *s : streams_) {
                s->clear_packets();
                s->shutdown();
                s->detach_source();
#ifdef TT_HAVE_FFMPEG
                s->st = nullptr;
#endif
            }
            if (io_active_) {
                pending_close_ = true;
            } else {
#ifdef TT_HAVE_FFMPEG
                drop_fmt = fmt_; fmt_ = nullptr;
                drop_io = io_; io_ = nullptr;
#endif
                drop_fd = wav_fd_; wav_fd_ = -1;
                drop_bs.set(std::move(bytes_));
                drop_io_bs.set(std::move(io_bytes_));
            }
        }
#ifdef TT_HAVE_FFMPEG
        tt_av_close(&drop_fmt, &drop_io);
#endif
        if (drop_fd >= 0) ::close(drop_fd);
        for (;;) {
            tt::IUnknown *tok = nullptr;
            {
                tt::UnwindLock l(lock_);
                for (auto *s : streams_) {
                    while (!s->requests.empty()) {
                        tok = s->requests.back().token;
                        s->requests.pop_back();
                        if (tok) break;
                    }
                    if (tok) break;
                }
            }
            if (!tok) break;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(tok);
        }
        return S_OK;
    }

    /* ---- sample delivery (a work queue item while there are requests) ---- */
    /* under lock_: claims the worker slot unless one runs; caller calls tt_mf_queue_work off lock_ */
    bool claim_worker_locked()
    {
        if (worker_ || state_ != STARTED) return false;
        for (auto *s : streams_) if (s->active && !s->requests.empty()) { worker_ = true; ref(); return true; }
        return false;
    }
#ifdef TT_HAVE_FFMPEG
    /* called under io_lock_ with lock_ NOT held */
    void demux_io()
    {
        AVFormatContext *fc = nullptr;
        tt::UnwindUndo undo((void *)nullptr, io_leave, /*at_end=*/true);
        {
            tt::UnwindLock l(lock_);
            if (!fmt_ || state_ == SHUTDOWN) { demux_eof_ = true; return; }
            tt::NoStop ns;
            fc = fmt_;
            io_active_++;
            undo.held(this);
        }
        AVPacket *p = av.av_packet_alloc();
        if (!p) {
            undo.back();
            tt::UnwindLock l(lock_);
            tt::NoStop ns;
            if (io_active_ > 0) io_active_--;
            undo.end();
            demux_eof_ = true;
            return;
        }
        tt::UnwindUndo free_p((void *)p, [](void *arg) {
            AVPacket *pkt = (AVPacket *)arg;
            if (pkt && !tt_unwind_ending) av.av_packet_free(&pkt);
        });
        int r;
        { tt::AppCall app; r = av.av_read_frame(fc, p); }
        undo.back();
        {
            tt::UnwindLock l(lock_);
            {
                tt::NoStop ns;
                if (io_active_ > 0) io_active_--;
                undo.end();
            }
            if (r < 0 || state_ == SHUTDOWN) {
                demux_eof_ = true;
            } else {
                for (auto *s : streams_)
                    if (s->av_index == p->stream_index && s->active && !s->eos) {
                        if (s->push_packet(p)) {
                            free_p.end();
                            return;
                        }
                        break;
                    }
            }
        }
        free_p.end();
        av.av_packet_free(&p);
    }
#endif
    struct DeliverDrop {
        tt::IUnknown *token = nullptr;
        IMFSample_ *smp = nullptr;
        std::deque<SourceStream::SampleReq> reqs;
    };
    void deliver_eos_locked(SourceStream *s, SourceStream::SampleReq req, DeliverDrop &drop)
    {
        if (req.thin != s->active_thin) {
            s->active_thin = req.thin;
            PROPVARIANT tv = {};
            tv.vt = VT_INT;
            tv.lVal = s->active_thin ? 1 : 0;
            s->event((MediaEventType)215 /* MEStreamThinMode */, S_OK, &tv);
        }
        drop.token = req.token;
        drop.reqs.swap(s->requests);
        s->eos = true;
        s->event(MEEndOfStream);
        bool all = true;
        for (auto *x : streams_) if (x->active && !x->eos) all = false;
        if (all && !ended_) { ended_ = true; event(MEEndOfPresentation); }
    }
    void deliver_wav_io(SourceStream *s, SourceStream::SampleReq req, DeliverDrop &drop,
                        tt::CallRefs &io_refs, tt::UnwindUndo &undo)
    {
        uint64_t pos = 0, rem = 0;
        int fd = -1;
        tt::ComBox<IMFByteStream_> bs_box;
        {
            tt::UnwindLock l(lock_);
            if (state_ == SHUTDOWN) { drop.token = req.token; return; }
            pos = wav_pos_;
            rem = pos < wav_data_size_ ? wav_data_size_ - pos : 0;
            if (rem < wav_block_align_) {
                deliver_eos_locked(s, req, drop);
                return;
            }
            tt::NoStop ns;
            fd = wav_fd_;
            if (fd < 0) bs_box = bytes_;
            io_active_++;
            undo.held(this);
        }
        IMFByteStream_ *bs_ptr = hold_comref(io_refs, std::move(bs_box));
        uint64_t target = wav_sr_ >= 10u ? (uint64_t)(wav_sr_ / 10u) : 1024ull;
        uint64_t chunk = target * wav_block_align_;
        if (chunk < 4096ull) chunk = ((4096ull + wav_block_align_ - 1ull) / wav_block_align_) * wav_block_align_;
        if (chunk > 65536ull) chunk = (65536ull / wav_block_align_) * wav_block_align_;
        if (chunk == 0) chunk = wav_block_align_;
        if (chunk > rem) chunk = (rem / wav_block_align_) * wav_block_align_;
        uint8_t *buf = chunk ? (uint8_t *)malloc((size_t)chunk) : nullptr;
        bool oom = (chunk != 0 && !buf);
        size_t got = 0;
        if (buf) {
            io_refs.hold(buf, free);
            if (fd >= 0) wav_pread_exact(fd, wav_data_off_ + pos, buf, (size_t)chunk, &got);
            else if (bs_ptr) wav_bs_read_at(bs_ptr, wav_data_off_ + pos, buf, (size_t)chunk, &got, &io_refs, &oom);
            got -= got % wav_block_align_;
        }
        undo.back();
        {
            tt::UnwindLock l(lock_);
            {
                tt::NoStop ns;
                if (io_active_ > 0) io_active_--;
                undo.held(nullptr);
            }
            if (state_ == SHUTDOWN) {
                if (buf) io_refs.undo(buf);
                drop.token = req.token;
                return;
            }
            if (oom) {
                if (buf) io_refs.undo(buf);
                drop.token = req.token;
                s->event(MEError_, E_OUTOFMEMORY);
                return;
            }
            if (got == 0) {
                if (buf) io_refs.undo(buf);
                deliver_eos_locked(s, req, drop);
                return;
            }
            wav_pos_ = pos + got;
        }
        uint64_t start_frames = pos / wav_block_align_;
        uint64_t got_frames = got / wav_block_align_;
        LONGLONG ts = (LONGLONG)((start_frames / wav_sr_) * 10000000ull + ((start_frames % wav_sr_) * 10000000ull) / wav_sr_);
        LONGLONG dur = (LONGLONG)((got_frames / wav_sr_) * 10000000ull + ((got_frames % wav_sr_) * 10000000ull) / wav_sr_);
        IMFSample_ *smp = nullptr;
        HRESULT hr = make_pcm_sample(buf, got, ts, dur, &smp);
        if (buf) io_refs.undo(buf);
        tt::UnwindLock l(lock_);
        if (state_ == SHUTDOWN) {
            drop.token = req.token;
            drop.smp = smp;
            return;
        }
        if (req.thin != s->active_thin && !req.thin) {
            s->active_thin = req.thin;
            PROPVARIANT tv = {};
            tv.vt = VT_INT;
            tv.lVal = 0;
            s->event((MediaEventType)215 /* MEStreamThinMode */, S_OK, &tv);
        }
        if (hr < 0) {
            drop.token = req.token;
            s->event(MEError_, hr);
            return;
        }
        smp->SetUINT32(MFSampleExtension_CleanPoint, 1);
        if (req.token) { smp->SetUnknown(MFSampleExtension_Token, req.token); drop.token = req.token; }
        s->event_unk(MEMediaSample, smp);
        drop.smp = smp;
    }
    /* answers `req` of `s` under io_lock_ (lock_ taken only around short state transitions);
       stashes tokens/samples without allocating under lock_ so worker releases them off-lock */
    void deliver_io(SourceStream *s, SourceStream::SampleReq req, DeliverDrop &drop,
                    tt::CallRefs &io_refs, tt::UnwindUndo &io_u)
    {
        if (wav_mode_) { deliver_wav_io(s, req, drop, io_refs, io_u); return; }
#ifdef TT_HAVE_FFMPEG
        AVPacket *p = nullptr;
        bool skipped = false;
        AVRational tb = { 1, 10000000 };
        bool has_tb = false;
        for (;;) {
            bool need_demux = false;
            {
                tt::UnwindLock l(lock_);
                if (state_ == SHUTDOWN) {
                    drop.token = req.token;
                    return;
                }
                if (!s->packets.empty()) {
                    p = s->pop_packet();
                    if (s->st) { tb = s->st->time_base; has_tb = true; }
                } else if (!demux_eof_) {
                    need_demux = true;
                }
            }
            if (need_demux) {
                demux_io();
                continue;
            }
            if (!p) break;
            bool is_video = false;
            {
                tt::UnwindLock l(lock_);
                is_video = (req.thin || s->active_thin) && s->st && s->st->codecpar && s->st->codecpar->codec_type == AVMEDIA_TYPE_VIDEO;
            }
            if (is_video && !(p->flags & AV_PKT_FLAG_KEY)) {
                skipped = true;
                av.av_packet_free(&p);
                p = nullptr;
                continue;
            }
            break;
        }
        if (!p || !has_tb) {
            if (p) av.av_packet_free(&p);
            tt::UnwindLock l(lock_);
            if (state_ == SHUTDOWN) {
                drop.token = req.token;
                return;
            }
            deliver_eos_locked(s, req, drop);
            return;
        }
        LONGLONG ts = tt_av_to_100ns(p->pts != AV_NOPTS_VALUE ? p->pts : p->dts, tb);
        bool key = p->flags & AV_PKT_FLAG_KEY;
        IMFSample_ *smp = nullptr;
        HRESULT hr;
        if (s->annexb.nal_len) {
            std::vector<uint8_t> nal;
            s->annexb.convert(p->data, p->size, &nal, key);
            hr = tt_av_sample(nal.data(), nal.size(), ts, tt_av_to_100ns(p->duration, tb), &smp);
        } else hr = tt_av_sample(p->data, (size_t)p->size, ts, tt_av_to_100ns(p->duration, tb), &smp);
        av.av_packet_free(&p);
        tt::UnwindLock l(lock_);
        if (state_ == SHUTDOWN) {
            drop.token = req.token;
            drop.smp = smp;
            return;
        }
        if (req.thin != s->active_thin && (!req.thin || skipped)) {
            s->active_thin = req.thin;
            PROPVARIANT tv = {};
            tv.vt = VT_INT;
            tv.lVal = s->active_thin ? 1 : 0;
            s->event((MediaEventType)215 /* MEStreamThinMode */, S_OK, &tv);
        }
        tt::IUnknown *token = req.token;
        if (hr < 0) {   /* no memory for the sample: the stream fails as Windows' sources do */
            drop.token = token;
            s->event(MEError_, hr);
            return;
        }
        if (key) smp->SetUINT32(MFSampleExtension_CleanPoint, 1);
        if (token) { smp->SetUnknown(MFSampleExtension_Token, token); drop.token = token; }
        s->event_unk(MEMediaSample, smp);
        drop.smp = smp;
#else
        tt::UnwindLock l(lock_);
        if (state_ == SHUTDOWN) { drop.token = req.token; return; }
        deliver_eos_locked(s, req, drop);
#endif
    }
    static void worker_leave(void *p)
    {
        if (!p) return;
        MediaSource *src = (MediaSource *)p;
        tt::PlainAnyLock l(src->lock_);
        src->worker_ = false;
    }
    static void worker_unref_end(void *p)
    {
        if (!p || !tt_unwind_ending) return;
        MediaSource *src = (MediaSource *)p;
        /* at_end: cannot run guest COM Release; drop worker's int_refs_ while caller still holds >= 1 */
        LONG cur = __atomic_load_n(&src->int_refs_, __ATOMIC_ACQUIRE);
        while (cur > 1) {
            if (__atomic_compare_exchange_n(&src->int_refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                break;
        }
    }
    static void worker_unref_seh(void *p)
    {
        if (!p) return;
        MediaSource *src = (MediaSource *)p;
        src->drain_pending_close();
        src->unref();
    }
    static void worker(void *p)
    {
        MediaSource *src = (MediaSource *)p;
        tt::UnwindUndo end_ref_undo((void *)src, worker_unref_end, /*at_end=*/true);
        tt::UnwindUndo ref_undo((void *)src, worker_unref_seh, /*at_end=*/false);
        tt::UnwindUndo w_undo((void *)src, worker_leave, /*at_end=*/true);
        if (!tt::try_alloc_probe(((sizeof(SourceStream::SampleReq) > 512u ? sizeof(SourceStream::SampleReq) : 512u) + 16u * sizeof(void *)))) {
            {
                tt::UnwindLock l(src->lock_);
                src->worker_ = false;
                w_undo.end();
            }
            ref_undo.end();
            end_ref_undo.end();
            src->unref();
            return;
        }
        DeliverDrop drop;
        for (;;) {
            drop.token = nullptr;
            drop.smp = nullptr;
            drop.reqs.clear();
            bool done = false;
            tt::CallRefs tok_guard;
            tt::UnwindUndo tok_u((void *)nullptr, [](void *o) { if (o && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(o)); });
            tt::UnwindUndo io_u((void *)nullptr, io_leave, /*at_end=*/true);
            {
                tt::UnwindLock iol(src->io_lock_);
                SourceStream *s = nullptr;
                SourceStream::SampleReq req = {};
                {
                    tt::UnwindLock l(src->lock_);
                    if (src->state_ == STARTED)
                        for (auto *x : src->streams_) if (x->active && !x->requests.empty()) { s = x; break; }
                    if (!s) { src->worker_ = false; w_undo.end(); done = true; }
                    else { req = s->requests.front(); s->requests.pop_front(); }
                }
                if (!done) {
                    if (req.token) tok_u.held(req.token);
                    src->deliver_io(s, req, drop, tok_guard, io_u);
                    tok_u.end();
                }
            }
            if (drop.token || drop.smp || !drop.reqs.empty()) {
                tt::CallRefs drefs;
                if (drop.token) drefs.hold(drop.token, [](void *o) { tt::com_release_safe(static_cast<tt::IUnknown *>(o)); });
                if (drop.smp) drefs.hold(drop.smp, [](void *o) { tt::com_release_safe(static_cast<tt::IUnknown *>(o)); });
                for (auto &r : drop.reqs)
                    if (r.token) drefs.hold(r.token, [](void *o) { tt::com_release_safe(static_cast<tt::IUnknown *>(o)); });
            }
            src->drain_pending_close();
            if (done) break;
        }
        ref_undo.end();
        end_ref_undo.end();
        src->unref();
    }
};

ULONG WINAPI TT_NOSP SourceStream::AddRef() { return owner->AddRef(); }
ULONG WINAPI TT_NOSP SourceStream::Release() { return owner->Release(); }
SourceStream::~SourceStream()
{
    clear_packets();
    pthread_mutex_destroy(&source_lock_);
}
MediaSource *SourceStream::acquire_source()
{
    tt::ScopedLock l(source_lock_);
    if (!source) return nullptr;
    source->grab_ref();
    return source;
}
MediaSource *SourceStream::detach_source()
{
    tt::SysvScopedLock l(source_lock_);
    MediaSource *src = source;
    source = nullptr;
    return src;
}
HRESULT WINAPI SourceStream::GetMediaSource(IMFMediaSource_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    MediaSource *src = acquire_source();
    if (!src) return MF_E_SHUTDOWN;
    return tt::com_publish_owned(out, static_cast<IMFMediaSource_ *>(src), src);
}
constexpr HRESULT MF_E_REVERSE_UNSUPPORTED_ = (HRESULT)0xC00D36D2;

class MediaSource::RateControl final : public tt::Com<RateControl, IMFRateControl_> {
    LONG own_refs_ = 1;
public:
    MediaSource *s;
    explicit RateControl(MediaSource *x) : s(x) { s->grab_ref(); }
    ~RateControl() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RateControl *>(p);
        if (!self || tt_unwind_ending) return;
        if (MediaSource *ms = self->s) {
            tt::UnwindUndo retry(self, destroy);
            self->s = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ms->Release();
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IMFRateControl) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IMFRateControl_ *>(this), static_cast<IMFRateControl_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI SetRate(BOOL thin, float rate) override
    {
        if (!(rate == rate)) return MF_E_UNSUPPORTED_RATE;
        if (rate < 0.0f) return MF_E_REVERSE_UNSUPPORTED_;
        if (rate > 16.0f) return MF_E_UNSUPPORTED_RATE;
        tt::UnwindLock l(s->lock_);
        if (s->state_ == MediaSource::SHUTDOWN) return MF_E_SHUTDOWN;
        s->thin_ = (thin != 0);
        s->rate_ = rate;
        PROPVARIANT pv = {};
        pv.vt = VT_R4;
        pv.fltVal = rate;
        s->event((MediaEventType)217 /* MESourceRateChanged */, S_OK, &pv);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetRate(BOOL *thin, float *rate) override
    {
        if (!rate || !tt_mem_writable(rate, sizeof(*rate))) return E_POINTER;
        if (thin && !tt_mem_writable(thin, sizeof(*thin))) return E_POINTER;
        bool t = false;
        float r = 0.0f;
        {
            SafeHostLock l(&s->lock_);
            if (s->state_ == MediaSource::SHUTDOWN) return MF_E_SHUTDOWN;
            t = s->thin_;
            r = s->rate_;
        }
        BOOL prev_thin = FALSE;
        bool have_prev = thin && tt_probe_peek_copy(&prev_thin, thin, sizeof(prev_thin));
        if (thin && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(thin), (uint32_t)(t ? TRUE : FALSE)))
            return E_POINTER;
        if (!tt_probe_poke_copy(rate, &r, sizeof(r))) {
            if (have_prev) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(thin), (uint32_t)prev_thin);
            return E_POINTER;
        }
        return S_OK;
    }
};

class MediaSource::RateSupport final : public tt::Com<RateSupport, IMFRateSupport_> {
    LONG own_refs_ = 1;
public:
    MediaSource *s;
    explicit RateSupport(MediaSource *x) : s(x) { s->grab_ref(); }
    ~RateSupport() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RateSupport *>(p);
        if (!self || tt_unwind_ending) return;
        if (MediaSource *ms = self->s) {
            tt::UnwindUndo retry(self, destroy);
            self->s = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ms->Release();
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IMFRateSupport) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IMFRateSupport_ *>(this), static_cast<IMFRateSupport_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI TT_NOSP GetSlowestRate(int dir, BOOL thin, float *rate) override
    {
        (void)thin;
        float z = 0.0f;
        if (!rate || !tt_probe_poke_copy(rate, &z, sizeof(z))) return E_POINTER;
        return dir ? MF_E_REVERSE_UNSUPPORTED_ : S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFastestRate(int dir, BOOL thin, float *rate) override
    {
        (void)thin;
        float v = dir ? 0.0f : 16.0f;
        if (!rate || !tt_probe_poke_copy(rate, &v, sizeof(v))) return E_POINTER;
        return dir ? MF_E_REVERSE_UNSUPPORTED_ : S_OK;
    }
    HRESULT WINAPI TT_NOSP IsRateSupported(BOOL thin, float rate, float *nearest) override
    {
        (void)thin;
        if (nearest) {
            float nv = rate < 0.0f ? 0.0f : (rate > 16.0f ? 16.0f : rate);
            if (!tt_probe_poke_copy(nearest, &nv, sizeof(nv))) return E_POINTER;
        }
        if (rate < 0.0f) return MF_E_REVERSE_UNSUPPORTED_;
        return rate > 16.0f ? MF_E_UNSUPPORTED_RATE : S_OK;
    }
};

class MediaSource::Services final : public tt::Com<Services, IMFGetService_> {
    LONG own_refs_ = 1;
public:
    MediaSource *s;
    explicit Services(MediaSource *x) : s(x) { s->grab_ref(); }
    ~Services() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Services *>(p);
        if (!self || tt_unwind_ending) return;
        if (MediaSource *ms = self->s) {
            tt::UnwindUndo retry(self, destroy);
            self->s = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ms->Release();
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IMFGetService) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IMFGetService_ *>(this), static_cast<IMFGetService_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID svc_g{}, iid_g{};
        if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
        {
            SafeHostLock l(&s->lock_);
            if (s->state_ == MediaSource::SHUTDOWN) return MF_E_SHUTDOWN;
        }
        if (svc_g == MF_RATE_CONTROL_SERVICE) {
            if (iid_g == IID_IMFRateControl) {
                RateControl *rc = new (std::nothrow) RateControl(s);
                return tt::com_publish_owned(out, static_cast<IMFRateControl_ *>(rc), rc);
            }
            if (iid_g == IID_IMFRateSupport) {
                RateSupport *rs = new (std::nothrow) RateSupport(s);
                return tt::com_publish_owned(out, static_cast<IMFRateSupport_ *>(rs), rs);
            }
            return E_NOINTERFACE;
        }
        return MF_E_UNSUPPORTED_SERVICE;
    }
};

[[gnu::noinline, gnu::cold]] static WINAPI HRESULT media_source_qi_slow_ms(MediaSource *self, const GUID *piid, void **out)
{
    if (*piid == IID_IMFGetService) {
        MediaSource::Services *sv = new (std::nothrow) MediaSource::Services(self);
        return tt::com_publish_owned(out, static_cast<IMFGetService_ *>(sv), sv);
    }
    tt_mf_ifaces::SourceExtState *ext = nullptr;
    {
        SafeHostLock l(&self->lock_);
        if (!self->ext_) self->ext_ = tt_mf_ifaces::new_source_ext_state(self, self);
        ext = self->ext_;
    }
    return tt_mf_ifaces::qi_source_ext(ext, *piid, out);
}

HRESULT WINAPI TT_NOSP MediaSource::QueryInterface(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
    if (g == IID_IUnknown || g == IID_IMFMediaEventGenerator || g == IID_IMFMediaSource ||
        g == tt_mf_ifaces::IID_IMFMediaSourceEx || g == IID_TtMediaSource) {
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IMFMediaSource_ *>(this), static_cast<IMFMediaSource_ *>(this));
    }
    if (g == IID_IMFGetService || g == tt_mf_ifaces::IID_IMFMediaSourceTopologyProvider ||
        g == tt_mf_ifaces::IID_IMFMetadataProvider)
        return media_source_qi_slow_ms(this, &g, out);
    return E_NOINTERFACE;
}

HRESULT WINAPI SourceStream::RequestSample(tt::IUnknown *token)
{
    MediaSource *src = nullptr;
    {
        tt::SysvScopedLock l(source_lock_);
        if (source) { source->grab_ref(); src = source; }
    }
    if (!src) return MF_E_SHUTDOWN;
    tt::CallRefs refs;
    refs.hold(src);
    if (token) {
        if (!tt_probe_com_iface(token, 3, true)) return E_INVALIDARG;
        { tt::AppCall app; token->AddRef(); }
        refs.hold(token, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    }
    HRESULT hr = S_OK;
    bool do_kick = false;
    {
        SafeHostLock l(&src->lock_);
        if (src->state_ == MediaSource::SHUTDOWN) hr = MF_E_SHUTDOWN;
        else if (!active || src->state_ == MediaSource::STOPPED) hr = MF_E_MEDIA_SOURCE_WRONGSTATE;
        else if (eos) hr = MF_E_END_OF_STREAM;
        else if (!tt::try_deque_push_ok(requests)) hr = E_OUTOFMEMORY;
        else {
            requests.push_back({ token, src->thin_ });
            if (token) refs.give(token);
            do_kick = src->claim_worker_locked();
        }
    }
    if (do_kick) tt_mf_queue_work(MediaSource::worker, src);
    return hr;
}
}   /* namespace */

static HRESULT create_source(const char *url, IMFByteStream_ *bs, IMFMediaSource_ **out)
{
    MediaSource *src = new (std::nothrow) MediaSource;
    if (!src) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(src, [](void *p) { auto *s = static_cast<MediaSource *>(p); s->Shutdown(); s->Release(); });
    HRESULT hr = src->open(url, bs);
    if (hr < 0) return hr;
    for (auto *s : src->streams_) s->source = src;
    refs.give(src);
    *out = src;
    return S_OK;
}
bool tt_mf_source_origin(tt::IUnknown *source, char **url, IMFByteStream_ **bs)
{
    *url = nullptr; *bs = nullptr;
    if (!source || !tt_probe_com_iface(source, 3, true)) return false;
    IOrigin *o = nullptr;
    tt::StackGuid sg_ms(IID_TtMediaSource);
    if (!sg_ms) return false;
    HRESULT qhr;
    { tt::AppCall app; qhr = source->QueryInterface(sg_ms, (void **)&o); }
    if (qhr < 0 || !o) return false;
    tt::CallRefs refs;
    refs.hold(o);
    MediaSource *src = o->self;
    tt::ComBox<IMFByteStream_> snap_bs;
    std::string snap_url;
    bool ok = false;
    {
        SafeHostLock l(&src->lock_);
        if (src->state_ != MediaSource::SHUTDOWN) {
            ok = true;
            if (src->bytes_) snap_bs = src->bytes_;
            else snap_url = src->url_;
        }
    }
    if (ok) {
        IMFByteStream_ *bsp = hold_comref(refs, std::move(snap_bs));
        if (bsp) {
            if (tt::com_addref_safe(bsp)) *bs = bsp;
        } else {
            *url = strdup(snap_url.c_str());
        }
    }
    return ok;
}

/* ================================================================== the source resolver */

namespace {
constexpr DWORD RES_DISABLE_LOCAL_PLUGINS = 0x40;

struct LocalSchemeHandler {
    std::vector<WCHAR> scheme;   /* normalized without trailing ':' */
    tt::ComBox<IMFActivate_> activate;
};
struct LocalByteStreamHandler {
    std::vector<WCHAR> ext;      /* e.g. ".foo" (may be empty) */
    std::vector<WCHAR> mime;     /* e.g. "video/x-foo" (may be empty) */
    tt::ComBox<IMFActivate_> activate;
};
pthread_mutex_t local_handlers_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<LocalSchemeHandler> local_scheme_handlers;
std::vector<LocalByteStreamHandler> local_bytestream_handlers;

WCHAR w_lower(WCHAR c) { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; }
bool wstr_ieq(const WCHAR *a, size_t alen, const WCHAR *b, size_t blen)
{
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; i++) if (w_lower(a[i]) != w_lower(b[i])) return false;
    return true;
}
bool copy_wvec(const WCHAR *s, bool strip_trailing_colon, bool allow_null, std::vector<WCHAR> &out, bool *oom)
{
    out.clear();
    if (oom) *oom = false;
    std::u16string ws;
    if (!tt_peek_guest_wstr(s, ws, allow_null, oom)) return false;
    if (strip_trailing_colon && !ws.empty() && ws.back() == u':') ws.pop_back();
    if (!ws.empty()) {
        if (!tt::try_vec_grow(out, ws.size())) { if (oom) *oom = true; return false; }
        out.assign(ws.begin(), ws.end());
    }
    return true;
}

class SyncResolveCallback final : public tt::Com<SyncResolveCallback, IMFAsyncCallback_> {
    LONG own_refs_ = 1;
    pthread_mutex_t m_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c_ = PTHREAD_COND_INITIALIZER;
    IMFAsyncResult_ *res_ = nullptr;
    bool done_ = false;
public:
    ~SyncResolveCallback()
    {
        pthread_cond_destroy(&c_);
        pthread_mutex_destroy(&m_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SyncResolveCallback *>(p);
        if (!self || tt_unwind_ending) return;
        IMFAsyncResult_ *r = self->res_;
        self->res_ = nullptr;
        delete self;
        if (r) tt::com_release_safe(r);
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAsyncCallback }); }
    HRESULT WINAPI GetParameters(DWORD *flags, DWORD *queue) override { (void)flags; (void)queue; return E_NOTIMPL; }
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
        IMFAsyncResult_ *prev = nullptr;
        {
            tt::SysvScopedLock l(m_);
            prev = res_;
            res_ = r;
            if (r) refs.give(r);
            done_ = true;
            pthread_cond_broadcast(&c_);
        }
        tt::com_release_safe(prev);
        return S_OK;
    }
    IMFAsyncResult_ *wait()
    {
        tt::SysvScopedLock l(m_);
        while (!done_ && !tt_process_only_exiter()) tt_cond_wait_look(&c_, &m_);   /* Win11 sweep170: sent=0 */
        IMFAsyncResult_ *r = res_;
        res_ = nullptr;
        return r;
    }
};

/* Extract URL scheme (without trailing ':'); returns false for Windows drive paths like "C:\foo". */
bool extract_url_scheme(const WCHAR *url, const WCHAR **start, size_t *len)
{
    if (!url || !*url) return false;
    if (((url[0] >= 'A' && url[0] <= 'Z') || (url[0] >= 'a' && url[0] <= 'z')) && url[1] == ':') return false;
    const WCHAR *p = url;
    while (*p && *p != ':' && *p != '/' && *p != '\\') p++;
    if (*p != ':' || p == url) return false;
    *start = url;
    *len = (size_t)(p - url);
    return true;
}

bool extract_url_ext(const WCHAR *url, const WCHAR **ext, size_t *len)
{
    if (!url || !*url) return false;
    const WCHAR *end = url;
    while (*end && *end != '?' && *end != '#') end++;
    const WCHAR *dot = nullptr;
    for (const WCHAR *p = end; p > url; p--) {
        WCHAR c = p[-1];
        if (c == '/' || c == '\\' || c == ':') break;
        if (c == '.') { dot = p - 1; break; }
    }
    if (!dot || dot + 1 >= end) return false;
    *ext = dot;
    *len = (size_t)(end - dot);
    return true;
}

bool has_local_bsh_for_url(const WCHAR *url)
{
    const WCHAR *ext = nullptr;
    size_t elen = 0;
    if (!extract_url_ext(url, &ext, &elen)) return false;
    tt::SysvScopedLock l(local_handlers_lock);
    for (const auto &h : local_bytestream_handlers) {
        if (h.ext.empty()) continue;
        if (wstr_ieq(h.ext.data(), h.ext.size(), ext, elen)) return true;
        if (elen > 1 && h.ext[0] != '.' && wstr_ieq(h.ext.data(), h.ext.size(), ext + 1, elen - 1)) return true;
    }
    return false;
}

HRESULT try_local_bytestream_handlers(IMFByteStream_ *bs, const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out)
{
    if (flags & RES_DISABLE_LOCAL_PLUGINS) return MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    const WCHAR *ext = nullptr;
    size_t elen = 0;
    extract_url_ext(url, &ext, &elen);

    tt::CallRefs refs;
    tt::BoxVec<WCHAR> mime_box;
    if (!mime_box.v) return E_OUTOFMEMORY;
    std::vector<WCHAR> &mime = *mime_box.v;
    auto rel_com = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    IMFAttributes_ *attrs = nullptr;
    tt::StackGuid sg_attrs(IID_IMFAttributes);
    if (!sg_attrs) return E_OUTOFMEMORY;
    HRESULT ahr;
    { tt::AppCall app; ahr = bs->QueryInterface(sg_attrs, (void **)&attrs); }
    if (ahr >= 0 && attrs) {
        refs.hold(attrs, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
        if (tt_probe_com_iface(attrs, 13, true)) {
            UINT mlen = 0;
            tt::StackGuid sg_ct(MF_BYTESTREAM_CONTENT_TYPE);
            if (!sg_ct) return E_OUTOFMEMORY;
            HRESULT slhr;
            { tt::AppCall app; slhr = attrs->GetStringLength(sg_ct, &mlen); }
            size_t need = 0, bytes = 0;
            if (slhr >= 0 && mlen > 0 && tt::checked_add((size_t)mlen, (size_t)1, &need) &&
                need <= UINT32_MAX && tt::checked_mul(need, sizeof(WCHAR), &bytes)) {
                WCHAR *gbuf = (WCHAR *)tt_heap_alloc(bytes, true);
                if (gbuf) {
                    tt::UnwindUndo gbuf_undo(gbuf, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
                    UINT got = 0;
                    HRESULT gshr;
                    { tt::AppCall app; gshr = attrs->GetString(sg_ct, gbuf, (UINT)need, &got); }
                    if (gshr >= 0) {
                        gbuf[mlen] = 0;
                        if (got > mlen) got = mlen;
                        size_t actual = 0;
                        while (actual < got && gbuf[actual]) actual++;
                        if (actual && tt::try_vec_grow(mime, actual))
                            mime.assign(gbuf, gbuf + actual);
                    }
                    gbuf_undo.end();
                    tt_heap_free(gbuf);
                }
            }
        }
        refs.undo(attrs);
    }

    std::vector<tt::ComBox<IMFActivate_>> matches;
    {
        tt::SysvScopedLock l(local_handlers_lock);
        for (size_t i = local_bytestream_handlers.size(); i-- > 0;) {
            const auto &h = local_bytestream_handlers[i];
            bool ok = false;
            if (!mime.empty() && !h.mime.empty() && wstr_ieq(h.mime.data(), h.mime.size(), mime.data(), mime.size())) ok = true;
            if (!ok && ext && !h.ext.empty()) {
                if (wstr_ieq(h.ext.data(), h.ext.size(), ext, elen)) ok = true;
                else if (elen > 1 && h.ext[0] != '.' && wstr_ieq(h.ext.data(), h.ext.size(), ext + 1, elen - 1)) ok = true;
            }
            if (ok) {
                if (!tt::try_vec_grow(matches, matches.size() + 1u)) return E_OUTOFMEMORY;
                matches.push_back(h.activate);
            }
        }
    }
    auto *acts_p = hold_comrefs(refs, matches);
    const WCHAR *gurl = nullptr;
    if (acts_p && !acts_p->empty() && url) {
        size_t n = 0;
        if (!tt::checked_mul(tt_wcslen(url) + 1u, sizeof(WCHAR), &n)) return E_OUTOFMEMORY;
        WCHAR *g = static_cast<WCHAR *>(tt_heap_alloc(n, false));
        if (!g) return E_OUTOFMEMORY;
        memcpy(g, url, n);
        refs.hold(g, [](void *p) { tt_heap_free(p); });
        gurl = g;
    }

    QWORD start_pos = 0;
    bool have_pos = false;
    { tt::AppCall app; have_pos = bs->GetCurrentPosition(&start_pos) >= 0; }
    bool tried = false;
    HRESULT hr = MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
    if (acts_p) for (IMFActivate_ *act : *acts_p) {
        if (hr < 0) {
            if (tried && have_pos) { tt::AppCall app; bs->SetCurrentPosition(start_pos); }
            IMFByteStreamHandler_ *h = nullptr;
            tt::StackGuid sg_bsh(IID_IMFByteStreamHandler);
            if (!sg_bsh) return E_OUTOFMEMORY;
            HRESULT act_hr;
            { tt::AppCall app; act_hr = act->ActivateObject(sg_bsh, (void **)&h); }
            if (act_hr >= 0 && h) {
                refs.hold(h, rel_com);
                DWORD got_type = OBJ_INVALID;
                tt::IUnknown *got_obj = nullptr;
                if (tt_probe_com_iface(h, 7, true)) {
                    tried = true;
                    SyncResolveCallback *cb = new (std::nothrow) SyncResolveCallback;
                    if (!cb) return E_OUTOFMEMORY;
                    refs.hold(cb);
                    tt::IUnknown *cancel = nullptr;
                    HRESULT bhr;
                    { tt::AppCall app; bhr = h->BeginCreateObject(bs, gurl, flags, props, &cancel, cb, nullptr); }
                    if (cancel) refs.hold(cancel, rel_com);
                    if (bhr >= 0) {
                        IMFAsyncResult_ *res = cb->wait();
                        if (res) {
                            refs.hold(res, rel_com);
                            DWORD otype = OBJ_INVALID;
                            tt::IUnknown *obj = nullptr;
                            { tt::AppCall app; hr = h->EndCreateObject(res, &otype, &obj); }
                            if (hr >= 0) {
                                if (obj) refs.hold(obj, rel_com);
                                got_type = otype;
                                got_obj = obj;
                            }
                            refs.undo(res);
                        }
                    }
                    if (cancel) refs.undo(cancel);
                    refs.undo(cb);
                }
                refs.undo(h);
                if (hr >= 0) {
                    if (got_obj) refs.give(got_obj);
                    *type = got_type;
                    *out = got_obj;
                }
            }
        }
    }
    return hr;
}

HRESULT resolve_bytestream(IMFByteStream_ *bs, const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out);

HRESULT try_local_scheme_handlers(const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out)
{
    if (flags & RES_DISABLE_LOCAL_PLUGINS) return MF_E_UNSUPPORTED_SCHEME;
    const WCHAR *scheme = nullptr;
    size_t slen = 0;
    if (!extract_url_scheme(url, &scheme, &slen)) return MF_E_UNSUPPORTED_SCHEME;

    tt::CallRefs refs;
    std::vector<tt::ComBox<IMFActivate_>> matches;
    {
        tt::SysvScopedLock l(local_handlers_lock);
        for (size_t i = local_scheme_handlers.size(); i-- > 0;) {
            const auto &h = local_scheme_handlers[i];
            if (wstr_ieq(h.scheme.data(), h.scheme.size(), scheme, slen)) {
                if (!tt::try_vec_grow(matches, matches.size() + 1u)) return E_OUTOFMEMORY;
                matches.push_back(h.activate);
            }
        }
    }
    auto *acts_p = hold_comrefs(refs, matches);
    const WCHAR *gurl = nullptr;
    if (acts_p && !acts_p->empty() && url) {
        size_t n = 0;
        if (!tt::checked_mul(tt_wcslen(url) + 1u, sizeof(WCHAR), &n)) return E_OUTOFMEMORY;
        WCHAR *g = static_cast<WCHAR *>(tt_heap_alloc(n, false));
        if (!g) return E_OUTOFMEMORY;
        memcpy(g, url, n);
        refs.hold(g, [](void *p) { tt_heap_free(p); });
        gurl = g;
    }

    auto rel_com = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    HRESULT hr = MF_E_UNSUPPORTED_SCHEME;
    if (acts_p) for (IMFActivate_ *act : *acts_p) {
        if (hr < 0) {
            IMFSchemeHandler_ *sh = nullptr;
            tt::StackGuid sg_sh(IID_IMFSchemeHandler);
            if (!sg_sh) return E_OUTOFMEMORY;
            HRESULT act_hr;
            { tt::AppCall app; act_hr = act->ActivateObject(sg_sh, (void **)&sh); }
            if (act_hr >= 0 && sh) {
                refs.hold(sh, rel_com);
                DWORD got_type = OBJ_INVALID;
                tt::IUnknown *got_obj = nullptr;
                bool pass_out = false;
                if (tt_probe_com_iface(sh, 6, true)) {
                    SyncResolveCallback *cb = new (std::nothrow) SyncResolveCallback;
                    if (!cb) return E_OUTOFMEMORY;
                    refs.hold(cb);
                    tt::IUnknown *cancel = nullptr;
                    HRESULT bhr;
                    { tt::AppCall app; bhr = sh->BeginCreateObject(gurl, flags, props, &cancel, cb, nullptr); }
                    if (cancel) refs.hold(cancel, rel_com);
                    if (bhr >= 0) {
                        IMFAsyncResult_ *res = cb->wait();
                        if (res) {
                            refs.hold(res, rel_com);
                            DWORD otype = OBJ_INVALID;
                            tt::IUnknown *obj = nullptr;
                            { tt::AppCall app; hr = sh->EndCreateObject(res, &otype, &obj); }
                            if (hr >= 0 && obj) refs.hold(obj, rel_com);
                            refs.undo(res);
                            if (hr >= 0) {
                                if ((flags & RES_MEDIASOURCE) && otype == OBJ_BYTESTREAM && tt_probe_com_iface(obj, 3, true)) {
                                    IMFByteStream_ *bs = nullptr;
                                    tt::StackGuid sg_bs(IID_IMFByteStream);
                                    if (!sg_bs) return E_OUTOFMEMORY;
                                    HRESULT qhr;
                                    { tt::AppCall app; qhr = obj->QueryInterface(sg_bs, (void **)&bs); }
                                    if (qhr >= 0 && bs) {
                                        refs.hold(bs, rel_com);
                                        if (tt_probe_com_iface(bs, 18, true))
                                            hr = resolve_bytestream(bs, url, flags, props, type, out);
                                        else
                                            hr = MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
                                        refs.undo(bs);
                                    } else {
                                        hr = MF_E_UNSUPPORTED_BYTESTREAM_TYPE;
                                    }
                                    if (obj) refs.undo(obj);
                                } else {
                                    got_type = otype;
                                    got_obj = obj;
                                    pass_out = true;
                                }
                            }
                        }
                    }
                    if (cancel) refs.undo(cancel);
                    refs.undo(cb);
                }
                refs.undo(sh);
                if (pass_out) {
                    if (got_obj) refs.give(got_obj);
                    *type = got_type;
                    *out = got_obj;
                }
            }
        }
    }
    return hr;
}

struct IResolverResult : tt::IUnknown { DWORD type; tt::IUnknown *object; bool cancelled; };
class ResolverResult final : public tt::Com<ResolverResult, IResolverResult> {
    LONG live_refs_ = 1;
    pthread_mutex_t cancel_lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt_http_req *active_http_ = nullptr;
public:
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ResolverResult *>(p);
        if (!self || tt_unwind_ending) return;
        if (tt::IUnknown *obj = self->object) {
            tt::UnwindUndo retry(self, destroy);
            self->object = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(obj);
            retry.end();
        }
        delete self;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&live_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&live_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static ResolverResult *try_acquire(tt::IUnknown *unk)
    {
        if (!unk) return nullptr;
        tt::SysvScopedRdLock l(g_mfsrc_live_lock);
        if (g_live_resolver_results.find(static_cast<void *>(unk)) == g_live_resolver_results.end()) return nullptr;
        auto *rr = static_cast<ResolverResult *>(static_cast<IResolverResult *>(unk));
        return rr->try_addref() ? rr : nullptr;
    }
    bool is_cancelled()
    {
        tt::SysvScopedLock l(cancel_lock_);
        return cancelled;
    }
    bool attach_http(tt_http_req *r)
    {
        tt::SysvScopedLock l(cancel_lock_);
        if (cancelled) return false;
        active_http_ = r;
        return true;
    }
    void detach_http(tt_http_req *r)
    {
        tt::SysvScopedLock l(cancel_lock_);
        if (active_http_ == r) active_http_ = nullptr;
    }
    void cancel()
    {
        tt::SysvScopedLock l(cancel_lock_);
        cancelled = true;
        if (active_http_) tt_http_cancel(active_http_);
    }
private:
    ResolverResult()
    {
        type = OBJ_INVALID; object = nullptr; cancelled = false;
    }
public:
    static ResolverResult *create()
    {
        ResolverResult *rr = new (std::nothrow) ResolverResult();
        if (!rr) return nullptr;
        bool ok = false;
        {
            tt::SysvScopedWrLock l(g_mfsrc_live_lock);
            if (tt::try_hash_insert_probe(g_live_resolver_results)) {
                g_live_resolver_results.insert(static_cast<void *>(static_cast<IResolverResult *>(rr)));
                ok = true;
            }
        }
        if (!ok) { delete rr; return nullptr; }
        return rr;
    }
    ~ResolverResult()
    {
        {
            tt::SysvScopedWrLock l(g_mfsrc_live_lock);
            g_live_resolver_results.erase(static_cast<void *>(static_cast<IResolverResult *>(this)));
        }
        pthread_mutex_destroy(&cancel_lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_TtResolverResult }); }
};

static bool parse_rfc1123_http_date_ft100(const char *s, size_t n, uint64_t *ft_out)
{
    /* Locale-independent RFC 1123 parser: "Tue, 15 Nov 1994 12:45:26 GMT" */
    const char *comma = (const char *)memchr(s, ',', n);
    if (!comma) return false;
    const char *p = comma + 1;
    const char *end = s + n;
    while (p < end && *p == ' ') p++;
    auto read_uint = [&](int digits_min, int digits_max, int *out) -> bool {
        int v = 0, d = 0;
        while (p < end && *p >= '0' && *p <= '9' && d < digits_max) { v = v * 10 + (*p++ - '0'); d++; }
        if (d < digits_min) return false;
        *out = v;
        return true;
    };
    int day = 0, year = 0, hour = 0, min = 0, sec = 0;
    if (!read_uint(1, 2, &day) || day < 1 || day > 31) return false;
    if (p >= end || *p != ' ') return false;
    while (p < end && *p == ' ') p++;
    if (end - p < 3) return false;
    static const char *const kMon[12] = { "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec" };
    int mon = -1;
    for (int i = 0; i < 12; i++) if (!strncasecmp(p, kMon[i], 3)) { mon = i; break; }
    if (mon < 0) return false;
    p += 3;
    if (p >= end || *p != ' ') return false;
    while (p < end && *p == ' ') p++;
    if (!read_uint(4, 4, &year) || year < 1970) return false;
    if (p >= end || *p != ' ') return false;
    while (p < end && *p == ' ') p++;
    if (!read_uint(2, 2, &hour) || hour > 23 || p >= end || *p++ != ':') return false;
    if (!read_uint(2, 2, &min) || min > 59 || p >= end || *p++ != ':') return false;
    if (!read_uint(2, 2, &sec) || sec > 60) return false;
    /* bug: timegm() has no time after January 2038 on i386 */
    *ft_out = tt_unix_sec_to_ft100(tt_days_from_civil(year, mon + 1, day) * 86400 + hour * 3600 + min * 60 + sec);
    return true;
}

static HRESULT resolve_http_bytestream(const char *u, ResolverResult *cancel_res, IMFByteStream_ **out)
{
    *out = nullptr;
    bool is_https = (strncasecmp(u, "https://", 8) == 0);
    bool is_http = !is_https && (strncasecmp(u, "http://", 7) == 0);
    if (!is_http && !is_https) return MF_E_UNSUPPORTED_SCHEME;

    /* Parse http(s)://host[:port][/path][?query][#fragment], rejecting header-injection chars */
    const char *hp = u + (is_https ? 8 : 7);
    for (const char *q = hp; *q; q++) {
        unsigned char ch = (unsigned char)*q;
        if (ch <= 0x20 || ch == 0x7f) return NS_E_SERVER_NOT_FOUND_;
    }
    const char *frag = strchr(hp, '#');
    size_t url_len = frag ? (size_t)(frag - hp) : strlen(hp);
    size_t split = url_len;
    for (size_t i = 0; i < url_len; i++) {
        if (hp[i] == '/' || hp[i] == '?') { split = i; break; }
    }
    std::string hostport(hp, split);
    std::string path;
    if (split < url_len) {
        path = (hp[split] == '?') ? (std::string("/") + std::string(hp + split, url_len - split))
                                  : std::string(hp + split, url_len - split);
    } else {
        path = "/";
    }
    std::string host = hostport;
    std::string port = is_https ? "443" : "80";
    bool explicit_port = false;
    bool is_ipv6 = false;
    if (!hostport.empty() && hostport[0] == '[') {
        size_t rb = hostport.find(']');
        if (rb == std::string::npos || rb == 1) return NS_E_SERVER_NOT_FOUND_;
        host = hostport.substr(1, rb - 1);
        is_ipv6 = true;
        if (rb + 1 < hostport.size()) {
            if (hostport[rb + 1] != ':') return NS_E_SERVER_NOT_FOUND_;
            port = hostport.substr(rb + 2);
            explicit_port = true;
        }
    } else {
        size_t colon = hostport.rfind(':');
        if (colon != std::string::npos) {
            host = hostport.substr(0, colon);
            port = hostport.substr(colon + 1);
            explicit_port = true;
        }
    }
    if (host.empty() || port.empty() || port.size() > 5) return NS_E_SERVER_NOT_FOUND_;
    unsigned port_num = 0;
    for (char c : port) {
        if (c < '0' || c > '9') return NS_E_SERVER_NOT_FOUND_;
        port_num = port_num * 10u + (unsigned)(c - '0');
    }
    if (port_num == 0 || port_num > 65535u) return NS_E_SERVER_NOT_FOUND_;

    if (!tt_http_available()) return NS_E_SERVER_NOT_FOUND_;

    std::string host_hdr = is_ipv6 ? ("[" + host + "]") : host;
    if (explicit_port) host_hdr += ":" + port;
    std::string clean_url = std::string(is_https ? "https://" : "http://") + host_hdr + path;

    tt_http_req *r = new (std::nothrow) tt_http_req();
    if (!r) return E_OUTOFMEMORY;
    r->url = clean_url;
    r->follow = true;
    r->https_to_http = true;
    r->verify = true;
    r->cookies = false;
    r->connect_ms = 5000;
    r->recv_ms = 5000;
    r->data_recv_ms = 5000;

    if (cancel_res && cancel_res->is_cancelled()) {
        delete r;
        return MF_E_OPERATION_CANCELLED;
    }

    auto cleanup_req = [&]() {
        tt_http_stop(r);
        if (cancel_res) cancel_res->detach_http(r);
        delete r;
    };

    if (!tt_http_start(r)) {
        delete r;
        return NS_E_SERVER_NOT_FOUND_;
    }
    if (cancel_res && !cancel_res->attach_http(r)) {
        tt_http_stop(r);
        delete r;
        return MF_E_OPERATION_CANCELLED;
    }
    if (!tt_http_wait_headers(r)) {
        tt_http_err e = tt_http_get_err(r);
        cleanup_req();
        return e == TT_HTTP_CANCELLED ? MF_E_OPERATION_CANCELLED : NS_E_SERVER_NOT_FOUND_;
    }

    long status_code = tt_http_status(r);
    if (status_code == 404) {
        cleanup_req();
        return NS_E_FILE_NOT_FOUND_;
    }
    if (status_code < 200 || status_code >= 300) {
        cleanup_req();
        return E_FAIL;
    }

    int mfd = memfd_create("tt_mf_http", MFD_CLOEXEC);
    if (mfd < 0) {
        cleanup_req();
        return E_OUTOFMEMORY;
    }

    constexpr size_t kChunk = 16384;
    char *buf = (char *)malloc(kChunk);
    if (!buf) {
        close(mfd);
        cleanup_req();
        return E_OUTOFMEMORY;
    }

    uint64_t body_len = 0;
    HRESULT http_err = S_OK;
    for (;;) {
        long got = tt_http_read(r, buf, kChunk, false);
        if (got > 0) {
            if (!tt_write_all_fd(mfd, buf, (size_t)got)) { http_err = E_FAIL; break; }
            body_len += (uint64_t)got;
        } else if (got == 0) {
            break;
        } else {
            tt_http_err e = tt_http_get_err(r);
            http_err = (e == TT_HTTP_CANCELLED) ? MF_E_OPERATION_CANCELLED : NS_E_SERVER_NOT_FOUND_;
            break;
        }
    }
    free(buf);

    uint64_t expected_len = tt_http_content_length(r);
    std::string eff_url = tt_http_effective_url(r);
    if (eff_url.empty()) eff_url = clean_url;
    std::string ct, lm;
    DWORD qidx = 0;
    if (tt_http_query(r, 1 /* HTTP_QUERY_CONTENT_TYPE */, "", &qidx, ct) != 0) ct.clear();
    qidx = 0;
    if (tt_http_query(r, 11 /* HTTP_QUERY_LAST_MODIFIED */, "", &qidx, lm) != 0) lm.clear();

    cleanup_req();

    if (http_err < 0) { close(mfd); return http_err; }
    if (expected_len != ~0ull && body_len < expected_len) { close(mfd); return NS_E_SERVER_NOT_FOUND_; }

    lseek(mfd, 0, SEEK_SET);
    FileStream *fs = new (std::nothrow) FileStream(mfd, 1 /* READ */);
    if (!fs) { close(mfd); return E_OUTOFMEMORY; }

    IMFAttributes_ *attrs = nullptr;
    if (fs->QueryInterface(IID_IMFAttributes, (void **)&attrs) >= 0 && attrs) {
        std::vector<WCHAR> wurl(eff_url.size() + 1);
        for (size_t i = 0; i < eff_url.size(); i++) wurl[i] = (WCHAR)(unsigned char)eff_url[i];
        wurl[eff_url.size()] = 0;
        attrs->SetString(MF_BYTESTREAM_EFFECTIVE_URL_, wurl.data());
        if (!ct.empty()) {
            std::vector<WCHAR> wct(ct.size() + 1);
            for (size_t i = 0; i < ct.size(); i++) wct[i] = (WCHAR)(unsigned char)ct[i];
            wct[ct.size()] = 0;
            attrs->SetString(MF_BYTESTREAM_CONTENT_TYPE, wct.data());
        }
        if (!lm.empty()) {
            uint64_t ft = 0;
            if (parse_rfc1123_http_date_ft100(lm.data(), lm.size(), &ft))
                attrs->SetBlob(MF_BYTESTREAM_LAST_MODIFIED_TIME_, (const BYTE *)&ft, sizeof ft);
        }
        attrs->Release();
    }
    *out = fs;
    return S_OK;
}

HRESULT resolve_url(const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out, ResolverResult *cancel_res = nullptr)
{
    if ((flags & RES_MEDIASOURCE) && (flags & RES_BYTESTREAM)) return MF_E_SOURCERESOLVER_MUTUALLY_EXCLUSIVE_FLAGS;
    if (!(flags & (RES_MEDIASOURCE | RES_BYTESTREAM))) return E_INVALIDARG;
    HRESULT lhr = try_local_scheme_handlers(url, flags, props, type, out);
    if (lhr >= 0) return lhr;
    char *u = tt_mf_unix_url(url);
    if (!u) return E_OUTOFMEMORY;
    const char *scheme_end = strstr(u, "://");
    bool network = scheme_end && strncasecmp(u, "file://", 7) != 0;
    if (network) {
        static const char *const schemes[] = { "http", "https", "rtsp", "rtmp", "mms", nullptr };
        bool ok = false;
        for (int i = 0; schemes[i]; i++) if ((size_t)(scheme_end - u) == strlen(schemes[i]) && !strncasecmp(u, schemes[i], strlen(schemes[i]))) ok = true;
        if (!ok) { free(u); return MF_E_UNSUPPORTED_SCHEME; }
        if (flags & RES_BYTESTREAM) {
            IMFByteStream_ *bs = nullptr;
            HRESULT hr = resolve_http_bytestream(u, cancel_res, &bs);
            free(u);
            if (hr < 0) return hr;
            *type = OBJ_BYTESTREAM;
            *out = bs;
            return S_OK;
        }
    }
    HRESULT hr;
    if (flags & RES_BYTESTREAM) {
        IMFByteStream_ *bs = nullptr;
        /* also beside someone who writes (win26100 sweep176 q1440.mf.CreateObjectFromURL.BYTESTREAM.*) */
        hr = create_file_url((flags & 0x20000 /* MF_RESOLUTION_WRITE */) ? 3 : 1, 0, 2 /* MF_FILEFLAGS_ALLOW_WRITE_SHARING */, url, &bs);
        if (hr >= 0) { *type = OBJ_BYTESTREAM; *out = bs; }
    } else {
        if (!network) {
            IMFByteStream_ *bs = nullptr;
            hr = tt_mf_open_media_url(url, &bs);
            if (hr >= 0 && bs) {
                bool handled = false;
                if (!(flags & RES_DISABLE_LOCAL_PLUGINS) && has_local_bsh_for_url(url)) {
                    HRESULT lhr = try_local_bytestream_handlers(bs, url, flags, props, type, out);
                    if (lhr >= 0) { hr = lhr; handled = true; }
                }
                if (!handled) {
                    IMFMediaSource_ *src = nullptr;
                    hr = create_source(nullptr, bs, &src);
                    if (hr >= 0) { *type = OBJ_MEDIASOURCE; *out = src; }
                }
                bs->Release();
            }
        } else if (strncasecmp(u, "https://", 8) == 0) {
            IMFByteStream_ *bs = nullptr;
            hr = resolve_http_bytestream(u, cancel_res, &bs);
            if (hr >= 0 && bs) {
                bool handled = false;
                if (!(flags & RES_DISABLE_LOCAL_PLUGINS) && has_local_bsh_for_url(url)) {
                    HRESULT bhr = try_local_bytestream_handlers(bs, url, flags, props, type, out);
                    if (bhr >= 0) { hr = bhr; handled = true; }
                }
                if (!handled) {
                    IMFMediaSource_ *src = nullptr;
                    hr = create_source(nullptr, bs, &src);
                    if (hr >= 0) { *type = OBJ_MEDIASOURCE; *out = src; }
                }
                bs->Release();
            }
        } else {
            IMFMediaSource_ *src = nullptr;
            hr = create_source(u, nullptr, &src);
            if (hr >= 0) { *type = OBJ_MEDIASOURCE; *out = src; }
        }
    }
    free(u);
    return hr;
}
HRESULT resolve_bytestream(IMFByteStream_ *bs, const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out)
{
    if (!tt_probe_com_iface(bs, 18, true)) return E_INVALIDARG;
    if ((flags & RES_MEDIASOURCE) && (flags & RES_BYTESTREAM)) return MF_E_SOURCERESOLVER_MUTUALLY_EXCLUSIVE_FLAGS;
    if (!(flags & RES_MEDIASOURCE)) return E_INVALIDARG;
    QWORD pos = 0;
    { tt::AppCall app; bs->GetCurrentPosition(&pos); }
    HRESULT lhr = try_local_bytestream_handlers(bs, url, flags, props, type, out);
    if (lhr >= 0) return lhr;
    { tt::AppCall app; bs->SetCurrentPosition(pos); }
    IMFMediaSource_ *src = nullptr;
    HRESULT hr = create_source(nullptr, bs, &src);
    if (hr < 0) { { tt::AppCall app; bs->SetCurrentPosition(pos); } return hr; }
    *type = OBJ_MEDIASOURCE; *out = src;
    return S_OK;
}

class SourceResolver final : public tt::Com<SourceResolver, IMFSourceResolver_> {
    struct Job {
        SourceResolver *self; WCHAR *url; IMFByteStream_ *bs; tt::IUnknown *props;
        DWORD flags; ResolverResult *res; IMFAsyncCallback_ *cb; tt::IUnknown *state;
        [[gnu::noinline, gnu::cold]] static void destroy(void *p)
        {
            auto *j = static_cast<Job *>(p);
            if (!j) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo retry(j, destroy);
                if (IMFAsyncCallback_ *c = j->cb) { j->cb = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(c); }
                if (tt::IUnknown *st = j->state) { j->state = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(st); }
                if (IMFByteStream_ *b = j->bs) { j->bs = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(b); }
                if (tt::IUnknown *pr = j->props) { j->props = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(pr); }
                if (ResolverResult *r = j->res) { j->res = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); r->Release(); }
                retry.end();
            }
            free(j->url); j->url = nullptr;
            if (SourceResolver *s = j->self) { j->self = nullptr; s->Release(); }
            delete j;
        }
    };
    static void run(void *p)
    {
        Job *j = (Job *)p;
        tt::UnwindUndo j_undo(j, Job::destroy);
        HRESULT hr;
        DWORD type = OBJ_INVALID; tt::IUnknown *obj = nullptr;
        hr = j->bs ? resolve_bytestream(j->bs, j->url, j->flags, j->props, &type, &obj) : resolve_url(j->url, j->flags, j->props, &type, &obj, j->res);
        if (j->res->is_cancelled()) {
            if (obj && tt_probe_com_iface(obj, 3, true)) {
                tt::CallRefs cancel_refs;
                cancel_refs.hold(obj, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                IMFMediaSource_ *s = nullptr;
                tt::StackGuid sg_ms(IID_IMFMediaSource);
                HRESULT qhr = E_OUTOFMEMORY;
                if (sg_ms) { tt::AppCall app; qhr = obj->QueryInterface(sg_ms, (void **)&s); }
                if (qhr >= 0 && s) {
                    cancel_refs.hold(s, [](void *x) { tt::com_release_safe(static_cast<IMFMediaSource_ *>(x)); });
                    if (tt_probe_com_iface(s, 13, true)) { tt::AppCall app; s->Shutdown(); }
                }
            }
            obj = nullptr;
            hr = MF_E_OPERATION_CANCELLED;
        }
        j->res->type = type; j->res->object = obj;
        IMFAsyncResult_ *r = nullptr;
        if (tt_mf_create_async_result(j->res, j->cb, j->state, &r) >= 0 && r) {
            tt::CallRefs r_refs;
            r_refs.hold(r);
            r->SetStatus(hr);
            tt_mf_invoke(r);
        }
        j_undo.end();
        Job::destroy(j);
    }
    HRESULT begin(const WCHAR *url, IMFByteStream_ *bs, tt::IUnknown *props, DWORD flags, tt::IUnknown **cancel, IMFAsyncCallback_ *cb, tt::IUnknown *state)
    {
        if (cancel && !tt::com_clear(cancel)) return E_POINTER;
        if (!cb) return E_POINTER;
        if (!tt_probe_com_iface(cb, 5, true)) return E_INVALIDARG;
        if (bs && !tt_probe_com_iface(bs, 18, true)) return E_INVALIDARG;
        if (props && !tt_probe_com_iface(props, 3, true)) return E_INVALIDARG;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        WCHAR *copy = nullptr;
        if (url) {
            std::u16string url_w;
            bool oom = false;
            if (!tt_peek_guest_wstr(url, url_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
            size_t n = 0;
            if (!tt::checked_mul(url_w.size() + 1u, sizeof(WCHAR), &n)) return E_OUTOFMEMORY;
            copy = (WCHAR *)malloc(n);
            if (!copy) return E_OUTOFMEMORY;
            memcpy(copy, url_w.c_str(), n);
        }
        tt::CallRefs refs;
        if (copy) refs.hold(copy, free);
        ResolverResult *res = ResolverResult::create();
        if (!res) return E_OUTOFMEMORY;
        refs.hold(res);
        Job *j = new (std::nothrow) Job{ this, copy, bs, props, flags, res, cb, state };
        if (!j) return E_OUTOFMEMORY;
        refs.hold(j, [](void *p) { delete static_cast<Job *>(p); });
        AddRef();
        refs.hold(this);
        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        { tt::AppCall app; cb->AddRef(); }
        refs.hold(cb, rel_unk);
        if (state) {
            { tt::AppCall app; state->AddRef(); }
            refs.hold(state, rel_unk);
        }
        if (bs) {
            { tt::AppCall app; bs->AddRef(); }
            refs.hold(bs, rel_unk);
        }
        if (props) {
            { tt::AppCall app; props->AddRef(); }
            refs.hold(props, rel_unk);
        }
        if (cancel) {
            res->AddRef();
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(cancel), static_cast<tt::IUnknown *>(res))) {
                res->Release();
                return E_POINTER;
            }
        }
        if (props) refs.give(props);
        if (bs) refs.give(bs);
        if (state) refs.give(state);
        refs.give(cb);
        refs.give(this);
        refs.give(j);
        if (copy) refs.give(copy);
        refs.give(res);
        tt_mf_queue_work(run, j);
        return S_OK;
    }
    static HRESULT end(IMFAsyncResult_ *result, DWORD *type, tt::IUnknown **out)
    {
        if (!result || !type || !out || !tt_mem_writable(type, sizeof(*type)) ||
            !tt::com_clear(out) || !tt::com_poke_u32_ms(type, (DWORD)OBJ_INVALID))
            return E_POINTER;
        if (!tt_probe_com_iface(result, 8, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        tt::IUnknown *o = nullptr;
        HRESULT ghr;
        { tt::AppCall app; ghr = result->GetObject(&o); }
        if (ghr < 0 || !o) return E_INVALIDARG;
        ResolverResult *r = ResolverResult::try_acquire(o);
        if (r) refs.hold(r);
        if (tt_probe_com_iface(o, 3, true)) { tt::AppCall app; o->Release(); }
        if (!r) return E_INVALIDARG;
        HRESULT hr;
        { tt::AppCall app; hr = result->GetStatus(); }
        if (hr >= 0 && r->object) {
            if (!tt::com_poke_u32_ms(type, r->type) ||
                !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), r->object)) {
                (void)tt::com_poke_u32_ms(type, (DWORD)OBJ_INVALID);
                (void)tt::com_clear(out);
                return E_POINTER;
            }
            r->object = nullptr;
        }
        return hr;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFSourceResolver }); }
    HRESULT WINAPI CreateObjectFromURL(const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out) override
    {
        if (!url || !type || !out || !tt_mem_writable(type, sizeof(*type)) ||
            !tt::com_clear(out) || !tt::com_poke_u32_ms(type, (DWORD)OBJ_INVALID))
            return E_POINTER;
        if (props && !tt_probe_com_iface(props, 3, true)) return E_INVALIDARG;
        tt::Box<std::u16string> url_w;
        if (!url_w) return E_OUTOFMEMORY;
        bool oom = false;
        if (!tt_peek_guest_wstr(url, *url_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        DWORD ltype = OBJ_INVALID;
        tt::IUnknown *lobj = nullptr;
        HRESULT hr = resolve_url(reinterpret_cast<const WCHAR *>(url_w->c_str()), flags, props, &ltype, &lobj);
        if (hr >= 0 && (!tt::com_poke_u32_ms(type, ltype) ||
                        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), lobj))) {
            (void)tt::com_poke_u32_ms(type, (DWORD)OBJ_INVALID);
            (void)tt::com_clear(out);
            if (lobj) tt::com_release_safe(lobj);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI CreateObjectFromByteStream(IMFByteStream_ *bs, const WCHAR *url, DWORD flags, tt::IUnknown *props, DWORD *type, tt::IUnknown **out) override
    {
        if (!bs || !type || !out || !tt_mem_writable(type, sizeof(*type)) ||
            !tt::com_clear(out) || !tt::com_poke_u32_ms(type, (DWORD)OBJ_INVALID))
            return E_POINTER;
        if (!tt_probe_com_iface(bs, 18, true) || (props && !tt_probe_com_iface(props, 3, true))) return E_INVALIDARG;
        tt::Box<std::u16string> url_w;
        const WCHAR *surl = nullptr;
        if (url) {
            if (!url_w) return E_OUTOFMEMORY;
            bool oom = false;
            if (!tt_peek_guest_wstr(url, *url_w, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
            surl = reinterpret_cast<const WCHAR *>(url_w->c_str());
        }
        DWORD ltype = OBJ_INVALID;
        tt::IUnknown *lobj = nullptr;
        HRESULT hr = resolve_bytestream(bs, surl, flags, props, &ltype, &lobj);
        if (hr >= 0 && (!tt::com_poke_u32_ms(type, ltype) ||
                        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), lobj))) {
            (void)tt::com_poke_u32_ms(type, (DWORD)OBJ_INVALID);
            (void)tt::com_clear(out);
            if (lobj) tt::com_release_safe(lobj);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI BeginCreateObjectFromURL(const WCHAR *url, DWORD flags, tt::IUnknown *props, tt::IUnknown **cancel, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!url) return E_POINTER;
        return begin(url, nullptr, props, flags, cancel, cb, state);
    }
    HRESULT WINAPI EndCreateObjectFromURL(IMFAsyncResult_ *result, DWORD *type, tt::IUnknown **out) override { return end(result, type, out); }
    HRESULT WINAPI BeginCreateObjectFromByteStream(IMFByteStream_ *bs, const WCHAR *url, DWORD flags, tt::IUnknown *props, tt::IUnknown **cancel, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!bs) return E_POINTER;
        return begin(url, bs, props, flags, cancel, cb, state);
    }
    HRESULT WINAPI EndCreateObjectFromByteStream(IMFAsyncResult_ *result, DWORD *type, tt::IUnknown **out) override { return end(result, type, out); }
    HRESULT WINAPI CancelObjectCreation(tt::IUnknown *cancel) override
    {
        if (!cancel) return E_POINTER;
        ResolverResult *r = ResolverResult::try_acquire(cancel);
        if (!r) return E_INVALIDARG;
        r->cancel();
        r->Release();
        return S_OK;
    }
};
}   /* namespace */

static WINAPI HRESULT tt_MFRegisterLocalSchemeHandler(const WCHAR *scheme, IMFActivate_ *activate)
{
    std::vector<WCHAR> norm;
    bool oom = false;
    if (!scheme || !copy_wvec(scheme, true, false, norm, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (norm.empty() || !probe_activate(activate)) return E_INVALIDARG;
    tt::ComBox<IMFActivate_> act;
    if (!tt::ComBox<IMFActivate_>::retain(activate, act)) return E_OUTOFMEMORY;
    tt::SysvScopedLock l(local_handlers_lock);
    if (!tt::try_vec_grow(local_scheme_handlers, local_scheme_handlers.size() + 1u)) return E_OUTOFMEMORY;
    local_scheme_handlers.push_back({ std::move(norm), std::move(act) });
    return S_OK;
}

static WINAPI HRESULT tt_MFRegisterLocalByteStreamHandler(const WCHAR *extension, const WCHAR *mime, IMFActivate_ *activate)
{
    std::vector<WCHAR> e, m;
    bool oom = false;
    if (!copy_wvec(extension, false, true, e, &oom) || !copy_wvec(mime, false, true, m, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if ((e.empty() && m.empty()) || !probe_activate(activate)) return E_INVALIDARG;
    tt::ComBox<IMFActivate_> act;
    if (!tt::ComBox<IMFActivate_>::retain(activate, act)) return E_OUTOFMEMORY;
    tt::SysvScopedLock l(local_handlers_lock);
    if (!tt::try_vec_grow(local_bytestream_handlers, local_bytestream_handlers.size() + 1u)) return E_OUTOFMEMORY;
    local_bytestream_handlers.push_back({ std::move(e), std::move(m), std::move(act) });
    return S_OK;
}

/* the process-local handlers MFRegisterLocal{Scheme,ByteStream}Handler added: any, or one for a scheme / MIME type */
static WINAPI HRESULT tt_MFHasLocallyRegisteredByteStreamHandlers(BOOL *has)
{
    if (!has || !tt_mem_writable(has, sizeof *has)) return E_POINTER;
    BOOL v = FALSE;
    { tt::ScopedLock l(local_handlers_lock); v = !local_bytestream_handlers.empty(); }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(has), (uint32_t)v) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_MFHasLocallyRegisteredSchemeHandlers(BOOL *has)
{
    if (!has || !tt_mem_writable(has, sizeof *has)) return E_POINTER;
    BOOL v = FALSE;
    { tt::ScopedLock l(local_handlers_lock); v = !local_scheme_handlers.empty(); }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(has), (uint32_t)v) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_MFIsLocallyRegisteredMimeType(const WCHAR *mime, BOOL *reg)
{
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(reg), (uint32_t)FALSE)) return E_POINTER;
    std::u16string mcopy;
    bool oom = false;
    if (!mime || !tt_peek_guest_wstr(mime, mcopy, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    if (mcopy.empty()) return S_OK;   /* an extension-only handler has no MIME type: "" names none */
    BOOL found = FALSE;
    {
        tt::SysvScopedLock l(local_handlers_lock);
        for (const auto &h : local_bytestream_handlers)
            if (wstr_ieq(h.mime.data(), h.mime.size(), (const WCHAR *)mcopy.data(), mcopy.size())) { found = TRUE; break; }
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(reg), (uint32_t)found) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_MFIsLocallyRegisteredSchemeHandler(const WCHAR *scheme, BOOL *reg)
{
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(reg), (uint32_t)FALSE)) return E_POINTER;
    std::u16string scopy;
    bool oom = false;
    if (!scheme || !tt_peek_guest_wstr(scheme, scopy, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    size_t n = scopy.size();
    if (n && scopy[n - 1] == u':') n--;   /* registered without the colon */
    if (!n) return S_OK;
    BOOL found = FALSE;
    {
        tt::SysvScopedLock l(local_handlers_lock);
        for (const auto &h : local_scheme_handlers)
            if (wstr_ieq(h.scheme.data(), h.scheme.size(), (const WCHAR *)scopy.data(), n)) { found = TRUE; break; }
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(reg), (uint32_t)found) ? S_OK : E_POINTER;
}

void tt_mf_copy_local_handlers(bool schemes, void (*cb)(const WCHAR *, void *), void *ctx)
{
    std::vector<std::vector<WCHAR>> items;
    {
        tt::SysvScopedLock l(local_handlers_lock);
        if (schemes) {
            for (const auto &h : local_scheme_handlers) {
                if (h.scheme.empty()) continue;
                std::vector<WCHAR> s;
                if (!tt::try_vec_grow(s, h.scheme.size() + 2u) ||
                    !tt::try_vec_grow(items, items.size() + 1u)) break;
                s.assign(h.scheme.begin(), h.scheme.end());
                s.push_back(':');
                s.push_back(0);
                items.push_back(std::move(s));
            }
        } else {
            for (const auto &h : local_bytestream_handlers) {
                if (h.mime.empty()) continue;
                bool has_slash = false;
                for (WCHAR c : h.mime) if (c == '/') { has_slash = true; break; }
                if (!has_slash) continue;
                std::vector<WCHAR> m;
                if (!tt::try_vec_grow(m, h.mime.size() + 1u) ||
                    !tt::try_vec_grow(items, items.size() + 1u)) break;
                m.assign(h.mime.begin(), h.mime.end());
                m.push_back(0);
                items.push_back(std::move(m));
            }
        }
    }
    for (const auto &s : items) cb(s.data(), ctx);
}

static WINAPI HRESULT tt_MFCreateSourceResolver(IMFSourceResolver_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    SourceResolver *r = new (std::nothrow) SourceResolver;
    return tt::com_publish_owned(out, static_cast<IMFSourceResolver_ *>(r), r);
}
static HRESULT create_resolver(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    SourceResolver *r = new (std::nothrow) SourceResolver;
    if (!r) return E_OUTOFMEMORY;
    HRESULT hr = r->QueryInterface(g, out);
    r->Release();
    return hr;
}
TT_COM_CLASS(MFSourceResolver, CLSID_MFSourceResolver, create_resolver)

TT_EXPORTS("mfplat", mfplat_source,
    TT_X(MFCreateSourceResolver), TT_X(MFCreateFile), TT_X(MFCreatePresentationDescriptor), TT_X(MFCreateStreamDescriptor),
    TT_X(MFCreateMFByteStreamOnStream), TT_X(MFCreateMFByteStreamOnStreamEx), TT_X(MFCreateMFByteStreamWrapper),
    TT_X(MFCreateTempFile), TT_X(MFBeginCreateFile), TT_X(MFEndCreateFile), TT_X(MFCancelCreateFile),
    TT_X(MFRegisterLocalSchemeHandler), TT_X(MFRegisterLocalByteStreamHandler),
    TT_X(MFHasLocallyRegisteredByteStreamHandlers), TT_X(MFHasLocallyRegisteredSchemeHandlers),
    TT_X(MFIsLocallyRegisteredMimeType), TT_X(MFIsLocallyRegisteredSchemeHandler),
    TT_X(MFCreateStreamOnMFByteStream), TT_X(MFCreateStreamOnMFByteStreamEx))
