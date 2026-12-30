/*
 * Private glue between src/mf_ext.cpp (the rest of mfplat.dll and mf.dll: serialization, PropVariant and
 * format helpers, transcode profiles and sink activates, network helpers, credential cache, proxy
 * locator, PMP, the aggregate source) and src/mf_ext_asf.cpp (the ASF content info, profile, stream
 * config, splitter, multiplexer, indexer, stream selector and media sinks); the archive sinks of src/mfsinks.cpp.
 */
#pragma once
#include "mf_attr.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"

extern bool tt_process_only_exiter(void);

/* propsys.h layout; Titania calls it on application stores (CopyPropertyStore, encoder configs) */
struct IPropertyStore_mfx : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetAt(DWORD i, PROPERTYKEY *key) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY &key, PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY &key, const PROPVARIANT &pv) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

TT_GUID(MFMediaType_Binary_mfx, 0x72178c25, 0xe45b, 0x11d5, 0xbc, 0x2a, 0x00, 0xb0, 0xd0, 0xf3, 0xf4, 0xab);
TT_GUID(MF_TRANSCODE_CONTAINERTYPE_mfx, 0x150ff23f, 0x4abc, 0x478b, 0xac, 0x4f, 0xe1, 0x91, 0x6f, 0xba, 0x1c, 0xca);
TT_GUID(MFTranscodeContainerType_ASF_mfx, 0x430f6f6e, 0xb6bf, 0x4fc1, 0xa0, 0xbd, 0x9e, 0xe4, 0x6e, 0xee, 0x2a, 0xfb);

constexpr HRESULT MF_E_TRANSCODE_NO_CONTAINERTYPE_ = (HRESULT)0xC00DA410,
    MF_E_TRANSCODE_PROFILE_NO_MATCHING_STREAMS_ = (HRESULT)0xC00DA411, MF_E_TRANSCODE_INVALID_PROFILE_ = (HRESULT)0xC00DA413,
    MF_E_ASF_PARSINGINCOMPLETE_ = (HRESULT)0xC00D3A98,
    MF_E_ASF_MISSINGDATA_ = (HRESULT)0xC00D3A99, MF_E_ASF_INVALIDDATA_ = (HRESULT)0xC00D3A9A,
    MF_E_ASF_NOINDEX_ = (HRESULT)0xC00D3A9C, MF_E_ASF_OUTOFRANGE_ = (HRESULT)0xC00D3A9D,
    MF_E_ASF_UNSUPPORTED_STREAM_TYPE_ = (HRESULT)0xC00D3AA0, E_NOT_VALID_STATE_ = (HRESULT)0x8007139F;

/* a builtin export by name (nullptr when the builtin is missing) */
inline void *tt_mfx_fn(const char *dll, const char *name) { return tt_builtin_lookup(dll, name); }
enum ArchiveKind { ARCHIVE_MPEG4, ARCHIVE_FMPEG4, ARCHIVE_3GP, ARCHIVE_MP3, ARCHIVE_AC3, ARCHIVE_ADTS, ARCHIVE_WAVE };
/* an MPEG-4, fragmented MPEG-4 or 3GP sink; types_required: the mf.dll exports refuse a call without a type, a mux sink and
 * the sink class factory start without streams (AddStreamSink) */
HRESULT tt_mfx_create_av_sink(ArchiveKind kind, IMFByteStream_ *bs, IMFMediaType_ *video, IMFMediaType_ *audio, bool types_required, IMFMediaSink_ **out);
/* an empty in-memory IPropertyStore (propsys PSCreateMemoryPropertyStore) */
HRESULT tt_mfx_create_property_store(IPropertyStore_mfx **out);

namespace tt_mfx {
/* internal atomic holder around a guest COM pointer: bumping/dropping our holder under a lock never
 * invokes guest AddRef/Release; the guest Release runs strictly when the last holder drops unlocked */
template <class T> struct ObjRef {
    LONG refs = 1;
    T *ptr;
    explicit ObjRef(T *p) : ptr(p) {}   /* adopts one caller reference */
    void grab() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            T *p = ptr;
            delete this;
            tt::com_release_safe(p);
        }
    }
};

/* Non-COMDAT out-of-line poke helper (tt_poke emits tt_peek_table relocations invalid in COMDAT). */
[[gnu::noinline, gnu::used]] static bool mfx_poke_ptr(void *dst, void *val) { return tt_poke_copy(dst, &val, sizeof val); }

struct ActivateCreateToken {
    pthread_mutex_t *lock;
    pthread_cond_t *cond;
    bool *creating;
    pid_t *creating_tid;
    uint64_t *creating_gen;
    uint64_t gen;
    ActivateCreateToken *next_retired;
};
void activate_retire_token(ActivateCreateToken *t);
void activate_drain_retired_tokens(void);

/* an IMFActivate whose object Derived::create makes on first activation (serialized with a condvar,
 * strictly outside obj_lock_, and held in ObjRef so guest AddRef never runs under obj_lock_) */
template <class Derived> class ActivateBase : public tt_mfattr::Attributes<Derived, IMFActivate_> {
protected:
    pthread_mutex_t obj_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t obj_cond_ = PTHREAD_COND_INITIALIZER;
    ObjRef<tt::IUnknown> *object_ = nullptr;
    bool creating_ = false;
    pid_t creating_tid_ = 0;
    uint64_t creating_gen_ = 0;
    void wait_creating_locked()
    {
        while (creating_ && !tt_process_only_exiter()) {
            if (creating_tid_ && tt_thread_tid_stopped(creating_tid_, false)) {
                creating_ = false;
                creating_tid_ = 0;
                pthread_cond_broadcast(&obj_cond_);
                break;
            }
            tt_cond_wait_look(&obj_cond_, &obj_lock_);
        }
    }
    ObjRef<tt::IUnknown> *detach()
    {
        tt::ScopedLock l(obj_lock_);
        wait_creating_locked();
        ObjRef<tt::IUnknown> *o = object_;
        object_ = nullptr;
        return o;
    }
    static void shutdown_unk(tt::IUnknown *o)
    {
        IMFMediaSink_ *sink = nullptr;
        IMFMediaSource_ *src = nullptr;
        IMFShutdown_ *sd = nullptr;
        if (o->QueryInterface(IID_IMFMediaSink, (void **)&sink) >= 0 && sink) { sink->Shutdown(); sink->Release(); }
        else if (o->QueryInterface(IID_IMFMediaSource, (void **)&src) >= 0 && src) { src->Shutdown(); src->Release(); }
        else if (o->QueryInterface(IID_IMFShutdown, (void **)&sd) >= 0 && sd) { sd->Shutdown(); sd->Release(); }
    }
protected:
    LONG own_refs_ = 1;
    void drain_derived_fields() {}
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Derived *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo cont(self, destroy, false, true);
        self->drain_derived_fields();
        if (ObjRef<tt::IUnknown> *o = self->object_) {
            self->object_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            o->drop();
        }
        while (!self->items_.empty()) {
            auto &v = self->items_.back().second;
            tt_mfattr::UnkBox *ub = (v.vt == tt_mfattr::T_UNKNOWN) ? v.unk_box : nullptr;
            v.unk_box = nullptr;
            v.vt = 0;
            self->items_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (ub) ub->unpin();
        }
        cont.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(Derived *p) { destroy(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { destroy_cold(static_cast<Derived *>(this)); return 0; }
        return (ULONG)r;
    }
    ~ActivateBase()
    {
        object_ = nullptr;
        for (auto &it : this->items_) {
            if (it.second.vt == tt_mfattr::T_UNKNOWN) { it.second.unk_box = nullptr; it.second.vt = 0; }
        }
        pthread_cond_destroy(&obj_cond_);
        pthread_mutex_destroy(&obj_lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return this->qi(iid, out, { &IID_IMFAttributes, &IID_IMFActivate }); }
    HRESULT WINAPI ActivateObject(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        GUID iid_snap = *piid;
        this->AddRef();
        tt::UnwindUndo self_pin(static_cast<IMFActivate_ *>(this),
                                [](void *p) { static_cast<IMFActivate_ *>(p)->Release(); });
        activate_drain_retired_tokens();
        tt::UnwindUndo create_undo(nullptr, [](void *p) {
            if (!p) return;
            auto *t = static_cast<ActivateCreateToken *>(p);
            {
                tt::PlainLock ul(*t->lock);
                if (*t->creating && *t->creating_gen == t->gen) {
                    *t->creating = false;
                    *t->creating_tid = 0;
                    pthread_cond_broadcast(t->cond);
                }
            }
            activate_retire_token(t);
        }, true);
        ObjRef<tt::IUnknown> *ref = nullptr;
        ActivateCreateToken *tok = nullptr;
        bool aborted = false;
        bool oom = false;
        for (;;) {
            tt::ScopedLock l(obj_lock_);
            wait_creating_locked();
            if (creating_) {
                aborted = true;
                break;
            }
            if (object_) {
                ref = object_;
                ref->grab();
                break;
            }
            if (!tok) {
                l.unlock();
                tok = new (std::nothrow) ActivateCreateToken{ &obj_lock_, &obj_cond_, &creating_, &creating_tid_, &creating_gen_, 0, nullptr };
                if (!tok) { oom = true; break; }
                continue;
            }
            creating_ = true;
            creating_tid_ = tt_current() ? tt_current()->tid : 0;
            tok->gen = ++creating_gen_;
            create_undo.held(tok);
            break;
        }
        if (aborted || oom) {
            delete tok;
            self_pin.end();
            this->Release();
            return oom ? E_OUTOFMEMORY : MF_E_SHUTDOWN;
        }
        if (!ref) {
            tt::IUnknown *raw = nullptr;
            HRESULT hr = static_cast<Derived *>(this)->create(&raw);
            if (hr >= 0 && !raw) hr = E_UNEXPECTED_;
            ObjRef<tt::IUnknown> *made = hr >= 0 ? new (std::nothrow) ObjRef<tt::IUnknown>(raw) : nullptr;
            if (hr >= 0 && !made) {
                tt::com_release_safe(raw);
                hr = E_OUTOFMEMORY;
            }
            {
                tt::ScopedLock l(obj_lock_);
                if (made) {
                    object_ = made;
                    ref = made;
                    ref->grab();
                }
                creating_ = false;
                creating_tid_ = 0;
                create_undo.end();
                pthread_cond_broadcast(&obj_cond_);
            }
            delete tok;
            if (hr < 0) {
                self_pin.end();
                this->Release();
                return hr;
            }
        } else {
            delete tok;
        }
        tt::UnwindUndo ref_undo(ref, [](void *p) { static_cast<ObjRef<tt::IUnknown> *>(p)->drop(); });
        void *qi_out = nullptr;
        HRESULT hr = E_POINTER;
        {
            struct QiScratch { GUID iid; void *out; };
            tt::GuestScratch<QiScratch> gs;
            if (!gs) {
                hr = E_OUTOFMEMORY;
            } else {
                tt::UnwindUndo gs_undo(gs.heap ? (void *)gs.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); }, false);
                gs->iid = iid_snap;
                gs->out = nullptr;
                if (tt_probe_com_iface(ref->ptr, 3, true)) {
                    tt::AppCall app;
                    hr = ref->ptr->QueryInterface(gs->iid, &gs->out);
                }
                qi_out = gs->out;
                gs_undo.end();
            }
        }
        if (hr >= 0 && !mfx_poke_ptr(out, qi_out)) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(qi_out));
            hr = E_POINTER;
        }
        ref_undo.end();
        ref->drop();
        self_pin.end();
        this->Release();
        return hr;
    }
    HRESULT WINAPI ShutdownObject() override
    {
        ObjRef<tt::IUnknown> *o = detach();
        if (!o) return S_OK;
        tt::UnwindUndo o_undo(o, [](void *p) { static_cast<ObjRef<tt::IUnknown> *>(p)->drop(); });
        shutdown_unk(o->ptr);
        o_undo.end();
        o->drop();
        return S_OK;
    }
    HRESULT WINAPI DetachObject() override
    {
        ObjRef<tt::IUnknown> *o = detach();
        if (o) o->drop();
        return S_OK;
    }
};

}   /* namespace tt_mfx */

/* mf_ext_asf.cpp: an ASF file sink on `bs` with a video and/or an audio stream (stream numbers 1, 2 in
 * that order), what the transcode sink activate makes for MFTranscodeContainerType_ASF */
HRESULT tt_mfx_create_asf_sink_for_types(IMFByteStream_ *bs, IMFMediaType_ *video, IMFMediaType_ *audio, IMFMediaSink_ **out);
