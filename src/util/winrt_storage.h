#pragma once
/* Shared WinRT StorageStreamTransaction stream lifecycle (borrow/close/commit) and
 * IIterator/IVectorView::GetMany helpers shared by windows_storage.cpp and winrt_classes_ext.cpp. */
#include "com.h"
#include "titania.h"
#include "winrt.h"
#include "guest_probe.h"
#include "box_vec.h"
#include "call_refs.h"
#include "com_box.h"
#include "try_alloc.h"
#include "unwind_undo.h"
#include <algorithm>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <vector>

namespace tt {

struct WinRtClosableIface : tt::IInspectable {
    virtual HRESULT WINAPI Close() = 0;
};

struct WinRtOutputStreamIface : tt::IInspectable {
    virtual HRESULT WINAPI WriteAsync(tt::IInspectable *buf, tt::IInspectable **op) = 0;
    virtual HRESULT WINAPI FlushAsync(tt::IInspectable **op) = 0;
};

inline constexpr GUID kWinRtClosableIid =
    { 0x30D5A829u, 0x7FA4u, 0x4026u, { 0x83, 0xBB, 0xD7, 0x5B, 0xAE, 0x4E, 0xA9, 0x9E } };
inline constexpr GUID kWinRtOutputStreamIid =
    { 0x905A0FE6u, 0xBC53u, 0x11DFu, { 0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA } };

struct WinRtTxStream {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    tt::IInspectable *stream = nullptr;
    tt::IInspectable *retired = nullptr;
    uint32_t borrows = 0;
    bool closed = false;

    explicit WinRtTxStream(tt::IInspectable *s) : stream(s)
    {
        if (stream) { tt::AppCall app; stream->AddRef(); }
    }
    ~WinRtTxStream() { pthread_mutex_destroy(&mu); }
    WinRtTxStream(const WinRtTxStream &) = delete;
    WinRtTxStream &operator=(const WinRtTxStream &) = delete;

    static void destroy_cb(void *p)
    {
        auto *self = static_cast<WinRtTxStream *>(p);
        if (!self || tt_unwind_ending || !tt_thread_has_teb()) return;
        if (self->stream || self->retired) {
            tt::UnwindUndo rearm(self, destroy_cb);
            if (tt::IInspectable *cur = self->stream) {
                self->stream = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(cur);
            }
            if (tt::IInspectable *ret = self->retired) {
                self->retired = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                close_and_release(ret);
            }
            rearm.end();
        }
    }
    void destroy() { destroy_cb(this); }

    static void close_and_release(tt::IInspectable *s)
    {
        if (!s || !tt_probe_com_iface(s, 3, true)) return;
        tt::CallRefs refs;
        refs.hold(s, [](void *p) { tt::AppCall app; static_cast<tt::IInspectable *>(p)->Release(); });
        void *clp = nullptr;
        HRESULT hr = tt::com_qi_guest(s, kWinRtClosableIid, &clp);
        auto *cl = static_cast<WinRtClosableIface *>(clp);
        if (hr >= 0 && cl) {
            if (tt_probe_com_iface(cl, 3, true))
                refs.hold(cl, [](void *p) { tt::AppCall app; static_cast<WinRtClosableIface *>(p)->Release(); });
            if (tt_probe_com_iface(cl, 7, true)) { tt::AppCall app; cl->Close(); }
        }
    }

    static void drain_retired(void *p)
    {
        auto *self = static_cast<WinRtTxStream *>(p);
        if (!self || tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb()) return;
        struct Repush { WinRtTxStream *self; tt::IInspectable *s; } rp{ self, nullptr };
        tt::UnwindUndo close_u(nullptr, [](void *q) {
            auto *r = static_cast<Repush *>(q);
            if (!r || !r->s) return;
            tt::IInspectable *s = r->s;
            r->s = nullptr;
            if (tt_unwind_ending) {
                tt_mutex_lock_plain(&r->self->mu);
                if (!r->self->retired) r->self->retired = s;
                tt_mutex_unlock_plain(&r->self->mu);
                return;
            }
            close_and_release(s);
        }, /*at_end=*/true);
        {
            tt::ScopedLock lk(self->mu);
            if (self->borrows == 0 && self->retired) {
                rp.s = self->retired;
                self->retired = nullptr;
                close_u.held(&rp);
            }
        }
        if (rp.s) {
            tt::IInspectable *to_close = nullptr;
            { tt::NoStop ns; to_close = rp.s; rp.s = nullptr; close_u.end(); }
            close_and_release(to_close);
        }
    }

    tt::IInspectable *borrow()
    {
        tt::CallRefs refs;
        tt::UnwindUndo borrow_undo(nullptr, [](void *p) {
            auto *self = static_cast<WinRtTxStream *>(p);
            if (!self) return;
            tt_mutex_lock_plain(&self->mu);
            if (self->borrows > 0) --self->borrows;
            tt_mutex_unlock_plain(&self->mu);
        }, /*at_end=*/true);
        tt::IInspectable *s = nullptr;
        {
            tt::ScopedLock lk(mu);
            if (!closed && stream) {
                s = stream;
                ++borrows;
                borrow_undo.held(this);
            }
        }
        if (!s) return nullptr;
        refs.hold(this, drain_retired);
        bool ok = tt_probe_com_iface(s, 3, true);
        if (ok) { tt::AppCall app; s->AddRef(); }
        {
            tt::ScopedLock lk(mu);
            if (borrows > 0) --borrows;
            borrow_undo.end();
        }
        refs.undo(this);
        return ok ? s : nullptr;
    }

    void close()
    {
        struct Repush { WinRtTxStream *self; tt::IInspectable *s; } rp{ this, nullptr };
        tt::UnwindUndo close_u(nullptr, [](void *q) {
            auto *r = static_cast<Repush *>(q);
            if (!r || !r->s) return;
            tt::IInspectable *s = r->s;
            r->s = nullptr;
            if (tt_unwind_ending) {
                tt_mutex_lock_plain(&r->self->mu);
                if (!r->self->retired) r->self->retired = s;
                tt_mutex_unlock_plain(&r->self->mu);
                return;
            }
            close_and_release(s);
        }, /*at_end=*/true);
        {
            tt::ScopedLock lk(mu);
            closed = true;
            if (stream) {
                if (borrows == 0) rp.s = stream;
                else retired = stream;
                stream = nullptr;
            } else if (borrows == 0 && retired) {
                rp.s = retired;
                retired = nullptr;
            }
            if (rp.s) close_u.held(&rp);
        }
        if (rp.s) {
            tt::IInspectable *to_close = nullptr;
            { tt::NoStop ns; to_close = rp.s; rp.s = nullptr; close_u.end(); }
            close_and_release(to_close);
        }
    }

    bool flush_committed()
    {
        tt::IInspectable *s = borrow();
        if (!s) return false;
        tt::CallRefs refs;
        refs.hold(s, [](void *p) { tt::AppCall app; static_cast<tt::IInspectable *>(p)->Release(); });
        void *osp = nullptr;
        HRESULT hr = tt::com_qi_guest(s, kWinRtOutputStreamIid, &osp);
        auto *os = static_cast<WinRtOutputStreamIface *>(osp);
        if (hr >= 0 && os) {
            if (tt_probe_com_iface(os, 3, true))
                refs.hold(os, [](void *p) { tt::AppCall app; static_cast<WinRtOutputStreamIface *>(p)->Release(); });
            tt::IInspectable *flush_op = nullptr;
            if (tt_probe_com_iface(os, 8, true)) { tt::AppCall app; os->FlushAsync(&flush_op); }
            if (flush_op && tt_probe_com_iface(flush_op, 3, true)) { tt::AppCall app; flush_op->Release(); }
        }
        return true;
    }
};

using WinRtSelfPin = SelfPin<tt::IUnknown>;

} // namespace tt

static inline bool tt_winrt_probe_zero(void *dst, size_t n)
{
    if (!n) return true;
    if (!tt_mem_writable(dst, n)) return false;
    alignas(64) static const uint8_t zeros[4096] = {};
    size_t off = 0;
    while (off < n) {
        size_t chunk = n - off < sizeof(zeros) ? n - off : sizeof(zeros);
        if (!tt_probe_poke_copy((uint8_t *)dst + off, zeros, chunk)) return false;
        off += chunk;
    }
    return true;
}

static inline void tt_winrt_drain_inspectables(void *p)
{
    auto *v = static_cast<std::vector<tt::IInspectable *> *>(p);
    if (!v || tt_unwind_ending || v->empty()) return;
    tt::UnwindUndo retry(v, tt_winrt_drain_inspectables, false, true);
    while (!v->empty()) {
        tt::IInspectable *el = v->back();
        v->pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (el) tt::com_release_safe(el);
    }
    retry.end();
}

static inline HRESULT tt_winrt_iter_get_many(pthread_mutex_t &mu, size_t &idx,
                                             const std::vector<tt::IInspectable *> &items,
                                             uint32_t cap, tt::IInspectable **out, uint32_t *actual)
{
    if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_POINTER;
    size_t bytes = 0;
    if (cap && (!out || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(out, bytes)))
        return E_POINTER;
    if (!cap) {
        uint32_t zero = 0;
        return tt_probe_poke_copy(actual, &zero, sizeof(zero)) ? S_OK : E_POINTER;
    }
    struct IterCursorRollback {
        pthread_mutex_t *mu;
        size_t *idx;
        size_t start;
        size_t end;
        bool active;
        static void rollback(void *p)
        {
            auto *r = static_cast<IterCursorRollback *>(p);
            if (!r) return;
            if (!tt_unwind_ending && r->active) {
                tt::ScopedLock lk(*r->mu);
                if (*r->idx == r->end) *r->idx = r->start;
            }
            delete r;
        }
    };
    tt::BoxVec<tt::IInspectable *> staged;
    auto *rb = new (std::nothrow) IterCursorRollback{ &mu, &idx, 0, 0, false };
    if (!staged.v || !rb) { delete rb; return E_OUTOFMEMORY; }
    tt::CallRefs refs;
    refs.hold(staged.v, tt_winrt_drain_inspectables);
    refs.hold(rb, IterCursorRollback::rollback);
    size_t start = 0, take = 0;
    {
        tt::ScopedLock lk(mu);
        start = idx < items.size() ? idx : items.size();
        take = std::min((size_t)cap, items.size() - start);
        idx = start + take;
        rb->start = start;
        rb->end = start + take;
        rb->active = (take > 0);
    }
    if (!take) {
        refs.give(rb);
        delete rb;
        refs.give(staged.v);
        uint32_t zero = 0;
        return tt_probe_poke_copy(actual, &zero, sizeof(zero)) ? S_OK : E_POINTER;
    }
    if (!tt::try_vec_grow(*staged.v, take)) {
        refs.undo(rb);
        refs.give(staged.v);
        return E_OUTOFMEMORY;
    }
    for (size_t k = 0; k < take; ++k) {
        tt::IInspectable *el = items[start + k];
        if (el) { tt::AppCall app; el->AddRef(); }
        staged.v->push_back(el);
    }
    size_t copy_bytes = take * sizeof(void *);
    uint32_t cnt = (uint32_t)take;
    bool ok = tt_mem_writable(actual, sizeof(*actual)) && tt_mem_writable(out, copy_bytes);
    bool wrote_out = false;
    if (ok) {
        ok = tt_probe_poke_copy(out, staged.v->data(), copy_bytes);
        wrote_out = ok;
    }
    if (ok) ok = tt_probe_poke_copy(actual, &cnt, sizeof(cnt));
    if (ok) {
        refs.give(rb);
        delete rb;
        refs.give(staged.v);
        return S_OK;
    }
    if (wrote_out) tt_winrt_probe_zero(out, copy_bytes);
    refs.undo(rb);
    refs.undo(staged.v);
    return E_POINTER;
}

static inline HRESULT tt_winrt_vec_get_many(const std::vector<tt::IInspectable *> &items,
                                            uint32_t start, uint32_t cap, tt::IInspectable **out,
                                            uint32_t *actual, bool bounds_err)
{
    if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_POINTER;
    size_t bytes = 0;
    if (cap && (!out || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(out, bytes)))
        return E_POINTER;
    if (bounds_err) {
        if (start > items.size()) {
            uint32_t zero = 0;
            if (!tt_probe_poke_copy(actual, &zero, sizeof(zero))) return E_POINTER;
            return (HRESULT)0x8000000Bu /* E_BOUNDS */;
        }
        if (!cap || start == items.size()) {
            if (bytes && !tt_winrt_probe_zero(out, bytes)) return E_POINTER;
            uint32_t zero = 0;
            return tt_probe_poke_copy(actual, &zero, sizeof(zero)) ? S_OK : E_POINTER;
        }
    } else {
        if (!cap || start >= items.size()) {
            uint32_t zero = 0;
            return tt_probe_poke_copy(actual, &zero, sizeof(zero)) ? S_OK : E_POINTER;
        }
    }
    size_t take = std::min((size_t)cap, items.size() - (size_t)start);
    tt::BoxVec<tt::IInspectable *> staged;
    if (!staged.v || !tt::try_vec_grow(*staged.v, take)) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(staged.v, tt_winrt_drain_inspectables);
    for (size_t k = 0; k < take; ++k) {
        tt::IInspectable *el = items[(size_t)start + k];
        if (el) { tt::AppCall app; el->AddRef(); }
        staged.v->push_back(el);
    }
    size_t copy_bytes = take * sizeof(void *);
    uint32_t cnt = (uint32_t)take;
    bool ok = tt_mem_writable(actual, sizeof(*actual)) &&
              tt_mem_writable(out, bounds_err ? bytes : copy_bytes);
    bool wrote_out = false;
    if (ok && bounds_err && bytes > copy_bytes)
        ok = tt_winrt_probe_zero((uint8_t *)out + copy_bytes, bytes - copy_bytes);
    if (ok) {
        ok = tt_probe_poke_copy(out, staged.v->data(), copy_bytes);
        wrote_out = ok;
    }
    if (ok) ok = tt_probe_poke_copy(actual, &cnt, sizeof(cnt));
    if (ok) {
        refs.give(staged.v);
        return S_OK;
    }
    if (wrote_out) tt_winrt_probe_zero(out, copy_bytes);
    refs.undo(staged.v);
    return E_POINTER;
}
