#pragma once
/* Shared WinRT StorageStreamTransaction stream lifecycle (borrow/close/commit) and
 * IIterator/IVectorView::GetMany helpers shared by windows_storage.cpp and winrt_classes_ext.cpp. */
#include "com.h"
#include "titania.h"
#include "winrt.h"
#include "guest_probe.h"
#include "call_refs.h"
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

struct WinRtStackGuid {
    GUID g;
    __attribute__((always_inline)) WinRtStackGuid(const GUID &src) : g(src) { __asm__ volatile("" : "+m"(g)); }
    __attribute__((always_inline)) operator const GUID &() const { return g; }
};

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
    ~WinRtTxStream()
    {
        if (stream) { tt::AppCall app; stream->Release(); }
        close_and_release(retired);
        pthread_mutex_destroy(&mu);
    }
    WinRtTxStream(const WinRtTxStream &) = delete;
    WinRtTxStream &operator=(const WinRtTxStream &) = delete;

    static void close_and_release(tt::IInspectable *s)
    {
        if (!s || !tt_probe_com_iface(s, 3, true)) return;
        tt::CallRefs refs;
        refs.hold(s, [](void *p) { tt::AppCall app; static_cast<tt::IInspectable *>(p)->Release(); });
        WinRtClosableIface *cl = nullptr;
        HRESULT hr = E_NOINTERFACE;
        { tt::AppCall app; hr = s->QueryInterface(WinRtStackGuid(kWinRtClosableIid), (void **)&cl); }
        if (hr >= 0 && cl) {
            if (tt_probe_com_iface(cl, 3, true))
                refs.hold(cl, [](void *p) { tt::AppCall app; static_cast<WinRtClosableIface *>(p)->Release(); });
            if (tt_probe_com_iface(cl, 7, true)) { tt::AppCall app; cl->Close(); }
        }
    }

    static void drain_retired(void *p)
    {
        auto *self = static_cast<WinRtTxStream *>(p);
        if (!self) return;
        tt::IInspectable *to_close = nullptr;
        {
            tt::ScopedLock lk(self->mu);
            if (self->borrows == 0 && self->retired) {
                to_close = self->retired;
                self->retired = nullptr;
            }
        }
        close_and_release(to_close);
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
        tt::IInspectable *to_close = nullptr;
        {
            tt::ScopedLock lk(mu);
            closed = true;
            if (stream) {
                if (borrows == 0) to_close = stream;
                else retired = stream;
                stream = nullptr;
            } else if (borrows == 0 && retired) {
                to_close = retired;
                retired = nullptr;
            }
        }
        close_and_release(to_close);
    }

    bool flush_committed()
    {
        tt::IInspectable *s = borrow();
        if (!s) return false;
        tt::CallRefs refs;
        refs.hold(s, [](void *p) { tt::AppCall app; static_cast<tt::IInspectable *>(p)->Release(); });
        WinRtOutputStreamIface *os = nullptr;
        HRESULT hr = E_NOINTERFACE;
        { tt::AppCall app; hr = s->QueryInterface(WinRtStackGuid(kWinRtOutputStreamIid), (void **)&os); }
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

} // namespace tt

static inline HRESULT tt_winrt_iter_get_many(pthread_mutex_t &mu, size_t &idx,
                                             const std::vector<tt::IInspectable *> &items,
                                             uint32_t cap, tt::IInspectable **out, uint32_t *actual)
{
    if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_POINTER;
    *actual = 0;
    if (!cap) return S_OK;
    size_t bytes = 0;
    if (!out || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(out, bytes))
        return E_POINTER;
    size_t start = 0, take = 0;
    {
        tt::ScopedLock lk(mu);
        start = idx;
        take = std::min((size_t)cap, items.size() - start);
        idx = start + take;
    }
    for (size_t k = 0; k < take; ++k) {
        if (items[start + k]) { tt::AppCall app; items[start + k]->AddRef(); }
        out[k] = items[start + k];
    }
    *actual = (uint32_t)take;
    return S_OK;
}

static inline HRESULT tt_winrt_vec_get_many(const std::vector<tt::IInspectable *> &items,
                                            uint32_t start, uint32_t cap, tt::IInspectable **out,
                                            uint32_t *actual, bool bounds_err)
{
    if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_POINTER;
    *actual = 0;
    if (bounds_err) {
        if (cap) {
            size_t bytes = 0;
            if (!out || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(out, bytes))
                return E_POINTER;
            memset(out, 0, bytes);
        }
        if (start > items.size()) return (HRESULT)0x8000000Bu /* E_BOUNDS */;
        if (!cap || start == items.size()) return S_OK;
    } else {
        if (!cap || start >= items.size()) return S_OK;
        size_t bytes = 0;
        if (!out || !tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(out, bytes))
            return E_POINTER;
    }
    uint32_t n = 0;
    for (size_t i = start; i < items.size() && n < cap; ++i, ++n) {
        if (items[i]) { tt::AppCall app; items[i]->AddRef(); }
        out[n] = items[i];
    }
    *actual = n;
    return S_OK;
}
