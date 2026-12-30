/*
 * Hardened refcounted box for guest/host COM interface pointers.
 * Always deletes the host box BEFORE calling Release() inside tt::AppCall so
 * SEH unwinds in guest Release() never leak host boxes and faulting vtables
 * never escalate to tt_host_fault_fatal.
 */
#ifndef TT_COM_BOX_H
#define TT_COM_BOX_H

#include "titania.h"
#include "guest_probe.h"
#include "code_ptr.h"
#include "unwind_undo.h"
#include <cstddef>
#include <new>
#include <stdint.h>
#include <string.h>

extern __thread bool tt_unwind_ending;

namespace tt {

template <typename T>
inline void com_release_safe(T *p)
{
    if (!p || !tt_probe_com_iface(p, 3, false)) return;
    const void *vtbl = nullptr;
    memcpy(&vtbl, p, sizeof(void *));
    const void *rel = nullptr;
    memcpy(&rel, static_cast<const uint8_t *>(vtbl) + 2 * sizeof(void *), sizeof(void *));
    if (!tt_code_callable(rel)) return;
    tt::AppCall app;
    p->Release();
}

template <typename T>
inline bool com_addref_safe(T *p)
{
    if (!p || !tt_probe_com_iface(p, 3, false)) return false;
    const void *vtbl = nullptr;
    memcpy(&vtbl, p, sizeof(void *));
    const void *ar = nullptr;
    memcpy(&ar, static_cast<const uint8_t *>(vtbl) + sizeof(void *), sizeof(void *));
    if (!tt_code_callable(ar)) return false;
    tt::AppCall app;
    p->AddRef();
    return true;
}

template <typename T>
struct ComBoxNode {
    LONG refs = 1;
    T *ptr = nullptr;
    explicit ComBoxNode(T *p) : ptr(p) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void addref() { pin(); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            T *p = ptr;
            delete this;
            com_release_safe(p);
        }
    }
    void unpin() { release(); }
    static ComBoxNode *adopt(T *owned)
    {
        if (!owned) return nullptr;
        auto *n = new (std::nothrow) ComBoxNode(owned);
        if (!n) com_release_safe(owned);
        return n;
    }
    static ComBoxNode *retain(T *p)
    {
        if (!com_addref_safe(p)) return nullptr;
        return adopt(p);
    }
};

template <typename T>
class ComBox {
    ComBoxNode<T> *h_ = nullptr;
public:
    ComBox() = default;
    ComBox(std::nullptr_t) noexcept {}
    explicit ComBox(ComBoxNode<T> *h) noexcept : h_(h) {}
    ComBox(const ComBox &o) : h_(o.h_) { if (h_) h_->pin(); }
    ComBox(ComBox &&o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    ComBox &operator=(const ComBox &o)
    {
        if (h_ != o.h_) {
            ComBoxNode<T> *old = h_;
            h_ = o.h_;
            if (h_) h_->pin();
            if (old) old->release();
        }
        return *this;
    }
    ComBox &operator=(ComBox &&o) noexcept
    {
        if (this != &o) {
            ComBoxNode<T> *old = h_;
            h_ = o.h_;
            o.h_ = nullptr;
            if (old) old->release();
        }
        return *this;
    }
    ~ComBox() { reset(); }
    void reset()
    {
        ComBoxNode<T> *old = h_;
        h_ = nullptr;
        if (old) old->release();
    }
    void swap(ComBox &o) noexcept { ComBoxNode<T> *t = h_; h_ = o.h_; o.h_ = t; }
    explicit operator bool() const { return h_ != nullptr && h_->ptr != nullptr; }
    bool operator==(std::nullptr_t) const { return !h_; }
    bool operator!=(std::nullptr_t) const { return h_ != nullptr; }
    bool operator==(const ComBox &o) const { return get() == o.get(); }
    bool operator!=(const ComBox &o) const { return get() != o.get(); }
    T *get() const { return h_ ? h_->ptr : nullptr; }
    T *operator->() const { return h_ ? h_->ptr : nullptr; }
    ComBoxNode<T> *node() const noexcept { return h_; }
    ComBoxNode<T> *detach() noexcept { ComBoxNode<T> *r = h_; h_ = nullptr; return r; }
    T *export_ref() const { T *p = get(); return (p && com_addref_safe(p)) ? p : nullptr; }
    static ComBox adopt(T *owned) { return ComBox(ComBoxNode<T>::adopt(owned)); }
    static ComBox retain(T *p) { return ComBox(ComBoxNode<T>::retain(p)); }
    static bool adopt(T *p, ComBox &out)
    {
        ComBoxNode<T> *n = p ? ComBoxNode<T>::adopt(p) : nullptr;
        ComBoxNode<T> *old = out.h_;
        out.h_ = n;
        if (old) old->release();
        return !p || n != nullptr;
    }
    static bool retain(T *p, ComBox &out)
    {
        ComBoxNode<T> *n = p ? ComBoxNode<T>::retain(p) : nullptr;
        ComBoxNode<T> *old = out.h_;
        out.h_ = n;
        if (old) old->release();
        return !p || n != nullptr;
    }
};

/* Unwind-safe stack pin for a ComBoxNode<T> across guest callbacks (declare on the calling frame). */
template <typename T>
struct ComBoxPin {
    ComBoxNode<T> *h_ = nullptr;
    UnwindUndo u_;
    static void drop(void *p) { if (p && !tt_unwind_ending) static_cast<ComBoxNode<T> *>(p)->release(); }
    __attribute__((always_inline)) ComBoxPin() : u_(nullptr, drop) {}
    __attribute__((always_inline)) explicit ComBoxPin(ComBoxNode<T> *h) : h_(h), u_(h, drop) {}
    __attribute__((always_inline)) explicit ComBoxPin(ComBox<T> &&box) : h_(box.detach()), u_(h_, drop) {}
    __attribute__((always_inline)) explicit ComBoxPin(const ComBox<T> &box) : h_(box.node()), u_(nullptr, drop)
    {
        if (h_) { h_->pin(); u_.held(h_); }
    }
    __attribute__((always_inline)) ~ComBoxPin()
    {
        u_.back();
        u_.end();
        if (h_) { ComBoxNode<T> *old = h_; h_ = nullptr; old->release(); }
    }
    void set(ComBoxNode<T> *h)
    {
        ComBoxNode<T> *old = h_;
        h_ = h;
        u_.held(h_);
        if (old) old->release();
    }
    void set(ComBox<T> &&box) { set(box.detach()); }
    void reset()
    {
        if (h_) { ComBoxNode<T> *old = h_; h_ = nullptr; u_.held(nullptr); old->release(); }
    }
    ComBox<T> take() noexcept
    {
        ComBoxNode<T> *r = h_;
        h_ = nullptr;
        u_.held(nullptr);
        return ComBox<T>(r);
    }
    ComBoxNode<T> *detach() noexcept
    {
        ComBoxNode<T> *r = h_;
        h_ = nullptr;
        u_.held(nullptr);
        return r;
    }
    explicit operator bool() const noexcept { return h_ != nullptr && h_->ptr != nullptr; }
    T *get() const noexcept { return h_ ? h_->ptr : nullptr; }
    T *operator->() const noexcept { return h_ ? h_->ptr : nullptr; }
    ComBoxNode<T> *node() const noexcept { return h_; }
    ComBoxPin(const ComBoxPin &) = delete;
    ComBoxPin &operator=(const ComBoxPin &) = delete;
};

/* Unwind-safe self-pin for host COM objects across guest callbacks (ends undo before Release()). */
template <typename T>
struct SelfPin {
    T *p_;
    UnwindUndo u_;
    static void drop(void *v) { if (v && !tt_unwind_ending) static_cast<T *>(v)->Release(); }
    __attribute__((always_inline)) explicit SelfPin(T *p) : p_(p), u_(nullptr, drop)
    {
        if (p_) { p_->AddRef(); u_.held(p_); }
    }
    __attribute__((always_inline)) ~SelfPin()
    {
        u_.back();
        u_.end();
        if (p_) p_->Release();
    }
    SelfPin(const SelfPin &) = delete;
    SelfPin &operator=(const SelfPin &) = delete;
};

} /* namespace tt */

#endif
