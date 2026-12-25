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
#include <cstddef>
#include <new>
#include <stdint.h>
#include <string.h>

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
    explicit operator bool() const { return h_ != nullptr; }
    bool operator==(std::nullptr_t) const { return !h_; }
    bool operator!=(std::nullptr_t) const { return h_ != nullptr; }
    bool operator==(const ComBox &o) const { return get() == o.get(); }
    bool operator!=(const ComBox &o) const { return get() != o.get(); }
    T *get() const { return h_ ? h_->ptr : nullptr; }
    T *operator->() const { return h_ ? h_->ptr : nullptr; }
    static ComBox adopt(T *owned) { return ComBox(ComBoxNode<T>::adopt(owned)); }
    static ComBox retain(T *p) { return ComBox(ComBoxNode<T>::retain(p)); }
};

} /* namespace tt */

#endif
