/*
 * The attribute store behind every IMFAttributes-derived Media Foundation object (media types,
 * samples, events, topology nodes, descriptors, activation objects), shared by src/mfplat.cpp and
 * src/mfsession.cpp. Derived classes answer QueryInterface; the store does the rest.
 */
#pragma once
#include "mf.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/mem_block.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <string>
#include <vector>

extern "C" WINAPI HRESULT tt_mf_attr_lock(tt::CallMutex *m);
extern "C" WINAPI HRESULT tt_mf_attr_unlock(tt::CallMutex *m);

namespace tt_mfattr {
inline void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }
inline void co_free(void *p) { if (p) tt_CoTaskMemFree(p); }
inline bool guid_eq(const GUID &a, const GUID &b) { return tt_guid_eq(a, b); }

enum : DWORD { T_UINT32 = VT_UI4, T_UINT64 = VT_UI8, T_DOUBLE = VT_R8, T_GUID = VT_CLSID, T_STRING = VT_LPWSTR,
               T_BLOB = VT_VECTOR | VT_UI1, T_UNKNOWN = VT_UNKNOWN };

/* Atomic-refcounted holder so copying/pinning a COM pointer under a lock never invokes guest AddRef/Release. */
using UnkBox = tt::ComBoxNode<tt::IUnknown>;
inline void unkbox_drop(void *p) { tt::ComBoxPin<tt::IUnknown>::drop(p); }
inline void unk_drop(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
inline void unkbox_free_only(void *p) { if (p && !tt_unwind_ending) delete static_cast<UnkBox *>(p); }

struct Value {
    DWORD vt = 0;
    union { UINT u32; ULONGLONG u64; double d; GUID g; UnkBox *unk_box; };
    std::vector<uint8_t> bytes;   /* strings (UTF-16 with NUL) and blobs */
    Value() : u64(0) {}
    Value(const Value &o) : vt(o.vt), bytes(o.bytes)
    {
        memcpy(&g, &o.g, sizeof g);
        if (vt == T_UNKNOWN && unk_box) unk_box->pin();
    }
    Value(Value &&o) noexcept : vt(o.vt), bytes(std::move(o.bytes))
    {
        memcpy(&g, &o.g, sizeof g);
        o.vt = 0; o.u64 = 0;
    }
    Value &operator=(const Value &o)
    {
        if (this != &o) {
            clear();
            vt = o.vt; bytes = o.bytes; memcpy(&g, &o.g, sizeof g);
            if (vt == T_UNKNOWN && unk_box) unk_box->pin();
        }
        return *this;
    }
    Value &operator=(Value &&o) noexcept
    {
        if (this != &o) {
            clear();
            vt = o.vt; bytes = std::move(o.bytes); memcpy(&g, &o.g, sizeof g);
            o.vt = 0; o.u64 = 0;
        }
        return *this;
    }
    ~Value() { clear(); }
    tt::IUnknown *unk_ptr() const { return (vt == T_UNKNOWN && unk_box) ? unk_box->ptr : nullptr; }
    void clear()
    {
        UnkBox *b = (vt == T_UNKNOWN) ? unk_box : nullptr;
        vt = 0; u64 = 0; bytes.clear();
        if (b && !tt_unwind_ending) b->unpin();
    }
    bool operator==(const Value &o) const
    {
        if (vt != o.vt) return false;
        switch (vt) {
        case T_UINT32: return u32 == o.u32;
        case T_UINT64: return u64 == o.u64;
        case T_DOUBLE: return d == o.d;
        case T_GUID: return guid_eq(g, o.g);
        case T_UNKNOWN: return unk_ptr() == o.unk_ptr();
        default: return bytes == o.bytes;
        }
    }
};
inline bool copy_value(const Value &src, Value *dst)
{
    dst->clear();
    if (!src.bytes.empty()) {
        if (!tt::try_vec_grow(dst->bytes, src.bytes.size())) return false;
        dst->bytes.assign(src.bytes.begin(), src.bytes.end());
    }
    dst->vt = src.vt;
    memcpy(&dst->g, &src.g, sizeof(dst->g));
    if (dst->vt == T_UNKNOWN && dst->unk_box) dst->unk_box->pin();
    return true;
}
static inline __attribute__((always_inline)) Value *find_item(std::vector<std::pair<GUID, Value>> *items, const GUID &k)
{
    for (auto &i : *items) if (guid_eq(i.first, k)) return &i.second;
    return nullptr;
}
static WINAPI __attribute__((noinline, cold, noipa)) HRESULT set_scalar_slow_ms(
    tt::CallMutex *lock, std::vector<std::pair<GUID, Value>> *items, const GUID *key, DWORD vt, const void *src, size_t n)
{
    Value v;
    v.vt = vt;
    if (n == 4) { UINT x; memcpy(&x, src, 4); v.u32 = x; }
    else if (n == 8) { ULONGLONG x; memcpy(&x, src, 8); v.u64 = x; }
    else { GUID x; memcpy(&x, src, 16); v.g = x; }
    Value dropped;
    {
        tt::CallLock l(lock);
        if (Value *e = find_item(items, *key)) {
            dropped = std::move(*e);
            *e = std::move(v);
        } else {
            if (!tt::try_vec_grow(*items, items->size() + 1)) return E_OUTOFMEMORY;
            items->push_back({ *key, std::move(v) });
        }
    }
    return S_OK;
}
static WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT set_scalar_ms(
    tt::CallMutex *lock, std::vector<std::pair<GUID, Value>> *items, const GUID *pk, DWORD vt, const void *src, size_t n)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    {
        tt::CallLock l(lock);
        Value *v = find_item(items, key);
        if (__builtin_expect(v && v->vt == vt, 1)) {
            if (n == 4) { UINT x; memcpy(&x, src, 4); v->u32 = x; }
            else if (n == 8) { ULONGLONG x; memcpy(&x, src, 8); v->u64 = x; }
            else { GUID x; memcpy(&x, src, 16); v->g = x; }
            return S_OK;
        }
    }
    return set_scalar_slow_ms(lock, items, &key, vt, src, n);
}
static WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT get_len_ms(
    tt::CallMutex *lock, std::vector<std::pair<GUID, Value>> *items, const GUID *pk, DWORD vt, UINT *out, bool is_str)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    UINT sz = 0;
    {
        tt::CallLock l(lock);
        Value *v = find_item(items, key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        size_t nb = v->bytes.size();
        sz = is_str ? (nb >= 2 ? (UINT)(nb / 2 - 1) : 0u) : (UINT)nb;
    }
    if (out && !tt_probe_poke_copy(out, &sz, sizeof(sz))) return E_POINTER;
    return S_OK;
}
static WINAPI __attribute__((noinline, cold, noipa)) HRESULT get_bytes_large_ms(
    tt::CallMutex *lock, std::vector<std::pair<GUID, Value>> *items, const GUID *key, DWORD vt,
    void *buf, UINT size, UINT *out_len, bool is_str)
{
    uint8_t *heap_buf = nullptr;
    tt::UnwindUndo heap_undo((void *)nullptr, [](void *p) { if (p && !tt_unwind_ending) delete[] static_cast<uint8_t *>(p); });
    size_t nb = 0;
    UINT out_val = 0;
    bool too_small = false;
    {
        tt::CallLock l(lock);
        Value *v = find_item(items, *key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        nb = v->bytes.size();
        size_t need = is_str ? (nb / 2) : nb;
        out_val = is_str ? (need ? (UINT)(need - 1) : 0u) : (UINT)nb;
        if (!buf || size < need) {
            too_small = true;
        } else if (nb > 0) {
            heap_buf = new (std::nothrow) uint8_t[nb];
            if (!heap_buf) return E_OUTOFMEMORY;
            heap_undo.held(heap_buf);
            memcpy(heap_buf, v->bytes.data(), nb);
        }
    }
    HRESULT hr = S_OK;
    if (out_len && !tt_probe_poke_copy(out_len, &out_val, sizeof(out_val))) hr = E_POINTER;
    else if (too_small) hr = E_NOT_SUFFICIENT_BUFFER;
    else if (nb > 0 && !tt_probe_poke_copy(buf, heap_buf, nb)) hr = E_POINTER;
    if (heap_buf) {
        tt::NoStop ns;
        heap_undo.end();
        delete[] heap_buf;
    }
    return hr;
}
static WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT get_bytes_ms(
    tt::CallMutex *lock, std::vector<std::pair<GUID, Value>> *items, const GUID *pk, DWORD vt,
    void *buf, UINT size, UINT *out_len, bool is_str)
{
    GUID key;
    if (!pk || !tt_probe_read_guid_ms(pk, &key)) return E_POINTER;
    alignas(16) uint8_t small[512];
    size_t nb = 0;
    UINT out_val = 0;
    bool too_small = false;
    bool need_large = false;
    {
        tt::CallLock l(lock);
        Value *v = find_item(items, key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        nb = v->bytes.size();
        size_t need = is_str ? (nb / 2) : nb;
        out_val = is_str ? (need ? (UINT)(need - 1) : 0u) : (UINT)nb;
        if (!buf || size < need) {
            too_small = true;
        } else if (nb > sizeof(small)) {
            need_large = true;
        } else if (nb > 0) {
            tt_block_move(small, v->bytes.data(), nb);
        }
    }
    if (__builtin_expect(need_large, 0))
        return get_bytes_large_ms(lock, items, &key, vt, buf, size, out_len, is_str);
    if (out_len && !tt_probe_poke_copy(out_len, &out_val, sizeof(out_val))) return E_POINTER;
    if (too_small) return E_NOT_SUFFICIENT_BUFFER;
    if (nb > 0 && !tt_probe_poke_copy(buf, small, nb)) return E_POINTER;
    return S_OK;
}
/* PROPVARIANT -> Value; false for types attribute stores do not hold or fault/OOM */
inline bool from_prop(const PROPVARIANT &p, Value *v, HRESULT *err = nullptr)
{
    v->clear();
    if (err) *err = MF_E_INVALIDTYPE;
    const void *pp = &p;
    __asm__("" : "+r"(pp));
    PROPVARIANT pv = {};
    if (!pp || !tt_mem_readable(pp, sizeof(pv)) || !tt_probe_peek_copy(&pv, pp, sizeof(pv))) {
        if (err) *err = E_POINTER;
        return false;
    }
    switch (pv.vt) {
    case VT_UI4: v->vt = T_UINT32; v->u32 = pv.ulVal; return true;
    case VT_UI8: v->vt = T_UINT64; v->u64 = pv.uhVal; return true;
    case VT_R8: v->vt = T_DOUBLE; v->d = pv.dblVal; return true;
    case VT_CLSID:
        if (!pv.puuid) return false;
        if (!tt_mem_readable(pv.puuid, sizeof(GUID)) || !tt_probe_peek_copy(&v->g, pv.puuid, sizeof(GUID))) {
            if (err) *err = E_POINTER;
            return false;
        }
        v->vt = T_GUID;
        return true;
    case VT_LPWSTR: {
        if (!pv.pwszVal) return false;
        std::u16string ws;
        bool oom = false;
        if (!tt_peek_guest_wstr(pv.pwszVal, ws, false, &oom)) {
            if (err) *err = oom ? E_OUTOFMEMORY : E_POINTER;
            return false;
        }
        size_t n1 = 0, bytes = 0;
        if (!tt::checked_add(ws.size(), (size_t)1, &n1) || !tt::checked_mul(n1, sizeof(WCHAR), &bytes) ||
            !tt::try_vec_grow(v->bytes, bytes)) {
            if (err) *err = E_OUTOFMEMORY;
            return false;
        }
        v->bytes.resize(bytes);
        if (!ws.empty()) memcpy(v->bytes.data(), ws.data(), ws.size() * sizeof(WCHAR));
        v->bytes[bytes - 2] = 0;
        v->bytes[bytes - 1] = 0;
        v->vt = T_STRING;
        return true;
    }
    case VT_VECTOR | VT_UI1: {
        if (pv.blob.cbSize) {
            if (!pv.blob.pBlobData || !tt_mem_readable(pv.blob.pBlobData, pv.blob.cbSize)) {
                if (err) *err = E_POINTER;
                return false;
            }
            if (!tt::try_vec_grow(v->bytes, pv.blob.cbSize)) {
                if (err) *err = E_OUTOFMEMORY;
                return false;
            }
            v->bytes.resize(pv.blob.cbSize);
            if (!tt_probe_peek_copy(v->bytes.data(), pv.blob.pBlobData, pv.blob.cbSize)) {
                v->bytes.clear();
                if (err) *err = E_POINTER;
                return false;
            }
        }
        v->vt = T_BLOB;
        return true;
    }
    case VT_UNKNOWN: {
        tt::IUnknown *u = (tt::IUnknown *)pv.punkVal;
        if (u) {
            if (!tt_probe_com_iface(u, 3, true)) {
                if (err) *err = E_INVALIDARG;
                return false;
            }
            auto *b = new (std::nothrow) UnkBox(u);
            if (!b) {
                if (err) *err = E_OUTOFMEMORY;
                return false;
            }
            tt::UnwindUndo b_undo(b, unkbox_free_only);
            { tt::AppCall app; u->AddRef(); }
            b_undo.end();
            v->vt = T_UNKNOWN; v->unk_box = b;
        } else {
            v->vt = T_UNKNOWN; v->unk_box = nullptr;
        }
        return true;
    }
    }
    return false;
}
inline HRESULT to_prop_unk(tt::IUnknown *u, PROPVARIANT *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    PROPVARIANT empty = {};
    if (!tt_probe_poke_copy(p, &empty, sizeof(empty))) return E_POINTER;
    PROPVARIANT local = {};
    local.vt = (USHORT)T_UNKNOWN;
    local.punkVal = u;
    if (u && !tt::com_addref_safe(u)) return E_NOINTERFACE;
    if (!tt_probe_poke_copy(p, &local, sizeof(local))) {
        tt::com_release_safe(u);
        return E_POINTER;
    }
    return S_OK;
}
inline HRESULT to_prop(const Value &v, PROPVARIANT *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    if (v.vt == T_UNKNOWN) return to_prop_unk(v.unk_ptr(), p);
    PROPVARIANT empty = {};
    if (!tt_probe_poke_copy(p, &empty, sizeof(empty))) return E_POINTER;
    PROPVARIANT local = {};
    void *alloc = nullptr;
    switch (v.vt) {
    case T_UINT32: local.ulVal = v.u32; break;
    case T_UINT64: local.uhVal = v.u64; break;
    case T_DOUBLE: local.dblVal = v.d; break;
    case T_GUID:
        if (!(alloc = co_alloc(sizeof(GUID)))) return E_OUTOFMEMORY;
        memcpy(alloc, &v.g, sizeof(GUID));
        local.puuid = (GUID *)alloc;
        break;
    case T_STRING:
        if (!(alloc = co_alloc(v.bytes.size() ? v.bytes.size() : sizeof(WCHAR)))) return E_OUTOFMEMORY;
        if (!v.bytes.empty()) memcpy(alloc, v.bytes.data(), v.bytes.size());
        else memset(alloc, 0, sizeof(WCHAR));
        local.pwszVal = (WCHAR *)alloc;
        break;
    case T_BLOB:
        if (!(alloc = co_alloc(v.bytes.size() ? v.bytes.size() : 1))) return E_OUTOFMEMORY;
        if (!v.bytes.empty()) memcpy(alloc, v.bytes.data(), v.bytes.size());
        local.blob.pBlobData = (BYTE *)alloc;
        local.blob.cbSize = (ULONG)v.bytes.size();
        break;
    }
    local.vt = (USHORT)v.vt;
    if (!tt_probe_poke_copy(p, &local, sizeof(local))) {
        co_free(alloc);
        return E_POINTER;
    }
    return S_OK;
}

using tt::UnwindLock;
using tt::CallLock;

/* the attribute store behind every IMFAttributes-derived object */
template <class Derived, class I> class Attributes : public I {
    LONG refs_ = 1;
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) destroy_cold(uintptr_t self, uintptr_t)
    {
        Derived::destroy(static_cast<Derived *>(reinterpret_cast<Attributes *>(self)));
        return 0;
    }
protected:
    tt::CallMutex lock_;
    std::vector<std::pair<GUID, Value>> items_;
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, true)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
    void drain_attributes()
    {
        while (!items_.empty()) {
            Value v = std::move(items_.back().second);
            items_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            v.clear();
        }
    }
    void detach_attributes() noexcept
    {
        for (auto &kv : items_) {
            if (kv.second.vt == T_UNKNOWN) {
                kv.second.unk_box = nullptr;
                kv.second.vt = 0;
            }
        }
    }
    inline __attribute__((always_inline)) Value *find(const GUID &k)
    {
        for (auto &i : items_) if (guid_eq(i.first, k)) return &i.second;
        return nullptr;
    }
    static inline __attribute__((always_inline)) bool copy_key(const GUID &k, GUID *out)
    {
        const GUID *pk = tt_refiid_ptr(k);
        return pk && tt_probe_read_guid_ms(pk, out);
    }
    inline __attribute__((always_inline)) HRESULT get_scalar_ms(const GUID &k, DWORD vt, void *out, size_t n)
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        alignas(8) uint64_t val[2] = {};
        {
            CallLock l(&lock_);
            Value *v = find(key);
            if (!v) return MF_E_ATTRIBUTENOTFOUND;
            if (v->vt != vt) return MF_E_INVALIDTYPE;
            memcpy(val, &v->g, n);
        }
        if (out && !tt_probe_poke_copy(out, val, n)) return E_POINTER;
        return S_OK;
    }
    HRESULT get(const GUID &k, DWORD vt, Value *out)
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        CallLock l(&lock_);
        Value *v = find(key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        if (!copy_value(*v, out)) return E_OUTOFMEMORY;
        return S_OK;
    }
    HRESULT set_key(const GUID &key, Value &&v)
    {
        Value dropped;
        {
            CallLock l(&lock_);
            if (Value *e = find(key)) {
                dropped = std::move(*e);
                *e = std::move(v);
            } else {
                if (!tt::try_vec_grow(items_, items_.size() + 1)) return E_OUTOFMEMORY;
                items_.push_back({ key, std::move(v) });
            }
        }
        return S_OK;
    }
    HRESULT set(const GUID &k, Value &&v)
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        return set_key(key, std::move(v));
    }
public:
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Derived *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            self->drain_attributes();
            retry.end();
        }
        delete self;
    }
    ~Attributes()
    {
        if (tt_unwind_ending) detach_attributes();
    }
    HRESULT WINAPI GetItem(const GUID &k, PROPVARIANT *value) override
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        Value copy;
        {
            CallLock l(&lock_);
            Value *v = find(key);
            if (!v) return MF_E_ATTRIBUTENOTFOUND;
            if (!value) return S_OK;
            if (!copy_value(*v, &copy)) return E_OUTOFMEMORY;
        }
        if (copy.vt == T_UNKNOWN) {
            tt::ComBoxPin<tt::IUnknown> pin(copy.unk_box);
            copy.unk_box = nullptr;
            copy.vt = 0;
            return to_prop_unk(pin.get(), value);
        }
        return to_prop(copy, value);
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetItemType(const GUID &k, DWORD *type) override
    {
        if (!type) return E_POINTER;
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        DWORD vt = 0;
        {
            CallLock l(&lock_);
            Value *v = find(key);
            if (!v) return MF_E_ATTRIBUTENOTFOUND;
            vt = v->vt;
        }
        return tt_probe_poke_copy(type, &vt, sizeof(vt)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CompareItem(const GUID &k, const PROPVARIANT &value, BOOL *result) override
    {
        if (!result || !tt_mem_writable(result, sizeof(*result))) return E_POINTER;
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        tt::SelfPin<Attributes> self(this);
        Value want;
        HRESULT ferr = MF_E_INVALIDTYPE;
        if (!from_prop(value, &want, &ferr)) {
            if (ferr == E_POINTER || ferr == E_OUTOFMEMORY) return ferr;
            BOOL f = FALSE;
            return tt_probe_poke_copy(result, &f, sizeof(f)) ? S_OK : E_POINTER;
        }
        BOOL eq = FALSE;
        {
            CallLock l(&lock_);
            Value *v = find(key);
            eq = (v && *v == want) ? TRUE : FALSE;
        }
        return tt_probe_poke_copy(result, &eq, sizeof(eq)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Compare(IMFAttributes_ *theirs, int match, BOOL *result) override
    {
        if (!theirs || !result) return E_POINTER;
        if (match < 0 || match > 4) return E_INVALIDARG;
        UINT mine_n = 0, their_n = 0;
        this->GetCount(&mine_n);
        theirs->GetCount(&their_n);
        auto contains = [](IMFAttributes_ *a, IMFAttributes_ *b) {   /* every item of a is in b, equal */
            UINT n = 0; a->GetCount(&n);
            for (UINT i = 0; i < n; i++) {
                GUID k; PROPVARIANT pv; BOOL eq = FALSE;
                if (a->GetItemByIndex(i, &k, &pv) < 0) return false;
                b->CompareItem(k, pv, &eq);
                tt_PropVariantClear(&pv);
                if (!eq) return false;
            }
            return true;
        };
        IMFAttributes_ *me = static_cast<IMFAttributes_ *>(this);
        switch (match) {
        case 0: *result = contains(me, theirs); break;                            /* MF_ATTRIBUTES_MATCH_OUR_ITEMS */
        case 1: *result = contains(theirs, me); break;                            /* THEIR_ITEMS */
        case 2: *result = mine_n == their_n && contains(me, theirs); break;       /* ALL_ITEMS */
        case 3: {                                                                  /* INTERSECTION */
            bool ok = true;
            UINT n = mine_n;
            for (UINT i = 0; i < n && ok; i++) {
                GUID k; PROPVARIANT pv; DWORD t;
                if (GetItemByIndex(i, &k, &pv) < 0) break;
                if (theirs->GetItemType(k, &t) >= 0) { BOOL eq = FALSE; theirs->CompareItem(k, pv, &eq); ok = eq; }
                tt_PropVariantClear(&pv);
            }
            *result = ok;
            break;
        }
        case 4: *result = mine_n <= their_n ? contains(me, theirs) : contains(theirs, me); break;   /* SMALLER */
        }
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetUINT32(const GUID &k, UINT *value) override
    {
        return get_scalar_ms(k, T_UINT32, value, sizeof(*value));
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetUINT64(const GUID &k, ULONGLONG *value) override
    {
        return get_scalar_ms(k, T_UINT64, value, sizeof(*value));
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetDouble(const GUID &k, double *value) override
    {
        return get_scalar_ms(k, T_DOUBLE, value, sizeof(*value));
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetGUID(const GUID &k, GUID *value) override
    {
        return get_scalar_ms(k, T_GUID, value, sizeof(*value));
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetStringLength(const GUID &k, UINT *len) override
    {
        return get_len_ms(&lock_, &items_, tt_refiid_ptr(k), T_STRING, len, true);
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetString(const GUID &k, WCHAR *buf, UINT size, UINT *len) override
    {
        return get_bytes_ms(&lock_, &items_, tt_refiid_ptr(k), T_STRING, buf, size, len, true);
    }
    HRESULT WINAPI GetAllocatedString(const GUID &k, WCHAR **out, UINT *len) override
    {
        if (!out || !len || !tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        WCHAR *z = nullptr;
        if (!tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
        Value v;
        HRESULT hr = get(k, T_STRING, &v);
        if (hr < 0) return hr;
        size_t bytes = v.bytes.size() ? v.bytes.size() : sizeof(WCHAR);
        WCHAR *buf = (WCHAR *)co_alloc(bytes);
        if (!buf) {
            UINT zero = 0;
            (void)tt_probe_poke_copy(len, &zero, sizeof(zero));
            return E_OUTOFMEMORY;
        }
        if (!v.bytes.empty()) memcpy(buf, v.bytes.data(), v.bytes.size());
        else memset(buf, 0, sizeof(WCHAR));
        UINT cch = v.bytes.size() >= 2 ? (UINT)(v.bytes.size() / 2 - 1) : 0u;
        if (!tt_probe_poke_copy(len, &cch, sizeof(cch)) || !tt_probe_poke_copy(out, &buf, sizeof(buf))) {
            co_free(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetBlobSize(const GUID &k, UINT *size) override
    {
        return get_len_ms(&lock_, &items_, tt_refiid_ptr(k), T_BLOB, size, false);
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetBlob(const GUID &k, BYTE *buf, UINT size, UINT *got) override
    {
        return get_bytes_ms(&lock_, &items_, tt_refiid_ptr(k), T_BLOB, buf, size, got, false);
    }
    HRESULT WINAPI GetAllocatedBlob(const GUID &k, BYTE **out, UINT *size) override
    {
        if (!out || !size || !tt_mem_writable(out, sizeof(*out)) || !tt_mem_writable(size, sizeof(*size))) return E_POINTER;
        BYTE *z = nullptr;
        UINT zero = 0;
        if (!tt_probe_poke_copy(out, &z, sizeof(z)) || !tt_probe_poke_copy(size, &zero, sizeof(zero))) return E_POINTER;
        Value v;
        HRESULT hr = get(k, T_BLOB, &v);
        if (hr < 0) return hr;
        BYTE *buf = (BYTE *)co_alloc(v.bytes.size() ? v.bytes.size() : 1);
        if (!buf) return E_OUTOFMEMORY;
        if (!v.bytes.empty()) memcpy(buf, v.bytes.data(), v.bytes.size());
        UINT sz = (UINT)v.bytes.size();
        if (!tt_probe_poke_copy(size, &sz, sizeof(sz)) || !tt_probe_poke_copy(out, &buf, sizeof(buf))) {
            co_free(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetUnknown(const GUID &k, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        void *z = nullptr;
        if (!tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        tt::ComBoxPin<tt::IUnknown> pin;
        {
            CallLock l(&lock_);
            Value *v = find(key);
            if (!v) return MF_E_ATTRIBUTENOTFOUND;
            if (v->vt != T_UNKNOWN) return MF_E_INVALIDTYPE;
            if (v->unk_box) {
                v->unk_box->pin();
                pin.set(v->unk_box);
            }
        }
        if (!pin) return E_NOINTERFACE;
        GUID g;
        if (!copy_key(iid, &g)) return E_POINTER;
        tt::IUnknown *u = pin.get();
        if (!tt_probe_com_iface(u, 3, true)) return E_NOINTERFACE;
        void *res = nullptr;
        HRESULT hr;
        {
            asm volatile("" : "+m"(g));
            tt::AppCall app;
            hr = u->QueryInterface(g, &res);
        }
        tt::UnwindUndo res_undo((hr >= 0 && res) ? res : nullptr, unk_drop);
        pin.reset();
        res_undo.back();
        res_undo.end();
        if (hr >= 0 && !tt_probe_poke_copy(out, &res, sizeof(res))) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI SetItem(const GUID &k, const PROPVARIANT &value) override
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        tt::SelfPin<Attributes> self(this);
        Value v;
        HRESULT err = MF_E_INVALIDTYPE;
        if (!from_prop(value, &v, &err)) return err;
        return set_key(key, std::move(v));
    }
    HRESULT WINAPI DeleteItem(const GUID &k) override
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        Value dropped;
        {
            CallLock l(&lock_);
            for (size_t i = 0; i < items_.size(); i++) {
                if (guid_eq(items_[i].first, key)) {
                    dropped = std::move(items_[i].second);
                    items_.erase(items_.begin() + (long)i);
                    break;
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteAllItems() override
    {
        std::vector<std::pair<GUID, Value>> dropped;
        {
            CallLock l(&lock_);
            dropped.swap(items_);
        }
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) SetUINT32(const GUID &k, UINT value) override { return set_scalar_ms(&lock_, &items_, tt_refiid_ptr(k), T_UINT32, &value, sizeof(value)); }
    HRESULT WINAPI __attribute__((no_stack_protector)) SetUINT64(const GUID &k, ULONGLONG value) override { return set_scalar_ms(&lock_, &items_, tt_refiid_ptr(k), T_UINT64, &value, sizeof(value)); }
    HRESULT WINAPI __attribute__((no_stack_protector)) SetDouble(const GUID &k, double value) override { return set_scalar_ms(&lock_, &items_, tt_refiid_ptr(k), T_DOUBLE, &value, sizeof(value)); }
    HRESULT WINAPI __attribute__((no_stack_protector)) SetGUID(const GUID &k, const GUID &value) override
    {
        GUID vg;
        if (!copy_key(value, &vg)) return E_POINTER;
        return set_scalar_ms(&lock_, &items_, tt_refiid_ptr(k), T_GUID, &vg, sizeof(vg));
    }
    HRESULT WINAPI SetString(const GUID &k, const WCHAR *value) override
    {
        if (!value) return E_INVALIDARG;
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        std::u16string ws;
        bool oom = false;
        if (!tt_peek_guest_wstr(value, ws, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        size_t n1 = 0, bytes = 0;
        if (!tt::checked_add(ws.size(), (size_t)1, &n1) || !tt::checked_mul(n1, sizeof(WCHAR), &bytes))
            return E_OUTOFMEMORY;
        Value v;
        v.vt = T_STRING;
        if (!tt::try_vec_grow(v.bytes, bytes)) return E_OUTOFMEMORY;
        v.bytes.resize(bytes);
        if (!ws.empty()) memcpy(v.bytes.data(), ws.data(), ws.size() * sizeof(WCHAR));
        v.bytes[bytes - 2] = 0;
        v.bytes[bytes - 1] = 0;
        return set_key(key, std::move(v));
    }
    HRESULT WINAPI SetBlob(const GUID &k, const BYTE *buf, UINT size) override
    {
        if (!buf && size) return E_INVALIDARG;
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        Value v;
        v.vt = T_BLOB;
        if (size) {
            if (!tt_mem_readable(buf, size)) return E_POINTER;
            if (!tt::try_vec_grow(v.bytes, size)) return E_OUTOFMEMORY;
            v.bytes.resize(size);
            if (!tt_probe_peek_copy(v.bytes.data(), buf, size)) return E_POINTER;
        }
        return set_key(key, std::move(v));
    }
    HRESULT WINAPI SetUnknown(const GUID &k, tt::IUnknown *unk) override
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        tt::SelfPin<Attributes> self(this);
        Value v;
        v.vt = T_UNKNOWN;
        if (unk) {
            if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
            auto *b = new (std::nothrow) UnkBox(unk);
            if (!b) return E_OUTOFMEMORY;
            tt::UnwindUndo b_undo(b, unkbox_free_only);
            { tt::AppCall app; unk->AddRef(); }
            b_undo.end();
            v.unk_box = b;
        } else {
            v.unk_box = nullptr;
        }
        return set_key(key, std::move(v));
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) LockStore() override { return tt_mf_attr_lock(&lock_); }
    HRESULT WINAPI __attribute__((no_stack_protector)) UnlockStore() override { return tt_mf_attr_unlock(&lock_); }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetCount(UINT *count) override
    {
        if (!count) return E_POINTER;
        UINT n = 0;
        {
            CallLock l(&lock_);
            n = (UINT)items_.size();
        }
        return tt_probe_poke_copy(count, &n, sizeof(n)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetItemByIndex(UINT index, GUID *key, PROPVARIANT *value) override
    {
        GUID k_out = {};
        Value copy;
        {
            CallLock l(&lock_);
            if (index >= items_.size()) return E_INVALIDARG;
            k_out = items_[index].first;
            if (value && !copy_value(items_[index].second, &copy)) return E_OUTOFMEMORY;
        }
        if (key && !tt_probe_poke_copy(key, &k_out, sizeof(k_out))) return E_POINTER;
        if (!value) return S_OK;
        if (copy.vt == T_UNKNOWN) {
            tt::ComBoxPin<tt::IUnknown> pin(copy.unk_box);
            copy.unk_box = nullptr;
            copy.vt = 0;
            return to_prop_unk(pin.get(), value);
        }
        return to_prop(copy, value);
    }
    HRESULT WINAPI CopyAllItems(IMFAttributes_ *dest) override
    {
        if (!dest) return E_POINTER;
        if (dest == static_cast<IMFAttributes_ *>(this)) return S_OK;
        std::vector<std::pair<GUID, Value>> snap;
        {
            CallLock l(&lock_);
            if (!items_.empty()) {
                if (!tt::try_vec_grow(snap, items_.size())) return E_OUTOFMEMORY;
                for (const auto &it : items_) {
                    Value copy;
                    if (!copy_value(it.second, &copy)) return E_OUTOFMEMORY;
                    snap.push_back({ it.first, std::move(copy) });
                }
            }
        }
        dest->DeleteAllItems();
        for (auto &i : snap) {
            PROPVARIANT pv;
            if (to_prop(i.second, &pv) < 0) return E_OUTOFMEMORY;
            dest->SetItem(i.first, pv);
            tt_PropVariantClear(&pv);
        }
        return S_OK;
    }
};

/* IMFMediaEventGenerator on an event queue (sources, streams, sessions, stream sinks) */
template <class Derived, class I> class EventGen : public I {
    LONG refs_ = 1;
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) destroy_cold(uintptr_t self, uintptr_t)
    {
        Derived::destroy(static_cast<Derived *>(reinterpret_cast<EventGen *>(self)));
        return 0;
    }
protected:
    IMFMediaEventQueue_ *queue_ = nullptr;
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, true)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
public:
    EventGen() { tt_mf_create_event_queue(&queue_); }
    ~EventGen() = default;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    void drain_queue()
    {
        if (IMFMediaEventQueue_ *q = queue_) {
            queue_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo q_rel(q, [](void *x) {
                if (x && !tt_unwind_ending) static_cast<IMFMediaEventQueue_ *>(x)->Release();
            });
            q->Shutdown();
            q_rel.end();
            q->Release();
        }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Derived *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->queue_) {
            tt::UnwindUndo retry(self, destroy);
            self->drain_queue();
            retry.end();
        }
        delete self;
    }
    void shutdown_queue() { if (queue_) queue_->Shutdown(); }
    HRESULT queue_event(IMFMediaEvent_ *e) { return queue_ ? queue_->QueueEvent(e) : E_OUTOFMEMORY; }
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override { return queue_ ? queue_->GetEvent(flags, ev) : E_OUTOFMEMORY; }
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) override { return queue_ ? queue_->BeginGetEvent(cb, state) : E_OUTOFMEMORY; }
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) override { return queue_ ? queue_->EndGetEvent(result, ev) : E_OUTOFMEMORY; }
    HRESULT WINAPI QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) override
    { return queue_ ? queue_->QueueEventParamVar(type, ext, status, value) : E_OUTOFMEMORY; }
    HRESULT event(MediaEventType type, HRESULT status = S_OK, const PROPVARIANT *value = nullptr)
    { static const GUID null = {}; return queue_ ? queue_->QueueEventParamVar(type, null, status, value) : E_OUTOFMEMORY; }
    HRESULT event_unk(MediaEventType type, tt::IUnknown *unk) { static const GUID null = {}; return queue_ ? queue_->QueueEventParamUnk(type, null, S_OK, unk) : E_OUTOFMEMORY; }
    HRESULT event_i8(MediaEventType type, LONGLONG v)
    {
        if (!queue_) return E_OUTOFMEMORY;
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_I8; pv.hVal = v;
        return event(type, S_OK, &pv);
    }
};

inline void prop_clear(PROPVARIANT *pv) { tt_PropVariantClear(pv); }
inline HRESULT prop_copy(PROPVARIANT *dst, const PROPVARIANT *src) { return tt_PropVariantCopy(dst, src); }
} // namespace tt_mfattr
