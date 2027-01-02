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
void unkbox_drop(void *p);
void unk_drop(void *p);
void unkbox_free_only(void *p);

struct Value {
    DWORD vt = 0;
    union { UINT u32; ULONGLONG u64; double d; GUID g; UnkBox *unk_box; };
    std::vector<uint8_t> bytes;   /* strings (UTF-16 with NUL) and blobs */
    Value() : u64(0) {}
    Value(const Value &o);
    Value(Value &&o) noexcept : vt(o.vt), bytes(std::move(o.bytes))
    {
        memcpy(&g, &o.g, sizeof g);
        o.vt = 0; o.u64 = 0;
    }
    Value &operator=(const Value &o);
    Value &operator=(Value &&o) noexcept;
    ~Value();
    tt::IUnknown *unk_ptr() const { return (vt == T_UNKNOWN && unk_box) ? unk_box->ptr : nullptr; }
    void clear();
    bool operator==(const Value &o) const;
};
using AttrVec = std::vector<std::pair<GUID, Value>>;

bool copy_value(const Value &src, Value *dst);
WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT set_scalar_ms(
    tt::CallMutex *lock, AttrVec *items, const GUID *pk, DWORD vt, const void *src, size_t n);
WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT get_len_ms(
    tt::CallMutex *lock, AttrVec *items, const GUID *pk, DWORD vt, UINT *out, bool is_str);
WINAPI __attribute__((no_stack_protector, noinline, noipa)) HRESULT get_bytes_ms(
    tt::CallMutex *lock, AttrVec *items, const GUID *pk, DWORD vt, void *buf, UINT size, UINT *out_len, bool is_str);
/* PROPVARIANT -> Value; false for types attribute stores do not hold or fault/OOM */
bool from_prop(const PROPVARIANT &p, Value *v, HRESULT *err = nullptr);
HRESULT to_prop_unk(tt::IUnknown *u, PROPVARIANT *p);
HRESULT to_prop(const Value &v, PROPVARIANT *p);

void attr_drain(AttrVec *items);
HRESULT attr_get(tt::CallMutex *lock, AttrVec *items, const GUID *pk, DWORD vt, Value *out);
HRESULT attr_set_key(tt::CallMutex *lock, AttrVec *items, const GUID &key, Value &&v);
WINAPI HRESULT attr_get_item(tt::CallMutex *lock, AttrVec *items, const GUID *pk, PROPVARIANT *value);
WINAPI HRESULT attr_compare_item(IMFAttributes_ *self, tt::CallMutex *lock, AttrVec *items, const GUID *pk, const PROPVARIANT &value, BOOL *result);
WINAPI HRESULT attr_compare(IMFAttributes_ *me, IMFAttributes_ *theirs, int match, BOOL *result);
WINAPI HRESULT attr_get_alloc_string(tt::CallMutex *lock, AttrVec *items, const GUID *pk, WCHAR **out, UINT *len);
WINAPI HRESULT attr_get_alloc_blob(tt::CallMutex *lock, AttrVec *items, const GUID *pk, BYTE **out, UINT *size);
WINAPI HRESULT attr_get_unknown(tt::CallMutex *lock, AttrVec *items, const GUID *pk, const GUID *piid, void **out);
WINAPI HRESULT attr_set_item(IMFAttributes_ *self, tt::CallMutex *lock, AttrVec *items, const GUID *pk, const PROPVARIANT &value);
WINAPI HRESULT attr_delete_item(tt::CallMutex *lock, AttrVec *items, const GUID *pk);
WINAPI HRESULT attr_delete_all(tt::CallMutex *lock, AttrVec *items);
WINAPI HRESULT attr_set_string(tt::CallMutex *lock, AttrVec *items, const GUID *pk, const WCHAR *value);
WINAPI HRESULT attr_set_blob(tt::CallMutex *lock, AttrVec *items, const GUID *pk, const BYTE *buf, UINT size);
WINAPI HRESULT attr_set_unknown(IMFAttributes_ *self, tt::CallMutex *lock, AttrVec *items, const GUID *pk, tt::IUnknown *unk);
WINAPI HRESULT attr_get_item_by_index(tt::CallMutex *lock, AttrVec *items, UINT index, GUID *key, PROPVARIANT *value);
WINAPI HRESULT attr_copy_all(IMFAttributes_ *me, tt::CallMutex *lock, AttrVec *items, IMFAttributes_ *dest);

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
    void drain_attributes() { attr_drain(&items_); }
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
    HRESULT get(const GUID &k, DWORD vt, Value *out) { return attr_get(&lock_, &items_, tt_refiid_ptr(k), vt, out); }
    HRESULT set_key(const GUID &key, Value &&v) { return attr_set_key(&lock_, &items_, key, std::move(v)); }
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
    { return attr_get_item(&lock_, &items_, tt_refiid_ptr(k), value); }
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
    { return attr_compare_item(static_cast<IMFAttributes_ *>(this), &lock_, &items_, tt_refiid_ptr(k), value, result); }
    HRESULT WINAPI Compare(IMFAttributes_ *theirs, int match, BOOL *result) override
    { return attr_compare(static_cast<IMFAttributes_ *>(this), theirs, match, result); }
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
    { return attr_get_alloc_string(&lock_, &items_, tt_refiid_ptr(k), out, len); }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetBlobSize(const GUID &k, UINT *size) override
    {
        return get_len_ms(&lock_, &items_, tt_refiid_ptr(k), T_BLOB, size, false);
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetBlob(const GUID &k, BYTE *buf, UINT size, UINT *got) override
    {
        return get_bytes_ms(&lock_, &items_, tt_refiid_ptr(k), T_BLOB, buf, size, got, false);
    }
    HRESULT WINAPI GetAllocatedBlob(const GUID &k, BYTE **out, UINT *size) override
    { return attr_get_alloc_blob(&lock_, &items_, tt_refiid_ptr(k), out, size); }
    HRESULT WINAPI GetUnknown(const GUID &k, const GUID &iid, void **out) override
    { return attr_get_unknown(&lock_, &items_, tt_refiid_ptr(k), tt_refiid_ptr(iid), out); }
    HRESULT WINAPI SetItem(const GUID &k, const PROPVARIANT &value) override
    { return attr_set_item(static_cast<IMFAttributes_ *>(this), &lock_, &items_, tt_refiid_ptr(k), value); }
    HRESULT WINAPI DeleteItem(const GUID &k) override
    { return attr_delete_item(&lock_, &items_, tt_refiid_ptr(k)); }
    HRESULT WINAPI DeleteAllItems() override
    { return attr_delete_all(&lock_, &items_); }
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
    { return attr_set_string(&lock_, &items_, tt_refiid_ptr(k), value); }
    HRESULT WINAPI SetBlob(const GUID &k, const BYTE *buf, UINT size) override
    { return attr_set_blob(&lock_, &items_, tt_refiid_ptr(k), buf, size); }
    HRESULT WINAPI SetUnknown(const GUID &k, tt::IUnknown *unk) override
    { return attr_set_unknown(static_cast<IMFAttributes_ *>(this), &lock_, &items_, tt_refiid_ptr(k), unk); }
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
    { return attr_get_item_by_index(&lock_, &items_, index, key, value); }
    HRESULT WINAPI CopyAllItems(IMFAttributes_ *dest) override
    { return attr_copy_all(static_cast<IMFAttributes_ *>(this), &lock_, &items_, dest); }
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
