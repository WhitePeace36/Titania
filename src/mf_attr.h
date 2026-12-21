/*
 * The attribute store behind every IMFAttributes-derived Media Foundation object (media types,
 * samples, events, topology nodes, descriptors, activation objects), shared by src/mfplat.cpp and
 * src/mfsession.cpp. Derived classes answer QueryInterface; the store does the rest.
 */
#pragma once
#include "mf.h"
#include "util/guid.h"
#include <pthread.h>
#include <vector>

extern "C" WINAPI HRESULT tt_mf_attr_lock(pthread_mutex_t *m);
extern "C" WINAPI HRESULT tt_mf_attr_unlock(pthread_mutex_t *m);

namespace tt_mfattr {
inline void *co_alloc(size_t n) { return tt_heap_alloc(n, false); }
inline bool guid_eq(const GUID &a, const GUID &b) { return tt_guid_eq(a, b); }

enum : DWORD { T_UINT32 = VT_UI4, T_UINT64 = VT_UI8, T_DOUBLE = VT_R8, T_GUID = VT_CLSID, T_STRING = VT_LPWSTR,
               T_BLOB = VT_VECTOR | VT_UI1, T_UNKNOWN = VT_UNKNOWN };

/* Atomic-refcounted holder so copying/pinning a COM pointer under a lock never invokes guest AddRef/Release. */
struct UnkBox {
    LONG refs = 1;
    tt::IUnknown *p;
    explicit UnkBox(tt::IUnknown *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (p) p->Release();
            delete this;
        }
    }
    static UnkBox *adopt(tt::IUnknown *owned_ref)
    {
        if (!owned_ref) return nullptr;
        auto *b = new (std::nothrow) UnkBox(owned_ref);
        if (!b) owned_ref->Release();
        return b;
    }
};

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
    tt::IUnknown *unk_ptr() const { return (vt == T_UNKNOWN && unk_box) ? unk_box->p : nullptr; }
    void clear() { if (vt == T_UNKNOWN && unk_box) unk_box->unpin(); vt = 0; u64 = 0; bytes.clear(); }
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
/* PROPVARIANT -> Value; false for types attribute stores do not hold */
inline bool from_prop(const PROPVARIANT &p, Value *v)
{
    v->clear();
    switch (p.vt) {
    case VT_UI4: v->vt = T_UINT32; v->u32 = p.ulVal; return true;
    case VT_UI8: v->vt = T_UINT64; v->u64 = p.uhVal; return true;
    case VT_R8: v->vt = T_DOUBLE; v->d = p.dblVal; return true;
    case VT_CLSID: if (!p.puuid) return false; v->vt = T_GUID; v->g = *p.puuid; return true;
    case VT_LPWSTR: {
        if (!p.pwszVal) return false;
        size_t n = (tt_wcslen(p.pwszVal) + 1) * 2;
        v->vt = T_STRING; v->bytes.assign((const uint8_t *)p.pwszVal, (const uint8_t *)p.pwszVal + n);
        return true;
    }
    case VT_VECTOR | VT_UI1: v->vt = T_BLOB; v->bytes.assign(p.blob.pBlobData, p.blob.pBlobData + p.blob.cbSize); return true;
    case VT_UNKNOWN: {
        tt::IUnknown *u = (tt::IUnknown *)p.punkVal;
        if (u) {
            u->AddRef();
            UnkBox *b = UnkBox::adopt(u);
            if (!b) return false;
            v->vt = T_UNKNOWN; v->unk_box = b;
        } else {
            v->vt = T_UNKNOWN; v->unk_box = nullptr;
        }
        return true;
    }
    }
    return false;
}
inline HRESULT to_prop(const Value &v, PROPVARIANT *p)
{
    memset(p, 0, sizeof *p); /* VT_EMPTY with no buffer if an allocation fails */
    switch (v.vt) {
    case T_UINT32: p->ulVal = v.u32; break;
    case T_UINT64: p->uhVal = v.u64; break;
    case T_DOUBLE: p->dblVal = v.d; break;
    case T_GUID: if (!(p->puuid = (GUID *)co_alloc(sizeof(GUID)))) return E_OUTOFMEMORY; *p->puuid = v.g; break;
    case T_STRING: if (!(p->pwszVal = (WCHAR *)co_alloc(v.bytes.size()))) return E_OUTOFMEMORY; memcpy(p->pwszVal, v.bytes.data(), v.bytes.size()); break;
    case T_BLOB: if (!(p->blob.pBlobData = (BYTE *)co_alloc(v.bytes.size() ? v.bytes.size() : 1))) return E_OUTOFMEMORY; memcpy(p->blob.pBlobData, v.bytes.data(), v.bytes.size()); p->blob.cbSize = (ULONG)v.bytes.size(); break;
    case T_UNKNOWN: {
        tt::IUnknown *u = v.unk_ptr();
        p->punkVal = u;
        if (u) u->AddRef();
        break;
    }
    }
    p->vt = (USHORT)v.vt;
    return S_OK;
}

struct UnwindLock {
    tt::ScopedLock hold;
    tt_unwind_entry on_unwind;
    __attribute__((always_inline)) explicit UnwindLock(pthread_mutex_t &m)
        : hold(m), on_unwind(&m, [](void *p) { pthread_mutex_unlock((pthread_mutex_t *)p); }) {}
    UnwindLock(const UnwindLock &) = delete;
    UnwindLock &operator=(const UnwindLock &) = delete;
};

/* the attribute store behind every IMFAttributes-derived object */
template <class Derived, class I> class Attributes : public tt::Com<Derived, I> {
protected:
    pthread_mutex_t lock_ = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    std::vector<std::pair<GUID, Value>> items_;
    Value *find(const GUID &k)
    {
        for (auto &i : items_) if (guid_eq(i.first, k)) return &i.second;
        return nullptr;
    }
    static bool copy_key(const GUID &k, GUID *out)
    {
        const GUID *pk = tt_refiid_ptr(k);
        if (!pk || !tt_mem_readable(pk, sizeof(GUID))) return false;
        *out = *pk;
        return true;
    }
    HRESULT get(const GUID &k, DWORD vt, Value *out)
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        UnwindLock l(lock_);
        Value *v = find(key);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        *out = *v;
        return S_OK;
    }
    HRESULT set(const GUID &k, const Value &v)
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        Value dropped;
        {
            UnwindLock l(lock_);
            if (Value *e = find(key)) { dropped = std::move(*e); *e = v; }
            else items_.push_back({ key, v });
        }
        return S_OK;
    }
public:
    HRESULT WINAPI GetItem(const GUID &k, PROPVARIANT *value) override
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        Value copy;
        {
            UnwindLock l(lock_);
            Value *v = find(key);
            if (!v) return MF_E_ATTRIBUTENOTFOUND;
            if (!value) return S_OK;
            copy = *v;
        }
        return to_prop(copy, value);
    }
    HRESULT WINAPI GetItemType(const GUID &k, DWORD *type) override
    {
        if (!type) return E_POINTER;
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        DWORD vt = 0;
        {
            UnwindLock l(lock_);
            Value *v = find(key);
            if (!v) return MF_E_ATTRIBUTENOTFOUND;
            vt = v->vt;
        }
        *type = vt;
        return S_OK;
    }
    HRESULT WINAPI CompareItem(const GUID &k, const PROPVARIANT &value, BOOL *result) override
    {
        if (!result) return E_POINTER;
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        Value want;
        if (!from_prop(value, &want)) { *result = FALSE; return S_OK; }
        BOOL eq = FALSE;
        {
            UnwindLock l(lock_);
            Value *v = find(key);
            eq = (v && *v == want) ? TRUE : FALSE;
        }
        *result = eq;
        return S_OK;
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
                ((LONG (WINAPI *)(PROPVARIANT *))tt_builtin_lookup("ole32", "PropVariantClear"))(&pv);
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
                ((LONG (WINAPI *)(PROPVARIANT *))tt_builtin_lookup("ole32", "PropVariantClear"))(&pv);
            }
            *result = ok;
            break;
        }
        case 4: *result = mine_n <= their_n ? contains(me, theirs) : contains(theirs, me); break;   /* SMALLER */
        }
        return S_OK;
    }
    HRESULT WINAPI GetUINT32(const GUID &k, UINT *value) override { Value v; HRESULT hr = get(k, T_UINT32, &v); if (hr >= 0 && value) *value = v.u32; return hr; }
    HRESULT WINAPI GetUINT64(const GUID &k, ULONGLONG *value) override { Value v; HRESULT hr = get(k, T_UINT64, &v); if (hr >= 0 && value) *value = v.u64; return hr; }
    HRESULT WINAPI GetDouble(const GUID &k, double *value) override { Value v; HRESULT hr = get(k, T_DOUBLE, &v); if (hr >= 0 && value) *value = v.d; return hr; }
    HRESULT WINAPI GetGUID(const GUID &k, GUID *value) override { Value v; HRESULT hr = get(k, T_GUID, &v); if (hr >= 0 && value) *value = v.g; return hr; }
    HRESULT WINAPI GetStringLength(const GUID &k, UINT *len) override { Value v; HRESULT hr = get(k, T_STRING, &v); if (hr >= 0 && len) *len = (UINT)v.bytes.size() / 2 - 1; return hr; }
    HRESULT WINAPI GetString(const GUID &k, WCHAR *buf, UINT size, UINT *len) override
    {
        Value v;
        HRESULT hr = get(k, T_STRING, &v);
        if (hr < 0) return hr;
        UINT n = (UINT)v.bytes.size() / 2;
        if (len) *len = n - 1;
        if (!buf || size < n) return E_NOT_SUFFICIENT_BUFFER;
        memcpy(buf, v.bytes.data(), v.bytes.size());
        return S_OK;
    }
    HRESULT WINAPI GetAllocatedString(const GUID &k, WCHAR **out, UINT *len) override
    {
        if (!out || !len) return E_POINTER;
        *out = nullptr;
        Value v;
        HRESULT hr = get(k, T_STRING, &v);
        if (hr < 0) return hr;
        if (!(*out = (WCHAR *)co_alloc(v.bytes.size()))) { *len = 0; return E_OUTOFMEMORY; }
        memcpy(*out, v.bytes.data(), v.bytes.size());
        *len = (UINT)v.bytes.size() / 2 - 1;
        return S_OK;
    }
    HRESULT WINAPI GetBlobSize(const GUID &k, UINT *size) override { Value v; HRESULT hr = get(k, T_BLOB, &v); if (hr >= 0 && size) *size = (UINT)v.bytes.size(); return hr; }
    HRESULT WINAPI GetBlob(const GUID &k, BYTE *buf, UINT size, UINT *got) override
    {
        Value v;
        HRESULT hr = get(k, T_BLOB, &v);
        if (hr < 0) return hr;
        if (got) *got = (UINT)v.bytes.size();
        if (!buf || size < v.bytes.size()) return E_NOT_SUFFICIENT_BUFFER;
        memcpy(buf, v.bytes.data(), v.bytes.size());
        return S_OK;
    }
    HRESULT WINAPI GetAllocatedBlob(const GUID &k, BYTE **out, UINT *size) override
    {
        if (!out || !size) return E_POINTER;
        *out = nullptr; *size = 0;
        Value v;
        HRESULT hr = get(k, T_BLOB, &v);
        if (hr < 0) return hr;
        if (!(*out = (BYTE *)co_alloc(v.bytes.size() ? v.bytes.size() : 1))) return E_OUTOFMEMORY;
        memcpy(*out, v.bytes.data(), v.bytes.size());
        *size = (UINT)v.bytes.size();
        return S_OK;
    }
    HRESULT WINAPI GetUnknown(const GUID &k, const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        Value v;
        HRESULT hr = get(k, T_UNKNOWN, &v);
        if (hr < 0) return hr;
        tt::IUnknown *u = v.unk_ptr();
        return u ? u->QueryInterface(iid, out) : E_NOINTERFACE;
    }
    HRESULT WINAPI SetItem(const GUID &k, const PROPVARIANT &value) override { Value v; if (!from_prop(value, &v)) return MF_E_INVALIDTYPE; return set(k, v); }
    HRESULT WINAPI DeleteItem(const GUID &k) override
    {
        GUID key;
        if (!copy_key(k, &key)) return E_POINTER;
        Value dropped;
        {
            UnwindLock l(lock_);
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
            UnwindLock l(lock_);
            dropped.swap(items_);
        }
        return S_OK;
    }
    HRESULT WINAPI SetUINT32(const GUID &k, UINT value) override { Value v; v.vt = T_UINT32; v.u32 = value; return set(k, v); }
    HRESULT WINAPI SetUINT64(const GUID &k, ULONGLONG value) override { Value v; v.vt = T_UINT64; v.u64 = value; return set(k, v); }
    HRESULT WINAPI SetDouble(const GUID &k, double value) override { Value v; v.vt = T_DOUBLE; v.d = value; return set(k, v); }
    HRESULT WINAPI SetGUID(const GUID &k, const GUID &value) override
    {
        const GUID *pv = tt_refiid_ptr(value);
        if (!pv || !tt_mem_readable(pv, sizeof(GUID))) return E_POINTER;
        Value v; v.vt = T_GUID; v.g = *pv; return set(k, v);
    }
    HRESULT WINAPI SetString(const GUID &k, const WCHAR *value) override
    {
        if (!value) return E_INVALIDARG;
        Value v; v.vt = T_STRING;
        size_t n = (tt_wcslen(value) + 1) * 2;
        v.bytes.assign((const uint8_t *)value, (const uint8_t *)value + n);
        return set(k, v);
    }
    HRESULT WINAPI SetBlob(const GUID &k, const BYTE *buf, UINT size) override
    {
        if (!buf && size) return E_INVALIDARG;
        Value v; v.vt = T_BLOB;
        if (size) v.bytes.assign(buf, buf + size);
        return set(k, v);
    }
    HRESULT WINAPI SetUnknown(const GUID &k, tt::IUnknown *unk) override
    {
        Value v;
        v.vt = T_UNKNOWN;
        if (unk) {
            unk->AddRef();
            v.unk_box = UnkBox::adopt(unk);
            if (!v.unk_box) return E_OUTOFMEMORY;
        } else {
            v.unk_box = nullptr;
        }
        return set(k, v);
    }
    HRESULT WINAPI LockStore() override { return tt_mf_attr_lock(&lock_); }
    HRESULT WINAPI UnlockStore() override { return tt_mf_attr_unlock(&lock_); }
    HRESULT WINAPI GetCount(UINT *count) override
    {
        if (!count) return E_POINTER;
        UINT n = 0;
        {
            UnwindLock l(lock_);
            n = (UINT)items_.size();
        }
        *count = n;
        return S_OK;
    }
    HRESULT WINAPI GetItemByIndex(UINT index, GUID *key, PROPVARIANT *value) override
    {
        GUID k_out = {};
        Value copy;
        {
            UnwindLock l(lock_);
            if (index >= items_.size()) return E_INVALIDARG;
            k_out = items_[index].first;
            if (value) copy = items_[index].second;
        }
        if (key) *key = k_out;
        if (!value) return S_OK;
        return to_prop(copy, value);
    }
    HRESULT WINAPI CopyAllItems(IMFAttributes_ *dest) override
    {
        if (!dest) return E_POINTER;
        if (dest == static_cast<IMFAttributes_ *>(this)) return S_OK;
        std::vector<std::pair<GUID, Value>> snap;
        {
            UnwindLock l(lock_);
            snap = items_;
        }
        dest->DeleteAllItems();
        for (auto &i : snap) {
            PROPVARIANT pv;
            if (to_prop(i.second, &pv) < 0) return E_OUTOFMEMORY;
            dest->SetItem(i.first, pv);
            ((LONG (WINAPI *)(PROPVARIANT *))tt_builtin_lookup("ole32", "PropVariantClear"))(&pv);
        }
        return S_OK;
    }
};

/* IMFMediaEventGenerator on an event queue (sources, streams, sessions, stream sinks) */
template <class Derived, class I> class EventGen : public tt::Com<Derived, I> {
protected:
    IMFMediaEventQueue_ *queue_ = nullptr;
public:
    EventGen() { tt_mf_create_event_queue(&queue_); }
    ~EventGen() { queue_->Shutdown(); queue_->Release(); }
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override { return queue_->GetEvent(flags, ev); }
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) override { return queue_->BeginGetEvent(cb, state); }
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) override { return queue_->EndGetEvent(result, ev); }
    HRESULT WINAPI QueueEvent(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) override
    { return queue_->QueueEventParamVar(type, ext, status, value); }
    HRESULT event(MediaEventType type, HRESULT status = S_OK, const PROPVARIANT *value = nullptr)
    { static const GUID null = {}; return queue_->QueueEventParamVar(type, null, status, value); }
    HRESULT event_unk(MediaEventType type, tt::IUnknown *unk) { static const GUID null = {}; return queue_->QueueEventParamUnk(type, null, S_OK, unk); }
    HRESULT event_i8(MediaEventType type, LONGLONG v)
    {
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_I8; pv.hVal = v;
        return event(type, S_OK, &pv);
    }
};

inline void prop_clear(PROPVARIANT *pv) { ((LONG (WINAPI *)(PROPVARIANT *))tt_builtin_lookup("ole32", "PropVariantClear"))(pv); }
inline HRESULT prop_copy(PROPVARIANT *dst, const PROPVARIANT *src) { return ((HRESULT (WINAPI *)(PROPVARIANT *, const PROPVARIANT *))tt_builtin_lookup("ole32", "PropVariantCopy"))(dst, src); }
} // namespace tt_mfattr
