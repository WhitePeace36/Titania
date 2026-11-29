/*
 * Media Foundation platform (mfplat.dll): MFStartup/MFShutdown, attribute stores, media types (and
 * WAVEFORMATEX conversion), memory buffers, samples, async results and work items, event queues and
 * media events, MFT registration in the registry, the legacy IMediaBuffer wrapper; propsys's
 * PropVariantTo* conversions. The source reader (mfreadwrite) is src/mfreader.cpp.
 *
 * Work items run on threads from the thread pool (Windows threads), as MF's standard queues do.
 */
#include "mf.h"
#include <pthread.h>
#include <math.h>
#include <string>
#include <vector>

static void *co_alloc(size_t n) { return tt_heap_alloc(n, false); }
static bool guid_eq(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }

/* ================================================================== startup */

static int startups;
bool tt_mf_started(void) { return __atomic_load_n(&startups, __ATOMIC_ACQUIRE) > 0; }
static WINAPI HRESULT tt_MFStartup(ULONG version, DWORD flags)
{
    (void)flags;
    if ((version & 0xFFFF) != 0x0070 || ((version >> 16) != 1 && (version >> 16) != 2)) return MF_E_BAD_STARTUP_VERSION;
    __atomic_add_fetch(&startups, 1, __ATOMIC_ACQ_REL);
    return S_OK;
}
static WINAPI HRESULT tt_MFShutdown(void)
{
    int s = __atomic_load_n(&startups, __ATOMIC_ACQUIRE);
    if (s > 0) __atomic_sub_fetch(&startups, 1, __ATOMIC_ACQ_REL);
    return S_OK;
}
static WINAPI HRESULT tt_MFLockPlatform(void) { __atomic_add_fetch(&startups, 1, __ATOMIC_ACQ_REL); return S_OK; }
static WINAPI HRESULT tt_MFUnlockPlatform(void) { return tt_MFShutdown(); }

/* ================================================================== attributes */

namespace {

enum : DWORD { T_UINT32 = VT_UI4, T_UINT64 = VT_UI8, T_DOUBLE = VT_R8, T_GUID = VT_CLSID, T_STRING = VT_LPWSTR,
               T_BLOB = VT_VECTOR | VT_UI1, T_UNKNOWN = VT_UNKNOWN };

struct Value {
    DWORD vt = 0;
    union { UINT u32; ULONGLONG u64; double d; GUID g; tt::IUnknown *unk; };
    std::vector<uint8_t> bytes;   /* strings (UTF-16 with NUL) and blobs */
    Value() : u64(0) {}
    Value(const Value &o) : vt(o.vt), bytes(o.bytes) { memcpy(&g, &o.g, sizeof g); if (vt == T_UNKNOWN && unk) unk->AddRef(); }
    Value &operator=(const Value &o) { if (this != &o) { clear(); vt = o.vt; bytes = o.bytes; memcpy(&g, &o.g, sizeof g); if (vt == T_UNKNOWN && unk) unk->AddRef(); } return *this; }
    ~Value() { clear(); }
    void clear() { if (vt == T_UNKNOWN && unk) unk->Release(); vt = 0; bytes.clear(); }
    bool operator==(const Value &o) const
    {
        if (vt != o.vt) return false;
        switch (vt) {
        case T_UINT32: return u32 == o.u32;
        case T_UINT64: return u64 == o.u64;
        case T_DOUBLE: return d == o.d;
        case T_GUID: return guid_eq(g, o.g);
        case T_UNKNOWN: return unk == o.unk;
        default: return bytes == o.bytes;
        }
    }
};
/* PROPVARIANT -> Value; false for types attribute stores do not hold */
bool from_prop(const PROPVARIANT &p, Value *v)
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
    case VT_UNKNOWN: v->vt = T_UNKNOWN; v->unk = (tt::IUnknown *)p.punkVal; if (v->unk) v->unk->AddRef(); return true;
    }
    return false;
}
void to_prop(const Value &v, PROPVARIANT *p)
{
    memset(p, 0, sizeof *p);
    p->vt = (USHORT)v.vt;
    switch (v.vt) {
    case T_UINT32: p->ulVal = v.u32; break;
    case T_UINT64: p->uhVal = v.u64; break;
    case T_DOUBLE: p->dblVal = v.d; break;
    case T_GUID: p->puuid = (GUID *)co_alloc(sizeof(GUID)); *p->puuid = v.g; break;
    case T_STRING: p->pwszVal = (WCHAR *)co_alloc(v.bytes.size()); memcpy(p->pwszVal, v.bytes.data(), v.bytes.size()); break;
    case T_BLOB: p->blob.cbSize = (ULONG)v.bytes.size(); p->blob.pBlobData = (BYTE *)co_alloc(v.bytes.size() ? v.bytes.size() : 1); memcpy(p->blob.pBlobData, v.bytes.data(), v.bytes.size()); break;
    case T_UNKNOWN: p->punkVal = v.unk; if (v.unk) v.unk->AddRef(); break;
    }
}

/* the attribute store behind every IMFAttributes-derived object */
template <class Derived, class I> class Attributes : public tt::Com<Derived, I> {
protected:
    pthread_mutex_t lock_ = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    std::vector<std::pair<GUID, Value>> items_;
    Value *find(const GUID &k) { for (auto &i : items_) if (guid_eq(i.first, k)) return &i.second; return nullptr; }
    HRESULT get(const GUID &k, DWORD vt, Value *out)
    {
        tt::ScopedLock l(lock_);
        Value *v = find(k);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (v->vt != vt) return MF_E_INVALIDTYPE;
        *out = *v;
        return S_OK;
    }
    HRESULT set(const GUID &k, const Value &v)
    {
        tt::ScopedLock l(lock_);
        if (Value *e = find(k)) *e = v; else items_.push_back({ k, v });
        return S_OK;
    }
public:
    HRESULT WINAPI GetItem(const GUID &k, PROPVARIANT *value) override
    {
        tt::ScopedLock l(lock_);
        Value *v = find(k);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        if (value) to_prop(*v, value);
        return S_OK;
    }
    HRESULT WINAPI GetItemType(const GUID &k, DWORD *type) override
    {
        if (!type) return E_POINTER;
        tt::ScopedLock l(lock_);
        Value *v = find(k);
        if (!v) return MF_E_ATTRIBUTENOTFOUND;
        *type = v->vt;
        return S_OK;
    }
    HRESULT WINAPI CompareItem(const GUID &k, const PROPVARIANT &value, BOOL *result) override
    {
        if (!result) return E_POINTER;
        Value want;
        tt::ScopedLock l(lock_);
        Value *v = find(k);
        *result = v && from_prop(value, &want) && *v == want;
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
        *out = (WCHAR *)co_alloc(v.bytes.size());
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
        *out = (BYTE *)co_alloc(v.bytes.size() ? v.bytes.size() : 1);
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
        return v.unk ? v.unk->QueryInterface(iid, out) : E_NOINTERFACE;
    }
    HRESULT WINAPI SetItem(const GUID &k, const PROPVARIANT &value) override { Value v; if (!from_prop(value, &v)) return MF_E_INVALIDTYPE; return set(k, v); }
    HRESULT WINAPI DeleteItem(const GUID &k) override
    {
        tt::ScopedLock l(lock_);
        for (size_t i = 0; i < items_.size(); i++) if (guid_eq(items_[i].first, k)) { items_.erase(items_.begin() + (long)i); break; }
        return S_OK;
    }
    HRESULT WINAPI DeleteAllItems() override { tt::ScopedLock l(lock_); items_.clear(); return S_OK; }
    HRESULT WINAPI SetUINT32(const GUID &k, UINT value) override { Value v; v.vt = T_UINT32; v.u32 = value; return set(k, v); }
    HRESULT WINAPI SetUINT64(const GUID &k, ULONGLONG value) override { Value v; v.vt = T_UINT64; v.u64 = value; return set(k, v); }
    HRESULT WINAPI SetDouble(const GUID &k, double value) override { Value v; v.vt = T_DOUBLE; v.d = value; return set(k, v); }
    HRESULT WINAPI SetGUID(const GUID &k, const GUID &value) override { Value v; v.vt = T_GUID; v.g = value; return set(k, v); }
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
    HRESULT WINAPI SetUnknown(const GUID &k, tt::IUnknown *unk) override { Value v; v.vt = T_UNKNOWN; v.unk = unk; if (unk) unk->AddRef(); return set(k, v); }
    HRESULT WINAPI LockStore() override { pthread_mutex_lock(&lock_); return S_OK; }
    HRESULT WINAPI UnlockStore() override { pthread_mutex_unlock(&lock_); return S_OK; }
    HRESULT WINAPI GetCount(UINT *count) override { if (!count) return E_POINTER; tt::ScopedLock l(lock_); *count = (UINT)items_.size(); return S_OK; }
    HRESULT WINAPI GetItemByIndex(UINT index, GUID *key, PROPVARIANT *value) override
    {
        tt::ScopedLock l(lock_);
        if (index >= items_.size()) return E_INVALIDARG;
        if (key) *key = items_[index].first;
        if (value) to_prop(items_[index].second, value);
        return S_OK;
    }
    HRESULT WINAPI CopyAllItems(IMFAttributes_ *dest) override
    {
        if (!dest) return E_POINTER;
        tt::ScopedLock l(lock_);
        dest->DeleteAllItems();
        for (auto &i : items_) { PROPVARIANT pv; to_prop(i.second, &pv); dest->SetItem(i.first, pv); ((LONG (WINAPI *)(PROPVARIANT *))tt_builtin_lookup("ole32", "PropVariantClear"))(&pv); }
        return S_OK;
    }
};

class AttributeStore final : public Attributes<AttributeStore, IMFAttributes_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes }); }
};

class MediaType final : public Attributes<MediaType, IMFMediaType_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFMediaType }); }
    HRESULT WINAPI GetMajorType(GUID *major) override { if (!major) return E_POINTER; return GetGUID(MF_MT_MAJOR_TYPE, major); }
    HRESULT WINAPI IsCompressedFormat(BOOL *compressed) override
    {
        if (!compressed) return E_POINTER;
        UINT v = 0;
        if (GetUINT32(MF_MT_COMPRESSED, &v) >= 0) { *compressed = v != 0; return S_OK; }
        *compressed = !(GetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, &v) >= 0 && v);
        return S_OK;
    }
    HRESULT WINAPI IsEqual(IMFMediaType_ *other, DWORD *flags) override
    {
        if (!other || !flags) return E_POINTER;
        *flags = 0;
        GUID a, b;
        if (GetGUID(MF_MT_MAJOR_TYPE, &a) < 0 || other->GetGUID(MF_MT_MAJOR_TYPE, &b) < 0) return E_INVALIDARG;
        if (guid_eq(a, b)) *flags |= 1;   /* MF_MEDIATYPE_EQUAL_MAJOR_TYPES */
        bool sa = GetGUID(MF_MT_SUBTYPE, &a) >= 0, sb = other->GetGUID(MF_MT_SUBTYPE, &b) >= 0;
        if (sa == sb && (!sa || guid_eq(a, b))) *flags |= 2;   /* FORMAT_TYPES */
        /* format data: every item but the user data matches both ways */
        auto data_match = [&](IMFAttributes_ *x, IMFAttributes_ *y) {
            UINT n = 0; x->GetCount(&n);
            for (UINT i = 0; i < n; i++) {
                GUID k; PROPVARIANT pv; BOOL eq = FALSE;
                x->GetItemByIndex(i, &k, &pv);
                if (!guid_eq(k, MF_MT_USER_DATA)) y->CompareItem(k, pv, &eq); else eq = TRUE;
                ((LONG (WINAPI *)(PROPVARIANT *))tt_builtin_lookup("ole32", "PropVariantClear"))(&pv);
                if (!eq) return false;
            }
            return true;
        };
        if (data_match(this, other) && data_match(other, this)) *flags |= 4;   /* FORMAT_DATA */
        UINT la = 0, lb = 0;
        bool ua = GetBlobSize(MF_MT_USER_DATA, &la) >= 0, ub = other->GetBlobSize(MF_MT_USER_DATA, &lb) >= 0;
        if (ua == ub) {
            bool same = !ua;
            if (ua && la == lb) {
                std::vector<BYTE> x(la ? la : 1), y(lb ? lb : 1);
                GetBlob(MF_MT_USER_DATA, x.data(), la, nullptr); other->GetBlob(MF_MT_USER_DATA, y.data(), lb, nullptr);
                same = !memcmp(x.data(), y.data(), la);
            }
            if (same) *flags |= 8;   /* FORMAT_USER_DATA */
        }
        return *flags == 15 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetRepresentation(GUID, void **out) override { if (out) *out = nullptr; return MF_E_UNSUPPORTED_REPRESENTATION; }
    HRESULT WINAPI FreeRepresentation(GUID, void *) override { return MF_E_UNSUPPORTED_REPRESENTATION; }
};

/* ================================================================== buffers and samples */

class MemoryBuffer final : public tt::Com<MemoryBuffer, IMFMediaBuffer_> {
    uint8_t *raw_, *data_;
    DWORD max_, cur_ = 0;
public:
    MemoryBuffer(DWORD max, DWORD align)
    {
        raw_ = (uint8_t *)calloc(1, (size_t)max + align + 1);
        data_ = (uint8_t *)(((uintptr_t)raw_ + align) & ~(uintptr_t)align);
        max_ = max;
    }
    ~MemoryBuffer() { free(raw_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaBuffer }); }
    HRESULT WINAPI Lock(BYTE **data, DWORD *max, DWORD *cur) override
    {
        if (!data) return E_INVALIDARG;
        *data = data_;
        if (max) *max = max_;
        if (cur) *cur = cur_;
        return S_OK;
    }
    HRESULT WINAPI Unlock() override { return S_OK; }
    HRESULT WINAPI GetCurrentLength(DWORD *len) override { if (!len) return E_INVALIDARG; *len = cur_; return S_OK; }
    HRESULT WINAPI SetCurrentLength(DWORD len) override { if (len > max_) return E_INVALIDARG; cur_ = len; return S_OK; }
    HRESULT WINAPI GetMaxLength(DWORD *len) override { if (!len) return E_INVALIDARG; *len = max_; return S_OK; }
};

class Sample final : public Attributes<Sample, IMFSample_> {
    DWORD flags_ = 0;
    LONGLONG time_ = 0, duration_ = 0;
    bool has_time_ = false, has_duration_ = false;
    std::vector<IMFMediaBuffer_ *> buffers_;
public:
    ~Sample() { for (auto *b : buffers_) b->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFSample }); }
    HRESULT WINAPI GetSampleFlags(DWORD *flags) override { if (!flags) return E_POINTER; *flags = flags_; return S_OK; }
    HRESULT WINAPI SetSampleFlags(DWORD flags) override { flags_ = flags; return S_OK; }
    HRESULT WINAPI GetSampleTime(LONGLONG *t) override { if (!t) return E_POINTER; if (!has_time_) return MF_E_NO_SAMPLE_TIMESTAMP; *t = time_; return S_OK; }
    HRESULT WINAPI SetSampleTime(LONGLONG t) override { time_ = t; has_time_ = true; return S_OK; }
    HRESULT WINAPI GetSampleDuration(LONGLONG *d) override { if (!d) return E_POINTER; if (!has_duration_) return MF_E_NO_SAMPLE_DURATION; *d = duration_; return S_OK; }
    HRESULT WINAPI SetSampleDuration(LONGLONG d) override { duration_ = d; has_duration_ = true; return S_OK; }
    HRESULT WINAPI GetBufferCount(DWORD *n) override { if (!n) return E_INVALIDARG; tt::ScopedLock l(lock_); *n = (DWORD)buffers_.size(); return S_OK; }
    HRESULT WINAPI GetBufferByIndex(DWORD i, IMFMediaBuffer_ **out) override
    {
        if (!out) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        *out = nullptr;
        if (i >= buffers_.size()) return E_INVALIDARG;
        *out = buffers_[i]; (*out)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI ConvertToContiguousBuffer(IMFMediaBuffer_ **out) override
    {
        tt::ScopedLock l(lock_);
        if (out) *out = nullptr;
        if (buffers_.empty()) return E_UNEXPECTED_;
        if (buffers_.size() > 1) {   /* one buffer with everything, replacing the others */
            DWORD total = 0;
            GetTotalLength(&total);
            IMFMediaBuffer_ *b = new MemoryBuffer(total, 15);
            CopyToBuffer(b);
            for (auto *x : buffers_) x->Release();
            buffers_.assign(1, b);
        }
        if (out) { *out = buffers_[0]; (*out)->AddRef(); }
        return S_OK;
    }
    HRESULT WINAPI AddBuffer(IMFMediaBuffer_ *b) override { if (!b) return E_INVALIDARG; tt::ScopedLock l(lock_); b->AddRef(); buffers_.push_back(b); return S_OK; }
    HRESULT WINAPI RemoveBufferByIndex(DWORD i) override
    {
        tt::ScopedLock l(lock_);
        if (i >= buffers_.size()) return E_INVALIDARG;
        buffers_[i]->Release();
        buffers_.erase(buffers_.begin() + i);
        return S_OK;
    }
    HRESULT WINAPI RemoveAllBuffers() override { tt::ScopedLock l(lock_); for (auto *b : buffers_) b->Release(); buffers_.clear(); return S_OK; }
    HRESULT WINAPI GetTotalLength(DWORD *len) override
    {
        if (!len) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        DWORD t = 0;
        for (auto *b : buffers_) { DWORD n = 0; b->GetCurrentLength(&n); t += n; }
        *len = t;
        return S_OK;
    }
    HRESULT WINAPI CopyToBuffer(IMFMediaBuffer_ *dst) override
    {
        if (!dst) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        DWORD total = 0, max = 0;
        GetTotalLength(&total);
        BYTE *out;
        dst->Lock(&out, &max, nullptr);
        if (total > max) { dst->Unlock(); return MF_E_BUFFERTOOSMALL; }
        DWORD off = 0;
        for (auto *b : buffers_) {
            BYTE *p; DWORD n = 0;
            b->Lock(&p, nullptr, &n);
            memcpy(out + off, p, n);
            b->Unlock();
            off += n;
        }
        dst->Unlock();
        dst->SetCurrentLength(total);
        return S_OK;
    }
};

/* ================================================================== async results and work items */

class AsyncResult final : public tt::Com<AsyncResult, IMFAsyncResult_> {
public:
    tt::IUnknown *object, *state;
    IMFAsyncCallback_ *callback;
    HRESULT status = S_OK;
    AsyncResult(tt::IUnknown *o, IMFAsyncCallback_ *cb, tt::IUnknown *s) : object(o), state(s), callback(cb)
    { if (o) o->AddRef(); if (s) s->AddRef(); if (cb) cb->AddRef(); }
    ~AsyncResult() { if (object) object->Release(); if (state) state->Release(); if (callback) callback->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAsyncResult }); }
    HRESULT WINAPI GetState(tt::IUnknown **s) override { if (!s) return E_INVALIDARG; *s = state; if (!state) return E_POINTER; state->AddRef(); return S_OK; }
    HRESULT WINAPI GetStatus() override { return status; }
    HRESULT WINAPI SetStatus(HRESULT hr) override { status = hr; return S_OK; }
    HRESULT WINAPI GetObject(tt::IUnknown **o) override { if (!o) return E_INVALIDARG; *o = object; if (!object) return E_POINTER; object->AddRef(); return S_OK; }
    tt::IUnknown *WINAPI GetStateNoAddRef() override { return state; }
};

struct Work { void (*fn)(void *); void *ctx; };
WINAPI DWORD work_thunk(void *p)
{
    Work *w = (Work *)p;
    w->fn(w->ctx);
    delete w;
    return 0;
}
void invoke_result(void *p)
{
    AsyncResult *r = (AsyncResult *)p;
    if (r->callback) r->callback->Invoke(r);
    r->Release();
}

/* work queues allocated by the application; the standard ones always exist */
pthread_mutex_t queues_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<DWORD> user_queues;
DWORD next_queue = 0x100;
bool queue_valid(DWORD q)
{
    if (q <= 7 || q == 0xFFFFFFFF /* MFASYNC_CALLBACK_QUEUE_ALL */) return true;
    tt::ScopedLock l(queues_lock);
    for (DWORD u : user_queues) if (u == q) return true;
    return false;
}

}   /* namespace */

void tt_mf_queue_work(void (*fn)(void *), void *ctx)
{
    typedef BOOL (WINAPI *quwi_t)(DWORD (WINAPI *)(void *), void *, ULONG);
    static quwi_t quwi;
    if (!quwi) quwi = (quwi_t)tt_builtin_lookup("kernel32", "QueueUserWorkItem");
    Work *w = new Work{ fn, ctx };
    if (!quwi || !quwi(work_thunk, w, 0)) { fn(ctx); delete w; }
}

HRESULT tt_mf_create_media_type(IMFMediaType_ **out) { if (!out) return E_POINTER; *out = new MediaType; return S_OK; }
HRESULT tt_mf_create_sample(IMFSample_ **out) { if (!out) return E_POINTER; *out = new Sample; return S_OK; }
HRESULT tt_mf_create_memory_buffer(DWORD max, IMFMediaBuffer_ **out) { if (!out) return E_POINTER; *out = new MemoryBuffer(max, 15); return S_OK; }

static WINAPI HRESULT tt_MFCreateAttributes(IMFAttributes_ **out, UINT size) { (void)size; if (!out) return E_POINTER; *out = new AttributeStore; return S_OK; }
static WINAPI HRESULT tt_MFCreateMediaType(IMFMediaType_ **out) { return tt_mf_create_media_type(out); }
static WINAPI HRESULT tt_MFCreateSample(IMFSample_ **out) { return tt_mf_create_sample(out); }
static WINAPI HRESULT tt_MFCreateMemoryBuffer(DWORD max, IMFMediaBuffer_ **out) { return tt_mf_create_memory_buffer(max, out); }
static WINAPI HRESULT tt_MFCreateAlignedMemoryBuffer(DWORD max, DWORD align, IMFMediaBuffer_ **out)
{
    if (!out) return E_POINTER;
    if (align & (align + 1)) return E_INVALIDARG;   /* MF_xBYTE_ALIGNMENT: 2^n - 1 */
    *out = new MemoryBuffer(max, align < 15 ? 15 : align);
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateAsyncResult(tt::IUnknown *obj, IMFAsyncCallback_ *cb, tt::IUnknown *state, IMFAsyncResult_ **out)
{
    if (!out) return E_INVALIDARG;
    *out = new AsyncResult(obj, cb, state);
    return S_OK;
}
static WINAPI HRESULT tt_MFInvokeCallback(IMFAsyncResult_ *result)
{
    if (!result) return E_INVALIDARG;
    AsyncResult *r = (AsyncResult *)result;   /* only ours carry a callback */
    if (!r->callback) return E_INVALIDARG;
    r->AddRef();
    tt_mf_queue_work(invoke_result, r);
    return S_OK;
}
static WINAPI HRESULT tt_MFPutWorkItem(DWORD queue, IMFAsyncCallback_ *cb, tt::IUnknown *state)
{
    if (!cb) return E_INVALIDARG;
    if (!queue_valid(queue)) return MF_E_INVALID_WORKQUEUE;
    AsyncResult *r = new AsyncResult(nullptr, cb, state);
    tt_mf_queue_work(invoke_result, r);
    return S_OK;
}
static WINAPI HRESULT tt_MFPutWorkItem2(DWORD queue, LONG priority, IMFAsyncCallback_ *cb, tt::IUnknown *state) { (void)priority; return tt_MFPutWorkItem(queue, cb, state); }
static WINAPI HRESULT tt_MFPutWorkItemEx(DWORD queue, IMFAsyncResult_ *result)
{
    if (!result) return E_INVALIDARG;
    if (!queue_valid(queue)) return MF_E_INVALID_WORKQUEUE;
    return tt_MFInvokeCallback(result);
}
static WINAPI HRESULT tt_MFAllocateWorkQueue(DWORD *queue)
{
    if (!queue) return E_INVALIDARG;
    tt::ScopedLock l(queues_lock);
    *queue = next_queue++;
    user_queues.push_back(*queue);
    return S_OK;
}
static WINAPI HRESULT tt_MFAllocateWorkQueueEx(int type, DWORD *queue) { (void)type; return tt_MFAllocateWorkQueue(queue); }
static WINAPI HRESULT tt_MFUnlockWorkQueue(DWORD queue)
{
    tt::ScopedLock l(queues_lock);
    for (size_t i = 0; i < user_queues.size(); i++) if (user_queues[i] == queue) { user_queues.erase(user_queues.begin() + (long)i); return S_OK; }
    return queue <= 7 ? S_OK : MF_E_INVALID_WORKQUEUE;
}
static WINAPI HRESULT tt_MFLockWorkQueue(DWORD queue) { return queue_valid(queue) ? S_OK : MF_E_INVALID_WORKQUEUE; }

/* ================================================================== events */

namespace {
class MediaEvent final : public Attributes<MediaEvent, IMFMediaEvent_> {
public:
    MediaEventType type; GUID ext; HRESULT status; Value value;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAttributes, &IID_IMFMediaEvent }); }
    HRESULT WINAPI GetType(MediaEventType *t) override { if (!t) return E_POINTER; *t = type; return S_OK; }
    HRESULT WINAPI GetExtendedType(GUID *e) override { if (!e) return E_POINTER; *e = ext; return S_OK; }
    HRESULT WINAPI GetStatus(HRESULT *s) override { if (!s) return E_POINTER; *s = status; return S_OK; }
    HRESULT WINAPI GetValue(PROPVARIANT *v) override { if (!v) return E_POINTER; if (value.vt) to_prop(value, v); else memset(v, 0, sizeof *v); return S_OK; }
};

class EventQueue final : public tt::Com<EventQueue, IMFMediaEventQueue_> {
    pthread_mutex_t m_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c_ = PTHREAD_COND_INITIALIZER;
    std::vector<IMFMediaEvent_ *> events_;
    AsyncResult *waiting_ = nullptr;   /* a BeginGetEvent that has no event yet */
    bool shutdown_ = false;
    /* hand the first event to the pending BeginGetEvent (lock held); returns the result to invoke */
    AsyncResult *complete_locked()
    {
        if (!waiting_ || events_.empty()) return nullptr;
        AsyncResult *r = waiting_;
        waiting_ = nullptr;
        r->object = events_.front();   /* the reference moves into the result */
        events_.erase(events_.begin());
        return r;
    }
public:
    ~EventQueue() { for (auto *e : events_) e->Release(); if (waiting_) waiting_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaEventQueue }); }
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override
    {
        if (!ev) return E_POINTER;
        *ev = nullptr;
        tt::ScopedLock l(m_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (waiting_) return MF_E_MULTIPLE_BEGIN;
        while (events_.empty()) {
            if (flags & 1 /* MF_EVENT_FLAG_NO_WAIT */) return MF_E_NO_EVENTS_AVAILABLE;
            pthread_cond_wait(&c_, &m_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        *ev = events_.front();
        events_.erase(events_.begin());
        return S_OK;
    }
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (!cb) return E_INVALIDARG;
        AsyncResult *r;
        {
            tt::ScopedLock l(m_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (waiting_) return MF_E_MULTIPLE_BEGIN;
            waiting_ = new AsyncResult(nullptr, cb, state);
            r = complete_locked();
        }
        if (r) tt_mf_queue_work(invoke_result, r);
        return S_OK;
    }
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *result, IMFMediaEvent_ **ev) override
    {
        if (!result || !ev) return E_POINTER;
        *ev = nullptr;
        tt::IUnknown *o = nullptr;
        if (result->GetObject(&o) < 0 || !o) return E_INVALIDARG;
        HRESULT hr = o->QueryInterface(IID_IMFMediaEvent, (void **)ev);
        o->Release();
        return hr;
    }
    HRESULT WINAPI QueueEvent(IMFMediaEvent_ *ev) override
    {
        if (!ev) return E_POINTER;
        AsyncResult *r;
        {
            tt::ScopedLock l(m_);
            if (shutdown_) return MF_E_SHUTDOWN;
            ev->AddRef();
            events_.push_back(ev);
            pthread_cond_broadcast(&c_);
            r = complete_locked();
        }
        if (r) tt_mf_queue_work(invoke_result, r);
        return S_OK;
    }
    HRESULT WINAPI QueueEventParamVar(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value) override
    {
        IMFMediaEvent_ *e;
        HRESULT hr = tt_mf_create_media_event(type, ext, status, value, &e);
        if (hr < 0) return hr;
        hr = QueueEvent(e);
        e->Release();
        return hr;
    }
    HRESULT WINAPI QueueEventParamUnk(MediaEventType type, const GUID &ext, HRESULT status, tt::IUnknown *unk) override
    {
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_UNKNOWN; pv.punkVal = unk;
        return QueueEventParamVar(type, ext, status, &pv);
    }
    HRESULT WINAPI Shutdown() override
    {
        AsyncResult *r = nullptr;
        {
            tt::ScopedLock l(m_);
            if (shutdown_) return S_OK;
            shutdown_ = true;
            for (auto *e : events_) e->Release();
            events_.clear();
            r = waiting_; waiting_ = nullptr;
            pthread_cond_broadcast(&c_);
        }
        if (r) { r->status = MF_E_SHUTDOWN; tt_mf_queue_work(invoke_result, r); }
        return S_OK;
    }
};
}   /* namespace */

HRESULT tt_mf_create_media_event(MediaEventType type, const GUID &ext, HRESULT status, const PROPVARIANT *value, IMFMediaEvent_ **out)
{
    if (!out) return E_INVALIDARG;
    MediaEvent *e = new MediaEvent;
    e->type = type; e->ext = ext; e->status = status;
    if (value && value->vt) from_prop(*value, &e->value);
    *out = e;
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateMediaEvent(MediaEventType type, const GUID *ext, HRESULT status, const PROPVARIANT *value, IMFMediaEvent_ **out)
{
    static const GUID null = {};
    return tt_mf_create_media_event(type, ext ? *ext : null, status, value, out);
}
static WINAPI HRESULT tt_MFCreateEventQueue(IMFMediaEventQueue_ **out) { if (!out) return E_INVALIDARG; *out = new EventQueue; return S_OK; }

/* ================================================================== audio formats */

namespace {
#pragma pack(push, 2)
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
struct WAVEFORMATEXTENSIBLE_ { WAVEFORMATEX_ Format; WORD wValidBitsPerSample; DWORD dwChannelMask; GUID SubFormat; };
#pragma pack(pop)
const GUID media_subtype_base = { 0, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
}

static WINAPI HRESULT tt_MFInitMediaTypeFromWaveFormatEx(IMFMediaType_ *type, const WAVEFORMATEX_ *wfx, UINT size)
{
    if (!type || !wfx || size < sizeof(WAVEFORMATEX_) - 2) return E_INVALIDARG;
    GUID sub = media_subtype_base;
    sub.d1 = wfx->wFormatTag;
    bool ext = wfx->wFormatTag == 0xFFFE /* WAVE_FORMAT_EXTENSIBLE */;
    if (ext) { if (size < sizeof(WAVEFORMATEXTENSIBLE_)) return E_INVALIDARG; sub = ((const WAVEFORMATEXTENSIBLE_ *)wfx)->SubFormat; }
    type->DeleteAllItems();
    type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
    type->SetGUID(MF_MT_SUBTYPE, sub);
    type->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, wfx->nChannels);
    type->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, wfx->nSamplesPerSec);
    type->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, wfx->nAvgBytesPerSec);
    type->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, wfx->nBlockAlign);
    if (wfx->wBitsPerSample) type->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, wfx->wBitsPerSample);
    if (ext) {
        const WAVEFORMATEXTENSIBLE_ *x = (const WAVEFORMATEXTENSIBLE_ *)wfx;
        type->SetUINT32(MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, x->wValidBitsPerSample);
        type->SetUINT32(MF_MT_AUDIO_CHANNEL_MASK, x->dwChannelMask);
    } else type->SetUINT32(MF_MT_AUDIO_PREFER_WAVEFORMATEX, 1);
    if (guid_eq(sub, MFAudioFormat_PCM) || guid_eq(sub, MFAudioFormat_Float)) type->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    size_t extra = ext ? sizeof(WAVEFORMATEXTENSIBLE_) - sizeof(WAVEFORMATEX_) : wfx->cbSize;
    if (!ext && wfx->cbSize && size >= sizeof(WAVEFORMATEX_) + wfx->cbSize) type->SetBlob(MF_MT_USER_DATA, (const BYTE *)(wfx + 1), (UINT)extra);
    return S_OK;
}
static WINAPI HRESULT tt_MFCreateWaveFormatExFromMFMediaType(IMFMediaType_ *type, WAVEFORMATEX_ **out, UINT *size, UINT flags)
{
    if (!type || !out) return E_INVALIDARG;
    *out = nullptr;
    GUID major, sub;
    if (type->GetGUID(MF_MT_MAJOR_TYPE, &major) < 0 || !guid_eq(major, MFMediaType_Audio)) return E_INVALIDARG;
    if (type->GetGUID(MF_MT_SUBTYPE, &sub) < 0) return E_INVALIDARG;
    UINT ch = 0, rate = 0, bits = 0, align = 0, bytes = 0, mask = 0, valid = 0;
    type->GetUINT32(MF_MT_AUDIO_NUM_CHANNELS, &ch);
    type->GetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
    type->GetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, &bits);
    if (type->GetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, &align) < 0) align = ch * bits / 8;
    if (type->GetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &bytes) < 0) bytes = align * rate;
    bool extensible = (flags & 1 /* MFWaveFormatExConvertFlag_ForceExtensible */) || ch > 2 || type->GetUINT32(MF_MT_AUDIO_CHANNEL_MASK, &mask) >= 0;
    if (!memcmp(&sub.d2, &media_subtype_base.d2, sizeof(GUID) - 4) && sub.d1 > 0xFFFF) extensible = true;
    UINT user = 0;
    type->GetBlobSize(MF_MT_USER_DATA, &user);
    UINT n = extensible ? sizeof(WAVEFORMATEXTENSIBLE_) : (UINT)sizeof(WAVEFORMATEX_) + user;
    WAVEFORMATEX_ *w = (WAVEFORMATEX_ *)co_alloc(n);
    memset(w, 0, n);
    w->nChannels = (WORD)ch; w->nSamplesPerSec = rate; w->nAvgBytesPerSec = bytes; w->nBlockAlign = (WORD)align; w->wBitsPerSample = (WORD)bits;
    if (extensible) {
        WAVEFORMATEXTENSIBLE_ *x = (WAVEFORMATEXTENSIBLE_ *)w;
        w->wFormatTag = 0xFFFE; w->cbSize = sizeof(WAVEFORMATEXTENSIBLE_) - sizeof(WAVEFORMATEX_);
        x->wValidBitsPerSample = (WORD)(type->GetUINT32(MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, &valid) >= 0 ? valid : bits);
        if (!mask) mask = ch == 1 ? 0x4 : ch == 2 ? 0x3 : ch == 6 ? 0x3F : ch == 8 ? 0x63F : (1u << ch) - 1;
        x->dwChannelMask = mask;
        x->SubFormat = sub;
    } else {
        w->wFormatTag = (WORD)sub.d1;
        w->cbSize = (WORD)user;
        if (user) type->GetBlob(MF_MT_USER_DATA, (BYTE *)(w + 1), user, nullptr);
    }
    *out = w;
    if (size) *size = n;
    return S_OK;
}

/* ================================================================== MFT registration */

static void reg_path(const GUID &clsid, WCHAR *out, size_t n, const char *prefix, const GUID *cat)
{
    char b[256];
    if (cat) snprintf(b, sizeof b, "%s\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", prefix,
                      cat->d1, cat->d2, cat->d3, cat->d4[0], cat->d4[1], cat->d4[2], cat->d4[3], cat->d4[4], cat->d4[5], cat->d4[6], cat->d4[7],
                      clsid.d1, clsid.d2, clsid.d3, clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3], clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7]);
    else snprintf(b, sizeof b, "%s\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", prefix,
                  clsid.d1, clsid.d2, clsid.d3, clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3], clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7]);
    tt_utf8_to_utf16(b, -1, out, (int)n);
}
struct MFT_REGISTER_TYPE_INFO_ { GUID guidMajorType, guidSubtype; };
static WINAPI HRESULT tt_MFTRegister(GUID clsid, GUID category, const WCHAR *name, UINT flags, UINT nin, const MFT_REGISTER_TYPE_INFO_ *in,
                                     UINT nout, const MFT_REGISTER_TYPE_INFO_ *out, IMFAttributes_ *attrs)
{
    (void)attrs;
    if ((nin && !in) || (nout && !out)) return E_INVALIDARG;
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    create_t create = (create_t)tt_builtin_lookup("advapi32", "RegCreateKeyExW");
    set_t setv = (set_t)tt_builtin_lookup("advapi32", "RegSetValueExW");
    close_t closek = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    WCHAR path[512];
    HANDLE k = nullptr;
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms", nullptr);
    if (create((HANDLE)(ULONG_PTR)0x80000002, path, 0, nullptr, 0, 0x20006, nullptr, &k, nullptr)) return E_FAIL;   /* HKLM, KEY_WRITE */
    static const WCHAR in_types[] = { 'I', 'n', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 }, out_types[] = { 'O', 'u', 't', 'p', 'u', 't', 'T', 'y', 'p', 'e', 's', 0 },
                       flagsv[] = { 'M', 'F', 'T', 'F', 'l', 'a', 'g', 's', 0 };
    if (name) setv(k, nullptr, 0, 1 /* REG_SZ */, (const BYTE *)name, (DWORD)(tt_wcslen(name) + 1) * 2);
    if (nin) setv(k, in_types, 0, 3 /* REG_BINARY */, (const BYTE *)in, nin * (DWORD)sizeof *in);
    if (nout) setv(k, out_types, 0, 3, (const BYTE *)out, nout * (DWORD)sizeof *out);
    setv(k, flagsv, 0, 4 /* REG_DWORD */, (const BYTE *)&flags, 4);
    closek(k);
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms\\Categories", &category);
    if (!create((HANDLE)(ULONG_PTR)0x80000002, path, 0, nullptr, 0, 0x20006, nullptr, &k, nullptr)) closek(k);
    return S_OK;
}
static WINAPI HRESULT tt_MFTUnregister(GUID clsid)
{
    typedef LONG (WINAPI *del_t)(HANDLE, const WCHAR *);
    del_t del = (del_t)tt_builtin_lookup("advapi32", "RegDeleteTreeW");
    WCHAR path[512];
    reg_path(clsid, path, 512, "Software\\Classes\\MediaFoundation\\Transforms", nullptr);
    LONG r = del ? del((HANDLE)(ULONG_PTR)0x80000002, path) : 2;
    return r == 0 ? S_OK : (HRESULT)(0x80070000 | (r & 0xFFFF));
}

/* ================================================================== the legacy IMediaBuffer (DMOs) */

namespace {
class LegacyBuffer final : public tt::Com<LegacyBuffer, IMediaBuffer_> {
    IMFMediaBuffer_ *buf_; DWORD offset_;
public:
    LegacyBuffer(IMFMediaBuffer_ *b, DWORD off) : buf_(b), offset_(off) { b->AddRef(); }
    ~LegacyBuffer() { buf_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_IMFMediaBuffer) return buf_->QueryInterface(iid, out);
        return qi(iid, out, { &IID_IMediaBuffer });
    }
    HRESULT WINAPI SetLength(DWORD len) override { DWORD max = 0; buf_->GetMaxLength(&max); if (len > max - offset_) return E_INVALIDARG; return buf_->SetCurrentLength(len + offset_); }
    HRESULT WINAPI GetMaxLength(DWORD *len) override { if (!len) return E_POINTER; DWORD max = 0; buf_->GetMaxLength(&max); *len = max - offset_; return S_OK; }
    HRESULT WINAPI GetBufferAndLength(BYTE **data, DWORD *len) override
    {
        if (!data && !len) return E_POINTER;
        BYTE *p; DWORD cur = 0;
        buf_->Lock(&p, nullptr, &cur);
        buf_->Unlock();
        if (data) *data = p + offset_;
        if (len) *len = cur > offset_ ? cur - offset_ : 0;
        return S_OK;
    }
};
}
static WINAPI HRESULT tt_MFCreateLegacyMediaBufferOnMFMediaBuffer(IMFSample_ *sample, IMFMediaBuffer_ *buf, DWORD offset, IMediaBuffer_ **out)
{
    (void)sample;
    if (!buf || !out) return E_INVALIDARG;
    DWORD max = 0;
    buf->GetMaxLength(&max);
    if (offset > max) return E_INVALIDARG;
    *out = new LegacyBuffer(buf, offset);
    return S_OK;
}
static WINAPI HRESULT tt_MFCalculateImageSize(const GUID *sub, UINT w, UINT h, UINT *size)
{
    if (!sub || !size) return E_INVALIDARG;
    *size = 0;
    UINT fcc = sub->d1;
    if (guid_eq(*sub, MFVideoFormat_RGB32) || guid_eq(*sub, MFVideoFormat_ARGB32)) *size = w * 4 * h;
    else if (guid_eq(*sub, MFVideoFormat_RGB24)) *size = ((w * 3 + 3) & ~3u) * h;
    else if (guid_eq(*sub, MFVideoFormat_YUY2)) *size = ((w + 1) & ~1u) * 2 * h;
    else if (guid_eq(*sub, MFVideoFormat_NV12) || guid_eq(*sub, MFVideoFormat_I420) || guid_eq(*sub, MFVideoFormat_IYUV) || guid_eq(*sub, MFVideoFormat_YV12))
        *size = w * h + 2 * (((w + 1) / 2) * ((h + 1) / 2));
    else { (void)fcc; return E_INVALIDARG; }
    return S_OK;
}

/* ================================================================== propsys: PropVariantTo* */

static HRESULT pv_to_i64(const PROPVARIANT *p, LONGLONG *out, bool *unsigned_big)
{
    *unsigned_big = false;
    switch (p->vt) {
    case VT_EMPTY: *out = 0; return S_OK;
    case VT_I1: *out = (signed char)p->ulVal; return S_OK;
    case VT_UI1: *out = (unsigned char)p->ulVal; return S_OK;
    case VT_I2: *out = (short)p->ulVal; return S_OK;
    case VT_UI2: *out = (unsigned short)p->ulVal; return S_OK;
    case VT_I4: case VT_INT: *out = p->lVal; return S_OK;
    case VT_UI4: case VT_UINT: *out = p->ulVal; return S_OK;
    case VT_I8: *out = p->hVal; return S_OK;
    case VT_UI8: *out = (LONGLONG)p->uhVal; *unsigned_big = p->uhVal > 0x7FFFFFFFFFFFFFFFull; return S_OK;
    case VT_BOOL: *out = p->boolVal ? 1 : 0; return S_OK;
    case VT_R4: case VT_R8: {
        double d = p->vt == VT_R4 ? p->fltVal : p->dblVal;
        if (d >= 9.2233720368547758e18 || d < -9.2233720368547758e18) return (HRESULT)0x80070216;   /* HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW) */
        *out = (LONGLONG)llround(d);
        return S_OK;
    }
    case VT_LPWSTR: {
        if (!p->pwszVal) return (HRESULT)0x80020005;
        char *s = tt_w2u(p->pwszVal, -1), *end = nullptr;
        long long v = strtoll(s, &end, 10);
        bool ok = end && end != s && !*end;
        free(s);
        if (!ok) return (HRESULT)0x80020005;   /* DISP_E_TYPEMISMATCH */
        *out = v;
        return S_OK;
    }
    }
    return (HRESULT)0x80020005;
}
static WINAPI HRESULT tt_PropVariantToInt64(const PROPVARIANT *p, LONGLONG *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(p, &v, &big);
    if (hr < 0) return hr;
    if (big) return (HRESULT)0x80070216;
    *out = v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToUInt64(const PROPVARIANT *p, ULONGLONG *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    if (p->vt == VT_UI8) { *out = p->uhVal; return S_OK; }
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(p, &v, &big);
    if (hr < 0) return hr;
    if (v < 0) return (HRESULT)0x80070216;
    *out = (ULONGLONG)v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToInt32(const PROPVARIANT *p, LONG *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    LONGLONG v;
    HRESULT hr = tt_PropVariantToInt64(p, &v);
    if (hr < 0) return hr;
    if (v < -2147483648LL || v > 2147483647LL) return (HRESULT)0x80070216;
    *out = (LONG)v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToUInt32(const PROPVARIANT *p, ULONG *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    ULONGLONG v;
    HRESULT hr = tt_PropVariantToUInt64(p, &v);
    if (hr < 0) return hr;
    if (v > 0xFFFFFFFFull) return (HRESULT)0x80070216;
    *out = (ULONG)v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToDouble(const PROPVARIANT *p, double *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = 0;
    if (p->vt == VT_R8) { *out = p->dblVal; return S_OK; }
    if (p->vt == VT_R4) { *out = p->fltVal; return S_OK; }
    if (p->vt == VT_UI8) { *out = (double)p->uhVal; return S_OK; }
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(p, &v, &big);
    if (hr < 0) return hr;
    *out = (double)v;
    return S_OK;
}
static WINAPI HRESULT tt_PropVariantToBoolean(const PROPVARIANT *p, BOOL *out)
{
    if (!p || !out) return E_INVALIDARG;
    *out = FALSE;
    if (p->vt == VT_LPWSTR && p->pwszVal) {
        char *s = tt_w2u(p->pwszVal, -1);
        bool t = !strcasecmp(s, "true"), f = !strcasecmp(s, "false");
        free(s);
        if (t || f) { *out = t; return S_OK; }
    }
    bool big; LONGLONG v;
    HRESULT hr = pv_to_i64(p, &v, &big);
    if (hr < 0) return hr;
    *out = v != 0 || big;
    return S_OK;
}

TT_EXPORTS("mfplat", mfplat,
    TT_X(MFStartup), TT_X(MFShutdown), TT_X(MFLockPlatform), TT_X(MFUnlockPlatform), TT_X(MFCreateAttributes), TT_X(MFCreateMediaType),
    TT_X(MFCreateSample), TT_X(MFCreateMemoryBuffer), TT_X(MFCreateAlignedMemoryBuffer), TT_X(MFCreateAsyncResult), TT_X(MFInvokeCallback),
    TT_X(MFPutWorkItem), TT_X(MFPutWorkItem2), TT_X(MFPutWorkItemEx), TT_X(MFAllocateWorkQueue), TT_X(MFAllocateWorkQueueEx),
    TT_X(MFUnlockWorkQueue), TT_X(MFLockWorkQueue), TT_X(MFCreateMediaEvent), TT_X(MFCreateEventQueue),
    TT_X(MFInitMediaTypeFromWaveFormatEx), TT_X(MFCreateWaveFormatExFromMFMediaType), TT_X(MFTRegister), TT_X(MFTUnregister),
    TT_X(MFCreateLegacyMediaBufferOnMFMediaBuffer), TT_X(MFCalculateImageSize))
TT_EXPORTS("propsys", propsys_convert,
    TT_X(PropVariantToInt64), TT_X(PropVariantToUInt64), TT_X(PropVariantToInt32), TT_X(PropVariantToUInt32), TT_X(PropVariantToDouble),
    TT_X(PropVariantToBoolean))
