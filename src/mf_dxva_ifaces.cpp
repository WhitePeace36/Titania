/*
 * Media Foundation extended COM interfaces (all 53 remaining P1-4 MF interfaces).
 *
 * Implements:
 *   1. Work Queues & Topology (9): IMFWorkQueueServices, IMFWorkQueueServicesEx,
 *      IMFTopologyNodeAttributeEditor, IMFTopologyServiceLookup,
 *      IMFMediaSourceTopologyProvider, IMFRealTimeClient, IMFRealTimeClientEx,
 *      IMFLocalMFTRegistration, IMFRemoteAsyncCallback
 *   2. Timed Text (10): IMFTimedText, IMFTimedTextStyle, IMFTimedTextTrack,
 *      IMFTimedTextTrackList, IMFTimedTextRegion, IMFTimedTextCue, IMFTimedTextCueList,
 *      IMFTimedTextNotify, IMFTimedTextFormattedText, IMFTimedTextBinary
 *   3. MSE & EME (9): IMFMediaSourceExtension, IMFMediaSourceExtensionNotify,
 *      IMFSourceBuffer, IMFSourceBufferList, IMFSourceBufferNotify,
 *      IMFMediaKeys, IMFMediaKeySession, IMFMediaKeySessionNotify, IMFCdmSuspendNotify
 *   4. MediaEngine / ByteStream / Sink / VideoProcessor / Quality / Metadata / Clock / AllocNotify:
 *      IMFMediaEngineExtension, IMFMediaEngineSrcElements, IMFMediaEngineAudioEndpointId,
 *      IMFByteStreamBuffering, IMFByteStreamTimeSeek, IMFByteStreamCacheControl,
 *      IMFSampleOutputStream, IMFMediaSinkPreroll, IMFStreamingSinkConfig,
 *      IMFMetadata, IMFMetadataProvider, IMFAudioPolicy,
 *      IMFVideoProcessorControl, IMFVideoProcessorControl2, IMFVideoProcessorControl3,
 *      IMFQualityAdvise, IMFQualityAdvise2, IMFQualityAdviseLimits, IMFClockConsumer,
 *      IMFVideoSampleAllocatorNotify, IMFVideoSampleAllocatorNotifyEx
 *   (Plus IMFMediaEngineClassFactory2 in src/mfengine.cpp, IMFSourceReaderEx &
 *    IMFSourceReaderCallback2 in src/mfreader.cpp, IMFMediaSourceEx in src/mfsource.cpp.)
 *
 * All COM interfaces and classes live in named namespace tt_mf_ifaces (never anonymous
 * namespace) to avoid GCC IPA devirtualization hazards. Guest COM callbacks/interfaces are
 * always vtable-probed and NEVER invoked while holding any mutex.
 */
#include "mf_dxva_ifaces.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/try_shared.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/call_refs.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/oleaut_decl.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include "mf_attr.h"
#include <memory>
#include <ctype.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <map>
#include <new>
#include <unordered_set>
#include <string>
#include <utility>
#include <vector>

template <class T>
[[gnu::noinline, gnu::cold]] static void WINAPI tt_com_delete_ms(T *p) { delete p; }

namespace tt_mf_ifaces {

/* ================================================================== Common Safe Helpers */

constexpr HRESULT MF_E_MEDIA_ENGINE_ERR_SRC_NOT_SUPPORTED_ = (HRESULT)0xC00D36C4;
constexpr HRESULT MF_E_INVALID_STATE_ = (HRESULT)0xC00D3E82;
constexpr HRESULT E_INVALID_OPERATION_ = (HRESULT)0x800710DD;

bool probe_vtable(const void *obj, size_t slots)
{
    return slots && slots <= 256 && tt_probe_com_iface(obj, slots, true);
}

template <typename T>
static inline bool mf_poke(T *p, T v)
{
    return tt_probe_poke_copy(p, &v, sizeof(v));
}

static const GUID *probe_guid_ptr(const GUID &g)
{
    const GUID *p = tt_refiid_ptr(g);
    return (p && tt_mem_readable(p, sizeof(GUID))) ? p : nullptr;
}

static bool probe_guid_ref(const GUID &g)
{
    return probe_guid_ptr(g) != nullptr;
}

template <class T>
static T *hold_combox(tt::CallRefs &refs, tt::ComBox<T> &&b)
{
    auto *node = b.detach();
    if (!node) return nullptr;
    refs.hold(node, [](void *q) { if (!tt_unwind_ending) static_cast<tt::ComBoxNode<T> *>(q)->release(); });
    return node->ptr;
}

static bool read_wstr_opt(const WCHAR *s, std::u16string &out, size_t max_chars = SIZE_MAX) { return tt_read_guest_wstr(s, out, max_chars, true); }

static __attribute__((noinline)) WINAPI HRESULT co_dup_u16(const std::u16string &s, WCHAR **out)
{
    if (!out || !tt_poke(out, (WCHAR *)nullptr)) return E_POINTER;
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!p) return E_OUTOFMEMORY;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    if (!tt_poke(out, p)) { tt_CoTaskMemFree(p); return E_POINTER; }
    return S_OK;
}

static __attribute__((noinline)) HRESULT bstr_dup_u16(const std::u16string &s, BSTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    WCHAR *b = tt_alloc_bstr(s);
    if (!b) return E_OUTOFMEMORY;
    if (!tt_poke(out, b)) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}

static bool mime_is_supported(const std::u16string &mime)
{
    size_t start = 0;
    while (start < mime.size() && (mime[start] == u' ' || mime[start] == u'\t')) start++;
    const size_t rem = mime.size() - start;
    if (!rem) return false;
    static const char *const kPrefixes[] = {
        "video/mp4", "audio/mp4", "video/webm", "audio/webm",
        "audio/mpeg", "audio/mp3", "audio/wav", "audio/x-wav",
        "audio/aac", "video/x-ms-asf", "video/x-ms-wmv", "audio/x-ms-wma",
        "video/avi", "video/x-msvideo", "video/mpeg", "audio/ogg", "video/ogg",
        "audio/flac", "video/quicktime", "video/x-matroska", "audio/x-matroska"
    };
    for (const char *pfx : kPrefixes) {
        size_t n = strlen(pfx);
        if (rem < n) continue;
        bool match = true;
        for (size_t i = 0; i < n; i++) {
            char16_t c = mime[start + i];
            if (c >= u'A' && c <= u'Z') c = (char16_t)(c + (u'a' - u'A'));
            if (c != (unsigned char)pfx[i]) { match = false; break; }
        }
        if (match && (rem == n || mime[start + n] == u';' || mime[start + n] == u' ' || mime[start + n] == u'\t'))
            return true;
    }
    return false;
}

static HRESULT pv_copy(PROPVARIANT *dst, const PROPVARIANT *src) { return tt_PropVariantCopy(dst, src); }
static void pv_clear(PROPVARIANT *p) { tt_PropVariantClear(p); }

/* Snapshot and deep-copy guest PROPVARIANT without re-reading live guest memory (no TOCTOU).
 * Rejects COM-interface VTs (VT_UNKNOWN/VT_DISPATCH/VT_STREAM/VT_STORAGE/etc.) so metadata
 * copy/clear never invoke guest COM under any lock. */
static HRESULT copy_safe_propvariant(const PROPVARIANT *v, PROPVARIANT *dst)
{
    memset(dst, 0, sizeof(*dst));
    if (!v) return E_POINTER;
    PROPVARIANT snap{};
    if (!tt_probe_peek_copy(&snap, v, sizeof(snap))) return E_POINTER;
    WORD vt = snap.vt;
    if (vt == 0 /* VT_EMPTY */ || vt == 1 /* VT_NULL */ ||
        vt == 2 /* VT_I2 */ || vt == 3 /* VT_I4 */ || vt == 4 /* VT_R4 */ ||
        vt == 5 /* VT_R8 */ || vt == 6 /* VT_CY */ || vt == 7 /* VT_DATE */ ||
        vt == 10 /* VT_ERROR */ || vt == 11 /* VT_BOOL */ ||
        vt == 16 /* VT_I1 */ || vt == 17 /* VT_UI1 */ || vt == 18 /* VT_UI2 */ ||
        vt == 19 /* VT_UI4 */ || vt == 20 /* VT_I8 */ || vt == 21 /* VT_UI8 */ ||
        vt == 22 /* VT_INT */ || vt == 23 /* VT_UINT */ || vt == 64 /* VT_FILETIME */) {
        *dst = snap;
        return S_OK;
    }
    if (vt == 31 /* VT_LPWSTR */) {
        dst->vt = vt;
        if (!snap.pwszVal) return S_OK;
        std::u16string s;
        if (!read_wstr_opt(snap.pwszVal, s)) return E_POINTER;
        return co_dup_u16(s, &dst->pwszVal);
    }
    if (vt == 8 /* VT_BSTR */) {
        dst->vt = vt;
        if (!snap.pwszVal) return S_OK;
        const uint8_t *bp = (const uint8_t *)snap.pwszVal;
        uint32_t blen = 0;
        if ((uintptr_t)bp < 4 || !tt_probe_peek_copy(&blen, bp - 4, sizeof(blen))) return E_POINTER;
        tt::TryBuf buf;
        if (blen) {
            if (!tt_mem_readable(bp, blen)) return E_POINTER;
            if (!buf.append(bp, blen)) return E_OUTOFMEMORY;
        }
        WCHAR *bs = tt_SysAllocStringByteLen(blen ? buf.data() : "", blen);
        if (!bs) return E_OUTOFMEMORY;
        dst->pwszVal = bs;
        return S_OK;
    }
    if (vt == 30 /* VT_LPSTR */) {
        dst->vt = vt;
        const char *s = (const char *)snap.pwszVal;
        if (!s) return S_OK;
        size_t len = 0;
        if (!tt_safe_cstrnlen(s, SIZE_MAX, &len)) return E_POINTER;
        char *copy = (char *)tt_CoTaskMemAlloc(len + 1);
        if (!copy) return E_OUTOFMEMORY;
        if (len && !tt_probe_peek_copy(copy, s, len)) { tt_CoTaskMemFree(copy); return E_POINTER; }
        copy[len] = '\0';
        dst->pwszVal = (WCHAR *)copy;
        return S_OK;
    }
    if (vt == 72 /* VT_CLSID */) {
        GUID g{};
        if (!snap.puuid || !tt_probe_peek_copy(&g, snap.puuid, sizeof(g))) return E_POINTER;
        GUID *p = (GUID *)tt_CoTaskMemAlloc(sizeof(GUID));
        if (!p) return E_OUTOFMEMORY;
        *p = g;
        dst->vt = vt;
        dst->puuid = p;
        return S_OK;
    }
    if (vt == 65 /* VT_BLOB */ || vt == (0x1000 | 17) /* VT_VECTOR|VT_UI1 */) {
        dst->vt = vt;
        if (!snap.blob.cbSize) return S_OK;
        if (!snap.blob.pBlobData || !tt_mem_readable(snap.blob.pBlobData, snap.blob.cbSize)) return E_POINTER;
        BYTE *p = (BYTE *)tt_CoTaskMemAlloc(snap.blob.cbSize);
        if (!p) return E_OUTOFMEMORY;
        if (!tt_probe_peek_copy(p, snap.blob.pBlobData, snap.blob.cbSize)) { tt_CoTaskMemFree(p); return E_POINTER; }
        dst->blob.cbSize = snap.blob.cbSize;
        dst->blob.pBlobData = p;
        return S_OK;
    }
    if (vt == (0x1000 | 31) /* VT_VECTOR|VT_LPWSTR */) {
        dst->vt = vt;
        if (!snap.blob.cbSize) return S_OK;
        size_t ptr_bytes = 0;
        if (!tt::checked_mul((size_t)snap.blob.cbSize, sizeof(WCHAR *), &ptr_bytes)) return E_OUTOFMEMORY;
        if (!snap.blob.pBlobData || !tt_mem_readable(snap.blob.pBlobData, ptr_bytes)) return E_POINTER;
        tt::guest_array<const WCHAR *, 64> ptrs(snap.blob.cbSize);
        if (!ptrs.p) return E_OUTOFMEMORY;
        if (!tt_probe_peek_copy(ptrs.p, snap.blob.pBlobData, ptr_bytes)) return E_POINTER;
        WCHAR **arr = (WCHAR **)tt_CoTaskMemAlloc(ptr_bytes);
        if (!arr) return E_OUTOFMEMORY;
        memset(arr, 0, ptr_bytes);
        for (ULONG i = 0; i < snap.blob.cbSize; i++) {
            if (!ptrs.p[i]) continue;
            std::u16string s;
            if (!read_wstr_opt(ptrs.p[i], s)) {
                for (ULONG j = 0; j < i; j++) if (arr[j]) tt_CoTaskMemFree(arr[j]);
                tt_CoTaskMemFree(arr);
                return E_POINTER;
            }
            HRESULT hr = co_dup_u16(s, &arr[i]);
            if (hr < 0) {
                for (ULONG j = 0; j < i; j++) if (arr[j]) tt_CoTaskMemFree(arr[j]);
                tt_CoTaskMemFree(arr);
                return hr;
            }
        }
        dst->blob.cbSize = snap.blob.cbSize;
        dst->blob.pBlobData = (BYTE *)arr;
        return S_OK;
    }
    return E_INVALIDARG;
}

static HRESULT pv_alloc_wstr_vector(const std::vector<std::u16string> &items, PROPVARIANT *out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    PROPVARIANT pv{};
    pv.vt = (WORD)(0x1000 /* VT_VECTOR */ | 31 /* VT_LPWSTR */);
    if (items.empty()) {
        return tt_poke_copy(out, &pv, sizeof(pv)) ? S_OK : E_POINTER;
    }
    size_t arr_bytes = 0;
    if (__builtin_mul_overflow(items.size(), sizeof(WCHAR *), &arr_bytes)) return E_OUTOFMEMORY;
    WCHAR **arr = (WCHAR **)tt_CoTaskMemAlloc(arr_bytes);
    if (!arr) return E_OUTOFMEMORY;
    memset(arr, 0, arr_bytes);
    for (size_t i = 0; i < items.size(); i++) {
        HRESULT hr = co_dup_u16(items[i], &arr[i]);
        if (hr < 0) {
            for (size_t j = 0; j < i; j++) tt_CoTaskMemFree(arr[j]);
            tt_CoTaskMemFree(arr);
            return hr;
        }
    }
    pv.blob.cbSize = (ULONG)items.size();
    pv.blob.pBlobData = (BYTE *)arr;
    if (!tt_poke_copy(out, &pv, sizeof(pv))) {
        for (size_t j = 0; j < items.size(); j++) tt_CoTaskMemFree(arr[j]);
        tt_CoTaskMemFree(arr);
        return E_POINTER;
    }
    return S_OK;
}

/* Base class supporting BOTH standalone refcounting and non-owning COM aggregation under an owner */
template <class Derived, class I>
class AggCom : public I {
    LONG refs_ = 1;
    tt::IUnknown *owner_ = nullptr;
public:
    explicit AggCom(tt::IUnknown *owner = nullptr) : owner_(owner) {}
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) { delete static_cast<Derived *>(p); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(void *p) { Derived::destroy(p); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override
    {
        return owner_ ? owner_->AddRef() : (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        if (owner_) return owner_->Release();
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(static_cast<Derived *>(this));
        return (ULONG)r;
    }
protected:
    tt::IUnknown *agg_owner() const { return owner_; }
    HRESULT WINAPI TT_NOSP agg_qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID gid{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &gid)) return E_INVALIDARG;
        if (owner_) {
            if (gid == IID_IUnknown) return owner_->QueryInterface(gid, out);
            for (const GUID *g : iids) {
                if (gid == *g) {
                    owner_->AddRef();
                    return tt_com_qi_publish_ref(out, static_cast<I *>(this), owner_);
                }
            }
            return owner_->QueryInterface(gid, out);
        }
        bool match = (gid == IID_IUnknown);
        for (const GUID *g : iids) {
            if (gid == *g) { match = true; break; }
        }
        if (!match) return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
};

/* ================================================================== Internal TimeRange (IMFMediaTimeRange) */

class MseTimeRange final : public tt::Com<MseTimeRange, IMFMediaTimeRange_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<double, double>> r_;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFMediaTimeRange_ });
    }
    DWORD WINAPI GetLength() override { tt::ScopedLock l(lock_); return (DWORD)r_.size(); }
    HRESULT WINAPI TT_NOSP GetStart(DWORD i, double *start) override
    {
        if (!start || !tt_mem_writable(start, sizeof(*start))) return E_POINTER;
        double v;
        {
            tt::ScopedLock l(lock_);
            if (i >= r_.size()) return E_INVALIDARG;
            v = r_[i].first;
        }
        if (!tt_probe_poke_copy(start, &v, sizeof(v))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetEnd(DWORD i, double *end) override
    {
        if (!end || !tt_mem_writable(end, sizeof(*end))) return E_POINTER;
        double v;
        {
            tt::ScopedLock l(lock_);
            if (i >= r_.size()) return E_INVALIDARG;
            v = r_[i].second;
        }
        if (!tt_probe_poke_copy(end, &v, sizeof(v))) return E_POINTER;
        return S_OK;
    }
    BOOL WINAPI ContainsTime(double t) override
    {
        if (isnan(t)) return FALSE;
        tt::ScopedLock l(lock_);
        for (const auto &x : r_) if (t >= x.first && t <= x.second) return TRUE;
        return FALSE;
    }
    HRESULT WINAPI AddRange(double s, double e) override
    {
        if (isnan(s) || isnan(e) || s > e) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        for (auto &c : r_) {
            if (c.first <= s && c.second >= e) return S_OK;
            if (c.first >= s && c.second <= e) { c.first = s; c.second = e; return S_OK; }
            if ((s >= c.first && s <= c.second) || (e >= c.first && e <= c.second)) {
                c.first = fmin(c.first, s);
                c.second = fmax(c.second, e);
                return S_OK;
            }
        }
        if (!tt::try_vec_grow(r_, r_.size() + 1)) return E_OUTOFMEMORY;
        r_.push_back({ s, e });
        return S_OK;
    }
    HRESULT WINAPI Clear() override { tt::ScopedLock l(lock_); r_.clear(); return S_OK; }
};

/* ================================================================== 1. Work Queues, Topology, RealTime, Local MFT, Remote Async */

template <class M>
static bool mf_map_node_oom_ok(const M &, size_t extra = 0) noexcept
{
    size_t need = sizeof(typename M::value_type) + 64u;
    if (!tt::checked_add(need, extra, &need)) return false;
    return tt::try_alloc_probe(need);
}

pthread_mutex_t task_id_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<const void *> live_task_ids;

class TaskIdObj final : public tt::Com<TaskIdObj, tt::IUnknown> {
    LONG own_refs_ = 1;
    bool registered_ = false;
public:
    DWORD task_id;
    explicit TaskIdObj(DWORD id) : task_id(id) {}
    bool publish()
    {
        tt::SysvScopedLock l(task_id_live_lock);
        if (!tt::try_hash_insert_probe(live_task_ids)) return false;
        live_task_ids.insert(static_cast<tt::IUnknown *>(this));
        registered_ = true;
        return true;
    }
    void unreg()
    {
        if (!registered_) return;
        tt::SysvScopedLock l(task_id_live_lock);
        live_task_ids.erase(static_cast<tt::IUnknown *>(this));
        registered_ = false;
    }
    ~TaskIdObj() { unreg(); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, {});
    }
};

TaskIdObj *acquire_own_task_id(tt::IUnknown *obj)
{
    if (!obj) return nullptr;
    tt::SysvScopedLock l(task_id_live_lock);
    if (!live_task_ids.count(obj)) return nullptr;
    TaskIdObj *tok = static_cast<TaskIdObj *>(obj);
    return tok->try_addref() ? tok : nullptr;
}

class WorkQueueServices final : public tt::Com<WorkQueueServices, IMFWorkQueueServicesEx_> {
    struct Entry {
        std::u16string cls;
        DWORD task_id = 0;
        LONG priority = 0;
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<DWORD, Entry> topo_queues_;
    std::map<DWORD, Entry> plat_queues_;
    DWORD next_task_id_ = 1;

    static HRESULT copy_class_out(const std::u16string &cls, WCHAR *buf, DWORD *len)
    {
        DWORD cap = 0;
        if (!len || !tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&cap, len, sizeof(cap))) return E_POINTER;
        DWORD need = (DWORD)(cls.size() + 1);
        if (!tt_poke_copy(len, &need, sizeof(need))) return E_POINTER;
        if (!buf) return S_OK;
        if (cap < need) return MF_E_BUFFERTOOSMALL;
        size_t bytes = (size_t)need * sizeof(WCHAR);
        if (!tt_mem_writable(buf, bytes)) return E_POINTER;
        if (!cls.empty() && !tt_poke_copy(buf, cls.data(), cls.size() * sizeof(WCHAR))) return E_POINTER;
        WCHAR nul = 0;
        if (!tt_poke_copy(buf + cls.size(), &nul, sizeof(nul))) return E_POINTER;
        return S_OK;
    }
    static HRESULT fire_async(IMFAsyncCallback_ *cb, tt::IUnknown *state, tt::IUnknown *obj, HRESULT status)
    {
        if (!cb) return E_POINTER;
        if (!tt_probe_com_iface(cb, 5, true)) return E_INVALIDARG;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        IMFAsyncResult_ *res = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = tt_mf_create_async_result(obj, cb, state, &res); }
        if (hr < 0) return hr;
        res->SetStatus(status);
        hr = tt_mf_invoke(res);
        res->Release();
        return hr;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFWorkQueueServices, &IID_IMFWorkQueueServicesEx });
    }
    HRESULT WINAPI BeginRegisterTopologyWorkQueuesWithMMCSS(IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        std::u16string def_cls;
        if (!tt::try_str_reserve(def_cls, 8u)) return E_OUTOFMEMORY;
        def_cls.assign(u"Playback", 8u);
        {
            tt::SysvScopedLock l(lock_);
            auto it = topo_queues_.find(0);
            if (it == topo_queues_.end()) {
                if (!tt::try_alloc_probe(sizeof(decltype(topo_queues_)::value_type) + 64u)) return E_OUTOFMEMORY;
                it = topo_queues_.emplace(0, Entry{}).first;
            }
            Entry &e = it->second;
            if (e.cls.empty()) e.cls = std::move(def_cls);
            if (!e.task_id) e.task_id = next_task_id_++;
        }
        return fire_async(cb, state, nullptr, S_OK);
    }
    HRESULT WINAPI EndRegisterTopologyWorkQueuesWithMMCSS(IMFAsyncResult_ *result) override
    {
        if (!result) return E_POINTER;
        if (!tt_probe_com_iface(result, 5, true)) return E_INVALIDARG;
        tt::AppCall app;
        return result->GetStatus();
    }
    HRESULT WINAPI BeginUnregisterTopologyWorkQueuesWithMMCSS(IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        {
            tt::SysvScopedLock l(lock_);
            topo_queues_.clear();
        }
        return fire_async(cb, state, nullptr, S_OK);
    }
    HRESULT WINAPI EndUnregisterTopologyWorkQueuesWithMMCSS(IMFAsyncResult_ *result) override
    {
        if (!result) return E_POINTER;
        if (!tt_probe_com_iface(result, 5, true)) return E_INVALIDARG;
        tt::AppCall app;
        return result->GetStatus();
    }
    HRESULT WINAPI GetTopologyWorkQueueMMCSSClass(DWORD queue, WCHAR *classname, DWORD *classname_len) override
    {
        std::u16string cls;
        {
            tt::SysvScopedLock l(lock_);
            auto it = topo_queues_.find(queue);
            if (it != topo_queues_.end()) cls = it->second.cls;
        }
        return copy_class_out(cls, classname, classname_len);
    }
    HRESULT WINAPI TT_NOSP GetTopologyWorkQueueMMCSSTaskId(DWORD queue, DWORD *taskid) override
    {
        if (!taskid || !tt_mem_writable(taskid, sizeof(*taskid))) return E_POINTER;
        DWORD v;
        {
            tt::ScopedLock l(lock_);
            auto it = topo_queues_.find(queue);
            v = (it != topo_queues_.end()) ? it->second.task_id : 0;
        }
        if (!mf_poke(taskid, v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI BeginRegisterPlatformWorkQueueWithMMCSS(DWORD platform_queue, const WCHAR *classname, DWORD taskid,
                                                           IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        return BeginRegisterPlatformWorkQueueWithMMCSSEx(platform_queue, classname, taskid, 0, cb, state);
    }
    HRESULT WINAPI EndRegisterPlatformWorkQueueWithMMCSS(IMFAsyncResult_ *result, DWORD *taskid) override
    {
        if (!result) return E_POINTER;
        if (!tt_probe_com_iface(result, taskid ? 7 : 5, true)) return E_INVALIDARG;
        if (taskid && !tt_mem_writable(taskid, sizeof(*taskid))) return E_POINTER;
        HRESULT st;
        { tt::AppCall app; st = result->GetStatus(); }
        if (taskid) {
            DWORD tid = 0;
            tt::IUnknown *obj = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = result->GetObject(&obj); }
            if (ghr >= 0 && obj) {
                tt::CallRefs refs;
                refs.hold(obj, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
                if (TaskIdObj *tok = acquire_own_task_id(obj)) {
                    tid = tok->task_id;
                    tok->Release();
                }
            }
            if (!mf_poke(taskid, tid)) return E_POINTER;
        }
        return st;
    }
    HRESULT WINAPI BeginUnregisterPlatformWorkQueueWithMMCSS(DWORD platform_queue, IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        {
            tt::SysvScopedLock l(lock_);
            plat_queues_.erase(platform_queue);
        }
        return fire_async(cb, state, nullptr, S_OK);
    }
    HRESULT WINAPI EndUnregisterPlatformWorkQueueWithMMCSS(IMFAsyncResult_ *result) override
    {
        if (!result) return E_POINTER;
        if (!tt_probe_com_iface(result, 5, true)) return E_INVALIDARG;
        tt::AppCall app;
        return result->GetStatus();
    }
    HRESULT WINAPI GetPlaftormWorkQueueMMCSSClass(DWORD platform_queue, WCHAR *classname, DWORD *classname_len) override
    {
        std::u16string cls;
        {
            tt::SysvScopedLock l(lock_);
            auto it = plat_queues_.find(platform_queue);
            if (it != plat_queues_.end()) cls = it->second.cls;
        }
        return copy_class_out(cls, classname, classname_len);
    }
    HRESULT WINAPI TT_NOSP GetPlatformWorkQueueMMCSSTaskId(DWORD platform_queue, DWORD *taskid) override
    {
        if (!taskid || !tt_mem_writable(taskid, sizeof(*taskid))) return E_POINTER;
        DWORD v;
        {
            tt::ScopedLock l(lock_);
            auto it = plat_queues_.find(platform_queue);
            v = (it != plat_queues_.end()) ? it->second.task_id : 0;
        }
        if (!mf_poke(taskid, v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetTopologyWorkQueueMMCSSPriority(DWORD queueid, LONG *priority) override
    {
        if (!priority || !tt_mem_writable(priority, sizeof(*priority))) return E_POINTER;
        LONG v;
        {
            tt::ScopedLock l(lock_);
            auto it = topo_queues_.find(queueid);
            v = (it != topo_queues_.end()) ? it->second.priority : 0;
        }
        if (!mf_poke(priority, v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI BeginRegisterPlatformWorkQueueWithMMCSSEx(DWORD platform_queue, const WCHAR *classname,
                                                             DWORD taskid, LONG priority,
                                                             IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        std::u16string cls;
        if (!read_wstr_opt(classname, cls)) return E_POINTER;
        DWORD assigned = 0;
        {
            tt::SysvScopedLock l(lock_);
            auto it = plat_queues_.find(platform_queue);
            if (it == plat_queues_.end() && !mf_map_node_oom_ok(plat_queues_))
                return E_OUTOFMEMORY;
            assigned = taskid ? taskid : next_task_id_++;
            Entry &e = (it != plat_queues_.end()) ? it->second : plat_queues_[platform_queue];
            e.cls = std::move(cls);
            e.task_id = assigned;
            e.priority = priority;
        }
        tt::CallRefs refs;
        TaskIdObj *tok = new (std::nothrow) TaskIdObj(assigned);
        if (!tok || !tok->publish()) {
            if (tok) tok->Release();
            return E_OUTOFMEMORY;
        }
        refs.hold(tok, [](void *q) { static_cast<TaskIdObj *>(q)->Release(); });
        return fire_async(cb, state, tok, S_OK);
    }
    HRESULT WINAPI TT_NOSP GetPlatformWorkQueueMMCSSPriority(DWORD platform_queue, LONG *priority) override
    {
        if (!priority || !tt_mem_writable(priority, sizeof(*priority))) return E_POINTER;
        LONG v;
        {
            tt::ScopedLock l(lock_);
            auto it = plat_queues_.find(platform_queue);
            v = (it != plat_queues_.end()) ? it->second.priority : 0;
        }
        if (!mf_poke(priority, v)) return E_POINTER;
        return S_OK;
    }
};

class TopoNodeAttrEditor final : public AggCom<TopoNodeAttrEditor, IMFTopologyNodeAttributeEditor_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBox<IMFTopology_> topo_;
    IMFTopology_ *owned_topo_ = nullptr;   /* non-owning when aggregated by Topology itself */
public:
    explicit TopoNodeAttrEditor(IMFTopology_ *t, tt::IUnknown *owner = nullptr)
        : AggCom(owner), topo_(owner ? tt::ComBox<IMFTopology_>{} : tt::ComBox<IMFTopology_>::retain(t)),
          owned_topo_(owner ? t : nullptr) {}
    bool init_ok(IMFTopology_ *t) const { return agg_owner() != nullptr || !t || (bool)topo_; }
    tt::ComBoxNode<IMFTopology_> *detach_topo() noexcept { return topo_.detach(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TopoNodeAttrEditor *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->topo_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *tn = self->topo_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tn->release();
            }
            retry.end();
        }
        delete self;
    }
    ~TopoNodeAttrEditor() { pthread_mutex_destroy(&lock_); }
    void set_topology(IMFTopology_ *t)
    {
        if (agg_owner()) return;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        tt::ComBox<IMFTopology_> nr = t ? tt::ComBox<IMFTopology_>::retain(t) : tt::ComBox<IMFTopology_>{};
        if (t && !nr) return;
        tt::ComBox<IMFTopology_> old;
        {
            tt::SysvScopedLock l(lock_);
            old = std::move(topo_);
            topo_ = std::move(nr);
        }
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFTopologyNodeAttributeEditor });
    }
    HRESULT WINAPI UpdateNodeAttributes(ULONGLONG id, DWORD count, MFTOPONODE_ATTRIBUTE_UPDATE_ *attr_updates) override
    {
        if (!count) return S_OK;
        if (!attr_updates) return E_POINTER;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(*attr_updates), &bytes)) return E_INVALIDARG;
        if (!tt_mem_readable(attr_updates, bytes)) return E_POINTER;
        tt::CallRefs refs;
        auto *updates = new (std::nothrow) std::vector<MFTOPONODE_ATTRIBUTE_UPDATE_>();
        if (!updates) return E_OUTOFMEMORY;
        refs.hold(updates, [](void *q) { delete static_cast<std::vector<MFTOPONODE_ATTRIBUTE_UPDATE_> *>(q); });
        if (!tt::try_vec_grow(*updates, count)) return E_OUTOFMEMORY;
        updates->resize(count);
        if (!tt_probe_peek_copy(updates->data(), attr_updates, bytes)) return E_POINTER;
        auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
        IMFTopology_ *topo = owned_topo_;
        if (!topo) {
            tt::ComBox<IMFTopology_> tr;
            {
                tt::SysvScopedLock l(lock_);
                tr = topo_;
            }
            topo = hold_combox(refs, std::move(tr));
        }
        if (!topo) return MF_E_NOT_FOUND;
        if (!tt_probe_com_iface(topo, 41, true)) return E_INVALIDARG;
        ULONGLONG cur_id = 0;
        HRESULT id_hr;
        { tt::AppCall app; id_hr = topo->GetTopologyID(&cur_id); }
        if (id_hr >= 0 && id != 0 && cur_id != id) return MF_E_NOT_FOUND;
        HRESULT hr = S_OK;
        for (const auto &u : *updates) {
            IMFTopologyNode_ *node = nullptr;
            { tt::AppCall app; hr = topo->GetNodeByID(u.NodeId, &node); }
            if (hr < 0 || !node) { hr = hr < 0 ? hr : MF_E_NOT_FOUND; break; }
            hold_c(node);
            if (!tt_probe_com_iface(node, 24, true)) {
                refs.undo(node);
                hr = E_INVALIDARG;
                break;
            }
            {
                tt::AppCall app;
                switch (u.attrType) {
                case 19 /* MF_ATTRIBUTE_UINT32 */: hr = node->SetUINT32(u.guidAttributeKey, u.u32); break;
                case 21 /* MF_ATTRIBUTE_UINT64 */: hr = node->SetUINT64(u.guidAttributeKey, u.u64); break;
                case 5  /* MF_ATTRIBUTE_DOUBLE */: hr = node->SetDouble(u.guidAttributeKey, u.d); break;
                default: hr = E_INVALIDARG; break;
                }
            }
            refs.undo(node);
            if (hr < 0) break;
        }
        return hr;
    }
};

class TopoServiceLookup final : public tt::Com<TopoServiceLookup, IMFTopologyServiceLookup_> {
    LONG own_refs_ = 1;
    IMFGetService_ *host_ = nullptr;
public:
    explicit TopoServiceLookup(IMFGetService_ *host) : host_(host)
    {
        if (host_ && !tt::com_addref_safe(host_)) host_ = nullptr;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TopoServiceLookup *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->host_) {
            tt::UnwindUndo retry(self, destroy);
            auto *h = self->host_;
            self->host_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(h);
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
    ~TopoServiceLookup() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTopologyServiceLookup });
    }
    HRESULT WINAPI LookupService(DWORD lookup_type, DWORD, const GUID &service, const GUID &riid,
                                 void **objects, DWORD *num_objects) override
    {
        if (!num_objects || !tt_mem_writable(num_objects, sizeof(*num_objects))) return E_POINTER;
        const GUID *psvc = probe_guid_ptr(service);
        const GUID *piid = probe_guid_ptr(riid);
        if (!psvc || !piid) return E_INVALIDARG;
        GUID svc_g, iid_g;
        memcpy(&svc_g, psvc, sizeof(svc_g));
        memcpy(&iid_g, piid, sizeof(iid_g));
        if (lookup_type > 5 /* MF_SERVICE_LOOKUP_GLOBAL */) return E_INVALIDARG;
        DWORD cap = *num_objects;
        if (!cap) return E_INVALIDARG;
        if (!objects || !tt_mem_writable(objects, sizeof(*objects))) return E_POINTER;
        *objects = nullptr;
        *num_objects = 0;
        if (!host_ || !tt_probe_com_iface(host_, 4, true)) return MF_E_UNSUPPORTED_SERVICE;
        void *obj = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = host_->GetService(svc_g, iid_g, &obj); }
        if (hr < 0 || !obj) return hr < 0 ? hr : MF_E_UNSUPPORTED_SERVICE;
        if (!mf_poke(objects, obj) || !mf_poke(num_objects, (DWORD)1)) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(obj));
            return E_POINTER;
        }
        return S_OK;
    }
};

class SourceTopologyProvider final : public AggCom<SourceTopologyProvider, IMFMediaSourceTopologyProvider_> {
    IMFMediaSource_ *src_;
    bool owns_src_;
public:
    explicit SourceTopologyProvider(IMFMediaSource_ *src, tt::IUnknown *owner = nullptr)
        : AggCom(owner), src_(src), owns_src_(owner == nullptr && src != nullptr)
    {
        if (owns_src_ && !tt::com_addref_safe(src_)) { src_ = nullptr; owns_src_ = false; }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SourceTopologyProvider *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->owns_src_ && self->src_) {
            tt::UnwindUndo retry(self, destroy);
            auto *s = self->src_;
            self->src_ = nullptr;
            self->owns_src_ = false;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(s);
            retry.end();
        }
        delete self;
    }
    ~SourceTopologyProvider() = default;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFMediaSourceTopologyProvider });
    }
    HRESULT WINAPI GetMediaSourceTopology(IMFPresentationDescriptor_ *pd, IMFTopology_ **topology) override
    {
        if (!tt_probe_out_ptr((void **)topology)) return E_POINTER;
        *topology = nullptr;
        if (!pd) return E_POINTER;
        if (!tt_probe_com_iface(pd, 35, true)) return E_INVALIDARG;
        typedef HRESULT (WINAPI *create_topo_t)(IMFTopology_ **);
        typedef HRESULT (WINAPI *create_node_t)(DWORD, IMFTopologyNode_ **);
        static void *topo_slot_ = nullptr, *node_slot_ = nullptr;
        auto fn_topo = (create_topo_t)tt_cached_builtin(&topo_slot_, "mf", "MFCreateTopology");
        auto fn_node = (create_node_t)tt_cached_builtin(&node_slot_, "mf", "MFCreateTopologyNode");
        if (!fn_topo || !fn_node) return E_UNEXPECTED_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
        IMFTopology_ *t = nullptr;
        HRESULT hr = fn_topo(&t);
        if (hr < 0 || !t) return hr < 0 ? hr : E_OUTOFMEMORY;
        hold_c(t);
        DWORD n = 0;
        { tt::AppCall app; hr = pd->GetStreamDescriptorCount(&n); }
        if (hr >= 0) {
            for (DWORD i = 0; i < n; i++) {
                BOOL sel = FALSE;
                IMFStreamDescriptor_ *sd = nullptr;
                HRESULT shr;
                { tt::AppCall app; shr = pd->GetStreamDescriptorByIndex(i, &sel, &sd); }
                if (shr < 0 || !sd) continue;
                hold_c(sd);
                if (!tt_probe_com_iface(sd, 3, true)) { refs.undo(sd); continue; }
                if (sel) {
                    IMFTopologyNode_ *node = nullptr;
                    if (fn_node(MF_TOPOLOGY_SOURCESTREAM_NODE, &node) >= 0 && node) {
                        hold_c(node);
                        if (src_) node->SetUnknown(MF_TOPONODE_SOURCE, src_);
                        node->SetUnknown(MF_TOPONODE_PRESENTATION_DESCRIPTOR, pd);
                        node->SetUnknown(MF_TOPONODE_STREAM_DESCRIPTOR, sd);
                        t->AddNode(node);
                        refs.undo(node);
                    }
                }
                refs.undo(sd);
            }
        }
        if (!mf_poke(topology, t)) return E_POINTER;
        refs.give(t);
        return S_OK;
    }
};

class RealTimeClient;
class RealTimeClientExIface final : public IMFRealTimeClientEx_ {
    RealTimeClient *rt_;
public:
    explicit RealTimeClientExIface(RealTimeClient *r) : rt_(r) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI RegisterThreadsEx(DWORD *task_index, const WCHAR *classname, LONG basepriority) override;
    HRESULT WINAPI UnregisterThreads() override;
    HRESULT WINAPI SetWorkQueueEx(DWORD mtqueue_id, LONG base_priority) override;
};

class RealTimeClient final : public AggCom<RealTimeClient, IMFRealTimeClient_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD task_index_ = 0;
    std::u16string classname_;
    DWORD queue_id_ = 0;
    LONG base_priority_ = 0;
    bool registered_ = false;
    RealTimeClientExIface ex_{ this };

    explicit RealTimeClient(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        const GUID *piid = probe_guid_ptr(iid);
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_INVALIDARG;
        if (g == IID_IMFRealTimeClientEx) {
            AddRef();
            void *p = &ex_;
            if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return agg_qi(g, out, { &IID_IMFRealTimeClient });
    }
    HRESULT WINAPI RegisterThreads(DWORD task_index, const WCHAR *classname) override
    {
        std::u16string cls;
        if (!read_wstr_opt(classname, cls)) return E_POINTER;
        tt::SysvScopedLock l(lock_);
        task_index_ = task_index;
        classname_ = std::move(cls);
        registered_ = true;
        return S_OK;
    }
    HRESULT WINAPI UnregisterThreads() override
    {
        tt::ScopedLock l(lock_);
        registered_ = false;
        task_index_ = 0;
        classname_.clear();
        return S_OK;
    }
    HRESULT WINAPI SetWorkQueue(DWORD queue_id) override
    {
        tt::ScopedLock l(lock_);
        queue_id_ = queue_id;
        return S_OK;
    }
};
HRESULT WINAPI TT_NOSP RealTimeClientExIface::QueryInterface(const GUID &iid, void **out) { return rt_->QueryInterface(iid, out); }
ULONG WINAPI RealTimeClientExIface::AddRef() { return rt_->AddRef(); }
ULONG WINAPI RealTimeClientExIface::Release() { return rt_->Release(); }
HRESULT WINAPI RealTimeClientExIface::RegisterThreadsEx(DWORD *task_index, const WCHAR *classname, LONG basepriority)
{
    if (!task_index || !tt_mem_writable(task_index, sizeof(*task_index))) return E_POINTER;
    DWORD idx = 0;
    if (!tt_probe_peek_copy(&idx, task_index, sizeof(idx))) return E_POINTER;
    std::u16string cls;
    if (!read_wstr_opt(classname, cls)) return E_POINTER;
    if (idx == 0) idx = 1;
    {
        tt::SysvScopedLock l(rt_->lock_);
        rt_->task_index_ = idx;
        rt_->classname_ = std::move(cls);
        rt_->base_priority_ = basepriority;
        rt_->registered_ = true;
    }
    if (!mf_poke(task_index, idx)) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI RealTimeClientExIface::UnregisterThreads() { return rt_->UnregisterThreads(); }
HRESULT WINAPI RealTimeClientExIface::SetWorkQueueEx(DWORD mtqueue_id, LONG base_priority)
{
    tt::ScopedLock l(rt_->lock_);
    rt_->queue_id_ = mtqueue_id;
    rt_->base_priority_ = base_priority;
    return S_OK;
}

class LocalMftRegistration final : public tt::Com<LocalMftRegistration, IMFLocalMFTRegistration_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFLocalMFTRegistration });
    }
    HRESULT WINAPI RegisterMFTs(MFT_REGISTRATION_INFO_ *info, DWORD count) override
    {
        if (!count) return S_OK;
        if (!info) return E_POINTER;
        size_t info_bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(*info), &info_bytes)) return E_INVALIDARG;
        if (!tt_mem_readable(info, info_bytes)) return E_POINTER;
        typedef HRESULT (WINAPI *reg_t)(const GUID &, const GUID &, const WCHAR *, UINT32,
                                        UINT32, const MFT_REGISTER_TYPE_INFO_ *,
                                        UINT32, const MFT_REGISTER_TYPE_INFO_ *);
        static void *reg_slot_ = nullptr;
        auto fn = (reg_t)tt_cached_builtin(&reg_slot_, "mfplat", "MFTRegisterLocalByCLSID");
        for (DWORD i = 0; i < count; i++) {
            const MFT_REGISTRATION_INFO_ &r = info[i];
            std::u16string nm;
            if (!read_wstr_opt(r.pszName, nm)) return E_POINTER;
            size_t in_bytes = 0, out_bytes = 0;
            if (r.cInTypes && !tt::checked_mul((size_t)r.cInTypes, sizeof(MFT_REGISTER_TYPE_INFO_), &in_bytes))
                return E_INVALIDARG;
            if (r.cInTypes && (!r.pInTypes || !tt_mem_readable(r.pInTypes, in_bytes)))
                return E_POINTER;
            if (r.cOutTypes && !tt::checked_mul((size_t)r.cOutTypes, sizeof(MFT_REGISTER_TYPE_INFO_), &out_bytes))
                return E_INVALIDARG;
            if (r.cOutTypes && (!r.pOutTypes || !tt_mem_readable(r.pOutTypes, out_bytes)))
                return E_POINTER;
            if (fn) {
                HRESULT hr = fn(r.clsid, r.guidCategory, r.pszName ? r.pszName : (const WCHAR *)u"",
                                r.uiFlags, r.cInTypes, r.pInTypes, r.cOutTypes, r.pOutTypes);
                if (hr < 0) return hr;
            }
        }
        return S_OK;
    }
};

class RemoteAsyncCallback final : public tt::Com<RemoteAsyncCallback, IMFRemoteAsyncCallback_> {
    LONG own_refs_ = 1;
    IMFAsyncCallback_ *inner_ = nullptr;
public:
    explicit RemoteAsyncCallback(IMFAsyncCallback_ *inner) : inner_(inner)
    {
        if (inner_ && !tt::com_addref_safe(inner_)) inner_ = nullptr;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RemoteAsyncCallback *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->inner_) {
            tt::UnwindUndo retry(self, destroy);
            auto *in = self->inner_;
            self->inner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(in);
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
    ~RemoteAsyncCallback() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFRemoteAsyncCallback });
    }
    HRESULT WINAPI Invoke(HRESULT hr, tt::IUnknown *pRemoteResult) override
    {
        if (pRemoteResult && !tt_probe_com_iface(pRemoteResult, 3, true)) return E_INVALIDARG;
        if (!inner_) return S_OK;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
        IMFAsyncResult_ *res = nullptr;
        if (pRemoteResult) {
            GUID iid_ar = IID_IMFAsyncResult;
            asm volatile("" : "+m"(iid_ar));
            HRESULT qhr;
            { tt::AppCall app; qhr = pRemoteResult->QueryInterface(iid_ar, (void **)&res); }
            if (qhr < 0) res = nullptr;
            else if (res) {
                hold_c(res);
                if (!tt_probe_com_iface(res, 6, true)) {
                    refs.undo(res);
                    res = nullptr;
                }
            }
        }
        if (res) {
            HRESULT r;
            {
                tt::AppCall app;
                res->SetStatus(hr);
                r = inner_->Invoke(res);
            }
            return r;
        }
        HRESULT ahr;
        { tt::AppCall app; ahr = tt_mf_create_async_result(pRemoteResult, inner_, nullptr, &res); }
        if (ahr >= 0 && res) {
            hold_c(res);
            res->SetStatus(hr);
            HRESULT r;
            { tt::AppCall app; r = inner_->Invoke(res); }
            return r;
        }
        return S_OK;
    }
};

/* ================================================================== 2. Timed Text (10 interfaces) */

class TimedTextBinary final : public tt::Com<TimedTextBinary, IMFTimedTextBinary_> {
    BYTE *data_ = nullptr;
    DWORD len_ = 0;
public:
    TimedTextBinary() = default;
    ~TimedTextBinary() { if (data_) tt_heap_free(data_); }
    bool init(const BYTE *p, DWORD n)
    {
        if (!p || !n) return true;
        BYTE *b = static_cast<BYTE *>(tt_heap_alloc(n, false));
        if (!b) return false;
        memcpy(b, p, n);
        data_ = b;
        len_ = n;
        return true;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTimedTextBinary });
    }
    HRESULT WINAPI GetData(const BYTE **data, DWORD *length) override
    {
        if (!data || !length ||
            !tt_mem_writable(data, sizeof(*data)) ||
            !tt_mem_writable(length, sizeof(*length)))
            return E_POINTER;
        *data = len_ ? data_ : nullptr;
        *length = len_;
        return S_OK;
    }
};

class TimedTextStyle final : public tt::Com<TimedTextStyle, IMFTimedTextStyle_> {
    std::u16string name_ = u"Default";
    std::u16string font_ = u"Segoe UI";
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTimedTextStyle });
    }
    HRESULT WINAPI GetName(WCHAR **name) override { return co_dup_u16(name_, name); }
    BOOL WINAPI IsExternal() override { return FALSE; }
    HRESULT WINAPI GetFontFamily(WCHAR **family) override { return co_dup_u16(font_, family); }
    HRESULT WINAPI GetFontSize(double *size, DWORD *unit_type) override
    {
        if (!size || !unit_type || !tt_mem_writable(size, sizeof(*size)) || !tt_mem_writable(unit_type, sizeof(*unit_type)))
            return E_POINTER;
        *size = 100.0;
        *unit_type = 1 /* MF_TIMED_TEXT_UNIT_TYPE_PERCENTAGE */;
        return S_OK;
    }
    HRESULT WINAPI GetColor(MFARGB_ *color) override
    {
        if (!color || !tt_mem_writable(color, sizeof(*color))) return E_POINTER;
        *color = { 255, 255, 255, 255 };
        return S_OK;
    }
    HRESULT WINAPI GetBackgroundColor(MFARGB_ *color) override
    {
        if (!color || !tt_mem_writable(color, sizeof(*color))) return E_POINTER;
        *color = { 0, 0, 0, 192 };
        return S_OK;
    }
    HRESULT WINAPI GetShowBackgroundAlways(BOOL *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetFontStyle(DWORD *style) override
    {
        if (!style || !tt_mem_writable(style, sizeof(*style))) return E_POINTER;
        *style = 0 /* MF_TIMED_TEXT_FONT_STYLE_NORMAL */;
        return S_OK;
    }
    HRESULT WINAPI GetBold(BOOL *bold) override
    {
        if (!bold || !tt_mem_writable(bold, sizeof(*bold))) return E_POINTER;
        *bold = FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetRightToLeft(BOOL *rtl) override
    {
        if (!rtl || !tt_mem_writable(rtl, sizeof(*rtl))) return E_POINTER;
        *rtl = FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetTextAlignment(DWORD *alignment) override
    {
        if (!alignment || !tt_mem_writable(alignment, sizeof(*alignment))) return E_POINTER;
        *alignment = 2 /* MF_TIMED_TEXT_ALIGNMENT_CENTER */;
        return S_OK;
    }
    HRESULT WINAPI GetTextDecoration(DWORD *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTextOutline(MFARGB_ *color, double *thickness, double *blur_radius, DWORD *unit_type) override
    {
        if (!color || !thickness || !blur_radius || !unit_type ||
            !tt_mem_writable(color, sizeof(*color)) || !tt_mem_writable(thickness, sizeof(*thickness)) ||
            !tt_mem_writable(blur_radius, sizeof(*blur_radius)) || !tt_mem_writable(unit_type, sizeof(*unit_type)))
            return E_POINTER;
        *color = { 0, 0, 0, 255 };
        *thickness = 0.0;
        *blur_radius = 0.0;
        *unit_type = 0 /* MF_TIMED_TEXT_UNIT_TYPE_PIXELS */;
        return S_OK;
    }
};

class TimedTextRegion final : public tt::Com<TimedTextRegion, IMFTimedTextRegion_> {
    std::u16string name_ = u"Default";
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTimedTextRegion });
    }
    HRESULT WINAPI GetName(WCHAR **name) override { return co_dup_u16(name_, name); }
    HRESULT WINAPI GetPosition(double *x, double *y, DWORD *unit_type) override
    {
        if (!x || !y || !unit_type || !tt_mem_writable(x, sizeof(*x)) ||
            !tt_mem_writable(y, sizeof(*y)) || !tt_mem_writable(unit_type, sizeof(*unit_type)))
            return E_POINTER;
        *x = 10.0; *y = 80.0; *unit_type = 1 /* PERCENTAGE */;
        return S_OK;
    }
    HRESULT WINAPI GetExtent(double *width, double *height, DWORD *unit_type) override
    {
        if (!width || !height || !unit_type || !tt_mem_writable(width, sizeof(*width)) ||
            !tt_mem_writable(height, sizeof(*height)) || !tt_mem_writable(unit_type, sizeof(*unit_type)))
            return E_POINTER;
        *width = 80.0; *height = 15.0; *unit_type = 1 /* PERCENTAGE */;
        return S_OK;
    }
    HRESULT WINAPI GetBackgroundColor(MFARGB_ *color) override
    {
        if (!color || !tt_mem_writable(color, sizeof(*color))) return E_POINTER;
        *color = { 0, 0, 0, 0 };
        return S_OK;
    }
    HRESULT WINAPI GetWritingMode(DWORD *mode) override
    {
        if (!mode || !tt_mem_writable(mode, sizeof(*mode))) return E_POINTER;
        *mode = 0 /* LRTB */;
        return S_OK;
    }
    HRESULT WINAPI GetDisplayAlignment(DWORD *alignment) override
    {
        if (!alignment || !tt_mem_writable(alignment, sizeof(*alignment))) return E_POINTER;
        *alignment = 1 /* AFTER */;
        return S_OK;
    }
    HRESULT WINAPI GetLineHeight(double *height, DWORD *unit_type) override
    {
        if (!height || !unit_type || !tt_mem_writable(height, sizeof(*height)) || !tt_mem_writable(unit_type, sizeof(*unit_type)))
            return E_POINTER;
        *height = 100.0; *unit_type = 1 /* PERCENTAGE */;
        return S_OK;
    }
    HRESULT WINAPI GetClipOverflow(BOOL *clip) override
    {
        if (!clip || !tt_mem_writable(clip, sizeof(*clip))) return E_POINTER;
        *clip = TRUE;
        return S_OK;
    }
    HRESULT WINAPI GetPadding(double *before, double *start, double *after, double *end, DWORD *unit_type) override
    {
        if (!before || !start || !after || !end || !unit_type ||
            !tt_mem_writable(before, sizeof(*before)) || !tt_mem_writable(start, sizeof(*start)) ||
            !tt_mem_writable(after, sizeof(*after)) || !tt_mem_writable(end, sizeof(*end)) ||
            !tt_mem_writable(unit_type, sizeof(*unit_type)))
            return E_POINTER;
        *before = *start = *after = *end = 0.0;
        *unit_type = 0 /* PIXELS */;
        return S_OK;
    }
    HRESULT WINAPI GetWrap(BOOL *wrap) override
    {
        if (!wrap || !tt_mem_writable(wrap, sizeof(*wrap))) return E_POINTER;
        *wrap = TRUE;
        return S_OK;
    }
    HRESULT WINAPI GetZIndex(int32_t *index) override
    {
        if (!index || !tt_mem_writable(index, sizeof(*index))) return E_POINTER;
        *index = 0;
        return S_OK;
    }
    HRESULT WINAPI GetScrollMode(DWORD *mode) override
    {
        if (!mode || !tt_mem_writable(mode, sizeof(*mode))) return E_POINTER;
        *mode = 0 /* POP_ON */;
        return S_OK;
    }
};

class TimedTextFormattedText final : public tt::Com<TimedTextFormattedText, IMFTimedTextFormattedText_> {
    std::u16string text_;
    IMFTimedTextStyle_ *style_;
public:
    TimedTextFormattedText(std::u16string text, IMFTimedTextStyle_ *style)
        : text_(std::move(text)), style_(style) { if (style_) style_->AddRef(); }
    ~TimedTextFormattedText() { if (style_) style_->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        void *z = nullptr;
        if (!probe_guid_ref(iid)) { (void)tt_poke_copy(out, &z, sizeof z); return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTimedTextFormattedText });
    }
    HRESULT WINAPI GetText(WCHAR **text) override { return co_dup_u16(text_, text); }
    DWORD WINAPI GetSubformattingCount() override { return text_.empty() ? 0u : 1u; }
    HRESULT WINAPI TT_NOSP GetSubformatting(DWORD index, DWORD *first_char, DWORD *length, IMFTimedTextStyle_ **style) override
    {
        IMFTimedTextStyle_ *zstyle = nullptr;
        if (!first_char || !length || !style || !tt_poke_copy(style, &zstyle, sizeof zstyle))
            return E_POINTER;
        if (!tt_mem_writable(first_char, sizeof(*first_char)) || !tt_mem_writable(length, sizeof(*length)))
            return E_POINTER;
        if (text_.empty() || index != 0) return E_INVALIDARG;
        DWORD zero = 0, len = (DWORD)text_.size();
        if (!tt_poke_copy(first_char, &zero, sizeof zero) || !tt_poke_copy(length, &len, sizeof len)) return E_POINTER;
        if (style_) {
            style_->AddRef();
            IMFTimedTextStyle_ *st = style_;
            if (!tt_poke_copy(style, &st, sizeof st)) { style_->Release(); return E_POINTER; }
        }
        return S_OK;
    }
};

class TimedTextCue final : public tt::Com<TimedTextCue, IMFTimedTextCue_> {
    DWORD id_;
    std::u16string orig_id_;
    DWORD kind_;
    double start_;
    double duration_;
    DWORD track_id_;
    IMFTimedTextBinary_ *binary_ = nullptr;
    IMFTimedTextRegion_ *region_ = nullptr;
    IMFTimedTextStyle_ *style_ = nullptr;
    std::vector<IMFTimedTextFormattedText_ *> lines_;
public:
    void grab_ref() { tt::Com<TimedTextCue, IMFTimedTextCue_>::AddRef(); }
    TimedTextCue(DWORD id, DWORD track_id, DWORD kind, double start, double dur)
        : id_(id), kind_(kind), start_(start), duration_(dur), track_id_(track_id)
    {
        char buf[32];
        snprintf(buf, sizeof(buf), "cue-%u", id);
        for (const char *p = buf; *p; p++) orig_id_.push_back((char16_t)(unsigned char)*p);
    }
    bool init(const std::u16string &text, const BYTE *data, DWORD data_size)
    {
        region_ = new (std::nothrow) TimedTextRegion;
        style_ = new (std::nothrow) TimedTextStyle;
        if (!region_ || !style_) return false;
        if (data && data_size) {
            TimedTextBinary *bin = new (std::nothrow) TimedTextBinary;
            if (!bin || !bin->init(data, data_size)) {
                if (bin) bin->Release();
                return false;
            }
            binary_ = bin;
        } else if (!text.empty()) {
            size_t pos = 0;
            while (pos <= text.size()) {
                size_t nl = text.find(u'\n', pos);
                size_t seg_len = (nl == std::u16string::npos) ? (text.size() - pos) : (nl - pos);
                std::u16string line;
                if (!tt::try_str_reserve(line, seg_len)) return false;
                line.assign(text, pos, seg_len);
                if (!line.empty() && line.back() == u'\r') line.pop_back();
                auto *ft = new (std::nothrow) TimedTextFormattedText(std::move(line), style_);
                if (!ft) return false;
                if (!tt::try_vec_grow(lines_, lines_.size() + 1)) { ft->Release(); return false; }
                lines_.push_back(ft);
                if (nl == std::u16string::npos) break;
                pos = nl + 1;
            }
        }
        return true;
    }
    ~TimedTextCue()
    {
        for (auto *ln : lines_) ln->Release();
        if (binary_) binary_->Release();
        if (region_) region_->Release();
        if (style_) style_->Release();
    }
    const std::u16string &original_id() const { return orig_id_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTimedTextCue });
    }
    DWORD WINAPI GetId() override { return id_; }
    HRESULT WINAPI GetOriginalId(WCHAR **id) override { return co_dup_u16(orig_id_, id); }
    DWORD WINAPI GetCueKind() override { return kind_; }
    double WINAPI GetStartTime() override { return start_; }
    double WINAPI GetDuration() override { return duration_; }
    DWORD WINAPI GetTrackId() override { return track_id_; }
    HRESULT WINAPI GetData(IMFTimedTextBinary_ **data) override
    {
        if (!tt_probe_out_ptr((void **)data)) return E_POINTER;
        *data = nullptr;
        if (!binary_) return MF_E_NOT_FOUND;
        binary_->AddRef();
        *data = binary_;
        return S_OK;
    }
    HRESULT WINAPI GetRegion(IMFTimedTextRegion_ **region) override
    {
        if (!tt_probe_out_ptr((void **)region)) return E_POINTER;
        *region = nullptr;
        if (!region_) return MF_E_NOT_FOUND;
        region_->AddRef();
        *region = region_;
        return S_OK;
    }
    HRESULT WINAPI GetStyle(IMFTimedTextStyle_ **style) override
    {
        if (!tt_probe_out_ptr((void **)style)) return E_POINTER;
        *style = nullptr;
        if (!style_) return MF_E_NOT_FOUND;
        style_->AddRef();
        *style = style_;
        return S_OK;
    }
    DWORD WINAPI GetLineCount() override { return (DWORD)lines_.size(); }
    HRESULT WINAPI GetLine(DWORD index, IMFTimedTextFormattedText_ **line) override
    {
        if (!tt_probe_out_ptr((void **)line)) return E_POINTER;
        *line = nullptr;
        if (index >= lines_.size()) return E_INVALIDARG;
        lines_[index]->AddRef();
        *line = lines_[index];
        return S_OK;
    }
};

class TimedTextCueList final : public tt::Com<TimedTextCueList, IMFTimedTextCueList_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD track_id_;
    DWORD track_kind_;
    DWORD next_cue_id_ = 1;
    std::vector<TimedTextCue *> cues_;
public:
    TimedTextCueList(DWORD track_id, DWORD kind) : track_id_(track_id), track_kind_(kind) {}
    ~TimedTextCueList()
    {
        for (auto *c : cues_) c->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTimedTextCueList });
    }
    DWORD WINAPI GetLength() override { tt::ScopedLock l(lock_); return (DWORD)cues_.size(); }
    HRESULT WINAPI TT_NOSP GetCueByIndex(DWORD index, IMFTimedTextCue_ **cue) override
    {
        if (!tt_probe_out_ptr((void **)cue)) return E_POINTER;
        if (!mf_poke(cue, (IMFTimedTextCue_ *)nullptr)) return E_POINTER;
        TimedTextCue *res = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (index >= cues_.size()) return E_INVALIDARG;
            res = cues_[index];
            res->grab_ref();
        }
        if (!mf_poke(cue, static_cast<IMFTimedTextCue_ *>(res))) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCueById(DWORD id, IMFTimedTextCue_ **cue) override
    {
        if (!tt_probe_out_ptr((void **)cue)) return E_POINTER;
        if (!mf_poke(cue, (IMFTimedTextCue_ *)nullptr)) return E_POINTER;
        TimedTextCue *res = nullptr;
        {
            tt::ScopedLock l(lock_);
            for (auto *c : cues_) {
                if (c->GetId() == id) { c->grab_ref(); res = c; break; }
            }
        }
        if (!res) return MF_E_NOT_FOUND;
        if (!mf_poke(cue, static_cast<IMFTimedTextCue_ *>(res))) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetCueByOriginalId(const WCHAR *id, IMFTimedTextCue_ **cue) override
    {
        if (!tt_probe_out_ptr((void **)cue)) return E_POINTER;
        if (!mf_poke(cue, (IMFTimedTextCue_ *)nullptr)) return E_POINTER;
        if (!id) return E_POINTER;
        std::u16string target;
        if (!read_wstr_opt(id, target)) return E_POINTER;
        TimedTextCue *res = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (auto *c : cues_) {
                if (c->original_id() == target) { c->grab_ref(); res = c; break; }
            }
        }
        if (!res) return MF_E_NOT_FOUND;
        if (!mf_poke(cue, static_cast<IMFTimedTextCue_ *>(res))) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI AddTextCue(double start, double duration, const WCHAR *text, IMFTimedTextCue_ **cue) override
    {
        if (cue && !tt_probe_out_ptr((void **)cue)) return E_POINTER;
        if (cue && !mf_poke(cue, (IMFTimedTextCue_ *)nullptr)) return E_POINTER;
        if (!text) return E_POINTER;
        if (isnan(start) || isnan(duration) || start < 0.0 || duration < 0.0) return E_INVALIDARG;
        std::u16string txt;
        if (!read_wstr_opt(text, txt)) return E_POINTER;
        TimedTextCue *ret = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            TimedTextCue *c = new (std::nothrow) TimedTextCue(next_cue_id_++, track_id_, track_kind_, start, duration);
            if (!c || !c->init(txt, nullptr, 0) || !tt::try_vec_grow(cues_, cues_.size() + 1)) {
                l.unlock();
                if (c) c->Release();
                return E_OUTOFMEMORY;
            }
            cues_.push_back(c);
            if (cue) { c->grab_ref(); ret = c; }
        }
        if (cue && !mf_poke(cue, static_cast<IMFTimedTextCue_ *>(ret))) { ret->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI AddDataCue(double start, double duration, const BYTE *data, DWORD data_size, IMFTimedTextCue_ **cue) override
    {
        if (cue && !tt_probe_out_ptr((void **)cue)) return E_POINTER;
        if (cue && !mf_poke(cue, (IMFTimedTextCue_ *)nullptr)) return E_POINTER;
        if (!data || !data_size) return E_INVALIDARG;
        if (!tt_mem_readable(data, data_size)) return E_POINTER;
        if (isnan(start) || isnan(duration) || start < 0.0 || duration < 0.0) return E_INVALIDARG;
        tt::guest_array<BYTE, 256> bin(data_size);
        if (!bin.p) return E_OUTOFMEMORY;
        if (!tt_probe_peek_copy(bin.p, data, data_size)) return E_POINTER;
        TimedTextCue *ret = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            TimedTextCue *c = new (std::nothrow) TimedTextCue(next_cue_id_++, track_id_, 3 /* METADATA */, start, duration);
            if (!c || !c->init(u"", bin.p, data_size) || !tt::try_vec_grow(cues_, cues_.size() + 1)) {
                l.unlock();
                if (c) c->Release();
                return E_OUTOFMEMORY;
            }
            cues_.push_back(c);
            if (cue) { c->grab_ref(); ret = c; }
        }
        if (cue && !mf_poke(cue, static_cast<IMFTimedTextCue_ *>(ret))) { ret->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI RemoveCue(IMFTimedTextCue_ *cue) override
    {
        if (!cue) return E_POINTER;
        TimedTextCue *removed = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (size_t i = 0; i < cues_.size(); i++) {
                if (static_cast<IMFTimedTextCue_ *>(cues_[i]) == cue) {
                    removed = cues_[i];
                    cues_.erase(cues_.begin() + (ptrdiff_t)i);
                    break;
                }
            }
        }
        if (!removed) return MF_E_NOT_FOUND;
        removed->Release();
        return S_OK;
    }
};

class TimedTextTrack final : public tt::Com<TimedTextTrack, IMFTimedTextTrack_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD id_;
    std::u16string label_;
    std::u16string language_;
    DWORD kind_;
    bool in_band_ = false;
    bool active_ = false;
    DWORD error_code_ = 0;
    HRESULT ext_error_ = S_OK;
    DWORD ready_state_ = 2 /* LOADED */;
    TimedTextCueList *cues_;
public:
    void grab_ref() { tt::Com<TimedTextTrack, IMFTimedTextTrack_>::AddRef(); }
    TimedTextTrack(DWORD id, std::u16string label, std::u16string lang, DWORD kind, bool active)
        : id_(id), label_(std::move(label)), language_(std::move(lang)), kind_(kind), active_(active),
          cues_(new (std::nothrow) TimedTextCueList(id, kind)) {}
    bool init_ok() const { return cues_ != nullptr; }
    ~TimedTextTrack() { if (cues_) cues_->Release(); }
    void set_active(bool a) { tt::SysvScopedLock l(lock_); active_ = a; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTimedTextTrack });
    }
    DWORD WINAPI GetId() override { return id_; }
    HRESULT WINAPI GetLabel(WCHAR **label) override
    {
        std::u16string copy;
        { tt::SysvScopedLock l(lock_); copy = label_; }
        return co_dup_u16(copy, label);
    }
    HRESULT WINAPI SetLabel(const WCHAR *label) override
    {
        std::u16string s;
        if (!read_wstr_opt(label, s)) return E_POINTER;
        tt::SysvScopedLock l(lock_);
        label_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetLanguage(WCHAR **language) override
    {
        std::u16string copy;
        { tt::SysvScopedLock l(lock_); copy = language_; }
        return co_dup_u16(copy, language);
    }
    DWORD WINAPI GetTrackKind() override { return kind_; }
    BOOL WINAPI IsInBand() override { return in_band_ ? TRUE : FALSE; }
    HRESULT WINAPI GetInBandMetadataTrackDispatchType(WCHAR **dispatch_type) override
    {
        return co_dup_u16(u"", dispatch_type);
    }
    BOOL WINAPI IsActive() override { tt::ScopedLock l(lock_); return active_ ? TRUE : FALSE; }
    DWORD WINAPI GetErrorCode() override { tt::ScopedLock l(lock_); return error_code_; }
    HRESULT WINAPI GetExtendedErrorCode() override { tt::ScopedLock l(lock_); return ext_error_; }
    HRESULT WINAPI GetDataFormat(GUID *format) override
    {
        if (!format || !tt_mem_writable(format, sizeof(*format))) return E_POINTER;
        /* MFSubtitleFormat_WebVTT */
        static const GUID kWebVtt = { 0xc886d215, 0xf485, 0x40bb, { 0x8d, 0xb6, 0xfa, 0xdb, 0xc6, 0x19, 0xa4, 0x5d } };
        *format = kWebVtt;
        return S_OK;
    }
    DWORD WINAPI GetReadyState() override { tt::ScopedLock l(lock_); return ready_state_; }
    HRESULT WINAPI GetCueList(IMFTimedTextCueList_ **cues) override
    {
        if (!tt_probe_out_ptr((void **)cues)) return E_POINTER;
        cues_->AddRef();
        *cues = cues_;
        return S_OK;
    }
};

class TimedTextTrackList final : public tt::Com<TimedTextTrackList, IMFTimedTextTrackList_> {
    std::vector<TimedTextTrack *> tracks_;
public:
    explicit TimedTextTrackList(std::vector<TimedTextTrack *> &&src) noexcept : tracks_(std::move(src)) {}
    ~TimedTextTrackList()
    {
        for (auto *t : tracks_) t->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFTimedTextTrackList });
    }
    DWORD WINAPI GetLength() override { return (DWORD)tracks_.size(); }
    HRESULT WINAPI GetTrack(DWORD index, IMFTimedTextTrack_ **track) override
    {
        if (!tt_probe_out_ptr((void **)track)) return E_POINTER;
        *track = nullptr;
        if (index >= tracks_.size()) return E_INVALIDARG;
        tracks_[index]->AddRef();
        *track = tracks_[index];
        return S_OK;
    }
    HRESULT WINAPI GetTrackById(DWORD id, IMFTimedTextTrack_ **track) override
    {
        if (!tt_probe_out_ptr((void **)track)) return E_POINTER;
        *track = nullptr;
        for (auto *t : tracks_) {
            if (t->GetId() == id) { t->AddRef(); *track = t; return S_OK; }
        }
        return MF_E_NOT_FOUND;
    }
};

class TimedText final : public AggCom<TimedText, IMFTimedText_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBox<IMFTimedTextNotify_> notify_;
    std::vector<TimedTextTrack *> tracks_;
    DWORD next_track_id_ = 1;
    double offset_ = 0.0;
    bool in_band_enabled_ = false;

    tt::ComBox<IMFTimedTextNotify_> snap_notify()
    {
        tt::SysvScopedLock l(lock_);
        return notify_;
    }
public:
    explicit TimedText(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    ~TimedText()
    {
        (void)notify_.detach();
        for (auto *t : tracks_) t->Release();
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TimedText *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->notify_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *nn = self->notify_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                nn->release();
            }
            retry.end();
        }
        delete self;
    }
    tt::ComBoxNode<IMFTimedTextNotify_> *detach_notify() noexcept { return notify_.detach(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFTimedText });
    }
    HRESULT WINAPI RegisterNotifications(IMFTimedTextNotify_ *notify) override
    {
        if (notify && !tt_probe_com_iface(notify, 10, true)) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        tt::ComBox<IMFTimedTextNotify_> nr = notify ? tt::ComBox<IMFTimedTextNotify_>::retain(notify) : tt::ComBox<IMFTimedTextNotify_>{};
        if (notify && !nr) return E_OUTOFMEMORY;
        tt::ComBox<IMFTimedTextNotify_> old;
        {
            tt::SysvScopedLock l(lock_);
            old = std::move(notify_);
            notify_ = std::move(nr);
        }
        return S_OK;
    }
    HRESULT WINAPI SelectTrack(DWORD id, BOOL selected) override
    {
        bool found = false;
        {
            tt::SysvScopedLock l(lock_);
            for (auto *t : tracks_) {
                if (t->GetId() == id) { t->set_active(selected != 0); found = true; break; }
            }
        }
        if (!found) return MF_E_NOT_FOUND;
        tt::CallRefs refs;
        if (auto *n = hold_combox(refs, snap_notify())) {
            if (tt_probe_com_iface(n, 10, true)) { tt::AppCall app; n->TrackSelected(id, selected); }
        }
        return S_OK;
    }
    HRESULT WINAPI AddDataSource(IMFByteStream_ *stream, const WCHAR *label, const WCHAR *language,
                                 DWORD kind, BOOL is_default, DWORD *id) override
    {
        if (id && !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        if (!stream || !probe_vtable(stream, 18)) return E_POINTER;
        if (kind > 3) return E_INVALIDARG;
        std::u16string lbl, lang;
        if (!read_wstr_opt(label, lbl) || !read_wstr_opt(language, lang)) return E_POINTER;
        DWORD tid = 0;
        TimedTextTrack *trk = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(tracks_, tracks_.size() + 1)) return E_OUTOFMEMORY;
            tid = next_track_id_++;
            trk = new (std::nothrow) TimedTextTrack(tid, std::move(lbl), std::move(lang), kind, is_default != 0);
            if (!trk || !trk->init_ok()) { l.unlock(); delete trk; return E_OUTOFMEMORY; }
            tracks_.push_back(trk);
        }
        if (id && !mf_poke(id, tid)) {
            bool erased = false;
            {
                tt::SysvScopedLock l(lock_);
                for (size_t i = tracks_.size(); i--;) {
                    if (tracks_[i] == trk) { tracks_.erase(tracks_.begin() + (ptrdiff_t)i); erased = true; break; }
                }
            }
            if (erased) trk->Release();
            return E_POINTER;
        }
        tt::CallRefs refs;
        if (auto *n = hold_combox(refs, snap_notify())) {
            if (tt_probe_com_iface(n, 10, true)) {
                tt::AppCall app;
                n->TrackAdded(tid);
                n->TrackReadyStateChanged(tid);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI AddDataSourceFromUrl(const WCHAR *url, const WCHAR *label, const WCHAR *language,
                                        DWORD kind, BOOL is_default, DWORD *id) override
    {
        if (id && !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        if (!url) return E_POINTER;
        if (kind > 3) return E_INVALIDARG;
        {
            std::u16string u;
            if (!read_wstr_opt(url, u)) return E_POINTER;
            if (u.empty()) return E_INVALIDARG;
        }
        std::u16string lbl, lang;
        if (!read_wstr_opt(label, lbl) || !read_wstr_opt(language, lang)) return E_POINTER;
        DWORD tid = 0;
        TimedTextTrack *trk = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(tracks_, tracks_.size() + 1)) return E_OUTOFMEMORY;
            tid = next_track_id_++;
            trk = new (std::nothrow) TimedTextTrack(tid, std::move(lbl), std::move(lang), kind, is_default != 0);
            if (!trk || !trk->init_ok()) { l.unlock(); delete trk; return E_OUTOFMEMORY; }
            tracks_.push_back(trk);
        }
        if (id && !mf_poke(id, tid)) {
            bool erased = false;
            {
                tt::SysvScopedLock l(lock_);
                for (size_t i = tracks_.size(); i--;) {
                    if (tracks_[i] == trk) { tracks_.erase(tracks_.begin() + (ptrdiff_t)i); erased = true; break; }
                }
            }
            if (erased) trk->Release();
            return E_POINTER;
        }
        tt::CallRefs refs;
        if (auto *n = hold_combox(refs, snap_notify())) {
            if (tt_probe_com_iface(n, 10, true)) {
                tt::AppCall app;
                n->TrackAdded(tid);
                n->TrackReadyStateChanged(tid);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI AddTrack(const WCHAR *label, const WCHAR *language, DWORD kind, IMFTimedTextTrack_ **track) override
    {
        if (!tt_probe_out_ptr((void **)track)) return E_POINTER;
        *track = nullptr;
        if (kind > 3) return E_INVALIDARG;
        std::u16string lbl, lang;
        if (!read_wstr_opt(label, lbl) || !read_wstr_opt(language, lang)) return E_POINTER;
        TimedTextTrack *t = nullptr;
        DWORD tid = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(tracks_, tracks_.size() + 1)) return E_OUTOFMEMORY;
            tid = next_track_id_++;
            t = new (std::nothrow) TimedTextTrack(tid, std::move(lbl), std::move(lang), kind, false);
            if (!t || !t->init_ok()) { l.unlock(); delete t; return E_OUTOFMEMORY; }
            tracks_.push_back(t);
            t->grab_ref();
        }
        if (!mf_poke(track, static_cast<IMFTimedTextTrack_ *>(t))) {
            bool erased = false;
            {
                tt::SysvScopedLock l(lock_);
                for (size_t i = tracks_.size(); i--;) {
                    if (tracks_[i] == t) { tracks_.erase(tracks_.begin() + (ptrdiff_t)i); erased = true; break; }
                }
            }
            if (erased) t->Release();
            t->Release();
            return E_POINTER;
        }
        tt::CallRefs refs;
        if (auto *n = hold_combox(refs, snap_notify())) {
            if (tt_probe_com_iface(n, 10, true)) { tt::AppCall app; n->TrackAdded(tid); }
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveTrack(IMFTimedTextTrack_ *track) override
    {
        if (!track) return E_POINTER;
        TimedTextTrack *removed = nullptr;
        DWORD tid = 0;
        {
            tt::SysvScopedLock l(lock_);
            for (size_t i = 0; i < tracks_.size(); i++) {
                if (static_cast<IMFTimedTextTrack_ *>(tracks_[i]) == track) {
                    removed = tracks_[i];
                    tid = removed->GetId();
                    tracks_.erase(tracks_.begin() + (ptrdiff_t)i);
                    break;
                }
            }
        }
        if (!removed) return MF_E_NOT_FOUND;
        removed->Release();
        tt::CallRefs refs;
        if (auto *n = hold_combox(refs, snap_notify())) {
            if (tt_probe_com_iface(n, 10, true)) { tt::AppCall app; n->TrackRemoved(tid); }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCueTimeOffset(double *offset) override
    {
        if (!offset || !tt_mem_writable(offset, sizeof(*offset))) return E_POINTER;
        double v;
        { tt::ScopedLock l(lock_); v = offset_; }
        if (!tt_probe_poke_copy(offset, &v, sizeof(v))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetCueTimeOffset(double offset) override
    {
        if (isnan(offset) || isinf(offset)) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        offset_ = offset;
        return S_OK;
    }
    HRESULT filter_tracks(IMFTimedTextTrackList_ **tracks, int mode)
    {
        if (!tt_probe_out_ptr((void **)tracks)) return E_POINTER;
        if (!mf_poke(tracks, (IMFTimedTextTrackList_ *)nullptr)) return E_POINTER;
        std::vector<TimedTextTrack *> sel;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(sel, tracks_.size())) return E_OUTOFMEMORY;
            for (auto *t : tracks_) {
                DWORD k = t->GetTrackKind();
                if (mode == 0 ||
                    (mode == 1 && t->IsActive()) ||
                    (mode == 2 && (k == 1 || k == 2)) ||
                    (mode == 3 && k == 3)) {
                    t->grab_ref();
                    sel.push_back(t);
                }
            }
        }
        IMFTimedTextTrackList_ *res = new (std::nothrow) TimedTextTrackList(std::move(sel));
        if (!res) {
            for (auto *t : sel) t->Release();
            return E_OUTOFMEMORY;
        }
        if (!mf_poke(tracks, res)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetTracks(IMFTimedTextTrackList_ **tracks) override { return filter_tracks(tracks, 0); }
    HRESULT WINAPI GetActiveTracks(IMFTimedTextTrackList_ **tracks) override { return filter_tracks(tracks, 1); }
    HRESULT WINAPI GetTextTracks(IMFTimedTextTrackList_ **tracks) override { return filter_tracks(tracks, 2); }
    HRESULT WINAPI GetMetadataTracks(IMFTimedTextTrackList_ **tracks) override { return filter_tracks(tracks, 3); }
    HRESULT WINAPI SetInBandEnabled(BOOL enabled) override
    {
        tt::ScopedLock l(lock_);
        in_band_enabled_ = enabled != 0;
        return S_OK;
    }
    BOOL WINAPI IsInBandEnabled() override { tt::ScopedLock l(lock_); return in_band_enabled_ ? TRUE : FALSE; }
};

struct TimedTextState { TimedText tt; explicit TimedTextState(tt::IUnknown *owner) : tt(owner) {} };
TimedTextState *new_timed_text_state(tt::IUnknown *owner) { return new (std::nothrow) TimedTextState(owner); }
void delete_timed_text_state(TimedTextState *st)
{
    if (!st) return;
    tt::ComBoxNode<IMFTimedTextNotify_> *notify = st->tt.detach_notify();
    delete st;
    if (notify && !tt_unwind_ending) notify->release();
}
HRESULT qi_timed_text(TimedTextState *st, const GUID &iid, void **out)
{
    if (!st) return E_NOINTERFACE;
    return st->tt.QueryInterface(iid, out);
}

/* ================================================================== 3. MSE & EME (9 interfaces) */

static bool zero_out(void **p)
{
    void *z = nullptr;
    return p && tt_probe_poke_copy(p, &z, sizeof z);
}

class SourceBuffer final : public tt::Com<SourceBuffer, IMFSourceBuffer_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string mime_;
    tt::ComBox<IMFSourceBufferNotify_> notify_;
    bool updating_ = false;
    double ts_offset_ = 0.0;
    double win_start_ = 0.0;
    double win_end_ = HUGE_VAL;
    uint64_t total_bytes_ = 0;
    std::vector<std::pair<double, double>> ranges_;

    tt::ComBox<IMFSourceBufferNotify_> snap_notify()
    {
        tt::SysvScopedLock l(lock_);
        return notify_;
    }
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SourceBuffer *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->notify_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *nn = self->notify_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                nn->release();
            }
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
    void grab_ref() { AddRef(); }
    SourceBuffer(std::u16string mime, tt::ComBox<IMFSourceBufferNotify_> notify)
        : mime_(std::move(mime)), notify_(std::move(notify)) {}
    ~SourceBuffer()
    {
        (void)notify_.detach();
        pthread_mutex_destroy(&lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFSourceBuffer });
    }
    BOOL WINAPI GetUpdating() override { tt::ScopedLock l(lock_); return updating_ ? TRUE : FALSE; }
    HRESULT WINAPI GetBuffered(IMFMediaTimeRange_ **buffered) override
    {
        if (!zero_out((void **)buffered)) return E_POINTER;
        MseTimeRange *r = new (std::nothrow) MseTimeRange;
        if (!r) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            for (const auto &x : ranges_) r->AddRange(x.first, x.second);
        }
        IMFMediaTimeRange_ *out_p = r;
        if (!tt_probe_poke_copy(buffered, &out_p, sizeof out_p)) {
            r->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    double WINAPI GetTimeStampOffset() override { tt::ScopedLock l(lock_); return ts_offset_; }
    HRESULT WINAPI SetTimeStampOffset(double offset) override
    {
        if (isnan(offset) || isinf(offset)) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (updating_) return E_INVALID_OPERATION_;
        ts_offset_ = offset;
        return S_OK;
    }
    double WINAPI GetAppendWindowStart() override { tt::ScopedLock l(lock_); return win_start_; }
    HRESULT WINAPI SetAppendWindowStart(double time) override
    {
        if (isnan(time) || time < 0.0) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (updating_ || time >= win_end_) return E_INVALIDARG;
        win_start_ = time;
        return S_OK;
    }
    double WINAPI GetAppendWindowEnd() override { tt::ScopedLock l(lock_); return win_end_; }
    HRESULT WINAPI SetAppendWindowEnd(double time) override
    {
        if (isnan(time)) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (updating_ || time <= win_start_) return E_INVALIDARG;
        win_end_ = time;
        return S_OK;
    }
    static void unwind_updating(void *p)
    {
        if (!p) return;
        auto *self = (SourceBuffer *)p;
        tt_mutex_lock_plain(&self->lock_);
        self->updating_ = false;
        tt_mutex_unlock_plain(&self->lock_);
    }
    HRESULT append_len(uint64_t len)
    {
        tt::SelfPin<SourceBuffer> self_pin(this);
        tt::UnwindUndo upd_undo((void *)nullptr, unwind_updating, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock_);
            if (updating_) return E_INVALID_OPERATION_;
            uint64_t next_total = 0;
            if (!tt::checked_add(total_bytes_, len, &next_total)) return E_OUTOFMEMORY;
            updating_ = true;
            upd_undo.held(this);
        }
        tt::CallRefs refs;
        IMFSourceBufferNotify_ *n = hold_combox(refs, snap_notify());
        if (n && tt_probe_com_iface(n, 8, true)) { tt::AppCall app; n->OnUpdateStart(); }
        bool oom = false;
        {
            tt::SysvScopedLock l(lock_);
            if (len > 0) {
                double s = ts_offset_ > win_start_ ? ts_offset_ : win_start_;
                double dur = (double)len / 10000.0;
                double e = s + (dur > 0.01 ? dur : 0.01);
                if (e > win_end_) e = win_end_;
                if (e > s) {
                    bool merged = false;
                    for (auto &r : ranges_) {
                        if (r.first <= e && s <= r.second) {
                            if (s < r.first) r.first = s;
                            if (e > r.second) r.second = e;
                            merged = true;
                            break;
                        }
                    }
                    if (!merged) {
                        if (!tt::try_vec_grow(ranges_, ranges_.size() + 1)) oom = true;
                        else ranges_.push_back({ s, e });
                    }
                }
            }
            if (!oom) {
                uint64_t next_total = 0;
                if (tt::checked_add(total_bytes_, len, &next_total)) total_bytes_ = next_total;
            }
            updating_ = false;
            upd_undo.end();
        }
        if (oom) return E_OUTOFMEMORY;
        if (n && tt_probe_com_iface(n, 8, true)) {
            tt::AppCall app;
            n->OnUpdate();
            n->OnUpdateEnd();
        }
        return S_OK;
    }
    HRESULT WINAPI Append(const BYTE *data, DWORD len) override
    {
        if (len && (!data || !tt_mem_readable(data, len))) return E_POINTER;
        return append_len(len);
    }
    HRESULT WINAPI AppendByteStream(IMFByteStream_ *stream, ULONGLONG *max_len) override
    {
        if (!stream || !tt_probe_com_iface(stream, 10, true)) return E_POINTER;
        if (max_len && !tt_mem_readable(max_len, sizeof(*max_len))) return E_POINTER;
        ULONGLONG cap = max_len ? *max_len : UINT64_MAX;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        BYTE chunk[16384];
        uint64_t total_read = 0;
        while (total_read < cap) {
            size_t want = (size_t)((cap - total_read < sizeof(chunk)) ? (cap - total_read) : sizeof(chunk));
            size_t got = 0;
            HRESULT hr = tt_bytestream_read_exact(stream, chunk, want, &got, S_FALSE, false, true, true);
            if (hr < 0) return hr;
            if (got == 0) break;
            total_read += got;
            if (hr == S_FALSE || got < want) break;
        }
        return append_len(total_read);
    }
    HRESULT WINAPI Abort() override
    {
        {
            tt::SysvScopedLock l(lock_);
            updating_ = false;
        }
        tt::CallRefs refs;
        if (auto *n = hold_combox(refs, snap_notify())) {
            if (tt_probe_com_iface(n, 8, true)) { tt::AppCall app; n->OnAbort(); }
        }
        return S_OK;
    }
    HRESULT WINAPI Remove(double start, double end) override
    {
        if (isnan(start) || isnan(end) || start < 0.0 || end <= start) return E_INVALIDARG;
        tt::SelfPin<SourceBuffer> self_pin(this);
        tt::UnwindUndo upd_undo((void *)nullptr, unwind_updating, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock_);
            if (updating_) return E_INVALID_OPERATION_;
            updating_ = true;
            upd_undo.held(this);
        }
        tt::CallRefs refs;
        IMFSourceBufferNotify_ *n = hold_combox(refs, snap_notify());
        if (n && tt_probe_com_iface(n, 8, true)) { tt::AppCall app; n->OnUpdateStart(); }
        bool oom = false;
        {
            tt::SysvScopedLock l(lock_);
            std::vector<std::pair<double, double>> kept;
            size_t exact_kept = 0;
            for (const auto &r : ranges_) {
                if (r.second <= start || r.first >= end) {
                    exact_kept++;
                } else {
                    if (r.first < start) exact_kept++;
                    if (r.second > end) exact_kept++;
                }
            }
            if (exact_kept && !tt::try_vec_grow(kept, exact_kept)) {
                oom = true;
            } else {
                for (const auto &r : ranges_) {
                    if (r.second <= start || r.first >= end) {
                        kept.push_back(r);
                    } else {
                        if (r.first < start) kept.push_back({ r.first, start });
                        if (r.second > end) kept.push_back({ end, r.second });
                    }
                }
                ranges_.swap(kept);
            }
            updating_ = false;
            upd_undo.end();
        }
        if (oom) return E_OUTOFMEMORY;
        if (n && tt_probe_com_iface(n, 8, true)) {
            tt::AppCall app;
            n->OnUpdate();
            n->OnUpdateEnd();
        }
        return S_OK;
    }
};

class SourceBufferList final : public tt::Com<SourceBufferList, IMFSourceBufferList_> {
    LONG own_refs_ = 1;
    std::vector<SourceBuffer *> bufs_;
public:
    explicit SourceBufferList(std::vector<SourceBuffer *> &&src) noexcept : bufs_(std::move(src)) {}
    ~SourceBufferList() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SourceBufferList *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->bufs_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->bufs_.empty()) {
                SourceBuffer *b = self->bufs_.back();
                self->bufs_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->Release();
            }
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
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFSourceBufferList });
    }
    DWORD WINAPI GetLength() override { return (DWORD)bufs_.size(); }
    IMFSourceBuffer_ *WINAPI GetSourceBuffer(DWORD index) override
    {
        if (index >= bufs_.size()) return nullptr;
        bufs_[index]->AddRef();
        return bufs_[index];
    }
};

class MediaSourceExtension final : public tt::Com<MediaSourceExtension, IMFMediaSourceExtension_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBox<IMFMediaSourceExtensionNotify_> notify_;
    DWORD ready_state_ = 2 /* MF_MSE_READY_OPEN */;
    double duration_ = NAN;
    std::vector<SourceBuffer *> bufs_;

    tt::ComBox<IMFMediaSourceExtensionNotify_> snap_notify()
    {
        tt::SysvScopedLock l(lock_);
        return notify_;
    }
public:
    explicit MediaSourceExtension(tt::ComBox<IMFMediaSourceExtensionNotify_> notify)
        : notify_(std::move(notify)) {}
    ~MediaSourceExtension()
    {
        (void)notify_.detach();
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<MediaSourceExtension *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->bufs_.empty() || self->notify_) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->bufs_.empty()) {
                SourceBuffer *b = self->bufs_.back();
                self->bufs_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->Release();
            }
            if (auto *nn = self->notify_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                nn->release();
            }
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
    void fire_open()
    {
        tt::CallRefs refs;
        if (auto *n = hold_combox(refs, snap_notify())) {
            if (tt_probe_com_iface(n, 6, true)) { tt::AppCall app; n->OnSourceOpen(); }
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFMediaSourceExtension });
    }
    IMFSourceBufferList_ *snapshot_bufs()
    {
        std::vector<SourceBuffer *> snap;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(snap, bufs_.size())) return nullptr;
            for (auto *b : bufs_) { b->grab_ref(); snap.push_back(b); }
        }
        auto *res = new (std::nothrow) SourceBufferList(std::move(snap));
        if (!res) for (auto *b : snap) b->Release();
        return res;
    }
    IMFSourceBufferList_ *WINAPI GetSourceBuffers() override { return snapshot_bufs(); }
    IMFSourceBufferList_ *WINAPI GetActiveSourceBuffers() override { return snapshot_bufs(); }
    DWORD WINAPI GetReadyState() override { tt::ScopedLock l(lock_); return ready_state_; }
    double WINAPI GetDuration() override { tt::ScopedLock l(lock_); return duration_; }
    HRESULT WINAPI SetDuration(double duration) override
    {
        if (isnan(duration) || duration < 0.0) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (ready_state_ == 1 /* CLOSED */) return E_INVALID_OPERATION_;
        duration_ = duration;
        return S_OK;
    }
    HRESULT WINAPI AddSourceBuffer(BSTR type, IMFSourceBufferNotify_ *notify, IMFSourceBuffer_ **source_buffer) override
    {
        if (!tt_probe_out_ptr((void **)source_buffer)) return E_POINTER;
        *source_buffer = nullptr;
        if (!type) return E_INVALIDARG;
        if (notify && !probe_vtable(notify, 8)) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        auto *mime = new (std::nothrow) std::u16string();
        if (!mime) return E_OUTOFMEMORY;
        self.hold(mime, [](void *q) { delete static_cast<std::u16string *>(q); });
        if (!read_wstr_opt(type, *mime)) return E_POINTER;
        if (!mime_is_supported(*mime)) return MF_E_MEDIA_ENGINE_ERR_SRC_NOT_SUPPORTED_;
        tt::ComBox<IMFSourceBufferNotify_> nb = notify ? tt::ComBox<IMFSourceBufferNotify_>::retain(notify) : tt::ComBox<IMFSourceBufferNotify_>{};
        if (notify && !nb) return E_OUTOFMEMORY;
        SourceBuffer *sb = new (std::nothrow) SourceBuffer(std::move(*mime), std::move(nb));
        if (!sb) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            if (ready_state_ == 1 /* CLOSED */) {
                l.unlock();
                sb->Release();
                return E_INVALID_OPERATION_;
            }
            if (!tt::try_vec_grow(bufs_, bufs_.size() + 1)) {
                l.unlock();
                sb->Release();
                return E_OUTOFMEMORY;
            }
            bufs_.push_back(sb);
            sb->grab_ref();
        }
        if (!mf_poke(source_buffer, static_cast<IMFSourceBuffer_ *>(sb))) {
            bool erased = false;
            {
                tt::SysvScopedLock l(lock_);
                for (size_t i = bufs_.size(); i--;) {
                    if (bufs_[i] == sb) { bufs_.erase(bufs_.begin() + (ptrdiff_t)i); erased = true; break; }
                }
            }
            if (erased) sb->Release();
            sb->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveSourceBuffer(IMFSourceBuffer_ *source_buffer) override
    {
        if (!source_buffer) return E_POINTER;
        SourceBuffer *removed = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (size_t i = 0; i < bufs_.size(); i++) {
                if (static_cast<IMFSourceBuffer_ *>(bufs_[i]) == source_buffer) {
                    removed = bufs_[i];
                    bufs_.erase(bufs_.begin() + (ptrdiff_t)i);
                    break;
                }
            }
        }
        if (!removed) return MF_E_NOT_FOUND;
        removed->Release();
        return S_OK;
    }
    HRESULT WINAPI SetEndOfStream(DWORD error) override
    {
        if (error > 3 /* MF_MSE_ERROR_UNKNOWN_ERROR */) return E_INVALIDARG;
        {
            tt::SysvScopedLock l(lock_);
            ready_state_ = 3 /* MF_MSE_READY_ENDED */;
        }
        tt::CallRefs refs;
        if (auto *n = hold_combox(refs, snap_notify())) {
            if (tt_probe_com_iface(n, 6, true)) { tt::AppCall app; n->OnSourceEnded(); }
        }
        return S_OK;
    }
    BOOL WINAPI IsTypeSupported(BSTR type) override
    {
        if (!type) return FALSE;
        std::u16string mime;
        if (!read_wstr_opt(type, mime)) return FALSE;
        return mime_is_supported(mime) ? TRUE : FALSE;
    }
    IMFSourceBuffer_ *WINAPI GetSourceBuffer(DWORD stream_index) override
    {
        tt::SysvScopedLock l(lock_);
        if (stream_index >= bufs_.size()) return nullptr;
        bufs_[stream_index]->grab_ref();
        return bufs_[stream_index];
    }
};

class CdmSuspendNotify final : public tt::Com<CdmSuspendNotify, IMFCdmSuspendNotify_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    bool suspended_ = false;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFCdmSuspendNotify });
    }
    HRESULT WINAPI Begin() override { tt::ScopedLock l(lock_); suspended_ = true; return S_OK; }
    HRESULT WINAPI End() override { tt::ScopedLock l(lock_); suspended_ = false; return S_OK; }
};

class MediaKeySession final : public tt::Com<MediaKeySession, IMFMediaKeySession_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string key_system_;
    std::u16string session_id_;
    tt::ComBox<IMFMediaKeySessionNotify_> notify_;
    USHORT err_code_ = 0;
    DWORD sys_err_ = 0;
    bool closed_ = false;
    std::unique_ptr<BYTE[]> key_data_;
    size_t key_len_ = 0;
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<MediaKeySession *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->notify_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *nn = self->notify_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                nn->release();
            }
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
    MediaKeySession(std::u16string ks, std::u16string sid, tt::ComBox<IMFMediaKeySessionNotify_> notify)
        : key_system_(std::move(ks)), session_id_(std::move(sid)), notify_(std::move(notify)) {}
    ~MediaKeySession() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFMediaKeySession });
    }
    HRESULT WINAPI TT_NOSP GetError(USHORT *code, DWORD *system_code) override
    {
        if (!code || !system_code ||
            !tt_mem_writable(code, sizeof(*code)) || !tt_mem_writable(system_code, sizeof(*system_code)))
            return E_POINTER;
        USHORT ec;
        DWORD sc;
        {
            tt::ScopedLock l(lock_);
            ec = err_code_;
            sc = sys_err_;
        }
        if (!tt_probe_poke_copy(code, &ec, sizeof(ec)) || !mf_poke(system_code, sc)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_KeySystem(BSTR *key_system) override
    {
        std::u16string ks;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_str_reserve(ks, key_system_.size())) return E_OUTOFMEMORY;
            ks = key_system_;
        }
        return bstr_dup_u16(ks, key_system);
    }
    HRESULT WINAPI get_SessionId(BSTR *session_id) override
    {
        std::u16string sid;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_str_reserve(sid, session_id_.size())) return E_OUTOFMEMORY;
            sid = session_id_;
        }
        return bstr_dup_u16(sid, session_id);
    }
    HRESULT WINAPI Update(const BYTE *key, DWORD key_len) override
    {
        if (!key || !key_len) return E_INVALIDARG;
        if (!tt_mem_readable(key, key_len)) return E_POINTER;
        std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[key_len]);
        if (!buf) return E_OUTOFMEMORY;
        if (!tt_probe_peek_copy(buf.get(), key, key_len)) return E_POINTER;
        std::unique_ptr<BYTE[]> old_key;
        tt::ComBox<IMFMediaKeySessionNotify_> n;
        {
            tt::SysvScopedLock l(lock_);
            if (closed_) return MF_E_SHUTDOWN;
            old_key = std::move(key_data_);
            key_data_ = std::move(buf);
            key_len_ = key_len;
            n = notify_;
        }
        old_key.reset();
        tt::CallRefs refs;
        if (auto *np = hold_combox(refs, std::move(n))) {
            if (tt_probe_com_iface(np, 6, true)) { tt::AppCall app; np->KeyAdded(); }
        }
        return S_OK;
    }
    HRESULT WINAPI Close() override
    {
        tt::ComBox<IMFMediaKeySessionNotify_> old;
        {
            tt::ScopedLock l(lock_);
            closed_ = true;
            old = std::move(notify_);
        }
        return S_OK;
    }
};

class MediaKeys final : public tt::Com<MediaKeys, IMFMediaKeys_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string key_system_;
    bool shutdown_ = false;
    DWORD next_session_id_ = 1;
public:
    explicit MediaKeys(std::u16string ks) : key_system_(std::move(ks)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFMediaKeys });
    }
    HRESULT WINAPI CreateSession(BSTR mime_type, const BYTE *init_data, DWORD init_data_len,
                                 const BYTE *custom_data, DWORD custom_data_len,
                                 IMFMediaKeySessionNotify_ *notify, IMFMediaKeySession_ **session) override
    {
        if (!tt_probe_out_ptr((void **)session)) return E_POINTER;
        *session = nullptr;
        {
            std::u16string mime;
            if (!read_wstr_opt(mime_type, mime)) return E_POINTER;
        }
        if (init_data_len && (!init_data || !tt_mem_readable(init_data, init_data_len))) return E_POINTER;
        if (custom_data_len && (!custom_data || !tt_mem_readable(custom_data, custom_data_len))) return E_POINTER;
        if (notify && !probe_vtable(notify, 6)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBox<IMFMediaKeySessionNotify_> nb = notify ? tt::ComBox<IMFMediaKeySessionNotify_>::retain(notify) : tt::ComBox<IMFMediaKeySessionNotify_>{};
        if (notify && !nb) return E_OUTOFMEMORY;
        tt::ComBox<IMFMediaKeySessionNotify_> nb_call = nb;
        std::u16string ks, sid;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            char buf[32];
            int n = snprintf(buf, sizeof(buf), "%u", next_session_id_);
            size_t slen = n > 0 ? (size_t)n : 0u;
            if (!tt::try_str_reserve(ks, key_system_.size()) ||
                !tt::try_str_reserve(sid, slen))
                return E_OUTOFMEMORY;
            next_session_id_++;
            ks = key_system_;
            for (size_t i = 0; i < slen; i++) sid.push_back((char16_t)(unsigned char)buf[i]);
        }
        MediaKeySession *s = new (std::nothrow) MediaKeySession(std::move(ks), std::move(sid), std::move(nb));
        if (!s) return E_OUTOFMEMORY;
        if (!mf_poke(session, static_cast<IMFMediaKeySession_ *>(s))) {
            s->Release();
            return E_POINTER;
        }
        if (auto *np = hold_combox(refs, std::move(nb_call))) {
            const BYTE *msg = (init_data && init_data_len) ? init_data : nullptr;
            DWORD msg_len = (init_data && init_data_len) ? init_data_len : 2u;
            if (!msg) {
                BYTE *kbuf = static_cast<BYTE *>(tt_heap_alloc(2, false));
                if (!kbuf) return S_OK;
                kbuf[0] = '{'; kbuf[1] = '}';
                refs.hold(kbuf, tt_heap_free);
                msg = kbuf;
            }
            BSTR dst = tt_SysAllocString((const WCHAR *)u"");
            if (dst) refs.hold(dst, [](void *q) { tt_SysFreeString(static_cast<BSTR>(q)); });
            { tt::AppCall app; np->KeyMessage(dst, msg, msg_len); }
        }
        return S_OK;
    }
    HRESULT WINAPI get_KeySystem(BSTR *key_system) override
    {
        if (!tt_probe_out_ptr((void **)key_system)) return E_POINTER;
        *key_system = nullptr;
        std::u16string ks;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            ks = key_system_;
        }
        return bstr_dup_u16(ks, key_system);
    }
    HRESULT WINAPI Shutdown() override { tt::ScopedLock l(lock_); shutdown_ = true; return S_OK; }
    HRESULT WINAPI GetSuspendNotify(IMFCdmSuspendNotify_ **notify) override
    {
        if (!tt_probe_out_ptr((void **)notify)) return E_POINTER;
        *notify = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        IMFCdmSuspendNotify_ *n = new (std::nothrow) CdmSuspendNotify;
        if (!n) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(notify, &n, sizeof n)) { n->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* ================================================================== 4. MediaEngine Companion Interfaces */

class MediaEngineExtension final : public AggCom<MediaEngineExtension, IMFMediaEngineExtension_> {
public:
    explicit MediaEngineExtension(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFMediaEngineExtension });
    }
    HRESULT WINAPI CanPlayType(BOOL, BSTR mime_type, DWORD *answer) override
    {
        if (!answer || !tt_mem_writable(answer, sizeof(*answer))) return E_POINTER;
        *answer = 0 /* NOT_SUPPORTED */;
        if (!mime_type) return S_OK;
        std::u16string m;
        if (!read_wstr_opt(mime_type, m)) return E_POINTER;
        *answer = mime_is_supported(m) ? 1 /* MAYBE */ : 0;
        return S_OK;
    }
    HRESULT WINAPI BeginCreateObject(BSTR url, IMFByteStream_ *bytestream, DWORD type,
                                     tt::IUnknown **cancel_cookie, IMFAsyncCallback_ *callback, tt::IUnknown *state) override
    {
        if (cancel_cookie) {
            if (!tt_probe_out_ptr((void **)cancel_cookie)) return E_POINTER;
            *cancel_cookie = nullptr;
        }
        if (!callback || !probe_vtable(callback, 5)) return E_POINTER;
        if (state && !probe_vtable(state, 3)) return E_INVALIDARG;
        if (bytestream && !probe_vtable(bytestream, 18)) return E_INVALIDARG;
        {
            std::u16string u;
            if (!read_wstr_opt(url, u)) return E_POINTER;
        }
        if (type > 1) return E_INVALIDARG;
        tt::CallRefs refs;
        IMFAsyncResult_ *res = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = tt_mf_create_async_result(bytestream, callback, state, &res); }
        if (hr < 0 || !res) return hr < 0 ? hr : E_OUTOFMEMORY;
        refs.hold(res, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
        res->SetStatus(bytestream ? S_OK : MF_E_UNSUPPORTED_SCHEME);
        return tt_mf_invoke(res);
    }
    HRESULT WINAPI CancelObjectCreation(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI EndCreateObject(IMFAsyncResult_ *result, tt::IUnknown **object) override
    {
        if (!tt_probe_out_ptr((void **)object)) return E_POINTER;
        *object = nullptr;
        if (!result || !tt_probe_com_iface(result, 7, true)) return E_POINTER;
        HRESULT hr;
        { tt::AppCall app; hr = result->GetStatus(); }
        if (hr < 0) return hr;
        tt::AppCall app;
        return result->GetObject(object);
    }
};

class MediaEngineSrcElements final : public AggCom<MediaEngineSrcElements, IMFMediaEngineSrcElements_> {
    struct Elem { std::u16string url, type, media; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Elem> elems_;
public:
    explicit MediaEngineSrcElements(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFMediaEngineSrcElements });
    }
    DWORD WINAPI GetLength() override { tt::ScopedLock l(lock_); return (DWORD)elems_.size(); }
    HRESULT WINAPI GetURL(DWORD index, BSTR *url) override
    {
        if (!tt_probe_out_ptr((void **)url)) return E_POINTER;
        *url = nullptr;
        std::u16string copy;
        {
            tt::SysvScopedLock l(lock_);
            if (index >= elems_.size()) return E_INVALIDARG;
            copy = elems_[index].url;
        }
        return bstr_dup_u16(copy, url);
    }
    HRESULT WINAPI GetType(DWORD index, BSTR *type) override
    {
        if (!tt_probe_out_ptr((void **)type)) return E_POINTER;
        *type = nullptr;
        std::u16string copy;
        {
            tt::SysvScopedLock l(lock_);
            if (index >= elems_.size()) return E_INVALIDARG;
            copy = elems_[index].type;
        }
        return bstr_dup_u16(copy, type);
    }
    HRESULT WINAPI GetMedia(DWORD index, BSTR *media) override
    {
        if (!tt_probe_out_ptr((void **)media)) return E_POINTER;
        *media = nullptr;
        std::u16string copy;
        {
            tt::SysvScopedLock l(lock_);
            if (index >= elems_.size()) return E_INVALIDARG;
            copy = elems_[index].media;
        }
        return bstr_dup_u16(copy, media);
    }
    HRESULT WINAPI AddElement(BSTR url, BSTR type, BSTR media) override
    {
        Elem e;
        if (!read_wstr_opt(url, e.url) || !read_wstr_opt(type, e.type) || !read_wstr_opt(media, e.media))
            return E_POINTER;
        tt::SysvScopedLock l(lock_);
        if (!tt::try_vec_grow(elems_, elems_.size() + 1)) return E_OUTOFMEMORY;
        elems_.push_back(std::move(e));
        return S_OK;
    }
    HRESULT WINAPI RemoveAllElements() override { tt::SysvScopedLock l(lock_); elems_.clear(); return S_OK; }
};

class MediaEngineAudioEndpointId final : public AggCom<MediaEngineAudioEndpointId, IMFMediaEngineAudioEndpointId_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string endpoint_;
public:
    explicit MediaEngineAudioEndpointId(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFMediaEngineAudioEndpointId });
    }
    HRESULT WINAPI SetAudioEndpointId(const WCHAR *id) override
    {
        std::u16string s;
        if (!read_wstr_opt(id, s)) return E_POINTER;
        tt::SysvScopedLock l(lock_);
        endpoint_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetAudioEndpointId(WCHAR **id) override
    {
        std::u16string copy;
        { tt::SysvScopedLock l(lock_); copy = endpoint_; }
        return co_dup_u16(copy, id);
    }
};

struct EngineExtState {
    MediaEngineExtension ext;
    MediaEngineSrcElements src_elems;
    MediaEngineAudioEndpointId endpoint;
    explicit EngineExtState(tt::IUnknown *owner) : ext(owner), src_elems(owner), endpoint(owner) {}
};
EngineExtState *new_engine_ext_state(tt::IUnknown *owner) { return new (std::nothrow) EngineExtState(owner); }
void delete_engine_ext_state(EngineExtState *st) { delete st; }
HRESULT qi_engine_ext(EngineExtState *st, const GUID &iid, void **out)
{
    if (!st) return E_NOINTERFACE;
    if (iid == IID_IMFMediaEngineExtension) return st->ext.QueryInterface(iid, out);
    if (iid == IID_IMFMediaEngineSrcElements) return st->src_elems.QueryInterface(iid, out);
    if (iid == IID_IMFMediaEngineAudioEndpointId) return st->endpoint.QueryInterface(iid, out);
    return E_NOINTERFACE;
}

/* ================================================================== 5. ByteStream Companion Interfaces */

class ByteStreamBuffering final : public AggCom<ByteStreamBuffering, IMFByteStreamBuffering_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    MFBYTESTREAM_BUFFERING_PARAMS_ params_ = {};
    bool enabled_ = false;
public:
    explicit ByteStreamBuffering(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFByteStreamBuffering });
    }
    HRESULT WINAPI TT_NOSP SetBufferingParams(MFBYTESTREAM_BUFFERING_PARAMS_ *params) override
    {
        if (!params || !tt_mem_readable(params, sizeof(*params))) return E_POINTER;
        MFBYTESTREAM_BUFFERING_PARAMS_ p{};
        if (!tt_probe_peek_copy(&p, params, sizeof(p))) return E_POINTER;
        size_t bucket_bytes = 0;
        if (p.cBuckets && !tt::checked_mul((size_t)p.cBuckets, sizeof(MF_LEAKY_BUCKET_PAIR_), &bucket_bytes))
            return E_INVALIDARG;
        if (p.cBuckets && (!p.prgBuckets || !tt_mem_readable(p.prgBuckets, bucket_bytes)))
            return E_POINTER;
        p.prgBuckets = nullptr;
        p.cBuckets = 0;
        tt::ScopedLock l(lock_);
        params_ = p;
        return S_OK;
    }
    HRESULT WINAPI EnableBuffering(BOOL enable) override { tt::ScopedLock l(lock_); enabled_ = enable != 0; return S_OK; }
    HRESULT WINAPI StopBuffering() override { tt::ScopedLock l(lock_); enabled_ = false; return S_OK; }
};

class ByteStreamTimeSeek final : public AggCom<ByteStreamTimeSeek, IMFByteStreamTimeSeek_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    QWORD start_ = 0, stop_ = 0, dur_ = 0;
public:
    explicit ByteStreamTimeSeek(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFByteStreamTimeSeek });
    }
    HRESULT WINAPI IsTimeSeekSupported(BOOL *is_supported) override
    {
        if (!is_supported || !tt_mem_writable(is_supported, sizeof(*is_supported))) return E_POINTER;
        *is_supported = FALSE;
        return S_OK;
    }
    HRESULT WINAPI TimeSeek(QWORD position) override
    {
        tt::ScopedLock l(lock_);
        start_ = position;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetTimeSeekResult(QWORD *start_time, QWORD *stop_time, QWORD *duration) override
    {
        if (start_time && !tt_mem_writable(start_time, sizeof(*start_time))) return E_POINTER;
        if (stop_time && !tt_mem_writable(stop_time, sizeof(*stop_time))) return E_POINTER;
        if (duration && !tt_mem_writable(duration, sizeof(*duration))) return E_POINTER;
        QWORD st, sp, du;
        {
            tt::ScopedLock l(lock_);
            st = start_;
            sp = stop_;
            du = dur_;
        }
        if ((start_time && !tt_probe_poke_copy(start_time, &st, sizeof(st))) ||
            (stop_time && !tt_probe_poke_copy(stop_time, &sp, sizeof(sp))) ||
            (duration && !tt_probe_poke_copy(duration, &du, sizeof(du))))
            return E_POINTER;
        return S_OK;
    }
};

class ByteStreamCacheControl final : public AggCom<ByteStreamCacheControl, IMFByteStreamCacheControl_> {
public:
    explicit ByteStreamCacheControl(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFByteStreamCacheControl });
    }
    HRESULT WINAPI StopBackgroundTransfer() override { return S_OK; }
};

class SampleOutputStream final : public AggCom<SampleOutputStream, IMFSampleOutputStream_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFByteStream_ *bs_ = nullptr;   /* non-owning when owned by the byte stream itself */
    bool closed_ = false;
public:
    SampleOutputStream(tt::IUnknown *owner, IMFByteStream_ *bs) : AggCom(owner), bs_(bs) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFSampleOutputStream });
    }
    HRESULT WINAPI BeginWriteSample(IMFSample_ *sample, IMFAsyncCallback_ *callback, tt::IUnknown *state) override
    {
        if (!sample || !callback) return E_POINTER;
        if (!tt_probe_com_iface(sample, 42, true) || !tt_probe_com_iface(callback, 5, true)) return E_INVALIDARG;
        if (state && !tt_probe_com_iface(state, 3, true)) return E_INVALIDARG;
        {
            tt::SysvScopedLock l(lock_);
            if (closed_) return MF_E_SHUTDOWN;
        }
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
        HRESULT write_hr = S_OK;
        IMFMediaBuffer_ *buf = nullptr;
        HRESULT chr;
        { tt::AppCall app; chr = sample->ConvertToContiguousBuffer(&buf); }
        if (chr >= 0 && buf) {
            hold_c(buf);
            if (tt_probe_com_iface(buf, 5, true)) {
                BYTE *data = nullptr;
                DWORD cur = 0;
                HRESULT lhr;
                { tt::AppCall app; lhr = buf->Lock(&data, nullptr, &cur); }
                if (lhr >= 0) {
                    refs.hold(buf, [](void *q) { tt::AppCall a; static_cast<IMFMediaBuffer_ *>(q)->Unlock(); });
                    if (bs_ && data && cur > 0) {
                        if (!tt_mem_readable(data, cur)) {
                            write_hr = E_POINTER;
                        } else if (tt_probe_com_iface(bs_, 13, true)) {
                            write_hr = tt_bytestream_write_exact(bs_, data, cur, nullptr, E_FAIL, true, true);
                        }
                    }
                    refs.undo(buf);
                }
            }
            refs.undo(buf);
        }
        IMFAsyncResult_ *res = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = tt_mf_create_async_result(nullptr, callback, state, &res); }
        if (hr < 0 || !res) return hr < 0 ? hr : E_OUTOFMEMORY;
        hold_c(res);
        res->SetStatus(write_hr);
        return tt_mf_invoke(res);
    }
    HRESULT WINAPI EndWriteSample(IMFAsyncResult_ *result) override
    {
        if (!result || !tt_probe_com_iface(result, 5, true)) return E_POINTER;
        tt::AppCall app;
        return result->GetStatus();
    }
    HRESULT WINAPI Close() override
    {
        tt::ScopedLock l(lock_);
        closed_ = true;
        return S_OK;
    }
};

struct ByteStreamExtState {
    ByteStreamBuffering buffering;
    ByteStreamTimeSeek time_seek;
    ByteStreamCacheControl cache_ctrl;
    SampleOutputStream sample_out;
    ByteStreamExtState(tt::IUnknown *owner, IMFByteStream_ *bs)
        : buffering(owner), time_seek(owner), cache_ctrl(owner), sample_out(owner, bs) {}
};
ByteStreamExtState *new_bytestream_ext_state(tt::IUnknown *owner, IMFByteStream_ *bs)
{ return new (std::nothrow) ByteStreamExtState(owner, bs); }
void delete_bytestream_ext_state(ByteStreamExtState *st) { delete st; }
HRESULT qi_bytestream_ext(ByteStreamExtState *st, const GUID &iid, void **out)
{
    if (!st) return E_NOINTERFACE;
    if (iid == IID_IMFByteStreamBuffering) return st->buffering.QueryInterface(iid, out);
    if (iid == IID_IMFByteStreamTimeSeek) return st->time_seek.QueryInterface(iid, out);
    if (iid == IID_IMFByteStreamCacheControl) return st->cache_ctrl.QueryInterface(iid, out);
    if (iid == IID_IMFSampleOutputStream) return st->sample_out.QueryInterface(iid, out);
    return E_NOINTERFACE;
}

/* ================================================================== 6. Sink, Metadata, AudioPolicy, VideoProc, Quality, Clock, AllocNotify */

class StreamingSinkConfig final : public AggCom<StreamingSinkConfig, IMFStreamingSinkConfig_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    bool is_byte_offset_ = false;
    QWORD seek_offset_ = 0;
public:
    explicit StreamingSinkConfig(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFStreamingSinkConfig });
    }
    HRESULT WINAPI StartStreaming(BOOL is_byte_offset, QWORD seek_offset) override
    {
        tt::ScopedLock l(lock_);
        is_byte_offset_ = is_byte_offset != 0;
        seek_offset_ = seek_offset;
        return S_OK;
    }
};

class AudioPolicy final : public AggCom<AudioPolicy, IMFAudioPolicy_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    GUID grouping_ = {};
    std::u16string display_name_;
    std::u16string icon_path_;
public:
    explicit AudioPolicy(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFAudioPolicy });
    }
    HRESULT WINAPI TT_NOSP SetGroupingParam(const GUID &param) override
    {
        const GUID *gp = probe_guid_ptr(param);
        GUID g{};
        if (!gp || !tt_probe_peek_copy(&g, gp, sizeof(g))) return E_POINTER;
        tt::ScopedLock l(lock_);
        grouping_ = g;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetGroupingParam(GUID *param) override
    {
        if (!param || !tt_mem_writable(param, sizeof(*param))) return E_POINTER;
        GUID g;
        { tt::ScopedLock l(lock_); g = grouping_; }
        if (!tt_probe_poke_copy(param, &g, sizeof(g))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetDisplayName(const WCHAR *name) override
    {
        std::u16string s;
        if (!read_wstr_opt(name, s)) return E_POINTER;
        tt::SysvScopedLock l(lock_);
        display_name_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetDisplayName(WCHAR **name) override
    {
        std::u16string copy;
        { tt::SysvScopedLock l(lock_); copy = display_name_; }
        return co_dup_u16(copy, name);
    }
    HRESULT WINAPI SetIconPath(const WCHAR *path) override
    {
        std::u16string s;
        if (!read_wstr_opt(path, s)) return E_POINTER;
        tt::SysvScopedLock l(lock_);
        icon_path_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetIconPath(WCHAR **path) override
    {
        std::u16string copy;
        { tt::SysvScopedLock l(lock_); copy = icon_path_; }
        return co_dup_u16(copy, path);
    }
};

class Metadata final : public tt::Com<Metadata, IMFMetadata_> {
    struct PvHolder {
        PROPVARIANT val{};
        ~PvHolder() { pv_clear(&val); }
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string lang_ = u"en-US";
    std::map<std::u16string, std::map<std::u16string, std::shared_ptr<PvHolder>>> store_;
public:
    void grab_ref() { tt::Com<Metadata, IMFMetadata_>::AddRef(); }
    Metadata() = default;
    bool init()
    {
        if (!mf_map_node_oom_ok(store_, lang_.size() * sizeof(char16_t))) return false;
        store_[lang_];
        return true;
    }
    ~Metadata() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFMetadata });
    }
    HRESULT WINAPI SetLanguage(const WCHAR *lang) override
    {
        if (!lang) return E_POINTER;
        std::u16string s;
        if (!read_wstr_opt(lang, s)) return E_POINTER;
        std::u16string s_key;
        if (!tt::try_str_reserve(s_key, s.size())) return E_OUTOFMEMORY;
        s_key = s;
        tt::SysvScopedLock l(lock_);
        auto it = store_.find(s);
        if (it == store_.end()) {
            if (!mf_map_node_oom_ok(store_)) return E_OUTOFMEMORY;
            store_.emplace(std::move(s_key), std::map<std::u16string, std::shared_ptr<PvHolder>>{});
        }
        lang_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetLanguage(WCHAR **lang) override
    {
        std::u16string copy;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_str_reserve(copy, lang_.size())) return E_OUTOFMEMORY;
            copy = lang_;
        }
        return co_dup_u16(copy, lang);
    }
    HRESULT WINAPI GetAllLanguages(PROPVARIANT *languages) override
    {
        std::vector<std::u16string> langs;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(langs, store_.size())) return E_OUTOFMEMORY;
            for (const auto &kv : store_) {
                std::u16string s;
                if (!tt::try_str_reserve(s, kv.first.size())) return E_OUTOFMEMORY;
                s = kv.first;
                langs.push_back(std::move(s));
            }
        }
        return pv_alloc_wstr_vector(langs, languages);
    }
    HRESULT WINAPI SetProperty(const WCHAR *name, const PROPVARIANT *values) override
    {
        if (!name || !values) return E_POINTER;
        std::u16string k;
        if (!read_wstr_opt(name, k)) return E_POINTER;
        if (k.empty()) return E_INVALIDARG;
        auto holder = tt::try_make_shared<PvHolder>();
        if (!holder) return E_OUTOFMEMORY;
        HRESULT hr = copy_safe_propvariant(values, &holder->val);
        if (hr < 0) return hr;
        std::shared_ptr<PvHolder> old;
        {
            tt::SysvScopedLock l(lock_);
            auto lit = store_.find(lang_);
            if (lit == store_.end()) {
                if (!mf_map_node_oom_ok(store_, lang_.size() * sizeof(char16_t))) return E_OUTOFMEMORY;
                lit = store_.emplace(lang_, std::map<std::u16string, std::shared_ptr<PvHolder>>{}).first;
            }
            auto &m = lit->second;
            auto it = m.find(k);
            if (it != m.end()) {
                old = std::move(it->second);
                it->second = std::move(holder);
            } else {
                if (!mf_map_node_oom_ok(m)) return E_OUTOFMEMORY;
                m.emplace(std::move(k), std::move(holder));
            }
        }
        return hr;
    }
    HRESULT WINAPI GetProperty(const WCHAR *name, PROPVARIANT *values) override
    {
        if (!name || !values || !tt_mem_writable(values, sizeof(*values))) return E_POINTER;
        { PROPVARIANT z{}; if (!tt_probe_poke_copy(values, &z, sizeof(z))) return E_POINTER; }
        std::u16string k;
        if (!read_wstr_opt(name, k)) return E_POINTER;
        std::shared_ptr<PvHolder> snap;
        {
            tt::SysvScopedLock l(lock_);
            auto lit = store_.find(lang_);
            if (lit == store_.end()) return MF_E_NOT_FOUND;
            auto it = lit->second.find(k);
            if (it == lit->second.end()) return MF_E_NOT_FOUND;
            snap = it->second;
        }
        PROPVARIANT tmp{};
        HRESULT hr = pv_copy(&tmp, &snap->val);
        if (hr < 0) return hr;
        if (!tt_probe_poke_copy(values, &tmp, sizeof(tmp))) { pv_clear(&tmp); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI DeleteProperty(const WCHAR *name) override
    {
        if (!name) return E_POINTER;
        std::u16string k;
        if (!read_wstr_opt(name, k)) return E_POINTER;
        std::shared_ptr<PvHolder> old;
        {
            tt::SysvScopedLock l(lock_);
            auto lit = store_.find(lang_);
            if (lit != store_.end()) {
                auto it = lit->second.find(k);
                if (it != lit->second.end()) {
                    old = std::move(it->second);
                    lit->second.erase(it);
                }
            }
        }
        if (!old) return MF_E_NOT_FOUND;
        return S_OK;
    }
    HRESULT WINAPI GetAllPropertyNames(PROPVARIANT *names) override
    {
        std::vector<std::u16string> keys;
        {
            tt::SysvScopedLock l(lock_);
            auto lit = store_.find(lang_);
            if (lit != store_.end()) {
                if (!tt::try_vec_grow(keys, lit->second.size())) return E_OUTOFMEMORY;
                for (const auto &kv : lit->second) {
                    std::u16string s;
                    if (!tt::try_str_reserve(s, kv.first.size())) return E_OUTOFMEMORY;
                    s = kv.first;
                    keys.push_back(std::move(s));
                }
            }
        }
        return pv_alloc_wstr_vector(keys, names);
    }
};

class MetadataProvider final : public AggCom<MetadataProvider, IMFMetadataProvider_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<DWORD, Metadata *> by_stream_;
public:
    explicit MetadataProvider(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    ~MetadataProvider() { for (auto &kv : by_stream_) kv.second->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFMetadataProvider });
    }
    HRESULT WINAPI GetMFMetadata(IMFPresentationDescriptor_ *descriptor, DWORD identifier, DWORD, IMFMetadata_ **metadata) override
    {
        if (!tt_probe_out_ptr((void **)metadata)) return E_POINTER;
        *metadata = nullptr;
        if (descriptor && !probe_vtable(descriptor, 35)) return E_INVALIDARG;
        Metadata *m = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            auto it = by_stream_.find(identifier);
            if (it == by_stream_.end()) {
                m = new (std::nothrow) Metadata;
                if (!m || !m->init() || !mf_map_node_oom_ok(by_stream_)) {
                    l.unlock();
                    delete m;
                    return E_OUTOFMEMORY;
                }
                by_stream_[identifier] = m;
            } else {
                m = it->second;
            }
            m->grab_ref();
        }
        if (!mf_poke(metadata, static_cast<IMFMetadata_ *>(m))) {
            m->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

class VideoProcessorControl final : public AggCom<VideoProcessorControl, IMFVideoProcessorControl3_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    MFARGB_ border_ = { 0, 0, 0, 255 };
    RECT src_rect_ = {};
    RECT dst_rect_ = {};
    bool has_src_ = false, has_dst_ = false;
    DWORD mirror_ = 0;
    DWORD rotation_ = 0;
    UINT rot_override_ = 0;
    SIZE constriction_ = {};
    bool hw_effects_ = false;
    bool spherical_ = false;
    DWORD spherical_fmt_ = 0;
    DWORD spherical_proj_ = 0;
    float quat_[4] = { 0.0f, 0.0f, 0.0f, 1.0f };
    float fov_ = 90.0f;
    tt::IUnknown *output_dev_ = nullptr;
public:
    explicit VideoProcessorControl(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    tt::IUnknown *detach_output_dev() noexcept { auto *d = output_dev_; output_dev_ = nullptr; return d; }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<VideoProcessorControl *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->output_dev_) {
            tt::UnwindUndo retry(self, destroy);
            auto *d = self->output_dev_;
            self->output_dev_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(d);
            retry.end();
        }
        delete self;
    }
    ~VideoProcessorControl() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFVideoProcessorControl, &IID_IMFVideoProcessorControl2, &IID_IMFVideoProcessorControl3 });
    }
    HRESULT WINAPI TT_NOSP SetBorderColor(MFARGB_ *color) override
    {
        if (!color) { tt::ScopedLock l(lock_); border_ = { 0, 0, 0, 255 }; return S_OK; }
        MFARGB_ c{};
        if (!tt_mem_readable(color, sizeof(*color)) || !tt_probe_peek_copy(&c, color, sizeof(c))) return E_POINTER;
        tt::ScopedLock l(lock_);
        border_ = c;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetSourceRectangle(RECT *rect) override
    {
        RECT r{};
        if (rect && (!tt_mem_readable(rect, sizeof(*rect)) || !tt_probe_peek_copy(&r, rect, sizeof(r)))) return E_POINTER;
        tt::ScopedLock l(lock_);
        has_src_ = rect != nullptr;
        if (rect) src_rect_ = r;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetDestinationRectangle(RECT *rect) override
    {
        RECT r{};
        if (rect && (!tt_mem_readable(rect, sizeof(*rect)) || !tt_probe_peek_copy(&r, rect, sizeof(r)))) return E_POINTER;
        tt::ScopedLock l(lock_);
        has_dst_ = rect != nullptr;
        if (rect) dst_rect_ = r;
        return S_OK;
    }
    HRESULT WINAPI SetMirror(DWORD mirror) override
    {
        if (mirror > 2) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        mirror_ = mirror;
        return S_OK;
    }
    HRESULT WINAPI SetRotation(DWORD rotation) override
    {
        if (rotation > 1) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        rotation_ = rotation;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetConstrictionSize(SIZE *size) override
    {
        SIZE s{ 0, 0 };
        if (size) {
            if (!tt_mem_readable(size, sizeof(*size)) || !tt_probe_peek_copy(&s, size, sizeof(s))) return E_POINTER;
            if (s.cx < 0 || s.cy < 0) return E_INVALIDARG;
        }
        tt::ScopedLock l(lock_);
        constriction_ = s;
        return S_OK;
    }
    HRESULT WINAPI SetRotationOverride(UINT rotation) override
    {
        if (rotation != 0 && rotation != 90 && rotation != 180 && rotation != 270) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        rot_override_ = rotation;
        return S_OK;
    }
    HRESULT WINAPI EnableHardwareEffects(BOOL enabled) override
    {
        tt::ScopedLock l(lock_);
        hw_effects_ = enabled != 0;
        return S_OK;
    }
    HRESULT WINAPI GetSupportedHardwareEffects(UINT *support) override
    {
        if (!support || !tt_mem_writable(support, sizeof(*support))) return E_POINTER;
        *support = 0;
        return S_OK;
    }
    HRESULT WINAPI GetNaturalOutputType(IMFMediaType_ **media_type) override
    {
        if (!tt_probe_out_ptr((void **)media_type)) return E_POINTER;
        *media_type = nullptr;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = tt_mf_create_media_type(&mt);
        if (hr < 0) return hr;
        mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        mt->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32);
        *media_type = mt;
        return S_OK;
    }
    HRESULT WINAPI EnableSphericalVideoProcessing(BOOL enable, DWORD format, DWORD projection_mode) override
    {
        if (format > 1 || projection_mode > 1) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        spherical_ = enable != 0;
        spherical_fmt_ = format;
        spherical_proj_ = projection_mode;
        return S_OK;
    }
    HRESULT WINAPI SetSphericalVideoProperties(float x, float y, float z, float w, float fov) override
    {
        if (isnan(x) || isnan(y) || isnan(z) || isnan(w) || isnan(fov) || fov <= 0.0f || fov >= 180.0f)
            return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        quat_[0] = x; quat_[1] = y; quat_[2] = z; quat_[3] = w;
        fov_ = fov;
        return S_OK;
    }
    HRESULT WINAPI SetOutputDevice(tt::IUnknown *output_device) override
    {
        if (output_device && !tt_probe_com_iface(output_device, 3, true)) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        if (output_device && !tt::com_addref_safe(output_device)) return E_INVALIDARG;
        tt::IUnknown *old = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            old = output_dev_;
            output_dev_ = output_device;
        }
        tt::com_release_safe(old);
        return S_OK;
    }
};

class QualityAdvise;
class QualityAdviseLimitsIface final : public IMFQualityAdviseLimits_ {
    QualityAdvise *q_;
public:
    explicit QualityAdviseLimitsIface(QualityAdvise *q) : q_(q) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMaximumDropMode(DWORD *mode) override;
    HRESULT WINAPI GetMinimumQualityLevel(DWORD *level) override;
};

class QualityAdvise final : public AggCom<QualityAdvise, IMFQualityAdvise2_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD drop_mode_ = 0;       /* MF_DROP_MODE_NONE */
    DWORD quality_level_ = 0;   /* MF_QUALITY_NORMAL */
    LONGLONG dropped_time_ = 0;
    QualityAdviseLimitsIface limits_{ this };

    explicit QualityAdvise(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IMFQualityAdviseLimits) {
            AddRef();
            return tt_com_qi_publish_ref(out, &limits_, static_cast<IMFQualityAdvise2_ *>(this));
        }
        return agg_qi(g, out, { &IID_IMFQualityAdvise, &IID_IMFQualityAdvise2 });
    }
    HRESULT WINAPI SetDropMode(DWORD mode) override
    {
        if (mode >= 6 /* MF_NUM_DROP_MODES */) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        drop_mode_ = mode;
        return S_OK;
    }
    HRESULT WINAPI SetQualityLevel(DWORD level) override
    {
        if (level >= 6 /* MF_NUM_QUALITY_LEVELS */) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        quality_level_ = level;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDropMode(DWORD *mode) override
    {
        if (!mode || !tt_mem_writable(mode, sizeof(*mode))) return E_POINTER;
        DWORD v;
        { tt::ScopedLock l(lock_); v = drop_mode_; }
        if (!mf_poke(mode, v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetQualityLevel(DWORD *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        DWORD v;
        { tt::ScopedLock l(lock_); v = quality_level_; }
        if (!mf_poke(level, v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI DropTime(LONGLONG interval) override
    {
        if (interval < 0) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        dropped_time_ += interval;
        return S_OK;
    }
    HRESULT WINAPI NotifyQualityEvent(IMFMediaEvent_ *event, DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (!event || !probe_vtable(event, 37)) return E_POINTER;
        *flags = 0; /* MF_QUALITY_NOTIFY_PROCESSING_LATENCY handled */
        return S_OK;
    }
};
HRESULT WINAPI TT_NOSP QualityAdviseLimitsIface::QueryInterface(const GUID &iid, void **out) { return q_->QueryInterface(iid, out); }
ULONG WINAPI QualityAdviseLimitsIface::AddRef() { return q_->AddRef(); }
ULONG WINAPI QualityAdviseLimitsIface::Release() { return q_->Release(); }
HRESULT WINAPI QualityAdviseLimitsIface::GetMaximumDropMode(DWORD *mode)
{
    if (!mode || !tt_mem_writable(mode, sizeof(*mode))) return E_POINTER;
    *mode = 5 /* MF_DROP_MODE_5 */;
    return S_OK;
}
HRESULT WINAPI QualityAdviseLimitsIface::GetMinimumQualityLevel(DWORD *level)
{
    if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
    *level = 5 /* MF_QUALITY_NORMAL_MINUS_5 */;
    return S_OK;
}

class ClockConsumer final : public AggCom<ClockConsumer, IMFClockConsumer_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBox<IMFPresentationClock_> clock_;
public:
    explicit ClockConsumer(tt::IUnknown *owner = nullptr) : AggCom(owner) {}
    tt::ComBoxNode<IMFPresentationClock_> *detach_clock() noexcept { return clock_.detach(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ClockConsumer *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->clock_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *cn = self->clock_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                cn->release();
            }
            retry.end();
        }
        delete self;
    }
    ~ClockConsumer() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return agg_qi(iid, out, { &IID_IMFClockConsumer });
    }
    HRESULT WINAPI SetPresentationClock(IMFPresentationClock_ *clock) override
    {
        if (clock && !tt_probe_com_iface(clock, 16, true)) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        tt::ComBox<IMFPresentationClock_> nr = clock ? tt::ComBox<IMFPresentationClock_>::retain(clock) : tt::ComBox<IMFPresentationClock_>{};
        if (clock && !nr) return E_OUTOFMEMORY;
        tt::ComBox<IMFPresentationClock_> old;
        {
            tt::SysvScopedLock l(lock_);
            old = std::move(clock_);
            clock_ = std::move(nr);
        }
        return S_OK;
    }
    HRESULT WINAPI GetPresentationClock(IMFPresentationClock_ **clock) override
    {
        if (!tt_probe_out_ptr((void **)clock)) return E_POINTER;
        *clock = nullptr;
        tt::ComBox<IMFPresentationClock_> cr;
        {
            tt::SysvScopedLock l(lock_);
            cr = clock_;
        }
        if (!cr) return MF_E_NO_CLOCK;
        tt::CallRefs refs;
        auto *p = hold_combox(refs, std::move(cr));
        if (!p || !tt::com_addref_safe(p)) return MF_E_NO_CLOCK;
        if (!mf_poke(clock, p)) { tt::com_release_safe(p); return E_POINTER; }
        return S_OK;
    }
};

class VideoSampleAllocatorNotify final : public tt::Com<VideoSampleAllocatorNotify, IMFVideoSampleAllocatorNotifyEx_> {
    LONG releases_ = 0;
    LONG prunes_ = 0;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        if (!probe_guid_ref(iid)) { *out = nullptr; return E_INVALIDARG; }
        return qi(iid, out, { &IID_IMFVideoSampleAllocatorNotify, &IID_IMFVideoSampleAllocatorNotifyEx });
    }
    HRESULT WINAPI NotifyRelease() override
    {
        __atomic_add_fetch(&releases_, 1, __ATOMIC_RELAXED);
        return S_OK;
    }
    HRESULT WINAPI NotifyPrune(IMFSample_ *sample) override
    {
        if (sample && !probe_vtable(sample, 47)) return E_INVALIDARG;
        __atomic_add_fetch(&prunes_, 1, __ATOMIC_RELAXED);
        return S_OK;
    }
};

/* ================================================================== Composite Extension States */

struct TopoExtState {
    TopoNodeAttrEditor editor;
    TopoExtState(tt::IUnknown *owner, IMFTopology_ *topo) : editor(topo, owner) {}
};
TopoExtState *new_topo_ext_state(tt::IUnknown *owner, IMFTopology_ *topo) { return new (std::nothrow) TopoExtState(owner, topo); }
void delete_topo_ext_state(TopoExtState *st) { delete st; }
HRESULT qi_topo_ext(TopoExtState *st, const GUID &iid, void **out)
{
    if (!st) return E_NOINTERFACE;
    if (iid == IID_IMFTopologyNodeAttributeEditor) return st->editor.QueryInterface(iid, out);
    return E_NOINTERFACE;
}

struct SourceExtState {
    SourceTopologyProvider topo_provider;
    MetadataProvider meta_provider;
    SourceExtState(tt::IUnknown *owner, IMFMediaSource_ *src)
        : topo_provider(src, owner), meta_provider(owner) {}
};
SourceExtState *new_source_ext_state(tt::IUnknown *owner, IMFMediaSource_ *src) { return new (std::nothrow) SourceExtState(owner, src); }
void delete_source_ext_state(SourceExtState *st) { delete st; }
HRESULT qi_source_ext(SourceExtState *st, const GUID &iid, void **out)
{
    if (!st) return E_NOINTERFACE;
    if (iid == IID_IMFMediaSourceTopologyProvider) return st->topo_provider.QueryInterface(iid, out);
    if (iid == IID_IMFMetadataProvider) return st->meta_provider.QueryInterface(iid, out);
    return E_NOINTERFACE;
}

struct SinkExtState {
    StreamingSinkConfig streaming;
    RealTimeClient rt;
    QualityAdvise quality;
    AudioPolicy audio_policy;
    ClockConsumer clock;
    explicit SinkExtState(tt::IUnknown *owner)
        : streaming(owner), rt(owner), quality(owner), audio_policy(owner), clock(owner) {}
};
SinkExtState *new_sink_ext_state(tt::IUnknown *owner) { return new (std::nothrow) SinkExtState(owner); }
void delete_sink_ext_state(SinkExtState *st)
{
    if (!st) return;
    if (tt_unwind_ending) return;
    tt::ComBoxNode<IMFPresentationClock_> *cn = st->clock.detach_clock();
    delete st;
    if (cn) cn->release();
}
HRESULT qi_sink_ext(SinkExtState *st, const GUID &iid, void **out)
{
    if (!st) return E_NOINTERFACE;
    if (iid == IID_IMFStreamingSinkConfig) return st->streaming.QueryInterface(iid, out);
    if (iid == IID_IMFRealTimeClient || iid == IID_IMFRealTimeClientEx) return st->rt.QueryInterface(iid, out);
    if (iid == IID_IMFQualityAdvise || iid == IID_IMFQualityAdvise2 || iid == IID_IMFQualityAdviseLimits)
        return st->quality.QueryInterface(iid, out);
    if (iid == IID_IMFAudioPolicy) return st->audio_policy.QueryInterface(iid, out);
    if (iid == IID_IMFClockConsumer) return st->clock.QueryInterface(iid, out);
    return E_NOINTERFACE;
}

struct VideoProcExtState {
    VideoProcessorControl vp;
    QualityAdvise quality;
    RealTimeClient rt;
    ClockConsumer clock;
    explicit VideoProcExtState(tt::IUnknown *owner) : vp(owner), quality(owner), rt(owner), clock(owner) {}
};
VideoProcExtState *new_videoproc_ext_state(tt::IUnknown *owner) { return new (std::nothrow) VideoProcExtState(owner); }
static void destroy_videoproc_ext_state(void *p)
{
    auto *st = static_cast<VideoProcExtState *>(p);
    if (!st || tt_unwind_ending) return;
    tt::UnwindUndo retry(st, destroy_videoproc_ext_state);
    if (auto *d = st->vp.detach_output_dev()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt::com_release_safe(d);
    }
    if (auto *cn = st->clock.detach_clock()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        cn->release();
    }
    retry.end();
    delete st;
}
void delete_videoproc_ext_state(VideoProcExtState *st) { destroy_videoproc_ext_state(st); }
HRESULT qi_videoproc_ext(VideoProcExtState *st, const GUID &iid, void **out)
{
    if (!st) return E_NOINTERFACE;
    if (iid == IID_IMFVideoProcessorControl || iid == IID_IMFVideoProcessorControl2 || iid == IID_IMFVideoProcessorControl3)
        return st->vp.QueryInterface(iid, out);
    if (iid == IID_IMFQualityAdvise || iid == IID_IMFQualityAdvise2 || iid == IID_IMFQualityAdviseLimits)
        return st->quality.QueryInterface(iid, out);
    if (iid == IID_IMFRealTimeClient || iid == IID_IMFRealTimeClientEx)
        return st->rt.QueryInterface(iid, out);
    if (iid == IID_IMFClockConsumer)
        return st->clock.QueryInterface(iid, out);
    return E_NOINTERFACE;
}

struct SessionExtState {
    WorkQueueServices *wqs;
    TopoNodeAttrEditor *editor;
    MetadataProvider *meta;
    AudioPolicy *audio_policy;
    QualityAdvise *quality;
    LocalMftRegistration *local_mft;
    ClockConsumer *clock;
    VideoProcessorControl *vp;
    RealTimeClient *rt;
    explicit SessionExtState(IMFTopology_ *topo)
        : wqs(new (std::nothrow) WorkQueueServices), editor(new (std::nothrow) TopoNodeAttrEditor(topo)),
          meta(new (std::nothrow) MetadataProvider), audio_policy(new (std::nothrow) AudioPolicy),
          quality(new (std::nothrow) QualityAdvise), local_mft(new (std::nothrow) LocalMftRegistration),
          clock(new (std::nothrow) ClockConsumer), vp(new (std::nothrow) VideoProcessorControl),
          rt(new (std::nothrow) RealTimeClient) {}
    bool ok() const
    {
        return wqs && editor && meta && audio_policy && quality && local_mft && clock && vp && rt;
    }
    ~SessionExtState() = default;
    static void destroy(void *p)
    {
        auto *st = static_cast<SessionExtState *>(p);
        if (!st || tt_unwind_ending) return;
        tt::UnwindUndo retry(st, destroy);
        auto drop = [](auto *&ptr) {
            if (auto *x = ptr) {
                ptr = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                x->Release();
            }
        };
        drop(st->wqs);
        drop(st->editor);
        drop(st->meta);
        drop(st->audio_policy);
        drop(st->quality);
        drop(st->local_mft);
        drop(st->clock);
        drop(st->vp);
        drop(st->rt);
        retry.end();
        delete st;
    }
};
SessionExtState *new_session_ext_state(IMFTopology_ *topo)
{
    SessionExtState *st = new (std::nothrow) SessionExtState(topo);
    if (st && !st->ok()) { SessionExtState::destroy(st); return nullptr; }
    return st;
}
void delete_session_ext_state(SessionExtState *st) { SessionExtState::destroy(st); }
void session_ext_set_topology(SessionExtState *st, IMFTopology_ *topo)
{
    if (st) st->editor->set_topology(topo);
}
HRESULT session_ext_get_service(SessionExtState *st, IMFGetService_ *host, const GUID &service, const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    if (!st) return MF_E_UNSUPPORTED_SERVICE;
    if (service == MF_WORKQUEUE_SERVICES_) {
        if (iid == IID_IMFRemoteAsyncCallback) return create_remote_async_callback(nullptr, iid, out);
        return st->wqs->QueryInterface(iid, out);
    }
    if (service == MF_TOPONODE_ATTRIBUTE_EDITOR_SERVICE_) return st->editor->QueryInterface(iid, out);
    if (service == MF_METADATA_PROVIDER_SERVICE_) return st->meta->QueryInterface(iid, out);
    if (service == MR_AUDIO_POLICY_SERVICE) return st->audio_policy->QueryInterface(iid, out);
    if (service == MF_SESSION_QUALITY_MANAGER_) return st->quality->QueryInterface(iid, out);
    if (service == MF_LOCAL_MFT_REGISTRATION_SERVICE_) return st->local_mft->QueryInterface(iid, out);
    if (service == MR_VIDEO_RENDER_SERVICE) {
        if (iid == IID_IMFTopologyServiceLookup) return create_topo_service_lookup(host, iid, out);
        if (iid == IID_IMFClockConsumer) return st->clock->QueryInterface(iid, out);
        if (iid == IID_IMFVideoSampleAllocatorNotify || iid == IID_IMFVideoSampleAllocatorNotifyEx)
            return create_video_sample_allocator_notify(iid, out);
        if (iid == IID_IMFRealTimeClient || iid == IID_IMFRealTimeClientEx) return st->rt->QueryInterface(iid, out);
        if (iid == IID_IMFQualityAdvise || iid == IID_IMFQualityAdvise2 || iid == IID_IMFQualityAdviseLimits)
            return st->quality->QueryInterface(iid, out);
    }
    if (service == MR_VIDEO_MIXER_SERVICE_) {
        if (iid == IID_IMFVideoProcessorControl || iid == IID_IMFVideoProcessorControl2 || iid == IID_IMFVideoProcessorControl3)
            return st->vp->QueryInterface(iid, out);
        if (iid == IID_IMFTopologyServiceLookup) return create_topo_service_lookup(host, iid, out);
    }
    return MF_E_UNSUPPORTED_SERVICE;
}

/* ================================================================== Public Factories */

HRESULT create_work_queue_services(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    WorkQueueServices *o = new (std::nothrow) WorkQueueServices;
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_topo_node_attr_editor(IMFTopology_ *topo, const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    TopoNodeAttrEditor *o = new (std::nothrow) TopoNodeAttrEditor(topo);
    if (!o || !o->init_ok(topo)) { if (o) o->Release(); return E_OUTOFMEMORY; }
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_topo_service_lookup(IMFGetService_ *host, const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    TopoServiceLookup *o = new (std::nothrow) TopoServiceLookup(host);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_source_topo_provider(IMFMediaSource_ *src, const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    SourceTopologyProvider *o = new (std::nothrow) SourceTopologyProvider(src);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_realtime_client(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    RealTimeClient *o = new (std::nothrow) RealTimeClient(nullptr);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_local_mft_registration(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    LocalMftRegistration *o = new (std::nothrow) LocalMftRegistration;
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_remote_async_callback(IMFAsyncCallback_ *inner, const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    if (inner && !probe_vtable(inner, 5)) return E_INVALIDARG;
    RemoteAsyncCallback *o = new (std::nothrow) RemoteAsyncCallback(inner);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_media_source_extension(DWORD, IMFAttributes_ *attrs, const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    const GUID *piid = probe_guid_ptr(iid);
    if (!piid) return E_INVALIDARG;
    GUID iid_g;
    memcpy(&iid_g, piid, sizeof(iid_g));
    tt::CallRefs refs;
    IMFMediaSourceExtensionNotify_ *notify = nullptr;
    if (attrs) {
        if (!tt_probe_com_iface(attrs, 18, true)) return E_INVALIDARG;
        GUID cb_key = MF_MEDIA_ENGINE_CALLBACK_;
        GUID notify_iid = IID_IMFMediaSourceExtensionNotify;
        asm volatile("" : "+m"(cb_key), "+m"(notify_iid));
        HRESULT ghr;
        { tt::AppCall app; ghr = attrs->GetUnknown(cb_key, notify_iid, (void **)&notify); }
        if (ghr < 0) {
            notify = nullptr;
        } else if (notify) {
            refs.hold(notify, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
            if (!tt_probe_com_iface(notify, 6, true)) return E_INVALIDARG;
        }
    }
    tt::ComBox<IMFMediaSourceExtensionNotify_> nb = notify ? tt::ComBox<IMFMediaSourceExtensionNotify_>::retain(notify) : tt::ComBox<IMFMediaSourceExtensionNotify_>{};
    if (notify && !nb) return E_OUTOFMEMORY;
    MediaSourceExtension *mse = new (std::nothrow) MediaSourceExtension(std::move(nb));
    if (!mse) return E_OUTOFMEMORY;
    refs.hold(mse);
    if (notify) refs.undo(notify);
    HRESULT hr = mse->QueryInterface(iid_g, out);
    if (hr >= 0) mse->fire_open();
    return hr;
}

HRESULT create_media_keys(BSTR key_system, BSTR default_store, BSTR inprivate_store, const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    if (!key_system) return E_INVALIDARG;
    std::u16string ks, s1, s2;
    if (!read_wstr_opt(key_system, ks) || !read_wstr_opt(default_store, s1) || !read_wstr_opt(inprivate_store, s2))
        return E_POINTER;
    if (ks.empty()) return E_INVALIDARG;
    MediaKeys *mk = new (std::nothrow) MediaKeys(std::move(ks));
    if (!mk) return E_OUTOFMEMORY;
    HRESULT hr = mk->QueryInterface(iid, out);
    mk->Release();
    return hr;
}

HRESULT create_metadata_provider(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    MetadataProvider *o = new (std::nothrow) MetadataProvider;
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_audio_policy(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    AudioPolicy *o = new (std::nothrow) AudioPolicy;
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_quality_advise(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    QualityAdvise *o = new (std::nothrow) QualityAdvise;
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_clock_consumer(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    ClockConsumer *o = new (std::nothrow) ClockConsumer;
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_video_sample_allocator_notify(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    *out = nullptr;
    VideoSampleAllocatorNotify *o = new (std::nothrow) VideoSampleAllocatorNotify;
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

}   /* namespace tt_mf_ifaces */
