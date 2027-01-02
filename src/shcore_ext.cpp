/*
 * Extended shcore.dll exports (Topic 443):
 *   - DPI & display scale notifications: GetScaleFactorForDevice, GetDpiForShellUIComponent,
 *     RegisterScaleChangeEvent, UnregisterScaleChangeEvent,
 *     RegisterScaleChangeNotifications, RevokeScaleChangeNotifications
 *   - WinRT <-> COM stream interop: CreateRandomAccessStreamOverStream,
 *     CreateRandomAccessStreamOnFile, CreateStreamOverRandomAccessStream
 *   - Windows Feature Staging API: GetFeatureEnabledState, RecordFeatureUsage,
 *     SubscribeFeatureStateChangeNotification, UnsubscribeFeatureStateChangeNotification
 *   - Stream & thread helpers: IStream_Copy, IStream_ReadStr, IStream_WriteStr,
 *     SHCreateThreadWithHandle
 */
#include "shlwapi_int.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "istream.h"
#include "winrt.h"
#include "util/stdcall_takes.h"
#include "util/com_alloc.h"
#include "util/guest_probe.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/com_box.h"
#include "util/istream_read.h"
#include "util/call_refs.h"
#include "util/live_com.h"
#include "util/stream_copy.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/com_cold.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

using namespace shl;

/* WinRT & COM interfaces at non-anonymous scope so GCC never devirtualizes calls onto guest objects. */
namespace shcore_ext {

static inline HRESULT sh_qi(tt::IUnknown *u, const GUID &iid, void **out)
{
    tt::StackGuid sg(iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return u->QueryInterface(sg, out);
}

TT_GUID(IID_IClosable, 0x30d5a829, 0x7fa4, 0x4026, 0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e);
TT_GUID(IID_IBuffer, 0x905a0fe0, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IBufferByteAccess, 0x905a0fef, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IInputStream, 0x905a0fe2, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IOutputStream, 0x905a0fe6, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IRandomAccessStream, 0x905a0fe1, 0xbc53, 0x11df, 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda);
TT_GUID(IID_IAsyncInfo, 0x00000036, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAsyncOpBool, 0xcdb5efb3, 0x5788, 0x509d, 0x9b, 0xe1, 0x71, 0xcc, 0xb8, 0xa3, 0x36, 0x2a);
TT_GUID(IID_IAsyncOpProgBuf, 0xd26b2819, 0x897f, 0x5c7d, 0x84, 0xd6, 0x56, 0xd7, 0x96, 0x56, 0x14, 0x31);
TT_GUID(IID_IAsyncOpProgU32, 0xeccb574a, 0xc684, 0x5572, 0xa6, 0x79, 0x6b, 0x08, 0x42, 0xcf, 0xb5, 0x7f);
TT_GUID(IID_ISequentialStream, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);

struct IClosable_ : tt::IInspectable {
    virtual HRESULT WINAPI Close() = 0;
};

struct IBuffer_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Capacity(uint32_t *value) = 0;
    virtual HRESULT WINAPI get_Length(uint32_t *value) = 0;
    virtual HRESULT WINAPI put_Length(uint32_t value) = 0;
};

struct IBufferByteAccess_ : tt::IUnknown {
    virtual HRESULT WINAPI Buffer(BYTE **value) = 0;
};

struct IAsyncInfo_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(uint32_t *id) = 0;
    virtual HRESULT WINAPI get_Status(int *status) = 0;
    virtual HRESULT WINAPI get_ErrorCode(HRESULT *errorCode) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct IAsyncCompletedHandler_ : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(void *asyncInfo, int status) = 0;
};

struct IAsyncOpBool_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncCompletedHandler_ *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncCompletedHandler_ **handler) = 0;
    virtual HRESULT WINAPI GetResults(BYTE *results) = 0;
};

struct IAsyncOpProgBuf_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Progress(tt::IUnknown *handler) = 0;
    virtual HRESULT WINAPI get_Progress(tt::IUnknown **handler) = 0;
    virtual HRESULT WINAPI put_Completed(IAsyncCompletedHandler_ *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncCompletedHandler_ **handler) = 0;
    virtual HRESULT WINAPI GetResults(IBuffer_ **results) = 0;
};

struct IAsyncOpProgU32_ : tt::IInspectable {
    virtual HRESULT WINAPI put_Progress(tt::IUnknown *handler) = 0;
    virtual HRESULT WINAPI get_Progress(tt::IUnknown **handler) = 0;
    virtual HRESULT WINAPI put_Completed(IAsyncCompletedHandler_ *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncCompletedHandler_ **handler) = 0;
    virtual HRESULT WINAPI GetResults(uint32_t *results) = 0;
};

struct IInputStream_ : tt::IInspectable {
    virtual HRESULT WINAPI ReadAsync(IBuffer_ *buffer, uint32_t count, uint32_t options, IAsyncOpProgBuf_ **op) = 0;
};

struct IOutputStream_ : tt::IInspectable {
    virtual HRESULT WINAPI WriteAsync(IBuffer_ *buffer, IAsyncOpProgU32_ **op) = 0;
    virtual HRESULT WINAPI FlushAsync(IAsyncOpBool_ **op) = 0;
};

struct IRandomAccessStream_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Size(uint64_t *value) = 0;
    virtual HRESULT WINAPI put_Size(uint64_t value) = 0;
    virtual HRESULT WINAPI GetInputStreamAt(uint64_t position, IInputStream_ **stream) = 0;
    virtual HRESULT WINAPI GetOutputStreamAt(uint64_t position, IOutputStream_ **stream) = 0;
    virtual HRESULT WINAPI get_Position(uint64_t *value) = 0;
    virtual HRESULT WINAPI Seek(uint64_t position) = 0;
    virtual HRESULT WINAPI CloneStream(IRandomAccessStream_ **stream) = 0;
    virtual HRESULT WINAPI get_CanRead(BYTE *value) = 0;
    virtual HRESULT WINAPI get_CanWrite(BYTE *value) = 0;
};

} // namespace shcore_ext

namespace {

using namespace shcore_ext;

#define K32(name, ret, ...) SHL_API("kernel32", name, ret __VA_OPT__(,) __VA_ARGS__)
#define U32(name, ret, ...) SHL_API("user32", name, ret __VA_OPT__(,) __VA_ARGS__)
#define OLE(name, ret, ...) SHL_API("ole32", name, ret __VA_OPT__(,) __VA_ARGS__)

constexpr HRESULT RO_E_CLOSED_           = (HRESULT)0x80000013;
constexpr HRESULT E_ACCESSDENIED_        = (HRESULT)0x80070005;
constexpr HRESULT STG_E_INVALIDFUNCTION_ = (HRESULT)0x80030001;
constexpr HRESULT STG_E_INVALIDPOINTER_  = (HRESULT)0x80030009;
constexpr int ASYNC_STARTED_   = 0;
constexpr int ASYNC_COMPLETED_ = 1;
constexpr int ASYNC_CANCELED_  = 2;
constexpr int ASYNC_ERROR_     = 3;

/* Windows SDK shlwapi.h CTF_* thread creation flags */
constexpr DWORD CTF_INSIST_         = 0x0001u;
constexpr DWORD CTF_THREAD_REF_     = 0x0002u;
constexpr DWORD CTF_PROCESS_REF_    = 0x0004u;
constexpr DWORD CTF_COINIT_STA_     = 0x0008u;
constexpr DWORD CTF_FREELIBANDEXIT_ = 0x0010u;
constexpr DWORD CTF_OLEINITIALIZE_  = 0x0800u;
constexpr DWORD CTF_COINIT_MTA_     = 0x1000u;
constexpr DWORD CTF_NOADDREFLIB_    = 0x2000u;

/* Refcounted COM holder backed by tt::ComBoxNode (nothrow, probed Release under AppCall, CallRefs-friendly). */
static void sh_com_rel(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
template <class T>
void release_com_node(void *p)
{
    if (p) static_cast<tt::ComBoxNode<T> *>(p)->release();
}

template <class T>
struct ComSlot {
    tt::ComBoxNode<T> *node = nullptr;
    ComSlot() = default;
    explicit ComSlot(tt::ComBoxNode<T> *n) : node(n) {}
    ~ComSlot() { reset(); }
    ComSlot(const ComSlot &) = delete;
    ComSlot &operator=(const ComSlot &) = delete;
    void reset()
    {
        tt::ComBoxNode<T> *old = node;
        node = nullptr;
        if (old) old->release();
    }
    tt::ComBoxNode<T> *pin() const
    {
        if (node) node->pin();
        return node;
    }
    tt::ComBoxNode<T> *take()
    {
        tt::ComBoxNode<T> *old = node;
        node = nullptr;
        return old;
    }
    void adopt(tt::ComBoxNode<T> *n)
    {
        tt::ComBoxNode<T> *old = node;
        node = n;
        if (old) old->release();
    }
    T *get() const { return node ? node->ptr : nullptr; }
    explicit operator bool() const { return node != nullptr; }
};

template <class T>
static inline void drain_slot(ComSlot<T> &slot)
{
    if (auto *n = slot.take()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        n->release();
    }
}

inline HRESULT hr_from_win32(DWORD e)
{
    return e ? (HRESULT)((e & 0xFFFFu) | 0x80070000u) : S_OK;
}

/* ------------------------------------------------------------------ Scale change registry */
struct ScaleEventEntry {
    HANDLE dup_event;
    tt::Ref dup_obj;
};

struct ScaleWndEntry {
    int device_type;
    HWND hwnd;
    UINT msg;
};

struct ScaleRegistry {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint64_t next_ev_cookie = 1;
    uint32_t next_wnd_cookie = 1;
    std::unordered_map<uintptr_t, ScaleEventEntry> events;
    std::unordered_map<DWORD, ScaleWndEntry> wnds;
};

ScaleRegistry *g_scale_reg = nullptr;
static WINAPI __attribute__((noinline, cold)) ScaleRegistry *scale_reg_init_slow()
{
    alignas(ScaleRegistry) static unsigned char storage[sizeof(ScaleRegistry)];
    static auto *r = new (storage) ScaleRegistry();
    __atomic_store_n(&g_scale_reg, r, __ATOMIC_RELEASE);
    return r;
}
inline ScaleRegistry &scale_reg()
{
    ScaleRegistry *r = __atomic_load_n(&g_scale_reg, __ATOMIC_ACQUIRE);
    return __builtin_expect(r != nullptr, 1) ? *r : *scale_reg_init_slow();
}

/* ------------------------------------------------------------------ Feature staging registry */
typedef void (WINAPI *FEATURE_CALLBACK_)(void *);

struct FeatureSub {
    FEATURE_CALLBACK_ cb;
    void *ctx;
};

struct FeatureUsageRec {
    uint64_t total_count = 0;
    uint64_t error_count = 0;
    uint32_t last_kind = 0;
};

struct FeatureState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<uint32_t, uint32_t> states;
    std::unordered_map<uint32_t, FeatureUsageRec> usage;
    std::unordered_map<uintptr_t, FeatureSub *> subs;
};

FeatureState *g_feature_state = nullptr;
static WINAPI __attribute__((noinline, cold)) FeatureState *feature_state_init_slow()
{
    alignas(FeatureState) static unsigned char storage[sizeof(FeatureState)];
    static auto *s = new (storage) FeatureState();
    __atomic_store_n(&g_feature_state, s, __ATOMIC_RELEASE);
    return s;
}
inline FeatureState &feature_state()
{
    FeatureState *s = __atomic_load_n(&g_feature_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *feature_state_init_slow();
}

/* ------------------------------------------------------------------ Completed WinRT async ops */
std::atomic<uint32_t> g_async_id{1};

template <class Iface>
struct AsyncInfoTearOff final : IAsyncInfo_ {
    Iface *parent;
    explicit AsyncInfoTearOff(Iface *p) : parent(p) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return parent->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return parent->AddRef(); }
    ULONG WINAPI Release() override { return parent->Release(); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return parent->GetIids(c, iids); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return parent->GetRuntimeClassName(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return parent->GetTrustLevel(l); }
    HRESULT WINAPI get_Id(uint32_t *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        if (parent->is_closed()) return RO_E_CLOSED_;
        *id = parent->id;
        return S_OK;
    }
    HRESULT WINAPI get_Status(int *st) override
    {
        if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
        if (parent->is_closed()) return RO_E_CLOSED_;
        *st = parent->hr < 0 ? ASYNC_ERROR_ : ASYNC_COMPLETED_;
        return S_OK;
    }
    HRESULT WINAPI get_ErrorCode(HRESULT *ec) override
    {
        if (!ec || !tt_mem_writable(ec, sizeof(*ec))) return E_POINTER;
        if (parent->is_closed()) return RO_E_CLOSED_;
        *ec = parent->hr;
        return S_OK;
    }
    HRESULT WINAPI Cancel() override { return parent->is_closed() ? RO_E_CLOSED_ : S_OK; }
    HRESULT WINAPI TT_NOSP Close() override { parent->close_op(); return S_OK; }
};

struct CompletedBoolOp final : IAsyncOpBool_ {
    std::atomic<LONG> refs{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint32_t id = g_async_id.fetch_add(1, std::memory_order_relaxed);
    HRESULT hr;
    BYTE result;
    bool closed = false;
    bool completed_set = false;
    ComSlot<IAsyncCompletedHandler_> completed;
    AsyncInfoTearOff<CompletedBoolOp> info{this};

    CompletedBoolOp(HRESULT h, BYTE r) : hr(h), result(r) {}
    ~CompletedBoolOp() { pthread_mutex_destroy(&mu); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CompletedBoolOp *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_slot(self->completed);
        retry.end();
        delete self;
    }

    bool is_closed()
    {
        tt::ScopedLock g(mu);
        return closed;
    }
    void close_op()
    {
        tt::ComBoxNode<IAsyncCompletedHandler_> *rel_c = nullptr;
        {
            tt::ScopedLock g(mu);
            closed = true;
            rel_c = completed.take();
        }
        if (rel_c) rel_c->release();
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g;
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IAsyncOpBool)
            iface = static_cast<IAsyncOpBool_ *>(this);
        else if (g == IID_IAsyncInfo)
            iface = static_cast<IAsyncInfo_ *>(&info);
        else return E_NOINTERFACE;
        AddRef();
        if (!tt_poke(out, iface)) { Release(); return E_POINTER; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return tt_winrt_iids(c, iids, { &IID_IAsyncOpBool, &IID_IAsyncInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Foundation.IAsyncOperation`1<Boolean>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }

    HRESULT WINAPI put_Completed(IAsyncCompletedHandler_ *h) override
    {
        if (h && !tt_probe_com_iface(h, 4, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<IAsyncCompletedHandler_> *node = nullptr;
        if (h) {
            node = tt::ComBoxNode<IAsyncCompletedHandler_>::retain(h);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<IAsyncCompletedHandler_>);
        }
        {
            tt::SysvScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            if (completed_set) return (HRESULT)0x80000018 /* E_ILLEGAL_DELEGATE_ASSIGNMENT */;
            completed_set = true;
            if (node) {
                node->pin();
                completed.adopt(node);
            }
        }
        if (node) {
            IAsyncCompletedHandler_ *cb = node->ptr;
            if (tt_probe_com_iface(cb, 4, true)) {
                tt::AppCall app;
                cb->Invoke(static_cast<IAsyncOpBool_ *>(this), hr < 0 ? ASYNC_ERROR_ : ASYNC_COMPLETED_);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP get_Completed(IAsyncCompletedHandler_ **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(void *))) return E_POINTER;
        *h = nullptr;
        tt::CallRefs refs;
        tt::ComBoxNode<IAsyncCompletedHandler_> *node = nullptr;
        {
            tt::ScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            node = completed.pin();
        }
        if (node) {
            refs.hold(node, release_com_node<IAsyncCompletedHandler_>);
            if (!tt::com_addref_safe(node->ptr)) return E_FAIL;
            if (!tt_poke(h, node->ptr)) {
                tt::com_release_safe(node->ptr);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetResults(BYTE *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
        if (is_closed()) return RO_E_CLOSED_;
        if (hr < 0) return hr;
        *r = result;
        return S_OK;
    }
};

struct CompletedBufOp final : IAsyncOpProgBuf_ {
    std::atomic<LONG> refs{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint32_t id = g_async_id.fetch_add(1, std::memory_order_relaxed);
    HRESULT hr;
    bool closed = false;
    bool completed_set = false;
    ComSlot<IBuffer_> result;
    ComSlot<tt::IUnknown> progress;
    ComSlot<IAsyncCompletedHandler_> completed;
    AsyncInfoTearOff<CompletedBufOp> info{this};

    CompletedBufOp(HRESULT h, tt::ComBoxNode<IBuffer_> *b) : hr(h), result(b) {}
    static CompletedBufOp *create(HRESULT h, IBuffer_ *b)
    {
        tt::ComBoxNode<IBuffer_> *bn = nullptr;
        if (b) {
            bn = tt::ComBoxNode<IBuffer_>::retain(b);
            if (!bn) return nullptr;
        }
        auto *op = new (std::nothrow) CompletedBufOp(h, bn);
        if (!op && bn) bn->release();
        return op;
    }
    ~CompletedBufOp() { pthread_mutex_destroy(&mu); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CompletedBufOp *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_slot(self->result);
        drain_slot(self->progress);
        drain_slot(self->completed);
        retry.end();
        delete self;
    }

    bool is_closed()
    {
        tt::ScopedLock g(mu);
        return closed;
    }
    void close_op()
    {
        tt::CallRefs refs;
        tt::ComBoxNode<IBuffer_> *rel_r = nullptr;
        tt::ComBoxNode<tt::IUnknown> *rel_p = nullptr;
        tt::ComBoxNode<IAsyncCompletedHandler_> *rel_c = nullptr;
        {
            tt::ScopedLock g(mu);
            closed = true;
            rel_r = result.take();
            rel_p = progress.take();
            rel_c = completed.take();
        }
        if (rel_r) refs.hold(rel_r, release_com_node<IBuffer_>);
        if (rel_p) refs.hold(rel_p, release_com_node<tt::IUnknown>);
        if (rel_c) refs.hold(rel_c, release_com_node<IAsyncCompletedHandler_>);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g;
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IAsyncOpProgBuf)
            iface = static_cast<IAsyncOpProgBuf_ *>(this);
        else if (g == IID_IAsyncInfo)
            iface = static_cast<IAsyncInfo_ *>(&info);
        else return E_NOINTERFACE;
        AddRef();
        if (!tt_poke(out, iface)) { Release(); return E_POINTER; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return tt_winrt_iids(c, iids, { &IID_IAsyncOpProgBuf, &IID_IAsyncInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Foundation.IAsyncOperationWithProgress`2<Windows.Storage.Streams.IBuffer,UInt32>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }

    HRESULT WINAPI put_Progress(tt::IUnknown *h) override
    {
        if (h && !tt_probe_com_iface(h, 3, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<tt::IUnknown> *node = nullptr;
        if (h) {
            node = tt::ComBoxNode<tt::IUnknown>::retain(h);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<tt::IUnknown>);
        }
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        {
            tt::SysvScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            old = progress.take();
            if (node) {
                node->pin();
                progress.adopt(node);
            }
        }
        if (old) refs.hold(old, release_com_node<tt::IUnknown>);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP get_Progress(tt::IUnknown **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(void *))) return E_POINTER;
        *h = nullptr;
        tt::CallRefs refs;
        tt::ComBoxNode<tt::IUnknown> *node = nullptr;
        {
            tt::ScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            node = progress.pin();
        }
        if (node) {
            refs.hold(node, release_com_node<tt::IUnknown>);
            if (!tt::com_addref_safe(node->ptr)) return E_FAIL;
            if (!tt_poke(h, node->ptr)) {
                tt::com_release_safe(node->ptr);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI put_Completed(IAsyncCompletedHandler_ *h) override
    {
        if (h && !tt_probe_com_iface(h, 4, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<IAsyncCompletedHandler_> *node = nullptr;
        if (h) {
            node = tt::ComBoxNode<IAsyncCompletedHandler_>::retain(h);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<IAsyncCompletedHandler_>);
        }
        {
            tt::SysvScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            if (completed_set) return (HRESULT)0x80000018;
            completed_set = true;
            if (node) {
                node->pin();
                completed.adopt(node);
            }
        }
        if (node) {
            IAsyncCompletedHandler_ *cb = node->ptr;
            if (tt_probe_com_iface(cb, 4, true)) {
                tt::AppCall app;
                cb->Invoke(static_cast<IAsyncOpProgBuf_ *>(this), hr < 0 ? ASYNC_ERROR_ : ASYNC_COMPLETED_);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP get_Completed(IAsyncCompletedHandler_ **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(void *))) return E_POINTER;
        *h = nullptr;
        tt::CallRefs refs;
        tt::ComBoxNode<IAsyncCompletedHandler_> *node = nullptr;
        {
            tt::ScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            node = completed.pin();
        }
        if (node) {
            refs.hold(node, release_com_node<IAsyncCompletedHandler_>);
            if (!tt::com_addref_safe(node->ptr)) return E_FAIL;
            if (!tt_poke(h, node->ptr)) {
                tt::com_release_safe(node->ptr);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetResults(IBuffer_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(void *))) return E_POINTER;
        *r = nullptr;
        tt::CallRefs refs;
        tt::ComBoxNode<IBuffer_> *node = nullptr;
        {
            tt::ScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            if (hr < 0) return hr;
            node = result.pin();
        }
        if (node) {
            refs.hold(node, release_com_node<IBuffer_>);
            if (!tt::com_addref_safe(node->ptr)) return E_FAIL;
            if (!tt_poke(r, node->ptr)) {
                tt::com_release_safe(node->ptr);
                return E_POINTER;
            }
        }
        return S_OK;
    }
};

struct CompletedU32Op final : IAsyncOpProgU32_ {
    std::atomic<LONG> refs{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint32_t id = g_async_id.fetch_add(1, std::memory_order_relaxed);
    HRESULT hr;
    uint32_t result;
    bool closed = false;
    bool completed_set = false;
    ComSlot<tt::IUnknown> progress;
    ComSlot<IAsyncCompletedHandler_> completed;
    AsyncInfoTearOff<CompletedU32Op> info{this};

    CompletedU32Op(HRESULT h, uint32_t v) : hr(h), result(v) {}
    ~CompletedU32Op() { pthread_mutex_destroy(&mu); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CompletedU32Op *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_slot(self->progress);
        drain_slot(self->completed);
        retry.end();
        delete self;
    }

    bool is_closed()
    {
        tt::ScopedLock g(mu);
        return closed;
    }
    void close_op()
    {
        tt::CallRefs refs;
        tt::ComBoxNode<tt::IUnknown> *rel_p = nullptr;
        tt::ComBoxNode<IAsyncCompletedHandler_> *rel_c = nullptr;
        {
            tt::ScopedLock g(mu);
            closed = true;
            rel_p = progress.take();
            rel_c = completed.take();
        }
        if (rel_p) refs.hold(rel_p, release_com_node<tt::IUnknown>);
        if (rel_c) refs.hold(rel_c, release_com_node<IAsyncCompletedHandler_>);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g;
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IAsyncOpProgU32)
            iface = static_cast<IAsyncOpProgU32_ *>(this);
        else if (g == IID_IAsyncInfo)
            iface = static_cast<IAsyncInfo_ *>(&info);
        else return E_NOINTERFACE;
        AddRef();
        if (!tt_poke(out, iface)) { Release(); return E_POINTER; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return tt_winrt_iids(c, iids, { &IID_IAsyncOpProgU32, &IID_IAsyncInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Foundation.IAsyncOperationWithProgress`2<UInt32,UInt32>", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }

    HRESULT WINAPI put_Progress(tt::IUnknown *h) override
    {
        if (h && !tt_probe_com_iface(h, 3, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<tt::IUnknown> *node = nullptr;
        if (h) {
            node = tt::ComBoxNode<tt::IUnknown>::retain(h);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<tt::IUnknown>);
        }
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        {
            tt::SysvScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            old = progress.take();
            if (node) {
                node->pin();
                progress.adopt(node);
            }
        }
        if (old) refs.hold(old, release_com_node<tt::IUnknown>);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP get_Progress(tt::IUnknown **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(void *))) return E_POINTER;
        *h = nullptr;
        tt::CallRefs refs;
        tt::ComBoxNode<tt::IUnknown> *node = nullptr;
        {
            tt::ScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            node = progress.pin();
        }
        if (node) {
            refs.hold(node, release_com_node<tt::IUnknown>);
            if (!tt::com_addref_safe(node->ptr)) return E_FAIL;
            if (!tt_poke(h, node->ptr)) {
                tt::com_release_safe(node->ptr);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI put_Completed(IAsyncCompletedHandler_ *h) override
    {
        if (h && !tt_probe_com_iface(h, 4, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<IAsyncCompletedHandler_> *node = nullptr;
        if (h) {
            node = tt::ComBoxNode<IAsyncCompletedHandler_>::retain(h);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<IAsyncCompletedHandler_>);
        }
        {
            tt::SysvScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            if (completed_set) return (HRESULT)0x80000018;
            completed_set = true;
            if (node) {
                node->pin();
                completed.adopt(node);
            }
        }
        if (node) {
            IAsyncCompletedHandler_ *cb = node->ptr;
            if (tt_probe_com_iface(cb, 4, true)) {
                tt::AppCall app;
                cb->Invoke(static_cast<IAsyncOpProgU32_ *>(this), hr < 0 ? ASYNC_ERROR_ : ASYNC_COMPLETED_);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP get_Completed(IAsyncCompletedHandler_ **h) override
    {
        if (!h || !tt_mem_writable(h, sizeof(void *))) return E_POINTER;
        *h = nullptr;
        tt::CallRefs refs;
        tt::ComBoxNode<IAsyncCompletedHandler_> *node = nullptr;
        {
            tt::ScopedLock g(mu);
            if (closed) return RO_E_CLOSED_;
            node = completed.pin();
        }
        if (node) {
            refs.hold(node, release_com_node<IAsyncCompletedHandler_>);
            if (!tt::com_addref_safe(node->ptr)) return E_FAIL;
            if (!tt_poke(h, node->ptr)) {
                tt::com_release_safe(node->ptr);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetResults(uint32_t *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
        if (is_closed()) return RO_E_CLOSED_;
        if (hr < 0) return hr;
        *r = result;
        return S_OK;
    }
};

/* ------------------------------------------------------------------ RandomAccessStreamOverStream */
struct RandomAccessStreamObj;
pthread_mutex_t g_ras_mu = PTHREAD_MUTEX_INITIALIZER;
using RasLiveMap = std::unordered_map<const void *, RandomAccessStreamObj *>;
RasLiveMap *g_ras_live_map = nullptr;
static WINAPI __attribute__((noinline, cold)) RasLiveMap *ras_live_map_init_slow()
{
    alignas(RasLiveMap) static unsigned char storage[sizeof(RasLiveMap)];
    static auto *m = new (storage) RasLiveMap();
    __atomic_store_n(&g_ras_live_map, m, __ATOMIC_RELEASE);
    return m;
}
inline RasLiveMap &ras_live_map()
{
    RasLiveMap *m = __atomic_load_n(&g_ras_live_map, __ATOMIC_ACQUIRE);
    return __builtin_expect(m != nullptr, 1) ? *m : *ras_live_map_init_slow();
}

struct SharedMutex {
    tt::CallMutex mu;
    SharedMutex() = default;
    SharedMutex(const SharedMutex &) = delete;
    SharedMutex &operator=(const SharedMutex &) = delete;
};

struct SharedIoLock {
    tt::CallMutex *m;
    tt::CallEntry entry;
    __attribute__((always_inline)) explicit SharedIoLock(tt::CallMutex *x)
        : m(x), entry([](void *v) { tt::unlock_held(static_cast<tt::CallMutex *>(v)); })
    {
        entry.lock(x, x, false);
    }
    __attribute__((always_inline)) ~SharedIoLock() { entry.unlock(m); }
    SharedIoLock(const SharedIoLock &) = delete;
    SharedIoLock &operator=(const SharedIoLock &) = delete;
};

struct PositionedInputStream final : IInputStream_ {
    std::atomic<LONG> refs{1};
    ComSlot<IStream_> stm;
    std::shared_ptr<SharedMutex> shared_io_mu; /* non-null only when Clone() failed and parent stream is shared */
    uint64_t pos;
    bool closed = false;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    struct Closable final : IClosable_ {
        PositionedInputStream *p;
        explicit Closable(PositionedInputStream *o) : p(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            tt::ComBoxNode<IStream_> *to_rel = nullptr;
            {
                tt::ScopedLock g(p->mu);
                p->closed = true;
                to_rel = p->stm.take();
            }
            if (to_rel) to_rel->release();
            return S_OK;
        }
    } closable{this};

    PositionedInputStream(tt::ComBoxNode<IStream_> *node, uint64_t off, std::shared_ptr<SharedMutex> io_mu)
        : stm(node), shared_io_mu(std::move(io_mu)), pos(off)
    {
    }
    ~PositionedInputStream() { pthread_mutex_destroy(&mu); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PositionedInputStream *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_slot(self->stm);
        retry.end();
        delete self;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g;
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IInputStream)
            iface = static_cast<IInputStream_ *>(this);
        else if (g == IID_IClosable)
            iface = static_cast<IClosable_ *>(&closable);
        else return E_NOINTERFACE;
        AddRef();
        if (!tt_poke(out, iface)) { Release(); return E_POINTER; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return tt_winrt_iids(c, iids, { &IID_IInputStream, &IID_IClosable }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Storage.Streams.IInputStream", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }

    HRESULT WINAPI ReadAsync(IBuffer_ *buffer, uint32_t count, uint32_t /*options*/, IAsyncOpProgBuf_ **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(void *))) return E_POINTER;
        *op = nullptr;
        if (!buffer || !tt_mem_readable(buffer, sizeof(void *))) return E_POINTER;
        if (!tt_probe_com_slots(buffer, { 6, 8 })) return E_INVALIDARG;

        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<IStream_> *sh = nullptr;
        uint64_t cur_pos = 0;
        {
            tt::SysvScopedLock g(mu);
            if (closed || !stm) return RO_E_CLOSED_;
            sh = stm.pin();
            cur_pos = pos;
        }
        refs.hold(sh, release_com_node<IStream_>);
        IStream_ *s = sh->ptr;
        if (!tt_probe_com_slots(s, { 3, 5 })) return (HRESULT)0x8000FFFF;

        uint32_t cap = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = buffer->get_Capacity(&cap); }
        if (hr >= 0 && count > cap) hr = E_INVALIDARG;
        BYTE *dst = nullptr;
        if (hr >= 0) {
            void *ba = nullptr;
            { hr = sh_qi(buffer, IID_IBufferByteAccess, &ba); }
            if (hr >= 0 && ba) {
                refs.hold(ba, sh_com_rel);
                if (!tt_probe_com_slots(ba, { 3 })) hr = (HRESULT)0x8000FFFF;
                else { tt::AppCall app; hr = static_cast<IBufferByteAccess_ *>(ba)->Buffer(&dst); }
                refs.undo(ba);
            }
        }
        ULONG got = 0;
        if (hr >= 0) {
            if (cur_pos > (uint64_t)INT64_MAX) {
                hr = E_INVALIDARG;
            } else if (count > 0 && (!dst || !tt_mem_writable(dst, count))) {
                hr = E_POINTER;
            } else if (shared_io_mu) {
                SharedIoLock ig(&shared_io_mu->mu);
                uint64_t saved = 0;
                bool have_saved = (tt_istream_seek(s, 0, 1 /* STREAM_SEEK_CUR */, &saved) >= 0);
                hr = tt_istream_seek(s, (int64_t)cur_pos, 0 /* STREAM_SEEK_SET */);
                size_t got_sz = 0;
                if (hr >= 0) hr = tt_istream_read_exact(s, dst, count, &got_sz, S_OK, true, false, true);
                got = (ULONG)got_sz;
                if (have_saved && saved <= (uint64_t)INT64_MAX) (void)tt_istream_seek(s, (int64_t)saved, 0);
            } else {
                hr = tt_istream_seek(s, (int64_t)cur_pos, 0 /* STREAM_SEEK_SET */);
                size_t got_sz = 0;
                if (hr >= 0) hr = tt_istream_read_exact(s, dst, count, &got_sz, S_OK, true, false, true);
                got = (ULONG)got_sz;
            }
            if (hr >= 0 && got > count) got = count;
            if (hr >= 0) { tt::AppCall app; hr = buffer->put_Length(got); }
        }
        refs.undo(sh);
        if (hr >= 0) {
            uint64_t next_pos = cur_pos;
            if (!tt::checked_add(cur_pos, (uint64_t)got, &next_pos)) hr = E_BOUNDS;
            else {
                tt::SysvScopedLock g(mu);
                pos = next_pos;
            }
        }
        CompletedBufOp *res = CompletedBufOp::create(hr < 0 ? hr : S_OK, hr < 0 ? nullptr : buffer);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_poke_copy(op, &res, sizeof res)) {
            res->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

struct PositionedOutputStream final : IOutputStream_ {
    std::atomic<LONG> refs{1};
    ComSlot<IStream_> stm;
    std::shared_ptr<SharedMutex> shared_io_mu;
    uint64_t pos;
    bool closed = false;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    struct Closable final : IClosable_ {
        PositionedOutputStream *p;
        explicit Closable(PositionedOutputStream *o) : p(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            tt::ComBoxNode<IStream_> *to_rel = nullptr;
            {
                tt::ScopedLock g(p->mu);
                p->closed = true;
                to_rel = p->stm.take();
            }
            if (to_rel) to_rel->release();
            return S_OK;
        }
    } closable{this};

    PositionedOutputStream(tt::ComBoxNode<IStream_> *node, uint64_t off, std::shared_ptr<SharedMutex> io_mu)
        : stm(node), shared_io_mu(std::move(io_mu)), pos(off)
    {
    }
    ~PositionedOutputStream() { pthread_mutex_destroy(&mu); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PositionedOutputStream *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_slot(self->stm);
        retry.end();
        delete self;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g;
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IOutputStream)
            iface = static_cast<IOutputStream_ *>(this);
        else if (g == IID_IClosable)
            iface = static_cast<IClosable_ *>(&closable);
        else return E_NOINTERFACE;
        AddRef();
        if (!tt_poke(out, iface)) { Release(); return E_POINTER; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return tt_winrt_iids(c, iids, { &IID_IOutputStream, &IID_IClosable }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Storage.Streams.IOutputStream", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }

    HRESULT WINAPI WriteAsync(IBuffer_ *buffer, IAsyncOpProgU32_ **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(void *))) return E_POINTER;
        *op = nullptr;
        if (!buffer || !tt_mem_readable(buffer, sizeof(void *))) return E_POINTER;
        if (!tt_probe_com_slots(buffer, { 6, 7 })) return E_INVALIDARG;

        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<IStream_> *sh = nullptr;
        uint64_t cur_pos = 0;
        {
            tt::SysvScopedLock g(mu);
            if (closed || !stm) return RO_E_CLOSED_;
            sh = stm.pin();
            cur_pos = pos;
        }
        refs.hold(sh, release_com_node<IStream_>);
        IStream_ *s = sh->ptr;
        if (!tt_probe_com_slots(s, { 4, 5 })) return (HRESULT)0x8000FFFF;
        uint32_t len = 0, cap = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = buffer->get_Length(&len); }
        if (hr >= 0) { tt::AppCall app; hr = buffer->get_Capacity(&cap); }
        if (hr >= 0 && len > cap) return E_INVALIDARG;
        BYTE *src = nullptr;
        if (hr >= 0) {
            void *ba = nullptr;
            { hr = sh_qi(buffer, IID_IBufferByteAccess, &ba); }
            if (hr >= 0 && ba) {
                refs.hold(ba, sh_com_rel);
                if (!tt_probe_com_slots(ba, { 3 })) hr = (HRESULT)0x8000FFFF;
                else { tt::AppCall app; hr = static_cast<IBufferByteAccess_ *>(ba)->Buffer(&src); }
                refs.undo(ba);
            }
        }
        ULONG written = 0;
        if (hr >= 0) {
            if (cur_pos > (uint64_t)INT64_MAX) {
                hr = E_INVALIDARG;
            } else if (len == 0) {
                /* 0-byte write must not extend stream size past EOF (Win11 InMemoryRandomAccessStream). */
            } else if (!src || !tt_mem_readable(src, len)) {
                hr = E_POINTER;
            } else if (shared_io_mu) {
                SharedIoLock ig(&shared_io_mu->mu);
                uint64_t saved = 0;
                bool have_saved = (tt_istream_seek(s, 0, 1 /* STREAM_SEEK_CUR */, &saved) >= 0);
                hr = tt_istream_seek(s, (int64_t)cur_pos, 0);
                size_t wr_sz = 0;
                if (hr >= 0) hr = tt_istream_write_exact(s, src, len, &wr_sz, E_FAIL, true, false);
                written = (ULONG)wr_sz;
                if (have_saved && saved <= (uint64_t)INT64_MAX) (void)tt_istream_seek(s, (int64_t)saved, 0);
            } else {
                hr = tt_istream_seek(s, (int64_t)cur_pos, 0);
                size_t wr_sz = 0;
                if (hr >= 0) hr = tt_istream_write_exact(s, src, len, &wr_sz, E_FAIL, true, false);
                written = (ULONG)wr_sz;
            }
            if (hr >= 0 && written > len) written = len;
        }
        refs.undo(sh);
        if (hr >= 0) {
            uint64_t next_pos = cur_pos;
            if (!tt::checked_add(cur_pos, (uint64_t)written, &next_pos)) hr = E_BOUNDS;
            else {
                tt::SysvScopedLock g(mu);
                pos = next_pos;
            }
        }
        auto *res = new (std::nothrow) CompletedU32Op(hr < 0 ? hr : S_OK, written);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_poke_copy(op, &res, sizeof res)) {
            res->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI FlushAsync(IAsyncOpBool_ **op) override
    {
        if (!op || !tt_mem_writable(op, sizeof(void *))) return E_POINTER;
        *op = nullptr;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<IStream_> *sh = nullptr;
        {
            tt::SysvScopedLock g(mu);
            if (closed || !stm) return RO_E_CLOSED_;
            sh = stm.pin();
        }
        refs.hold(sh, release_com_node<IStream_>);
        if (!tt_probe_com_slots(sh->ptr, { 8 })) return (HRESULT)0x8000FFFF;
        HRESULT hr = E_FAIL;
        if (shared_io_mu) {
            tt::CallLock<tt::CallMutex> ig(&shared_io_mu->mu);
            tt::CallOut out;
            hr = sh->ptr->Commit(0);
        } else {
            tt::AppCall app;
            hr = sh->ptr->Commit(0);
        }
        refs.undo(sh);
        auto *res = new (std::nothrow) CompletedBoolOp(hr < 0 ? hr : S_OK, hr >= 0 ? 1 : 0);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_poke_copy(op, &res, sizeof res)) {
            res->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

struct RandomAccessStreamObj final : IRandomAccessStream_ {
    std::atomic<LONG> refs{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<SharedMutex> io_mu;
    ComSlot<IStream_> stm;
    bool can_read = true;
    bool can_write = true;
    bool is_file = false;
    bool closed = false;
    bool unpublished = false;

    struct InputTearOff final : IInputStream_ {
        RandomAccessStreamObj *p;
        explicit InputTearOff(RandomAccessStreamObj *o) : p(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI ReadAsync(IBuffer_ *buffer, uint32_t count, uint32_t options, IAsyncOpProgBuf_ **op) override
        {
            return p->read_async(buffer, count, options, op);
        }
    } input{this};

    struct OutputTearOff final : IOutputStream_ {
        RandomAccessStreamObj *p;
        explicit OutputTearOff(RandomAccessStreamObj *o) : p(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI WriteAsync(IBuffer_ *buffer, IAsyncOpProgU32_ **op) override { return p->write_async(buffer, op); }
        HRESULT WINAPI FlushAsync(IAsyncOpBool_ **op) override { return p->flush_async(op); }
    } output{this};

    struct ClosableTearOff final : IClosable_ {
        RandomAccessStreamObj *p;
        explicit ClosableTearOff(RandomAccessStreamObj *o) : p(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return p->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return p->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return p->GetTrustLevel(l); }
        HRESULT WINAPI Close() override
        {
            tt::ComBoxNode<IStream_> *to_rel = nullptr;
            {
                tt::ScopedLock g(p->mu);
                p->closed = true;
                to_rel = p->stm.take();
            }
            if (to_rel) to_rel->release();
            return S_OK;
        }
    } closable{this};

    RandomAccessStreamObj(tt::ComBoxNode<IStream_> *node, std::shared_ptr<SharedMutex> m, bool cr, bool cw, bool file_ras)
        : io_mu(std::move(m)), stm(node), can_read(cr), can_write(cw), is_file(file_ras)
    {
    }
    static RandomAccessStreamObj *create(IStream_ *s, bool query_stat = true, bool init_cr = true, bool init_cw = true,
                                         bool file_ras = false)
    {
        tt::CallRefs refs;
        auto *node = tt::ComBoxNode<IStream_>::retain(s);
        if (!node) return nullptr;
        refs.hold(node, release_com_node<IStream_>);
        bool cr = init_cr, cw = init_cw;
        if (query_stat && tt_probe_com_slots(s, { 12 }, false)) {
            STATSTG_ st{};
            HRESULT shr = tt_istream_stat(s, &st, sizeof(st), 1 /* STATFLAG_NONAME */);
            if (shr >= 0 && st.grfMode != 0) {
                DWORD rw = st.grfMode & 3u;
                cr = (rw != 1u /* STGM_WRITE */);
                cw = (rw == 1u || rw == 2u /* STGM_READWRITE */);
            }
        }
        auto m = tt::try_make_shared<SharedMutex>();
        if (!m) return nullptr;
        auto *obj = new (std::nothrow) RandomAccessStreamObj(node, std::move(m), cr, cw, file_ras);
        if (!obj) return nullptr;
        refs.give(node);
        return obj;
    }
    ~RandomAccessStreamObj()
    {
        pthread_mutex_destroy(&mu);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RandomAccessStreamObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->unpublished) {
            self->unpublished = true;
            self->unpublish();
        }
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_slot(self->stm);
        retry.end();
        delete self;
    }

    bool publish()
    {
        tt::SysvScopedLock g(g_ras_mu);
        auto &m = ras_live_map();
        const void *keys[4] = {
            static_cast<const void *>(static_cast<IRandomAccessStream_ *>(this)),
            static_cast<const void *>(static_cast<IInputStream_ *>(&input)),
            static_cast<const void *>(static_cast<IOutputStream_ *>(&output)),
            static_cast<const void *>(static_cast<IClosable_ *>(&closable)),
        };
        for (size_t i = 0; i < 4; ++i) {
            if (!tt::try_hash_insert_probe(m)) {
                while (i--) m.erase(keys[i]);
                return false;
            }
            m.emplace(keys[i], this);
        }
        return true;
    }
    void unpublish()
    {
        tt::SysvScopedLock g(g_ras_mu);
        auto &m = ras_live_map();
        m.erase(static_cast<const void *>(static_cast<IRandomAccessStream_ *>(this)));
        m.erase(static_cast<const void *>(static_cast<IInputStream_ *>(&input)));
        m.erase(static_cast<const void *>(static_cast<IOutputStream_ *>(&output)));
        m.erase(static_cast<const void *>(static_cast<IClosable_ *>(&closable)));
    }
    bool try_addref()
    {
        LONG cur = refs.load(std::memory_order_acquire);
        while (cur > 0) {
            if (refs.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
                return true;
        }
        return false;
    }

    IStream_ *acquire_stream()
    {
        tt::CallRefs refs;
        tt::ComBoxNode<IStream_> *sh = nullptr;
        {
            tt::SysvScopedLock g(mu);
            if (closed || !stm) return nullptr;
            sh = stm.pin();
        }
        refs.hold(sh, release_com_node<IStream_>);
        if (!tt::com_addref_safe(sh->ptr)) return nullptr;
        return sh->ptr;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g;
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IRandomAccessStream)
            iface = static_cast<IRandomAccessStream_ *>(this);
        else if (g == IID_IInputStream) iface = static_cast<IInputStream_ *>(&input);
        else if (g == IID_IOutputStream) iface = static_cast<IOutputStream_ *>(&output);
        else if (g == IID_IClosable) iface = static_cast<IClosable_ *>(&closable);
        else return E_NOINTERFACE;
        AddRef();
        if (!tt_poke(out, iface)) { Release(); return E_POINTER; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override
    {
        return tt_winrt_iids(c, iids, { &IID_IRandomAccessStream, &IID_IInputStream, &IID_IOutputStream, &IID_IClosable });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Storage.Streams.RandomAccessStream", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }

    HRESULT WINAPI get_Size(uint64_t *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        if (!tt_probe_com_slots(s, { 12 })) return (HRESULT)0x8000FFFF;
        STATSTG_ st{};
        HRESULT hr = tt_istream_stat(s, &st, sizeof(st), 1);
        refs.undo(s);
        if (hr >= 0 && !tt_poke_copy(value, &st.cbSize, sizeof st.cbSize)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI put_Size(uint64_t value) override
    {
        if (!can_write) return E_ACCESSDENIED_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        if (!tt_probe_com_slots(s, { 6 })) return (HRESULT)0x8000FFFF;
        HRESULT hr = E_FAIL;
        {
            tt::CallLock<tt::CallMutex> ig(&io_mu->mu);
            tt::CallOut out;
            hr = s->SetSize(value);
        }
        refs.undo(s);
        return hr;
    }
    HRESULT WINAPI GetInputStreamAt(uint64_t position, IInputStream_ **stream) override
    {
        if (!stream || !tt_mem_writable(stream, sizeof(void *))) return E_POINTER;
        *stream = nullptr;
        if (!can_read) return E_ACCESSDENIED_;
        if (position > (uint64_t)INT64_MAX) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        IStream_ *cloned = nullptr;
        HRESULT chr = E_FAIL;
        if (tt_probe_com_slots(s, { 13 }, false)) {
            tt::AppCall app;
            chr = s->Clone(&cloned);
        }
        PositionedInputStream *obj = nullptr;
        if (chr >= 0 && cloned) {
            refs.hold(cloned, sh_com_rel);
            auto *node = tt::ComBoxNode<IStream_>::retain(cloned);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<IStream_>);
            obj = new (std::nothrow) PositionedInputStream(node, position, nullptr);
            if (obj) { refs.give(node); refs.hold(obj); }
            refs.undo(cloned);
        } else {
            auto *node = tt::ComBoxNode<IStream_>::retain(s);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<IStream_>);
            obj = new (std::nothrow) PositionedInputStream(node, position, io_mu);
            if (obj) { refs.give(node); refs.hold(obj); }
        }
        refs.undo(s);
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_poke_copy(stream, &obj, sizeof obj)) return E_POINTER;
        refs.give(obj);
        return S_OK;
    }
    HRESULT WINAPI GetOutputStreamAt(uint64_t position, IOutputStream_ **stream) override
    {
        if (!stream || !tt_mem_writable(stream, sizeof(void *))) return E_POINTER;
        *stream = nullptr;
        if (!can_write) return E_ACCESSDENIED_;
        if (position > (uint64_t)INT64_MAX) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        IStream_ *cloned = nullptr;
        HRESULT chr = E_FAIL;
        if (tt_probe_com_slots(s, { 13 }, false)) {
            tt::AppCall app;
            chr = s->Clone(&cloned);
        }
        PositionedOutputStream *obj = nullptr;
        if (chr >= 0 && cloned) {
            refs.hold(cloned, sh_com_rel);
            auto *node = tt::ComBoxNode<IStream_>::retain(cloned);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<IStream_>);
            obj = new (std::nothrow) PositionedOutputStream(node, position, nullptr);
            if (obj) { refs.give(node); refs.hold(obj); }
            refs.undo(cloned);
        } else {
            auto *node = tt::ComBoxNode<IStream_>::retain(s);
            if (!node) return E_OUTOFMEMORY;
            refs.hold(node, release_com_node<IStream_>);
            obj = new (std::nothrow) PositionedOutputStream(node, position, io_mu);
            if (obj) { refs.give(node); refs.hold(obj); }
        }
        refs.undo(s);
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_poke_copy(stream, &obj, sizeof obj)) return E_POINTER;
        refs.give(obj);
        return S_OK;
    }
    HRESULT WINAPI get_Position(uint64_t *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        if (!tt_probe_com_slots(s, { 5 })) return (HRESULT)0x8000FFFF;
        uint64_t cur = 0;
        HRESULT hr = E_FAIL;
        {
            SharedIoLock ig(&io_mu->mu);
            hr = tt_istream_seek(s, 0, 1 /* STREAM_SEEK_CUR */, &cur);
        }
        refs.undo(s);
        if (hr >= 0 && !tt_poke_copy(value, &cur, sizeof cur)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI Seek(uint64_t position) override
    {
        if (position > (uint64_t)INT64_MAX) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        if (!tt_probe_com_slots(s, { 5 })) return (HRESULT)0x8000FFFF;
        HRESULT hr = E_FAIL;
        {
            SharedIoLock ig(&io_mu->mu);
            hr = tt_istream_seek(s, (int64_t)position, 0 /* STREAM_SEEK_SET */);
        }
        refs.undo(s);
        return hr;
    }
    HRESULT WINAPI CloneStream(IRandomAccessStream_ **stream) override
    {
        if (!stream || !tt_mem_writable(stream, sizeof(void *))) return E_POINTER;
        *stream = nullptr;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        const bool cr = can_read;
        const bool cw = can_write;
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        if (!tt_probe_com_slots(s, { 13 })) return (HRESULT)0x8000FFFF;
        IStream_ *cloned = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = s->Clone(&cloned); }
        if (hr >= 0 && cloned) refs.hold(cloned, sh_com_rel);
        refs.undo(s);
        if (hr < 0 || !cloned) return hr < 0 ? hr : E_FAIL;
        auto *obj = RandomAccessStreamObj::create(cloned, false, cr, cw);
        if (obj) refs.hold(obj);
        refs.undo(cloned);
        if (!obj) return E_OUTOFMEMORY;
        if (!obj->publish()) return E_OUTOFMEMORY;
        if (!tt_poke_copy(stream, &obj, sizeof obj)) return E_POINTER;
        refs.give(obj);
        return S_OK;
    }
    HRESULT WINAPI get_CanRead(BYTE *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        tt::ScopedLock g(mu);
        if (closed) return RO_E_CLOSED_;
        BYTE v = can_read ? 1 : 0;
        g.unlock();
        *value = v;
        return S_OK;
    }
    HRESULT WINAPI get_CanWrite(BYTE *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        tt::ScopedLock g(mu);
        if (closed) return RO_E_CLOSED_;
        BYTE v = can_write ? 1 : 0;
        g.unlock();
        *value = v;
        return S_OK;
    }

    HRESULT read_async(IBuffer_ *buffer, uint32_t count, uint32_t /*options*/, IAsyncOpProgBuf_ **op)
    {
        if (!op || !tt_mem_writable(op, sizeof(void *))) return E_POINTER;
        *op = nullptr;
        if (!buffer || !tt_mem_readable(buffer, sizeof(void *))) return E_POINTER;
        if (!tt_probe_com_slots(buffer, { 6, 8 })) return E_INVALIDARG;
        if (!can_read) return E_ACCESSDENIED_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        if (!tt_probe_com_slots(s, { 3 })) return (HRESULT)0x8000FFFF;
        uint32_t cap = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = buffer->get_Capacity(&cap); }
        if (hr >= 0 && count > cap) hr = E_INVALIDARG;
        BYTE *dst = nullptr;
        if (hr >= 0) {
            void *ba = nullptr;
            { hr = sh_qi(buffer, IID_IBufferByteAccess, &ba); }
            if (hr >= 0 && ba) {
                refs.hold(ba, sh_com_rel);
                if (!tt_probe_com_slots(ba, { 3 })) hr = (HRESULT)0x8000FFFF;
                else { tt::AppCall app; hr = static_cast<IBufferByteAccess_ *>(ba)->Buffer(&dst); }
                refs.undo(ba);
            }
        }
        if (hr >= 0) {
            if (count > 0 && (!dst || !tt_mem_writable(dst, count))) {
                hr = E_POINTER;
            } else {
                size_t got_sz = 0;
                {
                    SharedIoLock ig(&io_mu->mu);
                    hr = tt_istream_read_exact(s, dst, count, &got_sz, S_OK, true, false, true);
                }
                ULONG got = (ULONG)got_sz;
                if (hr >= 0 && got > count) got = count;
                if (hr >= 0) { tt::AppCall app; hr = buffer->put_Length(got); }
            }
        }
        refs.undo(s);
        CompletedBufOp *res = CompletedBufOp::create(hr < 0 ? hr : S_OK, hr < 0 ? nullptr : buffer);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_poke_copy(op, &res, sizeof res)) {
            res->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT write_async(IBuffer_ *buffer, IAsyncOpProgU32_ **op)
    {
        if (!op || !tt_mem_writable(op, sizeof(void *))) return E_POINTER;
        *op = nullptr;
        if (!buffer || !tt_mem_readable(buffer, sizeof(void *))) return E_POINTER;
        if (!tt_probe_com_slots(buffer, { 6, 7 })) return E_INVALIDARG;
        if (!can_write) return E_ACCESSDENIED_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        if (!tt_probe_com_slots(s, { 4 })) return (HRESULT)0x8000FFFF;
        uint32_t len = 0, cap = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = buffer->get_Length(&len); }
        if (hr >= 0) { tt::AppCall app; hr = buffer->get_Capacity(&cap); }
        if (hr >= 0 && len > cap) return E_INVALIDARG;
        BYTE *src = nullptr;
        if (hr >= 0) {
            void *ba = nullptr;
            { hr = sh_qi(buffer, IID_IBufferByteAccess, &ba); }
            if (hr >= 0 && ba) {
                refs.hold(ba, sh_com_rel);
                if (!tt_probe_com_slots(ba, { 3 })) hr = (HRESULT)0x8000FFFF;
                else { tt::AppCall app; hr = static_cast<IBufferByteAccess_ *>(ba)->Buffer(&src); }
                refs.undo(ba);
            }
        }
        ULONG written = 0;
        if (hr >= 0) {
            if (len == 0) {
                /* 0-byte write must not extend stream size past EOF (Win11 InMemoryRandomAccessStream). */
            } else if (!src || !tt_mem_readable(src, len)) hr = E_POINTER;
            else {
                size_t wr_sz = 0;
                {
                    SharedIoLock ig(&io_mu->mu);
                    hr = tt_istream_write_exact(s, src, len, &wr_sz, E_FAIL, true, false);
                }
                written = (ULONG)wr_sz;
            }
            if (hr >= 0 && written > len) written = len;
        }
        refs.undo(s);
        auto *res = new (std::nothrow) CompletedU32Op(hr < 0 ? hr : S_OK, written);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_poke_copy(op, &res, sizeof res)) {
            res->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT flush_async(IAsyncOpBool_ **op)
    {
        if (!op || !tt_mem_writable(op, sizeof(void *))) return E_POINTER;
        *op = nullptr;
        if (!can_write) return E_ACCESSDENIED_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IStream_ *s = acquire_stream();
        if (!s) return RO_E_CLOSED_;
        refs.hold(s, sh_com_rel);
        if (!tt_probe_com_slots(s, { 8 })) return (HRESULT)0x8000FFFF;
        HRESULT hr = E_FAIL;
        {
            tt::CallLock<tt::CallMutex> ig(&io_mu->mu);
            tt::CallOut out;
            hr = s->Commit(0);
        }
        refs.undo(s);
        auto *res = new (std::nothrow) CompletedBoolOp(hr < 0 ? hr : S_OK, hr >= 0 ? 1 : 0);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_poke_copy(op, &res, sizeof res)) {
            res->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

/* ------------------------------------------------------------------ StreamOverRandomAccessStream (for arbitrary guest RAS) */
struct MemWinRtBuffer final : IBuffer_ {
    std::atomic<LONG> refs{1};
    BYTE *data = nullptr;
    uint32_t cap = 0;
    uint32_t len = 0;

    struct ByteAccessTearOff final : IBufferByteAccess_ {
        MemWinRtBuffer *p;
        explicit ByteAccessTearOff(MemWinRtBuffer *o) : p(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return p->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p->AddRef(); }
        ULONG WINAPI Release() override { return p->Release(); }
        HRESULT WINAPI Buffer(BYTE **value) override
        {
            if (!value || !tt_mem_writable(value, sizeof(void *))) return E_POINTER;
            *value = p->data;
            return S_OK;
        }
    } ba{this};

    MemWinRtBuffer() = default;
    ~MemWinRtBuffer() { if (data) tt_heap_free(data); }
    static MemWinRtBuffer *make(uint32_t capacity)
    {
        uint32_t alloc_cap = capacity ? capacity : 1u;
        BYTE *d = (BYTE *)tt_heap_alloc(alloc_cap, true);
        if (!d) return nullptr;
        auto *b = new (std::nothrow) MemWinRtBuffer();
        if (!b) { tt_heap_free(d); return nullptr; }
        b->data = d;
        b->cap = alloc_cap;
        return b;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g{};
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IBuffer) {
            void *iface = static_cast<IBuffer_ *>(this);
            AddRef();
            if (!tt_poke_copy(out, &iface, sizeof(iface))) { Release(); return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IBufferByteAccess) {
            void *iface = static_cast<IBufferByteAccess_ *>(&ba);
            AddRef();
            if (!tt_poke_copy(out, &iface, sizeof(iface))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **iids) override { return tt_winrt_iids(c, iids, { &IID_IBuffer }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_hstring_create(u"Windows.Storage.Streams.Buffer", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { if (!l || !tt_mem_writable(l, sizeof(*l))) return E_POINTER; *l = 0; return S_OK; }
    HRESULT WINAPI get_Capacity(uint32_t *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = cap; return S_OK; }
    HRESULT WINAPI get_Length(uint32_t *v) override { if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER; *v = len; return S_OK; }
    HRESULT WINAPI put_Length(uint32_t v) override { if (v > cap) return E_INVALIDARG; len = v; return S_OK; }
};

struct SyncCompletedWaiter final : IAsyncCompletedHandler_ {
    std::atomic<LONG> refs{1};
    HANDLE ev;
    std::atomic<int> status{ASYNC_STARTED_};
    explicit SyncCompletedWaiter(HANDLE e) : ev(e) {}
    ~SyncCompletedWaiter() { if (ev) K32(CloseHandle, BOOL, HANDLE)(ev); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g;
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IAgileObject) {
            void *iface = this;
            AddRef();
            if (!tt_poke(out, iface)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI Invoke(void *, int st) override
    {
        status.store(st, std::memory_order_release);
        if (ev) K32(SetEvent, BOOL, HANDLE)(ev);
        return S_OK;
    }
};

/* sh_com_rel defined above */

template <class OpT>
HRESULT wait_winrt_op(OpT *op)
{
    constexpr size_t put_completed_slot = std::is_same_v<OpT, IAsyncOpBool_> ? 6u : 8u;
    if (!op || !tt_probe_com_slots(op, {})) return (HRESULT)0x8000FFFF;
    tt::CallRefs refs;
    void *ai_p = nullptr;
    int st = ASYNC_COMPLETED_;
    HRESULT err_code = S_OK;
    HRESULT qhr = sh_qi(op, IID_IAsyncInfo, &ai_p);
    if (qhr >= 0 && ai_p) {
        refs.hold(ai_p, sh_com_rel);
        if (!tt_probe_com_slots(ai_p, { 7 })) return (HRESULT)0x8000FFFF;
        auto *ai = static_cast<IAsyncInfo_ *>(ai_p);
        { tt::AppCall app; ai->get_Status(&st); }
        if (st == ASYNC_STARTED_) {
            if (!tt_probe_com_slots(op, { put_completed_slot })) return (HRESULT)0x8000FFFF;
            HANDLE ev = K32(CreateEventW, HANDLE, void *, BOOL, BOOL, const WCHAR *)(nullptr, TRUE, FALSE, nullptr);
            if (ev) {
                auto *waiter = new (std::nothrow) SyncCompletedWaiter(ev);
                if (!waiter) {
                    K32(CloseHandle, BOOL, HANDLE)(ev);
                    return E_OUTOFMEMORY;
                }
                refs.hold(waiter);
                HRESULT phr = E_FAIL;
                { tt::AppCall app; phr = op->put_Completed(waiter); }
                if (phr >= 0) {
                    K32(WaitForSingleObject, DWORD, HANDLE, DWORD)(ev, 30000u);
                    st = waiter->status.load(std::memory_order_acquire);
                }
                refs.undo(waiter);
            }
            if (!tt_probe_com_slots(ai, { 7 })) return (HRESULT)0x8000FFFF;
            { tt::AppCall app; ai->get_Status(&st); }
        }
        if (st == ASYNC_ERROR_) {
            if (!tt_probe_com_slots(ai, { 8 })) return (HRESULT)0x8000FFFF;
            { tt::AppCall app; ai->get_ErrorCode(&err_code); }
        }
        refs.undo(ai_p);
    }
    if (st == ASYNC_ERROR_) return err_code < 0 ? err_code : E_FAIL;
    if (st == ASYNC_CANCELED_) return (HRESULT)0x800704C7 /* E_ABORT / ERROR_CANCELLED */;
    return S_OK;
}

/* one of ours, with a reference (live-set lookup + CAS try_addref, no private-IID guest QI round-trip), or null */
static RandomAccessStreamObj *find_own_ras(const void *ras)
{
    tt::SysvScopedLock g(g_ras_mu);
    auto &m = ras_live_map();
    auto it = m.find(ras);
    return it != m.end() && it->second->try_addref() ? it->second : nullptr;
}
struct StreamOverRas final : IStream_ {
    LONG refs_ = 1;
    IRandomAccessStream_ *ras;
    const void *origin;   /* the ras of the first of these clones, all on the same bytes: only compared (a chance match costs seeks) */

    static inline tt::LiveSet<StreamOverRas, IStream_> *s_live_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) tt::LiveSet<StreamOverRas, IStream_> *live_init_slow()
    {
        alignas(tt::LiveSet<StreamOverRas, IStream_>) static unsigned char storage[sizeof(tt::LiveSet<StreamOverRas, IStream_>)];
        static auto *s = new (storage) tt::LiveSet<StreamOverRas, IStream_>();
        __atomic_store_n(&s_live_, s, __ATOMIC_RELEASE);
        return s;
    }
    static tt::LiveSet<StreamOverRas, IStream_> &live()
    {
        auto *p = __atomic_load_n(&s_live_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *live_init_slow();
    }
    bool publish() { return live().add(this); }
    void unreg() { live().remove(this); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static tt::ComPtr<StreamOverRas> acquire(const void *p) { return live().acquire(p); }

    /* Adopts caller's already-owned reference to r (no guest AddRef inside new). */
    explicit StreamOverRas(IRandomAccessStream_ *r, const void *from = nullptr) : ras(r), origin(from ? from : r) {}
    ~StreamOverRas() { unreg(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StreamOverRas *>(p);
        if (!self || tt_unwind_ending) return;
        self->unreg();
        IRandomAccessStream_ *r = self->ras;
        self->ras = nullptr;
        delete self;
        if (r) tt::com_release_safe(r);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID g;
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_ISequentialStream || g == IID_IStream_) {
            void *iface = static_cast<IStream_ *>(this);
            AddRef();
            if (__builtin_expect(!tt_poke(out, iface), 0)) {
                __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
                return E_POINTER;
            }
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead) {
            if (!tt_mem_writable(pcbRead, sizeof(ULONG))) return STG_E_INVALIDPOINTER_;
            *pcbRead = 0;
        }
        if (cb && (!pv || !tt_mem_writable(pv, cb))) return STG_E_INVALIDPOINTER_;
        if (!cb) return S_OK;
        if (!tt_probe_com_slots(ras, {})) return (HRESULT)0x8000FFFF;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        void *in_p = nullptr;
        HRESULT hr = sh_qi(ras, IID_IInputStream, &in_p);
        if (hr < 0 || !in_p) return hr < 0 ? hr : E_NOINTERFACE;
        refs.hold(in_p, sh_com_rel);
        auto *inp = static_cast<IInputStream_ *>(in_p);
        ULONG total = 0;
        while (total < cb) {
            if (!tt_probe_com_slots(inp, { 6 })) { hr = (HRESULT)0x8000FFFF; break; }
            uint32_t step = (uint32_t)std::min<ULONG>(cb - total, 65536u);
            auto *buf = MemWinRtBuffer::make(step);
            if (!buf) { hr = E_OUTOFMEMORY; break; }
            refs.hold(buf);
            IAsyncOpProgBuf_ *op = nullptr;
            { tt::AppCall app; hr = inp->ReadAsync(buf, step, 0, &op); }
            if (hr < 0 || !op) { refs.undo(buf); break; }
            refs.hold(op, sh_com_rel);
            hr = wait_winrt_op(op);
            IBuffer_ *res = nullptr;
            if (hr >= 0) {
                if (!tt_probe_com_slots(op, { 10 })) hr = (HRESULT)0x8000FFFF;
                else { tt::AppCall app; hr = op->GetResults(&res); }
            }
            if (hr >= 0 && res) refs.hold(res, sh_com_rel);
            refs.undo(op);
            uint32_t got = 0;
            if (hr >= 0 && res) {
                if (!tt_probe_com_slots(res, { 7 })) {
                    hr = (HRESULT)0x8000FFFF;
                } else {
                    HRESULT lhr = S_OK;
                    { tt::AppCall app; lhr = res->get_Length(&got); }
                    if (lhr < 0) got = 0;
                    if (got > step) got = step;
                    if (got > 0) {
                        void *ba_p = nullptr;
                        BYTE *src = nullptr;
                        HRESULT qhr = E_NOINTERFACE;
                        if (!tt_probe_com_slots(res, {})) hr = (HRESULT)0x8000FFFF;
                        else qhr = sh_qi(res, IID_IBufferByteAccess, &ba_p);
                        if (hr >= 0 && qhr >= 0 && ba_p) {
                            refs.hold(ba_p, sh_com_rel);
                            if (!tt_probe_com_slots(ba_p, { 3 })) {
                                hr = (HRESULT)0x8000FFFF;
                            } else {
                                HRESULT bhr = E_FAIL;
                                { tt::AppCall app; bhr = static_cast<IBufferByteAccess_ *>(ba_p)->Buffer(&src); }
                                if (bhr >= 0 && src && tt_mem_readable(src, got)) {
                                    if (!tt_poke_copy((BYTE *)pv + total, src, got)) hr = STG_E_INVALIDPOINTER_;
                                }
                            }
                            refs.undo(ba_p);
                        }
                    }
                }
                refs.undo(res);
            }
            refs.undo(buf);
            if (hr < 0 || got == 0) break;
            total += got;
            if (got < step) break;
        }
        refs.undo(in_p);
        if (pcbRead && !tt_poke(pcbRead, total)) return STG_E_INVALIDPOINTER_;
        if (hr < 0) return hr;
        return total < cb ? S_FALSE : S_OK;
    }

    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten) {
            if (!tt_mem_writable(pcbWritten, sizeof(ULONG))) return STG_E_INVALIDPOINTER_;
            *pcbWritten = 0;
        }
        if (cb && (!pv || !tt_mem_readable(pv, cb))) return STG_E_INVALIDPOINTER_;
        if (!cb) return S_OK;
        if (!tt_probe_com_slots(ras, {})) return (HRESULT)0x8000FFFF;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        if (tt_probe_com_slots(ras, { 14 }, false)) {
            BYTE cw = 1;
            HRESULT cwhr = S_OK;
            { tt::AppCall app; cwhr = ras->get_CanWrite(&cw); }
            if (cwhr >= 0 && !cw) return E_NOTIMPL;
        }
        void *out_p = nullptr;
        HRESULT hr = sh_qi(ras, IID_IOutputStream, &out_p);
        if (hr < 0 || !out_p) return hr < 0 ? hr : E_NOINTERFACE;
        refs.hold(out_p, sh_com_rel);
        auto *outp = static_cast<IOutputStream_ *>(out_p);
        ULONG total = 0;
        while (total < cb) {
            if (!tt_probe_com_slots(outp, { 6 })) { hr = (HRESULT)0x8000FFFF; break; }
            uint32_t step = (uint32_t)std::min<ULONG>(cb - total, 65536u);
            auto *buf = MemWinRtBuffer::make(step);
            if (!buf) { hr = E_OUTOFMEMORY; break; }
            refs.hold(buf);
            if (!tt_peek_copy(buf->data, (const BYTE *)pv + total, step)) {
                hr = STG_E_INVALIDPOINTER_;
                refs.undo(buf);
                break;
            }
            buf->len = step;
            IAsyncOpProgU32_ *op = nullptr;
            { tt::AppCall app; hr = outp->WriteAsync(buf, &op); }
            if (hr >= 0 && op) refs.hold(op, sh_com_rel);
            refs.undo(buf);
            if (hr < 0 || !op) break;
            hr = wait_winrt_op(op);
            uint32_t wr = 0;
            if (hr >= 0) {
                if (!tt_probe_com_slots(op, { 10 })) hr = (HRESULT)0x8000FFFF;
                else { tt::AppCall app; hr = op->GetResults(&wr); }
            }
            refs.undo(op);
            if (hr < 0) break;
            if (wr > step) wr = step;
            total += wr;
            if (wr < step) break;
        }
        refs.undo(out_p);
        if (pcbWritten && !tt_poke(pcbWritten, total)) return STG_E_INVALIDPOINTER_;
        return hr < 0 ? hr : S_OK;
    }

    HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) override
    {
        if (plibNewPosition && !tt_mem_writable(plibNewPosition, sizeof(uint64_t)))
            return STG_E_INVALIDPOINTER_;
        if (dwOrigin > 2u) return STG_E_INVALIDFUNCTION_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        uint64_t base_u = 0;
        if (dwOrigin == 1) {
            if (!tt_probe_com_slots(ras, { 10 })) return (HRESULT)0x8000FFFF;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = ras->get_Position(&base_u); }
            if (hr < 0) return hr;
        } else if (dwOrigin == 2) {
            if (!tt_probe_com_slots(ras, { 6 })) return (HRESULT)0x8000FFFF;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = ras->get_Size(&base_u); }
            if (hr < 0) return hr;
        }
        if (base_u > (uint64_t)INT64_MAX) return STG_E_INVALIDFUNCTION_;
        int64_t target = 0;
        if (__builtin_add_overflow((int64_t)base_u, dlibMove, &target) || target < 0)
            return STG_E_INVALIDFUNCTION_;
        if (!tt_probe_com_slots(ras, { 11 })) return (HRESULT)0x8000FFFF;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = ras->Seek((uint64_t)target); }
        if (hr >= 0 && plibNewPosition) {
            uint64_t pos = (uint64_t)target;
            if (!tt_poke_copy(plibNewPosition, &pos, sizeof pos)) return STG_E_INVALIDPOINTER_;
        }
        return hr;
    }

    HRESULT WINAPI SetSize(uint64_t libNewSize) override
    {
        if (!tt_probe_com_slots(ras, { 7 })) return (HRESULT)0x8000FFFF;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = ras->put_Size(libNewSize); }
        return hr;
    }

    HRESULT WINAPI CopyTo(IStream_ *pstm, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(uint64_t))) return STG_E_INVALIDPOINTER_;
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(uint64_t))) return STG_E_INVALIDPOINTER_;
        if (!pstm || !tt_mem_readable(pstm, sizeof(void *))) return STG_E_INVALIDPOINTER_;
        uint64_t total_rd = 0, total_wr = 0;
        BYTE tmp[2048];
        HRESULT hr = S_OK;
        tt::CallRefs refs; AddRef(); refs.hold(this);   /* the program's random access stream or target can drop the last one */
        /* the same bytes: this stream or a second one on ras (which has one position), or a clone */
        bool inside = false, same_ras = false;
        if (tt::ComPtr<StreamOverRas> to = StreamOverRas::acquire(pstm)) {
            inside = (to->origin == origin);
            same_ras = (to->ras == ras);
        }
        bool twin = false;   /* another class of stream, or one over the program's own clone of ras, on the same bytes */
        if (!inside) if (IStream_ *mine = tt_stream_inside(this)) {
            refs.hold(mine, sh_com_rel);
            IStream_ *its = tt_stream_inside(pstm);
            if (its) refs.hold(its, sh_com_rel);
            twin = tt_same_memory(mine, its ? its : pstm);
            if (its) refs.undo(its);
            refs.undo(mine);
        }
        if (inside && same_ras) {   /* moves behind both the bytes read and those written, but changes none (Win11 26100) */
            uint64_t at = 0, end = 0;
            if (!tt_probe_com_slots(ras, { 6, 10, 11 })) {
                hr = (HRESULT)0x8000FFFF;
            } else {
                { tt::AppCall app; hr = ras->get_Position(&at); }
                if (hr >= 0) { tt::AppCall app; hr = ras->get_Size(&end); }
                if (hr >= 0) {
                    cb = std::min(cb, end > at ? end - at : 0);
                    if (!tt_probe_com_slots(ras, { 11 })) hr = (HRESULT)0x8000FFFF;
                    else { tt::AppCall app; hr = ras->Seek(at + 2 * cb); }
                    if (hr >= 0) total_rd = total_wr = cb;
                }
            }
        } else if (inside || twin) hr = tt_copy_in_stream<IStream_>(this, pstm, cb, &total_rd, &total_wr);
        while (!inside && !twin && total_rd < cb) {
            ULONG want = (ULONG)std::min<uint64_t>(cb - total_rd, sizeof(tmp));
            ULONG got = 0;
            hr = Read(tmp, want, &got);
            if (hr < 0 || got == 0) break;
            total_rd += got;
            if (!tt_probe_com_slots(pstm, { 4 })) { hr = (HRESULT)0x8000FFFF; break; }
            size_t wr_sz = 0;
            hr = tt_istream_write_exact(pstm, tmp, got, &wr_sz, E_FAIL, false, false);
            total_wr += wr_sz;
            if (hr < 0 || wr_sz < got) break;
        }
        if (pcbRead && !tt_poke_copy(pcbRead, &total_rd, sizeof total_rd)) return STG_E_INVALIDPOINTER_;
        if (pcbWritten && !tt_poke_copy(pcbWritten, &total_wr, sizeof total_wr)) return STG_E_INVALIDPOINTER_;
        return hr < 0 ? hr : S_OK;
    }

    HRESULT WINAPI Commit(DWORD) override
    {
        if (!tt_probe_com_slots(ras, {})) return (HRESULT)0x8000FFFF;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        if (tt_probe_com_slots(ras, { 14 }, false)) {
            BYTE cw = 1;
            HRESULT cwhr = S_OK;
            { tt::AppCall app; cwhr = ras->get_CanWrite(&cw); }
            if (cwhr >= 0 && !cw) return E_NOTIMPL;
        }
        void *out_p = nullptr;
        HRESULT qhr = sh_qi(ras, IID_IOutputStream, &out_p);
        if (qhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (qhr < 0 || !out_p) return S_OK;
        refs.hold(out_p, sh_com_rel);
        if (!tt_probe_com_slots(out_p, { 7 })) return (HRESULT)0x8000FFFF;
        auto *outp = static_cast<IOutputStream_ *>(out_p);
        IAsyncOpBool_ *op = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = outp->FlushAsync(&op); }
        if (hr >= 0 && op) refs.hold(op, sh_com_rel);
        refs.undo(out_p);
        if (hr >= 0 && op) {
            hr = wait_winrt_op(op);
            refs.undo(op);
        }
        return hr;
    }
    HRESULT WINAPI Revert() override { return E_NOTIMPL; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }

    HRESULT WINAPI Stat(STATSTG_ *st, DWORD) override
    {
        if (!st || !tt_mem_writable(st, sizeof(STATSTG_))) return STG_E_INVALIDPOINTER_;
        if (!tt_probe_com_slots(ras, { 6 })) return (HRESULT)0x8000FFFF;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        STATSTG_ local = {};
        local.type = 2 /* STGTY_STREAM */;
        uint64_t sz = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = ras->get_Size(&sz); }
        if (hr < 0) return hr;
        local.cbSize = sz;
        BYTE cr = 1, cw = 0;
        if (!tt_probe_com_slots(ras, { 13 })) return (HRESULT)0x8000FFFF;
        { tt::AppCall app; ras->get_CanRead(&cr); }
        if (!tt_probe_com_slots(ras, { 14 })) return (HRESULT)0x8000FFFF;
        { tt::AppCall app; ras->get_CanWrite(&cw); }
        if (cr && cw) local.grfMode = 2u /* STGM_READWRITE */;
        else if (cw) local.grfMode = 1u /* STGM_WRITE */;
        else local.grfMode = 0u /* STGM_READ */;
        if (!tt_poke_copy(st, &local, sizeof local)) return STG_E_INVALIDPOINTER_;
        return S_OK;
    }

    HRESULT WINAPI Clone(IStream_ **ppstm) override
    {
        if (!ppstm || !tt_mem_writable(ppstm, sizeof(void *))) return STG_E_INVALIDPOINTER_;
        *ppstm = nullptr;
        if (!tt_probe_com_slots(ras, { 12 })) return (HRESULT)0x8000FFFF;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IRandomAccessStream_ *cloned = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = ras->CloneStream(&cloned); }
        if (hr < 0 || !cloned) return hr < 0 ? hr : E_FAIL;
        refs.hold(cloned, sh_com_rel);
        if (!tt_probe_com_iface(cloned, 15, true)) return (HRESULT)0x8000FFFF;
        auto *s = new (std::nothrow) StreamOverRas(cloned, origin);
        if (!s) return E_OUTOFMEMORY;
        refs.give(cloned);
        s->publish();
        if (!tt_poke_copy(ppstm, &s, sizeof s)) {
            s->Release();
            return STG_E_INVALIDPOINTER_;
        }
        return S_OK;
    }
};

/* Thread-with-handle trampoline */
struct ThreadWithHandleArgs {
    DWORD (WINAPI *proc)(void *);
    DWORD (WINAPI *sync)(void *);
    void *data;
    DWORD flags;
    HANDLE ready;
    tt::IUnknown *tref;
    tt::IUnknown *pref;
    HMODULE free_mod;
};

static WINAPI DWORD sh_thread_with_handle_entry(void *param)
{
    auto *a = (ThreadWithHandleArgs *)param;
    DWORD (WINAPI *proc)(void *) = a->proc;
    DWORD (WINAPI *sync)(void *) = a->sync;
    void *data = a->data;
    DWORD flags = a->flags;
    HANDLE ready = a->ready;
    tt::IUnknown *tref = a->tref;
    tt::IUnknown *pref = a->pref;
    HMODULE free_mod = a->free_mod;
    delete a;

    /* Win11 26100: every SHCreateThreadWithHandle worker thread is initialized as a GUI thread. */
    if (auto is_gui = U32(IsGUIThread, BOOL, BOOL)) is_gui(TRUE);

    DWORD ret = 0;
    {
        tt::CallRefs refs;
        if (free_mod) refs.hold(free_mod, [](void *m) { K32(FreeLibrary, BOOL, HMODULE)((HMODULE)m); });
        if (flags & CTF_OLEINITIALIZE_) {
            if (OLE(OleInitialize, HRESULT, void *)(nullptr) >= 0)
                refs.hold((void *)1, [](void *) { OLE(OleUninitialize, void, void)(); });
        } else if (flags & (CTF_COINIT_STA_ | CTF_COINIT_MTA_)) {
            DWORD co_flags = (flags & CTF_COINIT_MTA_) ? (0u /* COINIT_MULTITHREADED */ | 4u /* COINIT_DISABLE_OLE1DDE */)
                                                       : (2u /* COINIT_APARTMENTTHREADED */ | 4u /* COINIT_DISABLE_OLE1DDE */);
            HRESULT co = OLE(CoInitializeEx, HRESULT, void *, DWORD)(nullptr, co_flags);
            if (co < 0 && !(flags & CTF_COINIT_MTA_)) co = OLE(CoInitializeEx, HRESULT, void *, DWORD)(nullptr, 4u);
            if (co >= 0)
                refs.hold((void *)1, [](void *) { OLE(CoUninitialize, void, void)(); });
        }
        if (pref) refs.hold(pref, sh_com_rel);
        if (tref) refs.hold(tref, sh_com_rel);
        if (ready) refs.hold(ready, [](void *ev) { K32(SetEvent, BOOL, HANDLE)((HANDLE)ev); });
        if (sync && tt_code_callable((const void *)sync)) { tt::AppCall app; sync(data); }
        if (ready) refs.undo(ready);
        if (proc && tt_code_callable((const void *)proc)) { tt::AppCall app; ret = proc(data); }
        if (free_mod) refs.give(free_mod);
    }
    if (free_mod) {
        if (auto flae = K32(FreeLibraryAndExitThread, void, HMODULE, DWORD)) flae(free_mod, ret);
        K32(FreeLibrary, BOOL, HMODULE)(free_mod);
    }
    return ret;
}

} // namespace

IStream_ *tt_stream_inside(IStream_ *s)
{
    if (!s || !tt_mem_readable(s, sizeof(void *))) return nullptr;
    tt::ComPtr<StreamOverRas> sor = StreamOverRas::acquire(s);
    if (!sor) return nullptr;
    RandomAccessStreamObj *own = find_own_ras(tt_ras_inside(sor->ras));
    if (!own) return nullptr;
    IStream_ *stm = own->acquire_stream();
    own->Release();
    return stm;
}

/* ================================================================== DPI / scale exports */
static WINAPI int tt_GetScaleFactorForDevice(int deviceType)
{
    if (deviceType < 0 || deviceType > 2)
        return 0 /* DEVICE_SCALE_FACTOR_INVALID */;
    struct POINT_ { LONG x, y; } pt = { 0, 0 };
    HANDLE mon = U32(MonitorFromPoint, HANDLE, POINT_, DWORD)(pt, 1 /* MONITOR_DEFAULTTOPRIMARY */);
    int scale = 100;
    auto gsffm = SHL_API("user32", GetScaleFactorForMonitor, LONG, HANDLE, int *);
    if (gsffm && gsffm(mon, &scale) == 0 && scale >= 100) return scale;
    return 100 /* SCALE_100_PERCENT */;
}

static WINAPI UINT tt_GetDpiForShellUIComponent(int component)
{
    if (component < 0 || component > 2) return 96;
    auto gdfs = SHL_API("user32", GetDpiForSystem, UINT, void);
    UINT dpi = gdfs ? gdfs() : 96;
    return dpi ? dpi : 96;
}

static WINAPI HRESULT tt_RegisterScaleChangeEvent(HANDLE hEvent, DWORD_PTR *pdwCookie)
{
    if (!hEvent || hEvent == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return hr_from_win32(ERROR_INVALID_HANDLE);
    }
    HANDLE cur = (HANDLE)(LONG_PTR)-1;
    HANDLE dup = nullptr;
    if (!tt_duplicate_handle_internal(cur, hEvent, cur, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */)) {
        DWORD e = tt_get_last_error();
        return e ? hr_from_win32(e) : hr_from_win32(ERROR_INVALID_HANDLE);
    }
    tt::Ref dup_obj = tt::handle(dup, 0);
    if (!pdwCookie || !tt_poke(pdwCookie, (DWORD_PTR)0)) {
        if (dup_obj) tt_handle_close_if(dup, dup_obj.get());
        return E_POINTER;
    }

    DWORD_PTR cookie = 0;
    bool ok = false;
    {
        auto &r = scale_reg();
        tt::SysvScopedLock g(r.mu);
        if (tt::try_hash_insert_probe(r.events)) {
            cookie = (DWORD_PTR)(r.next_ev_cookie++);
            if (!cookie) cookie = (DWORD_PTR)(r.next_ev_cookie++);
            r.events.emplace((uintptr_t)cookie, ScaleEventEntry{ dup, std::move(dup_obj) });
            ok = true;
        }
    }
    if (!ok) {
        if (dup_obj) tt_handle_close_if(dup, dup_obj.get());
        return E_OUTOFMEMORY;
    }
    if (!tt_poke(pdwCookie, cookie)) {
        HANDLE drop = nullptr;
        tt::Ref drop_obj;
        {
            auto &r = scale_reg();
            tt::SysvScopedLock g(r.mu);
            auto it = r.events.find((uintptr_t)cookie);
            if (it != r.events.end()) {
                drop = it->second.dup_event;
                drop_obj = std::move(it->second.dup_obj);
                r.events.erase(it);
            }
        }
        if (drop && drop_obj) tt_handle_close_if(drop, drop_obj.get());
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_UnregisterScaleChangeEvent(DWORD_PTR dwCookie)
{
    if (!dwCookie) return E_INVALIDARG;
    HANDLE dup = nullptr;
    tt::Ref dup_obj;
    {
        auto &r = scale_reg();
        tt::SysvScopedLock g(r.mu);
        auto it = r.events.find((uintptr_t)dwCookie);
        if (it == r.events.end()) return E_INVALIDARG;
        dup = it->second.dup_event;
        dup_obj = std::move(it->second.dup_obj);
        r.events.erase(it);
    }
    if (dup && dup_obj) tt_handle_close_if(dup, dup_obj.get());
    return S_OK;
}

static WINAPI HRESULT tt_RegisterScaleChangeNotifications(int displayDevice, HWND hwndNotify, UINT uMsgNotify, DWORD *pdwCookie)
{
    if (!pdwCookie || !tt_poke(pdwCookie, (DWORD)0)) return E_POINTER;
    if (displayDevice != 0 && displayDevice != 1) return E_INVALIDARG;
    if (!hwndNotify || !U32(IsWindow, BOOL, HWND)(hwndNotify)) return E_INVALIDARG;

    DWORD cookie = 0;
    {
        auto &r = scale_reg();
        tt::SysvScopedLock g(r.mu);
        if (!tt::try_hash_insert_probe(r.wnds)) return E_OUTOFMEMORY;
        cookie = r.next_wnd_cookie++;
        if (!cookie) cookie = r.next_wnd_cookie++;
        r.wnds.emplace(cookie, ScaleWndEntry{ displayDevice, hwndNotify, uMsgNotify });
    }
    if (!tt_poke(pdwCookie, cookie)) {
        auto &r = scale_reg();
        tt::SysvScopedLock g(r.mu);
        r.wnds.erase(cookie);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_RevokeScaleChangeNotifications(int displayDevice, DWORD dwCookie)
{
    if (displayDevice != 0 && displayDevice != 1) return E_INVALIDARG;
    if (!dwCookie) return E_INVALIDARG;
    auto &r = scale_reg();
    tt::SysvScopedLock g(r.mu);
    auto it = r.wnds.find(dwCookie);
    if (it == r.wnds.end() || it->second.device_type != displayDevice) return E_INVALIDARG;
    r.wnds.erase(it);
    return S_OK;
}

/* ================================================================== WinRT stream interop */
static WINAPI HRESULT tt_CreateRandomAccessStreamOverStream(IStream_ *stream, int options, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_poke(ppv, (void *)nullptr)) return E_POINTER;
    if (!stream || !tt_probe_com_iface(stream, 14, true)) return E_INVALIDARG;
    GUID iid;
    if (!riid || !tt_peek_copy(&iid, riid, sizeof iid)) return E_INVALIDARG;
    if (options != 0 /* BSOS_DEFAULT */ && options != 1 /* BSOS_PREFERDESTINATIONSTREAM */) return E_INVALIDARG;

    auto *obj = RandomAccessStreamObj::create(stream, true, true, true);
    if (!obj) return E_OUTOFMEMORY;
    if (!obj->publish()) { obj->Release(); return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, ppv);
    obj->Release();
    return hr;
}

static WINAPI HRESULT tt_CreateRandomAccessStreamOnFile(const WCHAR *filePath, DWORD accessMode, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID iid = {};
    if (!filePath || !riid || !tt_peek_copy(&iid, riid, sizeof(GUID))) return E_INVALIDARG;
    if (accessMode > 1u) return E_INVALIDARG;
    std::u16string path_s;
    bool oom = false;
    if (!tt_peek_guest_wstr(filePath, path_s, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (path_s.empty()) return E_INVALIDARG;

    DWORD mode = (accessMode == 1u ? 0x00000002u /* STGM_READWRITE */ : 0x00000000u /* STGM_READ */) |
                 0x00000040u /* STGM_SHARE_DENY_NONE */;
    IStream_ *stm = nullptr;
    auto create_fn = SHL_API("shlwapi", SHCreateStreamOnFileEx, HRESULT, const WCHAR *, DWORD, DWORD, BOOL, IStream_ *, IStream_ **);
    if (!create_fn) return E_FAIL;
    HRESULT hr = create_fn(reinterpret_cast<const WCHAR *>(path_s.c_str()), mode, 0x80 /* FILE_ATTRIBUTE_NORMAL */, FALSE, nullptr, &stm);
    if (hr < 0 || !stm) return hr < 0 ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(stm, sh_com_rel);
    auto *obj = RandomAccessStreamObj::create(stm, false, true, accessMode == 1u, true);
    if (obj) refs.hold(obj);
    refs.undo(stm);
    if (!obj) return E_OUTOFMEMORY;
    if (!obj->publish()) return E_OUTOFMEMORY;
    return obj->QueryInterface(iid, ppv);
}

static WINAPI HRESULT tt_CreateStreamOverRandomAccessStream(tt::IUnknown *ras, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_poke(ppv, (void *)nullptr)) return E_POINTER;
    if (!ras) return E_INVALIDARG;
    GUID iid;
    if (!riid || !tt_peek_copy(&iid, riid, sizeof iid)) return E_INVALIDARG;

    RandomAccessStreamObj *own = find_own_ras(ras);
    if (own) {
        IStream_ *stm = own->acquire_stream();
        bool is_file = own->is_file;
        own->Release();
        if (!stm) return RO_E_CLOSED_;
        if (!is_file) {
            if (!tt_probe_com_slots(stm, {})) { tt::com_release_safe(stm); return (HRESULT)0x8000FFFF; }
            tt::CallRefs refs;
            refs.hold(stm, sh_com_rel);
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = stm->QueryInterface(iid, ppv); }
            return hr;
        }
        tt::com_release_safe(stm);
    }
    /* Wrap any external/guest IRandomAccessStream in a real IStream adapter */
    if (!tt_probe_com_slots(ras, {})) return E_INVALIDARG;
    tt::CallRefs refs;
    void *ras_p = nullptr;
    HRESULT hr = sh_qi(ras, IID_IRandomAccessStream, &ras_p);
    if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (hr < 0 || !ras_p) return E_NOINTERFACE;
    refs.hold(ras_p, sh_com_rel);
    if (!tt_probe_com_iface(ras_p, 15, true)) return (HRESULT)0x8000FFFF;
    auto *adapter = new (std::nothrow) StreamOverRas(static_cast<IRandomAccessStream_ *>(ras_p));
    if (!adapter) return E_OUTOFMEMORY;
    refs.give(ras_p);
    adapter->publish();
    hr = adapter->QueryInterface(iid, ppv);
    adapter->Release();
    return hr;
}

/* ================================================================== Feature staging API */
static WINAPI uint32_t tt_GetFeatureEnabledState(uint32_t feature_id, uint32_t change_time)
{
    if (change_time > 3u /* FEATURE_CHANGE_TIME_REBOOT */) return 0;
    auto &fs = feature_state();
    tt::ScopedLock g(fs.mu);
    auto it = fs.states.find(feature_id);
    return it != fs.states.end() ? it->second : 0u /* FEATURE_ENABLED_STATE_DEFAULT */;
}

static WINAPI void tt_RecordFeatureUsage(uint32_t feature_id, uint32_t kind, uint32_t addend, const char *origin_name)
{
    if (origin_name) { size_t n = 0; (void)tt_safe_strnlen(origin_name, 1, 512, &n); }
    auto &fs = feature_state();
    tt::SysvScopedLock g(fs.mu);
    auto it = fs.usage.find(feature_id);
    if (it != fs.usage.end()) {
        it->second.total_count += (addend ? addend : 1u);
        it->second.last_kind = kind;
    } else if (tt::try_hash_insert_probe(fs.usage)) {
        auto &rec = fs.usage[feature_id];
        rec.total_count += (addend ? addend : 1u);
        rec.last_kind = kind;
    }
}

static WINAPI void tt_SubscribeFeatureStateChangeNotification(HANDLE *subscription, FEATURE_CALLBACK_ callback, void *context)
{
    if (!subscription || !tt_poke(subscription, (HANDLE)nullptr)) return;
    if (!callback) return;
    auto *sub = new (std::nothrow) FeatureSub{ callback, context };
    if (!sub) return;
    bool inserted = false;
    {
        auto &fs = feature_state();
        tt::SysvScopedLock g(fs.mu);
        if (tt::try_hash_insert_probe(fs.subs)) {
            fs.subs.emplace((uintptr_t)sub, sub);
            inserted = true;
        }
    }
    if (!inserted) {
        delete sub;
        return;
    }
    if (!tt_poke(subscription, (HANDLE)sub)) {
        FeatureSub *drop = nullptr;
        {
            auto &fs = feature_state();
            tt::SysvScopedLock g(fs.mu);
            auto it = fs.subs.find((uintptr_t)sub);
            if (it != fs.subs.end()) {
                drop = it->second;
                fs.subs.erase(it);
            }
        }
        delete drop;
    }
}

static WINAPI void tt_UnsubscribeFeatureStateChangeNotification(HANDLE subscription)
{
    if (!subscription) return;
    FeatureSub *sub = nullptr;
    {
        auto &fs = feature_state();
        tt::SysvScopedLock g(fs.mu);
        auto it = fs.subs.find((uintptr_t)subscription);
        if (it != fs.subs.end()) {
            sub = it->second;
            fs.subs.erase(it);
        }
    }
    delete sub;
}

static WINAPI uint32_t tt_GetFeatureVariant(uint32_t feature_id, uint32_t change_time, uint32_t *payload_id, BOOL *has_notification)
{
    if (payload_id && tt_mem_writable(payload_id, sizeof(uint32_t))) *payload_id = 0;
    if (has_notification && tt_mem_writable(has_notification, sizeof(BOOL))) *has_notification = FALSE;
    if (change_time > 3u) return 0;
    (void)feature_id;
    return 0;
}

static WINAPI void tt_RecordFeatureError(uint32_t feature_id, const void *error_info)
{
    if (error_info) {
        BYTE hdr[16];
        (void)tt_peek_copy(hdr, error_info, sizeof hdr);
    }
    auto &fs = feature_state();
    tt::SysvScopedLock g(fs.mu);
    auto it = fs.usage.find(feature_id);
    if (it != fs.usage.end())
        it->second.error_count++;
    else if (tt::try_hash_insert_probe(fs.usage))
        fs.usage[feature_id].error_count++;
}

static WINAPI HRESULT tt_IsProcessInIsolatedContainer(BOOL *pfIsolated)
{
    if (!pfIsolated || !tt_mem_writable(pfIsolated, sizeof(BOOL))) return (HRESULT)ERROR_INVALID_PARAMETER;
    *pfIsolated = FALSE;
    return E_NOTIMPL; /* Win11 26100 (24H2): returns E_NOTIMPL on non-WDAG host */
}

static WINAPI HRESULT tt_IsProcessInWDAGContainer(void *reserved, BOOL *pfWDAG)
{
    (void)reserved;
    if (!pfWDAG || !tt_mem_writable(pfWDAG, sizeof(BOOL))) return (HRESULT)ERROR_INVALID_PARAMETER;
    *pfWDAG = FALSE;
    return E_NOTIMPL; /* Win11 26100 (24H2): WDAG removed */
}

/* Declared at non-anonymous namespace scope so GCC IPA cannot devirtualize calls on guest COM objects. */
struct IComPoolTask_ : tt::IUnknown {
    virtual HRESULT WINAPI Run() = 0;
};

namespace {
thread_local bool tls_tp_reuse_allowed = true;
thread_local bool tls_tp_no_wait = false;
thread_local DWORD tls_tp_start_tick = 0;
std::atomic<uint32_t> g_tp_unique_ctx{1};

struct SHTaskPoolWork {
    IComPoolTask_ *task;
    DWORD delay_ms;
    DWORD options;
};

static DWORD WINAPI sh_tp_worker_entry(void *p)
{
    SHTaskPoolWork work = *(SHTaskPoolWork *)p;
    delete (SHTaskPoolWork *)p;
    auto pGtc = K32(GetTickCount, DWORD);
    tls_tp_start_tick = pGtc ? pGtc() : 0;
    tls_tp_reuse_allowed = true;
    tls_tp_no_wait = false;
    tt::CallRefs refs;
    if (work.delay_ms) {
        if (auto pSleep = K32(Sleep, void, DWORD)) pSleep(work.delay_ms);
    }
    if (work.options & 0x06u /* TPQ_INIT_COM_STA | TPQ_INIT_COM_MTA */) {
        auto pCoInit = SHL_API("ole32", CoInitializeEx, HRESULT, void *, DWORD);
        if (pCoInit && pCoInit(nullptr, (work.options & 0x02u) ? 2u : 0u) >= 0) {
            refs.hold((void *)1, [](void *) {
                if (auto pCoUn = SHL_API("ole32", CoUninitialize, void)) pCoUn();
            });
        }
    }
    if (work.task) {
        refs.hold(work.task, sh_com_rel);
        if (tt_probe_com_slots(work.task, { 3 }, false)) {
            tt::AppCall app;
            work.task->Run();
        }
    }
    return 0;
}
} // namespace

static WINAPI void tt_SHTaskPoolAllowThreadReuse(void) { tls_tp_reuse_allowed = true; }
static WINAPI void tt_SHTaskPoolSetThreadReuseAllowed(BOOL fAllowed) { tls_tp_reuse_allowed = (fAllowed != 0); }
static WINAPI void tt_SHTaskPoolDoNotWaitForMoreTasks(void) { tls_tp_no_wait = true; }
static WINAPI HRESULT tt_SHTaskPoolGetCurrentThreadLifetime(DWORD *pLifetime)
{
    if (!pLifetime || !tt_mem_writable(pLifetime, sizeof(*pLifetime))) return E_POINTER;
    auto pGtc = K32(GetTickCount, DWORD);
    DWORD now = pGtc ? pGtc() : 0;
    if (!tls_tp_start_tick) tls_tp_start_tick = now;
    *pLifetime = now - tls_tp_start_tick;
    return S_OK;
}
static WINAPI uint32_t tt_SHTaskPoolGetUniqueContext(void)
{
    uint32_t v = g_tp_unique_ctx.fetch_add(1u, std::memory_order_relaxed);
    return v ? v : g_tp_unique_ctx.fetch_add(1u, std::memory_order_relaxed);
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static WINAPI HRESULT tt_SHTaskPoolQueueTask(DWORD priority, DWORD options, DWORD thread_id, DWORD delay_ms,
                                             IComPoolTask_ *pTask, void **ppCancel)
{
    (void)priority; (void)thread_id;
    if (ppCancel) {
        if (!tt_mem_writable(ppCancel, sizeof(void *))) return E_POINTER;
        *ppCancel = nullptr;
    }
    if (!pTask || !tt_mem_readable(pTask, sizeof(void *))) {
        ULONG_PTR info[2] = { 0, (ULONG_PTR)pTask };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return E_INVALIDARG;
    }
    if (!tt_probe_com_slots(pTask, { 1, 2, 3 }, false)) return E_INVALIDARG;
    { tt::AppCall app; pTask->AddRef(); }
    auto *w = new (std::nothrow) SHTaskPoolWork{ pTask, delay_ms, options };
    if (!w) {
        tt::com_release_safe(pTask);
        return E_OUTOFMEMORY;
    }
    auto pCt = K32(CreateThread, HANDLE, void *, size_t, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    HANDLE h = pCt ? pCt(nullptr, 0, sh_tp_worker_entry, w, 0, nullptr) : nullptr;
    if (!h) {
        delete w;
        tt::com_release_safe(pTask);
        return E_OUTOFMEMORY;
    }
    if (auto pCh = K32(CloseHandle, BOOL, HANDLE)) pCh(h);
    return S_OK;
}

static WINAPI LONG tt_SHRegGetValueFromHKCUHKLM_shcore(const WCHAR *pwszKey, const WCHAR *pwszValue, DWORD srrfFlags,
                                                       DWORD *pdwType, void *pvData, DWORD *pcbData)
{
    static void *s_fn;
    typedef LONG (WINAPI *fn_t)(const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "shlwapi", "SHRegGetValueFromHKCUHKLM");
    return fn ? fn(pwszKey, pwszValue, srrfFlags, pdwType, pvData, pcbData) : ERROR_FILE_NOT_FOUND;
}

static WINAPI HRESULT tt_DllCanUnloadNow_shcore(void) { return S_FALSE; }

static WINAPI HRESULT tt_DllGetClassObject_shcore(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}

static WINAPI HRESULT tt_DllGetActivationFactory_shcore(void *activatableClassId, void **factory)
{
    if (!factory || !tt_mem_writable(factory, sizeof(void *))) return E_POINTER;
    *factory = nullptr;
    if (!activatableClassId) return E_INVALIDARG;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}

/* ================================================================== Stream & thread helpers */
static WINAPI HRESULT tt_IStream_Copy(IStream_ *from, IStream_ *to, DWORD cb)
{
    if (!from || !to) return E_INVALIDARG;
    if (!tt_probe_com_slots(from, { 7 }, false) || !tt_probe_com_slots(to, { 4 }, false)) return E_INVALIDARG;
    struct CopyOut { uint64_t rd, wr; };
    auto *co = static_cast<CopyOut *>(tt_heap_alloc(sizeof(CopyOut), true));
    if (!co) return E_OUTOFMEMORY;
    tt::UnwindUndo co_undo(co, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); }, false);
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = from->CopyTo(to, (uint64_t)cb, &co->rd, &co->wr); }
    uint64_t rd = co->rd, wr = co->wr;
    co_undo.end();
    tt_heap_free(co);
    if (hr != E_NOTIMPL) {
        if (hr < 0) return hr;
        return (rd == (uint64_t)cb && wr == (uint64_t)cb) ? S_OK : E_FAIL;
    }
    /* Fallback chunked Read/Write loop for IStream implementations where CopyTo returns E_NOTIMPL */
    if (!tt_probe_com_slots(from, { 3 }, false)) return E_INVALIDARG;
    if (!cb) return S_OK;
    constexpr ULONG kChunk = 16384u;
    BYTE chunk[kChunk];
    DWORD remaining = cb;
    HRESULT res = S_OK;
    while (remaining > 0) {
        size_t want = remaining < kChunk ? remaining : kChunk;
        size_t got = 0;
        hr = tt_istream_read_exact(from, chunk, want, &got, S_FALSE, false, false, true);
        if (hr < 0) { res = hr; break; }
        if (got == 0) break;
        if (!tt_probe_com_slots(to, { 4 }, false)) { res = E_INVALIDARG; break; }
        HRESULT whr = tt_istream_write_exact(to, chunk, got, nullptr, E_FAIL, false, false);
        if (whr < 0) { res = whr; break; }
        remaining -= (DWORD)got;
        if (hr == S_FALSE) break;
    }
    if (res < 0) return res;
    return remaining == 0 ? S_OK : E_FAIL;
}

static WINAPI HRESULT tt_IStream_WriteStr(IStream_ *stm, const WCHAR *psz)
{
    if (!stm || !tt_probe_com_slots(stm, { 4 }, false)) return E_INVALIDARG;
    if (!psz) return E_INVALIDARG;
    size_t len = 0;
    if (!tt_safe_wcsnlen(psz, 0xFFFFu + 1u, &len)) return E_INVALIDARG;
    if (len > 0xFFFFu) return E_INVALIDARG;
    uint16_t cch = (uint16_t)len;
    HRESULT hr = tt_istream_write_exact(stm, &cch, sizeof(cch), nullptr, E_FAIL, false, false);
    if (hr < 0) return hr;
    if (cch > 0) {
        hr = tt_istream_write_exact(stm, psz, (ULONG)cch * (ULONG)sizeof(WCHAR), nullptr, E_FAIL, true, false);
        if (hr < 0) return hr;
    }
    return S_OK;
}

static WINAPI HRESULT tt_IStream_ReadStr(IStream_ *stm, WCHAR **ppsz)
{
    if (!ppsz || !tt_poke(ppsz, (WCHAR *)nullptr)) return E_POINTER;
    if (!stm || !tt_probe_com_slots(stm, { 3 }, false)) return E_INVALIDARG;
    uint16_t cch = 0;
    HRESULT hr = tt_istream_read_exact(stm, &cch, sizeof(cch), nullptr, E_FAIL, false, false);
    if (hr < 0) return hr;
    size_t alloc_bytes = ((size_t)cch + 1u) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc(alloc_bytes);
    if (!buf) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(buf, [](void *p) { tt_CoTaskMemFree(p); });
    if (cch > 0) {
        hr = tt_istream_read_exact(stm, buf, (ULONG)cch * (ULONG)sizeof(WCHAR), nullptr, E_FAIL, false, false);
        if (hr < 0) return hr;
    }
    buf[cch] = 0;
    if (!tt_poke_copy(ppsz, &buf, sizeof buf)) return E_POINTER;
    refs.give(buf);
    return S_OK;
}

static WINAPI BOOL tt_SHCreateThreadWithHandle(DWORD (WINAPI *proc)(void *), void *data, DWORD flags,
                                               DWORD (WINAPI *sync)(void *), HANDLE *pHandle)
{
    if (pHandle) {
        if (!tt_mem_writable(pHandle, sizeof(HANDLE))) return FALSE;
        *pHandle = nullptr;
    }
    if (!proc || !tt_code_callable((const void *)proc)) return FALSE;
    if (sync && !tt_code_callable((const void *)sync)) return FALSE;
    HANDLE ready = nullptr;
    if (sync) {
        ready = K32(CreateEventW, HANDLE, void *, BOOL, BOOL, const WCHAR *)(nullptr, TRUE, FALSE, nullptr);
        if (!ready) {
            if (!(flags & CTF_INSIST_)) return FALSE;
            { tt::AppCall app; sync(data); }
            { tt::AppCall app; proc(data); }
            return TRUE;
        }
    }
    tt::CallRefs refs;
    if (ready) refs.hold(ready, [](void *ev) { K32(CloseHandle, BOOL, HANDLE)((HANDLE)ev); });
    tt::IUnknown *tref = nullptr;
    tt::IUnknown *pref = nullptr;
    if (flags & CTF_THREAD_REF_) {
        auto gtr = SHL_API("shlwapi", SHGetThreadRef, HRESULT, tt::IUnknown **);
        if (gtr && gtr(&tref) >= 0 && tref) refs.hold(tref, sh_com_rel);
    }
    if (flags & CTF_PROCESS_REF_) {
        auto gpr = SHL_API("shcore", GetProcessReference, HRESULT, tt::IUnknown **);
        if (gpr && gpr(&pref) >= 0 && pref) refs.hold(pref, sh_com_rel);
    }
    HMODULE free_mod = nullptr;
    bool own_mod_ref = false;
    if (flags & CTF_FREELIBANDEXIT_) {
        DWORD gmh_flags = 4u /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */
                        | ((flags & CTF_NOADDREFLIB_) ? 2u /* UNCHANGED_REFCOUNT */ : 0u);
        if (K32(GetModuleHandleExW, BOOL, DWORD, const WCHAR *, HMODULE *)(
                gmh_flags, (const WCHAR *)(const void *)proc, &free_mod) && free_mod) {
            own_mod_ref = !(flags & CTF_NOADDREFLIB_);
            if (own_mod_ref) refs.hold(free_mod, [](void *m) { K32(FreeLibrary, BOOL, HMODULE)((HMODULE)m); });
        }
    }
    auto *args = new (std::nothrow) ThreadWithHandleArgs{ proc, sync, data, flags, ready, tref, pref, free_mod };
    HANDLE h = args ? K32(CreateThread, HANDLE, void *, size_t, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)(
        nullptr, 0, sh_thread_with_handle_entry, args, 0, nullptr) : nullptr;
    if (!h) {
        delete args;
        if (own_mod_ref) refs.undo(free_mod);
        if (pref) refs.undo(pref);
        if (tref) refs.undo(tref);
        if (ready) refs.undo(ready);
        if (!(flags & CTF_INSIST_)) return FALSE;
        if (sync) { tt::AppCall app; sync(data); }
        { tt::AppCall app; proc(data); }
        return TRUE;
    }
    tt::Ref h_obj = tt::handle(h, TT_OBJ_THREAD);
    if (own_mod_ref) refs.give(free_mod);
    if (pref) refs.give(pref);
    if (tref) refs.give(tref);
    if (ready) {
        HANDLE hs[2] = { ready, h };
        K32(WaitForMultipleObjects, DWORD, DWORD, const HANDLE *, BOOL, DWORD)(2, hs, FALSE, 0xFFFFFFFFu);
        refs.undo(ready);
    }
    if (pHandle) {
        if (!tt_poke_copy(pHandle, &h, sizeof h)) {
            if (h_obj) tt_handle_close_if(h, h_obj.get());
            return FALSE;
        }
    } else {
        if (h_obj) tt_handle_close_if(h, h_obj.get());
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI HRESULT tt_shcore_ord_stub(void) { return E_NOTIMPL; }

TT_EXPORTS("shcore", shcore_ext,
    TT_X(GetScaleFactorForDevice),
    TT_X(GetDpiForShellUIComponent),
    TT_X(RegisterScaleChangeEvent),
    TT_X(UnregisterScaleChangeEvent),
    TT_X(RegisterScaleChangeNotifications),
    TT_X(RevokeScaleChangeNotifications),
    TT_X(CreateRandomAccessStreamOverStream),
    TT_X(CreateRandomAccessStreamOnFile),
    TT_X(CreateStreamOverRandomAccessStream),
    TT_X(GetFeatureEnabledState),
    TT_X(GetFeatureVariant),
    TT_X(RecordFeatureUsage),
    TT_X(RecordFeatureError),
    TT_X(SubscribeFeatureStateChangeNotification),
    TT_X(UnsubscribeFeatureStateChangeNotification),
    TT_X(IsProcessInIsolatedContainer),
    TT_X(IsProcessInWDAGContainer),
    TT_X(SHTaskPoolAllowThreadReuse),
    TT_X(SHTaskPoolDoNotWaitForMoreTasks),
    TT_X(SHTaskPoolGetCurrentThreadLifetime),
    TT_X(SHTaskPoolGetUniqueContext),
    TT_X(SHTaskPoolQueueTask),
    TT_X(SHTaskPoolSetThreadReuseAllowed),
    { "SHRegGetValueFromHKCUHKLM", (void *)tt_SHRegGetValueFromHKCUHKLM_shcore },
    { "DllCanUnloadNow", (void *)tt_DllCanUnloadNow_shcore },
    { "DllGetClassObject", (void *)tt_DllGetClassObject_shcore },
    { "DllGetActivationFactory", (void *)tt_DllGetActivationFactory_shcore },
    TT_X(IStream_Copy),
    TT_X(IStream_ReadStr),
    TT_X(IStream_WriteStr),
    TT_X(SHCreateThreadWithHandle),
    { "#1", (void *)TT_TAKES(tt_shcore_ord_stub, 4) }, { "#100", (void *)TT_TAKES(tt_shcore_ord_stub, 7) }, { "#101", (void *)TT_TAKES(tt_shcore_ord_stub, 7) },
    { "#103", (void *)TT_TAKES(tt_shcore_ord_stub, 1) }, { "#104", (void *)TT_TAKES(tt_shcore_ord_stub, 5) }, { "#105", (void *)TT_TAKES(tt_shcore_ord_stub, 4) },
    { "#106", (void *)TT_TAKES(tt_shcore_ord_stub, 6) }, { "#107", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#108", (void *)TT_TAKES(tt_shcore_ord_stub, 2) },
    { "#109", (void *)TT_TAKES(tt_shcore_ord_stub, 4) }, { "#110", (void *)TT_TAKES(tt_shcore_ord_stub, 4) }, { "#111", (void *)TT_TAKES(tt_shcore_ord_stub, 3) },
    { "#115", (void *)TT_TAKES(tt_shcore_ord_stub, 4) }, { "#116", (void *)TT_TAKES(tt_shcore_ord_stub, 7) }, { "#117", (void *)TT_TAKES(tt_shcore_ord_stub, 9) },
    { "#120", (void *)TT_TAKES(tt_shcore_ord_stub, 6) }, { "#121", (void *)TT_TAKES(tt_shcore_ord_stub, 7) }, { "#127", (void *)TT_TAKES(tt_shcore_ord_stub, 6) },
    { "#133", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#141", (void *)TT_TAKES(tt_shcore_ord_stub, 1) }, { "#152", (void *)TT_TAKES(tt_shcore_ord_stub, 3) },
    { "#153", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#161", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#183", (void *)TT_TAKES(tt_shcore_ord_stub, 3) },
    { "#185", (void *)TT_TAKES(tt_shcore_ord_stub, 1) }, { "#189", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#190", (void *)TT_TAKES(tt_shcore_ord_stub, 1) },
    { "#191", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#192", (void *)TT_TAKES(tt_shcore_ord_stub, 1) }, { "#220", (void *)TT_TAKES(tt_shcore_ord_stub, 1) },
    { "#222", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#223", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#224", (void *)TT_TAKES(tt_shcore_ord_stub, 4) },
    { "#228", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#229", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#230", (void *)TT_TAKES(tt_shcore_ord_stub, 4) },
    { "#231", (void *)TT_TAKES(tt_shcore_ord_stub, 4) }, { "#232", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#233", (void *)TT_TAKES(tt_shcore_ord_stub, 4) },
    { "#240", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#241", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#242", (void *)TT_TAKES(tt_shcore_ord_stub, 3) },
    { "#244", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#245", (void *)TT_TAKES(tt_shcore_ord_stub, 4) }, { "#246", (void *)TT_TAKES(tt_shcore_ord_stub, 2) },
    { "#247", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#248", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#249", (void *)tt_shcore_ord_stub },
    { "#250", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#251", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#252", (void *)TT_TAKES(tt_shcore_ord_stub, 1) },
    { "#253", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#254", (void *)TT_TAKES(tt_shcore_ord_stub, 1) }, { "#255", (void *)TT_TAKES(tt_shcore_ord_stub, 1) },
    { "#260", (void *)TT_TAKES(tt_shcore_ord_stub, 4) }, { "#261", (void *)TT_TAKES(tt_shcore_ord_stub, 4) },
    { "#262", (void *)TT_TAKES(tt_shcore_ord_stub, 1) }, { "#263", (void *)TT_TAKES(tt_shcore_ord_stub, 1) },
    { "#264", (void *)TT_TAKES(tt_shcore_ord_stub, 2) }, { "#265", (void *)TT_TAKES(tt_shcore_ord_stub, 2) },
    { "#270", (void *)TT_TAKES(tt_shcore_ord_stub, 3) }, { "#280", (void *)TT_TAKES(tt_shcore_ord_stub, 4) }, { "#281", (void *)TT_TAKES(tt_shcore_ord_stub, 2) },
    { "#282", (void *)tt_shcore_ord_stub }, { "#283", (void *)tt_shcore_ord_stub }, { "#284", (void *)tt_shcore_ord_stub })
#if TT_64
TT_EXPORTS("shcore", shcore_ord64,
    { "#210", (void *)tt_shcore_ord_stub }, { "#211", (void *)tt_shcore_ord_stub },
    { "#212", (void *)tt_shcore_ord_stub }, { "#213", (void *)tt_shcore_ord_stub })
#endif
