/*
 * coremessaging.dll & twinapi.appcore.dll:
 *  - coremessaging.dll: CreateDispatcherQueueController (Windows.System.DispatcherQueueController
 *    & DispatcherQueue, DQTYPE_THREAD_DEDICATED with a real Win32 message-pump worker thread and
 *    DQTYPE_THREAD_CURRENT on the calling thread's Win32 message loop, plus IDispatcherQueueTimer
 *    and WinRT activation factories for Windows.System.DispatcherQueue / DispatcherQueueController).
 *  - twinapi.appcore.dll: RegisterAppStateChangeNotification / UnregisterAppStateChangeNotification
 *    and RegisterAppConstrainedChangeNotification / UnregisterAppConstrainedChangeNotification.
 */
#include "winrt.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/plain_lock.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/try_alloc.h"
#include "util/com_cold.h"
#include <cstdarg>
#include <new>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <deque>
#include <unordered_set>
#include <utility>
#include <vector>
#define TT_NOSP __attribute__((no_stack_protector))

extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);

/* COM/WinRT interfaces invoked on caller-supplied objects must have external linkage (CLAUDE.md) */
namespace tt_cm {

using tt::IInspectable;
using tt::IUnknown;

template <class D>
static inline bool cm_deque_can_push(const D &d, size_t add = 1u) noexcept
{
    using T = typename D::value_type;
    if (!add) return true;
    const size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
    const size_t per_chunk = sizeof(T) < 512u ? (512u / sizeof(T)) : 1u;
    const size_t new_chunks = (add - 1u) / per_chunk + 1u;
    size_t chunks = 0, map_slots = 0, chunk_total = 0, map_bytes = 0, need = 0;
    if (!tt::checked_add(d.size() / per_chunk, new_chunks + 1u, &chunks) ||
        !tt::checked_add(chunks, (size_t)8u, &map_slots) ||
        !tt::checked_mul(new_chunks, chunk_bytes, &chunk_total) ||
        !tt::checked_mul(map_slots, (size_t)(4u * sizeof(void *)), &map_bytes) ||
        !tt::checked_add(chunk_total, map_bytes, &need))
        return false;
    return tt::try_alloc_probe(need);
}

struct DispatcherQueueOptions_ {
    DWORD dwSize;
    int32_t threadType;     /* DQTYPE_THREAD_DEDICATED = 1, DQTYPE_THREAD_CURRENT = 2 */
    int32_t apartmentType;  /* DQTAT_COM_NONE = 0, DQTAT_COM_ASTA = 1, DQTAT_COM_STA = 2 */
};
static_assert(sizeof(DispatcherQueueOptions_) == 12, "DispatcherQueueOptions size");

struct TimeSpan_ {
    alignas(8) int64_t Duration;   /* 100-nanosecond units */
};
static_assert(sizeof(TimeSpan_) == 8, "TimeSpan size");

struct IDispatcherQueueHandler_ : IUnknown {
    virtual HRESULT WINAPI Invoke() = 0;
};

struct ITypedEventHandler_CM_ : IUnknown {
    virtual HRESULT WINAPI Invoke(IInspectable *sender, IInspectable *args) = 0;
};

struct IAsyncAction_CM;
struct IAsyncActionCompletedHandler_CM : IUnknown {
    virtual HRESULT WINAPI Invoke(IAsyncAction_CM *asyncInfo, int32_t asyncStatus) = 0;
};

struct IAsyncInfo_CM : IInspectable {
    virtual HRESULT WINAPI get_Id(UINT32 *id) = 0;
    virtual HRESULT WINAPI get_Status(int32_t *status) = 0;
    virtual HRESULT WINAPI get_ErrorCode(HRESULT *errorCode) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct IAsyncAction_CM : IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncActionCompletedHandler_CM *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncActionCompletedHandler_CM **handler) = 0;
    virtual HRESULT WINAPI GetResults() = 0;
};

struct IDispatcherQueueTimer_CM : IInspectable {
    virtual HRESULT WINAPI get_Interval(TimeSpan_ *value) = 0;
    virtual HRESULT WINAPI put_Interval(TimeSpan_ value) = 0;
    virtual HRESULT WINAPI get_IsRunning(BYTE *value) = 0;
    virtual HRESULT WINAPI get_IsRepeating(BYTE *value) = 0;
    virtual HRESULT WINAPI put_IsRepeating(BYTE value) = 0;
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI add_Tick(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Tick(EventRegistrationToken token) = 0;
};

struct IDispatcherQueue_CM : IInspectable {
    virtual HRESULT WINAPI CreateTimer(IDispatcherQueueTimer_CM **result) = 0;
    virtual HRESULT WINAPI TryEnqueue(IDispatcherQueueHandler_ *callback, BYTE *result) = 0;
    virtual HRESULT WINAPI TryEnqueueWithPriority(int32_t priority, IDispatcherQueueHandler_ *callback, BYTE *result) = 0;
    virtual HRESULT WINAPI add_ShutdownStarting(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_ShutdownStarting(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI add_ShutdownCompleted(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_ShutdownCompleted(EventRegistrationToken token) = 0;
};

struct IDispatcherQueue2_CM : IInspectable {
    virtual HRESULT WINAPI get_HasThreadAccess(BYTE *value) = 0;
};

struct IDispatcherQueueController_CM : IInspectable {
    virtual HRESULT WINAPI get_DispatcherQueue(IDispatcherQueue_CM **value) = 0;
    virtual HRESULT WINAPI ShutdownQueueAsync(IAsyncAction_CM **operation) = 0;
};

struct IDispatcherQueueStatics_CM : IInspectable {
    virtual HRESULT WINAPI GetForCurrentThread(IDispatcherQueue_CM **result) = 0;
};

struct IDispatcherQueueControllerStatics_CM : IInspectable {
    virtual HRESULT WINAPI CreateOnDedicatedThread(IDispatcherQueueController_CM **result) = 0;
};

struct IDispatcherQueueShutdownStartingEventArgs_CM : IInspectable {
    virtual HRESULT WINAPI GetDeferral(IInspectable **result) = 0;
};

struct IDeferral_CM : IInspectable {
    virtual HRESULT WINAPI Complete() = 0;
};

struct IClosable_CM : IInspectable {
    virtual HRESULT WINAPI Close() = 0;
};

}   /* namespace tt_cm */

using namespace tt_cm;

namespace {

TT_GUID(IID_IAsyncInfo_CM, 0x00000036, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAsyncAction_CM, 0x5A648006, 0x843A, 0x4DA9, 0x86, 0x5B, 0x9D, 0x26, 0xE5, 0xDF, 0xAD, 0x7B);
TT_GUID(IID_IDispatcherQueue_CM, 0x603E88E4, 0xA338, 0x4FFE, 0xA4, 0x57, 0xA5, 0xCF, 0xB9, 0xCE, 0xB8, 0x99);
TT_GUID(IID_IDispatcherQueue2_CM, 0xC822C647, 0x30EF, 0x506E, 0xBD, 0x1E, 0xA6, 0x47, 0xAE, 0x66, 0x75, 0xFF);
TT_GUID(IID_IDispatcherQueueController_CM, 0x22F34E66, 0x50DB, 0x4E36, 0xA9, 0x8D, 0x61, 0xC0, 0x1B, 0x38, 0x4D, 0x20);
TT_GUID(IID_IDispatcherQueueTimer_CM, 0x5FEABB1D, 0xA31C, 0x4727, 0xB1, 0xAC, 0x37, 0x45, 0x46, 0x49, 0xD5, 0x6A);
TT_GUID(IID_IDispatcherQueueStatics_CM, 0xA96D83D7, 0x9371, 0x4517, 0x92, 0x45, 0xD0, 0x82, 0x4A, 0xC1, 0x2C, 0x74);
TT_GUID(IID_IDispatcherQueueControllerStatics_CM, 0x0A6C98E0, 0x5198, 0x49A2, 0xA3, 0x13, 0x3F, 0x70, 0xD1, 0xF1, 0x3C, 0x27);
TT_GUID(IID_IDispatcherQueueShutdownStartingEventArgs_CM, 0xC4724C4C, 0xFF97, 0x40C0, 0xA2, 0x26, 0xCC, 0x0A, 0xAA, 0x54, 0x5E, 0x89);
TT_GUID(IID_IDeferral_CM, 0xD6269732, 0x3B7F, 0x46A7, 0xB4, 0x0B, 0x4F, 0xDC, 0xA2, 0xA2, 0xC6, 0x93);
TT_GUID(IID_IClosable_CM, 0x30D5A829, 0x7FA4, 0x4026, 0x83, 0xBB, 0xD7, 0x5B, 0xAE, 0x4E, 0xA9, 0x9E);

constexpr int32_t DQTYPE_DEDICATED_ = 1;
constexpr int32_t DQTYPE_CURRENT_ = 2;
constexpr int32_t DQTAT_NONE_ = 0;
constexpr int32_t DQTAT_ASTA_ = 1;
constexpr int32_t DQTAT_STA_ = 2;

constexpr int32_t DQPRIO_LOW_ = -10;
constexpr int32_t DQPRIO_NORMAL_ = 0;
constexpr int32_t DQPRIO_HIGH_ = 10;

constexpr int32_t ASYNC_STARTED_ = 0;
constexpr int32_t ASYNC_COMPLETED_ = 1;

constexpr HRESULT E_ILLEGAL_METHOD_CALL_ = (HRESULT)0x8000000E;
constexpr HRESULT E_ILLEGAL_DELEGATE_ASSIGNMENT_ = (HRESULT)0x80000018;
constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_CM_ = (HRESULT)0x80040111;
constexpr HRESULT RPC_E_WRONG_THREAD_CM_ = (HRESULT)0x8001010E;

constexpr UINT WM_DQ_WAKE_ = 0x0400 + 0x51;       /* WM_USER + 0x51 */
constexpr UINT WM_DQ_SHUTDOWN_ = 0x0400 + 0x52;   /* WM_USER + 0x52 */
constexpr UINT WM_DQ_TIMER_CTL_ = 0x0400 + 0x53;  /* WM_USER + 0x53 */
constexpr UINT WM_DQ_DESTROY_ = 0x0400 + 0x54;    /* WM_USER + 0x54 */
constexpr UINT WM_TIMER_ = 0x0113;
constexpr UINT WM_NCDESTROY_ = 0x0082;

#define CM_API(dll, name, ...) ({ static void *tt_cb_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

DWORD cm_current_tid()
{
    typedef DWORD (WINAPI *fn_t)(void);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "kernel32", "GetCurrentThreadId");
    return fn ? fn() : 0;
}

BOOL cm_post_message(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    typedef BOOL (WINAPI *fn_t)(HWND, UINT, WPARAM, LPARAM);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "user32", "PostMessageW");
    return fn && h ? fn(h, msg, wp, lp) : FALSE;
}

void cm_post_quit(int code)
{
    typedef void (WINAPI *fn_t)(int);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "user32", "PostQuitMessage");
    if (fn) fn(code);
}

BOOL cm_destroy_window(HWND h)
{
    typedef BOOL (WINAPI *fn_t)(HWND);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "user32", "DestroyWindow");
    return fn && h ? fn(h) : FALSE;
}

UINT_PTR cm_set_timer(HWND h, UINT_PTR id, UINT ms)
{
    typedef UINT_PTR (WINAPI *fn_t)(HWND, UINT_PTR, UINT, void *);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "user32", "SetTimer");
    return fn && h ? fn(h, id, ms, nullptr) : 0;
}

BOOL cm_kill_timer(HWND h, UINT_PTR id)
{
    typedef BOOL (WINAPI *fn_t)(HWND, UINT_PTR);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "user32", "KillTimer");
    return fn && h ? fn(h, id) : FALSE;
}

/* ---- ShutdownStartingEventArgs & Deferral */

class DispatcherQueueImpl;

class ShutdownDeferralObj final : public IDeferral_CM {
    LONG refs_ = 1;
    DispatcherQueueImpl *queue_ = nullptr;
    LONG completed_ = 0;
    struct ClosableTearOff final : IClosable_CM {
        ShutdownDeferralObj *outer;
        explicit ClosableTearOff(ShutdownDeferralObj *o) : outer(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return outer->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *c, GUID **i) override { return outer->GetIids(c, i); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return outer->GetRuntimeClassName(n); }
        HRESULT WINAPI GetTrustLevel(int *l) override { return outer->GetTrustLevel(l); }
        HRESULT WINAPI Close() override { return outer->Complete(); }
    } closable_{ this };
    ~ShutdownDeferralObj();
    void complete_once();
public:
    explicit ShutdownDeferralObj(DispatcherQueueImpl *q);
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IDeferral_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDeferral_CM *>(this), static_cast<IDeferral_CM *>(this));
        }
        if (g == IID_IClosable_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IClosable_CM *>(&closable_), static_cast<IDeferral_CM *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IDeferral_CM, &IID_IClosable_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.Foundation.Deferral", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }
    HRESULT WINAPI Complete() override
    {
        complete_once();
        return S_OK;
    }
};

class ShutdownStartingArgs final : public tt::Com<ShutdownStartingArgs, IDispatcherQueueShutdownStartingEventArgs_CM> {
    DispatcherQueueImpl *queue_ = nullptr;
public:
    explicit ShutdownStartingArgs(DispatcherQueueImpl *q);
    ~ShutdownStartingArgs();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IDispatcherQueueShutdownStartingEventArgs_CM });
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IDispatcherQueueShutdownStartingEventArgs_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.System.DispatcherQueueShutdownStartingEventArgs", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }
    HRESULT WINAPI GetDeferral(IInspectable **result) override;
};

/* ---- ShutdownQueueAsync IAsyncAction + IAsyncInfo */

class ShutdownAsyncAction;
struct AsyncInfoTearOff final : IAsyncInfo_CM {
    ShutdownAsyncAction *owner;
    explicit AsyncInfoTearOff(ShutdownAsyncAction *o) : owner(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override;
    HRESULT WINAPI GetTrustLevel(int *level) override;
    HRESULT WINAPI get_Id(UINT32 *id) override;
    HRESULT WINAPI get_Status(int32_t *status) override;
    HRESULT WINAPI get_ErrorCode(HRESULT *errorCode) override;
    HRESULT WINAPI Cancel() override;
    HRESULT WINAPI Close() override;
};

static uint32_t g_next_async_id = 1;

/* Internal refcounted wrapper around a caller-supplied WinRT event handler so we never invoke
 * guest AddRef/Release/Invoke while holding any internal mutex. */
struct HandlerNode {
    alignas(8) int64_t token = 0;
    ITypedEventHandler_CM_ *handler = nullptr;
    LONG refs = 1;
    int32_t apt = 0;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
            auto *h = handler;
            int32_t a = apt;
            delete this;
            tt_winrt_release_on_apt(a, h);
        });
    }
    struct VecNode {
        std::vector<HandlerNode *> v;
        VecNode *next = nullptr;
        static constexpr size_t kPoolCap = 16;
        static inline pthread_mutex_t pool_mu = PTHREAD_MUTEX_INITIALIZER;
        static inline VecNode *pool_head = nullptr;
        static inline size_t pool_cnt = 0;
        static VecNode *acquire()
        {
            VecNode *node = nullptr;
            {
                tt::ScopedLock lk(pool_mu);
                if (pool_head) {
                    node = pool_head;
                    pool_head = node->next;
                    node->next = nullptr;
                    pool_cnt--;
                }
            }
            return node ? node : new (std::nothrow) VecNode();
        }
        static void recycle(VecNode *node)
        {
            if (!node) return;
            node->v.clear();
            if (node->v.capacity() <= 64) {
                tt::ScopedLock lk(pool_mu);
                if (pool_cnt < kPoolCap) {
                    node->next = pool_head;
                    pool_head = node;
                    pool_cnt++;
                    return;
                }
            }
            delete node;
        }
        static void drop(void *p)
        {
            auto *node = static_cast<VecNode *>(p);
            if (!node) return;
            if (!tt_unwind_ending && !node->v.empty()) {
                tt::UnwindUndo retry(node, drop, false, true);
                while (!node->v.empty()) {
                    HandlerNode *n = node->v.back();
                    node->v.pop_back();
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (n) n->release();
                }
                retry.end();
            }
            if (tt_unwind_ending) return;
            recycle(node);
        }
    };

    static void addref_cb(void *p) { static_cast<HandlerNode *>(p)->addref(); }
    static void release_cb(void *p) { static_cast<HandlerNode *>(p)->release(); }
};

struct AsyncHandlerNode {
    LONG refs = 1;
    IAsyncActionCompletedHandler_CM *handler = nullptr;
    int32_t apt = 0;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
            auto *h = handler;
            int32_t a = apt;
            delete this;
            tt_winrt_release_on_apt(a, h);
        });
    }
    static void addref_cb(void *p) { static_cast<AsyncHandlerNode *>(p)->addref(); }
    static void release_cb(void *p) { static_cast<AsyncHandlerNode *>(p)->release(); }
};

class ShutdownAsyncAction final : public IAsyncAction_CM {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    UINT32 id_;
    int32_t status_ = ASYNC_STARTED_;
    AsyncHandlerNode *handler_node_ = nullptr;
    bool handler_assigned_ = false;
    bool handler_invoked_ = false;
    bool closed_ = false;
    AsyncInfoTearOff info_iface_{ this };

    ~ShutdownAsyncAction()
    {
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *a = static_cast<ShutdownAsyncAction *>(p);
        if (!a) return;
        AsyncHandlerNode *hn = a->handler_node_;
        a->handler_node_ = nullptr;
        delete a;
        if (hn && !tt_unwind_ending) hn->release();
    }

public:
    explicit ShutdownAsyncAction(bool already_completed = false)
        : id_(__atomic_fetch_add(&g_next_async_id, 1, __ATOMIC_RELAXED)),
          status_(already_completed ? ASYNC_COMPLETED_ : ASYNC_STARTED_) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IAsyncAction_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IAsyncAction_CM *>(this), static_cast<IAsyncAction_CM *>(this));
        }
        if (g == IID_IAsyncInfo_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IAsyncInfo_CM *>(&info_iface_), static_cast<IAsyncAction_CM *>(this));
        }
        return E_NOINTERFACE;
    }
    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IAsyncAction_CM, &IID_IAsyncInfo_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.Foundation.IAsyncAction", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }

    HRESULT WINAPI put_Completed(IAsyncActionCompletedHandler_CM *handler) override
    {
        if (handler && !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        AsyncHandlerNode *node = nullptr;
        if (handler) {
            { tt::AppCall app; handler->AddRef(); }
            node = new (std::nothrow) AsyncHandlerNode{ 1, handler, 0 };
            if (!node) { tt::com_release_safe(handler); return E_OUTOFMEMORY; }
            refs.hold(node, AsyncHandlerNode::release_cb);
            node->apt = tt_winrt_delegate_apt(handler);
        }
        AsyncHandlerNode *to_invoke = nullptr;
        tt::ScopedLock lk2(lock_);
        if (closed_) {
            lk2.unlock();
            return E_ILLEGAL_METHOD_CALL_;
        }
        if (handler_assigned_) {
            lk2.unlock();
            return E_ILLEGAL_DELEGATE_ASSIGNMENT_;
        }
        handler_assigned_ = true;
        handler_node_ = node;
        if (status_ == ASYNC_COMPLETED_ && !handler_invoked_) {
            handler_invoked_ = true;
            if (node) {
                node->addref();
                to_invoke = node;
            }
        }
        lk2.unlock();
        if (node) refs.give(node);
        if (to_invoke) {
            refs.hold(to_invoke, AsyncHandlerNode::release_cb);
            tt_winrt_invoke_async(to_invoke->apt, to_invoke->handler,
                                  to_invoke, AsyncHandlerNode::addref_cb, AsyncHandlerNode::release_cb,
                                  this, ASYNC_COMPLETED_);
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncActionCompletedHandler_CM **handler) override
    {
        if (!handler || !tt_mem_writable(handler, sizeof(*handler))) return E_POINTER;
        *handler = nullptr;
        AsyncHandlerNode *node = nullptr;
        tt::ScopedLock lk2(lock_);
        if (closed_) {
            lk2.unlock();
            return E_ILLEGAL_METHOD_CALL_;
        }
        node = handler_node_;
        if (node) node->addref();
        lk2.unlock();
        if (node) {
            tt::CallRefs refs;
            refs.hold(node, [](void *p) { static_cast<AsyncHandlerNode *>(p)->release(); });
            IAsyncActionCompletedHandler_CM *h = node->handler;
            if (h) {
                { tt::AppCall app; h->AddRef(); }
                if (!tt_poke(handler, h)) { tt::com_release_safe(h); return E_POINTER; }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetResults() override
    {
        tt::ScopedLock lk2(lock_);
        int32_t st = status_;
        bool cl = closed_;
        lk2.unlock();
        if (cl) return E_ILLEGAL_METHOD_CALL_;
        return st == ASYNC_COMPLETED_ ? S_OK : E_ILLEGAL_METHOD_CALL_;
    }

    HRESULT info_get_id(UINT32 *id)
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        tt::ScopedLock lk2(lock_);
        bool cl = closed_;
        lk2.unlock();
        if (cl) return E_ILLEGAL_METHOD_CALL_;
        *id = id_;
        return S_OK;
    }
    HRESULT info_get_status(int32_t *st)
    {
        if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
        tt::ScopedLock lk2(lock_);
        bool cl = closed_;
        int32_t cur = status_;
        lk2.unlock();
        if (cl) { *st = 4; return E_ILLEGAL_METHOD_CALL_; }
        *st = cur;
        return S_OK;
    }
    HRESULT info_get_error(HRESULT *err)
    {
        if (!err || !tt_mem_writable(err, sizeof(*err))) return E_POINTER;
        tt::ScopedLock lk2(lock_);
        bool cl = closed_;
        lk2.unlock();
        if (cl) return E_ILLEGAL_METHOD_CALL_;
        *err = S_OK;
        return S_OK;
    }
    HRESULT info_cancel()
    {
        tt::ScopedLock lk2(lock_);
        bool cl = closed_;
        lk2.unlock();
        return cl ? E_ILLEGAL_METHOD_CALL_ : S_OK;
    }

    void close()
    {
        AsyncHandlerNode *drop = nullptr;
        tt::ScopedLock lk2(lock_);
        closed_ = true;
        status_ = 4;
        drop = handler_node_;
        handler_node_ = nullptr;
        lk2.unlock();
        if (drop) drop->release();
    }

    void mark_completed_status_only()
    {
        tt::ScopedLock lk2(lock_);
        if (!closed_) status_ = ASYNC_COMPLETED_;
        lk2.unlock();
    }

    void mark_completed_status_only_plain()
    {
        tt::PlainLock lk2(lock_);
        if (!closed_) status_ = ASYNC_COMPLETED_;
    }

    void mark_completed()
    {
        AsyncHandlerNode *to_invoke = nullptr;
        tt::ScopedLock lk2(lock_);
        if (closed_) {
            lk2.unlock();
            return;
        }
        status_ = ASYNC_COMPLETED_;
        if (handler_node_ && !handler_invoked_) {
            handler_invoked_ = true;
            handler_node_->addref();
            to_invoke = handler_node_;
        }
        lk2.unlock();
        if (to_invoke) {
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            refs.hold(to_invoke, AsyncHandlerNode::release_cb);
            tt_winrt_invoke_async(to_invoke->apt, to_invoke->handler,
                                  to_invoke, AsyncHandlerNode::addref_cb, AsyncHandlerNode::release_cb,
                                  this, ASYNC_COMPLETED_);
        }
    }
};

HRESULT WINAPI AsyncInfoTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI AsyncInfoTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI TT_NOSP AsyncInfoTearOff::Release() { return owner->Release(); }
HRESULT WINAPI AsyncInfoTearOff::GetIids(ULONG *count, GUID **iids) { return owner->GetIids(count, iids); }
HRESULT WINAPI AsyncInfoTearOff::GetRuntimeClassName(HSTRING *name) { return owner->GetRuntimeClassName(name); }
HRESULT WINAPI AsyncInfoTearOff::GetTrustLevel(int *level) { return owner->GetTrustLevel(level); }
HRESULT WINAPI AsyncInfoTearOff::get_Id(UINT32 *id) { return owner->info_get_id(id); }
HRESULT WINAPI AsyncInfoTearOff::get_Status(int32_t *status) { return owner->info_get_status(status); }
HRESULT WINAPI AsyncInfoTearOff::get_ErrorCode(HRESULT *errorCode) { return owner->info_get_error(errorCode); }
HRESULT WINAPI AsyncInfoTearOff::Cancel() { return owner->info_cancel(); }
HRESULT WINAPI AsyncInfoTearOff::Close() { owner->close(); return S_OK; }

/* ---- Forward declarations & global HWND/TID tables */

class DispatcherQueueImpl;
class DispatcherQueueTimerImpl;

pthread_mutex_t g_dq_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<std::pair<HWND, DispatcherQueueImpl *>> g_hwnd_queues;
std::vector<std::pair<DWORD, DispatcherQueueImpl *>> g_tid_queues;

/* ---- DispatcherQueue2 tear-off */

struct DispatcherQueue2TearOff final : IDispatcherQueue2_CM {
    DispatcherQueueImpl *owner;
    explicit DispatcherQueue2TearOff(DispatcherQueueImpl *o) : owner(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override;
    HRESULT WINAPI GetTrustLevel(int *level) override;
    HRESULT WINAPI get_HasThreadAccess(BYTE *value) override;
};

/* ---- DispatcherQueueTimer */

class DispatcherQueueTimerImpl final : public IDispatcherQueueTimer_CM {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DispatcherQueueImpl *queue_;
    UINT_PTR timer_id_;
    int64_t interval_100ns_ = 0;
    bool repeating_ = true;
    bool running_ = false;
    int64_t next_tok_ = 1;
    std::vector<HandlerNode *> ticks_;

    bool unregistered_ = false;
    bool timer_stopped_ = false;
    static void destroy(void *p);
    ~DispatcherQueueTimerImpl();

public:
    DispatcherQueueTimerImpl(DispatcherQueueImpl *q, UINT_PTR tid);

    UINT_PTR timer_id() const { return timer_id_; }
    UINT interval_ms()
    {
        tt::ScopedLock lk2(lock_);
        int64_t d = interval_100ns_;
        lk2.unlock();
        if (d <= 0) return 1;
        uint64_t ud = (uint64_t)d;
        uint64_t ms = (ud / 10000ull) + ((ud % 10000ull) ? 1ull : 0ull);
        if (ms < 1) ms = 1;
        if (ms > 0x7FFFFFFFull) ms = 0x7FFFFFFFull;
        return (UINT)ms;
    }

    void fire_on_dispatcher_thread();
    void stop_on_shutdown();

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IDispatcherQueueTimer_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDispatcherQueueTimer_CM *>(this), static_cast<IDispatcherQueueTimer_CM *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IDispatcherQueueTimer_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.System.DispatcherQueueTimer", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }

    HRESULT WINAPI get_Interval(TimeSpan_ *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        tt::ScopedLock lk2(lock_);
        int64_t dur = interval_100ns_;
        lk2.unlock();
        memcpy(&value->Duration, &dur, sizeof(dur));
        return S_OK;
    }
    HRESULT WINAPI put_Interval(TimeSpan_ value) override
    {
        if (value.Duration < 0) return E_INVALIDARG;
        bool was_running = false;
        tt::ScopedLock lk2(lock_);
        interval_100ns_ = value.Duration;
        was_running = running_;
        lk2.unlock();
        if (was_running) Start();
        return S_OK;
    }
    HRESULT WINAPI get_IsRunning(BYTE *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        tt::ScopedLock lk2(lock_);
        BYTE r = running_ ? 1 : 0;
        lk2.unlock();
        *value = r;
        return S_OK;
    }
    HRESULT WINAPI get_IsRepeating(BYTE *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        tt::ScopedLock lk2(lock_);
        BYTE rep = repeating_ ? 1 : 0;
        lk2.unlock();
        *value = rep;
        return S_OK;
    }
    HRESULT WINAPI put_IsRepeating(BYTE value) override
    {
        tt::ScopedLock lk2(lock_);
        repeating_ = (value != 0);
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Start() override;
    HRESULT WINAPI Stop() override;
    HRESULT WINAPI add_Tick(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) override
    {
        if (!token || !tt_mem_writable(token, sizeof(*token))) return E_POINTER;
        EventRegistrationToken zero = { 0 };
        tt_poke_copy(token, &zero, sizeof(zero));
        if (!handler || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        tt::SelfPin<DispatcherQueueTimerImpl> pin(this);
        { tt::AppCall app; handler->AddRef(); }
        HandlerNode *node = new (std::nothrow) HandlerNode{ 0, handler, 1, 0 };
        if (!node) { tt::com_release_safe(handler); return E_OUTOFMEMORY; }
        tt::UnwindUndo node_u(node, HandlerNode::release_cb);
        node->apt = tt_winrt_delegate_apt(handler);
        tt::ScopedLock lk2(lock_);
        if (!tt::try_vec_grow(ticks_, ticks_.size() + 1)) {
            lk2.unlock();
            node_u.end();
            node->release();
            return E_OUTOFMEMORY;
        }
        int64_t tok = next_tok_++;
        node->token = tok;
        ticks_.push_back(node);
        lk2.unlock();
        node_u.end();
        EventRegistrationToken out_tok = { tok };
        if (!tt_poke_copy(token, &out_tok, sizeof(out_tok))) {
            remove_Tick(out_tok);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI remove_Tick(EventRegistrationToken token) override
    {
        HandlerNode *removed = nullptr;
        tt::ScopedLock lk2(lock_);
        for (auto it = ticks_.begin(); it != ticks_.end(); ++it) {
            if ((*it)->token == token.value) {
                removed = *it;
                ticks_.erase(it);
                break;
            }
        }
        lk2.unlock();
        if (removed) removed->release();
        return S_OK;
    }
};

/* ---- DispatcherQueue */

class DispatcherQueueImpl final : public IDispatcherQueue_CM {
    enum class QState { Running, ShutdownRequested, ShutdownStarting, ShuttingDown, ShutDown };
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD owner_tid_ = 0;
    uint64_t owner_fid_ = 0;
    HWND msg_hwnd_ = nullptr;
    bool dedicated_ = false;
    QState state_ = QState::Running;
    int draining_ = 0;
    bool shutdown_msg_ref_ = false;
    uint32_t pending_deferrals_ = 0;
    bool awaiting_deferrals_ = false;
    bool starting_dispatching_ = false;
    bool defer_finish_msg_ref_ = false;
    std::deque<IDispatcherQueueHandler_ *> q_high_;
    std::deque<IDispatcherQueueHandler_ *> q_normal_;
    std::deque<IDispatcherQueueHandler_ *> q_low_;
    int64_t next_tok_ = 1;
    UINT_PTR next_timer_id_ = 1;
    std::vector<HandlerNode *> on_starting_;
    std::vector<HandlerNode *> on_completed_;
    std::vector<DispatcherQueueTimerImpl *> timers_;
    std::vector<ShutdownAsyncAction *> shutdown_actions_;
    bool tables_unreg_ = false;
    bool retired_shutdown_ = false;
    HWND retired_hwnd_ = nullptr;
    DispatcherQueueImpl *next_retired_shutdown_ = nullptr;
    DispatcherQueue2TearOff q2_iface_{ this };

    void stop_all_timers_unlocked(HWND hw)
    {
        struct TimerBatch {
            DispatcherQueueTimerImpl *items[32];
            size_t pos = 0, n = 0;
            static void unwind(void *p)
            {
                auto *b = static_cast<TimerBatch *>(p);
                if (!b || tt_unwind_ending) return;
                tt::UnwindUndo rearm(b, unwind);
                while (b->pos < b->n) {
                    DispatcherQueueTimerImpl *t = b->items[b->pos++];
                    if (t) { t->stop_on_shutdown(); t->Release(); }
                }
                rearm.end();
            }
        };
        for (;;) {
            TimerBatch b;
            {
                tt::ScopedLock lk2(lock_);
                while (!timers_.empty() && b.n < std::size(b.items)) {
                    DispatcherQueueTimerImpl *t = timers_.back();
                    timers_.pop_back();
                    if (t && t->try_addref()) b.items[b.n++] = t;
                }
            }
            if (!b.n) break;
            tt::UnwindUndo bu(&b, TimerBatch::unwind);
            while (b.pos < b.n) {
                DispatcherQueueTimerImpl *t = b.items[b.pos++];
                if (!t) continue;
                if (hw) cm_kill_timer(hw, t->timer_id());
                t->stop_on_shutdown();
                t->Release();
            }
            bu.end();
        }
    }

    struct FinishState {
        DispatcherQueueImpl *q;
        std::vector<HandlerNode *> completed;
        std::vector<ShutdownAsyncAction *> actions;
        HWND hwnd_to_destroy = nullptr;
        DWORD tid_to_remove = 0;
        bool is_dedicated = false;
        bool tables_cleaned = false;
        bool quit_posted = false;
        bool retire_ref = false;
        FinishState *next_retired = nullptr;
        void cleanup_timers_and_hwnd()
        {
            q->stop_all_timers_unlocked(hwnd_to_destroy);
            if (!tables_cleaned) {
                tables_cleaned = true;
                tt::ScopedLock lk2(g_dq_table_lock);
                for (auto it = g_hwnd_queues.begin(); it != g_hwnd_queues.end();) {
                    if (it->second == q) it = g_hwnd_queues.erase(it);
                    else ++it;
                }
                for (auto it = g_tid_queues.begin(); it != g_tid_queues.end();) {
                    if (it->second == q && it->first == tid_to_remove) it = g_tid_queues.erase(it);
                    else ++it;
                }
            }
            if (HWND hw = hwnd_to_destroy) {
                hwnd_to_destroy = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (tid_to_remove && cm_current_tid() == tid_to_remove) cm_destroy_window(hw);
                else cm_post_message(hw, WM_DQ_DESTROY_, 0, 0);
            }
        }
        void finalize_state_and_post()
        {
            std::vector<ShutdownAsyncAction *> extra;
            tt::ScopedLock lk2(q->lock_);
            q->state_ = QState::ShutDown;
            extra.swap(q->shutdown_actions_);
            lk2.unlock();
            for (auto *a : extra) actions.push_back(a);
            if (is_dedicated && !quit_posted) {
                quit_posted = true;
                if (!tid_to_remove || cm_current_tid() == tid_to_remove) cm_post_quit(0);
                else CM_API("user32", "PostThreadMessageW", BOOL (WINAPI *)(DWORD, UINT, WPARAM, LPARAM))(tid_to_remove, 0x0012u /* WM_QUIT */, 0, 0);
            }
            q->consume_shutdown_msg_ref();
            q->consume_defer_finish_msg_ref();
        }
        void run_pending_actions(bool invoke_handlers)
        {
            while (!actions.empty()) {
                ShutdownAsyncAction *a = actions.back();
                actions.pop_back();
                if (!a) continue;
                tt::CallRefs arefs;
                arefs.hold(a);
                if (invoke_handlers) a->mark_completed();
                else a->mark_completed_status_only();
            }
        }
        static void drop(void *p)
        {
            auto *s = static_cast<FinishState *>(p);
            if (!s) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo retry(s, drop, false, true);
                s->cleanup_timers_and_hwnd();
                while (!s->completed.empty()) {
                    HandlerNode *n = s->completed.back();
                    s->completed.pop_back();
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (n) n->release();
                }
                s->finalize_state_and_post();
                s->run_pending_actions(s->retire_ref);
                retry.end();
            }
            DispatcherQueueImpl *drop_q = s->retire_ref ? s->q : nullptr;
            delete s;
            if (drop_q) drop_q->Release();
        }
    };

    static inline FinishState *g_retired_finish_states = nullptr;
    static inline DispatcherQueueImpl *g_retired_dq_shutdowns = nullptr;
    static void dq_retire_finish_state(FinishState *s);
    static void dq_retire_shutdown_begin(DispatcherQueueImpl *q);
public:
    static void drain_retired();
private:
    void drain_retired_shutdown_begin()
    {
        std::vector<ShutdownAsyncAction *> actions;
        HWND hw = nullptr;
        DWORD tid = 0;
        bool is_dedicated = false;
        {
            tt::ScopedLock lk2(lock_);
            state_ = QState::ShutDown;
            hw = retired_hwnd_;
            retired_hwnd_ = nullptr;
            if (!hw && msg_hwnd_) { hw = msg_hwnd_; msg_hwnd_ = nullptr; }
            tid = owner_tid_;
            is_dedicated = dedicated_;
            actions.swap(shutdown_actions_);
        }
        stop_all_timers_unlocked(hw);
        {
            tt::ScopedLock lk2(g_dq_table_lock);
            for (auto it = g_hwnd_queues.begin(); it != g_hwnd_queues.end();) {
                if (it->second == this) it = g_hwnd_queues.erase(it);
                else ++it;
            }
            for (auto it = g_tid_queues.begin(); it != g_tid_queues.end();) {
                if (it->second == this && (!tid || it->first == tid)) it = g_tid_queues.erase(it);
                else ++it;
            }
        }
        if (hw) {
            if (tid && cm_current_tid() == tid) cm_destroy_window(hw);
            else cm_post_message(hw, WM_DQ_DESTROY_, 0, 0);
        }
        if (is_dedicated) {
            if (!tid || cm_current_tid() == tid) cm_post_quit(0);
            else CM_API("user32", "PostThreadMessageW", BOOL (WINAPI *)(DWORD, UINT, WPARAM, LPARAM))(tid, 0x0012u /* WM_QUIT */, 0, 0);
        }
        consume_shutdown_msg_ref();
        consume_defer_finish_msg_ref();
        while (!actions.empty()) {
            ShutdownAsyncAction *a = actions.back();
            actions.pop_back();
            if (!a) continue;
            tt::CallRefs arefs;
            arefs.hold(a);
            a->mark_completed();
        }
    }

    ~DispatcherQueueImpl()
    {
        pthread_mutex_destroy(&lock_);
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *q = static_cast<DispatcherQueueImpl *>(p);
        if (!q) return;
        if (!q->tables_unreg_) {
            q->tables_unreg_ = true;
            tt::ScopedLock lk2(g_dq_table_lock);
            for (auto it = g_hwnd_queues.begin(); it != g_hwnd_queues.end();) {
                if (it->second == q) it = g_hwnd_queues.erase(it);
                else ++it;
            }
            for (auto it = g_tid_queues.begin(); it != g_tid_queues.end();) {
                if (it->second == q) it = g_tid_queues.erase(it);
                else ++it;
            }
        }
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(q, destroy, false, true);
            if (HWND hw = q->msg_hwnd_) {
                q->msg_hwnd_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (q->owner_tid_ && cm_current_tid() == q->owner_tid_) cm_destroy_window(hw);
                else cm_post_message(hw, WM_DQ_DESTROY_, 0, 0);
            }
            while (!q->q_high_.empty()) {
                auto *h = q->q_high_.back();
                q->q_high_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(h);
            }
            while (!q->q_normal_.empty()) {
                auto *h = q->q_normal_.back();
                q->q_normal_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(h);
            }
            while (!q->q_low_.empty()) {
                auto *h = q->q_low_.back();
                q->q_low_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(h);
            }
            while (!q->on_starting_.empty()) {
                auto *n = q->on_starting_.back();
                q->on_starting_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            while (!q->on_completed_.empty()) {
                auto *n = q->on_completed_.back();
                q->on_completed_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            while (!q->shutdown_actions_.empty()) {
                auto *a = q->shutdown_actions_.back();
                q->shutdown_actions_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (a) a->Release();
            }
            retry.end();
        }
        delete q;
    }

    IDispatcherQueueHandler_ *pop_next_locked()
    {
        if (!q_high_.empty()) { auto *h = q_high_.front(); q_high_.pop_front(); return h; }
        if (!q_normal_.empty()) { auto *h = q_normal_.front(); q_normal_.pop_front(); return h; }
        if (!q_low_.empty()) { auto *h = q_low_.front(); q_low_.pop_front(); return h; }
        return nullptr;
    }

public:
    explicit DispatcherQueueImpl(bool dedicated) : dedicated_(dedicated) {}

    bool attach_thread(DWORD tid, HWND hwnd)
    {
        {
            tt::ScopedLock lk2(lock_);
            owner_tid_ = tid;
            __atomic_store_n(&owner_fid_, tt_fiber_id(), __ATOMIC_RELEASE);
            msg_hwnd_ = hwnd;
        }
        {
            tt::ScopedLock lk3(g_dq_table_lock);
            if (!tt::try_vec_grow(g_hwnd_queues, g_hwnd_queues.size() + 1u) ||
                !tt::try_vec_grow(g_tid_queues, g_tid_queues.size() + 1u)) {
                lk3.unlock();
                tt::ScopedLock lk2(lock_);
                owner_tid_ = 0;
                __atomic_store_n(&owner_fid_, 0, __ATOMIC_RELEASE);
                msg_hwnd_ = nullptr;
                return false;
            }
            g_hwnd_queues.push_back({ hwnd, this });
            g_tid_queues.push_back({ tid, this });
        }
        return true;
    }

    DWORD owner_tid()
    {
        tt::ScopedLock lk2(lock_);
        DWORD t = owner_tid_;
        lk2.unlock();
        return t;
    }
    uint64_t owner_fid() const { return __atomic_load_n(&owner_fid_, __ATOMIC_ACQUIRE); }

    HWND msg_hwnd()
    {
        tt::ScopedLock lk2(lock_);
        HWND h = msg_hwnd_;
        lk2.unlock();
        return h;
    }

    void unregister_timer(DispatcherQueueTimerImpl *t)
    {
        tt::ScopedLock lk2(lock_);
        for (auto it = timers_.begin(); it != timers_.end(); ++it) {
            if (*it == t) { timers_.erase(it); break; }
        }
        lk2.unlock();
    }

    bool control_timer(UINT_PTR timer_id, UINT ms, bool start)
    {
        HWND h = nullptr;
        DWORD tid = 0;
        bool active = false;
        tt::ScopedLock lk2(lock_);
        h = msg_hwnd_;
        tid = owner_tid_;
        active = (state_ == QState::Running || state_ == QState::ShutdownRequested || state_ == QState::ShutdownStarting);
        lk2.unlock();
        if (!h || (start && !active)) return false;
        if (cm_current_tid() == tid) {
            if (start) cm_set_timer(h, timer_id, ms);
            else cm_kill_timer(h, timer_id);
        } else {
            cm_post_message(h, WM_DQ_TIMER_CTL_, (WPARAM)timer_id, (LPARAM)(start ? (LONG_PTR)ms : -1));
        }
        return true;
    }

    void handle_timer_ctl(UINT_PTR timer_id, LPARAM lp)
    {
        HWND h = msg_hwnd();
        if (!h) return;
        if (lp < 0) cm_kill_timer(h, timer_id);
        else cm_set_timer(h, timer_id, (UINT)lp);
    }

    void handle_wm_timer(UINT_PTR timer_id)
    {
        DispatcherQueueTimerImpl *target = nullptr;
        tt::ScopedLock lk2(lock_);
        for (auto *t : timers_) {
            if (t->timer_id() == timer_id) {
                if (t->try_addref()) target = t;
                break;
            }
        }
        lk2.unlock();
        if (target) {
            tt::CallRefs refs;
            refs.hold(target);
            target->fire_on_dispatcher_thread();
        }
    }

    void drain_work_items(size_t max_items = 0)
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::UnwindUndo drain_undo((void *)nullptr, [](void *p) {
            if (!p) return;
            auto *q = static_cast<DispatcherQueueImpl *>(p);
            tt_mutex_lock_plain(&q->lock_);
            q->draining_--;
            tt_mutex_unlock_plain(&q->lock_);
        }, /*at_end=*/true);
        tt::ScopedLock lk2(lock_);
        draining_++;
        drain_undo.held(this);
        lk2.unlock();

        size_t done = 0;
        for (;;) {
            if (max_items && done >= max_items) {
                HWND h = nullptr;
                bool more = false;
                tt::ScopedLock lk3(lock_);
                more = !q_high_.empty() || !q_normal_.empty() || !q_low_.empty();
                h = msg_hwnd_;
                lk3.unlock();
                if (more && h) cm_post_message(h, WM_DQ_WAKE_, 0, 0);
                break;
            }
            tt::ScopedLock lk3(lock_);
            IDispatcherQueueHandler_ *cb = pop_next_locked();
            lk3.unlock();
            if (!cb) break;
            refs.hold(cb, [](void *p) { tt::com_release_safe(static_cast<IDispatcherQueueHandler_ *>(p)); });
            if (tt_probe_com_iface(cb, 4, true)) { tt::AppCall app; cb->Invoke(); }
            refs.undo(cb);
            done++;
        }

        tt::ScopedLock lk3(lock_);
        draining_--;
        drain_undo.end();
        lk3.unlock();
    }

    void perform_shutdown_on_thread()
    {
        /* Keep `this` alive across all guest ShutdownStarting / ShutdownCompleted callbacks (H1). */
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);

        /* Re-entrancy guard (H2): only one caller transitions into ShutdownStarting -> ShutDown. */
        tt::ScopedLock lk2(lock_);
        if (state_ >= QState::ShutdownStarting) {
            lk2.unlock();
            return;
        }
        state_ = QState::ShutdownStarting;
        lk2.unlock();

        tt::UnwindUndo fin_undo((void *)this, [](void *p) {
            if (!p || tt_unwind_ending) return;
            auto *q = static_cast<DispatcherQueueImpl *>(p);
            bool defer = false;
            bool post_pinned = false;
            HWND h = nullptr;
            tt::ScopedLock lk3(q->lock_);
            q->starting_dispatching_ = false;
            if (q->state_ == QState::ShutdownStarting) {
                if (q->pending_deferrals_ > 0 && q->msg_hwnd_ != nullptr) {
                    q->awaiting_deferrals_ = true;
                    defer = true;
                } else if (q->msg_hwnd_ != nullptr && !q->defer_finish_msg_ref_) {
                    q->defer_finish_msg_ref_ = true;
                    q->try_addref();
                    h = q->msg_hwnd_;
                    post_pinned = true;
                }
            } else {
                defer = true;
            }
            lk3.unlock();
            if (defer) return;
            if (post_pinned) {
                if (!cm_post_message(h, WM_DQ_SHUTDOWN_, 0, 2)) {
                    q->consume_defer_finish_msg_ref();
                    q->finish_shutdown_on_thread();
                }
            } else {
                q->finish_shutdown_on_thread();
            }
        });
        tt::UnwindUndo fin_end((void *)this, [](void *p) {
            if (!p || !tt_unwind_ending) return;
            auto *q = static_cast<DispatcherQueueImpl *>(p);
            bool retire = false;
            {
                tt::PlainLock lk3(q->lock_);
                q->starting_dispatching_ = false;
                if (q->state_ == QState::ShutdownStarting) {
                    q->state_ = QState::ShutDown;
                    if (q->msg_hwnd_) {
                        q->retired_hwnd_ = q->msg_hwnd_;
                        q->msg_hwnd_ = nullptr;
                    }
                    for (auto *a : q->shutdown_actions_) {
                        if (a) a->mark_completed_status_only_plain();
                    }
                    if (!q->retired_shutdown_) {
                        q->retired_shutdown_ = true;
                        __atomic_add_fetch(&q->refs_, 1, __ATOMIC_ACQ_REL);
                        retire = true;
                    }
                }
            }
            if (retire) dq_retire_shutdown_begin(q);
        }, /*at_end=*/true);

        /* 1. Drain any already-enqueued items before ShutdownStarting (strictly unlocked). */
        drain_work_items();

        /* 2. Fire ShutdownStarting handlers (TryEnqueue stays accepted per Windows semantics, M1). */
        {
            tt::CallRefs srefs;
            auto *starting = HandlerNode::VecNode::acquire();
            if (starting) {
                srefs.hold(starting, HandlerNode::VecNode::drop);
                tt::ScopedLock lk3(lock_);
                if (tt::try_vec_grow(starting->v, on_starting_.size())) {
                    for (auto *n : on_starting_) {
                        if (n) { n->addref(); starting->v.push_back(n); }
                    }
                }
                lk3.unlock();
            }

            if (starting && !starting->v.empty()) {
                ShutdownStartingArgs *args = new (std::nothrow) ShutdownStartingArgs(this);
                if (args) {
                    srefs.hold(args);
                    tt::ScopedLock lk3(lock_);
                    starting_dispatching_ = true;
                    lk3.unlock();
                    for (auto *&n : starting->v) {
                        HandlerNode *cur = n;
                        n = nullptr;
                        if (!cur) continue;
                        srefs.hold(cur, HandlerNode::release_cb);
                        tt_winrt_invoke_event(cur->apt, cur->handler,
                                              cur, HandlerNode::addref_cb, HandlerNode::release_cb,
                                              this, args);
                        srefs.undo(cur);
                    }
                    tt::ScopedLock lk4(lock_);
                    starting_dispatching_ = false;
                    lk4.unlock();
                }
            }
        }

        /* Drain anything enqueued during ShutdownStarting (M1). */
        drain_work_items();

        /* If any ShutdownStarting handler acquired a deferral, keep the queue accepting work
         * until all deferrals complete (Win11 ShutdownStarting deferral semantics). */
        tt::ScopedLock lk3(lock_);
        if (pending_deferrals_ > 0 && msg_hwnd_ != nullptr) {
            awaiting_deferrals_ = true;
            fin_end.end();
            fin_undo.end();
            lk3.unlock();
            return;
        }
        lk3.unlock();

        fin_undo.end();
        finish_shutdown_on_thread();
        fin_end.end();
    }

    bool add_shutdown_deferral()
    {
        tt::ScopedLock lk2(lock_);
        if (state_ != QState::ShutdownStarting || !starting_dispatching_) {
            lk2.unlock();
            return false;
        }
        pending_deferrals_++;
        lk2.unlock();
        return true;
    }

    void consume_defer_finish_msg_ref()
    {
        bool drop = false;
        tt::ScopedLock lk2(lock_);
        if (defer_finish_msg_ref_) {
            defer_finish_msg_ref_ = false;
            drop = true;
        }
        lk2.unlock();
        if (drop) Release();
    }

    void complete_shutdown_deferral()
    {
        bool finish_now = false;
        bool post_pinned = false;
        HWND h = nullptr;
        DWORD tid = 0;
        tt::ScopedLock lk2(lock_);
        if (pending_deferrals_ > 0) pending_deferrals_--;
        if (pending_deferrals_ == 0 && awaiting_deferrals_) {
            awaiting_deferrals_ = false;
            finish_now = true;
            h = msg_hwnd_;
            tid = owner_tid_;
            if (h && (!tid || cm_current_tid() != tid) && !defer_finish_msg_ref_) {
                defer_finish_msg_ref_ = true;
                AddRef();
                post_pinned = true;
            }
        }
        lk2.unlock();
        if (!finish_now) return;
        if (post_pinned) {
            if (!cm_post_message(h, WM_DQ_SHUTDOWN_, 0, 2)) {
                consume_defer_finish_msg_ref();
                finish_shutdown_on_thread();
            }
        } else {
            finish_shutdown_on_thread();
        }
    }

    void finish_shutdown_on_thread()
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);

        /* 3. Stop accepting new work items, stop active timers, and tear down message window. */
        FinishState *fs = new (std::nothrow) FinishState{ this, {}, {}, nullptr, 0, false, false, false, false, nullptr };
        tt::UnwindUndo fs_undo(nullptr, FinishState::drop);
        tt::UnwindUndo fs_end(nullptr, [](void *p) {
            if (!p || !tt_unwind_ending) return;
            auto *s = static_cast<FinishState *>(p);
            {
                tt::PlainLock lk3(s->q->lock_);
                s->q->state_ = QState::ShutDown;
                for (auto *a : s->q->shutdown_actions_) {
                    if (a) a->mark_completed_status_only_plain();
                }
            }
            for (auto *a : s->actions) {
                if (a) a->mark_completed_status_only_plain();
            }
            __atomic_add_fetch(&s->q->refs_, 1, __ATOMIC_ACQ_REL);
            s->retire_ref = true;
            dq_retire_finish_state(s);
        }, /*at_end=*/true);
        tt::ScopedLock lk2(lock_);
        if (state_ >= QState::ShuttingDown) {
            lk2.unlock();
            delete fs;
            return;
        }
        state_ = QState::ShuttingDown;
        HWND hwnd_to_destroy = msg_hwnd_;
        msg_hwnd_ = nullptr;
        DWORD tid_to_remove = owner_tid_;
        bool is_dedicated = dedicated_;
        if (fs) {
            fs->hwnd_to_destroy = hwnd_to_destroy;
            fs->tid_to_remove = tid_to_remove;
            fs->is_dedicated = is_dedicated;
            if (tt::try_vec_grow(fs->completed, on_completed_.size())) {
                for (auto *n : on_completed_) {
                    if (n) { n->addref(); fs->completed.push_back(n); }
                }
            }
            fs_undo.held(fs);
            fs_end.held(fs);
        }
        lk2.unlock();
        if (!fs) {
            stop_all_timers_unlocked(hwnd_to_destroy);
            tt::ScopedLock lk3(g_dq_table_lock);
            for (auto it = g_hwnd_queues.begin(); it != g_hwnd_queues.end();) {
                if (it->second == this) it = g_hwnd_queues.erase(it);
                else ++it;
            }
            for (auto it = g_tid_queues.begin(); it != g_tid_queues.end();) {
                if (it->second == this && it->first == tid_to_remove) it = g_tid_queues.erase(it);
                else ++it;
            }
            lk3.unlock();
            if (hwnd_to_destroy) {
                if (tid_to_remove && cm_current_tid() == tid_to_remove) cm_destroy_window(hwnd_to_destroy);
                else cm_post_message(hwnd_to_destroy, WM_DQ_DESTROY_, 0, 0);
            }
            std::vector<ShutdownAsyncAction *> actions;
            tt::ScopedLock lk4(lock_);
            state_ = QState::ShutDown;
            actions.swap(shutdown_actions_);
            lk4.unlock();
            for (auto *a : actions) {
                if (!a) continue;
                a->mark_completed_status_only();
                a->Release();
            }
            if (is_dedicated) cm_post_quit(0);
            consume_shutdown_msg_ref();
            consume_defer_finish_msg_ref();
            return;
        }

        /* Inner guarantee on SEH unwind during drain_work_items/ShutdownCompleted: still complete ShutdownQueueAsync actions. */
        tt::UnwindUndo complete_undo((void *)fs, [](void *p) {
            if (!p || tt_unwind_ending) return;
            auto *s = static_cast<FinishState *>(p);
            s->cleanup_timers_and_hwnd();
            s->finalize_state_and_post();
            s->run_pending_actions(true);
        });

        /* Drain any item that raced in just before state_ flipped to ShuttingDown. */
        drain_work_items();
        fs->cleanup_timers_and_hwnd();

        /* 4. Fire ShutdownCompleted handlers & complete all pending ShutdownQueueAsync actions (unlocked). */
        for (auto *&n : fs->completed) {
            HandlerNode *cur = n;
            n = nullptr;
            if (!cur) continue;
            refs.hold(cur, HandlerNode::release_cb);
            tt_winrt_invoke_event(cur->apt, cur->handler,
                                  cur, HandlerNode::addref_cb, HandlerNode::release_cb,
                                  this, nullptr);
            refs.undo(cur);
        }

        complete_undo.end();
        fs->finalize_state_and_post();
        /* Preserve FIFO completion order on normal path */
        for (auto *&a : fs->actions) {
            ShutdownAsyncAction *cur = a;
            a = nullptr;
            if (!cur) continue;
            refs.hold(cur);
            cur->mark_completed();
            refs.undo(cur);
        }
        {
            tt::NoStop ns;
            fs_end.end();
            fs_undo.end();
        }
        FinishState::drop(fs);
    }

    void consume_shutdown_msg_ref()
    {
        bool drop = false;
        tt::ScopedLock lk2(lock_);
        if (shutdown_msg_ref_) {
            shutdown_msg_ref_ = false;
            drop = true;
        }
        lk2.unlock();
        if (drop) Release();
    }

    HRESULT request_shutdown(IAsyncAction_CM **out_action)
    {
        if (out_action) {
            IAsyncAction_CM *nul = nullptr;
            if (!tt_probe_poke_copy(out_action, &nul, sizeof(nul))) return E_POINTER;
        }
        ShutdownAsyncAction *act = nullptr;

        if (out_action) {
            tt::ScopedLock lk2(lock_);
            if (state_ == QState::ShutDown) {
                lk2.unlock();
                act = new (std::nothrow) ShutdownAsyncAction(true);
                if (!act) return E_OUTOFMEMORY;
                IAsyncAction_CM *out_ptr = act;
                if (!tt_probe_poke_copy(out_action, &out_ptr, sizeof(out_ptr))) {
                    act->Release();
                    return E_POINTER;
                }
                return S_OK;
            }
            act = new (std::nothrow) ShutdownAsyncAction(false);
            if (!act) { lk2.unlock(); return E_OUTOFMEMORY; }
            if (!tt::try_vec_grow(shutdown_actions_, shutdown_actions_.size() + 1u)) {
                lk2.unlock();
                act->Release();
                return E_OUTOFMEMORY;
            }
            act->addref_internal();   /* queue holds one ref, caller gets the other */
            shutdown_actions_.push_back(act);
            lk2.unlock();

            IAsyncAction_CM *out_ptr = act;
            if (!tt_probe_poke_copy(out_action, &out_ptr, sizeof(out_ptr))) {
                bool removed = false;
                {
                    tt::ScopedLock lk_rb(lock_);
                    for (auto it = shutdown_actions_.begin(); it != shutdown_actions_.end(); ++it) {
                        if (*it == act) { shutdown_actions_.erase(it); removed = true; break; }
                    }
                }
                if (removed) act->Release();
                act->Release();
                return E_POINTER;
            }
        }

        tt::ScopedLock lk2(lock_);
        if (state_ >= QState::ShutdownStarting) {
            /* Already executing or finished shutdown on dispatcher thread: outer shutdown completes `act` (H2). */
            lk2.unlock();
            return S_OK;
        }
        bool first_request = (state_ == QState::Running);
        state_ = QState::ShutdownRequested;
        bool in_drain = draining_ > 0;
        HWND h = msg_hwnd_;
        DWORD tid = owner_tid_;
        bool is_dedicated = dedicated_;
        bool post_pinned = false;
        if (first_request && h && (out_action != nullptr || is_dedicated || cm_current_tid() != tid || in_drain)) {
            shutdown_msg_ref_ = true;
            AddRef();   /* released when WM_DQ_SHUTDOWN_ or WM_NCDESTROY_ runs */
            post_pinned = true;
        }
        lk2.unlock();

        if (post_pinned) {
            if (!cm_post_message(h, WM_DQ_SHUTDOWN_, 0, 1)) {
                consume_shutdown_msg_ref();
                if (!is_dedicated && cm_current_tid() == tid) perform_shutdown_on_thread();
            }
        } else if (!out_action && !is_dedicated && cm_current_tid() == tid && !in_drain && first_request) {
            /* Controller released without ShutdownQueueAsync: clean up synchronously on owner thread */
            perform_shutdown_on_thread();
        } else if (!h && cm_current_tid() == tid) {
            perform_shutdown_on_thread();
        }
        return S_OK;
    }

    /* IUnknown / IInspectable */
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IDispatcherQueue_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDispatcherQueue_CM *>(this), static_cast<IDispatcherQueue_CM *>(this));
        }
        if (g == IID_IDispatcherQueue2_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDispatcherQueue2_CM *>(&q2_iface_), static_cast<IDispatcherQueue_CM *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IDispatcherQueue_CM, &IID_IDispatcherQueue2_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.System.DispatcherQueue", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }

    /* IDispatcherQueue */
    HRESULT WINAPI CreateTimer(IDispatcherQueueTimer_CM **result) override
    {
        if (!result || !tt_poke_zero(result, sizeof *result)) return E_POINTER;
        tt::ScopedLock lk2(lock_);
        UINT_PTR tid = next_timer_id_++;
        lk2.unlock();
        DispatcherQueueTimerImpl *t = new (std::nothrow) DispatcherQueueTimerImpl(this, tid);
        if (!t) return E_OUTOFMEMORY;
        tt::ScopedLock lk3(lock_);
        if (!tt::try_vec_grow(timers_, timers_.size() + 1u)) {
            lk3.unlock();
            t->Release();
            return E_OUTOFMEMORY;
        }
        timers_.push_back(t);
        lk3.unlock();
        IDispatcherQueueTimer_CM *out_t = t;
        if (!tt_probe_poke_copy(result, &out_t, sizeof out_t)) {
            t->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI TryEnqueue(IDispatcherQueueHandler_ *callback, BYTE *result) override
    {
        return TryEnqueueWithPriority(DQPRIO_NORMAL_, callback, result);
    }

    HRESULT WINAPI TryEnqueueWithPriority(int32_t priority, IDispatcherQueueHandler_ *callback, BYTE *result) override
    {
        if (!result || !tt_mem_writable(result, sizeof(*result))) return E_POINTER;
        BYTE z = 0;
        tt_poke_copy(result, &z, sizeof z);
        if (!callback || !tt_probe_com_iface(callback, 4, true)) return E_INVALIDARG;
        drain_retired();

        tt::SelfPin<DispatcherQueueImpl> pin(this);
        { tt::AppCall app; callback->AddRef(); }
        HWND h = nullptr;
        bool ok = false, oom = false;
        tt::ScopedLock lk2(lock_);
        if (state_ <= QState::ShutdownStarting && msg_hwnd_) {
            auto &q = (priority >= DQPRIO_HIGH_) ? q_high_
                    : (priority <= DQPRIO_LOW_)  ? q_low_
                                                 : q_normal_;
            if (!cm_deque_can_push(q)) {
                oom = true;
            } else {
                q.push_back(callback);
                h = msg_hwnd_;
                ok = true;
            }
        }
        lk2.unlock();

        if (oom) {
            tt::com_release_safe(callback);
            return E_OUTOFMEMORY;
        }
        if (!ok) {
            tt::com_release_safe(callback);
            return S_OK;
        }
        cm_post_message(h, WM_DQ_WAKE_, 0, 0);
        BYTE one = 1;
        if (!tt_poke_copy(result, &one, sizeof one)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI add_ShutdownStarting(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) override
    {
        if (!token || !tt_mem_writable(token, sizeof(*token))) return E_POINTER;
        EventRegistrationToken zero = { 0 };
        tt_poke_copy(token, &zero, sizeof(zero));
        if (!handler || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        tt::SelfPin<DispatcherQueueImpl> pin(this);
        { tt::AppCall app; handler->AddRef(); }
        HandlerNode *node = new (std::nothrow) HandlerNode{ 0, handler, 1, 0 };
        if (!node) { tt::com_release_safe(handler); return E_OUTOFMEMORY; }
        tt::UnwindUndo node_u(node, HandlerNode::release_cb);
        node->apt = tt_winrt_delegate_apt(handler);
        tt::ScopedLock lk2(lock_);
        if (!tt::try_vec_grow(on_starting_, on_starting_.size() + 1)) {
            lk2.unlock();
            node_u.end();
            node->release();
            return E_OUTOFMEMORY;
        }
        int64_t tok = next_tok_++;
        node->token = tok;
        on_starting_.push_back(node);
        lk2.unlock();
        node_u.end();
        EventRegistrationToken out_tok = { tok };
        if (!tt_poke_copy(token, &out_tok, sizeof(out_tok))) {
            remove_ShutdownStarting(out_tok);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI remove_ShutdownStarting(EventRegistrationToken token) override
    {
        HandlerNode *removed = nullptr;
        tt::ScopedLock lk2(lock_);
        for (auto it = on_starting_.begin(); it != on_starting_.end(); ++it) {
            if ((*it)->token == token.value) { removed = *it; on_starting_.erase(it); break; }
        }
        lk2.unlock();
        if (removed) removed->release();
        return S_OK;
    }
    HRESULT WINAPI add_ShutdownCompleted(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) override
    {
        if (!token || !tt_mem_writable(token, sizeof(*token))) return E_POINTER;
        EventRegistrationToken zero = { 0 };
        tt_poke_copy(token, &zero, sizeof(zero));
        if (!handler || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        tt::SelfPin<DispatcherQueueImpl> pin(this);
        { tt::AppCall app; handler->AddRef(); }
        HandlerNode *node = new (std::nothrow) HandlerNode{ 0, handler, 1, 0 };
        if (!node) { tt::com_release_safe(handler); return E_OUTOFMEMORY; }
        tt::UnwindUndo node_u(node, HandlerNode::release_cb);
        node->apt = tt_winrt_delegate_apt(handler);
        tt::ScopedLock lk2(lock_);
        if (!tt::try_vec_grow(on_completed_, on_completed_.size() + 1)) {
            lk2.unlock();
            node_u.end();
            node->release();
            return E_OUTOFMEMORY;
        }
        int64_t tok = next_tok_++;
        node->token = tok;
        on_completed_.push_back(node);
        lk2.unlock();
        node_u.end();
        EventRegistrationToken out_tok = { tok };
        if (!tt_poke_copy(token, &out_tok, sizeof(out_tok))) {
            remove_ShutdownCompleted(out_tok);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI remove_ShutdownCompleted(EventRegistrationToken token) override
    {
        HandlerNode *removed = nullptr;
        tt::ScopedLock lk2(lock_);
        for (auto it = on_completed_.begin(); it != on_completed_.end(); ++it) {
            if ((*it)->token == token.value) { removed = *it; on_completed_.erase(it); break; }
        }
        lk2.unlock();
        if (removed) removed->release();
        return S_OK;
    }
};

HRESULT WINAPI DispatcherQueue2TearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI DispatcherQueue2TearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI TT_NOSP DispatcherQueue2TearOff::Release() { return owner->Release(); }
HRESULT WINAPI DispatcherQueue2TearOff::GetIids(ULONG *count, GUID **iids) { return owner->GetIids(count, iids); }
HRESULT WINAPI DispatcherQueue2TearOff::GetRuntimeClassName(HSTRING *name) { return owner->GetRuntimeClassName(name); }
HRESULT WINAPI DispatcherQueue2TearOff::GetTrustLevel(int *level) { return owner->GetTrustLevel(level); }
HRESULT WINAPI DispatcherQueue2TearOff::get_HasThreadAccess(BYTE *value)
{
    if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
    DWORD tid = owner->owner_tid();
    *value = (tid != 0 && cm_current_tid() == tid) ? 1 : 0;
    return S_OK;
}

DispatcherQueueTimerImpl::DispatcherQueueTimerImpl(DispatcherQueueImpl *q, UINT_PTR tid)
    : queue_(q), timer_id_(tid)
{
    if (queue_) queue_->AddRef();
}

DispatcherQueueTimerImpl::~DispatcherQueueTimerImpl()
{
    pthread_mutex_destroy(&lock_);
}

[[gnu::noinline, gnu::cold]] void DispatcherQueueTimerImpl::destroy(void *p)
{
    auto *t = static_cast<DispatcherQueueTimerImpl *>(p);
    if (!t) return;
    if (t->queue_ && !t->unregistered_) {
        t->unregistered_ = true;
        t->queue_->unregister_timer(t);
    }
    if (!tt_unwind_ending) {
        tt::UnwindUndo retry(t, destroy, false, true);
        if (t->queue_) {
            if (!t->timer_stopped_) {
                t->timer_stopped_ = true;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                t->queue_->control_timer(t->timer_id_, 0, false);
            }
            DispatcherQueueImpl *q = t->queue_;
            t->queue_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            q->Release();
        }
        while (!t->ticks_.empty()) {
            HandlerNode *n = t->ticks_.back();
            t->ticks_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        retry.end();
    }
    delete t;
}

HRESULT WINAPI DispatcherQueueTimerImpl::Start()
{
    UINT ms = interval_ms();
    if (!queue_ || !queue_->control_timer(timer_id_, ms, true)) return S_OK;
    tt::ScopedLock lk2(lock_);
    running_ = true;
    lk2.unlock();
    return S_OK;
}

HRESULT WINAPI DispatcherQueueTimerImpl::Stop()
{
    tt::ScopedLock lk2(lock_);
    running_ = false;
    lk2.unlock();
    if (queue_) queue_->control_timer(timer_id_, 0, false);
    return S_OK;
}

void DispatcherQueueTimerImpl::stop_on_shutdown()
{
    tt::ScopedLock lk2(lock_);
    running_ = false;
    lk2.unlock();
}

void DispatcherQueueTimerImpl::fire_on_dispatcher_thread()
{
    tt::CallRefs refs;
    AddRef();
    refs.hold(this);
    auto *handlers = HandlerNode::VecNode::acquire();
    if (!handlers) return;
    refs.hold(handlers, HandlerNode::VecNode::drop);
    bool one_shot = false;
    tt::ScopedLock lk2(lock_);
    if (!running_) {
        lk2.unlock();
        return;
    }
    if (!repeating_) {
        running_ = false;
        one_shot = true;
    }
    if (tt::try_vec_grow(handlers->v, ticks_.size())) {
        for (auto *n : ticks_) {
            if (n) { n->addref(); handlers->v.push_back(n); }
        }
    }
    lk2.unlock();

    if (one_shot && queue_) {
        HWND h = queue_->msg_hwnd();
        if (h) cm_kill_timer(h, timer_id_);
    }
    for (auto *&n : handlers->v) {
        HandlerNode *cur = n;
        n = nullptr;
        if (!cur) continue;
        refs.hold(cur, HandlerNode::release_cb);
        tt_winrt_invoke_event(cur->apt, cur->handler,
                              cur, HandlerNode::addref_cb, HandlerNode::release_cb,
                              this, nullptr);
        refs.undo(cur);
    }
}

/* ---- ShutdownDeferralObj & ShutdownStartingArgs deferred bodies */

ShutdownDeferralObj::ShutdownDeferralObj(DispatcherQueueImpl *q) : queue_(q)
{
    if (queue_) queue_->AddRef();
}

ShutdownDeferralObj::~ShutdownDeferralObj()
{
    if (queue_) queue_->Release();
}

ULONG WINAPI ShutdownDeferralObj::Release()
{
    LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    if (!r) TT_COM_COLD({
        DispatcherQueueImpl *q = queue_;
        queue_ = nullptr;
        bool need_complete = (__atomic_exchange_n(&completed_, 1, __ATOMIC_ACQ_REL) == 0);
        delete this;
        if (q) {
            tt::UnwindUndo q_undo(q, [](void *p) { static_cast<DispatcherQueueImpl *>(p)->Release(); });
            if (need_complete) q->complete_shutdown_deferral();
            q_undo.end();
            q->Release();
        }
    });
    return (ULONG)r;
}

void ShutdownDeferralObj::complete_once()
{
    if (__atomic_exchange_n(&completed_, 1, __ATOMIC_ACQ_REL) == 0 && queue_) {
        queue_->complete_shutdown_deferral();
    }
}

ShutdownStartingArgs::ShutdownStartingArgs(DispatcherQueueImpl *q) : queue_(q)
{
    if (queue_) queue_->AddRef();
}

ShutdownStartingArgs::~ShutdownStartingArgs()
{
    if (queue_) queue_->Release();
}

HRESULT WINAPI ShutdownStartingArgs::GetDeferral(IInspectable **result)
{
    if (!result || !tt_mem_writable(result, sizeof(*result))) return E_POINTER;
    *result = nullptr;
    if (!queue_ || !queue_->add_shutdown_deferral()) return E_ILLEGAL_METHOD_CALL_;
    auto *def = new (std::nothrow) ShutdownDeferralObj(queue_);
    if (!def) {
        queue_->complete_shutdown_deferral();
        return E_OUTOFMEMORY;
    }
    *result = def;
    return S_OK;
}

/* Drained strictly at unlocked coremessaging API entry points (never inside TT_RETIRE_DRAIN_HOOK:
 * FinishState/shutdown/controller cleanup invokes guest COM Release/Invoke and DestroyWindow). */
static void dq_drain_retired_all();

void DispatcherQueueImpl::dq_retire_finish_state(FinishState *s)
{
    FinishState *h = __atomic_load_n(&g_retired_finish_states, __ATOMIC_RELAXED);
    do { s->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_finish_states, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

void DispatcherQueueImpl::dq_retire_shutdown_begin(DispatcherQueueImpl *q)
{
    DispatcherQueueImpl *h = __atomic_load_n(&g_retired_dq_shutdowns, __ATOMIC_RELAXED);
    do { q->next_retired_shutdown_ = h; }
    while (!__atomic_compare_exchange_n(&g_retired_dq_shutdowns, &h, q, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

void DispatcherQueueImpl::drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_finish_states, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_retired_dq_shutdowns, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush_fs(nullptr, [](void *p) {
        auto *rem = static_cast<FinishState *>(p);
        if (!rem) return;
        auto *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        auto *h = __atomic_load_n(&g_retired_finish_states, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_finish_states, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    tt::UnwindUndo repush_dq(nullptr, [](void *p) {
        auto *rem = static_cast<DispatcherQueueImpl *>(p);
        if (!rem) return;
        auto *tail = rem;
        while (tail->next_retired_shutdown_) tail = tail->next_retired_shutdown_;
        auto *h = __atomic_load_n(&g_retired_dq_shutdowns, __ATOMIC_RELAXED);
        do { tail->next_retired_shutdown_ = h; }
        while (!__atomic_compare_exchange_n(&g_retired_dq_shutdowns, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    FinishState *fs_list = nullptr;
    DispatcherQueueImpl *dq_list = nullptr;
    {
        tt::NoStop ns;
        fs_list = __atomic_exchange_n(&g_retired_finish_states, (FinishState *)nullptr, __ATOMIC_ACQ_REL);
        repush_fs.held(fs_list);
        dq_list = __atomic_exchange_n(&g_retired_dq_shutdowns, (DispatcherQueueImpl *)nullptr, __ATOMIC_ACQ_REL);
        repush_dq.held(dq_list);
    }
    while (fs_list) {
        auto *cur = fs_list;
        {
            tt::NoStop ns;
            fs_list = cur->next_retired;
            repush_fs.held(fs_list);
            cur->next_retired = nullptr;
        }
        FinishState::drop(cur);
    }
    repush_fs.end();
    while (dq_list) {
        auto *cur = dq_list;
        {
            tt::NoStop ns;
            dq_list = cur->next_retired_shutdown_;
            repush_dq.held(dq_list);
            cur->next_retired_shutdown_ = nullptr;
        }
        cur->drain_retired_shutdown_begin();
        cur->Release();
    }
    repush_dq.end();
}

static void dq_drain_retired_ctrls();
static void dq_drain_retired_all()
{
    DispatcherQueueImpl::drain_retired();
    dq_drain_retired_ctrls();
}

/* ---- Message-only window proc & dedicated worker thread */

LRESULT WINAPI dq_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DQ_DESTROY_) {
        cm_destroy_window(hwnd);
        return 0;
    }
    if (msg == WM_DQ_WAKE_ || msg == WM_DQ_SHUTDOWN_ || msg == WM_DQ_TIMER_CTL_ || msg == WM_TIMER_) {
        DispatcherQueueImpl *q = nullptr;
        tt::ScopedLock lk2(g_dq_table_lock);
        for (const auto &p : g_hwnd_queues) {
            if (p.first == hwnd) { if (p.second->try_addref()) q = p.second; break; }
        }
        lk2.unlock();
        if (q) {
            tt::CallRefs refs;
            refs.hold(q);
            if (msg == WM_DQ_WAKE_) q->drain_work_items(64);
            else if (msg == WM_DQ_SHUTDOWN_) {
                if (lp == 2) {
                    refs.hold(q, [](void *p) { static_cast<DispatcherQueueImpl *>(p)->consume_defer_finish_msg_ref(); });
                    q->finish_shutdown_on_thread();
                } else {
                    refs.hold(q, [](void *p) { static_cast<DispatcherQueueImpl *>(p)->consume_shutdown_msg_ref(); });
                    q->perform_shutdown_on_thread();
                }
            }
            else if (msg == WM_DQ_TIMER_CTL_) q->handle_timer_ctl((UINT_PTR)wp, lp);
            else if (msg == WM_TIMER_) q->handle_wm_timer((UINT_PTR)wp);
            return 0;
        }
        if (msg == WM_DQ_SHUTDOWN_) {
            /* Queue already destroyed cross-thread (H3): destroy orphaned message window on owning thread. */
            cm_destroy_window(hwnd);
            return 0;
        }
    }
    if (msg == WM_NCDESTROY_) {
        DispatcherQueueImpl *q_nc = nullptr;
        tt::ScopedLock lk2(g_dq_table_lock);
        for (auto it = g_hwnd_queues.begin(); it != g_hwnd_queues.end(); ++it) {
            if (it->first == hwnd) {
                if (it->second->try_addref()) q_nc = it->second;
                g_hwnd_queues.erase(it);
                break;
            }
        }
        lk2.unlock();
        if (q_nc) {
            q_nc->consume_shutdown_msg_ref();
            q_nc->consume_defer_finish_msg_ref();
            q_nc->Release();
        }
    }
    typedef LRESULT (WINAPI *def_t)(HWND, UINT, WPARAM, LPARAM);
    static void *slot_;
    auto pDef = (def_t)tt_cached_builtin(&slot_, "user32", "DefWindowProcW");
    return pDef ? pDef(hwnd, msg, wp, lp) : 0;
}
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("coremessaging", wndproc_dq, (void *)dq_wndproc)

static void ensure_coremessaging_dll()
{
    static bool loaded;
    if (!__atomic_load_n(&loaded, __ATOMIC_ACQUIRE)) {
        if (tt_load_library("coremessaging.dll", nullptr))
            __atomic_store_n(&loaded, true, __ATOMIC_RELEASE);
    }
}

HWND create_dq_message_window()
{
    static const WCHAR cls[] = { 'C','o','r','e','M','s','g','D','q','W','n','d',0 };
    struct WNDCLASSW_cm {
        UINT style; void *proc; int cbc, cbw;
        HINSTANCE inst; HICON icon; HCURSOR cur; HBRUSH bg;
        const WCHAR *menu, *name;
    } wc = {};
    ensure_coremessaging_dll();
    wc.proc = (void *)dq_wndproc;
    wc.name = cls;
    CM_API("user32", "RegisterClassW", WORD (WINAPI *)(const WNDCLASSW_cm *))(&wc);
    typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    return CM_API("user32", "CreateWindowExW", cw_t)(
        0, cls, cls, 0, 0, 0, 0, 0, (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */, nullptr, nullptr, nullptr);
}

struct DedicatedStartCtx {
    DispatcherQueueImpl *queue;
    int32_t apartment_type;
    HANDLE ready_ev;
    HRESULT hr;
    LONG refs;
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
            if (ready_ev) CM_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(ready_ev);
            delete this;
        });
    }
};

struct MSG_cm {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    LONG pt_x;
    LONG pt_y;
};
static_assert(sizeof(MSG_cm) == (TT_64 ? 48 : 28), "MSG size");

DWORD WINAPI dq_worker_main(void *arg)
{
    DedicatedStartCtx *ctx = (DedicatedStartCtx *)arg;
    DispatcherQueueImpl *q = ctx->queue;
    int32_t apt = ctx->apartment_type;
    HANDLE ev = ctx->ready_ev;

    bool com_inited = false;
    if (apt == DQTAT_STA_ || apt == DQTAT_ASTA_) {
        typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
        if (auto pCoInit = CM_API("ole32", "CoInitializeEx", coinit_t)) {
            if (pCoInit(nullptr, 2 /* COINIT_APARTMENTTHREADED */) >= 0) com_inited = true;
        }
    }

    HWND hwnd = create_dq_message_window();
    if (!hwnd) {
        __atomic_store_n(&ctx->hr, E_FAIL, __ATOMIC_RELEASE);
        CM_API("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE))(ev);
        ctx->release();
        if (com_inited) CM_API("ole32", "CoUninitialize", void (WINAPI *)(void))();
        q->Release();
        return 1;
    }

    if (!q->attach_thread(cm_current_tid(), hwnd)) {
        cm_destroy_window(hwnd);
        __atomic_store_n(&ctx->hr, E_OUTOFMEMORY, __ATOMIC_RELEASE);
        CM_API("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE))(ev);
        ctx->release();
        if (com_inited) CM_API("ole32", "CoUninitialize", void (WINAPI *)(void))();
        q->Release();
        return 1;
    }
    __atomic_store_n(&ctx->hr, S_OK, __ATOMIC_RELEASE);
    CM_API("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE))(ev);
    ctx->release();

    /* Pump Win32 messages until ShutdownQueueAsync posts WM_QUIT */
    typedef BOOL (WINAPI *gm_t)(MSG_cm *, HWND, UINT, UINT);
    typedef BOOL (WINAPI *tm_t)(const MSG_cm *);
    typedef LRESULT (WINAPI *dm_t)(const MSG_cm *);
    auto pGetMsg = CM_API("user32", "GetMessageW", gm_t);
    auto pTransMsg = CM_API("user32", "TranslateMessage", tm_t);
    auto pDispMsg = CM_API("user32", "DispatchMessageW", dm_t);

    tt::GuestScratch<MSG_cm> msg;
    if (msg) {
        tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        while (pGetMsg && pGetMsg(msg.get(), nullptr, 0, 0) > 0) {
            if (pTransMsg) pTransMsg(msg.get());
            if (pDispMsg) pDispMsg(msg.get());
        }
    }

    q->perform_shutdown_on_thread();
    if (com_inited) CM_API("ole32", "CoUninitialize", void (WINAPI *)(void))();
    q->Release();
    return 0;
}

/* ---- DispatcherQueueController */

class DispatcherQueueControllerImpl final : public IDispatcherQueueController_CM {
    LONG refs_ = 1;
    DispatcherQueueImpl *queue_;
    HANDLE worker_thread_;
    DispatcherQueueControllerImpl *next_retired_ = nullptr;
    static inline DispatcherQueueControllerImpl *g_retired_ctrls_ = nullptr;

    ~DispatcherQueueControllerImpl()
    {
        if (worker_thread_) CM_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(worker_thread_);
        if (queue_) queue_->Release();
    }

    static void close_worker_handle(HANDLE wt)
    {
        if (!wt) return;
        if (tt_object *tobj = tt_handle_get(wt, TT_OBJ_THREAD)) {
            tt_handle_close_if(wt, tobj);
            tt_object_release(tobj);
        }
    }

    static void finish_seh_release(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *self = static_cast<DispatcherQueueControllerImpl *>(p);
        DispatcherQueueImpl *q = nullptr;
        {
            tt::NoStop ns;
            HANDLE wt = self->worker_thread_;
            self->worker_thread_ = nullptr;
            q = self->queue_;
            self->queue_ = nullptr;
            close_worker_handle(wt);
            delete self;
        }
        if (q) q->Release();
    }

public:
    static void retire_ctrl(DispatcherQueueControllerImpl *c)
    {
        if (!c) return;
        auto *h = __atomic_load_n(&g_retired_ctrls_, __ATOMIC_RELAXED);
        do { c->next_retired_ = h; }
        while (!__atomic_compare_exchange_n(&g_retired_ctrls_, &h, c, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }

    static void drain_retired()
    {
        if (__builtin_expect(!__atomic_load_n(&g_retired_ctrls_, __ATOMIC_ACQUIRE), 1)) return;
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
            return;
        tt::UnwindUndo repush(nullptr, [](void *p) {
            auto *rem = static_cast<DispatcherQueueControllerImpl *>(p);
            if (!rem) return;
            auto *tail = rem;
            while (tail->next_retired_) tail = tail->next_retired_;
            auto *h = __atomic_load_n(&g_retired_ctrls_, __ATOMIC_RELAXED);
            do { tail->next_retired_ = h; }
            while (!__atomic_compare_exchange_n(&g_retired_ctrls_, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }, /*at_end=*/true);
        tt::UnwindUndo cur_seh(nullptr, finish_seh_release);
        tt::UnwindUndo cur_end(nullptr, [](void *p) {
            if (p && tt_unwind_ending) retire_ctrl(static_cast<DispatcherQueueControllerImpl *>(p));
        }, /*at_end=*/true);
        DispatcherQueueControllerImpl *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&g_retired_ctrls_, (DispatcherQueueControllerImpl *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            auto *cur = list;
            DispatcherQueueImpl *q = nullptr;
            {
                tt::NoStop ns;
                list = cur->next_retired_;
                repush.held(list);
                cur->next_retired_ = nullptr;
                HANDLE wt = cur->worker_thread_;
                cur->worker_thread_ = nullptr;
                close_worker_handle(wt);
                q = cur->queue_;
                cur_seh.held(cur);
                cur_end.held(cur);
            }
            if (q) q->request_shutdown(nullptr);
            {
                tt::NoStop ns;
                cur->queue_ = nullptr;
                cur_end.held(nullptr);
                cur_seh.held(nullptr);
                delete cur;
            }
            if (q) q->Release();
        }
        cur_end.end();
        cur_seh.end();
        repush.end();
    }

    DispatcherQueueControllerImpl(DispatcherQueueImpl *q, HANDLE thread) : queue_(q), worker_thread_(thread)
    {
        if (queue_) queue_->AddRef();
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IDispatcherQueueController_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDispatcherQueueController_CM *>(this), static_cast<IDispatcherQueueController_CM *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD({
            tt::UnwindUndo ctrl_undo(nullptr, finish_seh_release);
            tt::UnwindUndo ctrl_end(nullptr, [](void *p) {
                if (p && tt_unwind_ending) retire_ctrl(static_cast<DispatcherQueueControllerImpl *>(p));
            }, /*at_end=*/true);
            {
                tt::NoStop ns;
                ctrl_undo.held(this);
                ctrl_end.held(this);
            }
            DispatcherQueueImpl *q = queue_;
            HANDLE wt = worker_thread_;
            if (q) {
                q->request_shutdown(nullptr);
                if (wt) {
                    if (!tt_process_only_exiter() && tt_fiber_id() != q->owner_fid()) {
                        CM_API("kernel32", "WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD))(wt, 5000);
                    }
                    {
                        tt::NoStop ns;
                        worker_thread_ = nullptr;
                        close_worker_handle(wt);
                    }
                }
                {
                    tt::NoStop ns;
                    queue_ = nullptr;
                    ctrl_end.end();
                    ctrl_undo.end();
                    delete this;
                }
                q->Release();
            } else {
                {
                    tt::NoStop ns;
                    worker_thread_ = nullptr;
                    ctrl_end.end();
                    ctrl_undo.end();
                    close_worker_handle(wt);
                    delete this;
                }
            }
            dq_drain_retired_all();
        });
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IDispatcherQueueController_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.System.DispatcherQueueController", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }

    HRESULT WINAPI get_DispatcherQueue(IDispatcherQueue_CM **value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        *value = nullptr;
        if (!queue_) return E_FAIL;
        queue_->AddRef();
        *value = queue_;
        return S_OK;
    }

    HRESULT WINAPI ShutdownQueueAsync(IAsyncAction_CM **operation) override
    {
        dq_drain_retired_all();
        if (!operation || !tt_mem_writable(operation, sizeof(*operation))) return E_POINTER;
        IAsyncAction_CM *nul = nullptr;
        if (!tt_probe_poke_copy(operation, &nul, sizeof(nul))) return E_POINTER;
        if (!queue_) return E_FAIL;
        return queue_->request_shutdown(operation);
    }
};
static void dq_drain_retired_ctrls() { DispatcherQueueControllerImpl::drain_retired(); }

HRESULT create_dq_controller_impl(DispatcherQueueOptions_ options, IDispatcherQueueController_CM **out)
{
    dq_drain_retired_all();
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (options.dwSize != sizeof(DispatcherQueueOptions_)) return E_INVALIDARG;
    if (options.threadType != DQTYPE_DEDICATED_ && options.threadType != DQTYPE_CURRENT_) return E_INVALIDARG;
    /* Win11 26100: DQTYPE_THREAD_DEDICATED requires DQTAT_COM_ASTA (1) or DQTAT_COM_STA (2);
     * DQTAT_COM_NONE (0) fails with E_INVALIDARG, whereas DQTYPE_THREAD_CURRENT accepts any apartmentType. */
    if (options.threadType == DQTYPE_DEDICATED_ &&
        (options.apartmentType < DQTAT_ASTA_ || options.apartmentType > DQTAT_STA_))
        return E_INVALIDARG;
    if (!tt_poke(out, (IDispatcherQueueController_CM *)nullptr)) return E_POINTER;

    if (options.threadType == DQTYPE_CURRENT_) {
        DWORD tid = cm_current_tid();
        tt::ScopedLock lk2(g_dq_table_lock);
        for (const auto &p : g_tid_queues) {
            if (p.first == tid) {
                lk2.unlock();
                return RPC_E_WRONG_THREAD_CM_;
            }
        }
        lk2.unlock();

        HWND hwnd = create_dq_message_window();
        if (!hwnd) return E_FAIL;
        constexpr size_t dq_probe = sizeof(DispatcherQueueImpl) + 3u * (512u + 32u * sizeof(void *));
        DispatcherQueueImpl *q = tt::try_alloc_probe(dq_probe) ? new (std::nothrow) DispatcherQueueImpl(false) : nullptr;
        if (!q) { cm_destroy_window(hwnd); return E_OUTOFMEMORY; }
        if (!q->attach_thread(tid, hwnd)) {
            q->Release();
            cm_destroy_window(hwnd);
            return E_OUTOFMEMORY;
        }
        DispatcherQueueControllerImpl *ctrl = new (std::nothrow) DispatcherQueueControllerImpl(q, nullptr);
        q->Release();
        if (!ctrl) return E_OUTOFMEMORY;
        if (!tt_poke(out, static_cast<IDispatcherQueueController_CM *>(ctrl))) {
            ctrl->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    /* DQTYPE_THREAD_DEDICATED: load coremessaging.dll on caller thread before spawning worker */
    if (tt_process_only_exiter()) return E_FAIL;
    ensure_coremessaging_dll();
    typedef HANDLE (WINAPI *ce_t)(void *, BOOL, BOOL, const WCHAR *);
    typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
    typedef DWORD (WINAPI *wfmo_t)(DWORD, const HANDLE *, BOOL, DWORD);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    HANDLE ev = CM_API("kernel32", "CreateEventW", ce_t)(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return E_OUTOFMEMORY;

    constexpr size_t dq_probe = sizeof(DispatcherQueueImpl) + 3u * (512u + 32u * sizeof(void *));
    DispatcherQueueImpl *q = tt::try_alloc_probe(dq_probe) ? new (std::nothrow) DispatcherQueueImpl(true) : nullptr;
    if (!q) { CM_API("kernel32", "CloseHandle", ch_t)(ev); return E_OUTOFMEMORY; }
    DedicatedStartCtx *ctx = new (std::nothrow) DedicatedStartCtx{ q, options.apartmentType, ev, E_FAIL, 2 };
    if (!ctx) {
        CM_API("kernel32", "CloseHandle", ch_t)(ev);
        q->Release();
        return E_OUTOFMEMORY;
    }
    q->AddRef();   /* worker thread owns a reference */

    DWORD err = 0;
    HANDLE th = tt_thread_create_native((void *)dq_worker_main, ctx, &err);
    if (!th) {
        ctx->release(); /* worker's ref */
        ctx->release(); /* caller's ref (closes ev and deletes ctx) */
        q->Release();   /* release worker's ref */
        q->Release();   /* release our ref */
        return E_OUTOFMEMORY;
    }

    HANDLE waits[2] = { ev, th };
    if (!tt_process_only_exiter())
        CM_API("kernel32", "WaitForMultipleObjects", wfmo_t)(2, waits, FALSE, 0xFFFFFFFFu /* INFINITE */);
    HRESULT start_hr = __atomic_load_n(&ctx->hr, __ATOMIC_ACQUIRE);
    ctx->release();
    if (start_hr < 0) {
        if (!tt_process_only_exiter())
            CM_API("kernel32", "WaitForSingleObject", wfso_t)(th, 5000);
        CM_API("kernel32", "CloseHandle", ch_t)(th);
        q->Release();
        return start_hr;
    }

    DispatcherQueueControllerImpl *ctrl = new (std::nothrow) DispatcherQueueControllerImpl(q, th);
    if (!ctrl) {
        q->request_shutdown(nullptr);
        if (!tt_process_only_exiter())
            CM_API("kernel32", "WaitForSingleObject", wfso_t)(th, 5000);
        CM_API("kernel32", "CloseHandle", ch_t)(th);
        q->Release();
        return E_OUTOFMEMORY;
    }
    if (!tt_poke(out, static_cast<IDispatcherQueueController_CM *>(ctrl))) {
        q->request_shutdown(nullptr);
        if (!tt_process_only_exiter())
            CM_API("kernel32", "WaitForSingleObject", wfso_t)(th, 5000);
        ctrl->Release();
        q->Release();
        return E_POINTER;
    }
    q->Release();
    return S_OK;
}

/* ---- WinRT Activation Factories (Windows.System.DispatcherQueue / DispatcherQueueController) */

class DispatcherQueueFactory;
struct DqStaticsTearOff final : IDispatcherQueueStatics_CM {
    DispatcherQueueFactory *owner;
    explicit DqStaticsTearOff(DispatcherQueueFactory *o) : owner(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override;
    HRESULT WINAPI GetTrustLevel(int *level) override;
    HRESULT WINAPI GetForCurrentThread(IDispatcherQueue_CM **result) override;
};

static ULONG cm_singleton_release(LONG *refs)
{
    LONG cur = __atomic_load_n(refs, __ATOMIC_ACQUIRE);
    while (cur > 1) {
        if (__atomic_compare_exchange_n(refs, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return (ULONG)(cur - 1);
    }
    return 1;
}

class DispatcherQueueFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    DqStaticsTearOff statics_{ this };
public:
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return cm_singleton_release(&refs_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<tt::IActivationFactory *>(this), static_cast<tt::IActivationFactory *>(this));
        }
        if (g == IID_IDispatcherQueueStatics_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDispatcherQueueStatics_CM *>(&statics_), static_cast<tt::IActivationFactory *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IActivationFactory, &IID_IDispatcherQueueStatics_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_winrt_factory_class_name(name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        return E_NOTIMPL;
    }
};

HRESULT WINAPI DqStaticsTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI DqStaticsTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI DqStaticsTearOff::Release() { return owner->Release(); }
HRESULT WINAPI DqStaticsTearOff::GetIids(ULONG *count, GUID **iids) { return owner->GetIids(count, iids); }
HRESULT WINAPI DqStaticsTearOff::GetRuntimeClassName(HSTRING *name) { return owner->GetRuntimeClassName(name); }
HRESULT WINAPI DqStaticsTearOff::GetTrustLevel(int *level) { return owner->GetTrustLevel(level); }
HRESULT WINAPI DqStaticsTearOff::GetForCurrentThread(IDispatcherQueue_CM **result)
{
    dq_drain_retired_all();
    if (!result || !tt_mem_writable(result, sizeof(*result))) return E_POINTER;
    *result = nullptr;
    DWORD tid = cm_current_tid();
    DispatcherQueueImpl *q = nullptr;
    tt::ScopedLock lk2(g_dq_table_lock);
    for (const auto &p : g_tid_queues) {
        if (p.first == tid) { if (p.second->try_addref()) q = p.second; break; }
    }
    lk2.unlock();
    *result = q;
    return S_OK;
}

class DispatcherQueueControllerFactory;
struct DqcStaticsTearOff final : IDispatcherQueueControllerStatics_CM {
    DispatcherQueueControllerFactory *owner;
    explicit DqcStaticsTearOff(DispatcherQueueControllerFactory *o) : owner(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override;
    HRESULT WINAPI GetTrustLevel(int *level) override;
    HRESULT WINAPI CreateOnDedicatedThread(IDispatcherQueueController_CM **result) override;
};

class DispatcherQueueControllerFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    DqcStaticsTearOff statics_{ this };
public:
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return cm_singleton_release(&refs_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<tt::IActivationFactory *>(this), static_cast<tt::IActivationFactory *>(this));
        }
        if (g == IID_IDispatcherQueueControllerStatics_CM) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDispatcherQueueControllerStatics_CM *>(&statics_), static_cast<tt::IActivationFactory *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IActivationFactory, &IID_IDispatcherQueueControllerStatics_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_winrt_factory_class_name(name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0;
        return S_OK;
    }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        return E_NOTIMPL;
    }
};

HRESULT WINAPI DqcStaticsTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI DqcStaticsTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI DqcStaticsTearOff::Release() { return owner->Release(); }
HRESULT WINAPI DqcStaticsTearOff::GetIids(ULONG *count, GUID **iids) { return owner->GetIids(count, iids); }
HRESULT WINAPI DqcStaticsTearOff::GetRuntimeClassName(HSTRING *name) { return owner->GetRuntimeClassName(name); }
HRESULT WINAPI DqcStaticsTearOff::GetTrustLevel(int *level) { return owner->GetTrustLevel(level); }
HRESULT WINAPI DqcStaticsTearOff::CreateOnDedicatedThread(IDispatcherQueueController_CM **result)
{
    DispatcherQueueOptions_ opt = { sizeof(DispatcherQueueOptions_), DQTYPE_DEDICATED_, DQTAT_ASTA_ };
    return create_dq_controller_impl(opt, result);
}

HRESULT dq_factory(const GUID &iid, void **out)
{
    dq_drain_retired_all();
    if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
    static DispatcherQueueFactory *cached = nullptr;
    DispatcherQueueFactory *s = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!s) {
        auto *fresh = new (std::nothrow) DispatcherQueueFactory();
        if (!fresh) return E_OUTOFMEMORY;
        DispatcherQueueFactory *exp = nullptr;
        if (__atomic_compare_exchange_n(&cached, &exp, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) s = fresh;
        else { delete fresh; s = exp; }
    }
    return s->QueryInterface(iid, out);
}

HRESULT dqc_factory(const GUID &iid, void **out)
{
    dq_drain_retired_all();
    if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
    static DispatcherQueueControllerFactory *cached = nullptr;
    DispatcherQueueControllerFactory *s = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!s) {
        auto *fresh = new (std::nothrow) DispatcherQueueControllerFactory();
        if (!fresh) return E_OUTOFMEMORY;
        DispatcherQueueControllerFactory *exp = nullptr;
        if (__atomic_compare_exchange_n(&cached, &exp, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) s = fresh;
        else { delete fresh; s = exp; }
    }
    return s->QueryInterface(iid, out);
}

/* ---- twinapi.appcore.dll: AppState & AppConstrained change notification registration table */

struct AppNotifyReg {
    void *handle;
    void *routine;
    void *context;
};

pthread_mutex_t g_appstate_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<AppNotifyReg> g_appstate_regs;
uintptr_t g_appstate_next = 0x41530001u;

pthread_mutex_t g_appconstrain_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<AppNotifyReg> g_appconstrain_regs;
uintptr_t g_appconstrain_next = 0x41430001u;

/* CoreMessaging shared Msg* buffer pool */
struct MsgSharedBuf {
    std::atomic<LONG> refs { 1 };
    tt::Malloc<BYTE> data;
    size_t size = 0;
    MsgSharedBuf(BYTE *p, size_t n) : data(p), size(n) {}
};
pthread_mutex_t g_msg_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<MsgSharedBuf *> g_msg_bufs;

/* TwinAPI Bi* / Psm* tracking state */
struct PsmTimerRec {
    uint64_t start_ns = 0;
    uint64_t limit_ns = 0;
    bool running = false;
};
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static void cm_raise_av(ULONG_PTR is_write, const void *addr)
{
    ULONG_PTR info[2] = { is_write, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

pthread_mutex_t g_bi_psm_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<void *> g_bi_allocs;
std::vector<std::pair<uintptr_t, PsmTimerRec>> g_psm_timers;
uintptr_t g_bi_next_evt = 0x42490001u;
std::vector<uintptr_t> g_bi_evts;

uint64_t cm_mono_ns()
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

}   /* namespace */

TT_WINRT_CLASS(DispatcherQueue, u"Windows.System.DispatcherQueue", dq_factory)
TT_WINRT_CLASS(DispatcherQueueController, u"Windows.System.DispatcherQueueController", dqc_factory)

/* ================================================================== coremessaging.dll exports */

#ifdef __x86_64__
/* Win64 ABI passes 12-byte DispatcherQueueOptions by hidden pointer in RCX */
static WINAPI HRESULT tt_CreateDispatcherQueueController(const DispatcherQueueOptions_ *options, IDispatcherQueueController_CM **dispatcherQueueController)
{
    if (!dispatcherQueueController || !tt_mem_writable(dispatcherQueueController, sizeof(*dispatcherQueueController)))
        return E_POINTER;
    if (!options || !tt_mem_readable(options, sizeof(*options)))
        return E_POINTER;
    return create_dq_controller_impl(*options, dispatcherQueueController);
}
#else
static WINAPI HRESULT tt_CreateDispatcherQueueController(DispatcherQueueOptions_ options, IDispatcherQueueController_CM **dispatcherQueueController)
{
    return create_dq_controller_impl(options, dispatcherQueueController);
}
#endif

static WINAPI HRESULT tt_CreateDispatcherQueueForCurrentThread(IDispatcherQueueController_CM **dispatcherQueueController)
{
    if (!dispatcherQueueController || !tt_mem_writable(dispatcherQueueController, sizeof(*dispatcherQueueController)))
        return E_POINTER;
    DispatcherQueueOptions_ opts = {};
    opts.dwSize = sizeof(opts);
    opts.threadType = DQTYPE_CURRENT_;
    opts.apartmentType = DQTAT_NONE_;
    return create_dq_controller_impl(opts, dispatcherQueueController);
}

static WINAPI HRESULT tt_GetDispatcherQueueForCurrentThread(IDispatcherQueue_CM **result)
{
    dq_drain_retired_all();
    if (!result || !tt_mem_writable(result, sizeof(*result)) ||
        !tt_poke(result, (IDispatcherQueue_CM *)nullptr))
        return E_POINTER;
    DWORD tid = cm_current_tid();
    DispatcherQueueImpl *q = nullptr;
    tt::ScopedLock lk2(g_dq_table_lock);
    for (const auto &p : g_tid_queues) {
        if (p.first == tid) { if (p.second->try_addref()) q = p.second; break; }
    }
    lk2.unlock();
    if (!tt_poke(result, static_cast<IDispatcherQueue_CM *>(q))) {
        if (q) q->Release();
        return E_POINTER;
    }
    return S_OK;
}

/* CoreUI session & endpoint objects backed by DispatcherQueueImpl message-queue loop */
class CoreUISessionImpl;
class CoreUIEndpointImpl;

pthread_mutex_t g_coreui_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<std::pair<DWORD, CoreUISessionImpl *>> g_tid_coreui;
std::unordered_set<void *> g_coreui_sessions;
std::unordered_set<void *> g_coreui_endpoints;

class CoreUISessionImpl final : public IUnknown {
    std::atomic<LONG> refs_{ 1 };
    DWORD tid_ = 0;
    DWORD flags_ = 0;
    DispatcherQueueImpl *queue_ = nullptr;
    IDispatcherQueueController_CM *ctrl_ = nullptr;
    bool published_ = false;
    bool registered_ = false;
    static void destroy(void *p)
    {
        auto *self = static_cast<CoreUISessionImpl *>(p);
        if (!self) return;
        if (self->published_) {
            self->published_ = false;
            tt::ScopedLock lk2(g_coreui_lock);
            g_coreui_sessions.erase(self);
            if (self->registered_) {
                self->registered_ = false;
                for (auto it = g_tid_coreui.begin(); it != g_tid_coreui.end();) {
                    if (it->second == self) it = g_tid_coreui.erase(it);
                    else ++it;
                }
            }
        }
        if (!tt_unwind_ending && (self->ctrl_ || self->queue_)) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (self->ctrl_ && (self->flags_ & 1u)) {
                self->flags_ &= ~1u;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                IAsyncAction_CM *act = nullptr;
                if (self->ctrl_->ShutdownQueueAsync(&act) == S_OK && act) act->Release();
            }
            if (IDispatcherQueueController_CM *c = self->ctrl_) {
                self->ctrl_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                c->Release();
            }
            if (DispatcherQueueImpl *q = self->queue_) {
                self->queue_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                q->Release();
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(CoreUISessionImpl *p) { destroy(p); }
public:
    CoreUISessionImpl(DWORD tid, DWORD flags, DispatcherQueueImpl *q, IDispatcherQueueController_CM *c)
        : tid_(tid), flags_(flags), queue_(q), ctrl_(c)
    {
        if (queue_) queue_->AddRef();
        if (ctrl_) ctrl_->AddRef();
    }
    bool publish()
    {
        tt::ScopedLock lk2(g_coreui_lock);
        if (tid_ && !tt::try_vec_grow(g_tid_coreui, g_tid_coreui.size() + 1)) return false;
        if (!tt::try_hash_insert_probe(g_coreui_sessions)) return false;
        g_coreui_sessions.insert(this);
        published_ = true;
        if (tid_) { g_tid_coreui.push_back({ tid_, this }); registered_ = true; }
        return true;
    }
    ~CoreUISessionImpl() = default;
    bool try_addref()
    {
        LONG cur = refs_.load(std::memory_order_acquire);
        while (cur > 0) {
            if (refs_.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
                return true;
        }
        return false;
    }
    void wake_dispatcher()
    {
        if (!queue_) return;
        HWND hw = nullptr;
        tt::ScopedLock lk2(g_dq_table_lock);
        for (const auto &p : g_hwnd_queues) {
            if (p.second == queue_) { hw = p.first; break; }
        }
        lk2.unlock();
        if (hw) cm_post_message(hw, WM_DQ_WAKE_, 0, 0);
    }
    DWORD flags() const { return flags_; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IAgileObject) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IUnknown *>(this), static_cast<IUnknown *>(this));
        }
        if ((g == IID_IDispatcherQueue_CM || g == IID_IDispatcherQueue2_CM || g == IID_IInspectable) && queue_)
            return queue_->QueryInterface(g, out);
        if (g == IID_IDispatcherQueueController_CM && ctrl_)
            return ctrl_->QueryInterface(g, out);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs_.fetch_add(1, std::memory_order_acq_rel) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }
};

class CoreUIEndpointImpl final : public IUnknown {
    std::atomic<LONG> refs_{ 1 };
    CoreUISessionImpl *session_ = nullptr;
    DWORD priority_ = 0;
    bool conversation_ = false;
    bool published_ = false;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::deque<std::vector<BYTE>> msgs_;
    static void destroy(void *p)
    {
        auto *self = static_cast<CoreUIEndpointImpl *>(p);
        if (!self) return;
        if (self->published_) {
            self->published_ = false;
            tt::ScopedLock lk2(g_coreui_lock);
            g_coreui_endpoints.erase(self);
        }
        if (!tt_unwind_ending && self->session_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            CoreUISessionImpl *s = self->session_;
            self->session_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            s->Release();
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(CoreUIEndpointImpl *p) { destroy(p); }
public:
    CoreUIEndpointImpl(CoreUISessionImpl *s, DWORD prio, bool conv)
        : session_(s), priority_(prio), conversation_(conv)
    {
        if (session_) session_->AddRef();
    }
    bool publish()
    {
        tt::ScopedLock lk2(g_coreui_lock);
        if (!tt::try_hash_insert_probe(g_coreui_endpoints)) return false;
        g_coreui_endpoints.insert(this);
        published_ = true;
        return true;
    }
    ~CoreUIEndpointImpl()
    {
        pthread_mutex_destroy(&lock_);
    }
    bool try_addref()
    {
        LONG cur = refs_.load(std::memory_order_acquire);
        while (cur > 0) {
            if (refs_.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
                return true;
        }
        return false;
    }
    HRESULT enqueue(const void *data, DWORD size)
    {
        if (size && (!data || !tt_mem_readable(data, size))) return E_POINTER;
        std::vector<BYTE> msg;
        if (size) {
            if (!tt::try_vec_grow(msg, size)) return E_OUTOFMEMORY;
            msg.resize(size);
            if (!tt_probe_peek_copy(msg.data(), data, size)) return E_POINTER;
        }
        tt::ScopedLock lk2(lock_);
        if (!cm_deque_can_push(msgs_)) return E_OUTOFMEMORY;
        msgs_.push_back(std::move(msg));
        lk2.unlock();
        if (session_) session_->wake_dispatcher();
        return S_OK;
    }
    HRESULT dequeue(void *buf, DWORD buf_sz, DWORD *bytes_out)
    {
        if (bytes_out && !tt_mem_writable(bytes_out, sizeof(*bytes_out))) return E_POINTER;
        if (buf_sz && (!buf || !tt_mem_writable(buf, buf_sz))) return E_POINTER;
        std::vector<BYTE> msg;
        bool have = false;
        tt::ScopedLock lk2(lock_);
        if (!msgs_.empty()) {
            if (msgs_.front().size() > buf_sz) {
                DWORD need = (DWORD)msgs_.front().size();
                lk2.unlock();
                if (bytes_out) tt_probe_poke_copy(bytes_out, &need, sizeof need);
                return (HRESULT)0x8007007Au; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
            }
            msg = std::move(msgs_.front());
            msgs_.pop_front();
            have = true;
        }
        lk2.unlock();
        if (!have) {
            DWORD z = 0;
            if (bytes_out && !tt_probe_poke_copy(bytes_out, &z, sizeof z)) return E_POINTER;
            return S_FALSE;
        }
        if (!msg.empty() && !tt_probe_poke_copy(buf, msg.data(), msg.size())) return E_POINTER;
        DWORD n = (DWORD)msg.size();
        if (bytes_out && !tt_probe_poke_copy(bytes_out, &n, sizeof n)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IAgileObject) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IUnknown *>(this), static_cast<IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs_.fetch_add(1, std::memory_order_acq_rel) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }
};

CoreUISessionImpl *coreui_ref_session(void *p)
{
    if (!p) return nullptr;
    CoreUISessionImpl *s = nullptr;
    tt::ScopedLock lk2(g_coreui_lock);
    if (g_coreui_sessions.count(p)) {
        auto *cand = static_cast<CoreUISessionImpl *>(p);
        if (cand->try_addref()) s = cand;
    }
    lk2.unlock();
    return s;
}

CoreUIEndpointImpl *coreui_ref_endpoint(void *p)
{
    if (!p) return nullptr;
    CoreUIEndpointImpl *e = nullptr;
    tt::ScopedLock lk2(g_coreui_lock);
    if (g_coreui_endpoints.count(p)) {
        auto *cand = static_cast<CoreUIEndpointImpl *>(p);
        if (cand->try_addref()) e = cand;
    }
    lk2.unlock();
    return e;
}

HRESULT coreui_create_impl(DWORD flags, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
    if (flags & ~0x0000FFFFu) return E_INVALIDARG;
    DWORD tid = cm_current_tid();
    DispatcherQueueImpl *q = nullptr;
    IDispatcherQueueController_CM *ctrl = nullptr;
    if (flags & 1u) {
        DispatcherQueueOptions_ opts = { sizeof(opts), DQTYPE_DEDICATED_, DQTAT_STA_ };
        HRESULT hr = create_dq_controller_impl(opts, &ctrl);
        if (hr < 0) return hr;
        IDispatcherQueue_CM *iq = nullptr;
        if (ctrl->get_DispatcherQueue(&iq) == S_OK && iq) {
            q = static_cast<DispatcherQueueImpl *>(iq);
        }
    } else {
        tt::ScopedLock lk2(g_dq_table_lock);
        for (const auto &p : g_tid_queues) {
            if (p.first == tid && p.second->try_addref()) { q = p.second; break; }
        }
        lk2.unlock();
        if (!q) {
            DispatcherQueueOptions_ opts = { sizeof(opts), DQTYPE_CURRENT_, DQTAT_NONE_ };
            HRESULT hr = create_dq_controller_impl(opts, &ctrl);
            if (hr < 0) return hr;
            IDispatcherQueue_CM *iq = nullptr;
            if (ctrl->get_DispatcherQueue(&iq) == S_OK && iq) {
                q = static_cast<DispatcherQueueImpl *>(iq);
            }
        }
    }
    auto *sess = new (std::nothrow) CoreUISessionImpl((flags & 1u) ? 0 : tid, flags, q, ctrl);
    if (q) q->Release();
    if (ctrl) ctrl->Release();
    if (!sess) return E_OUTOFMEMORY;
    if (!sess->publish()) { sess->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IUnknown *>(sess)))) {
        sess->Release();
        return E_POINTER;
    }
    return S_OK;
}

/* CoreUICall* CDECL varargs messaging entry points (undecorated in libcoremessaging.a).
 * Backed by CoreUISessionImpl / CoreUIEndpointImpl over the DispatcherQueue message loop. */
static CDECL HRESULT tt_CoreUICallComputeMaximumMessageSize(void *a1, ...)
{
    if (!a1) return E_INVALIDARG;
    if (!tt_mem_readable(a1, sizeof(DWORD))) return E_POINTER;
    CoreUIEndpointImpl *ep = coreui_ref_endpoint(a1);
    CoreUISessionImpl *sess = ep ? nullptr : coreui_ref_session(a1);
    if (!ep && !sess) return E_NOTIMPL;
    if (ep) ep->Release();
    if (sess) sess->Release();
    tt_va_list ap;
    tt_va_start(ap, a1);
    DWORD hint = va_arg(ap, DWORD);
    DWORD *out_max = va_arg(ap, DWORD *);
    tt_va_end(ap);
    if (!out_max || !tt_mem_writable(out_max, sizeof(*out_max))) return E_POINTER;
    DWORD sz = hint > 65536u ? hint : 65536u;
    sz = (sz + 7u) & ~7u;
    if (sz < hint) sz = hint;
    return tt_poke_copy(out_max, &sz, sizeof sz) ? S_OK : E_POINTER;
}
static CDECL HRESULT tt_CoreUICallCreateConversationHost(void *a1, ...)
{
    if (!a1) return E_INVALIDARG;
    if (!tt_mem_readable(a1, sizeof(void *))) return E_POINTER;
    CoreUISessionImpl *sess = coreui_ref_session(a1);
    if (!sess) return E_NOTIMPL;
    tt_va_list ap;
    tt_va_start(ap, a1);
    void **out = va_arg(ap, void **);
    tt_va_end(ap);
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) { sess->Release(); return E_POINTER; }
    constexpr size_t ep_probe = sizeof(CoreUIEndpointImpl) + 512u + 32u * sizeof(void *);
    auto *ep = tt::try_alloc_probe(ep_probe) ? new (std::nothrow) CoreUIEndpointImpl(sess, 0, true) : nullptr;
    sess->Release();
    if (!ep) return E_OUTOFMEMORY;
    if (!ep->publish()) { ep->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IUnknown *>(ep)))) {
        ep->Release();
        return E_POINTER;
    }
    return S_OK;
}
static CDECL HRESULT tt_CoreUICallCreateEndpointHost(void *a1, ...)
{
    if (!a1) return E_INVALIDARG;
    if (!tt_mem_readable(a1, sizeof(void *))) return E_POINTER;
    CoreUISessionImpl *sess = coreui_ref_session(a1);
    if (!sess) return E_NOTIMPL;
    tt_va_list ap;
    tt_va_start(ap, a1);
    void **out = va_arg(ap, void **);
    tt_va_end(ap);
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) { sess->Release(); return E_POINTER; }
    constexpr size_t ep_probe = sizeof(CoreUIEndpointImpl) + 512u + 32u * sizeof(void *);
    auto *ep = tt::try_alloc_probe(ep_probe) ? new (std::nothrow) CoreUIEndpointImpl(sess, 0, false) : nullptr;
    sess->Release();
    if (!ep) return E_OUTOFMEMORY;
    if (!ep->publish()) { ep->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IUnknown *>(ep)))) {
        ep->Release();
        return E_POINTER;
    }
    return S_OK;
}
static CDECL HRESULT tt_CoreUICallCreateEndpointHostWithSendPriority(void *a1, ...)
{
    if (!a1) return E_INVALIDARG;
    if (!tt_mem_readable(a1, sizeof(void *))) return E_POINTER;
    CoreUISessionImpl *sess = coreui_ref_session(a1);
    if (!sess) return E_NOTIMPL;
    tt_va_list ap;
    tt_va_start(ap, a1);
    DWORD prio = va_arg(ap, DWORD);
    void **out = va_arg(ap, void **);
    tt_va_end(ap);
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) { sess->Release(); return E_POINTER; }
    constexpr size_t ep_probe = sizeof(CoreUIEndpointImpl) + 512u + 32u * sizeof(void *);
    auto *ep = tt::try_alloc_probe(ep_probe) ? new (std::nothrow) CoreUIEndpointImpl(sess, prio, false) : nullptr;
    sess->Release();
    if (!ep) return E_OUTOFMEMORY;
    if (!ep->publish()) { ep->Release(); return E_OUTOFMEMORY; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IUnknown *>(ep)))) {
        ep->Release();
        return E_POINTER;
    }
    return S_OK;
}
static CDECL TT_NOSP HRESULT tt_CoreUICallGetAddressOfParameterInBuffer(void *a1, ...)
{
    if (!a1) return E_INVALIDARG;
    if (!tt_mem_readable(a1, sizeof(DWORD))) return E_POINTER;
    tt_va_list ap;
    tt_va_start(ap, a1);
    DWORD offset = va_arg(ap, DWORD);
    void **out_addr = va_arg(ap, void **);
    tt_va_end(ap);
    if (!out_addr) return E_POINTER;
    if (!tt_mem_writable(out_addr, sizeof(*out_addr))) return E_NOTIMPL;
    uintptr_t base = (uintptr_t)a1, res = 0;
    if (__builtin_add_overflow(base, (uintptr_t)offset, &res)) return E_INVALIDARG;
    void *ptr = (void *)res;
    return tt_poke_copy(out_addr, &ptr, sizeof ptr) ? S_OK : E_POINTER;
}
static CDECL HRESULT tt_CoreUICallReceive(void *a1, ...)
{
    if (!a1) return E_INVALIDARG;
    if (!tt_mem_readable(a1, sizeof(void *))) return E_POINTER;
    CoreUIEndpointImpl *ep = coreui_ref_endpoint(a1);
    if (!ep) return E_NOTIMPL;
    tt_va_list ap;
    tt_va_start(ap, a1);
    void *buf = va_arg(ap, void *);
    DWORD buf_sz = va_arg(ap, DWORD);
    DWORD *bytes_out = va_arg(ap, DWORD *);
    tt_va_end(ap);
    HRESULT hr = ep->dequeue(buf, buf_sz, bytes_out);
    ep->Release();
    return hr;
}
static CDECL HRESULT tt_CoreUICallSend(void *a1, ...)
{
    if (!a1) return E_INVALIDARG;
    if (!tt_mem_readable(a1, sizeof(void *))) return E_POINTER;
    CoreUIEndpointImpl *ep = coreui_ref_endpoint(a1);
    if (!ep) return E_NOTIMPL;
    tt_va_list ap;
    tt_va_start(ap, a1);
    const void *data = va_arg(ap, const void *);
    DWORD size = va_arg(ap, DWORD);
    tt_va_end(ap);
    HRESULT hr = ep->enqueue(data, size);
    ep->Release();
    return hr;
}
static CDECL HRESULT tt_CoreUICallSendVaList(void *a1, ...)
{
    if (!a1) return E_INVALIDARG;
    if (!tt_mem_readable(a1, sizeof(void *))) return E_POINTER;
    CoreUIEndpointImpl *ep = coreui_ref_endpoint(a1);
    if (!ep) return E_NOTIMPL;
    tt_va_list ap;
    tt_va_start(ap, a1);
    const void *data = va_arg(ap, const void *);
    DWORD size = va_arg(ap, DWORD);
    tt_va_end(ap);
    HRESULT hr = ep->enqueue(data, size);
    ep->Release();
    return hr;
}

/* CoreUI* WINAPI entry points (exact libcoremessaging.a @N) */
static DWORD g_coreui_user_integration_flags = 0;

static WINAPI HRESULT tt_CoreUIConfigureTestHost(void) { return S_OK; }
static WINAPI HRESULT tt_CoreUIConfigureUserIntegration(DWORD flags)
{
    if (flags & ~0x0000FFFFu) return E_INVALIDARG;
    __atomic_store_n(&g_coreui_user_integration_flags, flags, __ATOMIC_RELEASE);
    return S_OK;
}
static WINAPI HRESULT tt_CoreUICreate(void **out)
{
    return coreui_create_impl(0, out);
}
static WINAPI HRESULT tt_CoreUICreateAnonymousStream(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    typedef HRESULT (WINAPI *cs_t)(HANDLE, BOOL, void **);
    auto fn = CM_API("ole32", "CreateStreamOnHGlobal", cs_t);
    if (!fn) return E_FAIL;
    return fn(nullptr, TRUE, out);
}
static WINAPI HRESULT tt_CoreUICreateEx(DWORD flags, void **out)
{
    return coreui_create_impl(flags, out);
}
/* the CoreMessaging test registrar ships only in Windows test builds; CoreUIRouteToTestRegistrar fails the same way */
static WINAPI HRESULT tt_CoreUIInitializeTestService(void *a1, void *a2, void *a3)
{
    if (a3) {
        if (!tt_mem_writable(a3, sizeof(void *))) return E_POINTER;
        *(void **)a3 = nullptr;
    }
    if (a1 && !tt_mem_readable(a1, sizeof(WCHAR))) return E_INVALIDARG;
    if (a2 && !tt_mem_readable(a2, sizeof(void *))) return E_INVALIDARG;
    return E_NOTIMPL;
}
static WINAPI HRESULT tt_CoreUIOpenExisting(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
    DWORD tid = cm_current_tid();
    CoreUISessionImpl *s = nullptr;
    tt::ScopedLock lk2(g_coreui_lock);
    for (auto it = g_tid_coreui.rbegin(); it != g_tid_coreui.rend(); ++it) {
        if (it->first == tid && it->second->try_addref()) { s = it->second; break; }
    }
    lk2.unlock();
    if (!s) return coreui_create_impl(0, out);
    if (!tt_poke(out, static_cast<void *>(static_cast<IUnknown *>(s)))) {
        s->Release();
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_CoreUIRouteToTestRegistrar(void *a1, void *a2)
{
    if (a2) {
        if (!tt_mem_writable(a2, sizeof(void *))) return E_POINTER;
        *(void **)a2 = nullptr;
    }
    if (a1 && !tt_mem_readable(a1, sizeof(WCHAR))) return E_INVALIDARG;
    return E_NOTIMPL;
}
static WINAPI HRESULT tt_CoreUIUninitializeTestService(void) { return S_OK; }

/* Msg* shared buffer/blob/string helpers (exact libcoremessaging.a @N) */
static WINAPI HRESULT tt_MsgRelease(void *msg);

static WINAPI HRESULT tt_MsgBlobCreateShared(const void *data, DWORD size, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
    if (size && (!data || !tt_mem_readable(data, size))) return E_INVALIDARG;
    tt::Malloc<BYTE> buf(size ? (BYTE *)malloc(size) : nullptr);
    if (size && !buf) return E_OUTOFMEMORY;
    if (size && !tt_peek_copy(buf.get(), data, size)) return E_INVALIDARG;
    auto *b = new (std::nothrow) MsgSharedBuf(buf.get(), size);
    if (!b) return E_OUTOFMEMORY;
    buf.release();
    {
        tt::ScopedLock lk2(g_msg_lock);
        if (!tt::try_vec_grow(g_msg_bufs, g_msg_bufs.size() + 1u)) {
            lk2.unlock();
            delete b;
            return E_OUTOFMEMORY;
        }
        g_msg_bufs.push_back(b);
    }
    if (!tt_poke(out, (void *)b)) {
        tt_MsgRelease(b);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MsgBlobCreateStack(void *buf, DWORD buf_sz, const void *data, DWORD size)
{
    if (!buf || !tt_mem_writable(buf, buf_sz)) return E_POINTER;
    if (size && (!data || !tt_mem_readable(data, size))) return E_INVALIDARG;
    if (size > buf_sz) return E_INVALIDARG;
    if (size) memcpy(buf, data, size);
    return S_OK;
}

static WINAPI HRESULT tt_MsgBufferShare(void *msg, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
    if (!msg) return E_INVALIDARG;
    tt::ScopedLock lk2(g_msg_lock);
    bool found = false;
    for (auto *b : g_msg_bufs) {
        if ((void *)b == msg) { b->refs.fetch_add(1, std::memory_order_relaxed); found = true; break; }
    }
    lk2.unlock();
    if (!found) return E_INVALIDARG;
    if (!tt_poke(out, msg)) {
        tt_MsgRelease(msg);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MsgRelease(void *msg)
{
    if (!msg) return S_OK;
    MsgSharedBuf *del = nullptr;
    tt::ScopedLock lk2(g_msg_lock);
    for (auto it = g_msg_bufs.begin(); it != g_msg_bufs.end(); ++it) {
        if ((void *)(*it) == msg) {
            if ((*it)->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                del = *it;
                g_msg_bufs.erase(it);
            }
            break;
        }
    }
    lk2.unlock();
    delete del;
    return S_OK;
}

static WINAPI HRESULT tt_MsgStringCreateShared(const WCHAR *str, DWORD cch, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
    size_t bytes = 0, total = 0;
    if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) ||
        !tt::checked_add(bytes, sizeof(WCHAR), &total))
        return E_OUTOFMEMORY;
    if (bytes && (!str || !tt_mem_readable(str, bytes))) return E_INVALIDARG;
    tt::Malloc<BYTE> buf((BYTE *)malloc(total));
    if (!buf) return E_OUTOFMEMORY;
    if (bytes && !tt_peek_copy(buf.get(), str, bytes)) return E_INVALIDARG;
    memset(buf.get() + bytes, 0, sizeof(WCHAR));
    auto *b = new (std::nothrow) MsgSharedBuf(buf.get(), total);
    if (!b) return E_OUTOFMEMORY;
    buf.release();
    {
        tt::ScopedLock lk2(g_msg_lock);
        if (!tt::try_vec_grow(g_msg_bufs, g_msg_bufs.size() + 1u)) {
            lk2.unlock();
            delete b;
            return E_OUTOFMEMORY;
        }
        g_msg_bufs.push_back(b);
    }
    if (!tt_poke(out, (void *)b)) {
        tt_MsgRelease(b);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MsgStringCreateStack(void *buf, DWORD buf_sz, const WCHAR *str, DWORD cch)
{
    if (!buf || !tt_mem_writable(buf, buf_sz)) return E_POINTER;
    if (buf_sz < sizeof(WCHAR) || cch > (buf_sz - sizeof(WCHAR)) / sizeof(WCHAR)) return E_INVALIDARG;
    size_t bytes = (size_t)cch * sizeof(WCHAR);
    if (bytes && (!str || !tt_mem_readable(str, bytes))) return E_INVALIDARG;
    if (bytes) memcpy(buf, str, bytes);
    memset((BYTE *)buf + bytes, 0, sizeof(WCHAR));
    return S_OK;
}

/* CoreMessagingRegistrar, a svchost service: the SCM runs ServiceMain, which
 * reports SERVICE_RUNNING and returns; the control handler reports SERVICE_STOPPED on stop or shutdown. */
static void *g_cm_svc_status;

static void cm_svc_report(DWORD state)
{
    auto set_stat = CM_API("advapi32", "SetServiceStatus", BOOL (WINAPI *)(void *, const DWORD *));
    void *h = __atomic_load_n(&g_cm_svc_status, __ATOMIC_ACQUIRE);
    /* SERVICE_STATUS: WIN32_SHARE_PROCESS, state, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN while running */
    DWORD st[7] = { 0x20, state, state == 4 ? 5u : 0u, 0, 0, 0, 0 };
    if (set_stat && h) set_stat(h, st);
}
static WINAPI DWORD cm_svc_ctrl(DWORD ctrl, DWORD, void *, void *)
{
    if (ctrl == 1 /* STOP */ || ctrl == 5 /* SHUTDOWN */) { cm_svc_report(1 /* SERVICE_STOPPED */); return 0; }
    return ctrl == 4 /* INTERROGATE */ ? 0 : 120 /* ERROR_CALL_NOT_IMPLEMENTED */;
}
static WINAPI void tt_cm_ServiceMain(DWORD argc, LPWSTR *argv)
{
    const WCHAR *name = (const WCHAR *)u"CoreMessagingRegistrar";
    if (argc) {
        void *arg0p = nullptr;
        size_t n = 0;
        if (!argv || !tt_peek_ptr(argv, &arg0p) || !arg0p || !tt_peek_len((const WCHAR *)arg0p, &n) || !n) return;
        name = (const WCHAR *)arg0p;
    }
    auto reg_ctrl = CM_API("advapi32", "RegisterServiceCtrlHandlerExW", void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *));
    void *h = reg_ctrl ? reg_ctrl(name, cm_svc_ctrl, nullptr) : nullptr;
    if (!h) return;   /* not started by the SCM: nothing to run */
    __atomic_store_n(&g_cm_svc_status, h, __ATOMIC_RELEASE);
    cm_svc_report(4 /* SERVICE_RUNNING */);
}
/* SvchostPushServiceGlobals: store the validated SVCHOST_GLOBAL_DATA pointer for CoreMessagingRegistrar */
static void *g_cm_svchost_globals = nullptr;
static WINAPI void tt_cm_SvchostPushServiceGlobals(void *globals)
{
    if (globals && !tt_mem_readable(globals, sizeof(void *))) return;
    __atomic_store_n(&g_cm_svchost_globals, globals, __ATOMIC_RELEASE);
}

static WINAPI HRESULT tt_cm_DllCanUnloadNow() { return S_FALSE; }

static WINAPI HRESULT tt_cm_DllGetActivationFactory(HSTRING activatableClassId, tt::IActivationFactory **factory)
{
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    if (!activatableClassId) return E_INVALIDARG;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(activatableClassId, &len);
    if (!buf || !len) return E_INVALIDARG;
    static const char16_t k_dq[] = u"Windows.System.DispatcherQueue";
    static const char16_t k_dqc[] = u"Windows.System.DispatcherQueueController";
    if (len == (sizeof(k_dq) / sizeof(char16_t) - 1) && !memcmp(buf, k_dq, len * sizeof(WCHAR)))
        return dq_factory(IID_IActivationFactory, (void **)factory);
    if (len == (sizeof(k_dqc) / sizeof(char16_t) - 1) && !memcmp(buf, k_dqc, len * sizeof(WCHAR)))
        return dqc_factory(IID_IActivationFactory, (void **)factory);
    return CLASS_E_CLASSNOTAVAILABLE_CM_;
}

/* ================================================================== twinapi.appcore.dll exports */

static WINAPI HRESULT tt_ta_DllCanUnloadNow() { return S_FALSE; }

static WINAPI HRESULT tt_ta_DllGetActivationFactory(HSTRING activatableClassId, tt::IActivationFactory **factory)
{
    if (!factory || !tt_mem_writable(factory, sizeof(void *))) return E_POINTER;
    *factory = nullptr;
    if (!activatableClassId) return E_INVALIDARG;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(activatableClassId, &len);
    if (!buf || !len) return E_INVALIDARG;
    static const char16_t *const kTaClasses[] = {
        u"Windows.System.UserProfile.AdvertisingManager",
        u"Windows.System.Profile.AnalyticsInfo",
        u"Windows.UI.ViewManagement.ApplicationView",
        u"Windows.ApplicationModel.Core.CoreApplication",
        u"Windows.ApplicationModel.DataTransfer.DataTransferManager",
        u"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation",
    };
    for (const char16_t *cls : kTaClasses) {
        size_t clen = 0;
        while (cls[clen]) clen++;
        if (len == clen && !memcmp(buf, cls, clen * sizeof(WCHAR))) {
            auto ro_af = CM_API("combase", "RoGetActivationFactory", HRESULT (WINAPI *)(HSTRING, const GUID *, void **));
            if (!ro_af) return CLASS_E_CLASSNOTAVAILABLE_CM_;
            HRESULT hr = ro_af(activatableClassId, &IID_IActivationFactory, (void **)factory);
            return hr == REGDB_E_CLASSNOTREG ? CLASS_E_CLASSNOTAVAILABLE_CM_ : hr;
        }
    }
    return CLASS_E_CLASSNOTAVAILABLE_CM_;
}

static WINAPI HRESULT tt_ta_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return CLASS_E_CLASSNOTAVAILABLE_CM_;
}

static WINAPI void tt_UnregisterAppStateChangeNotification(void *registration);
static WINAPI void tt_UnregisterAppConstrainedChangeNotification(void *registration);

static WINAPI ULONG tt_RegisterAppStateChangeNotification(void *routine, void *context, void **registration)
{
    if (!registration || !tt_mem_writable(registration, sizeof(*registration)) ||
        !tt_poke(registration, (void *)nullptr))
        return 87 /* ERROR_INVALID_PARAMETER */;
    if (!routine) return 87 /* ERROR_INVALID_PARAMETER */;
    tt::ScopedLock lk2(g_appstate_lock);
    if (!tt::try_vec_grow(g_appstate_regs, g_appstate_regs.size() + 1u))
        return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    uintptr_t h = g_appstate_next++;
    if (g_appstate_next == 0) g_appstate_next = 0x41530001u;
    g_appstate_regs.push_back({ (void *)h, routine, context });
    lk2.unlock();
    if (!tt_poke(registration, (void *)h)) {
        tt_UnregisterAppStateChangeNotification((void *)h);
        return 87 /* ERROR_INVALID_PARAMETER */;
    }
    return 0 /* ERROR_SUCCESS */;
}

static WINAPI void tt_UnregisterAppStateChangeNotification(void *registration)
{
    if (!registration) return;
    tt::ScopedLock lk2(g_appstate_lock);
    for (auto it = g_appstate_regs.begin(); it != g_appstate_regs.end(); ++it) {
        if (it->handle == registration) {
            g_appstate_regs.erase(it);
            break;
        }
    }
    lk2.unlock();
}

static WINAPI ULONG tt_RegisterAppConstrainedChangeNotification(void *routine, void *context, void **registration)
{
    if (!registration || !tt_mem_writable(registration, sizeof(*registration)) ||
        !tt_poke(registration, (void *)nullptr))
        return 87 /* ERROR_INVALID_PARAMETER */;
    if (!routine) return 87 /* ERROR_INVALID_PARAMETER */;
    tt::ScopedLock lk2(g_appconstrain_lock);
    if (!tt::try_vec_grow(g_appconstrain_regs, g_appconstrain_regs.size() + 1u))
        return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    uintptr_t h = g_appconstrain_next++;
    if (g_appconstrain_next == 0) g_appconstrain_next = 0x41430001u;
    g_appconstrain_regs.push_back({ (void *)h, routine, context });
    lk2.unlock();
    if (!tt_poke(registration, (void *)h)) {
        tt_UnregisterAppConstrainedChangeNotification((void *)h);
        return 87 /* ERROR_INVALID_PARAMETER */;
    }
    return 0 /* ERROR_SUCCESS */;
}

static WINAPI void tt_UnregisterAppConstrainedChangeNotification(void *registration)
{
    if (!registration) return;
    tt::ScopedLock lk2(g_appconstrain_lock);
    for (auto it = g_appconstrain_regs.begin(); it != g_appconstrain_regs.end(); ++it) {
        if (it->handle == registration) {
            g_appconstrain_regs.erase(it);
            break;
        }
    }
    lk2.unlock();
}

/* ---- twinapi.appcore.dll Bi* & Psm* complete surface (120 exports -> 124/124) ---- */

bool tt_privilege_held(DWORD luid);      /* security.cpp */

/* Bi* and Psm* are client stubs of the BrokerInfrastructure and Process State Manager servers. Titania hosts no
 * packaged applications and no broker work items, so package, PSM-key and work-item lookups fail with
 * STATUS_NOT_FOUND (as PsmQueryApplicationInformation and BiPtQueryWorkItem report). The session, user and
 * package lifecycle calls are system-only: the broker refuses callers without SeTcbPrivilege. */
constexpr NTSTATUS BI_INVALID_PARAMETER = (NTSTATUS)0xC000000D;
constexpr NTSTATUS BI_INVALID_HANDLE = (NTSTATUS)0xC0000008;
constexpr NTSTATUS BI_ACCESS_DENIED = (NTSTATUS)0xC0000022;
constexpr NTSTATUS BI_NOT_FOUND = (NTSTATUS)0xC0000225;

static bool bi_str_ok(const WCHAR *s)
{
    std::u16string snap;
    return s && tt_peek_guest_wstr(s, snap) && !snap.empty();
}
static bool bi_sid_ok(const void *sid)   /* SID: Revision 1, at most 15 sub-authorities */
{
    BYTE hdr[8];
    if (!sid || !tt_peek_copy(hdr, sid, sizeof(hdr))) return false;
    return hdr[0] == 1 && hdr[1] <= 15 && tt_mem_readable(sid, 8u + 4u * hdr[1]);
}
static bool bi_guid_ok(const GUID *id) { return id && tt_mem_readable(id, sizeof(*id)); }
static bool bi_data_ok(const void *data, DWORD len) { return !len || (data && tt_mem_readable(data, len)); }
static NTSTATUS bi_system_only() { return tt_privilege_enabled(7 /* SeTcbPrivilege */) ? 0 : BI_ACCESS_DENIED; }
/* a package-targeted lifecycle call: valid arguments, a system caller, then the (absent) package */
static NTSTATUS bi_package_call(const void *sid, bool need_sid, const WCHAR *pkg)
{
    if ((need_sid && !bi_sid_ok(sid)) || !bi_str_ok(pkg)) return BI_INVALID_PARAMETER;
    NTSTATUS st = bi_system_only();
    return st ? st : BI_NOT_FOUND;
}
/* a user lifecycle notification or policy list from the system: nothing in Titania's broker depends on it */
static NTSTATUS bi_user_call(const void *sid)
{
    if (!bi_sid_ok(sid)) return BI_INVALID_PARAMETER;
    return bi_system_only();
}
/* a session notification from the system: session 0 (services) or the console's session */
static WINAPI NTSTATUS bi_session_call(DWORD session_id)
{
    NTSTATUS st = bi_system_only();
    if (st) return st;
    auto console = CM_API("kernel32", "WTSGetActiveConsoleSessionId", DWORD (WINAPI *)(void));
    return session_id == 0 || (console && session_id == console()) ? 0 : (NTSTATUS)0xC00A0015 /* STATUS_CTX_WINSTATION_NOT_FOUND */;
}
static NTSTATUS bi_work_item(const GUID *id) { return bi_guid_ok(id) ? BI_NOT_FOUND : BI_INVALID_PARAMETER; }
/* a PSM application key or work-item reference: none exists in Titania */
static NTSTATUS bi_lookup(const void *key) { return key ? BI_NOT_FOUND : BI_INVALID_PARAMETER; }
/* an event BiPtCreateEvent made: Data1 = its number, Data2 = 'BI' */
static bool bi_event_known_locked(const GUID &g)
{
    if (g.d2 != 0x4249) return false;
    for (uintptr_t n : g_bi_evts)
        if ((DWORD)n == g.d1) return true;
    return false;
}
static NTSTATUS bi_signal(const GUID *id, const void *data, DWORD len)
{
    GUID g;
    if (!id || !tt_peek_copy(&g, id, sizeof(g)) || !bi_data_ok(data, len)) return BI_INVALID_PARAMETER;
    tt::ScopedLock lk2(g_bi_psm_lock);
    bool known = bi_event_known_locked(g);
    lk2.unlock();
    return known ? 0 : BI_NOT_FOUND;   /* no work item subscribes in Titania: the signal reaches nobody */
}

/* shutdown is open to a caller whose token holds SeShutdownPrivilege (ExitWindowsEx enables it on demand) */
static WINAPI HRESULT tt_ValidateSystemShutdown(DWORD flags)
{
    (void)flags;
    return tt_privilege_held(19 /* SeShutdownPrivilege */) ? S_OK : (HRESULT)0x80070522 /* ERROR_PRIVILEGE_NOT_HELD */;
}

/* Bi* Background Infrastructure APIs */
static WINAPI void tt_BiPlmFreeMemory(void *p)
{
    if (!p) return;
    bool owned = false;
    tt::ScopedLock lk2(g_bi_psm_lock);
    for (auto it = g_bi_allocs.begin(); it != g_bi_allocs.end(); ++it) {
        if (*it == p) { g_bi_allocs.erase(it); owned = true; break; }
    }
    lk2.unlock();
    if (owned) tt_heap_free(p);
}
static WINAPI void tt_BiPtFreeMemory(void *p) { tt_BiPlmFreeMemory(p); }

static WINAPI TT_NOSP DWORD tt_BiGetCancellationTimeoutInMs(DWORD *out_ms)
{
    if (!out_ms || !tt_mem_writable(out_ms, sizeof(*out_ms))) {
        cm_raise_av(1, out_ms);
        return 87 /* ERROR_INVALID_PARAMETER */;
    }
    *out_ms = 5000;
    return 0;
}

static WINAPI NTSTATUS tt_BiIsApplicationTerminateSensitive(const WCHAR *pkg, BOOLEAN *sensitive)
{
    (void)pkg;
    if (!sensitive || !tt_mem_writable(sensitive, sizeof(*sensitive))) return (NTSTATUS)0xC000000D;
    *sensitive = 0;
    return (NTSTATUS)0xC000000D;
}
static WINAPI NTSTATUS tt_BiIsApplicationTerminateSensitiveForUser(void *sid, const WCHAR *pkg, BOOLEAN *sensitive)
{
    (void)sid;
    return tt_BiIsApplicationTerminateSensitive(pkg, sensitive);
}

static WINAPI NTSTATUS tt_BiEnumerateWorkItemsForPackageNameAndUser(void *sid, const WCHAR *pkg, DWORD flags, DWORD *count, void **items)
{
    (void)sid; (void)pkg; (void)flags;
    if (!count || !tt_mem_writable(count, sizeof(*count))) return (NTSTATUS)0xC000000D;
    *count = 0;
    if (items) {
        if (!tt_mem_writable(items, sizeof(*items))) return (NTSTATUS)0xC000000D;
        *items = nullptr;
    }
    return 0;
}

static WINAPI NTSTATUS tt_BiGetActiveBackgroundTasksEvent(HANDLE *ev)
{
    if (!ev || !tt_mem_writable(ev, sizeof(*ev))) return (NTSTATUS)0xC000000D;
    *ev = nullptr;
    return 0;
}
static WINAPI NTSTATUS tt_BiGetActiveBackgroundTasksEventForUser(void *sid, HANDLE *ev)
{
    (void)sid;
    return tt_BiGetActiveBackgroundTasksEvent(ev);
}

static WINAPI NTSTATUS tt_BiActivateWorkItemForUser(void *sid, const GUID *id)
{
    if (!bi_sid_ok(sid)) return BI_INVALID_PARAMETER;
    return bi_work_item(id);
}
static WINAPI NTSTATUS tt_BiChangeApplicationStateForPackageName(const WCHAR *pkg, DWORD state, DWORD flags)
{
    (void)state; (void)flags;
    return bi_package_call(nullptr, false, pkg);
}
static WINAPI NTSTATUS tt_BiChangeApplicationStateForPackageNameForUser(void *sid, const WCHAR *pkg, DWORD state, DWORD flags)
{
    (void)state; (void)flags;
    return bi_package_call(sid, true, pkg);
}
static WINAPI NTSTATUS tt_BiChangeApplicationStateForPsmKey(const WCHAR *key, DWORD state, DWORD flags)
{
    (void)state; (void)flags;
    if (!key) return BI_INVALID_PARAMETER;
    NTSTATUS st = bi_system_only();
    return st ? st : BI_NOT_FOUND;
}
static WINAPI NTSTATUS tt_BiChangeApplicationStateForPsmKeyForUser(void *sid, const WCHAR *key, DWORD state, DWORD flags)
{
    if (!bi_sid_ok(sid)) return BI_INVALID_PARAMETER;
    return tt_BiChangeApplicationStateForPsmKey(key, state, flags);
}
static WINAPI NTSTATUS tt_BiChangeSessionState(DWORD session_id, DWORD state) { (void)state; return bi_session_call(session_id); }
static WINAPI NTSTATUS tt_BiChangeUserState(void *sid, DWORD state) { (void)state; return bi_user_call(sid); }
static WINAPI NTSTATUS tt_BiNotifyNewSession(DWORD session_id) { return bi_session_call(session_id); }
static WINAPI NTSTATUS tt_BiNotifyNewSessionComplete(DWORD session_id) { return bi_session_call(session_id); }
static WINAPI NTSTATUS tt_BiNotifyNewUser(void *sid) { return bi_user_call(sid); }
static WINAPI TT_NOSP NTSTATUS tt_BiQueryWorkItemForUser(void *sid, const GUID *id, void **out)
{
    (void)id;
    if (!sid || !tt_mem_readable(sid, 8)) {
        cm_raise_av(0, sid);
        return BI_INVALID_PARAMETER;
    }
    if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
    return (NTSTATUS)0xC0000225 /* STATUS_NOT_FOUND */;
}
static WINAPI NTSTATUS tt_BiResetActiveSessionForPackage(const WCHAR *pkg) { return bi_package_call(nullptr, false, pkg); }
static WINAPI NTSTATUS tt_BiResetActiveUserForPackage(void *sid, const WCHAR *pkg) { return bi_package_call(sid, true, pkg); }
static WINAPI NTSTATUS tt_BiSetActiveSessionForPackage(const WCHAR *pkg, DWORD session_id) { (void)session_id; return bi_package_call(nullptr, false, pkg); }
static WINAPI NTSTATUS tt_BiSetActiveUserForPackage(void *sid, const WCHAR *pkg) { return bi_package_call(sid, true, pkg); }
static WINAPI NTSTATUS tt_BiTerminateApplicationHost(const WCHAR *pkg, DWORD flags) { (void)flags; return bi_package_call(nullptr, false, pkg); }
static WINAPI NTSTATUS tt_BiTerminateApplicationHost2(const WCHAR *pkg, DWORD flags, void *reserved) { (void)flags; (void)reserved; return bi_package_call(nullptr, false, pkg); }
static WINAPI NTSTATUS tt_BiTerminateApplicationHostForUser(void *sid, const WCHAR *pkg, DWORD flags) { (void)flags; return bi_package_call(sid, true, pkg); }
/* the background-access and lock-screen application lists are system policy: accepted from a system caller */
static WINAPI NTSTATUS tt_BiUpdateBackgroundAccessApplicationsForUser(void *sid, DWORD count, void *apps)
{
    size_t cb = 0;
    if (count && (!apps || !tt::checked_mul((size_t)count, sizeof(void *), &cb) || !tt_mem_readable(apps, cb)))
        return BI_INVALID_PARAMETER;
    return bi_user_call(sid);
}
static WINAPI NTSTATUS tt_BiUpdateLockScreenApplications(void *sid, DWORD count, void *apps)
{
    return tt_BiUpdateBackgroundAccessApplicationsForUser(sid, count, apps);
}

/* BiPt* Broker Infrastructure Platform APIs */
static WINAPI NTSTATUS tt_BiPtCreateEvent(const GUID *trigger_id, DWORD flags, GUID *out_id)
{
    (void)flags;
    if (!trigger_id || !out_id) return (NTSTATUS)0xC0030009u /* RPC_NT_NULL_REF_POINTER */;
    if (!tt_mem_readable(trigger_id, sizeof(*trigger_id)) || !tt_mem_writable(out_id, sizeof(*out_id)))
        return (NTSTATUS)0xC000000D;
    tt::ScopedLock lk2(g_bi_psm_lock);
    if (!tt::try_vec_grow(g_bi_evts, g_bi_evts.size() + 1u))
        return (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */;
    uintptr_t n = g_bi_next_evt++;
    g_bi_evts.push_back(n);
    lk2.unlock();
    GUID g = {};
    g.d1 = (DWORD)n;
    g.d2 = 0x4249;
    if (!tt_poke_copy(out_id, &g, sizeof g)) {
        tt::ScopedLock rb(g_bi_psm_lock);
        for (auto it = g_bi_evts.begin(); it != g_bi_evts.end(); ++it) {
            if (*it == n) { g_bi_evts.erase(it); break; }
        }
        return (NTSTATUS)0xC000000D;
    }
    return 0;
}
static WINAPI NTSTATUS tt_BiPtCreateEventForApp(const WCHAR *app, const GUID *trigger_id, DWORD flags, GUID *out_id)
{
    (void)app;
    return tt_BiPtCreateEvent(trigger_id, flags, out_id);
}
static WINAPI NTSTATUS tt_BiPtCreateEventForPackageName(const WCHAR *pkg, const GUID *trigger_id, DWORD flags, GUID *out_id)
{
    (void)pkg;
    return tt_BiPtCreateEvent(trigger_id, flags, out_id);
}
static WINAPI NTSTATUS tt_BiPtDeleteEvent(const GUID *id)
{
    if (!bi_guid_ok(id)) return BI_INVALID_PARAMETER;
    GUID g;
    memcpy(&g, id, sizeof(g));
    NTSTATUS st = BI_NOT_FOUND;
    tt::ScopedLock lk2(g_bi_psm_lock);
    for (auto it = g_bi_evts.begin(); g.d2 == 0x4249 && it != g_bi_evts.end(); ++it) {
        if ((DWORD)(*it) == g.d1) { g_bi_evts.erase(it); st = 0; break; }
    }
    lk2.unlock();
    return st;
}
static WINAPI NTSTATUS tt_BiPtActivateDeferredWorkItem(const GUID *id) { return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtActivateInBackground(const GUID *id, DWORD flags) { (void)flags; return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtActivateInBackgroundEx(const GUID *id, DWORD flags, void *ext) { (void)flags; (void)ext; return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtActivateWorkItem(const GUID *id) { return bi_work_item(id); }
/* associations attach to a broker work item (the first argument); NULL is invalid, anything else is not one */
static WINAPI NTSTATUS tt_BiPtAssociateActivationProxy(void *a1, void *a2, void *a3, void *a4) { (void)a2; (void)a3; (void)a4; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_BiPtAssociateApplicationEntryPoint(void *a1, void *a2, void *a3, void *a4) { (void)a2; (void)a3; (void)a4; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_BiPtAssociateApplicationExtensionClass(void *a1, void *a2, void *a3, void *a4) { (void)a2; (void)a3; (void)a4; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_BiPtCancelWorkItem(const GUID *id) { return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtCancelWorkItemEx(const GUID *id, DWORD flags) { (void)flags; return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtDisableWorkItem(const GUID *id) { return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtDisassociateWorkItem(const GUID *id, DWORD flags) { (void)flags; return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtDisassociateWorkItemEx(const GUID *id, DWORD flags, void *ext) { (void)flags; (void)ext; return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtEnableWorkItem(const GUID *id) { return bi_work_item(id); }
static WINAPI NTSTATUS tt_BiPtEnumerateBrokeredEvents(DWORD *count, void **events)
{
    if (!count || !tt_mem_writable(count, sizeof(*count))) return (NTSTATUS)0xC000000D;
    *count = 0;
    if (events && tt_mem_writable(events, sizeof(*events))) *events = nullptr;
    return 0;
}
static WINAPI NTSTATUS tt_BiPtEnumerateBrokeredEventsEx(DWORD flags, DWORD *count, void **events)
{
    (void)flags;
    return tt_BiPtEnumerateBrokeredEvents(count, events);
}
static WINAPI NTSTATUS tt_BiPtEnumerateWorkItemsForPackageName(const WCHAR *pkg, DWORD *count, void **items)
{
    (void)pkg;
    return tt_BiPtEnumerateBrokeredEvents(count, items);
}
static WINAPI NTSTATUS tt_BiPtEnumerateWorkItemsForPackageNameEx(const WCHAR *pkg, DWORD flags, DWORD *count, void **items)
{
    (void)pkg; (void)flags;
    return tt_BiPtEnumerateBrokeredEvents(count, items);
}
static WINAPI NTSTATUS tt_BiPtGetStatusStateNameFromBrokerEventId(const GUID *id, void *state_name)
{
    (void)id;
    if (state_name && tt_mem_writable(state_name, sizeof(uint64_t))) memset(state_name, 0, sizeof(uint64_t));
    return (NTSTATUS)0xC0000225;
}
static WINAPI NTSTATUS tt_BiPtQueryBrokerEventId(const GUID *work_item, GUID *event_id)
{
    (void)work_item;
    if (event_id && tt_mem_writable(event_id, sizeof(*event_id))) memset(event_id, 0, sizeof(*event_id));
    return (NTSTATUS)0xC0000225;
}
static WINAPI NTSTATUS tt_BiPtQueryBrokeredEvent(const GUID *id, void **out)
{
    (void)id;
    if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
    return (NTSTATUS)0xC0000225;
}
static WINAPI NTSTATUS tt_BiPtQuerySystemStateBroadcastChannels(DWORD *count, void **channels)
{
    return tt_BiPtEnumerateBrokeredEvents(count, channels);
}
static WINAPI NTSTATUS tt_BiPtQueryWorkItem(const GUID *id, void **out)
{
    (void)id;
    if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
    return (NTSTATUS)0xC0000225;
}
static WINAPI NTSTATUS tt_BiPtQueryWorkItemEx(const GUID *id, DWORD flags, void **out)
{
    (void)flags;
    return tt_BiPtQueryWorkItem(id, out);
}
static WINAPI NTSTATUS tt_BiPtQueryWorkItemStatusStateName(const GUID *id, void *state_name)
{
    return tt_BiPtGetStatusStateNameFromBrokerEventId(id, state_name);
}
static WINAPI NTSTATUS tt_BiPtSignalEvent(const GUID *id, void *data, DWORD len) { return bi_signal(id, data, len); }
static WINAPI NTSTATUS tt_BiPtSignalEventEx(const GUID *id, void *data, DWORD len, DWORD flags) { (void)flags; return bi_signal(id, data, len); }
static WINAPI NTSTATUS tt_BiPtSignalMultipleEvents(DWORD count, const GUID *ids, void *data, DWORD len)
{
    size_t cb = 0;
    if (!count || !ids || !tt::checked_mul((size_t)count, sizeof(GUID), &cb) || !tt_mem_readable(ids, cb) || !bi_data_ok(data, len))
        return BI_INVALID_PARAMETER;
    for (DWORD i = 0; i < count; i++) {
        NTSTATUS st = bi_signal(&ids[i], data, len);
        if (st) return st;
    }
    return 0;
}
static WINAPI NTSTATUS tt_BiPtSignalTriggerEvent(const GUID *id, void *data, DWORD len) { return bi_signal(id, data, len); }
static WINAPI NTSTATUS tt_BiPtSignalTriggerEventEx(const GUID *id, void *data, DWORD len, DWORD flags) { (void)flags; return bi_signal(id, data, len); }

/* Psm* Process State Manager APIs */
static WINAPI NTSTATUS tt_PsmQueryCurrentAppState(HANDLE proc, DWORD *state)
{
    (void)proc;
    if (!state || !tt_mem_writable(state, sizeof(*state))) return (NTSTATUS)0xC000000D;
    *state = 0; /* unpackaged Win32 process on Win11 */
    return 0;
}
static WINAPI NTSTATUS tt_PsmIsProcessInApplication(HANDLE proc, const WCHAR *app, BOOLEAN *in_app)
{
    (void)proc; (void)app; (void)in_app;
    /* Win11 twinapi.appcore returns BOOLEAN FALSE in AL (EAX=0xFFFFFF00) without writing arg3 */
    return (NTSTATUS)0xFFFFFF00u;
}
static WINAPI NTSTATUS tt_PsmIsProcessInApplication2(HANDLE proc, const WCHAR *app, DWORD flags, BOOLEAN *in_app)
{
    (void)flags;
    return tt_PsmIsProcessInApplication(proc, app, in_app);
}
static WINAPI NTSTATUS tt_PsmRegisterAppStateChangeNotification(void *routine, void *context, void **registration)
{
    return tt_RegisterAppStateChangeNotification(routine, context, registration) == 0 ? 0 : (NTSTATUS)0xC000000D;
}
static WINAPI void tt_PsmUnregisterAppStateChangeNotification(void *registration)
{
    tt_UnregisterAppStateChangeNotification(registration);
}
static WINAPI NTSTATUS tt_PsmTimerInitialize(void **timer)
{
    if (!timer || !tt_mem_writable(timer, sizeof(*timer))) return (NTSTATUS)0xC000000D;
    void *nil = nullptr;
    if (!tt_poke_copy(timer, &nil, sizeof nil)) return (NTSTATUS)0xC000000D;
    uintptr_t h = (uintptr_t)timer;
    tt::ScopedLock lk2(g_bi_psm_lock);
    bool found = false;
    for (auto &p : g_psm_timers) {
        if (p.first == h) { p.second = PsmTimerRec{}; found = true; break; }
    }
    if (!found) {
        if (!tt::try_vec_grow(g_psm_timers, g_psm_timers.size() + 1u))
            return (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */;
        g_psm_timers.push_back({ h, PsmTimerRec{} });
    }
    lk2.unlock();
    return 0;
}
static WINAPI NTSTATUS tt_PsmTimerStart(void *timer, uint64_t limit_100ns)
{
    if (!timer) return (NTSTATUS)0xC000000D;
    tt::ScopedLock lk2(g_bi_psm_lock);
    for (auto &p : g_psm_timers) {
        if (p.first == (uintptr_t)timer) {
            p.second.start_ns = cm_mono_ns();
            p.second.limit_ns = (limit_100ns > UINT64_MAX / 100ull) ? UINT64_MAX : (limit_100ns * 100ull);
            p.second.running = true;
            lk2.unlock();
            return 0;
        }
    }
    lk2.unlock();
    return (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */;
}
static WINAPI NTSTATUS tt_PsmTimerElapsedResourceTimeGet(void *timer, uint64_t *elapsed_100ns)
{
    if (!elapsed_100ns || !tt_mem_writable(elapsed_100ns, sizeof(*elapsed_100ns))) return (NTSTATUS)0xC000000D;
    uint64_t zero = 0;
    if (!tt_poke_copy(elapsed_100ns, &zero, sizeof(zero))) return (NTSTATUS)0xC0000005;
    if (!timer) return (NTSTATUS)0xC000000D;
    uint64_t val = 0;
    bool found = false;
    {
        tt::ScopedLock lk(g_bi_psm_lock);
        for (const auto &p : g_psm_timers) {
            if (p.first == (uintptr_t)timer) {
                found = true;
                if (p.second.running) {
                    uint64_t now = cm_mono_ns();
                    val = (now > p.second.start_ns) ? (now - p.second.start_ns) / 100ull : 0;
                }
                break;
            }
        }
    }
    if (!found) return (NTSTATUS)0xC0000008;
    return tt_poke_copy(elapsed_100ns, &val, sizeof(val)) ? 0 : (NTSTATUS)0xC0000005;
}
static WINAPI NTSTATUS tt_PsmTimerRemainingResourceTimeGet(void *timer, uint64_t *rem_100ns)
{
    if (!rem_100ns || !tt_mem_writable(rem_100ns, sizeof(*rem_100ns))) return (NTSTATUS)0xC000000D;
    uint64_t zero = 0;
    if (!tt_poke_copy(rem_100ns, &zero, sizeof(zero))) return (NTSTATUS)0xC0000005;
    if (!timer) return (NTSTATUS)0xC000000D;
    uint64_t val = 0;
    bool found = false;
    {
        tt::ScopedLock lk(g_bi_psm_lock);
        for (const auto &p : g_psm_timers) {
            if (p.first == (uintptr_t)timer) {
                found = true;
                if (p.second.running) {
                    uint64_t now = cm_mono_ns();
                    uint64_t elapsed = (now > p.second.start_ns) ? (now - p.second.start_ns) : 0;
                    val = (p.second.limit_ns > elapsed) ? (p.second.limit_ns - elapsed) / 100ull : 0;
                }
                break;
            }
        }
    }
    if (!found) return (NTSTATUS)0xC0000008;
    return tt_poke_copy(rem_100ns, &val, sizeof(val)) ? 0 : (NTSTATUS)0xC0000005;
}
static WINAPI NTSTATUS tt_PsmTimerCleanup(void *timer)
{
    if (!timer) return 0;
    tt::ScopedLock lk2(g_bi_psm_lock);
    for (auto it = g_psm_timers.begin(); it != g_psm_timers.end(); ++it) {
        if (it->first == (uintptr_t)timer) { g_psm_timers.erase(it); break; }
    }
    lk2.unlock();
    return 0;
}

static WINAPI NTSTATUS tt_PsmApplyTaskCompletion(void *a1, void *a2) { (void)a2; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmBlockAppStateChangeCompletion(void *a1) { return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmDisconnect(void *a1) { return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmGetSessionInfo(DWORD sid, void *buf, DWORD *len)
{
    (void)sid; (void)buf;
    if (len && tt_mem_writable(len, sizeof(*len))) *len = 0;
    return 0;
}
/* PSM extensions load into the PSM server: a system-only call, and Titania runs no PSM server to extend */
static WINAPI NTSTATUS tt_PsmInitializeExtension(void *a1, void *a2)
{
    (void)a2;
    if (!a1) return BI_INVALID_PARAMETER;
    NTSTATUS st = bi_system_only();
    return st ? st : BI_NOT_FOUND;
}
static WINAPI NTSTATUS tt_PsmQueryApplicationInformation(void *a1, DWORD cls, void *buf, DWORD len, DWORD *ret_len)
{
    (void)a1; (void)cls; (void)buf; (void)len;
    if (ret_len && tt_mem_writable(ret_len, sizeof(*ret_len))) *ret_len = 0;
    return (NTSTATUS)0xC0000225;
}
static WINAPI NTSTATUS tt_PsmQueryApplicationInformation2(void *a1, void *a2, DWORD cls, void *buf, DWORD len, DWORD *ret_len)
{
    (void)a2;
    return tt_PsmQueryApplicationInformation(a1, cls, buf, len, ret_len);
}
static WINAPI NTSTATUS tt_PsmQueryApplicationInterferenceCount(void *a1, DWORD *count)
{
    (void)a1;
    if (!count || !tt_mem_writable(count, sizeof(*count))) return (NTSTATUS)0xC000000D;
    *count = 0;
    return 0;
}
static WINAPI NTSTATUS tt_PsmQueryApplicationInterferenceCount2(void *a1, void *a2, DWORD *count)
{
    (void)a2;
    return tt_PsmQueryApplicationInterferenceCount(a1, count);
}
static WINAPI NTSTATUS tt_PsmQueryApplicationList(void *a1, void *buf, DWORD *len)
{
    (void)a1; (void)buf;
    if (len && tt_mem_writable(len, sizeof(*len))) *len = 0;
    return 0;
}
static WINAPI NTSTATUS tt_PsmQueryApplicationList2(void *a1, void *a2, void *buf, DWORD *len)
{
    (void)a2;
    return tt_PsmQueryApplicationList(a1, buf, len);
}
static WINAPI NTSTATUS tt_PsmQueryApplicationProperties(void *a1, void *props, DWORD *len)
{
    (void)a1; (void)props;
    if (len && tt_mem_writable(len, sizeof(*len))) *len = 0;
    return 0;
}
static WINAPI NTSTATUS tt_PsmQueryApplicationProperties2(void *a1, void *a2, void *props, DWORD *len)
{
    (void)a2;
    return tt_PsmQueryApplicationProperties(a1, props, len);
}
static WINAPI NTSTATUS tt_PsmQueryApplicationProperties3(void *a1, void *a2, DWORD flags, void *props, DWORD *len)
{
    (void)a2; (void)flags;
    return tt_PsmQueryApplicationProperties(a1, props, len);
}
static WINAPI NTSTATUS tt_PsmQueryApplicationPropertiesByUser(void *sid, void *a2, void *props, DWORD *len)
{
    (void)sid;
    return tt_PsmQueryApplicationProperties(a2, props, len);
}
static WINAPI NTSTATUS tt_PsmQueryApplicationResourceUsage(void *a1, void *usage, DWORD *len)
{
    (void)a1; (void)usage;
    if (len && tt_mem_writable(len, sizeof(*len))) *len = 0;
    return 0;
}
static WINAPI NTSTATUS tt_PsmQueryApplicationResourceUsage2(void *a1, void *a2, void *usage, DWORD *len)
{
    (void)a2;
    return tt_PsmQueryApplicationResourceUsage(a1, usage, len);
}
static WINAPI NTSTATUS tt_PsmQueryApplicationResourceUsageForTimer(void *timer, void *usage, DWORD *len)
{
    return tt_PsmQueryApplicationResourceUsage(timer, usage, len);
}
static WINAPI NTSTATUS tt_PsmQueryMaxMemoryUsage(void *a1, uint64_t *bytes)
{
    (void)a1;
    if (bytes && tt_mem_writable(bytes, sizeof(*bytes))) *bytes = 0;
    return 0;
}
static WINAPI NTSTATUS tt_PsmQueryMaxMemoryUsage2(void *a1, void *a2, uint64_t *bytes) { (void)a2; return tt_PsmQueryMaxMemoryUsage(a1, bytes); }
static WINAPI NTSTATUS tt_PsmQueryMemoryUsage(void *a1, uint64_t *bytes) { return tt_PsmQueryMaxMemoryUsage(a1, bytes); }
static WINAPI NTSTATUS tt_PsmQueryMemoryUsage2(void *a1, void *a2, uint64_t *bytes) { (void)a2; return tt_PsmQueryMaxMemoryUsage(a1, bytes); }
static WINAPI NTSTATUS tt_PsmQueryMemoryUsageByUser(void *sid, uint64_t *bytes) { return tt_PsmQueryMaxMemoryUsage(sid, bytes); }
static WINAPI NTSTATUS tt_PsmQuerySharedCommitByUser(void *sid, uint64_t *bytes) { return tt_PsmQueryMaxMemoryUsage(sid, bytes); }
static WINAPI NTSTATUS tt_PsmQueryProcessList(void *a1, DWORD *pids, DWORD *count)
{
    (void)a1; (void)pids;
    if (count && tt_mem_writable(count, sizeof(*count))) *count = 0;
    return 0;
}
static WINAPI NTSTATUS tt_PsmQueryProcessList2(void *a1, void *a2, DWORD *pids, DWORD *count) { (void)a2; return tt_PsmQueryProcessList(a1, pids, count); }
static WINAPI NTSTATUS tt_PsmQueryTaskCompletionInformation(void *a1, void *info, DWORD *len)
{
    (void)a1; (void)info;
    if (len && tt_mem_writable(len, sizeof(*len))) *len = 0;
    return 0;
}
static WINAPI NTSTATUS tt_PsmQueryTaskCompletionInformation2(void *a1, void *a2, void *info, DWORD *len)
{
    (void)a2;
    return tt_PsmQueryTaskCompletionInformation(a1, info, len);
}
static WINAPI NTSTATUS tt_PsmRegisterAppPriorityNotification(void *cb, void *ctx, void **reg)
{
    return tt_RegisterAppStateChangeNotification(cb, ctx, reg) == 0 ? 0 : (NTSTATUS)0xC000000D;
}
static WINAPI NTSTATUS tt_PsmRegisterApplicationNotification(void *a1, void *cb, void *ctx, void **reg)
{
    (void)a1;
    return tt_RegisterAppStateChangeNotification(cb, ctx, reg) == 0 ? 0 : (NTSTATUS)0xC000000D;
}
static WINAPI NTSTATUS tt_PsmRegisterApplicationNotification2(void *a1, void *a2, void *cb, void *ctx, void **reg)
{
    (void)a1; (void)a2;
    return tt_RegisterAppStateChangeNotification(cb, ctx, reg) == 0 ? 0 : (NTSTATUS)0xC000000D;
}
/* adds a process to a packaged application's PSM job: the process is checked, then its (absent) application */
static WINAPI NTSTATUS tt_PsmRegisterDynamicProcess(HANDLE proc, void *info)
{
    if (!info) return BI_INVALID_PARAMETER;
    auto get_pid = CM_API("kernel32", "GetProcessId", DWORD (WINAPI *)(HANDLE));
    if (!get_pid || !get_pid(proc)) return BI_INVALID_HANDLE;
    return BI_NOT_FOUND;
}
static WINAPI NTSTATUS tt_PsmRegisterKeyNotification(void *key, void *cb, void *ctx, void **reg)
{
    (void)key;
    return tt_RegisterAppStateChangeNotification(cb, ctx, reg) == 0 ? 0 : (NTSTATUS)0xC000000D;
}
static WINAPI NTSTATUS tt_PsmRegisterManagerType(DWORD type, void **handle)
{
    (void)type;
    if (handle && tt_mem_writable(handle, sizeof(*handle))) *handle = (void *)(uintptr_t)0x504D0001u;
    return 0;
}
static WINAPI NTSTATUS tt_PsmResetMaxMemoryUsage(void *a1) { return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmResetMaxMemoryUsage2(void *a1, void *a2) { (void)a2; return bi_lookup(a1); }
/* the user's packaged applications have no peak counters to reset (PsmQueryMemoryUsageByUser reports 0) */
static WINAPI NTSTATUS tt_PsmResetMaxMemoryUsageByUser(void *sid) { return bi_sid_ok(sid) ? 0 : BI_INVALID_PARAMETER; }
static WINAPI NTSTATUS tt_PsmSetApplicationPriority(void *a1, DWORD prio) { (void)prio; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmSetApplicationPriority2(void *a1, void *a2, DWORD prio) { (void)a2; (void)prio; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmSetApplicationProperties(void *a1, void *props) { return props ? bi_lookup(a1) : BI_INVALID_PARAMETER; }
static WINAPI NTSTATUS tt_PsmSetApplicationProperties2(void *a1, void *a2, void *props) { (void)a2; return tt_PsmSetApplicationProperties(a1, props); }
static WINAPI NTSTATUS tt_PsmSetApplicationProperties3(void *a1, void *a2, DWORD flags, void *props) { (void)a2; (void)flags; return tt_PsmSetApplicationProperties(a1, props); }
static WINAPI NTSTATUS tt_PsmSetApplicationPropertiesByUser(void *sid, void *a2, void *props)
{
    if (!bi_sid_ok(sid)) return BI_INVALID_PARAMETER;
    return tt_PsmSetApplicationProperties(a2, props);
}
static WINAPI NTSTATUS tt_PsmSetApplicationState(void *a1, DWORD state) { (void)state; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmSetApplicationState2(void *a1, void *a2, DWORD state) { (void)a2; (void)state; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmShutdownApplication(void *a1, DWORD flags) { (void)flags; return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmUnblockAppStateChangeCompletion(void *a1) { return bi_lookup(a1); }
static WINAPI NTSTATUS tt_PsmWaitForAppResume(void *a1, DWORD timeout_ms) { (void)timeout_ms; return bi_lookup(a1); }

TT_EXPORTS("coremessaging", coremessaging,
    TT_X(CoreUICallComputeMaximumMessageSize),
    TT_X(CoreUICallCreateConversationHost),
    TT_X(CoreUICallCreateEndpointHost),
    TT_X(CoreUICallCreateEndpointHostWithSendPriority),
    TT_X(CoreUICallGetAddressOfParameterInBuffer),
    TT_X(CoreUICallReceive),
    TT_X(CoreUICallSend),
    TT_X(CoreUICallSendVaList),
    TT_X(CoreUIConfigureTestHost),
    TT_X(CoreUIConfigureUserIntegration),
    TT_X(CoreUICreate),
    TT_X(CoreUICreateAnonymousStream),
    TT_X(CoreUICreateEx),
    TT_X(CoreUIInitializeTestService),
    TT_X(CoreUIOpenExisting),
    TT_X(CoreUIRouteToTestRegistrar),
    TT_X(CoreUIUninitializeTestService),
    TT_X(CreateDispatcherQueueController),
    TT_X(CreateDispatcherQueueForCurrentThread),
    TT_X(GetDispatcherQueueForCurrentThread),
    TT_X(MsgBlobCreateShared),
    TT_X(MsgBlobCreateStack),
    TT_X(MsgBufferShare),
    TT_X(MsgRelease),
    TT_X(MsgStringCreateShared),
    TT_X(MsgStringCreateStack),
    { "ServiceMain", (void *)tt_cm_ServiceMain },
    { "SvchostPushServiceGlobals", (void *)tt_cm_SvchostPushServiceGlobals },
    { "DllCanUnloadNow", (void *)tt_cm_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_cm_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_ta_DllGetClassObject })

TT_EXPORTS("twinapi.appcore", twinapi_appcore,
    TT_X(RegisterAppStateChangeNotification),
    TT_X(UnregisterAppStateChangeNotification),
    TT_X(RegisterAppConstrainedChangeNotification),
    TT_X(UnregisterAppConstrainedChangeNotification),
    TT_X(ValidateSystemShutdown),
    TT_X(BiActivateWorkItemForUser),
    TT_X(BiChangeApplicationStateForPackageName),
    TT_X(BiChangeApplicationStateForPackageNameForUser),
    TT_X(BiChangeApplicationStateForPsmKey),
    TT_X(BiChangeApplicationStateForPsmKeyForUser),
    TT_X(BiChangeSessionState),
    TT_X(BiChangeUserState),
    TT_X(BiEnumerateWorkItemsForPackageNameAndUser),
    TT_X(BiGetActiveBackgroundTasksEvent),
    TT_X(BiGetActiveBackgroundTasksEventForUser),
    TT_X(BiGetCancellationTimeoutInMs),
    TT_X(BiIsApplicationTerminateSensitive),
    TT_X(BiIsApplicationTerminateSensitiveForUser),
    TT_X(BiNotifyNewSession),
    TT_X(BiNotifyNewSessionComplete),
    TT_X(BiNotifyNewUser),
    TT_X(BiPlmFreeMemory),
    TT_X(BiPtActivateDeferredWorkItem),
    TT_X(BiPtActivateInBackground),
    TT_X(BiPtActivateInBackgroundEx),
    TT_X(BiPtActivateWorkItem),
    TT_X(BiPtAssociateActivationProxy),
    TT_X(BiPtAssociateApplicationEntryPoint),
    TT_X(BiPtAssociateApplicationExtensionClass),
    TT_X(BiPtCancelWorkItem),
    TT_X(BiPtCancelWorkItemEx),
    TT_X(BiPtCreateEvent),
    TT_X(BiPtCreateEventForApp),
    TT_X(BiPtCreateEventForPackageName),
    TT_X(BiPtDeleteEvent),
    TT_X(BiPtDisableWorkItem),
    TT_X(BiPtDisassociateWorkItem),
    TT_X(BiPtDisassociateWorkItemEx),
    TT_X(BiPtEnableWorkItem),
    TT_X(BiPtEnumerateBrokeredEvents),
    TT_X(BiPtEnumerateBrokeredEventsEx),
    TT_X(BiPtEnumerateWorkItemsForPackageName),
    TT_X(BiPtEnumerateWorkItemsForPackageNameEx),
    TT_X(BiPtFreeMemory),
    TT_X(BiPtGetStatusStateNameFromBrokerEventId),
    TT_X(BiPtQueryBrokerEventId),
    TT_X(BiPtQueryBrokeredEvent),
    TT_X(BiPtQuerySystemStateBroadcastChannels),
    TT_X(BiPtQueryWorkItem),
    TT_X(BiPtQueryWorkItemEx),
    TT_X(BiPtQueryWorkItemStatusStateName),
    TT_X(BiPtSignalEvent),
    TT_X(BiPtSignalEventEx),
    TT_X(BiPtSignalMultipleEvents),
    TT_X(BiPtSignalTriggerEvent),
    TT_X(BiPtSignalTriggerEventEx),
    TT_X(BiQueryWorkItemForUser),
    TT_X(BiResetActiveSessionForPackage),
    TT_X(BiResetActiveUserForPackage),
    TT_X(BiSetActiveSessionForPackage),
    TT_X(BiSetActiveUserForPackage),
    TT_X(BiTerminateApplicationHost),
    TT_X(BiTerminateApplicationHost2),
    TT_X(BiTerminateApplicationHostForUser),
    TT_X(BiUpdateBackgroundAccessApplicationsForUser),
    TT_X(BiUpdateLockScreenApplications),
    TT_X(PsmApplyTaskCompletion),
    TT_X(PsmBlockAppStateChangeCompletion),
    TT_X(PsmDisconnect),
    TT_X(PsmGetSessionInfo),
    TT_X(PsmInitializeExtension),
    TT_X(PsmIsProcessInApplication),
    TT_X(PsmIsProcessInApplication2),
    TT_X(PsmQueryApplicationInformation),
    TT_X(PsmQueryApplicationInformation2),
    TT_X(PsmQueryApplicationInterferenceCount),
    TT_X(PsmQueryApplicationInterferenceCount2),
    TT_X(PsmQueryApplicationList),
    TT_X(PsmQueryApplicationList2),
    TT_X(PsmQueryApplicationProperties),
    TT_X(PsmQueryApplicationProperties2),
    TT_X(PsmQueryApplicationProperties3),
    TT_X(PsmQueryApplicationPropertiesByUser),
    TT_X(PsmQueryApplicationResourceUsage),
    TT_X(PsmQueryApplicationResourceUsage2),
    TT_X(PsmQueryApplicationResourceUsageForTimer),
    TT_X(PsmQueryCurrentAppState),
    TT_X(PsmQueryMaxMemoryUsage),
    TT_X(PsmQueryMaxMemoryUsage2),
    TT_X(PsmQueryMemoryUsage),
    TT_X(PsmQueryMemoryUsage2),
    TT_X(PsmQueryMemoryUsageByUser),
    TT_X(PsmQueryProcessList),
    TT_X(PsmQueryProcessList2),
    TT_X(PsmQuerySharedCommitByUser),
    TT_X(PsmQueryTaskCompletionInformation),
    TT_X(PsmQueryTaskCompletionInformation2),
    TT_X(PsmRegisterAppPriorityNotification),
    TT_X(PsmRegisterAppStateChangeNotification),
    TT_X(PsmRegisterApplicationNotification),
    TT_X(PsmRegisterApplicationNotification2),
    TT_X(PsmRegisterDynamicProcess),
    TT_X(PsmRegisterKeyNotification),
    TT_X(PsmRegisterManagerType),
    TT_X(PsmResetMaxMemoryUsage),
    TT_X(PsmResetMaxMemoryUsage2),
    TT_X(PsmResetMaxMemoryUsageByUser),
    TT_X(PsmSetApplicationPriority),
    TT_X(PsmSetApplicationPriority2),
    TT_X(PsmSetApplicationProperties),
    TT_X(PsmSetApplicationProperties2),
    TT_X(PsmSetApplicationProperties3),
    TT_X(PsmSetApplicationPropertiesByUser),
    TT_X(PsmSetApplicationState),
    TT_X(PsmSetApplicationState2),
    TT_X(PsmShutdownApplication),
    TT_X(PsmTimerCleanup),
    TT_X(PsmTimerElapsedResourceTimeGet),
    TT_X(PsmTimerInitialize),
    TT_X(PsmTimerRemainingResourceTimeGet),
    TT_X(PsmTimerStart),
    TT_X(PsmUnblockAppStateChangeCompletion),
    TT_X(PsmUnregisterAppStateChangeNotification),
    TT_X(PsmWaitForAppResume),
    { "DllCanUnloadNow", (void *)tt_ta_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_ta_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_ta_DllGetClassObject })
