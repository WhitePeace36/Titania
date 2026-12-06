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
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <deque>
#include <utility>
#include <vector>

/* COM/WinRT interfaces invoked on caller-supplied objects must have external linkage (CLAUDE.md) */
namespace tt_cm {

using tt::IInspectable;
using tt::IUnknown;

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
constexpr HRESULT HRESULT_ALREADY_EXISTS_ = (HRESULT)0x800700B7;

constexpr UINT WM_DQ_WAKE_ = 0x0400 + 0x51;       /* WM_USER + 0x51 */
constexpr UINT WM_DQ_SHUTDOWN_ = 0x0400 + 0x52;   /* WM_USER + 0x52 */
constexpr UINT WM_DQ_TIMER_CTL_ = 0x0400 + 0x53;  /* WM_USER + 0x53 */
constexpr UINT WM_DQ_DESTROY_ = 0x0400 + 0x54;    /* WM_USER + 0x54 */
constexpr UINT WM_TIMER_ = 0x0113;
constexpr UINT WM_NCDESTROY_ = 0x0082;

template <class F> F cm_api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }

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

/* ---- ShutdownStartingEventArgs */

class ShutdownStartingArgs final : public tt::Com<ShutdownStartingArgs, IDispatcherQueueShutdownStartingEventArgs_CM> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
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
    HRESULT WINAPI GetTrustLevel(int *level) override { if (!level) return E_POINTER; *level = 0; return S_OK; }
    HRESULT WINAPI GetDeferral(IInspectable **result) override
    {
        if (!result) return E_POINTER;
        *result = nullptr;
        return E_NOTIMPL;
    }
};

/* ---- ShutdownQueueAsync IAsyncAction + IAsyncInfo */

class ShutdownAsyncAction;
struct AsyncInfoTearOff final : IAsyncInfo_CM {
    ShutdownAsyncAction *owner;
    explicit AsyncInfoTearOff(ShutdownAsyncAction *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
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
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (handler) handler->Release();
            delete this;
        }
    }
};

struct AsyncHandlerNode {
    LONG refs = 1;
    IAsyncActionCompletedHandler_CM *handler = nullptr;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (handler) handler->Release();
            delete this;
        }
    }
};

class ShutdownAsyncAction final : public IAsyncAction_CM {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    UINT32 id_;
    int32_t status_ = ASYNC_STARTED_;
    AsyncHandlerNode *handler_node_ = nullptr;
    bool handler_assigned_ = false;
    bool handler_invoked_ = false;
    AsyncInfoTearOff info_iface_{ this };

    ~ShutdownAsyncAction()
    {
        if (handler_node_) handler_node_->release();
        pthread_mutex_destroy(&lock_);
    }

public:
    explicit ShutdownAsyncAction(bool already_completed = false)
        : id_(__atomic_fetch_add(&g_next_async_id, 1, __ATOMIC_RELAXED)),
          status_(already_completed ? ASYNC_COMPLETED_ : ASYNC_STARTED_) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        GUID g = {};
        memcpy(&g, &iid, sizeof g);
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IAsyncAction_CM) {
            *out = static_cast<IAsyncAction_CM *>(this);
            AddRef();
            return S_OK;
        }
        if (g == IID_IAsyncInfo_CM) {
            *out = static_cast<IAsyncInfo_CM *>(&info_iface_);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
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
    HRESULT WINAPI GetTrustLevel(int *level) override { if (!level) return E_POINTER; *level = 0; return S_OK; }

    HRESULT WINAPI put_Completed(IAsyncActionCompletedHandler_CM *handler) override
    {
        AsyncHandlerNode *node = nullptr;
        if (handler) {
            handler->AddRef();
            node = new AsyncHandlerNode{ 1, handler };
        }
        AsyncHandlerNode *to_invoke = nullptr;
        pthread_mutex_lock(&lock_);
        if (handler_assigned_) {
            pthread_mutex_unlock(&lock_);
            if (node) node->release();
            return E_ILLEGAL_DELEGATE_ASSIGNMENT_;
        }
        handler_assigned_ = true;
        handler_node_ = node;
        if (status_ == ASYNC_COMPLETED_ && handler_node_ && !handler_invoked_) {
            handler_invoked_ = true;
            to_invoke = handler_node_;
            to_invoke->addref();
        }
        pthread_mutex_unlock(&lock_);
        if (to_invoke) {
            AddRef();
            to_invoke->handler->Invoke(this, ASYNC_COMPLETED_);
            to_invoke->release();
            Release();
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncActionCompletedHandler_CM **handler) override
    {
        if (!handler) return E_POINTER;
        AsyncHandlerNode *node = nullptr;
        pthread_mutex_lock(&lock_);
        node = handler_node_;
        if (node) node->addref();
        pthread_mutex_unlock(&lock_);
        IAsyncActionCompletedHandler_CM *h = node ? node->handler : nullptr;
        if (h) h->AddRef();
        if (node) node->release();
        *handler = h;
        return S_OK;
    }
    HRESULT WINAPI GetResults() override
    {
        pthread_mutex_lock(&lock_);
        int32_t st = status_;
        pthread_mutex_unlock(&lock_);
        return st == ASYNC_COMPLETED_ ? S_OK : E_ILLEGAL_METHOD_CALL_;
    }

    HRESULT info_get_id(UINT32 *id) { if (!id) return E_POINTER; *id = id_; return S_OK; }
    HRESULT info_get_status(int32_t *st)
    {
        if (!st) return E_POINTER;
        pthread_mutex_lock(&lock_);
        *st = status_;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT info_get_error(HRESULT *err) { if (!err) return E_POINTER; *err = S_OK; return S_OK; }

    void mark_completed()
    {
        AsyncHandlerNode *to_invoke = nullptr;
        pthread_mutex_lock(&lock_);
        status_ = ASYNC_COMPLETED_;
        if (handler_node_ && !handler_invoked_) {
            handler_invoked_ = true;
            to_invoke = handler_node_;
            to_invoke->addref();
        }
        pthread_mutex_unlock(&lock_);
        if (to_invoke) {
            AddRef();
            to_invoke->handler->Invoke(this, ASYNC_COMPLETED_);
            to_invoke->release();
            Release();
        }
    }
};

HRESULT WINAPI AsyncInfoTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI AsyncInfoTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI AsyncInfoTearOff::Release() { return owner->Release(); }
HRESULT WINAPI AsyncInfoTearOff::GetIids(ULONG *count, GUID **iids) { return owner->GetIids(count, iids); }
HRESULT WINAPI AsyncInfoTearOff::GetRuntimeClassName(HSTRING *name) { return owner->GetRuntimeClassName(name); }
HRESULT WINAPI AsyncInfoTearOff::GetTrustLevel(int *level) { return owner->GetTrustLevel(level); }
HRESULT WINAPI AsyncInfoTearOff::get_Id(UINT32 *id) { return owner->info_get_id(id); }
HRESULT WINAPI AsyncInfoTearOff::get_Status(int32_t *status) { return owner->info_get_status(status); }
HRESULT WINAPI AsyncInfoTearOff::get_ErrorCode(HRESULT *errorCode) { return owner->info_get_error(errorCode); }
HRESULT WINAPI AsyncInfoTearOff::Cancel() { return S_OK; }
HRESULT WINAPI AsyncInfoTearOff::Close() { return S_OK; }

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
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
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

    ~DispatcherQueueTimerImpl();

public:
    DispatcherQueueTimerImpl(DispatcherQueueImpl *q, UINT_PTR tid);

    UINT_PTR timer_id() const { return timer_id_; }
    UINT interval_ms()
    {
        pthread_mutex_lock(&lock_);
        int64_t d = interval_100ns_;
        pthread_mutex_unlock(&lock_);
        if (d <= 0) return 1;
        uint64_t ud = (uint64_t)d;
        uint64_t ms = (ud / 10000ull) + ((ud % 10000ull) ? 1ull : 0ull);
        if (ms < 1) ms = 1;
        if (ms > 0x7FFFFFFFull) ms = 0x7FFFFFFFull;
        return (UINT)ms;
    }

    void fire_on_dispatcher_thread();
    void stop_on_shutdown();

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        GUID g = {};
        memcpy(&g, &iid, sizeof g);
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IDispatcherQueueTimer_CM) {
            *out = static_cast<IDispatcherQueueTimer_CM *>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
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
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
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
    HRESULT WINAPI GetTrustLevel(int *level) override { if (!level) return E_POINTER; *level = 0; return S_OK; }

    HRESULT WINAPI get_Interval(TimeSpan_ *value) override
    {
        if (!value) return E_POINTER;
        pthread_mutex_lock(&lock_);
        value->Duration = interval_100ns_;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI put_Interval(TimeSpan_ value) override
    {
        if (value.Duration < 0) return E_INVALIDARG;
        bool was_running = false;
        pthread_mutex_lock(&lock_);
        interval_100ns_ = value.Duration;
        was_running = running_;
        pthread_mutex_unlock(&lock_);
        if (was_running) Start();
        return S_OK;
    }
    HRESULT WINAPI get_IsRunning(BYTE *value) override
    {
        if (!value) return E_POINTER;
        pthread_mutex_lock(&lock_);
        *value = running_ ? 1 : 0;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI get_IsRepeating(BYTE *value) override
    {
        if (!value) return E_POINTER;
        pthread_mutex_lock(&lock_);
        *value = repeating_ ? 1 : 0;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI put_IsRepeating(BYTE value) override
    {
        pthread_mutex_lock(&lock_);
        repeating_ = (value != 0);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI Start() override;
    HRESULT WINAPI Stop() override;
    HRESULT WINAPI add_Tick(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) override
    {
        if (!token) return E_POINTER;
        token->value = 0;
        if (!handler) return E_INVALIDARG;
        handler->AddRef();
        HandlerNode *node = new HandlerNode{ 0, handler, 1 };
        pthread_mutex_lock(&lock_);
        int64_t tok = next_tok_++;
        node->token = tok;
        ticks_.push_back(node);
        pthread_mutex_unlock(&lock_);
        token->value = tok;
        return S_OK;
    }
    HRESULT WINAPI remove_Tick(EventRegistrationToken token) override
    {
        HandlerNode *removed = nullptr;
        pthread_mutex_lock(&lock_);
        for (auto it = ticks_.begin(); it != ticks_.end(); ++it) {
            if ((*it)->token == token.value) {
                removed = *it;
                ticks_.erase(it);
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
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
    HWND msg_hwnd_ = nullptr;
    bool dedicated_ = false;
    QState state_ = QState::Running;
    int draining_ = 0;
    std::deque<IDispatcherQueueHandler_ *> q_high_;
    std::deque<IDispatcherQueueHandler_ *> q_normal_;
    std::deque<IDispatcherQueueHandler_ *> q_low_;
    int64_t next_tok_ = 1;
    UINT_PTR next_timer_id_ = 1;
    std::vector<HandlerNode *> on_starting_;
    std::vector<HandlerNode *> on_completed_;
    std::vector<DispatcherQueueTimerImpl *> timers_;
    std::vector<ShutdownAsyncAction *> shutdown_actions_;
    DispatcherQueue2TearOff q2_iface_{ this };

    ~DispatcherQueueImpl()
    {
        pthread_mutex_lock(&g_dq_table_lock);
        for (auto it = g_hwnd_queues.begin(); it != g_hwnd_queues.end();) {
            if (it->second == this) it = g_hwnd_queues.erase(it);
            else ++it;
        }
        for (auto it = g_tid_queues.begin(); it != g_tid_queues.end();) {
            if (it->second == this) it = g_tid_queues.erase(it);
            else ++it;
        }
        pthread_mutex_unlock(&g_dq_table_lock);

        if (msg_hwnd_) {
            if (owner_tid_ && cm_current_tid() == owner_tid_) cm_destroy_window(msg_hwnd_);
            else cm_post_message(msg_hwnd_, WM_DQ_DESTROY_, 0, 0);
            msg_hwnd_ = nullptr;
        }
        for (auto *h : q_high_) if (h) h->Release();
        for (auto *h : q_normal_) if (h) h->Release();
        for (auto *h : q_low_) if (h) h->Release();
        for (auto *n : on_starting_) if (n) n->release();
        for (auto *n : on_completed_) if (n) n->release();
        for (auto *a : shutdown_actions_) if (a) a->Release();
        pthread_mutex_destroy(&lock_);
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

    void attach_thread(DWORD tid, HWND hwnd)
    {
        pthread_mutex_lock(&lock_);
        owner_tid_ = tid;
        msg_hwnd_ = hwnd;
        pthread_mutex_unlock(&lock_);

        pthread_mutex_lock(&g_dq_table_lock);
        g_hwnd_queues.push_back({ hwnd, this });
        g_tid_queues.push_back({ tid, this });
        pthread_mutex_unlock(&g_dq_table_lock);
    }

    DWORD owner_tid()
    {
        pthread_mutex_lock(&lock_);
        DWORD t = owner_tid_;
        pthread_mutex_unlock(&lock_);
        return t;
    }

    HWND msg_hwnd()
    {
        pthread_mutex_lock(&lock_);
        HWND h = msg_hwnd_;
        pthread_mutex_unlock(&lock_);
        return h;
    }

    void unregister_timer(DispatcherQueueTimerImpl *t)
    {
        pthread_mutex_lock(&lock_);
        for (auto it = timers_.begin(); it != timers_.end(); ++it) {
            if (*it == t) { timers_.erase(it); break; }
        }
        pthread_mutex_unlock(&lock_);
    }

    bool control_timer(UINT_PTR timer_id, UINT ms, bool start)
    {
        HWND h = nullptr;
        DWORD tid = 0;
        bool active = false;
        pthread_mutex_lock(&lock_);
        h = msg_hwnd_;
        tid = owner_tid_;
        active = (state_ == QState::Running || state_ == QState::ShutdownRequested || state_ == QState::ShutdownStarting);
        pthread_mutex_unlock(&lock_);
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
        pthread_mutex_lock(&lock_);
        for (auto *t : timers_) {
            if (t->timer_id() == timer_id) {
                if (t->try_addref()) target = t;
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (target) {
            target->fire_on_dispatcher_thread();
            target->Release();
        }
    }

    void drain_work_items(size_t max_items = 0)
    {
        AddRef();
        pthread_mutex_lock(&lock_);
        draining_++;
        pthread_mutex_unlock(&lock_);

        size_t done = 0;
        for (;;) {
            if (max_items && done >= max_items) {
                HWND h = nullptr;
                bool more = false;
                pthread_mutex_lock(&lock_);
                more = !q_high_.empty() || !q_normal_.empty() || !q_low_.empty();
                h = msg_hwnd_;
                pthread_mutex_unlock(&lock_);
                if (more && h) cm_post_message(h, WM_DQ_WAKE_, 0, 0);
                break;
            }
            pthread_mutex_lock(&lock_);
            IDispatcherQueueHandler_ *cb = pop_next_locked();
            pthread_mutex_unlock(&lock_);
            if (!cb) break;
            cb->Invoke();
            cb->Release();
            done++;
        }

        pthread_mutex_lock(&lock_);
        draining_--;
        pthread_mutex_unlock(&lock_);
        Release();
    }

    void perform_shutdown_on_thread()
    {
        /* Keep `this` alive across all guest ShutdownStarting / ShutdownCompleted callbacks (H1). */
        AddRef();

        /* Re-entrancy guard (H2): only one caller transitions into ShutdownStarting -> ShutDown. */
        std::vector<HandlerNode *> starting;
        pthread_mutex_lock(&lock_);
        if (state_ >= QState::ShutdownStarting) {
            pthread_mutex_unlock(&lock_);
            Release();
            return;
        }
        state_ = QState::ShutdownStarting;
        pthread_mutex_unlock(&lock_);

        /* 1. Drain any already-enqueued items before ShutdownStarting (strictly unlocked). */
        drain_work_items();

        /* 2. Fire ShutdownStarting handlers (TryEnqueue stays accepted per Windows semantics, M1). */
        pthread_mutex_lock(&lock_);
        for (auto *n : on_starting_) {
            if (n) { n->addref(); starting.push_back(n); }
        }
        pthread_mutex_unlock(&lock_);

        if (!starting.empty()) {
            ShutdownStartingArgs *args = new ShutdownStartingArgs();
            for (auto *n : starting) {
                n->handler->Invoke(this, args);
                n->release();
            }
            args->Release();
        }

        /* Drain anything enqueued during ShutdownStarting (M1). */
        drain_work_items();

        /* 3. Stop accepting new work items, stop active timers, and tear down message window. */
        std::vector<DispatcherQueueTimerImpl *> active_timers;
        std::vector<HandlerNode *> completed;
        HWND hwnd_to_destroy = nullptr;
        DWORD tid_to_remove = 0;
        bool is_dedicated = false;
        pthread_mutex_lock(&lock_);
        state_ = QState::ShuttingDown;
        hwnd_to_destroy = msg_hwnd_;
        msg_hwnd_ = nullptr;
        tid_to_remove = owner_tid_;
        is_dedicated = dedicated_;
        for (auto *t : timers_) { if (t->try_addref()) active_timers.push_back(t); }
        for (auto *n : on_completed_) {
            if (n) { n->addref(); completed.push_back(n); }
        }
        pthread_mutex_unlock(&lock_);

        /* Drain any item that raced in just before state_ flipped to ShuttingDown. */
        drain_work_items();

        for (auto *t : active_timers) {
            if (hwnd_to_destroy) cm_kill_timer(hwnd_to_destroy, t->timer_id());
            t->stop_on_shutdown();
            t->Release();
        }

        pthread_mutex_lock(&g_dq_table_lock);
        for (auto it = g_hwnd_queues.begin(); it != g_hwnd_queues.end();) {
            if (it->second == this) it = g_hwnd_queues.erase(it);
            else ++it;
        }
        for (auto it = g_tid_queues.begin(); it != g_tid_queues.end();) {
            if (it->second == this && it->first == tid_to_remove) it = g_tid_queues.erase(it);
            else ++it;
        }
        pthread_mutex_unlock(&g_dq_table_lock);

        if (hwnd_to_destroy) {
            if (tid_to_remove && cm_current_tid() == tid_to_remove) cm_destroy_window(hwnd_to_destroy);
            else cm_post_message(hwnd_to_destroy, WM_DQ_DESTROY_, 0, 0);
        }

        /* 4. Fire ShutdownCompleted handlers & complete all pending ShutdownQueueAsync actions (unlocked). */
        for (auto *n : completed) {
            n->handler->Invoke(this, nullptr);
            n->release();
        }

        std::vector<ShutdownAsyncAction *> actions;
        pthread_mutex_lock(&lock_);
        state_ = QState::ShutDown;
        actions.swap(shutdown_actions_);
        pthread_mutex_unlock(&lock_);

        for (auto *a : actions) {
            a->mark_completed();
            a->Release();
        }
        if (is_dedicated) cm_post_quit(0);
        Release();
    }

    HRESULT request_shutdown(IAsyncAction_CM **out_action)
    {
        if (out_action) *out_action = nullptr;
        ShutdownAsyncAction *act = nullptr;

        pthread_mutex_lock(&lock_);
        if (state_ == QState::ShutDown) {
            pthread_mutex_unlock(&lock_);
            if (out_action) {
                act = new ShutdownAsyncAction(true);
                *out_action = act;
            }
            return S_OK;
        }
        if (out_action) {
            act = new ShutdownAsyncAction(false);
            act->AddRef();   /* queue holds one ref, caller gets the other */
            shutdown_actions_.push_back(act);
            *out_action = act;
        }
        if (state_ >= QState::ShutdownStarting) {
            /* Already executing shutdown on dispatcher thread: outer shutdown will complete `act` (H2). */
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }
        bool first_request = (state_ == QState::Running);
        state_ = QState::ShutdownRequested;
        bool has_pending = !q_high_.empty() || !q_normal_.empty() || !q_low_.empty();
        bool in_drain = draining_ > 0;
        HWND h = msg_hwnd_;
        DWORD tid = owner_tid_;
        bool is_dedicated = dedicated_;
        pthread_mutex_unlock(&lock_);

        if (!is_dedicated && cm_current_tid() == tid && !has_pending && !in_drain) {
            /* Current-thread queue with empty work queue outside Invoke(): shut down synchronously */
            perform_shutdown_on_thread();
        } else if (h && first_request) {
            cm_post_message(h, WM_DQ_SHUTDOWN_, 0, 0);
        } else if (!h && cm_current_tid() == tid) {
            perform_shutdown_on_thread();
        }
        return S_OK;
    }

    /* IUnknown / IInspectable */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        GUID g = {};
        memcpy(&g, &iid, sizeof g);
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IDispatcherQueue_CM) {
            *out = static_cast<IDispatcherQueue_CM *>(this);
            AddRef();
            return S_OK;
        }
        if (g == IID_IDispatcherQueue2_CM) {
            *out = static_cast<IDispatcherQueue2_CM *>(&q2_iface_);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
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
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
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
    HRESULT WINAPI GetTrustLevel(int *level) override { if (!level) return E_POINTER; *level = 0; return S_OK; }

    /* IDispatcherQueue */
    HRESULT WINAPI CreateTimer(IDispatcherQueueTimer_CM **result) override
    {
        if (!result) return E_POINTER;
        *result = nullptr;
        pthread_mutex_lock(&lock_);
        UINT_PTR tid = next_timer_id_++;
        pthread_mutex_unlock(&lock_);
        DispatcherQueueTimerImpl *t = new DispatcherQueueTimerImpl(this, tid);
        pthread_mutex_lock(&lock_);
        timers_.push_back(t);
        pthread_mutex_unlock(&lock_);
        *result = t;
        return S_OK;
    }

    HRESULT WINAPI TryEnqueue(IDispatcherQueueHandler_ *callback, BYTE *result) override
    {
        return TryEnqueueWithPriority(DQPRIO_NORMAL_, callback, result);
    }

    HRESULT WINAPI TryEnqueueWithPriority(int32_t priority, IDispatcherQueueHandler_ *callback, BYTE *result) override
    {
        if (!result) return E_POINTER;
        *result = 0;
        if (!callback) return E_INVALIDARG;

        callback->AddRef();
        HWND h = nullptr;
        bool ok = false;
        pthread_mutex_lock(&lock_);
        if (state_ <= QState::ShutdownStarting && msg_hwnd_) {
            if (priority >= DQPRIO_HIGH_) q_high_.push_back(callback);
            else if (priority <= DQPRIO_LOW_) q_low_.push_back(callback);
            else q_normal_.push_back(callback);
            h = msg_hwnd_;
            ok = true;
        }
        pthread_mutex_unlock(&lock_);

        if (!ok) {
            callback->Release();
            return S_OK;
        }
        cm_post_message(h, WM_DQ_WAKE_, 0, 0);
        *result = 1;
        return S_OK;
    }

    HRESULT WINAPI add_ShutdownStarting(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) override
    {
        if (!token) return E_POINTER;
        token->value = 0;
        if (!handler) return E_INVALIDARG;
        handler->AddRef();
        HandlerNode *node = new HandlerNode{ 0, handler, 1 };
        pthread_mutex_lock(&lock_);
        int64_t tok = next_tok_++;
        node->token = tok;
        on_starting_.push_back(node);
        pthread_mutex_unlock(&lock_);
        token->value = tok;
        return S_OK;
    }
    HRESULT WINAPI remove_ShutdownStarting(EventRegistrationToken token) override
    {
        HandlerNode *removed = nullptr;
        pthread_mutex_lock(&lock_);
        for (auto it = on_starting_.begin(); it != on_starting_.end(); ++it) {
            if ((*it)->token == token.value) { removed = *it; on_starting_.erase(it); break; }
        }
        pthread_mutex_unlock(&lock_);
        if (removed) removed->release();
        return S_OK;
    }
    HRESULT WINAPI add_ShutdownCompleted(ITypedEventHandler_CM_ *handler, EventRegistrationToken *token) override
    {
        if (!token) return E_POINTER;
        token->value = 0;
        if (!handler) return E_INVALIDARG;
        handler->AddRef();
        HandlerNode *node = new HandlerNode{ 0, handler, 1 };
        pthread_mutex_lock(&lock_);
        int64_t tok = next_tok_++;
        node->token = tok;
        on_completed_.push_back(node);
        pthread_mutex_unlock(&lock_);
        token->value = tok;
        return S_OK;
    }
    HRESULT WINAPI remove_ShutdownCompleted(EventRegistrationToken token) override
    {
        HandlerNode *removed = nullptr;
        pthread_mutex_lock(&lock_);
        for (auto it = on_completed_.begin(); it != on_completed_.end(); ++it) {
            if ((*it)->token == token.value) { removed = *it; on_completed_.erase(it); break; }
        }
        pthread_mutex_unlock(&lock_);
        if (removed) removed->release();
        return S_OK;
    }
};

HRESULT WINAPI DispatcherQueue2TearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI DispatcherQueue2TearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI DispatcherQueue2TearOff::Release() { return owner->Release(); }
HRESULT WINAPI DispatcherQueue2TearOff::GetIids(ULONG *count, GUID **iids) { return owner->GetIids(count, iids); }
HRESULT WINAPI DispatcherQueue2TearOff::GetRuntimeClassName(HSTRING *name) { return owner->GetRuntimeClassName(name); }
HRESULT WINAPI DispatcherQueue2TearOff::GetTrustLevel(int *level) { return owner->GetTrustLevel(level); }
HRESULT WINAPI DispatcherQueue2TearOff::get_HasThreadAccess(BYTE *value)
{
    if (!value) return E_POINTER;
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
    if (queue_) {
        queue_->control_timer(timer_id_, 0, false);
        queue_->unregister_timer(this);
        queue_->Release();
    }
    for (auto *n : ticks_) if (n) n->release();
    pthread_mutex_destroy(&lock_);
}

HRESULT WINAPI DispatcherQueueTimerImpl::Start()
{
    UINT ms = interval_ms();
    if (!queue_ || !queue_->control_timer(timer_id_, ms, true)) return S_OK;
    pthread_mutex_lock(&lock_);
    running_ = true;
    pthread_mutex_unlock(&lock_);
    return S_OK;
}

HRESULT WINAPI DispatcherQueueTimerImpl::Stop()
{
    pthread_mutex_lock(&lock_);
    running_ = false;
    pthread_mutex_unlock(&lock_);
    if (queue_) queue_->control_timer(timer_id_, 0, false);
    return S_OK;
}

void DispatcherQueueTimerImpl::stop_on_shutdown()
{
    pthread_mutex_lock(&lock_);
    running_ = false;
    pthread_mutex_unlock(&lock_);
}

void DispatcherQueueTimerImpl::fire_on_dispatcher_thread()
{
    std::vector<HandlerNode *> handlers;
    bool one_shot = false;
    pthread_mutex_lock(&lock_);
    if (!running_) {
        pthread_mutex_unlock(&lock_);
        return;
    }
    if (!repeating_) {
        running_ = false;
        one_shot = true;
    }
    for (auto *n : ticks_) {
        if (n) { n->addref(); handlers.push_back(n); }
    }
    pthread_mutex_unlock(&lock_);

    if (one_shot && queue_) {
        HWND h = queue_->msg_hwnd();
        if (h) cm_kill_timer(h, timer_id_);
    }
    for (auto *n : handlers) {
        n->handler->Invoke(this, nullptr);
        n->release();
    }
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
        pthread_mutex_lock(&g_dq_table_lock);
        for (const auto &p : g_hwnd_queues) {
            if (p.first == hwnd) { if (p.second->try_addref()) q = p.second; break; }
        }
        pthread_mutex_unlock(&g_dq_table_lock);
        if (q) {
            if (msg == WM_DQ_WAKE_) q->drain_work_items(64);
            else if (msg == WM_DQ_SHUTDOWN_) q->perform_shutdown_on_thread();
            else if (msg == WM_DQ_TIMER_CTL_) q->handle_timer_ctl((UINT_PTR)wp, lp);
            else if (msg == WM_TIMER_) q->handle_wm_timer((UINT_PTR)wp);
            q->Release();
            return 0;
        }
        if (msg == WM_DQ_SHUTDOWN_) {
            /* Queue already destroyed cross-thread (H3): destroy orphaned message window on owning thread. */
            cm_destroy_window(hwnd);
            return 0;
        }
    }
    if (msg == WM_NCDESTROY_) {
        pthread_mutex_lock(&g_dq_table_lock);
        for (auto it = g_hwnd_queues.begin(); it != g_hwnd_queues.end(); ++it) {
            if (it->first == hwnd) { g_hwnd_queues.erase(it); break; }
        }
        pthread_mutex_unlock(&g_dq_table_lock);
    }
    typedef LRESULT (WINAPI *def_t)(HWND, UINT, WPARAM, LPARAM);
    static void *slot_;
    auto pDef = (def_t)tt_cached_builtin(&slot_, "user32", "DefWindowProcW");
    return pDef ? pDef(hwnd, msg, wp, lp) : 0;
}

HWND create_dq_message_window()
{
    static const WCHAR cls[] = { 'C','o','r','e','M','s','g','D','q','W','n','d',0 };
    struct WNDCLASSW_cm {
        UINT style; void *proc; int cbc, cbw;
        HINSTANCE inst; HICON icon; HCURSOR cur; HBRUSH bg;
        const WCHAR *menu, *name;
    } wc = {};
    wc.proc = (void *)dq_wndproc;
    wc.name = cls;
    cm_api<WORD (WINAPI *)(const WNDCLASSW_cm *)>("user32", "RegisterClassW")(&wc);
    typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    return cm_api<cw_t>("user32", "CreateWindowExW")(
        0, cls, cls, 0, 0, 0, 0, 0, (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */, nullptr, nullptr, nullptr);
}

struct DedicatedStartCtx {
    DispatcherQueueImpl *queue;
    int32_t apartment_type;
    HANDLE ready_ev;
    HRESULT hr;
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
        if (auto pCoInit = cm_api<coinit_t>("ole32", "CoInitializeEx")) {
            if (pCoInit(nullptr, 2 /* COINIT_APARTMENTTHREADED */) >= 0) com_inited = true;
        }
    }

    HWND hwnd = create_dq_message_window();
    if (!hwnd) {
        ctx->hr = E_FAIL;
        cm_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(ev);
        if (com_inited) cm_api<void (WINAPI *)(void)>("ole32", "CoUninitialize")();
        q->Release();
        return 1;
    }

    q->attach_thread(cm_current_tid(), hwnd);
    ctx->hr = S_OK;
    cm_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(ev);

    /* Pump Win32 messages until ShutdownQueueAsync posts WM_QUIT */
    typedef BOOL (WINAPI *gm_t)(MSG_cm *, HWND, UINT, UINT);
    typedef BOOL (WINAPI *tm_t)(const MSG_cm *);
    typedef LRESULT (WINAPI *dm_t)(const MSG_cm *);
    auto pGetMsg = cm_api<gm_t>("user32", "GetMessageW");
    auto pTransMsg = cm_api<tm_t>("user32", "TranslateMessage");
    auto pDispMsg = cm_api<dm_t>("user32", "DispatchMessageW");

    MSG_cm msg = {};
    while (pGetMsg && pGetMsg(&msg, nullptr, 0, 0) > 0) {
        if (pTransMsg) pTransMsg(&msg);
        if (pDispMsg) pDispMsg(&msg);
    }

    q->perform_shutdown_on_thread();
    if (com_inited) cm_api<void (WINAPI *)(void)>("ole32", "CoUninitialize")();
    q->Release();
    return 0;
}

/* ---- DispatcherQueueController */

class DispatcherQueueControllerImpl final : public IDispatcherQueueController_CM {
    LONG refs_ = 1;
    DispatcherQueueImpl *queue_;
    HANDLE worker_thread_;

    ~DispatcherQueueControllerImpl()
    {
        if (queue_) {
            queue_->request_shutdown(nullptr);
            if (worker_thread_) {
                if (cm_current_tid() != queue_->owner_tid()) {
                    cm_api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(worker_thread_, 5000);
                }
                cm_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(worker_thread_);
                worker_thread_ = nullptr;
            }
            queue_->Release();
        } else if (worker_thread_) {
            cm_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(worker_thread_);
        }
    }

public:
    DispatcherQueueControllerImpl(DispatcherQueueImpl *q, HANDLE thread) : queue_(q), worker_thread_(thread)
    {
        if (queue_) queue_->AddRef();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        GUID g = {};
        memcpy(&g, &iid, sizeof g);
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IDispatcherQueueController_CM) {
            *out = static_cast<IDispatcherQueueController_CM *>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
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
    HRESULT WINAPI GetTrustLevel(int *level) override { if (!level) return E_POINTER; *level = 0; return S_OK; }

    HRESULT WINAPI get_DispatcherQueue(IDispatcherQueue_CM **value) override
    {
        if (!value) return E_POINTER;
        *value = nullptr;
        if (!queue_) return E_FAIL;
        queue_->AddRef();
        *value = queue_;
        return S_OK;
    }

    HRESULT WINAPI ShutdownQueueAsync(IAsyncAction_CM **operation) override
    {
        if (!operation) return E_POINTER;
        *operation = nullptr;
        if (!queue_) return E_FAIL;
        return queue_->request_shutdown(operation);
    }
};

HRESULT create_dq_controller_impl(DispatcherQueueOptions_ options, IDispatcherQueueController_CM **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (options.dwSize != sizeof(DispatcherQueueOptions_)) return E_INVALIDARG;
    if (options.threadType != DQTYPE_DEDICATED_ && options.threadType != DQTYPE_CURRENT_) return E_INVALIDARG;
    if (options.apartmentType < DQTAT_NONE_ || options.apartmentType > DQTAT_STA_) return E_INVALIDARG;

    if (options.threadType == DQTYPE_CURRENT_) {
        if (options.apartmentType != DQTAT_NONE_) return E_INVALIDARG;
        DWORD tid = cm_current_tid();
        pthread_mutex_lock(&g_dq_table_lock);
        for (const auto &p : g_tid_queues) {
            if (p.first == tid) {
                pthread_mutex_unlock(&g_dq_table_lock);
                return HRESULT_ALREADY_EXISTS_;
            }
        }
        pthread_mutex_unlock(&g_dq_table_lock);

        HWND hwnd = create_dq_message_window();
        if (!hwnd) return E_FAIL;
        DispatcherQueueImpl *q = new DispatcherQueueImpl(false);
        q->attach_thread(tid, hwnd);
        DispatcherQueueControllerImpl *ctrl = new DispatcherQueueControllerImpl(q, nullptr);
        q->Release();
        *out = ctrl;
        return S_OK;
    }

    /* DQTYPE_THREAD_DEDICATED */
    typedef HANDLE (WINAPI *ce_t)(void *, BOOL, BOOL, const WCHAR *);
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    HANDLE ev = cm_api<ce_t>("kernel32", "CreateEventW")(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return E_OUTOFMEMORY;

    DispatcherQueueImpl *q = new DispatcherQueueImpl(true);
    q->AddRef();   /* worker thread owns a reference */
    DedicatedStartCtx ctx = { q, options.apartmentType, ev, E_FAIL };

    HANDLE th = cm_api<ct_t>("kernel32", "CreateThread")(nullptr, 0, dq_worker_main, &ctx, 0, nullptr);
    if (!th) {
        cm_api<ch_t>("kernel32", "CloseHandle")(ev);
        q->Release();   /* release worker's ref */
        q->Release();   /* release our ref */
        return E_OUTOFMEMORY;
    }

    cm_api<wfso_t>("kernel32", "WaitForSingleObject")(ev, 0xFFFFFFFFu /* INFINITE */);
    cm_api<ch_t>("kernel32", "CloseHandle")(ev);
    if (ctx.hr < 0) {
        cm_api<wfso_t>("kernel32", "WaitForSingleObject")(th, 5000);
        cm_api<ch_t>("kernel32", "CloseHandle")(th);
        q->Release();
        return ctx.hr;
    }

    DispatcherQueueControllerImpl *ctrl = new DispatcherQueueControllerImpl(q, th);
    q->Release();
    *out = ctrl;
    return S_OK;
}

/* ---- WinRT Activation Factories (Windows.System.DispatcherQueue / DispatcherQueueController) */

class DispatcherQueueFactory;
struct DqStaticsTearOff final : IDispatcherQueueStatics_CM {
    DispatcherQueueFactory *owner;
    explicit DqStaticsTearOff(DispatcherQueueFactory *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override;
    HRESULT WINAPI GetTrustLevel(int *level) override;
    HRESULT WINAPI GetForCurrentThread(IDispatcherQueue_CM **result) override;
};

class DispatcherQueueFactory final : public tt::Com<DispatcherQueueFactory, tt::IActivationFactory> {
    DqStaticsTearOff statics_{ this };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        GUID g = {};
        memcpy(&g, &iid, sizeof g);
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory) {
            *out = static_cast<tt::IActivationFactory *>(this);
            AddRef();
            return S_OK;
        }
        if (g == IID_IDispatcherQueueStatics_CM) {
            *out = static_cast<IDispatcherQueueStatics_CM *>(&statics_);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IActivationFactory, &IID_IDispatcherQueueStatics_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.System.DispatcherQueue", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override { if (!level) return E_POINTER; *level = 0; return S_OK; }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override
    {
        if (out) *out = nullptr;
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
    if (!result) return E_POINTER;
    *result = nullptr;
    DWORD tid = cm_current_tid();
    DispatcherQueueImpl *q = nullptr;
    pthread_mutex_lock(&g_dq_table_lock);
    for (const auto &p : g_tid_queues) {
        if (p.first == tid) { if (p.second->try_addref()) q = p.second; break; }
    }
    pthread_mutex_unlock(&g_dq_table_lock);
    *result = q;
    return S_OK;
}

class DispatcherQueueControllerFactory;
struct DqcStaticsTearOff final : IDispatcherQueueControllerStatics_CM {
    DispatcherQueueControllerFactory *owner;
    explicit DqcStaticsTearOff(DispatcherQueueControllerFactory *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override;
    HRESULT WINAPI GetTrustLevel(int *level) override;
    HRESULT WINAPI CreateOnDedicatedThread(IDispatcherQueueController_CM **result) override;
};

class DispatcherQueueControllerFactory final : public tt::Com<DispatcherQueueControllerFactory, tt::IActivationFactory> {
    DqcStaticsTearOff statics_{ this };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        GUID g = {};
        memcpy(&g, &iid, sizeof g);
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory) {
            *out = static_cast<tt::IActivationFactory *>(this);
            AddRef();
            return S_OK;
        }
        if (g == IID_IDispatcherQueueControllerStatics_CM) {
            *out = static_cast<IDispatcherQueueControllerStatics_CM *>(&statics_);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IActivationFactory, &IID_IDispatcherQueueControllerStatics_CM });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.System.DispatcherQueueController", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override { if (!level) return E_POINTER; *level = 0; return S_OK; }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override
    {
        if (out) *out = nullptr;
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
    DispatcherQueueFactory *s = new DispatcherQueueFactory();
    HRESULT hr = s->QueryInterface(iid, out);
    s->Release();
    return hr;
}

HRESULT dqc_factory(const GUID &iid, void **out)
{
    DispatcherQueueControllerFactory *s = new DispatcherQueueControllerFactory();
    HRESULT hr = s->QueryInterface(iid, out);
    s->Release();
    return hr;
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

}   /* namespace */

TT_WINRT_CLASS(DispatcherQueue, u"Windows.System.DispatcherQueue", dq_factory)
TT_WINRT_CLASS(DispatcherQueueController, u"Windows.System.DispatcherQueueController", dqc_factory)

/* ================================================================== coremessaging.dll exports */

static WINAPI HRESULT tt_CreateDispatcherQueueController(DispatcherQueueOptions_ options, IDispatcherQueueController_CM **dispatcherQueueController)
{
    return create_dq_controller_impl(options, dispatcherQueueController);
}

static WINAPI HRESULT tt_cm_DllCanUnloadNow() { return S_FALSE; }

static WINAPI HRESULT tt_cm_DllGetActivationFactory(HSTRING activatableClassId, tt::IActivationFactory **factory)
{
    if (!factory) return E_POINTER;
    *factory = nullptr;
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
    (void)activatableClassId;
    if (!factory) return E_POINTER;
    *factory = nullptr;
    return CLASS_E_CLASSNOTAVAILABLE_CM_;
}

static WINAPI HRESULT tt_ta_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid) return E_INVALIDARG;
    return CLASS_E_CLASSNOTAVAILABLE_CM_;
}

static WINAPI ULONG tt_RegisterAppStateChangeNotification(void *routine, void *context, void **registration)
{
    if (!registration) return 87 /* ERROR_INVALID_PARAMETER */;
    *registration = nullptr;
    if (!routine) return 87 /* ERROR_INVALID_PARAMETER */;
    pthread_mutex_lock(&g_appstate_lock);
    uintptr_t h = g_appstate_next++;
    if (g_appstate_next == 0) g_appstate_next = 0x41530001u;
    g_appstate_regs.push_back({ (void *)h, routine, context });
    pthread_mutex_unlock(&g_appstate_lock);
    *registration = (void *)h;
    return 0 /* ERROR_SUCCESS */;
}

static WINAPI void tt_UnregisterAppStateChangeNotification(void *registration)
{
    if (!registration) return;
    pthread_mutex_lock(&g_appstate_lock);
    for (auto it = g_appstate_regs.begin(); it != g_appstate_regs.end(); ++it) {
        if (it->handle == registration) {
            g_appstate_regs.erase(it);
            break;
        }
    }
    pthread_mutex_unlock(&g_appstate_lock);
}

static WINAPI ULONG tt_RegisterAppConstrainedChangeNotification(void *routine, void *context, void **registration)
{
    if (!registration) return 87 /* ERROR_INVALID_PARAMETER */;
    *registration = nullptr;
    if (!routine) return 87 /* ERROR_INVALID_PARAMETER */;
    pthread_mutex_lock(&g_appconstrain_lock);
    uintptr_t h = g_appconstrain_next++;
    if (g_appconstrain_next == 0) g_appconstrain_next = 0x41430001u;
    g_appconstrain_regs.push_back({ (void *)h, routine, context });
    pthread_mutex_unlock(&g_appconstrain_lock);
    *registration = (void *)h;
    return 0 /* ERROR_SUCCESS */;
}

static WINAPI void tt_UnregisterAppConstrainedChangeNotification(void *registration)
{
    if (!registration) return;
    pthread_mutex_lock(&g_appconstrain_lock);
    for (auto it = g_appconstrain_regs.begin(); it != g_appconstrain_regs.end(); ++it) {
        if (it->handle == registration) {
            g_appconstrain_regs.erase(it);
            break;
        }
    }
    pthread_mutex_unlock(&g_appconstrain_lock);
}

TT_EXPORTS("coremessaging", coremessaging,
    TT_X(CreateDispatcherQueueController),
    { "DllCanUnloadNow", (void *)tt_cm_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_cm_DllGetActivationFactory })

TT_EXPORTS("twinapi.appcore", twinapi_appcore,
    TT_X(RegisterAppStateChangeNotification),
    TT_X(UnregisterAppStateChangeNotification),
    TT_X(RegisterAppConstrainedChangeNotification),
    TT_X(UnregisterAppConstrainedChangeNotification),
    { "DllCanUnloadNow", (void *)tt_ta_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_ta_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_ta_DllGetClassObject })
