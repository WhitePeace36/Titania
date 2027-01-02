/*
 * Builtin comsvcs.dll (COM+ Services runtime APIs).
 * Companion to src/p123_com_classes.cpp (DllGetClassObject/DllCanUnloadNow/
 * DllRegisterServer/DllUnregisterServer + DispenserManager/NewMoniker/
 * SharedPropertyGroupManager).
 */
#include "titania.h"
#include "com.h"
#include "util/com_slots.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <cstring>
#include <new>
#include <string>
#include <unordered_set>

#define COMSVCS_API(dll, name, ret, ...) TT_BUILTIN_FN(dll, name, ret __VA_OPT__(,) __VA_ARGS__)

[[gnu::noinline]] static bool cs_peek_wlen(const WCHAR *s, size_t *out)
{
    return tt_peek_len(s, out);
}

namespace tt_comsvcs_com {

TT_GUID(CLSID_CServiceConfig_,      0xecabb0c8, 0x7f19, 0x11d2, 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a);
TT_GUID(IID_IObjectContext_,        0x51372ae0, 0xcae7, 0x11cf, 0xbe, 0x81, 0x00, 0xaa, 0x00, 0xa2, 0xfa, 0x25);
TT_GUID(IID_IMTSActivity_,          0x51372aeb, 0xcae7, 0x11cf, 0xbe, 0x81, 0x00, 0xaa, 0x00, 0xa2, 0xfa, 0x25);
TT_GUID(IID_IContextState_,         0x3c05e54b, 0xa42a, 0x11d2, 0xaf, 0xc4, 0x00, 0xc0, 0x4f, 0x8e, 0xe1, 0xc4);
TT_GUID(IID_ITransactionStatus_,    0x594be71a, 0x4bc4, 0x438b, 0x91, 0x97, 0xcf, 0xd1, 0x76, 0x24, 0x8b, 0x09);
TT_GUID(IID_IServiceCall_,          0xbd3e2e12, 0x42dd, 0x40f4, 0xa0, 0x9a, 0x95, 0xa5, 0x0c, 0x58, 0x30, 0x4b);
TT_GUID(IID_IServiceActivity_,      0x67532e0c, 0x9e2f, 0x4450, 0xa3, 0x54, 0x03, 0x56, 0x33, 0x94, 0x4e, 0x17);
TT_GUID(IID_IServiceTransactionConfigBase_, 0x772b3fbe, 0x6ffd, 0x42fb, 0xb5, 0xf8, 0x8f, 0x9b, 0x26, 0x0f, 0x38, 0x10);
TT_GUID(IID_IServiceTransactionConfig_,     0x59f4c2a3, 0xd3d7, 0x4a31, 0xb6, 0xe4, 0x6a, 0xb3, 0x17, 0x7c, 0x50, 0xb9);

constexpr HRESULT CONTEXT_E_ABORTED_   = (HRESULT)0x8004E002u;
constexpr HRESULT CONTEXT_E_NOCONTEXT_ = (HRESULT)0x8004E004u;
constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111u;
constexpr HRESULT CO_E_NOTINITIALIZED_ = (HRESULT)0x800401F0u;

struct IServiceCall_ : tt::IUnknown {
    virtual HRESULT WINAPI OnCall() = 0;
};

struct IServiceActivity_ : tt::IUnknown {
    virtual HRESULT WINAPI SynchronousCall(IServiceCall_ *pIServiceCall) = 0;
    virtual HRESULT WINAPI AsynchronousCall(IServiceCall_ *pIServiceCall) = 0;
    virtual HRESULT WINAPI BindToCurrentThread() = 0;
    virtual HRESULT WINAPI UnbindFromThread() = 0;
};

struct IMTSCall_ : tt::IUnknown {
    virtual HRESULT WINAPI OnCall() = 0;
};

struct IMTSActivity_ : tt::IUnknown {
    virtual HRESULT WINAPI SynchronousCall(IMTSCall_ *pCall) = 0;
    virtual HRESULT WINAPI AsyncCall(IMTSCall_ *pCall) = 0;
    virtual void    WINAPI Reserved1() = 0;
    virtual HRESULT WINAPI BindToCurrentThread() = 0;
    virtual HRESULT WINAPI UnbindFromThread() = 0;
};

struct ITransactionStatus_ : tt::IUnknown {
    virtual HRESULT WINAPI SetTransactionStatus(HRESULT hrStatus) = 0;
    virtual HRESULT WINAPI GetTransactionStatus(HRESULT *pHrStatus) = 0;
};

struct IObjectContext_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(const GUID &rclsid, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI SetComplete() = 0;
    virtual HRESULT WINAPI SetAbort() = 0;
    virtual HRESULT WINAPI EnableCommit() = 0;
    virtual HRESULT WINAPI DisableCommit() = 0;
    virtual BOOL    WINAPI IsInTransaction() = 0;
    virtual BOOL    WINAPI IsSecurityEnabled() = 0;
    virtual HRESULT WINAPI IsCallerInRole(WCHAR *bstrRole, BOOL *pfIsInRole) = 0;
};

struct IContextState_ : tt::IUnknown {
    virtual HRESULT WINAPI SetDeactivateOnReturn(SHORT bDeactivate) = 0;
    virtual HRESULT WINAPI GetDeactivateOnReturn(SHORT *pbDeactivate) = 0;
    virtual HRESULT WINAPI SetMyTransactionVote(int txVote) = 0;
    virtual HRESULT WINAPI GetMyTransactionVote(int *ptxVote) = 0;
};

struct IServiceTransactionConfigBase_ : tt::IUnknown {
    virtual HRESULT WINAPI ConfigureTransaction(int cscConfig) = 0;
    virtual HRESULT WINAPI IsolationLevel(int isoLevel) = 0;
    virtual HRESULT WINAPI TransactionTimeout(ULONG ulTimeout) = 0;
    virtual HRESULT WINAPI BringYourOwnTransaction(const WCHAR *szTipURL) = 0;
    virtual HRESULT WINAPI NewTransactionDescription(const WCHAR *szTxDesc) = 0;
};

struct IServiceTransactionConfig_ : IServiceTransactionConfigBase_ {
    virtual HRESULT WINAPI ConfigureBYOT(tt::IUnknown *pITxByot) = 0;
};

struct ServiceDomainFrame {
    ServiceDomainFrame *prev = nullptr;
    tt::IUnknown       *config = nullptr;
    ULONG_PTR           id = 0;
    LONG                refs = 1;
    int                 tx_vote = 0;      /* 0 = TxCommit, 1 = TxAbort */
    SHORT               deactivate = 0;
    bool                in_transaction = false;

    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this; }
};

static ULONG g_next_domain_id = 1;
static ULONG g_mta_queued_items = 0;
static ULONG g_mta_busy_threads = 0;
static LONG  g_last_recycle_reason = 0;

struct ServiceDomainSlot {
    tt_thread *owner = nullptr;   /* pinned via tt_thread_ref */
    uint64_t serial = 0;
    ServiceDomainFrame *top = nullptr;
    ServiceDomainSlot *prev = nullptr, *next = nullptr;
};
static pthread_mutex_t g_sd_tls_lock = PTHREAD_MUTEX_INITIALIZER;
static ServiceDomainSlot *g_sd_tls_head = nullptr;
static ServiceDomainFrame *g_sd_deferred_frames = nullptr;
static void sd_tls_drain_hook(void);
TT_RETIRE_DRAIN_HOOK(g_sd_tls_drain_hook, sd_tls_drain_hook)

static void sd_retire_frames_locked(ServiceDomainFrame *frames, ServiceDomainFrame *&free_list)
{
    while (frames) {
        ServiceDomainFrame *f = frames;
        frames = f->prev;
        f->prev = nullptr;
        if (f->config) {
            f->prev = g_sd_deferred_frames;
            __atomic_store_n(&g_sd_deferred_frames, f, __ATOMIC_RELEASE);
        } else {
            f->prev = free_list;
            free_list = f;
        }
    }
}
static void sd_free_plain_frames(ServiceDomainFrame *free_list)
{
    while (free_list) {
        ServiceDomainFrame *f = free_list;
        free_list = f->prev;
        f->prev = nullptr;
        f->release();
    }
}
static void sd_drain_frames_rearming(void *vp)
{
    ServiceDomainFrame *head = static_cast<ServiceDomainFrame *>(vp);
    while (head) {
        ServiceDomainFrame *f = head;
        head = f->prev;
        f->prev = nullptr;
        tt::IUnknown *cfg = f->config;
        f->config = nullptr;
        f->release();
        if (!tt_unwind_ending && cfg && tt_thread_has_teb() && tt_probe_com_slots(cfg, {2}, false)) {
            tt::UnwindUndo retry(head, sd_drain_frames_rearming);
            { tt::AppCall app; cfg->Release(); }
            retry.end();
        }
    }
}
static ServiceDomainSlot *g_sd_retired_slots = nullptr;
static ServiceDomainFrame *g_sd_plain_frames = nullptr;
static void sd_retire_slot(ServiceDomainSlot *s)
{
    ServiceDomainSlot *head = __atomic_load_n(&g_sd_retired_slots, __ATOMIC_RELAXED);
    do { s->next = head; }
    while (!__atomic_compare_exchange_n(&g_sd_retired_slots, &head, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_sd_tls_drain_hook);
}
static void sd_repush_retired_slots(void *p)
{
    auto *list = static_cast<ServiceDomainSlot *>(p);
    if (!list) return;
    ServiceDomainSlot *tail = list;
    while (tail->next) tail = tail->next;
    ServiceDomainSlot *head = __atomic_load_n(&g_sd_retired_slots, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&g_sd_retired_slots, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_sd_tls_drain_hook);
}
static void sd_repush_plain_frames(void *p)
{
    auto *list = static_cast<ServiceDomainFrame *>(p);
    if (!list) return;
    ServiceDomainFrame *tail = list;
    while (tail->prev) tail = tail->prev;
    ServiceDomainFrame *head = __atomic_load_n(&g_sd_plain_frames, __ATOMIC_RELAXED);
    do { tail->prev = head; }
    while (!__atomic_compare_exchange_n(&g_sd_plain_frames, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_sd_tls_drain_hook);
}
static void sd_drain_retired_slots(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_sd_retired_slots, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_sd_tls_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, sd_repush_retired_slots, /*at_end=*/true);
    ServiceDomainSlot *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_sd_retired_slots, (ServiceDomainSlot *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        ServiceDomainSlot *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush_u.held(list);
        }
        if (cur->owner) tt_thread_unref(cur->owner);
        delete cur;
    }
    repush_u.end();
}
/* 100% host-only drain hook: moves dead threads' config frames onto g_sd_deferred_frames in one lock. */
static void sd_tls_drain_hook(void)
{
    sd_drain_retired_slots();
    if (__builtin_expect(!__atomic_load_n(&g_sd_tls_head, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_sd_plain_frames, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_sd_tls_drain_hook);
        return;
    }
    tt::UnwindUndo repush_slots(nullptr, sd_repush_retired_slots, /*at_end=*/true);
    tt::UnwindUndo repush_frames(nullptr, sd_repush_plain_frames, /*at_end=*/true);
    ServiceDomainSlot *dead_slots = nullptr;
    ServiceDomainFrame *free_frames = nullptr;
    bool any_live = false;
    {
        tt::SysvScopedLock l(g_sd_tls_lock);
        free_frames = __atomic_exchange_n(&g_sd_plain_frames, (ServiceDomainFrame *)nullptr, __ATOMIC_ACQ_REL);
        for (ServiceDomainSlot *s = g_sd_tls_head; s; ) {
            ServiceDomainSlot *nx = s->next;
            if (s->owner && __atomic_load_n(&s->owner->finished, __ATOMIC_ACQUIRE) != 0) {
                if (s->prev) s->prev->next = s->next; else g_sd_tls_head = s->next;
                if (s->next) s->next->prev = s->prev;
                s->prev = nullptr;
                sd_retire_frames_locked(s->top, free_frames);
                s->top = nullptr;
                s->next = dead_slots;
                dead_slots = s;
            }
            s = nx;
        }
        any_live = (g_sd_tls_head != nullptr);
        repush_slots.held(dead_slots);
        repush_frames.held(free_frames);
    }
    while (dead_slots) {
        ServiceDomainSlot *cur = dead_slots;
        {
            tt::NoStop ns;
            dead_slots = cur->next;
            cur->next = nullptr;
            repush_slots.held(dead_slots);
        }
        if (cur->owner) tt_thread_unref(cur->owner);
        delete cur;
    }
    repush_slots.end();
    while (free_frames) {
        ServiceDomainFrame *cur = free_frames;
        {
            tt::NoStop ns;
            free_frames = cur->prev;
            cur->prev = nullptr;
            repush_frames.held(free_frames);
        }
        cur->release();
    }
    repush_frames.end();
    if (any_live) tt_retire_drain_mark(&g_sd_tls_drain_hook);
}
static void drain_retired_async_items(void);
static void sd_drain_deferred(void)
{
    sd_tls_drain_hook();
    if (__builtin_expect(!__atomic_load_n(&g_sd_deferred_frames, __ATOMIC_ACQUIRE), 1)) {
        drain_retired_async_items();
        return;
    }
    if (__builtin_expect(tt_unwind_ending || tt_nosuspend != 0 || !tt_thread_has_teb(), 0)) return;
    for (;;) {
        ServiceDomainFrame *f = nullptr;
        {
            tt::SysvScopedLock l(g_sd_tls_lock);
            f = g_sd_deferred_frames;
            if (f) __atomic_store_n(&g_sd_deferred_frames, f->prev, __ATOMIC_RELEASE);
        }
        if (!f) break;
        f->prev = nullptr;
        tt::IUnknown *cfg = f->config;
        f->config = nullptr;
        f->release();
        if (cfg && tt_probe_com_slots(cfg, {2}, false)) {
            tt::AppCall app;
            cfg->Release();
        }
    }
    drain_retired_async_items();
}

struct ServiceDomainTls {
    uint64_t serial = 0;
    ServiceDomainSlot *slot = nullptr;
    ServiceDomainFrame *top() const { return slot ? slot->top : nullptr; }
    ~ServiceDomainTls()
    {
        if (!slot) return;
        ServiceDomainSlot *target = slot;
        slot = nullptr;
        tt_thread *ow = nullptr;
        ServiceDomainSlot *to_del = nullptr;
        ServiceDomainFrame *direct_frames = nullptr;
        ServiceDomainFrame *free_frames = nullptr;
        {
            tt::SysvScopedLock l(g_sd_tls_lock);
            for (ServiceDomainSlot *s = g_sd_tls_head; s; s = s->next) {
                if (s == target && s->serial == serial) {
                    if (s->prev) s->prev->next = s->next; else g_sd_tls_head = s->next;
                    if (s->next) s->next->prev = s->prev;
                    s->prev = s->next = nullptr;
                    ow = s->owner;
                    s->owner = nullptr;
                    bool finished = ow && __atomic_load_n(&ow->finished, __ATOMIC_ACQUIRE) != 0;
                    ServiceDomainFrame *frames = s->top;
                    s->top = nullptr;
                    to_del = s;
                    if (frames) {
                        if (!finished && !tt_unwind_ending && tt_thread_has_teb())
                            direct_frames = frames;
                        else
                            sd_retire_frames_locked(frames, free_frames);
                    }
                    break;
                }
            }
        }
        if (ow) tt_thread_unref(ow);
        delete to_del;
        sd_free_plain_frames(free_frames);
        if (direct_frames) sd_drain_frames_rearming(direct_frames);
    }
};

static thread_local ServiceDomainTls g_domain_tls;

static pthread_mutex_t g_sc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const void *> g_sc_objs;

struct ServiceConfigObj final : tt::Com<ServiceConfigObj, IServiceTransactionConfig_> {
    int   tx_config_ = 0;  /* 0=NoTx, 1=IfContainerIsTx, 2=CreateIfNecessary, 3=NewTx */
    int   iso_level_ = 0;
    ULONG tx_timeout_ = 0;
    bool  registered_ = false;

    ServiceConfigObj() = default;
    bool register_self()
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (!tt::try_hash_insert_probe(g_sc_objs)) return false;
        g_sc_objs.insert(static_cast<const void *>(this));
        registered_ = true;
        return true;
    }
    ~ServiceConfigObj()
    {
        if (registered_) {
            tt::SysvScopedLock lk(g_sc_lock);
            g_sc_objs.erase(static_cast<const void *>(this));
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IServiceTransactionConfigBase_ ||
            *piid == IID_IServiceTransactionConfig_) {
            AddRef();
            *out = static_cast<IServiceTransactionConfig_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI ConfigureTransaction(int cscConfig) override
    {
        if (cscConfig < 0 || cscConfig > 3) return E_INVALIDARG;
        __atomic_store_n(&tx_config_, cscConfig, __ATOMIC_RELEASE);
        return S_OK;
    }

    HRESULT WINAPI IsolationLevel(int isoLevel) override
    {
        if (isoLevel < 0 || isoLevel > 4) return E_INVALIDARG;
        __atomic_store_n(&iso_level_, isoLevel, __ATOMIC_RELEASE);
        return S_OK;
    }

    HRESULT WINAPI TransactionTimeout(ULONG ulTimeout) override
    {
        __atomic_store_n(&tx_timeout_, ulTimeout, __ATOMIC_RELEASE);
        return S_OK;
    }

    HRESULT WINAPI BringYourOwnTransaction(const WCHAR *szTipURL) override
    {
        if (szTipURL) {
            size_t n = 0;
            if (!cs_peek_wlen(szTipURL, &n)) return E_INVALIDARG;
        }
        return S_OK;
    }

    HRESULT WINAPI NewTransactionDescription(const WCHAR *szTxDesc) override
    {
        if (szTxDesc) {
            size_t n = 0;
            if (!cs_peek_wlen(szTxDesc, &n)) return E_INVALIDARG;
        }
        return S_OK;
    }

    HRESULT WINAPI ConfigureBYOT(tt::IUnknown *pITxByot) override
    {
        if (pITxByot && !tt_probe_com_slots(pITxByot, {}, true)) return E_INVALIDARG;
        return S_OK;
    }
};

struct ObjectContextObj;

struct ContextStateTearOff final : IContextState_ {
    ObjectContextObj *parent_;
    explicit ContextStateTearOff(ObjectContextObj *p) : parent_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI SetDeactivateOnReturn(SHORT bDeactivate) override;
    HRESULT WINAPI GetDeactivateOnReturn(SHORT *pbDeactivate) override;
    HRESULT WINAPI SetMyTransactionVote(int txVote) override;
    HRESULT WINAPI GetMyTransactionVote(int *ptxVote) override;
};

struct ObjectContextObj final : tt::Com<ObjectContextObj, IObjectContext_> {
    ContextStateTearOff state_iface_{ this };
    ServiceDomainFrame *domain_ = nullptr;
    int   local_tx_vote_ = 0;
    SHORT local_deactivate_ = 0;

    ObjectContextObj() : domain_(g_domain_tls.top())
    {
        if (domain_) domain_->add_ref();
    }
    ~ObjectContextObj()
    {
        if (domain_) domain_->release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IObjectContext_) {
            AddRef();
            *out = static_cast<IObjectContext_ *>(this);
            return S_OK;
        }
        if (*piid == IID_IContextState_) {
            AddRef();
            *out = static_cast<IContextState_ *>(&state_iface_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI CreateInstance(const GUID &rclsid, const GUID &riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        const GUID *pclsid = tt_refiid_ptr(rclsid);
        const GUID *piid = tt_refiid_ptr(riid);
        if (!pclsid || !tt_mem_readable(pclsid, sizeof(GUID)) || !piid || !tt_mem_readable(piid, sizeof(GUID)))
            return E_INVALIDARG;
        auto cci = COMSVCS_API("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
        if (!cci) return E_FAIL;
        return cci(pclsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, piid, ppv);
    }

    HRESULT WINAPI SetComplete() override
    {
        if (domain_) {
            __atomic_store_n(&domain_->tx_vote, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&domain_->deactivate, (SHORT)-1, __ATOMIC_RELEASE);
        }
        local_tx_vote_ = 0;
        local_deactivate_ = -1;
        return S_OK;
    }

    HRESULT WINAPI SetAbort() override
    {
        if (domain_) {
            __atomic_store_n(&domain_->tx_vote, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&domain_->deactivate, (SHORT)-1, __ATOMIC_RELEASE);
        }
        local_tx_vote_ = 1;
        local_deactivate_ = -1;
        return S_OK;
    }

    HRESULT WINAPI EnableCommit() override
    {
        if (domain_) {
            __atomic_store_n(&domain_->tx_vote, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&domain_->deactivate, (SHORT)0, __ATOMIC_RELEASE);
        }
        local_tx_vote_ = 0;
        local_deactivate_ = 0;
        return S_OK;
    }

    HRESULT WINAPI DisableCommit() override
    {
        if (domain_) {
            __atomic_store_n(&domain_->tx_vote, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&domain_->deactivate, (SHORT)0, __ATOMIC_RELEASE);
        }
        local_tx_vote_ = 1;
        local_deactivate_ = 0;
        return S_OK;
    }

    BOOL WINAPI IsInTransaction() override
    {
        return (domain_ && domain_->in_transaction) ? TRUE : FALSE;
    }

    BOOL WINAPI IsSecurityEnabled() override
    {
        /* Win11 26100 (S150-RP-28): plain thread ImpersonateSelf does not enable COM+ declarative security. */
        return FALSE;
    }

    HRESULT WINAPI IsCallerInRole(WCHAR *bstrRole, BOOL *pfIsInRole) override
    {
        /* Win11 26100 (S150-RP-28): NULL pfIsInRole returns E_INVALIDARG; when security is disabled, *pfIsInRole = TRUE. */
        if (!pfIsInRole) return E_INVALIDARG;
        if (!tt_mem_writable(pfIsInRole, sizeof(*pfIsInRole))) return E_POINTER;
        if (bstrRole) {
            std::u16string role;
            if (!tt_probe_copy_wstr(bstrRole, role)) return E_INVALIDARG;
        }
        *pfIsInRole = TRUE;
        return S_OK;
    }
};

HRESULT WINAPI ContextStateTearOff::QueryInterface(const GUID &iid, void **out) { return parent_->QueryInterface(iid, out); }
ULONG   WINAPI ContextStateTearOff::AddRef()  { return parent_->AddRef(); }
ULONG   WINAPI ContextStateTearOff::Release() { return parent_->Release(); }

HRESULT WINAPI ContextStateTearOff::SetDeactivateOnReturn(SHORT bDeactivate)
{
    SHORT v = bDeactivate ? (SHORT)-1 : (SHORT)0;
    if (parent_->domain_) __atomic_store_n(&parent_->domain_->deactivate, v, __ATOMIC_RELEASE);
    parent_->local_deactivate_ = v;
    return S_OK;
}

HRESULT WINAPI ContextStateTearOff::GetDeactivateOnReturn(SHORT *pbDeactivate)
{
    if (!pbDeactivate || !tt_mem_writable(pbDeactivate, sizeof(*pbDeactivate))) return E_POINTER;
    *pbDeactivate = parent_->domain_ ? __atomic_load_n(&parent_->domain_->deactivate, __ATOMIC_ACQUIRE) : parent_->local_deactivate_;
    return S_OK;
}

HRESULT WINAPI ContextStateTearOff::SetMyTransactionVote(int txVote)
{
    if (txVote != 0 && txVote != 1) return E_INVALIDARG;
    if (parent_->domain_) __atomic_store_n(&parent_->domain_->tx_vote, txVote, __ATOMIC_RELEASE);
    parent_->local_tx_vote_ = txVote;
    return S_OK;
}

HRESULT WINAPI ContextStateTearOff::GetMyTransactionVote(int *ptxVote)
{
    if (!ptxVote || !tt_mem_writable(ptxVote, sizeof(*ptxVote))) return E_POINTER;
    *ptxVote = parent_->domain_ ? __atomic_load_n(&parent_->domain_->tx_vote, __ATOMIC_ACQUIRE) : parent_->local_tx_vote_;
    return S_OK;
}

struct ServiceActivityObj;

struct AsyncWorkItem {
    ServiceActivityObj *activity;
    IServiceCall_      *svc_call;
    IMTSCall_          *mts_call;
    bool                domain_pushed;
    bool                busy_counted = false;
    AsyncWorkItem      *next_retired = nullptr;
};

static AsyncWorkItem *g_retired_async_items = nullptr;
static void retire_async_item(AsyncWorkItem *item)
{
    AsyncWorkItem *head = __atomic_load_n(&g_retired_async_items, __ATOMIC_RELAXED);
    do { item->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_async_items, &head, item, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void repush_retired_async_items(void *p)
{
    auto *list = static_cast<AsyncWorkItem *>(p);
    if (!list) return;
    AsyncWorkItem *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    AsyncWorkItem *head = __atomic_load_n(&g_retired_async_items, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_async_items, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

struct MtsActivityTearOff final : IMTSActivity_ {
    ServiceActivityObj *parent_;
    explicit MtsActivityTearOff(ServiceActivityObj *p) : parent_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI SynchronousCall(IMTSCall_ *pCall) override;
    HRESULT WINAPI AsyncCall(IMTSCall_ *pCall) override;
    void    WINAPI Reserved1() override {}
    HRESULT WINAPI BindToCurrentThread() override;
    HRESULT WINAPI UnbindFromThread() override;
};

static HRESULT push_service_domain(tt::IUnknown *config)
{
    sd_drain_deferred();
    if (config && !tt_probe_com_slots(config, {1}, false)) return E_INVALIDARG;
    auto *frame = new (std::nothrow) ServiceDomainFrame();
    if (!frame) return E_OUTOFMEMORY;
    frame->config = config;
    frame->id = (ULONG_PTR)__atomic_fetch_add(&g_next_domain_id, 1, __ATOMIC_RELAXED);
    int tx_cfg = 0;
    if (config) {
        tt::UnwindUndo undo_f(frame, [](void *p) { delete static_cast<ServiceDomainFrame *>(p); });
        { tt::AppCall app; config->AddRef(); }
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (g_sc_objs.count(static_cast<const void *>(config)))
                tx_cfg = __atomic_load_n(&static_cast<const ServiceConfigObj *>(config)->tx_config_, __ATOMIC_ACQUIRE);
        }
        undo_f.end();
    }
    ServiceDomainSlot *fresh_slot = nullptr;
    if (!g_domain_tls.slot) {
        fresh_slot = new (std::nothrow) ServiceDomainSlot();
        if (!fresh_slot) {
            delete frame;
            if (config && tt_probe_com_slots(config, {2}, false)) { tt::AppCall app; config->Release(); }
            return E_OUTOFMEMORY;
        }
    }
    bool mark_hook = false;
    {
        tt::NoStop ns;
        ServiceDomainSlot *slot = g_domain_tls.slot;
        ServiceDomainFrame *prev_top = slot ? slot->top : nullptr;
        frame->prev = prev_top;
        if (tx_cfg == 2 || tx_cfg == 3) frame->in_transaction = true;
        else if (tx_cfg == 1) frame->in_transaction = (prev_top && prev_top->in_transaction);
        if (!slot) {
            slot = fresh_slot;
            fresh_slot = nullptr;
            tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
            if (me) tt_thread_ref(me);
            uint64_t ser = me ? me->serial : ((uint64_t)(uintptr_t)pthread_self() | (1ull << 63));
            slot->owner = me;
            slot->serial = ser;
            slot->top = frame;
            {
                tt::SysvScopedLock l(g_sd_tls_lock);
                slot->next = g_sd_tls_head;
                if (g_sd_tls_head) g_sd_tls_head->prev = slot;
                g_sd_tls_head = slot;
            }
            g_domain_tls.serial = ser;
            g_domain_tls.slot = slot;
            mark_hook = (me != nullptr);
        } else {
            tt::SysvScopedLock l(g_sd_tls_lock);
            slot->top = frame;
        }
    }
    delete fresh_slot;
    if (mark_hook) tt_retire_drain_mark(&g_sd_tls_drain_hook);
    return S_OK;
}

static void pop_service_domain(tt::IUnknown *pUnkStatus)
{
    sd_drain_deferred();
    ServiceDomainFrame *frame = nullptr;
    bool need_slot_drain = false;
    {
        tt::NoStop ns;
        ServiceDomainSlot *slot = g_domain_tls.slot;
        frame = slot ? slot->top : nullptr;
        if (!frame) return;
        if (frame->prev) {
            tt::SysvScopedLock l(g_sd_tls_lock);
            slot->top = frame->prev;
        } else {
            g_domain_tls.slot = nullptr;
            {
                tt::SysvScopedLock l(g_sd_tls_lock);
                slot->top = nullptr;
                if (slot->prev) slot->prev->next = slot->next; else g_sd_tls_head = slot->next;
                if (slot->next) slot->next->prev = slot->prev;
                slot->prev = slot->next = nullptr;
            }
            sd_retire_slot(slot);
            need_slot_drain = true;
        }
        frame->prev = nullptr;
    }
    if (need_slot_drain) sd_drain_retired_slots();
    HRESULT tx_hr = (__atomic_load_n(&frame->tx_vote, __ATOMIC_ACQUIRE) != 0) ? CONTEXT_E_ABORTED_ : S_OK;
    tt::IUnknown *cfg = frame->config;
    frame->config = nullptr;
    frame->release();
    if (pUnkStatus && tt_probe_com_slots(pUnkStatus, {}, true)) {
        tt::UnwindUndo undo_cfg(cfg, [](void *p) {
            auto *c = static_cast<tt::IUnknown *>(p);
            if (c && tt_probe_com_slots(c, {2}, false)) { tt::AppCall app; c->Release(); }
        });
        ITransactionStatus_ *ts = nullptr;
        GUID iid_ts = IID_ITransactionStatus_;
        HRESULT qhr;
        { tt::AppCall app; qhr = pUnkStatus->QueryInterface(iid_ts, (void **)&ts); }
        if (qhr == S_OK && ts) {
            if (tt_probe_com_slots(ts, {3}, true)) {
                tt::UnwindUndo undo_ts(ts, [](void *p) {
                    auto *t = static_cast<ITransactionStatus_ *>(p);
                    if (tt_probe_com_slots(t, {2}, false)) { tt::AppCall app; t->Release(); }
                });
                { tt::AppCall app; ts->SetTransactionStatus(tx_hr); }
                undo_ts.end();
            }
            if (tt_probe_com_slots(ts, {2}, false)) { tt::AppCall app; ts->Release(); }
        }
        undo_cfg.end();
    }
    if (cfg && tt_probe_com_slots(cfg, {2}, false)) { tt::AppCall app; cfg->Release(); }
}

struct ServiceActivityObj final : tt::Com<ServiceActivityObj, IServiceActivity_> {
    LONG               own_refs_ = 1;
    MtsActivityTearOff mts_iface_{ this };
    tt::IUnknown      *config_ = nullptr;
    DWORD              bound_tid_ = 0;

    explicit ServiceActivityObj(tt::IUnknown *cfg) : config_(cfg) {} /* adopts caller's ref */

    ~ServiceActivityObj() = default;

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *a = static_cast<ServiceActivityObj *>(p);
        if (!a) return;
        tt::IUnknown *cfg = a->config_;
        a->config_ = nullptr;
        delete a;
        if (!tt_unwind_ending && cfg && tt_probe_com_slots(cfg, {2}, false)) {
            tt::AppCall app;
            cfg->Release();
        }
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IServiceActivity_) {
            AddRef();
            *out = static_cast<IServiceActivity_ *>(this);
            return S_OK;
        }
        if (*piid == IID_IMTSActivity_) {
            AddRef();
            *out = static_cast<IMTSActivity_ *>(&mts_iface_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    static void drain_async_item_fields(AsyncWorkItem *item)
    {
        if (item->busy_counted) {
            item->busy_counted = false;
            __atomic_sub_fetch(&g_mta_busy_threads, 1, __ATOMIC_RELAXED);
        }
        if (item->domain_pushed) {
            item->domain_pushed = false;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            pop_service_domain(nullptr);
        }
        if (IServiceCall_ *sc = item->svc_call) {
            item->svc_call = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (tt_probe_com_slots(sc, {2}, false)) { tt::AppCall app; sc->Release(); }
        }
        if (IMTSCall_ *mc = item->mts_call) {
            item->mts_call = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (tt_probe_com_slots(mc, {2}, false)) { tt::AppCall app; mc->Release(); }
        }
        if (ServiceActivityObj *act = item->activity) {
            item->activity = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            act->Release();
        }
    }

    static void cleanup_async_item_end(void *p)
    {
        auto *item = static_cast<AsyncWorkItem *>(p);
        if (!item || !tt_unwind_ending) return;
        if (item->busy_counted) {
            item->busy_counted = false;
            __atomic_sub_fetch(&g_mta_busy_threads, 1, __ATOMIC_RELAXED);
        }
        item->domain_pushed = false;
        retire_async_item(item);
    }

    static void cleanup_async_item_seh(void *p)
    {
        auto *item = static_cast<AsyncWorkItem *>(p);
        if (!item || tt_unwind_ending) return;
        if (item->busy_counted) {
            item->busy_counted = false;
            __atomic_sub_fetch(&g_mta_busy_threads, 1, __ATOMIC_RELAXED);
        }
        if (item->domain_pushed || item->svc_call || item->mts_call || item->activity) {
            tt::UnwindUndo retry_seh(item, cleanup_async_item_seh, /*at_end=*/false);
            tt::UnwindUndo retry_end(item, cleanup_async_item_end, /*at_end=*/true);
            drain_async_item_fields(item);
            tt::NoStop ns;
            retry_end.end();
            retry_seh.end();
            delete item;
            return;
        }
        delete item;
    }

    static DWORD WINAPI async_worker(void *param)
    {
        auto *item = (AsyncWorkItem *)param;
        tt::UnwindUndo undo_seh(nullptr, cleanup_async_item_seh, /*at_end=*/false);
        tt::UnwindUndo undo_end(nullptr, cleanup_async_item_end, /*at_end=*/true);
        {
            tt::NoStop ns;
            __atomic_sub_fetch(&g_mta_queued_items, 1, __ATOMIC_RELAXED);
            __atomic_add_fetch(&g_mta_busy_threads, 1, __ATOMIC_RELAXED);
            item->busy_counted = true;
            undo_seh.held(item);
            undo_end.held(item);
        }
        if (push_service_domain(item->activity->config_) == S_OK) {
            item->domain_pushed = true;
            if (item->svc_call && tt_probe_com_slots(item->svc_call, {3}, false)) {
                tt::AppCall app;
                item->svc_call->OnCall();
            } else if (item->mts_call && tt_probe_com_slots(item->mts_call, {3}, false)) {
                tt::AppCall app;
                item->mts_call->OnCall();
            }
            item->domain_pushed = false;
            pop_service_domain(nullptr);
        }
        drain_async_item_fields(item);
        {
            tt::NoStop ns;
            undo_end.end();
            undo_seh.end();
            delete item;
        }
        return 0;
    }

    HRESULT WINAPI SynchronousCall(IServiceCall_ *pIServiceCall) override
    {
        if (!pIServiceCall || !tt_probe_com_slots(pIServiceCall, {3}, true)) return E_INVALIDARG;
        HRESULT hr = push_service_domain(config_);
        if (hr < 0) return hr;
        {
            tt::UnwindUndo undo_dom(nullptr, [](void *) { pop_service_domain(nullptr); });
            { tt::AppCall app; hr = pIServiceCall->OnCall(); }
            undo_dom.end();
        }
        pop_service_domain(nullptr);
        return hr;
    }

    HRESULT WINAPI AsynchronousCall(IServiceCall_ *pIServiceCall) override
    {
        sd_drain_deferred();
        if (!pIServiceCall || !tt_probe_com_slots(pIServiceCall, {3}, true)) return E_INVALIDARG;
        AddRef();
        tt::UnwindUndo self_undo(static_cast<IServiceActivity_ *>(this), [](void *p) {
            if (p && !tt_unwind_ending) static_cast<IServiceActivity_ *>(p)->Release();
        });
        auto quwi = COMSVCS_API("kernel32", QueueUserWorkItem, BOOL, DWORD (WINAPI *)(void *), void *, ULONG);
        if (!quwi) { self_undo.back(); self_undo.end(); Release(); return E_FAIL; }
        auto *item = new (std::nothrow) AsyncWorkItem{ this, pIServiceCall, nullptr, false };
        if (!item) { self_undo.back(); self_undo.end(); Release(); return E_OUTOFMEMORY; }
        {
            tt::UnwindUndo undo_item(item, [](void *p) { delete static_cast<AsyncWorkItem *>(p); });
            { tt::AppCall app; pIServiceCall->AddRef(); }
            undo_item.end();
        }
        /* Transfer self_undo's ref directly to the queued AsyncWorkItem. */
        self_undo.back();
        self_undo.end();
        __atomic_add_fetch(&g_mta_queued_items, 1, __ATOMIC_RELAXED);
        if (!quwi(async_worker, item, 0)) {
            __atomic_sub_fetch(&g_mta_queued_items, 1, __ATOMIC_RELAXED);
            Release();
            delete item;
            if (tt_probe_com_slots(pIServiceCall, {2}, false)) { tt::AppCall app; pIServiceCall->Release(); }
            return E_FAIL;
        }
        return S_OK;
    }

    HRESULT WINAPI BindToCurrentThread() override
    {
        auto gctid = COMSVCS_API("kernel32", GetCurrentThreadId, DWORD);
        DWORD tid = gctid ? gctid() : 1u;
        __atomic_store_n(&bound_tid_, tid, __ATOMIC_RELEASE);
        return S_OK;
    }

    HRESULT WINAPI UnbindFromThread() override
    {
        __atomic_store_n(&bound_tid_, 0u, __ATOMIC_RELEASE);
        return S_OK;
    }
};

HRESULT WINAPI MtsActivityTearOff::QueryInterface(const GUID &iid, void **out) { return parent_->QueryInterface(iid, out); }
ULONG   WINAPI MtsActivityTearOff::AddRef()  { return parent_->AddRef(); }
ULONG   WINAPI MtsActivityTearOff::Release() { return parent_->Release(); }

HRESULT WINAPI MtsActivityTearOff::SynchronousCall(IMTSCall_ *pCall)
{
    if (!pCall || !tt_probe_com_slots(pCall, {3}, true)) return E_INVALIDARG;
    HRESULT hr = push_service_domain(parent_->config_);
    if (hr < 0) return hr;
    {
        tt::UnwindUndo undo_dom(nullptr, [](void *) { pop_service_domain(nullptr); });
        { tt::AppCall app; hr = pCall->OnCall(); }
        undo_dom.end();
    }
    pop_service_domain(nullptr);
    return hr;
}

HRESULT WINAPI MtsActivityTearOff::AsyncCall(IMTSCall_ *pCall)
{
    sd_drain_deferred();
    if (!pCall || !tt_probe_com_slots(pCall, {3}, true)) return E_INVALIDARG;
    parent_->AddRef();
    tt::UnwindUndo self_undo(static_cast<IServiceActivity_ *>(parent_), [](void *p) {
        if (p && !tt_unwind_ending) static_cast<IServiceActivity_ *>(p)->Release();
    });
    auto quwi = COMSVCS_API("kernel32", QueueUserWorkItem, BOOL, DWORD (WINAPI *)(void *), void *, ULONG);
    if (!quwi) { self_undo.end(); parent_->Release(); return E_FAIL; }
    auto *item = new (std::nothrow) AsyncWorkItem{ parent_, nullptr, pCall, false };
    if (!item) { self_undo.end(); parent_->Release(); return E_OUTOFMEMORY; }
    {
        tt::UnwindUndo undo_item(item, [](void *p) { delete static_cast<AsyncWorkItem *>(p); });
        { tt::AppCall app; pCall->AddRef(); }
        undo_item.end();
    }
    /* Transfer self_undo's ref directly to the queued AsyncWorkItem. */
    self_undo.end();
    __atomic_add_fetch(&g_mta_queued_items, 1, __ATOMIC_RELAXED);
    if (!quwi(ServiceActivityObj::async_worker, item, 0)) {
        __atomic_sub_fetch(&g_mta_queued_items, 1, __ATOMIC_RELAXED);
        parent_->Release();
        delete item;
        if (tt_probe_com_slots(pCall, {2}, false)) { tt::AppCall app; pCall->Release(); }
        return E_FAIL;
    }
    return S_OK;
}

HRESULT WINAPI MtsActivityTearOff::BindToCurrentThread() { return parent_->BindToCurrentThread(); }
HRESULT WINAPI MtsActivityTearOff::UnbindFromThread()    { return parent_->UnbindFromThread(); }

static void drain_retired_async_items(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_async_items, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_unwind_ending || tt_nosuspend != 0 || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo repush(nullptr, repush_retired_async_items, /*at_end=*/true);
    AsyncWorkItem *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_async_items, (AsyncWorkItem *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        AsyncWorkItem *cur = list;
        tt::UnwindUndo cur_seh(nullptr, ServiceActivityObj::cleanup_async_item_seh, /*at_end=*/false);
        tt::UnwindUndo cur_end(nullptr, ServiceActivityObj::cleanup_async_item_end, /*at_end=*/true);
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
            cur_seh.held(cur);
            cur_end.held(cur);
        }
        ServiceActivityObj::drain_async_item_fields(cur);
        {
            tt::NoStop ns;
            cur_end.end();
            cur_seh.end();
            delete cur;
        }
    }
    repush.end();
}

static HRESULT create_service_config(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    auto *obj = new (std::nothrow) ServiceConfigObj();
    if (!obj || !obj->register_self()) {
        if (obj) obj->Release();
        return E_OUTOFMEMORY;
    }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

} // namespace tt_comsvcs_com

TT_COM_CLASS(comsvcs_CServiceConfig, tt_comsvcs_com::CLSID_CServiceConfig_, tt_comsvcs_com::create_service_config);

using namespace tt_comsvcs_com;

static WINAPI HRESULT tt_CoCreateActivity(tt::IUnknown *pIUnknown, const GUID *riid, void **ppObj)
{
    if (!ppObj || !tt_mem_writable(ppObj, sizeof(*ppObj))) return E_POINTER;
    *ppObj = nullptr;
    if (!pIUnknown || !tt_probe_com_slots(pIUnknown, {}, true)) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    auto *act = new (std::nothrow) ServiceActivityObj(pIUnknown);
    if (!act) return E_OUTOFMEMORY;
    {
        tt::UnwindUndo undo_act(act, [](void *p) {
            auto *a = static_cast<ServiceActivityObj *>(p);
            a->config_ = nullptr;
            delete a;
        });
        { tt::AppCall app; pIUnknown->AddRef(); }
        undo_act.end();
    }
    HRESULT hr = act->QueryInterface(*riid, ppObj);
    act->Release();
    return hr;
}

static WINAPI HRESULT tt_MTSCreateActivity(const GUID *riid, void **ppobj)
{
    if (!ppobj || !tt_mem_writable(ppobj, sizeof(*ppobj))) return E_POINTER;
    *ppobj = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    auto *act = new (std::nothrow) ServiceActivityObj(nullptr);
    if (!act) return E_OUTOFMEMORY;
    HRESULT hr = act->QueryInterface(*riid, ppobj);
    act->Release();
    return hr;
}

static WINAPI HRESULT tt_CoEnterServiceDomain(tt::IUnknown *pConfigObject)
{
    if (!pConfigObject || !tt_probe_com_slots(pConfigObject, {}, true)) return E_INVALIDARG;
    return push_service_domain(pConfigObject);
}

static WINAPI void tt_CoLeaveServiceDomain(tt::IUnknown *pUnkStatus)
{
    pop_service_domain(pUnkStatus);
}

static WINAPI HRESULT tt_GetManagedExtensions(DWORD *dwExts)
{
    if (!dwExts || !tt_mem_writable(dwExts, sizeof(*dwExts))) return E_POINTER;
    /* COM+ 1.5+ (Windows XP SP2 through Windows 11): managed extensions supported */
    *dwExts = 1u;
    return S_OK;
}

static WINAPI HRESULT tt_GetObjectContext(void **ppInstanceContext)
{
    sd_drain_deferred();
    if (!ppInstanceContext || !tt_mem_writable(ppInstanceContext, sizeof(*ppInstanceContext))) return E_POINTER;
    *ppInstanceContext = nullptr;
    if (g_domain_tls.top()) {
        auto *ctx = new (std::nothrow) ObjectContextObj();
        if (!ctx) return E_OUTOFMEMORY;
        *ppInstanceContext = static_cast<IObjectContext_ *>(ctx);
        return S_OK;
    }
    auto cgoc = COMSVCS_API("ole32", CoGetObjectContext, HRESULT, const GUID *, void **);
    if (cgoc && cgoc(&IID_IObjectContext_, ppInstanceContext) == S_OK) return S_OK;
    *ppInstanceContext = nullptr;
    return CONTEXT_E_NOCONTEXT_;
}

static CDECL HRESULT tt_RecycleSurrogate(LONG lReasonCode)
{
    __atomic_store_n(&g_last_recycle_reason, lReasonCode, __ATOMIC_RELAXED);
    /* Outside a COM+ dllhost.exe server surrogate, there is no surrogate process to recycle. */
    return CONTEXT_E_NOCONTEXT_;
}

static CDECL void *tt_SafeRef(const GUID *rid, tt::IUnknown *pUnk)
{
    if (!rid || !pUnk) return nullptr;
    if (!tt_mem_readable(rid, sizeof(GUID)) || !tt_probe_com_slots(pUnk, {}, true)) return nullptr;
    void *pv = nullptr;
    HRESULT qhr;
    { tt::AppCall app; qhr = pUnk->QueryInterface(*rid, &pv); }
    if (qhr != S_OK) return nullptr;
    return pv;
}

static WINAPI HRESULT tt_CoLoadServices(const GUID *clsid, void *pReserved, const GUID *riid, void **ppv)
{
    (void)pReserved;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!clsid || !tt_mem_readable(clsid, sizeof(GUID)) || !riid || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    auto cci = COMSVCS_API("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    if (!cci) return E_FAIL;
    return cci(clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, riid, ppv);
}

static WINAPI LONG tt_ComSvcsExceptionFilter(void *pExceptionPointers, const WCHAR *wszMethodName, const WCHAR *wszObjectName)
{
    DWORD code = 0;
    if (pExceptionPointers && tt_mem_readable(pExceptionPointers, sizeof(void *))) {
        void *ex_rec = nullptr;
        memcpy(&ex_rec, pExceptionPointers, sizeof(ex_rec));
        if (ex_rec && tt_mem_readable(ex_rec, sizeof(DWORD)))
            memcpy(&code, ex_rec, sizeof(code));
    }
    size_t mlen = 0, olen = 0;
    if (wszMethodName) tt_peek_len(wszMethodName, &mlen);
    if (wszObjectName) tt_peek_len(wszObjectName, &olen);
    TT_TRACE("comsvcs: ComSvcsExceptionFilter code=0x%08x method_len=%zu obj_len=%zu", code, mlen, olen);
    return 0 /* EXCEPTION_CONTINUE_SEARCH */;
}

static WINAPI HRESULT tt_ComSvcsLogError(HRESULT hrError, int iErrorMessageCode, const WCHAR *wszInfo, BOOL fFailFast)
{
    size_t n = 0;
    if (wszInfo && !tt_peek_len(wszInfo, &n)) return E_INVALIDARG;
    TT_TRACE("comsvcs: ComSvcsLogError hr=0x%08x msg=%d info_len=%zu failfast=%d",
             (unsigned)hrError, iErrorMessageCode, n, (int)fFailFast);
    return S_OK;
}

static WINAPI HRESULT tt_CosGetCallContext(const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    sd_drain_deferred();
    if (g_domain_tls.top()) {
        auto *ctx = new (std::nothrow) ObjectContextObj();
        if (!ctx) return E_OUTOFMEMORY;
        HRESULT hr = ctx->QueryInterface(*riid, ppv);
        ctx->Release();
        if (hr == S_OK) return S_OK;
    }
    auto cgcc = COMSVCS_API("ole32", CoGetCallContext, HRESULT, const GUID *, void **);
    if (cgcc) return cgcc(riid, ppv);
    return CONTEXT_E_NOCONTEXT_;
}

static WINAPI HRESULT tt_DispManGetContext(ULONG_PTR *pdwContextId, DWORD *pFlags)
{
    if (!pdwContextId || !tt_mem_writable(pdwContextId, sizeof(*pdwContextId))) return E_POINTER;
    *pdwContextId = 0;
    if (pFlags) {
        if (!tt_mem_writable(pFlags, sizeof(*pFlags))) return E_POINTER;
        *pFlags = 0;
    }
    sd_drain_deferred();
    if (ServiceDomainFrame *top = g_domain_tls.top()) {
        *pdwContextId = top->id;
        return S_OK;
    }
    auto cgct = COMSVCS_API("ole32", CoGetContextToken, HRESULT, ULONG_PTR *);
    if (cgct) return cgct(pdwContextId);
    return CO_E_NOTINITIALIZED_;
}

struct MTAThreadPoolMetrics_ {
    DWORD cMaxThreads;
    DWORD cMinThreads;
    DWORD cThreads;
    DWORD cIdleThreads;
    DWORD cQueuedItems;
    DWORD cBusyThreads;
};
static_assert(sizeof(MTAThreadPoolMetrics_) == 24);

static WINAPI HRESULT tt_GetMTAThreadPoolMetrics(void *pMetrics)
{
    if (!pMetrics || !tt_mem_writable(pMetrics, sizeof(MTAThreadPoolMetrics_))) return E_POINTER;
    MTAThreadPoolMetrics_ m = {};
    m.cMaxThreads = 64u;
    m.cMinThreads = 1u;
    DWORD busy = __atomic_load_n(&g_mta_busy_threads, __ATOMIC_RELAXED);
    m.cThreads = busy > 1u ? busy : 1u;
    m.cIdleThreads = m.cThreads > busy ? (m.cThreads - busy) : 0u;
    m.cQueuedItems = __atomic_load_n(&g_mta_queued_items, __ATOMIC_RELAXED);
    m.cBusyThreads = busy;
    memcpy(pMetrics, &m, sizeof(m));
    return S_OK;
}

static WINAPI HRESULT tt_GetTrkSvrObject(const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI void tt_MiniDumpW(HWND hwnd, HINSTANCE hinst, WCHAR *lpszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    std::u16string cmd;
    if (!lpszCmdLine || !tt_peek_guest_wstr(lpszCmdLine, cmd) || cmd.empty()) return;
    size_t i = 0;
    while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t' || cmd[i] == '"')) i++;

    /* Token 1: decimal PID */
    uint64_t pid_val = 0;
    size_t pid_start = i;
    while (i < cmd.size() && cmd[i] >= '0' && cmd[i] <= '9') {
        pid_val = pid_val * 10u + (uint64_t)(cmd[i] - '0');
        if (pid_val > 0xFFFFFFFFu) return;
        i++;
    }
    if (i == pid_start || pid_val == 0) return;
    DWORD pid = (DWORD)pid_val;

    while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t')) i++;
    if (i >= cmd.size()) return;

    /* Token 2: output dump path (quoted or unquoted) */
    std::basic_string<WCHAR> out_path;
    if (cmd[i] == '"') {
        i++;
        size_t s = i;
        while (i < cmd.size() && cmd[i] != '"') i++;
        out_path.assign(reinterpret_cast<const WCHAR *>(cmd.data() + s), i - s);
        if (i < cmd.size() && cmd[i] == '"') i++;
    } else {
        size_t s = i;
        while (i < cmd.size() && cmd[i] != ' ' && cmd[i] != '\t' && cmd[i] != '"') i++;
        out_path.assign(reinterpret_cast<const WCHAR *>(cmd.data() + s), i - s);
    }
    if (out_path.empty()) return;

    while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t')) i++;
    /* Token 3 (optional): "full" -> MiniDumpWithFullMemory (2) */
    DWORD dump_type = 0 /* MiniDumpNormal */;
    if (i + 4 <= cmd.size()) {
        auto low = [](WCHAR c) -> WCHAR { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; };
        if (low(cmd[i]) == 'f' && low(cmd[i + 1]) == 'u' && low(cmd[i + 2]) == 'l' && low(cmd[i + 3]) == 'l')
            dump_type = 2 /* MiniDumpWithFullMemory */;
    }

    auto gcpid = COMSVCS_API("kernel32", GetCurrentProcessId, DWORD);
    auto gcp   = COMSVCS_API("kernel32", GetCurrentProcess, HANDLE);
    auto op    = COMSVCS_API("kernel32", OpenProcess, HANDLE, DWORD, BOOL, DWORD);
    auto cfw   = COMSVCS_API("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    auto ch    = COMSVCS_API("kernel32", CloseHandle, BOOL, HANDLE);
    auto mdwd  = COMSVCS_API("dbghelp", MiniDumpWriteDump, BOOL, HANDLE, DWORD, HANDLE, DWORD, void *, void *, void *);
    if (!cfw || !ch || !mdwd) return;

    bool close_proc = false;
    HANDLE hproc = nullptr;
    if (gcpid && gcp && pid == gcpid()) {
        hproc = gcp();
    } else if (op) {
        hproc = op(0x0410u /* PROCESS_QUERY_INFORMATION | PROCESS_VM_READ */, FALSE, pid);
        close_proc = (hproc != nullptr);
    }
    if (!hproc) return;

    HANDLE hfile = cfw(out_path.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr,
                       2u /* CREATE_ALWAYS */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (hfile && hfile != (HANDLE)(intptr_t)-1) {
        mdwd(hproc, pid, hfile, dump_type, nullptr, nullptr, nullptr);
        ch(hfile);
    }
    if (close_proc) ch(hproc);
}

TT_EXPORTS("comsvcs", comsvcs_runtime,
    TT_X(CoCreateActivity),
    TT_X(CoEnterServiceDomain),
    TT_X(CoLeaveServiceDomain),
    TT_X(CoLoadServices),
    TT_X(ComSvcsExceptionFilter),
    TT_X(ComSvcsLogError),
    TT_X(CosGetCallContext),
    TT_X(DispManGetContext),
    TT_X(GetMTAThreadPoolMetrics),
    TT_X(GetManagedExtensions),
    TT_X(GetObjectContext),
    TT_X(GetTrkSvrObject),
    TT_X(MTSCreateActivity),
    TT_X(MiniDumpW),
    TT_X(RecycleSurrogate),
    TT_X(SafeRef))
