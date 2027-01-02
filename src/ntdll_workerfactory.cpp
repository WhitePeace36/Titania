/*
 * Windows 10 WorkerFactory kernel object & syscalls (ntdll.dll):
 *   NtCreateWorkerFactory, NtQueryInformationWorkerFactory, NtSetInformationWorkerFactory,
 *   NtReleaseWorkerFactoryWorker, NtShutdownWorkerFactory, NtWaitForWorkViaWorkerFactory,
 *   NtWorkerFactoryWorkerReady (and Zw* pairs).
 *
 * Backed by a real TT_OBJ_CUSTOM ('WFAC') object holding an object reference to its
 * TT_OBJ_IOCP completion port, tracking start routine/parameter, stack sizes, timeouts,
 * min/max/pending/waiting/total worker counts, pause/shutdown state, and access rights.
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/sd_tail.h"
#include "util/io_threads.h"
#include "util/retire_drain.h"
#include "util/nosuspend.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "nt_due.h"
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <new>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern LONG tt_iocp_dequeue_fioci(tt_object *o, void *fioci_buf, size_t max, size_t *got, const int64_t *nt_timeout, bool alertable, const uint32_t *cancel_flag);
extern void tt_iocp_cancel_waiters(tt_object *o, const uint32_t *cancel_flag);

namespace {

constexpr int WF_OBJ_KIND = 0x57464143; /* 'WFAC' */

constexpr NTSTATUS ST_OK                   = 0;
constexpr NTSTATUS ST_TIMEOUT              = (NTSTATUS)0x00000102;
constexpr NTSTATUS ST_INVALID_INFO_CLASS   = (NTSTATUS)0xC0000003;
constexpr NTSTATUS ST_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004;
constexpr NTSTATUS ST_ACCESS_VIOLATION     = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE       = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER    = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY            = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED        = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024;

/* WorkerFactory specific access rights */
constexpr DWORD WF_RELEASE_WORKER    = 0x0001u;
constexpr DWORD WF_WAIT              = 0x0002u;
constexpr DWORD WF_SET_INFORMATION   = 0x0004u;
constexpr DWORD WF_QUERY_INFORMATION = 0x0008u;
constexpr DWORD WF_READY_WORKER      = 0x0010u;
constexpr DWORD WF_SHUTDOWN          = 0x0020u;
constexpr DWORD WF_ALL_ACCESS        = 0x000F003Fu;

constexpr DWORD STANDARD_RIGHTS_READ_    = 0x00020000u;
constexpr DWORD STANDARD_RIGHTS_WRITE_   = 0x00020000u;
constexpr DWORD STANDARD_RIGHTS_EXECUTE_ = 0x00020000u;

DWORD map_wf_access(DWORD access)
{
    DWORD r = access & WF_ALL_ACCESS;
    if (access & 0x10000000u /* GENERIC_ALL */)     r |= WF_ALL_ACCESS;
    if (access & 0x80000000u /* GENERIC_READ */)    r |= STANDARD_RIGHTS_READ_ | WF_QUERY_INFORMATION;
    if (access & 0x40000000u /* GENERIC_WRITE */)   r |= STANDARD_RIGHTS_WRITE_ | WF_RELEASE_WORKER | WF_WAIT |
                                                         WF_SET_INFORMATION | WF_READY_WORKER | WF_SHUTDOWN;
    if (access & 0x20000000u /* GENERIC_EXECUTE */) r |= STANDARD_RIGHTS_EXECUTE_;
    if (access & 0x02000000u /* MAXIMUM_ALLOWED */) r |= WF_ALL_ACCESS;
    return r ? r : 0x00800000u; /* TT_ACCESS_NONE */
}

bool is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}

struct WF_IOSB_ {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
};
struct WF_FIOCI_ {
    ULONG_PTR KeyContext;
    ULONG_PTR ApcContext;
    WF_IOSB_ IoStatusBlock;
};
static_assert(sizeof(WF_FIOCI_) == (TT_64 ? 32 : 16), "FILE_IO_COMPLETION_INFORMATION ABI size");

struct WF_DEFERRED_WORK_ {
    void *AlpcSendMessagePort;
    void *AlpcSendMessage;
    ULONG AlpcSendMessageFlags;
    ULONG Flags;
};
static_assert(sizeof(WF_DEFERRED_WORK_) == (TT_64 ? 24 : 16), "WORKER_FACTORY_DEFERRED_WORK ABI size");

struct WORKER_FACTORY_BASIC_INFORMATION_ {
    alignas(8) int64_t Timeout;
    alignas(8) int64_t RetryTimeout;
    alignas(8) int64_t IdleTimeout;
    BOOLEAN Paused;
    BOOLEAN TimerSet;
    BOOLEAN QueuedToExWorker;
    BOOLEAN MayCreate;
    BOOLEAN CreateInProgress;
    BOOLEAN InsertedIntoQueue;
    BOOLEAN Shutdown;
    ULONG BindingCount;
    ULONG ThreadMinimum;
    ULONG ThreadMaximum;
    ULONG PendingWorkerCount;
    ULONG WaitingWorkerCount;
    ULONG TotalWorkerCount;
    ULONG ReleaseCount;
    alignas(8) int64_t InfiniteWaitGoal;
    void *StartRoutine;
    void *StartParameter;
    HANDLE ProcessId;
    SIZE_T StackReserve;
    SIZE_T StackCommit;
    NTSTATUS LastThreadCreationStatus;
};
static_assert(sizeof(WORKER_FACTORY_BASIC_INFORMATION_) == (TT_64 ? 120 : 96), "WORKER_FACTORY_BASIC_INFORMATION ABI size");
static_assert(offsetof(WORKER_FACTORY_BASIC_INFORMATION_, Paused) == 24, "WFBI::Paused offset");
static_assert(offsetof(WORKER_FACTORY_BASIC_INFORMATION_, BindingCount) == 32, "WFBI::BindingCount offset");
static_assert(offsetof(WORKER_FACTORY_BASIC_INFORMATION_, InfiniteWaitGoal) == 64, "WFBI::InfiniteWaitGoal offset");
static_assert(offsetof(WORKER_FACTORY_BASIC_INFORMATION_, StartRoutine) == 72, "WFBI::StartRoutine offset");

struct worker_factory_obj {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    tt_object *iocp = nullptr;
    DWORD process_id = 0;
    void *start_routine = nullptr;
    void *start_parameter = nullptr;
    SIZE_T stack_reserve = 0;
    SIZE_T stack_commit = 0;
    int64_t timeout = 0;
    int64_t retry_timeout = 0;
    int64_t idle_timeout = 0;
    bool has_timeout = false;
    ULONG binding_count = 0;
    ULONG thread_min = 0;
    ULONG thread_max = 0;
    ULONG thread_soft_max = 0;
    ULONG pending_workers = 0;
    tt_io_threads waiting;   /* the workers in NtWaitForWorkViaWorkerFactory */
    ULONG total_workers = 0;
    ULONG release_count = 0;
    int64_t infinite_wait_goal = 0;
    ULONG flags = 0;
    ULONG callback_type = 0;
    LONG thread_base_priority = 0;
    NTSTATUS last_thread_creation_status = 0;
    bool paused = false;
    bool shutdown = false;
    uint32_t shutdown_flag = 0;

    ~worker_factory_obj()
    {
        if (iocp) tt_object_release(iocp);
        pthread_mutex_destroy(&lock);
    }
};

void wf_destroy(void *p)
{
    delete (worker_factory_obj *)p;
}

struct wf_wait_guard {
    tt_object *obj;
    worker_factory_obj *wf;
    tt_thread *th;
    pid_t tid;
    bool entered;
    wf_wait_guard *next_retire;
};

wf_wait_guard *g_retired_wf_waits = nullptr;
static __thread wf_wait_guard *tls_wf_guard = nullptr;
static __thread bool tls_wf_guard_armed = false;
static pthread_key_t tls_wf_guard_key;
static pthread_once_t tls_wf_guard_once = PTHREAD_ONCE_INIT;
static bool tls_wf_guard_key_ready = false;
static void tls_wf_guard_dtor(void *)
{
    wf_wait_guard *g = tls_wf_guard;
    tls_wf_guard = nullptr;
    tls_wf_guard_armed = false;
    delete g;
}
static void tls_wf_guard_init(void)
{
    if (pthread_key_create(&tls_wf_guard_key, tls_wf_guard_dtor) == 0)
        __atomic_store_n(&tls_wf_guard_key_ready, true, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) bool tls_wf_guard_arm(void)
{
    pthread_once(&tls_wf_guard_once, tls_wf_guard_init);
    return __atomic_load_n(&tls_wf_guard_key_ready, __ATOMIC_ACQUIRE) &&
           pthread_setspecific(tls_wf_guard_key, (void *)1) == 0;
}
static inline wf_wait_guard *wf_guard_alloc(pid_t tid)
{
    wf_wait_guard *g = tls_wf_guard;
    if (__builtin_expect(g != nullptr, 1)) {
        tls_wf_guard = nullptr;
        *g = { nullptr, nullptr, nullptr, tid, false, nullptr };
        return g;
    }
    return new (std::nothrow) wf_wait_guard{ nullptr, nullptr, nullptr, tid, false, nullptr };
}
static inline void wf_guard_recycle(wf_wait_guard *g)
{
    if (!g) return;
    if (__builtin_expect(!tls_wf_guard && !tt_unwind_ending, 1) &&
        (__builtin_expect(tls_wf_guard_armed, 1) || (tls_wf_guard_armed = tls_wf_guard_arm()))) {
        tls_wf_guard = g;
        return;
    }
    delete g;
}
static inline void drain_retired_wf_waits();
static void wf_drain_retired_hook(void) { drain_retired_wf_waits(); }
TT_RETIRE_DRAIN_HOOK(g_wf_drain_hook, wf_drain_retired_hook)

/* Strictly lock-free atomic push only (safe under at_end=true / tt_nosuspend >= 1 / tt_unwind_ending). */
void wf_wait_undo(void *p)
{
    auto *g = static_cast<wf_wait_guard *>(p);
    if (!g) return;
    wf_wait_guard *head = __atomic_load_n(&g_retired_wf_waits, __ATOMIC_RELAXED);
    do {
        g->next_retire = head;
    } while (!__atomic_compare_exchange_n(&g_retired_wf_waits, &head, g, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_wf_drain_hook);
}

void wf_wait_push_list(wf_wait_guard *list)
{
    if (!list) return;
    wf_wait_guard *tail = list;
    while (tail->next_retire) tail = tail->next_retire;
    wf_wait_guard *head = __atomic_load_n(&g_retired_wf_waits, __ATOMIC_RELAXED);
    do {
        tail->next_retire = head;
    } while (!__atomic_compare_exchange_n(&g_retired_wf_waits, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_wf_drain_hook);
}

TT_COLD_FN static uintptr_t drain_retired_wf_waits_slow(uintptr_t, uintptr_t)
{
    if (tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb()) {
        tt_retire_drain_mark(&g_wf_drain_hook);
        return 0;
    }
    tt::UnwindUndo repush_req((void *)nullptr, [](void *p) {
        if (p) wf_wait_push_list(static_cast<wf_wait_guard *>(p));
    }, /*at_end=*/true);
    tt::UnwindUndo repush_list((void *)nullptr, [](void *p) {
        if (p) wf_wait_push_list(static_cast<wf_wait_guard *>(p));
    }, /*at_end=*/true);
    wf_wait_guard *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_wf_waits, nullptr, __ATOMIC_ACQ_REL);
        repush_list.held(list);
    }
    wf_wait_guard *requeue = nullptr;
    while (list) {
        wf_wait_guard *g = list;
        wf_wait_guard *nxt = g->next_retire;
        /* Keep wf->iocp alive until rundown_terminated finishes thread_let_go -> tt_iocp_wait_cancel. */
        if (g->th && __atomic_load_n(&g->th->wait_q, __ATOMIC_ACQUIRE) != nullptr) {
            {
                tt::NoStop ns;
                repush_list.held(nxt);
                g->next_retire = requeue;
                requeue = g;
                repush_req.held(requeue);
            }
            list = nxt;
            continue;
        }
        {
            tt::NoStop ns;
            repush_list.held(nxt);
            g->next_retire = nullptr;
        }
        list = nxt;
        if (g->entered) {
            tt::SysvScopedLock lk(g->wf->lock);
            g->wf->waiting.leave(g->tid);
        }
        if (g->th) tt_thread_unref(g->th);
        if (g->obj) tt_object_release(g->obj);
        delete g;
    }
    repush_list.end();
    if (requeue) {
        tt::NoStop ns;
        repush_req.end();
        wf_wait_push_list(requeue);
    } else {
        repush_req.end();
    }
    return 0;
}

static inline void drain_retired_wf_waits()
{
    if (__builtin_expect(__atomic_load_n(&g_retired_wf_waits, __ATOMIC_ACQUIRE) != nullptr, 0))
        TT_COLD_CALL(drain_retired_wf_waits_slow, 0, 0);
}

static inline __attribute__((always_inline)) NTSTATUS wf_ref(HANDLE h, DWORD want_right, tt::Ref &out_ref, worker_factory_obj **wf_out)
{
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref r = tt_ref_rights(h, 0, &acc);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != WF_OBJ_KIND || !r->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (acc && want_right && !(acc & want_right)) return ST_ACCESS_DENIED;
    *wf_out = (worker_factory_obj *)r->u.custom.data;
    out_ref = std::move(r);
    return ST_OK;
}

} // namespace

static WINAPI __attribute__((noinline)) NTSTATUS nt_create_wf_ms(HANDLE *out_handle, DWORD desired_access, const void *oa,
                                                                 HANDLE iocp_handle, HANDLE process_handle, void *start_routine,
                                                                 void *start_parameter, ULONG max_thread_count,
                                                                 SIZE_T stack_reserve, SIZE_T stack_commit)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out_handle, sizeof(HANDLE), &pst)) return pst;
    tt_oa oa_copy;
    if (oa) {
        if (!tt_probe_oa(oa, oa_copy, &pst)) return pst;
    }

    /* Validate CompletionPortHandle (must be TT_OBJ_IOCP with IO_COMPLETION_MODIFY_STATE). */
    if (is_pseudo_handle(iocp_handle)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD iocp_acc; tt::Ref iocp_ref = tt_ref_rights(iocp_handle, 0, &iocp_acc);
    if (!iocp_ref) return ST_INVALID_HANDLE;
    if (iocp_ref->type != TT_OBJ_IOCP) return ST_OBJECT_TYPE_MISMATCH;
    if (iocp_acc && !(iocp_acc & 0x2u /* IO_COMPLETION_MODIFY_STATE */)) return ST_ACCESS_DENIED;

    /* Validate WorkerProcessHandle (-1 or TT_OBJ_PROCESS with PROCESS_CREATE_THREAD). */
    DWORD target_pid = (DWORD)getpid();
    if (process_handle != (HANDLE)(LONG_PTR)-1) {
        tt::Ref proc_ref; DWORD proc_acc = 0;
        if (NTSTATUS st = tt_nt_ref_rights(process_handle, TT_OBJ_PROCESS, proc_ref, &proc_acc)) return st;
        if (!tt_rights_any(proc_acc, 0x0002u /* PROCESS_CREATE_THREAD */))
            return ST_ACCESS_DENIED;
        if (proc_ref->u.process.pid) target_pid = (DWORD)proc_ref->u.process.pid;
    }

    std::vector<BYTE> sd;
    if (oa) if (NTSTATUS st = tt_sd_for_new(oa_copy.SecurityDescriptor, TT_OBJ_CUSTOM, WF_OBJ_KIND, &sd)) return st;
    if (oa && (oa_copy.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    if (desired_access & ~0xF31F00FFu)
        return ST_ACCESS_DENIED;
    if ((desired_access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */

    worker_factory_obj *wf = new (std::nothrow) worker_factory_obj();
    if (!wf) return ST_NO_MEMORY;
    wf->iocp = iocp_ref.release();
    wf->process_id = target_pid;
    wf->start_routine = start_routine;
    wf->start_parameter = start_parameter;
    wf->thread_max = max_thread_count;
    wf->stack_reserve = stack_reserve;
    wf->stack_commit = stack_commit;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        delete wf;
        return ST_NO_MEMORY;
    }
    o->u.custom.kind = WF_OBJ_KIND;
    o->u.custom.data = wf;
    o->u.custom.destroy = wf_destroy;
    if (!sd.empty()) tt_object_sd_set_raw(o, sd.data(), sd.size());

    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_flags_access(o, (oa && (oa_copy.Attributes & 0x2u /* OBJ_INHERIT */)) ? 1u : 0u,
                                            map_wf_access(desired_access) | (desired_access & 0x01000000u));
    if (!h) {
        tt_object_release(o);
        tt_object_release(o);
        return ST_NO_MEMORY;
    }
    bool poked = tt_poke_copy(out_handle, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}
static WINAPI TT_NOSP NTSTATUS tt_NtCreateWorkerFactory(HANDLE *out_handle, DWORD desired_access, const void *oa,
                                                        HANDLE iocp_handle, HANDLE process_handle, void *start_routine,
                                                        void *start_parameter, ULONG max_thread_count,
                                                        SIZE_T stack_reserve, SIZE_T stack_commit)
{
    drain_retired_wf_waits();
    return nt_create_wf_ms(out_handle, desired_access, oa, iocp_handle, process_handle,
                           start_routine, start_parameter, max_thread_count, stack_reserve, stack_commit);
}

static WINAPI __attribute__((noinline)) ULONG wf_waiting_count_locked_ms(worker_factory_obj *wf)
{
    wf->waiting.drop_ended([](pid_t) {});   /* (bug: a worker ended in its wait was counted for good) */
    return (ULONG)wf->waiting.tids.size();
}

static WINAPI __attribute__((noinline)) void wf_iocp_cancel_waiters_ms(tt_object *iocp, const uint32_t *flag)
{
    tt_iocp_cancel_waiters(iocp, flag);
}

static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS nt_query_wf_ms(HANDLE h, ULONG info_class, void *buf,
                                                                        ULONG len, ULONG *ret_len)
{
    NTSTATUS pst = 0;
    if (ret_len && !tt_probe_write_range(ret_len, sizeof(ULONG), &pst)) return pst;
    if (len && !tt_probe_write_range(buf, len, &pst)) return pst;

    tt::Ref ref;
    worker_factory_obj *wf = nullptr;
    if (NTSTATUS err = wf_ref(h, WF_QUERY_INFORMATION, ref, &wf)) return err;

    ULONG need = 0;
    switch (info_class) {
    case 0: /* WorkerFactoryTimeout */
    case 1: /* WorkerFactoryRetryTimeout */
    case 2: /* WorkerFactoryIdleTimeout */
        need = sizeof(int64_t);
        break;
    case 3: /* WorkerFactoryBindingCount */
    case 4: /* WorkerFactoryThreadMinimum */
    case 5: /* WorkerFactoryThreadMaximum */
    case 6: /* WorkerFactoryPaused */
    case 11: /* WorkerFactoryThreadBasePriority */
    case 13: /* WorkerFactoryFlags */
    case 14: /* WorkerFactoryThreadSoftMaximum */
        need = sizeof(ULONG);
        break;
    case 7: /* WorkerFactoryBasicInformation */
        need = sizeof(WORKER_FACTORY_BASIC_INFORMATION_);
        break;
    default:
        return ST_INVALID_INFO_CLASS;
    }

    if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
    if (info_class == 6 && len == 1) {
        /* Windows accepts either BOOLEAN (1) or ULONG (4) for WorkerFactoryPaused */
        BOOLEAN v = FALSE;
        {
            tt::ScopedLock lk(wf->lock);
            v = wf->paused ? TRUE : FALSE;
        }
        if (!tt_poke_copy(buf, &v, 1)) return ST_ACCESS_VIOLATION;
        if (ret_len) { ULONG one = 1; if (!tt_poke_copy(ret_len, &one, sizeof one)) return ST_ACCESS_VIOLATION; }
        return ST_OK;
    }
    if (len != need) return ST_INFO_LENGTH_MISMATCH;

    union {
        int64_t i64;
        ULONG u32;
        LONG i32;
        WORKER_FACTORY_BASIC_INFORMATION_ bi;
    } out = {};
    {
        tt::ScopedLock lk(wf->lock);
        switch (info_class) {
        case 0: out.i64 = wf->timeout; break;
        case 1: out.i64 = wf->retry_timeout; break;
        case 2: out.i64 = wf->idle_timeout; break;
        case 3: out.u32 = wf->binding_count; break;
        case 4: out.u32 = wf->thread_min; break;
        case 5: out.u32 = wf->thread_max; break;
        case 6: out.u32 = wf->paused ? 1u : 0u; break;
        case 7:
            out.bi.Timeout = wf->timeout;
            out.bi.RetryTimeout = wf->retry_timeout;
            out.bi.IdleTimeout = wf->idle_timeout;
            out.bi.Paused = wf->paused ? TRUE : FALSE;
            out.bi.MayCreate = (!wf->paused && !wf->shutdown) ? TRUE : FALSE;
            out.bi.Shutdown = wf->shutdown ? TRUE : FALSE;
            out.bi.BindingCount = wf->binding_count;
            out.bi.ThreadMinimum = wf->thread_min;
            out.bi.ThreadMaximum = wf->thread_max;
            out.bi.PendingWorkerCount = wf->pending_workers;
            out.bi.WaitingWorkerCount = wf->waiting.tids.empty() ? 0u : wf_waiting_count_locked_ms(wf);
            out.bi.TotalWorkerCount = wf->total_workers;
            out.bi.ReleaseCount = wf->release_count;
            out.bi.InfiniteWaitGoal = wf->infinite_wait_goal;
            out.bi.StartRoutine = wf->start_routine;
            out.bi.StartParameter = wf->start_parameter;
            out.bi.ProcessId = (HANDLE)(uintptr_t)tt_win_id(wf->process_id);
            out.bi.StackReserve = wf->stack_reserve;
            out.bi.StackCommit = wf->stack_commit;
            out.bi.LastThreadCreationStatus = wf->last_thread_creation_status;
            break;
        case 11: out.i32 = wf->thread_base_priority; break;
        case 13: out.u32 = wf->flags; break;
        case 14: out.u32 = wf->thread_soft_max; break;
        }
    }
    if (!tt_poke_copy(buf, &out, need)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS tt_NtQueryInformationWorkerFactory(HANDLE h, ULONG info_class, void *buf,
                                                                  ULONG len, ULONG *ret_len)
{
    drain_retired_wf_waits();
    return nt_query_wf_ms(h, info_class, buf, len, ret_len);
}

static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS nt_set_wf_ms(HANDLE h, ULONG info_class, const void *buf, ULONG len)
{
    NTSTATUS pst = 0;
    if (len && !tt_probe_read_range(buf, len, &pst)) return pst;

    tt::Ref ref;
    worker_factory_obj *wf = nullptr;
    if (NTSTATUS err = wf_ref(h, WF_SET_INFORMATION, ref, &wf)) return err;

    switch (info_class) {
    case 0: /* WorkerFactoryTimeout */
    case 1: /* WorkerFactoryRetryTimeout */
    case 2: /* WorkerFactoryIdleTimeout */ {
        if (len != sizeof(int64_t)) return ST_INFO_LENGTH_MISMATCH;
        int64_t v = 0;
        if (!tt_peek_copy(&v, buf, sizeof v)) return ST_ACCESS_VIOLATION;
        tt::ScopedLock lk(wf->lock);
        if (info_class == 0) { wf->timeout = v; wf->has_timeout = true; }
        else if (info_class == 1) wf->retry_timeout = v;
        else wf->idle_timeout = v;
        return ST_OK;
    }
    case 3: /* WorkerFactoryBindingCount */
    case 4: /* WorkerFactoryThreadMinimum */
    case 5: /* WorkerFactoryThreadMaximum */
    case 8: /* WorkerFactoryAdjustThreadGoal */
    case 9: /* WorkerFactoryCallbackType */
    case 11: /* WorkerFactoryThreadBasePriority (recorded only; never alters Linux scheduling) */
    case 12: /* WorkerFactoryTimeoutWaiters */
    case 13: /* WorkerFactoryFlags */
    case 14: /* WorkerFactoryThreadSoftMaximum */ {
        if (len != sizeof(ULONG)) return ST_INFO_LENGTH_MISMATCH;
        ULONG v = 0;
        if (!tt_peek_copy(&v, buf, sizeof v)) return ST_ACCESS_VIOLATION;
        tt::ScopedLock lk(wf->lock);
        if (info_class == 3) wf->binding_count = v;
        else if (info_class == 4) wf->thread_min = v;
        else if (info_class == 5) wf->thread_max = v;
        else if (info_class == 8) wf->infinite_wait_goal = (int64_t)(int32_t)v;
        else if (info_class == 9) wf->callback_type = v;
        else if (info_class == 11) wf->thread_base_priority = (LONG)v;
        else if (info_class == 13) wf->flags = v;
        else if (info_class == 14) wf->thread_soft_max = v;
        return ST_OK;
    }
    case 6: /* WorkerFactoryPaused */ {
        if (len != 1 && len != sizeof(ULONG)) return ST_INFO_LENGTH_MISMATCH;
        ULONG v = 0;
        if (len == 1) { uint8_t b = 0; if (!tt_peek_copy(&b, buf, 1)) return ST_ACCESS_VIOLATION; v = b; }
        else if (!tt_peek_copy(&v, buf, sizeof v)) return ST_ACCESS_VIOLATION;
        tt::ScopedLock lk(wf->lock);
        wf->paused = (v != 0);
        return ST_OK;
    }
    case 10: /* WorkerFactoryStackInformation */ {
        if (len != 2 * sizeof(SIZE_T)) return ST_INFO_LENGTH_MISMATCH;
        SIZE_T s[2] = {};
        if (!tt_peek_copy(s, buf, sizeof s)) return ST_ACCESS_VIOLATION;
        tt::ScopedLock lk(wf->lock);
        wf->stack_reserve = s[0];
        wf->stack_commit = s[1];
        return ST_OK;
    }
    case 15: /* WorkerFactoryThreadCpuSets */
        if (len % sizeof(ULONG) != 0) return ST_INFO_LENGTH_MISMATCH;
        return ST_OK;
    default:
        return ST_INVALID_INFO_CLASS;
    }
}
static WINAPI TT_NOSP NTSTATUS tt_NtSetInformationWorkerFactory(HANDLE h, ULONG info_class, const void *buf, ULONG len)
{
    drain_retired_wf_waits();
    return nt_set_wf_ms(h, info_class, buf, len);
}

static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS nt_release_wf_ms(HANDLE h)
{
    tt::Ref ref;
    worker_factory_obj *wf = nullptr;
    if (NTSTATUS err = wf_ref(h, WF_RELEASE_WORKER, ref, &wf)) return err;
    tt::ScopedLock lk(wf->lock);
    if (!wf->shutdown) wf->release_count++;
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS tt_NtReleaseWorkerFactoryWorker(HANDLE h)
{
    drain_retired_wf_waits();
    if (!h) return ST_INVALID_HANDLE;
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    return nt_release_wf_ms(h);
}

static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS nt_ready_wf_ms(HANDLE h)
{
    tt::Ref ref;
    worker_factory_obj *wf = nullptr;
    if (NTSTATUS err = wf_ref(h, WF_READY_WORKER, ref, &wf)) return err;
    tt::ScopedLock lk(wf->lock);
    if (wf->pending_workers > 0) wf->pending_workers--;
    wf->total_workers++;
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS tt_NtWorkerFactoryWorkerReady(HANDLE h)
{
    drain_retired_wf_waits();
    if (!h) return ST_INVALID_HANDLE;
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    return nt_ready_wf_ms(h);
}

static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS nt_shutdown_wf_ms(HANDLE h, LONG *pending_worker_count)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(pending_worker_count, sizeof(LONG), &pst)) return pst;
    tt::Ref ref;
    worker_factory_obj *wf = nullptr;
    if (NTSTATUS err = wf_ref(h, WF_SHUTDOWN, ref, &wf)) return err;
    LONG cur_pending = 0;
    {
        tt::ScopedLock lk(wf->lock);
        wf->shutdown = true;
        __atomic_store_n(&wf->shutdown_flag, 1u, __ATOMIC_RELEASE);
        cur_pending = (LONG)wf->pending_workers;
    }
    wf_iocp_cancel_waiters_ms(wf->iocp, &wf->shutdown_flag);
    if (!tt_poke_copy(pending_worker_count, &cur_pending, sizeof cur_pending)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS tt_NtShutdownWorkerFactory(HANDLE h, LONG *pending_worker_count)
{
    drain_retired_wf_waits();
    return nt_shutdown_wf_ms(h, pending_worker_count);
}

static WINAPI __attribute__((noinline)) NTSTATUS wf_wait_exec_ms(HANDLE h, void *mini_packets, ULONG count,
                                                                 ULONG *packets_returned)
{
    tt_thread *me = tt_current();
    tt::UnwindUndo wait_undo(nullptr, wf_wait_undo, /*at_end=*/true);
    wf_wait_guard *guard = wf_guard_alloc(me->tid);
    if (!guard) return ST_NO_MEMORY;
    worker_factory_obj *wf = nullptr;
    NTSTATUS ref_err = ST_OK;
    {
        tt::NoSuspend ns;
        tt::Ref ref;
        ref_err = wf_ref(h, WF_WAIT, ref, &wf);
        if (!ref_err) {
            guard->obj = ref.release();
            guard->wf = wf;
            wait_undo.held(guard);
        }
    }
    if (ref_err) {
        wf_guard_recycle(guard);
        return ref_err;
    }

    bool has_timeout = false;
    int64_t raw_timeout = 0;
    bool is_shutdown = false;
    tt_object *drop_obj = nullptr;
    tt_thread *drop_th = nullptr;
    {
        tt::NoSuspend ns;
        {
            tt::SysvScopedLock lk(wf->lock);
            if (wf->shutdown) {
                is_shutdown = true;
                drop_obj = guard->obj; guard->obj = nullptr;
                guard->wf = nullptr;
                wait_undo.end();
            } else {
                if (wf->has_timeout) {
                    has_timeout = true;
                    raw_timeout = wf->timeout;
                }
                tt_thread_ref(me);
                guard->th = me;
                wf->waiting.enter();
                guard->entered = true;
            }
        }
        if (is_shutdown) {
            if (drop_obj) tt_object_release(drop_obj);
            wf_guard_recycle(guard);
        }
    }
    if (is_shutdown) {
        ULONG z = 0;
        if (!tt_poke_copy(packets_returned, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        return ST_TIMEOUT;
    }

    size_t got = 0;
    LONG st = tt_iocp_dequeue_fioci(wf->iocp, mini_packets, count, &got, has_timeout ? &raw_timeout : nullptr, false, &wf->shutdown_flag);

    {
        tt::NoSuspend ns;
        {
            tt::SysvScopedLock lk(wf->lock);
            wf->waiting.leave(guard->tid);
            guard->entered = false;
            drop_obj = guard->obj; guard->obj = nullptr;
            drop_th = guard->th; guard->th = nullptr;
            guard->wf = nullptr;
            wait_undo.end();
        }
        if (drop_th) tt_thread_unref(drop_th);
        if (drop_obj) tt_object_release(drop_obj);
        wf_guard_recycle(guard);
    }

    ULONG ret_n = (ULONG)got;
    if (!tt_poke_copy(packets_returned, &ret_n, sizeof ret_n)) return ST_ACCESS_VIOLATION;
    return (NTSTATUS)st;
}

static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS nt_wait_wf_ms(HANDLE h, void *mini_packets, ULONG count,
                                                                       ULONG *packets_returned, void *deferred_work)
{
    NTSTATUS pst = 0;
    size_t buf_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(WF_FIOCI_), &buf_bytes))
        return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(mini_packets, buf_bytes, &pst)) return pst;
    if (!tt_probe_write_range(packets_returned, sizeof(ULONG), &pst)) return pst;
    if (deferred_work && !tt_probe_read_range(deferred_work, sizeof(WF_DEFERRED_WORK_), &pst))
        return pst;
    return wf_wait_exec_ms(h, mini_packets, count, packets_returned);
}
static WINAPI TT_NOSP NTSTATUS tt_NtWaitForWorkViaWorkerFactory(HANDLE h, void *mini_packets, ULONG count,
                                                                ULONG *packets_returned, void *deferred_work)
{
    drain_retired_wf_waits();
    if (!count) return ST_INVALID_PARAMETER;
    if (!mini_packets) return ST_ACCESS_VIOLATION;
    return nt_wait_wf_ms(h, mini_packets, count, packets_returned, deferred_work);
}

#define WF_NTZW(n) TT_X(Nt##n), { "Zw" #n, (void *)tt_Nt##n }

DWORD tt_wf_rights(DWORD access) { return map_wf_access(access); }

TT_EXPORTS("ntdll", ntdll_workerfactory,
    WF_NTZW(CreateWorkerFactory),
    WF_NTZW(QueryInformationWorkerFactory),
    WF_NTZW(ReleaseWorkerFactoryWorker),
    WF_NTZW(SetInformationWorkerFactory),
    WF_NTZW(ShutdownWorkerFactory),
    WF_NTZW(WaitForWorkViaWorkerFactory),
    WF_NTZW(WorkerFactoryWorkerReady))
