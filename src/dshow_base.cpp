/*
 * DirectShow base classes (src/dshow.h): media type helpers, the memory allocator and its samples
 * (CLSID_MemoryAllocator), pin and media type enumerators, pins and filters with the connection
 * protocol (output pins propose types and negotiate the allocator), the renderer base (presentation
 * at the sample's time on the reference clock, preroll while paused, EC_COMPLETE at the end of the
 * stream) and the system reference clock (CLSID_SystemClock: QueryPerformanceCounter in 100 ns,
 * AdviseTime/AdvisePeriodic served by a timer thread).
 */
#include "dshow.h"
#include "com.h"
#include "oaidl.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/fiber_tls.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include <sched.h>
#include <time.h>
#include <cmath>
#include <deque>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <unordered_map>

extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);   /* process.cpp: skips DLL_THREAD_ATTACH/DETACH */

namespace ds {

using tt::StackGuid;

namespace {
struct FilterPin {
    BaseFilter *f;
    tt::UnwindUndo undo;
    static void rel(void *p) { if (p && !tt_unwind_ending) static_cast<BaseFilter *>(p)->inner_release(); }
    __attribute__((always_inline)) explicit FilterPin(BaseFilter *x) : f(x), undo(nullptr, rel)
    {
        f->inner_addref();
        undo.held(f);
    }
    __attribute__((always_inline)) ~FilterPin()
    {
        undo.back();
        undo.end();
        f->inner_release();
    }
    FilterPin(const FilterPin &) = delete;
    FilterPin &operator=(const FilterPin &) = delete;
};

using DShowBox = tt::ComBoxNode<tt::IUnknown>;
using DShowRef = tt::ComBox<tt::IUnknown>;

static pthread_rwlock_t g_slot_mu = PTHREAD_RWLOCK_INITIALIZER;
/* Immortal heap-allocated slot table: never runs ~unordered_map() / COM Release() at host exit(). */
static std::unordered_map<const void *, DShowBox *> *g_slots = nullptr;

static std::unordered_map<const void *, DShowBox *> *slots_map_locked()
{
    if (!g_slots) g_slots = new (std::nothrow) std::unordered_map<const void *, DShowBox *>();
    return g_slots;
}
static DShowRef slot_make(tt::IUnknown *owned_ref)
{
    if (!owned_ref) return {};
    DShowBox *raw = new (std::nothrow) DShowBox(owned_ref);
    if (!raw) return {};
    return DShowRef(raw);
}
static DShowRef slot_swap(const void *key, DShowRef next)
{
    DShowBox *old = nullptr;
    DShowBox *nb = next.detach();
    {
        tt::SysvScopedWrLock l(g_slot_mu);
        auto *m = slots_map_locked();
        if (m) {
            auto it = m->find(key);
            if (it != m->end()) {
                old = it->second;
                if (nb) it->second = nb;
                else m->erase(it);
            } else if (nb) {
                if (tt::try_hash_insert_probe(*m))
                    m->emplace(key, nb);
                else
                    old = nb;
            }
        } else if (nb) {
            old = nb;
        }
    }
    return DShowRef(old);
}
static DShowRef slot_take(const void *key)
{
    return slot_swap(key, {});
}
/* tt_unwind_ending-safe detach: raw rwlock without tt_nosuspend, no allocation, no map erase/delete. */
static void slot_detach_plain(const void *key)
{
    pthread_rwlock_wrlock(&g_slot_mu);
    if (g_slots) {
        auto it = g_slots->find(key);
        if (it != g_slots->end()) it->second = nullptr;
    }
    pthread_rwlock_unlock(&g_slot_mu);
}
static DShowRef slot_pin(const void *key)
{
    DShowBox *b = nullptr;
    {
        tt::SysvScopedRdLock l(g_slot_mu);
        if (g_slots) {
            auto it = g_slots->find(key);
            if (it != g_slots->end() && it->second) {
                b = it->second;
                b->pin();
            }
        }
    }
    return DShowRef(b);
}
static void unpin_dshow_box(void *p) { if (p && !tt_unwind_ending) static_cast<DShowBox *>(p)->unpin(); }
static tt::IUnknown *slot_addref(const void *key)
{
    DShowBox *b = slot_pin(key).detach();
    if (!b) return nullptr;
    tt::UnwindUndo u(b, unpin_dshow_box);
    tt::IUnknown *p = b->ptr;
    bool ok = p && tt::com_addref_safe(p);
    u.back();
    u.end();
    b->unpin();
    return ok ? p : nullptr;
}
} // namespace

struct alignas(64) WeakStripe {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    uint32_t count = 0;
    uint32_t waiters = 0;
};
static WeakStripe g_weak_stripes[64];
static inline WeakStripe *weak_stripe(const void *key) { return &g_weak_stripes[((uintptr_t)key >> 6) & 63u]; }

void weak_pin_undo(void *arg)
{
    if (!arg) return;
    auto *st = static_cast<WeakStripe *>(arg);
    tt_mutex_lock_plain(&st->mu);
    tt_pin_drop(st);
    --st->count;
    if (st->waiters) pthread_cond_broadcast(&st->cv);
    tt_mutex_unlock_plain(&st->mu);
}
WeakStripe *weak_pin_enter(const void *key, tt::UnwindUndo &u)
{
    WeakStripe *st = weak_stripe(key);
    tt::SysvScopedLock l(st->mu);
    if (!tt_pin_add(st)) return nullptr;
    st->count++;
    u.held(st);
    return st;
}
void weak_pin_leave(WeakStripe *st, tt::UnwindUndo &u)
{
    tt::SysvScopedLock l(st->mu);
    tt_pin_drop(st);
    --st->count;
    if (st->waiters) pthread_cond_broadcast(&st->cv);
    u.held(nullptr);
}
[[gnu::noinline]] void weak_drain(const void *key)
{
    tt_undo_left();
    WeakStripe *st = weak_stripe(key);
    tt::UnwindUndo wait_undo(nullptr, [](void *p) {
        if (!p) return;
        auto *s = static_cast<WeakStripe *>(p);
        tt::PlainLock pl(s->mu);
        if (s->waiters) s->waiters--;
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock l(st->mu);
        uint32_t own = tt_pin_count(st);
        st->waiters++;
        wait_undo.held(st);
        while (st->count > own && !tt_process_only_exiter())
            tt_cond_wait_look(&st->cv, &st->mu);
        st->waiters--;
        wait_undo.end();
    }
}

/* ================================================================== helpers */

/* Each function loads the table at its first call, so nobody has to load it before (bug: a sample's Update in a program that had
 * made no filter failed with E_FAIL). */
template <auto M> struct FirstCall;
template <class R, class... A, R (WINAPI *Win32::*M)(A...)> struct FirstCall<M> { static R WINAPI call(A... a) { w32_load(); return (w32.*M)(a...); } };
#define F(fn) .fn = FirstCall<&Win32::fn>::call
Win32 w32 = {
    F(CreateEventW), F(SetEvent), F(ResetEvent), F(ReleaseSemaphore), F(CloseHandle), F(WaitForSingleObject), F(CreateThread),
    F(GetLastError), F(CreateFileW), F(ReadFile), F(SetFilePointerEx), F(GetFileSizeEx), F(GetCurrentThreadId), F(GetThreadId),
    F(RegisterClassW), F(CreateWindowExW), F(DestroyWindow), F(DefWindowProcW), F(GetMessageW), F(TranslateMessage), F(DispatchMessageW),
    F(PostMessageW), F(PostThreadMessageW), F(SendMessageW), F(IsWindow), F(IsWindowVisible), F(ShowWindow), F(SetParent), F(GetParent),
    F(SetWindowLongPtrW), F(GetWindowLongPtrW), F(SetWindowPos), F(GetWindowRect), F(GetClientRect), F(MapWindowPoints),
    F(SetWindowTextW), F(GetWindowTextW), F(InvalidateRect), F(BeginPaint), F(EndPaint), F(GetDC), F(ReleaseDC), F(GetSystemMetrics),
    F(SetForegroundWindow), F(SetFocus), F(ShowCursor),
    F(StretchDIBits), F(SetStretchBltMode), F(PatBlt), F(CreateSolidBrush), F(SelectObject), F(DeleteObject), F(timeGetTime) };
#undef F
#define DS_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })
static pthread_once_t w32_once = PTHREAD_ONCE_INIT;
static void w32_init()
{
#define K(fn) w32.fn = (decltype(w32.fn))DS_CACHED_BUILTIN("kernel32", #fn)
#define U(fn) w32.fn = (decltype(w32.fn))DS_CACHED_BUILTIN("user32", #fn)
#define G(fn) w32.fn = (decltype(w32.fn))DS_CACHED_BUILTIN("gdi32", #fn)
    K(CreateEventW); K(SetEvent); K(ResetEvent); K(ReleaseSemaphore); K(CloseHandle); K(WaitForSingleObject); K(CreateThread);
    K(GetLastError); K(CreateFileW); K(ReadFile); K(SetFilePointerEx); K(GetFileSizeEx); K(GetCurrentThreadId); K(GetThreadId);
    U(RegisterClassW); U(CreateWindowExW); U(DestroyWindow); U(DefWindowProcW); U(GetMessageW); U(TranslateMessage); U(DispatchMessageW);
    U(PostMessageW); U(PostThreadMessageW); U(SendMessageW); U(IsWindow); U(IsWindowVisible); U(ShowWindow); U(SetParent); U(GetParent);
    U(SetWindowPos); U(GetWindowRect); U(GetClientRect); U(MapWindowPoints);
    U(SetWindowTextW); U(GetWindowTextW); U(InvalidateRect); U(BeginPaint); U(EndPaint); U(GetDC); U(ReleaseDC); U(GetSystemMetrics);
    U(SetForegroundWindow); U(SetFocus); U(ShowCursor);
    G(StretchDIBits); G(SetStretchBltMode); G(PatBlt); G(CreateSolidBrush); G(SelectObject); G(DeleteObject);
    w32.timeGetTime = (decltype(w32.timeGetTime))DS_CACHED_BUILTIN("winmm", "timeGetTime");
#ifdef __x86_64__
    U(SetWindowLongPtrW); U(GetWindowLongPtrW);
#else
    /* 32-bit user32 exports SetWindowLongW/GetWindowLongW only (never a nullptr here in between: another thread may call already) */
    w32.SetWindowLongPtrW = (decltype(w32.SetWindowLongPtrW))DS_CACHED_BUILTIN("user32", "SetWindowLongW");
    w32.GetWindowLongPtrW = (decltype(w32.GetWindowLongPtrW))DS_CACHED_BUILTIN("user32", "GetWindowLongW");
#endif
#undef K
#undef U
#undef G
}
WINAPI void w32_load(void) { pthread_once(&w32_once, w32_init); }

namespace {
struct DsWorker {
    void (*fn)(void *);
    void *ctx;
    tt_thread *thread = nullptr;
    uint64_t fid = 0;
    bool linked = false;
    bool done = false;
    int refs = 2;   /* 1 for thread_start (dropped after linking), 1 for thread_thunk */
    DsWorker *next = nullptr;
    DsWorker *next_retired = nullptr;
};
pthread_mutex_t g_ds_workers_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_ds_workers_cv = PTHREAD_COND_INITIALIZER;
DsWorker *g_ds_workers = nullptr;
DsWorker *g_ds_workers_retired = nullptr;

void ds_worker_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_ds_workers_drain_hook, ds_worker_drain_retired)

void ds_worker_repush_retired(void *p)
{
    auto *rem = static_cast<DsWorker *>(p);
    if (!rem) return;
    DsWorker *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(g_ds_workers_mu);
        tail->next_retired = g_ds_workers_retired;
        __atomic_store_n(&g_ds_workers_retired, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_ds_workers_drain_hook);
}
void ds_worker_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_ds_workers_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_ds_workers_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, ds_worker_repush_retired, /*at_end=*/true);
    DsWorker *list = nullptr;
    {
        tt::SysvScopedLock l(g_ds_workers_mu);
        list = g_ds_workers_retired;
        __atomic_store_n(&g_ds_workers_retired, (DsWorker *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        DsWorker *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}
void ds_worker_end(void *p)
{
    auto *w = static_cast<DsWorker *>(p);
    if (!w) return;
    bool free_now = false, retired = false;
    tt_mutex_lock_plain(&g_ds_workers_mu);
    w->done = true;
    if (w->linked) {
        DsWorker **pp = &g_ds_workers;
        while (*pp) {
            if (*pp == w) { *pp = w->next; break; }
            pp = &(*pp)->next;
        }
        w->linked = false;
    }
    if (--w->refs == 0) {
        if (tt_unwind_ending || tt_nosuspend != 0) {
            w->next_retired = g_ds_workers_retired;
            __atomic_store_n(&g_ds_workers_retired, w, __ATOMIC_RELEASE);
            retired = true;
        } else {
            free_now = true;
        }
    }
    pthread_cond_broadcast(&g_ds_workers_cv);
    tt_mutex_unlock_plain(&g_ds_workers_mu);
    if (retired) tt_retire_drain_mark(&g_ds_workers_drain_hook);
    else if (free_now) delete w;
}
}
static DWORD WINAPI thread_thunk(void *p)
{
    auto *w = static_cast<DsWorker *>(p);
    tt::UnwindUndo w_undo(w, ds_worker_end, /*at_end=*/true);
    const uint64_t fid = tt_fiber_id();
    tt_thread *me = tt_current();
    {
        tt::SysvScopedLock l(g_ds_workers_mu);
        w->fid = fid;
        if (!w->linked) {
            w->thread = me;
            w->linked = true;
            w->next = g_ds_workers;
            g_ds_workers = w;
        }
        pthread_cond_broadcast(&g_ds_workers_cv);
    }
    w->fn(w->ctx);
    {
        tt::NoStop ns;
        w_undo.end();
        ds_worker_end(w);
    }
    ds_worker_drain_retired();
    return 0;
}
/* often called under a lock: internal native thread skips DLL_THREAD_ATTACH/DETACH and avoids guest hooks;
 * NoStop prevents TerminateThread mid-link without constructing UnwindUndo under caller locks */
HANDLE thread_start(void (*fn)(void *), void *ctx)
{
    tt::NoStop ns;
    DsWorker *w = new (std::nothrow) DsWorker{ fn, ctx, nullptr, 0, false, false, 2, nullptr, nullptr };
    if (!w) return nullptr;
    DWORD err;
    HANDLE h = tt_thread_create_native((void *)thread_thunk, w, &err);
    if (!h) {
        delete w;
        return nullptr;
    }
    tt::Ref tr = tt::handle(h, TT_OBJ_THREAD);
    tt_thread *th = tr ? tr->u.thread.t : nullptr;
    bool free_now = false;
    {
        tt::SysvScopedLock l(g_ds_workers_mu);
        if (!w->done && !w->linked && th) {
            w->thread = th;
            w->linked = true;
            w->next = g_ds_workers;
            g_ds_workers = w;
        }
        free_now = (--w->refs == 0);
    }
    if (free_now) delete w;
    return h;
}
static void thread_wait_handle(HANDLE h)
{
    if (tt_nosuspend || !tt::can_get_sent_messages()) {
        w32.WaitForSingleObject(h, 0xFFFFFFFFu /* INFINITE */);
        return;
    }
    static void *mwmo_slot;
    auto mwmo = (DWORD (WINAPI *)(DWORD, const HANDLE *, DWORD, DWORD, DWORD))
        tt_cached_builtin(&mwmo_slot, "user32", "MsgWaitForMultipleObjectsEx");
    if (!mwmo) {
        w32.WaitForSingleObject(h, 0xFFFFFFFFu /* INFINITE */);
        return;
    }
    while (!tt_process_only_exiter()) {
        DWORD r = mwmo(1, &h, 0xFFFFFFFFu /* INFINITE */, 0x0040u /* QS_SENDMESSAGE */, 0x0004u /* MWMO_INPUTAVAILABLE */);
        if (r == 1 /* WAIT_OBJECT_0 + 1 */ && !tt_nosuspend) {
            tt::answer_sent_messages();   /* it delivers to the program */
            continue;
        }
        if (r == 1) w32.WaitForSingleObject(h, 0xFFFFFFFFu /* INFINITE */);
        break;
    }
}
void thread_wait(HANDLE h)
{
    if (!h || tt_process_only_exiter()) return;
    tt::RetireObjPin tr;
    {
        tt::NoStop ns;
        if (tt::Ref r = tt::handle(h, TT_OBJ_THREAD)) tr.adopt_under_nostop(r);
    }
    tt_thread *target = tr ? tr->u.thread.t : nullptr;
    if (!target) {
        if (!w32.GetThreadId || w32.GetThreadId(h) != w32.GetCurrentThreadId())
            thread_wait_handle(h);
        return;
    }
    const uint64_t self_fid = tt_fiber_id();
    bool saw_worker = false;
    while (!tt_process_only_exiter()) {
        bool wait_cv = false;
        bool wait_handle = false;
        {
            tt::SysvScopedLock l(g_ds_workers_mu);
            DsWorker *w = nullptr;
            for (DsWorker *cur = g_ds_workers; cur; cur = cur->next) {
                if (cur->thread == target) { w = cur; break; }
            }
            if (!w) break;
            saw_worker = true;
            /* the worker fiber itself dropped the last reference (even if migrated): it ends after returning */
            if (w->fid != 0 && w->fid == self_fid) return;
            if (w->fid == 0 && __atomic_load_n(&target->finished, __ATOMIC_ACQUIRE)) break;
            if (w->fid != 0 && target != tt_current()) {
                wait_handle = true;
            } else {
                wait_cv = true;
                cond_wait_ms(&g_ds_workers_cv, &g_ds_workers_mu, 10);
            }
        }
        if (wait_handle) {
            thread_wait_handle(h);
            return;
        }
        if (wait_cv) tt::answer_sent_messages();   /* it delivers to the program */
    }
    if (!saw_worker && target != tt_current())
        thread_wait_handle(h);
}
void thread_join(HANDLE h)
{
    if (!h) return;
    tt::RetireObjPin pin;
    {
        tt::NoStop ns;
        if (tt::Ref r = tt::handle(h, TT_OBJ_THREAD)) pin.adopt_under_nostop(r, h);
    }
    thread_wait(h);
    if (!pin) w32.CloseHandle(h);
}
void cond_wait_ms(pthread_cond_t *cond, pthread_mutex_t *lock, DWORD ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec + (int64_t)ms * 1000000LL;
    tt_cond_wait_look(cond, lock, deadline_ns);
}
void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n ? n : 1); }
WCHAR *co_wcsdup(const WCHAR *s) { return tt_co_wcsdup_alloc(s); }
bool weq(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return a == b;
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

/* ================================================================== media types */

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
WINAPI __attribute__((noinline, cold, no_stack_protector)) HRESULT null_arg_fault(ULONG_PTR write)
{
    ULONG_PTR info[2] = { write, 0 };
    tt_RaiseException(0xC0000005u, 0, 2, info);
    return E_POINTER;
}
void mt_free(AM_MEDIA_TYPE *mt)
{
    AM_MEDIA_TYPE snap{};
    if (!mt || !tt_mem_writable(mt, sizeof *mt) || !tt_probe_peek_copy(&snap, mt, sizeof snap)) return;
    BYTE *fmt = snap.pbFormat;
    tt::IUnknown *unk = snap.pUnk;
    snap.pbFormat = nullptr; snap.cbFormat = 0; snap.pUnk = nullptr;
    (void)tt_probe_poke_copy(mt, &snap, sizeof snap);
    if (fmt) {
        if (unk) {
            tt::UnwindUndo unk_u(unk, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            tt_CoTaskMemFree(fmt);
            unk_u.end();
        } else {
            tt_CoTaskMemFree(fmt);
        }
    }
    tt::com_release_safe(unk);
}
HRESULT mt_copy(AM_MEDIA_TYPE *dst, const AM_MEDIA_TYPE *src)
{
    if (!dst || !src || !tt_mem_writable(dst, sizeof *dst))
        return E_POINTER;
    AM_MEDIA_TYPE snap{};
    if (!tt_peek_copy(&snap, src, sizeof snap)) return E_POINTER;
    if (snap.cbFormat && snap.pbFormat && !tt_mem_readable(snap.pbFormat, snap.cbFormat)) {
        (void)tt_poke_zero(dst, sizeof *dst);
        return E_POINTER;
    }
    if (snap.pUnk && !tt_probe_com_iface(snap.pUnk, 3, true)) {
        (void)tt_poke_zero(dst, sizeof *dst);
        return E_POINTER;
    }
    if (snap.cbFormat && snap.pbFormat) {
        /* cbFormat comes from the program: out of memory leaves dst empty (CopyMediaType: E_OUTOFMEMORY) */
        BYTE *fmt = (BYTE *)co_alloc(snap.cbFormat);
        if (!fmt) {
            snap.pbFormat = nullptr; snap.cbFormat = 0; snap.pUnk = nullptr;
            (void)tt_poke_copy(dst, &snap, sizeof snap);
            return E_OUTOFMEMORY;
        }
        if (!tt_peek_copy(fmt, snap.pbFormat, snap.cbFormat)) {
            tt_CoTaskMemFree(fmt);
            (void)tt_poke_zero(dst, sizeof *dst);
            return E_POINTER;
        }
        snap.pbFormat = fmt;
    } else { snap.pbFormat = nullptr; snap.cbFormat = 0; }
    tt::CallRefs refs;
    if (snap.pbFormat) refs.hold(snap.pbFormat, [](void *p) { tt_CoTaskMemFree(p); });
    if (snap.pUnk) {
        if (!tt::com_addref_safe(snap.pUnk)) return E_POINTER;
        refs.hold(snap.pUnk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    }
    if (!tt_poke_copy(dst, &snap, sizeof snap)) return E_POINTER;
    if (snap.pUnk) refs.give(snap.pUnk);
    if (snap.pbFormat) refs.give(snap.pbFormat);
    return S_OK;
}
AM_MEDIA_TYPE *mt_dup(const AM_MEDIA_TYPE *src)
{
    AM_MEDIA_TYPE *m = (AM_MEDIA_TYPE *)co_alloc(sizeof *m);
    if (m && mt_copy(m, src) < 0) { tt_CoTaskMemFree(m); m = nullptr; }
    return m;
}
WINAPI void mt_delete(AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_writable(mt, sizeof *mt)) return;
    tt::CallRefs refs;
    refs.hold(mt, [](void *p) { tt_CoTaskMemFree(p); });
    mt_free(mt);
}
bool mt_match(const AM_MEDIA_TYPE *p, const AM_MEDIA_TYPE *f)
{
    if (!p) return true;
    AM_MEDIA_TYPE ps{}, fs{};
    if (!tt_mem_readable(p, sizeof ps) || !tt_peek_copy(&ps, p, sizeof ps) ||
        !f || !tt_mem_readable(f, sizeof fs) || !tt_peek_copy(&fs, f, sizeof fs))
        return false;
    if (!(ps.majortype == GUID_NULL_) && !(ps.majortype == fs.majortype)) return false;
    if (!(ps.subtype == GUID_NULL_) && !(ps.subtype == fs.subtype)) return false;
    if (!(ps.formattype == GUID_NULL_)) {
        if (!(ps.formattype == fs.formattype)) return false;
        if (ps.cbFormat && ps.pbFormat) {
            if (ps.cbFormat != fs.cbFormat || !fs.pbFormat ||
                !tt_mem_readable(ps.pbFormat, ps.cbFormat) || !tt_mem_readable(fs.pbFormat, fs.cbFormat))
                return false;
            tt::TryBuf pb, fb;
            if (!pb.resize(ps.cbFormat) || !fb.resize(fs.cbFormat) ||
                !tt_peek_copy(pb.data(), ps.pbFormat, ps.cbFormat) ||
                !tt_peek_copy(fb.data(), fs.pbFormat, fs.cbFormat) ||
                memcmp(pb.data(), fb.data(), ps.cbFormat) != 0)
                return false;
        }
    }
    return true;
}
HRESULT mt_set_format(AM_MEDIA_TYPE *mt, const GUID &fmt, const void *data, ULONG size)
{
    if (!mt) return E_POINTER;
    if (size && !data) return E_INVALIDARG;
    if (mt->pbFormat) tt_CoTaskMemFree(mt->pbFormat);
    mt->formattype = fmt;
    mt->pbFormat = size ? (BYTE *)co_alloc(size) : nullptr;
    mt->cbFormat = mt->pbFormat ? size : 0;
    if (!mt->cbFormat) return size ? E_OUTOFMEMORY : S_OK;
    memcpy(mt->pbFormat, data, size);
    return S_OK;
}
const BITMAPINFOHEADER_ *mt_bih(const AM_MEDIA_TYPE *mt)
{
    AM_MEDIA_TYPE s{};
    if (!mt || !tt_mem_readable(mt, sizeof s) || !tt_peek_copy(&s, mt, sizeof s) || !s.pbFormat) return nullptr;
    if ((s.formattype == FORMAT_VideoInfo || s.formattype == FORMAT_MPEGVideo) &&
        s.cbFormat >= sizeof(VIDEOINFOHEADER_) &&
        tt_mem_readable(s.pbFormat, sizeof(VIDEOINFOHEADER_)))
        return &((VIDEOINFOHEADER_ *)s.pbFormat)->bmiHeader;
    if (s.formattype == FORMAT_VideoInfo2 &&
        s.cbFormat >= sizeof(VIDEOINFOHEADER2_) &&
        tt_mem_readable(s.pbFormat, sizeof(VIDEOINFOHEADER2_)))
        return &((VIDEOINFOHEADER2_ *)s.pbFormat)->bmiHeader;
    return nullptr;
}
REFERENCE_TIME mt_frame_time(const AM_MEDIA_TYPE *mt)
{
    AM_MEDIA_TYPE s{};
    if (!mt || !tt_mem_readable(mt, sizeof s) || !tt_peek_copy(&s, mt, sizeof s) || !s.pbFormat) return 0;
    REFERENCE_TIME ft = 0;
    if (s.formattype == FORMAT_VideoInfo &&
        s.cbFormat >= sizeof(VIDEOINFOHEADER_) &&
        tt_mem_readable(s.pbFormat, sizeof(VIDEOINFOHEADER_)) &&
        tt_peek_copy(&ft, &((VIDEOINFOHEADER_ *)s.pbFormat)->AvgTimePerFrame, sizeof ft))
        return ft;
    if (s.formattype == FORMAT_VideoInfo2 &&
        s.cbFormat >= sizeof(VIDEOINFOHEADER2_) &&
        tt_mem_readable(s.pbFormat, sizeof(VIDEOINFOHEADER2_)) &&
        tt_peek_copy(&ft, &((VIDEOINFOHEADER2_ *)s.pbFormat)->AvgTimePerFrame, sizeof ft))
        return ft;
    return 0;
}

/* ================================================================== allocator and samples */

namespace {
class Allocator;
class Sample final : public IMediaSample2_ {
public:
    LONG refs_ = 0;
    Allocator *alloc_;
    BYTE *buf_; LONG size_;
    LONG actual_ = 0;
    DWORD flags_ = 0;
    REFERENCE_TIME start_ = 0, end_ = 0;
    LONGLONG mstart_ = 0, mend_ = 0; bool mtime_ = false;
    AM_MEDIA_TYPE *mt_ = nullptr;
    Sample(Allocator *a, BYTE *b, LONG n) : alloc_(a), buf_(b), size_(n), actual_(n) {}
    ~Sample() { AM_MEDIA_TYPE *old = mt_; mt_ = nullptr; mt_delete(old); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IMediaSample || g == IID_IMediaSample2)
            return tt::com_publish(out, static_cast<IMediaSample2_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetPointer(BYTE **p) override { return tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), buf_) ? S_OK : E_POINTER; }
    LONG WINAPI GetSize() override { return size_; }
    HRESULT WINAPI TT_NOSP GetTime(REFERENCE_TIME *s, REFERENCE_TIME *e) override
    {
        if (!s || !e || !tt_mem_writable(s, sizeof(*s)) || !tt_mem_writable(e, sizeof(*e))) return E_POINTER;
        if (!(flags_ & AM_SAMPLE_TIMEVALID)) return (HRESULT)0x80040249;   /* VFW_E_SAMPLE_TIME_NOT_SET */
        REFERENCE_TIME sv = start_;
        REFERENCE_TIME ev = (flags_ & AM_SAMPLE_STOPVALID) ? end_ : start_ + 1;
        if (!tt_probe_poke_copy(s, &sv, sizeof(sv)) || !tt_probe_poke_copy(e, &ev, sizeof(ev))) return E_POINTER;
        return (flags_ & AM_SAMPLE_STOPVALID) ? S_OK : (HRESULT)0x00040270;   /* VFW_S_NO_STOP_TIME */
    }
    HRESULT WINAPI TT_NOSP SetTime(REFERENCE_TIME *s, REFERENCE_TIME *e) override
    {
        REFERENCE_TIME sv = 0, ev = 0;
        if (s) {
            if (!tt_probe_peek_copy(&sv, s, sizeof(sv))) return E_POINTER;
            if (e && !tt_probe_peek_copy(&ev, e, sizeof(ev))) return E_POINTER;
        }
        flags_ &= ~(AM_SAMPLE_TIMEVALID | AM_SAMPLE_STOPVALID);
        if (s) { start_ = sv; flags_ |= AM_SAMPLE_TIMEVALID; if (e) { end_ = ev; flags_ |= AM_SAMPLE_STOPVALID; } }
        return S_OK;
    }
    HRESULT WINAPI IsSyncPoint() override { return flags_ & AM_SAMPLE_SPLICEPOINT ? S_OK : S_FALSE; }
    HRESULT WINAPI SetSyncPoint(BOOL v) override { flags_ = v ? flags_ | AM_SAMPLE_SPLICEPOINT : flags_ & ~AM_SAMPLE_SPLICEPOINT; return S_OK; }
    HRESULT WINAPI IsPreroll() override { return flags_ & AM_SAMPLE_PREROLL ? S_OK : S_FALSE; }
    HRESULT WINAPI SetPreroll(BOOL v) override { flags_ = v ? flags_ | AM_SAMPLE_PREROLL : flags_ & ~AM_SAMPLE_PREROLL; return S_OK; }
    LONG WINAPI GetActualDataLength() override { return actual_; }
    HRESULT WINAPI SetActualDataLength(LONG n) override
    {
        if (n < 0 || n > size_) return VFW_E_BUFFER_OVERFLOW;
        actual_ = n;
        return S_OK;
    }
    HRESULT WINAPI GetMediaType(AM_MEDIA_TYPE **mt) override
    {
        if (!tt::com_clear(mt)) return E_POINTER;
        if (!mt_) return S_FALSE;
        AM_MEDIA_TYPE *dup = mt_dup(mt_);
        if (!dup) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(mt), dup)) {
            mt_delete(dup);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetMediaType(AM_MEDIA_TYPE *mt) override
    {
        AM_MEDIA_TYPE *next = nullptr;
        if (mt) {
            next = (AM_MEDIA_TYPE *)co_alloc(sizeof *next);
            if (!next) return E_OUTOFMEMORY;
            HRESULT hr = mt_copy(next, mt);
            if (hr < 0) {
                tt_CoTaskMemFree(next);
                return hr;
            }
        }
        AM_MEDIA_TYPE *old = mt_;
        mt_ = next;
        if (next) flags_ |= AM_SAMPLE_TYPECHANGED;
        else flags_ &= ~AM_SAMPLE_TYPECHANGED;
        mt_delete(old);
        return S_OK;
    }
    HRESULT WINAPI IsDiscontinuity() override { return flags_ & AM_SAMPLE_DATADISCONTINUITY ? S_OK : S_FALSE; }
    HRESULT WINAPI SetDiscontinuity(BOOL v) override { flags_ = v ? flags_ | AM_SAMPLE_DATADISCONTINUITY : flags_ & ~AM_SAMPLE_DATADISCONTINUITY; return S_OK; }
    HRESULT WINAPI TT_NOSP GetMediaTime(LONGLONG *s, LONGLONG *e) override
    {
        if (!s || !e || !tt_mem_writable(s, sizeof(*s)) || !tt_mem_writable(e, sizeof(*e))) return E_POINTER;
        if (!mtime_) return (HRESULT)0x80040251;   /* VFW_E_MEDIA_TIME_NOT_SET */
        LONGLONG sv = mstart_, ev = mend_;
        if (!tt_probe_poke_copy(s, &sv, sizeof(sv)) || !tt_probe_poke_copy(e, &ev, sizeof(ev))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetMediaTime(LONGLONG *s, LONGLONG *e) override
    {
        if (!s) { mtime_ = false; return S_OK; }
        if (!e) return E_POINTER;
        LONGLONG sv = 0, ev = 0;
        if (!tt_probe_peek_copy(&sv, s, sizeof(sv)) || !tt_probe_peek_copy(&ev, e, sizeof(ev))) return E_POINTER;
        mstart_ = sv; mend_ = ev; mtime_ = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetProperties(DWORD size, BYTE *p) override
    {
        if (!p) return E_POINTER;
        AM_SAMPLE2_PROPERTIES pr = {};
        pr.cbData = (DWORD)sizeof pr; pr.dwSampleFlags = flags_; pr.lActual = actual_; pr.tStart = start_; pr.tStop = end_;
        pr.pMediaType = mt_; pr.pbBuffer = buf_; pr.cbBuffer = size_;
        size_t n = size < sizeof pr ? size : sizeof pr;
        if (n && !tt_probe_poke_copy(p, &pr, n)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetProperties(DWORD size, const BYTE *p) override
    {
        if (!p) return E_POINTER;
        if (size < offsetof(AM_SAMPLE2_PROPERTIES, tStart)) return E_INVALIDARG;
        AM_SAMPLE2_PROPERTIES pr = {};
        size_t n = size < sizeof pr ? size : sizeof pr;
        if (!tt_probe_peek_copy(&pr, p, n)) return E_POINTER;
        if (pr.lActual < 0 || pr.lActual > size_) return VFW_E_BUFFER_OVERFLOW;
        flags_ = pr.dwSampleFlags & ~AM_SAMPLE_TYPECHANGED; actual_ = pr.lActual;
        if (size >= offsetof(AM_SAMPLE2_PROPERTIES, dwStreamId)) { start_ = pr.tStart; end_ = pr.tStop; }
        return S_OK;
    }
    AM_MEDIA_TYPE *reset_detach() { flags_ = 0; start_ = 0; end_ = 0; mtime_ = false; AM_MEDIA_TYPE *m = mt_; mt_ = nullptr; return m; }
};

class Allocator final : public tt::AggCom<Allocator, IMemAllocator_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond_ = PTHREAD_COND_INITIALIZER;
    ALLOCATOR_PROPERTIES props_ = {};
    bool committed_ = false, decommit_pending_ = false;
    std::vector<Sample *> all_, free_;
    std::vector<BYTE *> mem_;
    ~Allocator() { destroy_buffers(all_, mem_); free_.clear(); pthread_cond_destroy(&cond_); pthread_mutex_destroy(&lock_); }
    /* guard bytes after each buffer: a filter writing past its sample is reported (fatal with TITANIA_STRICT) */
    static constexpr size_t GUARD = 16;
    static constexpr BYTE GUARD_BYTE = 0xFD;
    static void check_guard(Sample *s)
    {
        for (size_t i = 0; i < GUARD; i++)
            if (s->buf_[s->size_ + i] != GUARD_BYTE) {
                tt_log("dshow: a filter wrote past the end of a %ld-byte media sample\n", (long)s->size_);
                static const bool strict = getenv("TITANIA_STRICT") != nullptr;
                if (strict) abort();
                memset(s->buf_ + s->size_, GUARD_BYTE, GUARD);
                return;
            }
    }
    HRESULT inner_qi(const GUID &iid, void **out) { return qi(iid, out, { &IID_IMemAllocator }); }
    void detach_buffers_locked(std::vector<Sample *> &old_all, std::vector<BYTE *> &old_mem)
    {
        old_all.insert(old_all.end(), all_.begin(), all_.end());
        old_mem.insert(old_mem.end(), mem_.begin(), mem_.end());
        all_.clear(); free_.clear(); mem_.clear();
        decommit_pending_ = false;
    }
    static void destroy_buffers(std::vector<Sample *> &old_all, std::vector<BYTE *> &old_mem)
    {
        for (Sample *s : old_all) delete s;
        for (BYTE *m : old_mem) free(m);
        old_all.clear(); old_mem.clear();
    }
    HRESULT WINAPI TT_NOSP SetProperties(ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *actual) override
    {
        /* Win11 quartz: NULL actual is E_POINTER, a NULL request is dereferenced (access violation), and
         * actual is zeroed before any check fails */
        if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_POINTER;
        if (!req) return null_arg_fault(0);
        ALLOCATOR_PROPERTIES zero = {};
        if (!tt_probe_poke_copy(actual, &zero, sizeof(zero))) return E_POINTER;
        ALLOCATOR_PROPERTIES rv = {};
        if (!tt_probe_peek_copy(&rv, req, sizeof(rv))) return E_POINTER;
        ALLOCATOR_PROPERTIES out = {};
        {
            tt::ScopedLock l(lock_);
            if (committed_) return VFW_E_ALREADY_COMMITTED;
            if (all_.size() != free_.size()) return VFW_E_BUFFERS_OUTSTANDING;
            /* the alignment's mask must miss the 64 KiB allocation granularity (quartz), so 3 can pass: Win11 26100 takes
             * { 1, 4096, 3, 8 } (4104 is a multiple of 3 with bit 1 clear) and refuses { 2, 100, 3, 0 } (102 has it set) */
            if (rv.cbAlign <= 0 || ((rv.cbAlign - 1) & 0x10000)) return VFW_E_BADALIGN;
            if (rv.cbBuffer < 0 || rv.cbPrefix < 0) return E_INVALIDARG;
            uint64_t a = (uint64_t)rv.cbAlign;
            uint64_t total = (uint64_t)rv.cbBuffer + (uint64_t)rv.cbPrefix;
            uint64_t aligned = ((total + a - 1) / a) * a;
            if (aligned & (a - 1)) return VFW_E_BADALIGN;   /* the rounded size checked with the mask (see above) */
            if (aligned < total || aligned - (uint64_t)rv.cbPrefix > (uint64_t)INT32_MAX) return E_INVALIDARG;
            uint64_t alloc_sz = aligned + a + GUARD;
            if (alloc_sz < aligned || alloc_sz > SIZE_MAX) return E_INVALIDARG;
            props_ = rv;
            props_.cbBuffer = (LONG)(aligned - (uint64_t)rv.cbPrefix);   /* the prefix + buffer is aligned */
            out = props_;
        }
        if (!tt_probe_poke_copy(actual, &out, sizeof(out))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetProperties(ALLOCATOR_PROPERTIES *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        ALLOCATOR_PROPERTIES snap = {};
        { tt::ScopedLock l(lock_); snap = props_; }
        return tt_probe_poke_copy(p, &snap, sizeof(snap)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Commit() override
    {
        std::vector<Sample *> old_all;
        std::vector<BYTE *> old_mem;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (committed_) return S_OK;
            if (props_.cBuffers <= 0 || props_.cbBuffer <= 0) return VFW_E_SIZENOTSET;
            if (decommit_pending_ && all_.size() != free_.size()) { committed_ = true; decommit_pending_ = false; return S_OK; }
            detach_buffers_locked(old_all, old_mem);
            if (!tt::try_vec_grow(mem_, (size_t)props_.cBuffers) ||
                !tt::try_vec_grow(all_, (size_t)props_.cBuffers) ||
                !tt::try_vec_grow(free_, (size_t)props_.cBuffers)) {
                hr = E_OUTOFMEMORY;
            } else
            for (LONG i = 0; i < props_.cBuffers; i++) {
                uint64_t n64 = (uint64_t)props_.cbBuffer + (uint64_t)props_.cbPrefix + (uint64_t)props_.cbAlign + GUARD;
                if (props_.cbAlign <= 0 || props_.cbPrefix < 0 || n64 > SIZE_MAX) { detach_buffers_locked(old_all, old_mem); hr = E_OUTOFMEMORY; break; }
                size_t n = (size_t)n64;
                BYTE *m = (BYTE *)calloc(1, n);
                if (!m) { detach_buffers_locked(old_all, old_mem); hr = E_OUTOFMEMORY; break; }
                mem_.push_back(m);
                uintptr_t p = ((uintptr_t)m + (size_t)props_.cbPrefix + (size_t)props_.cbAlign - 1) / (size_t)props_.cbAlign * (size_t)props_.cbAlign;
                memset((BYTE *)p + props_.cbBuffer, GUARD_BYTE, GUARD);
                Sample *s = new (std::nothrow) Sample(this, (BYTE *)p, props_.cbBuffer);
                if (!s) { detach_buffers_locked(old_all, old_mem); hr = E_OUTOFMEMORY; break; }
                all_.push_back(s); free_.push_back(s);
            }
            if (hr == S_OK) committed_ = true;
        }
        destroy_buffers(old_all, old_mem);
        return hr;
    }
    HRESULT WINAPI Decommit() override
    {
        std::vector<Sample *> old_all;
        std::vector<BYTE *> old_mem;
        {
            tt::SysvScopedLock l(lock_);
            if (!committed_) return S_OK;
            committed_ = false;
            if (all_.size() == free_.size()) detach_buffers_locked(old_all, old_mem);
            else decommit_pending_ = true;   /* freed when the last sample comes back */
            pthread_cond_broadcast(&cond_);
        }
        destroy_buffers(old_all, old_mem);
        return S_OK;
    }
    HRESULT WINAPI GetBuffer(IMediaSample_ **out, REFERENCE_TIME *, REFERENCE_TIME *, DWORD flags) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        /* Take allocator reference off-lock: when aggregated, AddRef invokes guest outer_->AddRef(). */
        AddRef();
        Sample *s = nullptr;
        AM_MEDIA_TYPE *old_mt = nullptr;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            while (committed_ && free_.empty() && !tt_process_only_exiter()) {
                if (flags & 4 /* AM_GBF_NOWAIT */) { hr = VFW_E_TIMEOUT; break; }
                tt_cond_wait_look(&cond_, &lock_);
            }
            if (hr == S_OK && (!committed_ || free_.empty())) hr = VFW_E_NOT_COMMITTED;
            if (hr == S_OK) {
                s = free_.back();
                free_.pop_back();
                old_mt = s->reset_detach();
                s->refs_ = 1;
            }
        }
        if (hr < 0) { Release(); return hr; }
        if (old_mt) {
            tt::CallRefs refs;
            refs.hold(s);
            mt_delete(old_mt);
            refs.give(s);
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMediaSample_ *>(s))) {
            s->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI ReleaseBuffer(IMediaSample_ *smp) override
    {
        if (!smp) return E_POINTER;
        Sample *s = (Sample *)smp;
        std::vector<Sample *> old_all;
        std::vector<BYTE *> old_mem;
        {
            tt::SysvScopedLock l(lock_);
            bool owned = false;
            for (Sample *a : all_) if (a == s) { owned = true; break; }
            if (!owned) return E_INVALIDARG;
            for (Sample *f : free_) if (f == s) return E_INVALIDARG;
            check_guard(s);
            if (!tt::try_vec_grow(free_, free_.size() + 1u)) return E_OUTOFMEMORY;
            free_.push_back(s);
            bool decommit_done = decommit_pending_ && free_.size() == all_.size();
            if (decommit_done) detach_buffers_locked(old_all, old_mem);
            if (decommit_done) pthread_cond_broadcast(&cond_);
            else pthread_cond_signal(&cond_);
        }
        if (!old_all.empty() || !old_mem.empty()) {
            tt::CallRefs refs;
            refs.hold(static_cast<IMemAllocator_ *>(this));
            destroy_buffers(old_all, old_mem);
            return S_OK;
        }
        Release();
        return S_OK;
    }
};
ULONG Sample::Release()
{
    LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    if (!r) alloc_->ReleaseBuffer(this);
    return (ULONG)r;
}
} // namespace

HRESULT create_mem_allocator(IMemAllocator_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    return tt::com_publish_owned(out, new (std::nothrow) Allocator());
}

namespace {
class DsDispatchTypeInfo final : public tt::Com<DsDispatchTypeInfo, ITypeInfo> {
    GUID iid_;
public:
    explicit DsDispatchTypeInfo(const GUID &iid) : iid_(iid) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        static constexpr GUID kIID_ITypeInfo = { 0x00020401, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (g == IID_IUnknown || g == kIID_ITypeInfo)
            return tt::com_publish(out, static_cast<ITypeInfo *>(this), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        auto *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) return E_OUTOFMEMORY;
        ta->guid = iid_;
        ta->typekind = 4; /* TKIND_DISPATCH */
        ta->memidConstructor = -1;
        ta->memidDestructor = -1;
        ta->cbAlignment = 4;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), ta)) { tt_heap_free(ta); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **pp) override { if (pp) (void)tt::com_clear(pp); return E_NOTIMPL; }
    HRESULT WINAPI GetFuncDesc(UINT, FUNCDESC **pp) override { if (!tt::com_clear(pp)) return E_POINTER; return (HRESULT)0x8002802Bu /* TYPE_E_ELEMENTNOTFOUND */; }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **pp) override { if (!tt::com_clear(pp)) return E_POINTER; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetNames(MEMBERID, BSTR *, UINT, UINT *pc) override { if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pc), 0u)) return E_POINTER; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *p) override { if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), 0u)) return E_POINTER; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *p) override { if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), 0u)) return E_POINTER; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT cNames, MEMBERID *ids) override
    {
        if (!names || !ids) return E_POINTER;
        if (cNames == 0) return E_INVALIDARG;
        if (!tt_probe_read_array(names, cNames, sizeof(*names)) || !tt_probe_write_array(ids, cNames, sizeof(*ids))) return E_POINTER;
        for (UINT i = 0; i < cNames; ++i)
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ids + i), (uint32_t)-1 /* DISPID_UNKNOWN */)) return E_POINTER;
        return (HRESULT)0x80020006u /* DISP_E_UNKNOWNNAME */;
    }
    HRESULT WINAPI Invoke(void *, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return (HRESULT)0x80020003u /* DISP_E_MEMBERNOTFOUND */; }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *name, BSTR *doc, DWORD *help_ctx, BSTR *help_file) override
    {
        if (name && !tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        if (doc && !tt_mem_writable(doc, sizeof(*doc))) return E_POINTER;
        if (help_ctx && !tt_mem_writable(help_ctx, sizeof(*help_ctx))) return E_POINTER;
        if (help_file && !tt_mem_writable(help_file, sizeof(*help_file))) return E_POINTER;
        if (name && !tt::com_clear(name)) return E_POINTER;
        if (doc && !tt::com_clear(doc)) return E_POINTER;
        if (help_ctx && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(help_ctx), 0u)) return E_POINTER;
        if (help_file && !tt::com_clear(help_file)) return E_POINTER;
        if (memid != -1 /* MEMBERID_NIL */) return (HRESULT)0x8002802Bu;
        if (name) {
            const WCHAR *nm = DSW("IDispatch");
            if (iid_ == IID_IMediaControl) nm = DSW("IMediaControl");
            else if (iid_ == IID_IMediaEvent || iid_ == IID_IMediaEventEx) nm = DSW("IMediaEvent");
            else if (iid_ == IID_IMediaPosition) nm = DSW("IMediaPosition");
            else if (iid_ == IID_IBasicAudio) nm = DSW("IBasicAudio");
            else if (iid_ == IID_IBasicVideo || iid_ == IID_IBasicVideo2) nm = DSW("IBasicVideo");
            else if (iid_ == IID_IVideoWindow) nm = DSW("IVideoWindow");
            BSTR b = tt_SysAllocString(nm);
            if (!b) return E_OUTOFMEMORY;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(name), b)) { tt_SysFreeString(b); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDllEntry(MEMBERID, int, BSTR *dll, BSTR *nm, WORD *ord) override
    {
        if (dll) (void)tt::com_clear(dll);
        if (nm) (void)tt::com_clear(nm);
        if (ord) { WORD z = 0; (void)tt_probe_poke_copy(ord, &z, sizeof(z)); }
        return (HRESULT)0x800288BDu /* TYPE_E_BADMODULEKIND */;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **pp) override { if (!tt::com_clear(pp)) return E_POINTER; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **pp) override { if (!tt::com_clear(pp)) return E_POINTER; return (HRESULT)0x800288BDu; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **pp) override { if (!tt::com_clear(pp)) return E_POINTER; return (HRESULT)0x800288BDu; }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *pb) override
    {
        if (!tt::com_clear(pb)) return E_POINTER;
        return memid == -1 ? E_NOTIMPL : (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **pp, UINT *idx) override
    {
        if (pp) (void)tt::com_clear(pp);
        if (idx) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(idx), 0u);
        return E_NOTIMPL;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *ta) override { if (ta) tt_heap_free(ta); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *) override {}
    void WINAPI ReleaseVarDesc(VARDESC *) override {}
};
} // namespace

HRESULT create_dispatch_typeinfo(const GUID &iid, ITypeInfo **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    return tt::com_publish_owned(out, new (std::nothrow) DsDispatchTypeInfo(iid));
}
static HRESULT create_allocator_com(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    return tt::finish_agg(new (std::nothrow) Allocator(), outer, g, out);
}

/* ================================================================== enumerators */

namespace {
class EnumPins final : public tt::Com<EnumPins, IEnumPins_> {
    BaseFilter *owner_;
    std::vector<IPin_ *> pins_;
    size_t pos_ = 0;
    void snapshot()
    {
        tt::UnwindLock l(owner_->lock_);
        if (!tt::try_vec_grow(pins_, owner_->pins_.size())) return;
        pins_.assign(owner_->pins_.begin(), owner_->pins_.end());
    }
public:
    EnumPins(BaseFilter *owner, size_t pos) : owner_(owner), pos_(pos) { if (owner_) { owner_->AddRef(); snapshot(); } }
    EnumPins(BaseFilter *owner, const std::vector<IPin_ *> &p, size_t pos) : owner_(owner), pins_(p), pos_(pos) { if (owner_) owner_->AddRef(); }
    ~EnumPins() { if (owner_) owner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumPins }); }
    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT next_rollback_ms(IPin_ *const *base, IPin_ **out, ULONG count, IPin_ *extra)
    {
        if (extra) extra->Release();
        for (ULONG j = 0; j < count; j++) {
            base[j]->Release();
            (void)tt::com_clear(out + j);
        }
        return E_POINTER;
    }
    HRESULT WINAPI TT_NOSP Next(ULONG n, IPin_ **out, ULONG *got) override
    {
        if (__builtin_expect(!out, 0)) return E_POINTER;
        if (n > 1 && !got) return E_INVALIDARG;
        if (got && !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        size_t sz = pins_.size();
        size_t avail = pos_ < sz ? sz - pos_ : 0;
        ULONG take = (ULONG)(n < avail ? n : avail);
        if (n && !tt_probe_write_array(out, take ? take : 1u, sizeof(*out))) return E_POINTER;
        IPin_ *const *base = pins_.data() + pos_;
        for (ULONG i = 0; i < take; i++) {
            IPin_ *p = base[i];
            p->AddRef();
            if (__builtin_expect(!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out + i), p), 0))
                return next_rollback_ms(base, out, i, p);
        }
        if (got && __builtin_expect(!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), take), 0))
            return next_rollback_ms(base, out, take, nullptr);
        pos_ += take;
        return take == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        if (pos_ >= pins_.size() || n > pins_.size() - pos_) return S_FALSE;
        pos_ += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; snapshot(); return S_OK; }
    HRESULT WINAPI Clone(IEnumPins_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish_owned(out, new (std::nothrow) EnumPins(owner_, pins_, pos_));
    }
};
class EnumTypes final : public tt::Com<EnumTypes, IEnumMediaTypes_> {
    std::vector<AM_MEDIA_TYPE> types_;
    size_t pos_ = 0;
public:
    EnumTypes(const std::vector<AM_MEDIA_TYPE> &t, size_t pos) : pos_(pos)
    {
        for (auto &m : t) {
            AM_MEDIA_TYPE c = {};
            if (mt_copy(&c, &m) == S_OK && tt::try_vec_grow(types_, types_.size() + 1u)) types_.push_back(c);
            else mt_free(&c);
        }
    }
    explicit EnumTypes(BasePin *p)
    {
        for (int i = 0;; i++) {
            AM_MEDIA_TYPE m = {};
            if (p->get_type(i, &m) != S_OK) { mt_free(&m); break; }
            if (!tt::try_vec_grow(types_, types_.size() + 1u)) { mt_free(&m); break; }
            types_.push_back(m);
        }
    }
    ~EnumTypes() { for (auto &m : types_) mt_free(&m); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumMediaTypes }); }
    HRESULT WINAPI Next(ULONG n, AM_MEDIA_TYPE **out, ULONG *got) override
    {
        if (!out) return E_POINTER;
        if (n > 1 && !got) return E_INVALIDARG;
        if (got && !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        size_t avail = pos_ < types_.size() ? types_.size() - pos_ : 0;
        ULONG take = (ULONG)std::min<size_t>(n, avail);
        if (n && !tt_probe_write_array(out, take ? take : 1u, sizeof(*out))) return E_POINTER;
        std::vector<AM_MEDIA_TYPE *> dups;
        if (take && !tt::try_vec_grow(dups, take)) {
            if (got) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u);
            return E_OUTOFMEMORY;
        }
        for (ULONG i = 0; i < take; i++) {
            AM_MEDIA_TYPE *m = mt_dup(&types_[pos_ + i]);
            if (!m) {
                for (AM_MEDIA_TYPE *d : dups) mt_delete(d);
                if (got) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u);
                return E_OUTOFMEMORY;
            }
            dups.push_back(m);
        }
        for (ULONG i = 0; i < take; i++) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out + i), dups[i])) {
                for (ULONG j = 0; j < i; j++) (void)tt::com_clear(out + j);
                for (AM_MEDIA_TYPE *d : dups) mt_delete(d);
                return E_POINTER;
            }
        }
        if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), take)) {
            for (ULONG j = 0; j < take; j++) (void)tt::com_clear(out + j);
            for (AM_MEDIA_TYPE *d : dups) mt_delete(d);
            return E_POINTER;
        }
        pos_ += take;
        return take == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        if (n > types_.size() - pos_) { pos_ = types_.size(); return S_FALSE; }
        pos_ += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumMediaTypes_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish_owned(out, new (std::nothrow) EnumTypes(types_, pos_));
    }
};
} // namespace

/* ================================================================== pins */

HRESULT PinQualityControl::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG PinQualityControl::AddRef() { return pin_->AddRef(); }
ULONG PinQualityControl::Release() { return pin_->Release(); }
HRESULT PinQualityControl::SetSink(IQualityControl_ *piqc)
{
    if (piqc && (!tt_probe_com_iface(piqc, 5, false) || !tt_probe_com_slots(piqc, { 3 }))) return E_POINTER;
    __atomic_store_n(&pin_->qc_sink_, piqc, __ATOMIC_RELEASE);
    return S_OK;
}
HRESULT PinQualityControl::Notify(IBaseFilter_ *sender, Quality_ q)
{
    return pin_->qc_notify(sender, q);
}
HRESULT BasePin::qc_notify(IBaseFilter_ *, Quality_ q)
{
    FilterPin self_pin(filter_);
    if (dir_ == PINDIR_OUTPUT) {
        BasePin *in_pin = nullptr;
        for (size_t i = 0; ; i++) {
            BasePin *p = filter_->pin(i);
            if (!p) break;
            if (p->dir_ == PINDIR_INPUT) { in_pin = p; break; }
        }
        if (in_pin) {
            if (auto *sink = __atomic_load_n(&in_pin->qc_sink_, __ATOMIC_ACQUIRE)) {
                if (!tt_probe_com_slots(sink, { 3 })) return E_POINTER;
                tt::AppCall app;
                return sink->Notify(filter_, q);
            }
            IPin_ *peer = nullptr;
            if (in_pin->ConnectedTo(&peer) >= 0 && peer) {
                tt::CallRefs refs;
                refs.hold(peer, [](void *p) { tt::com_release_safe(static_cast<IPin_ *>(p)); });
                if (!tt_probe_com_slots(peer, { 0 })) return E_POINTER;
                IQualityControl_ *up = nullptr;
                HRESULT hr = E_OUTOFMEMORY;
                if (StackGuid sg(IID_IQualityControl); sg) { tt::AppCall app; hr = peer->QueryInterface(sg, (void **)&up); }
                if (hr >= 0 && up) refs.hold(up, [](void *p) { tt::com_release_safe(static_cast<IQualityControl_ *>(p)); });
                refs.undo(peer);
                if (hr >= 0 && up) {
                    if (!tt_probe_com_slots(up, { 3 })) return E_POINTER;
                    { tt::AppCall app; hr = up->Notify(filter_, q); }
                    return hr;
                }
            }
        }
        return VFW_E_NOT_FOUND;
    }
    if (auto *sink = __atomic_load_n(&qc_sink_, __ATOMIC_ACQUIRE)) {
        if (!tt_probe_com_slots(sink, { 3 })) return E_POINTER;
        tt::AppCall app;
        return sink->Notify(filter_, q);
    }
    return S_OK;
}

BasePin::BasePin(BaseFilter *f, PIN_DIRECTION d, const WCHAR *name, const WCHAR *id) : filter_(f), dir_(d)
{
    wcopy(name_, 128, name);
    wcopy(id_, 128, id ? id : name);
}
BasePin::~BasePin()
{
    auto old = slot_take(&peer_);
    peer_ = nullptr;
    old.reset();
    mt_free(&mt_);
}
HRESULT TT_NOSP BasePin::QueryInterface(const GUID &iid, void **out)
{
    if (__builtin_expect(!out, 0) || !tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    if (g == IID_IUnknown || g == IID_IPin) return tt::com_publish(out, static_cast<IPin_ *>(this), this);
    if (g == IID_IQualityControl) return tt::com_publish(out, static_cast<IQualityControl_ *>(&qc_), this);
    return query_extra(g, out);
}
ULONG BasePin::AddRef() { return filter_->AddRef(); }
ULONG BasePin::Release() { return filter_->Release(); }
HRESULT BasePin::Disconnect()
{
    FilterPin self_pin(filter_);
    DShowRef peer_box;
    AM_MEDIA_TYPE old_mt = {};
    {
        tt::UnwindLock l(filter_->lock_);
        if (filter_->state_ != State_Stopped) return VFW_E_NOT_STOPPED;
        if (!peer_) return S_FALSE;
        peer_ = nullptr;
        peer_box = slot_take(&peer_);
        old_mt = mt_; memset(&mt_, 0, sizeof mt_);
        on_disconnect();
    }
    if (old_mt.pUnk) weak_drain(&mt_);
    mt_free(&old_mt);
    peer_box.reset();
    return S_OK;
}
HRESULT BasePin::ConnectedTo(IPin_ **pin)
{
    if (__builtin_expect(!pin, 0)) return E_POINTER;
    if (!tt::com_clear(pin)) return E_POINTER;
    IPin_ *p = static_cast<IPin_ *>(slot_addref(&peer_));
    if (!p) return VFW_E_NOT_CONNECTED;
    return tt::com_publish_guest_owned(pin, p);
}
HRESULT BasePin::ConnectionMediaType(AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_writable(mt, sizeof *mt)) return E_POINTER;
    AM_MEDIA_TYPE snap = {};
    tt::UnwindUndo u(nullptr, weak_pin_undo, true);
    WeakStripe *st = nullptr;
    HRESULT pre_hr = S_OK;
    {
        tt::UnwindLock l(filter_->lock_);
        if (!peer_) { pre_hr = VFW_E_NOT_CONNECTED; }
        else {
            snap = mt_;
            if (snap.cbFormat && snap.pbFormat) {
                BYTE *fmt = (BYTE *)co_alloc(snap.cbFormat);
                if (!fmt) {
                    snap.pbFormat = nullptr; snap.cbFormat = 0; snap.pUnk = nullptr;
                    pre_hr = E_OUTOFMEMORY;
                } else {
                    memcpy(fmt, snap.pbFormat, snap.cbFormat);
                    snap.pbFormat = fmt;
                }
            } else {
                snap.pbFormat = nullptr; snap.cbFormat = 0;
            }
            if (pre_hr == S_OK && snap.pUnk) st = weak_pin_enter(&mt_, u);
        }
    }
    if (pre_hr < 0) {
        if (pre_hr == VFW_E_NOT_CONNECTED) { if (!tt_poke_zero(mt, sizeof *mt)) return E_POINTER; }
        else { if (!tt_poke_copy(mt, &snap, sizeof snap)) return E_POINTER; }
        return pre_hr;
    }
    tt::CallRefs refs;
    if (snap.pbFormat) refs.hold(snap.pbFormat, [](void *p) { tt_CoTaskMemFree(p); });
    if (snap.pUnk) {
        if (!st) {
            (void)tt_poke_zero(mt, sizeof *mt);
            return E_OUTOFMEMORY;
        }
        if (!tt_probe_com_iface(snap.pUnk, 3, true)) {
            weak_pin_leave(st, u);
            (void)tt_poke_zero(mt, sizeof *mt);
            return E_POINTER;
        }
        if (!tt::com_addref_safe(snap.pUnk)) {
            weak_pin_leave(st, u);
            (void)tt_poke_zero(mt, sizeof *mt);
            return E_POINTER;
        }
        refs.hold(snap.pUnk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        weak_pin_leave(st, u);
    }
    if (!tt_poke_copy(mt, &snap, sizeof snap)) return E_POINTER;
    if (snap.pUnk) refs.give(snap.pUnk);
    if (snap.pbFormat) refs.give(snap.pbFormat);
    return S_OK;
}
[[gnu::noinline, gnu::cold]] static WINAPI HRESULT pin_info_rollback_ms(BaseFilter *f)
{
    f->Release();
    return E_POINTER;
}
HRESULT TT_NOSP BasePin::QueryPinInfo(PIN_INFO *info)
{
    if (__builtin_expect(!info, 0)) return E_POINTER;
    PIN_INFO out;
    out.pFilter = filter_;
    out.dir = dir_;
    size_t i = 0;
    for (; i < 127 && name_[i]; i++) out.achName[i] = name_[i];
    for (; i < 128; i++) { out.achName[i] = 0; asm volatile("" : "+r"(i)); }
    constexpr size_t tail_off = offsetof(PIN_INFO, achName) + sizeof(out.achName);
    if constexpr (tail_off < sizeof(PIN_INFO)) {
        for (size_t k = tail_off; k < sizeof(PIN_INFO); k++)
            reinterpret_cast<unsigned char *>(&out)[k] = 0;
    }
    static_cast<IBaseFilter_ *>(filter_)->AddRef();
    if (__builtin_expect(!tt_probe_poke_copy(info, &out, sizeof(out)), 0))
        return pin_info_rollback_ms(filter_);
    return S_OK;
}
HRESULT BasePin::QueryDirection(PIN_DIRECTION *dir) { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dir), static_cast<uint32_t>(dir_)) ? S_OK : E_POINTER; }
HRESULT BasePin::QueryId(WCHAR **id)
{
    if (__builtin_expect(!id, 0)) return E_POINTER;
    if (!tt::com_clear(id)) return E_POINTER;
    WCHAR *dup = co_wcsdup(id_);
    if (!dup) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(id), dup)) {
        tt_CoTaskMemFree(dup);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT BasePin::QueryAccept(const AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_readable(mt, sizeof(*mt))) return E_POINTER;
    return check_type(mt) == S_OK ? S_OK : S_FALSE;
}
HRESULT BasePin::EnumMediaTypes(IEnumMediaTypes_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    IEnumMediaTypes_ *e = nullptr;
    {
        tt::UnwindLock l(filter_->lock_);
        e = new (std::nothrow) EnumTypes(this);
    }
    return tt::com_publish_owned(out, e);
}
HRESULT BasePin::QueryInternalConnections(IPin_ **, ULONG *n)
{
    if (n && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 0u)) return E_POINTER;
    return E_NOTIMPL;
}

/* the peer raised in the middle of the connection: the pin is not connected */
static void connect_unwound(void *self)
{
    if (!self) return;
    BasePin *p = (BasePin *)self;
    if (tt_unwind_ending) {
        tt::PlainAnyLock l(p->filter_->lock_);
        p->peer_ = nullptr;
        slot_detach_plain(&p->peer_);
        memset(&p->mt_, 0, sizeof p->mt_);
        if (p->dir_ == PINDIR_OUTPUT) {
            ((OutputPin *)p)->input_ = nullptr;
            ((OutputPin *)p)->alloc_ = nullptr;
        }
        return;   /* (Release/Decommit are the program's) */
    }
    DShowBox *drop = nullptr;
    AM_MEDIA_TYPE old_mt = {};
    IMemInputPin_ *input = nullptr;
    IMemAllocator_ *alloc = nullptr;
    {
        tt::UnwindLock l(p->filter_->lock_);
        p->peer_ = nullptr;
        drop = slot_take(&p->peer_).detach();
        old_mt = p->mt_; memset(&p->mt_, 0, sizeof p->mt_);
        if (p->dir_ == PINDIR_OUTPUT) {
            input = ((OutputPin *)p)->input_; ((OutputPin *)p)->input_ = nullptr;
            alloc = ((OutputPin *)p)->alloc_; ((OutputPin *)p)->alloc_ = nullptr;
        }
    }
    tt::CallRefs refs;
    if (drop) refs.hold(drop, unpin_dshow_box);
    if (input) refs.hold(input, [](void *x) { tt::com_release_safe((IMemInputPin_ *)x); });
    if (alloc) refs.hold(alloc, [](void *x) { tt::com_release_safe((IMemAllocator_ *)x); });
    if (old_mt.pUnk) weak_drain(&p->mt_);
    mt_free(&old_mt);
    if (alloc) {
        weak_drain(&((OutputPin *)p)->alloc_);
        if (tt_probe_com_slots(alloc, { 6 })) {
            tt::AppCall app;
            alloc->Decommit();
        }
        refs.undo(alloc);
    }
    if (input) refs.undo(input);
    if (drop) refs.undo(drop);
}
HRESULT OutputPin::try_connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt)
{
    if (!mt || !tt_mem_readable(mt, sizeof *mt)) return E_POINTER;
    if (!tt_probe_com_slots(receiver, { 4, 5 })) return E_POINTER;
    FilterPin self_pin(filter_);
    tt::CallRefs refs;
    auto free_mt = [](void *p) { auto *m = (AM_MEDIA_TYPE *)p; AM_MEDIA_TYPE tmp = *m; delete m; mt_free(&tmp); };
    AM_MEDIA_TYPE *mt_local = new (std::nothrow) AM_MEDIA_TYPE{};
    if (!mt_local) return E_OUTOFMEMORY;
    refs.hold(mt_local, free_mt);
    HRESULT mhr = mt_copy(mt_local, mt);
    if (mhr < 0) return mhr;
    if (check_type(mt_local) != S_OK) return VFW_E_TYPE_NOT_ACCEPTED;
    auto free_guest_mt = [](void *p) { auto *m = (AM_MEDIA_TYPE *)p; AM_MEDIA_TYPE tmp = *m; tt_heap_free(m); mt_free(&tmp); };
    AM_MEDIA_TYPE *mt_arg = static_cast<AM_MEDIA_TYPE *>(tt_heap_alloc(sizeof(AM_MEDIA_TYPE), true));
    if (!mt_arg) return E_OUTOFMEMORY;
    refs.hold(mt_arg, free_guest_mt);
    mhr = mt_copy(mt_arg, mt_local);
    if (mhr < 0) return mhr;
    if (!tt::com_addref_safe(receiver)) return E_POINTER;
    refs.hold(receiver, [](void *p) { tt::com_release_safe((IPin_ *)p); });
    auto pbox = slot_make(receiver);
    if (!pbox) return E_OUTOFMEMORY;
    refs.give(receiver);
    tt::CallEntry u(connect_unwound);
    DShowRef prev;
    HRESULT pre_hr = S_OK;
    {
        tt::UnwindLock l(filter_->lock_);
        if (peer_) pre_hr = VFW_E_ALREADY_CONNECTED;
        else if (filter_->state_ != State_Stopped) pre_hr = VFW_E_NOT_STOPPED;
        else {
            tt::NoStop ns;
            refs.give(mt_local);
            mt_ = *mt_local;
            peer_ = receiver;
            prev = slot_swap(&peer_, std::move(pbox));
            u.held(static_cast<BasePin *>(this));
        }
    }
    if (pre_hr < 0) { u.pop(); pbox.reset(); return pre_hr; }
    delete mt_local;
    prev.reset();
    HRESULT hr;
    { tt::AppCall app; hr = receiver->ReceiveConnection(this, mt_arg); }
    if (hr >= 0) {
        hr = on_connect(receiver);
        if (hr < 0) { tt::AppCall app; receiver->Disconnect(); }
    }
    if (hr < 0) {
        DShowRef drop;
        AM_MEDIA_TYPE old_mt = {};
        {
            tt::UnwindLock l(filter_->lock_);
            tt::NoStop ns;
            if (peer_ == receiver) {
                peer_ = nullptr;
                drop = slot_take(&peer_);
                old_mt = mt_; memset(&mt_, 0, sizeof mt_);
            }
            u.held(nullptr);
        }
        u.pop();
        if (old_mt.pUnk) weak_drain(&mt_);
        mt_free(&old_mt);
        drop.reset();
        return hr;
    }
    u.pop();
    return S_OK;
}
HRESULT OutputPin::Connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt)
{
    if (!receiver || !tt_probe_com_slots(receiver, { 9 })) return E_POINTER;
    AM_MEDIA_TYPE mt_snap{};
    if (mt && !tt_probe_peek_copy(&mt_snap, mt, sizeof(mt_snap))) return E_POINTER;
    FilterPin self_pin(filter_);
    {
        tt::UnwindLock l(filter_->lock_);
        if (peer_) return VFW_E_ALREADY_CONNECTED;
        if (filter_->state_ != State_Stopped) return VFW_E_NOT_STOPPED;
    }
    PIN_DIRECTION d;
    HRESULT dhr;
    { tt::AppCall app; dhr = receiver->QueryDirection(&d); }
    if (dhr >= 0 && d != PINDIR_INPUT) return VFW_E_INVALID_DIRECTION;
    /* CBasePin::Connect: only majortype==GUID_NULL or formattype==GUID_NULL is partial; subtype==GUID_NULL can be complete */
    if (mt && !(mt_snap.majortype == GUID_NULL_) && !(mt_snap.formattype == GUID_NULL_))
        return try_connect(receiver, &mt_snap);
    HRESULT res = VFW_E_NO_ACCEPTABLE_TYPES;
    IEnumMediaTypes_ *e = nullptr;
    HRESULT ehr = E_NOTIMPL;
    if (tt_probe_com_slots(receiver, { 12 })) {
        tt::AppCall app;
        ehr = receiver->EnumMediaTypes(&e);
    }
    if (ehr >= 0 && e) {
        tt::CallRefs erefs;
        erefs.hold(e, [](void *p) { tt::com_release_safe((IEnumMediaTypes_ *)p); });
        if (tt_probe_com_slots(e, { 3 })) {
            for (;;) {
                AM_MEDIA_TYPE *t = nullptr;
                ULONG got = 0;
                HRESULT nhr;
                { tt::AppCall app; nhr = e->Next(1, &t, &got); }
                if (nhr != S_OK || got != 1) break;
                if (!t || !tt_mem_readable(t, sizeof *t)) continue;
                erefs.hold(t, [](void *p) { mt_delete((AM_MEDIA_TYPE *)p); });
                HRESULT hr = mt_match(mt, t) && check_type(t) == S_OK ? try_connect(receiver, t) : VFW_E_TYPE_NOT_ACCEPTED;
                erefs.undo(t);
                if (hr >= 0) { res = hr; break; }
            }
        }
    }
    if (res < 0) {
        auto free_mt = [](void *p) {
            if (!p || tt_unwind_ending) return;
            auto *m = static_cast<AM_MEDIA_TYPE *>(p);
            BYTE *fmt = m->pbFormat;
            tt::IUnknown *unk = m->pUnk;
            tt_heap_free(m);
            if (unk) {
                tt::UnwindUndo rel_u(unk, [](void *u) {
                    if (u && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(u));
                });
                if (fmt) tt_CoTaskMemFree(fmt);
                rel_u.end();
                tt::com_release_safe(unk);
            } else if (fmt) {
                tt_CoTaskMemFree(fmt);
            }
        };
        for (int i = 0;; i++) {
            AM_MEDIA_TYPE *t = static_cast<AM_MEDIA_TYPE *>(tt_heap_alloc(sizeof(AM_MEDIA_TYPE), true));
            if (!t) { res = E_OUTOFMEMORY; break; }
            tt::UnwindUndo tu(t, free_mt);
            if (get_type(i, t) != S_OK) { tu.end(); free_mt(t); break; }
            HRESULT hr = mt_match(mt, t) ? try_connect(receiver, t) : VFW_E_TYPE_NOT_ACCEPTED;
            tu.end();
            free_mt(t);
            if (hr >= 0) { res = hr; break; }
        }
    }
    return res;
}
HRESULT OutputPin::on_connect(IPin_ *peer)
{
    if (!peer || !tt_probe_com_iface(peer, 3, true)) return E_POINTER;
    FilterPin self_pin(filter_);
    IMemInputPin_ *inp = nullptr;
    HRESULT qhr = E_OUTOFMEMORY;
    if (StackGuid sg(IID_IMemInputPin); sg) { tt::AppCall app; qhr = peer->QueryInterface(sg, (void **)&inp); }
    if (qhr < 0 || !inp) return E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(inp, [](void *p) { tt::com_release_safe((IMemInputPin_ *)p); });
    if (!tt_probe_com_slots(inp, { 3, 4, 5 })) return E_NOINTERFACE;
    ALLOCATOR_PROPERTIES req = {}, theirs = {}, act = {};
    buffer_props(&req);
    HRESULT rhr;
    { tt::AppCall app; rhr = inp->GetAllocatorRequirements(&theirs); }
    if (rhr >= 0) {
        if (theirs.cBuffers > req.cBuffers) req.cBuffers = theirs.cBuffers;
        if (theirs.cbAlign > req.cbAlign) req.cbAlign = theirs.cbAlign;
        if (theirs.cbPrefix > req.cbPrefix) req.cbPrefix = theirs.cbPrefix;
    }
    if (req.cbAlign <= 0) req.cbAlign = 1;
    auto install = [&](IMemAllocator_ *a) -> HRESULT {
        tt::UnwindLock l(filter_->lock_);
        if (peer_ != peer) return VFW_E_NOT_CONNECTED;
        refs.give(a);
        refs.give(inp);
        input_ = inp;
        alloc_ = a;
        return S_OK;
    };
    IMemAllocator_ *a = nullptr;
    HRESULT ghr;
    { tt::AppCall app; ghr = inp->GetAllocator(&a); }
    if (ghr >= 0 && a) {
        refs.hold(a, [](void *p) { tt::com_release_safe((IMemAllocator_ *)p); });
        if (tt_probe_com_slots(a, { 3 })) {
            HRESULT shr, nhr = E_FAIL;
            { tt::AppCall app; shr = a->SetProperties(&req, &act); }
            if (shr >= 0 && act.cbBuffer >= req.cbBuffer) {
                tt::AppCall app;
                nhr = inp->NotifyAllocator(a, FALSE);
            }
            if (nhr >= 0) return install(a);
        }
        refs.undo(a);
    }
    a = nullptr;
    if (create_mem_allocator(&a) >= 0 && a) {
        refs.hold(a, [](void *p) { tt::com_release_safe((IMemAllocator_ *)p); });
        HRESULT shr = a->SetProperties(&req, &act), nhr = E_FAIL;
        if (shr >= 0) {
            tt::AppCall app;
            nhr = inp->NotifyAllocator(a, FALSE);
        }
        if (nhr >= 0) return install(a);
        refs.undo(a);
    }
    return VFW_E_NO_ALLOCATOR;
}
HRESULT OutputPin::Disconnect()
{
    FilterPin self_pin(filter_);
    IMemAllocator_ *alloc = nullptr;
    IMemInputPin_ *input = nullptr;
    DShowBox *peer_box = nullptr;
    AM_MEDIA_TYPE old_mt = {};
    {
        tt::UnwindLock l(filter_->lock_);
        if (filter_->state_ != State_Stopped) return VFW_E_NOT_STOPPED;
        if (!peer_) return S_FALSE;
        alloc = alloc_; alloc_ = nullptr;
        input = input_; input_ = nullptr;
        peer_ = nullptr;
        peer_box = slot_take(&peer_).detach();
        old_mt = mt_; memset(&mt_, 0, sizeof mt_);
        on_disconnect();
    }
    tt::CallRefs refs;
    if (peer_box) refs.hold(peer_box, unpin_dshow_box);
    if (input) refs.hold(input, [](void *p) { tt::com_release_safe((IMemInputPin_ *)p); });
    if (alloc) refs.hold(alloc, [](void *p) { tt::com_release_safe((IMemAllocator_ *)p); });
    if (old_mt.pUnk) weak_drain(&mt_);
    mt_free(&old_mt);
    if (alloc) {
        weak_drain(&alloc_);
        if (tt_probe_com_slots(alloc, { 6 })) {
            tt::AppCall app;
            alloc->Decommit();
        }
        refs.undo(alloc);
    }
    if (input) refs.undo(input);
    if (peer_box) refs.undo(peer_box);
    return S_OK;
}

HRESULT MemInput::QueryInterface(const GUID &iid, void **out) { return pin_->QueryInterface(iid, out); }
ULONG MemInput::AddRef() { return pin_->AddRef(); }
ULONG MemInput::Release() { return pin_->Release(); }
HRESULT InputPin::create_pin_allocator(IMemAllocator_ **out) { return create_mem_allocator(out); }
HRESULT MemInput::GetAllocator(IMemAllocator_ **alloc)
{
    if (!tt::com_clear(alloc)) return E_POINTER;
    if (pin_->no_allocator_) return E_INVALIDARG;
    FilterPin self_pin(pin_->filter_);
    IMemAllocator_ *cur = static_cast<IMemAllocator_ *>(slot_addref(&pin_->alloc_));
    if (cur) return tt::com_publish_guest_owned(alloc, cur);
    IMemAllocator_ *fresh = nullptr;
    HRESULT hr = pin_->create_pin_allocator(&fresh);
    if (hr < 0 || !fresh) { (void)tt::com_clear(alloc); return hr < 0 ? hr : E_OUTOFMEMORY; }
    auto fbox = slot_make(fresh);
    if (!fbox) { tt::com_release_safe(fresh); (void)tt::com_clear(alloc); return E_OUTOFMEMORY; }
    DShowRef drop, keep;
    {
        tt::UnwindLock l(pin_->filter_->lock_);
        if (!pin_->alloc_) {
            pin_->alloc_ = fresh;
            keep = fbox;
            drop = slot_swap(&pin_->alloc_, std::move(fbox));
        } else {
            keep = slot_pin(&pin_->alloc_);
            drop = std::move(fbox);
        }
    }
    drop.reset();
    if (!keep || !keep.get()) { (void)tt::com_clear(alloc); return E_OUTOFMEMORY; }
    if (!tt::com_addref_safe(keep.get())) { (void)tt::com_clear(alloc); return E_FAIL; }
    return tt::com_publish_guest_owned(alloc, static_cast<IMemAllocator_ *>(keep.get()));
}
HRESULT InputPin::notify_allocator(IMemAllocator_ *alloc, BOOL readonly)
{
    if (!alloc || !tt_probe_com_slots(alloc, {})) return E_POINTER;
    FilterPin self_pin(filter_);
    if (!tt::com_addref_safe(alloc)) return E_POINTER;
    auto abox = slot_make(alloc);
    if (!abox) { tt::com_release_safe(alloc); return E_OUTOFMEMORY; }
    DShowRef old;
    {
        tt::UnwindLock l(filter_->lock_);
        alloc_ = alloc;
        readonly_ = readonly != 0;
        old = slot_swap(&alloc_, std::move(abox));
    }
    old.reset();
    return S_OK;
}
HRESULT MemInput::NotifyAllocator(IMemAllocator_ *alloc, BOOL readonly)
{
    return pin_->notify_allocator(alloc, readonly);
}
HRESULT MemInput::GetAllocatorRequirements(ALLOCATOR_PROPERTIES *props)
{
    if (!props || !tt_mem_writable(props, sizeof(*props))) return E_POINTER;
    return pin_->allocator_requirements(props);
}
HRESULT MemInput::Receive(IMediaSample_ *s)
{
    if (!s || !tt_probe_com_slots(s, {})) return E_POINTER;
    if (!pin_->peer_) return VFW_E_NOT_CONNECTED;
    FilterPin self_pin(pin_->filter_);
    return pin_->filter_->receive(pin_, s);
}
HRESULT MemInput::ReceiveMultiple(IMediaSample_ **s, LONG n, LONG *done)
{
    if (!done || !tt_mem_writable(done, sizeof(*done))) return E_POINTER;
    size_t bytes = 0;
    if (!s || (n > 0 && (__builtin_mul_overflow((size_t)n, sizeof(*s), &bytes) || !tt_mem_readable(s, bytes))))
        return E_POINTER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(done), 0u)) return E_POINTER;
    FilterPin self_pin(pin_->filter_);
    HRESULT hr = S_OK;
    LONG cnt = 0;
    for (LONG i = 0; i < n && hr == S_OK; i++) {
        IMediaSample_ *smp = nullptr;
        if (!tt_probe_peek_copy(&smp, s + i, sizeof(smp))) return E_POINTER;
        hr = Receive(smp);
        if (hr == S_OK) {
            cnt++;
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(done), static_cast<uint32_t>(cnt))) return E_POINTER;
        }
    }
    return hr;
}
HRESULT MemInput::ReceiveCanBlock() { return pin_->receive_can_block(); }

InputPin::~InputPin() { auto old = slot_take(&alloc_); alloc_ = nullptr; old.reset(); }
HRESULT InputPin::query_extra(const GUID &iid, void **out)
{
    if (iid == IID_IMemInputPin && uses_memory()) return tt::com_publish(out, &mem_, this);
    (void)tt::com_clear(out);
    return E_NOINTERFACE;
}
HRESULT InputPin::ReceiveConnection(IPin_ *connector, const AM_MEDIA_TYPE *mt)
{
    if (!connector || !mt || !tt_mem_readable(mt, sizeof *mt) || !tt_probe_com_slots(connector, { 9 })) return E_POINTER;
    FilterPin self_pin(filter_);
    {
        tt::UnwindLock l(filter_->lock_);
        if (peer_) return VFW_E_ALREADY_CONNECTED;
        if (filter_->state_ != State_Stopped) return VFW_E_NOT_STOPPED;
    }
    tt::CallRefs refs;
    if (!tt::com_addref_safe(connector)) return E_POINTER;
    refs.hold(connector, [](void *p) { tt::com_release_safe((IPin_ *)p); });
    PIN_DIRECTION d;
    HRESULT dhr;
    { tt::AppCall app; dhr = connector->QueryDirection(&d); }
    if (dhr >= 0 && d != PINDIR_OUTPUT) return VFW_E_INVALID_DIRECTION;
    AM_MEDIA_TYPE *mt_local = new (std::nothrow) AM_MEDIA_TYPE{};
    if (!mt_local) return E_OUTOFMEMORY;
    refs.hold(mt_local, [](void *p) { auto *m = (AM_MEDIA_TYPE *)p; AM_MEDIA_TYPE tmp = *m; delete m; mt_free(&tmp); });
    HRESULT mhr = mt_copy(mt_local, mt);
    if (mhr < 0) return mhr;
    HRESULT chk = check_type(mt_local);
    if (chk != S_OK) return chk < 0 ? chk : VFW_E_TYPE_NOT_ACCEPTED;
    DShowRef drop, failed;
    AM_MEDIA_TYPE old_mt = {};
    HRESULT hr = S_OK;
    DShowBox *keep_box = nullptr;
    tt::UnwindUndo keep_u(nullptr, unpin_dshow_box);
    tt::CallEntry u(connect_unwound);
    {
        tt::UnwindLock l(filter_->lock_);
        if (peer_) hr = VFW_E_ALREADY_CONNECTED;
        else if (filter_->state_ != State_Stopped) hr = VFW_E_NOT_STOPPED;
        else if (auto pbox = slot_make(connector); !pbox) hr = E_OUTOFMEMORY;
        else {
            keep_box = pbox.node();
            {
                tt::NoStop ns;
                refs.give(connector);
                refs.give(mt_local);
                keep_box->pin();
                keep_u.held(keep_box);
                mt_ = *mt_local;
                peer_ = connector;
                drop = slot_swap(&peer_, std::move(pbox));
                u.held(static_cast<BasePin *>(this));
            }
            delete mt_local;
            hr = on_connect(connector);
            {
                tt::NoStop ns;
                if (hr < 0 && peer_ == connector) {
                    peer_ = nullptr;
                    failed = slot_take(&peer_);
                    old_mt = mt_; memset(&mt_, 0, sizeof mt_);
                }
                u.held(nullptr);
            }
        }
    }
    u.pop();
    if (keep_box) { keep_u.end(); keep_box->unpin(); }
    if (old_mt.pUnk) weak_drain(&mt_);
    mt_free(&old_mt);
    failed.reset();
    drop.reset();
    return hr;
}
HRESULT InputPin::Disconnect()
{
    FilterPin self_pin(filter_);
    DShowRef alloc_box;
    DShowRef peer_box;
    AM_MEDIA_TYPE old_mt = {};
    {
        tt::UnwindLock l(filter_->lock_);
        if (filter_->state_ != State_Stopped) return VFW_E_NOT_STOPPED;
        if (!peer_) return S_FALSE;
        alloc_ = nullptr;
        alloc_box = slot_take(&alloc_);
        peer_ = nullptr;
        peer_box = slot_take(&peer_);
        old_mt = mt_; memset(&mt_, 0, sizeof mt_);
        on_disconnect();
    }
    if (old_mt.pUnk) weak_drain(&mt_);
    mt_free(&old_mt);
    alloc_box.reset();
    peer_box.reset();
    return S_OK;
}
HRESULT input_pin_dynamic_disconnect(InputPin *pin)
{
    if (!pin) return E_FAIL;
    FilterPin self_pin(pin->filter_);
    DShowRef alloc_box;
    DShowRef peer_box;
    AM_MEDIA_TYPE old_mt = {};
    {
        tt::UnwindLock l(pin->filter_->lock_);
        if (!pin->peer_) return S_FALSE;
        pin->alloc_ = nullptr;
        alloc_box = slot_take(&pin->alloc_);
        pin->peer_ = nullptr;
        peer_box = slot_take(&pin->peer_);
        old_mt = pin->mt_; memset(&pin->mt_, 0, sizeof pin->mt_);
        pin->on_disconnect();
    }
    if (old_mt.pUnk) weak_drain(&pin->mt_);
    mt_free(&old_mt);
    alloc_box.reset();
    peer_box.reset();
    return S_OK;
}
HRESULT InputPin::EndOfStream() { FilterPin self_pin(filter_); return filter_->end_of_stream(this); }
HRESULT InputPin::BeginFlush() { FilterPin self_pin(filter_); return filter_->begin_flush(this); }
HRESULT InputPin::EndFlush() { return filter_->end_flush(this); }
HRESULT InputPin::NewSegment(REFERENCE_TIME s, REFERENCE_TIME e, double r) { return filter_->new_segment(this, s, e, r); }

/* ================================================================== filters */

BaseFilter::BaseFilter(const GUID &clsid) : clsid_(clsid)
{
    w32_load();
}
BaseFilter::~BaseFilter()
{
    for (BasePin *p : pins_) delete p;
    auto old_clk = slot_take(&clock_);
    clock_ = nullptr;
    old_clk.reset();
    pthread_cond_destroy(&cond_cv_);
    pthread_mutex_destroy(&cond_mu_);
    pthread_mutex_destroy(&sink_lock_);
}
static void base_filter_teardown(void *p)
{
    auto *f = static_cast<BaseFilter *>(p);
    if (!f || tt_unwind_ending) return;
    tt::UnwindUndo retry(f, base_filter_teardown);
    for (BasePin *pin : f->pins_) {
        if (!pin) continue;
        if (pin->dir_ == PINDIR_OUTPUT)
            OutputPin::destroy(static_cast<OutputPin *>(pin));
        else if (pin->dir_ == PINDIR_INPUT) {
            auto *ip = static_cast<InputPin *>(pin);
            auto old = slot_take(&ip->alloc_);
            ip->alloc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            old.reset();
        }
        auto old_peer = slot_take(&pin->peer_);
        pin->peer_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        old_peer.reset();
        AM_MEDIA_TYPE old_mt = pin->mt_;
        if (old_mt.pbFormat || old_mt.pUnk) {
            memset(&pin->mt_, 0, sizeof pin->mt_);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (old_mt.pUnk) weak_drain(&pin->mt_);
            mt_free(&old_mt);
        }
    }
    if (f->clock_) {
        auto old_clk = slot_take(&f->clock_);
        f->clock_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        old_clk.reset();
    }
    retry.end();
    delete f;
}
[[gnu::noinline, gnu::cold]] static void base_filter_destroy_cold(void *p)
{
    auto *self = static_cast<BaseFilter *>(p);
    if (!self || tt_unwind_ending) return;
    tt::UnwindUndo retry(self, base_filter_teardown);
    self->destroy();
    retry.end();
    base_filter_teardown(self);
}
[[gnu::noinline]] ULONG WINAPI TT_NOSP BaseFilter::inner_release()
{
    LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    if (__builtin_expect(!r, 0)) {
        /* Guard against re-entrant AddRef/Release during teardown (e.g., releasing an aggregated DMO). */
        __atomic_store_n(&refs_, 1, __ATOMIC_RELEASE);
        if (!tt_unwind_ending) TT_COM_COLD(base_filter_destroy_cold(this));
    }
    return (ULONG)r;
}
HRESULT TT_NOSP BaseFilter::inner_qi(const GUID &iid, void **out)
{
    if (__builtin_expect(!out, 0) || !tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
    bool outer_ok = !outer_ || tt::com_outer_slot_ok(outer_, 1);
    if ((!outer_ && g == IID_IUnknown) || g == IID_IPersist || g == IID_IMediaFilter || g == IID_IBaseFilter) {
        if (!outer_ok) return E_FAIL;
        return tt::com_publish(out, static_cast<IBaseFilter_ *>(this), this);
    }
    HRESULT hr = query_extra(g, out);
    if (hr == S_OK && !outer_ok) {
        (void)tt::com_clear(out);
        return E_FAIL;
    }
    return hr;
}
[[gnu::noinline]] HRESULT BaseFilter::QueryInterface(const GUID &iid, void **out)
{
    if (outer_) {
        if (!tt::com_outer_slot_ok(outer_, 0)) {
            if (out) (void)tt::com_clear(out);
            return E_FAIL;
        }
        tt::AppCall app;
        return outer_->QueryInterface(iid, out);
    }
    return inner_qi(iid, out);
}
static void call_output_allocs_locked(BaseFilter *self, bool commit, tt::CallRefs &refs)
{
    BaseFilter::RecursiveUnwindUnlock unl;
    unl.unlock(&self->lock_);
    {
        tt::BoxVec<OutputPin *> opins;
        if (opins.v) {
            unl.relock();
            for (BasePin *p : self->pins_) {
                if (p->dir_ == PINDIR_OUTPUT && ((OutputPin *)p)->alloc_) {
                    if (tt::try_vec_grow(*opins.v, opins.v->size() + 1u))
                        opins.v->push_back((OutputPin *)p);
                }
            }
            unl.unlock(&self->lock_);
            for (OutputPin *op : *opins.v) {
                IMemAllocator_ *a = weak_addref(&self->lock_, &op->alloc_, &op->alloc_);
                if (!a) continue;
                refs.hold(a, [](void *p) { tt::com_release_safe((IMemAllocator_ *)p); });
                if (tt_probe_com_slots(a, { commit ? 5u : 6u })) {
                    tt::AppCall app;
                    if (commit) a->Commit();
                    else a->Decommit();
                }
            }
        }
    }
    unl.relock();
}
static __thread tt::UnwindUndo *g_ds_stop_undo = nullptr;
static void renderer_stop_unwound(void *r)
{
    if (!r) return;
    Renderer *rr = (Renderer *)r;
    tt::PlainAnyLock l(rr->lock_);
    if (rr->stopping_ > 0) rr->stopping_--;
    rr->cond_broadcast_plain();
}
struct StopUndoScope {
    tt::UnwindUndo *prev_;
    __attribute__((always_inline)) explicit StopUndoScope(tt::UnwindUndo *u) : prev_(g_ds_stop_undo) { g_ds_stop_undo = u; }
    __attribute__((always_inline)) ~StopUndoScope() { g_ds_stop_undo = prev_; }
};
HRESULT BaseFilter::Stop()
{
    FilterPin self_pin(this);
    tt::CallRefs refs;
    tt::UnwindUndo stop_u(nullptr, renderer_stop_unwound, /*at_end=*/true);
    StopUndoScope sus(&stop_u);
    tt::UnwindLock l(lock_);
    if (state_ == State_Stopped) return S_OK;
    /* inactive pins: blocked GetBuffer calls fail, streaming threads end */
    call_output_allocs_locked(this, false, refs);
    if (state_ == State_Stopped) return S_OK;
    HRESULT hr = on_stop();
    state_ = State_Stopped;
    cond_broadcast();
    return hr;
}
static HRESULT base_filter_pause_locked(BaseFilter *self, tt::CallRefs &refs)
{
    if (self->state_ == State_Paused) return self->intermediate() == S_OK ? S_OK : S_FALSE;
    const FILTER_STATE was = self->state_;
    bool from_stop = was == State_Stopped;
    if (from_stop) {
        call_output_allocs_locked(self, true, refs);
        if (self->state_ != was) return S_OK;
    }
    HRESULT hr = self->on_pause();
    if (hr < 0) {   /* the state stays as it was (strmbase: only a successful transition changes it) */
        if (from_stop && self->state_ == State_Stopped)
            call_output_allocs_locked(self, false, refs);
        return hr;
    }
    if (self->state_ != was) return hr;   /* on_pause dropped lock_ and another transition won */
    self->state_ = State_Paused;
    self->cond_broadcast();
    return hr;
}
HRESULT BaseFilter::Pause()
{
    FilterPin self_pin(this);
    tt::CallRefs refs;
    tt::UnwindLock l(lock_);
    return base_filter_pause_locked(this, refs);
}
HRESULT BaseFilter::Run(REFERENCE_TIME start)
{
    FilterPin self_pin(this);
    tt::CallRefs refs;
    tt::UnwindLock l(lock_);
    HRESULT hr = S_OK;
    if (state_ == State_Stopped) { hr = base_filter_pause_locked(this, refs); if (hr < 0) return hr; }
    start_ = start;
    if (state_ == State_Running) return S_OK;
    hr = on_run();
    if (hr < 0) return hr;
    if (state_ != State_Paused) return hr;   /* on_run dropped lock_ (clock) and a Stop won */
    state_ = State_Running;
    cond_broadcast();
    return hr;
}
HRESULT BaseFilter::GetState(DWORD ms, FILTER_STATE *state)
{
    if (!state || !tt_mem_writable(state, sizeof(*state))) return E_POINTER;
    FilterPin self_pin(this);
    FILTER_STATE st;
    HRESULT hr;
    {
        tt::UnwindLock l(lock_);
        const uint64_t deadline = tt_monotonic_100ns() + (uint64_t)ms * 10000;
        while ((hr = intermediate()) == VFW_S_STATE_INTERMEDIATE && state_ != State_Stopped &&
               !tt_process_only_exiter() && !tt_process_is_terminating()) {
            uint64_t n = tt_monotonic_100ns();
            if (ms != 0xFFFFFFFF && n >= deadline) break;
            cond_wait_answering(ms == 0xFFFFFFFF ? 10 : (DWORD)std::min<uint64_t>((deadline - n) / 10000 + 1, 10));   /* (CBaseRenderer: WaitDispatchingMessages) */
        }
        st = state_;
    }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(state), static_cast<uint32_t>(st))) return E_POINTER;
    return st != State_Stopped ? hr : S_OK;
}
HRESULT BaseFilter::SetSyncSource(IReferenceClock_ *clock)
{
    FilterPin self_pin(this);
    DShowRef cbox;
    if (clock) {
        if (!tt_probe_com_iface(clock, 3, true)) return E_POINTER;
        if (!tt::com_addref_safe(clock)) return E_POINTER;
        cbox = slot_make(clock);
        if (!cbox) { tt::com_release_safe(clock); return E_OUTOFMEMORY; }
    }
    DShowBox *old = nullptr;
    {
        tt::UnwindLock l(lock_);
        clock_ = clock;
        old = slot_swap(&clock_, std::move(cbox)).detach();
        cond_broadcast();
    }
    if (old) old->unpin();
    return S_OK;
}
HRESULT BaseFilter::GetSyncSource(IReferenceClock_ **clock)
{
    if (__builtin_expect(!clock, 0)) return E_POINTER;
    if (!tt::com_clear(clock)) return E_POINTER;
    auto *c = static_cast<IReferenceClock_ *>(slot_addref(&clock_));
    return tt::com_publish_guest_owned(clock, c);
}
HRESULT BaseFilter::EnumPins(IEnumPins_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    return tt::com_publish_owned(out, new (std::nothrow) class EnumPins(this, 0));
}
HRESULT BaseFilter::FindPin(const WCHAR *id, IPin_ **pin)
{
    if (!id || !tt::com_clear(pin)) return E_POINTER;
    BasePin *found = nullptr;
    {
        tt::UnwindLock l(lock_);
        for (BasePin *p : pins_)
            if (weq(p->id_, id)) { found = p; break; }
    }
    if (!found) return VFW_E_NOT_FOUND;
    return tt::com_publish(pin, static_cast<IPin_ *>(found), found);
}
HRESULT BaseFilter::QueryFilterInfo(FILTER_INFO *info)
{
    if (!info) return E_POINTER;
    tt_guest_touch(info, sizeof(*info));
    WCHAR nm[128];
    tt::UnwindUndo u(nullptr, weak_pin_undo, true);
    IFilterGraph_ *g = nullptr;
    WeakStripe *st = nullptr;
    {
        tt::UnwindLock l(lock_);
        wcopy(nm, 128, name_);
        g = graph_;
        if (g) st = weak_pin_enter(&graph_, u);
    }
    if (g && !st) { FILTER_INFO z{}; (void)tt_probe_poke_copy(info, &z, sizeof(z)); return E_OUTOFMEMORY; }
    if (g) {
        { tt::AppCall app; g->AddRef(); }
        weak_pin_leave(st, u);
    }
    FILTER_INFO out{};
    wcopy(out.achName, 128, nm);
    out.pGraph = g;
    if (!tt_probe_poke_copy(info, &out, sizeof(out))) {
        if (g) tt::com_release_safe(g);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT BaseFilter::JoinFilterGraph(IFilterGraph_ *graph, const WCHAR *name)
{
    FilterPin self_pin(this);
    WCHAR nm[128];
    wcopy(nm, 128, name);   /* the program's string: before anything changes */
    IMediaEventSink_ *sink = nullptr;
    if (graph && tt_probe_com_slots(graph, { 0 })) {
        if (StackGuid sg(IID_IMediaEventSink); sg) {
            tt::AppCall app;
            if (graph->QueryInterface(sg, (void **)&sink) < 0) sink = nullptr;
        }
    }
    bool had_prev = false, had_prev_sink = false;
    {
        tt::UnwindLock l(lock_);
        had_prev = (graph_ != nullptr && graph_ != graph);
        graph_ = graph;
        pthread_mutex_lock(&sink_lock_);
        had_prev_sink = (sink_ != nullptr && sink_ != sink);
        sink_ = sink;
        pthread_mutex_unlock(&sink_lock_);
        wcopy(name_, 128, nm);
    }
    if (had_prev) weak_drain(&graph_);
    if (had_prev_sink) weak_drain(&sink_);
    if (sink) tt::com_release_safe(sink);   /* weak, like graph_ */
    return S_OK;
}
void BaseFilter::notify(LONG code, LONG_PTR p1, LONG_PTR p2)
{
    IMediaEventSink_ *s = weak_addref(&sink_lock_, &sink_, &sink_);
    if (!s) return;
    tt::CallRefs refs;
    refs.hold(s);
    tt::AppCall app;
    s->Notify(code, p1, p2);
}

WINAPI IMediaSeeking_ *PassThruSeeking::up()
{
    if (!pin_) return nullptr;
    IPin_ *peer = nullptr;
    pin_->ConnectedTo(&peer);
    if (!peer) return nullptr;
    tt::CallRefs refs;
    refs.hold(peer, [](void *p) { tt::com_release_safe((IPin_ *)p); });
    if (!tt_probe_com_iface(peer, 3, true)) return nullptr;
    IMediaSeeking_ *s = nullptr;
    HRESULT qhr = E_OUTOFMEMORY;
    if (StackGuid sg(IID_IMediaSeeking); sg) { tt::AppCall app; qhr = peer->QueryInterface(sg, (void **)&s); }
    if (qhr < 0 || !s) return nullptr;
    if (!tt_probe_com_iface(s, 20, false) || !tt_probe_com_iface(s, 3, true)) {
        tt::com_release_safe(s);
        return nullptr;
    }
    return s;
}
HRESULT WINAPI PassThruSeeking::GetCurrentPosition(LONGLONG *c)
{
    if (renderer_ && renderer_->track_current_position()) {
        if (!c || !tt_mem_writable(c, sizeof(*c))) return E_POINTER;
        bool have = false;
        LONGLONG pos = 0;
        {
            tt::UnwindLock l(renderer_->lock_);
            have = renderer_->have_cur_time_;
            if (have) pos = renderer_->cur_sample_start_;
        }
        if (have) return tt_poke_copy(c, &pos, sizeof(pos)) ? S_OK : E_POINTER;
    }
    IMediaSeeking_ *s = up();
    if (!s) return E_NOTIMPL;
    tt::CallRefs refs;
    refs.hold(s, [](void *p) { tt::com_release_safe((IMediaSeeking_ *)p); });
    if (!tt_probe_com_slots(s, { 12 })) return E_POINTER;
    HRESULT hr;
    { tt::AppCall app; hr = s->GetCurrentPosition(c); }
    return hr;
}

HRESULT PassThruPosition::get_Duration(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG d = 0;
    HRESULT hr = seeking_->GetDuration(&d);
    if (hr < 0) return hr;
    REFTIME v = (double)d / 1e7;
    return tt_probe_poke_copy(t, &v, sizeof(v)) ? S_OK : E_POINTER;
}
HRESULT PassThruPosition::put_CurrentPosition(REFTIME t)
{
    if (!std::isfinite(t) || fabs(t) > 922337203685.0) return E_INVALIDARG;
    LONGLONG p = (LONGLONG)(t * 1e7);
    return seeking_->SetPositions(&p, AM_SEEKING_AbsolutePositioning, nullptr, AM_SEEKING_NoPositioning);
}
HRESULT PassThruPosition::get_CurrentPosition(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG c = 0;
    HRESULT hr = seeking_->GetCurrentPosition(&c);
    if (hr < 0) return hr;
    REFTIME v = (double)c / 1e7;
    return tt_probe_poke_copy(t, &v, sizeof(v)) ? S_OK : E_POINTER;
}
HRESULT PassThruPosition::get_StopTime(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG s = 0;
    HRESULT hr = seeking_->GetStopPosition(&s);
    if (hr < 0) return hr;
    REFTIME v = (double)s / 1e7;
    return tt_probe_poke_copy(t, &v, sizeof(v)) ? S_OK : E_POINTER;
}
HRESULT PassThruPosition::put_StopTime(REFTIME t)
{
    if (!std::isfinite(t) || fabs(t) > 922337203685.0) return E_INVALIDARG;
    LONGLONG s = (LONGLONG)(t * 1e7);
    return seeking_->SetPositions(nullptr, AM_SEEKING_NoPositioning, &s, AM_SEEKING_AbsolutePositioning);
}
HRESULT PassThruPosition::get_PrerollTime(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG p = 0;
    HRESULT hr = seeking_->GetPreroll(&p);
    if (hr < 0) return hr;
    REFTIME v = (double)p / 1e7;
    return tt_probe_poke_copy(t, &v, sizeof(v)) ? S_OK : E_POINTER;
}
HRESULT PassThruPosition::put_PrerollTime(REFTIME) { return E_NOTIMPL; }
HRESULT PassThruPosition::put_Rate(double r) { return seeking_->SetRate(r); }
HRESULT PassThruPosition::get_Rate(double *r)
{
    if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
    return seeking_->GetRate(r);
}
HRESULT PassThruPosition::CanSeekForward(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    DWORD c = AM_SEEKING_CanSeekForwards;
    LONG res = seeking_->CheckCapabilities(&c) == S_OK ? -1 : 0;
    return tt_probe_poke_copy(v, &res, sizeof(res)) ? S_OK : E_POINTER;
}
HRESULT PassThruPosition::CanSeekBackward(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    DWORD c = AM_SEEKING_CanSeekBackwards;
    LONG res = seeking_->CheckCapabilities(&c) == S_OK ? -1 : 0;
    return tt_probe_poke_copy(v, &res, sizeof(res)) ? S_OK : E_POINTER;
}

HRESULT RendererQualityControl::QueryInterface(const GUID &iid, void **out) { return r_->QueryInterface(iid, out); }
ULONG RendererQualityControl::AddRef() { return r_->AddRef(); }
ULONG RendererQualityControl::Release() { return r_->Release(); }
HRESULT RendererQualityControl::Notify(IBaseFilter_ *pSelf, Quality_ q) { return r_->in_ ? r_->in_->qc_.Notify(pSelf, q) : E_OUTOFMEMORY; }
HRESULT RendererQualityControl::SetSink(IQualityControl_ *piqc) { return r_->in_ ? r_->in_->qc_.SetSink(piqc) : E_OUTOFMEMORY; }

/* ================================================================== renderer base */

RendererPin::RendererPin(Renderer *r, const WCHAR *name, const WCHAR *id) : InputPin(r, name, id), r_(r) {}
HRESULT RendererPin::check_type(const AM_MEDIA_TYPE *mt) { return r_->accept(mt); }
HRESULT RendererPin::get_type(int i, AM_MEDIA_TYPE *mt) { return r_->type_at(i, mt); }
HRESULT RendererPin::on_connect(IPin_ *) { return r_->connected(&mt_); }
void RendererPin::on_disconnect() { r_->disconnected(); }
HRESULT RendererPin::create_pin_allocator(IMemAllocator_ **out) { return r_->create_allocator(out); }
HRESULT RendererPin::notify_allocator(IMemAllocator_ *alloc, BOOL readonly) { return r_->notify_allocator(alloc, readonly); }
HRESULT RendererPin::query_extra(const GUID &iid, void **out)
{
    if (r_->pin_query_extra(iid, out) == S_OK) return S_OK;
    return InputPin::query_extra(iid, out);
}

Renderer::Renderer(const GUID &clsid, const WCHAR *pin_name, const WCHAR *pin_id)
    : BaseFilter(clsid), in_(new (std::nothrow) RendererPin(this, pin_name, pin_id)), seeking_(this, in_, this), position_(this, &seeking_)
{
    if (in_) pins_.push_back(in_);
}
HRESULT Renderer::create_allocator(IMemAllocator_ **out) { return create_mem_allocator(out); }
HRESULT Renderer::notify_allocator(IMemAllocator_ *alloc, BOOL readonly) { return in_ ? in_->InputPin::notify_allocator(alloc, readonly) : E_OUTOFMEMORY; }
Renderer::~Renderer() { stop_eos_thread(); }
void Renderer::destroy() { stop_eos_thread(); }
void Renderer::stop_eos_thread()
{
    HANDLE th = nullptr;
    {
        tt::UnwindLock l(lock_);
        eos_gen_++;
        cond_broadcast();
        th = eos_thread_;
        eos_thread_ = nullptr;
    }
    if (th) thread_join(th);
}
struct EosWaitCtx { Renderer *r; unsigned gen; REFERENCE_TIME target; };
void Renderer::eos_thread_proc(void *arg)
{
    auto *ctx = (EosWaitCtx *)arg;
    Renderer *r = ctx->r;
    unsigned gen = ctx->gen;
    REFERENCE_TIME target = ctx->target;
    delete ctx;
    bool send = false;
    for (;;) {
        DShowRef clk;
        REFERENCE_TIME start = 0;
        {
            tt::UnwindLock l(r->lock_);
            if (!(r->eos_gen_ == gen && r->state_ == State_Running && r->eos_ && !r->flushing_ && !r->complete_sent_) ||
                tt_process_only_exiter() || tt_process_is_terminating())
                break;
            if (!r->clock_) { send = true; break; }
            clk = slot_pin(&r->clock_);
            start = r->start_;
        }
        if (!clk || !clk.get()) { send = true; break; }
        DShowBox *raw = clk.detach();
        REFERENCE_TIME t = 0;
        HRESULT ghr = E_FAIL;
        {
            tt::CallRefs refs;
            refs.hold(raw, [](void *p) { static_cast<DShowBox *>(p)->unpin(); });
            auto *iclk = static_cast<IReferenceClock_ *>(raw->ptr);
            if (tt_probe_com_slots(iclk, { 3 })) {
                tt::AppCall app;
                ghr = iclk->GetTime(&t);
            }
        }
        if (ghr < 0) { send = true; break; }
        REFERENCE_TIME now = t - start;
        if (now >= target) { send = true; break; }
        REFERENCE_TIME ms = (target - now) / 10000 + 1;
        {
            tt::UnwindLock l(r->lock_);
            if (!(r->eos_gen_ == gen && r->state_ == State_Running && r->eos_ && !r->flushing_ && !r->complete_sent_) ||
                tt_process_only_exiter() || tt_process_is_terminating())
                break;
            r->cond_wait_ms((DWORD)(ms > 15 ? 15 : ms));
        }
    }
    if (send) {
        tt::UnwindLock l(r->lock_);
        if (r->eos_gen_ == gen && r->state_ == State_Running && r->eos_ && !r->flushing_ && !r->complete_sent_)
            r->complete_sent_ = true;
        else
            send = false;
    }
    if (send) r->notify(EC_COMPLETE, S_OK, (LONG_PTR)static_cast<IBaseFilter_ *>(r));
}
HRESULT Renderer::query_extra(const GUID &iid, void **out)
{
    if (iid == IID_IMediaSeeking) return tt::com_publish(out, &seeking_, this);
    if (iid == IID_IMediaPosition) return tt::com_publish(out, &position_, this);
    if (iid == IID_IQualityControl) return tt::com_publish(out, &qc_, this);
    if (iid == IID_IAMFilterMiscFlags) return tt::com_publish(out, &misc_, this);
    (void)tt::com_clear(out);
    return E_NOINTERFACE;
}
/* lock_ held once: waits until a frame or buffer being rendered outside the lock is done (bug: Stop and
 * flush overtook it, so StopPresenting or TerminateDevice ran during the application's PresentImage) */
void Renderer::wait_render()
{
    abort_render();
    cond_broadcast();
    while (rendering_ && !tt_process_only_exiter() && !tt_process_is_terminating()) cond_wait_answering();   /* (CBaseRenderer::WaitForReceiveToComplete) */
}
static void join_unlocking_recursive(tt::CallMutex *m, HANDLE th)
{
    BaseFilter::RecursiveUnwindUnlock u;
    u.unlock(m);
    thread_join(th);
    u.relock();
}
static bool renderer_stream_now(Renderer *r, REFERENCE_TIME *out)
{
    if (r->state_ != State_Running || !r->clock_) return false;
    DShowRef clk = slot_pin(&r->clock_);
    if (!clk || !clk.get()) return false;
    DShowBox *raw = clk.detach();
    REFERENCE_TIME start = r->start_;
    REFERENCE_TIME t = 0;
    HRESULT ghr = E_FAIL;
    {
        BaseFilter::RecursiveUnwindUnlock u;
        u.unlock(&r->lock_);
        {
            tt::CallRefs refs;
            refs.hold(raw, [](void *p) { static_cast<DShowBox *>(p)->unpin(); });
            auto *iclk = static_cast<IReferenceClock_ *>(raw->ptr);
            if (tt_probe_com_slots(iclk, { 3 })) {
                tt::AppCall app;
                ghr = iclk->GetTime(&t);
            }
        }
        u.relock();
    }
    if (ghr < 0) return false;
    *out = t - start;
    return true;
}
HRESULT Renderer::on_stop()
{
    /* no further sample while the waits below are without the lock (bug: the next one got in; the audio renderer of a
     * paused graph then waited for room in its buffer, and Stop for that render, for good) */
    tt::UnwindUndo *stop_u = g_ds_stop_undo;
    { tt::NoStop ns; stopping_++; if (stop_u) stop_u->held(this); }
    if (decommit_on_stop() && in_) {
        if (DShowBox *abox = slot_pin(&in_->alloc_).detach()) {
            BaseFilter::RecursiveUnwindUnlock u;
            u.unlock(&lock_);
            {
                tt::CallRefs refs;
                refs.hold(abox, unpin_dshow_box);
                auto *alloc = static_cast<IMemAllocator_ *>(abox->ptr);
                if (alloc && tt_probe_com_slots(alloc, { 6 })) { tt::AppCall app; alloc->Decommit(); }
            }
            u.relock();
        }
    }
    ready_ = false; eos_ = false; complete_sent_ = false;
    eos_gen_++;
    HANDLE th = eos_thread_; eos_thread_ = nullptr;
    cond_broadcast();
    wait_render();
    if (th) join_unlocking_recursive(&lock_, th);
    ready_ = false; last_end_ = 0; have_cur_time_ = false; cur_sample_start_ = 0;
    stopped();
    { tt::NoStop ns; stopping_--; if (stop_u) stop_u->end(); }   /* lock_ is held until state_ is State_Stopped */
    return S_OK;
}
HRESULT Renderer::on_pause()
{
    if (state_ == State_Stopped) {
        if (decommit_on_stop() && in_ && in_->peer_) {
            if (DShowBox *abox = slot_pin(&in_->alloc_).detach()) {
                BaseFilter::RecursiveUnwindUnlock u;
                u.unlock(&lock_);
                {
                    tt::CallRefs refs;
                    refs.hold(abox, unpin_dshow_box);
                    auto *alloc = static_cast<IMemAllocator_ *>(abox->ptr);
                    if (alloc && tt_probe_com_slots(alloc, { 5 })) { tt::AppCall app; alloc->Commit(); }
                }
                u.relock();
                if (state_ != State_Stopped) return S_OK;   /* another transition won while lock_ was dropped */
            }
        }
        ready_ = !in_ || !in_->connected(); eos_ = false; complete_sent_ = false; flushing_ = false;
        last_end_ = 0; have_cur_time_ = false; cur_sample_start_ = 0;
    } else {
        if (block_in_pause()) ready_ = !in_ || !in_->connected();
        if (!in_ || !in_->connected()) complete_sent_ = false;
        paused();
    }
    cond_broadcast();
    return ready_ || eos_ ? S_OK : S_FALSE;
}
HRESULT Renderer::on_run()
{
    started();
    cond_broadcast();
    return S_OK;
}
struct EosDeliverResult {
    HANDLE old_th = nullptr;
    bool send_complete = false;
};
static EosDeliverResult deliver_eos_locked(Renderer *r)
{
    EosDeliverResult res;
    if (r->state_ != State_Running || !r->eos_ || r->flushing_ || r->complete_sent_) return res;
    REFERENCE_TIME due = r->eos_due_time();
    REFERENCE_TIME now = 0;
    bool later = r->clock_ && due > 0 && renderer_stream_now(r, &now) && due > now;
    if (later && r->state_ == State_Running && r->eos_ && !r->flushing_ && !r->complete_sent_) {
        res.old_th = r->eos_thread_;
        r->eos_thread_ = nullptr;
        unsigned gen = ++r->eos_gen_;
        auto *ctx = new (std::nothrow) EosWaitCtx{ r, gen, due };
        HANDLE th = ctx ? thread_start(Renderer::eos_thread_proc, ctx) : nullptr;
        if (th) {
            r->eos_thread_ = th;
            return res;
        }
        delete ctx;
    }
    if (r->state_ == State_Running && r->eos_ && !r->flushing_ && !r->complete_sent_) {
        r->complete_sent_ = true;
        res.send_complete = true;
    }
    return res;
}
HRESULT WINAPI Renderer::Run(REFERENCE_TIME start)
{
    FilterPin self_pin(this);
    HRESULT hr = BaseFilter::Run(start);
    if (hr < 0) return hr;
    EosDeliverResult res;
    {
        tt::UnwindLock l(lock_);
        if ((in_ && in_->connected()) || state_ != State_Running || complete_sent_) {
            /* an end of stream received while paused: at its time like one while running (bug: at once, so a clip
             * the audio renderer took whole while the graph cued completed 1 ms after Run) */
            res = deliver_eos_locked(this);
        } else {
            complete_sent_ = true;
            res.send_complete = true;
        }
    }
    if (res.old_th) thread_join(res.old_th);
    if (res.send_complete) notify(EC_COMPLETE, S_OK, (LONG_PTR)static_cast<IBaseFilter_ *>(this));
    return hr;
}
HRESULT Renderer::intermediate()
{
    return (state_ == State_Paused || state_ == State_Running) && in_ && in_->connected() && !ready_ && !eos_ && !flushing_ ? VFW_S_STATE_INTERMEDIATE : S_OK;
}
REFERENCE_TIME Renderer::stream_now()
{
    REFERENCE_TIME now = -1;
    return renderer_stream_now(this, &now) ? now : -1;
}
bool Renderer::wait_until(REFERENCE_TIME t)
{
    for (;;) {
        if (state_ != State_Running || flushing_ || tt_process_only_exiter() || tt_process_is_terminating()) return false;
        if (!clock_) return true;   /* no clock: as fast as possible */
        REFERENCE_TIME now = 0;
        bool ok = renderer_stream_now(this, &now);
        if (state_ != State_Running || flushing_ || tt_process_only_exiter() || tt_process_is_terminating()) return false;
        if (!ok || now >= t) return true;
        REFERENCE_TIME ms = (t - now) / 10000 + 1;
        cond_wait_ms((DWORD)(ms > 10 ? 10 : ms));
    }
}
/* An exception or thread termination left a sample snapshot, show_preroll(), or render(): the render is over, or the
 * next Stop or flush waited for it for good */
void Renderer::render_unwound(void *self)
{
    if (!self) return;
    Renderer *r = (Renderer *)self;
    tt::PlainAnyLock l(r->lock_);
    if (r->rendering_ > 0) r->rendering_--;
    r->cond_broadcast_plain();
}
HRESULT Renderer::receive(InputPin *, IMediaSample_ *s)
{
    if (!s) return E_POINTER;
    FilterPin self_pin(this);
    tt::UnwindUndo render_u(nullptr, render_unwound, /*at_end=*/true);
    {
        tt::UnwindLock l(lock_);
        if (state_ == State_Stopped || stopping_) return stopped_receive_hr();
        if (flushing_) return flushing_receive_hr();
        if (eos_) return eos_receive_hr();
        tt::NoStop ns;
        rendering_++;
        render_u.held(this);
    }
    bool probed = tt_probe_com_slots(s, { 3, 5, 11 });
    SampleSnap snap{};
    if (probed) {
        tt::AppCall app;
        snap.timed = s->GetTime(&snap.st, &snap.en) >= 0;
        snap.have_ptr = (s->GetPointer(&snap.ptr) >= 0 && snap.ptr != nullptr);
        snap.actual = s->GetActualDataLength();
    }
    render_u.back();
    REFERENCE_TIME st = snap.st, en = snap.en;
    bool paused_noblock = false;
    bool do_preroll = false;
    {
        tt::UnwindLock l(lock_);
        {
            tt::NoStop ns;
            if (rendering_ > 0) rendering_--;
            render_u.held(nullptr);
        }
        cond_broadcast();
        if (!probed) return E_POINTER;
        if (state_ == State_Stopped || stopping_) return S_OK;
        if (flushing_) return flushing_receive_hr();
        if (eos_) return eos_receive_hr();
        if (!snap.timed) st = en = last_end_;
        if (snap.timed) { have_cur_time_ = true; cur_sample_start_ = st; }
        prepare(snap);
        paused_noblock = state_ == State_Paused && !block_in_pause();
        if (!ready_ && !paused_noblock) {
            ready_ = true;
            if (state_ == State_Paused) {
                /* shown without the filter lock: an allocator-presenter takes its own locks (bug: a lock-order
                 * deadlock with a game thread that holds its lock and calls Stop/GetState) */
                tt::NoStop ns;
                rendering_++;
                render_u.held(this);
                do_preroll = true;
            } else {
                cond_broadcast();
            }
        }
    }
    if (do_preroll) { show_preroll(s); render_u.back(); }
    {
        tt::UnwindLock l(lock_);
        if (do_preroll) {
            {
                tt::NoStop ns;
                if (rendering_ > 0) rendering_--;
                render_u.held(nullptr);
            }
            cond_broadcast();
        }
        if (state_ == State_Stopped || stopping_ || flushing_) return S_OK;
        if (!paused_noblock) {
            for (;;) {
                while (state_ == State_Paused && !flushing_ && !tt_process_only_exiter() && !tt_process_is_terminating()) {
                    /* paused from running while this sample waits for its time: the held sample completes the pause
                     * (CBaseRenderer: HaveCurrentSample; bug: GetState stayed VFW_S_STATE_INTERMEDIATE until Run, and
                     * GetState(INFINITE) hung, because upstream cannot deliver another sample past this one) */
                    if (!ready_) { ready_ = true; cond_broadcast(); }
                    cond_wait();
                }
                if (state_ == State_Stopped || stopping_ || flushing_ || tt_process_only_exiter() || tt_process_is_terminating()) return S_OK;
                if (wait_until(st - lead())) break;
            }
            REFERENCE_TIME now = 0;
            bool got_now = drop_late() && clock_ && en > st && renderer_stream_now(this, &now);
            if (state_ == State_Stopped || stopping_ || flushing_) return S_OK;
            if (got_now && now > en + 500000) { last_end_ = en; return S_OK; }   /* 50 ms past its end */
        }
        {
            tt::NoStop ns;
            rendering_++;
            render_u.held(this);
        }
    }
    render(snap);
    render_u.back();
    {
        tt::UnwindLock l(lock_);
        {
            tt::NoStop ns;
            if (rendering_ > 0) rendering_--;
            render_u.end();
        }
        if (!flushing_ && state_ != State_Stopped) {
            if (!ready_) ready_ = true;
            last_end_ = en > last_end_ ? en : last_end_;
        }
        cond_broadcast();
    }
    return S_OK;
}
HRESULT Renderer::end_of_stream(InputPin *)
{
    FilterPin self_pin(this);
    EosDeliverResult res;
    {
        tt::UnwindLock l(lock_);
        if (flushing_) return S_FALSE;
        if (state_ == State_Stopped || stopping_ || eos_) return S_OK;
        eos_ = true;
        ready_ = true;
        have_cur_time_ = false;
        cond_broadcast();
        res = deliver_eos_locked(this);   /* paused: Run delivers it */
    }
    if (res.old_th) thread_join(res.old_th);
    if (res.send_complete) notify(EC_COMPLETE, S_OK, (LONG_PTR)static_cast<IBaseFilter_ *>(this));
    return S_OK;
}
/* Running after the end of stream: EC_COMPLETE once the clock reaches eos_due_time() (from a thread when
 * that is later), the way Windows signals it when the last sample has played. */
void Renderer::deliver_eos()
{
    FilterPin self_pin(this);
    EosDeliverResult res;
    {
        tt::UnwindLock l(lock_);
        res = deliver_eos_locked(this);
    }
    if (res.old_th) thread_join(res.old_th);
    if (res.send_complete) notify(EC_COMPLETE, S_OK, (LONG_PTR)static_cast<IBaseFilter_ *>(this));
}
HRESULT Renderer::begin_flush(InputPin *)
{
    FilterPin self_pin(this);
    HANDLE th = nullptr;
    {
        tt::UnwindLock l(lock_);
        flushing_ = true;
        eos_ = false;
        if (block_in_pause() || state_ != State_Paused) ready_ = false;
        complete_sent_ = false;
        eos_gen_++;
        th = eos_thread_; eos_thread_ = nullptr;
        cond_broadcast();
        wait_render();
        flushed();
    }
    if (th) thread_join(th);
    return S_OK;
}
HRESULT Renderer::end_flush(InputPin *)
{
    tt::UnwindLock l(lock_);
    flushing_ = false;
    last_end_ = 0;
    have_cur_time_ = false;
    cur_sample_start_ = 0;
    cond_broadcast();
    return S_OK;
}
HRESULT Renderer::new_segment(InputPin *, REFERENCE_TIME, REFERENCE_TIME, double) { return S_OK; }

/* ================================================================== the system clock */

namespace {
class SystemClock final : public tt::AggCom<SystemClock, IReferenceClock_> {
    struct PersistTearOff final : IPersist_ {
        SystemClock *owner_;
        explicit PersistTearOff(SystemClock *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI TT_NOSP GetClassID(GUID *clsid) override
        {
            GUID g = CLSID_SystemClock;
            return (clsid && tt_probe_poke_copy(clsid, &g, sizeof(g))) ? S_OK : E_POINTER;
        }
    };
    PersistTearOff persist_{ this };
    struct Advise { DWORD_PTR id; REFERENCE_TIME due, period; HANDLE h; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond_ = PTHREAD_COND_INITIALIZER;
    std::vector<Advise> advises_;
    DWORD_PTR next_id_ = 1;
    REFERENCE_TIME last_ = 0;
    DWORD last_tgt_ = 0;
    uint64_t tgt_high_ = 0;
    bool tgt_init_ = false;
    HANDLE thread_ = nullptr;
    bool quit_ = false;
    REFERENCE_TIME clock_now_locked()
    {
        if (w32.timeGetTime) {
            DWORD cur = w32.timeGetTime();
            if (tgt_init_ && cur < last_tgt_) tgt_high_ += (1ULL << 32);
            last_tgt_ = cur;
            tgt_init_ = true;
            return (REFERENCE_TIME)(tgt_high_ + cur) * 10000;
        }
        return (now_100ns() / 10000) * 10000;
    }
    static inline REFERENCE_TIME sat_add_rt(REFERENCE_TIME a, REFERENCE_TIME b)
    {
        if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
        if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
        return a + b;
    }
    static void timer(void *p)
    {
        SystemClock *c = (SystemClock *)p;
        pthread_mutex_lock(&c->lock_);
        while (!c->quit_ && !tt_process_only_exiter()) {
            REFERENCE_TIME now = c->clock_now_locked(), next = sat_add_rt(now, 10000000);
            /* nothing to wait for: add() and the destructor signal (bug: it woke up every second for ever) */
            if (c->advises_.empty()) { tt_cond_wait_look(&c->cond_, &c->lock_); continue; }
            size_t w = 0;
            for (size_t i = 0; i < c->advises_.size(); i++) {
                Advise &a = c->advises_[i];
                if (a.due <= now) {
                    if (a.period) {
                        w32.ReleaseSemaphore(a.h, 1, nullptr);
                        a.due = sat_add_rt(a.due, a.period);
                        if (a.due <= now) a.due = sat_add_rt(now, a.period);
                    } else {
                        w32.SetEvent(a.h);
                        continue;
                    }
                }
                if (a.due < next) next = a.due;
                if (w != i) c->advises_[w] = a;
                w++;
            }
            c->advises_.erase(c->advises_.begin() + (ptrdiff_t)w, c->advises_.end());
            REFERENCE_TIME ms = (next - now) / 10000;
            cond_wait_ms(&c->cond_, &c->lock_, (DWORD)(ms < 1 ? 1 : ms > 1000 ? 1000 : ms));
        }
        pthread_mutex_unlock(&c->lock_);
    }
    HRESULT add(REFERENCE_TIME due, REFERENCE_TIME period, HANDLE h, DWORD_PTR *cookie)
    {
        DWORD_PTR id = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(advises_, advises_.size() + 1u)) return E_OUTOFMEMORY;
            if (!thread_) { thread_ = thread_start(timer, this); if (!thread_) return E_OUTOFMEMORY; }
            id = next_id_++;
            advises_.push_back({ id, due, period, h });
            pthread_cond_broadcast(&cond_);
        }
        if (!tt_poke_copy(cookie, &id, sizeof id)) { Unadvise(id); return E_POINTER; }
        return S_OK;
    }
public:
    SystemClock() { w32_load(); }
    ~SystemClock()
    {
        pthread_mutex_lock(&lock_);
        quit_ = true;
        pthread_cond_broadcast(&cond_);
        pthread_mutex_unlock(&lock_);
        thread_join(thread_);
        pthread_cond_destroy(&cond_);
        pthread_mutex_destroy(&lock_);
    }
    HRESULT inner_qi(const GUID &iid, void **out)
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IPersist)
            return tt::com_publish(out, static_cast<IPersist_ *>(&persist_), this);
        return qi(g, out, { &IID_IReferenceClock });
    }
    HRESULT WINAPI TT_NOSP GetTime(REFERENCE_TIME *t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
        REFERENCE_TIME n = 0;
        HRESULT hr = S_OK;
        {
            tt::ScopedLock l(lock_);
            n = clock_now_locked();
            hr = n > last_ ? S_OK : S_FALSE;
            if (n < last_) n = last_;
            last_ = n;
        }
        if (!tt_probe_poke_copy(t, &n, sizeof(n))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI AdviseTime(REFERENCE_TIME base, REFERENCE_TIME offset, HANDLE ev, DWORD_PTR *cookie) override
    {
        if (!cookie || !tt_mem_writable(cookie, sizeof *cookie)) return E_POINTER;
        if (!ev) return E_OUTOFMEMORY;   /* Win11 26100 quartz's answer to a NULL event */
        if (offset < 0) return E_INVALIDARG;
        REFERENCE_TIME due = sat_add_rt(base, offset);
        if (due <= 0) return E_INVALIDARG;
        return add(due, 0, ev, cookie);
    }
    HRESULT WINAPI AdvisePeriodic(REFERENCE_TIME start, REFERENCE_TIME period, HANDLE sem, DWORD_PTR *cookie) override
    {
        if (!cookie || !tt_mem_writable(cookie, sizeof *cookie)) return E_POINTER;
        if (!sem || start <= 0 || period <= 0) return E_INVALIDARG;
        return add(start, period, sem, cookie);
    }
    HRESULT WINAPI Unadvise(DWORD_PTR cookie) override
    {
        tt::SysvScopedLock l(lock_);
        for (size_t i = 0; i < advises_.size(); i++)
            if (advises_[i].id == cookie) { advises_[i] = advises_.back(); advises_.pop_back(); return S_OK; }
        return S_FALSE;
    }
};
} // namespace

static HRESULT create_system_clock_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    return tt::finish_agg(new (std::nothrow) SystemClock(), outer, g, out);
}
HRESULT create_system_clock(const GUID &iid, void **out)
{
    return create_system_clock_agg(nullptr, iid, out);
}

} // namespace ds

TT_COM_CLASS_AGG(SystemClock, CLSID_SystemClock, ds::create_system_clock_agg)
TT_COM_CLASS_AGG(MemoryAllocator, CLSID_MemoryAllocator, ds::create_allocator_com)
