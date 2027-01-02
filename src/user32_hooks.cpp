/* user32_hooks.cpp: SetWindowsHookEx and friends (the hook chains, WH_CALLWNDPROC, WH_MOUSE, CBT helpers, the low-level
 * input hooks). Where the events come from: user32_msg.cpp (WH_GETMESSAGE, WH_KEYBOARD, WH_MOUSE), user32_misc.cpp
 * (hit_test_input: WH_MOUSE), user32_events.cpp and user32_rawinput.cpp (WH_KEYBOARD_LL, WH_MOUSE_LL), user32_window.cpp
 * and user32_geom.cpp (WH_CBT), dialog.cpp, menu.cpp and scrollbar.cpp (WH_MSGFILTER).
 *
 * A thread hook runs on its target thread, a global hook (thread 0) on every thread of this process, a low-level one on the
 * thread that installed it. Windows loads a global hook's DLL into every process of the desktop; Titania does not: a global
 * hook sees this process only, a low-level hook the input this process receives (Wayland tells a client of no other), and a
 * hook for another process's thread is refused (ERROR_ACCESS_DENIED) instead of never being called.
 * WH_DEBUG fires before hook dispatch; WH_SHELL, WH_FOREGROUNDIDLE and WH_HARDWARE hooks can be installed and are never called.
 * Caps Lock and Num Lock belong to the compositor: one whose key a low-level hook drops still toggles.
 *
 * Cost without a hook: callers test one bit of hook_mask (hooked(), user32_internal.h). No hook runs with a lock held. */
#include "stack_room.h"
#include "user32_internal.h"
#include "util/plain_lock.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/futex_two.h"
#include "util/guest_copy.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/fiber_tls.h"
#include "util/win_id.h"
#include "util/try_alloc.h"
#include "proclist.h"
#include <deque>
#include <new>
#include <optional>

#define TT_NOSP __attribute__((no_stack_protector))

typedef LRESULT (WINAPI *HOOKPROC_)(int, WPARAM, LPARAM);
struct KBDLLHOOKSTRUCT_ { DWORD vkCode, scanCode, flags, time; ULONG_PTR dwExtraInfo; };
struct MSLLHOOKSTRUCT_ { POINT pt; DWORD mouseData, flags, time; ULONG_PTR dwExtraInfo; };
struct MOUSEHOOKSTRUCTEX_ { POINT pt; HWND hwnd; UINT wHitTestCode; ULONG_PTR dwExtraInfo; DWORD mouseData; };
struct CWPSTRUCT_ { LPARAM lParam; WPARAM wParam; UINT message; HWND hwnd; };
struct CWPRETSTRUCT_ { LRESULT lResult; LPARAM lParam; WPARAM wParam; UINT message; HWND hwnd; };
enum { WH_DEBUG_ = 9, WH_SHELL_ = 10, WH_FOREGROUNDIDLE_ = 11 };
struct DEBUGHOOKINFO_ { DWORD idThread, idThreadInstaller; LPARAM lParam; WPARAM wParam; int code; };
struct CBT_CREATEWND_ { xl_cs *lpcs; HWND hwndInsertAfter; };
struct CBTACTIVATESTRUCT_ { BOOL fMouse; HWND hWndActive; };
static_assert(sizeof(DEBUGHOOKINFO_) == (TT_64 ? 32 : 20));
static_assert(sizeof(KBDLLHOOKSTRUCT_) == (TT_64 ? 24 : 20) && sizeof(MSLLHOOKSTRUCT_) == (TT_64 ? 32 : 24));
static_assert(sizeof(MOUSEHOOKSTRUCTEX_) == (TT_64 ? 40 : 24) && offsetof(MOUSEHOOKSTRUCTEX_, mouseData) == (TT_64 ? 32 : 20));
static_assert(sizeof(CWPSTRUCT_) == (TT_64 ? 32 : 16) && sizeof(CWPRETSTRUCT_) == (TT_64 ? 40 : 20));

/* ------------------------------------------------------------------ the chains
 * One list, newest first, the thread hooks before the global ones (Windows calls them in that order). users: calls running;
 * an unhooked entry stays linked until they are back, so that CallNextHookEx finds its place. */
enum : uint32_t { HOOK_DEAD = 1u << 31 };
struct tt_hook {
    int id; HOOKPROC_ fn; bool unicode;
    uint32_t state;              /* low 31 bits: active users; HOOK_DEAD: unhooked */
    HANDLE handle;
    tt_thread *owner, *target;   /* who installed it; the thread it is for (NULL: global). Pinned */
    HMODULE mod;                 /* a global hook's DLL, referenced (set_hook) */
    uint32_t ll_pending;         /* low-level events queued to `owner` that it has not come to */
    bool ll_late;                /* ... one of them missed its time */
    tt_hook *next;
};
static tt_hook *hook_list;
static uint32_t hook_serial;
static pthread_rwlock_t hook_rw = PTHREAD_RWLOCK_INITIALIZER;   /* leaf rwlock: hook_list, hook_gen, global_hook_mask */
static pthread_mutex_t ll_lock = PTHREAD_MUTEX_INITIALIZER;     /* leaf lock: ll_queue, ll_cond, HOOK_LL_BUSY */
uint32_t tt_user32::hook_mask;
static uint32_t global_hook_mask;
static uint64_t hook_gen = 1;
static __thread uint64_t tls_hook_gen;
static __thread uint32_t tls_hook_mask;

static bool is_ll(int id) { return id == WH_KEYBOARD_LL_ || id == WH_MOUSE_LL_; }
extern "C" {
void tt_shm_ensure_init(void);
void tt_shm_watch_set(int kind, bool on);
bool tt_shm_watch_has_other(int kind);
WINAPI void tt_user32_ui_ext_hook_removed(HANDLE hh);   /* user32_ui_ext.cpp: SetWindowsHook's records */
}
static __attribute__((noinline)) void mask_update_locked(void)
{
    uint32_t m = 0, gm = 0;
    for (tt_hook *h = hook_list; h; h = h->next) {
        if (!(__atomic_load_n(&h->state, __ATOMIC_RELAXED) & HOOK_DEAD)) {
            uint32_t bit = HOOK_BIT(h->id);
            m |= bit;
            if (!h->target) gm |= bit;
        }
    }
    __atomic_store_n(&global_hook_mask, gm, __ATOMIC_RELEASE);
    uint32_t old_m = __atomic_load_n(&hook_mask, __ATOMIC_RELAXED);
    while (!__atomic_compare_exchange_n(&hook_mask, &old_m, (old_m & HOOK_LL_BUSY) | m, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    __atomic_add_fetch(&hook_gen, 1u, __ATOMIC_RELEASE);
    tt_shm_watch_set(2, (m & HOOK_BIT(WH_KEYBOARD_LL_)) != 0);
    tt_shm_watch_set(3, (m & HOOK_BIT(WH_MOUSE_LL_)) != 0);
}
static inline uint32_t thread_mask_for_self(const tt_thread *me)
{
    uint64_t g = __atomic_load_n(&hook_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(tls_hook_gen == g, 1)) return tls_hook_mask;
    tt::SysvScopedRdLock rlk(hook_rw);
    g = __atomic_load_n(&hook_gen, __ATOMIC_ACQUIRE);
    uint32_t tm = 0;
    for (tt_hook *h = hook_list; h; h = h->next) {
        if (!(__atomic_load_n(&h->state, __ATOMIC_RELAXED) & HOOK_DEAD) && (!h->target || h->target == me))
            tm |= HOOK_BIT(h->id);
    }
    tls_hook_mask = tm;
    tls_hook_gen = g;
    return tm;
}
/* the first hook of the type from `from` on that is called on this thread, held (users) */
static tt_hook *hook_hold_locked(tt_hook *from, int id, const tt_thread *me)
{
    for (tt_hook *h = from; h; h = h->next)
        if (!(__atomic_load_n(&h->state, __ATOMIC_ACQUIRE) & HOOK_DEAD) && h->id == id && (!h->target || h->target == me)) {
            __atomic_add_fetch(&h->state, 1u, __ATOMIC_ACQ_REL);
            return h;
        }
    return NULL;
}
/* Frees the unhooked entries that nobody runs, after unhooking those of ended threads that hooks_thread_exit did not see
 * (TerminateThread; a hook installed while its thread ended). A global hook's DLL may go with it and run its DllMain: no
 * lock is held, and host threads and ending threads leave their entries to the next call. */
struct ll_sent;
static ll_sent *retired_ll_sent;
static void ll_sent_drain_retired(void);
static __attribute__((noinline)) void drain_gone_hooks(void *p)
{
    if (!p || tt_unwind_ending) return;
    tt_hook *h = static_cast<tt_hook *>(p);
    while (h) {
        tt_hook *next = h->next;
        tt::UnwindUndo next_u(next, drain_gone_hooks);
        HMODULE mod = h->mod;
        free(h);
        if (mod) TT_BUILTIN_FN("kernel32", FreeLibrary, BOOL, HMODULE)(mod);
        next_u.end();
        h = next;
    }
}
static __attribute__((noinline)) void hooks_reap(void)
{
    if (tt_unwind_ending || !tt_thread_has_teb_ms()) return;
    ll_sent_drain_retired();
    tt_shm_ensure_init();
    tt_hook *gone = NULL;
    {
        tt::SysvScopedWrLock wl(hook_rw);
        bool changed = false;
        for (tt_hook **p = &hook_list; *p;) {
            tt_hook *h = *p;
            uint32_t st = __atomic_load_n(&h->state, __ATOMIC_SEQ_CST);
            if (!(st & HOOK_DEAD) &&
                __atomic_load_n(&(h->target ? h->target : h->owner)->finished, __ATOMIC_ACQUIRE)) {
                st = __atomic_or_fetch(&h->state, HOOK_DEAD, __ATOMIC_SEQ_CST);
                changed = true;
            }
            if (st == HOOK_DEAD) {
                __atomic_store_n(p, h->next, __ATOMIC_RELEASE);
                h->next = gone; gone = h;
                changed = true;
            } else {
                p = &h->next;
            }
        }
        if (changed) mask_update_locked();
    }
    drain_gone_hooks(gone);
}
static void hook_put_disarm(tt_hook *h, tt::UnwindUndo *u)
{
    bool reap;
    {
        tt::NoStop ns;
        if (u) u->end();
        reap = (__atomic_sub_fetch(&h->state, 1u, __ATOMIC_SEQ_CST) == HOOK_DEAD);
    }
    if (reap) hooks_reap();
}

/* The hooks running on this thread, the innermost last. A hook may leave by an exception or a longjmp, past hook_invoke:
 * its record stays and is dropped when a later call finds it at or below its own stack address, where no caller can be,
 * or finds its mark overwritten: the hook around it went on and called from deeper in the stack. (Not told by the handle
 * given to CallNextHookEx: Windows ignores it, and programs pass another hook's.)
 * Only addresses of the current stack are compared: another fiber's hook may still be running. */
enum { HOOK_DEPTH = 25 };   /* Windows' limit of nested hook calls */
struct hook_frame {
    uintptr_t sp;
    const volatile uintptr_t *mark;
    uintptr_t serial;
    tt_hook *hook;
    bool unicode; /* the kind its parameters are in */
    const void *cwp_src;
    size_t cwp_sz;
    bool cwp_copydata;
};
struct HookFrameTls {
    hook_frame frames[HOOK_DEPTH];
    int nframes = 0;
};
static tt::FiberObj<HookFrameTls> hook_frames_tls;
static std::atomic<uintptr_t> frame_serial{0};
/* at_end=true UnwindUndo callback: h_undo is the sole owner of h->state on unwind/thread-exit,
 * so frames[] never stores a raw UnwindUndo* or drops h->state itself. */
static void hook_put_plain(void *p)
{
    if (p) __atomic_sub_fetch(&((tt_hook *)p)->state, 1u, __ATOMIC_SEQ_CST);
}
static void hook_frame_pop(void *p)
{
    uintptr_t ser = (uintptr_t)p;
    HookFrameTls *ht = hook_frames_tls.peek();
    if (!ser || !ht) return;
    for (int i = ht->nframes - 1; i >= 0; i--) {
        if (ht->frames[i].serial == ser) {
            ht->nframes--;
            memmove(&ht->frames[i], &ht->frames[i + 1], (size_t)(ht->nframes - i) * sizeof ht->frames[0]);
            break;
        }
    }
}
/* (or in the room below it, where an overflow leaves hooks: bug, SKV-2) */
static WINAPI __attribute__((noinline, cold)) uintptr_t stack_room_low_cold(uintptr_t lo, uintptr_t sp)
{
    return tt_stack_room_low(lo, sp);
}
static inline bool on_stack(uintptr_t sp)
{
    const uintptr_t lo = tt_stack_low(tt_teb());
    return sp < TEB_FIELD(uintptr_t, TEB_StackBase) && (__builtin_expect(sp >= lo, 1) || sp >= stack_room_low_cold(lo, sp));
}
static WINAPI __attribute__((noinline, cold)) void frame_erase_cold(HookFrameTls *ht, int i)
{
    ht->nframes--;
    memmove(&ht->frames[i], &ht->frames[i + 1], (size_t)(ht->nframes - i) * sizeof ht->frames[0]);
}
static WINAPI TT_NOSP void frames_unwound(HookFrameTls *ht, uintptr_t sp)
{
    if (!ht || !ht->nframes || !on_stack(sp)) return;
    for (int i = ht->nframes - 1; i >= 0; i--) {
        if (on_stack(ht->frames[i].sp) &&
            __builtin_expect(ht->frames[i].sp <= sp || (uintptr_t)ht->frames[i].mark <= sp ||
                             !on_stack((uintptr_t)ht->frames[i].mark) || *ht->frames[i].mark != ht->frames[i].serial, 0))
            frame_erase_cold(ht, i);
    }
}
static inline const hook_frame *current_frame(HookFrameTls *ht, uintptr_t sp)
{
    if (!ht || !ht->nframes) return NULL;
    const bool sp_on = on_stack(sp);
    for (int i = ht->nframes - 1; i >= 0; i--) if (!sp_on || on_stack(ht->frames[i].sp)) return &ht->frames[i];
    return NULL;
}
/* HCBT_CREATEWND for a hook of the other kind (SetWindowsHookExA / W): the create structure's strings in its kind. What a
 * hook may change (the place, the size, the z-order) comes back. */
static LRESULT call_create_hook(tt_hook *h, int code, WPARAM wp, LPARAM lp)
{
    CBT_CREATEWND_ *c = (CBT_CREATEWND_ *)lp;
    return translate(tt_window_get((HWND)wp), WM_NCCREATE, 0, (LPARAM)c->lpcs, h->unicode, MAP_CALL, [&](UINT, WPARAM, LPARAM cs) {
        tt::GuestScratch<CBT_CREATEWND_> t;
        if (!t) return (LRESULT)0;
        tt::UnwindUndo t_u(t.heap ? (void *)t.get() : nullptr, tt_heap_free);
        *t.get() = { (xl_cs *)cs, c->hwndInsertAfter };
        LRESULT r = h->fn(code, wp, (LPARAM)t.get());
        c->hwndInsertAfter = t->hwndInsertAfter;
        if (t->lpcs && t->lpcs != c->lpcs) { c->lpcs->x = t->lpcs->x; c->lpcs->y = t->lpcs->y; c->lpcs->cx = t->lpcs->cx; c->lpcs->cy = t->lpcs->cy; }
        return r;
    });
}
/* calls a held hook and lets it go. Beyond HOOK_DEPTH nested calls it is skipped, as on Windows */
static __attribute__((noinline)) LRESULT hook_invoke(tt_hook *h, int code, WPARAM wp, LPARAM lp, bool unicode,
                           const void *cwp_src = nullptr, size_t cwp_sz = 0, bool cwp_copydata = false,
                           tt::UnwindUndo *h_undo = nullptr)
{
    if (__builtin_expect(hooked(WH_DEBUG_), 0) && h->id != WH_DEBUG_) {
        tt_thread *me = tt_ensure_thread();
        tt::GuestScratch<DEBUGHOOKINFO_> dhi;
        if (dhi) {
            tt::UnwindUndo dhi_u(dhi.heap ? (void *)dhi.get() : nullptr, tt_heap_free);
            *dhi.get() = { tt_win_id(me->tid), h->owner ? tt_win_id(h->owner->tid) : 0, lp, wp, code };
            LRESULT dbg_r = call_hooks(WH_DEBUG_, 0 /* HC_ACTION */, (WPARAM)h->id, (LPARAM)dhi.get(), true);
            if (dbg_r != 0) { hook_put_disarm(h, h_undo); return 0; }
        }
    }
    tt_undo_left_below();
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    HookFrameTls *ht = hook_frames_tls.peek();
    if (ht) frames_unwound(ht, sp);
    if (!ht) ht = hook_frames_tls.get();
    if (!ht || ht->nframes == HOOK_DEPTH) { hook_put_disarm(h, h_undo); return 0; }
    bool create = h->id == WH_CBT_ && code == HCBT_CREATEWND_ && lp;
    uintptr_t seq = frame_serial.fetch_add(1u, std::memory_order_relaxed) + 1u;
    uintptr_t my_serial = (uintptr_t)0x9E3779B97F4A7C15ull * seq;
    if (!my_serial) my_serial = 1u;
    volatile uintptr_t mark = my_serial;   /* no value a stack is likely to hold */
    /* at_end=false: must not touch tt_cur_fiber_tls from DeleteFiber/TerminateThread; ~HookFrameTls reclaims on fiber/thread teardown */
    tt::UnwindUndo frame_undo((void *)nullptr, hook_frame_pop);
    ht->frames[ht->nframes++] = { sp, &mark, my_serial, h, create ? h->unicode : unicode, cwp_src, cwp_sz, cwp_copydata };
    frame_undo.held((void *)my_serial);
    LRESULT r;
    { tt::KernelCallback kernel; r = create && h->unicode != unicode ? call_create_hook(h, code, wp, lp) : h->fn(code, wp, lp); }
    frame_undo.back();
    frame_undo.end();
    hook_frame_pop((void *)my_serial);
    hook_put_disarm(h, h_undo);
    return r;
}
static LRESULT call_hooks_cwp(int id, int code, WPARAM wp, LPARAM lp, bool unicode,
                              const void *cwp_src, size_t cwp_sz, bool cwp_copydata)
{
    if (!hooked(id)) return 0;
    tt_thread *me = tt_ensure_thread();
    if (!(thread_mask_for_self(me) & HOOK_BIT(id))) return 0;
    tt::UnwindUndo on_reap(nullptr, [](void *) { hooks_reap(); });   /* outer of h_undo: runs after h_undo drops h->state on SEH/longjmp */
    tt::UnwindUndo h_undo((void *)nullptr, hook_put_plain, /*at_end=*/true);
    tt_hook *h;
    {
        tt::SysvScopedRdLock rlk(hook_rw);
        h = hook_hold_locked(hook_list, id, me);
        if (h) h_undo.held(h);
    }
    return h ? hook_invoke(h, code, wp, lp, unicode, cwp_src, cwp_sz, cwp_copydata, &h_undo) : 0;
}
__attribute__((noinline)) LRESULT tt_user32::call_hooks(int id, int code, WPARAM wp, LPARAM lp, bool unicode)
{
    if (!hooked(id)) return 0;
    tt_thread *me = tt_ensure_thread();
    if (!(thread_mask_for_self(me) & HOOK_BIT(id))) return 0;
    tt::UnwindUndo on_reap(nullptr, [](void *) { hooks_reap(); });   /* outer of h_undo: runs after h_undo drops h->state on SEH/longjmp */
    tt::UnwindUndo h_undo((void *)nullptr, hook_put_plain, /*at_end=*/true);
    tt_hook *h;
    {
        tt::SysvScopedRdLock rlk(hook_rw);
        h = hook_hold_locked(hook_list, id, me);
        if (h) h_undo.held(h);
    }
    return h ? hook_invoke(h, code, wp, lp, unicode, nullptr, 0, false, &h_undo) : 0;
}

/* ------------------------------------------------------------------ low-level hooks
 * WH_KEYBOARD_LL and WH_MOUSE_LL see an event before anything else of user32 does (the key state, the cursor, hot keys,
 * window messages); non-zero drops it. Raw input and DirectInput have it either way, as on Windows. The hook runs on the
 * thread that installed it, inside its GetMessage / PeekMessage, while the deliverer waits: LL_TIMEOUT_MS at most, then the
 * event goes on without it.
 * The event thread of the Wayland connection must not wait for a program (frame callbacks, configures and buffer releases
 * come there): while such a hook is installed it hands input to a thread of its own (ll_defer), which keeps the order. */
enum { LL_TIMEOUT_MS = 300 /* Windows' LowLevelHooksTimeout default */ };
struct ll_sent { tt_sent s; union { KBDLLHOOKSTRUCT_ kb; MSLLHOOKSTRUCT_ ms; } d; ll_sent *next_retired; };   /* s first: freed as a tt_sent */
static void ll_sent_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_ll_sent_drain_hook, ll_sent_drain_retired)
static void ll_sent_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_ll_sent, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_ll_sent_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<ll_sent *>(p);
        if (!rem) return;
        ll_sent *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        ll_sent *h = __atomic_load_n(&retired_ll_sent, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_ll_sent, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_ll_sent_drain_hook);
    }, /*at_end=*/true);
    ll_sent *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_ll_sent, (ll_sent *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        ll_sent *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        free(cur);
    }
    repush.end();
}

/* on the installing thread (process_sent). The hook is looked up again: it may be gone since */
static LRESULT ll_run(tt_sent *s)
{
    tt::UnwindUndo on_reap(nullptr, [](void *) { hooks_reap(); });   /* outer of h_undo: runs after h_undo drops h->state on SEH/longjmp */
    tt::UnwindUndo h_undo((void *)nullptr, hook_put_plain, /*at_end=*/true);
    tt_hook *h = NULL;
    {
        tt::SysvScopedRdLock rlk(hook_rw);
        h = hook_list;
        while (h && (h->handle != (HANDLE)s->cb_data || (__atomic_load_n(&h->state, __ATOMIC_ACQUIRE) & HOOK_DEAD))) h = h->next;
        if (h) { __atomic_add_fetch(&h->state, 1u, __ATOMIC_ACQ_REL); __atomic_sub_fetch(&h->ll_pending, 1, __ATOMIC_RELEASE); h_undo.held(h); }   /* (before the call: it may not return) */
    }
    return h ? hook_invoke(h, (int)s->msg, s->w, (LPARAM)&((ll_sent *)s)->d, true, nullptr, 0, false, &h_undo) : 0;
}
/* A thread of the program (SendInput) sleeps until the hook's answer, handling the messages sent to it meanwhile as in SendMessage, or
 * until the time limit (bug: it looked every 5 ms) */
static int ll_wait_answering(tt_thread *me, tt_sent *s, uint64_t end)
{
    tt::UnwindUndo on_unwind((void *)nullptr, [](void *n) { if (n) __atomic_sub_fetch((uint32_t *)n, 1, __ATOMIC_RELEASE); }, /*at_end=*/true);
    { tt::NoStop ns; __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST); on_unwind.held(&me->msg_waiting); }
    int d;
    for (;;) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if ((d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE))) break;
        uint64_t now = awake_ms();
        if (now >= end) break;
        struct tt_msgq *q = __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE);
        if (q && q != &dead_queue && __atomic_load_n(&q->sent, __ATOMIC_ACQUIRE)) { process_sent(q); continue; }
        __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
        if (!tt_futex_wait_two((uint32_t *)&s->done, 0, &me->wake_seq, seq, tt_monotonic_100ns() + (end - now) * 10000)) {
            struct timespec ts = { 0, (long)std::min<uint64_t>(end - now, 5) * 1000000L };
            tt_futex_wait((uint32_t *)&s->done, 0, &ts);
        }
        __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
    }
    on_unwind.back();
    { tt::NoStop ns; on_unwind.end(); __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE); }
    return d;
}
static void ll_sent_at_end(void *p)
{
    ll_sent *ls = (ll_sent *)p;
    if (!ls) return;
    if (!sent_abandon(&ls->s)) {
        ll_sent *hd = __atomic_load_n(&retired_ll_sent, __ATOMIC_RELAXED);
        do { ls->next_retired = hd; }
        while (!__atomic_compare_exchange_n(&retired_ll_sent, &hd, ls, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_ll_sent_drain_hook);
    }
}
static LRESULT ll_invoke_body(tt_hook *h, tt_thread *me, int code, WPARAM wp, const void *data, tt::UnwindUndo *on_hook)   /* h held; lets it go */
{
    if (h->owner == me) return hook_invoke(h, code, wp, (LPARAM)data, true, nullptr, 0, false, on_hook);
    /* a thread that let an event time out and still has not come to it: the next ones do not wait for it, or each key and
     * motion would take LL_TIMEOUT_MS while it loads a level (Windows drops such a hook for good after a few) */
    if (__atomic_load_n(&h->ll_pending, __ATOMIC_ACQUIRE)) { if (__atomic_load_n(&h->ll_late, __ATOMIC_RELAXED)) { hook_put_disarm(h, on_hook); return 0; } }
    else __atomic_store_n(&h->ll_late, false, __ATOMIC_RELAXED);
    auto run_ll = [&](tt::UnwindUndo *on_sent) -> LRESULT {
        ll_sent *s = (ll_sent *)calloc(1, sizeof *s);
        if (!s) { hook_put_disarm(h, on_hook); return 0; }
        s->s.kind = SENT_WAIT; s->s.run = ll_run; s->s.msg = (UINT)code; s->s.w = wp; s->s.cb_data = (ULONG_PTR)h->handle;
        memcpy(&s->d, data, h->id == WH_KEYBOARD_LL_ ? sizeof s->d.kb : sizeof s->d.ms);
        bool queued = false;
        {
            tt::NoStop ns;
            __atomic_add_fetch(&h->ll_pending, 1, __ATOMIC_RELAXED);
            if (queue_sent(h->owner, &s->s)) {
                if (on_sent) on_sent->held(s);
                queued = true;
            } else {
                __atomic_sub_fetch(&h->ll_pending, 1, __ATOMIC_RELAXED);
            }
        }
        if (!queued) { free(s); hook_put_disarm(h, on_hook); return 0; }
        int d;
        uint64_t end = awake_ms() + LL_TIMEOUT_MS;
        if (me) {
            d = ll_wait_answering(me, &s->s, end);
        } else while (!(d = __atomic_load_n(&s->s.done, __ATOMIC_ACQUIRE))) {
            uint64_t now = awake_ms();
            if (now >= end) break;
            struct timespec ts = { 0, (long)(end - now) * 1000000L };
            tt_futex_wait((uint32_t *)&s->s.done, 0, &ts);
        }
        bool abandoned = false;
        LRESULT r = 0;
        bool reap = false;
        ll_sent *to_free = nullptr;
        {
            tt::NoStop ns;
            if (on_sent) on_sent->end();
            if (!d && sent_abandon(&s->s)) {   /* the hook's thread runs it late and frees it */
                abandoned = true;
                __atomic_store_n(&h->ll_late, true, __ATOMIC_RELAXED);
            } else {
                r = __atomic_load_n(&s->s.done, __ATOMIC_ACQUIRE) == 1 ? s->s.result : 0;   /* (4: its thread ended) */
                to_free = s;
            }
            if (on_hook) on_hook->end();
            reap = (__atomic_sub_fetch(&h->state, 1u, __ATOMIC_SEQ_CST) == HOOK_DEAD);
        }
        free(to_free);
        if (abandoned) TT_TRACE("low-level hook %p: no answer within %d ms\n", h->handle, LL_TIMEOUT_MS);
        if (reap) hooks_reap();
        return abandoned ? 0 : r;
    };
    if (me) {
        tt::UnwindUndo on_sent((void *)nullptr, ll_sent_at_end, /*at_end=*/true);
        return run_ll(&on_sent);
    }
    return run_ll(nullptr);
}
/* what runs while SendInput waits for a hook, the hook included, is not itself injected */
static LRESULT ll_invoke(tt_hook *h, int code, WPARAM wp, const void *data, tt::UnwindUndo *on_hook)   /* h held; lets it go */
{
    tt_thread *me = tt_thread_has_teb() ? tt_current() : NULL;
    if (!me) {
        bool prev_in = in_send_input;
        ULONG_PTR prev_extra = injected_extra;
        in_send_input = false;
        injected_extra = 0;
        LRESULT r = ll_invoke_body(h, NULL, code, wp, data, on_hook);
        in_send_input = prev_in;
        injected_extra = prev_extra;
        return r;
    }
    bool prev_in = false;
    ULONG_PTR prev_extra = 0;
    struct restore {
        bool &in; ULONG_PTR &extra;
        ~restore() { in_send_input = in; injected_extra = extra; }
    } r{ prev_in, prev_extra };
    tt::UnwindUndo on_in([&] { return (void *)(uintptr_t)(prev_in = in_send_input); },
                         [](void *p) { in_send_input = p != nullptr; });
    tt::UnwindUndo on_ex([&] { return (void *)(prev_extra = injected_extra); },
                         [](void *p) { injected_extra = (ULONG_PTR)p; });
    in_send_input = false;
    injected_extra = 0;
    return ll_invoke_body(h, me, code, wp, data, on_hook);
}
static bool ll_call(int id, UINT msg, const void *data)
{
    if (tt_thread_has_teb()) {
        tt::UnwindUndo on_reap(nullptr, [](void *) { hooks_reap(); });   /* outer of h_undo: runs after h_undo drops h->state on SEH/longjmp */
        tt::UnwindUndo h_undo((void *)nullptr, hook_put_plain, /*at_end=*/true);
        tt_hook *h;
        {
            tt::SysvScopedRdLock rlk(hook_rw);
            h = hook_hold_locked(hook_list, id, NULL);
            if (h) h_undo.held(h);
        }
        return h && ll_invoke(h, 0 /* HC_ACTION */, msg, data, &h_undo) != 0;
    }
    tt_hook *h;
    {
        tt::SysvScopedRdLock rlk(hook_rw);
        h = hook_hold_locked(hook_list, id, NULL);
    }
    return h && ll_invoke(h, 0 /* HC_ACTION */, msg, data, nullptr) != 0;
}
__attribute__((noinline)) TT_NOSP bool tt_user32::ll_key_eaten(uint8_t vk, DWORD scan, bool ext, bool down, bool sys, bool alt)
{
    KBDLLHOOKSTRUCT_ k = { vk, scan, (ext ? 0x1u : 0) | (in_send_input ? 0x10u /* LLKHF_INJECTED */ : 0) | (alt ? 0x20u : 0) | (down ? 0 : 0x80u),
                           msg_time(), in_send_input ? (ULONG_PTR)injected_extra : 0 };
    return ll_call(WH_KEYBOARD_LL_, down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP), &k);
}
__attribute__((noinline)) TT_NOSP bool tt_user32::ll_mouse_eaten(UINT msg, POINT pt, WORD data)
{
    MSLLHOOKSTRUCT_ m = { pt, (DWORD)data << 16, in_send_input ? 1u /* LLMHF_INJECTED */ : 0, msg_time(), in_send_input ? (ULONG_PTR)injected_extra : 0 };
    return ll_call(WH_MOUSE_LL_, msg, &m);
}
extern "C" TT_NOSP bool tt_user_remote_ll_key(UINT msg, DWORD vk, DWORD scan, DWORD flags, DWORD time_ms, uint64_t extra)
{
    if (!hooked(WH_KEYBOARD_LL_)) return false;
    KBDLLHOOKSTRUCT_ k = { vk, scan, flags, time_ms ? time_ms : msg_time(), (ULONG_PTR)extra };
    return ll_call(WH_KEYBOARD_LL_, msg, &k);
}
extern "C" TT_NOSP bool tt_user_remote_ll_mouse(UINT msg, LONG x, LONG y, DWORD mouse_data, DWORD flags, DWORD time_ms, uint64_t extra)
{
    if (!hooked(WH_MOUSE_LL_)) return false;
    MSLLHOOKSTRUCT_ m = { { x, y }, mouse_data, flags, time_ms ? time_ms : msg_time(), (ULONG_PTR)extra };
    return ll_call(WH_MOUSE_LL_, msg, &m);
}

static std::deque<ll_event> *ll_queue;   /* (ll_lock) never freed: its thread outlives the static destructors */
static pthread_cond_t ll_cond = PTHREAD_COND_INITIALIZER;
static __thread bool ll_self;
static void *ll_thread(void *)
{
    ll_self = true;
    pthread_mutex_lock(&ll_lock);
    for (;;) {
        while (ll_queue->empty()) {
            __atomic_and_fetch(&hook_mask, ~HOOK_LL_BUSY, __ATOMIC_RELEASE);
            pthread_cond_wait(&ll_cond, &ll_lock);
        }
        ll_event e = ll_queue->front();
        ll_queue->pop_front();
        pthread_mutex_unlock(&ll_lock);
        e.run(e);
        pthread_mutex_lock(&ll_lock);
    }
    return nullptr;
}
/* true: the event is delivered by the low-level hooks' thread (e.run there), behind those before it. mask: what of
 * hook_mask asks for it (the event's own hook, HOOK_LL_BUSY while others wait). False on that thread, and on the program's
 * threads for an event with a hook of its own (SendInput: they wait for it themselves); one that only keeps the order
 * (HOOK_LL_BUSY alone: a focus-out from ShowWindow) queues from any thread. merge: motion nobody looked at yet is one
 * event, a key's repeats are dropped behind its waiting press, or a slow hook would work them off long after the release.
 * shortcut: text the input method commits (tt_post_thread_call_input) does not queue here and may overtake a key waiting
 * for its hook; give it an ll_event too if a program with both shows up. */
__attribute__((noinline)) bool tt_user32::ll_defer(const ll_event &e, uint32_t mask, ll_merge merge)
{
    if (ll_self || (mask != HOOK_LL_BUSY && (tt_thread_has_teb() || in_send_input))) return false;
    bool remote = ((mask & HOOK_BIT(WH_KEYBOARD_LL_)) && tt_shm_watch_has_other(2)) ||
                  ((mask & HOOK_BIT(WH_MOUSE_LL_)) && tt_shm_watch_has_other(3));
    std::deque<ll_event> *new_q = nullptr;
    if (!__atomic_load_n(&ll_queue, __ATOMIC_ACQUIRE) &&
        tt::try_alloc_probe(sizeof(std::deque<ll_event>) + (sizeof(ll_event) > 512u ? sizeof(ll_event) : 512u) + 512u)) {
        new_q = new (std::nothrow) std::deque<ll_event>;
    }
    bool pushed = false;
    {
        tt::SysvScopedLock l(ll_lock);
        if ((__atomic_load_n(&hook_mask, __ATOMIC_ACQUIRE) & mask) || remote) {
            if (!ll_queue) {
                if (!new_q) return false;
                pthread_t t;
                __atomic_store_n(&ll_queue, new_q, __ATOMIC_RELEASE);
                if (pthread_create(&t, nullptr, ll_thread, nullptr)) {
                    __atomic_store_n(&ll_queue, (std::deque<ll_event> *)nullptr, __ATOMIC_RELEASE);
                    l.unlock();
                    delete new_q;
                    return false;
                }
                pthread_detach(t);
                new_q = nullptr;
            }
            ll_event *last = ll_queue->empty() ? nullptr : &ll_queue->back();
            if (merge != LL_KEEP && last && last->run == e.run && last->w == e.w && last->epoch == e.epoch && last->a == e.a) {
                if (merge != LL_REPEAT) {
                    last->x = merge == LL_ADD ? last->x + e.x : e.x;
                    last->y = merge == LL_ADD ? last->y + e.y : e.y;
                }
                pushed = true;
            } else if (tt::try_deque_push_ok(*ll_queue)) {
                ll_queue->push_back(e);
                __atomic_or_fetch(&hook_mask, HOOK_LL_BUSY, __ATOMIC_RELEASE);
                pthread_cond_signal(&ll_cond);
                pushed = true;
            }
        }
    }
    delete new_q;
    return pushed;
}

/* ------------------------------------------------------------------ installing */

/* the thread of this process with that id, pinned (hooks keep the pointer); NULL: none */
static tt_thread *thread_by_id(DWORD tid, bool pin = true)
{
    tt_thread *t;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        t = tt_threads;
        while (t && ((DWORD)t->tid != tid || t->finished)) t = t->next;
        if (t && pin) tt_thread_ref(t);
    }
    if (t && pin) { tt_thread_pin(t); tt_thread_unref(t); }
    return t;
}
static HANDLE hook_fail(DWORD err) { tt_set_last_error(err); return NULL; }
static WINAPI __attribute__((noinline)) HANDLE set_hook(int id, void *fn, HINSTANCE mod, DWORD tid, bool unicode)
{
    /* Windows' order: the module, the hook type, journal hooks, the procedure, the thread, then the type's scope */
    auto gmhe = TT_BUILTIN_FN("kernel32", GetModuleHandleExW, BOOL, DWORD, LPCWSTR, HMODULE *);
    HMODULE ref = NULL;
    if (mod && !gmhe(4 /* FROM_ADDRESS */ | 2 /* UNCHANGED_REFCOUNT */, (LPCWSTR)mod, &ref)) return hook_fail(ERROR_MOD_NOT_FOUND);
    if (id < WH_MSGFILTER_ || id > WH_MOUSE_LL_) return hook_fail(1426 /* ERROR_INVALID_HOOK_FILTER */);
    if (id == 0 /* WH_JOURNALRECORD */ || id == 1 /* WH_JOURNALPLAYBACK */) return hook_fail(ERROR_ACCESS_DENIED);   /* only for UI Access programs */
    if (!fn) return hook_fail(1427 /* ERROR_INVALID_FILTER_PROC */);
    bool global_only = is_ll(id) || id == WH_SYSMSGFILTER_;
    tid = tt_linux_id(tid);
    tt_thread *target = NULL;
    if (tid && !(target = thread_by_id(tid, !global_only))) return hook_fail(tt_thread_foreign(tid) ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER);
    if (tid && global_only) return hook_fail(1429 /* ERROR_GLOBAL_ONLY_HOOK */);
    if (!tid && !mod && !is_ll(id)) return hook_fail(1428 /* ERROR_HOOK_NEEDS_HMOD */);
    /* Windows loads a global hook's DLL into the processes that call it, so it stays while the hook does. For a thread of
     * this process the module is documented to be NULL and the procedure the program's own: no reference, a DLL may unhook in
     * its DLL_PROCESS_DETACH. A low-level hook's DLL is not loaded anywhere either. */
    bool global = !tid && !is_ll(id);
    if (global && !gmhe(4 /* FROM_ADDRESS */, (LPCWSTR)mod, &ref)) return hook_fail(ERROR_MOD_NOT_FOUND);
    if (id == WH_SHELL_ || id == WH_FOREGROUNDIDLE_) TT_FIXME("SetWindowsHookEx(%d): WH_SHELL and WH_FOREGROUNDIDLE hooks are never called\n", id);
    hooks_reap();
    tt_thread *me = tt_ensure_thread();
    tt_hook *h = (tt_hook *)calloc(1, sizeof *h);
    if (!h) {
        if (global) TT_BUILTIN_FN("kernel32", FreeLibrary, BOOL, HMODULE)(ref);
        return hook_fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    if (global) h->mod = ref;
    tt_thread_pin(me);
    h->id = id; h->fn = (HOOKPROC_)fn; h->unicode = unicode; h->owner = me; h->target = target;
    tt_shm_ensure_init();
    HANDLE handle;
    {
        tt::SysvScopedWrLock wl(hook_rw);
        handle = h->handle = (HANDLE)(uintptr_t)(0x10000000u | (++hook_serial & 0x0FFFFFFF));   /* not reused soon: a stale handle finds nothing */
        tt_hook **p = &hook_list;
        if (!target) while (*p && (*p)->target) p = &(*p)->next;
        __atomic_store_n(&h->next, *p, __ATOMIC_RELAXED);
        __atomic_store_n(p, h, __ATOMIC_RELEASE);
        mask_update_locked();
    }
    TT_TRACE("SetWindowsHookEx(%d, %p, tid %u) -> %p\n", id, fn, tid, handle);
    if (mod) tt_set_last_error(0);   /* as Windows: only with a module */
    return handle;
}
static WINAPI TT_NOSP HANDLE tt_SetWindowsHookExW(int id, void *fn, HINSTANCE m, DWORD tid) { return set_hook(id, fn, m, tid, true); }
static WINAPI TT_NOSP HANDLE tt_SetWindowsHookExA(int id, void *fn, HINSTANCE m, DWORD tid) { return set_hook(id, fn, m, tid, false); }
static WINAPI TT_NOSP HANDLE tt_SetWindowsHookExAW(int id, void *fn, HINSTANCE m, DWORD tid, DWORD flags) { return set_hook(id, fn, m, tid, !(flags & 2 /* HF_ANSI */)); }
static WINAPI BOOL tt_UnhookWindowsHookEx(HANDLE hh)
{
    hooks_reap();   /* (a hook whose thread ended is gone already) */
    bool found = false;
    {
        tt::SysvScopedWrLock wl(hook_rw);
        tt_hook *h = hook_list;
        while (h && (h->handle != hh || (__atomic_load_n(&h->state, __ATOMIC_RELAXED) & HOOK_DEAD))) h = h->next;
        if (h) {
            __atomic_or_fetch(&h->state, HOOK_DEAD, __ATOMIC_SEQ_CST);
            mask_update_locked();
            found = true;
        }
    }
    if (!found) { tt_set_last_error(1404 /* ERROR_INVALID_HOOK_HANDLE */); return FALSE; }
    hooks_reap();
    tt_user32_ui_ext_hook_removed(hh);
    return TRUE;
}
/* this thread ends: the hooks on it go, and the global ones it installed. One it installed on another thread stays (an
 * overlay hooks the game's thread from a short-lived one). They are only marked: no DllMain may run here any more. */
void tt_user32::hooks_thread_exit(tt_thread *t)
{
    if (t == tt_current()) {
        if (HookFrameTls *ht = hook_frames_tls.peek()) ht->nframes = 0;
    }
    if (!(__atomic_load_n(&hook_mask, __ATOMIC_ACQUIRE) & ~HOOK_LL_BUSY)) return;
    tt_shm_ensure_init();
    tt::SysvScopedWrLock wl(hook_rw);
    bool changed = false;
    for (tt_hook *h = hook_list; h; h = h->next) {
        if ((h->target ? h->target : h->owner) == t && !(__atomic_load_n(&h->state, __ATOMIC_RELAXED) & HOOK_DEAD)) {
            __atomic_or_fetch(&h->state, HOOK_DEAD, __ATOMIC_SEQ_CST);
            changed = true;
        }
    }
    if (changed) mask_update_locked();
}
/* the next hook behind the one running on this thread, whatever the handle says (NULL too), as on Windows */
constexpr size_t CWP_BUF_SZ = 2560;
static __attribute__((noinline)) LRESULT call_next_cwp(tt_hook *n, int code, WPARAM wp, LPARAM lp,
                                                       bool unicode, const void *src, size_t sz, bool is_copydata,
                                                       tt::UnwindUndo *h_undo)
{
    alignas(16) uint8_t next_buf[CWP_BUF_SZ];
    auto prep_next_buf = [&]() {
        memcpy(next_buf, src, sz);
        if (is_copydata && sz >= sizeof(COPYDATASTRUCT_)) {
            COPYDATASTRUCT_ *cds = (COPYDATASTRUCT_ *)next_buf;
            if (cds->lpData) cds->lpData = next_buf + sizeof(COPYDATASTRUCT_);
        }
    };
    if (n->id == WH_CALLWNDPROC_) {
        CWPSTRUCT_ c;
        if (!tt_peek_copy(&c, (const void *)lp, sizeof c))
            return hook_invoke(n, code, wp, lp, unicode, nullptr, 0, false, h_undo);
        prep_next_buf();
        c.lParam = (LPARAM)next_buf;
        return hook_invoke(n, code, wp, (LPARAM)&c, unicode, src, sz, is_copydata, h_undo);
    }
    CWPRETSTRUCT_ c;
    if (!tt_peek_copy(&c, (const void *)lp, sizeof c))
        return hook_invoke(n, code, wp, lp, unicode, nullptr, 0, false, h_undo);
    prep_next_buf();
    c.lParam = (LPARAM)next_buf;
    return hook_invoke(n, code, wp, (LPARAM)&c, unicode, src, sz, is_copydata, h_undo);
}
static WINAPI __attribute__((noinline)) LRESULT call_next_hook_chain(const hook_frame *f, int code, WPARAM wp, LPARAM lp)
{
    tt_hook *cur = f->hook;
    tt_thread *me = tt_ensure_thread();
    tt::UnwindUndo on_reap(nullptr, [](void *) { hooks_reap(); });   /* outer of h_undo: runs after h_undo drops h->state on SEH/longjmp */
    tt::UnwindUndo h_undo((void *)nullptr, hook_put_plain, /*at_end=*/true);
    tt_hook *n;
    {
        tt::SysvScopedRdLock rlk(hook_rw);
        n = hook_hold_locked(cur->next, cur->id, me);
        if (n) h_undo.held(n);
    }
    if (!n) return 0;
    if (!is_ll(n->id)) {
        if (f->cwp_src && f->cwp_sz && f->cwp_sz <= CWP_BUF_SZ && lp &&
            (n->id == WH_CALLWNDPROC_ || n->id == WH_CALLWNDPROCRET_))
            return call_next_cwp(n, code, wp, lp, f->unicode, f->cwp_src, f->cwp_sz, f->cwp_copydata, &h_undo);
        return hook_invoke(n, code, wp, lp, f->unicode, nullptr, 0, false, &h_undo);
    }
    if (n->owner != me) {
        union { KBDLLHOOKSTRUCT_ kb; MSLLHOOKSTRUCT_ ms; } tmp;
        size_t lsz = n->id == WH_KEYBOARD_LL_ ? sizeof tmp.kb : sizeof tmp.ms;
        if (!tt_peek_copy(&tmp, (const void *)lp, lsz)) { hook_put_disarm(n, &h_undo); return 0; }
        return ll_invoke(n, code, wp, &tmp, &h_undo);
    }
    return ll_invoke(n, code, wp, (const void *)lp, &h_undo);
}
[[gnu::noinline]] static WINAPI TT_NOSP LRESULT tt_CallNextHookEx(HANDLE hh, int code, WPARAM wp, LPARAM lp)
{
    (void)hh;
    tt_undo_left();
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    HookFrameTls *ht = hook_frames_tls.peek();
    frames_unwound(ht, sp);
    const hook_frame *f = current_frame(ht, sp);
    if (__builtin_expect(!f, 0)) { tt_set_last_error(1404 /* ERROR_INVALID_HOOK_HANDLE */); return 0; }
    if (__builtin_expect(!__atomic_load_n(&f->hook->next, __ATOMIC_ACQUIRE), 1)) return 0;
    return call_next_hook_chain(f, code, wp, lp);
}

/* ------------------------------------------------------------------ the callers' helpers */

/* a message sent to a window procedure (never one DispatchMessage calls it with, as on Windows): WH_CALLWNDPROC sees it
 * before, WH_CALLWNDPROCRET after, on the receiving thread; neither changes it. wParam: whether another thread sent it
 * (Win11 26100: 1 for a send from another thread, 0 from this one; the documentation says the reverse). No
 * WH_CALLWNDPROCRET after the procedure called ReplyMessage for another thread's send (Win11: its result is gone).
 * from: 0 Titania's own message, 1 from an A function, 2 from a W function (the hooks get the parameters as sent). */
static __attribute__((noinline)) bool cwp_marshal_call(tt_window *w, UINT m, WPARAM wp, LPARAM lp,
                                                       uint8_t from, int slot, bool same_thread, LRESULT *out_res)
{
    if (m == 0x002Bu /* WM_DRAWITEM */) { *out_res = 0; return true; }
    if (!lp && m != 0x00B0u && m != 0x00E3u && m != 0x0140u) return false;
    bool ansi = (from == 1);
    size_t sz = 0;
    bool copy_in = false, copy_out = false, is_copydata = false;
    bool is_gettext = false, is_emline = false, is_lbtext = false, is_getsel = false, is_selitems = false, is_cbi = false;
    size_t text_cap = 0, text_csz = ansi ? 1u : 2u;

    struct CWP_MIS { UINT CtlType, CtlID, itemID, itemWidth, itemHeight; ULONG_PTR itemData; };
    struct CWP_DIS { UINT CtlType, CtlID, itemID; HWND hwndItem; ULONG_PTR itemData; };
    struct CWP_CIS { UINT CtlType, CtlID; HWND hwndItem; UINT itemID1; ULONG_PTR itemData1; UINT itemID2; ULONG_PTR itemData2; DWORD dwLocaleId; };
    struct CWP_MNM { HMENU a, b; HWND c; };
    struct CWP_MDI { const void *a, *b; HANDLE c; int x, y, cx, cy; DWORD st; LPARAM lp; };
    struct CWP_CBI { DWORD cbSize; RECT r1, r2; DWORD sb; HWND h1, h2, h3; };

    switch (m) {
    case 0x0083u: /* WM_NCCALCSIZE */ sz = wp ? (3u * sizeof(RECT) + sizeof(void *)) : sizeof(RECT); copy_in = copy_out = true; break;
    case 0x0216u: case 0x0214u: case 0x00B3u: case 0x00B4u: case 0x0198u: sz = sizeof(RECT); copy_in = copy_out = true; break;
    case 0x00B2u: case 0x0152u: sz = sizeof(RECT); copy_out = true; break;
    case 0x0024u: sz = 40u; copy_in = copy_out = true; break;
    case 0x002Cu: sz = sizeof(CWP_MIS); copy_in = copy_out = true; break;
    case 0x002Du: sz = sizeof(CWP_DIS); copy_in = true; break;
    case 0x0039u: sz = sizeof(CWP_CIS); copy_in = true; break;
    case 0x0046u: sz = sizeof(WINDOWPOS); copy_in = copy_out = true; break;
    case 0x0047u: sz = sizeof(WINDOWPOS); copy_in = true; break;
    case 0x007Cu: sz = 8u; copy_in = copy_out = true; break;
    case 0x007Du: sz = 8u; copy_in = true; break;
    case 0x0087u: sz = sizeof(MSG); copy_in = true; break;
    case 0x00E9u: case 0x00EAu: sz = 28u; copy_in = copy_out = true; break;
    case 0x00EBu: sz = 60u; copy_in = copy_out = true; break;
    case 0x0229u: sz = sizeof(BOOL); copy_out = true; break;
    case 0x0213u: sz = sizeof(CWP_MNM); copy_in = copy_out = true; break;
    case 0x0220u: sz = sizeof(CWP_MDI); copy_in = true; break;
    case 0x0164u: sz = sizeof(CWP_CBI); copy_in = copy_out = is_cbi = true; break;
    case 0x004Au: is_copydata = true; break;
    case 0x00B0u: case 0x00E3u: case 0x0140u: is_getsel = true; break;
    case 0x00CBu: case 0x0192u:
        if (!wp || wp > 512u) return false;
        sz = (size_t)wp * sizeof(UINT32); copy_in = true; break;
    case 0x0191u:
        if (!wp || wp > 512u) return false;
        sz = (size_t)wp * sizeof(UINT32); copy_out = is_selitems = true; break;
    case 0x000Du: case 0x030Cu:
        if (!wp || (size_t)wp > CWP_BUF_SZ / text_csz) return false;
        text_cap = (size_t)wp; sz = text_cap * text_csz; copy_out = is_gettext = true; break;
    case 0x00C4u: {
        WORD cap = 0;
        if (!tt_peek_copy(&cap, (const void *)lp, sizeof cap)) { *out_res = 0; return true; }
        if (!cap) { *out_res = 0; return true; }
        if ((size_t)cap > CWP_BUF_SZ / text_csz) return false;
        text_cap = cap; sz = text_cap * text_csz; if (sz < sizeof(WORD)) sz = sizeof(WORD);
        copy_out = is_emline = true; break;
    }
    case 0x0148u: case 0x0189u: is_lbtext = true; break;
    default: return false;
    }

    HWND h = w->hwnd;
    bool was_gone = w->destroyed;
    constexpr size_t CWP_SMALL = 256;
    alignas(16) uint8_t small_buf[CWP_SMALL];
    alignas(16) uint8_t small_clean[CWP_SMALL];
    struct HeapBuf {
        void *p = nullptr;
        ~HeapBuf() { if (p) tt_heap_free(p); }
    } hb, hc;
    uint8_t *buf = small_buf;
    uint8_t *clean = small_clean;
    auto ensure_bufs = [&](size_t need, bool force_heap_buf) -> bool {
        if (force_heap_buf || need > CWP_SMALL) {
            hb.p = tt_heap_alloc(need, true);
            if (!hb.p) return false;
            buf = (uint8_t *)hb.p;
        }
        if (need > CWP_SMALL) {
            hc.p = tt_heap_alloc(need, true);
            if (!hc.p) return false;
            clean = (uint8_t *)hc.p;
        }
        return true;
    };
    WPARAM eff_wp = wp;
    LPARAM eff_lp = lp;
    DWORD wp_tmp = 0, lp_tmp = 0;
    size_t lb_max_chars = 0;
    bool lb_ownerdraw_bin = false;

    if (is_getsel) {
        if (wp) (void)tt_peek_copy(&wp_tmp, (const void *)wp, sizeof(DWORD));
        if (lp) (void)tt_peek_copy(&lp_tmp, (const void *)lp, sizeof(DWORD));
        eff_wp = (WPARAM)&wp_tmp;
        sz = sizeof(DWORD);
        memcpy(buf, &lp_tmp, sz);
        memcpy(clean, &lp_tmp, sz);
        eff_lp = lp ? (LPARAM)buf : 0;
    } else if (is_copydata) {
        COPYDATASTRUCT_ cds{};
        if (!tt_peek_copy(&cds, (const void *)lp, sizeof cds)) { *out_res = 0; return true; }
        size_t extra = (cds.lpData && cds.cbData) ? (size_t)cds.cbData : 1u;
        if (extra > CWP_BUF_SZ - sizeof(COPYDATASTRUCT_)) return false;
        if (cds.lpData && cds.cbData && !tt_mem_readable(cds.lpData, cds.cbData)) { *out_res = 0; return true; }
        sz = sizeof(COPYDATASTRUCT_) + extra;
        if (!ensure_bufs(sz, false)) return false;
        memset(buf, 0, sz);
        if (cds.lpData) {
            if (cds.cbData && !tt_peek_copy(buf + sizeof(COPYDATASTRUCT_), cds.lpData, cds.cbData)) { *out_res = 0; return true; }
            cds.lpData = buf + sizeof(COPYDATASTRUCT_);
        }
        memcpy(buf, &cds, sizeof cds);
        memcpy(clean, buf, sz);
        eff_lp = (LPARAM)buf;
    } else if (is_lbtext) {
        DWORD st = w->style;
        lb_ownerdraw_bin = (st & 0x30u) && !(st & (m == 0x0148u ? 0x200u : 0x40u));
        if (lb_ownerdraw_bin) {
            sz = sizeof(ULONG_PTR);
            memset(buf, 0, sz); memset(clean, 0, sz);
            eff_lp = (LPARAM)buf;
        } else {
            UINT len_msg = (m == 0x0148u) ? 0x0149u : 0x018Au;
            LRESULT len = call_wndproc_from_nohook(w, len_msg, wp, 0, !ansi, slot);
            if (w->destroyed && !was_gone) { *out_res = 0; return true; }
            if (len < 0) len = 0;
            if ((size_t)len >= SIZE_MAX) return false;
            lb_max_chars = (size_t)len + 1u;
            if (!tt::checked_mul(lb_max_chars, text_csz, &sz)) return false;
            if (sz < 2048u) sz = 2048u;
            /* LB_GETTEXT / CB_GETLBTEXT: separate program-heap block so an overrunning wndproc cannot hit this frame or clean. */
            if (!ensure_bufs(sz, true)) return false;
            eff_lp = (LPARAM)buf;
        }
    } else {
        if (copy_in && !tt_mem_readable((const void *)lp, sz)) { *out_res = 0; return true; }
        if (copy_out && !tt_mem_writable((void *)lp, sz)) { *out_res = 0; return true; }
        if (!ensure_bufs(sz, false)) return false;
        memset(buf, 0, sz);
        if (copy_in && !tt_peek_copy(buf, (const void *)lp, sz)) { *out_res = 0; return true; }
        if (is_emline) { WORD cap = (WORD)text_cap; memcpy(buf, &cap, sizeof cap); }
        if (is_cbi && sizeof(void *) == 4) { DWORD cbs = (DWORD)sz; memcpy(buf, &cbs, sizeof cbs); }
        memcpy(clean, buf, sz);
        eff_lp = (LPARAM)buf;
    }
    tt::UnwindUndo u_buf(hb.p, [](void *p) { if (p) tt_heap_free(p); });
    tt::UnwindUndo u_clean(hc.p, [](void *p) { if (p) tt_heap_free(p); });

    auto restore_buf = [&]() {
        memcpy(buf, clean, sz);
        if (is_copydata && sz >= sizeof(COPYDATASTRUCT_)) {
            COPYDATASTRUCT_ *cds = (COPYDATASTRUCT_ *)buf;
            if (cds->lpData) cds->lpData = buf + sizeof(COPYDATASTRUCT_);
        }
    };

    if (hooked(WH_CALLWNDPROC_)) {
        CWPSTRUCT_ c = { eff_lp, eff_wp, m, h };
        call_hooks_cwp(WH_CALLWNDPROC_, 0 /* HC_ACTION */, !same_thread, (LPARAM)&c, !ansi,
                       eff_lp == (LPARAM)buf ? clean : nullptr, eff_lp == (LPARAM)buf ? sz : 0, is_copydata);
        if (w->destroyed && !was_gone) { *out_res = 0; return true; }
        if (eff_lp == (LPARAM)buf) restore_buf();
    }

    LRESULT r = call_wndproc_from_nohook(w, m, eff_wp, eff_lp, !ansi, slot);

    if (is_getsel) {
        if (wp) tt_poke_copy((void *)wp, &wp_tmp, sizeof(DWORD));
        if (lp) tt_poke_copy((void *)lp, buf, sizeof(DWORD));
        memcpy(clean, buf, sz);
    } else if (is_lbtext) {
        if (lb_ownerdraw_bin) {
            if (r >= 0) tt_poke_copy((void *)lp, buf, sizeof(ULONG_PTR));
            memcpy(clean, buf, sz);
        } else {
            if (r >= 0) {
                size_t n = 0;
                if (ansi) { while (n < lb_max_chars && buf[n]) n++; }
                else { const WCHAR *wb = (const WCHAR *)buf; while (n < lb_max_chars && wb[n]) n++; }
                size_t copy_chars = n < lb_max_chars ? n + 1u : lb_max_chars;
                tt_poke_copy((void *)lp, buf, copy_chars * text_csz);
                if (r > (LRESULT)copy_chars) r = (LRESULT)copy_chars;
            }
            /* Win11 WH_CALLWNDPROCRET for CB_GETLBTEXT/LB_GETTEXT sees a zeroed 2048-byte buffer (win32u.c:2191). */
            restore_buf();
        }
    } else if (is_gettext) {
        if (m == 0x000Du && r <= 0) {
            WCHAR z = 0;
            tt_poke_copy((void *)lp, &z, text_csz);
        } else {
            size_t n = 0;
            if (ansi) { while (n < text_cap && buf[n]) n++; }
            else { const WCHAR *wb = (const WCHAR *)buf; while (n < text_cap && wb[n]) n++; }
            size_t copy_chars = n < text_cap ? n + 1u : text_cap;
            tt_poke_copy((void *)lp, buf, copy_chars * text_csz);
        }
        memcpy(clean, buf, sz);
    } else if (is_emline) {
        size_t n = 0;
        if (ansi) { while (n < text_cap && buf[n]) n++; }
        else { const WCHAR *wb = (const WCHAR *)buf; while (n < text_cap && wb[n]) n++; }
        size_t copy_chars = n < text_cap ? n + 1u : text_cap;
        tt_poke_copy((void *)lp, buf, copy_chars * text_csz);
        memcpy(clean, buf, sz);
    } else if (is_selitems) {
        if (r > 0) {
            size_t cnt = (size_t)r < (size_t)wp ? (size_t)r : (size_t)wp;
            tt_poke_copy((void *)lp, buf, cnt * sizeof(UINT32));
        }
        memcpy(clean, buf, sz);
    } else if (copy_out) {
        if (is_cbi && sizeof(void *) == 4) { DWORD cbs = (DWORD)sz; memcpy(buf, &cbs, sizeof cbs); }
        tt_poke_copy((void *)lp, buf, sz);
        memcpy(clean, buf, sz);
    } else {
        /* In-only messages (WM_GETDLGCODE, WM_MDICREATE, etc.): WH_CALLWNDPROCRET sees clean input even if wndproc poisoned buf. */
        restore_buf();
    }

    if (hooked(WH_CALLWNDPROCRET_) && (same_thread || !(tt_user_in_send_message_ex(NULL) & 0x8u /* ISMEX_REPLIED */))) {
        CWPRETSTRUCT_ c = { r, eff_lp, eff_wp, m, h };
        call_hooks_cwp(WH_CALLWNDPROCRET_, 0, !same_thread, (LPARAM)&c, !ansi,
                       eff_lp == (LPARAM)buf ? clean : nullptr, eff_lp == (LPARAM)buf ? sz : 0, is_copydata);
    }
    *out_res = r;
    return true;
}

static bool thread_sent_hooked(tt_thread *me)
{
    constexpr uint32_t sent_bits = HOOK_BIT(WH_CALLWNDPROC_) | HOOK_BIT(WH_CALLWNDPROCRET_);
    if (__atomic_load_n(&global_hook_mask, __ATOMIC_ACQUIRE) & sent_bits) return true;
    if (tt_thread_has_teb() && tt_current() == me)
        return (thread_mask_for_self(me) & sent_bits) != 0;
    tt::SysvScopedRdLock rlk(hook_rw);
    for (tt_hook *h = hook_list; h; h = h->next) {
        if (!(__atomic_load_n(&h->state, __ATOMIC_RELAXED) & HOOK_DEAD) && (h->id == WH_CALLWNDPROC_ || h->id == WH_CALLWNDPROCRET_) &&
            (!h->target || h->target == me)) return true;
    }
    return false;
}
namespace tt_user32 { bool thread_sent_hooked_for(HWND hwnd); }
bool tt_user32::thread_sent_hooked_for(HWND hwnd)
{
    if (!sent_hooked()) return false;
    if (hwnd == (HWND)(uintptr_t)0xFFFF || hwnd == (HWND)(LONG_PTR)-1) return true;
    tt_window *w = tt_window_get(hwnd);
    if (!w || !w->thread) return false;
    return thread_sent_hooked(w->thread);
}
static WINAPI __attribute__((noinline)) uint32_t thread_sent_mask_slow_ms(void)
{
    return thread_mask_for_self(tt_ensure_thread());
}
static WINAPI __attribute__((noinline)) LRESULT call_wndproc_from_nohook_xlate_ms(tt_window *w, UINT m, WPARAM wp, LPARAM lp, bool from_unicode, int slot)
{
    return call_wndproc_from_nohook(w, m, wp, lp, from_unicode, slot);
}
static WINAPI __attribute__((noinline)) LRESULT call_wndproc_hooked_slow(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from, int slot, bool same_thread)
{
    if (from && sent_hooked() && thread_sent_hooked(tt_ensure_thread())) {
        LRESULT mr = 0;
        if (cwp_marshal_call(w, m, wp, lp, from, slot, same_thread, &mr)) return mr;
    }
    HWND h = w->hwnd;
    bool was_gone = w->destroyed;
    if (hooked(WH_CALLWNDPROC_)) {
        tt::GuestScratch<CWPSTRUCT_> c;
        if (c) {
            tt::UnwindUndo c_u(c.heap ? (void *)c.get() : nullptr, tt_heap_free);
            *c.get() = { lp, wp, m, h };
            call_hooks(WH_CALLWNDPROC_, 0 /* HC_ACTION */, !same_thread, (LPARAM)c.get());
        }
        if (w->destroyed && !was_gone) return 0;
    }
    LRESULT r = from ? call_wndproc_from_nohook(w, m, wp, lp, from == 2, slot) : w->proc ? call_proc_in_ctx(w, w->proc, h, m, wp, lp) : 0;
    if (hooked(WH_CALLWNDPROCRET_) && (same_thread || !(tt_user_in_send_message_ex(NULL) & 0x8u /* ISMEX_REPLIED */))) {
        tt::GuestScratch<CWPRETSTRUCT_> c;
        if (c) {
            tt::UnwindUndo c_u(c.heap ? (void *)c.get() : nullptr, tt_heap_free);
            *c.get() = { r, lp, wp, m, h };
            call_hooks(WH_CALLWNDPROCRET_, 0, !same_thread, (LPARAM)c.get());
        }
    }
    return r;
}
WINAPI TT_NOSP __attribute__((noinline)) LRESULT tt_user32::call_wndproc_hooked(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from, int slot, bool same_thread)
{
    constexpr uint32_t sent_bits = HOOK_BIT(WH_CALLWNDPROC_) | HOOK_BIT(WH_CALLWNDPROCRET_);
    uint32_t gmask = __atomic_load_n(&global_hook_mask, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(gmask & sent_bits), 1)) {
        uint32_t tmask = __builtin_expect(tt_thread_has_teb_ms() &&
                                          tls_hook_gen == __atomic_load_n(&hook_gen, __ATOMIC_ACQUIRE), 1)
            ? tls_hook_mask
            : thread_sent_mask_slow_ms();
        if (__builtin_expect(!(tmask & sent_bits), 1)) {
            if (__builtin_expect(from && xlate_msg(m), 0))
                return call_wndproc_from_nohook_xlate_ms(w, m, wp, lp, from == 2, slot);
            WNDPROC p = w->proc;
            return __builtin_expect(p != nullptr, 1) ? call_proc_in_ctx(w, p, w->hwnd, m, wp, lp) : 0;
        }
    }
    return call_wndproc_hooked_slow(w, m, wp, lp, from, slot, same_thread);
}
/* input about to be retrieved (m: as the program will see it): true when a WH_MOUSE / WH_KEYBOARD hook drops it, which a
 * WH_CBT hook is told */
__attribute__((noinline)) bool tt_user32::mouse_hook_eats(const MSG *m, LRESULT ht, bool remove, LPARAM extra, const MSG *orig, bool *queued)
{
    UINT client = m->message < WM_MOUSEMOVE ? m->message - 0x00A0 + WM_MOUSEMOVE : m->message;   /* WM_NC... -> its client form */
    MOUSEHOOKSTRUCTEX_ init = { m->pt, m->hwnd, (UINT)ht, (ULONG_PTR)extra, client >= WM_MOUSEWHEEL ? (DWORD)m->wParam & 0xFFFF0000 : 0 };
    UINT msg = m->message;
    tt::GuestScratch<MOUSEHOOKSTRUCTEX_> s;
    if (!s) return false;
    tt::UnwindUndo s_u(s.heap ? (void *)s.get() : nullptr, tt_heap_free);
    *s.get() = init;
    if (!call_hooks(WH_MOUSE_, remove ? 0 /* HC_ACTION */ : 3 /* HC_NOREMOVE */, msg, (LPARAM)s.get())) return false;
    if (*queued) { drop_input(orig); *queued = false; }   /* Win11: dropped before HCBT_CLICKSKIPPED so CBT doesn't recurse (msg.c:13035) */
    *s.get() = init;   /* (the hook may have written into its copy) */
    call_hooks(WH_CBT_, HCBT_CLICKSKIPPED_, msg, (LPARAM)s.get());
    return true;
}
__attribute__((noinline)) bool tt_user32::input_hook_eats(const MSG *m, bool remove, LPARAM extra, const MSG *orig, bool *queued)
{
    if (m->message >= WM_MOUSEMOVE && m->message <= 0x020E) return hooked(WH_MOUSE_) && mouse_hook_eats(m, 1 /* HTCLIENT */, remove, extra, orig, queued);
    if (m->message != WM_KEYDOWN && m->message != WM_KEYUP && m->message != WM_SYSKEYDOWN && m->message != WM_SYSKEYUP) return false;
    WPARAM vk = m->wParam & 0xFFFF;
    LPARAM lp = m->lParam;
    if (!call_hooks(WH_KEYBOARD_, remove ? 0 : 3, vk, lp)) return false;
    if (*queued) { drop_input(orig); *queued = false; }   /* Win11: dropped before HCBT_KEYSKIPPED so CBT doesn't recurse on PM_NOREMOVE (msg.c:13005) */
    call_hooks(WH_CBT_, HCBT_KEYSKIPPED_, vk, lp);
    return true;
}
__attribute__((noinline)) TT_NOSP bool tt_user32::cbt_refuses_activation(HWND h, bool mouse)
{
    tt::GuestScratch<CBTACTIVATESTRUCT_> a;
    if (!a) return false;
    tt::UnwindUndo a_u(a.heap ? (void *)a.get() : nullptr, tt_heap_free);
    *a.get() = { mouse, active_hwnd };
    return call_hooks(WH_CBT_, HCBT_ACTIVATE_, (WPARAM)h, (LPARAM)a.get()) != 0;
}

/* CallMsgFilter / NtUserCallMsgFilter: WH_SYSMSGFILTER hooks, then (if they return 0) WH_MSGFILTER ones; TRUE when a
 * hook returned non-zero. With no such hook returns FALSE without reading `msg`. A message number above WM_MAXIMUM
 * (0x1FFFF) is ERROR_INVALID_PARAMETER, and hooks get a copy; user32!CallMsgFilter(A/W) leaves caller's `*msg`
 * untouched, while win32u!NtUserCallMsgFilter writes hook modifications back to `*msg`. */
static bool have_hook(int id)
{
    tt_thread *me = tt_ensure_thread();
    return (thread_mask_for_self(me) & HOOK_BIT(id)) != 0;
}
static WINAPI __attribute__((noinline, cold)) BOOL call_msg_filter_slow(MSG *msg, int code, bool write_back)
{
    if (!have_hook(WH_SYSMSGFILTER_) && !have_hook(WH_MSGFILTER_)) return FALSE;
    if (!msg) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(msg, sizeof *msg) || (write_back && !tt_mem_writable(msg, sizeof *msg))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    tt::GuestScratch<MSG> copy;
    if (!copy) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo copy_u(copy.heap ? (void *)copy.get() : nullptr, tt_heap_free);
    if (!tt_peek_copy(copy.get(), msg, sizeof *copy.get())) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (copy->message & ~0x1FFFFu /* WM_MAXIMUM */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    code = (WORD)code;   /* Win11 26100: the hooks get the code's low word (CallMsgFilter(m, -1): 0xFFFF) */
    BOOL r = call_hooks(WH_SYSMSGFILTER_, code, 0, (LPARAM)copy.get()) != 0 || call_hooks(WH_MSGFILTER_, code, 0, (LPARAM)copy.get()) != 0;
    if (write_back && !tt_poke_copy(msg, copy.get(), sizeof *copy.get())) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return r;
}
static inline BOOL call_msg_filter_fast(MSG *msg, int code, bool write_back)
{
    if (__builtin_expect(!(__atomic_load_n(&hook_mask, __ATOMIC_RELAXED) & (HOOK_BIT(WH_SYSMSGFILTER_) | HOOK_BIT(WH_MSGFILTER_))), 1))
        return FALSE;
    return call_msg_filter_slow(msg, code, write_back);
}
extern "C" WINAPI TT_NOSP BOOL tt_NtUserCallMsgFilter(void *msg, int code) { return call_msg_filter_fast((MSG *)msg, code, true); }
bool tt_msg_filter(MSG *msg, int code) { return call_msg_filter_fast(msg, code, false); }
static WINAPI TT_NOSP BOOL tt_CallMsgFilterW(MSG *msg, int code) { return call_msg_filter_fast(msg, code, false); }
static WINAPI TT_NOSP BOOL tt_CallMsgFilterA(MSG *msg, int code) { return call_msg_filter_fast(msg, code, false); }
static WINAPI TT_NOSP BOOL tt_CallMsgFilter(MSG *msg, int code) { return call_msg_filter_fast(msg, code, false); }

TT_EXPORTS("user32", user32_hooks, TT_X(SetWindowsHookExW), TT_X(SetWindowsHookExAW), TT_X(SetWindowsHookExA), TT_X(UnhookWindowsHookEx),
    TT_X(CallNextHookEx), TT_X(CallMsgFilterW), TT_X(CallMsgFilterA), TT_X(CallMsgFilter))
