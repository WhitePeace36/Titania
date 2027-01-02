/*
 * winmm multimedia timers: timeSetEvent/timeKillEvent, and timeGetSystemTime/mmsystemGetVersion.
 *
 * As on Windows, one timer thread at THREAD_PRIORITY_TIME_CRITICAL serves at most 16 timers;
 * periodic timers keep their phase (each tick is due one period after the previous one was due).
 * Callbacks (or SetEvent/PulseEvent) run on that thread without any lock held, so a callback may
 * set or kill timers, its own included. TIME_KILL_SYNCHRONOUS: timeKillEvent returns only once no
 * callback of the timer runs any more and no signal of it is under way (unless called from the timer thread itself). A program that ends
 * the thread in a callback has no timers any more: timeSetEvent still gives an ID, nothing fires, and a
 * synchronous kill of that timer hangs, of any other returns (recorded on Windows 11 26100, RUN16 part AY). Timer IDs are
 * not reused right away (Wine's timer tests: a killed or expired ID fails with TIMERR_NOCANDO);
 * they are 16-bit as Wine's (programs keep them in a WORD).
 *
 * A timer holds a timeBeginPeriod reference of its resolution (at least 1 ms, at most its delay)
 * while it exists, as Windows raises the clock resolution for it: the KUSER_SHARED_DATA clocks then
 * tick that finely even under TITANIA_TICK_MS=15.625. The thread registers the MMCSS "Audio"
 * task (tt_mmcss_scope: Windows MMCSS bookkeeping only, without altering host Linux scheduling,
 * see avrt.cpp).
 * During process shutdown (RtlDllShutdownInProgress) other threads are frozen, possibly inside a
 * callback: timeSetEvent/timeKillEvent never block then (try-lock, no TIME_KILL_SYNCHRONOUS wait).
 */
#include "titania.h"
#include "mmcss.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

extern "C" { extern __attribute__((visibility("hidden"))) void *tt_instr_callback; }   /* instrcb.cpp */

namespace {

constexpr UINT TIME_PERIODIC = 0x1, TIME_CALLBACK_EVENT_SET = 0x10, TIME_CALLBACK_EVENT_PULSE = 0x20, TIME_KILL_SYNCHRONOUS = 0x100;
constexpr UINT TIMERR_NOERROR = 0, TIMERR_NOCANDO = 97;
constexpr UINT MAX_TIMERS = 16, MIN_DELAY = 1, MAX_DELAY = 1000000;   /* timeGetDevCaps' period range */
typedef void (WINAPI *timecb_t)(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2);

int64_t mono_ns() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec; }

struct MmTimer {
    UINT id = 0;   /* 0: free */
    UINT delay = 0, flags = 0;
    int64_t due_ns = 0;
    void *func = nullptr;
    DWORD_PTR user = 0;
    UINT period = 0;   /* the timeBeginPeriod reference it holds (0: none) */
    bool firing = false;   /* a one-shot timer in its callback: still valid (it may kill itself), never due again */
};

pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t wake;
pthread_once_t wake_once = PTHREAD_ONCE_INIT;
UINT sync_id = 0;   /* the TIME_KILL_SYNCHRONOUS timer whose callback runs */
uint64_t sync_fid = 0;   /* per-fiber ID of the in-flight TIME_KILL_SYNCHRONOUS callback */
UINT sync_waiters = 0;   /* active timeKillEvent waiters on sync_done (lock held) */
pthread_cond_t sync_done = PTHREAD_COND_INITIALIZER;
MmTimer timers[MAX_TIMERS];
UINT created = 0;
HANDLE thread = nullptr;

struct FiringState {
    MmTimer *slot = nullptr;
    UINT id = 0, flags = 0, period = 0;
    bool fn = false, sync = false;
};
FiringState g_firing;
int32_t g_retired_period_drops[16] = {};
static void timer_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_winmm_timer_drain_hook, timer_drain_retired)

void init_wake()
{
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(&wake, &a);
    pthread_condattr_destroy(&a);
}

bool shutting_down()
{
    static void *s = nullptr;
    return ((BOOLEAN (WINAPI *)(void))tt_cached_builtin(&s, "ntdll", "RtlDllShutdownInProgress"))() != 0;
}
void period_ref(UINT p, bool begin)
{
    if (!p) return;
    typedef UINT (WINAPI *period_t)(UINT);
    static void *s_begin = nullptr, *s_end = nullptr;
    ((period_t)tt_cached_builtin(begin ? &s_begin : &s_end, "winmm", begin ? "timeBeginPeriod" : "timeEndPeriod"))(p);
}
static void timer_period_repush(void *arg)
{
    uintptr_t v = (uintptr_t)arg;
    UINT p = (UINT)(v & 0xFu);
    int32_t left = (int32_t)(v >> 4);
    if (p >= 1 && p < 16 && left > 0)
        __atomic_add_fetch(&g_retired_period_drops[p], left, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_winmm_timer_drain_hook);
}
static void timer_drain_retired(void)
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        for (UINT p = 1; p < 16; p++) {
            if (__atomic_load_n(&g_retired_period_drops[p], __ATOMIC_ACQUIRE) > 0) {
                tt_retire_drain_mark(&g_winmm_timer_drain_hook);
                return;
            }
        }
        return;
    }
    for (UINT p = 1; p < 16; p++) {
        if (__atomic_load_n(&g_retired_period_drops[p], __ATOMIC_ACQUIRE) <= 0) continue;
        tt::UnwindUndo rearm(nullptr, timer_period_repush, /*at_end=*/true);
        int32_t rem = 0;
        {
            tt::NoStop ns;
            rem = __atomic_exchange_n(&g_retired_period_drops[p], 0, __ATOMIC_ACQ_REL);
            if (rem > 0) rearm.held((void *)(((uintptr_t)(uint32_t)rem << 4) | p));
        }
        while (rem > 0) {
            {
                tt::NoStop ns;
                rem--;
                rearm.held((void *)(((uintptr_t)(uint32_t)rem << 4) | p));
            }
            period_ref(p, false);
        }
        rearm.end();
    }
}
static void timer_fire_unwind(void *p)
{
    if (!p) return;
    UINT drop_period = 0;
    {
        tt::PlainLock l(lock);
        if (g_firing.sync && sync_id == g_firing.id) {
            sync_id = 0;
            sync_fid = 0;
            if (sync_waiters > 0) pthread_cond_broadcast(&sync_done);
        }
        if (!(g_firing.flags & TIME_PERIODIC)) {
            if (!g_firing.fn) {
                drop_period = g_firing.period;
            } else if (g_firing.slot && g_firing.slot->id == g_firing.id) {
                drop_period = g_firing.slot->period;
                g_firing.slot->id = 0;
                g_firing.slot->period = 0;
                g_firing.slot->firing = false;
            }
        }
        g_firing = {};
    }
    if (drop_period && drop_period < 16) {
        __atomic_add_fetch(&g_retired_period_drops[drop_period], 1, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_winmm_timer_drain_hook);
    }
}

/* Cache callback executability per slot keyed on the process VM generation page so steady-state
 * 1 ms TIME_PERIODIC ticks skip tt_virtual_query() (global mem_lock), while any VirtualFree,
 * VirtualProtect, UnmapViewOfFile, or FreeLibrary immediately invalidates the cache. */
const uint64_t *vm_gen_ptr()
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    static const uint64_t *ptr = nullptr;
    pthread_once(&once, [] {
        int fd = tt_vm_gen_fd();
        if (fd < 0) return;
        void *p = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0);
        if (p != MAP_FAILED) {
            tt_vm_hide_range(p, 4096);
            ptr = (const uint64_t *)p;
        }
    });
    return ptr;
}

void call_timer(void *p) { MmTimer *t = (MmTimer *)p; ((timecb_t)t->func)(t->id, 0, t->user, 0, 0); }
/* the callback's page went between the check and the call (a library unloaded): the jump itself faults. Any other fault is the program's */
bool call_page_gone(const EXCEPTION_RECORD *r, void *t)
{
    return r->ExceptionCode == 0xC0000005 && r->NumberParameters >= 2 && r->ExceptionInformation[0] == 8 && r->ExceptionInformation[1] == (ULONG_PTR)((MmTimer *)t)->func;
}

DWORD WINAPI timer_thread(void *)
{
    static void *s_set_ev = nullptr, *s_pulse_ev = nullptr;
    auto set_event = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_set_ev, "kernel32", "SetEvent");
    auto pulse_event = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_pulse_ev, "kernel32", "PulseEvent");
    const uint64_t self_fid = tt_fiber_id();
    tt_mmcss_scope mmcss("Audio");   /* bug: SetThreadPriority(TIME_CRITICAL) alone is a no-op without CAP_SYS_NICE */
    pthread_once(&wake_once, init_wake);
    struct CbCache { UINT id = 0; void *func = nullptr; uint64_t gen = 0; bool icb = false; bool ok = false; };
    CbCache cb_cache[MAX_TIMERS];
    /* the test hook (TITANIA_TEST_HOOKS=1): TITANIA_TEST_TIMER_CALL_MS ms between the check of a callback and its call, and before an event is signalled */
    const char *hooks = getenv("TITANIA_TEST_HOOKS"), *hold = getenv("TITANIA_TEST_TIMER_CALL_MS");
    const int hold_ms = hooks && hooks[0] == '1' && hold ? atoi(hold) : 0;
    /* Keep thread != nullptr on ExitThread/TerminateThread for Win11 26100 parity (test_window_messages_1440 mm),
     * while clearing sync_id / waking sync_done / cleaning in-flight one-shot state so timeKillEvent cannot deadlock. */
    tt::UnwindUndo fire_undo((void *)nullptr, timer_fire_unwind, /*at_end=*/true);
    for (;;) {
        MmTimer t{};
        MmTimer *slot = nullptr;
        bool fn = false, sync = false;
        {
            tt::SysvScopedLock l(lock);
            if (tt_process_only_exiter()) break;
            MmTimer *next = nullptr;
            for (MmTimer &x : timers)
                if (x.id && !x.firing && (!next || x.due_ns < next->due_ns)) next = &x;
            if (!next) { tt_cond_wait_look(&wake, &lock); continue; }
            int64_t now = mono_ns();
            if (now < next->due_ns) { tt_cond_wait_look(&wake, &lock, next->due_ns); continue; }   /* re-evaluated: timers may have changed */
            slot = next;
            t = *next;
            if (t.flags & TIME_PERIODIC) {
                int64_t period_ns = (int64_t)t.delay * 1000000LL;
                next->due_ns += period_ns;
                int64_t cap = period_ns * 4 > 50000000LL ? period_ns * 4 : 50000000LL;
                if (now - next->due_ns > cap) next->due_ns = now + period_ns;   /* avoid catch-up storm after hitch/suspend */
            }
            /* a one-shot timer is gone once its callback returns: during the callback its ID is still
             * valid, so timeKillEvent from the callback succeeds, as on Windows (bug: TIMERR_NOCANDO,
             * Wine's timer.c test_timer_lifetime) */
            else if (t.flags & (TIME_CALLBACK_EVENT_SET | TIME_CALLBACK_EVENT_PULSE)) { next->id = 0; next->period = 0; }   /* gone before the event wakes anyone */
            else next->firing = true;
            /* TIME_KILL_SYNCHRONOUS: marked before the timer lock goes, so a timeKillEvent that finds the timer
             * still set waits for this callback. (bug: a lock held around the callback: once the program had ended
             * the thread in one, the kill of every synchronous timer hung) */
            fn = !(t.flags & (TIME_CALLBACK_EVENT_SET | TIME_CALLBACK_EVENT_PULSE));
            sync = (t.flags & TIME_KILL_SYNCHRONOUS) != 0;   /* (an event's signal, too: bug, it came after the kill, also to the next event with that handle value) */
            if (sync) { sync_id = t.id; sync_fid = self_fid; }
            g_firing = { slot, t.id, t.flags, t.period, fn, sync };
            fire_undo.held((void *)1);
        }
        bool bad_cb = false;
        if (__builtin_expect(hold_ms, 0) && !fn) usleep(hold_ms * 1000);
        if (t.flags & TIME_CALLBACK_EVENT_SET) set_event((HANDLE)t.func);
        else if (t.flags & TIME_CALLBACK_EVENT_PULSE) pulse_event((HANDLE)t.func);
        else {
            const uint64_t *vg = vm_gen_ptr();
            uint64_t gen = vg ? __atomic_load_n(vg, __ATOMIC_ACQUIRE) : 0;
            const bool icb = __atomic_load_n(&tt_instr_callback, __ATOMIC_ACQUIRE) != nullptr;
            CbCache &cc = cb_cache[t.id % MAX_TIMERS];
            bool exec_ok;
            if (vg && cc.id == t.id && cc.func == t.func && cc.gen == gen && cc.icb == icb) {
                exec_ok = cc.ok;
            } else {
                exec_ok = tt_code_executable(t.func);
                if (vg) { cc.id = t.id; cc.func = t.func; cc.gen = gen; cc.icb = icb; cc.ok = exec_ok; }
            }
            if (__builtin_expect(hold_ms, 0)) usleep(hold_ms * 1000);
            bad_cb = !exec_ok || !tt_seh_guard(call_timer, &t, call_page_gone, &t, nullptr);
        }
        UINT drop_period = 0;
        {
            tt::SysvScopedLock l(lock);
            fire_undo.held(nullptr);
            g_firing = {};
            if (sync) { sync_id = 0; sync_fid = 0; if (sync_waiters > 0) pthread_cond_broadcast(&sync_done); }
            if (bad_cb && slot->id == t.id) {
                drop_period = slot->period;
                slot->id = 0; slot->period = 0; slot->firing = false;
            } else if (!(t.flags & TIME_PERIODIC) && !fn) {
                drop_period = t.period;
            } else if (!(t.flags & TIME_PERIODIC) && slot->id == t.id) {   /* not killed by its callback (which released it) */
                drop_period = slot->period;
                slot->id = 0; slot->period = 0; slot->firing = false;
            }
            if (drop_period && drop_period < 16) {
                __atomic_add_fetch(&g_retired_period_drops[drop_period], 1, __ATOMIC_RELEASE);
                tt_retire_drain_mark(&g_winmm_timer_drain_hook);
            }
        }
        if (drop_period) timer_drain_retired();
    }
    return 0;
}

template <class F> bool with_timer_lock(bool try_only, F &&fn)
{
    if (!try_only) {
        tt::SysvScopedLock l(lock);
        fn();
        return true;
    }
    if (pthread_mutex_trylock(&lock) != 0) return false;
    struct TryRelease { ~TryRelease() { pthread_mutex_unlock(&lock); } } rel;
    fn();
    return true;
}

static void sync_waiter_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(lock);
    if (sync_waiters) sync_waiters--;
}

}   // namespace

static WINAPI UINT tt_timeSetEvent(UINT delay, UINT resolution, void *func, DWORD_PTR user, UINT flags)
{
    timer_drain_retired();
    if (delay < MIN_DELAY || delay > MAX_DELAY) return 0;
    if ((flags & ~(TIME_PERIODIC | TIME_CALLBACK_EVENT_SET | TIME_CALLBACK_EVENT_PULSE | TIME_KILL_SYNCHRONOUS)) ||
        (flags & (TIME_CALLBACK_EVENT_SET | TIME_CALLBACK_EVENT_PULSE)) == (TIME_CALLBACK_EVENT_SET | TIME_CALLBACK_EVENT_PULSE))
        return 0;
    if (!func && !(flags & (TIME_CALLBACK_EVENT_SET | TIME_CALLBACK_EVENT_PULSE))) return 0;
    UINT period = resolution < 1 ? 1 : resolution > delay ? delay : resolution;
    if (period >= 16) period = 0;   /* coarser than the default tick: changes nothing */
    pthread_once(&wake_once, init_wake);
    bool down = shutting_down();
    UINT req_period = down ? 0 : period;
    period_ref(req_period, true);   /* before publishing t.id so a concurrent kill/expiry cannot release before acquire */
    UINT id = 0;
    HANDLE started = nullptr;
    with_timer_lock(down, [&] {   /* a frozen thread may hold it during shutdown */
        UINT i = 0;
        while (i < MAX_TIMERS && timers[i].id) i++;
        if (i < MAX_TIMERS) {   /* Windows' limit (Wine's tests: the 17th fails) */
            /* fresh 16-bit IDs (bug: they outgrew a WORD after ~4096 timers); i stays id % 16 */
            do id = (WORD)(MAX_TIMERS * ++created + i); while (!id);
            MmTimer &t = timers[i];
            t.id = id; t.delay = delay; t.flags = flags; t.func = func; t.user = user; t.firing = false;
            t.period = req_period;
            t.due_ns = mono_ns() + (int64_t)delay * 1000000LL;
            if (!thread) {
                DWORD err;   /* (not CreateThread: no hook of the program on ntdll!NtCreateThreadEx may run under the lock) */
                thread = started = tt_thread_create_internal(0, timer_thread, nullptr, 0, nullptr, &err);
                if (!thread) { t.id = 0; t.period = 0; id = 0; }
            }
        }
    });
    if (!id) { period_ref(req_period, false); return 0; }
    if (started) {
        static void *s_stp = nullptr;
        ((BOOL (WINAPI *)(HANDLE, int))tt_cached_builtin(&s_stp, "kernel32", "SetThreadPriority"))(started, 15 /* THREAD_PRIORITY_TIME_CRITICAL */);
    }
    pthread_cond_signal(&wake);
    tt_set_last_error(0);
    return id;
}

static WINAPI UINT tt_timeKillEvent(UINT id)
{
    timer_drain_retired();
    pthread_once(&wake_once, init_wake);
    UINT flags, period;
    bool down = shutting_down();
    bool found = false;
    bool locked = with_timer_lock(down, [&] {
        MmTimer &t = timers[id % MAX_TIMERS];
        if (!id || t.id != id) return;
        flags = t.flags; period = t.period;
        t.id = 0; t.period = 0; t.firing = false;
        found = true;
    });
    if (!locked || !found) return TIMERR_NOCANDO;
    pthread_cond_signal(&wake);
    /* during shutdown the timer thread is frozen, maybe inside a callback: no wait
     * (bug: timeKillEvent from DLL_PROCESS_DETACH blocked until the exit watchdog, 5 s) */
    if (down) return TIMERR_NOERROR;
    period_ref(period, false);
    if (flags & TIME_KILL_SYNCHRONOUS) {
        uint64_t self_fid = tt_fiber_id();
        tt::UnwindUndo wait_undo(nullptr, sync_waiter_unwind, /*at_end=*/true);
        tt::SysvScopedLock l(lock);
        if (sync_id == id && sync_fid != self_fid && !tt_process_only_exiter()) {
            sync_waiters++;
            wait_undo.held((void *)1);
            while (sync_id == id && sync_fid != self_fid && !tt_process_only_exiter())
                tt_cond_wait_look(&sync_done, &lock);
            sync_waiters--;
            wait_undo.end();
        }
    }
    return TIMERR_NOERROR;
}

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern "C" WINAPI uint64_t tt_tick_fast_ms(void);
/* MMTIME in milliseconds since system start (timeGetTime); a short size leaves it alone */
static WINAPI TT_NOSP UINT tt_timeGetSystemTime(UINT *mmt, UINT size)
{
    if (__builtin_expect(!mmt, 0)) return 129;   /* TIMERR_STRUCT (Win11 26100) */
    if (__builtin_expect(size >= 12 /* sizeof(MMTIME) */, 1)) {
        uintptr_t a = (uintptr_t)mmt, last = a + 11u;
        if (__builtin_expect(last < a || !tt_touch_write_byte((void *)a), 0)) return 129;
        if (__builtin_expect(((a ^ last) & ~(uintptr_t)4095u) != 0, 0))
            if (!tt_touch_write_byte((void *)last)) return 129;
        mmt[0] = 1;   /* TIME_MS */
        mmt[1] = (DWORD)tt_tick_fast_ms();
    }
    return 0;
}
static WINAPI UINT tt_mmsystemGetVersion(void) { return 0x030A; }

TT_EXPORTS("winmm", winmm_timer, TT_X(timeSetEvent), TT_X(timeKillEvent), TT_X(timeGetSystemTime), TT_X(mmsystemGetVersion))
