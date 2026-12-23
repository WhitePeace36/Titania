/*
 * Thread profiling: ntdll's Rtl{Enable,Disable,Query}ThreadProfiling and RtlReadThreadProfilingData, and kernel32's
 * functions, which are the same calls with the status as a Win32 error (LastError stays as it is).
 *
 * The answers are those of Windows 11 26100 on a computer without a counter driver, as recorded for both.
 * Not recorded, kept as it was: a handle that never was a profiling handle (6), NULL as the buffer of a read (87), and the
 * use of a handle by another thread or after its thread has ended (works).
 * Recorded, but still different here: Enable raises for every bad output pointer, not only for NULL (998).
 */
#include "titania.h"
#include "thread_times.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"

#include <new>
#include <stdio.h>
#include <sys/resource.h>
#include <unordered_map>
#include <vector>

namespace {

constexpr NTSTATUS ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005, ST_INVALID_HANDLE = (NTSTATUS)0xC0000008,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_INVALID_PARAMETER_2 = (NTSTATUS)0xC00000F0,
    ST_INVALID_PARAMETER_3 = (NTSTATUS)0xC00000F1, ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_ACCESS_DENIED = (NTSTATUS)0xC0000022,
    ST_NOT_SUPPORTED = (NTSTATUS)0xC00000BB, ST_INVALID_BUFFER_SIZE = (NTSTATUS)0xC0000206,
    ST_ALREADY_DISABLED = (NTSTATUS)0xC0000302, ST_ALREADY_ENABLED = (NTSTATUS)0xC0000303;   /* STATUS_WMI_ALREADY_* */

struct PERF_DATA {   /* PERFORMANCE_DATA */
    WORD Size;
    BYTE Version, HwCountersCount;
    DWORD ContextSwitchCount;
    alignas(8) uint64_t WaitReasonBitMap;
    alignas(8) uint64_t CycleTime;
    DWORD RetryCount, Reserved;
    struct { DWORD Type, Reserved; alignas(8) uint64_t Value; } HwCounters[16];
};
static_assert(sizeof(PERF_DATA) == 288 && offsetof(PERF_DATA, WaitReasonBitMap) == 8 && offsetof(PERF_DATA, CycleTime) == 16 &&
              offsetof(PERF_DATA, RetryCount) == 24 && offsetof(PERF_DATA, HwCounters) == 32, "PERFORMANCE_DATA");

constexpr int KIND_THREAD_PROF = 0x54505246;   /* 'TPRF' */

struct ThreadProf {
    tt_thread *t;          /* referenced: names no other thread while this lives */
    uint64_t cycles;       /* at the start */
    uint32_t switches;     /* at the start */
    uint32_t seen;         /* at the last read (atomic): the answer once the thread is gone */
    bool count;            /* enabled with THREAD_PROFILING_FLAG_DISPATCH */
    bool on;               /* in g_profs (written under g_prof_lock) */
    HANDLE h;
    tt_object *o;
};
pthread_mutex_t g_prof_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const tt_thread *, ThreadProf *> g_profs;   /* the threads that are profiled */
__thread HANDLE prof_last;                                     /* the handle this thread disabled last */

void prof_stop(void *p)
{
    auto *s = (ThreadProf *)p;
    tt::ScopedLock l(g_prof_lock);
    if (!s->on) return;
    g_profs.erase(s->t);
    __atomic_store_n(&s->on, false, __ATOMIC_RELEASE);
}
void prof_free(void *p)
{
    auto *s = (ThreadProf *)p;
    prof_stop(s);
    tt_thread_unref(s->t);
    delete s;
}
tt::Ref prof_ref(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    return o && o->u.custom.kind == KIND_THREAD_PROF ? static_cast<tt::Ref &&>(o) : tt::Ref();
}
/* A thread that ends while it is profiled leaves the handle to the program, which may still read or disable it. A program that
 * never does would fill the handle table: from 256 profiled threads on, those of ended threads are closed. */
void prof_sweep()
{
    std::vector<std::pair<HANDLE, tt::Ref>> dead;
    {
        tt::ScopedLock l(g_prof_lock);
        if (g_profs.size() < 256) return;
        for (auto &[t, s] : g_profs)
            if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) && tt_object_try_ref(s->o)) dead.emplace_back(s->h, tt::Ref(s->o));
    }
    for (auto &d : dead) tt_handle_close_if(d.first, d.second.get());
}

/* 0 and the thread's object (none for the pseudo handle: the caller) */
NTSTATUS prof_thread(HANDLE h, DWORD any_of, tt::Ref &o)
{
    if (NTSTATUS st = tt_nt_ref(h, TT_OBJ_THREAD, o)) return st;
    return o && !tt_process_access_ok(h, any_of) ? ST_ACCESS_DENIED : 0;
}

/* how often t left the processor since its start; before: the answer when it is gone */
uint32_t prof_switches(const tt_thread *t, uint32_t before)
{
    if (t == tt_current()) {
        struct rusage r;
        return getrusage(RUSAGE_THREAD, &r) ? before : (uint32_t)r.ru_nvcsw + (uint32_t)r.ru_nivcsw;
    }
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return before;
    char s[256];
    snprintf(s, sizeof s, "/proc/self/task/%d/status", (int)t->tid);
    FILE *f = fopen(s, "re");
    if (!f) return before;
    unsigned long long v = 0, n = 0;
    int got = 0;
    while (fgets(s, sizeof s, f))
        if (sscanf(s, "voluntary_ctxt_switches: %llu", &v) == 1 || sscanf(s, "nonvoluntary_ctxt_switches: %llu", &v) == 1) { n += v; got++; }
    fclose(f);
    return got == 2 ? (uint32_t)n : before;
}

WINAPI NTSTATUS tt_RtlEnableThreadProfiling(HANDLE thread, ULONG flags, ULONG64 counters, HANDLE *out)
{
    if (out && !tt_probe_write(out, sizeof *out)) return ST_ACCESS_VIOLATION;
    if (flags & ~1u) return ST_INVALID_PARAMETER_2;
    if (counters & ~0xFFFFull) return ST_INVALID_PARAMETER_3;
    tt_thread *me = tt_current();
    {
        tt::Ref o;
        if (NTSTATUS st = prof_thread(thread, 0x0020 /* THREAD_SET_INFORMATION; not the limited right */, o)) return st;
        if (o && o->u.thread.t != me) return ST_NOT_SUPPORTED;
    }
    {
        tt::ScopedLock l(g_prof_lock);
        if (g_profs.count(me)) return ST_ALREADY_ENABLED;   /* (only the thread itself can enable it) */
    }
    prof_sweep();
    auto *s = new (std::nothrow) ThreadProf{};
    tt_object *o = s ? tt_object_new(TT_OBJ_CUSTOM) : nullptr;
    if (!o) { delete s; return ST_NO_MEMORY; }
    tt_thread_ref(me);
    s->t = me; s->o = o; s->count = flags & 1;
    o->u.custom.data = s; o->u.custom.kind = KIND_THREAD_PROF;
    o->u.custom.last_close = prof_stop; o->u.custom.destroy = prof_free;
    tt_object_try_ref(o);   /* until it is in the map: another thread may close an old handle of the same value */
    HANDLE h = s->h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    if (s->count) s->switches = s->seen = prof_switches(me, 0);
    s->cycles = tt_thread_cycles(me);
    {
        tt::ScopedLock l(g_prof_lock);
        g_profs[me] = s;
        __atomic_store_n(&s->on, true, __ATOMIC_RELEASE);   /* (from here on a read counts, also one with an old handle of the same value) */
    }
    tt_object_release(o);
    /* Windows writes the handle last: with NULL the call raises, and the thread stays profiled (recorded) */
    if (tt_poke(out, h)) return 0;
    tt_raise_av(true, out);
    return ST_ACCESS_VIOLATION;
}

WINAPI NTSTATUS tt_RtlDisableThreadProfiling(HANDLE h)
{
    if (!h) return ST_ACCESS_VIOLATION;
    tt::Ref o = prof_ref(h);
    /* the second time, also when the value names something else meanwhile */
    if (h == prof_last && (!o || ((ThreadProf *)o->u.custom.data)->t != tt_current())) return ST_ALREADY_DISABLED;
    if (!o || !tt_handle_close_if(h, o.get())) return ST_INVALID_HANDLE;   /* (also when it is protected from closing) */
    auto *s = (ThreadProf *)o->u.custom.data;
    prof_stop(s);
    if (s->t == tt_current()) prof_last = h;   /* the value may be that of another thread's next handle */
    return 0;
}

WINAPI NTSTATUS tt_RtlQueryThreadProfiling(HANDLE thread, BOOLEAN *enabled)
{
    if (!tt_probe_write(enabled, sizeof *enabled)) return ST_ACCESS_VIOLATION;
    tt::Ref o;
    if (NTSTATUS st = prof_thread(thread, 0x0040 /* THREAD_QUERY_INFORMATION; not the limited right */, o)) return st;
    const tt_thread *t = o ? o->u.thread.t : tt_current();   /* shortcut: a thread of another process (NULL) reads as not profiled */
    bool on;
    {
        tt::ScopedLock l(g_prof_lock);
        on = g_profs.count(t) != 0;
    }
    *enabled = on;
    return 0;
}

WINAPI NTSTATUS tt_RtlReadThreadProfilingData(HANDLE h, ULONG flags, PERF_DATA *d)
{
    if (tt_is_pseudo_handle(h)) return ST_INVALID_HANDLE;
    if (flags & ~3u || !d) return ST_INVALID_PARAMETER;
    uint32_t head;   /* Size, Version, HwCountersCount */
    if (!tt_peek_u32((const uint32_t *)d, &head)) { tt_raise_av(false, d); return ST_ACCESS_VIOLATION; }
    if ((uint16_t)head != sizeof *d) return ST_INVALID_BUFFER_SIZE;
    if ((uint8_t)(head >> 16) != 1) return ST_INVALID_PARAMETER;
    if (!h) {   /* Windows' handle is an address, read after the first store */
        const uint64_t none = 0;
        tt_poke_copy(&d->WaitReasonBitMap, &none, sizeof none);
        tt_raise_av();
        return ST_ACCESS_VIOLATION;
    }
    tt::Ref o = prof_ref(h);
    auto *s = o ? (ThreadProf *)o->u.custom.data : nullptr;
    if (!s || !__atomic_load_n(&s->on, __ATOMIC_ACQUIRE)) return ST_INVALID_HANDLE;
    const uint64_t now = tt_thread_cycles(s->t), cycles = now > s->cycles ? now - s->cycles : 0;
    /* shortcut: WaitReasonBitMap is always 0, Windows sets the bit of each wait since the last read; needs a note in every wait */
    const uint32_t some[5] = { 0, 0, (uint32_t)cycles, (uint32_t)(cycles >> 32), 0 };   /* WaitReasonBitMap, CycleTime, RetryCount */
    bool ok = tt_poke_copy(&d->WaitReasonBitMap, some, sizeof some);
    if (flags & 1) {   /* READ_THREAD_PROFILING_FLAG_DISPATCHING */
        uint32_t n = 0;
        if (s->count) {
            n = prof_switches(s->t, __atomic_load_n(&s->seen, __ATOMIC_RELAXED));
            __atomic_store_n(&s->seen, n, __ATOMIC_RELAXED);
            n -= s->switches;
        }
        ok = ok && tt_poke(&d->ContextSwitchCount, (DWORD)n);
    }
    if (flags & 2) {   /* READ_THREAD_PROFILING_FLAG_HARDWARE_COUNTERS: none without a driver, whatever was asked for */
        const uint8_t none = 0;
        ok = ok && tt_poke_copy(&d->HwCountersCount, &none, 1);
    }
    return ok ? 0 : ST_ACCESS_VIOLATION;
}

WINAPI DWORD tt_EnableThreadProfiling(HANDLE thread, DWORD flags, DWORD64 counters, HANDLE *out)
{
    return tt_ntstatus_to_dos_error(tt_RtlEnableThreadProfiling(thread, flags, counters, out));
}
WINAPI DWORD tt_DisableThreadProfiling(HANDLE h) { return tt_ntstatus_to_dos_error(tt_RtlDisableThreadProfiling(h)); }
WINAPI DWORD tt_QueryThreadProfiling(HANDLE thread, BOOLEAN *enabled) { return tt_ntstatus_to_dos_error(tt_RtlQueryThreadProfiling(thread, enabled)); }
WINAPI DWORD tt_ReadThreadProfilingData(HANDLE h, DWORD flags, PERF_DATA *d)
{
    return tt_ntstatus_to_dos_error(tt_RtlReadThreadProfilingData(h, flags, d));
}

}   /* namespace */

TT_EXPORTS("ntdll", ntdll_thread_profiling,
    TT_X(RtlEnableThreadProfiling), TT_X(RtlDisableThreadProfiling), TT_X(RtlQueryThreadProfiling), TT_X(RtlReadThreadProfilingData))
TT_EXPORTS("kernel32", kernel32_thread_profiling,
    TT_X(EnableThreadProfiling), TT_X(DisableThreadProfiling), TT_X(QueryThreadProfiling), TT_X(ReadThreadProfilingData))
