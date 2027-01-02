/*
 * Thread profiling: ntdll's Rtl{Enable,Disable,Query}ThreadProfiling and RtlReadThreadProfilingData, and kernel32's
 * functions, which are the same calls with the status as a Win32 error (LastError stays as it is).
 *
 * The answers are those of Windows 11 26100 on a computer without a counter driver, as recorded for both.
 * Not recorded, kept as it was: a handle that never was a profiling handle (6), NULL as the buffer of a read (87), and the
 * use of a handle by another thread or after its thread has ended (works).
 */
#include "titania.h"
#include "thread_times.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/handle_rights.h"
#include "util/readlink_str.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"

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

/* Dedicated profiling handles outside tt_handle_alloc: each thread reuses its own handle value across
 * disable/enable regardless of kernel handle table churn, and CloseHandle/SetHandleInformation refuse them. */
constexpr uintptr_t PROF_HANDLE_BASE = 0x70000000u;

struct ThreadProf {
    tt_thread *t;          /* referenced: names no other thread while this lives */
    uint64_t cycles;       /* at the start */
    uint32_t switches;     /* at the start */
    uint32_t seen;         /* at the last read (atomic): the answer once the thread is gone */
    uint32_t seen_vol;     /* voluntary context switches at last dispatching read (atomic) */
    uint32_t refs;         /* 1 while active in g_profs + 1 per concurrent reader */
    bool count;            /* enabled with THREAD_PROFILING_FLAG_DISPATCH */
    HANDLE h;
};
pthread_mutex_t g_prof_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const tt_thread *, ThreadProf *> g_profs;   /* the threads that are profiled */
std::unordered_map<HANDLE, ThreadProf *> g_prof_handles;       /* active profiling handles */
uint32_t g_prof_next_id = 1;
__thread HANDLE prof_own;                                      /* this thread's dedicated profiling handle */
__thread HANDLE prof_last;                                     /* the handle this thread disabled last */

void prof_unref(ThreadProf *s)
{
    if (!s || __atomic_sub_fetch(&s->refs, 1u, __ATOMIC_ACQ_REL) != 0) return;
    tt_thread_unref(s->t);
    delete s;
}
ThreadProf *prof_ref(HANDLE h)
{
    tt::SysvScopedLock l(g_prof_lock);
    auto it = g_prof_handles.find(h);
    if (it == g_prof_handles.end()) return nullptr;
    __atomic_add_fetch(&it->second->refs, 1u, __ATOMIC_RELAXED);
    return it->second;
}
/* A thread that ends while it is profiled leaves the handle to the program, which may still read or disable it. A program that
 * never does would accumulate entries: from 256 profiled threads on, those of ended threads are dropped. */
void prof_sweep()
{
    std::vector<ThreadProf *> dead;
    {
        tt::SysvScopedLock l(g_prof_lock);
        if (g_profs.size() < 256) return;
        for (auto it = g_profs.begin(); it != g_profs.end(); ) {
            if (__atomic_load_n(&it->first->finished, __ATOMIC_ACQUIRE)) {
                if (!tt::try_vec_grow(dead, dead.size() + 1u)) break;
                ThreadProf *s = it->second;
                g_prof_handles.erase(s->h);
                it = g_profs.erase(it);
                dead.push_back(s);
            } else {
                ++it;
            }
        }
    }
    for (ThreadProf *s : dead) prof_unref(s);
}

/* 0 and the thread's object (none for the pseudo handle: the caller) */
NTSTATUS prof_thread(HANDLE h, DWORD any_of, tt::Ref &o)
{
    DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_THREAD, o, &rights)) return st;
    return o && !tt_rights_any(rights, any_of) ? ST_ACCESS_DENIED : 0;
}

/* voluntary and non-voluntary context switches for t; false when the thread is gone or unreadable */
bool prof_switches_split(const tt_thread *t, uint32_t *vol_out, uint32_t *invol_out)
{
    if (t == tt_current()) {
        struct rusage r;
        if (getrusage(RUSAGE_THREAD, &r)) return false;
        *vol_out = (uint32_t)r.ru_nvcsw;
        *invol_out = (uint32_t)r.ru_nivcsw;
        return true;
    }
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return false;
    char path[64];
    snprintf(path, sizeof path, "/proc/self/task/%d/status", (int)t->tid);
    FILE *f = fopen(path, "re");
    if (!f) return false;
    unsigned long long v = 0, nv = 0, tmp = 0;
    int got = 0;
    std::string line;
    while (tt_getline_str(f, line)) {
        if (sscanf(line.c_str(), "voluntary_ctxt_switches: %llu", &tmp) == 1) { v = tmp; got |= 1; }
        else if (sscanf(line.c_str(), "nonvoluntary_ctxt_switches: %llu", &tmp) == 1) { nv = tmp; got |= 2; }
    }
    fclose(f);
    if (got != 3) return false;
    *vol_out = (uint32_t)v;
    *invol_out = (uint32_t)nv;
    return true;
}

WINAPI NTSTATUS tt_RtlEnableThreadProfiling(HANDLE thread, ULONG flags, ULONG64 counters, HANDLE *out)
{
    if (flags & ~1u) return ST_INVALID_PARAMETER_2;
    if (counters & ~0xFFFFull) return ST_INVALID_PARAMETER_3;
    tt_thread *me = tt_current();
    {
        tt::Ref o;
        if (NTSTATUS st = prof_thread(thread, 0x0020 /* THREAD_SET_INFORMATION; not the limited right */, o)) return st;
        if (o && o->u.thread.t != me) return ST_NOT_SUPPORTED;
    }
    {
        tt::SysvScopedLock l(g_prof_lock);
        if (g_profs.count(me)) return ST_ALREADY_ENABLED;   /* (only the thread itself can enable it) */
    }
    prof_sweep();
    auto *s = new (std::nothrow) ThreadProf{};
    if (!s) return ST_NO_MEMORY;
    tt_thread_ref(me);
    s->t = me; s->refs = 1; s->count = flags & 1;
    if (s->count) {
        uint32_t v = 0, nv = 0;
        if (prof_switches_split(me, &v, &nv)) {
            s->switches = s->seen = v + nv;
            s->seen_vol = v;
        }
    }
    s->cycles = tt_thread_cycles(me);
    HANDLE h;
    {
        tt::SysvScopedLock l(g_prof_lock);
        size_t b1 = 0, b2 = 0, need = 0;
        if (!tt::hash_insert_probe_bytes(g_profs, &b1) ||
            !tt::hash_insert_probe_bytes(g_prof_handles, &b2) ||
            !tt::checked_add(b1, b2, &need) ||
            !tt::try_alloc_probe(need)) {
            l.unlock();
            prof_unref(s);
            return ST_NO_MEMORY;
        }
        if (!prof_own || g_prof_handles.count(prof_own)) {
            HANDLE cand;
            do {
                uint32_t id = g_prof_next_id++ & 0x03FFFFFFu;
                if (!id) id = g_prof_next_id++ & 0x03FFFFFFu;
                cand = (HANDLE)(PROF_HANDLE_BASE + ((uintptr_t)id << 2));
            } while (g_prof_handles.count(cand));
            prof_own = cand;
        }
        h = s->h = prof_own;
        g_profs.emplace(me, s);
        g_prof_handles.emplace(h, s);
    }
    /* Windows writes the handle last: with NULL or another bad pointer the call raises (recorded), and the thread stays profiled (recorded for NULL) */
    if (tt_poke(out, h)) return 0;
    tt_raise_guest_fault(true);
    return ST_ACCESS_VIOLATION;
}

WINAPI NTSTATUS tt_RtlDisableThreadProfiling(HANDLE h)
{
    if (!h) return ST_ACCESS_VIOLATION;
    ThreadProf *s = nullptr;
    bool already_disabled = false;
    {
        tt::SysvScopedLock l(g_prof_lock);
        auto it = g_prof_handles.find(h);
        if (it == g_prof_handles.end()) {
            already_disabled = (h == prof_last);
        } else {
            s = it->second;
            /* the second time, also when the value names something else meanwhile */
            if (h == prof_last && s->t != tt_current()) return ST_ALREADY_DISABLED;
            g_prof_handles.erase(it);
            g_profs.erase(s->t);
        }
    }
    if (!s) {
        if (already_disabled) return ST_ALREADY_DISABLED;
        /* Windows' profiling handle is a user-mode pointer; unmapped addresses return STATUS_ACCESS_VIOLATION (998). */
        return tt_mem_readable(h, 1) ? ST_INVALID_HANDLE : ST_ACCESS_VIOLATION;
    }
    if (s->t == tt_current()) prof_last = h;
    prof_unref(s);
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
        tt::SysvScopedLock l(g_prof_lock);
        on = g_profs.count(t) != 0;
    }
    *enabled = on;
    return 0;
}

WINAPI NTSTATUS tt_RtlReadThreadProfilingData(HANDLE h, ULONG flags, PERF_DATA *d)
{
    if (tt_is_pseudo_handle(h)) return ST_INVALID_HANDLE;
    if (flags & ~3u) return ST_INVALID_PARAMETER_2;
    if (!d) return ST_INVALID_PARAMETER_3;
    uint32_t head;   /* Size, Version, HwCountersCount */
    if (!tt_peek_u32((const uint32_t *)d, &head)) { tt_raise_guest_fault(false); return ST_ACCESS_VIOLATION; }
    if ((uint16_t)head != sizeof *d) return ST_INVALID_BUFFER_SIZE;
    if ((uint8_t)(head >> 16) != 1) return ST_INVALID_PARAMETER_3;
    if (!h) {   /* Windows' handle is an address, read after the first store */
        const uint64_t none = 0;
        tt_poke_copy(&d->WaitReasonBitMap, &none, sizeof none);
        tt_raise_av();
        return ST_ACCESS_VIOLATION;
    }
    ThreadProf *s = prof_ref(h);
    if (!s) return ST_INVALID_HANDLE;
    const uint64_t now = tt_thread_cycles(s->t), cycles = now > s->cycles ? now - s->cycles : 0;
    uint64_t wait_bits = 0;
    uint32_t ctx_switches = 0;
    if ((flags & 1) && s->count) {   /* READ_THREAD_PROFILING_FLAG_DISPATCHING */
        uint32_t v = 0, nv = 0;
        uint32_t total = __atomic_load_n(&s->seen, __ATOMIC_RELAXED);
        if (prof_switches_split(s->t, &v, &nv)) {
            total = v + nv;
            __atomic_store_n(&s->seen, total, __ATOMIC_RELAXED);
            if (__atomic_load_n(&s->t->user_susp, __ATOMIC_RELAXED) > 0 || __atomic_load_n(&s->t->suspended, __ATOMIC_RELAXED))
                wait_bits |= 1ull << 5;    /* Suspended */
            if (__atomic_load_n(&s->t->msg_waiting, __ATOMIC_RELAXED))
                wait_bits |= 1ull << 13;   /* WrUserRequest */
            if (__atomic_load_n(&s->t->wait_q, __ATOMIC_RELAXED))
                wait_bits |= 1ull << 6;    /* UserRequest */
            else if (__atomic_load_n(&s->t->wake_sleeping, __ATOMIC_RELAXED))
                wait_bits |= 1ull << 4;    /* DelayExecution */
            if (__atomic_load_n(&s->t->sock_wait, __ATOMIC_RELAXED) || (__atomic_load_n(&s->t->sio, __ATOMIC_RELAXED) & 3u) == 1u)
                wait_bits |= 1ull << 0;    /* Executive */
            uint32_t prev_vol = __atomic_load_n(&s->seen_vol, __ATOMIC_RELAXED);
            while ((int32_t)(v - prev_vol) > 0) {
                if (__atomic_compare_exchange_n(&s->seen_vol, &prev_vol, v, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    if (!wait_bits) wait_bits |= 1ull << 4;   /* DelayExecution: voluntary wait since last read */
                    break;
                }
            }
        }
        ctx_switches = total - s->switches;
    }
    const uint32_t some[5] = { (uint32_t)wait_bits, (uint32_t)(wait_bits >> 32), (uint32_t)cycles, (uint32_t)(cycles >> 32), 0 };   /* WaitReasonBitMap, CycleTime, RetryCount */
    bool ok = tt_poke_copy(&d->WaitReasonBitMap, some, sizeof some);
    if (flags & 1) {   /* READ_THREAD_PROFILING_FLAG_DISPATCHING */
        ok = ok && tt_poke(&d->ContextSwitchCount, (DWORD)ctx_switches);
    }
    if (flags & 2) {   /* READ_THREAD_PROFILING_FLAG_HARDWARE_COUNTERS: none without a driver, whatever was asked for */
        const uint8_t none = 0;
        ok = ok && tt_poke_copy(&d->HwCountersCount, &none, 1);
    }
    prof_unref(s);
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
