/* process_thread.cpp: priorities and affinity, thread descriptions, ExitProcess/TerminateProcess/TerminateThread,
 * thread operations by id (split from process.cpp) */
#include "process_internal.h"
#include "console_session.h"
#include "util/lock_for.h"
#include "util/nosuspend.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/sig_entry.h"
#include "util/str_conv.h"
#include "util/unwind_lock.h"
#include "util/loader_lock.h"
#include "util/unwind_undo.h"
#include "util/wow64_mirror.h"
#include "proclist.h"
#include "nt_hook_call.h"
#include "nt_io.h"
#include "thread_times.h"
#include <sys/mman.h>
#include <sys/resource.h>
#include "remote_thread.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/handle_rights.h"
#include "util/try_alloc.h"
#include "proc_page.h"
#include <unordered_map>
#include <unordered_set>
extern void tt_dr_show_ran(const tt_thread *t, CONTEXT *c);   /* debugapi.cpp */

/* ---- priorities and affinity: Windows program priority APIs (SetThreadPriority, SetPriorityClass,
 * NtSetInformationThread/Process, ThreadPriority/BasePriority/IoPriority) intentionally record and
 * report Windows state ONLY for API parity. They MUST NOT call Linux setpriority() or SYS_ioprio_set
 * (or alter host scheduling policy) so Windows apps never fight host Linux schedulers (ananicy-cpp,
 * scx_elara, gamemode, etc.) or accidentally demote nice -5 game threads. Hard CPU affinity and CPU
 * sets continue to apply via sched_setaffinity(). */
static bool class_ok(DWORD c) { return c == 0x40 || c == 0x4000 || c == 0x20 || c == 0x8000 || c == 0x80 || c == 0x100; }
/* the priority class, priority boost and I/O priority are on the page other processes share (proc_page.h) */
static DWORD page_class(const tt_proc_page *p) { DWORD c = __atomic_load_n(&p->prio_class, __ATOMIC_ACQUIRE); return class_ok(c) ? c : 0x20; }
static bool proc_background;
static DWORD_PTR proc_affinity;                 /* 0: every CPU */
static pthread_mutex_t boost_lock = PTHREAD_MUTEX_INITIALIZER;
/* SetThreadPriorityBoost, recorded (Linux has no priority boost), with the process setting's count: a later
 * SetProcessPriorityBoost, also another process's, sets every thread */
static std::unordered_map<uint64_t, std::pair<bool, uint32_t>> thread_boost_map;
bool tt_thread_boost_get(const tt_thread *t)
{
    tt::SysvScopedLock l(boost_lock);
    uint32_t w = __atomic_load_n(&tt_proc_page_self()->boost, __ATOMIC_ACQUIRE);
    auto it = thread_boost_map.find(t->serial);
    return it != thread_boost_map.end() && it->second.second == w >> 1 ? it->second.first : w & 1;
}
template <typename Map>
static bool try_map_ensure_insert(Map &m, const typename Map::key_type &k)
{
    return m.find(k) != m.end() || tt::try_hash_insert_probe(m);
}
static void nt_prio_erase_serial(uint64_t serial);
static void thread_boost_set(const tt_thread *t, bool dis)
{
    tt::SysvScopedLock l(boost_lock);
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || !try_map_ensure_insert(thread_boost_map, t->serial)) return;
    thread_boost_map[t->serial] = { dis, __atomic_load_n(&tt_proc_page_self()->boost, __ATOMIC_ACQUIRE) >> 1 };
}
void tt_thread_boost_erase(uint64_t serial)
{
    {
        tt::SysvScopedLock l(boost_lock);
        thread_boost_map.erase(serial);
    }
    nt_prio_erase_serial(serial);
}
/* the CPUs Windows reports: fixed at the first query (tt_ncpus follows the current affinity, which we change) */
static DWORD_PTR s_system_mask;
static DWORD_PTR system_mask(void)
{
    DWORD_PTR m = __atomic_load_n(&s_system_mask, __ATOMIC_ACQUIRE);
    if (!m) {
        int n = tt_ncpus();
        m = n >= (int)(8 * sizeof(DWORD_PTR)) ? ~(DWORD_PTR)0 : (((DWORD_PTR)1 << n) - 1);
        __atomic_store_n(&s_system_mask, m, __ATOMIC_RELEASE);
    }
    return m;
}
static DWORD_PTR process_mask(void) { DWORD_PTR m = __atomic_load_n(&proc_affinity, __ATOMIC_RELAXED); return m ? m : system_mask(); }
bool tt_process_one_cpu(void) { const DWORD_PTR m = process_mask(); return !(m & (m - 1)); }
static void set_process_mask(DWORD_PTR m)
{
    const bool one = tt_process_one_cpu();
    __atomic_store_n(&proc_affinity, m, __ATOMIC_SEQ_CST);
    if (tt_process_one_cpu() != one) { extern void tt_wait_spin_reset(void); tt_wait_spin_reset(); }
}
__attribute__((constructor)) static void process_thread_startup_init(void)
{
    /* 1 us timer slack inherited across clone()/pthread_create() by every Win32 and helper thread. In a game an EOS
     * bootstrapper started without a prctl: it counts this thread's (anticheat.cpp, tt_anticheat_name_prepare). When it
     * fails the kernel's default stays (50 us); too early for a trace */
    if (getenv("EAC_LAUNCHERDIR")) {
        int fd = tt_open_eintr("/proc/self/timerslack_ns", O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t w;
            do { w = write(fd, "1000", 4); } while (w < 0 && errno == EINTR);
            close(fd);
        }
        return;
    }
    prctl(PR_SET_TIMERSLACK, 1000UL, 0, 0, 0);
}
/* the base priority of a priority class (a thread at THREAD_PRIORITY_NORMAL) */
static LONG class_base(DWORD c)
{
    switch (c) { case 0x40: return 4; case 0x4000: return 6; case 0x8000: return 10; case 0x80: return 13; case 0x100: return 24; default: return 8; }
}
/* Process base priority (NtSetInformationProcess(ProcessBasePriority) & SetPriorityClass) and per-thread custom
 * NT dynamic priority (NtSetInformationThread(ThreadPriority)); bumped generation supersedes custom overrides. */
static pthread_mutex_t nt_prio_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uint64_t, std::pair<LONG, uint32_t>> nt_thread_prio;
static uint32_t nt_thread_prio_cnt = 0;
static std::unordered_map<uint64_t, std::pair<uint32_t, DWORD>> abs_prio_threads;   /* serial -> { prio_gen, last_class } */
static uint32_t abs_prio_cnt = 0;

static LONG page_base_priority(const tt_proc_page *p)
{
    uint32_t bp = __atomic_load_n(&p->base_prio, __ATOMIC_RELAXED);
    return bp >= 1 && bp <= 31 ? (LONG)bp : class_base(page_class(p));
}
LONG tt_process_get_base_priority(void) { return page_base_priority(tt_proc_page_self()); }
LONG tt_proc_page_base_priority(const tt_proc_page *p, DWORD *out_class)
{
    if (!p || __atomic_load_n(&p->version, __ATOMIC_ACQUIRE) != TT_PROC_PAGE_VERSION) {
        if (out_class) *out_class = 0x20;
        return 8;
    }
    if (out_class) *out_class = page_class(p);
    return page_base_priority(p);
}
LONG tt_process_base_priority_by_pid(DWORD pid, DWORD *out_class)
{
    if (!pid) { if (out_class) *out_class = 0x20; return 0; }
    if (pid == tt_self_pid()) return tt_proc_page_base_priority(tt_proc_page_self(), out_class);
    tt::KeepErrno keep_errno;
    if (out_class) *out_class = 0x20;
    if (tt_proc_stopped((pid_t)pid)) return 8;
    extern const uint64_t *tt_hbroker_vm_gen(pid_t pid);
    const uint64_t *raw = tt_hbroker_vm_gen((pid_t)pid);
    if (!raw) return 8;
    LONG bp = tt_proc_page_base_priority((const tt_proc_page *)raw, out_class);
    munmap((void *)raw, 4096);
    return bp;
}
static void page_set_base_priority(tt_proc_page *p, LONG bp)
{
    __atomic_store_n(&p->base_prio, (uint32_t)bp, __ATOMIC_RELAXED);
    __atomic_fetch_add(&p->prio_gen, 1u, __ATOMIC_RELEASE);
    if (p == tt_proc_page_self()) {
        extern void tt_proclist_set_base_priority(DWORD pid, LONG bp);
        tt_proclist_set_base_priority(0, bp);
    }
}
static void nt_prio_erase_serial(uint64_t serial)
{
    if (!__atomic_load_n(&nt_thread_prio_cnt, __ATOMIC_ACQUIRE) && !__atomic_load_n(&abs_prio_cnt, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(nt_prio_lock);
    if (nt_thread_prio.erase(serial)) __atomic_store_n(&nt_thread_prio_cnt, (uint32_t)nt_thread_prio.size(), __ATOMIC_RELEASE);
    if (abs_prio_threads.erase(serial)) __atomic_store_n(&abs_prio_cnt, (uint32_t)abs_prio_threads.size(), __ATOMIC_RELEASE);
}
static bool thread_sync_abs_prio_locked(tt_thread *t, const tt_proc_page *pg)
{
    auto it = abs_prio_threads.find(t->serial);
    if (it == abs_prio_threads.end()) return false;
    uint32_t gen = __atomic_load_n(&pg->prio_gen, __ATOMIC_ACQUIRE);
    if (it->second.first != gen) {
        DWORD c = page_class(pg);
        if (c != it->second.second) {
            LONG base = class_base(c), lo = c == 0x100 ? 16 : 1, hi = c == 0x100 ? 31 : 15;
            int tp = __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
            LONG np = base + tp;
            if (np < lo) np = lo;
            else if (np > hi) np = hi;
            __atomic_store_n(&t->priority, (int)(np - base), __ATOMIC_RELAXED);
        }
        it->second = { gen, c };
    }
    return true;
}
static void thread_sync_abs_prio(tt_thread *t)
{
    if (!t || __builtin_expect(!__atomic_load_n(&abs_prio_cnt, __ATOMIC_ACQUIRE), 1)) return;
    const tt_proc_page *pg = tt_proc_page_self();
    tt::SysvScopedLock l(nt_prio_lock);
    thread_sync_abs_prio_locked(t, pg);
}
static void thread_set_win32_priority(tt_thread *t, int p)
{
    tt::SysvScopedLock l(nt_prio_lock);
    __atomic_store_n(&t->priority, p, __ATOMIC_RELAXED);
    if (nt_thread_prio.erase(t->serial)) __atomic_store_n(&nt_thread_prio_cnt, (uint32_t)nt_thread_prio.size(), __ATOMIC_RELEASE);
    if (abs_prio_threads.erase(t->serial)) __atomic_store_n(&abs_prio_cnt, (uint32_t)abs_prio_threads.size(), __ATOMIC_RELEASE);
}
static void thread_set_abs_priority(tt_thread *t, LONG p)
{
    const tt_proc_page *pg = tt_proc_page_self();
    tt::SysvScopedLock l(nt_prio_lock);
    DWORD c = page_class(pg);
    uint32_t gen = __atomic_load_n(&pg->prio_gen, __ATOMIC_ACQUIRE);
    __atomic_store_n(&t->priority, (int)(p - class_base(c)), __ATOMIC_RELAXED);
    if (nt_thread_prio.erase(t->serial)) __atomic_store_n(&nt_thread_prio_cnt, (uint32_t)nt_thread_prio.size(), __ATOMIC_RELEASE);
    if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) && try_map_ensure_insert(abs_prio_threads, t->serial)) {
        abs_prio_threads[t->serial] = { gen, c };
        __atomic_store_n(&abs_prio_cnt, (uint32_t)abs_prio_threads.size(), __ATOMIC_RELEASE);
    }
}
static ULONG thread_get_abs_priority(tt_thread *t)
{
    const tt_proc_page *pg = tt_proc_page_self();
    if (__builtin_expect(__atomic_load_n(&abs_prio_cnt, __ATOMIC_ACQUIRE) != 0, 0)) {
        tt::SysvScopedLock l(nt_prio_lock);
        if (thread_sync_abs_prio_locked(t, pg)) {
            LONG p = class_base(page_class(pg)) + __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
            return (ULONG)(p < 1 ? 1 : p > 31 ? 31 : p);
        }
    }
    DWORD c = page_class(pg);
    int tp = __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
    LONG lo = c == 0x100 ? 16 : 1, hi = c == 0x100 ? 31 : 15, p = class_base(c) + tp;
    return (ULONG)(tp == -15 || p < lo ? lo : tp == 15 || p > hi ? hi : p);
}
void tt_thread_clear_nt_priority(tt_thread *t)
{
    if (t) nt_prio_erase_serial(t->serial);
}
void tt_thread_set_nt_priority(tt_thread *t, LONG p)
{
    if (!t) return;
    uint64_t serial = t->serial;
    uint32_t gen = __atomic_load_n(&tt_proc_page_self()->prio_gen, __ATOMIC_ACQUIRE);
    tt::SysvScopedLock l(nt_prio_lock);
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || !try_map_ensure_insert(nt_thread_prio, serial)) return;
    nt_thread_prio[serial] = { p, gen };
    __atomic_store_n(&nt_thread_prio_cnt, (uint32_t)nt_thread_prio.size(), __ATOMIC_RELEASE);
}
LONG tt_thread_get_nt_priority(tt_thread *t)
{
    if (!t) return 8;
    const tt_proc_page *pg = tt_proc_page_self();
    if (__builtin_expect(__atomic_load_n(&nt_thread_prio_cnt, __ATOMIC_ACQUIRE) != 0, 0)) {
        uint64_t serial = t->serial;
        uint32_t gen = __atomic_load_n(&pg->prio_gen, __ATOMIC_ACQUIRE);
        tt::SysvScopedLock l(nt_prio_lock);
        auto it = nt_thread_prio.find(serial);
        if (it != nt_thread_prio.end()) {
            if (it->second.second == gen) return it->second.first;
            nt_thread_prio.erase(it);
            __atomic_store_n(&nt_thread_prio_cnt, (uint32_t)nt_thread_prio.size(), __ATOMIC_RELEASE);
        }
    }
    if (__builtin_expect(__atomic_load_n(&abs_prio_cnt, __ATOMIC_ACQUIRE) != 0, 0)) {
        tt::SysvScopedLock l(nt_prio_lock);
        if (thread_sync_abs_prio_locked(t, pg)) {
            LONG p = page_base_priority(pg) + __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
            return p < 1 ? 1 : p > 31 ? 31 : p;
        }
    }
    DWORD c = page_class(pg);
    LONG bp = page_base_priority(pg);
    LONG lo = (c == 0x100 || bp >= 16) ? 16 : 1, hi = (c == 0x100 || bp >= 16) ? 31 : 15;
    int tp = __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
    LONG p = bp + tp;
    return tp == -15 || p < lo ? lo : tp == 15 || p > hi ? hi : p;
}
/* CPU sets (SetProcessDefaultCpuSets as logical indexes, 0: none; ntdll_sysinfo.cpp) are soft: they narrow the
 * hard affinity (thread mask within the process mask) but never widen it, and when they share no CPU with it
 * the hard affinity wins, as on Windows */
uint64_t tt_proc_cpu_sets;
static uint64_t thread_mask(const tt_thread *t)
{
    uint64_t m = __atomic_load_n(&t->affinity, __ATOMIC_RELAXED);
    m = m ? m & process_mask() : process_mask();
    uint64_t soft = __atomic_load_n(&t->cpu_sets, __ATOMIC_RELAXED);
    if (!soft) soft = __atomic_load_n(&tt_proc_cpu_sets, __ATOMIC_RELAXED);
    return m & soft ? m & soft : m;
}
/* the Linux processors of a Windows mask; every processor of the system: the whole startup set (also CPUs beyond the
 * 64 / 32 a processor group shows) */
static bool mask_cpus(uint64_t m, cpu_set_t *set)
{
    extern const cpu_set_t *tt_startup_affinity(void);
    if (m == system_mask()) {
        const cpu_set_t *all = tt_startup_affinity();
        if (all) *set = *all;
        return all;
    }
    CPU_ZERO(set);
    for (; m; m &= m - 1) { int c = tt_topo_cpu_id(__builtin_ctzll(m)); if (c >= 0 && c < CPU_SETSIZE) CPU_SET(c, set); }
    return CPU_COUNT(set);
}
static bool ever_pinned;   /* some thread's processors were narrowed: until then start_mask looks at nothing */
static void apply_thread(tt_thread *t)
{
    pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    if (!tid) return;                                                         /* applied when it starts (thread_trampoline) */
    tt::KeepErrno keep_errno;
    /* Windows priority/class/background/I/O-priority calls intentionally do not touch Linux nice/ioprio;
     * leave host scheduling policy to the OS / ananicy-cpp / scx_elara. */
    /* the Linux affinity is Titania's only while a Windows mask or CPU set narrows the thread: otherwise it is
     * left alone (taskset, gamemode pinning), and a thread Titania pinned goes back to the whole startup set */
    const uint64_t sys = system_mask();
    for (uint64_t m = thread_mask(t), now; ; m = now) {
        cpu_set_t set;
        const bool narrow = m && m != sys;
        if ((narrow || __atomic_load_n(&t->affinity_applied, __ATOMIC_RELAXED)) && mask_cpus(narrow ? m : sys, &set)) {
            if (narrow) __atomic_store_n(&ever_pinned, true, __ATOMIC_RELAXED);
            if (!sched_setaffinity(tid, sizeof set, &set)) __atomic_store_n(&t->affinity_applied, narrow, __ATOMIC_RELAXED);
            /* its cpuset has shrunk, or the processor went offline: the thread runs where it ran. shortcut: the caller is not told, until
             * somebody knows what Windows says of a processor that is gone */
            else TT_TRACE("affinity: Linux refuses mask %#llx for thread %d: %s\n", (unsigned long long)m, tid, strerror(errno));
        }
        if ((now = thread_mask(t)) == m) return;   /* (else somebody changed it meanwhile, and ours may have been the later call) */
    }
}
/* The calling thread takes the processors its new thread (those of the process) or process (all: the process mask goes to it
 * in its start data) shall start with, for the time of the call: so they are right from the first instruction, whoever starts
 * it, and whoever sets a mask for it then (a driver, by attribute or right after) has the last word. Bug: the first program
 * thread that needed the sound, a timer or the thread pool was a pinned one, and Titania's thread for it stayed on its busy
 * core for good. Without a pinned thread: no system call.
 * CreateThread does without: a program thread sets its own when it runs (apply_pending).
 * shortcut: a SetThreadAffinityMask for the calling thread by another one during the call reaches the new thread, too, as before;
 * to be sure of it takes a lock around every thread start */
tt_process::start_mask::start_mask(bool to_process) : process(to_process)
{
    if (__builtin_expect(!__atomic_load_n(&ever_pinned, __ATOMIC_RELAXED), 1)) return;
    t = tt_thread_has_teb() ? tt_current() : nullptr;
    uint64_t want = process ? system_mask() : process_mask();
    if (t ? !__atomic_load_n(&t->affinity_applied, __ATOMIC_RELAXED) || thread_mask(t) == want : process_mask() == want) return;
    const int e = errno;
    cpu_set_t set, own;
    /* a host thread has the processors of the process; one with others chose them itself (a driver's): left alone */
    if (t || (!sched_getaffinity(0, sizeof own, &own) && mask_cpus(process_mask(), &set) && CPU_EQUAL(&own, &set)))
        while (mask_cpus(want, &set) && !sched_setaffinity(0, sizeof set, &set)) {
            pid = getpid();
            /* the process mask may have changed since it was read: set_affinity stores it first and looks for host threads last */
            const uint64_t now = process ? want : process_mask();
            if (now == want) break;
            want = now;
        }
    errno = e;   /* (refused: it starts where the calling thread runs) */
}
void tt_process::start_mask::restore()
{
    const int e = errno;
    if (process && getpid() != pid) return;   /* fork's child: it keeps them */
    if (t) {
        __atomic_store_n(&t->affinity_applied, true, __ATOMIC_RELAXED);
        apply_thread(t);
    } else {
        cpu_set_t set;
        for (uint64_t m = process_mask(), now; ; m = now) {
            if (mask_cpus(m, &set)) sched_setaffinity(0, sizeof set, &set);
            if ((now = process_mask()) == m) break;
        }
    }
    errno = e;
}
void tt_thread_apply_affinity(tt_thread *t) { apply_thread(t); }
/* The process affinity mask covers every thread of the process: the Linux threads that are not Windows threads
 * as well (the process's original thread, which waits in main() and is what `taskset -p <pid>` and
 * /proc/<pid>/status show; Titania's service threads; threads of host libraries). Bug: SetProcessAffinityMask
 * reached only the Windows threads; the original thread and everything host code ran stayed on all CPUs.
 * Called with host_affinity_lock held, outside tt_threads_lock (win_tids are skipped: apply_thread did them). */
/* A host thread that pinned itself (a driver's worker policy) keeps its own set: only threads still on the
 * startup set, or on the set Titania gave them last, are moved. */
static pthread_mutex_t host_affinity_lock = PTHREAD_MUTEX_INITIALIZER;
static bool host_affinity_applied;
static cpu_set_t host_set;   /* what apply_host_threads set last */
static void apply_host_threads_unlocked(const cpu_set_t *startup, bool had, const cpu_set_t &last,
                                        const cpu_set_t &use, const std::vector<pid_t> &win_tids)
{
    DIR *d = opendir("/proc/self/task");
    if (!d) { sched_setaffinity(getpid(), sizeof use, &use); return; }   /* at least the original thread */
    while (struct dirent *e = readdir(d)) {
        pid_t tid = (pid_t)atoi(e->d_name);
        if (tid <= 0) continue;
        bool windows = false;
        for (pid_t wt : win_tids) if (wt == tid) { windows = true; break; }
        if (windows) continue;
        cpu_set_t cur;
        if (sched_getaffinity(tid, sizeof cur, &cur)) continue;
        bool ours = (had && CPU_EQUAL(&cur, &last)) || (startup && CPU_EQUAL(&cur, startup));
        if (ours) sched_setaffinity(tid, sizeof use, &use);
    }
    closedir(d);
}
static tt_thread *thread_of(HANDLE h, tt::Ref &ref) { return thread_from_handle(h, ref); }
static tt_thread *thread_of_rights(HANDLE h, tt::Ref &ref, DWORD *rights)
{
    *rights = 0;
    if (h == (HANDLE)(LONG_PTR)-2) return tt_current();
    ref = tt_ref_rights(h, TT_OBJ_THREAD, rights);
    return ref ? ref->u.thread.t : NULL;
}
static bool proc_of_rights(HANDLE h, tt::Ref &ref, DWORD *rights, bool *self)
{
    *rights = 0;
    if (h == (HANDLE)(LONG_PTR)-1) { *self = true; return true; }
    ref = tt_ref_rights(h, TT_OBJ_PROCESS, rights);
    if (!ref) { *self = false; return false; }
    *self = tt_process_is_self(ref.get());
    return true;
}
extern DWORD tt_spawn_pid(HANDLE h);
/* whatever the handle's rights (bug: by GetProcessId, which needs a query right) */
static bool is_current_process(HANDLE h) { return h == (HANDLE)(LONG_PTR)-1 || tt_spawn_pid(h) == (DWORD)getpid(); }
/* another process's setting (ntdll.cpp tt_process_info_remote: through its handle broker); its Win32 error */
extern LONG tt_process_info_remote(HANDLE h, bool set, int cls, uint8_t d[24], bool *reached);
/* Windows kernelbase!SetPriorityClass extracts the first matching priority class bit, ignoring extra bits */
static DWORD decode_priority_class(DWORD c)
{
    if (c & 0x40u) return 0x40u;
    if (c & 0x4000u) return 0x4000u;
    if (c & 0x20u) return 0x20u;
    if (c & 0x8000u) return 0x8000u;
    if (c & 0x80u) return 0x80u;
    if (c & 0x100u) return 0x100u;
    return 0;
}
/* the priority class of a new process of ours (CreateProcess's flags): without one IDLE and BELOW_NORMAL are inherited, else NORMAL */
DWORD tt_spawn_priority_class(DWORD flags)
{
    extern bool tt_privilege_held(DWORD luid);
    const DWORD c = decode_priority_class(flags), own = page_class(tt_proc_page_self());
    if (!c) return own == 0x40 || own == 0x4000 ? own : 0x20;
    return c == 0x100 && !tt_privilege_held(14) ? 0x80 : c;   /* (as SetPriorityClass) */
}
static void set_affinity(DWORD_PTR m)
{
    tt::KeepErrno keep_errno;
    extern const cpu_set_t *tt_startup_affinity(void);
    const cpu_set_t *startup = tt_startup_affinity();
    bool do_host = false, had = false;
    cpu_set_t last = {}, use = {};
    std::vector<pid_t> win_tids;
    (void)tt::try_vec_grow(win_tids, 64);
    pthread_mutex_lock(&host_affinity_lock);
    {
        tt::SysvScopedWrLock wlk(tt_threads_lock);
        set_process_mask(m);
        had = host_affinity_applied;
        for (tt_thread *t = tt_threads; t; t = t->next) {
            t->affinity = m;
            if (had) __atomic_store_n(&t->affinity_applied, true, __ATOMIC_RELAXED);   /* (also one that is just starting, with the old set) */
            apply_thread(t);   /* Windows: every thread gets the mask */
            pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
            if (tid > 0 && tt::try_vec_grow(win_tids, win_tids.size() + 1)) win_tids.push_back(tid);
        }
        uint64_t pm = process_mask();
        last = host_set;
        if (pm != system_mask()) {
            if (mask_cpus(pm, &use)) { __atomic_store_n(&ever_pinned, true, __ATOMIC_RELAXED); host_affinity_applied = true; host_set = use; do_host = true; }
        } else if (had && startup) {
            use = *startup;
            host_affinity_applied = false;
            do_host = true;
        }
    }
    if (do_host) apply_host_threads_unlocked(startup, had, last, use, win_tids);
    pthread_mutex_unlock(&host_affinity_lock);
}
void tt_process::apply_pending(tt_thread *t) { if (t->affinity || t->cpu_sets || t->affinity_applied || proc_affinity || tt_proc_cpu_sets) apply_thread(t); }
/* t was started by creator, which had all processors when t was made. Another thread may have pinned it since, and t inherited that
 * (bug: it stayed on that one processor for good) */
void tt_process::thread_started(tt_thread *t, const tt_thread *creator)
{
    if (__builtin_expect(!__atomic_load_n(&ever_pinned, __ATOMIC_RELAXED), 1)) return;
    if (!__atomic_load_n(&creator->affinity_applied, __ATOMIC_RELAXED) && thread_mask(creator) == system_mask()) return;
    __atomic_store_n(&t->affinity_applied, true, __ATOMIC_SEQ_CST);   /* before the look at its id: either it sees this or we see the id */
    if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) apply_thread(t);
}
static const DWORD nt_classes[7] = { 0, 0x40, 0x20, 0x80, 0x100, 0x4000, 0x8000 };   /* PROCESS_PRIORITY_CLASS_* */
BOOL tt_set_thread_priority_local(HANDLE h, int p)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    if (!t) {
        if (href && tt_thread_obj_remote(href.get())) {
            if (!tt_rights_any(rights, 0x420u /* THREAD_SET_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
            if (p == 0x10000 || p == 0x20000) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
            if (!(p == -15 || p == 15 || (p >= -2 && p <= 2))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            int32_t v = p;
            std::string d((const char *)&v, sizeof v);
            if (LONG st = tt_rthread_value(href.get(), true, 3, d)) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
            return TRUE;
        }
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!tt_rights_any(rights, 0x420u /* THREAD_SET_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (p == 0x10000 || p == 0x20000) {                                       /* THREAD_MODE_BACKGROUND_BEGIN/END: the current thread only */
        if (t != tt_current()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        bool begin = p == 0x10000;
        if (t->background == begin) { tt_set_last_error(begin ? 400 /* THREAD_MODE_ALREADY_BACKGROUND */ : 401 /* THREAD_MODE_NOT_BACKGROUND */); return FALSE; }
        t->background = begin;
        return TRUE;
    }
    if (!(p == -15 || p == 15 || (p >= -2 && p <= 2))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    thread_set_win32_priority(t, p);
    return TRUE;
}
static __attribute__((noinline)) BOOL set_thread_priority_via_nt(void *fn, HANDLE h, int p)
{
    if (p == 0x10000 || p == 0x20000) return tt_set_thread_priority_local(h, p);
    if (!(p == -15 || p == 15 || (p >= -2 && p <= 2))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::GuestScratch<LONG> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    *sc.get() = (p == 15) ? 16 : (p == -15) ? -16 : p;
    NTSTATUS st = tt_hooked_nt(fn, h, 3 /* ThreadBasePriority */, sc.get(), (ULONG)sizeof(LONG));
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetThreadPriority(HANDLE h, int p)
{
    static void *s_sit;
    if (void *fn = tt_ntdll_hooked(&s_sit, "NtSetInformationThread")) return set_thread_priority_via_nt(fn, h, p);
    return tt_set_thread_priority_local(h, p);
}
extern WINAPI bool tt_handle_peek_thread_prio_ms(HANDLE h, int *prio_out);   /* sync.cpp */
static WINAPI __attribute__((noinline, cold)) int get_thread_priority_slow_ms(HANDLE h)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    if (!t) {
        if (href && tt_thread_obj_remote(href.get())) {
            if (!tt_rights_any(rights, 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0x7FFFFFFF; }
            std::string d;
            if (LONG st = tt_rthread_value(href.get(), false, 3, d)) { tt_set_last_nt_error((NTSTATUS)st); return 0x7FFFFFFF; }
            if (d.size() != sizeof(int32_t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0x7FFFFFFF; }
            int32_t v = 0; memcpy(&v, d.data(), sizeof v);
            return v;
        }
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0x7FFFFFFF; /* THREAD_PRIORITY_ERROR_RETURN */
    }
    if (!tt_rights_any(rights, 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0x7FFFFFFF; }
    thread_sync_abs_prio(t);
    return __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
}
static WINAPI __attribute__((no_stack_protector)) int tt_GetThreadPriority(HANDLE h)
{
    if (__builtin_expect(!__atomic_load_n(&abs_prio_cnt, __ATOMIC_ACQUIRE), 1)) {
        if (h == (HANDLE)(LONG_PTR)-2) {
            tt_thread *me = tt_current();
            if (__builtin_expect(me != nullptr, 1))
                return __atomic_load_n(&me->priority, __ATOMIC_RELAXED);
        }
        int prio = 0;
        if (__builtin_expect(tt_handle_peek_thread_prio_ms(h, &prio), 1))
            return prio;
    }
    return get_thread_priority_slow_ms(h);
}
static WINAPI BOOL tt_SetThreadPriorityBoost(HANDLE h, BOOL b)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && href->type == TT_OBJ_THREAD && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x20u /* THREAD_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (remote) {
        extern bool tt_rthread_boost(tt_object *t, DWORD arg, DWORD *out);
        DWORD v;
        return tt_rthread_boost(href.get(), 2u | (b != 0), &v);
    }
    thread_boost_set(t, b != 0);
    return TRUE;
}
static BOOL set_priority_class_local(HANDLE h, DWORD c)
{
    extern bool tt_privilege_held(DWORD luid);
    tt::Ref o; DWORD rights = 0; bool self = false;
    if (!proc_of_rights(h, o, &rights, &self)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x200 /* PROCESS_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!self) {   /* another process: set there (its threads follow), with this caller's rights */
        DWORD dc = decode_priority_class(c);
        if (!dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* (background mode: the current process only) */
        if (dc == 0x100 && !tt_privilege_held(14)) dc = 0x80;
        c = dc;
        uint8_t d[24] = {}; memcpy(d, &c, 4);
        bool reached; LONG st = tt_process_info_remote(h, true, 18, d, &reached);
        if (reached && st == (LONG)0xC0000061 && c == 0x100) {   /* the target's check (L1 of review 248): HIGH, as without the privilege */
            c = 0x80; memcpy(d, &c, 4);
            st = tt_process_info_remote(h, true, 18, d, &reached);
        }
        if (!reached) return TRUE;   /* non-Titania target: do not alter host nice */
        if (st) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        return TRUE;
    }
    if (c == 0x100000 || c == 0x200000) {                                    /* PROCESS_MODE_BACKGROUND_BEGIN/END */
        bool begin = c == 0x100000;
        if (proc_background == begin) { tt_set_last_error(begin ? 402 /* PROCESS_MODE_ALREADY_BACKGROUND */ : 403 /* PROCESS_MODE_NOT_BACKGROUND */); return FALSE; }
        proc_background = begin;
    } else if (DWORD dc = decode_priority_class(c)) {
        if (dc == 0x100) {
            /* REALTIME_PRIORITY_CLASS needs SeIncreaseBasePriorityPrivilege; without it Windows silently gives HIGH and
             * reports HIGH (kernel32 enables the privilege when the token holds it) */
            dc = tt_privilege_held(14) ? 0x100u : 0x80u;
        }
        uint8_t d[24] = {}; memcpy(d, &dc, 4);
        tt_proc_page_info(tt_proc_page_self(), true, 18, d, ~0u);
    } else { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static __attribute__((noinline)) BOOL set_priority_class_via_nt(void *fn, HANDLE h, DWORD c)
{
    if (c == 0x100000 || c == 0x200000) return set_priority_class_local(h, c);
    DWORD dc = decode_priority_class(c);
    if (!dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint8_t cls_id = 2;
    for (int i = 1; i < 7; i++) if (nt_classes[i] == dc) { cls_id = (uint8_t)i; break; }
    struct ppc_t { uint8_t fg, cls; };
    tt::GuestScratch<ppc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    sc->fg = 0; sc->cls = cls_id;
    NTSTATUS st = tt_hooked_nt(fn, h, 18 /* ProcessPriorityClass */, sc.get(), (ULONG)2);
    if (st == (NTSTATUS)0xC0000061 && cls_id == 4) {
        sc->cls = 3;
        st = tt_hooked_nt(fn, h, 18 /* ProcessPriorityClass */, sc.get(), (ULONG)2);
    }
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetPriorityClass(HANDLE h, DWORD c)
{
    static void *s_sip;
    if (void *fn = tt_ntdll_hooked(&s_sip, "NtSetInformationProcess")) return set_priority_class_via_nt(fn, h, c);
    return set_priority_class_local(h, c);
}
/* another process's priority class (its rights checked); one that does not answer: NORMAL */
static DWORD remote_class(HANDLE h)
{
    uint8_t d[24] = {}; bool reached; DWORD c = 0x20;
    if (!tt_process_info_remote(h, false, 18, d, &reached) && reached) memcpy(&c, d, 4);
    return class_ok(c) ? c : 0x20;
}
static __attribute__((noinline)) DWORD get_priority_class_via_nt(void *fn, HANDLE h)
{
    struct ppc_t { uint8_t fg, cls; };
    tt::GuestScratch<ppc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    NTSTATUS st = tt_hooked_nt(fn, h, 18 /* ProcessPriorityClass */, sc.get(), (ULONG)2, (ULONG *)NULL);
    if (st < 0) { tt_set_last_nt_error(st); return 0; }
    return (sc->cls >= 1 && sc->cls < 7) ? nt_classes[sc->cls] : 0x20u;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_priority_class_slow_ms(HANDLE h)
{
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) return get_priority_class_via_nt(fn, h);
    tt::Ref o; DWORD rights = 0; bool self = false;
    if (!proc_of_rights(h, o, &rights, &self)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
    if (self) return page_class(tt_proc_page_self());
    return remote_class(h);
}
static WINAPI TT_NOSP DWORD tt_GetPriorityClass(HANDLE h)
{
    if (__builtin_expect(!__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) && h == (HANDLE)(LONG_PTR)-1, 1)) {
        if (tt_proc_page *p = __atomic_load_n(&tt_proc_page_ptr, __ATOMIC_ACQUIRE))
            return page_class(p);
    }
    return get_priority_class_slow_ms(h);
}
LONG tt_thread_set_affinity(tt_thread *t, ULONG_PTR m)
{
    ULONG_PTR pm = process_mask();
    ULONG_PTR eff = m & pm;
    if (!eff) return (LONG)0xC000000D; /* STATUS_INVALID_PARAMETER */
    tt::SysvScopedWrLock wlk(tt_threads_lock);
    __atomic_store_n(&t->affinity, eff, __ATOMIC_RELAXED);
    if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) apply_thread(t);
    return 0;
}
ULONG_PTR tt_thread_get_affinity(const tt_thread *t)
{
    ULONG_PTR pm = process_mask();
    return (t && (t->affinity & pm)) ? (t->affinity & pm) : pm;
}
static __attribute__((noinline)) DWORD_PTR set_thread_affinity_via_nt(void *fn, HANDLE h, DWORD_PTR m)
{
    DWORD_PTR prev = 0;
    {
        tt::Ref href;
        if (tt_thread *t = thread_of(h, href)) prev = tt_thread_get_affinity(t);
    }
    tt::GuestScratch<ULONG_PTR> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    *sc.get() = m;
    NTSTATUS st = tt_hooked_nt(fn, h, 4 /* ThreadAffinityMask */, sc.get(), (ULONG)sizeof(ULONG_PTR));
    if (st < 0) { tt_set_last_nt_error(st); return 0; }
    return prev ? prev : process_mask();
}
static WINAPI DWORD_PTR tt_SetThreadAffinityMask(HANDLE h, DWORD_PTR m)
{
    static void *s_sit;
    if (void *fn = tt_ntdll_hooked(&s_sit, "NtSetInformationThread")) return set_thread_affinity_via_nt(fn, h, m);
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    if (!t) {
        if (href && tt_thread_obj_remote(href.get())) {
            if (!tt_rights_any(rights, 0x20u /* THREAD_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
            uint64_t m64 = (uint64_t)m;
            std::string d((const char *)&m64, sizeof m64);
            if (LONG st = tt_rthread_value(href.get(), true, 4, d)) { tt_set_last_nt_error((NTSTATUS)st); return 0; }
            if (d.size() != sizeof(uint64_t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
            uint64_t prev = 0; memcpy(&prev, d.data(), sizeof prev);
            return (DWORD_PTR)(prev & system_mask());
        }
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if (!tt_rights_any(rights, 0x20u /* THREAD_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
    DWORD_PTR pm = process_mask();
    if ((m & ~pm) && (uint32_t)m == ~0u) m = pm;   /* Vista+: low 32 bits all-ones requests all process CPUs */
    if (!m || (m & ~pm)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    DWORD_PTR prev = 0;
    {
        tt::SysvScopedWrLock wlk(tt_threads_lock);
        DWORD_PTR cur = __atomic_load_n(&t->affinity, __ATOMIC_RELAXED);
        prev = cur ? cur : pm;
        __atomic_store_n(&t->affinity, m, __ATOMIC_RELAXED);
        if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) apply_thread(t);
    }
    return prev;
}
/* one processor group (0) holds every CPU. Unlike SetThreadAffinityMask the mask may leave the process's: the
 * process then spans the whole group again (Windows). Another group, CPUs it does not have or non-zero Reserved:
 * ERROR_INVALID_PARAMETER; a zero mask: the process's mask */
struct GROUP_AFFINITY_ { ULONG_PTR Mask; WORD Group; WORD Reserved[3]; };
static WINAPI BOOL tt_GetThreadGroupAffinity(HANDLE h, GROUP_AFFINITY_ *ga)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
#ifdef __x86_64__
    /* Win11 26100 x64: NULL is an access fault like any bad pointer; WoW64 rejects NULL as a parameter first */
    if (!ga || !tt_mem_writable(ga, sizeof *ga)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
#else
    if (!ga) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(ga, sizeof *ga)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
#endif
    if (!tt_rights_any(rights, 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!t) {
        std::string d;
        if (LONG st = tt_rthread_value(href.get(), false, 30, d)) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        if (d.size() != sizeof(uint64_t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        uint64_t m64 = 0; memcpy(&m64, d.data(), sizeof m64);
        GROUP_AFFINITY_ out = {};
        out.Mask = (ULONG_PTR)(m64 & system_mask());
        if (!tt_mem_writable(ga, sizeof *ga) || !tt_poke_copy(ga, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    GROUP_AFFINITY_ out = {};
    out.Mask = tt_thread_get_affinity(t);
    if (!tt_mem_writable(ga, sizeof *ga) || !tt_poke_copy(ga, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetThreadGroupAffinity(HANDLE h, const GROUP_AFFINITY_ *ga, GROUP_AFFINITY_ *prev)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    GROUP_AFFINITY_ in = {};
    if (!ga || !tt_peek_copy(&in, ga, sizeof in) || (prev && !tt_mem_writable(prev, sizeof *prev))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (in.Group || in.Reserved[0] || in.Reserved[1] || in.Reserved[2] || (in.Mask & ~system_mask())) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_rights_any(rights, 0x20u /* THREAD_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!t) {
        uint64_t m64 = (uint64_t)in.Mask;
        std::string d((const char *)&m64, sizeof m64);
        if (LONG st = tt_rthread_value(href.get(), true, 30, d)) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        if (prev) {
            uint64_t pm64 = 0;
            if (d.size() == sizeof pm64) memcpy(&pm64, d.data(), sizeof pm64);
            GROUP_AFFINITY_ out = {};
            out.Mask = (ULONG_PTR)(pm64 & system_mask());
            if (!tt_mem_writable(prev, sizeof *prev) || !tt_poke_copy(prev, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        }
        return TRUE;
    }
    DWORD_PTR mask = in.Mask;
    if (prev) {
        GROUP_AFFINITY_ out = {};
        out.Mask = tt_thread_get_affinity(t);
        if (!tt_mem_writable(prev, sizeof *prev) || !tt_poke_copy(prev, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    {
        tt::SysvScopedWrLock wlk(tt_threads_lock);
        if (mask & ~process_mask()) set_process_mask(0);   /* every CPU of the group */
        __atomic_store_n(&t->affinity, mask ? mask : process_mask(), __ATOMIC_RELAXED);
        if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) apply_thread(t);
    }
    return TRUE;
}
static WINAPI BOOL tt_SetProcessAffinityMask(HANDLE h, DWORD_PTR m)
{
    tt::Ref o; DWORD rights = 0; bool self = false;
    if (!proc_of_rights(h, o, &rights, &self)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x200 /* PROCESS_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!m || (m & ~system_mask())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!self) {   /* another process: set there (a process that does not answer: ERROR_ACCESS_DENIED) */
        uint8_t d[24] = {}; uint64_t m64 = m; memcpy(d, &m64, 8);
        bool reached; LONG st = tt_process_info_remote(h, true, 21, d, &reached);
        if (st) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        return TRUE;
    }
    set_affinity(m);
    return TRUE;
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static BOOL write_proc_affinity_out(DWORD_PTR *pm, DWORD_PTR *sm, DWORD_PTR proc, DWORD_PTR sys)
{
    if (!pm || !sm) { tt_raise_av(true, nullptr); return FALSE; }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(pm, sizeof *pm, &pst)) { tt_raise_guest_fault(true); return FALSE; }
    if (!tt_probe_write_range(sm, sizeof *sm, &pst)) { tt_raise_guest_fault(true); return FALSE; }
    if (!tt_poke_copy(pm, &proc, sizeof proc)) { tt_raise_guest_fault(true); return FALSE; }
    if (!tt_poke_copy(sm, &sys, sizeof sys)) { tt_raise_guest_fault(true); return FALSE; }
    return TRUE;
}
static __attribute__((noinline)) BOOL get_proc_affinity_via_nt(void *fn, HANDLE h, DWORD_PTR *pm, DWORD_PTR *sm)
{
    struct pbi_t { LONG ExitStatus; void *PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; ULONG_PTR UniqueProcessId, InheritedFromUniqueProcessId; };
    static_assert(sizeof(pbi_t) == (TT_64 ? 48 : 24), "PROCESS_BASIC_INFORMATION");
    ULONG_PTR aff = 0;
    {
        tt::GuestScratch<pbi_t> sc;
        if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt::UnwindUndo sc_undo(sc.heap ? (void *)sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        NTSTATUS st = tt_hooked_nt(fn, h, 0 /* ProcessBasicInformation */, sc.get(), (ULONG)sizeof(pbi_t), (ULONG *)NULL);
        sc_undo.end();
        if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
        aff = sc->AffinityMask;
    }
    DWORD_PTR sys = system_mask();
    DWORD_PTR proc = (aff & sys) ? (aff & sys) : sys;
    return write_proc_affinity_out(pm, sm, proc, sys);
}
static WINAPI __attribute__((noinline, cold)) BOOL get_proc_affinity_slow_ms(HANDLE h, DWORD_PTR *pm, DWORD_PTR *sm)
{
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) return get_proc_affinity_via_nt(fn, h, pm, sm);
    DWORD_PTR sys = system_mask();
    DWORD_PTR proc = sys;
    {
        tt::Ref o; DWORD rights = 0; bool self = false;
        if (!proc_of_rights(h, o, &rights, &self)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        if (self) {
            proc = process_mask();
        } else {
            uint8_t d[24] = {}; bool reached; uint64_t m64 = 0;
            if (!tt_process_info_remote(h, false, 21, d, &reached) && reached) memcpy(&m64, d, 8);
            if ((DWORD_PTR)m64 & sys) proc = (DWORD_PTR)m64 & sys;   /* (what this runtime can name of it) */
        }
    }
    /* Win11 26100 kernelbase!GetProcessAffinityMask writes *pm and *sm directly after NtQueryInformationProcess, raising AV on bad pointers. */
    return write_proc_affinity_out(pm, sm, proc, sys);
}
static WINAPI TT_NOSP BOOL tt_GetProcessAffinityMask(HANDLE h, DWORD_PTR *pm, DWORD_PTR *sm)
{
    DWORD_PTR sys = __atomic_load_n(&s_system_mask, __ATOMIC_ACQUIRE);
    if (__builtin_expect(sys != 0 && !__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) &&
                         h == (HANDLE)(LONG_PTR)-1 && pm != nullptr && sm != nullptr, 1)) {
        NTSTATUS pst = 0;
        DWORD_PTR m = __atomic_load_n(&proc_affinity, __ATOMIC_RELAXED);
        DWORD_PTR proc = m ? m : sys;
        if (__builtin_expect(tt_probe_write_range(pm, sizeof *pm, &pst) &&
                             tt_probe_write_range(sm, sizeof *sm, &pst) &&
                             tt_poke_copy(pm, &proc, sizeof proc) &&
                             tt_poke_copy(sm, &sys, sizeof sys), 1))
            return TRUE;
        tt_raise_guest_fault(true);
        return FALSE;
    }
    return get_proc_affinity_slow_ms(h, pm, sm);
}
/* Windows yields only when another thread is ready to run (on this processor for SwitchToThread):
 * otherwise NtYieldExecution returns STATUS_NO_YIELD_PERFORMED and SwitchToThread FALSE.
 * sched_yield always returns 0. A yield that switched comes back after at least two context
 * switches and the other thread's run, a yield that found nobody after ~0.15 us, so the time it took
 * tells them apart (two vDSO clock reads, ~40 ns; counting context switches with getrusage was
 * exact but doubled the cost of the spin-yield loops runtimes like ConcRT run while idle). A yield
 * that was only delayed by an interrupt past the threshold reports TRUE, the harmless direction. */
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_thread_has_teb_ms(void)
{
    return tt_process::bound_thread != NULL;
}
#ifdef __x86_64__
extern "C" {
WINAPI uint64_t tt_qpc_fast_100ns(void);
WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
}
#endif
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_yield_ms(void)
{
#ifdef __x86_64__
    uint64_t a = tt_qpc_fast_100ns();
    tt_host_syscall3_ms(SYS_sched_yield, 0, 0, 0);
    uint64_t b = tt_qpc_fast_100ns();
    return (int64_t)(b - a) >= 15;   /* >= 1500 ns */
#else
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    sched_yield();   /* libc's: Syscall User Dispatch catches a system call made here with SIGSYS, which took longer than the limit below */
    clock_gettime(CLOCK_MONOTONIC, &b);
    int64_t ns = (int64_t)(b.tv_sec - a.tv_sec) * 1000000000 + (b.tv_nsec - a.tv_nsec);
    return ns >= 1500;
#endif
}
bool tt_yield(void) { return tt_yield_ms(); }
static WINAPI __attribute__((no_stack_protector)) BOOL tt_SwitchToThread(void) { return tt_yield_ms(); }
/* Linux CPU -> the program's number (bug: Linux' own number, past the processors a program on part of them is told) */
extern "C" { extern BYTE tt_cpu_index[4096]; }   /* kernel32_sysinfo.cpp */
#ifdef __x86_64__
static int rdtscp_cpu_state;   /* 0 = unchecked, 1 = RDTSCP supported, -1 = fallback to sched_getcpu */
static WINAPI __attribute__((noinline, cold)) DWORD get_cpu_fallback_ms(void)
{
    int st = __atomic_load_n(&rdtscp_cpu_state, __ATOMIC_ACQUIRE);
    if (st == 0) {
        uint32_t eax_ = 0x80000000u, ebx_ = 0, ecx_ = 0, edx_ = 0;
        __asm__ volatile("cpuid" : "+a"(eax_), "=b"(ebx_), "+c"(ecx_), "=d"(edx_));
        if (eax_ >= 0x80000001u) {
            eax_ = 0x80000001u; ecx_ = 0;
            __asm__ volatile("cpuid" : "+a"(eax_), "=b"(ebx_), "+c"(ecx_), "=d"(edx_));
            st = (edx_ & (1u << 27)) ? 1 : -1;
        } else {
            st = -1;
        }
        __atomic_store_n(&rdtscp_cpu_state, st, __ATOMIC_RELEASE);
    }
    if (st > 0) {
        uint32_t a_, d_, c_;
        __asm__ volatile("rdtscp" : "=a"(a_), "=d"(d_), "=c"(c_));
        return tt_cpu_index[c_ & 0xFFFu];
    }
    int c = sched_getcpu();
    return c < 0 ? 0 : tt_cpu_index[c & 0xFFF];
}
#endif
extern "C" WINAPI __attribute__((no_stack_protector)) DWORD tt_current_cpu_rdtscp_ms(void)
{
#ifdef __x86_64__
    if (__builtin_expect(__atomic_load_n(&rdtscp_cpu_state, __ATOMIC_RELAXED) > 0, 1)) {
        uint32_t a_, d_, c_;
        __asm__ volatile("rdtscp" : "=a"(a_), "=d"(d_), "=c"(c_));
        return tt_cpu_index[c_ & 0xFFFu];
    }
    return get_cpu_fallback_ms();
#else
    int c = sched_getcpu();
    return c < 0 ? 0 : tt_cpu_index[c & 0xFFF];
#endif
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_GetCurrentProcessorNumber(void)
{
    return tt_current_cpu_rdtscp_ms();
}
/* descriptions are kept per thread (GetThreadDescription) and become the host thread name
 * (15 characters: what tools like top and gdb show) */
static pthread_mutex_t desc_lock = PTHREAD_MUTEX_INITIALIZER;
/* the thread a handle with one of the rights `want` names, or NULL with the HRESULT_FROM_NT error Windows returns;
 * NULL and 0: a thread of another process, o (bug: callers returned that 0 as success, with a NULL name) */
static tt_thread *desc_thread(HANDLE h, DWORD want, tt::Ref &o, LONG *hr)
{
    if (h == (HANDLE)(LONG_PTR)-2) return tt_current();
    if (h == (HANDLE)(LONG_PTR)-1) { *hr = (LONG)0xD0000024; return NULL; }                /* the current process */
    DWORD rights = 0;
    o = tt_ref_rights(h, 0, &rights);
    if (!o) { *hr = (LONG)0xD0000008; return NULL; }                                       /* STATUS_INVALID_HANDLE */
    if (o->type != TT_OBJ_THREAD) { *hr = (LONG)0xD0000024; return NULL; }                 /* STATUS_OBJECT_TYPE_MISMATCH */
    if (!tt_rights_any(rights, want)) { *hr = (LONG)0xD0000022; return NULL; }             /* STATUS_ACCESS_DENIED */
    if (!o->u.thread.t && !tt_thread_obj_remote(o.get())) *hr = (LONG)0xD0000008;
    return o->u.thread.t;
}
/* both return HRESULT_FROM_NT(NtSetInformationThread's status): success is 0x10000000 (FACILITY_NT_BIT), not S_OK */
constexpr LONG S_OK_NT = 0x10000000;
static __attribute__((noinline, cold)) void trace_thread_name(tt_thread *t, const WCHAR *d, size_t n)
{
    std::string u8 = tt_u16_to_utf8(d, n);
    TT_TRACE("thread name tid=%u: %s\n", t ? (unsigned)tt_thread_id(t) : 0u, u8.c_str());
}
/* t->description layout (malloc'd; only process_thread.cpp reads it, process.cpp only free()s it):
 *   [0..1]: uint32_t char count (preserves embedded NULs per Win11 ThreadNameInformation S123-NFP-19)
 *   [2..2+n]: n WCHARs + trailing NUL at [2+n] */
static inline size_t desc_len(const WCHAR *d)
{
    if (!d) return 0;
    uint32_t n = 0;
    memcpy(&n, d, sizeof n);
    return n;
}
static inline const WCHAR *desc_chars(const WCHAR *d) { return d + 2; }
/* (also on the broker's thread, for another process: no TEB) */
static LONG set_description(tt_thread *t, const WCHAR *d, size_t n)
{
    tt::KeepErrno keep_errno;
    if (n > 0x7FFFu) n = 0x7FFFu;   /* UNICODE_STRING::Length max = 0xFFFE bytes */
    WCHAR *copy = (WCHAR *)malloc((n + 3) * sizeof(WCHAR));
    if (!copy) return (LONG)0xD0000017;   /* HRESULT_FROM_NT(STATUS_NO_MEMORY) */
    uint32_t n32 = (uint32_t)n;
    memcpy(copy, &n32, sizeof n32);
    if (n) memcpy(copy + 2, d, n * sizeof(WCHAR));
    copy[2 + n] = 0;
    if (__builtin_expect(tt_debug, 0))
        trace_thread_name(t, copy + 2, n);
    /* Convert to UTF-8 while copy is still thread-private (another thread can swap & free t->description once published). */
    char *s = !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) ? tt_w2u(copy + 2, -1) : nullptr;
    pthread_mutex_lock(&desc_lock);
    WCHAR *old = t->description; t->description = copy;
    pthread_mutex_unlock(&desc_lock);
    free(old);
    /* Set Linux thread comm without touching t->pthread (reap_threads may join and free it concurrently). */
    if (s) {
        if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            size_t slen = strlen(s);
            if (slen > 15) { s[15] = 0; slen = 15; }
            if (tt_thread_has_teb() && t == tt_current()) {
                prctl(PR_SET_NAME, s, 0, 0, 0);
            } else {
                pid_t tid = (pid_t)tt_thread_id(t);
                if (tid > 0 && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
                    char path[64];
                    snprintf(path, sizeof path, "/proc/self/task/%d/comm", (int)tid);
                    int fd = tt_open_eintr(path, O_WRONLY | O_CLOEXEC);
                    if (fd >= 0) {
                        ssize_t w;
                        do { w = write(fd, s, slen + 1); } while (w < 0 && errno == EINTR);
                        close(fd);
                    }
                }
            }
        }
        free(s);
    }
    return S_OK_NT;
}
/* a NULL description clears it (Windows) */
LONG tt_set_thread_description_local_n(HANDLE h, const WCHAR *d, size_t n)
{
    tt::Ref o; LONG hr = 0;
    tt_thread *t = desc_thread(h, 0x420u /* THREAD_SET_(LIMITED_)INFORMATION */, o, &hr);
    if (hr) return hr;
    static const WCHAR empty[1] = { 0 };
    if (!d) { d = empty; n = 0; }
    if (t) return set_description(t, d, n);
    if (n * 2 > TT_RT_MAX) return (LONG)0xD0000106;   /* STATUS_NAME_TOO_LONG: RtlInitUnicodeStringEx's */
    std::string s((const char *)d, n * 2);
    return tt_rthread_value(o.get(), true, TT_RT_NAME, s) | S_OK_NT;
}
LONG tt_set_thread_description_local(HANDLE h, LPCWSTR d)
{
    return tt_set_thread_description_local_n(h, d, d ? tt_wcslen(d) : 0);
}
static __attribute__((noinline)) LONG set_thread_desc_via_nt(void *fn, HANDLE h, LPCWSTR d)
{
    tt::GuestScratch<UNICODE_STRING> sc;
    if (!sc) return (LONG)0xD0000017;
    if (d) {
        size_t n = tt_wcslen(d);
        if (n > 0x7FFEu) n = 0x7FFEu;
        sc->Length = (USHORT)(n * 2u);
        sc->MaximumLength = (USHORT)((n + 1u) * 2u);
        sc->Buffer = (WCHAR *)d;
    } else {
        sc->Length = sc->MaximumLength = 0;
        sc->Buffer = NULL;
    }
    NTSTATUS st = tt_hooked_nt(fn, h, 38 /* ThreadNameInformation */, sc.get(), (ULONG)sizeof(UNICODE_STRING));
    return (LONG)((ULONG)st | 0x10000000u);
}
static WINAPI LONG tt_SetThreadDescription(HANDLE h, LPCWSTR d)
{
    static void *s_sit;
    if (void *fn = tt_ntdll_hooked(&s_sit, "NtSetInformationThread")) return set_thread_desc_via_nt(fn, h, d);
    return tt_set_thread_description_local(h, d);
}
/* the caller frees it with LocalFree. Windows gives the buffer it queried into, with room for 64 characters: LocalSize is
 * 146 (138 in 32-bit programs) for a short name (sweep161) */
static WCHAR *desc_alloc(size_t n) { return (WCHAR *)tt_local_alloc(sizeof(UNICODE_STRING) + (std::max<size_t>(n, 64) + 1) * 2, false); }
static __attribute__((noinline)) LONG get_thread_desc_via_nt(void *fn, HANDLE h, WCHAR **out)
{
    if (!out) { tt_raise_av(true, out); return (LONG)0x80070057; }   /* (sweep161 Get.NULL_pointer) */
    WCHAR *zero = NULL;
    if (!tt_poke_copy(out, &zero, sizeof zero)) { tt_raise_guest_fault(true); return (LONG)0x80070057; }
    ULONG cap = (ULONG)sizeof(UNICODE_STRING) + 256u;
    uint8_t *qbuf = nullptr;
    NTSTATUS st = 0;
    {
        tt::GuestScratch<ULONG> ret_len;
        if (!ret_len) return (LONG)0x8007000E;
        tt::UnwindUndo ret_undo(ret_len.heap ? (void *)ret_len.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        qbuf = (uint8_t *)tt_heap_alloc(cap, true);
        if (!qbuf) return (LONG)0x8007000E;
        tt::UnwindUndo qbuf_undo(qbuf, tt_heap_free);
        *ret_len.get() = 0;
        st = tt_hooked_nt(fn, h, 38 /* ThreadNameInformation */, qbuf, cap, ret_len.get());
        while (st == (NTSTATUS)0xC0000023 || st == (NTSTATUS)0xC0000004) {
            ULONG need = *ret_len.get();
            if (need <= cap) break;
            if (!tt::can_alloc_hw(need)) { qbuf_undo.end(); tt_heap_free(qbuf); ret_undo.end(); return (LONG)0x8007000E; }
            qbuf_undo.held(nullptr);
            tt_heap_free(qbuf);
            cap = need;
            qbuf = (uint8_t *)tt_heap_alloc(cap, true);
            if (!qbuf) { qbuf_undo.end(); ret_undo.end(); return (LONG)0x8007000E; }
            qbuf_undo.held(qbuf);
            *ret_len.get() = 0;
            st = tt_hooked_nt(fn, h, 38 /* ThreadNameInformation */, qbuf, cap, ret_len.get());
        }
        qbuf_undo.end();
        ret_undo.end();
    }
    if (st < 0) { tt_heap_free(qbuf); return (LONG)((ULONG)st | 0x10000000u); }
    UNICODE_STRING us = {};
    memcpy(&us, qbuf, sizeof us);
    size_t n = us.Length / 2u;
    WCHAR *r = desc_alloc(n);
    if (!r) { tt_heap_free(qbuf); return (LONG)0x8007000E; }
    if (!(n && us.Buffer && tt_peek_copy(r, us.Buffer, n * 2u))) n = 0;
    r[n] = 0;
    tt_heap_free(qbuf);
    if (!tt_poke_copy(out, &r, sizeof r)) { tt_heap_free(r); tt_raise_guest_fault(true); return (LONG)0x80070057; }
    return (LONG)((ULONG)st | 0x10000000u);
}
static WINAPI LONG tt_GetThreadDescription(HANDLE h, WCHAR **out)
{
    static void *s_qit;
    if (void *fn = tt_ntdll_hooked(&s_qit, "NtQueryInformationThread")) return get_thread_desc_via_nt(fn, h, out);
    if (!out) { tt_raise_av(true, out); return (LONG)0x80070057; }   /* (sweep161 Get.NULL_pointer) */
    WCHAR *zero = NULL;
    if (!tt_poke_copy(out, &zero, sizeof zero)) { tt_raise_guest_fault(true); return (LONG)0x80070057; }
    tt::Ref o; LONG hr = 0;
    tt_thread *t = desc_thread(h, 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */, o, &hr);
    if (hr) return hr;
    if (!t) {
        WCHAR *r = nullptr;
        {
            std::string s;
            if (LONG st = tt_rthread_value(o.get(), false, TT_RT_NAME, s)) return st | S_OK_NT;
            size_t n = s.size() / 2;
            r = desc_alloc(n);
            if (!r) return (LONG)0x8007000E;   /* E_OUTOFMEMORY */
            memcpy(r, s.data(), n * 2); r[n] = 0;
        }
        o = tt::Ref();
        if (!tt_poke_copy(out, &r, sizeof r)) { tt_heap_free(r); tt_raise_guest_fault(true); return (LONG)0x80070057; }
        return S_OK_NT;
    }
    for (size_t cap = 64;;) {
        WCHAR *r = desc_alloc(cap);
        if (!r) return (LONG)0x8007000E;   /* E_OUTOFMEMORY */
        pthread_mutex_lock(&desc_lock);
        const WCHAR *d = t->description;
        size_t n = desc_len(d);
        if (n <= cap) {
            if (n) memcpy(r, desc_chars(d), n * 2);
            r[n] = 0;
            pthread_mutex_unlock(&desc_lock);
            o = tt::Ref();
            if (!tt_poke_copy(out, &r, sizeof r)) { tt_heap_free(r); tt_raise_guest_fault(true); return (LONG)0x80070057; }
            return S_OK_NT;
        }
        pthread_mutex_unlock(&desc_lock);
        tt_heap_free(r);
        cap = n;
    }
}
size_t tt_thread_copy_description(tt_thread *t, WCHAR *out, size_t cap)
{
    if (!t) return 0;
    WCHAR stack_buf[256];
    std::vector<WCHAR> heap_buf;
    for (;;) {
        size_t n = 0;
        const WCHAR *src = nullptr;
        {
            tt::SysvScopedLock l(desc_lock);
            const WCHAR *d = t->description;
            n = desc_len(d);
            if (n > 0x7FFFu) n = 0x7FFFu;
            if (!out || n > cap || n == 0) return n;
            const WCHAR *s = desc_chars(d);
            if (n <= 256) { memcpy(stack_buf, s, n * sizeof(WCHAR)); src = stack_buf; }
            else if (n <= heap_buf.size()) { memcpy(heap_buf.data(), s, n * sizeof(WCHAR)); src = heap_buf.data(); }
        }
        if (src) { memcpy(out, src, n * sizeof(WCHAR)); return n; }
        if (!tt::try_vec_grow(heap_buf, n)) return 0;
        heap_buf.resize(n);
    }
}
static inline void mirror_teb_ideal_cpu(tt_thread *t, uint8_t cpu);
static inline uint8_t read_teb_ideal_cpu(tt_thread *t);
LONG tt_thread_value_serve(DWORD tid, bool set, uint32_t what, std::string &data)
{
    const LONG over = (LONG)0xC000004B;   /* STATUS_THREAD_IS_TERMINATING */
    const LONG bad = (LONG)0xC000000D;    /* STATUS_INVALID_PARAMETER */
    extern void tt_wait_main_thread_registered(DWORD tid);
    tt_wait_main_thread_registered(tid);   /* (our parent knows the primary thread's ID a moment earlier) */
    tt::Ref o(tt_thread_object_by_id(tid));
    tt_thread *t = o ? o->u.thread.t : nullptr;
    if (t && (what & TT_RT_ENDED) && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return over;   /* a new thread with its ID */
    if (!t) return over;
    switch (what & ~TT_RT_ENDED) {
    case 0: {   /* ThreadBasicInformation scheduling fields: { uint64_t affinity; int32_t priority; int32_t base_priority; } */
        if (set) return bad;
        struct { uint64_t aff; int32_t prio, bp; } out = {};
        out.aff = (uint64_t)tt_thread_get_affinity(t);
        out.prio = (int32_t)tt_thread_get_nt_priority(t);
        int inc = __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
        out.bp = inc == 15 ? 16 : inc == -15 ? -16 : inc;
        data.assign((const char *)&out, sizeof out);
        return 0;
    }
    case 2: {   /* ThreadPriority (1..31; privilege checked by caller) */
        if (!set || data.size() != sizeof(int32_t)) return bad;
        int32_t p = 0; memcpy(&p, data.data(), sizeof p);
        if (p <= 0 || p > 31) return bad;
        tt_thread_set_nt_priority(t, p);
        data.clear();
        return 0;
    }
    case 3: {   /* ThreadBasePriority / Get/SetThreadPriority (Win32 increment: -15, -2..2, 15) */
        if (!set) {
            thread_sync_abs_prio(t);
            int32_t v = __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
            data.assign((const char *)&v, sizeof v);
            return 0;
        }
        if (data.size() != sizeof(int32_t)) return bad;
        int32_t p = 0; memcpy(&p, data.data(), sizeof p);
        if (!(p == -15 || p == 15 || (p >= -2 && p <= 2))) return bad;
        thread_set_win32_priority(t, p);
        data.clear();
        return 0;
    }
    case 4: {   /* ThreadAffinityMask: 8B (SetThreadAffinityMask strict) or 12B { uint64_t mask; uint32_t nt_mode; } */
        if (!set || (data.size() != sizeof(uint64_t) && data.size() != 12u)) return bad;
        uint64_t m64 = 0; memcpy(&m64, data.data(), sizeof m64);
        uint32_t nt_mode = 0;
        if (data.size() == 12u) memcpy(&nt_mode, data.data() + 8, sizeof nt_mode);
        uint64_t pm = (uint64_t)process_mask(), eff = 0;
        if (nt_mode) {
            eff = m64 & pm;
            if (!eff) return bad;
        } else {
            if ((m64 & ~pm) && (m64 == 0xFFFFFFFFull || m64 == ~0ull)) m64 = pm;   /* Vista+: all-ones (32- or 64-bit) */
            if (!m64 || (m64 & ~pm)) return bad;
            eff = m64;
        }
        uint64_t prev = 0;
        {
            tt::SysvScopedWrLock wlk(tt_threads_lock);
            DWORD_PTR cur = __atomic_load_n(&t->affinity, __ATOMIC_RELAXED);
            prev = cur ? (uint64_t)cur : pm;
            __atomic_store_n(&t->affinity, (DWORD_PTR)eff, __ATOMIC_RELAXED);
            if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) apply_thread(t);
        }
        data.assign((const char *)&prev, sizeof prev);
        return 0;
    }
    case 13: {  /* ThreadIdealProcessor: low 31 bits = cpu, bit 31 = caller is 32-bit */
        if (!set || data.size() != sizeof(uint32_t)) return bad;
        uint32_t raw = 0; memcpy(&raw, data.data(), sizeof raw);
        bool caller32 = (raw & 0x80000000u) != 0;
        uint32_t p = raw & 0x7FFFFFFFu;
        if (p > 64u) return bad;
        uint32_t prev = read_teb_ideal_cpu(t);
        if (p < 64u && !(caller32 && p == 32u) && p < (uint32_t)tt_ncpus()) {
            __atomic_store_n(&t->ideal_cpu, (uint8_t)p, __ATOMIC_RELAXED);
            mirror_teb_ideal_cpu(t, (uint8_t)p);
        }
        data.assign((const char *)&prev, sizeof prev);
        return 0;
    }
    case 17: {  /* ThreadHideFromDebugger */
        if (set) { __atomic_store_n(&t->dbg_hidden, true, __ATOMIC_RELEASE); data.clear(); return 0; }
        uint8_t v = __atomic_load_n(&t->dbg_hidden, __ATOMIC_ACQUIRE) ? 1u : 0u;
        data.assign((const char *)&v, 1);
        return 0;
    }
    case 20: {  /* ThreadIsTerminated */
        if (set) return bad;
        uint32_t v = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) ? 1u : 0u;
        data.assign((const char *)&v, sizeof v);
        return 0;
    }
    case 24: {  /* ThreadPagePriority / ThreadMemoryPriority */
        if (!set) {
            uint8_t mp = __atomic_load_n(&t->mem_priority, __ATOMIC_RELAXED);
            uint32_t v = mp ? mp - 1u : 5u;
            data.assign((const char *)&v, sizeof v);
            return 0;
        }
        if (data.size() != sizeof(uint32_t)) return bad;
        uint32_t v = 0; memcpy(&v, data.data(), sizeof v);
        if (v < 1u || v > 5u) return bad;
        __atomic_store_n(&t->mem_priority, (uint8_t)(v + 1u), __ATOMIC_RELAXED);
        data.clear();
        return 0;
    }
    case 25: {  /* ThreadActualBasePriority / ThreadAbsoluteCpuPriority */
        if (!set) {
            uint32_t v = (uint32_t)thread_get_abs_priority(t);
            data.assign((const char *)&v, sizeof v);
            return 0;
        }
        if (data.size() != sizeof(int32_t)) return bad;
        int32_t p = 0; memcpy(&p, data.data(), sizeof p);
        if (p < 1 || p > 31) return bad;
        thread_set_abs_priority(t, p);
        data.clear();
        return 0;
    }
    case 30: case 41: {   /* ThreadGroupInformation / ThreadActualGroupAffinity */
        if (!set) {
            uint64_t m64 = (uint64_t)tt_thread_get_affinity(t);
            data.assign((const char *)&m64, sizeof m64);
            return 0;
        }
        if (data.size() != sizeof(uint64_t)) return bad;
        uint64_t m64 = 0; memcpy(&m64, data.data(), sizeof m64);
        if (m64 & ~(uint64_t)system_mask()) return bad;
        uint64_t prev = (uint64_t)tt_thread_get_affinity(t);
        {
            tt::SysvScopedWrLock wlk(tt_threads_lock);
            if (m64 & ~(uint64_t)process_mask()) set_process_mask(0);
            __atomic_store_n(&t->affinity, m64 ? (DWORD_PTR)m64 : process_mask(), __ATOMIC_RELAXED);
            if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) apply_thread(t);
        }
        data.assign((const char *)&prev, sizeof prev);
        return 0;
    }
    case 33: {  /* ThreadIdealProcessorEx: 4-byte PROCESSOR_NUMBER { Group(u16), Number(u8), Reserved(u8) } */
        if (!set) {
            uint8_t pn[4] = { 0, 0, read_teb_ideal_cpu(t), 0 };
            data.assign((const char *)pn, 4);
            return 0;
        }
        if (data.size() != 4) return bad;
        uint16_t grp = 0; memcpy(&grp, data.data(), 2);
        uint8_t num = (uint8_t)data[2], rsv = (uint8_t)data[3];
        if (grp || rsv || num >= (uint8_t)tt_ncpus()) return bad;
        uint8_t prev[4] = { 0, 0, read_teb_ideal_cpu(t), 0 };
        __atomic_store_n(&t->ideal_cpu, num, __ATOMIC_RELAXED);
        mirror_teb_ideal_cpu(t, num);
        data.assign((const char *)prev, 4);
        return 0;
    }
    case 35: {  /* ThreadSuspendCount */
        if (set) return bad;
        extern bool tt_spawn_main_is_suspended(void);
        int c = __atomic_load_n(&t->user_susp, __ATOMIC_ACQUIRE);
        bool init_susp = __atomic_load_n(&t->suspended, __ATOMIC_RELAXED) || (t == main_thread && tt_spawn_main_is_suspended());
        uint32_t v = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) ? 0u : (uint32_t)(c > 0 ? c : 0) + (init_susp ? 1u : 0u);
        data.assign((const char *)&v, sizeof v);
        return 0;
    }
    case 42: {  /* ThreadDynamicCodePolicyInfo (GET only) */
        if (set) return bad;
        uint32_t v = __atomic_load_n(&t->dyn_code_optout, __ATOMIC_RELAXED);
        data.assign((const char *)&v, sizeof v);
        return 0;
    }
    case 49: {  /* ThreadPowerThrottlingState */
        if (!set) {
            uint32_t v[3] = { 1, __atomic_load_n(&t->throttle[0], __ATOMIC_RELAXED), __atomic_load_n(&t->throttle[1], __ATOMIC_RELAXED) };
            data.assign((const char *)v, sizeof v);
            return 0;
        }
        if (data.size() != 12) return bad;
        uint32_t v[3]; memcpy(v, data.data(), sizeof v);
        if (v[0] != 1u || (v[1] & ~1u) || (v[2] & ~v[1])) return bad;
        __atomic_store_n(&t->throttle[0], (uint8_t)v[1], __ATOMIC_RELAXED);
        __atomic_store_n(&t->throttle[1], (uint8_t)v[2], __ATOMIC_RELAXED);
        data.clear();
        return 0;
    }
    case TT_RT_NAME:
        if (set) {
            size_t chars = data.size() / 2;
            std::u16string n;
            if (!tt::try_str_reset_resize(n, chars)) return (LONG)0xC0000017;   /* STATUS_NO_MEMORY */
            if (chars) memcpy(n.data(), data.data(), chars * 2);
            data.clear();
            LONG hr = set_description(t, (const WCHAR *)n.data(), chars);
            return hr & ~S_OK_NT;
        }
        for (;;) {
            size_t want = 0;
            {
                tt::SysvScopedLock l(desc_lock);
                const WCHAR *d = t->description;
                size_t bytes = desc_len(d) * 2;
                want = d ? std::min<size_t>(bytes, TT_RT_MAX) : 0;
                if (!want) { data.clear(); return 0; }
                if (want <= data.size()) {
                    memcpy(data.data(), desc_chars(d), want);
                    data.resize(want);
                    return 0;
                }
            }
            if (!tt::try_str_reset_resize(data, want)) return (LONG)0xC0000017;   /* STATUS_NO_MEMORY */
        }
    }
    return (LONG)0xC0000003;   /* STATUS_INVALID_INFO_CLASS */
}
/* WOW64: a process is 32-bit when it runs in the 32-bit runtime (ELF class of /proc/<pid>/exe);
 * the system is always x86-64. -1: unknown process. */
int tt_process_obj_is_32bit(tt_object *o)
{
    if (!o) return -1;
    uint8_t w = __atomic_load_n(&o->u.process.wow64, __ATOMIC_ACQUIRE);
    if (w) return w == 2 ? 1 : 0;
    pid_t pid = o->u.process.pid;
    if (!pid) return -1;
    if (pid == getpid()) {
        w = TT_64 ? 1 : 2;
        __atomic_store_n(&o->u.process.wow64, w, __ATOMIC_RELEASE);
        return w == 2 ? 1 : 0;
    }
    /* Never open /proc/<pid>/exe for an exited process handle (avoids PID reuse). */
    extern bool tt_spawn_obj_ended(tt_object *o);
    if (tt_spawn_obj_ended(o)) return -1;
    tt::KeepErrno keep_errno;
    char path[64]; snprintf(path, sizeof path, "/proc/%d/exe", (int)pid);
    unsigned char hdr[5] = {};
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n;
    do { n = read(fd, hdr, 5); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n != 5 || tt_spawn_obj_ended(o)) return -1;
    w = hdr[4] == 1 /* ELFCLASS32 */ ? 2 : 1;
    __atomic_store_n(&o->u.process.wow64, w, __ATOMIC_RELEASE);
    return w == 2 ? 1 : 0;
}
int tt_process_is_32bit(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1 || !h) return TT_64 ? 0 : 1;
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return tt_process_obj_is_32bit(o.get());
}
static BOOL write_wow64_out(BOOL *w, BOOL v)
{
    for (;;) {
        NTSTATUS pst = 0;
        tt_peek_fault_vm = 0;
        tt_peek_fault_addr = (uintptr_t)w;
        if (!tt_probe_write_range(w, sizeof *w, &pst)) {
            if (pst == (NTSTATUS)0x80000001) { tt_raise_guest_fault(true); continue; }
            tt_raise_av(true, (const void *)tt_peek_fault_addr);
            return FALSE;
        }
        if (tt_poke_copy(w, &v, sizeof v)) return TRUE;
        tt_raise_guest_fault(true);
    }
}
static __attribute__((noinline)) BOOL is_wow64_proc_via_nt(void *fn, HANDLE h, BOOL *w)
{
    ULONG_PTR peb = 0;
    {
        tt::GuestScratch<ULONG_PTR> peb32;
        if (!peb32) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt::UnwindUndo sc_undo(peb32.heap ? (void *)peb32.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        NTSTATUS st = tt_hooked_nt(fn, h, 26 /* ProcessWow64Information */, peb32.get(), (ULONG)sizeof(ULONG_PTR), (ULONG *)NULL);
        sc_undo.end();
        if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
        peb = *peb32.get();
    }
    return write_wow64_out(w, peb ? TRUE : FALSE);
}
static WINAPI __attribute__((noinline, cold)) BOOL write_wow64_fault_ms(BOOL *w, BOOL v, NTSTATUS pst, bool poked)
{
    if (poked || pst == (NTSTATUS)0x80000001) {
        tt_raise_guest_fault(true);
        return write_wow64_out(w, v);
    }
    tt_raise_av(true, (const void *)tt_peek_fault_addr);
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL is_wow64_process_slow_ms(HANDLE h, BOOL *w)
{
    if (!h) {
        return write_wow64_out(w, FALSE);   /* Win11 26100 (S129-WO-08): NULL handle succeeds with FALSE on both x64 and x86 */
    }
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) return is_wow64_proc_via_nt(fn, h, w);
    int r;
    if (h == (HANDLE)(LONG_PTR)-1) {
        r = TT_64 ? 0 : 1;
    } else {
        DWORD rights = 0;
        tt::Ref o = tt_ref_rights(h, TT_OBJ_PROCESS, &rights);
        if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE; }
        if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_nt_error((NTSTATUS)0xC0000022); return FALSE; }
        r = tt_process_obj_is_32bit(o.get());
        if (r < 0) { tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE; }
    }
    return write_wow64_out(w, r ? TRUE : FALSE);
}
static WINAPI TT_NOSP BOOL tt_IsWow64Process(HANDLE h, BOOL *w)
{
    if (__builtin_expect(!h || (!__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) && h == (HANDLE)(LONG_PTR)-1), 1)) {
        BOOL v = (!h || TT_64) ? FALSE : TRUE;
        NTSTATUS pst = 0;
        if (__builtin_expect(!tt_probe_write_range(w, sizeof *w, &pst), 0))
            return write_wow64_fault_ms(w, v, pst, false);
        if (__builtin_expect(tt_poke_copy(w, &v, sizeof v), 1))
            return TRUE;
        return write_wow64_fault_ms(w, v, 0, true);
    }
    return is_wow64_process_slow_ms(h, w);
}

int tt_exit_signal;   /* the console control default handler: end by this signal after the cleanup */
static void exit_by_signal(void)   /* async-signal-safe (the shutdown watchdog) */
{
    tt_console_exit();   /* the terminal's mode */
    int sig = __atomic_load_n(&tt_exit_signal, __ATOMIC_ACQUIRE);
    struct sigaction old;
    /* a signal the parent made us ignore (nohup) was never replaced: keep it, the caller's _exit follows */
    if (!sig || sigaction(sig, NULL, &old) || old.sa_handler == SIG_IGN) return;
    signal(sig, SIG_DFL);   /* a host parent sees the signal death; a Titania parent the exit code already claimed */
    sigset_t s; sigemptyset(&s); sigaddset(&s, sig);
    pthread_sigmask(SIG_UNBLOCK, &s, NULL);
    raise(sig);
}
static void shutdown_watchdog_arm(UINT code, bool detach);
static pid_t shutdown_tid;
/* The test hooks (TitaniaRegionTest 16, 18, 19): an end of the process waits at a place: 1 a crash is about to be reported, 2 the
 * streams are flushed (ms -1: for good), 3 ExitProcess is about to stop the others. The places reached so far as bits; 4: a thread
 * ends the process, 5: one is in ExitProcess. */
static int exit_hold_ms[4], exit_held;
void tt_exit_hold_for_test(unsigned place, int ms) { if (place < 4) exit_hold_ms[place] = ms; }
static __attribute__((noinline, cold)) void exit_hold_slow(int place)
{
    const int ms = exit_hold_ms[place];
    __atomic_fetch_or(&exit_held, 1 << place, __ATOMIC_SEQ_CST);
    if (ms < 0) for (;;) pause();
    struct timespec ts = { ms / 1000, ms % 1000 * 1000000L };
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {}
}
static inline void exit_hold(int place) { if (__builtin_expect(exit_hold_ms[place] != 0, 0)) exit_hold_slow(place); }
/* The owner of a lock that will not let go of it: a thread that is terminated or gone, or (suspended_too)
 * suspended (tid: the Linux thread id; 0: no owner known). A thread that is not in the list counts as gone:
 * that is also a native thread of a host library that holds the lock, which is not waited for. */
bool tt_thread_tid_stopped(pid_t tid, bool suspended_too)
{
    tt_look_arm();
    if (tid <= 0) return false;
    bool stopped = true;   /* no such thread any more: it ended holding the lock */
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next)
            if (__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) == tid) {
                stopped = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || (suspended_too && __atomic_load_n(&t->user_susp, __ATOMIC_ACQUIRE) > 0);
                break;
            }
    }
    return stopped;
}
/* The end of the process for every way out: ExitProcess after the DLLs were detached, TerminateProcess on the
 * process itself, exit, _exit, abort, an unhandled exception. Windows' TerminateProcess waits for nothing.
 * (Bug: this flushed every CRT stream under its stream lock without a watchdog: with a thread suspended or
 * terminated inside printf, fputs or fclose, TerminateProcess(GetCurrentProcess()), _exit and abort never
 * returned and the process stayed for good.) The streams are flushed with try-locks (a stream whose lock a
 * stopped thread holds is left out, a running holder is waited for), and the watchdog ends the process if any
 * step blocks. The streams come first: what the program wrote must not depend on the steps after it. (Bug:
 * they came last, behind the registry save, which waits for the hive's file lock and compacts with fsync:
 * with a slow disk or several processes ending together the watchdog's 5 s ran out there and ExitProcess lost
 * the CRT buffers.) */
extern "C" volatile int tt_process_exiting;
volatile int tt_process_exiting;
static pid_t exit_tid;
static int exit_code_claimed;
int tt_exit_held_for_test(void) { return __atomic_load_n(&exit_held, __ATOMIC_SEQ_CST) | (__atomic_load_n(&exit_tid, __ATOMIC_SEQ_CST) ? 16 : 0) | (__atomic_load_n(&shutdown_tid, __ATOMIC_SEQ_CST) ? 32 : 0); }
/* The end of the process is decided, a crash is reported first: from here on nobody stops the thread. (Bug: ExitProcess of another
 * thread stopped it in the report, and the crash ended as a success.) */
void tt_exit_decided(void) { tt_nosuspend_enter(); exit_hold(1); tt_log_flush_sync(); }
[[noreturn, gnu::noipa, gnu::no_sanitize_address]] static void exit_teardown(int code);
/* The teardown runs on a stack of its own: the caller's may be anything the program made (a small heap block it
 * pivoted to, a fiber, an overflowed stack), and the registry save, CRT flush and logging need more than that. (Bug:
 * Black Ops 4 called NtTerminateProcess on a small heap block; the teardown's frames ran 66 KiB below it into live
 * heap, a zeroed return address and a storm of host faults followed.) In .bss: no memory until touched, nothing to
 * fail in an out-of-memory exit. Only the thread that won exit_tid gets here. */
[[noreturn, gnu::noinline, gnu::noipa]] static void exit_on_own_stack(int code)
{
    alignas(16) static char stack[256 * 1024];
#ifdef __x86_64__
    __asm__ volatile("movq %0, %%rsp\n\tcall *%1" : : "r"(stack + sizeof stack), "r"(exit_teardown), "D"(code) : "memory");
#else
    __asm__ volatile("movl %0, %%esp\n\tsubl $12, %%esp\n\tpushl %2\n\tcall *%1" : : "r"(stack + sizeof stack), "r"(exit_teardown), "r"(code) : "memory");
#endif
    __builtin_unreachable();
}
void tt_exit_process(int code)
{
    pid_t me = (pid_t)syscall(SYS_gettid), prev = 0;
    /* Who ends the process is not stopped any more, from before the claim on. (Bug: ExitProcess of another thread stopped it in the
     * teardown and then waited for it below: only the watchdog ended the process, after 5 s and with the later code.) */
    tt_nosuspend_enter();
    if (!__atomic_compare_exchange_n(&exit_tid, &prev, me, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (prev == me) {
            /* re-entered on the exiting thread (e.g. fault during teardown): keep original claimed code */
            int c = __atomic_load_n(&exit_code_claimed, __ATOMIC_ACQUIRE);
            if (tt_spawn_info && tt_spawn_info->size >= sizeof(tt_spawn_shared))
                __atomic_store_n(&tt_spawn_info->finalizing, 1, __ATOMIC_RELEASE);
            exit_by_signal();
            _exit(c);
        }
        tt_nosuspend_leave();
        for (;;) pause();   /* another thread already owns process exit */
    }
    __atomic_store_n(&exit_code_claimed, code, __ATOMIC_RELEASE);
    __atomic_store_n(&tt_process_exiting, 1, __ATOMIC_RELEASE);
    tt_own_exit_claim((uint32_t)code);   /* claim early so racing threads cannot overwrite with 0xc0000005 */
    exit_on_own_stack(code);
}
static const char *shutdown_phase;
static const char *shutdown_detach_dll;
static inline void set_shutdown_phase(const char *p) { __atomic_store_n(&shutdown_phase, p, __ATOMIC_RELEASE); }
extern "C" void tt_shutdown_set_detach_dll(const char *name)
{
    __atomic_store_n(&shutdown_detach_dll, name, __ATOMIC_RELEASE);
}
/* Always-on 1-line diagnostic for direct self-termination (not normal ExitProcess): once per process so
 * NtTerminateProcess -> kernel32!TerminateProcess reports the guest caller rather than titania+0x.... */
__attribute__((noinline, cold)) void tt_log_self_terminate(const char *what, const void *caller, unsigned code)
{
    static int logged;
    if (__atomic_exchange_n(&logged, 1, __ATOMIC_ACQ_REL)) return;
    extern void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    if (caller) tt_code_name(caller, c, sizeof c);
    else snprintf(c, sizeof c, "null");
    tt_log("self-%s(code=0x%x) from %s\n", what, code, c);
}
/* Pending unhandled exception stashed across SetUnhandledExceptionFilter (call_top_filter): if the filter
 * terminates the process directly instead of returning, flush it unconditionally before logs are drained. */
static struct {
    int state;   /* 0=empty, 1=writing, 2=active, 3=flushed */
    uint32_t code;
    const void *addr;
    bool is_av;
    uint64_t av_op, av_addr;
    char loc[96];
} top_filter_exc;
bool tt_top_filter_exc_enter(uint32_t code, const void *addr, bool is_av, uint64_t av_op, uint64_t av_addr)
{
    int expected = 0;
    if (!__atomic_compare_exchange_n(&top_filter_exc.state, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return false;
    top_filter_exc.code = code;
    top_filter_exc.addr = addr;
    top_filter_exc.is_av = is_av;
    top_filter_exc.av_op = av_op;
    top_filter_exc.av_addr = av_addr;
    extern void tt_code_name(const void *pc, char *out, size_t n);
    if (addr) tt_code_name(addr, top_filter_exc.loc, sizeof top_filter_exc.loc);
    else snprintf(top_filter_exc.loc, sizeof top_filter_exc.loc, "0x0");
    __atomic_store_n(&top_filter_exc.state, 2, __ATOMIC_RELEASE);
    return true;
}
void tt_top_filter_exc_leave(bool owned)
{
    if (!owned) return;
    int expected = 2;
    __atomic_compare_exchange_n(&top_filter_exc.state, &expected, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}
static void top_filter_exc_flush(void)
{
    int expected = 2;
    if (!__atomic_compare_exchange_n(&top_filter_exc.state, &expected, 3, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    if (top_filter_exc.is_av)
        tt_log("unhandled exception 0x%x at %p (%s) during top-level filter: %s of address 0x%llx\n",
               top_filter_exc.code, top_filter_exc.addr, top_filter_exc.loc,
               top_filter_exc.av_op == 8 ? "execute" : top_filter_exc.av_op ? "write" : "read",
               (unsigned long long)top_filter_exc.av_addr);
    else
        tt_log("unhandled exception 0x%x at %p (%s) during top-level filter\n",
               top_filter_exc.code, top_filter_exc.addr, top_filter_exc.loc);
}
extern "C" void tt_audio_process_exit(void);   /* audio_pw.cpp */
static void exit_teardown(int code)
{
    __atomic_store_n(&shutdown_detach_dll, (const char *)nullptr, __ATOMIC_RELEASE);
    set_shutdown_phase("dbg_process_exit");
    if (tt_dbg_on) tt_dbg_process_exit((DWORD)code);   /* EXIT_PROCESS_DEBUG_EVENT: the debugger sees it before the process ends */
    shutdown_watchdog_arm((UINT)code, false);
    set_shutdown_phase("log_flush");
    top_filter_exc_flush();
    tt_log_flush_sync();
    set_shutdown_phase("audio_exit");
    tt_audio_process_exit();
    { extern void tt_vm_away_shutdown(void); tt_vm_away_shutdown(); }
    set_shutdown_phase("timer_rundown");
    tt_timer_rundown(NULL);   /* the process's threads end: its timers with a completion routine stop everywhere */
    { extern void tt_exc_log_flush(void); tt_exc_log_flush(); }
    for (FILE *f : { stdout, stderr })   /* the runtime's own streams: not while a stopped thread is inside one */
        if (ftrylockfile(f) == 0) { fflush_unlocked(f); funlockfile(f); }
    set_shutdown_phase("crt_flush");
    extern void tt_crt_flush_all_exit(int mode);
    tt_crt_flush_all_exit(__atomic_load_n(&shutdown_tid, __ATOMIC_ACQUIRE) == (pid_t)syscall(SYS_gettid) ? 2 : 1);   /* 2: ExitProcess stopped the others */
    exit_hold(2);
    set_shutdown_phase("anticheat_exit");
    { extern void tt_anticheat_process_exit(void); tt_anticheat_process_exit(); }
    set_shutdown_phase("orpc_exit");
    { extern void tt_orpc_exit(void); tt_orpc_exit(); }
    { extern void tt_relay_counts_dump(void); tt_relay_counts_dump(); }
    tt_console_exit();   /* the terminal's mode (console_input.cpp) */
    set_shutdown_phase("registry_save");
    tt_registry_save();
    { extern void tt_shortcuts_exit(void); tt_shortcuts_exit(); }
    set_shutdown_phase("share_settle");
    { extern void tt_share_settle(bool own); tt_share_settle(true); }   /* PC-1: settle this process's DELETE_ON_CLOSE handles */
    tt_proclist_unregister();   /* (late: a process that is still saving its registry is a process) */
    set_shutdown_phase("hbroker_stop");
    { extern void tt_hbroker_stop(void); tt_hbroker_stop(); }   /* its socket file, last before _exit so peers never race a dead broker while we flush/save */
    if (tt_spawn_info && tt_spawn_info->size >= sizeof(tt_spawn_shared))
        __atomic_store_n(&tt_spawn_info->finalizing, 1, __ATOMIC_RELEASE);
    exit_by_signal();
    _exit(code);
}
/* ExitProcess (RtlExitUserProcess, LdrShutdownProcess): with the loader lock held, the other threads are
 * stopped (Windows terminates them), the calling thread's FLS callbacks run, then every attached module
 * gets DLL_PROCESS_DETACH (lpReserved != NULL) in reverse initialisation order. A second thread calling
 * it meanwhile ends with the process; ExitProcess from a DLL_PROCESS_DETACH ends it at once. A
 * watchdog ends the process if the shutdown blocks (on a lock a stopped thread holds: Windows then
 * terminates the process as well). */
/* an alarm, not a thread: an extra thread makes the kernel release the dying process's files (and
 * the flock holds of named objects) after its parent already saw it end */
static UINT shutdown_code;
volatile int tt_process::shutdown_in_progress;   /* RtlDllShutdownInProgress */
static bool shutdown_in_detach;
static void shutdown_watchdog(int, siginfo_t *, void *)
{
    const int code = __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) ? exit_code_claimed : (int)shutdown_code;   /* (the first end's) */
    tt_own_exit_claim((uint32_t)code);
    /* the message must not block the exit: TITANIA_LOG (a file) or stderr when it is a file, else a
     * non-blocking reopen of stderr (a pipe nobody reads, a stopped terminal: the line is dropped) */
    static const char msg_detach[] = "titania: ExitProcess: DLL_PROCESS_DETACH did not finish within 5 s, ending the process";
    static const char msg_exit[] = "titania: the process exit did not finish within 5 s, ending the process";
    const char *base = shutdown_in_detach ? msg_detach : msg_exit;
    size_t blen = shutdown_in_detach ? sizeof msg_detach - 1 : sizeof msg_exit - 1;
    char buf[320];
    size_t p = 0;
    auto put = [&](const char *s, size_t n) {
        if (!s || p >= sizeof buf - 1) return;
        size_t room = sizeof buf - 1 - p;
        if (n > room) n = room;
        memcpy(buf + p, s, n);
        p += n;
    };
    auto puts_s = [&](const char *s) {
        if (!s) return;
        size_t n = 0;
        while (n < 128 && s[n]) n++;
        put(s, n);
    };
    put(base, blen);
    const char *phase = __atomic_load_n(&shutdown_phase, __ATOMIC_ACQUIRE);
    const char *dll = __atomic_load_n(&shutdown_detach_dll, __ATOMIC_ACQUIRE);
    if (phase || dll) {
        put(" (phase=", 8);
        puts_s(phase ? phase : "?");
        if (dll && dll[0]) {
            put(" dll=", 5);
            puts_s(dll);
        }
        put(")", 1);
    }
    buf[p++] = '\n';
    int fd = tt_log_fd_cached();
    struct stat st;
    if (fd < 0 && fstat(2, &st) == 0) fd = S_ISREG(st.st_mode) ? 2 : tt_open_eintr("/proc/self/fd/2", O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd >= 0 && write(fd, buf, p) < 0) { /* dropped */ }
    exit_by_signal();
    syscall(SYS_exit_group, code);
}
/* armed once: by ExitProcess before the DLLs are detached (detach), else by the exit itself; the first one's
 * 5 s and exit code count */
static void shutdown_watchdog_arm(UINT code, bool detach)
{
    static int armed;
    if (__atomic_exchange_n(&armed, 1, __ATOMIC_ACQ_REL)) return;
    shutdown_code = code;
    shutdown_in_detach = detach;
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = tt_sig_entry<shutdown_watchdog, true>;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    sigset_t alrm; sigemptyset(&alrm); sigaddset(&alrm, SIGALRM);
    pthread_sigmask(SIG_UNBLOCK, &alrm, NULL);   /* at least the shutdown thread takes it */
    alarm(5);
    (void)tt_log_fd();   /* opened now: the handler only reads it */
}
static bool terminate_other_threads(UINT code, bool teardown);
/* another thread ends the process (tt_exit_process): its code counts, nothing of the program runs any more */
static void exit_wait_other(void) { if (__atomic_load_n(&exit_tid, __ATOMIC_ACQUIRE)) for (;;) pause(); }
/* If a terminated Windows thread was holding tt_loader_lock (e.g. via LdrLockLoaderLock), reclaim it
 * now that every other Windows thread has been stopped so the surviving caller never deadlocks. */
WINAPI bool tt_process_only_exiter(void);
static void reclaim_abandoned_loader_lock(void)
{
    if (tt::loader_trylock()) {
        tt::loader_unlock();
        return;
    }
    pid_t owner = __atomic_load_n(&tt_loader_owner_tid, __ATOMIC_ACQUIRE);
    pid_t me = (pid_t)syscall(SYS_gettid);
    if (owner <= 0) return;
    if (owner == me) {
        /* A parked fiber on this OS thread holds tt_loader_cm and can never resume during ExitProcess. */
        if (!tt_loader_cm.owned_by_self() && tt_process_only_exiter()) {
            extern void tt_loader_reset_abandoned_lock(void);
            tt_loader_reset_abandoned_lock();
        }
        return;
    }
    bool dead_win_thread = false;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next) {
            if (__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) == owner) {
                dead_win_thread = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) &&
                                  !__atomic_load_n(&t->term_deferred, __ATOMIC_SEQ_CST);
                break;
            }
        }
    }
    if (dead_win_thread) {
        extern void tt_loader_reset_abandoned_lock(void);
        tt_loader_reset_abandoned_lock();
    }
}
extern "C" void tt_fast_peb_lock_acquire(void);
static volatile int process_terminating;
static volatile int shutdown_threads_dead;
bool tt_process_is_shutting_down(void) { tt_look_arm(); return __atomic_load_n(&shutdown_in_progress, __ATOMIC_ACQUIRE) != 0; }
bool tt_process_in_exit_process(void) { tt_look_arm(); return __atomic_load_n(&shutdown_tid, __ATOMIC_ACQUIRE) != 0; }
WINAPI __attribute__((no_stack_protector)) bool tt_process_is_terminating(void)
{
    tt_look_arm();
    return __atomic_load_n(&shutdown_in_progress, __ATOMIC_ACQUIRE) != 0 ||
           __atomic_load_n(&process_terminating, __ATOMIC_ACQUIRE) != 0;
}
static WINAPI __attribute__((noinline, cold)) bool process_only_exiter_slow(void)
{
    pid_t stid = __atomic_load_n(&shutdown_tid, __ATOMIC_ACQUIRE);
    return stid && stid == (pid_t)syscall(SYS_gettid);
}
/* the caller is in ExitProcess, which has ended the others: nobody comes who could end a wait of it */
WINAPI __attribute__((no_stack_protector)) bool tt_process_only_exiter(void)
{
    tt_look_arm();
    if (__builtin_expect(!__atomic_load_n(&shutdown_threads_dead, __ATOMIC_ACQUIRE), 1)) return false;
    return process_only_exiter_slow();
}
bool tt_process_orphaned_cs_exit(void)
{
    if (!tt_process_only_exiter()) return false;
    tt_exit_process((int)__atomic_load_n(&shutdown_code, __ATOMIC_ACQUIRE));
}
void __attribute__((noreturn)) tt_process_shutdown(UINT code)
{
    pid_t me = (pid_t)syscall(SYS_gettid), prev = 0;
    if (!__atomic_compare_exchange_n(&shutdown_tid, &prev, me, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (prev == me) tt_exit_process((int)code);   /* from a DLL_PROCESS_DETACH */
        for (;;) pause();                             /* another thread is ending the process */
    }
    TT_TRACE("process shutdown, exit code %u\n", code);
    top_filter_exc_flush();
    __atomic_store_n(&shutdown_code, code, __ATOMIC_RELEASE);
    __atomic_store_n(&shutdown_in_progress, 1, __ATOMIC_RELEASE);   /* LdrShutdownProcess: DXVK skips its waits on threads then */
    tt_look_wake();
    { extern void tt_loader_mark_shutdown(void); tt_loader_mark_shutdown(); }
    shutdown_watchdog_arm(code, true);   /* first: nothing that could block comes before it */
    exit_wait_other();
    exit_hold(3);
    tt_unwind_locks_end();   /* called back out of a call of the runtime that will not go on */
    set_shutdown_phase("terminate_other_threads");
    bool locked = tt::loader_trylock();
    if (!terminate_other_threads(code, false)) {   /* the process ends: no per-thread rundown */
        if (locked) tt::loader_unlock();
        exit_wait_other();
    }
    __atomic_store_n(&shutdown_threads_dead, 1, __ATOMIC_RELEASE);
    tt_look_wake();
    alarm(5);   /* (again: a thread stopped in its debug event had put it off, send_event) */
    set_shutdown_phase("audio_exit");
    tt_audio_process_exit();
    /* Win11 26100 (kernel32:loader Phase 5): ExitProcess acquires FastPebLock directly and
     * intentionally deadlocks (never running DLL_PROCESS_DETACH) if a terminated thread held it. */
    set_shutdown_phase("fast_peb_lock");
    tt_fast_peb_lock_acquire();
    if (!locked) {
        /* A thread that was waiting for it, or was in the runtime, stops a little later (term_deferred) and can have it only then: so
         * look again until it is ours (bug: we waited for the ended thread) */
        set_shutdown_phase("loader_lock");
        do reclaim_abandoned_loader_lock(); while (!tt::loader_lock_for_ms(5));
    }
    set_shutdown_phase("clipboard");
    { extern void tt_clip_process_exit(void); tt_clip_process_exit(); }   /* the clipboard it left open */
    set_shutdown_phase("fls_callbacks");
    { extern void tt_fls_thread_callbacks(tt_thread *t); tt_fls_thread_callbacks(tt_current()); }
    set_shutdown_phase("dll_detach");
    extern void tt_loader_process_detach(void);
    tt_loader_process_detach();
    set_shutdown_phase("fls_free");
    { extern void tt_fls_thread_free(tt_thread *t); tt_fls_thread_free(tt_current()); }
    set_shutdown_phase("exit_process");
    tt_exit_process((int)code);
}
/* NtTerminateProcess(NULL, code): every thread but the caller ends with that code; the caller goes on (it is the
 * first step of RtlExitUserProcess, and programs that end themselves through ntdll make it too). Must NOT block
 * on tt_loader_lock first: another thread may hold LdrLockLoaderLock indefinitely (Wine kernel32:loader). */
void tt_terminate_other_threads(UINT code)
{
    __atomic_store_n(&process_terminating, 1, __ATOMIC_RELEASE);
    tt_look_wake();
    bool locked = tt::loader_trylock();
    const bool done = terminate_other_threads(code, true);   /* the caller goes on: the threads' subsystem state goes now */
    if (locked) tt::loader_unlock();
    else if (done) reclaim_abandoned_loader_lock();
    if (!done) exit_wait_other();
    /* they no longer keep the process alive: it ends when the caller does */
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    tt_thread *self = tt_current();
    for (tt_thread *t = tt_threads; t; t = t->next)
        if (t != self && t->finished && __atomic_exchange_n(&t->counted, false, __ATOMIC_ACQ_REL)) __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL);
}
/* A debug event: every other program thread stops while the debugger looks at it (Windows freezes the process), all
 * signalled first and waited for afterwards (as terminate_other_threads). Callable without a TEB (the debug port's
 * thread). The freeze is the process's, apart from the suspend counts (Windows' freeze count): a frozen thread holds
 * one stop more (tt_thread.dbg_frozen) that SuspendThread/ResumeThread neither show nor lift, and a thread that
 * starts meanwhile (created, or released from CREATE_SUSPENDED) stops before it runs anything (freeze_gate). Bug:
 * the freeze was a SuspendThread of each thread: a debugger's SuspendThread during the event returned 1, and its
 * ResumeThread let the thread run while the process was frozen. One freeze at a time (the debug event lock). */
static int dbg_freeze;   /* the process is frozen (suspend_lock) */
unsigned tt_freeze_pause;   /* test hook (debugapi.cpp, TitaniaDebugTest 10): ms before and after a freeze for an event */
/* event: the caller sends a debug event now; it is in a no-suspend region when it comes back and leaves it once the event is out. (Bug:
 * ExitProcess ended the thread in between: nobody ended the freeze, which had caught the exiting thread too, and the process hung) */
static void freeze_others(bool event)
{
    tt_thread *self = tt_thread_has_teb() ? tt_current() : NULL;
    struct pending_stop { tt_thread *t; uint32_t gen; };
    pending_stop stack_stops[64];
    pending_stop *stops = stack_stops;
    size_t cap = 64, k = 0;
    pthread_mutex_lock(&suspend_lock);
    if (event) tt_nosuspend_enter();
    const unsigned pause = event ? __atomic_load_n(&tt_freeze_pause, __ATOMIC_RELAXED) * 1000 : 0;
    if (__builtin_expect(pause != 0, 0)) usleep(pause);
    uint64_t signalled;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        __atomic_store_n(&dbg_freeze, 1, __ATOMIC_SEQ_CST);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* (store before the tids are read; freeze_gate: the other way round) */
        size_t n = 0;
        for (tt_thread *t = tt_threads; t; t = t->next) n++;
        if (n > cap) {
            pending_stop *heap_stops = (pending_stop *)malloc(n * sizeof *heap_stops);
            if (heap_stops) { stops = heap_stops; cap = n; }
        }
        signalled = tt_monotonic_100ns();
        for (tt_thread *t = tt_threads; t; t = t->next) {
            /* (not started: freeze_gate stops it when it does) */
            if (t == self || t->finished || t->dbg_frozen || !__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) || t->suspended) continue;
            uint32_t gen;
            bool stop = suspend_begin(t, &gen, /*wake_look=*/false);
            if (stop && !suspend_signal(t)) {
                if (__atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
                continue;
            }
            t->dbg_frozen = 1;
            if (stop && k < cap) { tt_thread_ref(t); stops[k].t = t; stops[k++].gen = gen; }
        }
    }
    pthread_mutex_unlock(&suspend_lock);
    for (size_t i = 0; i < k; i++) {
        suspend_wait(stops[i].t, stops[i].gen, signalled, 0, true);
        tt_thread_unref(stops[i].t);
    }
    if (stops != stack_stops) free(stops);
    if (__builtin_expect(pause != 0, 0)) usleep(pause);
}
void tt_freeze_others(void) { freeze_others(false); }
void tt_freeze_for_event(void) { freeze_others(true); }
void tt_unfreeze(void)
{
    bool wake_kuser = false;
    pthread_mutex_lock(&suspend_lock);
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        __atomic_store_n(&dbg_freeze, 0, __ATOMIC_SEQ_CST);
        for (tt_thread *t = tt_threads; t; t = t->next) {
            if (!t->dbg_frozen) continue;
            t->dbg_frozen = 0;
            int sc = __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE);
            if (sc > 0) {
                if (sc == 1 && __atomic_load_n(&t->susp_dirty, __ATOMIC_ACQUIRE)) wake_kuser = true;
                if (__atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
            }
        }
    }
    pthread_mutex_unlock(&suspend_lock);
    if (wake_kuser) { extern void tt_kuser_woke(void); tt_kuser_woke(); }
}
/* NtSuspendProcess / NtResumeProcess on this process, for another one (hbroker.cpp, a native thread): one more or one less on
 * the suspend count of every thread, as Windows counts them (Wine ntdll exception.c test_suspend_process, recorded on
 * 10.0.26100): SuspendThread and ResumeThread see it, NtResumeProcess also ends a SuspendThread or CREATE_SUSPENDED. All are
 * signalled first and waited for afterwards; again for threads that one of them created meanwhile.
 * resumed: gets the threads whose count went down */
void tt_suspend_process_threads(bool resume, std::vector<DWORD> *resumed)
{
    struct item { tt_thread *t; uint32_t gen; bool wait; };
    std::vector<item> ts;
    std::unordered_set<tt_thread *> seen;
    size_t seen_synced = 0;
    bool seen_ok = true;
    for (size_t done = 0;;) {
        if (done > 16 && seen_ok && seen_synced < done) {
            for (size_t i = seen_synced; i < done; i++) {
                if (!tt::try_hash_insert_probe(seen)) { seen_ok = false; seen.clear(); break; }
                seen.insert(ts[i].t);
            }
            if (seen_ok) seen_synced = done;
        }
        const bool use_hash = done > 16 && seen_ok;
        {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next) {
                bool known = t->finished;
                if (!known && done) {
                    if (use_hash) known = seen.count(t) != 0;
                    else for (size_t i = 0; i < done && !known; i++) known = ts[i].t == t;
                }
                if (!known) {
                    if (!tt::try_vec_grow(ts, ts.size() + 1u)) break;
                    tt_thread_ref(t);
                    ts.push_back({ t, 0, false });
                }
            }
        }
        if (resume || ts.size() == done) break;
        pthread_mutex_lock(&suspend_lock);
        const uint64_t signalled = tt_monotonic_100ns();
        for (size_t i = done; i < ts.size(); i++) {
            item &x = ts[i];
            if (__atomic_load_n(&x.t->finished, __ATOMIC_ACQUIRE) || x.t->user_susp + (x.t->suspended ? 1 : 0) >= 127) continue;
            __atomic_add_fetch(&x.t->user_susp, 1, __ATOMIC_RELEASE);
            x.wait = suspend_begin(x.t, &x.gen);
            if (x.wait && !suspend_signal(x.t)) {   /* gone */
                x.wait = false;
                if (x.t->user_susp > 0) __atomic_sub_fetch(&x.t->user_susp, 1, __ATOMIC_RELEASE);
                if (__atomic_sub_fetch(&x.t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(x.t);
            }
        }
        pthread_mutex_unlock(&suspend_lock);
        for (size_t i = done; i < ts.size(); i++) if (ts[i].wait) suspend_wait(ts[i].t, ts[i].gen, signalled, 0);
        done = ts.size();
    }
    if (!resume && tt_spawn_info) __atomic_fetch_or(&tt_spawn_info->flags, TT_SPAWN_EXT_SUSPENDED, __ATOMIC_RELEASE);   /* (as suspend_thread) */
    extern bool tt_spawn_main_try_resume(void);
    for (const item &x : ts) {
        if (resume && (resume_thread(x.t) || (x.t == main_thread && tt_spawn_main_try_resume())) && resumed &&
            tt::try_vec_grow(*resumed, resumed->size() + 1u))
            resumed->push_back(tt_thread_id(x.t));
        tt_thread_unref(x.t);
    }
}
/* a thread on its way to its start routine while the process is frozen: it waits here, before anything of the program
 * ran, until its stop count is 0 again (the freeze over and no SuspendThread meanwhile). It counts as not started
 * (dbg_gate): Get/SetThreadContext show and change its initial context, which it starts with (review 183 M1: it was
 * stopped by a signal, showed Titania's start code, and a changed RIP skipped its TLS and DLL_THREAD_ATTACH calls). */
void tt_process::freeze_gate(tt_thread *t)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* (its tid store before this load; tt_freeze_others: the other way round) */
    if (!__atomic_load_n(&dbg_freeze, __ATOMIC_SEQ_CST)) return;
    pthread_mutex_lock(&suspend_lock);
    if (!dbg_freeze || t->dbg_frozen || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&suspend_lock); return; }
    t->dbg_frozen = 1;
    t->dbg_gate = 1;
    __atomic_add_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&suspend_lock);
    for (;;) {
        uint32_t r = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) break;
        futex_op(&t->susp_req, FUTEX_WAIT_PRIVATE, (int)r, NULL);
    }
    pthread_mutex_lock(&suspend_lock);
    t->dbg_gate = 0;
    pthread_mutex_unlock(&suspend_lock);
}
extern void tt_token_thread_exit(tt_thread *t);   /* security.cpp */
extern void tt_user_thread_terminated(tt_thread *t); /* user32_rawinput.cpp */
extern void tt_console_thread_gone(tt_thread *t); /* console_input.cpp */
/* what tt_thread_finished does for a thread that ends itself, for one stopped for good (off suspend_lock) */
static void rundown_owned(tt_thread *t)
{
    tt_timer_rundown(t);
    tt_token_thread_exit(t);
}
extern void tt_undo_thread_ended(tt_thread *t);   /* seh_host_unwind.cpp */
extern void tt_com_thread_terminated(tt_thread *t);   /* misc.cpp */
extern "C" void tt_fiber_thread_terminated(tt_thread *t);   /* fiber.cpp */
extern void tt_heap_thread_gone(uint64_t serial);   /* kernel32_heap.cpp: what it kept of the heaps */
extern void tt_retire_obj_defer_enter(void), tt_retire_obj_defer_leave(void);   /* file.cpp */
extern WINAPI void tt_retire_obj_drain(void);   /* file.cpp */
extern void tt_tp_drain_retired(void);   /* threadpool.cpp */
extern void tt_state_drain_retired(void);   /* kernelbase_state_ext.cpp */
static void retire_obj_defer_undo(void *p)
{
    if (!p) return;
    ::tt_retire_obj_defer_leave();
}
static void rundown_terminated_body(tt_thread *t)
{
    ::tt_undo_thread_ended(t);   /* what others wait for in a call it was ended in */
    ::tt_com_thread_terminated(t);   /* COM apartment/MTA holds of a thread that bypassed tt_com_thread_exit */
    ::tt_user_thread_terminated(t);   /* the senders of its messages */
    thread_let_go(t, THREAD_STOPPED);
    susp_ctx_lock(t); pe_thread_gone(t); susp_ctx_unlock(t);   /* SetThreadContexts pending on its stack (parked: never freed) */
    ::tt_fiber_thread_terminated(t);   /* per-fiber TLS, held_parks, cross_parks, and borrowed conv_stacks */
    ::tt_console_thread_gone(t);
}
void tt_process::rundown_terminated(tt_thread *t)
{
    if (pthread_equal(t->pthread, pthread_self()) || tt_nosuspend > 0) {
        /* Self-rundown (term_deferred_entry blocks SIG_SUSPEND) or caller holds NoSuspend (terminate_thread):
         * do not construct/destroy UnwindUndo under tt_nosuspend >= 1 or push onto our own tt_undos. */
        ::tt_retire_obj_defer_enter();
        rundown_terminated_body(t);
        ::tt_retire_obj_defer_leave();
    } else {
        tt::UnwindUndo defer_undo(nullptr, retire_obj_defer_undo, /*at_end=*/true);
        tt_nosuspend_enter();
        ::tt_retire_obj_defer_enter();
        defer_undo.held((void *)1);
        tt_nosuspend_leave();
        rundown_terminated_body(t);
        tt_nosuspend_enter();
        defer_undo.held(nullptr);
        defer_undo.end();
        ::tt_retire_obj_defer_leave();
        tt_nosuspend_leave();
    }
    ::tt_retire_obj_drain();
    ::tt_tp_drain_retired();
    ::tt_state_drain_retired();
    ::tt_temp_resume_drain_retired();
    ::tt_heap_thread_gone(t->serial);
    rundown_owned(t);
}
/* A stopped thread that holds locks of an interrupted call (susp_in 5) gives them back before it counts as ended
 * (process_suspend.cpp, term_deferred_entry). For all threads of a call at once, then the wait: each may want a lock
 * another one holds. Not done after 250 ms (a call over gigabytes): it goes on by itself, as inside a no-suspend region. */
extern void tt_asleep_to_handler_locked(tt_thread *t, bool broadcast = false);   /* process_suspend.cpp */
static void term_release(tt_thread *t)
{
    if (__atomic_load_n(&t->susp_in, __ATOMIC_SEQ_CST) != 5 || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return;
    __atomic_store_n(&t->susp_in, 2, __ATOMIC_SEQ_CST);
    __atomic_store_n(&t->term_deferred, 2, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&t->susp_req, 1, __ATOMIC_ACQ_REL);
    futex_op(&t->susp_req, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL);
}
static void term_release_wait(tt_thread *t, uint64_t start)
{
    while (__atomic_load_n(&t->term_deferred, __ATOMIC_ACQUIRE) == 2) {
        uint64_t past = tt_monotonic_100ns() - start;
        if (past >= 2500000) break;
        struct timespec ts = { 0, (long)(2500000 - past) * 100 };
        futex_op(&t->term_deferred, FUTEX_WAIT_PRIVATE, 2, &ts);
    }
}
/* t was stopped for good: if it was in ExitProcess and had not stopped the others yet, the next one there ends the process. (Bug: that
 * one waited for the ended thread, 5 s until the watchdog.) */
extern bool tt_thread_terminated_later(tt_thread *t, DWORD code);   /* sync.cpp */
extern void tt_thread_told(tt_thread *t);
static bool stopped_for_good(tt_thread *t, DWORD code, bool later = false)
{
    const bool own = later ? tt_thread_terminated_later(t, code) : tt_thread_terminated_at_exit(t, code);
    pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    if (tid) __atomic_compare_exchange_n(&shutdown_tid, &tid, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    return own;
}
/* false: one of them ends the process itself (tt_exit_process) and was not stopped; none of them counts as ended here */
static bool terminate_other_threads(UINT code, bool teardown)
{
    tt_thread *self = tt_current();
    struct pending_stop { tt_thread *t; uint32_t gen; };
    struct target_ref { tt_thread *t; tt_object *obj; bool rundown; };
    pending_stop stack_stops[64];
    target_ref stack_targets[64];
    pending_stop *stops = stack_stops;
    target_ref *targets = stack_targets;
    size_t scap = 64, tcap = 64, nstops = 0, ntargets = 0;
    pthread_mutex_lock(&suspend_lock);
    uint64_t signalled;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        /* All of them are signalled first and waited for afterwards outside tt_threads_lock. */
        size_t total = 0;
        for (tt_thread *t = tt_threads; t; t = t->next) total++;
        if (total > scap) {
            if (pending_stop *hs = (pending_stop *)malloc(total * sizeof *hs)) { stops = hs; scap = total; }
            if (target_ref *ht = (target_ref *)malloc(total * sizeof *ht)) { targets = ht; tcap = total; }
        }
        signalled = tt_monotonic_100ns();
        for (tt_thread *t = tt_threads; t; t = t->next) {
            if (t == self || t->finished) continue;
            if (ntargets < tcap) {
                tt_object *obj = t->handle_obj;
                if (obj) __atomic_add_fetch(&obj->refs, 1, __ATOMIC_ACQ_REL);
                tt_thread_ref(t);
                targets[ntargets++] = { t, obj, false };
            }
            if (!__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE)) continue;
            uint32_t gen;
            __atomic_add_fetch(&t->ctx_pins, 1, __ATOMIC_RELEASE);
            if (suspend_begin(t, &gen, /*wake_look=*/false)) {
                if (suspend_signal(t)) {
                    if (nstops < scap) {
                        tt_thread_ref(t);
                        stops[nstops].t = t;
                        stops[nstops++].gen = gen;
                    }
                } else {
                    if (t->ctx_pins > 0) __atomic_sub_fetch(&t->ctx_pins, 1, __ATOMIC_RELEASE);
                    if (__atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
                }
            }
        }
    }
    pthread_mutex_unlock(&suspend_lock);
    for (size_t i = 0; i < nstops; i++) {
        suspend_wait(stops[i].t, stops[i].gen, signalled, signalled);
        tt_thread_unref(stops[i].t);
    }
    pthread_mutex_lock(&suspend_lock);
    /* (after the wait: whoever is stopped by now claims nothing any more) */
    const bool done = !__atomic_load_n(&exit_tid, __ATOMIC_ACQUIRE);
    for (size_t i = 0; done && i < ntargets; i++) {
        tt_asleep_to_handler_locked(targets[i].t, false);
        term_release(targets[i].t);
    }
    uint64_t released = tt_monotonic_100ns();
    for (size_t i = 0; done && i < ntargets; i++) term_release_wait(targets[i].t, released);
    /* the stopped threads are terminated as far as the program can tell: their handles are
     * signalled with the exit code, their mutexes abandoned (outside tt_threads_lock!) */
    for (size_t i = 0; done && i < ntargets; i++)
        if (!__atomic_load_n(&targets[i].t->finished, __ATOMIC_ACQUIRE))
            targets[i].rundown = !stopped_for_good(targets[i].t, code) && teardown;   /* (deferred: it tears down itself) */
    pthread_mutex_unlock(&suspend_lock);
    /* their sockets, I/O, registry watches, timer APCs and impersonation tokens: these take their own locks, so never
     * under suspend_lock (as TerminateThread) */
    for (size_t i = 0; i < ntargets; i++) {
        tt_thread *t = targets[i].t;
        if (targets[i].rundown) rundown_terminated(t);
        if (targets[i].obj) tt_object_release(targets[i].obj);
        tt_thread_unref(t);
    }
    if (stops != stack_stops) free(stops);
    if (targets != stack_targets) free(targets);
    return done;
}
void tt_trace_exit(const char *what, const void *caller, const void *h, unsigned code);   /* loader.cpp (TITANIA_DEBUG=1) */
static WINAPI void tt_ExitProcess(UINT code)
{
    if (tt_debug) tt_trace_exit("ExitProcess", __builtin_return_address(0), NULL, code);
    tt_process_shutdown(code);
}
static WINAPI BOOL tt_TerminateProcess(HANDLE h, UINT code)
{
    TT_TRACE("TerminateProcess(%p, %u)\n", h, code);
    if (h == (HANDLE)(LONG_PTR)-1) {
        const void *caller = __builtin_return_address(0);
        if (tt_debug) tt_trace_exit("TerminateProcess", caller, h, code);
        tt_log_self_terminate("TerminateProcess", caller, code);
        tt_exit_process((int)code);
    }
    extern bool tt_spawn_terminate_obj(tt_object *o, UINT code);
    extern bool tt_spawn_obj_ended(tt_object *o);
    DWORD rights = 0;
    tt::Ref po = tt_ref_rights(h, TT_OBJ_PROCESS, &rights);
    if (!po) { tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE; }
    if (!tt_rights_any(rights, 0x1 /* PROCESS_TERMINATE */)) { tt_set_last_nt_error((NTSTATUS)0xC0000022); return FALSE; }
    if (tt_process_is_self(po.get()) && !tt_spawn_obj_ended(po.get())) {
        const void *caller = __builtin_return_address(0);
        if (tt_debug) tt_trace_exit("TerminateProcess", caller, h, code);
        tt_log_self_terminate("TerminateProcess", caller, code);
        tt_exit_process((int)code);
    }
    if (tt_spawn_terminate_obj(po.get(), code)) return TRUE;
    tt_set_last_nt_error(po->u.process.host ? (NTSTATUS)0xC0000022 : (NTSTATUS)0xC000010A);
    return FALSE;
}
/* Another thread: stopped where it is (outside Titania's own locks, as SuspendThread stops it) and
 * parked for good; to the program it has ended: its handle is signalled with the exit code, its
 * mutexes are abandoned, no DLL detach runs; its stack is freed (tt_stopped_stack_free). The process
 * ends when the remaining threads end. Bug: this was a stub that failed without an error code. */
static void terminate_thread(tt_thread *t, DWORD code);
BOOL tt_thread_terminate(HANDLE h, DWORD code)   /* NtTerminateThread (ntdll_thread.cpp) */
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    if (!t) {
        if (href && tt_thread_obj_remote(href.get())) {   /* a child's primary thread, another process's */
            if (!tt_rights_any(rights, 0x1 /* THREAD_TERMINATE */)) { tt_set_last_nt_error((NTSTATUS)0xC0000022); return FALSE; }
            return tt_rthread_terminate(href.get(), code);
        }
        tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE;
    }
    if (!tt_rights_any(rights, 0x1 /* THREAD_TERMINATE */)) { tt_set_last_nt_error((NTSTATUS)0xC0000022); return FALSE; }
    if (t == tt_current()) tt_ExitThread(code);
    terminate_thread(t, code);
    drop_live(t, code);
    return TRUE;
}
extern bool tt_tp_owns_thread(const tt_thread *t);   /* threadpool.cpp */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
/* ntdll!TpCheckTerminateWorker: Windows raises STATUS_INVALID_THREAD in the caller that ends a thread of a pool (NULL: its own),
 * the handle as parameter (sweep197, 198, 201; bug: the thread ended, waits for its callbacks hung, a pool of one was dead) */
void tt_tp_check_terminate(HANDLE h)
{
    {
        tt::Ref ref; tt_thread *t = h ? thread_from_handle(h, ref) : tt_current();
        if (!t || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || !tt_tp_owns_thread(t)) return;
    }
    ULONG_PTR arg = (ULONG_PTR)h;
    tt_RaiseException(0xC000071C, 0, 1, &arg);
}
static WINAPI BOOL tt_TerminateThread(HANDLE h, DWORD code)
{
    if (h) tt_tp_check_terminate(h);   /* (NULL is no thread: FALSE, error 6) */
    return tt_thread_terminate(h, code);
}
/* everything but the drop from the live threads (no TEB needed) */
static void terminate_thread(tt_thread *t, DWORD code)
{
    tt::NoSuspend whole;   /* (ended in the middle we would leave a handle that is never signalled) */
    pthread_mutex_lock(&suspend_lock);
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&suspend_lock); return; }
    bool killed = false;
    if (t != main_thread) {   /* a created thread (even start==NULL) that has not reached its start routine ends without being stopped (thread_trampoline) */
        uint32_t st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE);
        while (st != START_RUNNING && !(killed = __atomic_compare_exchange_n(&t->resume_futex, &st, START_KILLED, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))) { }
    }
    bool killed_running = false, teardown = false;
    if (killed) {
        /* it still runs (up to the check before its start routine), so its wait and mutex lists are its own:
         * close and drain its APC queues before signalling the handle so waiters see reserve objects released */
        tt_apc_drain_free(t);
        static const struct rusage none = {};   /* (it never ran the program's code) */
        tt_thread_end_stamp(t, &none);
        tt_object *o = t->handle_obj;
        tt_obj_lock(o);
        t->exit_code = code;
        __atomic_store_n(&t->finished, 1, __ATOMIC_RELEASE);
        extern void tt_susp_in_wake(tt_thread *t);
        tt_susp_in_wake(t);
        tt_obj_wake_locked(o);
        tt_obj_unlock(o);
        tt_look_wake();
        tt_proclist_thread_remove((DWORD)t->tid);
        tt_proclist_thread_ended((DWORD)t->tid, code);
        tt_futex_wake(&t->resume_futex, 1);
        t->dbg_frozen = 0;
        t->ctx_pins = 0;
        __atomic_store_n(&t->user_susp, 0, __ATOMIC_RELEASE);
        if (__atomic_exchange_n(&t->susp_count, 0, __ATOMIC_ACQ_REL) > 0) susp_release(t);   /* SuspendThread or a freeze had stopped it on its way: let it get to its end */
    } else {
        for (;;) {
            DWORD ignored; suspend_thread(t, true, &ignored);   /* (no TEB write: the handle broker gets here) */
            tt_asleep_to_handler_locked(t, false);
            if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0) break;
        }
        /* it may have ended by itself meanwhile (its exit code stays) */
        if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            killed_running = true;
            term_release(t);
            term_release_wait(t, tt_monotonic_100ns());
            if (t == main_thread) { tt_thread_end_stamp(t, nullptr); tt_spawn_main_ending(t, code); }
            teardown = !stopped_for_good(t, code, true);
        }
    }
    pthread_mutex_unlock(&suspend_lock);
    if (teardown) rundown_terminated(t);
    else if (killed_running) {   /* (it does the rest itself, once it leaves its region) */
        tt_dbg_thread_teardown(t);
        extern void tt_port_thread_exit(tt_thread *); tt_port_thread_exit(t);
    }
    if (teardown) { extern void tt_stopped_stack_free(tt_thread *); tt_stopped_stack_free(t); }
    if (killed_running && t->tid) { extern void tt_user_attach_thread_exit(DWORD); tt_user_attach_thread_exit((DWORD)t->tid); }
    if (teardown) tt_thread_told(t);
    if (t == main_thread) tt_spawn_main_ended(t->exit_code);   /* the parent's handle of it (its own code if it ended first) */
    whole.leave();
    if (teardown) {
        ::tt_retire_obj_drain();
        ::tt_tp_drain_retired();
        ::tt_state_drain_retired();
        ::tt_temp_resume_drain_retired();
    }
}

/* The handle broker (a native thread, no TEB) does a call on our primary thread for the parent, which holds the
 * thread handle CreateProcess gave it: 0 or a Win32 error. */
/* TerminateThread from another process, on a native thread: the last thread ends the process with its code, as
 * TerminateProcess ends it (no ExitProcess here: this thread has no TEB) */
static DWORD terminate_for_peer(tt_thread *t, DWORD code)
{
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return 0;
    terminate_thread(t, code);
    if (__atomic_exchange_n(&t->counted, false, __ATOMIC_ACQ_REL) && __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL) == 0) {
        tt_audio_process_exit();
        tt_console_exit();   /* the terminal's mode */
        if (tt_own_exit_claim(code)) kill(getpid(), SIGKILL);
        for (;;) pause();
    }
    return 0;
}
DWORD tt_main_thread_id(void) { tt_thread *t = main_thread; return t && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) ? (DWORD)t->tid : 0; }
bool tt_is_main_thread(const tt_thread *t) { return t && t == main_thread; }
DWORD tt_main_thread_op(int op, DWORD arg, CONTEXT *c, DWORD *out)
{
    tt_thread *t = main_thread;
    if (!t) return ERROR_INVALID_HANDLE;
    *out = 0;
    switch (op) {
    case TT_MT_SUSPEND: {
        DWORD err = 0;
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return ERROR_ACCESS_DENIED;
        DWORD prev = suspend_thread(t, false, &err);
        if (prev == (DWORD)-1) return err;
        *out = prev;
        return 0;
    }
    case TT_MT_RESUME: *out = resume_thread(t); return 0;
    case TT_MT_GETCTX: case TT_MT_SETCTX: return c ? thread_context(t, c, op == TT_MT_SETCTX, tt_ctx_ymm_of(c)) : ERROR_INVALID_PARAMETER;
    case TT_MT_TERMINATE: return terminate_for_peer(t, arg);
    default: return ERROR_INVALID_PARAMETER;
    }
}
/* the handle broker's calls on any thread of ours by its id, for another process (its OpenThread handles, a debugger's
 * thread handles; hbroker.cpp HB_TTHREAD), on a native thread: 0 or a Win32 error. INFO fills *info. */
DWORD tt_thread_op_by_id(DWORD tid, int op, DWORD arg, CONTEXT *c, DWORD *out, tt_rthread_info *info)
{
    tt_object *o = tt_thread_object_by_id(tid);
    if (!o) {
        extern void tt_wait_main_thread_registered(DWORD tid);
        tt_wait_main_thread_registered(tid);
        o = tt_thread_object_by_id(tid);
    }
    if (!o) {
        DWORD dcode = 0;
        if (op == TT_MT_INFO && info && tt_thread_dead_exit_code(tid, &dcode)) {
            if (out) *out = 0;
            *info = {};
            info->exit_code = dcode;
            info->ended = 1;
            return 0;
        }
        return ERROR_INVALID_PARAMETER;   /* (what OpenThread says for a thread that does not exist) */
    }
    tt_thread *t = o->u.thread.t;
    DWORD err = 0;
    *out = 0;
    bool ended = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE);
    extern bool tt_spawn_main_is_suspended(void);
    extern bool tt_spawn_main_try_resume(void);
    bool is_main = (t == main_thread);
    switch (op) {
    case TT_MT_SUSPEND: {
        if (ended) { err = ERROR_ACCESS_DENIED; break; }
        DWORD prev = suspend_thread(t, false, &err);
        if (prev != (DWORD)-1) {
            *out = prev + (is_main && tt_spawn_main_is_suspended() ? 1u : 0u);
            err = 0;
        }
        break;
    }
    case TT_MT_RESUME: {
        if (ended) { *out = 0; break; }
        DWORD prev = resume_thread(t);
        if (is_main && tt_spawn_main_is_suspended()) {
            *out = prev > 0 ? prev + 1u : (tt_spawn_main_try_resume() ? 1u : 0u);
        } else {
            *out = prev;
        }
        break;
    }
    case TT_MT_GETCTX: case TT_MT_SETCTX:
        if (!c) { err = ERROR_INVALID_PARAMETER; break; }
        if (ended) { err = ERROR_ACCESS_DENIED; break; }
        {
            extern bool tt_spawn_main_not_running(void);
            extern DWORD tt_spawn_main_context(CONTEXT *c, bool set, tt_ymm *ymm);
            DWORD se = (is_main && tt_spawn_main_not_running()) ? tt_spawn_main_context(c, op == TT_MT_SETCTX, tt_ctx_ymm_of(c)) : 0xFFFFFFFFu;
            err = se != 0xFFFFFFFFu ? se : thread_context(t, c, op == TT_MT_SETCTX, tt_ctx_ymm_of(c));
        }
        if (!err && op == TT_MT_GETCTX && arg) tt_dr_show_ran(t, c);   /* (arg: a 64-bit program asks a 32-bit one) */
        break;
    case TT_MT_TERMINATE:
        {
            extern bool tt_spawn_main_not_running(void);
            extern DWORD tt_spawn_main_terminate(DWORD code);
            DWORD se = (is_main && tt_spawn_main_not_running()) ? tt_spawn_main_terminate(arg) : 0xFFFFFFFFu;
            err = se != 0xFFFFFFFFu ? se : terminate_for_peer(t, arg);
        }
        break;
    case TT_MT_BOOST:
        if (arg & 2u) thread_boost_set(t, arg & 1u);
        *out = tt_thread_boost_get(t);
        break;
    case TT_MT_INFO:
        if (!info) { err = ERROR_INVALID_PARAMETER; break; }
        {
            extern void *tt_ntdll_rtl_user_thread_start(void);
            extern void *tt_ntdll_svc_thread_start(void);
            void *sa = __atomic_load_n(&t->win32_start, __ATOMIC_ACQUIRE);
            if (!sa) sa = (void *)t->start;
            if (sa && tt_code_is_titania(sa)) sa = tt_ntdll_svc_thread_start() ?: tt_ntdll_rtl_user_thread_start();
            info->teb = (uint64_t)(uintptr_t)t->teb; info->start = (uint64_t)(uintptr_t)sa;
        }
        info->exit_code = ended ? t->exit_code : 0x103 /* STILL_ACTIVE */; info->ended = ended;
        break;
    default: err = ERROR_INVALID_PARAMETER;
    }
    tt_object_release(o);
    return err;
}
/* the ids and TEBs of our program's threads, from the skip'th on: how many were written (hbroker HB_TTHREAD's LIST) */
uint32_t tt_thread_list_ids(tt_rthread_ent *e, uint32_t max, uint32_t skip)
{
    uint32_t n = 0, i = 0;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t && n < max; t = t->next) {
        if (t->finished || !t->tid || !t->teb) continue;
        if (i++ < skip) continue;
        e[n].tid = (uint32_t)t->tid; e[n].pad = 0; e[n].teb = (uint64_t)(uintptr_t)t->teb; n++;
    }
    return n;
}
/* The ideal processor: a scheduling hint Linux has no equivalent of, kept per thread so the calls report it back.
 * Audit 5.5: SetThreadIdealProcessor returned 0 for any handle and processor; Windows fails an invalid handle
 * (ERROR_INVALID_HANDLE) and a processor past 64 (ERROR_INVALID_PARAMETER) with (DWORD)-1;
 * MAXIMUM_PROCESSORS (64, 32 for 32-bit programs) only queries. */
struct PROCESSOR_NUMBER_ { WORD Group; BYTE Number, Reserved; };
static constexpr size_t TEB_IDEAL_PROC_OFF = TT_64 ? 0x1744u : 0x0F74u;
static inline void mirror_teb_ideal_cpu(tt_thread *t, uint8_t cpu)
{
    uint8_t *teb = t ? __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE) : NULL;
    if (teb) {
        PROCESSOR_NUMBER_ pn = { 0, cpu, 0 };
        tt_poke_copy(teb + TEB_IDEAL_PROC_OFF, &pn, sizeof pn);
#if !TT_64
        tt_poke_copy(tt_teb64_of(teb) + TEB64_CurrentIdealProcessor, &pn, sizeof pn);
#endif
    }
}
static inline uint8_t read_teb_ideal_cpu(tt_thread *t)
{
    uint8_t *teb = t ? __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE) : NULL;
    uint8_t v = 0;
    if (teb && tt_peek_u8(teb + TEB_IDEAL_PROC_OFF + 2u, &v)) return v;
    return __atomic_load_n(&t->ideal_cpu, __ATOMIC_RELAXED);
}
static WINAPI DWORD tt_SetThreadIdealProcessor(HANDLE h, DWORD p)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return (DWORD)-1; }
    if (!tt_rights_any(rights, 0x20u /* THREAD_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
    if (!t) {
        if (p > 64u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
        uint32_t raw = p | (TT_64 ? 0u : 0x80000000u);
        std::string d((const char *)&raw, sizeof raw);
        if (LONG st = tt_rthread_value(href.get(), true, 13, d)) { tt_set_last_nt_error((NTSTATUS)st); return (DWORD)-1; }
        if (d.size() != sizeof(uint32_t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
        uint32_t prev = 0; memcpy(&prev, d.data(), sizeof prev);
        return prev;
    }
    DWORD prev = read_teb_ideal_cpu(t);
    /* the kernel (64-bit under WOW64 too) only rejects a processor past its MAXIMUM_PROCESSORS (64); one this machine
     * does not have is accepted and changes nothing (Win11: 33 from a WOW64 program succeeds) */
    if (p > 64u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (DWORD)-1; }
    if (p == 64u || (!TT_64 && p == 32u) || p >= (DWORD)tt_ncpus()) return prev;
    __atomic_store_n(&t->ideal_cpu, (uint8_t)p, __ATOMIC_RELAXED);
    mirror_teb_ideal_cpu(t, (uint8_t)p);
    return prev;
}
static WINAPI BOOL tt_SetThreadIdealProcessorEx(HANDLE h, PROCESSOR_NUMBER_ *p, PROCESSOR_NUMBER_ *prev)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    PROCESSOR_NUMBER_ pn = {};
    if (!tt_peek_copy(&pn, p, sizeof pn)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (pn.Group || pn.Reserved || pn.Number >= tt_ncpus()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_rights_any(rights, 0x20u /* THREAD_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (prev && !tt_mem_writable(prev, sizeof *prev)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!t) {
        std::string d((const char *)&pn, sizeof pn);
        if (LONG st = tt_rthread_value(href.get(), true, 33, d)) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        if (prev) {
            PROCESSOR_NUMBER_ out = {};
            if (d.size() == sizeof out) memcpy(&out, d.data(), sizeof out);
            if (!tt_mem_writable(prev, sizeof *prev) || !tt_poke_copy(prev, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        }
        return TRUE;
    }
    uint8_t old = read_teb_ideal_cpu(t);
    __atomic_store_n(&t->ideal_cpu, pn.Number, __ATOMIC_RELAXED);
    mirror_teb_ideal_cpu(t, pn.Number);
    if (prev) {
        PROCESSOR_NUMBER_ out = { 0, old, 0 };
        if (!tt_mem_writable(prev, sizeof *prev) || !tt_poke_copy(prev, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return TRUE;
}
static WINAPI BOOL tt_GetThreadIdealProcessorEx(HANDLE h, PROCESSOR_NUMBER_ *p)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_rights_any(rights, 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!tt_mem_writable(p, sizeof *p)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    PROCESSOR_NUMBER_ out = {};
    if (!t) {
        std::string d;
        if (LONG st = tt_rthread_value(href.get(), false, 33, d)) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        if (d.size() != sizeof out) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        memcpy(&out, d.data(), sizeof out);
    } else {
        out.Number = read_teb_ideal_cpu(t);
    }
    if (!tt_mem_writable(p, sizeof *p) || !tt_poke_copy(p, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

/* GetThreadIOPendingFlag: on Windows a thread's I/O requests are queued to it, and the flag tells a thread pool whether
 * retiring the thread would cancel I/O. Titania's pending I/O belongs to the file object and completes on its worker
 * or io_uring whatever the issuing thread does, so no thread ever has I/O that depends on it: FALSE for every thread */
static WINAPI TT_NOSP BOOL tt_GetThreadIOPendingFlag(HANDLE h, BOOL *pending)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x40u /* THREAD_QUERY_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    BOOL val = FALSE;
    if (!pending || !tt_mem_writable(pending, sizeof *pending) || !tt_poke_copy(pending, &val, sizeof val)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* SetProcessPriorityBoost / GetProcessPriorityBoost: the flag is kept and reads back (Linux has no dynamic
 * boost to turn off); another process's is kept there (one that does not answer: ERROR_ACCESS_DENIED to set, off) */
static WINAPI BOOL tt_SetProcessPriorityBoost(HANDLE h, BOOL disable)
{
    tt::Ref o; DWORD rights = 0; bool self = false;
    if (!proc_of_rights(h, o, &rights, &self)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x200 /* PROCESS_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!self) {
        uint8_t d[24] = {}; d[0] = disable != 0;
        bool reached; LONG st = tt_process_info_remote(h, true, 22, d, &reached);
        if (st) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        return TRUE;
    }
    uint8_t d[24] = {}; d[0] = disable != 0;
    tt_proc_page_info(tt_proc_page_self(), true, 22, d, ~0u);
    return TRUE;
}
static WINAPI BOOL tt_GetProcessPriorityBoost(HANDLE h, BOOL *disabled)
{
    tt::Ref o; DWORD rights = 0; bool self = false;
    if (!proc_of_rights(h, o, &rights, &self)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!disabled || !tt_mem_writable(disabled, sizeof *disabled)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    BOOL val = FALSE;
    if (self) {
        val = (__atomic_load_n(&tt_proc_page_self()->boost, __ATOMIC_RELAXED) & 1) ? TRUE : FALSE;
    } else {
        uint8_t d[24] = {}; bool reached;
        val = (!tt_process_info_remote(h, false, 22, d, &reached) && reached && d[0]) ? TRUE : FALSE;
    }
    if (!tt_mem_writable(disabled, sizeof *disabled) || !tt_poke_copy(disabled, &val, sizeof val)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* NtQuery/NtSetInformationProcess's scheduling classes (ntdll.cpp checked the handle and its access):
 * ProcessPriorityClass (18), ProcessAffinityMask (21), ProcessPriorityBoost (22), ProcessIoPriority (33).
 * Returns an NTSTATUS. Another process's are set and read there (tt_process_info_remote). */
LONG tt_process_sched_info(bool set, HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    const LONG ok = 0, bad_len = (LONG)0xC0000004, bad_param = (LONG)0xC000000D, denied = (LONG)0xC0000022, no_priv = (LONG)0xC0000061;
    bool self = is_current_process(h);
    ULONG need = cls == 18 ? 2 : cls == 21 ? (ULONG)sizeof(ULONG_PTR) : 4;
    if (ret && !set) *ret = need;
    if (len != need) return bad_len;
    if (!buf) return (LONG)0xC0000005;                                         /* STATUS_ACCESS_VIOLATION */
    uint8_t *b = (uint8_t *)buf;
    switch (cls) {
    case 18:
        if (!set) {
            /* (NtQueryInformationProcess checked the handle; no Win32 last error from an Nt call: review 248 N2) */
            DWORD c = self ? page_class(tt_proc_page_self()) : remote_class(h);
            b[0] = 0; b[1] = 2;
            for (int i = 1; i < 7; i++) if (nt_classes[i] == c) b[1] = (uint8_t)i;
            return ok;
        }
        if (b[1] > 6) return bad_param;
        if (b[1] == 4 && !tt_privilege_enabled(14 /* SeIncreaseBasePriorityPrivilege */)) return no_priv;
        return set_priority_class_local(h, nt_classes[b[1] ? b[1] : 2]) ? ok : denied;
    case 21: {
        if (!set) {
            uint8_t d[24] = {}; bool reached = true;
            if (self) { uint64_t m64 = process_mask(); memcpy(d, &m64, 8); }
            else if (tt_process_info_remote(h, false, 21, d, &reached) || !reached) { uint64_t m64 = system_mask(); memcpy(d, &m64, 8); }
            uint64_t m64; memcpy(&m64, d, 8);
            ULONG_PTR m = (ULONG_PTR)m64;
            memcpy(b, &m, sizeof m);
            return ok;
        }
        ULONG_PTR m; memcpy(&m, b, sizeof m);
        if (!m || (m & ~system_mask())) return bad_param;
        if (self) { set_affinity(m); return ok; }
        uint8_t d[24] = {}; uint64_t m64 = m; memcpy(d, &m64, 8);
        bool reached; return tt_process_info_remote(h, true, 21, d, &reached);
    }
    case 22: case 33: {   /* another process's: kept there (one that does not answer: STATUS_ACCESS_DENIED to set, the default) */
        ULONG v; memcpy(&v, b, 4);
        uint8_t d[24] = {}; memcpy(d, &v, 4);
        bool reached;
        if (!set) {
            if (self) tt_proc_page_info(tt_proc_page_self(), false, cls, d, ~0u);
            else if (tt_process_info_remote(h, false, cls, d, &reached) || !reached) { memset(d, 0, sizeof d); d[0] = cls == 33 ? 2 : 0; }
            memcpy(b, d, 4);
            return ok;
        }
        if (cls == 33 && v >= 4) return bad_param;                             /* IoPriorityCritical (4)+ rejected from user mode */
        if (cls == 33 && v == 3 && !tt_privilege_enabled(14)) return no_priv;  /* IoPriorityHigh needs SeIncreaseBasePriorityPrivilege */
        return self ? tt_proc_page_info(tt_proc_page_self(), true, cls, d, ~0u) : tt_process_info_remote(h, true, cls, d, &reached);
    }
    }
    return (LONG)0xC0000003;                                                   /* STATUS_INVALID_INFO_CLASS */
}
/* a process's settings on its shared page p (proc_page.h), its own or another's: the caller checked the handle's rights and
 * the privilege, the value is checked again. il: the caller's integrity RID (~0u: no matter). REALTIME and I/O priority
 * high/critical need SeIncreaseBasePriorityPrivilege, which only an elevated token has: a caller below high integrity is
 * refused them here too (review 248 L1). The level is the caller's process token's, its privilege check its effective
 * token's: a below-high token that holds the privilege (a custom one from CreateProcessAsUser) gets HIGH for REALTIME
 * here, where Windows grants it (review 248 N4; rare). No TEB is needed (the broker's thread calls it) */
int32_t tt_proc_page_info(tt_proc_page *p, bool set, int cls, uint8_t *d, uint32_t il)
{
    (void)il;   /* privilege is checked on the caller's token (Win11 26100 threads:651-655 allows medium-IL with SeIncreaseBasePriorityPrivilege) */
    const LONG bad = (LONG)0xC000000D;
    DWORD v; memcpy(&v, d, 4);
    auto get = [](const uint32_t &x) { return __atomic_load_n(&x, __ATOMIC_ACQUIRE); };
    switch (cls) {
    case 5:   /* ProcessBasePriority (a query: for ProcessBasicInformation) */
        if (!set) { v = (DWORD)page_base_priority(p); break; }
        if (v < 1 || v > 31) return bad;
        page_set_base_priority(p, (LONG)v);
        return 0;
    case 18: {
        if (!set) { v = page_class(p); break; }
        if (!class_ok(v)) return bad;
        LONG bp = class_base(v);
        if (p == tt_proc_page_self()) {
            {
                tt::SysvScopedRdLock rlk(tt_threads_lock);
                tt::SysvScopedLock l(nt_prio_lock);
                DWORD old_c = page_class(p);
                __atomic_store_n(&p->prio_class, v, __ATOMIC_RELEASE);
                __atomic_store_n(&p->base_prio, (uint32_t)bp, __ATOMIC_RELAXED);
                uint32_t gen = __atomic_add_fetch(&p->prio_gen, 1u, __ATOMIC_ACQ_REL);
                if (old_c != v && !abs_prio_threads.empty()) {
                    LONG lo = v == 0x100 ? 16 : 1, hi = v == 0x100 ? 31 : 15;
                    for (tt_thread *t = tt_threads; t; t = t->next) {
                        auto it = abs_prio_threads.find(t->serial);
                        if (it == abs_prio_threads.end()) continue;
                        int tp = __atomic_load_n(&t->priority, __ATOMIC_RELAXED);
                        LONG np = bp + tp;
                        if (np < lo) np = lo;
                        else if (np > hi) np = hi;
                        __atomic_store_n(&t->priority, (int)(np - bp), __ATOMIC_RELAXED);
                        it->second = { gen, v };
                    }
                }
            }
            extern void tt_proclist_set_base_priority(DWORD pid, LONG bp);
            tt_proclist_set_base_priority(0, bp);
            return 0;
        }
        __atomic_store_n(&p->prio_class, v, __ATOMIC_RELEASE);
        page_set_base_priority(p, bp);
        return 0;
    }
    case 22: {
        uint32_t o = get(p->boost);
        if (!set) { v = o & 1; break; }
        while (!__atomic_compare_exchange_n(&p->boost, &o, ((o | 1) + 1) | (v != 0), false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
        return 0;
    }
    case 33:
        if (!set) { v = get(p->io_prio); if (v >= 5) v = 2; break; }
        if (v >= 4) return bad;
        __atomic_store_n(&p->io_prio, v, __ATOMIC_RELEASE);
        return 0;
    case 39:
        if (!set) { v = get(p->page_prio); if (v > 5) v = 5; break; }
        if (v > 5) return bad;
        __atomic_store_n(&p->page_prio, v, __ATOMIC_RELEASE);
        return 0;
    case 77: {
        uint32_t w[2]; uint64_t both;
        if (set) {
            memcpy(w, d, 8);
            if ((w[0] & ~5u) || (w[1] & ~w[0])) return bad;
            __atomic_store_n(&p->throttle, w[0] | (uint64_t)w[1] << 32, __ATOMIC_RELEASE);
            return 0;
        }
        both = __atomic_load_n(&p->throttle, __ATOMIC_ACQUIRE);
        w[0] = (uint32_t)both & 5u; w[1] = (uint32_t)(both >> 32) & w[0];
        memcpy(d, w, 8);
        return 0;
    }
    case 1: {
        uint64_t m[2]; uint32_t f; memcpy(m, d, 16); memcpy(&f, d + 16, 4);
        auto flags_ok = [](uint32_t x) { return !(x & ~0xFu) && (x & 3) != 3 && (x & 0xC) != 0xC; };
        if (set) {
            if (!flags_ok(f) || m[0] > m[1]) return bad;
            if (p->bits == 32 && m[1] >= UINT32_MAX) return bad;
            __atomic_store_n(&p->ws_low, (uint32_t)(m[0] & 0xFFF) | (uint32_t)(m[1] & 0xFFF) << 12, __ATOMIC_RELAXED);
            m[0] >>= 12; m[1] >>= 12;   /* shortcut: limits from 16 TiB on become 16 TiB; wider fields when a program needs more */
            __atomic_store_n(&p->ws, (m[0] > UINT32_MAX ? UINT32_MAX : m[0]) | (m[1] > UINT32_MAX ? UINT32_MAX : m[1]) << 32, __ATOMIC_RELEASE);
            uint32_t keep = (f & 3 ? 0 : 3u) | (f & 0xC ? 0 : 0xCu), o = get(p->ws_flags);
            while (!__atomic_compare_exchange_n(&p->ws_flags, &o, (o & keep) | f, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
            return 0;
        }
        uint64_t w = __atomic_load_n(&p->ws, __ATOMIC_ACQUIRE); f = get(p->ws_flags);
        if ((uint32_t)w > w >> 32 || !flags_ok(f)) { w = 50 | 345ull << 32; f = 0x2 | 0x8; }   /* (someone else's nonsense) */
        const uint32_t low = get(p->ws_low);
        m[0] = (uint64_t)(uint32_t)w << 12 | (low & 0xFFF); m[1] = (w >> 32) << 12 | (low >> 12 & 0xFFF);
        memcpy(d, m, 16); memcpy(d + 16, &f, 4);
        return 0;
    }
    default: return (LONG)0xC0000003;
    }
    memcpy(d, &v, 4);
    return 0;
}
/* the affinity mask another process sets or reads here (through the broker: it moves our threads): d uint64 process
 * mask, system mask */
LONG tt_process_affinity_serve(bool set, uint8_t *d)
{
    uint64_t m[2]; memcpy(m, d, sizeof m);
    if (!set) { m[0] = process_mask(); m[1] = system_mask(); memcpy(d, m, sizeof m); return 0; }
    if (!m[0] || (m[0] & ~(uint64_t)system_mask())) return (LONG)0xC000000D;
    set_affinity((DWORD_PTR)m[0]);
    return 0;
}
/* the process mask a new process inherits (documented: that of its parent, also of the one PROC_THREAD_ATTRIBUTE_PARENT_PROCESS
 * names; never a thread's); 0: every processor. Titania processes of one start number the processors alike */
uint64_t tt_spawn_affinity(DWORD parent)
{
    uint64_t d[3] = {}; bool reached;
    if (!parent) return __atomic_load_n(&proc_affinity, __ATOMIC_RELAXED);
    return !tt_hbroker_pinfo((pid_t)parent, false, 21, (uint8_t *)d, &reached) && reached && d[0] != d[1] ? d[0] : 0;
}
/* the new process, before its first program thread runs */
void tt_spawn_affinity_adopt(uint64_t m)
{
    m &= system_mask();
    if (m) set_affinity((DWORD_PTR)m);
}

/* Get/SetThreadInformation: ThreadMemoryPriority (0: MEMORY_PRIORITY_LOWEST..NORMAL, 0-5) and ThreadPowerThrottling
 * (3: THREAD_POWER_THROTTLING_STATE v1, EXECUTION_SPEED only) are hints, kept per thread and read back;
 * ThreadAbsoluteCpuPriority (1) sets the base priority (below); ThreadDynamicCodePolicy (2) is the thread's ACG opt-out, allowed
 * (and read back) only under ProcessDynamicCodePolicy with AllowThreadOptOut (ERROR_ACCESS_DENIED otherwise). Wrong sizes: ERROR_BAD_LENGTH. */
static WINAPI BOOL tt_SetThreadInformation(HANDLE h, int cls, void *info, DWORD size)
{
    if (cls < 0 || cls > 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* a THREAD_POWER_THROTTLING_STATE of the wrong size is an invalid parameter on Windows, not a bad length */
    if (size != (cls == 3 ? 12u : 4u)) { tt_set_last_error(cls == 3 ? ERROR_INVALID_PARAMETER : ERROR_BAD_LENGTH); return FALSE; }
    ULONG v[3];
    if (!info || !tt_peek_copy(v, info, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    /* Win11 26100 (threads:1083, 1086): ThreadMemoryPriority valid range is 1..5, validated before handle type */
    if (cls == 0 && (v[0] < 1u || v[0] > 5u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!t && cls == 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_rights_any(rights, 0x20u /* THREAD_SET_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!t) {
        if (cls == 1) {
            LONG p = (LONG)v[0];
            if (p < 1 || p > 31) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (p >= 16 && !tt_privilege_enabled(14)) { tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return FALSE; }
        }
        static const uint32_t nt_cls[4] = { 24, 25, 42, 49 };
        std::string d((const char *)v, size);
        if (LONG st = tt_rthread_value(href.get(), true, nt_cls[cls], d)) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        return TRUE;
    }
    switch (cls) {
    case 0:
        __atomic_store_n(&t->mem_priority, (uint8_t)(v[0] + 1), __ATOMIC_RELAXED);
        return TRUE;
    case 1: {   /* ThreadAbsoluteCpuPriority = NtSetInformationThread(ThreadActualBasePriority): 1..31;
                 * 16..31 need SeIncreaseBasePriorityPrivilege enabled; stored as exact increment over class base */
        LONG p = (LONG)v[0];
        if (p < 1 || p > 31) break;
        if (p >= 16 && !tt_privilege_enabled(14)) { tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return FALSE; }
        thread_set_abs_priority(t, p);
        return TRUE;
    }
    case 2: {   /* ThreadDynamicCodePolicy: current thread only (ERROR_INVALID_PARAMETER on another thread) */
        if (v[0] > 1 || t != tt_current()) break;
        extern ULONG tt_mitigation_flags(int policy);
        if (v[0] && (tt_mitigation_flags(2) & 3) != 3) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        __atomic_store_n(&t->dyn_code_optout, v[0] != 0, __ATOMIC_RELAXED);
        return TRUE;
    }
    case 3:
        if (v[0] != 1 || (v[1] & ~1u) || (v[2] & ~v[1])) break;
        __atomic_store_n(&t->throttle[0], (uint8_t)v[1], __ATOMIC_RELAXED);
        __atomic_store_n(&t->throttle[1], (uint8_t)v[2], __ATOMIC_RELAXED);
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI BOOL tt_GetThreadInformation(HANDLE h, int cls, void *info, DWORD size)
{
    if (cls < 0 || cls > 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (size != (cls == 3 ? 12u : 4u)) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
    /* Win11 26100 (threads:1091, wave_939:118): ThreadPowerThrottling (3) checks size != 12 first, then fails on both arches */
    if (!info || cls == 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_of_rights(h, href, &rights);
    const bool remote = !t && href && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x840u /* THREAD_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!t) {
        if (!tt_mem_writable(info, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        static const uint32_t nt_cls[3] = { 24, 25, 42 };
        std::string d;
        if (LONG st = tt_rthread_value(href.get(), false, nt_cls[cls], d)) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
        if (d.size() != size) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        if (!tt_mem_writable(info, size) || !tt_poke_copy(info, d.data(), size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    ULONG v = 0;
    uint8_t mp = __atomic_load_n(&t->mem_priority, __ATOMIC_RELAXED);
    if (cls == 0) v = mp ? mp - 1u : 5u;
    else if (cls == 2) v = __atomic_load_n(&t->dyn_code_optout, __ATOMIC_RELAXED);
    else if (cls == 1) v = thread_get_abs_priority(t);
    if (!tt_mem_writable(info, size) || !tt_poke_copy(info, &v, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

TT_NT_BRIDGE(SetThreadPriority)
TT_NT_BRIDGE(SetPriorityClass)
TT_NT_BRIDGE(GetPriorityClass)
TT_NT_BRIDGE(SetThreadAffinityMask)
TT_NT_BRIDGE(GetProcessAffinityMask)
TT_NT_BRIDGE(SetThreadDescription)
TT_NT_BRIDGE(GetThreadDescription)
TT_NT_BRIDGE(IsWow64Process)
TT_EXPORTS("kernel32", process_thread, TT_X(SetProcessAffinityMask), TT_XNT(SetThreadPriority), TT_X(GetThreadPriority), TT_X(SetThreadPriorityBoost),
    TT_XNT(SetPriorityClass), TT_XNT(GetPriorityClass), TT_XNT(SetThreadAffinityMask), TT_XNT(GetProcessAffinityMask), TT_X(SwitchToThread),
    TT_X(GetCurrentProcessorNumber), TT_XNT(SetThreadDescription), TT_XNT(GetThreadDescription), TT_XNT(IsWow64Process), TT_X(ExitProcess),
    TT_X(TerminateProcess), TT_X(TerminateThread), TT_X(SetThreadIdealProcessor), TT_X(SetThreadIdealProcessorEx),
    TT_X(GetThreadIdealProcessorEx), TT_X(GetThreadIOPendingFlag), TT_X(SetProcessPriorityBoost), TT_X(GetProcessPriorityBoost),
    TT_X(SetThreadInformation), TT_X(GetThreadInformation), TT_X(GetThreadGroupAffinity), TT_X(SetThreadGroupAffinity))
