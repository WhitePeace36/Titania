/*
 * avrt: the Multimedia Class Scheduler (MMCSS) on Linux scheduling.
 *
 * Windows: AvSetMmThreadCharacteristics(task) moves the calling thread into the task's scheduling
 * category (HKLM\...\Multimedia\SystemProfile\Tasks\<task>: "Scheduling Category" High = realtime
 * priorities 23-26, Medium = 16-22, Low = 8-15, "Priority" 1-8 within it), AvSetMmThreadPriority moves
 * it by -2..+2 inside the category, AvRevertMmThreadCharacteristics puts it back.
 *
 * Linux: audio tasks (Pro Audio, Audio, Capture, Playback, Distribution, and any task whose category
 * is High) become SCHED_RR | SCHED_RESET_ON_FORK, other tasks (Games, Window Manager, ...) get a
 * negative nice value. Realtime is asked for, in this order:
 *   1. sched_setscheduler itself (RLIMIT_RTPRIO > 0, as for members of a "realtime"/"audio" group);
 *   2. rtkit (org.freedesktop.RealtimeKit1 on the system bus, MakeThreadRealtime), or the
 *      xdg-desktop-portal Realtime interface on the session bus (first when sandboxed: /.flatpak-info);
 *   3. failing that, the nice value the same Windows priority maps to: setpriority itself
 *      (RLIMIT_NICE), rtkit/portal MakeThreadHighPriority (down to their MinNiceLevel), or the lowest
 *      value RLIMIT_NICE allows. A thread is never made less important than it was.
 * The call succeeds in every case, as on Windows, where MMCSS boosts are best effort too.
 *
 * Windows priority -> Linux: realtime priority = max - (26 - priority), where max is what the path
 * allows, capped at 83 (PipeWire's client data threads; its server threads run at 88 and stay above).
 * With rtkit's usual maximum of 20, Pro Audio runs at 18 (critical: 20), Audio at 15, Playback at 12.
 * Nice = 11 - priority, at most -15: Pro Audio -13, Audio -10, Games -6.
 *
 * Game tasks deliberately do not become realtime: render and game threads spin or run for long
 * stretches, which with SCHED_RR would starve the compositor and the sound server and, under rtkit,
 * trip RLIMIT_RTTIME. Windows' own MMCSS throttles such threads to SystemResponsiveness.
 *
 * RLIMIT_RTTIME: rtkit only grants realtime to processes whose hard limit is at most its RTTimeUSecMax
 * (200 ms), and the kernel kills a realtime thread that runs that long without sleeping. Titania sets
 * the soft limit to half the hard limit (200 ms when there is no hard limit), and its SIGXCPU handler
 * demotes the threads it made realtime to their old policy before the hard limit is reached: a
 * runaway audio thread costs the boost, never the process (MMCSS would throttle it).
 *
 * Revert restores the thread's policy, realtime priority and nice value as they were before the call.
 * Handles may be used from any thread of the process.
 */
#include "titania.h"
#include "com.h"
#include "dbus_dl.h"
#include "mmcss.h"
#include <errno.h>
#include <map>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <string>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#ifndef SCHED_RESET_ON_FORK
#define SCHED_RESET_ON_FORK 0x40000000
#endif

namespace {

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

constexpr int RT_CAP = 83;
constexpr DWORD ERR_INVALID_TASK_NAME = 1550, ERR_INVALID_TASK_INDEX = 1551, ERR_OUTOFMEMORY = 14;
constexpr DWORD REG_SZ = 1, REG_DWORD = 4;
enum { CAT_LOW, CAT_MEDIUM, CAT_HIGH };

struct Task { int category = CAT_MEDIUM; int priority = 1; bool rt = false; };

/* Windows 10's default task list (also seeded into the registry, src/registry.cpp) */
struct BuiltinTask { const char *name; int category, priority; };
const BuiltinTask builtin_tasks[] = {
    { "Audio", CAT_MEDIUM, 6 }, { "Capture", CAT_MEDIUM, 5 }, { "Distribution", CAT_MEDIUM, 4 },
    { "Games", CAT_MEDIUM, 2 }, { "Playback", CAT_MEDIUM, 3 }, { "Pro Audio", CAT_HIGH, 1 },
    { "Window Manager", CAT_MEDIUM, 5 }, { "DisplayPostProcessing", CAT_HIGH, 8 },
};
/* tasks whose threads wait for the next audio period between short bursts of work */
const char *const rt_tasks[] = { "Audio", "Capture", "Distribution", "Playback", "Pro Audio" };

bool ascii_ieq(const char16_t *a, const char *b)
{
    for (; *a && *b; a++, b++) {
        char16_t x = *a >= 'A' && *a <= 'Z' ? *a + 32 : *a;
        char y = *b >= 'A' && *b <= 'Z' ? *b + 32 : *b;
        if (x != (char16_t)(unsigned char)y) return false;
    }
    return !*a && !*b;
}
bool is_rt_task(const char16_t *name, int category)
{
    if (category == CAT_HIGH) return true;
    for (const char *t : rt_tasks) if (ascii_ieq(name, t)) return true;
    return false;
}

int clampi(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
/* the thread priority MMCSS gives a task, moved by an AVRT_PRIORITY (-2..2) inside its category */
int win_priority(const Task &t, int avprio)
{
    switch (t.category) {
    case CAT_HIGH: return clampi(24 + avprio, 23, 26);
    case CAT_LOW: return clampi(7 + clampi(t.priority, 1, 8) + avprio, 8, 15);
    default: return clampi(15 + clampi(t.priority, 1, 8) + avprio, 16, 22);
    }
}
int rt_priority(int win, int max) { return clampi(max - (26 - win), 1, max); }
int nice_for(int win) { return clampi(11 - win, -15, 0); }

/* ------------------------------------------------------------------ Linux scheduling state */

struct Sched { int policy = SCHED_OTHER; int rtprio = 0; int nice = 0; };   /* policy keeps SCHED_RESET_ON_FORK */
bool is_rt_policy(int p) { p &= ~SCHED_RESET_ON_FORK; return p == SCHED_FIFO || p == SCHED_RR; }
pid_t gettid_() { return (pid_t)syscall(SYS_gettid); }

bool get_sched(pid_t tid, Sched *s)
{
    int p = sched_getscheduler(tid);
    if (p < 0) return false;
    struct sched_param sp = {};
    sched_getparam(tid, &sp);
    errno = 0;
    int n = getpriority(PRIO_PROCESS, (id_t)tid);
    if (n == -1 && errno) n = 0;
    s->policy = p; s->rtprio = sp.sched_priority; s->nice = n;
    return true;
}
void set_sched(pid_t tid, const Sched &s)
{
    struct sched_param sp = {};
    sp.sched_priority = is_rt_policy(s.policy) ? s.rtprio : 0;
    /* an unprivileged thread cannot drop SCHED_RESET_ON_FORK (set with realtime here): keep it then */
    if (sched_setscheduler(tid, s.policy, &sp) && errno == EPERM) sched_setscheduler(tid, s.policy | SCHED_RESET_ON_FORK, &sp);
    setpriority(PRIO_PROCESS, (id_t)tid, s.nice);
}

/* threads made realtime here, for the SIGXCPU handler (lock-free: it runs in signal context) */
struct RtSlot { pid_t tid; int policy, nice; };
RtSlot rt_slots[128];
bool tid_gone(pid_t tid) { return syscall(SYS_tgkill, getpid(), tid, 0) && errno == ESRCH; }
void rt_track(pid_t tid, const Sched &old)   /* mm_lock held */
{
    for (RtSlot &s : rt_slots) if (__atomic_load_n(&s.tid, __ATOMIC_ACQUIRE) == tid) return;
    /* threads that exited without reverting give their slots back (bug: after 128 of them new realtime
     * threads went untracked, and a runaway one met the hard RLIMIT_RTTIME: SIGKILL) */
    for (RtSlot &s : rt_slots) {
        pid_t t = __atomic_load_n(&s.tid, __ATOMIC_ACQUIRE);
        if (t > 0 && tid_gone(t)) __atomic_compare_exchange_n(&s.tid, &t, (pid_t)0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
    for (RtSlot &s : rt_slots) {
        pid_t zero = 0;
        if (!__atomic_compare_exchange_n(&s.tid, &zero, (pid_t)-1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
        s.policy = is_rt_policy(old.policy) ? SCHED_OTHER : old.policy;
        s.nice = old.nice;
        __atomic_store_n(&s.tid, tid, __ATOMIC_RELEASE);
        return;
    }
}
void rt_untrack(pid_t tid)
{
    for (RtSlot &s : rt_slots) {
        pid_t cur = __atomic_load_n(&s.tid, __ATOMIC_ACQUIRE);
        if (cur == tid) __atomic_compare_exchange_n(&s.tid, &cur, (pid_t)0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
}

/* ------------------------------------------------------------------ RLIMIT_RTTIME and SIGXCPU */

rlim_t rttime_soft;   /* the soft limit set here, restored by the handler (the kernel raises it by 1 s per signal) */
struct sigaction xcpu_prev;
int xcpu_demotions;   /* reported by the next call into this file */

void xcpu_handler(int sig, siginfo_t *si, void *uc)
{
    int saved_errno = errno;
    /* RLIMIT_CPU sends SIGXCPU too: that one is not ours */
    struct rlimit cpu;
    struct timespec used;
    if (!getrlimit(RLIMIT_CPU, &cpu) && cpu.rlim_cur != RLIM_INFINITY && !clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &used)
        && (rlim_t)used.tv_sec >= cpu.rlim_cur) {
        errno = saved_errno;
        if (xcpu_prev.sa_flags & SA_SIGINFO) { if (xcpu_prev.sa_sigaction) xcpu_prev.sa_sigaction(sig, si, uc); return; }
        if (xcpu_prev.sa_handler == SIG_IGN) return;
        if (xcpu_prev.sa_handler != SIG_DFL) { xcpu_prev.sa_handler(sig); return; }
        signal(SIGXCPU, SIG_DFL);
        raise(SIGXCPU);   /* delivered when this handler returns: the default action */
        return;
    }
    pid_t me = gettid_();
    int demoted = 0;
    for (RtSlot &s : rt_slots) {
        pid_t tid = __atomic_load_n(&s.tid, __ATOMIC_ACQUIRE);
        if (tid != me) continue;
        /* Claim our slot with the -1 sentinel before reading policy/nice so a concurrent
         * rt_untrack + rt_track cannot reuse it and race on the non-atomic fields. */
        if (!__atomic_compare_exchange_n(&s.tid, &tid, (pid_t)-1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
        int pol = s.policy, ni = s.nice;
        __atomic_store_n(&s.tid, (pid_t)0, __ATOMIC_RELEASE);
        struct sched_param sp = {};
        /* an unprivileged thread cannot drop SCHED_RESET_ON_FORK */
        sched_setscheduler(me, pol | SCHED_RESET_ON_FORK, &sp);
        setpriority(PRIO_PROCESS, (id_t)me, ni);
        demoted++;
        break;
    }
    /* armed again for the next runaway; with nobody demoted the kernel's next signal comes a second later */
    struct rlimit r;
    rlim_t soft = __atomic_load_n(&rttime_soft, __ATOMIC_ACQUIRE);
    if (demoted && !getrlimit(RLIMIT_RTTIME, &r) && soft && r.rlim_cur != soft) { r.rlim_cur = soft; setrlimit(RLIMIT_RTTIME, &r); }
    __atomic_add_fetch(&xcpu_demotions, demoted, __ATOMIC_RELAXED);
    errno = saved_errno;
}

/* hard <= max_hard (rtkit's RTTimeUSecMax; 0 = keep), soft = half of it; false if that cannot be set */
bool ensure_rttime(long long max_hard)
{
    struct rlimit r;
    if (getrlimit(RLIMIT_RTTIME, &r)) return false;
    struct rlimit want = r;
    if (max_hard > 0 && (want.rlim_max == RLIM_INFINITY || want.rlim_max > (rlim_t)max_hard)) want.rlim_max = (rlim_t)max_hard;
    rlim_t soft = want.rlim_max == RLIM_INFINITY ? 200000 : want.rlim_max / 2;
    if (!soft) soft = 1;
    if (want.rlim_cur == RLIM_INFINITY || want.rlim_cur > soft) want.rlim_cur = soft;
    if (want.rlim_cur != r.rlim_cur || want.rlim_max != r.rlim_max) {
        if (setrlimit(RLIMIT_RTTIME, &want)) return false;
    }
    if (!__atomic_load_n(&rttime_soft, __ATOMIC_ACQUIRE)) {
        struct sigaction sa = {};
        sa.sa_sigaction = xcpu_handler;
        sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;   /* (a realtime thread may be at the end of its stack) */
        sigemptyset(&sa.sa_mask);
        sigaction(SIGXCPU, &sa, &xcpu_prev);
        sigset_t s; sigemptyset(&s); sigaddset(&s, SIGXCPU);
        pthread_sigmask(SIG_UNBLOCK, &s, nullptr);
    }
    __atomic_store_n(&rttime_soft, want.rlim_cur, __ATOMIC_RELEASE);
    return true;
}

/* ------------------------------------------------------------------ rtkit and the Realtime portal */

struct Broker {
    const char *what, *dest, *path, *iface;
    int bus;
    bool portal;
    bool tried = false, ok = false;
    DBusConnection *c = nullptr;
    int maxrt = 0, minnice = 0;
    long long rttime = 200000;
};
Broker rtkit_broker = { "rtkit", "org.freedesktop.RealtimeKit1", "/org/freedesktop/RealtimeKit1", "org.freedesktop.RealtimeKit1", TT_DBUS_SYSTEM, false };
Broker portal_broker = { "portal", "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.Realtime", TT_DBUS_SESSION, true };

pthread_mutex_t mm_lock = PTHREAD_MUTEX_INITIALIZER;   /* brokers, handles, task indexes */

enum { T_STRING = 's', T_UINT32 = 'u', T_INT32 = 'i', T_INT64 = 'x', T_UINT64 = 't', T_VARIANT = 'v' };

DBusMessage *send(Broker &b, DBusMessage *m)
{
    DBusError_ err;
    tt_dbus.error_init(&err);
    /* rtkit is started on demand by the bus; a portal that is not running already is not worth starting */
    if (b.portal) tt_dbus.set_auto_start(m, 0);
    DBusMessage *r = tt_dbus.send_with_reply_and_block(b.c, m, 1000, &err);
    tt_dbus.message_unref(m);
    if (!r) {
        TT_TRACE("avrt: %s: %s: %s\n", b.what, err.name ? err.name : "?", err.message ? err.message : "?");
        tt_dbus.error_free(&err);
    }
    return r;
}
bool get_prop(Broker &b, const char *name, long long *out)
{
    DBusMessage *m = tt_dbus.new_method_call(b.dest, b.path, "org.freedesktop.DBus.Properties", "Get");
    if (!m) return false;
    DBusMessageIter_ it, v;
    tt_dbus.iter_init_append(m, &it);
    tt_dbus_append_str(&it, b.iface);
    tt_dbus_append_str(&it, name);
    DBusMessage *r = send(b, m);
    if (!r) return false;
    bool ok = false;
    if (tt_dbus.iter_init(r, &it) && tt_dbus.iter_get_arg_type(&it) == T_VARIANT) {
        tt_dbus.iter_recurse(&it, &v);
        union { int32_t i; uint32_t u; int64_t x; uint64_t t; } val = {};
        switch (tt_dbus.iter_get_arg_type(&v)) {
        case T_INT32: tt_dbus.iter_get_basic(&v, &val); *out = val.i; ok = true; break;
        case T_UINT32: tt_dbus.iter_get_basic(&v, &val); *out = val.u; ok = true; break;
        case T_INT64: tt_dbus.iter_get_basic(&v, &val); *out = val.x; ok = true; break;
        case T_UINT64: tt_dbus.iter_get_basic(&v, &val); *out = (long long)val.t; ok = true; break;
        }
    }
    tt_dbus.message_unref(r);
    return ok;
}
bool broker_ready(Broker &b)   /* mm_lock held */
{
    if (b.tried) return b.ok;
    b.tried = true;
    if (!tt_dbus_load()) return false;
    DBusError_ err;
    tt_dbus.error_init(&err);
    b.c = tt_dbus.bus_get_private(b.bus, &err);
    if (!b.c) { TT_TRACE("avrt: %s: no bus: %s\n", b.what, err.message ? err.message : "?"); tt_dbus.error_free(&err); return false; }
    tt_dbus.set_exit_on_disconnect(b.c, 0);
    long long v;
    if (!get_prop(b, "MaxRealtimePriority", &v)) {
        tt_dbus.connection_close(b.c); tt_dbus.connection_unref(b.c); b.c = nullptr;
        return false;
    }
    b.maxrt = (int)clampi((int)v, 0, 99);
    b.minnice = get_prop(b, "MinNiceLevel", &v) ? clampi((int)v, -20, 0) : 0;
    if (get_prop(b, "RTTimeUSecMax", &v) && v > 0) b.rttime = v;
    b.ok = true;
    TT_TRACE("avrt: %s: max realtime priority %d, min nice %d, rttime %lld us\n", b.what, b.maxrt, b.minnice, b.rttime);
    return true;
}
bool broker_call(Broker &b, bool rt, pid_t tid, int prio)
{
    const char *method = b.portal ? (rt ? "MakeThreadRealtimeWithPID" : "MakeThreadHighPriorityWithPID")
                                  : (rt ? "MakeThreadRealtime" : "MakeThreadHighPriority");
    DBusMessage *m = tt_dbus.new_method_call(b.dest, b.path, b.iface, method);
    if (!m) return false;
    DBusMessageIter_ it;
    tt_dbus.iter_init_append(m, &it);
    uint64_t pid = (uint64_t)getpid(), t = (uint64_t)tid;
    if (b.portal) tt_dbus.iter_append_basic(&it, T_UINT64, &pid);
    tt_dbus.iter_append_basic(&it, T_UINT64, &t);
    if (rt) { uint32_t p = (uint32_t)prio; tt_dbus.iter_append_basic(&it, T_UINT32, &p); }
    else { int32_t p = prio; tt_dbus.iter_append_basic(&it, T_INT32, &p); }
    DBusMessage *r = send(b, m);
    if (!r) return false;
    tt_dbus.message_unref(r);
    TT_TRACE("avrt: %s: thread %d %s %d\n", b.what, (int)tid, rt ? "realtime priority" : "nice", prio);
    return true;
}
/* the order to ask in: the portal first inside a sandbox, where rtkit cannot see our thread IDs */
void brokers(Broker **out)
{
    bool sandboxed = !access("/.flatpak-info", F_OK);
    out[0] = sandboxed ? &portal_broker : &rtkit_broker;
    out[1] = sandboxed ? &rtkit_broker : &portal_broker;
}

/* ------------------------------------------------------------------ applying a task */

struct Entry {
    pid_t tid = 0;
    Sched saved;           /* before the call; restored by revert */
    Task task;
    int avprio = 0;
    bool rt_now = false;   /* made realtime here */
    std::u16string key;    /* lower-case task name, for the task index */
};

/* mm_lock held */
bool try_rt(Entry &e, int win)
{
    pid_t tid = e.tid;
    struct rlimit rl = {};
    getrlimit(RLIMIT_RTPRIO, &rl);
    int lim = rl.rlim_cur == RLIM_INFINITY ? 99 : (int)(rl.rlim_cur > 99 ? 99 : rl.rlim_cur);
    int p = rt_priority(win, lim > 0 && lim < RT_CAP ? lim : RT_CAP);
    if (is_rt_policy(e.saved.policy) && e.saved.rtprio >= p) {   /* already at least this important */
        set_sched(tid, e.saved);
        return true;
    }
    struct sched_param sp = {};
    sp.sched_priority = p;
    /* directly (RLIMIT_RTPRIO or CAP_SYS_NICE) */
    if (!sched_setscheduler(tid, SCHED_RR | SCHED_RESET_ON_FORK, &sp)) {
        ensure_rttime(0);
        TT_TRACE("avrt: thread %d realtime priority %d\n", (int)tid, p);
        return true;
    }
    Broker *order[2];
    brokers(order);
    for (Broker *b : order) {
        if (!broker_ready(*b) || b->maxrt <= 0) continue;
        p = rt_priority(win, b->maxrt < RT_CAP ? b->maxrt : RT_CAP);
        if (is_rt_policy(e.saved.policy) && e.saved.rtprio >= p) { set_sched(tid, e.saved); return true; }
        if (!ensure_rttime(b->rttime)) continue;
        if (broker_call(*b, true, tid, p)) return true;
    }
    return false;
}
void apply_nice(Entry &e, int win)
{
    pid_t tid = e.tid;
    int n = nice_for(win), base = e.saved.nice;
    if (n >= base) { setpriority(PRIO_PROCESS, (id_t)tid, base); return; }
    if (!setpriority(PRIO_PROCESS, (id_t)tid, n)) { TT_TRACE("avrt: thread %d nice %d\n", (int)tid, n); return; }
    Broker *order[2];
    brokers(order);
    for (Broker *b : order) {
        if (!broker_ready(*b)) continue;
        int m = n < b->minnice ? b->minnice : n;
        if (m < base && broker_call(*b, false, tid, m)) return;
    }
    /* the best RLIMIT_NICE allows */
    struct rlimit rl = {};
    getrlimit(RLIMIT_NICE, &rl);
    int lim = rl.rlim_cur == RLIM_INFINITY ? -20 : 20 - (int)(rl.rlim_cur > 40 ? 40 : rl.rlim_cur);
    int m = n < lim ? lim : n;
    setpriority(PRIO_PROCESS, (id_t)tid, m < base ? m : base);
}
void report_demotions()
{
    int n = __atomic_exchange_n(&xcpu_demotions, 0, __ATOMIC_RELAXED);
    if (n) tt_log("avrt: %d realtime thread(s) ran past RLIMIT_RTTIME without sleeping and were demoted\n", n);
}
/* how many entries made each thread realtime: the SIGXCPU slot goes when the last of them does
 * (bug: reverting one of two handles on a thread left the other's realtime unguarded) */
std::map<pid_t, int> rt_users;
void rt_drop(Entry &e)   /* mm_lock held */
{
    e.rt_now = false;
    auto it = rt_users.find(e.tid);
    if (it != rt_users.end() && --it->second > 0) return;
    if (it != rt_users.end()) rt_users.erase(it);
    rt_untrack(e.tid);
}
void apply(Entry &e)   /* mm_lock held */
{
    report_demotions();
    int win = win_priority(e.task, e.avprio);
    if (e.task.rt && try_rt(e, win)) {
        if (!e.rt_now) { e.rt_now = true; rt_users[e.tid]++; }
        /* every time: the SIGXCPU handler may have demoted the thread and freed its slot (bug: realtime
         * again after AvSetMmThreadPriority, but untracked) */
        rt_track(e.tid, e.saved);
        return;
    }
    if (e.rt_now) {   /* realtime earlier, refused now: back to the old policy, then nice */
        rt_drop(e);
        set_sched(e.tid, e.saved);
    }
    apply_nice(e, win);
}
void revert(Entry &e)   /* mm_lock held */
{
    if (e.rt_now) rt_drop(e);
    set_sched(e.tid, e.saved);
    /* back to realtime set by an earlier handle on this thread (reverted out of order): still guarded */
    if (is_rt_policy(e.saved.policy)) rt_track(e.tid, e.saved);
}

bool builtin_task(const char16_t *name, Task *t)
{
    for (const BuiltinTask &b : builtin_tasks)
        if (ascii_ieq(name, b.name)) { t->category = b.category; t->priority = b.priority; t->rt = is_rt_task(name, b.category); return true; }
    return false;
}

/* ------------------------------------------------------------------ handles */

std::map<uintptr_t, Entry *> handles;
uintptr_t next_handle = 0x1004;
std::map<std::u16string, DWORD> task_indexes;   /* the last index handed out per task */

Entry *find(HANDLE h)   /* mm_lock held */
{
    auto it = handles.find((uintptr_t)h);
    return it == handles.end() ? nullptr : it->second;
}

/* the task's registry key (Windows reads the same one); false: no such task */
bool read_task(const WCHAR *name, Task *t)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    if (!*name) return false;
    for (const WCHAR *p = name; *p; p++) if (*p == '\\') return false;   /* a name, never a path below Tasks */
    std::u16string path = u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\";
    path += (const char16_t *)name;
    auto open = api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
    auto query = api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExW");
    auto close = api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
    HANDLE k;
    /* the 64-bit view in a 32-bit process too: Windows' MMCSS service reads it */
    if (open((HANDLE)(LONG_PTR)(LONG)0x80000002 /* HKEY_LOCAL_MACHINE */, (LPCWSTR)path.c_str(), 0, 0x20019 /* KEY_READ */ | 0x100 /* KEY_WOW64_64KEY */, &k)) return false;
    WCHAR cat[16] = {};
    DWORD type, size = sizeof cat - sizeof(WCHAR), prio = 0;
    t->category = CAT_MEDIUM;
    if (!query(k, (LPCWSTR)u"Scheduling Category", nullptr, &type, (BYTE *)cat, &size) && type == REG_SZ) {
        if (ascii_ieq((const char16_t *)cat, "High")) t->category = CAT_HIGH;
        else if (ascii_ieq((const char16_t *)cat, "Low")) t->category = CAT_LOW;
    }
    size = sizeof prio;
    t->priority = !query(k, (LPCWSTR)u"Priority", nullptr, &type, (BYTE *)&prio, &size) && type == REG_DWORD ? clampi((int)prio, 1, 8) : 1;
    close(k);
    t->rt = is_rt_task((const char16_t *)name, t->category);
    return true;
}
std::u16string lower(const WCHAR *s)
{
    std::u16string r;
    for (; *s; s++) r += *s >= 'A' && *s <= 'Z' ? (char16_t)(*s + 32) : (char16_t)*s;
    return r;
}

HANDLE set_characteristics(const WCHAR *name, const Task &t, DWORD *index)
{
    Entry *e = new Entry;
    e->tid = gettid_();
    e->task = t;
    e->key = lower(name);
    get_sched(e->tid, &e->saved);
    tt::ScopedLock sl(mm_lock);
    DWORD &last = task_indexes[e->key];
    if (*index > last) { delete e; tt_set_last_error(ERR_INVALID_TASK_INDEX); return nullptr; }
    if (!*index) *index = ++last;
    apply(*e);
    uintptr_t h = next_handle;
    next_handle += 4;
    handles[h] = e;
    return (HANDLE)h;
}

WCHAR *to_wide(const char *s)
{
    auto mb = api<int (WINAPI *)(UINT, DWORD, LPCSTR, int, LPWSTR, int)>("kernel32", "MultiByteToWideChar");
    int n = mb(0 /* CP_ACP */, 0, s, -1, nullptr, 0);
    WCHAR *w = (WCHAR *)calloc(n > 0 ? n : 1, sizeof(WCHAR));
    if (w && n > 0) mb(0, 0, s, -1, w, n);
    return w;
}

}   // namespace

/* ------------------------------------------------------------------ Titania's own threads */

void *tt_mmcss_begin(const char *task)
{
    std::u16string name;
    for (const char *p = task; *p; p++) name += (char16_t)(unsigned char)*p;
    Task t;
    if (!builtin_task(name.c_str(), &t)) return nullptr;
    Entry *e = new Entry;
    e->tid = gettid_();
    e->task = t;
    get_sched(e->tid, &e->saved);
    tt::ScopedLock sl(mm_lock);
    apply(*e);
    return e;
}
void *tt_mmcss_begin_w(const WCHAR *task, LONG avprio)
{
    if (!task || !*task) return nullptr;
    Task t;
    if (!builtin_task((const char16_t *)task, &t) && !read_task(task, &t)) return nullptr;
    Entry *e = new Entry;
    e->tid = gettid_();
    e->task = t;
    e->avprio = clampi((int)avprio, -2, 2);
    get_sched(e->tid, &e->saved);
    tt::ScopedLock sl(mm_lock);
    apply(*e);
    return e;
}
void tt_mmcss_end(void *token)
{
    if (!token) return;
    Entry *e = (Entry *)token;
    {
        tt::ScopedLock sl(mm_lock);
        revert(*e);
    }
    delete e;
}

/* ------------------------------------------------------------------ exports */

static WINAPI HANDLE tt_AvSetMmThreadCharacteristicsW(LPCWSTR name, DWORD *index)
{
    if (!name) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    if (!index) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    Task t;
    if (!read_task(name, &t)) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    return set_characteristics(name, t, index);
}
static WINAPI HANDLE tt_AvSetMmThreadCharacteristicsA(LPCSTR name, DWORD *index)
{
    if (!name) return tt_AvSetMmThreadCharacteristicsW(nullptr, index);
    WCHAR *w = to_wide(name);
    if (!w) { tt_set_last_error(ERR_OUTOFMEMORY); return nullptr; }
    HANDLE h = tt_AvSetMmThreadCharacteristicsW(w, index);
    free(w);
    return h;
}
/* the more important of two tasks */
static WINAPI HANDLE tt_AvSetMmMaxThreadCharacteristicsW(LPCWSTR first, LPCWSTR second, DWORD *index)
{
    if (!first || !second) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    if (!index) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    Task a, b;
    if (!read_task(first, &a) || !read_task(second, &b)) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    bool take_b = b.rt != a.rt ? b.rt : win_priority(b, 0) > win_priority(a, 0);
    return take_b ? set_characteristics(second, b, index) : set_characteristics(first, a, index);
}
static WINAPI HANDLE tt_AvSetMmMaxThreadCharacteristicsA(LPCSTR first, LPCSTR second, DWORD *index)
{
    WCHAR *a = first ? to_wide(first) : nullptr, *b = second ? to_wide(second) : nullptr;
    if ((first && !a) || (second && !b)) { free(a); free(b); tt_set_last_error(ERR_OUTOFMEMORY); return nullptr; }
    HANDLE h = tt_AvSetMmMaxThreadCharacteristicsW(a, b, index);
    free(a); free(b);
    return h;
}
static WINAPI BOOL tt_AvRevertMmThreadCharacteristics(HANDLE h)
{
    Entry *e;
    {
        tt::ScopedLock sl(mm_lock);
        e = find(h);
        if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        handles.erase((uintptr_t)h);
        revert(*e);
    }
    delete e;
    return TRUE;
}
static WINAPI BOOL tt_AvSetMmThreadPriority(HANDLE h, int prio)
{
    tt::ScopedLock sl(mm_lock);
    Entry *e = find(h);
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (prio < -2 || prio > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    e->avprio = prio;
    apply(*e);
    return TRUE;
}
/* SystemResponsiveness: the share MMCSS keeps for other threads; below 10 or above 100 means 20,
 * others are rounded down to a multiple of 10 */
static WINAPI BOOL tt_AvQuerySystemResponsiveness(HANDLE h, ULONG *value)
{
    {
        tt::ScopedLock sl(mm_lock);
        if (!find(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    if (!value) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD v = 20, size = sizeof v, type = 0;
    auto get = api<LONG (WINAPI *)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *)>("advapi32", "RegGetValueW");
    if (get((HANDLE)(LONG_PTR)(LONG)0x80000002, (LPCWSTR)u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile",
            (LPCWSTR)u"SystemResponsiveness", 0x10 /* RRF_RT_REG_DWORD */ | 0x10000 /* RRF_SUBKEY_WOW6464KEY: the service's view */, &type, &v, &size)) v = 20;
    *value = v < 10 || v > 100 ? 20 : v / 10 * 10;
    return TRUE;
}

/* ------------------------------------------------------------------ thread ordering groups
 *
 * A group runs its threads once per period in a fixed order: the predecessors (joined with
 * Before = TRUE) together, then the parent (the creator), then the successors. Each thread loops on
 * AvRtWaitOnThreadOrderingGroup, which ends its turn and returns when its next turn begins. Windows
 * does this in a service thread; here the waiters drive the group themselves under one lock: cycle k
 * starts at start_k (start_0 = creation, then + Period), phase 0 releases the predecessors of k,
 * phase 1 (all of them done) the parent, phase 2 (the parent done) the successors, and the next
 * cycle starts once the successors are done and its start time has come. Each phase has its own
 * deadline: a thread still busy Period + Timeout after its phase released it (or after it joined,
 * if later) is dropped from the group (its next wait fails with ERROR_ACCESS_DENIED); a late parent
 * destroys the group. A late predecessor therefore never costs the parent its turn: the parent's
 * deadline starts when the predecessors are done or dropped. Threads that join mid-cycle start with
 * the next phase of theirs that has not run yet. Contexts are handles of the same namespace as the
 * MMCSS ones and may be used from any thread: Leave/Delete of a context another thread is waiting
 * on wakes that wait with ERROR_INVALID_HANDLE (the context is freed after the last waiter left).
 * Period must be 500 us .. 0x1FFFFFFFFFFFFFFF (100 ns units, the range MSDN gives), Timeout 0
 * (5 * Period), THREAD_ORDER_GROUP_INFINITE_TIMEOUT or the same range; anything else fails with
 * ERROR_INVALID_PARAMETER. Times are capped internally at INT64_MAX / 4 ns (~73 years), so the
 * deadline arithmetic cannot overflow. There is no thread-exit hook: a member thread that exits
 * without Leave is dropped after its next deadline, or blocks its role for good with an infinite
 * timeout (as a thread that never calls Wait again does on Windows). */
namespace {

constexpr int64_t TO_MIN = 5000 /* 500 us, 100 ns units */, TO_MAX = 0x1FFFFFFFFFFFFFFFLL, TO_INFINITE = -1;
constexpr DWORD ERR_NOT_FOUND = 1168;

struct OrderGroup;
struct OrderCtx {
    OrderGroup *g;
    int role;              /* 0 predecessor, 1 parent, 2 successor */
    DWORD tid;
    int64_t joined = 0;    /* first cycle of this thread */
    int64_t done = -1;     /* last cycle whose turn it finished */
    int64_t turn = -1;     /* the cycle it is running (in_turn) */
    int64_t since = 0;     /* when it joined (CLOCK_MONOTONIC ns): its first deadline counts from here */
    int waiters = 0;       /* threads inside AvRtWaitOnThreadOrderingGroup on it */
    bool in_turn = false, dropped = false;
    bool closed = false;   /* left/deleted: freed when the last waiter is gone */
};
struct OrderGroup {
    GUID id;
    int64_t period_ns, timeout_ns;   /* timeout_ns < 0: infinite */
    int64_t k = 0, start = 0;        /* the current cycle and its start (CLOCK_MONOTONIC ns) */
    int64_t phase_start = 0;         /* when the current phase released its members */
    int phase = 0;
    bool dead = false;               /* deleted or its parent was too late */
    bool listed = true;              /* still findable by its GUID */
    int refs = 1;                    /* contexts and running waits */
    std::vector<OrderCtx *> members;
};

pthread_mutex_t to_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t to_cond;
int to_cond_ready;
std::map<uintptr_t, OrderCtx *> to_handles;
std::vector<OrderGroup *> to_groups;

void to_init()   /* to_lock held */
{
    if (to_cond_ready) return;
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(&to_cond, &a);
    pthread_condattr_destroy(&a);
    to_cond_ready = 1;
}
int64_t mono_ns() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec; }
constexpr int64_t NS_MAX = INT64_MAX / 4;   /* sums of a time and two of these cannot overflow */
int64_t to_ns(int64_t v100) { return v100 > NS_MAX / 100 ? NS_MAX : v100 * 100; }
int64_t sat_add(int64_t a, int64_t b) { return a > INT64_MAX - b ? INT64_MAX : a + b; }   /* a, b >= 0 */
OrderCtx *to_find(HANDLE h) { auto it = to_handles.find((uintptr_t)h); return it == to_handles.end() ? nullptr : it->second; }
uintptr_t to_new_handle()
{
    tt::ScopedLock sl(mm_lock);   /* one handle namespace with AvSetMmThreadCharacteristics */
    uintptr_t h = next_handle;
    next_handle += 4;
    return h;
}
OrderGroup *to_group(const GUID &id)
{
    for (OrderGroup *g : to_groups) if (g->listed && g->id == id) return g;
    return nullptr;
}
void to_unref(OrderGroup *g)
{
    if (--g->refs) return;
    for (size_t i = 0; i < to_groups.size(); i++) if (to_groups[i] == g) { to_groups.erase(to_groups.begin() + i); break; }
    delete g;
}
/* the members of the current phase's role that still owe cycle k their turn; *deadline: the
 * earliest time one of them turns late (INT64_MAX without a timeout) */
bool pending(OrderGroup *g, int role, int64_t now, int64_t *deadline)
{
    bool any = false;
    for (OrderCtx *c : g->members) {
        if (c->role != role || c->dropped || c->joined > g->k || c->done >= g->k) continue;
        if (g->timeout_ns >= 0) {   /* measured from its release: the phase start, or its join if later */
            int64_t rel = c->since > g->phase_start ? c->since : g->phase_start;
            int64_t due = sat_add(rel, sat_add(g->period_ns, g->timeout_ns));
            if (now > due) {   /* too late: out of the group */
                if (role == 1) { g->dead = true; g->listed = false; return false; }   /* the GUID is free again */
                c->dropped = true;
                continue;
            }
            if (due < *deadline) *deadline = due;
        }
        any = true;
    }
    return any;
}
/* move the group forward as far as the members and the clock allow; the time of the next event
 * that needs the clock (a cycle start or a timeout), INT64_MAX if none */
int64_t advance(OrderGroup *g)
{
    int64_t now = mono_ns(), deadline = INT64_MAX;
    for (;;) {
        if (g->dead) return INT64_MAX;
        if (pending(g, g->phase, now, &deadline)) break;
        if (g->dead) break;
        if (g->phase < 2) {
            g->phase++;
            g->phase_start = now;
            pthread_cond_broadcast(&to_cond);
            continue;
        }
        int64_t next = sat_add(g->start, g->period_ns);
        if (now < next) return next;
        g->k++;
        g->start = now - next > g->period_ns ? now : next;   /* far behind: restart the beat now */
        g->phase = 0;
        g->phase_start = now;
        pthread_cond_broadcast(&to_cond);
    }
    if (g->dead) { pthread_cond_broadcast(&to_cond); return INT64_MAX; }
    return sat_add(deadline, 1);
}

BOOL to_create(HANDLE * ctx, const int64_t * period, GUID *id, const int64_t * timeout, const WCHAR *task)
{
    if (!ctx || !period || !id) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (task) {   /* the task the group's service thread runs as on Windows: it has to exist */
        Task t;
        if (!read_task(task, &t)) { tt_set_last_error(ERR_INVALID_TASK_NAME); return FALSE; }
    }
    /* the ranges MSDN gives; out of them: ERROR_INVALID_PARAMETER rather than a silent clamp */
    int64_t p = *period;
    if (p < TO_MIN || p > TO_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int64_t t = !timeout || !*timeout ? (p > TO_MAX / 5 ? TO_MAX : 5 * p) : *timeout;
    if (t != TO_INFINITE && (t < TO_MIN || t > TO_MAX)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock l(to_lock);
    to_init();
    static const GUID null_guid{};
    GUID g_id = *id;
    if (g_id == null_guid) {
        do {
            if (syscall(SYS_getrandom, &g_id, sizeof g_id, 0) != (long)sizeof g_id) { tt_set_last_error(ERR_OUTOFMEMORY); return FALSE; }
            g_id.d3 = (uint16_t)((g_id.d3 & 0x0FFF) | 0x4000);   /* a version 4 GUID */
            g_id.d4[0] = (uint8_t)((g_id.d4[0] & 0x3F) | 0x80);
        } while (to_group(g_id));
    } else if (to_group(g_id)) { tt_set_last_error(ERROR_ALREADY_EXISTS); return FALSE; }
    OrderGroup *g = new OrderGroup;
    g->id = g_id;
    g->period_ns = to_ns(p);
    g->timeout_ns = t < 0 ? -1 : to_ns(t);
    g->start = g->phase_start = mono_ns();
    OrderCtx *c = new OrderCtx{ g, 1, (DWORD)gettid_() };
    c->since = g->start;
    g->members.push_back(c);
    to_groups.push_back(g);
    uintptr_t h = to_new_handle();
    to_handles[h] = c;
    *id = g_id;
    *ctx = (HANDLE)h;
    return TRUE;
}

/* a context leaves its group (Leave, or Delete for the parent's) */
void to_close(uintptr_t h, OrderCtx *c)
{
    OrderGroup *g = c->g;
    to_handles.erase(h);
    for (size_t i = 0; i < g->members.size(); i++) if (g->members[i] == c) { g->members.erase(g->members.begin() + i); break; }
    c->closed = true;   /* a thread blocked in Wait on it wakes up below and frees it */
    if (!c->waiters) delete c;
    if (!g->dead) advance(g);   /* the others may no longer wait for it */
    pthread_cond_broadcast(&to_cond);
    to_unref(g);
}

}   // namespace

static WINAPI BOOL tt_AvRtCreateThreadOrderingGroup(HANDLE * ctx, const int64_t * period, GUID *id, const int64_t * timeout)
{
    return to_create(ctx, period, id, timeout, nullptr);
}
static WINAPI BOOL tt_AvRtCreateThreadOrderingGroupExW(HANDLE * ctx, const int64_t * period, GUID *id, const int64_t * timeout, LPCWSTR task)
{
    return to_create(ctx, period, id, timeout, task);
}
static WINAPI BOOL tt_AvRtCreateThreadOrderingGroupExA(HANDLE * ctx, const int64_t * period, GUID *id, const int64_t * timeout, LPCSTR task)
{
    WCHAR *w = task ? to_wide(task) : nullptr;
    if (task && !w) { tt_set_last_error(ERR_OUTOFMEMORY); return FALSE; }
    BOOL r = to_create(ctx, period, id, timeout, w);
    free(w);
    return r;
}
static WINAPI BOOL tt_AvRtJoinThreadOrderingGroup(HANDLE * ctx, GUID *id, BOOL before)
{
    if (!ctx || !id) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock l(to_lock);
    to_init();
    OrderGroup *g = to_group(*id);
    if (!g || g->dead) { tt_set_last_error(ERR_NOT_FOUND); return FALSE; }
    DWORD tid = (DWORD)gettid_();
    for (OrderCtx *c : g->members)   /* a thread joins a group once (its parent cannot join it either) */
        if (c->tid == tid) { tt_set_last_error(ERROR_ALREADY_EXISTS); return FALSE; }
    OrderCtx *c = new OrderCtx{ g, before ? 0 : 2, tid };
    c->joined = g->phase <= c->role ? g->k : g->k + 1;   /* its phase of this cycle has not passed yet: from this one */
    c->since = mono_ns();
    g->members.push_back(c);
    g->refs++;
    uintptr_t h = to_new_handle();
    to_handles[h] = c;
    *ctx = (HANDLE)h;
    return TRUE;
}
static WINAPI BOOL tt_AvRtLeaveThreadOrderingGroup(HANDLE ctx)
{
    tt::ScopedLock l(to_lock);
    OrderCtx *c = to_find(ctx);
    if (!c || c->role == 1) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }   /* the parent deletes, never leaves */
    to_close((uintptr_t)ctx, c);
    return TRUE;
}
static WINAPI BOOL tt_AvRtDeleteThreadOrderingGroup(HANDLE ctx)
{
    tt::ScopedLock l(to_lock);
    OrderCtx *c = to_find(ctx);
    if (!c || c->role != 1) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    c->g->dead = true;
    c->g->listed = false;   /* its GUID may be used again */
    to_close((uintptr_t)ctx, c);
    return TRUE;
}
static WINAPI BOOL tt_AvRtWaitOnThreadOrderingGroup(HANDLE ctx)
{
    tt::ScopedLock l(to_lock);
    OrderCtx *c = to_find(ctx);
    if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    OrderGroup *g = c->g;
    if (c->in_turn) { c->done = c->turn; c->in_turn = false; }
    c->waiters++;   /* Leave/Delete from another thread meanwhile: c and g stay valid until we are out */
    g->refs++;
    BOOL ok = FALSE;
    DWORD err = 0;
    for (;;) {
        if (c->closed) { err = ERROR_INVALID_HANDLE; break; }
        int64_t when = advance(g);
        if (g->dead || c->dropped) { err = ERROR_ACCESS_DENIED; break; }
        int64_t next = c->joined > c->done + 1 ? c->joined : c->done + 1;
        if (g->k == next && g->phase >= c->role) { c->in_turn = true; c->turn = next; ok = TRUE; break; }
        if (when == INT64_MAX) pthread_cond_wait(&to_cond, &to_lock);
        else {
            timespec ts = { (time_t)(when / 1000000000), (long)(when % 1000000000) };
            pthread_cond_clockwait(&to_cond, &to_lock, CLOCK_MONOTONIC, &ts);   /* (bug: a timedwait, on CLOCK_REALTIME: spun) */
        }
    }
    if (!--c->waiters && c->closed) delete c;
    to_unref(g);
    if (!ok) tt_set_last_error(err);
    return ok;
}

TT_EXPORTS("avrt", avrt,
    TT_X(AvSetMmThreadCharacteristicsW), TT_X(AvSetMmThreadCharacteristicsA), TT_X(AvSetMmMaxThreadCharacteristicsW),
    TT_X(AvSetMmMaxThreadCharacteristicsA), TT_X(AvRevertMmThreadCharacteristics), TT_X(AvSetMmThreadPriority),
    TT_X(AvQuerySystemResponsiveness), TT_X(AvRtCreateThreadOrderingGroup), TT_X(AvRtCreateThreadOrderingGroupExA),
    TT_X(AvRtCreateThreadOrderingGroupExW), TT_X(AvRtDeleteThreadOrderingGroup), TT_X(AvRtJoinThreadOrderingGroup),
    TT_X(AvRtLeaveThreadOrderingGroup), TT_X(AvRtWaitOnThreadOrderingGroup))
