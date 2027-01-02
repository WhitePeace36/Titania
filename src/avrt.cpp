/*
 * avrt: the Multimedia Class Scheduler (MMCSS) API.
 *
 * Windows: AvSetMmThreadCharacteristics(task) moves the calling thread into the task's scheduling
 * category (HKLM\...\Multimedia\SystemProfile\Tasks\<task>: "Scheduling Category" High = realtime
 * priorities 23-26, Medium = 16-22, Low = 8-15, "Priority" 1-8 within it), AvSetMmThreadPriority moves
 * it by -2..+2 inside the category, AvRevertMmThreadCharacteristics puts it back.
 *
 * Policy (intentional): Windows program priority / MMCSS APIs record and validate Windows state ONLY
 * for full API parity (handles, task registry lookup, task indexes, SystemResponsiveness, thread
 * ordering groups). They MUST NOT call Linux sched_setscheduler(), setpriority(), or rtkit /
 * xdg-desktop-portal Realtime D-Bus methods so Windows apps never fight host Linux schedulers
 * (ananicy-cpp, scx_elara, etc.) or alter host thread priorities.
 *
 * Handles may be used from any thread of the process.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/reg_internal.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/random.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "com.h"
#include "mmcss.h"
#include <errno.h>
#include <limits>
#include <map>
#include <pthread.h>
#include <string>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>
#include <new>


namespace {

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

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

static __thread pid_t g_avrt_tid;
static void avrt_tid_forget(void) { g_avrt_tid = 0; }
__attribute__((constructor)) static void avrt_tid_init(void) { pthread_atfork(nullptr, nullptr, avrt_tid_forget); }
static WINAPI __attribute__((noinline, cold)) pid_t gettid_slow_()
{
    pid_t t = (pid_t)syscall(SYS_gettid);
    g_avrt_tid = t;
    return t;
}
static inline pid_t gettid_()
{
    pid_t t = g_avrt_tid;
    return __builtin_expect(t != 0, 1) ? t : gettid_slow_();
}

pthread_mutex_t mm_lock = PTHREAD_MUTEX_INITIALIZER;   /* handles, task indexes */

/* ------------------------------------------------------------------ task state */

struct Entry {
    pid_t tid = 0;
    Task task;
    int avprio = 0;
    std::u16string key;    /* lower-case task name, for the task index */
};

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
    if (!*name) return false;
    for (const WCHAR *p = name; *p; p++) if (*p == '\\') return false;   /* a name, never a path below Tasks */
    std::u16string path = u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\";
    path += (const char16_t *)name;
    /* the 64-bit view in a 32-bit process too: Windows' MMCSS service reads it */
    const HANDLE hklm = (HANDLE)(LONG_PTR)(LONG)0x80000002 /* HKEY_LOCAL_MACHINE */;
    if (!tt_reg_internal_key_exists(hklm, path.c_str(), 0x100 /* KEY_WOW64_64KEY */)) return false;
    WCHAR cat[16] = {};
    DWORD type = 0, size = sizeof cat, prio = 0;
    t->category = CAT_MEDIUM;
    if (!tt_reg_internal_get_value(hklm, path.c_str(), u"Scheduling Category",
                                   0x2 /* RRF_RT_REG_SZ */ | 0x10000000 /* RRF_NOEXPAND */ | 0x10000 /* RRF_SUBKEY_WOW6464KEY */,
                                   &type, cat, &size)) {
        if (ascii_ieq((const char16_t *)cat, "High")) t->category = CAT_HIGH;
        else if (ascii_ieq((const char16_t *)cat, "Low")) t->category = CAT_LOW;
    }
    size = sizeof prio;
    t->priority = !tt_reg_internal_get_value(hklm, path.c_str(), u"Priority",
                                             0x10 /* RRF_RT_REG_DWORD */ | 0x10000 /* RRF_SUBKEY_WOW6464KEY */,
                                             &type, &prio, &size)
                  ? clampi((int)prio, 1, 8) : 1;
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
    DWORD idx = 0;
    tt_guest_read(&idx, index, sizeof(idx));   /* the program's memory: read and written without mm_lock */
    bool fresh = !idx;
    /* verify *index writability before inserting into handles so RO faults raise C0000005 (SNDT-5) with zero leaks (H13A-14) */
    if (fresh) tt_guest_touch(index, sizeof(*index));
    Entry *e = new (std::nothrow) Entry;
    if (!e) { tt_set_last_error(ERR_OUTOFMEMORY); return nullptr; }
    e->tid = gettid_();
    e->task = t;
    e->key = lower(name);
    uintptr_t h;
    {
        tt::SysvScopedLock sl(mm_lock);
        auto tit = task_indexes.find(e->key);
        DWORD cur_last = (tit != task_indexes.end()) ? tit->second : 0;
        if (idx > cur_last) { sl.unlock(); delete e; tt_set_last_error(ERR_INVALID_TASK_INDEX); return nullptr; }
        bool inserted_task = false;
        if (tit == task_indexes.end()) {
            std::u16string key_copy;
            if (!tt::try_str_reserve(key_copy, e->key.size())) {
                sl.unlock();
                delete e;
                tt_set_last_error(ERR_OUTOFMEMORY);
                return nullptr;
            }
            key_copy = e->key;
            if (!tt::try_alloc_probe(sizeof(decltype(task_indexes)::value_type) + sizeof(void *) * 4u + 64u)) {
                sl.unlock();
                delete e;
                tt_set_last_error(ERR_OUTOFMEMORY);
                return nullptr;
            }
            tit = task_indexes.emplace(std::move(key_copy), 0).first;
            inserted_task = true;
        }
        if (!tt::try_alloc_probe(sizeof(decltype(handles)::value_type) + sizeof(void *) * 4u + 64u)) {
            if (inserted_task) task_indexes.erase(tit);
            sl.unlock();
            delete e;
            tt_set_last_error(ERR_OUTOFMEMORY);
            return nullptr;
        }
        if (fresh) idx = ++tit->second;
        h = next_handle;
        next_handle += 4;
        handles.emplace(h, e);
    }
    if (fresh && !tt_probe_poke_copy(index, &idx, sizeof idx)) {
        Entry *doomed = nullptr;
        {
            tt::SysvScopedLock sl(mm_lock);
            auto it = handles.find(h);
            if (it != handles.end() && it->second == e) {
                doomed = it->second;
                handles.erase(it);
            }
        }
        delete doomed;
        tt_set_last_error(ERROR_NOACCESS);
        return nullptr;
    }
    return (HANDLE)h;
}

WCHAR *to_wide(const char *s, DWORD *err_out = nullptr)
{
    std::string copy;
    bool oom = false;
    if (!tt_peek_guest_astr(s, copy, false, &oom)) {
        if (err_out) *err_out = oom ? ERR_OUTOFMEMORY : ERROR_NOACCESS;
        return nullptr;
    }
    auto mb = api<int (WINAPI *)(UINT, DWORD, LPCSTR, int, LPWSTR, int)>("kernel32", "MultiByteToWideChar");
    int n = mb(0 /* CP_ACP */, 0, copy.c_str(), -1, nullptr, 0);
    WCHAR *w = (WCHAR *)calloc(n > 0 ? n : 1, sizeof(WCHAR));
    if (!w) {
        if (err_out) *err_out = ERR_OUTOFMEMORY;
        return nullptr;
    }
    if (n > 0) mb(0, 0, copy.c_str(), -1, w, n);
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
    Entry *e = new (std::nothrow) Entry;
    if (!e) return nullptr;
    e->tid = gettid_();
    e->task = t;
    return e;
}
void *tt_mmcss_begin_w(const uint16_t *task, int avprio)
{
    if (!task || !*task) return nullptr;
    Task t;
    if (!builtin_task((const char16_t *)task, &t) && !read_task(task, &t)) return nullptr;
    Entry *e = new (std::nothrow) Entry;
    if (!e) return nullptr;
    e->tid = gettid_();
    e->task = t;
    e->avprio = clampi(avprio, -2, 2);
    return e;
}
void tt_mmcss_end(void *token)
{
    if (!token) return;
    delete (Entry *)token;
}

/* ------------------------------------------------------------------ exports */

static WINAPI HANDLE tt_AvSetMmThreadCharacteristicsW(LPCWSTR name, DWORD *index)
{
    if (!name) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    std::u16string safe_name;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, safe_name, false, &oom)) {
        tt_set_last_error(oom ? ERR_OUTOFMEMORY : ERROR_NOACCESS);
        return nullptr;
    }
    if (!index) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    Task t;
    if (!read_task((const WCHAR *)safe_name.c_str(), &t)) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    return set_characteristics((const WCHAR *)safe_name.c_str(), t, index);
}
static WINAPI HANDLE tt_AvSetMmThreadCharacteristicsA(LPCSTR name, DWORD *index)
{
    if (!name) return tt_AvSetMmThreadCharacteristicsW(nullptr, index);
    DWORD err = ERR_OUTOFMEMORY;
    WCHAR *w = to_wide(name, &err);
    if (!w) { tt_set_last_error(err); return nullptr; }
    tt::UnwindUndo w_undo(w, free);
    HANDLE h = tt_AvSetMmThreadCharacteristicsW(w, index);
    w_undo.end();
    free(w);
    return h;
}
/* the more important of two tasks */
static WINAPI HANDLE tt_AvSetMmMaxThreadCharacteristicsW(LPCWSTR first, LPCWSTR second, DWORD *index)
{
    if (!first || !second) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    std::u16string sfirst, ssecond;
    bool oom1 = false, oom2 = false;
    if (!tt_peek_guest_wstr(first, sfirst, false, &oom1) || !tt_peek_guest_wstr(second, ssecond, false, &oom2)) {
        tt_set_last_error((oom1 || oom2) ? ERR_OUTOFMEMORY : ERROR_NOACCESS);
        return nullptr;
    }
    if (!index) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    Task a, b;
    if (!read_task((const WCHAR *)sfirst.c_str(), &a) || !read_task((const WCHAR *)ssecond.c_str(), &b)) {
        tt_set_last_error(ERR_INVALID_TASK_NAME);
        return nullptr;
    }
    bool take_b = b.rt != a.rt ? b.rt : win_priority(b, 0) > win_priority(a, 0);
    return take_b ? set_characteristics((const WCHAR *)ssecond.c_str(), b, index)
                  : set_characteristics((const WCHAR *)sfirst.c_str(), a, index);
}
static WINAPI HANDLE tt_AvSetMmMaxThreadCharacteristicsA(LPCSTR first, LPCSTR second, DWORD *index)
{
    DWORD err = ERR_OUTOFMEMORY;
    WCHAR *a = first ? to_wide(first, &err) : nullptr;
    if (first && !a) { tt_set_last_error(err); return nullptr; }
    tt::UnwindUndo a_undo(a, free);
    WCHAR *b = second ? to_wide(second, &err) : nullptr;
    if (second && !b) { a_undo.end(); free(a); tt_set_last_error(err); return nullptr; }
    tt::UnwindUndo b_undo(b, free);
    HANDLE h = tt_AvSetMmMaxThreadCharacteristicsW(a, b, index);
    b_undo.end(); a_undo.end();
    free(a); free(b);
    return h;
}
static WINAPI BOOL tt_AvRevertMmThreadCharacteristics(HANDLE h)
{
    Entry *e;
    {
        tt::SysvScopedLock sl(mm_lock);
        e = find(h);
        if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        handles.erase((uintptr_t)h);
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
    return TRUE;
}
/* SystemResponsiveness: the share MMCSS keeps for other threads; below 10 or above 100 means 20,
 * others are rounded down to a multiple of 10 */
static WINAPI BOOL tt_AvQuerySystemResponsiveness(HANDLE h, ULONG *value)
{
    {
        tt::SysvScopedLock sl(mm_lock);
        if (!find(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    if (!value) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(value, sizeof(*value))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD v = 20, size = sizeof v, type = 0;
    if (tt_reg_internal_get_value((HANDLE)(LONG_PTR)(LONG)0x80000002,
            u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile",
            u"SystemResponsiveness", 0x10 /* RRF_RT_REG_DWORD */ | 0x10000 /* RRF_SUBKEY_WOW6464KEY: the service's view */,
            &type, &v, &size)) v = 20;
    ULONG out_v = v < 10 || v > 100 ? 20 : v / 10 * 10;
    if (!tt_poke_copy(value, &out_v, sizeof out_v)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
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
    OrderCtx *retired_next = nullptr;
};
struct OrderGroup {
    GUID id;
    int64_t period_ns, timeout_ns;   /* timeout_ns < 0: infinite */
    int64_t k = 0, start = 0;        /* the current cycle and its start (CLOCK_MONOTONIC ns) */
    int64_t phase_start = 0;         /* when the current phase released its members */
    int phase = 0;
    bool dead = false;               /* deleted or its parent was too late */
    bool listed = true;              /* still findable by its GUID */
    int refs = 1;                    /* contexts and running waits (to_lock) */
    std::vector<OrderCtx *> members; /* protected by lock */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond;
    bool cond_init = false;
    OrderGroup *retired_next = nullptr;
    ~OrderGroup() {
        if (cond_init) pthread_cond_destroy(&cond);
        pthread_mutex_destroy(&lock);
    }
};

pthread_mutex_t to_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, OrderCtx *> to_handles;
std::vector<OrderGroup *> to_groups;
OrderCtx *to_retired_ctxs = nullptr;
OrderGroup *to_retired_groups = nullptr;

bool to_group_init(OrderGroup *g)
{
    pthread_condattr_t a;
    if (pthread_condattr_init(&a) != 0) return false;
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    int rc = pthread_cond_init(&g->cond, &a);
    pthread_condattr_destroy(&a);
    if (rc != 0) return false;
    g->cond_init = true;
    return true;
}

void to_reap_retired()   /* to_lock held */
{
    while (OrderCtx *c = to_retired_ctxs) {
        to_retired_ctxs = c->retired_next;
        delete c;
    }
    while (OrderGroup *g = to_retired_groups) {
        to_retired_groups = g->retired_next;
        for (size_t i = 0; i < to_groups.size(); i++)
            if (to_groups[i] == g) { if (i + 1 < to_groups.size()) to_groups[i] = to_groups.back(); to_groups.pop_back(); break; }
        delete g;
    }
}
void to_wait_unwind(void *p)   /* at_end=true: PlainLock-only, zero delete/vector mutation */
{
    OrderCtx *c = (OrderCtx *)p;
    if (!c) return;
    tt::PlainLock gl(to_lock);
    OrderGroup *g = c->g;
    {
        tt::PlainLock l(g->lock);
        if (!--c->waiters && c->closed) {
            c->retired_next = to_retired_ctxs;
            to_retired_ctxs = c;
        }
    }
    if (!--g->refs) {
        __atomic_store_n(&g->listed, false, __ATOMIC_RELEASE);
        g->retired_next = to_retired_groups;
        to_retired_groups = g;
    }
}
int64_t mono_ns() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec; }
constexpr int64_t NS_MAX = INT64_MAX / 4;   /* sums of a time and two of these cannot overflow */
int64_t to_ns(int64_t v100) { return v100 > NS_MAX / 100 ? NS_MAX : v100 * 100; }
int64_t sat_add(int64_t a, int64_t b) { return a > INT64_MAX - b ? INT64_MAX : a + b; }   /* a, b >= 0 */
OrderCtx *to_find(HANDLE h) { auto it = to_handles.find((uintptr_t)h); return it == to_handles.end() ? nullptr : it->second; }
uintptr_t to_new_handle()
{
    tt::SysvScopedLock sl(mm_lock);   /* one handle namespace with AvSetMmThreadCharacteristics */
    uintptr_t h = next_handle;
    next_handle += 4;
    return h;
}
OrderGroup *to_group(const GUID &id)
{
    for (OrderGroup *g : to_groups) if (__atomic_load_n(&g->listed, __ATOMIC_ACQUIRE) && g->id == id) return g;
    return nullptr;
}
void to_unref(OrderGroup *g)
{
    if (--g->refs) return;
    for (size_t i = 0; i < to_groups.size(); i++) if (to_groups[i] == g) { if (i + 1 < to_groups.size()) to_groups[i] = to_groups.back(); to_groups.pop_back(); break; }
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
                if (role == 1) { g->dead = true; __atomic_store_n(&g->listed, false, __ATOMIC_RELEASE); return false; }   /* the GUID is free again */
                c->dropped = true;
                continue;
            }
            if (due < *deadline) *deadline = due;
        }
        any = true;
    }
    return any;
}
/* move the group forward as far as the members and the clock allow (g->lock held); the time of
 * the next event that needs the clock (a cycle start or a timeout), INT64_MAX if none */
int64_t advance(OrderGroup *g)
{
    int64_t now = mono_ns(), deadline = INT64_MAX;
    bool was_dead = g->dead;
    bool wake = false;
    for (;;) {
        if (g->dead) break;
        if (pending(g, g->phase, now, &deadline)) break;
        if (g->dead) break;
        if (g->phase < 2) {
            g->phase++;
            g->phase_start = now;
            wake = true;
            continue;
        }
        int64_t next = sat_add(g->start, g->period_ns);
        if (now < next) {
            if (wake) pthread_cond_broadcast(&g->cond);
            return next;
        }
        g->k++;
        g->start = now - next > g->period_ns ? now : next;   /* far behind: restart the beat now */
        g->phase = 0;
        g->phase_start = now;
        wake = true;
    }
    if (g->dead) {
        if (!was_dead || wake) pthread_cond_broadcast(&g->cond);
        return INT64_MAX;
    }
    if (wake) pthread_cond_broadcast(&g->cond);
    return sat_add(deadline, 1);
}

void to_close(uintptr_t h, OrderCtx *c, bool mark_dead = false);
BOOL to_create(HANDLE * ctx, const int64_t * period, GUID *id, const int64_t * timeout, const WCHAR *task)
{
    if (!ctx || !period || !id) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(ctx, sizeof *ctx) || !tt_mem_readable(period, sizeof *period) ||
        !tt_mem_writable(id, sizeof *id) || (timeout && !tt_mem_readable(timeout, sizeof *timeout))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (task) {   /* the task the group's service thread runs as on Windows: it has to exist */
        std::u16string safe_task;
        bool oom = false;
        if (!tt_peek_guest_wstr(task, safe_task, false, &oom)) {
            tt_set_last_error(oom ? ERR_OUTOFMEMORY : ERROR_NOACCESS);
            return FALSE;
        }
        Task t;
        if (!read_task((const WCHAR *)safe_task.c_str(), &t)) { tt_set_last_error(ERR_INVALID_TASK_NAME); return FALSE; }
    }
    /* the ranges MSDN gives; out of them: ERROR_INVALID_PARAMETER rather than a silent clamp */
    int64_t p = 0;
    if (!tt_probe_peek_copy(&p, period, sizeof p)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (p < TO_MIN || p > TO_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int64_t tv = 0;
    if (timeout && !tt_probe_peek_copy(&tv, timeout, sizeof tv)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    int64_t t = !timeout || !tv ? (p > TO_MAX / 5 ? TO_MAX : 5 * p) : tv;
    if (t != TO_INFINITE && (t < TO_MIN || t > TO_MAX)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static const GUID null_guid{};
    GUID g_id{};
    if (!tt_probe_peek_copy(&g_id, id, sizeof g_id)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    uintptr_t h = 0;
    OrderCtx *my_c = nullptr;
    {
        tt::SysvScopedLock l(to_lock);
        to_reap_retired();
        if (g_id == null_guid) {
            do {
                if (!tt_getrandom_full(&g_id, sizeof g_id, 0)) { tt_set_last_error(ERR_OUTOFMEMORY); return FALSE; }
                g_id.d3 = (uint16_t)((g_id.d3 & 0x0FFF) | 0x4000);   /* a version 4 GUID */
                g_id.d4[0] = (uint8_t)((g_id.d4[0] & 0x3F) | 0x80);
            } while (to_group(g_id));
        } else if (to_group(g_id)) { tt_set_last_error(ERROR_ALREADY_EXISTS); return FALSE; }
        OrderGroup *g = new (std::nothrow) OrderGroup;
        if (!g || !to_group_init(g)) { delete g; tt_set_last_error(ERR_OUTOFMEMORY); return FALSE; }
        g->id = g_id;
        g->period_ns = to_ns(p);
        g->timeout_ns = t < 0 ? -1 : to_ns(t);
        g->start = g->phase_start = mono_ns();
        OrderCtx *c = new (std::nothrow) OrderCtx{ g, 1, (DWORD)gettid_() };
        if (!c) { delete g; tt_set_last_error(ERR_OUTOFMEMORY); return FALSE; }
        c->since = g->start;
        if (!tt::try_vec_grow(g->members, g->members.size() + 1u) ||
            !tt::try_vec_grow(to_groups, to_groups.size() + 1u) ||
            !tt::try_alloc_probe(sizeof(decltype(to_handles)::value_type) + sizeof(void *) * 4u + 64u)) {
            l.unlock();
            delete c; delete g;
            tt_set_last_error(ERR_OUTOFMEMORY);
            return FALSE;
        }
        g->members.push_back(c);
        to_groups.push_back(g);
        h = to_new_handle();
        my_c = c;
        to_handles.emplace(h, c);
    }
    HANDLE out_h = (HANDLE)h;
    if (!tt_probe_poke_copy(id, &g_id, sizeof g_id) || !tt_probe_poke_copy(ctx, &out_h, sizeof out_h)) {
        tt::SysvScopedLock l(to_lock);
        auto it = to_handles.find(h);
        if (it != to_handles.end() && it->second == my_c)
            to_close(h, my_c, true);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}

/* a context leaves its group (Leave, or Delete for the parent's); to_lock held */
void to_close(uintptr_t h, OrderCtx *c, bool mark_dead)
{
    OrderGroup *g = c->g;
    to_handles.erase(h);
    bool free_c = false;
    {
        tt::SysvScopedLock l(g->lock);
        if (mark_dead) {
            g->dead = true;
            __atomic_store_n(&g->listed, false, __ATOMIC_RELEASE);   /* its GUID may be used again */
        }
        for (size_t i = 0; i < g->members.size(); i++) if (g->members[i] == c) { if (i + 1 < g->members.size()) g->members[i] = g->members.back(); g->members.pop_back(); break; }
        c->closed = true;   /* a thread blocked in Wait on it wakes up below and frees it */
        free_c = (c->waiters == 0);
        if (!g->dead) advance(g);   /* the others may no longer wait for it */
        pthread_cond_broadcast(&g->cond);
    }
    if (free_c) delete c;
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
    DWORD err = ERR_OUTOFMEMORY;
    WCHAR *w = task ? to_wide(task, &err) : nullptr;
    if (task && !w) { tt_set_last_error(err); return FALSE; }
    tt::UnwindUndo w_undo(w, free);
    BOOL r = to_create(ctx, period, id, timeout, w);
    w_undo.end();
    free(w);
    return r;
}
static WINAPI BOOL tt_AvRtJoinThreadOrderingGroup(HANDLE * ctx, GUID *id, BOOL before)
{
    if (!ctx || !id) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(ctx, sizeof *ctx) || !tt_mem_readable(id, sizeof *id)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    GUID g_id{};
    if (!tt_probe_peek_copy(&g_id, id, sizeof g_id)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    uintptr_t h = 0;
    OrderCtx *my_c = nullptr;
    {
        tt::SysvScopedLock gl(to_lock);
        to_reap_retired();
        OrderGroup *g = to_group(g_id);
        if (!g) { tt_set_last_error(ERR_NOT_FOUND); return FALSE; }
        DWORD tid = (DWORD)gettid_();
        OrderCtx *c = nullptr;
        DWORD jerr = 0;
        {
            tt::SysvScopedLock l(g->lock);
            if (g->dead) { jerr = ERR_NOT_FOUND; }
            else {
                for (OrderCtx *m : g->members)   /* a thread joins a group once (its parent cannot join it either) */
                    if (m->tid == tid) { jerr = ERROR_ALREADY_EXISTS; break; }
                if (!jerr) {
                    c = new (std::nothrow) OrderCtx{ g, before ? 0 : 2, tid };
                    if (!c) jerr = ERROR_NOT_ENOUGH_MEMORY;
                    else {
                        c->joined = g->phase <= c->role ? g->k : g->k + 1;   /* its phase of this cycle has not passed yet: from this one */
                        c->since = mono_ns();
                        if (!tt::try_vec_grow(g->members, g->members.size() + 1u) ||
                            !tt::try_alloc_probe(sizeof(decltype(to_handles)::value_type) + sizeof(void *) * 4u + 64u)) {
                            jerr = ERROR_NOT_ENOUGH_MEMORY;
                        } else {
                            g->members.push_back(c);
                        }
                    }
                }
            }
        }
        if (jerr) {
            gl.unlock();
            delete c;
            tt_set_last_error(jerr);
            return FALSE;
        }
        g->refs++;
        h = to_new_handle();
        my_c = c;
        to_handles.emplace(h, c);
    }
    HANDLE out_h = (HANDLE)h;
    if (!tt_probe_poke_copy(ctx, &out_h, sizeof out_h)) {
        tt::SysvScopedLock l(to_lock);
        auto it = to_handles.find(h);
        if (it != to_handles.end() && it->second == my_c) to_close(h, my_c);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_AvRtLeaveThreadOrderingGroup(HANDLE ctx)
{
    tt::SysvScopedLock l(to_lock);
    to_reap_retired();
    OrderCtx *c = to_find(ctx);
    if (!c || c->role == 1) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }   /* the parent deletes, never leaves */
    to_close((uintptr_t)ctx, c);
    return TRUE;
}
static WINAPI BOOL tt_AvRtDeleteThreadOrderingGroup(HANDLE ctx)
{
    tt::SysvScopedLock l(to_lock);
    to_reap_retired();
    OrderCtx *c = to_find(ctx);
    if (!c || c->role != 1) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    to_close((uintptr_t)ctx, c, true);
    return TRUE;
}
static WINAPI BOOL tt_AvRtWaitOnThreadOrderingGroup(HANDLE ctx)
{
    tt::UnwindUndo wait_u(nullptr, to_wait_unwind, /*at_end=*/true);
    OrderCtx *c = nullptr;
    OrderGroup *g = nullptr;
    {
        tt::SysvScopedLock gl(to_lock);
        to_reap_retired();
        c = to_find(ctx);
        if (!c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        g = c->g;
        g->refs++;
        tt::SysvScopedLock l(g->lock);
        c->waiters++;   /* Leave/Delete from another thread meanwhile: c and g stay valid until we are out */
        wait_u.held(c);
    }
    BOOL ok = FALSE;
    DWORD err = 0;
    {
        tt::SysvScopedLock l(g->lock);
        if (!c->closed && c->in_turn) { c->done = c->turn; c->in_turn = false; }
        for (;;) {
            if (c->closed) { err = ERROR_INVALID_HANDLE; break; }
            if (tt_process_only_exiter() || tt_process_is_terminating()) { err = ERROR_ACCESS_DENIED; break; }
            int64_t when = advance(g);
            if (g->dead || c->dropped) { err = ERROR_ACCESS_DENIED; break; }
            int64_t next = c->joined > c->done + 1 ? c->joined : c->done + 1;
            if (g->k == next && g->phase >= c->role) { c->in_turn = true; c->turn = next; ok = TRUE; break; }
            tt_cond_wait_look(&g->cond, &g->lock, when == INT64_MAX ? -1 : when);
        }
    }
    bool free_c = false;
    {
        tt::SysvScopedLock gl(to_lock);
        {
            tt::SysvScopedLock l(g->lock);
            wait_u.end();
            free_c = (!--c->waiters && c->closed);
        }
        to_unref(g);
    }
    if (free_c) delete c;
    if (!ok) tt_set_last_error(err);
    return ok;
}

static WINAPI HANDLE tt_AvCreateTaskIndex(LPCWSTR name, DWORD *index, DWORD *priority)
{
    if (!name) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    std::u16string safe_name;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, safe_name, false, &oom) || safe_name.empty()) {
        tt_set_last_error(oom ? ERR_OUTOFMEMORY : ERR_INVALID_TASK_NAME);
        return nullptr;
    }
    if (!index || !tt_mem_writable(index, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (priority && !tt_mem_writable(priority, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    Task t;
    if (!read_task((const WCHAR *)safe_name.c_str(), &t)) { tt_set_last_error(ERR_INVALID_TASK_NAME); return nullptr; }
    HANDLE h = set_characteristics((const WCHAR *)safe_name.c_str(), t, index);
    if (h && priority) {
        DWORD prio = (DWORD)t.priority;
        tt_poke_copy(priority, &prio, sizeof prio);
    }
    return h;
}

static WINAPI BOOL tt_AvQueryTaskIndexValue(HANDLE h, DWORD *value)
{
    {
        tt::SysvScopedLock sl(mm_lock);
        if (!find(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    if (!value || !tt_mem_writable(value, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD zero = 0;
    if (!tt_poke_copy(value, &zero, sizeof zero)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_AvSetMultimediaMode(HANDLE h, DWORD mode)
{
    (void)mode;
    tt::ScopedLock sl(mm_lock);
    if (!find(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_AvTaskIndexYield(HANDLE h, uint64_t deadline)
{
    (void)deadline;
    {
        tt::SysvScopedLock sl(mm_lock);
        if (!find(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    sched_yield();
    return TRUE;
}

static WINAPI BOOL tt_AvTaskIndexYieldCancel(HANDLE h)
{
    tt::ScopedLock sl(mm_lock);
    if (!find(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

static WINAPI HANDLE tt_AvThreadOpenTaskIndex(HANDLE thread)
{
    if (!thread) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    tt_set_last_error(1168u /* ERROR_NOT_FOUND */);
    return nullptr;
}

TT_EXPORTS("avrt", avrt,
    TT_X(AvSetMmThreadCharacteristicsW), TT_X(AvSetMmThreadCharacteristicsA), TT_X(AvSetMmMaxThreadCharacteristicsW),
    TT_X(AvSetMmMaxThreadCharacteristicsA), TT_X(AvRevertMmThreadCharacteristics), TT_X(AvSetMmThreadPriority),
    TT_X(AvQuerySystemResponsiveness), TT_X(AvRtCreateThreadOrderingGroup), TT_X(AvRtCreateThreadOrderingGroupExA),
    TT_X(AvRtCreateThreadOrderingGroupExW), TT_X(AvRtDeleteThreadOrderingGroup), TT_X(AvRtJoinThreadOrderingGroup),
    TT_X(AvRtLeaveThreadOrderingGroup), TT_X(AvRtWaitOnThreadOrderingGroup),
    TT_X(AvCreateTaskIndex), TT_X(AvQueryTaskIndexValue), TT_X(AvSetMultimediaMode),
    TT_X(AvTaskIndexYield), TT_X(AvTaskIndexYieldCancel), TT_X(AvThreadOpenTaskIndex))
