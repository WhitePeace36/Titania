/*
 * Handles, kernel objects and synchronization.
 *
 * Kernel objects (events, mutexes, semaphores, threads) use one process-wide lock and
 * per-thread futex wake words; WaitForMultipleObjects (any/all) is exact. The design keeps a
 * backend seam so the same API can be served by /dev/ntsync (Linux >= 6.14) - see
 * docs/ARCHITECTURE.md. User-mode primitives (CRITICAL_SECTION, SRWLOCK, CONDITION_VARIABLE,
 * WaitOnAddress, InitOnce) never take the global lock: they are plain futex code on the
 * caller's memory, as on Windows.
 */
#include "hc.h"
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sched.h>
#include <setjmp.h>

pthread_mutex_t hc_sync_lock = PTHREAD_MUTEX_INITIALIZER;

/* ------------------------------------------------------------------ handle table */

#define MAX_HANDLES 65536
static hc_object *handles[MAX_HANDLES];
static int handle_hint = 1;
static pthread_mutex_t handle_lock = PTHREAD_MUTEX_INITIALIZER;

hc_object *hc_object_new(int type)
{
    hc_object *o = calloc(1, sizeof *o);
    o->type = type; o->refs = 1;
    return o;
}

static void object_destroy(hc_object *o)
{
    extern void hc_file_object_destroy(hc_object *o);
    if (o->type == HC_OBJ_FILE || o->type == HC_OBJ_FIND || o->type == HC_OBJ_MAPPING) hc_file_object_destroy(o);
    free(o->waiters.v);
    free(o->name);
    free(o);
}

void hc_object_release(hc_object *o)
{
    if (o && __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) object_destroy(o);
}

HANDLE hc_handle_alloc(hc_object *o)
{
    pthread_mutex_lock(&handle_lock);
    for (int n = 0; n < MAX_HANDLES; n++) {
        int i = (handle_hint + n) % MAX_HANDLES;
        if (i == 0 || handles[i]) continue;
        handles[i] = o;
        handle_hint = i + 1;
        pthread_mutex_unlock(&handle_lock);
        return (HANDLE)(uintptr_t)(i * 4);
    }
    pthread_mutex_unlock(&handle_lock);
    return NULL;
}

hc_object *hc_handle_get(HANDLE h, int type)
{
    uintptr_t v = (uintptr_t)h;
    if (h == (HANDLE)(LONG_PTR)-2) {   /* current thread pseudo handle */
        hc_object *o = hc_current()->handle_obj;
        if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        return (!type || type == HC_OBJ_THREAD) ? o : NULL;
    }
    if (v & 3 || v / 4 >= MAX_HANDLES) return NULL;
    pthread_mutex_lock(&handle_lock);
    hc_object *o = handles[v / 4];
    if (o && type && o->type != type) o = NULL;
    if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&handle_lock);
    return o;
}

bool hc_handle_close(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v & 3 || v / 4 >= MAX_HANDLES || !v) return false;
    pthread_mutex_lock(&handle_lock);
    hc_object *o = handles[v / 4];
    handles[v / 4] = NULL;
    pthread_mutex_unlock(&handle_lock);
    if (!o) return false;
    hc_object_release(o);
    return true;
}

static WINAPI BOOL hc_CloseHandle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2) return TRUE;
    if (!hc_handle_close(h)) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

static WINAPI BOOL hc_DuplicateHandle(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts)
{
    (void)sp; (void)tp; (void)access; (void)inherit;
    if (src == (HANDLE)(LONG_PTR)-1) { *dst = src; return TRUE; }
    hc_object *o = hc_handle_get(src, 0);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *dst = hc_handle_alloc(o);
    if (opts & 1 /* DUPLICATE_CLOSE_SOURCE */) hc_handle_close(src);
    return TRUE;
}

static WINAPI BOOL hc_GetHandleInformation(HANDLE h, DWORD *f) { (void)h; *f = 0; return TRUE; }
static WINAPI BOOL hc_SetHandleInformation(HANDLE h, DWORD m, DWORD f) { (void)h; (void)m; (void)f; return TRUE; }

/* named objects: process-local namespace */
static hc_object *named_find(const char *name, int type)
{
    if (!name) return NULL;
    pthread_mutex_lock(&handle_lock);
    for (int i = 1; i < MAX_HANDLES; i++) {
        hc_object *o = handles[i];
        if (o && o->name && !strcmp(o->name, name) && (!type || o->type == type)) {
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            pthread_mutex_unlock(&handle_lock);
            return o;
        }
    }
    pthread_mutex_unlock(&handle_lock);
    return NULL;
}

/* ------------------------------------------------------------------ waits */

static void waiter_add(hc_object *o, hc_thread *t)
{
    struct hc_waiter_list *l = &o->waiters;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 4; l->v = realloc(l->v, sizeof(*l->v) * l->cap); }
    l->v[l->n++] = t;
}
static void waiter_remove(hc_object *o, hc_thread *t)
{
    struct hc_waiter_list *l = &o->waiters;
    for (int i = 0; i < l->n; i++) if (l->v[i] == t) { l->v[i] = l->v[--l->n]; return; }
}

void hc_signal_object_locked(hc_object *o)
{
    for (int i = 0; i < o->waiters.n; i++) {
        hc_thread *t = o->waiters.v[i];
        __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_RELEASE);
        hc_futex_wake(&t->wake_seq, 1);
    }
}

static bool is_signaled(hc_object *o, pid_t tid)
{
    switch (o->type) {
    case HC_OBJ_EVENT: return o->u.event.signaled;
    case HC_OBJ_MUTEX: return o->u.mutex.owner == 0 || o->u.mutex.owner == tid;
    case HC_OBJ_SEMAPHORE: return o->u.sem.count > 0;
    case HC_OBJ_THREAD: return o->u.thread.t->finished;
    case HC_OBJ_PROCESS: return o->u.process.exited;
    case HC_OBJ_FILE: return true;
    default: return true;
    }
}

static bool satisfy(hc_object *o, pid_t tid)   /* returns abandoned */
{
    switch (o->type) {
    case HC_OBJ_EVENT: if (!o->u.event.manual) o->u.event.signaled = false; break;
    case HC_OBJ_MUTEX: {
        bool ab = o->u.mutex.abandoned; o->u.mutex.abandoned = false;
        o->u.mutex.owner = tid; o->u.mutex.recursion++;
        return ab;
    }
    case HC_OBJ_SEMAPHORE: o->u.sem.count--; break;
    default: break;
    }
    return false;
}

static void run_apcs(hc_thread *t);

/* extra(): optional readiness check (e.g. "message queue has input") evaluated under the same
 * wake protocol; when it fires the result is WAIT_OBJECT_0 + count. */
DWORD hc_wait_ex(DWORD count, const HANDLE *hs, bool wait_all, DWORD timeout, bool alertable, bool (*extra)(void))
{
    if ((count == 0 && !extra) || count > 64) { hc_set_last_error(ERROR_INVALID_PARAMETER); return WAIT_FAILED; }
    hc_object *objs[64];
    for (DWORD i = 0; i < count; i++) {
        objs[i] = hc_handle_get(hs[i], 0);
        if (!objs[i]) { for (DWORD k = 0; k < i; k++) hc_object_release(objs[k]); hc_set_last_error(ERROR_INVALID_HANDLE); return WAIT_FAILED; }
    }
    hc_thread *me = hc_current();
    pid_t tid = me->tid;
    struct timespec deadline;
    if (timeout != INFINITE) {
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline.tv_sec += timeout / 1000; deadline.tv_nsec += (timeout % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000L; }
    }
    DWORD result;
    pthread_mutex_lock(&hc_sync_lock);
    for (;;) {
        if (alertable && me->apcs) { pthread_mutex_unlock(&hc_sync_lock); run_apcs(me); result = WAIT_IO_COMPLETION; goto out; }
        if (extra && extra()) { result = WAIT_OBJECT_0 + count; break; }
        if (count == 0) goto sleep;
        if (wait_all) {
            bool all = true;
            for (DWORD i = 0; i < count && all; i++) all = is_signaled(objs[i], tid);
            if (all) {
                bool ab = false;
                for (DWORD i = 0; i < count; i++) ab |= satisfy(objs[i], tid);
                result = ab ? WAIT_ABANDONED_0 : WAIT_OBJECT_0;
                break;
            }
        } else {
            DWORD i;
            for (i = 0; i < count; i++) if (is_signaled(objs[i], tid)) break;
            if (i < count) { result = (satisfy(objs[i], tid) ? WAIT_ABANDONED_0 : WAIT_OBJECT_0) + i; break; }
        }
    sleep:
        if (timeout == 0) { result = WAIT_TIMEOUT; break; }
        struct timespec rel, *prel = NULL;
        if (timeout != INFINITE) {
            struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
            rel.tv_sec = deadline.tv_sec - now.tv_sec; rel.tv_nsec = deadline.tv_nsec - now.tv_nsec;
            if (rel.tv_nsec < 0) { rel.tv_sec--; rel.tv_nsec += 1000000000L; }
            if (rel.tv_sec < 0) { result = WAIT_TIMEOUT; break; }
            prel = &rel;
        }
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        for (DWORD i = 0; i < count; i++) waiter_add(objs[i], me);
        if (alertable) me->in_alertable = 1;
        pthread_mutex_unlock(&hc_sync_lock);
        hc_futex_wait(&me->wake_seq, seq, prel);
        pthread_mutex_lock(&hc_sync_lock);
        me->in_alertable = 0;
        for (DWORD i = 0; i < count; i++) waiter_remove(objs[i], me);
    }
    pthread_mutex_unlock(&hc_sync_lock);
out:
    for (DWORD i = 0; i < count; i++) hc_object_release(objs[i]);
    return result;
}

DWORD hc_wait(DWORD count, const HANDLE *hs, bool wait_all, DWORD timeout, bool alertable)
{
    return hc_wait_ex(count, hs, wait_all, timeout, alertable, NULL);
}

/* wake a thread blocked in hc_wait_ex / GetMessage (used when posting messages) */
void hc_thread_wake(hc_thread *t)
{
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_RELEASE);
    hc_futex_wake(&t->wake_seq, 1);
}

static WINAPI DWORD hc_WaitForSingleObject(HANDLE h, DWORD ms) { return hc_wait(1, &h, false, ms, false); }
static WINAPI DWORD hc_WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable) { return hc_wait(1, &h, false, ms, alertable); }
static WINAPI DWORD hc_WaitForMultipleObjects(DWORD n, const HANDLE *h, BOOL all, DWORD ms) { return hc_wait(n, h, all, ms, false); }
static WINAPI DWORD hc_WaitForMultipleObjectsEx(DWORD n, const HANDLE *h, BOOL all, DWORD ms, BOOL alertable) { return hc_wait(n, h, all, ms, alertable); }
static WINAPI DWORD hc_SignalObjectAndWait(HANDLE sig, HANDLE w, DWORD ms, BOOL alertable)
{
    hc_object *o = hc_handle_get(sig, 0);
    if (o) {
        pthread_mutex_lock(&hc_sync_lock);
        if (o->type == HC_OBJ_EVENT) o->u.event.signaled = true;
        else if (o->type == HC_OBJ_SEMAPHORE) o->u.sem.count++;
        else if (o->type == HC_OBJ_MUTEX && o->u.mutex.owner == hc_current()->tid && !--o->u.mutex.recursion) o->u.mutex.owner = 0;
        hc_signal_object_locked(o);
        pthread_mutex_unlock(&hc_sync_lock);
        hc_object_release(o);
    }
    return hc_wait(1, &w, false, ms, alertable);
}

/* ------------------------------------------------------------------ APCs */

struct hc_apc { void (WINAPI *fn)(ULONG_PTR); ULONG_PTR arg; struct hc_apc *next; };

static void run_apcs(hc_thread *t)
{
    for (;;) {
        pthread_mutex_lock(&hc_sync_lock);
        struct hc_apc *a = t->apcs;
        if (a) t->apcs = a->next;
        pthread_mutex_unlock(&hc_sync_lock);
        if (!a) return;
        a->fn(a->arg);
        free(a);
    }
}

static WINAPI DWORD hc_QueueUserAPC(void (WINAPI *fn)(ULONG_PTR), HANDLE th, ULONG_PTR arg)
{
    hc_object *o = hc_handle_get(th, HC_OBJ_THREAD);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    hc_thread *t = o->u.thread.t;
    struct hc_apc *a = calloc(1, sizeof *a); a->fn = fn; a->arg = arg;
    pthread_mutex_lock(&hc_sync_lock);
    struct hc_apc **pp = &t->apcs; while (*pp) pp = &(*pp)->next; *pp = a;
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_RELEASE);
    hc_futex_wake(&t->wake_seq, 1);
    pthread_mutex_unlock(&hc_sync_lock);
    hc_object_release(o);
    return 1;
}

/* ------------------------------------------------------------------ sleep */

static WINAPI DWORD hc_SleepEx(DWORD ms, BOOL alertable)
{
    hc_thread *me = hc_current();
    if (alertable && me->apcs) { run_apcs(me); return WAIT_IO_COMPLETION; }
    if (ms == 0) { sched_yield(); return 0; }
    if (alertable) {
        /* wait on our wake word so a queued APC interrupts the sleep */
        struct timespec rel = { ms / 1000, (ms % 1000) * 1000000L };
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (!me->apcs) hc_futex_wait(&me->wake_seq, seq, ms == INFINITE ? NULL : &rel);
        if (me->apcs) { run_apcs(me); return WAIT_IO_COMPLETION; }
        return 0;
    }
    if (ms == INFINITE) for (;;) pause();
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) && errno == EINTR) {}
    return 0;
}
static WINAPI void hc_Sleep(DWORD ms) { hc_SleepEx(ms, FALSE); }

/* NtDelayExecution: interval in 100ns, negative = relative. Used by games for precise sleeps. */
static WINAPI NTSTATUS hc_NtDelayExecution(BOOLEAN alertable, const LONGLONG *interval)
{
    (void)alertable;
    if (!interval) { for (;;) pause(); }
    LONGLONG v = *interval;
    if (v == 0) { sched_yield(); return 0; }
    struct timespec ts;
    if (v < 0) { v = -v; ts.tv_sec = v / 10000000; ts.tv_nsec = (v % 10000000) * 100; while (clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, &ts) == EINTR) {} }
    else {
        LONGLONG unix100 = v - 116444736000000000LL;
        ts.tv_sec = unix100 / 10000000; ts.tv_nsec = (unix100 % 10000000) * 100;
        while (clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &ts, NULL) == EINTR) {}
    }
    return 0;
}

/* ------------------------------------------------------------------ thread objects */

hc_object *hc_thread_object_new(hc_thread *t)
{
    hc_object *o = hc_object_new(HC_OBJ_THREAD);
    o->u.thread.t = t;
    o->refs++;   /* the running thread keeps one reference */
    return o;
}

void hc_thread_finished(hc_thread *t)
{
    pthread_mutex_lock(&hc_sync_lock);
    t->finished = 1;
    /* release abandoned mutexes is handled lazily: owner tid no longer exists */
    if (t->handle_obj) hc_signal_object_locked(t->handle_obj);
    pthread_mutex_unlock(&hc_sync_lock);
    if (t->handle_obj) hc_object_release(t->handle_obj);
}

/* ------------------------------------------------------------------ events / mutexes / semaphores */

static HANDLE create_named(hc_object *o, const char *name, int type)
{
    if (name) {
        hc_object *ex = named_find(name, type);
        if (ex) { hc_object_release(o); HANDLE h = hc_handle_alloc(ex); hc_set_last_error(ERROR_ALREADY_EXISTS); return h; }
        o->name = strdup(name);
    }
    hc_set_last_error(0);
    return hc_handle_alloc(o);
}

static WINAPI HANDLE hc_CreateEventA(void *sa, BOOL manual, BOOL initial, LPCSTR name)
{
    (void)sa;
    hc_object *o = hc_object_new(HC_OBJ_EVENT);
    o->u.event.manual = manual; o->u.event.signaled = initial;
    return create_named(o, name, HC_OBJ_EVENT);
}
static WINAPI HANDLE hc_CreateEventW(void *sa, BOOL manual, BOOL initial, LPCWSTR name)
{ char *n = hc_w2u(name, -1); HANDLE h = hc_CreateEventA(sa, manual, initial, n); free(n); return h; }
static WINAPI HANDLE hc_CreateEventExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{ (void)access; return hc_CreateEventW(sa, (flags & 1) != 0, (flags & 2) != 0, name); }
static WINAPI HANDLE hc_CreateEventExA(void *sa, LPCSTR name, DWORD flags, DWORD access)
{ (void)access; return hc_CreateEventA(sa, (flags & 1) != 0, (flags & 2) != 0, name); }
static WINAPI HANDLE hc_OpenEventA(DWORD access, BOOL inherit, LPCSTR name)
{ (void)access; (void)inherit; hc_object *o = named_find(name, HC_OBJ_EVENT); if (!o) { hc_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; } return hc_handle_alloc(o); }
static WINAPI HANDLE hc_OpenEventW(DWORD access, BOOL inherit, LPCWSTR name)
{ char *n = hc_w2u(name, -1); HANDLE h = hc_OpenEventA(access, inherit, n); free(n); return h; }

static BOOL event_op(HANDLE h, int op)
{
    hc_object *o = hc_handle_get(h, HC_OBJ_EVENT);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&hc_sync_lock);
    if (op == 0) { o->u.event.signaled = true; hc_signal_object_locked(o); }
    else if (op == 1) o->u.event.signaled = false;
    else {   /* PulseEvent: wake current waiters, then reset */
        o->u.event.signaled = true; hc_signal_object_locked(o);
        pthread_mutex_unlock(&hc_sync_lock);
        sched_yield();
        pthread_mutex_lock(&hc_sync_lock);
        o->u.event.signaled = false;
    }
    pthread_mutex_unlock(&hc_sync_lock);
    hc_object_release(o);
    return TRUE;
}
static WINAPI BOOL hc_SetEvent(HANDLE h) { return event_op(h, 0); }
static WINAPI BOOL hc_ResetEvent(HANDLE h) { return event_op(h, 1); }
static WINAPI BOOL hc_PulseEvent(HANDLE h) { return event_op(h, 2); }

static WINAPI HANDLE hc_CreateMutexA(void *sa, BOOL owned, LPCSTR name)
{
    (void)sa;
    hc_object *o = hc_object_new(HC_OBJ_MUTEX);
    if (owned) { o->u.mutex.owner = hc_current()->tid; o->u.mutex.recursion = 1; }
    return create_named(o, name, HC_OBJ_MUTEX);
}
static WINAPI HANDLE hc_CreateMutexW(void *sa, BOOL owned, LPCWSTR name) { char *n = hc_w2u(name, -1); HANDLE h = hc_CreateMutexA(sa, owned, n); free(n); return h; }
static WINAPI HANDLE hc_CreateMutexExW(void *sa, LPCWSTR name, DWORD flags, DWORD access) { (void)access; return hc_CreateMutexW(sa, flags & 1, name); }
static WINAPI HANDLE hc_OpenMutexW(DWORD a, BOOL i, LPCWSTR name)
{ (void)a; (void)i; char *n = hc_w2u(name, -1); hc_object *o = named_find(n, HC_OBJ_MUTEX); free(n); if (!o) { hc_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; } return hc_handle_alloc(o); }
static WINAPI BOOL hc_ReleaseMutex(HANDLE h)
{
    hc_object *o = hc_handle_get(h, HC_OBJ_MUTEX);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BOOL ok = TRUE;
    pthread_mutex_lock(&hc_sync_lock);
    if (o->u.mutex.owner != hc_current()->tid) { ok = FALSE; hc_set_last_error(ERROR_NOT_OWNER); }
    else if (--o->u.mutex.recursion == 0) { o->u.mutex.owner = 0; hc_signal_object_locked(o); }
    pthread_mutex_unlock(&hc_sync_lock);
    hc_object_release(o);
    return ok;
}

static WINAPI HANDLE hc_CreateSemaphoreA(void *sa, LONG init, LONG max, LPCSTR name)
{
    (void)sa;
    if (max <= 0 || init < 0 || init > max) { hc_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    hc_object *o = hc_object_new(HC_OBJ_SEMAPHORE);
    o->u.sem.count = init; o->u.sem.max = max;
    return create_named(o, name, HC_OBJ_SEMAPHORE);
}
static WINAPI HANDLE hc_CreateSemaphoreW(void *sa, LONG init, LONG max, LPCWSTR name) { char *n = hc_w2u(name, -1); HANDLE h = hc_CreateSemaphoreA(sa, init, max, n); free(n); return h; }
static WINAPI HANDLE hc_CreateSemaphoreExW(void *sa, LONG init, LONG max, LPCWSTR name, DWORD f, DWORD a) { (void)f; (void)a; return hc_CreateSemaphoreW(sa, init, max, name); }
static WINAPI BOOL hc_ReleaseSemaphore(HANDLE h, LONG n, LONG *prev)
{
    hc_object *o = hc_handle_get(h, HC_OBJ_SEMAPHORE);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BOOL ok = TRUE;
    pthread_mutex_lock(&hc_sync_lock);
    if (prev) *prev = o->u.sem.count;
    if (n <= 0 || o->u.sem.count + n > o->u.sem.max) { ok = FALSE; hc_set_last_error(ERROR_TOO_MANY_POSTS); }
    else { o->u.sem.count += n; hc_signal_object_locked(o); }
    pthread_mutex_unlock(&hc_sync_lock);
    hc_object_release(o);
    return ok;
}

/* Waitable timers (simple: a helper thread per armed timer would be overkill; we implement
 * them as manual-reset events armed by a POSIX timer thread). */
typedef struct { hc_object *o; LONGLONG due; LONG period; bool manual; } timer_arm;
static void *timer_thread(void *p)
{
    timer_arm *ta = p;
    LONGLONG v = ta->due;
    struct timespec ts;
    if (v < 0) { v = -v; ts.tv_sec = v / 10000000; ts.tv_nsec = (v % 10000000) * 100; clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, NULL); }
    else { LONGLONG u = v - 116444736000000000LL; ts.tv_sec = u / 10000000; ts.tv_nsec = (u % 10000000) * 100; clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &ts, NULL); }
    for (;;) {
        pthread_mutex_lock(&hc_sync_lock);
        ta->o->u.event.signaled = true; hc_signal_object_locked(ta->o);
        pthread_mutex_unlock(&hc_sync_lock);
        if (ta->period <= 0) break;
        ts.tv_sec = ta->period / 1000; ts.tv_nsec = (ta->period % 1000) * 1000000L;
        nanosleep(&ts, NULL);
    }
    hc_object_release(ta->o); free(ta);
    return NULL;
}
static WINAPI HANDLE hc_CreateWaitableTimerW(void *sa, BOOL manual, LPCWSTR name)
{ (void)sa; (void)name; hc_object *o = hc_object_new(HC_OBJ_EVENT); o->u.event.manual = manual; return hc_handle_alloc(o); }
static WINAPI HANDLE hc_CreateWaitableTimerExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{ (void)access; return hc_CreateWaitableTimerW(sa, flags & 1, name); }
static WINAPI BOOL hc_SetWaitableTimer(HANDLE h, const LONGLONG *due, LONG period, void *cb, void *arg, BOOL resume)
{
    (void)cb; (void)arg; (void)resume;
    hc_object *o = hc_handle_get(h, HC_OBJ_EVENT);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&hc_sync_lock); o->u.event.signaled = false; pthread_mutex_unlock(&hc_sync_lock);
    timer_arm *ta = calloc(1, sizeof *ta); ta->o = o; ta->due = *due; ta->period = period;
    pthread_t th; pthread_create(&th, NULL, timer_thread, ta); pthread_detach(th);
    return TRUE;
}
static WINAPI BOOL hc_SetWaitableTimerEx(HANDLE h, const LONGLONG *due, LONG period, void *cb, void *arg, void *wc, ULONG delay)
{ (void)wc; (void)delay; return hc_SetWaitableTimer(h, due, period, cb, arg, FALSE); }
static WINAPI BOOL hc_CancelWaitableTimer(HANDLE h) { (void)h; return TRUE; }


/* Hot paths below are ms_abi functions. Calling a SysV function from them forces GCC to save
 * xmm6-15 (callee-saved on Windows) in every prologue, even on the uncontended path. Routing
 * the rare futex calls through ms_abi trampolines keeps the fast paths free of those spills. */
static WINAPI __attribute__((noinline, cold)) int ms_futex_wait(uint32_t *a, uint32_t v, const struct timespec *t) { return hc_futex_wait(a, v, t); }
static WINAPI __attribute__((noinline, cold)) int ms_futex_wake(uint32_t *a, int n) { return hc_futex_wake(a, n); }
static WINAPI __attribute__((noinline, cold)) int ms_errno(void) { return errno; }

/* ------------------------------------------------------------------ CRITICAL_SECTION */

typedef struct {
    void *DebugInfo; LONG LockCount; LONG RecursionCount; HANDLE OwningThread; HANDLE LockSemaphore; ULONG_PTR SpinCount;
} CRITICAL_SECTION;
#define CS_FUTEX(cs) ((uint32_t *)&(cs)->LockSemaphore)

static inline DWORD cur_tid(void) { return (DWORD)*(ULONG_PTR *)(hc_teb() + TEB_ClientId + 8); }

static WINAPI void hc_InitializeCriticalSection(CRITICAL_SECTION *cs)
{
    memset(cs, 0, sizeof *cs); cs->LockCount = -1; cs->DebugInfo = (void *)(LONG_PTR)-1; cs->SpinCount = 4000;
}
static WINAPI BOOL hc_InitializeCriticalSectionAndSpinCount(CRITICAL_SECTION *cs, DWORD spin) { hc_InitializeCriticalSection(cs); cs->SpinCount = spin; return TRUE; }
static WINAPI BOOL hc_InitializeCriticalSectionEx(CRITICAL_SECTION *cs, DWORD spin, DWORD flags) { (void)flags; return hc_InitializeCriticalSectionAndSpinCount(cs, spin ? spin : 4000); }
static WINAPI void hc_DeleteCriticalSection(CRITICAL_SECTION *cs) { (void)cs; }
static WINAPI DWORD hc_SetCriticalSectionSpinCount(CRITICAL_SECTION *cs, DWORD s) { DWORD o = (DWORD)cs->SpinCount; cs->SpinCount = s; return o; }

static WINAPI BOOL hc_TryEnterCriticalSection(CRITICAL_SECTION *cs)
{
    DWORD tid = cur_tid();
    if ((DWORD)(uintptr_t)cs->OwningThread == tid) { cs->RecursionCount++; return TRUE; }
    uint32_t z = 0;
    if (!__atomic_compare_exchange_n(CS_FUTEX(cs), &z, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return FALSE;
    cs->OwningThread = (HANDLE)(uintptr_t)tid; cs->RecursionCount = 1; cs->LockCount = 0;
    return TRUE;
}

static WINAPI void hc_EnterCriticalSection(CRITICAL_SECTION *cs)
{
    DWORD tid = cur_tid();
    if ((DWORD)(uintptr_t)cs->OwningThread == tid) { cs->RecursionCount++; return; }
    uint32_t *f = CS_FUTEX(cs), c = 0;
    if (!__atomic_compare_exchange_n(f, &c, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        /* bounded spin before sleeping (cheap on hybrid CPUs: pause, not yield) */
        ULONG_PTR spin = cs->SpinCount & 0xFFFFFF;
        if (spin > 4000) spin = 4000;
        for (ULONG_PTR i = 0; i < spin; i++) {
            c = 0;
            if (__atomic_load_n(f, __ATOMIC_RELAXED) == 0 &&
                __atomic_compare_exchange_n(f, &c, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) goto got;
            __builtin_ia32_pause();
        }
        /* Drepper mutex: 2 = locked with waiters */
        if (c != 2) c = __atomic_exchange_n(f, 2, __ATOMIC_ACQUIRE);
        while (c != 0) { ms_futex_wait(f, 2, NULL); c = __atomic_exchange_n(f, 2, __ATOMIC_ACQUIRE); }
    }
got:
    cs->OwningThread = (HANDLE)(uintptr_t)tid; cs->RecursionCount = 1; cs->LockCount = 0;
}

static WINAPI void hc_LeaveCriticalSection(CRITICAL_SECTION *cs)
{
    if (--cs->RecursionCount > 0) return;
    cs->OwningThread = 0; cs->LockCount = -1;
    if (__atomic_exchange_n(CS_FUTEX(cs), 0, __ATOMIC_RELEASE) == 2) ms_futex_wake(CS_FUTEX(cs), 1);
}

/* ------------------------------------------------------------------ SRWLOCK */
/* 32-bit state in the first half of the pointer-sized lock:
 *  bit0 = exclusive owner, bit1 = waiters present, bits 2.. = shared count */
#define SRW_EXCL 1u
#define SRW_WAIT 2u
#define SRW_SHARED 4u
typedef struct { void *Ptr; } SRWLOCK;

static WINAPI void hc_InitializeSRWLock(SRWLOCK *l) { l->Ptr = NULL; }

static WINAPI void hc_AcquireSRWLockExclusive(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    for (int spin = 0;; spin++) {
        uint32_t v = __atomic_load_n(s, __ATOMIC_RELAXED);
        if ((v & ~SRW_WAIT) == 0) {
            if (__atomic_compare_exchange_n(s, &v, v | SRW_EXCL, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
            continue;
        }
        if (spin < 100) { __builtin_ia32_pause(); continue; }
        if (!(v & SRW_WAIT) && !__atomic_compare_exchange_n(s, &v, v | SRW_WAIT, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
        ms_futex_wait(s, v | SRW_WAIT, NULL);
    }
}
static WINAPI void hc_AcquireSRWLockShared(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    for (int spin = 0;; spin++) {
        uint32_t v = __atomic_load_n(s, __ATOMIC_RELAXED);
        if (!(v & SRW_EXCL)) {
            if (__atomic_compare_exchange_n(s, &v, v + SRW_SHARED, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
            continue;
        }
        if (spin < 100) { __builtin_ia32_pause(); continue; }
        if (!(v & SRW_WAIT) && !__atomic_compare_exchange_n(s, &v, v | SRW_WAIT, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
        ms_futex_wait(s, v | SRW_WAIT, NULL);
    }
}
static WINAPI void hc_ReleaseSRWLockExclusive(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    uint32_t old = __atomic_fetch_and(s, ~(SRW_EXCL | SRW_WAIT), __ATOMIC_RELEASE);
    if (old & SRW_WAIT) ms_futex_wake(s, INT32_MAX);
}
static WINAPI void hc_ReleaseSRWLockShared(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    uint32_t v = __atomic_sub_fetch(s, SRW_SHARED, __ATOMIC_RELEASE);
    if (v == SRW_WAIT && __atomic_compare_exchange_n(s, &v, 0, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        ms_futex_wake(s, INT32_MAX);
}
static WINAPI BOOLEAN hc_TryAcquireSRWLockExclusive(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l, v = __atomic_load_n(s, __ATOMIC_RELAXED);
    return (v & ~SRW_WAIT) == 0 && __atomic_compare_exchange_n(s, &v, v | SRW_EXCL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static WINAPI BOOLEAN hc_TryAcquireSRWLockShared(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l, v = __atomic_load_n(s, __ATOMIC_RELAXED);
    return !(v & SRW_EXCL) && __atomic_compare_exchange_n(s, &v, v + SRW_SHARED, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

/* ------------------------------------------------------------------ CONDITION_VARIABLE */

typedef struct { void *Ptr; } CONDITION_VARIABLE;

static bool cv_sleep(CONDITION_VARIABLE *cv, DWORD ms, void (*unlock)(void *), void (*lock)(void *), void *arg)
{
    uint32_t *seq = (uint32_t *)cv;
    uint32_t v = __atomic_load_n(seq, __ATOMIC_ACQUIRE);
    unlock(arg);
    int r;
    if (ms == INFINITE) r = ms_futex_wait(seq, v, NULL);
    else { struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L }; r = ms_futex_wait(seq, v, &ts); }
    bool timed_out = r != 0 && ms_errno() == ETIMEDOUT;
    lock(arg);
    return !timed_out;
}
static void srw_unlock_x(void *l) { hc_ReleaseSRWLockExclusive(l); }
static void srw_lock_x(void *l) { hc_AcquireSRWLockExclusive(l); }
static void srw_unlock_s(void *l) { hc_ReleaseSRWLockShared(l); }
static void srw_lock_s(void *l) { hc_AcquireSRWLockShared(l); }
static void cs_unlock(void *c) { hc_LeaveCriticalSection(c); }
static void cs_lock(void *c) { hc_EnterCriticalSection(c); }

static WINAPI void hc_InitializeConditionVariable(CONDITION_VARIABLE *cv) { cv->Ptr = NULL; }
static WINAPI BOOL hc_SleepConditionVariableSRW(CONDITION_VARIABLE *cv, SRWLOCK *l, DWORD ms, ULONG flags)
{
    bool ok = (flags & 1 /* SHARED */) ? cv_sleep(cv, ms, srw_unlock_s, srw_lock_s, l) : cv_sleep(cv, ms, srw_unlock_x, srw_lock_x, l);
    if (!ok) hc_set_last_error(ERROR_TIMEOUT);
    return ok;
}
static WINAPI BOOL hc_SleepConditionVariableCS(CONDITION_VARIABLE *cv, CRITICAL_SECTION *cs, DWORD ms)
{
    /* preserve recursion count across the wait */
    LONG rec = cs->RecursionCount; cs->RecursionCount = 1;
    bool ok = cv_sleep(cv, ms, cs_unlock, cs_lock, cs);
    cs->RecursionCount = rec;
    if (!ok) hc_set_last_error(ERROR_TIMEOUT);
    return ok;
}
static WINAPI void hc_WakeConditionVariable(CONDITION_VARIABLE *cv) { __atomic_add_fetch((uint32_t *)cv, 1, __ATOMIC_RELEASE); ms_futex_wake((uint32_t *)cv, 1); }
static WINAPI void hc_WakeAllConditionVariable(CONDITION_VARIABLE *cv) { __atomic_add_fetch((uint32_t *)cv, 1, __ATOMIC_RELEASE); ms_futex_wake((uint32_t *)cv, INT32_MAX); }

/* ------------------------------------------------------------------ WaitOnAddress */

static uint32_t addr_buckets[256];
static inline uint32_t *bucket(const volatile void *a) { uintptr_t x = (uintptr_t)a; x ^= x >> 17; x *= 0x9E3779B97F4A7C15ull; return &addr_buckets[x >> 56]; }

static WINAPI BOOL hc_WaitOnAddress(volatile void *addr, void *cmp, SIZE_T size, DWORD ms)
{
    uint32_t *b = bucket(addr);
    uint32_t seq = __atomic_load_n(b, __ATOMIC_ACQUIRE);
    if (memcmp((const void *)addr, cmp, size)) return TRUE;
    int r;
    if (ms == INFINITE) r = ms_futex_wait(b, seq, NULL);
    else { struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L }; r = ms_futex_wait(b, seq, &ts); }
    if (r != 0 && ms_errno() == ETIMEDOUT) { hc_set_last_error(ERROR_TIMEOUT); return FALSE; }
    return TRUE;
}
static WINAPI void hc_WakeByAddressAll(void *addr) { uint32_t *b = bucket(addr); __atomic_add_fetch(b, 1, __ATOMIC_RELEASE); ms_futex_wake(b, INT32_MAX); }
static WINAPI void hc_WakeByAddressSingle(void *addr) { hc_WakeByAddressAll(addr); /* same bucket may hold other addresses */ }

/* ------------------------------------------------------------------ InitOnce */
/* state: 0 = uninit, 1 = in progress, 2 = done (context in upper bits) */
typedef union { void *Ptr; } INIT_ONCE;

static WINAPI BOOL hc_InitOnceBeginInitialize(INIT_ONCE *once, DWORD flags, BOOL *pending, void **ctx)
{
    uintptr_t *p = (uintptr_t *)&once->Ptr;
    for (;;) {
        uintptr_t v = __atomic_load_n(p, __ATOMIC_ACQUIRE);
        if ((v & 3) == 2) { *pending = FALSE; if (ctx) *ctx = (void *)(v & ~3ul); return TRUE; }
        if (flags & 2 /* CHECK_ONLY */) { *pending = TRUE; return TRUE; }
        if ((v & 3) == 0) { if (__atomic_compare_exchange_n(p, &v, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) { *pending = TRUE; return TRUE; } continue; }
        hc_WaitOnAddress(p, &v, sizeof v, INFINITE);
    }
}
static WINAPI BOOL hc_InitOnceComplete(INIT_ONCE *once, DWORD flags, void *ctx)
{
    uintptr_t *p = (uintptr_t *)&once->Ptr;
    __atomic_store_n(p, (flags & 4 /* INIT_FAILED */) ? 0 : (((uintptr_t)ctx & ~3ul) | 2), __ATOMIC_RELEASE);
    hc_WakeByAddressAll(p);
    return TRUE;
}
typedef BOOL (WINAPI *init_once_fn)(INIT_ONCE *, void *, void **);
static WINAPI BOOL hc_InitOnceExecuteOnce(INIT_ONCE *once, init_once_fn fn, void *param, void **ctx)
{
    BOOL pending;
    hc_InitOnceBeginInitialize(once, 0, &pending, ctx);
    if (!pending) return TRUE;
    void *c = NULL;
    BOOL ok = fn(once, param, &c);
    hc_InitOnceComplete(once, ok ? 0 : 4, c);
    if (ctx) *ctx = c;
    return ok;
}
static WINAPI void hc_InitOnceInitialize(INIT_ONCE *once) { once->Ptr = NULL; }

/* ------------------------------------------------------------------ TLS / FLS */

static uint8_t tls_used[TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS];
static pthread_mutex_t tls_lock = PTHREAD_MUTEX_INITIALIZER;

static WINAPI DWORD hc_TlsAlloc(void)
{
    pthread_mutex_lock(&tls_lock);
    for (DWORD i = 0; i < sizeof tls_used; i++)
        if (!tls_used[i]) {
            tls_used[i] = 1;
            pthread_mutex_unlock(&tls_lock);
            /* new slots start out zero in every thread */
            pthread_mutex_lock(&hc_threads_lock);
            for (hc_thread *t = hc_threads; t; t = t->next) {
                if (i < TLS_MINIMUM_AVAILABLE) ((void **)(t->teb + TEB_TlsSlots))[i] = NULL;
                else (*(void ***)(t->teb + TEB_TlsExpansionSlots))[i - TLS_MINIMUM_AVAILABLE] = NULL;
            }
            pthread_mutex_unlock(&hc_threads_lock);
            return i;
        }
    pthread_mutex_unlock(&tls_lock);
    return 0xFFFFFFFF;
}
static WINAPI BOOL hc_TlsFree(DWORD i) { if (i >= sizeof tls_used) return FALSE; tls_used[i] = 0; return TRUE; }
static WINAPI void *hc_TlsGetValue(DWORD i)
{
    hc_set_last_error(0);
    if (i < TLS_MINIMUM_AVAILABLE) return ((void **)(hc_teb() + TEB_TlsSlots))[i];
    if (i < sizeof tls_used) return (*(void ***)(hc_teb() + TEB_TlsExpansionSlots))[i - TLS_MINIMUM_AVAILABLE];
    hc_set_last_error(ERROR_INVALID_PARAMETER);
    return NULL;
}
static WINAPI BOOL hc_TlsSetValue(DWORD i, void *v)
{
    if (i < TLS_MINIMUM_AVAILABLE) { ((void **)(hc_teb() + TEB_TlsSlots))[i] = v; return TRUE; }
    if (i < sizeof tls_used) { (*(void ***)(hc_teb() + TEB_TlsExpansionSlots))[i - TLS_MINIMUM_AVAILABLE] = v; return TRUE; }
    hc_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* FLS: like TLS plus destructor callbacks at thread exit (MSVC CRT depends on these). */
#define FLS_MAX 4096
typedef void (WINAPI *fls_cb_t)(void *);
static fls_cb_t fls_cbs[FLS_MAX];
static uint8_t fls_used[FLS_MAX];
static __thread void **fls_values;

static WINAPI DWORD hc_FlsAlloc(fls_cb_t cb)
{
    pthread_mutex_lock(&tls_lock);
    for (DWORD i = 1; i < FLS_MAX; i++) if (!fls_used[i]) { fls_used[i] = 1; fls_cbs[i] = cb; pthread_mutex_unlock(&tls_lock); return i; }
    pthread_mutex_unlock(&tls_lock);
    return 0xFFFFFFFF;
}
static WINAPI BOOL hc_FlsFree(DWORD i) { if (i >= FLS_MAX) return FALSE; fls_used[i] = 0; fls_cbs[i] = NULL; return TRUE; }
static WINAPI void *hc_FlsGetValue(DWORD i) { return (fls_values && i < FLS_MAX) ? fls_values[i] : NULL; }
static WINAPI BOOL hc_FlsSetValue(DWORD i, void *v)
{
    if (i >= FLS_MAX) { hc_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!fls_values) fls_values = calloc(FLS_MAX, sizeof(void *));
    fls_values[i] = v;
    return TRUE;
}
void hc_fls_thread_exit(hc_thread *t)
{
    (void)t;
    if (!fls_values) return;
    for (int i = 1; i < FLS_MAX; i++) if (fls_values[i] && fls_cbs[i]) { void *v = fls_values[i]; fls_values[i] = NULL; fls_cbs[i](v); }
    free(fls_values); fls_values = NULL;
}

/* ------------------------------------------------------------------ interlocked SLIST */

typedef struct SLIST_ENTRY { struct SLIST_ENTRY *Next; } SLIST_ENTRY;
typedef union { struct { ULONGLONG Alignment, Region; } s; unsigned __int128 v; } __attribute__((aligned(16))) SLIST_HEADER;
/* layout (x64): low 16 bits depth, next 48 sequence ... we use: Alignment = depth(16) | seq(48)<<16? Keep it simple:
 * Alignment low 16 = depth, high 48 = sequence; Region = pointer to first entry. */
static WINAPI void hc_InitializeSListHead(SLIST_HEADER *h) { h->v = 0; }
/* 16-byte CAS inlined as cmpxchg16b (-mcx16); a torn initial read is caught by the CAS */
static inline bool cas128(SLIST_HEADER *h, SLIST_HEADER *expected, SLIST_HEADER desired)
{
    unsigned __int128 old = __sync_val_compare_and_swap(&h->v, expected->v, desired.v);
    if (old == expected->v) return true;
    expected->v = old;
    return false;
}
static inline unsigned __int128 load128(SLIST_HEADER *h) { SLIST_HEADER r; r.s.Alignment = ((volatile SLIST_HEADER *)h)->s.Alignment; r.s.Region = ((volatile SLIST_HEADER *)h)->s.Region; return r.v; }
static WINAPI SLIST_ENTRY *hc_InterlockedPushEntrySList(SLIST_HEADER *h, SLIST_ENTRY *e)
{
    SLIST_HEADER o, n;
    o.v = load128(h);
    do {
        e->Next = (SLIST_ENTRY *)(uintptr_t)o.s.Region;
        n.s.Region = (ULONGLONG)(uintptr_t)e;
        n.s.Alignment = ((o.s.Alignment & 0xFFFF) + 1) | ((o.s.Alignment >> 16) + 1) << 16;
    } while (!cas128(h, &o, n));
    return (SLIST_ENTRY *)(uintptr_t)o.s.Region;
}
static WINAPI SLIST_ENTRY *hc_InterlockedPopEntrySList(SLIST_HEADER *h)
{
    SLIST_HEADER o, n;
    o.v = load128(h);
    do {
        SLIST_ENTRY *first = (SLIST_ENTRY *)(uintptr_t)o.s.Region;
        if (!first) return NULL;
        n.s.Region = (ULONGLONG)(uintptr_t)first->Next;
        n.s.Alignment = ((o.s.Alignment & 0xFFFF) - 1) | ((o.s.Alignment >> 16) + 1) << 16;
    } while (!cas128(h, &o, n));
    return (SLIST_ENTRY *)(uintptr_t)o.s.Region;
}
static WINAPI SLIST_ENTRY *hc_InterlockedFlushSList(SLIST_HEADER *h)
{
    SLIST_HEADER o, n;
    o.v = load128(h);
    do { n.s.Region = 0; n.s.Alignment = ((o.s.Alignment >> 16) + 1) << 16; }
    while (!cas128(h, &o, n));
    return (SLIST_ENTRY *)(uintptr_t)o.s.Region;
}
static WINAPI USHORT hc_QueryDepthSList(SLIST_HEADER *h) { return (USHORT)(h->s.Alignment & 0xFFFF); }

HC_EXPORTS("kernel32", sync,
    HC_X(CloseHandle), HC_X(DuplicateHandle), HC_X(GetHandleInformation), HC_X(SetHandleInformation),
    HC_X(WaitForSingleObject), HC_X(WaitForSingleObjectEx), HC_X(WaitForMultipleObjects), HC_X(WaitForMultipleObjectsEx),
    HC_X(SignalObjectAndWait), HC_X(QueueUserAPC), HC_X(Sleep), HC_X(SleepEx), HC_X(NtDelayExecution),
    HC_X(CreateEventA), HC_X(CreateEventW), HC_X(CreateEventExA), HC_X(CreateEventExW), HC_X(OpenEventA), HC_X(OpenEventW),
    HC_X(SetEvent), HC_X(ResetEvent), HC_X(PulseEvent),
    HC_X(CreateMutexA), HC_X(CreateMutexW), HC_X(CreateMutexExW), HC_X(OpenMutexW), HC_X(ReleaseMutex),
    HC_X(CreateSemaphoreA), HC_X(CreateSemaphoreW), HC_X(CreateSemaphoreExW), HC_X(ReleaseSemaphore),
    HC_X(CreateWaitableTimerW), HC_X(CreateWaitableTimerExW), HC_X(SetWaitableTimer), HC_X(SetWaitableTimerEx), HC_X(CancelWaitableTimer),
    HC_X(InitializeCriticalSection), HC_X(InitializeCriticalSectionAndSpinCount), HC_X(InitializeCriticalSectionEx),
    HC_X(DeleteCriticalSection), HC_X(EnterCriticalSection), HC_X(LeaveCriticalSection), HC_X(TryEnterCriticalSection),
    HC_X(SetCriticalSectionSpinCount),
    HC_X(InitializeSRWLock), HC_X(AcquireSRWLockExclusive), HC_X(AcquireSRWLockShared), HC_X(ReleaseSRWLockExclusive),
    HC_X(ReleaseSRWLockShared), HC_X(TryAcquireSRWLockExclusive), HC_X(TryAcquireSRWLockShared),
    HC_X(InitializeConditionVariable), HC_X(SleepConditionVariableSRW), HC_X(SleepConditionVariableCS),
    HC_X(WakeConditionVariable), HC_X(WakeAllConditionVariable),
    HC_X(WaitOnAddress), HC_X(WakeByAddressAll), HC_X(WakeByAddressSingle),
    HC_X(InitOnceBeginInitialize), HC_X(InitOnceComplete), HC_X(InitOnceExecuteOnce), HC_X(InitOnceInitialize),
    HC_X(TlsAlloc), HC_X(TlsFree), HC_X(TlsGetValue), HC_X(TlsSetValue),
    HC_X(FlsAlloc), HC_X(FlsFree), HC_X(FlsGetValue), HC_X(FlsSetValue),
    HC_X(InitializeSListHead), HC_X(InterlockedPushEntrySList), HC_X(InterlockedPopEntrySList),
    HC_X(InterlockedFlushSList), HC_X(QueryDepthSList))

/* ntdll names for the same primitives (DXVK & MSVC CRT import some of these directly) */
HC_EXPORTS("ntdll", sync_nt,
    { "RtlInitializeCriticalSection", (void *)hc_InitializeCriticalSection },
    { "RtlEnterCriticalSection", (void *)hc_EnterCriticalSection },
    { "RtlLeaveCriticalSection", (void *)hc_LeaveCriticalSection },
    { "RtlDeleteCriticalSection", (void *)hc_DeleteCriticalSection },
    { "RtlTryEnterCriticalSection", (void *)hc_TryEnterCriticalSection },
    { "RtlAcquireSRWLockExclusive", (void *)hc_AcquireSRWLockExclusive },
    { "RtlAcquireSRWLockShared", (void *)hc_AcquireSRWLockShared },
    { "RtlReleaseSRWLockExclusive", (void *)hc_ReleaseSRWLockExclusive },
    { "RtlReleaseSRWLockShared", (void *)hc_ReleaseSRWLockShared },
    { "RtlInitializeSRWLock", (void *)hc_InitializeSRWLock },
    { "RtlWakeAllConditionVariable", (void *)hc_WakeAllConditionVariable },
    { "RtlWakeConditionVariable", (void *)hc_WakeConditionVariable },
    { "RtlWaitOnAddress", (void *)hc_WaitOnAddress },
    { "RtlWakeAddressAll", (void *)hc_WakeByAddressAll },
    { "RtlWakeAddressSingle", (void *)hc_WakeByAddressSingle },
    { "RtlInitializeSListHead", (void *)hc_InitializeSListHead },
    { "RtlInterlockedPushEntrySList", (void *)hc_InterlockedPushEntrySList },
    { "RtlInterlockedPopEntrySList", (void *)hc_InterlockedPopEntrySList },
    { "RtlInterlockedFlushSList", (void *)hc_InterlockedFlushSList })
