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
#include "titania.h"
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sched.h>
#include <setjmp.h>

pthread_mutex_t tt_sync_lock = PTHREAD_MUTEX_INITIALIZER;

/* ------------------------------------------------------------------ handle table */

#define MAX_HANDLES 65536
static tt_object *handles[MAX_HANDLES];
static int handle_hint = 1;
static pthread_mutex_t handle_lock = PTHREAD_MUTEX_INITIALIZER;

tt_object *tt_object_new(int type)
{
    tt_object *o = ((tt_object*)calloc(1, sizeof *o));
    o->type = type; o->refs = 1;
    return o;
}

static void object_destroy(tt_object *o)
{
    extern void tt_file_object_destroy(tt_object *o);
    if (o->type == TT_OBJ_FILE || o->type == TT_OBJ_FIND || o->type == TT_OBJ_MAPPING) tt_file_object_destroy(o);
    if (o->type == TT_OBJ_CUSTOM && o->u.custom.destroy) o->u.custom.destroy(o->u.custom.data);
    if (o->type == TT_OBJ_PROCESS) tt_process_object_destroy(o);
    if (o->type == TT_OBJ_IOCP) tt_iocp_destroy(o);
    if (o->port) tt_object_release(o->port);
    free(o->waiters.v);
    free(o->name);
    free(o);
}

void tt_object_release(tt_object *o)
{
    if (o && __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) object_destroy(o);
}

HANDLE tt_handle_alloc(tt_object *o)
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

tt_object *tt_handle_get(HANDLE h, int type)
{
    uintptr_t v = (uintptr_t)h;
    if (h == (HANDLE)(LONG_PTR)-2) {   /* current thread pseudo handle */
        tt_object *o = tt_current()->handle_obj;
        if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        return (!type || type == TT_OBJ_THREAD) ? o : NULL;
    }
    if (v & 3 || v / 4 >= MAX_HANDLES) return NULL;
    pthread_mutex_lock(&handle_lock);
    tt_object *o = handles[v / 4];
    if (o && type && o->type != type) o = NULL;
    if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&handle_lock);
    return o;
}

bool tt_handle_close(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v & 3 || v / 4 >= MAX_HANDLES || !v) return false;
    pthread_mutex_lock(&handle_lock);
    tt_object *o = handles[v / 4];
    handles[v / 4] = NULL;
    pthread_mutex_unlock(&handle_lock);
    if (!o) return false;
    tt_object_release(o);
    return true;
}

static WINAPI BOOL tt_CloseHandle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2) return TRUE;
    if (!tt_handle_close(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_DuplicateHandle(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts)
{
    (void)sp; (void)tp; (void)access; (void)inherit;
    if (src == (HANDLE)(LONG_PTR)-1) { *dst = src; return TRUE; }
    tt_object *o = tt_handle_get(src, 0);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *dst = tt_handle_alloc(o);
    if (opts & 1 /* DUPLICATE_CLOSE_SOURCE */) tt_handle_close(src);
    return TRUE;
}

static WINAPI BOOL tt_GetHandleInformation(HANDLE h, DWORD *f) { (void)h; *f = 0; return TRUE; }
static WINAPI BOOL tt_SetHandleInformation(HANDLE h, DWORD m, DWORD f) { (void)h; (void)m; (void)f; return TRUE; }

/* named objects: process-local namespace */
static tt_object *named_find(const char *name, int type)
{
    if (!name) return NULL;
    pthread_mutex_lock(&handle_lock);
    for (int i = 1; i < MAX_HANDLES; i++) {
        tt_object *o = handles[i];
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

static void waiter_add(tt_object *o, tt_thread *t)
{
    struct tt_waiter_list *l = &o->waiters;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 4; l->v = ((tt_thread**)realloc(l->v, sizeof(*l->v) * l->cap)); }
    l->v[l->n++] = t;
}
static void waiter_remove(tt_object *o, tt_thread *t)
{
    struct tt_waiter_list *l = &o->waiters;
    for (int i = 0; i < l->n; i++) if (l->v[i] == t) { l->v[i] = l->v[--l->n]; return; }
}

void tt_signal_object_locked(tt_object *o)
{
    for (int i = 0; i < o->waiters.n; i++) {
        tt_thread *t = o->waiters.v[i];
        __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_RELEASE);
        tt_futex_wake(&t->wake_seq, 1);
    }
}

static bool is_signaled(tt_object *o, pid_t tid)
{
    switch (o->type) {
    case TT_OBJ_EVENT: return o->u.event.signaled;
    case TT_OBJ_MUTEX: return o->u.mutex.owner == 0 || o->u.mutex.owner == tid;
    case TT_OBJ_SEMAPHORE: return o->u.sem.count > 0;
    case TT_OBJ_THREAD: return o->u.thread.t->finished;
    case TT_OBJ_PROCESS: return o->u.process.exited;
    case TT_OBJ_FILE: return true;
    default: return true;
    }
}

static bool satisfy(tt_object *o, pid_t tid)   /* returns abandoned */
{
    switch (o->type) {
    case TT_OBJ_EVENT: if (!o->u.event.manual) o->u.event.signaled = false; break;
    case TT_OBJ_MUTEX: {
        bool ab = o->u.mutex.abandoned; o->u.mutex.abandoned = false;
        o->u.mutex.owner = tid; o->u.mutex.recursion++;
        return ab;
    }
    case TT_OBJ_SEMAPHORE: o->u.sem.count--; break;
    default: break;
    }
    return false;
}

static void run_apcs(tt_thread *t);

/* extra(): optional readiness check (e.g. "message queue has input") evaluated under the same
 * wake protocol; when it fires the result is WAIT_OBJECT_0 + count. */
DWORD tt_wait_ex(DWORD count, const HANDLE *hs, bool wait_all, DWORD timeout, bool alertable, bool (*extra)(void))
{
    if ((count == 0 && !extra) || count > 64) { tt_set_last_error(ERROR_INVALID_PARAMETER); return WAIT_FAILED; }
    tt_object *objs[64];
    for (DWORD i = 0; i < count; i++) {
        objs[i] = tt_handle_get(hs[i], 0);
        if (!objs[i]) { for (DWORD k = 0; k < i; k++) tt_object_release(objs[k]); tt_set_last_error(ERROR_INVALID_HANDLE); return WAIT_FAILED; }
    }
    tt_thread *me = tt_current();
    pid_t tid = me->tid;
    struct timespec deadline;
    if (timeout != INFINITE) {
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline.tv_sec += timeout / 1000; deadline.tv_nsec += (timeout % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000L; }
    }
    DWORD result;
    pthread_mutex_lock(&tt_sync_lock);
    for (;;) {
        if (alertable && me->apcs) { pthread_mutex_unlock(&tt_sync_lock); run_apcs(me); result = WAIT_IO_COMPLETION; goto out; }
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
        pthread_mutex_unlock(&tt_sync_lock);
        tt_futex_wait(&me->wake_seq, seq, prel);
        pthread_mutex_lock(&tt_sync_lock);
        me->in_alertable = 0;
        for (DWORD i = 0; i < count; i++) waiter_remove(objs[i], me);
    }
    pthread_mutex_unlock(&tt_sync_lock);
out:
    for (DWORD i = 0; i < count; i++) tt_object_release(objs[i]);
    return result;
}

DWORD tt_wait(DWORD count, const HANDLE *hs, bool wait_all, DWORD timeout, bool alertable)
{
    return tt_wait_ex(count, hs, wait_all, timeout, alertable, NULL);
}

/* wake a thread blocked in tt_wait_ex / GetMessage (used when posting messages) */
void tt_thread_wake(tt_thread *t)
{
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&t->wake_seq, 1);
}

static WINAPI DWORD tt_WaitForSingleObject(HANDLE h, DWORD ms) { return tt_wait(1, &h, false, ms, false); }
static WINAPI DWORD tt_WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable) { return tt_wait(1, &h, false, ms, alertable); }
static WINAPI DWORD tt_WaitForMultipleObjects(DWORD n, const HANDLE *h, BOOL all, DWORD ms) { return tt_wait(n, h, all, ms, false); }
static WINAPI DWORD tt_WaitForMultipleObjectsEx(DWORD n, const HANDLE *h, BOOL all, DWORD ms, BOOL alertable) { return tt_wait(n, h, all, ms, alertable); }
static WINAPI DWORD tt_SignalObjectAndWait(HANDLE sig, HANDLE w, DWORD ms, BOOL alertable)
{
    tt::Ref o = tt::handle(sig, 0);
    if (o) {
        pthread_mutex_lock(&tt_sync_lock);
        if (o->type == TT_OBJ_EVENT) o->u.event.signaled = true;
        else if (o->type == TT_OBJ_SEMAPHORE) o->u.sem.count++;
        else if (o->type == TT_OBJ_MUTEX && o->u.mutex.owner == tt_current()->tid && !--o->u.mutex.recursion) o->u.mutex.owner = 0;
        tt_signal_object_locked(o.get());
        pthread_mutex_unlock(&tt_sync_lock);
    }
    return tt_wait(1, &w, false, ms, alertable);
}

/* ------------------------------------------------------------------ APCs */

struct tt_apc { void (WINAPI *fn)(ULONG_PTR); ULONG_PTR arg; struct tt_apc *next; };

static void run_apcs(tt_thread *t)
{
    for (;;) {
        pthread_mutex_lock(&tt_sync_lock);
        struct tt_apc *a = t->apcs;
        if (a) t->apcs = a->next;
        pthread_mutex_unlock(&tt_sync_lock);
        if (!a) return;
        a->fn(a->arg);
        free(a);
    }
}

static WINAPI DWORD tt_QueueUserAPC(void (WINAPI *fn)(ULONG_PTR), HANDLE th, ULONG_PTR arg)
{
    tt::Ref o = tt::handle(th, TT_OBJ_THREAD);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    tt_thread *t = o->u.thread.t;
    struct tt_apc *a = ((tt_apc*)calloc(1, sizeof *a)); a->fn = fn; a->arg = arg;
    pthread_mutex_lock(&tt_sync_lock);
    struct tt_apc **pp = &t->apcs; while (*pp) pp = &(*pp)->next; *pp = a;
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&t->wake_seq, 1);
    pthread_mutex_unlock(&tt_sync_lock);
    return 1;
}

/* ------------------------------------------------------------------ sleep */

static WINAPI DWORD tt_SleepEx(DWORD ms, BOOL alertable)
{
    tt_thread *me = tt_current();
    if (alertable && me->apcs) { run_apcs(me); return WAIT_IO_COMPLETION; }
    if (ms == 0) { sched_yield(); return 0; }
    if (alertable) {
        /* wait on our wake word so a queued APC interrupts the sleep */
        struct timespec rel = { ms / 1000, (ms % 1000) * 1000000L };
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (!me->apcs) tt_futex_wait(&me->wake_seq, seq, ms == INFINITE ? NULL : &rel);
        if (me->apcs) { run_apcs(me); return WAIT_IO_COMPLETION; }
        return 0;
    }
    if (ms == INFINITE) for (;;) pause();
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) && errno == EINTR) {}
    return 0;
}
static WINAPI void tt_Sleep(DWORD ms) { tt_SleepEx(ms, FALSE); }

/* NtDelayExecution: interval in 100ns, negative = relative. Used by games for precise sleeps. */
static WINAPI NTSTATUS tt_NtDelayExecution(BOOLEAN alertable, const LONGLONG *interval)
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

tt_object *tt_thread_object_new(tt_thread *t)
{
    tt_object *o = tt_object_new(TT_OBJ_THREAD);
    o->u.thread.t = t;
    o->refs++;   /* the running thread keeps one reference */
    return o;
}

void tt_thread_finished(tt_thread *t)
{
    pthread_mutex_lock(&tt_sync_lock);
    t->finished = 1;
    /* release abandoned mutexes is handled lazily: owner tid no longer exists */
    if (t->handle_obj) tt_signal_object_locked(t->handle_obj);
    pthread_mutex_unlock(&tt_sync_lock);
    if (t->handle_obj) tt_object_release(t->handle_obj);
}

/* ------------------------------------------------------------------ events / mutexes / semaphores */

static HANDLE create_named(tt_object *o, const char *name, int type)
{
    if (name) {
        tt_object *ex = named_find(name, type);
        if (ex) { tt_object_release(o); HANDLE h = tt_handle_alloc(ex); tt_set_last_error(ERROR_ALREADY_EXISTS); return h; }
        o->name = strdup(name);
    }
    tt_set_last_error(0);
    return tt_handle_alloc(o);
}

static WINAPI HANDLE tt_CreateEventA(void *sa, BOOL manual, BOOL initial, LPCSTR name)
{
    (void)sa;
    tt_object *o = tt_object_new(TT_OBJ_EVENT);
    o->u.event.manual = manual; o->u.event.signaled = initial;
    return create_named(o, name, TT_OBJ_EVENT);
}
static WINAPI HANDLE tt_CreateEventW(void *sa, BOOL manual, BOOL initial, LPCWSTR name)
{ char *n = tt_w2u(name, -1); HANDLE h = tt_CreateEventA(sa, manual, initial, n); free(n); return h; }
static WINAPI HANDLE tt_CreateEventExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{ (void)access; return tt_CreateEventW(sa, (flags & 1) != 0, (flags & 2) != 0, name); }
static WINAPI HANDLE tt_CreateEventExA(void *sa, LPCSTR name, DWORD flags, DWORD access)
{ (void)access; return tt_CreateEventA(sa, (flags & 1) != 0, (flags & 2) != 0, name); }
static WINAPI HANDLE tt_OpenEventA(DWORD access, BOOL inherit, LPCSTR name)
{ (void)access; (void)inherit; tt_object *o = named_find(name, TT_OBJ_EVENT); if (!o) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; } return tt_handle_alloc(o); }
static WINAPI HANDLE tt_OpenEventW(DWORD access, BOOL inherit, LPCWSTR name)
{ char *n = tt_w2u(name, -1); HANDLE h = tt_OpenEventA(access, inherit, n); free(n); return h; }

static BOOL event_op(HANDLE h, int op)
{
    tt::Ref o = tt::handle(h, TT_OBJ_EVENT);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&tt_sync_lock);
    if (op == 0) { o->u.event.signaled = true; tt_signal_object_locked(o.get()); }
    else if (op == 1) o->u.event.signaled = false;
    else {   /* PulseEvent: wake current waiters, then reset */
        o->u.event.signaled = true; tt_signal_object_locked(o.get());
        pthread_mutex_unlock(&tt_sync_lock);
        sched_yield();
        pthread_mutex_lock(&tt_sync_lock);
        o->u.event.signaled = false;
    }
    pthread_mutex_unlock(&tt_sync_lock);
    return TRUE;
}
static WINAPI BOOL tt_SetEvent(HANDLE h) { return event_op(h, 0); }
static WINAPI BOOL tt_ResetEvent(HANDLE h) { return event_op(h, 1); }
static WINAPI BOOL tt_PulseEvent(HANDLE h) { return event_op(h, 2); }

static WINAPI HANDLE tt_CreateMutexA(void *sa, BOOL owned, LPCSTR name)
{
    (void)sa;
    tt_object *o = tt_object_new(TT_OBJ_MUTEX);
    if (owned) { o->u.mutex.owner = tt_current()->tid; o->u.mutex.recursion = 1; }
    return create_named(o, name, TT_OBJ_MUTEX);
}
static WINAPI HANDLE tt_CreateMutexW(void *sa, BOOL owned, LPCWSTR name) { char *n = tt_w2u(name, -1); HANDLE h = tt_CreateMutexA(sa, owned, n); free(n); return h; }
static WINAPI HANDLE tt_CreateMutexExW(void *sa, LPCWSTR name, DWORD flags, DWORD access) { (void)access; return tt_CreateMutexW(sa, flags & 1, name); }
static WINAPI HANDLE tt_OpenMutexW(DWORD a, BOOL i, LPCWSTR name)
{ (void)a; (void)i; char *n = tt_w2u(name, -1); tt_object *o = named_find(n, TT_OBJ_MUTEX); free(n); if (!o) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; } return tt_handle_alloc(o); }
static WINAPI BOOL tt_ReleaseMutex(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_MUTEX);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BOOL ok = TRUE;
    pthread_mutex_lock(&tt_sync_lock);
    if (o->u.mutex.owner != tt_current()->tid) { ok = FALSE; tt_set_last_error(ERROR_NOT_OWNER); }
    else if (--o->u.mutex.recursion == 0) { o->u.mutex.owner = 0; tt_signal_object_locked(o.get()); }
    pthread_mutex_unlock(&tt_sync_lock);
    return ok;
}

static WINAPI HANDLE tt_CreateSemaphoreA(void *sa, LONG init, LONG max, LPCSTR name)
{
    (void)sa;
    if (max <= 0 || init < 0 || init > max) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_SEMAPHORE);
    o->u.sem.count = init; o->u.sem.max = max;
    return create_named(o, name, TT_OBJ_SEMAPHORE);
}
static WINAPI HANDLE tt_CreateSemaphoreW(void *sa, LONG init, LONG max, LPCWSTR name) { char *n = tt_w2u(name, -1); HANDLE h = tt_CreateSemaphoreA(sa, init, max, n); free(n); return h; }
static WINAPI HANDLE tt_CreateSemaphoreExW(void *sa, LONG init, LONG max, LPCWSTR name, DWORD f, DWORD a) { (void)f; (void)a; return tt_CreateSemaphoreW(sa, init, max, name); }
static WINAPI BOOL tt_ReleaseSemaphore(HANDLE h, LONG n, LONG *prev)
{
    tt::Ref o = tt::handle(h, TT_OBJ_SEMAPHORE);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BOOL ok = TRUE;
    pthread_mutex_lock(&tt_sync_lock);
    if (prev) *prev = o->u.sem.count;
    if (n <= 0 || o->u.sem.count + n > o->u.sem.max) { ok = FALSE; tt_set_last_error(ERROR_TOO_MANY_POSTS); }
    else { o->u.sem.count += n; tt_signal_object_locked(o.get()); }
    pthread_mutex_unlock(&tt_sync_lock);
    return ok;
}

/* Waitable timers (simple: a helper thread per armed timer would be overkill; we implement
 * them as manual-reset events armed by a POSIX timer thread). */
typedef struct { tt_object *o; LONGLONG due; LONG period; bool manual; } timer_arm;
static void *timer_thread(void *p)
{
    timer_arm *ta = ((timer_arm*)p);
    LONGLONG v = ta->due;
    struct timespec ts;
    if (v < 0) { v = -v; ts.tv_sec = v / 10000000; ts.tv_nsec = (v % 10000000) * 100; clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, NULL); }
    else { LONGLONG u = v - 116444736000000000LL; ts.tv_sec = u / 10000000; ts.tv_nsec = (u % 10000000) * 100; clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &ts, NULL); }
    for (;;) {
        pthread_mutex_lock(&tt_sync_lock);
        ta->o->u.event.signaled = true; tt_signal_object_locked(ta->o);
        pthread_mutex_unlock(&tt_sync_lock);
        if (ta->period <= 0) break;
        ts.tv_sec = ta->period / 1000; ts.tv_nsec = (ta->period % 1000) * 1000000L;
        nanosleep(&ts, NULL);
    }
    tt_object_release(ta->o); free(ta);
    return NULL;
}
static WINAPI HANDLE tt_CreateWaitableTimerW(void *sa, BOOL manual, LPCWSTR name)
{ (void)sa; (void)name; tt_object *o = tt_object_new(TT_OBJ_EVENT); o->u.event.manual = manual; return tt_handle_alloc(o); }
static WINAPI HANDLE tt_CreateWaitableTimerExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{ (void)access; return tt_CreateWaitableTimerW(sa, flags & 1, name); }
static WINAPI BOOL tt_SetWaitableTimer(HANDLE h, const LONGLONG *due, LONG period, void *cb, void *arg, BOOL resume)
{
    (void)cb; (void)arg; (void)resume;
    tt_object *o = tt_handle_get(h, TT_OBJ_EVENT);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&tt_sync_lock); o->u.event.signaled = false; pthread_mutex_unlock(&tt_sync_lock);
    timer_arm *ta = ((timer_arm*)calloc(1, sizeof *ta)); ta->o = o; ta->due = *due; ta->period = period;
    pthread_t th; pthread_create(&th, NULL, timer_thread, ta); pthread_detach(th);
    return TRUE;
}
static WINAPI BOOL tt_SetWaitableTimerEx(HANDLE h, const LONGLONG *due, LONG period, void *cb, void *arg, void *wc, ULONG delay)
{ (void)wc; (void)delay; return tt_SetWaitableTimer(h, due, period, cb, arg, FALSE); }
static WINAPI BOOL tt_CancelWaitableTimer(HANDLE h) { (void)h; return TRUE; }


/* Hot paths below are ms_abi functions. Calling a SysV function from them forces GCC to save
 * xmm6-15 (callee-saved on Windows) in every prologue, even on the uncontended path. Routing
 * the rare futex calls through ms_abi trampolines keeps the fast paths free of those spills. */
static WINAPI __attribute__((noinline, cold)) int ms_futex_wait(uint32_t *a, uint32_t v, const struct timespec *t) { return tt_futex_wait(a, v, t); }
static WINAPI __attribute__((noinline, cold)) int ms_futex_wake(uint32_t *a, int n) { return tt_futex_wake(a, n); }
static WINAPI __attribute__((noinline, cold)) int ms_errno(void) { return errno; }

/* ------------------------------------------------------------------ CRITICAL_SECTION */

typedef struct {
    void *DebugInfo; LONG LockCount; LONG RecursionCount; HANDLE OwningThread; HANDLE LockSemaphore; ULONG_PTR SpinCount;
} CRITICAL_SECTION;
#define CS_FUTEX(cs) ((uint32_t *)&(cs)->LockSemaphore)

static inline DWORD cur_tid(void) { return (DWORD)*(ULONG_PTR *)(tt_teb() + TEB_ClientId + 8); }

static WINAPI void tt_InitializeCriticalSection(CRITICAL_SECTION *cs)
{
    memset(cs, 0, sizeof *cs); cs->LockCount = -1; cs->DebugInfo = (void *)(LONG_PTR)-1; cs->SpinCount = 4000;
}
static WINAPI BOOL tt_InitializeCriticalSectionAndSpinCount(CRITICAL_SECTION *cs, DWORD spin) { tt_InitializeCriticalSection(cs); cs->SpinCount = spin; return TRUE; }
static WINAPI BOOL tt_InitializeCriticalSectionEx(CRITICAL_SECTION *cs, DWORD spin, DWORD flags) { (void)flags; return tt_InitializeCriticalSectionAndSpinCount(cs, spin ? spin : 4000); }
static WINAPI void tt_DeleteCriticalSection(CRITICAL_SECTION *cs) { (void)cs; }
static WINAPI DWORD tt_SetCriticalSectionSpinCount(CRITICAL_SECTION *cs, DWORD s) { DWORD o = (DWORD)cs->SpinCount; cs->SpinCount = s; return o; }

static WINAPI BOOL tt_TryEnterCriticalSection(CRITICAL_SECTION *cs)
{
    DWORD tid = cur_tid();
    if ((DWORD)(uintptr_t)cs->OwningThread == tid) { cs->RecursionCount++; return TRUE; }
    uint32_t z = 0;
    if (!__atomic_compare_exchange_n(CS_FUTEX(cs), &z, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return FALSE;
    cs->OwningThread = (HANDLE)(uintptr_t)tid; cs->RecursionCount = 1; cs->LockCount = 0;
    return TRUE;
}

static WINAPI void tt_EnterCriticalSection(CRITICAL_SECTION *cs)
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

static WINAPI void tt_LeaveCriticalSection(CRITICAL_SECTION *cs)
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

static WINAPI void tt_InitializeSRWLock(SRWLOCK *l) { l->Ptr = NULL; }

static WINAPI void tt_AcquireSRWLockExclusive(SRWLOCK *l)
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
static WINAPI void tt_AcquireSRWLockShared(SRWLOCK *l)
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
static WINAPI void tt_ReleaseSRWLockExclusive(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    uint32_t old = __atomic_fetch_and(s, ~(SRW_EXCL | SRW_WAIT), __ATOMIC_RELEASE);
    if (old & SRW_WAIT) ms_futex_wake(s, INT32_MAX);
}
static WINAPI void tt_ReleaseSRWLockShared(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l;
    uint32_t v = __atomic_sub_fetch(s, SRW_SHARED, __ATOMIC_RELEASE);
    if (v == SRW_WAIT && __atomic_compare_exchange_n(s, &v, 0, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        ms_futex_wake(s, INT32_MAX);
}
static WINAPI BOOLEAN tt_TryAcquireSRWLockExclusive(SRWLOCK *l)
{
    uint32_t *s = (uint32_t *)l, v = __atomic_load_n(s, __ATOMIC_RELAXED);
    return (v & ~SRW_WAIT) == 0 && __atomic_compare_exchange_n(s, &v, v | SRW_EXCL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static WINAPI BOOLEAN tt_TryAcquireSRWLockShared(SRWLOCK *l)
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
static void srw_unlock_x(void *l) { tt_ReleaseSRWLockExclusive(((SRWLOCK*)l)); }
static void srw_lock_x(void *l) { tt_AcquireSRWLockExclusive(((SRWLOCK*)l)); }
static void srw_unlock_s(void *l) { tt_ReleaseSRWLockShared(((SRWLOCK*)l)); }
static void srw_lock_s(void *l) { tt_AcquireSRWLockShared(((SRWLOCK*)l)); }
static void cs_unlock(void *c) { tt_LeaveCriticalSection(((CRITICAL_SECTION*)c)); }
static void cs_lock(void *c) { tt_EnterCriticalSection(((CRITICAL_SECTION*)c)); }

static WINAPI void tt_InitializeConditionVariable(CONDITION_VARIABLE *cv) { cv->Ptr = NULL; }
static WINAPI BOOL tt_SleepConditionVariableSRW(CONDITION_VARIABLE *cv, SRWLOCK *l, DWORD ms, ULONG flags)
{
    bool ok = (flags & 1 /* SHARED */) ? cv_sleep(cv, ms, srw_unlock_s, srw_lock_s, l) : cv_sleep(cv, ms, srw_unlock_x, srw_lock_x, l);
    if (!ok) tt_set_last_error(ERROR_TIMEOUT);
    return ok;
}
static WINAPI BOOL tt_SleepConditionVariableCS(CONDITION_VARIABLE *cv, CRITICAL_SECTION *cs, DWORD ms)
{
    /* preserve recursion count across the wait */
    LONG rec = cs->RecursionCount; cs->RecursionCount = 1;
    bool ok = cv_sleep(cv, ms, cs_unlock, cs_lock, cs);
    cs->RecursionCount = rec;
    if (!ok) tt_set_last_error(ERROR_TIMEOUT);
    return ok;
}
static WINAPI void tt_WakeConditionVariable(CONDITION_VARIABLE *cv) { __atomic_add_fetch((uint32_t *)cv, 1, __ATOMIC_RELEASE); ms_futex_wake((uint32_t *)cv, 1); }
static WINAPI void tt_WakeAllConditionVariable(CONDITION_VARIABLE *cv) { __atomic_add_fetch((uint32_t *)cv, 1, __ATOMIC_RELEASE); ms_futex_wake((uint32_t *)cv, INT32_MAX); }

/* ------------------------------------------------------------------ WaitOnAddress */

static uint32_t addr_buckets[256];
static inline uint32_t *bucket(const volatile void *a) { uintptr_t x = (uintptr_t)a; x ^= x >> 17; x *= 0x9E3779B97F4A7C15ull; return &addr_buckets[x >> 56]; }

static WINAPI BOOL tt_WaitOnAddress(volatile void *addr, void *cmp, SIZE_T size, DWORD ms)
{
    uint32_t *b = bucket(addr);
    uint32_t seq = __atomic_load_n(b, __ATOMIC_ACQUIRE);
    if (memcmp((const void *)addr, cmp, size)) return TRUE;
    int r;
    if (ms == INFINITE) r = ms_futex_wait(b, seq, NULL);
    else { struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L }; r = ms_futex_wait(b, seq, &ts); }
    if (r != 0 && ms_errno() == ETIMEDOUT) { tt_set_last_error(ERROR_TIMEOUT); return FALSE; }
    return TRUE;
}
static WINAPI void tt_WakeByAddressAll(void *addr) { uint32_t *b = bucket(addr); __atomic_add_fetch(b, 1, __ATOMIC_RELEASE); ms_futex_wake(b, INT32_MAX); }
static WINAPI void tt_WakeByAddressSingle(void *addr) { tt_WakeByAddressAll(addr); /* same bucket may hold other addresses */ }

/* ------------------------------------------------------------------ InitOnce */
/* state: 0 = uninit, 1 = in progress, 2 = done (context in upper bits) */
typedef union { void *Ptr; } INIT_ONCE;

static WINAPI BOOL tt_InitOnceBeginInitialize(INIT_ONCE *once, DWORD flags, BOOL *pending, void **ctx)
{
    uintptr_t *p = (uintptr_t *)&once->Ptr;
    for (;;) {
        uintptr_t v = __atomic_load_n(p, __ATOMIC_ACQUIRE);
        if ((v & 3) == 2) { *pending = FALSE; if (ctx) *ctx = (void *)(v & ~3ul); return TRUE; }
        if (flags & 2 /* CHECK_ONLY */) { *pending = TRUE; return TRUE; }
        if ((v & 3) == 0) { if (__atomic_compare_exchange_n(p, &v, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) { *pending = TRUE; return TRUE; } continue; }
        tt_WaitOnAddress(p, &v, sizeof v, INFINITE);
    }
}
static WINAPI BOOL tt_InitOnceComplete(INIT_ONCE *once, DWORD flags, void *ctx)
{
    uintptr_t *p = (uintptr_t *)&once->Ptr;
    __atomic_store_n(p, (flags & 4 /* INIT_FAILED */) ? 0 : (((uintptr_t)ctx & ~3ul) | 2), __ATOMIC_RELEASE);
    tt_WakeByAddressAll(p);
    return TRUE;
}
typedef BOOL (WINAPI *init_once_fn)(INIT_ONCE *, void *, void **);
static WINAPI BOOL tt_InitOnceExecuteOnce(INIT_ONCE *once, init_once_fn fn, void *param, void **ctx)
{
    BOOL pending;
    tt_InitOnceBeginInitialize(once, 0, &pending, ctx);
    if (!pending) return TRUE;
    void *c = NULL;
    BOOL ok = fn(once, param, &c);
    tt_InitOnceComplete(once, ok ? 0 : 4, c);
    if (ctx) *ctx = c;
    return ok;
}
static WINAPI void tt_InitOnceInitialize(INIT_ONCE *once) { once->Ptr = NULL; }

/* ------------------------------------------------------------------ TLS / FLS */

static uint8_t tls_used[TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS];
static pthread_mutex_t tls_lock = PTHREAD_MUTEX_INITIALIZER;

static WINAPI DWORD tt_TlsAlloc(void)
{
    pthread_mutex_lock(&tls_lock);
    for (DWORD i = 0; i < sizeof tls_used; i++)
        if (!tls_used[i]) {
            tls_used[i] = 1;
            pthread_mutex_unlock(&tls_lock);
            /* new slots start out zero in every thread */
            pthread_mutex_lock(&tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next) {
                if (i < TLS_MINIMUM_AVAILABLE) ((void **)(t->teb + TEB_TlsSlots))[i] = NULL;
                else (*(void ***)(t->teb + TEB_TlsExpansionSlots))[i - TLS_MINIMUM_AVAILABLE] = NULL;
            }
            pthread_mutex_unlock(&tt_threads_lock);
            return i;
        }
    pthread_mutex_unlock(&tls_lock);
    return 0xFFFFFFFF;
}
static WINAPI BOOL tt_TlsFree(DWORD i) { if (i >= sizeof tls_used) return FALSE; tls_used[i] = 0; return TRUE; }
static WINAPI void *tt_TlsGetValue(DWORD i)
{
    tt_set_last_error(0);
    if (i < TLS_MINIMUM_AVAILABLE) return ((void **)(tt_teb() + TEB_TlsSlots))[i];
    if (i < sizeof tls_used) return (*(void ***)(tt_teb() + TEB_TlsExpansionSlots))[i - TLS_MINIMUM_AVAILABLE];
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return NULL;
}
static WINAPI BOOL tt_TlsSetValue(DWORD i, void *v)
{
    if (i < TLS_MINIMUM_AVAILABLE) { ((void **)(tt_teb() + TEB_TlsSlots))[i] = v; return TRUE; }
    if (i < sizeof tls_used) { (*(void ***)(tt_teb() + TEB_TlsExpansionSlots))[i - TLS_MINIMUM_AVAILABLE] = v; return TRUE; }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* FLS: like TLS plus destructor callbacks at thread exit (MSVC CRT depends on these). */
#define FLS_MAX 4096
typedef void (WINAPI *fls_cb_t)(void *);
static fls_cb_t fls_cbs[FLS_MAX];
static uint8_t fls_used[FLS_MAX];
static __thread void **fls_values;

static WINAPI DWORD tt_FlsAlloc(fls_cb_t cb)
{
    pthread_mutex_lock(&tls_lock);
    for (DWORD i = 1; i < FLS_MAX; i++) if (!fls_used[i]) { fls_used[i] = 1; fls_cbs[i] = cb; pthread_mutex_unlock(&tls_lock); return i; }
    pthread_mutex_unlock(&tls_lock);
    return 0xFFFFFFFF;
}
static WINAPI BOOL tt_FlsFree(DWORD i) { if (i >= FLS_MAX) return FALSE; fls_used[i] = 0; fls_cbs[i] = NULL; return TRUE; }
static WINAPI void *tt_FlsGetValue(DWORD i) { return (fls_values && i < FLS_MAX) ? fls_values[i] : NULL; }
static WINAPI BOOL tt_FlsSetValue(DWORD i, void *v)
{
    if (i >= FLS_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!fls_values) fls_values = ((void**)calloc(FLS_MAX, sizeof(void *)));
    fls_values[i] = v;
    return TRUE;
}
void tt_fls_thread_exit(tt_thread *t)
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
static WINAPI void tt_InitializeSListHead(SLIST_HEADER *h) { h->v = 0; }
/* 16-byte CAS inlined as cmpxchg16b (-mcx16); a torn initial read is caught by the CAS */
static inline bool cas128(SLIST_HEADER *h, SLIST_HEADER *expected, SLIST_HEADER desired)
{
    unsigned __int128 old = __sync_val_compare_and_swap(&h->v, expected->v, desired.v);
    if (old == expected->v) return true;
    expected->v = old;
    return false;
}
static inline unsigned __int128 load128(SLIST_HEADER *h) { SLIST_HEADER r; r.s.Alignment = ((volatile SLIST_HEADER *)h)->s.Alignment; r.s.Region = ((volatile SLIST_HEADER *)h)->s.Region; return r.v; }
static WINAPI SLIST_ENTRY *tt_InterlockedPushEntrySList(SLIST_HEADER *h, SLIST_ENTRY *e)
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
static WINAPI SLIST_ENTRY *tt_InterlockedPopEntrySList(SLIST_HEADER *h)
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
static WINAPI SLIST_ENTRY *tt_InterlockedFlushSList(SLIST_HEADER *h)
{
    SLIST_HEADER o, n;
    o.v = load128(h);
    do { n.s.Region = 0; n.s.Alignment = ((o.s.Alignment >> 16) + 1) << 16; }
    while (!cas128(h, &o, n));
    return (SLIST_ENTRY *)(uintptr_t)o.s.Region;
}
static WINAPI USHORT tt_QueryDepthSList(SLIST_HEADER *h) { return (USHORT)(h->s.Alignment & 0xFFFF); }

TT_EXPORTS("kernel32", sync,
    TT_X(CloseHandle), TT_X(DuplicateHandle), TT_X(GetHandleInformation), TT_X(SetHandleInformation),
    TT_X(WaitForSingleObject), TT_X(WaitForSingleObjectEx), TT_X(WaitForMultipleObjects), TT_X(WaitForMultipleObjectsEx),
    TT_X(SignalObjectAndWait), TT_X(QueueUserAPC), TT_X(Sleep), TT_X(SleepEx), TT_X(NtDelayExecution),
    TT_X(CreateEventA), TT_X(CreateEventW), TT_X(CreateEventExA), TT_X(CreateEventExW), TT_X(OpenEventA), TT_X(OpenEventW),
    TT_X(SetEvent), TT_X(ResetEvent), TT_X(PulseEvent),
    TT_X(CreateMutexA), TT_X(CreateMutexW), TT_X(CreateMutexExW), TT_X(OpenMutexW), TT_X(ReleaseMutex),
    TT_X(CreateSemaphoreA), TT_X(CreateSemaphoreW), TT_X(CreateSemaphoreExW), TT_X(ReleaseSemaphore),
    TT_X(CreateWaitableTimerW), TT_X(CreateWaitableTimerExW), TT_X(SetWaitableTimer), TT_X(SetWaitableTimerEx), TT_X(CancelWaitableTimer),
    TT_X(InitializeCriticalSection), TT_X(InitializeCriticalSectionAndSpinCount), TT_X(InitializeCriticalSectionEx),
    TT_X(DeleteCriticalSection), TT_X(EnterCriticalSection), TT_X(LeaveCriticalSection), TT_X(TryEnterCriticalSection),
    TT_X(SetCriticalSectionSpinCount),
    TT_X(InitializeSRWLock), TT_X(AcquireSRWLockExclusive), TT_X(AcquireSRWLockShared), TT_X(ReleaseSRWLockExclusive),
    TT_X(ReleaseSRWLockShared), TT_X(TryAcquireSRWLockExclusive), TT_X(TryAcquireSRWLockShared),
    TT_X(InitializeConditionVariable), TT_X(SleepConditionVariableSRW), TT_X(SleepConditionVariableCS),
    TT_X(WakeConditionVariable), TT_X(WakeAllConditionVariable),
    TT_X(WaitOnAddress), TT_X(WakeByAddressAll), TT_X(WakeByAddressSingle),
    TT_X(InitOnceBeginInitialize), TT_X(InitOnceComplete), TT_X(InitOnceExecuteOnce), TT_X(InitOnceInitialize),
    TT_X(TlsAlloc), TT_X(TlsFree), TT_X(TlsGetValue), TT_X(TlsSetValue),
    TT_X(FlsAlloc), TT_X(FlsFree), TT_X(FlsGetValue), TT_X(FlsSetValue),
    TT_X(InitializeSListHead), TT_X(InterlockedPushEntrySList), TT_X(InterlockedPopEntrySList),
    TT_X(InterlockedFlushSList), TT_X(QueryDepthSList))

/* ntdll names for the same primitives (DXVK & MSVC CRT import some of these directly) */
TT_EXPORTS("ntdll", sync_nt,
    { "RtlInitializeCriticalSection", (void *)tt_InitializeCriticalSection },
    { "RtlEnterCriticalSection", (void *)tt_EnterCriticalSection },
    { "RtlLeaveCriticalSection", (void *)tt_LeaveCriticalSection },
    { "RtlDeleteCriticalSection", (void *)tt_DeleteCriticalSection },
    { "RtlTryEnterCriticalSection", (void *)tt_TryEnterCriticalSection },
    { "RtlAcquireSRWLockExclusive", (void *)tt_AcquireSRWLockExclusive },
    { "RtlAcquireSRWLockShared", (void *)tt_AcquireSRWLockShared },
    { "RtlReleaseSRWLockExclusive", (void *)tt_ReleaseSRWLockExclusive },
    { "RtlReleaseSRWLockShared", (void *)tt_ReleaseSRWLockShared },
    { "RtlInitializeSRWLock", (void *)tt_InitializeSRWLock },
    { "RtlWakeAllConditionVariable", (void *)tt_WakeAllConditionVariable },
    { "RtlWakeConditionVariable", (void *)tt_WakeConditionVariable },
    { "RtlWaitOnAddress", (void *)tt_WaitOnAddress },
    { "RtlWakeAddressAll", (void *)tt_WakeByAddressAll },
    { "RtlWakeAddressSingle", (void *)tt_WakeByAddressSingle },
    { "RtlInitializeSListHead", (void *)tt_InitializeSListHead },
    { "RtlInterlockedPushEntrySList", (void *)tt_InterlockedPushEntrySList },
    { "RtlInterlockedPopEntrySList", (void *)tt_InterlockedPopEntrySList },
    { "RtlInterlockedFlushSList", (void *)tt_InterlockedFlushSList })
