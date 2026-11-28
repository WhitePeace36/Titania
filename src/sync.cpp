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
#include <stddef.h>
#include <string>
#include <unordered_map>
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
static uint8_t handle_flags[MAX_HANDLES];   /* HANDLE_FLAG_INHERIT 1, HANDLE_FLAG_PROTECT_FROM_CLOSE 2 */
static DWORD handle_access[MAX_HANDLES];    /* granted access; 0: unrestricted (only sections track it) */
static int handle_hint = 1;
static pthread_mutex_t handle_lock = PTHREAD_MUTEX_INITIALIZER;

/* Objects are type-stable: freed ones go to a free list and are reused as objects, never handed
 * back to malloc. tt_handle_get reads handle slots without a lock, so it can race with a close;
 * a stale pointer still points at a tt_object, whose reference count it only increments when
 * non-zero, and it re-checks the slot afterwards. */
static tt_object *free_objects;
static pthread_mutex_t free_objects_lock = PTHREAD_MUTEX_INITIALIZER;
tt_object *tt_object_new(int type)
{
    pthread_mutex_lock(&free_objects_lock);
    tt_object *o = free_objects;
    if (o) free_objects = *(tt_object **)&o->name;
    pthread_mutex_unlock(&free_objects_lock);
    if (o) {
        /* refs stays 0 until the rest is clear: a racing tt_handle_get never revives it early */
        memset((char *)o + offsetof(tt_object, name), 0, sizeof *o - offsetof(tt_object, name));
        o->type = type;
        __atomic_store_n(&o->refs, 1, __ATOMIC_RELEASE);
        return o;
    }
    o = ((tt_object*)calloc(1, sizeof *o));
    o->type = type; o->refs = 1;
    return o;
}
static void object_recycle(tt_object *o)
{
    pthread_mutex_lock(&free_objects_lock);
    *(tt_object **)&o->name = free_objects;
    free_objects = o;
    pthread_mutex_unlock(&free_objects_lock);
}

static void named_unregister(tt_object *o);
static void object_destroy(tt_object *o)
{
    if (o->name) named_unregister(o);
    extern void tt_file_object_destroy(tt_object *o);
    if (o->type == TT_OBJ_FILE || o->type == TT_OBJ_FIND || o->type == TT_OBJ_MAPPING) tt_file_object_destroy(o);
    if (o->type == TT_OBJ_CUSTOM && o->u.custom.destroy) o->u.custom.destroy(o->u.custom.data);
    if (o->type == TT_OBJ_PROCESS) tt_process_object_destroy(o);
    if (o->type == TT_OBJ_IOCP) tt_iocp_destroy(o);
    if (o->port) tt_object_release(o->port);
    if (o->sh) tt_shobj_destroy(o);
    free(o->waiters.v);
    free(o->name);
    object_recycle(o);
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
        handle_flags[i] = 0;
        handle_access[i] = 0;
        __atomic_store_n(&handles[i], o, __ATOMIC_RELEASE);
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
    /* lock-free: every wait, signal and I/O call looks a handle up, from every thread */
    for (;;) {
        tt_object *o = __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE);
        if (!o) return NULL;
        int n = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        do { if (n <= 0) break; } while (!__atomic_compare_exchange_n(&o->refs, &n, n + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
        if (n <= 0) return NULL;   /* being destroyed: its handle is already closed */
        if (__atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) != o) { tt_object_release(o); continue; }   /* closed (and maybe reused) meanwhile */
        if (type && o->type != type) { tt_object_release(o); return NULL; }
        return o;
    }
}

bool tt_handle_close(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v & 3 || v / 4 >= MAX_HANDLES || !v) return false;
    pthread_mutex_lock(&handle_lock);
    tt_object *o = handles[v / 4];
    if (handle_flags[v / 4] & 2) o = NULL;   /* HANDLE_FLAG_PROTECT_FROM_CLOSE */
    else __atomic_store_n(&handles[v / 4], (tt_object *)NULL, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&handle_lock);
    if (!o) return false;
    tt_object_release(o);
    return true;
}

void tt_handle_set_flags(HANDLE h, uint8_t mask, uint8_t value)
{
    uintptr_t v = (uintptr_t)h;
    if (v & 3 || v / 4 >= MAX_HANDLES || !v) return;
    pthread_mutex_lock(&handle_lock);
    if (handles[v / 4]) handle_flags[v / 4] = (uint8_t)((handle_flags[v / 4] & ~mask) | (value & mask));
    pthread_mutex_unlock(&handle_lock);
}
uint8_t tt_handle_flags(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v & 3 || v / 4 >= MAX_HANDLES || !v) return 0;
    return __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) ? __atomic_load_n(&handle_flags[v / 4], __ATOMIC_RELAXED) : 0;
}
/* SECURITY_ATTRIBUTES { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; } */
bool tt_sa_inherit(const void *sa)
{
    struct SA { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };   /* 24 / 12 bytes */
    const SA *a = (const SA *)sa;
    return a && a->nLength >= offsetof(SA, bInheritHandle) + sizeof(BOOL) && a->bInheritHandle;
}
HANDLE tt_handle_alloc_sa(tt_object *o, const void *sa)
{
    HANDLE h = tt_handle_alloc(o);
    if (h && tt_sa_inherit(sa)) tt_handle_set_flags(h, 1, 1);
    return h;
}
/* a process started by CreateProcess: inherited handles keep their values */
bool tt_handle_install(HANDLE h, tt_object *o, uint8_t flags)
{
    uintptr_t v = (uintptr_t)h;
    if (v & 3 || v / 4 >= MAX_HANDLES || !v) return false;
    pthread_mutex_lock(&handle_lock);
    bool ok = !handles[v / 4];
    if (ok) { handle_flags[v / 4] = flags; __atomic_store_n(&handles[v / 4], o, __ATOMIC_RELEASE); if ((int)(v / 4) >= handle_hint) handle_hint = (int)(v / 4) + 1; }
    pthread_mutex_unlock(&handle_lock);
    return ok;
}
int tt_handle_enum(HANDLE *out, int max, bool inheritable_only)
{
    int n = 0;
    pthread_mutex_lock(&handle_lock);
    for (int i = 1; i < MAX_HANDLES && n < max; i++)
        if (handles[i] && (!inheritable_only || (handle_flags[i] & 1))) out[n++] = (HANDLE)(uintptr_t)(i * 4);
    pthread_mutex_unlock(&handle_lock);
    return n;
}

static WINAPI BOOL tt_CloseHandle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2) return TRUE;
    if (!tt_handle_close(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

void tt_handle_set_access(HANDLE h, DWORD access)
{
    uintptr_t v = (uintptr_t)h;
    if (v % 4 || v / 4 >= MAX_HANDLES) return;
    pthread_mutex_lock(&handle_lock);
    if (handles[v / 4]) handle_access[v / 4] = access;
    pthread_mutex_unlock(&handle_lock);
}
DWORD tt_handle_access(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (v % 4 || v / 4 >= MAX_HANDLES) return 0;
    return __atomic_load_n(&handles[v / 4], __ATOMIC_ACQUIRE) ? __atomic_load_n(&handle_access[v / 4], __ATOMIC_RELAXED) : 0;   /* WriteFile checks it */
}
/* section rights: generic rights mapped, SECTION_ALL_ACCESS for "everything" */
DWORD tt_section_access(DWORD a)
{
    DWORD r = a & 0x00FFFFFF;
    if (a & 0x80000000) r |= 0x20005;   /* GENERIC_READ: query, map read */
    if (a & 0x40000000) r |= 0x20002;   /* GENERIC_WRITE: map write */
    if (a & 0x20000000) r |= 0x20008;   /* GENERIC_EXECUTE: map execute */
    if (a & 0x10000000) r |= 0xF001F;   /* GENERIC_ALL */
    return r;
}
extern uint32_t tt_hbroker_put(pid_t pid, HANDLE h, DWORD access, bool inherit, DWORD *err);
extern tt_object *tt_hbroker_get(pid_t pid, uint32_t handle, bool close_source, DWORD *access, DWORD *err);
extern bool tt_hbroker_close(pid_t pid, uint32_t handle, DWORD *err);
/* file rights: generic rights mapped (FILE_GENERIC_READ/WRITE/EXECUTE, FILE_ALL_ACCESS) */
DWORD tt_file_access(DWORD a)
{
    DWORD r = a & 0x00FFFFFF;
    if (a & 0x80000000) r |= 0x120089;
    if (a & 0x40000000) r |= 0x120116;
    if (a & 0x20000000) r |= 0x1200A0;
    if (a & 0x10000000) r |= 0x1F01FF;
    return r ? r : 0x100000;   /* no rights at all: keep it distinguishable from "unrestricted" */
}
/* the access a duplicate gets. Sections: never more than the source has. Regular files: what
 * was asked for, so a read-only duplicate of a read-write file reports (and is) read-only;
 * Chromium hands its code-cache files to renderers this way and checks NtQueryObject. */
static bool dup_access(tt_object *o, DWORD granted, DWORD access, DWORD opts, DWORD *want)
{
    *want = 0;
    if (o->type == TT_OBJ_FILE && o->u.file.fd >= 0 && !o->u.file.pipe && !o->u.file.sock && !o->u.file.is_dir) {
        if (opts & 2 || (access & 0x02000000)) { *want = granted; return true; }
        *want = tt_file_access(access);
        return true;
    }
    if (o->type != TT_OBJ_MAPPING) return true;
    DWORD have = granted ? granted : 0xF001F;
    if (opts & 2 /* DUPLICATE_SAME_ACCESS */ || (access & 0x02000000 /* MAXIMUM_ALLOWED */)) { *want = granted; return true; }
    *want = tt_section_access(access);
    return !(*want & 0xFFFF & ~have);
}
/* Handles of other Titania processes go through the handle broker (hbroker.cpp): pushed into
 * the target (DuplicateHandle(self, h, child, ...), Chromium hands its children shared memory and
 * pipes this way) or pulled from the source. */
static WINAPI BOOL tt_DuplicateHandle(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts)
{
    extern DWORD tt_spawn_pid(HANDLE h);
    auto pid_of = [](HANDLE p) -> pid_t { return p == (HANDLE)(LONG_PTR)-1 ? getpid() : (pid_t)tt_spawn_pid(p); };
    pid_t spid = pid_of(sp), tpid = pid_of(tp), me = getpid();
    if (!spid || (!tpid && dst)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!dst && !(opts & 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (dst) *dst = NULL;
    bool close_src = opts & 1;
    DWORD err = 0;

    /* the object: ours, or pulled out of the source process */
    tt_object *o = NULL; DWORD granted = 0;
    bool pseudo_self = src == (HANDLE)(LONG_PTR)-1;
    if (spid == me) {
        if (pseudo_self) {   /* the current-process pseudo handle duplicates into a real handle */
            extern HANDLE tt_spawn_open(DWORD pid);
            HANDLE self = tt_spawn_open((DWORD)me);
            if (!self) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (tpid == me) { *dst = self; if (inherit) tt_handle_set_flags(self, 1, 1); return TRUE; }
            uint32_t v = tt_hbroker_put(tpid, self, 0, inherit, &err);
            tt_handle_close(self);
            if (!v) { tt_set_last_error(err); return FALSE; }
            *dst = (HANDLE)(uintptr_t)v;
            return TRUE;
        }
        o = tt_handle_get(src, 0);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        granted = tt_handle_access(src);
    } else if (!dst) {   /* only close it, over there */
        if (!tt_hbroker_close(spid, (uint32_t)(uintptr_t)src, &err)) { tt_set_last_error(err); return FALSE; }
        return TRUE;
    } else {
        o = tt_hbroker_get(spid, (uint32_t)(uintptr_t)src, close_src, &granted, &err);
        if (!o) { tt_set_last_error(err); return FALSE; }
        close_src = false;   /* done over there */
    }
    DWORD want;
    if (!dup_access(o, granted, access, opts, &want)) { tt_object_release(o); tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }

    if (!dst) tt_object_release(o);
    else if (tpid == me) {
        *dst = tt_handle_alloc(o);
        if (!*dst) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (inherit) tt_handle_set_flags(*dst, 1, 1);
        if (want) tt_handle_set_access(*dst, want);
    } else {   /* into another process: through a temporary handle of ours */
        HANDLE tmp = tt_handle_alloc(o);
        if (!tmp) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (want) tt_handle_set_access(tmp, want);
        uint32_t v = tt_hbroker_put(tpid, tmp, want, inherit, &err);
        tt_handle_close(tmp);
        if (!v) { tt_set_last_error(err); return FALSE; }
        *dst = (HANDLE)(uintptr_t)v;
    }
    if (close_src) tt_handle_close(src);
    return TRUE;
}

static WINAPI BOOL tt_GetHandleInformation(HANDLE h, DWORD *f)
{
    tt::Ref o = tt::handle(h, 0);
    if (!o || !f) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *f = tt_handle_flags(h);
    return TRUE;
}
static WINAPI BOOL tt_SetHandleInformation(HANDLE h, DWORD m, DWORD f)
{
    tt::Ref o = tt::handle(h, 0);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_handle_set_flags(h, (uint8_t)(m & 3), (uint8_t)(f & 3));
    return TRUE;
}

/* named objects: an index of this process's named objects (the shared namespace behind it is
 * shobj.cpp). A lookup is a hash probe; it used to walk all 65536 handle slots under
 * handle_lock (30 us, and every other thread's handle lookups waited) - Godot asks for
 * OpenMutex("NarratorRunning") every frame. Entries are weak: an object being destroyed
 * (refs 0) is skipped, and object_destroy removes its entry before freeing it. */
static std::unordered_map<std::string, tt_object *> named_index;
static pthread_mutex_t named_lock = PTHREAD_MUTEX_INITIALIZER;
void tt_named_register(tt_object *o)
{
    if (!o || !o->name) return;
    pthread_mutex_lock(&named_lock);
    named_index.emplace(o->name, o);   /* the first object of a name stays the one found */
    pthread_mutex_unlock(&named_lock);
}
static void named_unregister(tt_object *o)
{
    pthread_mutex_lock(&named_lock);
    auto it = named_index.find(o->name);
    if (it != named_index.end() && it->second == o) named_index.erase(it);
    pthread_mutex_unlock(&named_lock);
}
static tt_object *named_find(const char *name, int type)
{
    if (!name) return NULL;
    tt_object *r = NULL;
    pthread_mutex_lock(&named_lock);
    auto it = named_index.find(name);
    if (it != named_index.end() && (!type || it->second->type == type)) {
        tt_object *o = it->second;
        auto n = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        while (n > 0 && !__atomic_compare_exchange_n(&o->refs, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        if (n > 0) r = o;
    }
    pthread_mutex_unlock(&named_lock);
    return r;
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

/* wake this process's waiters; the relay thread uses this for changes made elsewhere */
void tt_signal_object_local(tt_object *o)
{
    for (int i = 0; i < o->waiters.n; i++) {
        tt_thread *t = o->waiters.v[i];
        __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_RELEASE);
        tt_futex_wake(&t->wake_seq, 1);
    }
}
/* every state change that may satisfy a waiter ends here: local waiters, then other processes */
void tt_signal_object_locked(tt_object *o)
{
    tt_signal_object_local(o);
    if (o->sh) tt_shobj_notify(o);
}
void tt_event_set_locked(tt_object *o)
{
    tt_shobj_lock(o);
    tt_evs(o)->signaled = true;
    tt_shobj_unlock(o);
    tt_signal_object_locked(o);
}

/* a mutex whose owner thread is gone is free and abandoned (owners are Linux tids, unique
 * across processes, so this works for shared mutexes too) */
static bool owner_gone(pid_t tid)
{
    char p[32]; snprintf(p, sizeof p, "/proc/self/task/%d", (int)tid);
    if (!access(p, F_OK)) return false;
    snprintf(p, sizeof p, "/proc/%d", (int)tid);   /* a thread of another process: /proc/<tid> resolves too */
    return access(p, F_OK) != 0;
}
static bool is_signaled(tt_object *o, pid_t tid)
{
    switch (o->type) {
    case TT_OBJ_EVENT: return tt_evs(o)->signaled;
    case TT_OBJ_MUTEX: {
        tt_mutex_state *m = tt_mxs(o);
        if (m->owner && m->owner != tid && owner_gone(m->owner)) { m->owner = 0; m->recursion = 0; m->abandoned = true; }
        return m->owner == 0 || m->owner == tid;
    }
    case TT_OBJ_SEMAPHORE: return tt_sms(o)->count > 0;
    case TT_OBJ_THREAD: return o->u.thread.t->finished;
    case TT_OBJ_PROCESS: return o->u.process.exited;
    case TT_OBJ_FILE: return true;
    default: return true;
    }
}

static bool satisfy(tt_object *o, pid_t tid)   /* returns abandoned */
{
    switch (o->type) {
    case TT_OBJ_EVENT: if (!tt_evs(o)->manual) tt_evs(o)->signaled = false; break;
    case TT_OBJ_MUTEX: {
        bool ab = tt_mxs(o)->abandoned; tt_mxs(o)->abandoned = false;
        tt_mxs(o)->owner = tid; tt_mxs(o)->recursion++;
        return ab;
    }
    case TT_OBJ_SEMAPHORE: tt_sms(o)->count--; break;
    default: break;
    }
    return false;
}

static void run_apcs(tt_thread *t);

/* shared objects of a wait are checked and consumed under their page locks, taken in inode order
 * (the same in every process, so two processes cannot deadlock) */
static int shared_sorted(tt_object **objs, DWORD count, tt_object **out)
{
    int n = 0;
    for (DWORD i = 0; i < count; i++) {
        if (!objs[i]->sh) continue;
        bool dup = false;
        for (int k = 0; k < n; k++) if (out[k]->sh->p == objs[i]->sh->p) dup = true;
        if (dup) continue;
        int k = n++;
        while (k > 0 && out[k - 1]->sh->id > objs[i]->sh->id) { out[k] = out[k - 1]; k--; }
        out[k] = objs[i];
    }
    return n;
}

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
        {
            tt_object *shl[64]; int nsh = shared_sorted(objs, count, shl);
            for (int k = 0; k < nsh; k++) tt_shobj_lock(shl[k]);
            bool done = false;
            if (wait_all) {
                bool all = true;
                for (DWORD i = 0; i < count && all; i++) all = is_signaled(objs[i], tid);
                if (all) {
                    bool ab = false;
                    for (DWORD i = 0; i < count; i++) ab |= satisfy(objs[i], tid);
                    result = ab ? WAIT_ABANDONED_0 : WAIT_OBJECT_0;
                    done = true;
                }
            } else {
                DWORD i;
                for (i = 0; i < count; i++) if (is_signaled(objs[i], tid)) break;
                if (i < count) { result = (satisfy(objs[i], tid) ? WAIT_ABANDONED_0 : WAIT_OBJECT_0) + i; done = true; }
            }
            for (int k = nsh - 1; k >= 0; k--) tt_shobj_unlock(shl[k]);
            if (done) break;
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
        tt_shobj_lock(o.get());
        if (o->type == TT_OBJ_EVENT) tt_evs(o)->signaled = true;
        else if (o->type == TT_OBJ_SEMAPHORE) tt_sms(o)->count++;
        else if (o->type == TT_OBJ_MUTEX && tt_mxs(o)->owner == tt_current()->tid && !--tt_mxs(o)->recursion) tt_mxs(o)->owner = 0;
        tt_shobj_unlock(o.get());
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

/* also from native threads (socket completion routines): touches no TEB */
void tt_queue_apc(tt_thread *t, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg)
{
    struct tt_apc *a = ((tt_apc*)calloc(1, sizeof *a)); a->fn = fn; a->arg = arg;
    pthread_mutex_lock(&tt_sync_lock);
    struct tt_apc **pp = &t->apcs; while (*pp) pp = &(*pp)->next; *pp = a;
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&t->wake_seq, 1);
    pthread_mutex_unlock(&tt_sync_lock);
}
static WINAPI DWORD tt_QueueUserAPC(void (WINAPI *fn)(ULONG_PTR), HANDLE th, ULONG_PTR arg)
{
    tt::Ref o = tt::handle(th, TT_OBJ_THREAD);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    tt_queue_apc(o->u.thread.t, fn, arg);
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

/* Unnamed objects stay process-local (they become shared only when a child inherits them).
 * Named events, mutexes and semaphores live in the per-user namespace shared by all Titania
 * processes of the prefix; one name has one type (another type: ERROR_INVALID_HANDLE). */
static HANDLE create_named(tt_object *o, const char *name, int type, const void *sa)
{
    if (!name || !*name) { tt_set_last_error(0); return tt_handle_alloc_sa(o, sa); }
    tt_object *ex = named_find(name, 0);
    if (ex && ex->type != type) { tt_object_release(ex); tt_object_release(o); tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (ex) { tt_object_release(o); HANDLE h = tt_handle_alloc_sa(ex, sa); tt_set_last_error(ERROR_ALREADY_EXISTS); return h; }
    bool existed = false; DWORD err = 0;
    tt_object *sh = tt_shobj_named(type, name, o, true, &existed, &err);
    tt_object_release(o);
    if (!sh) { tt_set_last_error(err); return NULL; }
    HANDLE h = tt_handle_alloc_sa(sh, sa);
    tt_set_last_error(existed ? ERROR_ALREADY_EXISTS : 0);
    return h;
}
static HANDLE open_named(const char *name, int type)
{
    if (!name || !*name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt_object *o = named_find(name, 0);
    if (o && o->type != type) { tt_object_release(o); tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (!o) {
        bool existed; DWORD err = ERROR_FILE_NOT_FOUND;
        o = tt_shobj_named(type, name, NULL, false, &existed, &err);
        if (!o) { tt_set_last_error(err); return NULL; }
    }
    return tt_handle_alloc(o);
}

static WINAPI HANDLE tt_CreateEventA(void *sa, BOOL manual, BOOL initial, LPCSTR name)
{
    tt_object *o = tt_object_new(TT_OBJ_EVENT);
    tt_evs(o)->manual = manual; tt_evs(o)->signaled = initial;
    return create_named(o, name, TT_OBJ_EVENT, sa);
}
static WINAPI HANDLE tt_CreateEventW(void *sa, BOOL manual, BOOL initial, LPCWSTR name)
{ char *n = tt_w2u(name, -1); HANDLE h = tt_CreateEventA(sa, manual, initial, n); free(n); return h; }
static WINAPI HANDLE tt_CreateEventExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{ (void)access; return tt_CreateEventW(sa, (flags & 1) != 0, (flags & 2) != 0, name); }
static WINAPI HANDLE tt_CreateEventExA(void *sa, LPCSTR name, DWORD flags, DWORD access)
{ (void)access; return tt_CreateEventA(sa, (flags & 1) != 0, (flags & 2) != 0, name); }
static WINAPI HANDLE tt_OpenEventA(DWORD access, BOOL inherit, LPCSTR name)
{ (void)access; HANDLE h = open_named(name, TT_OBJ_EVENT); if (h && inherit) tt_handle_set_flags(h, 1, 1); return h; }
static WINAPI HANDLE tt_OpenEventW(DWORD access, BOOL inherit, LPCWSTR name)
{ char *n = tt_w2u(name, -1); HANDLE h = tt_OpenEventA(access, inherit, n); free(n); return h; }

static BOOL event_op(HANDLE h, int op)
{
    tt::Ref o = tt::handle(h, TT_OBJ_EVENT);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&tt_sync_lock);
    if (op == 0) tt_event_set_locked(o.get());
    else if (op == 1) { tt_shobj_lock(o.get()); tt_evs(o)->signaled = false; tt_shobj_unlock(o.get()); }
    else {   /* PulseEvent: wake current waiters, then reset */
        tt_event_set_locked(o.get());
        pthread_mutex_unlock(&tt_sync_lock);
        sched_yield();
        pthread_mutex_lock(&tt_sync_lock);
        tt_shobj_lock(o.get()); tt_evs(o)->signaled = false; tt_shobj_unlock(o.get());
    }
    pthread_mutex_unlock(&tt_sync_lock);
    return TRUE;
}
static WINAPI BOOL tt_SetEvent(HANDLE h) { return event_op(h, 0); }
static WINAPI BOOL tt_ResetEvent(HANDLE h) { return event_op(h, 1); }
static WINAPI BOOL tt_PulseEvent(HANDLE h) { return event_op(h, 2); }

static WINAPI HANDLE tt_CreateMutexA(void *sa, BOOL owned, LPCSTR name)
{
    tt_object *o = tt_object_new(TT_OBJ_MUTEX);
    if (owned) { tt_mxs(o)->owner = tt_current()->tid; tt_mxs(o)->recursion = 1; }   /* ignored when the name exists */
    return create_named(o, name, TT_OBJ_MUTEX, sa);
}
static WINAPI HANDLE tt_CreateMutexW(void *sa, BOOL owned, LPCWSTR name) { char *n = tt_w2u(name, -1); HANDLE h = tt_CreateMutexA(sa, owned, n); free(n); return h; }
static WINAPI HANDLE tt_CreateMutexExW(void *sa, LPCWSTR name, DWORD flags, DWORD access) { (void)access; return tt_CreateMutexW(sa, flags & 1, name); }
static WINAPI HANDLE tt_OpenMutexW(DWORD a, BOOL i, LPCWSTR name)
{ (void)a; char *n = tt_w2u(name, -1); HANDLE h = open_named(n, TT_OBJ_MUTEX); free(n); if (h && i) tt_handle_set_flags(h, 1, 1); return h; }
static WINAPI HANDLE tt_OpenMutexA(DWORD a, BOOL i, LPCSTR name) { (void)a; HANDLE h = open_named(name, TT_OBJ_MUTEX); if (h && i) tt_handle_set_flags(h, 1, 1); return h; }
static WINAPI HANDLE tt_OpenSemaphoreA(DWORD a, BOOL i, LPCSTR name) { (void)a; HANDLE h = open_named(name, TT_OBJ_SEMAPHORE); if (h && i) tt_handle_set_flags(h, 1, 1); return h; }
static WINAPI HANDLE tt_OpenSemaphoreW(DWORD a, BOOL i, LPCWSTR name) { char *n = tt_w2u(name, -1); HANDLE h = tt_OpenSemaphoreA(a, i, n); free(n); return h; }
static WINAPI BOOL tt_ReleaseMutex(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_MUTEX);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BOOL ok = TRUE;
    pthread_mutex_lock(&tt_sync_lock);
    tt_shobj_lock(o.get());
    bool freed = false;
    if (tt_mxs(o)->owner != tt_current()->tid) { ok = FALSE; tt_set_last_error(ERROR_NOT_OWNER); }
    else if (--tt_mxs(o)->recursion == 0) { tt_mxs(o)->owner = 0; freed = true; }
    tt_shobj_unlock(o.get());
    if (freed) tt_signal_object_locked(o.get());
    pthread_mutex_unlock(&tt_sync_lock);
    return ok;
}

static WINAPI HANDLE tt_CreateSemaphoreA(void *sa, LONG init, LONG max, LPCSTR name)
{
    if (max <= 0 || init < 0 || init > max) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_SEMAPHORE);
    tt_sms(o)->count = init; tt_sms(o)->max = max;
    return create_named(o, name, TT_OBJ_SEMAPHORE, sa);
}
static WINAPI HANDLE tt_CreateSemaphoreW(void *sa, LONG init, LONG max, LPCWSTR name) { char *n = tt_w2u(name, -1); HANDLE h = tt_CreateSemaphoreA(sa, init, max, n); free(n); return h; }
static WINAPI HANDLE tt_CreateSemaphoreExW(void *sa, LONG init, LONG max, LPCWSTR name, DWORD f, DWORD a) { (void)f; (void)a; return tt_CreateSemaphoreW(sa, init, max, name); }
static WINAPI BOOL tt_ReleaseSemaphore(HANDLE h, LONG n, LONG *prev)
{
    tt::Ref o = tt::handle(h, TT_OBJ_SEMAPHORE);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BOOL ok = TRUE;
    pthread_mutex_lock(&tt_sync_lock);
    tt_shobj_lock(o.get());
    if (prev) *prev = tt_sms(o)->count;
    if (n <= 0 || tt_sms(o)->count + n > tt_sms(o)->max) { ok = FALSE; tt_set_last_error(ERROR_TOO_MANY_POSTS); }
    else tt_sms(o)->count += n;
    tt_shobj_unlock(o.get());
    if (ok) tt_signal_object_locked(o.get());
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
        tt_event_set_locked(ta->o);
        pthread_mutex_unlock(&tt_sync_lock);
        if (ta->period <= 0) break;
        ts.tv_sec = ta->period / 1000; ts.tv_nsec = (ta->period % 1000) * 1000000L;
        nanosleep(&ts, NULL);
    }
    tt_object_release(ta->o); free(ta);
    return NULL;
}
static WINAPI HANDLE tt_CreateWaitableTimerW(void *sa, BOOL manual, LPCWSTR name)
{ (void)sa; (void)name; tt_object *o = tt_object_new(TT_OBJ_EVENT); tt_evs(o)->manual = manual; return tt_handle_alloc(o); }
static WINAPI HANDLE tt_CreateWaitableTimerExW(void *sa, LPCWSTR name, DWORD flags, DWORD access)
{ (void)access; return tt_CreateWaitableTimerW(sa, flags & 1, name); }
static WINAPI HANDLE tt_CreateWaitableTimerA(void *sa, BOOL manual, LPCSTR name)
{ WCHAR *w = name ? tt_u2w(name, -1) : NULL; HANDLE h = tt_CreateWaitableTimerW(sa, manual, w); free(w); return h; }
static WINAPI HANDLE tt_CreateWaitableTimerExA(void *sa, LPCSTR name, DWORD flags, DWORD access)
{ (void)access; return tt_CreateWaitableTimerA(sa, flags & 1, name); }
static WINAPI BOOL tt_SetWaitableTimer(HANDLE h, const LONGLONG *due, LONG period, void *cb, void *arg, BOOL resume)
{
    (void)cb; (void)arg; (void)resume;
    tt_object *o = tt_handle_get(h, TT_OBJ_EVENT);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&tt_sync_lock); tt_evs(o)->signaled = false; pthread_mutex_unlock(&tt_sync_lock);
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

static inline DWORD cur_tid(void) { return (DWORD)*(ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)); }

static WINAPI void tt_InitializeCriticalSection(CRITICAL_SECTION *cs)
{
    memset(cs, 0, sizeof *cs); cs->LockCount = -1; cs->DebugInfo = (void *)(LONG_PTR)-1; cs->SpinCount = 4000;
}
static WINAPI BOOL tt_InitializeCriticalSectionAndSpinCount(CRITICAL_SECTION *cs, DWORD spin) { tt_InitializeCriticalSection(cs); cs->SpinCount = spin; return TRUE; }
/* RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO: a real RTL_CRITICAL_SECTION_DEBUG block (Wine's DLLs name
 * their locks through DebugInfo->Spare[0]). Ours carry a tag so DeleteCriticalSection frees only them. */
#define CS_DEBUG_TAG 0x5454435344424755ull   /* "UGBDSCTT" */
static WINAPI BOOL tt_InitializeCriticalSectionEx(CRITICAL_SECTION *cs, DWORD spin, DWORD flags)
{
    tt_InitializeCriticalSectionAndSpinCount(cs, spin ? spin & 0x00FFFFFF : 4000);
    if (flags & 0x10000000) {
        uint64_t *d = (uint64_t *)calloc(1, 64 + 8);
        if (d) { ((void **)d)[1] = cs; d[8] = CS_DEBUG_TAG; cs->DebugInfo = d; }   /* CriticalSection at offset sizeof(void *) */
    }
    return TRUE;
}
static WINAPI void tt_DeleteCriticalSection(CRITICAL_SECTION *cs)
{
    if (!cs) return;
    uint64_t *d = (uint64_t *)cs->DebugInfo;
    if (d && d != (uint64_t *)(LONG_PTR)-1 && ((void **)d)[1] == cs && d[8] == CS_DEBUG_TAG) { d[8] = 0; free(d); }
    cs->DebugInfo = NULL; cs->LockCount = -1; cs->RecursionCount = 0; cs->OwningThread = NULL;
}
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
/* the calling thread owns the section */
static WINAPI BOOL tt_RtlIsCriticalSectionLockedByThread(CRITICAL_SECTION *cs)
{ return cs && cs->RecursionCount > 0 && (DWORD)(uintptr_t)cs->OwningThread == cur_tid(); }
static WINAPI BOOL tt_RtlIsCriticalSectionLocked(CRITICAL_SECTION *cs) { return cs && cs->RecursionCount > 0; }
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
static inline uint32_t *bucket(const volatile void *a) { uint64_t x = (uintptr_t)a; x ^= x >> 17; x *= 0x9E3779B97F4A7C15ull; return &addr_buckets[x >> 56]; }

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
/* fibers: each has its own FLS values; SwitchToFiber swaps the thread's pointer */
void **tt_fls_swap(void **values) { void **old = fls_values; fls_values = values; return old; }
void tt_fls_destroy(void **values)
{
    for (int i = 1; i < FLS_MAX; i++) if (values[i] && fls_cbs[i]) { void *v = values[i]; values[i] = NULL; fls_cbs[i](v); }
    free(values);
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
/* Windows layouts. x64: 16 bytes { Alignment = depth(16) | sequence(48), Region = first entry },
 * updated with cmpxchg16b (-mcx16). x86: 8 bytes { Next, Depth(16), Sequence(16) }, cmpxchg8b. */
#ifdef __x86_64__
typedef union { struct { ULONGLONG Alignment, Region; } s; unsigned __int128 v; } __attribute__((aligned(16))) SLIST_HEADER;
typedef unsigned __int128 slist_raw;
static inline SLIST_ENTRY *raw_first(slist_raw v) { return (SLIST_ENTRY *)(uintptr_t)(uint64_t)(v >> 64); }
static inline uint32_t raw_depth(slist_raw v) { return (uint32_t)(v & 0xFFFF); }
static inline uint64_t raw_seq(slist_raw v) { return (uint64_t)v >> 16; }
static inline slist_raw raw_make(SLIST_ENTRY *f, uint32_t depth, uint64_t seq)
{ return ((slist_raw)(uintptr_t)f << 64) | (uint64_t)((depth & 0xFFFF) | (seq << 16)); }
/* a torn initial read is caught by the CAS */
static inline slist_raw raw_load(SLIST_HEADER *h)
{ SLIST_HEADER r; r.s.Alignment = ((volatile SLIST_HEADER *)h)->s.Alignment; r.s.Region = ((volatile SLIST_HEADER *)h)->s.Region; return r.v; }
#else
typedef union { struct { SLIST_ENTRY *Next; WORD Depth, Sequence; } s; uint64_t v; } __attribute__((aligned(8))) SLIST_HEADER;
typedef uint64_t slist_raw;
static inline SLIST_ENTRY *raw_first(slist_raw v) { return (SLIST_ENTRY *)(uintptr_t)(uint32_t)v; }
static inline uint32_t raw_depth(slist_raw v) { return (uint32_t)(v >> 32) & 0xFFFF; }
static inline uint64_t raw_seq(slist_raw v) { return v >> 48; }
static inline slist_raw raw_make(SLIST_ENTRY *f, uint32_t depth, uint64_t seq)
{ return (uint64_t)(uintptr_t)f | (uint64_t)(depth & 0xFFFF) << 32 | (seq & 0xFFFF) << 48; }
static inline slist_raw raw_load(SLIST_HEADER *h) { return __atomic_load_n(&h->v, __ATOMIC_ACQUIRE); }
#endif
static inline bool raw_cas(SLIST_HEADER *h, slist_raw *expected, slist_raw desired)
{
    slist_raw old = __sync_val_compare_and_swap(&h->v, *expected, desired);
    if (old == *expected) return true;
    *expected = old;
    return false;
}
static WINAPI void tt_InitializeSListHead(SLIST_HEADER *h) { h->v = 0; }
static WINAPI SLIST_ENTRY *tt_InterlockedPushEntrySList(SLIST_HEADER *h, SLIST_ENTRY *e)
{
    slist_raw o = raw_load(h);
    do e->Next = raw_first(o);
    while (!raw_cas(h, &o, raw_make(e, raw_depth(o) + 1, raw_seq(o) + 1)));
    return raw_first(o);
}
static WINAPI SLIST_ENTRY *tt_InterlockedPopEntrySList(SLIST_HEADER *h)
{
    slist_raw o = raw_load(h);
    SLIST_ENTRY *first;
    do {
        first = raw_first(o);
        if (!first) return NULL;
    } while (!raw_cas(h, &o, raw_make(first->Next, raw_depth(o) - 1, raw_seq(o) + 1)));
    return first;
}
static WINAPI SLIST_ENTRY *tt_InterlockedFlushSList(SLIST_HEADER *h)
{
    slist_raw o = raw_load(h);
    while (!raw_cas(h, &o, raw_make(NULL, 0, raw_seq(o) + 1))) {}
    return raw_first(o);
}
static WINAPI USHORT tt_QueryDepthSList(SLIST_HEADER *h) { return (USHORT)raw_depth(raw_load(h)); }

TT_EXPORTS("kernel32", sync,
    TT_X(CloseHandle), TT_X(DuplicateHandle), TT_X(GetHandleInformation), TT_X(SetHandleInformation),
    TT_X(WaitForSingleObject), TT_X(WaitForSingleObjectEx), TT_X(WaitForMultipleObjects), TT_X(WaitForMultipleObjectsEx),
    TT_X(SignalObjectAndWait), TT_X(QueueUserAPC), TT_X(Sleep), TT_X(SleepEx), TT_X(NtDelayExecution),
    TT_X(CreateEventA), TT_X(CreateEventW), TT_X(CreateEventExA), TT_X(CreateEventExW), TT_X(OpenEventA), TT_X(OpenEventW),
    TT_X(SetEvent), TT_X(ResetEvent), TT_X(PulseEvent),
    TT_X(CreateMutexA), TT_X(CreateMutexW), TT_X(CreateMutexExW), TT_X(OpenMutexW), TT_X(OpenMutexA), TT_X(OpenSemaphoreA), TT_X(OpenSemaphoreW), TT_X(ReleaseMutex),
    TT_X(CreateSemaphoreA), TT_X(CreateSemaphoreW), TT_X(CreateSemaphoreExW), TT_X(ReleaseSemaphore),
    TT_X(CreateWaitableTimerW), TT_X(CreateWaitableTimerExW), TT_X(CreateWaitableTimerA), TT_X(CreateWaitableTimerExA), TT_X(SetWaitableTimer), TT_X(SetWaitableTimerEx), TT_X(CancelWaitableTimer),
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
    TT_X(RtlIsCriticalSectionLockedByThread), TT_X(RtlIsCriticalSectionLocked),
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
