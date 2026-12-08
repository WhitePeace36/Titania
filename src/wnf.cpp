/*
 * Windows Notification Facility (ntdll NtQueryWnfStateData, RtlSubscribeWnfStateChangeNotification):
 * named session states that system components publish and programs read or watch.
 *
 * Titania publishes one: the foreground window's process id (WNF_SHEL state 15, a DWORD), which the shell
 * keeps on Windows and which GameInput's service (GameInputRedistService, src/redist.cpp entry "gameinput")
 * reads to deliver input only to the foreground process (GameInputDefaultFocusPolicy): with no foreground
 * process it blocks every client. user32 publishes it when a window of the process is activated (the
 * compositor's keyboard focus; ShowWindow/SetForegroundWindow without a compositor) and clears it when that
 * ends. It is session-wide: a session table (tt_session_shm_name "wnf") holding one 64-bit word, change stamp
 * << 32 | pid, and a futex sequence that every change bumps. A pid that is gone reads as 0.
 *
 * Every other state is one that was never written: no data, change stamp 0, and a subscription that never
 * fires. Callbacks run on one Titania thread per process (a Windows thread, as ntdll's WNF worker), in
 * order, after the subscription's stamp: a state changed before the subscription is delivered at once.
 * NtQueryWnfStateNameInformation answers for these names; NtUpdateWnfStateData writes none (no program may).
 */
#include "titania.h"
#include "xwindow.h"
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace {
typedef int32_t NTSTATUS_;
const NTSTATUS_ ST_SUCCESS = 0, ST_INVALID_PARAMETER = (NTSTATUS_)0xC000000D, ST_NO_MEMORY = (NTSTATUS_)0xC0000017,
                ST_BUFFER_TOO_SMALL = (NTSTATUS_)0xC0000023;
const uint64_t WNF_SHEL_FOREGROUND = 0x0D83063EA3BC7875ull;   /* WNF_SHEL, sequence 15: the foreground process id */

struct page { uint32_t magic, seq, cookie, pad; uint64_t fg; };
static_assert(sizeof(page) == 24 && offsetof(page, fg) == 16, "one layout for 32- and 64-bit processes");
const uint32_t MAGIC = 0x666e7754u;   /* 'Twnf' */
page *shared;
int shared_state;   /* 0 not tried, 1 mapped */
pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;

page *map_page()
{
    if (__atomic_load_n(&shared_state, __ATOMIC_ACQUIRE)) return shared;
    tt::ScopedLock l(init_lock);
    if (shared_state) return shared;
    char name[96]; uint64_t cookie = 0;
    void *p = MAP_FAILED;
    int fd = tt_session_shm_name(name, sizeof name, "wnf", &cookie) ? tt_session_shm_open(name) : -1;
    if (fd >= 0) {
        struct stat st;
        if (!fstat(fd, &st) && st.st_uid == getuid() && !(st.st_mode & 077) && ((size_t)st.st_size >= sizeof(page) || !ftruncate(fd, sizeof(page))))
            p = mmap(NULL, sizeof(page), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        close(fd);   /* (the mapping keeps it; the session flock goes with the fd: a sweep may unlink the name, never the mapping) */
    }
    if (p != MAP_FAILED) {
        /* a table of another layout (another Titania version in the session): not ours to read; a private page */
        uint32_t zero = 0;
        page *pg = (page *)p;
        if (!__atomic_compare_exchange_n(&pg->magic, &zero, MAGIC, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) && zero != MAGIC) {
            munmap(p, sizeof(page));
            p = MAP_FAILED;
        }
    }
    if (p == MAP_FAILED) p = mmap(NULL, sizeof(page), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);   /* this process's alone */
    if (p == MAP_FAILED) return nullptr;
    page *pg = (page *)p;
    uint32_t c = (uint32_t)(cookie ^ (cookie >> 32)) | 1, zero = 0;
    __atomic_compare_exchange_n(&pg->magic, &zero, MAGIC, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    uint32_t old = __atomic_load_n(&pg->cookie, __ATOMIC_ACQUIRE);
    /* a table inherited from a dead pid namespace with the same inode: its foreground pid names nobody here */
    if (old != c && __atomic_compare_exchange_n(&pg->cookie, &old, c, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        __atomic_store_n(&pg->fg, 0, __ATOMIC_RELEASE);
    shared = pg;
    __atomic_store_n(&shared_state, 1, __ATOMIC_RELEASE);
    return shared;
}

void bump(page *pg)
{
    __atomic_add_fetch(&pg->seq, 1, __ATOMIC_ACQ_REL);
    syscall(SYS_futex, &pg->seq, FUTEX_WAKE, INT32_MAX, NULL, NULL, 0);   /* (shared: other processes' watchers) */
}

/* the foreground state: stamp and pid (0 when its process is gone) */
void foreground(uint32_t *stamp, uint32_t *pid)
{
    page *pg = map_page();
    uint64_t w = pg ? __atomic_load_n(&pg->fg, __ATOMIC_ACQUIRE) : 0;
    *stamp = (uint32_t)(w >> 32);
    *pid = (uint32_t)w;
    if (*pid && *pid != (uint32_t)getpid() && !tt_pid_alive((pid_t)*pid)) *pid = 0;
}

/* ---- subscriptions ---- */
typedef NTSTATUS_ (WINAPI *wnf_callback)(uint64_t state, uint32_t stamp, const void *type, void *context, const void *buf, ULONG size);
struct sub { uint64_t state; wnf_callback cb; void *ctx; uint32_t seen; bool dead; };
pthread_mutex_t sub_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t sub_cond = PTHREAD_COND_INITIALIZER;
std::vector<sub *> *subs;
sub *running;              /* the subscription whose callback runs now */
__thread bool on_watcher; /* this thread runs them */
bool watcher_started;

DWORD WINAPI watcher(void *)
{
    page *pg = map_page();
    on_watcher = true;
    for (;;) {
        uint32_t seq = __atomic_load_n(&pg->seq, __ATOMIC_ACQUIRE);
        uint32_t stamp, pid;
        foreground(&stamp, &pid);
        pthread_mutex_lock(&sub_lock);
        for (size_t i = 0; i < subs->size(); i++) {
            sub *s = (*subs)[i];
            if (s->dead) { subs->erase(subs->begin() + (long)i--); delete s; continue; }
            if (s->state != WNF_SHEL_FOREGROUND || stamp == s->seen) continue;
            s->seen = stamp;
            running = s;
            pthread_mutex_unlock(&sub_lock);
            s->cb(s->state, stamp, NULL, s->ctx, &pid, sizeof pid);
            pthread_mutex_lock(&sub_lock);
            running = nullptr;
            pthread_cond_broadcast(&sub_cond);
            i = (size_t)-1;   /* the list may have changed meanwhile: from the start (seen stamps are skipped) */
        }
        pthread_mutex_unlock(&sub_lock);
        syscall(SYS_futex, &pg->seq, FUTEX_WAIT, seq, NULL, NULL, 0);
    }
    return 0;
}
} // namespace

/* user32: a window of this process became the foreground window (set) or stopped being it (clears only our pid) */
void tt_wnf_foreground(bool set)
{
    page *pg = map_page();
    if (!pg) return;
    uint32_t me = (uint32_t)getpid();
    uint64_t w = __atomic_load_n(&pg->fg, __ATOMIC_ACQUIRE);
    for (;;) {
        uint32_t pid = (uint32_t)w;
        if (set ? pid == me : pid != me) return;   /* no change */
        uint64_t n = ((w >> 32) + 1) << 32 | (set ? me : 0);
        if (__atomic_compare_exchange_n(&pg->fg, &w, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
    }
    bump(pg);
}

static WINAPI NTSTATUS_ tt_NtQueryWnfStateData(const uint64_t *state, const void *type, const void *scope, ULONG *stamp, void *buf, ULONG *size)
{
    (void)type; (void)scope;
    if (!state || !stamp || !size) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (!tt_probe_write_range(stamp, sizeof *stamp, &pst)) return (NTSTATUS_)pst;
    if (!tt_probe_write_range(size, sizeof *size, &pst)) return (NTSTATUS_)pst;
    ULONG have = 0;
    memcpy(&have, size, sizeof have);
    if (buf && have && !tt_probe_write_range(buf, have, &pst)) return (NTSTATUS_)pst;
    if ((uint64_t)state_val != WNF_SHEL_FOREGROUND) {
        ULONG z = 0;
        memcpy(stamp, &z, sizeof z);
        memcpy(size, &z, sizeof z);
        return ST_SUCCESS;
    }
    uint32_t st, pid;
    foreground(&st, &pid);
    memcpy(stamp, &st, sizeof st);
    if (!st) { ULONG z = 0; memcpy(size, &z, sizeof z); return ST_SUCCESS; }   /* never written */
    ULONG need = sizeof pid;
    memcpy(size, &need, sizeof need);
    if (have < sizeof pid || !buf) return ST_BUFFER_TOO_SMALL;
    memcpy(buf, &pid, sizeof pid);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_RtlSubscribeWnfStateChangeNotification(void **out, uint64_t state, ULONG stamp, void *callback, void *context,
                                                                  const void *type, ULONG group, ULONG flags)
{
    (void)type; (void)group; (void)flags;
    if (!out || !callback) return ST_INVALID_PARAMETER;
    sub *s = new sub{ state, (wnf_callback)callback, context, stamp, false };
    pthread_mutex_lock(&sub_lock);
    if (!subs) subs = new std::vector<sub *>;
    subs->push_back(s);
    bool start = state == WNF_SHEL_FOREGROUND && !watcher_started;
    if (start) watcher_started = true;
    pthread_mutex_unlock(&sub_lock);
    if (start) {
        typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        ct_t ct = (ct_t)tt_builtin_lookup("kernel32", "CreateThread");
        HANDLE t = ct ? ct(NULL, 64 << 10, watcher, NULL, 0, NULL) : NULL;
        if (!t) {
            pthread_mutex_lock(&sub_lock);
            watcher_started = false;
            for (auto it = subs->begin(); it != subs->end(); ++it) if (*it == s) { subs->erase(it); break; }
            pthread_mutex_unlock(&sub_lock);
            delete s;
            return ST_NO_MEMORY;
        }
        ((ch_t)tt_builtin_lookup("kernel32", "CloseHandle"))(t);
    } else if (state == WNF_SHEL_FOREGROUND) {
        page *pg = map_page();
        if (pg) bump(pg);   /* the watcher looks at the new subscription (a state changed before it is delivered now) */
    }
    *out = s;
    return ST_SUCCESS;
}

/* the callback does not run after this returns (it may be running now on the watcher: waited for, unless
 * this is that callback) */
static WINAPI NTSTATUS_ tt_RtlUnsubscribeWnfNotificationWaitForCompletion(void *p)
{
    sub *s = (sub *)p;
    if (!s) return ST_INVALID_PARAMETER;
    pthread_mutex_lock(&sub_lock);
    s->dead = true;
    while (running == s && !on_watcher) pthread_cond_wait(&sub_cond, &sub_lock);
    if (s->state != WNF_SHEL_FOREGROUND) {   /* never on the watcher's list walk: freed now */
        for (size_t i = 0; i < subs->size(); i++) if ((*subs)[i] == s) { subs->erase(subs->begin() + (long)i); break; }
        delete s;
    }
    pthread_mutex_unlock(&sub_lock);
    return ST_SUCCESS;
}
static WINAPI NTSTATUS_ tt_RtlUnsubscribeWnfStateChangeNotification(void *s) { return tt_RtlUnsubscribeWnfNotificationWaitForCompletion(s); }

namespace {
const NTSTATUS_ ST_INVALID_INFO_CLASS = (NTSTATUS_)0xC0000003, ST_INFO_LENGTH_MISMATCH = (NTSTATUS_)0xC0000004,
                ST_ACCESS_DENIED = (NTSTATUS_)0xC0000022, ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS_)0xC0000034;
const uint64_t WNF_NAME_XOR = 0x41C64E6DA3BC0074ull;   /* a state name is its fields XORed with this */
/* the name's lifetime (bits 4-5 of the decoded name): 0 well known (registered by Windows), 1 permanent,
 * 2 persistent, 3 temporary (made by NtCreateWnfStateName) */
unsigned name_lifetime(uint64_t state) { return (unsigned)((state ^ WNF_NAME_XOR) >> 4 & 3); }
bool has_subscriber(uint64_t state)
{
    pthread_mutex_lock(&sub_lock);
    bool any = false;
    if (subs) for (sub *s : *subs) if (!s->dead && s->state == state) { any = true; break; }
    pthread_mutex_unlock(&sub_lock);
    return any;
}
} // namespace

/* NtQueryWnfStateNameInformation: WnfInfoStateNameExist (0), WnfInfoSubscribersPresent (1), WnfInfoIsQuiescent (2),
 * each a ULONG. The one state Titania keeps (the foreground process) exists; every other name was never registered.
 * Subscribers are this process's (the session's other processes keep their own). */
static WINAPI NTSTATUS_ tt_NtQueryWnfStateNameInformation(const uint64_t *state, ULONG cls, const void *scope, void *buf, ULONG len)
{
    (void)scope;
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (cls > 2) return ST_INVALID_INFO_CLASS;
    if (len != sizeof(ULONG)) return ST_INFO_LENGTH_MISMATCH;
    if (!tt_probe_write_range(buf, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    bool known = (uint64_t)state_val == WNF_SHEL_FOREGROUND;
    ULONG v = 0;
    if (cls == 0) v = known;
    else if (!known) return ST_OBJECT_NAME_NOT_FOUND;
    else if (cls == 1) v = has_subscriber((uint64_t)state_val);
    else v = 1;   /* quiescent: the watcher delivers each change before it waits again */
    memcpy(buf, &v, sizeof v);
    return ST_SUCCESS;
}
/* NtUpdateWnfStateData: Titania lets programs write no state. The foreground process is the shell's (its descriptor
 * grants programs no write); a well-known name Titania does not publish is still Windows' own (no write either);
 * a permanent, persistent or temporary name was never created here (NtCreateWnfStateName). */
static WINAPI NTSTATUS_ tt_NtUpdateWnfStateData(const uint64_t *state, const void *buf, ULONG len, const void *type,
                                                 const void *scope, ULONG match_stamp, ULONG check_stamp)
{
    (void)scope; (void)match_stamp; (void)check_stamp;
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (len > 4096 /* WNF_MAXIMUM_DATA_SIZE */) return ST_INVALID_PARAMETER;
    if (len && !tt_probe_read_range(buf, len, &pst)) return (NTSTATUS_)pst;
    if (type && !tt_probe_read_range(type, 16 /* WNF_TYPE_ID: a GUID */, &pst)) return (NTSTATUS_)pst;
    if ((uint64_t)state_val == WNF_SHEL_FOREGROUND || name_lifetime((uint64_t)state_val) == 0) return ST_ACCESS_DENIED;
    return ST_OBJECT_NAME_NOT_FOUND;
}

TT_EXPORTS("ntdll", wnf, TT_X(NtQueryWnfStateData), { "ZwQueryWnfStateData", (void *)tt_NtQueryWnfStateData },
           TT_X(NtQueryWnfStateNameInformation), { "ZwQueryWnfStateNameInformation", (void *)tt_NtQueryWnfStateNameInformation },
           TT_X(NtUpdateWnfStateData), { "ZwUpdateWnfStateData", (void *)tt_NtUpdateWnfStateData },
           TT_X(RtlSubscribeWnfStateChangeNotification), TT_X(RtlUnsubscribeWnfNotificationWaitForCompletion),
           TT_X(RtlUnsubscribeWnfStateChangeNotification))
