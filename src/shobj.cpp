/*
 * Kernel objects shared between Titania processes (there is no wineserver).
 *
 * An event, mutex, semaphore or waitable timer that another process can reach keeps its state in a page:
 *   - a memfd for an unnamed object inherited by a child (CreateProcess passes the fd)
 *   - a file in $XDG_RUNTIME_DIR/titania-<prefix hash>-<pid namespace>/ for a named object (tids and pids in the
 *     pages are the namespace's)
 * The page holds a lock (state changes), the state itself (same layout as the process-local tt_*_state) and a
 * futex word bumped on every change. The 64- and the 32-bit runtime share pages, so the layout has fixed-size
 * fields only (titania.h) and the lock is a futex word, not a pthread mutex (whose size and field order
 * differ between i386 and x86-64): 0 or the owner's tid, taken and released with one compare-and-swap when
 * nobody waits (see "the page lock" below for a holder that dies). Relay threads wait on the
 * futex words of all the process's shared objects (futex_waitv, one thread per 31 objects) and
 * wake the local waiters, so tt_wait needs no cross-process waiter lists.
 *
 * Named objects: every process holding one keeps a shared flock on its file. A file nobody holds
 * (left behind by a crash) is recognised by a successful exclusive lock and reinitialised, so
 * single-instance checks (CreateMutex + ERROR_ALREADY_EXISTS) stay right after crashes. The last
 * holder removes the file, and every process that comes to use named objects removes once what ended processes left
 * (names_sweep). Named sections (CreateFileMapping with a name, pagefile- or file-backed) use the
 * same directory and rules ("named sections" below).
 */
#include "titania.h"
#include "util/nested_suspend.h"
#include "util/handle_rights.h"
#include "security_internal.h"
#include "util/sa_copy.h"
#include "util/fd_pass.h"
#include "util/flock_ns.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/keep_errno.h"
#include "util/named_object.h"
#include "util/open_eintr.h"
#include "util/random.h"
#include "util/run_dir.h"
#include "util/rwlock.h"
#include "util/sd_tail.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <limits.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <unordered_set>
#include <vector>
#include "util/fnv1a.h"

extern void tt_obj_wake(tt_object *o);   /* sync.cpp: run the wake logic for this process's waiters */
uint64_t tt_pidns_id(void);              /* hbroker.cpp */


namespace {
/* the page layout's version: "TSBJ" held a pthread mutex (another layout per architecture), "TSB2" a futex word.
 * A runtime that finds another version opens nothing (ERROR_INVALID_HANDLE, an inherited handle is dropped),
 * never another layout's words. */
constexpr uint32_t PAGE_MAGIC = 0x35425354;   /* "TSB5": TSB4 + Timer2 is_ir_timer & period_ns */
constexpr size_t PAGE_SIZE_ = 4096;
static_assert(sizeof(tt_shared_page) <= PAGE_SIZE_, "shared page");

/* ---- relay ----
 * futex_waitv takes at most 128 words, and every call queues all of them again (on the test VM ~0.25 us per
 * shared word, 25-50 us per wake for a full list of 128): so the registered objects live in groups of 31, each
 * with its own relay thread (started with the group's first object; a process with few shared objects has
 * one), and a wake costs ~10 us. With 32 relays the groups fill up to 127 (the hard limit: 127 objects and the
 * control word) before another relay starts, so 10000 objects need 80 threads, not 323. A wake names the word
 * that ended the wait: the relay looks at that object only. It rescans its group only when the group changed
 * or the wait could not start because a word had changed meanwhile. A registration never moves to another
 * group. */
constexpr unsigned GROUP_SOFT = 31, GROUP_HARD = 127, SOFT_RELAYS = 32;
constexpr size_t RELAY_STACK = 64 << 10;   /* on top of the static TLS glibc carves from it (x86-64: ~50 KB) */
struct futex_waitv_ { uint64_t val, uaddr; uint32_t flags, reserved; };   /* the same layout for 32-bit processes */
constexpr uint32_t FUTEX2_SIZE_U32_ = 0x02, FUTEX2_PRIVATE_ = 128;

struct reg_entry { tt_object *o; tt_shobj *s; uint32_t last_seq; };
struct reg_group {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t ctl = 0;         /* bumped when the set changes (private futex) */
    unsigned n = 0;           /* grows only under groups_lock (and lock), shrinks under lock */
    bool running = false;     /* its relay thread started (under groups_lock) */
    reg_entry e[GROUP_HARD];
    futex_waitv_ relay_w[GROUP_HARD + 1];   /* owned exclusively by this group's relay_main thread */
    tt_object *relay_fire[GROUP_HARD];
};
pthread_mutex_t groups_lock = PTHREAD_MUTEX_INITIALIZER;   /* taken before a group's lock */
std::vector<reg_group *> *groups;   /* never destroyed: no static destructor at exit while relays run */
unsigned groups_unstarted;          /* groups whose relay could not start (retried on the next registration) */
int relay_starts_left = -1;         /* test hook (TITANIA_TEST_HOOKS=1, TT_TEST_RELAY_STARTS=n): later thread starts fail */
uint64_t next_local_id;

void *relay_main(void *arg)
{
    reg_group *g = (reg_group *)arg;
    pthread_setname_np(pthread_self(), "tt-shobj-relay");
    futex_waitv_ *w = g->relay_w;
    tt_object **fire = g->relay_fire;
    uint32_t ctl_seen = 0;
    unsigned nw = 0;
    long r = -1;              /* the first pass builds the list */
    for (;;) {
        unsigned nf = 0;
        {
            tt::ScopedLock l(g->lock);
            auto take = [&](reg_entry &e) {
                uint32_t s = __atomic_load_n(&e.s->p->seq, __ATOMIC_ACQUIRE);
                if (s == e.last_seq) return;
                e.last_seq = s;
                int rf = __atomic_load_n(&e.o->refs, __ATOMIC_ACQUIRE);   /* skip objects being destroyed */
                while (rf > 0 && !__atomic_compare_exchange_n(&e.o->refs, &rf, rf + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                if (rf > 0) fire[nf++] = e.o;
            };
            uint32_t ctl = __atomic_load_n(&g->ctl, __ATOMIC_ACQUIRE);
            if (r > 0 && ctl == ctl_seen) {   /* word r: its object only */
                reg_entry &e = g->e[r - 1];
                take(e);
                w[r].val = e.last_seq;
            } else {                          /* the group changed, or a word changed before the wait began */
                ctl_seen = ctl;
                w[0] = { ctl, (uint64_t)(uintptr_t)&g->ctl, FUTEX2_SIZE_U32_ | FUTEX2_PRIVATE_, 0 };
                nw = 1 + g->n;
                for (unsigned i = 0; i < g->n; i++) {
                    take(g->e[i]);
                    w[1 + i] = { g->e[i].last_seq, (uint64_t)(uintptr_t)&g->e[i].s->p->seq, FUTEX2_SIZE_U32_, 0 };
                }
            }
        }
        for (unsigned i = 0; i < nf; i++) {
            tt_obj_wake(fire[i]);
            tt_object_release(fire[i]);
        }
        /* no timeout: every object of the group is in the list (a timespec here would also need the 64-bit layout) */
        r = syscall(SYS_futex_waitv, w, nw, 0, NULL, CLOCK_MONOTONIC);
    }
    return NULL;
}
/* all signals blocked: process-directed signals go to Windows threads, never to a relay */
size_t static_tls;   /* the PT_TLS sizes of the objects loaded at start (under groups_lock) */
int add_tls(struct dl_phdr_info *info, size_t, void *)
{
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_TLS) static_tls += info->dlpi_phdr[i].p_memsz + info->dlpi_phdr[i].p_align;
    return 0;
}
bool start_relay(reg_group *g)
{
    if (!static_tls) { dl_iterate_phdr(add_tls, NULL); static_tls += 1; }
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, (RELAY_STACK + static_tls + 4095) & ~(size_t)4095);
    sigset_t all, old; sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    int r = relay_starts_left == 0 ? EAGAIN : pthread_create(&th, &a, relay_main, g);
    if (!r && relay_starts_left > 0) relay_starts_left--;
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    pthread_attr_destroy(&a);
    return g->running = r == 0;
}
reg_group *find_group(unsigned cap, bool running)
{
    for (reg_group *c : *groups)   /* n only grows under groups_lock */
        if (c->running == running && __atomic_load_n(&c->n, __ATOMIC_RELAXED) < cap) return c;
    return NULL;
}
bool reg_add(tt_object *o, tt_shobj *s)
{
    tt::ScopedLock gl(groups_lock);
    if (!groups) {
        groups = new (std::nothrow) std::vector<reg_group *>;
        if (!groups) return false;
        const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TT_TEST_RELAY_STARTS");
        if (h && h[0] == '1' && n) relay_starts_left = atoi(n);
    }
    if (groups_unstarted)
        for (reg_group *c : *groups) if (!c->running && start_relay(c)) groups_unstarted--;
    reg_group *g = find_group(groups->size() < SOFT_RELAYS ? GROUP_SOFT : GROUP_HARD, true);
    if (!g) {
        g = tt::try_vec_grow(*groups, groups->size() + 1) ? new (std::nothrow) reg_group : nullptr;
        if (!g) {
            g = find_group(GROUP_HARD, true);
            if (!g) g = find_group(GROUP_HARD, false);
            if (!g) return false;
        } else if (start_relay(g)) groups->push_back(g);
        else {   /* no thread: share a running relay up to the hard limit rather than leave the object unwatched */
            reg_group *c = find_group(GROUP_HARD, true);
            if (!c) c = find_group(GROUP_HARD, false);   /* every relay full: watched once a thread starts */
            if (c) delete g, g = c;
            else { groups->push_back(g); groups_unstarted++; }
        }
    }
    uint32_t prev_refs = 0;
    {
        tt::ScopedLock l(g->lock);
        unsigned i = g->n;
        g->e[i] = { o, s, __atomic_load_n(&s->p->seq, __ATOMIC_ACQUIRE) };
        prev_refs = __atomic_fetch_add(&s->p->tm_pad, 1u, __ATOMIC_SEQ_CST);
        if (prev_refs == 1u && o->type == TT_OBJ_MUTEX) {
            uint32_t ps = __atomic_fetch_add(&s->p->seq, 1, __ATOMIC_RELEASE);
            if (g->e[i].last_seq == ps) g->e[i].last_seq = ps + 1;
        }
        __atomic_store_n(&s->group, g, __ATOMIC_RELEASE); s->slot = i;
        __atomic_store_n(&g->n, i + 1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g->ctl, 1, __ATOMIC_RELEASE);
    }
    if (prev_refs == 1u && o->type == TT_OBJ_MUTEX)
        syscall(SYS_futex, &s->p->seq, FUTEX_WAKE, 0x7FFFFFFF, NULL, NULL, 0);
    syscall(SYS_futex, &g->ctl, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);   /* after the lock: the relay takes it first (a group is never freed) */
    return true;
}
void reg_remove(tt_shobj *s)
{
    reg_group *g = (reg_group *)s->group;
    if (!g) return;
    tt::ScopedLock l(g->lock);
    unsigned i = s->slot, last = g->n - 1;
    if (i != last) { g->e[i] = g->e[last]; g->e[i].s->slot = i; }   /* (entries carry the tt_shobj: o->sh may already be NULL) */
    __atomic_store_n(&g->n, last, __ATOMIC_RELAXED);
    s->group = NULL;
    __atomic_add_fetch(&g->ctl, 1, __ATOMIC_RELEASE);   /* no wake: the relay makes its list anew when it wakes the next time */
}

/* ---- pages ---- */
void init_page(tt_shared_page *p, int type, const tt_object *init)
{
    memset(p, 0, sizeof *p);
    p->type = (uint32_t)type;
    if (init) {
        if (type == TT_OBJ_EVENT) p->ev = init->u.event;
        else if (type == TT_OBJ_MUTEX) p->mx = init->u.mutex;
        else if (type == TT_OBJ_SEMAPHORE) p->sem = init->u.sem;
        else if (type == TT_OBJ_TIMER) {
            p->tm = init->u.timer.st;
            p->tm_period_ns = init->u.timer.period_ns;
            p->tm_is_ir_timer = init->u.timer.is_ir_timer ? 1u : 0u;
        }
    }
    __atomic_store_n(&p->magic, PAGE_MAGIC, __ATOMIC_RELEASE);
}
uint64_t file_id(int fd)
{
    struct stat st;
    if (fstat(fd, &st)) return ++next_local_id;
    return ((uint64_t)st.st_dev << 40) ^ (uint64_t)st.st_ino;
}
tt_object *wrap(int fd, tt_shared_page *p, const char *path)   /* the caller holds the liveness token */
{
    tt_object *o = tt_object_new((int)p->type);
    if (!o) return NULL;   /* out of memory: fd and p stay the caller's */
    char *pdup = path ? strdup(path) : NULL;
    if (path && !pdup) { tt_object_release(o); return NULL; }
    tt_shobj *sh = new (std::nothrow) tt_shobj{ p, fd, pdup, file_id(fd) };
    if (!sh) { free(pdup); tt_object_release(o); return NULL; }
    o->sh = sh;
    if (o->type == TT_OBJ_TIMER) {
        o->u.timer.is_ir_timer = p->tm_is_ir_timer != 0;
        o->u.timer.period_ns = p->tm_period_ns;
    }
    if (!reg_add(o, sh)) {
        o->sh = NULL;   /* keep fd and p the caller's when tt_object_release runs */
        free(pdup);
        delete sh;
        tt_object_release(o);
        return NULL;
    }
    if (o->type == TT_OBJ_TIMER) tt_timer_sync(o);   /* armed: due here too */
    return o;
}

/* ---- the named namespace ---- */
pthread_rwlock_t ns_dir_rwlock = PTHREAD_RWLOCK_INITIALIZER;
char ns_dir_buf[PATH_MAX];
size_t ns_dir_len = 0;
char ns_dir_real_buf[PATH_MAX];
size_t ns_dir_real_len = 0;
char ns_dir_parent_buf[PATH_MAX];
int ns_dir_fd = -1;
dev_t ns_dir_dev = 0;
ino_t ns_dir_ino = 0;
bool ns_dir_valid = false;
bool ns_dir_primary = false;
bool ns_dir_from_xdg = false;
const char *ns_dir_pfx = nullptr;
uint64_t ns_dir_pidns = 0;
char ns_dir_leaf[64];

const uid_t ns_uid = getuid();
static bool ns_parent_safe(const char *p)
{
    struct stat st;
    return p && *p && !stat(p, &st) && S_ISDIR(st.st_mode) &&
           (st.st_uid == 0 || st.st_uid == ns_uid) &&
           (!(st.st_mode & 022) || (st.st_mode & S_ISVTX));
}
static bool ns_dir_fast_ok_locked(const char *pfx, uint64_t pidns, bool verify_dir)
{
    if (!ns_dir_valid || ns_dir_pfx != pfx || ns_dir_pidns != pidns || ns_dir_fd < 0 || !ns_dir_primary) return false;
    if (!ns_dir_from_xdg) {
        const char *rt = getenv("XDG_RUNTIME_DIR");
        if (rt && *rt) return false;
    }
    if (!verify_dir) {
        struct stat st;
        return !fstat(ns_dir_fd, &st) && st.st_nlink > 0 && st.st_uid == ns_uid && !(st.st_mode & 077);
    }
    struct stat st;
    return ns_parent_safe(ns_dir_parent_buf) &&
           !lstat(ns_dir_buf, &st) && S_ISDIR(st.st_mode) &&
           st.st_uid == ns_uid && !(st.st_mode & 077) &&
           st.st_dev == ns_dir_dev && st.st_ino == ns_dir_ino;
}
/* Returns true if a valid runtime directory was resolved (copying path into dir_out if non-null);
 * *dfd_ok_out reports whether ns_dir_fd is usable for openat. Zero heap allocs under ns_dir_rwlock. */
static bool ns_dir_refresh(bool verify_dir, char *dir_out = nullptr, size_t dir_cap = 0, bool *dfd_ok_out = nullptr)
{
    const char *pfx = tt_prefix ? tt_prefix : "";
    const uint64_t pidns = tt_pidns_id();
    {
        tt::ScopedRdLock rl(ns_dir_rwlock);
        if (ns_dir_fast_ok_locked(pfx, pidns, verify_dir)) {
            if (dir_out && dir_cap) {
                size_t n = ns_dir_len < dir_cap - 1 ? ns_dir_len : dir_cap - 1;
                memcpy(dir_out, ns_dir_buf, n);
                dir_out[n] = 0;
            }
            if (dfd_ok_out) *dfd_ok_out = true;
            return true;
        }
    }
    tt::ScopedWrLock wl(ns_dir_rwlock);
    if (ns_dir_fast_ok_locked(pfx, pidns, verify_dir)) {
        if (dir_out && dir_cap) {
            size_t n = ns_dir_len < dir_cap - 1 ? ns_dir_len : dir_cap - 1;
            memcpy(dir_out, ns_dir_buf, n);
            dir_out[n] = 0;
        }
        if (dfd_ok_out) *dfd_ok_out = true;
        return true;
    }
    if (ns_dir_pfx != pfx || ns_dir_pidns != pidns || !ns_dir_leaf[0]) {
        uint64_t h = tt_fnv1a_64(pfx, strlen(pfx));
        snprintf(ns_dir_leaf, sizeof ns_dir_leaf, "titania-%08llx-%llx", (unsigned long long)(h & 0xFFFFFFFF), (unsigned long long)pidns);
    }
    char t[PATH_MAX];
    if (!tt_shared_run_dir(ns_dir_leaf, t, sizeof t)) {
        if (ns_dir_fd >= 0) { close(ns_dir_fd); ns_dir_fd = -1; }
        ns_dir_valid = false;
        ns_dir_primary = false;
        ns_dir_from_xdg = false;
        ns_dir_len = 0;
        ns_dir_buf[0] = 0;
        if (dir_out && dir_cap) dir_out[0] = 0;
        if (dfd_ok_out) *dfd_ok_out = false;
        return false;
    }
#ifdef O_PATH
    int dfd = tt_open_eintr(t, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
#else
    int dfd = tt_open_eintr(t, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
#endif
    struct stat st = {};
    if (dfd >= 0 && (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ns_uid || (st.st_mode & 077))) {
        close(dfd);
        dfd = -1;
    }
    if (ns_dir_fd >= 0) close(ns_dir_fd);
    ns_dir_fd = dfd;
    ns_dir_len = strlen(t);
    if (ns_dir_len >= sizeof ns_dir_buf) ns_dir_len = sizeof ns_dir_buf - 1;
    memcpy(ns_dir_buf, t, ns_dir_len);
    ns_dir_buf[ns_dir_len] = 0;
    ns_dir_dev = st.st_dev;
    ns_dir_ino = st.st_ino;
    const char *slash = strrchr(ns_dir_buf, '/');
    if (slash && slash > ns_dir_buf) {
        size_t plen = (size_t)(slash - ns_dir_buf);
        if (plen >= sizeof ns_dir_parent_buf) plen = sizeof ns_dir_parent_buf - 1;
        memcpy(ns_dir_parent_buf, ns_dir_buf, plen);
        ns_dir_parent_buf[plen] = 0;
    } else if (slash == ns_dir_buf) {
        ns_dir_parent_buf[0] = '/';
        ns_dir_parent_buf[1] = 0;
    } else {
        ns_dir_parent_buf[0] = 0;
    }
    const char *rt = getenv("XDG_RUNTIME_DIR");
    const bool has_xdg = (rt && *rt);
    ns_dir_from_xdg = has_xdg && !strcmp(ns_dir_parent_buf, rt);
    ns_dir_primary = ns_dir_from_xdg || !has_xdg;
    char rp[PATH_MAX];
    const char *rsrc = realpath(t, rp) ? rp : ns_dir_buf;
    ns_dir_real_len = strlen(rsrc);
    if (ns_dir_real_len >= sizeof ns_dir_real_buf) ns_dir_real_len = sizeof ns_dir_real_buf - 1;
    memcpy(ns_dir_real_buf, rsrc, ns_dir_real_len);
    ns_dir_real_buf[ns_dir_real_len] = 0;
    ns_dir_pfx = pfx;
    ns_dir_pidns = pidns;
    ns_dir_valid = (dfd >= 0);
    if (dir_out && dir_cap) {
        size_t n = ns_dir_len < dir_cap - 1 ? ns_dir_len : dir_cap - 1;
        memcpy(dir_out, ns_dir_buf, n);
        dir_out[n] = 0;
    }
    if (dfd_ok_out) *dfd_ok_out = ns_dir_valid;
    return true;
}
std::string ns_dir(void)
{
    char buf[PATH_MAX];
    if (ns_dir_refresh(true, buf, sizeof buf)) return std::string(buf);
    const char *pfx = tt_prefix ? tt_prefix : "";
    uint64_t h = tt_fnv1a_64(pfx, strlen(pfx));
    char b[64]; snprintf(b, sizeof b, "titania-%08llx-%llx", (unsigned long long)(h & 0xFFFFFFFF), (unsigned long long)tt_pidns_id());
    return "/nonexistent/" + std::string(b);
}
}
/* path (from /proc) is a file of the folder of named objects, a section's for one: nothing the program knows as a file */
bool tt_shobj_host_path(const char *path)
{
    if (ns_dir_refresh(false)) {
        tt::ScopedRdLock rl(ns_dir_rwlock);
        if (ns_dir_real_len)
            return !strncmp(path, ns_dir_real_buf, ns_dir_real_len) && path[ns_dir_real_len] == '/';
    }
    const std::string dir = ns_dir();
    const tt::Malloc<char> real(realpath(dir.c_str(), nullptr));
    const char *d = real ? real.get() : dir.c_str();
    return !strncmp(path, d, strlen(d)) && path[strlen(d)] == '/';
}
namespace {
/* the leaf of a name: what follows "Global\", "Local\" or "Session\<n>\" (its own subdirectories are checked on it) */
const char *strip_namespace(const char *n)
{
    if (!strncmp(n, "Global\\", 7)) return n + 7;
    if (!strncmp(n, "Local\\", 6)) return n + 6;
    if (!strncmp(n, "Session\\", 8)) { const char *s = strchr(n + 8, '\\'); return s ? s + 1 : n; }
    return n;
}
/* Format the escaped leaf name onto a stack buffer (zero heap allocs, byte-identical to ns_path). */
size_t ns_leaf(const char *kind, const char *name, char *out, size_t cap)
{
    static const char hex[] = "0123456789ABCDEF";
    uint64_t h = TT_FNV1A_64_OFFSET;
    const size_t klen = strlen(kind);
    h = tt_fnv1a_64_update(h, kind, klen);
    if (klen < cap) memcpy(out, kind, klen);
    size_t n = klen;
    for (const char *p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '/' || c == '%' || c == '\\') {
            char e[3] = { '%', hex[c >> 4], hex[c & 15] };
            h = tt_fnv1a_64_update(h, e, 3);
            if (n + 3 < cap) { out[n] = e[0]; out[n + 1] = e[1]; out[n + 2] = e[2]; }
            n += 3;
        } else {
            h = tt_fnv1a_64_update(h, &c, 1);
            if (n + 1 < cap) out[n] = (char)c;
            n++;
        }
    }
    if (n > 200) {
        int w = snprintf(out, cap, "%s#%016llx", kind, (unsigned long long)h);
        return w > 0 ? (size_t)w : 0;
    }
    if (n < cap) out[n] = 0;
    else if (cap) out[cap - 1] = 0;
    return n;
}
/* object names are case-sensitive; '/' and '%' are escaped, long names hashed */
std::string ns_path(const char *kind, const char *name, const std::string &dir)
{
    char leaf[256];
    size_t len = ns_leaf(kind, name, leaf, sizeof leaf);
    std::string out;
    out.reserve(dir.size() + 1 + len);
    out.append(dir);
    out.push_back('/');
    out.append(leaf, len);
    return out;
}
/* the descriptor still is the file its path names, not one its last holder unlinked meanwhile (exact: a name is
 * linked only while absent and unlinked only under a hold, and a namespace file has no other name) */
static bool ns_linked(int fd)
{
    struct stat st;
    return !fstat(fd, &st) && st.st_nlink > 0;
}
/* give up a file nobody can use: a creator's that failed (it holds the exclusive lock) or one whose creator died
 * or failed before initialising it (we hold a shared lock and no creator holds it any more). The name goes, so the
 * next comer starts afresh (bug: a waiter got the uninitialised file: ERROR_INVALID_HANDLE, a 0-byte section or
 * FILE_NOT_FOUND). The caller closes the descriptor. */
static void ns_discard_cached(int fd, const char *leaf, const char *full_path)
{
    if (ns_linked(fd)) {
        bool unlinked = false;
        if (leaf) {
            tt::ScopedRdLock rl(ns_dir_rwlock);
            if (ns_dir_fd >= 0) { unlinkat(ns_dir_fd, leaf, 0); unlinked = true; }
        }
        if (!unlinked && full_path) unlink(full_path);
    }
    while (flock(fd, LOCK_UN) < 0 && errno == EINTR) {}
}
static void ns_discard(int fd, const std::string &path)
{
    ns_discard_cached(fd, nullptr, path.c_str());
}
static int ns_create_cached(const char *leaf, bool use_cached_dfd, const char *dir)
{
    static const int delay_ms = [] { const char *h = getenv("TITANIA_TEST_HOOKS"), *d = getenv("TT_TEST_NS_CREATE_DELAY"); return h && h[0] == '1' && d ? atoi(d) : 0; }();
    int fd = -1;
    bool used_dfd = false;
    if (use_cached_dfd) {
        tt::ScopedRdLock rl(ns_dir_rwlock);
        if (ns_dir_fd >= 0) {
            fd = tt_openat_eintr(ns_dir_fd, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
            used_dfd = true;
        }
    }
    if (!used_dfd && dir && *dir) fd = tt_open_eintr(dir, O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0) {
        tt_flock_eintr_blocked(fd, LOCK_EX);
        char p[40]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
        int lr = -1;
        if (used_dfd) {
            tt::ScopedRdLock rl(ns_dir_rwlock);
            if (ns_dir_fd >= 0) lr = linkat(AT_FDCWD, p, ns_dir_fd, leaf, AT_SYMLINK_FOLLOW);
            else if (dir && *dir) {
                char fp[PATH_MAX + 260];
                snprintf(fp, sizeof fp, "%s/%s", dir, leaf);
                lr = linkat(AT_FDCWD, p, AT_FDCWD, fp, AT_SYMLINK_FOLLOW);
            }
        } else if (dir && *dir) {
            char fp[PATH_MAX + 260];
            snprintf(fp, sizeof fp, "%s/%s", dir, leaf);
            lr = linkat(AT_FDCWD, p, AT_FDCWD, fp, AT_SYMLINK_FOLLOW);
        }
        if (!lr) { if (delay_ms) usleep(delay_ms * 1000); return fd; }
        int e = errno; close(fd);
        if (e == EEXIST) { errno = e; return -1; }
    }
    /* no O_TMPFILE (or no /proc): a private name, linked */
    static unsigned seq;
    char sfx[48];   /* '%' only appears escaped in an object's name: no Open meets this one */
    snprintf(sfx, sizeof sfx, "%%tmp%ld.%u", (long)syscall(SYS_gettid), __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED));
    if (used_dfd) {
        char tmp[320];
        snprintf(tmp, sizeof tmp, "%s%s", leaf, sfx);
        {
            tt::ScopedRdLock rl(ns_dir_rwlock);
            fd = ns_dir_fd >= 0 ? tt_openat_eintr(ns_dir_fd, tmp, O_RDWR | O_CLOEXEC | O_CREAT | O_EXCL, 0600) : (errno = ENOENT, -1);
        }
        if (fd < 0) return -1;
        tt_flock_eintr_blocked(fd, LOCK_EX);
        int r = -1, e = ENOENT;
        {
            tt::ScopedRdLock rl(ns_dir_rwlock);
            if (ns_dir_fd >= 0) {
                r = linkat(ns_dir_fd, tmp, ns_dir_fd, leaf, 0);
                e = errno;
                unlinkat(ns_dir_fd, tmp, 0);
            }
        }
        if (r) { close(fd); errno = e; return -1; }
        if (delay_ms) usleep(delay_ms * 1000);
        return fd;
    }
    if (!dir || !*dir) { errno = ENOENT; return -1; }
    char path[PATH_MAX + 260], tmp[PATH_MAX + 320];
    snprintf(path, sizeof path, "%s/%s", dir, leaf);
    snprintf(tmp, sizeof tmp, "%s%s", path, sfx);
    fd = tt_open_eintr(tmp, O_RDWR | O_CLOEXEC | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    tt_flock_eintr_blocked(fd, LOCK_EX);
    int r = link(tmp, path), e = errno;
    unlink(tmp);
    if (r) { close(fd); errno = e; return -1; }
    if (delay_ms) usleep(delay_ms * 1000);
    return fd;
}
/* what a program is told when the host refuses a shared object. No more descriptors or memory (a full /dev/shm or /run is
 * memory) is not "access denied", which a single-instance check takes for a copy that runs with higher rights */
static DWORD ns_error(int e)
{
    switch (e) {
    case EMFILE: case ENFILE: return ERROR_TOO_MANY_OPEN_FILES;
    case EACCES: case EPERM: case EROFS: case ELOOP: return ERROR_ACCESS_DENIED;
    default: return ERROR_NOT_ENOUGH_MEMORY;
    }
}
/* The names of ended processes: files that nobody holds, given up as ns_open does when it meets one (bug: they stayed in memory until
 * the logout, a section with all its data). The lock decides, never a process id. Whoever opens the name meanwhile waits for our
 * exclusive lock and finds it unlinked, a creator's file is locked before it has its name. */
static void names_sweep(const std::string &dir)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    while (struct dirent *e = readdir(d)) {
        const char *n = e->d_name;
        if (!strchr("osn", n[0]) || n[1] != '.' || strstr(n, "%tmp")) continue;   /* (ns_create locks its private name only after making it) */
        int fd = tt_openat_eintr(dirfd(d), n, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) continue;
        if (!tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB)) ns_discard(fd, dir + "/" + n);
        close(fd);
    }
    closedir(d);
}
static int ns_open_cached(const char *leaf, bool use_cached_dfd, const char *dir, bool create, bool *fresh, DWORD *err, bool (*ready)(int fd))
{
    *fresh = false;
    char fb_buf[PATH_MAX + 260];
    bool fb_ready = false;
    auto full_path = [&]() -> const char * {
        if (!fb_ready && dir && *dir) {
            snprintf(fb_buf, sizeof fb_buf, "%s/%s", dir, leaf);
            fb_ready = true;
        }
        return fb_ready ? fb_buf : nullptr;
    };
    for (int attempt = 0; attempt < 10000; attempt++) {
        int fd = -1;
        if (use_cached_dfd) {
            tt::ScopedRdLock rl(ns_dir_rwlock);
            if (ns_dir_fd >= 0) fd = tt_openat_eintr(ns_dir_fd, leaf, O_RDWR | O_CLOEXEC);
            else if (full_path()) fd = tt_open_eintr(full_path(), O_RDWR | O_CLOEXEC);
            else { errno = ENOENT; fd = -1; }
        } else {
            fd = full_path() ? tt_open_eintr(full_path(), O_RDWR | O_CLOEXEC) : (errno = ENOENT, -1);
        }
        if (fd < 0 && errno == ENOENT) {
            if (!create) { *err = ERROR_FILE_NOT_FOUND; return -1; }
            fd = ns_create_cached(leaf, use_cached_dfd, dir);
            if (fd < 0 && errno == EEXIST) continue;   /* lost a race: open the winner's */
            if (fd < 0) { *err = ns_error(errno); return -1; }
            *fresh = true;
            return fd;
        }
        if (fd < 0) { *err = ns_error(errno); return -1; }
        int fr = tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB);
        if (fr == 0) {
            /* nobody holds it (a new name is locked): left over from a dead process, or its last holder is just
             * removing it. A new object gets a new file: a process may still map this one's page. */
            ns_discard_cached(fd, use_cached_dfd ? leaf : nullptr, use_cached_dfd ? nullptr : full_path()); close(fd);
            if (!create) { *err = ERROR_FILE_NOT_FOUND; return -1; }
            continue;
        }
        /* Nest nosuspend (>= 2) via tt_flock_eintr_blocked so post-syscall rax == 0 cannot park holding LOCK_SH. */
        int r = tt_flock_eintr_blocked(fd, LOCK_SH);
        if (r) { *err = ns_error(errno); close(fd); return -1; }
        /* the holder we waited for was the last one and removed the name: the object is gone, start again (bug: we
         * opened that orphan, which no later creator or opener of the name meets) */
        if (!ns_linked(fd)) { while (flock(fd, LOCK_UN) < 0 && errno == EINTR) {} close(fd); continue; }
        if (!ready(fd)) { ns_discard_cached(fd, use_cached_dfd ? leaf : nullptr, use_cached_dfd ? nullptr : full_path()); close(fd); continue; }   /* its creator died or failed */
        return fd;
    }
    *err = ERROR_ACCESS_DENIED;
    return -1;
}
int ns_open(const std::string &path, bool create, bool *fresh, DWORD *err, bool (*ready)(int fd))
{
    size_t slash = path.rfind('/');
    std::string dir = path.substr(0, slash);
    return ns_open_cached(path.c_str() + slash + 1, false, dir.c_str(), create, fresh, err, ready);
}
/* (a no-suspend region, and the exclusive hold ends here, not when the caller closes the descriptor: a thread
 * stopped by SuspendThread, or ended by TerminateThread, with that hold blocked every open of the name) */
void ns_release(int fd, const char *path)
{
    tt_nosuspend_enter();
    /* our shared hold becomes the exclusive one: we were the last holder. If another has a hold, ours is gone all the same */
    if (path && !tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB) && ns_linked(fd)) unlink(path);
    while (flock(fd, LOCK_UN) < 0 && errno == EINTR) {}
    tt_nosuspend_leave();
}
}

/* ================================================================== API */

/* ---- the page lock ----
 * The word is 0 or the owner's tid, | TT_PAGE_WAITERS once someone sleeps on it (FUTEX_WAIT/WAKE, as glibc's mutex;
 * no PI futex: its kernel state follows the tid, so a takeover would leave it naming another owner). A holder
 * that dies leaves its tid in the word: a waiter sleeps 50 ms at a time and then looks whether the owner lives
 * (owner_alive) and, if not, takes over the very word it saw (compare-and-swap, so of two lockers only one does).
 * The state words are each whole then; a change the dead owner had begun may be half done, as with the robust
 * mutex before. The tid is cached per thread (a fork child's thread forgets the parent's). */
constexpr uint32_t TT_PAGE_WAITERS = 0x80000000u, TT_PAGE_LATE = 0x40000000u, TT_PAGE_TID = 0x3FFFFFFFu;
static __thread uint32_t page_tid;
static uint32_t page_pid;
static bool page_test_hooks;   /* TITANIA_TEST_HOOKS=1, read by tt_shobj_named */
static bool test_hooks() { static const bool h = [] { const char *e = getenv("TITANIA_TEST_HOOKS"); return e && e[0] == '1'; }(); return h; }
static void page_tid_forget(void) { page_tid = 0; }
__attribute__((constructor)) static void page_tid_init(void) { pthread_atfork(NULL, NULL, page_tid_forget); }
static inline uint32_t my_tid(void)
{
    uint32_t t = page_tid;
    if (__builtin_expect(!t, 0)) page_tid = t = (uint32_t)syscall(SYS_gettid);
    return t;
}
/* Liveness: every process that uses shared pages holds a byte lock (F_OFD_SETLK) at TOKEN_BASE + pid on the
 * namespace directory's "alive" file for its lifetime (the kernel drops it with the process), as atom.cpp does.
 * A tid is its owner's if it is a thread of a process holding that byte whose pid the page names: a tid reused
 * by another program has no byte, one reused by another Titania process has another pid (lock_pid is written
 * right after the lock is taken: only a word held past three waits with another pid counts as reused). A process
 * without the byte would be judged dead by all others: it uses no shared page at all (alive_token fails). */
const off_t TOKEN_BASE = (off_t)1 << 30;
static int alive_fd = -2;   /* -2: none yet (the next shared object tries again) */
static pthread_mutex_t alive_init = PTHREAD_MUTEX_INITIALIZER;
static bool byte_lock(int fd, uint32_t pid, int cmd)
{
    struct flock fl = {};
    fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_start = TOKEN_BASE + (off_t)pid; fl.l_len = 1;
    int r;
    do r = fcntl(fd, cmd, &fl); while (r < 0 && errno == EINTR);
    if (cmd == F_OFD_GETLK) return r == 0 && fl.l_type != F_UNLCK;
    return r == 0;
}
/* before this process takes any page lock (tt_shobj_named, _attach, _promote): 0 or the error to fail with.
 * The open is retried once (EMFILE may pass as other threads close fds); without the byte there is no shared page.
 * Test hook (TITANIA_TEST_HOOKS=1, TT_TEST_NO_TOKEN=n): the first n opens fail with EMFILE. */
static int alive_open(void)
{
    static int fail_left = [] { const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TT_TEST_NO_TOKEN"); return h && h[0] == '1' && n ? atoi(n) : 0; }();
    if (fail_left > 0) { fail_left--; errno = EMFILE; return -1; }
    int fd = tt_open_eintr((ns_dir() + "/alive").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int e = errno;
        close(fd);
        errno = S_ISREG(st.st_mode) ? (e ? e : EINVAL) : EINVAL;
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    if (byte_lock(fd, page_pid, F_OFD_SETLK)) return fd;
    int e = errno; close(fd); errno = e;
    return -1;
}
static DWORD alive_token(void)
{
    if (__atomic_load_n(&alive_fd, __ATOMIC_ACQUIRE) >= 0) return 0;
    tt::KeepErrno ke;
    int fd = -1;
    int err = 0;
    bool published = false;
    {
        tt::ScopedLock l(alive_init);
        if (alive_fd >= 0) return 0;
        page_pid = (uint32_t)getpid();
        fd = alive_open();
        if (fd < 0) {
            err = errno;
            l.unlock();
            usleep(2000);
            tt::ScopedLock l2(alive_init);
            if (alive_fd >= 0) return 0;
            page_pid = (uint32_t)getpid();
            fd = alive_open();
            if (fd < 0) err = errno;
            else { __atomic_store_n(&alive_fd, fd, __ATOMIC_RELEASE); published = true; }
        } else {
            __atomic_store_n(&alive_fd, fd, __ATOMIC_RELEASE);
            published = true;
        }
    }
    if (published) {
        names_sweep(ns_dir());
        return 0;
    }
    tt_log("shobj: no liveness token (%s): no shared object\n", strerror(err));
    return err == EMFILE || err == ENFILE ? ERROR_TOO_MANY_OPEN_FILES : ERROR_NOT_ENOUGH_MEMORY;   /* (never "access denied": it says nothing about the name) */
}
static bool owner_alive(uint32_t tid, uint32_t lock_pid, bool held_long)
{
    char p[48]; snprintf(p, sizeof p, "/proc/%u/status", tid);   /* /proc/<tid> resolves for any thread of the namespace */
    int fd = tt_open_eintr(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno != ENOENT && errno != ESRCH;
    char b[512]; ssize_t n; do { n = read(fd, b, sizeof b - 1); } while (n < 0 && errno == EINTR); close(fd);
    if (n <= 0) return false;   /* exited meanwhile */
    b[n] = 0;
    const char *t = strstr(b, "\nTgid:"), *st = strstr(b, "\nState:\t");
    uint32_t tgid = t ? (uint32_t)strtoul(t + 6, NULL, 10) : 0;
    if (!tgid) return true;
    if (tgid != page_pid && !byte_lock(alive_fd, tgid, F_OFD_GETLK)) return false;   /* no Titania process of ours */
    if (st && (st[8] == 'T' || st[8] == 't')) return true;   /* stopped or traced: maybe between its CAS and lock_pid */
    return !held_long || tgid == lock_pid;
}
static inline int64_t shobj_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}
static __attribute__((noinline)) void page_lock_slow(tt_shared_page *pg, uint32_t tid)
{
    uint32_t *w = &pg->lock;
    for (int i = 0; i < 64; i++) {   /* holds are short: a little spin before sleeping */
        uint32_t cur = __atomic_load_n(w, __ATOMIC_RELAXED);
        if (cur & (TT_PAGE_WAITERS | TT_PAGE_LATE)) break;   /* don't spin-steal ahead of queued sleepers */
        if (!cur && __atomic_compare_exchange_n(w, &cur, tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
        __builtin_ia32_pause();
    }
    uint32_t suspect = 0, waits = 0;   /* the owner tid (or handoff word) being timed; >=50 ms probes in a row */
    int64_t next_check_ns = 0, wait_start_ns = 0;
    bool slept = false;
    for (;;) {
        uint32_t v = __atomic_load_n(w, __ATOMIC_RELAXED);
        if (!(v & TT_PAGE_TID)) {   /* unlocked: 0, or WAITERS|LATE handoff reserved for a woken sleeper */
            if (slept || !(v & TT_PAGE_LATE)) {
                /* (others may sleep: keep the waiters bit; clear LATE once claimed) */
                if (__atomic_compare_exchange_n(w, &v, tid | TT_PAGE_WAITERS, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
                continue;
            }
        }
        int64_t now = shobj_mono_ns();
        if (!wait_start_ns) wait_start_ns = now;
        if (v & TT_PAGE_TID) {
            /* arm LATE only after a sleeper has genuinely been starved (>= 1 ms) to avoid 16-thread convoys */
            uint32_t want = TT_PAGE_WAITERS | (slept && now - wait_start_ns >= 1000000LL ? TT_PAGE_LATE : 0u);
            if ((v & want) != want) {
                if (!__atomic_compare_exchange_n(w, &v, v | want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
                v |= want;
            }
        }
        uint32_t key = (v & TT_PAGE_TID) ? (v & TT_PAGE_TID) : v;
        if (suspect != key) {
            suspect = key;
            waits = 0;
            /* bound handoff wait to 100 us so a woken sleeper preempted/killed before claiming never stalls others */
            next_check_ns = now + ((v & TT_PAGE_TID) ? 50000000LL : 100000LL);
        }
        if (now < next_check_ns) {
            struct timespec abs = { (time_t)(next_check_ns / 1000000000LL), (long)(next_check_ns % 1000000000LL) };
#ifdef SYS_futex_time64
            long nr = sizeof(abs.tv_sec) > sizeof(long) ? SYS_futex_time64 : SYS_futex;
#else
            long nr = SYS_futex;
#endif
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
            long fr = syscall(nr, w, FUTEX_WAIT_BITSET, v, &abs, NULL, FUTEX_BITSET_MATCH_ANY);
            int ferr = errno;
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
            if (fr == 0) { slept = true; continue; }
            if (ferr != ETIMEDOUT && ferr != EINTR) continue;
            if (ferr == EINTR && shobj_mono_ns() < next_check_ns) continue;
        }
        if (__atomic_load_n(w, __ATOMIC_RELAXED) != v) continue;
        if (!(v & TT_PAGE_TID)) { slept = true; continue; }
        waits++;
        next_check_ns = shobj_mono_ns() + 50000000LL;
        bool held_long = waits >= 3;
        if (owner_alive(v & TT_PAGE_TID, pg->lock_pid, held_long)) continue;
        if (page_test_hooks) usleep(60000);   /* test hook: slow judges (the other waiters judge the same word meanwhile) */
        if (__atomic_compare_exchange_n(w, &v, tid | TT_PAGE_WAITERS, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {   /* only the word we judged */
            if (page_test_hooks) usleep(80000);   /* test hook: held while the other judges try */
            return;
        }
    }
}
/* waiters: wake one. The word is ours with the waiters bit; anything else is a lock taken from us (a bug): it is
 * reported and left to its holder (with TITANIA_TEST_HOOKS=1 the process exits 97, so a test sees it) */
static __attribute__((noinline)) void page_unlock_slow(uint32_t *w, uint32_t seen)
{
    uint32_t tid = my_tid();
    for (;;) {
        if ((seen & TT_PAGE_TID) != tid) {
            tt_log("shobj: page lock %p taken from thread %u by %u\n", (void *)w, tid, seen & TT_PAGE_TID);
            if (page_test_hooks) _exit(97);
            return;
        }
        uint32_t next = (seen & TT_PAGE_LATE) ? (TT_PAGE_WAITERS | TT_PAGE_LATE) : 0u;
        if (__atomic_compare_exchange_n(w, &seen, next, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) break;
    }
    syscall(SYS_futex, w, FUTEX_WAKE, 1, NULL, NULL, 0);
}
static __attribute__((noinline)) void page_die(int ms) { usleep((useconds_t)ms * 1000); _exit(3); }
void tt_shobj_lock(tt_object *o)
{
    if (!o->sh) return;
    tt_shared_page *pg = o->sh->p;
    uint32_t tid = my_tid(), v = 0;
    if (__builtin_expect(!__atomic_compare_exchange_n(&pg->lock, &v, tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0)) page_lock_slow(pg, tid);
    __atomic_store_n(&pg->lock_pid, page_pid, __ATOMIC_RELAXED);
    if (__builtin_expect(o->sh->die_ms, 0)) page_die(o->sh->die_ms);   /* test hook: die holding it */
}
bool tt_shobj_trylock(tt_object *o)
{
    uint32_t v = 0;   /* a dead owner's lock is taken over by the next tt_shobj_lock */
    if (!__atomic_compare_exchange_n(&o->sh->p->lock, &v, my_tid(), false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return false;
    __atomic_store_n(&o->sh->p->lock_pid, page_pid, __ATOMIC_RELAXED);
    return true;
}
void tt_shobj_unlock(tt_object *o)
{
    if (!o->sh) return;
    uint32_t *w = &o->sh->p->lock, v = my_tid();
    if (__builtin_expect(!__atomic_compare_exchange_n(w, &v, 0, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED), 0)) page_unlock_slow(w, v);
}
void tt_shobj_notify(tt_object *o)
{
    if (!o->sh) return;
    tt_shobj *s = o->sh;
    tt_shared_page *p = s->p;
    /* Skip single-process tt-shobj-relay FUTEX_WAKE storms: local waiters are already woken via wake_locked(). */
    if (__atomic_load_n(&p->tm_pad, __ATOMIC_SEQ_CST) <= 1u) return;
    uint32_t prev_seq = __atomic_fetch_add(&p->seq, 1, __ATOMIC_RELEASE);
    if (reg_group *g = (reg_group *)__atomic_load_n(&s->group, __ATOMIC_ACQUIRE)) {
        tt::ScopedLock l(g->lock);
        if (s->group == g) {
            reg_entry &e = g->e[s->slot];
            if (e.last_seq == prev_seq) e.last_seq = prev_seq + 1;
        }
    }
    syscall(SYS_futex, &p->seq, FUTEX_WAKE, 0x7FFFFFFF, NULL, NULL, 0);
}

static void *mmap_unflocked_page(int fd, bool eos_raw = false)
{
    /* H80-DLK-01: map a separate un-flocked OFD and close it immediately so vma->vm_file never
     * pins the namespace flock(LOCK_SH) OFD past exit_files() (mmput_async_fn / delayed_fput). */
    char p[40];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int mfd = tt_open_eintr(p, O_RDWR | O_CLOEXEC);
    int use_fd = mfd >= 0 ? mfd : fd;
#ifdef __x86_64__
    void *m = eos_raw
        ? (void *)syscall(SYS_mmap, (void *)nullptr, (size_t)PAGE_SIZE_, PROT_READ | PROT_WRITE, MAP_SHARED, use_fd, (off_t)0)
        : mmap(NULL, PAGE_SIZE_, PROT_READ | PROT_WRITE, MAP_SHARED, use_fd, 0);
#else
    (void)eos_raw;
    void *m = mmap(NULL, PAGE_SIZE_, PROT_READ | PROT_WRITE, MAP_SHARED, use_fd, 0);
#endif
    int e = m == MAP_FAILED ? errno : 0;
    if (mfd >= 0) close(mfd);
    if (m == MAP_FAILED) errno = e;
    return m;
}
bool tt_shobj_promote(tt_object *o)
{
    if (o->sh) return true;
    if (o->type != TT_OBJ_EVENT && o->type != TT_OBJ_MUTEX && o->type != TT_OBJ_SEMAPHORE && o->type != TT_OBJ_TIMER) return false;
    if (alive_token()) return false;
    int fd = memfd_create("titania-object", MFD_CLOEXEC);
    if (fd < 0 || !tt_fd_fill(fd, PAGE_SIZE_)) { if (fd >= 0) close(fd); return false; }
#ifdef __x86_64__
    extern bool tt_anticheat_eos_game(void);
    tt_shared_page *p = (tt_shared_page *)mmap_unflocked_page(fd, tt_anticheat_eos_game());
#else
    tt_shared_page *p = (tt_shared_page *)mmap_unflocked_page(fd);
#endif
    if (p == MAP_FAILED) { close(fd); return false; }
    init_page(p, o->type, o);
    extern bool tt_object_sd_mirror_to_page(tt_object *o, int fd, void *page);
    if (!tt_object_sd_mirror_to_page(o, fd, p)) { munmap(p, PAGE_SIZE_); close(fd); errno = ENOMEM; return false; }
    tt_shobj *sh = new (std::nothrow) tt_shobj{ p, fd, NULL, file_id(fd) };
    if (!sh) { munmap(p, PAGE_SIZE_); close(fd); return false; }
    if (!reg_add(o, sh)) {
        delete sh;
        munmap(p, PAGE_SIZE_);
        close(fd);
        return false;
    }
    __atomic_store_n(&o->sh, sh, __ATOMIC_RELEASE);
    if (o->type == TT_OBJ_MUTEX || o->type == TT_OBJ_EVENT) { extern void tt_waiters_shared(tt_object *o); tt_waiters_shared(o); }   /* sync.cpp */
    return true;
}
tt_object *tt_shobj_attach(int fd)
{
    if (alive_token()) return NULL;
#ifdef __x86_64__
    extern bool tt_anticheat_eos_game(void);
    tt_shared_page *p = (tt_shared_page *)mmap_unflocked_page(fd, tt_anticheat_eos_game());
#else
    tt_shared_page *p = (tt_shared_page *)mmap_unflocked_page(fd);
#endif
    if (p == MAP_FAILED) return NULL;
    if (__atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) != PAGE_MAGIC) { munmap(p, PAGE_SIZE_); return NULL; }
    tt_object *o = wrap(fd, p, NULL);
    if (!o) munmap(p, PAGE_SIZE_);   /* (the caller closes fd) */
    return o;
}
/* the last handle closed (sync.cpp): give up the name's hold; the page stays mapped for the references left */
void tt_shobj_unname(tt_object *o)
{
    tt_shobj *s = o->sh;
    if (char *path = __atomic_exchange_n(&s->path, (char *)NULL, __ATOMIC_ACQ_REL)) { ns_release(s->fd, path); free(path); }
}
void tt_shobj_destroy(tt_object *o)
{
    tt_shobj *s = o->sh;
    o->sh = NULL;
    reg_remove(s);
    uint32_t c = __atomic_load_n(&s->p->tm_pad, __ATOMIC_RELAXED);
    while (c > 0 && !__atomic_compare_exchange_n(&s->p->tm_pad, &c, c - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
    munmap(s->p, PAGE_SIZE_);
    if (s->path) ns_release(s->fd, s->path);
    close(s->fd);
    free(s->path);
    delete s;
}

/* the namespace file of path is in use (another kind of object holds the name): one name has one type */
static bool ns_held_cached(const char *leaf, bool use_cached_dfd, const char *dir)
{
    int fd = -1;
    if (use_cached_dfd) {
        tt::ScopedRdLock rl(ns_dir_rwlock);
        if (ns_dir_fd >= 0) fd = tt_openat_eintr(ns_dir_fd, leaf, O_RDONLY | O_CLOEXEC);
        else if (dir && *dir) {
            char fp[PATH_MAX + 260];
            snprintf(fp, sizeof fp, "%s/%s", dir, leaf);
            fd = tt_open_eintr(fp, O_RDONLY | O_CLOEXEC);
        }
    } else if (dir && *dir) {
        char fp[PATH_MAX + 260];
        snprintf(fp, sizeof fp, "%s/%s", dir, leaf);
        fd = tt_open_eintr(fp, O_RDONLY | O_CLOEXEC);
    }
    if (fd < 0) return false;
    int r = tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB);
    bool held = r != 0;
    if (!held) while (flock(fd, LOCK_UN) < 0 && errno == EINTR) {}
    /* one that is just being removed is locked, too, and gone in a moment (not for ever: two creators may look at each other's) */
    else if (!tt_flock_lock_ns_for(fd, LOCK_SH, 50)) { held = ns_linked(fd); tt_flock_unlock_ns(fd); }
    close(fd);
    return held;
}
static bool ns_held(const std::string &path)
{
    size_t slash = path.rfind('/');
    std::string dir = path.substr(0, slash);
    return ns_held_cached(path.c_str() + slash + 1, false, dir.c_str());
}
/* The exclusive flock a creator holds while it initialises a namespace file is a lock of Titania's like any
 * mutex: creating or opening a named object is a no-suspend region. (A thread stopped by SuspendThread between
 * ns_open and the downgrade blocked every other open of that name, in this process and in others.) */
struct NoSuspend { __attribute__((always_inline)) NoSuspend() { tt_nosuspend_enter(); } __attribute__((always_inline)) ~NoSuspend() { tt_nosuspend_leave(); } };
/* initialised by its creator: an object page has its magic (init_page writes it last), a section its size, a
 * private namespace its creation id */
static bool page_ready(int fd)
{
    uint32_t m = 0;
    ssize_t r;
    do { r = pread(fd, &m, sizeof m, offsetof(tt_shared_page, magic)); } while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof m && m;
}
static bool pns_ready(int fd)
{
    uint8_t id[16];
    ssize_t r;
    do { r = pread(fd, id, sizeof id, 0); } while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof id;
}
extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
extern void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
extern DWORD tt_sd_buf_access_check(const std::vector<BYTE> &st, int obj_type, int custom_kind, DWORD desired, DWORD *granted_out);

/* the caller's handle is counted (util/named_object.h) */
tt_object *tt_shobj_named(int type, const char *name, const tt_object *init, bool create, bool *existed, DWORD *err, const void *sa);
tt_object *tt_shobj_named(int type, const char *name, const tt_object *init, bool create, bool *existed, DWORD *err)
{
    return tt_shobj_named(type, name, init, create, existed, err, nullptr);
}
static void shobj_pending_undo(void *vp)
{
    auto *s = static_cast<tt_shobj *>(vp);
    if (!s || __atomic_load_n(&s->group, __ATOMIC_ACQUIRE)) return;
    tt_shared_page *p = __atomic_exchange_n(&s->p, (tt_shared_page *)nullptr, __ATOMIC_ACQ_REL);
    int fd = __atomic_exchange_n(&s->fd, -1, __ATOMIC_ACQ_REL);
    if (!p && fd < 0) return;
    tt::KeepErrno ke;
    if (p) munmap(p, PAGE_SIZE_);
    if (fd >= 0) { ns_release(fd, s->path); close(fd); }
}
tt_object *tt_shobj_named(int type, const char *name, const tt_object *init, bool create, bool *existed, DWORD *err, const void *sa)
{
    *existed = false;
    std::vector<BYTE> init_sd;
    bool built_sd = create && sa && tt_sa_build_sd_for_type(type, 0, sa, &init_sd);
    if (DWORD e = alive_token()) { *err = e; return NULL; }
    char dir_buf[PATH_MAX];
    dir_buf[0] = 0;
    bool have_dfd = false;
    const bool have_dir = ns_dir_refresh(create, dir_buf, sizeof dir_buf, &have_dfd);
    const char *dirp = have_dir ? dir_buf : nullptr;
    char oleaf[256];
    ns_leaf("o.", name, oleaf, sizeof oleaf);
    bool fresh = false;
    int fd = -1;
    tt_shared_page *p = nullptr;
    tt_object *o = nullptr;
    char *pdup = nullptr, *ndup = nullptr;
    tt_shobj *sh = nullptr;
    char full_path[PATH_MAX + 260];
    full_path[0] = 0;
    tt::UnwindUndo sh_undo(nullptr, shobj_pending_undo, /*at_end=*/true);
    {
        NoSuspend region;
        fd = ns_open_cached(oleaf, have_dfd, dirp, create, &fresh, err, page_ready);
        if (fd < 0) {
            if (*err == ERROR_FILE_NOT_FOUND) {
                char sleaf[256];
                ns_leaf("s.", name, sleaf, sizeof sleaf);
                if (ns_held_cached(sleaf, have_dfd, dirp)) *err = ERROR_INVALID_HANDLE;   /* a section's name */
            }
            sh_undo.end();
            return NULL;
        }
        if (dirp) snprintf(full_path, sizeof full_path, "%s/%s", dirp, oleaf);
        if (fresh) {
            char sleaf[256];
            ns_leaf("s.", name, sleaf, sizeof sleaf);
            if (ns_held_cached(sleaf, have_dfd, dirp)) {
                ns_discard_cached(fd, have_dfd ? oleaf : nullptr, full_path[0] ? full_path : nullptr); close(fd);
                *err = ERROR_INVALID_HANDLE;
                sh_undo.end();
                return NULL;
            }
            if (!tt_fd_fill(fd, PAGE_SIZE_)) {
                ns_discard_cached(fd, have_dfd ? oleaf : nullptr, full_path[0] ? full_path : nullptr); close(fd);
                *err = ERROR_NOT_ENOUGH_MEMORY;
                sh_undo.end();
                return NULL;
            }
        }
        o = tt_object_new(type);
        pdup = o ? strdup(full_path) : nullptr;
        ndup = pdup ? strdup(name) : nullptr;
        sh = ndup ? new (std::nothrow) tt_shobj{ nullptr, -1, pdup, 0 } : nullptr;
        if (!o || !pdup || !ndup || !sh) {
            if (fresh) ns_discard_cached(fd, have_dfd ? oleaf : nullptr, full_path[0] ? full_path : nullptr);
            else ns_release(fd, full_path[0] ? full_path : nullptr);
            close(fd);
            free(pdup); free(ndup); delete sh; if (o) tt_object_release(o);
            *err = ERROR_NOT_ENOUGH_MEMORY;
            sh_undo.end();
            return NULL;
        }
        sh_undo.held(sh);
        void *m = mmap_unflocked_page(fd);
        if (m == MAP_FAILED) {
            if (fresh) ns_discard_cached(fd, have_dfd ? oleaf : nullptr, full_path[0] ? full_path : nullptr);
            else ns_release(fd, full_path[0] ? full_path : nullptr);
            close(fd); fd = -1; *err = ERROR_NOT_ENOUGH_MEMORY;
        } else {
            p = (tt_shared_page *)m;
            if (fresh) {
                init_page(p, type, init);
                if (built_sd && !tt_shobj_sd_put(fd, p, init_sd)) {
                    munmap(p, PAGE_SIZE_); ns_discard_cached(fd, have_dfd ? oleaf : nullptr, full_path[0] ? full_path : nullptr); close(fd);
                    p = nullptr; fd = -1; *err = 1450 /* ERROR_NO_SYSTEM_RESOURCES */;
                } else {
                    tt_flock_eintr_blocked(fd, LOCK_SH);   /* downgrade: others may use it now */
                }
            } else {
                if (__atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) != PAGE_MAGIC || p->type != (uint32_t)type) {
                    munmap(p, PAGE_SIZE_); ns_release(fd, NULL); close(fd);
                    p = nullptr; fd = -1; *err = ERROR_INVALID_HANDLE;   /* the name belongs to another kind of object */
                } else {
                    *existed = true;
                }
            }
        }
        if (p) {
            __atomic_store_n(&sh->fd, fd, __ATOMIC_RELAXED);
            __atomic_store_n(&sh->p, p, __ATOMIC_RELEASE);
        }
    }
    if (!p) {
        sh_undo.end();
        free(pdup); free(ndup); delete sh; tt_object_release(o);
        return NULL;
    }
    sh->id = file_id(fd);
    o->sh = sh;
    if (o->type == TT_OBJ_TIMER) {
        o->u.timer.is_ir_timer = p->tm_is_ir_timer != 0;
        o->u.timer.period_ns = p->tm_period_ns;
    }
    if (!reg_add(o, sh)) {
        o->sh = NULL;
        {
            NoSuspend region;
            sh_undo.end();
            tt_shared_page *up = __atomic_exchange_n(&sh->p, (tt_shared_page *)nullptr, __ATOMIC_ACQ_REL);
            int ufd = __atomic_exchange_n(&sh->fd, -1, __ATOMIC_ACQ_REL);
            if (up) munmap(up, PAGE_SIZE_);
            if (ufd >= 0) { ns_release(ufd, full_path[0] ? full_path : nullptr); close(ufd); }
        }
        free(pdup); free(ndup); delete sh; tt_object_release(o);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    sh_undo.end();
    if (o->type == TT_OBJ_TIMER) tt_timer_sync(o);   /* armed: due here too */
    /* test hook (TITANIA_TEST_HOOKS=1): a process that opens (not creates) "TitaniaDieLocked<ms>" holds that
     * object's page lock ms at its first use and exits (tests/shared.c test_die_locked) */
    bool hooks = test_hooks();
    page_test_hooks = hooks;
    if (hooks && !create && !strncmp(name, "TitaniaDieLocked", 16)) o->sh->die_ms = atoi(name + 16) + 1;
    if (fresh && built_sd && !init_sd.empty()) tt_object_sd_set_raw(o, init_sd.data(), init_sd.size());
    o->name = ndup;
    if (!(o = tt_named_publish(o))) *err = ERROR_INVALID_HANDLE;   /* the name belongs to another kind of object */
    return o;
}

/* ---- named sections ----
 * A small pagefile-backed section is its namespace file "s.<name>" itself: the data, its creator's protection in an xattr
 * (bug, review 240 M1: an opener took PAGE_READWRITE, a second creator its own protection, and views the section
 * allows failed). A file-backed section cannot be: the holds are flocks, and Titania never locks or changes the
 * user's file for its bookkeeping (bug: such a section kept its name process-private, OpenFileMapping failed even in
 * the creating process). Its namespace file is a record instead, marked by mode 0640 (a pagefile section's is 0600):
 * the section's size and protection, the file's device and inode, and its holders (pid + that process's descriptor
 * of the file). An opener in another process reopens the file through a holder's /proc/<pid>/fd/<n>, checked against
 * the recorded inode (a reused pid): MAP_SHARED views of one inode share its page cache, so views in all processes
 * see each other's writes, as on Windows. A pagefile-backed section the runtime directory cannot take has such a
 * record as well, for a memfd (section_in_dir). Every process with a handle keeps an entry while it holds the name; the
 * name goes with the last handle (views keep the data, not the name: Windows). */
namespace {
constexpr uint32_t FSEC_MAGIC = 0x31534654;   /* "TFS1" */
constexpr unsigned FSEC_SLOTS = (PAGE_SIZE_ - 32) / 8;
struct fsec_page { uint32_t magic, prot; uint64_t size, dev, ino; uint64_t slot[FSEC_SLOTS]; };   /* slot: pid << 32 | fd, 0 free */
static_assert(sizeof(fsec_page) <= PAGE_SIZE_, "record page");
constexpr mode_t FSEC_MODE = 0640;
const char PROT_XATTR[] = "user.titania.prot";
bool is_fsec(int fd) { struct stat st; return !fstat(fd, &st) && (st.st_mode & 0777) == FSEC_MODE; }
/* a section's creator finished: a pagefile section has its size; a file-backed record (mode 0640, set before its
 * size) its magic, written last. Bug (review 244 L2): a creator killed between the record's resize and its chmod
 * left a 4 KiB 0600 file, which openers took for a zero-filled pagefile section. */
bool section_ready(int fd)
{
    struct stat st;
    if (fstat(fd, &st) || st.st_size <= 0) return false;
    if ((st.st_mode & 0777) != FSEC_MODE) return true;
    uint32_t m = 0;
    ssize_t r;
    do { r = pread(fd, &m, sizeof m, offsetof(fsec_page, magic)); } while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof m && m == FSEC_MAGIC;
}
bool writable_prot(DWORD prot) { return (prot & 0xFF) == 0x04 || (prot & 0xFF) == 0x40; }
/* our entry in a record: its index + 1, 0 when the list is full (others then cannot reach the file through us) */
int fsec_add(int nsfd, int data)
{
    fsec_page *p = (fsec_page *)mmap_unflocked_page(nsfd);
    if (p == MAP_FAILED) return 0;
    uint64_t v = (uint64_t)(uint32_t)getpid() << 32 | (uint32_t)data;
    int r = 0;
    /* full: the entries of processes that ended without taking theirs away (killed) */
    for (int full = 0; full < 2 && !r; full++)
        for (unsigned i = 0; i < FSEC_SLOTS && !r; i++) {
            uint64_t z = full ? __atomic_load_n(&p->slot[i], __ATOMIC_RELAXED) : 0;
            if (z) {
                char q[64]; snprintf(q, sizeof q, "/proc/%d/fd/%d", (int)(z >> 32), (int)(uint32_t)z);
                struct stat st;
                if (stat(q, &st) ? errno != ENOENT : st.st_dev == (dev_t)p->dev && st.st_ino == (ino_t)p->ino) continue;
            }
            if (__atomic_compare_exchange_n(&p->slot[i], &z, v, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) r = (int)i + 1;
        }
    munmap(p, PAGE_SIZE_);
    return r;
}
/* the file through a holder: a new open of the same inode (read-write for a writable section). Not by its path: it
 * may be renamed or deleted (FILE_FLAG_DELETE_ON_CLOSE temporary files are a common backing). */
int fsec_reach(const fsec_page &h, DWORD *err)
{
    int mode = writable_prot(h.prot) ? O_RDWR : O_RDONLY;
    bool denied = false;
    pid_t self = getpid();
    for (unsigned i = 0; i < FSEC_SLOTS; i++) {
        uint64_t v = __atomic_load_n(&h.slot[i], __ATOMIC_RELAXED);
        if (!v) continue;
        pid_t pid = (pid_t)(v >> 32); int fd = (int)(uint32_t)v;
        char p[64];
        if (pid == self) snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
        else snprintf(p, sizeof p, "/proc/%d/fd/%d", (int)pid, fd);
        struct stat st;   /* the inode first: a reused pid's descriptor may be a FIFO or a device */
        if (stat(p, &st)) { denied |= errno == EACCES || errno == EPERM; continue; }
        if (!S_ISREG(st.st_mode) || st.st_dev != (dev_t)h.dev || st.st_ino != (ino_t)h.ino) continue;
        /* non-blocking until the opened inode is checked: the descriptor can be closed and its number reused for a
         * FIFO between the stat and the open, and a FIFO's O_RDONLY open without a writer blocks forever (inside a
         * no-suspend region, holding the name's shared lock; review 244 L1) */
        int d = tt_open_eintr(p, mode | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        if (d < 0) { denied |= errno == EACCES || errno == EPERM || errno == EROFS; continue; }
        int fl;
        if (!fstat(d, &st) && S_ISREG(st.st_mode) && st.st_dev == (dev_t)h.dev && st.st_ino == (ino_t)h.ino
            && (fl = fcntl(d, F_GETFL)) >= 0 && !fcntl(d, F_SETFL, fl & ~O_NONBLOCK)) return d;
        close(d);
    }
    *err = denied ? ERROR_ACCESS_DENIED : ERROR_FILE_NOT_FOUND;   /* (no holder left that we can reach) */
    return -1;
}
/* The section's data in its namespace file, which every container that has the directory can open. False: it goes into a memfd, for it is
 * larger than the room in the runtime directory (bug: writing to it was an access violation), or to execute and that is mounted noexec.
 * shortcut: a directory that others fill up later still has that access violation; taking all pages now would cost each creation */
bool section_in_dir(int fd, uint64_t size, DWORD prot)
{
    struct statvfs v;
    if (!fstatvfs(fd, &v) && ((v.f_blocks && size / v.f_frsize >= v.f_bavail) ||   /* (no blocks at all: a tmpfs without a limit) */
                              ((prot & 0xFFu) >= 0x10u && (v.f_flag & ST_NOEXEC)))) return false;
    return size <= (uint64_t)INT64_MAX && !tt_ftruncate_eintr(fd, (off_t)size);
}
}
bool tt_named_section_open(const char *name, int file_fd, uint64_t size, DWORD prot, bool create, tt_named_sec *out, DWORD *err, const void *sa);
bool tt_named_section_open(const char *name, int file_fd, uint64_t size, DWORD prot, bool create, tt_named_sec *out, DWORD *err)
{
    return tt_named_section_open(name, file_fd, size, prot, create, out, err, nullptr);
}
bool tt_named_section_open(const char *name, int file_fd, uint64_t size, DWORD prot, bool create, tt_named_sec *out, DWORD *err, const void *sa)
{
    *out = { -1, -1, 0, 0, 0, false };
    std::vector<BYTE> init_sd;
    bool have_sd = create && sa && tt_sa_build_sd_for_type(TT_OBJ_MAPPING, 0, sa, &init_sd);
    const std::string dir = ns_dir();   /* checked once for the call */
    const std::string path = ns_path("s.", name, dir);
    const std::string opath = ns_path("o.", name, dir);
    bool fresh;
    int lost = 0, gone = 0;
again:
    int fd = -1;
    {
        NoSuspend region;
        fd = ns_open(path, create, &fresh, err, section_ready);
        if (fd < 0 && *err == ERROR_FILE_NOT_FOUND && ns_held(opath)) *err = ERROR_INVALID_HANDLE;   /* another type's name */
        if (fd < 0) return false;
        if (fresh) {
            if (ns_held(opath)) { ns_discard(fd, path); close(fd); *err = ERROR_INVALID_HANDLE; return false; }
            struct own_data { int fd = -1; ~own_data() { if (fd >= 0) close(fd); } } own;
            if (file_fd < 0 && size && (!section_in_dir(fd, size, prot) || (have_sd && !tt_sd_xattr_put(fd, init_sd)))) {
                /* no room in this directory, no xattrs, or none this long: a record, whose tail has room for the descriptor, and the
                 * data in a file of its own, which the others reach as they reach a user's file */
                own.fd = memfd_create("titania-mapping", MFD_CLOEXEC | ((prot & 0xFFu) >= 0x20u ? MFD_EXEC : MFD_NOEXEC_SEAL));
                if (own.fd < 0 && errno == EINVAL) own.fd = memfd_create("titania-mapping", MFD_CLOEXEC);
                if (own.fd < 0 || size > (uint64_t)INT64_MAX || tt_ftruncate_eintr(own.fd, (off_t)size) || tt_ftruncate_eintr(fd, 0)) { ns_discard(fd, path); close(fd); *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
                file_fd = own.fd;
            }
            if (file_fd < 0) {
                if (!size) { ns_discard(fd, path); close(fd); *err = ERROR_INVALID_PARAMETER; return false; }
                DWORD p = prot;
                fsetxattr(fd, PROT_XATTR, &p, sizeof p, 0);   /* (no xattrs there: openers take PAGE_EXECUTE_READWRITE) */
                tt_flock_eintr_blocked(fd, LOCK_SH);
                out->fd = fd; out->size = size; out->prot = prot;
                return true;
            }
            struct stat st;
            int data = fcntl(file_fd, F_DUPFD_CLOEXEC, 0);
            /* the record's mode before its size (section_ready: a 0640 file is ready only with its magic, written last) */
            bool nomem = data < 0 || fstat(data, &st);
            if (nomem || fchmod(fd, FSEC_MODE)) { if (data >= 0) close(data); ns_discard(fd, path); close(fd); *err = nomem ? ERROR_NOT_ENOUGH_MEMORY : ERROR_ACCESS_DENIED; return false; }
            void *m = !tt_fd_fill(fd, PAGE_SIZE_) ? MAP_FAILED : mmap_unflocked_page(fd);
            if (m == MAP_FAILED) { close(data); ns_discard(fd, path); close(fd); *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            /* test hook (TITANIA_TEST_HOOKS=1): the creator of "TitaniaDieFsecInit" dies before the record's magic, after
             * 500 ms in which openers block on its lock (tests/shared.c test_file_section_holders) */
            if (test_hooks() && !strcmp(strip_namespace(name), "TitaniaDieFsecInit")) { usleep(500000); _exit(77); }
            fsec_page *p = (fsec_page *)m;
            p->prot = prot; p->size = size; p->dev = (uint64_t)st.st_dev; p->ino = (uint64_t)st.st_ino;
            if (have_sd && !tt_sd_tail_put(fd, TT_SD_TAIL_OFF, init_sd)) { munmap(m, PAGE_SIZE_); close(data); ns_discard(fd, path); close(fd); *err = 1450; return false; }
            __atomic_store_n(&p->magic, FSEC_MAGIC, __ATOMIC_RELEASE);
            munmap(m, PAGE_SIZE_);
            out->slot = fsec_add(fd, data);
            tt_flock_eintr_blocked(fd, LOCK_SH);
            out->fd = data; out->hold = fd; out->size = size; out->prot = prot;
            return true;
        }
    }
    out->existed = true;
    if (!is_fsec(fd)) {   /* pagefile-backed */
        struct stat st;
        DWORD p = 0;
        out->size = fstat(fd, &st) ? 0 : (uint64_t)st.st_size;
        out->prot = fgetxattr(fd, PROT_XATTR, &p, sizeof p) == (ssize_t)sizeof p ? p : 0x40;
        out->fd = fd;
        return true;
    }
    std::unique_ptr<fsec_page> h(new (std::nothrow) fsec_page);
    if (!h) {
        ns_release(fd, path.c_str());
        close(fd);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    int data = -1;
    ssize_t r;
    do { r = pread(fd, h.get(), sizeof *h, 0); } while (r < 0 && errno == EINTR);
    if (r != (ssize_t)sizeof *h || h->magic != FSEC_MAGIC) *err = ERROR_INVALID_HANDLE;
    else data = fsec_reach(*h, err);
    if (data < 0) {
        ns_release(fd, path.c_str());
        const bool went = !ns_linked(fd);
        close(fd);
        /* its last holder closes it just now and the data went before the name: ours is a new one (bug: "file not found" for a creator).
         * An end, for holders that are not in the list. A name that went is none of those: a program that makes and closes it in a loop is
         * faster than we wake up, many times in a row (as in ns_open; bug: error 2 after 100 of them) */
        if (create && *err == ERROR_FILE_NOT_FOUND && (went ? gone++ < 10000 : lost++ < 100)) { if (!went) usleep(500); goto again; }
        return false;
    }
    out->slot = fsec_add(fd, data);
    out->fd = data; out->hold = fd; out->size = h->size; out->prot = h->prot;
    return true;
}
void tt_named_section_unhold(int hold, int slot, const char *name)
{
    if (slot > 0) {
        fsec_page *p = (fsec_page *)mmap_unflocked_page(hold);
        if (p != MAP_FAILED) {
            uint64_t v = __atomic_load_n(&p->slot[slot - 1], __ATOMIC_ACQUIRE);
            if ((pid_t)(v >> 32) == getpid()) __atomic_compare_exchange_n(&p->slot[slot - 1], &v, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
            munmap(p, PAGE_SIZE_);
        }
    }
    std::string path = name ? ns_path("s.", name, ns_dir()) : std::string();
    ns_release(hold, name ? path.c_str() : NULL);   /* (the descriptor stays open until the object goes) */
}
/* both descriptors in flight on a socket of their own (in-flight descriptors live as long as the socket): the
 * handle passing carries one descriptor per handle (spawn.cpp, hbroker.cpp) */
int tt_named_section_bundle(int data_fd, int hold)
{
    extern int tt_ns_hold(int fd);
    int h = tt_ns_hold(hold), sv[2] = { -1, -1 };
    if (h < 0 || socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv)) { if (h >= 0) close(h); return -1; }
    int fds[2] = { data_fd, h };
    char b = 'S';
    struct iovec iov = { &b, 1 };
    ssize_t r = tt_send_fds(sv[0], &iov, 1, fds, 2, MSG_NOSIGNAL);
    close(sv[0]); close(h);
    if (r != 1) { close(sv[1]); return -1; }
    return sv[1];
}
bool tt_named_section_unbundle(int sock, int *data_fd, int *hold, int *slot)
{
    int fds[2] = { -1, -1 }, got = 0;
    char b = 0;
    struct iovec iov = { &b, 1 };
    ssize_t r = tt_recv_fds(sock, &iov, 1, fds, 2, &got, MSG_DONTWAIT);
    close(sock);
    if (r != 1 || got != 2) {
        for (int i = 0; i < got; i++) close(fds[i]);
        return false;
    }
    *data_fd = fds[0]; *hold = fds[1];
    *slot = fsec_add(fds[1], fds[0]);
    return true;
}
/* a hold of its own for another process (an inherited or duplicated handle of a named object or section): a new
 * open file description with its own shared lock. Bug: the export shared ours, so our ns_release (LOCK_UN) dropped
 * the other process's hold as well and the name went while it still had a handle (a launcher's inheritable
 * single-instance mutex was gone once the launcher exited). The receiver never removes the name: the next comer
 * that finds it unheld does. -1 when there is no such hold (the caller passes a plain copy). */
int tt_ns_hold(int fd)
{
    char p[40]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int n = tt_open_eintr(p, O_RDWR | O_CLOEXEC);
    if (n < 0) return -1;
    int fr = tt_flock_eintr_blocked(n, LOCK_SH | LOCK_NB);
    if (fr || !ns_linked(n)) { close(n); return -1; }   /* (cannot block while we hold it) */
    return n;
}
/* a pagefile-backed named section's last handle (its namespace file is its data) */
void tt_named_section_release(int fd, const char *name)
{
    std::string path = ns_path("s.", name, ns_dir());
    ns_release(fd, path.c_str());
}

/* ================================================================== private namespaces
 * CreatePrivateNamespace / OpenPrivateNamespace: a namespace is named by its boundary descriptor (the boundary's
 * name, its SIDs and integrity label) and shared by every process of the prefix; each process reaches it through
 * an alias of its own choosing ("alias\name" names an object in it). Here a namespace is a file "n.<hash of the
 * boundary>" in the named-object directory with the same holds as a named object (every process with it open
 * keeps a shared flock, the last one removes it), and an object "alias\name" becomes "\1<hash>\name" before it
 * reaches the shared namespace (tt_pns_translate), so it never meets a plain name. */
namespace {
/* the boundary descriptor: one malloc'd block (AddSIDToBoundaryDescriptor may move it), freed by
 * DeleteBoundaryDescriptor. Entries: { uint32_t type, size; data, padded to 4 } */
constexpr uint32_t BD_MAGIC = 0x444E4254;   /* "TBND" */
enum { BD_NAME = 1, BD_SID = 2, BD_LABEL = 3 };
struct bd_head { uint32_t magic, items, total, flags; };
struct bd_entry { uint32_t type, size; };
pthread_mutex_t g_bd_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<uintptr_t> g_bds;
bool bd_valid(const void *p)
{
    if (!p) return false;
    {
        tt::ScopedLock l(g_bd_lock);
        if (!g_bds.count((uintptr_t)p)) return false;
    }
    bd_head h = {};
    if (!tt_peek_copy(&h, p, sizeof h)) return false;
    return h.magic == BD_MAGIC && h.total >= sizeof(bd_head);
}
bool bd_add(void **bd, uint32_t type, const void *data, uint32_t size, bool reject_dup_label = false)
{
    if (!bd || !tt_mem_writable(bd, sizeof(*bd)) || (size && (!data || !tt_mem_readable(data, size)))) return false;
    uint64_t padded = ((uint64_t)size + 3u) & ~3ull;
    uint64_t add = (uint64_t)sizeof(bd_entry) + padded;
    if (add > (uint64_t)UINT32_MAX || add > (uint64_t)SIZE_MAX) return false;
    void *cur = nullptr;
    if (!tt_peek_ptr(bd, &cur) || !cur) return false;
    std::vector<uint8_t> copy;
    if (size) {
        if (!tt::try_vec_grow(copy, size)) return false;
        copy.resize(size);
        if (!tt_peek_copy(copy.data(), data, size)) return false;
    }
    bd_head *old_h = nullptr;
    {
        tt::ScopedLock l(g_bd_lock);
        bd_head *h = (bd_head *)cur;
        uintptr_t h_key = (uintptr_t)h;
        if (!g_bds.count(h_key)) return false;
        bd_head hdr = {};
        if (!tt_peek_copy(&hdr, h, sizeof hdr)) return false;
        const uint32_t cur_magic = hdr.magic;
        const uint32_t cur_total = hdr.total;
        uint64_t new_total = (uint64_t)cur_total + add;
        if (cur_magic != BD_MAGIC || cur_total < sizeof(bd_head) ||
            new_total > (uint64_t)UINT32_MAX || new_total > (uint64_t)SIZE_MAX) return false;
        bd_head *n = (bd_head *)malloc((size_t)new_total);
        if (!n) return false;
        if (!tt_peek_copy(n, h, cur_total) || n->magic != BD_MAGIC || n->total != cur_total) {
            free(n);
            return false;
        }
        if (reject_dup_label) {
            const uint8_t *p = (const uint8_t *)(n + 1), *end = (const uint8_t *)n + cur_total;
            while ((size_t)(end - p) >= sizeof(bd_entry)) {
                bd_entry e;
                memcpy(&e, p, sizeof e);
                size_t avail = (size_t)(end - p) - sizeof(bd_entry);
                uint64_t epad = ((uint64_t)e.size + 3u) & ~3ull;
                if (e.size > avail || epad > avail || e.type == BD_LABEL) {
                    free(n);
                    return false;
                }
                p += sizeof(bd_entry) + (size_t)epad;
            }
        }
        bd_entry *e = (bd_entry *)((uint8_t *)n + cur_total);
        e->type = type; e->size = size;
        if (padded) memset(e + 1, 0, (size_t)padded);
        if (size) memcpy(e + 1, copy.data(), size);
        n->total = (uint32_t)new_total;
        n->items++;
        void *np = n;
        if (!tt_probe_poke_copy(bd, &np, sizeof np)) {
            free(n);
            return false;
        }
        auto node = g_bds.extract(h_key);
        if (node) { node.value() = (uintptr_t)n; g_bds.insert(std::move(node)); }
        old_h = h;
    }
    free(old_h);
    return true;
}
/* the boundary's key: the name, then the SIDs in order of their bytes (the same set in another order is the same
 * boundary), then the label, each length-prefixed (a UTF-16 name holds 0 bytes) */
std::string bd_key(const bd_head *h)
{
    std::string name, label; std::vector<std::string> sids;
    if (h && h->total >= sizeof(bd_head)) {
        const uint8_t *p = (const uint8_t *)(h + 1), *end = (const uint8_t *)h + h->total;
        while ((size_t)(end - p) >= sizeof(bd_entry)) {
            bd_entry e;
            memcpy(&e, p, sizeof e);
            size_t avail = (size_t)(end - p) - sizeof(bd_entry);
            uint64_t padded = ((uint64_t)e.size + 3u) & ~3ull;
            if (e.size > avail || padded > avail) break;
            std::string d((const char *)(p + sizeof(bd_entry)), e.size);
            if (e.type == BD_NAME) name = std::move(d); else if (e.type == BD_SID) sids.push_back(std::move(d)); else label = std::move(d);
            p += sizeof(bd_entry) + (size_t)padded;
        }
    }
    std::sort(sids.begin(), sids.end());
    uint64_t a = TT_FNV1A_64_OFFSET, b = 0x9E3779B97F4A7C15ull;
    auto mix = [&](const void *src, size_t len) {
        const auto *q = (const unsigned char *)src;
        for (size_t i = 0; i < len; i++) {
            unsigned char c = q[i];
            a ^= c; a *= TT_FNV1A_64_PRIME;
            b = (b ^ c) * TT_FNV1A_64_PRIME + 0x2545F4914F6CDD1Dull;
        }
    };
    auto field = [&](char tag, const std::string &d) {
        uint32_t n = (uint32_t)d.size();
        mix(&tag, 1); mix(&n, 4); mix(d.data(), d.size());
    };
    field('N', name);
    for (auto &s : sids) field('S', s);
    if (!label.empty()) field('L', label);
    char k[40]; snprintf(k, sizeof k, "%016llx%016llx", (unsigned long long)a, (unsigned long long)b);
    return k;
}
struct pns { std::string key, alias, path; int fd; pns *next; };
pthread_mutex_t pns_lock = PTHREAD_MUTEX_INITIALIZER;
pns *pns_list;          /* this process's open namespaces, newest first (an alias names the newest) */
int pns_count;          /* tt_pns_translate's fast path: none open */
constexpr int PNS_KIND = 0x504E53;   /* "PNS" */

void pns_fd_undo(void *vp)
{
    auto *n = static_cast<pns *>(vp);
    if (!n) return;
    int fd = __atomic_exchange_n(&n->fd, -1, __ATOMIC_ACQ_REL);
    if (fd < 0) return;
    tt::KeepErrno ke;
    ns_release(fd, n->path.empty() ? NULL : n->path.c_str());
    close(fd);
}
void pns_destroy(void *d)
{
    pns *n = (pns *)d;
    pthread_mutex_lock(&pns_lock);
    for (pns **pp = &pns_list; *pp; pp = &(*pp)->next)
        if (*pp == n) { *pp = n->next; __atomic_sub_fetch(&pns_count, 1, __ATOMIC_RELEASE); break; }
    pthread_mutex_unlock(&pns_lock);
    int fd = __atomic_exchange_n(&n->fd, -1, __ATOMIC_ACQ_REL);
    if (fd >= 0) {
        ns_release(fd, n->path.empty() ? NULL : n->path.c_str());
        close(fd);
    }
    delete n;
}
static NTSTATUS pns_bd_snapshot(const void *bd, std::unique_ptr<uint8_t[]> &snap, bool nt_probe)
{
    NTSTATUS st = 0;
    bd_head h = {};
    if (nt_probe) {
        if (!tt_probe_read_val((const bd_head *)bd, &h, &st)) return st;
    } else {
        if (!tt_peek_copy(&h, bd, sizeof h)) return (NTSTATUS)0xC000000D;
    }
    if (h.magic != BD_MAGIC || h.total < sizeof h) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    if (nt_probe) {
        if (!tt_probe_read_range(bd, h.total, &st)) return st;
    } else {
        if (!tt_mem_readable(bd, h.total)) return (NTSTATUS)0xC000000D;
    }
    std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[h.total]);
    if (!buf) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    if (!tt_peek_copy(buf.get(), bd, h.total)) return nt_probe ? (NTSTATUS)0xC0000005 : (NTSTATUS)0xC000000D;
    bd_head h2 = {};
    memcpy(&h2, buf.get(), sizeof h2);
    if (h2.magic != BD_MAGIC || h2.total != h.total) return (NTSTATUS)0xC000000D;
    const uint8_t *p = buf.get() + sizeof h2, *end = buf.get() + h2.total;
    while (p < end) {
        bd_entry e;
        if ((size_t)(end - p) < sizeof e) return (NTSTATUS)0xC000000D;
        memcpy(&e, p, sizeof e);
        if (e.size > (size_t)(end - p) - sizeof e) return (NTSTATUS)0xC000000D;
        size_t padded = ((size_t)e.size + 3) & ~(size_t)3;
        if (padded > (size_t)(end - p) - sizeof e) return (NTSTATUS)0xC000000D;
        p += sizeof e + padded;
    }
    snap = std::move(buf);
    return 0;
}

HANDLE pns_open(void *sa, const void *bd, const WCHAR *alias, bool create, bool alias_optional = false, DWORD access = 0, bool inherit = false, bool bd_probed = false)
{
    tt_sa_copy own;
    const void *sa_p = sa;
    const DWORD refused = create ? own.check(sa_p) : 0;
    if (refused && !(refused == 1307 ? (!own.sacl || tt_privilege_enabled(8 /* SeSecurityPrivilege */)) : tt_sa_refuses_new(refused, sa_p))) {
        tt_set_last_error(refused);
        return NULL;
    }
    if (refused) sa_p = &own.own;
    std::unique_ptr<uint8_t[]> bd_snap;
    if (!bd_probed) {
        bool known = false;
        if (bd) {
            tt::ScopedLock l(g_bd_lock);
            known = g_bds.count((uintptr_t)bd) != 0;
        }
        if (!known) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        NTSTATUS bst = pns_bd_snapshot(bd, bd_snap, false);
        if (bst) {
            tt_set_last_error(bst == (NTSTATUS)0xC0000017 ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return NULL;
        }
        bd = bd_snap.get();
    }
    std::vector<WCHAR> alias_buf;
    if (alias) {
        size_t alen = 0;
        if (!tt_safe_wcsnlen(alias, 0x8000, &alen)) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
        if (alen >= 0x8000) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        if (!tt::try_vec_grow(alias_buf, alen + 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        alias_buf.assign(alen + 1, 0);
        if (alen && !tt_peek_copy(alias_buf.data(), alias, alen * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_NOACCESS);
            return NULL;
        }
    }
    if (!alias_optional && (alias_buf.empty() || !alias_buf[0])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    static const WCHAR no_alias[1] = { 0 };   /* ntdll's namespaces are reached through RootDirectory */
    tt::U8 a(alias_buf.empty() ? no_alias : alias_buf.data());
    if (!a.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (strchr(a.c_str(), '\\')) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }   /* (ntdll: STATUS_OBJECT_NAME_INVALID) */
    std::string alias_str;
    size_t astr_len = strlen(a.c_str());
    if (astr_len) {
        if (!tt::try_str_reset_resize(alias_str, astr_len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        memcpy(&alias_str[0], a.c_str(), astr_len);
    }
    if (!alias_str.empty()) {
        /* Win11 26100: a process cannot register two simultaneously open private namespaces under the same alias prefix. */
        pthread_mutex_lock(&pns_lock);
        bool dup = false;
        for (pns *cur = pns_list; cur; cur = cur->next) {
            if (cur->alias == alias_str) { dup = true; break; }
        }
        pthread_mutex_unlock(&pns_lock);
        if (dup) { tt_set_last_error(ERROR_ALREADY_EXISTS); return NULL; }
    }
    std::string key = bd_key((const bd_head *)bd), path = ns_dir() + "/n." + key;
    bool fresh; DWORD err = 0;
    int fd;
    uint8_t id[16];
    std::vector<BYTE> init_sd;
    bool have_init_sd = create && !refused && sa_p && tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, PNS_KIND, sa_p, &init_sd);
    bool have_id = !create || refused || tt_getrandom_full(id, sizeof id);
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    pns *n = new (std::nothrow) pns{ key, alias_str, path, -1, NULL };
    if (!n) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    tt::UnwindUndo fd_undo(n, pns_fd_undo, /*at_end=*/true);
    auto abort_pns = [&](DWORD e) -> HANDLE {
        {
            NoSuspend region;
            fd_undo.end();
            int cfd = __atomic_exchange_n(&n->fd, -1, __ATOMIC_ACQ_REL);
            if (cfd >= 0) { ns_release(cfd, n->path.empty() ? NULL : n->path.c_str()); close(cfd); }
        }
        delete n;
        tt_object_release(o);
        tt_set_last_error(e);
        return NULL;
    };
    {
        NoSuspend region;
        fd = ns_open(path, create && !refused, &fresh, &err, pns_ready);
        if (fd < 0 && refused && err == ERROR_FILE_NOT_FOUND) err = refused;
        if (fd >= 0 && create && !fresh) { ns_release(fd, NULL); close(fd); fd = -1; err = ERROR_ALREADY_EXISTS; }   /* one creator */
        else if (fd >= 0 && fresh) {   /* this namespace's creation id, written under the exclusive hold */
            ssize_t pw = -1;
            if (have_id) do { pw = pwrite(fd, id, sizeof id, 0); } while (pw < 0 && errno == EINTR);
            if (pw != (ssize_t)sizeof id) {
                ns_discard(fd, path); close(fd); fd = -1; err = ERROR_NOT_ENOUGH_MEMORY;
            } else if (have_init_sd && !tt_sd_tail_put(fd, TT_SD_TAIL_OFF, init_sd)) {
                ns_discard(fd, path); close(fd); fd = -1; err = 1450;
            } else {
                tt_flock_eintr_blocked(fd, LOCK_SH);
            }
        }
        if (fd >= 0) __atomic_store_n(&n->fd, fd, __ATOMIC_RELEASE);
    }
    if (fd >= 0 && !fresh) {
        ssize_t pr;
        do { pr = pread(fd, id, sizeof id, 0); } while (pr < 0 && errno == EINTR);
        if (pr != (ssize_t)sizeof id) return abort_pns(ERROR_FILE_NOT_FOUND);
    }
    if (fd < 0) return abort_pns(err);
    DWORD final_access = access;
    if (!create) {
        std::vector<BYTE> cur_sd;
        tt_sd_tail_get(fd, TT_SD_TAIL_OFF, &cur_sd);
        DWORD check_acc = access ? (access & ~0x00800000u) : 0x000F000Fu;
        DWORD granted_sd = 0;
        if (DWORD ae = tt_sd_buf_access_check(cur_sd, TT_OBJ_CUSTOM, PNS_KIND, check_acc, &granted_sd))
            return abort_pns(ae);
        if (access && (access & 0x02000000u) && granted_sd) final_access = granted_sd | 0x00800000u;
    }
    /* a namespace is its boundary plus its creation: objects of a destroyed one (or one whose last handle
     * closed) are not those of a new one with the same boundary, whose directory starts empty as on Windows */
    for (uint8_t b : id) { char x[3]; snprintf(x, sizeof x, "%02x", b); n->key += x; }
    if (have_init_sd) tt_object_sd_set_raw(o, init_sd.data(), init_sd.size());
    bool dup_alias = false;
    {
        tt::ScopedLock l(pns_lock);
        if (!n->alias.empty()) {
            for (pns *cur = pns_list; cur; cur = cur->next) {
                if (cur->alias == n->alias) { dup_alias = true; break; }
            }
        }
        if (!dup_alias) {
            o->u.custom.data = n; o->u.custom.destroy = pns_destroy; o->u.custom.kind = PNS_KIND;
            n->next = pns_list; pns_list = n;
            __atomic_add_fetch(&pns_count, 1, __ATOMIC_RELEASE);
            fd_undo.end();
        }
    }
    if (dup_alias) return abort_pns(ERROR_ALREADY_EXISTS);
    HANDLE h;
    if (final_access) {
        h = tt_handle_alloc_counted(o, final_access, inherit || (create && tt_sa_inherit(sa_p)), false);
    } else {
        h = create ? tt_handle_alloc_sa(o, sa_p) : tt_handle_alloc(o);
    }
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!create || !sa) tt_set_last_error(0);   /* CreatePrivateNamespaceW with attributes keeps it (sweep182, q1440.sacl.CreatePrivateNamespaceW.*; without: not recorded) */
    return h;
}
}
bool tt_pns_get_sd(const tt_object *o, std::vector<BYTE> *out)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != PNS_KIND || !o->u.custom.data || !out) return false;
    const pns *n = (const pns *)o->u.custom.data;
    return n->fd >= 0 && tt_sd_tail_get(n->fd, TT_SD_TAIL_OFF, out);
}
bool tt_pns_set_sd(tt_object *o, const std::vector<BYTE> &sd)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != PNS_KIND || !o->u.custom.data) return true;
    pns *n = (pns *)o->u.custom.data;
    return n->fd < 0 || tt_sd_tail_put(n->fd, TT_SD_TAIL_OFF, sd);
}

/* A kernel32 object name in the one form every layer keys it by (this process's index, the shared files, jobs,
 * NtQueryObject): "x" for the session-1 namespace (\Sessions\1\BaseNamedObjects), "Global\x" for the global one
 * (\BaseNamedObjects). Windows (kernelbase BaseFormatObjectAttributes; Wine kernel32/tests/sync.c, ntdll/tests/om.c):
 * a program in session 1 has "x", "Local\x" and "Session\1\x" in its session's directory, "Global\x" and "Session\0\x"
 * in the global one; a service or its CreateProcess child (session 0, tt_session0) has "x", "Local\x" and "Global\x"
 * in the global directory, so a client's "Global\x" meets a service's "x". "Session\<n>\" of a session that does not exist (here: all but 0 and 1) is
 * ERROR_PATH_NOT_FOUND. Names and prefixes are case-sensitive (kernel32 sets no OBJ_CASE_INSENSITIVE).
 * Bug (topic 265): every prefix was one namespace, so OpenMutex("Global\x") opened the program's own "x". */

static inline bool is_session0()
{
    uint32_t sid = tt_session0 ? 0u : 1u;
    if (uint8_t *peb = tt_current_peb()) (void)tt_peek_u32(peb + PEB_SessionId, &sid);
    return sid == 0u;
}
static char *ns_canon(const char *name, DWORD *err)
{
    bool global;
    const char *leaf;
    if (!strncmp(name, "Global\\", 7)) { global = true; leaf = name + 7; }
    else if (!strncmp(name, "Local\\", 6)) { global = is_session0(); leaf = name + 6; }
    else if (!strncmp(name, "Session\\", 8)) {
        const char *d = name + 8, *e = d;
        while (*e >= '0' && *e <= '9') e++;
        if (e == d || *e != '\\' || e - d != 1 || (*d != '0' && *d != '1')) { *err = ERROR_PATH_NOT_FOUND; return NULL; }
        global = *d == '0'; leaf = e + 1;
    } else { global = is_session0(); leaf = name; }
    /* "Local\", "Global\": no object name (as ntdll's STATUS_OBJECT_NAME_INVALID), not an unnamed object */
    if (!*leaf) { *err = ERROR_INVALID_NAME; return NULL; }
    std::string c = global ? std::string("Global\\") + leaf : std::string(leaf);
    return c == name ? NULL : strdup(c.c_str());
}
/* name in the canonical form above, or in a private namespace this process opened ("alias\x" -> "\1<key>\x"):
 * NULL when name already is (the common case: no allocation), else malloc'd; *err set when Windows fails it */
char *tt_pns_translate(const char *name, DWORD *err)
{
    *err = 0;
    if (!name || !*name || name[0] == '\1') return NULL;   /* unnamed, or already a namespace's (ntdll: RootDirectory a namespace) */
    const char *bs = strchr(name, '\\');
    if (!bs) return is_session0() ? ns_canon(name, err) : NULL;
    char *out = NULL;
    if (__atomic_load_n(&pns_count, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&pns_lock);
        for (pns *n = pns_list; n; n = n->next)
            if (!n->alias.empty() && n->alias.size() == (size_t)(bs - name) && !memcmp(n->alias.data(), name, n->alias.size())) {
                if (!bs[1]) { *err = ERROR_INVALID_NAME; break; }   /* "alias\": no object name, as "Local\" (review 265b L2) */
                std::string t = "\1" + n->key + bs;
                out = strdup(t.c_str());
                break;
            }
        pthread_mutex_unlock(&pns_lock);
        if (out || *err) return out;
    }
    /* no subdirectories but Global\, Local\ and Session\<n>\: another "a\b" (an unknown or closed alias) fails
     * as Windows' (STATUS_OBJECT_PATH_NOT_FOUND) instead of naming a global object */
    if (strchr(strip_namespace(name), '\\')) { *err = ERROR_PATH_NOT_FOUND; return NULL; }
    return ns_canon(name, err);
}
/* a namespace handle's object: the prefix its objects' shared names have ("\1<key>"), else NULL (malloc'd) */
char *tt_pns_prefix(tt_object *o)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != PNS_KIND) return NULL;
    return strdup(("\1" + ((pns *)o->u.custom.data)->key).c_str());
}

/* CREATE_BOUNDARY_DESCRIPTOR_ADD_APPCONTAINER_SID (1): no AppContainers here, the flag adds nothing */
static WINAPI HANDLE tt_CreateBoundaryDescriptorW(LPCWSTR name, ULONG flags)
{
    if (!name || (flags & ~1u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    size_t len = 0;
    if (!tt_safe_wcsnlen(name, 0x8000, &len)) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
    if (len == 0) return NULL;   /* Win11 26100: RtlCreateBoundaryDescriptor rejects empty name without changing LastError */
    if (len > 0x7FFF) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    std::vector<WCHAR> name_copy;
    if (!tt::try_vec_grow(name_copy, len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    name_copy.resize(len);
    if (len && !tt_peek_copy(name_copy.data(), name, len * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return NULL;
    }
    void *bd = malloc(sizeof(bd_head));
    if (!bd) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    *(bd_head *)bd = { BD_MAGIC, 0, (uint32_t)sizeof(bd_head), flags };
    {
        tt::ScopedLock l(g_bd_lock);
        if (!tt::try_hash_insert_probe(g_bds)) {
            free(bd);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return NULL;
        }
        g_bds.insert((uintptr_t)bd);
    }
    if (!bd_add(&bd, BD_NAME, name_copy.data(), (uint32_t)(len * sizeof(WCHAR)))) {
        { tt::ScopedLock l(g_bd_lock); g_bds.erase((uintptr_t)bd); }
        free(bd);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    return bd;
}
static WINAPI HANDLE tt_CreateBoundaryDescriptorA(LPCSTR name, ULONG flags)
{
    if (!name) return tt_CreateBoundaryDescriptorW(NULL, flags);
    size_t len = 0;
    if (!tt_safe_strnlen(name, 1, 0x8000, &len)) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
    if (len > 0x7FFF) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    std::string copy;
    if (!tt::try_str_reset_resize(copy, len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (len && !tt_peek_copy(&copy[0], name, len)) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
    WCHAR *w = tt_acp2w(copy.c_str(), (int)len);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = tt_CreateBoundaryDescriptorW(w, flags);
    free(w);
    return h;
}
static WINAPI void tt_DeleteBoundaryDescriptor(HANDLE bd)
{
    if (!bd) return;
    {
        tt::ScopedLock l(g_bd_lock);
        if (!g_bds.erase((uintptr_t)bd)) return;
    }
    ((bd_head *)bd)->magic = 0;
    free(bd);
}
static WINAPI BOOL bd_add_sid(HANDLE *bd, void *sid, uint32_t type)
{
    if (!bd || !tt_mem_writable(bd, sizeof *bd)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    void *b = nullptr;
    tt_sec::sid_buf sb;
    if (!tt_peek_ptr(bd, &b) || !bd_valid(b) || !sid || !tt_sec::sid_copy(sb, sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (type == BD_LABEL) {   /* one integrity label, a SID of SECURITY_MANDATORY_LABEL_AUTHORITY (16) */
        const uint8_t *s = sb.b;
        if (s[1] != 1 || s[2] | s[3] | s[4] | s[5] | s[6] || s[7] != 16) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    if (!bd_add(&b, type, sb.b, tt_sec::sid_len(sb.b), type == BD_LABEL)) {
        tt_set_last_error(type == BD_LABEL ? ERROR_INVALID_PARAMETER : ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_poke_copy(bd, &b, sizeof b)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_AddSIDToBoundaryDescriptor(HANDLE *bd, void *sid) { return bd_add_sid(bd, sid, BD_SID); }
static WINAPI BOOL tt_AddIntegrityLabelToBoundaryDescriptor(HANDLE *bd, void *sid) { return bd_add_sid(bd, sid, BD_LABEL); }

/* an existing namespace (in any process of the prefix): NULL with ERROR_ALREADY_EXISTS, as Windows */
static WINAPI HANDLE tt_CreatePrivateNamespaceW(void *sa, void *bd, LPCWSTR alias) { return pns_open(sa, bd, alias, true); }
static WINAPI HANDLE tt_OpenPrivateNamespaceW(void *bd, LPCWSTR alias) { return pns_open(NULL, bd, alias, false); }
static HANDLE pns_open_a(void *sa, void *bd, LPCSTR alias, bool create)
{
    std::u16string w;
    if (alias) {
        std::string a;
        bool oom = false;
        if (!tt_peek_guest_astr(alias, a, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
            return NULL;
        }
        if (!tt_acp_to_u16(a, w)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return NULL;
        }
    }
    return pns_open(sa, bd, alias ? (LPCWSTR)w.c_str() : NULL, create);
}
static WINAPI HANDLE tt_CreatePrivateNamespaceA(void *sa, void *bd, LPCSTR alias) { return pns_open_a(sa, bd, alias, true); }
static WINAPI HANDLE tt_OpenPrivateNamespaceA(void *bd, LPCSTR alias) { return pns_open_a(NULL, bd, alias, false); }
/* PRIVATE_NAMESPACE_FLAG_DESTROY (1): nobody can open it any more (a new CreatePrivateNamespace makes another
 * one); the handles open on it and the objects in it stay */
static void pns_forget(pns *n)
{
    NoSuspend region;
    pthread_mutex_lock(&pns_lock);
    if (!n->path.empty()) {
        struct stat a, b;
        if (!fstat(n->fd, &a) && !stat(n->path.c_str(), &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev) unlink(n->path.c_str());
        n->path.clear();
    }
    pthread_mutex_unlock(&pns_lock);
}
static WINAPI BOOLEAN tt_ClosePrivateNamespace(HANDLE h, ULONG flags)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != PNS_KIND) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_handle_close_if(h, o.get())) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (flags & 1) pns_forget((pns *)o->u.custom.data);
    return TRUE;
}

static NTSTATUS pns_err_nt(DWORD e)
{
    switch (e) {
    case ERROR_ALREADY_EXISTS: return (NTSTATUS)0xC0000035;            /* STATUS_OBJECT_NAME_COLLISION */
    case 1450 /* ERROR_NO_SYSTEM_RESOURCES */: return (NTSTATUS)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: return (NTSTATUS)0xC0000034;   /* STATUS_OBJECT_NAME_NOT_FOUND */
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC0000017;         /* STATUS_NO_MEMORY */
    case ERROR_TOO_MANY_OPEN_FILES: return (NTSTATUS)0xC000011F;       /* STATUS_TOO_MANY_OPENED_FILES */
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;
    default: return tt_sa_status(e, (NTSTATUS)0xC000000D);
    }
}
/* sa: a SECURITY_ATTRIBUTES made of the object attributes (create only); alias: NULL for none. *out on success. */
NTSTATUS tt_pns_open_nt(void *sa, const void *bd, const WCHAR *alias, bool create, DWORD access, bool inherit, HANDLE *out)
{
    if (!bd) return (NTSTATUS)0xC000000D;
    std::unique_ptr<uint8_t[]> snap;
    if (NTSTATUS st = pns_bd_snapshot(bd, snap, true)) return st;
    if (alias) for (const WCHAR *c = alias; *c; c++) if (*c == '\\') return (NTSTATUS)0xC0000033;   /* STATUS_OBJECT_NAME_INVALID */
    DWORD saved = tt_get_last_error();
    HANDLE h = pns_open(sa, snap.get(), alias, create, true, access, inherit, /*bd_probed=*/true);
    DWORD e = h ? 0 : tt_get_last_error();
    tt_set_last_error(saved);
    if (!h) return pns_err_nt(e);
    *out = h;
    return 0;
}
/* the namespace can no longer be opened; its handle (and the objects in it) stay, as ClosePrivateNamespace's
 * PRIVATE_NAMESPACE_FLAG_DESTROY before the close; requires DELETE (0x00010000) when handle access is tracked */
NTSTATUS tt_pns_delete_nt(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    if (v == -1 || v == -2 || v == -4 || v == -5 || v == -6) return (NTSTATUS)0xC0000024;   /* STATUS_OBJECT_TYPE_MISMATCH */
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, 0, &rights);
    if (!o) return (NTSTATUS)0xC0000008;
    if (o->type != TT_OBJ_CUSTOM || o->u.custom.kind != PNS_KIND) return (NTSTATUS)0xC0000024;
    if (rights && !(rights & 0x00010000u /* DELETE */)) return (NTSTATUS)0xC0000022;
    pns_forget((pns *)o->u.custom.data);
    return 0;
}

TT_EXPORTS("kernel32", pns,
    TT_X(CreateBoundaryDescriptorW), TT_X(CreateBoundaryDescriptorA), TT_X(DeleteBoundaryDescriptor),
    TT_X(AddSIDToBoundaryDescriptor), TT_X(AddIntegrityLabelToBoundaryDescriptor),
    TT_X(CreatePrivateNamespaceW), TT_X(CreatePrivateNamespaceA), TT_X(OpenPrivateNamespaceW), TT_X(OpenPrivateNamespaceA),
    TT_X(ClosePrivateNamespace))
