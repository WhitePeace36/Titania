/*
 * Kernel objects shared between Titania processes (there is no wineserver).
 *
 * An event, mutex or semaphore that another process can reach keeps its state in a page:
 *   - a memfd for an unnamed object inherited by a child (CreateProcess passes the fd)
 *   - a file in $XDG_RUNTIME_DIR/titania-<prefix hash>/ for a named object
 * The page holds a process-shared robust mutex (state changes), the state itself (same layout as
 * the process-local tt_*_state) and a futex word bumped on every change. Relay threads wait on the
 * futex words of all the process's shared objects (futex_waitv, one thread per 31 objects) and
 * wake the local waiters, so tt_wait needs no cross-process waiter lists.
 *
 * Named objects: every process holding one keeps a shared flock on its file. A file nobody holds
 * (left behind by a crash) is recognised by a successful exclusive lock and reinitialised, so
 * single-instance checks (CreateMutex + ERROR_ALREADY_EXISTS) stay right after crashes. The last
 * holder removes the file. Named pagefile sections (CreateFileMapping with a name) use the same
 * directory and rules.
 */
#include "titania.h"
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <time.h>
#include <unistd.h>
#include <string>
#include <vector>

extern void tt_obj_wake(tt_object *o);   /* sync.cpp: run the wake logic for this process's waiters */

namespace {
constexpr uint32_t PAGE_MAGIC = 0x4A425354;   /* "TSBJ" */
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
struct reg_entry { tt_object *o; tt_shobj *s; uint32_t last_seq; };
struct reg_group {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t ctl = 0;         /* bumped when the set changes (private futex) */
    unsigned n = 0;           /* grows only under groups_lock (and lock), shrinks under lock */
    bool running = false;     /* its relay thread started (under groups_lock) */
    reg_entry e[GROUP_HARD];
};
pthread_mutex_t groups_lock = PTHREAD_MUTEX_INITIALIZER;   /* taken before a group's lock */
std::vector<reg_group *> *groups;   /* never destroyed: no static destructor at exit while relays run */
unsigned groups_unstarted;          /* groups whose relay could not start (retried on the next registration) */
int relay_starts_left = -1;         /* test hook (TITANIA_TEST_HOOKS=1, TT_TEST_RELAY_STARTS=n): later thread starts fail */
uint64_t next_local_id;

struct futex_waitv_ { uint64_t val, uaddr; uint32_t flags, reserved; };   /* the same layout for 32-bit processes */
constexpr uint32_t FUTEX2_SIZE_U32_ = 0x02, FUTEX2_PRIVATE_ = 128;

void *relay_main(void *arg)
{
    reg_group *g = (reg_group *)arg;
    pthread_setname_np(pthread_self(), "tt-shobj-relay");
    futex_waitv_ w[GROUP_HARD + 1];
    tt_object *fire[GROUP_HARD];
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
void group_changed(reg_group *g)
{
    __atomic_add_fetch(&g->ctl, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &g->ctl, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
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
void reg_add(tt_object *o, tt_shobj *s)
{
    tt::ScopedLock gl(groups_lock);
    if (!groups) {
        groups = new std::vector<reg_group *>;
        const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TT_TEST_RELAY_STARTS");
        if (h && h[0] == '1' && n) relay_starts_left = atoi(n);
    }
    if (groups_unstarted)
        for (reg_group *c : *groups) if (!c->running && start_relay(c)) groups_unstarted--;
    reg_group *g = find_group(groups->size() < SOFT_RELAYS ? GROUP_SOFT : GROUP_HARD, true);
    if (!g) {
        g = new reg_group;
        if (start_relay(g)) groups->push_back(g);
        else {   /* no thread: share a running relay up to the hard limit rather than leave the object unwatched */
            reg_group *c = find_group(GROUP_HARD, true);
            if (!c) c = find_group(GROUP_HARD, false);   /* every relay full: watched once a thread starts */
            if (c) delete g, g = c;
            else { groups->push_back(g); groups_unstarted++; }
        }
    }
    tt::ScopedLock l(g->lock);
    unsigned i = g->n;
    g->e[i] = { o, s, __atomic_load_n(&s->p->seq, __ATOMIC_ACQUIRE) };
    s->group = g; s->slot = i;
    __atomic_store_n(&g->n, i + 1, __ATOMIC_RELAXED);
    group_changed(g);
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
    group_changed(g);
}

/* ---- pages ---- */
void init_page(tt_shared_page *p, int type, const tt_object *init)
{
    memset(p, 0, sizeof *p);
    pthread_mutexattr_t a; pthread_mutexattr_init(&a);
    pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
    pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
    pthread_mutex_init(&p->lock, &a);
    pthread_mutexattr_destroy(&a);
    p->type = (uint32_t)type;
    if (init) {
        if (type == TT_OBJ_EVENT) p->ev = init->u.event;
        else if (type == TT_OBJ_MUTEX) p->mx = init->u.mutex;
        else if (type == TT_OBJ_SEMAPHORE) p->sem = init->u.sem;
    }
    __atomic_store_n(&p->magic, PAGE_MAGIC, __ATOMIC_RELEASE);
}
uint64_t file_id(int fd)
{
    struct stat st;
    if (fstat(fd, &st)) return ++next_local_id;
    return ((uint64_t)st.st_dev << 40) ^ (uint64_t)st.st_ino;
}
tt_object *wrap(int fd, tt_shared_page *p, const char *path)
{
    tt_object *o = tt_object_new((int)p->type);
    o->sh = new tt_shobj{ p, fd, path ? strdup(path) : NULL, file_id(fd) };
    reg_add(o, o->sh);
    return o;
}

/* ---- the named namespace ---- */
std::string ns_dir(void)
{
    const char *rt = getenv("XDG_RUNTIME_DIR");
    uint64_t h = 1469598103934665603ull;
    for (const char *c = tt_prefix ? tt_prefix : ""; *c; c++) { h ^= (unsigned char)*c; h *= 1099511628211ull; }
    char b[48]; snprintf(b, sizeof b, "titania-%08llx", (unsigned long long)(h & 0xFFFFFFFF));
    std::string d = rt && *rt ? std::string(rt) + "/" + b : "/tmp/" + std::string(b) + "-" + std::to_string(getuid());
    mkdir(d.c_str(), 0700);
    return d;
}
/* "Global\x", "Local\x", "Session\1\x" share one namespace here (one session) */
const char *strip_namespace(const char *n)
{
    if (!strncmp(n, "Global\\", 7)) return n + 7;
    if (!strncmp(n, "Local\\", 6)) return n + 6;
    if (!strncmp(n, "Session\\", 8)) { const char *s = strchr(n + 8, '\\'); return s ? s + 1 : n; }
    return n;
}
/* object names are case-sensitive; '/' and '%' are escaped, long names hashed */
std::string ns_path(const char *kind, const char *name)
{
    std::string n = kind;
    for (const char *p = strip_namespace(name); *p; p++) {
        if (*p == '/' || *p == '%' || *p == '\\') { char e[4]; snprintf(e, sizeof e, "%%%02X", (unsigned char)*p); n += e; }
        else n += *p;
    }
    if (n.size() > 200) {
        uint64_t h = 1469598103934665603ull; for (unsigned char c : n) { h ^= c; h *= 1099511628211ull; }
        char b[40]; snprintf(b, sizeof b, "%s#%016llx", kind, (unsigned long long)h); n = b;
    }
    return ns_dir() + "/" + n;
}
/* open a namespace file and take our shared hold. *fresh: we (re)initialise it. -1 + *err on failure */
int ns_open(const std::string &path, bool create, bool *fresh, DWORD *err)
{
    *fresh = false;
    for (int attempt = 0; attempt < 4; attempt++) {
        int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
        if (fd < 0 && errno == ENOENT) {
            if (!create) { *err = ERROR_FILE_NOT_FOUND; return -1; }
            fd = open(path.c_str(), O_RDWR | O_CLOEXEC | O_CREAT | O_EXCL, 0600);
            if (fd < 0 && errno == EEXIST) continue;   /* lost a race: open the winner's */
            if (fd < 0) { *err = ERROR_ACCESS_DENIED; return -1; }
            flock(fd, LOCK_EX);   /* initialise before anyone uses it */
            *fresh = true;
            return fd;
        }
        if (fd < 0) { *err = ERROR_ACCESS_DENIED; return -1; }
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {   /* nobody holds it: left over from a dead process */
            if (!create) { flock(fd, LOCK_UN); close(fd); *err = ERROR_FILE_NOT_FOUND; return -1; }
            *fresh = true;
            return fd;
        }
        tt_ns_blocked++;      /* waits for a creator to finish, holding nothing: it may be stopped meanwhile (titania.h, no-suspend regions) */
        flock(fd, LOCK_SH);
        tt_ns_blocked--;
        return fd;
    }
    *err = ERROR_ACCESS_DENIED;
    return -1;
}
/* (a no-suspend region, and the exclusive hold ends here, not when the caller closes the descriptor: a thread
 * stopped by SuspendThread, or ended by TerminateThread, with that hold blocked every open of the name) */
void ns_release(int fd, const char *path)
{
    tt_nosuspend_enter();
    flock(fd, LOCK_UN);
    if (path && flock(fd, LOCK_EX | LOCK_NB) == 0) {   /* we were the last holder */
        struct stat a, b;
        if (!fstat(fd, &a) && !stat(path, &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev) unlink(path);
        flock(fd, LOCK_UN);
    }
    tt_nosuspend_leave();
}
}

/* ================================================================== API */

void tt_shobj_lock(tt_object *o)
{
    if (!o->sh) return;
    int r = pthread_mutex_lock(&o->sh->p->lock);
    if (r == EOWNERDEAD) pthread_mutex_consistent(&o->sh->p->lock);   /* a process died mid-change: the state words are still whole */
}
void tt_shobj_unlock(tt_object *o) { if (o->sh) pthread_mutex_unlock(&o->sh->p->lock); }
void tt_shobj_notify(tt_object *o)
{
    if (!o->sh) return;
    __atomic_add_fetch(&o->sh->p->seq, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &o->sh->p->seq, FUTEX_WAKE, 0x7FFFFFFF, NULL, NULL, 0);
}

bool tt_shobj_promote(tt_object *o)
{
    if (o->sh) return true;
    if (o->type != TT_OBJ_EVENT && o->type != TT_OBJ_MUTEX && o->type != TT_OBJ_SEMAPHORE) return false;
    int fd = memfd_create("titania-object", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, PAGE_SIZE_)) { if (fd >= 0) close(fd); return false; }
    tt_shared_page *p = (tt_shared_page *)mmap(NULL, PAGE_SIZE_, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) { close(fd); return false; }
    init_page(p, o->type, o);
    o->sh = new tt_shobj{ p, fd, NULL, file_id(fd) };
    reg_add(o, o->sh);
    return true;
}
tt_object *tt_shobj_attach(int fd)
{
    tt_shared_page *p = (tt_shared_page *)mmap(NULL, PAGE_SIZE_, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return NULL;
    if (__atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) != PAGE_MAGIC) { munmap(p, PAGE_SIZE_); return NULL; }
    return wrap(fd, p, NULL);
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
    munmap(s->p, PAGE_SIZE_);
    if (s->path) ns_release(s->fd, s->path);
    close(s->fd);
    free(s->path);
    delete s;
}

/* The exclusive flock a creator holds while it initialises a namespace file is a lock of Titania's like any
 * mutex: creating or opening a named object is a no-suspend region. (A thread stopped by SuspendThread between
 * ns_open and the downgrade blocked every other open of that name, in this process and in others.) */
struct NoSuspend { NoSuspend() { tt_nosuspend_enter(); } ~NoSuspend() { tt_nosuspend_leave(); } };
tt_object *tt_shobj_named(int type, const char *name, const tt_object *init, bool create, bool *existed, DWORD *err)
{
    NoSuspend region;
    *existed = false;
    std::string path = ns_path("o.", name);
    bool fresh;
    int fd = ns_open(path, create, &fresh, err);
    if (fd < 0) return NULL;
    if (fresh && ftruncate(fd, PAGE_SIZE_)) { ns_release(fd, path.c_str()); close(fd); *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    tt_shared_page *p = (tt_shared_page *)mmap(NULL, PAGE_SIZE_, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) { ns_release(fd, path.c_str()); close(fd); *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    if (fresh) {
        init_page(p, type, init);
        flock(fd, LOCK_SH);   /* downgrade: others may use it now */
    } else {
        if (__atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) != PAGE_MAGIC || p->type != (uint32_t)type) {
            munmap(p, PAGE_SIZE_); ns_release(fd, NULL); close(fd);
            *err = ERROR_INVALID_HANDLE;   /* the name belongs to another kind of object */
            return NULL;
        }
        *existed = true;
    }
    tt_object *o = wrap(fd, p, path.c_str());
    o->name = strdup(name);
    tt_named_register(o);
    return o;
}

int tt_named_section(const char *name, uint64_t size, bool create, bool *existed, uint64_t *out_size, DWORD *err)
{
    NoSuspend region;
    *existed = false;
    std::string path = ns_path("s.", name);
    bool fresh;
    int fd = ns_open(path, create, &fresh, err);
    if (fd < 0) return -1;
    if (fresh) {
        if (!size || ftruncate(fd, 0) || ftruncate(fd, (off_t)size)) { ns_release(fd, path.c_str()); close(fd); *err = size ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER; return -1; }
        flock(fd, LOCK_SH);
        *out_size = size;
    } else {
        struct stat st; fstat(fd, &st);
        *out_size = (uint64_t)st.st_size;
        *existed = true;
    }
    return fd;
}
void tt_named_section_release(int fd, const char *name)
{
    std::string path = ns_path("s.", name);
    ns_release(fd, path.c_str());
}
