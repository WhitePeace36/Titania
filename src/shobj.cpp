/*
 * Kernel objects shared between Titania processes (there is no wineserver).
 *
 * An event, mutex or semaphore that another process can reach keeps its state in a page:
 *   - a memfd for an unnamed object inherited by a child (CreateProcess passes the fd)
 *   - a file in $XDG_RUNTIME_DIR/titania-<prefix hash>/ for a named object
 * The page holds a process-shared robust mutex (state changes), the state itself (same layout as
 * the process-local tt_*_state) and a futex word bumped on every change. Each process runs one
 * relay thread that waits on the futex words of all its shared objects (futex_waitv) and wakes
 * its local waiters, so tt_wait needs no cross-process waiter lists.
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

/* ---- relay ---- */
struct reg_entry { tt_object *o; tt_shared_page *p; uint64_t id; uint32_t last_seq; };
pthread_mutex_t reg_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<reg_entry> reg;
uint32_t reg_ctl;             /* bumped when the set changes (private futex) */
bool relay_started;
uint64_t next_local_id;

struct futex_waitv_ { uint64_t val, uaddr; uint32_t flags, reserved; };
constexpr uint32_t FUTEX2_SIZE_U32_ = 0x02, FUTEX2_PRIVATE_ = 128;

void *relay_main(void *)
{
    pthread_setname_np(pthread_self(), "tt-shobj-relay");
    std::vector<futex_waitv_> w;
    std::vector<tt_object *> fire;
    for (;;) {
        bool overflow;
        {
            tt::ScopedLock l(reg_lock);
            w.clear();
            w.push_back({ __atomic_load_n(&reg_ctl, __ATOMIC_ACQUIRE), (uint64_t)(uintptr_t)&reg_ctl, FUTEX2_SIZE_U32_ | FUTEX2_PRIVATE_, 0 });
            for (const reg_entry &e : reg) {
                if (w.size() >= 128) break;
                w.push_back({ e.last_seq, (uint64_t)(uintptr_t)&e.p->seq, FUTEX2_SIZE_U32_, 0 });
            }
            overflow = reg.size() + 1 > 128;
        }
        struct timespec ts, *tp = NULL;
        if (overflow) { clock_gettime(CLOCK_MONOTONIC, &ts); ts.tv_nsec += 10 * 1000000; if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; } tp = &ts; }
        syscall(SYS_futex_waitv, w.data(), (unsigned)w.size(), 0, tp, CLOCK_MONOTONIC);
        fire.clear();
        {
            tt::ScopedLock l(reg_lock);
            for (reg_entry &e : reg) {
                uint32_t s = __atomic_load_n(&e.p->seq, __ATOMIC_ACQUIRE);
                if (s == e.last_seq) continue;
                e.last_seq = s;
                int r = __atomic_load_n(&e.o->refs, __ATOMIC_ACQUIRE);   /* skip objects being destroyed */
                while (r > 0 && !__atomic_compare_exchange_n(&e.o->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                if (r > 0) fire.push_back(e.o);
            }
        }
        for (tt_object *o : fire) {
            tt_obj_wake(o);
            tt_object_release(o);
        }
    }
    return NULL;
}
void reg_add(tt_object *o)
{
    tt::ScopedLock l(reg_lock);
    reg.push_back({ o, o->sh->p, o->sh->id, __atomic_load_n(&o->sh->p->seq, __ATOMIC_ACQUIRE) });
    if (!relay_started) {
        relay_started = true;
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 128 << 10);
        pthread_create(&th, &a, relay_main, NULL);
        pthread_attr_destroy(&a);
    }
    __atomic_add_fetch(&reg_ctl, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &reg_ctl, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
}
void reg_remove(tt_object *o)
{
    tt::ScopedLock l(reg_lock);
    for (size_t i = 0; i < reg.size(); i++) if (reg[i].o == o) { reg[i] = reg.back(); reg.pop_back(); break; }
    __atomic_add_fetch(&reg_ctl, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &reg_ctl, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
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
    reg_add(o);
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
    reg_add(o);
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
    reg_remove(o);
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
