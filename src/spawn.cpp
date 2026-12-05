/*
 * Child processes and job objects.
 *
 * CreateProcessW starts another titania (/proc/self/exe) with posix_spawn. The child gets:
 *   - the exact command line and the complete environment block through a shared page (memfd at
 *     fd 3, TITANIA_SPAWN_FD=3:<inode of the page>); it writes its 32-bit exit code back there
 *   - stdin/stdout/stderr from STARTUPINFO's handles (STARTF_USESTDHANDLES) or the parent's
 *   - the working directory (Titania's current directory is the host's)
 * Every other descriptor is closed in the child: Titania handle values are per process, so
 * inheriting handles beyond the three standard ones is not supported.
 *
 * Process handles wrap a pidfd. One native thread waits on all pidfds with epoll and signals the
 * process object when the child ends (tt_obj_lock + tt_obj_wake_locked: plain futex code, it has no TEB).
 *
 * Job objects keep their member processes; KILL_ON_JOB_CLOSE terminates them when the last job
 * handle closes; TerminateJobObject terminates them all. Resource limits are recorded, not enforced.
 * Named jobs are found within the process (not across processes).
 */
#include "titania.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <limits.h>
#include <sys/epoll.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/futex.h>
#include <unistd.h>
#include <string>
#include <vector>

#ifndef P_PIDFD
#define P_PIDFD 3
#endif

extern char **environ;
extern char **tt_env;
extern int tt_env_n;
extern pthread_mutex_t tt_env_lock;

tt_spawn_shared *tt_spawn_info;
extern "C" void tt_crt_inherit_fds(const BYTE *blob, size_t size);
int tt_anticheat_launcher(const char *unix_exe);   /* src/anticheat.cpp: 2 = Easy Anti-Cheat's EOS bootstrapper */
/* the parent of a live process (field 4 of /proc/<pid>/stat, after "(comm)"), taken when the handle is made: once the
 * process is reaped the pid may name another process */
static pid_t parent_of(pid_t pid)
{
    char sp[64], st[512]; snprintf(sp, sizeof sp, "/proc/%d/stat", (int)pid);
    int fd = open(sp, O_RDONLY | O_CLOEXEC); ssize_t n = fd >= 0 ? read(fd, st, sizeof st - 1) : -1; if (fd >= 0) close(fd);
    if (n <= 0) return 0;
    st[n] = 0; const char *q = strrchr(st, ')'); int pp;
    return q && sscanf(q + 1, " %*c %d", &pp) == 1 ? (pid_t)pp : 0;
}
static bool need_crt_fds;   /* the C runtime descriptor table is restored after the inherited handles */
constexpr uint32_t SPAWN_MAGIC = 0x54545350;   /* "PSTT" */
constexpr DWORD STILL_ACTIVE_ = 259;

namespace {
typedef std::u16string ws;
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
ws Wu(const char *s) { WCHAR *w = tt_u2w(s, -1); ws r((const char16_t *)w); free(w); return r; }
long futex(uint32_t *a, int op, uint32_t v, const struct timespec *ts = NULL) { return syscall(SYS_futex, a, op, v, ts, NULL, 0); }   /* shared (not PRIVATE): crosses processes */
int pidfd_open(pid_t pid) { return (int)syscall(SYS_pidfd_open, pid, 0); }
int pidfd_kill(int fd, int sig) { return (int)syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0); }
}

/* ================================================================== child side */

static void monitor_add(tt_object *o);
/* handles crossing a process boundary (inheritance, DuplicateHandle through the broker): an
 * object as a record plus an fd (a key: its path), and back. Threads, ports and the like stay home. */
static void monitor_add(tt_object *o);
/* our own copy of an object's fd: CreateProcess moves it above the child's targets itself (fd_at_least) and the
 * broker passes it over a socket, so any free number does. (A fixed base of 1024 failed under a descriptor limit
 * of 1024, bug 269: every inherited handle was lost; otherwise it grew the fd table past 1024: an RCU stall.) */
static int export_dup(int fd) { return fcntl(fd, F_DUPFD_CLOEXEC, 3); }
/* fd at `top` or above (its old number closed): a source below would be overwritten by an earlier dup2 in the child */
static bool fd_at_least(int &fd, int top)
{
    if (fd >= top) return true;
    int n = fcntl(fd, F_DUPFD_CLOEXEC, top);
    if (n < 0) return false;
    close(fd);
    fd = n;
    return true;
}
/* *fd_out is -2 on false when the object could be exported but its fd not copied (out of descriptors) */
bool tt_object_export(HANDLE h, tt_inherit_entry *e, int *fd_out, std::string *path)
{
    *fd_out = -1; path->clear();
    tt::Ref o = tt::handle(h, 0);
    if (!o) return false;
    *e = tt_inherit_entry();
    e->handle = (uint32_t)(uintptr_t)h; e->type = (uint32_t)o->type;
    e->pad = tt_handle_access(h);   /* granted access (sections): a read-only handle stays read-only */
    int src = -1;
    switch (o->type) {
    case TT_OBJ_FILE: {
        e->flags = (o->u.file.overlapped ? 1 : 0) | (o->u.file.append ? 2 : 0);
        extern bool tt_pipe_inherit_info(tt_object *o, int *fd, std::string *path, uint32_t *flags);
        if (o->u.file.pipe) {   /* named pipe end: a waiting server instance passes its listening socket */
            uint32_t pflags = 0;
            if (!tt_pipe_inherit_info(o.get(), &src, path, &pflags)) return false;
            e->flags |= pflags;
            break;
        }
        src = o->u.file.fd;
        e->flags |= (uint32_t)o->u.file.link << 16;   /* the receiver's deletes and renames act on the link too */
        if (o->u.file.path) *path = o->u.file.path;
        extern bool tt_share_info(tt_object *o, uint8_t *acc, uint8_t *deny);
        uint8_t acc, deny;   /* the receiver registers the open's share state too (share.cpp) */
        if (tt_share_info(o.get(), &acc, &deny)) e->flags |= 0x8000u | (uint32_t)acc << 8 | (uint32_t)deny << 11;
        break;
    }
    case TT_OBJ_MAPPING:
        /* a SEC_RESERVE section: the receiver's views all committed, this process's from now on too (kernel32_vm.cpp) */
        e->a = o->u.mapping.size; e->b = o->u.mapping.prot & ~0x4000000u;
        tt_memory_section_shared(o->u.mapping.rsec);
        if (o->u.mapping.held && !o->name_released) {   /* a file-backed named section: the file and a hold of its own (shobj.cpp) */
            int b = tt_named_section_bundle(o->u.mapping.fd, o->u.mapping.hold);
            if (b >= 0) { e->flags = 0x20; *fd_out = export_dup(b); close(b); if (*fd_out < 0) *fd_out = -2; return *fd_out >= 0; }
        }
        src = o->u.mapping.fd;
        break;
    case TT_OBJ_EVENT: case TT_OBJ_MUTEX: case TT_OBJ_SEMAPHORE: case TT_OBJ_TIMER: {
        tt_obj_lock(o.get());
        bool ok = tt_shobj_promote(o.get());
        tt_obj_unlock(o.get());
        if (ok) src = o->sh->fd;
        break;
    }
    case TT_OBJ_PROCESS: e->a = (uint64_t)o->u.process.pid; return true;
    case TT_OBJ_KEY: {   /* no fd: the key's path (registry.cpp), the registry is the prefix's */
        extern bool tt_key_export(tt_object *o, std::string *path, uint32_t *flags, int *view);
        int view;
        if (!tt_key_export(o.get(), path, &e->flags, &view) || path->size() >= 1000) { path->clear(); return false; }
        e->a = (uint64_t)view;
        return true;
    }
    default: return false;
    }
    if (src < 0) return false;
    /* a named object or section: the receiver's own hold on the name (shobj.cpp) */
    bool named = o->type == TT_OBJ_MAPPING ? o->name && !o->name_released && !o->u.mapping.held
                                           : o->sh && __atomic_load_n(&o->sh->path, __ATOMIC_ACQUIRE);
    int held = -1;
    if (named) { extern int tt_ns_hold(int fd); held = tt_ns_hold(src); }
    *fd_out = export_dup(held >= 0 ? held : src);   /* our own copy: the object may go away meanwhile */
    if (held >= 0) close(held);
    if (*fd_out < 0) *fd_out = -2;
    return *fd_out >= 0;
}
/* takes the fd */
tt_object *tt_object_import(const tt_inherit_entry *e, int fd, const char *path)
{
    tt_object *o = NULL;
    switch (e->type) {
    case TT_OBJ_FILE:
        if (e->flags & 16) {   /* named pipe end */
            extern tt_object *tt_pipe_inherited(int fd, const char *path, uint32_t flags, bool overlapped);
            o = tt_pipe_inherited(fd, path, e->flags, e->flags & 1);
            break;
        }
        o = tt_object_new(TT_OBJ_FILE);
        o->u.file.fd = fd;
        o->u.file.overlapped = e->flags & 1; o->u.file.append = (e->flags & 2) != 0;
        o->u.file.link = (uint8_t)((e->flags >> 16) & 3);
        if (path) o->u.file.path = strdup(path);
        if (e->flags & 0x8000u) { extern void tt_share_adopt(tt_object *o, uint8_t acc, uint8_t deny); tt_share_adopt(o, (e->flags >> 8) & 7, (e->flags >> 11) & 7); }
        break;
    case TT_OBJ_MAPPING:
        if (e->flags & 0x20) {   /* a file-backed named section: the file and our hold (tt_named_section_bundle) */
            int data, hold, slot;
            if (!tt_named_section_unbundle(fd, &data, &hold, &slot)) return NULL;   /* (took the fd) */
            o = tt_object_new(TT_OBJ_MAPPING);
            o->u.mapping.fd = data; o->u.mapping.size = e->a; o->u.mapping.prot = (DWORD)e->b;
            o->u.mapping.hold = hold; o->u.mapping.slot = slot; o->u.mapping.held = true;
            break;
        }
        o = tt_object_new(TT_OBJ_MAPPING);
        o->u.mapping.fd = fd; o->u.mapping.size = e->a; o->u.mapping.prot = (DWORD)e->b;
        break;
    case TT_OBJ_EVENT: case TT_OBJ_MUTEX: case TT_OBJ_SEMAPHORE: case TT_OBJ_TIMER:
        o = tt_shobj_attach(fd);
        break;
    case TT_OBJ_KEY: {
        extern tt_object *tt_key_import(const char *path, uint32_t flags, int view);
        o = tt_key_import(path, e->flags, (int)e->a);
        break;
    }
    case TT_OBJ_PROCESS: {
        if ((pid_t)e->a == getpid()) { o = tt_object_new(TT_OBJ_PROCESS); o->u.process.pid = getpid(); o->u.process.pidfd = pidfd_open(getpid()); o->u.process.status = STILL_ACTIVE_; break; }
        int pfd = pidfd_open((pid_t)e->a);
        if (pfd < 0) break;
        o = tt_object_new(TT_OBJ_PROCESS);
        o->u.process.pid = (pid_t)e->a; o->u.process.pidfd = pfd; o->u.process.status = STILL_ACTIVE_; o->u.process.ppid = parent_of((pid_t)e->a);
        monitor_add(o);
        break;
    }
    }
    if (!o && fd >= 0) close(fd);
    return o;
}

/* The integrity level of each child we started, recorded at CreateProcess from the token we gave it (review 145
 * follow-up): the handle broker serves a request from one of our children with the lower of the level it claims
 * and this one, so a sandboxed child (Chromium's renderer) cannot claim more than it was started with. Keyed by pid
 * and start time (a reused pid is not the child). Not a boundary beyond our own children (see hbroker.cpp). */
namespace {
struct child_il_entry { pid_t pid; uint64_t start; DWORD il; };
std::vector<child_il_entry> child_ils;
pthread_mutex_t child_il_lock = PTHREAD_MUTEX_INITIALIZER;
}
/* (called with child_il_lock held since before posix_spawn: the broker's lookup of a child that asks at once waits for
 * the record, review 168 L3) */
static void child_il_record_locked(pid_t pid, DWORD il)
{
    extern uint64_t tt_proc_start(pid_t pid);
    uint64_t start = tt_proc_start(pid);
    for (auto &c : child_ils) if (c.pid == pid) { c = { pid, start, il }; return; }
    if (child_ils.size() >= 4096) child_ils.erase(child_ils.begin());
    child_ils.push_back({ pid, start, il });
}
/* the level recorded for pid when it is a child of ours (still the same process); false: not one */
bool tt_spawn_child_il(pid_t pid, DWORD *il)
{
    extern uint64_t tt_proc_start(pid_t pid);
    uint64_t start = 0; bool have = false;
    {
        tt::ScopedLock l(child_il_lock);
        for (auto &c : child_ils) if (c.pid == pid) { *il = c.il; start = c.start; have = true; break; }
    }
    return have && start && tt_proc_start(pid) == start;
}

static int main_end_fd = -1;   /* the end pipe of our primary thread (TT_SPAWN_MAIN_THREAD) */
static bool main_shared(void) { return tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_MAIN_THREAD); }
static uint64_t parent_start;   /* the creator's start time (its identity with its pid) */
/* The broker's thread calls (suspend, resume, context, terminate on our main thread) come only from the process that
 * created us: our main thread's handle cannot leave it (thread objects are not exported). A top-level process (no
 * creator of ours) refuses them all. (Review 106 R1: any process of the user could suspend or redirect the main thread
 * of any Titania process.) */
bool tt_spawn_thread_caller_ok(pid_t peer)
{
    extern uint64_t tt_proc_start(pid_t pid);
    if (!main_shared() || peer <= 0 || (uint32_t)peer != tt_spawn_info->parent_pid || !parent_start) return false;
    return tt_proc_start(peer) == parent_start;
}
void tt_spawn_child_init(void)
{
    const char *fd_s = getenv("TITANIA_SPAWN_FD");
    if (!fd_s) return;
    int fd = atoi(fd_s);
    const char *ino_s = strchr(fd_s, ':');
    unsigned long long ino = ino_s ? strtoull(ino_s + 1, NULL, 10) : 0;
    struct stat st;
    if (!ino_s) {
        /* the old form "<fd>" (a parent from an older runtime, e.g. a running game across a package upgrade): accepted
         * only when the descriptor is the page CreateProcess makes; else said once, not silently a top-level start
         * (review 88 L2) */
        char lp[64], tgt[64];
        snprintf(lp, sizeof lp, "/proc/self/fd/%d", fd);
        ssize_t tl = readlink(lp, tgt, sizeof tgt - 1);
        if (tl > 0) tgt[tl] = 0;
        if (tl > 0 && !strncmp(tgt, "/memfd:titania-spawn ", 21) && !fstat(fd, &st)) { ino = (unsigned long long)st.st_ino; ino_s = fd_s; }
        else tt_log("TITANIA_SPAWN_FD=%s names no CreateProcess page (no inode): ignored, the program starts on its own\n", fd_s);
    }
    unsetenv("TITANIA_SPAWN_FD");   /* not for our own children */
    /* "<fd>:<inode of the page>": only the page CreateProcess made for this process. A program that starts a
     * process itself with the environment it was started with (the EOS anti-cheat bootstrapper: fork + execve
     * with /proc/self/environ, which unsetenv does not change) passes the variable on; whatever is at that
     * descriptor number there is not ours (bug: it was mapped and closed) */
    if (!ino_s || fstat(fd, &st) || (unsigned long long)st.st_ino != ino || st.st_size < (off_t)sizeof(tt_spawn_shared)) return;
    void *m = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED || ((tt_spawn_shared *)m)->magic != SPAWN_MAGIC) return;
    tt_spawn_info = (tt_spawn_shared *)m;
    tt_elevated = (tt_spawn_info->flags & TT_SPAWN_ELEVATED) != 0;   /* the parent's token (or Explorer's filtered one) in either mode */
    /* Adopt CreateProcessAsUser's primary token before tt_hbroker_start() opens the broker socket, so early
     * cross-process requests (e.g. a sibling's TT_VM_PINFO) see the token's real integrity level immediately. */
    if ((tt_spawn_info->flags & TT_SPAWN_HAS_TOKEN) && tt_spawn_info->token_size &&
        (uint64_t)tt_spawn_info->token_off + tt_spawn_info->token_size <= tt_spawn_info->size)
        tt_token_adopt((const uint8_t *)m + tt_spawn_info->token_off, tt_spawn_info->token_size, false);
    if (tt_spawn_info->flags & TT_SPAWN_CTRL_C_OFF) tt_ctrl_c_set_ignored(true);
    if (tt_spawn_info->flags & TT_SPAWN_SESSION0) tt_session0 = true;
    need_crt_fds = tt_spawn_info->size >= sizeof(tt_spawn_shared) && tt_spawn_info->reserved2_size;

    TT_TRACE("started by CreateProcess: %u inherited handles\n", tt_spawn_info->inherit_count);
    /* inherited handles, at the values the parent used, before anything else allocates one */
    const tt_inherit_entry *e = (const tt_inherit_entry *)((const BYTE *)m + tt_spawn_info->inherit_off);
    /* the C runtime's inherited descriptors need their numbers: inherited handles that arrived there move up */
    const BYTE *crt = need_crt_fds ? (const BYTE *)m + tt_spawn_info->reserved2_off : NULL;
    int crt_count = 0;
    if (crt) { memcpy(&crt_count, crt, sizeof crt_count); if (crt_count < 0 || (size_t)crt_count * (1 + sizeof(HANDLE)) + sizeof(int) > tt_spawn_info->reserved2_size) crt_count = 0; }
    if (main_shared()) {
        extern uint64_t tt_proc_start(pid_t pid);
        parent_start = tt_proc_start((pid_t)tt_spawn_info->parent_pid);
    }
    if (main_shared()) {
        /* the end pipe of the primary thread: above the C runtime's descriptor numbers, within the first 64 (growing
         * the descriptor table of a process with threads waits for an RCU grace period: 5 ms on every start) */
        int efd = tt_spawn_info->main_end_fd;
        if (efd >= 3) { main_end_fd = fcntl(efd, F_DUPFD_CLOEXEC, crt_count > 16 ? crt_count : 16); close(efd); }
    }
    for (uint32_t i = 0; tt_spawn_info->inherit_off && i < tt_spawn_info->inherit_count; i++, e++) {
        int ifd = e->type == TT_OBJ_PROCESS || e->type == TT_OBJ_KEY ? -1 : 4 + (int)e->fd_slot;
        if (ifd >= 3 && ifd < crt_count && (crt[sizeof(int) + ifd] & 0x01)) {
            int nfd = fcntl(ifd, F_DUPFD_CLOEXEC, crt_count > 256 ? crt_count : 256);
            if (nfd >= 0) { close(ifd); ifd = nfd; }
        }
        if (ifd >= 0) fcntl(ifd, F_SETFD, FD_CLOEXEC);
        tt_object *o = tt_object_import(e, ifd, e->path_off ? (const char *)m + e->path_off : NULL);
        if (!o) TT_TRACE("inherited handle %#x (object type %u) could not be imported\n", e->handle, e->type);
        else if (!tt_handle_install((HANDLE)(uintptr_t)e->handle, o, 1)) {
            TT_TRACE("inherited handle %#x: the value is taken already\n", e->handle);
            tt_object_release(o);
        }
        else if (e->pad) tt_handle_set_access((HANDLE)(uintptr_t)e->handle, e->pad);
    }
    if (need_crt_fds) {   /* CRT descriptors at their numbers, from the handles just installed */
        tt_crt_inherit_fds((const BYTE *)m + tt_spawn_info->reserved2_off, tt_spawn_info->reserved2_size);
    }
}
/* main(), before the setup: the id of the program's main thread for the parent, from the page at its descriptor
 * (tt_spawn_child_init checks and maps it later) */
void tt_spawn_publish_tid_early(DWORD tid)
{
    const char *fd_s = getenv("TITANIA_SPAWN_FD"), *ino_s = fd_s ? strchr(fd_s, ':') : NULL;
    if (!ino_s) return;
    int fd = atoi(fd_s);
    struct stat st;
    if (fstat(fd, &st) || (unsigned long long)st.st_ino != strtoull(ino_s + 1, NULL, 10) || st.st_size < (off_t)sizeof(tt_spawn_shared)) return;
    tt_spawn_shared *sh = (tt_spawn_shared *)mmap(NULL, sizeof *sh, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (sh == MAP_FAILED) return;
    if (sh->magic == SPAWN_MAGIC && (sh->flags & TT_SPAWN_MAIN_THREAD)) {
        __atomic_store_n(&sh->main_tid, (uint32_t)tid, __ATOMIC_RELEASE);
        futex(&sh->main_tid, FUTEX_WAKE, INT32_MAX);
    }
    munmap(sh, sizeof *sh);
}
void tt_spawn_main_started(DWORD tid, void *teb)
{
    if (!main_shared()) return;
    tt_spawn_info->main_teb = (uint64_t)(uintptr_t)teb;
    __atomic_store_n(&tt_spawn_info->main_tid, (uint32_t)tid, __ATOMIC_RELEASE);
    futex(&tt_spawn_info->main_tid, FUTEX_WAKE, INT32_MAX);   /* CreateProcess waits for it */
}
/* tt_load_exe, once the image is mapped and PEB.ImageBaseAddress set, before its imports: our PEB for the parent's
 * NtQueryInformationProcess (what a Windows child that has not started yet shows; ProcessParameters are filled) */
void tt_spawn_publish_peb(void)
{
    if (!main_shared() || !(tt_spawn_info->flags & TT_SPAWN_HAS_PEB)) return;   /* an older parent's page has no such field */
    __atomic_store_n(&tt_spawn_info->main_peb, (uint64_t)(uintptr_t)tt_peb, __ATOMIC_RELEASE);
    __atomic_add_fetch(&tt_spawn_info->main_seq, 1, __ATOMIC_RELEASE);
    futex(&tt_spawn_info->main_seq, FUTEX_WAKE, INT32_MAX);
}
/* The parent may read and change the initial context while we wait (Get/SetThreadContext on the thread handle of a
 * CREATE_SUSPENDED child), or end us (TerminateThread: main_state goes to TT_MAIN_ENDED and the process is killed). */
bool tt_spawn_child_wait_resume(const CONTEXT *init, CONTEXT *start)
{
    if (!tt_spawn_info) return false;
    tt_spawn_shared *sh = tt_spawn_info;
    bool shared = main_shared();
    if (shared) {
        static_assert(sizeof(CONTEXT) <= sizeof sh->ctx, "CONTEXT in the spawn page");
        memcpy(sh->ctx, init, sizeof *init);
        sh->ctx_machine = TT_64 ? 0x8664 : 0x14C;
        uint32_t st = TT_MAIN_STARTING;
        __atomic_compare_exchange_n(&sh->main_state, &st, TT_MAIN_READY, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        futex(&sh->main_state, FUTEX_WAKE, INT32_MAX);
    }
    bool tok = sh->flags & TT_SPAWN_HAS_TOKEN;
    while (__atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE)) futex(&sh->suspended, FUTEX_WAIT, 1);
    /* the impersonation token the parent put on this thread while it waited (Chromium's sandbox: its initial token) */
    uint32_t isz = tok ? __atomic_load_n(&sh->imp_size, __ATOMIC_ACQUIRE) : 0;
    if (isz && isz <= sh->imp_cap && (uint64_t)sh->imp_off + sh->imp_cap <= sh->size) tt_token_adopt((const uint8_t *)sh + sh->imp_off, isz, true);
    if (!shared) return false;
    uint32_t st = TT_MAIN_READY;
    if (!__atomic_compare_exchange_n(&sh->main_state, &st, TT_MAIN_RUNNING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        for (;;) pause();   /* TerminateThread came first: the parent kills the process */
    futex(&sh->main_state, FUTEX_WAKE, INT32_MAX);
    if (!__atomic_load_n(&sh->ctx_dirty, __ATOMIC_ACQUIRE)) return false;
    memcpy(start, sh->ctx, sizeof *start);
    return true;
}
/* the thread ended and the process lives on (or is about to end with that code): the parent's handle is signalled */
void tt_spawn_main_ended(DWORD code)
{
    if (!main_shared()) return;
    tt_spawn_shared *sh = tt_spawn_info;
    if (__atomic_exchange_n(&sh->main_state, TT_MAIN_ENDED, __ATOMIC_ACQ_REL) == TT_MAIN_ENDED) return;
    sh->main_exit_code = code;   /* (read by the parent once the pipe says so) */
    __atomic_thread_fence(__ATOMIC_RELEASE);
    futex(&sh->main_state, FUTEX_WAKE, INT32_MAX);
    int fd = __atomic_exchange_n(&main_end_fd, -1, __ATOMIC_ACQ_REL);
    if (fd >= 0) { ssize_t r = write(fd, "e", 1); (void)r; close(fd); }
}

/* ================================================================== exit monitor (native thread) */

static int monitor_epoll = -1;
static pthread_mutex_t monitor_lock = PTHREAD_MUTEX_INITIALIZER;

static DWORD exit_code_of(tt_object *o, const siginfo_t *si, bool have_si)
{
    tt_spawn_shared *sh = o->u.process.shared;
    if (sh) {
        uint32_t e;
        while ((e = __atomic_load_n(&sh->exited, __ATOMIC_ACQUIRE)) == 2) sched_yield();   /* a claimed end is publishing its code */
        if (e) return sh->exit_code;
    }
    if (!have_si) return 0;   /* not our child: Windows would know, Linux does not tell */
    if (si->si_code == CLD_EXITED) return (DWORD)si->si_status;
    switch (si->si_status) {
    case SIGSEGV: case SIGBUS: return 0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    case SIGILL: return 0xC000001D;                 /* STATUS_ILLEGAL_INSTRUCTION */
    case SIGFPE: return 0xC0000094;                 /* STATUS_INTEGER_DIVIDE_BY_ZERO */
    case SIGABRT: return 3;                         /* abort() */
    case SIGINT: return 0xC000013A;                 /* STATUS_CONTROL_C_EXIT */
    default: return 1;
    }
}
static void jobs_process_exited(tt_object *o, DWORD code);
/* ---- the primary thread of a child (a thread object without a tt_thread). It has ended when the child says so
 * through the shared page and its end pipe, or when the process ends (the pipe's other end closes): then its exit
 * code is the process's, known once the process monitor has it. */
static void rthread_signal(tt_object *t, DWORD code)
{
    tt_obj_lock(t);
    if (!t->u.thread.ended) { t->u.thread.exit_code = code; __atomic_store_n(&t->u.thread.ended, true, __ATOMIC_RELEASE); tt_obj_wake_locked(t); }
    tt_obj_unlock(t);
}
/* the monitor: the end pipe is readable or closed. Takes over the monitor's reference. */
static void rthread_end_seen(tt_object *t)
{
    epoll_ctl(monitor_epoll, EPOLL_CTL_DEL, t->u.thread.end_fd, NULL);
    close(t->u.thread.end_fd);
    t->u.thread.end_fd = -1;
    if (t->u.thread.byid) {   /* a thread of another process (its thread pidfd): its exit code is that process's business */
        rthread_signal(t, t->u.thread.exit_code);
        tt_object_release(t);
        return;
    }
    tt_object *p = t->u.thread.proc;
    tt_spawn_shared *sh = p->u.process.shared;
    futex(&sh->main_tid, FUTEX_WAKE, INT32_MAX);   /* a CreateProcess still waiting for the id: the child is gone */
    if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) == TT_MAIN_ENDED) {
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        rthread_signal(t, sh->main_exit_code);
        tt_object_release(t);
        return;
    }
    tt_obj_lock(p);
    if (!p->u.process.exited) { p->u.process.main_thread = t; tt_obj_unlock(p); return; }   /* the process monitor finishes it */
    DWORD code = p->u.process.status;
    tt_obj_unlock(p);
    rthread_signal(t, code);
    tt_object_release(t);
}
static void *monitor_main(void *)
{
    pthread_setname_np(pthread_self(), "tt-children");
    for (;;) {
        struct epoll_event ev[16];
        int n = epoll_wait(monitor_epoll, ev, 16, -1);
        if (n < 0) { if (errno == EINTR) continue; return NULL; }
        for (int i = 0; i < n; i++) {
            tt_object *o = (tt_object *)ev[i].data.ptr;
            if (o->type == TT_OBJ_THREAD) { rthread_end_seen(o); continue; }
            siginfo_t si = {};
            bool have = waitid((idtype_t)P_PIDFD, (id_t)o->u.process.pidfd, &si, WEXITED) == 0;
            epoll_ctl(monitor_epoll, EPOLL_CTL_DEL, o->u.process.pidfd, NULL);
            DWORD code = exit_code_of(o, &si, have);
            TT_TRACE("child %d ended: exit code %#x%s\n", (int)o->u.process.pid, code, have && si.si_code != CLD_EXITED ? " (signal)" : "");
            tt_obj_lock(o);
            o->u.process.status = code;
            o->u.process.exited = true;
            tt_obj_wake_locked(o);
            tt_object *mt = o->u.process.main_thread;   /* its primary thread ended with it */
            o->u.process.main_thread = NULL;
            tt_obj_unlock(o);
            if (mt) { rthread_signal(mt, code); tt_object_release(mt); }
            jobs_process_exited(o, code);
            tt_object_release(o);   /* the monitor's reference */
        }
    }
}
/* takes a reference for the monitor */
static void monitor_start(void)
{
    pthread_mutex_lock(&monitor_lock);
    if (monitor_epoll < 0) {
        monitor_epoll = epoll_create1(EPOLL_CLOEXEC);
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 64 << 10);
        pthread_create(&th, &a, monitor_main, NULL);
        pthread_attr_destroy(&a);
    }
    pthread_mutex_unlock(&monitor_lock);
}
static void monitor_add(tt_object *o)
{
    monitor_start();
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    struct epoll_event ev = {}; ev.events = EPOLLIN; ev.data.ptr = o;
    if (epoll_ctl(monitor_epoll, EPOLL_CTL_ADD, o->u.process.pidfd, &ev)) tt_object_release(o);
}

/* watches the end pipe of a child's primary thread; takes a reference for the monitor */
static void monitor_add_thread(tt_object *t)
{
    __atomic_add_fetch(&t->refs, 1, __ATOMIC_ACQ_REL);
    struct epoll_event ev = {}; ev.events = EPOLLIN; ev.data.ptr = t;   /* (EPOLLHUP is always reported) */
    if (epoll_ctl(monitor_epoll, EPOLL_CTL_ADD, t->u.thread.end_fd, &ev)) {
        close(t->u.thread.end_fd); t->u.thread.end_fd = -1;
        tt_object_release(t);
    }
}

void tt_process_object_destroy(tt_object *o)
{
    if (o->u.process.main_thread) tt_object_release(o->u.process.main_thread);
    if (o->u.process.pidfd >= 0) close(o->u.process.pidfd);
    if (o->u.process.shared) munmap(o->u.process.shared, o->u.process.shared->size);
    if (o->u.process.wpm) tt_wpm_cache_free(o->u.process.wpm);
}

/* the id of a new child's primary thread: Windows knows it when CreateProcess returns, here it is the Linux id of a
 * thread the child makes early in its start. Waits for it, unless the child ends first (its end pipe closes: the
 * monitor wakes us). 0 if it never came (a child that does not publish it). */
static DWORD main_tid_wait(tt_object *p)
{
    tt_spawn_shared *sh = p->u.process.shared;
    uint64_t start = tt_monotonic_100ns();
    for (;;) {
        uint32_t tid = __atomic_load_n(&sh->main_tid, __ATOMIC_ACQUIRE);
        if (tid) return tid;
        struct pollfd pf = { p->u.process.pidfd, POLLIN, 0 };
        if (p->u.process.pidfd < 0 || poll(&pf, 1, 0) != 0) return 0;   /* it has ended */
        /* (a child of another runtime version never publishes it: GetThreadId reads it later if it comes) */
        if (tt_monotonic_100ns() - start > 50000000ull) { tt_log("CreateProcess: child %d did not start its main thread in 5 s\n", (int)p->u.process.pid); return 0; }
        struct timespec ts = { 0, 100000000 };
        syscall(SYS_futex, &sh->main_tid, FUTEX_WAIT, 0, &ts, NULL, 0);
    }
}

/* ================================================================== CreateProcess */

namespace {
struct STARTUPINFOW_ { DWORD cb; WCHAR *lpReserved, *lpDesktop, *lpTitle; DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
                       WORD wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError; };
struct PROCESS_INFORMATION_ { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; };
TT_ASSERT64(sizeof(STARTUPINFOW_) == 104 && sizeof(PROCESS_INFORMATION_) == 24, "process structs");

/* subsys: the optional header's Subsystem (2 GUI, 3 console; 0: no PE header) */
bool is_pe(const std::string &unix_path, int *subsys = nullptr)
{
    if (subsys) *subsys = 0;
    int fd = open(unix_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char mz[2] = {}; bool ok = read(fd, mz, 2) == 2 && mz[0] == 'M' && mz[1] == 'Z';
    uint32_t lfanew = 0, sig = 0; uint16_t ss = 0;
    if (ok && subsys && pread(fd, &lfanew, 4, 0x3C) == 4 && lfanew < 0x10000000u && pread(fd, &sig, 4, lfanew) == 4 && sig == 0x4550
        && pread(fd, &ss, 2, (off_t)lfanew + 4 + 20 + 68 /* Subsystem: the same place in PE32 and PE32+ */) == 2)
        *subsys = ss;
    close(fd);
    return ok;
}
bool exists_file(const ws &win, std::string &unix_out)
{
    char *u = tt_w2u((const WCHAR *)win.c_str(), -1), *x = tt_win_to_unix(u); free(u);
    if (!x) return false;
    struct stat st; bool ok = !stat(x, &st) && S_ISREG(st.st_mode);
    if (ok) unix_out = x;
    free(x);
    return ok;
}
/* CreateProcess's search: the parent's image directory, the current directory, system32, the Windows
 * directory, then PATH; ".exe" is appended when the name has no extension */
bool find_exe(ws name, std::string &unix_out)
{
    if (name.empty()) return false;
    size_t slash = name.find_last_of(u"\\/");
    if (name.find(u'.', slash == ws::npos ? 0 : slash) == ws::npos) name += u".exe";
    bool has_dir = slash != ws::npos || (name.size() > 1 && name[1] == u':');
    if (has_dir) return exists_file(name, unix_out);
    std::vector<ws> dirs;
    if (tt_main_module && tt_main_module->win_path) { ws p = W(tt_main_module->win_path); size_t s = p.find_last_of(u'\\'); if (s != ws::npos) dirs.push_back(p.substr(0, s)); }
    dirs.push_back(u".");
    dirs.push_back(u"C:\\windows\\system32");
    dirs.push_back(u"C:\\windows");
    char *path = tt_env_get("PATH");
    if (path) {
        ws p = Wu(path); free(path);
        size_t a = 0;
        while (a <= p.size()) { size_t b = p.find(u';', a); if (b == ws::npos) b = p.size(); if (b > a) dirs.push_back(p.substr(a, b - a)); a = b + 1; }
    }
    for (const ws &d : dirs) if (exists_file(d + u"\\" + name, unix_out)) return true;
    return false;
}
/* the program from the command line: a quoted first token, or the shortest space-separated
 * prefix that names a file ("C:\Program Files\x.exe a" tries "C:\Program" first) */
bool program_from_cmdline(const ws &cmd, std::string &unix_out)
{
    size_t i = 0; while (i < cmd.size() && (cmd[i] == u' ' || cmd[i] == u'\t')) i++;
    if (i < cmd.size() && cmd[i] == u'"') {
        size_t e = cmd.find(u'"', i + 1);
        return find_exe(cmd.substr(i + 1, e == ws::npos ? ws::npos : e - i - 1), unix_out);
    }
    for (size_t e = i; ; ) {
        e = cmd.find_first_of(u" \t", e);
        if (find_exe(cmd.substr(i, e == ws::npos ? ws::npos : e - i), unix_out)) return true;
        if (e == ws::npos) return false;
        while (e < cmd.size() && (cmd[e] == u' ' || cmd[e] == u'\t')) e++;
    }
}
int fd_of(HANDLE h)
{
    if (!h || h == (HANDLE)(LONG_PTR)-1) return -1;
    if (h == (HANDLE)(LONG_PTR)-10 || h == (HANDLE)(LONG_PTR)-11 || h == (HANDLE)(LONG_PTR)-12) h = tt_std_handle(-(int)(LONG_PTR)h - 10);
    tt::Ref o = tt::handle(h, 0);
    if (!o) return -1;
    if (o->type == TT_OBJ_FILE) return o->u.file.fd;
    return -1;
}
ws env_block_of_parent()
{
    ws b;
    pthread_mutex_lock(&tt_env_lock);
    for (int i = 0; i < tt_env_n; i++) { b += Wu(tt_env[i]); b += u'\0'; }
    pthread_mutex_unlock(&tt_env_lock);
    if (b.empty()) b += u'\0';
    b += u'\0';
    return b;
}
ws env_block_from(const void *env, bool unicode)
{
    ws b;
    if (unicode) {
        const char16_t *p = (const char16_t *)env;
        while (*p) { size_t n = std::char_traits<char16_t>::length(p); b.append(p, n + 1); p += n + 1; }
    } else {
        const char *p = (const char *)env;
        while (*p) { size_t n = strlen(p); WCHAR *w = tt_acp2w(p, (int)n); b += (const char16_t *)w; free(w); b += u'\0'; p += n + 1; }   /* an ANSI block: the ANSI code page */
    }
    if (b.empty()) b += u'\0';
    b += u'\0';
    return b;
}
std::vector<tt_object *> children;   /* for OpenProcess on our own children */
pthread_mutex_t children_lock = PTHREAD_MUTEX_INITIALIZER;
} // namespace

/* Console process groups (GenerateConsoleCtrlEvent). A process started from the host is the root of its own
 * group (id = its pid); CreateProcess children join the parent's group unless CREATE_NEW_PROCESS_GROUP. */
DWORD tt_console_ctrl_group(void)
{
    if (tt_spawn_info && tt_spawn_info->ctrl_group) return tt_spawn_info->ctrl_group;
    return (DWORD)getpid();
}
/* Only our own live children, through their pidfds: a stale or foreign id can never reach a host process
 * (bug: GenerateConsoleCtrlEvent passed any id to kill()). The signal carries TT_CTRL_SIGVAL so the child
 * treats it as a generated event (no Ctrl+C escalation). Grandchildren are not reached (follow-up). */
int tt_spawn_ctrl_signal(DWORD group, int sig)
{
    int matched = 0;
    siginfo_t si; memset(&si, 0, sizeof si);
    si.si_signo = sig; si.si_code = SI_QUEUE; si.si_pid = getpid(); si.si_uid = getuid();
    si.si_value.sival_int = TT_CTRL_SIGVAL;
    tt::ScopedLock l(children_lock);
    for (tt_object *c : children) {
        if (!c->u.process.ctrl_console || (group && c->u.process.ctrl_group != group)) continue;
        tt_obj_lock(c);
        bool live = !c->u.process.exited;
        tt_obj_unlock(c);
        if (!live || c->u.process.pidfd < 0) continue;
        matched++;
        syscall(SYS_pidfd_send_signal, c->u.process.pidfd, sig, &si, 0);
    }
    return matched;
}

bool tt_spawn_terminate(HANDLE h, UINT code);
static WINAPI BOOL tt_CreateProcessW(const WCHAR *app, WCHAR *cmdline, void *pattr, void *tattr, BOOL inherit, DWORD flags,
                                     void *env, const WCHAR *dir, STARTUPINFOW_ *si, PROCESS_INFORMATION_ *pi)
{
    (void)pattr; (void)tattr; (void)inherit;
    if (!pi || (!app && !cmdline)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ws cmd = cmdline ? W(cmdline) : u"\"" + W(app) + u"\"";
    if (tt_debug) { char *a = app ? tt_w2u(app, -1) : NULL, *c = tt_w2u((const WCHAR *)cmd.c_str(), -1); tt_log("CreateProcess(app=%s, cmd=%s, flags=%#x)\n", a ? a : "(null)", c, flags); free(a); free(c); }
    std::string exe;
    if (app ? !find_exe(W(app), exe) : !program_from_cmdline(cmd, exe)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    { extern void tt_registry_save(void); tt_registry_save(); }   /* the child reads the registry as it is now */
    /* a batch file runs in the command processor, as on Windows: cmd.exe /c "<command line>" */
    bool batch = exe.size() > 4 && (!strcasecmp(exe.c_str() + exe.size() - 4, ".bat") || !strcasecmp(exe.c_str() + exe.size() - 4, ".cmd")) && !is_pe(exe);
    if (batch) {
        char b[PATH_MAX];   /* the prefix's case: a Wine-made one has windows/syswow64 (audit 6.6) */
        exe = tt_prefix_path(b, sizeof b, NULL, TT_64 ? "drive_c/windows/system32/cmd.exe" : "drive_c/windows/SysWOW64/cmd.exe");
        cmd = u"C:\\windows\\system32\\cmd.exe /c \"" + cmd + u"\"";
    }
    int subsys;
    if (!is_pe(exe, &subsys)) { tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */); return FALSE; }
    /* the child's foreground permission (Windows: a process the foreground one starts may take the foreground): an
     * xdg_activation token in its host environment, used by its first window. Asked for now, so the compositor's round
     * trip overlaps the setup below. Not for hidden helpers, a console program without a console window
     * (CREATE_NO_WINDOW, DETACHED_PROCESS) or a batch file: a compositor may keep only its latest token (KWin), and a
     * launcher's helpers started right after the game would take the game's (review 241 M2). A GUI program keeps it with
     * DETACHED_PROCESS, which means nothing for it: launchers start games so. */
    bool hidden_helper = batch || (subsys == 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */ && (flags & (0x08000000 /* CREATE_NO_WINDOW */ | 0x8 /* DETACHED_PROCESS */)));
    struct child_tok { void *h; ~child_tok() { if (h) tt_wl_child_token_end(h, nullptr, 0); } } act = { hidden_helper ? nullptr : tt_wl_child_token_begin() };
    std::string cwd;
    if (dir) {
        char *u = tt_w2u(dir, -1), *x = tt_win_to_unix(u); free(u);
        struct stat st;
        if (!x || stat(x, &st) || !S_ISDIR(st.st_mode)) { free(x); tt_set_last_error(267 /* ERROR_DIRECTORY */); return FALSE; }
        cwd = x; free(x);
    }
    /* Easy Anti-Cheat's EOS bootstrapper (start_protected_game.exe; with TITANIA_EAC on, the default, src/anticheat.cpp)
     * starts the game with Linux system calls of its own instead of CreateProcess, from the directory it runs in
     * and with its Linux environment. So, unless the caller names a directory, it runs in its own (the game's), and the two
     * variables Ubisoft's launcher sets for the game in the Windows environment go into its Linux environment. */
    int ac_launcher = tt_anticheat_launcher(exe.c_str());
    bool eos_bootstrapper = ac_launcher == 2;
    ws envb = env ? env_block_from(env, flags & 0x400 /* CREATE_UNICODE_ENVIRONMENT */) : env_block_of_parent();
    /* a game's BattlEye launcher: the builtin belauncher.exe runs in its place (src/anticheat.cpp) and gets the
     * original's path in PROTON_ORIG_LAUNCHER_NAME. Not when belauncher itself starts the original (suspended). The
     * game inherits the variable (as under Proton); a game that later restarts through its launcher is redirected
     * again (review 88 L6: the inherited variable made it run the real launcher), the old value replaced */
    if (ac_launcher == 3) {
        static const char16_t var[] = u"PROTON_ORIG_LAUNCHER_NAME=";
        extern bool tt_in_belauncher;
        char sb[PATH_MAX];
        std::string stub = tt_prefix_path(sb, sizeof sb, NULL, "drive_c/windows/system32/belauncher.exe");
        char *orig = tt_in_belauncher ? NULL : tt_unix_to_win(exe.c_str());
        extern bool tt_belauncher_install(const char *prefix);   /* builtin_programs.cpp: the stub, only here */
        if (orig) tt_belauncher_install(tt_prefix);   /* its result is not the condition: another thread may be writing it */
        if (orig && is_pe(stub)) {
            for (size_t at = 0; at < envb.size() && envb[at]; ) {   /* drop an inherited value */
                size_t l = std::char_traits<char16_t>::length(envb.c_str() + at) + 1;
                if (!std::char_traits<char16_t>::compare(envb.c_str() + at, var, sizeof var / 2 - 1)) envb.erase(at, l); else at += l;
            }
            envb.insert(envb.size() - 1, ws(var) + Wu(orig) + ws(1, u'\0'));
            if (envb.size() > 1 && envb[0] == u'\0') envb.erase(0, 1);   /* the block was empty: no leading terminator */
            exe = stub;
        }
        free(orig);
    }
    if (eos_bootstrapper && !dir) { size_t sl = exe.find_last_of('/'); if (sl != std::string::npos && sl) cwd = exe.substr(0, sl); }   /* a directory the caller names stays */

    /* inherited handles: the explicit PROC_THREAD_ATTRIBUTE_HANDLE_LIST or every inheritable one */
    std::vector<tt_inherit_entry> inh;
    std::vector<int> inh_fds;        /* temporary high copies, one per fd_slot */
    std::string inh_paths;           /* NUL-separated, offsets relative to the table end */
    if (inherit) {
        std::vector<HANDLE> hs;
        bool listed = false;
        if ((flags & 0x80000 /* EXTENDED_STARTUPINFO_PRESENT */) && si && si->cb >= sizeof(STARTUPINFOW_) + sizeof(void *)) {
            struct attr_list_ { DWORD count, used; struct { DWORD_PTR attr; void *value; SIZE_T size; } a[1]; };
            const attr_list_ *al = *(attr_list_ *const *)((const BYTE *)si + sizeof(STARTUPINFOW_));   /* STARTUPINFOEX.lpAttributeList */
            for (DWORD i = 0; al && i < al->used; i++)
                if (al->a[i].attr == 0x20002 /* PROC_THREAD_ATTRIBUTE_HANDLE_LIST */) {
                    listed = true;
                    for (SIZE_T k = 0; k < al->a[i].size / sizeof(HANDLE); k++) hs.push_back(((HANDLE *)al->a[i].value)[k]);
                }
        }
        if (!listed) { HANDLE buf[4096]; int n = tt_handle_enum(buf, 4096, true); hs.assign(buf, buf + n); }
        for (HANDLE h : hs) {
            tt_inherit_entry e; int fd; std::string path;
            h = tt_handle_untag(h);   /* (bug: a tagged handle in PROC_THREAD_ATTRIBUTE_HANDLE_LIST was skipped) */
            if ((intptr_t)h < 0) continue;
            if (!tt_object_export(h, &e, &fd, &path)) {
                if (fd != -2) continue;   /* a kind that cannot cross (threads...) */
                TT_TRACE("CreateProcess: handle %p not inherited: no descriptor free for it\n", h);
                for (int f : inh_fds) close(f);
                tt_set_last_error(ERROR_TOO_MANY_OPEN_FILES);
                return FALSE;
            }
            if (!path.empty()) { e.path_off = (uint32_t)inh_paths.size() + 1; inh_paths += path; inh_paths += '\0'; }
            if (fd >= 0) { e.fd_slot = (uint32_t)inh_fds.size(); inh_fds.push_back(fd); }
            inh.push_back(e);
        }
        /* the child's dup2s into 3.. (the page, then these, then the end pipe) run in order: none of ours below them */
        for (int &f : inh_fds)
            if (!fd_at_least(f, 5 + (int)inh_fds.size())) {
                for (int g : inh_fds) close(g);
                tt_set_last_error(ERROR_TOO_MANY_OPEN_FILES);
                return FALSE;
            }
    }

    /* the shared page */
    uint32_t hdr = (sizeof(tt_spawn_shared) + 15) & ~15u;
    uint32_t inh_off = (hdr + (uint32_t)(cmd.size() + 1) * 2 + (uint32_t)envb.size() * 2 + 7) & ~7u;
    uint32_t r2_size = si && si->cbReserved2 && si->lpReserved2 ? si->cbReserved2 : 0;
    uint32_t size = inh_off + (uint32_t)(inh.size() * sizeof(tt_inherit_entry)) + (uint32_t)inh_paths.size() + 1;
    uint32_t r2_off = (size + 7) & ~7u;
    if (r2_size) size = r2_off + r2_size;
    /* the child's primary token (CreateProcessAsUser's, or ours when it is restricted), and room for its primary
     * thread's impersonation token when it starts suspended (SetThreadToken before ResumeThread) */
    /* taken once (review 145 L4: sized and written in two steps, a token changed in between gave the child the default,
     * unrestricted token) */
    std::vector<uint8_t> tok_blob;
    for (int tries = 0;; tries++) {
        uint32_t n = tt_spawn_token_blob(NULL, 0);
        tok_blob.resize(n);
        if (!n || tt_spawn_token_blob(tok_blob.data(), n) == n) break;
        if (tries == 8) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }   /* (changing all the time) */
    }
    uint32_t tok_size = (uint32_t)tok_blob.size(), tok_off = (size + 7) & ~7u;
    if (tok_size) size = tok_off + tok_size;
    uint32_t imp_cap = (flags & 0x4 /* CREATE_SUSPENDED */) ? TT_TOKEN_BLOB_MAX : 0, imp_off = (size + 7) & ~7u;
    if (imp_cap) size = imp_off + imp_cap;
    int mfd = memfd_create("titania-spawn", MFD_CLOEXEC);
    if (mfd < 0 || ftruncate(mfd, size)) { if (mfd >= 0) close(mfd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt_spawn_shared *sh = (tt_spawn_shared *)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (sh == MAP_FAILED) { close(mfd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    sh->magic = SPAWN_MAGIC; sh->size = size;
    sh->suspended = (flags & 0x4 /* CREATE_SUSPENDED */) ? 1 : 0;
    sh->cmdline_off = hdr; sh->cmdline_chars = (uint32_t)cmd.size();
    memcpy((BYTE *)sh + hdr, cmd.c_str(), (cmd.size() + 1) * 2);
    sh->env_off = hdr + (uint32_t)(cmd.size() + 1) * 2; sh->env_chars = (uint32_t)envb.size();
    memcpy((BYTE *)sh + sh->env_off, envb.data(), envb.size() * 2);
    sh->inherit_off = inh_off; sh->inherit_count = (uint32_t)inh.size();
    sh->flags = ((tt_elevated && !tt_spawn_deelevate) || tt_spawn_elevate) ? TT_SPAWN_ELEVATED : 0;   /* runas / COM's Explorer */
    if (tok_size) {   /* a token of its own (CreateProcessAsUser, a restricted creator's): its elevation (review 145 F2) */
        extern int tt_token_blob_elevated(const uint8_t *, uint32_t);
        sh->flags = tt_token_blob_elevated(tok_blob.data(), tok_size) > 0 ? TT_SPAWN_ELEVATED : 0;
    }
    /* console process group: CREATE_NEW_PROCESS_GROUP makes the child the root of a new one (its id is the
     * child's, Ctrl+C starts disabled there); else it joins ours. The Ctrl+C-ignored state is inherited. */
    bool new_group = flags & 0x200 /* CREATE_NEW_PROCESS_GROUP */;
    sh->ctrl_group = new_group ? 0 : tt_console_ctrl_group();
    sh->parent_pid = (uint32_t)getpid();
    if (new_group || tt_ctrl_c_ignored()) sh->flags |= TT_SPAWN_CTRL_C_OFF;
    uint32_t paths_base = inh_off + (uint32_t)(inh.size() * sizeof(tt_inherit_entry));
    for (tt_inherit_entry &e : inh) if (e.path_off) e.path_off = paths_base + e.path_off - 1;
    if (!inh.empty()) memcpy((BYTE *)sh + inh_off, inh.data(), inh.size() * sizeof(tt_inherit_entry));
    if (!inh_paths.empty()) memcpy((BYTE *)sh + paths_base, inh_paths.data(), inh_paths.size());
    if (r2_size) { memcpy((BYTE *)sh + r2_off, si->lpReserved2, r2_size); sh->reserved2_off = r2_off; sh->reserved2_size = r2_size; }
    sh->flags |= TT_SPAWN_HAS_TOKEN;
    extern bool tt_spawn_session0(void);
    if (tt_spawn_session0()) sh->flags |= TT_SPAWN_SESSION0;   /* a service's child stays in session 0 (review 265b M1) */
    /* DEBUG_PROCESS / DEBUG_ONLY_THIS_PROCESS, or a debuggee's child that is debugged with it: it waits for the port
     * (debugapi.cpp) before any DllMain */
    bool debugged = (flags & 3) || tt_dbg_inherited(flags);
    if (debugged) sh->flags |= TT_SPAWN_DEBUG | ((flags & 2) ? TT_SPAWN_DEBUG_ONLY_THIS : 0);
    if (tok_size) { memcpy((uint8_t *)sh + tok_off, tok_blob.data(), tok_size); sh->token_off = tok_off; sh->token_size = tok_size; }
    if (imp_cap) { sh->imp_off = imp_off; sh->imp_cap = imp_cap; }

    /* descriptors: 0-2, the shared page at 3, inherited objects at 4.., nothing else */
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    int std_fd[3] = { 0, 1, 2 }, std_tmp[3] = { -1, -1, -1 };
    if (si && (si->dwFlags & 0x100 /* STARTF_USESTDHANDLES */)) { std_fd[0] = fd_of(si->hStdInput); std_fd[1] = fd_of(si->hStdOutput); std_fd[2] = fd_of(si->hStdError); }
    else if (inherit)   /* the parent's current std handles (SetStdHandle), when the child inherits them */
        for (int i = 0; i < 3; i++) {
            HANDLE h = tt_std_handle(i);
            int f = h && (tt_handle_flags(h) & 1 /* HANDLE_FLAG_INHERIT */) ? fd_of(h) : -1;
            if (f >= 0) std_fd[i] = f;
        }
    /* the dup2s run in order: a source among 0-2 that an earlier one overwrites goes through a copy */
    for (int i = 0; i < 3; i++)
        if (std_fd[i] >= 0 && std_fd[i] < 3 && std_fd[i] != i && (std_tmp[i] = fcntl(std_fd[i], F_DUPFD_CLOEXEC, 3)) >= 0) std_fd[i] = std_tmp[i];
    auto close_std_tmp = [&std_tmp]() { for (int f : std_tmp) if (f >= 0) close(f); };
    for (int i = 0; i < 3; i++) {
        if (std_fd[i] < 0) posix_spawn_file_actions_addopen(&fa, i, "/dev/null", i ? O_WRONLY : O_RDONLY, 0);
        else if (std_fd[i] != i) posix_spawn_file_actions_adddup2(&fa, std_fd[i], i);
    }
    posix_spawn_file_actions_adddup2(&fa, mfd, 3);
    for (size_t i = 0; i < inh_fds.size(); i++) posix_spawn_file_actions_adddup2(&fa, inh_fds[i], 4 + (int)i);
    /* the end pipe of its primary thread, after the inherited ones: the child writes to it when that thread ends,
     * and it closes with the process */
    int end_pipe[2] = { -1, -1 };
    if (!pipe2(end_pipe, O_CLOEXEC) && !fd_at_least(end_pipe[1], 5 + (int)inh_fds.size())) { close(end_pipe[0]); close(end_pipe[1]); end_pipe[0] = end_pipe[1] = -1; }
    if (end_pipe[1] >= 0) {
        sh->main_end_fd = 4 + (int)inh_fds.size();
        sh->flags |= TT_SPAWN_MAIN_THREAD | TT_SPAWN_HAS_PEB;
        posix_spawn_file_actions_adddup2(&fa, end_pipe[1], sh->main_end_fd);
    }
    posix_spawn_file_actions_addclosefrom_np(&fa, 4 + (int)inh_fds.size() + (end_pipe[1] >= 0 ? 1 : 0));
    if (!cwd.empty()) posix_spawn_file_actions_addchdir_np(&fa, cwd.c_str());

    std::vector<char *> envp;
    std::vector<std::string> synced;   /* owns the strings added for the EOS bootstrapper */
    static const char *const eos_vars[] = { "UPLAY_ARGUMENTS", "UPC_GAME_STARTER_RUNNING" };
    if (eos_bootstrapper)
        for (const char *name : eos_vars) {
            ws key = Wu(name);
            for (const char16_t *p = envb.c_str(); *p; p += std::char_traits<char16_t>::length(p) + 1) {
                size_t n = std::char_traits<char16_t>::length(p);
                if (n <= key.size() || p[key.size()] != u'=') continue;
                size_t i = 0;
                auto up = [](char16_t c) { return c >= u'a' && c <= u'z' ? (char16_t)(c - 32) : c; };   /* names are case-insensitive */
                for (; i < key.size(); i++) if (up(p[i]) != up(key[i])) break;
                if (i < key.size()) continue;
                tt::U8 val((const WCHAR *)(p + key.size() + 1));
                synced.push_back(std::string(name) + "=" + val.c_str());
                break;
            }
        }
    auto is_eos_var = [&](const char *e) {
        if (!eos_bootstrapper) return false;
        for (const char *name : eos_vars) { size_t l = strlen(name); if (!strncmp(e, name, l) && e[l] == '=') return true; }
        return false;
    };
    for (char **e = environ; *e; e++)
        if (strncmp(*e, "TITANIA_SPAWN_FD=", 17) && strncmp(*e, "XDG_ACTIVATION_TOKEN=", 21) && !is_eos_var(*e)) envp.push_back(*e);
    for (std::string &v : synced) envp.push_back(v.data());
    /* the foreground permission (Windows: a process the foreground one starts may take the foreground): an
     * xdg_activation token in its host environment, used by its first window */
    char act_tok[21 + TT_WL_TOKEN_MAX] = "XDG_ACTIVATION_TOKEN=";
    if (!hidden_helper && tt_wl_child_token_end(act.h, act_tok + 21, TT_WL_TOKEN_MAX)) envp.push_back(act_tok);
    act.h = nullptr;
    char spawn_fd[64];
    struct stat mst;
    snprintf(spawn_fd, sizeof spawn_fd, "TITANIA_SPAWN_FD=3:%llu", fstat(mfd, &mst) ? 0ull : (unsigned long long)mst.st_ino);
    envp.push_back(spawn_fd); envp.push_back(NULL);
    char self[PATH_MAX]; ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
    auto close_end_pipe = [&end_pipe]() { for (int &f : end_pipe) if (f >= 0) { close(f); f = -1; } };
    if (sl <= 0) { close_std_tmp(); close_end_pipe(); tt_set_last_error(ERROR_FILE_NOT_FOUND); munmap(sh, size); close(mfd); return FALSE; }
    self[sl] = 0;
    char arg0[] = "titania";
    char *argv[] = { arg0, (char *)exe.c_str(), NULL };
    pid_t pid;
    /* its integrity level, from its token as we made it (the broker trusts this, not the child's word), recorded
     * before the child can send a request: the lock is held across the spawn */
    extern DWORD tt_token_blob_il(const uint8_t *, uint32_t);
    DWORD child_il = tok_size ? tt_token_blob_il(tok_blob.data(), tok_size) : 0;
    if (!child_il) child_il = (sh->flags & TT_SPAWN_ELEVATED) ? 12288u : 8192u;
    pthread_mutex_lock(&child_il_lock);
    int r = posix_spawn(&pid, self, &fa, NULL, argv, envp.data());
    if (!r) child_il_record_locked(pid, child_il);
    pthread_mutex_unlock(&child_il_lock);
    posix_spawn_file_actions_destroy(&fa);
    close_std_tmp();
    close(mfd);
    for (int f : inh_fds) close(f);
    if (end_pipe[1] >= 0) { close(end_pipe[1]); end_pipe[1] = -1; }   /* only the child holds it */
    if (r) { close_end_pipe(); munmap(sh, size); tt_set_last_error(r == ENOENT ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED); return FALSE; }
    TT_TRACE("CreateProcess: pid %d %s\n", pid, exe.c_str());

    tt_object *o = tt_object_new(TT_OBJ_PROCESS);
    o->u.process.pid = pid; o->u.process.pidfd = pidfd_open(pid); o->u.process.shared = sh;
    o->u.process.status = STILL_ACTIVE_; o->u.process.ppid = getpid();
    o->u.process.ctrl_group = new_group ? (uint32_t)pid : tt_console_ctrl_group();
    o->u.process.ctrl_console = !(flags & (0x8 /* DETACHED_PROCESS */ | 0x10 /* CREATE_NEW_CONSOLE */));
    monitor_add(o);
    /* the primary thread: its own object (bug: the thread handle was the process object, so ResumeThread was the only
     * thread call that worked on it, a wait on it waited for the process, and dwThreadId was the process id) */
    tt_object *t = tt_object_new(TT_OBJ_THREAD);
    t->u.thread.proc = o; t->u.thread.end_fd = end_pipe[0]; end_pipe[0] = -1;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);   /* the thread object's */
    if (t->u.thread.end_fd >= 0) monitor_add_thread(t);
    else {   /* no pipe (out of descriptors): it ends with the process */
        tt_obj_lock(o);
        if (!o->u.process.exited) { __atomic_add_fetch(&t->refs, 1, __ATOMIC_ACQ_REL); o->u.process.main_thread = t; tt_obj_unlock(o); }
        else { DWORD c = o->u.process.status; tt_obj_unlock(o); rthread_signal(t, c); }
    }
    t->u.thread.tid = main_tid_wait(o);
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);   /* the children list */
    {
        tt::ScopedLock l(children_lock);
        for (size_t i = 0; i < children.size(); )   /* drop children that have ended */
            if (children[i]->u.process.exited) { tt_object_release(children[i]); children[i] = children.back(); children.pop_back(); } else i++;
        children.push_back(o);
    }
    pi->hProcess = tt_handle_alloc(o);
    pi->hThread = tt_handle_alloc(t);
    pi->dwProcessId = (DWORD)pid;
    pi->dwThreadId = t->u.thread.tid;
    if (debugged && !tt_dbg_created((DWORD)pid, pi->hProcess, flags)) {   /* no port: it would wait for nothing */
        DWORD e = tt_get_last_error();
        tt_spawn_terminate(pi->hProcess, 0xC0000354u /* STATUS_DEBUGGER_INACTIVE */);
        tt_handle_close(pi->hThread); tt_handle_close(pi->hProcess);
        pi->hProcess = pi->hThread = NULL;
        tt_set_last_error(e);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_CreateProcessA(const char *app, char *cmdline, void *pattr, void *tattr, BOOL inherit, DWORD flags,
                                     void *env, const char *dir, STARTUPINFOW_ *si, PROCESS_INFORMATION_ *pi)
{
    WCHAR *a = app ? tt_acp2w(app, -1) : NULL, *c = cmdline ? tt_acp2w(cmdline, -1) : NULL, *d = dir ? tt_acp2w(dir, -1) : NULL;
    BOOL r = tt_CreateProcessW(a, c, pattr, tattr, inherit, flags, env, d, si, pi);   /* STARTUPINFOA: same layout for what is read; CREATE_UNICODE_ENVIRONMENT holds for the A variant too */
    free(a); free(c); free(d);
    return r;
}

/* ---- calls on a child's primary thread (the parent side). Before the first ResumeThread the thread waits in the
 * child (TT_MAIN_READY) with its initial context in the shared page: the start suspension is the shared word, the
 * context is read and changed there. Once it runs, the child's handle broker does the call on it. Its suspend count
 * is the start suspension plus the child's own count. */
static bool rthread_gone(tt_object *t)
{
    if (t->u.thread.byid) return tt_rthread_ended(t, NULL);
    return tt_rthread_ended(t, NULL) || __atomic_load_n(&t->u.thread.proc->u.process.shared->main_state, __ATOMIC_ACQUIRE) == TT_MAIN_ENDED;
}
/* the main thread has left TT_MAIN_STARTING (it is at its start wait or beyond), or the process is gone */
static uint32_t proc_state_wait(tt_object *p);
static uint32_t rthread_state_wait(tt_object *t) { return proc_state_wait(t->u.thread.proc); }
/* the memory calls on a child of ours (ReadProcessMemory, VirtualAllocEx, ...): its address space is set up (the image
 * and the DLLs it imports mapped, as Windows has the image and ntdll when CreateProcess returns) once its primary
 * thread waits at its start or runs. Chromium's sandbox patches the suspended child's ntdll right away. */
void tt_spawn_wait_setup(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o || !o->u.process.shared || !(o->u.process.shared->flags & TT_SPAWN_MAIN_THREAD)) return;
    if (__atomic_load_n(&o->u.process.shared->main_state, __ATOMIC_ACQUIRE) != TT_MAIN_STARTING) return;
    /* once (review 145 L3: every call waited up to 30 s for a child that never gets there, a hung loader) */
    if (__atomic_load_n(&o->u.process.setup_gave_up, __ATOMIC_ACQUIRE)) return;
    if (proc_state_wait(o.get()) == TT_MAIN_STARTING) __atomic_store_n(&o->u.process.setup_gave_up, true, __ATOMIC_RELEASE);
}
static uint32_t proc_state_wait(tt_object *p)
{
    tt_spawn_shared *sh = p->u.process.shared;
    for (int i = 0; i < 300; i++) {
        uint32_t st = __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE);
        if (st != TT_MAIN_STARTING || __atomic_load_n(&p->u.process.exited, __ATOMIC_ACQUIRE)) return st;
        struct pollfd pf = { p->u.process.pidfd, POLLIN, 0 };
        if (p->u.process.pidfd < 0 || poll(&pf, 1, 0) != 0) return st;
        struct timespec ts = { 0, 100000000 };
        futex(&sh->main_state, FUTEX_WAIT, TT_MAIN_STARTING, &ts);
    }
    return __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE);
}
bool tt_rthread_ended(tt_object *t, DWORD *code)
{
    if (__atomic_load_n(&t->u.thread.ended, __ATOMIC_ACQUIRE)) { if (code) *code = t->u.thread.exit_code; return true; }
    tt_object *p = t->u.thread.proc;
    if (!__atomic_load_n(&p->u.process.exited, __ATOMIC_ACQUIRE)) return false;
    if (t->u.thread.byid) { if (code) *code = p->u.process.status; return true; }
    if (code) {
        tt_spawn_shared *sh = p->u.process.shared;
        *code = __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) == TT_MAIN_ENDED ? sh->main_exit_code : p->u.process.status;
    }
    return true;
}
/* its thread id (0 only if the child never published it) */
DWORD tt_rthread_tid(tt_object *t)
{
    return t->u.thread.tid ? t->u.thread.tid : __atomic_load_n(&t->u.thread.proc->u.process.shared->main_tid, __ATOMIC_ACQUIRE);
}
/* its TEB address (the child publishes it as the thread starts, before the start wait) */
void *tt_rthread_teb(tt_object *t)
{
    if (t->u.thread.byid) {
        tt_rthread_info info = {}; DWORD out;
        if (tt_hbroker_tthread(t->u.thread.proc->u.process.pid, t->u.thread.tid, TT_MT_INFO, 0, NULL, 0, 0, &out, &info, NULL, NULL)) return NULL;
        return (void *)(uintptr_t)info.teb;
    }
    if (!__atomic_load_n(&t->u.thread.proc->u.process.shared->main_teb, __ATOMIC_ACQUIRE)) rthread_state_wait(t);
    return (void *)(uintptr_t)__atomic_load_n(&t->u.thread.proc->u.process.shared->main_teb, __ATOMIC_ACQUIRE);
}
/* SetThreadToken on the primary thread of a child that has not started: the token blob (size 0: none) goes into its
 * spawn page, where the thread takes it when it is resumed. Once it runs, its token is its own business (not
 * supported: ERROR_NOT_SUPPORTED), as is a child started without CREATE_SUSPENDED (no room). 0 or the error. */
DWORD tt_rthread_set_token(tt_object *t, const uint8_t *blob, uint32_t size)
{
    tt_spawn_shared *sh = t->u.thread.proc->u.process.shared;
    if (rthread_gone(t)) return ERROR_ACCESS_DENIED;
    if (!(sh->flags & TT_SPAWN_HAS_TOKEN) || !sh->imp_cap || !__atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) > TT_MAIN_READY) return 50 /* ERROR_NOT_SUPPORTED */;
    if (size > sh->imp_cap) return ERROR_NOT_ENOUGH_MEMORY;
    __atomic_store_n(&sh->imp_size, 0, __ATOMIC_RELEASE);
    if (size) memcpy((uint8_t *)sh + sh->imp_off, blob, size);
    __atomic_store_n(&sh->imp_size, size, __ATOMIC_RELEASE);
    return 0;
}
/* ---- any thread of another Titania process, by its id (OpenThread; a debugger's thread handles): every call goes to
 * that process's handle broker (HB_TTHREAD), which does it as the process's own call on its thread */
static DWORD byid_call(tt_object *t, int op, DWORD arg, void *ctx, uint32_t size, uint32_t machine, DWORD *out)
{
    if (rthread_gone(t)) return ERROR_ACCESS_DENIED;
    DWORD err = tt_hbroker_tthread(t->u.thread.proc->u.process.pid, t->u.thread.tid, op, arg, ctx, size, machine, out, NULL, NULL, NULL);
    return err && rthread_gone(t) ? ERROR_ACCESS_DENIED : err;
}
HANDLE tt_spawn_open(DWORD pid);
HANDLE tt_rthread_open_access(DWORD pid, DWORD tid, DWORD access)
{
    tt_rthread_info info = {}; DWORD out;
    DWORD err = tt_hbroker_tthread((pid_t)pid, tid, TT_MT_INFO, 0, NULL, 0, 0, &out, &info, NULL, NULL);
    if (err || info.ended) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }   /* not a (live) thread of a Titania process */
    tt_set_last_error(0);
    HANDLE ph = tt_spawn_open(pid);
    tt::Ref po = ph ? tt::handle(ph, TT_OBJ_PROCESS) : tt::Ref();
    if (!po) {
        DWORD se = tt_get_last_error();
        if (ph) tt_handle_close(ph);
        tt_set_last_error(se == ERROR_NOT_ENOUGH_MEMORY ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return NULL;
    }
    extern int tt_process_is_32bit(HANDLE h);
    int is32 = tt_process_is_32bit(ph);
    tt_object *t = tt_object_new(TT_OBJ_THREAD);
    t->u.thread.proc = po.get(); __atomic_add_fetch(&po->refs, 1, __ATOMIC_ACQ_REL);
    tt_handle_close(ph);
    t->u.thread.tid = tid; t->u.thread.byid = true;
    t->u.thread.machine = is32 > 0 ? 0x14C : is32 == 0 ? 0x8664 : (TT_64 ? 0x8664 : 0x14C);
    t->u.thread.end_fd = (int)syscall(SYS_pidfd_open, (pid_t)tid, 0x80 /* PIDFD_THREAD */);   /* readable when it ends */
    if (t->u.thread.end_fd >= 0) {
        int fl = fcntl(t->u.thread.end_fd, F_GETFD); if (fl >= 0) fcntl(t->u.thread.end_fd, F_SETFD, fl | FD_CLOEXEC);
        monitor_start();
        monitor_add_thread(t);
    }
    HANDLE h = tt_handle_alloc_access(t, access);
    if (!h) { tt_object_release(t); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
    return h;
}
HANDLE tt_rthread_open(DWORD pid, DWORD tid) { return tt_rthread_open_access(pid, tid, 0); }
void tt_rthread_set_ended(tt_object *t, DWORD code) { if (t->type == TT_OBJ_THREAD && !t->u.thread.t) rthread_signal(t, code); }
BOOL tt_rthread_context_machine(tt_object *t, void *c, uint32_t size, uint32_t machine, bool set)
{
    /* (a child's primary thread too, by its id: it runs; the process answers ERROR_NOT_SUPPORTED for the wrong kind) */
    if (rthread_gone(t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (t->u.thread.byid && t->u.thread.machine != machine) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* not a thread of that kind */
    DWORD out, err = tt_hbroker_tthread(t->u.thread.proc->u.process.pid, tt_rthread_tid(t), set ? TT_MT_SETCTX : TT_MT_GETCTX, 0, c, size, machine, &out, NULL, NULL, NULL);
    if (err) { tt_set_last_error(err == ERROR_NOT_SUPPORTED ? ERROR_INVALID_PARAMETER : rthread_gone(t) ? ERROR_ACCESS_DENIED : err); return FALSE; }
    return TRUE;
}
DWORD tt_rthread_suspend(tt_object *t, bool resume)
{
    if (t->u.thread.byid) {
        DWORD out = 0, err = byid_call(t, resume ? TT_MT_RESUME : TT_MT_SUSPEND, 0, NULL, 0, 0, &out);
        if (err) { if (resume && rthread_gone(t)) return 0; tt_set_last_error(err); return (DWORD)-1; }
        return out;
    }
    tt_object *p = t->u.thread.proc;
    tt_spawn_shared *sh = p->u.process.shared;
    if (rthread_gone(t)) {
        if (resume) return 0;   /* (as for a thread of ours that has ended) */
        tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1;
    }
    if (resume && !__atomic_load_n(&t->u.thread.rsusp, __ATOMIC_ACQUIRE)) {   /* only the start suspension: no call into the child */
        if (__atomic_exchange_n(&sh->suspended, 0, __ATOMIC_ACQ_REL)) { futex(&sh->suspended, FUTEX_WAKE, 1); return 1; }
        /* not started yet and not suspended: nobody else can have suspended it (the handle is ours alone, the child
         * cannot suspend it before it runs), so 0 at once (review 106 R3: it waited for the child's start) */
        if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) <= TT_MAIN_READY) return 0;
    }
    if (rthread_state_wait(t) == TT_MAIN_STARTING && !rthread_gone(t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
    DWORD local = 0;
    DWORD err = tt_hbroker_thread_op(p->u.process.pid, resume ? TT_MT_RESUME : TT_MT_SUSPEND, 0, NULL, &local);
    if (err) {
        /* its broker is gone while the process ends: wait briefly for the end to show (bug: a ResumeThread right after
         * the resume that let the child run to ExitProcess failed instead of returning 0; tests/process.c ct_alt_entry) */
        bool gone = rthread_gone(t);
        if (!gone && p->u.process.pidfd >= 0) { struct pollfd pf = { p->u.process.pidfd, POLLIN, 0 }; gone = poll(&pf, 1, 250) == 1; }
        if (gone) { if (resume) return 0; err = ERROR_ACCESS_DENIED; }
        tt_set_last_error(err); return (DWORD)-1;
    }
    uint32_t start = __atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE) ? 1 : 0;
    if (!resume) { __atomic_add_fetch(&t->u.thread.rsusp, 1, __ATOMIC_ACQ_REL); return local + start; }
    if (local) {
        uint32_t r = __atomic_load_n(&t->u.thread.rsusp, __ATOMIC_ACQUIRE);
        while (r && !__atomic_compare_exchange_n(&t->u.thread.rsusp, &r, r - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
        return local + start;
    }
    if (__atomic_exchange_n(&sh->suspended, 0, __ATOMIC_ACQ_REL)) { futex(&sh->suspended, FUTEX_WAKE, 1); return 1; }
    return 0;
}
BOOL tt_rthread_context(tt_object *t, CONTEXT *c, bool set)
{
    if (t->u.thread.byid) {
        /* a thread of the other runtime: its CONTEXT is not ours (Wow64GetThreadContext reads a 32-bit one) */
        if (t->u.thread.machine != (TT_64 ? 0x8664u : 0x14Cu)) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
        DWORD out, err = byid_call(t, set ? TT_MT_SETCTX : TT_MT_GETCTX, 0, c, sizeof *c, TT_64 ? 0x8664u : 0x14Cu, &out);
        if (err) { tt_set_last_error(err); return FALSE; }
        return TRUE;
    }
    tt_object *p = t->u.thread.proc;
    tt_spawn_shared *sh = p->u.process.shared;
    if (rthread_gone(t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    uint32_t st = rthread_state_wait(t);
    extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
    if (st == TT_MAIN_READY) {   /* not started: its initial context, which SetThreadContext changes for the start */
        if (sh->ctx_machine != (TT_64 ? 0x8664u : 0x14Cu)) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }   /* the other runtime's layout */
        alignas(16) CONTEXT cur;
        memcpy(&cur, sh->ctx, sizeof cur);
        DWORD f = c->ContextFlags;
        if (!set) { tt_context_copy(c, &cur, f & ~(DWORD)0x40 /* no XSTATE part in it */); c->ContextFlags = f; return TRUE; }
        DWORD all = cur.ContextFlags;
        tt_context_copy(&cur, c, f);
        cur.ContextFlags = all;
        memcpy(sh->ctx, &cur, sizeof cur);
        __atomic_store_n(&sh->ctx_dirty, 1, __ATOMIC_RELEASE);
        /* it was resumed meanwhile: too late (the caller's race; on Windows the change would land somewhere else) */
        if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) != TT_MAIN_READY) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        return TRUE;
    }
    if (st != TT_MAIN_RUNNING) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    DWORD out = 0;
    DWORD err = tt_hbroker_thread_op(p->u.process.pid, set ? TT_MT_SETCTX : TT_MT_GETCTX, 0, c, &out);
    if (err) { tt_set_last_error(rthread_gone(t) ? ERROR_ACCESS_DENIED : err); return FALSE; }
    return TRUE;
}
BOOL tt_rthread_terminate(tt_object *t, DWORD code)
{
    if (t->u.thread.byid) {
        DWORD out, err = byid_call(t, TT_MT_TERMINATE, code, NULL, 0, 0, &out);
        if (err && !rthread_gone(t)) { tt_set_last_error(err); return FALSE; }
        return TRUE;
    }
    tt_object *p = t->u.thread.proc;
    tt_spawn_shared *sh = p->u.process.shared;
    if (rthread_gone(t)) return TRUE;
    uint32_t st = __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE);
    if (st == TT_MAIN_STARTING || st == TT_MAIN_READY) {
        /* not started: the only thread of the process ends, so the process ends with its code (the end pipe closes and
         * the monitor finds TT_MAIN_ENDED) */
        if (__atomic_compare_exchange_n(&sh->main_state, &st, TT_MAIN_ENDED, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            sh->main_exit_code = code;   /* (after the CAS: a thread that ended by itself keeps its code; the monitor reads it after the pipe) */
            __atomic_thread_fence(__ATOMIC_RELEASE);
            futex(&sh->main_state, FUTEX_WAKE, INT32_MAX);
            if (tt_spawn_claim_exit(sh, code) && p->u.process.pidfd >= 0) pidfd_kill(p->u.process.pidfd, SIGKILL);
            return TRUE;
        }
        if (st == TT_MAIN_ENDED) return TRUE;
    }
    DWORD out = 0;
    DWORD err = tt_hbroker_thread_op(p->u.process.pid, TT_MT_TERMINATE, code, NULL, &out);
    if (err && !rthread_gone(t)) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}

/* PROCESS_* rights of a requested mask (OpenProcess, DuplicateHandle): generic rights mapped, QUERY_INFORMATION and
 * SET_INFORMATION bring their LIMITED forms (Windows grants those with them); 0 for everything */
DWORD tt_process_rights(DWORD a)
{
    if (a & (0x10000000 /* GENERIC_ALL */ | 0x02000000 /* MAXIMUM_ALLOWED */) || (a & 0x1FFFFF) == 0x1FFFFF) return 0;
    DWORD r = a & 0x001FFFFF;
    if (a & 0x80000000) r |= 0x20000 | 0x410;            /* GENERIC_READ: READ_CONTROL, VM_READ, QUERY_INFORMATION */
    if (a & 0x40000000) r |= 0x20000 | 0xBEA;            /* GENERIC_WRITE */
    if (a & 0x20000000) r |= 0x20000 | 0x101001;         /* GENERIC_EXECUTE: SYNCHRONIZE, QUERY_LIMITED_INFORMATION, TERMINATE (review 106 R5) */
    if (r & 0x400) r |= 0x1000;
    if (r & 0x200) r |= 0x2000;
    return r | TT_PROCESS_ACCESS_TRACKED;
}
static WINAPI BOOL tt_GetExitCodeProcess(HANDLE h, DWORD *code)
{
    if (!code) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h == (HANDLE)(LONG_PTR)-1) { *code = STILL_ACTIVE_; return TRUE; }
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_process_access_ok(h, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    tt_obj_lock(o.get());
    *code = o->u.process.exited ? o->u.process.status : STILL_ACTIVE_;
    tt_obj_unlock(o.get());
    return TRUE;
}
/* the exit code is published before the kill, so the monitor reports it */
bool tt_spawn_terminate(HANDLE h, UINT code)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o) return false;
    if (o->u.process.pid == getpid()) tt_exit_process((int)code);   /* a handle to ourselves */
    TT_TRACE("TerminateProcess: pid %d refs %d shared %p exited %d\n", (int)o->u.process.pid, o->refs, (void *)o->u.process.shared, (int)o->u.process.exited);
    if (o->u.process.exited) return true;
    if (o->u.process.shared && !tt_spawn_claim_exit(o->u.process.shared, code)) return true;   /* it ended first: its code stays */
    if (o->u.process.pidfd >= 0) pidfd_kill(o->u.process.pidfd, SIGKILL); else kill(o->u.process.pid, SIGKILL);
    return true;
}
/* ntdll (NtQueryInformationProcess): what a handle says about its process. 0: a process (pid, parent, exit status or
 * STILL_ACTIVE); 1: not a handle; 2: a handle of another type */
int tt_spawn_query(HANDLE h, DWORD *pid, DWORD *ppid, DWORD *status)
{
    tt::Ref any = tt::handle(h);
    if (!any) return 1;
    if (any->type != TT_OBJ_PROCESS) return 2;
    tt_object *o = any.get();
    tt_obj_lock(o);
    *pid = (DWORD)o->u.process.pid;
    *ppid = o->u.process.pid == getpid() ? (DWORD)getppid() : (DWORD)o->u.process.ppid;
    *status = o->u.process.exited ? o->u.process.status : STILL_ACTIVE_;
    tt_obj_unlock(o);
    return 0;
}
/* the process of handle h has ended (its pidfd readable). Only a CreateProcess child whose pidfd_open failed (fd
 * exhaustion) has no pidfd: it counts as ended (its sets are ignored), as its pid may be another's (OpenProcess and the
 * broker's handles never come without one) */
bool tt_spawn_ended(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o) return true;
    if (__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) return true;
    struct pollfd pf = { o->u.process.pidfd, POLLIN, 0 };
    return o->u.process.pidfd < 0 || poll(&pf, 1, 0) != 0;
}
DWORD tt_spawn_pid(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return o ? (DWORD)o->u.process.pid : 0;
}
/* the PEB of a child of ours whose pid is `pid` (the caller's lookup: a handle closed and reused in between does not
 * mix two processes), 0 for another process. CreateProcess returns once the child's main thread exists, before its
 * setup (e740654: 3-6 ms less to wait); the PEB comes once its image is mapped, so the first query waits for it (on
 * Windows it is there when CreateProcess returns, suspended or not). An ended child has none (review 102 F2, tested in
 * process.exe). A child that never publishes it (an older runtime) costs one wait of 5 s at most per process object. */
uint64_t tt_spawn_peb(HANDLE h, DWORD pid)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o || (DWORD)o->u.process.pid != pid) return 0;
    tt_spawn_shared *sh = o->u.process.shared;   /* set at creation, unmapped only when the object goes (our reference keeps it) */
    if (!sh || sh->magic != SPAWN_MAGIC || (sh->flags & (TT_SPAWN_MAIN_THREAD | TT_SPAWN_HAS_PEB)) != (TT_SPAWN_MAIN_THREAD | TT_SPAWN_HAS_PEB)) return 0;
    uint64_t start = tt_monotonic_100ns();
    for (;;) {
        /* the address first: an ended process keeps it, as on Windows (EPROCESS->Peb lives with the object; review 121
         * F4, bug: a child that had published it and exited said NULL) */
        uint32_t seq = __atomic_load_n(&sh->main_seq, __ATOMIC_ACQUIRE);   /* before main_peb: a publish in between changes it */
        if (uint64_t peb = __atomic_load_n(&sh->main_peb, __ATOMIC_ACQUIRE)) return peb;
        if (__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) return 0;
        if (__atomic_load_n(&o->u.process.peb_gave_up, __ATOMIC_ACQUIRE)) return 0;
        struct pollfd pf = { o->u.process.pidfd, POLLIN, 0 };
        if (o->u.process.pidfd < 0 || poll(&pf, 1, 0) != 0) return 0;   /* it has ended without one */
        if (tt_monotonic_100ns() - start > 50000000ull) { __atomic_store_n(&o->u.process.peb_gave_up, true, __ATOMIC_RELEASE); return 0; }
        struct timespec ts = { 0, 100000000 };   /* (the end of the child does not wake us: poll again) */
        futex(&sh->main_seq, FUTEX_WAIT, seq, &ts);
    }
}
/* our own children share their exit page; any other live process gets a pidfd-backed handle */
HANDLE tt_spawn_open_access(DWORD pid, DWORD access)
{
    if (pid == (DWORD)getpid()) {   /* a real handle to ourselves (never signalled while we run; inheritable) */
        tt_object *o = tt_object_new(TT_OBJ_PROCESS);
        o->u.process.pid = getpid(); o->u.process.pidfd = pidfd_open(getpid()); o->u.process.status = STILL_ACTIVE_;
        HANDLE h = tt_handle_alloc_access(o, access);
        if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
        return h;
    }
    {
        tt::ScopedLock l(children_lock);
        for (tt_object *c : children) if ((DWORD)c->u.process.pid == pid && !c->u.process.exited) {
            __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
            HANDLE h = tt_handle_alloc_access(c, access);
            if (!h) { tt_object_release(c); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
            return h;
        }
    }
    int fd = pidfd_open((pid_t)pid);
    if (fd < 0) {
        tt_set_last_error(errno == ENOMEM || errno == EMFILE || errno == ENFILE ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return NULL;
    }
    tt_object *o = tt_object_new(TT_OBJ_PROCESS);
    o->u.process.pid = (pid_t)pid; o->u.process.pidfd = fd; o->u.process.status = STILL_ACTIVE_; o->u.process.ppid = parent_of((pid_t)pid);
    monitor_add(o);
    HANDLE h = tt_handle_alloc_access(o, access);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
    return h;
}
HANDLE tt_spawn_open(DWORD pid) { return tt_spawn_open_access(pid, 0); }

/* ================================================================== job objects */

namespace {
/* procs: the running members (one reference each); a member that ends leaves the list but keeps the
 * job's id, so IsProcessInJob still names the job (Windows: the process object points at its job) */
struct job { std::vector<tt_object *> procs; bool has_self = false; DWORD limit_flags = 0, ui = 0; tt_object *port = NULL; ULONG_PTR key = 0; uint32_t id = 0; DWORD total = 0; };
std::vector<job *> all_jobs;   /* under job_lock */
uint32_t job_serial;           /* under job_lock */
pthread_mutex_t job_lock = PTHREAD_MUTEX_INITIALIZER;
enum { JOB_MSG_ACTIVE_PROCESS_ZERO = 4, JOB_MSG_NEW_PROCESS = 6, JOB_MSG_EXIT_PROCESS = 7, JOB_MSG_ABNORMAL_EXIT_PROCESS = 8 };
void job_post(job *j, DWORD msg, ULONG_PTR pid) { if (j->port) tt_iocp_post(j->port, j->key, (void *)pid, 0, msg); }
void job_destroy(void *p)
{
    job *j = (job *)p;
    { tt::ScopedLock l(job_lock); for (size_t i = 0; i < all_jobs.size(); i++) if (all_jobs[i] == j) { all_jobs[i] = all_jobs.back(); all_jobs.pop_back(); break; } }
    if (j->port) tt_object_release(j->port);
    for (tt_object *o : j->procs) {
        if ((j->limit_flags & 0x2000 /* KILL_ON_JOB_CLOSE */) && !o->u.process.exited)
            if ((!o->u.process.shared || tt_spawn_claim_exit(o->u.process.shared, 0)) && o->u.process.pidfd >= 0) pidfd_kill(o->u.process.pidfd, SIGKILL);
        tt_object_release(o);
    }
    delete j;
}
}
/* the monitor thread (native, no TEB) reports a child's end to the jobs that contain it */
static void jobs_process_exited(tt_object *o, DWORD code)
{
    tt::ScopedLock l(job_lock);
    for (job *j : all_jobs) {
        bool member = false; int alive = 0;
        for (size_t i = 0; i < j->procs.size(); )
            if (j->procs[i] == o) { member = true; j->procs[i] = j->procs.back(); j->procs.pop_back(); tt_object_release(o); }   /* the monitor holds another */
            else { if (!j->procs[i]->u.process.exited) alive++; i++; }
        if (!member) continue;
        job_post(j, code >= 0xC0000000 ? JOB_MSG_ABNORMAL_EXIT_PROCESS : JOB_MSG_EXIT_PROCESS, (ULONG_PTR)o->u.process.pid);
        if (!alive && !j->has_self) job_post(j, JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
    }
}
/* The job calls work on NTSTATUS (ntdll's Nt*JobObject); kernel32's are thin wrappers. Named jobs
 * live in this process's namespace index (tt_named_register): CreateJobObject/OpenJobObject of a
 * name find them in this process, not in other processes. */
namespace {
constexpr NTSTATUS J_SUCCESS = 0, J_MORE_ENTRIES = 0x105, J_PROCESS_NOT_IN_JOB = 0x123, J_PROCESS_IN_JOB = 0x124,
    J_OBJECT_NAME_EXISTS = 0x40000000, J_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004, J_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    J_INVALID_HANDLE = (NTSTATUS)0xC0000008, J_INVALID_PARAMETER = (NTSTATUS)0xC000000D, J_NO_MEMORY = (NTSTATUS)0xC0000017,
    J_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024, J_OBJECT_NAME_NOT_FOUND = (NTSTATUS)0xC0000034,
    J_OBJECT_NAME_COLLISION = (NTSTATUS)0xC0000035, J_OBJECT_PATH_NOT_FOUND = (NTSTATUS)0xC000003A,
    J_OBJECT_NAME_INVALID = (NTSTATUS)0xC0000033;
constexpr ULONG J_OBJ_INHERIT = 0x2, J_OBJ_OPENIF = 0x80;
struct JOA { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; };
/* JOBOBJECT_BASIC_LIMIT_INFORMATION / _EXTENDED_: 64 / 144 bytes on x64, 48 / 112 on x86 (LimitFlags at 16 on both) */
constexpr DWORD JOB_BASIC_LIMIT = TT_64 ? 64 : 48, JOB_EXT_LIMIT = TT_64 ? 144 : 112;
/* JOB_OBJECT_BASIC_LIMIT_VALID_FLAGS, JOB_OBJECT_EXTENDED_LIMIT_VALID_FLAGS (winnt.h) */
constexpr DWORD JOB_BASIC_FLAGS = 0xFF, JOB_EXT_FLAGS = 0x7FFF;
bool is_job(const tt_object *o) { return o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 'J'; }
/* the job of a handle: INVALID_HANDLE / OBJECT_TYPE_MISMATCH otherwise */
NTSTATUS job_ref(HANDLE h, tt::Ref &ref, job **j)
{
    ref = tt::handle(h, 0);
    if (!ref) return J_INVALID_HANDLE;
    if (!is_job(ref.get())) return J_OBJECT_TYPE_MISMATCH;
    *j = (job *)ref->u.custom.data;
    return J_SUCCESS;
}
HANDLE job_handle(tt_object *o, bool inherit)
{
    HANDLE h = tt_handle_alloc(o);
    if (h && inherit) tt_handle_set_flags(h, 1, 1);
    return h;
}
/* name: UTF-8, NULL for an unnamed job; openif: an existing job of that name is opened
 * (OBJECT_NAME_EXISTS), else that is a collision */
NTSTATUS job_create(HANDLE *out, const char *name, bool inherit, bool openif)
{
    if (name && !*name) name = NULL;
    DWORD err = 0;
    char *cn = name ? tt_pns_translate(name, &err) : NULL;   /* the key every named object has ("Local\\x" is "x") */
    if (err) return err == ERROR_INVALID_NAME ? J_OBJECT_NAME_INVALID : J_OBJECT_PATH_NOT_FOUND;
    if (cn) name = cn;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    job *j = new job();
    o->u.custom.kind = 'J'; o->u.custom.data = j; o->u.custom.destroy = job_destroy;
    { tt::ScopedLock l(job_lock); j->id = ++job_serial; all_jobs.push_back(j); }
    if (name) {
        o->name = cn ? cn : strdup(name);
        if (tt_object *ex = tt_named_insert(o)) {   /* atomic: two creators get one job */
            tt_object_release(o);
            if (!is_job(ex)) { tt_object_release(ex); return J_OBJECT_TYPE_MISMATCH; }
            if (!openif) { tt_object_release(ex); return J_OBJECT_NAME_COLLISION; }
            HANDLE h = job_handle(ex, inherit);
            if (!h) { tt_object_release(ex); return J_NO_MEMORY; }
            *out = h;
            return J_OBJECT_NAME_EXISTS;
        }
    }
    HANDLE h = job_handle(o, inherit);
    if (!h) { tt_object_release(o); return J_NO_MEMORY; }
    *out = h;
    return J_SUCCESS;
}
NTSTATUS job_open(HANDLE *out, const char *name, bool inherit)
{
    DWORD err = 0;
    char *cn = name && *name ? tt_pns_translate(name, &err) : NULL;
    if (err) return err == ERROR_INVALID_NAME ? J_OBJECT_NAME_INVALID : J_OBJECT_PATH_NOT_FOUND;
    tt_object *o = name && *name ? tt_named_lookup(cn ? cn : name) : NULL;
    free(cn);
    if (!o) return J_OBJECT_NAME_NOT_FOUND;
    if (!is_job(o)) { tt_object_release(o); return J_OBJECT_TYPE_MISMATCH; }
    HANDLE h = job_handle(o, inherit);
    if (!h) { tt_object_release(o); return J_NO_MEMORY; }
    *out = h;
    return J_SUCCESS;
}
bool self_process(const tt_object *o) { return o->u.process.pid == getpid(); }
/* this process is in a job (no process object stands for it: the jobs remember it) */
bool self_in_any_job(void) { for (job *j : all_jobs) if (j->has_self) return true; return false; }
NTSTATUS job_assign(HANDLE jh, HANDLE ph)
{
    tt::Ref jr; job *j;
    if (NTSTATUS st = job_ref(jh, jr, &j)) return st;
    tt::ScopedLock l(job_lock);
    tt::Ref self_ref;
    if (ph != (HANDLE)(LONG_PTR)-1) {
        self_ref = tt::handle(ph, 0);
        if (!self_ref) return J_INVALID_HANDLE;
        if (self_ref->type != TT_OBJ_PROCESS) return J_OBJECT_TYPE_MISMATCH;
    }
    if (ph == (HANDLE)(LONG_PTR)-1 || self_process(self_ref.get())) {
        if (!j->has_self) { j->has_self = true; j->total++; job_post(j, JOB_MSG_NEW_PROCESS, (ULONG_PTR)getpid()); }
        return J_SUCCESS;
    }
    tt_object *o = tt_handle_get(ph, TT_OBJ_PROCESS);   /* the job keeps this reference while it runs */
    if (!o) return J_INVALID_HANDLE;
    if (o->u.process.job_id == j->id) { tt_object_release(o); return J_SUCCESS; }   /* already a member */
    o->u.process.job_id = j->id;
    j->total++;
    job_post(j, JOB_MSG_NEW_PROCESS, (ULONG_PTR)o->u.process.pid);
    tt_obj_lock(o);   /* the monitor sets exited under the object lock, then reports to the jobs */
    bool gone = o->u.process.exited;
    if (!gone) j->procs.push_back(o);
    tt_obj_unlock(o);
    if (gone) {   /* already gone: report it like the monitor would */
        job_post(j, JOB_MSG_EXIT_PROCESS, (ULONG_PTR)o->u.process.pid);
        bool alive = false; for (tt_object *m : j->procs) if (!m->u.process.exited) alive = true;
        if (!alive && !j->has_self) job_post(j, JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
        tt_object_release(o);
    }
    return J_SUCCESS;
}
/* jh NULL: any job */
NTSTATUS job_contains(HANDLE ph, HANDLE jh)
{
    tt::Ref jr; job *j = NULL;
    if (jh) if (NTSTATUS st = job_ref(jh, jr, &j)) return st;
    tt::Ref p;
    if (ph != (HANDLE)(LONG_PTR)-1) {
        p = tt::handle(ph, 0);
        if (!p) return J_INVALID_HANDLE;
        if (p->type != TT_OBJ_PROCESS) return J_OBJECT_TYPE_MISMATCH;
    }
    tt::ScopedLock l(job_lock);
    bool in;
    if (ph == (HANDLE)(LONG_PTR)-1 || self_process(p.get())) in = j ? j->has_self : self_in_any_job();
    else in = j ? p->u.process.job_id == j->id : p->u.process.job_id != 0;   /* also once it has ended */
    return in ? J_PROCESS_IN_JOB : J_PROCESS_NOT_IN_JOB;
}
NTSTATUS job_set(HANDLE jh, ULONG cls, const void *info, ULONG len)
{
    tt::Ref jr; job *j;
    if (NTSTATUS st = job_ref(jh, jr, &j)) return st;
    switch (cls) {
    case 7: {   /* JobObjectAssociateCompletionPortInformation: { CompletionKey, CompletionPort } */
        if (len != 2 * sizeof(void *)) return J_INFO_LENGTH_MISMATCH;
        if (!info) return J_ACCESS_VIOLATION;
        tt_object *p = tt_handle_get(*(HANDLE *)((const BYTE *)info + sizeof(void *)), TT_OBJ_IOCP);
        if (!p) return J_INVALID_PARAMETER;
        tt::ScopedLock l(job_lock);
        if (j->port) tt_object_release(j->port);
        j->port = p; j->key = *(const ULONG_PTR *)info;
        return J_SUCCESS;
    }
    case 2: case 9: {   /* basic / extended limits: the flags are kept (KILL_ON_JOB_CLOSE acts) */
        if (len != (cls == 2 ? JOB_BASIC_LIMIT : JOB_EXT_LIMIT)) return J_INFO_LENGTH_MISMATCH;
        if (!info) return J_ACCESS_VIOLATION;
        DWORD f = *(const DWORD *)((const BYTE *)info + 16);
        if (f & ~(cls == 2 ? JOB_BASIC_FLAGS : JOB_EXT_FLAGS)) return J_INVALID_PARAMETER;
        tt::ScopedLock l(job_lock);
        j->limit_flags = f;
        return J_SUCCESS;
    }
    case 4:   /* JobObjectBasicUIRestrictions: { UIRestrictionsClass } */
        if (len != 4) return J_INFO_LENGTH_MISMATCH;
        if (!info) return J_ACCESS_VIOLATION;
        if (*(const DWORD *)info & ~0xFFu) return J_INVALID_PARAMETER;   /* JOB_OBJECT_UI_VALID_FLAGS */
        { tt::ScopedLock l(job_lock); j->ui = *(const DWORD *)info; }
        return J_SUCCESS;
    default:
        if (cls == 0 || cls > 50) return J_INVALID_PARAMETER;   /* past MaxJobObjectInfoClass */
        return J_SUCCESS;   /* the other limits (CPU rates, network, notifications) are accepted, not enforced */
    }
}
NTSTATUS job_query(HANDLE jh, ULONG cls, void *info, ULONG len, ULONG *ret)
{
    tt::Ref jr; job *j = NULL;
    if (jh) if (NTSTATUS st = job_ref(jh, jr, &j)) return st;   /* NULL: the caller's job (none: zeros) */
    BYTE *b = (BYTE *)info;
    auto need = [&](ULONG n) -> NTSTATUS { if (len < n) return J_INFO_LENGTH_MISMATCH; if (!b) return J_ACCESS_VIOLATION; memset(b, 0, n); if (ret) *ret = n; return J_SUCCESS; };
    tt::ScopedLock l(job_lock);
    NTSTATUS st;
    switch (cls) {
    case 1: case 8:   /* basic accounting (48 bytes: TotalProcesses at 36, ActiveProcesses at 40), + IO_COUNTERS (48) */
        if ((st = need(cls == 1 ? 48 : 96))) return st;
        if (j) { *(DWORD *)(b + 36) = j->total; *(DWORD *)(b + 40) = (DWORD)j->procs.size() + j->has_self; }
        return J_SUCCESS;
    case 2: if ((st = need(JOB_BASIC_LIMIT))) return st; if (j) *(DWORD *)(b + 16) = j->limit_flags; return J_SUCCESS;
    case 9: if ((st = need(JOB_EXT_LIMIT))) return st; if (j) *(DWORD *)(b + 16) = j->limit_flags; return J_SUCCESS;
    case 4: if ((st = need(4))) return st; if (j) *(DWORD *)b = j->ui; return J_SUCCESS;
    case 3: {   /* JOBOBJECT_BASIC_PROCESS_ID_LIST: the running members */
        const ULONG E = sizeof(ULONG_PTR), H = 2 * sizeof(DWORD) > E ? 2 * sizeof(DWORD) : E;
        if (len < H + E) return J_INFO_LENGTH_MISMATCH;   /* the header and one entry */
        if (!b) return J_ACCESS_VIOLATION;
        DWORD n = j ? (DWORD)j->procs.size() + j->has_self : 0, fit = (len - H) / E, k = 0;
        ULONG_PTR *ids = (ULONG_PTR *)(b + H);
        if (j && j->has_self && k < fit) ids[k++] = (ULONG_PTR)getpid();
        if (j) for (tt_object *o : j->procs) if (k < fit) ids[k++] = (ULONG_PTR)o->u.process.pid;
        ((DWORD *)b)[0] = n; ((DWORD *)b)[1] = k;
        if (ret) *ret = H + E * k;
        return k < n ? J_MORE_ENTRIES : J_SUCCESS;
    }
    default: return cls == 0 || cls > 50 ? J_INVALID_PARAMETER : (NTSTATUS)0xC0000002 /* STATUS_NOT_IMPLEMENTED */;
    }
}
NTSTATUS job_terminate(HANDLE jh, UINT code)
{
    tt::Ref jr; job *j;
    if (NTSTATUS st = job_ref(jh, jr, &j)) return st;
    std::vector<tt_object *> procs;
    bool self;
    { tt::ScopedLock l(job_lock); procs = j->procs; for (tt_object *o : procs) __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL); self = j->has_self; }
    for (tt_object *o : procs) {
        if (!o->u.process.exited && (!o->u.process.shared || tt_spawn_claim_exit(o->u.process.shared, code)) && o->u.process.pidfd >= 0)
            pidfd_kill(o->u.process.pidfd, SIGKILL);   /* (claim fails: it ended first) */
        tt_object_release(o);
    }
    if (self) tt_exit_process((int)code);
    return J_SUCCESS;
}
/* kernel32's last error for a job call's NTSTATUS */
DWORD job_error(NTSTATUS st)
{
    switch (st) {
    case J_INFO_LENGTH_MISMATCH: return ERROR_BAD_LENGTH;
    case J_INVALID_HANDLE: case J_OBJECT_TYPE_MISMATCH: return ERROR_INVALID_HANDLE;
    case J_ACCESS_VIOLATION: return 998;   /* ERROR_NOACCESS */
    case J_MORE_ENTRIES: return ERROR_MORE_DATA;
    case J_OBJECT_NAME_NOT_FOUND: return ERROR_FILE_NOT_FOUND;
    case J_OBJECT_PATH_NOT_FOUND: return ERROR_PATH_NOT_FOUND;
    case J_OBJECT_NAME_INVALID: return ERROR_INVALID_NAME;
    case J_NO_MEMORY: return ERROR_NOT_ENOUGH_MEMORY;
    case (NTSTATUS)0xC0000002: return ERROR_INVALID_FUNCTION;
    default: return ERROR_INVALID_PARAMETER;
    }
}
BOOL job_bool(NTSTATUS st) { if (st) { tt_set_last_error(job_error(st)); return FALSE; } return TRUE; }
}

/* ------------------------------------------------------------------ kernel32 */

static HANDLE create_job(void *sa, const WCHAR *name)
{
    tt::U8 n(name);
    HANDLE h = NULL;
    NTSTATUS st = job_create(&h, n, tt_sa_inherit(sa), true);
    if (st == J_OBJECT_NAME_EXISTS) { tt_set_last_error(ERROR_ALREADY_EXISTS); return h; }
    if (st) { tt_set_last_error(job_error(st)); return NULL; }
    tt_set_last_error(0);
    return h;
}
static HANDLE open_job(BOOL inherit, const WCHAR *name)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt::U8 n(name);
    HANDLE h = NULL;
    NTSTATUS st = job_open(&h, n, inherit);
    if (st) { tt_set_last_error(job_error(st)); return NULL; }
    return h;
}
#define TRACE_JOB(fn, name, access, h, create) do { \
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj(fn, name, (size_t)-1, access, h, tt_get_last_error(), false, create, __builtin_return_address(0)); \
} while (0)
static TT_TRACE_NI WINAPI HANDLE tt_CreateJobObjectW(void *sa, const WCHAR *name)
{ HANDLE h = create_job(sa, name); TRACE_JOB("CreateJobObjectW", name, 0, h, true); return h; }
static TT_TRACE_NI WINAPI HANDLE tt_CreateJobObjectA(void *sa, const char *name)
{ tt::A16 n(name); HANDLE h = create_job(sa, n); TRACE_JOB("CreateJobObjectA", n, 0, h, true); return h; }
static TT_TRACE_NI WINAPI HANDLE tt_OpenJobObjectW(DWORD access, BOOL inherit, const WCHAR *name)
{ HANDLE h = open_job(inherit, name); TRACE_JOB("OpenJobObjectW", name, access, h, false); return h; }
static TT_TRACE_NI WINAPI HANDLE tt_OpenJobObjectA(DWORD access, BOOL inherit, const char *name)
{ tt::A16 n(name); HANDLE h = open_job(inherit, n); TRACE_JOB("OpenJobObjectA", n, access, h, false); return h; }
static WINAPI BOOL tt_AssignProcessToJobObject(HANDLE jh, HANDLE ph) { return job_bool(job_assign(jh, ph)); }
static WINAPI BOOL tt_IsProcessInJob(HANDLE ph, HANDLE jh, BOOL *result)
{
    NTSTATUS st = job_contains(ph, jh);
    if (st != J_PROCESS_IN_JOB && st != J_PROCESS_NOT_IN_JOB) { tt_set_last_error(job_error(st)); return FALSE; }
    if (!result) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    *result = st == J_PROCESS_IN_JOB;
    return TRUE;
}
static WINAPI BOOL tt_SetInformationJobObject(HANDLE jh, int cls, void *info, DWORD len) { return job_bool(job_set(jh, (ULONG)cls, info, len)); }
static WINAPI BOOL tt_QueryInformationJobObject(HANDLE jh, int cls, void *info, DWORD len, DWORD *ret)
{
    ULONG r = 0;
    NTSTATUS st = job_query(jh, (ULONG)cls, info, len, &r);
    if (ret && (!st || st == J_MORE_ENTRIES)) *ret = r;
    return job_bool(st);
}
static WINAPI BOOL tt_TerminateJobObject(HANDLE jh, UINT code) { return job_bool(job_terminate(jh, code)); }

/* ------------------------------------------------------------------ ntdll */

extern NTSTATUS tt_nt_object_name(const void *oa, std::u16string &out, bool need_name);   /* ntdll_obj.cpp */
static NTSTATUS create_job_nt(HANDLE *out, DWORD access, const JOA *oa)
{
    (void)access;
    if (!out) return J_ACCESS_VIOLATION;
    std::u16string n;
    if (NTSTATUS st = tt_nt_object_name(oa, n, false)) return st;
    tt::U8 name(n.empty() ? NULL : (const WCHAR *)n.c_str());
    return job_create(out, name, oa && (oa->Attributes & J_OBJ_INHERIT), oa && (oa->Attributes & J_OBJ_OPENIF));
}
static NTSTATUS open_job_nt(HANDLE *out, DWORD access, const JOA *oa)
{
    (void)access;
    if (!out) return J_ACCESS_VIOLATION;
    if (!oa) return J_INVALID_PARAMETER;
    std::u16string n;
    if (NTSTATUS st = tt_nt_object_name(oa, n, true)) return st;
    tt::U8 name((const WCHAR *)n.c_str());
    return job_open(out, name, oa->Attributes & J_OBJ_INHERIT);
}
static WINAPI NTSTATUS tt_NtCreateJobObject(HANDLE *out, DWORD access, const JOA *oa)
{
    NTSTATUS st = create_job_nt(out, access, oa);
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj_nt("NtCreateJobObject", oa, access, out, st, true, __builtin_return_address(0));
    return st;
}
static WINAPI NTSTATUS tt_NtOpenJobObject(HANDLE *out, DWORD access, const JOA *oa)
{
    NTSTATUS st = open_job_nt(out, access, oa);
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj_nt("NtOpenJobObject", oa, access, out, st, false, __builtin_return_address(0));
    return st;
}
static WINAPI NTSTATUS tt_NtAssignProcessToJobObject(HANDLE jh, HANDLE ph) { return job_assign(jh, ph); }
static WINAPI NTSTATUS tt_NtIsProcessInJob(HANDLE ph, HANDLE jh) { return job_contains(ph, jh); }
static WINAPI NTSTATUS tt_NtSetInformationJobObject(HANDLE jh, ULONG cls, void *info, ULONG len) { return job_set(jh, cls, info, len); }
static WINAPI NTSTATUS tt_NtQueryInformationJobObject(HANDLE jh, ULONG cls, void *info, ULONG len, ULONG *ret) { return job_query(jh, cls, info, len, ret); }
static WINAPI NTSTATUS tt_NtTerminateJobObject(HANDLE jh, NTSTATUS code) { return job_terminate(jh, (UINT)code); }

TT_EXPORTS("ntdll", spawn_jobs,
    TT_X(NtCreateJobObject), TT_X(NtOpenJobObject), TT_X(NtAssignProcessToJobObject), TT_X(NtIsProcessInJob),
    TT_X(NtSetInformationJobObject), TT_X(NtQueryInformationJobObject), TT_X(NtTerminateJobObject),
    { "ZwCreateJobObject", (void *)tt_NtCreateJobObject }, { "ZwOpenJobObject", (void *)tt_NtOpenJobObject },
    { "ZwAssignProcessToJobObject", (void *)tt_NtAssignProcessToJobObject }, { "ZwIsProcessInJob", (void *)tt_NtIsProcessInJob },
    { "ZwSetInformationJobObject", (void *)tt_NtSetInformationJobObject }, { "ZwQueryInformationJobObject", (void *)tt_NtQueryInformationJobObject },
    { "ZwTerminateJobObject", (void *)tt_NtTerminateJobObject })

TT_EXPORTS("kernel32", spawn,
    TT_X(CreateProcessW), TT_X(CreateProcessA), TT_X(GetExitCodeProcess),
    TT_X(CreateJobObjectW), TT_X(CreateJobObjectA), TT_X(OpenJobObjectW), TT_X(OpenJobObjectA), TT_X(AssignProcessToJobObject), TT_X(IsProcessInJob),
    TT_X(SetInformationJobObject), TT_X(QueryInformationJobObject), TT_X(TerminateJobObject))
