/*
 * The handle broker: DuplicateHandle into and out of other Titania processes.
 *
 * Every process listens on a Unix socket in the user's runtime directory (tt_rt_dir:
 * $XDG_RUNTIME_DIR/titania, else /tmp/titania-<uid>; 0700, ours, no symlink), named after the
 * process's identity: its PID namespace, pid and start time ("hb-<ns>-<pid>-<start>", hex), so a
 * pid of another sandbox or a reused pid never reaches it (bug: an abstract socket "titania-hb-<pid>"
 * was shared by every PID namespace of the network namespace: two sandboxes' pid 2 collided, and the
 * second one had no broker; it was reachable from any sandbox, too). Same-user peers only. A request carries an object the way handle inheritance does (a record
 * plus an fd, SCM_RIGHTS): PUT installs it as a new handle in the receiving process and returns
 * the value, GET exports one of the receiver's handles (optionally closing it), CLOSE closes one.
 * The listener is a native thread: it allocates handles and objects, which touch no TEB.
 * THREAD does a call on our primary thread for the parent that holds its handle from CreateProcess (suspend, resume,
 * context, terminate; a context travels as a second packet in both directions, same runtime only).
 */
#include "titania.h"
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <string>

extern bool tt_object_export(HANDLE h, tt_inherit_entry *e, int *fd, std::string *path);
extern tt_object *tt_object_import(const tt_inherit_entry *e, int fd, const char *path);
extern bool tt_xwin_serve_info(uint32_t hwnd, void *out, size_t n);   /* xwindow.cpp */
extern bool tt_xwin_serve_present(int sock, uint32_t hwnd);
extern bool tt_xwin_serve_messages(int sock);
extern bool tt_xwin_msg_admit(int sock);
extern void tt_xwin_msg_unadmit(int sock);
const char *tt_rt_dir(void);
uint64_t tt_proc_start(pid_t pid);
bool tt_proc_alive(pid_t pid, uint64_t start);
bool tt_pid_alive(pid_t pid);
uint64_t tt_pidns_id(void);
extern bool tt_xembed_serve(int sock, uint32_t child, uint32_t parent, pid_t peer);   /* xwindow.cpp */
extern bool tt_xembed_serve_info(uint32_t child, void *out, size_t n);

namespace {
enum { HB_PUT = 1, HB_GET = 2, HB_CLOSE = 3, HB_WININFO = 4, HB_WINPRESENT = 5, HB_WINMSG = 6, HB_THREAD = 7, HB_WINEMBED = 8 };
struct hb_msg {
    uint32_t op, handle, flags, access;   /* flags: 1 inheritable, 2 close the source (GET) */
    int32_t status;                       /* reply: 0 or a Win32 error */
    tt_inherit_entry e;
    char path[1024];
};

const char *rt_dir;   /* tt_rt_dir, "" when none is usable */
pthread_mutex_t rt_lock = PTHREAD_MUTEX_INITIALIZER;
/* a directory of ours for sockets: made 0700 when missing; refused when it is a symlink, someone
 * else's, or open to others */
bool usable_dir(const char *d)
{
    if (mkdir(d, 0700) && errno != EEXIST) return false;
    int fd = open(d, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    bool ok = !fstat(fd, &st) && S_ISDIR(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077) && !faccessat(fd, ".", W_OK, 0);
    close(fd);
    return ok;
}
socklen_t addr_of(pid_t pid, uint64_t start, sockaddr_un *a)
{
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    const char *d = tt_rt_dir();
    if (!*d || !start) return 0;
    int n = snprintf(a->sun_path, sizeof a->sun_path, "%s/hb-%llx-%x-%llx", d, (unsigned long long)tt_pidns_id(), (unsigned)pid, (unsigned long long)start);
    if (n <= 0 || n >= (int)sizeof a->sun_path) return 0;
    return (socklen_t)(offsetof(sockaddr_un, sun_path) + n + 1);
}
void set_timeouts(int s, int ms)
{
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}
bool send_msg(int s, const hb_msg &m, int fd)
{
    iovec v = { (void *)&m, sizeof m };
    msghdr h = {}; h.msg_iov = &v; h.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int))] = {};
    if (fd >= 0) {
        h.msg_control = ctl; h.msg_controllen = sizeof ctl;
        cmsghdr *c = CMSG_FIRSTHDR(&h);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
    }
    ssize_t r;
    do r = sendmsg(s, &h, MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof m;
}
bool recv_msg(int s, hb_msg *m, int *fd)
{
    *fd = -1;
    iovec v = { m, sizeof *m };
    msghdr h = {}; h.msg_iov = &v; h.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int))];
    h.msg_control = ctl; h.msg_controllen = sizeof ctl;
    ssize_t r;
    do r = recvmsg(s, &h, MSG_CMSG_CLOEXEC); while (r < 0 && errno == EINTR);
    for (cmsghdr *c = CMSG_FIRSTHDR(&h); c; c = CMSG_NXTHDR(&h, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) memcpy(fd, CMSG_DATA(c), sizeof(int));
    if (r != (ssize_t)sizeof *m) { if (*fd >= 0) close(*fd); *fd = -1; return false; }
    m->path[sizeof m->path - 1] = 0;
    return true;
}

bool peer_same_ns(pid_t pid)
{
    if (pid <= 0) return false;
    if (pid == getpid()) return true;
    char p[48]; snprintf(p, sizeof p, "/proc/%d/ns/pid", (int)pid);
    struct stat st;
    if (stat(p, &st)) return tt_pidns_id() <= 1;   /* (no /proc of ours: the uid decides, as before) */
    return (uint64_t)st.st_ino == tt_pidns_id();
}
/* true: the connection was handed over (HB_WINPRESENT) and must stay open */
bool serve(int c)
{
    ucred cr; socklen_t cl = sizeof cr;
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl) || cr.uid != getuid()) return false;
    /* peers of this PID namespace only: the socket file is visible wherever the runtime directory is (a sandbox
     * that binds it, read-only even), and Titania shares nothing across namespaces (their tables are apart).
     * A peer of an outer namespace has no pid here (0), one of an inner namespace another nsfs inode. */
    if (!peer_same_ns(cr.pid)) return false;
    set_timeouts(c, 250);   /* the one listener thread: a client that sends nothing (or reads nothing) holds it up 250 ms at most */
    hb_msg m; int fd;
    if (!recv_msg(c, &m, &fd)) return false;
    hb_msg r = {}; r.op = m.op;
    int out_fd = -1;
    switch (m.op) {
    case HB_PUT: {
        tt_object *o = tt_object_import(&m.e, fd, m.path[0] ? m.path : NULL);
        fd = -1;
        HANDLE h = o ? tt_handle_alloc(o) : NULL;
        if (!h) { if (o) tt_object_release(o); r.status = ERROR_NOT_ENOUGH_MEMORY; break; }
        if (m.flags & 1) tt_handle_set_flags(h, 1, 1);
        if (m.access) tt_handle_set_access(h, m.access);
        r.handle = (uint32_t)(uintptr_t)h;
        break;
    }
    case HB_GET: {
        std::string path;
        /* pseudo handles never come here (DuplicateHandle resolves them in the caller): this native thread
         * has no TEB to resolve "current thread" against */
        if (m.handle >= 0xFFFFFFFAu) { r.status = ERROR_INVALID_HANDLE; break; }
        if (!tt_object_export((HANDLE)(uintptr_t)m.handle, &r.e, &out_fd, &path)) { r.status = ERROR_INVALID_HANDLE; break; }
        snprintf(r.path, sizeof r.path, "%s", path.c_str());
        if (m.flags & 2) tt_handle_close((HANDLE)(uintptr_t)m.handle);
        break;
    }
    case HB_CLOSE:
        r.status = m.handle >= 0xFFFFFFFAu ? ERROR_INVALID_HANDLE : tt_handle_close((HANDLE)(uintptr_t)m.handle) ? 0 : ERROR_INVALID_HANDLE;
        break;
    case HB_WININFO:   /* one of our windows, for another process (xwindow.cpp) */
        r.status = tt_xwin_serve_info(m.handle, r.path, sizeof r.path) ? 0 : 1400 /* ERROR_INVALID_WINDOW_HANDLE */;
        break;
    case HB_WINPRESENT:   /* another process presents into one of our windows: the connection becomes its channel */
        if (fd >= 0) close(fd);
        if (!tt_xwin_serve_info(m.handle, r.path, sizeof r.path) && !tt_xembed_serve_info(m.handle, r.path, sizeof r.path)) { r.status = 1400; send_msg(c, r, -1); return false; }
        if (!send_msg(c, r, -1)) return false;
        set_timeouts(c, 0);
        return tt_xwin_serve_present(c, m.handle);
    case HB_WINEMBED:   /* the peer's window m.handle is a child of our window m.access: the connection becomes its embed channel */
        if (fd >= 0) close(fd);
        if (!tt_xembed_serve(-1, m.handle, m.access, cr.pid)) { r.status = 1400; send_msg(c, r, -1); return false; }
        if (!send_msg(c, r, -1)) return false;
        set_timeouts(c, 0);   /* the channel polls (review 104b L10) */
        return tt_xembed_serve(c, m.handle, m.access, cr.pid);
    case HB_WINMSG:   /* another process talks to our windows (messages, queries): the connection gets a thread of its own */
        if (fd >= 0) close(fd); fd = -1;
        if (!tt_xwin_msg_admit(c)) { r.status = 1816 /* ERROR_NOT_ENOUGH_QUOTA: too many connections of that peer */; break; }
        if (!send_msg(c, r, -1)) { tt_xwin_msg_unadmit(c); return false; }
        set_timeouts(c, 0);
        return tt_xwin_serve_messages(c);
    case HB_THREAD: {
        if (!tt_spawn_thread_caller_ok(cr.pid)) { r.status = ERROR_ACCESS_DENIED; break; }
        alignas(16) CONTEXT ctx;
        bool has_ctx = m.handle == TT_MT_GETCTX || m.handle == TT_MT_SETCTX;
        if (has_ctx && m.access != (TT_64 ? 0x8664u : 0x14Cu)) { r.status = ERROR_NOT_SUPPORTED; break; }   /* the other runtime's CONTEXT */
        if (has_ctx) {
            ssize_t n;
            do n = recv(c, &ctx, sizeof ctx, 0); while (n < 0 && errno == EINTR);
            if (n != (ssize_t)sizeof ctx) { r.status = ERROR_INVALID_PARAMETER; break; }
        }
        DWORD out = 0;
        r.status = (int32_t)tt_main_thread_op((int)m.handle, m.flags, has_ctx ? &ctx : NULL, &out);
        r.handle = out;
        if (fd >= 0) close(fd);
        if (!send_msg(c, r, -1)) return false;
        if (!r.status && m.handle == TT_MT_GETCTX) send(c, &ctx, sizeof ctx, MSG_NOSIGNAL);
        return false;
    }
    default: r.status = ERROR_INVALID_PARAMETER;
    }
    if (fd >= 0) close(fd);
    send_msg(c, r, out_fd);
    if (out_fd >= 0) close(out_fd);
    return false;
}
void *listener(void *arg)
{
    int s = (int)(intptr_t)arg;
    pthread_setname_np(pthread_self(), "tt-hbroker");
    for (;;) {
        int c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) { if (errno == EINTR || errno == ECONNABORTED) continue; return NULL; }
        if (!serve(c)) close(c);
    }
}
int call(pid_t pid, const hb_msg &m, int fd, hb_msg *reply, int *reply_fd, int *keep = NULL)
{
    *reply_fd = -1;   /* callers close it on every path, also when no reply came */
    uint64_t start = tt_proc_start(pid);
    sockaddr_un a; socklen_t al = addr_of(pid, start, &a);
    if (!al) return ERROR_INVALID_HANDLE;   /* gone, or no runtime directory */
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return ERROR_NOT_ENOUGH_MEMORY;
    /* Windows are owned by processes that listen already: no socket there is no reaching them (a stale or
     * foreign table entry, a process of another sandbox). Enumeration (FindWindow, EnumWindows, broadcasts:
     * m.flags 1) waits 200 ms for a process (M4: they stalled 5 s per stopped process, or for good); a request
     * about one window waits 5 s, as the one listener may be busy with another client (failures there say
     * 1460: the window is there, try again). A process we just created may not listen yet: the handle
     * operations retry while it lives. */
    bool win = m.op == HB_WININFO || m.op == HB_WINPRESENT || m.op == HB_WINMSG || m.op == HB_WINEMBED;
    set_timeouts(s, win && (m.flags & 1) ? 200 : 5000);
    int tries = 0;
    while (connect(s, (sockaddr *)&a, al)) {
        int e = errno;
        if ((e != ECONNREFUSED && e != ENOENT && e != EAGAIN) || (win && e == ENOENT) || !tt_proc_alive(pid, start) || ++tries > (win && (m.flags & 1) ? 0 : 500)) {
            close(s);
            return win && e != ENOENT && tt_proc_alive(pid, start) ? 1460 /* ERROR_TIMEOUT */ : ERROR_INVALID_HANDLE;
        }
        usleep(10000);
    }
    bool ok = send_msg(s, m, fd) && recv_msg(s, reply, reply_fd);
    if (keep && ok && !reply->status) { set_timeouts(s, 0); *keep = s; } else close(s);
    if (!ok) return win && (errno == EAGAIN || errno == EWOULDBLOCK) ? 1460 /* the setup timed out */ : 109 /* ERROR_BROKEN_PIPE */;
    return reply->status;
}
}

/* the directory for the brokers' sockets (see the top), "" when there is none */
const char *tt_rt_dir(void)
{
    const char *d = __atomic_load_n(&rt_dir, __ATOMIC_ACQUIRE);
    if (d) return d;
    tt::ScopedLock l(rt_lock);
    if (rt_dir) return rt_dir;
    static char path[96];
    const char *x = getenv("XDG_RUNTIME_DIR");
    path[0] = 0;
    if (x && x[0] == '/' && strlen(x) < 48) {
        char base[64]; snprintf(base, sizeof base, "%s", x);
        struct stat st;
        if (!stat(base, &st) && st.st_uid == getuid()) { snprintf(path, sizeof path, "%s/titania", x); if (!usable_dir(path)) path[0] = 0; }
    }
    if (!path[0]) { snprintf(path, sizeof path, "/tmp/titania-%u", (unsigned)getuid()); if (!usable_dir(path)) path[0] = 0; }
    if (!path[0]) tt_log("handle broker: no private runtime directory; no handles or windows across processes\n");
    __atomic_store_n(&rt_dir, (const char *)path, __ATOMIC_RELEASE);
    return path;
}

/* ------------------------------------------------------------------ process identity
 * A process is its pid and its start time (/proc/<pid>/stat field 22, + 2; 1 when /proc is not
 * this PID namespace's, 0 when the process is gone): a pid of another namespace or a reused pid is
 * another process. Live ones are watched with a pidfd (one poll), cached. */
namespace {
int proc_mode;   /* 0 unknown, 1 /proc is ours, -1 it is not (kill() decides) */
uint64_t read_start(pid_t pid)
{
    char p[48], buf[512];
    snprintf(p, sizeof p, "/proc/%d/stat", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    if (strtol(buf, NULL, 10) != pid) return 0;
    const char *q = strrchr(buf, ')');
    if (!q) return 0;
    q += 2;
    if (*q == 'Z' || *q == 'X') return 0;   /* ended, not reaped yet */
    for (int f = 3; f < 22 && q; f++) { q = strchr(q, ' '); if (q) q++; }
    return q ? strtoull(q, NULL, 10) + 2 : 0;
}
bool proc_ours()
{
    int m = __atomic_load_n(&proc_mode, __ATOMIC_RELAXED);
    if (!m) {
        char buf[64]; ssize_t n = readlink("/proc/self", buf, sizeof buf - 1);
        m = n > 0 && (buf[n] = 0, strtol(buf, NULL, 10) == getpid()) ? 1 : -1;
        __atomic_store_n(&proc_mode, m, __ATOMIC_RELAXED);
    }
    return m > 0;
}
struct pcache { pid_t pid; uint64_t start; int pidfd; bool dead; };
pcache pc[128];
unsigned pc_next;
pthread_mutex_t pc_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t self_start;
}
uint64_t tt_proc_start(pid_t pid)
{
    if (pid <= 0) return 0;
    if (!proc_ours()) return tt_pid_alive(pid) ? 1 : 0;
    if (pid == getpid()) {
        uint64_t s = __atomic_load_n(&self_start, __ATOMIC_RELAXED);
        if (!s) { s = read_start(pid); __atomic_store_n(&self_start, s, __ATOMIC_RELAXED); }
        return s;
    }
    return read_start(pid);
}
/* tag: the low bits of a start time with the top bit set (never 0), what 32-bit table slots keep */
uint32_t tt_proc_tag(uint64_t start) { return start ? ((uint32_t)start | 0x80000000u) : 0; }
static bool alive_as(pid_t pid, uint64_t want, bool tag)
{
    if (pid <= 0 || !want) return false;
    if (!proc_ours()) return (tag ? want == tt_proc_tag(1) : want == 1) && tt_pid_alive(pid);
    auto same = [&](uint64_t st) { return st && (tag ? tt_proc_tag(st) == (uint32_t)want : st == want); };
    if (pid == getpid()) return same(tt_proc_start(pid));
    tt::ScopedLock l(pc_lock);
    for (pcache &c : pc) {
        if (c.pid != pid || !same(c.start)) continue;
        if (c.dead) return false;
        if (c.pidfd < 0) break;   /* no pidfd: ask /proc again */
        pollfd p = { c.pidfd, POLLIN, 0 };
        if (poll(&p, 1, 0) > 0) { close(c.pidfd); c.pidfd = -1; c.dead = true; return false; }   /* it exited */
        return true;
    }
    uint64_t st = read_start(pid);
    bool alive = same(st);
    int fd = -1;
#ifdef SYS_pidfd_open
    if (alive) {
        fd = (int)syscall(SYS_pidfd_open, pid, 0);
        if (fd >= 0) { fcntl(fd, F_SETFD, FD_CLOEXEC); if (read_start(pid) != st) { close(fd); fd = -1; alive = false; } }   /* the pid was reused meanwhile */
    }
#endif
    if (!alive) return false;   /* (a dead identity is not cached: nothing to watch) */
    pcache *slot = NULL;
    for (pcache &c : pc) if (c.pid == pid && c.start == st) { slot = &c; break; }
    if (!slot) { slot = &pc[pc_next++ % 128]; if (slot->pid && slot->pidfd >= 0) close(slot->pidfd); }
    *slot = { pid, st, fd, false };
    return true;
}
bool tt_proc_alive(pid_t pid, uint64_t start) { return alive_as(pid, start, false); }
bool tt_proc_alive_tag(pid_t pid, uint32_t tag) { return alive_as(pid, tag, true); }
/* a pid alone (tables of older builds, a slot being taken): a process we may signal that is no kernel
 * thread. EPERM is not "alive" in tables of one user's processes, nor is a kernel thread: "pid 3" of a
 * sandbox is one outside it, and its slots were held for good. */
bool tt_pid_alive(pid_t pid)
{
    if (pid <= 0 || kill(pid, 0)) return false;
    if (!proc_ours()) return true;
    char p[48], buf[512];
    snprintf(p, sizeof p, "/proc/%d/stat", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    const char *q = strrchr(buf, ')');
    if (!q || q[1] != ' ' || q[2] == 'Z' || q[2] == 'X') return false;
    q += 2;
    for (int f = 3; f < 9 && q; f++) { q = strchr(q, ' '); if (q) q++; }   /* field 9: flags */
    return q && !(strtoull(q, NULL, 10) & 0x00200000 /* PF_KTHREAD */);
}
/* This PID namespace's instance: the boot and the start time of its pid 1. Namespace inodes are reused
 * (40 sandboxes in a row had 5 of them), so tables named by one carry this to tell a dead namesake's
 * contents. 0: unknown (no /proc of this namespace). */
uint64_t tt_ns_cookie(void)
{
    static uint64_t cookie;
    uint64_t c = __atomic_load_n(&cookie, __ATOMIC_RELAXED);
    if (c) return c;
    if (!proc_ours()) return 0;
    uint64_t st1 = read_start(1);
    char boot[64] = "";
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { ssize_t n = read(fd, boot, sizeof boot - 1); if (n > 0) boot[n] = 0; close(fd); }
    if (!st1 || !boot[0]) return 0;
    c = 0xcbf29ce484222325ull;
    for (const char *q = boot; *q; q++) { c ^= (uint8_t)*q; c *= 0x100000001b3ull; }
    for (int i = 0; i < 8; i++) { c ^= (uint8_t)(st1 >> (8 * i)); c *= 0x100000001b3ull; }
    if (c == 0 || c == ~0ull) c = 2;
    __atomic_store_n(&cookie, c, __ATOMIC_RELAXED);
    return c;
}
/* the PID namespace (its nsfs inode), 0 when unknown */
uint64_t tt_pidns_id(void)
{
    static uint64_t id;
    uint64_t v = __atomic_load_n(&id, __ATOMIC_RELAXED);
    if (v) return v;
    struct stat st;
    v = !stat("/proc/self/ns/pid", &st) ? (uint64_t)st.st_ino : 1;
    __atomic_store_n(&id, v, __ATOMIC_RELAXED);
    return v;
}

/* started early in every process, before the parent can duplicate anything into it */
void tt_hbroker_start(void)
{
    pid_t me = getpid();
    sockaddr_un a; socklen_t al = addr_of(me, tt_proc_start(me), &a);
    if (!al) return;
    /* sockets of processes of this namespace that ended without removing theirs */
    if (DIR *d = opendir(tt_rt_dir())) {
        char pre[40]; int pl = snprintf(pre, sizeof pre, "hb-%llx-", (unsigned long long)tt_pidns_id());
        while (struct dirent *e = readdir(d)) {
            if (strncmp(e->d_name, pre, (size_t)pl)) continue;
            unsigned pid; unsigned long long st;
            if (sscanf(e->d_name + pl, "%x-%llx", &pid, &st) == 2 && !tt_proc_alive((pid_t)pid, st)) unlinkat(dirfd(d), e->d_name, 0);
        }
        closedir(d);
    }
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return;
    unlink(a.sun_path);   /* the name is this process's alone: a file there is a dead namesake's */
    if (bind(s, (sockaddr *)&a, al) || listen(s, 64)) { tt_log("handle broker: %s: %s\n", a.sun_path, strerror(errno)); close(s); return; }
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 128 << 10);
    if (pthread_create(&t, &at, listener, (void *)(intptr_t)s)) close(s);
    pthread_attr_destroy(&at);
}
/* the broker's socket goes with the process (a normal exit; others are swept by the next start) */
void tt_hbroker_stop(void)
{
    pid_t me = getpid();
    sockaddr_un a;
    if (addr_of(me, tt_proc_start(me), &a)) unlink(a.sun_path);
}

/* one of our handles into another process; the new value there, or 0 with *err */
uint32_t tt_hbroker_put(pid_t pid, HANDLE h, DWORD access, bool inherit, DWORD *err)
{
    hb_msg m = {}; int fd; std::string path;
    if (!tt_object_export(h, &m.e, &fd, &path)) { *err = ERROR_INVALID_HANDLE; return 0; }
    m.op = HB_PUT; m.flags = inherit ? 1 : 0; m.access = access ? access : m.e.pad;
    snprintf(m.path, sizeof m.path, "%s", path.c_str());
    hb_msg r; int rfd;
    *err = (DWORD)call(pid, m, fd, &r, &rfd);
    if (fd >= 0) close(fd);
    if (rfd >= 0) close(rfd);
    return *err ? 0 : r.handle;
}
/* another process's handle as a new object here (with its granted access), or NULL with *err */
tt_object *tt_hbroker_get(pid_t pid, uint32_t handle, bool close_source, DWORD *access, DWORD *err)
{
    hb_msg m = {}; m.op = HB_GET; m.handle = handle; m.flags = close_source ? 2 : 0;
    hb_msg r; int fd;
    *err = (DWORD)call(pid, m, -1, &r, &fd);
    if (*err) { if (fd >= 0) close(fd); return NULL; }
    *access = r.e.pad;
    tt_object *o = tt_object_import(&r.e, fd, r.path[0] ? r.path : NULL);
    if (!o) *err = ERROR_INVALID_HANDLE;
    return o;
}
bool tt_hbroker_close(pid_t pid, uint32_t handle, DWORD *err)
{
    hb_msg m = {}; m.op = HB_CLOSE; m.handle = handle;
    hb_msg r; int fd;
    *err = (DWORD)call(pid, m, -1, &r, &fd);
    if (fd >= 0) close(fd);
    return !*err;
}

/* windows of other processes (xwindow.cpp): a fixed-size answer about one window, or a channel to
 * present into it (the connected socket, -1 on failure); the answer is copied to out in both cases */
bool tt_hbroker_window_info(pid_t pid, uint32_t hwnd, void *out, size_t n)
{
    hb_msg m = {}; m.op = HB_WININFO; m.handle = hwnd;
    hb_msg r; int fd;
    int err = call(pid, m, -1, &r, &fd);
    if (fd >= 0) close(fd);
    if (err) return false;
    memcpy(out, r.path, n < sizeof r.path ? n : sizeof r.path);
    return true;
}
int tt_hbroker_window_channel(pid_t pid, uint32_t hwnd, void *out, size_t n)
{
    hb_msg m = {}; m.op = HB_WINPRESENT; m.handle = hwnd;
    hb_msg r; int fd, s = -1;
    int err = call(pid, m, -1, &r, &fd, &s);
    if (fd >= 0) close(fd);
    if (err) return -1;
    memcpy(out, r.path, n < sizeof r.path ? n : sizeof r.path);
    return s;
}
/* a connection for messages to another process's windows (xwindow.cpp), -1 on failure with *err: 1460 the
 * process did not answer in time (or refused the connection for now), 1816 it serves enough of ours already,
 * else it cannot be reached. enumerate: the short setup of FindWindow / EnumWindows / broadcasts */
int tt_hbroker_window_messages(pid_t pid, bool enumerate, int *err)
{
    hb_msg m = {}; m.op = HB_WINMSG; m.flags = enumerate ? 1 : 0;
    hb_msg r; int fd, s = -1;
    int e = call(pid, m, -1, &r, &fd, &s);
    if (fd >= 0) close(fd);
    if (err) *err = e;
    return e ? -1 : s;
}

/* a call on the primary thread of process pid (our child): 0 or a Win32 error; c: in for SETCTX, in (flags) and out for GETCTX */
DWORD tt_hbroker_thread_op(pid_t pid, int op, DWORD arg, CONTEXT *c, DWORD *out)
{
    hb_msg m = {}; m.op = HB_THREAD; m.handle = (uint32_t)op; m.flags = arg;
    bool has_ctx = op == TT_MT_GETCTX || op == TT_MT_SETCTX;
    if (has_ctx) m.access = TT_64 ? 0x8664u : 0x14Cu;
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return ERROR_NOT_ENOUGH_MEMORY;
    sockaddr_un a; socklen_t al = addr_of(pid, tt_proc_start(pid), &a);
    /* (the child listens before its main thread starts). A suspension may wait 5 s for a thread stuck in libc. */
    set_timeouts(s, 10000);
    /* a child that cannot be reached is ending (or gone): its thread is, as Windows says, ERROR_ACCESS_DENIED (review 106 R4) */
    if (!al || connect(s, (sockaddr *)&a, al)) { close(s); return ERROR_ACCESS_DENIED; }
    alignas(16) CONTEXT tmp;
    if (has_ctx) memcpy(&tmp, c, sizeof tmp);
    hb_msg r; int fd = -1;
    bool ok = send_msg(s, m, -1) && (!has_ctx || send(s, &tmp, sizeof tmp, MSG_NOSIGNAL) == (ssize_t)sizeof tmp) && recv_msg(s, &r, &fd);
    if (fd >= 0) close(fd);
    DWORD err = ok ? (DWORD)r.status : ERROR_ACCESS_DENIED;   /* (no answer: it is ending) */
    if (!err && op == TT_MT_GETCTX) {
        ssize_t n;
        do n = recv(s, &tmp, sizeof tmp, 0); while (n < 0 && errno == EINTR);
        if (n != (ssize_t)sizeof tmp) err = ERROR_ACCESS_DENIED;
        else { DWORD f = c->ContextFlags; memcpy(c, &tmp, sizeof tmp); c->ContextFlags = f; }
    }
    close(s);
    if (!err) *out = r.handle;
    return err;
}
/* the embed channel for our window child, a child of another process's window parent (xembed.cpp), -1 on failure */
int tt_hbroker_window_embed(pid_t pid, uint32_t child, uint32_t parent)
{
    hb_msg m = {}; m.op = HB_WINEMBED; m.handle = child; m.access = parent;
    hb_msg r; int fd, s = -1;
    int err = call(pid, m, -1, &r, &fd, &s);
    if (fd >= 0) close(fd);
    return err ? -1 : s;
}
