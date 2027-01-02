/*
 * The handle broker: DuplicateHandle into and out of other Titania processes.
 *
 * Every process listens on a Unix socket in the user's runtime directory (tt_rt_dir:
 * $XDG_RUNTIME_DIR/titania, else /tmp/titania-<uid>; 0700, ours, no symlink), named after the
 * process's identity: its PID namespace, pid and start time ("hb-<ns>-<pid>-<start>", hex), so a
 * pid of another sandbox or a reused pid never reaches it (bug: an abstract socket "titania-hb-<pid>"
 * was shared by every PID namespace of the network namespace: two sandboxes' pid 2 collided, and the
 * second one had no broker; it was reachable from any sandbox, too). Every request is served only when the process that
 * sent it (SCM_CREDENTIALS / SCM_PIDFD of the message, not the one that connected) is of the same user and runs a
 * Titania runtime (peer_is_titania; review 141 S1/H1): a program that does not go through a Titania runtime gets
 * nothing. Any same-user code can still run a Titania runtime itself and then gets what Windows' same-user model
 * gives (OpenProcess + DuplicateHandle): this is a check of the caller's kind, not a boundary between same-user
 * programs. One thread serves every client (a poll loop): a client that connects and sends nothing holds no one up
 * (review 141 M2). A request carries an object the way handle inheritance does (a record
 * plus an fd, SCM_RIGHTS): PUT installs it as a new handle in the receiving process and returns
 * the value, GET exports one of the receiver's handles (optionally closing it), CLOSE closes one.
 * The listener is a native thread: it allocates handles and objects, which touch no TEB.
 * THREAD does a call on our primary thread for the parent that holds its handle from CreateProcess (suspend, resume,
 * context, terminate; a context travels as a second packet in both directions, same runtime only).
 * VM does VirtualAllocEx/VirtualFreeEx/VirtualProtectEx/VirtualQueryEx (and the Nt calls) in this process for another
 * one, which checked its handle's rights (Chromium's sandbox sets its suspended target up this way: thunk memory, ntdll
 * patched through PAGE_WRITECOPY; overlays and injectors open processes they did not start).
 */
#include "titania.h"
#include "prefix_tools.h"
#include "remote_thread.h"
#include "util/exit_code.h"
#include "util/poll_eintr.h"
#include "util/fd_pass.h"
#include "util/runtime_exe.h"
#include "util/proc_id.h"
#include "util/fd_io.h"
#include "util/fnv1a.h"
#include "util/open_eintr.h"
#include "util/readlink_str.h"
#include "util/keep_errno.h"
#include "util/sysv_lock.h"
extern bool tt_vm_page_is_private(const void *va);
extern int tt_console_current_shm_fd(void);
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
extern bool tt_handle_close_if_force(HANDLE h, tt_object *expect);
extern bool tt_handle_close_force(HANDLE h);
extern NTSTATUS tt_handle_close_nt(HANDLE h);
extern bool tt_thread_create_remote(SIZE_T commit_req, SIZE_T reserve_req, ULONG zero_bits,
                                    DWORD (WINAPI *start)(void *), void *arg, DWORD flags, bool hide_dbg,
                                    DWORD *tid, DWORD *err, NTSTATUS *nt_err);
#include <errno.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>
#include <algorithm>
#include <string>
#include <vector>

extern bool tt_object_export(HANDLE h, tt_inherit_entry *e, int *fd, std::string *path);
extern bool tt_object_export_ref(HANDLE h, tt_inherit_entry *e, int *fd, std::string *path, tt_object **out_obj, uint8_t *flags_out = nullptr);
extern void tt_object_sd_discard(const char *s);
extern DWORD tt_object_access_check_tok(tt_object *o, DWORD desired, int tok_mode, DWORD *granted_out);
extern void tt_object_sd_import(tt_object *o, const char *b64);
extern tt_object *tt_object_import(const tt_inherit_entry *e, int fd, const char *path);
extern DWORD tt_kmt_serve_broker(uint32_t is_global, uint32_t handle, uint32_t want_kind, uint64_t prefix_hash,
                                 const char *canon_name, int *out_fd, uint32_t *out_bflags, std::string *sd_path);
extern tt_object *tt_kmt_nt_bundle_import(int bundle_fd, uint32_t flags);
extern DWORD tt_user_object_hb_serve(uint32_t flags, uint32_t handle, uint32_t access, const void *in_buf, size_t in_len,
                                     int in_fd, void *out_buf, size_t out_cap, int *out_fd, uint32_t *out_handle,
                                     uint32_t *out_access, uint32_t *out_flags, uint64_t *out_gen);
extern void tt_user_object_hb_undo_put(uint32_t handle, uint64_t expected_gen);
extern void tt_user_object_hb_undo_get(uint32_t handle, uint32_t access, uint32_t hflags, const void *buf, size_t len, int in_fd);
extern void tt_sock_mark_shared(tt_object *o);   /* ws2_32_sock.cpp */
extern bool tt_xwin_serve_info(uint32_t hwnd, void *out, size_t n);   /* xwindow.cpp */
extern uint32_t tt_user_queue_focus(uint32_t hwnd);   /* user32_geom.cpp */
extern bool tt_xwin_serve_present(int sock, uint32_t hwnd);
extern bool tt_xwin_serve_messages(int sock);
extern bool tt_xwin_msg_admit(int sock);
extern void tt_xwin_msg_unadmit(int sock);
const char *tt_rt_dir(void);
uint64_t tt_proc_start(pid_t pid);
bool tt_proc_alive(pid_t pid, uint64_t start);
bool tt_pid_alive(pid_t pid);
uint64_t tt_pidns_id(void);
extern bool tt_xembed_serve(int sock, uint32_t child, uint32_t parent, pid_t peer, uint32_t via, int *redirect, uint64_t *asked);   /* xwindow.cpp */
void tt_memory_mark_no_change(void *alloc_base);   /* kernel32_vm.cpp */
NTSTATUS tt_memory_unmap_refused(const void *p);   /* kernel32_vm.cpp */
extern bool tt_xembed_serve_info(uint32_t child, void *out, size_t n);
uintptr_t tt_max_app_address(void);   /* kernel32.cpp */
extern bool tt_xembed_asked(uint32_t child, uint32_t parent);   /* xembed.cpp */
extern bool tt_xembed_wants_redirect(uint32_t parent);           /* xwindow.cpp */
DWORD tt_dbg_serve(int op, uint32_t arg, int fd, pid_t sender, uint32_t *out);   /* debugapi.cpp */
void tt_dbg_answered(int op);                                                     /* debugapi.cpp */
DWORD tt_job_serve(uint32_t id, uint32_t flags, pid_t child, pid_t sender, uint32_t *out, int *life);   /* spawn.cpp */
bool tt_job_ask_serve(uint32_t id, uint32_t op, uint32_t arg, pid_t sender, int fd, void *io, size_t n, uint32_t *st, int *life);
constexpr uint32_t JOB_ASK = 0x80000010u;     /* HB_JOB, from here on: spawn.cpp JOB_FACTS, ...; m.access the argument, path both ways */
constexpr uint32_t JOB_LIFELINE = 0x80000003u;   /* HB_JOB: the sender's job has us; fd is ours to keep (tt_hbroker_job_lifeline) */
int tt_process_token_fd(void);   /* security_access.cpp */
bool tt_anticheat_eos_process(void);   /* anticheat.cpp */
void tt_suspend_process_threads(bool resume, std::vector<DWORD> *resumed = nullptr);   /* process_thread.cpp */
DWORD tt_queue_apc_by_id(DWORD tid, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, bool user);   /* ntdll_thread.cpp */
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len);                 /* loader.cpp */
bool tt_vm_ws_materialize(const void *addr, size_t len);                          /* kernel32_vm.cpp */
ULONG tt_vm_region_type(const void *addr, DWORD type);                            /* kernel32_ext.cpp */
int tt_virtual_query_region(const void *, void **, DWORD *, DWORD *, SIZE_T *, SIZE_T *); /* kernel32_vm.cpp */
uint32_t tt_virtual_query_batch(const void *, tt_vm_mbi *, uint32_t, uint32_t *, uint64_t *, DWORD *); /* kernel32_vm.cpp */

int tt_hb_test_winask_delay;   /* test hook (TitaniaXembedTest -5): ms our listener waits before answering HB_WINASK */
namespace {
enum { HB_PUT = 1, HB_GET = 2, HB_CLOSE = 3, HB_WININFO = 4, HB_WINPRESENT = 5, HB_WINMSG = 6, HB_THREAD = 7, HB_WINEMBED = 8, HB_VM = 9, HB_WINASK = 10, HB_TTHREAD = 11, HB_DEBUG = 12, HB_JOB = 13, HB_CONSOLE = 14, HB_KMT = 15, HB_USEROBJ = 16 };
/* HB_TTHREAD: m.handle the call (TT_MT_*), m.flags the thread id, m.access the CONTEXT's machine; hb_tt in m.path (the answer:
 * INFO's tt_rthread_info, LIST's entries with their count in r.handle). TTX_THREAD_GET/SET (remote_thread.h): hb_tt.arg the
 * value, which follows the message in the same record, both ways */
struct hb_tt { uint32_t il, arg; };
/* in m.flags of an HB_VM call that changes nothing (it may be asked twice), in m.status of an HB_THREAD or HB_TTHREAD call: the
 * connection serves more of them */
constexpr uint32_t HB_KEEP = 16;
/* HB_TTHREAD calls of this file, beside TT_MT_*: every thread of the process (NtSuspendProcess, NtResumeProcess), an APC
 * for one (hb_apc behind hb_tt in m.path) */
enum { TTX_SUSPEND_ALL = 100, TTX_RESUME_ALL, TTX_APC, TTX_END = 104, TTX_RUN };   /* (103: TT_MT_BOOST) */
/* a new thread that waits suspended for its creator's word: ended or let go also when the creator gave up, and never undone */
inline bool ttx_anyway(const uint32_t op) { return op == TTX_END || op == TTX_RUN; }
struct hb_apc { uint64_t fn, a[3]; uint32_t user, pad; };
static_assert(sizeof(hb_apc) == 40, "one layout for 32- and 64-bit processes");
/* HB_VM: m.handle the call (TT_VM_*), m.access the runtime's machine, m.flags 4 (PINFO): connect fast; the request and the answer in m.path */
constexpr uint32_t VM_TOKEN = 0x100;   /* beside the TT_VM_* calls: a descriptor of the process's token (security_access.cpp) */
constexpr uint32_t VM_NOTE_WRITE = 0x101;   /* remote write to an already-writable MEM_IMAGE page: materialize & activate hook chaining */
struct hb_vm { uint64_t addr, size, hi; uint32_t type, prot, old, err, il, ntst; tt_vm_mbi mbi; };
struct hb_vm_map { uint64_t sec_size, offset, commit; uint32_t sec_prot, alloc_type, view_prot, access; };
static_assert(sizeof(hb_vm_map) == 40 && sizeof(hb_vm) + sizeof(hb_vm_map) <= 1024, "one layout for 32- and 64-bit processes");
struct hb_msg {
    uint32_t op, handle, flags, access;   /* flags: 1 inheritable, 2 close the source (GET) */
    int32_t status;                       /* reply: 0 or a Win32 error */
    tt_inherit_entry e;
    char path[1024];
};
static_assert(sizeof(tt_vm_mbi) == 40 && offsetof(tt_vm_mbi, alloc_prot) == 24 && sizeof(hb_vm) == 88 && offsetof(hb_vm, type) == 24 &&
              offsetof(hb_vm, mbi) == 48 && sizeof(hb_vm) <= sizeof(hb_msg::path), "one layout for 32- and 64-bit processes");
static_assert(sizeof(tt_vm_region) == 32 && offsetof(tt_vm_region, alloc_prot) == 24 && offsetof(tt_vm_region, region_type) == 28 &&
              sizeof(hb_vm) + sizeof(tt_vm_region) < sizeof(hb_msg::path), "one layout for 32- and 64-bit processes");
static_assert(sizeof(hb_msg) == 1088 && offsetof(hb_msg, status) == 16 && offsetof(hb_msg, e) == 24 && offsetof(hb_msg, path) == 64, "one layout for 32- and 64-bit processes");
constexpr uint32_t VQ_BATCH_EXTRA_MAX = 23;   /* 1 in a.mbi + 23 in r.path tail = 24 regions/RPC (ANTI-13) */
static_assert(sizeof(hb_vm) + VQ_BATCH_EXTRA_MAX * sizeof(tt_vm_mbi) <= sizeof(hb_msg::path), "VQ batch fits in hb_msg::path");
struct vq_cache_slot {
    pid_t pid;
    uint64_t start;
    DWORD il;
    const uint64_t *gen_ptr;
    uint64_t gen_val;
    uint32_t count;
    uint32_t priv_mask;
    uint64_t stamp;
    tt_vm_mbi entries[VQ_BATCH_EXTRA_MAX + 1];
};
constexpr int VQ_CACHE_SLOTS = 64;
pthread_mutex_t vq_cache_lock = PTHREAD_MUTEX_INITIALIZER;
vq_cache_slot vq_cache[VQ_CACHE_SLOTS];
pid_t vq_cache_pids[VQ_CACHE_SLOTS];
int vq_cache_hwm;
uint64_t vq_cache_seq;
void vq_cache_clear_slot(int i)
{
    vq_cache[i] = {};
    vq_cache_pids[i] = 0;
    while (vq_cache_hwm > 0 && !vq_cache_pids[vq_cache_hwm - 1]) vq_cache_hwm--;
}

const char *rt_dir;   /* tt_rt_dir, "" when none is usable */
pthread_mutex_t rt_lock = PTHREAD_MUTEX_INITIALIZER;
/* a directory of ours for sockets: made 0700 when missing; refused when it is a symlink, someone
 * else's, or open to others */
bool usable_dir(const char *d)
{
    if (mkdir(d, 0700) && errno != EEXIST) return false;
    int fd = tt_open_eintr(d, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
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
void set_sndtimeo(int s, int ms)
{
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}
void set_timeouts(int s, int ms)
{
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}
uint64_t now_ms() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
bool send_msg(int s, const hb_msg &m, int fd, const void *extra = NULL, size_t extra_len = 0, int timeout_ms = 5000)
{
    iovec v[2] = { { (void *)&m, sizeof m }, { (void *)extra, extra_len } };
    const size_t iovn = (extra && extra_len) ? 2 : 1;
    const ssize_t want = (ssize_t)(sizeof m + ((extra && extra_len) ? extra_len : 0));
    bool have_until = false;
    uint64_t until = 0;
    for (;;) {
        const ssize_t r = tt_send_fds(s, v, iovn, &fd, fd >= 0 ? 1 : 0, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (r >= 0) return r == want;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
        const uint64_t now = now_ms();
        if (!have_until) { until = now + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0); have_until = true; }
        if (now >= until) { errno = EAGAIN; return false; }
        const uint64_t rem = until - now;
        const int pr = tt_poll_fd_eintr(s, POLLOUT, rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem);
        if (pr <= 0) { if (pr == 0) errno = EAGAIN; return false; }
    }
}
bool send_buf_timed(int s, const void *buf, size_t len, int timeout_ms)
{
    size_t off = 0;
    bool have_until = false;
    uint64_t until = 0;
    while (off < len) {
        ssize_t w;
        do w = send(s, (const char *)buf + off, len - off, MSG_NOSIGNAL | MSG_DONTWAIT); while (w < 0 && errno == EINTR);
        if (w > 0) { off += (size_t)w; continue; }
        if (w == 0) return false;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
        const uint64_t now = now_ms();
        if (!have_until) { until = now + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0); have_until = true; }
        if (now >= until) { errno = EAGAIN; return false; }
        const uint64_t rem = until - now;
        const int pr = tt_poll_fd_eintr(s, POLLOUT, rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem);
        if (pr <= 0) { if (pr == 0) errno = EAGAIN; return false; }
    }
    return true;
}
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif
#ifndef SO_PASSPIDFD
#define SO_PASSPIDFD 76
#endif
#ifndef SCM_PIDFD
#define SCM_PIDFD 0x04
#endif
/* one request; *sender / *sender_pidfd (when asked for): the process that sent it, as the kernel stamped it (SO_PASSCRED,
 * SO_PASSPIDFD on the socket), 0 / -1 when not given. Multiple SCM_RIGHTS descriptors or MSG_CTRUNC fail the receive and close
 * all received descriptors. extra: the rest of the same record (HB_THREAD's CONTEXT), *extra_got bytes of it (a longer record is
 * cut, as SEQPACKET does). */
bool recv_msg(int s, hb_msg *m, int *fd, pid_t *sender = NULL, uid_t *sender_uid = NULL, int *sender_pidfd = NULL, int flags = 0,
              void *extra = NULL, size_t extra_len = 0, size_t *extra_got = NULL)
{
    *fd = -1;
    if (sender) *sender = 0;
    if (sender_uid) *sender_uid = (uid_t)-1;
    if (sender_pidfd) *sender_pidfd = -1;
    if (extra_got) *extra_got = 0;
    iovec v[2] = { { m, sizeof *m }, { extra, extra_len } };
    tt_fd_cred cred;
    int nfd = 0;
    const bool want_cred = sender || sender_uid || sender_pidfd;
    const ssize_t r = tt_recv_fds(s, v, extra ? 2 : 1, fd, 1, &nfd, flags, want_cred ? &cred : nullptr);
    if (r < (ssize_t)sizeof *m) {
        const int e = errno;
        if (*fd >= 0) { close(*fd); *fd = -1; }
        if (want_cred && cred.pidfd >= 0) close(cred.pidfd);
        errno = e;
        return false;
    }
    if (sender) *sender = cred.pid;
    if (sender_uid) *sender_uid = cred.uid;
    if (sender_pidfd) *sender_pidfd = cred.pidfd;
    else if (want_cred && cred.pidfd >= 0) close(cred.pidfd);
    if (extra_got) *extra_got = (size_t)r - sizeof *m;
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
/* test hook (TITANIA_TEST_HOOKS=1): ms the variable names, slept where a loaded machine preempts (review 141 R1) */
int test_delay(const char *var)
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *v = getenv(var);
    return h && *h == '1' && v ? atoi(v) : 0;
}
/* S1: the peer is a Titania process. Shared allowlist lives in util/runtime_exe.h / proclist.cpp (UNF-14). */
/* 1: /proc/<pid>/exe matches one of the Titania runtimes, 0: readable and not ours, -1: stat failed (gone / EACCES / no /proc) */
int exe_matches_runtime(pid_t pid)
{
    if (pid <= 0) return 0;
    if (pid == getpid()) return 1;
    static const int foreign = test_delay("TITANIA_TEST_HB_FOREIGN");   /* test hook: every other process runs another Titania (2: serve finds out) */
    if (foreign == 1) return 0;
    return tt_pid_is_runtime_exe(pid);
}
bool peer_is_titania(pid_t pid, int pidfd, bool need_pidfd)
{
    if (pid == getpid()) return true;
    int m = exe_matches_runtime(pid);
    if (m < 0) return tt_pidns_id() <= 1;   /* (gone, or no /proc of ours) */
    if (!m) return false;
    if (pidfd < 0) return !need_pidfd;
    pollfd x = { pidfd, POLLIN, 0 };
    return poll(&x, 1, 0) == 0;   /* (readable: it has ended, the pid checked may be another process's) */
}
/* embed requests that ask a third process (topic 107), each on a worker thread of its own so the one listener never
 * waits for another process (review 107 L4, R-M1): a redirected one (the composing process asks us and the child's
 * process back) and a nested one (the child's process is asked whether it asked). At most JOB_MAX at once, and per
 * sender 2 redirected / 1 nested / 4 thread operations (review 107 R-L3: one process cannot take the slots of others);
 * the rest are refused at once (1816; thread operations wait for their turn, put_off_reason). */
enum { JOB_MAX = 16, THREAD_JOBS = 4 };
pthread_mutex_t jobs_lock = PTHREAD_MUTEX_INITIALIZER;
struct job_peer { pid_t pid; int n[3]; } job_peers[JOB_MAX];
int jobs;
bool job_admit(pid_t peer, int kind)
{
    static const int cap[3] = { 2, 1, THREAD_JOBS };
    tt::SysvScopedLock l(jobs_lock);
    if (jobs >= JOB_MAX) return false;
    job_peer *p = NULL, *free_ = NULL;
    for (job_peer &x : job_peers) {
        if (x.n[0] + x.n[1] + x.n[2] && x.pid == peer) p = &x;
        else if (!(x.n[0] + x.n[1] + x.n[2]) && !free_) free_ = &x;
    }
    if (!p) { p = free_; p->pid = peer; }   /* (jobs < JOB_MAX: one is free) */
    if (p->n[kind] >= cap[kind]) return false;
    p->n[kind]++; jobs++;
    return true;
}
/* What the listener has to look at besides its sockets. An eventfd, made by the listener when it first needs one */
int wake_fd = -1;
bool put_off;   /* it leaves a request where it is (not_yet) */
int n_later;    /* requests it has left there, or is about to */
void listener_wake()
{
    const uint64_t one = 1;
    if (const int f = __atomic_load_n(&wake_fd, __ATOMIC_SEQ_CST); f >= 0) while (write(f, &one, sizeof one) < 0 && errno == EINTR) { }
}
bool wake_ready()   /* (the listener) */
{
    if (wake_fd < 0) __atomic_store_n(&wake_fd, eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK), __ATOMIC_SEQ_CST);
    return wake_fd >= 0;
}
void job_done(pid_t peer, int kind)
{
    {
        tt::SysvScopedLock l(jobs_lock);
        for (job_peer &x : job_peers) if (x.pid == peer && x.n[kind]) { x.n[kind]--; __atomic_sub_fetch(&jobs, 1, __ATOMIC_SEQ_CST); break; }
    }
    if (__atomic_exchange_n(&put_off, false, __ATOMIC_SEQ_CST)) listener_wake();
}
/* connections that a worker has answered on and that serve more requests (HB_KEEP): the listener takes them back */
struct back_conn { int fd; pid_t verified_pid; };
back_conn back[JOB_MAX];
int n_back;
void give_back(int c, pid_t verified_pid = 0)
{
    {
        tt::SysvScopedLock l(jobs_lock);
        if (n_back < JOB_MAX) { back[n_back++] = { c, verified_pid }; c = -1; }
    }
    if (c >= 0) close(c); else listener_wake();
}
bool start_ready;          /* our image and the DLLs it imports are mapped, our main thread stands at its start or runs */
uint64_t start_waits_until;   /* (now_ms) */
/* Why the request that waits on c stays there for now; the listener looks again when that changes. Our creator waits for our start itself
 * (tt_spawn_wait_setup), others cannot see it: a mod loader or a debugger that finds us in the process list. Bug: a thread they made
 * jumped into DLLs that were not mapped (C0000005), a debugger saw no process and no DLLs. Memory could be given away that the image
 * needs, and a process suspended while it loads never got to the point where anything works. After 30 s (a loader that hangs) memory
 * calls are served all the same, as our creator gives up then; a thread or a debugger is not. The second reason: all workers of that
 * sender are busy. Bug: its next thread call was done here, and everybody else's request waited until the thread had stopped */
bool put_off_reason(int c)
{
    const bool starting = !__atomic_load_n(&start_ready, __ATOMIC_SEQ_CST), busy = __atomic_load_n(&jobs, __ATOMIC_SEQ_CST) >= THREAD_JOBS;
    if (!starting && !busy) return false;
    uint32_t h[2];   /* op, handle */
    ssize_t pn;
    do { pn = recv(c, h, sizeof h, MSG_PEEK | MSG_DONTWAIT); } while (pn < 0 && errno == EINTR);
    if (pn != (ssize_t)sizeof h) return false;
    if (starting && ((h[0] == HB_VM && h[1] == TT_VM_CREATE_THREAD) || (h[0] == HB_DEBUG && (h[1] == HD_ATTACH || h[1] == HD_BREAK)))) return true;
    if (starting && now_ms() < start_waits_until &&
        ((h[0] == HB_VM && (h[1] == TT_VM_ALLOC || h[1] == TT_VM_FREE || h[1] == TT_VM_PROTECT || h[1] == TT_VM_MAP_VIEW || h[1] == TT_VM_UNMAP_VIEW || h[1] == VM_NOTE_WRITE)) ||
         (h[0] == HB_TTHREAD && (h[1] == TT_MT_SUSPEND || h[1] == TT_MT_GETCTX || h[1] == TT_MT_SETCTX || h[1] == TTX_SUSPEND_ALL || h[1] == TTX_APC)))) return true;
    if (!busy || (h[0] != HB_THREAD && (h[0] != HB_TTHREAD || h[1] == TTX_THREAD_GET || h[1] == TTX_THREAD_SET))) return false;
    ucred cr = {}; socklen_t cl = sizeof cr;
    getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl);
    tt::SysvScopedLock l(jobs_lock);
    if (jobs >= JOB_MAX) return true;
    for (const job_peer &x : job_peers) if (x.pid == cr.pid && x.n[2] >= THREAD_JOBS) return true;
    return false;
}
bool not_yet(int c)
{
    if (__builtin_expect(!put_off_reason(c), 1)) return false;
    wake_ready();
    __atomic_store_n(&n_later, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&put_off, true, __ATOMIC_SEQ_CST);
    return put_off_reason(c);   /* (again: from now on a change wakes us) */
}
struct embed_job { int c; uint32_t child, parent, via; pid_t peer; };
void *embed_worker(void *arg)
{
    embed_job *j = (embed_job *)arg;
    hb_msg r = {}; r.op = HB_WINEMBED;
    if (j->via) {   /* nested: checked here (asks the child's process), then the connection becomes the channel */
        uint64_t asked = 0;
        bool ok = tt_xembed_serve(-1, j->child, j->parent, j->peer, j->via, NULL, &asked);
        if (!ok) r.status = 1400;
        bool kept = false;
        if (send_msg(j->c, r, -1, NULL, 0, 250) && ok) {
            set_timeouts(j->c, 0);   /* the channel polls (review 104b L10) */
            kept = tt_xembed_serve(j->c, j->child, j->parent, j->peer, j->via, NULL, &asked);
        }
        if (!kept) close(j->c);
    } else {
        int fd = -1;
        if (!tt_xembed_serve(-1, j->child, j->parent, j->peer, 0, &fd, NULL) || fd < 0) r.status = 1400;
        else r.flags = 2;
        send_msg(j->c, r, fd, NULL, 0, 250);
        if (fd >= 0) close(fd);
        close(j->c);
    }
    job_done(j->peer, j->via ? 1 : 0);
    delete j;
    return NULL;
}
bool embed_job_start(int c, const hb_msg &m, pid_t peer, uint32_t via)
{
    int kind = via ? 1 : 0;
    if (!job_admit(peer, kind)) return false;
    embed_job *j = new (std::nothrow) embed_job{ c, m.handle, m.access, via, peer };
    if (!j) { job_done(peer, kind); return false; }
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
    bool ok = !pthread_create(&t, &at, embed_worker, j);
    pthread_attr_destroy(&at);
    if (!ok) { delete j; job_done(peer, kind); }
    return ok;
}
/* test hook: between the work and its answer, where a stop from Linux can come too (not for what only asks) */
void work_delay() { static const int ms = test_delay("TITANIA_TEST_HB_WORK_DELAY"); if (ms) usleep((useconds_t)ms * 1000); }
/* test hook: between the answer to HB_PUT and HB_GET and the last close here */
void sent_delay() { static const int ms = test_delay("TITANIA_TEST_HB_SENT_DELAY"); if (ms) usleep((useconds_t)ms * 1000); }
/* the one that sent the request on c no longer waits for the answer: it was told that the call failed */
bool gave_up(int c)
{
    pollfd x = { c, POLLRDHUP, 0 };
    return poll(&x, 1, 0) > 0 && (x.revents & (POLLRDHUP | POLLHUP | POLLERR));
}
/* The thread operations at work, the newest first. One whose caller gave up (it hung up) is undone before a later one
 * begins (bug: that caller's next call saw a suspend count that was about to be taken back). */
struct op_turn { int c; op_turn *next; };
op_turn *turns;
pthread_mutex_t turn_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t turn_cond = PTHREAD_COND_INITIALIZER;
int turn_waiters;
void turn_enter(op_turn *t, int c)
{
    tt::SysvScopedLock l(turn_lock);
    *t = { c, turns }; turns = t;
    for (op_turn *o = t->next; o; ) {
        if (gave_up(o->c)) { turn_waiters++; pthread_cond_wait(&turn_cond, &turn_lock); turn_waiters--; o = t->next; }
        else o = o->next;
    }
}
void turn_leave(op_turn *t)   /* before its socket is closed */
{
    tt::SysvScopedLock l(turn_lock);
    for (op_turn **o = &turns; *o; o = &(*o)->next) if (*o == t) { *o = t->next; break; }
    if (turn_waiters > 0) pthread_cond_broadcast(&turn_cond);
}
/* HB_THREAD (our main thread) and HB_TTHREAD (any thread of ours by its id: another process's OpenThread handle, a
 * debugger's thread handles): the operation and its answer on c. HB_TTHREAD's rights were checked on its side, by its
 * handle, as Windows checks the handle; never for a process of a lower integrity level (as HB_VM). */
bool thread_op_work(int c, const hb_msg &m, CONTEXT *ctx, size_t ctx_got, pid_t sender)   /* false: not (wholly) answered */
{
    hb_msg r = {}; r.op = m.op;
    int op = (int)m.handle;
    std::vector<DWORD> resumed;   /* by TTX_RESUME_ALL */
    bool has_ctx = op == TT_MT_GETCTX || op == TT_MT_SETCTX;
    if (has_ctx && ctx_got == sizeof *ctx) ctx->ContextFlags &= ~TT_CTX_XSTATE;   /* nothing behind it */
    hb_tt q; memcpy(&q, m.path, sizeof q);
    DWORD il = q.il, rec;
    if (m.op != HB_THREAD && tt_spawn_child_il(sender, &rec) && rec < il) il = rec;
    if (m.op == HB_THREAD ? !tt_spawn_thread_caller_ok(sender) : il < tt_process_il()) r.status = ERROR_ACCESS_DENIED;
    else if (has_ctx && m.access != (TT_64 ? 0x8664u : 0x14Cu)) r.status = TT_64 && m.access == 0x14Cu ? ERROR_INVALID_PARAMETER : ERROR_NOT_SUPPORTED;   /* 32->64 GetThreadContext: 87 (Win11 26100) */
    else if (ctx_got != (has_ctx ? sizeof *ctx : 0) && !(has_ctx && ctx_got == sizeof(tt_ctx_ymm<CONTEXT>))) r.status = ERROR_INVALID_PARAMETER;
    else if (m.op == HB_THREAD) {
        DWORD out = 0;
        r.status = (int32_t)tt_main_thread_op(op, m.flags, has_ctx ? ctx : NULL, &out);
        r.handle = out;
    } else if (op == TTX_SUSPEND_ALL || op == TTX_RESUME_ALL) {
        tt_suspend_process_threads(op == TTX_RESUME_ALL, &resumed);
    } else if (ttx_anyway((uint32_t)op)) {
        DWORD out;
        r.status = (int32_t)tt_thread_op_by_id(m.flags, op == TTX_RUN ? TT_MT_RESUME : TT_MT_TERMINATE, 0, NULL, &out, NULL);
    } else if (op == TTX_APC) {
        hb_apc a; memcpy(&a, m.path + sizeof q, sizeof a);
        r.status = m.access != (TT_64 ? 0x8664u : 0x14Cu) ? ERROR_NOT_SUPPORTED
                 : (int32_t)tt_queue_apc_by_id(m.flags, (void *)(uintptr_t)a.fn, (ULONG_PTR)a.a[0], (ULONG_PTR)a.a[1], (ULONG_PTR)a.a[2], a.user != 0);
    } else if (op == TT_MT_LIST) {
        r.handle = tt_thread_list_ids((tt_rthread_ent *)(void *)r.path, (uint32_t)((sizeof r.path - 1) / sizeof(tt_rthread_ent)), q.arg);
    } else {
        DWORD out = 0; tt_rthread_info info = {};
        r.status = (int32_t)tt_thread_op_by_id(m.flags, op, q.arg, has_ctx ? ctx : NULL, &out, &info);
        r.handle = out;
        if (op == TT_MT_INFO) memcpy(r.path, &info, sizeof info);
    }
    if (op == TT_MT_SUSPEND || op == TT_MT_RESUME || op == TTX_SUSPEND_ALL || op == TTX_RESUME_ALL || op == TTX_RUN ||
        op == TTX_APC || op == TT_MT_TERMINATE) work_delay();
    if (!send_msg(c, r, -1, NULL, 0, 250)) {   /* the caller gave up while we worked on it (recv_answer): it was told it failed, so it is undone */
        DWORD out;
        if (r.status) return false;
        work_delay();   /* (the caller's next request overtakes) */
        if (op == TTX_SUSPEND_ALL) tt_suspend_process_threads(true);
        for (DWORD tid : resumed) tt_thread_op_by_id(tid, TT_MT_SUSPEND, 0, NULL, &out, NULL);
        if (op != TT_MT_SUSPEND && (op != TT_MT_RESUME || !r.handle)) return false;
        const int back = op == TT_MT_SUSPEND ? TT_MT_RESUME : TT_MT_SUSPEND;
        if (m.op == HB_THREAD) tt_main_thread_op(back, 0, NULL, &out); else tt_thread_op_by_id(m.flags, back, 0, NULL, &out, NULL);
        return false;
    }
    if (!r.status && op == TT_MT_GETCTX) {
        if (!send_buf_timed(c, ctx, ctx_got, 250)) return false;
    }
    return true;
}
bool thread_op(int c, const hb_msg &m, CONTEXT *ctx, size_t ctx_got, pid_t sender)
{
    op_turn t; turn_enter(&t, c);
    const bool answered = (ttx_anyway(m.handle) || !gave_up(c)) && thread_op_work(c, m, ctx, ctx_got, sender);
    turn_leave(&t);
    return answered;
}
/* thread operations on a small reusable worker pool (kind 2, at most 4 per sender): SuspendThread and GetThreadContext
 * wait for the thread to stop, and the one listener never waits. Up to TPOOL_IDLE_KEEP idle workers stay alive for
 * 5 s on CLOCK_MONOTONIC to avoid per-RPC pthread_create/stack teardown churn. */
struct thread_job { int c; hb_msg m; tt_ctx_ymm<CONTEXT> ctx; size_t ctx_got; pid_t peer; thread_job *next; };
enum { TPOOL_MAX = JOB_MAX, TPOOL_IDLE_KEEP = 4, TPOOL_FREE_CAP = 8 };
pthread_mutex_t tpool_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t tpool_cond = PTHREAD_COND_INITIALIZER;
thread_job *tpool_head, *tpool_tail, *tpool_free;
int tpool_workers, tpool_idle, tpool_free_n;
void *thread_worker_loop(void *)
{
    for (;;) {
        thread_job *j = nullptr;
        {
            tt::SysvScopedLock l(tpool_lock);
            while (!tpool_head) {
                if (tpool_idle >= TPOOL_IDLE_KEEP) { tpool_workers--; return NULL; }
                tpool_idle++;
                struct timespec dl;
                clock_gettime(CLOCK_MONOTONIC, &dl);
                dl.tv_sec += 5;
                int wr = pthread_cond_clockwait(&tpool_cond, &tpool_lock, CLOCK_MONOTONIC, &dl);
                tpool_idle--;
                if (wr == ETIMEDOUT && !tpool_head) { tpool_workers--; return NULL; }
            }
            j = tpool_head;
            tpool_head = j->next;
            if (!tpool_head) tpool_tail = nullptr;
            j->next = nullptr;
        }
        const bool keep = j->m.status == HB_KEEP;
        if (!keep) set_timeouts(j->c, 250);
        const bool answered = thread_op(j->c, j->m, &j->ctx.c, j->ctx_got, j->peer);
        job_done(j->peer, 2);
        if (keep && answered) give_back(j->c, j->peer); else close(j->c);
        {
            tt::SysvScopedLock l(tpool_lock);
            if (tpool_free_n < TPOOL_FREE_CAP) {
                j->next = tpool_free;
                tpool_free = j;
                tpool_free_n++;
                j = nullptr;
            }
        }
        delete j;
    }
}
bool thread_job_start(int c, const hb_msg &m, const tt_ctx_ymm<CONTEXT> &ctx, size_t ctx_got, pid_t peer)
{
    if (!job_admit(peer, 2)) return false;
    thread_job *j = nullptr;
    {
        tt::SysvScopedLock l(tpool_lock);
        if (tpool_free) { j = tpool_free; tpool_free = j->next; tpool_free_n--; }
    }
    if (!j) j = new (std::nothrow) thread_job;
    if (!j) { job_done(peer, 2); return false; }
    j->c = c; j->m = m; j->ctx = ctx; j->ctx_got = ctx_got; j->peer = peer; j->next = nullptr;
    bool need_spawn = false;
    {
        tt::SysvScopedLock l(tpool_lock);
        if (tpool_tail) tpool_tail->next = j; else tpool_head = j;
        tpool_tail = j;
        if (tpool_idle > 0) pthread_cond_signal(&tpool_cond);
        else if (tpool_workers < TPOOL_MAX) { tpool_workers++; need_spawn = true; }
    }
    if (need_spawn) {
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
        int rc = pthread_create(&t, &at, thread_worker_loop, NULL);
        pthread_attr_destroy(&at);
        if (rc != 0) {
            bool removed = false;
            {
                tt::SysvScopedLock l(tpool_lock);
                tpool_workers--;
                if (tpool_workers == 0) {
                    /* No worker left to drain j: remove j from queue so caller falls back inline. */
                    thread_job *prev = nullptr;
                    for (thread_job **pp = &tpool_head; *pp; ) {
                        if (*pp == j) {
                            *pp = j->next;
                            if (tpool_tail == j) tpool_tail = prev;
                            removed = true;
                            break;
                        }
                        prev = *pp;
                        pp = &(*pp)->next;
                    }
                }
            }
            if (removed) { delete j; job_done(peer, 2); return false; }
        }
    }
    return true;
}
/* what serve did for a caller that gave up meanwhile (recv_answer): it was told that it failed */
void undo(const hb_msg &m, const hb_msg &r, tt::Ref &made, tt::Ref &moved, DWORD moved_access, uint64_t uo_put_gen, int out_fd)
{
    if (made) {
        const HANDLE h = (HANDLE)(uintptr_t)r.handle;
        tt_handle_close_if_force(h, made.get());   /* clears PROTECT_FROM_CLOSE only if slot h still holds made */
    }
    if (moved) {
        const HANDLE h = (HANDLE)(uintptr_t)m.handle;
        __atomic_add_fetch(&moved->refs, 1, __ATOMIC_ACQ_REL);   /* (the handle's) */
        if (tt_handle_install(h, moved.get(), (uint8_t)(r.flags & 3u))) tt_handle_set_access(h, moved_access);
        else tt_object_release(moved.get());   /* (the value is in use again) */
    }
    if (m.op == HB_USEROBJ) {
        if (!(m.flags & 1u) && r.handle) tt_user_object_hb_undo_put(r.handle, uo_put_gen);
        else if ((m.flags & 3u) == 3u) tt_user_object_hb_undo_get(m.handle, r.access, r.flags, r.path, sizeof r.path, out_fd);
        return;
    }
    if (m.op != HB_VM) return;
    hb_vm q, a; memcpy(&q, m.path, sizeof q); memcpy(&a, r.path, sizeof a);
    if (a.err || !a.addr) return;
    DWORD out;
    if (m.handle == TT_VM_ALLOC && (!q.addr || (q.type & 0x2000 /* MEM_RESERVE */))) tt_virtual_free((void *)(uintptr_t)a.addr, 0, 0x8000 /* MEM_RELEASE */);
    else if (m.handle == TT_VM_MAP_VIEW) tt_unmap_view_local((void *)(uintptr_t)a.addr, true);
    else if (m.handle == TT_VM_CREATE_THREAD) tt_thread_op_by_id((DWORD)a.addr, TT_MT_TERMINATE, 0, NULL, &out, NULL);   /* (it has not run) */
}
/* the process that connected (a first filter, so silent non-Titania clients go at once; every request is checked again
 * by its sender) */
bool connector_ok(int c)
{
    ucred cr; socklen_t cl = sizeof cr;
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl) || cr.uid != getuid()) return false;
    /* peers of this PID namespace only: the socket file is visible wherever the runtime directory is (a sandbox
     * that binds it, read-only even), and Titania shares nothing across namespaces (their tables are apart).
     * A peer of an outer namespace has no pid here (0), one of an inner namespace another nsfs inode. */
    if (!peer_same_ns(cr.pid)) return false;
    int pfd = -1; socklen_t pl = sizeof pfd;
    bool need = true;
    if (getsockopt(c, SOL_SOCKET, SO_PEERPIDFD, &pfd, &pl)) { pfd = -1; need = errno != ENOPROTOOPT; }   /* L1: only an old kernel may say nothing */
    bool ok = peer_is_titania(cr.pid, pfd, need);
    if (pfd >= 0) close(pfd);
    return ok;
}
/* one request on c (readable). need_pidfd: the socket passes the sender's pidfd (SO_PASSPIDFD). */
enum { SV_CLOSE = 0, SV_TAKEN = 1 /* handed over (WINPRESENT, WINEMBED, WINMSG), stays open */, SV_KEEP = 2 /* HB_KEEP: more requests may come */ };
/* a thread call that was taken but is refused gets an answer: its end without one says that the process ended (ended_by_it) */
void refuse_thread_op(int c, const hb_msg &m)
{
    if (m.op != HB_THREAD && m.op != HB_TTHREAD) return;
    hb_msg r = {}; r.op = m.op; r.status = ERROR_ACCESS_DENIED;
    send_msg(c, r, -1, NULL, 0, 50);
}
[[gnu::noinline]] int serve(int c, bool need_pidfd, pid_t *verified_pid = nullptr)
{
    hb_msg m = {}; int fd; pid_t sender; uid_t suid; int spfd;
    /* HB_THREAD's CONTEXT or a thread's name, in the request's record (R2: was a second record, 50 ms later at most) */
    alignas(16) static uint8_t extra[TT_RT_MAX + 2];   /* (the listener's thread only) */
    size_t ctx_got;
    if (!recv_msg(c, &m, &fd, &sender, &suid, &spfd, MSG_DONTWAIT, extra, sizeof extra, &ctx_got)) { refuse_thread_op(c, m); return SV_CLOSE; }
    /* H1: the process that sent this request, not the one that connected (it may have handed the socket on, or run
     * Titania only to connect). On persistent HB_KEEP sockets, cache the already-verified sender pid to avoid per-RPC
     * /proc/<pid>/ns/pid + /proc/<pid>/exe + poll(pidfd) syscalls while re-verifying whenever sender changes. */
    static const bool foreign = test_delay("TITANIA_TEST_HB_FOREIGN") == 2;
    const bool cached_ok = verified_pid && *verified_pid > 0 && sender == *verified_pid && (!need_pidfd || spfd >= 0);
    bool ok = !foreign && suid == getuid() && (cached_ok || (peer_same_ns(sender) && peer_is_titania(sender, spfd, need_pidfd)));
    if (spfd >= 0) close(spfd);
    if (!ok) { if (fd >= 0) close(fd); refuse_thread_op(c, m); return SV_CLOSE; }
    if (verified_pid) *verified_pid = sender;
    /* the credentials were for this check: a connection handed over (window channels) or reading HB_THREAD's context
     * gets no SCM_CREDENTIALS/SCM_PIDFD with its messages (the channels' control buffers hold one fd: MSG_CTRUNC made
     * xwindow drop every message, and a pidfd would be installed per message). The listening socket set both; its
     * connections inherit them (review 141 R1). */
    /* (what follows is checked by its sender as this one) */
    const bool thread = m.op == HB_THREAD || m.op == HB_TTHREAD, keep = thread ? m.status == HB_KEEP && wake_ready() : (m.op == HB_VM || m.op == HB_WININFO) && (m.flags & HB_KEEP);
    if (thread && !keep) m.status = 0;
    if (!keep) {
        int zero = 0;
        setsockopt(c, SOL_SOCKET, SO_PASSPIDFD, &zero, sizeof zero);
        setsockopt(c, SOL_SOCKET, SO_PASSCRED, &zero, sizeof zero);
        int fl = fcntl(c, F_GETFL);
        if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(c, F_SETFL, fl & ~O_NONBLOCK);
        set_timeouts(c, 50);   /* (replies fit the socket buffer) */
    }
    hb_msg r = {}; r.op = m.op;
    int out_fd = -1;
    std::string extra_reply;
    tt::Ref made, moved;   /* HB_PUT's new handle's object; HB_GET's when its source was closed (its last close waits for the answer) */
    DWORD moved_access = 0;
    uint64_t uo_put_gen = 0;
    /* a request whose caller gave up (we were stopped from Linux) is not carried out late: it has been told it failed
     * (review 145 F5; bug: only memory calls were dropped, a NtSuspendProcess that had failed still suspended us and a
     * DuplicateHandle that had failed still left a handle here). HB_VM below: not for its queries */
    if ((m.op == HB_PUT || m.op == HB_GET || m.op == HB_CLOSE || m.op == HB_THREAD || m.op == HB_TTHREAD || m.op == HB_DEBUG || m.op == HB_JOB || m.op == HB_USEROBJ) &&
        !(m.op == HB_TTHREAD && ttx_anyway(m.handle)) && !(m.op == HB_JOB && m.flags == JOB_LIFELINE) && gave_up(c)) {
        if (fd >= 0) close(fd);
        if (m.op == HB_PUT && m.path[0]) tt_object_sd_discard(m.path);
        return SV_CLOSE;
    }
    switch (m.op) {
    case HB_PUT: {
        tt_object *o = tt_object_import(&m.e, fd, m.path[0] ? m.path : NULL);
        fd = -1;
        if (!o) {
            if (m.path[0]) tt_object_sd_discard(m.path);
            r.status = ERROR_INVALID_HANDLE;
            break;
        }
        DWORD put_access = m.access;
        if (m.flags & 0x04u /* HB_PUT_CHECK_ACCESS */) {
            DWORD granted_sd = 0;
            /* HB_PUT runs on a TEB-less native thread: MUST use -4 (process primary token), never -6. */
            DWORD se = ::tt_object_access_check_tok(o, m.handle, -4, &granted_sd);
            if (m.flags & 0x08u /* HB_PUT_MAX_ALLOWED */) {
                DWORD explicit_req = m.handle & 0x001FFFFFu;
                DWORD sacl = m.handle & 0x01000000u;
                DWORD have = m.access & 0x001FFFFFu;
                bool need_sacl = sacl && !(m.access & 0x01000000u);
                DWORD cap = (m.e.handle & 0x80000000u) ? (m.e.handle & 0x001FFFFFu) : 0x001FFFFFu;
                DWORD eff = 0;
                if (!se) {
                    eff = (granted_sd & cap) | have;
                    if (!eff && !sacl && o->type != TT_OBJ_FILE) se = ERROR_ACCESS_DENIED;
                } else if (!(explicit_req & ~have) && (have || o->type == TT_OBJ_FILE) && !need_sacl) {
                    eff = have;
                    se = 0;
                }
                if (se) {
                    tt_object_release(o);
                    if (m.path[0]) tt_object_sd_discard(m.path);
                    r.status = (int32_t)se;
                    break;
                }
                if (o->type == TT_OBJ_PROCESS || o->type == TT_OBJ_THREAD) {
                    put_access = ((eff & 0x001FFFFFu) == 0x001FFFFFu && !sacl) ? 0u : ((eff & 0x001FFFFFu) | sacl | TT_PROCESS_ACCESS_TRACKED);
                } else if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 'K') {
                    DWORD tr = (eff & 0x001F01FFu) | sacl;
                    put_access = tr ? tr : 0x80000000u;
                } else if (o->type == TT_OBJ_FILE) {
                    put_access = (eff & 0x001F01FFu) | sacl | 0x00800000u;
                } else {
                    put_access = (eff & 0x001FFFFFu) | sacl | 0x00800000u;
                }
            } else if (se) {
                tt_object_release(o);
                if (m.path[0]) tt_object_sd_discard(m.path);
                r.status = (int32_t)se;
                break;
            }
        }
        if (o->type == TT_OBJ_FILE && put_access) o->u.file.access = put_access & ~0x00800000u;
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        tt::Ref ref(o);   /* pin o before handle publication so undo() has the exact object without slot ABA */
        HANDLE h = tt_handle_alloc_flags_access(o, (uint8_t)(m.flags & 3u), put_access);
        if (!h) {
            tt_object_release(o);
            if (m.path[0]) tt_object_sd_discard(m.path);
            r.status = ERROR_NOT_ENOUGH_MEMORY;
            break;
        }
        made = std::move(ref);
        r.handle = (uint32_t)(uintptr_t)h;
        break;
    }
    case HB_GET: {
        std::string path;
        /* pseudo handles never come here (DuplicateHandle resolves them in the caller): this native thread
         * has no TEB to resolve "current thread" against */
        if (m.handle >= 0xFFFFFFFAu) { r.status = ERROR_INVALID_HANDLE; break; }
        tt_object *exp_raw = nullptr;
        uint8_t exp_flags = 0;
        if (!tt_object_export_ref((HANDLE)(uintptr_t)m.handle, &r.e, &out_fd, &path, &exp_raw, &exp_flags)) {
            r.status = out_fd == -2 ? ERROR_TOO_MANY_OPEN_FILES : ERROR_INVALID_HANDLE;
            out_fd = -1;
            break;
        }
        tt::Ref exp_ref(exp_raw);
        if (exp_ref && exp_ref->type == TT_OBJ_FILE && exp_ref->u.file.sock)
            ::tt_sock_mark_shared(exp_ref.get());
        r.flags = exp_flags & 3u;
        snprintf(r.path, sizeof r.path, "%s", path.c_str());
        if (m.flags & 2) {
            moved_access = r.e.pad;
            const bool pinned = tt_object_handle_pin(exp_ref.get());
            NTSTATUS cst = tt_handle_close_if_nt((HANDLE)(uintptr_t)m.handle, exp_ref.get());
            if (pinned && cst) tt_object_handle_unpin(exp_ref.get());
            else if (pinned) moved = std::move(exp_ref);
            if (cst == (NTSTATUS)0xC0000235) {
                if (out_fd >= 0) { close(out_fd); out_fd = -1; }
                if (r.path[0]) { tt_object_sd_discard(r.path); r.path[0] = 0; }
                r.status = (int32_t)0xC0000235u;
            }
        }
        break;
    }
    case HB_CLOSE: {
        if (m.handle >= 0xFFFFFFFAu) { r.status = ERROR_INVALID_HANDLE; break; }
        if (m.flags & 1u) {
            r.status = tt_handle_close_force((HANDLE)(uintptr_t)m.handle) ? 0 : ERROR_INVALID_HANDLE;
        } else {
            NTSTATUS cst = tt_handle_close_nt((HANDLE)(uintptr_t)m.handle);
            r.status = cst == 0 ? 0 : cst == (NTSTATUS)0xC0000235 ? (int32_t)0xC0000235u : ERROR_INVALID_HANDLE;
        }
        break;
    }
    case HB_WININFO:   /* one of our windows, for another process (xwindow.cpp) */
        r.status = tt_xwin_serve_info(m.handle, r.path, sizeof r.path) ? 0 : 1400 /* ERROR_INVALID_WINDOW_HANDLE */;
        r.handle = tt_user_queue_focus(m.handle);
        break;
    case HB_WINPRESENT:   /* another process presents into one of our windows: the connection becomes its channel */
        if (fd >= 0) close(fd);
        if (!tt_xwin_serve_info(m.handle, r.path, sizeof r.path) && !tt_xembed_serve_info(m.handle, r.path, sizeof r.path)) { r.status = 1400; send_msg(c, r, -1, NULL, 0, 50); return SV_CLOSE; }
        if (!send_msg(c, r, -1, NULL, 0, 50)) return SV_CLOSE;
        set_timeouts(c, 0);
        return tt_xwin_serve_present(c, m.handle) ? SV_TAKEN : SV_CLOSE;
    case HB_WINEMBED: {   /* the peer's window m.handle is a child of our window m.access: the connection becomes its embed channel */
        if (fd >= 0) close(fd);
        /* flags 2: nested (topic 107), the peer's window `via` (embedded here) vouches for another process's
         * m.handle under the peer's window m.access */
        uint32_t via = 0;
        if (m.flags & 2) { memcpy(&via, m.path, sizeof via); if (!via) { r.status = 1400; send_msg(c, r, -1, NULL, 0, 50); return SV_CLOSE; } }
        /* our window is embedded elsewhere: the peer gets a channel to that process instead; a nested request asks
         * the child's process. Both on a thread of their own (review 107 L4, R-M1: the composing process asks us
         * and the child's process back; the one listener never waits for another process) */
        if (via || tt_xembed_wants_redirect(m.access)) {
            if (!embed_job_start(c, m, sender, via)) { r.status = 1816; send_msg(c, r, -1, NULL, 0, 50); return SV_CLOSE; }
            return SV_TAKEN;
        }
        if (!tt_xembed_serve(-1, m.handle, m.access, sender, 0, NULL, NULL)) { r.status = 1400; send_msg(c, r, -1, NULL, 0, 50); return SV_CLOSE; }
        if (!send_msg(c, r, -1, NULL, 0, 50)) return SV_CLOSE;
        set_timeouts(c, 0);   /* the channel polls (review 104b L10) */
        return tt_xembed_serve(c, m.handle, m.access, sender, 0, NULL, NULL) ? SV_TAKEN : SV_CLOSE;
    }
    case HB_WINASK:   /* topic 107 (review H1): the process composing our window's parent asks whether we asked for it */
        r.status = tt_xembed_asked(m.handle, m.access) ? 0 : 1400;
        if (int d = r.status ? __atomic_load_n(&tt_hb_test_winask_delay, __ATOMIC_RELAXED) : 0) usleep((useconds_t)d * 1000);   /* (test hook: a slow "no", review 107 R-M1) */
        break;
    case HB_WINMSG:   /* another process talks to our windows (messages, queries): the connection gets a thread of its own */
        if (fd >= 0) close(fd); fd = -1;
        if (!tt_xwin_msg_admit(c)) { r.status = 1816 /* ERROR_NOT_ENOUGH_QUOTA: too many connections of that peer */; break; }
        if (!send_msg(c, r, -1, NULL, 0, 50)) { tt_xwin_msg_unadmit(c); return SV_CLOSE; }
        set_timeouts(c, 0);
        return tt_xwin_serve_messages(c) ? SV_TAKEN : SV_CLOSE;
    case HB_THREAD:
    case HB_TTHREAD:
        if (fd >= 0) close(fd);
        fd = -1;
        if (m.op == HB_TTHREAD && (m.handle == TTX_THREAD_GET || m.handle == TTX_THREAD_SET)) {   /* short: here */
            hb_tt q; memcpy(&q, m.path, sizeof q);
            DWORD rec;
            if (tt_spawn_child_il(sender, &rec) && rec < q.il) q.il = rec;
            if (q.il < tt_process_il()) { r.status = ERROR_ACCESS_DENIED; break; }   /* (as thread_op) */
            extra_reply.assign((const char *)extra, ctx_got);
            r.status = (int32_t)tt_thread_value_serve(m.flags, m.handle == TTX_THREAD_SET, q.arg, extra_reply);
            if (r.status || extra_reply.size() > TT_RT_MAX) extra_reply.clear();
            break;
        }
        if (m.op == HB_TTHREAD && (m.handle == TT_MT_INFO || m.handle == TT_MT_LIST) && !__atomic_load_n(&jobs, __ATOMIC_ACQUIRE)) {
            return thread_op_work(c, m, (CONTEXT *)extra, ctx_got, sender) && keep ? SV_KEEP : SV_CLOSE;
        }
        if (thread_job_start(c, m, *(const tt_ctx_ymm<CONTEXT> *)extra, ctx_got, sender)) return SV_TAKEN;   /* (the worker answers and closes c) */
        return thread_op(c, m, (CONTEXT *)extra, ctx_got, sender) && keep ? SV_KEEP : SV_CLOSE;   /* no worker (no memory): here */
    case HB_DEBUG: {
        /* a debugger (debugapi.cpp): attach (the port in fd), query, break in; never for a process of a lower integrity
         * level, as HB_VM. The answer in r.handle. */
        uint32_t il; memcpy(&il, m.path, sizeof il);
        DWORD rec;
        if (tt_spawn_child_il(sender, &rec) && rec < il) il = rec;
        uint32_t out = 0;
        if (il < tt_process_il()) r.status = ERROR_ACCESS_DENIED;   /* (fd closed below. Bug: it was not: a lower level
                                                                       * process could take all our fds, review 157 M1) */
        else { r.status = (int32_t)tt_dbg_serve((int)m.handle, m.flags, fd, sender, &out); fd = -1; }   /* (taken or closed) */
        r.handle = out;
        break;
    }
    case HB_JOB:   /* a member of one of our jobs created a process (spawn.cpp checks the sender is a member, its parent) */
        if (m.flags == JOB_LIFELINE) {   /* fd stays open for as long as we live */
            if (fd >= 0 && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY) tt_own_exit_by_job();   /* (else: job_keep_members') */
            return SV_CLOSE;
        }
        if (m.flags >= JOB_ASK) {
            memcpy(r.path, m.path, sizeof r.path);
            if (!tt_job_ask_serve(m.handle, m.flags, m.access, sender, fd, r.path, sizeof r.path, &r.handle, &out_fd)) r.status = ERROR_INVALID_HANDLE;
            fd = -1;   /* (taken) */
            break;
        }
        if (fd >= 0) close(fd);
        fd = -1;
        r.status = (int32_t)tt_job_serve(m.handle, m.flags, (pid_t)m.access, sender, &r.handle, &out_fd);
        break;
    case HB_VM: {
        /* any Titania process of the user (its rights are checked on its side, by its process handle, as Windows checks
         * the handle; review 145 F3), not one of a lower integrity level than ours (the sender's claimed level, capped
         * by the one we recorded when the sender is our child). The request's sender was checked above (a Titania process of the user, review 141 S1); a request is
         * one record each way (the arguments and the answer in path). Not a boundary: Linux lets any process of the
         * user write ours */
        if (m.access != 0x8664u && m.access != 0x14Cu) { r.status = ERROR_NOT_SUPPORTED; break; }
        hb_vm q; memcpy(&q, m.path, sizeof q);
        if (m.handle == TT_VM_IL) {   /* our level, for the caller's OpenProcess (mandatory integrity): what we say of ourselves */
            hb_vm a = {}; a.addr = tt_process_il();
            memcpy(r.path, &a, sizeof a);
            break;
        }
        /* the level the sender claims; for a child of ours at most what we started it with (spawn.cpp records it from
         * the token we gave it: a sandboxed renderer cannot claim more). Other senders' claims stand: no boundary */
        DWORD il = q.il, rec;
        if (tt_spawn_child_il(sender, &rec) && rec < il) il = rec;
        if (m.handle == VM_TOKEN) {   /* our primary token snapshot: OpenProcessToken (q.prot!=0) bypasses IL gate; PARENT_PROCESS requires il >= ours */
            if (!q.prot && il < tt_process_il()) { r.status = ERROR_ACCESS_DENIED; break; }
            if ((out_fd = tt_process_token_fd()) < 0) r.status = ERROR_NOT_ENOUGH_MEMORY;
            break;
        }
        if (il < tt_process_il()) { r.status = ERROR_ACCESS_DENIED; break; }
        if (m.handle == TT_VM_GEN) {   /* our VM generation page, for the sender's WriteProcessMemory cache */
            int g = tt_vm_gen_fd();
            if (g < 0 || (out_fd = fcntl(g, F_DUPFD_CLOEXEC, 0)) < 0) r.status = ERROR_NOT_ENOUGH_MEMORY;
            break;
        }
        if (m.handle != TT_VM_QUERY && m.handle != TT_VM_HCOUNT && m.handle != TT_VM_MAPPED_NAME && m.handle != TT_VM_REGION && gave_up(c)) { r.status = ERROR_ACCESS_DENIED; break; }
        if (m.handle == TT_VM_PINFO) {   /* a process setting (ntdll.cpp; the value checked on the caller's side, again there) */
            uint8_t d[24]; uint64_t w[3] = { q.addr, q.size, q.hi }; memcpy(d, w, sizeof d);
            hb_vm a = {};
            a.type = (uint32_t)tt_process_info_serve(q.prot != 0, (int)q.type, d, il);
            memcpy(w, d, sizeof d); a.addr = w[0]; a.size = w[1]; a.hi = w[2];
            memcpy(r.path, &a, sizeof a);
            break;
        }
        hb_vm a = {};
        DWORD err = 0;
        uint64_t hi = q.hi;
        if (m.access == 0x14Cu && (!hi || hi > 0xFFFFFFFFull)) hi = 0xFFFFFFFFull;   /* a 32-bit caller: what it can address */
        void *addr = (void *)(uintptr_t)q.addr;
        if (m.handle == TT_VM_CREATE_THREAD && TT_64 && m.access != 0x8664u) { err = ERROR_ACCESS_DENIED; a.ntst = 0xC0000022u; }   /* 32->64 refused, 64->32 allowed (Win11 26100 W19-189) */
        else if (!TT_64 && m.handle == TT_VM_QUERY && q.type && q.addr > tt_max_app_address() && q.addr < 0x7FFFFFFF0000ull) {
            /* a 64-bit program walks our address space, which goes on for it (tt_vm_query_other): reserved, as we see it below
             * 4 GB. addr 2: it knows the 64-bit modules up there */
            a.mbi.base = q.addr & ~0xFFFull; a.mbi.alloc_base = (uint64_t)tt_max_app_address() + 1; a.mbi.size = 0x7FFFFFFF0000ull - a.mbi.base;
            a.mbi.alloc_prot = 0x02; a.mbi.state = 0x2000 /* MEM_RESERVE */; a.mbi.type = 0x20000 /* MEM_PRIVATE */;
            a.addr = 2;
        }
        else if (q.addr != (uint64_t)(uintptr_t)q.addr || q.size != (uint64_t)(SIZE_T)q.size) { err = ERROR_INVALID_PARAMETER; a.ntst = 0xC000000Du; }
        else switch (m.handle) {
        case TT_VM_ALLOC: {
            void *p = NULL;
            if (!addr && hi && hi < (uint64_t)tt_max_app_address()) {
                p = tt_virtual_alloc_placed((SIZE_T)q.size, q.type | 0x2000 /* MEM_RESERVE */, q.prot, 0x10000, (uintptr_t)hi, 0);
                if (p == (void *)-1) p = tt_virtual_alloc(addr, (SIZE_T)q.size, q.type, q.prot, &err);   /* no pools: anywhere, checked below */
                else if (!p) err = errno == EINVAL ? ERROR_INVALID_PARAMETER : errno == ENOTSUP ? ERROR_NOT_SUPPORTED :
                                   errno == EPERM ? 1314 /* ERROR_PRIVILEGE_NOT_HELD */ : ERROR_NOT_ENOUGH_MEMORY;
            } else p = tt_virtual_alloc(addr, (SIZE_T)q.size, q.type, q.prot, &err);
            if (p && hi && (uint64_t)(uintptr_t)p + q.size - 1 > hi) {   /* above what the caller can use */
                if (!addr) tt_virtual_free(p, 0, 0x8000 /* MEM_RELEASE */);
                p = NULL; err = ERROR_NOT_ENOUGH_MEMORY;
            }
            a.addr = (uint64_t)(uintptr_t)p;
            break;
        }
        case TT_VM_FREE: {
            void *fb = NULL; SIZE_T fs = 0;
            NTSTATUS st = tt_virtual_free(addr, (SIZE_T)q.size, q.type, &fb, &fs);   /* (MEM_RELEASE with a size: STATUS_INVALID_PARAMETER) */
            a.ntst = (uint32_t)st;
            a.addr = (uint64_t)(uintptr_t)fb;
            a.size = (uint64_t)fs;
            err = !st ? 0 : (st == (NTSTATUS)0xC0000045 || st == (NTSTATUS)0xC000000D || st == (NTSTATUS)0xC00000F1 || st == (NTSTATUS)0xC00000F2) ? ERROR_INVALID_PARAMETER : 487 /* ERROR_INVALID_ADDRESS */;
            break;
        }
        case TT_VM_PROTECT: {
            DWORD old = 0;
            NTSTATUS st = tt_virtual_protect_nt(addr, (SIZE_T)q.size, q.prot, &old);
            a.ntst = (uint32_t)st;
            err = tt_protect_nt_to_win(st);
            a.old = old;
            break;
        }
        case VM_NOTE_WRITE: {
            if (q.size) {
                tt_lazy_export_dir(addr, (size_t)q.size);
                tt_note_ntdll_write(addr, (size_t)q.size);
            }
            break;
        }
        case TT_VM_QUERY: {
            /* a ReadProcessMemory failed there: memory of ours that is only filled or opened when it is touched (before the
             * query, which fills an export directory too; bug: then it was said to be nothing new) */
            if (q.size) {
                a.size = (uint64_t)tt_lazy_export_dir(addr, (size_t)q.size) | (uint64_t)tt_vm_ws_materialize(addr, (size_t)q.size);
                struct { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; TT_PAD64(pad0) SIZE_T RegionSize; DWORD State, Protect, Type; TT_PAD64(pad1) } mb;
                if (!tt_virtual_query(addr, &mb, sizeof mb, &err)) { if (!err) err = ERROR_INVALID_PARAMETER; break; }
                a.mbi.base = (uintptr_t)mb.BaseAddress; a.mbi.alloc_base = (uintptr_t)mb.AllocationBase; a.mbi.size = mb.RegionSize;
                a.mbi.alloc_prot = mb.AllocationProtect; a.mbi.state = mb.State; a.mbi.protect = mb.Protect; a.mbi.type = mb.Type;
                a.addr = tt_vm_page_is_private(addr) ? 1u : 0u;
                break;
            }
            tt_vm_mbi batch[VQ_BATCH_EXTRA_MAX + 1];
            uint32_t pmask = 0;
            uint64_t g0 = 0;
            uint32_t got = tt_virtual_query_batch(addr, batch, VQ_BATCH_EXTRA_MAX + 1, &pmask, &g0, &err);
            if (!got) { if (!err) err = ERROR_INVALID_PARAMETER; break; }
            a.mbi = batch[0];
            a.addr = pmask & 1u;
            a.hi = g0;
            a.old = pmask;
            a.prot = got - 1u;
            if (got > 1) memcpy(r.path + sizeof a, &batch[1], (size_t)(got - 1u) * sizeof(tt_vm_mbi));
            break;
        }
        case TT_VM_HCOUNT: a.addr = (uint64_t)tt_handle_enum(NULL, 0, false); break;
        case TT_VM_CREATE_THREAD: {
            if (q.hi != (uint64_t)(SIZE_T)q.hi) { err = ERROR_INVALID_PARAMETER; a.ntst = 0xC000000Du; break; }
            tt_landlock_apply_hbroker_thread();
            /* Always start suspended so the thread cannot exit before the caller opens its remote handle;
             * the caller resumes it via TT_MT_RESUME once tt_rthread_open_access succeeds. */
            DWORD tid = 0, cerr = 0;
            DWORD safe_flags = (q.type & 0x10000u /* STACK_SIZE_PARAM_IS_A_RESERVATION */) | 4u /* CREATE_SUSPENDED */;
            const bool reserve = safe_flags & 0x10000u;
            NTSTATUS nst = 0;
            if (!::tt_thread_create_remote(reserve ? 0 : (SIZE_T)q.hi, reserve ? (SIZE_T)q.hi : 0, 0,
                                           (DWORD (WINAPI *)(void *))(uintptr_t)q.addr, (void *)(uintptr_t)q.size,
                                           safe_flags, (q.prot & 1u /* HIDE_FROM_DEBUGGER */) != 0, &tid, &cerr, &nst)) {
                err = cerr ? cerr : ERROR_NOT_ENOUGH_MEMORY;
                a.ntst = nst ? (uint32_t)nst : err == ERROR_ACCESS_DENIED ? 0xC0000022u : err == ERROR_INVALID_PARAMETER ? 0xC000000Du : 0xC0000017u;
                break;
            }
            a.addr = (uint64_t)tid;
            break;
        }
        case TT_VM_MAPPED_NAME: {
            std::u16string nt;
            NTSTATUS st = tt_local_mapped_filename(addr, &nt);
            a.ntst = (uint32_t)st;
            if (st) {
                err = tt_ntstatus_to_dos_error(st);
                if (!err) err = ERROR_INVALID_PARAMETER;
                break;
            }
            char *u8 = tt_w2u((const WCHAR *)nt.c_str(), (int)nt.size());
            if (!u8) { a.ntst = 0xC0000017u /* STATUS_NO_MEMORY */; err = ERROR_NOT_ENOUGH_MEMORY; break; }
            size_t ulen = strlen(u8);
            if (ulen >= PATH_MAX) { free(u8); a.ntst = 0xC000000Du; err = ERROR_INVALID_PARAMETER; break; }
            extra_reply.assign(u8, ulen);
            free(u8);
            a.size = (uint64_t)ulen;
            break;
        }
        case TT_VM_REGION: {
            void *ab = nullptr; DWORD ap = 0, tp = 0; SIZE_T rsz = 0, csz = 0;
            int qr = tt_virtual_query_region(addr, &ab, &ap, &tp, &rsz, &csz);
            if (qr < 0) {
                a.ntst = 0xC000000Du;   /* STATUS_INVALID_PARAMETER */
                err = ERROR_INVALID_PARAMETER;
                break;
            }
            if (qr == 0) {
                a.ntst = 0xC0000141u;   /* STATUS_INVALID_ADDRESS */
                err = 487 /* ERROR_INVALID_ADDRESS */;
                break;
            }
            tt_vm_region reg = {};
            reg.alloc_base = (uint64_t)(uintptr_t)ab;
            reg.alloc_prot = ap;
            reg.region_type = tt_vm_region_type(addr, tp);
            reg.region_size = (uint64_t)rsz;
            reg.commit_size = (uint64_t)csz;
            memcpy(r.path + sizeof a, &reg, sizeof reg);
            break;
        }
        case TT_VM_MAP_VIEW: {
            if (fd < 0) { err = ERROR_INVALID_HANDLE; a.ntst = 0xC0000008u; break; }
            hb_vm_map mm; memcpy(&mm, m.path + sizeof q, sizeof mm);
            if (mm.commit != (uint64_t)(SIZE_T)mm.commit) { err = ERROR_INVALID_PARAMETER; a.ntst = 0xC000000Du; break; }
            if (mm.offset >= mm.sec_size) { err = ERROR_INVALID_PARAMETER; a.ntst = 0xC000001Fu /* STATUS_INVALID_VIEW_SIZE */; break; }
            if (q.size > (uint64_t)(SIZE_MAX - 0xFFF) || (!q.size && mm.sec_size - mm.offset > (uint64_t)(SIZE_MAX - 0xFFFF))) {
                err = ERROR_NOT_ENOUGH_MEMORY; a.ntst = 0xC0000017u /* STATUS_NO_MEMORY */; break;
            }
            uintptr_t hi_lim = (hi && hi < (uint64_t)tt_max_app_address()) ? (uintptr_t)hi : 0;
            void *rsec = ((mm.sec_prot & 0x4000000u /* SEC_RESERVE */) && !(mm.sec_prot & 0x1000000u /* SEC_IMAGE */))
                       ? tt_memory_section_new(mm.sec_size) : NULL;
            DWORD merr = 0;
            void *p = tt_map_view_raw(fd, mm.sec_size, mm.sec_prot, rsec, NULL, mm.access, mm.offset, (SIZE_T)q.size, addr, hi_lim, &merr);
            bool used_rsec = (rsec != NULL);
            if (rsec) tt_memory_section_put(rsec);
            if (!p) {
                err = merr ? merr : ERROR_NOT_ENOUGH_MEMORY;
                a.ntst = merr == 193 ? 0xC000007Bu /* STATUS_INVALID_IMAGE_FORMAT */
                       : merr == 1132 ? 0xC0000220u /* STATUS_MAPPED_ALIGNMENT */
                       : merr == 487 ? 0xC0000018u /* STATUS_CONFLICTING_ADDRESSES */
                       : merr == ERROR_ACCESS_DENIED ? 0xC0000022u
                       : merr == ERROR_NOT_ENOUGH_MEMORY ? 0xC0000017u
                       : 0xC000000Du;
                break;
            }
            SIZE_T req_n = (SIZE_T)q.size ? (SIZE_T)q.size : (SIZE_T)(mm.sec_size - mm.offset);
            SIZE_T mapped_sz = (req_n + 0xFFF) & ~(SIZE_T)0xFFF;
            if (hi && ((uint64_t)(uintptr_t)p > hi || (uint64_t)mapped_sz - 1 > hi - (uint64_t)(uintptr_t)p)) {
                tt_unmap_view_local(p, true);
                err = ERROR_NOT_ENOUGH_MEMORY;
                a.ntst = 0xC0000017u /* STATUS_NO_MEMORY */;
                break;
            }
            if ((mm.alloc_type & 0x400000u) || (mm.sec_prot & 0x400000u)) tt_memory_mark_no_change(p);
            if (used_rsec && mm.commit > 0) {
                SIZE_T csz = mm.commit < (uint64_t)mapped_sz ? (SIZE_T)mm.commit : mapped_sz;
                DWORD acc = mm.view_prot & 0xFF, cp = acc == 0x08 ? 0x04 : acc == 0x80 ? 0x40 : acc;
                DWORD cerr = 0;
                tt_virtual_alloc(p, csz, 0x1000 /* MEM_COMMIT */, cp, &cerr);
            }
            a.addr = (uint64_t)(uintptr_t)p;
            a.size = (uint64_t)mapped_sz;
            a.ntst = 0;
            if (mm.sec_prot & 0x1000000u /* SEC_IMAGE */) {
                if (mm.offset > 0) {
                    a.ntst = 0x40000003u /* STATUS_IMAGE_NOT_AT_BASE */;
                } else if (mapped_sz >= 0x40) {
                    const uint8_t *b = (const uint8_t *)p;
                    uint32_t pe = 0;
                    if (tt_peek_u32(b + 0x3C, &pe) && mapped_sz >= 56 && pe <= mapped_sz - 56) {
                        uint16_t magic = 0;
                        if (tt_peek_u16(b + pe + 24, &magic)) {
                            uint64_t ib = 0;
                            bool got_ib = false;
                            if (magic == 0x20B) { int64_t v = 0; got_ib = tt_peek_i64(b + pe + 24 + 24, &v); ib = (uint64_t)v; }
                            else { uint32_t v = 0; got_ib = tt_peek_u32(b + pe + 24 + 28, &v); ib = v; }
                            if (got_ib && ib != (uint64_t)(uintptr_t)p) a.ntst = 0x40000003u;
                        }
                    }
                }
            }
            break;
        }
        case TT_VM_UNMAP_VIEW: {
            bool ok = tt_unmap_view_local(addr, false);
            a.ntst = ok ? 0u : (uint32_t)tt_memory_unmap_refused(addr);
            err = ok ? 0 : tt_ntstatus_to_dos_error((NTSTATUS)a.ntst);
            break;
        }
        default: err = ERROR_INVALID_PARAMETER;
        }
        a.err = err;
        memcpy(r.path, &a, sizeof a);
        break;
    }
    case HB_CONSOLE: {
        int cfd = tt_console_current_shm_fd();
        if (cfd < 0) r.status = ERROR_INVALID_HANDLE;
        else { out_fd = cfd; r.status = 0; }
        break;
    }
    case HB_KMT: {
        if (fd >= 0) { close(fd); fd = -1; }
        uint32_t bflags = 0;
        std::string sd_path;
        m.path[sizeof(m.path) - 1] = 0;
        r.status = (int32_t)tt_kmt_serve_broker(m.flags, m.handle, m.access, m.e.a, m.path, &out_fd, &bflags, &sd_path);
        r.flags = bflags;
        if (!sd_path.empty()) snprintf(r.path, sizeof r.path, "%s", sd_path.c_str());
        break;
    }
    case HB_USEROBJ: {
        r.status = (int32_t)tt_user_object_hb_serve(m.flags, m.handle, m.access, m.path, sizeof m.path, fd,
                                                    r.path, sizeof r.path, &out_fd, &r.handle, &r.access, &r.flags, &uo_put_gen);
        break;
    }
    default: r.status = ERROR_INVALID_PARAMETER;
    }
    if (fd >= 0) close(fd);
    if (m.op == HB_PUT || m.op == HB_GET || m.op == HB_DEBUG ||
        (m.op == HB_VM && (m.handle == TT_VM_ALLOC || m.handle == TT_VM_CREATE_THREAD || m.handle == TT_VM_MAP_VIEW))) work_delay();
    bool sent = send_msg(c, r, out_fd, extra_reply.empty() ? NULL : extra_reply.data(), extra_reply.size(), 50);
    if (!sent && (m.op == HB_GET || m.op == HB_KMT) && r.path[0]) tt_object_sd_discard(r.path);
    if (sent && (m.op == HB_PUT || m.op == HB_GET)) sent_delay();
    if (sent && m.op == HB_DEBUG && !r.status) tt_dbg_answered((int)m.handle);
    if (!sent && !r.status) undo(m, r, made, moved, moved_access, uo_put_gen, out_fd);
    if (out_fd >= 0) close(out_fd);   /* (what is still held here ends with the connection: the caller waits for that, wait_end) */
    if (moved) tt_object_handle_unpin(moved.get());
    return sent && keep ? SV_KEEP : SV_CLOSE;
}
bool listen_pidfd;   /* the listening socket passes pidfds (SO_PASSPIDFD; not on old kernels); set before the listener starts */
/* M2: one thread, a poll loop over the listening socket and the clients that have not sent their request yet (each
 * has 5 s; at most 64, the oldest goes). SOCK_SEQPACKET delivers a request whole, so a readable client is served at
 * once and nobody waits for a client that sends nothing (it held every request to this process 250 ms before). */
void *listener(void *arg)
{
    int s = (int)(intptr_t)arg;
    if (::tt_anticheat_eos_process() || getenv("EAC_LAUNCHERDIR")) syscall(SYS_prctl, PR_SET_NAME, "tt-hbroker", 0, 0, 0);
    else pthread_setname_np(pthread_self(), "tt-hbroker");
    tt_runtime_exe_init();
    const int accept_delay = test_delay("TITANIA_TEST_HB_ACCEPT_DELAY");   /* between accept and the connector's check */
    int busy = test_delay("TITANIA_TEST_HB_BUSY");   /* before the first request is served, once */
    enum { MAXC = 64, KEEP_MS = 1000 };
    const int hook_max = test_delay("TITANIA_TEST_HB_CLIENTS"), maxc = hook_max > 0 && hook_max < MAXC ? hook_max : MAXC;
    struct client { int fd; uint64_t deadline; bool idle, later; pid_t verified_pid; } cl[MAXC];   /* idle: served before, kept for more (HB_KEEP); later: not_yet */
    int n = 0;
    pollfd p[MAXC + 2];
    uint64_t no_accept_until = 0;   /* L9: out of descriptors, the listening socket stays readable: wait before the next accept */
    for (;;) {
        uint64_t now = now_ms(), first = ~0ull;
        bool accepting = now >= no_accept_until;
        if (!accepting) first = no_accept_until;
        int later = 0;
        for (int i = 0; i < n; i++) {
            p[i + 1] = { cl[i].fd, (short)(cl[i].later ? 0 : POLLIN), 0 };
            later += cl[i].later;
            if (!cl[i].later && cl[i].deadline < first) first = cl[i].deadline;
        }
        __atomic_store_n(&n_later, later, __ATOMIC_SEQ_CST);
        p[0] = { accepting && later < maxc ? s : -1, POLLIN, 0 };
        p[n + 1] = { wake_fd, POLLIN, 0 };
        if (later && now < start_waits_until && start_waits_until < first) first = start_waits_until;
        if (later && wake_fd < 0 && now + 10 < first) first = now + 10;   /* (out of descriptors) */
        int wait = -1;
        if (first != ~0ull) {
            uint64_t rem = first > now ? first - now : 0;
            wait = rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem;
        }
        int r = poll(p, (nfds_t)n + 2, wait);
        if (r < 0) { if (errno == EINTR) continue; return NULL; }
        now = now_ms();
        const bool p_wake = p[n + 1].revents;
        if (uint64_t v; p_wake) while (read(wake_fd, &v, sizeof v) < 0 && errno == EINTR) { }
        /* in the order they connected, as the listener took them before */
        int kept = 0;
        for (int i = 0; i < n; i++) {
            const bool here = p[i + 1].revents || cl[i].later;
            if (!here && cl[i].deadline > now) { cl[kept++] = cl[i]; continue; }
            if (busy) { usleep((useconds_t)busy * 1000); busy = 0; }
            if (here && !(p[i + 1].revents & (POLLHUP | POLLERR)) && not_yet(cl[i].fd)) { cl[i].later = true; cl[kept++] = cl[i]; continue; }
            if (__builtin_expect(accept_delay, 0) && here && cl[i].idle) {
                uint32_t op = 0;
                ssize_t pn;
                do { pn = recv(cl[i].fd, &op, 4, MSG_PEEK | MSG_DONTWAIT); } while (pn < 0 && errno == EINTR);
                if (pn == 4 && (op == HB_THREAD || op == HB_TTHREAD))
                    usleep((useconds_t)accept_delay * 1000);   /* (the hook: thread calls are slow on a connection that was kept, too) */
            }
            pid_t vpid = cl[i].idle ? cl[i].verified_pid : 0;
            const int sv = here ? serve(cl[i].fd, listen_pidfd, &vpid) : SV_CLOSE;
            if (sv == SV_KEEP) cl[kept++] = { cl[i].fd, now + KEEP_MS, true, false, vpid };
            else if (sv == SV_CLOSE) close(cl[i].fd);
        }
        n = kept;
        if (p_wake) {
            tt::SysvScopedLock l(jobs_lock);
            for (; n_back; n_back--) {
                const back_conn &bc = back[n_back - 1];
                if (n < maxc) cl[n++] = { bc.fd, now + KEEP_MS, true, false, bc.verified_pid };
                else close(bc.fd);
            }
        }
        if (!(p[0].revents & POLLIN)) continue;
        for (;;) {
            /* full: requests that are here already are served first (bug: with more askers than places the oldest was closed
             * with its request unread) */
            bool idle_one = n < maxc, waiting = false, all_later = true;
            for (int i = 0; i < n && !idle_one; i++) { pollfd x = { cl[i].fd, POLLIN, 0 }; idle_one = cl[i].idle; waiting |= !cl[i].later && poll(&x, 1, 0) > 0; all_later &= cl[i].later; }
            if (!idle_one && (waiting || all_later)) break;
            int c = accept4(s, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (c < 0) {
                if (errno == EINTR || errno == ECONNABORTED) continue;
                if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) no_accept_until = now_ms() + 100;
                break;   /* (EAGAIN: all taken) */
            }
            if (accept_delay) usleep((useconds_t)accept_delay * 1000);
            /* (no setsockopt here: c has SO_PASSCRED/SO_PASSPIDFD from the listening socket since accept, R1: set
             * here, a request sent between accept and that setsockopt came without credentials and was refused) */
            if (!connector_ok(c)) { close(c); continue; }
            if (n == maxc) {   /* full: the idle one unused for longest goes (its owner connects again), without one the oldest */
                int x = -1;
                for (int i = 0; i < n; i++) if (cl[i].idle && (x < 0 || cl[i].deadline < cl[x].deadline)) x = i;
                if (x < 0) while (cl[++x].later) { }   /* (one is not: all_later) */
                close(cl[x].fd); memmove(cl + x, cl + x + 1, (size_t)(--n - x) * sizeof *cl);
            }
            cl[n++] = { c, now + 5000, false, false, 0 };
        }
    }
}
/* How long an answer may take decides nothing: a loaded machine, or a process busy with another request, is no reason for
 * a call to fail, as none is on Windows. So the one asking waits while the process lives and runs (WAIT_MAX_MS: a net under
 * a listener that hangs). Bug: 5 s (threads 10 s, some queries 0.2 and 1 s), then ERROR_ACCESS_DENIED, a default value or
 * a wrong exit code. One that is stopped as a whole (from Linux: SIGSTOP, a debugger) is not waited for. */
constexpr int WAIT_MAX_MS = 30000, WAIT_STEP_MS = 250;
bool peer_runs(pid_t pid, uint64_t start) { return tt_proc_alive(pid, start) && !tt_proc_stopped(pid); }
/* until s has something to read or its end; false: given up. Signals do not make it longer (bug: each began the step again) */
bool wait_readable(int s, pid_t pid, uint64_t start)
{
    const uint64_t until = now_ms() + WAIT_MAX_MS;
    for (;;) {
        const int k = tt_poll_fd_eintr(s, POLLIN, WAIT_STEP_MS);
        if (k) return k > 0;
        if (now_ms() >= until || !peer_runs(pid, start)) return false;
    }
}
/* false: *io_err (0 when the peer had taken the request and closed without an answer); preserves caller errno */
bool recv_answer(int s, pid_t pid, uint64_t start, hb_msg *r, int *fd, int *io_err = NULL, void *extra = NULL, size_t extra_len = 0, size_t *extra_got = NULL)
{
    tt::KeepErrno keep_errno;
    if (!wait_readable(s, pid, start)) {
        /* given up: from here on it cannot answer (it undoes what it did: thread_op, undo); what it had answered counts */
        shutdown(s, SHUT_RDWR);
        const bool ok = recv_msg(s, r, fd, NULL, NULL, NULL, MSG_DONTWAIT, extra, extra_len, extra_got);
        if (io_err) *io_err = ok ? 0 : EAGAIN;
        return ok;
    }
    errno = 0;
    if (recv_msg(s, r, fd, NULL, NULL, NULL, MSG_DONTWAIT, extra, extra_len, extra_got)) {
        if (io_err) *io_err = 0;
        return true;
    }
    /* closed with the request unread is ECONNRESET, but the kernel shows the end a moment before that error */
    int err = errno;
    if (!err) { int e = 0; socklen_t l = sizeof e; if (!getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l)) err = e; }
    if (io_err) *io_err = err;
    return false;
}
/* RB6-3 & MULTI-9: fixed CLOCK_MONOTONIC deadline across EINTR (signals never restart the timeout)
 * and 250 ms peer_runs checks so a SIGSTOPped owner fails promptly instead of stalling 5 s. */
bool recv_win(int s, int timeout_ms, pid_t pid, uint64_t start, hb_msg *r, int *fd, int *io_err = NULL, void *extra = NULL, size_t extra_len = 0, size_t *extra_got = NULL)
{
    tt::KeepErrno keep_errno;
    const uint64_t until = now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    int step_cap = 25;   /* catch a peer SIGSTOPped mid-connect in 25 ms instead of stalling 250 ms */
    for (;;) {
        const uint64_t now = now_ms();
        if (now >= until) { if (io_err) *io_err = EAGAIN; return false; }
        const uint64_t rem = until - now;
        const int step = rem > (uint64_t)step_cap ? step_cap : (int)rem;
        const int k = tt_poll_fd_eintr(s, POLLIN, step);
        if (k < 0) { if (io_err) *io_err = errno; return false; }
        if (k > 0) break;
        if (now_ms() >= until || !peer_runs(pid, start)) { if (io_err) *io_err = EAGAIN; return false; }
        step_cap = WAIT_STEP_MS;
    }
    errno = 0;
    if (recv_msg(s, r, fd, NULL, NULL, NULL, MSG_DONTWAIT, extra, extra_len, extra_got)) {
        if (io_err) *io_err = 0;
        return true;
    }
    int err = errno;
    if (!err) { int e = 0; socklen_t l = sizeof e; if (!getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l)) err = e; }
    if (io_err) *io_err = err;
    return false;
}
/* A thread call that failed (io_err of recv_answer) because its process ended after it had taken the request: the call may be
 * what ended it, so it has worked. Bug: CreateRemoteThread of a thread that calls ExitProcess failed when the end was faster
 * than the answer */
bool ended_by_it(int op, int err) { return !err && (op == TT_MT_RESUME || op == TT_MT_TERMINATE || op == TTX_RESUME_ALL || op == TTX_APC || ttx_anyway((uint32_t)op)); }
/* After the answer: the other side still holds what it handed over, until it closes the connection. For those calls whose
 * caller may rely on the last close (limits as in recv_answer). Bug: a file taken out of a process with
 * DUPLICATE_CLOSE_SOURCE and closed could not be opened with share mode 0 for a moment. */
void wait_end(int s, pid_t pid, uint64_t start) { wait_readable(s, pid, start); }
/* Connections to processes that were just asked something (HB_KEEP), for the next question: a crash reporter or a debugger
 * asks thousands of times, and a connection of its own was most of a question's cost. A call takes one out and puts it back, so
 * no thread waits for another's; one process, one connection (more at a time are closed after use). Whoever is asked closes it
 * after a second of silence or when it needs the room: a call that finds it closed connects again. */
struct idle_conn { pid_t pid, owner; uint64_t start; int fd; uint32_t used; } idle[8];   /* pid 0: free; owner: us (not after a fork) */
uint32_t idle_clock;
pthread_mutex_t idle_lock = PTHREAD_MUTEX_INITIALIZER;
void idle_drop(idle_conn &x) { close(x.fd); x.pid = 0; }
int idle_take(pid_t pid, uint64_t *start)   /* -1: none */
{
    tt::SysvScopedLock l(idle_lock);
    for (idle_conn &x : idle) {
        if (x.pid != pid) continue;
        if (x.owner != getpid() || !tt_proc_alive(pid, x.start)) { idle_drop(x); continue; }   /* (another process with its pid) */
        x.pid = 0; *start = x.start;
        return x.fd;
    }
    return -1;
}
void idle_put(pid_t pid, uint64_t start, int fd)
{
    tt::SysvScopedLock l(idle_lock);
    idle_conn *to = &idle[0];
    for (idle_conn &x : idle) {
        if (x.pid == pid) { close(fd); return; }
        if (x.pid && gave_up(x.fd)) idle_drop(x);
        if (to->pid && (!x.pid || (int32_t)(x.used - to->used) < 0)) to = &x;
    }
    if (to->pid) idle_drop(*to);
    *to = { pid, getpid(), start, fd, ++idle_clock };
}
/* connects to a process's broker for a call on its threads: one that has just been started listens in a moment */
bool connect_thread_op(int s, pid_t pid, uint64_t start, bool once, int step = 10)
{
    sockaddr_un a; const socklen_t al = addr_of(pid, start, &a);
    if (!al) return false;
    const uint64_t step_to = once ? (uint64_t)WAIT_STEP_MS : 5000u;
    const uint64_t until = now_ms() + (once ? (uint64_t)WAIT_STEP_MS : (uint64_t)WAIT_MAX_MS);
    uint64_t attempt_until = now_ms() + step_to;
    int tries = 0;
    for (;;) {
        const uint64_t now = now_ms();
        const uint64_t lim = std::min(until, attempt_until);
        int e = EAGAIN;
        if (now < lim) {
            set_sndtimeo(s, (int)(lim - now));
            if (!connect(s, (sockaddr *)&a, al)) return true;
            e = errno;
            if (e == EINTR) continue;
        }
        if (once || (e != ECONNREFUSED && e != ENOENT && e != EAGAIN) || now_ms() >= until || !peer_runs(pid, start)) { errno = e; return false; }
        if (++tries == 1) { if (exe_matches_runtime(pid) != 1) { errno = e; return false; } }
        tt_poll_eintr(nullptr, 0, step);
        attempt_until = now_ms() + step_to;
    }
}
/* a call on a thread of process pid (HB_THREAD, HB_TTHREAD), its CONTEXT in ctx, for TT_MT_GETCTX the answer's too. 0 or, without an
 * answer, a Win32 error (*io_err: recv_answer; a process that cannot be reached is ending or gone: ERROR_ACCESS_DENIED) */
DWORD thread_call(pid_t pid, hb_msg &m, void *ctx, size_t len, bool once, hb_msg *r, int *io_err = NULL)
{
    tt::KeepErrno keep_errno;
    if (io_err) *io_err = 0;
    m.status = HB_KEEP;
    for (;;) {
        uint64_t start = 0;
        int s = idle_take(pid, &start);
        const bool kept = s >= 0;
        if (!kept) {
            s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            if (s < 0) { if (io_err) *io_err = errno ? errno : ENOMEM; return ERROR_NOT_ENOUGH_MEMORY; }
            start = tt_proc_start(pid);
            if (!connect_thread_op(s, pid, start, once)) { close(s); if (io_err) *io_err = ENOTCONN; return ERROR_ACCESS_DENIED; }
        }
        int fd = -1;
        /* R2: the request and its CONTEXT in one record (two records failed when we were preempted between them) */
        int e = 0;
        bool ok = send_msg(s, m, -1, ctx, len, once ? WAIT_STEP_MS : 5000);
        if (!ok) e = errno;
        else ok = recv_answer(s, pid, start, r, &fd, &e);
        if (fd >= 0) close(fd);
        bool cut = false;
        if (ok && !r->status && m.handle == TT_MT_GETCTX) {
            ssize_t got = -1;
            if (wait_readable(s, pid, start)) {
                do { got = recv(s, ctx, len, MSG_DONTWAIT); } while (got < 0 && errno == EINTR);
            }
            cut = (got != (ssize_t)len);
        }
        if (ok && !cut) { idle_put(pid, start, s); return 0; }
        close(s);
        if (kept && (e == ECONNRESET || e == EPIPE)) continue;   /* it had closed this one: not carried out */
        if (io_err) *io_err = cut ? EIO : e;
        return ERROR_ACCESS_DENIED;
    }
}
int call(pid_t pid, const hb_msg &m, int fd, hb_msg *reply, int *reply_fd, int *keep = NULL, bool *transport_err = NULL,
         void *extra = NULL, size_t extra_len = 0, size_t *extra_got = NULL, const void *req = NULL, size_t req_len = 0, int again = 0, int *io_err_out = NULL)
{
    tt::KeepErrno keep_errno;
    *reply_fd = -1;   /* callers close it on every path, also when no reply came */
    if (transport_err) *transport_err = false;
    if (io_err_out) *io_err_out = 0;
    const bool win = m.op == HB_WININFO || m.op == HB_WINPRESENT || m.op == HB_WINMSG || m.op == HB_WINEMBED || m.op == HB_WINASK;
    const bool ask = (m.op == HB_VM || m.op == HB_WININFO) && (m.flags & HB_KEEP);
    const int win_to = (win && (m.flags & 1)) ? 200 : 5000;
    uint64_t start = 0;
    if (int s = ask ? idle_take(pid, &start) : -1; s >= 0) {
        int e = 0;
        bool ok = send_msg(s, m, fd, NULL, 0, win ? win_to : 5000);
        if (!ok) e = errno;
        else ok = win ? recv_win(s, win_to, pid, start, reply, reply_fd, &e, extra, extra_len, extra_got)
                      : recv_answer(s, pid, start, reply, reply_fd, &e, extra, extra_len, extra_got);
        if (ok) { idle_put(pid, start, s); return reply->status; }
        close(s);
        if (e == EAGAIN) { if (transport_err) *transport_err = true; if (io_err_out) *io_err_out = e; return win ? 1460 : 109; }   /* no answer; else: it had closed this one */
    }
    start = tt_proc_start(pid);
    sockaddr_un a; socklen_t al = addr_of(pid, start, &a);
    if (!al) { if (transport_err) *transport_err = true; return ERROR_INVALID_HANDLE; }   /* gone, or no runtime directory */
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return ERROR_NOT_ENOUGH_MEMORY;
    /* Windows are owned by processes that listen already: no socket there is no reaching them (a stale or
     * foreign table entry, a process of another sandbox). Enumeration (FindWindow, EnumWindows, broadcasts:
     * m.flags 1) waits 200 ms for a process (M4: they stalled 5 s per stopped process, or for good); a request
     * about one window waits 5 s, as the one listener may be busy with another client (failures there say
     * 1460: the window is there, try again). A process we just created may not listen yet: the handle
     * operations retry while it lives. A process setting (HB_VM with m.flags 4: TT_VM_PINFO) asks any pid of a process
     * handle, also of the host processes that are shown (proclist.h TT_SCOPE_HOST): no socket is final for host processes (0 ms), so is a full
     * backlog (EAGAIN after the 200 ms send timeout); a newly spawned Titania sibling whose /proc/<pid>/exe matches
     * ours retries ENOENT up to 2 s while alive and not stopped (sibling CreateProcessAsUserW race before
     * tt_hbroker_start), and a listener not yet listening (ECONNREFUSED) is retried while not stopped (200 ms for
     * unknown/host peers, within the 2 s budget for Titania peers) (H1 of review 248: 5 s each, minutes for a process
     * walk); its caller falls back to the defaults. Our own child that is just starting is no case for retries:
     * tt_vm_target waited for its setup (tt_spawn_wait_setup). The answer is waited for as usual (recv_answer): a live
     * target's one listener may be busy, and a request it gets late is dropped (review 248 R-M1: a set was lost); a
     * stopped target is not asked at all (tt_hbroker_pinfo) */
    bool fast = m.op == HB_VM && (m.flags & 4);
    /* HB_WINASK: a nested embed request waits for it (topic 107): 1 s in all, connecting included (review 107 R-M1) */
    bool brief = m.op == HB_WINASK;
    const uint64_t t0_ms = now_ms();
    const uint64_t brief_until = t0_ms + 1000u;
    const int conn_to = ask ? 5000 : ((win && (m.flags & 1)) || fast ? 200 : brief ? 1000 : 5000);
    auto left_ms = [brief_until] { const uint64_t now = now_ms(); return now < brief_until ? (long)(brief_until - now) : 0L; };
    uint64_t conn_until = t0_ms + (uint64_t)conn_to;
    int tries = 0;
    int titania_peer = -1;   /* fast + ENOENT: a newly started Titania sibling may not have bound its socket yet; host processes fail at once */
    /* a host program has no broker and never gets one, and would not be a peer (bug: each request about one took 5 s) */
    auto host = [pid] { return exe_matches_runtime(pid) == 0; };
    for (;;) {
        const uint64_t now = now_ms();
        const uint64_t lim = brief ? std::min(conn_until, brief_until) : conn_until;
        int e = EAGAIN;
        if (now < lim) {
            set_sndtimeo(s, (int)(lim - now));
            if (!connect(s, (sockaddr *)&a, al)) break;
            e = errno;
            if (e == EINTR) continue;
        }
        if (!win && titania_peer < 0) {
            titania_peer = exe_matches_runtime(pid) == 1 ? 1 : 0;
        }
        bool fast_retry = fast && (e == ECONNREFUSED || (e == ENOENT && titania_peer == 1)) && !tt_proc_stopped(pid);
        int max_tries = (win && (m.flags & 1)) ? 0 : brief ? 100 : (fast && titania_peer == 1) ? 200 : fast ? 20 : titania_peer == 1 ? WAIT_MAX_MS / 10 : 500;
        if ((e != ECONNREFUSED && e != ENOENT && e != EAGAIN) || (e == ENOENT && (win || (!fast && host()))) || (fast && !fast_retry) || !tt_proc_alive(pid, start)
            || ++tries > max_tries || (brief && left_ms() <= 10)) {
            close(s);
            if (transport_err) *transport_err = true;
            return win && e != ENOENT && tt_proc_alive(pid, start) ? 1460 /* ERROR_TIMEOUT */ : ERROR_INVALID_HANDLE;
        }
        tt_poll_eintr(nullptr, 0, 10);
        conn_until = now_ms() + (uint64_t)conn_to;
    }
    static const int send_delay = test_delay("TITANIA_TEST_HB_SEND_DELAY");   /* (test hook: the listener accepts first) */
    if (send_delay) usleep((useconds_t)send_delay * 1000);
    int send_to = conn_to, recv_to = win_to;
    if (brief) { long l = left_ms(); if (l <= 0) { close(s); if (transport_err) *transport_err = true; return 1460; } send_to = recv_to = (int)l; }
    int io_err = 0;
    bool ok = send_msg(s, m, fd, req, req_len, send_to);
    if (!ok) {
        io_err = errno;
    } else {
        if (brief) { long l = left_ms(); recv_to = l > 0 ? (int)l : 0; }
        ok = win ? recv_win(s, recv_to, pid, start, reply, reply_fd, &io_err, extra, extra_len, extra_got)
                 : recv_answer(s, pid, start, reply, reply_fd, &io_err, extra, extra_len, extra_got);
    }
    if (ok && (m.op == HB_PUT || m.op == HB_GET || m.op == HB_KMT || m.op == HB_DEBUG || m.op == HB_USEROBJ)) wait_end(s, pid, start);
    if (keep && ok && !reply->status) { set_timeouts(s, 0); *keep = s; }
    else if (ask && ok) idle_put(pid, start, s);
    else close(s);
    /* closed before it was read (these two errors say so: the listener had no place for it): not carried out, asked again.
     * Not of a process of another Titania installation: it refuses us for good (connector_ok) */
    if (!win && (io_err == ECONNRESET || io_err == EPIPE) && again < 50 && peer_runs(pid, start) &&
        exe_matches_runtime(pid) == 1) {
        usleep(1000);
        return call(pid, m, fd, reply, reply_fd, keep, transport_err, extra, extra_len, extra_got, req, req_len, again + 1, io_err_out);
    }
    if (!ok) { if (transport_err) *transport_err = true; if (io_err_out) *io_err_out = io_err; return win && (io_err == EAGAIN || io_err == EWOULDBLOCK) ? 1460 /* the setup timed out */ : 109 /* ERROR_BROKEN_PIPE */; }
    return reply->status;
}
}

/* The broker's authorisation for another socket of the runtime directory (the Schedule service, src/taskschd_engine.cpp):
 * the peer of the connected socket c is a Titania process of this user and PID namespace (connector_ok), whichever
 * side connected. */
bool tt_hb_peer_ok(int c)
{
    tt_runtime_exe_init();
    return connector_ok(c);
}
/* the directory for the brokers' sockets (see the top), "" when there is none */
const char *tt_rt_dir(void)
{
    const char *d = __atomic_load_n(&rt_dir, __ATOMIC_ACQUIRE);
    if (d) return d;
    tt::SysvScopedLock l(rt_lock);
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
 * A process is its pid and its start (util/proc_id.h: /proc/<pid>/stat field 22, + 2; its number in pidfs when /proc is
 * not this PID namespace's; 0 when the process is gone): a pid of another namespace or a reused pid is
 * another process. Live ones are watched with a pidfd (one poll), cached. */
namespace {
int proc_mode;   /* 0 unknown, 1 /proc is ours, -1 it is not (the pidfd decides) */
uint64_t read_start(pid_t pid, bool *unknown = nullptr)
{
    char p[48], buf[512];
    snprintf(p, sizeof p, "/proc/%d/stat", (int)pid);
    int fd = tt_open_eintr(p, O_RDONLY | O_CLOEXEC);
    if (unknown) *unknown = fd < 0 && tt_proc_shortage(errno);
    if (fd < 0) return 0;
    ssize_t n = tt_read_some_fd(fd, buf, sizeof buf - 1);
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
        std::string self;
        m = tt_readlink_str("/proc/self", self) && strtol(self.c_str(), NULL, 10) == getpid() ? 1 : -1;
        __atomic_store_n(&proc_mode, m, __ATOMIC_RELAXED);
    }
    return m > 0;
}
uint64_t start_of(pid_t pid, bool *unknown = nullptr) { return proc_ours() ? read_start(pid, unknown) : tt_pidfs_start(pid, unknown); }
struct pcache { pid_t pid; uint64_t start; int pidfd; bool dead; bool dead_tag; uint32_t refs; bool retire_fd; };
pcache pc[128];
unsigned pc_next;
pthread_mutex_t pc_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t self_start;
/* Poll a ref-pinned pcache slot's pidfd completely off pc_lock; returns >0 if exited, 0 if alive, <0 on poll error. */
int pcache_poll_pinned(pcache *slot, int pfd, int *close_fd_out)
{
    pollfd p = { pfd, POLLIN, 0 };
    int pr;
    do { pr = poll(&p, 1, 0); } while (pr < 0 && errno == EINTR);
    int close_fd = -1;
    {
        tt::SysvScopedLock l(pc_lock);
        slot->refs--;
        if (pr > 0 && slot->pidfd == pfd) {
            slot->dead = true;
            slot->dead_tag = false;
            slot->retire_fd = true;
        }
        if (slot->refs == 0 && slot->retire_fd && slot->pidfd >= 0) {
            close_fd = slot->pidfd;
            slot->pidfd = -1;
            slot->retire_fd = false;
        }
    }
    *close_fd_out = close_fd;
    return pr;
}
pcache *pcache_pick_evict_locked(void)
{
    for (unsigned k = 0; k < 128; k++) {
        pcache *slot = &pc[pc_next++ % 128];
        if (slot->refs == 0) return slot;
    }
    return nullptr;
}
}
bool tt_proc_ours(void) { return proc_ours(); }
uint64_t tt_proc_start(pid_t pid)
{
    if (pid <= 0) return 0;
    if (pid == (pid_t)tt_self_pid()) {
        uint64_t s = __atomic_load_n(&self_start, __ATOMIC_RELAXED);
        if (!s) { s = start_of(pid); __atomic_store_n(&self_start, s, __ATOMIC_RELAXED); }
        return s;
    }
    pcache *pinned = nullptr;
    int pfd = -1;
    uint64_t cand_start = 0;
    {
        tt::SysvScopedLock l(pc_lock);
        for (pcache &c : pc) {
            if (c.pid != pid || c.dead || c.pidfd < 0 || c.retire_fd) continue;
            c.refs++;
            pinned = &c;
            pfd = c.pidfd;
            cand_start = c.start;
            break;
        }
    }
    if (pinned) {
        int close_fd = -1;
        int pr = pcache_poll_pinned(pinned, pfd, &close_fd);
        if (close_fd >= 0) close(close_fd);
        if (pr == 0) return cand_start;
    }
    return start_of(pid);
}
/* tag: the low bits of a start time with the top bit set (never 0), what 32-bit table slots keep */
uint32_t tt_proc_tag(uint64_t start) { return start ? ((uint32_t)start | 0x80000000u) : 0; }
static bool alive_as(pid_t pid, uint64_t want, bool tag)
{
    if (pid <= 0 || !want) return false;
    if (want == (tag ? tt_proc_tag(TT_PROC_UNPROVEN) : TT_PROC_UNPROVEN) && !proc_ours()) return tt_pid_alive(pid);   /* (perhaps it: what it published stays) */
    auto same = [&](uint64_t st) { return st && (tag ? tt_proc_tag(st) == (uint32_t)want : st == want); };
    auto match_entry = [&](const pcache &c) {
        if (c.pid != pid) return false;
        if (c.dead && c.dead_tag) return tag && (uint32_t)c.start == (uint32_t)want;
        return same(c.start);
    };
    if (pid == getpid()) return same(tt_proc_start(pid));
    pcache *pinned = nullptr;
    int pfd = -1;
    {
        tt::SysvScopedLock l(pc_lock);
        for (pcache &c : pc) {
            if (!match_entry(c)) continue;
            if (c.dead) return false;
            if (c.pidfd < 0 || c.retire_fd) break;   /* no live pidfd: ask /proc again */
            c.refs++;
            pinned = &c;
            pfd = c.pidfd;
            break;
        }
    }
    if (pinned) {
        int close_fd = -1;
        int pr = pcache_poll_pinned(pinned, pfd, &close_fd);
        if (close_fd >= 0) close(close_fd);
        return pr <= 0;
    }
    /* Probe /proc/<pid>/stat and SYS_pidfd_open completely off pc_lock. */
    bool unknown = false;
    uint64_t st = start_of(pid, &unknown);
    if (unknown) return true;
    bool alive = same(st);
    int fd = -1;
    if (alive) {
        fd = (int)syscall(SYS_pidfd_open, pid, 0);
        if (fd >= 0) { fcntl(fd, F_SETFD, FD_CLOEXEC); if (start_of(pid, &unknown) != st) { close(fd); if (unknown) return true; fd = -1; alive = false; } }   /* the pid was reused meanwhile */
    }
    int drop_fd = -1;
    bool ret = alive;
    {
        tt::SysvScopedLock l(pc_lock);
        if (!alive) {
            bool found = false;
            for (pcache &c : pc) {
                if (!match_entry(c)) continue;
                if (!c.dead) {
                    if (c.pidfd >= 0) {
                        if (c.refs == 0) { drop_fd = c.pidfd; c.pidfd = -1; c.retire_fd = false; }
                        else c.retire_fd = true;
                    }
                    c.dead = true;
                }
                found = true;
                break;
            }
            if (!found) {
                if (pcache *slot = pcache_pick_evict_locked()) {
                    if (slot->pid && slot->pidfd >= 0) drop_fd = slot->pidfd;
                    *slot = { pid, want, -1, true, tag, 0, false };
                }
            }
        } else {
            pcache *slot = NULL;
            for (pcache &c : pc) {
                if (c.pid == pid && !c.dead_tag && c.start == st) {
                    if (c.dead) { drop_fd = fd; ret = false; slot = &c; break; }
                    if (c.pidfd >= 0) { drop_fd = fd; slot = &c; break; }
                    c.pidfd = fd;
                    slot = &c;
                    break;
                }
            }
            if (!slot) {
                slot = pcache_pick_evict_locked();
                if (slot) {
                    if (slot->pid && slot->pidfd >= 0) drop_fd = slot->pidfd;
                    *slot = { pid, st, fd, false, false, 0, false };
                } else {
                    drop_fd = fd;
                }
            }
        }
    }
    if (drop_fd >= 0) close(drop_fd);
    return ret;
}
bool tt_proc_alive(pid_t pid, uint64_t start) { return alive_as(pid, start, false); }
bool tt_proc_alive_tag(pid_t pid, uint32_t tag) { return alive_as(pid, tag, true); }
/* a pid alone (tables of older builds, a slot being taken): a process we may signal that is no kernel
 * thread. EPERM is not "alive" in tables of one user's processes, nor is a kernel thread: "pid 3" of a
 * sandbox is one outside it, and its slots were held for good. */
bool tt_pid_alive(pid_t pid)
{
    if (pid <= 0) return false;
    alignas(8) static uint64_t cache[64];   /* (now_ms << 32) | (alive << 31) | pid */
    uint32_t upid = (uint32_t)pid;
    uint32_t now_ms = (uint32_t)(tt_monotonic_100ns() / 10000ull);
    uint64_t *slot = &cache[((upid * 2654435761u) >> 26) & 63u];
    uint64_t prev = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if ((uint32_t)(prev & 0x7FFFFFFFu) == upid && (uint32_t)(now_ms - (uint32_t)(prev >> 32)) < 50u)
        return (prev >> 31) & 1u;
    bool alive = false;
    if (!kill(pid, 0)) {
        if (!proc_ours()) {
            alive = true;
        } else {
            char p[48], buf[512];
            snprintf(p, sizeof p, "/proc/%d/stat", (int)pid);
            int fd = tt_open_eintr(p, O_RDONLY | O_CLOEXEC);
            if (fd < 0) return tt_proc_shortage(errno);   /* do not cache transient shortage */
            ssize_t n = tt_read_some_fd(fd, buf, sizeof buf - 1);
            close(fd);
            if (n > 0) {
                buf[n] = 0;
                const char *q = strrchr(buf, ')');
                if (q && q[1] == ' ' && q[2] != 'Z' && q[2] != 'X') {
                    q += 2;
                    for (int f = 3; f < 9 && q; f++) { q = strchr(q, ' '); if (q) q++; }   /* field 9: flags */
                    alive = q && !(strtoull(q, NULL, 10) & 0x00200000 /* PF_KTHREAD */);
                }
            }
        }
    }
    if (upid <= 0x7FFFFFFFu)
        __atomic_store_n(slot, ((uint64_t)now_ms << 32) | ((uint64_t)alive << 31) | upid, __ATOMIC_RELAXED);
    return alive;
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
    int fd = tt_open_eintr("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = tt_read_some_fd(fd, boot, sizeof boot - 1);
        if (n > 0) boot[n] = 0;
        close(fd);
    }
    if (!st1 || !boot[0]) return 0;
    c = tt_fnv1a_64_update(tt_fnv1a_64(boot, strlen(boot)), &st1, sizeof st1);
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

/* Our main thread stands at its start: what others wanted from us meanwhile (put_off_reason) comes first, then it goes on. Bug: it ran
 * on, and the program was under way when NtSuspendProcess or DebugActiveProcess returned. Not for good (somebody can ask without end) */
void tt_hbroker_ready(void)
{
    extern bool tt_dbg_attaching(void);   /* debugapi.cpp */
    if (__atomic_exchange_n(&start_ready, true, __ATOMIC_SEQ_CST) || !__atomic_load_n(&n_later, __ATOMIC_SEQ_CST)) return;
    __atomic_store_n(&put_off, false, __ATOMIC_SEQ_CST);
    listener_wake();
    const uint64_t until = now_ms() + 5000;
    do usleep(1000);   /* (a suspend or a debugger stops us here) */
    while ((__atomic_load_n(&n_later, __ATOMIC_SEQ_CST) || __atomic_load_n(&jobs, __ATOMIC_SEQ_CST) || tt_dbg_attaching()) && now_ms() < until);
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
    fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
    /* R1: every request carries its sender (SCM_CREDENTIALS, SCM_PIDFD; serve checks it). Set on the listening
     * socket, so connections have it from their first message: the kernel stamps a message when it is sent, and
     * accepted sockets inherit both flags (sockets not yet accepted are stamped anyway). Set per accepted socket,
     * a client that sent between accept and that setsockopt (the listener preempted, load 13+) was refused. */
    int one = 1;
    listen_pidfd = !setsockopt(s, SOL_SOCKET, SO_PASSPIDFD, &one, sizeof one);
    if ((!listen_pidfd && errno != ENOPROTOOPT) || setsockopt(s, SOL_SOCKET, SO_PASSCRED, &one, sizeof one)) {
        tt_log("handle broker: SO_PASSCRED/SO_PASSPIDFD: %s\n", strerror(errno)); close(s); return;
    }
    bool bound = !bind(s, (sockaddr *)&a, al);
    if (!bound || listen(s, 64)) { tt_log("handle broker: %s: %s\n", a.sun_path, strerror(errno)); close(s); if (bound) unlink(a.sun_path); return; }
    start_waits_until = now_ms() + 30000;
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 128 << 10);
    if (pthread_create(&t, &at, listener, (void *)(intptr_t)s)) { close(s); unlink(a.sun_path); }
    pthread_attr_destroy(&at);
}
/* the broker's socket goes with the process (a normal exit; others are swept by the next start) */
void tt_hbroker_stop(void)
{
    pid_t me = getpid();
    sockaddr_un a;
    if (addr_of(me, tt_proc_start(me), &a)) unlink(a.sun_path);
}

/* set when tt_hbroker_put/get/close failed because the peer process is dead/exiting/unreachable (transport error,
 * distinct from a live peer's reply such as ERROR_INVALID_HANDLE or a live foreign/cross-version peer whose
 * connector_ok refused us); also used by tt_NtDuplicateObject for STATUS_PROCESS_IS_TERMINATING (0xC000010A) */
__thread bool tt_hb_peer_dead;
/* Transport error on a live foreign/host/cross-version process (exe_matches_runtime == 0) is an access refusal,
 * not process termination: keep tt_hb_peer_dead false so NtDuplicateObject returns STATUS_ACCESS_DENIED
 * immediately without stalling 1000 ms in tt_spawn_sync_exited(h, true). */
static bool peer_dead_on_err(pid_t pid, bool transport_err)
{
    if (!transport_err) return false;
    int saved_errno = errno;
    bool dead = exe_matches_runtime(pid) != 0;
    errno = saved_errno;
    return dead;
}
/* one of our handles into another process; the new value there, or 0 with *err.
 * When hflags & 0x04 (HB_PUT_CHECK_ACCESS), target validates check_desired against its primary token;
 * with 0x08 (HB_PUT_MAX_ALLOWED), access carries source have|have_sacl and max_imp_cap carries caller imp cap. */
uint32_t tt_hbroker_put_checked(pid_t pid, HANDLE h, DWORD access, uint8_t hflags, DWORD check_desired, DWORD max_imp_cap, DWORD *err)
{
    tt::KeepErrno keep_errno;
    tt_hb_peer_dead = false;
    hb_msg m = {}; int fd; std::string path;
    if (!tt_object_export(h, &m.e, &fd, &path)) {
        *err = fd == -2 ? ERROR_TOO_MANY_OPEN_FILES : ERROR_INVALID_HANDLE;
        if (__builtin_expect(tt_debug >= 2, 0)) {
            int saved_errno = errno;
            TT_TRACE("hbroker_put(pid=%d h=%p acc=%#x) export failed fd=%d err=%u\n", (int)pid, h, (unsigned)access, fd, (unsigned)*err);
            errno = saved_errno;
        }
        return 0;
    }
    m.op = HB_PUT;
    m.flags = hflags & 0x0Fu;
    m.access = (hflags & 0x04u) ? access : (access ? access : m.e.pad);
    if (hflags & 0x04u) {
        m.handle = check_desired;
        if (hflags & 0x08u) m.e.handle = (max_imp_cap & 0x001FFFFFu) | 0x80000000u;
    }
    snprintf(m.path, sizeof m.path, "%s", path.c_str());
    hb_msg r; int rfd; bool terr = false;
    *err = (DWORD)call(pid, m, fd, &r, &rfd, NULL, &terr);
    bool dead = peer_dead_on_err(pid, terr);
    tt_hb_peer_dead = dead;
    if (terr) *err = ERROR_ACCESS_DENIED;
    int saved_errno = errno;
    if (*err && !path.empty()) tt_object_sd_discard(path.c_str());
    if (fd >= 0) close(fd);
    if (rfd >= 0) close(rfd);
    if (__builtin_expect(*err != 0 && tt_debug >= 2, 0)) {
        TT_TRACE("hbroker_put(pid=%d h=%p type=%u acc=%#x) failed err=%u dead=%d\n", (int)pid, h, (unsigned)m.e.type, (unsigned)m.access, (unsigned)*err, (int)dead);
        errno = saved_errno;
    }
    return *err ? 0 : r.handle;
}
uint32_t tt_hbroker_put_flags(pid_t pid, HANDLE h, DWORD access, uint8_t hflags, DWORD *err)
{
    return tt_hbroker_put_checked(pid, h, access, hflags & 3u, 0, 0, err);
}
uint32_t tt_hbroker_put(pid_t pid, HANDLE h, DWORD access, bool inherit, DWORD *err)
{
    return tt_hbroker_put_flags(pid, h, access, inherit ? 1u : 0u, err);
}
/* another process's handle as a new object here (with its granted access & flags), or NULL with *err */
tt_object *tt_hbroker_get(pid_t pid, uint32_t handle, bool close_source, DWORD *access, DWORD *err, uint8_t *hflags)
{
    tt::KeepErrno keep_errno;
    tt_hb_peer_dead = false;
    hb_msg m = {}; m.op = HB_GET; m.handle = handle; m.flags = close_source ? 2 : 0;
    hb_msg r; int fd; bool terr = false;
    *err = (DWORD)call(pid, m, -1, &r, &fd, NULL, &terr);
    bool dead = peer_dead_on_err(pid, terr);
    tt_hb_peer_dead = dead;
    if (terr) *err = ERROR_ACCESS_DENIED;
    if (*err) {
        int saved_errno = errno;
        if (fd >= 0) close(fd);
        if (__builtin_expect(tt_debug >= 2, 0)) {
            TT_TRACE("hbroker_get(pid=%d h=%#x close=%d) failed err=%u dead=%d\n", (int)pid, (unsigned)handle, (int)close_source, (unsigned)*err, (int)dead);
            errno = saved_errno;
        }
        return NULL;
    }
    *access = r.e.pad;
    if (hflags) *hflags = (uint8_t)(r.flags & 3u);
    tt_object *o = tt_object_import(&r.e, fd, r.path[0] ? r.path : NULL);
    if (!o) {
        *err = ERROR_INVALID_HANDLE;
        if (__builtin_expect(tt_debug >= 2, 0)) {
            int saved_errno = errno;
            TT_TRACE("hbroker_get(pid=%d h=%#x) import failed type=%u err=%u\n", (int)pid, (unsigned)handle, (unsigned)r.e.type, (unsigned)*err);
            errno = saved_errno;
        }
    }
    return o;
}
static bool hbroker_close_impl(pid_t pid, uint32_t handle, uint8_t flags, DWORD *err)
{
    tt::KeepErrno keep_errno;
    tt_hb_peer_dead = false;
    hb_msg m = {}; m.op = HB_CLOSE; m.handle = handle; m.flags = flags;
    hb_msg r; int fd; bool terr = false;
    *err = (DWORD)call(pid, m, -1, &r, &fd, NULL, &terr);
    bool dead = peer_dead_on_err(pid, terr);
    tt_hb_peer_dead = dead;
    if (terr) *err = ERROR_ACCESS_DENIED;
    int saved_errno = errno;
    if (fd >= 0) close(fd);
    if (__builtin_expect(*err != 0 && tt_debug >= 2, 0)) {
        TT_TRACE("hbroker_close(pid=%d h=%#x flags=%u) failed err=%u dead=%d\n", (int)pid, (unsigned)handle, (unsigned)flags, (unsigned)*err, (int)dead);
        errno = saved_errno;
    }
    return !*err;
}
bool tt_hbroker_close(pid_t pid, uint32_t handle, DWORD *err) { return hbroker_close_impl(pid, handle, 0, err); }
bool tt_hbroker_close_force(pid_t pid, uint32_t handle, DWORD *err) { return hbroker_close_impl(pid, handle, 1, err); }
bool tt_hbroker_userobj_put(pid_t pid, uint32_t access, uint32_t hflags, const void *wire, size_t wire_len,
                            int sd_fd, uint32_t *out_handle, DWORD *err)
{
    tt::KeepErrno keep_errno;
    tt_hb_peer_dead = false;
    if (wire_len > sizeof(hb_msg::path)) { *err = ERROR_INVALID_PARAMETER; return false; }
    hb_msg m = {};
    m.op = HB_USEROBJ;
    m.flags = (hflags & 3u) << 1;
    m.access = access;
    if (wire && wire_len) memcpy(m.path, wire, wire_len);
    hb_msg r = {}; int rfd = -1; bool terr = false;
    *err = (DWORD)call(pid, m, sd_fd, &r, &rfd, NULL, &terr);
    tt_hb_peer_dead = peer_dead_on_err(pid, terr);
    if (terr) *err = ERROR_ACCESS_DENIED;
    if (rfd >= 0) close(rfd);
    if (*err) return false;
    if (out_handle) *out_handle = r.handle;
    return true;
}
bool tt_hbroker_userobj_get(pid_t pid, uint32_t handle, bool close_source, void *wire_out, size_t wire_cap,
                            int *sd_fd_out, uint32_t *out_access, uint32_t *out_hflags, DWORD *err)
{
    tt::KeepErrno keep_errno;
    tt_hb_peer_dead = false;
    if (sd_fd_out) *sd_fd_out = -1;
    hb_msg m = {};
    m.op = HB_USEROBJ;
    m.handle = handle;
    m.flags = 1u | (close_source ? 2u : 0u);
    hb_msg r = {}; int rfd = -1; bool terr = false;
    *err = (DWORD)call(pid, m, -1, &r, &rfd, NULL, &terr);
    tt_hb_peer_dead = peer_dead_on_err(pid, terr);
    if (terr) *err = ERROR_ACCESS_DENIED;
    if (*err) {
        if (rfd >= 0) close(rfd);
        return false;
    }
    size_t n = wire_cap < sizeof(r.path) ? wire_cap : sizeof(r.path);
    if (wire_out && n) memcpy(wire_out, r.path, n);
    if (sd_fd_out) *sd_fd_out = rfd;
    else if (rfd >= 0) close(rfd);
    if (out_access) *out_access = r.access;
    if (out_hflags) *out_hflags = r.flags & 3u;
    return true;
}

/* windows of other processes (xwindow.cpp): a fixed-size answer about one window, or a channel to
 * present into it (the connected socket, -1 on failure); the answer is copied to out in both cases */
int tt_hbroker_console_fd(pid_t pid, DWORD *err_out)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_CONSOLE;
    hb_msg r; int fd = -1;
    int err = call(pid, m, -1, &r, &fd);
    if (err) {
        if (fd >= 0) close(fd);
        if (err_out) *err_out = (DWORD)err;
        return -1;
    }
    if (r.status) {
        if (fd >= 0) close(fd);
        if (err_out) *err_out = (DWORD)r.status;
        return -1;
    }
    if (fd < 0) {
        if (err_out) *err_out = ERROR_INVALID_HANDLE;
        return -1;
    }
    if (err_out) *err_out = 0;
    return fd;
}

static bool window_info(pid_t pid, uint32_t hwnd, hb_msg *r, bool brief)
{
    hb_msg m = {}; m.op = HB_WININFO; m.handle = hwnd; m.flags = (brief ? 1u : 0u) | HB_KEEP;
    int fd, err = call(pid, m, -1, r, &fd);
    if (fd >= 0) close(fd);
    return !err;
}
bool tt_hbroker_window_info(pid_t pid, uint32_t hwnd, void *out, size_t n)
{
    hb_msg r;
    if (!window_info(pid, hwnd, &r, false)) return false;
    memcpy(out, r.path, n < sizeof r.path ? n : sizeof r.path);
    return true;
}
/* the focus window of hwnd's input queue, 0: none, or no answer in 200 ms (SetFocus waits for it) */
uint32_t tt_hbroker_window_focus(pid_t pid, uint32_t hwnd)
{
    hb_msg r;
    return window_info(pid, hwnd, &r, true) ? r.handle : 0;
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
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_THREAD; m.handle = (uint32_t)op; m.flags = arg;
    bool has_ctx = op == TT_MT_GETCTX || op == TT_MT_SETCTX;
    if (has_ctx) m.access = TT_64 ? 0x8664u : 0x14Cu;
    alignas(16) uint8_t tmp[sizeof(tt_ctx_ymm<CONTEXT>)];
    const size_t len = has_ctx ? tt_ctx_len(c) : 0;
    if (has_ctx) memcpy(tmp, c, len);
    hb_msg r = {};
    int io_err = 0;
    DWORD err = thread_call(pid, m, tmp, len, false, &r, &io_err);
    if (err && op == TT_MT_TERMINATE && ended_by_it(op, io_err)) err = 0;   /* (TT_MT_RESUME: tt_rthread_suspend) */
    if (err || (err = (DWORD)r.status)) return err;
    if (op == TT_MT_GETCTX) { DWORD f = c->ContextFlags; memcpy(c, tmp, len); c->ContextFlags = f; }
    *out = r.handle;
    return 0;
}
/* the embed channel for our window child, a child of another process's window parent (xembed.cpp), -1 on failure */
static int window_embed(pid_t pid, uint32_t child, uint32_t parent, uint32_t via)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_WINEMBED; m.handle = child; m.access = parent;
    if (via) { m.flags = 2; memcpy(m.path, &via, sizeof via); }
    hb_msg r; int fd, s = -1;
    int err = call(pid, m, -1, &r, &fd, &s);
    if (err) { if (fd >= 0) close(fd); return -1; }
    /* redirected (topic 107): the connection that came with the answer is the channel; it is a socket
     * (the caller asks it who is at the other end) */
    if (!via && (r.flags & 2)) {
        if (s >= 0) close(s);
        int type = 0; socklen_t tl = sizeof type;
        if (fd >= 0 && (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) || type != SOCK_SEQPACKET)) { close(fd); fd = -1; }
        return fd;
    }
    if (fd >= 0) close(fd);
    return s;
}

DWORD tt_hbroker_tthread(pid_t pid, DWORD tid, int op, DWORD arg, void *ctx, uint32_t ctx_size, uint32_t machine, DWORD *out,
                         tt_rthread_info *info, tt_rthread_ent *list, uint32_t *n)
{
    tt::KeepErrno keep_errno;
    bool has_ctx = op == TT_MT_GETCTX || op == TT_MT_SETCTX;
    if (has_ctx && (!ctx || ctx_size > 2048)) return ERROR_INVALID_PARAMETER;
    bool brief = (op == TT_MT_INFO && arg == 1);
    if (brief && tt_proc_stopped(pid)) return ERROR_ACCESS_DENIED;
    struct tt_msgs { hb_msg m, r; };
    tt::Malloc<tt_msgs> msgs_own((tt_msgs *)calloc(1, sizeof(tt_msgs)));
    if (!msgs_own) return ERROR_NOT_ENOUGH_MEMORY;
    hb_msg &m = msgs_own.get()->m, &r = msgs_own.get()->r;
    m.op = HB_TTHREAD; m.handle = (uint32_t)op; m.flags = tid; m.access = machine;
    hb_tt q = { tt_process_il(), arg };
    memcpy(m.path, &q, sizeof q);
    tt::Malloc<uint8_t> tmp(has_ctx ? (uint8_t *)malloc(ctx_size ? ctx_size : 1) : nullptr);
    if (has_ctx && !tmp) return ERROR_NOT_ENOUGH_MEMORY;
    if (has_ctx) memcpy(tmp.get(), ctx, ctx_size);
    int io_err = 0;
    DWORD err = thread_call(pid, m, tmp.get(), has_ctx ? ctx_size : 0, brief, &r, &io_err);
    if (err && ended_by_it(op, io_err)) { err = 0; r = {}; r.handle = op == TT_MT_RESUME; }   /* (a thread that did it was suspended once) */
    if (err || (err = (DWORD)r.status)) return err;
    if (op == TT_MT_GETCTX) { DWORD f; memcpy(&f, (uint8_t *)ctx + (machine == 0x8664u ? 0x30 : 0), 4); memcpy(ctx, tmp.get(), ctx_size); memcpy((uint8_t *)ctx + (machine == 0x8664u ? 0x30 : 0), &f, 4); }
    if (out) *out = r.handle;
    if (op == TT_MT_INFO && info) memcpy(info, r.path, sizeof *info);
    if (op == TT_MT_LIST && list && n) {
        uint32_t max_k = (uint32_t)(sizeof(r.path) / sizeof(*list));
        uint32_t k = r.handle < *n ? r.handle : *n;
        if (k > max_k) k = max_k;
        memcpy(list, r.path, k * sizeof *list);
        *n = k;
    }
    return 0;
}
/* a value of thread tid of process pid (remote_thread.h): 0 or an NTSTATUS */
LONG tt_hbroker_thread_value(pid_t pid, DWORD tid, bool set, uint32_t what, std::string &data)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_TTHREAD; m.handle = set ? TTX_THREAD_SET : TTX_THREAD_GET; m.flags = tid;
    hb_tt q = { tt_process_il(), what };
    memcpy(m.path, &q, sizeof q);
    std::string a(TT_RT_MAX, 0); size_t got = 0;
    hb_msg r; int fd; bool lost = false;
    int st = call(pid, m, -1, &r, &fd, NULL, &lost, a.data(), a.size(), &got, data.data(), data.size());
    if (fd >= 0) close(fd);
    if (lost || st > 0) return (LONG)0xC0000022;   /* no answer, or refused with a Win32 error */
    a.resize(got);
    data.swap(a);
    return st;
}
/* a TTX_* call: 0 or a Win32 error; *asked: it has the request, but we gave up waiting for the answer (recv_answer) */
static DWORD tthread_ext(pid_t pid, int op, DWORD tid, const hb_apc *apc, bool *asked = NULL)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_TTHREAD; m.handle = (uint32_t)op; m.flags = tid; m.access = TT_64 ? 0x8664u : 0x14Cu;
    hb_tt q = { tt_process_il(), 0 };
    memcpy(m.path, &q, sizeof q);
    if (apc) memcpy(m.path + sizeof q, apc, sizeof *apc);
    hb_msg r; int fd;
    bool lost = false;
    int io_err = 0;
    DWORD err = (DWORD)call(pid, m, -1, &r, &fd, NULL, &lost, NULL, 0, NULL, NULL, 0, 0, &io_err);
    if (asked) *asked = lost && err == 109 && io_err == EAGAIN;
    if (lost && err == 109 && ended_by_it(op, io_err)) { lost = false; err = 0; }
    if (fd >= 0) close(fd);
    return lost ? ERROR_ACCESS_DENIED : err;
}
DWORD tt_hbroker_suspend_process(pid_t pid, bool resume) { return tthread_ext(pid, resume ? TTX_RESUME_ALL : TTX_SUSPEND_ALL, 0, NULL); }
/* Lets the new, suspended thread tid of process pid go (run) or ends it. A process that is stopped does it when it goes on:
 * that is no failure. Bug: the thread of a CreateRemoteThread that had worked stayed suspended for good */
DWORD tt_hbroker_new_thread(pid_t pid, DWORD tid, bool run)
{
    bool asked;
    const DWORD e = tthread_ext(pid, run ? TTX_RUN : TTX_END, tid, NULL, &asked);
    return asked ? 0 : e;
}
DWORD tt_hbroker_queue_apc(pid_t pid, DWORD tid, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, bool user)
{
    const hb_apc a = { (uint64_t)(uintptr_t)fn, { a1, a2, a3 }, user, 0 };
    return tthread_ext(pid, TTX_APC, tid, &a);
}
/* a debugger's request to process pid (debugapi.cpp): op, arg, the port in fd (-1: none); *out: the answer */
DWORD tt_hbroker_debug(pid_t pid, int op, uint32_t arg, int fd, uint32_t *out)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_DEBUG; m.handle = (uint32_t)op; m.flags = arg;
    uint32_t il = tt_process_il(); memcpy(m.path, &il, sizeof il);
    hb_msg r; int rfd;
    DWORD err = (DWORD)call(pid, m, fd, &r, &rfd);
    if (rfd >= 0) close(rfd);
    if (err) return err == ERROR_INVALID_HANDLE || err == 109 ? ERROR_ACCESS_DENIED : err;
    if (out) *out = r.handle;
    return 0;
}
/* our new child `child` and the job `id` the process `holder` holds, which we are in (flags: spawn.cpp tt_job_serve): 0 and
 * *out 0 (in it) or 1 (broke away), else a Win32 error. life (-1 before): the child's lifeline of that job, to be passed on */
DWORD tt_hbroker_job(pid_t holder, uint32_t id, pid_t child, uint32_t flags, uint32_t *out, int *life)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_JOB; m.handle = id; m.flags = flags; m.access = (uint32_t)child;
    hb_msg r; int rfd;
    DWORD err = (DWORD)call(holder, m, -1, &r, &rfd);
    if (life && !err) { *life = rfd; rfd = -1; }
    if (rfd >= 0) close(rfd);
    if (err) return err;
    *out = r.handle;
    return 0;
}
/* a question or an order for the process that holds a job (spawn.cpp job_ask, tt_job_ask_serve). io (n bytes): the request, then the
 * answer; false: it is gone, or does not know the job or us */
bool tt_hbroker_job_ask(pid_t holder, uint32_t id, uint32_t op, uint32_t arg, int fd, void *io, size_t n, uint32_t *st, int *life)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_JOB; m.handle = id; m.flags = op; m.access = arg;
    if (n > sizeof m.path) return false;
    if (n) memcpy(m.path, io, n);
    hb_msg r; int rfd;
    const bool ok = !call(holder, m, fd, &r, &rfd);
    if (ok && life) { *life = rfd; rfd = -1; }
    if (rfd >= 0) close(rfd);
    if (ok && n) memcpy(io, r.path, n);
    if (ok && st) *st = r.handle;
    return ok;
}
/* the life pipe's end of a job for the process pid (spawn.cpp job_lifelines_locked, job_keep_members), which keeps it open. It
 * closes the connection once it has it; waited for, as it takes nothing from a sender that has ended (bug: the one that set
 * the flag ended at once, and the members lived on). One that is stopped has it in its queue, where it counts as open too */
bool tt_hbroker_job_lifeline(pid_t pid, int fd)
{
    tt::KeepErrno keep_errno;
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return false;
    hb_msg m = {}; m.op = HB_JOB; m.flags = JOB_LIFELINE;
    const uint64_t start = tt_proc_start(pid);
    const bool ok = connect_thread_op(s, pid, start, false, 1) && send_msg(s, m, fd);
    if (ok) wait_readable(s, pid, start);
    close(s);
    return ok;
}
/* our last handle to process pid is closed, or it ended */
void tt_hbroker_forget(pid_t pid)
{
    if (pid <= 0) return;   /* (a process object without one; 0 marks a free place) */
    {
        tt::SysvScopedLock l(idle_lock);
        for (idle_conn &x : idle) if (x.pid == pid) idle_drop(x);
    }
    void *drop_vq_gen = nullptr;
    {
        tt::SysvScopedLock l(vq_cache_lock);
        for (int i = 0; i < vq_cache_hwm; i++) {
            if (vq_cache_pids[i] == pid) {
                drop_vq_gen = (void *)vq_cache[i].gen_ptr;
                vq_cache_clear_slot(i);
                break;
            }
        }
    }
    if (drop_vq_gen) munmap(drop_vq_gen, 4096);
    tt::SysvScopedLock l(pc_lock);   /* and what tt_proc_alive keeps to watch it: made again when someone asks */
    for (pcache &c : pc) if (c.pid == pid) { if (c.pidfd >= 0) close(c.pidfd); c = { 0, 0, -1, false, false }; }
}
/* a memory call in process pid (TT_VM_*, include/titania.h) */
DWORD tt_hbroker_vm(pid_t pid, int op, uint64_t addr, uint64_t size, DWORD type, DWORD prot, uint64_t hi, uint64_t *out, tt_vm_mbi *mbi, NTSTATUS *ntst_out, uint64_t *out_size)
{
    tt::KeepErrno keep_errno;
    static_assert(sizeof(hb_vm) <= sizeof(((hb_msg *)0)->path), "HB_VM in the message");
    DWORD il = tt_process_il();
    /* test hook: a sender that claims a level it does not have (the receiver caps a child's claim at what it recorded) */
    static const int claim = test_delay("TITANIA_TEST_HB_CLAIM_IL");
    if (claim) il = (uint32_t)claim;

    /* ANTI-13: serve sequential cross-process VirtualQueryEx / NtQueryVirtualMemory walks from the
     * vm_gen-validated batch cache whenever target vm_gen is unchanged and target is still alive. */
    const bool can_vq_cache = (op == TT_VM_QUERY && size == 0 && pid > 0);
    uint64_t slot_start = 0;
    if (can_vq_cache) {
        const uint64_t page = addr & ~UINT64_C(0xFFF);
        bool hit = false;
        tt_vm_mbi hit_mbi = {};
        uint64_t hit_priv = 0, hit_start = 0;
        {
            tt::SysvScopedLock l(vq_cache_lock);
            for (int i = 0; i < vq_cache_hwm; i++) {
                if (vq_cache_pids[i] != pid) continue;
                vq_cache_slot &s = vq_cache[i];
                if (s.gen_ptr) slot_start = s.start;
                if (s.il != il || !s.gen_ptr || !s.count) break;
                if (__atomic_load_n(s.gen_ptr, __ATOMIC_ACQUIRE) != s.gen_val) { s.count = 0; break; }
                for (uint32_t j = 0; j < s.count; j++) {
                    const tt_vm_mbi &e = s.entries[j];
                    if (page < e.base || page - e.base >= e.size) continue;
                    /* For out != NULL && type == 0 (QueryWorkingSetEx private bit), per-page COW flags
                     * can differ inside a merged committed image/mapped region unless page == e.base. */
                    if (out && type == 0 && page != e.base && e.state == 0x1000 /* MEM_COMMIT */ && e.type != 0x20000 /* MEM_PRIVATE */)
                        break;
                    hit_mbi = e;
                    hit_mbi.base = page;
                    hit_mbi.size = (e.base + e.size) - page;
                    hit_priv = (s.priv_mask >> j) & 1u;
                    hit_start = s.start;
                    s.stamp = ++vq_cache_seq;
                    hit = true;
                    break;
                }
                break;
            }
        }
        if (hit) {
            if (tt_proc_alive(pid, hit_start)) {
                tt_hb_vm_noanswer = false;
                if (ntst_out) *ntst_out = 0;
                if (out) *out = hit_priv;
                if (out_size) *out_size = 0;
                if (mbi) *mbi = hit_mbi;
                return 0;
            }
            /* Target exited or PID recycled: evict stale entry and fall through to RPC (which fails). */
            void *dead_gen = nullptr;
            {
                tt::SysvScopedLock l(vq_cache_lock);
                for (int i = 0; i < vq_cache_hwm; i++) {
                    if (vq_cache_pids[i] == pid && vq_cache[i].start == hit_start) {
                        dead_gen = (void *)vq_cache[i].gen_ptr;
                        vq_cache_clear_slot(i);
                        break;
                    }
                }
            }
            if (dead_gen) munmap(dead_gen, 4096);
            slot_start = 0;
        }
    }

    /* Snapshot peer start time BEFORE the RPC to prevent cross-RPC PID-reuse ABA when populating vq_cache. */
    uint64_t req_start = 0;
    if (can_vq_cache) {
        if (slot_start && tt_proc_alive(pid, slot_start)) req_start = slot_start;
        else req_start = tt_proc_start(pid);
    }

    hb_msg m = {}; m.op = HB_VM; m.handle = (uint32_t)op; m.access = TT_64 ? 0x8664u : 0x14Cu;
    if (op == TT_VM_QUERY || op == TT_VM_HCOUNT || op == TT_VM_IL) m.flags = HB_KEEP;
    hb_vm q = {}; q.addr = addr; q.size = size; q.hi = hi; q.type = type; q.prot = prot; q.il = il;
    memcpy(m.path, &q, sizeof q);
    hb_msg r; int fd;
    DWORD err = (DWORD)call(pid, m, -1, &r, &fd);
    if (fd >= 0) close(fd);
    /* gone, unreachable, or no answer in time (stopped): no access to it. A request it had not read yet is not carried
     * out when it reads it (the server sees we left) */
    tt_hb_vm_noanswer = err == ERROR_INVALID_HANDLE || err == 109 /* ERROR_BROKEN_PIPE */ || err == 1460 || err == ERROR_NOT_SUPPORTED;
    if (err) return err == ERROR_INVALID_HANDLE || err == 109 /* ERROR_BROKEN_PIPE */ || err == 1460 ? ERROR_ACCESS_DENIED : err;
    hb_vm a; memcpy(&a, r.path, sizeof a);
    if (ntst_out) *ntst_out = (NTSTATUS)a.ntst;
    if (out && (!a.err || op == TT_VM_PROTECT)) *out = op == TT_VM_PROTECT ? a.old : a.addr;   /* a refused protection has an old value too */
    if (a.err) return a.err;
    if (out_size) *out_size = a.size;
    if (mbi && op == TT_VM_QUERY) *mbi = a.mbi;

    if (can_vq_cache && req_start && a.hi != 0 && a.addr != 2 && a.prot <= VQ_BATCH_EXTRA_MAX && tt_proc_alive(pid, req_start)) {
        const uint32_t cnt = 1u + a.prot;
        const uint64_t *have_gen = nullptr;
        uint64_t have_start = 0;
        {
            tt::SysvScopedLock l(vq_cache_lock);
            for (int i = 0; i < vq_cache_hwm; i++) {
                if (vq_cache_pids[i] == pid && vq_cache[i].gen_ptr) { have_gen = vq_cache[i].gen_ptr; have_start = vq_cache[i].start; break; }
            }
        }
        const bool stale_gen = have_gen && have_start != req_start;
        const uint64_t *new_gen = nullptr;
        if ((!have_gen || stale_gen) && !tt_proc_stopped(pid)) {
            const uint64_t *gp = tt_hbroker_vm_gen(pid);
            /* Re-verify peer identity after fetching gen fd so a recycled PID cannot bind P1's MBI batch to P2's gen page. */
            if (gp) {
                if (tt_proc_alive(pid, req_start) && tt_proc_start(pid) == req_start) new_gen = gp;
                else munmap((void *)gp, 4096);
            }
        }
        void *drop1 = nullptr, *drop2 = nullptr;
        {
            tt::SysvScopedLock l(vq_cache_lock);
            int idx = -1, free_idx = -1;
            for (int i = 0; i < vq_cache_hwm; i++) {
                if (vq_cache_pids[i] == pid) { idx = i; break; }
                if (free_idx < 0 && !vq_cache_pids[i]) free_idx = i;
            }
            if (idx < 0) {
                if (free_idx >= 0) idx = free_idx;
                else if (vq_cache_hwm < VQ_CACHE_SLOTS) idx = vq_cache_hwm++;
                else {
                    idx = 0;
                    for (int i = 1; i < VQ_CACHE_SLOTS; i++)
                        if (vq_cache[i].stamp < vq_cache[idx].stamp) idx = i;
                }
            }
            vq_cache_slot &s = vq_cache[idx];
            if (s.pid != pid) {
                drop1 = (void *)s.gen_ptr;
                s = {};
                s.pid = pid;
                vq_cache_pids[idx] = pid;
            } else if (stale_gen && s.gen_ptr == have_gen) {
                drop1 = (void *)s.gen_ptr;
                s.gen_ptr = nullptr;
                s.start = 0;
                s.count = 0;
            }
            if (new_gen) {
                if (!s.gen_ptr) { s.gen_ptr = new_gen; s.start = req_start; }
                else drop2 = (void *)new_gen;
            }
            if (s.gen_ptr && s.start == req_start && __atomic_load_n(s.gen_ptr, __ATOMIC_ACQUIRE) == a.hi) {
                s.il = il;
                s.gen_val = a.hi;
                s.priv_mask = a.old;
                s.count = cnt;
                s.stamp = ++vq_cache_seq;
                s.entries[0] = a.mbi;
                if (cnt > 1) memcpy(&s.entries[1], r.path + sizeof a, (size_t)(cnt - 1u) * sizeof(tt_vm_mbi));
            } else {
                s.count = 0;
                if (!s.gen_ptr) vq_cache_clear_slot(idx);
                else if (!s.stamp) s.stamp = ++vq_cache_seq;
            }
        }
        if (drop1) munmap(drop1, 4096);
        if (drop2) munmap(drop2, 4096);
    }
    return 0;
}
/* remote MemoryMappedFilenameInformation (TT_VM_MAPPED_NAME): returns 0 + UTF-8 NT path, or exact NTSTATUS */
NTSTATUS tt_hbroker_vm_mapped_name(pid_t pid, uint64_t addr, std::string *out_utf8)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_VM; m.handle = TT_VM_MAPPED_NAME; m.flags = 4u /* fast connect */ | HB_KEEP;
    m.access = TT_64 ? 0x8664u : 0x14Cu;
    hb_vm q = {}; q.addr = addr; q.il = tt_process_il();
    static const int claim = test_delay("TITANIA_TEST_HB_CLAIM_IL");
    if (claim) q.il = (uint32_t)claim;
    memcpy(m.path, &q, sizeof q);
    hb_msg r; int fd;
    tt::Malloc<char> pbuf((char *)malloc(PATH_MAX));
    if (!pbuf) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    size_t got = 0;
    DWORD err = (DWORD)call(pid, m, -1, &r, &fd, NULL, NULL, pbuf.get(), PATH_MAX - 1, &got);
    if (fd >= 0) close(fd);
    tt_hb_vm_noanswer = err == ERROR_INVALID_HANDLE || err == 109 /* ERROR_BROKEN_PIPE */ || err == 1460 || err == ERROR_NOT_SUPPORTED;
    if (err) {
        if (err == ERROR_INVALID_HANDLE || err == 109 || err == 1460) err = ERROR_ACCESS_DENIED;
        return tt_vm_status(err, TT_VM_MAPPED_NAME);
    }
    hb_vm a; memcpy(&a, r.path, sizeof a);
    if (a.ntst) return (NTSTATUS)a.ntst;
    if (a.err) return tt_vm_status(a.err, TT_VM_MAPPED_NAME);
    if (got != a.size || got >= PATH_MAX) return (NTSTATUS)0xC000000D;
    if (out_utf8) out_utf8->assign(pbuf.get(), got);
    return 0;
}
/* remote MemoryRegionInformation (TT_VM_REGION): returns 0 + 64-bit region info, or exact NTSTATUS */
NTSTATUS tt_hbroker_vm_region(pid_t pid, uint64_t addr, tt_vm_region *out_region)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_VM; m.handle = TT_VM_REGION; m.flags = 4u /* fast connect */ | HB_KEEP;
    m.access = TT_64 ? 0x8664u : 0x14Cu;
    hb_vm q = {}; q.addr = addr; q.il = tt_process_il();
    static const int claim = test_delay("TITANIA_TEST_HB_CLAIM_IL");
    if (claim) q.il = (uint32_t)claim;
    memcpy(m.path, &q, sizeof q);
    hb_msg r; int fd;
    DWORD err = (DWORD)call(pid, m, -1, &r, &fd);
    if (fd >= 0) close(fd);
    tt_hb_vm_noanswer = err == ERROR_INVALID_HANDLE || err == 109 /* ERROR_BROKEN_PIPE */ || err == 1460 || err == ERROR_NOT_SUPPORTED;
    if (err) {
        if (err == ERROR_INVALID_HANDLE || err == 109 || err == 1460) err = ERROR_ACCESS_DENIED;
        return tt_vm_status(err, TT_VM_REGION);
    }
    hb_vm a; memcpy(&a, r.path, sizeof a);
    if (a.ntst) return (NTSTATUS)a.ntst;
    if (a.err) return tt_vm_status(a.err, TT_VM_REGION);
    if (out_region) memcpy(out_region, r.path + sizeof a, sizeof *out_region);
    return 0;
}

/* Remote NtMapViewOfSection via handle broker (passes section fd over SCM_RIGHTS). */
NTSTATUS tt_hbroker_vm_map_view(pid_t pid, int fd, uint64_t sec_size, DWORD sec_prot, uint64_t offset,
                                uint64_t *base, uint64_t *size, uint64_t commit, uint64_t hi,
                                DWORD alloc_type, DWORD view_prot, DWORD access)
{
    tt::KeepErrno keep_errno;
    if (fd < 0) return (NTSTATUS)0xC0000008;
    hb_msg m = {}; m.op = HB_VM; m.handle = TT_VM_MAP_VIEW; m.access = TT_64 ? 0x8664u : 0x14Cu;
    hb_vm q = {}; q.addr = base ? *base : 0; q.size = size ? *size : 0; q.hi = hi; q.il = tt_process_il();
    static const int claim = test_delay("TITANIA_TEST_HB_CLAIM_IL");
    if (claim) q.il = (uint32_t)claim;
    hb_vm_map mm = {};
    mm.sec_size = sec_size; mm.offset = offset; mm.commit = commit;
    mm.sec_prot = sec_prot; mm.alloc_type = alloc_type; mm.view_prot = view_prot; mm.access = access;
    memcpy(m.path, &q, sizeof q);
    memcpy(m.path + sizeof q, &mm, sizeof mm);
    hb_msg r; int rfd;
    DWORD err = (DWORD)call(pid, m, fd, &r, &rfd);
    if (rfd >= 0) close(rfd);
    tt_hb_vm_noanswer = err == ERROR_INVALID_HANDLE || err == 109 /* ERROR_BROKEN_PIPE */ || err == 1460 || err == ERROR_NOT_SUPPORTED;
    if (err) {
        if (err == ERROR_INVALID_HANDLE || err == 109 || err == 1460) err = ERROR_ACCESS_DENIED;
        return tt_vm_status(err, TT_VM_MAP_VIEW);
    }
    hb_vm a; memcpy(&a, r.path, sizeof a);
    NTSTATUS st = (NTSTATUS)a.ntst;
    if (st == 0 || st == (NTSTATUS)0x40000003 /* STATUS_IMAGE_NOT_AT_BASE */) {
        if (base) *base = a.addr;
        if (size) *size = a.size;
        return st;
    }
    if (a.ntst) return st;
    return a.err ? tt_vm_status(a.err, TT_VM_MAP_VIEW) : 0;
}

/* Remote NtUnmapViewOfSection via handle broker. */
NTSTATUS tt_hbroker_vm_unmap_view(pid_t pid, uint64_t addr)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_VM; m.handle = TT_VM_UNMAP_VIEW; m.access = TT_64 ? 0x8664u : 0x14Cu;
    hb_vm q = {}; q.addr = addr; q.il = tt_process_il();
    static const int claim = test_delay("TITANIA_TEST_HB_CLAIM_IL");
    if (claim) q.il = (uint32_t)claim;
    memcpy(m.path, &q, sizeof q);
    hb_msg r; int rfd;
    DWORD err = (DWORD)call(pid, m, -1, &r, &rfd);
    if (rfd >= 0) close(rfd);
    tt_hb_vm_noanswer = err == ERROR_INVALID_HANDLE || err == 109 /* ERROR_BROKEN_PIPE */ || err == 1460 || err == ERROR_NOT_SUPPORTED;
    if (err) {
        if (err == ERROR_INVALID_HANDLE || err == 109 || err == 1460) err = ERROR_ACCESS_DENIED;
        return tt_vm_status(err, TT_VM_UNMAP_VIEW);
    }
    hb_vm a; memcpy(&a, r.path, sizeof a);
    if (a.ntst) return (NTSTATUS)a.ntst;
    return a.err ? tt_vm_status(a.err, TT_VM_UNMAP_VIEW) : 0;
}

/* the primary token of process pid, a copy (spawn.cpp: PROC_THREAD_ATTRIBUTE_PARENT_PROCESS; security.cpp: OpenProcessToken), or NULL */
tt_object *tt_hbroker_process_token(pid_t pid, bool query_only)
{
    tt::KeepErrno keep_errno;
    extern tt_object *tt_token_import_fd(int fd, uint32_t size);
    hb_msg m = {}; m.op = HB_VM; m.handle = VM_TOKEN; m.flags = 4u /* fast connect */ | HB_KEEP; m.access = TT_64 ? 0x8664u : 0x14Cu;
    hb_vm q = {}; q.il = tt_process_il(); q.prot = query_only ? 1u : 0u;
    memcpy(m.path, &q, sizeof q);
    hb_msg r; int fd;
    struct stat st;
    if (call(pid, m, -1, &r, &fd) || fd < 0 || fstat(fd, &st)) { if (fd >= 0) close(fd); return NULL; }
    return tt_token_import_fd(fd, (uint32_t)std::min<off_t>(st.st_size, UINT32_MAX));   /* (takes fd) */
}
DWORD tt_hbroker_note_write(pid_t pid, uint64_t addr, uint64_t size)
{
    return tt_hbroker_vm(pid, (int)VM_NOTE_WRITE, addr, size, 0, 0, 0, NULL, NULL);
}
/* a process setting in process pid (TT_VM_PINFO) */
LONG tt_hbroker_pinfo(pid_t pid, bool set, int cls, uint8_t d[24], bool *reached)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_VM; m.handle = TT_VM_PINFO; m.flags = 4u /* fast connect */ | (set ? 0u : HB_KEEP); m.access = TT_64 ? 0x8664u : 0x14Cu;
    /* stopped as a whole (from Linux, SIGSTOP): its broker cannot answer, not asked (review 248 R-M1; a stop that
     * comes after this costs one wait) */
    if (tt_proc_stopped(pid)) { *reached = false; return (LONG)0xC0000022; }
    hb_vm q = {}; uint64_t w[3]; memcpy(w, d, sizeof w);
    q.addr = w[0]; q.size = w[1]; q.hi = w[2]; q.type = (uint32_t)cls; q.prot = set; q.il = tt_process_il();
    memcpy(m.path, &q, sizeof q);
    hb_msg r; int fd;
    DWORD err = (DWORD)call(pid, m, -1, &r, &fd);
    if (fd >= 0) close(fd);
    *reached = !err;
    if (err) return (LONG)0xC0000022;   /* STATUS_ACCESS_DENIED */
    hb_vm a; memcpy(&a, r.path, sizeof a);
    w[0] = a.addr; w[1] = a.size; w[2] = a.hi; memcpy(d, w, sizeof w);
    return (LONG)a.type;
}
__thread bool tt_hb_vm_noanswer;
const uint64_t *tt_hbroker_vm_gen(pid_t pid)
{
    tt::KeepErrno keep_errno;
    hb_msg m = {}; m.op = HB_VM; m.handle = TT_VM_GEN; m.flags = 4u /* fast connect */ | HB_KEEP; m.access = TT_64 ? 0x8664u : 0x14Cu;
    hb_vm q = {}; q.il = tt_process_il();
    memcpy(m.path, &q, sizeof q);
    hb_msg r; int fd;
    DWORD err = (DWORD)call(pid, m, -1, &r, &fd);
    void *p = MAP_FAILED;
    /* only the sealed page tt_proc_page_make makes (F_SEAL_SEAL|SHRINK|GROW, a page long): it cannot shrink under the map (SIGBUS) */
    struct stat st;
    if (!err && fd >= 0 && (fcntl(fd, 1034 /* F_GET_SEALS */) & 7) == 7 && !fstat(fd, &st) && st.st_size >= 4096)
        p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (fd >= 0) close(fd);
    return p == MAP_FAILED ? NULL : (const uint64_t *)p;
}
int tt_hbroker_window_embed(pid_t pid, uint32_t child, uint32_t parent) { return window_embed(pid, child, parent, 0); }
/* topic 107 (review H1): did process pid (started at `start`) ask for an embed channel for its window child
 * under parent, and is child a child of parent there? (1 s at most: asked on our listener thread) */
bool tt_hbroker_embed_asked(pid_t pid, uint64_t start, uint32_t child, uint32_t parent)
{
    tt::KeepErrno keep_errno;
    if (tt_proc_start(pid) != start) return false;
    hb_msg m = {}; m.op = HB_WINASK; m.handle = child; m.access = parent;
    hb_msg r; int fd;
    int err = call(pid, m, -1, &r, &fd);
    if (fd >= 0) close(fd);
    return !err && tt_proc_alive(pid, start);
}
int tt_hbroker_window_embed_via(pid_t pid, uint32_t child, uint32_t parent, uint32_t via) { return window_embed(pid, child, parent, via); }

tt_object *tt_hbroker_kmt_fetch(pid_t pid, uint64_t expected_start, uint32_t is_global, uint32_t handle,
                                uint32_t want_kind, uint64_t prefix_hash, const char *canon_name)
{
    tt::KeepErrno keep_errno;
    if (pid <= 0 || pid == getpid() || !expected_start || tt_proc_start(pid) != expected_start) return nullptr;
    hb_msg m = {};
    m.op = HB_KMT;
    m.flags = is_global ? 1u : 0u;
    m.handle = handle;
    m.access = want_kind;
    m.e.a = prefix_hash;
    if (canon_name && canon_name[0]) {
        if (strlen(canon_name) >= sizeof m.path) return nullptr;
        snprintf(m.path, sizeof m.path, "%s", canon_name);
    }
    hb_msg r = {};
    int rfd = -1;
    if (call(pid, m, -1, &r, &rfd) != 0 || rfd < 0) {
        if (rfd >= 0) close(rfd);
        if (r.path[0]) tt_object_sd_discard(r.path);
        return nullptr;
    }
    r.path[sizeof(r.path) - 1] = 0;
    tt_object *o = tt_kmt_nt_bundle_import(rfd, r.flags); /* takes ownership of rfd */
    if (r.path[0]) {
        if (o) tt_object_sd_import(o, r.path);
        else tt_object_sd_discard(r.path);
    }
    return o;
}
