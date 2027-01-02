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
 * handle closes, also by the end of its process (job::life); TerminateJobObject terminates them all.
 * Resource limits are recorded, not enforced.
 * A named job is found by other processes, but members and limits are each process's own (MULTI-4).
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "prefix_tools.h"
#include "util/byte_lock.h"
#include "util/handle_rights.h"
#include "util/oa_probe.h"
#include "util/wow64_mirror.h"
#include "util/runtime_exe.h"
#include "util/ascii.h"
#include "util/try_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/fiber_tls.h"
#include "nls.h"
#include "nt_io.h"
#include "console_session.h"
#include "proclist.h"
#include "remote_thread.h"
#include "proc_page.h"
#include "display.h"
#include "fingerprint.h"
#include "util/clock_sync.h"
#include "util/fd_io.h"
#include "util/fd_pass.h"
#include "util/flock_ns.h"
#include "util/filetime.h"
#include "util/keep_errno.h"
#include "util/keep_last_error.h"
#include "util/readlink_str.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/run_dir.h"
#include "util/sd_tail.h"
#include "util/unflocked_mmap.h"
#include "thread_times.h"
#include "util/sa_copy.h"
#include "util/share_hold.h"
#include <unordered_set>
#include "util/win_id.h"
#include "util/wow64_out.h"
#include "util/named_object.h"
#include "util/proc_id.h"
#include "util/proc_numbers.h"
extern uint64_t tt_proclist_create_time_ft(DWORD pid);
bool tt_proc_ours(void);   /* hbroker.cpp */
uint64_t tt_proc_start(pid_t pid);
bool tt_proc_alive(pid_t pid, uint64_t start);
bool tt_hbroker_job_ask(pid_t holder, uint32_t id, uint32_t op, uint32_t arg, int fd, void *io, size_t n, uint32_t *st = nullptr, int *life = nullptr);
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <limits.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/futex.h>
#include <unistd.h>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>
#include <algorithm>

#ifndef P_PIDFD
#define P_PIDFD 3
#endif

extern char **environ;
extern char **tt_env;
extern int tt_env_n;
extern pthread_mutex_t tt_env_lock;

/* behind the tt_spawn_shared of the page: FILETIMEs and 100 ns, written by whoever knows them. The creation time is
 * taken once, right before the child starts: /proc has the start in clock ticks only, up to 10 ms early. */
namespace {
struct tt_spawn_times { uint64_t created, main_created, main_ended, main_kernel, main_user, affinity /* the process mask it inherits, 0: all */; };
/* and for one that waits until it is in its jobs: 1: their only holder is its creator, which ends them with its own end; the creator's page */
struct tt_spawn_creator { uint32_t holds_job; int32_t page_fd; };
/* SNU-4: CreateProcess PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY / CHILD_PROCESS_POLICY carried to child's proc_mitigation[]. */
struct tt_spawn_mitigation { uint64_t mit[2]; uint32_t child_policy, has_mit; };
/* Pre-start CONTEXT_XSTATE YMM upper halves (256 bytes: YMM0H..YMM15H; first 128 bytes used on i386). */
struct tt_spawn_xstate { uint32_t has_ymm, pad; uint8_t ymm[256]; };
/* Dynamic overflow slots in the spawn page for >4 nested jobs (indices 4..4+cap-1); further slots spill to a shared file. */
struct tt_spawn_job_ext { uint32_t cap, off, pad1, pad2; };
struct tt_job_slot { uint32_t owner, id; };
static_assert(sizeof(tt_spawn_times) == 48 && sizeof(tt_spawn_creator) == 8 && sizeof(tt_spawn_mitigation) == 24 &&
              sizeof(tt_spawn_xstate) == 264 && sizeof(tt_spawn_job_ext) == 16 && sizeof(tt_job_slot) == 8 &&
              sizeof(tt_spawn_shared) % 8 == 0,
              "tt_spawn_times: one layout for both runtimes");
tt_spawn_times *spawn_times(tt_spawn_shared *sh)
{
    return sh && sh->cmdline_off >= sizeof *sh + sizeof(tt_spawn_times) ? (tt_spawn_times *)(sh + 1) : nullptr;
}
tt_spawn_creator *spawn_creator(tt_spawn_shared *sh)
{
    return sh && sh->cmdline_off >= sizeof *sh + sizeof(tt_spawn_times) + sizeof(tt_spawn_creator) ? (tt_spawn_creator *)(spawn_times(sh) + 1) : nullptr;
}
tt_spawn_mitigation *spawn_mitigation(tt_spawn_shared *sh)
{
    return sh && sh->cmdline_off >= sizeof *sh + sizeof(tt_spawn_times) + sizeof(tt_spawn_creator) + sizeof(tt_spawn_mitigation)
           ? (tt_spawn_mitigation *)(spawn_creator(sh) + 1) : nullptr;
}
tt_spawn_xstate *spawn_xstate(tt_spawn_shared *sh)
{
    constexpr size_t need = sizeof(tt_spawn_shared) + sizeof(tt_spawn_times) + sizeof(tt_spawn_creator) + sizeof(tt_spawn_mitigation) + sizeof(tt_spawn_xstate);
    return sh && sh->cmdline_off >= need ? (tt_spawn_xstate *)(spawn_mitigation(sh) + 1) : nullptr;
}
tt_spawn_job_ext *spawn_job_ext(tt_spawn_shared *sh)
{
    constexpr size_t need = sizeof(tt_spawn_shared) + sizeof(tt_spawn_times) + sizeof(tt_spawn_creator) + sizeof(tt_spawn_mitigation) + sizeof(tt_spawn_xstate) + sizeof(tt_spawn_job_ext);
    return sh && sh->cmdline_off >= need ? (tt_spawn_job_ext *)(spawn_xstate(sh) + 1) : nullptr;
}
const tt_spawn_job_ext *spawn_job_ext(const tt_spawn_shared *sh)
{
    return spawn_job_ext(const_cast<tt_spawn_shared *>(sh));
}
}

tt_spawn_shared *tt_spawn_info;
static size_t spawn_info_mapped;
/* tt_spawn_shared.flags, 4 bits: which bit the child's priority class (Win32 value) is; 0: a parent that does not say */
static constexpr int SPAWN_CLASS_SHIFT = 20;
void tt_hbroker_forget(pid_t pid);   /* hbroker.cpp */
static uint32_t initial_ppid; static uint64_t initial_ppid_start;   /* who started us, and its start time */
static uint64_t parent_start;   /* the creator's (tt_spawn_info->parent_pid's) start time: its identity with its pid */
/* PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: the process a child is created as if by (pseudo handle -1: us, *pid 0) */
static NTSTATUS parent_attr_pid(HANDLE parent, DWORD *pid)
{
    *pid = 0;
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(parent, TT_OBJ_PROCESS, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x0080u /* PROCESS_CREATE_PROCESS */)) return (NTSTATUS)0xC0000022;   /* STATUS_ACCESS_DENIED */
    if (r && r->u.process.pid != getpid()) *pid = (DWORD)r->u.process.pid;
    return 0;
}
/* who we report as our parent (InheritedFromUniqueProcessId); trust decisions use tt_spawn_info->parent_pid, the creator */
static int8_t g_top_ppid_init = 0;
static uint32_t g_top_ppid = 0;
static WINAPI __attribute__((noinline, cold)) uint32_t top_ppid_init_cold(void)
{
    static const uint32_t top = [] {
        /* the shell's explorer.exe is nobody's child, as on Windows, whoever started it (services.cpp spawn_service_host; bug:
         * the starter's id when that was listed first, else 0) */
        if (getenv("TITANIA_SERVICE_LOCKFD")) return 0u;
        uint32_t pp = initial_ppid ? initial_ppid : (uint32_t)getppid();
        return tt_process_scope(pp) != TT_SCOPE_NONE ? pp : 0u;
    }();
    __atomic_store_n(&g_top_ppid, top, __ATOMIC_RELAXED);
    __atomic_store_n(&g_top_ppid_init, 1, __ATOMIC_RELEASE);
    return top;
}
uint32_t tt_parent_pid(void)
{
    if (tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_PARENT_ATTR)) return tt_spawn_info->attr_ppid;
    if (tt_spawn_info && tt_spawn_info->parent_pid) return tt_spawn_info->parent_pid;
    /* a session-0 process no CreateProcess started: a service host the SCM ran (services.cpp spawn_service_host), on
     * Windows services.exe's child, never the program whose call started it (rev-829: svchost.exe listed as the game's) */
    if (tt_session0) return 0;
    /* a top-level process: the process that started us only while a program can open it (a Titania process, or a host
     * one proclist.cpp shows on purpose), else none, as under Proton. Bug: the id of a hidden host process sent a walk up
     * InheritedFromUniqueProcessId into a failing OpenProcess (THE FINALS, ARC Raiders: crash on the NULL result) */
    /* computed once: immutable like Windows' InheritedFromUniqueProcessId, and no syscalls on later calls */
    if (__builtin_expect(__atomic_load_n(&g_top_ppid_init, __ATOMIC_ACQUIRE), 1))
        return __atomic_load_n(&g_top_ppid, __ATOMIC_RELAXED);
    return top_ppid_init_cold();
}
uint32_t tt_host_parent_pid(uint64_t *start)
{
    if (!initial_ppid_start || (tt_spawn_info && tt_spawn_info->parent_pid)) { *start = 0; return 0; }
    *start = initial_ppid_start;
    return initial_ppid;
}
extern "C" void tt_crt_inherit_fds(const BYTE *blob, size_t size);
extern "C" void tt_file_set_mode_extra(tt_object *o, DWORD extra);   /* file.cpp */
int tt_anticheat_launcher(const char *unix_exe);   /* src/anticheat.cpp: 2 = Easy Anti-Cheat's EOS bootstrapper */
static bool need_crt_fds;   /* the C runtime descriptor table is restored after the inherited handles */
constexpr uint32_t SPAWN_MAGIC = 0x54545350;   /* "PSTT" */
constexpr DWORD STILL_ACTIVE_ = 259;

namespace {
typedef std::u16string ws;
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
ws Wu(const char *s) { WCHAR *w = tt_u2w(s, -1); if (!w) return ws(); ws r((const char16_t *)w); free(w); return r; }
long futex(uint32_t *a, int op, uint32_t v, const struct timespec *ts = NULL) { return syscall(SYS_futex, a, op, v, ts, NULL, 0); }   /* shared (not PRIVATE): crosses processes */
int pidfd_open(pid_t pid) { return (int)syscall(SYS_pidfd_open, pid, 0); }
int pidfd_kill(int fd, int sig) { return (int)syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0); }
}

/* ================================================================== child side */

static void monitor_start(void);
static bool monitor_add(tt_object *o);
static void monitor_add_thread(tt_object *t);
static bool rthread_watch(tt_object *t);
void tt_spawn_note_times(const tt_object *o, uint64_t create_ft, uint64_t kernel_100ns, uint64_t user_100ns);
static void process_finish(tt_object *o, bool from_monitor);
bool tt_rthread_ended(tt_object *t, DWORD *code);
DWORD tt_rthread_tid(tt_object *t);
extern tt_object *tt_thread_object_by_id(DWORD tid);
extern DWORD tt_thread_id(tt_thread *t);
static bool jobs_all_open(const tt_object *o);
/* test hook (TITANIA_TEST_HOOKS=1): TITANIA_TEST_LOOK_DELAY ms between the look at what a child publishes and the look whether
 * it lives, where a loaded machine preempts: the child gets on and ends in between */
struct TestEnvInt { int8_t ready; int val; };
static WINAPI __attribute__((noinline, cold)) int test_ms_load_cold(TestEnvInt *c, const char *var)
{
    const char *v = getenv("TITANIA_TEST_HOOKS") ? getenv(var) : nullptr;
    int ms = v ? atoi(v) : 0;
    __atomic_store_n(&c->val, ms, __ATOMIC_RELAXED);
    __atomic_store_n(&c->ready, 1, __ATOMIC_RELEASE);
    return ms;
}
static inline int test_ms_cached(TestEnvInt *c, const char *var)
{
    if (__builtin_expect(__atomic_load_n(&c->ready, __ATOMIC_ACQUIRE) != 0, 1))
        return __atomic_load_n(&c->val, __ATOMIC_RELAXED);
    return test_ms_load_cold(c, var);
}
static WINAPI __attribute__((noinline, cold)) void test_usleep_cold(int ms) { usleep((useconds_t)ms * 1000); }
static WINAPI __attribute__((noinline, cold)) pid_t test_getppid_cold(void) { return getppid(); }
static void test_look_delay(void)
{
    static TestEnvInt c;
    int ms = test_ms_cached(&c, "TITANIA_TEST_LOOK_DELAY");
    if (__builtin_expect(ms, 0)) { timespec t = { ms / 1000, (ms % 1000) * 1000000L }; while (nanosleep(&t, &t) && errno == EINTR) { } }   /* (the child's end interrupts it) */
}
/* the same: TITANIA_TEST_JOB_JOIN_DELAY ms before CreateProcess puts the new process into its jobs, TITANIA_TEST_JOB_END_DELAY ms
 * between the look at a job's members and their end */
static void test_job_join_delay(void) { static TestEnvInt c; int ms = test_ms_cached(&c, "TITANIA_TEST_JOB_JOIN_DELAY"); if (__builtin_expect(ms, 0)) test_usleep_cold(ms); }
static void test_job_end_delay(void) { static TestEnvInt c; int ms = test_ms_cached(&c, "TITANIA_TEST_JOB_END_DELAY"); if (__builtin_expect(ms, 0)) test_usleep_cold(ms); }
/* ... _JOB_CLOSE_DELAY ms between the two proofs of a holder that CloseHandle takes back; _JOB_PUT_PARENT: as if the number of a process that
 * goes into another process's job were our creator's by now */
static void test_job_close_delay(void) { static TestEnvInt c; int ms = test_ms_cached(&c, "TITANIA_TEST_JOB_CLOSE_DELAY"); if (__builtin_expect(ms, 0)) test_usleep_cold(ms); }
static pid_t test_job_put_pid(pid_t pid) { static TestEnvInt c; int on = test_ms_cached(&c, "TITANIA_TEST_JOB_PUT_PARENT"); return __builtin_expect(on, 0) ? test_getppid_cold() : pid; }
/* poll() on a pidfd with EINTR retry and monotonic deadline recomputation: returns true ONLY when
 * poll() reported revents > 0 (never treats -1 / EINTR as readable). */
static bool pidfd_readable(int pfd, int timeout_ms)
{
    if (pfd < 0) return false;
    return tt_poll_fd_eintr(pfd, POLLIN, timeout_ms > 0 ? timeout_ms : 0) > 0;
}
static uint8_t probe_pid_wow64(pid_t pid)
{
    if (pid <= 0) return 0;
    if (pid == getpid()) return TT_64 ? 1 : 2;
    char path[64]; snprintf(path, sizeof path, "/proc/%d/exe", (int)pid);
    unsigned char hdr[5] = {};
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n;
    do { n = read(fd, hdr, 5); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n != 5) return 0;
    return hdr[4] == 1 /* ELFCLASS32 */ ? 2 : 1;
}
static uint8_t probe_pe_wow64(const std::string &path)
{
    if (path.empty()) return 0;
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return 0;
    uint8_t dos[64] = {};
    ssize_t n;
    do { n = read(fd, dos, sizeof dos); } while (n < 0 && errno == EINTR);
    if (n < 64 || dos[0] != 'M' || dos[1] != 'Z') { close(fd); return 0; }
    uint32_t pe_off = 0;
    memcpy(&pe_off, dos + 60, 4);
    uint8_t pe[6] = {};
    if ((int32_t)pe_off > 0) do { n = pread(fd, pe, sizeof pe, (off_t)pe_off); } while (n < 0 && errno == EINTR);
    else n = -1;
    close(fd);
    if (n != 6 || pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0 || pe[3] != 0) return 0;
    uint16_t mach = 0;
    memcpy(&mach, pe + 4, 2);
    return mach == 0x014Cu ? 2 : mach == 0x8664u ? 1 : 0;
}
/* The process objects of this process (not those of itself): a process has one object, however often it is opened, as on
 * Windows. (Bug: each OpenProcess of another process made its own, which stayed, with its descriptor, until that process
 * ended: a program that polls another one ran out of descriptors.) No reference: an object leaves the list when it goes */
extern void tt_share_before_kill(pid_t pid, uint64_t start);   /* share.cpp */
namespace {
std::vector<tt_object *> process_objects;   /* process_objects_lock */
pthread_mutex_t process_objects_lock = PTHREAD_MUTEX_INITIALIZER;
struct proc_times_rec {
    uint64_t create_ft = 0;
    uint64_t exit_ft = 0;
    uint64_t kernel_100ns = 0;
    uint64_t user_100ns = 0;
    uint64_t start = 0;    /* tt_proc_start's; 0: not known */
    tt_exit_ref exit;      /* of a process we did not create, or when it is asked for */
};
pthread_mutex_t proc_times_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const tt_object *, proc_times_rec> proc_times_map;
static proc_times_rec *proc_times_get_or_add_locked(const tt_object *o)
{
    auto it = proc_times_map.find(o);
    if (it == proc_times_map.end()) {
        if (!tt::try_hash_insert_probe(proc_times_map)) return nullptr;
        it = proc_times_map.emplace(o, proc_times_rec{}).first;
    }
    return &it->second;
}

bool read_pid_stat_times(pid_t pid, uint64_t *ut_100ns, uint64_t *kt_100ns, uint64_t *create_ft, DWORD tid = 0 /* one thread */, uint64_t *start = nullptr)
{
    char path[64];
    if (tid) snprintf(path, sizeof path, "/proc/%d/task/%u/stat", (int)pid, (unsigned)tid);
    else snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[1024];
    ssize_t n = tt_read_some_fd(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    const char *p = strrchr(buf, ')');
    if (!p || !p[1]) return false;
    unsigned long long ut = 0, st = 0, start_ticks = 0;
    if (sscanf(p + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu %*d %*d %*d %*d %*d %*d %llu",
               &ut, &st, &start_ticks) != 3)
        return false;
    if (start) *start = start_ticks + 2;
    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    if (ut_100ns) *ut_100ns = ut * 10000000ull / (unsigned long long)hz;
    if (kt_100ns) *kt_100ns = st * 10000000ull / (unsigned long long)hz;
    if (create_ft) {
        uint64_t ft = tid ? 0 : ::tt_proclist_create_time_ft((DWORD)pid);
        *create_ft = ft ? ft : (tt_boot_filetime_100ns() + start_ticks * 10000000ull / (unsigned long long)hz);
    }
    return true;
}

/* what processes used. A process's numbers in /proc and in rusage hold those of its children that have ended and were reaped */
struct job_usage {
    enum { USER, KERNEL, FAULTS, READS, WRITES, OTHERS, READ_BYTES, WRITE_BYTES, OTHER_BYTES, PEAK /* of one process */, N };
    uint64_t v[N] = {}, now = 0;   /* now: its memory */
    void add(const job_usage &u) { for (int i = 0; i < PEAK; i++) v[i] += u.v[i]; v[PEAK] = std::max(v[PEAK], u.v[PEAK]); now += u.now; }
    void io(pid_t pid)
    {
        static constexpr std::string_view names[] = { "rchar:", "wchar:", "syscr:", "syscw:" };
        long long n[4];
        read("io", pid, names, 4, n);
        v[READ_BYTES] = (uint64_t)n[0]; v[WRITE_BYTES] = (uint64_t)n[1]; v[READS] = (uint64_t)n[2]; v[WRITES] = (uint64_t)n[3];
    }
    void memory(pid_t pid)
    {
        static constexpr std::string_view names[] = { "VmHWM:", "VmRSS:" };
        long long n[2];
        read("status", pid, names, 2, n);
        v[PEAK] = (uint64_t)n[0] << 10; now = (uint64_t)n[1] << 10;
    }
    void stat(pid_t pid)
    {
        char path[32], buf[1024];
        snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
        const int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
        const ssize_t n = fd < 0 ? -1 : tt_read_some_fd(fd, buf, sizeof buf - 1);
        if (fd >= 0) close(fd);
        unsigned long long f[4], ut, kt, cut, ckt;
        buf[n > 0 ? n : 0] = 0;
        const char *p = strrchr(buf, ')');
        if (!p || sscanf(p + 1, " %*c %*d %*d %*d %*d %*d %*u %llu %llu %llu %llu %llu %llu %llu %llu", f, f + 1, f + 2, f + 3, &ut, &kt, &cut, &ckt) != 8) return;
        const uint64_t tick = 10000000ull / (uint64_t)std::max(sysconf(_SC_CLK_TCK), 1l);
        v[USER] = (ut + cut) * tick; v[KERNEL] = (kt + ckt) * tick; v[FAULTS] = f[0] + f[1] + f[2] + f[3];
    }
    void times(const rusage &r)
    {
        v[USER] = (uint64_t)r.ru_utime.tv_sec * 10000000u + (uint64_t)r.ru_utime.tv_usec * 10u;
        v[KERNEL] = (uint64_t)r.ru_stime.tv_sec * 10000000u + (uint64_t)r.ru_stime.tv_usec * 10u;
        v[FAULTS] = (uint64_t)(r.ru_minflt + r.ru_majflt);
        v[PEAK] = (uint64_t)r.ru_maxrss << 10;
    }
    static void read(const char *file, pid_t pid, const std::string_view *names, int n, long long *out)
    {
        char path[32];
        snprintf(path, sizeof path, "/proc/%d/%s", (int)pid, file);
        const int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
        tt_proc_numbers(fd, names, n, out);
        if (fd >= 0) close(fd);
        for (int i = 0; i < n; i++) if (out[i] < 0) out[i] = 0;
    }
};
tt_object *process_object(pid_t pid)
{
    tt_object *o = tt_object_new(TT_OBJ_PROCESS);   /* NULL: out of memory */
    if (o) {
        o->u.process.pid = pid;
        o->u.process.pidfd = -1;
        uint64_t cft = 0, ut = 0, kt = 0, start = 0;
        if (!read_pid_stat_times(pid, &ut, &kt, &cft, 0, &start)) cft = tt_now_ft100();
        tt::SysvScopedLock lk(proc_times_lock);
        if (proc_times_rec *rec = proc_times_get_or_add_locked(o))
            *rec = { cft, 0, kt, ut, tt_proc_ours() ? start : 0, nullptr };
    }
    return o;
}
/* where the process's exit code is (util/exit_code.h), kept from now on; NULL: not a process of the prefix, or too old */
tt_exit_ref exit_code_at(const tt_object *o)
{
    uint64_t start;
    {
        tt::SysvScopedLock lk(proc_times_lock);
        auto it = proc_times_map.find(o);
        if (it == proc_times_map.end()) return nullptr;
        if (it->second.exit) return it->second.exit;
        start = it->second.start;
    }
    tt_exit_ref e = o->u.process.host ? nullptr : tt_proclist_exit_code((DWORD)o->u.process.pid, start);
    if (e) {
        tt::SysvScopedLock lk(proc_times_lock);
        if (auto it = proc_times_map.find(o); it != proc_times_map.end()) it->second.exit = e;
    }
    return e;
}
/* the process and the thread (0: the process itself) that o, one of another process, stands for, with its page; false: it has none */
struct sd_place { tt_exit_ref page; DWORD pid, tid; uint64_t start; };
bool sd_place_of(tt_object *o, sd_place *w)
{
    const bool thread = o->type == TT_OBJ_THREAD;
    const tt_object *p = thread ? o->u.thread.proc : o->type == TT_OBJ_PROCESS ? o : nullptr;
    if (!p || p->u.process.host) return false;
    {
        tt::SysvScopedLock lk(proc_times_lock);
        auto it = proc_times_map.find(p);
        if (it == proc_times_map.end() || !it->second.start) return false;
        w->start = it->second.start;
        w->page = it->second.exit;
    }
    if (!w->page && !(w->page = exit_code_at(p))) return false;
    w->pid = (DWORD)p->u.process.pid;
    w->tid = thread ? tt_rthread_tid(o) : 0;
    return w->tid || !thread;
}
void exit_code_keep(const tt_object *o, tt_exit_ref e)
{
    tt::SysvScopedLock lk(proc_times_lock);
    if (auto it = proc_times_map.find(o); it != proc_times_map.end()) it->second.exit = std::move(e);
}
/* its start as tt_proc_start has it, 0: not known */
uint64_t process_start(const tt_object *o)
{
    tt::SysvScopedLock lk(proc_times_lock);
    auto it = proc_times_map.find(o);
    return it == proc_times_map.end() ? 0 : it->second.start;
}
/* ends the process with code; when another end came first its code stays. by_job: as a member of a job that ends */
void end_process(tt_object *o, uint32_t code, bool by_job = false)
{
    tt_spawn_shared *sh = o->u.process.shared;
    if (o->u.process.pidfd < 0 || __atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) return;
    const tt_exit_ref e = exit_code_at(o);
    if (by_job && e) tt_exit_by_job(e);   /* (first: a program it is just creating looks when it is gone) */
    const bool first = !e || tt_exit_claim(e.get(), code);
    if (sh && (!first || !tt_spawn_claim_exit(sh, code))) return;   /* (it is on its way out: it saves its registry) */
    tt_share_before_kill(o->u.process.pid, process_start(o));
    pidfd_kill(o->u.process.pidfd, SIGKILL);
}
/* once everything about it is set: from here on find_process gives it to other threads (bug: they got a host process's before `host` was set) */
void process_object_list(tt_object *o)
{
    tt::SysvScopedLock l(process_objects_lock);
    if (tt::try_vec_grow(process_objects, process_objects.size() + 1u))
        process_objects.push_back(o);
}
bool running(const tt_object *o) { return !__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE) && o->u.process.pidfd >= 0 && !pidfd_readable(o->u.process.pidfd, 0); }
/* the object of the running process pid (ended: of the one that had it, while a handle of ours is open) with a reference, or NULL */
tt_object *find_process(DWORD pid, bool ended)
{
    tt::SysvScopedLock l(process_objects_lock);   /* (an object on its way out waits for this lock before it closes anything) */
    for (size_t i = process_objects.size(); i-- > 0; ) {
        tt_object *o = process_objects[i];
        if ((DWORD)o->u.process.pid != pid || (ended ? !__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) : !running(o))) continue;
        int n = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        while (n > 0 && !__atomic_compare_exchange_n(&o->refs, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
        if (n > 0) return o;
    }
    return nullptr;
}
}
/* when CreateProcess made this process or a child of ours that runs (FILETIME), 0: not known */
uint64_t tt_spawn_created_ft(DWORD pid)
{
    tt::Ref o(pid == (DWORD)getpid() ? nullptr : find_process(pid, false));
    tt_spawn_times *ts = spawn_times(pid == (DWORD)getpid() ? tt_spawn_info : o ? o->u.process.shared : nullptr);
    return ts ? ts->created : 0;
}
bool tt_spawn_is_relative(DWORD pid)
{
    extern bool tt_proc_alive(pid_t pid, uint64_t start);   /* hbroker.cpp */
    if (tt_spawn_info && pid == tt_spawn_info->parent_pid && (tt_proc_proven(parent_start) ? tt_proc_alive((pid_t)pid, parent_start) : parent_start && getppid() == (pid_t)pid)) return true;
    tt::SysvScopedLock l(process_objects_lock);
    for (tt_object *o : process_objects)
        if ((DWORD)o->u.process.pid == pid && o->u.process.shared && running(o)) return true;
    return false;
}
bool tt_spawn_signal_child(DWORD pid, int sig)
{
    tt::Ref o(find_process(pid, false));
    return o && o->u.process.shared && !pidfd_kill(o->u.process.pidfd, sig);
}
/* handles crossing a process boundary (inheritance, DuplicateHandle through the broker): an
 * object as a record plus an fd (a key: its path), and back. Threads, ports and the like stay home. */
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
static constexpr uint32_t TT_INH_HFLAGS_PRESENT = 1u << 26;

void tt_std_handle_adopt(int i, HANDLE h);   /* file.cpp */
void tt_pipe_shared(tt_object *o);           /* pipe.cpp */
void tt_sock_mark_shared(tt_object *o);      /* ws2_32_sock.cpp */
DWORD tt_hbroker_job(pid_t holder, uint32_t id, pid_t child, uint32_t flags, uint32_t *out, int *life = nullptr);   /* hbroker.cpp */
int tt_iocp_export(tt_object *o);         /* iocp.cpp */
tt_object *tt_iocp_import(int fd);
static bool job_export_state(const void *data, uint64_t *a, uint64_t *b, int *fd_out);
static tt_object *job_import_state(uint64_t a, uint64_t b, int fd, int life);
/* set around a CreateProcess that a system process does on Windows (a service, a COM server, WMI, BITS): in none of our jobs */
__thread bool tt_spawn_no_job;
namespace msi { extern tt::FiberVal<int> ca_depth; }   /* msi_package.cpp */
static constexpr uint32_t JOB_EXPORT_FD = 0x80000000u, JOB_EXPORT_LIFE = 0x40000000u;   /* with 'J': the descriptor is the state; the state and the life pipe */
extern bool tt_object_sd_export(tt_object *o, std::string *out);
extern bool tt_object_sd_export(tt_object *o, std::string *out, size_t room);
extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
extern void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
extern void tt_object_sd_import(tt_object *o, const char *b64);
extern void tt_object_sd_discard(const char *s);
extern void tt_file_map_track(tt_object *o, int fd, DWORD prot);
extern uint64_t tt_console_obj_export_meta(const tt_object *o);
extern tt_object *tt_console_obj_import_meta(uint32_t kind, int fd, uint64_t meta);

struct proc_shfd_ent { const tt_object *o; int fd; };
static std::vector<proc_shfd_ent> proc_shared_fds;   /* under process_objects_lock */
static int proc_shared_fd_get(const tt_object *o)
{
    tt::SysvScopedLock l(process_objects_lock);
    for (const auto &e : proc_shared_fds) if (e.o == o) return e.fd;
    return -1;
}
static void proc_shared_fd_put(const tt_object *o, int fd)
{
    if (!o || fd < 0) return;
    bool stored = false;
    {
        tt::SysvScopedLock l(process_objects_lock);
        if (tt::try_vec_grow(proc_shared_fds, proc_shared_fds.size() + 1u)) {
            proc_shared_fds.push_back({ o, fd });
            stored = true;
        }
    }
    if (!stored) close(fd);
}
static void proc_shared_fd_drop(const tt_object *o)
{
    int fd = -1;
    {
        tt::SysvScopedLock l(process_objects_lock);
        for (size_t i = 0; i < proc_shared_fds.size(); i++) {
            if (proc_shared_fds[i].o == o) {
                fd = proc_shared_fds[i].fd;
                proc_shared_fds[i] = proc_shared_fds.back();
                proc_shared_fds.pop_back();
                break;
            }
        }
    }
    if (fd >= 0) close(fd);
}
static int fdn_bundle(const int *fds, int n)
{
    if (n <= 0 || n > TT_FD_PASS_MAX) return -1;
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv)) return -1;
    char b = (char)('0' + n);
    struct iovec iov = { &b, 1 };
    ssize_t r = tt_send_fds(sv[0], &iov, 1, fds, n, MSG_NOSIGNAL);
    close(sv[0]);
    if (r != 1) { close(sv[1]); return -1; }
    return sv[1];
}
static int fdn_unbundle(int sock, int *out, int max_n)
{
    char b = 0;
    struct iovec iov = { &b, 1 };
    int got = 0;
    ssize_t r = tt_recv_fds(sock, &iov, 1, out, max_n, &got, MSG_DONTWAIT);
    close(sock);
    if (r != 1 || got != (int)(b - '0') || got <= 0) {
        for (int i = 0; i < got; i++) close(out[i]);
        return 0;
    }
    return got;
}
static int fd2_bundle(int fd0, int fd1) { int fds[2] = { fd0, fd1 }; return fdn_bundle(fds, 2); }
static bool fd2_unbundle(int sock, int *fd0, int *fd1)
{
    int fds[2] = { -1, -1 };
    if (fdn_unbundle(sock, fds, 2) != 2) return false;
    *fd0 = fds[0]; *fd1 = fds[1];
    return true;
}
constexpr uint8_t TT_PORT_ELSEWHERE = 0x80u;   /* tt_object::port_flags (iocp.cpp): another process has a handle to the file object too */
/* *fd_out is -2 on false when the object could be exported but its fd not copied (out of descriptors) */
static bool object_export_obj(HANDLE h, DWORD rights, tt_object *o, tt_inherit_entry *e, int *fd_out, std::string *path)
{
    *e = tt_inherit_entry();
    e->handle = (uint32_t)(uintptr_t)h; e->type = (uint32_t)o->type;
    e->pad = rights;   /* granted access (sections): a read-only handle stays read-only */
    int src = -1;
    switch (o->type) {
    case TT_OBJ_FILE: {
        uint8_t pf = __atomic_fetch_or(&o->port_flags, TT_PORT_ELSEWHERE, __ATOMIC_ACQ_REL) & 3u;
        e->flags = (o->u.file.overlapped ? 1 : 0) | (o->u.file.append ? 2 : 0) | ((uint32_t)pf << 22);
        e->a = o->u.file.access;
        extern bool tt_pipe_inherit_info(tt_object *o, int *fd, std::string *path, uint32_t *flags);
        if (o->u.file.pipe) {   /* named pipe end: a waiting server instance passes its listening socket */
            uint32_t pflags = 0;
            if (!tt_pipe_inherit_info(o, &src, path, &pflags)) return false;
            e->flags |= pflags;
            if (pflags & 64) { *fd_out = export_dup(src); close(src); if (*fd_out < 0) *fd_out = -2; return *fd_out >= 0; }
            break;
        }
        extern bool tt_mailslot_any(void);
        if (o->u.file.fd < 0 && tt_mailslot_any()) {
            extern bool tt_mailslot_export(tt_object *o, int *fd, std::string *path, uint32_t *flags);
            uint32_t mflags = 0;
            if (!tt_mailslot_export(o, &src, path, &mflags)) return false;
            e->flags |= 32u | mflags;
            *fd_out = export_dup(src);
            close(src);
            if (*fd_out < 0) { *fd_out = -2; return false; }
            return true;
        }
        src = o->u.file.fd;
        e->flags |= (uint32_t)o->u.file.link << 16;   /* the receiver's deletes and renames act on the link too */
        extern uint64_t tt_pipe_anon_export(tt_object *o);
        e->b = tt_pipe_anon_export(o);   /* PIPE_NOWAIT and the size of an anonymous pipe */
        if (o->u.file.is_dir) e->flags |= (1u << 18);
        if (o->u.file.unbuffered) e->flags |= (1u << 19);
        if (o->u.file.delete_on_close) e->flags |= (1u << 20);
        if (o->u.file.posix_delete) e->flags |= (1u << 21);
        extern DWORD tt_file_mode_extra(tt_object *o);   /* file.cpp: FILE_WRITE_THROUGH 2 .. FILE_SYNCHRONOUS_IO_ALERT 0x10 in bits 27-30 */
        e->flags |= (tt_file_mode_extra(o) & 0x1Eu) << 26;
        if (src >= 0 && src <= 2 && !o->u.file.path && isatty(src)) e->flags |= (uint32_t)(src + 1) << 25;   /* a console's std handle */
        if (o->u.file.sock) {
            extern uint32_t tt_sock_export_state(tt_object *o);
            e->flags |= 0x80000000u;
            e->b = tt_sock_export_state(o);
        }
        { tt::Malloc<char> fp(tt_file_path_dup(o)); if (fp) *path = fp.get(); }
        if (path->empty() && src >= 0) {
            struct stat fst;
            if (!fstat(src, &fst)) {
                if ((S_ISFIFO(fst.st_mode) || S_ISSOCK(fst.st_mode) || o->u.file.sock) && tt_object_sd_export(o, path))
                    e->flags |= (1u << 24);
                if (S_ISSOCK(fst.st_mode) && !(e->flags & 0x80000000u)) {
                    e->flags |= 0x80000000u;
                    e->b = o->u.file.overlapped ? 1u : 17u;
                }
            }
        }
        extern bool tt_share_info(tt_object *o, uint8_t *acc, uint8_t *deny);
        extern uint64_t tt_share_export(tt_object *o);
        uint8_t acc, deny;   /* the receiver registers the open's share state too (share.cpp) */
        if (tt_share_info(o, &acc, &deny)) {
            e->flags |= 0x8000u | (uint32_t)acc << 8 | (uint32_t)deny << 11;
            if (!o->u.file.link) e->b = tt_share_export(o);   /* DELR-3/SHR-R5: shared FILE_OBJECT id (0x8000u is never a pipe) */
        }
        break;
    }
    case TT_OBJ_MAPPING: {
        /* a SEC_RESERVE section: the receiver's views all committed, this process's from now on too (kernel32_vm.cpp) */
        e->a = o->u.mapping.size; e->b = o->u.mapping.prot & ~0x4000000u;
        tt_memory_section_shared(o->u.mapping.rsec);
        if (o->u.mapping.held && !o->name_released) {   /* a file-backed named section: the file and a hold of its own (shobj.cpp) */
            int b = tt_named_section_bundle(o->u.mapping.fd, o->u.mapping.hold);
            if (b < 0) { *fd_out = -2; return false; }
            e->flags |= 0x20u; *fd_out = export_dup(b); close(b);
            if (*fd_out < 0) { *fd_out = -2; return false; }
            if (tt_object_sd_export(o, path)) e->flags |= 0x40u;
            return true;
        }
        if (tt_object_sd_export(o, path)) e->flags |= 0x40u;
        src = o->u.mapping.fd;
        break;
    }
    case TT_OBJ_EVENT: case TT_OBJ_MUTEX: case TT_OBJ_SEMAPHORE: case TT_OBJ_TIMER: {
        tt_obj_lock(o);
        errno = 0;
        bool ok = tt_shobj_promote(o);
        int perr = errno;
        tt_obj_unlock(o);
        if (ok) src = o->sh->fd;
        else if (perr == EMFILE || perr == ENFILE || perr == ENOMEM) { *fd_out = -2; return false; }
        break;
    }
    case TT_OBJ_PROCESS: {
        if (!__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE) && o->u.process.pidfd >= 0 && pidfd_readable(o->u.process.pidfd, 0))
            process_finish(o, false);
        tt_obj_lock(o);
        bool exited = o->u.process.exited;
        DWORD status = o->u.process.status;
        pid_t pid = o->u.process.pid;
        pid_t ppid = o->u.process.ppid;
        uint8_t wow64 = __atomic_load_n(&o->u.process.wow64, __ATOMIC_ACQUIRE);
        bool host = o->u.process.host;
        if (o->u.process.image) *path = o->u.process.image;
        tt_obj_unlock(o);
        uint32_t extra_flags = 0;
        /* a running process crosses as its pidfd (flag 16), bundled with shared_fd (flag 32) when it's our child */
        if (!exited) {
            int pfd = o->u.process.pidfd;
            int tmp_pfd = -1;
            if (pfd < 0) {
                tmp_pfd = pidfd_open(pid);
                if (tmp_pfd < 0) { *fd_out = -2; return false; }
                pfd = tmp_pfd;
            }
            int shfd = proc_shared_fd_get(o);
            if (shfd >= 0) {
                int b = fd2_bundle(pfd, shfd);
                if (b >= 0) {
                    *fd_out = export_dup(b);
                    close(b);
                    extra_flags |= 32u;
                } else {
                    *fd_out = export_dup(pfd);
                }
            } else {
                *fd_out = export_dup(pfd);
            }
            if (tmp_pfd >= 0) close(tmp_pfd);
            if (*fd_out < 0) { *fd_out = -2; return false; }
        }
        std::string sd_b64;
        if (tt_object_sd_export(o, &sd_b64, path->size() < 900 ? 1000 - path->size() : 0)) {
            if (path->size() + 4 + sd_b64.size() >= 1020) path->clear();   /* the image's name goes, not the protection */
            *path += "\nSD:";
            *path += sd_b64;
            extra_flags |= 64u;
        }
        e->a = (uint64_t)(uint32_t)pid;
        e->b = ((uint64_t)(uint32_t)status << 32) | (uint64_t)(uint32_t)ppid;
        e->flags = (exited ? 1u : 16u) | (wow64 == 2 ? 2u : wow64 == 1 ? 4u : 0u) | (host ? 8u : 0u) | extra_flags;
        return true;
    }
    case TT_OBJ_THREAD: {
        pid_t pid = 0;
        DWORD tid = 0, code = 0;
        uint16_t machine = TT_64 ? 0x8664u : 0x14Cu;
        bool ended = false;
        if (o->u.thread.t) {
            tt_thread *th = o->u.thread.t;
            pid = getpid();
            tid = tt_thread_id(th);
            ended = __atomic_load_n(&th->finished, __ATOMIC_ACQUIRE);
            if (ended) code = th->exit_code;
            else {
                int pfd = pidfd_open(pid);
                if (pfd < 0) { *fd_out = -2; return false; }
                *fd_out = pfd < 3 ? export_dup(pfd) : pfd;
                if (pfd < 3) close(pfd);
                if (*fd_out < 0) { *fd_out = -2; return false; }
            }
        } else if (tt_object *p = o->u.thread.proc) {
            pid = p->u.process.pid;
            tid = tt_rthread_tid(o);
            ended = tt_rthread_ended(o, &code);
            machine = o->u.thread.machine;
            if (!machine) {
                uint8_t w = __atomic_load_n(&p->u.process.wow64, __ATOMIC_ACQUIRE);
                if (w == 2) machine = 0x14Cu;
                else if (w == 1) machine = 0x8664u;
                else if (p->u.process.shared && p->u.process.shared->ctx_machine) machine = (uint16_t)p->u.process.shared->ctx_machine;
                else machine = TT_64 ? 0x8664u : 0x14Cu;
            }
            if (!ended) {
                if (p->u.process.pidfd < 0 || pidfd_readable(p->u.process.pidfd, 0)) {
                    if (p->u.process.pidfd >= 0 && !__atomic_load_n(&p->u.process.exited, __ATOMIC_ACQUIRE))
                        process_finish(p, false);
                    ended = true;
                    code = p->u.process.status;
                } else {
                    *fd_out = export_dup(p->u.process.pidfd);
                    if (*fd_out < 0) { *fd_out = -2; return false; }
                }
            }
        } else {
            return false;
        }
        uint32_t sd_flag = tt_object_sd_export(o, path) ? 64u : 0u;
        e->a = ((uint64_t)tid << 32) | (uint64_t)(uint32_t)pid;
        e->b = ((uint64_t)code << 32) | (uint64_t)machine;
        e->flags = (ended ? 1u : 0u) | (*fd_out >= 0 ? 16u : 0u) | sd_flag;
        return true;
    }
    case TT_OBJ_KEY: {   /* no fd: the key's path (registry.cpp), the registry is the prefix's */
        extern bool tt_key_export(tt_object *o, std::string *path, uint32_t *flags, int *view);
        int view;
        if (!tt_key_export(o, path, &e->flags, &view) || path->size() >= 1000) { path->clear(); return false; }
        e->a = (uint64_t)view;
        return true;
    }
    case TT_OBJ_IOCP: {
        const int pfd = tt_iocp_export(o);
        *fd_out = pfd >= 0 ? export_dup(pfd) : -1;
        if (*fd_out < 0) { *fd_out = -2; return false; }
        if (tt_object_sd_export(o, path)) e->flags |= 0x40u;
        return true;
    }
    case TT_OBJ_CUSTOM:
        if (o->u.custom.kind == 'J') {
            int jfd = -1;
            const bool ok = job_export_state(o->u.custom.data, &e->a, &e->b, &jfd);
            *fd_out = ok ? export_dup(jfd) : -1;
            if (jfd >= 0) close(jfd);
            if (*fd_out < 0) { *fd_out = -2; return false; }   /* (a holder the others do not see: they would end its members) */
            e->flags = (uint32_t)'J' | JOB_EXPORT_FD | JOB_EXPORT_LIFE;
            tt_object_sd_export(o, path);
            return true;
        }
        if (o->u.custom.kind == 'K') {
            extern int tt_token_export_fd(void *tok_ptr, uint32_t *size_out, tt_object *obj);
            uint32_t sz = 0;
            int tfd = tt_token_export_fd(o->u.custom.data, &sz, o);
            if (tfd < 0) { if (tfd == -2) *fd_out = -2; return false; }
            int dfd = export_dup(tfd);
            close(tfd);
            if (dfd < 0) { *fd_out = -2; return false; }
            e->flags = (uint32_t)'K';
            e->a = (uint64_t)sz;
            *fd_out = dfd;
            return true;
        }
        if (o->u.custom.kind == TT_KMT_NT_KIND) {
            int bfd = -1;
            uint32_t bflags = 0;
            if (!tt_kmt_nt_bundle_export(o, &bfd, &bflags)) {
                if (bfd == -2) *fd_out = -2;
                return false;
            }
            int dfd = export_dup(bfd);
            close(bfd);
            if (dfd < 0) { *fd_out = -2; return false; }
            e->flags = (uint32_t)TT_KMT_NT_KIND;
            e->a = (uint64_t)bflags;
            if (tt_object_sd_export(o, path)) e->b = 1;
            *fd_out = dfd;
            return true;
        }
        if (o->u.custom.kind == 0x50535353 /* PSS_SNAP_KIND */) {
            extern int tt_pss_export_fd(const tt_object *o);
            int pfd = tt_pss_export_fd(o);
            if (pfd < 0) return false;
            int dfd = export_dup(pfd);
            close(pfd);
            if (dfd < 0) { *fd_out = -2; return false; }
            e->type = TT_OBJ_FILE;
            e->flags = 0;
            e->a = 0x001F01FFu;
            *fd_out = dfd;
            return true;
        }
        if (o->u.custom.kind == TT_CSB_KIND || o->u.custom.kind == TT_CIB_KIND ||
            o->u.custom.kind == TT_CONDRV_IN_KIND || o->u.custom.kind == TT_CONDRV_OUT_KIND ||
            o->u.custom.kind == TT_CONDRV_SRV_KIND) {
            e->flags = (uint32_t)o->u.custom.kind;
            e->a = o->u.custom.kind == TT_CSB_KIND ? tt_console_obj_export_meta(o) : 0;
            if (o->u.custom.kind != TT_CONDRV_SRV_KIND) {
                int cfd = tt_console_obj_export_fd(o);
                if (cfd < 0) return false;
                if (o->u.custom.kind == TT_CSB_KIND) {
                    extern int tt_console_obj_export_alt_fd(tt_object *o);
                    int afd = tt_console_obj_export_alt_fd(o);
                    if (afd >= 0) {
                        int bfd = fd2_bundle(cfd, afd);
                        close(cfd); close(afd);
                        if (bfd < 0) { *fd_out = -2; return false; }
                        cfd = bfd;
                        e->b |= 2u;
                    }
                }
                int dfd = export_dup(cfd);
                close(cfd);
                if (dfd < 0) { *fd_out = -2; return false; }
                *fd_out = dfd;
            }
            if (tt_object_sd_export(o, path)) e->b |= 1u;
            return true;
        }
        return false;
    default: return false;
    }
    if (src < 0) {
        if (!path->empty()) { tt_object_sd_discard(path->c_str()); path->clear(); }
        return false;
    }
    /* a named object or section: the receiver's own hold on the name (shobj.cpp) */
    bool named = o->type == TT_OBJ_MAPPING ? o->name && !o->name_released && !o->u.mapping.held
                                           : o->sh && __atomic_load_n(&o->sh->path, __ATOMIC_ACQUIRE);
    int held = -1;
    if (named) { extern int tt_ns_hold(int fd); held = tt_ns_hold(src); }
    *fd_out = export_dup(held >= 0 ? held : src);   /* our own copy: the object may go away meanwhile */
    if (held >= 0) close(held);
    if (*fd_out < 0) {
        if (!path->empty()) { tt_object_sd_discard(path->c_str()); path->clear(); }
        *fd_out = -2;
    }
    return *fd_out >= 0;
}
bool tt_object_export_ref(HANDLE h, tt_inherit_entry *e, int *fd_out, std::string *path, tt_object **out_obj, uint8_t *flags_out = nullptr)
{
    tt::KeepErrno keep_errno;
    *fd_out = -1; path->clear();
    if (out_obj) *out_obj = nullptr;
    if (flags_out) *flags_out = 0;
    DWORD rights = 0;
    tt::Ref o(flags_out ? tt_handle_get_rights_flags(h, 0, &rights, flags_out)
                        : tt_handle_get_ms(h, 0, &rights));
    if (!o) return false;
    if (!object_export_obj(h, rights, o.get(), e, fd_out, path)) return false;
    if (out_obj) *out_obj = o.release();
    return true;
}
bool tt_object_export(HANDLE h, tt_inherit_entry *e, int *fd_out, std::string *path)
{
    return tt_object_export_ref(h, e, fd_out, path, nullptr, nullptr);
}
static void *spawn_eos_mmap(size_t n, int fd)
{
#ifdef __x86_64__
    extern bool tt_anticheat_eos_game(void);
    if (tt_anticheat_eos_game()) return (void *)syscall(SYS_mmap, (void *)nullptr, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)0);
#endif
    return mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
}
/* takes the fd */
tt_object *tt_object_import(const tt_inherit_entry *e, int fd, const char *path)
{
    tt_object *o = NULL;
    switch (e->type) {
    case TT_OBJ_FILE:
        if (fd < 0) break;
        if (e->flags & 16) {   /* named pipe end */
            extern tt_object *tt_pipe_inherited(int fd, const char *path, uint32_t flags, bool overlapped);
            o = tt_pipe_inherited(fd, path, e->flags, e->flags & 1);
            if (o) {
                o->u.file.access = e->pad ? (e->pad & ~0x00800000u) : (DWORD)e->a;
                uint8_t pf = (uint8_t)((e->flags >> 22) & 3u);
                __atomic_or_fetch(&o->port_flags, (uint8_t)(pf | TT_PORT_ELSEWHERE), __ATOMIC_RELEASE);
            }
            break;
        }
        if ((e->flags & 48u) == 32u) {   /* mailslot handle */
            extern tt_object *tt_mailslot_import(int fd, const char *path, uint32_t flags, DWORD access);
            DWORD acc = e->pad ? (e->pad & ~0x00800000u) : (DWORD)e->a;
            o = tt_mailslot_import(fd, path, e->flags, acc);
            fd = -1;   /* tt_mailslot_import always takes ownership of fd */
            if (o) {
                uint8_t pf = (uint8_t)((e->flags >> 22) & 3u);
                __atomic_or_fetch(&o->port_flags, (uint8_t)(pf | TT_PORT_ELSEWHERE), __ATOMIC_RELEASE);
            }
            break;
        }
        {
        char *pdup = (!(e->flags & (1u << 24)) && path) ? strdup(path) : nullptr;
        if (!(e->flags & (1u << 24)) && path && !pdup) break;   /* (the fd closes below) */
        o = tt_object_new(TT_OBJ_FILE);
        if (!o) { free(pdup); break; }   /* (the fd closes below) */
        /* A console's input or output stays that here: the descriptors 0 to 2 say which it is, and a terminal is open for
         * both (bug: ReadConsole and GetConsoleMode took an inherited standard input for output) */
        if (const int s = (int)((e->flags >> 25) & 3) - 1; s >= 0) {
            struct stat a, b;
            if (isatty(s) && !fstat(s, &a) && !fstat(fd, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino) { close(fd); fd = s; }
        }
        o->u.file.fd = fd;
        o->u.file.access = e->pad ? (e->pad & ~0x00800000u) : (DWORD)e->a;
        o->u.file.overlapped = e->flags & 1; o->u.file.append = (e->flags & 2) != 0;
        { uint8_t pf = (uint8_t)((e->flags >> 22) & 3u); __atomic_or_fetch(&o->port_flags, (uint8_t)(pf | TT_PORT_ELSEWHERE), __ATOMIC_RELEASE); }
        o->u.file.link = (uint8_t)((e->flags >> 16) & 3);
        if (e->b && !(e->flags & (0x8000u | 0x80000000u))) { extern void tt_pipe_anon_import(tt_object *o, uint64_t state); tt_pipe_anon_import(o, e->b); }
        o->u.file.is_dir = (e->flags & (1u << 18)) != 0;
        o->u.file.unbuffered = (e->flags & (1u << 19)) != 0;
        o->u.file.delete_on_close = (e->flags & (1u << 20)) != 0;
        o->u.file.posix_delete = (e->flags & (1u << 21)) != 0;
        tt_file_set_mode_extra(o, (e->flags >> 26) & 0x1Eu);
        if ((e->flags & (1u << 24)) && path && *path) tt_object_sd_import(o, path);
        else if (pdup) o->u.file.path = pdup;
        if (e->flags & 0x8000u) { extern void tt_share_adopt_ex(tt_object *o, uint8_t acc, uint8_t deny, uint64_t obj_id); tt_share_adopt_ex(o, (e->flags >> 8) & 7, (e->flags >> 11) & 7, e->b); }
        if (e->flags & 0x80000000u) { extern void tt_sock_import_state(tt_object *o, uint32_t state); tt_sock_import_state(o, (uint32_t)e->b); }
        }
        break;
    case TT_OBJ_MAPPING:
        if (fd < 0) break;
        if (e->flags & 0x20u) {   /* a file-backed named section: the file and our hold (tt_named_section_bundle) */
            int data, hold, slot;
            if (!tt_named_section_unbundle(fd, &data, &hold, &slot)) { if (path && *path) tt_object_sd_discard(path); return NULL; }   /* (took the fd) */
            o = tt_object_new(TT_OBJ_MAPPING);
            if (!o) { tt_named_section_unhold(hold, slot, NULL); close(hold); close(data); if (path && *path) tt_object_sd_discard(path); return NULL; }   /* as the object's destroy */
            o->u.mapping.fd = data; o->u.mapping.size = e->a; o->u.mapping.prot = (DWORD)e->b;
            o->u.mapping.hold = hold; o->u.mapping.slot = slot; o->u.mapping.held = true;
            tt_file_map_track(o, data, o->u.mapping.prot);
        } else {
            o = tt_object_new(TT_OBJ_MAPPING);
            if (!o) break;
            o->u.mapping.fd = fd; o->u.mapping.size = e->a; o->u.mapping.prot = (DWORD)e->b;
            if (o->u.mapping.prot & (0x800000u /* SEC_FILE */ | 0x1000000u /* SEC_IMAGE */))
                tt_file_map_track(o, fd, o->u.mapping.prot);
        }
        if ((e->flags & 0x40u) && path && *path)
            tt_object_sd_import(o, path);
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
        pid_t pid = (pid_t)(uint32_t)e->a;
        pid_t ppid = (pid_t)(uint32_t)e->b;
        DWORD status = (DWORD)(e->b >> 32);
        uint8_t wow64 = (e->flags & 2u) ? 2 : (e->flags & 4u) ? 1 : 0;
        std::string img_str, sd_str;
        if (path && *path) {
            if (e->flags & 64u) {
                const char *sep = strstr(path, "\nSD:");
                if (sep) { img_str.assign(path, (size_t)(sep - path)); sd_str = sep + 4; }
                else img_str = path;
            } else img_str = path;
        }
        int shfd = -1;
        if ((e->flags & 32u) && fd >= 0) {
            int pfd_u = -1, sfd_u = -1;
            bool uok = fd2_unbundle(fd, &pfd_u, &sfd_u);
            fd = -1;
            if (!uok) break;
            fd = pfd_u; shfd = sfd_u;
        }
        if (pid == getpid() && !(e->flags & 1u) && !((e->flags & 16u) && fd >= 0 && pidfd_readable(fd, 0))) {   /* (not one that had our pid and has ended meanwhile) */
            if (fd >= 0) { close(fd); fd = -1; }
            if (shfd >= 0) { close(shfd); shfd = -1; }
            o = tt_object_new(TT_OBJ_PROCESS);
            if (!o) break;
            o->u.process.pid = getpid();
            o->u.process.ppid = (pid_t)tt_parent_pid();
            o->u.process.pidfd = pidfd_open(getpid());
            o->u.process.status = STILL_ACTIVE_;
            o->u.process.wow64 = TT_64 ? 1 : 2;
            if (!sd_str.empty()) tt_object_sd_import(o, sd_str.c_str());
            break;
        }
        if (e->flags & 1u) {
            if (fd >= 0) { close(fd); fd = -1; }
            if (shfd >= 0) { close(shfd); shfd = -1; }
            /* Already-exited process handle: preserve signaled state, exit code, ppid, host, image, and WOW64 bit */
            o = process_object(pid);
            if (!o) break;
            o->u.process.ppid = ppid;
            o->u.process.pidfd = -1;
            o->u.process.status = status;
            o->u.process.exited = true;
            o->u.process.wow64 = wow64;
            o->u.process.host = (e->flags & 8u) != 0;
            if (!img_str.empty()) {
                o->u.process.image = strdup(img_str.c_str());
                if (!o->u.process.image) { tt_object_release(o); o = nullptr; break; }
            }
            if (!sd_str.empty()) tt_object_sd_import(o, sd_str.c_str());
            process_object_list(o);
            break;
        }
        if (!(e->flags & 16u) || fd < 0) {
            if (fd >= 0) { close(fd); fd = -1; }
            if (shfd >= 0) { close(shfd); shfd = -1; }
            break;
        }
        int pfd = fd;
        fd = -1;
        if (!pidfd_readable(pfd, 0) && (o = find_process((DWORD)pid, false))) {
            close(pfd);
            if (shfd >= 0) close(shfd);
            if (!sd_str.empty()) tt_object_sd_import(o, sd_str.c_str());
            break;
        }
        o = process_object(pid);
        if (!o) { close(pfd); if (shfd >= 0) close(shfd); break; }
        o->u.process.pidfd = pfd; o->u.process.status = STILL_ACTIVE_;
        o->u.process.ppid = ppid;
        o->u.process.host = (e->flags & 8u) != 0;
        if (!img_str.empty()) {
            o->u.process.image = strdup(img_str.c_str());
            if (!o->u.process.image) {
                if (shfd >= 0) close(shfd);
                tt_object_release(o);
                o = nullptr;
                break;
            }
        }
        if (shfd >= 0) {
            struct stat sst;
            tt_spawn_shared sh_hdr;
            static_assert(sizeof(sh_hdr.size) <= sizeof(size_t));
            if (!fstat(shfd, &sst) && sst.st_size >= (off_t)sizeof(tt_spawn_shared) &&
                tt_pread_all(shfd, &sh_hdr, sizeof sh_hdr, 0) &&
                sh_hdr.magic == SPAWN_MAGIC && sh_hdr.size >= sizeof(tt_spawn_shared) &&
                (uint64_t)sh_hdr.size <= (uint64_t)sst.st_size) {
                void *sm = spawn_eos_mmap((size_t)sh_hdr.size, shfd);
                if (sm != MAP_FAILED) {
                    o->u.process.shared = (tt_spawn_shared *)sm;
                    proc_shared_fd_put(o, shfd);
                    shfd = -1;
                }
            }
            if (shfd >= 0) close(shfd);
        }
        if (!wow64 && !pidfd_readable(pfd, 0)) {
            uint8_t w = probe_pid_wow64(pid);
            if (w && !pidfd_readable(pfd, 0)) wow64 = w;
        }
        o->u.process.wow64 = wow64;
        if (!sd_str.empty()) tt_object_sd_import(o, sd_str.c_str());
        exit_code_at(o);   /* (kept: its file goes with it) */
        process_object_list(o);
        monitor_add(o);
        break;
    }
    case TT_OBJ_THREAD: {
        pid_t pid = (pid_t)(uint32_t)e->a;
        DWORD tid = (DWORD)(e->a >> 32);
        uint16_t machine = (uint16_t)(e->b & 0xFFFFu);
        DWORD code = (DWORD)(e->b >> 32);
        bool ended = (e->flags & 1u) != 0;
        bool has_fd = (e->flags & 16u) != 0 && fd >= 0;
        if (!machine) machine = TT_64 ? 0x8664u : 0x14Cu;
        if (!pid) break;
        if (pid == getpid() && !ended && !(has_fd && pidfd_readable(fd, 0))) {
            if (fd >= 0) { close(fd); fd = -1; }
            o = tt_thread_object_by_id(tid);
            if (!o) ended = true;
        }
        if (!o && ended) {
            if (fd >= 0) { close(fd); fd = -1; }
            tt_object *po = pid != getpid() ? find_process((DWORD)pid, false) : nullptr;
            if (!po) {
                po = process_object(pid);
                if (po) {
                    po->u.process.status = code;
                    __atomic_store_n(&po->u.process.exited, pid != getpid(), __ATOMIC_RELEASE);
                    po->u.process.wow64 = machine == 0x14Cu ? 2 : 1;
                }
            }
            if (po) {
                o = tt_object_new(TT_OBJ_THREAD);
                if (!o) tt_object_release(po);
                else {
                    o->u.thread.proc = po;
                    o->u.thread.tid = tid;
                    o->u.thread.byid = true;
                    o->u.thread.machine = machine;
                    o->u.thread.ended = true;
                    o->u.thread.exit_code = code;
                    o->u.thread.end_fd = -1;
                }
            }
        } else if (!o && has_fd) {
            int pfd = fd;
            fd = -1;
            if (pidfd_readable(pfd, 0)) {
                close(pfd);
                tt_object *po = process_object(pid);
                if (po) {
                    po->u.process.status = code;
                    __atomic_store_n(&po->u.process.exited, true, __ATOMIC_RELEASE);
                    po->u.process.wow64 = machine == 0x14Cu ? 2 : 1;
                    o = tt_object_new(TT_OBJ_THREAD);
                    if (!o) tt_object_release(po);
                    else {
                        o->u.thread.proc = po;
                        o->u.thread.tid = tid;
                        o->u.thread.byid = true;
                        o->u.thread.machine = machine;
                        o->u.thread.ended = true;
                        o->u.thread.exit_code = code;
                        o->u.thread.end_fd = -1;
                    }
                }
            } else {
                tt_object *po = find_process((DWORD)pid, false);
                if (po) {
                    close(pfd);
                } else {
                    po = process_object(pid);
                    if (!po) {
                        close(pfd);
                    } else {
                        po->u.process.pidfd = pfd;
                        po->u.process.status = STILL_ACTIVE_;
                        po->u.process.wow64 = machine == 0x14Cu ? 2 : machine == 0x8664u ? 1 : 0;
                        process_object_list(po);
                        monitor_add(po);
                    }
                }
                if (po) {
                    o = tt_object_new(TT_OBJ_THREAD);
                    if (!o) tt_object_release(po);
                    else {
                        o->u.thread.proc = po;
                        o->u.thread.tid = tid;
                        o->u.thread.byid = true;
                        o->u.thread.machine = machine;
                        o->u.thread.end_fd = -1;
                        if (tid && !rthread_watch(o)) { tt_object_release(o); o = NULL; }
                    }
                }
            }
        }
        if (o && (e->flags & 64u) && path && *path)
            tt_object_sd_import(o, path);
        break;
    }
    case TT_OBJ_IOCP: {
        if (fd < 0) break;
        o = tt_iocp_import(fd);
        fd = -1;
        if (o && (e->flags & 0x40u) && path && *path)
            tt_object_sd_import(o, path);
        break;
    }
    case TT_OBJ_CUSTOM:
        if ((e->flags & ~(JOB_EXPORT_FD | JOB_EXPORT_LIFE)) == (uint32_t)'J') {
            int jfd = (e->flags & JOB_EXPORT_FD) ? fd : -1, life = -1;
            if (jfd < 0 && fd >= 0) close(fd);
            fd = -1;
            if ((e->flags & JOB_EXPORT_LIFE) && !fd2_unbundle(jfd, &jfd, &life)) break;
            o = job_import_state(e->a, e->b, jfd, life);
            if (o && path && *path)
                tt_object_sd_import(o, path);
        } else if (e->flags == (uint32_t)'K') {
            extern tt_object *tt_token_import_fd(int fd, uint32_t size);
            o = tt_token_import_fd(fd, (uint32_t)e->a);
            fd = -1;
        } else if (e->flags == (uint32_t)TT_KMT_NT_KIND) {
            o = tt_kmt_nt_bundle_import(fd, (uint32_t)e->a);
            fd = -1;
            if (o && e->b && path && *path) tt_object_sd_import(o, path);
        } else if (e->flags == (uint32_t)TT_CSB_KIND || e->flags == (uint32_t)TT_CIB_KIND ||
                   e->flags == (uint32_t)TT_CONDRV_IN_KIND || e->flags == (uint32_t)TT_CONDRV_OUT_KIND ||
                   e->flags == (uint32_t)TT_CONDRV_SRV_KIND) {
            if (e->flags == (uint32_t)TT_CSB_KIND && (e->b & 2u)) {
                int sfd = -1, afd = -1;
                if (fd2_unbundle(fd, &sfd, &afd)) {
                    extern tt_object *tt_console_obj_import_alt(int sfd, int afd, uint64_t meta);
                    o = tt_console_obj_import_alt(sfd, afd, e->a);
                }
                fd = -1;
            } else {
                o = tt_console_obj_import_meta(e->flags, fd, e->a);
                fd = -1;
            }
            if (o && (e->b & 1u) && path && *path) tt_object_sd_import(o, path);
        }
        break;
    }
    if (!o && fd >= 0) close(fd);
    if (!o && path && *path) tt_object_sd_discard(path);
    return o;
}

/* The integrity level of each child we started, recorded at CreateProcess from the token we gave it (review 145
 * follow-up): the handle broker serves a request from one of our children with the lower of the level it claims
 * and this one, so a sandboxed child (Chromium's renderer) cannot claim more than it was started with. Keyed by pid
 * and start time (a reused pid is not the child). Not a boundary beyond our own children (see hbroker.cpp). */
namespace {
struct child_il_entry { uint64_t start; DWORD il; };
std::unordered_map<pid_t, child_il_entry> child_ils;
size_t child_il_next_prune = 256;
pthread_mutex_t child_il_lock = PTHREAD_MUTEX_INITIALIZER;
}
/* (called with child_il_lock held since before posix_spawn: the broker's lookup of a child that asks at once waits for
 * the record, review 168 L3) */
static void child_il_record_locked(pid_t pid, DWORD il)
{
    extern uint64_t tt_proc_start(pid_t pid);
    uint64_t start = tt_proc_start(pid);
    if (child_ils.size() >= child_il_next_prune) {
        for (auto it = child_ils.begin(); it != child_ils.end(); ) {
            if (it->first != pid && (!it->second.start || tt_proc_start(it->first) != it->second.start))
                it = child_ils.erase(it);
            else
                ++it;
        }
        size_t sz = child_ils.size();
        child_il_next_prune = sz < 128 ? 256 : (sz <= SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
    }
    auto it = child_ils.find(pid);
    if (it != child_ils.end()) it->second = child_il_entry{ start, il };
    else if (tt::try_hash_insert_probe(child_ils)) child_ils.emplace(pid, child_il_entry{ start, il });
}
static void child_il_forget(pid_t pid)
{
    extern uint64_t tt_proc_start(pid_t pid);
    uint64_t start = 0;
    {
        tt::SysvScopedLock l(child_il_lock);
        auto it = child_ils.find(pid);
        if (it == child_ils.end()) return;
        start = it->second.start;
    }
    if (start && tt_proc_start(pid) == start) return;
    tt::SysvScopedLock l(child_il_lock);
    auto it = child_ils.find(pid);
    if (it != child_ils.end() && it->second.start == start)
        child_ils.erase(it);
}
/* the level recorded for pid when it is a child of ours (still the same process); false: not one */
bool tt_spawn_child_il(pid_t pid, DWORD *il)
{
    extern uint64_t tt_proc_start(pid_t pid);
    uint64_t start = 0; bool have = false;
    {
        tt::SysvScopedLock l(child_il_lock);
        auto it = child_ils.find(pid);
        if (it != child_ils.end()) { *il = it->second.il; start = it->second.start; have = true; }
    }
    return have && start && tt_proc_start(pid) == start;
}

static int creator_page = -1;  /* tt_spawn_creator, until the start wait is over */
static int spawn_imp_fd = -1;  /* spawn memfd, kept until the start wait ends for dynamic impersonation token blobs */
static int main_end_fd = -1;   /* the end pipe of our primary thread (TT_SPAWN_MAIN_THREAD) */
static int g_pcon_in_fd = -1, g_pcon_out_fd = -1;
int tt_pcon_in_fd(void) { return __atomic_load_n(&g_pcon_in_fd, __ATOMIC_ACQUIRE); }
int tt_pcon_out_fd(void) { return __atomic_load_n(&g_pcon_out_fd, __ATOMIC_ACQUIRE); }
static bool spawn_read_startup_ext_fds(int *in_fd_out, int *out_fd_out);
static bool main_shared(void) { return tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_MAIN_THREAD); }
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
    extern uint64_t tt_proc_start(pid_t pid);
    initial_ppid = (uint32_t)getppid();
    const char *fd_s = getenv("TITANIA_SPAWN_FD");
    if (!fd_s) { initial_ppid_start = tt_proc_start((pid_t)initial_ppid); return; }
    int fd = atoi(fd_s);
    const char *ino_s = strchr(fd_s, ':');
    unsigned long long ino = ino_s ? strtoull(ino_s + 1, NULL, 10) : 0;
    struct stat st;
    if (!ino_s) {
        /* the old form "<fd>" (a parent from an older runtime, e.g. a running game across a package upgrade): accepted
         * only when the descriptor is the page CreateProcess makes; else said once, not silently a top-level start
         * (review 88 L2) */
        char lp[64];
        snprintf(lp, sizeof lp, "/proc/self/fd/%d", fd);
        std::string tgt;
        if (tt_readlink_str(lp, tgt) && tgt.compare(0, 21, "/memfd:titania-spawn ") == 0 && !fstat(fd, &st)) { ino = (unsigned long long)st.st_ino; ino_s = fd_s; }
        else tt_log("TITANIA_SPAWN_FD=%s names no CreateProcess page (no inode): ignored, the program starts on its own\n", fd_s);
    }
    { extern void tt_unix_env_unset(const char *name); tt_unix_env_unset("TITANIA_SPAWN_FD"); }   /* not for our own children */
    /* "<fd>:<inode of the page>": only the page CreateProcess made for this process. A program that starts a
     * process itself with the environment it was started with (the EOS anti-cheat bootstrapper: fork + execve
     * with /proc/self/environ, which unsetenv does not change) passes the variable on; whatever is at that
     * descriptor number there is not ours (bug: it was mapped and closed) */
    if (!ino_s || fstat(fd, &st) || (unsigned long long)st.st_ino != ino || st.st_size < (off_t)sizeof(tt_spawn_shared)) return;
    tt_spawn_shared sh_hdr;
    static_assert(sizeof(sh_hdr.size) <= sizeof(size_t));
    if (!tt_pread_all(fd, &sh_hdr, sizeof sh_hdr, 0) ||
        sh_hdr.magic != SPAWN_MAGIC || sh_hdr.size < sizeof(tt_spawn_shared) ||
        (uint64_t)sh_hdr.size > (uint64_t)st.st_size) {
        close(fd);
        return;
    }
    void *m = spawn_eos_mmap((size_t)sh_hdr.size, fd);
    if (m == MAP_FAILED) { close(fd); return; }
    tt_spawn_info = (tt_spawn_shared *)m;
    spawn_info_mapped = (size_t)sh_hdr.size;
    if (const uint32_t c = tt_spawn_info->flags >> SPAWN_CLASS_SHIFT & 15u; c && c != 5 /* NORMAL */) {   /* before anyone can ask for it */
        uint8_t d[24] = {}; const uint32_t v = 1u << c; memcpy(d, &v, 4);
        tt_proc_page_info(tt_proc_page_self(), true, 18, d, ~0u);
    }
    if (const tt_spawn_mitigation *sm = spawn_mitigation(tt_spawn_info); sm && sm->has_mit) {
        extern void tt_mitigation_adopt(uint64_t mit0, uint64_t mit1, uint32_t child_policy);
        tt_mitigation_adopt(sm->mit[0], sm->mit[1], sm->child_policy);
    }
    if (tt_peb && __atomic_load_n(&tt_spawn_info->job_n, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_or((uint32_t *)(tt_peb + PEB_CrossProcessFlags), PEB_CPF_IN_JOB, __ATOMIC_RELEASE);
#if !TT_64
        tt_peb64_or_u32(PEB64_CrossProcessFlags, PEB_CPF_IN_JOB);
#endif
    }
    tt_elevated = (tt_spawn_info->flags & TT_SPAWN_ELEVATED) != 0;   /* the parent's token (or Explorer's filtered one) in either mode */
    /* Adopt CreateProcessAsUser's primary token before tt_hbroker_start() opens the broker socket, so early
     * cross-process requests (e.g. a sibling's TT_VM_PINFO) see the token's real integrity level immediately. */
    if ((tt_spawn_info->flags & TT_SPAWN_HAS_TOKEN) && tt_spawn_info->token_size &&
        (uint64_t)tt_spawn_info->token_off + tt_spawn_info->token_size <= tt_spawn_info->size)
        tt_token_adopt((const uint8_t *)m + tt_spawn_info->token_off, tt_spawn_info->token_size, false);
    if (tt_spawn_info->flags & TT_SPAWN_CTRL_C_OFF) tt_ctrl_c_set_ignored(true);
    if (tt_spawn_info->flags & TT_SPAWN_SESSION0) tt_session0_enter();
    need_crt_fds = tt_spawn_info->size >= sizeof(tt_spawn_shared) && tt_spawn_info->reserved2_size;

    TT_TRACE("started by CreateProcess: %u inherited handles\n", tt_spawn_info->inherit_count);
    /* inherited handles, at the values the parent used, before anything else allocates one */
    const tt_inherit_entry *e = (const tt_inherit_entry *)((const BYTE *)m + tt_spawn_info->inherit_off);
    /* the C runtime's inherited descriptors need their numbers: inherited handles that arrived there move up */
    const BYTE *crt = need_crt_fds ? (const BYTE *)m + tt_spawn_info->reserved2_off : NULL;
    int crt_count = 0;
    if (crt && tt_spawn_info->reserved2_size >= sizeof(int)) {
        memcpy(&crt_count, crt, sizeof crt_count);
        size_t body = tt_spawn_info->reserved2_size - sizeof(int);
        size_t hsz = sizeof(HANDLE);
        if (crt_count > 0 && (size_t)crt_count <= body) {
            size_t rem = body - (size_t)crt_count;
            if (rem == (size_t)crt_count * 8u) hsz = 8u;
            else if (rem == (size_t)crt_count * 4u) hsz = 4u;
            else if (rem / sizeof(HANDLE) < (size_t)crt_count && rem / (sizeof(HANDLE) == 8u ? 4u : 8u) >= (size_t)crt_count)
                hsz = (sizeof(HANDLE) == 8u ? 4u : 8u);
        }
        if (crt_count < 0 || (size_t)crt_count > body || (body - (size_t)crt_count) / hsz < (size_t)crt_count) crt_count = 0;
    }
    parent_start = tt_proc_start((pid_t)tt_spawn_info->parent_pid);
    /* its pid is another's by now: that one is younger than us; without a /proc of ours nobody knows who is younger (util/proc_id.h) */
    if (!tt_proc_ours()) { if (getppid() != (pid_t)tt_spawn_info->parent_pid) parent_start = 0; }
    else if (uint64_t own = tt_proc_start(getpid()); own && parent_start > own) parent_start = 0;
    if (main_shared()) {
        /* the end pipe of the primary thread: above the C runtime's descriptor numbers, within the first 64 (growing
         * the descriptor table of a process with threads waits for an RCU grace period: 5 ms on every start) */
        int efd = tt_spawn_info->main_end_fd;
        if (efd >= 3) { main_end_fd = fcntl(efd, F_DUPFD_CLOEXEC, crt_count > 16 ? crt_count : 16); close(efd); }
        const tt_spawn_creator *cr = spawn_creator(tt_spawn_info);
        if (cr && cr->page_fd >= 3) { creator_page = fcntl(cr->page_fd, F_DUPFD_CLOEXEC, crt_count > 16 ? crt_count : 16); close(cr->page_fd); }
    }
    if ((tt_spawn_info->flags & TT_SPAWN_HAS_TOKEN) && tt_spawn_info->imp_cap) {
        int min_fd = crt_count > 16 ? crt_count : 16;
        spawn_imp_fd = fcntl(fd, F_DUPFD_CLOEXEC, min_fd);
        if (spawn_imp_fd < 0) {
            fcntl(fd, F_SETFD, FD_CLOEXEC);
            spawn_imp_fd = fd;
            fd = -1;
        }
    }
    if (fd >= 0) close(fd);
    {
        int pin = -1, pout = -1;
        if (spawn_read_startup_ext_fds(&pin, &pout)) {
            int min_fd = crt_count > 16 ? crt_count : 16;
            if (pin >= 3) { __atomic_store_n(&g_pcon_in_fd, fcntl(pin, F_DUPFD_CLOEXEC, min_fd), __ATOMIC_RELEASE); close(pin); }
            if (pout >= 3) { __atomic_store_n(&g_pcon_out_fd, fcntl(pout, F_DUPFD_CLOEXEC, min_fd), __ATOMIC_RELEASE); close(pout); }
        }
    }
    for (uint32_t i = 0; tt_spawn_info->inherit_off && i < tt_spawn_info->inherit_count; i++, e++) {
        DWORD hflags = (e->type & TT_INH_HFLAGS_PRESENT) ? ((e->type >> 24) & 3u) : 1u;
        tt_inherit_entry ec = *e;
        ec.type &= ~(TT_INH_HFLAGS_PRESENT | (3u << 24));
        int ifd = ec.type == TT_OBJ_KEY ||
                  (ec.type == TT_OBJ_CUSTOM && (ec.flags == (uint32_t)'J' || ec.flags == (uint32_t)TT_CONDRV_SRV_KIND)) ||
                  ((ec.type == TT_OBJ_PROCESS || ec.type == TT_OBJ_THREAD) && !(ec.flags & 16u))
                  ? -1 : 4 + (int)ec.fd_slot;
        if (ifd >= 3 && ifd < crt_count && (crt[sizeof(int) + ifd] & 0x01)) {
            int nfd = fcntl(ifd, F_DUPFD_CLOEXEC, crt_count > 256 ? crt_count : 256);
            if (nfd >= 0) { close(ifd); ifd = nfd; }
        }
        if (ifd >= 0) fcntl(ifd, F_SETFD, FD_CLOEXEC);
        if (ec.type == TT_OBJ_FREE) { tt_share_hold_take({ (dev_t)ec.a, (ino_t)ec.b, ifd, ec.flags }); continue; }
        tt_object *o = tt_object_import(&ec, ifd, ec.path_off ? (const char *)m + ec.path_off : NULL);
        if (!o) TT_TRACE("inherited handle %#x (object type %u) could not be imported\n", ec.handle, ec.type);
        else if (!tt_handle_install((HANDLE)(uintptr_t)ec.handle, o, hflags)) {
            TT_TRACE("inherited handle %#x: the value is taken already\n", ec.handle);
            tt_object_release(o);
        } else {
            if (ec.pad) tt_handle_set_access((HANDLE)(uintptr_t)ec.handle, ec.pad);
            if ((tt_spawn_info->flags & TT_SPAWN_HAS_STD) && !(tt_spawn_info->flags & TT_SPAWN_STD_EXPLICIT))
                for (int s = 0; s < 3; s++)
                    if (tt_spawn_info->std_inherit[s] == ec.handle) tt_std_handle_adopt(s, (HANDLE)(uintptr_t)ec.handle);
        }
    }
    if (tt_spawn_info->flags & TT_SPAWN_STD_EXPLICIT) {
        for (int s = 0; s < 3; s++) {
            uint32_t v = tt_spawn_info->std_inherit[s];
            tt_std_handle_adopt(s, v == 0xFFFFFFFFu ? INVALID_HANDLE_VALUE : (HANDLE)(uintptr_t)v);
        }
    }
    if (need_crt_fds) {   /* CRT descriptors at their numbers, from the handles just installed */
        tt_crt_inherit_fds((const BYTE *)m + tt_spawn_info->reserved2_off, tt_spawn_info->reserved2_size);
    }
}
void tt_spawn_affinity_init(void)   /* main(), once the processors of the system are known */
{
    extern void tt_spawn_affinity_adopt(uint64_t m);
    const tt_spawn_times *ts = spawn_times(tt_spawn_info);
    if (ts && ts->affinity) tt_spawn_affinity_adopt(ts->affinity);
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
    tt_spawn_shared *sh = (tt_spawn_shared *)spawn_eos_mmap(sizeof *sh, fd);
    if (sh == MAP_FAILED) return;
    if (sh->magic == SPAWN_MAGIC && (sh->flags & TT_SPAWN_MAIN_THREAD)) {
        if ((sh->flags & TT_SPAWN_HAS_SDS) && sh->proc_sd_size >= 20 && sh->proc_sd_size <= TT_SD_MAX) {   /* its descriptor counts before anybody can open it */
            extern void tt_self_proc_sd_adopt(const BYTE *data, size_t len);
            std::vector<BYTE> sd(sh->proc_sd_size);
            if (tt_pread_all(fd, sd.data(), sd.size(), sh->proc_sd_off)) tt_self_proc_sd_adopt(sd.data(), sd.size());
        }
        if ((sh->flags & TT_SPAWN_HAS_SDS) && sh->thr_sd_size >= 20 && sh->thr_sd_size <= TT_SD_MAX) {   /* publish main thread SD before waking CREATE_SUSPENDED parent */
            std::vector<BYTE> sd(sh->thr_sd_size);
            if (tt_pread_all(fd, sd.data(), sd.size(), sh->thr_sd_off)) {
                tt_proclist_thread_add(tid);
                tt_proclist_sd_put(nullptr, 0, 0, tid, sd);
            }
        }
        __atomic_store_n(&sh->main_tid, (uint32_t)tid, __ATOMIC_RELEASE);
        futex(&sh->main_tid, FUTEX_WAKE, INT32_MAX);
    }
    munmap(sh, sizeof *sh);
}
void tt_spawn_main_thread_sd(void)
{
    if (tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_HAS_SDS) && spawn_info_mapped >= sizeof(tt_spawn_shared) &&
        tt_spawn_info->thr_sd_size >= 20 &&
        (uint64_t)tt_spawn_info->thr_sd_off + tt_spawn_info->thr_sd_size <= std::min<uint64_t>(tt_spawn_info->size, spawn_info_mapped) &&
        tt_thread_has_teb() && tt_current()) {
        extern void tt_self_thr_sd_adopt(const BYTE *data, size_t len);
        tt_self_thr_sd_adopt((const BYTE *)tt_spawn_info + tt_spawn_info->thr_sd_off, tt_spawn_info->thr_sd_size);
    }
}
void tt_spawn_main_started(DWORD tid, void *teb)
{
    if (!main_shared()) return;
    if (tt_spawn_times *ts = spawn_times(tt_spawn_info)) __atomic_store_n(&ts->main_created, tt_current()->create_time, __ATOMIC_RELEASE);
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
bool tt_spawn_main_is_suspended(void)
{
    return tt_spawn_info && (__atomic_load_n(&tt_spawn_info->suspended, __ATOMIC_ACQUIRE) & 1u) != 0;
}
bool tt_spawn_main_not_running(void)
{
    return main_shared() && __atomic_load_n(&tt_spawn_info->main_state, __ATOMIC_ACQUIRE) <= TT_MAIN_READY;
}
/* NH-03: read/write initial main-thread CONTEXT in tt_spawn_info->ctx while the CREATE_SUSPENDED child has not started.
 * Returns 0 on success, 0xFFFFFFFFu if the thread is already running (fall through), or a Win32 error. */
DWORD tt_spawn_main_context(CONTEXT *c, bool set, tt_ymm *ymm)
{
    if (!main_shared()) return 0xFFFFFFFFu;
    tt_spawn_shared *sh = tt_spawn_info;
    uint32_t st = __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE);
    while (st == TT_MAIN_STARTING) {
        const struct timespec ts = { 0, 50000000 };
        futex(&sh->main_state, FUTEX_WAIT, TT_MAIN_STARTING, &ts);
        st = __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE);
    }
    if (st == TT_MAIN_RUNNING) return 0xFFFFFFFFu;
    if (st != TT_MAIN_READY) return ERROR_ACCESS_DENIED;
    extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
    tt_spawn_xstate *xs = spawn_xstate(sh);
    alignas(16) CONTEXT cur;
    memcpy(&cur, sh->ctx, sizeof cur);
    DWORD f = c->ContextFlags;
    const DWORD arch = TT_64 ? 0x00100000u : 0x00010000u;
    if (!set) {
        if ((f & arch) == arch) tt_context_copy(c, &cur, f & ~(DWORD)0x40);
        if (ymm) {
            memset(ymm->h, 0, sizeof ymm->h);
            if (xs && __atomic_load_n(&xs->has_ymm, __ATOMIC_ACQUIRE)) { ymm->state = 4; memcpy(ymm->h, xs->ymm, TT_64 ? 256u : 128u); }
            else ymm->state = 0;
        }
        c->ContextFlags = (f & 0x40000000u) ? ((f & ~(DWORD)0x18000000u) | 0x88000000u) : f;
        return 0;
    }
    DWORD all = cur.ContextFlags;
    if ((f & arch) == arch) tt_context_copy(&cur, c, f & ~(DWORD)0x40);
#ifdef __x86_64__
    extern void tt_dr_sanitize(CONTEXT *c);
    if ((f & (arch | 0x10u)) == (arch | 0x10u)) tt_dr_sanitize(&cur);
#endif
    cur.ContextFlags = all;
    memcpy(sh->ctx, &cur, sizeof cur);
    if (ymm && ymm->state && xs) { memcpy(xs->ymm, ymm->h, TT_64 ? 256u : 128u); __atomic_store_n(&xs->has_ymm, 1u, __ATOMIC_RELEASE); }
    __atomic_store_n(&sh->ctx_dirty, 1, __ATOMIC_RELEASE);
    if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) != TT_MAIN_READY) return ERROR_ACCESS_DENIED;
    return 0;
}
/* NH-03: TerminateThread on an unstarted CREATE_SUSPENDED child's main thread via duplicated/OpenThread handle. */
DWORD tt_spawn_main_terminate(DWORD code)
{
    if (!main_shared()) return 0xFFFFFFFFu;
    tt_spawn_shared *sh = tt_spawn_info;
    uint32_t st = __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE);
    while (st == TT_MAIN_STARTING || st == TT_MAIN_READY) {
        if (__atomic_compare_exchange_n(&sh->main_state, &st, TT_MAIN_ENDED, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            sh->main_exit_code = code;
            if (tt_spawn_times *ts = spawn_times(sh)) ts->main_ended = tt_now_ft100();
            __atomic_thread_fence(__ATOMIC_RELEASE);
            futex(&sh->main_state, FUTEX_WAKE, INT32_MAX);
            tt_console_exit();
            if (tt_own_exit_claim(code)) kill(getpid(), SIGKILL);
            for (;;) pause();
        }
    }
    return st == TT_MAIN_ENDED ? 0u : 0xFFFFFFFFu;
}
bool tt_spawn_main_try_resume(void)
{
    if (!tt_spawn_info) return false;
    if (__atomic_fetch_and(&tt_spawn_info->suspended, ~1u, __ATOMIC_ACQ_REL) & 1u) {
        if (!__atomic_load_n(&tt_spawn_info->suspended, __ATOMIC_ACQUIRE))
            futex(&tt_spawn_info->suspended, FUTEX_WAKE, 1);
        return true;
    }
    return false;
}
static uint32_t start_apc_n;   /* the early-bird APCs the primary thread took at its start (tt_spawn_run_start_apcs) */
/* the primary thread, after the DLL initialisation and before the entry point: the APCs queued to it while it waited
 * suspended run now, as Windows delivers them (ntdll's NtTestAlert at the end of LdrInitializeThunk) */
void tt_spawn_run_start_apcs(void)
{
    if (start_apc_n) {
        const tt_spawn_shared *sh = tt_spawn_info;
        typedef NTSTATUS (WINAPI *qat_t)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
        qat_t qat = (qat_t)tt_builtin_lookup("ntdll", "NtQueueApcThread");
        for (uint32_t i = 0; i < start_apc_n && i < 8; i++) {
            void *fn = (void *)(uintptr_t)sh->apc[i][0];
            ULONG_PTR a1 = (ULONG_PTR)sh->apc[i][1], a2 = (ULONG_PTR)sh->apc[i][2], a3 = (ULONG_PTR)sh->apc[i][3];
            if (sh->apc_user & (1u << i)) tt_queue_apc(tt_current(), (void (WINAPI *)(ULONG_PTR))fn, a1);
            else if (qat) qat((HANDLE)(LONG_PTR)-2, fn, a1, a2, a3);
        }
        start_apc_n = 0;
    }
    if (tt_thread_has_teb()) {
        if (tt_thread *t = tt_current()) __atomic_store_n(&t->user_alerted, 0, __ATOMIC_RELEASE);
    }
    tt_run_apcs();
}
/* Pre-start CONTEXT_XSTATE YMM upper halves (loaded right at thread_start_at so host libc/AVX2 calls
 * during startup never clobber them). Returns nullptr if unset or host lacks AVX. */
const uint8_t *tt_spawn_start_ymm(void)
{
    if (!(tt_xstate_flags() & TT_XS_AVX)) return nullptr;
    tt_spawn_xstate *xs = spawn_xstate(tt_spawn_info);
    return (xs && __atomic_load_n(&xs->has_ymm, __ATOMIC_ACQUIRE)) ? xs->ymm : nullptr;
}
/* who would have put us into the jobs has ended before that. When it was ended by its job, or the job ends with it, so do we: on
 * Windows a process is in its jobs from the start (bug: it ran on, in no job). Else nobody ends us */
static void creator_gone(tt_spawn_shared *sh)
{
    const tt_spawn_creator *cr = spawn_creator(sh);
    uint32_t code = 0;
    if ((creator_page >= 0 && tt_page_by_job(creator_page, &code)) || (cr && cr->holds_job)) {
        tt_own_exit_claim(code);
        tt_console_exit();   /* the terminal's mode */
        kill(getpid(), SIGKILL);
        for (;;) pause();
    }
    __atomic_fetch_and(&sh->suspended, ~4u, __ATOMIC_ACQ_REL);
}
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
    { extern void tt_hbroker_ready(void); tt_hbroker_ready(); }   /* what others than the parent wait for */
    bool tok = sh->flags & TT_SPAWN_HAS_TOKEN;
    for (uint32_t s = __atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE); s; s = __atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE)) {
        const struct timespec look = { 0, 100000000 };
        futex(&sh->suspended, FUTEX_WAIT, s, s & 4u ? &look : NULL);
        /* (read again: it may have ended right after it had put us in) */
        if (s & 4u && getppid() != (pid_t)sh->parent_pid && __atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE) & 4u) creator_gone(sh);
    }
    if (creator_page >= 0) { close(creator_page); creator_page = -1; }
    int imp_fd = spawn_imp_fd;
    spawn_imp_fd = -1;
    /* the impersonation token the parent put on this thread while it waited (Chromium's sandbox: its initial token) */
    uint32_t isz = tok ? __atomic_load_n(&sh->imp_size, __ATOMIC_ACQUIRE) : 0;
    if (isz) {
        if (sh->imp_off < spawn_info_mapped && isz <= sh->imp_cap &&
            (uint64_t)sh->imp_off + isz <= spawn_info_mapped) {
            tt_token_adopt((const uint8_t *)sh + sh->imp_off, isz, true);
        } else if (imp_fd >= 0 && sh->imp_off >= sh->size) {
            std::vector<uint8_t> imp_blob;
            if (tt::try_vec_grow(imp_blob, isz)) {
                imp_blob.resize(isz);
                if (tt_pread_all(imp_fd, imp_blob.data(), isz, sh->imp_off))
                    tt_token_adopt(imp_blob.data(), isz, true);
            }
        }
    }
    if (imp_fd >= 0) close(imp_fd);
    if (tt_peb && __atomic_load_n(&sh->job_n, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_or((uint32_t *)(tt_peb + PEB_CrossProcessFlags), PEB_CPF_IN_JOB, __ATOMIC_RELEASE);
#if !TT_64
        tt_peb64_or_u32(PEB64_CrossProcessFlags, PEB_CPF_IN_JOB);
#endif
    }
    if (!shared) return false;
    uint32_t st = TT_MAIN_READY;
    if (!__atomic_compare_exchange_n(&sh->main_state, &st, TT_MAIN_RUNNING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        for (;;) pause();   /* TerminateThread came first: the parent kills the process */
    futex(&sh->main_state, FUTEX_WAKE, INT32_MAX);
    start_apc_n = __atomic_exchange_n(&sh->apc_n, TT_SPAWN_APC_TAKEN, __ATOMIC_ACQ_REL) & 0xFu;   /* no more early-bird APCs */
    if (!__atomic_load_n(&sh->ctx_dirty, __ATOMIC_ACQUIRE)) return false;
    memcpy(start, sh->ctx, sizeof *start);
    return true;
}
/* the thread ends: its code and times (from here on the end of the process does not change them) */
void tt_spawn_main_ending(tt_thread *t, DWORD code)
{
    if (!main_shared()) return;
    tt_spawn_shared *sh = tt_spawn_info;
    if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) == TT_MAIN_ENDED) return;
    if (tt_spawn_times *ts = spawn_times(sh)) {
        const tt_thread_end *e = tt_thread_end_of(t);
        ts->main_ended = e->exit_ft; ts->main_kernel = e->kernel; ts->main_user = e->user;
    }
    sh->main_exit_code = code;   /* (before the state that makes it valid) */
    __atomic_store_n(&sh->main_state, TT_MAIN_ENDED, __ATOMIC_RELEASE);
    futex(&sh->main_state, FUTEX_WAKE, INT32_MAX);
}
/* it ended, as far as anybody can tell, and the process lives on (or is about to end): the parent's handle is signalled */
void tt_spawn_main_ended(DWORD)
{
    if (!main_shared()) return;
    int fd = __atomic_exchange_n(&main_end_fd, -1, __ATOMIC_ACQ_REL);
    if (fd >= 0) { ssize_t r; do { r = write(fd, "e", 1); } while (r < 0 && errno == EINTR); (void)r; close(fd); }
}

/* ================================================================== exit monitor (native thread) */

static int monitor_epoll = -1;
static pthread_mutex_t monitor_lock = PTHREAD_MUTEX_INITIALIZER;

/* what its creator shares with it, 0: it says nothing (then: ended by a process that is not its creator, or from outside) */
static bool shared_exit_code(const tt_object *o, uint32_t *code)
{
    const tt_spawn_shared *sh = o->u.process.shared;
    return sh && tt_exit_read((const tt_exit_code *)&sh->exit_code, code);
}
/* at: where it is for everybody, looked up before the process was reaped; in_open_jobs: jobs_all_open */
static DWORD exit_code_of(tt_object *o, const siginfo_t *si, bool have_si, const tt_exit_ref &at, bool in_open_jobs = false)
{
    uint32_t code;
    if (shared_exit_code(o, &code) || (at && tt_exit_read(at.get(), &code))) return code;
    if (!have_si) return at ? at->code : 0;   /* (0: nothing is known of it) */
    if (si->si_code == CLD_EXITED) return (DWORD)si->si_status;
    switch (si->si_status) {
    case SIGSEGV: case SIGBUS: return 0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    case SIGILL: return 0xC000001D;                 /* STATUS_ILLEGAL_INSTRUCTION */
    case SIGFPE: return 0xC0000094;                 /* STATUS_INTEGER_DIVIDE_BY_ZERO */
    case SIGABRT: return 3;                         /* abort() */
    case SIGINT: case SIGHUP: return 0xC000013A;     /* STATUS_CONTROL_C_EXIT */
    case SIGKILL: return at && !in_open_jobs ? at->code : 1;   /* by a job or from outside (util/exit_code.h); an open job ends nobody */
    default: return 1;
    }
}
/* in steam.exe (steam.cpp), whose one child is the game: how it ended, once, in the log of every game, where TITANIA_DEBUG is off */
bool tt_log_game_end;
static __attribute__((noinline, cold)) void log_game_end(const tt_object *o, DWORD code, int sig)
{
    char how[64] = "";   /* (no guess from the code: a program may quit with any, and a crash has its own line, seh.cpp) */
    if (sig) snprintf(how, sizeof how, ", killed by signal %d (%s)", sig, strsignal(sig));
    tt_log("steam: the game (pid %d) ended: exit code %#x%s\n", (int)o->u.process.pid, code, how);
}
static void jobs_process_exited(tt_object *o, DWORD code, const job_usage &u, bool ours);
/* ---- the primary thread of a child (a thread object without a tt_thread). It has ended when the child says so
 * through the shared page and its end pipe, or when the process ends (the pipe's other end closes): then its exit
 * code is the process's, known once the process monitor has it. */
static void rthread_signal(tt_object *t, DWORD code)
{
    tt_obj_lock(t);
    if (!t->u.thread.ended && t->u.thread.byid) {   /* (a primary thread's end is in the page) */
        tt::SysvScopedLock lk(proc_times_lock);
        if (proc_times_rec *rec = proc_times_get_or_add_locked(t); rec && !rec->exit_ft)
            rec->exit_ft = tt_now_ft100();
    }
    if (!t->u.thread.ended) { t->u.thread.exit_code = code; __atomic_store_n(&t->u.thread.ended, true, __ATOMIC_RELEASE); tt_obj_wake_locked(t); }
    tt_obj_unlock(t);
}
/* The threads of other processes that we have opened: one object for each, however often it is opened. They stay listed, with a
 * reference, until they end. One thread of ours for each such process sleeps on the page where it writes down who has ended
 * (util/exit_code.h). That needs no descriptor and no certain kernel. (Bug: it was the thread's pidfd, new in Linux 6.9: before that,
 * without a free descriptor, or for a thread that had just ended or that TerminateThread had stopped for good, a wait never returned) */
static pthread_mutex_t rthreads_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<tt_object *> rthreads_live, rthreads_procs;   /* procs: those that a thread of ours watches */
/* the code of t, a thread of another process that has ended: what that process wrote down before it ended itself, else `other` */
static DWORD rthread_code(const tt_object *t, DWORD other)
{
    DWORD code;
    return t->u.thread.proc && tt_proclist_ended_thread(exit_code_at(t->u.thread.proc), t->u.thread.tid, &code) ? code : other;
}
/* the page of p; also where /proc is another pid namespace's, and p has no start time for exit_code_at */
static tt_exit_ref rthread_page(const tt_object *p)
{
    tt_exit_ref e = exit_code_at(p);
    tt_procinfo pi{};
    if (e || !tt_procinfo_of((DWORD)p->u.process.pid, pi, &e) || !e) return e;
    if (!running(p)) return nullptr;   /* (another process can have its id by now) */
    exit_code_keep(p, e);
    return e;
}
/* it has ended, with *code. *again: nobody can say now */
static bool rthread_over(const tt_object *t, const tt_exit_ref &e, bool process_ended, DWORD *code, bool *again)
{
    const tt_object *p = t->u.thread.proc;
    if (tt_proclist_ended_thread(e, t->u.thread.tid, code)) return true;
    if (process_ended) { *code = p->u.process.status; return true; }
    if (e && tt_proclist_thread_runs(e, t->u.thread.tid)) return false;
    /* on its way out, one of more than the page has room for, or no page: its process knows */
    tt_rthread_info info = {}; DWORD out;
    const DWORD err = tt_hbroker_tthread(p->u.process.pid, t->u.thread.tid, TT_MT_INFO, 1, NULL, 0, 0, &out, &info, NULL, NULL);
    *code = info.exit_code;
    if (err == ERROR_INVALID_PARAMETER) return true;   /* (unknown there: ended long ago) */
    *again |= err || !e;
    return !err && info.ended;
}
static void *rthread_watcher(void *arg)
{
    tt_object *p = (tt_object *)arg;
    pthread_setname_np(pthread_self(), "tt-rthreads");
    const bool told = monitor_add(p);   /* its end wakes us (process_finish) */
    for (;;) {
        const tt_exit_ref e = rthread_page(p);
        const uint32_t seen = e ? tt_proclist_watch(e) : 0;
        if (!told) tt_spawn_sync_obj(p);
        const bool process_ended = __atomic_load_n(&p->u.process.exited, __ATOMIC_ACQUIRE);
        std::vector<tt_object *> mine;
        bool any_live = false;
        {
            tt::SysvScopedLock l(rthreads_lock);
            for (tt_object *t : rthreads_live) {
                if (t->u.thread.proc != p) continue;
                any_live = true;
                if (tt::try_vec_grow(mine, mine.size() + 1u)) mine.push_back(t);   /* (only we take them out) */
            }
            if (!any_live) { std::erase(rthreads_procs, p); break; }
        }
        bool again = !told || !tt_proclist_watch_told(seen), left = mine.empty();
        for (tt_object *t : mine) {
            DWORD code = 0;
            if (!rthread_over(t, e, process_ended, &code, &again)) { left = true; continue; }
            { tt::SysvScopedLock l(rthreads_lock); std::erase(rthreads_live, t); }
            rthread_signal(t, code);
            tt_object_release(t);
        }
        if (!left) continue;
        /* shortcut: a look every 50 ms where nobody can tell us (no page of that process, an older Titania's, no descriptor for its end), for as long as that lasts */
        const struct timespec look = { 0, 50 * 1000000 };
        if (e) tt_proclist_watch_wait(e, seen, again ? &look : NULL);
        else nanosleep(&look, NULL);
    }
    tt_object_release(p);
    return NULL;
}
/* t, a thread of another process, is signalled when it ends. False: no memory for that */
static bool rthread_watch(tt_object *t)
{
    tt_object *p = t->u.thread.proc;
    uint64_t cft = 0, ut = 0, kt = 0;   /* nothing of it is left once it has ended */
    if (read_pid_stat_times(p->u.process.pid, &ut, &kt, &cft, t->u.thread.tid)) tt_spawn_note_times(t, cft, kt, ut);
    const tt_exit_ref e = rthread_page(p);
    tt::SysvScopedLock l(rthreads_lock);
    if (!tt::try_vec_grow(rthreads_live, rthreads_live.size() + 1u)) return false;
    if (std::find(rthreads_procs.begin(), rthreads_procs.end(), p) == rthreads_procs.end()) {
        if (!tt::try_vec_grow(rthreads_procs, rthreads_procs.size() + 1u)) return false;
        __atomic_add_fetch(&p->refs, 1, __ATOMIC_ACQ_REL);
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 128 << 10);
        const bool ok = !pthread_create(&th, &a, rthread_watcher, p);
        pthread_attr_destroy(&a);
        if (!ok) { __atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL); return false; }   /* (t holds one) */
        rthreads_procs.push_back(p);
    }
    __atomic_add_fetch(&t->refs, 1, __ATOMIC_ACQ_REL);
    rthreads_live.push_back(t);
    if (e && !tt_proclist_thread_runs(e, t->u.thread.tid)) tt_proclist_watch_wake(e);   /* it ended before it was listed */
    return true;
}
/* the monitor: the end pipe is readable or closed. Takes over the monitor's reference. */
static void rthread_end_seen(tt_object *t)
{
    epoll_ctl(monitor_epoll, EPOLL_CTL_DEL, t->u.thread.end_fd, NULL);
    close(t->u.thread.end_fd);
    t->u.thread.end_fd = -1;
    tt_object *p = t->u.thread.proc;
    tt_spawn_shared *sh = p->u.process.shared;
    futex(&sh->main_tid, FUTEX_WAKE, INT32_MAX);   /* a CreateProcess still waiting for the id: the child is gone */
    if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) == TT_MAIN_ENDED) {
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        rthread_signal(t, sh->main_exit_code);
        tt_object_release(t);
        return;
    }
    tt_object_release(t);   /* it ends with its process: process_finish signals it */
}
/* Reap and publish a process object's exit once, coordinated between monitor_main and synchronous callers
 * (tt_spawn_sync_exited / tt_object_export) via tt_obj_lock(o) so waitid runs once without losing si_status
 * or racing monitor_main's epoll reference. */
static void process_finish(tt_object *o, bool from_monitor)
{
    if (from_monitor) epoll_ctl(monitor_epoll, EPOLL_CTL_DEL, o->u.process.pidfd, NULL);
    const bool in_open_jobs = jobs_all_open(o);   /* (it has ended already; job_lock comes before the object's) */
    tt_obj_lock(o);
    if (o->u.process.exited) {
        tt_obj_unlock(o);
        if (from_monitor) tt_object_release(o);   /* the monitor's reference */
        return;
    }
    if (o->u.process.reaping) {
        /* Another thread (monitor_main or a synchronous caller) is inside blocking waitid(WEXITED)
         * for this child: never race it with a WNOHANG waitid that could get ECHILD and publish status=0.
         * Sleep on reap_seq via futex until reaping completes instead of a short sched_yield spin. */
        if (!from_monitor) {
            uint64_t deadline = tt_monotonic_100ns() + 50000000ull;   /* 5 s safety cap */
            while (!o->u.process.exited && o->u.process.reaping) {
                uint64_t now = tt_monotonic_100ns();
                if (now >= deadline) break;
                uint64_t rem_ns = (deadline - now) * 100ull;
                struct timespec ts = { (time_t)(rem_ns / 1000000000ull), (long)(rem_ns % 1000000000ull) };
                uint32_t seq = __atomic_load_n(&o->u.process.reap_seq, __ATOMIC_ACQUIRE);
                tt_obj_unlock(o);
                syscall(SYS_futex, &o->u.process.reap_seq, FUTEX_WAIT_PRIVATE, seq, &ts, NULL, 0);
                tt_obj_lock(o);
            }
            tt_obj_unlock(o);
            return;
        }
        tt_obj_unlock(o);
        tt_object_release(o);
        return;
    }
    uint64_t stat_ut = 0, stat_kt = 0;
    bool have_stat = read_pid_stat_times(o->u.process.pid, &stat_ut, &stat_kt, nullptr);
    uint32_t said;
    const tt_exit_ref code_at = shared_exit_code(o, &said) ? nullptr : exit_code_at(o);   /* (before it is reaped: then its file may go) */
    /* a member of a job: what it used, as long as /proc has it (its creator reaps it at any moment when that is not us) */
    job_usage used;
    if (o->u.process.job_id) { used.io(o->u.process.pid); if (!o->u.process.shared) used.stat(o->u.process.pid); }
    siginfo_t si = {};
    struct rusage ru = {};
    int wr;
    do { wr = (int)syscall(SYS_waitid, (idtype_t)P_PIDFD, (id_t)o->u.process.pidfd, &si, WEXITED | WNOHANG, &ru); } while (wr < 0 && errno == EINTR);
    if (wr == 0 && si.si_pid == 0) {
        /* pidfd is already POLLIN (dying multi-threaded child whose sibling threads are still tearing
         * down into EXIT_ZOMBIE): block in waitid(WEXITED) for both monitor_main and synchronous
         * callers so exited=true is guaranteed before returning (Battle.net Mojo IsProcessDead race). */
        o->u.process.reaping = true;
        tt_obj_unlock(o);
        do { wr = (int)syscall(SYS_waitid, (idtype_t)P_PIDFD, (id_t)o->u.process.pidfd, &si, WEXITED, &ru); } while (wr < 0 && errno == EINTR);
        tt_obj_lock(o);
        if (o->u.process.exited) {
            o->u.process.reaping = false;
            __atomic_add_fetch(&o->u.process.reap_seq, 1, __ATOMIC_RELEASE);
            tt_obj_unlock(o);
            syscall(SYS_futex, &o->u.process.reap_seq, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
            if (from_monitor) tt_object_release(o);
            return;
        }
    }
    bool have = wr == 0 && si.si_pid != 0;
    DWORD code = exit_code_of(o, &si, have, code_at, in_open_jobs);
    {
        uint64_t exit_ft = tt_now_ft100();   /* (after GetSystemTimeAsFileTime, as on Windows: sweep119 273) */
        uint64_t ru_ut = (uint64_t)ru.ru_utime.tv_sec * 10000000ull + (uint64_t)ru.ru_utime.tv_usec * 10ull;
        uint64_t ru_kt = (uint64_t)ru.ru_stime.tv_sec * 10000000ull + (uint64_t)ru.ru_stime.tv_usec * 10ull;
        tt::SysvScopedLock lk(proc_times_lock);
        if (proc_times_rec *rec = proc_times_get_or_add_locked(o)) {
            if (!rec->create_ft) rec->create_ft = exit_ft;   /* (process_object has it) */
            rec->exit_ft = exit_ft >= rec->create_ft ? exit_ft : rec->create_ft;
            if (have) {
                rec->user_100ns = ru_ut >= stat_ut ? ru_ut : stat_ut;
                rec->kernel_100ns = ru_kt >= stat_kt ? ru_kt : stat_kt;
            } else if (have_stat) {
                if (stat_ut > rec->user_100ns) rec->user_100ns = stat_ut;
                if (stat_kt > rec->kernel_100ns) rec->kernel_100ns = stat_kt;
            }
        }
    }
    /* Post job exit completions BEFORE signaling process waiters (Win11: WaitForSingleObject(hProcess)
     * followed by GetQueuedCompletionStatus(..., 0) sees JOB_OBJECT_MSG_EXIT_PROCESS immediately).
     * Keep reaping=true while unlocked so concurrent job_attach_locked / callers synchronize without
     * violating job_lock -> tt_obj_lock order. */
    o->u.process.status = code;
    o->u.process.reaping = true;
    tt_object *mt = o->u.process.main_thread;
    o->u.process.main_thread = NULL;
    tt_obj_unlock(o);
    /* before a waiter runs: its files are closed, those with DELETE_ON_CLOSE gone; a program may end at once after its wait, and the line with it */
    { extern void tt_share_settle(bool own); tt_share_settle(false); }
    if (have && si.si_code != CLD_EXITED)   /* waitid: si_status is WTERMSIG, CLD_DUMPED is WCOREDUMP */
        TT_TRACE("child %d ended: exit code %#x (signal %d, core dumped %d)\n", (int)o->u.process.pid, code, si.si_status, (int)(si.si_code == CLD_DUMPED));
    else TT_TRACE("child %d ended: exit code %#x\n", (int)o->u.process.pid, code);
    if (tt_log_game_end) log_game_end(o, code, have && si.si_code != CLD_EXITED ? si.si_status : 0);
    if (have) used.times(ru);
    jobs_process_exited(o, code, used, have);
    tt_obj_lock(o);
    __atomic_store_n(&o->u.process.exited, true, __ATOMIC_RELEASE);
    o->u.process.reaping = false;
    __atomic_add_fetch(&o->u.process.reap_seq, 1, __ATOMIC_RELEASE);
    tt_obj_wake_locked(o);
    tt_obj_unlock(o);
    syscall(SYS_futex, &o->u.process.reap_seq, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    /* then its other threads that we have opened */
    tt_exit_ref page;
    {
        tt::SysvScopedLock lk(proc_times_lock);
        if (auto it = proc_times_map.find(o); it != proc_times_map.end()) page = it->second.exit;
    }
    if (page) tt_proclist_watch_wake(page);
    /* then its primary thread, with a code of its own if it ended first. Whoever sees the process ended finds the thread
     * ended before this (tt_rthread_ended). The order is not recorded: question 130 for the next Windows run. */
    if (mt) {
        const tt_spawn_shared *sh = o->u.process.shared;
        rthread_signal(mt, __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) == TT_MAIN_ENDED ? sh->main_exit_code : code);
        tt_object_release(mt);
    }
    tt_hbroker_forget(o->u.process.pid);
    child_il_forget(o->u.process.pid);
    if (from_monitor) tt_object_release(o);   /* the monitor's reference */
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
            process_finish(o, true);
        }
    }
}
/* takes a reference for the monitor */
static void monitor_start(void)
{
    pthread_mutex_lock(&monitor_lock);
    static bool started;
    if (monitor_epoll < 0) monitor_epoll = epoll_create1(EPOLL_CLOEXEC);
    if (!started && monitor_epoll >= 0) {   /* (else at the next child, for this one, too; bug: no process handle signalled any more) */
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 128 << 10);
        started = !pthread_create(&th, &a, monitor_main, NULL);
        pthread_attr_destroy(&a);
    }
    pthread_mutex_unlock(&monitor_lock);
}
static bool monitor_add(tt_object *o)
{
    monitor_start();
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    struct epoll_event ev = {}; ev.events = EPOLLIN; ev.data.ptr = o;
    if (!epoll_ctl(monitor_epoll, EPOLL_CTL_ADD, o->u.process.pidfd, &ev)) return true;
    const bool there = errno == EEXIST;
    tt_object_release(o);
    return there;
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

void tt_spawn_note_times(const tt_object *o, uint64_t create_ft, uint64_t kernel_100ns, uint64_t user_100ns)
{
    if (!o) return;
    tt::SysvScopedLock lk(proc_times_lock);
    proc_times_rec *rec = proc_times_get_or_add_locked(o);
    if (!rec) return;
    if (create_ft && !rec->create_ft) rec->create_ft = create_ft;
    if (kernel_100ns > rec->kernel_100ns) rec->kernel_100ns = kernel_100ns;
    if (user_100ns > rec->user_100ns) rec->user_100ns = user_100ns;
}

bool tt_spawn_get_times(tt_object *o, uint64_t *create_ft, uint64_t *exit_ft, uint64_t *kernel_100ns, uint64_t *user_100ns)
{
    if (!o) return false;
    tt_spawn_sync_obj(o);
    bool exited = __atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE);
    tt::SysvScopedLock lk(proc_times_lock);
    auto it = proc_times_map.find(o);
    proc_times_rec *rec = (it != proc_times_map.end()) ? &it->second : nullptr;
    if (!rec) {
        if (!exited) return false;
        uint64_t now = tt_now_ft100();
        rec = proc_times_get_or_add_locked(o);
        if (!rec) {
            if (create_ft) *create_ft = now;
            if (exit_ft) *exit_ft = now;
            if (kernel_100ns) *kernel_100ns = 0;
            if (user_100ns) *user_100ns = 0;
            return true;
        }
        rec->create_ft = now;
    }
    if (exited && !rec->exit_ft) rec->exit_ft = tt_now_ft100();   /* (nobody saw it end; the same at every query) */
    if (create_ft) *create_ft = rec->create_ft;
    if (exit_ft) *exit_ft = rec->exit_ft;
    if (kernel_100ns) *kernel_100ns = rec->kernel_100ns;
    if (user_100ns) *user_100ns = rec->user_100ns;
    return exited;
}

/* GetThreadTimes on a thread of another process: created, ended (FILETIME), kernel and user time (100 ns).
 * shortcut: a thread that ended with its process shows the process's CPU time, and one opened by its id what the last
 * query saw: take it as it ends when a program looks at that. */
void tt_rthread_times(tt_object *t, uint64_t ft[4])
{
    tt_object *p = t->u.thread.proc;
    uint64_t pt[4] = {}, cft = 0, ut = 0, kt = 0;
    bool dead = tt_spawn_get_times(p, &pt[0], &pt[1], &pt[2], &pt[3]);
    if (!pt[0]) pt[0] = ::tt_proclist_create_time_ft((DWORD)p->u.process.pid);
    DWORD tid = tt_rthread_tid(t);
    const bool ended = tt_rthread_ended(t, NULL);
    const bool live = !dead && tid && read_pid_stat_times(p->u.process.pid, &ut, &kt, &cft, tid);
    tt_spawn_times rec = {};
    if (!t->u.thread.byid) {
        tt_spawn_shared *sh = p->u.process.shared;
        const tt_spawn_times *ts = spawn_times(sh);
        if (ts) rec.main_created = __atomic_load_n(&ts->main_created, __ATOMIC_ACQUIRE);
        if (ts && ended && __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) == TT_MAIN_ENDED) rec = *ts;
    } else {
        if (live) tt_spawn_note_times(t, cft, kt, ut);
        tt::SysvScopedLock lk(proc_times_lock);
        auto it = proc_times_map.find(t);
        if (it != proc_times_map.end()) rec = { 0, it->second.create_ft, it->second.exit_ft, it->second.kernel_100ns, it->second.user_100ns };
    }
    if (!rec.main_created) rec.main_created = cft;
    ft[0] = std::max(rec.main_created, pt[0]);   /* (a start from /proc is up to 10 ms early) */
    ft[1] = !ended ? 0 : rec.main_ended && !(dead && rec.main_ended > pt[1]) ? rec.main_ended : pt[1];
    ft[1] = ended ? std::max(ft[1], ft[0]) : 0;
    if (t->u.thread.byid || rec.main_kernel | rec.main_user) { ft[2] = rec.main_kernel; ft[3] = rec.main_user; }
    else if (live) { ft[2] = kt; ft[3] = ut; }
    else { ft[2] = pt[2]; ft[3] = pt[3]; }
}
void tt_spawn_forget_times(const tt_object *o)
{
    tt::SysvScopedLock lk(proc_times_lock);
    proc_times_map.erase(o);
}

void tt_process_object_destroy(tt_object *o)
{
    {
        tt::SysvScopedLock l(process_objects_lock);
        for (tt_object *&p : process_objects) if (p == o) { p = process_objects.back(); process_objects.pop_back(); break; }
    }
    tt_spawn_forget_times(o);
    tt_hbroker_forget(o->u.process.pid);
    proc_shared_fd_drop(o);
    free(o->u.process.image);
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
        test_look_delay();
        if (p->u.process.pidfd < 0 || pidfd_readable(p->u.process.pidfd, 0)) return __atomic_load_n(&sh->main_tid, __ATOMIC_ACQUIRE);   /* it has ended (perhaps after it published the id) */
        /* (a child of another runtime version never publishes it: GetThreadId reads it later if it comes) */
        if (tt_monotonic_100ns() - start > 300000000ull) { tt_log("CreateProcess: child %d did not start its main thread in 30 s\n", (int)p->u.process.pid); return 0; }
        struct timespec ts = { 0, 100000000 };
        syscall(SYS_futex, &sh->main_tid, FUTEX_WAIT, 0, &ts, NULL, 0);
    }
}

/* ================================================================== CreateProcess */

namespace tt_loader { bool pe_image_ok(const uint8_t *file, size_t fsize); }   /* loader_image.cpp */
extern DWORD tt_file_xattr_access_check(const char *upath, bool is_dir, DWORD desired, DWORD *granted_out);   /* security_objects.cpp */
extern DWORD tt_file_own_dacl_denies(const char *upath, DWORD desired);
extern DWORD tt_share_check(dev_t dev, ino_t ino, DWORD access, DWORD share);   /* share.cpp */
namespace {
struct STARTUPINFOW_ { DWORD cb; WCHAR *lpReserved, *lpDesktop, *lpTitle; DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
                       WORD wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError; };
struct PROCESS_INFORMATION_ { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; };
TT_ASSERT64(sizeof(STARTUPINFOW_) == 104 && sizeof(PROCESS_INFORMATION_) == 24, "process structs");

bool is_pe(const std::string &unix_path)
{
    int fd = tt_open_regular_ro(unix_path.c_str());
    if (fd < 0) return false;
    char mz[2] = {}; bool ok = tt_pread_all(fd, mz, 2, 0) && mz[0] == 'M' && mz[1] == 'Z';
    close(fd);
    return ok;
}
/* 0, or why the program file cannot start, as recorded on Windows 11 26100 (sweep113 q1440.load.CreateProcess; run 27: q1440.rights,
 * q1440.busy, q1440.kinds, q1440.dos): it may not be executed, somebody has it open for writing or without sharing, it is cut off,
 * for another machine or no program for Windows. subsys: the optional header's Subsystem (2 GUI, 3 console) */
DWORD program_error(const std::string &unix_path, int *subsys)
{
    *subsys = 0;
    int fd;
    do { fd = open(unix_path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    struct stat st;
    if (fd < 0 || fstat(fd, &st)) { const DWORD e = tt_errno_to_win(errno); if (fd >= 0) close(fd); return e; }
    if (!S_ISREG(st.st_mode)) { close(fd); return S_ISDIR(st.st_mode) ? ERROR_ACCESS_DENIED : 193 /* ERROR_BAD_EXE_FORMAT */; }
    struct closer { int fd; uint8_t *more; ~closer() { close(fd); free(more); } } c{ fd, nullptr };
    /* an access list on the file itself decides (recorded); by an inherited one it starts with one of the two rights */
    if (DWORD e = tt_file_own_dacl_denies(unix_path.c_str(), 0x100020 /* FILE_EXECUTE | SYNCHRONIZE */)) return e;
    if (tt_file_xattr_access_check(unix_path.c_str(), false, 0x20 /* FILE_EXECUTE */, nullptr))
        if (DWORD e = tt_file_xattr_access_check(unix_path.c_str(), false, 1 /* FILE_READ_DATA */, nullptr)) return e;
    if (tt_share_check(st.st_dev, st.st_ino, 0x20 /* FILE_EXECUTE */, 5 /* no writer */) == 32) return 32 /* ERROR_SHARING_VIOLATION */;
    c.more = (uint8_t *)malloc(4096);
    if (!c.more) return ERROR_NOT_ENOUGH_MEMORY;
    const uint8_t *f = c.more;
    const uint64_t size = (uint64_t)st.st_size;
    const ssize_t got = tt_pread_some(fd, c.more, 4096, 0);
    if (got < 0) return tt_errno_to_win(errno);
    if (got < 2 || f[0] != 'M' || f[1] != 'Z') {
        const char *ext = unix_path.size() > 4 ? unix_path.c_str() + unix_path.size() - 4 : "";
        if (!size || (strcasecmp(ext, ".exe") && strcasecmp(ext, ".com") && strcasecmp(ext, ".pif"))) return 193 /* ERROR_BAD_EXE_FORMAT */;
        return std::all_of(f, f + got, [](uint8_t b) { return !b; }) ? 1392 /* ERROR_FILE_CORRUPT */ : 216 /* ERROR_EXE_MACHINE_TYPE_MISMATCH */;
    }
    size_t have_n = (size_t)got;
    if (size < 0x40 || have_n < 0x40) return 216;
    uint32_t pe; uint16_t machine, sections, opt_size, flags, magic, ss;
    memcpy(&pe, f + 0x3C, 4);
    if (pe > (uint32_t)INT32_MAX || (uint64_t)pe + 4u > size) return 216;   /* a program for DOS has bytes of its own there */
    uint8_t nt_head[24 + 72];
    if ((uint64_t)pe + 4u <= have_n) {
        if (memcmp(f + pe, "PE\0\0", 4)) return 216;   /* DOS, NE, LE, LX */
    } else {
        if (!tt_pread_all(fd, nt_head, 4, (off_t)pe)) return 193;
        if (memcmp(nt_head, "PE\0\0", 4)) return 216;
    }
    if ((uint64_t)pe + sizeof nt_head > size) return 193;
    const uint8_t *nt = nullptr;
    if ((uint64_t)pe + sizeof nt_head <= have_n) {
        nt = f + pe;
    } else {
        if (!tt_pread_all(fd, nt_head, sizeof nt_head, (off_t)pe)) return 193;
        nt = nt_head;
    }
    memcpy(&machine, nt + 4, 2); memcpy(&sections, nt + 6, 2); memcpy(&opt_size, nt + 20, 2); memcpy(&flags, nt + 22, 2);
    memcpy(&magic, nt + 24, 2); memcpy(&ss, nt + 24 + 68, 2);
    if (machine != 0x8664 && machine != 0x14C)   /* ARM64 with a 64-bit header and ARM with a 32-bit one are other machines, the rest is no program */
        return !machine || machine == (magic == 0x20B ? 0xAA64 : 0x1C4) ? 216 : 193;
    if ((flags & 0x2002) != 2) return 193;   /* a DLL, or not IMAGE_FILE_EXECUTABLE_IMAGE */
    const uint64_t hdr_len = 24ull + std::max<uint32_t>(opt_size, 72u) + 40ull * sections;
    if (hdr_len > size || (uint64_t)pe > size - hdr_len) return 193;
    *subsys = ss;
    bool img_ok = false;
    if ((uint64_t)pe + hdr_len <= have_n && size <= (uint64_t)SIZE_MAX) {
        img_ok = tt_loader::pe_image_ok(f, (size_t)size);
    } else {
        if (hdr_len > (uint64_t)SIZE_MAX) return ERROR_NOT_ENOUGH_MEMORY;
        uint8_t *hdr_buf = (uint8_t *)malloc((size_t)hdr_len);
        if (!hdr_buf) return ERROR_NOT_ENOUGH_MEMORY;
        bool rd_ok = tt_pread_all(fd, hdr_buf, (size_t)hdr_len, (off_t)pe);
        if (rd_ok) {
            uint32_t salign, falign, soi, soh;
            const uint8_t *opt = hdr_buf + 24;
            memcpy(&salign, opt + 32, 4); memcpy(&falign, opt + 36, 4);
            memcpy(&soi, opt + 56, 4); memcpy(&soh, opt + 60, 4);
            auto pow2 = [](uint32_t v) { return v && !(v & (v - 1)); };
            uint64_t img_sz = ((uint64_t)soi + 0xFFFull) & ~0xFFFull;
            img_ok = pow2(salign) && pow2(falign) && soi && soh <= img_sz &&
                     (sections || salign < 0x1000u ||
                      img_sz <= (((uint64_t)soh + salign - 1u) & ~(uint64_t)(salign - 1u)));
            const uint64_t sec_off = 24ull + opt_size;
            for (unsigned i = 0; img_ok && i < sections; i++) {
                uint32_t vs, va, raw, ptr;
                const uint8_t *s = hdr_buf + sec_off + 40ull * i;
                memcpy(&vs, s + 8, 4); memcpy(&va, s + 12, 4); memcpy(&raw, s + 16, 4); memcpy(&ptr, s + 20, 4);
                if ((raw && (uint64_t)ptr + raw > size) || (uint64_t)va + (vs ? vs : raw) > img_sz)
                    img_ok = false;
            }
        }
        free(hdr_buf);
        if (!rd_ok) return 193;
    }
    return !img_ok ? 193 : ss < 2 ? 129 /* ERROR_CHILD_NOT_COMPLETE: not for Win32 */ : 0;
}
bool exists_file(const ws &win, std::string &unix_out, bool *path_missing = nullptr, bool *is_dir = nullptr, DWORD *other_err = nullptr)
{
    char *u = tt_w2u((const WCHAR *)win.c_str(), -1), *x = tt_win_to_unix(u); free(u);
    if (!x) return false;
    struct stat st; int sr = stat(x, &st); bool ok = !sr && S_ISREG(st.st_mode);
    if (ok) unix_out = x;
    else if (!sr && S_ISDIR(st.st_mode)) {
        if (is_dir) *is_dir = true;
    } else if (sr) {
        const int e = errno;
        if (e == ENOTDIR) {
            if (path_missing) *path_missing = true;
        } else if (e == ENOENT) {
            if (path_missing) {
                const char *sl = strrchr(x, '/');
                if (sl && sl != x) {
                    std::string dir(x, (size_t)(sl - x));
                    struct stat dst;
                    if (stat(dir.c_str(), &dst) && (errno == ENOENT || errno == ENOTDIR)) *path_missing = true;
                }
            }
        } else if (other_err && !*other_err) {
            *other_err = tt_errno_to_win(e);
        }
    }
    free(x);
    return ok;
}
/* CreateProcess's search: the parent's image directory, the current directory, system32, the Windows
 * directory, then PATH; ".exe" is appended when the name has no extension */
bool find_exe(ws name, std::string &unix_out, bool *path_missing = nullptr, bool *is_dir = nullptr, DWORD *other_err = nullptr)
{
    if (path_missing) *path_missing = false;
    if (is_dir) *is_dir = false;
    if (other_err) *other_err = 0;
    if (name.empty()) return false;
    size_t slash = name.find_last_of(u"\\/");
    bool has_dir = slash != ws::npos || (name.size() > 1 && name[1] == u':');
    bool no_ext = name.find(u'.', slash == ws::npos ? 0 : slash) == ws::npos;
    if (has_dir) {
        if (exists_file(name, unix_out, path_missing, is_dir, other_err)) return true;
        if (is_dir && *is_dir) return false;
        if (no_ext) return exists_file(name + u".exe", unix_out, path_missing, is_dir, other_err);
        return false;
    }
    if (no_ext) name += u".exe";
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
bool program_from_cmdline(const ws &cmd, std::string &unix_out, bool *is_dir, DWORD *other_err = nullptr)
{
    if (other_err) *other_err = 0;
    size_t i = 0; while (i < cmd.size() && (cmd[i] == u' ' || cmd[i] == u'\t')) i++;
    if (i < cmd.size() && cmd[i] == u'"') {
        size_t e = cmd.find(u'"', i + 1);
        ws tok = cmd.substr(i + 1, e == ws::npos ? ws::npos : e - i - 1);
        while (!tok.empty() && tok.back() == u' ') tok.pop_back();
        /* (first past a folder of that name: its .exe; a name without a folder is not looked for twice, PCR-5) */
        if (find_exe(tok, unix_out, nullptr, nullptr, other_err)) return true;
        return tok.find_first_of(u"\\/:") != ws::npos && find_exe(tok, unix_out, nullptr, is_dir, other_err);
    }
    for (size_t e = i; ; ) {
        const bool first = (e == i);
        e = cmd.find_first_of(u" \t", e);
        DWORD pe = 0;
        if (find_exe(cmd.substr(i, e == ws::npos ? ws::npos : e - i), unix_out, nullptr, nullptr, &pe)) return true;
        if (pe && (first || pe != 206 /* ERROR_FILENAME_EXCED_RANGE */) && other_err && !*other_err) *other_err = pe;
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
    if (o->type != TT_OBJ_FILE) return -1;
    if (o->u.file.pipe) tt_pipe_shared(o.get());   /* the child's standard handle shares the socket */
    if (o->u.file.sock) tt_sock_mark_shared(o.get());
    __atomic_or_fetch(&o->port_flags, TT_PORT_ELSEWHERE, __ATOMIC_ACQ_REL);
    return o->u.file.fd;
}
ws env_block_of_parent()
{
    /* Read the live guest PEB->ProcessParameters->Environment block (single source of truth on Win11)
     * under tt_env_lock so concurrent SetEnvironmentVariableW updates cannot race or free it mid-scan;
     * fall back to host tt_env[] only pre-PEB or if the guest pointer/block is unreadable. */
    tt::SysvScopedLock el(tt_env_lock);
    uint8_t *peb = tt_peb;
    if (tt_thread_has_teb()) {
        void *p = nullptr;
        if (tt_peek_ptr(tt_teb() + TEB_Peb, &p) && p) peb = (uint8_t *)p;
    }
    if (peb) {
        void *pp = nullptr, *env_ptr = nullptr;
        if (tt_peek_ptr(peb + PEB_ProcessParameters, &pp) && pp &&
            tt_peek_ptr((const uint8_t *)pp + offsetof(RTL_USER_PROCESS_PARAMETERS, Environment), &env_ptr) && env_ptr) {
            tt::TryBuf tb;
            const uint8_t *cur = (const uint8_t *)env_ptr;
            uint16_t ch = 0;
            bool ok = false;
            if (tt_peek_u16(cur, &ch)) {
                if (ch == 0) {
                    const char16_t z[2] = { 0, 0 };
                    ok = tb.append(z, sizeof z);
                } else {
                    char16_t chunk[512];
                    size_t cn = 0;
                    chunk[cn++] = (char16_t)ch;
                    uint16_t prev = ch;
                    for (;;) {
                        if ((uintptr_t)cur > UINTPTR_MAX - 2u) break;
                        cur += 2;
                        if (!tt_peek_u16(cur, &ch)) break;
                        chunk[cn++] = (char16_t)ch;
                        if (cn == 512) {
                            if (!tb.append(chunk, cn * sizeof(char16_t))) break;
                            cn = 0;
                        }
                        if (prev == 0 && ch == 0) {
                            ok = !cn || tb.append(chunk, cn * sizeof(char16_t));
                            break;
                        }
                        prev = ch;
                    }
                }
            }
            if (ok) return ws((const char16_t *)tb.data(), tb.size() / sizeof(char16_t));
        }
    }
    ws b;
    for (int i = 0; i < tt_env_n; i++) { b += Wu(tt_env[i]); b += u'\0'; }
    if (b.empty()) b += u'\0';
    b += u'\0';
    return b;
}
bool env_block_from(const void *env, bool unicode, ws &b, DWORD *err_out)
{
    b.clear();
    if (unicode) {
        const WCHAR *p = (const WCHAR *)env;
        for (;;) {
            ws entry;
            tt_probe_str_status st = tt_peek_cstr_u16(p, entry, SIZE_MAX, false);
            if (st != TT_PROBE_STR_OK) {
                if (err_out) *err_out = st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS;
                b.clear();
                return false;
            }
            if (entry.empty()) break;
            size_t next_sz = 0;
            if (!tt::checked_add(b.size(), entry.size() + 1u, &next_sz) || !tt::try_str_reserve(b, next_sz)) {
                if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                b.clear();
                return false;
            }
            b.append(entry);
            b.push_back(u'\0');
            p += entry.size() + 1u;
        }
    } else {
        const char *p = (const char *)env;
        for (;;) {
            std::string entry;
            tt_probe_str_status st = tt_peek_cstr_u8(p, entry, SIZE_MAX, false);
            if (st != TT_PROBE_STR_OK) {
                if (err_out) *err_out = st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS;
                b.clear();
                return false;
            }
            if (entry.empty()) break;
            ws w;
            if (!tt_acp_to_u16(entry, w)) {   /* an ANSI block: the ANSI code page */
                if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                b.clear();
                return false;
            }
            size_t next_sz = 0;
            if (!tt::checked_add(b.size(), w.size() + 1u, &next_sz) || !tt::try_str_reserve(b, next_sz)) {
                if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                b.clear();
                return false;
            }
            b.append(w);
            b.push_back(u'\0');
            p += entry.size() + 1u;
        }
    }
    size_t extra = b.empty() ? 2u : 1u, final_sz = 0;
    if (!tt::checked_add(b.size(), extra, &final_sz) || !tt::try_str_reserve(b, final_sz)) {
        if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
        b.clear();
        return false;
    }
    if (b.empty()) b.push_back(u'\0');
    b.push_back(u'\0');
    return true;
}
std::vector<tt_object *> children;   /* for tt_spawn_ctrl_signal */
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
 * treats it as a generated event (no Ctrl+C escalation). A child with a handler passes it on
 * to its own children (kernel32_more.cpp ctrl_service_thread); the default end does not. */
int tt_spawn_ctrl_signal(DWORD group, int sig)
{
    int matched = 0;
    siginfo_t si; memset(&si, 0, sizeof si);
    si.si_signo = sig; si.si_code = SI_QUEUE; si.si_pid = getpid(); si.si_uid = getuid();
    si.si_value.sival_int = TT_CTRL_SIGVAL;
    tt::SysvScopedLock l(children_lock);
    for (tt_object *c : children) {
        if (group && c->u.process.ctrl_group != group) continue;
        if (!group && !c->u.process.ctrl_console) continue;
        tt_obj_lock(c);
        bool live = !c->u.process.exited;
        tt_obj_unlock(c);
        if (!live || c->u.process.pidfd < 0) continue;
        matched++;
        if (c->u.process.ctrl_console)
            syscall(SYS_pidfd_send_signal, c->u.process.pidfd, sig, &si, 0);
    }
    return matched;
}

bool tt_spawn_terminate(HANDLE h, UINT code);
extern NTSTATUS tt_dbg_validate_port(HANDLE h);
extern bool tt_dbg_created_port(DWORD pid, HANDLE hproc, HANDLE dbg_handle, bool only_this);
extern NTSTATUS tt_spawn_token_enter(HANDLE tok, void **saved, void **held);
extern void tt_spawn_token_leave(void *saved, void *held);
extern bool tt_spawn_token_is_impersonation(void);

namespace {
struct spawn_opts {
    std::string exe;
    ws cmd;
    std::string cwd;
    ws envb;
    bool env_explicit = false;
    int subsys = 0;
    bool batch = false;
    bool inherit = false;
    bool has_handle_list = false;
    tt::TryBuf handle_list;
    DWORD attr_ppid = 0;   /* PROC_THREAD_ATTRIBUTE_PARENT_PROCESS's process: the child's InheritedFromUniqueProcessId (0: us) */
    uint64_t mit[2] = {};
    uint32_t child_policy = 0;
    bool has_mit = false;
    bool suspended = false;
    bool proc_suspended = false;
    bool job_hold = false;    /* its main thread waits for spawn_joined */
    bool holds_job = false;   /* with it: tt_spawn_creator */
    bool new_group = false;
    bool no_window_or_detached = false;
    bool detached = false;
    bool from_ntcup = false;
    bool ctrl_console = true;
    bool use_std_handles = false;
    HANDLE std_handles[3] = { nullptr, nullptr, nullptr };
    bool inherit_std_handles = true;
    const BYTE *reserved2 = nullptr;
    uint32_t reserved2_size = 0;
    DWORD debug_flags = 0;
    HANDLE debug_port = nullptr;
    bool no_debug_inherit = false;
    DWORD proc_access = 0;
    DWORD thread_access = 0;
    bool proc_inherit = false;
    bool thread_inherit = false;
    const void *proc_sa = nullptr;
    const void *thread_sa = nullptr;
    bool has_startup = false;
    DWORD si_x = 0, si_y = 0, si_xsize = 0, si_ysize = 0;
    DWORD si_xchars = 0, si_ychars = 0, si_fill = 0, si_flags = 0;
    WORD si_show = 0;
    bool has_desktop = false, has_title = false, has_reserved = false;
    ws si_desktop, si_title, si_reserved;
    DWORD creation_flags = 0;
    bool has_pcon = false;
    void *pcon_handle = nullptr;
    int16_t pcon_cols = 0, pcon_rows = 0;
    int pcon_in_fd = -1, pcon_out_fd = -1;
    ~spawn_opts()
    {
        if (pcon_in_fd >= 0) close(pcon_in_fd);
        if (pcon_out_fd >= 0) close(pcon_out_fd);
    }
};
struct tt_spawn_startup_ext {
    uint32_t magic;        /* 0x54545349 "TTST" */
    uint32_t total_size;
    uint32_t dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, str_present;   /* bit 0: desktop, bit 1: title, bit 2: reserved */
    uint32_t desktop_off, desktop_chars;
    uint32_t title_off, title_chars;
    uint32_t reserved_off, reserved_chars;
    uint32_t console_flags;
    int16_t  pcon_cols, pcon_rows;
    int32_t  pcon_in_fd, pcon_out_fd;
};
struct tt_spawn_startup_footer {
    uint32_t ext_off;
    uint32_t magic;        /* 0x49535454 "ISTT" */
};
constexpr uint32_t SPAWN_STARTUP_MAGIC = 0x54545349u;
constexpr uint32_t SPAWN_STARTUP_FOOTER = 0x49535454u;
} // namespace

extern "C" { void tt_user32_set_startup_show(DWORD flags, WORD show); }
void tt_spawn_apply_startup(RTL_USER_PROCESS_PARAMETERS *pp)
{
    if (!pp || !tt_spawn_info) return;
    uint32_t sz = tt_spawn_info->size;
    if (sz > spawn_info_mapped) return;
    if (sz >= sizeof(tt_spawn_shared) && tt_spawn_info->reserved2_size &&
        tt_spawn_info->reserved2_off >= sizeof(tt_spawn_shared) &&
        tt_spawn_info->reserved2_off <= sz &&
        tt_spawn_info->reserved2_size <= sz - tt_spawn_info->reserved2_off) {
        uint16_t rlen = (uint16_t)(tt_spawn_info->reserved2_size > 0xFFFFu ? 0xFFFFu : tt_spawn_info->reserved2_size);
        if (void *rbuf = malloc(rlen)) {
            memcpy(rbuf, (const uint8_t *)tt_spawn_info + tt_spawn_info->reserved2_off, rlen);
            if (pp->RuntimeData.Buffer) free(pp->RuntimeData.Buffer);
            pp->RuntimeData.Length = rlen;
            pp->RuntimeData.MaximumLength = rlen;
            pp->RuntimeData.Buffer = (WCHAR *)rbuf;
        }
    }
    if (sz < sizeof(tt_spawn_shared) + sizeof(tt_spawn_startup_footer)) return;
    const uint8_t *base = (const uint8_t *)tt_spawn_info;
    uint32_t foot_off = sz - (uint32_t)sizeof(tt_spawn_startup_footer);
    tt_spawn_startup_footer foot;
    memcpy(&foot, base + foot_off, sizeof foot);
    if (foot.magic != SPAWN_STARTUP_FOOTER) return;
    if (foot.ext_off < sizeof(tt_spawn_shared) || foot.ext_off > foot_off ||
        foot_off - foot.ext_off < sizeof(tt_spawn_startup_ext)) return;
    tt_spawn_startup_ext ext;
    memcpy(&ext, base + foot.ext_off, sizeof ext);
    if (ext.magic != SPAWN_STARTUP_MAGIC || ext.total_size != foot_off - foot.ext_off) return;
    pp->StartingX = ext.dwX; pp->StartingY = ext.dwY;
    pp->CountX = ext.dwXSize; pp->CountY = ext.dwYSize;
    pp->CountCharsX = ext.dwXCountChars; pp->CountCharsY = ext.dwYCountChars;
    pp->FillAttribute = ext.dwFillAttribute;
    pp->WindowFlags = ext.dwFlags;
    pp->ShowWindowFlags = ext.wShowWindow;
    tt_user32_set_startup_show(ext.dwFlags, ext.wShowWindow);
    auto apply_str = [&](UNICODE_STRING &dst, uint32_t off, uint32_t chars, bool free_old) {
        if (chars > 32766u) chars = 32766u;
        uint64_t bytes = ((uint64_t)chars + 1u) * 2u;
        if (off < foot.ext_off + sizeof(tt_spawn_startup_ext) || off > foot_off || bytes > foot_off - off) return;
        WCHAR *buf = (WCHAR *)malloc((size_t)bytes);
        if (!buf) return;
        if (chars) memcpy(buf, base + off, (size_t)chars * 2u);
        buf[chars] = 0;
        if (free_old && dst.Buffer) free(dst.Buffer);
        dst.Buffer = buf;
        dst.Length = (USHORT)(chars * 2u);
        dst.MaximumLength = (USHORT)((chars + 1u) * 2u);
    };
    if (ext.str_present & 1u) apply_str(pp->DesktopInfo, ext.desktop_off, ext.desktop_chars, true);
    if (ext.str_present & 2u) apply_str(pp->WindowTitle, ext.title_off, ext.title_chars, true);
    if (ext.str_present & 4u) apply_str(pp->ShellInfo, ext.reserved_off, ext.reserved_chars, false);
    /* SCM-10: ConPTY child without explicit std handles gets CONIN$/CONOUT$ even when host has no TTY */
    if ((ext.console_flags & TT_SCON_PSEUDOCONSOLE) && !(tt_spawn_info->flags & TT_SPAWN_STD_EXPLICIT)) {
        extern HANDLE tt_console_open_conin(void);
        extern HANDLE tt_console_open_conout(void);
        HANDLE hin = tt_console_open_conin();
        HANDLE hout = tt_console_open_conout();
        HANDLE herr = nullptr;
        if (hout && hout != INVALID_HANDLE_VALUE) {
            if (!tt_duplicate_handle_internal((HANDLE)(LONG_PTR)-1, hout, (HANDLE)(LONG_PTR)-1, &herr, 0, TRUE, 2))
                herr = tt_console_open_conout();
        }
        if (hin && hin != INVALID_HANDLE_VALUE) { tt_handle_set_flags(hin, 1, 1); tt_std_handle_adopt(0, hin); }
        if (hout && hout != INVALID_HANDLE_VALUE) { tt_handle_set_flags(hout, 1, 1); tt_std_handle_adopt(1, hout); }
        if (herr && herr != INVALID_HANDLE_VALUE) { tt_handle_set_flags(herr, 1, 1); tt_std_handle_adopt(2, herr); }
    }
}

static bool spawn_read_startup_ext(tt_spawn_startup_ext *out)
{
    if (!tt_spawn_info) return false;
    uint32_t sz = tt_spawn_info->size;
    if (sz > spawn_info_mapped || sz < sizeof(tt_spawn_shared) + sizeof(tt_spawn_startup_footer)) return false;
    const uint8_t *base = (const uint8_t *)tt_spawn_info;
    uint32_t foot_off = sz - (uint32_t)sizeof(tt_spawn_startup_footer);
    tt_spawn_startup_footer foot;
    memcpy(&foot, base + foot_off, sizeof foot);
    if (foot.magic != SPAWN_STARTUP_FOOTER) return false;
    if (foot.ext_off < sizeof(tt_spawn_shared) || foot.ext_off > foot_off ||
        foot_off - foot.ext_off < sizeof(tt_spawn_startup_ext)) return false;
    tt_spawn_startup_ext ext;
    memcpy(&ext, base + foot.ext_off, sizeof ext);
    if (ext.magic != SPAWN_STARTUP_MAGIC || ext.total_size != foot_off - foot.ext_off) return false;
    *out = ext;
    return true;
}
static bool spawn_read_startup_ext_fds(int *in_fd_out, int *out_fd_out)
{
    tt_spawn_startup_ext ext;
    if (!spawn_read_startup_ext(&ext)) return false;
    if (in_fd_out) *in_fd_out = ext.pcon_in_fd;
    if (out_fd_out) *out_fd_out = ext.pcon_out_fd;
    return true;
}
bool tt_spawn_console_info(uint32_t *flags_out, int *pcon_w, int *pcon_h)
{
    tt_spawn_startup_ext ext;
    if (!spawn_read_startup_ext(&ext)) return false;
    if (flags_out) *flags_out = ext.console_flags;
    if (pcon_w) *pcon_w = ext.pcon_cols;
    if (pcon_h) *pcon_h = ext.pcon_rows;
    return true;
}

/* all of them (bug: the first 4096, the others were missing in the child) */
static std::vector<HANDLE> inheritable_handles(void)
{
    std::vector<HANDLE> v(4096);
    int n;
    while ((n = tt_handle_enum(v.data(), (int)v.size(), true)) == (int)v.size()) v.resize(v.size() * 2);
    v.resize((size_t)n);
    return v;
}
/* a handle of ours for PROC_THREAD_ATTRIBUTE_HANDLE_LIST: it must be open and inheritable */
static DWORD listed_handle_error(HANDLE h)
{
    h = tt_handle_untag(h);
    if (!tt::handle(h, 0)) return ERROR_INVALID_HANDLE;
    return tt_handle_flags(h) & 1 /* HANDLE_FLAG_INHERIT */ ? 0 : ERROR_INVALID_PARAMETER;
}
static DWORD spawn_child(spawn_opts &opt, PROCESS_INFORMATION_ *pi, tt::Ref *proc_out = nullptr, tt::Ref *thr_out = nullptr)
{
    if (opt.cmd.size() > 32766) return 206 /* ERROR_FILENAME_EXCED_RANGE */;   /* (recorded, sweep413 q1440.length; bug: the child got a part of it, or nothing) */
    if (opt.has_handle_list && opt.handle_list.size() > sizeof(HANDLE)) {   /* a handle twice in PROC_THREAD_ATTRIBUTE_HANDLE_LIST: ERROR_INVALID_PARAMETER (Win11 26100) */
        size_t n = opt.handle_list.size() / sizeof(HANDLE);
        HANDLE *l = (HANDLE *)malloc(n * sizeof(HANDLE));
        if (!l) return ERROR_NOT_ENOUGH_MEMORY;
        const HANDLE *src = (const HANDLE *)opt.handle_list.data();
        for (size_t i = 0; i < n; i++) l[i] = tt_handle_untag(src[i]);
        std::sort(l, l + n);
        bool dup = std::adjacent_find(l, l + n) != l + n;
        free(l);
        if (dup) return ERROR_INVALID_PARAMETER;
    }
    /* Windows resolves the executable image relative to the caller's current directory, never
     * lpCurrentDirectory. Canonicalize a relative opt.exe to an absolute path here (preserving
     * symlinks, matching tt_unix_to_win) before tt_anticheat_launcher, eos_bootstrapper auto-cwd,
     * and posix_spawn_file_actions_addchdir_np(&fa, opt.cwd) so a child chdir never breaks exec. */
    if (!opt.exe.empty() && opt.exe[0] != '/') {
        char *cwd = getcwd(NULL, 0);
        if (cwd) {
            std::string base = cwd;
            free(cwd);
            if (base.empty() || base.back() != '/') base += '/';
            opt.exe = base + opt.exe;
        }
    }
    { extern void tt_registry_flush(void); tt_registry_flush(); }   /* child reads the WAL; avoid full compaction storm on CreateProcess */
    /* the child's foreground permission (Windows: a process the foreground one starts may take the foreground): an
     * xdg_activation token in its host environment, used by its first window. Asked for now, so the compositor's round
     * trip overlaps the setup below. Not for hidden helpers, a console program without a console window
     * (CREATE_NO_WINDOW, DETACHED_PROCESS) or a batch file: a compositor may keep only its latest token (KWin), and a
     * launcher's helpers started right after the game would take the game's (review 241 M2). A GUI program keeps it with
     * DETACHED_PROCESS, which means nothing for it: launchers start games so. */
    bool hidden_helper = opt.batch || (opt.subsys == 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */ && opt.no_window_or_detached);
    struct child_tok { void *h; ~child_tok() { if (h) tt_wl_child_token_end(h, nullptr, 0); } } act = { hidden_helper ? nullptr : tt_wl_child_token_begin() };
    /* Easy Anti-Cheat's EOS bootstrapper (start_protected_game.exe; with TITANIA_EAC on, the default, src/anticheat.cpp)
     * starts the game with Linux system calls of its own instead of CreateProcess, from the directory it runs in
     * and with its Linux environment. So, unless the caller names a directory, it runs in its own (the game's), and the two
     * variables Ubisoft's launcher sets for the game in the Windows environment go into its Linux environment. */
    int ac_launcher = tt_anticheat_launcher(opt.exe.c_str());
    bool eos_bootstrapper = ac_launcher == 2;
    /* a game's BattlEye launcher: the builtin belauncher.exe runs in its place (src/anticheat.cpp) and gets the
     * original's path in PROTON_ORIG_LAUNCHER_NAME. Not when belauncher itself starts the original (suspended). The
     * game inherits the variable (as under Proton); a game that later restarts through its launcher is redirected
     * again (review 88 L6: the inherited variable made it run the real launcher), the old value replaced */
    if (ac_launcher == 3) {
        static const char16_t var[] = u"PROTON_ORIG_LAUNCHER_NAME=";
        static const char16_t host_var[] = u"TITANIA_ORIG_LAUNCHER_HOST=";
        extern bool tt_in_belauncher;
        std::string sb(PATH_MAX, '\0');
        std::string stub = tt_prefix_path(sb.data(), sb.size(), NULL, "drive_c/windows/system32/belauncher.exe");
        char *orig = tt_in_belauncher ? NULL : tt_unix_to_win(opt.exe.c_str());
        extern bool tt_belauncher_install(const char *prefix);   /* builtin_programs.cpp: the stub, only here */
        if (orig) tt_belauncher_install(tt_prefix);   /* its result is not the condition: another thread may be writing it */
        if (orig && is_pe(stub)) {
            for (size_t at = 0; at < opt.envb.size() && opt.envb[at]; ) {   /* drop inherited values */
                size_t l = std::char_traits<char16_t>::length(opt.envb.c_str() + at) + 1;
                if (!std::char_traits<char16_t>::compare(opt.envb.c_str() + at, var, sizeof var / 2 - 1) ||
                    !std::char_traits<char16_t>::compare(opt.envb.c_str() + at, host_var, sizeof host_var / 2 - 1))
                    opt.envb.erase(at, l);
                else at += l;
            }
            opt.envb.insert(opt.envb.size() - 1, ws(var) + Wu(orig) + ws(1, u'\0') + ws(host_var) + Wu(opt.exe.c_str()) + ws(1, u'\0'));
            if (opt.envb.size() > 1 && opt.envb[0] == u'\0') opt.envb.erase(0, 1);   /* the block was empty: no leading terminator */
            opt.exe = stub;
        }
        free(orig);
    }
    if (eos_bootstrapper && opt.cwd.empty()) { size_t sl = opt.exe.find_last_of('/'); if (sl != std::string::npos && sl) opt.cwd = opt.exe.substr(0, sl); }   /* a directory the caller names stays */

    extern bool tt_spawn_session0(void);
    auto envb_has_service_marker = [](const ws &envb) -> bool {
        static const char16_t svc[] = u"TITANIA_SERVICE=";
        for (const char16_t *p = envb.c_str(); *p; ) {
            size_t n = std::char_traits<char16_t>::length(p);
            if (n > 16 && !std::char_traits<char16_t>::compare(p, svc, 16)) return true;
            p += n + 1;
        }
        return false;
    };
    const bool child_session0 = tt_spawn_session0() || envb_has_service_marker(opt.envb);
    const bool leaving_session0 = tt_session0 && !child_session0;
    std::vector<std::string> sess_env;
    std::vector<std::string> explicit_win_keys;   /* uppercase ASCII keys explicitly supplied in lpEnvironment */
    if (leaving_session0) {
        extern std::vector<std::string> tt_session_env_load(void);
        extern bool tt_env_host_only(const char *e);
        sess_env = tt_session_env_load();
        if (!sess_env.empty()) {
            const char *te = getenv("TITANIA_TEST_ENV");
            const bool test_env = te && !strcmp(te, "1");
            auto up16 = [](char16_t c) { return c >= u'a' && c <= u'z' ? (char16_t)(c - 32) : c; };
            auto has_win_key = [&](const ws &key) -> bool {
                for (const char16_t *p = opt.envb.c_str(); *p; p += std::char_traits<char16_t>::length(p) + 1) {
                    size_t n = std::char_traits<char16_t>::length(p);
                    if (n <= key.size() || p[key.size()] != u'=') continue;
                    size_t i = 0;
                    for (; i < key.size(); i++) if (up16(p[i]) != up16(key[i])) break;
                    if (i == key.size()) return true;
                }
                return false;
            };
            if (opt.env_explicit) {
                for (const char16_t *p = opt.envb.c_str(); *p; p += std::char_traits<char16_t>::length(p) + 1) {
                    size_t n = std::char_traits<char16_t>::length(p);
                    size_t eq = 1;
                    while (eq < n && p[eq] != u'=') eq++;
                    if (eq < n) {
                        std::string k;
                        k.reserve(eq);
                        for (size_t i = 0; i < eq; i++) {
                            char16_t c = up16(p[i]);
                            k.push_back(c < 0x80 ? (char)c : '?');
                        }
                        explicit_win_keys.push_back(std::move(k));
                    }
                }
            }
            if (opt.envb.empty()) opt.envb.push_back(u'\0');
            auto add_win_entry = [&](const char *entry) {
                const char *eq = strchr(entry, '=');
                if (!eq || eq == entry) return;
                ws key = Wu(std::string(entry, (size_t)(eq - entry)).c_str());
                if (has_win_key(key)) return;
                ws kv = Wu(entry);
                opt.envb.insert(opt.envb.size() - 1, kv + ws(1, u'\0'));
                if (opt.envb.size() > 1 && opt.envb[0] == u'\0') opt.envb.erase(0, 1);
            };
            std::vector<const char *> winenv;
            for (const std::string &s : sess_env) {
                const char *e = s.c_str();
                if (!strncmp(e, "PATH=", 5) || !strncmp(e, "TEMP=", 5) || !strncmp(e, "TMP=", 4) || !strncmp(e, "TZ=", 3)) continue;
                if (!strncmp(e, "TITANIA_SERVICES_ENV=", 21)) continue;
                if (!strncmp(e, "TITANIA_WINENV_", 15) && e[15] && e[15] != '=') { winenv.push_back(e + 15); continue; }
                if (!strncmp(e, "TITANIA_", 8) && !test_env) continue;
                if (!test_env && tt_env_host_only(e)) continue;
                add_win_entry(e);
            }
            for (const char *w : winenv) add_win_entry(w);
        }
    }

    /* inherited handles: the explicit PROC_THREAD_ATTRIBUTE_HANDLE_LIST / PS_ATTRIBUTE_HANDLE_LIST or every inheritable one */
    std::vector<tt_inherit_entry> inh;
    uint32_t std_inherit[3] = {};   /* the inherited entries that are the child's std handles */
    std::vector<int> inh_fds;        /* temporary high copies, one per fd_slot */
    std::string inh_paths;           /* NUL-separated, offsets relative to the table end */
    auto discard_inh_sds = [&inh_paths]() {
        for (size_t i = 0; i < inh_paths.size(); ) {
            const char *s = inh_paths.c_str() + i;
            tt_object_sd_discard(s);
            i += strlen(s) + 1;
        }
        inh_paths.clear();
    };
    auto close_inh_fds = [&inh_fds]() { for (int f : inh_fds) close(f); inh_fds.clear(); };
    auto abort_inh = [&close_inh_fds, &discard_inh_sds]() { close_inh_fds(); discard_inh_sds(); };
    auto resolve_std = [](HANDLE sv) -> HANDLE {
        if (sv == (HANDLE)(LONG_PTR)-10 || sv == (HANDLE)(LONG_PTR)-11 || sv == (HANDLE)(LONG_PTR)-12)
            return tt_std_handle(-(int)(LONG_PTR)sv - 10);
        return sv;
    };
    auto is_console_std = [](HANDLE h) -> bool {
        if (!h || h == INVALID_HANDLE_VALUE) return false;
        tt::Ref o = tt::handle(tt_handle_untag(h), 0);
        if (!o) return false;
        if (o->type == TT_OBJ_CUSTOM &&
            (o->u.custom.kind == TT_CSB_KIND || o->u.custom.kind == TT_CIB_KIND ||
             o->u.custom.kind == TT_CONDRV_IN_KIND || o->u.custom.kind == TT_CONDRV_OUT_KIND))
            return true;
        return o->type == TT_OBJ_FILE && !o->u.file.path && !o->u.file.pipe && o->u.file.fd >= 0 && o->u.file.fd <= 2;
    };
    std::vector<struct stat> sections;   /* the files of the inherited sections, held for the child below */
    auto keep_section = [&](tt_object *o) {
        struct stat s;
        if (o && o->type == TT_OBJ_MAPPING && (o->u.mapping.prot & 0x1800000u) == 0x800000u /* SEC_FILE, not SEC_IMAGE */ && !fstat(o->u.mapping.fd, &s)) sections.push_back(s);
    };
    auto in_inh = [&](uint32_t hv) -> bool {
        for (const tt_inherit_entry &e : inh) if (e.handle == hv) return true;
        return false;
    };
    if (opt.inherit) {
        const bool other_parent = opt.attr_ppid && opt.attr_ppid != (DWORD)getpid();
        /* PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: the inheritable handles are that process's. 1: inherited; 0: it has none of that value; -1: no descriptor left */
        auto from_parent = [&](uint32_t hv) -> int {
            extern tt_object *tt_hbroker_get(pid_t pid, uint32_t handle, bool close_source, DWORD *access, DWORD *err, uint8_t *hflags);
            DWORD acc = 0, gerr = 0; uint8_t hflags = 0;
            tt::Ref o(tt_hbroker_get((pid_t)opt.attr_ppid, hv, false, &acc, &gerr, &hflags));
            if (!o || !(hflags & 1u)) return 0;   /* (closed and reused as non-inheritable) */
            tt_inherit_entry e; int fd = -1; std::string path;
            if (!object_export_obj((HANDLE)(uintptr_t)hv, acc, o.get(), &e, &fd, &path)) return fd == -2 ? -1 : 1;   /* (1: a kind that cannot cross) */
            if (o->type == TT_OBJ_FILE && o->u.file.sock) tt_sock_mark_shared(o.get());
            keep_section(o.get());
            e.handle = hv;
            e.pad = acc;
            e.type |= TT_INH_HFLAGS_PRESENT | ((hflags & 3u) << 24);
            if (!path.empty()) { e.path_off = (uint32_t)inh_paths.size() + 1; inh_paths += path; inh_paths += '\0'; }
            if (fd >= 0) { e.fd_slot = (uint32_t)inh_fds.size(); inh_fds.push_back(fd); }
            inh.push_back(e);
            return 1;
        };
        if (!opt.has_handle_list && other_parent) {
            uint32_t cursor = 0;
            for (;;) {   /* (hv grows each time) */
                uint32_t hv = 0;
                if (tt_hbroker_job((pid_t)opt.attr_ppid, cursor, 0, 0x80000001u /* JOB_SERVE_ENUM_INH */, &hv) || hv <= cursor) break;
                cursor = hv;
                if (from_parent(hv) < 0) { abort_inh(); return ERROR_TOO_MANY_OPEN_FILES; }
            }
        } else {
            std::vector<HANDLE> hs_inh;
            const HANDLE *hptr = nullptr;
            size_t hcnt = 0;
            if (opt.has_handle_list) {
                hptr = (const HANDLE *)opt.handle_list.data();
                hcnt = opt.handle_list.size() / sizeof(HANDLE);
            } else {
                hs_inh = inheritable_handles();
                hptr = hs_inh.data();
                hcnt = hs_inh.size();
            }
            for (size_t hi = 0; hi < hcnt; hi++) {
                HANDLE h = hptr[hi];
                tt_inherit_entry e; int fd; std::string path;
                h = tt_handle_untag(h);   /* (bug: a tagged handle in PROC_THREAD_ATTRIBUTE_HANDLE_LIST was skipped) */
                if ((intptr_t)h < 0) continue;
                if (other_parent) {   /* never ours, as recorded (sweep413, q1440.parent) */
                    const int got = from_parent((uint32_t)(uintptr_t)h);
                    if (got > 0) continue;
                    abort_inh();
                    return got ? ERROR_TOO_MANY_OPEN_FILES : ERROR_INVALID_PARAMETER;
                }
                tt_object *exp_raw = nullptr;
                if (!tt_object_export_ref(h, &e, &fd, &path, &exp_raw)) {
                    if (fd != -2) continue;   /* a kind that cannot cross (threads...) */
                    TT_TRACE("CreateProcess: handle %p not inherited: no descriptor free for it\n", h);
                    abort_inh();
                    return ERROR_TOO_MANY_OPEN_FILES;
                }
                tt::Ref exp_ref(exp_raw);
                if (exp_ref && exp_ref->type == TT_OBJ_FILE && exp_ref->u.file.sock) tt_sock_mark_shared(exp_ref.get());
                keep_section(exp_ref.get());
                e.type |= TT_INH_HFLAGS_PRESENT | ((tt_handle_flags(h) & 3u) << 24);
                if (!path.empty()) { e.path_off = (uint32_t)inh_paths.size() + 1; inh_paths += path; inh_paths += '\0'; }
                if (fd >= 0) { e.fd_slot = (uint32_t)inh_fds.size(); inh_fds.push_back(fd); }
                inh.push_back(e);
            }
        }
    }
    bool std_explicit = !opt.from_ntcup;
    int std_fd[3] = { 0, 1, 2 };
    if (opt.from_ntcup) {
        if (opt.inherit) {
            for (int i = 0; i < 3; i++) {
                HANDLE sv = tt_handle_untag(resolve_std(opt.use_std_handles ? opt.std_handles[i] : opt.inherit_std_handles ? tt_std_handle(i) : nullptr));
                if (sv && in_inh((uint32_t)(uintptr_t)sv)) std_inherit[i] = (uint32_t)(uintptr_t)sv;
            }
        }
        if (opt.use_std_handles) {
            std_fd[0] = fd_of(opt.std_handles[0]);
            std_fd[1] = fd_of(opt.std_handles[1]);
            std_fd[2] = fd_of(opt.std_handles[2]);
        } else if (opt.inherit && opt.inherit_std_handles) {
            for (int i = 0; i < 3; i++) {
                HANDLE h = tt_std_handle(i);
                int f = h && (tt_handle_flags(h) & 1 /* HANDLE_FLAG_INHERIT */) ? fd_of(h) : -1;
                if (f >= 0) std_fd[i] = f;
            }
        }
    } else {
        /* Win10/11 CreateProcess std-handle inheritance rules */
        bool is_cui = opt.batch || (opt.subsys == 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */);
        std_fd[0] = std_fd[1] = std_fd[2] = -1;
        if (opt.use_std_handles) {
            if (opt.inherit) {
                for (int i = 0; i < 3; i++) {
                    HANDLE sv = resolve_std(opt.std_handles[i]);
                    if (!is_cui && is_console_std(sv)) continue;
                    if (sv == INVALID_HANDLE_VALUE) { std_inherit[i] = 0xFFFFFFFFu; continue; }
                    HANDLE usv = tt_handle_untag(sv);
                    if (!usv) continue;
                    std_inherit[i] = (uint32_t)(uintptr_t)usv;
                    if (in_inh(std_inherit[i])) std_fd[i] = fd_of(usv);
                }
            } else if (is_cui && opt.has_pcon && !opt.detached) {
                /* Win10/11: CUI + pseudoconsole + STARTF_USESTDHANDLES + bInheritHandles=FALSE
                 * falls back to the pseudoconsole's default console handles (FILE_TYPE_CHAR). */
                std_explicit = false;
            }
        } else if (!opt.detached) {
            auto export_cui_std = [&](HANDLE usv, uint32_t hv, DWORD *err_out) -> bool {
                if (in_inh(hv)) return true;
                if ((intptr_t)usv < 0) return false;
                tt_inherit_entry e; int fd; std::string path; tt_object *exp_raw = nullptr;
                if (!tt_object_export_ref(usv, &e, &fd, &path, &exp_raw)) {
                    if (fd == -2) *err_out = ERROR_TOO_MANY_OPEN_FILES;
                    return false;
                }
                tt::Ref exp_ref(exp_raw);
                if (exp_ref && exp_ref->type == TT_OBJ_FILE && exp_ref->u.file.sock) tt_sock_mark_shared(exp_ref.get());
                keep_section(exp_ref.get());
                e.type |= TT_INH_HFLAGS_PRESENT | ((tt_handle_flags(usv) & 3u) << 24);
                if (!path.empty()) { e.path_off = (uint32_t)inh_paths.size() + 1; inh_paths += path; inh_paths += '\0'; }
                if (fd >= 0) { e.fd_slot = (uint32_t)inh_fds.size(); inh_fds.push_back(fd); }
                inh.push_back(e);
                return true;
            };
            if (is_cui && opt.has_pcon) {
                /* SCM-10: CUI child in a pseudoconsole without STARTF_USESTDHANDLES always gets CONIN$/CONOUT$ */
                std_explicit = false;
            } else if (opt.inherit) {
                for (int i = 0; i < 3; i++) {
                    HANDLE sv = opt.inherit_std_handles ? resolve_std(tt_std_handle(i)) : nullptr;
                    if (!is_cui && is_console_std(sv)) continue;
                    if (sv == INVALID_HANDLE_VALUE) { std_inherit[i] = 0xFFFFFFFFu; continue; }
                    HANDLE usv = tt_handle_untag(sv);
                    if (!usv) continue;
                    uint32_t hv = (uint32_t)(uintptr_t)usv;
                    if (is_cui && !opt.has_handle_list) {
                        DWORD eerr = 0;
                        export_cui_std(usv, hv, &eerr);
                        if (eerr) { abort_inh(); return eerr; }
                    }
                    std_inherit[i] = hv;
                    if (in_inh(hv)) std_fd[i] = fd_of(usv);
                }
            } else if (is_cui) {
                /* Win10/11 CUI child without STARTF_USESTDHANDLES and bInheritHandles=FALSE implicitly duplicates valid
                 * parent std handles. */
                for (int i = 0; i < 3; i++) {
                    HANDLE sv = resolve_std(tt_std_handle(i));
                    if (!sv || sv == INVALID_HANDLE_VALUE) continue;
                    HANDLE usv = tt_handle_untag(sv);
                    if (!usv || (intptr_t)usv < 0) continue;
                    uint32_t hv = (uint32_t)(uintptr_t)usv;
                    DWORD eerr = 0;
                    if (!export_cui_std(usv, hv, &eerr)) {
                        if (eerr) { abort_inh(); return eerr; }
                        continue;
                    }
                    std_inherit[i] = hv;
                    std_fd[i] = fd_of(usv);
                }
            }
        }
    }
    /* its open files and its program file are held for it until it has registered them (share.cpp): entries without a type, the last ones */
    std::vector<tt_share_hold> holds;
    struct stat hst;
    for (const struct stat &s : sections) tt_share_hand_over(holds, s, 0, 0, false, true);
    extern void tt_share_hand_over_obj(std::vector<tt_share_hold> &v, int fd, const struct stat &st, uint64_t obj_id);
    for (const tt_inherit_entry &e : inh)
        if ((e.type & 0xFFFFu) == TT_OBJ_FILE && (e.flags & 0x8010u) == 0x8000u && !fstat(inh_fds[e.fd_slot], &hst)) {
            tt_share_hand_over(holds, hst, (e.flags >> 8) & 7, (e.flags >> 11) & 7, false);
            if (e.b && !(e.flags & (3u << 16))) tt_share_hand_over_obj(holds, inh_fds[e.fd_slot], hst, e.b);
        }
    /* RH-26: keep an open fd to opt.exe across posix_spawn so an immediate rename cannot stop the child from loading it. */
    struct stat exe_st = {};
    struct exe_fd_guard { int fd; ~exe_fd_guard() { if (fd >= 0) close(fd); } } exe_fg{ tt_open_regular_ro(opt.exe.c_str(), &exe_st) };
    bool has_exe_st = exe_fg.fd >= 0;
    if (has_exe_st) {
        int fl = fcntl(exe_fg.fd, F_GETFL);
        if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(exe_fg.fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    if (has_exe_st) tt_share_hand_over(holds, exe_st, 0, 0, true);
    else if (!stat(opt.exe.c_str(), &hst)) tt_share_hand_over(holds, hst, 0, 0, true);
    for (const tt_share_hold &h : holds) {
        tt_inherit_entry e = {};
        e.type = TT_OBJ_FREE; e.flags = h.what; e.a = h.dev; e.b = h.ino; e.fd_slot = (uint32_t)inh_fds.size();
        inh_fds.push_back(h.fd);
        inh.push_back(e);
    }
    /* the child's dup2s into 3.. (the page, then these, then the end pipe + pcon + page_fd + exe_fd) run in order: none of ours below them */
    int fd_floor = 10 + (int)inh_fds.size();
    for (int &f : inh_fds)
        if (!fd_at_least(f, fd_floor)) {
            abort_inh();
            return ERROR_TOO_MANY_OPEN_FILES;
        }
    if (exe_fg.fd >= 0 && !fd_at_least(exe_fg.fd, fd_floor)) { close(exe_fg.fd); exe_fg.fd = -1; }
    if (opt.pcon_in_fd >= 0 && !fd_at_least(opt.pcon_in_fd, fd_floor)) { abort_inh(); return ERROR_TOO_MANY_OPEN_FILES; }
    if (opt.pcon_out_fd >= 0 && !fd_at_least(opt.pcon_out_fd, fd_floor)) { abort_inh(); return ERROR_TOO_MANY_OPEN_FILES; }

    /* the shared page (uint32_t wire offsets in tt_spawn_shared) */
    uint64_t hdr64 = (sizeof(tt_spawn_shared) + sizeof(tt_spawn_times) + sizeof(tt_spawn_creator) + sizeof(tt_spawn_mitigation) +
                      sizeof(tt_spawn_xstate) + sizeof(tt_spawn_job_ext) + 15u) & ~15ull;
    uint64_t inh_off64 = (hdr64 + ((uint64_t)opt.cmd.size() + 1u) * 2u + (uint64_t)opt.envb.size() * 2u + 7u) & ~7ull;
    uint32_t r2_size = opt.reserved2 && opt.reserved2_size ? opt.reserved2_size : 0;
    uint64_t size64 = inh_off64 + (uint64_t)inh.size() * sizeof(tt_inherit_entry) + (uint64_t)inh_paths.size() + 1u;
    uint64_t r2_off64 = (size64 + 7u) & ~7ull;
    if (r2_size) size64 = r2_off64 + r2_size;
    /* Reserve generous inline overflow slots for nested jobs beyond the 4 legacy slots in tt_spawn_shared */
    uint32_t job_ext_cap = 32u;
    {
        size_t est = 32u;
        if (tt_spawn_info) est += __atomic_load_n(&tt_spawn_info->job_n, __ATOMIC_ACQUIRE);
        if (est > job_ext_cap && est <= 4096u) job_ext_cap = (uint32_t)est;
    }
    uint64_t job_ext_off64 = (size64 + 7u) & ~7ull;
    size64 = job_ext_off64 + (uint64_t)job_ext_cap * sizeof(tt_job_slot);
    /* the child's primary token (CreateProcessAsUser's / PS_ATTRIBUTE_TOKEN, or ours when it is restricted), and room for
     * its primary thread's impersonation token when it starts suspended (SetThreadToken before ResumeThread) */
    /* taken once (review 145 L4: sized and written in two steps, a token changed in between gave the child the default,
     * unrestricted token) */
    std::vector<uint8_t> tok_blob;
    extern void tt_spawn_parent_enter(DWORD pid);
    extern void tt_spawn_parent_leave(void);
    struct as_parent { bool on; ~as_parent() { if (on) tt_spawn_parent_leave(); } } as_parent_{ opt.attr_ppid != 0 };
    if (opt.attr_ppid) tt_spawn_parent_enter(opt.attr_ppid);
    for (int tries = 0;; tries++) {
        uint32_t n = tt_spawn_token_blob(NULL, 0);
        if (!tt::try_vec_grow(tok_blob, n)) { abort_inh(); return ERROR_NOT_ENOUGH_MEMORY; }
        tok_blob.resize(n);
        if (!n || tt_spawn_token_blob(tok_blob.data(), n) == n) break;
        if (tries == 8) { abort_inh(); return ERROR_NOT_ENOUGH_MEMORY; }   /* (changing all the time) */
    }
    uint32_t tok_size = (uint32_t)tok_blob.size();
    uint64_t tok_off64 = (size64 + 7u) & ~7ull;
    if (tok_size) size64 = tok_off64 + tok_size;
    std::vector<BYTE> proc_sd_blob, thr_sd_blob;
    if (opt.proc_sa) tt_sa_build_sd_for_type(TT_OBJ_PROCESS, 0, opt.proc_sa, &proc_sd_blob);
    if (opt.thread_sa) tt_sa_build_sd_for_type(TT_OBJ_THREAD, 0, opt.thread_sa, &thr_sd_blob);
    uint32_t proc_sd_size = (uint32_t)proc_sd_blob.size();
    uint64_t proc_sd_off64 = (size64 + 7u) & ~7ull;
    if (proc_sd_size) size64 = proc_sd_off64 + proc_sd_size;
    uint32_t thr_sd_size = (uint32_t)thr_sd_blob.size();
    uint64_t thr_sd_off64 = (size64 + 7u) & ~7ull;
    if (thr_sd_size) size64 = thr_sd_off64 + thr_sd_size;
    if (size64 > (uint64_t)UINT32_MAX - 0x40000u || size64 > (uint64_t)SIZE_MAX) { abort_inh(); return ERROR_NOT_ENOUGH_MEMORY; }
    uint32_t hdr = (uint32_t)hdr64, inh_off = (uint32_t)inh_off64, r2_off = (uint32_t)r2_off64;
    uint32_t tok_off = (uint32_t)tok_off64;
    uint32_t proc_sd_off = (uint32_t)proc_sd_off64, thr_sd_off = (uint32_t)thr_sd_off64;
    uint32_t size = (uint32_t)size64;
    bool is_cui_child = opt.batch || (opt.subsys == 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */);
    bool parent_has_con = tt_console_attached();
    bool new_con_flag = (opt.creation_flags & 0x10u /* CREATE_NEW_CONSOLE */) != 0;
    bool no_win_flag = (opt.creation_flags & 0x08000000u /* CREATE_NO_WINDOW */) != 0;
    uint32_t scon_flags = 0;
    bool child_no_console = !is_cui_child || opt.detached;
    if (!child_no_console) {
        if (opt.has_pcon) {
            scon_flags = TT_SCON_OWN_CONSOLE | TT_SCON_PSEUDOCONSOLE;
        } else if (new_con_flag || no_win_flag || !parent_has_con) {
            scon_flags = TT_SCON_OWN_CONSOLE | ((!new_con_flag && no_win_flag) ? TT_SCON_NO_WINDOW : 0u);
        } else {
            scon_flags = TT_SCON_INHERIT_CON;
            int pin = tt_pcon_in_fd(), pout = tt_pcon_out_fd();
            if (pin >= 0) {
                opt.pcon_in_fd = fcntl(pin, F_DUPFD_CLOEXEC, fd_floor);
                if (opt.pcon_in_fd < 0) { abort_inh(); return ERROR_TOO_MANY_OPEN_FILES; }
            }
            if (pout >= 0) {
                opt.pcon_out_fd = fcntl(pout, F_DUPFD_CLOEXEC, fd_floor);
                if (opt.pcon_out_fd < 0) { abort_inh(); return ERROR_TOO_MANY_OPEN_FILES; }
            }
        }
    }
    opt.ctrl_console = is_cui_child && (scon_flags & TT_SCON_INHERIT_CON) != 0;
    bool write_startup_ext = opt.has_startup || scon_flags != 0;
    uint32_t st_off = 0, st_d_off = 0, st_t_off = 0, st_r_off = 0, st_foot_off = 0;
    uint32_t st_d_len = 0, st_t_len = 0, st_r_len = 0;
    if (write_startup_ext) {
        st_off = (size + 7) & ~7u;
        uint32_t cur = st_off + (uint32_t)sizeof(tt_spawn_startup_ext);
        if (opt.has_desktop) { st_d_off = cur; st_d_len = (uint32_t)std::min<size_t>(opt.si_desktop.size(), 32766u); cur += (st_d_len + 1u) * 2u; }
        if (opt.has_title) { st_t_off = cur; st_t_len = (uint32_t)std::min<size_t>(opt.si_title.size(), 32766u); cur += (st_t_len + 1u) * 2u; }
        if (opt.has_reserved) { st_r_off = cur; st_r_len = (uint32_t)std::min<size_t>(opt.si_reserved.size(), 32766u); cur += (st_r_len + 1u) * 2u; }
        st_foot_off = (cur + 7) & ~7u;
        size = st_foot_off + (uint32_t)sizeof(tt_spawn_startup_footer);
    }
    bool want_imp = opt.suspended || opt.proc_suspended;
    if (want_imp && size > UINT32_MAX - 7u) { abort_inh(); return ERROR_NOT_ENOUGH_MEMORY; }
    uint32_t imp_off = want_imp ? ((size + 7u) & ~7u) : 0u;
    int mfd = memfd_create("titania-spawn", MFD_CLOEXEC);
    if (mfd < 0 || !fd_at_least(mfd, fd_floor)) { const int e = errno; if (mfd >= 0) close(mfd); abort_inh(); return e == ENOMEM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_TOO_MANY_OPEN_FILES; }
    if (!tt_fd_fill(mfd, size)) { close(mfd); abort_inh(); return ERROR_NOT_ENOUGH_MEMORY; }
    tt_spawn_shared *sh = (tt_spawn_shared *)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (sh == MAP_FAILED) { close(mfd); abort_inh(); return ERROR_NOT_ENOUGH_MEMORY; }
    sh->magic = SPAWN_MAGIC; sh->size = size;
    sh->suspended = (opt.suspended ? 1u : 0u) | (opt.proc_suspended ? 2u : 0u) | (opt.job_hold ? 4u : 0u);
    sh->cmdline_off = hdr; sh->cmdline_chars = (uint32_t)opt.cmd.size();
    if (tt_spawn_job_ext *je = spawn_job_ext(sh)) { je->cap = job_ext_cap; je->off = (uint32_t)job_ext_off64; }
    memcpy((BYTE *)sh + hdr, opt.cmd.c_str(), (opt.cmd.size() + 1) * 2);
    sh->env_off = hdr + (uint32_t)(opt.cmd.size() + 1) * 2; sh->env_chars = (uint32_t)opt.envb.size();
    memcpy((BYTE *)sh + sh->env_off, opt.envb.data(), opt.envb.size() * 2);
    sh->inherit_off = inh_off; sh->inherit_count = (uint32_t)inh.size();
    extern bool tt_spawn_elevated(void);
    sh->flags = tt_spawn_elevated() ? TT_SPAWN_ELEVATED : 0;   /* runas / COM's Explorer */
    if (tok_size) {   /* a token of its own (CreateProcessAsUser, a restricted creator's): its elevation (review 145 F2) */
        extern int tt_token_blob_elevated(const uint8_t *, uint32_t);
        sh->flags = tt_token_blob_elevated(tok_blob.data(), tok_size) > 0 ? TT_SPAWN_ELEVATED : 0;
    }
    /* console process group: CREATE_NEW_PROCESS_GROUP makes the child the root of a new one (its id is the
     * child's, Ctrl+C starts disabled there); else it joins ours. The Ctrl+C-ignored state is inherited. */
    sh->ctrl_group = opt.new_group ? 0 : tt_console_ctrl_group();
    sh->parent_pid = (uint32_t)getpid();
    if (opt.attr_ppid) { sh->attr_ppid = opt.attr_ppid; sh->flags |= TT_SPAWN_PARENT_ATTR; }
    { extern uint64_t tt_spawn_affinity(DWORD parent); spawn_times(sh)->affinity = tt_spawn_affinity(opt.attr_ppid); }
    if ((opt.new_group && !new_con_flag) || tt_ctrl_c_ignored()) sh->flags |= TT_SPAWN_CTRL_C_OFF;
    extern DWORD tt_spawn_priority_class(DWORD flags);
    sh->flags |= (uint32_t)__builtin_ctz(tt_spawn_priority_class(opt.creation_flags)) << SPAWN_CLASS_SHIFT;
    if (child_no_console) sh->flags |= TT_SPAWN_NO_CONSOLE;   /* GUI child or DETACHED_PROCESS: no console */
    memcpy(sh->std_inherit, std_inherit, sizeof std_inherit);
    sh->flags |= TT_SPAWN_HAS_STD | (std_explicit ? TT_SPAWN_STD_EXPLICIT : 0u);
    uint32_t paths_base = inh_off + (uint32_t)(inh.size() * sizeof(tt_inherit_entry));
    for (tt_inherit_entry &e : inh) if (e.path_off) e.path_off = paths_base + e.path_off - 1;
    if (!inh.empty()) memcpy((BYTE *)sh + inh_off, inh.data(), inh.size() * sizeof(tt_inherit_entry));
    if (!inh_paths.empty()) memcpy((BYTE *)sh + paths_base, inh_paths.data(), inh_paths.size());
    if (r2_size) { memcpy((BYTE *)sh + r2_off, opt.reserved2, r2_size); sh->reserved2_off = r2_off; sh->reserved2_size = r2_size; }
    sh->flags |= TT_SPAWN_HAS_TOKEN;
    if (child_session0) sh->flags |= TT_SPAWN_SESSION0;   /* a service's child stays in session 0 (review 265b M1) */
    /* DEBUG_PROCESS / DEBUG_ONLY_THIS_PROCESS, PS_ATTRIBUTE_DEBUG_PORT, or a debuggee's child that is debugged with it:
     * it waits for the port (debugapi.cpp) before any DllMain */
    bool has_explicit_dbg = opt.debug_port != nullptr;
    bool debugged = has_explicit_dbg || (opt.debug_flags & 3) || (!opt.no_debug_inherit && tt_dbg_inherited(opt.debug_flags));
    bool dbg_only_this = (opt.debug_flags & 2) != 0 || (has_explicit_dbg && opt.no_debug_inherit);
    if (debugged) sh->flags |= TT_SPAWN_DEBUG | (dbg_only_this ? TT_SPAWN_DEBUG_ONLY_THIS : 0);
    if (tok_size) { memcpy((uint8_t *)sh + tok_off, tok_blob.data(), tok_size); sh->token_off = tok_off; sh->token_size = tok_size; }
    if (want_imp) { sh->imp_off = imp_off; sh->imp_cap = UINT32_MAX; }
    if (proc_sd_size || thr_sd_size) {
        sh->flags |= TT_SPAWN_HAS_SDS;
        if (proc_sd_size) { memcpy((uint8_t *)sh + proc_sd_off, proc_sd_blob.data(), proc_sd_size); sh->proc_sd_off = proc_sd_off; sh->proc_sd_size = proc_sd_size; }
        if (thr_sd_size) { memcpy((uint8_t *)sh + thr_sd_off, thr_sd_blob.data(), thr_sd_size); sh->thr_sd_off = thr_sd_off; sh->thr_sd_size = thr_sd_size; }
    }
    if (write_startup_ext) {
        tt_spawn_startup_ext ext = {};
        ext.magic = SPAWN_STARTUP_MAGIC;
        ext.total_size = st_foot_off - st_off;
        ext.dwX = opt.si_x; ext.dwY = opt.si_y;
        ext.dwXSize = opt.si_xsize; ext.dwYSize = opt.si_ysize;
        ext.dwXCountChars = opt.si_xchars; ext.dwYCountChars = opt.si_ychars;
        ext.dwFillAttribute = opt.si_fill; ext.dwFlags = opt.si_flags;
        ext.wShowWindow = opt.si_show;
        ext.str_present = (uint16_t)((opt.has_desktop ? 1u : 0u) | (opt.has_title ? 2u : 0u) | (opt.has_reserved ? 4u : 0u));
        ext.desktop_off = st_d_off; ext.desktop_chars = st_d_len;
        ext.title_off = st_t_off; ext.title_chars = st_t_len;
        ext.reserved_off = st_r_off; ext.reserved_chars = st_r_len;
        ext.console_flags = scon_flags;
        ext.pcon_cols = opt.pcon_cols;
        ext.pcon_rows = opt.pcon_rows;
        ext.pcon_in_fd = -1;
        ext.pcon_out_fd = -1;
        memcpy((uint8_t *)sh + st_off, &ext, sizeof ext);
        auto write_ws = [&](uint32_t off, const ws &s, uint32_t len) {
            if (len) memcpy((uint8_t *)sh + off, s.data(), (size_t)len * 2u);
            WCHAR nul = 0; memcpy((uint8_t *)sh + off + (size_t)len * 2u, &nul, 2u);
        };
        if (opt.has_desktop) write_ws(st_d_off, opt.si_desktop, st_d_len);
        if (opt.has_title) write_ws(st_t_off, opt.si_title, st_t_len);
        if (opt.has_reserved) write_ws(st_r_off, opt.si_reserved, st_r_len);
        tt_spawn_startup_footer foot = { st_off, SPAWN_STARTUP_FOOTER };
        memcpy((uint8_t *)sh + st_foot_off, &foot, sizeof foot);
    }

    /* descriptors: 0-2, the shared page at 3, inherited objects at 4.., nothing else */
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    int std_tmp[3] = { -1, -1, -1 };
    /* the dup2s run in order: copy any source among 0-2 so earlier dup2s cannot clobber it and dup2 clears O_CLOEXEC */
    for (int i = 0; i < 3; i++)
        if (std_fd[i] >= 0 && std_fd[i] < 3 && (std_tmp[i] = fcntl(std_fd[i], F_DUPFD_CLOEXEC, 3)) >= 0) std_fd[i] = std_tmp[i];
    auto close_std_tmp = [&std_tmp]() { for (int f : std_tmp) if (f >= 0) close(f); };
    for (int i = 0; i < 3; i++) {
        if (std_fd[i] < 0) posix_spawn_file_actions_addopen(&fa, i, "/dev/null", i ? O_WRONLY : O_RDONLY, 0);
        else posix_spawn_file_actions_adddup2(&fa, std_fd[i], i);
    }
    posix_spawn_file_actions_adddup2(&fa, mfd, 3);
    for (size_t i = 0; i < inh_fds.size(); i++) posix_spawn_file_actions_adddup2(&fa, inh_fds[i], 4 + (int)i);
    /* the end pipe of its primary thread, after the inherited ones: the child writes to it when that thread ends,
     * and it closes with the process */
    int end_pipe[2] = { -1, -1 };
    auto close_end_pipe = [&end_pipe]() { for (int &f : end_pipe) if (f >= 0) { close(f); f = -1; } };
    if (pipe2(end_pipe, O_CLOEXEC) || !fd_at_least(end_pipe[1], fd_floor)) {   /* (bug: started without one, and the thread id was 0) */
        close_end_pipe(); posix_spawn_file_actions_destroy(&fa); close_std_tmp(); abort_inh(); close(mfd); munmap(sh, size);
        return ERROR_TOO_MANY_OPEN_FILES;
    }
    int next_fd = 4 + (int)inh_fds.size();
    sh->main_end_fd = next_fd++;
    sh->flags |= TT_SPAWN_MAIN_THREAD | TT_SPAWN_HAS_PEB;
    posix_spawn_file_actions_adddup2(&fa, end_pipe[1], sh->main_end_fd);
    if (write_startup_ext && (opt.pcon_in_fd >= 0 || opt.pcon_out_fd >= 0)) {
        tt_spawn_startup_ext ext;
        memcpy(&ext, (const uint8_t *)sh + st_off, sizeof ext);
        if (opt.pcon_in_fd >= 0) {
            ext.pcon_in_fd = next_fd++;
            posix_spawn_file_actions_adddup2(&fa, opt.pcon_in_fd, ext.pcon_in_fd);
        }
        if (opt.pcon_out_fd >= 0) {
            ext.pcon_out_fd = next_fd++;
            posix_spawn_file_actions_adddup2(&fa, opt.pcon_out_fd, ext.pcon_out_fd);
        }
        memcpy((uint8_t *)sh + st_off, &ext, sizeof ext);
    }
    int page_fd = opt.job_hold ? tt_own_page_fd() : -1;
    if (page_fd >= 0 && !fd_at_least(page_fd, fd_floor)) { close(page_fd); page_fd = -1; }
    if (page_fd >= 0) posix_spawn_file_actions_adddup2(&fa, page_fd, spawn_creator(sh)->page_fd = next_fd++);
    spawn_creator(sh)->holds_job = opt.holds_job;
    if (opt.has_mit) {
        tt_spawn_mitigation *sm = spawn_mitigation(sh);
        sm->mit[0] = opt.mit[0]; sm->mit[1] = opt.mit[1];
        sm->child_policy = opt.child_policy; sm->has_mit = 1u;
    }
    int child_exe_fd = -1;
    if (exe_fg.fd >= 0) {
        child_exe_fd = next_fd++;
        posix_spawn_file_actions_adddup2(&fa, exe_fg.fd, child_exe_fd);
    }
    posix_spawn_file_actions_addclosefrom_np(&fa, next_fd);
    if (!opt.cwd.empty()) posix_spawn_file_actions_addchdir_np(&fa, opt.cwd.c_str());

    std::vector<char *> envp;
    std::vector<std::string> synced;   /* owns the strings synced from the child's Windows environment */
    static const char *const eos_vars[] = { "UPLAY_ARGUMENTS", "UPC_GAME_STARTER_RUNNING" };
    static const char *const rt_vars[] = { "PROTON_EAC_RUNTIME", "PROTON_BATTLEYE_RUNTIME" };
    auto sync_win_var = [&](const char *name) {
        ws key = Wu(name);
        for (const char16_t *p = opt.envb.c_str(); *p; p += std::char_traits<char16_t>::length(p) + 1) {
            size_t n = std::char_traits<char16_t>::length(p);
            if (n <= key.size() || p[key.size()] != u'=') continue;
            size_t i = 0;
            auto up = [](char16_t c) { return c >= u'a' && c <= u'z' ? (char16_t)(c - 32) : c; };   /* names are case-insensitive */
            for (; i < key.size(); i++) if (up(p[i]) != up(key[i])) break;
            if (i < key.size()) continue;
            tt::U8 val((const WCHAR *)(p + key.size() + 1));
            if (!val.c_str()) return false;
            synced.push_back(std::string(name) + "=" + val.c_str());
            return true;
        }
        return false;
    };
    if (eos_bootstrapper)
        for (const char *name : eos_vars) sync_win_var(name);
    bool synced_rt[2] = { false, false };
    for (size_t ri = 0; ri < 2; ri++) synced_rt[ri] = sync_win_var(rt_vars[ri]);
    auto is_replaced_var = [&](const char *e) {
        if (eos_bootstrapper)
            for (const char *name : eos_vars) { size_t l = strlen(name); if (!strncmp(e, name, l) && e[l] == '=') return true; }
        for (size_t ri = 0; ri < 2; ri++)
            if (synced_rt[ri]) { size_t l = strlen(rt_vars[ri]); if (!strncmp(e, rt_vars[ri], l) && e[l] == '=') return true; }
        return false;
    };
    for (char **e = environ; *e; e++)
        if (strncmp(*e, "TITANIA_SPAWN_FD=", 17) && strncmp(*e, "TITANIA_SPAWN_EXE_FD=", 21) &&
            strncmp(*e, "TITANIA_ORIG_LAUNCHER_HOST=", 27) &&
            strncmp(*e, "TITANIA_LANDLOCK_INHERITED=", 27) &&
            strncmp(*e, "TITANIA_USER_REG_ENV=", 21) &&
            strncmp(*e, "XDG_ACTIVATION_TOKEN=", 21) &&
            !(leaving_session0 && !strncmp(*e, "TITANIA_SERVICES_ENV=", 21)) &&
            !is_replaced_var(*e)) envp.push_back(*e);
    for (std::string &v : synced) envp.push_back(v.data());
    std::vector<std::string> restored_explicit;
    if (leaving_session0 && !sess_env.empty()) {
        auto unix_key_exists = [&](const char *entry, size_t klen) -> bool {
            for (const char *p : envp)
                if (!strncmp(p, entry, klen) && p[klen] == '=') return true;
            return false;
        };
        auto is_explicit_win_key = [&](const char *entry, size_t klen) -> bool {
            if (explicit_win_keys.empty()) return false;
            std::string up;
            up.reserve(klen);
            for (size_t i = 0; i < klen; i++) {
                unsigned char c = (unsigned char)entry[i];
                up.push_back((c >= 'a' && c <= 'z') ? (char)(c - 32) : (char)c);
            }
            for (const std::string &k : explicit_win_keys) if (k == up) return true;
            return false;
        };
        auto find_win_var = [&](const char *name, size_t klen, std::string &out) -> bool {
            ws key = Wu(std::string(name, klen).c_str());
            auto up = [](char16_t c) { return c >= u'a' && c <= u'z' ? (char16_t)(c - 32) : c; };
            for (const char16_t *p = opt.envb.c_str(); *p; p += std::char_traits<char16_t>::length(p) + 1) {
                size_t n = std::char_traits<char16_t>::length(p);
                if (n <= key.size() || p[key.size()] != u'=') continue;
                size_t i = 0;
                for (; i < key.size(); i++) if (up(p[i]) != up(key[i])) break;
                if (i < key.size()) continue;
                tt::U8 val((const WCHAR *)(p + key.size() + 1));
                if (!val.c_str()) return false;
                out = std::string(name, klen) + "=" + val.c_str();
                return true;
            }
            return false;
        };
        for (std::string &v : sess_env) {
            const char *e = v.c_str();
            const char *eq = strchr(e, '=');
            if (!eq || eq == e) continue;
            size_t klen = (size_t)(eq - e);
            if (is_replaced_var(e) || unix_key_exists(e, klen)) continue;
            if (is_explicit_win_key(e, klen)) {
                std::string val;
                if (find_win_var(e, klen, val)) restored_explicit.push_back(std::move(val));
                continue;
            }
            envp.push_back(v.data());
        }
        for (std::string &v : restored_explicit) envp.push_back(v.data());
    }
    static char landlock_inh[] = "TITANIA_LANDLOCK_INHERITED=1";
    if (tt_landlock_is_active()) envp.push_back(landlock_inh);
    static char user_reg_env_var[] = "TITANIA_USER_REG_ENV=1";
    if (leaving_session0 && !opt.env_explicit) envp.push_back(user_reg_env_var);
    /* the foreground permission (Windows: a process the foreground one starts may take the foreground): an
     * xdg_activation token in its host environment, used by its first window */
    char act_tok[21 + TT_WL_TOKEN_MAX] = "XDG_ACTIVATION_TOKEN=";
    if (!hidden_helper && tt_wl_child_token_end(act.h, act_tok + 21, TT_WL_TOKEN_MAX)) envp.push_back(act_tok);
    act.h = nullptr;
    char spawn_fd[64], spawn_exe_env[96];
    struct stat mst;
    snprintf(spawn_fd, sizeof spawn_fd, "TITANIA_SPAWN_FD=3:%llu", fstat(mfd, &mst) ? 0ull : (unsigned long long)mst.st_ino);
    envp.push_back(spawn_fd);
    if (child_exe_fd >= 0) {
        snprintf(spawn_exe_env, sizeof spawn_exe_env, "TITANIA_SPAWN_EXE_FD=%d:%llu:%llu",
                 child_exe_fd, (unsigned long long)exe_st.st_dev, (unsigned long long)exe_st.st_ino);
        envp.push_back(spawn_exe_env);
    }
    envp.push_back(NULL);
    std::string self_buf(PATH_MAX, '\0');
    const char *rt_exec = tt_runtime_exec(self_buf.data());
    char arg0[] = "titania";
    /* Carry the child's post-arg0 command-line tail in Linux argv so the child's in-place
     * /proc/<pid>/cmdline rewrite always has span for the full Windows .exe path + all args
     * (the child parses its real Windows command line from tt_spawn_info, ignoring Linux argv[2..]). */
    tt::U8 cmd_u8(opt.cmd.empty() ? nullptr : (const WCHAR *)opt.cmd.c_str());
    std::vector<std::string> arg_chunks;
    std::vector<char *> argv;
    argv.push_back(arg0);
    argv.push_back((char *)opt.exe.c_str());
    if (const char *p = cmd_u8.c_str()) {
        while (*p == ' ' || *p == '\t') p++;
        bool q = false;
        while (*p && (q || (*p != ' ' && *p != '\t'))) {
            size_t bs = 0; while (p[bs] == '\\') bs++;
            if (p[bs] == '"') {
                if (bs & 1) { p += bs + 1; continue; }
                p += bs;
                if (q && p[1] == '"') { p += 2; continue; }
                q = !q; p++;
                continue;
            }
            if (bs) { p += bs; continue; }
            p++;
        }
        while (*p == ' ' || *p == '\t') p++;
        size_t tlen = strlen(p);
        if (tlen > 0) {
            if (tlen <= 65536) {
                argv.push_back((char *)p);
            } else {
                for (size_t off = 0; off < tlen; off += 65536)
                    arg_chunks.emplace_back(p + off, std::min<size_t>(65536, tlen - off));
                for (std::string &c : arg_chunks) argv.push_back(c.data());
            }
        }
    }
    argv.push_back(nullptr);
    pid_t pid;
    /* its integrity level, from its token as we made it (the broker trusts this, not the child's word), recorded
     * before the child can send a request: the lock is held across the spawn */
    extern DWORD tt_token_blob_il(const uint8_t *, uint32_t);
    DWORD child_il = tok_size ? tt_token_blob_il(tok_blob.data(), tok_size) : 0;
    if (!child_il) child_il = (sh->flags & TT_SPAWN_ELEVATED) ? 12288u : 8192u;
    posix_spawnattr_t sattr;
    bool use_sattr = false;
    if (opt.has_pcon && !posix_spawnattr_init(&sattr)) {
        sigset_t dset;
        sigemptyset(&dset);
        sigaddset(&dset, SIGHUP);
        sigaddset(&dset, SIGINT);
        posix_spawnattr_setsigdefault(&sattr, &dset);
        posix_spawnattr_setflags(&sattr, POSIX_SPAWN_SETSIGDEF);
        use_sattr = true;
    }
    pthread_mutex_lock(&child_il_lock);
    const uint64_t created = spawn_times(sh)->created = tt_now_ft100();
    int r = posix_spawn(&pid, rt_exec, &fa, use_sattr ? &sattr : NULL, argv.data(), envp.data());
    if (r == E2BIG && argv.size() > 3) {
        char *min_argv[] = { arg0, (char *)opt.exe.c_str(), NULL };
        r = posix_spawn(&pid, rt_exec, &fa, use_sattr ? &sattr : NULL, min_argv, envp.data());
    }
    if (!r) child_il_record_locked(pid, child_il);
    pthread_mutex_unlock(&child_il_lock);
    if (use_sattr) posix_spawnattr_destroy(&sattr);
    posix_spawn_file_actions_destroy(&fa);
    close_std_tmp();
    close_inh_fds();
    close(end_pipe[1]); end_pipe[1] = -1;   /* only the child holds it */
    if (page_fd >= 0) close(page_fd);
    if (r) {
        discard_inh_sds(); close(mfd); close_end_pipe(); munmap(sh, size);
        if (r == EAGAIN) return 1450;  /* ERROR_NO_SYSTEM_RESOURCES */
        if (r == E2BIG) return 206;    /* ERROR_FILENAME_EXCED_RANGE (CRT spawn_errno -> E2BIG) */
        if (r == ENOEXEC) return 193;  /* ERROR_BAD_EXE_FORMAT */
        return tt_errno_to_win(r);
    }
    TT_TRACE("CreateProcess: pid %d %s\n", pid, opt.exe.c_str());
    int pfd = pidfd_open(pid);
    if (pfd < 0) {   /* no way to wait for it, and a pid alone may be another's later */
        const DWORD why = tt_errno_to_win(errno);   /* out of descriptors: 4, as ever */
        tt_log("CreateProcess: pidfd_open failed (%s)%s\n", strerror(errno), errno == EMFILE || errno == ENFILE || errno == ENOMEM ? "" : ": Titania needs that call, a container or its seccomp profile must allow it");
        kill(pid, SIGKILL);   /* (our own child, not reaped: the pid is still its) */
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) { }
        child_il_forget(pid);
        discard_inh_sds(); close(mfd); close_end_pipe(); munmap(sh, size);
        return why;
    }

    tt_object *o = process_object(pid);
    tt_object *t = o ? tt_object_new(TT_OBJ_THREAD) : NULL;
    if (!t) {   /* out of memory: no object to watch it by, as without a pidfd */
        if (o) tt_object_release(o);
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) { }
        child_il_forget(pid);
        discard_inh_sds(); close(pfd); close(mfd); close_end_pipe(); munmap(sh, size);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    o->u.process.pidfd = pfd; o->u.process.shared = sh;
    proc_shared_fd_put(o, mfd);
    if (proc_sd_size) tt_object_sd_set_raw(o, proc_sd_blob.data(), proc_sd_size);
    if (thr_sd_size) tt_object_sd_set_raw(t, thr_sd_blob.data(), thr_sd_size);
    o->u.process.image = tt_unix_to_win(opt.exe.c_str());
    o->u.process.status = STILL_ACTIVE_; o->u.process.ppid = opt.attr_ppid ? (pid_t)opt.attr_ppid : getpid();
    o->u.process.ctrl_group = opt.new_group ? (uint32_t)pid : tt_console_ctrl_group();
    o->u.process.ctrl_console = opt.ctrl_console;
    if (opt.pcon_handle) {
        extern void tt_pseudoconsole_attach_child(void *hpcon, pid_t child_pid, int child_pidfd);
        tt_pseudoconsole_attach_child(opt.pcon_handle, pid, pfd);
    }
    { tt::SysvScopedLock lk(proc_times_lock); if (proc_times_rec *rec = proc_times_get_or_add_locked(o)) rec->create_ft = created; }
    /* the primary thread: its own object (bug: the thread handle was the process object, so ResumeThread was the only
     * thread call that worked on it, a wait on it waited for the process, and dwThreadId was the process id) */
    t->u.thread.proc = o; t->u.thread.end_fd = end_pipe[0]; end_pipe[0] = -1;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);   /* the thread object's */
    __atomic_add_fetch(&t->refs, 1, __ATOMIC_ACQ_REL);   /* the process object's, until the process ends (process_finish) */
    o->u.process.main_thread = t;
    process_object_list(o);
    monitor_add(o);
    monitor_add_thread(t);
    t->u.thread.tid = main_tid_wait(o);
    tt_proclist_register_child(pid, t->u.thread.tid, opt.exe.c_str(), (const WCHAR *)opt.cmd.c_str(), (sh->flags & TT_SPAWN_SESSION0) != 0,
                               opt.attr_ppid ? opt.attr_ppid : (DWORD)getpid());
    if (!__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE) && o->u.process.pidfd >= 0 && !pidfd_readable(o->u.process.pidfd, 0)) {
        uint8_t w = probe_pid_wow64(pid);
        if (w && !pidfd_readable(o->u.process.pidfd, 0)) __atomic_store_n(&o->u.process.wow64, w, __ATOMIC_RELEASE);
    }
    if (!__atomic_load_n(&o->u.process.wow64, __ATOMIC_ACQUIRE)) {
        uint8_t w = probe_pe_wow64(opt.exe);
        if (w) __atomic_store_n(&o->u.process.wow64, w, __ATOMIC_RELEASE);
    }
    {
        tt::SysvScopedLock l(children_lock);
        for (size_t i = 0; i < children.size(); )   /* drop children that have ended */
            if (__atomic_load_n(&children[i]->u.process.exited, __ATOMIC_ACQUIRE)) { tt_object_release(children[i]); children[i] = children.back(); children.pop_back(); } else i++;
        if (tt::try_vec_grow(children, children.size() + 1)) {
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);   /* the children list */
            children.push_back(o);
        }
    }
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    __atomic_add_fetch(&t->refs, 1, __ATOMIC_ACQ_REL);
    tt::Ref o_hold(o), t_hold(t);
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE hproc = tt_handle_alloc_flags_access(o, opt.proc_inherit ? 1u : 0u, opt.proc_access);
    HANDLE hthr = hproc ? tt_handle_alloc_flags_access(t, opt.thread_inherit ? 1u : 0u, opt.thread_access) : NULL;
    if (!hproc || !hthr) {
        if (hproc) { tt_spawn_terminate(hproc, 1); tt_handle_close_if(hproc, o); }
        else pidfd_kill(o->u.process.pidfd, SIGKILL);
        if (!hproc) tt_object_release(o);
        if (!hthr) tt_object_release(t);
        discard_inh_sds();
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    bool dbg_ok = !debugged ? true
        : (has_explicit_dbg ? tt_dbg_created_port((DWORD)pid, hproc, opt.debug_port, dbg_only_this)
                            : tt_dbg_created((DWORD)pid, hproc, opt.debug_flags));
    if (!dbg_ok) {   /* no port: it would wait for nothing */
        DWORD e = tt_get_last_error();
        tt_spawn_terminate(hproc, 0xC0000354u /* STATUS_DEBUGGER_INACTIVE */);
        tt_handle_close_if(hthr, t); tt_handle_close_if(hproc, o);
        discard_inh_sds();
        return e ? e : ERROR_ACCESS_DENIED;
    }
    pi->hProcess = hproc;
    pi->hThread = hthr;
    pi->dwProcessId = tt_win_id(pid);
    pi->dwThreadId = tt_win_id(t->u.thread.tid);
    if (proc_out) *proc_out = std::move(o_hold);
    if (thr_out) *thr_out = std::move(t_hold);
    return 0;
}

static NTSTATUS spawn_validate_jobs(const tt::TryBuf &job_list, bool breakaway, DWORD parent);
static NTSTATUS spawn_assign_jobs(HANDLE hproc, const tt::TryBuf &job_list, bool breakaway, DWORD parent);
static DWORD spawn_job_error(NTSTATUS st);
static bool spawn_has_jobs(const tt::TryBuf &job_list, bool breakaway, DWORD parent, bool *ours);
static void spawn_joined(tt_object *o);

extern "C" DWORD tt_manifest_start_error(const char *exe);   /* src/actctx.cpp */
static WINAPI BOOL tt_CreateProcessW(const WCHAR *app, WCHAR *cmdline, void *pattr, void *tattr, BOOL inherit, DWORD flags,
                                     void *env, const WCHAR *dir, STARTUPINFOW_ *si, PROCESS_INFORMATION_ *pi)
{
    tt::KeepErrno keep_errno;
    if (!app && !cmdline) { tt_set_last_nt_error((NTSTATUS)0xC0000030 /* STATUS_INVALID_PARAMETER_MIX */); return FALSE; }
    if (!pi) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return FALSE; }
    if (!tt_poke_zero(pi, sizeof *pi)) { tt_set_last_nt_error((NTSTATUS)0xC0000005); return FALSE; }
    struct sa_probe_ { DWORD n; void *sd; BOOL inh; };
    sa_probe_ pattr_snap = {}, tattr_snap = {};
    tt_sa_copy pattr_own, tattr_own;
    const void *proc_sa = pattr ? &pattr_snap : nullptr, *thread_sa = tattr ? &tattr_snap : nullptr;
    auto probe_and_check_sa = [](const void *sa, sa_probe_ &snap, tt_sa_copy &own, const void *&checked) -> bool {
        NTSTATUS pst = (NTSTATUS)0xC0000005;
        if (!tt_probe_read_val((const sa_probe_ *)sa, &snap, &pst)) { tt_set_last_nt_error(pst); return false; }
        if (snap.sd && !tt_probe_sd_read(snap.sd, &pst)) { tt_set_last_nt_error(pst); return false; }
        if (DWORD se = own.check(checked, true)) { tt_set_last_error(se); return false; }
        return true;
    };
    if (pattr && !probe_and_check_sa(pattr, pattr_snap, pattr_own, proc_sa)) return FALSE;
    if (tattr && !probe_and_check_sa(tattr, tattr_snap, tattr_own, thread_sa)) return FALSE;
    if ((flags & (0x8u /* DETACHED_PROCESS */ | 0x10u /* CREATE_NEW_CONSOLE */)) == (0x8u | 0x10u)) {
        tt_set_last_nt_error((NTSTATUS)0xC000000D);
        return FALSE;
    }
    ws app_s, cmd_s, dir_s;
    bool oom = false;
    if (app && !tt_peek_guest_wstr(app, app_s, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    if (cmdline && !tt_peek_guest_wstr(cmdline, cmd_s, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    if (dir && !tt_peek_guest_wstr(dir, dir_s, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    if (app) {
        if (app_s.empty()) { tt_set_last_nt_error((NTSTATUS)0xC000003A); return FALSE; }
    } else {
        if (cmd_s.empty() || cmd_s[0] == u' ' || cmd_s[0] == u'\t') { tt_set_last_nt_error((NTSTATUS)0xC000000D); return FALSE; }
        if (cmd_s[0] == u'"') {
            size_t i = 1;
            while (i < cmd_s.size() && cmd_s[i] == u' ') i++;
            if (i >= cmd_s.size() || cmd_s[i] == u'"') { tt_set_last_nt_error((NTSTATUS)0xC000000D); return FALSE; }
        }
    }
    spawn_opts opt;
    if (cmdline) {
        opt.cmd = std::move(cmd_s);
    } else {
        size_t need = 0;
        if (!tt::checked_add(app_s.size(), (size_t)2u, &need) || !tt::try_str_reserve(opt.cmd, need)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        opt.cmd.push_back(u'"');
        opt.cmd.append(app_s);
        opt.cmd.push_back(u'"');
    }
    if (tt_debug) {
        char *a = app ? tt_w2u((const WCHAR *)app_s.c_str(), (int)app_s.size()) : NULL;
        char *c = tt_w2u((const WCHAR *)opt.cmd.c_str(), (int)opt.cmd.size());
        char *d = dir ? tt_w2u((const WCHAR *)dir_s.c_str(), (int)dir_s.size()) : NULL;
        tt_log("CreateProcess(app=%s, cmd=%s, dir=%s, flags=%#x)\n", a ? a : "(null)", c ? c : "(null)", d ? d : "(null)", flags);
        free(a); free(c); free(d);
    }
    /* every failure from here on, whichever return it takes */
    struct fail_trace {
        const spawn_opts &o; bool ok = false;
        ~fail_trace()
        {
            if (__builtin_expect(!tt_debug, 1) || ok) return;
            DWORD e = tt_get_last_error();
            char *c = o.exe.empty() ? tt_w2u((const WCHAR *)o.cmd.c_str(), -1) : NULL;
            tt_log("CreateProcess failed: error %u (%s)\n", (unsigned)e, c ? c : o.exe.c_str());
            free(c);
            tt_set_last_error(e);
        }
    } trace{ opt };
    if (dir) {
        char *u = tt_w2u((const WCHAR *)dir_s.c_str(), (int)dir_s.size());
        if (!u) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        char *x = tt_win_to_unix(u); free(u);
        struct stat st;
        if (!x || stat(x, &st) || !S_ISDIR(st.st_mode)) { free(x); tt_set_last_nt_error((NTSTATUS)0xC0000103 /* STATUS_NOT_A_DIRECTORY */); return FALSE; }
        opt.cwd = x; free(x);
    }
    bool path_missing = false, is_dir = false;
    DWORD find_err = 0;
    if (app ? !find_exe(app_s, opt.exe, &path_missing, &is_dir, &find_err) : !program_from_cmdline(opt.cmd, opt.exe, &is_dir, &find_err)) {
        if (is_dir) tt_set_last_nt_error((NTSTATUS)0xC00000BA /* STATUS_FILE_IS_A_DIRECTORY */);
        else if (find_err == ERROR_ACCESS_DENIED) tt_set_last_nt_error((NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
        else if (find_err == 206 /* ERROR_FILENAME_EXCED_RANGE */) tt_set_last_nt_error((NTSTATUS)0xC0000106 /* STATUS_NAME_TOO_LONG */);
        else if (find_err == 1921 /* ERROR_CANT_RESOLVE_FILENAME */) tt_set_last_nt_error((NTSTATUS)0xC0000280 /* STATUS_REPARSE_POINT_NOT_RESOLVED */);
        else if (find_err) tt_set_last_error(find_err);
        else tt_set_last_nt_error(path_missing ? (NTSTATUS)0xC000003A /* STATUS_OBJECT_PATH_NOT_FOUND */ :
                                  (NTSTATUS)0xC0000034 /* STATUS_OBJECT_NAME_NOT_FOUND */);
        return FALSE;
    }
    /* a batch file runs in the command processor, as on Windows: cmd.exe /c "<command line>" */
    opt.batch = opt.exe.size() > 4 && (!strcasecmp(opt.exe.c_str() + opt.exe.size() - 4, ".bat") || !strcasecmp(opt.exe.c_str() + opt.exe.size() - 4, ".cmd")) && !is_pe(opt.exe);
    if (opt.batch) {
        tt::Malloc<char> b((char *)malloc(PATH_MAX));   /* the prefix's case: a Wine-made one has windows/syswow64 (audit 6.6) */
        if (!b) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        opt.exe = tt_prefix_path(b.get(), PATH_MAX, NULL, TT_64 ? "drive_c/windows/system32/cmd.exe" : "drive_c/windows/SysWOW64/cmd.exe");
        opt.cmd = u"C:\\windows\\system32\\cmd.exe /c \"" + opt.cmd + u"\"";
    }
    if (DWORD e = program_error(opt.exe, &opt.subsys)) { tt_set_last_error(e); return FALSE; }
    if (tt_spawn_token_is_impersonation()) { tt_set_last_error(1349 /* ERROR_BAD_TOKEN_TYPE */); return FALSE; }
    if (DWORD me = opt.batch ? 0 : tt_manifest_start_error(opt.exe.c_str())) { tt_set_last_error(me); return FALSE; }
    if (env) {
        DWORD env_err = 0;
        if (!env_block_from(env, (flags & 0x400 /* CREATE_UNICODE_ENVIRONMENT */) != 0, opt.envb, &env_err)) {
            tt_set_last_error(env_err);
            return FALSE;
        }
    } else {
        opt.envb = env_block_of_parent();
    }
    opt.env_explicit = env != nullptr;
    opt.inherit = inherit != 0;
    STARTUPINFOW_ si_snap = {};
    bool have_si = si && tt_peek_copy(&si_snap, si, sizeof si_snap);
    tt::TryBuf job_list;
    if (flags & 0x80000 /* EXTENDED_STARTUPINFO_PRESENT */) {
        struct attr_entry_ { DWORD_PTR attr; SIZE_T size; void *value; };
        struct attr_list_ { DWORD mask, size, count, pad; DWORD_PTR unk; attr_entry_ a[1]; };
        const attr_list_ *al = nullptr;
        if (!have_si || si_snap.cb != sizeof(STARTUPINFOW_) + sizeof(void *) ||
            !tt_peek_copy(&al, (const BYTE *)si + sizeof(STARTUPINFOW_), sizeof al)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        DWORD used = 0;
        if (al && tt_mem_readable(al, offsetof(attr_list_, a)) && tt_peek_copy(&used, &al->count, sizeof used)) {
            if (used <= 64 && (!used || tt_mem_readable(al->a, used * sizeof(attr_entry_)))) {
                auto append_guest_handles = [](tt::TryBuf &dst, const void *src, SIZE_T bytes) -> DWORD {
                    HANDLE chunk[64]; /* <= 512 B on x64 */
                    for (SIZE_T off = 0; off < bytes; ) {
                        SIZE_T n = bytes - off;
                        if (n > sizeof chunk) n = sizeof chunk;
                        if (!tt_peek_copy(chunk, (const uint8_t *)src + off, n)) return ERROR_NOACCESS;
                        if (!dst.append(chunk, n)) return ERROR_NOT_ENOUGH_MEMORY;
                        off += n;
                    }
                    return 0;
                };
                for (DWORD i = 0; i < used; i++) {
                    attr_entry_ ae{};
                    if (!tt_peek_copy(&ae, &al->a[i], sizeof ae)) {
                        tt_set_last_error(ERROR_NOACCESS);
                        return FALSE;
                    }
                    if (ae.attr == 0x20002 /* PROC_THREAD_ATTRIBUTE_HANDLE_LIST */) {
                        if (!inherit) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                        opt.has_handle_list = true;
                        SIZE_T cnt = ae.size / sizeof(HANDLE);
                        if (!cnt || (ae.size % sizeof(HANDLE)) != 0 || !ae.value || !tt_mem_readable(ae.value, cnt * sizeof(HANDLE))) {
                            tt_set_last_error(ERROR_INVALID_PARAMETER);
                            return FALSE;
                        }
                        if (DWORD err = append_guest_handles(opt.handle_list, ae.value, cnt * sizeof(HANDLE))) {
                            tt_set_last_error(err);
                            return FALSE;
                        }
                    } else if (ae.attr == 0x20000 /* PROC_THREAD_ATTRIBUTE_PARENT_PROCESS */) {
                        HANDLE ph = nullptr;
                        if (ae.size != sizeof ph || !ae.value || !tt_peek_copy(&ph, ae.value, sizeof ph)) {
                            tt_set_last_error(ERROR_INVALID_PARAMETER);
                            return FALSE;
                        }
                        if (NTSTATUS st = parent_attr_pid(ph, &opt.attr_ppid)) { tt_set_last_nt_error(st); return FALSE; }
                    } else if (ae.attr == 0x2000D /* PROC_THREAD_ATTRIBUTE_JOB_LIST */) {
                        SIZE_T cnt = ae.size / sizeof(HANDLE);
                        if (cnt && (ae.size % sizeof(HANDLE)) == 0 && ae.value && tt_mem_readable(ae.value, cnt * sizeof(HANDLE))) {
                            if (DWORD err = append_guest_handles(job_list, ae.value, cnt * sizeof(HANDLE))) {
                                tt_set_last_error(err);
                                return FALSE;
                            }
                        }
                    } else if (ae.attr == 0x20007u /* PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY */) {
                        if ((ae.size == 4 || ae.size == 8 || ae.size == 16) && ae.value) {
                            uint8_t mit_tmp[16] = {};
                            if (tt_peek_copy(mit_tmp, ae.value, ae.size)) {
                                memcpy(opt.mit, mit_tmp, sizeof opt.mit);
                                opt.has_mit = true;
                            }
                        }
                    } else if (ae.attr == 0x2000Eu /* PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY */) {
                        DWORD cp = 0;
                        if (ae.size == sizeof(DWORD) && ae.value && tt_peek_copy(&cp, ae.value, sizeof cp)) {
                            opt.child_policy = cp;
                            opt.has_mit = true;
                        }
                    } else if (ae.attr == 0x20016 /* PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE */) {
                        void *hpcon = ae.value;
                        SHORT cols = 0, rows = 0;
                        int pin = -1, pout = -1;
                        if (hpcon && tt_pseudoconsole_export_fds(hpcon, &cols, &rows, &pin, &pout)) {
                            if (opt.pcon_in_fd >= 0) close(opt.pcon_in_fd);
                            if (opt.pcon_out_fd >= 0) close(opt.pcon_out_fd);
                            opt.has_pcon = true;
                            opt.pcon_handle = hpcon;
                            opt.pcon_cols = cols;
                            opt.pcon_rows = rows;
                            opt.pcon_in_fd = pin;
                            opt.pcon_out_fd = pout;
                        }
                    }
                }
            }
        }
    }
    if (!opt.attr_ppid || opt.attr_ppid == (DWORD)getpid()) {   /* (another parent's: spawn_child) */
        const HANDLE *hl = (const HANDLE *)opt.handle_list.data();
        size_t hn = opt.handle_list.size() / sizeof(HANDLE);
        for (size_t i = 0; i < hn; i++) if (listed_handle_error(hl[i])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    bool breakaway = (flags & 0x01000000 /* CREATE_BREAKAWAY_FROM_JOB */) != 0;
    if (NTSTATUS vst = spawn_validate_jobs(job_list, breakaway, opt.attr_ppid)) {
        tt_set_last_error(spawn_job_error(vst));
        return FALSE;
    }
    opt.creation_flags = flags;
    opt.suspended = (flags & 0x4 /* CREATE_SUSPENDED */) != 0;
    opt.new_group = (flags & 0x200 /* CREATE_NEW_PROCESS_GROUP */) != 0;
    opt.no_window_or_detached = (flags & (0x08000000 /* CREATE_NO_WINDOW */ | 0x8 /* DETACHED_PROCESS */)) != 0;
    opt.detached = (flags & 0x8 /* DETACHED_PROCESS */) != 0;
    opt.ctrl_console = !(flags & (0x8 /* DETACHED_PROCESS */ | 0x10 /* CREATE_NEW_CONSOLE */));
    opt.debug_flags = flags & 3;
    if (have_si) {
        opt.has_startup = true;
        opt.si_x = si_snap.dwX; opt.si_y = si_snap.dwY;
        opt.si_xsize = si_snap.dwXSize; opt.si_ysize = si_snap.dwYSize;
        opt.si_xchars = si_snap.dwXCountChars; opt.si_ychars = si_snap.dwYCountChars;
        opt.si_fill = si_snap.dwFillAttribute; opt.si_flags = si_snap.dwFlags;
        opt.si_show = si_snap.wShowWindow;
        auto read_opt_wstr = [](const WCHAR *p, ws &out, bool &has) {
            if (!p) return;
            if (tt_peek_cstr_u16(p, out, 32767, false) == TT_PROBE_STR_OK)
                has = true;
        };
        read_opt_wstr(si_snap.lpDesktop, opt.si_desktop, opt.has_desktop);
        if (!opt.has_desktop) {
            uint8_t *teb = tt_thread_has_teb() ? tt_teb() : nullptr;
            void *peb_v = nullptr;
            uint8_t *peb = (teb && tt_peek_ptr(teb + TEB_Peb, &peb_v)) ? (uint8_t *)peb_v : tt_peb;
            void *pp_v = nullptr;
            if (peb && tt_peek_ptr(peb + PEB_ProcessParameters, &pp_v) && pp_v) {
                UNICODE_STRING di{};
                if (tt_peek_copy(&di, &((RTL_USER_PROCESS_PARAMETERS *)pp_v)->DesktopInfo, sizeof di) && di.Buffer) {
                    size_t chars = di.Length / 2u;
                    if (chars <= 32767u && tt::try_str_reset_resize(opt.si_desktop, chars)) {
                        if (!chars || tt_peek_copy(opt.si_desktop.data(), di.Buffer, chars * 2u))
                            opt.has_desktop = true;
                        else
                            opt.si_desktop.clear();
                    }
                }
            }
        }
        read_opt_wstr(si_snap.lpTitle, opt.si_title, opt.has_title);
        read_opt_wstr(si_snap.lpReserved, opt.si_reserved, opt.has_reserved);
        if (si_snap.dwFlags & 0x100 /* STARTF_USESTDHANDLES */) {
            opt.use_std_handles = true;
            opt.std_handles[0] = si_snap.hStdInput;
            opt.std_handles[1] = si_snap.hStdOutput;
            opt.std_handles[2] = si_snap.hStdError;
        }
        if (si_snap.cbReserved2 && si_snap.lpReserved2) {
            /* copied into the child's shared page mid-spawn: a bad pointer must fail here, before fds and the memfd exist */
            if (!tt_mem_readable(si_snap.lpReserved2, si_snap.cbReserved2)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            opt.reserved2 = si_snap.lpReserved2;
            opt.reserved2_size = si_snap.cbReserved2;
        }
    }
    opt.proc_sa = proc_sa;
    opt.thread_sa = thread_sa;
    opt.proc_inherit = pattr && pattr_snap.inh != FALSE;
    opt.thread_inherit = tattr && tattr_snap.inh != FALSE;
    PROCESS_INFORMATION_ local_pi = {};
    tt::Ref proc_hold, thr_hold;
    opt.job_hold = spawn_has_jobs(job_list, breakaway, opt.attr_ppid, &opt.holds_job);
    DWORD err = spawn_child(opt, &local_pi, &proc_hold, &thr_hold);
    if (err) { tt_set_last_error(err); return FALSE; }
    if (opt.job_hold) test_job_join_delay();
    if (NTSTATUS jst = spawn_assign_jobs(local_pi.hProcess, job_list, breakaway, opt.attr_ppid)) {
        tt_spawn_terminate(local_pi.hProcess, 0);
        tt_handle_close_if(local_pi.hThread, thr_hold.get());
        tt_handle_close_if(local_pi.hProcess, proc_hold.get());
        tt_set_last_error(spawn_job_error(jst));
        return FALSE;
    }
    if (opt.job_hold) spawn_joined(proc_hold.get());
    if (!tt_poke_copy(pi, &local_pi, sizeof local_pi)) {
        tt_spawn_terminate(local_pi.hProcess, 0);
        tt_handle_close_if(local_pi.hThread, thr_hold.get());
        tt_handle_close_if(local_pi.hProcess, proc_hold.get());
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    trace.ok = true;
    tt_set_last_error(0);
    return TRUE;
}
/* The limit of the A functions, c: the command line converted; true: refused. Recorded (sweep419 q1440.ansi, sweep427 q1440.user):
 * 87 from 32767 characters, 206 from 65535 (more than an ANSI_STRING holds) */
bool tt_ansi_cmdline_refused(const char *cmdline, const WCHAR *c)
{
    if (!c || tt_wcslen(c) <= 32766) return false;
    tt_set_last_error(tt_safe_cstrnlen(cmdline, 0xFFFF, NULL) ? ERROR_INVALID_PARAMETER : 206 /* ERROR_FILENAME_EXCED_RANGE */);
    return true;
}
static WINAPI BOOL tt_CreateProcessA(const char *app, char *cmdline, void *pattr, void *tattr, BOOL inherit, DWORD flags,
                                     void *env, const char *dir, STARTUPINFOW_ *si, PROCESS_INFORMATION_ *pi)
{
    auto peek_acp = [](const char *p, std::string &a_out, ws &w_out) -> bool {
        bool oom = false;
        if (!tt_peek_guest_astr(p, a_out, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
            return false;
        }
        if (!tt_acp_to_u16(a_out, w_out)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        return true;
    };
    std::string cmd_a, app_a, dir_a;
    ws cmd_w, app_w, dir_w;
    if (cmdline) {
        if (!peek_acp(cmdline, cmd_a, cmd_w)) return FALSE;
        if (cmd_w.size() > 32766) {
            tt_set_last_error(cmd_a.size() < 0xFFFF ? ERROR_INVALID_PARAMETER : 206 /* ERROR_FILENAME_EXCED_RANGE */);
            return FALSE;
        }
    }
    if (app && !peek_acp(app, app_a, app_w)) return FALSE;
    if (dir && !peek_acp(dir, dir_a, dir_w)) return FALSE;
    struct STARTUPINFOEXW_local { STARTUPINFOW_ si; void *attr_list; };
    static_assert(offsetof(STARTUPINFOEXW_local, attr_list) == sizeof(STARTUPINFOW_), "STARTUPINFOEX layout");
    STARTUPINFOEXW_local siw_ex = {};
    STARTUPINFOW_ *siw = NULL;
    WCHAR *si_res = NULL, *si_desk = NULL, *si_title = NULL;
    if (si && tt_peek_copy(&siw_ex.si, si, sizeof(STARTUPINFOW_))) {
        if ((flags & 0x80000 /* EXTENDED_STARTUPINFO_PRESENT */) && siw_ex.si.cb >= sizeof(STARTUPINFOW_) + sizeof(void *))
            (void)tt_peek_copy(&siw_ex.attr_list, (const BYTE *)si + sizeof(STARTUPINFOW_), sizeof(void *));
        bool si_oom = false;
        auto conv_a = [&si_oom](const char *p) -> WCHAR * {
            if (!p) return NULL;
            std::string s;
            bool oom = false;
            if (!tt_peek_guest_astr(p, s, false, &oom)) {
                if (oom) si_oom = true;
                return NULL;
            }
            std::u16string w;
            if (!tt_acp_to_u16(s, w)) {
                si_oom = true;
                return NULL;
            }
            size_t chars = 0, bytes = 0;
            if (!tt::checked_add(w.size(), (size_t)1u, &chars) ||
                !tt::checked_mul(chars, sizeof(WCHAR), &bytes)) {
                si_oom = true;
                return NULL;
            }
            WCHAR *res = (WCHAR *)malloc(bytes);
            if (!res) {
                si_oom = true;
                return NULL;
            }
            if (!w.empty()) memcpy(res, w.data(), w.size() * sizeof(WCHAR));
            res[w.size()] = 0;
            return res;
        };
        si_res = conv_a((const char *)siw_ex.si.lpReserved);
        si_desk = conv_a((const char *)siw_ex.si.lpDesktop);
        si_title = conv_a((const char *)siw_ex.si.lpTitle);
        if (si_oom) {
            free(si_res); free(si_desk); free(si_title);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        siw_ex.si.lpReserved = si_res;
        siw_ex.si.lpDesktop = si_desk;
        siw_ex.si.lpTitle = si_title;
        siw = &siw_ex.si;
    }
    BOOL r = tt_CreateProcessW(app ? (const WCHAR *)app_w.c_str() : NULL,
                               cmdline ? (WCHAR *)cmd_w.data() : NULL,
                               pattr, tattr, inherit, flags, env,
                               dir ? (const WCHAR *)dir_w.c_str() : NULL, siw, pi);
    free(si_res); free(si_desk); free(si_title);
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
static pthread_mutex_t start_apc_lock = PTHREAD_MUTEX_INITIALIZER;   /* our writers of a child's apc[] (only its creator has the page) */
/* QueueUserAPC (user) / NtQueueApcThread on another process's thread. A child's primary thread that has not started: an
 * early-bird APC, kept in the shared page until the thread starts (tt_spawn_run_start_apcs); else its process queues it
 * (bug: ERROR_NOT_SUPPORTED for a thread that runs). 0 or a Win32 error */
DWORD tt_spawn_queue_start_apc(tt_object *t, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, bool user)
{
    if (!t->u.thread.proc) return 50 /* ERROR_NOT_SUPPORTED */;
    if (rthread_gone(t)) return 31 /* ERROR_GEN_FAILURE: STATUS_UNSUCCESSFUL, as for an ended thread of ours */;
    tt_spawn_shared *sh = !t->u.thread.byid ? t->u.thread.proc->u.process.shared : nullptr;
    if (sh && (sh->flags & TT_SPAWN_MAIN_THREAD) && rthread_state_wait(t) == TT_MAIN_READY) {
        tt::SysvScopedLock l(start_apc_lock);
        uint32_t n = __atomic_load_n(&sh->apc_n, __ATOMIC_ACQUIRE);
        if (n < 8 && !(n & TT_SPAWN_APC_TAKEN)) {
            sh->apc[n][0] = (uint64_t)(uintptr_t)fn; sh->apc[n][1] = a1; sh->apc[n][2] = a2; sh->apc[n][3] = a3;
            if (user) sh->apc_user |= 1u << n; else sh->apc_user &= ~(1u << n);
            if (__atomic_compare_exchange_n(&sh->apc_n, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return 0;   /* (else it started meanwhile) */
        }
    }
    extern DWORD tt_hbroker_queue_apc(pid_t pid, DWORD tid, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, bool user);
    DWORD e = tt_hbroker_queue_apc(t->u.thread.proc->u.process.pid, tt_rthread_tid(t), fn, a1, a2, a3, user);
    return e == ERROR_ACCESS_DENIED && rthread_gone(t) ? 31 : e;
}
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
        if (st != TT_MAIN_STARTING) return st;
        test_look_delay();
        if (__atomic_load_n(&p->u.process.exited, __ATOMIC_ACQUIRE) || p->u.process.pidfd < 0 || pidfd_readable(p->u.process.pidfd, 0)) break;   /* (read again: it may have got on before it ended) */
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
    if (t->u.thread.byid) { if (code) *code = rthread_code(t, p->u.process.status); return true; }
    if (code) {
        tt_spawn_shared *sh = p->u.process.shared;
        *code = __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) == TT_MAIN_ENDED ? sh->main_exit_code : p->u.process.status;
    }
    return true;
}
/* its thread id (0 only if the child never published it) */
DWORD tt_rthread_tid(tt_object *t)
{
    if (t->u.thread.tid) return t->u.thread.tid;
    tt_spawn_shared *sh = t->u.thread.proc ? t->u.thread.proc->u.process.shared : NULL;
    return sh ? __atomic_load_n(&sh->main_tid, __ATOMIC_ACQUIRE) : 0;
}
/* its TEB address (the child publishes it as the thread starts, before the start wait) */
void *tt_rthread_teb(tt_object *t)
{
    if (t->u.thread.byid) {
        if (rthread_gone(t)) return NULL;
        tt_rthread_info info = {}; DWORD out;
        if (tt_hbroker_tthread(t->u.thread.proc->u.process.pid, t->u.thread.tid, TT_MT_INFO, 0, NULL, 0, 0, &out, &info, NULL, NULL)) return NULL;
        return (void *)(uintptr_t)info.teb;
    }
    if (!__atomic_load_n(&t->u.thread.proc->u.process.shared->main_teb, __ATOMIC_ACQUIRE)) rthread_state_wait(t);
    return (void *)(uintptr_t)__atomic_load_n(&t->u.thread.proc->u.process.shared->main_teb, __ATOMIC_ACQUIRE);
}
/* its Win32StartAddress (NtQueryInformationThread ThreadQuerySetWin32StartAddress), as its process's broker reports it
 * (a primary thread: the image's entry point). false: gone or not known */
bool tt_rthread_win32_start(tt_object *t, void **out)
{
    if (rthread_gone(t)) return false;
    if (!t->u.thread.byid) rthread_state_wait(t);   /* the primary thread's start is set before its start wait, its id earlier */
    DWORD tid = tt_rthread_tid(t), n;
    tt_rthread_info info = {};
    if (!tid || tt_hbroker_tthread(t->u.thread.proc->u.process.pid, tid, TT_MT_INFO, 0, NULL, 0, 0, &n, &info, NULL, NULL)) return false;
    *out = (void *)(uintptr_t)info.start;
    return true;
}
/* SetThreadToken on the primary thread of a child that has not started: the token blob (size 0: none) is written
 * into the spawn memfd tail (dynamically grown without a fixed ceiling), where the thread takes it when resumed.
 * Once it runs, its token is its own business (ERROR_NOT_SUPPORTED), as is a child started without CREATE_SUSPENDED. */
static void ftruncate_eintr_best_effort(int fd, off_t len)
{
    int r;
    do { r = ftruncate(fd, len); } while (r < 0 && errno == EINTR);
}
static pthread_mutex_t rthread_imp_lock = PTHREAD_MUTEX_INITIALIZER;
DWORD tt_rthread_set_token(tt_object *t, const uint8_t *blob, uint32_t size)
{
    tt_object *proc = t->u.thread.proc;
    tt_spawn_shared *sh = proc ? proc->u.process.shared : NULL;
    if (rthread_gone(t)) return ERROR_ACCESS_DENIED;
    if (t->u.thread.byid || !sh) return 50 /* ERROR_NOT_SUPPORTED */;
    if (!(sh->flags & TT_SPAWN_HAS_TOKEN) || !sh->imp_cap || !__atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) > TT_MAIN_READY) return 50 /* ERROR_NOT_SUPPORTED */;
    if (size && !blob) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(rthread_imp_lock);
    if (!__atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) > TT_MAIN_READY) return 50 /* ERROR_NOT_SUPPORTED */;
    if (!size) {
        __atomic_store_n(&sh->imp_size, 0, __ATOMIC_RELEASE);
        if (sh->imp_off >= sh->size) {
            int mfd = proc_shared_fd_get(proc);
            if (mfd >= 0) ftruncate_eintr_best_effort(mfd, (off_t)sh->size);
        }
        return 0;
    }
    if (sh->imp_off < sh->size) {
        if (size > sh->imp_cap || (uint64_t)sh->imp_off + size > sh->size) return ERROR_NOT_ENOUGH_MEMORY;
        __atomic_store_n(&sh->imp_size, 0, __ATOMIC_RELEASE);
        memcpy((uint8_t *)sh + sh->imp_off, blob, size);
    } else {
        int mfd = proc_shared_fd_get(proc);
        if (mfd < 0) return ERROR_NOT_ENOUGH_MEMORY;
        uint64_t end = 0;
        if (__builtin_add_overflow((uint64_t)sh->imp_off, (uint64_t)size, &end) ||
            end > (uint64_t)SIZE_MAX || end > (uint64_t)std::numeric_limits<off_t>::max())
            return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_fd_fill(mfd, (size_t)end)) return ERROR_NOT_ENOUGH_MEMORY;
        __atomic_store_n(&sh->imp_size, 0, __ATOMIC_RELEASE);
        if (!tt_pwrite_all(mfd, blob, size, sh->imp_off)) return ERROR_NOT_ENOUGH_MEMORY;
        struct stat st;
        if (!fstat(mfd, &st) && st.st_size > 0 && (uint64_t)st.st_size > end)
            ftruncate_eintr_best_effort(mfd, (off_t)end);
    }
    __atomic_store_n(&sh->imp_size, size, __ATOMIC_RELEASE);
    return 0;
}
/* a value its process keeps for it (remote_thread.h), at once when that process is stopped as a whole or has ended */
LONG tt_rthread_value(tt_object *t, bool set, uint32_t what, std::string &data)
{
    const LONG ending = (LONG)0xC000010A;   /* STATUS_PROCESS_IS_TERMINATING */
    tt_object *p = t->u.thread.proc;
    auto process_gone = [p] { return __atomic_load_n(&p->u.process.exited, __ATOMIC_ACQUIRE) || (p->u.process.pidfd >= 0 && pidfd_readable(p->u.process.pidfd, 0)); };
    if (process_gone()) return ending;
    if (tt_proc_stopped(p->u.process.pid)) return (LONG)0xC0000022;
    DWORD code;
    if (rthread_gone(t) || (t->u.thread.byid && tt_proclist_ended_thread(exit_code_at(p), t->u.thread.tid, &code))) what |= TT_RT_ENDED;
    LONG st = tt_hbroker_thread_value(p->u.process.pid, tt_rthread_tid(t), set, what, data);
    return st && process_gone() ? ending : st;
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
static HANDLE rthread_open(DWORD pid, DWORD tid, DWORD access, bool ask, bool inherit = false, const void *sa = nullptr)
{
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    const uint8_t hflags = inherit ? 1u : 0u;
    tt_set_last_error(0);
    HANDLE ph = tt_spawn_open(pid);
    tt::Ref po = ph ? tt::handle(ph, TT_OBJ_PROCESS) : tt::Ref();
    if (!po) {
        DWORD se = tt_get_last_error();
        /* !po means ph was not opened or was already closed/reused; never close ph without matching po. */
        tt_set_last_error(se == ERROR_NOT_ENOUGH_MEMORY ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return NULL;
    }
    tt_spawn_wait_setup(ph);
    {   /* already open and still running: the same object, another handle */
        tt_object *t = nullptr;
        {
            DWORD code;
            const bool over = tt_proclist_ended_thread(exit_code_at(po.get()), tid, &code);
            tt::SysvScopedLock l(rthreads_lock);
            for (tt_object *x : rthreads_live)
                if (!over && x->u.thread.proc == po.get() && x->u.thread.tid == tid && !__atomic_load_n(&x->u.thread.ended, __ATOMIC_ACQUIRE)) { t = x; __atomic_add_fetch(&t->refs, 1, __ATOMIC_ACQ_REL); break; }
        }
        if (t) {
            tt_handle_close_if(ph, po.get());
            if (sa) tt_object_created(t, sa);
            HANDLE h = tt_handle_alloc_flags_access(t, hflags, access);
            if (!h) { tt_object_release(t); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
            return h;
        }
    }
    tt_rthread_info info = {}; DWORD out;
    pid_t lists;
    const bool listed = !ask && tt_thread_scope(tid, &lists) == TT_SCOPE_PREFIX && lists == (pid_t)pid;
    DWORD err = listed ? 0 : tt_hbroker_tthread((pid_t)pid, tid, TT_MT_INFO, 0, NULL, 0, 0, &out, &info, NULL, NULL);
    if (err || info.ended) {   /* not a (live) thread of a Titania process */
        tt_handle_close_if(ph, po.get());
        /* or its process refuses: the runtime it was started with is another one, or replaced since. The thread is there
         * and listed, so it is refused, not unknown (bug) */
        pid_t owner;
        const bool refused = err == ERROR_ACCESS_DENIED && tt_thread_scope(tid, &owner) != TT_SCOPE_NONE && owner == (pid_t)pid;
        tt_set_last_error(refused ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER);
        return NULL;
    }
    extern int tt_process_is_32bit(HANDLE h);
    int is32 = tt_process_is_32bit(ph);
    tt_object *t = tt_object_new(TT_OBJ_THREAD);
    if (!t) { tt_handle_close_if(ph, po.get()); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    t->u.thread.proc = po.get(); __atomic_add_fetch(&po->refs, 1, __ATOMIC_ACQ_REL);
    exit_code_at(po.get());   /* keeps the page with the thread's code: its file goes with the process */
    tt_handle_close_if(ph, po.get());
    t->u.thread.tid = tid; t->u.thread.byid = true;
    t->u.thread.machine = is32 > 0 ? 0x14C : is32 == 0 ? 0x8664 : (TT_64 ? 0x8664 : 0x14C);
    t->u.thread.end_fd = -1;
    if (sa) tt_object_created(t, sa);   /* attach SD before publishing into rthreads_live and handle table */
    test_look_delay();
    if (!rthread_watch(t)) { tt_object_release(t); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = tt_handle_alloc_flags_access(t, hflags, access);
    if (!h) { tt_object_release(t); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
    return h;
}
HANDLE tt_rthread_open_access(DWORD pid, DWORD tid, DWORD access, bool inherit, const void *sa) { return rthread_open(pid, tid, access, true, inherit, sa); }
HANDLE tt_rthread_open(DWORD pid, DWORD tid) { return rthread_open(pid, tid, 0, true); }
HANDLE tt_rthread_open_listed(DWORD pid, DWORD tid) { return rthread_open(pid, tid, 0, false); }
void tt_rthread_set_ended(tt_object *t, DWORD code) { if (t->type == TT_OBJ_THREAD && !t->u.thread.t) rthread_signal(t, code); }
/* the parts of an x86 CONTEXT (WOW64_CONTEXT, 0x2CC bytes) that flags name, by offset (caller buffers: unaligned) */
static void x86_context_copy(uint8_t *d, const uint8_t *s, DWORD flags)
{
    static const struct { DWORD bit; uint16_t off, len; } parts[] = {
        {0x01, 0xB4, 0x18} /* CONTROL: Ebp..SegSs */, {0x02, 0x9C, 0x18} /* INTEGER: Edi..Eax */,
        {0x04, 0x8C, 0x10} /* SEGMENTS */, {0x08, 0x1C, 0x70} /* FLOATING_POINT */,
        {0x10, 0x04, 0x18} /* DEBUG_REGISTERS */, {0x20, 0xCC, 0x200} /* EXTENDED_REGISTERS */,
    };
    if (!(flags & 0x00010000u)) return;   /* CONTEXT_i386 */
    for (const auto &p : parts) if (flags & p.bit) memcpy(d + p.off, s + p.off, p.len);
}
static void sanitize_x86_dr(uint8_t *ctx_buf)
{
    DWORD dr[6];
    memcpy(dr, ctx_buf + 0x04, sizeof dr);
    for (int i = 0; i < 4; i++) if (dr[i] > 0x7FFEFFFFu) dr[i] = 0;
    dr[5] &= ~0xFC00u;
    dr[4] &= 0xF00Fu;
    if (!(dr[5] & 0x55u)) { dr[4] = 0; dr[5] = 0; }
    memcpy(ctx_buf + 0x04, dr, sizeof dr);
}
BOOL tt_rthread_context_machine(tt_object *t, void *c, uint32_t size, uint32_t machine, bool set)
{
    /* (a child's primary thread too, by its id: it runs; the process answers ERROR_NOT_SUPPORTED for the wrong kind) */
    if (rthread_gone(t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (t->u.thread.byid && t->u.thread.machine != machine) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* not a thread of that kind */
    /* a child that has not started (CREATE_SUSPENDED) has no broker yet: its initial context, as tt_rthread_context
     * reads it (bug: ERROR_ACCESS_DENIED for Wow64GetThreadContext on a new 32-bit child) */
    tt_spawn_shared *sh = t->u.thread.byid ? nullptr : t->u.thread.proc->u.process.shared;
    /* wait for the child to publish its initial context before reading ctx_machine (bug: read first, a just-created
     * 32-bit child still had 0 there and the call went to a broker that does not run yet: ERROR_ACCESS_DENIED) */
    if (machine == 0x14Cu && sh && (sh->flags & TT_SPAWN_MAIN_THREAD) && size >= 0x2CC && rthread_state_wait(t) == TT_MAIN_READY) {
        if (sh->ctx_machine != machine) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* not a thread of that kind */
        DWORD f;   /* ContextFlags (offset 0) stay as they are on both sides */
        memcpy(&f, c, sizeof f);
        const uint32_t ymm_off = (0x2CCu + 15u) & ~15u; /* aligned tt_ymm after 716-byte WOW64_CONTEXT */
        const bool has_ymm_buf = (f & TT_CTX_XSTATE) && size >= ymm_off + (uint32_t)sizeof(tt_ymm);
        tt_spawn_xstate *xs = spawn_xstate(sh);
        if (!set) {
            x86_context_copy((uint8_t *)c, sh->ctx, f);
            if (has_ymm_buf) {
                tt_ymm *y = (tt_ymm *)((uint8_t *)c + ymm_off);
                if (xs && __atomic_load_n(&xs->has_ymm, __ATOMIC_ACQUIRE)) { y->state = 4; memcpy(y->h, xs->ymm, 128); }
                else { y->state = 0; memset(y->h, 0, sizeof y->h); }
            }
            return TRUE;
        }
        x86_context_copy(sh->ctx, (const uint8_t *)c, f);   /* SetThreadContext for the start, as the native path */
        if ((f & 0x00010010u) == 0x00010010u) sanitize_x86_dr(sh->ctx);
        if (has_ymm_buf && xs) {
            const tt_ymm *y = (const tt_ymm *)((const uint8_t *)c + ymm_off);
            if (y->state) { memcpy(xs->ymm, y->h, 128); __atomic_store_n(&xs->has_ymm, 1u, __ATOMIC_RELEASE); }
        }
        __atomic_store_n(&sh->ctx_dirty, 1, __ATOMIC_RELEASE);
        if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) != TT_MAIN_READY) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        return TRUE;
    }
    DWORD out, err = tt_hbroker_tthread(t->u.thread.proc->u.process.pid, tt_rthread_tid(t), set ? TT_MT_SETCTX : TT_MT_GETCTX, 0, c, size, machine, &out, NULL, NULL, NULL);
    if (err) { tt_set_last_error(err == ERROR_NOT_SUPPORTED ? ERROR_INVALID_PARAMETER : rthread_gone(t) ? ERROR_ACCESS_DENIED : err); return FALSE; }
    return TRUE;
}
/* the priority boost of a thread of another process (TT_MT_BOOST: its process keeps it); false with the last error */
bool tt_rthread_boost(tt_object *t, DWORD arg, DWORD *out)
{
    const DWORD err = tt_hbroker_tthread(t->u.thread.proc->u.process.pid, tt_rthread_tid(t), TT_MT_BOOST, arg, NULL, 0, 0, out, NULL, NULL, NULL);
    if (err) tt_set_last_error(err);
    return !err;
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
    if (resume && !__atomic_load_n(&t->u.thread.rsusp, __ATOMIC_ACQUIRE) &&
        !(__atomic_load_n(&sh->flags, __ATOMIC_ACQUIRE) & TT_SPAWN_EXT_SUSPENDED)) {   /* only the start suspension: no call into the child */
        {
            tt::SysvScopedLock lk(rthread_imp_lock);
            if (__atomic_fetch_and(&sh->suspended, ~1u, __ATOMIC_ACQ_REL) & 1u) {
                if (!__atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE)) futex(&sh->suspended, FUTEX_WAKE, 1);
                return 1;
            }
        }
        /* not started yet and not suspended: nobody else can have suspended it (the handle is ours alone, the child
         * cannot suspend it before it runs), so 0 at once (review 106 R3: it waited for the child's start) */
        if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) <= TT_MAIN_READY) return 0;
    }
    if (!(__atomic_load_n(&sh->flags, __ATOMIC_ACQUIRE) & TT_SPAWN_EXT_SUSPENDED) &&
        rthread_state_wait(t) == TT_MAIN_STARTING && !rthread_gone(t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
    DWORD local = 0;
    DWORD err = tt_hbroker_thread_op(p->u.process.pid, resume ? TT_MT_RESUME : TT_MT_SUSPEND, 0, NULL, &local);
    if (err) {
        /* its broker is gone while the process ends: wait briefly for the end to show (bug: a ResumeThread right after
         * the resume that let the child run to ExitProcess failed instead of returning 0; tests/process.c ct_alt_entry) */
        bool gone = rthread_gone(t);
        if (!gone && p->u.process.pidfd >= 0) gone = pidfd_readable(p->u.process.pidfd, 250);
        if (gone) { if (resume) return __atomic_load_n(&t->u.thread.rsusp, __ATOMIC_ACQUIRE); err = ERROR_ACCESS_DENIED; }
        tt_set_last_error(err); return (DWORD)-1;
    }
    uint32_t start = (__atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE) & 1u) ? 1 : 0;
    if (!resume) { __atomic_add_fetch(&t->u.thread.rsusp, 1, __ATOMIC_ACQ_REL); return local + start; }
    if (local) {
        uint32_t r = __atomic_load_n(&t->u.thread.rsusp, __ATOMIC_ACQUIRE);
        while (r && !__atomic_compare_exchange_n(&t->u.thread.rsusp, &r, r - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
        return local + start;
    }
    {
        tt::SysvScopedLock lk(rthread_imp_lock);
        if (__atomic_fetch_and(&sh->suspended, ~1u, __ATOMIC_ACQ_REL) & 1u) {
            if (!__atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE)) futex(&sh->suspended, FUTEX_WAKE, 1);
            return 1;
        }
    }
    return 0;
}
/* Release initial PROCESS_CREATE_FLAGS_SUSPENDED hold (bit 1 of sh->suspended) on NtResumeProcess. */
void tt_spawn_resume_process(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o) return;
    if (o->u.process.shared) {
        tt_spawn_shared *sh = o->u.process.shared;
        tt::SysvScopedLock lk(rthread_imp_lock);
        if (__atomic_fetch_and(&sh->suspended, ~2u, __ATOMIC_ACQ_REL) & 2u) {
            if (!__atomic_load_n(&sh->suspended, __ATOMIC_ACQUIRE)) futex(&sh->suspended, FUTEX_WAKE, 1);
        }
    }
}
#ifdef __x86_64__
extern void tt_dr_sanitize(CONTEXT *c);   /* debugapi.cpp */
namespace {
struct WOW64_FLOATING_SAVE_AREA_ {
    DWORD ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector;
    BYTE RegisterArea[80];
    DWORD Cr0NpxState;
};
struct WOW64_CONTEXT_ {
    DWORD ContextFlags;
    DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    WOW64_FLOATING_SAVE_AREA_ FloatSave;
    DWORD SegGs, SegFs, SegEs, SegDs;
    DWORD Edi, Esi, Ebx, Edx, Ecx, Eax;
    DWORD Ebp, Eip, SegCs, EFlags, Esp, SegSs;
    BYTE ExtendedRegisters[512];
};
static_assert(sizeof(WOW64_CONTEXT_) == 0x2CC, "WOW64_CONTEXT ABI size");
static_assert(offsetof(WOW64_CONTEXT_, Eax) == 0xB0, "WOW64_CONTEXT.Eax");
static_assert(offsetof(WOW64_CONTEXT_, Eip) == 0xB8, "WOW64_CONTEXT.Eip");
static_assert(offsetof(WOW64_CONTEXT_, Esp) == 0xC4, "WOW64_CONTEXT.Esp");
static_assert(sizeof(((CONTEXT *)0)->FltSave) == sizeof(WOW64_CONTEXT_::ExtendedRegisters), "FXSAVE size");

static DWORD wow64_flags_from_amd64(DWORD f)
{
    DWORD wf = 0x00010000u;   /* CONTEXT_i386 */
    DWORD parts = (f & 0x00100000u) ? (f & 0x3Fu) : 0;
    if (parts & 0x01u) wf |= 0x01u;
    if (parts & 0x02u) wf |= 0x03u;   /* i386 Ebp lives in CONTEXT_CONTROL (0x01), AMD64 Rbp in CONTEXT_INTEGER (0x02) */
    if (parts & 0x04u) wf |= 0x04u;
    if (parts & 0x08u) wf |= 0x28u;   /* CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS */
    if (parts & 0x10u) wf |= 0x10u;   /* CONTEXT_DEBUG_REGISTERS */
    return wf;
}
static void widen_wow64_to_amd64(CONTEXT *dst, const WOW64_CONTEXT_ &src)
{
    DWORD f = dst->ContextFlags;
    DWORD parts = (f & 0x00100000u) ? (f & 0x3Fu) : 0;
    if (parts & 0x10u) {   /* CONTEXT_DEBUG_REGISTERS */
        dst->Dr0 = src.Dr0; dst->Dr1 = src.Dr1; dst->Dr2 = src.Dr2;
        dst->Dr3 = src.Dr3; dst->Dr6 = src.Dr6; dst->Dr7 = src.Dr7;
        dst->DebugControl = 0;
        dst->LastBranchToRip = 0;
        dst->LastBranchFromRip = 0;
        dst->LastExceptionToRip = 0;
        dst->LastExceptionFromRip = 0;
    }
    if (parts & 0x01u) {   /* CONTEXT_CONTROL */
        dst->SegCs = 0x23u;
        dst->SegSs = 0x2Bu;
        dst->EFlags = src.EFlags;
        dst->Rip = src.Eip;
        dst->Rsp = src.Esp;
    }
    if (parts & 0x02u) {   /* CONTEXT_INTEGER */
        dst->Rax = src.Eax; dst->Rbx = src.Ebx; dst->Rcx = src.Ecx;
        dst->Rdx = src.Edx; dst->Rbp = src.Ebp; dst->Rsi = src.Esi; dst->Rdi = src.Edi;
        dst->R8 = dst->R9 = dst->R10 = dst->R11 = dst->R12 = dst->R13 = dst->R14 = dst->R15 = 0;
    }
    if (parts & 0x04u) {   /* CONTEXT_SEGMENTS */
        dst->SegDs = (WORD)src.SegDs; dst->SegEs = (WORD)src.SegEs;
        dst->SegFs = (WORD)src.SegFs; dst->SegGs = (WORD)src.SegGs;
    }
    if (parts & 0x08u) {   /* CONTEXT_FLOATING_POINT */
        memcpy(&dst->FltSave, src.ExtendedRegisters, sizeof dst->FltSave);
        dst->MxCsr = dst->FltSave.MxCsr;
    }
    dst->ContextFlags = f;
}
static DWORD wow64_set_flags_from_amd64(DWORD f)
{
    DWORD wf = 0x00010000u;   /* CONTEXT_i386 */
    DWORD parts = (f & 0x00100000u) ? (f & 0x3Fu) : 0;
    if (parts & 0x01u) wf |= 0x01u;
    if (parts & 0x02u) wf |= 0x03u;   /* i386 Ebp lives in CONTEXT_CONTROL (0x01) */
    if (parts & 0x04u) wf |= 0x04u;
    if (parts & 0x08u) wf |= 0x20u;   /* EXTENDED_REGISTERS (512B FXSAVE) matches AMD64 FltSave */
    if (parts & 0x10u) wf |= 0x10u;   /* CONTEXT_DEBUG_REGISTERS */
    return wf;
}
static void narrow_amd64_to_wow64(WOW64_CONTEXT_ *dst, const CONTEXT &src)
{
    DWORD f = src.ContextFlags;
    DWORD parts = (f & 0x00100000u) ? (f & 0x3Fu) : 0;
    dst->ContextFlags = wow64_set_flags_from_amd64(f);
    if (parts & 0x10u) {   /* CONTEXT_DEBUG_REGISTERS */
        alignas(16) CONTEXT s = src;
        tt_dr_sanitize(&s);   /* as of a 64-bit thread: nothing armed is 0 (recorded q1440.wow.SetThreadContext.*.nothing_0, .nothing_FC00) */
        dst->Dr0 = s.Dr0 > 0x7FFEFFFFull ? 0u : (DWORD)s.Dr0;
        dst->Dr1 = s.Dr1 > 0x7FFEFFFFull ? 0u : (DWORD)s.Dr1;
        dst->Dr2 = s.Dr2 > 0x7FFEFFFFull ? 0u : (DWORD)s.Dr2;
        dst->Dr3 = s.Dr3 > 0x7FFEFFFFull ? 0u : (DWORD)s.Dr3;
        dst->Dr6 = (DWORD)s.Dr6; dst->Dr7 = (DWORD)s.Dr7;
    }
    if (parts & 0x01u) {   /* CONTEXT_CONTROL */
        dst->SegCs = 0x23u;
        dst->SegSs = 0x2Bu;
        dst->EFlags = src.EFlags;
        dst->Eip = (DWORD)src.Rip;
        dst->Esp = (DWORD)src.Rsp;
    }
    if (parts & 0x02u) {   /* CONTEXT_INTEGER */
        dst->Eax = (DWORD)src.Rax; dst->Ebx = (DWORD)src.Rbx; dst->Ecx = (DWORD)src.Rcx;
        dst->Edx = (DWORD)src.Rdx; dst->Ebp = (DWORD)src.Rbp; dst->Esi = (DWORD)src.Rsi;
        dst->Edi = (DWORD)src.Rdi;
    }
    if (parts & 0x04u) {   /* CONTEXT_SEGMENTS */
        dst->SegDs = src.SegDs; dst->SegEs = src.SegEs;
        dst->SegFs = src.SegFs; dst->SegGs = src.SegGs;
    }
    if (parts & 0x08u) {   /* CONTEXT_FLOATING_POINT */
        memcpy(dst->ExtendedRegisters, &src.FltSave, sizeof src.FltSave);
        memcpy(dst->ExtendedRegisters + 24, &src.MxCsr, sizeof src.MxCsr);
    }
}
} // namespace
#endif

/* with CONTEXT_XSTATE c is a tt_ctx_ymm's (remote_thread.h) */
BOOL tt_rthread_context(tt_object *t, CONTEXT *c, bool set)
{
    [[maybe_unused]] tt_ymm *const ymm = tt_ctx_ymm_of(c);   /* (i386: tt_ctx_len is enough) */
    if (t->u.thread.byid) {
#ifdef __x86_64__
        if (t->u.thread.machine == 0x14Cu) {
            /* 64-bit caller inspecting/updating a 32-bit WOW64 remote thread */
            tt_ctx_ymm<WOW64_CONTEXT_> a = {};
            WOW64_CONTEXT_ &w32 = a.c;
            if (!set) {
                w32.ContextFlags = wow64_flags_from_amd64(c->ContextFlags) | (ymm ? TT_CTX_XSTATE : 0);
                DWORD out = 0, err = byid_call(t, TT_MT_GETCTX, 1, &w32, tt_ctx_len(&w32), 0x14Cu, &out);
                if (err) { tt_set_last_error(err); return FALSE; }
                widen_wow64_to_amd64(c, w32);
                if (ymm) *ymm = a.y;
                return TRUE;
            }
            DWORD parts = (c->ContextFlags & 0x00100000u) ? (c->ContextFlags & 0x3Fu) : 0;
            if ((parts & 0x03u) != 0 && (parts & 0x03u) != 0x03u) {
                w32.ContextFlags = 0x00010001u; /* preserve Ebp or Eip/Esp across shared CONTROL group */
                DWORD gout = 0, gerr = byid_call(t, TT_MT_GETCTX, 0, &w32, sizeof w32, 0x14Cu, &gout);
                if (gerr) { tt_set_last_error(gerr); return FALSE; }
            }
            narrow_amd64_to_wow64(&w32, *c);
            if (ymm) { w32.ContextFlags |= TT_CTX_XSTATE; a.y = *ymm; }
            DWORD out = 0, err = byid_call(t, TT_MT_SETCTX, 0, &w32, tt_ctx_len(&w32), 0x14Cu, &out);
            if (err) { tt_set_last_error(err); return FALSE; }
            return TRUE;
        }
#endif
        /* a thread of the other runtime: its CONTEXT is not ours (Wow64GetThreadContext reads a 32-bit one); a 32-bit
         * process asking for a 64-bit thread's is ERROR_INVALID_PARAMETER (Windows WOW64) */
        if (t->u.thread.machine != (TT_64 ? 0x8664u : 0x14Cu)) { tt_set_last_error(TT_64 ? ERROR_NOT_SUPPORTED : ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD out, err = byid_call(t, set ? TT_MT_SETCTX : TT_MT_GETCTX, 0, c, tt_ctx_len(c), TT_64 ? 0x8664u : 0x14Cu, &out);
        if (err) { tt_set_last_error(err); return FALSE; }
        if (!set && (c->ContextFlags & 0x40000000u /* CONTEXT_EXCEPTION_REQUEST */))
            c->ContextFlags = (c->ContextFlags & ~(DWORD)0x18000000u) | 0x88000000u /* CONTEXT_EXCEPTION_REPORTING | CONTEXT_EXCEPTION_ACTIVE */;
        return TRUE;
    }
    tt_object *p = t->u.thread.proc;
    tt_spawn_shared *sh = p->u.process.shared;
    if (rthread_gone(t)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    uint32_t st = rthread_state_wait(t);
    extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
    if (st == TT_MAIN_READY) {   /* not started: its initial context (plus YMM upper halves in tt_spawn_xstate) */
        tt_spawn_xstate *xs = spawn_xstate(sh);
#ifdef __x86_64__
        if (sh->ctx_machine == 0x14Cu) {
            WOW64_CONTEXT_ w32 = {};
            memcpy(&w32, sh->ctx, sizeof w32);
            if (!set) {
                widen_wow64_to_amd64(c, w32);
                if (ymm) {
                    memset(ymm->h, 0, sizeof ymm->h);
                    if (xs && __atomic_load_n(&xs->has_ymm, __ATOMIC_ACQUIRE)) { ymm->state = 4; memcpy(ymm->h, xs->ymm, 128); }
                    else ymm->state = 0;
                }
                return TRUE;
            }
            narrow_amd64_to_wow64(&w32, *c);
            x86_context_copy(sh->ctx, (const uint8_t *)&w32, w32.ContextFlags);
            if (w32.ContextFlags & 0x10u) sanitize_x86_dr(sh->ctx);
            if (ymm && ymm->state && xs) { memcpy(xs->ymm, ymm->h, 128); __atomic_store_n(&xs->has_ymm, 1u, __ATOMIC_RELEASE); }
            __atomic_store_n(&sh->ctx_dirty, 1, __ATOMIC_RELEASE);
            if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) != TT_MAIN_READY) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
            return TRUE;
        }
#endif
        if (sh->ctx_machine != (TT_64 ? 0x8664u : 0x14Cu)) { tt_set_last_error(TT_64 ? ERROR_NOT_SUPPORTED : ERROR_INVALID_PARAMETER); return FALSE; }   /* the other runtime's layout (as above) */
        alignas(16) CONTEXT cur;
        memcpy(&cur, sh->ctx, sizeof cur);
        DWORD f = c->ContextFlags;
        const DWORD arch = TT_64 ? 0x00100000u : 0x00010000u;
        if (!set) {
            if ((f & arch) == arch) tt_context_copy(c, &cur, f & ~(DWORD)0x40);
            if (ymm) {
                memset(ymm->h, 0, sizeof ymm->h);
                if (xs && __atomic_load_n(&xs->has_ymm, __ATOMIC_ACQUIRE)) { ymm->state = 4; memcpy(ymm->h, xs->ymm, TT_64 ? 256u : 128u); }
                else ymm->state = 0;
            }
            c->ContextFlags = (f & 0x40000000u) ? ((f & ~(DWORD)0x18000000u) | 0x88000000u) : f;
            return TRUE;
        }
        DWORD all = cur.ContextFlags;
        if ((f & arch) == arch) tt_context_copy(&cur, c, f & ~(DWORD)0x40);
#ifdef __x86_64__
        extern void tt_dr_sanitize(CONTEXT *c);
        if ((f & (arch | 0x10u)) == (arch | 0x10u)) tt_dr_sanitize(&cur);
#endif
        cur.ContextFlags = all;
        memcpy(sh->ctx, &cur, sizeof cur);
        if (ymm && ymm->state && xs) { memcpy(xs->ymm, ymm->h, TT_64 ? 256u : 128u); __atomic_store_n(&xs->has_ymm, 1u, __ATOMIC_RELEASE); }
        __atomic_store_n(&sh->ctx_dirty, 1, __ATOMIC_RELEASE);
        /* it was resumed meanwhile: too late (the caller's race; on Windows the change would land somewhere else) */
        if (__atomic_load_n(&sh->main_state, __ATOMIC_ACQUIRE) != TT_MAIN_READY) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        return TRUE;
    }
    if (st != TT_MAIN_RUNNING) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
#ifdef __x86_64__
    if (sh->ctx_machine == 0x14Cu) {
        tt_ctx_ymm<WOW64_CONTEXT_> a = {};
        WOW64_CONTEXT_ &w32 = a.c;
        if (!set) {
            w32.ContextFlags = wow64_flags_from_amd64(c->ContextFlags) | (ymm ? TT_CTX_XSTATE : 0);
            DWORD out = 0, err = tt_hbroker_tthread(p->u.process.pid, tt_rthread_tid(t), TT_MT_GETCTX, 1, &w32, tt_ctx_len(&w32), 0x14Cu, &out, NULL, NULL, NULL);
            if (err) { tt_set_last_error(rthread_gone(t) ? ERROR_ACCESS_DENIED : err); return FALSE; }
            widen_wow64_to_amd64(c, w32);
            if (ymm) *ymm = a.y;
            return TRUE;
        }
        DWORD parts = (c->ContextFlags & 0x00100000u) ? (c->ContextFlags & 0x3Fu) : 0;
        if ((parts & 0x03u) != 0 && (parts & 0x03u) != 0x03u) {
            w32.ContextFlags = 0x00010001u;
            DWORD gout = 0, gerr = tt_hbroker_tthread(p->u.process.pid, tt_rthread_tid(t), TT_MT_GETCTX, 0, &w32, sizeof w32, 0x14Cu, &gout, NULL, NULL, NULL);
            if (gerr) { tt_set_last_error(rthread_gone(t) ? ERROR_ACCESS_DENIED : gerr); return FALSE; }
        }
        narrow_amd64_to_wow64(&w32, *c);
        if (ymm) { w32.ContextFlags |= TT_CTX_XSTATE; a.y = *ymm; }
        DWORD out = 0, err = tt_hbroker_tthread(p->u.process.pid, tt_rthread_tid(t), TT_MT_SETCTX, 0, &w32, tt_ctx_len(&w32), 0x14Cu, &out, NULL, NULL, NULL);
        if (err) { tt_set_last_error(rthread_gone(t) ? ERROR_ACCESS_DENIED : err); return FALSE; }
        return TRUE;
    }
#endif
    DWORD out = 0;
    DWORD err = tt_hbroker_thread_op(p->u.process.pid, set ? TT_MT_SETCTX : TT_MT_GETCTX, 0, c, &out);
    if (err) { tt_set_last_error(rthread_gone(t) ? ERROR_ACCESS_DENIED : err); return FALSE; }
    if (!set && (c->ContextFlags & 0x40000000u /* CONTEXT_EXCEPTION_REQUEST */))
        c->ContextFlags = (c->ContextFlags & ~(DWORD)0x18000000u) | 0x88000000u /* CONTEXT_EXCEPTION_REPORTING | CONTEXT_EXCEPTION_ACTIVE */;
    return TRUE;
}
BOOL tt_rthread_terminate(tt_object *t, DWORD code)
{
    if (t->u.thread.byid) {
        DWORD out, err = byid_call(t, TT_MT_TERMINATE, code, NULL, 0, 0, &out);
        bool gone = rthread_gone(t);
        if (err && !gone && t->u.thread.proc && t->u.thread.proc->u.process.pidfd >= 0)
            gone = pidfd_readable(t->u.thread.proc->u.process.pidfd, 250);
        if (err && !gone) { tt_set_last_error(err); return FALSE; }
        tt_rthread_info info = {};   /* (signalled when we come back) */
        if (!err && !tt_hbroker_tthread(t->u.thread.proc->u.process.pid, t->u.thread.tid, TT_MT_INFO, 0, NULL, 0, 0, &out, &info, NULL, NULL) && info.ended) rthread_signal(t, info.exit_code);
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
            if (tt_spawn_times *ts = spawn_times(sh)) ts->main_ended = tt_now_ft100();
            __atomic_thread_fence(__ATOMIC_RELEASE);
            futex(&sh->main_state, FUTEX_WAKE, INT32_MAX);
            end_process(p, code);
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
    if ((r & 0x28) == 0x28) r |= 0x1000;   /* PROCESS_VM_OPERATION | PROCESS_VM_WRITE implies PROCESS_QUERY_LIMITED_INFORMATION (Win10+) */
    return r | TT_PROCESS_ACCESS_TRACKED;
}
/* True if pidfd is already readable, or if the child has finished teardown and is inside _exit()
 * (closing stdout in Linux exit_files() microseconds before exit_notify() marks pidfd POLLIN). */
static bool process_pidfd_ready(tt_object *o)
{
    int pfd = o->u.process.pidfd;
    if (pfd < 0) return false;
    if (pidfd_readable(pfd, 0)) return true;
    tt_spawn_shared *sh = o->u.process.shared;
    if (sh && sh->size >= sizeof(tt_spawn_shared) &&
        __atomic_load_n(&sh->finalizing, __ATOMIC_ACQUIRE) != 0)
        return pidfd_readable(pfd, 100);
    return false;
}
extern WINAPI bool tt_handle_peek_proc_exit_ms(HANDLE h, DWORD *status_out);   /* sync.cpp */
static WINAPI __attribute__((noinline, cold)) BOOL get_exit_code_process_slow_ms(HANDLE h, DWORD *code)
{
    if (!code || !tt_mem_writable(code, sizeof *code)) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return FALSE; }
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_PROCESS, &rights);
    if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE; }
    if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_nt_error((NTSTATUS)0xC0000022); return FALSE; }
    if (!__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE) && process_pidfd_ready(o.get()))
        process_finish(o.get(), false);
    DWORD st = __atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)
        ? __atomic_load_n(&o->u.process.status, __ATOMIC_RELAXED)
        : STILL_ACTIVE_;
    if (!tt_poke(code, st)) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return FALSE; }
    return TRUE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_GetExitCodeProcess(HANDLE h, DWORD *code)
{
    if (__builtin_expect(!code || !tt_mem_writable(code, sizeof *code), 0))
        return get_exit_code_process_slow_ms(h, code);
    if (h == (HANDLE)(LONG_PTR)-1) {
        if (__builtin_expect(tt_poke(code, (DWORD)STILL_ACTIVE_), 1)) return TRUE;
        tt_set_last_nt_error((NTSTATUS)0xC000000D);
        return FALSE;
    }
    DWORD st = 0;
    if (tt_handle_peek_proc_exit_ms(h, &st)) {
        if (__builtin_expect(tt_poke(code, st), 1)) return TRUE;
        tt_set_last_nt_error((NTSTATUS)0xC000000D);
        return FALSE;
    }
    return get_exit_code_process_slow_ms(h, code);
}
/* the descriptor of another process or its thread (proclist.h tt_proclist_sd_get, _put) */
bool tt_process_sd_get(tt_object *o, std::vector<BYTE> *out) { sd_place w; return sd_place_of(o, &w) && tt_proclist_sd_get(w.page, w.pid, w.start, w.tid, out); }
bool tt_process_sd_put(tt_object *o, const std::vector<BYTE> &sd) { sd_place w; return !sd_place_of(o, &w) || !tt_proclist_sd_put(w.page, w.pid, w.start, w.tid, sd); }
/* the process object stands for this process (not for an ended one whose pid we have now) */
WINAPI bool tt_process_is_self(const tt_object *o) { return o->u.process.pid == (pid_t)tt_self_pid() && !__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE); }
/* the exit code is published before the kill, so the monitor reports it; false: not a process handle, or the process has
 * ended (bug: true) or is a host one */
bool tt_spawn_terminate_obj(tt_object *o, UINT code)
{
    if (!o) return false;
    const bool ended = __atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE) || pidfd_readable(o->u.process.pidfd, 0);   /* (first: an ended process's pid may be ours by now) */
    if (!ended && tt_process_is_self(o)) tt_exit_process((int)code);   /* a handle to ourselves */
    TT_TRACE("TerminateProcess: pid %d refs %d shared %p exited %d\n", (int)o->u.process.pid, o->refs, (void *)o->u.process.shared, (int)o->u.process.exited);
    if (ended || o->u.process.host) return false;
    end_process(o, code);
    return true;
}
bool tt_spawn_terminate(HANDLE h, UINT code)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return tt_spawn_terminate_obj(o.get(), code);
}
/* ntdll (NtQueryInformationProcess): pid, parent, exit status or STILL_ACTIVE of the process whose handle was checked */
void tt_spawn_query(tt_object *o, DWORD *pid, DWORD *ppid, DWORD *status)
{
    if (!__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE) && process_pidfd_ready(o))
        process_finish(o, false);
    DWORD self_ppid = tt_process_is_self(o) ? (DWORD)tt_parent_pid() : 0;   /* (takes the process list's locks: not under o's) */
    tt_obj_lock(o);
    *pid = (DWORD)o->u.process.pid;
    *ppid = tt_process_is_self(o) ? self_ppid : (DWORD)o->u.process.ppid;
    *status = o->u.process.exited ? o->u.process.status : STILL_ACTIVE_;
    tt_obj_unlock(o);
}
/* the process of handle h has ended (its pidfd readable) */
bool tt_spawn_obj_ended(tt_object *o)
{
    if (!o) return true;
    if (__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) return true;
    if (o->u.process.pidfd < 0) return o->u.process.pid != getpid();   /* (our own object without one, out of descriptors) */
    return pidfd_readable(o->u.process.pidfd, 0);
}
bool tt_spawn_ended(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return tt_spawn_obj_ended(o.get());
}
/* Synchronize o->u.process.exited for an already-referenced TT_OBJ_PROCESS when pidfd is readable. */
void tt_spawn_sync_obj(tt_object *o)
{
    if (!o || o->type != TT_OBJ_PROCESS) return;
    if (__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) return;
    if (!process_pidfd_ready(o)) return;
    process_finish(o, false);
}
/* Synchronize o->u.process.exited when the kernel has already marked pidfd readable (or, with wait_if_dying,
 * wait up to 1000 ms after a dead-broker failure for _exit() / SIGKILL teardown to complete), so an
 * immediate WaitForSingleObject(h, 0) deterministically sees WAIT_OBJECT_0 instead of racing monitor_main. */
void tt_spawn_sync_exited(HANDLE h, bool wait_if_dying)
{
    if (h == (HANDLE)(LONG_PTR)-1) return;
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o) return;
    if (__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) return;
    int pfd = o->u.process.pidfd;
    if (pfd < 0) {
        if (o->u.process.pid == getpid()) return;
        tt_obj_lock(o.get());
        if (!o->u.process.exited) {
            o->u.process.status = exit_code_of(o.get(), nullptr, false, exit_code_at(o.get()));
            __atomic_store_n(&o->u.process.exited, true, __ATOMIC_RELEASE);
            tt_obj_wake_locked(o.get());
        }
        tt_obj_unlock(o.get());
        return;
    }
    if (!pidfd_readable(pfd, wait_if_dying ? 1000 : 0)) return;
    process_finish(o.get(), false);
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
 * process.exe). A child that never publishes it (an older runtime) costs one wait of 30 s at most per process object. */
bool tt_spawn_no_debug_inherit(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    if (!o) return false;
    tt_spawn_shared *sh = o->u.process.shared;
    if (!sh || sh->magic != SPAWN_MAGIC) return false;
    return (__atomic_load_n(&sh->flags, __ATOMIC_ACQUIRE) & (TT_SPAWN_DEBUG_ONLY_THIS | TT_SPAWN_NO_DEBUG_INHERIT_LIVE)) != 0;
}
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
        test_look_delay();
        if (__atomic_load_n(&o->u.process.peb_gave_up, __ATOMIC_ACQUIRE)) return 0;
        if (__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE) || o->u.process.pidfd < 0 || pidfd_readable(o->u.process.pidfd, 0))
            return __atomic_load_n(&sh->main_peb, __ATOMIC_ACQUIRE);   /* it has ended; bug: 0 for one that published it after the look above */
        if (tt_monotonic_100ns() - start > 300000000ull) { __atomic_store_n(&o->u.process.peb_gave_up, true, __ATOMIC_RELEASE); return 0; }
        struct timespec ts = { 0, 100000000 };   /* (the end of the child does not wake us: poll again) */
        futex(&sh->main_seq, FUTEX_WAIT, seq, &ts);
    }
}
/* OpenProcess: a handle to the process pid when a program can see it (proclist.h). The pidfd comes first: as long as it
 * says its process runs, the pid is that process's, and what is looked up by the pid is true of it (bug: a pid that was
 * reused in between gave a handle to a host process). */
static HANDLE open_handle(tt_object *o, DWORD access, bool max, bool check, bool inherit = false)
{
    if (o->u.process.host) {
        if (max) access = TT_HOST_PROCESS_RIGHTS | TT_PROCESS_ACCESS_TRACKED;
        else if (!(access & ~TT_PROCESS_ACCESS_TRACKED) || (access & ~(TT_HOST_PROCESS_RIGHTS | TT_PROCESS_ACCESS_TRACKED))) { tt_object_release(o); tt_set_last_nt_error((NTSTATUS)0xC0000022); return NULL; }
    } else if (check) {
        extern DWORD tt_object_open_check(tt_object *o, DWORD desired, DWORD *granted_out);
        DWORD raw_req = max ? 0x02000000u : (access & TT_PROCESS_ACCESS_TRACKED) ? (access & 0x011FFFFFu) : (access ? (access & 0x011FFFFFu) : 0x001FFFFFu);
        if (access & 0x01000000u) raw_req |= 0x01000000u;
        DWORD granted_sd = 0;
        if (DWORD se = tt_object_open_check(o, raw_req, &granted_sd)) {
            tt_object_release(o);
            tt_set_last_nt_error(se == 1314 ? (NTSTATUS)0xC0000061 : (NTSTATUS)0xC0000022);
            return NULL;
        }
        if (max) {
            DWORD cap = (access & TT_PROCESS_ACCESS_TRACKED) ? (access & 0x001FFFFFu) : 0x001FFFFFu;
            DWORD eff_g = granted_sd & cap;
            if (!eff_g && !(raw_req & 0x01000000u)) {
                tt_object_release(o);
                tt_set_last_nt_error((NTSTATUS)0xC0000022);
                return NULL;
            }
            access = (eff_g == 0x001FFFFFu && !(raw_req & 0x01000000u))
                   ? 0u : (eff_g | (raw_req & 0x01000000u) | TT_PROCESS_ACCESS_TRACKED);
        } else if ((granted_sd & 0x001FFFFFu) != (raw_req & 0x001FFFFFu)) {
            /* SeDebugPrivilege + OWNER_RIGHTS: handle opens with WRITE_DAC/WRITE_OWNER stripped (RUN30 sweep474) */
            access = (granted_sd & 0x001FFFFFu) | (raw_req & 0x01000000u) | TT_PROCESS_ACCESS_TRACKED;
        }
    }
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, access);
    if (!h) { tt_object_release(o); tt_set_last_nt_error((NTSTATUS)0xC0000017); }
    return h;
}
/* Real handle to our own process for DuplicateHandle(GetCurrentProcess(), ...): the pseudo-handle already
 * holds PROCESS_ALL_ACCESS, so duplicating it never checks self_proc_sd (Win11 documented privilege elevation). */
HANDLE tt_spawn_open_self_dup(DWORD access)
{
    tt_object *o = tt_object_new(TT_OBJ_PROCESS);
    if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }
    o->u.process.pid = getpid(); o->u.process.ppid = (pid_t)tt_parent_pid();
    o->u.process.pidfd = pidfd_open(getpid()); o->u.process.status = STILL_ACTIVE_;
    o->u.process.wow64 = TT_64 ? 1 : 2;
    HANDLE h = tt_handle_alloc_access(o, access);
    if (!h) { tt_object_release(o); tt_set_last_nt_error((NTSTATUS)0xC0000017); }
    return h;
}
static HANDLE open_pid(DWORD pid, DWORD access, bool max, bool check, bool inherit = false, int known_scope = -1)
{
    if (pid == tt_self_pid()) {   /* a real handle to ourselves (never signalled while we run; inheritable) */
        tt_object *o = tt_object_new(TT_OBJ_PROCESS);
        if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }   /* STATUS_NO_MEMORY */
        o->u.process.pid = getpid(); o->u.process.ppid = (pid_t)tt_parent_pid(); o->u.process.pidfd = pidfd_open(getpid()); o->u.process.status = STILL_ACTIVE_;
        o->u.process.wow64 = TT_64 ? 1 : 2;
        return open_handle(o, access, max, check, inherit);
    }
    if (!pid || (int32_t)pid < 0) { tt_set_last_nt_error((NTSTATUS)0xC000000B /* STATUS_INVALID_CID */); return NULL; }
    if (tt_object *o = find_process(pid, false)) return open_handle(o, access, max, check, inherit);
    if (known_scope == TT_SCOPE_NONE) {
        if (tt_object *o = find_process(pid, true)) return open_handle(o, access, max, check, inherit);   /* it has ended, its object is still there */
        /* System, a kernel process: non-privileged opens fail with STATUS_ACCESS_DENIED */
        tt_set_last_nt_error((pid_t)pid == TT_SYSTEM_ID ? (NTSTATUS)0xC0000022 : (NTSTATUS)0xC000000B /* STATUS_INVALID_CID */);
        return NULL;
    }
    int fd = pidfd_open((pid_t)pid), err = fd < 0 ? errno : 0;
    if (err == ENOMEM || err == EMFILE || err == ENFILE) { tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }
    tt_scope scope = TT_SCOPE_NONE;
    tt_procinfo pi{};
    tt_exit_ref ec;
    uint8_t wow64 = 0;
    if (fd >= 0 && (scope = tt_process_scope(pid))) {
        if (scope == TT_SCOPE_HOST) { if (WCHAR *w = tt_process_image_path(pid)) { char *u = tt_w2u(w, -1); pi.image = u ? u : ""; free(u); free(w); } }
        else tt_procinfo_of(pid, pi, &ec);
        wow64 = pi.wow64 ? pi.wow64 : probe_pid_wow64((pid_t)pid);
        if (pidfd_readable(fd, 0)) scope = TT_SCOPE_NONE;
    }
    if (!scope) {
        if (fd >= 0) close(fd);
        if (tt_object *o = find_process(pid, true)) return open_handle(o, access, max, check, inherit);   /* it has ended, its object is still there */
        /* System, a kernel process: non-privileged opens fail with STATUS_ACCESS_DENIED */
        tt_set_last_nt_error((pid_t)pid == TT_SYSTEM_ID ? (NTSTATUS)0xC0000022 : (NTSTATUS)0xC000000B /* STATUS_INVALID_CID */);
        return NULL;
    }
    tt_object *o = process_object((pid_t)pid);
    if (!o) { close(fd); tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }   /* STATUS_NO_MEMORY */
    o->u.process.pidfd = fd; o->u.process.status = STILL_ACTIVE_; o->u.process.ppid = (pid_t)pi.ppid;
    o->u.process.wow64 = wow64;
    o->u.process.host = scope == TT_SCOPE_HOST;
    exit_code_keep(o, std::move(ec));
    if (!pi.image.empty()) {
        o->u.process.image = strdup(pi.image.c_str());
        if (!o->u.process.image) { tt_object_release(o); tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }
    }
    process_object_list(o);
    monitor_add(o);
    return open_handle(o, access, max, check, inherit);
}
HANDLE tt_spawn_open_access_scoped(DWORD pid, DWORD access, bool max, bool inherit, tt_scope known_scope) { return open_pid(pid, access, max, true, inherit, (int)known_scope); }
HANDLE tt_spawn_open_access_ex(DWORD pid, DWORD access, bool max, bool inherit) { return open_pid(pid, access, max, true, inherit); }
HANDLE tt_spawn_open_access(DWORD pid, DWORD access, bool max) { return open_pid(pid, access, max, true, false); }
/* for the runtime's own use (a thread's process, a debugger's handles, as Windows' kernel opens them): its descriptor is not asked */
HANDLE tt_spawn_open(DWORD pid) { return open_pid(pid, 0, false, false); }

/* ================================================================== job objects */

namespace {
/* procs: the running members (one reference each); a member that ends leaves the list but keeps the
 * job's id, so IsProcessInJob still names the job (Windows: the process object points at its job) */
/* One process holds the job: the one that made it has its members, limits and counts. The others have its place (owner, owner_id)
 * and ask it (job_ask); what they keep themselves counts only when that process is gone.
 * shortcut: the members it had are then known to nobody; one list outside of all processes when a program needs it */
struct job_shm {
    uint32_t magic;
    uint32_t bound;       /* atomic: 0 = virgin, 1 = has ever had a process assigned */
    uint32_t parent_pid;  /* creator PID of parent job when bound */
    uint32_t parent_id;   /* local job->id in parent_pid when bound */
    uint32_t holder_pid, holder_id;   /* who made it, and the job's id there */
};
static_assert(sizeof(job_shm) == 24, "fixed 32/64 job_shm");
constexpr uint32_t JOB_SHM_MAGIC = 0x544A4F42u; /* "TJOB" */

struct job { std::vector<tt_object *> procs; std::vector<pid_t> member_pids; bool has_self = false, bound = false; DWORD limit_flags = 0, active_process_limit = 0, ui = 0, end_of_job_action = 0; tt_object *port = NULL; ULONG_PTR key = 0; uint32_t id = 0, parent_id = 0; DWORD total = 0;
             /* recorded limits, read back as set (Win11 26100): PriorityClass (NORMAL until set), SchedulingClass (5 until
              * set), user time limits, working set, memory limits, CPU rate */
             DWORD priority_class = 0x20, sched_class = 5, cpu_flags = 0, cpu_rate = 0; ULONG_PTR proc_mem = 0, job_mem = 0, ws[2] = { 0, 0 };
             LONGLONG proc_time = 0, job_time = 0;
             /* of the members that have ended; the most a query said (a member's end moves its numbers: they never get less);
              * at the last job time limit; the peak of all together */
             job_usage used, told, period;
             uint64_t peak = 0;
             bool self_ends = false;   /* TerminateJobObject: we are a member and about to end */
             std::unordered_set<tt_object *> term_kill;   /* members TerminateJobObject ended: their end posts no EXIT_PROCESS */
             pid_t owner = 0; uint32_t owner_id = 0; uint64_t owner_start = 0;   /* an inherited or duplicated handle's job: the process that holds it, its id there, its start when a port was set */
             bool signaled = false;   /* waits see it: set by TerminateJobObject (Windows), under the object lock */
             int hold_fd = -1;        /* shared memfd with LOCK_SH across cross-process job handles (prevents premature KILL_ON_JOB_CLOSE) */
             tt_object *obj = nullptr;   /* the job object of ours; NULL: closed (job_destroy), the job lives for its members or other holders */
             uint32_t held_below = 0;    /* (one of self_jobs) so many of the jobs in our page are outside of it, the others inside */
             int asked = 0;              /* tt_job_ask_serve is at work with it */
             int shm_fd = -1;         /* cross-process named job file holding F_OFD_SETLK F_RDLCK on byte 0 */
             job_shm *shm = nullptr;
             /* KILL_ON_JOB_CLOSE when a holder ends. life: the write end of a pipe (a named job's: a FIFO beside its file) that
              * every process with a handle has open; nobody writes. Each member has a read end of its own open, which makes the
              * kernel send it SIGKILL once the last write end is closed, by CloseHandle or by the end of the process, however
              * it ends. lines: ours of these read ends, to switch them off when the flag goes (one per member, nullptr for self) */
             int life = -1;
             std::unordered_map<const tt_object *, int> lines;
             bool opened = false, kept = false;   /* by name, another process made it; see job_keep_members */
             bool self_far = false;               /* has_self, by its holder: that one's lifeline ends us, limit_flags here may be old */
             bool owner_dead = false;             /* maker did not answer: our copy serves its children too (JBW-1) */
};
enum { JOB_IN, JOB_OUT, JOB_DENIED, JOB_QUOTA };   /* tt_job_serve's answers */
constexpr uint32_t JOB_SERVE_IS_MEMBER = 0x80000002u;   /* (0x80000003: hbroker.cpp JOB_LIFELINE) */
/* tt_job_ask_serve: the class | the first process << 8; the class; the exit code; the process (| JOB_PUT_ENDED: also one that has ended; io:
 * its tt_proc_start); the process; a port follows */
enum : uint32_t { JOB_FACTS = 0x80000010u, JOB_SET, JOB_END, JOB_PUT, JOB_HAS, JOB_PORT, JOB_PUT_ENDED = 0x80000000u };
struct job_wire_state {
    uint32_t magic, limit_flags, active_process_limit, ui, end_of_job_action;
    uint32_t priority_class, sched_class, cpu_flags, cpu_rate;
    uint32_t owner, owner_id, signaled;
    uint64_t proc_mem, job_mem, ws0, ws1;
    int64_t proc_time, job_time;
};
static_assert(sizeof(job_wire_state) == 96, "fixed 32/64 job wire state");
constexpr uint32_t JOB_WIRE_MAGIC = 0x31424F4Au;   /* "JOB1" */
std::vector<job *> all_jobs;   /* under job_lock */
std::vector<job *> self_jobs;  /* parent jobs this process belongs to, outer -> inner; under job_lock */
uint32_t job_serial;           /* under job_lock */
pthread_mutex_t job_lock = PTHREAD_MUTEX_INITIALIZER;
/* held (before job_lock) from when a job is no longer in all_jobs until its members have been ended: who does not find a job waits, and
 * a member that asked does not live to see the answer */
pthread_mutex_t job_end_lock = PTHREAD_MUTEX_INITIALIZER;
void job_ends_wait(void) { tt::SysvScopedLock l(job_end_lock); }
/* for the process that holds the job. Our proof is our end of the job's life pipe (or fd, with a copy of it). false: we hold it, or
 * that process is gone */
bool job_ask(const job *j, uint32_t op, uint32_t arg, uint32_t *st, void *io = nullptr, size_t n = 0, int *life = nullptr, int fd = -1)
{
    return j->owner && j->life >= 0 && tt_hbroker_job_ask(j->owner, j->owner_id, op, arg, fd >= 0 ? fd : j->life, io, n, st, life);
}
enum { JOB_MSG_ACTIVE_PROCESS_LIMIT = 3, JOB_MSG_ACTIVE_PROCESS_ZERO = 4, JOB_MSG_NEW_PROCESS = 6, JOB_MSG_EXIT_PROCESS = 7, JOB_MSG_ABNORMAL_EXIT_PROCESS = 8 };
/* what job_query says of a job, what job_set sets */
struct job_facts {
    uint32_t found, limit_flags, active_limit, ui, end_action, priority_class, sched_class, cpu[2], total, active;
    uint32_t pids_all, pids_n, pids[160];   /* all: of the job; the first n from the one asked for */
    alignas(8) uint64_t mem[2], ws[2];
    int64_t proc_time, job_time;
    uint64_t used[job_usage::N], period[2], peak;
};
static_assert(sizeof(job_facts) == 848 && offsetof(job_facts, mem) == 696, "one layout for 32- and 64-bit processes");
bool job_no_holder(const job *j) { return j->life < 0 || tt_poll_fd_eintr(j->life, 0, 0) > 0; }   /* a closed job's end of the pipe only reads: POLLHUP */
void job_post(job *j, DWORD msg, ULONG_PTR pid)
{
    if (!j->port || (!j->obj && job_no_holder(j))) return;
    if (j->owner && j->owner_start && tt_proc_alive(j->owner, j->owner_start)) return;   /* its holder posts while it lives (JBW-2) */
    tt_iocp_post(j->port, j->key, (void *)(ULONG_PTR)tt_win_id((uint32_t)pid), 0, msg);
}
/* (job_lock) a maker (or owner-dead holder) that is a member of its own closed KILL_ON_JOB_CLOSE job: a read end of the life pipe for ourselves (JBW-3) */
void job_self_line_locked(job *j)
{
    tt::KeepErrno keep_errno;
    if ((j->owner && j->self_far) || j->obj || !j->has_self || !(j->limit_flags & 0x2000u) || j->life < 0) return;
    if (j->lines.count(nullptr)) return;
    if (!tt::try_hash_insert_probe(j->lines)) return;
    char path[40];
    snprintf(path, sizeof path, "/proc/self/fd/%d", j->life);
    const int fd = tt_open_eintr(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0 && !fcntl(fd, F_SETOWN, getpid()) && !fcntl(fd, F_SETSIG, SIGKILL) &&
        !fcntl(fd, F_SETFL, O_NONBLOCK | O_ASYNC)) {
        j->lines.emplace(nullptr, fd);
        tt_own_exit_by_job();
        return;
    }
    if (fd >= 0) close(fd);
}
extern "C" {
void tt_win32u_job_destroyed(const void *job_data);
void tt_audio_process_exit(void);
}
job *job_find_locked(uint32_t id);
void job_ends_self(uint32_t code) { tt_exit_by_job(nullptr); if (tt_own_exit_claim(code)) { tt_audio_process_exit(); tt_console_exit(); kill(getpid(), SIGKILL); } }
/* off the lists (job_lock), then gone */
void job_unlist_locked(job *j)
{
    for (size_t i = 0; i < all_jobs.size(); i++) if (all_jobs[i] == j) { all_jobs[i] = all_jobs.back(); all_jobs.pop_back(); break; }
    if (j->parent_id) for (job *c : all_jobs) if (c->parent_id == j->id) c->parent_id = j->parent_id;
    for (size_t i = 0; i < self_jobs.size(); i++) if (self_jobs[i] == j) { self_jobs.erase(self_jobs.begin() + (ptrdiff_t)i); break; }
}
void job_free(job *j)
{
    if (j->port) tt_object_release(j->port);
    for (tt_object *o : j->procs) tt_object_release(o);
    if (j->shm) munmap(j->shm, sizeof(job_shm));
    /* (the members a holder that is gone had: the kernel ends them now, if we were the last one) */
    for (int fd : { j->hold_fd, j->life, j->shm_fd }) if (fd >= 0) close(fd);
    for (const auto &l : j->lines) close(l.second);
    tt_win32u_job_destroyed(j);
    delete j;
}
/* closed jobs that nobody is in and nobody else has a handle of */
void job_sweep(void)
{
    std::vector<job *> gone;
    {
        tt::SysvScopedLock l(job_lock);
        for (job *j : all_jobs) {
            if (!j->obj && !j->asked && !j->has_self && j->procs.empty() && job_no_holder(j)) {
                if (!tt::try_vec_grow(gone, gone.size() + 1u)) break;
                gone.push_back(j);
            }
        }
        for (job *j : gone) job_unlist_locked(j);
    }
    for (job *j : gone) job_free(j);
}
/* our last handle is closed. With KILL_ON_JOB_CLOSE, and if no other process has one, the members end. Else the job lives on while it has
 * members (Windows 11 26100, RUN29-ANSWERS.md KB 2: their children are in it, its limits count, no message comes any more) or another process
 * a handle: it stays in all_jobs, its end of the life pipe only reads (no holder). Of another process's job we end those that have a lifeline
 * of ours: the others' are the holder's, who knows whether the flag was taken back */
void job_destroy(void *p)
{
    tt::KeepErrno keep_errno;
    job *j = (job *)p;
    tt::SysvScopedLock ending(job_end_lock), l(job_lock);
    const bool kills = j->limit_flags & 0x2000 /* KILL_ON_JOB_CLOSE */;
    j->obj = nullptr;
    bool last_holder = true;
    if (j->shm_fd >= 0) last_holder = !tt_byte_held(j->shm_fd, 0);
    /* If another process still holds LOCK_SH on hold_fd, do not prematurely fire KILL_ON_JOB_CLOSE. */
    if (j->hold_fd >= 0 && tt_flock_eintr_blocked(j->hold_fd, LOCK_EX | LOCK_NB) != 0 && (errno == EWOULDBLOCK || errno == EAGAIN)) last_holder = false;
    char path[40];
    snprintf(path, sizeof path, "/proc/self/fd/%d", j->life);
    const int look = j->life >= 0 ? tt_open_eintr(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC) : -1;
    const bool self = j->has_self && !j->self_far && kills && look >= 0;   /* (in doubt nobody is ended) */
    if (look >= 0) {
        /* the pipe knows every holder (one has a duplicated handle, one opened the name): silent while we look, so that the
         * members end with our code (not if closing j->life may SIGKILL us via self_far). A holder that goes while we switch
         * it on again is seen by the second look */
        const auto closed = [look] { return tt_poll_fd_eintr(look, 0, 0) > 0; };
        if (!(j->owner && j->has_self && !__atomic_load_n(&j->kept, __ATOMIC_ACQUIRE)))
            for (const auto &x : j->lines) fcntl(x.second, F_SETFL, O_NONBLOCK);
        close(j->life); j->life = look;
        if (closed()) last_holder = true;   /* (whatever the locks said: a holder that is closing too gives them back later) */
        else {
            for (const auto &x : j->lines) fcntl(x.second, F_SETFL, O_NONBLOCK | (kills ? O_ASYNC : 0));
            last_holder = closed();
        }
    } else if (j->life >= 0) {
        close(j->life); j->life = -1;
    }
    test_job_close_delay();
    for (int *fd : { &j->hold_fd, &j->shm_fd }) if (*fd >= 0) { close(*fd); *fd = -1; }
    if (j->shm) { munmap(j->shm, sizeof(job_shm)); j->shm = nullptr; }
    if ((!j->owner || !j->self_far) && !last_holder) {
        job_self_line_locked(j);
        if (kills && j->has_self && job_no_holder(j)) last_holder = true;
    }
    if ((!j->owner || j->has_self) && !(kills && last_holder)) {
        tt_object *port = last_holder ? j->port : nullptr;
        if (port) j->port = nullptr;
        l.unlock();
        if (port) tt_object_release(port);
        ending.unlock();
        job_sweep();
        return;
    }
    job_unlist_locked(j);
    l.unlock();
    test_job_end_delay();
    const auto ours = [j](const tt_object *o) { return !j->owner || j->lines.count(o) != 0; };
    if (kills && last_holder) for (tt_object *o : j->procs) if (ours(o) && !__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) end_process(o, 0, true);
    job_free(j);
    /* we are a member ourselves (Windows 11 26100: ends as the others). By a signal, as they do: this may be the broker's thread
     * (no TEB). One that is ending has its code already */
    if (self && last_holder) job_ends_self(0);
}
}
/* (job_lock) the job's life pipe; false: it has none */
static bool job_life_locked(job *j)
{
    int p[2];
    if (j->life >= 0) return true;
    if (j->shm || pipe2(p, O_CLOEXEC)) return false;   /* (a named job's is there from the start, or other holders do not have it) */
    close(p[0]);
    j->life = p[1];
    return true;
}
/* (job_lock) the job's running members get their lifelines (far: no, its holder has seen to it); flags_set: those that have one have it switched on or off.
 * out: what to send once job_lock is dropped (job_lines_send) */
struct job_send { pid_t pid; int fd; };
static void job_lifelines_locked(job *j, std::vector<job_send> &out, bool flags_set = false, bool far = false)
{
    tt::KeepErrno keep_errno;
    const bool on = j->limit_flags & 0x2000u /* KILL_ON_JOB_CLOSE */;
    if (flags_set) for (const auto &l : j->lines) { fcntl(l.second, F_SETFL, O_NONBLOCK | (on ? O_ASYNC : 0)); if (on && !l.first) tt_own_exit_by_job(); }
    if (!on || far || !job_life_locked(j)) return;
    job_self_line_locked(j);
    char path[40];
    snprintf(path, sizeof path, "/proc/self/fd/%d", j->life);
    for (tt_object *o : j->procs) {
        if (j->lines.count(o)) continue;
        if (!tt::try_vec_grow(out, out.size() + 1u) || !tt::try_hash_insert_probe(j->lines)) continue;
        const int fd = tt_open_eintr(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);   /* (not a copy: the signal and whom it is for are the open file's) */
        int copy = -1;
        /* the kernel keeps the process, not its number; it was the member if that still runs afterwards */
        if (fd >= 0 && !fcntl(fd, F_SETOWN, o->u.process.pid) && running(o) && !fcntl(fd, F_SETSIG, SIGKILL) &&
            !fcntl(fd, F_SETFL, O_NONBLOCK | O_ASYNC) && (copy = export_dup(fd)) >= 0) {
            j->lines.emplace(o, fd);
            out.push_back({ o->u.process.pid, copy });
            continue;
        }
        if (fd >= 0) close(fd);
    }
}
static void job_lines_send(const std::vector<job_send> &lines)   /* (no lock: a member that is just starting listens in a moment) */
{
    extern bool tt_hbroker_job_lifeline(pid_t pid, int fd);
    for (const job_send &l : lines) {
        if (!tt_hbroker_job_lifeline(l.pid, l.fd)) TT_TRACE("job: process %d does not end with its last handle\n", (int)l.pid);
        close(l.fd);
    }
}
/* pack all lifelines for pid out of lines into one fd (plain fd or fdn_bundle socket) so tt-hbroker never stalls sending to pid */
static int job_lines_pack(pid_t pid, std::vector<job_send> &lines)
{
    int fds[8], n = 0;
    for (size_t i = 0; i < lines.size(); ) {
        if (lines[i].pid != pid) { i++; continue; }
        if (n < 8) fds[n++] = lines[i].fd;
        else close(lines[i].fd);
        lines.erase(lines.begin() + (ptrdiff_t)i);
    }
    if (!n) return -1;
    if (n == 1) return fds[0];
    int b = fdn_bundle(fds, n);
    for (int i = 0; i < n; i++) close(fds[i]);
    return b;
}
/* unwrap a packed lifeline fd (plain pipe or fdn_bundle socket) into lines for pid */
static void job_lines_take(pid_t pid, int life, std::vector<job_send> &lines)
{
    if (life < 0) return;
    struct stat st;
    if (!fstat(life, &st) && S_ISSOCK(st.st_mode)) {
        int fds[8], n = fdn_unbundle(life, fds, 8);
        for (int i = 0; i < n; i++) lines.push_back({ pid, fds[i] });
    } else lines.push_back({ pid, life });
}
static void job_line_drop_locked(job *j, const tt_object *o)
{
    auto it = j->lines.find(o);
    if (it != j->lines.end()) { close(it->second); j->lines.erase(it); }
}
/* (job_lock) does, or did, another process have a handle? */
static bool job_shared_locked(const job *j) { return j->opened || j->hold_fd >= 0 || (j->shm_fd >= 0 && tt_byte_held(j->shm_fd, 0)); }
/* Nobody here can switch off all lifelines: every process of the prefix, so each member too, keeps the pipe open for as long as
 * it lives. (Only when the job's holder is gone, whose they are.) shortcut: these members are not ended when the flag is set again */
static void job_keep_members(const job *j)
{
    extern bool tt_hbroker_job_lifeline(pid_t pid, int fd);
    if (j->life >= 0) for (const tt_procinfo &p : tt_proclist()) tt_hbroker_job_lifeline((pid_t)p.pid, j->life);
}
/* false: other processes would not see the new holder */
static bool job_export_state(const void *data, uint64_t *a, uint64_t *b, int *fd_out)
{
    job *j = const_cast<job *>((const job *)data);
    *fd_out = -1;
    job_wire_state ws = {};
    int hfd = -1, life;
    {
        tt::SysvScopedLock l(job_lock);
        life = job_life_locked(j) ? export_dup(j->life) : -1;
        if (life < 0) return false;
        *a = ((uint64_t)j->limit_flags << 32) | (uint64_t)j->active_process_limit;
        uint32_t owner = j->owner ? (uint32_t)j->owner : (uint32_t)getpid(), id = j->owner ? j->owner_id : j->id;
        *b = (uint64_t)(j->ui & 0x3FFu) << 54 | (uint64_t)(id & 0x3FFFFFu) << 32 | owner;
        ws.magic = JOB_WIRE_MAGIC;
        ws.limit_flags = j->limit_flags;
        ws.active_process_limit = j->active_process_limit;
        ws.ui = j->ui;
        ws.end_of_job_action = j->end_of_job_action;
        ws.priority_class = j->priority_class;
        ws.sched_class = j->sched_class;
        ws.cpu_flags = j->cpu_flags;
        ws.cpu_rate = j->cpu_rate;
        ws.owner = owner;
        ws.owner_id = id;
        ws.signaled = j->signaled ? 1u : 0u;
        ws.proc_mem = (uint64_t)j->proc_mem;
        ws.job_mem = (uint64_t)j->job_mem;
        ws.ws0 = (uint64_t)j->ws[0];
        ws.ws1 = (uint64_t)j->ws[1];
        ws.proc_time = j->proc_time;
        ws.job_time = j->job_time;
        if (j->hold_fd < 0) {
            int m = memfd_create("titania-job", MFD_CLOEXEC);
            if (m >= 0) {
                if (tt_flock_eintr_blocked(m, LOCK_SH) == 0) j->hold_fd = m;
                else close(m);
            }
        }
        /* H8-S-1: serialize pwrite under job_lock so concurrent exports cannot overwrite newer limits with a stale snapshot. */
        if (j->hold_fd >= 0 && tt_pwrite_all(j->hold_fd, &ws, sizeof ws, 0)) hfd = j->hold_fd;
    }
    if (hfd >= 0) {
        char p[40];
        snprintf(p, sizeof p, "/proc/self/fd/%d", hfd);
        int nh = tt_open_eintr(p, O_RDWR | O_CLOEXEC);
        if (nh >= 0) {
            if (tt_flock_eintr_blocked(nh, LOCK_SH | LOCK_NB) == 0) *fd_out = fd2_bundle(nh, life);
            close(nh);
        }
    }
    close(life);
    return *fd_out >= 0;
}
static tt_object *job_import_state(uint64_t a, uint64_t b, int fd, int life)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    job *j = o ? new (std::nothrow) job() : nullptr;
    if (!j) { if (fd >= 0) close(fd); if (life >= 0) close(life); if (o) tt_object_release(o); return NULL; }
    j->life = life;
    j->limit_flags = (DWORD)(a >> 32);
    j->active_process_limit = (DWORD)a;
    j->ui = (DWORD)(b >> 54);
    j->owner = (pid_t)(uint32_t)b; j->owner_id = (uint32_t)(b >> 32) & 0x3FFFFFu;
    if (fd >= 0) {
        job_wire_state ws = {};
        ssize_t pr;
        do { pr = pread(fd, &ws, sizeof ws, 0); } while (pr < 0 && errno == EINTR);
        if (pr == (ssize_t)sizeof ws && ws.magic == JOB_WIRE_MAGIC) {
            j->limit_flags = ws.limit_flags;
            j->active_process_limit = ws.active_process_limit;
            j->ui = ws.ui;
            j->end_of_job_action = ws.end_of_job_action;
            j->priority_class = ws.priority_class;
            j->sched_class = ws.sched_class;
            j->cpu_flags = ws.cpu_flags;
            j->cpu_rate = ws.cpu_rate;
            j->owner = (pid_t)ws.owner;
            j->owner_id = ws.owner_id;
            j->signaled = ws.signaled != 0;
            j->proc_mem = (ULONG_PTR)ws.proc_mem;
            j->job_mem = (ULONG_PTR)ws.job_mem;
            j->ws[0] = (ULONG_PTR)ws.ws0;
            j->ws[1] = (ULONG_PTR)ws.ws1;
            j->proc_time = ws.proc_time;
            j->job_time = ws.job_time;
        }
        j->hold_fd = fd;
    }
    {
        tt::SysvScopedLock l(job_lock);
        if (!tt::try_vec_grow(all_jobs, all_jobs.size() + 1)) {
            l.unlock();
            if (j->hold_fd >= 0) close(j->hold_fd);
            if (j->life >= 0) close(j->life);
            delete j;
            tt_object_release(o);
            return NULL;
        }
        j->id = ++job_serial;
        j->obj = o;
        all_jobs.push_back(j);
    }
    o->u.custom.data = j;
    o->u.custom.destroy = job_destroy;
    o->u.custom.kind = 'J';
    return o;
}
/* Dynamic job-chain helpers over tt_spawn_shared (slots 0..3 inline, 4..4+cap-1 in spawn_job_ext, further slots in spill file) */
extern uint64_t tt_pidns_id(void);
static std::string job_chain_spill_path(pid_t pid)
{
    if (pid <= 0) return {};
    const char *base = tt_prefix_run_dir();
    if (!base || !*base) return {};
    uint64_t st = tt_proc_start(pid);
    if (!st) return {};
    char buf[128];
    snprintf(buf, sizeof buf, "/procs/%u-%llx-%llx.j", (unsigned)pid, (unsigned long long)tt_pidns_id(), (unsigned long long)st);
    return std::string(base) + buf;
}
static uint32_t job_chain_count(const tt_spawn_shared *sh)
{
    return sh ? __atomic_load_n(&sh->job_n, __ATOMIC_ACQUIRE) : 0u;
}
static bool job_chain_get(const tt_spawn_shared *sh, pid_t pid, uint32_t idx, uint32_t *owner_out, uint32_t *id_out)
{
    tt::KeepErrno keep_errno;
    if (!sh) return false;
    if (idx < 4u) {
        *owner_out = __atomic_load_n(&sh->job_owner[idx], __ATOMIC_ACQUIRE);
        *id_out = __atomic_load_n(&sh->job_id[idx], __ATOMIC_ACQUIRE);
        return *owner_out != 0;
    }
    const tt_spawn_job_ext *je = spawn_job_ext(sh);
    const uint32_t ext_cap = (je && je->off && (uint64_t)je->off + (uint64_t)je->cap * sizeof(tt_job_slot) <= sh->size) ? je->cap : 0u;
    if (idx - 4u < ext_cap) {
        const auto *slots = (const tt_job_slot *)((const uint8_t *)sh + je->off);
        *owner_out = __atomic_load_n(&slots[idx - 4u].owner, __ATOMIC_ACQUIRE);
        *id_out = __atomic_load_n(&slots[idx - 4u].id, __ATOMIC_ACQUIRE);
        return *owner_out != 0;
    }
    std::string sp = job_chain_spill_path(pid);
    if (sp.empty()) return false;
    int fd = tt_open_eintr(sp.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    tt_job_slot sl = {};
    uint64_t off = (uint64_t)(idx - 4u - ext_cap) * sizeof(tt_job_slot);
    bool ok = tt_pread_all(fd, &sl, sizeof sl, off) && sl.owner != 0;
    close(fd);
    if (ok) { *owner_out = sl.owner; *id_out = sl.id; }
    return ok;
}
static bool job_chain_add_at(tt_spawn_shared *sh, pid_t pid, pid_t holder, uint32_t id)
{
    tt::KeepErrno keep_errno;
    if (!sh) return false;
    auto try_slot = [&](uint32_t *ow, uint32_t *ji, uint32_t idx) -> int {
        uint32_t none = 0;
        if (__atomic_compare_exchange_n(ow, &none, (uint32_t)holder, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(ji, id, __ATOMIC_RELEASE);
            uint32_t n = __atomic_load_n(&sh->job_n, __ATOMIC_ACQUIRE);
            while (n <= idx && !__atomic_compare_exchange_n(&sh->job_n, &n, idx + 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            return 1;
        }
        if (none == (uint32_t)holder && __atomic_load_n(ji, __ATOMIC_ACQUIRE) == id) return 1;
        return 0;
    };
    for (uint32_t i = 0; i < 4u; i++) {
        if (try_slot(&sh->job_owner[i], &sh->job_id[i], i)) return true;
    }
    tt_spawn_job_ext *je = spawn_job_ext(sh);
    const uint32_t ext_cap = (je && je->off && (uint64_t)je->off + (uint64_t)je->cap * sizeof(tt_job_slot) <= sh->size) ? je->cap : 0u;
    if (ext_cap) {
        auto *slots = (tt_job_slot *)((uint8_t *)sh + je->off);
        for (uint32_t i = 0; i < ext_cap; i++) {
            if (try_slot(&slots[i].owner, &slots[i].id, 4u + i)) return true;
        }
    }
    /* Spill dynamically to private per-process file beyond inline capacity (no artificial cap) */
    std::string sp = job_chain_spill_path(pid);
    if (sp.empty()) return false;
    tt::ScopedFlockFd sf(tt_open_eintr(sp.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (sf.fd() < 0 || sf.lock(LOCK_EX) != 0) return false;
    int fd = sf.fd();
    struct stat st = {};
    bool ok = false;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        uint32_t count = (uint32_t)((uint64_t)st.st_size / sizeof(tt_job_slot));
        for (uint32_t i = 0; i < count; i++) {
            tt_job_slot cur = {};
            if (tt_pread_all(fd, &cur, sizeof cur, (uint64_t)i * sizeof(tt_job_slot)) &&
                cur.owner == (uint32_t)holder && cur.id == id) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            tt_job_slot nw = { (uint32_t)holder, id };
            if (tt_pwrite_all(fd, &nw, sizeof nw, (uint64_t)count * sizeof(tt_job_slot))) {
                uint32_t idx = 4u + ext_cap + count;
                uint32_t n = __atomic_load_n(&sh->job_n, __ATOMIC_ACQUIRE);
                while (n <= idx && !__atomic_compare_exchange_n(&sh->job_n, &n, idx + 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                ok = true;
            }
        }
    }
    return ok;
}

/* is it a member of jobs with KILL_ON_JOB_CLOSE, all of them ours and still open here: then none of them has ended it */
static bool jobs_all_open(const tt_object *o)
{
    const tt_spawn_shared *sh = o->u.process.shared;
    const uint32_t n = job_chain_count(sh);
    bool line = false;
    if (!n) return false;
    tt::SysvScopedLock l(job_lock);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t ow = 0, jid = 0;
        if (!job_chain_get(sh, o->u.process.pid, i, &ow, &jid)) return false;
        const job *j = ow == (uint32_t)getpid() ? job_find_locked(jid) : nullptr;
        if (!j || !j->obj) return false;
    }
    for (const job *j : all_jobs) if (j->lines.count(o)) { line = true; break; }
    return line;
}
static bool job_live_member_locked(const job *j, pid_t pid)
{
    if (pid == getpid()) return j->has_self;
    for (tt_object *m : j->procs) if (m->u.process.pid == pid && !__atomic_load_n(&m->u.process.exited, __ATOMIC_ACQUIRE)) return true;
    return false;
}
/* the monitor thread (native, no TEB) reports a child's end to the jobs that contain it */
static void jobs_process_exited(tt_object *o, DWORD code, const job_usage &u, bool ours)
{
    tt::SysvScopedLock l(job_lock);
    for (job *j : all_jobs) {
        bool member = false; int alive = 0;
        for (size_t i = 0; i < j->procs.size(); )
            if (j->procs[i] == o) { member = true; job_line_drop_locked(j, o); j->procs[i] = j->procs.back(); j->procs.pop_back(); tt_object_release(o); }   /* the monitor holds another */
            else { if (!__atomic_load_n(&j->procs[i]->u.process.exited, __ATOMIC_ACQUIRE)) alive++; i++; }
        if (!member) continue;
        if (ours ? !j->has_self : !job_live_member_locked(j, o->u.process.ppid)) j->used.add(u);   /* (else they are in its creator's) */
        /* Win11: a member TerminateJobObject ended sends no EXIT_PROCESS, only ACTIVE_PROCESS_ZERO */
        const bool killed = j->term_kill.erase(o) != 0;
        if (!killed) job_post(j, code >= 0xC0000000 ? JOB_MSG_ABNORMAL_EXIT_PROCESS : JOB_MSG_EXIT_PROCESS, (ULONG_PTR)o->u.process.pid);
        if (!alive && !j->has_self) job_post(j, JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
    }
    l.unlock();
    job_sweep();
}
/* The job calls work on NTSTATUS (ntdll's Nt*JobObject); kernel32's are thin wrappers. Named jobs
 * live in this process's namespace index (tt_named_insert): CreateJobObject/OpenJobObject of a
 * name find them in this process, not in other processes. */
extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
namespace {
constexpr NTSTATUS J_SUCCESS = 0, J_MORE_ENTRIES = 0x105, J_PROCESS_NOT_IN_JOB = 0x123, J_PROCESS_IN_JOB = 0x124,
    J_OBJECT_NAME_EXISTS = 0x40000000, J_GUARD_PAGE_VIOLATION = (NTSTATUS)0x80000001,
    J_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004, J_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    J_INVALID_HANDLE = (NTSTATUS)0xC0000008, J_INVALID_PARAMETER = (NTSTATUS)0xC000000D, J_NO_MEMORY = (NTSTATUS)0xC0000017,
    J_ACCESS_DENIED = (NTSTATUS)0xC0000022, J_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024,
    J_OBJECT_NAME_NOT_FOUND = (NTSTATUS)0xC0000034, J_OBJECT_NAME_COLLISION = (NTSTATUS)0xC0000035,
    J_OBJECT_PATH_NOT_FOUND = (NTSTATUS)0xC000003A, J_OBJECT_NAME_INVALID = (NTSTATUS)0xC0000033;
constexpr ULONG J_OBJ_INHERIT = 0x2, J_OBJ_OPENIF = 0x80;
constexpr DWORD JOB_ACCESS_ASSIGN_PROCESS = 0x0001u,
    JOB_ACCESS_SET_ATTRIBUTES = 0x0002u,
    JOB_ACCESS_QUERY = 0x0004u,
    JOB_ACCESS_TERMINATE = 0x0008u,
    JOB_ACCESS_SET_SECURITY_ATTRIBUTES = 0x0010u,
    JOB_ACCESS_ALL = 0x001F003Fu,
    JOB_ACCESS_TRACKED = 0x00800000u;
using JOA = tt_oa_raw;
/* JOBOBJECT_BASIC_LIMIT_INFORMATION / _EXTENDED_: 64 / 144 bytes on x64, 48 / 112 on x86 (LimitFlags at 16 on both) */
constexpr DWORD JOB_BASIC_LIMIT = TT_64 ? 64 : 48, JOB_EXT_LIMIT = TT_64 ? 144 : 112, JOB_ACTIVE_LIMIT_OFF = TT_64 ? 40 : 28,
    JOB_PRIORITY_OFF = TT_64 ? 56 : 36,   /* JOBOBJECT_BASIC_LIMIT_INFORMATION.PriorityClass (SchedulingClass follows) */
    JOB_WS_OFF = TT_64 ? 24 : 20;         /* Minimum/MaximumWorkingSetSize (SIZE_T each) */
/* JOB_OBJECT_BASIC_LIMIT_VALID_FLAGS, JOB_OBJECT_EXTENDED_LIMIT_VALID_FLAGS (winnt.h) */
constexpr DWORD JOB_BASIC_FLAGS = 0xFF, JOB_EXT_FLAGS = 0x7FFF;
bool is_job(const tt_object *o) { return o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 'J'; }
bool is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}
DWORD map_job_access(DWORD a)
{
    DWORD r = a & 0x001F003Fu;
    if (a & 0x80000000u) r |= 0x00020004u; /* GENERIC_READ: STANDARD_RIGHTS_READ | JOB_OBJECT_QUERY */
    if (a & 0x40000000u) r |= 0x0002000Bu; /* GENERIC_WRITE: STANDARD_RIGHTS_WRITE | ASSIGN_PROCESS | SET_ATTRIBUTES | TERMINATE */
    if (a & 0x20000000u) r |= 0x00120000u; /* GENERIC_EXECUTE: STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE */
    if (a & (0x10000000u | 0x02000000u)) r |= JOB_ACCESS_ALL; /* GENERIC_ALL / MAXIMUM_ALLOWED */
    return r | JOB_ACCESS_TRACKED;
}
/* the job of a handle: INVALID_HANDLE / OBJECT_TYPE_MISMATCH otherwise */
NTSTATUS job_ref(HANDLE h, tt::Ref &ref, job **j, DWORD *rights)
{
    if (is_pseudo_handle(h)) return J_OBJECT_TYPE_MISMATCH;
    ref = tt_ref_rights(h, 0, rights);
    if (!ref) return J_INVALID_HANDLE;
    if (!is_job(ref.get())) return J_OBJECT_TYPE_MISMATCH;
    *j = (job *)ref->u.custom.data;
    return J_SUCCESS;
}
NTSTATUS job_sec_err_nt(DWORD e)
{
    switch (e) {
    case ERROR_ACCESS_DENIED: return J_ACCESS_DENIED;
    case ERROR_NOT_ENOUGH_MEMORY: return J_NO_MEMORY;
    default: return tt_sa_status(e, J_INVALID_PARAMETER);
    }
}
HANDLE job_handle(tt_object *o, bool inherit, DWORD access, DWORD tracked_override, bool counted = true)
{
    return tt_handle_alloc_counted(o, tracked_override ? tracked_override : (map_job_access(access) | (access & 0x01000000u)), inherit, counted);
}
/* Cross-process named job backing file under $XDG_RUNTIME_DIR/titania-jobs/<hash>.job:
 * byte 0 carries F_OFD_SETLK F_RDLCK for the lifetime of every open handle across processes;
 * byte 1 serializes create/open initialization. */
std::string job_shm_path(const char *name)
{
    tt::Malloc<char> b((char *)malloc(PATH_MAX));
    if (!b) { errno = ENOMEM; return ""; }
    if (!tt_shared_run_dir("titania-jobs", b.get(), PATH_MAX)) return "";
    const std::string dir = b.get();
    uint64_t h = TT_FNV1A_64_OFFSET;
    if (tt_prefix) {
        for (const char *p = tt_prefix; *p; p++) { h ^= (unsigned char)*p; h *= TT_FNV1A_64_PRIME; }
        h ^= 0xFFu; h *= TT_FNV1A_64_PRIME;
    }
    std::string folded = tt_name_fold(name, strlen(name));
    h = tt_fnv1a_64_update(h, folded.data(), folded.size());
    char buf[40];
    snprintf(buf, sizeof buf, "/%016llx.job", (unsigned long long)h);
    return dir + buf;
}
NTSTATUS job_shm_errno_to_nt(int e, bool create)
{
    switch (e) {
    case ENOENT: return create ? J_OBJECT_PATH_NOT_FOUND : J_OBJECT_NAME_NOT_FOUND;
    case EACCES: case EPERM: case EROFS: case ELOOP: return J_ACCESS_DENIED;
    case ENOSPC: case EDQUOT: return (NTSTATUS)0xC000007Fu;   /* STATUS_DISK_FULL */
    case ENOMEM: return J_NO_MEMORY;
    case EMFILE: case ENFILE: case ENOLCK: case EAGAIN: return (NTSTATUS)0xC000009Au;   /* STATUS_INSUFFICIENT_RESOURCES */
    default: return create ? (NTSTATUS)0xC000009Au : J_OBJECT_NAME_NOT_FOUND;
    }
}
/* sd: what the new job's file keeps of its creator's descriptor (create only); id: the new job's */
NTSTATUS job_shm_open(const char *name, bool create, bool openif, const std::vector<BYTE> &sd, uint32_t id, int *fd_out, job_shm **shm_out, bool *existed_out, int *life)
{
    tt::KeepErrno keep_errno;
    *life = -1; *fd_out = -1; *shm_out = nullptr; *existed_out = false;
    errno = 0;
    std::string path = job_shm_path(name);
    if (path.empty()) return job_shm_errno_to_nt(errno ? errno : EACCES, create);
    int fd;
    do {
        fd = open(path.c_str(), create ? (O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW) : (O_RDWR | O_CLOEXEC | O_NOFOLLOW), 0600);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return job_shm_errno_to_nt(errno, create);
    tt_nosuspend_enter();
    if (!tt_byte_lock_wait(fd, 1, F_WRLCK)) {
        int e = errno;
        tt_nosuspend_leave();
        close(fd);
        return job_shm_errno_to_nt(e, create);
    }
    struct JobOfdUnlock {
        int fd;
        bool held;
        void unlock() {
            if (held) {
                held = false;
                tt_byte_lock(fd, 1, F_UNLCK);
                tt_nosuspend_leave();
            }
        }
        ~JobOfdUnlock() { unlock(); }
    } ofd_guard{ fd, true };
    bool alive = tt_byte_held(fd, 0);
    if (!create && !alive) {
        ofd_guard.unlock();
        close(fd);
        return J_OBJECT_NAME_NOT_FOUND;
    }
    if (create && alive && !openif) {
        ofd_guard.unlock();
        close(fd);
        return J_OBJECT_NAME_COLLISION;
    }
    if (!alive) {
        if (!tt_fd_fill(fd, sizeof(job_shm))) {
            ofd_guard.unlock();
            close(fd);
            return J_NO_MEMORY;
        }
    }
    /* H81-DLK-03 / H85-DLK-12: map via a separate un-locked OFD so vma->vm_file never pins fd's F_OFD_SETLK past exit_files(). */
    void *m = tt::mmap_unflocked(fd, sizeof(job_shm), PROT_READ | PROT_WRITE);
    if (m == MAP_FAILED) {
        ofd_guard.unlock();
        close(fd);
        return create ? J_NO_MEMORY : J_OBJECT_NAME_NOT_FOUND;
    }
    job_shm *shm = (job_shm *)m;
    if (!alive) {
        if (!tt_sd_tail_put(fd, TT_SD_TAIL_OFF, sd)) {
            munmap(m, sizeof(job_shm));
            ofd_guard.unlock();
            close(fd);
            return (NTSTATUS)0xC000009Au;   /* STATUS_INSUFFICIENT_RESOURCES */
        }
        memset(shm, 0, sizeof *shm);
        shm->holder_pid = (uint32_t)getpid(); shm->holder_id = id;
        __atomic_store_n(&shm->magic, JOB_SHM_MAGIC, __ATOMIC_RELEASE);
    }
    /* the life pipe (job::life): a new one for a new job, members of an earlier one of this name have that one's */
    const std::string pipe = path + ".life";
    if (!alive) { unlink(pipe.c_str()); (void)!mkfifo(pipe.c_str(), 0600); }
    do { *life = open(pipe.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW); } while (*life < 0 && errno == EINTR);   /* (write only waits for a reader) */
    if ((*life < 0 && errno != ENOENT) || !tt_byte_lock(fd, 0, F_RDLCK)) {
        if (*life >= 0) { close(*life); *life = -1; }
        munmap(m, sizeof(job_shm));
        ofd_guard.unlock();
        close(fd);
        return J_NO_MEMORY;
    }
    ofd_guard.unlock();
    *fd_out = fd;
    *shm_out = shm;
    *existed_out = alive;
    return J_SUCCESS;
}
/* (job_lock) a job another process made, opened by its name */
void job_opened_locked(job *j)
{
    if (j->shm) { j->owner = (pid_t)j->shm->holder_pid; j->owner_id = j->shm->holder_id; }
}
void job_sync_from_shm_locked(job *j)
{
    if (!j->shm || __atomic_load_n(&j->shm->magic, __ATOMIC_ACQUIRE) != JOB_SHM_MAGIC) return;
    if (__atomic_load_n(&j->shm->bound, __ATOMIC_ACQUIRE) && !j->bound) {
        j->bound = true;
        uint32_t ppid = __atomic_load_n(&j->shm->parent_pid, __ATOMIC_ACQUIRE);
        uint32_t pid_id = __atomic_load_n(&j->shm->parent_id, __ATOMIC_ACQUIRE);
        j->parent_id = (ppid == (uint32_t)getpid()) ? pid_id : 0xFFFFFFFFu;
    }
}

/* name: UTF-8, NULL for an unnamed job; openif: an existing job of that name is opened
 * (OBJECT_NAME_EXISTS), else that is a collision */
NTSTATUS job_create(HANDLE *out, const char *name, const void *sa, bool inherit, bool openif, DWORD access)
{
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061u;
    tt_sa_copy own;
    if (DWORD se = own.check(sa, true)) return job_sec_err_nt(se);
    if (name && !*name) name = NULL;
    DWORD err = 0;
    char *cn = name ? tt_pns_translate(name, &err) : NULL;   /* the key every named object has ("Local\\x" is "x") */
    if (err) return err == ERROR_INVALID_NAME ? J_OBJECT_NAME_INVALID : J_OBJECT_PATH_NOT_FOUND;
    if (cn) name = cn;
    auto open_existing = [&](tt_object *ex) -> NTSTATUS {
        if (!is_job(ex)) { tt_object_handle_unpin(ex); return J_OBJECT_TYPE_MISMATCH; }
        if (!openif) { tt_object_handle_unpin(ex); return J_OBJECT_NAME_COLLISION; }
        DWORD req = map_job_access(access) & ~JOB_ACCESS_TRACKED;
        if (!req && !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)) { tt_object_handle_unpin(ex); return J_ACCESS_DENIED; }
        DWORD granted_sd = 0;
        if (DWORD se = tt_object_access_check(ex, access, false, &granted_sd)) {
            tt_object_handle_unpin(ex);
            return job_sec_err_nt(se);
        }
        DWORD tracked = (access & 0x02000000u) && granted_sd ? (granted_sd | (access & 0x01000000u) | JOB_ACCESS_TRACKED) : 0;
        HANDLE h = job_handle(ex, inherit, access, tracked);
        if (!h) { tt_object_release(ex); return J_NO_MEMORY; }
        *out = h;
        return J_OBJECT_NAME_EXISTS;
    };
    int sfd = -1, life = -1; job_shm *shm = nullptr; bool cross_existed = false;
    std::vector<BYTE> init_sd;
    if (sa) tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, 'J', sa, &init_sd);
    if (name) {
        if (tt_object *ex = tt_named_open(name)) {
            free(cn);
            return open_existing(ex);
        }
    }
    tt::SysvScopedLock making(job_end_lock);   /* until it is in all_jobs and named table: tt_job_ask_serve and job_open wait */
    if (name) {
        if (tt_object *ex = tt_named_open(name)) {
            making.unlock();
            free(cn);
            return open_existing(ex);
        }
    }
    uint32_t id;
    { tt::SysvScopedLock l(job_lock); id = ++job_serial; }
    if (name) {
        NTSTATUS sst = job_shm_open(name, true, openif, init_sd, id, &sfd, &shm, &cross_existed, &life);
        if (sst) { free(cn); return sst; }
        if (cross_existed) {
            DWORD req = map_job_access(access) & ~JOB_ACCESS_TRACKED;
            if (!req && !(access & 0x01000000u)) {
                if (shm) munmap(shm, sizeof(job_shm));
                if (sfd >= 0) close(sfd);
                if (life >= 0) close(life);
                free(cn);
                return J_ACCESS_DENIED;
            }
        }
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    job *j = o ? new (std::nothrow) job() : nullptr;
    if (!o || !j) {
        if (shm) munmap(shm, sizeof(job_shm));
        if (sfd >= 0) close(sfd);
        if (life >= 0) close(life);
        making.unlock();
        if (o) tt_object_release(o);
        free(cn);
        return J_NO_MEMORY;
    }
    {
        tt::SysvScopedLock l(job_lock);
        if (!tt::try_vec_grow(all_jobs, all_jobs.size() + 1)) {
            l.unlock();
            if (shm) munmap(shm, sizeof(job_shm));
            if (sfd >= 0) close(sfd);
            if (life >= 0) close(life);
            delete j;
            making.unlock();
            tt_object_release(o);
            free(cn);
            return J_NO_MEMORY;
        }
        j->shm_fd = sfd; j->shm = shm; j->life = life; j->opened = cross_existed;
        o->u.custom.kind = 'J'; o->u.custom.data = j; o->u.custom.destroy = job_destroy;
        j->id = id;
        j->obj = o;
        if (cross_existed) { job_opened_locked(j); job_sync_from_shm_locked(j); }
        all_jobs.push_back(j);
    }
    DWORD tracked = 0;
    if (cross_existed) {   /* another process's job: its descriptor counts, not ours (bug: everybody got it) */
        DWORD granted_sd = 0;
        if (DWORD se = tt_object_access_check(o, access, false, &granted_sd)) {
            making.unlock();
            tt_object_release(o);
            free(cn);
            return job_sec_err_nt(se);
        }
        if ((access & 0x02000000u) && granted_sd) tracked = granted_sd | (access & 0x01000000u) | JOB_ACCESS_TRACKED;
    } else if (!init_sd.empty()) tt_object_sd_set_raw(o, init_sd.data(), init_sd.size());
    if (name) {
        o->name = cn ? cn : strdup(name);
        if (!o->name) {
            making.unlock();
            tt_object_release(o);
            return J_NO_MEMORY;
        }
        const bool made = shm && !cross_existed;
        if (tt_object *ex = tt_named_insert(o)) {   /* atomic: two creators get one job */
            making.unlock();
            tt_object_release(o);
            if (!made || !is_job(ex)) return open_existing(ex);
            /* we made the job, a thread that opened it was here first (bug: both were told that it exists) */
            tt::SysvScopedLock l(job_lock);
            ((job *)ex->u.custom.data)->opened = false;
            o = ex;
        }
    }
    making.unlock();
    HANDLE h = job_handle(o, inherit, access, tracked, name != NULL);
    if (!h) { tt_object_release(o); return J_NO_MEMORY; }
    *out = h;
    return cross_existed ? J_OBJECT_NAME_EXISTS : J_SUCCESS;
}
NTSTATUS job_open(HANDLE *out, const char *name, bool inherit, DWORD access)
{
    DWORD err = 0;
    char *cn = name && *name ? tt_pns_translate(name, &err) : NULL;
    if (err) return err == ERROR_INVALID_NAME ? J_OBJECT_NAME_INVALID : J_OBJECT_PATH_NOT_FOUND;
    const char *key = cn ? cn : name;
    tt_object *o = key && *key ? tt_named_open(key) : NULL;
    for (int retry = 0; !o && key && *key && retry < 2; retry++) {
        int sfd = -1, life = -1; job_shm *shm = nullptr; bool existed = false;
        NTSTATUS sst = job_shm_open(key, false, true, {}, 0, &sfd, &shm, &existed, &life);
        if (sst) { free(cn); return sst; }
        if (retry == 0 && shm && shm->holder_pid == (uint32_t)getpid()) {
            /* wait for an in-flight job_create in this process to publish into tt_named_insert */
            munmap(shm, sizeof(job_shm));
            close(sfd);
            if (life >= 0) close(life);
            job_ends_wait();
            o = tt_named_open(key);
            continue;
        }
        tt_object *no = tt_object_new(TT_OBJ_CUSTOM);
        job *nj = no ? new (std::nothrow) job() : nullptr;
        if (!no || !nj) {
            if (shm) munmap(shm, sizeof(job_shm));
            if (sfd >= 0) close(sfd);
            if (life >= 0) close(life);
            if (no) tt_object_release(no);
            free(cn);
            return J_NO_MEMORY;
        }
        {
            tt::SysvScopedLock l(job_lock);
            if (!tt::try_vec_grow(all_jobs, all_jobs.size() + 1)) {
                l.unlock();
                if (shm) munmap(shm, sizeof(job_shm));
                if (sfd >= 0) close(sfd);
                if (life >= 0) close(life);
                delete nj;
                tt_object_release(no);
                free(cn);
                return J_NO_MEMORY;
            }
            nj->shm_fd = sfd; nj->shm = shm; nj->life = life; nj->opened = true;
            no->u.custom.kind = 'J'; no->u.custom.data = nj; no->u.custom.destroy = job_destroy;
            nj->id = ++job_serial;
            nj->obj = no;
            job_opened_locked(nj);
            job_sync_from_shm_locked(nj);
            all_jobs.push_back(nj);
        }
        no->name = cn ? cn : strdup(key);
        cn = NULL;
        if (!no->name) {
            tt_object_release(no);
            return J_NO_MEMORY;
        }
        if (tt_object *ex = tt_named_insert(no)) {
            tt_object_release(no);
            o = ex;
        } else {
            o = no;
        }
    }
    free(cn);
    if (!o) return J_OBJECT_NAME_NOT_FOUND;
    if (!is_job(o)) { tt_object_handle_unpin(o); return J_OBJECT_TYPE_MISMATCH; }
    DWORD req = map_job_access(access) & ~JOB_ACCESS_TRACKED;
    if (!req && !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)) { tt_object_handle_unpin(o); return J_ACCESS_DENIED; }
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_access_check(o, access, false, &granted_sd)) {
        tt_object_handle_unpin(o);
        return job_sec_err_nt(se);
    }
    DWORD tracked = (access & 0x02000000u) && granted_sd ? (granted_sd | JOB_ACCESS_TRACKED) : 0;
    HANDLE h = job_handle(o, inherit, access, tracked);
    if (!h) { tt_object_release(o); return J_NO_MEMORY; }
    *out = h;
    return J_SUCCESS;
}
/* this process is in a job (no process object stands for it: the jobs remember it) */
bool self_in_any_job(void) { for (job *j : all_jobs) if (j->has_self) return true; return false; }
job *job_find_locked(uint32_t id)
{
    if (!id) return nullptr;
    for (job *j : all_jobs) if (j->id == id) return j;
    return nullptr;
}
job *job_self_copy_locked(pid_t owner, uint32_t owner_id)
{
    for (job *j : all_jobs) if (j->has_self && j->owner == owner && j->owner_id == owner_id) return j;
    return nullptr;
}
bool job_is_ancestor_locked(uint32_t anc, uint32_t cur)
{
    uint32_t seen_sbo[64];
    size_t seen_n = 0;
    std::vector<uint32_t> seen_ov;
    auto visit = [&](uint32_t x) -> bool {
        for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
        for (uint32_t s : seen_ov) if (s == x) return false;
        if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
        if (!tt::try_vec_grow(seen_ov, seen_ov.size() + 1u)) return false;
        seen_ov.push_back(x);
        return true;
    };
    while (cur && visit(cur)) {
        if (cur == anc) return true;
        job *j = job_find_locked(cur);
        if (!j) break;
        cur = j->parent_id;
    }
    return false;
}
NTSTATUS job_plan_assign_locked(job *j, uint32_t cur, std::vector<job *> &attach)
{
    attach.clear();
    job_sync_from_shm_locked(j);
    if (!j->bound) {
        if (cur && j->ui) return (NTSTATUS)0xC00000BBu;   /* STATUS_NOT_SUPPORTED: it would nest a job with UI restrictions (Win11) */
        if (!tt::try_vec_grow(attach, 1u)) return (NTSTATUS)0xC0000017u;   /* STATUS_NO_MEMORY */
        j->parent_id = cur;
        j->bound = true;
        attach.push_back(j);
        return J_SUCCESS;
    }
    std::vector<job *> chain;
    uint32_t p = j->parent_id;
    bool matched = (p == cur);
    std::unordered_set<uint32_t> seen_parents;
    while (!matched && p) {
        if (seen_parents.find(p) != seen_parents.end()) break;
        if (!tt::try_hash_insert_probe(seen_parents)) return (NTSTATUS)0xC0000017u;
        seen_parents.insert(p);
        job *pj = job_find_locked(p);
        if (!pj) { if (!cur) matched = true; break; }
        if (!tt::try_vec_grow(chain, chain.size() + 1u)) return (NTSTATUS)0xC0000017u;
        chain.push_back(pj);
        p = pj->parent_id;
        if (p == cur) matched = true;
    }
    if (matched) {
        if (!tt::try_vec_grow(attach, chain.size() + 1u)) return (NTSTATUS)0xC0000017u;
        for (size_t i = chain.size(); i-- > 0;) attach.push_back(chain[i]);
        attach.push_back(j);
        return J_SUCCESS;
    }
    if (cur && job_is_ancestor_locked(j->id, cur)) return J_SUCCESS;
    return J_ACCESS_DENIED;
}
/* the job's identity across processes: (the process that holds it, its id there) */
pid_t job_holder(const job *j) { return j->owner && !j->owner_dead ? j->owner : getpid(); }
uint32_t job_hid(const job *j) { return j->owner && !j->owner_dead ? j->owner_id : j->id; }
bool job_chain_has(const tt_spawn_shared *sh, const job *j, pid_t pid = 0)
{
    uint32_t n = job_chain_count(sh);
    const uint32_t want_ow = (uint32_t)job_holder(j), want_id = job_hid(j);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t ow = 0, jid = 0;
        if (job_chain_get(sh, pid ? pid : getpid(), i, &ow, &jid) && ow == want_ow && jid == want_id) return true;
    }
    return false;
}
/* Record that the process owning `sh` is in (holder, id) — unlimited nesting depth. */
bool job_chain_add(tt_spawn_shared *sh, pid_t holder, uint32_t id, pid_t pid = 0)
{
    return job_chain_add_at(sh, pid ? pid : getpid(), holder, id);
}
/* attach child process object `o` to job `j` (job_lock held); far: holder already posted NEW_PROCESS */
bool job_attach_locked(job *j, tt_object *o, bool far = false, bool record_chain = true)
{
    bool already = (o->u.process.job_id == j->id);
    if (!already && o->u.process.job_id != 0) for (pid_t mp : j->member_pids) if (mp == o->u.process.pid) { already = true; break; }
    if (already) return true;
    if (!tt::try_vec_grow(j->member_pids, j->member_pids.size() + 1u) ||
        !tt::try_vec_grow(j->procs, j->procs.size() + 1u))
        return false;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);    /* the job keeps this reference while it runs */
    o->u.process.job_id = j->id;
    j->member_pids.push_back(o->u.process.pid);
    j->total++;
    if (!far) job_post(j, JOB_MSG_NEW_PROCESS, (ULONG_PTR)o->u.process.pid);
    if (record_chain) job_chain_add(o->u.process.shared, job_holder(j), job_hid(j), o->u.process.pid);
    tt_obj_lock(o);   /* the monitor sets reaping/exited under the object lock, then reports to the jobs */
    bool gone = o->u.process.exited || o->u.process.reaping;
    if (!gone) j->procs.push_back(o);
    tt_obj_unlock(o);
    if (gone) {   /* already gone: report it like the monitor would */
        if (!far) {
            job_post(j, JOB_MSG_EXIT_PROCESS, (ULONG_PTR)o->u.process.pid);
            bool alive = false; for (tt_object *m : j->procs) if (!__atomic_load_n(&m->u.process.exited, __ATOMIC_ACQUIRE)) alive = true;
            if (!alive && !j->has_self) job_post(j, JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
        }
        tt_object_release(o);
    }
    return true;
}
bool job_active_limit_hit_locked(const job *aj)
{
    if (!(aj->limit_flags & 0x00000008u /* JOB_OBJECT_LIMIT_ACTIVE_PROCESS */)) return false;
    DWORD act = aj->has_self ? 1u : 0u;
    for (tt_object *m : aj->procs)
        if (!__atomic_load_n(&m->u.process.exited, __ATOMIC_ACQUIRE)) act++;
    return act >= aj->active_process_limit;
}
/* what its members used, those that run and those that have ended */
job_usage job_used_locked(job *j)
{
    job_usage u = j->used;
    const auto living = [&u](pid_t pid) { job_usage m; m.io(pid); m.stat(pid); m.memory(pid); u.add(m); };
    if (j->has_self) living(getpid());
    for (const tt_object *o : j->procs) living(o->u.process.pid);
    for (int i = 0; i < job_usage::N; i++) u.v[i] = j->told.v[i] = std::max(u.v[i], j->told.v[i]);
    j->peak = std::max({ j->peak, u.now, u.v[job_usage::PEAK] });
    return u;
}
bool job_limit_hit_locked(const std::vector<job *> &list)
{
    bool hit = false;
    for (job *aj : list) if (job_active_limit_hit_locked(aj)) { job_post(aj, JOB_MSG_ACTIVE_PROCESS_LIMIT, 0); hit = true; }
    return hit;
}
void job_bound_publish(job *j)
{
    if (!j->shm) return;
    __atomic_store_n(&j->shm->parent_pid, (uint32_t)getpid(), __ATOMIC_RELEASE);
    __atomic_store_n(&j->shm->parent_id, j->parent_id, __ATOMIC_RELEASE);
    __atomic_store_n(&j->shm->bound, 1u, __ATOMIC_RELEASE);
}
void self_in_job(void)
{
    if (!tt_peb) return;
    __atomic_fetch_or((uint32_t *)(tt_peb + PEB_CrossProcessFlags), PEB_CPF_IN_JOB, __ATOMIC_RELEASE);
#if !TT_64
    tt_peb64_or_u32(PEB64_CrossProcessFlags, PEB_CPF_IN_JOB);
#endif
}
uint32_t self_held;   /* the last job of another process that we put ourselves into, its id here (job_lock) */
uint32_t held_jobs(void) { return job_chain_count(tt_spawn_info); }   /* all nested jobs in our chain (no 4-job cap) */
uint32_t held_outside_locked(void) { return self_jobs.empty() ? 0 : std::min(self_jobs.back()->held_below, held_jobs()); }
/* (job_lock) this process into the job. far: its holder has put us in already */
NTSTATUS job_put_self_locked(job *j, bool far = false)
{
    if (j->has_self) return J_SUCCESS;
    if (far && job_chain_add(tt_spawn_info, j->owner, j->owner_id)) {   /* what we create asks the holder, as if our creator had done it */
        j->has_self = j->self_far = j->bound = true; j->total++; self_held = j->id;
        self_in_job();
        return J_SUCCESS;
    }
    uint32_t cur = self_jobs.empty() ? self_held : self_jobs.back()->id;
    bool was_bound = j->bound; uint32_t was_parent = j->parent_id;
    std::vector<job *> attach;
    if (NTSTATUS st = job_plan_assign_locked(j, cur, attach)) return st;
    if (!far && job_limit_hit_locked(attach)) { j->bound = was_bound; j->parent_id = was_parent; return (NTSTATUS)0xC0000044u /* STATUS_QUOTA_EXCEEDED */; }
    size_t add_self = 0;
    for (job *aj : attach) if (!aj->has_self) add_self++;
    if (add_self && !tt::try_vec_grow(self_jobs, self_jobs.size() + add_self)) { j->bound = was_bound; j->parent_id = was_parent; return (NTSTATUS)0xC0000017u; }
    if (!was_bound && j->bound) job_bound_publish(j);
    for (job *aj : attach)
        if (!aj->has_self) { aj->has_self = true; aj->self_far = far && aj->owner; aj->held_below = held_jobs(); self_jobs.push_back(aj); aj->total++; job_post(aj, JOB_MSG_NEW_PROCESS, (ULONG_PTR)getpid()); job_self_line_locked(aj); }
    if (!self_jobs.empty()) self_in_job();
    return J_SUCCESS;
}
/* (job_lock) the process o into the job; lines: to be sent afterwards */
NTSTATUS job_put_locked(job *j, tt_object *o, std::vector<job_send> &lines, bool refuse_ended = true)
{
    bool already = (o->u.process.job_id == j->id);
    if (!already && o->u.process.job_id != 0) for (pid_t mp : j->member_pids) if (mp == o->u.process.pid) { already = true; break; }
    if (already) return J_SUCCESS;
    if (refuse_ended) {
        tt_obj_lock(o);
        bool ended = o->u.process.exited || o->u.process.reaping;
        tt_obj_unlock(o);
        if (ended) return (NTSTATUS)0xC000010Au;   /* STATUS_PROCESS_IS_TERMINATING */
    }
    bool was_bound = j->bound; uint32_t was_parent = j->parent_id;
    std::vector<job *> attach;
    if (NTSTATUS st = job_plan_assign_locked(j, o->u.process.job_id, attach)) return st;
    if (job_limit_hit_locked(attach)) { j->bound = was_bound; j->parent_id = was_parent; return (NTSTATUS)0xC0000044u /* STATUS_QUOTA_EXCEEDED */; }
    for (job *aj : attach) {
        if (!tt::try_vec_grow(aj->member_pids, aj->member_pids.size() + 1u) ||
            !tt::try_vec_grow(aj->procs, aj->procs.size() + 1u)) {
            j->bound = was_bound; j->parent_id = was_parent;
            return (NTSTATUS)0xC0000017u;
        }
    }
    if (!was_bound && j->bound) job_bound_publish(j);
    for (job *aj : attach) { job_attach_locked(aj, o); job_lifelines_locked(aj, lines); }
    return J_SUCCESS;
}
void job_sync_limits_locked(job *j, const job_facts &f)
{
    j->limit_flags = f.limit_flags; j->active_process_limit = f.active_limit; j->ui = f.ui;
    j->end_of_job_action = f.end_action; j->priority_class = f.priority_class; j->sched_class = f.sched_class;
    j->cpu_flags = f.cpu[0]; j->cpu_rate = f.cpu[1];
    j->proc_mem = (ULONG_PTR)f.mem[0]; j->job_mem = (ULONG_PTR)f.mem[1];
    j->ws[0] = (ULONG_PTR)f.ws[0]; j->ws[1] = (ULONG_PTR)f.ws[1];
    j->proc_time = f.proc_time; j->job_time = f.job_time;
}
WINAPI NTSTATUS job_assign(HANDLE jh, HANDLE ph, bool check_proc_access = true)
{
    tt::Ref jr; job *j; DWORD jrights;
    if (NTSTATUS st = job_ref(jh, jr, &j, &jrights)) return st;
    if (!tt_rights_all(jrights, JOB_ACCESS_ASSIGN_PROCESS)) return J_ACCESS_DENIED;
    tt::Ref proc_ref; DWORD prights = 0;
    if (ph != (HANDLE)(LONG_PTR)-1) {
        if (NTSTATUS st = tt_nt_ref_rights(ph, TT_OBJ_PROCESS, proc_ref, &prights)) return st;
        if (check_proc_access && !tt_rights_all(prights, 0x0100 | 0x0001 /* PROCESS_SET_QUOTA | PROCESS_TERMINATE */))
            return J_ACCESS_DENIED;
        tt_spawn_sync_obj(proc_ref.get());
    }
    tt_object *o = proc_ref.get();
    const bool self = !o || tt_process_is_self(o);
    if (!self && o->u.process.host) return J_ACCESS_DENIED;
    const pid_t pid = self ? getpid() : o->u.process.pid;
    uint32_t far_st; int life = -1;
    job_facts f = {};
    uint64_t start = j->owner ? tt_proc_start(pid) : 0;   /* that of our process if it still runs now: its number alone may mean another one */
    memcpy(&f, &start, sizeof start);
    if (j->owner && !self && check_proc_access && !running(o))
        return __atomic_load_n(&o->u.process.job_id, __ATOMIC_ACQUIRE) == j->id ? J_SUCCESS : (NTSTATUS)0xC000010Au;   /* STATUS_PROCESS_IS_TERMINATING */
    const bool far = job_ask(j, JOB_PUT, (uint32_t)test_job_put_pid(pid) | (check_proc_access ? 0u : +JOB_PUT_ENDED), &far_st, &f, sizeof f, &life);
    std::vector<job_send> lines;
    job_lines_take(pid, life, lines);
    NTSTATUS st = far ? (NTSTATUS)far_st : J_SUCCESS;
    if (!st) {
        tt::SysvScopedLock l(job_lock);
        if (far && f.found) job_sync_limits_locked(j, f);
        if (self) st = job_put_self_locked(j, far);
        else if (far) {
            if (job_attach_locked(j, o, true)) j->bound = true;   /* (its limits, messages and lifeline are the holder's) */
            else st = (NTSTATUS)0xC0000017u;
        }
        else st = job_put_locked(j, o, lines, check_proc_access);
    }
    job_lines_send(lines);
    return st;
}
/* jh NULL: any job */
WINAPI NTSTATUS job_contains(HANDLE ph, HANDLE jh)
{
    tt::Ref jr; job *j = NULL; DWORD jrights;
    if (jh) {
        if (NTSTATUS st = job_ref(jh, jr, &j, &jrights)) return st;
        if (!tt_rights_all(jrights, JOB_ACCESS_QUERY)) return J_ACCESS_DENIED;
    }
    tt::Ref p; DWORD prights = 0;
    if (ph != (HANDLE)(LONG_PTR)-1) {
        if (NTSTATUS st = tt_nt_ref_rights(ph, TT_OBJ_PROCESS, p, &prights)) return st;
        if (!tt_rights_any(prights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) return J_ACCESS_DENIED;
    }
    if (uint32_t st = 0; j && job_ask(j, JOB_HAS, (uint32_t)(p ? p->u.process.pid : getpid()), &st) && st) return J_PROCESS_IN_JOB;
    tt::SysvScopedLock l(job_lock);
    bool in = false;
    /* (also the jobs another process holds: ours from our creator, a child's as we created it (job_chain_add)) */
    const tt_spawn_shared *own = tt_spawn_info;
    if (ph == (HANDLE)(LONG_PTR)-1 || tt_process_is_self(p.get()))
        in = j ? j->has_self || job_chain_has(own, j) : self_in_any_job() || (own && __atomic_load_n(&own->job_n, __ATOMIC_ACQUIRE));
    else if (!j) in = p->u.process.job_id != 0 || (p->u.process.shared && __atomic_load_n(&p->u.process.shared->job_n, __ATOMIC_ACQUIRE));   /* also once it has ended */
    else {
        in = p->u.process.job_id == j->id || job_chain_has(p->u.process.shared, j, p->u.process.pid);
        if (!in && p->u.process.job_id != 0) for (pid_t mp : j->member_pids) if (mp == p->u.process.pid) { in = true; break; }
    }
    return in ? J_PROCESS_IN_JOB : J_PROCESS_NOT_IN_JOB;
}
/* (job_lock) v: the values of the class, checked; far: its holder has them already */
NTSTATUS job_apply_locked(job *j, ULONG cls, const job_facts &v, std::vector<job_send> &lines, bool far = false)
{
    if (cls == 4) {
        if (j->parent_id) return (NTSTATUS)0xC00000BBu;   /* STATUS_NOT_SUPPORTED: a nested job takes no UI restrictions (Win11) */
        j->ui = v.ui;
    } else if (cls == 6) j->end_of_job_action = v.end_action;
    else if (cls == 15) { j->cpu_flags = v.cpu[0]; j->cpu_rate = v.cpu[1]; }
    else {
        DWORD f = v.limit_flags;
        /* PRESERVE_JOB_TIME itself is not kept, the job-time limit it preserves is (Win11 26100: 0x50 reads back 0x10) */
        const bool preserve_jt = (f & 0x40u) && !(f & 0x4u);   /* (with JOB_TIME the new time counts, also over an old one: run30 sweep460 q1440.jobtime) */
        if (preserve_jt) f = (f & ~0x4u) | (j->limit_flags & 0x4u);
        f &= ~0x40u;
        /* the basic class sets the basic flags only: the extended ones stay (Win11: 0x1100 kept by a basic 0x28) */
        j->limit_flags = cls == 2 ? (j->limit_flags & ~JOB_BASIC_FLAGS) | f : f;
        j->proc_time = (f & 0x2u /* JOB_OBJECT_LIMIT_PROCESS_TIME */) ? v.proc_time : 0;
        if (!preserve_jt) j->job_time = (f & 0x4u /* JOB_OBJECT_LIMIT_JOB_TIME */) ? v.job_time : 0;
        if (!preserve_jt && (f & 0x4u)) j->period = job_used_locked(j);   /* ThisPeriod* count from here (documented) */
        j->active_process_limit = (f & 0x00000008u /* JOB_OBJECT_LIMIT_ACTIVE_PROCESS */) ? v.active_limit : 0;
        /* a limit whose flag is absent goes back to its default (Win11 26100) */
        j->priority_class = (f & 0x20u /* JOB_OBJECT_LIMIT_PRIORITY_CLASS */) ? v.priority_class : 0x20;
        j->sched_class = (f & 0x80u) ? v.sched_class : 5;
        for (int i = 0; i < 2; i++) j->ws[i] = (f & 0x1u) ? (ULONG_PTR)v.ws[i] : 0;
        if (f & 0x100u /* JOB_OBJECT_LIMIT_PROCESS_MEMORY */) j->proc_mem = (ULONG_PTR)v.mem[0] & ~(ULONG_PTR)0xFFF;   /* kept in pages */
        if (f & 0x200u /* JOB_OBJECT_LIMIT_JOB_MEMORY */) j->job_mem = (ULONG_PTR)v.mem[1] & ~(ULONG_PTR)0xFFF;
        job_lifelines_locked(j, lines, true, far);
    }
    return J_SUCCESS;
}
/* the values of a class for the job, wherever it is held; here too, for when its holder is gone */
NTSTATUS job_values(job *j, ULONG cls, job_facts v)
{
    uint32_t st; int life = -1;
    const job_facts mine = v;
    const bool far = job_ask(j, JOB_SET, cls, &st, &v, sizeof v, &life), on = mine.limit_flags & 0x2000u;
    if (far && st) { if (life >= 0) close(life); return (NTSTATUS)st; }
    std::vector<job_send> lines;
    job_lines_take(getpid(), life, lines);
    tt::SysvScopedLock l(job_lock);
    st = (uint32_t)job_apply_locked(j, cls, mine, lines, far);
    if (cls == 9 && !far) j->self_far = false;   /* (its holder is gone: our word counts) */
    l.unlock();
    job_lines_send(lines);
    if (cls != 9) return far ? J_SUCCESS : (NTSTATUS)st;
    /* most members' lifelines are its creator's (bug: a flag taken back here, and they were ended all the same) */
    if (!on && !far && (j->owner || j->opened) && !__atomic_exchange_n(&j->kept, true, __ATOMIC_ACQ_REL)) job_keep_members(j);
    if (on) __atomic_store_n(&j->kept, false, __ATOMIC_RELEASE);
    return J_SUCCESS;
}
/* a port (with a reference, taken) for the job's messages; NULL: none any more. far: the holder accepted it already */
NTSTATUS job_port_set(job *j, tt_object *port, ULONG_PTR key, bool far = false, uint64_t owner_start = 0)
{
    tt::SysvScopedLock l(job_lock);
    if (!far && port && j->port) { l.unlock(); tt_object_release(port); return J_INVALID_PARAMETER; }   /* Windows: completion port can only be associated once */
    tt_object *old = j->port;
    j->port = port; j->key = port ? key : 0;
    if (j->owner) j->owner_start = port && far ? owner_start : 0;
    if (port && !far) {   /* the processes already in the job are announced on the new port (Win11: JOB_OBJECT_MSG_NEW_PROCESS each) */
        if (j->has_self) job_post(j, JOB_MSG_NEW_PROCESS, (ULONG_PTR)getpid());
        for (tt_object *o : j->procs) if (!__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE)) job_post(j, JOB_MSG_NEW_PROCESS, (ULONG_PTR)o->u.process.pid);
    }
    l.unlock();
    if (old) tt_object_release(old);
    return J_SUCCESS;
}
WINAPI NTSTATUS job_set(HANDLE jh, ULONG cls, const void *info, ULONG len)
{
    if (cls == 0 || cls > 47) return J_INVALID_PARAMETER;   /* past MaxJobObjectInfoClass */
#if !TT_64
    /* Win11 26100 WoW64 whNtSetInformationJobObject rejects unthunked classes before length/handle checks. */
    switch (cls) {
    case 1: case 3: case 8: case 10: case 13: case 19: case 20:
    case 26: case 27: case 28: case 29: case 30: case 34: case 36:
    case 38: case 39: case 40: case 42: case 43:
        return (NTSTATUS)0xC0000003u;   /* STATUS_INVALID_INFO_CLASS */
    default: break;
    }
#endif
    /* Win11 26100 PsJobInfoClass length validation runs before ObReferenceObjectByHandle and buffer probing. */
    ULONG need_len = 0;
    bool exact_len = true;
    switch (cls) {
    case 1:  need_len = 48; break;
    case 2:  need_len = JOB_BASIC_LIMIT; break;
    case 3:  need_len = (ULONG)(2 * sizeof(DWORD) + sizeof(ULONG_PTR)); exact_len = false; break;
    case 4: case 6: case 10: case 16: case 41: need_len = 4; break;
    case 7:  need_len = (ULONG)(2 * sizeof(void *)); break;
    case 8:  need_len = 96; break;
    case 9:  need_len = JOB_EXT_LIMIT; break;
    case 11: need_len = 2; exact_len = false; break;   /* JobObjectGroupInformation: array of USHORT */
    case 13: case 20: case 25: case 27: case 30: case 35: need_len = 0; break;
    case 14: need_len = 0; exact_len = false; break;   /* JobObjectGroupInformationEx: handled below */
    case 21: case 22: case 23: need_len = 1; break;    /* BOOLEAN classes */
    default: need_len = 8; exact_len = false; break;   /* other classes require >= 8B structs (e.g. cls 15 CpuRateControl) */
    }
    if (cls == 14) {
#if TT_64
        if (len != 0 && (len & 1u)) return J_INFO_LENGTH_MISMATCH;
#endif
    } else if (cls == 11) {
        if (len < 2 || (len & 1u)) return J_INFO_LENGTH_MISMATCH;
    } else if (exact_len ? (len != need_len) : (len < need_len)) {
        return J_INFO_LENGTH_MISMATCH;
    }
    tt::Ref jr; job *j; DWORD jrights;
    if (NTSTATUS st = job_ref(jh, jr, &j, &jrights)) return st;
    DWORD need = cls == 5 /* JobObjectSecurityLimitInformation */ ? JOB_ACCESS_SET_SECURITY_ATTRIBUTES : JOB_ACCESS_SET_ATTRIBUTES;
    if (!tt_rights_all(jrights, need)) return J_ACCESS_DENIED;
    NTSTATUS pst = J_ACCESS_VIOLATION;
    if (cls == 1 || cls == 3 || cls == 8 || cls == 13 || cls == 20 || cls == 30) return (NTSTATUS)0xC0000003u;
    if (cls == 35) return J_INVALID_PARAMETER;
    if (cls == 25 || cls == 27) return J_SUCCESS;
    if (cls == 14) {
        if (len == 0) return J_SUCCESS;
#if !TT_64
        if (len < 12) return J_SUCCESS;
#endif
        if (!tt_probe_read_range(info, len, &pst)) return pst;
        return J_SUCCESS;
    }
    auto peek_snap = [&](void *dst, size_t n) -> bool {
        uintptr_t a = (uintptr_t)info, max = tt_probe_user_max(), last = a + n - 1u;
        if (!a || a > max || last < a || last > max) { pst = J_ACCESS_VIOLATION; return false; }
        tt_peek_fault_vm = 0;
        if (!tt_peek_copy(dst, info, n)) {
            pst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : J_ACCESS_VIOLATION;
            return false;
        }
        return true;
    };
    switch (cls) {
    case 7: {   /* JobObjectAssociateCompletionPortInformation: { CompletionKey, CompletionPort } */
        BYTE snap[2 * sizeof(void *)];
        if (!peek_snap(snap, sizeof snap)) return pst;
        ULONG_PTR key = 0; HANDLE ph = NULL;
        memcpy(&key, snap, sizeof key);
        memcpy(&ph, snap + sizeof(void *), sizeof ph);
        if (!ph) {   /* Win8+: no port ends the association, so another port can be associated (Win11 26100) */
            uint32_t st;
            if (job_ask(j, JOB_PORT, 0, &st)) {
                if (!st) job_port_set(j, nullptr, 0, true);
                return (NTSTATUS)st;
            }
            return job_port_set(j, nullptr, 0);
        }
        if (is_pseudo_handle(ph)) return J_OBJECT_TYPE_MISMATCH;
        DWORD rights; tt::Ref pr = tt_ref_rights(ph, 0, &rights);
        if (!pr) return J_INVALID_HANDLE;
        if (pr->type != TT_OBJ_IOCP) return J_OBJECT_TYPE_MISMATCH;
        if (rights && !(rights & 0x2 /* IO_COMPLETION_MODIFY_STATE */)) return J_ACCESS_DENIED;
        if (j->owner && j->life >= 0) {   /* its holder posts the messages, into our port */
            const uint64_t start = tt_proc_start(j->owner);
            const int pfd = tt_iocp_export(pr.get()), both = pfd >= 0 ? fd2_bundle(j->life, pfd) : -1;
            uint32_t st; uint64_t k = key;
            const bool far = both >= 0 && job_ask(j, JOB_PORT, 1, &st, &k, sizeof k, nullptr, both);
            if (both >= 0) close(both);
            if (far) {
                if (!st) job_port_set(j, pr.release(), key, true, start);
                return (NTSTATUS)st;
            }
        }
        return job_port_set(j, pr.release(), key);
    }
    case 2: case 9: {   /* basic / extended limits: the flags are kept (KILL_ON_JOB_CLOSE acts) */
        BYTE snap[JOB_EXT_LIMIT];
        if (!peek_snap(snap, len)) return pst;
        LONGLONG pt = 0, jt = 0;
        memcpy(&pt, snap, sizeof pt);
        memcpy(&jt, snap + 8, sizeof jt);
        DWORD f = 0, apl = 0;
        memcpy(&f, snap + 16, sizeof f);
        memcpy(&apl, snap + JOB_ACTIVE_LIMIT_OFF, sizeof apl);
        if (f & ~(cls == 2 ? JOB_BASIC_FLAGS : JOB_EXT_FLAGS)) return J_INVALID_PARAMETER;
        DWORD pc = 0, sc = 0; ULONG_PTR pm = 0, jm = 0, ws[2];
        memcpy(&pc, snap + JOB_PRIORITY_OFF, sizeof pc);
        memcpy(&sc, snap + JOB_PRIORITY_OFF + 4, sizeof sc);
        memcpy(ws, snap + JOB_WS_OFF, sizeof ws);
        /* (recorded: with a time both are accepted, wave_1051:77. Without one: not recorded) */
        if ((f & 0x40u /* PRESERVE_JOB_TIME */) && (f & 0x4u /* JOB_TIME */) && !jt) return J_INVALID_PARAMETER;
        if ((f & 0x1u /* WORKINGSET */) && (ws[0] > ws[1] || (ws[1] && !ws[0]))) return J_INVALID_PARAMETER;
        if (f & 0x80u /* SCHEDULING_CLASS */) {
            if (sc >= 10) return J_INVALID_PARAMETER;
            /* above the default 5 needs SeIncreaseBasePriorityPrivilege enabled */
            if (sc > 5 && !tt_privilege_enabled(14 /* SeIncreaseBasePriorityPrivilege */)) return (NTSTATUS)0xC0000061u;   /* STATUS_PRIVILEGE_NOT_HELD */
        }
        if ((f & 0x2u /* PROCESS_TIME */) && !pt) return J_INVALID_PARAMETER;   /* (recorded, wave_1051:51; after the privilege: line 55) */
        if (cls == 9) {
            memcpy(&pm, snap + JOB_BASIC_LIMIT + 48 /* IO_COUNTERS */, sizeof pm);
            memcpy(&jm, snap + JOB_BASIC_LIMIT + 48 + sizeof pm, sizeof jm);
        }
        job_facts v = {};
        v.limit_flags = f; v.active_limit = apl; v.priority_class = pc; v.sched_class = sc;
        v.proc_time = pt; v.job_time = jt;
        v.mem[0] = pm; v.mem[1] = jm; v.ws[0] = ws[0]; v.ws[1] = ws[1];
        return job_values(j, cls, v);
    }
    case 4: {   /* JobObjectBasicUIRestrictions: { UIRestrictionsClass } */
        DWORD ui = 0;
        if (!peek_snap(&ui, sizeof ui)) return pst;
        if (ui & ~0x3FFu) return J_INVALID_PARAMETER;   /* Win11 26100 JOB_OBJECT_UILIMIT_ALL (0x3FF) */
        job_facts v = {}; v.ui = ui;
        return job_values(j, cls, v);
    }
    case 6: {   /* JobObjectEndOfJobTimeInformation: { EndOfJobTimeAction } */
        DWORD action = 0;
        if (!peek_snap(&action, sizeof action)) return pst;
        if (action > 1u) return J_INVALID_PARAMETER;   /* JOB_OBJECT_TERMINATE_AT_END_OF_JOB (0) / POST_AT_END_OF_JOB (1) */
        job_facts v = {}; v.end_action = action;
        return job_values(j, cls, v);
    }
    case 15: {   /* JobObjectCpuRateControlInformation: { ControlFlags, CpuRate | Weight | MinRate:MaxRate }, recorded */
        DWORD raw[2] = {};
        if (!peek_snap(raw, sizeof raw)) return pst;
        DWORD f = raw[0], r = raw[1];
        if (f & ~0x1Fu) return J_INVALID_PARAMETER;
        if (!(f & 1u /* ENABLE */)) f = r = 0;   /* not enabled: rate control off (Win11 reads back 0, 0) */
        else if (f & 2u /* WEIGHT_BASED */) { if ((f & 0x14u) || r < 1 || r > 9) return J_INVALID_PARAMETER; }
        else if (f & 0x10u /* MIN_MAX_RATE */) {
            DWORD mn = r & 0xFFFF, mx = r >> 16;
            if ((f & 4u) || mx < 1 || mx > 10000 || mn > mx) return J_INVALID_PARAMETER;
        } else if (r < 1 || r > 10000) return J_INVALID_PARAMETER;
        job_facts v = {}; v.cpu[0] = f; v.cpu[1] = r;
        return job_values(j, cls, v);
    }
    default:
        if (len && !tt_probe_read_range(info, len, &pst)) return pst;
        return J_SUCCESS;   /* the other limits (network, notifications) are accepted, not enforced */
    }
}
constexpr uint32_t JOB_FACTS_PIDS_MEMFD = 0x80000000u;

void job_facts_locked(job *j, ULONG cls, uint32_t from, job_facts *f, std::vector<ULONG_PTR> *all_pids_out = nullptr)
{
    *f = { 1, j->limit_flags, j->active_process_limit, j->ui, j->end_of_job_action, j->priority_class, j->sched_class, { j->cpu_flags, j->cpu_rate },
           j->total, (uint32_t)j->procs.size() + j->has_self, 0, 0, {}, { j->proc_mem, j->job_mem }, { j->ws[0], j->ws[1] }, j->proc_time, j->job_time, {}, {}, 0 };
    if (cls == 3) {
        if (all_pids_out) {
            all_pids_out->clear();
            const size_t need = j->procs.size() + (j->has_self ? 1u : 0u);
            if (tt::try_vec_grow(*all_pids_out, need)) {
                if (j->has_self) all_pids_out->push_back(tt_win_id((DWORD)getpid()));
                for (const tt_object *o : j->procs) all_pids_out->push_back(tt_win_id((DWORD)o->u.process.pid));
            }
            f->pids_all = (uint32_t)all_pids_out->size();
            f->pids_n = 0;
        } else {
            const auto pid = [&](DWORD id) { if (f->pids_all++ >= from && f->pids_n < std::size(f->pids)) f->pids[f->pids_n++] = tt_win_id(id); };
            if (j->has_self) pid((DWORD)getpid());
            for (const tt_object *o : j->procs) pid((DWORD)o->u.process.pid);
        }
    }
    if (cls == 1 || cls == 8 || cls == 9) {   /* (only who asks for them pays for them) */
        const job_usage u = job_used_locked(j);
        std::copy(u.v, u.v + job_usage::N, f->used);
        for (int i = 0; i < 2; i++) f->period[i] = u.v[i] - j->period.v[i];
        f->peak = j->peak;
    }
}
/* j NULL: the innermost job of this process (Windows 11 26100, q1440.taskjob.*), which another process may hold */
void job_facts_of(job *j, ULONG cls, job_facts *f, std::vector<ULONG_PTR> &pids)
{
    const auto whole_remote = [&](auto &&part) {
        int mfd = -1;
        if (!part(0u, f, &mfd)) { if (mfd >= 0) close(mfd); *f = {}; return false; }
        if (mfd >= 0 && (f->pids_n & JOB_FACTS_PIDS_MEMFD)) {
            pids.clear();
            size_t cnt = f->pids_all, bytes = 0;
            if (cnt && tt::checked_mul(cnt, sizeof(uint32_t), &bytes) && tt::try_vec_grow(pids, cnt)) {
                std::vector<uint32_t> raw;
                if (tt::try_vec_grow(raw, cnt)) {
                    raw.resize(cnt);
                    if (tt_pread_all(mfd, raw.data(), bytes, 0)) {
                        for (uint32_t p : raw) pids.push_back((ULONG_PTR)p);
                    }
                }
            }
            close(mfd);
            return true;
        }
        if (mfd >= 0) close(mfd);
        const uint32_t n0 = std::min<uint32_t>(f->pids_n & ~JOB_FACTS_PIDS_MEMFD, (uint32_t)std::size(f->pids));
        pids.assign(f->pids, f->pids + n0);
        for (job_facts more; pids.size() < f->pids_all;) {
            int dummy = -1;
            if (!part((uint32_t)pids.size(), &more, &dummy)) { if (dummy >= 0) close(dummy); break; }
            if (dummy >= 0) close(dummy);
            uint32_t mn = std::min<uint32_t>(more.pids_n & ~JOB_FACTS_PIDS_MEMFD, (uint32_t)std::size(more.pids));
            if (!mn) break;
            if (!tt::try_vec_grow(pids, pids.size() + mn)) break;
            pids.insert(pids.end(), more.pids, more.pids + mn);
        }
        return true;
    };
    if (j && whole_remote([&](uint32_t from, job_facts *o, int *mfd) { return job_ask(j, JOB_FACTS, cls | from << 8, nullptr, o, sizeof *o, mfd); })) return;
    const uint32_t n = held_jobs();
    {
        tt::SysvScopedLock l(job_lock);
        if (!j && !self_jobs.empty() && held_outside_locked() == n) j = self_jobs.back();
        if (j) { job_facts_locked(j, cls, 0, f, &pids); return; }
    }
    const tt_spawn_shared *sh = tt_spawn_info;
    uint32_t top_ow = 0, top_id = 0;
    if (n && job_chain_get(sh, getpid(), n - 1u, &top_ow, &top_id)) {
        if (whole_remote([&](uint32_t from, job_facts *o, int *mfd) { return tt_hbroker_job_ask((pid_t)top_ow, top_id, JOB_FACTS, cls | from << 8, -1, o, sizeof *o, nullptr, mfd); })) return;
        tt::SysvScopedLock l(job_lock);
        if (job *c = job_self_copy_locked((pid_t)top_ow, top_id))
            job_facts_locked(c, cls, 0, f, &pids);
    }
}
WINAPI NTSTATUS job_query(HANDLE jh, ULONG cls, void *info, ULONG len, ULONG *ret, bool probe_ret = true)
{
    NTSTATUS pst = J_ACCESS_VIOLATION;
    if (probe_ret && ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return pst;
    if (cls == 0 || cls > 47) return J_INVALID_PARAMETER;
#if !TT_64
    /* Win11 26100 WoW64 whNtQueryInformationJobObject rejects unthunked classes before length/handle checks. */
    switch (cls) {
    case 7: case 22: case 23: case 24: case 25: case 26: case 27:
    case 35: case 40: case 41: case 42: case 43: case 45:
        return (NTSTATUS)0xC0000003u;   /* STATUS_INVALID_INFO_CLASS */
    default: break;
    }
    auto wow_fail_rl = [&](ULONG c) {
        if (!ret) return;
        switch (c) {
        case 1: case 8: case 9: case 12: case 13: case 17: case 19: case 20:
        case 28: case 29: case 31: case 32: case 33: case 34: case 37: case 39: {
            ULONG z = 0; memcpy(ret, &z, sizeof z); break;
        }
        case 2: { ULONG sz = 0xFFFFFFF0u; memcpy(ret, &sz, sizeof sz); break; }
        case 38: { ULONG sz = 16; memcpy(ret, &sz, sizeof sz); break; }
        default: break;
        }
    };
    if (cls == 31 && len < 16) {
        if (ret) { ULONG sz = 16; memcpy(ret, &sz, sizeof sz); }
        return (NTSTATUS)0xC0000023u;   /* STATUS_BUFFER_TOO_SMALL */
    }
#endif
    /* Length validation before ObReferenceObjectByHandle (except class 14 which validates handle first). */
    const ULONG E = sizeof(ULONG_PTR), H = 2 * sizeof(DWORD) > E ? 2 * sizeof(DWORD) : E;
    auto len_mismatch = [&]() -> NTSTATUS {
#if !TT_64
        wow_fail_rl(cls);
#endif
        return J_INFO_LENGTH_MISMATCH;
    };
    switch (cls) {
    case 1: if (len != 48) return len_mismatch(); break;
    case 2: if (len != JOB_BASIC_LIMIT) return len_mismatch(); break;
    case 3: if (len < H + E) return len_mismatch(); break;
    case 4: case 6: case 10: case 16: case 41: if (len != 4) return len_mismatch(); break;
    case 5: if (len < (TT_64 ? 40u : 20u)) return len_mismatch(); break;
    case 7: if (len != (ULONG)(2 * sizeof(void *))) return len_mismatch(); break;
    case 8: if (len != 96) return len_mismatch(); break;
    case 9: if (len != JOB_EXT_LIMIT) return len_mismatch(); break;
    case 11: if (len < 2) return len_mismatch(); break;
    case 14: break;   /* handle validated first */
    case 15: if (len != 8) return len_mismatch(); break;   /* JOBOBJECT_CPU_RATE_CONTROL_INFORMATION */
    case 20: case 37: if (len != 64) return len_mismatch(); break;
    case 25: case 27: case 35: if (len != 0) return len_mismatch(); break;
    default: return len_mismatch();   /* remaining classes expect fixed sizes != 0/4/64 */
    }
    tt::Ref jr; job *j = NULL; DWORD jrights;
    if (jh) {
        if (NTSTATUS st = job_ref(jh, jr, &j, &jrights)) {
#if !TT_64
            if (cls == 20 && ret) { ULONG z = 0; memcpy(ret, &z, sizeof z); }
            else if (cls == 37 && ret) { ULONG sz = 16; memcpy(ret, &sz, sizeof sz); }
#endif
            return st;
        }
        if (!tt_rights_all(jrights, JOB_ACCESS_QUERY)) return J_ACCESS_DENIED;
    }
    if (len && !tt_probe_write_range(info, len, &pst)) return pst;
    BYTE *b = (BYTE *)info;
    auto exact = [&](ULONG n) -> NTSTATUS {
        if (len != n || !b) return J_INFO_LENGTH_MISMATCH;
        memset(b, 0, n);
        if (ret) memcpy(ret, &n, sizeof n);
        return J_SUCCESS;
    };
    /* the job's values are read under job_lock, the caller's buffer is written after it is dropped (a fault or a
     * blocking page there never holds up every other job call) */
    job_facts f = {};
    std::vector<ULONG_PTR> pids;
    if (cls <= 4 || cls == 6 || cls == 8 || cls == 9 || cls == 15) job_facts_of(j, cls, &f, pids);
    const ULONG_PTR mem[4] = { (ULONG_PTR)f.mem[0], (ULONG_PTR)f.mem[1], (ULONG_PTR)f.used[job_usage::PEAK], (ULONG_PTR)f.peak },   /* ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed */
                    ws[2] = { (ULONG_PTR)f.ws[0], (ULONG_PTR)f.ws[1] };   /* Minimum/MaximumWorkingSetSize */
    NTSTATUS st;
    switch (cls) {
    case 1: case 8:   /* basic accounting (48 bytes: TotalProcesses at 36, ActiveProcesses at 40), + IO_COUNTERS (48) */
        if ((st = exact(cls == 1 ? 48 : 96))) return st;
        if (f.found) {
            const uint32_t faults = (uint32_t)f.used[job_usage::FAULTS];
            memcpy(b, &f.used[job_usage::USER], 16);   /* user, kernel */
            memcpy(b + 16, f.period, 16);
            memcpy(b + 32, &faults, sizeof faults);
            memcpy(b + 36, &f.total, sizeof f.total);
            memcpy(b + 40, &f.active, sizeof f.active);
            if (cls == 8) memcpy(b + 48, &f.used[job_usage::READS], 48);
        }
        return J_SUCCESS;
    case 2: case 9:
        if ((st = exact(cls == 2 ? JOB_BASIC_LIMIT : JOB_EXT_LIMIT))) return st;
        if (f.found) {
            memcpy(b, &f.proc_time, sizeof f.proc_time);
            memcpy(b + 8, &f.job_time, sizeof f.job_time);
            memcpy(b + 16, &f.limit_flags, sizeof f.limit_flags);
            memcpy(b + JOB_ACTIVE_LIMIT_OFF, &f.active_limit, sizeof f.active_limit);
            memcpy(b + JOB_PRIORITY_OFF, &f.priority_class, sizeof f.priority_class);
            memcpy(b + JOB_PRIORITY_OFF + 4, &f.sched_class, sizeof f.sched_class);
            memcpy(b + JOB_WS_OFF, ws, sizeof ws);
            if (cls == 9) memcpy(b + JOB_BASIC_LIMIT + 48 /* IO_COUNTERS */, mem, sizeof mem);
        }
        return J_SUCCESS;
    case 15: if ((st = exact(8))) return st; if (f.found) memcpy(b, f.cpu, sizeof f.cpu); return J_SUCCESS;
    case 4: if ((st = exact(4))) return st; if (f.found) memcpy(b, &f.ui, sizeof f.ui); return J_SUCCESS;
    case 5: {   /* JobObjectSecurityLimitInformation */
        ULONG out_n = TT_64 ? len : 20u;
        memset(b, 0, out_n);
        if (ret) memcpy(ret, &out_n, sizeof out_n);
        return J_SUCCESS;
    }
    case 6: if ((st = exact(4))) return st; if (f.found) memcpy(b, &f.end_action, sizeof f.end_action); return J_SUCCESS;
    case 7:   /* JobObjectAssociateCompletionPortInformation: set-only; x64 writes ReturnLength=16 and fails INVALID_INFO_CLASS */
        if (ret) { ULONG sz = (ULONG)(2 * sizeof(void *)); memcpy(ret, &sz, sizeof sz); }
        return (NTSTATUS)0xC0000003u;
    case 10: case 16:
        return exact(4);
    case 11:   /* JobObjectGroupInformation: empty USHORT group list */
        if (ret) { ULONG z = 0; memcpy(ret, &z, sizeof z); }
        return J_SUCCESS;
    case 14: {   /* JobObjectGroupInformationEx: array of GROUP_AFFINITY (16B x64 / 12B x86) */
        ULONG ga_sz = TT_64 ? 16u : 12u;
        if (ret) memcpy(ret, &ga_sz, sizeof ga_sz);
        if (len == 0) return (NTSTATUS)0xC0000023u;   /* STATUS_BUFFER_TOO_SMALL */
        if (len < ga_sz) return TT_64 ? J_INVALID_PARAMETER : (NTSTATUS)0xC0000023u;
        memset(b, 0, ga_sz);
        ULONG_PTR mask = 1;
        memcpy(b, &mask, sizeof mask);
        return J_SUCCESS;
    }
    case 20:
        return exact(64);
    case 25: case 27: case 35:
        if (ret) { ULONG z = 0; memcpy(ret, &z, sizeof z); }
        return (NTSTATUS)0xC0000003u;
    case 37:
        if (ret) { ULONG sz = 16; memcpy(ret, &sz, sizeof sz); }
        return (NTSTATUS)0xC0000509u;
    case 41:
        if (ret) { ULONG sz = 4; memcpy(ret, &sz, sizeof sz); }
        return (NTSTATUS)0xC0000003u;
    case 3: {   /* JOBOBJECT_BASIC_PROCESS_ID_LIST: the running members */
        DWORD n = (DWORD)pids.size(), fit = (len - H) / E, k = std::min(n, fit);
        if (k) memcpy(b + H, pids.data(), (size_t)k * E);
        memcpy(b, &n, sizeof n);
        memcpy(b + sizeof(DWORD), &k, sizeof k);
        ULONG written = H + E * k;
        if (ret) memcpy(ret, &written, sizeof written);
        return k < n ? J_MORE_ENTRIES : J_SUCCESS;
    }
    default: return (NTSTATUS)0xC0000002u;
    }
}
/* ends the members of the job (of the object jo, NULL: none any more); true: we are one, and still run */
bool job_end(tt_object *jo, job *j, UINT code)
{
    std::vector<tt_object *> procs;
    bool self;
    {
        tt::SysvScopedLock l(job_lock);
        procs = j->procs;
        for (tt_object *o : procs) {
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            /* once per member: jobs_process_exited takes one entry out, a second would dangle after the free */
            if (!__atomic_load_n(&o->u.process.exited, __ATOMIC_ACQUIRE) && !j->term_kill.count(o) && tt::try_hash_insert_probe(j->term_kill))
                j->term_kill.insert(o);
        }
        self = j->has_self;
        if (self) { j->self_ends = true; tt_exit_by_job(nullptr); }
    }
    test_job_end_delay();
    for (tt_object *o : procs) {
        end_process(o, code, true);
        tt_object_release(o);
    }
    if (!jo) return self;   /* (a closed job) */
    tt_obj_lock(jo);
    __atomic_store_n(&j->signaled, true, __ATOMIC_RELEASE);
    tt_obj_wake_locked(jo);
    tt_obj_unlock(jo);
    return self;
}
WINAPI NTSTATUS job_terminate(HANDLE jh, UINT code)
{
    tt::Ref jr; job *j; DWORD jrights;
    if (NTSTATUS st = job_ref(jh, jr, &j, &jrights)) return st;
    if (!tt_rights_all(jrights, JOB_ACCESS_TERMINATE)) return J_ACCESS_DENIED;
    job_ask(j, JOB_END, code, nullptr);   /* (and here: those we know of, should its holder be gone) */
    if (job_end(jr.get(), j, code)) tt_exit_process((int)code);
    return J_SUCCESS;
}
/* a job object is signaled once TerminateJobObject ran (sync.cpp obj_signaled), not when its processes end */
extern "C" WINAPI bool tt_job_signaled(const void *data) { return __atomic_load_n(&((const job *)data)->signaled, __ATOMIC_ACQUIRE); }
/* kernel32's last error for a job call's NTSTATUS */
DWORD job_error(NTSTATUS st)
{
    switch (st) {
    case J_INFO_LENGTH_MISMATCH: return ERROR_BAD_LENGTH;
    case J_INVALID_HANDLE: case J_OBJECT_TYPE_MISMATCH: return ERROR_INVALID_HANDLE;
    case J_ACCESS_DENIED: case (NTSTATUS)0xC000010Au /* STATUS_PROCESS_IS_TERMINATING */: return ERROR_ACCESS_DENIED;
    case J_ACCESS_VIOLATION: case J_GUARD_PAGE_VIOLATION: return 998;   /* ERROR_NOACCESS */
    case J_MORE_ENTRIES: return ERROR_MORE_DATA;
    case J_OBJECT_NAME_NOT_FOUND: return ERROR_FILE_NOT_FOUND;
    case J_OBJECT_PATH_NOT_FOUND: return ERROR_PATH_NOT_FOUND;
    case J_OBJECT_NAME_INVALID: return ERROR_INVALID_NAME;
    case J_NO_MEMORY: return ERROR_NOT_ENOUGH_MEMORY;
    case (NTSTATUS)0xC000007Fu /* STATUS_DISK_FULL */: return 112;   /* ERROR_DISK_FULL */
    case (NTSTATUS)0xC000009Au /* STATUS_INSUFFICIENT_RESOURCES */: return 1450;   /* ERROR_NO_SYSTEM_RESOURCES */
    case (NTSTATUS)0xC0000044u /* STATUS_QUOTA_EXCEEDED */: return 1816;   /* ERROR_NOT_ENOUGH_QUOTA */
    case (NTSTATUS)0xC0000002: return ERROR_INVALID_FUNCTION;
    case (NTSTATUS)0xC00000BBu /* STATUS_NOT_SUPPORTED */: return 50;   /* ERROR_NOT_SUPPORTED */
    case (NTSTATUS)0xC0000061u /* STATUS_PRIVILEGE_NOT_HELD */: return 1314;   /* ERROR_PRIVILEGE_NOT_HELD */
    case (NTSTATUS)0xC0000079u /* STATUS_INVALID_SECURITY_DESCR */: return 1338;
    case (NTSTATUS)0xC0000077u /* STATUS_INVALID_ACL */: return 1336;
    case (NTSTATUS)0xC0000078u /* STATUS_INVALID_SID */: return 1337;
    case (NTSTATUS)0xC0000058u /* STATUS_UNKNOWN_REVISION */: return 1305;
    case (NTSTATUS)0xC000005Au /* STATUS_INVALID_OWNER */: return 1307;
    default: return ERROR_INVALID_PARAMETER;
    }
}
WINAPI BOOL job_bool(NTSTATUS st)
{
    if (st) {
        if (tt_thread_has_teb()) {
            TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = st;
            tt_set_last_error(job_error(st));
        }
        return FALSE;
    }
    return TRUE;
}
}
/* exported for sync.cpp dup_access() ('J' custom handles) */
DWORD tt_job_rights(DWORD access) { return map_job_access(access); }
/* security_objects.cpp: a named job's descriptor is in the file its processes share. false: no such file */
bool tt_job_get_sd(const tt_object *o, std::vector<BYTE> *out)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != 'J' || !o->u.custom.data) return false;
    int fd = ((const job *)o->u.custom.data)->shm_fd;
    if (fd >= 0) tt_sd_tail_get(fd, TT_SD_TAIL_OFF, out);
    return fd >= 0;
}
bool tt_job_set_sd(tt_object *o, const std::vector<BYTE> &sd)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != 'J' || !o->u.custom.data) return false;
    int fd = ((const job *)o->u.custom.data)->shm_fd;
    return fd < 0 || tt_sd_tail_put(fd, TT_SD_TAIL_OFF, sd);
}

/* ------------------------------------------------------------------ kernel32 */

static HANDLE create_job(void *sa, const WCHAR *name)
{
    tt::U8 n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = NULL;
    NTSTATUS st = job_create(&h, n, sa, tt_sa_inherit(sa), true, JOB_ACCESS_ALL);
    if (st == J_OBJECT_NAME_EXISTS) { tt_set_last_error(ERROR_ALREADY_EXISTS); return h; }
    if (st) { tt_set_last_error(job_error(st)); return NULL; }
    tt_set_last_error(0);
    return h;
}
static HANDLE open_job(DWORD access, BOOL inherit, const WCHAR *name)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (!*name) { tt_set_last_nt_error((NTSTATUS)0xC0000024); return NULL; }
    tt::U8 n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = NULL;
    NTSTATUS st = job_open(&h, n, inherit != 0, access);
    if (st) { tt_set_last_error(job_error(st)); return NULL; }
    return h;
}
#define TRACE_JOB(fn, name, access, h, create) do { \
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj(fn, name, (size_t)-1, access, h, tt_get_last_error(), false, create, __builtin_return_address(0)); \
} while (0)
static TT_TRACE_NI WINAPI HANDLE tt_CreateJobObjectW(void *sa, const WCHAR *name)
{ HANDLE h = create_job(sa, name); TRACE_JOB("CreateJobObjectW", name, JOB_ACCESS_ALL, h, true); return h; }
static TT_TRACE_NI WINAPI HANDLE tt_CreateJobObjectA(void *sa, const char *name)
{
    tt::A16 n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = create_job(sa, n);
    TRACE_JOB("CreateJobObjectA", n, JOB_ACCESS_ALL, h, true);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenJobObjectW(DWORD access, BOOL inherit, const WCHAR *name)
{ HANDLE h = open_job(access, inherit, name); TRACE_JOB("OpenJobObjectW", name, access, h, false); return h; }
static TT_TRACE_NI WINAPI HANDLE tt_OpenJobObjectA(DWORD access, BOOL inherit, const char *name)
{
    tt::A16 n(name);
    if (name && !n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = open_job(access, inherit, n);
    TRACE_JOB("OpenJobObjectA", n, access, h, false);
    return h;
}
static DWORD spawn_job_error(NTSTATUS st) { return job_error(st); }
/* TerminateJobObject has ended pid, or does so now: what it creates does not get in any more (bug: it did, and nobody ended it) */
static bool job_ends_member_locked(const job *j, pid_t pid)
{
    if (pid == getpid()) return j->self_ends;
    return std::any_of(j->term_kill.begin(), j->term_kill.end(), [pid](const tt_object *o) { return o->u.process.pid == pid; });
}
/* what a system process starts on Windows. ca_depth: this thread runs a DLL or script action of an MSI, which has a process of its own there
 * (its job is not recorded, JBU-1: in doubt nobody ends it). shortcut: not on a thread the action makes itself */
static bool spawn_no_job(void) { return tt_spawn_no_job || msi::ca_depth.get() > 0; }
/* parent: PROC_THREAD_ATTRIBUTE_PARENT_PROCESS's process, or 0: its jobs, not ours (Win11 26100, question 133: explorer.exe as the
 * parent, no job; bug: in our jobs). shortcut: of its jobs those we are in, too; another one it is in is not looked up.
 * Asked before a job's rules (bug: our job's process limit and its denial to break away refused such a child) */
static size_t own_jobs_locked(DWORD parent)   /* how many of self_jobs, from the outermost, a child gets */
{
    size_t n = spawn_no_job() ? 0 : self_jobs.size();
    while (parent && n && !job_live_member_locked(self_jobs[n - 1], (pid_t)parent)) n--;
    return n;
}
static size_t kept_jobs_locked(bool breakaway, DWORD parent)   /* ... and does not leave */
{
    size_t keep = own_jobs_locked(parent);
    while (keep > 0) {
        job *j = self_jobs[keep - 1];
        if (j->limit_flags & 0x1000u /* SILENT_BREAKAWAY_OK */) { keep--; continue; }
        if (breakaway && (j->limit_flags & 0x0800u /* BREAKAWAY_OK */)) { keep--; continue; }
        break;
    }
    return keep;
}
DWORD tt_job_serve(uint32_t id, uint32_t flags, pid_t child, pid_t sender, uint32_t *out, int *life);
/* ask the holder of place i of our page; if it does not answer and we hold a copy with has_self, ask our copy (JBW-1).
 * h_owner/h_id (optional): effective holder identity for child's tt_spawn_shared */
static bool held_job_ask(const tt_spawn_shared *sh, uint32_t i, pid_t child, uint32_t flags, uint32_t *out, int *life = nullptr, uint32_t *h_owner = nullptr, uint32_t *h_id = nullptr)
{
    uint32_t ow = 0, owner_id = 0;
    if (!job_chain_get(sh, getpid(), i, &ow, &owner_id)) return false;
    const pid_t owner = (pid_t)ow;
    if (!tt_hbroker_job(owner, owner_id, child, flags, out, life)) {
        if (h_owner) *h_owner = ow;
        if (h_id) *h_id = owner_id;
        return true;
    }
    uint32_t copy_id = 0;
    {
        tt::SysvScopedLock l(job_lock);
        if (job *j = job_self_copy_locked(owner, owner_id)) { j->owner_dead = true; copy_id = j->id; }
    }
    if (!copy_id) return false;
    tt_job_serve(copy_id, flags, child, getpid(), out, life);
    if (h_owner) *h_owner = (uint32_t)getpid();
    if (h_id) *h_id = copy_id;
    return true;
}
static bool held_job_applies(const tt_spawn_shared *sh, uint32_t i, DWORD parent)
{
    uint32_t out = JOB_OUT;
    if (spawn_no_job()) return false;
    return !parent || (held_job_ask(sh, i, (pid_t)parent, JOB_SERVE_IS_MEMBER, &out) && out == JOB_IN);
}
static NTSTATUS spawn_validate_jobs(const tt::TryBuf &job_list, bool breakaway, DWORD parent)
{
    if (breakaway) {
        bool local;
        {
            tt::SysvScopedLock l(job_lock);
            size_t own = held_outside_locked() < held_jobs() ? 0 : own_jobs_locked(parent);   /* (the innermost decides) */
            if (own && !(self_jobs[own - 1]->limit_flags & 0x1800u /* BREAKAWAY_OK | SILENT_BREAKAWAY_OK */))
                return J_ACCESS_DENIED;
            local = own != 0;
        }
        /* innermost job held by another process: ask it before the child exists, as Windows refuses before creating it
         * (held_jobs_assign asks again after the spawn; a holder that does not answer is decided there) */
        const tt_spawn_shared *sh = tt_spawn_info;
        uint32_t n = job_chain_count(sh);
        while (!local && n && !held_job_applies(sh, n - 1, parent)) n--;
        uint32_t out = JOB_OUT;
        if (!local && n && held_job_ask(sh, n - 1, 0, 1 | 2 | 4 | 8, &out) && out == JOB_DENIED)
            return J_ACCESS_DENIED;
    }
    const HANDLE *jptr = (const HANDLE *)job_list.data();
    size_t jn = job_list.size() / sizeof(HANDLE);
    for (size_t ji = 0; ji < jn; ji++) {
        tt::Ref jr; job *j; DWORD jrights;
        if (NTSTATUS st = job_ref(jptr[ji], jr, &j, &jrights)) return st;
        if (!tt_rights_all(jrights, JOB_ACCESS_ASSIGN_PROCESS)) return J_ACCESS_DENIED;
    }
    return J_SUCCESS;
}
/* the jobs other processes hold that we are in (our creator assigned us, or we did), places from to to of our page, inner -> outer: each
 * holder applies its breakaway rules and limits and takes the child in (tt_job_serve), as Windows puts a member's child in its jobs */
static NTSTATUS held_jobs_assign(tt_object *o, bool breakaway, bool &skipping, bool &innermost, DWORD parent, uint32_t from, uint32_t to, std::vector<std::pair<uint32_t, uint32_t>> &in)
{
    const tt_spawn_shared *sh = tt_spawn_info;
    for (uint32_t i = to; i-- > from;) {
        if (!held_job_applies(sh, i, parent)) continue;
        uint32_t fl = (breakaway ? 1u : 0u) | (skipping ? 2u : 0u) | (innermost ? 4u : 0u), out = JOB_OUT;
        innermost = false;
        /* shortcut: any broker failure counts as "holder gone" (a stopped holder lets the child out of its job after
         * 0.25 s, one that runs but does not answer after up to 30 s); Windows' kernel never asks the holder.
         * Upgrade: a pidfd-checked retry while the holder lives */
        int life = -1;
        uint32_t h_owner = 0, h_id = 0;
        if (!held_job_ask(sh, i, o->u.process.pid, fl, &out, &life, &h_owner, &h_id)) continue;   /* its holder is gone, the job with it */
        if (life >= 0) job_lines_send({ { o->u.process.pid, life } });   /* (we wait for our child, the holder does not) */
        if (out == JOB_DENIED) return J_ACCESS_DENIED;
        if (out == JOB_QUOTA) return (NTSTATUS)0xC0000044u /* STATUS_QUOTA_EXCEEDED */;
        if (out != JOB_IN) continue;   /* broke away from it */
        skipping = false;
        in.push_back({ h_owner, h_id });
    }
    return J_SUCCESS;
}
/* perhaps a job to put a new process into: it does not run before it is in there (bug: it ran, and started others, outside).
 * *ours: one of them has KILL_ON_JOB_CLOSE and ends with us. shortcut: only when no other process ever had a handle of it (in
 * doubt nobody is ended); until holders are one shared list (MULTI-4) */
static bool spawn_has_jobs(const tt::TryBuf &job_list, bool breakaway, DWORD parent, bool *ours)
{
    const auto ends_with_us = [](const job *j) { return (j->limit_flags & 0x2000u /* KILL_ON_JOB_CLOSE */) && !j->owner && j->obj && !job_shared_locked(j); };
    const HANDLE *jptr = (const HANDLE *)job_list.data();
    size_t jn = job_list.size() / sizeof(HANDLE);
    for (size_t ji = 0; ji < jn; ji++) {
        tt::Ref jr; job *j; DWORD jrights;
        if (job_ref(jptr[ji], jr, &j, &jrights)) continue;
        tt::SysvScopedLock l(job_lock);
        *ours |= ends_with_us(j);
    }
    if (spawn_no_job()) return jn != 0;
    uint32_t fl;
    {
        tt::SysvScopedLock l(job_lock);
        fl = (breakaway ? 1u : 0u) | 2u | (own_jobs_locked(parent) ? 0u : 4u) | 8u;
        const size_t keep = kept_jobs_locked(breakaway, parent);
        for (size_t i = 0; i < keep; i++) *ours |= ends_with_us(self_jobs[i]);
        if (keep || jn != 0) return true;
    }
    job_ends_wait();   /* (one may be closed right now, and we end) */
    /* one that breaks away from all of them does not wait: it lives on when its creator is ended with its job meanwhile */
    const tt_spawn_shared *sh = tt_spawn_info;
    for (uint32_t i = job_chain_count(sh); i-- > 0;) {
        if (!held_job_applies(sh, i, parent)) continue;
        uint32_t out = JOB_OUT;
        if (!held_job_ask(sh, i, 0, fl, &out) || out != JOB_OUT) return true;
        fl &= ~4u;
    }
    return false;
}
static void spawn_joined(tt_object *o)
{
    job_ends_wait();
    tt_spawn_shared *sh = o->u.process.shared;
    if (__atomic_fetch_and(&sh->suspended, ~4u, __ATOMIC_ACQ_REL) == 4u) futex(&sh->suspended, FUTEX_WAKE, 1);
}
static NTSTATUS spawn_assign_jobs(HANDLE hproc, const tt::TryBuf &job_list, bool breakaway, DWORD parent)
{
    tt::Ref proc_ref = tt::handle(hproc, TT_OBJ_PROCESS);
    bool skipping = true, innermost = true;
    std::vector<job_send> lines;
    std::vector<std::pair<uint32_t, uint32_t>> in;   /* the jobs it is in: holder, id; inner -> outer, as Win11 posts JOB_OBJECT_MSG_NEW_PROCESS */
    uint32_t outside, held = held_jobs();
    { tt::SysvScopedLock l(job_lock); outside = self_jobs.empty() ? held : held_outside_locked(); }
    if (proc_ref) if (NTSTATUS st = held_jobs_assign(proc_ref.get(), breakaway, skipping, innermost, parent, outside, held, in)) return st;
    if (proc_ref) {
        tt_object *o = proc_ref.get();
        tt::SysvScopedLock l(job_lock);
        const size_t own = own_jobs_locked(parent), keep = skipping ? kept_jobs_locked(breakaway, parent) : own;
        innermost = innermost && !own;
        for (size_t idx = 0; idx < keep; idx++) if (job_ends_member_locked(self_jobs[idx], getpid())) return (NTSTATUS)0xC000010Au;   /* STATUS_PROCESS_IS_TERMINATING */
        for (size_t idx = 0; idx < keep; idx++)
            if (job_active_limit_hit_locked(self_jobs[idx])) {
                job_post(self_jobs[idx], JOB_MSG_ACTIVE_PROCESS_LIMIT, 0);
                return (NTSTATUS)0xC0000044u /* STATUS_QUOTA_EXCEEDED */;
            }
        if (keep && !tt::try_vec_grow(in, in.size() + keep)) return (NTSTATUS)0xC0000017u;
        for (size_t idx = 0; idx < keep; idx++) {
            if (!tt::try_vec_grow(self_jobs[idx]->member_pids, self_jobs[idx]->member_pids.size() + 1u) ||
                !tt::try_vec_grow(self_jobs[idx]->procs, self_jobs[idx]->procs.size() + 1u))
                return (NTSTATUS)0xC0000017u;
        }
        for (size_t idx = keep; idx-- > 0;) {
            in.push_back({ (uint32_t)job_holder(self_jobs[idx]), job_hid(self_jobs[idx]) });
            job_attach_locked(self_jobs[idx], o, false, false);
            job_lifelines_locked(self_jobs[idx], lines);
        }
        if (keep > 0) o->u.process.job_id = self_jobs[keep - 1]->id;
        skipping = skipping && !keep;
    }
    job_lines_send(lines);
    if (proc_ref) {
        if (NTSTATUS st = held_jobs_assign(proc_ref.get(), breakaway, skipping, innermost, parent, 0, outside, in)) return st;
        if (tt_spawn_shared *sh = proc_ref->u.process.shared) {   /* outer -> inner; it does not run yet */
            tt::SysvScopedLock l(job_lock);
            const pid_t cpid = proc_ref->u.process.pid;
            for (size_t i = in.size(); i-- > 0;) {
                job_chain_add_at(sh, cpid, (pid_t)in[i].first, in[i].second);
            }
        }
    }
    const HANDLE *jptr = (const HANDLE *)job_list.data();
    size_t jn = job_list.size() / sizeof(HANDLE);
    for (size_t ji = 0; ji < jn; ji++) {
        if (NTSTATUS st = job_assign(jptr[ji], hproc, false)) return st;
    }
    return J_SUCCESS;
}

/* the object of process pid with a reference (watched by the monitor: its end reaches the jobs), or NULL. No last error:
 * the handle broker's native thread calls it */
static tt_object *member_object(pid_t pid)
{
    if (tt_object *o = find_process((DWORD)pid, false)) return o;
    tt_procinfo pi{};
    tt_exit_ref ec;
    if (!tt_procinfo_of((DWORD)pid, pi, &ec)) return nullptr;   /* a Titania process of the prefix only */
    int fd = pidfd_open(pid);
    if (fd < 0) return nullptr;
    tt_object *o = process_object(pid);
    if (!o) { close(fd); return nullptr; }
    o->u.process.pidfd = fd; o->u.process.status = STILL_ACTIVE_; o->u.process.ppid = (pid_t)pi.ppid;
    o->u.process.wow64 = pi.wow64;
    exit_code_keep(o, std::move(ec));
    if (!pi.image.empty()) {
        o->u.process.image = strdup(pi.image.c_str());
        if (!o->u.process.image) { tt_object_release(o); return nullptr; }
    }
    process_object_list(o);
    monitor_add(o);
    return o;
}
/* does fd, which another process sent, show that it has a handle of the job? Its end of the life pipe: members have one that only reads */
static bool job_holder_locked(const job *j, int fd)
{
    struct stat a, b;
    return fd >= 0 && j->life >= 0 && (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY && !fstat(fd, &a) && !fstat(j->life, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
/* HB_JOB (the broker's native thread): `sender` asks (job_ask) about our job `id`, or orders: JOB_FACTS and so on. fd (taken): its proof; a
 * running member may ask for JOB_FACTS without. The rights of its handle were checked on its side, as for a process handle. false: no such
 * job, or not one of its holders */
bool tt_job_ask_serve(uint32_t id, uint32_t op, uint32_t arg, pid_t sender, int fd, void *io, size_t n, uint32_t *st, int *life)
{
    int port = -1;
    if (op == JOB_PORT && arg && !fd2_unbundle(fd, &fd, &port)) return false;
    tt::Ref jo, proc;
    job *j = nullptr;
    bool waited = false;
    for (int spins = 0; !j && spins < 10000; spins++) {
        bool closing = false;
        {
            tt::SysvScopedLock l(job_lock);
            j = job_find_locked(id);
            if (j && ((j->owner && !(op == JOB_FACTS && j->owner_dead)) ||
                      !(job_holder_locked(j, fd) || (op == JOB_FACTS && job_live_member_locked(j, sender))))) { j = nullptr; break; }
            if (j && j->obj && !tt_object_try_ref(j->obj)) { j = nullptr; closing = true; }   /* (closed right now) */
            if (j) { jo = tt::Ref(j->obj); j->asked++; break; }
        }
        if (closing) { if (spins > 100) usleep(1000); else sched_yield(); job_ends_wait(); continue; }
        if (waited) break;
        waited = true;
        job_ends_wait();   /* (one that ends right now, or is not there yet: job_create) */
    }
    /* keep holder proof write-end fd open until after O_ASYNC lifelines are armed and sent, then close before job_sweep() */
    struct Done {
        job *j; int fd;
        ~Done() { if (fd >= 0) close(fd); if (!j) return; { tt::SysvScopedLock l(job_lock); j->asked--; } job_sweep(); }
    } done{ j, fd };
    if (!j || n < sizeof(job_facts)) { if (port >= 0) close(port); return false; }
    *st = 0;
    std::vector<job_send> lines;
    if (op == JOB_FACTS) {
        job_facts f;
        const ULONG cls = arg & 0xFFu;
        const uint32_t from = arg >> 8;
        std::vector<ULONG_PTR> snap_pids;
        {
            tt::SysvScopedLock l(job_lock);
            if (cls == 3 && from == 0 && life && *life < 0) job_facts_locked(j, cls, 0, &f, &snap_pids);
            else job_facts_locked(j, cls, from, &f);
        }
        if (cls == 3 && from == 0 && life && *life < 0) {
            if (snap_pids.size() <= std::size(f.pids)) {
                f.pids_all = (uint32_t)snap_pids.size();
                f.pids_n = (uint32_t)snap_pids.size();
                for (size_t k = 0; k < snap_pids.size(); k++) f.pids[k] = (uint32_t)snap_pids[k];
            } else {
                int mfd = memfd_create("titania-job-pids", MFD_CLOEXEC);
                std::vector<uint32_t> raw;
                size_t bytes = 0;
                bool ok = mfd >= 0 && tt::checked_mul(snap_pids.size(), sizeof(uint32_t), &bytes) && tt::try_vec_grow(raw, snap_pids.size());
                if (ok) {
                    for (ULONG_PTR p : snap_pids) raw.push_back((uint32_t)p);
                    ok = tt_fd_fill(mfd, bytes) && tt_pwrite_all(mfd, raw.data(), bytes, 0);
                }
                if (ok) {
                    f.pids_all = (uint32_t)snap_pids.size();
                    f.pids_n = JOB_FACTS_PIDS_MEMFD;
                    *life = mfd;
                } else {
                    if (mfd >= 0) close(mfd);
                    f.pids_all = (uint32_t)snap_pids.size();
                    f.pids_n = (uint32_t)std::size(f.pids);
                    for (size_t k = 0; k < std::size(f.pids); k++) f.pids[k] = (uint32_t)snap_pids[k];
                }
            }
        }
        memcpy(io, &f, sizeof f);
    } else if (op == JOB_SET) {
        job_facts v;
        memcpy(&v, io, sizeof v);
        tt::SysvScopedLock l(job_lock);
        *st = (uint32_t)job_apply_locked(j, arg, v, lines);
        if (*life < 0) *life = job_lines_pack(sender, lines);   /* sender delivers its own: avoids broker AB-BA */
    } else if (op == JOB_END) {
        if (job_end(jo.get(), j, arg)) job_ends_self(arg);
    } else if (op == JOB_HAS) {
        tt::SysvScopedLock l(job_lock);
        *st = job_live_member_locked(j, (pid_t)arg);
    } else if (op == JOB_PORT) {
        uint64_t key;
        memcpy(&key, io, sizeof key);
        tt_object *o = port >= 0 ? tt_iocp_import(port) : nullptr;
        *st = (uint32_t)(arg && !o ? J_NO_MEMORY : job_port_set(j, o, (ULONG_PTR)key));
    } else if (op == JOB_PUT) {
        const pid_t pid = (pid_t)(arg & ~JOB_PUT_ENDED);
        const bool refuse = !(arg & JOB_PUT_ENDED);
        bool self = pid == getpid();
        proc = tt::Ref(self ? nullptr : member_object(pid));   /* (not under job_lock: it takes the process list's) */
        uint64_t start;
        memcpy(&start, io, sizeof start);
        if ((!start && tt_proc_ours()) || tt_proc_start(pid) != start) { self = false; proc = tt::Ref(nullptr); }   /* another program has the number now */
        tt::SysvScopedLock l(job_lock);
        *st = (uint32_t)(self ? job_put_self_locked(j) : proc ? job_put_locked(j, proc.get(), lines, refuse) : refuse ? (NTSTATUS)0xC000010Au /* STATUS_PROCESS_IS_TERMINATING */ : J_SUCCESS);
        if (!*st) { job_facts f; job_facts_locked(j, 0, 0, &f); memcpy(io, &f, sizeof f); }
        if (*life < 0) *life = job_lines_pack(pid, lines);   /* all of pid's lifelines go to the sender: it may be waiting on pid, we never do */
    } else return false;
    job_lines_send(lines);
    return true;
}
/* HB_JOB (the broker's native thread): `sender`, a running member of our job `id`, created `child`. flags 1: it asks to break
 * away, 2: no job inside this one took the child, 4: this is its innermost job, 8: only the breakaway answer, before the
 * child exists (no child, no limit check); JOB_SERVE_IS_MEMBER: only whether `child` is in the job. *out: JOB_IN (it is in the job now),
 * JOB_OUT (it broke away, BREAKAWAY_OK / SILENT_BREAKAWAY_OK, or no such job or member: a job that ended keeps no one),
 * JOB_DENIED (CREATE_BREAKAWAY_FROM_JOB, no breakaway allowed), JOB_QUOTA (the active process limit,
 * JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT posted), as Windows decides at the child's creation. Always 0 (the answer is *out).
 * *life: the child's lifeline, for the sender to pass on */
DWORD tt_job_serve(uint32_t id, uint32_t flags, pid_t child, pid_t sender, uint32_t *out, int *life)
{
    *out = JOB_OUT;
    if (flags == 0x80000001u /* JOB_SERVE_ENUM_INH */) {
        uint32_t next = 0;
        for (HANDLE h : inheritable_handles()) {
            uint32_t v = (uint32_t)(uintptr_t)h;
            if (v > id && (!next || v < next)) next = v;
        }
        *out = next;
        return 0;
    }
    {   /* decided before the child is looked at: one that ended at once is refused all the same */
        tt::SysvScopedLock l(job_lock);
        job *j = job_find_locked(id);
        if (!j) { l.unlock(); job_ends_wait(); return 0; }
        if ((j->owner && !j->owner_dead && sender != getpid()) || !job_live_member_locked(j, sender)) return 0;
        if (flags == JOB_SERVE_IS_MEMBER) { if (job_live_member_locked(j, child)) *out = JOB_IN; return 0; }
        if ((flags & 2) && ((j->limit_flags & 0x1000u /* SILENT_BREAKAWAY_OK */) || ((flags & 1) && (j->limit_flags & 0x0800u /* BREAKAWAY_OK */)))) return 0;
        if ((flags & 5) == 5) { *out = JOB_DENIED; return 0; }
        if (flags & 8) { *out = JOB_IN; return 0; }
        if (job_active_limit_hit_locked(j)) { job_post(j, JOB_MSG_ACTIVE_PROCESS_LIMIT, 0); *out = JOB_QUOTA; return 0; }
    }
    tt_object *c = member_object(child);   /* (not under job_lock: it takes the process list's) */
    if (!c) return 0;   /* gone already: nothing to count */
    {   /* the limit again with the attach (one lock): our own spawns may have attached a process meanwhile */
        tt::SysvScopedLock l(job_lock);
        job *j = job_find_locked(id);
        /* a member's own child, or one it gave a PARENT_PROCESS that is a member too (Windows: the parent's jobs) */
        if (j && (c->u.process.ppid == sender || job_live_member_locked(j, c->u.process.ppid))) {
            if (job_ends_member_locked(j, sender)) *out = JOB_DENIED;
            else if (job_active_limit_hit_locked(j)) { job_post(j, JOB_MSG_ACTIVE_PROCESS_LIMIT, 0); *out = JOB_QUOTA; }
            else if (job_attach_locked(j, c)) {
                *out = JOB_IN;
                std::vector<job_send> lines;   /* the child's, and nobody else's: the others have theirs */
                job_lifelines_locked(j, lines);
                for (const job_send &s : lines) if (life && s.pid == child && *life < 0) *life = s.fd; else close(s.fd);
            }
        }
        if (!j) { l.unlock(); job_ends_wait(); }
    }
    tt_object_release(c);
    return 0;
}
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
    if (ret) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(ret, sizeof(DWORD), &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    }
    /* kernelbase validates BasicLimit/ExtendedLimit size in user mode before calling NtQueryInformationJobObject
     * (leaving *ret untouched on mismatch even on WoW64); all other classes pass ret directly to NtQuery. */
    if ((cls == 2 && len != JOB_BASIC_LIMIT) || (cls == 9 && len != JOB_EXT_LIMIT))
        return job_bool(J_INFO_LENGTH_MISMATCH);
    static_assert(sizeof(DWORD) == sizeof(ULONG), "DWORD/ULONG size");
    NTSTATUS st = job_query(jh, (ULONG)cls, info, len, (ULONG *)ret, false);
    return job_bool(st);
}
static WINAPI BOOL tt_TerminateJobObject(HANDLE jh, UINT code) { return job_bool(job_terminate(jh, code)); }

/* ------------------------------------------------------------------ ntdll */

extern NTSTATUS tt_nt_object_name(const void *oa, std::u16string &out, bool need_name);   /* ntdll_obj.cpp */
extern NTSTATUS tt_nt_new_object_name(const void *oa, DWORD access, std::u16string &out);
static NTSTATUS create_job_nt(HANDLE *out, DWORD access, const JOA *oa)
{
    NTSTATUS pst = J_ACCESS_VIOLATION;
    tt_probed_oa poa;
    if (TT_64) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
        HANDLE zero = NULL;
        if (!tt_poke_copy(out, &zero, sizeof zero)) return J_ACCESS_VIOLATION;   /* Win11 26100 x64 zeroes *out before OA validation */
        if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, true, true)) return st;
    } else {
        /* Win11 26100 WoW64 translates OBJECT_ATTRIBUTES32 before probing/zeroing *out (tt_wow64_out). */
        if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, true, true)) return st;
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    }
    std::u16string n;
    if (poa.present) {
        if (NTSTATUS st = tt_nt_new_object_name(&poa.local_oa, access, n)) return st;
        if ((poa.local_oa.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
            return (NTSTATUS)0xC0000061u;   /* STATUS_PRIVILEGE_NOT_HELD */
    }
    tt::U8 name(n.empty() ? NULL : (const WCHAR *)n.c_str());
    if (!n.empty() && !name.c_str()) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    bool inherit = poa.present && (poa.local_oa.Attributes & J_OBJ_INHERIT);
    struct { DWORD len; void *sd; BOOL inh; } sa = { sizeof sa, poa.present ? poa.local_oa.SecurityDescriptor : NULL, inherit ? TRUE : FALSE };
    HANDLE h = NULL;
    NTSTATUS st = job_create(&h, name, sa.sd ? &sa : NULL, inherit,
                             poa.present && (poa.local_oa.Attributes & J_OBJ_OPENIF), access);
    if (st == J_SUCCESS || st == J_OBJECT_NAME_EXISTS) {
        tt::Ref jh = tt::handle(h, TT_OBJ_CUSTOM);
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (jh) tt_handle_close_if(h, jh.get());
            return J_ACCESS_VIOLATION;
        }
    }
    return st;
}
static NTSTATUS open_job_nt(HANDLE *out, DWORD access, const JOA *oa)
{
    NTSTATUS pst = J_ACCESS_VIOLATION;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (!oa) return J_INVALID_PARAMETER;
    tt_probed_oa poa;
    if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, false, true)) return st;
    std::u16string n;
    if (NTSTATUS st = tt_nt_object_name(&poa.local_oa, n, true)) return st;
    tt::U8 name((const WCHAR *)n.c_str());
    if (!name.c_str()) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    HANDLE h = NULL;
    NTSTATUS st = job_open(&h, name, (poa.local_oa.Attributes & J_OBJ_INHERIT) != 0, access);
    if (st == J_SUCCESS) {
        tt::Ref jh = tt::handle(h, TT_OBJ_CUSTOM);
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (jh) tt_handle_close_if(h, jh.get());
            return J_ACCESS_VIOLATION;
        }
    }
    return st;
}
static WINAPI NTSTATUS tt_NtCreateJobObject(HANDLE *out, DWORD access, const JOA *oa)
{
    NTSTATUS st = tt_wow64_out(create_job_nt(out, access, oa), out, oa);
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj_nt("NtCreateJobObject", oa, access, out, st, true, __builtin_return_address(0));
    return st;
}
static WINAPI NTSTATUS tt_NtOpenJobObject(HANDLE *out, DWORD access, const JOA *oa)
{
    NTSTATUS st = tt_wow64_out(open_job_nt(out, access, oa), out, oa);
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj_nt("NtOpenJobObject", oa, access, out, st, false, __builtin_return_address(0));
    return st;
}
static WINAPI NTSTATUS tt_NtAssignProcessToJobObject(HANDLE jh, HANDLE ph) { return job_assign(jh, ph); }
static WINAPI NTSTATUS tt_NtIsProcessInJob(HANDLE ph, HANDLE jh) { return job_contains(ph, jh); }
static WINAPI NTSTATUS tt_NtSetInformationJobObject(HANDLE jh, ULONG cls, void *info, ULONG len) { return job_set(jh, cls, info, len); }
static WINAPI NTSTATUS tt_NtQueryInformationJobObject(HANDLE jh, ULONG cls, void *info, ULONG len, ULONG *ret) { return job_query(jh, cls, info, len, ret); }
static WINAPI NTSTATUS tt_NtTerminateJobObject(HANDLE jh, NTSTATUS code) { return job_terminate(jh, (UINT)code); }

/* ------------------------------------------------------------------ NtCreateUserProcess */

NTSTATUS tt_section_image_info(int fd, void *out, uint64_t *file_base);   /* ntdll.cpp */
namespace {
constexpr NTSTATUS UP_SUCCESS = 0,
    UP_UNSUCCESSFUL = (NTSTATUS)0xC0000001u,
    UP_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004u,
    UP_ACCESS_VIOLATION = (NTSTATUS)0xC0000005u,
    UP_INVALID_HANDLE = (NTSTATUS)0xC0000008u,
    UP_INVALID_PARAMETER = (NTSTATUS)0xC000000Du,
    UP_NO_MEMORY = (NTSTATUS)0xC0000017u,
    UP_ACCESS_DENIED = (NTSTATUS)0xC0000022u,
    UP_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024u,
    UP_OBJECT_NAME_INVALID = (NTSTATUS)0xC0000033u,
    UP_OBJECT_NAME_NOT_FOUND = (NTSTATUS)0xC0000034u,
    UP_OBJECT_PATH_NOT_FOUND = (NTSTATUS)0xC000003Au,
    UP_INVALID_IMAGE_FORMAT = (NTSTATUS)0xC000007Bu,
    UP_FILE_IS_A_DIRECTORY = (NTSTATUS)0xC00000BAu,
    UP_NOT_SUPPORTED = (NTSTATUS)0xC00000BBu,
    UP_NOT_A_DIRECTORY = (NTSTATUS)0xC0000103u,
    UP_TOO_MANY_OPENED_FILES = (NTSTATUS)0xC000011Fu,
    UP_INVALID_IMAGE_NOT_MZ = (NTSTATUS)0xC000012Fu;

constexpr ULONG UP_PROC_NO_DEBUG_INHERIT = 0x00000002u;
constexpr ULONG UP_PROC_INHERIT_HANDLES = 0x00000004u;
constexpr ULONG UP_PROC_SUSPENDED = 0x00000200u;
constexpr ULONG UP_PROC_LEGAL_MASK = 0x001FFFFFu;

constexpr ULONG UP_THR_CREATE_SUSPENDED = 0x00000001u;
/* THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER (0x4) is rejected by NtCreateUserProcess on Windows */
constexpr ULONG UP_THR_LEGAL_MASK = 0x000000F3u;

constexpr ULONG_PTR UP_ATTR_PARENT_PROCESS = 0x00060000u;
constexpr ULONG_PTR UP_ATTR_DEBUG_PORT = 0x00060001u;
constexpr ULONG_PTR UP_ATTR_TOKEN = 0x00060002u;
constexpr ULONG_PTR UP_ATTR_CLIENT_ID = 0x00010003u;
constexpr ULONG_PTR UP_ATTR_TEB_ADDRESS = 0x00010004u;
constexpr ULONG_PTR UP_ATTR_IMAGE_NAME = 0x00020005u;
constexpr ULONG_PTR UP_ATTR_IMAGE_INFO = 0x00000006u;
constexpr ULONG_PTR UP_ATTR_STD_HANDLE_INFO = 0x0002000Au;
constexpr ULONG_PTR UP_ATTR_HANDLE_LIST = 0x0002000Bu;
constexpr ULONG_PTR UP_ATTR_JOB_LIST = 0x00020013u;
constexpr ULONG_PTR UP_ATTR_MACHINE_TYPE = 0x0006001Cu;

enum PS_CREATE_STATE_ : ULONG {
    PsCreateInitialState = 0,
    PsCreateFailOnFileOpen = 1,
    PsCreateFailOnSectionCreate = 2,
    PsCreateFailExeFormat = 3,
    PsCreateFailMachineMismatch = 4,
    PsCreateFailExeName = 5,
    PsCreateSuccess = 6,
    PsCreateMaximumStates = 7
};

struct PS_CREATE_INFO_ {
    SIZE_T Size;
    ULONG State;
    TT_PAD64(pad0)
    union {
        struct {
            ULONG InitFlags;
            DWORD AdditionalFileAccess;
        } InitState;
        struct {
            HANDLE FileHandle;
        } FailSection;
        struct {
            USHORT DllCharacteristics;
        } ExeFormat;
        struct {
            HANDLE IFEOKey;
        } ExeName;
        struct {
            ULONG OutputFlags;
            TT_PAD64(pad1)
            HANDLE FileHandle;
            HANDLE SectionHandle;
            alignas(8) uint64_t UserProcessParametersNative;
            ULONG UserProcessParametersWow64;
            ULONG CurrentParameterFlags;
            alignas(8) uint64_t PebAddressNative;
            ULONG PebAddressWow64;
            alignas(8) uint64_t ManifestAddress;
            ULONG ManifestSize;
        } SuccessState;
    };
};
static_assert(sizeof(PS_CREATE_INFO_) == (TT_64 ? 88 : 72), "PS_CREATE_INFO size");
static_assert(offsetof(PS_CREATE_INFO_, State) == (TT_64 ? 0x08 : 0x04), "PS_CREATE_INFO.State");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.OutputFlags) == (TT_64 ? 0x10 : 0x08), "PS_CREATE_INFO.OutputFlags");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.FileHandle) == (TT_64 ? 0x18 : 0x0C), "PS_CREATE_INFO.FileHandle");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.SectionHandle) == (TT_64 ? 0x20 : 0x10), "PS_CREATE_INFO.SectionHandle");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.UserProcessParametersNative) == (TT_64 ? 0x28 : 0x18), "PS_CREATE_INFO.UPPN");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.UserProcessParametersWow64) == (TT_64 ? 0x30 : 0x20), "PS_CREATE_INFO.UPPW");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.CurrentParameterFlags) == (TT_64 ? 0x34 : 0x24), "PS_CREATE_INFO.CPF");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.PebAddressNative) == (TT_64 ? 0x38 : 0x28), "PS_CREATE_INFO.PebN");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.PebAddressWow64) == (TT_64 ? 0x40 : 0x30), "PS_CREATE_INFO.PebW");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.ManifestAddress) == (TT_64 ? 0x48 : 0x38), "PS_CREATE_INFO.Manifest");
static_assert(offsetof(PS_CREATE_INFO_, SuccessState.ManifestSize) == (TT_64 ? 0x50 : 0x40), "PS_CREATE_INFO.ManifestSize");

struct PS_ATTRIBUTE_ {
    ULONG_PTR Attribute;
    SIZE_T Size;
    union {
        ULONG_PTR Value;
        void *ValuePtr;
    };
    SIZE_T *ReturnLength;
};
struct PS_ATTRIBUTE_LIST_ {
    SIZE_T TotalLength;
    PS_ATTRIBUTE_ Attributes[1];
};
static_assert(sizeof(PS_ATTRIBUTE_) == (TT_64 ? 32 : 16), "PS_ATTRIBUTE size");
static_assert(sizeof(PS_ATTRIBUTE_LIST_) == (TT_64 ? 40 : 20), "PS_ATTRIBUTE_LIST size");
static_assert(offsetof(PS_ATTRIBUTE_LIST_, Attributes) == (TT_64 ? 8 : 4), "PS_ATTRIBUTE_LIST.Attributes");

struct PS_STD_HANDLE_INFO_ {
    ULONG Flags;
    ULONG StdHandleSubsystemType;
};
static_assert(sizeof(PS_STD_HANDLE_INFO_) == 8, "PS_STD_HANDLE_INFO size");

struct CLIENT_ID_ {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};
static_assert(sizeof(CLIENT_ID_) == (TT_64 ? 16 : 8), "CLIENT_ID size");

struct SECTION_IMAGE_INFORMATION_ {
    PVOID TransferAddress;
    ULONG ZeroBits;
    SIZE_T MaximumStackSize;
    SIZE_T CommittedStackSize;
    ULONG SubSystemType;
    USHORT MinorSubsystemVersion;
    USHORT MajorSubsystemVersion;
    USHORT MajorOperatingSystemVersion;
    USHORT MinorOperatingSystemVersion;
    USHORT ImageCharacteristics;
    USHORT DllCharacteristics;
    USHORT Machine;
    BOOLEAN ImageContainsCode;
    UCHAR ImageFlags;
    ULONG LoaderFlags;
    ULONG ImageFileSize;
    ULONG CheckSum;
};
static_assert(sizeof(SECTION_IMAGE_INFORMATION_) == (TT_64 ? 64 : 48), "SECTION_IMAGE_INFORMATION size");
static_assert(offsetof(SECTION_IMAGE_INFORMATION_, MaximumStackSize) == (TT_64 ? 0x10 : 0x08), "SII.MaximumStackSize");
static_assert(offsetof(SECTION_IMAGE_INFORMATION_, SubSystemType) == (TT_64 ? 0x20 : 0x10), "SII.SubSystemType");
static_assert(offsetof(SECTION_IMAGE_INFORMATION_, Machine) == (TT_64 ? 0x30 : 0x20), "SII.Machine");
static_assert(offsetof(SECTION_IMAGE_INFORMATION_, LoaderFlags) == (TT_64 ? 0x34 : 0x24), "SII.LoaderFlags");

struct UP_CURDIR_ {
    UNICODE_STRING DosPath;
    HANDLE Handle;
};
struct UP_DRIVE_CURDIR_ {
    USHORT Flags;
    USHORT Length;
    ULONG TimeStamp;
    UNICODE_STRING DosPath;
};
struct UP_RUPP_ {
    ULONG MaximumLength;
    ULONG Length;
    ULONG Flags;
    ULONG DebugFlags;
    HANDLE ConsoleHandle;
    ULONG ConsoleFlags;
    TT_PAD64(pad0)
    HANDLE StandardInput;
    HANDLE StandardOutput;
    HANDLE StandardError;
    UP_CURDIR_ CurrentDirectory;
    UNICODE_STRING DllPath;
    UNICODE_STRING ImagePathName;
    UNICODE_STRING CommandLine;
    PVOID Environment;
    ULONG StartingX;
    ULONG StartingY;
    ULONG CountX;
    ULONG CountY;
    ULONG CountCharsX;
    ULONG CountCharsY;
    ULONG FillAttribute;
    ULONG WindowFlags;
    ULONG ShowWindowFlags;
    TT_PAD64(pad1)
    UNICODE_STRING WindowTitle;
    UNICODE_STRING DesktopInfo;
    UNICODE_STRING ShellInfo;
    UNICODE_STRING RuntimeData;
    UP_DRIVE_CURDIR_ CurrentDirectores[32];
    ULONG_PTR EnvironmentSize;
    ULONG_PTR EnvironmentVersion;
    PVOID PackageDependencyData;
    ULONG ProcessGroupId;
    ULONG LoaderThreads;
};
static_assert(offsetof(UP_RUPP_, CurrentDirectory) == (TT_64 ? 0x38 : 0x24), "UP_RUPP.CurrentDirectory");
static_assert(offsetof(UP_RUPP_, ImagePathName) == (TT_64 ? 0x60 : 0x38), "UP_RUPP.ImagePathName");
static_assert(offsetof(UP_RUPP_, CommandLine) == (TT_64 ? 0x70 : 0x40), "UP_RUPP.CommandLine");
static_assert(offsetof(UP_RUPP_, Environment) == (TT_64 ? 0x80 : 0x48), "UP_RUPP.Environment");
static_assert(offsetof(UP_RUPP_, WindowFlags) == (TT_64 ? 0xA4 : 0x68), "UP_RUPP.WindowFlags");
static_assert(offsetof(UP_RUPP_, WindowTitle) == (TT_64 ? 0xB0 : 0x70), "UP_RUPP.WindowTitle");
static_assert(offsetof(UP_RUPP_, RuntimeData) == (TT_64 ? 0xE0 : 0x88), "UP_RUPP.RuntimeData");
static_assert(offsetof(UP_RUPP_, EnvironmentSize) == (TT_64 ? 0x3F0 : 0x290), "UP_RUPP.EnvironmentSize");
static_assert(sizeof(UP_RUPP_) == (TT_64 ? 0x410 : 0x2A4), "UP_RUPP size");

using tt::KeepLastError;

bool istarts_ascii(const ws &s, const char *p)
{
    for (size_t i = 0; p[i]; i++) {
        if (i >= s.size()) return false;
        char16_t c = s[i];
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
        char pc = p[i];
        if (pc >= 'A' && pc <= 'Z') pc = (char)(pc + 32);
        if (c != (char16_t)(unsigned char)pc) return false;
    }
    return true;
}

/* Convert an NT image path ("\??\C:\...", "\??\UNC\...", "\??\GLOBALROOT\...", "\DosDevices\...",
 * "\GLOBAL??\...", "\Device\HarddiskVolumeN\...", or a DOS path) into a Win32 path. */
NTSTATUS nt_image_path_to_win32(const ws &in, ws &out)
{
    ws n = in;
    while (!n.empty() && n.back() == u'\0') n.pop_back();
    if (n.empty() || n.find(u'\0') != ws::npos) return UP_OBJECT_NAME_INVALID;
    for (int depth = 0; depth <= 32; depth++) {
        bool had_nt_prefix = false;
        if (istarts_ascii(n, "\\??\\")) { n = n.substr(4); had_nt_prefix = true; }
        else if (istarts_ascii(n, "\\DosDevices\\")) { n = n.substr(12); had_nt_prefix = true; }
        else if (istarts_ascii(n, "\\GLOBAL??\\")) { n = n.substr(10); had_nt_prefix = true; }
        else if (istarts_ascii(n, "\\Device\\HarddiskVolume")) {
            size_t pos = 22, end = pos;
            while (end < n.size() && n[end] != u'\\') end++;
            char drive = tt_fp::nt_volume_letter(n.data() + pos, end - pos);
            if (!drive) return UP_OBJECT_PATH_NOT_FOUND;
            out = ws(1, (char16_t)drive) + u":" + n.substr(end);
            return UP_SUCCESS;
        } else if (istarts_ascii(n, "\\Device\\")) {
            return UP_OBJECT_PATH_NOT_FOUND;
        } else if (istarts_ascii(n, "\\\\?\\")) {
            n = n.substr(4);
            had_nt_prefix = true;
        }
        if (had_nt_prefix && istarts_ascii(n, "GLOBALROOT\\")) {
            n = n.substr(10);   /* retain leading '\' and re-parse target NT path */
            continue;
        }
        if (had_nt_prefix && istarts_ascii(n, "UNC\\")) n = u"\\\\" + n.substr(4);
        else if (had_nt_prefix && istarts_ascii(n, "Volume{")) n = u"\\\\?\\" + n;
        else if (had_nt_prefix && istarts_ascii(n, "unix") && (n.size() == 4 || n[4] == u'\\' || n[4] == u'/')) n = u"\\\\?\\" + n;
        if (n.empty()) return UP_OBJECT_NAME_INVALID;
        out = n;
        return UP_SUCCESS;
    }
    return UP_OBJECT_NAME_INVALID;
}

NTSTATUS read_pp_buf(const void *base, bool normalized, const UNICODE_STRING &u, const uint8_t *&ptr)
{
    ptr = nullptr;
    if (u.Length == 0) return UP_SUCCESS;
    if (!u.Buffer) return UP_ACCESS_VIOLATION;
    uintptr_t addr;
    if (normalized) {
        addr = (uintptr_t)u.Buffer;
    } else {
        uintptr_t off = (uintptr_t)u.Buffer;
        if (off > UINTPTR_MAX - (uintptr_t)base) return UP_ACCESS_VIOLATION;
        addr = (uintptr_t)base + off;
    }
    NTSTATUS pst = UP_ACCESS_VIOLATION;
    if (!tt_probe_read_range((const void *)addr, u.Length, &pst)) return pst;
    ptr = (const uint8_t *)addr;
    return UP_SUCCESS;
}

NTSTATUS read_pp_ustr(const void *base, bool normalized, const UNICODE_STRING &u, ws &out)
{
    out.clear();
    if (u.Length == 0) return UP_SUCCESS;
    if (u.Length & 1) return UP_INVALID_PARAMETER;
    const uint8_t *ptr = nullptr;
    if (NTSTATUS st = read_pp_buf(base, normalized, u, ptr)) return st;
    if (!tt::try_str_reset_resize(out, u.Length / 2)) return UP_NO_MEMORY;
    if (!tt_peek_copy(out.data(), ptr, u.Length)) { out.clear(); return UP_ACCESS_VIOLATION; }
    while (!out.empty() && out.back() == u'\0') out.pop_back();
    return UP_SUCCESS;
}

NTSTATUS read_pp_bytes(const void *base, bool normalized, const UNICODE_STRING &u, std::vector<BYTE> &out)
{
    out.clear();
    if (u.Length == 0) return UP_SUCCESS;
    const uint8_t *ptr = nullptr;
    if (NTSTATUS st = read_pp_buf(base, normalized, u, ptr)) return st;
    if (!tt::try_vec_grow(out, u.Length)) return UP_NO_MEMORY;
    out.resize(u.Length);
    if (!tt_peek_copy(out.data(), ptr, u.Length)) { out.clear(); return UP_ACCESS_VIOLATION; }
    return UP_SUCCESS;
}

NTSTATUS read_pp_env(const void *env, SIZE_T env_size, ws &out)
{
    out.clear();
    NTSTATUS pst = UP_ACCESS_VIOLATION;
    if (env_size == 1) {
        if (!tt_probe_read_range(env, 1, &pst)) return pst;
        if (!tt::try_str_reserve(out, 2)) return UP_NO_MEMORY;
        out.assign(2, u'\0');
        return UP_SUCCESS;
    }
    uintptr_t base = (uintptr_t)env;
    SIZE_T limit = env_size ? env_size : (SIZE_T)(UINTPTR_MAX - base);
    limit &= ~(SIZE_T)1;
    if (limit < 2) return UP_ACCESS_VIOLATION;
    SIZE_T off = 0;
    bool prev_nul = true;   /* true at start of each entry: an immediate NUL terminates the block */
    char16_t page_buf[2048];
    while (limit - off >= 2) {
        if (off > UINTPTR_MAX - base) { out.clear(); return UP_ACCESS_VIOLATION; }
        uintptr_t cur = base + off;
        SIZE_T to_page = 4096 - (cur & 4095);
        SIZE_T chunk = limit - off;
        if (chunk > to_page) chunk = to_page;
        if (chunk < 2) chunk = 2;   /* straddles page boundary */
        SIZE_T nchars = chunk / 2;
        SIZE_T bytes = nchars * 2;
        if (bytes - 1 > UINTPTR_MAX - cur) { out.clear(); return UP_ACCESS_VIOLATION; }
        if (!tt_probe_read_range((const void *)cur, bytes, &pst)) { out.clear(); return pst; }
        if (!tt_peek_copy(page_buf, (const void *)cur, bytes)) { out.clear(); return UP_ACCESS_VIOLATION; }
        bool done = false;
        SIZE_T take = 0;
        for (; take < nchars; take++) {
            if (page_buf[take] == u'\0') {
                if (prev_nul) { done = true; break; }
                prev_nul = true;
            } else {
                prev_nul = false;
            }
        }
        if (take) {
            if (!tt::try_str_reserve(out, out.size() + take + 2)) { out.clear(); return UP_NO_MEMORY; }
            out.append(page_buf, take);
        }
        if (done) {
            if (!tt::try_str_reserve(out, out.size() + 2)) { out.clear(); return UP_NO_MEMORY; }
            if (out.empty()) out.push_back(u'\0');
            out.push_back(u'\0');
            return UP_SUCCESS;
        }
        off += bytes;
    }
    if (!tt::try_str_reserve(out, out.size() + 2)) { out.clear(); return UP_NO_MEMORY; }
    if (out.empty() || out.back() != u'\0') out.push_back(u'\0');
    out.push_back(u'\0');
    return UP_SUCCESS;
}

NTSTATUS win32_err_to_up_status(DWORD e);

NTSTATUS read_pe_image_info(const std::string &unix_path, SECTION_IMAGE_INFORMATION_ &sii,
                            USHORT prohibited_chars, bool has_req_machine, ULONG_PTR req_machine,
                            ULONG &fail_state, USHORT &fail_dll_chars)
{
    memset(&sii, 0, sizeof sii);
    fail_state = PsCreateFailOnFileOpen;
    fail_dll_chars = 0;

    int fd = tt_open_eintr(unix_path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        const int e = errno;
        if (e == ENOENT) {
            size_t sl = unix_path.find_last_of('/');
            if (sl != std::string::npos && sl > 0) {
                struct stat pst;
                if (stat(unix_path.substr(0, sl).c_str(), &pst) != 0) return UP_OBJECT_PATH_NOT_FOUND;
            }
            return UP_OBJECT_NAME_NOT_FOUND;
        }
        if (e == ENOTDIR) return UP_OBJECT_PATH_NOT_FOUND;
        return win32_err_to_up_status(tt_errno_to_win(e));
    }
    struct stat st;
    if (fstat(fd, &st) != 0) { const int e = errno; close(fd); return win32_err_to_up_status(tt_errno_to_win(e)); }
    if (S_ISDIR(st.st_mode)) { close(fd); return UP_FILE_IS_A_DIRECTORY; }
    if (!S_ISREG(st.st_mode)) { close(fd); return UP_ACCESS_DENIED; }

    uint8_t dos[64];
    if (!tt_pread_all(fd, dos, sizeof dos, 0) || dos[0] != 'M' || dos[1] != 'Z') {
        close(fd);
        fail_state = PsCreateFailOnSectionCreate;
        return UP_INVALID_IMAGE_NOT_MZ;
    }
    uint32_t lfanew = 0;
    memcpy(&lfanew, dos + 0x3C, 4);
    if (lfanew < 64 || lfanew > (uint32_t)INT32_MAX || (uint64_t)lfanew + 26u > (uint64_t)st.st_size) {
        close(fd);
        fail_state = PsCreateFailExeFormat;
        return UP_INVALID_IMAGE_FORMAT;
    }
    uint8_t nt[26];
    if (!tt_pread_all(fd, nt, sizeof nt, lfanew)) {
        close(fd);
        fail_state = PsCreateFailExeFormat;
        return UP_INVALID_IMAGE_FORMAT;
    }
    uint32_t sig = 0;
    uint16_t machine = 0, opt_size = 0, chars = 0, magic = 0;
    memcpy(&sig, nt, 4);
    memcpy(&machine, nt + 4, 2);
    memcpy(&opt_size, nt + 20, 2);
    memcpy(&chars, nt + 22, 2);
    memcpy(&magic, nt + 24, 2);
    if (sig != 0x00004550u || opt_size < 96 || (chars & 0x2002u) != 0x0002u /* !IMAGE_FILE_DLL && IMAGE_FILE_EXECUTABLE_IMAGE */) {
        close(fd);
        fail_state = PsCreateFailExeFormat;
        return UP_INVALID_IMAGE_FORMAT;
    }
    if (machine != 0x8664u && machine != 0x014Cu) {
        close(fd);
        fail_state = PsCreateFailMachineMismatch;
        return UP_INVALID_IMAGE_FORMAT;
    }
    uint64_t base = 0;
    const NTSTATUS info = tt_section_image_info(fd, &sii, &base);
    close(fd);

    if (info || machine != (magic == 0x010Bu ? 0x014Cu : 0x8664u)) {
        fail_state = PsCreateFailExeFormat;
        return UP_INVALID_IMAGE_FORMAT;
    }

    if (prohibited_chars && (chars & prohibited_chars)) {
        fail_state = PsCreateFailExeFormat;
        fail_dll_chars = sii.DllCharacteristics;
        return UP_INVALID_IMAGE_FORMAT;
    }
    if (has_req_machine && (req_machine == 0 || req_machine > 0xFFFFu || (USHORT)req_machine != machine)) {
        fail_state = PsCreateFailMachineMismatch;
        return UP_INVALID_IMAGE_FORMAT;
    }

    return UP_SUCCESS;
}

NTSTATUS win32_err_to_up_status(DWORD e)
{
    switch (e) {
    case 0: return UP_SUCCESS;
    case ERROR_FILE_NOT_FOUND: return UP_OBJECT_NAME_NOT_FOUND;
    case ERROR_PATH_NOT_FOUND: return UP_OBJECT_PATH_NOT_FOUND;
    case ERROR_TOO_MANY_OPEN_FILES: return UP_TOO_MANY_OPENED_FILES;
    case ERROR_ACCESS_DENIED: return UP_ACCESS_DENIED;
    case ERROR_INVALID_HANDLE: return UP_INVALID_HANDLE;
    case ERROR_NOT_ENOUGH_MEMORY: case 14 /* ERROR_OUTOFMEMORY */: return UP_NO_MEMORY;
    case 50 /* ERROR_NOT_SUPPORTED */: return UP_NOT_SUPPORTED;
    case ERROR_INVALID_PARAMETER: return UP_INVALID_PARAMETER;
    case 193 /* ERROR_BAD_EXE_FORMAT */: return UP_INVALID_IMAGE_FORMAT;
    case 206 /* ERROR_FILENAME_EXCED_RANGE */: return (NTSTATUS)0xC0000106u /* STATUS_NAME_TOO_LONG */;
    case 267 /* ERROR_DIRECTORY */: return UP_NOT_A_DIRECTORY;
    case 1450 /* ERROR_NO_SYSTEM_RESOURCES */: return (NTSTATUS)0xC000009Au /* STATUS_INSUFFICIENT_RESOURCES */;
    case 1921 /* ERROR_CANT_RESOLVE_FILENAME */: return (NTSTATUS)0xC0000280u /* STATUS_REPARSE_POINT_NOT_RESOLVED */;
    default: return UP_UNSUCCESSFUL;
    }
}
} // namespace

bool tt_spawn_process_image_info(const char *unix_path, void *out_sii, size_t out_sz)
{
    if (!unix_path || !out_sii || out_sz != sizeof(SECTION_IMAGE_INFORMATION_)) return false;
    SECTION_IMAGE_INFORMATION_ sii = {};
    ULONG fail_state = 0;
    USHORT fail_dll = 0;
    if (read_pe_image_info(unix_path, sii, 0, false, 0, fail_state, fail_dll) != UP_SUCCESS) return false;
    memcpy(out_sii, &sii, sizeof sii);
    return true;
}

static WINAPI NTSTATUS tt_NtCreateUserProcess(
    HANDLE *ProcessHandle,
    HANDLE *ThreadHandle,
    DWORD ProcessDesiredAccess,
    DWORD ThreadDesiredAccess,
    const JOA *ProcessObjectAttributes,
    const JOA *ThreadObjectAttributes,
    ULONG ProcessFlags,
    ULONG ThreadFlags,
    const void *ProcessParameters,
    PS_CREATE_INFO_ *CreateInfo,
    const PS_ATTRIBUTE_LIST_ *AttributeList)
{
    tt::KeepErrno keep_errno;
    KeepLastError keep;

    /* 1. Probe mandatory output pointers and CreateInfo */
    NTSTATUS pst = UP_ACCESS_VIOLATION;
    if (!tt_probe_write_range(ProcessHandle, sizeof(HANDLE), &pst)) return pst;
    if (!tt_probe_write_range(ThreadHandle, sizeof(HANDLE), &pst)) return pst;
    if (!tt_probe_write_range(CreateInfo, sizeof(PS_CREATE_INFO_), &pst)) return pst;

    PS_CREATE_INFO_ ci = {};
    if (!tt_probe_peek_copy(&ci, CreateInfo, sizeof ci)) return UP_ACCESS_VIOLATION;
    if (ci.Size != sizeof(PS_CREATE_INFO_) || ci.State != PsCreateInitialState) return UP_INVALID_PARAMETER;
    USHORT prohibited_chars = (USHORT)(ci.InitState.InitFlags >> 16);

    /* 2. Validate flags and optional OBJECT_ATTRIBUTES (including ObjectName & SecurityDescriptor) */
    if (ProcessFlags & ~UP_PROC_LEGAL_MASK) return UP_INVALID_PARAMETER;
    if (ThreadFlags & ~UP_THR_LEGAL_MASK) return UP_INVALID_PARAMETER;

    tt_probed_oa proc_oa, thr_oa;
    if (NTSTATUS st = tt_probe_oa_copy(ProcessObjectAttributes, &proc_oa, true, true)) return st;
    if (NTSTATUS st = tt_probe_oa_copy(ThreadObjectAttributes, &thr_oa, true, true)) return st;
    bool proc_inherit = proc_oa.present && (proc_oa.local_oa.Attributes & J_OBJ_INHERIT) != 0;
    bool thread_inherit = thr_oa.present && (thr_oa.local_oa.Attributes & J_OBJ_INHERIT) != 0;
    struct { DWORD n; void *sd; BOOL inh; } proc_sa_box = { sizeof proc_sa_box, proc_oa.present ? proc_oa.local_oa.SecurityDescriptor : nullptr, proc_inherit },
                                             thr_sa_box  = { sizeof thr_sa_box,  thr_oa.present  ? thr_oa.local_oa.SecurityDescriptor  : nullptr, thread_inherit };
    tt_sa_copy proc_own, thr_own;
    const void *proc_sa = proc_sa_box.sd ? &proc_sa_box : nullptr, *thr_sa = thr_sa_box.sd ? &thr_sa_box : nullptr;
    if (DWORD se = proc_own.check(proc_sa, true)) return job_sec_err_nt(se);
    if (DWORD se = thr_own.check(thr_sa, true)) return job_sec_err_nt(se);

    /* 3. Validate and read RTL_USER_PROCESS_PARAMETERS (probe MIN_RUPP first so PAGE_GUARD is never swallowed) */
    if (!ProcessParameters) return UP_INVALID_PARAMETER;
    constexpr size_t MIN_RUPP = offsetof(UP_RUPP_, StartingX);
    constexpr size_t MID_RUPP = offsetof(UP_RUPP_, CurrentDirectores);
    tt::Malloc<UP_RUPP_> pp_box((UP_RUPP_ *)calloc(1, sizeof(UP_RUPP_)));
    if (!pp_box) return UP_NO_MEMORY;
    UP_RUPP_ &pp = *pp_box;
    size_t pp_avail = 0;
    if (!tt_probe_read_range(ProcessParameters, MIN_RUPP, &pst)) return pst;
    if (!tt_probe_peek_copy(&pp, ProcessParameters, MIN_RUPP))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : UP_ACCESS_VIOLATION;
    pp_avail = MIN_RUPP;
    if (pp.Length >= MIN_RUPP && pp.Length < sizeof(UP_RUPP_)) {
        if (pp.Length > MIN_RUPP) {
            if (!tt_probe_read_range((const uint8_t *)ProcessParameters + MIN_RUPP, pp.Length - MIN_RUPP, &pst))
                return pst;
            if (!tt_probe_peek_copy((uint8_t *)&pp + MIN_RUPP, (const uint8_t *)ProcessParameters + MIN_RUPP, pp.Length - MIN_RUPP))
                return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : UP_ACCESS_VIOLATION;
            pp_avail = pp.Length;
        }
    } else {
        if (tt_probe_read_range((const uint8_t *)ProcessParameters + MIN_RUPP, MID_RUPP - MIN_RUPP, &pst)) {
            if (!tt_probe_peek_copy((uint8_t *)&pp + MIN_RUPP, (const uint8_t *)ProcessParameters + MIN_RUPP, MID_RUPP - MIN_RUPP))
                return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : UP_ACCESS_VIOLATION;
            pp_avail = MID_RUPP;
            if (tt_probe_read_range((const uint8_t *)ProcessParameters + MID_RUPP, sizeof(UP_RUPP_) - MID_RUPP, &pst)) {
                if (!tt_probe_peek_copy((uint8_t *)&pp + MID_RUPP, (const uint8_t *)ProcessParameters + MID_RUPP, sizeof(UP_RUPP_) - MID_RUPP))
                    return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : UP_ACCESS_VIOLATION;
                pp_avail = sizeof(UP_RUPP_);
            } else if (pst == (NTSTATUS)0x80000001u) {
                return pst;
            }
        } else if (pst == (NTSTATUS)0x80000001u) {
            return pst;
        }
    }
    bool pp_norm = (pp.Flags & 1u) != 0;
    ws pp_curdir, pp_image, pp_cmd, pp_title, pp_desktop, pp_shell;
    std::vector<BYTE> pp_runtime;
    if (NTSTATUS st = read_pp_ustr(ProcessParameters, pp_norm, pp.CurrentDirectory.DosPath, pp_curdir)) return st;
    if (NTSTATUS st = read_pp_ustr(ProcessParameters, pp_norm, pp.ImagePathName, pp_image)) return st;
    if (NTSTATUS st = read_pp_ustr(ProcessParameters, pp_norm, pp.CommandLine, pp_cmd)) return st;
    if (pp_avail >= offsetof(UP_RUPP_, WindowTitle) + sizeof(UNICODE_STRING)) {
        if (NTSTATUS st = read_pp_ustr(ProcessParameters, pp_norm, pp.WindowTitle, pp_title)) return st;
    }
    if (pp_avail >= offsetof(UP_RUPP_, DesktopInfo) + sizeof(UNICODE_STRING)) {
        if (NTSTATUS st = read_pp_ustr(ProcessParameters, pp_norm, pp.DesktopInfo, pp_desktop)) return st;
    }
    if (pp_avail >= offsetof(UP_RUPP_, ShellInfo) + sizeof(UNICODE_STRING)) {
        if (NTSTATUS st = read_pp_ustr(ProcessParameters, pp_norm, pp.ShellInfo, pp_shell)) return st;
    }
    if (pp_avail >= offsetof(UP_RUPP_, RuntimeData) + sizeof(UNICODE_STRING)) {
        if (NTSTATUS st = read_pp_bytes(ProcessParameters, pp_norm, pp.RuntimeData, pp_runtime)) return st;
    }

    /* 4. Validate and parse PS_ATTRIBUTE_LIST */
    if (!AttributeList) return UP_INVALID_PARAMETER;
    SIZE_T total_len = 0;
    if (!tt_probe_read_val(&AttributeList->TotalLength, &total_len, &pst)) return pst;
    if (total_len < sizeof(SIZE_T) || (total_len - sizeof(SIZE_T)) % sizeof(PS_ATTRIBUTE_) != 0)
        return UP_INFO_LENGTH_MISMATCH;
    SIZE_T attr_count = (total_len - sizeof(SIZE_T)) / sizeof(PS_ATTRIBUTE_);
    if (total_len > sizeof(SIZE_T) &&
        !tt_probe_read_range((const uint8_t *)AttributeList + sizeof(SIZE_T), total_len - sizeof(SIZE_T), &pst))
        return pst;

    bool has_image_name = false, has_parent = false, has_token = false, has_debug = false;
    DWORD parent_pid = 0;
    bool has_std_info = false, has_req_machine = false, has_handle_list_attr = false;
    ws nt_image_name;
    HANDLE token_handle = nullptr, debug_handle = nullptr;
    ULONG_PTR req_machine = 0;
    int std_handle_state = -1;
    bool has_handle_list = false;
    tt::TryBuf handle_list, job_list;
    struct out_slot { void *ptr; SIZE_T *ret; };
    std::vector<out_slot> out_cid, out_img, out_teb;
    auto push_slot = [](std::vector<out_slot> &v, void *p, SIZE_T *r) -> bool {
        if (v.size() == v.capacity()) {
            size_t nc = v.capacity() ? v.capacity() * 2 : 8;
            size_t bytes = 0;
            if (!tt::checked_mul(nc, sizeof(out_slot), &bytes) || !tt::try_alloc_probe(bytes)) return false;
            v.reserve(nc);
        }
        v.push_back({ p, r });
        return true;
    };

    const uint8_t *attr_base = (const uint8_t *)AttributeList + sizeof(SIZE_T);
    for (SIZE_T i = 0; i < attr_count; i++) {
        PS_ATTRIBUTE_ a = {};
        if (!tt_probe_peek_copy(&a, attr_base + i * sizeof(PS_ATTRIBUTE_), sizeof a)) return UP_ACCESS_VIOLATION;
        switch (a.Attribute) {
        case UP_ATTR_IMAGE_NAME: {
            if (has_image_name) return UP_INVALID_PARAMETER;
            if (a.Size == 0 || a.Size > 0xFFFEu || (a.Size & 1)) return UP_OBJECT_NAME_INVALID;
            if (!tt_probe_read_range(a.ValuePtr, a.Size, &pst)) return pst;
            if (!tt::try_str_reserve(nt_image_name, a.Size / 2)) return UP_NO_MEMORY;
            nt_image_name.resize(a.Size / 2);
            if (!tt_probe_peek_copy(nt_image_name.data(), a.ValuePtr, a.Size)) return UP_ACCESS_VIOLATION;
            has_image_name = true;
            break;
        }
        case UP_ATTR_CLIENT_ID: {
            if (a.Size < sizeof(CLIENT_ID_)) return UP_INFO_LENGTH_MISMATCH;
            if (!tt_probe_write_range(a.ValuePtr, sizeof(CLIENT_ID_), &pst)) return pst;
            if (a.ReturnLength && !tt_probe_write_range(a.ReturnLength, sizeof(SIZE_T), &pst)) return pst;
            if (!push_slot(out_cid, a.ValuePtr, a.ReturnLength)) return (NTSTATUS)0xC0000017;
            break;
        }
        case UP_ATTR_TEB_ADDRESS: {
            if (a.Size < sizeof(void *)) return UP_INFO_LENGTH_MISMATCH;
            if (!tt_probe_write_range(a.ValuePtr, sizeof(void *), &pst)) return pst;
            if (a.ReturnLength && !tt_probe_write_range(a.ReturnLength, sizeof(SIZE_T), &pst)) return pst;
            if (!push_slot(out_teb, a.ValuePtr, a.ReturnLength)) return (NTSTATUS)0xC0000017;
            break;
        }
        case UP_ATTR_IMAGE_INFO: {
            if (a.Size < sizeof(SECTION_IMAGE_INFORMATION_)) return UP_INFO_LENGTH_MISMATCH;
            if (!tt_probe_write_range(a.ValuePtr, sizeof(SECTION_IMAGE_INFORMATION_), &pst)) return pst;
            if (a.ReturnLength && !tt_probe_write_range(a.ReturnLength, sizeof(SIZE_T), &pst)) return pst;
            if (!push_slot(out_img, a.ValuePtr, a.ReturnLength)) return (NTSTATUS)0xC0000017;
            break;
        }
        case UP_ATTR_PARENT_PROCESS: {
            if (has_parent) return UP_INVALID_PARAMETER;
            if (a.Size != sizeof(HANDLE)) return UP_INFO_LENGTH_MISMATCH;
            if (NTSTATUS st = parent_attr_pid((HANDLE)a.Value, &parent_pid)) return st;
            has_parent = true;
            break;
        }
        case UP_ATTR_TOKEN: {
            if (has_token) return UP_INVALID_PARAMETER;
            if (a.Size != sizeof(HANDLE)) return UP_INFO_LENGTH_MISMATCH;
            token_handle = (HANDLE)a.Value;
            has_token = true;
            break;
        }
        case UP_ATTR_DEBUG_PORT: {
            if (has_debug) return UP_INVALID_PARAMETER;
            if (a.Size != sizeof(HANDLE)) return UP_INFO_LENGTH_MISMATCH;
            debug_handle = (HANDLE)a.Value;
            has_debug = true;
            break;
        }
        case UP_ATTR_HANDLE_LIST:
        case UP_ATTR_JOB_LIST: {
            bool is_hl = (a.Attribute == UP_ATTR_HANDLE_LIST);
            if (is_hl && has_handle_list_attr) return UP_INVALID_PARAMETER;
            if (a.Size % sizeof(HANDLE) != 0) return UP_INFO_LENGTH_MISMATCH;
            if (a.Size > 0 && !tt_probe_read_range(a.ValuePtr, a.Size, &pst)) return pst;
            if (is_hl) {
                has_handle_list_attr = true;
                has_handle_list = (ProcessFlags & UP_PROC_INHERIT_HANDLES) != 0;
            }
            tt::TryBuf &dst = is_hl ? handle_list : job_list;
            if (a.Size > 0) {
                HANDLE chunk[64]; /* <= 512 B on x64 */
                for (SIZE_T off = 0; off < a.Size; ) {
                    SIZE_T n = a.Size - off;
                    if (n > sizeof chunk) n = sizeof chunk;
                    if (!tt_peek_copy(chunk, (const uint8_t *)a.ValuePtr + off, n)) return (NTSTATUS)0xC0000005;
                    if (!dst.append(chunk, n)) return (NTSTATUS)0xC0000017;
                    off += n;
                }
            }
            break;
        }
        case UP_ATTR_STD_HANDLE_INFO: {
            if (has_std_info) return UP_INVALID_PARAMETER;
            if (a.Size != sizeof(PS_STD_HANDLE_INFO_)) return UP_INFO_LENGTH_MISMATCH;
            PS_STD_HANDLE_INFO_ sh = {};
            if (!tt_probe_read_val((const PS_STD_HANDLE_INFO_ *)a.ValuePtr, &sh, &pst)) return pst;
            if ((sh.Flags & 3u) >= 3u) return UP_INVALID_PARAMETER;
            std_handle_state = (int)(sh.Flags & 3u);
            has_std_info = true;
            break;
        }
        case UP_ATTR_MACHINE_TYPE: {
            if (has_req_machine) return UP_INVALID_PARAMETER;
            if (a.Size != sizeof(USHORT) && a.Size != sizeof(ULONG) && a.Size != sizeof(ULONG_PTR))
                return UP_INFO_LENGTH_MISMATCH;
            req_machine = a.Value;
            has_req_machine = true;
            break;
        }
        default:
            TT_TRACE("NtCreateUserProcess: ignoring attribute %#lx (size %zu)\n",
                     (unsigned long)a.Attribute, (size_t)a.Size);
            break;
        }
    }
    if (!has_image_name) return UP_INVALID_PARAMETER;
    if (((proc_oa.present && (proc_oa.local_oa.Attributes & 0x10u /* OBJ_PERMANENT */)) ||
         (thr_oa.present && (thr_oa.local_oa.Attributes & 0x10u /* OBJ_PERMANENT */))) &&
        !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061u; /* STATUS_PRIVILEGE_NOT_HELD */

    /* Validate debug port, token (on NULL), and job list handles before opening the image / spawning */
    if (has_debug) {
        if (!debug_handle) return UP_INVALID_HANDLE;
        if (NTSTATUS st = tt_dbg_validate_port(debug_handle)) return st;
    }
    if (has_token && !token_handle) return UP_INVALID_HANDLE;
    if (!has_handle_list && handle_list.size() != 0) return UP_INVALID_PARAMETER;   /* (recorded, sweep424 q1440.nt.another_parent.flags_0) */
    if (has_handle_list) {
        const HANDLE *hl = (const HANDLE *)handle_list.data();
        size_t hn = handle_list.size() / sizeof(HANDLE);
        for (size_t i = 0; i < hn; i++) {
            HANDLE uh = tt_handle_untag(hl[i]);
            if (!uh || (intptr_t)uh < 0) return UP_INVALID_HANDLE;
            if (parent_pid && parent_pid != (DWORD)getpid()) continue;   /* (spawn_child) */
            if (listed_handle_error(uh)) return UP_INVALID_PARAMETER;   /* (recorded, sweep424: not there or not inheritable) */
        }
    }
    {
        const HANDLE *jl = (const HANDLE *)job_list.data();
        size_t jn = job_list.size() / sizeof(HANDLE);
        for (size_t i = 0; i < jn; i++) {
            tt::Ref jr; job *j; DWORD jrights;
            if (NTSTATUS st = job_ref(jl[i], jr, &j, &jrights)) return st;
            if (!tt_rights_all(jrights, JOB_ACCESS_ASSIGN_PROCESS)) return J_ACCESS_DENIED;
        }
    }

    auto write_fail_info = [&](ULONG state, USHORT dll_chars = 0) {
        memset(&ci, 0, sizeof ci);
        ci.Size = sizeof(PS_CREATE_INFO_);
        ci.State = state;
        if (state == PsCreateFailExeFormat) ci.ExeFormat.DllCharacteristics = dll_chars;
        (void)tt_poke_copy(CreateInfo, &ci, sizeof ci);
    };

    /* 5. Resolve NT image path -> Win32 -> Unix and inspect PE headers */
    ws win_image;
    if (NTSTATUS st = nt_image_path_to_win32(nt_image_name, win_image)) {
        write_fail_info(PsCreateFailOnFileOpen);
        return st;
    }
    char *u_img = tt_w2u((const WCHAR *)win_image.c_str(), -1);
    char *unix_img = u_img ? tt_win_to_unix(u_img) : nullptr;
    free(u_img);
    if (!unix_img) {
        write_fail_info(PsCreateFailOnFileOpen);
        return UP_OBJECT_PATH_NOT_FOUND;
    }
    std::string exe_path(unix_img);
    free(unix_img);

    SECTION_IMAGE_INFORMATION_ sii = {};
    ULONG fail_state = PsCreateFailOnFileOpen;
    USHORT fail_dll_chars = 0;
    if (NTSTATUS st = read_pe_image_info(exe_path, sii, prohibited_chars, has_req_machine, req_machine, fail_state, fail_dll_chars)) {
        write_fail_info(fail_state, fail_dll_chars);
        return st;
    }

    /* 6. Resolve working directory and environment */
    spawn_opts opt;
    opt.exe = exe_path;
    opt.subsys = (int)sii.SubSystemType;
    opt.cmd = !pp_cmd.empty() ? pp_cmd : (!pp_image.empty() ? pp_image : (u"\"" + win_image + u"\""));

    if (!pp_curdir.empty()) {
        ws cd_win;
        if (NTSTATUS st = nt_image_path_to_win32(pp_curdir, cd_win)) return st;
        char *u = tt_w2u((const WCHAR *)cd_win.c_str(), -1);
        char *x = u ? tt_win_to_unix(u) : nullptr;
        free(u);
        struct stat st;
        if (!x) return UP_OBJECT_PATH_NOT_FOUND;
        if (stat(x, &st) != 0) {
            int e = errno;
            free(x);
            return e == ENOTDIR ? UP_NOT_A_DIRECTORY : UP_OBJECT_PATH_NOT_FOUND;
        }
        if (!S_ISDIR(st.st_mode)) { free(x); return UP_NOT_A_DIRECTORY; }
        opt.cwd = x;
        free(x);
    } else if (pp.CurrentDirectory.Handle) {
        tt::Ref r = tt::handle(pp.CurrentDirectory.Handle, TT_OBJ_FILE);
        tt::Malloc<char> fp(tt_file_path_dup(r.get()));
        if (fp) {
            struct stat st;
            if (stat(fp, &st) == 0 && S_ISDIR(st.st_mode)) opt.cwd = fp.get();
        }
    }

    if (pp.Environment) {
        SIZE_T env_sz = pp_avail >= offsetof(UP_RUPP_, EnvironmentSize) + sizeof(ULONG_PTR) ? pp.EnvironmentSize : 0;
        if (NTSTATUS st = read_pp_env(pp.Environment, env_sz, opt.envb)) return st;
        opt.env_explicit = true;
    } else {
        opt.envb = env_block_of_parent();
    }

    opt.inherit = (ProcessFlags & UP_PROC_INHERIT_HANDLES) != 0;
    opt.has_handle_list = has_handle_list;
    opt.handle_list = std::move(handle_list);
    opt.attr_ppid = parent_pid;
    opt.suspended = (ThreadFlags & UP_THR_CREATE_SUSPENDED) != 0;
    opt.proc_suspended = (ProcessFlags & UP_PROC_SUSPENDED) != 0;
    opt.debug_port = debug_handle;
    opt.no_debug_inherit = (ProcessFlags & UP_PROC_NO_DEBUG_INHERIT) != 0;
    opt.proc_access = tt_process_rights(ProcessDesiredAccess);
    opt.thread_access = tt_thread_rights(ThreadDesiredAccess);
    opt.proc_inherit = proc_inherit;
    opt.thread_inherit = thread_inherit;
    ULONG win_flags = pp_avail >= offsetof(UP_RUPP_, WindowFlags) + sizeof(ULONG) ? pp.WindowFlags : 0;
    if (pp_avail >= offsetof(UP_RUPP_, ShowWindowFlags) + sizeof(ULONG)) {
        opt.has_startup = true;
        opt.si_x = pp.StartingX; opt.si_y = pp.StartingY;
        opt.si_xsize = pp.CountX; opt.si_ysize = pp.CountY;
        opt.si_xchars = pp.CountCharsX; opt.si_ychars = pp.CountCharsY;
        opt.si_fill = pp.FillAttribute; opt.si_flags = pp.WindowFlags;
        opt.si_show = (WORD)pp.ShowWindowFlags;
        if (pp_avail >= offsetof(UP_RUPP_, DesktopInfo) + sizeof(UNICODE_STRING) && pp.DesktopInfo.Buffer) {
            opt.si_desktop = pp_desktop; opt.has_desktop = true;
        }
        if (pp_avail >= offsetof(UP_RUPP_, WindowTitle) + sizeof(UNICODE_STRING) && pp.WindowTitle.Buffer) {
            opt.si_title = pp_title; opt.has_title = true;
        }
        if (pp_avail >= offsetof(UP_RUPP_, ShellInfo) + sizeof(UNICODE_STRING) && pp.ShellInfo.Buffer) {
            opt.si_reserved = pp_shell; opt.has_reserved = true;
        }
    }
    bool explicit_std = (win_flags & 0x100u /* STARTF_USESTDHANDLES */) != 0 ||
        pp.StandardInput != nullptr || pp.StandardOutput != nullptr || pp.StandardError != nullptr;
    if (explicit_std) {
        opt.use_std_handles = true;
        opt.std_handles[0] = pp.StandardInput;
        opt.std_handles[1] = pp.StandardOutput;
        opt.std_handles[2] = pp.StandardError;
    }
    opt.from_ntcup = true;
    opt.proc_sa = proc_sa;
    opt.thread_sa = thr_sa;
    opt.inherit_std_handles = std_handle_state != 0;
    if (!pp_runtime.empty()) {
        opt.reserved2 = pp_runtime.data();
        opt.reserved2_size = (uint32_t)pp_runtime.size();
    }

    if (__builtin_expect(tt_debug || tt_trace_syscalls, 0)) {
        tt::U8 img_u((const WCHAR *)win_image.c_str()), cmd_u((const WCHAR *)opt.cmd.c_str());
        const char *img_s = img_u.c_str() ? img_u.c_str() : "";
        const char *cmd_s = cmd_u.c_str() ? cmd_u.c_str() : "";
        tt_log("NtCreateUserProcess(image=%s, cmd=%s, pflags=%#x, tflags=%#x)\n",
               img_s, cmd_s, (unsigned)ProcessFlags, (unsigned)ThreadFlags);
        if ((tt_debug >= 2 || tt_trace_syscalls) && strstr(cmd_s, "--error-code:") && getenv("TITANIA_RELAY")) {
            extern void tt_relay_dump(int n);
            extern void tt_relay_dump_all(int n);
            tt_relay_dump(60);
            tt_relay_dump_all(60);
        }
    }

    bool breakaway = (ProcessFlags & 0x1u /* PROCESS_CREATE_FLAGS_BREAKAWAY */) != 0;
    if (NTSTATUS vst = spawn_validate_jobs(job_list, breakaway, opt.attr_ppid)) return vst;

    /* 7. Apply optional primary token override and spawn */
    void *tok_saved = nullptr, *tok_held = nullptr;
    if (has_token) {
        if (NTSTATUS st = tt_spawn_token_enter(token_handle, &tok_saved, &tok_held)) return st;
    }
    PROCESS_INFORMATION_ pi = {};
    tt::Ref proc_hold, thr_hold;
    opt.job_hold = spawn_has_jobs(job_list, breakaway, opt.attr_ppid, &opt.holds_job);
    DWORD err = spawn_child(opt, &pi, &proc_hold, &thr_hold);
    tt_spawn_token_leave(tok_saved, tok_held);
    if (err) {
        NTSTATUS st = win32_err_to_up_status(err);
        TT_TRACE("NtCreateUserProcess: spawn failed err=%u status=%#x\n", (unsigned)err, (unsigned)st);
        return st;
    }

    /* Inherit parent jobs and assign any requested job objects */
    if (NTSTATUS st = spawn_assign_jobs(pi.hProcess, job_list, breakaway, opt.attr_ppid)) {
        tt_spawn_terminate(pi.hProcess, 0);
        tt_handle_close_if(pi.hThread, thr_hold.get());
        tt_handle_close_if(pi.hProcess, proc_hold.get());
        return st;
    }
    if (opt.job_hold) spawn_joined(proc_hold.get());

    /* 8. Write output attributes, CreateInfo->SuccessState, and process/thread handles */
    bool poked = true;
    CLIENT_ID_ cid = { (HANDLE)(uintptr_t)pi.dwProcessId, (HANDLE)(uintptr_t)pi.dwThreadId };
    for (const out_slot &s : out_cid) {
        if (!tt_probe_poke_copy(s.ptr, &cid, sizeof cid)) { poked = false; break; }
        if (s.ret) { SIZE_T sz = sizeof cid; if (!tt_probe_poke_copy(s.ret, &sz, sizeof sz)) { poked = false; break; } }
    }
    if (poked) {
        for (const out_slot &s : out_img) {
            if (!tt_probe_poke_copy(s.ptr, &sii, sizeof sii)) { poked = false; break; }
            if (s.ret) { SIZE_T sz = sizeof sii; if (!tt_probe_poke_copy(s.ret, &sz, sizeof sz)) { poked = false; break; } }
        }
    }
    if (poked && !out_teb.empty()) {
        void *teb = nullptr;
        if (tt::Ref tr = tt::handle(pi.hThread, TT_OBJ_THREAD)) teb = tt_rthread_teb(tr.get());
#if TT_64
        if (sii.Machine == 0x014Cu && (uintptr_t)teb >= 0x2000u) teb = (uint8_t *)teb - 0x2000u;
#endif
        for (const out_slot &s : out_teb) {
            if (!tt_probe_poke_copy(s.ptr, &teb, sizeof teb)) { poked = false; break; }
            if (s.ret) { SIZE_T sz = sizeof teb; if (!tt_probe_poke_copy(s.ret, &sz, sizeof sz)) { poked = false; break; } }
        }
    }

    uint64_t peb = poked ? tt_spawn_peb(pi.hProcess, tt_linux_id(pi.dwProcessId)) : 0;
    if (poked) {
        memset(&ci, 0, sizeof ci);
        ci.Size = sizeof(PS_CREATE_INFO_);
        ci.State = PsCreateSuccess;
        ci.SuccessState.CurrentParameterFlags = pp.Flags;
        if (sii.Machine == 0x014Cu && peb <= 0xFFFFFFFFull) {
            ci.SuccessState.PebAddressWow64 = (ULONG)peb;
            ci.SuccessState.PebAddressNative = peb >= 0x1000u ? peb - 0x1000u : peb;
        } else {
            ci.SuccessState.PebAddressNative = peb;
        }
        if (!tt_probe_poke_copy(CreateInfo, &ci, sizeof ci) ||
            !tt_probe_poke_copy(ProcessHandle, &pi.hProcess, sizeof(HANDLE)) ||
            !tt_probe_poke_copy(ThreadHandle, &pi.hThread, sizeof(HANDLE)))
            poked = false;
    }
    if (!poked) {
        tt_spawn_terminate(pi.hProcess, 0);
        tt_handle_close_if(pi.hThread, thr_hold.get());
        tt_handle_close_if(pi.hProcess, proc_hold.get());
        return UP_ACCESS_VIOLATION;
    }
    TT_TRACE("NtCreateUserProcess: pid=%u tid=%u hproc=%p hthr=%p peb=%#llx\n",
             (unsigned)pi.dwProcessId, (unsigned)pi.dwThreadId, pi.hProcess, pi.hThread, (unsigned long long)peb);
    return UP_SUCCESS;
}

TT_EXPORTS("ntdll", spawn_jobs,
    TT_X(NtCreateJobObject), TT_X(NtOpenJobObject), TT_X(NtAssignProcessToJobObject), TT_X(NtIsProcessInJob),
    TT_X(NtSetInformationJobObject), TT_X(NtQueryInformationJobObject), TT_X(NtTerminateJobObject),
    TT_X(NtCreateUserProcess),
    { "ZwCreateJobObject", (void *)tt_NtCreateJobObject }, { "ZwOpenJobObject", (void *)tt_NtOpenJobObject },
    { "ZwAssignProcessToJobObject", (void *)tt_NtAssignProcessToJobObject }, { "ZwIsProcessInJob", (void *)tt_NtIsProcessInJob },
    { "ZwSetInformationJobObject", (void *)tt_NtSetInformationJobObject }, { "ZwQueryInformationJobObject", (void *)tt_NtQueryInformationJobObject },
    { "ZwTerminateJobObject", (void *)tt_NtTerminateJobObject },
    { "ZwCreateUserProcess", (void *)tt_NtCreateUserProcess })

TT_EXPORTS("kernel32", spawn,
    TT_X(CreateProcessW), TT_X(CreateProcessA), TT_X(GetExitCodeProcess),
    TT_X(CreateJobObjectW), TT_X(CreateJobObjectA), TT_X(OpenJobObjectW), TT_X(OpenJobObjectA), TT_X(AssignProcessToJobObject), TT_X(IsProcessInJob),
    TT_X(SetInformationJobObject), TT_X(QueryInformationJobObject), TT_X(TerminateJobObject))
