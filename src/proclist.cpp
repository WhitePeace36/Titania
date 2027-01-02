/*
 * The processes of a prefix: every Titania process records its Windows image path, parent, command line
 * and PEB in <prefix runtime dir>/procs/<pid>-<pid namespace>-<start time> (tt_prefix_run_dir: private to
 * the user at every level) and removes the file when it exits. Toolhelp snapshots, QueryFullProcessImageName
 * / GetModuleFileNameEx / NtQueryInformationProcess on other processes and WMI's Win32_Process read it (Wine
 * keeps this in wineserver). The name is the process's identity, the one the handle broker and window tables
 * use (tt_pidns_id, tt_proc_start): no two processes share a name, also not after pid reuse (a sandboxed run
 * reuses the same small pids) or across pid namespaces sharing the prefix (review 110 R4), so an entry of a
 * dead process can be removed by name without ever hitting a live one (R5). Entries of other namespaces
 * are neither used nor removed: their pids are not ours to check.
 * Next to it, <name>.t: the process's Windows threads and its handle count, kept up to date by the process itself
 * (tt_proc_page), so a snapshot of all processes reads neither /proc nor asks anybody; and its exit code (util/exit_code.h).
 */
#include "proclist.h"
#include "util/sd_tail.h"
#include "handle_table.h"
#include "util/clock_sync.h"
#include "util/exit_code.h"
#include "util/fd_io.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/readlink_str.h"
#include "util/readdir.h"
#include "util/filetime.h"
#include "util/host_clock.h"
#include "util/proc_id.h"
#include "util/runtime_exe.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <algorithm>
#include <new>
#include <unordered_map>

uint64_t tt_proc_start(pid_t pid);            /* hbroker.cpp */
bool tt_proc_alive(pid_t pid, uint64_t start);
bool tt_proc_ours(void);                      /* /proc shows this pid namespace */
uint64_t tt_pidns_id(void);
bool tt_other_runtime_candidates(char cand[4][PATH_MAX]);   /* process.cpp */
DWORD tt_services_host_parent(void);          /* services.cpp */

static std::string *proc_path_str;
static std::string *proc_empty_str;
static int proc_dir_fd = -1;
static pthread_once_t proc_once = PTHREAD_ONCE_INIT;
static void find_proc_dir(void)
{
    alignas(std::string) static unsigned char empty_buf[sizeof(std::string)];
    proc_empty_str = new (empty_buf) std::string();
    const char *base = tt_prefix_run_dir();
    if (!base || !*base) return;
    size_t blen = strlen(base), need = 0;
    if (!tt::checked_add(blen, (size_t)6u, &need)) return;
    std::string p;
    if (!tt::try_str_reserve(p, need)) return;
    p.assign(base, blen);
    p.append("/procs", 6);
    if (!tt_private_dir(p.c_str())) {
        tt_log("titania: %s is not a private directory of this user: no process list\n", p.c_str());
        return;
    }
    proc_path_str = new (std::nothrow) std::string(std::move(p));
    if (proc_path_str) proc_dir_fd = tt_open_eintr(proc_path_str->c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
}
static const char *proc_dir_cstr(void)
{
    pthread_once(&proc_once, find_proc_dir);
    return proc_path_str ? proc_path_str->c_str() : "";
}
static const std::string &proc_dir(void)
{
    pthread_once(&proc_once, find_proc_dir);
    return proc_path_str ? *proc_path_str : *proc_empty_str;
}
static int format_entry_name(char *b, size_t cap, DWORD pid, uint64_t ns, uint64_t start)
{
    return snprintf(b, cap, "%u-%llx-%llx", (unsigned)pid, (unsigned long long)ns, (unsigned long long)start);
}
static std::string entry_name(DWORD pid, uint64_t ns, uint64_t start)
{
    char b[80];
    format_entry_name(b, sizeof b, pid, ns, start);
    return b;
}
/* the entry of the process that has pid now ("" when there is none or no directory) */
static std::string entry_file(DWORD pid)
{
    const std::string &d = proc_dir();
    uint64_t start = pid ? tt_proc_start((pid_t)pid) : 0;
    return d.empty() || !start ? std::string() : d + "/" + entry_name(pid, tt_pidns_id(), start);
}

/* ------------------------------------------------------------------ threads and handles of a process
 * One writer, any number of readers without a lock; thread ids in no order, 0: a free slot.
 * Threads beyond the 4092 inline slots spill dynamically into <entry>.t2 (SDS_EXTRA_TIDS) with no cap. */
struct tt_proc_page {
    uint32_t magic, top;   /* top: tids[top] and later were never used */
    tt_exit_code exit;
    uint32_t tids[4092];
    tt_handle_table table;
    tt_open_handles open[TT_HANDLE_STRIPES];
    /* the last threads that ended, id | exit code << 32: who has a handle to one finds its code here when we have ended too */
    uint64_t ended[63];
    uint32_t nended, by_job;   /* by_job: tt_exit_by_job */
    /* who has a handle to a thread sleeps on it: it changes when a thread has ended. Bit 0: somebody sleeps; bit 1: this process tells
     * of its threads. An older Titania's does not, its page reads as 0 here (bug: a wait for its thread did not return) */
    uint32_t watch;
    uint32_t sds;     /* SDS_*: a descriptor lies behind the page (0: an older runtime's, or none) */
    uint32_t base_prio;   /* Windows process BasePriority (1..31; 0: default 8 / older runtime) */
    const uint32_t *end() const { uint32_t n = __atomic_load_n(&top, __ATOMIC_ACQUIRE); return tids + (n < 4092 ? n : 4092); }   /* (another process writes it) */
    uint32_t handles() const { uint32_t n = 0; for (const tt_open_handles &o : open) n += __atomic_load_n(&o.n, __ATOMIC_RELAXED); return n; }
};
static_assert(sizeof(tt_proc_page) == 21184 && offsetof(tt_proc_page, exit) == 8 && offsetof(tt_proc_page, table) == 16384 && offsetof(tt_proc_page, open) == 16512 && offsetof(tt_proc_page, ended) == 20608,
              "one layout for 32- and 64-bit processes; a page without `ended` or without `watch` (an older runtime's) reads as zeros up to the end of its last 4 KiB");
static_assert(offsetof(tt_proc_page, nended) == 21112 && offsetof(tt_proc_page, by_job) == 21116 && offsetof(tt_proc_page, watch) == 21120 && offsetof(tt_proc_page, sds) == 21124 && offsetof(tt_proc_page, base_prio) == 21128,
              "one word for each: by_job is read with pread, also from pages of 21120 bytes");
static const uint32_t PAGE_MAGIC = 0x32545054;   /* "TPT2" */
static tt_proc_page first_page;                  /* until the process has registered */
static tt_proc_page *own_page = &first_page;     /* (atomic) */

/* Behind the page: the descriptor of the process, then one place for each of tids[], each as util/sd_tail.h has it. The file
 * has holes: only what is written takes memory. Most processes have none: one look at `sds` says so */
constexpr uint32_t SDS_PROCESS = 1, SDS_THREADS = 2, SDS_EXTRA_TIDS = 4;
constexpr uint32_t EXTRA_TIDS_MAGIC = 0x32544554u; /* "TET2" */
constexpr off_t SDS_OFF = 24576, SDS_STEP = 0x41000;
static_assert((size_t)SDS_OFF >= sizeof(tt_proc_page) && (size_t)SDS_STEP >= sizeof(tt_sd_tail_at) + 2 * TT_SD_MAX);

static pthread_mutex_t extra_tids_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<uint32_t> own_extra_tids;
static std::unordered_map<const tt_proc_page *, std::pair<DWORD, uint64_t>> mapped_page_ids;

static uint64_t own_proc_start(void)
{
    static uint64_t cached = 0;
    uint64_t v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(v != 0, 1)) return v;
    v = tt_proc_start(getpid());
    if (v) __atomic_store_n(&cached, v, __ATOMIC_RELEASE);
    return v;
}
static long proc_clk_tck(void)
{
    static long cached = 0;
    long v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(v != 0, 1)) return v;
    v = sysconf(_SC_CLK_TCK);
    if (v > 0) __atomic_store_n(&cached, v, __ATOMIC_RELEASE);
    return v;
}
static std::string extra_tids_path(DWORD pid, uint64_t start)
{
    if (!start) { pid = (DWORD)getpid(); start = own_proc_start(); }
    const std::string &d = proc_dir();
    if (d.empty() || !start) return {};
    return d + "/" + entry_name(pid, tt_pidns_id(), start) + ".t2";
}

static void sync_own_extra_tids_locked(tt_proc_page *p)
{
    tt::KeepErrno keep_errno;
    if (p == &first_page) return;
    std::string path = extra_tids_path(0, 0);
    if (path.empty()) return;
    if (own_extra_tids.empty()) {
        unlink(path.c_str());
        __atomic_fetch_and(&p->sds, ~SDS_EXTRA_TIDS, __ATOMIC_RELEASE);
        return;
    }
    std::vector<uint32_t> buf;
    size_t total_elems = 0;
    if (__builtin_add_overflow(own_extra_tids.size(), (size_t)2, &total_elems) ||
        !tt::try_vec_grow(buf, total_elems))
        return;
    buf.push_back(EXTRA_TIDS_MAGIC);
    buf.push_back((uint32_t)own_extra_tids.size());
    buf.insert(buf.end(), own_extra_tids.begin(), own_extra_tids.end());
    if (tt_write_file_atomic(path.c_str(), buf.data(), buf.size() * sizeof(uint32_t), 0600, false))
        __atomic_fetch_or(&p->sds, SDS_EXTRA_TIDS, __ATOMIC_RELEASE);
}

static void extra_tids_add(tt_proc_page *p, uint32_t tid)
{
    tt::SysvScopedLock lk(extra_tids_lock);
    for (uint32_t t : own_extra_tids) if (t == tid) return;
    if (!tt::try_vec_grow(own_extra_tids, own_extra_tids.size() + 1u)) return;
    own_extra_tids.push_back(tid);
    __atomic_fetch_or(&p->sds, SDS_EXTRA_TIDS, __ATOMIC_RELEASE);
    sync_own_extra_tids_locked(p);
}

static void extra_tids_remove(tt_proc_page *p, uint32_t tid)
{
    tt::SysvScopedLock lk(extra_tids_lock);
    for (size_t i = 0; i < own_extra_tids.size(); i++) {
        if (own_extra_tids[i] == tid) {
            own_extra_tids[i] = own_extra_tids.back();
            own_extra_tids.pop_back();
            if (own_extra_tids.empty()) __atomic_fetch_and(&p->sds, ~SDS_EXTRA_TIDS, __ATOMIC_RELEASE);
            sync_own_extra_tids_locked(p);
            return;
        }
    }
}

static void read_extra_tids(DWORD pid, uint64_t start, const tt_proc_page *pg, std::vector<DWORD> &out)
{
    tt::KeepErrno keep_errno;
    if (!(__atomic_load_n(&pg->sds, __ATOMIC_ACQUIRE) & SDS_EXTRA_TIDS)) return;
    if (pg == __atomic_load_n(&own_page, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock lk(extra_tids_lock);
        if (tt::try_vec_grow(out, out.size() + own_extra_tids.size())) {
            for (uint32_t t : own_extra_tids) if (t) out.push_back(t);
        }
        return;
    }
    if (!pid || !start) return;
    std::string path = extra_tids_path(pid, start);
    if (path.empty()) return;
    int fd = -1;
    do { fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    struct stat st = {};
    uint32_t hdr[2] = {};
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= (off_t)sizeof hdr &&
        tt_pread_all(fd, hdr, sizeof hdr, 0) && hdr[0] == EXTRA_TIDS_MAGIC && hdr[1] > 0) {
        size_t bytes = 0;
        if (tt::checked_mul((size_t)hdr[1], sizeof(uint32_t), &bytes) &&
            (uint64_t)sizeof(hdr) + (uint64_t)bytes <= (uint64_t)st.st_size) {
            std::vector<uint32_t> tmp;
            if (tt::try_vec_grow(tmp, hdr[1])) {
                tmp.resize(hdr[1]);
                if (tt_pread_all(fd, tmp.data(), bytes, sizeof hdr) &&
                    tt::try_vec_grow(out, out.size() + tmp.size())) {
                    for (uint32_t t : tmp) if (t) out.push_back(t);
                }
            }
        }
    }
    close(fd);
}

static bool extra_tids_has(DWORD pid, uint64_t start, const tt_proc_page *pg, uint32_t tid)
{
    if (!(__atomic_load_n(&pg->sds, __ATOMIC_ACQUIRE) & SDS_EXTRA_TIDS)) return false;
    if (pg == __atomic_load_n(&own_page, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock lk(extra_tids_lock);
        for (uint32_t t : own_extra_tids) if (t == tid) return true;
        return false;
    }
    if (!pid || !start) return false;
    std::vector<DWORD> extra;
    read_extra_tids(pid, start, pg, extra);
    for (DWORD t : extra) if (t == tid) return true;
    return false;
}

static bool extra_tids_has_page(const tt_proc_page *pg, uint32_t tid)
{
    if (!(__atomic_load_n(&pg->sds, __ATOMIC_ACQUIRE) & SDS_EXTRA_TIDS)) return false;
    DWORD pid = 0;
    uint64_t start = 0;
    {
        tt::SysvScopedLock lk(extra_tids_lock);
        if (pg == __atomic_load_n(&own_page, __ATOMIC_ACQUIRE)) {
            for (uint32_t t : own_extra_tids) if (t == tid) return true;
            return false;
        }
        auto it = mapped_page_ids.find(pg);
        if (it == mapped_page_ids.end()) return false;
        pid = it->second.first;
        start = it->second.second;
    }
    return extra_tids_has(pid, start, pg, tid);
}

static bool page_has(const tt_proc_page *p, uint32_t tid);
static int page_file(DWORD pid, uint64_t start);
/* Cold path once any thread in this process has a custom SD: serialize slot selection and clear any stale behind-page SD
 * BEFORE CAS-publishing tid, so concurrent OpenThread/NtGetNextThread never sees a dead thread's SD in a reused slot */
static pthread_mutex_t tid_sd_lock = PTHREAD_MUTEX_INITIALIZER;
static __attribute__((noinline, cold)) void page_add_clear_sd(tt_proc_page *p, uint32_t tid)
{
    tt::KeepErrno keep_errno;
    tt::SysvScopedLock lk(tid_sd_lock);
    if (page_has(p, tid) || extra_tids_has(0, 0, p, tid)) return;
    const int fd = p == &first_page ? -1 : page_file(0, 0);
    bool placed = false;
    for (uint32_t i = 0; i < 4092; i++) {
        if (__atomic_load_n(&p->tids[i], __ATOMIC_ACQUIRE)) continue;
        if (fd >= 0) tt_sd_tail_put(fd, SDS_OFF + (off_t)(i + 1) * SDS_STEP, {});
        uint32_t none = 0;
        if (!__atomic_compare_exchange_n(&p->tids[i], &none, tid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
        uint32_t top = __atomic_load_n(&p->top, __ATOMIC_RELAXED);
        while (top <= i && !__atomic_compare_exchange_n(&p->top, &top, i + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) { }
        placed = true;
        break;
    }
    if (fd >= 0) close(fd);
    if (!placed) extra_tids_add(p, tid);
}
static void page_add(tt_proc_page *p, uint32_t tid)
{
    for (uint32_t i = 0; i < 4092; i++) {
        if (__atomic_load_n(&p->tids[i], __ATOMIC_ACQUIRE)) continue;
        if (__builtin_expect(__atomic_load_n(&p->sds, __ATOMIC_ACQUIRE) & SDS_THREADS, 0)) { page_add_clear_sd(p, tid); return; }
        uint32_t none = 0, top = __atomic_load_n(&p->top, __ATOMIC_RELAXED);
        if (!__atomic_compare_exchange_n(&p->tids[i], &none, tid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
        while (top <= i && !__atomic_compare_exchange_n(&p->top, &top, i + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) { }
        return;
    }
    extra_tids_add(p, tid);
}
static bool page_has(const tt_proc_page *p, uint32_t tid)
{
    for (const uint32_t *t = p->tids, *end = p->end(); t < end; t++) if (__atomic_load_n(t, __ATOMIC_ACQUIRE) == tid) return true;
    return false;
}
/* the watchers in other processes look again; one load while there is none */
static void page_told(tt_proc_page *p)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* (what they look for is stored before `watch` is read; tt_proclist_watch: the other way round) */
    uint32_t w = __atomic_load_n(&p->watch, __ATOMIC_RELAXED);
    while ((w & 1u) && !__atomic_compare_exchange_n(&p->watch, &w, w + 3u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) { }   /* bit 0 off, bit 1 as it is, the rest counts */
    if (!(w & 1u)) return;
    syscall(SYS_futex, &p->watch, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
}
static tt_proc_page *page_of(const tt_exit_ref &exit) { return exit ? (tt_proc_page *)((char *)exit.get() - offsetof(tt_proc_page, exit)) : __atomic_load_n(&own_page, __ATOMIC_ACQUIRE); }
static off_t sd_at(const tt_proc_page *p, uint32_t tid)
{
    if (!tid) return SDS_OFF;
    for (const uint32_t *t = p->tids, *end = p->end(); t < end; t++) if (__atomic_load_n(t, __ATOMIC_ACQUIRE) == tid) return SDS_OFF + (t - p->tids + 1) * SDS_STEP;
    return 0;
}
static int page_file(DWORD pid, uint64_t start)
{
    if (!start) { pid = (DWORD)getpid(); start = own_proc_start(); }
    const std::string &d = proc_dir();
    if (d.empty() || !start) { errno = ENOENT; return -1; }
    int fd = tt_open_eintr((d + "/" + entry_name(pid, tt_pidns_id(), start) + ".t").c_str(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) { int e = errno; close(fd); errno = e; return -1; }
    if (!S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return -1; }
    return fd;
}
/* a Windows thread of ours starts; is on its way out (no list shows it any more); has ended: its handles are signalled, here and in
 * other processes. No lock, no allocation: an ending thread may be a stopped one */
void tt_proclist_thread_add(DWORD tid)
{
    if (!tid) return;
    tt_proc_page *p = __atomic_load_n(&own_page, __ATOMIC_ACQUIRE);
    if (page_has(p, tid) || extra_tids_has(0, 0, p, tid)) return;   /* already added early (e.g. main thread SD before parent wakes) */
    if (__builtin_expect(__atomic_load_n(&p->sds, __ATOMIC_ACQUIRE) & SDS_THREADS, 0)) { page_add_clear_sd(p, tid); return; }
    page_add(p, tid);
}
void tt_proclist_thread_remove(DWORD tid)
{
    if (!tid) return;
    tt_proc_page *p = __atomic_load_n(&own_page, __ATOMIC_ACQUIRE);
    const uint32_t *end = p->end();
    for (uint32_t *slot = p->tids; slot < end; slot++) {
        uint32_t t = tid;
        if (__atomic_load_n(slot, __ATOMIC_RELAXED) == tid) __atomic_compare_exchange_n(slot, &t, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
    if (__builtin_expect(__atomic_load_n(&p->sds, __ATOMIC_ACQUIRE) & SDS_EXTRA_TIDS, 0))
        extra_tids_remove(p, tid);
}
void tt_proclist_thread_ended(DWORD tid, DWORD code)
{
    if (!tid) return;
    tt_proc_page *p = __atomic_load_n(&own_page, __ATOMIC_ACQUIRE);
    __atomic_store_n(&p->ended[__atomic_fetch_add(&p->nended, 1u, __ATOMIC_RELAXED) % 63], tid | (uint64_t)code << 32, __ATOMIC_RELEASE);
    if (__atomic_load_n(&p->watch, __ATOMIC_RELAXED) & 2u) page_told(p);
}
uint32_t tt_proclist_watch(const tt_exit_ref &exit) { return __atomic_fetch_or(&page_of(exit)->watch, 1u, __ATOMIC_SEQ_CST) | 1u; }
void tt_proclist_watch_wait(const tt_exit_ref &exit, uint32_t seen, const struct timespec *limit) { tt::KeepErrno keep_errno; syscall(SYS_futex, &page_of(exit)->watch, FUTEX_WAIT, seen, limit, NULL, 0); }
void tt_proclist_watch_wake(const tt_exit_ref &exit) { page_told(page_of(exit)); }
bool tt_proclist_thread_runs(const tt_exit_ref &exit, DWORD tid)
{
    const tt_proc_page *p = page_of(exit);
    return page_has(p, tid) || extra_tids_has_page(p, tid);
}
bool tt_proclist_ended_thread(const tt_exit_ref &exit, DWORD tid, DWORD *code)
{
    if (!exit || !tid) return false;
    const tt_proc_page *p = page_of(exit);
    if (page_has(p, tid) || extra_tids_has_page(p, tid)) return false;   /* (a new thread with that id) */
    for (uint32_t i = 0, n = __atomic_load_n(&p->nended, __ATOMIC_ACQUIRE); i < 63; i++) {   /* the newest first: ids come again */
        const uint64_t e = __atomic_load_n(&p->ended[(n - 1 - i) % 63], __ATOMIC_ACQUIRE);
        if ((uint32_t)e == tid) { *code = (DWORD)(e >> 32); return true; }
    }
    return false;
}
bool tt_proclist_sd_get(const tt_exit_ref &page, DWORD pid, uint64_t start, DWORD tid, std::vector<uint8_t> *out)
{
    tt::KeepErrno keep_errno;
    const tt_proc_page *p = page_of(page);
    if (!(__atomic_load_n(&p->sds, __ATOMIC_ACQUIRE) & (tid ? SDS_THREADS : SDS_PROCESS))) return false;
    const off_t at = sd_at(p, tid);
    if (!at) return false;
    const int fd = page_file(pid, page ? start : 0);
    if (fd < 0) {
        if (errno == ENOENT) return false;   /* it has ended */
        out->assign(TT_SD_NOBODY.sd, TT_SD_NOBODY.sd + TT_SD_NOBODY.n);   /* (as tt_sd_tail_get: there is one that cannot be read) */
        return true;
    }
    const bool r = tt_sd_tail_get(fd, at, out);
    close(fd);
    return r;
}
int tt_proclist_sd_put(const tt_exit_ref &page, DWORD pid, uint64_t start, DWORD tid, const std::vector<uint8_t> &sd)
{
    tt::KeepErrno keep_errno;
    tt_proc_page *p = page_of(page);
    if (p == &first_page) return 0;
    const off_t at = sd_at(p, tid);
    if (!at) return 0;
    const int fd = page_file(pid, page ? start : 0);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    const bool ok = tt_sd_tail_put(fd, at, sd);
    close(fd);
    if (ok && !sd.empty()) __atomic_fetch_or(&p->sds, tid ? SDS_THREADS : SDS_PROCESS, __ATOMIC_RELEASE);
    return ok ? 0 : -1;
}
extern bool tt_test_hooks;   /* loader_builtin.cpp: TITANIA_TEST_HOOKS=1 */
/* the handles of this process, for others; once it has those it inherited (bug: for them it had none in its first moments) */
void tt_proclist_handles_ready(void)
{
    tt_proc_page *p = __atomic_load_n(&own_page, __ATOMIC_ACQUIRE);
    if (p == &first_page || p->table.ptr) return;
    if (__builtin_expect(tt_test_hooks, 0) && tt_spawn_info) if (const char *ms = getenv("TITANIA_TEST_HANDLES_DELAY")) usleep(atoi(ms) * 1000u);   /* a child that is slow to start */
    tt_handle_table t;
    tt_handles_publish(&t, p->open);
    const uint16_t ptr = t.ptr;
    t.ptr = 0;
    p->table = t;
    __atomic_store_n(&p->table.ptr, ptr, __ATOMIC_RELEASE);   /* last: 0 is "not yet" */
}
bool tt_proclist_own_handle_table(tt_handle_table *out)
{
    const tt_proc_page *p = __atomic_load_n(&own_page, __ATOMIC_ACQUIRE);
    if (!__atomic_load_n(&p->table.ptr, __ATOMIC_ACQUIRE)) return false;
    *out = p->table;
    return true;
}
static void *proclist_mmap(void *a, size_t n, int p, int f, int fd, off_t o)
{
#ifdef __x86_64__
    extern bool tt_anticheat_eos_game(void);
    if (tt_anticheat_eos_game()) return (void *)syscall(SYS_mmap, a, n, p, f, fd, o);
#endif
    return mmap(a, n, p, f, fd, o);
}
static void publish_page(const std::string &f)
{
    std::string path = f + ".t";
    unlink(path.c_str());
    int fd = tt_open_eintr(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    void *m = fd >= 0 && tt_fd_fill(fd, sizeof(tt_proc_page)) ? proclist_mmap(NULL, sizeof(tt_proc_page), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    if (m == MAP_FAILED) TT_TRACE("process list: %s: %s\n", path.c_str(), strerror(errno));
    if (fd >= 0) close(fd);
    if (m == MAP_FAILED) { if (fd >= 0) unlink(path.c_str()); return; }
    tt_proc_page *p = (tt_proc_page *)m;
    for (uint32_t t : first_page.tids) if (t) page_add(p, t);
    p->exit.code = 1;
    p->watch = __builtin_expect(tt_test_hooks, 0) && getenv("TITANIA_TEST_OLD_PAGE") ? 0 : 2;
    p->base_prio = __atomic_load_n(&first_page.base_prio, __ATOMIC_ACQUIRE);
    __atomic_store_n(&p->magic, PAGE_MAGIC, __ATOMIC_RELEASE);
    __atomic_store_n(&own_page, p, __ATOMIC_SEQ_CST);
    /* (a thread that came meanwhile; one that went meanwhile stays in the list: there is one thread this early) */
    for (uint32_t t : first_page.tids) if (t && !page_has(p, t)) page_add(p, t);
    {
        tt::SysvScopedLock lk(extra_tids_lock);
        if (!own_extra_tids.empty()) {
            __atomic_fetch_or(&p->sds, SDS_EXTRA_TIDS, __ATOMIC_RELEASE);
            sync_own_extra_tids_locked(p);
        }
    }
}

bool tt_own_exit_claim(uint32_t code)
{
    tt_exit_code *own = &__atomic_load_n(&own_page, __ATOMIC_ACQUIRE)->exit;
    const bool first = tt_exit_claim(own, code);
    if (!first) tt_exit_read(own, &code);   /* (a TerminateProcess of another process: our creator hears its code) */
    return (!tt_spawn_info || tt_spawn_claim_exit(tt_spawn_info, code)) && first;
}

void tt_own_exit_by_job(void)
{
    tt_exit_code *own = &__atomic_load_n(&own_page, __ATOMIC_ACQUIRE)->exit, runs = { 1, 0 }, by_job = { 0, 0 };
    __atomic_compare_exchange(own, &runs, &by_job, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);   /* (as one: not over a code that is being written) */
}

void tt_exit_by_job(const tt_exit_ref &exit)
{
    tt_proc_page *p = exit ? (tt_proc_page *)((char *)exit.get() - offsetof(tt_proc_page, exit)) : __atomic_load_n(&own_page, __ATOMIC_ACQUIRE);
    __atomic_store_n(&p->by_job, 1u, __ATOMIC_RELEASE);
}
int tt_own_page_fd(void)
{
    const std::string f = entry_file((DWORD)getpid());
    return f.empty() ? -1 : tt_open_regular_ro((f + ".t").c_str(), nullptr, true);   /* (as map_page) */
}
bool tt_page_by_job(int fd, uint32_t *code)
{
    tt_exit_code e;
    uint32_t by_job;
    if (!tt_pread_all(fd, &e, sizeof e, offsetof(tt_proc_page, exit)) || !tt_pread_all(fd, &by_job, sizeof by_job, offsetof(tt_proc_page, by_job))) return false;
    if (!by_job && (e.state || e.code)) return false;   /* (no code and no word: by the last handle, tt_own_exit_by_job) */
    *code = e.state == 1 ? e.code : 0;
    return true;
}

/* before the process's id is told (process.cpp): who opens it finds the page */
void tt_proclist_publish(void)
{
    const std::string f = entry_file((DWORD)getpid());
    if (!f.empty() && __atomic_load_n(&own_page, __ATOMIC_ACQUIRE) == &first_page) publish_page(f);
}

/* the boot's wall-clock time in whole seconds (/proc/stat btime): the same for every process, before every process */
static uint64_t host_boot_ft(void)
{
    static uint64_t cached = 0;
    uint64_t boot = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(boot != 0, 1)) return boot;
    tt::KeepErrno keep_errno;
    unsigned long long bt = 0;
    std::string line;
    FILE *f = fopen("/proc/stat", "re");
    while (f && tt_getline_str(f, line) && sscanf(line.c_str(), "btime %llu", &bt) != 1) {}
    if (f) fclose(f);
    boot = bt ? tt_unix_sec_to_ft100((int64_t)bt) : tt_boot_filetime_100ns();   /* (no /proc/stat: single cached boot FILETIME without dual-clock jitter) */
    if (boot) __atomic_store_n(&cached, boot, __ATOMIC_RELEASE);
    return boot;
}
/* a process's creation time (FILETIME): as its creator took it (spawn.cpp), else its start in /proc after the boot (bugs:
 * btime's whole seconds made it up to 1 s early, before a clock read that preceded CreateProcess: sweep119 273; other
 * processes were made "now" at every query, after their own children); without a /proc of the namespace the time it is
 * asked (an entry keeps it) */
static uint64_t creation_time(pid_t pid)
{
    tt::KeepErrno keep_errno;
    extern uint64_t tt_spawn_created_ft(DWORD pid);
    if (uint64_t c = tt_spawn_created_ft((DWORD)pid)) return c;
    const long hz = proc_clk_tck();
    uint64_t boot = tt_boot_filetime_100ns();
    uint64_t start = tt_proc_ours() ? tt_proc_start(pid) : 0;   /* clock ticks since boot, + 2 */
    if (start >= 2 && hz > 0) return boot + (start - 2) / (uint64_t)hz * 10000000ull + (start - 2) % (uint64_t)hz * 10000000ull / (uint64_t)hz;
    return tt_now_ft100();
}
static bool read_entry(DWORD pid, uint64_t start, tt_procinfo &out, int *err = nullptr);
/* Lazy-spawned session-0 service hosts (svchost.exe) must appear older than user-session processes, as on Windows. */
static uint64_t session0_create_time(uint64_t actual_ft)
{
    uint64_t earliest = 0;
    for (const tt_procinfo &p : tt_proclist()) {
        if (p.session != 0 && p.create_time && (!earliest || p.create_time < earliest))
            earliest = p.create_time;
    }
    if (!tt_session0) {
        uint64_t self_ft = creation_time(getpid());
        if (self_ft && (!earliest || self_ft < earliest)) earliest = self_ft;
    }
    if (!earliest) return actual_ft;
    uint64_t boot = host_boot_ft();
    constexpr uint64_t pre_game = 5ull * 10000000ull;   /* 5 seconds before earliest user-session process */
    uint64_t target = earliest > boot + pre_game ? earliest - pre_game : boot;
    return actual_ft < target ? actual_ft : target;
}
static uint64_t own_created_time(bool host)   /* host: a session-0 service host (no CreateProcess parent) */
{
    uint64_t raw = creation_time(getpid());
    if (host) {
        uint64_t start = tt_proc_start(getpid());
        tt_procinfo prev;
        if (start && read_entry((DWORD)getpid(), start, prev) && prev.session == 0 &&
            prev.create_time && prev.create_time <= raw)
            return prev.create_time;
        return session0_create_time(raw);
    }
    return raw;
}

/* ------------------------------------------------------------------ the entries */
/* The fields, the command line last: it may contain anything (bug: a line break in it started a line of its own, which
 * could name another image) */
static bool write_entry(const std::string &f, const char *suffix, const tt_procinfo &p, bool replace)
{
    tt::KeepErrno keep_errno;
    std::string data = "parent=" + std::to_string(p.ppid) + "\npeb=" + std::to_string(p.peb) + "\nsession=" + std::to_string(p.session) +
                       "\ntid=" + std::to_string(p.main_tid) + "\nwow64=" + std::to_string(p.wow64) + "\ncreated=" + std::to_string(p.create_time) + "\nimage=" + p.image + "\ncmd=" + p.cmd;
    std::string tmp = f + suffix;   /* only ever ours: the name is the process's identity, the suffix says who writes it */
    unlink(tmp.c_str());
    int fd = tt_open_eintr(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    const bool created = fd >= 0;
    bool ok = created && tt_fd_fill(fd, data.size());   /* (a write alone may take a huge page) */
    if (ok) ok = tt_write_all_fd(fd, data.data(), data.size());
    if (created && close(fd) != 0) ok = false;
    bool renamed = ok && !(replace ? rename(tmp.c_str(), f.c_str()) : renameat2(AT_FDCWD, tmp.c_str(), AT_FDCWD, f.c_str(), RENAME_NOREPLACE));
    if (!renamed) {
        bool there = ok && errno == EEXIST;   /* (no replacing: the child was faster) */
        if (!there) TT_TRACE("process list: %s: %s: other processes do not see pid %u\n", f.c_str(), strerror(errno), (unsigned)p.pid);
        if (created) unlink(tmp.c_str());
    }
    return renamed;
}
static std::string one_line(char *s)   /* takes s (malloc'd, may be NULL) */
{
    std::string r = s ? s : "";
    free(s);
    for (char &c : r) if (c == '\r' || c == '\n') c = ' ';
    return r;
}
/* an image's path as Windows names it (its full-path rules fold doubled separators; a UNC or device path's leading \\
 * stays). Bug: Steam's ".../AION2//Aion2/..." was listed as "AION2\\Aion2" in Win32_Process.ExecutablePath */
static std::string image_path(char *s)
{
    std::string r = one_line(s);
    size_t w = std::min<size_t>(r.size(), 2);
    for (size_t i = w; i < r.size(); i++) if (r[i] != '\\' || r[w - 1] != '\\') r[w++] = r[i];
    r.resize(w);
    return r;
}
/* our parent as the list shows it: a service host the SCM started names services.exe (services.cpp), as on Windows */
static DWORD own_parent(void)
{
    DWORD pp = tt_parent_pid();
    return pp || !tt_session0 ? pp : tt_services_host_parent();
}
static uint64_t own_create_time(void)
{
    static uint64_t cached = 0;
    uint64_t v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(v != 0, 1)) return v;
    uint64_t fresh = own_created_time(tt_session_id() == 0 && !tt_parent_pid());
    if (!fresh) return 0;
    if (__atomic_compare_exchange_n(&cached, &v, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return fresh;
    return v;
}
static DWORD live_peb_session_id(void)
{
    uint8_t *peb = tt_current_peb();
    uint32_t sid = tt_session_id();
    if (peb) (void)tt_peek_u32(peb + PEB_SessionId, &sid);
    return sid;
}
/* this process as the list shows it */
static tt_procinfo own_info(void)
{
    static uint64_t ppid_cached = 0;
    uint64_t pv = __atomic_load_n(&ppid_cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!pv, 0)) {
        uint64_t fresh = (uint64_t)own_parent() | (1ull << 32);
        if (__atomic_compare_exchange_n(&ppid_cached, &pv, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            pv = fresh;
    }
    const DWORD ppid = (DWORD)pv;
    tt_procinfo p{ tt_self_pid(), ppid, "", "" };
    if (tt_main_module && tt_main_module->win_path) p.image = image_path(tt_w2u(tt_main_module->win_path, -1));
    p.peb = (uint64_t)(uintptr_t)tt_peb;
    p.session = live_peb_session_id();
    p.wow64 = TT_64 ? 1 : 2;
    p.create_time = own_create_time();
    return p;
}
static int own_registered;
static bool has_entry(DWORD pid);
/* Early own entry on TID == PID right after PR_SET_PTRACER + tt_init_environment(), before tt_load_exe():
 * lets EOS/EAC bootstrapper (via /tmp/eac_wine_pid_*) OpenProcess + QueryFullProcessImageName immediately
 * while tt_load_exe() runs; peb stays 0 so peers never cache or read an unpopulated PEB before tt_proclist_register()
 * atomically replaces this entry once tt_main_module is loaded. */
void tt_proclist_register_early(const char *unix_exe, const WCHAR *cmdline, DWORD main_tid)
{
    tt::KeepErrno keep_errno;
    if (!unix_exe || !*unix_exe) return;
    std::string f = entry_file((DWORD)getpid());
    if (f.empty()) return;
    tt_proclist_publish();
    tt_proclist_handles_ready();
    DWORD ppid = 0;
    if (tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_PARENT_ATTR)) ppid = tt_spawn_info->attr_ppid;
    else if (tt_spawn_info && tt_spawn_info->parent_pid) ppid = tt_spawn_info->parent_pid;
    else if (!tt_session0 && !getenv("TITANIA_SERVICE_LOCKFD")) {
        DWORD pp = (DWORD)getppid();
        if (pp && has_entry(pp)) ppid = pp;
    }
    char real[PATH_MAX];
    const char *rp = realpath(unix_exe, real);
    char *wp = nullptr;
    if (unix_exe[0] == '/' && !strstr(unix_exe, "/..")) {
        wp = tt_unix_to_win(unix_exe);
        if (wp && !((wp[0] == 'C' || wp[0] == 'c') && wp[1] == ':')) { free(wp); wp = nullptr; }
    }
    if (!wp) wp = tt_unix_to_win(rp ? rp : unix_exe);
    tt_procinfo p{ tt_self_pid(), ppid, image_path(wp), one_line(cmdline ? tt_w2u(cmdline, -1) : nullptr) };
    if (p.image.empty()) return;
    p.peb = 0;
    p.main_tid = main_tid;
    p.session = live_peb_session_id();
    p.wow64 = TT_64 ? 1 : 2;
    p.create_time = creation_time(getpid());
    if (write_entry(f, ".tmp", p, true))
        __atomic_store_n(&own_registered, 1, __ATOMIC_RELEASE);
}
/* process start, once the main image is known */
void tt_proclist_register(void)
{
    if (!tt_main_module || !tt_main_module->win_path) return;
    std::string f = entry_file((DWORD)getpid());
    if (f.empty()) return;
    tt_proclist_publish();
    tt_proclist_handles_ready();
    tt_procinfo p = own_info();
    typedef WCHAR *(WINAPI *gcl_t)(void);
    static void *gcl_slot_ = nullptr;
    gcl_t gcl = (gcl_t)tt_cached_builtin(&gcl_slot_, "kernel32", "GetCommandLineW");
    p.cmd = one_line(gcl ? tt_w2u(gcl(), -1) : nullptr);
    if (write_entry(f, ".tmp", p, true))
        __atomic_store_n(&own_registered, 1, __ATOMIC_RELEASE);
}
/* CreateProcess, in the parent, before it returns: the child is a process of the list as soon as anybody can know its
 * id, as on Windows (bug, topic 581: until it had loaded its image and registered itself, another process could neither
 * list nor open it: a launcher's service opening the game it was just told about). The child's own entry replaces this
 * one; this one never replaces the child's. A child that never gets as far leaves an entry of a dead process, which the
 * next listing removes. */
void tt_proclist_register_child(pid_t pid, DWORD tid, const char *unix_exe, const WCHAR *cmdline, bool session0, DWORD parent)
{
    std::string f = entry_file((DWORD)pid);
    if (f.empty()) return;   /* (ended already, or no directory) */
    /* a service/shell host from spawn_service_host (tid 0) keeps the parent it names (services.exe, System, or 0 for none);
     * a session-0 child spawned from a user session has parent 0 (spawn.cpp tt_parent_pid) */
    bool host = session0 && (!tt_session0 || !tid);
    DWORD ppid = !tid ? parent : (host ? 0u : (parent ? parent : (DWORD)getpid()));
    tt_procinfo p{ (DWORD)pid, ppid, image_path(tt_unix_to_win(unix_exe)), one_line(cmdline ? tt_w2u(cmdline, -1) : nullptr) };
    p.main_tid = tid;
    p.session = session0 ? 0 : 1;
    uint64_t ct = creation_time(pid);
    p.create_time = host ? session0_create_time(ct) : ct;
    if (!p.image.empty()) write_entry(f, ".ptmp", p, false);
}
void tt_proclist_register_light_host(pid_t pid, const char *unix_exe, const WCHAR *cmdline, DWORD parent, uint64_t peb, uint32_t wow64)
{
    std::string f = entry_file((DWORD)pid);
    if (f.empty()) return;
    tt_procinfo p{ (DWORD)pid, parent, image_path(tt_unix_to_win(unix_exe)), one_line(cmdline ? tt_w2u(cmdline, -1) : nullptr) };
    p.peb = peb;
    p.session = 0;
    p.wow64 = wow64;
    p.create_time = session0_create_time(creation_time(pid));
    if (!p.image.empty()) write_entry(f, ".ptmp", p, false);
}
void tt_proclist_unregister(void)
{
    if (!tt_main_module && !__atomic_load_n(&own_registered, __ATOMIC_ACQUIRE)) return;
    std::string f = entry_file((DWORD)getpid());
    if (f.empty()) return;
    unlink(f.c_str());
    unlink((f + ".t").c_str());
    unlink((f + ".t2").c_str());
    unlink((f + ".t2.tmp").c_str());
    unlink((f + ".j").c_str());
    unlink((f + ".j.tmp").c_str());
}

/* the entry of the process that has pid now (start: its start time), read through no symlink */
static bool read_entry(DWORD pid, uint64_t start, tt_procinfo &out, int *err)
{
    tt::KeepErrno keep_errno;
    const std::string &d = proc_dir();
    if (d.empty()) return false;
    std::string path = d + "/" + entry_name(pid, tt_pidns_id(), start);
    std::string data;
    if (!tt_read_regular_file_buf(path.c_str(), data, SIZE_MAX, true)) {
        if (err) *err = errno;
        return false;
    }
    out = tt_procinfo{ pid, 0, "", "" };
    for (size_t at = 0; at < data.size(); ) {
        size_t nl = data.find('\n', at), eq = data.find('=', at);
        size_t end = nl == std::string::npos ? data.size() : nl;
        if (eq < end) {
            std::string k = data.substr(at, eq - at), v = data.substr(eq + 1, end - eq - 1);
            if (k == "parent") out.ppid = (DWORD)strtoul(v.c_str(), nullptr, 10);
            else if (k == "peb") out.peb = strtoull(v.c_str(), nullptr, 10);
            else if (k == "session") out.session = (DWORD)strtoul(v.c_str(), nullptr, 10);
            else if (k == "tid") out.main_tid = (DWORD)strtoul(v.c_str(), nullptr, 10);
            else if (k == "wow64") out.wow64 = (uint8_t)strtoul(v.c_str(), nullptr, 10);
            else if (k == "created") out.create_time = strtoull(v.c_str(), nullptr, 10);
            else if (k == "image") out.image = v;
            else if (k == "cmd") { out.cmd = data.substr(eq + 1); break; }   /* the last one */
        }
        at = end + 1;
    }
    return !out.image.empty();
}
/* A process that has registered itself never changes its entry: kept here, so that the calls programs poll (OpenProcess,
 * snapshots) only ask whether it still runs. */
namespace {
typedef std::shared_ptr<tt_proc_page> page_ref;   /* mapped */
struct member { uint64_t start; tt_procinfo info; page_ref page; };
std::unordered_map<DWORD, member> members;   /* members_lock */
std::unordered_map<DWORD, uint64_t> waited;   /* members_lock; id -> create_time: once for a handle table that did not come */
pthread_mutex_t members_lock = PTHREAD_MUTEX_INITIALIZER;

page_ref map_page(DWORD pid, uint64_t start, int *err = nullptr)
{
    tt::KeepErrno keep_errno;
    int fd = page_file(pid, start);
    if (fd < 0) { if (err) *err = errno; return nullptr; }
    struct stat st;
    void *m = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= (off_t)offsetof(tt_proc_page, ended) &&
              tt_fd_fill(fd, (size_t)std::min<off_t>(st.st_size, (off_t)sizeof(tt_proc_page)))
              ? proclist_mmap(NULL, sizeof(tt_proc_page), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;   /* (written: the exit code) */
    const int se = errno;
    close(fd);
    if (m == MAP_FAILED) { if (err) *err = se; return nullptr; }
    page_ref p = tt::try_wrap_shared<tt_proc_page>((tt_proc_page *)m, [](tt_proc_page *x) {
        { tt::SysvScopedLock lk(extra_tids_lock); mapped_page_ids.erase(x); }
        munmap(x, sizeof *x);
    });
    if (!p) { if (err) *err = ENOMEM; return nullptr; }
    if (__atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) != PAGE_MAGIC) return nullptr;
    bool mapped_ok = false;
    {
        tt::SysvScopedLock lk(extra_tids_lock);
        if (mapped_page_ids.find(p.get()) != mapped_page_ids.end() || tt::try_hash_insert_probe(mapped_page_ids)) {
            mapped_page_ids[p.get()] = { pid, start };
            mapped_ok = true;
        }
    }
    if (!mapped_ok) { if (err) *err = ENOMEM; return nullptr; }
    return p;
}
/* (members_lock held) the running process pid when it is kept */
member *kept(DWORD pid)
{
    auto it = members.find(pid);
    if (it == members.end()) return nullptr;
    if (tt_proc_alive((pid_t)pid, it->second.start)) return &it->second;
    members.erase(it);
    return nullptr;
}
tt_exit_ref exit_of(const page_ref &p) { return p ? tt_exit_ref(p, &p->exit) : nullptr; }
}
tt_exit_ref tt_proclist_exit_code(DWORD pid, uint64_t start) { return start ? exit_of(map_page(pid, start)) : nullptr; }
static bool live_member(DWORD pid, tt_procinfo &out, tt_exit_ref *exit = nullptr, int *err = nullptr)
{
    tt::KeepErrno keep_errno;
    tt::SysvScopedLock l(members_lock);
    if (member *m = kept(pid)) {
        out = m->info;
        if (pid == (DWORD)getpid()) out.session = live_peb_session_id();
        if (exit) *exit = exit_of(m->page);
        return true;
    }
    errno = 0;
    uint64_t start = pid ? tt_proc_start((pid_t)pid) : 0;
    if (!start) { if (err) *err = errno; return false; }
    if (!read_entry(pid, start, out, err)) return false;
    if (pid == (DWORD)getpid()) out.session = live_peb_session_id();
    /* (no peb: its parent wrote it, not final; no page: perhaps no descriptor was left just now) */
    page_ref pg = out.peb || exit ? map_page(pid, start, err) : nullptr;
    if (exit) *exit = exit_of(pg);
    if (pg && out.peb) {
        tt_procinfo copy = { out.pid, out.ppid, {}, {}, out.peb, out.session, out.main_tid,
                             out.wow64, out.host, out.kernel, out.create_time };
        if (tt::try_str_reserve(copy.image, out.image.size()) &&
            tt::try_str_reserve(copy.cmd, out.cmd.size())) {
            copy.image.assign(out.image);
            copy.cmd.assign(out.cmd);
            auto it = members.find(pid);
            if (it != members.end()) {
                it->second = { start, std::move(copy), std::move(pg) };
            } else if (tt::try_hash_insert_probe(members)) {
                members.emplace(pid, member{ start, std::move(copy), std::move(pg) });
            }
        }
    }
    return true;
}
/* f(page, start time) for the page of the running process pid, also of one that is still starting. false: there is none */
template <class F> static bool with_page(DWORD pid, F f, int *err = nullptr)
{
    tt::KeepErrno keep_errno;
    for (bool again = true;; again = false) {
        {
            tt::SysvScopedLock l(members_lock);
            if (const member *m = kept(pid)) { f(m->page.get(), m->start); return true; }
        }
        tt_procinfo pi;
        if (!again || !live_member(pid, pi, nullptr, err)) return false;
        if (pi.peb) {
            if (err && (*err == EMFILE || *err == ENFILE)) return false;
            continue;   /* (live_member keeps it now) */
        }
        errno = 0;
        const uint64_t start = tt_proc_start((pid_t)pid);
        if (!start) { if (err) *err = errno; return false; }
        const page_ref pg = map_page(pid, start, err);
        if (!pg) return false;
        f(pg.get(), start);
        return true;
    }
}
/* the running processes of the directory; clears away what dead ones left. false: it cannot be opened */
template <class F> static bool each_member(F f)
{
    tt::KeepErrno keep_errno;
    const std::string &d = proc_dir();
    DIR *dir = d.empty() ? nullptr : opendir(d.c_str());
    if (!dir) return false;
    uint64_t ns = tt_pidns_id();
    while (dirent *e = tt_readdir(dir)) {
        char *p; unsigned long pid = strtoul(e->d_name, &p, 10);
        if (e->d_name[0] < '1' || e->d_name[0] > '9' || *p != '-' || pid > 0x7FFFFFFF) continue;
        uint64_t ens = strtoull(p + 1, &p, 16), start;
        if (*p != '-' || ens != ns) continue;   /* (another namespace's) */
        start = strtoull(p + 1, &p, 16);
        char name[80];
        int nlen = format_entry_name(name, sizeof name, (DWORD)pid, ens, start);
        if (nlen <= 0 || (size_t)nlen != (size_t)(p - e->d_name) || memcmp(name, e->d_name, (size_t)nlen) || (*p && *p != '.')) continue;
        if (!tt_proc_alive((pid_t)pid, start)) {   /* a dead process's: its name is no other's */
            if (!strcmp(p, ".t") && !kill((pid_t)pid, 0)) continue;   /* (perhaps not reaped yet: its creator looks for the exit code there) */
            unlinkat(dirfd(dir), e->d_name, 0);
            continue;
        }
        if (!*p) f((DWORD)pid);   /* (else its page, or an entry being written) */
    }
    closedir(dir);
    return true;
}
std::vector<tt_procinfo> tt_proclist(void)
{
    tt::KeepErrno keep_errno;
    std::vector<tt_procinfo> r;
    tt_procinfo pi;
    bool oom = false;
    bool read = each_member([&](DWORD pid) {
        if (live_member(pid, pi)) { if (tt::try_vec_grow(r, r.size() + 1)) r.push_back(pi); else oom = true; }
    });
    tt::SysvScopedLock l(members_lock);
    if (!read) {   /* (no descriptor left: the ones that are kept) */
        const DWORD self = (DWORD)getpid();
        for (auto it = members.begin(); it != members.end(); ) {
            DWORD pid = (it++)->first;
            if (member *m = kept(pid)) {
                tt_procinfo cur = m->info;
                if (pid == self) cur.session = live_peb_session_id();
                if (!tt::try_vec_grow(r, r.size() + 1)) break;
                r.push_back(std::move(cur));
            }
        }
        return r;
    }
    if (oom) return r;   /* (a list short of live processes must not drop what is kept of them) */
    /* what is kept of processes that have ended goes */
    for (auto it = members.begin(); it != members.end(); ) {
        bool listed = false;
        for (const tt_procinfo &p : r) listed = listed || p.pid == it->first;
        if (listed) { ++it; continue; }
        it = members.erase(it);
    }
    return r;
}
/* the PEB address another process of the prefix recorded (NtQueryInformationProcess); 0 when unknown */
uint64_t tt_process_peb(DWORD pid)
{
    tt_procinfo pi;
    return live_member(pid, pi) ? pi.peb : 0;
}
bool tt_procinfo_of(DWORD pid, tt_procinfo &out, tt_exit_ref *exit) { return live_member(pid, out, exit); }
DWORD tt_process_session(DWORD pid)
{
    tt_procinfo pi;
    if (pid == (DWORD)getpid()) return live_peb_session_id();
    return live_member(pid, pi) ? pi.session : 1;
}
extern std::string tt_runtime_dir();
namespace {
struct rt_entry { dev_t dev; ino_t ino; std::string path; };
std::vector<rt_entry> rt_list;
pthread_once_t rt_once = PTHREAD_ONCE_INIT;

void rt_list_init(void)
{
    auto push = [](dev_t dev, ino_t ino, const char *path) {
        for (const auto &r : rt_list) {
            bool same_ino = dev != (dev_t)-1 && r.dev == dev && r.ino == ino;
            bool same_path = path[0] && r.path == path;
            if (same_path && (same_ino || dev == (dev_t)-1)) return;
            if (same_ino && (!path[0] || r.path == path)) return;
        }
        rt_list.push_back({ dev, ino, path });
    };
    /* Heap-allocate temporary PATH_MAX buffers once so listener/caller stacks stay small
     * and zero static BSS is retained after pthread_once finishes (UNF-14). */
    struct tmp_paths { char cand[4][PATH_MAX]; char own[5][PATH_MAX]; char pre[PATH_MAX]; char rp[PATH_MAX]; };
    tt::Malloc<tmp_paths> tmp_own((tmp_paths *)malloc(sizeof(tmp_paths)));
    if (!tmp_own) return;
    tmp_paths *tmp = tmp_own.get();
    auto add = [&](const char *p, bool is_link, bool keep_missing) {
        if (!p[0]) return;
        struct stat st;
        char *rp = tmp->rp;
        rp[0] = '\0';
        if (stat(p, &st) != 0) {
            if (keep_missing) push((dev_t)-1, (ino_t)-1, p);
            return;
        }
        if (is_link) { if (!tt_exe_link_path(p, rp)) rp[0] = '\0'; }
        else if (!realpath(p, rp)) snprintf(rp, PATH_MAX, "%s", p);
        push(st.st_dev, st.st_ino, rp);
    };
    add("/proc/self/exe", true, false);
    if (!rt_list.empty() && !rt_list[0].path.empty()) {
        const char *p0 = rt_list[0].path.c_str();
        const char *sl = strrchr(p0, '/');
        int dl = sl ? (int)(sl - p0) : 0;
        snprintf(tmp->own[0], PATH_MAX, "%.*s/titania", dl, p0);
        snprintf(tmp->own[1], PATH_MAX, "%.*s/wine64-preloader", dl, p0);
        snprintf(tmp->own[2], PATH_MAX, "%.*s/wine-preloader", dl, p0);
        int pl = dl;
        while (pl > 0 && p0[pl - 1] != '/') pl--;
        snprintf(tmp->own[3], PATH_MAX, "%.*s%s", pl, p0, TT_64 ? "i386/wine-preloader" : "x86_64/wine64-preloader");
        snprintf(tmp->own[4], PATH_MAX, "%.*s%s", pl, p0, TT_64 ? "i386/wine64-preloader" : "x86_64/titania");
        for (char *o : { tmp->own[0], tmp->own[1], tmp->own[2], tmp->own[3], tmp->own[4] }) add(o, false, true);
    }
#if TT_64
    {
        /* Running as i386/wine64-preloader (or build32/wine64-preloader): include x86_64/titania (build/titania)
         * and its wine64-preloader so hbroker and host_parent_image recognize peer 64-bit runtimes. */
        std::string rtd = ::tt_runtime_dir();
        if (!rtd.empty()) {
            snprintf(tmp->pre, PATH_MAX, "%s/titania", rtd.c_str());
            add(tmp->pre, false, false);
            snprintf(tmp->pre, PATH_MAX, "%s/wine64-preloader", rtd.c_str());
            add(tmp->pre, false, false);
        }
    }
#endif
    if (tt_other_runtime_candidates(tmp->cand)) {
        for (auto &c : tmp->cand) {
            if (!c[0]) continue;
            add(c, false, false);
            const char *sl = strrchr(c, '/');
            if (sl) {
                snprintf(tmp->pre, PATH_MAX, "%.*s/wine-preloader", (int)(sl - c), c);
                add(tmp->pre, false, false);
                snprintf(tmp->pre, PATH_MAX, "%.*s/wine64-preloader", (int)(sl - c), c);
                add(tmp->pre, false, false);
            }
        }
    }
}
} // namespace

void tt_runtime_exe_init(void) { pthread_once(&rt_once, rt_list_init); }

int tt_pid_is_runtime_exe(pid_t pid, char *out_path)
{
    tt_runtime_exe_init();
    if (out_path && rt_list.empty()) return -1;
    char proc_exe[48];
    snprintf(proc_exe, sizeof proc_exe, "/proc/%d/exe", (int)pid);
    struct stat st;
    if (stat(proc_exe, &st) != 0) return -1;
    for (const auto &r : rt_list)
        if (r.dev != (dev_t)-1 && r.dev == st.st_dev && r.ino == st.st_ino) return 1;
    tt::Malloc<char> local_path(out_path ? nullptr : (char *)malloc(PATH_MAX));
    char *dst = out_path ? out_path : local_path.get();
    if (!dst) return 0;
    if (!tt_exe_link_path(proc_exe, dst)) return out_path ? -1 : 0;
    for (const auto &r : rt_list)
        if (!r.path.empty() && r.path == dst) return 1;
    return 0;
}

/* the Windows-style path (Z:\...) of the executable of the host process that started this top-level process, or
 * NULL: never a Titania runtime binary (same-arch, cross-arch titania32/preloader, or unlinked/upgraded) */
static WCHAR *host_parent_image(DWORD pid)
{
    tt::Malloc<char> target((char *)malloc(PATH_MAX));
    if (!target) return nullptr;
    if (tt_pid_is_runtime_exe((pid_t)pid, target.get()) != 0) return nullptr;
    char *win = tt_unix_to_win(target.get());
    if (!win) return nullptr;
    WCHAR *w = tt_u2w(win, -1);
    free(win);
    return w;
}

/* ------------------------------------------------------------------ the processes a program can see (topic 581)
 * This process, the prefix's other Titania processes (the entries above), and two host processes shown on purpose,
 * which answer queries and which nothing a program does can change (TT_SCOPE_HOST): the process that started a
 * top-level one, and, to a Steam game, the running Steam client as steam.exe (steam.cpp). Any other host process does
 * not exist for a program. Bug: every live pid of the host opened, an anti-cheat's sweep over the process ids found
 * hundreds of "hidden" processes. Before all of them, as on Windows: Idle (pid 0) and System (pid 4), with nothing of
 * the host behind them (add_kernel_processes). */

/* Whether the live host process that started this one (a shell, Steam's reaper) is listed, so that a walk up
 * th32ParentProcessID finds a process (70ee5fe8). Decided here only: false, and no list and no open knows it. */
constexpr bool SHOW_HOST_PARENT = false;

/* the process has an entry (no symlink followed, nothing parsed) and is proven to be the one that wrote it (util/proc_id.h) */
static bool has_entry(DWORD pid)
{
    tt::KeepErrno keep_errno;
    { tt::SysvScopedLock l(members_lock); if (const member *m = kept(pid)) return tt_proc_proven(m->start); }
    const char *d = proc_dir_cstr();
    if (!*d) return false;
    const uint64_t start = tt_proc_start((pid_t)pid);
    if (!tt_proc_proven(start)) return false;
    char name[80];
    int nlen = format_entry_name(name, sizeof name, pid, tt_pidns_id(), start);
    if (nlen <= 0 || (size_t)nlen >= sizeof name) return false;
    struct stat st;
    if (proc_dir_fd >= 0) return !fstatat(proc_dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode);
    const size_t dlen = strlen(d);
    char sbuf[PATH_MAX];
    tt::TryBuf hbuf;
    char *path = sbuf;
    if ((size_t)nlen + 2u <= sizeof sbuf && dlen <= sizeof sbuf - (size_t)nlen - 2u) {
        memcpy(sbuf, d, dlen);
        sbuf[dlen] = '/';
        memcpy(sbuf + dlen + 1u, name, (size_t)nlen + 1u);
    } else {
        size_t need = 0;
        if (__builtin_add_overflow(dlen, (size_t)nlen + 2u, &need) || !hbuf.reserve(need)) return false;
        memcpy(hbuf.data(), d, dlen);
        hbuf.data()[dlen] = '/';
        memcpy(hbuf.data() + dlen + 1u, name, (size_t)nlen + 1u);
        path = hbuf.data();
    }
    return !lstat(path, &st) && S_ISREG(st.st_mode);
}
/* the host parent: only of a top-level process, only while it is the process that started us (a Titania parent's pid may
 * be a host process's by now), only with a /proc of our namespace */
static bool host_parent(DWORD pid, tt_procinfo *out)
{
    uint64_t start;
    if (!SHOW_HOST_PARENT || !pid || tt_host_parent_pid(&start) != pid || !tt_proc_alive((pid_t)pid, start)) return false;
    static std::string *cached_image = nullptr;
    std::string *imgp = __atomic_load_n(&cached_image, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!imgp, 0)) {   /* (it stays that process: looked up once, without holding __cxa_guard across /proc reads) */
        std::string u;
        if (tt_proc_ours() && !has_entry(pid)) {
            WCHAR *img = host_parent_image(pid);
            u = one_line(img ? tt_w2u(img, -1) : nullptr);
            free(img);
        }
        auto *fresh = new (std::nothrow) std::string(std::move(u));
        if (!fresh) return false;
        if (__atomic_compare_exchange_n(&cached_image, &imgp, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            imgp = fresh;
        else
            delete fresh;
    }
    if (imgp->empty()) return false;
    if (out) {
        *out = tt_procinfo{ pid, 0, *imgp, "" };   /* (no parent: the host's process tree is none of a program's) */
        out->host = true;
        out->create_time = creation_time((pid_t)pid);
    }
    return true;
}
static bool host_process(DWORD pid, tt_procinfo *out)
{
    tt::KeepErrno keep_errno;
    if (!tt_steam_presented_pid(pid)) return host_parent(pid, out);
    if (out) { *out = tt_procinfo{ pid, 0, TT_STEAM_EXE, "" }; out->host = true; out->create_time = creation_time((pid_t)pid); }
    return true;
}
tt_scope tt_process_scope(DWORD pid)
{
    tt::KeepErrno keep_errno;
    if (!pid || (int32_t)pid < 0) return TT_SCOPE_NONE;
    /* (children and the parent: also without a runtime directory, where nobody has an entry) */
    if (pid == tt_self_pid() || tt_spawn_is_relative(pid) || has_entry(pid)) return TT_SCOPE_PREFIX;
    return host_process(pid, nullptr) && (tt_proc_ours() || tt_proc_proven(tt_proc_start((pid_t)pid))) ? TT_SCOPE_HOST : TT_SCOPE_NONE;
}
/* Windows' two kernel processes, which every enumeration lists first: Idle (0) and System (TT_SYSTEM_ID, a program's 4). No host process
 * is behind them: nothing reads a /proc of theirs, nothing opens them (OpenProcess: 0 ERROR_INVALID_PARAMETER, System
 * ERROR_ACCESS_DENIED as for a standard user, spawn.cpp). Each has a thread per CPU: Idle's have id 0, as on Windows;
 * System's ids lie above Linux's PID_MAX_LIMIT, so no host or Titania thread ever has one. */
constexpr DWORD SYSTEM_PID = TT_SYSTEM_ID, SYSTEM_TID_BASE = 0x400000;   /* PID_MAX_LIMIT (64-bit kernels) */
bool tt_system_process(DWORD pid) { return pid == SYSTEM_PID; }
static bool system_tid(DWORD tid)
{
    return tid > SYSTEM_TID_BASE && !(tid & 3) && tid <= SYSTEM_TID_BASE + 4u * (DWORD)tt_ncpus();
}
static void add_kernel_processes(std::vector<tt_procinfo> &r)
{
    tt_procinfo idle{ 0, 0, "", "" }, sys{ SYSTEM_PID, 0, "System", "" };
    idle.session = sys.session = 0;
    idle.kernel = sys.kernel = true;
    sys.create_time = host_boot_ft();   /* (Idle's: 0, as on Windows) */
    r.insert(r.begin(), 2, idle);
    r[1] = std::move(sys);
}
/* the process a thread id belongs to (its Tgid), 0: none */
static pid_t thread_group(DWORD tid)
{
    tt::KeepErrno keep_errno;
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/%u/status", (unsigned)tid);
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n;
    do { n = read(fd, buf, sizeof buf - 1); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    const char *t = strstr(buf, "\nTgid:");
    return t ? (pid_t)atoi(t + 6) : 0;
}
tt_scope tt_thread_scope(DWORD tid, pid_t *owner)
{
    tt::KeepErrno keep_errno;
    *owner = 0;
    if (!tid || (int32_t)tid < 0) return TT_SCOPE_NONE;
    if (system_tid(tid)) { *owner = SYSTEM_PID; return TT_SCOPE_HOST; }   /* (seen, never opened) */
    if (page_has(__atomic_load_n(&own_page, __ATOMIC_ACQUIRE), tid) ||
        extra_tids_has(0, 0, __atomic_load_n(&own_page, __ATOMIC_ACQUIRE), tid)) { *owner = getpid(); return TT_SCOPE_PREFIX; }
    {
        tt::SysvScopedLock l(members_lock);
        for (auto &m : members)
            if (m.second.page && (page_has(m.second.page.get(), tid) || extra_tids_has(m.first, m.second.start, m.second.page.get(), tid)))
                { *owner = (pid_t)m.first; break; }
        if (*owner && kept((DWORD)*owner)) return TT_SCOPE_PREFIX;
    }
    pid_t pid = thread_group(tid);
    tt_scope s = pid > 0 ? tt_process_scope((DWORD)pid) : TT_SCOPE_NONE;
    if (pid == getpid()) s = TT_SCOPE_NONE;   /* (not in our page: a thread of the runtime, or one that has ended) */
    else if (s == TT_SCOPE_PREFIX) {   /* one of the runtime's own threads there is no Windows thread (PB-7b) */
        bool in_page = false, has_tids = false;
        if (with_page((DWORD)pid, [&](const tt_proc_page *pg, uint64_t start) {
                has_tids = __atomic_load_n(&pg->top, __ATOMIC_ACQUIRE) != 0;
                in_page = has_tids && (page_has(pg, tid) || extra_tids_has((DWORD)pid, start, pg, tid));
            })) {
            if (!in_page) {
                tt_procinfo pi;
                const bool have_pi = !has_tids && live_member((DWORD)pid, pi);
                s = (have_pi && !pi.main_tid && tid == (DWORD)pid) ? TT_SCOPE_HOST
                  : (have_pi && pi.main_tid && tid == pi.main_tid) ? TT_SCOPE_PREFIX
                  : TT_SCOPE_NONE;
            }
        } else if (tid == (DWORD)pid) {
            tt_procinfo pi;
            s = (live_member((DWORD)pid, pi) && !pi.main_tid) ? TT_SCOPE_HOST : TT_SCOPE_NONE;
        }
    } else if (s == TT_SCOPE_HOST && pid != (pid_t)tid) s = TT_SCOPE_NONE;   /* (the one thread it is listed with) */
    *owner = s ? pid : 0;
    return s;
}
bool tt_thread_foreign(DWORD tid)
{
    pid_t owner;   /* (not one of ours that has ended: that is no thread any more) */
    return tt_thread_scope(tid, &owner) != TT_SCOPE_NONE && owner != getpid();
}
std::vector<tt_procinfo> tt_visible_processes(void)
{
    tt::KeepErrno keep_errno;
    std::vector<tt_procinfo> r = tt_proclist();
    if (std::none_of(r.begin(), r.end(), [](const tt_procinfo &p) { return p.pid == tt_self_pid(); })) r.push_back(own_info());   /* (not registered yet) */
    uint64_t start;
    for (DWORD pid : { tt_steam_presented_pid(0), (DWORD)tt_host_parent_pid(&start) }) {
        bool listed = !pid;
        for (const tt_procinfo &p : r) listed = listed || p.pid == pid;
        tt_procinfo hp;
        if (!listed && host_process(pid, &hp)) r.push_back(std::move(hp));
    }
    /* the oldest first (one whose start is not known yet is the newest) */
    std::sort(r.begin(), r.end(), [](const tt_procinfo &a, const tt_procinfo &b) { return std::pair(a.create_time - 1, a.pid) < std::pair(b.create_time - 1, b.pid); });
    add_kernel_processes(r);
    return r;
}
std::vector<DWORD> tt_visible_pids(void)
{
    std::vector<DWORD> r;
    for (const tt_procinfo &p : tt_visible_processes()) r.push_back(p.pid);
    return r;
}
std::vector<DWORD> tt_process_threads(const tt_procinfo &p, DWORD *handles, uint64_t until)
{
    tt::KeepErrno keep_errno;
    std::vector<DWORD> r;
    *handles = p.host;
    if (p.kernel) {
        *handles = p.pid ? 512u : 0u;   /* Idle (PID 0): 0; System (PID 4): non-zero kernel handle count */
        for (int i = 0, n = std::max(tt_ncpus(), 1); i < n; i++) r.push_back(p.pid ? SYSTEM_TID_BASE + 4u * (DWORD)(i + 1) : 0);
        return r;
    }
    bool ready = p.host;
    auto take = [&](const tt_proc_page *pg, uint64_t start = 0) {
        for (const uint32_t *s = pg->tids, *end = pg->end(); s < end; s++) if (uint32_t t = __atomic_load_n(s, __ATOMIC_ACQUIRE)) r.push_back(t);
        read_extra_tids(p.pid, start, pg, r);
        *handles = pg->handles();
        ready = __atomic_load_n(&pg->table.ptr, __ATOMIC_ACQUIRE);
    };
    if (p.pid == (DWORD)getpid()) { take(__atomic_load_n(&own_page, __ATOMIC_ACQUIRE)); *handles = (DWORD)tt_handle_enum(NULL, 0, false); }
    else if (!p.host) with_page(p.pid, take);
    if (uint64_t start; !ready && until && tt_listed_handle_table(p, &start, nullptr, handles, until) && r.empty())
        with_page(p.pid, take);
    if (r.empty()) r.push_back(p.main_tid ? p.main_tid : p.pid);
    return r;
}
bool tt_process_handle_table(DWORD pid, uint64_t *start, tt_handle_table *t, DWORD *open, uint64_t until)
{
    tt::KeepErrno keep_errno;
    bool ready = false;
    auto look = [&](const tt_proc_page *pg, uint64_t st) { ready = __atomic_load_n(&pg->table.ptr, __ATOMIC_ACQUIRE); *start = st; *open = pg->handles(); if (t) *t = pg->table; };
    int err = 0;
    while (!with_page(pid, look, &err) || !ready) {
        /* (Steam's client, a host process, never has a table; bug: waited 5 s; EMFILE/ENFILE: no fd left, do not spin) */
        if (err == EMFILE || err == ENFILE || tt_monotonic_100ns() >= until || tt_process_scope(pid) != TT_SCOPE_PREFIX || tt_proc_stopped((pid_t)pid)) return false;
        err = 0;
        usleep(1000);
    }
    return true;
}
bool tt_listed_handle_table(const tt_procinfo &p, uint64_t *start, tt_handle_table *t, DWORD *open, uint64_t until)
{
    tt::KeepErrno keep_errno;
    /* one that has none after 10 s, or after a wait of ours, gets none (PCR-8: a list each second took 2 s) */
    if (tt_process_handle_table(p.pid, start, t, open)) return true;
    if (tt_monotonic_100ns() >= until) return false;
    /* Measure process age on monotonic CLOCK_BOOTTIME (matches /proc/<pid>/stat starttime; immune to NTP steps). */
    const long hz = proc_clk_tck();
    const uint64_t proc_start = tt_proc_ours() ? tt_proc_start((pid_t)p.pid) : 0;
    if (proc_start >= 2 && hz > 0) {
        const uint64_t ticks = proc_start - 2;
        const uint64_t start_bt = ticks / (uint64_t)hz * 10000000ull + ticks % (uint64_t)hz * 10000000ull / (uint64_t)hz;
        const tt_host_time bt = tt_host_clock(CLOCK_BOOTTIME);
        const uint64_t now_bt = (uint64_t)bt.sec * 10000000ull + bt.nsec / 100u;
        if (now_bt > start_bt && now_bt - start_bt > 100000000ull) return false;
    } else if (tt_proc_ours()) {
        return false;
    }
    const uint64_t tag = proc_start >= 2 ? proc_start : p.create_time;
    {
        tt::SysvScopedLock l(members_lock);
        if (auto w = waited.find(p.pid); w != waited.end() && w->second == tag) return false;
    }
    if (tt_process_handle_table(p.pid, start, t, open, until)) return true;
    if (tt_monotonic_100ns() >= until) {
        tt::SysvScopedLock l(members_lock);
        if (waited.size() >= 64) waited.clear();
        if (waited.find(p.pid) != waited.end() || tt::try_hash_insert_probe(waited))
            waited[p.pid] = tag;
    }
    return false;
}
void tt_proclist_set_base_priority(DWORD pid, LONG bp)
{
    const uint32_t v = bp >= 1 && bp <= 31 ? (uint32_t)bp : 8u;
    if (!pid || pid == (DWORD)getpid()) {
        __atomic_store_n(&first_page.base_prio, v, __ATOMIC_RELEASE);
        tt_proc_page *p = __atomic_load_n(&own_page, __ATOMIC_ACQUIRE);
        if (p != &first_page) __atomic_store_n(&p->base_prio, v, __ATOMIC_RELEASE);
        return;
    }
    with_page(pid, [v](tt_proc_page *pg, uint64_t) { __atomic_store_n(&pg->base_prio, v, __ATOMIC_RELEASE); });
}
LONG tt_proclist_base_priority(const tt_procinfo &p)
{
    tt::KeepErrno keep_errno;
    if (p.kernel) return p.pid ? 8 : 0;
    if (p.host) return 8;
    if (p.pid == (DWORD)getpid()) {
        extern LONG tt_process_get_base_priority(void);
        return tt_process_get_base_priority();
    }
    uint32_t bp = 0;
    with_page(p.pid, [&](const tt_proc_page *pg, uint64_t) { bp = __atomic_load_n(&pg->base_prio, __ATOMIC_ACQUIRE); });
    return bp >= 1 && bp <= 31 ? (LONG)bp : 8;
}
void tt_visible_totals(DWORD *processes, DWORD *threads, DWORD *handles)
{
    *processes = *threads = *handles = 0;
    for (const tt_procinfo &p : tt_visible_processes()) {
        DWORD h;
        *threads += (DWORD)tt_process_threads(p, &h).size();
        *handles += h;
        ++*processes;
    }
}
/* the Windows image path of a process (UTF-16, malloc'd), or NULL. Only processes a program can see have one: no
 * /proc/<pid>/exe of any other host process (topic 581, bug: every live host pid resolved) */
WCHAR *tt_process_image_path(DWORD pid)
{
    if (pid == (DWORD)getpid()) {   /* as the list shows it: doubled separators folded */
        std::string img = own_info().image;
        return img.empty() ? nullptr : tt_u2w(img.c_str(), -1);
    }
    tt_procinfo pi;
    return pid && (live_member(pid, pi) || host_process(pid, &pi)) ? tt_u2w(pi.image.c_str(), -1) : nullptr;
}
std::string tt_process_image_name(DWORD pid)
{
    tt_procinfo pi;
    if (pid == (DWORD)getpid()) pi = own_info();
    else if (!pid || !(live_member(pid, pi) || host_process(pid, &pi))) return "";
    size_t s = pi.image.find_last_of("\\/");
    return s == std::string::npos ? pi.image : pi.image.substr(s + 1);
}
/* Shared creation FILETIME for NtQuerySystemInformation(5), GetProcessTimes, and WMI Win32_Process. */
uint64_t tt_proclist_create_time_ft(DWORD pid)
{
    tt::KeepErrno keep_errno;
    if (!pid) return 0;
    if (pid == tt_self_pid()) return own_create_time();   /* (not own_info: GetProcessTimes asks for it, and needs no names) */
    tt_procinfo pi;
    if (live_member(pid, pi) && pi.create_time) return pi.create_time;
    if (host_process(pid, &pi) && pi.create_time) return pi.create_time;
    return creation_time((pid_t)pid);
}
