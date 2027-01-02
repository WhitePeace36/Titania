/*
 * Windows of other processes.
 *
 * Windows has one window manager per session, so an HWND means the same window in every process:
 * IsWindow, GetClientRect or GetWindowThreadProcessId work on other processes' windows, and a
 * process may present into another one's window. Multi-process programs depend on it: Chromium's
 * GPU process renders into the browser process's window with a DXGI swap chain (ANGLE on
 * D3D11), and it treats a window it cannot use as a fatal error.
 *
 * Titania keeps window state in the owning process (no server). What is shared:
 *   - the HWND table (/dev/shm/titania-<uid>-p<prefix>-hwnd2, per prefix and pid namespace: tt_session_shm_name): index -> owner pid, thread,
 *     generation. HWND values are allocated from it, so they are unique in the session and
 *     IsWindow/GetWindowThreadProcessId on another process's window need no round trip;
 *   - queries (GetClientRect, styles, visibility, ...): asked from the owner through its handle
 *     broker socket (hbroker.cpp), answered by a native thread from the owner's window table;
 *   - presentation: a channel to the owner over the same socket. The presenter (vulkan.cpp:
 *     swapchains on another process's HWND) renders into dmabufs and passes them over; the owner
 *     wraps them as wl_buffers (zwp_linux_dmabuf_v1) and attaches them to the window's content
 *     subsurface, the one its own swapchains would use: zero copies, as for local swapchains.
 */
#include "tsf_ime_bridge.h"
#include "xwindow.h"
#include "util/flock_ns.h"
#include "util/open_eintr.h"
#include "util/plain_lock.h"
#include "util/poll_eintr.h"
#include "util/fd_pass.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/unflocked_mmap.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <fcntl.h>
#include <new>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <deque>
#include <unordered_map>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <vector>
#include <algorithm>
#include <climits>

extern bool tt_window_draws_nowhere(tt_window *w);   /* user32_ext.cpp */
int tt_xembed_test_place;   /* test hook (TitaniaXembedTest -9): ms the next relayout_one waits before its lock, -1: it did */
/* test hook (TitaniaXembedTest -11): a child's XE_FOCUS waits 1 before it is taken, 2 before it is applied, 3 after the answer; 4 a flash of
 * FlashWindowEx's timer waits; negative: it does */
int tt_xembed_test_focus;
void tt_test_focus_hold(int at)
{
    int v = at;
    if (__builtin_expect(__atomic_load_n(&tt_xembed_test_focus, __ATOMIC_RELAXED) != at, 1)) return;
    if (!__atomic_compare_exchange_n(&tt_xembed_test_focus, &v, -at, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;
    for (int i = 0; i < 10000 && __atomic_load_n(&tt_xembed_test_focus, __ATOMIC_ACQUIRE) == -at; i++) usleep(1000);
}
extern bool tt_hbroker_window_info(pid_t pid, uint32_t hwnd, void *out, size_t n);
extern bool tt_hbroker_embed_asked(pid_t pid, uint64_t start, uint32_t child, uint32_t parent);
extern int tt_hbroker_window_channel(pid_t pid, uint32_t hwnd, void *out, size_t n);
extern int tt_hbroker_window_messages(pid_t pid, bool enumerate, int *err);
static_assert(sizeof(tt_xwin_info) <= 1024, "fits the broker's reply");
static_assert(sizeof(tt_xp_msg) == 56 && offsetof(tt_xp_msg, point) == 40, "one layout for 32- and 64-bit processes");
static_assert(sizeof(tt_xwin_info) == 104 && offsetof(tt_xwin_info, id) == 80, "one layout for 32- and 64-bit processes");

/* ------------------------------------------------------------------ the session's HWND table */

namespace {
/* word: pid (bits 0-31) | generation (32-47) | PENDING (63: being taken, tag not written yet); generation 0 =
 * never used. tag: the owner's start time (tt_proc_tag), so a later process with its pid is not the owner (the
 * table is named by the PID namespace's inode, which the kernel reuses: a new namespace inherited the table of
 * a dead one, whose pids existed again); 0 in slots of older builds, whose owners count by pid alone
 * (tt_pid_alive). Slot 0 is the header: word = the namespace instance (tt_ns_cookie) the table belongs to. */
struct xw_slot { uint64_t word; uint32_t tid, tag; };
static_assert(sizeof(xw_slot) == 16, "one layout for 32- and 64-bit processes, and for older builds");
const uint64_t PENDING = 1ull << 63, INITIALIZING = ~0ull;
xw_slot *table;
int table_state;   /* 0 not tried, 1 mapped, -1 unavailable */
uint64_t table_cookie;
pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;
uint32_t my_tag;

void close_fd_unwind(void *p)
{
    if (!p) return;
    int saved = errno;
    close((int)(intptr_t)p - 1);
    errno = saved;
}
void unmap_table_unwind(void *p)
{
    if (!p) return;
    int saved = errno;
    munmap(p, sizeof(xw_slot) * TT_XWIN_MAX);
    errno = saved;
}
int session_shm_open_unwind(const char *name, tt::UnwindUndo *fd_undo)
{
    for (int tries = 0; tries < 8; tries++) {
        tt_nosuspend_enter();
        int fd = shm_open(name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0 && fd_undo) fd_undo->held((void *)(intptr_t)(fd + 1));
        tt_nosuspend_leave();
        if (fd < 0) return -1;
        int r = tt_flock_eintr_blocked(fd, LOCK_SH);
        struct stat a = {};
        if (fstat(fd, &a) != 0 || !S_ISREG(a.st_mode) || a.st_uid != getuid() || (a.st_mode & 077) != 0) {
            tt_nosuspend_enter();
            if (fd_undo) fd_undo->held(nullptr);
            close(fd);
            tt_nosuspend_leave();
            return -1;
        }
        char path[160]; snprintf(path, sizeof path, "/dev/shm%s", name);
        struct stat b = {};
        if (r || (!stat(path, &b) && a.st_ino == b.st_ino && a.st_nlink > 0)) return fd;   /* (no flock: as before) */
        tt_nosuspend_enter();
        if (fd_undo) fd_undo->held(nullptr);
        close(fd);   /* unlinked meanwhile: the one at that name now */
        tt_nosuspend_leave();
    }
    return -1;
}

/* is slot i's owner (pid from word w) alive: that process, not a namesake */
bool slot_alive_as(uint64_t w, uint32_t tag)
{
    uint32_t pid = (uint32_t)w;
    if (!pid) return false;
    if (w & PENDING) return tt_pid_alive((pid_t)pid);   /* microseconds long: the pid is enough */
    if (pid == tt_self_pid()) return tag == my_tag;
    return tag ? tt_proc_alive_tag((pid_t)pid, tag) : tt_pid_alive((pid_t)pid);
}
bool slot_alive(int i, uint64_t w) { return slot_alive_as(w, __atomic_load_n(&table[i].tag, __ATOMIC_ACQUIRE)); }
static WINAPI __attribute__((noinline, cold)) bool slot_alive_ms(int i, uint64_t w) { return slot_alive(i, w); }
/* Header slot 0: word = namespace cookie; tid = high-water mark (1 + max ever allocated slot, 0 = legacy unknown -> TT_XWIN_MAX). */
int table_hi()
{
    uint32_t hw = __atomic_load_n(&table[0].tid, __ATOMIC_ACQUIRE);
    return (hw > 0 && hw <= (uint32_t)TT_XWIN_MAX) ? (int)hw : TT_XWIN_MAX;
}
void bump_hi(int i)
{
    uint32_t want = (uint32_t)(i + 1);
    if (want > (uint32_t)TT_XWIN_MAX) want = (uint32_t)TT_XWIN_MAX;
    uint32_t cur = __atomic_load_n(&table[0].tid, __ATOMIC_ACQUIRE);
    while (cur > 0 && cur < want) {
        if (__atomic_compare_exchange_n(&table[0].tid, &cur, want, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
    }
}
/* every slot of a dead owner is freed at once (bug: thousands of a long-dead pid's slots were found and
 * checked one by one); the generations stay, so their old HWNDs stay invalid */
void reclaim_owner(uint32_t pid, uint32_t tag)
{
    int hi = table_hi();
    for (int i = 1; i < hi; i++) {
        uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
        if ((uint32_t)w != pid || (w & PENDING) || __atomic_load_n(&table[i].tag, __ATOMIC_ACQUIRE) != tag) continue;
        __atomic_compare_exchange_n(&table[i].word, &w, w & 0xFFFF00000000ull, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
}
/* the table belongs to this namespace instance: one of a dead namesake has its live-looking slots freed */
void claim_table(uint64_t cookie)
{
    uint64_t deadline = 0;
    for (;;) {
        uint64_t c = __atomic_load_n(&table[0].word, __ATOMIC_ACQUIRE);
        if (c == cookie) return;
        if (c == INITIALIZING) {   /* another process sweeps: wait (it takes microseconds; a second at most) */
            struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
            uint64_t now = (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
            if (!deadline) deadline = now + 1000;
            if (now < deadline) { usleep(1000); continue; }
        } else if (!__atomic_compare_exchange_n(&table[0].word, &c, INITIALIZING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;
        if (c == 0) {   /* brand-new zeroed table: no slots to sweep */
            uint32_t z = 0;
            __atomic_compare_exchange_n(&table[0].tid, &z, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        } else {
            /* slots of processes that are not this namespace's: their pids name others here, or nobody */
            int hi = table_hi(), max_live = 0;
            for (int i = 1; i < hi; i++) {
                uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
                uint32_t pid = (uint32_t)w, tag = __atomic_load_n(&table[i].tag, __ATOMIC_ACQUIRE);
                if (!pid) continue;
                bool live = (w & PENDING) ? pid == tt_self_pid() || tt_pid_alive((pid_t)pid)
                          : tag ? (pid == tt_self_pid() ? tag == my_tag : tt_proc_alive_tag((pid_t)pid, tag)) : tt_pid_alive((pid_t)pid);
                if (!live) __atomic_compare_exchange_n(&table[i].word, &w, w & 0xFFFF00000000ull, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                else max_live = i;
            }
            uint32_t z = 0;
            __atomic_compare_exchange_n(&table[0].tid, &z, (uint32_t)(max_live + 1), false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        }
        __atomic_store_n(&table[0].word, cookie, __ATOMIC_RELEASE);
        return;
    }
}

static WINAPI __attribute__((noinline, cold)) bool table_ready_slow()
{
    int s = __atomic_load_n(&table_state, __ATOMIC_ACQUIRE);
    if (s) return s > 0;
    uint64_t cookie = 0;
    bool need_open = false;
    {
        tt::SysvScopedLock l(table_lock);
        if (int ts = __atomic_load_n(&table_state, __ATOMIC_ACQUIRE)) return ts > 0;
        if (table) cookie = table_cookie;
        else need_open = true;
    }
    if (need_open) {
        tt::UnwindUndo fd_undo((void *)nullptr, close_fd_unwind, /*at_end=*/true);
        tt::UnwindUndo map_undo((void *)nullptr, unmap_table_unwind, /*at_end=*/true);
        char name[96];
        void *p = MAP_FAILED;
        int fd = -1;
        uint32_t tag = tt_proc_tag(tt_proc_start((pid_t)tt_self_pid()));
        if (tt_session_shm_name(name, sizeof name, "hwnd2", &cookie) && tag) {
            fd = session_shm_open_unwind(name, &fd_undo);
            size_t size = sizeof(xw_slot) * TT_XWIN_MAX;
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) || st.st_uid != getuid() || (st.st_mode & 077) || !tt_fd_fill(fd, size)) {
                    tt_nosuspend_enter();
                    fd_undo.end();
                    close(fd);
                    fd = -1;
                    tt_nosuspend_leave();
                }
                if (fd >= 0) {
                    tt_nosuspend_enter();
                    p = tt::mmap_unflocked(fd, size, PROT_READ | PROT_WRITE);   /* (fd stays open: its flock says the table is in use) */
                    if (p != MAP_FAILED) map_undo.held(p);
                    tt_nosuspend_leave();
                }
                if (fd >= 0 && p == MAP_FAILED) {
                    tt_nosuspend_enter();
                    fd_undo.end();
                    close(fd);
                    fd = -1;
                    tt_nosuspend_leave();
                }
            }
        } else errno = ENOENT;
        int open_err = errno;
        bool adopted = false, failed = false, log_fail = false;
        {
            tt::SysvScopedLock l(table_lock);
            if (int ts = __atomic_load_n(&table_state, __ATOMIC_ACQUIRE)) {
                failed = ts < 0;
                cookie = table_cookie;
            } else if (table) {
                cookie = table_cookie;
            } else if (p == MAP_FAILED) {
                __atomic_store_n(&table_state, -1, __ATOMIC_RELEASE);
                failed = log_fail = true;
            } else {
                my_tag = tag;
                table_cookie = cookie;
                __atomic_store_n(&table, (xw_slot *)p, __ATOMIC_RELEASE);
                map_undo.end();
                fd_undo.end();
                adopted = true;
            }
        }
        if (!adopted) {
            if (p != MAP_FAILED) {
                tt_nosuspend_enter();
                map_undo.end();
                munmap(p, sizeof(xw_slot) * TT_XWIN_MAX);
                tt_nosuspend_leave();
            }
            if (fd >= 0) {
                tt_nosuspend_enter();
                fd_undo.end();
                close(fd);
                tt_nosuspend_leave();
            }
        }
        if (failed) {
            if (log_fail) tt_log("windows: no shared HWND table (%s); HWNDs are per process\n", strerror(open_err));
            return false;
        }
        if (__atomic_load_n(&table_state, __ATOMIC_ACQUIRE) > 0) return true;
    }
    claim_table(cookie);
    __atomic_store_n(&table_state, 1, __ATOMIC_RELEASE);
    return true;
}
inline bool table_ready()
{
    int s = __atomic_load_n(&table_state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(s != 0, 1)) return s > 0;
    return table_ready_slow();
}
const int RESERVED_DESKTOP = 16;   /* GetDesktopWindow() is 0x10010 in every process */
}

/* Tables whose entries name their owner by pid are per pid namespace. A process in another one (a sandbox
 * started with --unshare-pid, a container) sharing /dev/shm sees the others' pids as gone and took their
 * live slots: the HWND table handed the index of a live window out again and the owner's next CreateWindow
 * replaced it (windows vanished: IsWindow false, ERROR_INVALID_WINDOW_HANDLE right after creation), while
 * pid 3 there was a kernel thread here and its slots were never freed. Processes of different pid namespaces
 * cannot signal each other either, so they share no HWNDs. The first namespace's has no namespace in its name. Without
 * a /proc of this namespace nothing is shared (bug: the plain name, which is the first namespace's). And one per prefix,
 * as a prefix is a machine of its own (bug: EnumWindows gave windows, and process ids, of the other prefixes' programs,
 * processes that do not exist). The tables of namespaces that are gone and of prefixes nothing runs in are removed
 * (from the first namespace, which sees every process). */
static void sweep_stale_tables(void);
bool tt_session_shm_name(char *out, size_t n, const char *what, uint64_t *cookie)
{
    uint64_t ns = tt_pidns_id(), c = tt_ns_cookie();
    if (ns <= 1 || !c) return false;
    if (cookie) *cookie = c;
    /* the first pid namespace has the fixed inode 0xEFFFFFFC (PROC_PID_INIT_INO) */
    char pns[32] = "";
    if (ns == 0xEFFFFFFCull) sweep_stale_tables();
    else snprintf(pns, sizeof pns, "pidns%llu-", (unsigned long long)ns);
    snprintf(out, n, "/titania-%u-%sp%016llx-%s", (unsigned)getuid(), pns, (unsigned long long)tt_prefix_hash(), what);
    return true;
}
/* A session table: opened (made when missing) with a shared flock held for the process's lifetime, so a sweep
 * never removes a table in use; one removed between open and lock is opened again (R3: a sweep could unlink a
 * table processes still used, and later ones made a second one: duplicate HWNDs in one namespace). */
int tt_session_shm_open(const char *name) { return session_shm_open_unwind(name, nullptr); }
/* (dfd: /dev/shm) (unlinked under the lock: a new user reopens) */
static void remove_unused_table(int dfd, const char *name)
{
    int fd = tt_openat_eintr(dfd, name, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    if (!tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB)) unlinkat(dfd, name, 0);
    close(fd);
}
/* /dev/shm/titania-<uid>-p<prefix>-*: removed when nobody holds the table's flock. /dev/shm/titania-<uid>-pidns<ino>-*: removed when no process of ours lives in that namespace any more and
 * nobody holds the table's flock (users of older builds hold none; they are seen in /proc unless not dumpable);
 * once per process, from the first namespace only */
static void sweep_stale_tables(void)
{
    static int done;
    if (__atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL)) return;
    char pre[48]; int pl = snprintf(pre, sizeof pre, "titania-%u-pidns", (unsigned)getuid());
    char own[24]; snprintf(own, sizeof own, "p%016llx-", (unsigned long long)tt_prefix_hash());
    std::vector<unsigned long long> cand;
    if (DIR *d = opendir("/dev/shm")) {
        while (struct dirent *e = readdir(d)) {
            if (strncmp(e->d_name, pre, (size_t)pl)) {   /* pl - 5: past "titania-<uid>-" */
                const char *t = e->d_name + pl - 5;
                if (!strncmp(e->d_name, pre, (size_t)pl - 5) && *t == 'p' && strspn(t + 1, "0123456789abcdef") == 16 && t[17] == '-' && strncmp(t, own, 18)) remove_unused_table(dirfd(d), e->d_name);
                continue;
            }
            unsigned long long ino = strtoull(e->d_name + pl, NULL, 10);
            bool seen = false; for (auto c : cand) seen |= c == ino;
            if (ino && !seen && tt::try_vec_grow(cand, cand.size() + 1)) cand.push_back(ino);
        }
        closedir(d);
    }
    if (cand.empty()) return;
    if (DIR *d = opendir("/proc")) {   /* the namespaces our processes are in */
        while (struct dirent *e = readdir(d)) {
            if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
            char p[64]; snprintf(p, sizeof p, "/proc/%s/ns/pid", e->d_name);
            struct stat st;
            if (stat(p, &st)) continue;   /* (not dumpable: daemons of the first namespace, such as systemd --user, the compositor) */
            for (size_t k = 0; k < cand.size(); k++) if (cand[k] == (unsigned long long)st.st_ino) { cand.erase(cand.begin() + (long)k); break; }
            if (cand.empty()) break;
        }
        closedir(d);
    }
    for (auto ino : cand) {
        if (DIR *d = opendir("/dev/shm")) {
            char want[64]; int wl = snprintf(want, sizeof want, "%s%llu-", pre, ino);
            while (struct dirent *e = readdir(d)) {
                if (strncmp(e->d_name, want, (size_t)wl)) continue;
                remove_unused_table(dirfd(d), e->d_name);
            }
            closedir(d);
        }
    }
}

static int steal_hint;   /* tt_xwin_test_steal */
static int alloc_hint = 1;   /* process-local rover in [1, TT_XWIN_MAX) for amortized O(1) alloc */
static int free_hint;        /* recently freed slot for instant reuse without pulling rover back */

HWND tt_xwin_alloc(uint32_t tid, int *index)
{
    if (!table_ready()) return NULL;
    uint32_t me = tt_self_pid();
    auto try_slot = [&](int i, bool advance_rover) -> HWND {
        if (i <= 0 || i >= TT_XWIN_MAX || i == RESERVED_DESKTOP) return NULL;
        for (;;) {
            uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
            if ((uint32_t)w) {
                uint32_t tag = __atomic_load_n(&table[i].tag, __ATOMIC_ACQUIRE);
                if (slot_alive_as(w, tag)) return NULL;
                /* the owner judged dead, by the tag judged (a slot taken meanwhile by a live process with that pid
                 * has another tag, and stays) */
                if (!(w & PENDING) && (uint32_t)w != me && __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE) == w) reclaim_owner((uint32_t)w, tag);
                w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
                if ((uint32_t)w && slot_alive(i, w)) return NULL;
            }
            uint32_t gen = (uint32_t)(w >> 32) & 0xFFFF;
            gen = gen % 0x7FFF + 1;   /* 1..0x7FFF: positive 32-bit values */
            uint64_t n = me | ((uint64_t)gen << 32);
            if (!__atomic_compare_exchange_n(&table[i].word, &w, n | PENDING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;   /* raced: look again */
            bump_hi(i);
            __atomic_store_n(&table[i].tag, my_tag, __ATOMIC_RELEASE);
            __atomic_store_n(&table[i].tid, tid, __ATOMIC_RELEASE);
            __atomic_store_n(&table[i].word, n, __ATOMIC_RELEASE);
            *index = i;
            if (advance_rover) {
                int next = i + 1;
                if (next >= TT_XWIN_MAX) next = 1;
                __atomic_store_n(&alloc_hint, next, __ATOMIC_RELAXED);
            }
            return (HWND)(uintptr_t)((gen << 16) | (uint32_t)i);
        }
    };
    /* the test hook's hint: read first, exchanged only when armed (no atomic write on every allocation) */
    int hint = __atomic_load_n(&steal_hint, __ATOMIC_RELAXED) ? __atomic_exchange_n(&steal_hint, 0, __ATOMIC_ACQ_REL) : 0;
    if (hint) {
        if (HWND h = try_slot(hint, false)) return h;
    }
    int fh = __atomic_load_n(&free_hint, __ATOMIC_RELAXED) ? __atomic_exchange_n(&free_hint, 0, __ATOMIC_ACQ_REL) : 0;
    if (fh) {
        if (HWND h = try_slot(fh, false)) return h;
    }
    int start = __atomic_load_n(&alloc_hint, __ATOMIC_RELAXED);
    if (start < 1 || start >= TT_XWIN_MAX) start = 1;
    for (int step = 0; step < TT_XWIN_MAX - 1; step++) {
        int i = start + step;
        if (i >= TT_XWIN_MAX) i -= (TT_XWIN_MAX - 1);
        if (HWND h = try_slot(i, true)) return h;
    }
    return NULL;
}

/* our live window h whose slot was taken (and let go, or handed to us again by tt_xwin_alloc): the slot names
 * it again, with its generation and thread, so other processes see it (the next allocation takes another) */
void tt_xwin_heal(HWND h, uint32_t tid)
{
    int i = tt_xwin_index(h);
    if (i <= 0 || i == RESERVED_DESKTOP || !table_ready()) return;
    uint64_t n = tt_self_pid() | ((uint64_t)((uint32_t)(uintptr_t)h >> 16) << 32);
    uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
    if (w == n && table[i].tag == my_tag) return;
    if (!__atomic_compare_exchange_n(&table[i].word, &w, n | PENDING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;   /* someone else's now: left to it */
    bump_hi(i);
    __atomic_store_n(&table[i].tag, my_tag, __ATOMIC_RELEASE);
    __atomic_store_n(&table[i].tid, tid, __ATOMIC_RELEASE);
    __atomic_store_n(&table[i].word, n, __ATOMIC_RELEASE);
}

/* test hook: h's slot is free again (as after another pid namespace's process took it and let it go), and the
 * next allocation looks there first */
bool tt_xwin_test_steal(HWND h)
{
    int i = tt_xwin_index(h);
    if (i <= 0 || !table_ready()) return false;
    uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
    if ((uint32_t)w != tt_self_pid()) return false;
    __atomic_store_n(&table[i].word, w & ~0xFFFFFFFFull, __ATOMIC_RELEASE);
    __atomic_store_n(&steal_hint, i, __ATOMIC_RELEASE);
    return true;
}
/* test hook: what slot i says: [0] word, [1] tid | tag << 32; with set, they become these (slot 0: the header) */
bool tt_xwin_test_slot(int i, uint64_t out[2], const uint64_t *set)
{
    if (i < 0 || i >= TT_XWIN_MAX || !table_ready()) return false;
    if (set) {
        if (i > 0) bump_hi(i);
        table[i].tid = (uint32_t)set[1]; table[i].tag = (uint32_t)(set[1] >> 32); __atomic_store_n(&table[i].word, set[0], __ATOMIC_RELEASE);
    }
    out[0] = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
    out[1] = table[i].tid | ((uint64_t)table[i].tag << 32);
    return true;
}
/* test hook: the table check a process makes when it opens the table, again (claim_table) */
void tt_xwin_test_reclaim(void) { if (table_ready()) claim_table(tt_ns_cookie()); }

void tt_xwin_free(HWND h)
{
    int i = tt_xwin_index(h);
    if (i <= 0 || !table_ready()) return;
    uint64_t w = ((uint64_t)((uint32_t)(uintptr_t)h >> 16) << 32) | tt_self_pid();
    if (__atomic_load_n(&table[i].tag, __ATOMIC_ACQUIRE) != my_tag) return;   /* a dead namesake's */
    if (__atomic_compare_exchange_n(&table[i].word, &w, w & ~0xFFFFFFFFull, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        __atomic_store_n(&free_hint, i, __ATOMIC_RELAXED);
}

WINAPI TT_NOSP pid_t tt_xwin_owner(HWND h, uint32_t *tid)
{
    int i = tt_xwin_index(h);
    if (i <= 0 || i == RESERVED_DESKTOP || !table_ready()) return 0;
    uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
    uint32_t pid = (uint32_t)w, gen = (uint32_t)(w >> 32) & 0xFFFF;
    if (!pid || (w & PENDING) || pid == tt_self_pid() || gen != ((uint32_t)(uintptr_t)h >> 16) || !slot_alive_ms(i, w)) return 0;
    if (tid) *tid = __atomic_load_n(&table[i].tid, __ATOMIC_ACQUIRE);
    return (pid_t)pid;
}

static WINAPI __attribute__((noinline, cold)) bool xwin_query_broker_slow(pid_t pid, HWND h, tt_xwin_info *info)
{
    return tt_hbroker_window_info(pid, (uint32_t)(uintptr_t)h, info, sizeof *info);
}

WINAPI TT_NOSP bool tt_xwin_query(HWND h, tt_xwin_info *info)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    if (!pid) return false;
    return xwin_query_broker_slow(pid, h, info);
}

/* hbroker.cpp, on its listener thread (native: no TEB) */
bool tt_xwin_serve_info(uint32_t hwnd, void *out, size_t n)
{
    tt_xwin_info i = {};
    if (!tt_xwin_local_info((HWND)(uintptr_t)hwnd, &i)) return false;
    memcpy(out, &i, n < sizeof i ? n : sizeof i);
    return true;
}

/* ------------------------------------------------------------------ messages between processes */

namespace {
/* Idle message connections belong to the process (MULTI-7: thread-local idle connections starved
 * the 65th thread against TT_XM_MAX_PEER_CONNS). Busy entries stay in the list so a nested send
 * never reuses the outer call's connection and tt_xm_release knows which fds are pooled. */
struct xm_conn { pid_t pid; int fd; bool busy; uint32_t used; bool enumerate; };
std::vector<xm_conn> *xm_pool;
uint32_t xm_pool_clock;
pthread_mutex_t xm_pool_lock = PTHREAD_MUTEX_INITIALIZER;
constexpr size_t XM_POOL_MAX_IDLE = 32;
constexpr size_t XM_POOL_PEER_IDLE = 16;
constexpr size_t XM_POOL_ENUM_PEER_IDLE = 2;

int xm_pool_take_idle(pid_t pid, bool enumerate, tt::UnwindUndo *on_fd = nullptr)
{
    int stale[XM_POOL_MAX_IDLE + 8];
    size_t nstale = 0;
    int got = -1;
    {
        tt::SysvScopedLock l(xm_pool_lock);
        if (xm_pool) {
            for (size_t i = 0; i < xm_pool->size(); ) {
                xm_conn &c = (*xm_pool)[i];
                if (c.pid != pid || c.busy) { i++; continue; }
                pollfd pf = { c.fd, POLLIN, 0 };
                if (poll(&pf, 1, 0) > 0) {
                    if (nstale < sizeof(stale) / sizeof(stale[0])) stale[nstale++] = c.fd;
                    else close(c.fd);
                    xm_pool->erase(xm_pool->begin() + (long)i);
                    continue;
                }
                c.busy = true;
                c.used = ++xm_pool_clock;
                if (!enumerate) c.enumerate = false;
                got = c.fd;
                if (on_fd) on_fd->held((void *)(intptr_t)(got + 1));
                break;
            }
        }
    }
    for (size_t i = 0; i < nstale; i++) close(stale[i]);
    return got;
}
void xm_pool_drain_idle(pid_t pid)
{
    std::vector<int> drop;
    {
        tt::SysvScopedLock l(xm_pool_lock);
        if (xm_pool) {
            for (size_t i = 0; i < xm_pool->size(); ) {
                if ((*xm_pool)[i].pid == pid && !(*xm_pool)[i].busy) {
                    int fd = (*xm_pool)[i].fd;
                    xm_pool->erase(xm_pool->begin() + (long)i);
                    if (tt::try_vec_grow(drop, drop.size() + 1)) drop.push_back(fd);
                    else close(fd);
                } else i++;
            }
        }
    }
    for (int fd : drop) close(fd);
}
/* processes that did not answer (stopped, hung broker, a process of another sandbox): skipped for a
 * while, so FindWindow, EnumWindows and broadcasts do not wait for them again and again (M4) */
struct xm_bad { pid_t pid; uint64_t until; };
xm_bad xm_bads[16];
unsigned xm_bad_next;
pthread_mutex_t xm_bad_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t xm_now_ms() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
bool xm_skipped(pid_t pid)
{
    uint64_t now = xm_now_ms();
    tt::SysvScopedLock l(xm_bad_lock);
    for (xm_bad &b : xm_bads) if (b.pid == pid && b.until > now) return true;
    return false;
}
struct xwin_pid_seen { uint32_t pid, tag; uint64_t until; };
xwin_pid_seen xwin_pid_cache[32];
unsigned xwin_pid_cache_next;
pthread_mutex_t xwin_pid_cache_lock = PTHREAD_MUTEX_INITIALIZER;
bool xwin_pid_alive_cached(int slot, uint64_t w)
{
    uint32_t pid = (uint32_t)w;
    uint32_t tag = __atomic_load_n(&table[slot].tag, __ATOMIC_ACQUIRE);
    uint64_t now = xm_now_ms();
    {
        tt::SysvScopedLock l(xwin_pid_cache_lock);
        for (const xwin_pid_seen &c : xwin_pid_cache)
            if (c.pid == pid && c.tag == tag && now < c.until) return true;
    }
    if (!slot_alive_as(w, tag)) return false;
    tt::SysvScopedLock l(xwin_pid_cache_lock);
    xwin_pid_seen *dst = nullptr;
    for (xwin_pid_seen &c : xwin_pid_cache)
        if (c.pid == pid) { dst = &c; break; }
    if (!dst) dst = &xwin_pid_cache[xwin_pid_cache_next++ % 32];
    *dst = { pid, tag, now + 500 };
    return true;
}
void xwin_pid_forget(pid_t pid)
{
    tt::SysvScopedLock l(xwin_pid_cache_lock);
    for (xwin_pid_seen &c : xwin_pid_cache)
        if (c.pid == (uint32_t)pid) c.until = 0;
}
}
void tt_xm_unreachable(pid_t pid)
{
    xwin_pid_forget(pid);
    tt::SysvScopedLock l(xm_bad_lock);
    xm_bad *slot = NULL;
    for (xm_bad &b : xm_bads) if (b.pid == pid) slot = &b;
    if (!slot) slot = &xm_bads[xm_bad_next++ % 16];
    *slot = { pid, xm_now_ms() + 3000 };
}

int tt_xm_acquire(pid_t pid, bool enumerate, int *err, tt::UnwindUndo *on_fd)
{
    *err = 0;
    if (int fd = xm_pool_take_idle(pid, enumerate, on_fd); fd >= 0) return fd;
    /* enumeration: skips a process that did not answer lately, and caps idle pooled sockets per peer */
    if (enumerate && xm_skipped(pid)) { *err = 1460; return -1; }
    int fd = tt_hbroker_window_messages(pid, enumerate, err);
    if (fd < 0) {
        if (*err == 1816) {
            if (int reuse = xm_pool_take_idle(pid, enumerate, on_fd); reuse >= 0) { *err = 0; return reuse; }
        }
        if (enumerate && *err != 1816) tt_xm_unreachable(pid);
        return -1;   /* (the limit: not unreachable) */
    }
    tt::SysvScopedLock l(xm_pool_lock);
    if (!xm_pool) xm_pool = new (std::nothrow) std::vector<xm_conn>();
    if (xm_pool && tt::try_vec_grow(*xm_pool, xm_pool->size() + 1u))
        xm_pool->push_back({ pid, fd, true, ++xm_pool_clock, enumerate });
    if (on_fd) on_fd->held((void *)(intptr_t)(fd + 1));
    return fd;
}
void tt_xm_release(int fd, bool ok)
{
    int drop[8];
    size_t ndrop = 0;
    bool close_self = false;
    {
        tt::SysvScopedLock l(xm_pool_lock);
        if (!xm_pool) { close_self = true; }
        else {
            size_t idx = xm_pool->size();
            for (size_t i = 0; i < xm_pool->size(); i++) if ((*xm_pool)[i].fd == fd) { idx = i; break; }
            if (idx == xm_pool->size()) { close_self = true; }
            else if (!ok) {
                xm_pool->erase(xm_pool->begin() + (long)idx);
                close_self = true;
            } else {
                pid_t pid = (*xm_pool)[idx].pid;
                bool is_enum = (*xm_pool)[idx].enumerate;
                (*xm_pool)[idx].busy = false;
                (*xm_pool)[idx].used = ++xm_pool_clock;
                auto evict_oldest = [&](pid_t only_pid, bool only_enum) {
                    size_t victim = xm_pool->size();
                    for (size_t i = 0; i < xm_pool->size(); i++) {
                        const xm_conn &c = (*xm_pool)[i];
                        if (c.busy || (only_pid && c.pid != only_pid) || (only_enum && !c.enumerate)) continue;
                        if (victim == xm_pool->size() || (int32_t)(c.used - (*xm_pool)[victim].used) < 0) victim = i;
                    }
                    if (victim < xm_pool->size()) {
                        if (ndrop < sizeof(drop) / sizeof(drop[0])) drop[ndrop++] = (*xm_pool)[victim].fd;
                        else close((*xm_pool)[victim].fd);
                        xm_pool->erase(xm_pool->begin() + (long)victim);
                    }
                };
                size_t enum_peer_idle = 0, peer_idle = 0, total_idle = 0;
                for (const xm_conn &c : *xm_pool) {
                    if (!c.busy) {
                        total_idle++;
                        if (c.pid == pid) {
                            peer_idle++;
                            if (c.enumerate) enum_peer_idle++;
                        }
                    }
                }
                if (is_enum) {
                    while (enum_peer_idle > XM_POOL_ENUM_PEER_IDLE) {
                        evict_oldest(pid, true);
                        enum_peer_idle--; peer_idle--; total_idle--;
                    }
                }
                while (peer_idle > XM_POOL_PEER_IDLE) { evict_oldest(pid, false); peer_idle--; total_idle--; }
                while (total_idle > XM_POOL_MAX_IDLE) { evict_oldest(0, false); total_idle--; }
            }
        }
    }
    if (close_self) close(fd);
    for (size_t i = 0; i < ndrop; i++) close(drop[i]);
}
/* at_end=true UnwindUndo variant: PlainLock avoids tt_nosuspend nesting / TLS teardown hazards */
void tt_xm_release_plain(int fd)
{
    {
        tt::PlainLock l(xm_pool_lock);
        if (xm_pool) {
            for (size_t i = 0; i < xm_pool->size(); i++)
                if ((*xm_pool)[i].fd == fd) { xm_pool->erase(xm_pool->begin() + (long)i); break; }
        }
    }
    close(fd);
}
void tt_xm_thread_exit(void) {}   /* connections are process-pooled (MULTI-7) */
void tt_xwin_pids(std::vector<pid_t> *out)
{
    if (!table_ready()) return;
    uint32_t me = tt_self_pid();
    std::vector<std::pair<uint32_t, uint32_t>> dead;
    int hi = table_hi();
    for (int i = 1; i < hi; i++) {
        uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
        uint32_t pid = (uint32_t)w;
        if (!pid || pid == me || (w & PENDING)) continue;
        bool seen = false;
        for (pid_t p : *out) if ((uint32_t)p == pid) { seen = true; break; }
        for (size_t k = 0; !seen && k < dead.size(); k++) seen = dead[k].first == pid && dead[k].second == table[i].tag;
        if (seen) continue;   /* (a dead owner with thousands of slots is asked about once) */
        if (xwin_pid_alive_cached(i, w)) {
            if (tt::try_vec_grow(*out, out->size() + 1)) out->push_back((pid_t)pid);
        } else {
            if (tt::try_vec_grow(dead, dead.size() + 1)) dead.push_back({ pid, table[i].tag });
        }
    }
}

int tt_xm_send(int fd, const tt_xm_hdr *h, const void *data, size_t n, bool nonblock)
{
    if (n > UINT32_MAX) return 0;
    tt_xm_hdr x = *h;
    x.len = (uint32_t)n; x.flags &= ~XMF_MEMFD;
    int mfd = -1;
    iovec v[2] = { { &x, sizeof x }, { (void *)data, 0 } };
    if (n > TT_XM_INLINE) {   /* too big for one packet: a memfd */
        mfd = memfd_create("titania-xmsg", MFD_CLOEXEC);
        if (mfd < 0) return 0;
        size_t done = 0;
        while (done < n) { ssize_t k = write(mfd, (const char *)data + done, n - done); if (k < 0 && errno == EINTR) continue; if (k <= 0) { close(mfd); return 0; } done += (size_t)k; }
        x.flags |= XMF_MEMFD;
    } else v[1].iov_len = n;
    const ssize_t r = tt_send_fds(fd, v, 2, &mfd, mfd >= 0 ? 1 : 0, MSG_NOSIGNAL | (nonblock ? MSG_DONTWAIT : 0));
    int e = errno;
    if (mfd >= 0) close(mfd);
    if (r < 0 && (e == EAGAIN || e == EWOULDBLOCK)) return -1;
    return r == (ssize_t)(sizeof x + v[1].iov_len) ? 1 : 0;
}
bool tt_xm_write(int fd, const tt_xm_hdr *h, const void *data, size_t n) { return tt_xm_send(fd, h, data, n, false) > 0; }

struct xm_read_buf {
    uint8_t *p = nullptr;
    size_t cap = 0;
    ~xm_read_buf() { free(p); }
};
static thread_local xm_read_buf tl_xm_read_buf;

bool tt_xm_read(int fd, tt_xm_hdr *h, tt::TryBuf *out)
{
    /* reusable per-thread scratch buffer avoids per-packet 32 KiB malloc/free */
    size_t cap = sizeof *h + TT_XM_INLINE;
    *out = tt::TryBuf();
    if (tl_xm_read_buf.cap < cap) {
        uint8_t *nb = (uint8_t *)malloc(cap);
        if (!nb) return false;
        free(tl_xm_read_buf.p);
        tl_xm_read_buf.p = nb;
        tl_xm_read_buf.cap = cap;
    }
    uint8_t *buf = tl_xm_read_buf.p;
    iovec v = { buf, cap };
    int mfd = -1, nfd = 0;
    const ssize_t r = tt_recv_fds(fd, &v, 1, &mfd, 1, &nfd, MSG_TRUNC);
    bool ok = false;
    if (r >= (ssize_t)sizeof *h && (size_t)r <= cap) {
        memcpy(h, buf, sizeof *h);
        if (h->flags & XMF_MEMFD) {
            /* Validate header/file coherence before allocating (M1: reject malformed or unbacked sparse memfds without allocating);
             * read in chunks via fallible TryBuf so OOM fails cleanly instead of aborting or SIGBUSing on shrink. */
            struct stat st;
            bool hdr_ok = !(h->op == XM_SEND && h->msg == 0x004Au /* WM_COPYDATA */ && h->arg[1] != ((1ull << 32) | (uint64_t)h->len));
            uint64_t min_blocks = ((uint64_t)h->len + 511ull) / 512ull;
            if (hdr_ok && mfd >= 0 && (size_t)r == sizeof *h && h->len > TT_XM_INLINE &&
                !fstat(mfd, &st) && S_ISREG(st.st_mode) && (uint64_t)st.st_size == h->len &&
                st.st_blocks > 0 && (uint64_t)st.st_blocks >= min_blocks) {
                size_t done = 0;
                ok = true;
                while (done < h->len) {
                    size_t want = h->len - done < cap ? h->len - done : cap;
                    ssize_t k = pread(mfd, buf, want, (off_t)done);
                    if (k < 0 && errno == EINTR) continue;
                    if (k <= 0 || !out->append(buf, (size_t)k)) { ok = false; break; }
                    done += (size_t)k;
                }
                if (ok) h->flags &= ~XMF_MEMFD;
            }
        } else if ((size_t)r - sizeof *h == h->len) {
            ok = out->append(buf + sizeof *h, h->len);
        }
    }
    if (mfd >= 0) close(mfd);
    if (!ok) *out = tt::TryBuf();
    return ok;
}
bool tt_xm_read(int fd, tt_xm_hdr *h, std::vector<uint8_t> *out)
{
    tt::TryBuf tb;
    out->clear();
    if (!tt_xm_read(fd, h, &tb)) return false;
    if (tb.size()) {
        const uint8_t *p = (const uint8_t *)tb.data();
        out->assign(p, p + tb.size());
    }
    return true;
}

/* the owner's side: one native thread per connection, requests answered in order. At most 64 connections
 * per peer process and 512 in all (M7: each costs a thread; a peer that opens connections without end is
 * refused beyond that) */
extern bool tt_user_xproc_set_foreground(HWND h, const uint8_t *tok, size_t n);   /* user32_geom.cpp */
namespace {
constexpr uint32_t XM_SETFG = 10;   /* cross-process SetForegroundWindow (payload: optional xdg_activation token) */
constexpr uint32_t XM_IME   = 11;   /* cross-process xembed IME enable/cursor/text-input handoff */
constexpr uint64_t XM_IDLE_EVICT_MS = 1000;
struct xm_peer { pid_t pid; int n; };
struct xm_srv { pid_t pid; int sock; bool idle, closing, counted; uint64_t idle_since; };
xm_peer xm_peers[64];
std::vector<xm_srv *> *xm_srvs;
int xm_live;
pthread_mutex_t xm_peer_lock = PTHREAD_MUTEX_INITIALIZER;
void peer_drop_locked(pid_t pid)
{
    for (xm_peer &e : xm_peers) if (e.n && e.pid == pid) { e.n--; xm_live--; return; }
}
bool evict_idle_locked(pid_t match_pid)
{
    if (!xm_srvs) return false;
    uint64_t now = xm_now_ms();
    xm_srv *best = NULL;
    for (xm_srv *s : *xm_srvs) {
        if (!s->idle || s->closing || !s->counted) continue;
        if (match_pid && s->pid != match_pid) continue;
        if (now < s->idle_since || now - s->idle_since < XM_IDLE_EVICT_MS) continue;
        if (best && s->idle_since >= best->idle_since) continue;
        pollfd pf = { s->sock, POLLIN, 0 };
        if (poll(&pf, 1, 0) != 0) continue;   /* readable or HUP: let xm_thread handle it */
        best = s;
    }
    if (!best) return false;
    best->closing = true;
    best->idle = false;
    best->counted = false;
    peer_drop_locked(best->pid);
    /* SHUT_RD wakes poll and makes future client writes fail with EPIPE, while keeping any
     * packet queued right before shutdown readable and the reply half open so xm_thread drains it. */
    shutdown(best->sock, SHUT_RD);
    return true;
}
bool peer_take(pid_t pid)
{
    tt::SysvScopedLock l(xm_peer_lock);
    if (xm_live >= TT_XM_MAX_CONNS && !evict_idle_locked(0)) return false;
    xm_peer *p = NULL, *free_ = NULL;
    for (xm_peer &e : xm_peers) { if (e.n && e.pid == pid) p = &e; if (!e.n && !free_) free_ = &e; }
    if (!p) { if (!free_) return false; p = free_; p->pid = pid; p->n = 0; }
    if (p->n >= TT_XM_MAX_PEER_CONNS && !evict_idle_locked(pid)) return false;
    p->n++; xm_live++;
    return true;
}
void peer_drop(pid_t pid)
{
    tt::SysvScopedLock l(xm_peer_lock);
    peer_drop_locked(pid);
}
}
bool tt_xwin_set_foreground(pid_t pid, HWND h, const char *token)
{
    size_t tlen = token ? strlen(token) : 0;
    if (tlen >= 512) tlen = 0;
    tt_xm_hdr req = {};
    req.op = XM_SETFG;
    req.hwnd = (uint32_t)(uintptr_t)h;
    int fd = -1, broken = 0;
    uint64_t deadline = xm_now_ms() + 500;
    for (;;) {
        int err = 0;
        fd = tt_xm_acquire(pid, false, &err);
        if (fd >= 0) {
            if (tt_xm_write(fd, &req, tlen ? token : NULL, tlen)) break;
            tt_xm_release(fd, false);
            fd = -1;
            if (++broken > 2) return false;
            continue;
        }
        if ((err != 1460 && err != 1816) || tt_xwin_owner(h, NULL) != pid || xm_now_ms() >= deadline) return false;
        usleep(5000);
    }
    tt_xm_hdr rep = {};
    std::vector<uint8_t> out;
    bool ok = tt_poll_fd_eintr(fd, POLLIN, 1000) > 0 && tt_xm_read(fd, &rep, &out) && rep.op == XM_SETFG;
    tt_xm_release(fd, ok);
    return ok && rep.result != 0;
}
bool tt_xwin_send_ime(pid_t pid, HWND h, uint32_t sub, const void *data, size_t len, bool wait_reply)
{
    if (pid <= 0 || pid == (pid_t)tt_self_pid()) return false;
    tt_xm_hdr req = {};
    req.op = XM_IME;
    req.hwnd = (uint32_t)(uintptr_t)h;
    req.msg = sub;
    int timeout_ms = wait_reply ? 500 : 100;
    for (int attempt = 0; attempt < 2; attempt++) {
        int err = 0;
        int fd = tt_xm_acquire(pid, false, &err);
        if (fd < 0) return false;
        if (!tt_xm_write(fd, &req, data, len)) {
            tt_xm_release(fd, false);
            continue;
        }
        tt_xm_hdr rep = {};
        std::vector<uint8_t> out;
        int pr = tt_poll_fd_eintr(fd, POLLIN, timeout_ms);
        bool got_rep = (pr > 0) && tt_xm_read(fd, &rep, &out);
        if (!got_rep) {
            tt_xm_release(fd, false);
            /* Peer may have evicted a pooled fd after idle timeout right as we wrote: retry once on EOF. */
            if (pr > 0) continue;
            return false;
        }
        bool ok = (rep.op == XM_IME);
        tt_xm_release(fd, ok);
        return ok && rep.result != 0;
    }
    return false;
}
static void *xm_thread(void *arg)
{
    xm_srv *s = (xm_srv *)arg;
    int sock = s->sock;
    pid_t peer = s->pid;
    pthread_setname_np(pthread_self(), "tt-xmsg");
    tt::TryBuf in;
    std::vector<uint8_t> out;
    tt_xm_hdr h;
    for (;;) {
        {
            tt::SysvScopedLock l(xm_peer_lock);
            if (s->closing) break;
            s->idle = true;
            s->idle_since = xm_now_ms();
        }
        int pr = tt_poll_fd_eintr(sock, POLLIN, -1);
        bool closing = false;
        {
            tt::SysvScopedLock l(xm_peer_lock);
            s->idle = false;
            closing = s->closing;
            if (pr <= 0 && !closing) break;
        }
        if (!tt_xm_read(sock, &h, &in)) break;
        tt_xm_hdr r = {}; r.op = h.op; r.hwnd = h.hwnd; r.msg = h.msg;
        out.clear();
        if (h.op == XM_SETFG)
            r.result = tt_user_xproc_set_foreground((HWND)(uintptr_t)h.hwnd, (const uint8_t *)in.data(), in.size()) ? 1 : 0;
        else if (h.op == XM_IME)
            r.result = tt_imm_xproc_handle(peer, (HWND)(uintptr_t)h.hwnd, h.msg, (const uint8_t *)in.data(), in.size()) ? 1 : 0;
        else
            tt_user_xm_serve(&h, (const uint8_t *)in.data(), in.size(), &r, &out, sock, peer);
        in = tt::TryBuf();   /* release large incoming payload before waiting again */
        if (r.op && !tt_xm_write(sock, &r, out.data(), out.size())) break;   /* op 0: answered already (by the window's thread) */
        if (closing) break;
    }
    {
        tt::SysvScopedLock l(xm_peer_lock);
        if (xm_srvs) {
            for (size_t i = 0; i < xm_srvs->size(); i++) {
                if ((*xm_srvs)[i] == s) { xm_srvs->erase(xm_srvs->begin() + (long)i); break; }
            }
        }
        if (s->counted) { s->counted = false; peer_drop_locked(peer); }
    }
    close(sock);
    delete s;
    return NULL;
}
static pid_t sock_peer(int sock)
{
    ucred cr = {}; socklen_t cl = sizeof cr;
    return getsockopt(sock, SOL_SOCKET, SO_PEERCRED, &cr, &cl) ? -1 : cr.pid;
}
/* hbroker.cpp: may the peer of sock have one more connection (then counted), or is it at the limit */
bool tt_xwin_msg_admit(int sock) { pid_t p = sock_peer(sock); return p > 0 && peer_take(p); }
void tt_xwin_msg_unadmit(int sock) { pid_t p = sock_peer(sock); if (p > 0) peer_drop(p); }
bool tt_xwin_serve_messages(int sock)   /* (admitted) */
{
    pid_t peer = sock_peer(sock);
    xm_srv *s = new (std::nothrow) xm_srv{ peer, sock, false, false, true, 0 };
    if (!s) { tt_xwin_msg_unadmit(sock); return false; }
    bool oom = false;
    {
        tt::SysvScopedLock l(xm_peer_lock);
        if (!xm_srvs) xm_srvs = new (std::nothrow) std::vector<xm_srv *>();
        if (!xm_srvs || !tt::try_vec_grow(*xm_srvs, xm_srvs->size() + 1)) {
            if (s->counted) { s->counted = false; peer_drop_locked(peer); }
            oom = true;
        } else xm_srvs->push_back(s);
    }
    if (oom) { delete s; return false; }
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
    bool ok = pthread_create(&t, &at, xm_thread, s) == 0;
    pthread_attr_destroy(&at);
    if (!ok) {
        {
            tt::SysvScopedLock l(xm_peer_lock);
            for (size_t i = 0; i < xm_srvs->size(); i++) {
                if ((*xm_srvs)[i] == s) { xm_srvs->erase(xm_srvs->begin() + (long)i); break; }
            }
            if (s->counted) { s->counted = false; peer_drop_locked(peer); }
        }
        delete s;
    }
    return ok;
}
int tt_xm_live_connections(void) { tt::SysvScopedLock l(xm_peer_lock); return xm_live; }

/* ------------------------------------------------------------------ channel messages */

bool tt_xp_send(int sock, const void *msg, size_t n, int fd)
{
    iovec v = { (void *)msg, n };
    return tt_send_fds(sock, &v, 1, &fd, fd >= 0 ? 1 : 0, MSG_NOSIGNAL) == (ssize_t)n;
}
ssize_t tt_xp_recv(int sock, void *msg, size_t n, int *fd, int timeout_ms)
{
    if (fd) *fd = -1;
    pollfd p = { sock, POLLIN, 0 };
    int k = tt_poll_eintr(&p, 1, timeout_ms);
    if (k == 0) return 0;
    if (k < 0) return -1;
    iovec v = { msg, n };
    int got_fd = -1, nfd = 0;
    const ssize_t r = tt_recv_fds(sock, &v, 1, &got_fd, 1, &nfd, 0);
    if (r <= 0) {
        if (got_fd >= 0) close(got_fd);
        return -1;
    }
    if (fd) *fd = got_fd;
    else if (got_fd >= 0) close(got_fd);
    return r;
}

uint32_t tt_xp_pick_modifiers(const tt_xp_formats *f, uint32_t format, const uint64_t *ours, uint32_t n, uint64_t *out, uint32_t *nscan)
{
    uint32_t count = f->count < TT_XP_MAX_FORMATS ? f->count : TT_XP_MAX_FORMATS, k = 0, ks = 0;
    if (nscan) *nscan = 0;
    if (!count) { for (uint32_t i = 0; i < n; i++) out[i] = ours[i]; return n; }   /* no dmabuf list: the device's choice */
    /* in the owner's order of preference; the scan-out ones are gathered at the front */
    for (uint32_t i = 0; i < count; i++) {
        if (f->f[i].format != format) continue;
        bool mine = false, dup = false;
        for (uint32_t j = 0; j < n && !mine; j++) mine = ours[j] == f->f[i].modifier;
        for (uint32_t j = 0; j < k && !dup; j++) dup = out[j] == f->f[i].modifier;
        if (!mine || dup || k >= n) continue;
        if (f->f[i].flags & XPF_SCANOUT) { for (uint32_t j = k; j > ks; j--) out[j] = out[j - 1]; out[ks++] = f->f[i].modifier; k++; }
        else out[k++] = f->f[i].modifier;
    }
    if (nscan) *nscan = ks;
    return k;
}

bool tt_xp_suboptimal(const tt_xp_formats *f, uint32_t format, const uint64_t *ours, uint32_t n, uint64_t modifier, bool scanout_refused)
{
    if (!f->count || !n) return false;
    uint64_t sbo[32];
    tt::TryBuf heap_m;
    uint64_t *m = sbo;
    if (n > 32) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)n, sizeof(uint64_t), &bytes) || !heap_m.reserve(bytes)) return false;
        m = reinterpret_cast<uint64_t *>(heap_m.data());
    }
    uint32_t ks = 0, k = tt_xp_pick_modifiers(f, format, ours, n, m, &ks);
    if (!k) return false;   /* nothing a new swapchain could be made with: this one is the best there is */
    bool listed = false, scan = false;
    for (uint32_t i = 0; i < k && !listed; i++) if (m[i] == modifier) { listed = true; scan = i < ks; }
    if (!listed) return true;                    /* the compositor does not take this modifier any more */
    return ks && !scan && !scanout_refused;      /* it could scan out other modifiers the device has */
}

bool tt_xp_explicit_sync(void)
{
    static int state;   /* 0 not read, 1 on, 2 off */
    int v = __atomic_load_n(&state, __ATOMIC_RELAXED);
    if (!v) { const char *e = getenv("TITANIA_EXPLICIT_SYNC"); v = e && !strcmp(e, "0") ? 2 : 1; __atomic_store_n(&state, v, __ATOMIC_RELAXED); }
    return v == 1;
}

bool tt_xp_stats(void)
{
    static int state;   /* 0 not read, 1 on, 2 off */
    int v = __atomic_load_n(&state, __ATOMIC_RELAXED);
    if (!v) { const char *e = getenv("TITANIA_XP_STATS"); v = e && *e && strcmp(e, "0") ? 1 : 2; __atomic_store_n(&state, v, __ATOMIC_RELAXED); }
    return v == 1;
}

int tt_xwin_channel(HWND h, tt_xwin_info *info)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    if (!pid) pid = tt_xembed_host(h);   /* our child embedded in another process's window: its frames go there */
    if (!pid) return -1;
    tt_xwin_info tmp;
    return tt_hbroker_window_channel(pid, (uint32_t)(uintptr_t)h, info ? info : &tmp, sizeof tmp);
}

/* ------------------------------------------------------------------ the owner's side of a channel */
uint32_t tt_xembed_cursor_taken_flag = 0;

namespace {
struct channel;
struct remote_buf {
    uint32_t id;
    struct wl_buffer *buf;
    int w, h;
    channel *c;
    bool alive;   /* false once the channel is gone: a late release event sends nothing */
    struct wp_linux_drm_syncobj_timeline_v1 *release;   /* explicit sync: the compositor signals its points, not us */
    const uint32_t *map = NULL; size_t maplen = 0;      /* a shm buffer (embedded child's GDI frames), read by tests */
};
struct frame { uint32_t id; uint64_t point, stamp, present_id; bool want_feedback; RECT dmg; };
struct embed;
/* TITANIA_XP_STATS: from vkQueuePresentKHR in the presenter to the commit and to the screen (ns) */
struct latency { uint64_t n, sum, min, max; void add(uint64_t v) { if (!n || v < min) min = v; if (v > max) max = v; sum += v; n++; } };
/* Frames are paced like a swapchain on this window would be: one buffer goes to the compositor
 * per frame callback; FIFO presents queue behind it, MAILBOX keeps only the newest, IMMEDIATE
 * replaces at once. A window that gets no frame callbacks (hidden, occluded) still moves on after
 * a while, so the presenter never blocks for good. State under tt_wl_lock. */
struct channel {
    int sock; HWND hwnd; std::vector<remote_buf *> bufs;
    std::deque<frame> queue;
    bool in_flight, closed;
    uint64_t flight_since, generation;
    struct wp_linux_drm_syncobj_timeline_v1 *acquire;   /* explicit sync: the presenter's rendering */
    uint64_t formats_key, formats_checked;   /* the list XP_FORMATS had; when it was last compared (ms) */
    latency to_commit, to_screen; uint64_t discarded, sync_frames;
    bool offered;                            /* XP_FORMATS offered explicit sync */
    uint64_t modifier; uint32_t resent;      /* the images' modifier; how often the list was sent again */
    /* a frame that cannot be committed while a presenter of this process has the content surface:
     * it goes back when a frame's time has passed, so its presenter is still paced */
    frame parked; bool has_parked;
    /* XP_RELEASE and XP_SUBOPTIMAL the presenter's socket had no room for: it only reads when it
     * acquires, and a release that got lost would lose the image for good */
    std::deque<tt_xp_msg> outq;
    std::deque<int> outfds;     /* the fds of XE_SHMBUF answers in outq (XPB_SHM in flags), in order */
    bool broken = false;        /* too much waiting to go out: the channel thread closes it */
    bool had_acquire = false;   /* an acquire timeline arrived: the swapchain is explicitly synchronised */
    bool told = false; uint64_t tell_since = 0;   /* XP_SUBOPTIMAL was said (a swapchain stays suboptimal: once is enough); since when there is a reason to */
    /* for tests (tt_xp_owner_info): frames committed, parked frames sent back and the shortest time
     * one was held (ms), sends that found the socket full */
    uint64_t committed = 0, park_back = 0, park_min = 0, send_full = 0;
    /* a channel to an embedded child of another process (c->hwnd is that child): its process's control
     * and GDI channel (ctl), or a swapchain of its process on it */
    embed *e = NULL;
    bool ctl = false;
    uint32_t refs = 1;
};
/* active channels (unlinked on teardown and freed once refs hit 0); under tt_wl_lock */
std::vector<channel *> channels;
/* bounded stats snapshot of recently closed non-embedded channels (for tt_xp_owner_info after teardown) */
struct closed_channel_info { HWND hwnd; uint64_t modifier, resent, had_acquire, committed, has_parked, park_back, park_min, send_full; };
std::deque<closed_channel_info> closed_infos;
void channel_ref(channel *c) { c->refs++; }
void channel_unref(channel *c)
{
    if (c && --c->refs == 0)
        tt_wl_defer_delete([](void *p) { delete (channel *)p; }, c);
}
uint64_t now_ms() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
/* Messages to the presenter, under tt_wl_lock. They never block (the presenter may not be reading)
 * and are never dropped: what does not fit waits in the channel and goes out in order, tried again
 * with everything the channel thread does. */
void outq_clear(channel *c)
{
    c->outq.clear();
    for (int fd : c->outfds) close(fd);
    c->outfds.clear();
}
bool carries_fd(const tt_xp_msg &m) { return m.op == XE_SHMBUF && (m.flags & XPB_SHM); }
void flush_out(channel *c)
{
    while (!c->closed && !c->outq.empty()) {
        const tt_xp_msg &m = c->outq.front();
        int fd = carries_fd(m) && !c->outfds.empty() ? c->outfds.front() : -1;
        iovec v = { (void *)&m, sizeof m };
        if (tt_send_fds(c->sock, &v, 1, &fd, fd >= 0 ? 1 : 0, MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) { c->send_full++; return; }
            if (errno == EPIPE || errno == ECONNRESET || errno == ENOTCONN) outq_clear(c);   /* the presenter is gone */
            return;   /* anything else (no memory for it now): again later, nothing is dropped */
        }
        if (fd >= 0) { close(fd); c->outfds.pop_front(); }
        c->outq.pop_front();
    }
}
/* a presenter that makes us answer and never reads (not ours: it reads with every acquire) must
 * not make the queue grow for good: at this many waiting messages the channel is given up */
enum { OUTQ_MAX = 4096 };
void post(channel *c, const tt_xp_msg &m, int fd = -1)
{
    if (c->closed || c->broken) { if (fd >= 0) close(fd); return; }
    /* pointer motion and origins not sent yet are replaced by newer ones (review 104b L5: a child's
     * process stopped for a moment under a fast mouse filled the queue and lost its channel) */
    if (fd < 0 && !c->outq.empty() && ((m.op == XE_MOUSE && m.id == 0x0200 /* WM_MOUSEMOVE */) || m.op == XE_ORIGIN)) {
        tt_xp_msg &b = c->outq.back();
        if (b.op == m.op && b.id == m.id && b.flags == m.flags) { b = m; return; }
    }
    size_t fd_need = 0;
    if ((fd >= 0 && !tt::deque_push_probe_bytes(c->outfds, 1u, &fd_need)) ||
        !tt::try_deque_push_ok(c->outq, fd_need)) {
        if (fd >= 0) close(fd);
        c->broken = true;
        outq_clear(c);
        return;
    }
    c->outq.push_back(m);
    if (fd >= 0) { c->outq.back().flags |= XPB_SHM; c->outfds.push_back(fd); }
    flush_out(c);
    if (c->outq.size() > OUTQ_MAX) { c->broken = true; outq_clear(c); }
}

/* the compositor gave a buffer back (Wayland event thread) */
void buffer_released(void *data)
{
    remote_buf *b = (remote_buf *)data;
    tt_wl_lock();
    /* with explicit sync the release point says it, per commit; wl_buffer.release (if it comes at
     * all) cannot tell which commit it means and would free an image that is on screen again */
    if (b->alive && !b->release) { tt_xp_msg m = {}; m.op = XP_RELEASE; m.id = b->id; post(b->c, m); }
    tt_wl_unlock();
}
/* wp_presentation feedback (or unshown drop) back to the presenter, under tt_wl_lock */
void presented_now(channel *c, uint32_t id, uint64_t present_id, int64_t ns, uint32_t refresh_ns)
{
    tt_xp_msg m = {};
    m.op = XP_PRESENTED;
    m.id = id;
    m.flags = ns > 0 ? 1u : 0u;
    m.w = refresh_ns;
    m.modifier = present_id;
    m.point = ns > 0 ? (uint64_t)ns : 0ull;
    post(c, m);
}
/* a frame that was not committed goes straight back */
void release_now(channel *c, const frame &f)
{
    tt_xp_msg m = {}; m.op = XP_RELEASE; m.id = f.id; m.point = f.point; post(c, m);
    if (f.want_feedback) presented_now(c, f.id, f.present_id, 0, 0);
}
const size_t max_remote_bufs = 128;   /* live images of one channel (vkCreateSwapchainKHR takes up to 64) */
remote_buf *find(channel *c, uint32_t id) { for (remote_buf *b : c->bufs) if (b->id == id && b->alive) return b; return NULL; }
void frame_done(void *data, uint64_t gen);
uint64_t now_ns() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
/* TITANIA_XP_STATS & XP_PRESENTED feedback: the compositor showed a frame, or never will (Wayland event thread) */
struct shown_frame { struct channel *c; uint32_t id; uint64_t stamp, present_id; bool want_feedback; };
void frame_shown(void *data, int64_t ns, uint32_t refresh_ns)
{
    shown_frame *s = (shown_frame *)data;
    tt_wl_lock();
    if (s->stamp) {
        if (ns > 0 && (uint64_t)ns >= s->stamp) s->c->to_screen.add((uint64_t)ns - s->stamp);
        else s->c->discarded++;
    }
    if (s->want_feedback) presented_now(s->c, s->id, s->present_id, ns, refresh_ns);
    channel_unref(s->c);
    tt_wl_unlock();
    delete s;
}
void unpark(channel *c)
{
    if (!c->has_parked) return;
    c->has_parked = false;
    uint64_t held = now_ms() - c->flight_since;
    if (!c->park_back++ || held < c->park_min) c->park_min = held;
    release_now(c, c->parked);
}
/* under tt_wl_lock; true: the frame is in flight (committed, or parked for a frame's time) */
bool show_embed(channel *c, const frame &f);
bool show(channel *c, const frame &f)
{
    if (c->closed) return false;
    if (c->e) return show_embed(c, f);
    tt_window *w = tt_window_get(c->hwnd);
    remote_buf *b = find(c, f.id);
    unpark(c);
    c->in_flight = false;
    if (!w || !b || !b->buf) { release_now(c, f); return false; }
    /* A presenter of this process (Vulkan WSI, EGL) has the content surface and, with
     * linux-drm-syncobj-v1, the surface's one syncobj object: a commit of ours without points would be
     * the protocol error no_acquire_point and cost this process its compositor connection, and with
     * points we would need that object. Nothing of another process is committed meanwhile. Sending
     * such frames back at once (as happened to explicitly synchronised ones when a presenter appeared
     * under a running swapchain) left their presenter spinning; they are held for a frame's time. */
    if (tt_wl_remote_blocked(w)) {
        c->parked = f; c->has_parked = true;
        c->in_flight = true; c->flight_since = now_ms();
        return true;
    }
    /* a point goes with the timelines and the timelines with a point: anything else is a presenter's
     * mistake, and committing it would be a protocol error (or a frame shown before it is rendered) */
    bool sync = f.point != 0;
    if (sync != (b->release != NULL) || (sync && !c->acquire)) { release_now(c, f); return false; }
    tt_wl_frame wf = { c->acquire, b->release, f.point, NULL, NULL, ++c->generation };
    bool timed = f.stamp != 0;   /* TITANIA_XP_STATS in the presenter */
    bool need_cb = timed || f.want_feedback;
    shown_frame *sf = need_cb ? new (std::nothrow) shown_frame{ c, f.id, f.stamp, f.present_id, f.want_feedback } : NULL;   /* frame_shown's, once the buffer is committed */
    if (sf) { channel_ref(c); wf.shown = frame_shown; wf.shown_data = sf; }
    channel_ref(c);   /* frame_done's ref */
    if (!tt_wl_present_buffer(w, b->buf, b->w, b->h, frame_done, (void *)c, &wf)) {
        if (sf) { delete sf; channel_unref(c); }
        channel_unref(c);
        release_now(c, f);
        return false;
    }   /* not on screen */
    if (timed) { uint64_t t = now_ns(); if (t >= f.stamp) c->to_commit.add(t - f.stamp); if (sync) c->sync_frames++; }
    c->committed++;
    c->in_flight = true; c->flight_since = now_ms();
    tt_milestone(TT_MS_FRAME_REMOTE, "frame (another process)");
    if (sync) tt_milestone(TT_MS_FRAME_REMOTE_SYNC, "frame (another process, explicit sync)");
    return true;
}
void advance(channel *c);
/* ------------------------------------------------------------------ embedded children of other processes (the parent's side)
 * One record per embedded child (its process's embed channel, see xwindow.h), under tt_wl_lock, never
 * freed (frame callbacks and buffer releases may still name its channels). */
struct embed {
    HWND child, parent; pid_t pid;
    struct tt_wl_embed *surf;
    channel *ctl;
    RECT rel; bool visible;      /* from the child's process: its window rectangle relative to parent's client origin */
    bool parent_shown, parent_told;   /* its parent is on screen (WS_VISIBLE up to the toplevel; clipped or not); XE_PARENT said so */
    HWND top; RECT pos, vis;     /* placed last: the host toplevel, surface pixels, the visible part */
    RECT hit;                    /* the visible part on the screen (input), empty: none */
    POINT origin; bool origin_sent;
    bool lost; uint64_t lost_since;   /* sent with it: what is drawn into the bitmap of the window above it does (not) show, since when */
    int presenters;              /* swapchains of the child's process on it */
    bool dead, focus, captured, placed_once;
    remote_buf *last;            /* the shm frame committed last (test hook) */
    LONG dmg_right, dmg_bottom;  /* how far the damage of the shm frames went since the test hook looked (nothing before its first look) */
    uint64_t frames_shm, frames_dmabuf;
    bool viewable = false;       /* placed on a shown toplevel with something not clipped away */
    bool shows = false;          /* the same without a compositor (headless: geometry and input only) */
    bool focusable() const { return shows && input; }
    bool input = false;          /* P and its ancestors are enabled AND child_input: input over it goes to the child */
    bool child_input = true;     /* the child itself accepts pointer input (not WS_DISABLED / WS_EX_TRANSPARENT) */
    HWND focus_win = NULL;       /* the window under the child that has the keyboard focus (another process's) */
    bool focus_pending = false;  /* XE_FOCUS accepted, P's process's focus window not set yet: keys go to it */
    HWND refocus = NULL;         /* had the focus when its toplevel was deactivated: gets it back on activation */
    bool deact_kill = false;     /* XE_KILLFOCUS for a deactivation went out: its XE_FOCUS 0 keeps refocus */
    uint64_t reparked = 0;       /* held or parked swapchain frames committed when it was shown again (test hook) */
    /* nested (topic 107): the embed whose process vouched for this child (its window `parent` is under that
     * embed's child), the depth below the root embed (0: a root, parent is ours) */
    embed *outer = NULL;
    int depth = 0;
    uint64_t start = 0;          /* nested: the child's process (tt_proc_start); its channel ends with it (review 107 H1) */
    /* its swapchains' frames, above the GDI frames on surf (as a toplevel's content surface); made for the first swapchain,
     * gone with the first GDI frame after the last one */
    struct tt_wl_embed *over = NULL;
    struct tt_wl_embed *front() const { return over ? over : surf; }
    uint64_t turn = 0;           /* of relayout_one's reading that was written last */
    /* windows of this embed's process under its child that host nested children: XE_SUBCLIENT as it came, keyed by HWND id */
    std::unordered_map<uint32_t, tt_xp_msg> subs;
};
/* live ones (dead records leave the list, the structs stay: channels name them) */
std::vector<embed *> embeds;
int nembeds;   /* live ones, read without the lock */
bool dmg_wanted;   /* the test hook looked at the damage once: it is kept from then on */
embed *hover, *grab, *kbd;   /* the pointer is over it / a button went down over it / it has the keyboard focus */
embed *cursor_by;            /* its cursor shape is shown (the pointer is over it): P's goes back when it leaves */
inline void set_cursor_by(embed *e) { cursor_by = e; __atomic_store_n(&tt_xembed_cursor_taken_flag, e != NULL ? 1u : 0u, __ATOMIC_RELEASE); }
bool cursor_reapply;         /* the pointer left cursor_by: tt_user_cursor_reapply once the lock is let go */
/* the root embed of a nested one (its parent is our window), under tt_wl_lock */
embed *root_of(embed *e) { for (int d = 0; e->outer && d <= XEMBED_DEPTH; d++) e = e->outer; return e; }
void embed_forget(embed *e, struct wl_buffer *b)
{
    tt_wl_embed_forget(e->surf, b);
    tt_wl_embed_forget(e->over, b);
    if (e->last && e->last->buf == b) e->last = NULL;
}
bool show_embed(channel *c, const frame &f)
{
    embed *e = c->e;
    remote_buf *b = find(c, f.id);
    unpark(c);
    c->in_flight = false;
    if (e->dead || !b || !b->buf) { release_now(c, f); return false; }
    /* a swapchain's frame while the child is not on screen (or detached before relayout_one):
     * held for a frame's time as for a hidden toplevel, the newest kept for when it is shown again */
    if (!c->ctl && (!e->viewable || !tt_wl_embed_placed(e->over))) {
        c->parked = f; c->has_parked = true;
        c->in_flight = true; c->flight_since = now_ms();
        return true;
    }
    bool sync = f.point != 0;
    if (sync != (b->release != NULL) || (sync && !c->acquire)) { release_now(c, f); return false; }
    tt_wl_frame wf = { c->acquire, b->release, f.point, NULL, NULL, ++c->generation };
    bool timed = f.stamp != 0;
    bool need_cb = timed || f.want_feedback;
    shown_frame *sf = need_cb ? new (std::nothrow) shown_frame{ c, f.id, f.stamp, f.present_id, f.want_feedback } : NULL;
    if (sf) { channel_ref(c); wf.shown = frame_shown; wf.shown_data = sf; }
    channel_ref(c);   /* frame_done's ref */
    if (!tt_wl_embed_present(c->ctl ? e->surf : e->over, b->buf, b->w, b->h, c->ctl ? &f.dmg : NULL, frame_done, (void *)c, &wf)) {
        if (sf) { delete sf; channel_unref(c); }
        channel_unref(c);
        release_now(c, f);
        return false;
    }
    if (timed) { uint64_t t = now_ns(); if (t >= f.stamp) c->to_commit.add(t - f.stamp); if (sync) c->sync_frames++; }
    c->committed++;
    if (c->ctl) {
        e->frames_shm++; e->last = b;
        if (e->over && !e->presenters) { tt_wl_embed_destroy(e->over); e->over = NULL; }   /* the last swapchain's last frame */
        if (__builtin_expect(dmg_wanted, 0)) { e->dmg_right = std::max(e->dmg_right, f.dmg.right); e->dmg_bottom = std::max(e->dmg_bottom, f.dmg.bottom); }
    } else { e->frames_dmabuf++; e->last = NULL; }
    c->in_flight = true; c->flight_since = now_ms();
    tt_milestone(TT_MS_FRAME_REMOTE, "frame (another process)");
    if (sync) tt_milestone(TT_MS_FRAME_REMOTE_SYNC, "frame (another process, explicit sync)");
    return true;
}
void embed_post(embed *e, uint32_t op, uint32_t id, int32_t x, int32_t y, uint32_t flags = 0, uint64_t a = 0, uint64_t b = 0, uint64_t d = 0)
{
    if (e->dead || !e->ctl) return;
    tt_xp_msg m = {}; m.op = op; m.id = id; m.offset = (uint32_t)x; m.stride = (uint32_t)y; m.flags = flags; m.modifier = a; m.point = b; m.stamp = d;
    post(e->ctl, m);
}
/* a nested child's place (topic 107): from its outer embed's and the client area of the outer process's
 * window it is under (XE_SUBCLIENT), clipped to what of the outer embed is visible. Under tt_wl_lock;
 * false: the outer one is gone or was never placed. */
bool nested_geometry(embed *e, HWND *top, RECT *pos, RECT *vis, POINT *origin, bool *input, bool *shown)
{
    embed *o = e->outer;
    if (!o || o->dead || !o->placed_once) return false;
    auto sub_it = o->subs.find((uint32_t)(uintptr_t)e->parent);
    const tt_xp_msg *sub = sub_it != o->subs.end() ? &sub_it->second : NULL;
    *top = o->top; *input = o->input;
    *shown = o->parent_shown && o->visible && sub && sub->flags;
    LONG ox = o->pos.left, oy = o->pos.top;   /* the outer child's window origin on the toplevel's surface */
    LONG cx = sub ? (int32_t)sub->offset : 0, cy = sub ? (int32_t)sub->stride : 0;
    LONG w = e->rel.right - e->rel.left, h = e->rel.bottom - e->rel.top;
    *pos = { ox + cx + e->rel.left, oy + cy + e->rel.top, ox + cx + e->rel.left + w, oy + cy + e->rel.top + h };
    *origin = { o->origin.x + o->rel.left + cx, o->origin.y + o->rel.top + cy };   /* the client origin of its parent on the screen */
    *vis = {};
    if (!sub || !sub->flags || !e->visible || !o->shows) return true;
    RECT c = { ox + o->vis.left, oy + o->vis.top, ox + o->vis.right, oy + o->vis.bottom };
    LONG kl = (int32_t)(uint32_t)sub->modifier, kt = (int32_t)(uint32_t)(sub->modifier >> 32), kr = (int32_t)(uint32_t)sub->point, kb = (int32_t)(uint32_t)(sub->point >> 32);
    c.left = std::max(c.left, std::max(ox + kl, pos->left)); c.top = std::max(c.top, std::max(oy + kt, pos->top));
    c.right = std::min(c.right, std::min(ox + kr, pos->right)); c.bottom = std::min(c.bottom, std::min(oy + kb, pos->bottom));
    if (c.right > c.left && c.bottom > c.top) *vis = { c.left - pos->left, c.top - pos->top, c.right - pos->left, c.bottom - pos->top };
    return true;
}
/* the child's place and clip from the parent's window tree (user32: the window lock, so not under ours),
 * then the nested children under it (topic 107: theirs follow from it) */
void reapply_cursor(void);
void relayout_one(embed *e, int level = 0)
{
    static uint64_t turns;
    tt_wl_lock();
    uint64_t turn = ++turns;
    bool dead = e->dead; HWND parent = e->parent; RECT rel = e->rel; bool visible = e->visible; bool nested = e->outer != NULL;
    tt_wl_unlock();
    if (dead) return;
    HWND top = NULL; RECT pos = {}, vis = {}; POINT origin = {}; bool input = false, shown = false;
    bool ok;
    if (nested) { tt_wl_lock(); ok = nested_geometry(e, &top, &pos, &vis, &origin, &input, &shown); parent = root_of(e)->parent; tt_wl_unlock(); }
    else ok = tt_user_embed_geometry(parent, rel, visible, &top, &pos, &vis, &origin, &input, &shown);
    tt_window *tw = ok ? tt_window_get(top) : NULL, *pw = tt_window_get(parent);
    std::vector<embed *> inner;
    bool need_reapply = false;
    if (int d = __atomic_load_n(&tt_xembed_test_place, __ATOMIC_RELAXED); __builtin_expect(d > 0, 0) && __atomic_compare_exchange_n(&tt_xembed_test_place, &d, -1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) usleep((useconds_t)d * 1000);
    tt_wl_lock();
    if (!e->dead && e->turn < turn) {   /* else another thread read the place after us and has written it (bug: the older one came last) */
        e->turn = turn;
        if (nested) rel = e->rel;
        struct tt_wl_embed *above = nested && e->outer && !e->outer->dead ? e->outer->front() : NULL;   /* stacked above the outer child */
        /* nothing moved: no commits (this runs after every SetWindowPos of the process); a toplevel surface
         * replaced or destroyed, or another scale, is a change (review 104b M4, L3), and so is an outer
         * child whose subsurface was made anew (a nested one would be under it) */
        bool same = e->placed_once && e->top == top && !memcmp(&e->pos, &pos, sizeof pos) && !memcmp(&e->vis, &vis, sizeof vis)
                    && !tt_wl_embed_stale(e->surf, tw, above) && !tt_wl_embed_stale(e->over, tw, e->surf);
        e->top = top; e->pos = pos; e->vis = vis; e->placed_once = nested ? ok : true;   /* a root whose parent cannot be placed stays "placed" (review 107 L5: it was placed again and flushed at every SetWindowPos) */
        bool need = !same && tt_wl_embed_place(e->surf, tw, pos, vis, above);
        if (!same) tt_wl_embed_place(e->over, tw, pos, vis, e->surf);
        if (!same) TT_TRACE("embedded child %p (depth %d): at %ld,%ld-%ld,%ld of %p, visible %ld,%ld-%ld,%ld\n", e->child, e->depth,
                            (long)pos.left, (long)pos.top, (long)pos.right, (long)pos.bottom, top, (long)vis.left, (long)vis.top, (long)vis.right, (long)vis.bottom);
        bool shows = ok && vis.right > vis.left && vis.bottom > vis.top;
        e->viewable = shows && tt_wl_embed_placed(e->surf) && (!e->over || tt_wl_embed_placed(e->over));   /* on a shown host surface (toplevel, layer, or popup) */
        if (!e->viewable) {
            for (channel *c : channels) {
                if (c->e != e || c->ctl || c->closed) continue;
                /* Unmapped subsurface will never fire its pending wl_surface.frame callback: drop stale
                 * in_flight and drain any FIFO backlog down to at most one newest parked frame so a shared
                 * GPU thread never stalls waiting on dead callbacks. */
                if (c->in_flight && !c->has_parked) {
                    c->in_flight = false;
                    c->generation++;
                    while (c->queue.size() > 1) { release_now(c, c->queue.front()); c->queue.pop_front(); }
                    if (!c->queue.empty()) {
                        frame q = c->queue.front(); c->queue.pop_front();
                        show_embed(c, q);
                    }
                } else if (c->has_parked && !c->queue.empty()) {
                    unpark(c);
                    while (c->queue.size() > 1) { release_now(c, c->queue.front()); c->queue.pop_front(); }
                    frame q = c->queue.front(); c->queue.pop_front();
                    show_embed(c, q);
                }
            }
        } else {
            for (channel *c : channels) {
                if (c->e != e || c->ctl || c->closed || !c->has_parked) continue;
                frame pf = c->parked;
                c->has_parked = false;
                c->in_flight = false;
                if (show_embed(c, pf)) e->reparked++;
                else advance(c);
            }
        }
        e->shows = shows;
        bool can_input = input && e->child_input;
        e->input = can_input;
        e->hit = {};
        if (shows) {
            LONG wx = origin.x + rel.left, wy = origin.y + rel.top;
            e->hit = { wx + vis.left, wy + vis.top, wx + vis.right, wy + vis.bottom };
        }
        if (!shows || !can_input) {   /* hidden, clipped away, disabled, or click-through: no capture, grab, or hover stays with it (review 104b M1) */
            e->captured = false;
            if (grab == e) grab = NULL;
            if (hover == e) {
                embed_post(hover, XE_LEAVE, 0, 0, 0);
                hover = NULL;
                if (cursor_by == e) { set_cursor_by(NULL); cursor_reapply = true; need_reapply = true; }
            }
        }
        bool lost = pw && tt_window_draws_nowhere(pw);   /* under the lock (this takes none): what another thread read before must not follow on it */
        if (lost != e->lost) { e->lost = lost; e->lost_since = tt_monotonic_100ns(); e->origin_sent = false; }
        if (ok && (!e->origin_sent || origin.x != e->origin.x || origin.y != e->origin.y)) {
            e->origin = origin; e->origin_sent = true;
            embed_post(e, XE_ORIGIN, lost, origin.x, origin.y, 0, 0, 0, e->lost_since);
        }
        if (need) embed_post(e, XE_EXPOSE, 0, 0, 0);
        if (ok && (!e->parent_told || shown != e->parent_shown)) {
            e->parent_shown = shown; e->parent_told = true;
            embed_post(e, XE_PARENT, shown, 0, 0);
        }
        if (level < XEMBED_DEPTH)
            for (embed *x : embeds)
                if (x->outer == e && !x->dead && tt::try_vec_grow(inner, inner.size() + 1))
                    inner.push_back(x);
    }
    tt_wl_unlock();
    if (need_reapply) reapply_cursor();
    for (embed *x : inner) relayout_one(x, level + 1);
}
/* the pointer left the child whose cursor shape was shown: ours again (not under tt_wl_lock) */
void reapply_cursor(void)
{
    tt_wl_lock(); bool r = cursor_reapply; cursor_reapply = false; tt_wl_unlock();
    if (r) tt_user_cursor_reapply();
}
void embed_end(embed *e)
{
    std::unordered_map<uint32_t, tt_xp_msg> dead_subs;
    tt_wl_lock();
    if (e->dead) { tt_wl_unlock(); return; }
    e->dead = true;
    dead_subs = std::move(e->subs);
    __atomic_sub_fetch(&nembeds, 1, __ATOMIC_RELAXED);
    if (hover == e) hover = NULL;
    if (grab == e) grab = NULL;
    if (kbd == e) kbd = NULL;
    if (cursor_by == e) { set_cursor_by(NULL); cursor_reapply = true; }
    embeds.erase(std::remove(embeds.begin(), embeds.end(), e), embeds.end());   /* review 104b M5: nothing scans dead ones */
    /* nested children it vouched for go with it (topic 107): their channels close, their processes see it */
    for (embed *x : embeds) if (x->outer == e && x->ctl) x->ctl->broken = true;
    struct tt_wl_embed *s = e->surf, *o = e->over;
    e->surf = e->over = NULL; e->last = NULL;
    tt_wl_unlock();
    tt_wl_embed_destroy(o);
    tt_wl_embed_destroy(s);   /* the subsurfaces go: the child's pixels leave the parent's window */
    reapply_cursor();
    TT_TRACE("window %p: the embedded child %p of process %d is gone\n", e->parent, e->child, (int)e->pid);
}

void advance(channel *c)
{
    unpark(c);
    c->in_flight = false;
    c->generation++;
    /* a frame that goes straight back does not leave the ones queued behind it waiting */
    while (!c->closed && !c->queue.empty()) {
        frame f = c->queue.front(); c->queue.pop_front();
        if (show(c, f)) break;
    }
}
/* the compositor wants the next frame (Wayland event thread, under tt_wl_lock) */
void frame_done(void *data, uint64_t gen)
{
    channel *c = (channel *)data;
    /* A stale wl_surface.frame callback from an earlier commit (e.g. before hide/re-show or 100ms
     * timeout) carries an older generation and must not prematurely advance the current in-flight frame. */
    if (!c->closed && !c->has_parked && c->in_flight && gen == c->generation) advance(c);
    channel_unref(c);
}
void present(channel *c, const frame &f, uint32_t mode)
{
    tt_wl_lock();
    if (!c->in_flight || mode == 0 /* IMMEDIATE: replaces what is on screen */) show(c, f);
    else if (mode == 2 || mode == 3) {   /* FIFO, FIFO_RELAXED; a peer that floats more frames than it has images loses the oldest */
        if (c->queue.size() >= max_remote_bufs) { release_now(c, c->queue.front()); c->queue.pop_front(); }
        if (tt::try_deque_push_ok(c->queue)) c->queue.push_back(f);
        else release_now(c, f);
    }
    else {
        for (const frame &q : c->queue) release_now(c, q);
        c->queue.clear();
        if (tt::try_deque_push_ok(c->queue)) c->queue.push_back(f);
        else release_now(c, f);
    }   /* MAILBOX: the newest */
    tt_wl_unlock();
}
void drop(remote_buf *b)
{
    tt_wl_lock();
    if (!b->alive) { tt_wl_unlock(); return; }
    b->alive = false;
    channel *c = b->c;
    if (b->buf && c->e) embed_forget(c->e, b->buf);
    if (c->e && c->e->last == b) c->e->last = NULL;
    if (b->buf) tt_wl_buffer_destroy(b->buf);
    if (b->map) { munmap((void *)b->map, b->maplen); b->map = NULL; }
    b->buf = NULL;
    /* points already committed stay valid without the object (the compositor holds the syncobj) */
    tt_wl_syncobj_timeline_destroy(b->release);
    b->release = NULL;
    c->bufs.erase(std::remove(c->bufs.begin(), c->bufs.end(), b), c->bufs.end());
    tt_wl_defer_delete([](void *p) {
        remote_buf *rb = (remote_buf *)p;
        channel *ch = rb->c;
        delete rb;
        tt_wl_lock();
        channel_unref(ch);
        tt_wl_unlock();
    }, b);
    tt_wl_unlock();
}

/* the window a channel's frames go to: the host toplevel of an embedded child */
tt_window *chan_window(channel *c)
{
    if (!c->e) return tt_window_get(c->hwnd);
    tt_wl_lock(); HWND t = c->e->dead ? NULL : c->e->top; tt_wl_unlock();
    return t ? tt_window_get(t) : NULL;
}
bool chan_alive(channel *c)
{
    if (!c->e) return tt_window_get(c->hwnd) != NULL;
    tt_wl_lock(); bool dead = c->e->dead; HWND p = root_of(c->e)->parent; pid_t pid = c->e->pid; uint64_t st = c->e->start; tt_wl_unlock();
    /* a nested child's process ended: its channel goes even if the voucher kept a copy of the socket (review 107 H1) */
    if (st && !tt_proc_alive(pid, st)) return false;
    return !dead && tt_window_get(p) != NULL;   /* the parent (of the root embed) went: the child's process sees the channel close */
}
/* the control messages of an embedded child's process; true: handled */
bool embed_message(channel *c, const tt_xp_msg &m)
{
    embed *e = c->e;
    switch (m.op) {
    case XE_GEOM:
        tt_wl_lock();
    {   /* everything the other process says is capped: places within +-2^20, sizes below 32768 */
        int32_t x = std::max(-(1 << 20), std::min(1 << 20, (int32_t)m.offset)), y = std::max(-(1 << 20), std::min(1 << 20, (int32_t)m.stride));
        e->rel = { x, y, x + (int32_t)std::min(m.w, 0x7FFFu), y + (int32_t)std::min(m.h, 0x7FFFu) };
    }
        e->visible = m.id != 0;
        e->child_input = !(m.flags & XE_GEOM_NO_INPUT);
        tt_wl_unlock();
        relayout_one(e);
        return true;
    case XE_CURSOR: {   /* the child's cursor, only while the pointer is over it (review 104b M2): a system shape (else the arrow), or none */
        int idc = m.id == 0 || (m.id >= 32512 && m.id <= 32651) ? (int)m.id : 32512;
        tt_wl_lock();
        bool over = hover == e;
        if (over) { set_cursor_by(e); tt_wl_set_cursor_shape(idc); }
        tt_wl_unlock();
        return true;
    }
    case XE_FOCUS: {
        HWND f = (HWND)(uintptr_t)(uint32_t)m.modifier;
        if (m.id && tt_xwin_owner(f, NULL) != e->pid) f = e->child;   /* only a window of that process */
        if (m.id) tt_test_focus_hold(1);
        tt_wl_lock();
        bool was = kbd == e;
        /* taken only by a child that is on screen, not clipped away, and whose toplevel is our active
         * window (P and its ancestors enabled: tt_user_xembed_focus_changed); else it is told it lost it
         * (review 104b M1: an invisible child took every key typed into us) */
        bool take = m.id && e->focusable();
        if (take) {
            /* an embed of another process had it: it is told (review 104b R4) */
            if (kbd && kbd != e) { kbd->focus = false; kbd->refocus = NULL; embed_post(kbd, XE_KILLFOCUS, 0, 0, 0, 0, (uint64_t)(uintptr_t)f); }
            /* WGS2-1: another child of the same toplevel waiting to refocus loses its claim and is told */
            for (embed *x : embeds) if (x != e && x->top == e->top && x->refocus) { x->refocus = NULL; embed_post(x, XE_KILLFOCUS, 0, 0, 0, 0, (uint64_t)(uintptr_t)f); }
            /* refocus: an activation from here on gives it the focus, whatever is answered below (review WGR-2). A child that
             * focuses itself when it is made, before the compositor activated us, is refused only for that: kept, as Windows
             * keeps the thread's focus (review 104b R3) */
            kbd = e; e->focus = true; e->focus_win = e->refocus = f; e->focus_pending = true;
        }
        else if (kbd == e) { kbd = NULL; e->focus = false; e->focus_pending = false; }
        /* the child gave the focus up by itself (not the answer to our deactivation): nothing to give back */
        if (!m.id) { if (e->deact_kill) e->deact_kill = false; else e->refocus = NULL; }
        HWND hp = root_of(e)->parent;   /* our window the (nested) child is under */
        tt_wl_unlock();
        if (take) tt_test_focus_hold(2);
        int ok = take ? tt_user_xembed_focus_changed(hp, f) : 0;
        if (take) tt_test_focus_hold(3);
        tt_wl_lock();
        e->focus_pending = false;
        if (take && ok < 0 && kbd == e && !e->refocus) ok = 1;   /* activated after the answer: tt_xembed_activate gave it the focus */
        if (take && ok >= 0 && kbd == e) e->refocus = NULL;
        if (take && ok <= 0) { if (kbd == e) kbd = NULL; e->focus = false; }
        if (m.id && !ok) embed_post(e, XE_KILLFOCUS, 0, 0, 0);
        HWND top_h = e->top;
        tt_wl_unlock();
        if ((!m.id || ok <= 0) && was) tt_user_xembed_focus_changed(hp, NULL);
        if (take && ok > 0) tt_imm_xembed_focus_changed(top_h, f);
        else if ((!m.id || ok <= 0) && was) tt_imm_xembed_focus_changed(top_h, NULL);
        return true;
    }
    case XE_SUBCLIENT: {   /* topic 107: a window of the child's process that hosts nested children; capped as XE_GEOM */
        auto cap = [](uint32_t v) { return (uint32_t)std::max(-(1 << 20), std::min(1 << 20, (int32_t)v)); };
        tt_xp_msg n = m;
        n.offset = cap(m.offset); n.stride = cap(m.stride); n.w = std::min(m.w, 0x7FFFu); n.h = std::min(m.h, 0x7FFFu);
        n.modifier = cap((uint32_t)m.modifier) | (uint64_t)cap((uint32_t)(m.modifier >> 32)) << 32;
        n.point = cap((uint32_t)m.point) | (uint64_t)cap((uint32_t)(m.point >> 32)) << 32;
        n.flags = m.flags ? 1 : 0;
        bool gone = !m.flags && !m.w && !m.h;   /* the window is gone */
        tt_wl_lock();
        if (gone) {
            e->subs.erase(n.id);
        } else {
            auto it = e->subs.find(n.id);
            if (it != e->subs.end()) {
                it->second = n;
            } else if (tt::try_hash_insert_probe(e->subs)) {
                e->subs.emplace(n.id, n);
            }
        }
        std::vector<embed *> inner;
        for (embed *x : embeds) if (x->outer == e && !x->dead && tt::try_vec_grow(inner, inner.size() + 1)) inner.push_back(x);
        tt_wl_unlock();
        for (embed *x : inner) relayout_one(x, e->depth + 1);
        return true;
    }
    case XE_CAPTURE:   /* only while the pointer is over it or a button went down there (review 104b M1) */
        tt_wl_lock();
        if (!m.id) { e->captured = false; if (grab == e) grab = NULL; }
        else if (e->input && (hover == e || grab == e)) e->captured = true;
        tt_wl_unlock();
        return true;
    }
    return m.op >= XE_GEOM;   /* unknown control messages are ignored */
}
bool test_hooks(void) { const char *v = getenv("TITANIA_TEST_HOOKS"); return v && v[0] == '1'; }
/* XP_BUFFER on an embedded child's control channel: its process asks for a buffer for GDI frames. We
 * make the memfd (sealed against shrinking, growing and further seals) and the wl_shm pool, and hand
 * the child's process the fd to draw into (XE_SHMBUF; without an fd: refused). Nothing about the file
 * the compositor maps is the other process's choice (review 104b H1). At most 8 live buffers of up to
 * 16384x16384, rows of exactly w pixels, XRGB/ARGB. */
void ctl_buffer(channel *c, const tt_xp_msg &m)
{
    int live = 0; bool dup = false;
    tt_wl_lock();
    for (remote_buf *x : c->bufs) if (x->alive) { live++; dup |= x->id == m.id; }
    tt_wl_unlock();
    bool ok = (m.flags & XPB_SHM) && !dup && live < 8 && m.w >= 1 && m.h >= 1 && m.w <= 16384 && m.h <= 16384 && m.stride == m.w * 4
              && (m.format == 0 /* ARGB8888 */ || m.format == 1 /* XRGB8888 */);
    size_t len = (size_t)m.stride * m.h;
    int fd = ok ? memfd_create("titania-embed", MFD_CLOEXEC | MFD_ALLOW_SEALING) : -1;
    ok = fd >= 0 && tt_fd_fill(fd, len) && fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) == 0;
    remote_buf *b = ok ? new (std::nothrow) remote_buf{ m.id, NULL, (int)m.w, (int)m.h, c, true, NULL } : NULL;
    if (b && !(b->buf = tt_wl_shm_create(fd, (int)m.w, (int)m.h, (int)m.stride, m.format, buffer_released, b))) { delete b; b = NULL; }
    if (b && test_hooks()) {   /* tt_xembed_test reads the pixels; nothing else of ours ever maps them (review 104b L1) */
        void *p = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
        if (p != MAP_FAILED) { b->map = (const uint32_t *)p; b->maplen = len; }
    }
    if (!b) TT_TRACE("window %p: embedded child %p: buffer %ux%u (format %u) refused\n", c->e->parent, c->hwnd, m.w, m.h, m.format);
    tt_xp_msg r = {}; r.op = XE_SHMBUF; r.id = m.id; r.w = m.w; r.h = m.h;
    bool pushed = false;
    tt_wl_lock();
    if (b && tt::try_vec_grow(c->bufs, c->bufs.size() + 1u)) {
        channel_ref(c);
        c->bufs.push_back(b);
        pushed = true;
    }
    if (pushed) post(c, r, fd); else post(c, r);
    tt_wl_unlock();
    if (b && !pushed) {
        if (b->map) munmap((void *)b->map, b->maplen);
        if (b->buf) tt_wl_buffer_destroy(b->buf);
        delete b;
        b = NULL;
    }
    if (!b && fd >= 0) close(fd);
}
void *channel_thread(void *arg)
{
    channel *c = (channel *)arg;
    pthread_setname_np(pthread_self(), "tt-xpresent");
    /* The list of formats. The first one may wait for the presenter (it is waiting for it); a later
     * one must not: the presenter only reads when it acquires, and a channel thread that blocked
     * here, under a lock all channels shared, kept every other swapchain on this process's windows
     * from being made until the idle presenter acquired again. Each list is its own buffer now, and
     * one that does not fit is not sent: the caller tries again with the list as it is then. */
    auto send_formats = [&](const std::vector<tt_dmabuf_fmt> &v, bool sync, bool first) {
        tt_xp_formats *f = (tt_xp_formats *)calloc(1, sizeof *f);
        if (!f) return false;
        f->op = XP_FORMATS;
        if (sync) f->flags |= XPF_SYNCOBJ;
        for (auto &p : v) if (f->count < TT_XP_MAX_FORMATS) f->f[f->count++] = p;
        size_t n = offsetof(tt_xp_formats, f) + f->count * sizeof f->f[0];
        bool ok;
        if (first) ok = tt_xp_send(c->sock, f, n, -1);
        else {
            tt_wl_lock();   /* after what is still waiting to go out */
            ok = c->outq.empty() && send(c->sock, f, n, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)n;
            if (!ok) c->send_full++;
            tt_wl_unlock();
        }
        free(f);
        return ok;
    };
    bool registered = false;
    if (c->ctl) {   /* an embedded child's control channel: no formats; placed at once */
        tt_wl_lock();
        if (tt::try_vec_grow(channels, channels.size() + 1u)) { channels.push_back(c); registered = true; }
        tt_wl_unlock();
        if (registered) {
            relayout_one(c->e);
            TT_TRACE("window %p: child %p of process %d embedded\n", c->e->parent, c->hwnd, (int)c->e->pid);
        }
    } else {
        std::vector<tt_dmabuf_fmt> v;   /* the compositor's first answer may take a moment: not under the lock all channels share */
        c->formats_key = tt_wl_dmabuf_window_formats(chan_window(c), &v, true);
        c->formats_checked = now_ms();
        tt_wl_lock();   /* with the registration: a presenter of our own that appears from now on tells this channel */
        c->offered = tt_xp_explicit_sync() && (c->e ? tt_wl_syncobj_available() : tt_wl_syncobj_usable(tt_window_get(c->hwnd)));
        bool fresh = false;
        if (tt::try_vec_grow(channels, channels.size() + 1u)) {
            channels.push_back(c);
            registered = true;
            fresh = c->e && !c->e->presenters++ && !c->e->dead && !c->e->over && (c->e->over = tt_wl_embed_create());
        }
        tt_wl_unlock();
        if (registered) {
            if (fresh) relayout_one(c->e, c->e->depth);
            send_formats(v, c->offered, true);
            TT_TRACE("window %p: another process presents into it\n", c->hwnd);
        }
    }
    for (; registered; ) {
        /* another list of formats now (fullscreen, another output, a tranche more or less): the
         * presenter gets it and knows whether a new swapchain would be allocated better */
        if (!c->ctl && now_ms() - c->formats_checked >= 250) {
            std::vector<tt_dmabuf_fmt> v;
            c->formats_checked = now_ms();
            uint64_t key = tt_wl_dmabuf_window_formats(chan_window(c), &v, false);
            if (key && key != c->formats_key && send_formats(v, c->offered, false)) {   /* no room: again at the next check */
                c->formats_key = key;
                tt_wl_lock(); c->resent++; tt_wl_unlock();
                TT_TRACE("window %p: the dmabuf formats for another process's frames changed\n", c->hwnd);
            }
        }
        tt_wl_lock();
        flush_out(c);
        tt_window *cw = c->e ? NULL : tt_window_get(c->hwnd);   /* an embedded child's surface is its own: nothing blocks it */
        bool blocked = cw ? tt_wl_remote_blocked(cw) : (c->e && !c->ctl && (!c->e->viewable || !tt_wl_embed_placed(c->e->over)));   /* a swapchain on a child not on screen */
        /* the last presenter of our own left the window: the frame held for it is shown (an
         * application that only presents when something changed would otherwise show nothing) */
        if (c->has_parked && !blocked) {
            frame f = c->parked;
            c->has_parked = false; c->in_flight = false;
            if (show(c, f)) { if (c->e) c->e->reparked++; }
            else advance(c);
        }
        /* a frame callback that does not come (window hidden), or a parked frame: move on after
         * 100 ms. The newest parked frame stays while nothing is queued behind it: the presenter has
         * its other images, and this is the frame to show once the window is free again. */
        if (c->in_flight && now_ms() - c->flight_since > 100) {
            if (!(c->has_parked && c->queue.empty())) advance(c);
            else if (c->parked.want_feedback) {
                /* keep the parked frame for when the window is free again, but don't let vkWaitForPresentKHR hang forever */
                presented_now(c, c->parked.id, c->parked.present_id, 0, 0);
                c->parked.want_feedback = false;
            }
        }
        /* A presenter of our own on the window (Vulkan surface, EGL) changes what a swapchain of
         * another process should be: one that was offered explicit sync has frames that cannot be
         * committed now, one that was not offered it because of the presenter could have it once
         * the presenter is gone. It is told to be made anew, once (a swapchain stays suboptimal),
         * and only when the state has lasted a moment: a surface made and destroyed for a
         * capability query costs nobody a swapchain. */
        bool tell = !c->told && cw && (blocked ? c->offered : (!c->offered && tt_xp_explicit_sync() && tt_wl_syncobj_usable(cw)));
        if (!tell) c->tell_since = 0;
        else if (!c->tell_since) c->tell_since = now_ms();
        else if (now_ms() - c->tell_since >= 200) {
            tt_xp_msg sm = {}; sm.op = XP_SUBOPTIMAL;
            post(c, sm);
            c->told = true;
        }
        bool broken = c->broken;
        tt_wl_unlock();
        if (broken) break;
        tt_xp_msg m; int fd;
        ssize_t n = tt_xp_recv(c->sock, &m, sizeof m, &fd, 50);
        if (n == 0) {
            if (!chan_alive(c)) break;
            tt_wl_lock(); broken = c->broken; tt_wl_unlock();
            if (broken) break;   /* broken swapchain or replaced embed channel: close socket promptly */
            continue;
        }
        tt_wl_lock(); broken = c->broken; tt_wl_unlock();
        if (n != (ssize_t)sizeof m || broken) { if (fd >= 0) close(fd); break; }
        if (!chan_alive(c)) { if (fd >= 0) close(fd); break; }   /* the window is gone: the presenter sees the channel close */
        if (c->ctl && embed_message(c, m)) { if (fd >= 0) close(fd); continue; }
        /* the control channel takes no file from the child's process (review 104b H1: a memfd that the
         * compositor cannot map writable, a hugetlb one, ... ended our whole Wayland connection): its
         * buffers are ours (ctl_buffer), and it has no timelines */
        if (c->ctl && fd >= 0) { close(fd); fd = -1; }
        if (c->ctl && m.op == XP_BUFFER) { ctl_buffer(c, m); continue; }
        if (c->ctl && m.op == XP_TIMELINE) continue;
        if (m.op != XP_BUFFER && m.op != XP_TIMELINE && fd >= 0) { close(fd); fd = -1; }
        switch (m.op) {
        case XP_BUFFER: {
            /* the peer's numbers: a repeated id or more than any swapchain has (64 images, twice for a recreate
             * in flight) is refused; tt_wl_dmabuf_create checks the rest (a frame of a refused image goes back unshown) */
            size_t live = 0; bool dup = false;
            tt_wl_lock();
            for (remote_buf *x : c->bufs) if (x->alive) { live++; dup |= x->id == m.id; }
            tt_wl_unlock();
            if (dup || live >= max_remote_bufs) {
                TT_TRACE("window %p: another process's image %u refused (%s)\n", c->hwnd, m.id, dup ? "id in use" : "too many");
                if (fd >= 0) close(fd);
                break;
            }
            remote_buf *b = new (std::nothrow) remote_buf{ m.id, NULL, (int)m.w, (int)m.h, c, true, NULL };
            if (!b) { if (fd >= 0) close(fd); break; }
            if (fd >= 0 && !(m.flags & XPB_SHM)) b->buf = tt_wl_dmabuf_create(fd, (int)m.w, (int)m.h, m.format, m.modifier, m.offset, m.stride, buffer_released, b);
            if (fd >= 0) close(fd);
            bool pushed = false;
            tt_wl_lock();
            if (tt::try_vec_grow(c->bufs, c->bufs.size() + 1u)) {
                channel_ref(c);
                c->bufs.push_back(b);
                c->modifier = m.modifier;
                pushed = true;
            }
            tt_wl_unlock();
            if (!pushed) {
                if (b->buf) tt_wl_buffer_destroy(b->buf);
                delete b;
            }
            break;
        }
        case XP_TIMELINE: {   /* a DRM syncobj: the swapchain's acquire timeline or one image's release timeline */
            struct wp_linux_drm_syncobj_timeline_v1 *t = tt_wl_syncobj_import(fd), *old = NULL;
            if (fd >= 0) close(fd);
            tt_wl_lock();
            remote_buf *b = m.id == XP_TIMELINE_ACQUIRE ? NULL : find(c, m.id);
            if (!t) ;   /* no syncobj (or no protocol): frames with a point go back unshown */
            else if (m.id == XP_TIMELINE_ACQUIRE) { old = c->acquire; c->acquire = t; c->had_acquire = true; }
            else if (b) { old = b->release; b->release = t; }
            else old = t;   /* no such image */
            tt_wl_unlock();
            tt_wl_syncobj_timeline_destroy(old);
            break;
        }
        case XP_PRESENT: {
            bool want_fb = !c->ctl && ((m.flags & XPP_FEEDBACK) != 0);
            uint32_t mode = m.flags & 0xFFFFu;
            frame f = { m.id, m.point, m.stamp, want_fb ? m.modifier : 0, want_fb, {} };
            if (c->ctl) {   /* GDI: the damage, and the newest frame wins */
                int64_t x = (int32_t)m.offset, y = (int32_t)m.stride;   /* 64 bits: no overflow for any value (clamped to the buffer when shown) */
                auto cl = [](int64_t v) { return (LONG)std::max<int64_t>(INT32_MIN, std::min<int64_t>(INT32_MAX, v)); };
                f.dmg = { cl(x), cl(y), cl(x + (int64_t)m.w), cl(y + (int64_t)m.h) };
                mode = 1;   /* VK_PRESENT_MODE_MAILBOX_KHR */
            }
            present(c, f, mode);
            break;
        }
        case XP_UNPARK:   /* the presenter has waited for an image: it gets the frame kept for it back */
            tt_wl_lock();
            if (c->has_parked) advance(c);
            tt_wl_unlock();
            break;
        case XP_FREE: {
            tt_wl_lock();
            remote_buf *b = find(c, m.id);
            if (c->has_parked && c->parked.id == m.id && c->parked.want_feedback) {
                presented_now(c, c->parked.id, c->parked.present_id, 0, 0);
                c->parked.want_feedback = false;
            }
            for (size_t i = 0; i < c->queue.size(); i++) if (c->queue[i].id == m.id) {
                if (c->queue[i].want_feedback) presented_now(c, c->queue[i].id, c->queue[i].present_id, 0, 0);
                c->queue.erase(c->queue.begin() + (long)i);
                break;
            }
            tt_wl_unlock();
            if (b) drop(b);
            break;
        }
        }
    }
    tt_wl_lock();
    if (c->to_commit.n)
        tt_log("xp stats (owner, window %p): %llu frames committed (%llu with explicit sync), present-to-commit avg %.2f ms (min %.2f, max %.2f); "
               "%llu shown, present-to-display avg %.2f ms (min %.2f, max %.2f), %llu discarded\n", c->hwnd,
               (unsigned long long)c->to_commit.n, (unsigned long long)c->sync_frames, c->to_commit.sum / 1e6 / c->to_commit.n, c->to_commit.min / 1e6, c->to_commit.max / 1e6,
               (unsigned long long)c->to_screen.n, c->to_screen.n ? c->to_screen.sum / 1e6 / c->to_screen.n : 0.0, c->to_screen.min / 1e6, c->to_screen.max / 1e6,
               (unsigned long long)c->discarded);
    c->closed = true; c->queue.clear(); c->has_parked = false; outq_clear(c);
    while (!c->bufs.empty()) drop(c->bufs.back());
    tt_wl_syncobj_timeline_destroy(c->acquire);
    c->acquire = NULL;
    embed *e = c->e;
    if (registered && e && !c->ctl && e->presenters > 0 && !--e->presenters) embed_post(e, XE_EXPOSE, 0, 0, 0);   /* GDI shows again */
    if (e && c->ctl && e->ctl == c) e->ctl = NULL;
    if (!e) {
        closed_channel_info ci = { c->hwnd, c->modifier, c->resent, c->had_acquire, c->committed, c->has_parked, c->park_back, c->park_min, c->send_full };
        closed_infos.erase(std::remove_if(closed_infos.begin(), closed_infos.end(), [c](const closed_channel_info &x) { return x.hwnd == c->hwnd; }), closed_infos.end());
        if (closed_infos.size() >= 16) closed_infos.pop_front();
        if (tt::try_deque_push_ok(closed_infos)) closed_infos.push_back(ci);
    }
    channels.erase(std::remove(channels.begin(), channels.end(), c), channels.end());
    int sock = c->sock;
    bool ctl = c->ctl;
    channel_unref(c);
    tt_wl_unlock();
    if (e && ctl) embed_end(e);
    close(sock);
    return NULL;
}
}

bool tt_xp_owner_info(HWND hwnd, uint64_t out[9])
{
    bool found = false;
    tt_wl_lock();
    channel *c = NULL;
    for (channel *x : channels) if (x->hwnd == hwnd) c = x;   /* the newest active */
    tt_window *w = tt_window_get(hwnd);
    if (c) {
        out[0] = c->modifier; out[1] = c->resent; out[2] = c->had_acquire;
        out[3] = c->committed; out[4] = c->has_parked; out[5] = w && tt_wl_remote_blocked(w);
        out[6] = c->park_back; out[7] = c->park_min; out[8] = c->send_full;
        found = true;
    } else {
        for (const closed_channel_info &ci : closed_infos) {
            if (ci.hwnd != hwnd) continue;
            out[0] = ci.modifier; out[1] = ci.resent; out[2] = ci.had_acquire;
            out[3] = ci.committed; out[4] = ci.has_parked; out[5] = w && tt_wl_remote_blocked(w);
            out[6] = ci.park_back; out[7] = ci.park_min; out[8] = ci.send_full;
            found = true;
            break;
        }
    }
    tt_wl_unlock();
    return found;
}
bool tt_xp_owner_sndbuf(HWND hwnd, int bytes)
{
    bool ok = false;
    tt_wl_lock();
    for (channel *x : channels) if (x->hwnd == hwnd && !x->closed) ok = setsockopt(x->sock, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof bytes) == 0;
    tt_wl_unlock();
    return ok;
}

static bool start_channel(channel *c)
{
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
    bool ok = pthread_create(&t, &at, channel_thread, c) == 0;
    pthread_attr_destroy(&at);
    return ok;
}
static embed *embed_of(HWND child)
{
    embed *e = NULL;
    tt_wl_lock();
    for (embed *x : embeds) if (x->child == child && !x->dead) e = x;
    tt_wl_unlock();
    return e;
}
static inline bool xwin_try_channel_probe() noexcept
{
    constexpr size_t f_chunk = sizeof(frame) > 512u ? sizeof(frame) : 512u;
    constexpr size_t m_chunk = sizeof(tt_xp_msg) > 512u ? sizeof(tt_xp_msg) : 512u;
    constexpr size_t i_chunk = sizeof(int) > 512u ? sizeof(int) : 512u;
    return tt::try_alloc_probe(sizeof(channel) + f_chunk + m_chunk + i_chunk + 48u * sizeof(void *));
}
bool tt_xwin_serve_present(int sock, uint32_t hwnd)
{
    channel *c = xwin_try_channel_probe()
        ? new (std::nothrow) channel{ sock, (HWND)(uintptr_t)hwnd, {}, {}, false, false, 0, 0, NULL, 0, 0, {}, {}, 0, 0, false, 0, 0, {}, false }
        : nullptr;
    if (!c) return false;
    if (!tt_window_get(c->hwnd)) c->e = embed_of(c->hwnd);   /* a swapchain on a child of another process embedded here */
    bool ok = start_channel(c);
    if (!ok) delete c;
    return ok;
}

/* ------------------------------------------------------------------ test hooks (user32 TitaniaXmTest) */
namespace { std::vector<int> test_conns; pthread_mutex_t test_conns_lock = PTHREAD_MUTEX_INITIALIZER; }
/* a packet of our own making to pid's broker connection: hdr + data (n bytes inline), or with memfd_size a
 * memfd of that (sparse) size that claims hdr->len = memfd_size; the reply into rep/out. 1 replied, 0 no reply
 * (closed), -1 no connection */
static int poll_in_eintr(int fd, int timeout_ms)
{
    return tt_poll_fd_eintr(fd, POLLIN, timeout_ms);
}
int tt_xm_test_packet(pid_t pid, const tt_xm_hdr *hdr, const void *data, size_t n, uint64_t memfd_size, tt_xm_hdr *rep, std::vector<uint8_t> *out, int timeout_ms)
{
    int fd = tt_hbroker_window_messages(pid, false, NULL);
    if (fd < 0) return -1;
    tt_xm_hdr x = *hdr;
    int mfd = -1;
    iovec v[2] = { { &x, sizeof x }, { (void *)data, memfd_size ? 0 : n } };
    if (memfd_size) {
        mfd = memfd_create("titania-xmtest", MFD_CLOEXEC);
        if (mfd < 0 || !tt_fd_fill(mfd, memfd_size)) { if (mfd >= 0) close(mfd); close(fd); return -1; }
        x.flags |= XMF_MEMFD; x.len = (uint32_t)memfd_size;
    } else x.len = (uint32_t)n;
    const ssize_t r = tt_send_fds(fd, v, 2, &mfd, mfd >= 0 ? 1 : 0, MSG_NOSIGNAL);
    if (mfd >= 0) close(mfd);
    int res = 0;
    if (r > 0 && poll_in_eintr(fd, timeout_ms) > 0 && tt_xm_read(fd, rep, out)) res = 1;
    close(fd);
    return res;
}
/* count connections to pid that are served (an XM_LIST gets its answer), kept open; count 0 closes them all */
int tt_xm_test_conns(pid_t pid, int count)
{
    tt::SysvScopedLock l(test_conns_lock);
    if (!count) { for (int fd : test_conns) close(fd); test_conns.clear(); return 0; }
    xm_pool_drain_idle(pid);   /* saturate all 64 peer slots cleanly for M7/R1 */
    int ok = 0;
    for (int i = 0; i < count; i++) {
        int fd = tt_hbroker_window_messages(pid, false, NULL);
        if (fd < 0) continue;
        tt_xm_hdr q = {}, rep; q.op = XM_LIST; std::vector<uint8_t> out;
        if (tt_xm_write(fd, &q, NULL, 0) && poll_in_eintr(fd, 2000) > 0 && tt_xm_read(fd, &rep, &out)) ok++;
        if (tt::try_vec_grow(test_conns, test_conns.size() + 1)) test_conns.push_back(fd);
        else close(fd);
    }
    return ok;
}
/* `count` copies of a request to pid on one connection whose replies are never read (kept open); the number
 * written */
int tt_xm_test_flood(pid_t pid, const tt_xm_hdr *hdr, int count)
{
    int fd = tt_hbroker_window_messages(pid, false, NULL);
    if (fd < 0) return -1;
    int k = 0, waits = 0;
    while (k < count) {   /* (the owner takes them one at a time: a full socket is waited for, 2 s at most) */
        int r = tt_xm_send(fd, hdr, NULL, 0, true);
        if (r > 0) { k++; continue; }
        if (r < 0 && ++waits < 2000) { usleep(1000); continue; }
        break;
    }
    tt::SysvScopedLock l(test_conns_lock);
    if (tt::try_vec_grow(test_conns, test_conns.size() + 1)) test_conns.push_back(fd);
    else close(fd);
    return k;
}
/* the broker's socket of this process ("" without) */
void tt_xm_test_broker_path(char *out, size_t n)
{
    snprintf(out, n, "%s/hb-%llx-%x-%llx", tt_rt_dir(), (unsigned long long)tt_pidns_id(), (unsigned)tt_self_pid(), (unsigned long long)tt_proc_start((pid_t)tt_self_pid()));
}
/* can pid be reached at the old abstract address ("titania-hb-<pid>")? */
bool tt_xm_test_abstract(pid_t pid)
{
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return false;
    sockaddr_un a = {}; a.sun_family = AF_UNIX;
    int n = snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "titania-hb-%d", (int)pid);
    bool ok = !connect(s, (sockaddr *)&a, (socklen_t)(offsetof(sockaddr_un, sun_path) + 1 + n));
    close(s);
    return ok;
}
bool tt_xembed_serve_info(uint32_t child, void *out, size_t n)
{
    embed *e = embed_of((HWND)(uintptr_t)child);
    if (!e) return false;
    tt_xwin_info i = {};
    tt_wl_lock();
    LONG x = e->origin.x + e->rel.left, y = e->origin.y + e->rel.top;
    i.window = i.client = { x, y, x + (e->rel.right - e->rel.left), y + (e->rel.bottom - e->rel.top) };
    i.visible = e->visible; i.enabled = e->child_input ? 1 : 0; i.style = 0x40000000u; i.parent = (uint32_t)(uintptr_t)e->parent;
    tt_wl_unlock();
    memcpy(out, &i, n < sizeof i ? n : sizeof i);
    return true;
}
/* hbroker.cpp: the process of `child` embeds it in our window `parent` (sock -1: only whether it may; the
 * broker answers before the channel starts talking). Nested (topic 107, via != 0; on a broker worker, never
 * the listener, review 107 R-M1): peer's window via is embedded here (by peer) and vouches for another
 * process's child under peer's window parent; *asked: the start time of the child's process that confirmed
 * (out at sock -1, the channel is for that very process at sock >= 0, review 107 R-L2). */
bool tt_xembed_serve(int sock, uint32_t child, uint32_t parent, pid_t peer, uint32_t via, int *redirect, uint64_t *asked)
{
    HWND ch = (HWND)(uintptr_t)child, ph = (HWND)(uintptr_t)parent;
    embed *outer = NULL;
    pid_t owner = peer;
    uint64_t start = 0;
    if (via) {
        /* only for a child under a window of the vouching process, by the process that embedded `via` here,
         * for a window of a live third process (never one of ours, nor the voucher's), at most XEMBED_DEPTH
         * levels deep */
        outer = embed_of((HWND)(uintptr_t)via);
        owner = tt_xwin_owner(ch, NULL);
        start = owner > 0 ? tt_proc_start(owner) : 0;
        tt_wl_lock();
        bool ok = outer && outer->pid == peer && outer->depth + 1 <= XEMBED_DEPTH && owner > 0 && owner != (pid_t)tt_self_pid() && owner != peer && start;
        tt_wl_unlock();
        if (ok && sock < 0) {
            /* review 107 H1: the voucher's word is not enough: the child's own process must have asked for this very
             * channel, for its window child whose parent is parent (asked of it, one request, 1 s at most: a crafted
             * voucher cannot name another process's window). (Asking the voucher whether parent lies under via
             * would check its word against its word: R-M1. What it shows is clipped to via's place here.) */
            ok = tt_hbroker_embed_asked(owner, start, child, parent);
            if (ok && asked) *asked = start;
        } else if (ok && asked && *asked != start) ok = false;   /* not the process that confirmed (R-L2) */
        if (!ok || tt_window_get(ph) || tt_xwin_owner(ph, NULL) != peer) {
            TT_TRACE("process %d: nested child %p under %p via %p refused\n", (int)peer, ch, ph, (HWND)(uintptr_t)via);
            return false;
        }
    } else {
        /* only the child's own process, and only into a window of ours (a stale or foreign handle: refused) */
        if (!tt_window_get(ph) || tt_xwin_owner(ch, NULL) != peer) return false;
        /* our window is itself embedded in another process's: that one composes the child (topic 107) */
        if (sock < 0 && redirect) {
            HWND root = tt_user_embed_root(ph);
            if (root) {
                int fd = tt_xembed_redirect(ch, ph, root);
                if (fd < 0) { TT_TRACE("window %p: the process composing %p does not take child %p of process %d\n", ph, root, ch, (int)peer); return false; }
                *redirect = fd;
                return true;
            }
        }
    }
    {   /* review 104b M5: each costs a thread and a surface here (counted per process whose window it is; a
         * nested one also against the process that vouched for it, review 107 H1) */
        int mine = 0, vouched = 0, all = 0;
        bool other_kind = false;
        tt_wl_lock();
        for (embed *x : embeds) {
            if (x->dead) continue;
            if (x->child == ch && x->ctl) {
                /* review 107 H1: a channel replaces only one of its own kind (nested under the same outer one,
                 * or direct): a voucher never ends a direct embed, nor a direct request a nested one; unless the
                 * child's own process asks (direct: it sends; nested: it confirmed): it moved the window (R-L1) */
                if (x->outer != outer && x->pid != owner) other_kind = true;
                continue;
            }
            all++; mine += x->pid == owner;
            vouched += x->pid == peer || (x->outer && root_of(x)->pid == peer);
        }
        tt_wl_unlock();
        if (other_kind) { TT_TRACE("window %p: child %p is embedded here already (other kind)\n", ph, ch); return false; }
        if (mine >= XEMBED_MAX_PEER || (via && vouched >= XEMBED_MAX_PEER) || all >= XEMBED_MAX) { TT_TRACE("window %p: process %d has too many embedded children here\n", ph, (int)owner); return false; }
    }
    if (sock < 0) return true;
    struct tt_wl_embed *s = tt_wl_embed_create();   /* NULL without a compositor: placement, input and coordinates still work */
    embed *e = new (std::nothrow) embed{ ch, ph, owner, s, NULL, {}, false, NULL, {}, {}, {}, {}, false, 0, false, false, false, false, NULL, 0, 0 };
    channel *c = (e && xwin_try_channel_probe())
        ? new (std::nothrow) channel{ sock, ch, {}, {}, false, false, 0, 0, NULL, 0, 0, {}, {}, 0, 0, false, 0, 0, {}, false }
        : nullptr;
    if (!e || !c) { tt_wl_embed_destroy(s); delete c; delete e; return false; }
    c->e = e; c->ctl = true; e->ctl = c;
    tt_wl_lock();
    if (via && (!outer || outer->dead)) { tt_wl_unlock(); tt_wl_embed_destroy(s); delete c; delete e; return false; }
    e->outer = outer; e->depth = outer ? outer->depth + 1 : 0; e->start = via ? start : 0;
    for (embed *x : embeds) if (x->child == ch && !x->dead && x->ctl && x->outer != outer && x->pid != owner) { tt_wl_unlock(); tt_wl_embed_destroy(s); delete c; delete e; return false; }
    if (!tt::try_vec_grow(embeds, embeds.size() + 1u)) { tt_wl_unlock(); tt_wl_embed_destroy(s); delete c; delete e; return false; }
    for (embed *x : embeds) if (x->child == ch && !x->dead && x->ctl) x->ctl->broken = true;   /* a new channel replaces an old one (of its kind, or the child's process moved it) */
    embeds.push_back(e);
    __atomic_add_fetch(&nembeds, 1, __ATOMIC_RELAXED);
    tt_wl_unlock();
    if (!start_channel(c)) { embed_end(e); delete c; return false; }
    return true;
}

/* hbroker.cpp: an embed request into our window parent would be redirected (it is under an embedded root) */
bool tt_xembed_wants_redirect(uint32_t parent)
{
    HWND ph = (HWND)(uintptr_t)parent;
    return tt_window_get(ph) && tt_user_embed_root(ph);
}

void tt_xembed_relayout(void)
{
    tt_xembed_subhosts_sync();   /* windows of ours that host nested children elsewhere (topic 107) */
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED)) return;
    std::vector<embed *> v;
    tt_wl_lock();
    for (embed *e : embeds) if (!e->dead && !e->outer && tt::try_vec_grow(v, v.size() + 1u)) v.push_back(e);   /* the nested ones follow their outer one */
    tt_wl_unlock();
    for (embed *e : v) relayout_one(e);
}

/* Input over an embedded child goes to its process: what is under the pointer (topmost embed of the
 * toplevel), else the embed a button went down over until all are up (Wayland's implicit grab), or
 * the embed whose process captured the mouse. */
bool tt_xembed_route_mouse(HWND top, POINT pt, UINT msg, WPARAM wp, bool captured_here)
{
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED)) return false;
    bool buttons = wp & (0x1 | 0x2 | 0x10 | 0x20 | 0x40);
    tt_wl_lock();
    embed *t = NULL;
    /* the child's capture: given up for a capture of ours, or when the pointer is over another of our
     * toplevels with no button down; it only takes events on its own toplevel (review 104b M1) */
    for (embed *e : embeds) {
        if (!e->captured) continue;
        if (captured_here || (e->top != top && !buttons)) { e->captured = false; continue; }
        if (e->top == top) t = e;
    }
    if (!t && grab && !grab->dead && grab->top == top) t = grab;
    if (!t && !captured_here)
        for (embed *e : embeds)
            if (e->input && e->top == top && pt.x >= e->hit.left && pt.x < e->hit.right && pt.y >= e->hit.top && pt.y < e->hit.bottom
                && (!t || e->depth >= t->depth)) t = e;   /* a nested child over its outer one (topic 107) */
    if (hover && hover != t) {
        embed_post(hover, XE_LEAVE, 0, 0, 0);
        if (cursor_by == hover) { set_cursor_by(NULL); cursor_reapply = true; }   /* review 104b M2: its shape stayed on our windows */
    }
    hover = t;
    if (t) {
        bool wheel = msg == 0x020A || msg == 0x020E;
        bool down = msg == 0x0201 || msg == 0x0204 || msg == 0x0207 || msg == 0x020B;
        bool up = msg == 0x0202 || msg == 0x0205 || msg == 0x0208 || msg == 0x020C;
        if (down) grab = t;
        if (up && !(wp & (0x1 | 0x2 | 0x10 | 0x20 | 0x40))) grab = NULL;
        LONG x = wheel ? pt.x : pt.x - (t->origin.x + t->rel.left), y = wheel ? pt.y : pt.y - (t->origin.y + t->rel.top);
        embed_post(t, XE_MOUSE, msg, x, y, (uint32_t)wp);
    }
    tt_wl_unlock();
    if (!t) reapply_cursor();
    return t != NULL;
}
/* we set a cursor of our own: true: the compositor still shows a child's (bug: the cache in user32_input.cpp dropped ours) */
bool tt_xembed_cursor_taken(void)
{
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED) || !__atomic_load_n(&cursor_by, __ATOMIC_RELAXED)) return false;
    tt_wl_lock(); bool r = cursor_by != NULL; set_cursor_by(NULL); tt_wl_unlock();
    return r;
}
void tt_xembed_pointer_left(void)
{
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED)) return;
    tt_wl_lock();
    if (hover) embed_post(hover, XE_LEAVE, 0, 0, 0);
    if (cursor_by) { set_cursor_by(NULL); cursor_reapply = true; }   /* the compositor shows our shape on the next enter */
    hover = NULL;
    tt_wl_unlock();
    reapply_cursor();
}
/* keys go to the child only while our focus window is its process's window (or its XE_FOCUS is being
 * applied); a focus of ours anywhere else ends it, and the child is told (review 104b H2: after the
 * compositor activated another of our windows, keys typed there went to the child) */
bool tt_xembed_route_key(HWND focus, UINT msg, WPARAM wp, LPARAM lp, uint64_t xc)
{
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED)) return false;
    pid_t fp = focus && !tt_window_get(focus) ? tt_xwin_owner(focus, NULL) : 0;
    tt_wl_lock();
    embed *t = kbd && !kbd->dead ? kbd : NULL;
    if (t && !t->focus_pending && (!fp || fp != t->pid)) {
        kbd = NULL; t->focus = false;
        embed_post(t, XE_KILLFOCUS, 0, 0, 0, 0, (uint64_t)(uintptr_t)focus);
        t = NULL;
    }
    if (t) embed_post(t, XE_KEY, msg, 0, 0, 0, (uint64_t)wp, (uint64_t)(int64_t)lp, xc);
    tt_wl_unlock();
    return t != NULL;
}
HWND tt_xembed_activate(HWND top, bool active)
{
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED) || !top) return NULL;
    HWND r = NULL;
    tt_wl_lock();
    /* from another toplevel of ours without a deactivation of it (the keyboard stayed in the program): its child loses both here */
    if (active && grab && grab->top != top) { grab->captured = false; grab = NULL; }
    if (active && kbd && kbd->top != top) {
        kbd->focus = false; kbd->refocus = kbd->focus_win; kbd->deact_kill = true;
        embed_post(kbd, XE_KILLFOCUS, 0, 0, 0);
        kbd = NULL;
    }
    for (embed *e : embeds) {
        if (e->top != top) continue;
        if (!active) {   /* Windows: WM_KILLFOCUS to the focus window, the capture goes with the activation */
            e->captured = false;
            if (grab == e) grab = NULL;
            if (kbd == e) { kbd = NULL; e->focus = false; e->refocus = r = e->focus_win; e->deact_kill = true; embed_post(e, XE_KILLFOCUS, 0, 0, 0); }
        } else if (e->refocus) {
            HWND f = e->refocus; e->refocus = NULL;
            if (r || !e->focusable()) { embed_post(e, XE_KILLFOCUS, 0, 0, 0); continue; }
            r = f; kbd = e; e->focus = true; e->focus_win = f;
            embed_post(e, XE_FOCUSIN, 0, 0, 0, 0, (uint64_t)(uintptr_t)f);
        }
    }
    tt_wl_unlock();
    if (r) tt_imm_xembed_focus_changed(top, active ? r : NULL);
    return r;
}
bool tt_xembed_owns_child(HWND h)
{
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED)) return false;
    pid_t pid = tt_xwin_owner(h, NULL);
    bool yes = false;
    tt_wl_lock();
    for (embed *e : embeds) if (!e->dead && e->pid == pid) yes = true;
    tt_wl_unlock();
    return pid && yes;
}
HWND tt_xembed_focus_top(HWND focus)
{
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED) || !focus) return NULL;
    pid_t pid = tt_xwin_owner(focus, NULL);
    if (!pid) return NULL;
    HWND top = NULL;
    tt_wl_lock();
    if (kbd && !kbd->dead && kbd->pid == pid && kbd->top) top = kbd->top;
    else for (embed *e : embeds) if (!e->dead && e->pid == pid && e->top) { top = e->top; break; }
    tt_wl_unlock();
    return top;
}
bool tt_xembed_take_focus(HWND focus)
{
    if (!__atomic_load_n(&nembeds, __ATOMIC_RELAXED)) return false;
    tt_wl_lock();
    embed *t = kbd;
    kbd = NULL;
    if (t) { t->focus = false; t->refocus = NULL; embed_post(t, XE_KILLFOCUS, 0, 0, 0, 0, (uint64_t)(uintptr_t)focus); }
    tt_wl_unlock();
    return t != NULL;
}
int64_t tt_xembed_test(HWND top, int x, int y, uint64_t out[4])
{
    int64_t px = -1;
    out[0] = out[1] = out[2] = out[3] = 0;
    if (x == -12) { extern int tt_wl_test_embed_steam(HWND, int, uint64_t[4]); return tt_wl_test_embed_steam(top, y, out); }
    if (x == -14) {
        /* H35-SC-08 regression hook: verify unbounded XE_SUBCLIENT storage (>64), O(1) lookup, update, and erase. */
        const uint32_t want = y > 64 && y <= 1024 ? (uint32_t)y : 100u;
        embed outer = {}, child = {};
        channel ctl = {};
        ctl.e = &outer;
        outer.top = top;
        outer.placed_once = true;
        outer.shows = true;
        outer.visible = true;
        outer.parent_shown = true;
        outer.input = true;
        outer.pos = { 10, 20, 4106, 4116 };
        outer.vis = { 0, 0, 4096, 4096 };
        outer.origin = { 100, 200 };
        outer.rel = { 0, 0, 4096, 4096 };
        int64_t mask = 0;
        for (uint32_t i = 0; i < want; i++) {
            tt_xp_msg m = {};
            m.op = XE_SUBCLIENT;
            m.id = 0x60000001u + i;
            m.flags = 1;
            m.offset = i;
            m.stride = i * 2u;
            m.w = 80;
            m.h = 40;
            m.modifier = 0;
            m.point = 4096u | ((uint64_t)4096u << 32);
            embed_message(&ctl, m);
        }
        out[0] = (uint64_t)outer.subs.size();
        if (outer.subs.size() == want) mask |= 1;

        uint32_t last_id = 0x60000001u + (want - 1u);
        child.outer = &outer;
        child.parent = (HWND)(uintptr_t)last_id;
        child.visible = true;
        child.rel = { 5, 6, 35, 26 };
        HWND gt = NULL; RECT gpos = {}, gvis = {}; POINT gorg = {}; bool gin = false, gshown = false;
        tt_wl_lock();
        bool ok1 = nested_geometry(&child, &gt, &gpos, &gvis, &gorg, &gin, &gshown);
        tt_wl_unlock();
        LONG lx = (LONG)(want - 1u), ly = (LONG)((want - 1u) * 2u);
        if (ok1 && gshown && gin && gpos.left == 10 + lx + 5 && gpos.top == 20 + ly + 6 &&
            gpos.right == gpos.left + 30 && gpos.bottom == gpos.top + 20 &&
            gorg.x == 100 + lx && gorg.y == 200 + ly &&
            gvis.right == 30 && gvis.bottom == 20)
            mask |= 2;

        tt_xp_msg upd = {};
        upd.op = XE_SUBCLIENT; upd.id = last_id; upd.flags = 1;
        upd.offset = 7; upd.stride = 9; upd.w = 80; upd.h = 40;
        upd.modifier = 0; upd.point = 4096u | ((uint64_t)4096u << 32);
        embed_message(&ctl, upd);
        tt_wl_lock();
        bool ok2 = nested_geometry(&child, &gt, &gpos, &gvis, &gorg, &gin, &gshown);
        tt_wl_unlock();
        if (ok2 && gshown && gpos.left == 10 + 7 + 5 && gpos.top == 20 + 9 + 6) mask |= 4;

        tt_xp_msg gone = {};
        gone.op = XE_SUBCLIENT; gone.id = last_id;
        embed_message(&ctl, gone);
        out[1] = (uint64_t)outer.subs.size();
        tt_wl_lock();
        bool ok3 = nested_geometry(&child, &gt, &gpos, &gvis, &gorg, &gin, &gshown);
        tt_wl_unlock();
        if (ok3 && !gshown && gvis.right == 0 && gvis.bottom == 0 && outer.subs.size() == want - 1u) mask |= 8;

        for (uint32_t i = 0; i < want - 1u; i++) {
            tt_xp_msg g = {}; g.op = XE_SUBCLIENT; g.id = 0x60000001u + i;
            embed_message(&ctl, g);
        }
        out[2] = (uint64_t)outer.subs.size();
        if (outer.subs.empty()) mask |= 16;
        return mask;
    }
    if (x == -13) {
        /* Symptom 1A/1B regression hook: test show_embed parking on !placed, hide draining dead
         * in_flight + FIFO backlog, and immediate parked-frame flush in relayout_one (0ms wait). */
        tt_wl_lock();
        embed *e = NULL;
        for (embed *it : embeds) if (!it->dead && it->top == top && it->over) { e = it; break; }
        channel *c = NULL;
        if (e) for (channel *ch : channels) if (ch->e == e && !ch->ctl && !ch->closed) { c = ch; break; }
        if (!e || !c) { tt_wl_unlock(); return -1; }
        if (y == 0) {
            /* Ensure a live shm buffer (id=9001,9002) exists on the swapchain channel for present testing. */
            auto add_buf = [&](uint32_t id) -> bool {
                if (find(c, id)) return true;
                int mfd = memfd_create("steam-1ab", MFD_CLOEXEC);
                if (mfd < 0 || !tt_fd_fill(mfd, 4096)) { if (mfd >= 0) close(mfd); return false; }
                remote_buf *rb = new (std::nothrow) remote_buf{ id, NULL, 16, 16, c, true, NULL };
                if (!rb) { close(mfd); return false; }
                rb->buf = tt_wl_shm_create(mfd, 16, 16, 64, 1 /* WL_SHM_FORMAT_XRGB8888 */, buffer_released, rb);
                close(mfd);
                if (!rb->buf) { delete rb; return false; }
                channel_ref(c); c->bufs.push_back(rb);
                return true;
            };
            bool ok = add_buf(9001) && add_buf(9002);
            tt_wl_unlock();
            return ok ? 1 : 0;
        }
        if (y == 1) {
            /* Present 9001 on live e->over (sets in_flight=true, keeps frame). */
            frame f = { 9001, 0, 0, 0, false, {} };
            bool ok = show_embed(c, f);
            out[0] = c->in_flight ? 1u : 0u;
            out[1] = c->has_parked ? 1u : 0u;
            out[2] = e->reparked;
            out[3] = c->committed;
            tt_wl_unlock();
            return ok ? 1 : 0;
        }
        if (y == 2) {
            /* Simulate embeds_detach race (e->viewable still true, e->over !placed) -> show_embed MUST park 9002. */
            tt_window *tw = tt_window_get(top);
            if (tw && tw->wl) {
                extern void tt_wl_test_embeds_detach(struct tt_wl_window *ww);
                tt_wl_test_embeds_detach(tw->wl);
            }
            c->in_flight = false;
            frame f = { 9002, 0, 0, 0, false, {} };
            bool ok = show_embed(c, f);
            out[0] = c->in_flight ? 1u : 0u;
            out[1] = c->has_parked ? 1u : 0u;
            out[2] = c->parked.id;
            out[3] = tt_wl_embed_placed(e->over) ? 1u : 0u;
            tt_wl_unlock();
            return ok ? 1 : 0;
        }
        if (y == 3) {
            /* Queue 2 FIFO frames behind a live in_flight callback (simulating dxvk-submit before SW_HIDE). */
            frame f1 = { 9001, 0, 0, 0, false, {} }, f2 = { 9002, 0, 0, 0, false, {} };
            if (!tt::try_deque_push_n_ok(c->queue, 2u)) {
                tt_wl_unlock();
                return 0;
            }
            c->queue.push_back(f1);
            c->queue.push_back(f2);
            out[0] = c->in_flight ? 1u : 0u;
            out[1] = c->has_parked ? 1u : 0u;
            out[2] = (uint64_t)c->queue.size();
            out[3] = e->reparked;
            tt_wl_unlock();
            return 1;
        }
        if (y == 4) {
            /* Inspect channel + embed state. */
            out[0] = c->in_flight ? 1u : 0u;
            out[1] = c->has_parked ? 1u : 0u;
            out[2] = (uint64_t)c->queue.size();
            out[3] = e->reparked;
            tt_wl_unlock();
            return 1;
        }
        if (y == 5 || y == 6) {
            /* R1 regression: y==5 fires a stale frame_done (generation-1) after hide/re-show -> must NOT
             * advance; y==6 fires the current generation -> MUST advance the queued frame cleanly. */
            uint64_t gen = (y == 5) ? (c->generation - 1) : c->generation;
            channel_ref(c);
            frame_done(c, gen);
            out[0] = c->in_flight ? 1u : 0u;
            out[1] = c->has_parked ? 1u : 0u;
            out[2] = (uint64_t)c->queue.size();
            out[3] = c->committed;
            tt_wl_unlock();
            return 1;
        }
        tt_wl_unlock();
        return -1;
    }
    if (x == -4) {   /* swapchain frames on embedded children of top shown again after a hide (review 104b M3) */
        int64_t n = 0;
        tt_wl_lock();
        for (embed *e : embeds) if (e->top == top) n += tt_wl_embed_reshown(e->over) + (int64_t)e->reparked;
        tt_wl_unlock();
        return n;
    }
    if (x == -7) {   /* right << 16 | bottom of the damage of the GDI frames on an embedded child of top since the last look */
        int64_t n = -1;
        tt_wl_lock();
        dmg_wanted = true;
        for (embed *e : embeds) if (!e->dead && e->top == top && e->frames_shm) { n = (int64_t)e->dmg_right << 16 | e->dmg_bottom; e->dmg_right = e->dmg_bottom = 0; }
        tt_wl_unlock();
        return n;
    }
    if (x == -6) {   /* how many embedded children of top take pointer input now */
        int64_t n = 0;
        tt_wl_lock();
        for (embed *e : embeds) if (!e->dead && e->top == top && e->input) n++;
        tt_wl_unlock();
        return n;
    }
    if (x == -3) {   /* how many embedded children of top are not on its current surface (review 104b M4) */
        tt_window *tw = tt_window_get(top);
        int n = 0;
        tt_wl_lock();
        for (embed *e : embeds) if (e->top == top && (tt_wl_embed_stale(e->surf, tw) || tt_wl_embed_stale(e->over, tw, e->surf))) n++;
        tt_wl_unlock();
        return n;
    }
    if (x == -10) {   /* the surface for swapchains on an embedded child of top: 0 none, 1 there, 2 above the one of the GDI frames */
        tt_window *tw = tt_window_get(top);
        int n = 0;
        tt_wl_lock();
        for (embed *e : embeds) if (e->top == top && e->over) n = tt_wl_embed_stale(e->surf, tw) || tt_wl_embed_stale(e->over, tw, e->surf) ? 1 : 2;
        tt_wl_unlock();
        return n;
    }
    tt_wl_lock();
    for (embed *e : embeds) {
        if (e->dead || e->top != top) continue;
        out[0]++;
        out[1] += e->frames_shm; out[2] += e->frames_dmabuf;
        int pw = e->pos.right - e->pos.left, ph = e->pos.bottom - e->pos.top;
        if (x < e->pos.left + e->vis.left || x >= e->pos.left + e->vis.right || y < e->pos.top + e->vis.top || y >= e->pos.top + e->vis.bottom) continue;
        out[3] = (uint64_t)(uintptr_t)e->child;
        remote_buf *b = e->last;
        if (!b || !b->map || pw <= 0 || ph <= 0) { px = -2; continue; }   /* there, but no GDI pixels to read (a swapchain's) */
        int bx = (int)((int64_t)(x - e->pos.left) * b->w / pw), by = (int)((int64_t)(y - e->pos.top) * b->h / ph);
        size_t stride = b->maplen / (size_t)b->h;
        if (bx >= 0 && by >= 0 && bx < b->w && by < b->h) px = b->map[(size_t)by * (stride / 4) + bx] & 0xFFFFFF;
    }
    tt_wl_unlock();
    return px;
}

/* ------------------------------------------------------------------ WinEvent hooks of the session
 * SetWinEventHook without a process filter of ours hears the events of every process of the session, as on
 * Windows. Each hook of a process is a slot in one shared page (/dev/shm/titania-<uid>-winevent, per pid
 * namespace as the HWND table): owner pid and start tag, the event range and the filters. A process that
 * generates an event looks for slots of other live processes that want it and hands the event to a native
 * thread of its own ("tt-wevent"), which tells each such process (XM_WINEVENT on its message connection,
 * answered at once); that process queues the callbacks to the hooking threads (user32.cpp). The generating
 * thread never waits for another process. Slot 0 counts the slots in use, so a session without hooks costs an
 * event one load. Slots of processes that ended without unhooking are freed by the next process that finds
 * them; a slot's liveness is checked at most once a second per process. 127 hooks in the session at once;
 * beyond that a hook hears its own process only (logged). The sender's queue coalesces LOCATIONCHANGE per
 * window and process; when it is full, pending LOCATIONCHANGEs go first, then the oldest (logged once). */
namespace {
struct wev_slot { uint64_t word; uint32_t tag, min, max, idproc, idthread, flags; };   /* word: pid | PENDING; 0 free */
static_assert(sizeof(wev_slot) == 32, "one layout for 32- and 64-bit processes");
enum { WEV_SLOTS = 4096 / sizeof(wev_slot) };   /* slot 0: header (word: the number of slots in use) */
wev_slot *wev_page;
int wev_state;   /* 0 not tried, 1 mapped, -1 unavailable */
pthread_mutex_t wev_lock = PTHREAD_MUTEX_INITIALIZER;
uint32_t wev_tag;
static WINAPI __attribute__((noinline, cold)) bool wev_ready_slow()
{
    tt::SysvScopedLock l(wev_lock);
    if (wev_state) return wev_state > 0;
    char name[96];
    void *p = MAP_FAILED;
    if (tt_session_shm_name(name, sizeof name, "winevent2", NULL)) {   /* (2: slot 0 is a count) */
        int fd = tt_session_shm_open(name);
        struct stat st;
        if (fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077) &&
            tt_fd_fill(fd, 4096))
            p = tt::mmap_unflocked(fd, 4096, PROT_READ | PROT_WRITE);   /* (fd stays open: its flock says the page is in use) */
        if (fd >= 0 && p == MAP_FAILED) close(fd);
    }
    if (p == MAP_FAILED) { __atomic_store_n(&wev_state, -1, __ATOMIC_RELEASE); return false; }
    wev_page = (wev_slot *)p;
    __atomic_store_n(&wev_state, 1, __ATOMIC_RELEASE);
    return true;
}
bool wev_ready()
{
    int s = __atomic_load_n(&wev_state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(s != 0, 1)) return s > 0;
    return wev_ready_slow();
}
uint32_t wev_own_tag()   /* this process's start tag (read once, when a hook is first registered or checked) */
{
    uint32_t t = __atomic_load_n(&wev_tag, __ATOMIC_ACQUIRE);
    if (!t) { t = tt_proc_tag(tt_proc_start((pid_t)tt_self_pid())); __atomic_store_n(&wev_tag, t, __ATOMIC_RELEASE); }
    return t;
}
bool wev_alive(uint64_t w, uint32_t tag)
{
    uint32_t pid = (uint32_t)w;
    if (w & PENDING) return tt_pid_alive((pid_t)pid);
    if (pid == tt_self_pid()) return tag == wev_own_tag();
    return tt_proc_alive_tag((pid_t)pid, tag);
}
/* the slot's owner is alive: asked of the system at most once a second per slot and owner */
struct wev_seen { uint64_t word; uint32_t tag; uint64_t until; } wev_seen_[WEV_SLOTS];
pthread_mutex_t wev_seen_lock = PTHREAD_MUTEX_INITIALIZER;
bool wev_alive_cached(int i, uint64_t w, uint32_t tag)
{
    uint64_t now = xm_now_ms();
    {
        tt::SysvScopedLock l(wev_seen_lock);
        if (wev_seen_[i].word == w && wev_seen_[i].tag == tag && now < wev_seen_[i].until) return true;
    }
    if (!wev_alive(w, tag)) return false;
    tt::SysvScopedLock l(wev_seen_lock);
    wev_seen_[i] = { w, tag, now + 1000 };
    return true;
}
void wev_count(int d) { __atomic_add_fetch(&wev_page[0].word, (uint64_t)(int64_t)d, __ATOMIC_ACQ_REL); }
/* a dead owner's slot freed (whoever wins the race counts it) */
void wev_reclaim(wev_slot &s, uint64_t w) { if (__atomic_compare_exchange_n(&s.word, &w, 0ull, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) wev_count(-1); }
}
bool tt_wev_any()
{
    if (!wev_ready()) return false;
    return (int64_t)__atomic_load_n(&wev_page[0].word, __ATOMIC_ACQUIRE) > 0;
}
WINAPI TT_NOSP bool tt_wev_any_ms()
{
    int s = __atomic_load_n(&wev_state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(s == 0, 0) && !wev_ready_slow()) return false;
    if (__builtin_expect(s < 0, 0)) return false;
    return (int64_t)__atomic_load_n(&wev_page[0].word, __ATOMIC_ACQUIRE) > 0;
}
int tt_wev_register(uint32_t min, uint32_t max, uint32_t idproc, uint32_t idthread, uint32_t flags)
{
    if (!wev_ready()) return -1;
    uint64_t me = tt_self_pid();
    for (int i = 1; i < (int)WEV_SLOTS; i++) {
        wev_slot &s = wev_page[i];
        uint64_t w = __atomic_load_n(&s.word, __ATOMIC_ACQUIRE);
        if (w && wev_alive(w, __atomic_load_n(&s.tag, __ATOMIC_ACQUIRE))) continue;
        if (!__atomic_compare_exchange_n(&s.word, &w, me | PENDING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { i--; continue; }
        if (!w) wev_count(1);   /* (a dead owner's slot taken over was counted already) */
        __atomic_store_n(&s.tag, wev_own_tag(), __ATOMIC_RELEASE);
        __atomic_store_n(&s.min, min, __ATOMIC_RELAXED); __atomic_store_n(&s.max, max, __ATOMIC_RELAXED);
        __atomic_store_n(&s.idproc, idproc, __ATOMIC_RELAXED); __atomic_store_n(&s.idthread, idthread, __ATOMIC_RELAXED);
        __atomic_store_n(&s.flags, flags, __ATOMIC_RELAXED);
        __atomic_store_n(&s.word, me, __ATOMIC_RELEASE);
        return i;
    }
    tt_log("SetWinEventHook: the session's table of hooks is full; this hook hears its own process only\n");
    return -1;
}
void tt_wev_unregister(int slot)
{
    if (slot <= 0 || slot >= (int)WEV_SLOTS || !wev_ready()) return;
    uint64_t w = tt_self_pid();
    if (__atomic_load_n(&wev_page[slot].tag, __ATOMIC_ACQUIRE) != wev_own_tag()) return;
    wev_reclaim(wev_page[slot], w);
}
/* the other live processes with a hook that wants event ev of thread tid of ours (out: their pids, no repeats) */
void tt_wev_targets(uint32_t ev, uint32_t tid, std::vector<pid_t> *out, bool exact)
{
    if (!tt_wev_any()) return;
    uint32_t me = tt_self_pid();
    for (int i = 1; i < (int)WEV_SLOTS; i++) {
        wev_slot &s = wev_page[i];
        uint64_t w = __atomic_load_n(&s.word, __ATOMIC_ACQUIRE);
        uint32_t pid = (uint32_t)w;
        if (!pid || pid == me || (w & PENDING)) continue;
        if (ev < __atomic_load_n(&s.min, __ATOMIC_RELAXED) || ev > __atomic_load_n(&s.max, __ATOMIC_RELAXED)) continue;
        uint32_t ip = __atomic_load_n(&s.idproc, __ATOMIC_RELAXED), it = __atomic_load_n(&s.idthread, __ATOMIC_RELAXED);
        if ((ip && ip != me) || (it && it != tid)) continue;
        bool seen = false;
        for (pid_t p : *out) seen |= (uint32_t)p == pid;
        if (seen) continue;
        uint32_t tag = __atomic_load_n(&s.tag, __ATOMIC_ACQUIRE);
        if (!(exact ? wev_alive(w, tag) : wev_alive_cached(i, w, tag))) { wev_reclaim(s, w); continue; }   /* ended without unhooking */
        if (tt::try_vec_grow(*out, out->size() + 1)) out->push_back((pid_t)pid);
    }
}
namespace {
struct wev_item { pid_t pid; tt_xm_hdr h; };
std::deque<wev_item> *wev_queue;
pthread_mutex_t wev_qlock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t wev_qcond = PTHREAD_COND_INITIALIZER;
bool wev_thread_up;
struct wev_skip { pid_t pid; uint64_t until; } wev_skips[8];
/* one event to one process: false when it did not take it (the connection goes) */
bool wev_deliver(const wev_item &it)
{
    int err, fd = tt_xm_acquire(it.pid, false, &err);
    if (fd < 0) return false;
    bool ok = tt_xm_write(fd, &it.h, NULL, 0);
    if (ok) {
        pollfd p = { fd, POLLIN, 0 };
        int r = tt_poll_eintr(&p, 1, 1000);
        tt_xm_hdr rep; std::vector<uint8_t> out;
        ok = r > 0 && tt_xm_read(fd, &rep, &out) && rep.op == XM_WINEVENT;
    }
    tt_xm_release(fd, ok);
    return ok;
}
void *wev_thread(void *)
{
    pthread_setname_np(pthread_self(), "tt-wevent");
    for (;;) {
        pthread_mutex_lock(&wev_qlock);
        while (wev_queue->empty()) pthread_cond_wait(&wev_qcond, &wev_qlock);
        wev_item it = wev_queue->front(); wev_queue->pop_front();
        pthread_mutex_unlock(&wev_qlock);
        uint64_t now = xm_now_ms();
        bool skip = false;
        for (wev_skip &s : wev_skips) skip |= s.pid == it.pid && s.until > now;
        if (skip) continue;
        /* a process that does not answer (stopped, hung) is skipped for a few seconds: the events of the others
         * do not wait behind it */
        if (!wev_deliver(it) && tt_proc_start(it.pid)) {
            wev_skip *slot = &wev_skips[0];
            for (wev_skip &s : wev_skips) if (s.pid == it.pid || s.until < slot->until) slot = &s;
            *slot = { it.pid, now + 3000 };
        }
    }
    return NULL;
}
}
void tt_wev_send(const std::vector<pid_t> &pids, const tt_xm_hdr &h)
{
    tt::SysvScopedLock l(wev_qlock);
    if (!wev_queue) {
        constexpr size_t w_chunk = sizeof(wev_item) > 512u ? sizeof(wev_item) : 512u;
        if (tt::try_alloc_probe(sizeof(std::deque<wev_item>) + w_chunk + 16u * sizeof(void *)))
            wev_queue = new (std::nothrow) std::deque<wev_item>;
    }
    if (!wev_queue) return;
    if (!wev_thread_up) {
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
        wev_thread_up = pthread_create(&t, &at, wev_thread, NULL) == 0;
        pthread_attr_destroy(&at);
        if (!wev_thread_up) return;
    }
    /* a moving window's LOCATIONCHANGEs to one process: the newest replaces one still waiting (a resize makes
     * hundreds); a process that stopped reading cannot make this one hold events without end */
    for (pid_t p : pids) {
        if (h.msg == 0x800B /* EVENT_OBJECT_LOCATIONCHANGE */) {
            bool merged = false;
            size_t n = wev_queue->size();
            for (size_t i = n; i-- > 0 && n - i <= 64;) {
                wev_item &q = (*wev_queue)[i];
                if (q.pid != p) continue;
                if (q.h.msg == h.msg && q.h.hwnd == h.hwnd && q.h.wp == h.wp && q.h.lp == h.lp) { q.h = h; merged = true; }
                break;   /* (only the process's last one: the events keep their order) */
            }
            if (merged) continue;
        }
        if (wev_queue->size() >= 4096) {
            static bool told;
            if (!told) { told = true; tt_log("WinEvent: a hooking process does not keep up; events to it are dropped\n"); }
            size_t i = 0;
            while (i < wev_queue->size() && (*wev_queue)[i].h.msg != 0x800B) i++;
            wev_queue->erase(wev_queue->begin() + (long)(i < wev_queue->size() ? i : 0));
        }
        if (tt::try_deque_push_ok(*wev_queue)) wev_queue->push_back({ p, h });
    }
    pthread_cond_signal(&wev_qcond);
}
