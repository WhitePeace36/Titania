/*
 * Frame times: why a game stutters, from its log (TITANIA_DEBUG, or TITANIA_FRAME_TRACE=1 for these lines alone).
 *
 * One line for each hitch (a frame, from one present's return to the next one's, of at least 2.5 times the usual
 * length, or 100 ms) with where its time went, and one summary and one usual frame's line per swapchain every 10 s. Everything a program presents passes
 * here: Vulkan's thunks (DXVK, VKD3D-Proton, native games, windows of other processes) and eglSwapBuffers.
 * The timed functions replace the plain ones when they are looked up; without tracing this file does nothing.
 */
#include "titania.h"
#include "frame_trace.h"
#include "module_lookup.h"
#include "seh_diag.h"
#include "util/call_site.h"
#include "util/fd_io.h"
#include "util/readlink_str.h"
#include "util/keep_errno.h"
#include "util/own_symbols.h"
#include "util/str_conv.h"
#include "util/win_id.h"
#include <algorithm>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <linux/futex.h>
#include <linux/perf_event.h>
#include <new>
#include <semaphore.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <unwind.h>
#include "util/mb_tail.h"
#include "util/sysv_lock.h"
#include <vector>
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>

int tt_frame_trace, tt_trace_gate, tt_frame_late_active;
tt_frame_call_count tt_frame_call_counts[TT_CALLS];
void *(*tt_virtual_alloc_call)(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err) = tt_virtual_alloc;
extern long tt_kuser_wait(long nr, long a, long b, long c, long d, long e, long f);   /* kuser.cpp: and the page's clock goes on */
long (*tt_wait_syscall)(long nr, ...) = (long (*)(long, ...))tt_kuser_wait, (*tt_present_wait_syscall)(long nr, ...) = (long (*)(long, ...))tt_kuser_wait,
    (*tt_wake_syscall)(long nr, ...) = syscall;
HWND tt_vk_swapchain_window(VkSwapchainKHR s);   /* vulkan.cpp */
void tt_code_name(const void *pc, char *out, size_t n);   /* loader.cpp */
bool tt_thread_tid_stopped(pid_t tid, bool suspended_too);   /* process_thread.cpp: terminated (it stays parked) or gone */
tt_object *tt_thread_object_by_id(DWORD tid);   /* process.cpp: running threads, and ended ones whose object still exists */
size_t tt_thread_copy_description(tt_thread *t, WCHAR *out, size_t cap);   /* process_thread.cpp: TEB-free description read */
extern __thread sigjmp_buf *tt_unwind_guard;   /* process_suspend.cpp: a fault in a walk over the stack comes back here */
extern "C" {
extern char __executable_start[], etext[];
#ifdef __x86_64__
/* syscall.cpp makes a host library's own system call again in here; the thread's pointer is right above the address it goes on at */
extern char tt_sud_host_entry[], tt_sud_host_entry_end[];
extern __attribute__((visibility("hidden"))) __thread uintptr_t *tt_sud_sp __attribute__((tls_model("local-exec")));
#else
/* syscall.cpp replays host inline int 0x80 here with the caller's post-int80 PC pushed at [esp] */
extern char tt_sud32_host_entry[], tt_sud32_host_after[];
#endif
}

namespace {
constexpr uint64_t MS = 1000000, PERIOD = 10000 * MS;
constexpr uint64_t HITCH_MIN = 10 * MS;   /* a shorter frame is no hitch, however short the usual one (a menu at 1000 fps) */
constexpr unsigned USUAL = 32, WARM_UP = 16;   /* the usual length: the median of the last USUAL frames, once there are WARM_UP */
constexpr uint64_t ALWAYS = 100 * MS;   /* a frame of this length is a hitch, however long the usual one */
constexpr unsigned LINES = 10, MOST_LINES = 100;   /* hitch lines per swapchain and period; one of ALWAYS or longer than all before it is written up to MOST_LINES, the rest are counted */
constexpr unsigned CHAINS = 16, STEPS = 1000;
constexpr uint64_t LATE_MIN = 5 * MS, LONG_WAIT = 5 * MS;
constexpr unsigned THREADS = 512, SLOTS = 1024;

struct spent { uint64_t here, others, longest; uint32_t n, tid; };   /* here: on the presenting thread */
struct chain {
    uint64_t key;   /* the swapchain, or the EGL surface; 0: destroyed, a new one on its window goes on with the slot */
    const char *api;
    bool d3d;   /* DXVK or VKD3D-Proton presents, on a thread of its own: the game's thread is another one */
    HWND hwnd;
    uint32_t tid;
    uint64_t last;   /* when its last present returned; 0: a free slot */
    rusage ru, all;   /* of that thread, of the process */
    spent frame[TT_FRAME_CAUSES];   /* since then */
    uint32_t usual[USUAL], usual_cpu[USUAL], frames;   /* microseconds; of all threads */
    uint32_t frame_calls[TT_CALLS];   /* the counters at its start */
    uint64_t watched;   /* the frame (its `last`) whose threads the watcher has looked at */
    uint64_t usual_frame, usual_at;   /* the last one that it looked at from its start on, late or not; when there was a line of such a one */
    char line[1300], more[200], summary[1300];   /* of the frame that has just ended, until all swapchains of its present are done */
    uint64_t line_from;   /* the frame of `line`, until its threads have been read */
    bool line_usual;   /* it was no hitch */
    /* the current period */
    uint64_t start, longest, hitch_ns, hitch_longest;
    uint32_t n, hitches, lines, changes, tenths[STEPS];   /* frames by length in 0.1 ms, the last step: all longer ones */
    spent hitch[TT_FRAME_CAUSES];
    uint32_t calls[TT_CALLS];   /* the counters at its start */
};
/* Per-thread cache-line-isolated exception counters (avoid 75k/s lock xadd contention while staying exact on read). */
struct alignas(64) exc_bucket { uint32_t owner; uint32_t n; };
exc_bucket exc_buckets[64];
__thread uint32_t *exc_counter;
__thread bool raiser_reg;
/* Lock-free per-chain pending accumulators for spend(), drained once per frame in presented() under mu. */
struct alignas(64) atomic_spent {
    alignas(8) uint64_t here;
    alignas(8) uint64_t others;
    alignas(8) uint64_t longest_tid;   /* (min(d >> 10, UINT32_MAX) << 32) | tid */
    uint32_t n;
};
struct alignas(64) chain_hot {
    alignas(8) uint64_t last;
    uint32_t tid;
};
pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
chain chains[CHAINS];
chain_hot chain_hots[CHAINS];
atomic_spent chain_pend[CHAINS][TT_FRAME_CAUSES];
uint32_t active_chains_mask;   /* bit i set once chains[i].last != 0 */
uint32_t chain_gen;            /* bumped under mu on destroyed() or slot eviction */
__thread uint64_t known_chain_keys[4];
__thread uint32_t known_chain_gen;
__thread uint8_t known_chain_next;
__thread uint32_t my_tid;
__thread bool presents;   /* this thread has presented a frame: its waits are looked at */
__thread uint8_t nth_wait;   /* (in the padding: a thread has no more thread-local data for it) */
/* each thread's last waits of LONG_WAIT or more, by thread ID (two IDs may share a slot). Four, because a thread that has handed
 * its work on may have waited again before the frame ends */
struct wait_info { uint32_t tid, by; uint64_t from, to; const char *what; const void *at; bool limit; };   /* by: who ended it; at: the program's call; limit: its time limit did */
struct alignas(64) waited : wait_info {};
waited waits[SLOTS][4];
uint64_t wakers[SLOTS];   /* by futex word: the word's low half, and the thread that woke it last */
/* the CPU time of every thread when a frame became late. A thread of its own reads it, once for a late frame: 200 threads take
 * 0.2 ms, which neither the game nor the presenting thread shall pay in each frame */
struct used { uint32_t tid; uint64_t ns; };
struct { uint64_t frame, at, read[2]; unsigned n; used t[THREADS]; } late;   /* read: see read_bytes */
used at_end[THREADS];   /* the same at the end of the frame */
/* Where a thread that computes in a late frame is: from then on the kernel notes its program counter after each ms on the CPU.
 * That runs nothing in the thread and sends it no signal. The watcher alone fills and empties the slots; a full ring takes no more */
constexpr uint64_t SAMPLE_FOR = 1000 * MS;   /* of one frame: what the rings hold, and the end for a program that does not present any more */
constexpr uint64_t LEAST = 3 * MS, SOME = 50000;   /* the CPU time (samples) and the bytes read that a line is written about */
constexpr size_t PAGE = 4096, RING = 4 * PAGE;
constexpr unsigned RING_CACHE = 32;
struct sampled { uint32_t tid, zero_sleeps; int fd; perf_event_mmap_page *ring; uint64_t from, to, faults[2]; uint32_t looks, handling, together; uint64_t base_head, head, starttime; uintptr_t block; } samples[48];   /* to: 0 while it goes on; faults: as it began, then how many (all ones: it has ended); handling: at how many looks its tt_exc_bt
 * had an exception; together: at how many another thread had the same `block`, where its newest sample since the last look was (0: in a module) */
alignas(64) uint32_t sample_tids[48];   /* compact mirror of samples[i].tid (3 cache lines) for tt_frame_zero_sleep */
uint32_t sample_hi;
struct cached_ring { uint32_t tid; uint64_t starttime; int fd; perf_event_mmap_page *ring; uint64_t lru; } ring_cache[RING_CACHE];
uint64_t ring_lru_gen;
static_assert((RING & (RING - 1)) == 0);
void ring_copy(const char *data, uint64_t off, void *dst, size_t len)
{
    const size_t pos = (size_t)(off & (RING - 1));
    const size_t first = std::min(len, RING - pos);
    memcpy(dst, data + pos, first);
    if (first < len) memcpy((char *)dst + first, data, len - first);
}
/* threads that have raised exceptions, by thread ID: how many it handles now (its tt_exc_bt.n; that stays when a handler jumps out) */
struct alignas(64) raiser { uint32_t tid; const int *depth; } raisers[SLOTS];
int no_samples;   /* why the kernel gave none of a thread, or 0 */
int refused = -1;   /* why the kernel does not let us (errno); -1: not known yet */
pthread_mutex_t late_mu = PTHREAD_MUTEX_INITIALIZER;   /* stuck, to_snap, snap_busy, to_write */
pthread_cond_t watch_cv = PTHREAD_COND_INITIALIZER, snap_done_cv = PTHREAD_COND_INITIALIZER;

uint64_t now(void) { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
uint32_t tid(void) { if (!my_tid) my_tid = (uint32_t)syscall(SYS_gettid); return my_tid; }

/* the part of [from, to) that lies in c's current frame */
void add(chain &c, int cause, uint64_t from, uint64_t to, uint32_t who)
{
    if (to <= c.last) return;
    spent &s = c.frame[cause];
    uint64_t d = to - (from > c.last ? from : c.last);
    (who == c.tid ? s.here : s.others) += d;
    s.n++;
    if (d >= s.longest) { s.longest = d; s.tid = who; }
}
void drain_pend(chain &c)
{
    const unsigned idx = (unsigned)(&c - chains);
    for (int i = 0; i < TT_FRAME_CAUSES; i++) {
        atomic_spent &p = chain_pend[idx][i];
        uint64_t h = __atomic_exchange_n(&p.here, 0, __ATOMIC_ACQ_REL);
        uint64_t o = __atomic_exchange_n(&p.others, 0, __ATOMIC_ACQ_REL);
        uint32_t n = __atomic_exchange_n(&p.n, 0, __ATOMIC_ACQ_REL);
        uint64_t lt = __atomic_exchange_n(&p.longest_tid, 0, __ATOMIC_ACQ_REL);
        if (!h && !o && !n) continue;
        spent &s = c.frame[i];
        s.here += h;
        s.others += o;
        s.n += n ? n : 1u;
        uint64_t lng = (lt >> 32) << 10;
        if (lng >= s.longest) { s.longest = lng; s.tid = (uint32_t)lt; }
    }
}
void spend(int cause, uint64_t from)
{
    uint32_t mask = __atomic_load_n(&active_chains_mask, __ATOMIC_ACQUIRE);
    if (!mask) return;
    uint64_t to = now();
    uint32_t who = tid();
    for (; mask; mask &= mask - 1u) {
        const unsigned idx = (unsigned)__builtin_ctz(mask);
        const uint64_t clast = __atomic_load_n(&chain_hots[idx].last, __ATOMIC_ACQUIRE);
        if (!clast || to <= clast) continue;
        const uint32_t ctid = __atomic_load_n(&chain_hots[idx].tid, __ATOMIC_RELAXED);
        if (cause >= TT_FRAME_PRESENT && ctid != who) continue;
        const uint64_t d = to - (from > clast ? from : clast);
        atomic_spent &p = chain_pend[idx][cause];
        const uint64_t d_hi = d ? std::max<uint64_t>(1u, std::min<uint64_t>(d >> 10, (uint64_t)UINT32_MAX)) : 0u;
        const uint64_t cand = (d_hi << 32) | (uint64_t)who;
        uint64_t cur = __atomic_load_n(&p.longest_tid, __ATOMIC_RELAXED);
        while (cand > cur && !__atomic_compare_exchange_n(&p.longest_tid, &cur, cand, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
        __atomic_fetch_add(&p.n, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(who == ctid ? &p.here : &p.others, d, __ATOMIC_RELEASE);
    }
}
uint64_t median(const uint32_t (&v)[USUAL], unsigned frames)
{
    uint32_t sorted[USUAL];
    unsigned n = frames < USUAL ? frames : USUAL;
    memcpy(sorted, v, n * sizeof *sorted);
    std::nth_element(sorted, sorted + n / 2, sorted + n);
    return sorted[n / 2];
}
uint32_t read_call_count(int i)
{
    uint32_t k = __atomic_load_n(&tt_frame_call_counts[i].n, __ATOMIC_RELAXED);
    if (i == TT_CALL_EXCEPTION)
        for (const exc_bucket &b : exc_buckets) k += __atomic_load_n(&b.n, __ATOMIC_RELAXED);
    return k;
}
/* "; calls: 3 VirtualFree, ...": what the program called since `before`, which is brought up to date */
void put_calls(char *out, size_t size, uint32_t (&before)[TT_CALLS])
{
    static const char *const calls[TT_CALLS] = { "VirtualAlloc", "VirtualFree", "VirtualProtect", "files opened", "failed opens", "threads started", "exceptions" };
    const char *sep = "; calls: ";
    size_t n = 0;
    out[0] = 0;
    for (int i = 0; i < TT_CALLS && n + 40 < size; i++) {
        uint32_t k = read_call_count(i);
        if (k != before[i]) { n += (size_t)snprintf(out + n, size - n, "%s%u %s", sep, k - before[i], calls[i]); sep = ", "; }
        before[i] = k;
    }
}
/* where the `total` of one or more frames went: what took less than 0.05 ms is left out; the rest is the presenting
 * thread in the program's or the driver's code, or kept from running */
void put_causes(char *out, size_t size, const spent *s, uint64_t total, bool d3d)
{
    const char *const names[TT_FRAME_CAUSES] = { "acquire", "pipelines", "submit", "fence waits", "present waits", "video memory", "present", "log",
                                                 d3d ? "waited for the game's next frame" : "other waits" };
    size_t n = 0;
    uint64_t here = 0;
    for (int i = 0; i < TT_FRAME_CAUSES && n + 160 < size; i++) {
        here += s[i].here;
        if (s[i].here + s[i].others < MS / 20) continue;
        n += (size_t)snprintf(out + n, size - n, "%s %.1f ms", names[i], (double)s[i].here / MS);
        if (s[i].others) n += (size_t)snprintf(out + n, size - n, " + %.1f ms on other threads (%u x, longest %.1f ms on thread %u)",
                                               (double)s[i].others / MS, s[i].n, (double)s[i].longest / MS, s[i].tid);
        else if (s[i].n > 1) n += (size_t)snprintf(out + n, size - n, " (%u x, longest %.1f ms)", s[i].n, (double)s[i].longest / MS);
        n += (size_t)snprintf(out + n, size - n, ", ");
    }
    snprintf(out + n, size - n, "the rest %.1f ms", (double)(total > here ? total - here : 0) / MS);
}
/* "Vulkan, window 0x10004" (an EGL surface's window is not known here) */
const char *shown(const chain &c, char (&out)[48])
{
    snprintf(out, sizeof out, c.hwnd ? "%s, window %p" : "%s", c.api, (void *)c.hwnd);
    return out;
}
/* the length in ms that `part` of a hundred of c's frames reach (one at least) */
double reached_by(const chain &c, unsigned part)
{
    uint64_t left = std::max<uint64_t>((uint64_t)c.n * part / 100, 1);
    unsigned step = STEPS;
    while (step > 0 && left > c.tenths[step - 1]) left -= c.tenths[--step];
    return std::min((double)c.longest / MS, step && step < STEPS ? step / 10.0 : 1e300);
}
/* the summary of c's period, which ends now */
void put_summary(char *out, size_t size, chain &c, uint64_t t)
{
    double secs = (double)(t - c.start) / 1e9;
    char where[48];
    int n = snprintf(out, size, "frames: %u in %.1f s (%s), %.1f ms on average, 5 %% %.1f ms, 95 %% %.1f ms, 1 %% worst %.1f ms, "
                     "longest %.1f ms; changes: %u; hitches: %u",
                     c.n, secs, shown(c, where), secs * 1000 / c.n, reached_by(c, 95), reached_by(c, 5), reached_by(c, 1),
                     (double)c.longest / MS, c.changes, c.hitches);
    if (c.hitches) {
        n += snprintf(out + n, size - (size_t)n, ", %.1f ms: ", (double)c.hitch_ns / MS);
        put_causes(out + n, size - (size_t)n, c.hitch, c.hitch_ns, c.d3d);
        n = (int)strlen(out);
    }
    put_calls(out + n, size - (size_t)n, c.calls);
    c.start = t;
    c.longest = c.hitch_ns = c.hitch_longest = 0;
    c.n = c.hitches = c.lines = c.changes = 0;
    memset(c.tenths, 0, sizeof c.tenths);
    memset(c.hitch, 0, sizeof c.hitch);
}
bool testing(const char *what);
/* clear a swapchain slot and drop it from the lock-free spend() mask (caller holds mu) */
void retire_chain(chain &c)
{
    const unsigned idx = (unsigned)(&c - chains);
    c.key = 0;
    c.last = 0;
    c.hwnd = nullptr;
    c.line_from = 0;
    __atomic_store_n(&chain_hots[idx].last, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&chain_hots[idx].tid, 0u, __ATOMIC_RELEASE);
    __atomic_fetch_and(&active_chains_mask, ~(1u << idx), __ATOMIC_RELEASE);
}
/* a new swapchain: the slot of the one destroyed on its window (its last frame ends with this present), a free one,
 * or the one unused for the longest time */
chain &claim(uint64_t key, const char *api, bool d3d, HWND hwnd, uint64_t t)
{
    const uint64_t handoff_max = testing("handoff") ? 300 * MS : PERIOD;
    chain *handoff = nullptr, *best = &chains[0];
    for (chain &c : chains) {
        if (hwnd && !c.key && c.hwnd == hwnd && c.last) {
            if (t > c.last && t - c.last >= handoff_max) {
                retire_chain(c);
            } else if (!handoff || c.last > handoff->last) {
                if (handoff) retire_chain(*handoff);
                handoff = &c;
            } else {
                retire_chain(c);
            }
        }
        if (c.last < best->last) best = &c;
    }
    if (handoff) {
        handoff->key = key;
        handoff->api = api;
        handoff->d3d = d3d;
        return *handoff;
    }
    const unsigned idx = (unsigned)(best - chains);
    const bool evicted = best->key != 0;
    memset(best, 0, sizeof *best);
    best->key = key; best->api = api; best->d3d = d3d; best->hwnd = hwnd; best->start = best->last = best->usual_at = t;
    for (int i = 0; i < TT_CALLS; i++) best->calls[i] = best->frame_calls[i] = read_call_count(i);
    __atomic_store_n(&chain_hots[idx].last, t, __ATOMIC_RELEASE);
    __atomic_store_n(&chain_hots[idx].tid, 0u, __ATOMIC_RELEASE);
    for (int i = 0; i < TT_FRAME_CAUSES; i++) {
        __atomic_store_n(&chain_pend[idx][i].here, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&chain_pend[idx][i].others, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&chain_pend[idx][i].n, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&chain_pend[idx][i].longest_tid, 0, __ATOMIC_RELAXED);
    }
    __atomic_fetch_or(&active_chains_mask, 1u << idx, __ATOMIC_RELEASE);
    if (evicted) __atomic_fetch_add(&chain_gen, 1u, __ATOMIC_RELEASE);
    return *best;
}
chain *find(uint64_t key) { for (chain &c : chains) if (c.key == key && c.last) return &c; return nullptr; }

/* ---- the threads of a late frame */

unsigned read_clocks_from(DIR *d, used (&out)[THREADS])
{
    unsigned n = 0;
    while (dirent *e = d && n < THREADS ? readdir(d) : nullptr) {
        uint32_t id = (uint32_t)atoi(e->d_name);
        timespec ts;
        if (!id || clock_gettime((clockid_t)(~id << 3 | 6), &ts)) continue;   /* (the kernel's number for a thread's CPU clock) */
        out[n++] = { id, (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec };
    }
    return n;
}
unsigned read_clocks(used (&out)[THREADS])
{
    DIR *d = opendir("/proc/self/task");
    unsigned n = read_clocks_from(d, out);
    if (d) closedir(d);
    return n;
}
/* stack-buffered raw openat/read/close for /proc files (avoids stdio FILE malloc/free on the watcher hot loop) */
ssize_t read_proc_at(int dirfd, const char *path, char *out, size_t size)
{
    if (!size) return -1;
    out[0] = 0;
    int fd;
    do { fd = openat(dirfd, path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got + 1 < size) {
        ssize_t r = read(fd, out + got, size - 1 - got);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    out[got] = 0;
    return (ssize_t)got;
}
/* what each of a's threads has used since b was read (both lists have the threads in the order in which they were made) */
void since(used *a, unsigned n, const used *b, unsigned m)
{
    for (unsigned i = 0, hint = 0; i < n; i++)
        for (unsigned k = 0; k < m; k++, hint++) {
            if (hint >= m) hint = 0;
            if (b[hint].tid == a[i].tid) { a[i].ns -= std::min(a[i].ns, b[hint].ns); break; }
        }
}
/* how much the process has read so far: with read calls, and from the disk (a mapped file's pages are only in there) */
void read_bytes(uint64_t (&b)[2])
{
    char text[512];
    b[0] = b[1] = 0;
    if (read_proc_at(AT_FDCWD, "/proc/self/io", text, sizeof text) <= 0) return;
    for (const char *p = text; *p;) {
        if (!strncmp(p, "rchar: ", 7)) b[0] = strtoull(p + 7, NULL, 10);
        else if (!strncmp(p, "read_bytes: ", 12)) b[1] = strtoull(p + 12, NULL, 10);
        const char *nl = strchr(p, '\n');
        p = nl ? nl + 1 : p + strlen(p);
    }
}
/* TITANIA_FRAME_TEST (tests) */
bool testing(const char *what)
{
    static const char *const how = getenv("TITANIA_FRAME_TEST");
    return how && !strcmp(how, what);
}
int open_samples(uint32_t id, bool off)   /* id 0: this thread */
{
    if (testing("refuse")) { errno = EACCES; return -1; }
    if (id && testing("full")) { errno = EMFILE; return -1; }
    perf_event_attr a = {};
    a.type = PERF_TYPE_SOFTWARE; a.size = sizeof a; a.config = PERF_COUNT_SW_TASK_CLOCK;
    a.sample_period = MS; a.sample_type = PERF_SAMPLE_IP;
    a.exclude_kernel = a.exclude_hv = 1;   /* (asks for no right that a program does not have) */
    a.disabled = off;
    return (int)syscall(SYS_perf_event_open, &a, id, -1, -1, PERF_FLAG_FD_CLOEXEC);
}
__attribute__((format(printf, 4, 5))) void append(char *out, size_t size, size_t &n, const char *format, ...)
{
    va_list v;
    va_start(v, format);
    if (n < size) n += (size_t)vsnprintf(out + n, size - n, format, v);
    va_end(v);
}
/* Where a thread is asleep, looked at as often as sample_busy runs: a wait shorter than LONG_WAIT, or one that Titania does not know, is
 * not in `waits`. call_at: the live guest caller PC from active_waits when available, or a bounded stack scan fallback */
constexpr unsigned NAPS = 10, NAP_SITES = 8;
struct nap { uintptr_t slot, call_at; int nr; uint32_t n; char in[40]; };
struct napping { uint32_t tid, looks, asleep; nap at[NAP_SITES]; } naps[NAPS];   /* late_mu; the watcher alone writes them. tid 0: free */
/* Active wait caller stashed by timed_wait / timed_vk* so look_at_naps reads the real caller instead of stale stack debris (DLL_THREAD_ATTACH) */
struct alignas(64) active_wait { uint32_t tid, gen; uintptr_t sp, slot, pc; int nr; uint8_t known; } active_waits[SLOTS];
bool late_hitch_active;   /* true only while watch() is sampling a real hitch (never on short usual frames) */
bool gone(uint32_t id);
void close_ring_slot(cached_ring &c)
{
    if (!c.ring) return;
    munmap(c.ring, PAGE + RING);
    close(c.fd);
    c = {};
}
void cache_put_ring(uint32_t id, uint64_t starttime, int fd, perf_event_mmap_page *ring)
{
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    const uint64_t head = __atomic_load_n(&ring->data_head, __ATOMIC_ACQUIRE);
    __atomic_store_n(&ring->data_tail, head, __ATOMIC_RELEASE);
    if (!id || !starttime || gone(id)) {
        munmap(ring, PAGE + RING);
        close(fd);
        return;
    }
    cached_ring *victim = nullptr;
    for (cached_ring &c : ring_cache) {
        if (c.ring && c.tid == id) { victim = &c; break; }
        if (!c.ring) { if (!victim || victim->ring) victim = &c; }
        else if (!victim || (victim->ring && c.lru < victim->lru)) victim = &c;
    }
    if (victim && victim->ring && victim->tid != id) {
        for (cached_ring &c : ring_cache) if (c.ring && gone(c.tid)) { victim = &c; break; }
    }
    close_ring_slot(*victim);
    *victim = { id, starttime, fd, ring, ++ring_lru_gen };
}
bool cache_take_ring(uint32_t id, uint64_t starttime, int &fd_out, perf_event_mmap_page *&ring_out, uint64_t &base_head_out)
{
    for (cached_ring &c : ring_cache) {
        if (!c.ring || c.tid != id) continue;
        cached_ring e = c;
        c = {};
        if (e.starttime == starttime && !testing("refuse") && !testing("full")) {
            const uint64_t bh = __atomic_load_n(&e.ring->data_head, __ATOMIC_ACQUIRE);
            __atomic_store_n(&e.ring->data_tail, bh, __ATOMIC_RELEASE);
            if (!ioctl(e.fd, PERF_EVENT_IOC_RESET, 0) && !ioctl(e.fd, PERF_EVENT_IOC_ENABLE, 0)) {
                fd_out = e.fd;
                ring_out = e.ring;
                base_head_out = bh;
                return true;
            }
        }
        munmap(e.ring, PAGE + RING);
        close(e.fd);
        return false;
    }
    return false;
}
void forget_samples(void)
{
    __atomic_store_n(&sample_hi, 0u, __ATOMIC_RELEASE);
    for (uint32_t &t : sample_tids) __atomic_store_n(&t, 0u, __ATOMIC_RELAXED);
    for (sampled &s : samples) {
        if (!s.ring) continue;
        const uint32_t id = s.tid;
        const uint64_t st = s.starttime;
        __atomic_store_n(&s.tid, 0u, __ATOMIC_RELAXED);
        perf_event_mmap_page *ring = s.ring;
        int fd = s.fd;
        s = {};
        cache_put_ring(id, st, fd, ring);
    }
    no_samples = 0;
    memset(naps, 0, sizeof naps);
}
/* what the kernel says about a sleeping thread; false: it runs (wchan == "0") or cannot be read */
struct kernel_place { char in[64]; int nr; uintptr_t sp, pc; };
bool kernel_place_of(uint32_t id, kernel_place &k, int task_dir = AT_FDCWD)
{
    char path[64], regs[256];
    if (task_dir == AT_FDCWD) snprintf(path, sizeof path, "/proc/self/task/%u/wchan", id);
    else snprintf(path, sizeof path, "%u/wchan", id);
    if (read_proc_at(task_dir, path, k.in, sizeof k.in) <= 0) return false;
    k.in[strcspn(k.in, "\n")] = 0;
    if (!k.in[0] || (k.in[0] == '0' && !k.in[1])) return false;   /* running: skip expensive /syscall read */
    if (task_dir == AT_FDCWD) snprintf(path, sizeof path, "/proc/self/task/%u/syscall", id);
    else snprintf(path, sizeof path, "%u/syscall", id);
    if (read_proc_at(task_dir, path, regs, sizeof regs) <= 0) return false;
    regs[strcspn(regs, "\n")] = 0;
    char *pc = strrchr(regs, ' ');
    if (!pc) return false;
    *pc = 0;
    const char *sp = strrchr(regs, ' ');
    k.nr = atoi(regs);
    k.sp = sp ? (uintptr_t)strtoull(sp, NULL, 16) : 0;
    k.pc = (uintptr_t)strtoull(pc + 1, NULL, 16);
    return true;
}
bool read_active_wait(uint32_t id, uintptr_t sp, uintptr_t &out_sp, uintptr_t &out_slot, uintptr_t &out_pc, bool &out_known, int *out_nr = nullptr)
{
    const active_wait &aw = active_waits[id % SLOTS];
    const uint32_t g = __atomic_load_n(&aw.gen, __ATOMIC_ACQUIRE);
    if ((g & 1u) || __atomic_load_n(&aw.tid, __ATOMIC_ACQUIRE) != id) return false;
    const uintptr_t aw_sp = __atomic_load_n(&aw.sp, __ATOMIC_RELAXED);
    const uintptr_t aw_slot = __atomic_load_n(&aw.slot, __ATOMIC_RELAXED);
    const uintptr_t aw_pc = __atomic_load_n(&aw.pc, __ATOMIC_RELAXED);
    const int aw_nr = __atomic_load_n(&aw.nr, __ATOMIC_RELAXED);
    const uint8_t aw_known = __atomic_load_n(&aw.known, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&aw.gen, __ATOMIC_RELAXED) != g || __atomic_load_n(&aw.tid, __ATOMIC_RELAXED) != id) return false;
    if (sp && (aw_sp < sp || aw_sp - sp >= 65536)) return false;
    out_sp = aw_sp; out_slot = aw_slot; out_pc = aw_pc; out_known = aw_known != 0;
    if (out_nr) *out_nr = aw_nr;
    return true;
}
bool is_return_address(uintptr_t a) { uint8_t b[7]; return tt_seh_safe_read(a - 7, b, 7) && tt::call_before(b + 7); }
/* the watcher: the threads that have used CPU time since the last look (`ran`), the busiest first, from then on until the frame is over */
void look_at_naps(const used *ran, unsigned n, uint64_t span, int task_dir)
{
    static uintptr_t stack[256];   /* bounded fallback window (2 KiB x64 / 1 KiB i386) avoids stale DLL_THREAD_ATTACH debris */
    for (napping &s : naps) {
        uint32_t id = s.tid;
        const used *cur = nullptr;
        if (!id) {
            const used *top = nullptr;
            for (const used *u = ran; u < ran + n; u++)
                if (u->ns && (!top || u->ns > top->ns) && u->tid != tid() &&
                    std::none_of(std::begin(naps), std::end(naps), [u](const napping &x) { return x.tid == u->tid; })) top = u;
            if (!top) break;
            id = top->tid;
            cur = top;
        } else {
            for (const used *u = ran; u < ran + n; u++) if (u->tid == id) { cur = u; break; }
            if (!cur && n < THREADS) continue;   /* exited thread: skip /proc reads */
        }
        /* CPU-hot thread (>= 75% of interval on CPU) is running, not sleeping: skip /proc reads */
        if (cur && span && cur->ns * 4 >= span * 3) {
            s.tid = id;
            s.looks++;
            continue;
        }
        kernel_place k;
        nap found = {}, *same = nullptr;
        uintptr_t aw_sp = 0, aw_slot = 0, aw_pc = 0;
        bool aw_known = false;
        int aw_nr = -1;
        bool aw_hit = read_active_wait(id, 0, aw_sp, aw_slot, aw_pc, aw_known, &aw_nr);
        bool asleep;
        if (aw_hit && aw_nr >= 0) {
            /* Thread is inside timed_wait syscall: wait info is already known, skip /proc/<tid>/wchan + /syscall */
            asleep = true;
            k.nr = aw_nr;
            k.sp = aw_sp;
            k.pc = aw_pc;
            strcpy(k.in, aw_nr == SYS_futex ? "futex_wait" : "timed_wait");
        } else {
            asleep = kernel_place_of(id, k, task_dir);
            if (asleep) {
                k.in[sizeof found.in - 1] = 0;
                aw_hit = read_active_wait(id, k.sp, aw_sp, aw_slot, aw_pc, aw_known);
            }
        }
        if (asleep) {
            if (aw_hit && aw_known) {
                found.slot = k.sp; found.nr = k.nr; strcpy(found.in, k.in);
                if (aw_pc >= 0x10000 && !tt_code_is_titania((void *)aw_pc)) {
                    if (const tt::module_loc m = tt::locate_module_by_addr((void *)aw_pc); m.found && !m.builtin) {
                        found.call_at = aw_pc;
                        found.slot = aw_slot ? aw_slot : aw_sp;
                    }
                }
            } else {
                const uintptr_t scan_sp = aw_hit ? aw_sp : k.sp;
                for (nap &x : s.at) {   /* (the walk is needed once for a place) */
                    uintptr_t now_there = 0;
                    if (x.n && x.nr == k.nr && (!strcmp(x.in, k.in) || k.nr == SYS_futex) &&
                        (x.call_at ? x.slot >= scan_sp && x.slot < scan_sp + sizeof stack && tt_seh_safe_read(x.slot, &now_there, sizeof now_there) && now_there == x.call_at : x.slot == scan_sp)) {
                        same = &x;
                        break;
                    }
                }
                if (!same) {
                    found.slot = scan_sp; found.nr = k.nr; strcpy(found.in, k.in);
                    size_t have = 0;   /* (a page at a time: the stack may end before) */
                    for (size_t part; have < sizeof stack; have += part) {
                        part = std::min(sizeof stack - have, PAGE - (scan_sp + have) % PAGE);
                        if (!tt_seh_safe_read(scan_sp + have, (char *)stack + have, part)) break;
                    }
                    const size_t words = have / sizeof *stack;
                    for (size_t i = 0; i < words; i++) {
                        if (stack[i] < 0x10000 || tt_code_is_titania((void *)stack[i])) continue;
                        if (const tt::module_loc m = tt::locate_module_by_addr((void *)stack[i]); !m.found || m.builtin || !is_return_address(stack[i])) continue;
                        found.call_at = stack[i]; found.slot = scan_sp + i * sizeof *stack;
                        break;
                    }
                }
            }
        }
        s.tid = id;
        s.looks++;
        s.asleep += asleep;
        if (asleep) {
            if (!same) {
                /* Deduplicate & merge by (nr, in, call_at) across varying stack depths */
                for (nap &x : s.at)
                    if (x.n && x.nr == found.nr && (!strcmp(x.in, found.in) || found.nr == SYS_futex) && x.call_at == found.call_at) {
                        x.slot = found.slot;
                        same = &x;
                        break;
                    }
                if (!same)
                    for (nap &x : s.at) if (!x.n) { x = found; same = &x; break; }
            }
            if (same) same->n++;
        }
    }
}
/* " (asleep at 19 of 23 looks: futex_do_wait (system call 202), perhaps game.exe+0x5a58 18 x, ...)" */
int put_naps(char *out, size_t size, napping &s)
{
    std::sort(std::begin(s.at), std::end(s.at), [](const nap &x, const nap &y) { return x.n > y.n; });
    size_t n = 0;
    append(out, size, n, " (asleep at %u of %u looks", s.asleep, s.looks);
    const char *sep = ": ";
    for (size_t i = 0; i < 3 && s.at[i].n; i++) {
        const nap &x = s.at[i];
        char at[96] = "";
        if (x.call_at) tt_code_name((void *)x.call_at, at, sizeof at);
        append(out, size, n, "%s%s (system call %d)%s%s %u x", sep, x.in, x.nr, at[0] ? ", perhaps " : "", at, x.n);
        sep = ", ";
    }
    append(out, size, n, ")");
    return (int)std::min(n, size - 1);
}
/* the page faults of a thread so far: of memory, and from the disk. false: it has ended */
bool page_faults(uint32_t id, uint64_t (&n)[2], int task_dir = AT_FDCWD, uint64_t *starttime_out = nullptr)
{
    char path[48], text[512];
    if (task_dir == AT_FDCWD) snprintf(path, sizeof path, "/proc/self/task/%u/stat", id);
    else snprintf(path, sizeof path, "%u/stat", id);
    if (read_proc_at(task_dir, path, text, sizeof text) <= 0) return false;
    const char *after = strrchr(text, ')');   /* (its name may have spaces) */
    unsigned long long minor = 0, major = 0, start = 0;
    const int got = after ? sscanf(after, ") %*c %*d %*d %*d %*d %*d %*u %llu %*u %llu %*u %*u %*u %*d %*d %*d %*d %*d %*d %llu", &minor, &major, &start) : 0;
    if (got < 2) return false;
    n[0] = minor; n[1] = major;
    if (starttime_out) *starttime_out = got >= 3 ? (uint64_t)start : 0;
    return true;
}
/* the watcher: a thread is looked at no longer, although the frame goes on */
void stop_sampling(sampled &s)
{
    uint64_t n[2];
    if (!s.ring || s.to || ioctl(s.fd, PERF_EVENT_IOC_DISABLE, 0)) return;
    const uint64_t t = now();
    const bool lives = page_faults(s.tid, n);
    for (int i = 0; i < 2; i++) s.faults[i] = lives ? n[i] - s.faults[i] : UINT64_MAX;
    s.to = t;
}
/* samples each thread that was on the CPU in the time since the last look, the busiest first: who holds the frame up is not known
 * before its end, and can change in it */
used seen[THREADS];
unsigned n_seen;
uint64_t seen_at;
bool library(uintptr_t a, dl_find_object *lib);
void sample_busy(void)
{
    static used all[THREADS], busy[THREADS];
    for (sampled &s : samples) {
        s.block = 0;
        if (!s.ring || s.to) continue;
        struct { perf_event_header h; uint64_t pc; } e = {};
        const uint64_t head = __atomic_load_n(&s.ring->data_head, __ATOMIC_ACQUIRE);
        const uint64_t avail = head >= s.base_head ? head - s.base_head : 0;
        if (head != s.head && avail >= sizeof e && avail <= RING)
            ring_copy((const char *)s.ring + PAGE, head - sizeof e, &e, sizeof e);
        s.head = head;
        dl_find_object lib;
        const uintptr_t pc = (uintptr_t)e.pc;
        if (e.h.type == PERF_RECORD_SAMPLE && e.h.size == sizeof e && !tt_code_is_titania((void *)pc) && !tt::locate_module_by_addr((void *)pc).found && !library(pc, &lib)) s.block = pc / 0x200;
    }
    for (sampled &s : samples) {
        if (!s.ring || s.to) continue;
        const bool together = s.block && std::any_of(std::begin(samples), std::end(samples), [&s](const sampled &x) { return &x != &s && x.block == s.block; });
        const raiser &x = raisers[s.tid % SLOTS];
        const int *at = __atomic_load_n(&x.depth, __ATOMIC_RELAXED);
        int depth = 0;
        if (__atomic_load_n(&x.tid, __ATOMIC_ACQUIRE) != s.tid || !tt_seh_safe_read((uintptr_t)at, &depth, sizeof depth)) depth = 0;   /* (it may have ended) */
        s.looks++;
        s.handling += depth > 0;
        s.together += together;
    }
    const uint64_t t = now(), span = t - seen_at;
    DIR *task_d = opendir("/proc/self/task");
    const int task_dir = task_d ? dirfd(task_d) : AT_FDCWD;
    const unsigned n = read_clocks_from(task_d, all);
    memcpy(busy, all, n * sizeof *all);
    since(busy, n, seen, n_seen);
    look_at_naps(busy, n, span, task_dir);
    for (sampled &s : samples) {
        if (s.ring) continue;
        used *top = nullptr;
        for (used *u = busy; u < busy + n; u++)
            if (u->ns * 20 >= span && (!top || u->ns > top->ns) && u->tid != tid() &&
                std::none_of(std::begin(samples), std::end(samples), [u](const sampled &x) { return x.tid == u->tid; })) top = u;
        if (!top) break;
        const uint32_t pub_tid = top->tid;
        top->ns = 0;
        sampled fresh = {};
        fresh.fd = -1;
        if (!page_faults(pub_tid, fresh.faults, task_dir, &fresh.starttime)) {
            for (cached_ring &c : ring_cache) if (c.ring && c.tid == pub_tid) { close_ring_slot(c); break; }
            continue;
        }
        if (cache_take_ring(pub_tid, fresh.starttime, fresh.fd, fresh.ring, fresh.base_head)) {
            fresh.head = fresh.base_head;
            fresh.from = now();
        } else {
            fresh.fd = open_samples(pub_tid, false);
            void *ring = fresh.fd < 0 ? MAP_FAILED : mmap(NULL, PAGE + RING, PROT_READ | PROT_WRITE, MAP_SHARED, fresh.fd, 0);
            const int error = errno;
            if (ring == MAP_FAILED) {
                if (fresh.fd >= 0) close(fresh.fd);
                if (error != ESRCH) no_samples = error;   /* (else it has ended) */
                continue;
            }
            fresh.ring = (perf_event_mmap_page *)ring;
            fresh.from = now();
        }
        fresh.tid = 0;
        s = fresh;
        __atomic_store_n(&s.tid, pub_tid, __ATOMIC_RELEASE);
        const uint32_t idx = (uint32_t)(&s - samples);
        __atomic_store_n(&sample_tids[idx], pub_tid, __ATOMIC_RELEASE);
        if (idx + 1u > sample_hi) __atomic_store_n(&sample_hi, idx + 1u, __ATOMIC_RELEASE);
    }
    if (task_d) closedir(task_d);
    memcpy(seen, all, n * sizeof *all);
    n_seen = n;
    seen_at = t;
}
/* The present that runs (one at a time: a second thread's is not watched), and what one that takes LONG_WAIT or more waits for:
 * the kernel's function, the library that called it (the program counter: that is sure), and the libraries that called, from the
 * return addresses on its stack: each once, at its innermost place, up to the present itself. Those are "perhaps": what a call
 * that is over left there looks the same, also right above the stack pointer. A layer, the driver and the kernel are told apart
 * that way. */
struct { uint32_t tid; uintptr_t frame, again; uint64_t from; } presenting;   /* again: where its tt_sud_sp is */
struct { uint64_t from; char text[1152]; } stuck;   /* late_mu */
bool begin_present(uint64_t from, const void *frame)
{
    uint32_t none = 0;
    if (!__atomic_compare_exchange_n(&presenting.tid, &none, tid(), false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return false;
    __atomic_store_n(&presenting.frame, (uintptr_t)frame, __ATOMIC_RELAXED);
#ifdef __x86_64__
    __atomic_store_n(&presenting.again, (uintptr_t)&tt_sud_sp, __ATOMIC_RELAXED);
#endif
    __atomic_store_n(&presenting.from, from, __ATOMIC_RELEASE);
    return true;
}
void end_present(bool mine)
{
    if (!mine) return;
    __atomic_store_n(&presenting.from, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&presenting.tid, 0, __ATOMIC_RELEASE);
}
/* a thread that was terminated in its present does not end it. true: that was so */
bool end_for_dead(uint32_t id, uint64_t from)
{
    if (!tt_thread_tid_stopped((pid_t)id, false)) return false;
    if (__atomic_compare_exchange_n(&presenting.from, &from, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))   /* (else it did, and ended after that) */
        __atomic_store_n(&presenting.tid, 0, __ATOMIC_RELEASE);
    return true;
}
/* the host library at this address; its name, without the path. (Read with care: a dlclose on another thread frees both) */
bool library(uintptr_t a, dl_find_object *lib) { return !tt_code_is_titania((void *)a) && !_dl_find_object((void *)a, lib); }
const char *is_fd_path(const char *p)
{
    const char *num = nullptr;
    if (!strncmp(p, "/proc/self/fd/", 14)) num = p + 14;
    else if (!strncmp(p, "/dev/fd/", 8)) num = p + 8;
    else if (!strncmp(p, "/proc/", 6)) {
        const char *q = p + 6;
        while (*q >= '0' && *q <= '9') q++;
        if (q > p + 6 && !strncmp(q, "/fd/", 4)) num = q + 4;
    }
    if (!num || !*num) return nullptr;
    for (const char *q = num; *q; q++) if (*q < '0' || *q > '9') return nullptr;
    return num;
}
__attribute__((noinline)) bool resolve_map_path(const void *map_start, char (&out)[1024])
{
    if (!map_start) return false;
    tt::KeepErrno ke;
    int fd;
    do { fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    const uintptr_t addr = (uintptr_t)map_start;
    char chunk[512], line[1024];
    size_t llen = 0;
    bool overflow = false, found = false;
    auto check_line = [&]() -> bool {
        line[llen] = 0;
        char *end = nullptr;
        unsigned long long lo = strtoull(line, &end, 16);
        if (!end || *end != '-') return false;
        unsigned long long hi = strtoull(end + 1, &end, 16);
        if (addr < (uintptr_t)lo || addr >= (uintptr_t)hi) return false;
        const char *p = end;
        for (int field = 0; field < 4; field++) {
            while (*p == ' ' || *p == '\t') p++;
            while (*p && *p != ' ' && *p != '\t') p++;
        }
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '/') {
            snprintf(out, sizeof out, "%s", p);
            found = true;
        }
        return true;   /* stop scanning: VMA matched */
    };
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof chunk);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) {
            if (llen && !overflow) check_line();
            break;
        }
        for (ssize_t i = 0; i < r; i++) {
            if (chunk[i] == '\n') {
                bool done = !overflow && check_line();
                llen = 0; overflow = false;
                if (done) { close(fd); return found; }
            } else if (llen + 1 < sizeof line) {
                line[llen++] = chunk[i];
            } else {
                overflow = true;
            }
        }
    }
    close(fd);
    return found;
}
__attribute__((noinline)) const char *resolve_fd_library(const void *map_start, const char *fd_num, char (&path)[1024])
{
    tt::KeepErrno ke;
    char fd_copy[24];
    snprintf(fd_copy, sizeof fd_copy, "%s", fd_num);
    bool resolved = resolve_map_path(map_start, path);
    if (!resolved) {
        std::string link;
        if (tt_readlink_str(path, link)) {
            constexpr char del[] = " (deleted)";
            if (link.size() > sizeof del - 1 && !link.compare(link.size() - (sizeof del - 1), sizeof del - 1, del))
                link.resize(link.size() - (sizeof del - 1));
            size_t slash = link.rfind('/');
            const char *base = slash != std::string::npos ? link.c_str() + slash + 1 : link.c_str();
            if (!base[0]) { snprintf(path, sizeof path, "[fd %s]", fd_copy); return path; }
            if (!strcmp(base, "memfd:")) return "memfd";
            snprintf(path, sizeof path, "%s", base);
            return path;
        }
    }
    if (!resolved) {
        snprintf(path, sizeof path, "[fd %s]", fd_copy);
        return path;
    }
    constexpr char del[] = " (deleted)";
    size_t len = strlen(path);
    if (len > sizeof del - 1 && !strcmp(path + len - (sizeof del - 1), del)) path[len - (sizeof del - 1)] = 0;
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    if (!base[0]) { snprintf(path, sizeof path, "[fd %s]", fd_copy); return path; }
    if (!strcmp(base, "memfd:")) return "memfd";
    return base;
}
const char *library_name(const dl_find_object &lib, char (&path)[1024])
{
    uintptr_t at;
    if (!tt_seh_safe_read((uintptr_t)&lib.dlfo_link_map->l_name, &at, sizeof at) || !tt_seh_safe_cstr(at, path, sizeof path)) return "?";
    if (const char *fd_num = is_fd_path(path)) return resolve_fd_library(lib.dlfo_map_start, fd_num, path);
    constexpr char del[] = " (deleted)";
    size_t len = strlen(path);
    if (len > sizeof del - 1 && !strcmp(path + len - (sizeof del - 1), del)) path[len - (sizeof del - 1)] = 0;
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}
bool look(uint32_t id, uintptr_t frame, uintptr_t again, uint64_t from)   /* false: it did not sleep, look again */
{
    static uintptr_t stack[8192];
    char text[sizeof stuck.text];
    kernel_place k;
    const bool in_kernel = kernel_place_of(id, k);
    const double at = (double)(now() - from) / MS;
    if (!in_kernel) snprintf(text, sizeof text, "  %.1f ms into the present: running", at);
    else {
        const uintptr_t top = k.sp;
        uintptr_t ip = k.pc;
        size_t words = frame > top ? (frame - top) / sizeof *stack : 0;
        bool whole = words && words <= std::size(stack);   /* the list reaches the present */
        words = std::min(words, std::size(stack));
        if (words && !tt_seh_safe_read(top, stack, words * sizeof *stack)) { words = 0; whole = false; }
        int n = snprintf(text, sizeof text, "  %.1f ms into the present: %s (system call %d)", at, k.in, k.nr);
        const link_map *passed[16];
        unsigned have = 0, printed = 0;   /* (at most 80 bytes each) */
        dl_find_object lib;
        char file[1024];
        auto put = [&](const char *before, uintptr_t a) {
            n += snprintf(text + n, sizeof text - (size_t)n, "%s%.50s+%#lx", before, library_name(lib, file), (unsigned long)(a - (uintptr_t)lib.dlfo_map_start));
            passed[have++] = lib.dlfo_link_map;
            printed++;
        };
#ifdef __x86_64__
        if (uintptr_t sud; ip >= (uintptr_t)tt_sud_host_entry && ip < (uintptr_t)tt_sud_host_entry_end && tt_seh_safe_read(again, &sud, sizeof sud))
            tt_seh_safe_read(sud - sizeof ip, &ip, sizeof ip);
#else
        if (ip >= (uintptr_t)tt_sud32_host_entry && ip <= (uintptr_t)tt_sud32_host_after) {
            tt_seh_safe_read(top, &ip, sizeof ip);
        } else if (uint8_t after; library(ip, &lib) && !strncmp(library_name(lib, file), "linux-", 6) && tt_seh_safe_read(ip, &after, 1)) {
            const size_t caller = (size_t)tt::vsyscall_pushed(after);
            if (caller < words && is_return_address(stack[caller])) ip = stack[caller];
        }
#endif
        if (library(ip, &lib)) put(" from ", ip);
        else n += snprintf(text + n, sizeof text - (size_t)n, " from %s", tt_code_is_titania((void *)ip) ? "titania" : "?");
        for (size_t i = 0; i < words; i++) {
            if (!library(stack[i], &lib) || std::find(passed, passed + have, lib.dlfo_link_map) != passed + have || !is_return_address(stack[i])) continue;
            const char *name = library_name(lib, file);
            if (have < std::size(passed) && (!strncmp(name, "libc.so", 7) || !strncmp(name, "linux-", 6))) { passed[have++] = lib.dlfo_link_map; continue; }   /* (libc waits for others; the vDSO calls nothing) */
            if (printed == 12 || have == std::size(passed)) { whole = false; break; }
            put(", perhaps ", stack[i]);
        }
        snprintf(text + n, sizeof text - (size_t)n, ", %s", whole ? "titania" : "...");
    }
    if (__atomic_load_n(&presenting.from, __ATOMIC_ACQUIRE) == from) {   /* (else it is over: this was something else) */
        tt::SysvScopedLock l(late_mu);
        stuck.from = from;
        memcpy(stuck.text, text, sizeof text);
    }
    return in_kernel && strcmp(k.in, "0");
}
struct thr_row { uint32_t tid; bool has, measured; wait_info w; uint64_t cpu; napping naps; };
/* a frame's log lines and what the late part [frame, end) was spent on, offloaded to tt-frame-watch + tt-frame-lines so the present thread never blocks on /proc, thread names, or tt_log */
struct late_part {
    char line[1300], threads[1750], more[200], in[sizeof stuck.text], summary[1300];
    uint64_t frame, end, span, looked_from;
    uint32_t tid, zero_sleeps, looks, handling, together;   /* the busiest thread; 0: nobody computed */
    unsigned chained, all;
    thr_row rows[8];
    char name[160];
    int error;   /* why there are no samples, or 0 */
    bool usual, in_chain, sampled, gaps, has_late;   /* usual: the frame was not late; gaps: the kernel left samples out (its limit per second, a full ring) */
    uint64_t from, to, cpu, faults[2];   /* when it was looked at, and how long it was on the CPU in there; page faults: all but the disk's, the disk's; all ones: not known */
    std::vector<uintptr_t> pc;   /* one for each ms of that outside the kernel */
    uint64_t read[2];
    late_part *next;
};
/* Snapshot queue (present -> tt-frame-watch) and write queue (tt-frame-watch -> tt-frame-lines), oldest first (late_mu).
 * Bounded non-blocking drop-on-full write queue so a blocked log pipe never stalls presents or grows unboundedly */
constexpr size_t MAX_WRITE_QUEUE = 64;
late_part *to_snap, *to_snap_tail;
bool snap_busy;
late_part *to_write, *to_write_tail;
size_t to_write_n;
sem_t written;   /* posted for each */
void say_refused(void);
int put_name(char *out, size_t size, uint32_t id);
void format_threads(char *out, size_t size, late_part &b);
bool wait_of(uint32_t id, uint64_t from, uint64_t to, wait_info *out);
void copy_samples(const sampled &s, late_part &b)
{
    if (s.from >= b.end) return;   /* (found when it was over) */
    if (!tt_read_all_fd(s.fd, &b.cpu, sizeof b.cpu) || b.cpu < LEAST) return;
    b.from = s.from;
    b.to = s.to ? s.to : b.end;
    memcpy(b.faults, s.faults, sizeof b.faults);
    if (uint64_t n[2]; !s.to) {
        if (page_faults(s.tid, n)) for (int i = 0; i < 2; i++) b.faults[i] = n[i] - s.faults[i];
        else b.faults[0] = UINT64_MAX;
    }
    b.zero_sleeps = __atomic_load_n(&s.zero_sleeps, __ATOMIC_RELAXED);
    b.looks = s.looks;
    b.handling = s.handling;
    b.together = s.together;
    const char *data = (const char *)s.ring + PAGE;
    const uint64_t raw_head = __atomic_load_n(&s.ring->data_head, __ATOMIC_ACQUIRE);
    const uint64_t avail = raw_head >= s.base_head ? raw_head - s.base_head : 0;
    const uint64_t end = std::min<uint64_t>(avail, RING);
    struct { perf_event_header h; uint64_t pc; } e;
    b.pc.reserve(end / sizeof e);
    for (uint64_t at = 0; at + sizeof e <= end; at += e.h.size) {
        ring_copy(data, s.base_head + at, &e, sizeof e);
        if (e.h.size < sizeof e.h) break;
        if (e.h.type == PERF_RECORD_SAMPLE) b.pc.push_back((uintptr_t)e.pc);
        else b.gaps = true;
    }
    b.gaps |= avail + sizeof e > RING;
    b.sampled = true;
}
/* " (+0x3e0e600 40 %, +0x299800 12 %)": the three blocks of 512 bytes, about the size of a function, with the most of these `count` sorted
 * samples, as shares of `all`. */
unsigned percent_of(size_t part, size_t all) { return (unsigned)((part * 100 + all / 2) / all); }
void put_blocks(char *out, size_t size, size_t &n, const uintptr_t *pc, size_t count, uintptr_t start, size_t all)
{
    constexpr uintptr_t BLOCK = 0x200;
    struct place { uintptr_t at; size_t n; } top[4] = {};   /* (the last one is for the sort) */
    for (size_t k = 0; k < count;) {
        place p = { (pc[k] - start) & ~(BLOCK - 1), 0 };
        for (; k < count && pc[k] - start - p.at < BLOCK; k++) p.n++;
        top[3] = p;
        std::stable_sort(top, top + 4, [](const place &u, const place &v) { return u.n > v.n; });
    }
    const char *open = " (";
    for (size_t k = 0; k < 3 && percent_of(top[k].n, all) > 1; k++, open = ", ") append(out, size, n, "%s+%#lx %u %%", open, (unsigned long)top[k].at, percent_of(top[k].n, all));
    if (open[0] == ',') append(out, size, n, ")");
}
/* "code in no module: 97 % of it in one place (0x1faa8230404, 5 different addresses); in an exception, or gone from its handler by a
 * jump, at 14 of 19 looks; another thread in the same 512 bytes at 0 of 19 looks; private memory 0x1faa8230000, 64 KB, protection 0x40: 100 % (+0x400 97 %, +0x0 3 %)": the shares are of these samples. One place: 64 bytes, as a small loop has, waiting or computing;
 * the three allocations with the most of them are named */
void put_made(char *out, size_t size, const late_part &b, const std::vector<uintptr_t> &pc)
{
    struct memory { uintptr_t start, end; DWORD type, protect; size_t first, n; } m[16];
    size_t n = 0, have = 0, most = 0, at = 0;
    for (size_t i = 0, k = 0; k < pc.size(); k++) {
        while (pc[k] - pc[i] >= 64) i++;
        if (k - i + 1 > most) { most = k - i + 1; at = i; }
    }
    size_t different = 1;
    for (size_t k = at + 1; k < at + most; k++) different += pc[k] != pc[k - 1];
    append(out, size, n, "code in no module: %u %% of it in one place (%#lx, %zu different addresses)", percent_of(most, pc.size()), (unsigned long)pc[at], different);
    if (b.looks) append(out, size, n, "; in an exception, or gone from its handler by a jump, at %u of %u looks; another thread in the same 512 bytes at %u of %u looks",
                        b.handling, b.looks, b.together, b.looks);
    for (size_t i = 0; i < pc.size() && have < std::size(m);) {
        struct { void *base, *allocation; DWORD allocation_protect; SIZE_T size; DWORD state, protect, type; } q;   /* MEMORY_BASIC_INFORMATION */
        constexpr DWORD FREE = 0x10000;
        DWORD e;
        memory x = { pc[i] & ~(uintptr_t)(PAGE - 1), 0, 0, 0, i, 0 };
        if (tt_virtual_query((void *)pc[i], &q, sizeof q, &e) && q.state != FREE) {
            x.type = q.type; x.protect = q.protect;
            const void *const allocation = q.allocation;
            if (allocation) x.start = (uintptr_t)allocation;
            x.end = (uintptr_t)q.base + q.size;
            for (int k = 0; k < 256 && tt_virtual_query((void *)x.end, &q, sizeof q, &e) && q.state != FREE && q.allocation == allocation && q.size; k++) x.end += q.size;
        }
        x.end = std::max(x.end, pc[i] + 1);   /* (free again: each on its own) */
        i = (size_t)(std::lower_bound(pc.begin(), pc.end(), x.end) - pc.begin());
        x.n = i - x.first;
        m[have++] = x;
    }
    std::sort(m, m + have, [](const memory &x, const memory &y) { return x.n > y.n; });
    for (size_t i = 0; i < std::min<size_t>(have, 3); i++) {
        const memory &x = m[i];
        append(out, size, n, "; %s memory %#lx", !x.type ? "freed, or Titania's," : x.type == 0x20000 ? "private" : x.type == 0x1000000 ? "image" : "mapped", (unsigned long)x.start);
        if (x.type) append(out, size, n, ", %lu KB, protection %#x", (unsigned long)((x.end - x.start) >> 10), (unsigned)x.protect);
        append(out, size, n, ": %u %%", percent_of(x.n, pc.size()));
        put_blocks(out, size, n, pc.data() + x.first, x.n, x.start, pc.size());
    }
}
/* "82968 "Logic" from 14.1 to 60.1 ms into the frame of 60.1 ms (44.8 ms on the CPU) was in: game.exe 71 % (+0x3e0e600 40 %, ...), Titania 9 %
 * (tt_HeapAlloc 6 %), kernel 8 %; SleepEx(0) 0 x; the process read 12.3 MB, 8.1 MB from the disk". Of a program's module the
 * three blocks with the most samples are named; of Titania the functions; made: the samples in no module */
__attribute__((noinline)) void put_late_part(char *out, size_t size, late_part &b, std::vector<uintptr_t> &made)
{
    struct group { char name[64]; uintptr_t start; size_t first, n; } g[24];   /* first: of its samples */
    const size_t all = std::max<size_t>(b.pc.size(), (size_t)((b.cpu + MS / 2) / MS));
    size_t n = 0, groups = 0, others = 0;
    out[0] = 0;
    auto percent = [all](size_t part) { return percent_of(part, all); };
    if (b.tid && __atomic_load_n(&refused, __ATOMIC_RELAXED) <= 0) {
        append(out, size, n, "%s", b.name);
        if (!b.in_chain) append(out, size, n, " (not in the chain above)");
        if (!b.sampled && b.error) append(out, size, n, " computed most, but the kernel gave no samples of it: %s", strerror(b.error));
        else if (!b.sampled) append(out, size, n, " computed most, but there are too few samples of it");
    }
    if (b.sampled) {
        std::sort(b.pc.begin(), b.pc.end());
        for (size_t i = 0; i < b.pc.size();) {
            const uintptr_t pc = b.pc[i];
            uintptr_t end = pc + 1;
            group x = { "code in no module", 0, i, 0 };   /* (made at run time: by the program, or by Titania) */
            dl_find_object lib;
            char text[1024];
            if (tt_code_is_titania((void *)pc)) { strcpy(x.name, "Titania"); x.start = (uintptr_t)__executable_start; end = (uintptr_t)etext; }
            else if (const tt::module_loc m = tt::locate_module_by_addr((void *)pc); m.found) { snprintf(x.name, sizeof x.name, "%s%.50s", m.builtin ? "Titania's " : "", m.name); x.start = (uintptr_t)m.base; end = x.start + m.size; }
            else if (library(pc, &lib)) { snprintf(x.name, sizeof x.name, "%.50s", library_name(lib, text)); end = (uintptr_t)lib.dlfo_map_end; }
            else made.insert(made.end(), b.pc.begin() + (ptrdiff_t)i, std::upper_bound(b.pc.begin() + (ptrdiff_t)i, b.pc.end(), pc));
            const size_t to = std::max(i + 1, (size_t)(std::lower_bound(b.pc.begin(), b.pc.end(), end) - b.pc.begin()));
            x.n = to - i;
            i = to;
            group *same = x.start ? g + groups : std::find_if(g, g + groups, [&](const group &y) { return !strcmp(x.name, y.name); });
            if (same < g + groups) same->n += x.n;
            else if (groups < std::size(g) - 1) g[groups++] = x;
            else others += x.n;
        }
        if (all > b.pc.size()) {
            g[groups++] = { "kernel", 0, 0, all - b.pc.size() };
            if (b.gaps) strcpy(g[groups - 1].name, "kernel, or not sampled");
        }
        std::sort(g, g + groups, [](const group &x, const group &y) { return x.n > y.n; });
        append(out, size, n, " from %.1f to %.1f ms into the %sframe of %.1f ms (%.1f ms on the CPU) was in: ",
               (double)(b.from - b.frame) / MS, (double)(b.to - b.frame) / MS, b.usual ? "usual " : "", (double)(b.end - b.frame) / MS, (double)b.cpu / MS);
        const char *sep = "";
        for (size_t i = 0; i < groups; i++) {
            const group &x = g[i];
            if (i >= 8 || (i && !percent(x.n))) { others += x.n; continue; }
            append(out, size, n, "%s%s %u %%", sep, x.name, percent(x.n));
            sep = ", ";
            if (!x.start) continue;   /* (a driver's or the kernel's places say nothing without its file) */
            const uintptr_t *pc = b.pc.data() + x.first;
            const char *open = " (";
            tt::own_function f[3];
            const size_t functions = x.start == (uintptr_t)__executable_start ? tt::own_functions(pc, x.n, f, std::size(f)) : 0;
            for (size_t k = 0; k < functions && percent(f[k].count) > 1; k++, open = ", ") append(out, size, n, "%s%s %u %%", open, f[k].name, percent(f[k].count));
            if (!functions) put_blocks(out, size, n, pc, x.n, x.start, all);
            if (open[0] == ',') append(out, size, n, ")");
        }
        if (percent(others)) append(out, size, n, "%sothers %u %%", sep, percent(others));
        if (b.faults[0] != UINT64_MAX) append(out, size, n, "; %llu page faults + %llu from the disk", (unsigned long long)b.faults[0], (unsigned long long)b.faults[1]);
        append(out, size, n, "; SleepEx(0) %u x", b.zero_sleeps);
    }
    if (b.read[0] + b.read[1] >= SOME) append(out, size, n, "%sthe process read %.1f MB, %.1f MB from the disk", n ? "; " : "", (double)b.read[0] / 1e6, (double)b.read[1] / 1e6);
}
/* all there are; when it returns, no other thread is in the middle of one either */
void write_late_parts(void)
{
    static pthread_mutex_t writing = PTHREAD_MUTEX_INITIALIZER;
    tt::SysvScopedLock l(writing);
    for (;;) {
        late_part *b;
        {
            tt::SysvScopedLock k(late_mu);
            if (!(b = to_write)) return;
            to_write = b->next;
            if (!to_write) to_write_tail = nullptr;
            to_write_n--;
        }
        if (b->line[0]) {
            format_threads(b->threads, sizeof b->threads, *b);
            if (b->tid) put_name(b->name, sizeof b->name, b->tid);
            tt_log("%s", b->line);
            tt_log("  in that frame: %s%s\n", b->threads, b->more);
            if (b->in[0]) tt_log("%s\n", b->in);
            say_refused();
            if (b->has_late) {
                char line[1000];
                std::vector<uintptr_t> made;
                if (testing("slow")) usleep(300000);
                put_late_part(line, sizeof line, *b, made);
                if (line[0]) tt_log("  %s\n", line);
                if (made.size() >= LEAST / MS) { put_made(line, sizeof line, *b, made); tt_log("  %s\n", line); }
            }
        }
        if (b->summary[0]) tt_log("%s\n", b->summary);
        delete b;
    }
}
void *write_lines_later(void *)
{
    /* asks for the right to sample; not the watcher, because the first one of a system waits for all CPUs, several ms and more under
     * load. It stays open, so that no other one does */
    __atomic_store_n(&refused, open_samples(0, true) < 0 ? errno : 0, __ATOMIC_RELEASE);
    for (;;) {
        while (sem_wait(&written) && errno == EINTR) {}
        write_late_parts();
    }
    return nullptr;
}
void snap_late_part(late_part &b)
{
    if (!b.line[0] || late.frame != b.frame) return;
    unsigned n = read_clocks(at_end);
    b.span = now() - late.at;
    b.looked_from = late.at;
    read_bytes(b.read);
    for (int i = 0; i < 2; i++) b.read[i] -= std::min(b.read[i], late.read[i]);
    since(at_end, n, late.t, late.n);
    used top[3] = {};
    for (unsigned i = 0; i < n; i++) {
        used &u = at_end[i];
        bool listed = false;
        for (unsigned k = 0; k < b.chained; k++)
            if (b.rows[k].tid == u.tid) { b.rows[k].cpu = u.ns; b.rows[k].measured = listed = true; }
        if (listed || u.ns * 10 < b.span) continue;
        for (used &x : top) if (u.ns > x.ns) std::swap(x, u);
    }
    for (const used &x : top)
        if (x.tid && b.all < std::size(b.rows)) {
            thr_row &r = b.rows[b.all++];
            r.tid = x.tid; r.cpu = x.ns; r.measured = true;
            r.has = wait_of(x.tid, b.frame, b.end, &r.w);
        }
    for (unsigned i = 0; i < b.all; i++)
        for (const napping &x : naps) if (x.tid == b.rows[i].tid) { b.rows[i].naps = x; break; }
    /* the one of the chain that computed, unless that was nothing to speak of: then the busiest of all */
    unsigned most = 0;
    for (unsigned i = 0; i < b.all; i++)
        if (b.rows[i].cpu > b.rows[most].cpu && (i < b.chained || b.rows[most].cpu * 4 < b.span)) most = i;
    if (b.all && b.rows[most].cpu >= LEAST) {
        b.tid = b.rows[most].tid;
        b.in_chain = most < b.chained;
        b.error = no_samples;
        for (const sampled &s : samples) if (s.ring && s.tid == b.tid) { b.error = 0; copy_samples(s, b); break; }
    }
    b.has_late = b.tid || b.read[0] + b.read[1] >= SOME;
}
void drain_snap(void)
{
    for (;;) {
        late_part *b;
        {
            tt::SysvScopedLock l(late_mu);
            if (!(b = to_snap)) {
                if (snap_busy) {
                    snap_busy = false;
                    pthread_cond_broadcast(&snap_done_cv);
                }
                return;
            }
            to_snap = b->next;
            if (!to_snap) to_snap_tail = nullptr;
            b->next = nullptr;
            snap_busy = true;
        }
        snap_late_part(*b);
        bool queued = false;
        {
            tt::SysvScopedLock l(late_mu);
            const size_t limit = MAX_WRITE_QUEUE + (b->summary[0] ? 8 : 0);
            if (to_write_n < limit) {
                if (to_write_tail) to_write_tail->next = b;
                else to_write = b;
                to_write_tail = b;
                to_write_n++;
                queued = true;
            }
            if (!to_snap) {
                snap_busy = false;
                pthread_cond_broadcast(&snap_done_cv);
            }
        }
        if (!queued) delete b;
        else sem_post(&written);
    }
}
void *watch(void *)
{
    constexpr uint64_t IDLE_POLL = 12 * MS, FAST_SAMPLE_WINDOW = 250 * MS, LONG_SAMPLE_STEP = 20 * MS;
    uint64_t looked = 0, look_again = 0;
    const uint64_t period = testing("usual") ? 100 * MS : PERIOD;
    const uint64_t handoff_max = testing("handoff") ? 300 * MS : PERIOD;
    for (;;) {
        drain_snap();
        uint64_t t = now(), next = t + IDLE_POLL, frame = 0;
        if (uint64_t p = __atomic_load_n(&presenting.from, __ATOMIC_ACQUIRE)) {
            const uint32_t id = __atomic_load_n(&presenting.tid, __ATOMIC_RELAXED);
            if (p + LONG_WAIT > t) next = std::min(next, p + LONG_WAIT);
            else if (end_for_dead(id, p) || p == looked) {}
            else if (look(id, __atomic_load_n(&presenting.frame, __ATOMIC_RELAXED), __atomic_load_n(&presenting.again, __ATOMIC_RELAXED), p)) looked = p;
            else next = std::min(next, t + MS);
        }
        bool over = true, pending_line = false, is_usual = false;   /* the late frame, and what is written about it */
        {
            tt::SysvScopedLock l(mu);
            for (chain &c : chains) {
                if (!c.key && c.last && !c.line_from && t > c.last && t - c.last >= handoff_max)
                    retire_chain(c);
                if (late.frame && c.line_from == late.frame) { over = false; pending_line = true; }
                if (late.frame && c.key && c.last == late.frame) over = false;
            }
            for (chain &c : chains) {
                if (!c.key || c.frames < WARM_UP || c.watched == c.last) continue;
                const uint64_t usual = median(c.usual, c.frames) * 1000;
                uint64_t due = c.last + std::min(std::max(LATE_MIN, usual * 3 / 2), ALWAYS);
                if (!late.frame && t >= c.usual_at + period) {   /* one frame of each period from its start on, late or not: what does a program do that is slow all the time? */
                    if (t < c.last + 2 * MS) { due = t; c.usual_frame = c.last; c.usual_at = t - period * 9 / 10; }   /* (if it is not a usual one: again after a tenth of that) */
                    else next = std::min(next, std::max(t + MS, c.last + usual));
                }
                if (due > t) { next = std::min(next, due); continue; }
                if (pending_line) { next = std::min(next, t + MS); continue; }
                c.watched = c.last;
                if (c.last != late.frame) { frame = c.last; is_usual = (c.usual_frame == c.last); }   /* (else another swapchain of the same presents) */
            }
        }
        drain_snap();   /* flush any frame pushed right before c.line_from was cleared, before touching late/samples */
        if (frame) {
            forget_samples();
            const bool can_sample = __atomic_load_n(&refused, __ATOMIC_ACQUIRE) == 0;
            __atomic_store_n(&tt_frame_late_active, can_sample ? 1 : 0, __ATOMIC_RELAXED);
            __atomic_store_n(&late_hitch_active, can_sample && !is_usual, __ATOMIC_RELAXED);
            uint64_t read[2];
            n_seen = read_clocks(seen);
            seen_at = now();
            read_bytes(read);
            look_again = can_sample ? seen_at + MS : 0;   /* (who is busy now, not who was in the frame so far) */
            memcpy(late.t, seen, n_seen * sizeof *seen);
            memcpy(late.read, read, sizeof read);
            late.n = n_seen;
            late.at = seen_at;
            late.frame = frame;
        } else {
            if (over) {
                __atomic_store_n(&tt_frame_late_active, 0, __ATOMIC_RELAXED);
                __atomic_store_n(&late_hitch_active, false, __ATOMIC_RELAXED);
                if (late.frame) forget_samples();
                late.frame = 0;
                look_again = 0;
            } else if (look_again && t >= late.at + SAMPLE_FOR) {
                __atomic_store_n(&tt_frame_late_active, 0, __ATOMIC_RELAXED);
                __atomic_store_n(&late_hitch_active, false, __ATOMIC_RELAXED);
                for (sampled &s : samples) stop_sampling(s);
                look_again = 0;
            } else if (look_again && t >= look_again) {
                if (t - late.at >= LATE_MIN) __atomic_store_n(&late_hitch_active, true, __ATOMIC_RELAXED);
                sample_busy();
                const uint64_t done = now();
                const uint64_t step = done - late.at >= FAST_SAMPLE_WINDOW ? LONG_SAMPLE_STEP : LATE_MIN;
                look_again = std::min(done + step, late.at + SAMPLE_FOR);
            }
            if (look_again) next = std::min(next, look_again);
            tt::SysvScopedLock l(late_mu);
            if (!to_snap) {
                timespec ts = { (time_t)(next / 1000000000ull), (long)(next % 1000000000ull) };
                pthread_cond_clockwait(&watch_cv, &late_mu, CLOCK_MONOTONIC, &ts);
            }
        }
    }
    return nullptr;
}
bool watch_started, lines_started;
void start_watch(void)
{
    static pthread_mutex_t start_mu = PTHREAD_MUTEX_INITIALIZER;
    static pthread_once_t sem_once = PTHREAD_ONCE_INIT;
    pthread_once(&sem_once, [] { sem_init(&written, 0, 0); });
    tt::SysvScopedLock l(start_mu);
    if (__atomic_load_n(&watch_started, __ATOMIC_RELAXED) && __atomic_load_n(&lines_started, __ATOMIC_RELAXED)) return;
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 128 << 10);
    /* (names of their own: they would have the presenting thread's, and may be among the busiest) */
    if (!__atomic_load_n(&watch_started, __ATOMIC_RELAXED)) {
        static bool failed_once;
        bool sim_fail = testing("fail_start") && !failed_once;
        if (sim_fail) failed_once = true;
        if (!sim_fail && !pthread_create(&t, &a, watch, nullptr)) {
            pthread_setname_np(t, "tt-frame-watch");
            __atomic_store_n(&watch_started, true, __ATOMIC_RELEASE);
        }
    }
    if (!__atomic_load_n(&lines_started, __ATOMIC_RELAXED)) {
        if (!pthread_create(&t, &a, write_lines_later, nullptr)) {
            pthread_setname_np(t, "tt-frame-lines");
            __atomic_store_n(&lines_started, true, __ATOMIC_RELEASE);
        }
    }
    pthread_attr_destroy(&a);
}
/* the longest one that ended in [from, to]. Only its part in there counts, and is what *out has: before that it held nobody up */
bool wait_of(uint32_t id, uint64_t from, uint64_t to, wait_info *out)
{
    bool has = false;
    for (const waited &w : waits[id % SLOTS]) {
        if (__atomic_load_n(&w.tid, __ATOMIC_ACQUIRE) != id) continue;
        wait_info v = w;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&w.tid, __ATOMIC_RELAXED) != id || w.to != v.to || v.to > to) continue;
        v.from = std::max(v.from, from);
        if (v.to < v.from + LONG_WAIT || (has && v.to - v.from <= out->to - out->from)) continue;
        *out = v;
        has = true;
    }
    return has;
}
bool gone(uint32_t id) { tt::KeepErrno ke; return syscall(SYS_tgkill, getpid(), id, 0) == -1 && errno == ESRCH; }
/* `5 "Render thread"`: the name the program gave it (read internally without TEB/handles), or Linux's */
int put_name(char *out, size_t size, uint32_t id)
{
    char name[64] = "";
    if (tt::Ref o(tt_thread_object_by_id((DWORD)id)); o && o->u.thread.t) {
        WCHAR sbuf[64];
        size_t wlen = tt_thread_copy_description(o->u.thread.t, sbuf, std::size(sbuf));
        const WCHAR *wsrc = sbuf;
        WCHAR *dyn = nullptr;
        if (wlen > std::size(sbuf)) {
            for (size_t cap = wlen;;) {
                free(dyn);
                dyn = (WCHAR *)malloc(cap * sizeof(WCHAR));
                if (!dyn) { wlen = 0; break; }
                size_t got = tt_thread_copy_description(o->u.thread.t, dyn, cap);
                if (got <= cap) { wlen = got; wsrc = dyn; break; }
                cap = got;
            }
        }
        size_t zlen = 0;
        while (zlen < wlen && zlen < sizeof name && wsrc[zlen]) zlen++;
        if (zlen && zlen < wlen && wsrc[zlen - 1] >= 0xD800 && wsrc[zlen - 1] <= 0xDBFF &&
            wsrc[zlen] >= 0xDC00 && wsrc[zlen] <= 0xDFFF) zlen++;
        if (zlen) snprintf(name, sizeof name, "%s", tt_u16_to_utf8(wsrc, zlen).c_str());
        free(dyn);
    }
    if (!name[0]) {
        char path[48];
        snprintf(path, sizeof path, "/proc/self/task/%u/comm", id);
        read_proc_at(AT_FDCWD, path, name, sizeof name);
    }
    for (char *p = name; *p; p++) if ((unsigned char)*p < ' ' || *p == '"') *p = p[1] ? ' ' : 0;
    name[strlen(name) - tt_mb_tail(65001, name, strlen(name))] = 0;   /* (cut within a character; behind Linux's name was a line feed) */
    return snprintf(out, size, "%u \"%s\"", id, name);
}
int put_wait(char *out, size_t size, const wait_info &w)
{
    char at[96] = "";
    if (w.at) tt_code_name(w.at, at, sizeof at);
    return snprintf(out, size, "waited %.1f ms for %s%s%s%s", (double)(w.to - w.from) / MS, w.what, w.limit ? " until its time limit" : "", at[0] ? " at " : "", at);
}
/* Format the wait chain, CPU usage, and naps captured for a frame (runs off the presenting thread on tt-frame-lines) */
void format_threads(char *out, size_t size, late_part &b)
{
    /* what is kept free for an entry. Bug: 200, and with thread IDs of 7 digits it wrote behind the end */
    constexpr size_t ENTRY = 256, NAME = 63;   /* the longest name of a thread and of a module */
    static_assert(sizeof ", woken by 4194304 \"\", which waited 1000000.0 ms for one of several objects until its time limit at +0x12345678" + 2 * NAME <= ENTRY &&
                  sizeof ", 4194304 \"\" 1000000.0 ms (waited 1000000.0 ms for one of several objects until its time limit at +0x12345678)" + 2 * NAME <= ENTRY);
    size_t n = 0;
    out[0] = 0;
    auto room = [&] { return n + ENTRY < size; };
    for (unsigned i = 0; i < b.chained && room(); i++) {
        const thr_row &r = b.rows[i];
        n += (size_t)snprintf(out + n, size - n, i ? ", woken by " : "thread ");
        n += (size_t)put_name(out + n, size - n, r.tid);
        n += (size_t)snprintf(out + n, size - n, i && r.has ? ", which " : " ");
        n += r.has ? (size_t)put_wait(out + n, size - n, r.w) : (size_t)snprintf(out + n, size - n, "without a long wait");
    }
    if (!b.span) return;
    n += (size_t)snprintf(out + n, size - n, "; on the CPU in the last %.1f ms:", (double)b.span / MS);
    for (unsigned i = 0; i < b.all && room(); i++) {
        thr_row &r = b.rows[i];
        if (std::any_of(b.rows, b.rows + i, [&](const thr_row &x) { return x.tid == r.tid; })) continue;   /* (the chain came back to it) */
        n += (size_t)snprintf(out + n, size - n, i ? ", " : " ");
        n += (size_t)put_name(out + n, size - n, r.tid);
        if (r.measured) n += (size_t)snprintf(out + n, size - n, " %.1f ms", (double)r.cpu / MS);
        else n += (size_t)snprintf(out + n, size - n, gone(r.tid) ? " (ended)" : " not measured");   /* (behind the THREADS that are read) */
        if (i >= b.chained && r.has) {
            n += (size_t)snprintf(out + n, size - n, " (");
            n += (size_t)put_wait(out + n, size - n, r.w);
            n += (size_t)snprintf(out + n, size - n, ")");
        }
        /* neither the CPU nor the wait that is shown (for half of it) accounts for it: where it was asleep (the last of an entry: longer than ENTRY, and cut at the end) */
        const uint64_t shown = r.cpu + (r.has ? r.w.to - std::min(r.w.to, std::max(r.w.from, b.looked_from)) : 0);
        if (r.naps.asleep && shown + std::max(LONG_WAIT, r.has ? b.span / 2 : 0) <= b.span) n += (size_t)put_naps(out + n, size - n, r.naps);
    }
}

/* once: there will be no such lines, and what can be done about it */
void say_refused(void)
{
    static bool said;
    const int e = __atomic_load_n(&refused, __ATOMIC_RELAXED);
    if (e <= 0 || __atomic_exchange_n(&said, true, __ATOMIC_RELAXED)) return;
    int level = 0;
    char buf[32];
    if (read_proc_at(AT_FDCWD, "/proc/sys/kernel/perf_event_paranoid", buf, sizeof buf) > 0) level = atoi(buf);
    char why[160];
    if (level > 2) snprintf(why, sizeof why, "kernel.perf_event_paranoid is %d; \"sudo sysctl kernel.perf_event_paranoid=2\" allows it until the PC is restarted", level);
    else strcpy(why, "a sandbox or container forbids it, or this kernel is built without it");
    tt_log("  where a busy thread was is not known: the kernel refuses perf_event_open (%s): %s\n", strerror(e), why);
}

/* the present that began at `from` and returned at t ended a frame of this swapchain; vk: the caller of the Vulkan one.
 * true: there are lines to write */
bool presented(uint64_t key, uint64_t from, uint64_t t, const void *vk)
{
    uint32_t who = tid();
    presents = true;
    rusage ru, all;
    getrusage(RUSAGE_THREAD, &ru);
    getrusage(RUSAGE_SELF, &all);
    const uint32_t cg = __atomic_load_n(&chain_gen, __ATOMIC_ACQUIRE);
    bool known = false;
    if (cg == known_chain_gen) {
        for (uint64_t k : known_chain_keys) if (k && k == key) { known = true; break; }
    } else {
        memset(known_chain_keys, 0, sizeof known_chain_keys);
        known_chain_gen = cg;
    }
    HWND hwnd = NULL;
    char caller[96] = "";
    if (__builtin_expect(!__atomic_load_n(&watch_started, __ATOMIC_ACQUIRE) || !__atomic_load_n(&lines_started, __ATOMIC_ACQUIRE), 0))
        start_watch();
    auto resolve_new = [&] {
        if (vk) {   /* (both take locks of their own) */
            hwnd = tt_vk_swapchain_window((VkSwapchainKHR)key);
            tt_code_name(vk, caller, sizeof caller);
        }
    };
    if (!known) resolve_new();
    auto cpu = [](const rusage &a, const rusage &b) {
        auto ms = [](const timeval &x, const timeval &y) { return (double)(x.tv_sec - y.tv_sec) * 1000 + (double)(x.tv_usec - y.tv_usec) / 1000; };
        return ms(a.ru_utime, b.ru_utime) + ms(a.ru_stime, b.ru_stime);
    };
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 1) resolve_new();
        tt::SysvScopedLock l(mu);
        chain *found = find(key);
        if (!found && known && pass == 0) continue;
        const bool d3d = !strncasecmp(caller, "d3d", 3);   /* d3d9.dll, d3d11.dll, d3d12core.dll, ... */
        chain &c = found ? *found : claim(key, !vk ? "OpenGL" : d3d ? "Direct3D" : "Vulkan", d3d, hwnd, t);
        const unsigned idx = (unsigned)(&c - chains);
        if (uint64_t len = t > c.last ? t - c.last : 0) {
            __atomic_store_n(&chain_hots[idx].last, t, __ATOMIC_RELEASE);
            drain_pend(c);
            add(c, TT_FRAME_PRESENT, from, t, who);
            const bool whole = c.usual_frame == c.last;
            const uint64_t usual = c.frames >= WARM_UP && (len >= HITCH_MIN || whole) ? median(c.usual, c.frames) * 1000 : 0;
            const double all_cpu = cpu(all, c.all);
            const bool hitch = usual && len >= HITCH_MIN && (len * 2 > usual * 5 || len >= ALWAYS), sample = !hitch && usual && whole && len * 2 <= usual * 3 && usual * 2 <= len * 3;
            if (hitch) {
                c.hitches++;
                c.hitch_ns += len;
                for (int i = 0; i < TT_FRAME_CAUSES; i++) {
                    const spent &a = c.frame[i];
                    spent &b = c.hitch[i];
                    b.here += a.here; b.others += a.others; b.n += a.n;
                    if (a.longest > b.longest) { b.longest = a.longest; b.tid = a.tid; }
                }
            }
            if (sample) c.usual_at = t;
            if (hitch || sample) {
                if (sample || c.hitches <= LINES || (c.lines < MOST_LINES && (len >= ALWAYS || len > c.hitch_longest))) {
                    c.lines += hitch;
                    char causes[900], thread[160], where[48];
                    put_causes(causes, sizeof causes, c.frame, len, c.d3d);
                    thread[0] = 0;
                    if (c.tid == who)
                        snprintf(thread, sizeof thread, "; this thread: %.1f ms on the CPU, %ld page faults + %ld from the disk, preempted %ld x",
                                 cpu(ru, c.ru), ru.ru_minflt - c.ru.ru_minflt, ru.ru_majflt - c.ru.ru_majflt, ru.ru_nivcsw - c.ru.ru_nivcsw);
                    snprintf(c.line, sizeof c.line, "%s: %.1f ms, usually %.1f ms (%s): %s%s; all threads: %.1f ms on the CPU, %ld page faults + %ld from the disk\n",
                             hitch ? "frame hitch" : "usual frame", (double)len / MS, (double)usual / MS, shown(c, where), causes, thread,
                             all_cpu, all.ru_minflt - c.all.ru_minflt, all.ru_majflt - c.all.ru_majflt);
                    int n = snprintf(c.more, sizeof c.more, "; all threads: %.1f ms, usually %.1f ms per frame", all_cpu, (double)median(c.usual_cpu, c.frames) / 1000);
                    put_calls(c.more + n, sizeof c.more - (size_t)n, c.frame_calls);
                    c.line_from = c.last;
                    c.line_usual = sample;
                }
                if (hitch && len > c.hitch_longest) c.hitch_longest = len;
            }
            uint64_t us = len / 1000, step = us / 100, before = c.frames ? c.usual[(c.frames - 1) % USUAL] : us;
            /* a monitor with a variable refresh rate flickers when frame times alternate (4 ms, 9 ms), which is no hitch */
            if (std::max(us, before) * 2 > std::min(us, before) * 3 && std::max(us, before) - std::min(us, before) >= 1000) c.changes++;
            c.usual_cpu[c.frames % USUAL] = (uint32_t)(all_cpu * 1000);
            c.usual[c.frames++ % USUAL] = us < UINT32_MAX ? (uint32_t)us : UINT32_MAX;
            c.n++;
            c.tenths[step < STEPS ? step : STEPS - 1]++;
            if (len > c.longest) c.longest = len;
            memset(c.frame, 0, sizeof c.frame);
            for (int i = 0; i < TT_CALLS; i++) c.frame_calls[i] = read_call_count(i);
            c.last = t;
            if (t - c.start >= PERIOD) put_summary(c.summary, sizeof c.summary, c, t);
        }
        c.tid = who;
        __atomic_store_n(&chain_hots[idx].tid, who, __ATOMIC_RELEASE);
        c.ru = ru;
        c.all = all;
        if (key) {
            const uint32_t post_cg = __atomic_load_n(&chain_gen, __ATOMIC_RELAXED);
            if (post_cg != known_chain_gen) {
                memset(known_chain_keys, 0, sizeof known_chain_keys);
                known_chain_gen = post_cg;
            }
            bool in_tls = false;
            for (uint64_t k : known_chain_keys) if (k == key) { in_tls = true; break; }
            if (!in_tls) known_chain_keys[known_chain_next++ & 3u] = key;
        }
        return c.line[0] || c.summary[0];
    }
    return false;
}
/* the lines of the frames that this thread's present ended at t, once all its swapchains are done: offloaded onto
 * tt-frame-watch (for /proc & perf snapshots) and tt-frame-lines (for thread names, formatting, and tt_log) so the
 * present thread never stalls on /proc scans, thread handles, or a slow/full log pipe */
void write_lines(uint64_t t, uint64_t present)
{
    uint32_t who = tid();
    late_part *spare = nullptr;
    const bool use_watch = __atomic_load_n(&watch_started, __ATOMIC_ACQUIRE) && __atomic_load_n(&lines_started, __ATOMIC_ACQUIRE);
    for (uint32_t m = __atomic_load_n(&active_chains_mask, __ATOMIC_ACQUIRE); m; m &= m - 1u) {
        const unsigned idx = (unsigned)__builtin_ctz(m);
        if (__atomic_load_n(&chain_hots[idx].tid, __ATOMIC_RELAXED) != who) continue;
        chain &c = chains[idx];
        if (!spare) spare = new (std::nothrow) late_part {};
        late_part *b = nullptr;
        uint64_t from = 0;
        bool usual = false;
        {
            tt::SysvScopedLock l(mu);
            if (c.tid != who || (!c.line[0] && !c.summary[0])) continue;
            if (!spare) { c.line[0] = c.summary[0] = 0; c.line_from = 0; continue; }
            b = spare;
            spare = nullptr;
            memcpy(b->line, c.line, sizeof b->line);
            memcpy(b->more, c.more, sizeof b->more);
            memcpy(b->summary, c.summary, sizeof b->summary);
            from = c.line_from;
            usual = c.line_usual;
            c.line[0] = c.summary[0] = 0;
        }
        if (b->line[0]) {
            b->frame = from; b->end = t; b->usual = usual;
            uint64_t before = t;
            for (uint32_t id = who; id && b->chained < 5; b->chained++) {
                thr_row &x = b->rows[b->chained];
                x.tid = id;
                x.has = wait_of(id, from, before, &x.w);
                id = x.has ? x.w.by : 0;
                before = x.w.to;
            }
            b->all = b->chained;
        }
        bool queued = false;
        {
            tt::SysvScopedLock l(late_mu);
            if (b->line[0] && stuck.from == present) memcpy(b->in, stuck.text, sizeof b->in);
            if (use_watch) {
                if (to_snap_tail) to_snap_tail->next = b;
                else to_snap = b;
                to_snap_tail = b;
                pthread_cond_signal(&watch_cv);
                queued = true;
            } else {
                const size_t limit = MAX_WRITE_QUEUE + (b->summary[0] ? 8 : 0);
                if (to_write_n < limit) {
                    if (to_write_tail) to_write_tail->next = b;
                    else to_write = b;
                    to_write_tail = b;
                    to_write_n++;
                    queued = true;
                }
            }
        }
        if (from) { tt::SysvScopedLock l(mu); if (c.line_from == from) c.line_from = 0; }
        if (!use_watch) {
            if (!queued) delete b;
            else if (__atomic_load_n(&lines_started, __ATOMIC_ACQUIRE)) sem_post(&written);
            else write_late_parts();
        }
    }
    delete spare;
    spend(TT_FRAME_LOG, t);
}
void destroyed(uint64_t key)
{
    char summary[1300];
    summary[0] = 0;
    if (__atomic_load_n(&watch_started, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(late_mu);
        uint64_t dl_ns = now() + 2000 * MS;
        timespec dl = { (time_t)(dl_ns / 1000000000ull), (long)(dl_ns % 1000000000ull) };
        while (to_snap || snap_busy) {
            if (pthread_cond_clockwait(&snap_done_cv, &late_mu, CLOCK_MONOTONIC, &dl) == ETIMEDOUT) break;
        }
    }
    write_late_parts();   /* (the program may end now) */
    {
        tt::SysvScopedLock l(mu);
        chain *c = key ? find(key) : nullptr;
        if (!c) return;
        c->key = 0;
        __atomic_fetch_add(&chain_gen, 1u, __ATOMIC_RELEASE);
        if (c->n) put_summary(summary, sizeof summary, *c, c->last);
        bool live_same = false, newer_dead = false;
        for (chain &o : chains) {
            if (&o == c || !o.last || !c->hwnd || o.hwnd != c->hwnd) continue;
            if (o.key) live_same = true;
            else if (o.last > c->last) newer_dead = true;
            else retire_chain(o);
        }
        if (!c->hwnd || live_same || newer_dead) retire_chain(*c);
    }
    if (summary[0]) tt_log("%s\n", summary);
}

/* the program's call that led to this wait: the first frame above Titania's own */
struct call { const void *ip; const void *const *slot; int frames; };
_Unwind_Reason_Code to_program(_Unwind_Context *uc, void *arg)
{
    call *c = (call *)arg;
    const void *ip = (const void *)_Unwind_GetIP(uc);
    if (!ip || ++c->frames > 64) return _URC_END_OF_STACK;
    if (tt_code_is_titania(ip)) return _URC_NO_REASON;
    c->ip = ip;
    c->slot = (const void *const *)_Unwind_GetCFA(uc) - 1;   /* (still the callee's: right above the return address) */
    return _URC_END_OF_STACK;
}
struct wait_cache_entry { const void *frame; const void *const *slot; const void *ip; };
__thread wait_cache_entry wait_cache[8][2];
__thread uint8_t wait_cache_way;
bool find_wait_caller(const void *frame, const void *ret, bool unwind_on_miss, const void **out_ip, const void *const **out_slot)
{
    uint32_t h = (uint32_t)((uintptr_t)frame >> 4) ^ (uint32_t)((uintptr_t)ret >> 4);
    h ^= h >> 4;
    h *= 0x9e3779b1u;
    const size_t set = (size_t)(h >> 29) & 7u;
    for (size_t w = 0; w < 2; w++) {
        const wait_cache_entry &e = wait_cache[set][w];
        if (e.frame == frame && e.slot && *e.slot == e.ip) {
            if (w == 0) wait_cache_way |= (uint8_t)(1u << set);
            else wait_cache_way &= (uint8_t)~(1u << set);
            *out_ip = e.ip; *out_slot = e.slot;
            return true;
        }
    }
    if (!unwind_on_miss) return false;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    call c = {};
    /* sigsetjmp(jb, 0): avoids rt_sigprocmask syscall; tt_walk_fault_jump restores uc_sigmask before siglongjmp. */
    if (!sigsetjmp(jb, 0)) { tt_unwind_guard = &jb; _Unwind_Backtrace(to_program, &c); }
    else c = {};
    tt_unwind_guard = outer;
    const void *check_ip = nullptr;
    if (c.slot && (uintptr_t)c.slot >= (uintptr_t)frame && (uintptr_t)c.slot - (uintptr_t)frame < 65536 &&
        tt_seh_safe_read((uintptr_t)c.slot, &check_ip, sizeof check_ip) && check_ip == c.ip) {
        const size_t victim = (size_t)((wait_cache_way >> set) & 1u);
        wait_cache[set][victim] = { frame, c.slot, c.ip };
        wait_cache_way ^= (uint8_t)(1u << set);
    }
    *out_ip = c.ip; *out_slot = c.slot;
    return true;
}
struct ActiveWaitGuard {
    active_wait *aw = nullptr;
    uintptr_t prev_sp = 0, prev_slot = 0, prev_pc = 0;
    int prev_nr = -1;
    uint8_t prev_known = 0;
    uint32_t id = 0;
    bool nested = false;
    static void publish(active_wait *s, uint32_t id_, uintptr_t sp, uintptr_t slot, uintptr_t pc, int nr, uint8_t known) {
        uint32_t g = __atomic_load_n(&s->gen, __ATOMIC_RELAXED);
        __atomic_store_n(&s->gen, g + 1, __ATOMIC_RELAXED);   /* odd: write in progress */
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&s->sp, sp, __ATOMIC_RELAXED);
        __atomic_store_n(&s->slot, slot, __ATOMIC_RELAXED);
        __atomic_store_n(&s->pc, pc, __ATOMIC_RELAXED);
        __atomic_store_n(&s->nr, nr, __ATOMIC_RELAXED);
        __atomic_store_n(&s->known, known, __ATOMIC_RELAXED);
        __atomic_store_n(&s->gen, g + 2, __ATOMIC_RELEASE);   /* even: snapshot complete */
        __atomic_store_n(&s->tid, id_, __ATOMIC_RELEASE);
    }
    __attribute__((always_inline)) ActiveWaitGuard(uint32_t id_, uintptr_t sp, uintptr_t slot, uintptr_t pc, bool known, int nr = -1) : id(id_) {
        active_wait *s = &active_waits[id % SLOTS];
        uint32_t cur = __atomic_load_n(&s->tid, __ATOMIC_RELAXED);
        if (cur == id) {
            if (!known && s->known) {
                if (nr < 0 || s->nr >= 0) return;   /* keep outer known caller (e.g. timed_vk* -> timed_wait) */
                sp = s->sp; slot = s->slot; pc = s->pc; known = true;
            }
            nested = true;
            prev_sp = s->sp; prev_slot = s->slot; prev_pc = s->pc; prev_nr = s->nr; prev_known = s->known;
        } else {
            uint32_t z = 0;
            if (!__atomic_compare_exchange_n(&s->tid, &z, UINT32_MAX, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
        }
        aw = s;
        publish(s, id, sp, slot, pc, nr, (uint8_t)known);
    }
    __attribute__((always_inline)) ~ActiveWaitGuard() {
        if (!aw) return;
        if (nested) publish(aw, id, prev_sp, prev_slot, prev_pc, prev_nr, prev_known);
        else __atomic_store_n(&aw->tid, 0, __ATOMIC_RELEASE);
    }
};
__attribute__((noinline)) void note_wait(const void *word, const char *what, uint64_t from, uint64_t to, bool woken, bool limit, const void *frame, const void *ret)
{
    const void *ip = nullptr;
    const void *const *slot = nullptr;
    find_wait_caller(frame, ret, true, &ip, &slot);
    uint64_t by = __atomic_load_n(&wakers[(uintptr_t)word / 4 % SLOTS], __ATOMIC_RELAXED);
    uint32_t id = tid();
    waited &w = waits[id % SLOTS][nth_wait++ % std::size(waits[0])];
    __atomic_store_n(&w.tid, 0, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    w.by = woken && (uint32_t)(by >> 32) == (uint32_t)(uintptr_t)word ? (uint32_t)by : 0;
    w.from = from; w.to = to; w.what = what; w.at = ip; w.limit = limit;
    __atomic_store_n(&w.tid, id, __ATOMIC_RELEASE);
}
template <int cause> long timed_wait(long nr, long a, long op, long v, long ts, long a2, long v3)
{
    const void *frame = __builtin_frame_address(0);
    const void *ret = __builtin_return_address(0);
    const uint32_t id = tid();
    const void *ip = nullptr;
    const void *const *slot = nullptr;
    const bool known = find_wait_caller(frame, ret, __builtin_expect(__atomic_load_n(&late_hitch_active, __ATOMIC_RELAXED), 0), &ip, &slot);
    uint64_t from = now();
    long r;
    {
        ActiveWaitGuard aw(id, (uintptr_t)frame, (uintptr_t)slot, (uintptr_t)ip, known, (int)nr);
        r = tt_kuser_wait(nr, a, op, v, ts, a2, v3);
    }
    int e = errno;
    uint64_t to = now();
    if (presents) spend(cause, from);
    if (to - from >= LONG_WAIT) {
        const char *what = cause == TT_FRAME_PRESENT ? "the compositor" : tt_waited_for((const void *)a);
        const bool limit = what && what[0] && r < 0 && e == ETIMEDOUT;
        if (what && !what[0]) what = r >= 0 ? "a wake" : e == ETIMEDOUT ? "time" : "time or a wake";   /* (a signal ended it) */
        /* 2: a lock with waiters; a bit set: an SRW lock's readers or writers */
        if (!what) what = nr == SYS_futex && (v == 2 || ((op & FUTEX_CMD_MASK) == FUTEX_WAIT_BITSET && (uint32_t)v3 != FUTEX_BITSET_MATCH_ANY)) ? "a lock" : "I/O or a vblank";
        note_wait((const void *)a, what, from, to, r == 0, limit, frame, ret);
    }
    errno = e;
    return r;
}
long timed_wake(long nr, long a, long op, long n, long ts, long a2, long v3)
{
    __atomic_store_n(&wakers[(unsigned long)a / 4 % SLOTS], (uint64_t)(uint32_t)a << 32 | tid(), __ATOMIC_RELAXED);
    return syscall(nr, a, op, n, ts, a2, v3);
}

void *counted_alloc(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err)
{
    tt_frame_count(TT_CALL_ALLOC);
    return tt_virtual_alloc(addr, size, type, prot, err);
}

/* Vulkan: each command's thunk, called with the time taken around it */
#define TIMED(name, cause, params, args) \
    VkResult (WINAPI *plain_##name) params; \
    WINAPI VkResult timed_##name params { uint64_t from = now(); ActiveWaitGuard aw(tid(), (uintptr_t)__builtin_frame_address(0), 0, (uintptr_t)__builtin_return_address(0), true); VkResult r = plain_##name args; spend(cause, from); return r; }
#define PIPELINES(name, info) TIMED(name, TT_FRAME_PIPELINE, \
    (VkDevice d, VkPipelineCache pc, uint32_t n, const info *ci, const VkAllocationCallbacks *a, VkPipeline *out), (d, pc, n, ci, a, out))
#define SUBMIT(name, info) TIMED(name, TT_FRAME_SUBMIT, (VkQueue q, uint32_t n, const info *si, VkFence f), (q, n, si, f))
#define SEMAPHORES(name) TIMED(name, TT_FRAME_FENCE, (VkDevice d, const VkSemaphoreWaitInfo *wi, uint64_t timeout), (d, wi, timeout))
TIMED(vkAcquireNextImageKHR, TT_FRAME_ACQUIRE, (VkDevice d, VkSwapchainKHR s, uint64_t timeout, VkSemaphore sem, VkFence f, uint32_t *i), (d, s, timeout, sem, f, i))
TIMED(vkAcquireNextImage2KHR, TT_FRAME_ACQUIRE, (VkDevice d, const VkAcquireNextImageInfoKHR *ai, uint32_t *i), (d, ai, i))
PIPELINES(vkCreateGraphicsPipelines, VkGraphicsPipelineCreateInfo)   /* (pipeline libraries and their linking too) */
PIPELINES(vkCreateComputePipelines, VkComputePipelineCreateInfo)
TIMED(vkCreateRayTracingPipelinesKHR, TT_FRAME_PIPELINE,
      (VkDevice d, VkDeferredOperationKHR op, VkPipelineCache pc, uint32_t n, const VkRayTracingPipelineCreateInfoKHR *ci, const VkAllocationCallbacks *a, VkPipeline *out),
      (d, op, pc, n, ci, a, out))
TIMED(vkCreateShadersEXT, TT_FRAME_PIPELINE, (VkDevice d, uint32_t n, const VkShaderCreateInfoEXT *ci, const VkAllocationCallbacks *a, VkShaderEXT *out), (d, n, ci, a, out))
SUBMIT(vkQueueSubmit, VkSubmitInfo)
SUBMIT(vkQueueSubmit2, VkSubmitInfo2)
SUBMIT(vkQueueSubmit2KHR, VkSubmitInfo2)
TIMED(vkWaitForFences, TT_FRAME_FENCE, (VkDevice d, uint32_t n, const VkFence *f, VkBool32 all, uint64_t timeout), (d, n, f, all, timeout))
SEMAPHORES(vkWaitSemaphores)
SEMAPHORES(vkWaitSemaphoresKHR)
TIMED(vkQueueWaitIdle, TT_FRAME_FENCE, (VkQueue q), (q))
TIMED(vkDeviceWaitIdle, TT_FRAME_FENCE, (VkDevice d), (d))
TIMED(vkWaitForPresentKHR, TT_FRAME_SHOWN, (VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t timeout), (d, s, id, timeout))
TIMED(vkWaitForPresent2KHR, TT_FRAME_SHOWN, (VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *wi), (d, s, wi))
TIMED(vkAllocateMemory, TT_FRAME_MEMORY, (VkDevice d, const VkMemoryAllocateInfo *ai, const VkAllocationCallbacks *a, VkDeviceMemory *out), (d, ai, a, out))

/* TITANIA_FRAME_TEST (tests): "busy": a present computes for 10 ms before it waits; "own": it calls a host library that waits.
 * "refuse": the kernel does not let us sample; "full": it has no descriptor for that; "slow": writing a line takes 300 ms */
void test_present(void)
{
    if (testing("busy")) for (uint64_t t = now(); now() - t < 10 * MS;) {}
    if (testing("own")) if (auto wait = (void (*)(void))dlsym(RTLD_DEFAULT, "frame_trace_own_wait")) wait();
}

VkResult (WINAPI *plain_vkQueuePresentKHR)(VkQueue q, const VkPresentInfoKHR *pi);
WINAPI VkResult timed_vkQueuePresentKHR(VkQueue q, const VkPresentInfoKHR *pi)
{
    uint64_t from = now();
    VkPresentInfoKHR info = {};
    VkSwapchainKHR sc[8];
    NTSTATUS st = 0;
    uint32_t n = pi && tt_probe_read_val(pi, &info, &st) ? std::min<uint32_t>(info.swapchainCount, 8) : 0;
    if (n && tt_probe_read_range(info.pSwapchains, n * sizeof *sc, &st)) memcpy(sc, info.pSwapchains, n * sizeof *sc);
    else n = 0;
    const bool mine = begin_present(from, __builtin_frame_address(0));
    test_present();
    VkResult r;
    {
        ActiveWaitGuard aw(tid(), (uintptr_t)__builtin_frame_address(0), 0, (uintptr_t)__builtin_return_address(0), true);
        r = plain_vkQueuePresentKHR(q, pi);
    }
    end_present(mine);
    if (r < 0) return r;
    const uint64_t t = now();
    bool lines = false;
    for (uint32_t i = 0; i < n; i++) lines |= presented((uint64_t)sc[i], from, t, __builtin_return_address(0));
    if (lines) write_lines(t, from);
    return r;
}
void (WINAPI *plain_vkDestroySwapchainKHR)(VkDevice d, VkSwapchainKHR s, const VkAllocationCallbacks *a);
WINAPI void timed_vkDestroySwapchainKHR(VkDevice d, VkSwapchainKHR s, const VkAllocationCallbacks *a)
{
    destroyed((uint64_t)s);   /* before the driver may give the handle out again */
    plain_vkDestroySwapchainKHR(d, s, a);
}

/* OpenGL: compiling and linking stand for the pipelines (a driver that does it later does it in a draw call) */
void (*plain_glCompileShader)(unsigned), (*plain_glLinkProgram)(unsigned);
void timed_glCompileShader(unsigned s) { uint64_t from = now(); plain_glCompileShader(s); spend(TT_FRAME_PIPELINE, from); }
void timed_glLinkProgram(unsigned p) { uint64_t from = now(); plain_glLinkProgram(p); spend(TT_FRAME_PIPELINE, from); }
unsigned (*plain_eglSwapBuffers)(void *dpy, void *surf);
unsigned timed_eglSwapBuffers(void *dpy, void *surf)
{
    uint64_t from = now();
    const bool mine = begin_present(from, __builtin_frame_address(0));
    unsigned ok = plain_eglSwapBuffers(dpy, surf);
    end_present(mine);
    const uint64_t t = now();
    if (ok && presented((uint64_t)(uintptr_t)surf, from, t, nullptr)) write_lines(t, from);
    return ok;
}

struct swap { const char *name; void **plain; void *timed; };
#define SWAP(n) { #n, (void **)&plain_##n, (void *)timed_##n }
const swap vk_swaps[] = {
    SWAP(vkAcquireNextImageKHR), SWAP(vkAcquireNextImage2KHR), SWAP(vkCreateGraphicsPipelines), SWAP(vkCreateComputePipelines),
    SWAP(vkCreateRayTracingPipelinesKHR), SWAP(vkCreateShadersEXT), SWAP(vkQueueSubmit), SWAP(vkQueueSubmit2), SWAP(vkQueueSubmit2KHR),
    SWAP(vkWaitForFences), SWAP(vkWaitSemaphores), SWAP(vkWaitSemaphoresKHR), SWAP(vkQueueWaitIdle), SWAP(vkDeviceWaitIdle),
    SWAP(vkWaitForPresentKHR), SWAP(vkWaitForPresent2KHR), SWAP(vkAllocateMemory), SWAP(vkQueuePresentKHR), SWAP(vkDestroySwapchainKHR) };
const swap gl_swaps[] = { SWAP(glCompileShader), SWAP(glLinkProgram), SWAP(eglSwapBuffers) };
template <size_t N> void *swapped(const swap (&swaps)[N], const char *name, void *fn)
{
    if (!tt_frame_trace || !fn) return fn;
    for (const swap &s : swaps) if (!strcmp(s.name, name)) { __atomic_store_n(s.plain, fn, __ATOMIC_RELEASE); return s.timed; }
    return fn;
}
bool bucket_owner_dead(uint32_t owner)
{
    return owner != 0 && owner != UINT32_MAX && (gone(owner) || tt_thread_tid_stopped((pid_t)owner, false));
}
__attribute__((noinline, cold)) void frame_count_exception_slow(void)
{
    const uint32_t id = tid();
    if (!raiser_reg) {
        raiser &x = raisers[id % SLOTS];
        __atomic_store_n(&x.depth, &tt_exc_bt.n, __ATOMIC_RELAXED);
        __atomic_store_n(&x.tid, id, __ATOMIC_RELEASE);
        raiser_reg = true;
        for (exc_bucket &b : exc_buckets) {
            uint32_t z = 0;
            if (__atomic_compare_exchange_n(&b.owner, &z, id, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                exc_counter = &b.n;
                __atomic_store_n(&b.n, 1u, __ATOMIC_RELAXED);
                return;
            }
        }
        /* All 64 buckets busy: reclaim one owned by a terminated or foreign-exited thread (outside mu for tid check). */
        for (exc_bucket &b : exc_buckets) {
            uint32_t o = __atomic_load_n(&b.owner, __ATOMIC_ACQUIRE);
            if (!o || o == UINT32_MAX || o == id || !bucket_owner_dead(o)) continue;
            if (!__atomic_compare_exchange_n(&b.owner, &o, UINT32_MAX, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
            {
                tt::SysvScopedLock l(mu);
                uint32_t v = __atomic_load_n(&b.n, __ATOMIC_RELAXED);
                if (v) __atomic_fetch_add(&tt_frame_call_counts[TT_CALL_EXCEPTION].n, v, __ATOMIC_RELAXED);
                __atomic_store_n(&b.n, 1u, __ATOMIC_RELAXED);
            }
            __atomic_store_n(&b.owner, id, __ATOMIC_RELEASE);
            exc_counter = &b.n;
            return;
        }
    }
    __atomic_fetch_add(&tt_frame_call_counts[TT_CALL_EXCEPTION].n, 1, __ATOMIC_RELAXED);
}
static WINAPI __attribute__((noinline, cold)) uint32_t tid_init_ms(void) { return tid(); }
}

__attribute__((noinline)) void tt_frame_count_exception(void)
{
    if (__builtin_expect(exc_counter != nullptr, 1)) {
        __atomic_store_n(exc_counter, *exc_counter + 1u, __ATOMIC_RELAXED);
        return;
    }
    frame_count_exception_slow();
}
void tt_frame_thread_exit(void)
{
    uint32_t id = tid();
    {
        active_wait &aw = active_waits[id % SLOTS];
        uint32_t cur = id;
        __atomic_compare_exchange_n(&aw.tid, &cur, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
    uint32_t *p = exc_counter;
    exc_counter = nullptr;
    /* Keep raiser_reg=true so any late DLL_THREAD_DETACH exception after tt_seh_thread_exit uses the global atomic counter instead of leaking a new bucket. */
    if (!p) return;
    exc_bucket *b = (exc_bucket *)((char *)p - offsetof(exc_bucket, n));
    if (!__atomic_compare_exchange_n(&b->owner, &id, UINT32_MAX, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;
    {
        tt::SysvScopedLock l(mu);
        uint32_t v = b->n;
        if (v) {
            __atomic_fetch_add(&tt_frame_call_counts[TT_CALL_EXCEPTION].n, v, __ATOMIC_RELAXED);
            __atomic_store_n(&b->n, 0u, __ATOMIC_RELAXED);
        }
    }
    __atomic_store_n(&b->owner, 0u, __ATOMIC_RELEASE);
}
WINAPI __attribute__((noinline, cold)) void tt_frame_zero_sleep(void)
{
    const uint32_t hi = __atomic_load_n(&sample_hi, __ATOMIC_ACQUIRE);
    if (!hi) return;
    uint32_t id = my_tid;
    if (__builtin_expect(!id, 0)) id = tid_init_ms();
    for (uint32_t i = 0; i < hi; i++) {
        if (__atomic_load_n(&sample_tids[i], __ATOMIC_ACQUIRE) == id) {
            __atomic_fetch_add(&samples[i].zero_sleeps, 1u, __ATOMIC_RELAXED);
            break;
        }
    }
}
void *tt_frame_vk(const char *name, void *fn) { return swapped(vk_swaps, name, fn); }
void *tt_frame_gl(const char *name, void *fn) { return swapped(gl_swaps, name, fn); }
void tt_frame_trace_init(void)
{
    const char *e = getenv("TITANIA_FRAME_TRACE");
    tt_frame_trace = e && *e ? strcmp(e, "0") != 0 : tt_debug > 0;
    tt_trace_gate = tt_debug || tt_frame_trace;
    if (!tt_frame_trace) return;
    tt_wait_syscall = (long (*)(long, ...))timed_wait<TT_FRAME_WAIT>;
    tt_present_wait_syscall = (long (*)(long, ...))timed_wait<TT_FRAME_PRESENT>;
    tt_wake_syscall = (long (*)(long, ...))timed_wake;
    tt_virtual_alloc_call = counted_alloc;
}
