/*
 * Frame times: why a game stutters, from its log (TITANIA_DEBUG, or TITANIA_FRAME_TRACE=1 for these lines alone).
 *
 * One line for each hitch (a frame, from one present's return to the next one's, of at least 2.5 times the usual
 * length) with where its time went, and one summary per swapchain every 10 s. Everything a program presents passes
 * here: Vulkan's thunks (DXVK, VKD3D-Proton, native games, windows of other processes) and eglSwapBuffers.
 * The timed functions replace the plain ones when they are looked up; without tracing this file does nothing.
 */
#include "titania.h"
#include "frame_trace.h"
#include "seh_diag.h"
#include "util/call_site.h"
#include "util/str_conv.h"
#include <algorithm>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <link.h>
#include <linux/futex.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <unwind.h>
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>

int tt_frame_trace, tt_trace_gate;
void *(*tt_virtual_alloc_call)(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err) = tt_virtual_alloc;
long (*tt_wait_syscall)(long nr, ...) = syscall, (*tt_present_wait_syscall)(long nr, ...) = syscall, (*tt_wake_syscall)(long nr, ...) = syscall;
HWND tt_vk_swapchain_window(VkSwapchainKHR s);   /* vulkan.cpp */
void tt_code_name(const void *pc, char *out, size_t n);   /* loader.cpp */
bool tt_thread_tid_stopped(pid_t tid, bool suspended_too);   /* process_thread.cpp: terminated (it stays parked) or gone */
extern __thread sigjmp_buf *tt_unwind_guard;   /* process_suspend.cpp: a fault in a walk over the stack comes back here */

namespace {
constexpr uint64_t MS = 1000000, PERIOD = 10000 * MS;
constexpr uint64_t HITCH_MIN = 10 * MS;   /* a shorter frame is no hitch, however short the usual one (a menu at 1000 fps) */
constexpr unsigned USUAL = 32, WARM_UP = 16;   /* the usual length: the median of the last USUAL frames, once there are WARM_UP */
constexpr unsigned LINES = 10;   /* hitch lines per swapchain and period; a longer one than all before it is always written, the rest are counted */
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
    char line[1300], more[200], summary[1300];   /* of the frame that has just ended, until all swapchains of its present are done */
    uint64_t line_from;
    /* the current period */
    uint64_t start, longest, hitch_ns, hitch_longest;
    uint32_t n, hitches, changes, tenths[STEPS];   /* frames by length in 0.1 ms, the last step: all longer ones */
    spent hitch[TT_FRAME_CAUSES];
    uint32_t calls[TT_CALLS];   /* the counters at its start */
};
struct alignas(64) call_count { uint32_t n; };   /* (a cache line each) */
call_count call_counts[TT_CALLS];
pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
chain chains[CHAINS];
__thread uint32_t my_tid;
__thread bool presents;   /* this thread has presented a frame: its waits are looked at */
/* each thread's last waits of LONG_WAIT or more, by thread ID (two IDs may share a slot). Four, because a thread that has handed
 * its work on may have waited again before the frame ends */
struct alignas(64) waited { uint32_t tid, by; uint64_t from, to; const char *what; const void *at; };   /* by: who ended it; at: the program's call */
waited waits[SLOTS][4];
uint64_t wakers[SLOTS];   /* by futex word: the word's low half, and the thread that woke it last */
/* the CPU time of every thread when a frame became late. A thread of its own reads it, once for a late frame: 200 threads take
 * 0.2 ms, which neither the game nor the presenting thread shall pay in each frame */
struct used { uint32_t tid; uint64_t ns; };
struct { uint64_t frame, at; unsigned n; used t[THREADS]; } late;
used at_end[THREADS];   /* the same at the end of the frame */
pthread_mutex_t late_mu = PTHREAD_MUTEX_INITIALIZER;   /* late, at_end */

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
void spend(int cause, uint64_t from)
{
    uint64_t to = now();
    uint32_t who = tid();
    tt::ScopedLock l(mu);
    for (chain &c : chains) if (c.last && (cause < TT_FRAME_PRESENT || c.tid == who)) add(c, cause, from, to, who);
}
uint64_t median(const uint32_t (&v)[USUAL], unsigned frames)
{
    uint32_t sorted[USUAL];
    unsigned n = frames < USUAL ? frames : USUAL;
    memcpy(sorted, v, n * sizeof *sorted);
    std::nth_element(sorted, sorted + n / 2, sorted + n);
    return sorted[n / 2];
}
/* "; calls: 3 VirtualFree, ...": what the program called since `before`, which is brought up to date */
void put_calls(char *out, size_t size, uint32_t (&before)[TT_CALLS])
{
    static const char *const calls[TT_CALLS] = { "VirtualAlloc", "VirtualFree", "VirtualProtect", "files opened", "failed opens", "threads started", "exceptions" };
    const char *sep = "; calls: ";
    size_t n = 0;
    out[0] = 0;
    for (int i = 0; i < TT_CALLS && n + 40 < size; i++) {
        uint32_t k = __atomic_load_n(&call_counts[i].n, __ATOMIC_RELAXED);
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
    c.n = c.hitches = c.changes = 0;
    memset(c.tenths, 0, sizeof c.tenths);
    memset(c.hitch, 0, sizeof c.hitch);
}
/* a new swapchain: the slot of the one destroyed on its window (its last frame ends with this present), a free one,
 * or the one unused for the longest time */
chain &claim(uint64_t key, const char *api, bool d3d, HWND hwnd, uint64_t t)
{
    chain *best = &chains[0];
    for (chain &c : chains) {
        if (hwnd && !c.key && c.hwnd == hwnd && c.last) { c.key = key; return c; }
        if (c.last < best->last) best = &c;
    }
    memset(best, 0, sizeof *best);
    best->key = key; best->api = api; best->d3d = d3d; best->hwnd = hwnd; best->start = best->last = t;
    for (int i = 0; i < TT_CALLS; i++) best->calls[i] = best->frame_calls[i] = __atomic_load_n(&call_counts[i].n, __ATOMIC_RELAXED);
    return *best;
}
chain *find(uint64_t key) { for (chain &c : chains) if (c.key == key && c.last) return &c; return nullptr; }

/* ---- the threads of a late frame */

unsigned read_clocks(used (&out)[THREADS])
{
    DIR *d = opendir("/proc/self/task");
    unsigned n = 0;
    while (dirent *e = d && n < THREADS ? readdir(d) : nullptr) {
        uint32_t id = (uint32_t)atoi(e->d_name);
        timespec ts;
        if (!id || clock_gettime((clockid_t)(~id << 3 | 6), &ts)) continue;   /* (the kernel's number for a thread's CPU clock) */
        out[n++] = { id, (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec };
    }
    if (d) closedir(d);
    return n;
}
/* The present that runs (one at a time: a second thread's is not watched), and what one that takes LONG_WAIT or more waits for:
 * the kernel's function, the library that called it (the program counter: that is sure), and the libraries that called, from the
 * return addresses on its stack: each once, at its innermost place, up to the present itself. Those are "perhaps": what a call
 * that is over left there looks the same, also right above the stack pointer. A layer, the driver and the kernel are told apart
 * that way. */
struct { uint32_t tid; uintptr_t frame; uint64_t from; } presenting;
struct { uint64_t from; char text[1152]; } stuck;   /* late_mu */
bool begin_present(uint64_t from, const void *frame)
{
    uint32_t none = 0;
    if (!__atomic_compare_exchange_n(&presenting.tid, &none, tid(), false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return false;
    __atomic_store_n(&presenting.frame, (uintptr_t)frame, __ATOMIC_RELAXED);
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
bool look(uint32_t id, uintptr_t frame, uint64_t from)   /* false: it did not sleep, look again */
{
    static uintptr_t stack[8192];
    char path[64], in[64] = "", regs[256] = "", text[sizeof stuck.text];
    auto get = [&](const char *what, char *out, int size) {
        snprintf(path, sizeof path, "/proc/self/task/%u/%s", id, what);
        if (FILE *f = fopen(path, "re")) { if (!fgets(out, size, f)) out[0] = 0; fclose(f); }
        out[strcspn(out, "\n")] = 0;
    };
    get("wchan", in, sizeof in);         /* "0": not asleep */
    get("syscall", regs, sizeof regs);   /* "202 0x.. (6 arguments) sp pc", "-1 sp pc" (a page fault) or "running" */
    const double at = (double)(now() - from) / MS;
    char *pc = strrchr(regs, ' ');
    if (!pc) snprintf(text, sizeof text, "  %.1f ms into the present: running", at);
    else {
        *pc = 0;
        const char *sp = strrchr(regs, ' ');
        const uintptr_t top = sp ? (uintptr_t)strtoull(sp, NULL, 16) : 0;
        uintptr_t ip = (uintptr_t)strtoull(pc + 1, NULL, 16);
        size_t words = frame > top ? (frame - top) / sizeof *stack : 0;
        bool whole = words && words <= std::size(stack);   /* the list reaches the present */
        words = std::min(words, std::size(stack));
        if (words && !tt_seh_safe_read(top, stack, words * sizeof *stack)) { words = 0; whole = false; }
        int n = snprintf(text, sizeof text, "  %.1f ms into the present: %s (system call %d)", at, in, atoi(regs));
        const link_map *named[12];   /* (at most 80 bytes each) */
        unsigned have = 0;
        dl_find_object lib;
        auto library = [&](uintptr_t a) -> const char * {
            if (tt_code_is_titania((void *)a) || _dl_find_object((void *)a, &lib)) return nullptr;
            const char *file = lib.dlfo_link_map->l_name, *slash = strrchr(file, '/');
            return slash ? slash + 1 : file;
        };
        auto calls = [&](uintptr_t a) { uint8_t b[7]; return tt_seh_safe_read(a - 7, b, 7) && tt::call_before(b + 7); };
        auto put = [&](const char *before, const char *name, uintptr_t a) {
            n += snprintf(text + n, sizeof text - (size_t)n, "%s%.50s+%#lx", before, name, (unsigned long)(a - (uintptr_t)lib.dlfo_map_start));
            named[have++] = lib.dlfo_link_map;
        };
        const char *name = library(ip);
        /* i386: every system call is made in the vDSO, which has pushed three registers. Its caller is meant */
        if (sizeof ip == 4 && name && !strncmp(name, "linux-", 6) && words > 3 && calls(stack[3])) name = library(ip = stack[3]);
        if (name) put(" from ", name, ip);
        else n += snprintf(text + n, sizeof text - (size_t)n, " from %s", tt_code_is_titania((void *)ip) ? "titania" : "?");
        for (size_t i = 0; i < words; i++) {
            if (!(name = library(stack[i])) || !strncmp(name, "libc.so", 7) || !strncmp(name, "linux-", 6)) continue;   /* (libc waits for others; the vDSO calls nothing) */
            if (std::find(named, named + have, lib.dlfo_link_map) != named + have || !calls(stack[i])) continue;
            if (have == std::size(named)) { whole = false; break; }
            put(", perhaps ", name, stack[i]);
        }
        snprintf(text + n, sizeof text - (size_t)n, ", %s", whole ? "titania" : "...");
    }
    if (__atomic_load_n(&presenting.from, __ATOMIC_ACQUIRE) == from) {   /* (else it is over: this was something else) */
        tt::ScopedLock l(late_mu);
        stuck.from = from;
        memcpy(stuck.text, text, sizeof text);
    }
    return pc && strcmp(in, "0");
}
void *watch(void *)
{
    uint64_t looked = 0;
    for (;;) {
        uint64_t t = now(), next = t + LATE_MIN, frame = 0;
        if (uint64_t p = __atomic_load_n(&presenting.from, __ATOMIC_ACQUIRE)) {
            const uint32_t id = __atomic_load_n(&presenting.tid, __ATOMIC_RELAXED);
            if (p + LONG_WAIT > t) next = std::min(next, p + LONG_WAIT);
            else if (end_for_dead(id, p) || p == looked) {}
            else if (look(id, __atomic_load_n(&presenting.frame, __ATOMIC_RELAXED), p)) looked = p;
            else next = std::min(next, t + MS);
        }
        {
            tt::ScopedLock l(mu);
            for (chain &c : chains) {
                if (!c.key || c.frames < WARM_UP || c.watched == c.last) continue;
                uint64_t due = c.last + std::max(LATE_MIN, median(c.usual, c.frames) * 1500);
                if (due <= t) c.watched = frame = c.last;
                else next = std::min(next, due);
            }
        }
        if (frame) {
            tt::ScopedLock l(late_mu);
            late.n = read_clocks(late.t);
            late.at = now();
            late.frame = frame;
        } else {
            timespec ts = { (time_t)(next / 1000000000), (long)(next % 1000000000) };
            clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
        }
    }
    return nullptr;
}
void start_watch(void)
{
    static bool started;
    if (__atomic_exchange_n(&started, true, __ATOMIC_RELAXED)) return;
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 64 << 10);
    pthread_create(&t, &a, watch, nullptr);   /* (without it the lines have no CPU times) */
    pthread_attr_destroy(&a);
}
/* the longest one that ended in [from, to]. Only its part in there counts, and is what *out has: before that it held nobody up */
bool wait_of(uint32_t id, uint64_t from, uint64_t to, waited *out)
{
    bool has = false;
    for (const waited &w : waits[id % SLOTS]) {
        if (__atomic_load_n(&w.tid, __ATOMIC_ACQUIRE) != id) continue;
        waited v = w;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&w.tid, __ATOMIC_RELAXED) != id || w.to != v.to || v.to > to) continue;
        v.from = std::max(v.from, from);
        if (v.to < v.from + LONG_WAIT || (has && v.to - v.from <= out->to - out->from)) continue;
        *out = v;
        has = true;
    }
    return has;
}
bool gone(uint32_t id) { return syscall(SYS_tgkill, getpid(), id, 0) == -1 && errno == ESRCH; }
/* `5 "Render thread"`: the name the program gave it (asked for as a program would), or Linux's */
int put_name(char *out, size_t size, uint32_t id)
{
    static HANDLE (WINAPI *const open_thread)(DWORD, BOOL, DWORD) = (HANDLE (WINAPI *)(DWORD, BOOL, DWORD))tt_builtin_lookup("kernel32.dll", "OpenThread");
    static BOOL (WINAPI *const close)(HANDLE) = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32.dll", "CloseHandle");
    static LONG (WINAPI *const name_of)(HANDLE, WCHAR **) = (LONG (WINAPI *)(HANDLE, WCHAR **))tt_builtin_lookup("kernel32.dll", "GetThreadDescription");
    static void *(WINAPI *const release)(void *) = (void *(WINAPI *)(void *))tt_builtin_lookup("kernel32.dll", "LocalFree");
    char name[64] = "";
    if (tt_thread_has_teb() && open_thread && close && name_of && release) {
        DWORD e = tt_get_last_error();
        if (HANDLE h = open_thread(0x0800 /* THREAD_QUERY_LIMITED_INFORMATION */, FALSE, id)) {
            WCHAR *w = nullptr;
            if (name_of(h, &w) >= 0 && w) { snprintf(name, sizeof name, "%s", tt_u16_to_utf8(w, std::char_traits<char16_t>::length((const char16_t *)w)).c_str()); release(w); }
            close(h);
        }
        tt_set_last_error(e);
    }
    if (!name[0]) {
        char path[48];
        snprintf(path, sizeof path, "/proc/self/task/%u/comm", id);
        if (FILE *f = fopen(path, "re")) { if (!fgets(name, sizeof name, f)) name[0] = 0; fclose(f); }
    }
    for (char *p = name; *p; p++) if ((unsigned char)*p < ' ' || *p == '"') *p = p[1] ? ' ' : 0;
    return snprintf(out, size, "%u \"%s\"", id, name);
}
int put_wait(char *out, size_t size, const waited &w)
{
    char at[96] = "";
    if (w.at) tt_code_name(w.at, at, sizeof at);
    return snprintf(out, size, "waited %.1f ms for %s%s%s", (double)(w.to - w.from) / MS, w.what, at[0] ? " at " : "", at);
}
/* What the threads did in the frame [from, to) that `who` presented: who woke the presenting thread from its longest wait,
 * who woke that one, and so on, back to the thread that held the frame up; and the CPU time since the frame became late, of
 * those and of the three busiest */
void put_threads(char *out, size_t size, uint32_t who, uint64_t from, uint64_t to)
{
    struct { uint32_t tid; bool has; waited w; uint64_t cpu; } t[8] = {};
    unsigned chained = 0, all;
    uint64_t span = 0, before = to;
    for (uint32_t id = who; id && chained < 5; chained++) {
        auto &x = t[chained];
        x.tid = id;
        x.has = wait_of(id, from, before, &x.w);
        id = x.has ? x.w.by : 0;
        before = x.w.to;
    }
    all = chained;
    {
        tt::ScopedLock l(late_mu);
        if (late.frame == from) {
            unsigned n = read_clocks(at_end), hint = 0;
            span = now() - late.at;
            used top[3] = {};
            for (unsigned i = 0; i < n; i++) {
                used &u = at_end[i];   /* (both lists have the threads in the order in which they were made) */
                for (unsigned k = 0; k < late.n; k++, hint++) {
                    if (hint >= late.n) hint = 0;
                    if (late.t[hint].tid == u.tid) { u.ns -= std::min(u.ns, late.t[hint].ns); break; }
                }
                bool listed = false;
                for (unsigned k = 0; k < chained; k++) if (t[k].tid == u.tid) { t[k].cpu = u.ns; listed = true; }
                if (listed || u.ns * 10 < span) continue;
                for (used &b : top) if (u.ns > b.ns) std::swap(b, u);
            }
            for (const used &b : top) if (b.tid) { t[all].tid = b.tid; t[all].cpu = b.ns; t[all].has = wait_of(b.tid, from, to, &t[all].w); all++; }
        }
    }
    /* what is kept free for an entry. Bug: 200, and with thread IDs of 7 digits it wrote behind the end */
    constexpr size_t ENTRY = 256, NAME = 63;   /* the longest name of a thread and of a module */
    static_assert(sizeof ", woken by 4194304 \"\", which waited 1000000.0 ms for one of several objects at +0x12345678" + 2 * NAME <= ENTRY &&
                  sizeof ", 4194304 \"\" 1000000.0 ms (waited 1000000.0 ms for one of several objects at +0x12345678)" + 2 * NAME <= ENTRY);
    size_t n = 0;
    auto room = [&] { return n + ENTRY < size; };
    for (unsigned i = 0; i < chained && room(); i++) {
        n += (size_t)snprintf(out + n, size - n, i ? ", woken by " : "thread ");
        n += (size_t)put_name(out + n, size - n, t[i].tid);
        n += (size_t)snprintf(out + n, size - n, i && t[i].has ? ", which " : " ");
        n += t[i].has ? (size_t)put_wait(out + n, size - n, t[i].w) : (size_t)snprintf(out + n, size - n, "without a long wait");
    }
    if (!span) return;
    n += (size_t)snprintf(out + n, size - n, "; on the CPU in the last %.1f ms:", (double)span / MS);
    for (unsigned i = 0; i < all && room(); i++) {
        if (std::any_of(t, t + i, [&](const auto &x) { return x.tid == t[i].tid; })) continue;   /* (the chain came back to it) */
        n += (size_t)snprintf(out + n, size - n, i ? ", " : " ");
        n += (size_t)put_name(out + n, size - n, t[i].tid);
        n += t[i].cpu || !gone(t[i].tid) ? (size_t)snprintf(out + n, size - n, " %.1f ms", (double)t[i].cpu / MS) : (size_t)snprintf(out + n, size - n, " (ended)");
        if (i < chained || !t[i].has) continue;
        n += (size_t)snprintf(out + n, size - n, " (");
        n += (size_t)put_wait(out + n, size - n, t[i].w);
        n += (size_t)snprintf(out + n, size - n, ")");
    }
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
    bool known;
    { tt::ScopedLock l(mu); known = find(key) != nullptr; }
    HWND hwnd = NULL;
    char caller[96] = "";
    if (!known) {
        start_watch();
        if (vk) {   /* (both take locks of their own) */
            hwnd = tt_vk_swapchain_window((VkSwapchainKHR)key);
            tt_code_name(vk, caller, sizeof caller);
        }
    }
    const bool d3d = !strncasecmp(caller, "d3d", 3);   /* d3d9.dll, d3d11.dll, d3d12core.dll, ... */
    auto cpu = [](const rusage &a, const rusage &b) {
        auto ms = [](const timeval &x, const timeval &y) { return (double)(x.tv_sec - y.tv_sec) * 1000 + (double)(x.tv_usec - y.tv_usec) / 1000; };
        return ms(a.ru_utime, b.ru_utime) + ms(a.ru_stime, b.ru_stime);
    };
    tt::ScopedLock l(mu);
    chain *found = find(key);
    chain &c = found ? *found : claim(key, !vk ? "OpenGL" : d3d ? "Direct3D" : "Vulkan", d3d, hwnd, t);
    if (uint64_t len = t > c.last ? t - c.last : 0) {
        add(c, TT_FRAME_PRESENT, from, t, who);
        const uint64_t usual = c.frames >= WARM_UP && len >= HITCH_MIN ? median(c.usual, c.frames) * 1000 : 0;
        const double all_cpu = cpu(all, c.all);
        if (usual && len * 2 > usual * 5) {
            c.hitches++;
            c.hitch_ns += len;
            for (int i = 0; i < TT_FRAME_CAUSES; i++) {
                const spent &a = c.frame[i];
                spent &b = c.hitch[i];
                b.here += a.here; b.others += a.others; b.n += a.n;
                if (a.longest > b.longest) { b.longest = a.longest; b.tid = a.tid; }
            }
            if (c.hitches <= LINES || len > c.hitch_longest) {
                char causes[900], thread[160], where[48];
                put_causes(causes, sizeof causes, c.frame, len, c.d3d);
                thread[0] = 0;
                if (c.tid == who)
                    snprintf(thread, sizeof thread, "; this thread: %.1f ms on the CPU, %ld page faults + %ld from the disk, preempted %ld x",
                             cpu(ru, c.ru), ru.ru_minflt - c.ru.ru_minflt, ru.ru_majflt - c.ru.ru_majflt, ru.ru_nivcsw - c.ru.ru_nivcsw);
                snprintf(c.line, sizeof c.line, "frame hitch: %.1f ms, usually %.1f ms (%s): %s%s; all threads: %.1f ms on the CPU, %ld page faults + %ld from the disk\n",
                         (double)len / MS, (double)usual / MS, shown(c, where), causes, thread,
                         all_cpu, all.ru_minflt - c.all.ru_minflt, all.ru_majflt - c.all.ru_majflt);
                int n = snprintf(c.more, sizeof c.more, "; all threads: %.1f ms, usually %.1f ms per frame", all_cpu, (double)median(c.usual_cpu, c.frames) / 1000);
                put_calls(c.more + n, sizeof c.more - (size_t)n, c.frame_calls);
                c.line_from = c.last;
            }
            if (len > c.hitch_longest) c.hitch_longest = len;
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
        for (int i = 0; i < TT_CALLS; i++) c.frame_calls[i] = __atomic_load_n(&call_counts[i].n, __ATOMIC_RELAXED);
        c.last = t;
        if (t - c.start >= PERIOD) put_summary(c.summary, sizeof c.summary, c, t);
    }
    c.tid = who;
    c.ru = ru;
    c.all = all;
    return c.line[0] || c.summary[0];
}
/* the lines of the frames that this thread's present ended at t, once all its swapchains are done: writing them belongs to the
 * next frame of each (bug: with two swapchains in one present the first one's lines counted twice for the second) */
void write_lines(uint64_t t, uint64_t present)
{
    for (chain &c : chains) {
        char line[1300], more[200], summary[1300], threads[1500], in[sizeof stuck.text] = "";
        uint32_t who = tid();
        uint64_t from;
        {
            tt::ScopedLock l(mu);
            if (c.tid != who || (!c.line[0] && !c.summary[0])) continue;
            memcpy(line, c.line, sizeof line); memcpy(more, c.more, sizeof more); memcpy(summary, c.summary, sizeof summary);
            from = c.line_from;
            c.line[0] = c.summary[0] = 0;
        }
        if (line[0]) {
            threads[0] = 0;
            put_threads(threads, sizeof threads, who, from, t);   /* (first: a slow log must not delay it) */
            {
                tt::ScopedLock l(late_mu);
                if (stuck.from == present) memcpy(in, stuck.text, sizeof in);
            }
            tt_log("%s", line);
            tt_log("  in that frame: %s%s\n", threads, more);
            if (in[0]) tt_log("%s\n", in);
        }
        if (summary[0]) tt_log("%s\n", summary);
    }
    spend(TT_FRAME_LOG, t);
}
void destroyed(uint64_t key)
{
    char summary[1300];
    summary[0] = 0;
    {
        tt::ScopedLock l(mu);
        chain *c = key ? find(key) : nullptr;
        if (!c) return;
        c->key = 0;
        if (c->n) put_summary(summary, sizeof summary, *c, c->last);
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
__attribute__((noinline)) void note_wait(const void *word, const char *what, uint64_t from, uint64_t to, bool woken, const void *frame)
{
    /* a worker that wakes every few ms does so from the same place: the walk (10 us) is needed once */
    static __thread const void *at_frame;
    static __thread call at;
    if (at_frame != frame || !at.slot || *at.slot != at.ip) {
        sigjmp_buf jb, *outer = tt_unwind_guard;
        call c = {};
        if (!sigsetjmp(jb, 1)) { tt_unwind_guard = &jb; _Unwind_Backtrace(to_program, &c); at = c; }
        else at = {};
        tt_unwind_guard = outer;
        at_frame = frame;
    }
    uint64_t by = __atomic_load_n(&wakers[(uintptr_t)word / 4 % SLOTS], __ATOMIC_RELAXED);
    uint32_t id = tid();
    static __thread unsigned nth;
    waited &w = waits[id % SLOTS][nth++ % std::size(waits[0])];
    __atomic_store_n(&w.tid, 0, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    w.by = woken && (uint32_t)(by >> 32) == (uint32_t)(uintptr_t)word ? (uint32_t)by : 0;
    w.from = from; w.to = to; w.what = what; w.at = at.ip;
    __atomic_store_n(&w.tid, id, __ATOMIC_RELEASE);
}
template <int cause> long timed_wait(long nr, long a, long op, long v, long ts, long a2, long v3)
{
    uint64_t from = now();
    long r = syscall(nr, a, op, v, ts, a2, v3);
    int e = errno;
    uint64_t to = now();
    if (presents) spend(cause, from);
    if (to - from >= LONG_WAIT) {
        const char *what = cause == TT_FRAME_PRESENT ? "the compositor" : tt_waited_for((const void *)a);
        /* 2: a lock with waiters; a bit set: an SRW lock's readers or writers */
        if (!what) what = nr == SYS_futex && (v == 2 || ((op & FUTEX_CMD_MASK) == FUTEX_WAIT_BITSET && (uint32_t)v3 != FUTEX_BITSET_MATCH_ANY)) ? "a lock" : "I/O or a vblank";
        note_wait((const void *)a, what, from, to, r == 0, __builtin_frame_address(0));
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
    WINAPI VkResult timed_##name params { uint64_t from = now(); VkResult r = plain_##name args; spend(cause, from); return r; }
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

/* TITANIA_FRAME_TEST=busy (tests): a present computes for 10 ms before it waits */
void test_busy(void)
{
    static const char *const how = getenv("TITANIA_FRAME_TEST");
    if (how && !strcmp(how, "busy")) for (uint64_t t = now(); now() - t < 10 * MS;) {}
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
    test_busy();
    VkResult r = plain_vkQueuePresentKHR(q, pi);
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
}

__attribute__((noinline, cold)) void tt_frame_count(tt_frame_call what) { __atomic_fetch_add(&call_counts[what].n, 1, __ATOMIC_RELAXED); }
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
