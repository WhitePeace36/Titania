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
#include <algorithm>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>

int tt_frame_trace, tt_trace_gate;
void *(*tt_virtual_alloc_call)(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err) = tt_virtual_alloc;
long (*tt_wait_syscall)(long nr, ...) = syscall, (*tt_present_wait_syscall)(long nr, ...) = syscall;
HWND tt_vk_swapchain_window(VkSwapchainKHR s);   /* vulkan.cpp */
void tt_code_name(const void *pc, char *out, size_t n);   /* loader.cpp */

namespace {
constexpr uint64_t MS = 1000000, PERIOD = 10000 * MS;
constexpr uint64_t HITCH_MIN = 10 * MS;   /* a shorter frame is no hitch, however short the usual one (a menu at 1000 fps) */
constexpr unsigned USUAL = 32, WARM_UP = 16;   /* the usual length: the median of the last USUAL frames, once there are WARM_UP */
constexpr unsigned LINES = 10;   /* hitch lines per swapchain and period; a longer one than all before it is always written, the rest are counted */
constexpr unsigned CHAINS = 16, STEPS = 1000;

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
    uint32_t usual[USUAL], frames;   /* microseconds */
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
/* where the `total` of one or more frames went: what took less than 0.05 ms is left out; the rest is the presenting
 * thread in the program's or the driver's code, or kept from running */
void put_causes(char *out, size_t size, const spent *s, uint64_t total, bool d3d)
{
    const char *const names[TT_FRAME_CAUSES] = { "acquire", "pipelines", "submit", "fence waits", "video memory", "present", "log",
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
    static const char *const calls[TT_CALLS] = { "VirtualAlloc", "VirtualFree", "VirtualProtect", "files opened", "failed opens", "threads started", "exceptions" };
    const char *sep = "; calls: ";
    for (int i = 0; i < TT_CALLS && (size_t)n + 40 < size; i++) {
        uint32_t k = __atomic_load_n(&call_counts[i].n, __ATOMIC_RELAXED);
        if (k != c.calls[i]) { n += snprintf(out + n, size - (size_t)n, "%s%u %s", sep, k - c.calls[i], calls[i]); sep = ", "; }
        c.calls[i] = k;
    }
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
    for (int i = 0; i < TT_CALLS; i++) best->calls[i] = __atomic_load_n(&call_counts[i].n, __ATOMIC_RELAXED);
    return *best;
}
chain *find(uint64_t key) { for (chain &c : chains) if (c.key == key && c.last) return &c; return nullptr; }

/* a present that began at `from` has returned; vk: the caller of the Vulkan one */
void presented(uint64_t key, uint64_t from, const void *vk)
{
    uint64_t t = now();
    uint32_t who = tid();
    presents = true;
    rusage ru, all;
    getrusage(RUSAGE_THREAD, &ru);
    getrusage(RUSAGE_SELF, &all);
    bool known;
    { tt::ScopedLock l(mu); known = find(key) != nullptr; }
    HWND hwnd = NULL;
    char caller[96] = "";
    if (!known && vk) {   /* (both take locks of their own) */
        hwnd = tt_vk_swapchain_window((VkSwapchainKHR)key);
        tt_code_name(vk, caller, sizeof caller);
    }
    const bool d3d = !strncasecmp(caller, "d3d", 3);   /* d3d9.dll, d3d11.dll, d3d12core.dll, ... */
    char line[1300], summary[1300];
    line[0] = summary[0] = 0;
    {
        tt::ScopedLock l(mu);
        chain *found = find(key);
        chain &c = found ? *found : claim(key, !vk ? "OpenGL" : d3d ? "Direct3D" : "Vulkan", d3d, hwnd, t);
        if (uint64_t len = t > c.last ? t - c.last : 0) {
            add(c, TT_FRAME_PRESENT, from, t, who);
            uint32_t sorted[USUAL];
            unsigned n = c.frames < USUAL ? c.frames : USUAL;
            uint64_t usual = 0;
            if (c.frames >= WARM_UP && len >= HITCH_MIN) {
                memcpy(sorted, c.usual, n * sizeof *sorted);
                std::nth_element(sorted, sorted + n / 2, sorted + n);
                usual = sorted[n / 2] * 1000ull;
            }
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
                    auto cpu = [](const rusage &a, const rusage &b) {
                        auto ms = [](const timeval &x, const timeval &y) { return (double)(x.tv_sec - y.tv_sec) * 1000 + (double)(x.tv_usec - y.tv_usec) / 1000; };
                        return ms(a.ru_utime, b.ru_utime) + ms(a.ru_stime, b.ru_stime);
                    };
                    if (c.tid == who)
                        snprintf(thread, sizeof thread, "; this thread: %.1f ms on the CPU, %ld page faults + %ld from the disk, preempted %ld x",
                                 cpu(ru, c.ru), ru.ru_minflt - c.ru.ru_minflt, ru.ru_majflt - c.ru.ru_majflt, ru.ru_nivcsw - c.ru.ru_nivcsw);
                    snprintf(line, sizeof line, "frame hitch: %.1f ms, usually %.1f ms (%s): %s%s; all threads: %.1f ms on the CPU, %ld page faults + %ld from the disk\n",
                             (double)len / MS, (double)usual / MS, shown(c, where), causes, thread,
                             cpu(all, c.all), all.ru_minflt - c.all.ru_minflt, all.ru_majflt - c.all.ru_majflt);
                }
                if (len > c.hitch_longest) c.hitch_longest = len;
            }
            uint64_t us = len / 1000, step = us / 100, before = c.frames ? c.usual[(c.frames - 1) % USUAL] : us;
            /* a monitor with a variable refresh rate flickers when frame times alternate (4 ms, 9 ms), which is no hitch */
            if (std::max(us, before) * 2 > std::min(us, before) * 3 && std::max(us, before) - std::min(us, before) >= 1000) c.changes++;
            c.usual[c.frames++ % USUAL] = us < UINT32_MAX ? (uint32_t)us : UINT32_MAX;
            c.n++;
            c.tenths[step < STEPS ? step : STEPS - 1]++;
            if (len > c.longest) c.longest = len;
            memset(c.frame, 0, sizeof c.frame);
            c.last = t;
            if (t - c.start >= PERIOD) put_summary(summary, sizeof summary, c, t);
        }
        c.tid = who;
        c.ru = ru;
        c.all = all;
    }
    if (!line[0] && !summary[0]) return;
    if (line[0]) tt_log("%s", line);
    if (summary[0]) tt_log("%s\n", summary);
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

template <int cause> long timed_wait(long nr, long a, long op, long v, long ts, long a2, long v3)
{
    if (!presents) return syscall(nr, a, op, v, ts, a2, v3);
    uint64_t from = now();
    long r = syscall(nr, a, op, v, ts, a2, v3);
    int e = errno;
    spend(cause, from);
    errno = e;
    return r;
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
TIMED(vkAllocateMemory, TT_FRAME_MEMORY, (VkDevice d, const VkMemoryAllocateInfo *ai, const VkAllocationCallbacks *a, VkDeviceMemory *out), (d, ai, a, out))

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
    VkResult r = plain_vkQueuePresentKHR(q, pi);
    if (r >= 0) for (uint32_t i = 0; i < n; i++) presented((uint64_t)sc[i], from, __builtin_return_address(0));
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
    unsigned ok = plain_eglSwapBuffers(dpy, surf);
    if (ok) presented((uint64_t)(uintptr_t)surf, from, nullptr);
    return ok;
}

struct swap { const char *name; void **plain; void *timed; };
#define SWAP(n) { #n, (void **)&plain_##n, (void *)timed_##n }
const swap vk_swaps[] = {
    SWAP(vkAcquireNextImageKHR), SWAP(vkAcquireNextImage2KHR), SWAP(vkCreateGraphicsPipelines), SWAP(vkCreateComputePipelines),
    SWAP(vkCreateRayTracingPipelinesKHR), SWAP(vkCreateShadersEXT), SWAP(vkQueueSubmit), SWAP(vkQueueSubmit2), SWAP(vkQueueSubmit2KHR),
    SWAP(vkWaitForFences), SWAP(vkWaitSemaphores), SWAP(vkWaitSemaphoresKHR), SWAP(vkQueueWaitIdle), SWAP(vkDeviceWaitIdle),
    SWAP(vkAllocateMemory), SWAP(vkQueuePresentKHR), SWAP(vkDestroySwapchainKHR) };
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
    tt_virtual_alloc_call = counted_alloc;
}
