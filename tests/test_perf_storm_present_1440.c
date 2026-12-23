/*
 * Wave 1440 Performance Storm Benchmark Suite 6: WASAPI render, Vulkan dispatch & headless present.
 * Measures 1T & 8T throughput + p50/p99 latency with strict correctness checks.
 *
 * Runs without a sound server, compositor or GPU: TITANIA_AUDIO=null gives the null render endpoint,
 * lavapipe (VK_DRIVER_FILES, set by run_tests.sh) the Vulkan device, and without a compositor
 * vkCreateWin32SurfaceKHR makes a VK_EXT_headless_surface, whose swapchains acquire and present for
 * real (no vblank to wait for). The Vulkan storms print SKIPPED when the host has no driver.
 * "present": only part 3 (run_tests.sh runs it with TITANIA_FRAME_TRACE=1: what the frame lines cost).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MAX_THREADS 8
#define SAMPLES_PER_THREAD 256

static double g_qpc_ns_per_tick = 0.0;
static volatile LONG g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); \
    } \
} while (0)

static inline int64_t qpc_now(void)
{
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return (int64_t)li.QuadPart;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da < db) ? -1 : (da > db) ? 1 : 0;
}

typedef struct StormCtx StormCtx;
typedef void (*storm_worker_fn)(StormCtx *ctx, int tid, double *samples, int *nsamples);

struct StormCtx {
    int nthreads;
    int ops_per_thread;
    int sample_batch;
    int mode;
    HANDLE ready_ev[MAX_THREADS];
    HANDLE start_ev;
    HANDLE done_ev;
    volatile LONG done_count;
    storm_worker_fn fn;
    double samples[MAX_THREADS][SAMPLES_PER_THREAD];
    int nsamples[MAX_THREADS];
};

typedef struct {
    StormCtx *ctx;
    int tid;
} ThreadArg;

static DWORD WINAPI storm_thread_entry(void *arg)
{
    ThreadArg *ta = (ThreadArg *)arg;
    StormCtx *ctx = ta->ctx;
    int tid = ta->tid;
    ctx->nsamples[tid] = 0;
    ctx->fn(ctx, tid, ctx->samples[tid], &ctx->nsamples[tid]);
    return 0;
}

static inline void barrier_ready_and_wait(StormCtx *ctx, int tid)
{
    SetEvent(ctx->ready_ev[tid]);
    DWORD wr = WaitForSingleObject(ctx->start_ev, 30000);
    CHECK(wr == WAIT_OBJECT_0, "start barrier wait");
}

static inline void barrier_loop_done(StormCtx *ctx)
{
    if (InterlockedIncrement(&ctx->done_count) == ctx->nthreads)
        SetEvent(ctx->done_ev);
}

static inline void record_sample(double *samples, int *nsamples, int64_t t0, int64_t t1, int batch)
{
    if (*nsamples < SAMPLES_PER_THREAD) {
        double dt_ns = (double)(t1 - t0) * g_qpc_ns_per_tick;
        if (dt_ns < 0.0) dt_ns = 0.0;
        samples[(*nsamples)++] = dt_ns / (double)batch;
    }
}

static void print_storm_line(const char *name, int reported_threads, int64_t total_ops,
                             int64_t wall_ticks, const double *all_samples, int total_samples)
{
    double wall_ns = (double)wall_ticks * g_qpc_ns_per_tick;
    if (wall_ns < 1.0) wall_ns = 1.0;
    double wall_ms = wall_ns / 1e6;
    double ns_op = wall_ns / (double)total_ops;
    double ops_s = (double)total_ops * 1e9 / wall_ns;
    double p50 = ns_op, p99 = ns_op;
    if (total_samples > 0) {
        double sorted[MAX_THREADS * SAMPLES_PER_THREAD];
        int n = total_samples;
        if (n > MAX_THREADS * SAMPLES_PER_THREAD) n = MAX_THREADS * SAMPLES_PER_THREAD;
        memcpy(sorted, all_samples, (size_t)n * sizeof(double));
        qsort(sorted, (size_t)n, sizeof(double), cmp_double);
        p50 = sorted[n / 2];
        p99 = sorted[(n * 99) / 100];
    }
    printf("STORM %s threads=%d ops=%lld wall_ms=%.2f ns_op=%.1f p50_ns=%.1f p99_ns=%.1f ops_s=%.0f\n",
           name, reported_threads, (long long)total_ops, wall_ms, ns_op, p50, p99, ops_s);
    fflush(stdout);
}

static void run_storm(const char *name, int nthreads, int ops_per_thread, int sample_batch,
                      int mode, storm_worker_fn fn)
{
    StormCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.nthreads = nthreads;
    ctx.ops_per_thread = ops_per_thread;
    ctx.sample_batch = sample_batch > 0 ? sample_batch : 1;
    ctx.mode = mode;
    ctx.fn = fn;
    ctx.start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ctx.start_ev != NULL && ctx.done_ev != NULL, "CreateEvent start/done");

    HANDLE th[MAX_THREADS];
    ThreadArg args[MAX_THREADS];
    for (int i = 0; i < nthreads; i++) {
        ctx.ready_ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ctx.ready_ev[i] != NULL, "CreateEvent ready_ev");
        args[i].ctx = &ctx;
        args[i].tid = i;
        th[i] = CreateThread(NULL, 0, storm_thread_entry, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread worker");
    }

    DWORD wr = WaitForMultipleObjects((DWORD)nthreads, ctx.ready_ev, TRUE, 30000);
    CHECK(wr == WAIT_OBJECT_0, "WaitForMultipleObjects ready");

    int64_t t0 = qpc_now();
    SetEvent(ctx.start_ev);
    wr = WaitForSingleObject(ctx.done_ev, 60000);
    int64_t t1 = qpc_now();
    CHECK(wr == WAIT_OBJECT_0, "WaitForSingleObject done_ev");

    wr = WaitForMultipleObjects((DWORD)nthreads, th, TRUE, 60000);
    CHECK(wr == WAIT_OBJECT_0, "WaitForMultipleObjects finish");

    double merged[MAX_THREADS * SAMPLES_PER_THREAD];
    int total_samples = 0;
    for (int i = 0; i < nthreads; i++) {
        for (int j = 0; j < ctx.nsamples[i]; j++)
            merged[total_samples++] = ctx.samples[i][j];
        CloseHandle(th[i]);
        CloseHandle(ctx.ready_ev[i]);
    }
    CloseHandle(ctx.done_ev);
    CloseHandle(ctx.start_ev);

    print_storm_line(name, nthreads, (int64_t)nthreads * (int64_t)ops_per_thread,
                     t1 - t0, merged, total_samples);
}

/* Runs `op` (an int expression, 0 on failure) ops_per_thread times, timing SAMPLES_PER_THREAD batches.
 * A failure (of the setup or an op) ends the loop but still reaches both barriers. */
#define STORM_LOOP(ok, op) do { \
    int ops_ = ctx->ops_per_thread, batch_ = ctx->sample_batch, stride_ = ops_ / SAMPLES_PER_THREAD; \
    if (stride_ < batch_) stride_ = batch_; \
    barrier_ready_and_wait(ctx, tid); \
    for (int i_ = 0; (ok) && i_ < ops_; ) { \
        if ((i_ % stride_) == 0 && (i_ + batch_) <= ops_) { \
            int64_t s0_ = qpc_now(); \
            for (int b_ = 0; (ok) && b_ < batch_; b_++) (ok) = (op); \
            record_sample(samples, nsamples, s0_, qpc_now(), batch_); \
            i_ += batch_; \
        } else { \
            (ok) = (op); \
            i_++; \
        } \
    } \
    barrier_loop_done(ctx); \
} while (0)

/* ================================================================== 1. wasapi_render */
#define RENDER_FRAMES 128

static inline int render_op(IAudioClient *ac, IAudioRenderClient *rc)
{
    UINT32 pad = ~0u;
    BYTE *data = NULL;
    if (IAudioClient_GetCurrentPadding(ac, &pad) != S_OK || pad != 0) return 0;   /* nothing is ever queued */
    if (IAudioRenderClient_GetBuffer(rc, RENDER_FRAMES, &data) != S_OK || !data) return 0;
    *data = 0;
    return IAudioRenderClient_ReleaseBuffer(rc, 0, 0) == S_OK;
}

static void fn_wasapi_render(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioClient *ac = NULL;
    IAudioRenderClient *rc = NULL;
    WAVEFORMATEX *wf = NULL;
    UINT32 frames = 0;

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(co == S_OK, "CoInitializeEx");
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    if (hr == S_OK) hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    if (hr == S_OK) hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    if (hr == S_OK) hr = IAudioClient_GetMixFormat(ac, &wf);
    if (hr == S_OK) hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000 /* 100 ms */, 0, wf, NULL);
    if (hr == S_OK) hr = IAudioClient_GetBufferSize(ac, &frames);
    if (hr == S_OK) hr = IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc);
    if (hr == S_OK) hr = IAudioClient_Start(ac);
    if (hr != S_OK) fprintf(stderr, "wasapi setup hr=%#lx\n", (unsigned long)hr);
    CHECK(hr == S_OK && frames >= RENDER_FRAMES, "wasapi_render stream setup");

    int ok = hr == S_OK && frames >= RENDER_FRAMES;
    STORM_LOOP(ok, render_op(ac, rc));
    CHECK(ok, "wasapi_render loop");

    if (hr == S_OK) CHECK(IAudioClient_Stop(ac) == S_OK, "IAudioClient_Stop");
    if (rc) IAudioRenderClient_Release(rc);
    if (ac) IAudioClient_Release(ac);
    if (dev) IMMDevice_Release(dev);
    if (en) IMMDeviceEnumerator_Release(en);
    CoTaskMemFree(wf);
    if (SUCCEEDED(co)) CoUninitialize();
}

/* ================================================================== Vulkan setup */
static PFN_vkGetInstanceProcAddr gipa;
static VkInstance g_inst;
static VkPhysicalDevice g_pd;
static uint32_t g_qf;
static VkDevice g_dev;   /* vk_dispatch: shared by its threads */

#define ILOAD(f) PFN_##f f = (PFN_##f)(void *)gipa(g_inst, #f)
#define DLOAD(f) PFN_##f f = (PFN_##f)(void *)vkGetDeviceProcAddr(g_dev, #f)

/* NULL, or why the host has no usable Vulkan driver; *surfaces: win32 surfaces are available */
static const char *vk_setup(int *surfaces)
{
    static const char *const want[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    *surfaces = 0;
    HMODULE m = LoadLibraryA("vulkan-1.dll");
    if (!m) return "no vulkan-1.dll";
    gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(m, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr export");
    if (!gipa) return "no vkGetInstanceProcAddr";
    ILOAD(vkCreateInstance);
    ILOAD(vkEnumerateInstanceExtensionProperties);
    if (!vkCreateInstance || !vkEnumerateInstanceExtensionProperties) return "no host Vulkan loader";

    uint32_t n = 0;
    int found = 0;
    if (vkEnumerateInstanceExtensionProperties(NULL, &n, NULL) != VK_SUCCESS) n = 0;
    VkExtensionProperties *ext = calloc(n ? n : 1, sizeof(*ext));
    if (ext && n && vkEnumerateInstanceExtensionProperties(NULL, &n, ext) == VK_SUCCESS)
        for (uint32_t i = 0; i < n; i++)
            found += !strcmp(ext[i].extensionName, want[0]) || !strcmp(ext[i].extensionName, want[1]);
    free(ext);
    *surfaces = found == 2;

    VkApplicationInfo ai = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &ai,
                                 .enabledExtensionCount = *surfaces ? 2 : 0, .ppEnabledExtensionNames = want };
    if (vkCreateInstance(&ici, NULL, &g_inst) != VK_SUCCESS) { g_inst = VK_NULL_HANDLE; return "no Vulkan driver"; }

    ILOAD(vkEnumeratePhysicalDevices);
    ILOAD(vkGetPhysicalDeviceProperties);
    ILOAD(vkGetPhysicalDeviceQueueFamilyProperties);
    VkPhysicalDevice pds[16];
    n = 16;
    VkResult r = vkEnumeratePhysicalDevices(g_inst, &n, pds);
    if ((r != VK_SUCCESS && r != VK_INCOMPLETE) || !n) return "no Vulkan device";
    VkPhysicalDeviceProperties p;
    g_pd = pds[0];
    for (uint32_t i = 0; i < n; i++) {   /* the software device when there is one: comparable numbers, no load on the GPU */
        vkGetPhysicalDeviceProperties(pds[i], &p);
        if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) { g_pd = pds[i]; break; }
    }
    vkGetPhysicalDeviceProperties(g_pd, &p);
    printf("vulkan device: %s\n", p.deviceName);

    VkQueueFamilyProperties qfp[16];
    n = 16;
    vkGetPhysicalDeviceQueueFamilyProperties(g_pd, &n, qfp);
    for (g_qf = 0; g_qf < n && !(qfp[g_qf].queueFlags & VK_QUEUE_GRAPHICS_BIT); g_qf++) {}
    return g_qf < n ? NULL : "no graphics queue";
}

static VkDevice make_device(int swapchain)
{
    static const char *const ext[] = { "VK_KHR_swapchain" };
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qi = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = g_qf,
                                   .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo di = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &qi,
                              .enabledExtensionCount = swapchain ? 1 : 0, .ppEnabledExtensionNames = ext };
    VkDevice dev = VK_NULL_HANDLE;
    ILOAD(vkCreateDevice);
    CHECK(vkCreateDevice(g_pd, &di, NULL, &dev) == VK_SUCCESS, "vkCreateDevice");
    return dev;
}

/* ================================================================== 2. vk_dispatch */
enum { VKD_FENCE_STATUS, VKD_RESET_FENCES, VKD_FENCE_CREATE };

static inline int fence_churn_op(PFN_vkCreateFence create, PFN_vkDestroyFence destroy)
{
    VkFenceCreateInfo fi = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    VkFence f = VK_NULL_HANDLE;
    if (create(g_dev, &fi, NULL, &f) != VK_SUCCESS || !f) return 0;
    destroy(g_dev, f, NULL);
    return 1;
}

static void fn_vk_dispatch(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    ILOAD(vkGetDeviceProcAddr);
    DLOAD(vkGetFenceStatus);
    DLOAD(vkResetFences);
    DLOAD(vkCreateFence);
    DLOAD(vkDestroyFence);
    VkFenceCreateInfo fi = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, .flags = VK_FENCE_CREATE_SIGNALED_BIT };
    VkFence fence = VK_NULL_HANDLE;
    int ok = vkCreateFence(g_dev, &fi, NULL, &fence) == VK_SUCCESS && vkGetFenceStatus(g_dev, fence) == VK_SUCCESS;
    CHECK(ok, "vk_dispatch signaled fence");

    if (ctx->mode == VKD_FENCE_STATUS)
        STORM_LOOP(ok, vkGetFenceStatus(g_dev, fence) == VK_SUCCESS);
    else if (ctx->mode == VKD_RESET_FENCES)
        STORM_LOOP(ok, vkResetFences(g_dev, 1, &fence) == VK_SUCCESS);
    else
        STORM_LOOP(ok, fence_churn_op(vkCreateFence, vkDestroyFence));
    CHECK(ok, "vk_dispatch loop");

    CHECK(vkGetFenceStatus(g_dev, fence) == (ctx->mode == VKD_RESET_FENCES ? VK_NOT_READY : VK_SUCCESS), "vk_dispatch final fence state");
    vkDestroyFence(g_dev, fence, NULL);
}

/* ================================================================== 3. vk_headless_present */
#define MAX_IMAGES 16

typedef struct {
    VkDevice dev;
    VkQueue queue;
    VkSwapchainKHR sc;
    VkFence fence;
    VkCommandBuffer cb;
    VkImage img[MAX_IMAGES];
    uint8_t presentable[MAX_IMAGES];   /* in PRESENT_SRC layout, where it stays */
    uint32_t nimg;
    PFN_vkAcquireNextImageKHR acquire;
    PFN_vkQueuePresentKHR present;
    PFN_vkWaitForFences wait;
    PFN_vkResetFences reset;
} Presenter;

static HWND make_window(void)
{
    HWND hwnd = CreateWindowExW(0, L"Static", L"s", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");
    return hwnd;
}

static VkSurfaceKHR make_surface(HWND hwnd)
{
    ILOAD(vkCreateWin32SurfaceKHR);
    VkWin32SurfaceCreateInfoKHR si = { .sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR,
                                       .hinstance = GetModuleHandleW(NULL), .hwnd = hwnd };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    CHECK(vkCreateWin32SurfaceKHR(g_inst, &si, NULL, &surf) == VK_SUCCESS && surf, "vkCreateWin32SurfaceKHR");
    return surf;
}

/* NULL, or why this driver cannot present to a window's surface */
static const char *present_unsupported(void)
{
    ILOAD(vkEnumerateDeviceExtensionProperties);
    ILOAD(vkGetPhysicalDeviceSurfaceSupportKHR);
    ILOAD(vkDestroySurfaceKHR);
    uint32_t n = 0;
    int found = 0;
    if (vkEnumerateDeviceExtensionProperties(g_pd, NULL, &n, NULL) != VK_SUCCESS) n = 0;
    VkExtensionProperties *ext = calloc(n ? n : 1, sizeof(*ext));
    if (ext && n && vkEnumerateDeviceExtensionProperties(g_pd, NULL, &n, ext) == VK_SUCCESS)
        for (uint32_t i = 0; i < n; i++) found |= !strcmp(ext[i].extensionName, "VK_KHR_swapchain");
    free(ext);
    if (!found) return "no VK_KHR_swapchain";

    VkBool32 can = VK_FALSE;
    HWND hwnd = make_window();
    VkSurfaceKHR surf = make_surface(hwnd);
    if (surf) {
        CHECK(vkGetPhysicalDeviceSurfaceSupportKHR(g_pd, g_qf, surf, &can) == VK_SUCCESS, "vkGetPhysicalDeviceSurfaceSupportKHR");
        vkDestroySurfaceKHR(g_inst, surf, NULL);
    }
    DestroyWindow(hwnd);
    return can ? NULL : "the graphics queue cannot present";
}

static int make_presentable(Presenter *p, uint32_t idx)
{
    ILOAD(vkBeginCommandBuffer);
    ILOAD(vkCmdPipelineBarrier);
    ILOAD(vkEndCommandBuffer);
    ILOAD(vkQueueSubmit);
    VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
    VkImageMemoryBarrier b = { .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                               .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                               .image = p->img[idx], .subresourceRange = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
    VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &p->cb };
    if (vkBeginCommandBuffer(p->cb, &bi) != VK_SUCCESS) return 0;
    vkCmdPipelineBarrier(p->cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b);
    p->presentable[idx] = vkEndCommandBuffer(p->cb) == VK_SUCCESS && vkQueueSubmit(p->queue, 1, &si, p->fence) == VK_SUCCESS &&
                          p->wait(p->dev, 1, &p->fence, VK_TRUE, 5000000000ull) == VK_SUCCESS &&
                          p->reset(p->dev, 1, &p->fence) == VK_SUCCESS;
    return p->presentable[idx];
}

static inline int present_op(Presenter *p)
{
    uint32_t idx = ~0u;
    if (p->acquire(p->dev, p->sc, 5000000000ull, VK_NULL_HANDLE, p->fence, &idx) != VK_SUCCESS || idx >= p->nimg) return 0;
    if (p->wait(p->dev, 1, &p->fence, VK_TRUE, 5000000000ull) != VK_SUCCESS || p->reset(p->dev, 1, &p->fence) != VK_SUCCESS) return 0;
    if (!p->presentable[idx] && !make_presentable(p, idx)) return 0;
    VkResult each = VK_ERROR_UNKNOWN;
    VkPresentInfoKHR pi = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .swapchainCount = 1, .pSwapchains = &p->sc,
                            .pImageIndices = &idx, .pResults = &each };
    return p->present(p->queue, &pi) == VK_SUCCESS && each == VK_SUCCESS;
}

/* One device, window and swapchain per thread: a VkQueue takes one thread at a time, and a lock around a
 * shared one would be all that is measured. */
static void fn_vk_present(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    ILOAD(vkGetDeviceQueue);
    ILOAD(vkGetPhysicalDeviceSurfaceSupportKHR);
    ILOAD(vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
    ILOAD(vkGetPhysicalDeviceSurfaceFormatsKHR);
    ILOAD(vkCreateSwapchainKHR);
    ILOAD(vkGetSwapchainImagesKHR);
    ILOAD(vkCreateFence);
    ILOAD(vkCreateCommandPool);
    ILOAD(vkAllocateCommandBuffers);
    ILOAD(vkDeviceWaitIdle);
    ILOAD(vkDestroyCommandPool);
    ILOAD(vkDestroyFence);
    ILOAD(vkDestroySwapchainKHR);
    ILOAD(vkDestroySurfaceKHR);
    ILOAD(vkDestroyDevice);
    Presenter p = { .nimg = MAX_IMAGES };
    ILOAD(vkAcquireNextImageKHR); p.acquire = vkAcquireNextImageKHR;
    ILOAD(vkQueuePresentKHR);     p.present = vkQueuePresentKHR;
    ILOAD(vkWaitForFences);       p.wait = vkWaitForFences;
    ILOAD(vkResetFences);         p.reset = vkResetFences;
    VkCommandPool pool = VK_NULL_HANDLE;

    HWND hwnd = make_window();
    VkSurfaceKHR surf = make_surface(hwnd);
    p.dev = make_device(1);
    int ok = surf && p.dev;
    if (ok) {
        VkBool32 can = VK_FALSE;
        VkSurfaceCapabilitiesKHR caps;
        VkSurfaceFormatKHR fmt;
        uint32_t nf = 1;
        vkGetDeviceQueue(p.dev, g_qf, 0, &p.queue);
        ok = vkGetPhysicalDeviceSurfaceSupportKHR(g_pd, g_qf, surf, &can) == VK_SUCCESS && can &&
             vkGetPhysicalDeviceSurfaceCapabilitiesKHR(g_pd, surf, &caps) == VK_SUCCESS &&
             vkGetPhysicalDeviceSurfaceFormatsKHR(g_pd, surf, &nf, &fmt) >= VK_SUCCESS && nf == 1;
        CHECK(ok, "vk_headless_present surface queries");
        if (ok) {
            CHECK(caps.currentExtent.width == 64 && caps.currentExtent.height == 64, "surface extent is the client area");
            VkSwapchainCreateInfoKHR sci = { .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, .surface = surf,
                .minImageCount = caps.minImageCount, .imageFormat = fmt.format, .imageColorSpace = fmt.colorSpace,
                .imageExtent = caps.currentExtent, .imageArrayLayers = 1, .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
                .preTransform = caps.currentTransform, .compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
                .presentMode = VK_PRESENT_MODE_FIFO_KHR, .clipped = VK_TRUE };
            VkFenceCreateInfo fi = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
            VkCommandPoolCreateInfo ci = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
                                           .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, .queueFamilyIndex = g_qf };
            VkCommandBufferAllocateInfo cai = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandBufferCount = 1 };
            ok = vkCreateSwapchainKHR(p.dev, &sci, NULL, &p.sc) == VK_SUCCESS &&
                 vkGetSwapchainImagesKHR(p.dev, p.sc, &p.nimg, p.img) == VK_SUCCESS && p.nimg >= caps.minImageCount &&
                 vkCreateFence(p.dev, &fi, NULL, &p.fence) == VK_SUCCESS &&
                 vkCreateCommandPool(p.dev, &ci, NULL, &pool) == VK_SUCCESS;
            cai.commandPool = pool;
            ok = ok && vkAllocateCommandBuffers(p.dev, &cai, &p.cb) == VK_SUCCESS;
            CHECK(ok, "vk_headless_present swapchain setup");
        }
    }

    STORM_LOOP(ok, present_op(&p));
    CHECK(ok, "vk_headless_present loop");

    if (p.dev) {
        CHECK(vkDeviceWaitIdle(p.dev) == VK_SUCCESS, "vkDeviceWaitIdle");
        vkDestroyCommandPool(p.dev, pool, NULL);
        vkDestroyFence(p.dev, p.fence, NULL);
        vkDestroySwapchainKHR(p.dev, p.sc, NULL);
        vkDestroyDevice(p.dev, NULL);
    }
    if (surf) vkDestroySurfaceKHR(g_inst, surf, NULL);
    CHECK(DestroyWindow(hwnd), "DestroyWindow");
}

int main(int argc, char **argv)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;

    int64_t suite_t0 = qpc_now();
    int only_present = argc > 1 && !strcmp(argv[1], "present");

    /* 1. GetCurrentPadding + GetBuffer + ReleaseBuffer(0), one started stream per thread */
    if (!only_present) {
        run_storm("wasapi_render", 1, 400000, 16, 0, fn_wasapi_render);
        run_storm("wasapi_render", 8, 400000, 16, 0, fn_wasapi_render);
    }

    int surfaces;
    const char *why = vk_setup(&surfaces);

    /* 2. Fence entry points through the thunk layer */
    if (why) printf("STORM vk_dispatch SKIPPED (%s)\n", why);
    else if (!only_present && (g_dev = make_device(0))) {
        run_storm("vk_fence_status", 1, 2000000, 64, VKD_FENCE_STATUS, fn_vk_dispatch);
        run_storm("vk_fence_status", 8, 2000000, 64, VKD_FENCE_STATUS, fn_vk_dispatch);
        run_storm("vk_reset_fences", 1, 1000000, 64, VKD_RESET_FENCES, fn_vk_dispatch);
        run_storm("vk_reset_fences", 8, 1000000, 64, VKD_RESET_FENCES, fn_vk_dispatch);
        run_storm("vk_fence_create", 1, 200000, 16, VKD_FENCE_CREATE, fn_vk_dispatch);
        run_storm("vk_fence_create", 8, 200000, 16, VKD_FENCE_CREATE, fn_vk_dispatch);
        ILOAD(vkDestroyDevice);
        vkDestroyDevice(g_dev, NULL);
    }

    /* 3. vkAcquireNextImageKHR + fence wait/reset + vkQueuePresentKHR on a headless surface */
    if (!why) why = surfaces ? present_unsupported() : "no win32 surface support";
    if (why) printf("STORM vk_headless_present SKIPPED (%s)\n", why);
    else {
        run_storm("vk_headless_present", 1, 20000, 1, 0, fn_vk_present);
        run_storm("vk_headless_present", 8, 10000, 1, 0, fn_vk_present);
    }
    if (g_inst) {
        ILOAD(vkDestroyInstance);
        vkDestroyInstance(g_inst, NULL);
    }

    int64_t suite_t1 = qpc_now();
    printf("SUITE_WALL_MS=%.2f FAIL=%ld\n", (double)(suite_t1 - suite_t0) * g_qpc_ns_per_tick / 1e6, (long)g_fail);

    if (g_fail != 0) {
        printf("TEST_PERF_STORM_PRESENT_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_PRESENT_1440 OK\n");
    return 0;
}
