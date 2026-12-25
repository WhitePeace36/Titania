/*
 * Regression test for live-game src/frame_trace.cpp performance & accuracy fixes:
 *   blocked  1) Blocked stderr pipe (400 ms) must NOT stall the present thread when
 *               frame_trace emits hitch/summary lines (offloaded to tt-frame-lines),
 *               and all expected lines + summary must still drain cleanly on exit.
 *   naps     2) look_at_naps() deduplication & aggregation across varying stack depths
 *               (no duplicate sites, no ~90% sample drop).
 *            3) Active-wait caller attribution immune to stale stack return addresses
 *               (e.g. leftover DLL_THREAD_ATTACH frames below the live wait call).
 *            4) tt-frame-watch CPU time stays low under 20 active threads during a hitch.
 */
#define WIN32_LEAN_AND_MEAN
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <vulkan/vulkan.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WARM 24
#define DIE(...) do { fprintf(stdout, "FAIL: " __VA_ARGS__); fprintf(stdout, " (gle=%lu)\n", (unsigned long)GetLastError()); fflush(stdout); exit(1); } while (0)
#define VK(call) do { VkResult r_ = (call); if (r_ != VK_SUCCESS) DIE("%s -> %d", #call, (int)r_); } while (0)

static double now_ms(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c);
    QueryPerformanceFrequency(&f);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

static double cpu_ms(void)
{
    FILETIME c, e, k, u;
    GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u);
    return (((double)k.dwHighDateTime + (double)u.dwHighDateTime) * 4294967296.0 + k.dwLowDateTime + u.dwLowDateTime) / 1e4;
}

static void compute_ms(double ms)
{
    for (double t = cpu_ms(); cpu_ms() - t < ms;) {}
}

static void named(const WCHAR *name)
{
    HRESULT (WINAPI *describe)(HANDLE, PCWSTR) = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadDescription");
    if (!describe || FAILED(describe(GetCurrentThread(), name))) DIE("SetThreadDescription");
}

static DWORD WINAPI fill_log(void *unused)
{
    static char lines[1 << 20];
    DWORD n;
    (void)unused;
    memset(lines, '\n', sizeof lines);
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), lines, sizeof lines, &n, NULL);
    return 0;
}

/* --- Subcase A: dedup across 6 varying stack depths --- */
static HANDLE go_dedup, done_dedup;

static __attribute__((noinline)) void dedup_sleep_leaf(void)
{
    Sleep(2);
    __asm__ volatile("" ::: "memory");
}

static __attribute__((noinline)) void dedup_recurse(int depth)
{
    volatile char pad[128];
    pad[0] = (char)depth;
    pad[127] = (char)depth;
    if (depth > 0) dedup_recurse(depth - 1);
    else dedup_sleep_leaf();
    (void)pad[0];
}

static DWORD WINAPI dedup_napper(void *unused)
{
    (void)unused;
    named(L"DedupNapper");
    WaitForSingleObject(go_dedup, INFINITE);
    compute_ms(25);
    int iter = 0;
    for (double t = now_ms(); now_ms() - t < 130; iter++)
        dedup_recurse(iter % 6);
    ReleaseSemaphore(done_dedup, 1, NULL);
    Sleep(INFINITE);
    return 0;
}

/* --- Subcase B: stale return address sprayed below live Sleep(2) call --- */
static HANDLE go_stale, done_stale;
static volatile uintptr_t g_bait_ra;
static volatile uintptr_t g_real_lo, g_real_hi;
static volatile uintptr_t g_real2_lo, g_real2_hi;
static volatile int g_no_tail;

static __attribute__((noinline)) void capture_bait_ra(void)
{
    g_bait_ra = (uintptr_t)__builtin_return_address(0);
}

static __attribute__((noinline)) void poison_stack_with_bait(void)
{
    capture_bait_ra();
    /* Leave 2 KiB (x64) / 1 KiB (i386) of valid PE return addresses right below caller frame,
     * mimicking stale DLL_THREAD_ATTACH return addresses left in uninitialized stack locals. */
    volatile uintptr_t poison[256];
    uintptr_t ra = g_bait_ra;
    for (int i = 0; i < 256; i++) poison[i] = ra;
    (void)poison[0];
}

static __attribute__((noinline)) void capture_real_ra(void)
{
    g_real_hi = (uintptr_t)__builtin_return_address(0);
}

static __attribute__((noinline)) void capture_real2_ra(void)
{
    g_real2_hi = (uintptr_t)__builtin_return_address(0);
}

static __attribute__((noinline)) void real_nap_caller(void)
{
    g_real_lo = (uintptr_t)&real_nap_caller;
    poison_stack_with_bait();
    Sleep(2);
    capture_real_ra();
    g_no_tail++;
}

static __attribute__((noinline)) void real_nap_caller_alt(void)
{
    /* Alternate wait site at a different stack depth to stress concurrent active_waits seqlock switching */
    volatile char pad[192];
    pad[0] = 1;
    g_real2_lo = (uintptr_t)&real_nap_caller_alt;
    poison_stack_with_bait();
    Sleep(2);
    capture_real2_ra();
    g_no_tail += (int)pad[0];
}

static DWORD WINAPI stale_napper(void *unused)
{
    (void)unused;
    named(L"StaleNapper");
    WaitForSingleObject(go_stale, INFINITE);
    compute_ms(25);
    int iter = 0;
    for (double t = now_ms(); now_ms() - t < 130; iter++) {
        if (iter & 1) real_nap_caller_alt();
        else real_nap_caller();
    }
    ReleaseSemaphore(done_stale, 1, NULL);
    Sleep(INFINITE);
    return 0;
}

/* --- Subcase C: watch CPU measurement with 20 active threads --- */
static volatile LONG g_stop_bg;

static DWORD WINAPI bg_spinner(void *unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_stop_bg, 0, 0)) {
        for (volatile int i = 0; i < 10000; i++) {}
    }
    return 0;
}

static DWORD WINAPI bg_napper(void *unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_stop_bg, 0, 0))
        Sleep(2);
    return 0;
}

static uint64_t read_watch_cpu_ns(void)
{
    WIN32_FIND_DATAA d;
    HANDLE find = FindFirstFileA("Z:\\proc\\self\\task\\*", &d);
    if (find == INVALID_HANDLE_VALUE) return 0;
    uint64_t ns = 0;
    do {
        if (d.cFileName[0] < '0' || d.cFileName[0] > '9') continue;
        char path[128], comm[32] = "";
        DWORD n = 0;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%s\\comm", d.cFileName);
        HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) continue;
        ReadFile(f, comm, sizeof comm - 1, &n, NULL);
        CloseHandle(f);
        if (strncmp(comm, "tt-frame-watch", 14) != 0) continue;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%s\\schedstat", d.cFileName);
        f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            char buf[128] = "";
            n = 0;
            if (ReadFile(f, buf, sizeof buf - 1, &n, NULL) && n > 0)
                ns = _strtoui64(buf, NULL, 10);
            CloseHandle(f);
        }
        break;
    } while (FindNextFileA(find, &d));
    FindClose(find);
    return ns;
}

static HWND make_window(void)
{
    WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"ftperf", .style = CS_OWNDC };
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"ftperf", L"ftperf", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    if (!h) DIE("CreateWindow");
    return h;
}

static int run_child(const char *mode)
{
    HMODULE vk = LoadLibraryW(L"vulkan-1.dll");
    if (!vk) DIE("vulkan-1.dll");
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    if (!gipa) DIE("gipa");
    VkInstance inst;
    #define IFN(n) PFN_##n n = (PFN_##n)(void *)gipa(inst, #n); if (!n) DIE("no %s", #n)
    #define DFN(n) PFN_##n n = (PFN_##n)(void *)gdpa(dev, #n); if (!n) DIE("no %s", #n)
    PFN_vkCreateInstance vkCreateInstance = (PFN_vkCreateInstance)(void *)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    if (!vkCreateInstance) DIE("vkCreateInstance");
    const char *iext[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app,
                                 .enabledExtensionCount = 2, .ppEnabledExtensionNames = iext };
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) { printf("FRAME_TRACE_PERF SKIP (no Vulkan)\n"); fflush(stdout); return 0; }
    IFN(vkEnumeratePhysicalDevices); IFN(vkGetPhysicalDeviceQueueFamilyProperties); IFN(vkGetDeviceProcAddr); IFN(vkDestroyInstance);
    IFN(vkCreateDevice); IFN(vkCreateWin32SurfaceKHR); IFN(vkGetPhysicalDeviceSurfaceSupportKHR);
    IFN(vkGetPhysicalDeviceSurfaceCapabilitiesKHR); IFN(vkGetPhysicalDeviceSurfaceFormatsKHR); IFN(vkDestroySurfaceKHR);
    PFN_vkGetDeviceProcAddr gdpa = vkGetDeviceProcAddr;
    VkPhysicalDevice pd;
    uint32_t n = 1;
    if (vkEnumeratePhysicalDevices(inst, &n, &pd) < 0 || !n) { printf("FRAME_TRACE_PERF SKIP (no device)\n"); fflush(stdout); return 0; }
    VkQueueFamilyProperties qp[16];
    n = 16;
    vkGetPhysicalDeviceQueueFamilyProperties(pd, &n, qp);
    uint32_t qf = 0;
    while (qf < n && !(qp[qf].queueFlags & VK_QUEUE_GRAPHICS_BIT)) qf++;

    HWND hwnd = make_window();
    VkWin32SurfaceCreateInfoKHR wsi = { .sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, .hinstance = GetModuleHandleW(NULL), .hwnd = hwnd };
    VkSurfaceKHR surf;
    VK(vkCreateWin32SurfaceKHR(inst, &wsi, NULL, &surf));
    VkBool32 can = VK_FALSE;
    VK(vkGetPhysicalDeviceSurfaceSupportKHR(pd, qf, surf, &can));
    if (!can) { printf("FRAME_TRACE_PERF SKIP (cannot present)\n"); fflush(stdout); return 0; }

    float prio = 1.0f;
    const char *dext[] = { "VK_KHR_swapchain" };
    VkDeviceQueueCreateInfo dq = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = qf, .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo dci = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &dq,
                               .enabledExtensionCount = 1, .ppEnabledExtensionNames = dext };
    VkDevice dev;
    VK(vkCreateDevice(pd, &dci, NULL, &dev));
    DFN(vkGetDeviceQueue); DFN(vkCreateSwapchainKHR); DFN(vkGetSwapchainImagesKHR); DFN(vkAcquireNextImageKHR);
    DFN(vkQueuePresentKHR); DFN(vkCreateFence); DFN(vkWaitForFences); DFN(vkResetFences);
    DFN(vkCreateCommandPool); DFN(vkAllocateCommandBuffers); DFN(vkBeginCommandBuffer);
    DFN(vkCmdPipelineBarrier); DFN(vkEndCommandBuffer); DFN(vkQueueSubmit);
    DFN(vkDeviceWaitIdle); DFN(vkDestroySwapchainKHR); DFN(vkDestroyDevice);
    VkQueue queue;
    vkGetDeviceQueue(dev, qf, 0, &queue);

    VkSurfaceCapabilitiesKHR caps;
    VkSurfaceFormatKHR fmt;
    n = 1;
    VK(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps));
    if (vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &n, &fmt) < 0) DIE("formats");
    VkSwapchainCreateInfoKHR sci = { .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, .surface = surf, .minImageCount = caps.minImageCount,
        .imageFormat = fmt.format, .imageColorSpace = fmt.colorSpace, .imageExtent = caps.currentExtent, .imageArrayLayers = 1,
        .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, .preTransform = caps.currentTransform,
        .compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, .presentMode = VK_PRESENT_MODE_FIFO_KHR, .clipped = VK_TRUE };
    VkSwapchainKHR sc;
    VK(vkCreateSwapchainKHR(dev, &sci, NULL, &sc));
    VkImage img[16];
    n = 16;
    VK(vkGetSwapchainImagesKHR(dev, sc, &n, img));
    VkFence fence;
    VkFenceCreateInfo fi = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    VK(vkCreateFence(dev, &fi, NULL, &fence));
    VkCommandPool pool;
    VkCommandPoolCreateInfo cpi = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = qf };
    VK(vkCreateCommandPool(dev, &cpi, NULL, &pool));
    VkCommandBuffer cb[16];
    VkCommandBufferAllocateInfo cai = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = pool, .commandBufferCount = 16 };
    VK(vkAllocateCommandBuffers(dev, &cai, cb));
    int ready[16] = { 0 };

    const bool is_blocked = !strcmp(mode, "blocked");
    const bool is_naps = !strcmp(mode, "naps");
    const int total_frames = is_naps ? 34 : 30;
    HANDLE bg_threads[20] = { 0 };

    if (is_naps) {
        go_dedup = CreateEventW(NULL, FALSE, FALSE, NULL);
        done_dedup = CreateSemaphoreW(NULL, 0, 1, NULL);
        go_stale = CreateEventW(NULL, FALSE, FALSE, NULL);
        done_stale = CreateSemaphoreW(NULL, 0, 1, NULL);
        CloseHandle(CreateThread(NULL, 0, dedup_napper, NULL, 0, NULL));
        CloseHandle(CreateThread(NULL, 0, stale_napper, NULL, 0, NULL));
    }

    double present24_ms = 0, frame25_ms = 0, t_after24 = 0;
    uint64_t watch_before = 0, watch_after = 0;
    for (int f = 0; f < total_frames; f++) {
        if (is_blocked) {
            if (f == WARM) {
                CloseHandle(CreateThread(NULL, 0, fill_log, NULL, 0, NULL));
                Sleep(100);
            } else {
                Sleep(10);
            }
        } else if (is_naps) {
            if (f == WARM) {
                if (!SetEvent(go_dedup) || WaitForSingleObject(done_dedup, 20000) != WAIT_OBJECT_0) DIE("dedup");
            } else if (f == WARM + 3) {
                if (!SetEvent(go_stale) || WaitForSingleObject(done_stale, 20000) != WAIT_OBJECT_0) DIE("stale");
            } else if (f == WARM + 6) {
                for (int i = 0; i < 10; i++) bg_threads[i] = CreateThread(NULL, 0, bg_spinner, NULL, 0, NULL);
                for (int i = 10; i < 20; i++) bg_threads[i] = CreateThread(NULL, 0, bg_napper, NULL, 0, NULL);
                Sleep(10);
                watch_before = read_watch_cpu_ns();
                Sleep(250);
                watch_after = read_watch_cpu_ns();
                InterlockedExchange(&g_stop_bg, 1);
                WaitForMultipleObjects(20, bg_threads, TRUE, 10000);
                for (int i = 0; i < 20; i++) CloseHandle(bg_threads[i]);
            } else {
                Sleep(10);
            }
        }

        uint32_t idx;
        VK(vkAcquireNextImageKHR(dev, sc, 5000000000ull, VK_NULL_HANDLE, fence, &idx));
        VK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull));
        VK(vkResetFences(dev, 1, &fence));
        if (!ready[idx]) {
            VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
            VkImageMemoryBarrier b = { .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                                       .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                       .image = img[idx], .subresourceRange = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
            VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cb[idx] };
            VK(vkBeginCommandBuffer(cb[idx], &bi));
            vkCmdPipelineBarrier(cb[idx], VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b);
            VK(vkEndCommandBuffer(cb[idx]));
            VK(vkQueueSubmit(queue, 1, &si, fence));
            VK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull));
            VK(vkResetFences(dev, 1, &fence));
            ready[idx] = 1;
        }
        VkPresentInfoKHR pi = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .swapchainCount = 1, .pSwapchains = &sc, .pImageIndices = &idx };
        double t0 = now_ms();
        VK(vkQueuePresentKHR(queue, &pi));
        double t1 = now_ms();
        if (is_blocked && f == WARM) { present24_ms = t1 - t0; t_after24 = t1; }
        if (is_blocked && f == WARM + 1) { frame25_ms = t1 - t_after24; }
    }

    if (is_blocked) {
        printf("METRIC present24=%.1f frame25=%.1f\n", present24_ms, frame25_ms);
        fflush(stdout);
    }
    if (is_naps) {
        uintptr_t base = (uintptr_t)GetModuleHandleW(NULL);
        printf("STALE_INFO bait=0x%llx real_lo=0x%llx real_hi=0x%llx real2_lo=0x%llx real2_hi=0x%llx\n",
               (unsigned long long)(g_bait_ra - base),
               (unsigned long long)(g_real_lo - base),
               (unsigned long long)(g_real_hi - base),
               (unsigned long long)(g_real2_lo - base),
               (unsigned long long)(g_real2_hi - base));
        printf("WATCH_CPU ns=%llu\n", (unsigned long long)(watch_after >= watch_before ? watch_after - watch_before : 0));
        fflush(stdout);
    }

    VK(vkDeviceWaitIdle(dev));
    vkDestroySwapchainKHR(dev, sc, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroySurfaceKHR(inst, surf, NULL);
    vkDestroyInstance(inst, NULL);
    DestroyWindow(hwnd);
    return 0;
}

struct read_ctx { HANDLE h; char *buf; size_t cap, len; bool delay_on_blank; };

static DWORD WINAPI pipe_reader(void *arg)
{
    struct read_ctx *c = (struct read_ctx *)arg;
    bool delayed = false;
    char tmp[4096];
    DWORD got;
    while (ReadFile(c->h, tmp, sizeof tmp, &got, NULL) && got > 0) {
        if (c->delay_on_blank && !delayed) {
            for (DWORD i = 0; i + 1 < got; i++) {
                if (tmp[i] == '\n' && tmp[i + 1] == '\n') {
                    delayed = true;
                    Sleep(400);
                    break;
                }
            }
        }
        /* Compact out pure blank lines from fill_log so stderr buffer stays small */
        for (DWORD i = 0; i < got; i++) {
            if (c->delay_on_blank && tmp[i] == '\n' && (c->len == 0 || c->buf[c->len - 1] == '\n'))
                continue;
            if (c->len + 1 < c->cap) c->buf[c->len++] = tmp[i];
        }
    }
    c->buf[c->len] = 0;
    return 0;
}

static int run_parent(const char *mode)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE out_r, out_w, err_r, err_w;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&err_r, &err_w, &sa, 0)) DIE("CreatePipe");
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, ARRAYSIZE(cmd), L"\"%ls\" child %hs", exe, mode);

    STARTUPINFOW si = { .cb = sizeof si, .dwFlags = STARTF_USESTDHANDLES,
                        .hStdInput = GetStdHandle(STD_INPUT_HANDLE), .hStdOutput = out_w, .hStdError = err_w };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) DIE("CreateProcessW");
    CloseHandle(out_w);
    CloseHandle(err_w);

    char *out_buf = calloc(1, 1 << 16);
    char *err_buf = calloc(1, 1 << 20);
    if (!out_buf || !err_buf) DIE("calloc");

    struct read_ctx oc = { out_r, out_buf, 1 << 16, 0, false };
    struct read_ctx ec = { err_r, err_buf, 1 << 20, 0, !strcmp(mode, "blocked") };
    HANDLE rt[2];
    rt[0] = CreateThread(NULL, 0, pipe_reader, &oc, 0, NULL);
    rt[1] = CreateThread(NULL, 0, pipe_reader, &ec, 0, NULL);
    WaitForMultipleObjects(2, rt, TRUE, 30000);
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(rt[0]); CloseHandle(rt[1]);
    CloseHandle(out_r); CloseHandle(err_r);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

    if (exit_code != 0) {
        printf("CHILD STDOUT:\n%s\nCHILD STDERR:\n%s\n", out_buf, err_buf);
        DIE("child exited %lu", (unsigned long)exit_code);
    }
    if (strstr(out_buf, "FRAME_TRACE_PERF SKIP")) {
        printf("%s", out_buf);
        free(out_buf); free(err_buf);
        return 0;
    }

    if (!strcmp(mode, "blocked")) {
        double p24 = -1, f25 = -1;
        const char *m = strstr(out_buf, "METRIC present24=");
        if (!m || sscanf(m, "METRIC present24=%lf frame25=%lf", &p24, &f25) != 2) {
            printf("STDOUT:\n%s\nSTDERR:\n%s\n", out_buf, err_buf);
            DIE("missing METRIC");
        }
        printf("BLOCKED present24=%.1fms frame25=%.1fms\n", p24, f25);
        if (p24 >= 80.0 || f25 >= 80.0) {
            printf("STDERR:\n%s\n", err_buf);
            DIE("present thread stalled by blocked stderr pipe (present24=%.1fms frame25=%.1fms)", p24, f25);
        }
        if (!strstr(err_buf, "] frame hitch: ") || !strstr(err_buf, "]   in that frame: ") || !strstr(err_buf, "] frames: 29 ")) {
            printf("STDERR:\n%s\n", err_buf);
            DIE("missing drained hitch/in-that-frame/summary line");
        }
        /* Must NOT report a 50+ ms log stall */
        for (const char *p = err_buf; (p = strstr(p, "log ")) != NULL; p += 4) {
            double lms = 0;
            if (sscanf(p, "log %lf ms", &lms) == 1 && lms >= 50.0) {
                printf("STDERR:\n%s\n", err_buf);
                DIE("unexpected log stall %.1f ms", lms);
            }
        }
        printf("TEST_FRAME_TRACE_PERF_1440 BLOCKED OK\n");
    } else if (!strcmp(mode, "naps")) {
        unsigned long long bait_rva = 0, real_lo = 0, real_hi = 0, real2_lo = 0, real2_hi = 0, watch_ns = 0;
        const char *si_s = strstr(out_buf, "STALE_INFO ");
        const char *wc_s = strstr(out_buf, "WATCH_CPU ");
        if (!si_s || sscanf(si_s, "STALE_INFO bait=0x%llx real_lo=0x%llx real_hi=0x%llx real2_lo=0x%llx real2_hi=0x%llx",
                            &bait_rva, &real_lo, &real_hi, &real2_lo, &real2_hi) != 5)
            DIE("missing STALE_INFO");
        if (!wc_s || sscanf(wc_s, "WATCH_CPU ns=%llu", &watch_ns) != 1)
            DIE("missing WATCH_CPU");
        printf("WATCH_CPU=%.2fms bait=0x%llx real=[0x%llx..0x%llx] real2=[0x%llx..0x%llx]\n",
               (double)watch_ns / 1e6, bait_rva, real_lo, real_hi, real2_lo, real2_hi);

        /* 1. Verify DedupNapper: asleep >= 10, no duplicate sites, >= 80% of asleep samples in top site */
        const char *dp = strstr(err_buf, "\"DedupNapper\"");
        if (!dp) { printf("STDERR:\n%s\n", err_buf); DIE("no DedupNapper line"); }
        const char *da = strstr(dp, "(asleep at ");
        const char *de = da ? strchr(da, '\n') : NULL;
        if (!da || !de) { printf("STDERR:\n%s\n", err_buf); DIE("no DedupNapper asleep clause"); }
        unsigned d_asleep = 0, d_looks = 0;
        if (sscanf(da, "(asleep at %u of %u looks: ", &d_asleep, &d_looks) != 2 || d_asleep < 10) {
            printf("DEDUP LINE: %.*s\n", (int)(de - da), da);
            DIE("DedupNapper asleep=%u looks=%u (< 10)", d_asleep, d_looks);
        }
        /* Parse all entries inside (asleep at ...: <entries>) */
        unsigned counts[8] = { 0 };
        unsigned long long rvas[8] = { 0 };
        int syscalls[8] = { 0 };
        int n_ent = 0;
        const char *colon = strstr(da, "looks: ");
        const char *cur = colon ? colon + 7 : de;
        while (cur < de && n_ent < 8) {
            const char *sc_p = strstr(cur, "(system call ");
            if (!sc_p || sc_p >= de) break;
            int sc_nr = atoi(sc_p + 13);
            const char *x_p = strstr(sc_p, " x");
            if (!x_p || x_p >= de) break;
            /* Backtrack from " x" to read count */
            const char *num = x_p;
            while (num > sc_p && num[-1] >= '0' && num[-1] <= '9') num--;
            unsigned cnt = (unsigned)atoi(num);
            unsigned long long rva = 0;
            const char *plus = strstr(sc_p, "+0x");
            if (plus && plus < x_p) rva = _strtoui64(plus + 3, NULL, 16);
            syscalls[n_ent] = sc_nr;
            rvas[n_ent] = rva;
            counts[n_ent] = cnt;
            n_ent++;
            cur = x_p + 2;
        }
        printf("DEDUP asleep=%u/%u entries=%d top=%u (rva=0x%llx)\n", d_asleep, d_looks, n_ent, n_ent ? counts[0] : 0, n_ent ? rvas[0] : 0);
        if (n_ent == 0) DIE("no nap entries parsed for DedupNapper");
        for (int i = 0; i < n_ent; i++) {
            for (int j = i + 1; j < n_ent; j++) {
                if (syscalls[i] == syscalls[j] && rvas[i] == rvas[j]) {
                    printf("DEDUP LINE: %.*s\n", (int)(de - da), da);
                    DIE("duplicate nap site syscall=%d rva=0x%llx", syscalls[i], rvas[i]);
                }
            }
        }
        if (counts[0] * 10 < d_asleep * 8) {
            printf("DEDUP LINE: %.*s\n", (int)(de - da), da);
            DIE("DedupNapper sample drop: top=%u of asleep=%u (< 80%%)", counts[0], d_asleep);
        }

        /* 2. Verify StaleNapper (alternating between real_nap_caller & real_nap_caller_alt with stale bait):
         * every attributed RVA must lie inside [real_lo..real_hi] or [real2_lo..real2_hi], NEVER bait_rva, with no duplicates */
        const char *sp = strstr(err_buf, "\"StaleNapper\"");
        if (!sp) { printf("STDERR:\n%s\n", err_buf); DIE("no StaleNapper line"); }
        const char *sa_p = strstr(sp, "(asleep at ");
        const char *se_p = sa_p ? strchr(sa_p, '\n') : NULL;
        if (!sa_p || !se_p) { printf("STDERR:\n%s\n", err_buf); DIE("no StaleNapper asleep clause"); }
        unsigned s_asleep = 0, s_looks = 0;
        if (sscanf(sa_p, "(asleep at %u of %u looks: ", &s_asleep, &s_looks) != 2 || s_asleep < 10) {
            printf("STALE LINE: %.*s\n", (int)(se_p - sa_p), sa_p);
            DIE("StaleNapper asleep=%u looks=%u (< 10)", s_asleep, s_looks);
        }
        int s_found = 0;
        unsigned s_total_cnt = 0;
        unsigned long long s_rvas[8] = { 0 };
        const char *s_cur = sa_p;
        while (s_cur < se_p && s_found < 8) {
            const char *mod_p = strstr(s_cur, "test_frame_trace_perf_1440.exe+0x");
            if (!mod_p || mod_p >= se_p) break;
            unsigned long long rva = _strtoui64(mod_p + strlen("test_frame_trace_perf_1440.exe+0x"), NULL, 16);
            const char *x_p = strstr(mod_p, " x");
            unsigned cnt = 0;
            if (x_p && x_p < se_p) {
                const char *num = x_p;
                while (num > mod_p && num[-1] >= '0' && num[-1] <= '9') num--;
                cnt = (unsigned)atoi(num);
            }
            const bool in1 = rva >= real_lo && rva <= real_hi;
            const bool in2 = rva >= real2_lo && rva <= real2_hi;
            if (rva == bait_rva || (!in1 && !in2)) {
                printf("STALE LINE: %.*s\n", (int)(se_p - sa_p), sa_p);
                DIE("StaleNapper misattributed caller: got 0x%llx (bait=0x%llx, expected [0x%llx..0x%llx] or [0x%llx..0x%llx])",
                    rva, bait_rva, real_lo, real_hi, real2_lo, real2_hi);
            }
            for (int k = 0; k < s_found; k++) {
                if (s_rvas[k] == rva) {
                    printf("STALE LINE: %.*s\n", (int)(se_p - sa_p), sa_p);
                    DIE("StaleNapper duplicate RVA 0x%llx", rva);
                }
            }
            s_rvas[s_found++] = rva;
            s_total_cnt += cnt;
            s_cur = mod_p + 33;
        }
        printf("STALE asleep=%u/%u sites=%d total=%u rva0=0x%llx rva1=0x%llx\n",
               s_asleep, s_looks, s_found, s_total_cnt, s_found > 0 ? s_rvas[0] : 0, s_found > 1 ? s_rvas[1] : 0);
        if (s_found < 1 || s_total_cnt * 10 < s_asleep * 8) {
            printf("STALE LINE: %.*s\n", (int)(se_p - sa_p), sa_p);
            DIE("StaleNapper insufficient attributed samples: sites=%d total=%u asleep=%u", s_found, s_total_cnt, s_asleep);
        }

        /* 3. Verify tt-frame-watch CPU overhead stayed reasonable (< 60 ms during 250 ms hitch with 20 threads) */
        if (watch_ns > 60000000ull) {
            DIE("tt-frame-watch CPU too high: %.2f ms (> 60 ms)", (double)watch_ns / 1e6);
        }
        printf("TEST_FRAME_TRACE_PERF_1440 NAPS OK\n");
    }

    free(out_buf);
    free(err_buf);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "child"))
        return run_child(argv[2]);
    const char *mode = argc >= 2 ? argv[1] : "blocked";
    return run_parent(mode);
}
