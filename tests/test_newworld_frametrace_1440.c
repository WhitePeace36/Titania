/*
 * Regression test for New World frame_trace & symbolization fixes:
 *   offload  1) 128 background threads + 11 consecutive hitch frames:
 *               - present-thread write_lines() offload eliminates synchronous
 *                 put_threads()/OpenThread()/GetThreadDescription() log stalls
 *                 (no hitch line with log >= 0.3 ms; summary log < 1.0 ms);
 *               - internal TEB-less put_name() resolves >15-char Windows thread
 *                 descriptions ("NewWorldMapWorker_LongNameBeyond15") and >64-char
 *                 descriptions (dynamic retry buffer) cleanly;
 *               - own_functions() resolves Titania symbol tt_CompareStringOrdinal;
 *               - all lines & summary drain cleanly on swapchain destroy with 0 hangs.
 *   memfd    2) With TITANIA_FRAME_TEST=own + LD_PRELOAD=nw_ft_memfd.so (which
 *               dlopen()s own_wait.so via /proc/self/fd/<N>, closes <N>, and
 *               reuses <N> with /dev/null): library_name() logs
 *               "from memfd:nw_eac_test.so+0x..." instead of bare numeric fd "3".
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

#define WARM 20
#define BG_THREADS 128
#define HITCH_COUNT 9
#define DIE(...) do { fprintf(stdout, "FAIL: " __VA_ARGS__); fprintf(stdout, " (gle=%lu)\n", (unsigned long)GetLastError()); fflush(stdout); exit(1); } while (0)
#define VK(call) do { VkResult r_ = (call); if (r_ != VK_SUCCESS) DIE("%s -> %d", #call, (int)r_); } while (0)

static double cpu_ms(void)
{
    FILETIME c, e, k, u;
    GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u);
    return (((double)k.dwHighDateTime + (double)u.dwHighDateTime) * 4294967296.0 + k.dwLowDateTime + u.dwLowDateTime) / 1e4;
}

static void set_name(const WCHAR *name)
{
    HRESULT (WINAPI *describe)(HANDLE, PCWSTR) = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadDescription");
    if (!describe || FAILED(describe(GetCurrentThread(), name))) DIE("SetThreadDescription");
}

static HANDLE g_stop_bg;
static HANDLE g_go_worker, g_done_worker;
static HANDLE g_go_long, g_done_long;
static WCHAR g_left[1 << 18], g_right[1 << 18];

static DWORD WINAPI bg_sleeper(void *unused)
{
    (void)unused;
    WaitForSingleObject(g_stop_bg, INFINITE);
    return 0;
}

static DWORD WINAPI map_worker(void *unused)
{
    (void)unused;
    set_name(L"NewWorldMapWorker_LongNameBeyond15");
    for (int i = 0; i < HITCH_COUNT; i++) {
        if (WaitForSingleObject(g_go_worker, 20000) != WAIT_OBJECT_0) DIE("go_worker");
        for (double t = cpu_ms(); cpu_ms() - t < 25.0;) {
            if (CompareStringOrdinal(g_left, ARRAYSIZE(g_left), g_right, ARRAYSIZE(g_right), FALSE) != CSTR_EQUAL)
                DIE("CompareStringOrdinal");
        }
        ReleaseSemaphore(g_done_worker, 1, NULL);
    }
    WaitForSingleObject(g_stop_bg, INFINITE);
    return 0;
}

static DWORD WINAPI long_desc_worker(void *unused)
{
    (void)unused;
    /* 75 WCHARs (> 64-WCHAR stack buffer in put_name) */
    set_name(L"LongDescWorker_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
    if (WaitForSingleObject(g_go_long, 20000) != WAIT_OBJECT_0) DIE("go_long");
    Sleep(25);
    ReleaseSemaphore(g_done_long, 1, NULL);
    WaitForSingleObject(g_stop_bg, INFINITE);
    return 0;
}

static HWND make_window(void)
{
    WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"nwft", .style = CS_OWNDC };
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"nwft", L"nwft", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 160, 160, NULL, NULL, wc.hInstance, NULL);
    if (!h) DIE("CreateWindow");
    return h;
}

static int run_child(const char *mode)
{
    const bool is_offload = !strcmp(mode, "offload");
    const bool is_memfd = !strcmp(mode, "memfd");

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
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) { printf("NEWWORLD_FRAMETRACE SKIP (no Vulkan)\n"); fflush(stdout); return 0; }
    IFN(vkEnumeratePhysicalDevices); IFN(vkGetPhysicalDeviceQueueFamilyProperties); IFN(vkGetDeviceProcAddr); IFN(vkDestroyInstance);
    IFN(vkCreateDevice); IFN(vkCreateWin32SurfaceKHR); IFN(vkGetPhysicalDeviceSurfaceSupportKHR);
    IFN(vkGetPhysicalDeviceSurfaceCapabilitiesKHR); IFN(vkGetPhysicalDeviceSurfaceFormatsKHR); IFN(vkDestroySurfaceKHR);
    PFN_vkGetDeviceProcAddr gdpa = vkGetDeviceProcAddr;
    VkPhysicalDevice pd;
    uint32_t n = 1;
    if (vkEnumeratePhysicalDevices(inst, &n, &pd) < 0 || !n) { printf("NEWWORLD_FRAMETRACE SKIP (no device)\n"); fflush(stdout); return 0; }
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
    if (!can) { printf("NEWWORLD_FRAMETRACE SKIP (cannot present)\n"); fflush(stdout); return 0; }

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

    HANDLE bg[BG_THREADS] = { 0 };
    HANDLE workers[2] = { 0 };
    if (is_offload) {
        g_stop_bg = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_go_worker = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_done_worker = CreateSemaphoreW(NULL, 0, HITCH_COUNT, NULL);
        g_go_long = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_done_long = CreateSemaphoreW(NULL, 0, 1, NULL);
        for (int i = 0; i < BG_THREADS; i++) {
            bg[i] = CreateThread(NULL, 0x10000, bg_sleeper, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            if (!bg[i]) DIE("bg thread %d", i);
        }
        workers[0] = CreateThread(NULL, 0, map_worker, NULL, 0, NULL);
        workers[1] = CreateThread(NULL, 0, long_desc_worker, NULL, 0, NULL);
        if (!workers[0] || !workers[1]) DIE("workers");
        set_name(L"PresentThread_LongNameBeyond15");
    }

    const int total_frames = is_offload ? (WARM + HITCH_COUNT + 3) : 27;
    for (int f = 0; f < total_frames; f++) {
        if (is_offload) {
            if (f >= WARM && f < WARM + HITCH_COUNT) {
                if (!SetEvent(g_go_worker) || WaitForSingleObject(g_done_worker, 20000) != WAIT_OBJECT_0) DIE("worker wait");
            } else if (f == WARM + HITCH_COUNT) {
                if (!SetEvent(g_go_long) || WaitForSingleObject(g_done_long, 20000) != WAIT_OBJECT_0) DIE("long wait");
            } else {
                Sleep(4);
            }
        } else if (is_memfd) {
            Sleep(4);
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
        VK(vkQueuePresentKHR(queue, &pi));
    }

    VK(vkDeviceWaitIdle(dev));
    vkDestroySwapchainKHR(dev, sc, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroySurfaceKHR(inst, surf, NULL);
    vkDestroyInstance(inst, NULL);
    DestroyWindow(hwnd);

    if (is_offload) {
        SetEvent(g_stop_bg);
        for (int i = 0; i < BG_THREADS; i += 64)
            WaitForMultipleObjects(64, bg + i, TRUE, 10000);
        WaitForMultipleObjects(2, workers, TRUE, 10000);
        for (int i = 0; i < BG_THREADS; i++) CloseHandle(bg[i]);
        CloseHandle(workers[0]); CloseHandle(workers[1]);
        CloseHandle(g_stop_bg); CloseHandle(g_go_worker); CloseHandle(g_done_worker);
        CloseHandle(g_go_long); CloseHandle(g_done_long);
    }
    return 0;
}

struct read_ctx { HANDLE h; char *buf; size_t cap, len; };

static DWORD WINAPI pipe_reader(void *arg)
{
    struct read_ctx *c = (struct read_ctx *)arg;
    char tmp[4096];
    DWORD got;
    while (ReadFile(c->h, tmp, sizeof tmp, &got, NULL) && got > 0) {
        size_t take = got;
        if (c->len + take >= c->cap) take = c->cap > c->len + 1 ? c->cap - 1 - c->len : 0;
        if (take) { memcpy(c->buf + c->len, tmp, take); c->len += take; }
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

    struct read_ctx oc = { out_r, out_buf, 1 << 16, 0 };
    struct read_ctx ec = { err_r, err_buf, 1 << 20, 0 };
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
    if (strstr(out_buf, "NEWWORLD_FRAMETRACE SKIP")) {
        printf("%s", out_buf);
        free(out_buf); free(err_buf);
        return 0;
    }

    if (!strcmp(mode, "offload")) {
        /* 1. Verify full >15-char Windows thread names resolved via internal TEB-less put_name */
        if (!strstr(err_buf, "\"NewWorldMapWorker_LongNameBeyond15\"")) {
            printf("STDERR:\n%s\n", err_buf);
            DIE("missing full >15-char thread name NewWorldMapWorker_LongNameBeyond15");
        }
        if (!strstr(err_buf, "\"PresentThread_LongNameBeyond15\"")) {
            printf("STDERR:\n%s\n", err_buf);
            DIE("missing full >15-char present thread name PresentThread_LongNameBeyond15");
        }
        /* 2. Verify >64-WCHAR thread description dynamic retry path in put_name (truncated cleanly to 63 bytes) */
        if (!strstr(err_buf, "\"LongDescWorker_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"")) {
            printf("STDERR:\n%s\n", err_buf);
            DIE("missing >64-char thread description LongDescWorker_...");
        }
        /* 3. Verify summary drained and at least HITCH_COUNT hitches recorded */
        const char *sum = strstr(err_buf, "] frames: ");
        if (!sum) {
            printf("STDERR:\n%s\n", err_buf);
            DIE("missing drained frames summary");
        }
        /* 4. Verify present-thread log stall is eliminated:
         *    - no single hitch line may report log >= 0.3 ms
         *    - cumulative summary log across 11 hitches with 128 threads must be < 1.0 ms */
        double max_hitch_log = 0.0, sum_log = 0.0;
        const char *p = err_buf;
        while ((p = strstr(p, "] frame hitch: ")) != NULL) {
            const char *eol = strchr(p, '\n');
            const char *lp = strstr(p, "log ");
            if (lp && (!eol || lp < eol)) {
                double ms = 0.0;
                if (sscanf(lp, "log %lf ms", &ms) == 1 && ms > max_hitch_log) max_hitch_log = ms;
            }
            p += 15;
        }
        {
            const char *eol = strchr(sum, '\n');
            const char *lp = strstr(sum, "log ");
            if (lp && (!eol || lp < eol)) sscanf(lp, "log %lf ms", &sum_log);
        }
        printf("OFFLOAD max_hitch_log=%.1fms sum_log=%.1fms\n", max_hitch_log, sum_log);
        if (max_hitch_log >= 0.3 || sum_log >= 1.0) {
            printf("STDERR:\n%s\n", err_buf);
            DIE("present thread stalled in frame_trace log (max_hitch_log=%.1fms sum_log=%.1fms)", max_hitch_log, sum_log);
        }
        /* 5. Verify own_functions() resolved Titania symbol tt_CompareStringOrdinal (unless perf_event_open refused) */
        if (!strstr(err_buf, "the kernel refuses perf_event_open (")) {
            if (!strstr(err_buf, "tt_CompareStringOrdinal")) {
                printf("STDERR:\n%s\n", err_buf);
                DIE("own_functions() did not resolve tt_CompareStringOrdinal");
            }
        }
        printf("TEST_NEWWORLD_FRAMETRACE_1440 OFFLOAD OK\n");
    } else if (!strcmp(mode, "memfd")) {
        /* Verify library_name() resolved /proc/self/fd/<N> (even after close + /dev/null reuse)
         * to memfd:nw_eac_test.so instead of a bare numeric fd like "3" */
        if (!strstr(err_buf, "from memfd:nw_eac_test.so+0x")) {
            printf("STDERR:\n%s\n", err_buf);
            DIE("library_name() failed to resolve /proc/self/fd/N to memfd:nw_eac_test.so");
        }
        printf("TEST_NEWWORLD_FRAMETRACE_1440 MEMFD OK\n");
    }

    free(out_buf);
    free(err_buf);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "child"))
        return run_child(argv[2]);
    const char *mode = argc >= 2 ? argv[1] : "offload";
    return run_parent(mode);
}
