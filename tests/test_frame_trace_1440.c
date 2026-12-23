/*
 * Frame times in the log (src/frame_trace.cpp): one hitch line for one long frame, naming where its time went.
 *
 * Presents a headless Vulkan swapchain (lavapipe; "gl": SwapBuffers on a window) every 12 ms with one long frame:
 *   sleep     Sleep(100) between two presents
 *   pipeline  90 ms of vkCreateComputePipelines on the presenting thread
 *   thread    the same on another thread, which the presenting one waits for
 *   calls     as sleep, with calls that can stall a game: the summary counts them
 *   uneven    no long frame: 4 ms and 9 ms in turn
 *   gl        Sleep(100) between two SwapBuffers
 * It prints how many frames were hitches, and how many differed a lot from the one before, by its own clock ("at least-at most": this clock and Titania's are not read at
 * the same moment), so a machine under load cannot change the verdict; frame_trace_check.sh compares that with the log.
 */
#define WIN32_LEAN_AND_MEAN
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <vulkan/vulkan.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WARM 24
#define FRAMES 30
#define DIE(...) do { printf("FAIL: " __VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); exit(1); } while (0)
#define VK(call) do { VkResult r_ = (call); if (r_ != VK_SUCCESS) DIE("%s -> %d", #call, (int)r_); } while (0)

static double now_ms(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c);
    QueryPerformanceFrequency(&f);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}
static int cmp(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }

static double length[FRAMES + 1], last_present;
static int frames;
static void presented(void)
{
    double t = now_ms();
    if (last_present != 0 && frames < FRAMES + 1) length[frames++] = t - last_present;
    last_present = t;
}
/* the documented rule: at least 10 ms and more than 2.5 times the median of the last 32 frames, from the 17th on.
 * off: by how much the two clocks may differ on one frame */
static int hitches(double off)
{
    int n = 0;
    for (int i = 16; i < frames; i++) {
        double s[FRAMES + 1];
        memcpy(s, length, (size_t)i * sizeof *s);
        qsort(s, (size_t)i, sizeof *s, cmp);
        n += length[i] + off >= 10 && length[i] + off > 2.5 * s[i / 2];
    }
    return n;
}

/* frames more than 1.5 times longer or shorter than the one before, by at least 1 ms */
static int changes(double off)
{
    int n = 0;
    for (int i = 1; i < frames; i++) {
        double lo = min(length[i], length[i - 1]) - off, hi = max(length[i], length[i - 1]) + off;
        n += hi > 1.5 * lo && hi - lo >= 1;
    }
    return n;
}

static HMODULE vk;
static PFN_vkGetInstanceProcAddr gipa;
static PFN_vkGetDeviceProcAddr gdpa;
static VkInstance inst;
static VkDevice dev;
#define IFN(n) PFN_##n n = (PFN_##n)(void *)gipa(inst, #n); if (!n) DIE("no %s", #n)
#define DFN(n) PFN_##n n = (PFN_##n)(void *)gdpa(dev, #n); if (!n) DIE("no %s", #n)
#define EXPORTED(n) PFN_##n n = (PFN_##n)(void *)GetProcAddress(vk, #n); if (!n) DIE("no export %s", #n)

static VkPipelineLayout layout;
static VkShaderModule module;
static DWORD WINAPI make_pipelines(void *unused)
{
    EXPORTED(vkCreateComputePipelines);   /* (a program linked with vulkan-1.lib calls the exports) */
    DFN(vkDestroyPipeline);
    (void)unused;
    VkComputePipelineCreateInfo ci = { .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, .layout = layout,
        .stage = { .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = module, .pName = "main" } };
    enum { BATCH = 64 };
    VkComputePipelineCreateInfo many[BATCH];
    VkPipeline p[BATCH];
    for (int i = 0; i < BATCH; i++) many[i] = ci;
    double spent = 0;
    for (int calls = 0; spent < 90 || calls < 2; calls++) {   /* (two: the line then says how many) */
        double t = now_ms();
        VK(vkCreateComputePipelines(dev, VK_NULL_HANDLE, BATCH, many, NULL, p));
        spent += now_ms() - t;
        for (int i = 0; i < BATCH; i++) vkDestroyPipeline(dev, p[i], NULL);
    }
    return 0;
}

static HWND window(void)
{
    WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"frametrace", .style = CS_OWNDC };
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"frametrace", L"frametrace", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    if (!h) DIE("CreateWindow");
    return h;
}

static LONG CALLBACK go_on(EXCEPTION_POINTERS *e) { return e->ExceptionRecord->ExceptionCode == 0xE0001440 ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH; }
static DWORD WINAPI nothing(void *arg) { (void)arg; return 0; }
/* 50 VirtualAlloc (and what starting a thread takes), 40 VirtualProtect, 50 VirtualFree, 6 files opened, 9 failed opens, 3 threads, 4 exceptions */
static void many_calls(void)
{
    char *p[50];
    WCHAR me[MAX_PATH];
    DWORD old;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    for (int i = 0; i < 50; i++) if (!(p[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) DIE("VirtualAlloc");
    for (int i = 0; i < 40; i++) if (!VirtualProtect(p[i], 0x1000, PAGE_READONLY, &old)) DIE("VirtualProtect");
    for (int i = 0; i < 50; i++) if (!VirtualFree(p[i], 0, MEM_RELEASE)) DIE("VirtualFree");
    for (int i = 0; i < 6; i++) {
        HANDLE f = CreateFileW(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) DIE("CreateFileW");
        CloseHandle(f);
    }
    for (int i = 0; i < 9; i++) if (CreateFileW(L"C:\\no such file", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE) DIE("no such file");
    for (int i = 0; i < 3; i++) {
        HANDLE t = CreateThread(NULL, 0, nothing, NULL, 0, NULL);
        if (!t || WaitForSingleObject(t, 20000) != WAIT_OBJECT_0) DIE("thread");
        CloseHandle(t);
    }
    void *veh = AddVectoredExceptionHandler(1, go_on);
    for (int i = 0; i < 4; i++) RaiseException(0xE0001440, 0, 0, NULL);
    RemoveVectoredExceptionHandler(veh);
}
static void long_frame(const char *mode)
{
    if (!strcmp(mode, "calls")) many_calls();
    if (!strcmp(mode, "pipeline")) make_pipelines(NULL);
    else if (!strcmp(mode, "thread")) {
        HANDLE t = CreateThread(NULL, 0, make_pipelines, NULL, 0, NULL);
        if (!t || WaitForSingleObject(t, 20000) != WAIT_OBJECT_0) DIE("thread");
        CloseHandle(t);
    } else Sleep(100);
}

static int vulkan(const char *mode)
{
    if (!(vk = LoadLibraryW(L"vulkan-1.dll"))) DIE("vulkan-1.dll");
    gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    IFN(vkCreateInstance);
    const char *iext[] = { "VK_KHR_surface", "VK_KHR_win32_surface" }, *dext[] = { "VK_KHR_swapchain" };
    VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app,
                                 .enabledExtensionCount = 2, .ppEnabledExtensionNames = iext };
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) { printf("FRAME_TRACE SKIP (no Vulkan driver)\n"); return 0; }
    IFN(vkEnumeratePhysicalDevices); IFN(vkGetPhysicalDeviceQueueFamilyProperties); IFN(vkCreateDevice); IFN(vkGetDeviceProcAddr);
    IFN(vkCreateWin32SurfaceKHR); IFN(vkGetPhysicalDeviceSurfaceSupportKHR); IFN(vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
    IFN(vkGetPhysicalDeviceSurfaceFormatsKHR); IFN(vkDestroySurfaceKHR); IFN(vkDestroyInstance);
    gdpa = vkGetDeviceProcAddr;
    uint32_t n = 1, qf = 0;
    VkPhysicalDevice pd;
    if (vkEnumeratePhysicalDevices(inst, &n, &pd) < 0 || !n) { printf("FRAME_TRACE SKIP (no Vulkan device)\n"); return 0; }
    VkQueueFamilyProperties qp[16];
    n = 16;
    vkGetPhysicalDeviceQueueFamilyProperties(pd, &n, qp);
    while (qf < n && !(qp[qf].queueFlags & VK_QUEUE_GRAPHICS_BIT)) qf++;
    HWND hwnd = window();
    VkSurfaceKHR surf;
    VkWin32SurfaceCreateInfoKHR wsi = { .sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, .hinstance = GetModuleHandleW(NULL), .hwnd = hwnd };
    VK(vkCreateWin32SurfaceKHR(inst, &wsi, NULL, &surf));
    VkBool32 can = VK_FALSE;
    VK(vkGetPhysicalDeviceSurfaceSupportKHR(pd, qf, surf, &can));
    if (!can) { printf("FRAME_TRACE SKIP (the driver cannot present)\n"); return 0; }
    float prio = 1;
    VkDeviceQueueCreateInfo dq = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = qf, .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo dci = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &dq,
                               .enabledExtensionCount = 1, .ppEnabledExtensionNames = dext };
    VK(vkCreateDevice(pd, &dci, NULL, &dev));
    DFN(vkGetDeviceQueue); DFN(vkCreateSwapchainKHR); DFN(vkGetSwapchainImagesKHR); DFN(vkAcquireNextImageKHR); DFN(vkQueuePresentKHR);
    DFN(vkCreateFence); DFN(vkWaitForFences); DFN(vkResetFences); DFN(vkCreateShaderModule); DFN(vkCreatePipelineLayout);
    DFN(vkCreateCommandPool); DFN(vkAllocateCommandBuffers); DFN(vkBeginCommandBuffer); DFN(vkCmdPipelineBarrier); DFN(vkEndCommandBuffer);
    DFN(vkQueueSubmit); DFN(vkDeviceWaitIdle); DFN(vkDestroySwapchainKHR); DFN(vkDestroyDevice);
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
    VkCommandBufferAllocateInfo cai = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = pool, .commandBufferCount = n };
    VK(vkAllocateCommandBuffers(dev, &cai, cb));
    static const uint32_t spirv[] = {   /* a compute shader that does nothing */
        0x07230203, 0x00010000, 0, 5, 0, 2 << 16 | 17, 1, 3 << 16 | 14, 0, 1, 5 << 16 | 15, 5, 3, 0x6e69616d, 0,
        6 << 16 | 16, 3, 17, 1, 1, 1, 2 << 16 | 19, 1, 3 << 16 | 33, 2, 1, 5 << 16 | 54, 1, 3, 0, 2, 2 << 16 | 248, 4, 1 << 16 | 253, 1 << 16 | 56 };
    VkShaderModuleCreateInfo smi = { .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = sizeof spirv, .pCode = spirv };
    VK(vkCreateShaderModule(dev, &smi, NULL, &module));
    VkPipelineLayoutCreateInfo pli = { .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO };
    VK(vkCreatePipelineLayout(dev, &pli, NULL, &layout));

    for (int f = 0; f < FRAMES; f++) {
        if (!strcmp(mode, "uneven")) Sleep(f % 2 ? 9 : 4);
        else if (f == WARM) long_frame(mode);
        else Sleep(12);
        uint32_t i;
        static int ready[16];
        VK(vkAcquireNextImageKHR(dev, sc, 5000000000ull, VK_NULL_HANDLE, fence, &i));
        VK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull));
        VK(vkResetFences(dev, 1, &fence));
        if (!ready[i]) {   /* its first use: the layout a present needs */
            VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
            VkImageMemoryBarrier b = { .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                                       .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                       .image = img[i], .subresourceRange = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
            VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cb[i] };
            VK(vkBeginCommandBuffer(cb[i], &bi));
            vkCmdPipelineBarrier(cb[i], VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b);
            VK(vkEndCommandBuffer(cb[i]));
            VK(vkQueueSubmit(queue, 1, &si, fence));
            VK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull));
            VK(vkResetFences(dev, 1, &fence));
            ready[i] = 1;
        }
        VkPresentInfoKHR pi = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .swapchainCount = 1, .pSwapchains = &sc, .pImageIndices = &i };
        VK(vkQueuePresentKHR(queue, &pi));
        presented();
    }
    VK(vkDeviceWaitIdle(dev));
    vkDestroySwapchainKHR(dev, sc, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroySurfaceKHR(inst, surf, NULL);
    vkDestroyInstance(inst, NULL);
    DestroyWindow(hwnd);
    return 1;
}

static int gl(void)
{
    HWND hwnd = window();
    HDC dc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd = { .nSize = sizeof pfd, .nVersion = 1, .dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, .cColorBits = 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    if (!pf || !SetPixelFormat(dc, pf, &pfd)) { printf("FRAME_TRACE SKIP (no OpenGL)\n"); return 0; }
    HMODULE ogl = LoadLibraryW(L"opengl32.dll");
    HGLRC (WINAPI *create)(HDC) = (void *)GetProcAddress(ogl, "wglCreateContext");
    BOOL (WINAPI *current)(HDC, HGLRC) = (void *)GetProcAddress(ogl, "wglMakeCurrent");
    PROC (WINAPI *proc)(LPCSTR) = (void *)GetProcAddress(ogl, "wglGetProcAddress");
    HGLRC rc = create(dc);
    if (!rc || !current(dc, rc)) DIE("wglMakeCurrent");
    BOOL (WINAPI *interval)(int) = (void *)proc("wglSwapIntervalEXT");
    if (interval) interval(0);
    for (int f = 0; f < FRAMES; f++) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(f == WARM ? 100 : 12);
        if (!SwapBuffers(dc)) DIE("SwapBuffers");
        presented();
    }
    current(NULL, NULL);
    return 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "sleep";
    if (!(!strcmp(mode, "gl") ? gl() : vulkan(mode))) return 0;
    printf("FRAME_TRACE OK hitches=%d-%d changes=%d-%d\n", hitches(-5), hitches(5), changes(-1), changes(1));
    return 0;
}
