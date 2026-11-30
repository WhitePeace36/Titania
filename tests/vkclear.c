/* Win32 window + VK_KHR_win32_surface swapchain: clears to a changing color and presents.
 * This is the same path DXVK/VKD3D-Proton take (minus the shader compiler). */
#include <stdio.h>
#include <string.h>
#include "vk_common.h"

static int running = 1;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY) { running = 0; PostQuitMessage(0); return 0; }
    if (m == WM_KEYDOWN && w == VK_ESCAPE) { DestroyWindow(h); return 0; }
    return DefWindowProcW(h, m, w, l);
}
#define CHECK(x) do { VkResult r_ = (x); if (r_ < 0) { printf("%s failed: %d\n", #x, r_); return 1; } } while (0)

/* "vkclear.exe N remote": this process owns the window, a second one ("N child <hwnd>") presents
 * into it, as Chromium's GPU process does into the browser's window */
static int remote_parent(int frames, HWND hwnd)
{
    char cmd[MAX_PATH + 64]; GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " %d child %p", frames, (void *)hwnd);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("CreateProcess failed\n"); return 1; }
    for (;;) {   /* keep the window responsive while the other process presents */
        DWORD w = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 60000, QS_ALLINPUT);
        if (w != WAIT_OBJECT_0 + 1) break;
        MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    GetExitCodeProcess(pi.hProcess, &code);
    printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
    DestroyWindow(hwnd);
    return code ? 1 : 0;
}

int main(int argc, char **argv)
{
    int frames_wanted = argc > 1 ? atoi(argv[1]) : 120;
    HWND foreign = argc > 3 && !strcmp(argv[2], "child") ? (HWND)(ULONG_PTR)strtoull(argv[3], NULL, 16) : NULL;
    if (!vk_init()) return 1;
    WNDCLASSEXW wc = { sizeof wc, 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"VkClear", NULL };
    RegisterClassExW(&wc);
    HWND hwnd;
    int fullscreen = argc > 2 && !strcmp(argv[2], "fs");
    /* "vkclear.exe N immediate": vsync off (IMMEDIATE where offered, else MAILBOX), as DXVK and
     * VKD3D-Proton present with sync interval 0 */
    int immediate = argc > 2 && !strcmp(argv[2], "immediate");
    /* "... immediate unpaced": vsync off must not be paced to the refresh rate (on compositors that
     * release buffers promptly, such as Weston) */
    int unpaced = immediate && argc > 3 && !strcmp(argv[3], "unpaced");
    if (foreign) {
        hwnd = foreign;
        DWORD opid = 0; GetWindowThreadProcessId(hwnd, &opid);
        printf("presenting into window %p of process %lu\n", (void *)hwnd, opid);
    } else if (fullscreen) {
        /* classic exclusive-fullscreen game: change mode to 800x600, cover the monitor with a popup */
        DEVMODEW dm = { .dmSize = sizeof dm, .dmFields = DM_PELSWIDTH | DM_PELSHEIGHT, .dmPelsWidth = 800, .dmPelsHeight = 600 };
        LONG cds = ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN);
        printf("ChangeDisplaySettings(800x600) = %ld, SM_CXSCREEN=%d SM_CYSCREEN=%d\n", cds, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        hwnd = CreateWindowExW(WS_EX_TOPMOST, L"VkClear", L"Titania fullscreen", WS_POPUP | WS_VISIBLE, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), NULL, NULL, wc.hInstance, NULL);
    } else {
        RECT rc = { 0, 0, 800, 450 }; AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
        hwnd = CreateWindowExW(0, L"VkClear", L"Titania Vulkan clear", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, rc.right - rc.left, rc.bottom - rc.top, NULL, NULL, wc.hInstance, NULL);
    }
    { MSG m; for (int i = 0; i < 20; i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); } }
    if (argc > 2 && !strcmp(argv[2], "remote")) return remote_parent(frames_wanted, hwnd);

    LOAD(NULL, vkCreateInstance);
    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkclear", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, iexts };
    VkInstance inst; CHECK(vkCreateInstance(&ici, NULL, &inst));
    LOAD(inst, vkCreateWin32SurfaceKHR); LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceSurfaceSupportKHR); LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilitiesKHR); LOAD(inst, vkGetPhysicalDeviceSurfaceFormatsKHR);
    LOAD(inst, vkCreateDevice); LOAD(inst, vkGetDeviceProcAddr); LOAD(inst, vkGetPhysicalDeviceProperties);
    LOAD(inst, vkGetPhysicalDeviceWin32PresentationSupportKHR); LOAD(inst, vkGetPhysicalDeviceSurfacePresentModesKHR);

    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, hwnd };
    VkSurfaceKHR surf; CHECK(vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf));
    /* like a real app: the first device with a graphics queue that can present to this surface
     * (with several GPUs, one may be unable to present to the compositor, e.g. no dma-buf) */
    uint32_t n = 8; VkPhysicalDevice pds[8], pd = VK_NULL_HANDLE; vkEnumeratePhysicalDevices(inst, &n, pds);
    VkPhysicalDeviceProperties props; uint32_t qi = 0;
    for (uint32_t d = 0; d < n && !pd; d++) {
        uint32_t nq = 8; VkQueueFamilyProperties qf[8]; vkGetPhysicalDeviceQueueFamilyProperties(pds[d], &nq, qf);
        vkGetPhysicalDeviceProperties(pds[d], &props);
        for (qi = 0; qi < nq; qi++) {
            VkBool32 sup = 0; vkGetPhysicalDeviceSurfaceSupportKHR(pds[d], qi, surf, &sup);
            if (sup && (qf[qi].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { pd = pds[d]; break; }
        }
        if (!pd) printf("device: %s cannot present to this surface\n", props.deviceName);
    }
    if (!pd) { printf("no device can present to the surface\n"); return 1; }
    printf("device: %s, present queue family %u, win32 presentation support %u\n", props.deviceName, qi, vkGetPhysicalDeviceWin32PresentationSupportKHR(pd, qi));
    float prio = 1;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qi, 1, &prio };
    const char *dexts[] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, dexts, NULL };
    VkDevice dev; CHECK(vkCreateDevice(pd, &dci, NULL, &dev));
#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkGetDeviceQueue); DLOAD(vkCreateSwapchainKHR); DLOAD(vkGetSwapchainImagesKHR); DLOAD(vkAcquireNextImageKHR); DLOAD(vkQueuePresentKHR);
    DLOAD(vkCreateCommandPool); DLOAD(vkAllocateCommandBuffers); DLOAD(vkBeginCommandBuffer); DLOAD(vkEndCommandBuffer); DLOAD(vkCmdPipelineBarrier);
    DLOAD(vkCmdClearColorImage); DLOAD(vkQueueSubmit); DLOAD(vkCreateFence); DLOAD(vkWaitForFences); DLOAD(vkResetFences); DLOAD(vkCreateSemaphore);
    DLOAD(vkResetCommandBuffer); DLOAD(vkDeviceWaitIdle); DLOAD(vkDestroySwapchainKHR);
    VkQueue q; vkGetDeviceQueue(dev, qi, 0, &q);

    VkSurfaceCapabilitiesKHR caps; vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps);
    RECT cr; GetClientRect(hwnd, &cr);
    printf("surface currentExtent %ux%u (client %ldx%ld), images %u..%u\n", caps.currentExtent.width, caps.currentExtent.height, cr.right, cr.bottom, caps.minImageCount, caps.maxImageCount);
    uint32_t nf = 16; VkSurfaceFormatKHR fmts[16]; vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &nf, fmts);
    VkSwapchainCreateInfoKHR sw = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, surf, caps.minImageCount + 1, fmts[0].format, fmts[0].colorSpace,
        caps.currentExtent, 1, VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        caps.currentTransform, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, VK_NULL_HANDLE };
    if (caps.maxImageCount && sw.minImageCount > caps.maxImageCount) sw.minImageCount = caps.maxImageCount;
    if (immediate) {
        uint32_t nm = 8; VkPresentModeKHR modes[8]; vkGetPhysicalDeviceSurfacePresentModesKHR(pd, surf, &nm, modes);
        for (uint32_t i = 0; i < nm; i++) if (modes[i] == VK_PRESENT_MODE_MAILBOX_KHR && sw.presentMode == VK_PRESENT_MODE_FIFO_KHR) sw.presentMode = modes[i];
        for (uint32_t i = 0; i < nm; i++) if (modes[i] == VK_PRESENT_MODE_IMMEDIATE_KHR) sw.presentMode = modes[i];
        printf("present mode %d (%u modes offered)\n", sw.presentMode, nm);
    }
    VkSwapchainKHR chain; CHECK(vkCreateSwapchainKHR(dev, &sw, NULL, &chain));
    uint32_t ni = 8; VkImage imgs[8]; vkGetSwapchainImagesKHR(dev, chain, &ni, imgs);
    printf("swapchain: %u images, format %d\n", ni, fmts[0].format);

    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, qi };
    VkCommandPool pool; vkCreateCommandPool(dev, &pci, NULL, &pool);
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    VkCommandBuffer cmd; vkAllocateCommandBuffers(dev, &cai, &cmd);
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, VK_FENCE_CREATE_SIGNALED_BIT };
    VkFence fence; vkCreateFence(dev, &fci, NULL, &fence);
    VkSemaphoreCreateInfo semi = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
    VkSemaphore acq, done; vkCreateSemaphore(dev, &semi, NULL, &acq); vkCreateSemaphore(dev, &semi, NULL, &done);

    LARGE_INTEGER f0, t0, t1; QueryPerformanceFrequency(&f0); QueryPerformanceCounter(&t0);
    int frames = 0;
    while (running && frames < frames_wanted) {
        MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        if (!running) break;
        vkWaitForFences(dev, 1, &fence, VK_TRUE, UINT64_MAX); vkResetFences(dev, 1, &fence);
        uint32_t idx; VkResult ar = vkAcquireNextImageKHR(dev, chain, UINT64_MAX, acq, VK_NULL_HANDLE, &idx);
        if (ar < 0) { printf("acquire failed %d\n", ar); break; }
        vkResetCommandBuffer(cmd, 0);
        VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
        vkBeginCommandBuffer(cmd, &bi);
        VkImageSubresourceRange range = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
        VkImageMemoryBarrier b1 = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, VK_ACCESS_TRANSFER_WRITE_BIT, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, imgs[idx], range };
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b1);
        float t = frames / (float)frames_wanted;
        VkClearColorValue col = { { 0.1f + 0.8f * t, 0.35f, 0.9f - 0.7f * t, 1.0f } };
        vkCmdClearColorImage(cmd, imgs[idx], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &col, 1, &range);
        VkImageMemoryBarrier b2 = b1; b2.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; b2.dstAccessMask = 0; b2.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL; b2.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b2);
        vkEndCommandBuffer(cmd);
        VkPipelineStageFlags ws = VK_PIPELINE_STAGE_TRANSFER_BIT;
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 1, &acq, &ws, 1, &cmd, 1, &done };
        vkQueueSubmit(q, 1, &si, fence);
        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 1, &done, 1, &chain, &idx, NULL };
        VkResult pr = vkQueuePresentKHR(q, &pi);
        if (pr < 0) { printf("present failed %d\n", pr); break; }
        frames++;
    }
    vkDeviceWaitIdle(dev);
    QueryPerformanceCounter(&t1);
    double secs = (double)(t1.QuadPart - t0.QuadPart) / f0.QuadPart;
    printf("presented %d frames in %.2fs (%.1f fps)\n", frames, secs, frames / secs);
    vkDestroySwapchainKHR(dev, chain, NULL);
    int ok = frames == frames_wanted;
    if (unpaced) {
        HDC dc = GetDC(NULL); int hz = GetDeviceCaps(dc, VREFRESH); ReleaseDC(NULL, dc);
        printf("refresh %d Hz\n", hz);
        if (frames / secs < 1.5 * (hz > 1 ? hz : 60)) { printf("vsync off is paced to the refresh rate\n"); ok = 0; }
    }
    printf("%s\n", ok ? "VKCLEAR OK" : "VKCLEAR FAIL");
    if (!foreign) DestroyWindow(hwnd);
    return ok ? 0 : 1;
}
