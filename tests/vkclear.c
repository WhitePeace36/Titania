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

/* "vkclear.exe N remote [mode]": this process owns the window, a second one ("N child <hwnd>
 * [mode]") presents into it, as Chromium's GPU process does into the browser's window. Modes:
 *   mailbox, immediate  the present mode (frames the owner drops come back unshown)
 *   hold      every image acquired at once: no image twice, NOT_READY / TIMEOUT for one more
 *   recreate  a new swapchain with oldSwapchain while an image of the old one is still to be
 *             presented, later one after the old one is destroyed
 *   misuse    first a presenter that gets the explicit-sync messages wrong (TitaniaXpTest), and the
 *             DRM syncobj helpers on their own; then frames as usual
 *   crash     the presenter dies with frames in flight; a second one then presents into the window
 *   local     the owner has a Vulkan surface of its own on the window: its WSI owns the content
 *             surface's explicit-sync object, so the other process's frames are implicitly
 *             synchronised (and still shown); once that surface is destroyed, explicit sync again
 *   fullscreen  the window goes fullscreen under the presenter: the compositor's formats for it
 *             change (a scan-out tranche; the test hook makes every tranche one), the swapchain
 *             reports VK_SUBOPTIMAL_KHR, and a new one does not
 *   mixed     one vkQueuePresentKHR for the other process's window and a window of the presenter's
 *             own, with a VkPresentIdKHR: the own swapchain must get its id (vkWaitForPresentKHR)
 *   lost      the window is destroyed while the presenter runs: it must see VK_ERROR_SURFACE_LOST_KHR
 *   kill      the owning process dies instead */
static DWORD remote_child(int frames, HWND hwnd, const char *mode, int wait_ms, HANDLE *process)
{
    char cmd[MAX_PATH + 96]; GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " %d child %p %s", frames, (void *)hwnd, mode);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("CreateProcess failed\n"); return 99; }
    DWORD end = GetTickCount() + (DWORD)wait_ms;
    for (;;) {   /* keep the window responsive while the other process presents */
        DWORD left = wait_ms < 0 ? 60000 : (DWORD)((int)(end - GetTickCount()) > 0 ? end - GetTickCount() : 0);
        DWORD w = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, left, QS_ALLINPUT);
        if (w != WAIT_OBJECT_0 + 1) break;
        MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    if (process) { *process = pi.hProcess; return 0; }   /* still running */
    GetExitCodeProcess(pi.hProcess, &code);
    return code;
}
static int remote_parent(int frames, HWND hwnd, const char *mode)
{
    DWORD code;
    if (!strcmp(mode, "lost") || !strcmp(mode, "kill")) {
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, mode, 1500, &child);
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        if (!strcmp(mode, "kill")) { printf("the owning process dies\n"); fflush(stdout); TerminateProcess(GetCurrentProcess(), 0); }
        DestroyWindow(hwnd);
        for (;;) {
            DWORD w = MsgWaitForMultipleObjects(1, &child, FALSE, 30000, QS_ALLINPUT);
            if (w != WAIT_OBJECT_0 + 1) break;
            MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        }
        code = 99; GetExitCodeProcess(child, &code);
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "fullscreen")) {
        int WINAPI (*hook)(int, const void *, UINT, const void *, UINT, const void *, UINT, void *, int) =
            (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaDmabufTest");
        if (!hook || hook(2, NULL, 1, NULL, 0, NULL, 0, NULL, 0) != 0) { printf("VKCLEAR REMOTE FAIL (no TitaniaDmabufTest: TITANIA_TEST_HOOKS=1?)\n"); return 1; }
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, mode, 1000, &child);
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        SetWindowLongW(hwnd, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        SetWindowPos(hwnd, NULL, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), SWP_NOZORDER | SWP_FRAMECHANGED);
        printf("the window is fullscreen\n"); fflush(stdout);
        for (;;) {
            DWORD w = MsgWaitForMultipleObjects(1, &child, FALSE, 30000, QS_ALLINPUT);
            if (w != WAIT_OBJECT_0 + 1) break;
            MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        }
        code = 99; GetExitCodeProcess(child, &code);
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "local")) {
        LOAD(NULL, vkCreateInstance);
        const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
        VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkclear", 1, "titania-test", 1, VK_API_VERSION_1_1 };
        VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, iexts };
        VkInstance inst; CHECK(vkCreateInstance(&ici, NULL, &inst));
        LOAD(inst, vkCreateWin32SurfaceKHR); LOAD(inst, vkDestroySurfaceKHR); LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
        VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), hwnd };
        VkSurfaceKHR surf; CHECK(vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf));
        uint32_t n = 1; VkPhysicalDevice pd; vkEnumeratePhysicalDevices(inst, &n, &pd);
        VkSurfaceCapabilitiesKHR caps; vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps);   /* the WSI sets its surface up */
        code = remote_child(frames, hwnd, "nooffer", -1, NULL);
        if (code) { printf("VKCLEAR REMOTE FAIL (with a Vulkan surface of the owner: presenting process exit code %lu)\n", code); return 1; }
        vkDestroySurfaceKHR(inst, surf, NULL);
        mode = "";
    }
    code = remote_child(frames, hwnd, mode, -1, NULL);
    if (!strcmp(mode, "crash")) {
        if (code != 77) { printf("VKCLEAR REMOTE FAIL (the crashing presenter ended with %lu)\n", code); return 1; }
        MSG m; for (int i = 0; i < 30; i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); }
        code = remote_child(frames, hwnd, "", -1, NULL);
    }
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
    if (argc > 2 && !strcmp(argv[2], "remote")) return remote_parent(frames_wanted, hwnd, argc > 3 ? argv[3] : "");
    const char *rmode = foreign && argc > 4 ? argv[4] : "";
    int hold = !strcmp(rmode, "hold"), recreate = !strcmp(rmode, "recreate"), crash = !strcmp(rmode, "crash");
    int want_lost = !strcmp(rmode, "lost") || !strcmp(rmode, "kill");
    /* "fullscreen": runs until the swapchain is suboptimal, makes a new one, then frames_after more
     * frames that must all be VK_SUCCESS */
    int want_sub = !strcmp(rmode, "fullscreen"), subs = 0, frames_after = -1, sub_late = 0;
    if (!strcmp(rmode, "nooffer")) {   /* the owner presents itself: it must not offer explicit sync */
        int WINAPI (*xp)(HWND, int) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaXpTest");
        int chan = xp ? xp(foreign, 0) : -2;
        if (chan < 0 || (chan & 1)) { printf("VKCLEAR FAIL (the owner has a Vulkan surface on the window and offers explicit sync: %#x)\n", chan); return 1; }
    }
    if (!strcmp(rmode, "misuse")) {
        int WINAPI (*xp)(HWND, int) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaXpTest");
        int chan = xp ? xp(foreign, 0) : -2, so = xp ? xp(NULL, 1) : -2;
        /* bit 0 of the channel result says whether the owner offers explicit sync; the rest must hold either way */
        printf("TitaniaXpTest: channel %#x, syncobj helpers %#x\n", chan, so);
        if (chan < 0 || (chan | 1) != 0x3F) { printf("VKCLEAR FAIL (a wrong presenter: owner answers %#x, expected 0x3f)\n", chan); return 1; }
        if (so != -1 && so != 0xFFF) { printf("VKCLEAR FAIL (DRM syncobj helpers %#x, expected 0xfff)\n", so); return 1; }
        if (xp(NULL, 0) != -1 || xp((HWND)(ULONG_PTR)0x7FFF0004, 0) != -1 || xp(GetDesktopWindow(), 0) != -1) { printf("VKCLEAR FAIL (a channel to no window)\n"); return 1; }
    }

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
    const char *dexts[] = { "VK_KHR_swapchain", "VK_KHR_present_id", "VK_KHR_present_wait" };
    VkPhysicalDevicePresentWaitFeaturesKHR fwait = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_WAIT_FEATURES_KHR, NULL, VK_TRUE };
    VkPhysicalDevicePresentIdFeaturesKHR fid = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_ID_FEATURES_KHR, &fwait, VK_TRUE };
    /* "mixed" needs present ids and waits (not checked on a device without them) */
    int mixed = foreign && argc > 4 && !strcmp(argv[4], "mixed");
    if (mixed) {
        LOAD(inst, vkEnumerateDeviceExtensionProperties);
        uint32_t ne = 0; vkEnumerateDeviceExtensionProperties(pd, NULL, &ne, NULL);
        VkExtensionProperties *ep = calloc(ne ? ne : 1, sizeof *ep); vkEnumerateDeviceExtensionProperties(pd, NULL, &ne, ep);
        int have = 0;
        for (uint32_t i = 0; i < ne; i++) if (!strcmp(ep[i].extensionName, "VK_KHR_present_id") || !strcmp(ep[i].extensionName, "VK_KHR_present_wait")) have++;
        free(ep);
        if (have != 2) { printf("mixed: the device has no VK_KHR_present_id/present_wait, not checked\n"); mixed = 0; }
    }
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, mixed ? &fid : NULL, 0, 1, &qci, 0, NULL, mixed ? 3 : 1, dexts, NULL };
    VkDevice dev; CHECK(vkCreateDevice(pd, &dci, NULL, &dev));
#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkGetDeviceQueue); DLOAD(vkCreateSwapchainKHR); DLOAD(vkGetSwapchainImagesKHR); DLOAD(vkAcquireNextImageKHR); DLOAD(vkQueuePresentKHR);
    DLOAD(vkCreateCommandPool); DLOAD(vkAllocateCommandBuffers); DLOAD(vkBeginCommandBuffer); DLOAD(vkEndCommandBuffer); DLOAD(vkCmdPipelineBarrier);
    DLOAD(vkCmdClearColorImage); DLOAD(vkQueueSubmit); DLOAD(vkCreateFence); DLOAD(vkWaitForFences); DLOAD(vkResetFences); DLOAD(vkCreateSemaphore);
    DLOAD(vkResetCommandBuffer); DLOAD(vkDeviceWaitIdle); DLOAD(vkDestroySwapchainKHR);
    VkQueue q; vkGetDeviceQueue(dev, qi, 0, &q);
    /* VKCLEAR_LOAD=n: n blits between two 2048x2048 images in every frame, so that a frame costs
     * GPU time (what a present must not wait for on the CPU) */
    int load = getenv("VKCLEAR_LOAD") ? atoi(getenv("VKCLEAR_LOAD")) : 0;
    VkImage limg[2] = { VK_NULL_HANDLE, VK_NULL_HANDLE };
    if (load > 0) {
        DLOAD(vkCreateImage); DLOAD(vkGetImageMemoryRequirements); DLOAD(vkAllocateMemory); DLOAD(vkBindImageMemory);
        LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
        VkPhysicalDeviceMemoryProperties mp; vkGetPhysicalDeviceMemoryProperties(pd, &mp);
        for (int i = 0; i < 2; i++) {
            VkImageCreateInfo ic = { VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, NULL, 0, VK_IMAGE_TYPE_2D, VK_FORMAT_R8G8B8A8_UNORM, { 2048, 2048, 1 }, 1, 1, VK_SAMPLE_COUNT_1_BIT,
                VK_IMAGE_TILING_OPTIMAL, VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL, VK_IMAGE_LAYOUT_UNDEFINED };
            CHECK(vkCreateImage(dev, &ic, NULL, &limg[i]));
            VkMemoryRequirements req; vkGetImageMemoryRequirements(dev, limg[i], &req);
            uint32_t type = 0; while (type < mp.memoryTypeCount && !(req.memoryTypeBits & (1u << type))) type++;
            VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, req.size, type };
            VkDeviceMemory mem; CHECK(vkAllocateMemory(dev, &mai, NULL, &mem)); CHECK(vkBindImageMemory(dev, limg[i], mem, 0));
        }
        printf("GPU load: %d blits of 2048x2048 per frame\n", load);
    }
    DLOAD(vkCmdBlitImage);

    VkSurfaceCapabilitiesKHR caps; vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps);
    RECT cr; GetClientRect(hwnd, &cr);
    printf("surface currentExtent %ux%u (client %ldx%ld), images %u..%u\n", caps.currentExtent.width, caps.currentExtent.height, cr.right, cr.bottom, caps.minImageCount, caps.maxImageCount);
    uint32_t nf = 16; VkSurfaceFormatKHR fmts[16]; vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &nf, fmts);
    VkSwapchainCreateInfoKHR sw = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, surf, caps.minImageCount + 1, fmts[0].format, fmts[0].colorSpace,
        caps.currentExtent, 1, VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        caps.currentTransform, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, VK_NULL_HANDLE };
    if (caps.maxImageCount && sw.minImageCount > caps.maxImageCount) sw.minImageCount = caps.maxImageCount;
    if (!strcmp(rmode, "mailbox")) sw.presentMode = VK_PRESENT_MODE_MAILBOX_KHR;
    if (!strcmp(rmode, "immediate")) sw.presentMode = VK_PRESENT_MODE_IMMEDIATE_KHR;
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
    /* "hold": all images at once. None comes twice, and one more is VK_NOT_READY at once or
     * VK_TIMEOUT after the time given, with the index untouched; the frames below present them. */
    uint32_t held[8]; VkSemaphore held_sem[8]; int nheld = 0, bad = 0;
    if (hold) {
        for (uint32_t i = 0; i < ni; i++) {
            vkCreateSemaphore(dev, &semi, NULL, &held_sem[i]);
            VkResult r = vkAcquireNextImageKHR(dev, chain, 2000000000ull, held_sem[i], VK_NULL_HANDLE, &held[i]);
            if (r != VK_SUCCESS || held[i] >= ni) { printf("hold: acquire %u -> %d, image %u\n", i, r, held[i]); bad = 1; break; }
            for (uint32_t j = 0; j < i; j++) if (held[j] == held[i]) { printf("hold: image %u acquired twice\n", held[i]); bad = 1; }
            nheld++;
        }
        uint32_t x = 99;
        VkResult r = vkAcquireNextImageKHR(dev, chain, 0, acq, VK_NULL_HANDLE, &x);
        if (r != VK_NOT_READY || x != 99) { printf("hold: one image too many, timeout 0 -> %d, index %u (expected VK_NOT_READY, 99)\n", r, x); bad = 1; }
        DWORD w0 = GetTickCount();
        r = vkAcquireNextImageKHR(dev, chain, 40000000ull, acq, VK_NULL_HANDLE, &x);
        DWORD waited = GetTickCount() - w0;
        if (r != VK_TIMEOUT || x != 99 || waited < 30 || waited > 2000) { printf("hold: one image too many, timeout 40 ms -> %d after %lu ms, index %u (expected VK_TIMEOUT)\n", r, waited, x); bad = 1; }
        printf("hold: %d images held, one more is not ready\n", nheld);
    }
    /* "mixed": a second swapchain on a window of this process, presented in the same call */
    VkSwapchainKHR chain2 = VK_NULL_HANDLE; VkImage imgs2[8]; VkSemaphore acq2 = VK_NULL_HANDLE; int ids_ok = 0;
    DLOAD(vkWaitForPresentKHR);
    if (mixed) {
        RECT rc = { 0, 0, 320, 200 }; AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
        HWND own = CreateWindowExW(0, L"VkClear", L"Titania Vulkan clear (own)", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, rc.right - rc.left, rc.bottom - rc.top, NULL, NULL, wc.hInstance, NULL);
        { MSG m; for (int i = 0; i < 20; i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); } }
        VkWin32SurfaceCreateInfoKHR sci2 = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, own };
        VkSurfaceKHR surf2; CHECK(vkCreateWin32SurfaceKHR(inst, &sci2, NULL, &surf2));
        VkBool32 sup = 0; vkGetPhysicalDeviceSurfaceSupportKHR(pd, qi, surf2, &sup);
        VkSurfaceCapabilitiesKHR caps2; vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf2, &caps2);
        uint32_t nf2 = 16; VkSurfaceFormatKHR fmts2[16]; vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf2, &nf2, fmts2);
        VkSwapchainCreateInfoKHR sw2 = sw;
        sw2.surface = surf2; sw2.minImageCount = caps2.minImageCount + 1; sw2.imageFormat = fmts2[0].format; sw2.imageColorSpace = fmts2[0].colorSpace;
        sw2.imageExtent = caps2.currentExtent; sw2.preTransform = caps2.currentTransform; sw2.presentMode = VK_PRESENT_MODE_FIFO_KHR; sw2.oldSwapchain = VK_NULL_HANDLE;
        if (caps2.maxImageCount && sw2.minImageCount > caps2.maxImageCount) sw2.minImageCount = caps2.maxImageCount;
        if (!sup) { printf("the queue cannot present to the own window\n"); return 1; }
        CHECK(vkCreateSwapchainKHR(dev, &sw2, NULL, &chain2));
        uint32_t n2 = 8; vkGetSwapchainImagesKHR(dev, chain2, &n2, imgs2);
        vkCreateSemaphore(dev, &semi, NULL, &acq2);
        printf("mixed: an own swapchain with %u images next to the other process's window\n", n2);
    }
    VkSwapchainKHR next_chain = VK_NULL_HANDLE;
    DWORD started = GetTickCount();
    VkResult lost = VK_SUCCESS;

    LARGE_INTEGER f0, t0, t1; QueryPerformanceFrequency(&f0); QueryPerformanceCounter(&t0);
    int frames = 0;
    while (running && frames < frames_wanted) {
        MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        if (!running) break;
        vkWaitForFences(dev, 1, &fence, VK_TRUE, UINT64_MAX); vkResetFences(dev, 1, &fence);
        if (want_lost && GetTickCount() - started > 30000) break;
        if (recreate && frames == 2 * frames_wanted / 3) {   /* a new swapchain after the old one is gone */
            vkDeviceWaitIdle(dev); vkDestroySwapchainKHR(dev, chain, NULL);
            sw.oldSwapchain = VK_NULL_HANDLE;
            CHECK(vkCreateSwapchainKHR(dev, &sw, NULL, &chain));
            ni = 8; vkGetSwapchainImagesKHR(dev, chain, &ni, imgs);
            printf("recreate: a new swapchain after the old one, %u images\n", ni);
        }
        uint32_t idx; VkSemaphore as = acq; VkResult ar = VK_SUCCESS;
        if (frames < nheld) { idx = held[frames]; as = held_sem[frames]; }
        else ar = vkAcquireNextImageKHR(dev, chain, UINT64_MAX, acq, VK_NULL_HANDLE, &idx);
        if (ar < 0) { printf("acquire failed %d\n", ar); lost = ar; break; }
        if (want_sub && ar == VK_SUBOPTIMAL_KHR) { if (frames_after < 0) subs++; else sub_late++; }
        if (recreate && frames == frames_wanted / 3) {   /* the old swapchain still has this image to present */
            sw.oldSwapchain = chain;
            CHECK(vkCreateSwapchainKHR(dev, &sw, NULL, &next_chain));
        }
        vkResetCommandBuffer(cmd, 0);
        VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
        vkBeginCommandBuffer(cmd, &bi);
        VkImageSubresourceRange range = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
        VkImageMemoryBarrier b1 = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, VK_ACCESS_TRANSFER_WRITE_BIT, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, imgs[idx], range };
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b1);
        float t = frames / (float)frames_wanted;
        VkClearColorValue col = { { 0.1f + 0.8f * t, 0.35f, 0.9f - 0.7f * t, 1.0f } };
        vkCmdClearColorImage(cmd, imgs[idx], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &col, 1, &range);
        if (load > 0) {
            VkImageMemoryBarrier lb[2];
            for (int i = 0; i < 2; i++) { lb[i] = b1; lb[i].image = limg[i]; lb[i].srcAccessMask = 0; lb[i].dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT; lb[i].newLayout = VK_IMAGE_LAYOUT_GENERAL; }
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 2, lb);
            vkCmdClearColorImage(cmd, limg[0], VK_IMAGE_LAYOUT_GENERAL, &col, 1, &range);
            VkImageBlit blit = { { VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1 }, { { 0, 0, 0 }, { 2048, 2048, 1 } }, { VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1 }, { { 1, 1, 0 }, { 2047, 2047, 1 } } };
            for (int i = 0; i < load; i++) vkCmdBlitImage(cmd, limg[i & 1], VK_IMAGE_LAYOUT_GENERAL, limg[!(i & 1)], VK_IMAGE_LAYOUT_GENERAL, 1, &blit, VK_FILTER_LINEAR);
        }
        VkImageMemoryBarrier b2 = b1; b2.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; b2.dstAccessMask = 0; b2.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL; b2.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b2);
        uint32_t idx2 = 0;
        if (mixed) {
            CHECK(vkAcquireNextImageKHR(dev, chain2, UINT64_MAX, acq2, VK_NULL_HANDLE, &idx2));
            VkImageMemoryBarrier c1 = b1, c2 = b2; c1.image = c2.image = imgs2[idx2];
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &c1);
            vkCmdClearColorImage(cmd, imgs2[idx2], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &col, 1, &range);
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &c2);
        }
        vkEndCommandBuffer(cmd);
        VkPipelineStageFlags ws[2] = { VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT };
        VkSemaphore waits[2] = { as, acq2 };
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, mixed ? 2 : 1, waits, ws, 1, &cmd, 1, &done };
        vkQueueSubmit(q, 1, &si, fence);
        /* the other process's window first: the own swapchain's entries are the second ones of the
         * call's arrays, and the first of what its WSI gets */
        VkSwapchainKHR both[2] = { chain, chain2 }; uint32_t both_idx[2] = { idx, idx2 }; VkResult both_res[2] = { 99, 99 };
        uint64_t ids[2] = { 0, (uint64_t)frames + 1 };
        VkPresentIdKHR pid = { VK_STRUCTURE_TYPE_PRESENT_ID_KHR, NULL, 2, ids };
        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, mixed ? &pid : NULL, 1, &done, mixed ? 2 : 1, both, both_idx, mixed ? both_res : NULL };
        VkResult pr = vkQueuePresentKHR(q, &pi);
        if (mixed && pr >= 0) {
            VkResult wr = vkWaitForPresentKHR(dev, chain2, ids[1], 3000000000ull);
            if (wr == VK_SUCCESS && both_res[0] >= 0 && both_res[1] >= 0) ids_ok++;
            else if (ids_ok == frames) printf("mixed: frame %d: results %d/%d, vkWaitForPresentKHR(own swapchain, id %llu) -> %d (the present id did not reach it)\n", frames, both_res[0], both_res[1], (unsigned long long)ids[1], wr);
            if (wr != VK_SUCCESS && frames >= 2) { bad = 1; break; }   /* each miss waits 3 s */
        }
        if (pr < 0) { printf("present failed %d\n", pr); lost = pr; break; }
        frames++;
        if (want_sub) {
            if (pr == VK_SUBOPTIMAL_KHR) { if (frames_after < 0) subs++; else sub_late++; }
            if (frames_after < 0 && GetTickCount() - started > 20000) break;
            if (frames_after < 0 && subs) {   /* as an application does: a new swapchain */
                printf("suboptimal after %d frames (acquire %d, present %d): a new swapchain\n", frames, ar, pr);
                sw.oldSwapchain = chain;
                CHECK(vkCreateSwapchainKHR(dev, &sw, NULL, &next_chain));
                frames_after = 0;
            } else if (frames_after >= 0 && ++frames_after >= 60) break;
        }
        if (next_chain) {   /* the retired swapchain presented its last image: on with the new one */
            vkDeviceWaitIdle(dev); vkDestroySwapchainKHR(dev, chain, NULL);
            chain = next_chain; next_chain = VK_NULL_HANDLE;
            ni = 8; vkGetSwapchainImagesKHR(dev, chain, &ni, imgs);
            printf("recreate: a new swapchain with oldSwapchain, %u images\n", ni);
        }
    }
    if (crash) { printf("the presenting process dies after %d frames\n", frames); fflush(stdout); TerminateProcess(GetCurrentProcess(), 77); }
    if (want_sub) {
        int ok = subs > 0 && frames_after >= 60 && !sub_late && !lost;
        printf("%s (suboptimal %d times, then %d frames, %d of them suboptimal, result %d)\n", ok ? "VKCLEAR OK" : "VKCLEAR FAIL", subs, frames_after, sub_late, lost);
        vkDeviceWaitIdle(dev); vkDestroySwapchainKHR(dev, chain, NULL);
        return ok ? 0 : 1;
    }
    if (want_lost) {   /* the window (or its process) went away under the swapchain */
        printf("%s (result %d after %d frames)\n", lost == VK_ERROR_SURFACE_LOST_KHR ? "VKCLEAR LOST OK" : "VKCLEAR LOST FAIL", lost, frames);
        return lost == VK_ERROR_SURFACE_LOST_KHR ? 0 : 1;
    }
    vkDeviceWaitIdle(dev);
    QueryPerformanceCounter(&t1);
    double secs = (double)(t1.QuadPart - t0.QuadPart) / f0.QuadPart;
    printf("presented %d frames in %.2fs (%.1f fps)\n", frames, secs, frames / secs);
    vkDestroySwapchainKHR(dev, chain, NULL);
    int ok = frames == frames_wanted && !bad;
    if (mixed) { printf("mixed: %d of %d present ids reached the own swapchain\n", ids_ok, frames); ok = ok && ids_ok == frames; vkDestroySwapchainKHR(dev, chain2, NULL); }
    if (unpaced) {
        HDC dc = GetDC(NULL); int hz = GetDeviceCaps(dc, VREFRESH); ReleaseDC(NULL, dc);
        printf("refresh %d Hz\n", hz);
        if (frames / secs < 1.5 * (hz > 1 ? hz : 60)) { printf("vsync off is paced to the refresh rate\n"); ok = 0; }
    }
    printf("%s\n", ok ? "VKCLEAR OK" : "VKCLEAR FAIL");
    if (!foreign) DestroyWindow(hwnd);
    return ok ? 0 : 1;
}
