/* One window, several Vulkan surfaces, devices and swapchains (bug 266, BattleBit: a game's second
 * D3D11 swapchain on its window ended the program with "protocol error 0 on wp_fifo_manager_v1").
 * Every VkSurfaceKHR on a window is the same wl_surface; Mesa's WSI gives each swapchain its own
 * wp_fifo_v1 / wp_commit_timer_v1 / wp_tearing_control_v1 on it and counts swapchains per
 * VkSurfaceKHR only. A second live swapchain on the window must fail (VK_ERROR_SURFACE_LOST_KHR on
 * another VkSurfaceKHR: DXVK retries with a new surface every Present; VK_ERROR_NATIVE_WINDOW_IN_USE_KHR
 * on the same one) and never reach the compositor.
 * After every step frames are presented: a protocol error ends the process (no "VKWSI OK"). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void pump(void) { MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); } }
static int fails;
static int hdr;   /* "hdr": a non-sRGB colour space (Mesa's wp_color_management_surface_v1 on the surface) */
#define EXPECT(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

struct dv {
    VkInstance inst; VkPhysicalDevice pd; VkDevice dev; VkQueue q; uint32_t qi; VkCommandPool pool; VkCommandBuffer cb; VkFence fence;
    PFN_vkCreateWin32SurfaceKHR CreateWin32SurfaceKHR; PFN_vkDestroySurfaceKHR DestroySurfaceKHR;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR Caps; PFN_vkGetPhysicalDeviceSurfaceFormatsKHR Formats; PFN_vkGetPhysicalDeviceSurfacePresentModesKHR Modes;
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR Support;
    PFN_vkCreateSwapchainKHR CreateSwapchainKHR; PFN_vkDestroySwapchainKHR DestroySwapchainKHR; PFN_vkGetSwapchainImagesKHR GetSwapchainImagesKHR;
    PFN_vkAcquireNextImageKHR AcquireNextImageKHR; PFN_vkQueuePresentKHR QueuePresentKHR; PFN_vkBeginCommandBuffer BeginCommandBuffer;
    PFN_vkEndCommandBuffer EndCommandBuffer; PFN_vkCmdPipelineBarrier CmdPipelineBarrier; PFN_vkCmdClearColorImage CmdClearColorImage;
    PFN_vkQueueSubmit QueueSubmit; PFN_vkWaitForFences WaitForFences; PFN_vkResetFences ResetFences; PFN_vkDeviceWaitIdle DeviceWaitIdle;
    PFN_vkDestroyDevice DestroyDevice; PFN_vkDestroyInstance DestroyInstance; PFN_vkDestroyFence DestroyFence; PFN_vkDestroyCommandPool DestroyCommandPool;
};

static VkSurfaceKHR make_surface(struct dv *d, HWND h)
{
    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), h };
    VkSurfaceKHR s = VK_NULL_HANDLE;
    VkResult r = d->CreateWin32SurfaceKHR(d->inst, &sci, NULL, &s);
    EXPECT(r == VK_SUCCESS && s, "vkCreateWin32SurfaceKHR(%p): %d", h, r);
    return s;
}

/* an instance and a device that can present to `h` (0: none) */
static int dv_init(struct dv *d, HWND h, VkSurfaceKHR *first)
{
    memset(d, 0, sizeof *d);
    LOAD(NULL, vkCreateInstance);
    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface", "VK_EXT_swapchain_colorspace" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkwsi", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, hdr ? 3u : 2u, iexts };
    if (vkCreateInstance(&ici, NULL, &d->inst) != VK_SUCCESS) { printf("vkCreateInstance failed\n"); return 0; }
    VkInstance inst = d->inst;
    LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties); LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr); LOAD(inst, vkGetPhysicalDeviceProperties);
    d->CreateWin32SurfaceKHR = (PFN_vkCreateWin32SurfaceKHR)gipa(inst, "vkCreateWin32SurfaceKHR");
    d->DestroySurfaceKHR = (PFN_vkDestroySurfaceKHR)gipa(inst, "vkDestroySurfaceKHR");
    d->Caps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    d->Formats = (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    d->Modes = (PFN_vkGetPhysicalDeviceSurfacePresentModesKHR)gipa(inst, "vkGetPhysicalDeviceSurfacePresentModesKHR");
    d->Support = (PFN_vkGetPhysicalDeviceSurfaceSupportKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceSupportKHR");
    d->DestroyInstance = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    *first = make_surface(d, h);
    uint32_t n = 8; VkPhysicalDevice pds[8]; vkEnumeratePhysicalDevices(inst, &n, pds);
    for (uint32_t i = 0; i < n && !d->pd; i++) {
        uint32_t nq = 8; VkQueueFamilyProperties qf[8]; vkGetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, qf);
        for (uint32_t k = 0; k < nq; k++) {
            VkBool32 sup = 0; d->Support(pds[i], k, *first, &sup);
            if (sup && (qf[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { d->pd = pds[i]; d->qi = k; break; }
        }
    }
    if (!d->pd) { printf("no device can present to the window\n"); return 0; }
    VkPhysicalDeviceProperties props; vkGetPhysicalDeviceProperties(d->pd, &props);
    printf("device: %s\n", props.deviceName);
    float prio = 1;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, d->qi, 1, &prio };
    const char *dexts[] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, dexts, NULL };
    if (vkCreateDevice(d->pd, &dci, NULL, &d->dev) != VK_SUCCESS) { printf("vkCreateDevice failed\n"); return 0; }
    VkDevice dev = d->dev;
#define DL(f) d->f = (PFN_vk##f)vkGetDeviceProcAddr(dev, "vk" #f)
    DL(CreateSwapchainKHR); DL(DestroySwapchainKHR); DL(GetSwapchainImagesKHR); DL(AcquireNextImageKHR); DL(QueuePresentKHR);
    DL(BeginCommandBuffer); DL(EndCommandBuffer); DL(CmdPipelineBarrier); DL(CmdClearColorImage); DL(QueueSubmit); DL(WaitForFences);
    DL(ResetFences); DL(DeviceWaitIdle); DL(DestroyDevice); DL(DestroyFence); DL(DestroyCommandPool);
    PFN_vkGetDeviceQueue GetDeviceQueue = (PFN_vkGetDeviceQueue)vkGetDeviceProcAddr(dev, "vkGetDeviceQueue");
    PFN_vkCreateCommandPool CreateCommandPool = (PFN_vkCreateCommandPool)vkGetDeviceProcAddr(dev, "vkCreateCommandPool");
    PFN_vkAllocateCommandBuffers AllocateCommandBuffers = (PFN_vkAllocateCommandBuffers)vkGetDeviceProcAddr(dev, "vkAllocateCommandBuffers");
    PFN_vkCreateFence CreateFence = (PFN_vkCreateFence)vkGetDeviceProcAddr(dev, "vkCreateFence");
    GetDeviceQueue(dev, d->qi, 0, &d->q);
    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, d->qi };
    if (CreateCommandPool(dev, &pci, NULL, &d->pool)) return 0;
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, d->pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    if (AllocateCommandBuffers(dev, &cai, &d->cb)) return 0;
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    if (CreateFence(dev, &fci, NULL, &d->fence)) return 0;
    return 1;
}
static void dv_done(struct dv *d)
{
    d->DeviceWaitIdle(d->dev);
    d->DestroyFence(d->dev, d->fence, NULL);
    d->DestroyCommandPool(d->dev, d->pool, NULL);
    d->DestroyDevice(d->dev, NULL);
    d->DestroyInstance(d->inst, NULL);
}

/* a swapchain on s; mode: the present mode wanted (FIFO when the surface lacks it) */
static VkResult make_chain(struct dv *d, VkSurfaceKHR s, VkSwapchainKHR old, VkPresentModeKHR mode, VkSwapchainKHR *out)
{
    VkSurfaceCapabilitiesKHR caps; d->Caps(d->pd, s, &caps);
    uint32_t nf = 64; VkSurfaceFormatKHR fmts[64]; d->Formats(d->pd, s, &nf, fmts);
    uint32_t nm = 8; VkPresentModeKHR modes[8]; d->Modes(d->pd, s, &nm, modes);
    VkPresentModeKHR pm = VK_PRESENT_MODE_FIFO_KHR;
    for (uint32_t i = 0; i < nm; i++) if (modes[i] == mode) pm = mode;
    uint32_t fi = 0;
    if (hdr) {
        while (fi < nf && (fmts[fi].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR || fmts[fi].colorSpace == VK_COLOR_SPACE_PASS_THROUGH_EXT)) fi++;
        if (fi == nf) { printf("VKWSI SKIP (no non-sRGB colour space)\n"); exit(0); }
        static int shown; if (!shown++) printf("colour space %d, format %d\n", fmts[fi].colorSpace, fmts[fi].format);
    }
    VkSwapchainCreateInfoKHR sw = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, s, caps.minImageCount + 1, fmts[fi].format, fmts[fi].colorSpace,
        caps.currentExtent, 1, VK_IMAGE_USAGE_TRANSFER_DST_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        caps.currentTransform, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, pm, VK_TRUE, old };
    if (caps.maxImageCount && sw.minImageCount > caps.maxImageCount) sw.minImageCount = caps.maxImageCount;
    return d->CreateSwapchainKHR(d->dev, &sw, NULL, out);
}

/* n frames on chain, each cleared to a colour; 0 when one fails */
static int present(struct dv *d, VkSwapchainKHR chain, int n, float red)
{
    uint32_t ni = 8; VkImage imgs[8];
    if (d->GetSwapchainImagesKHR(d->dev, chain, &ni, imgs) < 0) return 0;
    for (int f = 0; f < n; f++) {
        uint32_t idx;
        VkResult r = d->AcquireNextImageKHR(d->dev, chain, 2000000000ull, VK_NULL_HANDLE, d->fence, &idx);
        if (r != VK_SUCCESS && r != VK_SUBOPTIMAL_KHR) { printf("acquire: %d\n", r); return 0; }
        d->WaitForFences(d->dev, 1, &d->fence, VK_TRUE, 2000000000ull); d->ResetFences(d->dev, 1, &d->fence);
        VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
        d->BeginCommandBuffer(d->cb, &bi);
        VkImageSubresourceRange rng = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
        VkImageMemoryBarrier b = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, VK_ACCESS_TRANSFER_WRITE_BIT, VK_IMAGE_LAYOUT_UNDEFINED,
            VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, imgs[idx], rng };
        d->CmdPipelineBarrier(d->cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b);
        VkClearColorValue c = { { red, (float)f / n, 0.5f, 1.0f } };
        d->CmdClearColorImage(d->cb, imgs[idx], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &c, 1, &rng);
        b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; b.dstAccessMask = 0;
        b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL; b.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        d->CmdPipelineBarrier(d->cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b);
        d->EndCommandBuffer(d->cb);
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &d->cb, 0, NULL };
        d->QueueSubmit(d->q, 1, &si, d->fence);
        d->WaitForFences(d->dev, 1, &d->fence, VK_TRUE, 2000000000ull); d->ResetFences(d->dev, 1, &d->fence);
        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &chain, &idx, NULL };
        r = d->QueuePresentKHR(d->q, &pi);
        if (r != VK_SUCCESS && r != VK_SUBOPTIMAL_KHR) { printf("present: %d\n", r); return 0; }
        pump();
    }
    return 1;
}

static HWND make_window(const wchar_t *title, int x)
{
    HWND h = CreateWindowExW(0, L"vkwsi", title, WS_OVERLAPPEDWINDOW, x, 0, 320, 240, NULL, NULL, GetModuleHandleW(NULL), NULL);
    ShowWindow(h, SW_SHOW); UpdateWindow(h);
    for (int i = 0; i < 20; i++) { pump(); Sleep(10); }
    return h;
}

int main(int argc, char **argv)
{
    hdr = argc > 1 && !strcmp(argv[1], "hdr");
    setvbuf(stdout, NULL, _IONBF, 0);
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"vkwsi" };
    RegisterClassW(&wc);
    if (!vk_init()) { printf("VKWSI SKIP (no Vulkan)\n"); return 0; }
    HWND hwnd = make_window(L"vkwsi", 0), other = make_window(L"vkwsi other", 400);
    struct dv a, b;
    VkSurfaceKHR s1, s2, s3, so;
    if (!dv_init(&a, hwnd, &s1)) { printf("VKWSI SKIP (no device presents to the window)\n"); return 0; }
    VkSwapchainKHR c1 = VK_NULL_HANDLE, c2 = VK_NULL_HANDLE, c3 = VK_NULL_HANDLE, cx = VK_NULL_HANDLE, co = VK_NULL_HANDLE;
    VkResult r = make_chain(&a, s1, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &c1);
    EXPECT(r == VK_SUCCESS, "first swapchain: %d", r);
    if (r) return 1;
    EXPECT(present(&a, c1, 5, 0.1f), "frames on the first swapchain");

    /* a second VkSurfaceKHR on the window, a swapchain on it while the first lives: the bug */
    s2 = make_surface(&a, hwnd);
    r = make_chain(&a, s2, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cx);
    printf("second surface, second swapchain while the first lives: %d\n", r);
    EXPECT(r == VK_ERROR_SURFACE_LOST_KHR, "second surface's swapchain while the first lives: %d, expected VK_ERROR_SURFACE_LOST_KHR", r);
    if (r == VK_SUCCESS) a.DestroySwapchainKHR(a.dev, cx, NULL);
    EXPECT(present(&a, c1, 3, 0.2f), "frames on the first swapchain after the refused one (Wayland connection alive)");
    /* IMMEDIATE (Mesa adds a tearing-control object): refused the same way */
    cx = VK_NULL_HANDLE;
    r = make_chain(&a, s2, VK_NULL_HANDLE, VK_PRESENT_MODE_IMMEDIATE_KHR, &cx);
    EXPECT(r == VK_ERROR_SURFACE_LOST_KHR, "second surface, IMMEDIATE: %d", r);
    if (r == VK_SUCCESS) a.DestroySwapchainKHR(a.dev, cx, NULL);
    /* the same surface again without oldSwapchain */
    cx = VK_NULL_HANDLE;
    r = make_chain(&a, s1, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cx);
    EXPECT(r == VK_ERROR_NATIVE_WINDOW_IN_USE_KHR, "same surface, no oldSwapchain: %d", r);
    if (r == VK_SUCCESS) a.DestroySwapchainKHR(a.dev, cx, NULL);
    /* misuse: oldSwapchain of another window does not hand this one over */
    so = make_surface(&a, other);
    r = make_chain(&a, so, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &co);
    EXPECT(r == VK_SUCCESS, "swapchain on the other window: %d (windows are independent)", r);
    if (r == VK_SUCCESS) {
        EXPECT(present(&a, co, 3, 0.9f), "frames on the other window");
        cx = VK_NULL_HANDLE;
        r = make_chain(&a, s2, co, VK_PRESENT_MODE_FIFO_KHR, &cx);
        EXPECT(r == VK_ERROR_SURFACE_LOST_KHR, "oldSwapchain of another window: %d", r);
        if (r == VK_SUCCESS) a.DestroySwapchainKHR(a.dev, cx, NULL);
        a.DestroySwapchainKHR(a.dev, co, NULL);
    }
    EXPECT(present(&a, c1, 3, 0.3f), "frames on the first swapchain after the misuse");

    /* the second surface takes over with oldSwapchain = the first (DXVK on a mode change), IMMEDIATE */
    r = make_chain(&a, s2, c1, VK_PRESENT_MODE_IMMEDIATE_KHR, &c2);
    EXPECT(r == VK_SUCCESS, "second surface with oldSwapchain: %d", r);
    if (r) return 1;
    EXPECT(present(&a, c2, 5, 0.4f), "frames on the swapchain that took over");
    a.DestroySwapchainKHR(a.dev, c1, NULL);   /* retired: destroyed after its successor exists */
    /* resize, a new one on the same surface with oldSwapchain */
    SetWindowPos(hwnd, NULL, 0, 0, 400, 300, SWP_NOMOVE | SWP_NOZORDER);
    for (int i = 0; i < 10; i++) { pump(); Sleep(10); }
    r = make_chain(&a, s2, c2, VK_PRESENT_MODE_FIFO_KHR, &c3);
    EXPECT(r == VK_SUCCESS, "after a resize, with oldSwapchain: %d", r);
    if (r) return 1;
    a.DestroySwapchainKHR(a.dev, c2, NULL);
    EXPECT(present(&a, c3, 5, 0.5f), "frames after the resize");

    /* a second instance and device on the same window (a second D3D device) */
    if (!dv_init(&b, hwnd, &s3)) return 1;
    cx = VK_NULL_HANDLE;
    r = make_chain(&b, s3, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cx);
    EXPECT(r == VK_ERROR_SURFACE_LOST_KHR, "second device while the first presents: %d", r);
    if (r == VK_SUCCESS) b.DestroySwapchainKHR(b.dev, cx, NULL);
    EXPECT(present(&a, c3, 3, 0.6f), "frames of the first device after the refused one");
    a.DestroySwapchainKHR(a.dev, c3, NULL);
    a.DestroySwapchainKHR(a.dev, VK_NULL_HANDLE, NULL);   /* allowed, changes nothing */
    VkSwapchainKHR cb = VK_NULL_HANDLE;
    r = make_chain(&b, s3, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cb);
    EXPECT(r == VK_SUCCESS, "second device once the first let go: %d", r);
    if (r) return 1;
    EXPECT(present(&b, cb, 5, 0.7f), "frames of the second device");
    /* the first device again, its surface still there: refused until the second lets go */
    cx = VK_NULL_HANDLE;
    r = make_chain(&a, s1, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cx);
    EXPECT(r == VK_ERROR_SURFACE_LOST_KHR, "first device while the second presents: %d", r);
    if (r == VK_SUCCESS) a.DestroySwapchainKHR(a.dev, cx, NULL);
    b.DestroySwapchainKHR(b.dev, cb, NULL);
    b.DestroySurfaceKHR(b.inst, s3, NULL);
    dv_done(&b);
    r = make_chain(&a, s1, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &c1);
    EXPECT(r == VK_SUCCESS, "first device again: %d", r);
    if (r) return 1;
    EXPECT(present(&a, c1, 5, 0.8f), "frames of the first device again");
    a.DestroySwapchainKHR(a.dev, c1, NULL);
    a.DestroySurfaceKHR(a.inst, s1, NULL); a.DestroySurfaceKHR(a.inst, s2, NULL); a.DestroySurfaceKHR(a.inst, so, NULL);
    dv_done(&a);
    for (int i = 0; i < 10; i++) { pump(); Sleep(10); }   /* a late protocol error still ends the process before the verdict */
    DestroyWindow(hwnd); DestroyWindow(other);
    if (fails) { printf("VKWSI FAIL (%d)\n", fails); return 1; }
    printf("VKWSI OK\n");
    return 0;
}
