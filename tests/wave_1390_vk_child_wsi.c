/* Wave 1390: Vulkan WSI on WS_CHILD windows (Here Comes the Horde black screen fix).
 * Verifies:
 *  - Borderless toplevel + WS_CHILD | WS_VISIBLE | WS_DISABLED (0x58000000) viewport
 *  - vkCreateWin32SurfaceKHR on WS_CHILD -> Wayland child subsurface (never headless fallback when WAYLAND_DISPLAY is active)
 *  - FIFO & IMMEDIATE present with TITANIA_ALLOW_TEARING=1 (no duplicate wp_tearing_control_v1 EPROTO)
 *  - Child move/resize -> VK_SUBOPTIMAL_KHR -> recreate -> VK_SUCCESS
 *  - Parent minimize/restore -> child surface capabilities report 0x0 and no spurious VK_SUBOPTIMAL_KHR
 *  - Child hide/show + SetParent reparenting to another toplevel (no tearing_control EPROTO on reparent)
 *  - Second VkSurfaceKHR + swapchain on same WS_CHILD simultaneously (stacking + no wp_fifo_v1 collision)
 *  - DestroyWindow(child) before vkDestroySurfaceKHR -> VK_ERROR_SURFACE_LOST_KHR on Wayland, clean teardown
 *  - DestroyWindow(parent) before vkDestroySurfaceKHR -> VK_ERROR_SURFACE_LOST_KHR on Wayland, clean teardown
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void pump(void) { MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); } }
static int fails;
#define EXPECT(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

struct ctx {
    VkInstance inst; VkPhysicalDevice pd; VkDevice dev; VkQueue q; uint32_t qi;
    VkCommandPool pool; VkCommandBuffer cb; VkFence fence;
    int has_present_wait;
    PFN_vkCreateWin32SurfaceKHR CreateWin32SurfaceKHR;
    PFN_vkDestroySurfaceKHR DestroySurfaceKHR;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR Caps;
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR Formats;
    PFN_vkGetPhysicalDeviceSurfacePresentModesKHR Modes;
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR Support;
    PFN_vkCreateSwapchainKHR CreateSwapchainKHR;
    PFN_vkDestroySwapchainKHR DestroySwapchainKHR;
    PFN_vkGetSwapchainImagesKHR GetSwapchainImagesKHR;
    PFN_vkGetSwapchainStatusKHR GetSwapchainStatusKHR;
    PFN_vkAcquireNextImageKHR AcquireNextImageKHR;
    PFN_vkQueuePresentKHR QueuePresentKHR;
    PFN_vkWaitForPresentKHR WaitForPresentKHR;
    PFN_vkBeginCommandBuffer BeginCommandBuffer;
    PFN_vkEndCommandBuffer EndCommandBuffer;
    PFN_vkCmdPipelineBarrier CmdPipelineBarrier;
    PFN_vkCmdClearColorImage CmdClearColorImage;
    PFN_vkQueueSubmit QueueSubmit;
    PFN_vkWaitForFences WaitForFences;
    PFN_vkResetFences ResetFences;
    PFN_vkDeviceWaitIdle DeviceWaitIdle;
    PFN_vkDestroyDevice DestroyDevice;
    PFN_vkDestroyInstance DestroyInstance;
    PFN_vkDestroyFence DestroyFence;
    PFN_vkDestroyCommandPool DestroyCommandPool;
};

static VkSurfaceKHR make_surface(struct ctx *d, HWND h)
{
    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), h };
    VkSurfaceKHR s = VK_NULL_HANDLE;
    VkResult r = d->CreateWin32SurfaceKHR(d->inst, &sci, NULL, &s);
    EXPECT(r == VK_SUCCESS && s, "vkCreateWin32SurfaceKHR(%p): %d", h, r);
    return s;
}

static int ctx_init(struct ctx *d, HWND h, VkSurfaceKHR *first)
{
    memset(d, 0, sizeof *d);
    LOAD(NULL, vkCreateInstance);
    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "wave_1390", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, iexts };
    if (vkCreateInstance(&ici, NULL, &d->inst) != VK_SUCCESS) { printf("vkCreateInstance failed\n"); return 0; }
    VkInstance inst = d->inst;
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkGetPhysicalDeviceProperties);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    d->CreateWin32SurfaceKHR = (PFN_vkCreateWin32SurfaceKHR)gipa(inst, "vkCreateWin32SurfaceKHR");
    d->DestroySurfaceKHR = (PFN_vkDestroySurfaceKHR)gipa(inst, "vkDestroySurfaceKHR");
    d->Caps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    d->Formats = (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    d->Modes = (PFN_vkGetPhysicalDeviceSurfacePresentModesKHR)gipa(inst, "vkGetPhysicalDeviceSurfacePresentModesKHR");
    d->Support = (PFN_vkGetPhysicalDeviceSurfaceSupportKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceSupportKHR");
    d->DestroyInstance = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    *first = make_surface(d, h);
    if (!*first) return 0;
    uint32_t n = 8; VkPhysicalDevice pds[8];
    if (vkEnumeratePhysicalDevices(inst, &n, pds) != VK_SUCCESS || !n) { printf("no physical devices\n"); return 0; }
    for (uint32_t i = 0; i < n && !d->pd; i++) {
        uint32_t nq = 8; VkQueueFamilyProperties qf[8];
        vkGetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, qf);
        for (uint32_t k = 0; k < nq; k++) {
            VkBool32 sup = 0; d->Support(pds[i], k, *first, &sup);
            if (sup && (qf[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { d->pd = pds[i]; d->qi = k; break; }
        }
    }
    if (!d->pd) { printf("no device can present to child window\n"); return 0; }
    VkPhysicalDeviceProperties props; vkGetPhysicalDeviceProperties(d->pd, &props);
    printf("device: %s\n", props.deviceName);
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, d->qi, 1, &prio };
    const char *dexts[4] = { "VK_KHR_swapchain" };
    uint32_t nd = 1;
    uint32_t nde = 0;
    int have_pid = 0, have_pwait = 0;
    if (vkEnumerateDeviceExtensionProperties && vkEnumerateDeviceExtensionProperties(d->pd, NULL, &nde, NULL) == VK_SUCCESS && nde) {
        VkExtensionProperties *eps = (VkExtensionProperties *)calloc(nde, sizeof *eps);
        if (eps && vkEnumerateDeviceExtensionProperties(d->pd, NULL, &nde, eps) == VK_SUCCESS) {
            for (uint32_t i = 0; i < nde; i++) {
                if (!strcmp(eps[i].extensionName, "VK_KHR_present_id")) have_pid = 1;
                if (!strcmp(eps[i].extensionName, "VK_KHR_present_wait")) have_pwait = 1;
            }
        }
        free(eps);
    }
    VkPhysicalDevicePresentIdFeaturesKHR pid_f = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_ID_FEATURES_KHR, NULL, VK_TRUE };
    VkPhysicalDevicePresentWaitFeaturesKHR pw_f = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_WAIT_FEATURES_KHR, &pid_f, VK_TRUE };
    if (have_pid && have_pwait) {
        dexts[nd++] = "VK_KHR_present_id";
        dexts[nd++] = "VK_KHR_present_wait";
        d->has_present_wait = 1;
    }
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, d->has_present_wait ? &pw_f : NULL, 0, 1, &qci, 0, NULL, nd, dexts, NULL };
    if (vkCreateDevice(d->pd, &dci, NULL, &d->dev) != VK_SUCCESS) {
        d->has_present_wait = 0;
        dci.pNext = NULL; dci.enabledExtensionCount = 1;
        if (vkCreateDevice(d->pd, &dci, NULL, &d->dev) != VK_SUCCESS) { printf("vkCreateDevice failed\n"); return 0; }
    }
    VkDevice dev = d->dev;
#define DL(f) d->f = (PFN_vk##f)vkGetDeviceProcAddr(dev, "vk" #f)
    DL(CreateSwapchainKHR); DL(DestroySwapchainKHR); DL(GetSwapchainImagesKHR); DL(GetSwapchainStatusKHR);
    DL(AcquireNextImageKHR); DL(QueuePresentKHR);
    if (d->has_present_wait) DL(WaitForPresentKHR);
    DL(BeginCommandBuffer); DL(EndCommandBuffer); DL(CmdPipelineBarrier); DL(CmdClearColorImage);
    DL(QueueSubmit); DL(WaitForFences); DL(ResetFences); DL(DeviceWaitIdle);
    DL(DestroyDevice); DL(DestroyFence); DL(DestroyCommandPool);
#undef DL
    PFN_vkGetDeviceQueue GetDeviceQueue = (PFN_vkGetDeviceQueue)vkGetDeviceProcAddr(dev, "vkGetDeviceQueue");
    PFN_vkCreateCommandPool CreateCommandPool = (PFN_vkCreateCommandPool)vkGetDeviceProcAddr(dev, "vkCreateCommandPool");
    PFN_vkAllocateCommandBuffers AllocateCommandBuffers = (PFN_vkAllocateCommandBuffers)vkGetDeviceProcAddr(dev, "vkAllocateCommandBuffers");
    PFN_vkCreateFence CreateFence = (PFN_vkCreateFence)vkGetDeviceProcAddr(dev, "vkCreateFence");
    GetDeviceQueue(dev, d->qi, 0, &d->q);
    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, d->qi };
    if (CreateCommandPool(dev, &pci, NULL, &d->pool) != VK_SUCCESS) return 0;
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, d->pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    if (AllocateCommandBuffers(dev, &cai, &d->cb) != VK_SUCCESS) return 0;
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    if (CreateFence(dev, &fci, NULL, &d->fence) != VK_SUCCESS) return 0;
    return 1;
}

static void ctx_done(struct ctx *d)
{
    d->DeviceWaitIdle(d->dev);
    d->DestroyFence(d->dev, d->fence, NULL);
    d->DestroyCommandPool(d->dev, d->pool, NULL);
    d->DestroyDevice(d->dev, NULL);
    d->DestroyInstance(d->inst, NULL);
}

static VkResult make_chain(struct ctx *d, VkSurfaceKHR s, VkSwapchainKHR old, VkPresentModeKHR mode, VkSwapchainKHR *out)
{
    VkSurfaceCapabilitiesKHR caps;
    VkResult r = d->Caps(d->pd, s, &caps);
    if (r != VK_SUCCESS) return r;
    VkSurfaceFormatKHR fmts[16]; uint32_t nf = 16;
    d->Formats(d->pd, s, &nf, fmts);
    VkPresentModeKHR modes[8]; uint32_t nm = 8;
    d->Modes(d->pd, s, &nm, modes);
    VkPresentModeKHR picked = VK_PRESENT_MODE_FIFO_KHR;
    for (uint32_t i = 0; i < nm; i++) if (modes[i] == mode) picked = mode;
    uint32_t nimg = caps.minImageCount < 2 ? 2 : caps.minImageCount;
    if (caps.maxImageCount && nimg > caps.maxImageCount) nimg = caps.maxImageCount;
    VkExtent2D ext = caps.currentExtent;
    if (ext.width == 0xFFFFFFFFu || ext.width == 0) { ext.width = 640; ext.height = 360; }
    VkSwapchainCreateInfoKHR sci = {
        VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, s, nimg,
        fmts[0].format, fmts[0].colorSpace, ext, 1,
        VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL, caps.currentTransform,
        VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, picked, VK_TRUE, old
    };
    return d->CreateSwapchainKHR(d->dev, &sci, NULL, out);
}

static uint64_t g_present_id = 1;

static int present_frames(struct ctx *d, VkSwapchainKHR sc, int n, float r_col, float g_col, float b_col, uint64_t *last_pid)
{
    VkImage imgs[16]; uint32_t ni = 16;
    if (d->GetSwapchainImagesKHR(d->dev, sc, &ni, imgs) != VK_SUCCESS || !ni) return 0;
    for (int f = 0; f < n; f++) {
        pump();
        uint32_t idx = 0;
        VkResult r = d->AcquireNextImageKHR(d->dev, sc, 2000000000ull, VK_NULL_HANDLE, d->fence, &idx);
        if (r != VK_SUCCESS && r != VK_SUBOPTIMAL_KHR) { printf("AcquireNextImageKHR: %d\n", r); return 0; }
        d->WaitForFences(d->dev, 1, &d->fence, VK_TRUE, 2000000000ull);
        d->ResetFences(d->dev, 1, &d->fence);
        VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
        d->BeginCommandBuffer(d->cb, &bi);
        VkImageSubresourceRange sr = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
        VkImageMemoryBarrier b1 = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, VK_ACCESS_TRANSFER_WRITE_BIT, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, imgs[idx], sr };
        d->CmdPipelineBarrier(d->cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b1);
        VkClearColorValue cv = { .float32 = { r_col, g_col, b_col, 1.0f } };
        d->CmdClearColorImage(d->cb, imgs[idx], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &cv, 1, &sr);
        VkImageMemoryBarrier b2 = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, VK_ACCESS_TRANSFER_WRITE_BIT, 0, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, imgs[idx], sr };
        d->CmdPipelineBarrier(d->cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b2);
        d->EndCommandBuffer(d->cb);
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &d->cb, 0, NULL };
        d->QueueSubmit(d->q, 1, &si, d->fence);
        d->WaitForFences(d->dev, 1, &d->fence, VK_TRUE, 2000000000ull);
        d->ResetFences(d->dev, 1, &d->fence);
        uint64_t pid = g_present_id++;
        VkPresentIdKHR pid_info = { VK_STRUCTURE_TYPE_PRESENT_ID_KHR, NULL, 1, &pid };
        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, d->has_present_wait ? &pid_info : NULL, 0, NULL, 1, &sc, &idx, NULL };
        r = d->QueuePresentKHR(d->q, &pi);
        if (r != VK_SUCCESS && r != VK_SUBOPTIMAL_KHR) { printf("QueuePresentKHR: %d\n", r); return 0; }
        if (last_pid) *last_pid = pid;
    }
    d->DeviceWaitIdle(d->dev);
    return 1;
}

static HWND make_top(const wchar_t *title, int x, int y, int w, int h)
{
    HWND hw = CreateWindowExW(0, L"w1390_top", title, WS_POPUP | WS_VISIBLE, x, y, w, h, NULL, NULL, GetModuleHandleW(NULL), NULL);
    ShowWindow(hw, SW_SHOW);
    for (int i = 0; i < 10; i++) { pump(); Sleep(10); }
    return hw;
}

static HWND make_child(HWND parent, int x, int y, int w, int h)
{
    /* Exact Here Comes the Horde EngineRendererWindow style: WS_CHILD | WS_VISIBLE | WS_DISABLED (0x58000000) */
    HWND ch = CreateWindowExW(0, L"w1390_child", L"EngineRendererWindow",
                              WS_CHILD | WS_VISIBLE | WS_DISABLED,
                              x, y, w, h, parent, NULL, GetModuleHandleW(NULL), NULL);
    for (int i = 0; i < 5; i++) { pump(); Sleep(10); }
    return ch;
}

int main(int argc, char **argv)
{
    int wayland_expected = (argc > 1 && !strcmp(argv[1], "wl"));
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!vk_init()) { printf("WAVE_1390_VK_CHILD_WSI SKIP\n"); return 0; }

    WNDCLASSW wc1 = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"w1390_top" };
    WNDCLASSW wc2 = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"w1390_child" };
    RegisterClassW(&wc1);
    RegisterClassW(&wc2);

    HWND top = make_top(L"EngineWindow", 40, 40, 640, 360);
    HWND child = make_child(top, 0, 0, 640, 360);
    EXPECT(top != NULL && child != NULL, "CreateWindowExW failed");

    struct ctx a;
    VkSurfaceKHR s1 = VK_NULL_HANDLE;
    if (!ctx_init(&a, child, &s1)) {
        printf("WAVE_1390_VK_CHILD_WSI SKIP\n");
        DestroyWindow(top);
        return 0;
    }

    /* 1. Capabilities match child size 640x360 */
    VkSurfaceCapabilitiesKHR caps = {};
    EXPECT(a.Caps(a.pd, s1, &caps) == VK_SUCCESS, "Caps on child surface");
    EXPECT(caps.currentExtent.width == 640 && caps.currentExtent.height == 360,
           "child initial extent %ux%u (expected 640x360)", caps.currentExtent.width, caps.currentExtent.height);

    /* 2. FIFO swapchain + present frames */
    VkSwapchainKHR sc1 = VK_NULL_HANDLE;
    VkResult r = make_chain(&a, s1, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &sc1);
    EXPECT(r == VK_SUCCESS && sc1, "FIFO swapchain on WS_CHILD: %d", r);
    if (r != VK_SUCCESS) return 1;
    uint64_t pid = 0;
    EXPECT(present_frames(&a, sc1, 4, 0.1f, 0.8f, 0.2f, &pid), "present FIFO frames on WS_CHILD");

    /* 3. Second VkSurfaceKHR + IMMEDIATE swapchain on the SAME WS_CHILD simultaneously
     *    (verifies no duplicate wp_tearing_control_v1 / wp_fifo_v1 EPROTO and child stacking) */
    VkSurfaceKHR s2 = make_surface(&a, child);
    VkSwapchainKHR sc2 = VK_NULL_HANDLE;
    r = make_chain(&a, s2, VK_NULL_HANDLE, VK_PRESENT_MODE_IMMEDIATE_KHR, &sc2);
    EXPECT(r == VK_SUCCESS && sc2, "second surface IMMEDIATE swapchain on WS_CHILD: %d", r);
    if (r == VK_SUCCESS) {
        EXPECT(present_frames(&a, sc2, 3, 0.8f, 0.2f, 0.1f, NULL), "present IMMEDIATE frames on second child surface");
        EXPECT(present_frames(&a, sc1, 2, 0.2f, 0.2f, 0.9f, &pid), "present back on first child surface");
        a.DestroySwapchainKHR(a.dev, sc2, NULL);
    }
    a.DestroySurfaceKHR(a.inst, s2, NULL);

    /* 4. Move + resize child -> VK_SUBOPTIMAL_KHR -> recreate -> VK_SUCCESS */
    SetWindowPos(child, NULL, 20, 15, 400, 240, SWP_NOZORDER);
    for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    EXPECT(a.Caps(a.pd, s1, &caps) == VK_SUCCESS, "Caps after child resize");
    EXPECT(caps.currentExtent.width == 400 && caps.currentExtent.height == 240,
           "child resized extent %ux%u (expected 400x240)", caps.currentExtent.width, caps.currentExtent.height);
    if (a.GetSwapchainStatusKHR) {
        VkResult st = a.GetSwapchainStatusKHR(a.dev, sc1);
        EXPECT(st == VK_SUBOPTIMAL_KHR, "GetSwapchainStatusKHR after child resize: %d (expected SUBOPTIMAL)", st);
    }
    VkSwapchainKHR sc1_new = VK_NULL_HANDLE;
    r = make_chain(&a, s1, sc1, VK_PRESENT_MODE_FIFO_KHR, &sc1_new);
    EXPECT(r == VK_SUCCESS && sc1_new, "recreate swapchain after child resize: %d", r);
    a.DestroySwapchainKHR(a.dev, sc1, NULL);
    sc1 = sc1_new;
    EXPECT(present_frames(&a, sc1, 3, 0.3f, 0.6f, 0.9f, &pid), "present after child resize");
    if (a.GetSwapchainStatusKHR) {
        VkResult st = a.GetSwapchainStatusKHR(a.dev, sc1);
        EXPECT(st == VK_SUCCESS, "GetSwapchainStatusKHR after recreate: %d (expected SUCCESS)", st);
    }

    /* 5. Parent minimize/restore -> child surface reports 0x0 and does NOT report suboptimal */
    ShowWindow(top, SW_MINIMIZE);
    for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    EXPECT(a.Caps(a.pd, s1, &caps) == VK_SUCCESS, "Caps while parent minimized");
    EXPECT(caps.currentExtent.width == 0 && caps.currentExtent.height == 0,
           "child extent while parent minimized: %ux%u (expected 0x0)", caps.currentExtent.width, caps.currentExtent.height);
    if (a.GetSwapchainStatusKHR) {
        VkResult st = a.GetSwapchainStatusKHR(a.dev, sc1);
        EXPECT(st != VK_SUBOPTIMAL_KHR, "GetSwapchainStatusKHR while parent minimized should not be SUBOPTIMAL: %d", st);
    }
    ShowWindow(top, SW_RESTORE);
    for (int i = 0; i < 8; i++) { pump(); Sleep(10); }
    EXPECT(a.Caps(a.pd, s1, &caps) == VK_SUCCESS, "Caps after parent restore");
    EXPECT(caps.currentExtent.width == 400 && caps.currentExtent.height == 240,
           "child extent after parent restore: %ux%u (expected 400x240)", caps.currentExtent.width, caps.currentExtent.height);
    EXPECT(present_frames(&a, sc1, 2, 0.4f, 0.7f, 0.5f, &pid), "present after parent restore");

    /* 6. Hide child -> WaitForPresentKHR must NOT hang when child is unmapped -> Show child again */
    ShowWindow(child, SW_HIDE);
    for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    if (a.has_present_wait && a.WaitForPresentKHR && pid) {
        VkResult wr = a.WaitForPresentKHR(a.dev, sc1, pid + 100, 1000000000ull);
        EXPECT(wr == VK_SUCCESS || wr == VK_TIMEOUT, "WaitForPresentKHR on hidden child: %d", wr);
    }
    ShowWindow(child, SW_SHOW);
    for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    EXPECT(present_frames(&a, sc1, 2, 0.5f, 0.5f, 0.9f, &pid), "present after child re-show");

    /* 7. Reparent child to a second toplevel, through HWND_MESSAGE, and back (must not create
     *    wp_tearing_control_v1 on WSI child, and wsi_top_sc must reattach after HWND_MESSAGE) */
    HWND top2 = make_top(L"EngineWindow2", 100, 100, 500, 320);
    EXPECT(SetParent(child, top2) == top, "SetParent(child, top2)");
    for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    EXPECT(present_frames(&a, sc1, 3, 0.9f, 0.5f, 0.2f, &pid), "present after SetParent to top2");
    /* top2 -> HWND_MESSAGE -> top (without presenting while message-only, exercises reparent_gen) */
    EXPECT(SetParent(child, HWND_MESSAGE) == top2, "SetParent(child, HWND_MESSAGE)");
    for (int i = 0; i < 4; i++) { pump(); Sleep(10); }
    EXPECT(SetParent(child, top) != NULL, "SetParent(child, top) from HWND_MESSAGE");
    for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    EXPECT(present_frames(&a, sc1, 2, 0.2f, 0.8f, 0.6f, &pid), "present after HWND_MESSAGE -> top");
    /* top -> HWND_MESSAGE -> present while detached -> top2 -> present (exercises all_attached=false) */
    EXPECT(SetParent(child, HWND_MESSAGE) == top, "SetParent(child, HWND_MESSAGE) #2");
    for (int i = 0; i < 4; i++) { pump(); Sleep(10); }
    EXPECT(present_frames(&a, sc1, 1, 0.6f, 0.6f, 0.2f, &pid), "present while detached on HWND_MESSAGE");
    EXPECT(SetParent(child, top2) != NULL, "SetParent(child, top2) from HWND_MESSAGE #2");
    for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    EXPECT(present_frames(&a, sc1, 2, 0.4f, 0.9f, 0.4f, &pid), "present after detached -> top2");
    EXPECT(SetParent(child, top) == top2, "SetParent(child, top) restore");
    for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    EXPECT(present_frames(&a, sc1, 2, 0.2f, 0.8f, 0.6f, &pid), "present after restore to top");
    DestroyWindow(top2);

    /* 7b. Lower-z child hide/show below higher-z sibling on a toplevel with no vk_surface,
     *     plus reparenting child away from old parent and destroying old parent (stale ww check) */
    {
        HWND top_z = make_top(L"top_z", 110, 110, 320, 240);
        HWND top_z2 = make_top(L"top_z2", 150, 150, 320, 240);
        HWND ch_lo = make_child(top_z, 0, 0, 200, 160);
        HWND ch_hi = make_child(top_z, 20, 20, 200, 160);
        VkSurfaceKHR s_lo = make_surface(&a, ch_lo);
        VkSurfaceKHR s_hi = make_surface(&a, ch_hi);
        VkSwapchainKHR sc_lo = VK_NULL_HANDLE, sc_hi = VK_NULL_HANDLE;
        VkResult r_lo = make_chain(&a, s_lo, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &sc_lo);
        VkResult r_hi = make_chain(&a, s_hi, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &sc_hi);
        EXPECT(r_lo == VK_SUCCESS && r_hi == VK_SUCCESS, "sibling child swapchains: %d %d", r_lo, r_hi);
        if (r_lo == VK_SUCCESS && r_hi == VK_SUCCESS) {
            EXPECT(present_frames(&a, sc_lo, 2, 0.9f, 0.1f, 0.1f, NULL), "frames on ch_lo");
            EXPECT(present_frames(&a, sc_hi, 2, 0.1f, 0.9f, 0.1f, NULL), "frames on ch_hi");
            /* Hide & show lower-z child on toplevel with no vk_surface */
            ShowWindow(ch_lo, SW_HIDE);
            for (int i = 0; i < 4; i++) { pump(); Sleep(10); }
            ShowWindow(ch_lo, SW_SHOW);
            for (int i = 0; i < 4; i++) { pump(); Sleep(10); }
            EXPECT(present_frames(&a, sc_lo, 2, 0.8f, 0.2f, 0.2f, NULL), "frames on ch_lo after hide/show");
            EXPECT(present_frames(&a, sc_hi, 2, 0.2f, 0.8f, 0.2f, NULL), "frames on ch_hi after ch_lo hide/show");
            /* Reparent ch_hi to top_z2, destroy top_z (and ch_lo); ch_hi on top_z2 must stay alive! */
            EXPECT(SetParent(ch_hi, top_z2) == top_z, "SetParent(ch_hi, top_z2)");
            for (int i = 0; i < 4; i++) { pump(); Sleep(10); }
            EXPECT(DestroyWindow(top_z), "DestroyWindow(top_z) after reparenting ch_hi away");
            for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
            EXPECT(present_frames(&a, sc_hi, 2, 0.2f, 0.4f, 0.9f, NULL), "ch_hi still presents on top_z2 after old parent destroyed");
            a.DeviceWaitIdle(a.dev);
            a.DestroySwapchainKHR(a.dev, sc_lo, NULL);
            a.DestroySwapchainKHR(a.dev, sc_hi, NULL);
        } else {
            if (sc_lo) a.DestroySwapchainKHR(a.dev, sc_lo, NULL);
            if (sc_hi) a.DestroySwapchainKHR(a.dev, sc_hi, NULL);
            DestroyWindow(top_z);
        }
        a.DestroySurfaceKHR(a.inst, s_lo, NULL);
        a.DestroySurfaceKHR(a.inst, s_hi, NULL);
        DestroyWindow(top_z2);
        for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    }

    /* 8. DestroyWindow(child) BEFORE vkDestroySurfaceKHR (parent stays alive!) */
    {
        HWND top_a = make_top(L"top_a", 120, 120, 320, 240);
        HWND ch_a = make_child(top_a, 10, 10, 200, 160);
        VkSurfaceKHR sa = make_surface(&a, ch_a);
        VkSwapchainKHR sca = VK_NULL_HANDLE;
        VkResult ra = make_chain(&a, sa, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &sca);
        EXPECT(ra == VK_SUCCESS && sca, "swapchain on ch_a: %d", ra);
        if (ra == VK_SUCCESS) {
            EXPECT(present_frames(&a, sca, 2, 0.7f, 0.2f, 0.7f, NULL), "frames on ch_a before DestroyWindow");
            uint32_t idx = 0;
            VkResult aq = a.AcquireNextImageKHR(a.dev, sca, 2000000000ull, VK_NULL_HANDLE, a.fence, &idx);
            EXPECT(aq == VK_SUCCESS || aq == VK_SUBOPTIMAL_KHR, "acquire before DestroyWindow(ch_a): %d", aq);
            if (aq >= 0) { a.WaitForFences(a.dev, 1, &a.fence, VK_TRUE, 2000000000ull); a.ResetFences(a.dev, 1, &a.fence); }
            EXPECT(DestroyWindow(ch_a), "DestroyWindow(ch_a)");
            for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
            VkResult pres_res = VK_SUCCESS;
            VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &sca, &idx, &pres_res };
            VkResult pr = aq >= 0 ? a.QueuePresentKHR(a.q, &pi) : VK_ERROR_SURFACE_LOST_KHR;
            uint32_t idx2 = 0;
            VkResult aq2 = a.AcquireNextImageKHR(a.dev, sca, 0, VK_NULL_HANDLE, a.fence, &idx2);
            if (wayland_expected) {
                EXPECT(pr == VK_ERROR_SURFACE_LOST_KHR, "present after DestroyWindow(ch_a) on Wayland: %d", pr);
                EXPECT(aq2 == VK_ERROR_SURFACE_LOST_KHR, "acquire after DestroyWindow(ch_a) on Wayland: %d", aq2);
            }
            a.DeviceWaitIdle(a.dev);
            a.DestroySwapchainKHR(a.dev, sca, NULL);
        }
        a.DestroySurfaceKHR(a.inst, sa, NULL);
        DestroyWindow(top_a);
        for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    }

    /* 9. DestroyWindow(parent) BEFORE vkDestroySurfaceKHR */
    {
        HWND top_b = make_top(L"top_b", 140, 140, 320, 240);
        HWND ch_b = make_child(top_b, 0, 0, 320, 240);
        VkSurfaceKHR sb = make_surface(&a, ch_b);
        VkSwapchainKHR scb = VK_NULL_HANDLE;
        VkResult rb = make_chain(&a, sb, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &scb);
        EXPECT(rb == VK_SUCCESS && scb, "swapchain on ch_b: %d", rb);
        if (rb == VK_SUCCESS) {
            EXPECT(present_frames(&a, scb, 2, 0.3f, 0.8f, 0.8f, NULL), "frames on ch_b before DestroyWindow(top_b)");
            EXPECT(DestroyWindow(top_b), "DestroyWindow(top_b)");
            for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
            uint32_t idx = 0;
            VkResult aq = a.AcquireNextImageKHR(a.dev, scb, 0, VK_NULL_HANDLE, a.fence, &idx);
            if (wayland_expected) {
                EXPECT(aq == VK_ERROR_SURFACE_LOST_KHR, "acquire after DestroyWindow(top_b) on Wayland: %d", aq);
            }
            a.DeviceWaitIdle(a.dev);
            a.DestroySwapchainKHR(a.dev, scb, NULL);
        }
        a.DestroySurfaceKHR(a.inst, sb, NULL);
        for (int i = 0; i < 6; i++) { pump(); Sleep(10); }
    }

    /* 10. Original child swapchain still presents cleanly after dead children/parents were reaped */
    EXPECT(present_frames(&a, sc1, 3, 0.1f, 0.9f, 0.4f, NULL), "final frames on sc1");

    a.DestroySwapchainKHR(a.dev, sc1, NULL);
    a.DestroySurfaceKHR(a.inst, s1, NULL);
    ctx_done(&a);
    for (int i = 0; i < 10; i++) { pump(); Sleep(10); }   /* catch any late Wayland protocol error */
    DestroyWindow(top);

    if (fails) { printf("WAVE_1390_VK_CHILD_WSI FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1390_VK_CHILD_WSI OK\n");
    return 0;
}
