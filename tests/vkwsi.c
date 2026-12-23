/* One window, several Vulkan surfaces, devices and swapchains. Bug 266 (BattleBit): a game's second
 * D3D11 swapchain on its window ended the program with "protocol error 0 on wp_fifo_manager_v1": Mesa's
 * WSI gives each swapchain a wp_fifo_v1 / wp_commit_timer_v1 / wp_tearing_control_v1 on its wl_surface
 * and counts swapchains per VkSurfaceKHR only. Bug 282 (BattleBit's black screen): the second one was
 * then refused while the first lived. Now every VkSurfaceKHR has a wl_surface of its own (a sibling
 * content subsurface) and swapchains on several of them present together, the latest on top; a second
 * swapchain on the same VkSurfaceKHR is VK_ERROR_NATIVE_WINDOW_IN_USE_KHR.
 * After every step frames are presented: a protocol error ends the process (no "VKWSI OK").
 * "vkwsi.exe shot": solid frames for screenshots: red on the first swapchain, then green on a second
 * surface's ("VKWSI SHOWN 1"), then blue on the first again ("VKWSI SHOWN 2"), each held 1.5 s. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"
#include "test_hooks.h"

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void pump(void) { MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); } }
static int fails;
static int hdr;   /* "hdr": a non-sRGB colour space (Mesa's wp_color_management_surface_v1 on the surface) */
static const float *solid;   /* present() clears to this colour (NULL: a gradient) */
#define EXPECT(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

struct dv {
    VkInstance inst; VkPhysicalDevice pd; VkDevice dev; VkQueue q; uint32_t qi; VkCommandPool pool; VkCommandBuffer cb; VkFence fence;
    PFN_vkCreateWin32SurfaceKHR CreateWin32SurfaceKHR; PFN_vkDestroySurfaceKHR DestroySurfaceKHR;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR Caps; PFN_vkGetPhysicalDeviceSurfaceCapabilities2KHR Caps2;
    int has_surf_maint, has_present_timing;
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR Formats; PFN_vkGetPhysicalDeviceSurfaceFormats2KHR Formats2;
    PFN_vkGetPhysicalDeviceSurfacePresentModesKHR Modes;
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR Support;
    PFN_vkCreateSwapchainKHR CreateSwapchainKHR; PFN_vkDestroySwapchainKHR DestroySwapchainKHR; PFN_vkGetSwapchainImagesKHR GetSwapchainImagesKHR;
    PFN_vkGetSwapchainStatusKHR GetSwapchainStatusKHR;
    PFN_vkSetSwapchainPresentTimingQueueSizeEXT SetSwapchainPresentTimingQueueSizeEXT;
    PFN_vkGetSwapchainTimingPropertiesEXT GetSwapchainTimingPropertiesEXT;
    PFN_vkGetSwapchainTimeDomainPropertiesEXT GetSwapchainTimeDomainPropertiesEXT;
    PFN_vkGetPastPresentationTimingEXT GetPastPresentationTimingEXT;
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
    LOAD(NULL, vkEnumerateInstanceExtensionProperties);
    const char *iexts[6] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    uint32_t ni = 2;
    if (hdr) iexts[ni++] = "VK_EXT_swapchain_colorspace";
    uint32_t nep = 0;
    if (vkEnumerateInstanceExtensionProperties && vkEnumerateInstanceExtensionProperties(NULL, &nep, NULL) == VK_SUCCESS && nep) {
        VkExtensionProperties *eps = calloc(nep, sizeof *eps);
        if (eps && vkEnumerateInstanceExtensionProperties(NULL, &nep, eps) == VK_SUCCESS) {
            int has_caps2 = 0, has_khr_maint = 0, has_ext_maint = 0;
            for (uint32_t i = 0; i < nep; i++) {
                if (!strcmp(eps[i].extensionName, "VK_KHR_get_surface_capabilities2")) has_caps2 = 1;
                if (!strcmp(eps[i].extensionName, "VK_KHR_surface_maintenance1")) has_khr_maint = 1;
                if (!strcmp(eps[i].extensionName, "VK_EXT_surface_maintenance1")) has_ext_maint = 1;
            }
            if (has_caps2) {
                iexts[ni++] = "VK_KHR_get_surface_capabilities2";
                if (has_khr_maint) { iexts[ni++] = "VK_KHR_surface_maintenance1"; d->has_surf_maint = 1; }
                else if (has_ext_maint) { iexts[ni++] = "VK_EXT_surface_maintenance1"; d->has_surf_maint = 1; }
            }
        }
        free(eps);
    }
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkwsi", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, ni, iexts };
    if (vkCreateInstance(&ici, NULL, &d->inst) != VK_SUCCESS) { printf("vkCreateInstance failed\n"); return 0; }
    VkInstance inst = d->inst;
    LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties); LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr); LOAD(inst, vkGetPhysicalDeviceProperties); LOAD(inst, vkEnumerateDeviceExtensionProperties);
    d->CreateWin32SurfaceKHR = (PFN_vkCreateWin32SurfaceKHR)gipa(inst, "vkCreateWin32SurfaceKHR");
    d->DestroySurfaceKHR = (PFN_vkDestroySurfaceKHR)gipa(inst, "vkDestroySurfaceKHR");
    d->Caps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    d->Caps2 = (PFN_vkGetPhysicalDeviceSurfaceCapabilities2KHR)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilities2KHR");
    d->Formats = (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    d->Formats2 = (PFN_vkGetPhysicalDeviceSurfaceFormats2KHR)gipa(inst, "vkGetPhysicalDeviceSurfaceFormats2KHR");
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
    const char *dexts[4] = { "VK_KHR_swapchain" };
    uint32_t ndexts = 1;
    uint32_t nde = 0;
    if (vkEnumerateDeviceExtensionProperties && vkEnumerateDeviceExtensionProperties(d->pd, NULL, &nde, NULL) == VK_SUCCESS && nde) {
        VkExtensionProperties *deps = calloc(nde, sizeof *deps);
        if (deps && vkEnumerateDeviceExtensionProperties(d->pd, NULL, &nde, deps) == VK_SUCCESS) {
            for (uint32_t i = 0; i < nde; i++)
                if (!strcmp(deps[i].extensionName, "VK_EXT_present_timing")) { dexts[ndexts++] = "VK_EXT_present_timing"; d->has_present_timing = 1; break; }
        }
        free(deps);
    }
    VkPhysicalDevicePresentTimingFeaturesEXT pt_feat = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_TIMING_FEATURES_EXT, NULL, VK_TRUE, VK_FALSE, VK_FALSE };
    if (d->has_present_timing && d->Caps2) {
        VkPresentTimingSurfaceCapabilitiesEXT ptc = { VK_STRUCTURE_TYPE_PRESENT_TIMING_SURFACE_CAPABILITIES_EXT };
        VkSurfaceCapabilities2KHR sc2 = { VK_STRUCTURE_TYPE_SURFACE_CAPABILITIES_2_KHR, &ptc };
        VkPhysicalDeviceSurfaceInfo2KHR si2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, *first };
        if (d->Caps2(d->pd, &si2, &sc2) != VK_SUCCESS || !ptc.presentTimingSupported) d->has_present_timing = 0;
    } else d->has_present_timing = 0;
    if (!d->has_present_timing) ndexts = 1;
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, d->has_present_timing ? &pt_feat : NULL, 0, 1, &qci, 0, NULL, ndexts, dexts, NULL };
    if (vkCreateDevice(d->pd, &dci, NULL, &d->dev) != VK_SUCCESS) {
        d->has_present_timing = 0;
        dci.pNext = NULL; dci.enabledExtensionCount = 1;
        if (vkCreateDevice(d->pd, &dci, NULL, &d->dev) != VK_SUCCESS) { printf("vkCreateDevice failed\n"); return 0; }
    }
    VkDevice dev = d->dev;
#define DL(f) d->f = (PFN_vk##f)vkGetDeviceProcAddr(dev, "vk" #f)
    DL(CreateSwapchainKHR); DL(DestroySwapchainKHR); DL(GetSwapchainImagesKHR); DL(AcquireNextImageKHR); DL(QueuePresentKHR);
    DL(GetSwapchainStatusKHR);
    if (d->has_present_timing) {
        DL(SetSwapchainPresentTimingQueueSizeEXT); DL(GetSwapchainTimingPropertiesEXT);
        DL(GetSwapchainTimeDomainPropertiesEXT); DL(GetPastPresentationTimingEXT);
    }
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
    /* Windows ICDs never return maxImageCount == 0 (Mesa Wayland WSI's unlimited sentinel) */
    EXPECT(caps.maxImageCount > 0 && caps.maxImageCount >= caps.minImageCount,
           "surface maxImageCount=%u (min=%u), must be > 0 and >= minImageCount", caps.maxImageCount, caps.minImageCount);
    uint32_t nf = 64; VkSurfaceFormatKHR fmts[64]; d->Formats(d->pd, s, &nf, fmts);
    /* Windows drivers report B8G8R8A8_UNORM + SRGB_NONLINEAR first (Wine win32u parity) */
    int has_bgra = 0;
    for (uint32_t i = 0; i < nf; i++)
        if (fmts[i].format == VK_FORMAT_B8G8R8A8_UNORM && fmts[i].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR) has_bgra = 1;
    if (has_bgra) {
        EXPECT(fmts[0].format == VK_FORMAT_B8G8R8A8_UNORM && fmts[0].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
               "first surface format=%d space=%d, expected B8G8R8A8_UNORM + SRGB_NONLINEAR", fmts[0].format, fmts[0].colorSpace);
        /* M2: truncated query (*n = 1) must still put B8G8R8A8_UNORM + SRGB_NONLINEAR at index 0 */
        uint32_t one = 1; VkSurfaceFormatKHR f1 = { VK_FORMAT_UNDEFINED, 0 };
        VkResult r1 = d->Formats(d->pd, s, &one, &f1);
        EXPECT((r1 == VK_SUCCESS || r1 == VK_INCOMPLETE) && one == 1 &&
               f1.format == VK_FORMAT_B8G8R8A8_UNORM && f1.colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
               "truncated surface format(*n=1): r=%d n=%u fmt=%d space=%d", r1, one, f1.format, f1.colorSpace);
    }
    if (d->Formats2 && has_bgra) {
        VkPhysicalDeviceSurfaceInfo2KHR si = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, s };
        uint32_t nf2 = 64; VkSurfaceFormat2KHR fmts2[64];
        for (uint32_t i = 0; i < 64; i++) { memset(&fmts2[i], 0, sizeof fmts2[i]); fmts2[i].sType = VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR; }
        if (d->Formats2(d->pd, &si, &nf2, fmts2) == VK_SUCCESS && nf2 > 0) {
            EXPECT(fmts2[0].surfaceFormat.format == VK_FORMAT_B8G8R8A8_UNORM && fmts2[0].surfaceFormat.colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
                   "first surface format2=%d space=%d, expected B8G8R8A8_UNORM + SRGB_NONLINEAR", fmts2[0].surfaceFormat.format, fmts2[0].surfaceFormat.colorSpace);
            uint32_t one2 = 1; VkSurfaceFormat2KHR f2 = { VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR, NULL, { VK_FORMAT_UNDEFINED, 0 } };
            VkResult r2 = d->Formats2(d->pd, &si, &one2, &f2);
            EXPECT((r2 == VK_SUCCESS || r2 == VK_INCOMPLETE) && one2 == 1 &&
                   f2.surfaceFormat.format == VK_FORMAT_B8G8R8A8_UNORM && f2.surfaceFormat.colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
                   "truncated surface format2(*n=1): r=%d n=%u fmt=%d space=%d", r2, one2, f2.surfaceFormat.format, f2.surfaceFormat.colorSpace);
        }
    }
    uint32_t nm = 8; VkPresentModeKHR modes[8]; d->Modes(d->pd, s, &nm, modes);
    VkPresentModeKHR pm = VK_PRESENT_MODE_FIFO_KHR;
    for (uint32_t i = 0; i < nm; i++) if (modes[i] == mode) pm = mode;
    uint32_t fi = 0;
    if (hdr) {
        while (fi < nf && (fmts[fi].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR || fmts[fi].colorSpace == VK_COLOR_SPACE_PASS_THROUGH_EXT)) fi++;
        if (fi == nf) { printf("VKWSI SKIP (no non-sRGB colour space)\n"); exit(0); }
        static int shown; if (!shown++) printf("colour space %d, format %d\n", fmts[fi].colorSpace, fmts[fi].format);
    }
    VkSwapchainCreateInfoKHR sw = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL,
        d->has_present_timing ? VK_SWAPCHAIN_CREATE_PRESENT_TIMING_BIT_EXT : 0, s, caps.minImageCount + 1, fmts[fi].format, fmts[fi].colorSpace,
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
        if (solid) memcpy(c.float32, solid, sizeof c.float32);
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

/* review 282 M1: with the first surface idle below, the vblank grid still gets the compositor's feedback from
 * the surface that presents (TITANIA_TEST_HOOKS=1: dwmapi's TitaniaVblankTest; skipped without wp_presentation) */
static void vblank_follows(struct dv *d, VkSwapchainKHR chain)
{
    BOOL (WINAPI *hook)(int, const LONGLONG *, LONGLONG *) = (void *)GetProcAddress(LoadLibraryA("dwmapi.dll"), "TitaniaVblankTest");
    int n = GetSystemMetrics(SM_CMONITORS), had = 0, now = 0;
    LONGLONG out[6];
    for (int m = 0; hook && m < n; m++) if (hook(m, NULL, out) && out[4]) had = 1;
    EXPECT(hook || !test_hooks_on(), "no TitaniaVblankTest");
    if (!had) { printf("vblank feedback with two surfaces: skipped (no hook or no feedback)\n"); return; }
    for (int m = 0; m < n; m++) hook(m | 0x80000, NULL, NULL);
    for (int i = 0; i < 50 && !now; i++) {
        present(d, chain, 1, 0.25f);
        for (int m = 0; m < n; m++) if (hook(m, NULL, out) && out[4]) now = 1;
    }
    EXPECT(now, "vblank feedback from the presenting (second) surface while the first is idle below it");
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
    int shot = argc > 1 && !strcmp(argv[1], "shot");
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
    if (a.Caps2) {
        VkPhysicalDeviceSurfaceInfo2KHR si2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, s1 };
        VkSurfacePresentModeKHR spm = { VK_STRUCTURE_TYPE_SURFACE_PRESENT_MODE_KHR, NULL, VK_PRESENT_MODE_FIFO_KHR };
        VkSurfacePresentScalingCapabilitiesKHR scale_caps; memset(&scale_caps, 0, sizeof scale_caps);
        scale_caps.sType = VK_STRUCTURE_TYPE_SURFACE_PRESENT_SCALING_CAPABILITIES_KHR;
        VkSurfaceCapabilities2KHR sc2; memset(&sc2, 0, sizeof sc2);
        sc2.sType = VK_STRUCTURE_TYPE_SURFACE_CAPABILITIES_2_KHR;
        if (a.has_surf_maint) { si2.pNext = &spm; sc2.pNext = &scale_caps; }
        VkResult cr = a.Caps2(a.pd, &si2, &sc2);
        EXPECT(cr == VK_SUCCESS && sc2.surfaceCapabilities.maxImageCount > 0 &&
               sc2.surfaceCapabilities.maxImageCount >= sc2.surfaceCapabilities.minImageCount,
               "Caps2: r=%d min=%u max=%u", cr, sc2.surfaceCapabilities.minImageCount, sc2.surfaceCapabilities.maxImageCount);
        if (a.has_surf_maint && cr == VK_SUCCESS)
            EXPECT(scale_caps.minScaledImageExtent.width != 0xFFFFFFFFu && scale_caps.maxScaledImageExtent.width != 0xFFFFFFFFu &&
                   scale_caps.minScaledImageExtent.height != 0xFFFFFFFFu && scale_caps.maxScaledImageExtent.height != 0xFFFFFFFFu,
                   "Caps2 scaling extents left at 0xFFFFFFFF: min=%ux%u max=%ux%u",
                   scale_caps.minScaledImageExtent.width, scale_caps.minScaledImageExtent.height,
                   scale_caps.maxScaledImageExtent.width, scale_caps.maxScaledImageExtent.height);
    }
    if (a.GetSwapchainStatusKHR) {
        VkResult sr = a.GetSwapchainStatusKHR(a.dev, c1);
        EXPECT(sr == VK_SUCCESS || sr == VK_SUBOPTIMAL_KHR, "vkGetSwapchainStatusKHR: %d", sr);
    }
    if (a.has_present_timing && a.GetSwapchainTimeDomainPropertiesEXT && a.GetSwapchainTimingPropertiesEXT &&
        a.SetSwapchainPresentTimingQueueSizeEXT && a.GetPastPresentationTimingEXT) {
        VkSwapchainTimeDomainPropertiesEXT td = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT };
        uint64_t tdc = 0;
        VkResult tr = a.GetSwapchainTimeDomainPropertiesEXT(a.dev, c1, &td, &tdc);
        EXPECT(tr == VK_SUCCESS, "vkGetSwapchainTimeDomainPropertiesEXT count: %d", tr);
        if (tr == VK_SUCCESS && td.timeDomainCount > 0 && td.timeDomainCount <= 16) {
            VkTimeDomainKHR doms[16]; uint64_t ids[16];
            uint32_t total = td.timeDomainCount;
            td.pTimeDomains = doms; td.pTimeDomainIds = ids;
            tr = a.GetSwapchainTimeDomainPropertiesEXT(a.dev, c1, &td, &tdc);
            EXPECT(tr == VK_SUCCESS && td.timeDomainCount == total, "vkGetSwapchainTimeDomainPropertiesEXT fill: %d count=%u/%u", tr, td.timeDomainCount, total);
            int linux_dom = 0;
            for (uint32_t i = 0; i < td.timeDomainCount; i++)
                if (doms[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR || doms[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) linux_dom++;
            EXPECT(linux_dom == 0, "swapchain time domains leaked %d Linux CLOCK_MONOTONIC domains", linux_dom);
            if (total > 1) {
                td.timeDomainCount = 1;
                tr = a.GetSwapchainTimeDomainPropertiesEXT(a.dev, c1, &td, &tdc);
                EXPECT(tr == VK_INCOMPLETE && td.timeDomainCount == 1, "short time domains query: %d count=%u", tr, td.timeDomainCount);
            }
        }
        VkSwapchainTimingPropertiesEXT tp = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
        uint64_t tpc = 0;
        tr = a.GetSwapchainTimingPropertiesEXT(a.dev, c1, &tp, &tpc);
        EXPECT(tr == VK_SUCCESS || tr == VK_NOT_READY, "vkGetSwapchainTimingPropertiesEXT: %d", tr);
        tr = a.SetSwapchainPresentTimingQueueSizeEXT(a.dev, c1, 4);
        EXPECT(tr == VK_SUCCESS, "vkSetSwapchainPresentTimingQueueSizeEXT: %d", tr);
        VkPastPresentationTimingInfoEXT pti = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_INFO_EXT, NULL, 0, c1 };
        VkPastPresentationTimingEXT items[4];
        memset(items, 0, sizeof items);
        for (int i = 0; i < 4; i++) items[i].sType = VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_EXT;
        VkPastPresentationTimingPropertiesEXT ptp = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT, NULL, 0, 0, 4, items };
        tr = a.GetPastPresentationTimingEXT(a.dev, &pti, &ptp);
        EXPECT(tr == VK_SUCCESS || tr == VK_NOT_READY || tr == VK_INCOMPLETE, "vkGetPastPresentationTimingEXT: %d", tr);
        printf("VK_EXT_present_timing checked (domains=%u, past=%u)\n", td.timeDomainCount, ptp.presentationTimingCount);
    }
    EXPECT(present(&a, c1, 5, 0.1f), "frames on the first swapchain");

    if (shot) {
        static const float red[4] = { 1, 0, 0, 1 }, green[4] = { 0, 1, 0, 1 }, blue[4] = { 0, 0, 1, 1 };
        solid = red;
        EXPECT(present(&a, c1, 10, 0), "red frames");
        s2 = make_surface(&a, hwnd);
        r = make_chain(&a, s2, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &c2);
        EXPECT(r == VK_SUCCESS, "second surface's swapchain while the first lives: %d", r);
        if (r) return 1;
        solid = green;
        EXPECT(present(&a, c2, 10, 0), "green frames on the second surface");
        printf("VKWSI SHOWN 1\n");
        for (int i = 0; i < 150; i++) { pump(); Sleep(10); }
        solid = blue;
        EXPECT(present(&a, c1, 10, 0), "blue frames on the first surface again (raised)");
        printf("VKWSI SHOWN 2\n");
        for (int i = 0; i < 150; i++) { pump(); Sleep(10); }
        a.DestroySwapchainKHR(a.dev, c2, NULL); a.DestroySurfaceKHR(a.inst, s2, NULL);
        a.DestroySwapchainKHR(a.dev, c1, NULL); a.DestroySurfaceKHR(a.inst, s1, NULL);
        dv_done(&a);
        for (int i = 0; i < 10; i++) { pump(); Sleep(10); }
        DestroyWindow(hwnd); DestroyWindow(other);
        printf(fails ? "VKWSI FAIL (%d)\n" : "VKWSI OK\n", fails);
        return fails != 0;
    }

    /* a second VkSurfaceKHR on the window, a swapchain on it while the first lives (bugs 266, 282):
     * both present (their own wl_surfaces, so no second wp_fifo_v1 on one), the latest on top */
    s2 = make_surface(&a, hwnd);
    r = make_chain(&a, s2, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cx);
    printf("second surface, second swapchain while the first lives: %d\n", r);
    EXPECT(r == VK_SUCCESS, "second surface's swapchain while the first lives: %d", r);
    if (r == VK_SUCCESS) {
        EXPECT(present(&a, cx, 3, 0.15f), "frames on the second surface's swapchain");
        EXPECT(present(&a, c1, 3, 0.2f), "frames on the first swapchain while the second lives");
        EXPECT(present(&a, cx, 3, 0.25f), "frames on the second one again");
        vblank_follows(&a, cx);
        a.DestroySwapchainKHR(a.dev, cx, NULL);
    }
    EXPECT(present(&a, c1, 3, 0.2f), "frames on the first swapchain after the second went");
    /* IMMEDIATE (Mesa adds a tearing-control object on the second surface) */
    cx = VK_NULL_HANDLE;
    r = make_chain(&a, s2, VK_NULL_HANDLE, VK_PRESENT_MODE_IMMEDIATE_KHR, &cx);
    EXPECT(r == VK_SUCCESS, "second surface, IMMEDIATE: %d", r);
    if (r == VK_SUCCESS) { EXPECT(present(&a, cx, 3, 0.25f), "IMMEDIATE frames on the second surface"); a.DestroySwapchainKHR(a.dev, cx, NULL); }
    /* the same surface again without oldSwapchain */
    cx = VK_NULL_HANDLE;
    r = make_chain(&a, s1, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cx);
    EXPECT(r == VK_ERROR_NATIVE_WINDOW_IN_USE_KHR, "same surface, no oldSwapchain: %d", r);
    if (r == VK_SUCCESS) a.DestroySwapchainKHR(a.dev, cx, NULL);
    /* misuse: oldSwapchain of another window (any result, but the connection survives) */
    so = make_surface(&a, other);
    r = make_chain(&a, so, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &co);
    EXPECT(r == VK_SUCCESS, "swapchain on the other window: %d (windows are independent)", r);
    if (r == VK_SUCCESS) {
        EXPECT(present(&a, co, 3, 0.9f), "frames on the other window");
        cx = VK_NULL_HANDLE;
        r = make_chain(&a, s2, co, VK_PRESENT_MODE_FIFO_KHR, &cx);
        printf("oldSwapchain of another window: %d\n", r);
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

    /* a second instance and device on the same window (a second D3D device): both present */
    if (!dv_init(&b, hwnd, &s3)) return 1;
    VkSwapchainKHR cb = VK_NULL_HANDLE;
    r = make_chain(&b, s3, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cb);
    EXPECT(r == VK_SUCCESS, "second device while the first presents: %d", r);
    if (r) return 1;
    EXPECT(present(&b, cb, 5, 0.7f), "frames of the second device");
    EXPECT(present(&a, c3, 3, 0.6f), "frames of the first device while the second lives");
    a.DestroySwapchainKHR(a.dev, c3, NULL);
    a.DestroySwapchainKHR(a.dev, VK_NULL_HANDLE, NULL);   /* allowed, changes nothing */
    /* the first device's first surface again while the second device presents */
    r = make_chain(&a, s1, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &c1);
    EXPECT(r == VK_SUCCESS, "first device while the second presents: %d", r);
    if (r) return 1;
    EXPECT(present(&a, c1, 3, 0.8f), "frames of the first device again");
    EXPECT(present(&b, cb, 3, 0.7f), "frames of the second device after it");
    b.DestroySwapchainKHR(b.dev, cb, NULL);
    b.DestroySurfaceKHR(b.inst, s3, NULL);
    dv_done(&b);
    EXPECT(present(&a, c1, 5, 0.8f), "frames of the first device once the second is gone");
    {   /* DestroyWindow under live swapchains (one on the content surface, one on a sibling): the next
         * present and acquire are VK_ERROR_SURFACE_LOST_KHR, the process lives (was a protocol error, exit 1) */
        HWND dead = make_window(L"vkwsi dead", 800);
        VkSurfaceKHR sd1 = make_surface(&a, dead), sd2 = make_surface(&a, dead);
        VkSwapchainKHR cd1 = VK_NULL_HANDLE, cd2 = VK_NULL_HANDLE;
        VkResult r1 = make_chain(&a, sd1, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cd1);
        VkResult r2 = make_chain(&a, sd2, VK_NULL_HANDLE, VK_PRESENT_MODE_FIFO_KHR, &cd2);
        EXPECT(r1 == VK_SUCCESS && r2 == VK_SUCCESS, "swapchains on the window to destroy: %d %d", r1, r2);
        if (r1 == VK_SUCCESS && r2 == VK_SUCCESS) {
            EXPECT(present(&a, cd1, 2, 0.1f) && present(&a, cd2, 2, 0.2f), "frames before DestroyWindow");
            uint32_t idx = 0;
            VkResult ra = a.AcquireNextImageKHR(a.dev, cd1, 2000000000ull, VK_NULL_HANDLE, a.fence, &idx);
            EXPECT(ra == VK_SUCCESS || ra == VK_SUBOPTIMAL_KHR, "acquire before DestroyWindow: %d", ra);
            if (ra >= 0) { a.WaitForFences(a.dev, 1, &a.fence, VK_TRUE, 2000000000ull); a.ResetFences(a.dev, 1, &a.fence); }
            EXPECT(DestroyWindow(dead), "DestroyWindow under live swapchains");
            for (int i = 0; i < 10; i++) { pump(); Sleep(10); }
            VkResult res = VK_SUCCESS;
            VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &cd1, &idx, &res };
            VkResult rp = ra >= 0 ? a.QueuePresentKHR(a.q, &pi) : VK_ERROR_SURFACE_LOST_KHR;
            EXPECT(rp == VK_ERROR_SURFACE_LOST_KHR && (ra < 0 || res == VK_ERROR_SURFACE_LOST_KHR), "present after DestroyWindow: %d (pResults %d)", rp, res);
            uint32_t idx2;
            ra = a.AcquireNextImageKHR(a.dev, cd2, 0, VK_NULL_HANDLE, a.fence, &idx2);
            EXPECT(ra == VK_ERROR_SURFACE_LOST_KHR, "acquire on the sibling after DestroyWindow: %d", ra);
            printf("DestroyWindow under live swapchains: present %d, acquire %d\n", rp, ra);
        }
        if (cd1) a.DestroySwapchainKHR(a.dev, cd1, NULL);
        if (cd2) a.DestroySwapchainKHR(a.dev, cd2, NULL);
        a.DestroySurfaceKHR(a.inst, sd1, NULL); a.DestroySurfaceKHR(a.inst, sd2, NULL);
        for (int i = 0; i < 10; i++) { pump(); Sleep(10); }
        EXPECT(present(&a, c1, 3, 0.8f), "frames on another window after the destroyed one's swapchains went");
    }
    a.DestroySwapchainKHR(a.dev, c1, NULL);
    a.DestroySurfaceKHR(a.inst, s1, NULL); a.DestroySurfaceKHR(a.inst, s2, NULL); a.DestroySurfaceKHR(a.inst, so, NULL);
    dv_done(&a);
    for (int i = 0; i < 10; i++) { pump(); Sleep(10); }   /* a late protocol error still ends the process before the verdict */
    DestroyWindow(hwnd); DestroyWindow(other);
    if (fails) { printf("VKWSI FAIL (%d)\n", fails); return 1; }
    printf("VKWSI OK\n");
    return 0;
}
