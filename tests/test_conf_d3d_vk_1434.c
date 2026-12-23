/* Wave 1434: Vulkan/WSI Win11 26100 Wine conformance regression test.
 * Pins:
 *  1. supportedUsageFlags excludes VK_IMAGE_USAGE_ATTACHMENT_FEEDBACK_LOOP_BIT_EXT (0x80000) and
 *     supportedCompositeAlpha is OPAQUE-only on Win32 surfaces.
 *  2. DestroyWindow(hwnd) before first present: first vkAcquireNextImageKHR succeeds and signals
 *     its fence (no infinite vkWaitForFences hang), subsequent present & acquire report
 *     VK_ERROR_SURFACE_LOST_KHR on Wayland; second acquire without present also reports
 *     VK_ERROR_SURFACE_LOST_KHR (never exhausts Mesa swapchain images).
 *  3. Already-presented swapchain after DestroyWindow immediately reports VK_ERROR_SURFACE_LOST_KHR
 *     on acquire (preserving vkwsi/child-wsi teardown contract).
 *  4. Destroyed-HWND surface (both Wayland and headless): SurfaceCapabilities(2) ->
 *     VK_ERROR_SURFACE_LOST_KHR and vkCreateSwapchainKHR -> VK_ERROR_INITIALIZATION_FAILED.
 *  5. Minimized 0x0 vkCreateSwapchainKHR clamps extent >= 1x1 internally so Mesa Wayland WSI never
 *     calls wl_shm_create_pool(size=0) -> fatal EPROTO; acquire/present succeed while minimized and
 *     report VK_SUBOPTIMAL_KHR once restored.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { printf("FAIL(%d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

struct vk_ctx {
    VkInstance inst;
    VkPhysicalDevice pd;
    VkDevice dev;
    VkQueue q;
    uint32_t qi;
    VkCommandPool pool;
    VkCommandBuffer cb;
    VkFence fence;
    PFN_vkDestroyInstance DestroyInstance;
    PFN_vkCreateWin32SurfaceKHR CreateWin32SurfaceKHR;
    PFN_vkDestroySurfaceKHR DestroySurfaceKHR;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR Caps;
    PFN_vkGetPhysicalDeviceSurfaceCapabilities2KHR Caps2;
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR Formats;
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR Support;
    PFN_vkCreateSwapchainKHR CreateSwapchainKHR;
    PFN_vkDestroySwapchainKHR DestroySwapchainKHR;
    PFN_vkGetSwapchainImagesKHR GetSwapchainImagesKHR;
    PFN_vkAcquireNextImageKHR AcquireNextImageKHR;
    PFN_vkAcquireNextImage2KHR AcquireNextImage2KHR;
    PFN_vkQueuePresentKHR QueuePresentKHR;
    PFN_vkGetSwapchainStatusKHR GetSwapchainStatusKHR;
    PFN_vkResetCommandBuffer ResetCommandBuffer;
    PFN_vkBeginCommandBuffer BeginCommandBuffer;
    PFN_vkEndCommandBuffer EndCommandBuffer;
    PFN_vkCmdPipelineBarrier CmdPipelineBarrier;
    PFN_vkQueueSubmit QueueSubmit;
    PFN_vkWaitForFences WaitForFences;
    PFN_vkResetFences ResetFences;
    PFN_vkDeviceWaitIdle DeviceWaitIdle;
    PFN_vkDestroyDevice DestroyDevice;
    PFN_vkDestroyFence DestroyFence;
    PFN_vkDestroyCommandPool DestroyCommandPool;
};

static HWND make_window(const wchar_t *title, int w, int h)
{
    HWND hwnd = CreateWindowW(L"vk1434cls", title, WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              80, 80, w, h, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump();
    return hwnd;
}

static VkSurfaceKHR make_surface(struct vk_ctx *v, HWND hwnd)
{
    VkWin32SurfaceCreateInfoKHR ci = {
        VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), hwnd
    };
    VkSurfaceKHR s = VK_NULL_HANDLE;
    VkResult r = v->CreateWin32SurfaceKHR(v->inst, &ci, NULL, &s);
    CHECK(r == VK_SUCCESS && s != VK_NULL_HANDLE, "CreateWin32SurfaceKHR(%p): %d", (void *)hwnd, r);
    return s;
}

static VkResult make_swapchain_ext(struct vk_ctx *v, VkSurfaceKHR s, VkExtent2D ext,
                                   uint32_t min_imgs, VkSwapchainKHR *out)
{
    VkSwapchainCreateInfoKHR ci = {
        VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, s,
        min_imgs ? min_imgs : 2u,
        VK_FORMAT_B8G8R8A8_UNORM, VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
        ext, 1,
        VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR,
        VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
        VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, VK_NULL_HANDLE
    };
    return v->CreateSwapchainKHR(v->dev, &ci, NULL, out);
}

static VkResult transition_and_present(struct vk_ctx *v, VkSwapchainKHR sc, VkImage img,
                                       uint32_t idx, VkResult *out_per_sc)
{
    v->ResetCommandBuffer(v->cb, 0);
    VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
    v->BeginCommandBuffer(v->cb, &bi);
    VkImageMemoryBarrier bar = {
        VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, 0,
        VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, img,
        { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 }
    };
    v->CmdPipelineBarrier(v->cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
                          0, 0, NULL, 0, NULL, 1, &bar);
    v->EndCommandBuffer(v->cb);
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &v->cb, 0, NULL };
    v->ResetFences(v->dev, 1, &v->fence);
    VkResult sr = v->QueueSubmit(v->q, 1, &si, v->fence);
    CHECK(sr == VK_SUCCESS, "QueueSubmit: %d", sr);
    VkResult wr = v->WaitForFences(v->dev, 1, &v->fence, VK_TRUE, 5000000000ull);
    CHECK(wr == VK_SUCCESS, "WaitForFences after submit: %d", wr);
    v->ResetFences(v->dev, 1, &v->fence);
    if (out_per_sc) *out_per_sc = (VkResult)0x7777;
    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &sc, &idx, out_per_sc };
    return v->QueuePresentKHR(v->q, &pi);
}

int main(int argc, char **argv)
{
    int on_wayland = (argc > 1 && strcmp(argv[1], "wl") == 0);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"vk1434cls";
    RegisterClassW(&wc);

    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) { printf("CONF_D3D_VK_1434 SKIP (no vulkan-1.dll)\n"); return 0; }
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    PFN_vkCreateInstance create_inst = gipa ? (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance") : NULL;
    if (!create_inst) { printf("CONF_D3D_VK_1434 SKIP (no vkCreateInstance)\n"); return 0; }

    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface", "VK_KHR_get_surface_capabilities2" };
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vk1434", 1, NULL, 0, VK_MAKE_VERSION(1, 1, 0) };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 3, iexts };
    struct vk_ctx v;
    memset(&v, 0, sizeof v);
    VkResult r = create_inst(&ici, NULL, &v.inst);
    if (r != VK_SUCCESS) {
        ici.enabledExtensionCount = 2;
        r = create_inst(&ici, NULL, &v.inst);
    }
    if (r != VK_SUCCESS) { printf("CONF_D3D_VK_1434 SKIP (vkCreateInstance=%d)\n", r); return 0; }

#define GI(name) v.name = (PFN_vk##name)gipa(v.inst, "vk" #name)
    GI(DestroyInstance); GI(CreateWin32SurfaceKHR); GI(DestroySurfaceKHR);
    v.Caps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(v.inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    v.Caps2 = (PFN_vkGetPhysicalDeviceSurfaceCapabilities2KHR)gipa(v.inst, "vkGetPhysicalDeviceSurfaceCapabilities2KHR");
    v.Formats = (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)gipa(v.inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    v.Support = (PFN_vkGetPhysicalDeviceSurfaceSupportKHR)gipa(v.inst, "vkGetPhysicalDeviceSurfaceSupportKHR");
#undef GI

    PFN_vkEnumeratePhysicalDevices enum_pd = (PFN_vkEnumeratePhysicalDevices)gipa(v.inst, "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceQueueFamilyProperties get_qfp = (PFN_vkGetPhysicalDeviceQueueFamilyProperties)gipa(v.inst, "vkGetPhysicalDeviceQueueFamilyProperties");
    PFN_vkCreateDevice create_dev = (PFN_vkCreateDevice)gipa(v.inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(v.inst, "vkGetDeviceProcAddr");
    uint32_t npd = 8;
    VkPhysicalDevice pds[8];
    if (!enum_pd || enum_pd(v.inst, &npd, pds) < 0 || !npd) {
        v.DestroyInstance(v.inst, NULL);
        printf("CONF_D3D_VK_1434 SKIP (no physical device)\n");
        return 0;
    }

    HWND probe_w = make_window(L"probe", 200, 200);
    VkSurfaceKHR probe_s = make_surface(&v, probe_w);
    int found = 0;
    for (uint32_t i = 0; i < npd && !found; i++) {
        uint32_t nq = 16;
        VkQueueFamilyProperties qfp[16];
        get_qfp(pds[i], &nq, qfp);
        for (uint32_t q = 0; q < nq; q++) {
            VkBool32 sup = VK_FALSE;
            if ((qfp[q].queueFlags & VK_QUEUE_GRAPHICS_BIT) &&
                v.Support(pds[i], q, probe_s, &sup) == VK_SUCCESS && sup) {
                v.pd = pds[i];
                v.qi = q;
                found = 1;
                break;
            }
        }
    }
    if (!found) {
        v.DestroySurfaceKHR(v.inst, probe_s, NULL);
        DestroyWindow(probe_w);
        v.DestroyInstance(v.inst, NULL);
        printf("CONF_D3D_VK_1434 SKIP (no graphics+present queue)\n");
        return 0;
    }

    /* Test 1: supportedUsageFlags & supportedCompositeAlpha Win32 WSI parity */
    {
        VkSurfaceCapabilitiesKHR caps;
        memset(&caps, 0, sizeof caps);
        r = v.Caps(v.pd, probe_s, &caps);
        CHECK(r == VK_SUCCESS, "SurfaceCapabilities(live): %d", r);
        CHECK(caps.supportedCompositeAlpha == VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
              "supportedCompositeAlpha=%#x expected OPAQUE(0x1)", (unsigned)caps.supportedCompositeAlpha);
        CHECK((caps.supportedUsageFlags & 0x00080000u) == 0,
              "supportedUsageFlags=%#x still has ATTACHMENT_FEEDBACK_LOOP_BIT_EXT(0x80000)",
              (unsigned)caps.supportedUsageFlags);
        if (v.Caps2) {
            VkPhysicalDeviceSurfaceInfo2KHR si2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, probe_s };
            VkSurfaceCapabilities2KHR sc2;
            memset(&sc2, 0, sizeof sc2);
            sc2.sType = VK_STRUCTURE_TYPE_SURFACE_CAPABILITIES_2_KHR;
            r = v.Caps2(v.pd, &si2, &sc2);
            CHECK(r == VK_SUCCESS, "SurfaceCapabilities2(live): %d", r);
            CHECK((sc2.surfaceCapabilities.supportedUsageFlags & 0x00080000u) == 0,
                  "Caps2 supportedUsageFlags=%#x still has 0x80000",
                  (unsigned)sc2.surfaceCapabilities.supportedUsageFlags);
        }
    }
    v.DestroySurfaceKHR(v.inst, probe_s, NULL);
    DestroyWindow(probe_w);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, v.qi, 1, &prio };
    const char *dexts[] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, dexts, NULL };
    r = create_dev(v.pd, &dci, NULL, &v.dev);
    if (r != VK_SUCCESS) {
        v.DestroyInstance(v.inst, NULL);
        printf("CONF_D3D_VK_1434 SKIP (vkCreateDevice=%d)\n", r);
        return 0;
    }

#define GD(name) v.name = (PFN_vk##name)gdpa(v.dev, "vk" #name)
    GD(CreateSwapchainKHR); GD(DestroySwapchainKHR); GD(GetSwapchainImagesKHR);
    GD(AcquireNextImageKHR); GD(AcquireNextImage2KHR); GD(QueuePresentKHR);
    GD(GetSwapchainStatusKHR);
    GD(ResetCommandBuffer); GD(BeginCommandBuffer); GD(EndCommandBuffer);
    GD(CmdPipelineBarrier); GD(QueueSubmit); GD(WaitForFences); GD(ResetFences);
    GD(DeviceWaitIdle); GD(DestroyDevice); GD(DestroyFence); GD(DestroyCommandPool);
#undef GD
    PFN_vkGetDeviceQueue get_q = (PFN_vkGetDeviceQueue)gdpa(v.dev, "vkGetDeviceQueue");
    PFN_vkCreateCommandPool create_pool = (PFN_vkCreateCommandPool)gdpa(v.dev, "vkCreateCommandPool");
    PFN_vkAllocateCommandBuffers alloc_cb = (PFN_vkAllocateCommandBuffers)gdpa(v.dev, "vkAllocateCommandBuffers");
    PFN_vkCreateFence create_fence = (PFN_vkCreateFence)gdpa(v.dev, "vkCreateFence");
    get_q(v.dev, v.qi, 0, &v.q);

    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, v.qi };
    CHECK(create_pool(v.dev, &pci, NULL, &v.pool) == VK_SUCCESS, "CreateCommandPool");
    VkCommandBufferAllocateInfo cbai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, v.pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    CHECK(alloc_cb(v.dev, &cbai, &v.cb) == VK_SUCCESS, "AllocateCommandBuffers");
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    CHECK(create_fence(v.dev, &fci, NULL, &v.fence) == VK_SUCCESS, "CreateFence");

    /* Test 2: DestroyWindow BEFORE first present -> first acquire MUST succeed and signal fence
     * (fixes vulkan-1:vulkan BUG-P0 infinite vkWaitForFences hang!), then present & 2nd acquire
     * report VK_ERROR_SURFACE_LOST_KHR on Wayland; dead surface caps/CreateSwapchain fail properly. */
    {
        HWND hwnd = make_window(L"dead_before_present", 200, 200);
        VkSurfaceKHR s = make_surface(&v, hwnd);
        VkSurfaceCapabilitiesKHR caps;
        CHECK(v.Caps(v.pd, s, &caps) == VK_SUCCESS, "Caps before DestroyWindow");
        VkSwapchainKHR sc = VK_NULL_HANDLE;
        r = make_swapchain_ext(&v, s, caps.currentExtent, caps.minImageCount, &sc);
        CHECK(r == VK_SUCCESS && sc != VK_NULL_HANDLE, "CreateSwapchain(dead_before_present): %d", r);
        VkImage imgs[16];
        uint32_t nimgs = 16;
        CHECK(v.GetSwapchainImagesKHR(v.dev, sc, &nimgs, imgs) >= 0 && nimgs > 0, "GetSwapchainImages");

        CHECK(DestroyWindow(hwnd), "DestroyWindow(dead_before_present)");
        for (int i = 0; i < 4; i++) { pump(); Sleep(5); }

        uint32_t idx = 0xdeadbeefu;
        v.ResetFences(v.dev, 1, &v.fence);
        r = v.AcquireNextImageKHR(v.dev, sc, UINT64_MAX, VK_NULL_HANDLE, v.fence, &idx);
        CHECK(r == VK_SUCCESS, "1st AcquireNextImage after DestroyWindow (unpresented): %d", r);
        CHECK(idx < nimgs, "1st acquire idx=%u nimgs=%u", idx, nimgs);
        VkResult wr = v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull);
        CHECK(wr == VK_SUCCESS, "WaitForFences on 1st dead acquire: %d", wr);
        v.ResetFences(v.dev, 1, &v.fence);

        VkResult pres_each = VK_SUCCESS;
        VkResult pr = transition_and_present(&v, sc, imgs[idx < nimgs ? idx : 0], idx < nimgs ? idx : 0, &pres_each);
        if (on_wayland) {
            CHECK(pr == VK_ERROR_SURFACE_LOST_KHR, "Present after DestroyWindow on Wayland: %d", pr);
            CHECK(pres_each == VK_ERROR_SURFACE_LOST_KHR, "pResults[0] after DestroyWindow: %d", pres_each);
        }

        if (v.AcquireNextImage2KHR) {
            uint32_t idx2 = 0xdeadbeefu;
            VkAcquireNextImageInfoKHR ai2 = {
                VK_STRUCTURE_TYPE_ACQUIRE_NEXT_IMAGE_INFO_KHR, NULL, sc, 2000000000ull, VK_NULL_HANDLE, v.fence, 1
            };
            VkResult r2 = v.AcquireNextImage2KHR(v.dev, &ai2, &idx2);
            if (on_wayland) {
                CHECK(r2 == VK_ERROR_SURFACE_LOST_KHR, "2nd Acquire2 after dead present on Wayland: %d", r2);
            } else if (r2 >= 0) {
                v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull);
                v.ResetFences(v.dev, 1, &v.fence);
            }
        }
        v.DeviceWaitIdle(v.dev);
        v.DestroySwapchainKHR(v.dev, sc, NULL);

        /* Test 4: destroyed HWND surface caps -> SURFACE_LOST, CreateSwapchain -> INITIALIZATION_FAILED */
        r = v.Caps(v.pd, s, &caps);
        CHECK(r == VK_ERROR_SURFACE_LOST_KHR, "Caps(destroyed hwnd): %d expected SURFACE_LOST", r);
        if (v.Caps2) {
            VkPhysicalDeviceSurfaceInfo2KHR si2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, s };
            VkSurfaceCapabilities2KHR sc2;
            memset(&sc2, 0, sizeof sc2);
            sc2.sType = VK_STRUCTURE_TYPE_SURFACE_CAPABILITIES_2_KHR;
            r = v.Caps2(v.pd, &si2, &sc2);
            CHECK(r == VK_ERROR_SURFACE_LOST_KHR, "Caps2(destroyed hwnd): %d expected SURFACE_LOST", r);
        }
        VkSwapchainKHR sc_bad = VK_NULL_HANDLE;
        VkExtent2D ext_bad = { 64, 64 };
        r = make_swapchain_ext(&v, s, ext_bad, 2, &sc_bad);
        CHECK(r == VK_ERROR_INITIALIZATION_FAILED, "CreateSwapchain(destroyed hwnd): %d expected INIT_FAILED", r);
        if (r == VK_SUCCESS && sc_bad) v.DestroySwapchainKHR(v.dev, sc_bad, NULL);

        v.DestroySurfaceKHR(v.inst, s, NULL);
    }

    /* Test 2b: DestroyWindow before first present, calling Acquire twice WITHOUT present:
     * 1st succeeds + signals fence, 2nd on Wayland returns VK_ERROR_SURFACE_LOST_KHR. */
    {
        HWND hwnd = make_window(L"dead_double_acquire", 180, 180);
        VkSurfaceKHR s = make_surface(&v, hwnd);
        VkSurfaceCapabilitiesKHR caps;
        CHECK(v.Caps(v.pd, s, &caps) == VK_SUCCESS, "Caps(dead_double_acquire)");
        VkSwapchainKHR sc = VK_NULL_HANDLE;
        CHECK(make_swapchain_ext(&v, s, caps.currentExtent, caps.minImageCount, &sc) == VK_SUCCESS,
              "CreateSwapchain(dead_double_acquire)");
        CHECK(DestroyWindow(hwnd), "DestroyWindow(dead_double_acquire)");
        for (int i = 0; i < 4; i++) { pump(); Sleep(5); }

        uint32_t idx1 = 0xdeadbeefu, idx2 = 0xdeadbeefu;
        v.ResetFences(v.dev, 1, &v.fence);
        VkResult r1 = v.AcquireNextImageKHR(v.dev, sc, 2000000000ull, VK_NULL_HANDLE, v.fence, &idx1);
        CHECK(r1 == VK_SUCCESS && idx1 != 0xdeadbeefu, "dead_double_acquire 1st: r=%d idx=%u", r1, idx1);
        if (r1 >= 0) {
            CHECK(v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull) == VK_SUCCESS, "wait 1st dead acquire");
            v.ResetFences(v.dev, 1, &v.fence);
        }
        VkResult r2 = v.AcquireNextImageKHR(v.dev, sc, 0, VK_NULL_HANDLE, v.fence, &idx2);
        if (on_wayland) {
            CHECK(r2 == VK_ERROR_SURFACE_LOST_KHR, "dead_double_acquire 2nd on Wayland: %d", r2);
        } else if (r2 >= 0) {
            v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull);
            v.ResetFences(v.dev, 1, &v.fence);
        }
        v.DeviceWaitIdle(v.dev);
        v.DestroySwapchainKHR(v.dev, sc, NULL);
        v.DestroySurfaceKHR(v.inst, s, NULL);
    }

    /* Test 2c: Read-only vkGetSwapchainStatusKHR after DestroyWindow BEFORE first acquire must NOT
     * poison c.presented (the subsequent first vkAcquireNextImageKHR must still succeed & signal fence). */
    if (v.GetSwapchainStatusKHR) {
        HWND hwnd = make_window(L"dead_status_then_acquire", 180, 180);
        VkSurfaceKHR s = make_surface(&v, hwnd);
        VkSurfaceCapabilitiesKHR caps;
        CHECK(v.Caps(v.pd, s, &caps) == VK_SUCCESS, "Caps(dead_status_then_acquire)");
        VkSwapchainKHR sc = VK_NULL_HANDLE;
        CHECK(make_swapchain_ext(&v, s, caps.currentExtent, caps.minImageCount, &sc) == VK_SUCCESS,
              "CreateSwapchain(dead_status_then_acquire)");
        CHECK(DestroyWindow(hwnd), "DestroyWindow(dead_status_then_acquire)");
        for (int i = 0; i < 4; i++) { pump(); Sleep(5); }

        VkResult sr = v.GetSwapchainStatusKHR(v.dev, sc);
        if (on_wayland) {
            CHECK(sr == VK_ERROR_SURFACE_LOST_KHR, "GetSwapchainStatusKHR after DestroyWindow on Wayland: %d", sr);
        } else {
            CHECK(sr == VK_SUCCESS || sr == VK_SUBOPTIMAL_KHR || sr == VK_ERROR_SURFACE_LOST_KHR,
                  "GetSwapchainStatusKHR after DestroyWindow headless: %d", sr);
        }

        uint32_t idx = 0xdeadbeefu;
        v.ResetFences(v.dev, 1, &v.fence);
        VkResult ar = v.AcquireNextImageKHR(v.dev, sc, 2000000000ull, VK_NULL_HANDLE, v.fence, &idx);
        CHECK(ar == VK_SUCCESS && idx != 0xdeadbeefu,
              "1st Acquire after GetSwapchainStatusKHR on dead unpresented swapchain: r=%d idx=%u", ar, idx);
        if (ar >= 0) {
            CHECK(v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull) == VK_SUCCESS,
                  "WaitForFences after GetSwapchainStatusKHR + dead acquire");
            v.ResetFences(v.dev, 1, &v.fence);
        }
        v.DeviceWaitIdle(v.dev);
        v.DestroySwapchainKHR(v.dev, sc, NULL);
        v.DestroySurfaceKHR(v.inst, s, NULL);
    }

    /* Test 3: Already-presented swapchain destroyed -> immediate VK_ERROR_SURFACE_LOST_KHR on Wayland */
    {
        HWND hwnd = make_window(L"dead_after_present", 160, 160);
        VkSurfaceKHR s = make_surface(&v, hwnd);
        VkSurfaceCapabilitiesKHR caps;
        CHECK(v.Caps(v.pd, s, &caps) == VK_SUCCESS, "Caps(dead_after_present)");
        VkSwapchainKHR sc = VK_NULL_HANDLE;
        CHECK(make_swapchain_ext(&v, s, caps.currentExtent, caps.minImageCount, &sc) == VK_SUCCESS,
              "CreateSwapchain(dead_after_present)");
        VkImage imgs[16];
        uint32_t nimgs = 16;
        CHECK(v.GetSwapchainImagesKHR(v.dev, sc, &nimgs, imgs) >= 0 && nimgs > 0, "GetSwapchainImages(3)");

        for (int f = 0; f < 2; f++) {
            uint32_t idx = 0;
            v.ResetFences(v.dev, 1, &v.fence);
            VkResult ar = v.AcquireNextImageKHR(v.dev, sc, 2000000000ull, VK_NULL_HANDLE, v.fence, &idx);
            CHECK(ar == VK_SUCCESS || ar == VK_SUBOPTIMAL_KHR, "live acquire %d: %d", f, ar);
            if (ar >= 0) {
                v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull);
                v.ResetFences(v.dev, 1, &v.fence);
                VkResult pr = transition_and_present(&v, sc, imgs[idx], idx, NULL);
                CHECK(pr == VK_SUCCESS || pr == VK_SUBOPTIMAL_KHR, "live present %d: %d", f, pr);
            }
        }
        CHECK(DestroyWindow(hwnd), "DestroyWindow(dead_after_present)");
        for (int i = 0; i < 4; i++) { pump(); Sleep(5); }

        uint32_t idx = 0;
        VkResult ar = v.AcquireNextImageKHR(v.dev, sc, 0, VK_NULL_HANDLE, v.fence, &idx);
        if (on_wayland) {
            CHECK(ar == VK_ERROR_SURFACE_LOST_KHR, "acquire on presented dead swapchain: %d", ar);
        } else if (ar >= 0) {
            v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull);
            v.ResetFences(v.dev, 1, &v.fence);
        }
        v.DeviceWaitIdle(v.dev);
        v.DestroySwapchainKHR(v.dev, sc, NULL);
        v.DestroySurfaceKHR(v.inst, s, NULL);
    }

    /* Test 5: Minimized window -> 0x0 swapchain creation must succeed (no wl_shm EPROTO),
     * acquire/present succeed while minimized, and report VK_SUBOPTIMAL_KHR once restored. */
    {
        HWND hwnd = make_window(L"minimized_zero", 240, 180);
        VkSurfaceKHR s = make_surface(&v, hwnd);
        ShowWindow(hwnd, SW_MINIMIZE);
        for (int i = 0; i < 4; i++) { pump(); Sleep(5); }

        VkSurfaceCapabilitiesKHR caps;
        CHECK(v.Caps(v.pd, s, &caps) == VK_SUCCESS, "Caps(minimized)");
        CHECK(caps.currentExtent.width == 0 && caps.currentExtent.height == 0,
              "minimized currentExtent=%ux%u expected 0x0", caps.currentExtent.width, caps.currentExtent.height);

        VkSwapchainKHR sc = VK_NULL_HANDLE;
        VkExtent2D zext = { 0, 0 };
        r = make_swapchain_ext(&v, s, zext, caps.minImageCount, &sc);
        CHECK(r == VK_SUCCESS && sc != VK_NULL_HANDLE, "CreateSwapchain(0x0 minimized): %d", r);
        if (r == VK_SUCCESS && sc) {
            VkImage imgs[16];
            uint32_t nimgs = 16;
            CHECK(v.GetSwapchainImagesKHR(v.dev, sc, &nimgs, imgs) >= 0 && nimgs > 0, "GetSwapchainImages(0x0)");
            uint32_t idx = 0xdeadbeefu;
            v.ResetFences(v.dev, 1, &v.fence);
            VkResult ar = v.AcquireNextImageKHR(v.dev, sc, 2000000000ull, VK_NULL_HANDLE, v.fence, &idx);
            CHECK(ar == VK_SUCCESS && idx < nimgs, "acquire(0x0 minimized): r=%d idx=%u", ar, idx);
            if (ar >= 0) {
                CHECK(v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull) == VK_SUCCESS, "wait(0x0)");
                v.ResetFences(v.dev, 1, &v.fence);
                VkResult pr = transition_and_present(&v, sc, imgs[idx], idx, NULL);
                CHECK(pr == VK_SUCCESS, "present(0x0 minimized): %d", pr);
            }
            /* Restore window -> stale 0x0 swapchain must report VK_SUBOPTIMAL_KHR */
            ShowWindow(hwnd, SW_RESTORE);
            for (int i = 0; i < 4; i++) { pump(); Sleep(5); }
            uint32_t idx2 = 0;
            v.ResetFences(v.dev, 1, &v.fence);
            VkResult ar2 = v.AcquireNextImageKHR(v.dev, sc, 2000000000ull, VK_NULL_HANDLE, v.fence, &idx2);
            CHECK(ar2 == VK_SUBOPTIMAL_KHR, "acquire after restoring 0x0 minimized swapchain: %d expected SUBOPTIMAL", ar2);
            if (ar2 >= 0) {
                v.WaitForFences(v.dev, 1, &v.fence, VK_TRUE, 5000000000ull);
                v.ResetFences(v.dev, 1, &v.fence);
            }
            v.DeviceWaitIdle(v.dev);
            v.DestroySwapchainKHR(v.dev, sc, NULL);
        }
        v.DestroySurfaceKHR(v.inst, s, NULL);
        DestroyWindow(hwnd);
    }

    v.DestroyFence(v.dev, v.fence, NULL);
    v.DestroyCommandPool(v.dev, v.pool, NULL);
    v.DestroyDevice(v.dev, NULL);
    v.DestroyInstance(v.inst, NULL);
    for (int i = 0; i < 6; i++) { pump(); Sleep(5); }

    if (fails) {
        printf("CONF_D3D_VK_1434 FAIL (%d)\n", fails);
        return 1;
    }
    printf("CONF_D3D_VK_1434 OK\n");
    return 0;
}
