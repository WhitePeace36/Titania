/* Wave 1234 (AoE IV fullscreen resize): local Win32 Vulkan swapchains (Wayland and headless) must
 * report VK_SUBOPTIMAL_KHR on vkAcquireNextImageKHR, vkAcquireNextImage2KHR, vkQueuePresentKHR
 * (both return code and pResults[i]), and vkGetSwapchainStatusKHR once the HWND's client size no
 * longer matches the swapchain's imageExtent, return VK_SUCCESS again once recreated at the new
 * size, and NOT report VK_SUBOPTIMAL_KHR while minimized or 0x0. */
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
    VkSurfaceKHR surf;
    PFN_vkDestroyInstance DestroyInstance;
    PFN_vkCreateWin32SurfaceKHR CreateWin32SurfaceKHR;
    PFN_vkDestroySurfaceKHR DestroySurfaceKHR;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR Caps;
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

static int make_swapchain(struct vk_ctx *v, VkExtent2D ext, VkSwapchainKHR old,
                          VkSwapchainKHR *out, VkImage *imgs, uint32_t *nimgs)
{
    VkSurfaceCapabilitiesKHR caps;
    if (v->Caps(v->pd, v->surf, &caps) != VK_SUCCESS) return 0;
    uint32_t nf = 64;
    VkSurfaceFormatKHR fmts[64];
    VkResult fr = v->Formats(v->pd, v->surf, &nf, fmts);
    if ((fr != VK_SUCCESS && fr != VK_INCOMPLETE) || !nf) return 0;
    VkCompositeAlphaFlagBitsKHR alpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    if (!(caps.supportedCompositeAlpha & alpha)) alpha = VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR;
    uint32_t count = caps.minImageCount < 2 ? 2 : caps.minImageCount;
    if (caps.maxImageCount && count > caps.maxImageCount) count = caps.maxImageCount;
    VkSwapchainCreateInfoKHR ci = {
        VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, v->surf,
        count, fmts[0].format, fmts[0].colorSpace, ext, 1,
        VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL, caps.currentTransform, alpha,
        VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, old
    };
    if (v->CreateSwapchainKHR(v->dev, &ci, NULL, out) != VK_SUCCESS) return 0;
    *nimgs = 16;
    VkResult ir = v->GetSwapchainImagesKHR(v->dev, *out, nimgs, imgs);
    if ((ir != VK_SUCCESS && ir != VK_INCOMPLETE) || !*nimgs) return 0;
    return 1;
}

static void submit_and_present(struct vk_ctx *v, VkSwapchainKHR sc, VkImage img, uint32_t idx,
                               VkResult *out_res, VkResult *out_pres)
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
    v->CmdPipelineBarrier(v->cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &bar);
    v->EndCommandBuffer(v->cb);
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &v->cb, 0, NULL };
    v->ResetFences(v->dev, 1, &v->fence);
    v->QueueSubmit(v->q, 1, &si, v->fence);
    v->WaitForFences(v->dev, 1, &v->fence, VK_TRUE, 5000000000ull);
    *out_pres = (VkResult)0x7777;
    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &sc, &idx, out_pres };
    *out_res = v->QueuePresentKHR(v->q, &pi);
}

static void check_phase(struct vk_ctx *v, const char *label, VkSwapchainKHR sc,
                        VkImage *imgs, uint32_t nimgs, VkResult expect)
{
    if (v->GetSwapchainStatusKHR) {
        VkResult sr = v->GetSwapchainStatusKHR(v->dev, sc);
        CHECK(sr == expect, "%s: vkGetSwapchainStatusKHR got %d, want %d", label, sr, expect);
    }

    uint32_t idx = 0xdeadbeefu;
    v->ResetFences(v->dev, 1, &v->fence);
    VkResult ar = v->AcquireNextImageKHR(v->dev, sc, 5000000000ull, VK_NULL_HANDLE, v->fence, &idx);
    CHECK(ar == expect, "%s: vkAcquireNextImageKHR got %d, want %d", label, ar, expect);
    CHECK(idx < nimgs, "%s: vkAcquireNextImageKHR idx=%u nimgs=%u", label, idx, nimgs);
    if (ar >= 0) {
        VkResult wr = v->WaitForFences(v->dev, 1, &v->fence, VK_TRUE, 5000000000ull);
        CHECK(wr == VK_SUCCESS, "%s: acquire1 fence wait got %d", label, wr);
        VkResult pr = 0, pres = 0;
        submit_and_present(v, sc, imgs[idx], idx, &pr, &pres);
        CHECK(pr == expect, "%s: vkQueuePresentKHR(1) got %d, want %d", label, pr, expect);
        CHECK(pres == expect, "%s: vkQueuePresentKHR(1) pResults[0] got %d, want %d", label, pres, expect);
    }

    if (v->AcquireNextImage2KHR) {
        idx = 0xdeadbeefu;
        v->ResetFences(v->dev, 1, &v->fence);
        VkAcquireNextImageInfoKHR ai = {
            VK_STRUCTURE_TYPE_ACQUIRE_NEXT_IMAGE_INFO_KHR, NULL,
            sc, 5000000000ull, VK_NULL_HANDLE, v->fence, 1
        };
        VkResult ar2 = v->AcquireNextImage2KHR(v->dev, &ai, &idx);
        CHECK(ar2 == expect, "%s: vkAcquireNextImage2KHR got %d, want %d", label, ar2, expect);
        CHECK(idx < nimgs, "%s: vkAcquireNextImage2KHR idx=%u nimgs=%u", label, idx, nimgs);
        if (ar2 >= 0) {
            VkResult wr = v->WaitForFences(v->dev, 1, &v->fence, VK_TRUE, 5000000000ull);
            CHECK(wr == VK_SUCCESS, "%s: acquire2 fence wait got %d", label, wr);
            VkResult pr = 0, pres = 0;
            submit_and_present(v, sc, imgs[idx], idx, &pr, &pres);
            CHECK(pr == expect, "%s: vkQueuePresentKHR(2) got %d, want %d", label, pr, expect);
            CHECK(pres == expect, "%s: vkQueuePresentKHR(2) pResults[0] got %d, want %d", label, pres, expect);
        }
    }
}

int main(void)
{
    if (!vk_init()) { printf("WAVE_1234 SKIP (no vulkan dll)\n"); return 0; }
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) { printf("WAVE_1234 SKIP (no vkCreateInstance)\n"); return 0; }

    WNDCLASSEXW wc = { sizeof wc, 0, wproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"Wave1234VkResize", NULL };
    RegisterClassExW(&wc);
    /* Borderless popup gives exact client size == window size across both Wayland and headless. */
    HWND hwnd = CreateWindowExW(0, L"Wave1234VkResize", L"wave_1234", WS_POPUP | WS_VISIBLE,
                                50, 50, 320, 240, NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) { printf("FAIL: CreateWindowExW\n"); return 1; }
    for (int i = 0; i < 10; i++) { pump(); Sleep(5); }

    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "wave_1234", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 2, iexts };
    struct vk_ctx v;
    memset(&v, 0, sizeof v);
    if (vkCreateInstance(&ici, NULL, &v.inst) != VK_SUCCESS) {
        DestroyWindow(hwnd);
        printf("WAVE_1234 SKIP (vkCreateInstance failed)\n");
        return 0;
    }

    LOAD(v.inst, vkEnumeratePhysicalDevices);
    LOAD(v.inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(v.inst, vkCreateDevice);
    LOAD(v.inst, vkGetDeviceProcAddr);
    LOAD(v.inst, vkEnumerateDeviceExtensionProperties);
    v.DestroyInstance = (PFN_vkDestroyInstance)gipa(v.inst, "vkDestroyInstance");
    v.CreateWin32SurfaceKHR = (PFN_vkCreateWin32SurfaceKHR)gipa(v.inst, "vkCreateWin32SurfaceKHR");
    v.DestroySurfaceKHR = (PFN_vkDestroySurfaceKHR)gipa(v.inst, "vkDestroySurfaceKHR");
    v.Caps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(v.inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    v.Formats = (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)gipa(v.inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    v.Support = (PFN_vkGetPhysicalDeviceSurfaceSupportKHR)gipa(v.inst, "vkGetPhysicalDeviceSurfaceSupportKHR");

    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, hwnd };
    if (!v.CreateWin32SurfaceKHR || v.CreateWin32SurfaceKHR(v.inst, &sci, NULL, &v.surf) != VK_SUCCESS) {
        v.DestroyInstance(v.inst, NULL);
        DestroyWindow(hwnd);
        printf("WAVE_1234 SKIP (vkCreateWin32SurfaceKHR failed)\n");
        return 0;
    }

    uint32_t npd = 8;
    VkPhysicalDevice pds[8];
    if (vkEnumeratePhysicalDevices(v.inst, &npd, pds) != VK_SUCCESS || !npd) {
        v.DestroySurfaceKHR(v.inst, v.surf, NULL);
        v.DestroyInstance(v.inst, NULL);
        DestroyWindow(hwnd);
        printf("WAVE_1234 SKIP (no physical device)\n");
        return 0;
    }
    for (uint32_t i = 0; i < npd && !v.pd; i++) {
        uint32_t nq = 8;
        VkQueueFamilyProperties qf[8];
        vkGetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, qf);
        for (uint32_t k = 0; k < nq; k++) {
            VkBool32 sup = 0;
            if (v.Support(pds[i], k, v.surf, &sup) == VK_SUCCESS && sup && (qf[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) {
                v.pd = pds[i];
                v.qi = k;
                break;
            }
        }
    }
    if (!v.pd) {
        v.DestroySurfaceKHR(v.inst, v.surf, NULL);
        v.DestroyInstance(v.inst, NULL);
        DestroyWindow(hwnd);
        printf("WAVE_1234 SKIP (no presenting physical device)\n");
        return 0;
    }

    const char *dexts[2] = { "VK_KHR_swapchain", NULL };
    uint32_t ndexts = 1;
    uint32_t nde = 0;
    if (vkEnumerateDeviceExtensionProperties && vkEnumerateDeviceExtensionProperties(v.pd, NULL, &nde, NULL) == VK_SUCCESS && nde) {
        VkExtensionProperties *eps = calloc(nde, sizeof *eps);
        if (eps && vkEnumerateDeviceExtensionProperties(v.pd, NULL, &nde, eps) == VK_SUCCESS) {
            for (uint32_t i = 0; i < nde; i++) {
                if (!strcmp(eps[i].extensionName, "VK_KHR_shared_presentable_image")) {
                    dexts[ndexts++] = "VK_KHR_shared_presentable_image";
                    break;
                }
            }
        }
        free(eps);
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, v.qi, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, ndexts, dexts, NULL };
    if (vkCreateDevice(v.pd, &dci, NULL, &v.dev) != VK_SUCCESS) {
        v.DestroySurfaceKHR(v.inst, v.surf, NULL);
        v.DestroyInstance(v.inst, NULL);
        DestroyWindow(hwnd);
        printf("WAVE_1234 SKIP (vkCreateDevice failed)\n");
        return 0;
    }

#define DL(f) v.f = (PFN_vk##f)vkGetDeviceProcAddr(v.dev, "vk" #f)
    DL(CreateSwapchainKHR); DL(DestroySwapchainKHR); DL(GetSwapchainImagesKHR);
    DL(AcquireNextImageKHR); DL(AcquireNextImage2KHR); DL(QueuePresentKHR);
    DL(GetSwapchainStatusKHR);
    DL(ResetCommandBuffer); DL(BeginCommandBuffer); DL(EndCommandBuffer);
    DL(CmdPipelineBarrier); DL(QueueSubmit); DL(WaitForFences); DL(ResetFences);
    DL(DeviceWaitIdle); DL(DestroyDevice); DL(DestroyFence); DL(DestroyCommandPool);
#undef DL
    PFN_vkGetDeviceQueue GetDeviceQueue = (PFN_vkGetDeviceQueue)vkGetDeviceProcAddr(v.dev, "vkGetDeviceQueue");
    PFN_vkCreateCommandPool CreateCommandPool = (PFN_vkCreateCommandPool)vkGetDeviceProcAddr(v.dev, "vkCreateCommandPool");
    PFN_vkAllocateCommandBuffers AllocateCommandBuffers = (PFN_vkAllocateCommandBuffers)vkGetDeviceProcAddr(v.dev, "vkAllocateCommandBuffers");
    PFN_vkCreateFence CreateFence = (PFN_vkCreateFence)vkGetDeviceProcAddr(v.dev, "vkCreateFence");
    GetDeviceQueue(v.dev, v.qi, 0, &v.q);

    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, v.qi };
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, VK_NULL_HANDLE, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    CHECK(CreateCommandPool(v.dev, &pci, NULL, &v.pool) == VK_SUCCESS, "CreateCommandPool");
    cai.commandPool = v.pool;
    CHECK(AllocateCommandBuffers(v.dev, &cai, &v.cb) == VK_SUCCESS, "AllocateCommandBuffers");
    CHECK(CreateFence(v.dev, &fci, NULL, &v.fence) == VK_SUCCESS, "CreateFence");

    VkSurfaceCapabilitiesKHR caps = { 0 };
    CHECK(v.Caps(v.pd, v.surf, &caps) == VK_SUCCESS, "Caps 320x240");
    CHECK(caps.currentExtent.width == 320 && caps.currentExtent.height == 240,
          "initial extent %ux%u != 320x240", caps.currentExtent.width, caps.currentExtent.height);

    /* Phase 1: 320x240 swapchain matching 320x240 client -> VK_SUCCESS */
    VkSwapchainKHR sc1 = VK_NULL_HANDLE, sc2 = VK_NULL_HANDLE;
    VkImage imgs[16];
    uint32_t nimgs = 0;
    CHECK(make_swapchain(&v, caps.currentExtent, VK_NULL_HANDLE, &sc1, imgs, &nimgs), "make_swapchain 320x240");
    if (sc1) check_phase(&v, "initial-320x240", sc1, imgs, nimgs, VK_SUCCESS);

    /* Phase 2: resize HWND to 640x480 -> stale 320x240 swapchain must report VK_SUBOPTIMAL_KHR */
    SetWindowPos(hwnd, NULL, 0, 0, 640, 480, SWP_NOMOVE | SWP_NOZORDER);
    for (int i = 0; i < 10; i++) { pump(); Sleep(5); }
    RECT cr = { 0 };
    GetClientRect(hwnd, &cr);
    CHECK(cr.right == 640 && cr.bottom == 480, "resized client %ldx%ld != 640x480", cr.right, cr.bottom);
    CHECK(v.Caps(v.pd, v.surf, &caps) == VK_SUCCESS, "Caps 640x480");
    CHECK(caps.currentExtent.width == 640 && caps.currentExtent.height == 480,
          "resized caps extent %ux%u != 640x480", caps.currentExtent.width, caps.currentExtent.height);
    if (sc1) check_phase(&v, "resized-stale-320x240", sc1, imgs, nimgs, VK_SUBOPTIMAL_KHR);

    /* Phase 3: recreate swapchain at 640x480 -> VK_SUCCESS again */
    if (sc1) {
        v.DeviceWaitIdle(v.dev);
        CHECK(make_swapchain(&v, caps.currentExtent, sc1, &sc2, imgs, &nimgs), "make_swapchain 640x480");
        v.DestroySwapchainKHR(v.dev, sc1, NULL);
        sc1 = VK_NULL_HANDLE;
    }
    if (sc2) check_phase(&v, "recreated-640x480", sc2, imgs, nimgs, VK_SUCCESS);

    /* Phase 4: native Vulkan minimized window reports VK_SUBOPTIMAL_KHR (c1fd1795e), then VK_SUCCESS on restore */
    ShowWindow(hwnd, SW_MINIMIZE);
    for (int i = 0; i < 10; i++) { pump(); Sleep(5); }
    if (sc2) check_phase(&v, "minimized", sc2, imgs, nimgs, VK_SUBOPTIMAL_KHR);
    ShowWindow(hwnd, SW_RESTORE);
    for (int i = 0; i < 10; i++) { pump(); Sleep(5); }
    if (sc2) check_phase(&v, "restored-640x480", sc2, imgs, nimgs, VK_SUCCESS);

    /* Phase 5: explicit 0x0 client size guard — must NOT churn VK_SUBOPTIMAL_KHR */
    SetWindowPos(hwnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOZORDER);
    for (int i = 0; i < 10; i++) { pump(); Sleep(5); }
    GetClientRect(hwnd, &cr);
    CHECK(cr.right == 0 && cr.bottom == 0, "0x0 client got %ldx%ld", cr.right, cr.bottom);
    if (sc2) check_phase(&v, "zero-extent", sc2, imgs, nimgs, VK_SUCCESS);

    v.DeviceWaitIdle(v.dev);
    if (sc2) v.DestroySwapchainKHR(v.dev, sc2, NULL);
    if (sc1) v.DestroySwapchainKHR(v.dev, sc1, NULL);
    v.DestroyFence(v.dev, v.fence, NULL);
    v.DestroyCommandPool(v.dev, v.pool, NULL);
    v.DestroyDevice(v.dev, NULL);
    v.DestroySurfaceKHR(v.inst, v.surf, NULL);
    v.DestroyInstance(v.inst, NULL);
    DestroyWindow(hwnd);

    printf(fails ? "WAVE_1234 FAIL (%d)\n" : "WAVE_1234 OK\n", fails);
    return fails != 0;
}
