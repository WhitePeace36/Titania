/*
 * Regression & contract tests for BattleBit Remastered (671860) Swapchain / frame_trace / GWL_STYLE fixes:
 *   1. frame_trace.cpp (P1): oldSwapchain DXVK recreation ordering (S1 present -> S2 present -> destroy S1 ->
 *      run S2 -> destroy S2 -> S3 present), double-destroyed handoff, and idle > handoff_max clean reset:
 *      zero bogus multi-hundred-ms hitches and zero phantom "frames: 1 in ..." summaries.
 *   2. user32_geom.cpp (P1): SetWindowLong(GWL_STYLE / GWL_EXSTYLE) stripping frame bits on an
 *      AdjustWindowRectEx-oversized window (mw+16 x mh+39 for mw x mh client) does not eagerly inflate
 *      GetClientRect or Vulkan caps.currentExtent above monitor size before SetWindowPos(SWP_FRAMECHANGED);
 *      3x fullscreen leave/re-enter cycles produce zero VK_SUBOPTIMAL_KHR ping-pong; SDL borderless
 *      (already monitor-sized) and child frame-bit contracts remain intact.
 *   3. vulkan.cpp (P2): local Wayland swapchain vkGetSwapchainTimingPropertiesEXT returns refreshDuration > 0
 *      before the first present (when VK_EXT_present_timing is supported).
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

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void pump_for(DWORD ms)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < ms) {
        pump();
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
    }
    pump();
}

static void get_primary_monitor(RECT *mr)
{
    POINT pt = { 0, 0 };
    HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    CHECK(GetMonitorInfoW(hm, &mi), "GetMonitorInfoW primary failed");
    *mr = mi.rcMonitor;
}

typedef struct vk_ctx {
    HMODULE mod;
    PFN_vkGetInstanceProcAddr gipa;
    VkInstance inst;
    VkPhysicalDevice pd;
    uint32_t qf;
    VkDevice dev;
    VkQueue q;
    VkCommandPool pool;
    VkCommandBuffer cb;
    VkFence fence;
    int has_present_timing;
    PFN_vkDestroyInstance DestroyInstance;
    PFN_vkCreateWin32SurfaceKHR CreateWin32SurfaceKHR;
    PFN_vkDestroySurfaceKHR DestroySurfaceKHR;
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR Support;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR Caps;
    PFN_vkGetPhysicalDeviceSurfaceCapabilities2KHR Caps2;
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR Formats;
    PFN_vkGetPhysicalDeviceSurfacePresentModesKHR Modes;
    PFN_vkCreateSwapchainKHR CreateSwapchainKHR;
    PFN_vkDestroySwapchainKHR DestroySwapchainKHR;
    PFN_vkGetSwapchainImagesKHR GetSwapchainImagesKHR;
    PFN_vkAcquireNextImageKHR AcquireNextImageKHR;
    PFN_vkQueuePresentKHR QueuePresentKHR;
    PFN_vkGetSwapchainTimingPropertiesEXT GetSwapchainTimingPropertiesEXT;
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
} vk_ctx;

static bool vk_init(vk_ctx *v, HWND probe_hwnd)
{
    memset(v, 0, sizeof *v);
    v->mod = LoadLibraryW(L"vulkan-1.dll");
    if (!v->mod) return false;
    v->gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(v->mod, "vkGetInstanceProcAddr");
    if (!v->gipa) return false;

    PFN_vkCreateInstance CreateInstance = (PFN_vkCreateInstance)(void *)v->gipa(NULL, "vkCreateInstance");
    PFN_vkEnumerateInstanceExtensionProperties EnumInstExt =
        (PFN_vkEnumerateInstanceExtensionProperties)(void *)v->gipa(NULL, "vkEnumerateInstanceExtensionProperties");
    if (!CreateInstance) return false;

    const char *iexts[4] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    uint32_t niexts = 2;
    bool has_caps2 = false;
    if (EnumInstExt) {
        uint32_t n = 0;
        if (EnumInstExt(NULL, &n, NULL) == VK_SUCCESS && n) {
            VkExtensionProperties *ep = (VkExtensionProperties *)calloc(n, sizeof *ep);
            if (ep && EnumInstExt(NULL, &n, ep) == VK_SUCCESS) {
                for (uint32_t i = 0; i < n; i++) {
                    if (!strcmp(ep[i].extensionName, "VK_KHR_get_surface_capabilities2")) {
                        iexts[niexts++] = "VK_KHR_get_surface_capabilities2";
                        has_caps2 = true;
                        break;
                    }
                }
            }
            free(ep);
        }
    }
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "bbit_swap", 1, "tt", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, niexts, iexts };
    if (CreateInstance(&ici, NULL, &v->inst) != VK_SUCCESS) return false;

#define IL(f) v->f = (PFN_vk##f)(void *)v->gipa(v->inst, "vk" #f)
    IL(DestroyInstance);
    IL(CreateWin32SurfaceKHR);
    IL(DestroySurfaceKHR);
    v->Support = (PFN_vkGetPhysicalDeviceSurfaceSupportKHR)(void *)v->gipa(v->inst, "vkGetPhysicalDeviceSurfaceSupportKHR");
    v->Caps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)(void *)v->gipa(v->inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    if (has_caps2)
        v->Caps2 = (PFN_vkGetPhysicalDeviceSurfaceCapabilities2KHR)(void *)v->gipa(v->inst, "vkGetPhysicalDeviceSurfaceCapabilities2KHR");
    v->Formats = (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)(void *)v->gipa(v->inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    v->Modes = (PFN_vkGetPhysicalDeviceSurfacePresentModesKHR)(void *)v->gipa(v->inst, "vkGetPhysicalDeviceSurfacePresentModesKHR");
    PFN_vkEnumeratePhysicalDevices EnumPD = (PFN_vkEnumeratePhysicalDevices)(void *)v->gipa(v->inst, "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceQueueFamilyProperties GetQFP =
        (PFN_vkGetPhysicalDeviceQueueFamilyProperties)(void *)v->gipa(v->inst, "vkGetPhysicalDeviceQueueFamilyProperties");
    PFN_vkEnumerateDeviceExtensionProperties EnumDevExt =
        (PFN_vkEnumerateDeviceExtensionProperties)(void *)v->gipa(v->inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkCreateDevice CreateDevice = (PFN_vkCreateDevice)(void *)v->gipa(v->inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)(void *)v->gipa(v->inst, "vkGetDeviceProcAddr");
#undef IL
    if (!v->DestroyInstance || !v->CreateWin32SurfaceKHR || !v->DestroySurfaceKHR || !v->Support || !v->Caps ||
        !v->Formats || !v->Modes || !EnumPD || !GetQFP || !CreateDevice || !gdpa) {
        if (v->DestroyInstance && v->inst) v->DestroyInstance(v->inst, NULL);
        v->inst = VK_NULL_HANDLE;
        return false;
    }

    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), probe_hwnd };
    VkSurfaceKHR probe_surf = VK_NULL_HANDLE;
    if (v->CreateWin32SurfaceKHR(v->inst, &sci, NULL, &probe_surf) != VK_SUCCESS) {
        v->DestroyInstance(v->inst, NULL);
        v->inst = VK_NULL_HANDLE;
        return false;
    }

    uint32_t npd = 8;
    VkPhysicalDevice pds[8];
    if (EnumPD(v->inst, &npd, pds) < 0 || !npd) {
        v->DestroySurfaceKHR(v->inst, probe_surf, NULL);
        v->DestroyInstance(v->inst, NULL);
        v->inst = VK_NULL_HANDLE;
        return false;
    }
    for (uint32_t i = 0; i < npd && !v->pd; i++) {
        uint32_t nq = 16;
        VkQueueFamilyProperties qfp[16];
        GetQFP(pds[i], &nq, qfp);
        for (uint32_t k = 0; k < nq; k++) {
            VkBool32 sup = VK_FALSE;
            if (v->Support(pds[i], k, probe_surf, &sup) == VK_SUCCESS && sup && (qfp[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) {
                v->pd = pds[i];
                v->qf = k;
                break;
            }
        }
    }
    if (!v->pd) {
        v->DestroySurfaceKHR(v->inst, probe_surf, NULL);
        v->DestroyInstance(v->inst, NULL);
        v->inst = VK_NULL_HANDLE;
        return false;
    }

    const char *dexts[4] = { "VK_KHR_swapchain" };
    uint32_t ndexts = 1;
    if (EnumDevExt) {
        uint32_t nde = 0;
        if (EnumDevExt(v->pd, NULL, &nde, NULL) == VK_SUCCESS && nde) {
            VkExtensionProperties *dep = (VkExtensionProperties *)calloc(nde, sizeof *dep);
            if (dep && EnumDevExt(v->pd, NULL, &nde, dep) == VK_SUCCESS) {
                for (uint32_t i = 0; i < nde; i++) {
                    if (!strcmp(dep[i].extensionName, "VK_EXT_present_timing")) {
                        dexts[ndexts++] = "VK_EXT_present_timing";
                        v->has_present_timing = 1;
                        break;
                    }
                }
            }
            free(dep);
        }
    }
    VkPhysicalDevicePresentTimingFeaturesEXT pt_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_TIMING_FEATURES_EXT, NULL, VK_TRUE, VK_FALSE, VK_FALSE
    };
    if (v->has_present_timing && v->Caps2) {
        VkPresentTimingSurfaceCapabilitiesEXT ptc = { VK_STRUCTURE_TYPE_PRESENT_TIMING_SURFACE_CAPABILITIES_EXT };
        VkSurfaceCapabilities2KHR sc2 = { VK_STRUCTURE_TYPE_SURFACE_CAPABILITIES_2_KHR, &ptc };
        VkPhysicalDeviceSurfaceInfo2KHR si2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, probe_surf };
        if (v->Caps2(v->pd, &si2, &sc2) != VK_SUCCESS || !ptc.presentTimingSupported)
            v->has_present_timing = 0;
    } else {
        v->has_present_timing = 0;
    }
    if (!v->has_present_timing) ndexts = 1;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, v->qf, 1, &prio };
    VkDeviceCreateInfo dci = {
        VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, v->has_present_timing ? &pt_feat : NULL, 0, 1, &qci, 0, NULL, ndexts, dexts, NULL
    };
    if (CreateDevice(v->pd, &dci, NULL, &v->dev) != VK_SUCCESS) {
        v->has_present_timing = 0;
        dci.pNext = NULL;
        dci.enabledExtensionCount = 1;
        if (CreateDevice(v->pd, &dci, NULL, &v->dev) != VK_SUCCESS) {
            v->DestroySurfaceKHR(v->inst, probe_surf, NULL);
            v->DestroyInstance(v->inst, NULL);
            v->inst = VK_NULL_HANDLE;
            return false;
        }
    }
    v->DestroySurfaceKHR(v->inst, probe_surf, NULL);

#define DL(f) v->f = (PFN_vk##f)(void *)gdpa(v->dev, "vk" #f)
    DL(CreateSwapchainKHR); DL(DestroySwapchainKHR); DL(GetSwapchainImagesKHR);
    DL(AcquireNextImageKHR); DL(QueuePresentKHR);
    if (v->has_present_timing) DL(GetSwapchainTimingPropertiesEXT);
    DL(BeginCommandBuffer); DL(EndCommandBuffer); DL(CmdPipelineBarrier);
    DL(QueueSubmit); DL(WaitForFences); DL(ResetFences); DL(DeviceWaitIdle);
    DL(DestroyDevice); DL(DestroyFence); DL(DestroyCommandPool);
    PFN_vkGetDeviceQueue GetDeviceQueue = (PFN_vkGetDeviceQueue)(void *)gdpa(v->dev, "vkGetDeviceQueue");
    PFN_vkCreateCommandPool CreateCommandPool = (PFN_vkCreateCommandPool)(void *)gdpa(v->dev, "vkCreateCommandPool");
    PFN_vkAllocateCommandBuffers AllocCB = (PFN_vkAllocateCommandBuffers)(void *)gdpa(v->dev, "vkAllocateCommandBuffers");
    PFN_vkCreateFence CreateFence = (PFN_vkCreateFence)(void *)gdpa(v->dev, "vkCreateFence");
#undef DL
    GetDeviceQueue(v->dev, v->qf, 0, &v->q);
    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, v->qf };
    if (CreateCommandPool(v->dev, &pci, NULL, &v->pool) != VK_SUCCESS) return false;
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, v->pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    if (AllocCB(v->dev, &cai, &v->cb) != VK_SUCCESS) return false;
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    if (CreateFence(v->dev, &fci, NULL, &v->fence) != VK_SUCCESS) return false;
    return true;
}

static void vk_fini(vk_ctx *v)
{
    if (!v->inst) return;
    if (v->dev) {
        if (v->DeviceWaitIdle) v->DeviceWaitIdle(v->dev);
        if (v->fence && v->DestroyFence) v->DestroyFence(v->dev, v->fence, NULL);
        if (v->pool && v->DestroyCommandPool) v->DestroyCommandPool(v->dev, v->pool, NULL);
        if (v->DestroyDevice) v->DestroyDevice(v->dev, NULL);
    }
    if (v->DestroyInstance) v->DestroyInstance(v->inst, NULL);
}

static VkResult vk_make_swapchain(vk_ctx *v, VkSurfaceKHR surf, VkSwapchainKHR old,
                                  VkExtent2D *extent_out, VkSwapchainKHR *out)
{
    VkSurfaceCapabilitiesKHR caps;
    VkResult r = v->Caps(v->pd, surf, &caps);
    if (r != VK_SUCCESS) return r;
    if (extent_out) *extent_out = caps.currentExtent;

    uint32_t nf = 32;
    VkSurfaceFormatKHR fmts[32];
    r = v->Formats(v->pd, surf, &nf, fmts);
    if (r < 0 || !nf) return r < 0 ? r : VK_ERROR_FORMAT_NOT_SUPPORTED;

    VkPresentModeKHR pm = VK_PRESENT_MODE_FIFO_KHR;
    uint32_t nm = 8;
    VkPresentModeKHR modes[8];
    if (v->Modes(v->pd, surf, &nm, modes) >= 0) {
        for (uint32_t i = 0; i < nm; i++)
            if (modes[i] == VK_PRESENT_MODE_IMMEDIATE_KHR) { pm = VK_PRESENT_MODE_IMMEDIATE_KHR; break; }
    }

    uint32_t img_n = caps.minImageCount + 1;
    if (caps.maxImageCount && img_n > caps.maxImageCount) img_n = caps.maxImageCount;
    VkSwapchainCreateInfoKHR ci = {
        VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL,
        v->has_present_timing ? VK_SWAPCHAIN_CREATE_PRESENT_TIMING_BIT_EXT : 0,
        surf, img_n, fmts[0].format, fmts[0].colorSpace, caps.currentExtent, 1,
        VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL, caps.currentTransform,
        VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, pm, VK_TRUE, old
    };
    return v->CreateSwapchainKHR(v->dev, &ci, NULL, out);
}

static VkResult vk_present_frames(vk_ctx *v, VkSwapchainKHR sc, int n, DWORD sleep_ms, int *suboptimal_out)
{
    uint32_t ni = 16;
    VkImage imgs[16];
    VkResult r = v->GetSwapchainImagesKHR(v->dev, sc, &ni, imgs);
    if (r < 0 || !ni) return r < 0 ? r : VK_ERROR_INITIALIZATION_FAILED;
    int sub = 0;
    for (int f = 0; f < n; f++) {
        uint32_t idx = 0;
        r = v->AcquireNextImageKHR(v->dev, sc, 2000000000ull, VK_NULL_HANDLE, v->fence, &idx);
        if (r == VK_SUBOPTIMAL_KHR) sub++;
        else if (r != VK_SUCCESS) return r;
        v->WaitForFences(v->dev, 1, &v->fence, VK_TRUE, 2000000000ull);
        v->ResetFences(v->dev, 1, &v->fence);

        VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
        v->BeginCommandBuffer(v->cb, &bi);
        VkImageMemoryBarrier bar = {
            VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, 0,
            VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
            VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, imgs[idx],
            { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 }
        };
        v->CmdPipelineBarrier(v->cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
                              0, 0, NULL, 0, NULL, 1, &bar);
        v->EndCommandBuffer(v->cb);
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &v->cb, 0, NULL };
        r = v->QueueSubmit(v->q, 1, &si, v->fence);
        if (r != VK_SUCCESS) return r;
        v->WaitForFences(v->dev, 1, &v->fence, VK_TRUE, 2000000000ull);
        v->ResetFences(v->dev, 1, &v->fence);

        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &sc, &idx, NULL };
        r = v->QueuePresentKHR(v->q, &pi);
        if (r == VK_SUBOPTIMAL_KHR) sub++;
        else if (r != VK_SUCCESS) return r;
        if (sleep_ms) Sleep(sleep_ms);
    }
    if (suboptimal_out) *suboptimal_out = sub;
    return VK_SUCCESS;
}

static HWND g_nccalc_hwnd = NULL;
static int g_nccalc_count = 0;

static LRESULT CALLBACK fs_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCALCSIZE && h == g_nccalc_hwnd)
        g_nccalc_count++;
    if (m == WM_GETMINMAXINFO) {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        mm->ptMaxTrackSize.x = 16384;
        mm->ptMaxTrackSize.y = 16384;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void register_cls(const WCHAR *name, WNDPROC proc)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = name;
    RegisterClassW(&wc);
}

/* ---- Bug 2 + Bug 3: SetWindowLong(GWL_STYLE/EXSTYLE) oversized fullscreen re-entry + present_timing fallback ---- */
static void test_fs_and_timing(void)
{
    RECT mr;
    get_primary_monitor(&mr);
    LONG mw = mr.right - mr.left, mh = mr.bottom - mr.top;
    CHECK(mw >= 640 && mh >= 480, "monitor size %ldx%ld", mw, mh);

    register_cls(L"BbitFs1440", fs_wndproc);
    HINSTANCE hi = GetModuleHandleW(NULL);

    /* Exact BattleBit geometry: AdjustWindowRectEx(monitor, WS_OVERLAPPEDWINDOW) -> (mw+16)x(mh+39), client mw x mh */
    RECT adj = { 0, 0, mw, mh };
    CHECK(AdjustWindowRectEx(&adj, WS_OVERLAPPEDWINDOW, FALSE, 0), "AdjustWindowRectEx");
    LONG ow = adj.right - adj.left, oh = adj.bottom - adj.top;
    CHECK(ow > mw && oh > mh, "expected outer %ldx%ld > monitor %ldx%ld", ow, oh, mw, mh);

    HWND h = CreateWindowExW(0, L"BbitFs1440", L"bbit_fs", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             mr.left, mr.top, ow, oh, NULL, NULL, hi, NULL);
    CHECK(h != NULL, "CreateWindowExW bbit_fs");
    if (!h) return;
    pump_for(80);

    RECT cr;
    CHECK(GetClientRect(h, &cr) && cr.right == mw && cr.bottom == mh,
          "initial windowed client %ldx%ld != %ldx%ld", cr.right, cr.bottom, mw, mh);

    vk_ctx vk;
    bool have_vk = vk_init(&vk, h);
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    if (have_vk) {
        VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, hi, h };
        CHECK(vk.CreateWin32SurfaceKHR(vk.inst, &sci, NULL, &surf) == VK_SUCCESS, "CreateWin32SurfaceKHR");
        VkSurfaceCapabilitiesKHR caps;
        CHECK(vk.Caps(vk.pd, surf, &caps) == VK_SUCCESS &&
              caps.currentExtent.width == (uint32_t)mw && caps.currentExtent.height == (uint32_t)mh,
              "initial caps.currentExtent %ux%u != %ldx%ld", caps.currentExtent.width, caps.currentExtent.height, mw, mh);
    }

    /* 3 back-to-back fullscreen re-entry <-> windowed cycles */
    for (int cyc = 0; cyc < 3; cyc++) {
        /* Step 1: strip WS_CAPTION | WS_THICKFRAME BEFORE SetWindowPos(SWP_FRAMECHANGED) */
        SetWindowLongW(h, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        CHECK(GetClientRect(h, &cr) && cr.right == mw && cr.bottom == mh,
              "cyc %d: GWL_STYLE inflated client to %ldx%ld (want %ldx%ld, not %ldx%ld)",
              cyc, cr.right, cr.bottom, mw, mh, ow, oh);
        if (have_vk && surf) {
            VkSurfaceCapabilitiesKHR caps;
            CHECK(vk.Caps(vk.pd, surf, &caps) == VK_SUCCESS &&
                  caps.currentExtent.width == (uint32_t)mw && caps.currentExtent.height == (uint32_t)mh,
                  "cyc %d: GWL_STYLE inflated caps.currentExtent to %ux%u (want %ldx%ld)",
                  cyc, caps.currentExtent.width, caps.currentExtent.height, mw, mh);
        }

        /* Step 2: SetWindowPos to monitor rect with SWP_FRAMECHANGED */
        CHECK(SetWindowPos(h, HWND_TOPMOST, mr.left, mr.top, mw, mh, SWP_FRAMECHANGED), "cyc %d SWP fs", cyc);
        pump_for(60);
        RECT wr;
        CHECK(GetWindowRect(h, &wr) && (wr.right - wr.left) == mw && (wr.bottom - wr.top) == mh,
              "cyc %d: fs window rect %ldx%ld != %ldx%ld", cyc, wr.right - wr.left, wr.bottom - wr.top, mw, mh);
        CHECK(GetClientRect(h, &cr) && cr.right == mw && cr.bottom == mh,
              "cyc %d: fs client rect %ldx%ld != %ldx%ld", cyc, cr.right, cr.bottom, mw, mh);

        if (have_vk && surf) {
            VkExtent2D ext = { 0, 0 };
            VkSwapchainKHR sc = VK_NULL_HANDLE;
            CHECK(vk_make_swapchain(&vk, surf, VK_NULL_HANDLE, &ext, &sc) == VK_SUCCESS && sc != VK_NULL_HANDLE,
                  "cyc %d: create fs swapchain", cyc);
            CHECK(ext.width == (uint32_t)mw && ext.height == (uint32_t)mh,
                  "cyc %d: fs swapchain extent %ux%u != %ldx%ld", cyc, ext.width, ext.height, mw, mh);

            /* Bug 3 (P2): local swapchain vkGetSwapchainTimingPropertiesEXT before first present */
            if (cyc == 0 && vk.has_present_timing && vk.GetSwapchainTimingPropertiesEXT && sc) {
                VkSwapchainTimingPropertiesEXT tp = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
                uint64_t cnt = 0xdeadbeefull;
                VkResult tr = vk.GetSwapchainTimingPropertiesEXT(vk.dev, sc, &tp, &cnt);
                CHECK(tr == VK_SUCCESS || tr == VK_NOT_READY, "pre-present timing query: %d", (int)tr);
                if (tr == VK_SUCCESS) {
                    CHECK(tp.refreshDuration > 0 && tp.refreshDuration <= 1000000000ull,
                          "pre-present refreshDuration=%llu (want >0 <=1s)", (unsigned long long)tp.refreshDuration);
                }
                /* NULL counter & NULL props edge checks */
                VkSwapchainTimingPropertiesEXT tp2 = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
                VkResult tr2 = vk.GetSwapchainTimingPropertiesEXT(vk.dev, sc, &tp2, NULL);
                CHECK(tr2 == VK_SUCCESS || tr2 == VK_NOT_READY, "pre-present timing query (NULL counter): %d", (int)tr2);
                if (tr2 == VK_SUCCESS)
                    CHECK(tp2.refreshDuration > 0, "pre-present refreshDuration (NULL counter) == 0");
                uint64_t cnt2 = 0;
                VkResult tr3 = vk.GetSwapchainTimingPropertiesEXT(vk.dev, sc, NULL, &cnt2);
                CHECK(tr3 == VK_ERROR_OUT_OF_HOST_MEMORY,
                      "pre-present timing query (NULL props): got %d, want VK_ERROR_OUT_OF_HOST_MEMORY", (int)tr3);
            }

            if (sc) {
                int sub = 0;
                CHECK(vk_present_frames(&vk, sc, 2, 0, &sub) == VK_SUCCESS, "cyc %d: present fs swapchain", cyc);
                CHECK(sub == 0, "cyc %d: spurious VK_SUBOPTIMAL_KHR x%d on fullscreen swapchain", cyc, sub);

                if (cyc == 0 && vk.has_present_timing && vk.GetSwapchainTimingPropertiesEXT) {
                    VkSwapchainTimingPropertiesEXT tp_post = { VK_STRUCTURE_TYPE_SWAPCHAIN_TIMING_PROPERTIES_EXT };
                    uint64_t cnt_post = 0;
                    VkResult trp = vk.GetSwapchainTimingPropertiesEXT(vk.dev, sc, &tp_post, &cnt_post);
                    CHECK(trp == VK_SUCCESS || trp == VK_NOT_READY, "post-present timing query: %d", (int)trp);
                    if (trp == VK_SUCCESS)
                        CHECK(tp_post.refreshDuration > 0, "post-present refreshDuration == 0");
                    CHECK(vk.GetSwapchainTimingPropertiesEXT(vk.dev, sc, NULL, &cnt_post) == VK_ERROR_OUT_OF_HOST_MEMORY,
                          "post-present timing query (NULL props) must return VK_ERROR_OUT_OF_HOST_MEMORY");
                }
                vk.DeviceWaitIdle(vk.dev);
                vk.DestroySwapchainKHR(vk.dev, sc, NULL);
            }
        }

        /* Step 3: Leave fullscreen back to windowed (mw+16)x(mh+39) with client mw x mh */
        SetWindowLongW(h, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        CHECK(SetWindowPos(h, HWND_NOTOPMOST, mr.left, mr.top, ow, oh, SWP_FRAMECHANGED), "cyc %d SWP windowed", cyc);
        pump_for(60);
        CHECK(GetClientRect(h, &cr) && cr.right == mw && cr.bottom == mh,
              "cyc %d: restored windowed client %ldx%ld != %ldx%ld", cyc, cr.right, cr.bottom, mw, mh);
    }

    if (have_vk && surf) vk.DestroySurfaceKHR(vk.inst, surf, NULL);
    DestroyWindow(h);

    /* Sibling: GWL_EXSTYLE stripping WS_EX_CLIENTEDGE on an AdjustWindowRectEx-oversized window */
    RECT ex_adj = { 0, 0, mw, mh };
    CHECK(AdjustWindowRectEx(&ex_adj, WS_POPUP, FALSE, WS_EX_CLIENTEDGE), "AdjustWindowRectEx clientedge");
    LONG ex_ow = ex_adj.right - ex_adj.left, ex_oh = ex_adj.bottom - ex_adj.top;
    CHECK(ex_ow > mw && ex_oh > mh, "expected ex outer %ldx%ld > %ldx%ld", ex_ow, ex_oh, mw, mh);
    HWND he = CreateWindowExW(WS_EX_CLIENTEDGE, L"BbitFs1440", L"bbit_ex", WS_POPUP | WS_VISIBLE,
                              mr.left, mr.top, ex_ow, ex_oh, NULL, NULL, hi, NULL);
    CHECK(he != NULL, "CreateWindowExW bbit_ex");
    if (he) {
        CHECK(GetClientRect(he, &cr) && cr.right == mw && cr.bottom == mh,
              "ex initial client %ldx%ld != %ldx%ld", cr.right, cr.bottom, mw, mh);
        /* Keeping WS_EX_CLIENTEDGE while toggling WS_EX_LEFTSCROLLBAR does not inflate client -> must NOT defer */
        g_nccalc_hwnd = he;
        g_nccalc_count = 0;
        SetWindowLongW(he, GWL_EXSTYLE, WS_EX_CLIENTEDGE | WS_EX_LEFTSCROLLBAR);
        CHECK(g_nccalc_count > 0, "GWL_EXSTYLE keeping WS_EX_CLIENTEDGE falsely deferred WM_NCCALCSIZE");
        CHECK(GetClientRect(he, &cr) && cr.right == mw && cr.bottom == mh,
              "GWL_EXSTYLE keeping WS_EX_CLIENTEDGE client %ldx%ld != %ldx%ld", cr.right, cr.bottom, mw, mh);
        /* Stripping WS_EX_CLIENTEDGE would inflate client to (mw+4)x(mh+4) -> MUST defer until SWP_FRAMECHANGED */
        g_nccalc_count = 0;
        SetWindowLongW(he, GWL_EXSTYLE, 0);
        CHECK(g_nccalc_count == 0, "GWL_EXSTYLE stripping WS_EX_CLIENTEDGE sent eager WM_NCCALCSIZE (%d)", g_nccalc_count);
        CHECK(GetClientRect(he, &cr) && cr.right == mw && cr.bottom == mh,
              "GWL_EXSTYLE inflated client to %ldx%ld (want %ldx%ld, not %ldx%ld)",
              cr.right, cr.bottom, mw, mh, ex_ow, ex_oh);
        CHECK(SetWindowPos(he, NULL, mr.left, mr.top, mw, mh, SWP_NOZORDER | SWP_FRAMECHANGED), "ex SWP");
        CHECK(g_nccalc_count > 0, "ex SWP_FRAMECHANGED did not deliver WM_NCCALCSIZE");
        CHECK(GetClientRect(he, &cr) && cr.right == mw && cr.bottom == mh,
              "ex post-SWP client %ldx%ld != %ldx%ld", cr.right, cr.bottom, mw, mh);
        g_nccalc_hwnd = NULL;
        DestroyWindow(he);
    }

    /* SDL borderless fullscreen contract: window already at exact monitor rect (0, 0, mw, mh)
     * must STILL update client immediately on SetWindowLongW(GWL_STYLE) without SWP_FRAMECHANGED */
    HWND hs = CreateWindowExW(0, L"BbitFs1440", L"bbit_sdl", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                              mr.left, mr.top, mw, mh, NULL, NULL, hi, NULL);
    CHECK(hs != NULL, "CreateWindowExW bbit_sdl");
    if (hs) {
        CHECK(GetClientRect(hs, &cr) && (cr.right < mw || cr.bottom < mh),
              "SDL initial captioned client %ldx%ld expected smaller than %ldx%ld", cr.right, cr.bottom, mw, mh);
        SetWindowLongW(hs, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        CHECK(GetClientRect(hs, &cr) && cr.right == mw && cr.bottom == mh,
              "SDL borderless GWL_STYLE client %ldx%ld != %ldx%ld", cr.right, cr.bottom, mw, mh);
        DestroyWindow(hs);
    }

    /* Child window frame-bit contract (test_window_geom_1440 invariant): small child still updates immediately */
    HWND hp = CreateWindowExW(0, L"BbitFs1440", L"bbit_par", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              40, 40, 400, 300, NULL, NULL, hi, NULL);
    HWND hc = hp ? CreateWindowExW(0, L"BbitFs1440", L"bbit_child", WS_CHILD | WS_VISIBLE,
                                   10, 10, 200, 150, hp, NULL, hi, NULL) : NULL;
    CHECK(hc != NULL, "CreateWindowExW child");
    if (hc) {
        RECT c0, c1;
        GetClientRect(hc, &c0);
        SetWindowLongW(hc, GWL_STYLE, GetWindowLongW(hc, GWL_STYLE) | WS_CAPTION);
        GetClientRect(hc, &c1);
        CHECK(c1.bottom < c0.bottom, "child WS_CAPTION did not shrink client (%ld vs %ld)", c1.bottom, c0.bottom);
        SetWindowLongW(hc, GWL_STYLE, GetWindowLongW(hc, GWL_STYLE) & ~WS_CAPTION);
        GetClientRect(hc, &c1);
        CHECK(c1.bottom == c0.bottom, "child strip WS_CAPTION did not restore client (%ld vs %ld)", c1.bottom, c0.bottom);
    }
    if (hp) DestroyWindow(hp);

    vk_fini(&vk);
}

/* ---- Bug 1: frame_trace oldSwapchain DXVK ordering + double-destroyed + idle > PERIOD reset ---- */
static void test_frame_trace_oldswapchain(void)
{
    register_cls(L"BbitTrace1440", DefWindowProcW);
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND h = CreateWindowExW(0, L"BbitTrace1440", L"bbit_trace", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 200, 200, NULL, NULL, hi, NULL);
    CHECK(h != NULL, "CreateWindowExW bbit_trace");
    if (!h) return;

    vk_ctx vk;
    if (!vk_init(&vk, h)) {
        printf("TEST_BATTLEBIT_SWAPCHAIN_1440 TRACE SKIP (no Vulkan driver)\n");
        DestroyWindow(h);
        return;
    }

    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, hi, h };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    CHECK(vk.CreateWin32SurfaceKHR(vk.inst, &sci, NULL, &surf) == VK_SUCCESS, "CreateWin32SurfaceKHR trace");
    if (!surf) { vk_fini(&vk); DestroyWindow(h); return; }

    /* Case 1a: Exact DXVK oldSwapchain ordering:
     * S1 presents 24 frames (passes WARM_UP=16) -> create S2(oldSwapchain=S1) -> S2 presents 8 frames BEFORE
     * destroying S1 -> destroy S1 (must retire S1 slot immediately) -> S2 runs >= 400 ms -> destroy S2 ->
     * immediately create S3 and present 12 frames (must hand off from S2, NOT resurrect zombie S1!). */
    VkSwapchainKHR s1 = VK_NULL_HANDLE, s2 = VK_NULL_HANDLE, s3 = VK_NULL_HANDLE, s4 = VK_NULL_HANDLE;
    CHECK(vk_make_swapchain(&vk, surf, VK_NULL_HANDLE, NULL, &s1) == VK_SUCCESS, "create S1");
    CHECK(vk_present_frames(&vk, s1, 24, 5, NULL) == VK_SUCCESS, "present S1");

    CHECK(vk_make_swapchain(&vk, surf, s1, NULL, &s2) == VK_SUCCESS, "create S2(old=S1)");
    CHECK(vk_present_frames(&vk, s2, 8, 5, NULL) == VK_SUCCESS, "present S2 before destroy S1");
    vk.DeviceWaitIdle(vk.dev);
    vk.DestroySwapchainKHR(vk.dev, s1, NULL);
    s1 = VK_NULL_HANDLE;

    /* Run S2 for ~400 ms so any zombie S1 slot would be >= 400 ms stale */
    CHECK(vk_present_frames(&vk, s2, 75, 5, NULL) == VK_SUCCESS, "present S2 400ms");
    vk.DeviceWaitIdle(vk.dev);
    vk.DestroySwapchainKHR(vk.dev, s2, NULL);
    s2 = VK_NULL_HANDLE;

    /* Create S3 immediately after destroying S2 */
    CHECK(vk_make_swapchain(&vk, surf, VK_NULL_HANDLE, NULL, &s3) == VK_SUCCESS, "create S3");
    CHECK(vk_present_frames(&vk, s3, 15, 5, NULL) == VK_SUCCESS, "present S3");
    vk.DeviceWaitIdle(vk.dev);
    vk.DestroySwapchainKHR(vk.dev, s3, NULL);
    s3 = VK_NULL_HANDLE;

    /* Case 1b: Idle > handoff_max (300 ms under TITANIA_FRAME_TEST=handoff) must retire S3 and start S4 clean */
    Sleep(360);
    CHECK(vk_make_swapchain(&vk, surf, VK_NULL_HANDLE, NULL, &s4) == VK_SUCCESS, "create S4 after idle");
    CHECK(vk_present_frames(&vk, s4, 20, 5, NULL) == VK_SUCCESS, "present S4");
    vk.DeviceWaitIdle(vk.dev);
    vk.DestroySwapchainKHR(vk.dev, s4, NULL);
    s4 = VK_NULL_HANDLE;

    /* Case 1c: Two live swapchains on two surfaces of the same hwnd; destroy older sa while sb is live, then destroy sb and create sc */
    VkSurfaceKHR surf2 = VK_NULL_HANDLE;
    CHECK(vk.CreateWin32SurfaceKHR(vk.inst, &sci, NULL, &surf2) == VK_SUCCESS, "CreateWin32SurfaceKHR surf2");
    if (surf2) {
        VkSwapchainKHR sa = VK_NULL_HANDLE, sb = VK_NULL_HANDLE, sc = VK_NULL_HANDLE;
        if (vk_make_swapchain(&vk, surf, VK_NULL_HANDLE, NULL, &sa) == VK_SUCCESS &&
            vk_make_swapchain(&vk, surf2, VK_NULL_HANDLE, NULL, &sb) == VK_SUCCESS) {
            CHECK(vk_present_frames(&vk, sa, 5, 5, NULL) == VK_SUCCESS, "present sa");
            CHECK(vk_present_frames(&vk, sb, 10, 5, NULL) == VK_SUCCESS, "present sb");
            vk.DeviceWaitIdle(vk.dev);
            vk.DestroySwapchainKHR(vk.dev, sa, NULL);
            CHECK(vk_present_frames(&vk, sb, 45, 5, NULL) == VK_SUCCESS, "present sb after destroy sa");
            vk.DeviceWaitIdle(vk.dev);
            vk.DestroySwapchainKHR(vk.dev, sb, NULL);
            CHECK(vk_make_swapchain(&vk, surf, VK_NULL_HANDLE, NULL, &sc) == VK_SUCCESS, "create sc");
            CHECK(vk_present_frames(&vk, sc, 10, 5, NULL) == VK_SUCCESS, "present sc");
            vk.DeviceWaitIdle(vk.dev);
            vk.DestroySwapchainKHR(vk.dev, sc, NULL);
        } else {
            if (sa) vk.DestroySwapchainKHR(vk.dev, sa, NULL);
            if (sb) vk.DestroySwapchainKHR(vk.dev, sb, NULL);
        }
        vk.DestroySurfaceKHR(vk.inst, surf2, NULL);
    }

    vk.DestroySurfaceKHR(vk.inst, surf, NULL);
    vk_fini(&vk);
    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "fs";
    if (!strcmp(mode, "trace")) {
        test_frame_trace_oldswapchain();
        if (g_fails) { printf("TEST_BATTLEBIT_SWAPCHAIN_1440 TRACE FAIL (%d)\n", g_fails); return 1; }
        printf("TEST_BATTLEBIT_SWAPCHAIN_1440 TRACE OK\n");
        return 0;
    }
    test_fs_and_timing();
    if (g_fails) { printf("TEST_BATTLEBIT_SWAPCHAIN_1440 FS FAIL (%d)\n", g_fails); return 1; }
    printf("TEST_BATTLEBIT_SWAPCHAIN_1440 FS OK\n");
    return 0;
}
