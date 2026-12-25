/* Hunt-13 Wave 1A Vulkan & WSI regression tests (H13G-1, H13G-5, H13G-6, H13G-7, H13G-12):
 *  - H13G-1 [P0]: vkDestroyDevice must keep per-device dispatch table alive across remote_device_destroyed
 *                 so multi-ICD rswap_free calls the destroyed device's own vkDestroyFence/vkFreeMemory.
 *  - H13G-5 [P1]: wsi_gamma_present must skip vk_gamma_draw on minimized/destroyed windows, avoid
 *                 double-acquiring wsi_present_guard, and properly chain wait semaphores for n > 1.
 *  - H13G-6 [P1]: wsi_extent_suboptimal must NOT sleep in wsi_unseen_pace from vkGetSwapchainStatusKHR,
 *                 vkAcquireNextImage(2)KHR(timeout=0), or local_queue_present; timeout > 0 must still pace.
 *  - H13G-7 [P2]: remote swapchain entrypoints must probe/snapshot guest inputs & outputs without holding
 *                 rswap_ref (and guard sync_file FD) so bad guest pointers never deadlock rswap_retire.
 *  - H13G-12 [P3]: local_queue_present VkPresentTimingsInfoEXT factored into noinline cold helper.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "vk_common.h"

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define VK_OK(x) do { VkResult r_ = (x); if (r_ != VK_SUCCESS) { g_fails++; printf("FAIL line %d: %s -> %d\n", __LINE__, #x, r_); } } while (0)

typedef int (WINAPI *xp_test_fn)(HWND, int);

static void pump(int ms)
{
    MSG msg;
    DWORD t0 = GetTickCount();
    do {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (ms) Sleep(5);
    } while (GetTickCount() - t0 < (DWORD)ms);
}

static HWND make_win(DWORD style, int x, int w, int h)
{
    static int reg;
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL,
                     LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"h13_w1a_vk" };
    if (!reg++) RegisterClassW(&wc);
    return CreateWindowExW(0, L"h13_w1a_vk", L"h13_w1a_vk", style, x, 0, w, h, NULL, NULL, wc.hInstance, NULL);
}

enum { SHOWN = 0x4080C8, FIRST = 0xE02090 };
static WORD g_ramp[3 * 256];
static void fill_identity(void)
{
    for (int i = 0; i < 768; i++) g_ramp[i] = (WORD)((i & 255) * 257);
}
static BOOL set_ramp(DWORD to)
{
    fill_identity();
    if (to != SHOWN) {
        for (int c = 0; c < 3; c++) {
            int at = (int)((SHOWN >> (16 - 8 * c)) & 255);
            for (int i = 0; i < 256; i++)
                if (abs(i - at) < 20)
                    g_ramp[c * 256 + i] = (WORD)(((to >> (16 - 8 * c)) & 255) * 257);
        }
    }
    HDC dc = GetDC(NULL);
    BOOL ok = SetDeviceGammaRamp(dc, g_ramp);
    ReleaseDC(NULL, dc);
    return ok;
}
static int near_rgb(DWORD a, DWORD b)
{
    for (int s = 0; s < 24; s += 8)
        if (abs((int)((a >> s) & 255) - (int)((b >> s) & 255)) > 2) return 0;
    return 1;
}

static VkInstance g_inst;
static VkPhysicalDevice g_pd;
static VkDevice g_dev;
static VkQueue g_queue;
static uint32_t g_qf;
static VkCommandPool g_pool;
static VkCommandBuffer g_cb;
static VkFence g_fence;
static VkBuffer g_buf;
static VkDeviceMemory g_mem;
static uint32_t *g_px;
static PFN_vkGetDeviceProcAddr g_gdpa;
static int g_has_maint1;

#define I(f) PFN_vk##f f = (PFN_vk##f)gipa(g_inst, "vk" #f)
#define D(f) PFN_vk##f f = (PFN_vk##f)g_gdpa(g_dev, "vk" #f)

struct sc_ctx {
    HWND win;
    VkSurfaceKHR surf;
    VkSwapchainKHR sc;
    VkImage imgs[8];
    uint32_t n;
    VkSemaphore drawn[8];
};

static int init_vk(void)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    const char *ie[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    /* Engine "vkd3d" enables Titania's D3D12 unseen-window pacing/present path (d3d=2) */
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h13_w1a", 1, "vkd3d", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, ie };
    if (vkCreateInstance(&ici, NULL, &g_inst) != VK_SUCCESS) return 0;
    g_gdpa = (PFN_vkGetDeviceProcAddr)gipa(g_inst, "vkGetDeviceProcAddr");
    I(EnumeratePhysicalDevices);
    I(GetPhysicalDeviceQueueFamilyProperties);
    I(GetPhysicalDeviceSurfaceSupportKHR);
    I(EnumerateDeviceExtensionProperties);
    I(GetPhysicalDeviceMemoryProperties);
    I(CreateWin32SurfaceKHR);
    I(DestroySurfaceKHR);
    I(CreateDevice);

    HWND probe_w = make_win(WS_POPUP | WS_VISIBLE, 0, 128, 128);
    pump(40);
    VkSurfaceKHR probe_s = VK_NULL_HANDLE;
    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), probe_w };
    if (CreateWin32SurfaceKHR(g_inst, &sci, NULL, &probe_s) != VK_SUCCESS) { DestroyWindow(probe_w); return 0; }

    VkPhysicalDevice pds[8]; uint32_t npd = 8;
    EnumeratePhysicalDevices(g_inst, &npd, pds);
    for (uint32_t i = 0; i < npd && !g_pd; i++) {
        VkQueueFamilyProperties qf[16]; uint32_t nq = 16;
        GetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, qf);
        for (uint32_t k = 0; k < nq && !g_pd; k++) {
            VkBool32 sup = 0;
            GetPhysicalDeviceSurfaceSupportKHR(pds[i], k, probe_s, &sup);
            if (sup && (qf[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { g_pd = pds[i]; g_qf = k; }
        }
    }
    DestroySurfaceKHR(g_inst, probe_s, NULL);
    DestroyWindow(probe_w);
    if (!g_pd) return 0;

    uint32_t next = 0;
    EnumerateDeviceExtensionProperties(g_pd, NULL, &next, NULL);
    VkExtensionProperties *exts = next ? calloc(next, sizeof *exts) : NULL;
    if (exts) EnumerateDeviceExtensionProperties(g_pd, NULL, &next, exts);
    const char *maint_name = NULL;
    for (uint32_t i = 0; i < next; i++) {
        if (!strcmp(exts[i].extensionName, "VK_KHR_swapchain_maintenance1")) { maint_name = "VK_KHR_swapchain_maintenance1"; break; }
        if (!strcmp(exts[i].extensionName, "VK_EXT_swapchain_maintenance1")) maint_name = "VK_EXT_swapchain_maintenance1";
    }
    free(exts);

    const char *de[2] = { "VK_KHR_swapchain", maint_name };
    uint32_t nde = maint_name ? 2 : 1;
    g_has_maint1 = maint_name != NULL;
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, g_qf, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, nde, de, NULL };
    if (CreateDevice(g_pd, &dci, NULL, &g_dev) != VK_SUCCESS) return 0;

    D(GetDeviceQueue); D(CreateCommandPool); D(AllocateCommandBuffers); D(CreateFence);
    D(CreateBuffer); D(GetBufferMemoryRequirements); D(AllocateMemory); D(BindBufferMemory); D(MapMemory);
    GetDeviceQueue(g_dev, g_qf, 0, &g_queue);
    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, g_qf };
    VK_OK(CreateCommandPool(g_dev, &pci, NULL, &g_pool));
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, g_pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    VK_OK(AllocateCommandBuffers(g_dev, &cai, &g_cb));
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VK_OK(CreateFence(g_dev, &fci, NULL, &g_fence));
    VkBufferCreateInfo bci = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, 256, VK_BUFFER_USAGE_TRANSFER_DST_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
    VK_OK(CreateBuffer(g_dev, &bci, NULL, &g_buf));
    VkMemoryRequirements mr; VkPhysicalDeviceMemoryProperties mp;
    GetBufferMemoryRequirements(g_dev, g_buf, &mr);
    GetPhysicalDeviceMemoryProperties(g_pd, &mp);
    VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, mr.size, 0 };
    while (mai.memoryTypeIndex < mp.memoryTypeCount &&
           (!(mr.memoryTypeBits >> mai.memoryTypeIndex & 1) ||
            (mp.memoryTypes[mai.memoryTypeIndex].propertyFlags & (VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)) !=
                (VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)))
        mai.memoryTypeIndex++;
    VK_OK(AllocateMemory(g_dev, &mai, NULL, &g_mem));
    VK_OK(BindBufferMemory(g_dev, g_buf, g_mem, 0));
    VK_OK(MapMemory(g_dev, g_mem, 0, 256, 0, (void **)&g_px));
    return !g_fails;
}

static void sc_init(struct sc_ctx *c, DWORD style, int x, int w, int h)
{
    memset(c, 0, sizeof *c);
    c->win = make_win(style, x, w, h);
    pump(40);
    I(CreateWin32SurfaceKHR); I(GetPhysicalDeviceSurfaceCapabilitiesKHR);
    D(CreateSwapchainKHR); D(GetSwapchainImagesKHR); D(CreateSemaphore);
    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), c->win };
    VK_OK(CreateWin32SurfaceKHR(g_inst, &sci, NULL, &c->surf));
    VkSurfaceCapabilitiesKHR caps = {};
    VK_OK(GetPhysicalDeviceSurfaceCapabilitiesKHR(g_pd, c->surf, &caps));
    VkExtent2D ext = caps.currentExtent;
    if (ext.width == 0 || ext.width == UINT32_MAX) { ext.width = (uint32_t)w; ext.height = (uint32_t)h; }
    VkSwapchainCreateInfoKHR ci = {
        VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, c->surf,
        caps.minImageCount > 3 ? caps.minImageCount : 3,
        VK_FORMAT_B8G8R8A8_UNORM, VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
        ext, 1,
        VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        caps.currentTransform, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
        VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, VK_NULL_HANDLE
    };
    VK_OK(CreateSwapchainKHR(g_dev, &ci, NULL, &c->sc));
    c->n = 8;
    VK_OK(GetSwapchainImagesKHR(g_dev, c->sc, &c->n, c->imgs));
    VkSemaphoreCreateInfo smi = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO };
    for (uint32_t i = 0; i < c->n; i++) VK_OK(CreateSemaphore(g_dev, &smi, NULL, &c->drawn[i]));
}

static void sc_fini(struct sc_ctx *c)
{
    I(DestroySurfaceKHR);
    D(DeviceWaitIdle); D(DestroySwapchainKHR); D(DestroySemaphore);
    DeviceWaitIdle(g_dev);
    for (uint32_t i = 0; i < c->n; i++) if (c->drawn[i]) DestroySemaphore(g_dev, c->drawn[i], NULL);
    if (c->sc) DestroySwapchainKHR(g_dev, c->sc, NULL);
    if (c->surf) DestroySurfaceKHR(g_inst, c->surf, NULL);
    if (c->win && IsWindow(c->win)) DestroyWindow(c->win);
    memset(c, 0, sizeof *c);
}

static void barrier(VkImage img, VkImageLayout from, VkImageLayout to)
{
    D(CmdPipelineBarrier);
    VkImageMemoryBarrier b = {
        VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL,
        VK_ACCESS_MEMORY_WRITE_BIT, VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT,
        from, to, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
        img, { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 }
    };
    CmdPipelineBarrier(g_cb, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, NULL, 0, NULL, 1, &b);
}

static void run_cb(VkSemaphore sig)
{
    D(EndCommandBuffer); D(QueueSubmit); D(WaitForFences); D(ResetFences);
    VK_OK(EndCommandBuffer(g_cb));
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &g_cb, sig ? 1u : 0u, sig ? &sig : NULL };
    VK_OK(QueueSubmit(g_queue, 1, &si, g_fence));
    VK_OK(WaitForFences(g_dev, 1, &g_fence, VK_TRUE, 5000000000ull));
    VK_OK(ResetFences(g_dev, 1, &g_fence));
}

static uint32_t acq_one(struct sc_ctx *c, uint64_t timeout, VkResult *out_res)
{
    D(AcquireNextImageKHR); D(WaitForFences); D(ResetFences);
    uint32_t idx = 0;
    VkResult r = AcquireNextImageKHR(g_dev, c->sc, timeout, VK_NULL_HANDLE, g_fence, &idx);
    if (out_res) *out_res = r;
    if (r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR) {
        VK_OK(WaitForFences(g_dev, 1, &g_fence, VK_TRUE, 5000000000ull));
        VK_OK(ResetFences(g_dev, 1, &g_fence));
    }
    return idx;
}

static void clear_img(VkImage img, VkSemaphore sig)
{
    D(BeginCommandBuffer); D(CmdClearColorImage);
    static const VkCommandBufferBeginInfo once = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
    VkClearColorValue v = { { (float)((SHOWN >> 16) & 255) / 255.0f, (float)((SHOWN >> 8) & 255) / 255.0f, (float)(SHOWN & 255) / 255.0f, 1.0f } };
    VkImageSubresourceRange rng = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
    VK_OK(BeginCommandBuffer(g_cb, &once));
    barrier(img, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
    CmdClearColorImage(g_cb, img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &v, 1, &rng);
    barrier(img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR);
    run_cb(sig);
}

static DWORD read_pixel(VkImage img)
{
    D(BeginCommandBuffer); D(CmdCopyImageToBuffer); D(QueueWaitIdle);
    static const VkCommandBufferBeginInfo once = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
    QueueWaitIdle(g_queue);
    VK_OK(BeginCommandBuffer(g_cb, &once));
    barrier(img, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
    VkBufferImageCopy reg = { 0, 0, 0, { VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1 }, { 16, 16, 0 }, { 1, 1, 1 } };
    CmdCopyImageToBuffer(g_cb, img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, g_buf, 1, &reg);
    barrier(img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR);
    run_cb(VK_NULL_HANDLE);
    return g_px[0] & 0xFFFFFFu;
}

/* =========================================================================
 * H13G-5: wsi_gamma_present skips gamma on minimized/destroyed windows,
 *         no double wsi_present_guard, multi-swapchain (n > 1) sync
 * ========================================================================= */
static void test_h13g5_gamma(void)
{
    D(QueuePresentKHR);
    CHECK(set_ramp(FIRST), "SetDeviceGammaRamp(FIRST) failed");

    /* 5a. Visible present applies gamma; minimized window skips vk_gamma_draw */
    struct sc_ctx c1;
    sc_init(&c1, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 160, 120);
    VkResult ar = VK_SUCCESS;
    uint32_t idx = acq_one(&c1, 5000000000ull, &ar);
    CHECK(ar == VK_SUCCESS || ar == VK_SUBOPTIMAL_KHR, "H13G-5a visible acquire: %d", ar);
    clear_img(c1.imgs[idx], c1.drawn[idx]);
    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 1, &c1.drawn[idx], 1, &c1.sc, &idx, NULL };
    VkResult pr = QueuePresentKHR(g_queue, &pi);
    CHECK(pr == VK_SUCCESS || pr == VK_SUBOPTIMAL_KHR, "H13G-5a visible present: %d", pr);
    DWORD px_vis = read_pixel(c1.imgs[idx]);
    CHECK(near_rgb(px_vis, FIRST), "H13G-5a visible pixel %06lx != FIRST %06x", (unsigned long)px_vis, FIRST);

    if (g_has_maint1) {
        ShowWindow(c1.win, SW_MINIMIZE);
        pump(40);
        idx = acq_one(&c1, 5000000000ull, &ar);
        CHECK(ar == VK_SUCCESS || ar == VK_SUBOPTIMAL_KHR, "H13G-5a minimized acquire: %d", ar);
        clear_img(c1.imgs[idx], c1.drawn[idx]);
        VkPresentInfoKHR pi_min = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 1, &c1.drawn[idx], 1, &c1.sc, &idx, NULL };
        pr = QueuePresentKHR(g_queue, &pi_min);
        CHECK(pr == VK_SUCCESS, "H13G-5a minimized present expected VK_SUCCESS, got %d", pr);
        DWORD px_min = read_pixel(c1.imgs[idx]);
        CHECK(near_rgb(px_min, SHOWN), "H13G-5a minimized window ran wasted vk_gamma_draw (pixel %06lx, want SHOWN %06x)",
              (unsigned long)px_min, SHOWN);
    }
    sc_fini(&c1);

    /* 5b. Destroyed window skips vk_gamma_draw */
    struct sc_ctx c2;
    sc_init(&c2, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 200, 160, 120);
    idx = acq_one(&c2, 5000000000ull, &ar);
    CHECK(ar == VK_SUCCESS || ar == VK_SUBOPTIMAL_KHR, "H13G-5b pre-destroy acquire: %d", ar);
    clear_img(c2.imgs[idx], c2.drawn[idx]);
    DestroyWindow(c2.win);
    c2.win = NULL;
    pump(20);
    VkPresentInfoKHR pi_dead = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 1, &c2.drawn[idx], 1, &c2.sc, &idx, NULL };
    pr = QueuePresentKHR(g_queue, &pi_dead);
    CHECK(pr == VK_ERROR_SURFACE_LOST_KHR, "H13G-5b destroyed present expected SURFACE_LOST, got %d", pr);
    DWORD px_dead = read_pixel(c2.imgs[idx]);
    CHECK(near_rgb(px_dead, SHOWN), "H13G-5b destroyed window ran wasted vk_gamma_draw (pixel %06lx, want SHOWN %06x)",
          (unsigned long)px_dead, SHOWN);
    sc_fini(&c2);

    /* 5c. Multi-swapchain (n = 2) gamma present with 2 wait semaphores chains properly */
    struct sc_ctx m1, m2;
    sc_init(&m1, WS_POPUP | WS_VISIBLE, 0, 160, 120);
    sc_init(&m2, WS_POPUP | WS_VISIBLE, 200, 160, 120);
    uint32_t last0 = 0, last1 = 0;
    for (int f = 0; f < 6; f++) {
        VkResult a0 = VK_SUCCESS, a1 = VK_SUCCESS;
        uint32_t i0 = acq_one(&m1, 5000000000ull, &a0);
        uint32_t i1 = acq_one(&m2, 5000000000ull, &a1);
        CHECK(a0 == VK_SUCCESS || a0 == VK_SUBOPTIMAL_KHR, "H13G-5c acq0 frame %d: %d", f, a0);
        CHECK(a1 == VK_SUCCESS || a1 == VK_SUBOPTIMAL_KHR, "H13G-5c acq1 frame %d: %d", f, a1);
        clear_img(m1.imgs[i0], m1.drawn[i0]);
        clear_img(m2.imgs[i1], m2.drawn[i1]);
        VkSemaphore ws[2] = { m1.drawn[i0], m2.drawn[i1] };
        VkSwapchainKHR scs[2] = { m1.sc, m2.sc };
        uint32_t idxs[2] = { i0, i1 };
        VkResult pres[2] = { VK_ERROR_UNKNOWN, VK_ERROR_UNKNOWN };
        VkPresentInfoKHR p2 = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 2, ws, 2, scs, idxs, pres };
        pr = QueuePresentKHR(g_queue, &p2);
        CHECK((pr == VK_SUCCESS || pr == VK_SUBOPTIMAL_KHR) &&
              (pres[0] == VK_SUCCESS || pres[0] == VK_SUBOPTIMAL_KHR) &&
              (pres[1] == VK_SUCCESS || pres[1] == VK_SUBOPTIMAL_KHR),
              "H13G-5c multi-swapchain present frame %d: r=%d [%d, %d]", f, pr, pres[0], pres[1]);
        last0 = i0; last1 = i1;
    }
    DWORD pm1 = read_pixel(m1.imgs[last0]);
    DWORD pm2 = read_pixel(m2.imgs[last1]);
    CHECK(near_rgb(pm1, FIRST) && near_rgb(pm2, FIRST),
          "H13G-5c multi-swapchain gamma pixels %06lx / %06lx != FIRST %06x", (unsigned long)pm1, (unsigned long)pm2, FIRST);
    sc_fini(&m1);
    sc_fini(&m2);

    CHECK(set_ramp(SHOWN), "restore identity gamma failed");
}

/* =========================================================================
 * H13G-6: wsi_extent_suboptimal must NOT sleep in wsi_unseen_pace from
 *         vkGetSwapchainStatusKHR, vkAcquireNextImage(2)KHR(timeout=0),
 *         or local_queue_present; timeout > 0 must still pace.
 * ========================================================================= */
static void test_h13g6_unseen_pace(void)
{
    if (!g_has_maint1) {
        printf("SKIP H13G-6: no swapchain_maintenance1\n");
        return;
    }
    D(QueuePresentKHR); D(GetSwapchainStatusKHR); D(AcquireNextImageKHR); D(AcquireNextImage2KHR);
    D(WaitForFences); D(ResetFences);

    struct sc_ctx c;
    sc_init(&c, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 160, 120);
    ShowWindow(c.win, SW_MINIMIZE);
    pump(40);

    /* Present 6 FIFO unseen frames using timeout=0 acquires: on fixed runtime this completes
     * in < 20 ms and pushes c.due ~100 ms into the future; on unpatched runtime each timeout=0
     * acquire sleeps a full vblank (~16 ms) -> ~96 ms. */
    ULONGLONG prep_t0 = GetTickCount64();
    for (int f = 0; f < 6; f++) {
        VkResult ar = VK_SUCCESS;
        uint32_t idx = acq_one(&c, 0, &ar);
        if (ar != VK_SUCCESS && ar != VK_SUBOPTIMAL_KHR) idx = acq_one(&c, 5000000000ull, &ar);
        CHECK(ar == VK_SUCCESS || ar == VK_SUBOPTIMAL_KHR, "H13G-6 prep acquire %d: %d", f, ar);
        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &c.sc, &idx, NULL };
        CHECK(QueuePresentKHR(g_queue, &pi) == VK_SUCCESS, "H13G-6 prep present %d", f);
    }
    ULONGLONG prep_dt = GetTickCount64() - prep_t0;
    CHECK(prep_dt < 40, "H13G-6 timeout=0 prep loop slept in wsi_unseen_pace: dt=%llu ms", (unsigned long long)prep_dt);

    /* 6a. vkGetSwapchainStatusKHR MUST be non-blocking (< 15 ms) while c.due is ~80-100 ms ahead */
    if (GetSwapchainStatusKHR) {
        ULONGLONG t0 = GetTickCount64();
        VkResult sr = GetSwapchainStatusKHR(g_dev, c.sc);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(sr == VK_SUCCESS && dt < 15, "H13G-6a vkGetSwapchainStatusKHR blocked/failed: r=%d dt=%llu ms", sr, (unsigned long long)dt);
    }

    /* 6b. vkAcquireNextImageKHR(timeout=0) MUST NOT sleep in wsi_unseen_pace (< 15 ms) */
    {
        uint32_t idx = 0;
        ULONGLONG t0 = GetTickCount64();
        VkResult ar = AcquireNextImageKHR(g_dev, c.sc, 0, VK_NULL_HANDLE, g_fence, &idx);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK((ar == VK_SUCCESS || ar == VK_NOT_READY || ar == VK_TIMEOUT) && dt < 15,
              "H13G-6b vkAcquireNextImageKHR(timeout=0) blocked: r=%d dt=%llu ms", ar, (unsigned long long)dt);
        if (ar == VK_SUCCESS) {
            WaitForFences(g_dev, 1, &g_fence, VK_TRUE, 5000000000ull);
            ResetFences(g_dev, 1, &g_fence);
            VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &c.sc, &idx, NULL };
            QueuePresentKHR(g_queue, &pi);
        }
    }

    /* 6c. vkAcquireNextImage2KHR(timeout=0) MUST NOT sleep in wsi_unseen_pace (< 15 ms) */
    if (AcquireNextImage2KHR) {
        uint32_t idx = 0;
        VkAcquireNextImageInfoKHR ai = { VK_STRUCTURE_TYPE_ACQUIRE_NEXT_IMAGE_INFO_KHR, NULL, c.sc, 0, VK_NULL_HANDLE, g_fence, 1 };
        ULONGLONG t0 = GetTickCount64();
        VkResult ar = AcquireNextImage2KHR(g_dev, &ai, &idx);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK((ar == VK_SUCCESS || ar == VK_NOT_READY || ar == VK_TIMEOUT) && dt < 15,
              "H13G-6c vkAcquireNextImage2KHR(timeout=0) blocked: r=%d dt=%llu ms", ar, (unsigned long long)dt);
        if (ar == VK_SUCCESS) {
            WaitForFences(g_dev, 1, &g_fence, VK_TRUE, 5000000000ull);
            ResetFences(g_dev, 1, &g_fence);
            VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &c.sc, &idx, NULL };
            QueuePresentKHR(g_queue, &pi);
        }
    }

    /* 6d. vkAcquireNextImageKHR(timeout=UINT64_MAX) MUST still pace until c.due (>= 30 ms) */
    {
        uint32_t idx = 0;
        ULONGLONG t0 = GetTickCount64();
        VkResult ar = AcquireNextImageKHR(g_dev, c.sc, UINT64_MAX, VK_NULL_HANDLE, g_fence, &idx);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(ar == VK_SUCCESS && dt >= 30,
              "H13G-6d vkAcquireNextImageKHR(timeout>0) did not pace: r=%d dt=%llu ms", ar, (unsigned long long)dt);
        if (ar == VK_SUCCESS) {
            WaitForFences(g_dev, 1, &g_fence, VK_TRUE, 5000000000ull);
            ResetFences(g_dev, 1, &g_fence);
        }
    }

    sc_fini(&c);

    /* 6e. 0x0 resize without minimize: local_queue_present & status must not sleep */
    struct sc_ctx c0;
    sc_init(&c0, WS_POPUP | WS_VISIBLE, 0, 160, 120);
    VkResult ar = VK_SUCCESS;
    uint32_t idx = acq_one(&c0, 5000000000ull, &ar);
    VkPresentInfoKHR pi0 = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &c0.sc, &idx, NULL };
    CHECK(QueuePresentKHR(g_queue, &pi0) == VK_SUCCESS, "H13G-6e initial visible present");
    SetWindowPos(c0.win, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    pump(20);
    ULONGLONG t0_loop = GetTickCount64();
    for (int f = 0; f < 6; f++) {
        idx = acq_one(&c0, 0, &ar);
        if (ar != VK_SUCCESS && ar != VK_SUBOPTIMAL_KHR) idx = acq_one(&c0, 5000000000ull, &ar);
        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &c0.sc, &idx, NULL };
        VkResult pr = QueuePresentKHR(g_queue, &pi);
        CHECK(pr == VK_SUCCESS, "H13G-6e 0x0 present %d failed: r=%d", f, pr);
    }
    ULONGLONG dt_loop = GetTickCount64() - t0_loop;
    CHECK(dt_loop < 40, "H13G-6e 0x0 resize loop slept in wsi_unseen_pace: dt=%llu ms", (unsigned long long)dt_loop);
    if (GetSwapchainStatusKHR) {
        ULONGLONG t0 = GetTickCount64();
        VkResult sr = GetSwapchainStatusKHR(g_dev, c0.sc);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(sr == VK_SUCCESS && dt < 15, "H13G-6e 0x0 vkGetSwapchainStatusKHR blocked: r=%d dt=%llu ms", sr, (unsigned long long)dt);
    }
    sc_fini(&c0);
}

/* =========================================================================
 * H13G-12: local_queue_present_timed handles valid & invalid pTimingInfos
 * ========================================================================= */
static void test_h13g12_present_timing(void *bad_page)
{
    D(QueuePresentKHR);
    struct sc_ctx c;
    sc_init(&c, WS_POPUP | WS_VISIBLE, 0, 128, 128);
    VkResult ar = VK_SUCCESS;
    uint32_t idx = acq_one(&c, 5000000000ull, &ar);
    CHECK(ar == VK_SUCCESS || ar == VK_SUBOPTIMAL_KHR, "H13G-12 acquire: %d", ar);

    /* Unreadable pTimingInfos must fail cleanly with VK_ERROR_OUT_OF_HOST_MEMORY */
    VkPresentTimingsInfoEXT pti_bad = { VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT, NULL, 1, (const VkPresentTimingInfoEXT *)bad_page };
    VkPresentInfoKHR pi_bad = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, &pti_bad, 0, NULL, 1, &c.sc, &idx, NULL };
    VkResult pr_bad = QueuePresentKHR(g_queue, &pi_bad);
    CHECK(pr_bad == VK_ERROR_OUT_OF_HOST_MEMORY, "H13G-12 bad pTimingInfos expected OOHM, got %d", pr_bad);

    /* Unreadable pti node itself in pNext */
    VkPresentInfoKHR pi_bad2 = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, bad_page, 0, NULL, 1, &c.sc, &idx, NULL };
    CHECK(QueuePresentKHR(g_queue, &pi_bad2) == VK_ERROR_OUT_OF_HOST_MEMORY, "H13G-12 bad pNext expected OOHM");

    /* Normal present after rejected timed present still succeeds */
    VkPresentInfoKHR pi_ok = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &c.sc, &idx, NULL };
    CHECK(QueuePresentKHR(g_queue, &pi_ok) == VK_SUCCESS, "H13G-12 normal present failed");
    sc_fini(&c);
}

/* =========================================================================
 * H13G-1 & H13G-7 (plus H13G-5 wsi_in_present guard count):
 *   Deterministic TITANIA_TEST_HOOKS=1 verification via TitaniaXpTest(10, 11)
 * ========================================================================= */
static void test_h13g1_and_h13g7_hooks(void *bad_page)
{
    HMODULE u32 = LoadLibraryW(L"user32.dll");
    xp_test_fn xp = u32 ? (xp_test_fn)(void *)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(xp != NULL, "TitaniaXpTest not exported (need TITANIA_TEST_HOOKS=1)");
    if (!xp) return;

    /* H13G-1: create a disposable real VkDevice on g_pd and verify multi-ICD vkDestroyDevice
     * runs remote_device_destroyed BEFORE dev_dispatch_forget */
    I(CreateDevice);
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, g_qf, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
    VkDevice disp_dev = VK_NULL_HANDLE;
    VK_OK(CreateDevice(g_pd, &dci, NULL, &disp_dev));
    if (disp_dev) {
        int r10 = xp((HWND)(uintptr_t)disp_dev, 10);
        CHECK(r10 == 1, "H13G-1 multi-ICD vkDestroyDevice dispatch order check failed: %d (want 1)", r10);
    }

    /* H13G-7: probe/snapshot guest inputs & outputs outside rswap_ref across all remote swapchain
     * entrypoints + slice_present_chain + mixed remote/local drop_rs before local_queue_present */
    int r11 = xp((HWND)(uintptr_t)bad_page, 11);
    CHECK(r11 == 0x7FF, "H13G-7 rswap_ref bad-pointer/FD/mixed-drop/retire check failed: 0x%x (want 0x7FF)", r11);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!init_vk()) {
        printf("H13_W1A_VULKAN SKIP\n");
        return 0;
    }
    void *bad_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad_page != NULL, "VirtualAlloc(PAGE_NOACCESS) failed");
    if (bad_page) {
        test_h13g5_gamma();
        test_h13g6_unseen_pace();
        test_h13g12_present_timing(bad_page);
        test_h13g1_and_h13g7_hooks(bad_page);
        VirtualFree(bad_page, 0, MEM_RELEASE);
    }

    D(DeviceWaitIdle); D(DestroyBuffer); D(FreeMemory); D(DestroyFence); D(DestroyCommandPool); D(DestroyDevice);
    I(DestroyInstance);
    DeviceWaitIdle(g_dev);
    DestroyBuffer(g_dev, g_buf, NULL);
    FreeMemory(g_dev, g_mem, NULL);
    DestroyFence(g_dev, g_fence, NULL);
    DestroyCommandPool(g_dev, g_pool, NULL);
    DestroyDevice(g_dev, NULL);
    DestroyInstance(g_inst, NULL);

    printf(g_fails ? "TEST_H13_W1A_VULKAN_1440 FAIL (%d)\n" : "TEST_H13_W1A_VULKAN_1440 OK\n", g_fails);
    return g_fails != 0;
}
