/* SetDeviceGammaRamp works on the picture of the program that sets it (GR-1; the user, 24 December 2026: "yes apply them only to
 * the game"; Windows changes the whole monitor). What is accepted and given back: Windows 11 10.0.26100, RUN16-ANSWERS.md part J
 * (p4_sweep167_win26100_x64.tsv and _x86.tsv, q1440.gamma.*).
 *   ramp           the recorded rows
 *   vk [still]     swapchain images after the present, with ramps ("still": without any, for tests/vk_watch.c)
 *   gdi            the frames of a window drawn with GDI and DirectDraw (TITANIA_TEST_HOOKS=1 and a compositor)
 *   d3d9 DIR       says "MARK name" after each case and waits for the file DIR/name (a picture was taken) */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <math.h>
#include "vk_common.h"
#include "test_hooks.h"
#include <d3d9.h>
#include <ddraw.h>
#include <GL/gl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define VK(x) do { VkResult r_ = (x); if (r_ != VK_SUCCESS) { printf("FAIL line %d: %s: %d\n", __LINE__, #x, r_); fails++; } } while (0)

static void *jb[5];
static volatile LONG armed;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || InterlockedExchange(&armed, 0) != (LONG)GetCurrentThreadId()) return EXCEPTION_CONTINUE_SEARCH;
    __builtin_longjmp(jb, 1);
}
#define RAISES(x) (__builtin_setjmp(jb) ? 1 : (armed = (LONG)GetCurrentThreadId(), (void)(x), armed = 0, 0))

static void pump(int ms)
{
    MSG msg;
    DWORD t = GetTickCount();
    do {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (ms) Sleep(5);
    } while (GetTickCount() - t < (DWORD)ms);
}
static HWND window(int x, int w, int h)
{
    static int made;
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"gamma" };
    if (!made++) RegisterClassW(&wc);
    return CreateWindowExW(0, L"gamma", L"gamma", WS_POPUP | WS_VISIBLE, x, 0, w, h, NULL, NULL, wc.hInstance, NULL);
}

/* the picture is 40 80 C8 (red, green, blue): the first ramp makes E0 20 90 of it, the second 10 F0 50; around those levels nothing changes,
 * so that a format with more bits gives the same */
enum { SHOWN = 0x4080C8, FIRST = 0xE02090, SECOND = 0x10F050 };
static WORD ramp[3 * 256];
static void identity(void) { for (int i = 0; i < 768; i++) ramp[i] = (WORD)((i & 255) * 257); }
static BOOL set_ramp(DWORD to)
{
    identity();
    if (to != SHOWN)
        for (int c = 0; c < 3; c++)
            for (int i = 0; i < 256; i++) {
                int at = SHOWN >> (16 - 8 * c) & 255;
                if (abs(i - at) < 20) ramp[c * 256 + i] = (WORD)((to >> (16 - 8 * c) & 255) * 257);
            }
    HDC dc = GetDC(NULL);
    BOOL ok = SetDeviceGammaRamp(dc, ramp);
    ReleaseDC(NULL, dc);
    return ok;
}

/* ------------------------------------------------------------------ the recorded rows */
static const char *const names[] = { "identity_257", "identity_shift_8", "gamma_1.2", "gamma_2.2", "gamma_4.4", "gamma_0.45", "all_0", "all_FFFF", "falling",
    "one_step_back", "step_at_128", "colours_differ", "all_8000", "half_plus_4000", "half", "identity_plus_100" };
static void make(int k)
{
    static const double g[] = { 1.2, 2.2, 4.4, 0.45 };
    for (int c = 0; c < 3; c++)
        for (int i = 0; i < 256; i++) {
            int v = i * 257;
            switch (k) {
            case 1: v = i << 8; break;
            case 2: case 3: case 4: case 5: v = (int)(pow(i / 255.0, 1 / g[k - 2]) * 65535 + .5); break;
            case 6: v = 0; break;
            case 7: v = 0xFFFF; break;
            case 8: v = 0xFFFF - v; break;
            case 9: if (i == 100) v = 0x5A5A; break;
            case 10: v = i < 128 ? 0 : 0xFFFF; break;
            case 11: v = c ? min(v + c * 200 * (i > 0), 0xFFFF) : v; break;
            case 12: v = 0x8000; break;
            case 13: v = v / 2 + 0x4000; break;
            case 14: v = v / 2; break;
            case 15: v = min(v + 100, 0xFFFF); break;
            }
            ramp[c * 256 + i] = (WORD)v;
        }
}
static void test_ramp(void)
{
    static WORD got[768], first[768];
    HWND w = window(0, 100, 100);
    HDC screen = GetDC(NULL), gone = CreateCompatibleDC(NULL), released = GetDC(w);
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    struct { const char *name; HDC dc; } dcs[] = { { "screen", screen }, { "CreateDC_DISPLAY", CreateDCW(L"DISPLAY", NULL, NULL, NULL) }, { "window", GetDC(w) },
        { "memory", CreateCompatibleDC(NULL) }, { "information_context", CreateICW(L"DISPLAY", NULL, NULL, NULL) }, { "emf", emf },
        { "released", released }, { "deleted", gone }, { "NULL", NULL } };
    BYTE *page = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(page + 4096, 4096, PAGE_NOACCESS, &old);
    ReleaseDC(w, released);
    DeleteDC(gone);
    CHECK(GetDeviceGammaRamp(screen, first));
    identity();
    CHECK(!memcmp(first, ramp, sizeof first));   /* q1440.gamma.screen: 1=101 128=8080 255=ffff */
    for (int d = 0; d < 9; d++) {
        const BOOL good = d < 6;
        const DWORD err = d == 8 ? 0xDEADBEEF : 0;   /* "kept" */
        for (int k = 0; k < 16; k++) {
            const BOOL want = good && (k < 6 || k > 8);
            memcpy(ramp, first, sizeof ramp);
            SetDeviceGammaRamp(screen, ramp);
            make(k);
            SetLastError(0xDEADBEEF);
            BOOL r = SetDeviceGammaRamp(dcs[d].dc, ramp);
            DWORD e = GetLastError();
            BOOL g = GetDeviceGammaRamp(screen, got);
            if (r != want || e != err || !g || memcmp(got, want ? ramp : first, sizeof got)) {
                printf("FAIL %s.%s: %d/%lu, given back %d\n", dcs[d].name, names[k], r, e, !memcmp(got, ramp, sizeof got));
                fails++;
            }
        }
        memcpy(ramp, first, sizeof ramp);
        SetDeviceGammaRamp(screen, ramp);
        SetLastError(0xDEADBEEF);
        BOOL g = GetDeviceGammaRamp(dcs[d].dc, got);
        DWORD e = GetLastError();
        if (g != good || e != err) { printf("FAIL %s: GetDeviceGammaRamp %d/%lu\n", dcs[d].name, g, e); fails++; }
        SetLastError(0);
        CHECK(!GetDeviceGammaRamp(dcs[d].dc, NULL) && GetLastError() == 87);
        SetLastError(0);
        CHECK(!SetDeviceGammaRamp(dcs[d].dc, NULL) && GetLastError() == 87);
        const int raises = d != 8;
        CHECK(RAISES(GetDeviceGammaRamp(dcs[d].dc, (void *)(page + 4096))) == raises);
        CHECK(RAISES(SetDeviceGammaRamp(dcs[d].dc, (void *)(page + 4096))) == raises);
        CHECK(RAISES(SetDeviceGammaRamp(dcs[d].dc, (void *)(page + 4096 - 768))) == raises);
    }
    DeleteEnhMetaFile(CloseEnhMetaFile(emf));
    HDC dc = GetDC(NULL);   /* q1440.gamma.stays_after_ReleaseDC */
    make(3);
    CHECK(SetDeviceGammaRamp(dc, ramp));
    ReleaseDC(NULL, dc);
    CHECK(GetDeviceGammaRamp(screen, got) && !memcmp(got, ramp, sizeof got));
    memcpy(ramp, first, sizeof ramp);
    CHECK(SetDeviceGammaRamp(screen, ramp));
}

/* ------------------------------------------------------------------ Vulkan */
static VkInstance inst; static VkPhysicalDevice pd; static VkDevice dev; static VkQueue queue; static uint32_t qi;
static VkCommandPool pool; static VkCommandBuffer cb; static VkFence fence; static VkBuffer buf; static VkDeviceMemory mem; static uint32_t *px;
static struct chain { HWND win; VkSurfaceKHR surface; VkSwapchainKHR sc; VkImage imgs[8]; uint32_t n; VkSemaphore drawn[8]; } A, B;
#define I(f) PFN_vk##f f = (PFN_vk##f)gipa(inst, "vk" #f)
#define D(f) PFN_vk##f f = (PFN_vk##f)GetDeviceProcAddr_(dev, "vk" #f)
static PFN_vkGetDeviceProcAddr GetDeviceProcAddr_;

static void surface_of(struct chain *c)
{
    I(CreateWin32SurfaceKHR);
    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), c->win };
    VK(CreateWin32SurfaceKHR(inst, &sci, NULL, &c->surface));
}
static int device(void)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    const char *ie[] = { "VK_KHR_surface", "VK_KHR_win32_surface", "VK_EXT_swapchain_colorspace" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "gamma", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 3, ie };
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS && (ici.enabledExtensionCount = 2, vkCreateInstance(&ici, NULL, &inst)) != VK_SUCCESS) return 0;
    A.win = window(0, 200, 150); B.win = window(300, 200, 150);
    pump(100);
    surface_of(&A); surface_of(&B);
    I(EnumeratePhysicalDevices); I(GetPhysicalDeviceQueueFamilyProperties); I(GetPhysicalDeviceSurfaceSupportKHR); I(CreateDevice); I(GetPhysicalDeviceMemoryProperties);
    GetDeviceProcAddr_ = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");
    VkPhysicalDevice pds[8]; uint32_t n = 8;
    EnumeratePhysicalDevices(inst, &n, pds);
    for (uint32_t i = 0; i < n && !pd; i++) {
        VkQueueFamilyProperties qf[8]; uint32_t nq = 8;
        GetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, qf);
        for (uint32_t k = 0; k < nq && !pd; k++) {
            VkBool32 sup = 0;
            GetPhysicalDeviceSurfaceSupportKHR(pds[i], k, A.surface, &sup);
            if (sup && (qf[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { pd = pds[i]; qi = k; }
        }
    }
    if (!pd) return 0;
    float prio = 1;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qi, 1, &prio };
    const char *de[1] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, de, NULL };
    if (CreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) return 0;
    D(GetDeviceQueue); D(CreateCommandPool); D(AllocateCommandBuffers); D(CreateFence); D(CreateBuffer); D(GetBufferMemoryRequirements); D(AllocateMemory);
    D(BindBufferMemory); D(MapMemory); D(CreateSemaphore);
    GetDeviceQueue(dev, qi, 0, &queue);
    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, qi };
    VK(CreateCommandPool(dev, &pci, NULL, &pool));
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    VK(AllocateCommandBuffers(dev, &cai, &cb));
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VK(CreateFence(dev, &fci, NULL, &fence));
    VkBufferCreateInfo bci = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, 256, VK_BUFFER_USAGE_TRANSFER_DST_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
    VK(CreateBuffer(dev, &bci, NULL, &buf));
    VkMemoryRequirements mr; VkPhysicalDeviceMemoryProperties mp;
    GetBufferMemoryRequirements(dev, buf, &mr); GetPhysicalDeviceMemoryProperties(pd, &mp);
    VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, mr.size, 0 };
    while (!(mr.memoryTypeBits >> mai.memoryTypeIndex & 1) || (mp.memoryTypes[mai.memoryTypeIndex].propertyFlags & 6) != 6) mai.memoryTypeIndex++;
    VK(AllocateMemory(dev, &mai, NULL, &mem)); VK(BindBufferMemory(dev, buf, mem, 0)); VK(MapMemory(dev, mem, 0, 256, 0, (void **)&px));
    VkSemaphoreCreateInfo si = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO };
    for (int i = 0; i < 8; i++) { VK(CreateSemaphore(dev, &si, NULL, &A.drawn[i])); VK(CreateSemaphore(dev, &si, NULL, &B.drawn[i])); }
    return !fails;
}
static void new_chain(struct chain *c, VkFormat fmt, VkColorSpaceKHR space)
{
    I(GetPhysicalDeviceSurfaceCapabilitiesKHR); D(CreateSwapchainKHR); D(DestroySwapchainKHR); D(GetSwapchainImagesKHR); D(DeviceWaitIdle);
    VkSurfaceCapabilitiesKHR caps;
    VkSwapchainKHR old = c->sc;
    VK(GetPhysicalDeviceSurfaceCapabilitiesKHR(pd, c->surface, &caps));
    VkSwapchainCreateInfoKHR ci = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, c->surface, max(caps.minImageCount, 3u), fmt, space, caps.currentExtent, 1,
        VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL, caps.currentTransform, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
        VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, old };
    DeviceWaitIdle(dev);
    VK(CreateSwapchainKHR(dev, &ci, NULL, &c->sc));
    if (old) DestroySwapchainKHR(dev, old, NULL);
    c->n = 8;
    VK(GetSwapchainImagesKHR(dev, c->sc, &c->n, c->imgs));
}
static uint32_t acquire(struct chain *c)
{
    D(AcquireNextImageKHR); D(WaitForFences); D(ResetFences);
    uint32_t idx = 0;
    VkResult r = AcquireNextImageKHR(dev, c->sc, 5000000000ull, VK_NULL_HANDLE, fence, &idx);
    if (r != VK_SUCCESS && r != VK_SUBOPTIMAL_KHR) { VK(r); return 0; }
    WaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull); ResetFences(dev, 1, &fence);
    return idx;
}
static void barrier(VkImage img, VkImageLayout from, VkImageLayout to)
{
    D(CmdPipelineBarrier);
    VkImageMemoryBarrier b = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, VK_ACCESS_MEMORY_WRITE_BIT, VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT, from, to,
        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, img, { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
    CmdPipelineBarrier(cb, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, NULL, 0, NULL, 1, &b);
}
static void run_cb(VkSemaphore signal)
{
    D(EndCommandBuffer); D(QueueSubmit); D(WaitForFences); D(ResetFences);
    EndCommandBuffer(cb);
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &cb, signal ? 1 : 0, &signal };
    VK(QueueSubmit(queue, 1, &si, fence));
    VK(WaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull)); ResetFences(dev, 1, &fence);
}
static float linear(int v, VkFormat fmt)   /* what is cleared to so that v is stored */
{
    double x = v / 255.0;
    return (float)(fmt == VK_FORMAT_B8G8R8A8_SRGB ? x <= 0.04045 ? x / 12.92 : pow((x + 0.055) / 1.055, 2.4) : x);
}
static const VkCommandBufferBeginInfo once = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
/* a frame of SHOWN on one or two swapchains; what the present answers; res: pResults */
static VkResult frame(struct chain *a, struct chain *b, VkFormat fmt, VkResult *res)
{
    D(BeginCommandBuffer); D(CmdClearColorImage); D(QueuePresentKHR);
    struct chain *c[2] = { a, b };
    VkSwapchainKHR scs[2]; uint32_t idx[2]; VkSemaphore sems[2];
    const uint32_t n = b ? 2 : 1;
    VkClearColorValue v = { { linear(SHOWN >> 16, fmt), linear(SHOWN >> 8 & 255, fmt), linear(SHOWN & 255, fmt), 1 } };
    VkImageSubresourceRange rng = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
    for (uint32_t i = 0; i < n; i++) {
        idx[i] = acquire(c[i]); scs[i] = c[i]->sc; sems[i] = c[i]->drawn[idx[i]];
        BeginCommandBuffer(cb, &once);
        barrier(c[i]->imgs[idx[i]], VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
        CmdClearColorImage(cb, c[i]->imgs[idx[i]], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &v, 1, &rng);
        barrier(c[i]->imgs[idx[i]], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR);
        run_cb(sems[i]);
    }
    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, n, sems, n, scs, idx, res };
    VkResult r = QueuePresentKHR(queue, &pi);
    pump(0);
    return r;
}
/* what the last present left in an image: every image was presented with the same picture before */
static DWORD left(struct chain *c, VkFormat fmt)
{
    D(BeginCommandBuffer); D(CmdCopyImageToBuffer);
    uint32_t idx = acquire(c);
    BeginCommandBuffer(cb, &once);
    barrier(c->imgs[idx], VK_IMAGE_LAYOUT_PRESENT_SRC_KHR, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
    VkBufferImageCopy r = { 0, 0, 0, { VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1 }, { 190, 140, 0 }, { 1, 1, 1 } };
    CmdCopyImageToBuffer(cb, c->imgs[idx], VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 1, &r);
    run_cb(VK_NULL_HANDLE);
    DWORD p = px[0];
    return fmt == VK_FORMAT_A2B10G10R10_UNORM_PACK32 ? (p >> 2 & 255) << 16 | (p >> 12 & 255) << 8 | (p >> 22 & 255) : p & 0xFFFFFF;
}
static int near_to(DWORD a, DWORD b) { for (int s = 0; s < 24; s += 8) if (abs((int)(a >> s & 255) - (int)(b >> s & 255)) > 1) return 0; return 1; }
/* frames until each image has had one, then a pixel (its image stays acquired: a new swapchain comes next) */
static void shows(int line, VkFormat fmt, VkColorSpaceKHR space, DWORD want, VkResult result)
{
    for (uint32_t i = 0; i < A.n * 2 && !fails; i++) { VkResult r = frame(&A, NULL, fmt, NULL); if (r != result) { printf("FAIL line %d: present %d, not %d\n", line, r, result); fails++; } }
    if (fails) return;
    DWORD p = left(&A, fmt);
    if (!near_to(p, want)) { printf("FAIL line %d: format %d space %d: %06lx, not %06lx\n", line, fmt, space, p, (DWORD)want); fails++; }
}
struct vk_kill_ctx { HWND w; HANDLE go; };
static DWORD WINAPI vk_destroy_killer(void *p)
{
    struct vk_kill_ctx *c = p;
    WaitForSingleObject(c->go, 2000);
    Sleep(10);
    DestroyWindow(c->w);
    return 0;
}
static int test_vk(int still)
{
    if (!device()) return 0;
    I(GetPhysicalDeviceSurfaceFormatsKHR);
    static VkSurfaceFormatKHR f[256]; uint32_t nf = 256;
    GetPhysicalDeviceSurfaceFormatsKHR(pd, A.surface, &nf, f);
    const VkFormat want[] = { VK_FORMAT_B8G8R8A8_UNORM, VK_FORMAT_B8G8R8A8_SRGB, VK_FORMAT_A2B10G10R10_UNORM_PACK32 };
    const VkColorSpaceKHR sdr = VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
    int other = -1, tried = 0;
    for (uint32_t i = 0; i < nf; i++) if (f[i].format == want[0] && f[i].colorSpace != sdr) other = (int)f[i].colorSpace;
    for (int k = 0; k < (still ? 1 : 3); k++) {
        uint32_t i = 0;
        while (i < nf && (f[i].format != want[k] || f[i].colorSpace != sdr)) i++;
        if (i == nf) continue;
        tried |= 1 << k;
        new_chain(&A, want[k], sdr);
        shows(__LINE__, want[k], sdr, SHOWN, VK_SUCCESS);
        if (still) { D(DestroySwapchainKHR); DestroySwapchainKHR(dev, A.sc, NULL); return 1; }
        new_chain(&A, want[k], sdr);
        CHECK(set_ramp(FIRST));   /* a swapchain from before the ramp cannot have it: the present asks for a new one */
        shows(__LINE__, want[k], sdr, SHOWN, VK_SUBOPTIMAL_KHR);
        new_chain(&A, want[k], sdr);
        shows(__LINE__, want[k], sdr, FIRST, VK_SUCCESS);
        new_chain(&A, want[k], sdr);
        for (uint32_t j = 0; j < 2 * A.n && !fails; j++) frame(&A, NULL, want[k], NULL);
        CHECK(set_ramp(SECOND));   /* the same swapchain, another ramp */
        shows(__LINE__, want[k], sdr, SECOND, VK_SUCCESS);
        new_chain(&A, want[k], sdr);
        CHECK(set_ramp(SHOWN));    /* the identity: off again */
        shows(__LINE__, want[k], sdr, SHOWN, VK_SUCCESS);
    }
    CHECK(tried & 1);
    printf("formats tried: %d, another colour space: %d\n", tried, other);
    if (other >= 0) {   /* HDR and the like are left alone */
        CHECK(set_ramp(FIRST));
        new_chain(&A, want[0], (VkColorSpaceKHR)other);
        shows(__LINE__, want[0], (VkColorSpaceKHR)other, SHOWN, VK_SUCCESS);
    }
    /* two swapchains in one present: one from before the ramp */
    VkResult res[2] = { VK_SUCCESS, VK_SUCCESS };
    set_ramp(SHOWN);
    new_chain(&B, want[0], sdr);
    set_ramp(FIRST);
    new_chain(&A, want[0], sdr);
    CHECK(frame(&A, &B, want[0], res) == VK_SUBOPTIMAL_KHR && res[0] == VK_SUCCESS && res[1] == VK_SUBOPTIMAL_KHR);
    new_chain(&B, want[0], sdr);
    for (uint32_t i = 0; i < 2 * max(A.n, B.n) && !fails; i++) CHECK(frame(&A, &B, want[0], res) == VK_SUCCESS && res[0] == VK_SUCCESS && res[1] == VK_SUCCESS);
    if (!fails) { DWORD a = left(&A, want[0]), b = left(&B, want[0]); if (!near_to(a, FIRST) || !near_to(b, FIRST)) { printf("FAIL line %d: %06lx %06lx\n", __LINE__, a, b); fails++; } }
    /* Finding 1 stress: concurrent DestroyWindow while presenting with gamma active */
    {
        struct chain C = {};
        C.win = window(0, 160, 120);
        pump(50);
        surface_of(&C);
        D(CreateSemaphore);
        VkSemaphoreCreateInfo si = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO };
        for (int i = 0; i < 8; i++) VK(CreateSemaphore(dev, &si, NULL, &C.drawn[i]));
        new_chain(&C, want[0], sdr);
        struct vk_kill_ctx ctx = { C.win, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, vk_destroy_killer, &ctx, 0, NULL);
        SetEvent(ctx.go);
        for (int i = 0; i < 30; i++) {
            D(AcquireNextImageKHR); D(WaitForFences); D(ResetFences); D(BeginCommandBuffer); D(CmdClearColorImage); D(QueuePresentKHR);
            uint32_t idx = 0;
            VkResult ar = AcquireNextImageKHR(dev, C.sc, 200000000ull, VK_NULL_HANDLE, fence, &idx);
            if (ar != VK_SUCCESS && ar != VK_SUBOPTIMAL_KHR) break;
            WaitForFences(dev, 1, &fence, VK_TRUE, 1000000000ull); ResetFences(dev, 1, &fence);
            VkClearColorValue v = { { linear(SHOWN >> 16, want[0]), linear(SHOWN >> 8 & 255, want[0]), linear(SHOWN & 255, want[0]), 1 } };
            VkImageSubresourceRange rng = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
            BeginCommandBuffer(cb, &once);
            barrier(C.imgs[idx], VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
            CmdClearColorImage(cb, C.imgs[idx], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &v, 1, &rng);
            barrier(C.imgs[idx], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR);
            run_cb(C.drawn[idx]);
            VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 1, &C.drawn[idx], 1, &C.sc, &idx, NULL };
            VkResult pr = QueuePresentKHR(queue, &pi);
            if (pr < 0) break;
        }
        WaitForSingleObject(th, 5000); CloseHandle(th); CloseHandle(ctx.go);
        D(DeviceWaitIdle); D(DestroySwapchainKHR); I(DestroySurfaceKHR);
        DeviceWaitIdle(dev);
        DestroySwapchainKHR(dev, C.sc, NULL);
        DestroySurfaceKHR(inst, C.surface, NULL);
    }
    D(DestroySwapchainKHR); D(DeviceWaitIdle);
    DeviceWaitIdle(dev);
    DestroySwapchainKHR(dev, A.sc, NULL); DestroySwapchainKHR(dev, B.sc, NULL);
    return 1;
}

/* ------------------------------------------------------------------ GDI and DirectDraw */
static DWORD seen(HWND w)   /* the pixel of the last frame the compositor got */
{
    static int (WINAPI *frames)(HWND, int, int, DWORD *, RECT *, int);
    if (!frames) frames = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFrames");
    DWORD p[64];
    pump(150);
    int n = frames ? frames(w, 50, 50, p, NULL, 64) : -1;
    return n > 0 ? p[min(n, 64) - 1] : 0xFF000000u | n;
}
static void gdi_paint(HWND w, DWORD c)
{
    HDC dc = GetDC(w);
    RECT r = { 0, 0, 200, 150 };
    HBRUSH b = CreateSolidBrush(RGB(c >> 16, c >> 8 & 255, c & 255));
    FillRect(dc, &r, b);
    DeleteObject(b);
    ReleaseDC(w, dc);
}
#define SEES(w, c) do { DWORD p_ = seen(w); if (p_ != (DWORD)(c)) { printf("FAIL line %d: frame %06lx, not %06lx\n", __LINE__, p_, (DWORD)(c)); fails++; } } while (0)
static void test_gdi(void)
{
    HWND w = window(0, 200, 150);
    pump(200);
    if ((int)seen(w) == -1) { CHECK(!test_hooks_on()); printf("no frame hook\n"); return; }
    gdi_paint(w, SHOWN); SEES(w, SHOWN);
    CHECK(set_ramp(FIRST)); SEES(w, FIRST);       /* nothing is painted: the ramp alone changes the picture */
    HDC dc = GetDC(w);
    CHECK(GetPixel(dc, 50, 50) == RGB(SHOWN >> 16, SHOWN >> 8 & 255, SHOWN & 255));   /* the program reads what it drew */
    SetPixel(dc, 0, 0, RGB(1, 2, 3));             /* a small change beside: the rest stays in the ramp */
    ReleaseDC(w, dc);
    SEES(w, FIRST);
    gdi_paint(w, 0); gdi_paint(w, SHOWN); SEES(w, FIRST);
    CHECK(set_ramp(SECOND)); SEES(w, SECOND);
    HWND l = CreateWindowExW(WS_EX_LAYERED, L"gamma", L"layered", WS_POPUP | WS_VISIBLE, 300, 0, 100, 100, NULL, NULL, NULL, NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 100, -100, 1, 32 } };
    DWORD *bits;
    HDC m = CreateCompatibleDC(NULL);
    SelectObject(m, CreateDIBSection(m, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0));
    for (int i = 0; i < 10000; i++) bits[i] = 0x80204064;   /* half of SHOWN: the colour goes through the ramp, not its half */
    SIZE sz = { 100, 100 }; POINT at = { 0, 0 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    CHECK(UpdateLayeredWindow(l, NULL, NULL, &sz, m, &at, 0, &bf, ULW_ALPHA));
    seen(l);
    CHECK(UpdateLayeredWindow(l, NULL, NULL, &sz, m, &at, 0, &bf, ULW_ALPHA));
    SEES(l, 0x087828);
    CHECK(set_ramp(SHOWN)); SEES(w, SHOWN); SEES(l, 0x204064);

    HRESULT (WINAPI *create)(GUID *, void **, REFIID, IUnknown *) = (void *)GetProcAddress(LoadLibraryW(L"ddraw.dll"), "DirectDrawCreateEx");
    IDirectDraw7 *dd = NULL; IDirectDrawSurface7 *s = NULL;
    HWND d = window(500, 200, 150);
    CHECK(create && create(NULL, (void **)&dd, &IID_IDirectDraw7, NULL) == DD_OK);
    if (!dd) return;
    CHECK(IDirectDraw7_SetCooperativeLevel(dd, d, DDSCL_NORMAL) == DD_OK);
    DDSURFACEDESC2 sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    CHECK(IDirectDraw7_CreateSurface(dd, &sd, &s, NULL) == DD_OK);
    DDBLTFX fx = { sizeof fx };
    fx.dwFillColor = SHOWN;
    RECT r;
    GetWindowRect(d, &r);
    seen(d);
    CHECK(s && IDirectDrawSurface7_Blt(s, &r, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx) == DD_OK);
    SEES(d, SHOWN);
    CHECK(set_ramp(FIRST)); SEES(d, FIRST);
    CHECK(s && IDirectDrawSurface7_Blt(s, &r, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx) == DD_OK);
    SEES(d, FIRST);
}

/* ------------------------------------------------------------------ screenshots */
static const char *dir;
static void (*draw)(void);
static void mark(const char *name)   /* frames go on until the picture was taken */
{
    char path[600];
    for (int i = 0; i < 15; i++) { draw(); pump(10); }
    printf("MARK %s\n", name);
    snprintf(path, sizeof path, "%s/%s", dir, name);
    for (int i = 0; i < 1000 && GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES; i++) { draw(); pump(20); }
}
static void marks(void)
{
    mark("before");
    CHECK(set_ramp(FIRST)); mark("first");
    CHECK(set_ramp(SECOND)); mark("second");
    CHECK(set_ramp(SHOWN)); mark("after");
}
static IDirect3DDevice9 *d9;
static void draw_d3d9(void)
{
    IDirect3DDevice9_Clear(d9, 0, NULL, D3DCLEAR_TARGET, D3DCOLOR_XRGB(SHOWN >> 16, SHOWN >> 8 & 255, SHOWN & 255), 1, 0);
    IDirect3DDevice9_Present(d9, NULL, NULL, NULL, NULL);
}
static int test_d3d9(void)
{
    IDirect3D9 *(WINAPI *create)(UINT) = (void *)GetProcAddress(LoadLibraryW(L"d3d9.dll"), "Direct3DCreate9");
    IDirect3D9 *d = create ? create(D3D_SDK_VERSION) : NULL;
    HWND w = window(0, 400, 300);
    D3DPRESENT_PARAMETERS pp = { 400, 300, D3DFMT_X8R8G8B8, 1, D3DMULTISAMPLE_NONE, 0, D3DSWAPEFFECT_DISCARD, w, TRUE };
    if (!d || IDirect3D9_CreateDevice(d, 0, D3DDEVTYPE_HAL, w, D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &d9) != D3D_OK) return 0;
    draw = draw_d3d9;
    marks();
    return 1;
}
static HDC gl_dc;
static void draw_gl(void)
{
    glClear(GL_COLOR_BUFFER_BIT);
    SwapBuffers(gl_dc);
}
static int test_gl(void)
{
    HWND w = window(0, 400, 300);
    gl_dc = GetDC(w);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32, .cDepthBits = 24 };
    int fmt = ChoosePixelFormat(gl_dc, &pfd);
    if (!fmt || !SetPixelFormat(gl_dc, fmt, &pfd)) return 0;
    HGLRC rc = wglCreateContext(gl_dc);
    if (!rc || !wglMakeCurrent(gl_dc, rc)) return 0;
    /* set guest GL state and verify the gamma pass leaves it untouched */
    glEnable(GL_SCISSOR_TEST);
    glScissor(0, 0, 400, 300);
    glEnable(GL_BLEND);
    glClearColor((SHOWN >> 16) / 255.0f, (SHOWN >> 8 & 255) / 255.0f, (SHOWN & 255) / 255.0f, 1.0f);
    draw = draw_gl;
    marks();
    CHECK(wglGetCurrentContext() == rc && wglGetCurrentDC() == gl_dc);
    CHECK(glIsEnabled(GL_SCISSOR_TEST) && glIsEnabled(GL_BLEND) && glGetError() == GL_NO_ERROR);
    GLint sc[4] = {}; glGetIntegerv(GL_SCISSOR_BOX, sc);
    CHECK(sc[0] == 0 && sc[1] == 0 && sc[2] == 400 && sc[3] == 300);
    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc);
    ReleaseDC(w, gl_dc);
    DestroyWindow(w);
    /* Finding 2: single-buffered GL window with gamma on must preserve un-ramped guest pixels across glFlush() */
    HWND sw = window(0, 160, 120);
    HDC sdc = GetDC(sw);
    PIXELFORMATDESCRIPTOR spfd = { sizeof spfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL, PFD_TYPE_RGBA, 32 };
    int sfmt = ChoosePixelFormat(sdc, &spfd);
    CHECK(sfmt && SetPixelFormat(sdc, sfmt, &spfd));
    HGLRC src = wglCreateContext(sdc);
    CHECK(src && wglMakeCurrent(sdc, src));
    if (src) {
        glClearColor((SHOWN >> 16) / 255.0f, (SHOWN >> 8 & 255) / 255.0f, (SHOWN & 255) / 255.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        glFlush();
        pump(50);
        CHECK(set_ramp(FIRST));
        glFlush(); glFinish();
        glFlush(); glFinish();
        unsigned char px[4] = {};
        glReadPixels(50, 50, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
        DWORD got = (DWORD)px[0] << 16 | (DWORD)px[1] << 8 | (DWORD)px[2];
        if (!near_to(got, SHOWN)) { printf("FAIL single-buf glReadPixels %06lx, not %06lx\n", got, (DWORD)SHOWN); fails++; }
        CHECK(set_ramp(SHOWN));
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(src);
    }
    ReleaseDC(sw, sdc);
    DestroyWindow(sw);
    return 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "ramp";
    setvbuf(stdout, NULL, _IONBF, 0);
    AddVectoredExceptionHandler(1, veh);
    dir = argc > 2 ? argv[2] : "";
    int ran = 1;
    if (!strcmp(mode, "ramp")) test_ramp();
    else if (!strcmp(mode, "vk")) ran = test_vk(!strcmp(dir, "still"));
    else if (!strcmp(mode, "gdi")) test_gdi();
    else if (!strcmp(mode, "d3d9")) ran = test_d3d9();
    else if (!strcmp(mode, "gl")) ran = test_gl();
    else ran = 0, fails++;
    if (!ran && !fails) { printf("GAMMA SKIP\n"); return 0; }
    printf(fails ? "GAMMA FAILED: %d\n" : "GAMMA OK\n", fails);
    return fails != 0;
}
