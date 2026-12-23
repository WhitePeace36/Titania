/* What GDI paints into a window whose swapchain is gone is visible (bug GP-1: the last frame stayed above it for good:
 * launchers, error boxes). The last frame stays until then: a program that makes its next swapchain at once shows no gap.
 *   test_covered_paint_1440.exe DIR   says "MARK name" after each case and waits for the file DIR/name (a picture was taken) */
#include <stdio.h>
#include <string.h>
#include "vk_common.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define VK(x) do { VkResult r_ = (x); if (r_ != VK_SUCCESS && r_ != VK_SUBOPTIMAL_KHR) { printf("FAIL line %d: %s: %d\n", __LINE__, #x, r_); fails++; } } while (0)
static const char *shot_dir;
static HWND win;

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) { ValidateRect(h, NULL); return 0; }   /* only paint() draws */
    return DefWindowProcW(h, m, w, l);
}
static void pump(int ms)
{
    MSG msg;
    DWORD t = GetTickCount();
    do {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (ms) Sleep(5);
    } while (GetTickCount() - t < (DWORD)ms);
}
static void paint(COLORREF c)
{
    HDC dc = GetDC(win);
    RECT r;
    GetClientRect(win, &r);
    HBRUSH b = CreateSolidBrush(c);
    FillRect(dc, &r, b);
    DeleteObject(b);
    ReleaseDC(win, dc);
}
static void mark(const char *name)
{
    pump(150);
    printf("MARK %s\n", name);
    char path[600];
    snprintf(path, sizeof path, "%s/%s", shot_dir, name);
    for (int i = 0; i < 600 && GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES; i++) pump(50);
}

static VkInstance inst; static VkPhysicalDevice pd; static VkDevice dev; static VkQueue queue; static uint32_t qi;
static VkCommandBuffer cb; static VkFence fence; static VkSurfaceKHR surface; static VkSwapchainKHR chain;
#define I(f) PFN_vk##f f = (PFN_vk##f)gipa(inst, "vk" #f)
#define D(f) PFN_vk##f f = (PFN_vk##f)GetDeviceProcAddr_(dev, "vk" #f)
static PFN_vkGetDeviceProcAddr GetDeviceProcAddr_;

static void new_surface(void)
{
    I(CreateWin32SurfaceKHR);
    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), win };
    VK(CreateWin32SurfaceKHR(inst, &sci, NULL, &surface));
}
static int device(void)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    const char *ie[2] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "covered", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, ie };
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) return 0;
    new_surface();
    I(EnumeratePhysicalDevices); I(GetPhysicalDeviceQueueFamilyProperties); I(GetPhysicalDeviceSurfaceSupportKHR); I(CreateDevice);
    GetDeviceProcAddr_ = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");
    VkPhysicalDevice pds[8]; uint32_t n = 8;
    EnumeratePhysicalDevices(inst, &n, pds);
    for (uint32_t i = 0; i < n && !pd; i++) {
        VkQueueFamilyProperties qf[8]; uint32_t nq = 8;
        GetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, qf);
        for (uint32_t k = 0; k < nq && !pd; k++) {
            VkBool32 sup = 0;
            GetPhysicalDeviceSurfaceSupportKHR(pds[i], k, surface, &sup);
            if (sup && (qf[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { pd = pds[i]; qi = k; }
        }
    }
    if (!pd) return 0;
    float prio = 1;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qi, 1, &prio };
    const char *de[1] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, de, NULL };
    if (CreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) return 0;
    D(GetDeviceQueue); D(CreateCommandPool); D(AllocateCommandBuffers); D(CreateFence);
    GetDeviceQueue(dev, qi, 0, &queue);
    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, qi };
    VkCommandPool pool = VK_NULL_HANDLE;
    VK(CreateCommandPool(dev, &pci, NULL, &pool));
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    VK(AllocateCommandBuffers(dev, &cai, &cb));
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VK(CreateFence(dev, &fci, NULL, &fence));
    return 1;
}
/* a swapchain of the client area's size */
static void new_chain(void)
{
    I(GetPhysicalDeviceSurfaceCapabilitiesKHR); D(CreateSwapchainKHR);
    VkSurfaceCapabilitiesKHR caps;
    VK(GetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surface, &caps));
    VkSwapchainCreateInfoKHR ci = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, surface, 3, VK_FORMAT_B8G8R8A8_UNORM,
        VK_COLOR_SPACE_SRGB_NONLINEAR_KHR, caps.currentExtent, 1, VK_IMAGE_USAGE_TRANSFER_DST_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        caps.currentTransform, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, VK_NULL_HANDLE };
    VK(CreateSwapchainKHR(dev, &ci, NULL, &chain));
}
static void end_chain(void)
{
    I(DestroySurfaceKHR); D(DestroySwapchainKHR); D(DeviceWaitIdle);
    DeviceWaitIdle(dev);
    DestroySwapchainKHR(dev, chain, NULL); chain = VK_NULL_HANDLE;
    DestroySurfaceKHR(inst, surface, NULL); surface = VK_NULL_HANDLE;
}
/* n green frames */
static void present(int n)
{
    D(GetSwapchainImagesKHR); D(AcquireNextImageKHR); D(WaitForFences); D(ResetFences); D(BeginCommandBuffer); D(EndCommandBuffer);
    D(CmdPipelineBarrier); D(CmdClearColorImage); D(QueueSubmit); D(QueuePresentKHR);
    VkImage imgs[8]; uint32_t ni = 8, idx = 0;
    VK(GetSwapchainImagesKHR(dev, chain, &ni, imgs));
    while (n-- > 0 && !fails) {
        VK(AcquireNextImageKHR(dev, chain, 5000000000ull, VK_NULL_HANDLE, fence, &idx));
        if (fails) return;
        WaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull); ResetFences(dev, 1, &fence);
        VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
        BeginCommandBuffer(cb, &bi);
        VkImageSubresourceRange rng = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
        VkImageMemoryBarrier b = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, VK_ACCESS_TRANSFER_WRITE_BIT, VK_IMAGE_LAYOUT_UNDEFINED,
            VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, imgs[idx], rng };
        CmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b);
        VkClearColorValue c = { { 0, 1, 0, 1 } };
        CmdClearColorImage(cb, imgs[idx], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &c, 1, &rng);
        b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; b.dstAccessMask = 0;
        b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL; b.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        CmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b);
        EndCommandBuffer(cb);
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &cb, 0, NULL };
        QueueSubmit(queue, 1, &si, fence);
        WaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull); ResetFences(dev, 1, &fence);
        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &chain, &idx, NULL };
        VK(QueuePresentKHR(queue, &pi));
        pump(0);
    }
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) { printf("usage: DIR\n"); return 2; }
    shot_dir = argv[1];
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"covered" };
    RegisterClassW(&wc);
    win = CreateWindowExW(0, L"covered", L"covered", WS_POPUP | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);
    pump(100);
    paint(RGB(255, 0, 0));
    if (!device()) { printf("COVERED PAINT SKIP (no Vulkan presentation)\n"); return 0; }
    new_chain();
    present(3);
    end_chain();
    paint(RGB(128, 0, 255));
    mark("painted");                /* violet */
    new_surface(); new_chain();
    present(3);
    paint(RGB(0, 0, 255));          /* below the new swapchain: does not take it down */
    pump(50);
    end_chain();
    mark("kept");                   /* green: its last frame, nothing was painted since */
    DestroyWindow(win);
    if (!fails) printf("COVERED PAINT OK\n");
    return fails != 0;
}
