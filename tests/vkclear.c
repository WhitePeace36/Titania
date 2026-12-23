/* Win32 window + VK_KHR_win32_surface swapchain: clears to a changing color and presents.
 * This is the same path DXVK/VKD3D-Proton take (minus the shader compiler). */
#include <stdio.h>
#include <string.h>
#include "vk_common.h"
#include "test_hooks.h"

static int running = 1, paint_fill;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT && paint_fill) {   /* "rehide": GDI frames of the owner next to the other process's */
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        HBRUSH b = CreateSolidBrush(RGB(paint_fill & 255, 40, 90)); FillRect(dc, &ps.rcPaint, b); DeleteObject(b);
        EndPaint(h, &ps); paint_fill++;
        return 0;
    }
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
 *   local     the owner presents into the window itself (a swapchain of its own, one frame): its
 *             WSI owns the content surface and its explicit-sync object, so the other process is
 *             not offered explicit sync and its frames come back uncommitted, a frame's time
 *             later, without costing the owner its compositor connection; once the owner's
 *             swapchain and surface are gone, frames with explicit sync again
 *             (each after the 100 ms a frame is held, not at once)
 *   appear    the owner starts presenting itself while the other process's swapchain runs: with
 *             explicit sync that swapchain reports VK_SUBOPTIMAL_KHR, and the new one works
 *   leave     the owner stops presenting itself while the other process's swapchain runs: where it
 *             was not offered explicit sync because of that, it reports VK_SUBOPTIMAL_KHR and the
 *             new swapchain is explicitly synchronised; without explicit sync it stays VK_SUCCESS
 *   lastframe the presenter shows three frames and then nothing more (a static page) while the
 *             owner presents itself: the last one is kept and shown when the owner stops
 *   ahead     the presenter acquires a second image before it presents the first, on a swapchain of
 *             three, while the owner has a surface of its own on the window that never commits
 *             (one image on screen, the newest frame kept by the owner): no acquire waits for good
 *   probe     the owner makes and destroys a surface on the window at once, several times (a
 *             capability query): the running swapchain never reports VK_SUBOPTIMAL_KHR
 *   rehide    (with TITANIA_COMMIT_PACING) the owner paints GDI frames and hides and shows the
 *             window under the presenter: a hide with a paced frame still queued gives the window
 *             a new toplevel wl_surface; the content subsurface with its explicit-sync object and
 *             feedback moves along, and the other process's frames are shown again after each show
 *   flood     the presenter stops acquiring while the compositor's list of formats keeps changing
 *             and its socket fills up: the owner does not block, a second swapchain on the window is
 *             made and presents, and the idle one goes on afterwards
 *   fullscreen  the window goes fullscreen under the presenter and the compositor offers scan-out
 *             modifiers the swapchain's is not among (the test hook: every pair but its modifier):
 *             the swapchain reports VK_SUBOPTIMAL_KHR, and a new one does not
 *   samechoice  the compositor's list changes in ways a new swapchain would gain nothing from (its
 *             order; fullscreen with the swapchain's modifier among the scan-out ones; back):
 *             the list is sent again, the swapchain never reports VK_SUBOPTIMAL_KHR
 *   fallback  the driver refuses the images: with every modifier (VK_ERROR_OUT_OF_DEVICE_MEMORY), and
 *             with the scan-out ones only (the swapchain is made with the others)
 *   pfence    VK_EXT_swapchain_maintenance1 present fences: none is signalled before its frame's
 *             GPU work is done
 *   mixed     one vkQueuePresentKHR for the other process's window and a window of the presenter's
 *             own, with a VkPresentIdKHR: the own swapchain must get its id (vkWaitForPresentKHR)
 *   mixed2    the same with the own swapchain first, present fences and present modes per swapchain
 *   lost      the window is destroyed while the presenter runs: it must see VK_ERROR_SURFACE_LOST_KHR
 *   kill      the owning process dies instead
 *   reparent  the presenter's own Vulkan window re-parented into the window: stays unmapped (review 107 R-L4) */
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
static void pump(int ms)
{
    DWORD end = GetTickCount() + (DWORD)ms;
    MSG m;
    while ((int)(end - GetTickCount()) > 0) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); }
}
static DWORD wait_child(HANDLE child)
{
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &child, FALSE, 30000, QS_ALLINPUT);
        if (w != WAIT_OBJECT_0 + 1) break;
        MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    DWORD code = 99; GetExitCodeProcess(child, &code);
    return code;
}
/* The owner presents into its window itself: a surface, a swapchain and one frame. The WSI's
 * (Mesa's) swapchain is what makes the content surface's explicit-sync object. */
struct owner_vk { VkInstance inst; VkDevice dev; VkSurfaceKHR surf; VkSwapchainKHR chain; };
static int owner_present(HWND hwnd, struct owner_vk *o, int frame)   /* frame 0: only the surface, nothing is ever committed */
{
    o->dev = VK_NULL_HANDLE; o->chain = VK_NULL_HANDLE;
    LOAD(NULL, vkCreateInstance);
    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkclear", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, iexts };
    CHECK(vkCreateInstance(&ici, NULL, &o->inst));
    VkInstance inst = o->inst;
    LOAD(inst, vkCreateWin32SurfaceKHR); LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceSurfaceSupportKHR); LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilitiesKHR); LOAD(inst, vkGetPhysicalDeviceSurfaceFormatsKHR);
    LOAD(inst, vkCreateDevice); LOAD(inst, vkGetDeviceProcAddr);
    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), hwnd };
    CHECK(vkCreateWin32SurfaceKHR(inst, &sci, NULL, &o->surf));
    if (!frame) return 0;
    uint32_t n = 8, qi = 0; VkPhysicalDevice pds[8], pd = VK_NULL_HANDLE; vkEnumeratePhysicalDevices(inst, &n, pds);
    for (uint32_t d = 0; d < n && !pd; d++) {
        uint32_t nq = 8; VkQueueFamilyProperties qf[8]; vkGetPhysicalDeviceQueueFamilyProperties(pds[d], &nq, qf);
        for (qi = 0; qi < nq; qi++) {
            VkBool32 sup = 0; vkGetPhysicalDeviceSurfaceSupportKHR(pds[d], qi, o->surf, &sup);
            if (sup && (qf[qi].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { pd = pds[d]; break; }
        }
    }
    if (!pd) { printf("owner: no device can present to its window\n"); return 1; }
    float prio = 1;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qi, 1, &prio };
    const char *dexts[] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, dexts, NULL };
    CHECK(vkCreateDevice(pd, &dci, NULL, &o->dev));
#define OLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(o->dev, #f)
    OLOAD(vkGetDeviceQueue); OLOAD(vkCreateSwapchainKHR); OLOAD(vkGetSwapchainImagesKHR); OLOAD(vkAcquireNextImageKHR); OLOAD(vkQueuePresentKHR);
    OLOAD(vkCreateCommandPool); OLOAD(vkAllocateCommandBuffers); OLOAD(vkBeginCommandBuffer); OLOAD(vkEndCommandBuffer); OLOAD(vkCmdPipelineBarrier);
    OLOAD(vkQueueSubmit); OLOAD(vkCreateSemaphore); OLOAD(vkDeviceWaitIdle);
    VkQueue q; vkGetDeviceQueue(o->dev, qi, 0, &q);
    VkSurfaceCapabilitiesKHR caps; vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, o->surf, &caps);
    uint32_t nf = 16; VkSurfaceFormatKHR fmts[16]; vkGetPhysicalDeviceSurfaceFormatsKHR(pd, o->surf, &nf, fmts);
    VkSwapchainCreateInfoKHR sw = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, o->surf, caps.minImageCount + 1, fmts[0].format, fmts[0].colorSpace,
        caps.currentExtent, 1, VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        caps.currentTransform, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, VK_NULL_HANDLE };
    if (caps.maxImageCount && sw.minImageCount > caps.maxImageCount) sw.minImageCount = caps.maxImageCount;
    /* VKCLEAR_OWNER_IMMEDIATE=1: the owner's swapchain is IMMEDIATE, so Mesa's WSI puts its
     * wp_tearing_control_v1 on the window's content surface (bug 266: with TITANIA_ALLOW_TEARING the
     * other process's frames on it added Titania's own, tearing_control_exists) */
    if (getenv("VKCLEAR_OWNER_IMMEDIATE")) {
        LOAD(inst, vkGetPhysicalDeviceSurfacePresentModesKHR);
        uint32_t nm = 8; VkPresentModeKHR modes[8]; vkGetPhysicalDeviceSurfacePresentModesKHR(pd, o->surf, &nm, modes);
        for (uint32_t i = 0; i < nm; i++) if (modes[i] == VK_PRESENT_MODE_IMMEDIATE_KHR) sw.presentMode = modes[i];
        printf("owner: present mode %d\n", sw.presentMode);
    }
    CHECK(vkCreateSwapchainKHR(o->dev, &sw, NULL, &o->chain));
    uint32_t ni = 8; VkImage imgs[8]; vkGetSwapchainImagesKHR(o->dev, o->chain, &ni, imgs);
    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, 0, qi };
    VkCommandPool pool; CHECK(vkCreateCommandPool(o->dev, &pci, NULL, &pool));
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    VkCommandBuffer cmd; CHECK(vkAllocateCommandBuffers(o->dev, &cai, &cmd));
    VkSemaphoreCreateInfo semi = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
    VkSemaphore acq, done; vkCreateSemaphore(o->dev, &semi, NULL, &acq); vkCreateSemaphore(o->dev, &semi, NULL, &done);
    uint32_t idx = 0; CHECK(vkAcquireNextImageKHR(o->dev, o->chain, 5000000000ull, acq, VK_NULL_HANDLE, &idx));
    VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
    vkBeginCommandBuffer(cmd, &bi);
    VkImageSubresourceRange range = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
    VkImageMemoryBarrier b = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, 0, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, imgs[idx], range };
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b);
    vkEndCommandBuffer(cmd);
    VkPipelineStageFlags ws = VK_PIPELINE_STAGE_TRANSFER_BIT;
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 1, &acq, &ws, 1, &cmd, 1, &done };
    CHECK(vkQueueSubmit(q, 1, &si, VK_NULL_HANDLE));
    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 1, &done, 1, &o->chain, &idx, NULL };
    CHECK(vkQueuePresentKHR(q, &pi));
    vkDeviceWaitIdle(o->dev);
    printf("the owner presented a frame into its window itself (%u images)\n", ni); fflush(stdout);
    return 0;
}
static void owner_done(struct owner_vk *o)
{
    LOAD(o->inst, vkGetDeviceProcAddr); LOAD(o->inst, vkDestroySurfaceKHR);
    if (o->dev) {
        OLOAD(vkDestroySwapchainKHR); OLOAD(vkDeviceWaitIdle);
        vkDeviceWaitIdle(o->dev);
        vkDestroySwapchainKHR(o->dev, o->chain, NULL);
    }
    vkDestroySurfaceKHR(o->inst, o->surf, NULL);
}
static int remote_parent(int frames, HWND hwnd, const char *mode)
{
    DWORD code;
    int WINAPI (*hook)(int, const void *, UINT, const void *, UINT, const void *, UINT, void *, int) =
        (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaDmabufTest");
    unsigned long long info[9] = { 0 };   /* see tt_xp_owner_info */
    char evname[64]; sprintf(evname, "vkclear-resume-%p", (void *)hwnd);
    if (!strcmp(mode, "embedidle")) {
        /* review 104b M3: a presenter on an embedded child that shows three frames and then nothing (a page
         * that only draws on damage): hiding and showing its parent brings its last frame back (it stayed
         * blank: the frame went back at the hide and nothing asked for another) */
        HWND panel = CreateWindowExW(0, L"STATIC", NULL, WS_CHILD | WS_VISIBLE, 50, 40, 400, 300, hwnd, NULL, NULL, NULL);
        long long (WINAPI *xt)(HWND, int, int, unsigned long long *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaXembedTest");
        char ev2[64]; sprintf(ev2, "vkclear-resume-%p", (void *)panel);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev2), child = NULL;
        unsigned long long out[4] = { 0 };
        code = xt ? remote_child(23, panel, "embedidle", 500, &child) : 1;
        for (int i = 0; i < 200 && !code; i++) { pump(50); xt(hwnd, 0, 0, out); if (out[2] >= 3) break; }
        pump(300);
        long long before = xt ? xt(hwnd, -4, 0, out) : 0;
        /* VKCLEAR_EMBED_SHOT: the runner takes a compositor screenshot at each "SHOT" line (review 104b R1:
         * the kept frame must really be on screen again, not only committed) */
        const char *shot = getenv("VKCLEAR_EMBED_SHOT");
        if (shot) { printf("SHOT visible\n"); fflush(stdout); pump(1500); }
        if (!code && xt) for (int round = 0; round < 3; round++) {
            ShowWindow(panel, SW_HIDE); pump(300);
            if (shot && round == 2) { printf("SHOT hidden\n"); fflush(stdout); pump(1500); }
            ShowWindow(panel, SW_SHOW); pump(300);
        }
        if (shot) { printf("SHOT reshown\n"); fflush(stdout); pump(1500); }
        long long after = xt ? xt(hwnd, -4, 0, out) : 0;
        if (xt) xt(hwnd, 0, 0, out);
        printf("embedidle: %llu frames committed, the last one shown again after %lld of 3 shows\n", out[2], after - before);
        if (!code && (out[2] < 3 || after - before != 3)) { printf("VKCLEAR REMOTE FAIL (the idle presenter's last frame did not come back after a hide)\n"); code = 1; }
        SetEvent(ev);
        if (child) { DWORD c2 = wait_child(child); if (!code) code = c2; }
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "nested")) {
        /* topic 107: the presenter's window is a child of a window of a second process (GDI), embedded in a
         * child window of ours (the GPU process under a browser's window in its host): its frames go to a
         * subsurface of our toplevel too, above the second process's */
        HWND panel = CreateWindowExW(0, L"STATIC", NULL, WS_CHILD | WS_VISIBLE, 50, 40, 400, 300, hwnd, NULL, NULL, NULL);
        long long (WINAPI *xt)(HWND, int, int, unsigned long long *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaXembedTest");
        HANDLE child = NULL;
        code = remote_child(frames, panel, "nested", 300, &child);
        unsigned long long out[4] = { 0 }, best[4] = { 0 };
        for (int i = 0; i < 400 && !code && xt && WaitForSingleObject(child, 0) != WAIT_OBJECT_0; i++) {
            pump(50); xt(hwnd, 0, 0, out);
            if (out[2] > best[2]) memcpy(best, out, sizeof out);
        }
        if (!code) code = wait_child(child);
        printf("nested: %llu child windows embedded, %llu dmabuf frames committed there while it ran\n", best[0], best[2]);
        if (!code && (!xt || best[0] != 2 || best[2] < 10)) { printf("VKCLEAR REMOTE FAIL (no frames on the nested child's subsurface)\n"); code = 1; }
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "embed")) {
        /* the presenter's window is a child it creates in a child window of ours (another process's
         * child, as a browser's in its host): its frames go to a subsurface of our toplevel */
        HWND panel = CreateWindowExW(0, L"STATIC", NULL, WS_CHILD | WS_VISIBLE, 50, 40, 400, 300, hwnd, NULL, NULL, NULL);
        long long (WINAPI *xt)(HWND, int, int, unsigned long long *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaXembedTest");
        HANDLE child = NULL;
        code = remote_child(frames, panel, "embed", 300, &child);
        unsigned long long out[4] = { 0 };
        while (!code && xt && !(out[0] == 1 && out[2] >= 10) && WaitForSingleObject(child, 0) != WAIT_OBJECT_0) { pump(20); xt(hwnd, 0, 0, out); }
        if (!code) code = wait_child(child);
        printf("embed: %llu child windows embedded, %llu dmabuf frames committed there while it ran\n", out[0], out[2]);
        if (!code && (!xt || out[0] != 1 || out[2] < 10)) { printf("VKCLEAR REMOTE FAIL (no frames on the embedded child's subsurface)\n"); code = 1; }
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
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
    if (!strcmp(mode, "samechoice")) {
        if (!hook) { printf("VKCLEAR REMOTE FAIL (no TitaniaDmabufTest: TITANIA_TEST_HOOKS=1?)\n"); return 1; }
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, mode, 1000, &child);
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        RECT wr; GetWindowRect(hwnd, &wr);
        hook(2, NULL, 4, NULL, 0, NULL, 0, NULL, 0);   /* the same pairs in another order */
        pump(700);
        hook(2, NULL, 5, NULL, 0, NULL, 0, NULL, 0);   /* fullscreen: every pair is scan-out, the swapchain's too */
        SetWindowLongW(hwnd, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        SetWindowPos(hwnd, NULL, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), SWP_NOZORDER | SWP_FRAMECHANGED);
        pump(900);
        SetWindowLongW(hwnd, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);   /* and back: scan-out modifiers stay good ones */
        SetWindowPos(hwnd, NULL, wr.left, wr.top, wr.right - wr.left, wr.bottom - wr.top, SWP_NOZORDER | SWP_FRAMECHANGED);
        pump(600);
        code = wait_child(child);
        int have = hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9);
        printf("the list of formats was sent again %llu times\n", info[1]);
        /* without a new list the presenter had nothing to decide: the test would prove nothing */
        if (have != 0 || info[1] < 2) { printf("VKCLEAR REMOTE FAIL (the owner did not send its changed list of formats: %d, %llu times)\n", have, info[1]); return 1; }
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "rehide")) {
        int WINAPI (*pace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaWlTestPace");
        LONGLONG pv[16] = { 0 }, rep0;
        if (!hook || !pace || pace(hwnd, 0, pv, 16, NULL, NULL) < 10) { printf("VKCLEAR REMOTE FAIL (no TitaniaWlTestPace: TITANIA_TEST_HOOKS=1?)\n"); return 1; }
        rep0 = pv[9];
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, "samechoice", 1000, &child);   /* runs 4.5 s, never suboptimal */
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        paint_fill = 1;
        int shown_again = 0;
        for (int i = 0; i < 4; i++) {
            /* two frames faster than the display, as tests/pace.c does: the second is still queued at the hide */
            InvalidateRect(hwnd, NULL, FALSE); UpdateWindow(hwnd); Sleep(i & 1 ? 4 : 9); InvalidateRect(hwnd, NULL, FALSE); UpdateWindow(hwnd);
            ShowWindow(hwnd, SW_HIDE);
            pump(120);
            ShowWindow(hwnd, SW_SHOW);
            pump(150);
            hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9);
            unsigned long long c0 = info[3];
            pump(350);
            hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9);
            if (info[3] > c0) shown_again++;
        }
        pace(hwnd, 0, pv, 16, NULL, NULL);
        printf("rehide: %lld of 4 hides replaced the surface (pacing modes %lld), the other process's frames were shown again after %d of 4 shows, content subsurface %s\n",
               pv[9] - rep0, pv[0], shown_again, (pv[10] & 8) ? "there" : "MISSING");
        if (pv[9] == rep0) printf("VKCLEAR NOTE: no surface was replaced (no commit pacing here): only hide and show were checked\n");
        code = wait_child(child);
        if (shown_again != 4 || !(pv[10] & 8)) { printf("the other process's frames did not come back after every show\n"); code = 1; }
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "ahead")) {
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, mode, 1000, &child);   /* frames on screen first */
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        struct owner_vk o;
        if (owner_present(hwnd, &o, 0)) { printf("VKCLEAR REMOTE FAIL (the owner cannot make a surface on its window)\n"); return 1; }
        printf("the owner has a surface on its window and presents nothing\n"); fflush(stdout);
        code = wait_child(child);
        owner_done(&o);
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "probe")) {
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, "leavequiet", 1000, &child);
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        DWORD longest = 0;
        /* each lives about 110 ms: long enough for the channel to see it (it looks every 50 ms at
         * most), and inside the 200 ms after which the swapchain would be told */
        for (int i = 0; i < 5; i++) {
            struct owner_vk o;
            DWORD t0 = GetTickCount();
            if (owner_present(hwnd, &o, 0)) { printf("VKCLEAR REMOTE FAIL (the owner cannot make a surface on its window)\n"); return 1; }
            pump(110);
            owner_done(&o);
            if (GetTickCount() - t0 > longest) longest = GetTickCount() - t0;
            pump(300);
        }
        printf("probe: 5 surfaces made and destroyed, the longest lived %lu ms\n", longest);
        code = wait_child(child);
        if (code && longest >= 190) printf("probe: a surface lived too long for this to say anything (load?)\n");
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "leave")) {
        struct owner_vk o;
        if (!hook || owner_present(hwnd, &o, 1)) { printf("VKCLEAR REMOTE FAIL (the owner cannot present into its window)\n"); return 1; }
        /* the owner's presenter keeps the other process's frames back on every compositor; only where explicit sync
         * exists does a new swapchain gain it when the presenter leaves. Without it (Weston) the old one is as good
         * as a new one and must stay VK_SUCCESS */
        if (hook(5, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, NULL, 0) != 1) { printf("VKCLEAR REMOTE FAIL (the owner's presenter does not block the window)\n"); return 1; }
        int syncs = hook(7, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
        if (syncs < 0) { printf("VKCLEAR REMOTE FAIL (no TitaniaDmabufTest 7)\n"); return 1; }
        printf("leave: explicit sync %s\n", syncs ? "is there: VK_SUBOPTIMAL_KHR expected" : "is not there: no VK_SUBOPTIMAL_KHR expected");
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, syncs ? "leave" : "leavequiet", 1500, &child);
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        owner_done(&o);
        printf("the owner does not present into its window any more\n"); fflush(stdout);
        code = wait_child(child);
        /* the swapchain made after VK_SUBOPTIMAL_KHR is the newest channel: it has explicit sync now */
        if (!code && syncs && (hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9) != 0 || !info[2])) { printf("the new swapchain is not explicitly synchronised\n"); code = 1; }
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "lastframe")) {
        struct owner_vk o;
        if (!hook || owner_present(hwnd, &o, 1)) { printf("VKCLEAR REMOTE FAIL (the owner cannot present into its window)\n"); return 1; }
        int blocked = hook(5, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, NULL, 0) == 1, seen = 0;
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname), child = NULL;
        code = remote_child(23, hwnd, "idle", 500, &child);
        /* until the presenter idles after its three frames: two went back, the newest is held (or,
         * where the owner's presenter does not block anything, they were shown) */
        for (int i = 0; i < 200 && !seen; i++) {
            pump(50);
            seen = hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9) == 0 && (blocked ? info[4] && info[6] >= 2 : info[3] >= 1);
        }
        pump(400);   /* several times the 100 ms: it is still held, not sent back like the two before it */
        hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9);
        printf("lastframe: %s; %llu frames committed, %llu sent back, one held: %llu\n", blocked ? "the owner's presenter blocks the window" : "nothing blocks the window", info[3], info[6], info[4]);
        if (code || !seen || (blocked && (info[3] != 0 || info[6] != 2 || !info[4]))) { printf("VKCLEAR REMOTE FAIL (expected the last of three frames to be held while the owner presents)\n"); return 1; }
        owner_done(&o);
        pump(500);
        hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9);
        printf("lastframe: the owner stopped presenting: %llu frames committed, one held: %llu\n", info[3], info[4]);
        /* it used to go back to a presenter that had nothing more to draw: the window stayed as the owner left it */
        if (info[3] < 1 || info[4]) { printf("VKCLEAR REMOTE FAIL (the held frame was not shown when the owner stopped presenting)\n"); return 1; }
        SetEvent(ev);
        code = wait_child(child);
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "flood")) {
        if (!hook) { printf("VKCLEAR REMOTE FAIL (no TitaniaDmabufTest: TITANIA_TEST_HOOKS=1?)\n"); return 1; }
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname), child = NULL;
        int seen = 0, after = 0;
        code = remote_child(23, hwnd, "idle", 500, &child);
        for (int i = 0; i < 200 && !seen; i++) { pump(50); seen = hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9) == 0 && info[3] >= 1; }
        if (code || !seen) { printf("VKCLEAR REMOTE FAIL (the idle presenter showed no frame)\n"); return 1; }
        pump(300);
        /* a socket that is full after a few lists (the default takes hundreds), then list after list */
        if (hook(6, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 16384, NULL, 0, NULL, 0) != 0) { printf("VKCLEAR REMOTE FAIL (SO_SNDBUF)\n"); return 1; }
        for (int i = 0; i < 80 && after < 4; i++) {
            hook(2, NULL, (i & 1) ? 0 : 4, NULL, 0, NULL, 0, NULL, 0);
            pump(300);
            hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9);
            if (info[8]) after++;
        }
        hook(2, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
        printf("flood: the list was sent %llu times, %llu sends found the idle presenter's socket full\n", info[1], info[8]);
        if (!info[8]) { printf("VKCLEAR REMOTE FAIL (the socket never filled up: this proves nothing)\n"); return 1; }
        /* the owner used to block here, in a send under a lock all channels shared: no new
         * swapchain on any of its windows got its list of formats (VK_ERROR_SURFACE_LOST_KHR) */
        code = remote_child(60, hwnd, "", -1, NULL);
        if (code) { printf("VKCLEAR REMOTE FAIL (a second swapchain while the first one's socket is full: presenting process exit code %lu)\n", code); return 1; }
        SetEvent(ev);
        code = wait_child(child);   /* and the idle one goes on: nothing it needed was lost */
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "appear")) {
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, mode, 1000, &child);
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        struct owner_vk o;
        if (owner_present(hwnd, &o, 1)) { printf("VKCLEAR REMOTE FAIL (the owner cannot present into its window)\n"); return 1; }
        code = wait_child(child);
        owner_done(&o);
        printf("%s (presenting process exit code %lu)\n", code ? "VKCLEAR REMOTE FAIL" : "VKCLEAR REMOTE OK", code);
        DestroyWindow(hwnd);
        return code ? 1 : 0;
    }
    if (!strcmp(mode, "fullscreen")) {
        if (!hook) { printf("VKCLEAR REMOTE FAIL (no TitaniaDmabufTest: TITANIA_TEST_HOOKS=1?)\n"); return 1; }
        HANDLE child = NULL;
        code = remote_child(1000000, hwnd, mode, 1000, &child);
        if (code || WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { printf("VKCLEAR REMOTE FAIL (the presenting process ended early)\n"); return 1; }
        /* scan-out: every pair but those with the swapchain's modifier */
        if (hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9) != 0 || hook(2, NULL, 2, &info[0], sizeof info[0], NULL, 0, NULL, 0) != 0) {
            printf("VKCLEAR REMOTE FAIL (no channel of the presenting process to the window)\n"); return 1;
        }
        printf("the swapchain's images have modifier %#llx\n", info[0]);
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
        struct owner_vk o;
        if (owner_present(hwnd, &o, 1)) { printf("VKCLEAR REMOTE FAIL (the owner cannot present into its window)\n"); return 1; }
        /* few frames: where nothing of them may be committed, each takes a frame's time (100 ms) */
        code = remote_child(frames < 24 ? frames : 24, hwnd, "nooffer", -1, NULL);
        if (code) { printf("VKCLEAR REMOTE FAIL (with a swapchain of the owner: presenting process exit code %lu)\n", code); return 1; }
        /* Where the owner's presenter blocks the window, nothing was committed and every frame was
         * held for a frame's time before it went back. They used to go back at once (the presenter
         * spinning); nothing noticed when that came back. */
        if (hook && hook(5, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, NULL, 0) == 1) {
            int have = hook(4, NULL, (UINT)(ULONG_PTR)hwnd, NULL, 0, NULL, 0, info, 9);
            printf("local: %llu frames committed, %llu sent back, held for at least %llu ms\n", info[3], info[6], info[7]);
            if (have != 0 || info[3] != 0 || info[6] < 15 || info[7] < 80) { printf("VKCLEAR REMOTE FAIL (expected no frame committed and each held for about 100 ms)\n"); return 1; }
        }
        owner_done(&o);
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
        if (argc > 4 && !strcmp(argv[4], "nested")) {   /* a child of ours in that window, and a third process presenting under it */
            HWND e = CreateWindowExW(0, L"STATIC", NULL, WS_CHILD | WS_VISIBLE, 20, 20, 360, 260, foreign, NULL, wc.hInstance, NULL);
            if (!e) return 1;
            printf("a third process presents into a child of our child %p of that window\n", (void *)e);
            return (int)remote_child(frames_wanted, e, "embed", -1, NULL);
        }
        if (argc > 4 && !strcmp(argv[4], "reparent")) {
            /* review 107 R-L4: a top-level window of ours with a Vulkan surface, made a child of that window (as
             * Chromium does with its browser window): its own surface stays unmapped, also across the program's
             * next ShowWindow (bug: ShowWindow mapped it again, a black toplevel over the host); back on the
             * desktop it maps again */
            int (WINAPI *shown)(HWND, int, int, DWORD *, RECT *, int) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaWlTestFrames");
            HWND t = CreateWindowExW(0, L"VkClear", L"reparented", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 150, NULL, NULL, wc.hInstance, NULL);
            struct owner_vk o = { 0 };
            if (!t || owner_present(t, &o, 0)) return 1;
            pump(100);
            int s0 = shown ? shown(t, 0, 0, NULL, NULL, -1) : -2;
            SetWindowLongW(t, GWL_STYLE, WS_CHILD | WS_CLIPSIBLINGS);
            SetParent(t, foreign);
            int s1 = shown ? shown(t, 0, 0, NULL, NULL, -1) : -2;
            ShowWindow(t, SW_SHOW);
            SetWindowPos(t, NULL, 10, 10, 100, 80, SWP_NOZORDER | SWP_SHOWWINDOW);
            pump(100);
            int s2 = shown ? shown(t, 0, 0, NULL, NULL, -1) : -2;
            /* R2-L4: moved on under a window of our own, it stays parked (bug: mapped as a toplevel of its own) */
            HWND mine = CreateWindowExW(0, L"VkClear", L"local parent", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 150, NULL, NULL, wc.hInstance, NULL);
            SetParent(t, mine);
            pump(100);
            int s2l = shown ? shown(t, 0, 0, NULL, NULL, -1) : -2;
            /* R2-L3: the Vulkan surface goes, a re-parent into the other process's window takes the parked surface
             * away; the one made back on the desktop is shown and hidden by ShowWindow again */
            owner_done(&o);
            SetParent(t, foreign);
            pump(50);
            int s2f = shown ? shown(t, 0, 0, NULL, NULL, -1) : -2;   /* -1: no surface of its own */
            SetParent(t, NULL);   /* (the desktop's child: WS_CHILD kept, no style change after it to sync it again) */
            pump(100);
            int s3 = shown ? shown(t, 0, 0, NULL, NULL, -1) : -2;
            ShowWindow(t, SW_HIDE);
            pump(100);
            int s4 = shown ? shown(t, 0, 0, NULL, NULL, -1) : -2;
            printf("reparent: own surface mapped %d, under the other process's window %d, after ShowWindow %d, under a window of ours %d, "
                   "in the other process's again %d, back on the desktop %d, hidden %d\n", s0, s1, s2, s2l, s2f, s3, s4);
            DestroyWindow(t);
            DestroyWindow(mine);
            if (s0 == -1) { printf("VKCLEAR SKIP: no test hooks\n"); return test_hooks_on(); }
            return s0 == 1 && s1 == 0 && s2 == 0 && s2l == 0 && s3 == 1 && s4 == 0 ? 0 : 1;
        }
        if (argc > 4 && (!strcmp(argv[4], "embed") || !strcmp(argv[4], "embedidle"))) {   /* into a child of ours in that window */
            hwnd = CreateWindowExW(getenv("VKCLEAR_NOREDIR") ? 0x00200000 /* WS_EX_NOREDIRECTIONBITMAP */ : 0, L"VkClear", L"embedded", WS_CHILD | WS_VISIBLE, 10, 10, 320, 240, foreign, NULL, wc.hInstance, NULL);
            printf("presenting into our child %p of that window\n", (void *)hwnd);
            if (!hwnd) return 1;
        }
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
    /* "samechoice" and (without explicit sync) "appear" run for quiet_ms and must never be suboptimal;
     * "appear" with explicit sync is told by the owner, like "fullscreen" */
    int samechoice = !strcmp(rmode, "samechoice"), appear = !strcmp(rmode, "appear"), fallback = !strcmp(rmode, "fallback");
    int leave = !strcmp(rmode, "leave"), leavequiet = !strcmp(rmode, "leavequiet"), idle = !strcmp(rmode, "idle") || !strcmp(rmode, "embedidle");
    /* "ahead": from 1.8 s on a second image is acquired before the first is presented */
    int ahead = !strcmp(rmode, "ahead"), ahead_frames = 0, have_next = 0, cur_si = 1, next_si = 0; uint32_t next_idx = 0;
    int want_sub = !strcmp(rmode, "fullscreen") || samechoice || appear || leave || leavequiet, subs = 0, frames_after = -1, sub_late = 0;
    int expect_sub = !samechoice && !leavequiet, after_target = appear ? 15 : leave ? 30 : 60; DWORD quiet_ms = samechoice ? 4500 : 3000;
    int pfence = !strcmp(rmode, "pfence"), own_first = !strcmp(rmode, "mixed2"), m1 = 0;
    int WINAPI (*xp)(HWND, int) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaXpTest");
    if (appear) {
        int chan = xp ? xp(foreign, 0) : -2;
        if (chan < 0) { printf("VKCLEAR FAIL (no TitaniaXpTest channel: %d)\n", chan); return 1; }
        expect_sub = chan & 1;
        printf("appear: the owner %s explicit sync\n", expect_sub ? "offers" : "does not offer");
    }
    if (!strcmp(rmode, "nooffer")) {   /* the owner presents itself: it must not offer explicit sync */
        int chan = xp ? xp(foreign, 0) : -2;
        if (chan < 0 || (chan & 1)) { printf("VKCLEAR FAIL (the owner presents into the window itself and offers explicit sync: %#x)\n", chan); return 1; }
    }
    if (!strcmp(rmode, "misuse")) {
        int chan = xp ? xp(foreign, 0) : -2, so = xp ? xp(NULL, 1) : -2, dr = xp ? xp(NULL, 4) : -2;
        /* bit 0 of the channel result says whether the owner offers explicit sync; the rest must hold either way */
        printf("TitaniaXpTest: channel %#x, syncobj helpers %#x, the owner's messages %#x\n", chan, so, dr);
        if (chan < 0 || (chan | 1) != 0x3F) { printf("VKCLEAR FAIL (a wrong presenter: owner answers %#x, expected 0x3f)\n", chan); return 1; }
        if (so != -1 && so != 0xFFF) { printf("VKCLEAR FAIL (DRM syncobj helpers %#x, expected 0xfff)\n", so); return 1; }
        /* bit 0 and 4: a late XP_RELEASE for an earlier present of an image must not free it again */
        if (dr != 0x3FF) { printf("VKCLEAR FAIL (the owner's messages, wrong and late ones: %#x, expected 0x3ff)\n", dr); return 1; }
        if (xp(NULL, 0) != -1 || xp((HWND)(ULONG_PTR)0x7FFF0004, 0) != -1 || xp(GetDesktopWindow(), 0) != -1) { printf("VKCLEAR FAIL (a channel to no window)\n"); return 1; }
        if (xp(NULL, 9) != -1 || xp(NULL, -1) != -1 || xp(NULL, 5) != -1) { printf("VKCLEAR FAIL (no such TitaniaXpTest, no window)\n"); return 1; }
        /* a presenter that makes the owner answer for ever and never reads: the owner's queue for it
         * used to have no end; now the channel is given up (and the window still takes frames, below) */
        int unread = xp(foreign, 5);
        if (unread != 1) { printf("VKCLEAR FAIL (a presenter that never reads: the owner kept queueing, %d)\n", unread); return 1; }
    }

    LOAD(NULL, vkCreateInstance); LOAD(NULL, vkEnumerateInstanceExtensionProperties);
    const char *iexts[4] = { "VK_KHR_surface", "VK_KHR_win32_surface" }; uint32_t niexts = 2;
    if (pfence || own_first) {   /* VK_EXT_swapchain_maintenance1 needs these two */
        uint32_t ne = 0; vkEnumerateInstanceExtensionProperties(NULL, &ne, NULL);
        VkExtensionProperties *ep = calloc(ne ? ne : 1, sizeof *ep); vkEnumerateInstanceExtensionProperties(NULL, &ne, ep);
        for (uint32_t i = 0; i < ne; i++) if (!strcmp(ep[i].extensionName, "VK_EXT_surface_maintenance1") || !strcmp(ep[i].extensionName, "VK_KHR_get_surface_capabilities2")) m1++;
        free(ep);
        m1 = m1 == 2;
        if (m1) { iexts[niexts++] = "VK_KHR_get_surface_capabilities2"; iexts[niexts++] = "VK_EXT_surface_maintenance1"; }
    }
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkclear", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, niexts, iexts };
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
    const char *dexts[4] = { "VK_KHR_swapchain" }; uint32_t ndexts = 1;
    VkPhysicalDevicePresentWaitFeaturesKHR fwait = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_WAIT_FEATURES_KHR, NULL, VK_TRUE };
    VkPhysicalDevicePresentIdFeaturesKHR fid = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_ID_FEATURES_KHR, &fwait, VK_TRUE };
    VkPhysicalDeviceSwapchainMaintenance1FeaturesEXT fm1 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SWAPCHAIN_MAINTENANCE_1_FEATURES_EXT, NULL, VK_TRUE };
    /* "mixed" needs present ids and waits (not checked on a device without them) */
    int mixed = foreign && argc > 4 && (!strcmp(argv[4], "mixed") || own_first);
    if (mixed || m1) {
        LOAD(inst, vkEnumerateDeviceExtensionProperties);
        uint32_t ne = 0; vkEnumerateDeviceExtensionProperties(pd, NULL, &ne, NULL);
        VkExtensionProperties *ep = calloc(ne ? ne : 1, sizeof *ep); vkEnumerateDeviceExtensionProperties(pd, NULL, &ne, ep);
        int have = 0, have_m1 = 0;
        for (uint32_t i = 0; i < ne; i++) {
            if (!strcmp(ep[i].extensionName, "VK_KHR_present_id") || !strcmp(ep[i].extensionName, "VK_KHR_present_wait")) have++;
            if (!strcmp(ep[i].extensionName, "VK_EXT_swapchain_maintenance1")) have_m1 = 1;
        }
        free(ep);
        if (mixed && have != 2) { printf("mixed: the device has no VK_KHR_present_id/present_wait, not checked\n"); mixed = 0; own_first = 0; }
        m1 = m1 && have_m1;
    }
    if ((pfence || own_first) && !m1) printf("VKCLEAR SKIP: the device has no VK_EXT_swapchain_maintenance1: present fences not checked\n");
    const void *features = NULL;
    if (mixed) { dexts[ndexts++] = "VK_KHR_present_id"; dexts[ndexts++] = "VK_KHR_present_wait"; features = &fid; }
    if (m1) { dexts[ndexts++] = "VK_EXT_swapchain_maintenance1"; fm1.pNext = (void *)features; features = &fm1; }
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, features, 0, 1, &qci, 0, NULL, ndexts, dexts, NULL };
    VkDevice dev; CHECK(vkCreateDevice(pd, &dci, NULL, &dev));
#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkGetDeviceQueue); DLOAD(vkCreateSwapchainKHR); DLOAD(vkGetSwapchainImagesKHR); DLOAD(vkAcquireNextImageKHR); DLOAD(vkQueuePresentKHR);
    DLOAD(vkCreateCommandPool); DLOAD(vkAllocateCommandBuffers); DLOAD(vkBeginCommandBuffer); DLOAD(vkEndCommandBuffer); DLOAD(vkCmdPipelineBarrier);
    DLOAD(vkCmdClearColorImage); DLOAD(vkQueueSubmit); DLOAD(vkCreateFence); DLOAD(vkWaitForFences); DLOAD(vkResetFences); DLOAD(vkCreateSemaphore);
    DLOAD(vkResetCommandBuffer); DLOAD(vkDeviceWaitIdle); DLOAD(vkDestroySwapchainKHR); DLOAD(vkGetFenceStatus);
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
    if (ahead) sw.minImageCount = 2;   /* three images on another process's window */
    if (!strcmp(rmode, "immediate")) sw.presentMode = VK_PRESENT_MODE_IMMEDIATE_KHR;
    if (immediate) {
        uint32_t nm = 8; VkPresentModeKHR modes[8]; vkGetPhysicalDeviceSurfacePresentModesKHR(pd, surf, &nm, modes);
        for (uint32_t i = 0; i < nm; i++) if (modes[i] == VK_PRESENT_MODE_MAILBOX_KHR && sw.presentMode == VK_PRESENT_MODE_FIFO_KHR) sw.presentMode = modes[i];
        for (uint32_t i = 0; i < nm; i++) if (modes[i] == VK_PRESENT_MODE_IMMEDIATE_KHR) sw.presentMode = modes[i];
        printf("present mode %d (%u modes offered)\n", sw.presentMode, nm);
    }
    /* "mixed2": a present mode per present needs the swapchains made for it */
    VkPresentModeKHR fifo[2] = { VK_PRESENT_MODE_FIFO_KHR, VK_PRESENT_MODE_FIFO_KHR };
    VkSwapchainPresentModesCreateInfoEXT pmci = { VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODES_CREATE_INFO_EXT, NULL, 1, fifo };
    if (m1 && own_first) sw.pNext = &pmci;
    VkSwapchainKHR chain;
    int fb_mods = 2;
    if (fallback) {
        /* the driver refuses every list of modifiers: no swapchain, and nothing left behind */
        if (!xp || xp((HWND)(ULONG_PTR)0x103, 2) != 0) { printf("VKCLEAR FAIL (no TitaniaXpTest: TITANIA_TEST_HOOKS=1?)\n"); return 1; }
        chain = VK_NULL_HANDLE;
        VkResult fr = vkCreateSwapchainKHR(dev, &sw, NULL, &chain);
        int last = xp(NULL, 3);
        fb_mods = (last >> 8) & 0xFF;
        printf("fallback: every allocation refused: %d after %d attempts (%d modifiers both sides take)\n", fr, last & 0xFF, fb_mods);
        if (fr != VK_ERROR_OUT_OF_DEVICE_MEMORY || (last & (1 << 25)) || (last & 0xFF) < (fb_mods > 1 ? 2 : 1)) { printf("VKCLEAR FAIL (expected VK_ERROR_OUT_OF_DEVICE_MEMORY after every list was tried)\n"); return 1; }
        /* only the scan-out modifiers (the hook: the first one both sides take) are refused */
        xp((HWND)(ULONG_PTR)(fb_mods > 1 ? 0x101 : 0), 2);
    }
    CHECK(vkCreateSwapchainKHR(dev, &sw, NULL, &chain));
    if (fallback) {
        int last = xp(NULL, 3);
        xp(NULL, 2);
        if (fb_mods < 2) printf("fallback: one modifier only, the scan-out fallback is not checked\n");
        else {
            printf("fallback: scan-out modifiers refused: a swapchain after %d attempts (%d scan-out of %d modifiers)\n", last & 0xFF, (last >> 16) & 0xFF, (last >> 8) & 0xFF);
            /* it used to end here with VK_ERROR_OUT_OF_DEVICE_MEMORY: only the scan-out modifiers were offered */
            if ((last & 0xFF) != 2 || ((last >> 16) & 0xFF) != 1 || !(last & (1 << 24)) || !(last & (1 << 25)) || !(last & (1 << 26))) { printf("VKCLEAR FAIL (expected the second attempt, with every modifier, to work: %#x)\n", last); return 1; }
        }
    }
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
    VkSemaphore asems[2]; vkCreateSemaphore(dev, &semi, NULL, &asems[0]); vkCreateSemaphore(dev, &semi, NULL, &asems[1]);
    /* present fences (VK_EXT_swapchain_maintenance1): [0] the other process's window, [1] the own one */
    VkFenceCreateInfo pfci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VkFence pfences[2] = { VK_NULL_HANDLE, VK_NULL_HANDLE }; int pf_n = 0, pf_early = 0, pf_pending = 0, pf_never = 0;
    if (m1) { vkCreateFence(dev, &pfci, NULL, &pfences[0]); vkCreateFence(dev, &pfci, NULL, &pfences[1]); }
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
        if (idle && frames == 3) {   /* nothing more to draw (and nothing acquired) until the owner says so */
            char evname[64]; sprintf(evname, "vkclear-resume-%p", (void *)foreign);
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname);
            printf("idle after %d frames\n", frames); fflush(stdout);
            if (WaitForSingleObject(ev, 60000) != WAIT_OBJECT_0) { printf("idle: the owner never said to go on\n"); bad = 1; break; }
            idle = 0;
        }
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
        else if (have_next) { idx = next_idx; as = asems[next_si]; cur_si = next_si; have_next = 0; }
        else ar = vkAcquireNextImageKHR(dev, chain, UINT64_MAX, acq, VK_NULL_HANDLE, &idx);
        if (ar < 0) { printf("acquire failed %d\n", ar); lost = ar; break; }
        if (ahead && GetTickCount() - started > 1800) {
            /* One image is on screen, the owner keeps the frame presented last, this one is ours:
             * the next acquire has nothing left of three. It used to wait for good; the owner now
             * hands its frame back when asked. */
            if (ahead_frames >= 8 || GetTickCount() - started > 40000) break;
            next_si = !cur_si;
            VkResult nr = vkAcquireNextImageKHR(dev, chain, 5000000000ull, asems[next_si], VK_NULL_HANDLE, &next_idx);
            if (nr != VK_SUCCESS && nr != VK_SUBOPTIMAL_KHR) { printf("ahead: a second image before the first is presented: %d after %d such frames (of %u images)\n", nr, ahead_frames, ni); bad = 1; break; }
            have_next = 1; ahead_frames++;
        }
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
        if (!strcmp(rmode, "embedidle")) { VkClearColorValue m = { { 1.0f, 0.0f, 1.0f, 1.0f } }; col = m; }   /* magenta: found in a screenshot */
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
        /* "mixed": the other process's window first: the own swapchain's entries are the second ones
         * of the call's arrays, and the first of what its WSI gets. "mixed2": the own one first. */
        int ri = own_first ? 1 : 0, oi = !ri;
        VkSwapchainKHR both[2]; uint32_t both_idx[2]; VkResult both_res[2] = { 99, 99 }; uint64_t ids[2]; VkFence pfs[2];
        both[ri] = chain; both_idx[ri] = idx; ids[ri] = 0; pfs[ri] = pfences[0];
        both[oi] = chain2; both_idx[oi] = idx2; ids[oi] = (uint64_t)frames + 1; pfs[oi] = pfences[1];
        uint32_t nsc = mixed ? 2 : 1;
        const void *pnext = NULL;
        VkPresentIdKHR pid = { VK_STRUCTURE_TYPE_PRESENT_ID_KHR, NULL, 2, ids };
        VkSwapchainPresentFenceInfoEXT pfi = { VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_EXT, NULL, nsc, pfs };
        VkSwapchainPresentModeInfoEXT pmi = { VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_EXT, NULL, nsc, fifo };
        if (mixed) pnext = &pid;
        if (m1) { pfi.pNext = pnext; pnext = &pfi; }
        if (m1 && own_first) { pmi.pNext = pnext; pnext = &pmi; }
        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, pnext, 1, &done, nsc, both, both_idx, mixed ? both_res : NULL };
        VkResult pr = vkQueuePresentKHR(q, &pi);
        if (m1 && pr >= 0) {
            /* The present fence says the present's resources (the semaphore, the frame's work) are
             * done with. It was signalled at once even when nothing had waited for the GPU (explicit
             * sync): seen here as a signalled present fence while the frame's own fence is not. The
             * present fence is read first, so a frame finishing in between cannot look like that. */
            VkResult s1 = vkGetFenceStatus(dev, pfences[0]), s2 = vkGetFenceStatus(dev, fence);
            pf_n++;
            if (s1 == VK_NOT_READY) pf_pending++;
            if (s1 == VK_SUCCESS && s2 != VK_SUCCESS) pf_early++;
            if (vkWaitForFences(dev, 1, &pfences[0], VK_TRUE, 3000000000ull) != VK_SUCCESS) pf_never++;
            else if (vkGetFenceStatus(dev, fence) != VK_SUCCESS) pf_early++;
            vkResetFences(dev, 1, &pfences[0]);
            if (mixed) {   /* the own swapchain's entry reached its WSI */
                if (vkWaitForFences(dev, 1, &pfences[1], VK_TRUE, 3000000000ull) != VK_SUCCESS) pf_never++;
                vkResetFences(dev, 1, &pfences[1]);
            }
            if (pf_never) { printf("frame %d: a present fence was never signalled\n", frames); bad = 1; break; }
        }
        if (mixed && pr >= 0) {
            VkResult wr = vkWaitForPresentKHR(dev, chain2, ids[oi], 3000000000ull);
            if (wr == VK_SUCCESS && both_res[0] >= 0 && both_res[1] >= 0) ids_ok++;
            else if (ids_ok == frames) printf("mixed: frame %d: results %d/%d, vkWaitForPresentKHR(own swapchain, id %llu) -> %d (the present id did not reach it)\n", frames, both_res[0], both_res[1], (unsigned long long)ids[oi], wr);
            if (wr != VK_SUCCESS && frames >= 2) { bad = 1; break; }   /* each miss waits 3 s */
        }
        if (pr < 0) { printf("present failed %d\n", pr); lost = pr; break; }
        frames++;
        if (want_sub) {
            if (pr == VK_SUBOPTIMAL_KHR) { if (frames_after < 0) subs++; else sub_late++; }
            if (frames_after < 0 && GetTickCount() - started > (expect_sub ? 20000 : quiet_ms)) break;
            if (frames_after < 0 && subs && expect_sub) {   /* as an application does: a new swapchain */
                printf("suboptimal after %d frames (acquire %d, present %d): a new swapchain\n", frames, ar, pr);
                sw.oldSwapchain = chain;
                CHECK(vkCreateSwapchainKHR(dev, &sw, NULL, &next_chain));
                frames_after = 0;
            } else if (frames_after >= 0 && ++frames_after >= after_target) break;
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
        int ok = expect_sub ? subs > 0 && frames_after >= after_target && !sub_late && !lost : !subs && frames > 0 && !lost;
        if (expect_sub) printf("%s (suboptimal %d times, then %d frames, %d of them suboptimal, result %d)\n", ok ? "VKCLEAR OK" : "VKCLEAR FAIL", subs, frames_after, sub_late, lost);
        else printf("%s (%d frames, %d of them suboptimal (expected none), result %d)\n", ok ? "VKCLEAR OK" : "VKCLEAR FAIL", frames, subs, lost);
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
    int ok = (ahead ? ahead_frames >= 8 : frames == frames_wanted) && !bad;
    if (ahead) printf("ahead: %d frames with a second image acquired before the first was presented, %u images\n", ahead_frames, ni);
    if (ahead && ni != 3) { printf("ahead: expected a swapchain of three images\n"); ok = 0; }
    if (mixed) { printf("mixed: %d of %d present ids reached the own swapchain\n", ids_ok, frames); ok = ok && ids_ok == frames; vkDestroySwapchainKHR(dev, chain2, NULL); }
    if (m1) {
        printf("present fences: %d, %d not signalled yet when vkQueuePresentKHR returned, %d signalled before the frame was rendered\n", pf_n, pf_pending, pf_early);
        ok = ok && pf_n == frames && !pf_early && !pf_never;
        /* with explicit sync and a GPU load the fences must have been pending at least once: if every
         * one was signalled on return, the present waited after all and "none early" proves nothing */
        if (pfence && getenv("VKCLEAR_EXPECT_SYNC") && !pf_pending) { printf("no present fence was pending when vkQueuePresentKHR returned (explicit sync, GPU load)\n"); ok = 0; }
    }
    if (unpaced) {
        HDC dc = GetDC(NULL); int hz = GetDeviceCaps(dc, VREFRESH); ReleaseDC(NULL, dc);
        printf("refresh %d Hz\n", hz);
        if (frames / secs < 1.5 * (hz > 1 ? hz : 60)) { printf("vsync off is paced to the refresh rate\n"); ok = 0; }
    }
    printf("%s\n", ok ? "VKCLEAR OK" : "VKCLEAR FAIL");
    if (!foreign) DestroyWindow(hwnd);
    return ok ? 0 : 1;
}
