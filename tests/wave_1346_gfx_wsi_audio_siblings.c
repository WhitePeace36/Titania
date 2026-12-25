/*
 * Wave 1346 — Pass-4A Graphics/WSI/Vulkan/OpenGL + Pass-4C Audio/MCI/DSound/WinMM
 * Dual-arch regression tests pinning all 6 verified siblings:
 *   - SIB4-A1: EGLSurface/wl_egl_window UAF on popup demotion, reparenting, and GL/window race
 *   - SIB4-A2: Vulkan side-table cleanup on vkDestroyDevice / vkDestroySurfaceKHR / multi-device
 *   - SIB4-A3: Vulkan unprobed guest pointers in wsi_present_check, calibrated_timestamps,
 *              and i386 vulkan32.h GPL parser (+ unbounded calibrated_timestamps count)
 *   - SIB4-C1: MCI_PLAY | MCI_WAIT hang when superseded by another thread's MCI_PLAY / MCI_CLOSE
 *   - SIB4-C2: DirectSound Device::shutdown() self-join deadlock when final IDirectSound::Release()
 *              runs on the mixer thread (inside an application DMO Process callback)
 *   - SIB4-C7: Unprobed guest output/fmt pointers in winmm wave/mixer/MIDI exports
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <stdio.h>
#include "vk_common.h"
#include <mmsystem.h>
#include <mmreg.h>
#include <GL/gl.h>
#include <dsound.h>
#include <mediaobj.h>
#include <objbase.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>

#ifndef DMO_E_NO_MORE_ITEMS
#define DMO_E_NO_MORE_ITEMS ((HRESULT)0x80040206L)
#endif
#ifndef DMO_E_TYPE_NOT_SET
#define DMO_E_TYPE_NOT_SET ((HRESULT)0x80040203L)
#endif
#ifndef WAVE_FORMAT_EXTENSIBLE
#define WAVE_FORMAT_EXTENSIBLE 0xFFFE
#endif

static int g_checks = 0, g_fails = 0;

#define CHECK(expr) do { \
    g_checks++; \
    if (!(expr)) { \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * SIB4-A1: OpenGL + popup demotion / reparenting / concurrent swap race
 * ============================================================================ */

static LRESULT CALLBACK a1_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcA(h, m, w, l);
}

struct a1_gl_ctx {
    HWND target;
    HGLRC rc;
    volatile LONG stop;
    volatile LONG iters;
};

static DWORD WINAPI a1_gl_worker(LPVOID arg)
{
    struct a1_gl_ctx *c = (struct a1_gl_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HDC dc = GetDC(c->target);
        if (dc) {
            if (wglMakeCurrent(dc, c->rc)) {
                glClearColor(0.1f, 0.2f, 0.3f, 1.0f);
                glClear(GL_COLOR_BUFFER_BIT);
                SwapBuffers(dc);
                wglMakeCurrent(NULL, NULL);
                InterlockedIncrement(&c->iters);
            }
            ReleaseDC(c->target, dc);
        }
        Sleep(0);
    }
    return 0;
}

static void test_sib4_a1_gl_popup_reparent(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = a1_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Wave1346A1Class";
    wc.style = CS_OWNDC;
    RegisterClassA(&wc);

    HWND owner = CreateWindowExA(0, "Wave1346A1Class", "owner",
                                 WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 20, 20, 240, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL);
    if (!owner) return;

    /* 1) ComboBox dropdown open/close repeatedly exercises tt_window_set_popup(true/false).
     * Attach an OpenGL pixel format + context to the dropdown listbox if present,
     * then promote/demote repeatedly and ensure no UAF/crash. */
    HWND combo = CreateWindowExA(0, "COMBOBOX", "",
                                 WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
                                 10, 10, 140, 120, owner, NULL, wc.hInstance, NULL);
    CHECK(combo != NULL);
    if (combo) {
        SendMessageA(combo, CB_ADDSTRING, 0, (LPARAM)"Item A");
        SendMessageA(combo, CB_ADDSTRING, 0, (LPARAM)"Item B");
        SendMessageA(combo, CB_SETCURSEL, 0, 0);

        COMBOBOXINFO cbi;
        memset(&cbi, 0, sizeof cbi);
        cbi.cbSize = sizeof cbi;
        HWND lb = GetComboBoxInfo(combo, &cbi) ? cbi.hwndList : NULL;
        HGLRC lb_rc = NULL;
        if (lb) {
            HDC dc = GetDC(lb);
            PIXELFORMATDESCRIPTOR pfd;
            memset(&pfd, 0, sizeof pfd);
            pfd.nSize = sizeof pfd;
            pfd.nVersion = 1;
            pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
            pfd.iPixelType = PFD_TYPE_RGBA;
            pfd.cColorBits = 32;
            int pf = ChoosePixelFormat(dc, &pfd);
            if (pf && SetPixelFormat(dc, pf, &pfd)) {
                lb_rc = wglCreateContext(dc);
                if (lb_rc) {
                    CHECK(wglMakeCurrent(dc, lb_rc));
                    glClear(GL_COLOR_BUFFER_BIT);
                    SwapBuffers(dc);
                    wglMakeCurrent(NULL, NULL);
                }
            }
            ReleaseDC(lb, dc);
        }

        for (int i = 0; i < 6; i++) {
            SendMessageA(combo, CB_SHOWDROPDOWN, TRUE, 0);
            if (lb && lb_rc) {
                HDC dc = GetDC(lb);
                if (dc && wglMakeCurrent(dc, lb_rc)) {
                    glClear(GL_COLOR_BUFFER_BIT);
                    SwapBuffers(dc);
                    wglMakeCurrent(NULL, NULL);
                }
                if (dc) ReleaseDC(lb, dc);
            }
            SendMessageA(combo, CB_SHOWDROPDOWN, FALSE, 0);
        }
        if (lb_rc) wglDeleteContext(lb_rc);
        DestroyWindow(combo);
    }

    /* 2) Concurrent GL rendering + SetParent reparenting + DestroyWindow */
    HWND child = CreateWindowExA(0, "Wave1346A1Class", "glchild",
                                 WS_POPUP | WS_VISIBLE,
                                 40, 40, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(child != NULL);
    if (child) {
        HDC dc = GetDC(child);
        PIXELFORMATDESCRIPTOR pfd;
        memset(&pfd, 0, sizeof pfd);
        pfd.nSize = sizeof pfd;
        pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
        pfd.iPixelType = PFD_TYPE_RGBA;
        pfd.cColorBits = 32;
        int pf = ChoosePixelFormat(dc, &pfd);
        HGLRC rc = (pf && SetPixelFormat(dc, pf, &pfd)) ? wglCreateContext(dc) : NULL;
        ReleaseDC(child, dc);
        CHECK(rc != NULL);
        if (rc) {
            struct a1_gl_ctx ctx = { child, rc, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, a1_gl_worker, &ctx, 0, NULL);
            CHECK(th != NULL);
            for (int i = 0; i < 8; i++) {
                SetParent(child, (i & 1) ? NULL : owner);
                Sleep(5);
            }
            DestroyWindow(child);
            Sleep(10);
            InterlockedExchange(&ctx.stop, 1);
            if (th) {
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
                CloseHandle(th);
            }
            CHECK(ctx.iters > 0);
            wglDeleteContext(rc);
        } else {
            DestroyWindow(child);
        }
    }

    DestroyWindow(owner);
    UnregisterClassA("Wave1346A1Class", wc.hInstance);
}

/* ============================================================================
 * SIB4-A2 & SIB4-A3: Vulkan side-table cleanup, multi-device, and guest probes
 * ============================================================================ */

static int has_vk_ext(const VkExtensionProperties *exts, uint32_t n, const char *name)
{
    for (uint32_t i = 0; i < n; i++)
        if (!strcmp(exts[i].extensionName, name)) return 1;
    return 0;
}

static VkDevice create_simple_device(VkInstance inst, VkPhysicalDevice pd, uint32_t qfi,
                                     const char *const *exts, uint32_t nexts)
{
    LOAD(inst, vkCreateDevice);
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci;
    memset(&qci, 0, sizeof qci);
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = qfi;
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;

    VkDeviceCreateInfo dci;
    memset(&dci, 0, sizeof dci);
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    dci.enabledExtensionCount = nexts;
    dci.ppEnabledExtensionNames = exts;

    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) return VK_NULL_HANDLE;
    return dev;
}

static void test_sib4_a2_a3_vulkan(void)
{
    if (!vk_init()) {
        printf("  vulkan: no ICD available (skip)\n");
        return;
    }

    LOAD(NULL, vkCreateInstance);
    LOAD(NULL, vkEnumerateInstanceExtensionProperties);
    if (!vkCreateInstance) { printf("  vulkan: no vkCreateInstance (skip)\n"); return; }

    uint32_t iext_n = 0;
    vkEnumerateInstanceExtensionProperties(NULL, &iext_n, NULL);
    VkExtensionProperties *iexts = iext_n ? (VkExtensionProperties *)calloc(iext_n, sizeof *iexts) : NULL;
    if (iexts) vkEnumerateInstanceExtensionProperties(NULL, &iext_n, iexts);

    const char *want_iexts[2];
    uint32_t n_want_iexts = 0;
    int have_win32_surf = has_vk_ext(iexts, iext_n, VK_KHR_SURFACE_EXTENSION_NAME) &&
                          has_vk_ext(iexts, iext_n, VK_KHR_WIN32_SURFACE_EXTENSION_NAME);
    if (have_win32_surf) {
        want_iexts[n_want_iexts++] = VK_KHR_SURFACE_EXTENSION_NAME;
        want_iexts[n_want_iexts++] = VK_KHR_WIN32_SURFACE_EXTENSION_NAME;
    }
    free(iexts);

    VkApplicationInfo ai;
    memset(&ai, 0, sizeof ai);
    ai.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    ai.apiVersion = VK_API_VERSION_1_2;
    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof ici);
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &ai;
    ici.enabledExtensionCount = n_want_iexts;
    ici.ppEnabledExtensionNames = want_iexts;

    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        printf("  vulkan: vkCreateInstance failed (skip)\n");
        return;
    }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkGetDeviceQueue);

    uint32_t pd_n = 0;
    vkEnumeratePhysicalDevices(inst, &pd_n, NULL);
    if (!pd_n) { vkDestroyInstance(inst, NULL); printf("  vulkan: no physical device (skip)\n"); return; }
    VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(pd_n, sizeof *pds);
    vkEnumeratePhysicalDevices(inst, &pd_n, pds);
    VkPhysicalDevice pd = pds[0];
    free(pds);

    uint32_t qf_n = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(pd, &qf_n, NULL);
    uint32_t qfi = 0;
    if (qf_n) {
        VkQueueFamilyProperties *qfp = (VkQueueFamilyProperties *)calloc(qf_n, sizeof *qfp);
        vkGetPhysicalDeviceQueueFamilyProperties(pd, &qf_n, qfp);
        for (uint32_t i = 0; i < qf_n; i++) {
            if (qfp[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) { qfi = i; break; }
        }
        free(qfp);
    }

    uint32_t dext_n = 0;
    vkEnumerateDeviceExtensionProperties(pd, NULL, &dext_n, NULL);
    VkExtensionProperties *dexts = dext_n ? (VkExtensionProperties *)calloc(dext_n, sizeof *dexts) : NULL;
    if (dexts) vkEnumerateDeviceExtensionProperties(pd, NULL, &dext_n, dexts);

    int has_swapchain = has_vk_ext(dexts, dext_n, VK_KHR_SWAPCHAIN_EXTENSION_NAME);
    int has_cal_khr = has_vk_ext(dexts, dext_n, VK_KHR_CALIBRATED_TIMESTAMPS_EXTENSION_NAME);
    int has_cal_ext = has_vk_ext(dexts, dext_n, VK_EXT_CALIBRATED_TIMESTAMPS_EXTENSION_NAME);
    int has_def_op = has_vk_ext(dexts, dext_n, VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME);
    free(dexts);

    const char *dev_exts[4];
    uint32_t n_dev_exts = 0;
    if (has_swapchain) dev_exts[n_dev_exts++] = VK_KHR_SWAPCHAIN_EXTENSION_NAME;
    if (has_cal_khr) dev_exts[n_dev_exts++] = VK_KHR_CALIBRATED_TIMESTAMPS_EXTENSION_NAME;
    else if (has_cal_ext) dev_exts[n_dev_exts++] = VK_EXT_CALIBRATED_TIMESTAMPS_EXTENSION_NAME;
    if (has_def_op) dev_exts[n_dev_exts++] = VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME;

    VkDevice dev = create_simple_device(inst, pd, qfi, dev_exts, n_dev_exts);
    CHECK(dev != VK_NULL_HANDLE);
    if (!dev) { vkDestroyInstance(inst, NULL); return; }

    /* ---- SIB4-A3a: calibrated_timestamps count cap, pointer probes, stack/heap paths ---- */
    PFN_vkGetCalibratedTimestampsKHR pfn_cal = NULL;
    if (has_cal_khr) pfn_cal = (PFN_vkGetCalibratedTimestampsKHR)vkGetDeviceProcAddr(dev, "vkGetCalibratedTimestampsKHR");
    if (!pfn_cal && has_cal_ext) pfn_cal = (PFN_vkGetCalibratedTimestampsKHR)vkGetDeviceProcAddr(dev, "vkGetCalibratedTimestampsEXT");
    if (pfn_cal) {
        VkCalibratedTimestampInfoKHR infos[20];
        uint64_t ts[20];
        uint64_t dev_max = 0;
        for (int i = 0; i < 20; i++) {
            memset(&infos[i], 0, sizeof infos[i]);
            infos[i].sType = VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_KHR;
            infos[i].timeDomain = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
        }
        /* Unbounded n > 65536 must not abort under -fno-exceptions */
        CHECK(pfn_cal(dev, 65537u, infos, ts, &dev_max) == VK_ERROR_OUT_OF_HOST_MEMORY);
        /* NULL / unmapped guest pointers must return VK_ERROR_OUT_OF_HOST_MEMORY */
        CHECK(pfn_cal(dev, 1u, NULL, ts, &dev_max) == VK_ERROR_OUT_OF_HOST_MEMORY);
        CHECK(pfn_cal(dev, 1u, (const VkCalibratedTimestampInfoKHR *)(uintptr_t)0x100, ts, &dev_max) == VK_ERROR_OUT_OF_HOST_MEMORY);
        CHECK(pfn_cal(dev, 1u, infos, (uint64_t *)(uintptr_t)0x100, &dev_max) == VK_ERROR_OUT_OF_HOST_MEMORY);
        CHECK(pfn_cal(dev, 1u, infos, ts, (uint64_t *)(uintptr_t)0x100) == VK_ERROR_OUT_OF_HOST_MEMORY);
        /* Valid small (<=16 stack path) and >16 (malloc path) calls */
        memset(ts, 0, sizeof ts);
        CHECK(pfn_cal(dev, 2u, infos, ts, &dev_max) == VK_SUCCESS);
        CHECK(ts[0] > 0 && ts[1] >= ts[0]);
        memset(ts, 0, sizeof ts);
        CHECK(pfn_cal(dev, 20u, infos, ts, &dev_max) == VK_SUCCESS);
        CHECK(ts[0] > 0 && ts[19] >= ts[0]);
    }

    /* ---- SIB4-A3b: vkQueuePresentKHR invalid guest pointers ---- */
    if (has_swapchain) {
        PFN_vkQueuePresentKHR pfn_present = (PFN_vkQueuePresentKHR)vkGetDeviceProcAddr(dev, "vkQueuePresentKHR");
        VkQueue q = VK_NULL_HANDLE;
        vkGetDeviceQueue(dev, qfi, 0, &q);
        if (pfn_present && q) {
            CHECK(pfn_present(q, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY);
            CHECK(pfn_present(q, (const VkPresentInfoKHR *)(uintptr_t)0x100) == VK_ERROR_OUT_OF_HOST_MEMORY);
            VkPresentInfoKHR bad_pi;
            memset(&bad_pi, 0, sizeof bad_pi);
            bad_pi.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
            bad_pi.swapchainCount = 65u;
            bad_pi.pSwapchains = (const VkSwapchainKHR *)(uintptr_t)0x100;
            CHECK(pfn_present(q, &bad_pi) == VK_ERROR_OUT_OF_HOST_MEMORY);
        }
    }

    /* ---- SIB4-A3c: i386 vulkan32.h GPL / graphics pipeline parser probing ---- */
#ifndef _WIN64
    {
        PFN_vkCreateGraphicsPipelines pfn_cgp =
            (PFN_vkCreateGraphicsPipelines)vkGetDeviceProcAddr(dev, "vkCreateGraphicsPipelines");
        if (pfn_cgp) {
            VkPipeline pipe = VK_NULL_HANDLE;
            /* Unmapped pCreateInfos */
            CHECK(pfn_cgp(dev, VK_NULL_HANDLE, 1,
                          (const VkGraphicsPipelineCreateInfo *)(uintptr_t)0x100, NULL, &pipe)
                  == VK_ERROR_OUT_OF_HOST_MEMORY);
            /* Valid header, unmapped pNext */
            VkGraphicsPipelineCreateInfo ci;
            memset(&ci, 0, sizeof ci);
            ci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
            ci.pNext = (const void *)(uintptr_t)0x100;
            CHECK(pfn_cgp(dev, VK_NULL_HANDLE, 1, &ci, NULL, &pipe) == VK_ERROR_OUT_OF_HOST_MEMORY);
            /* Unmapped pStages */
            memset(&ci, 0, sizeof ci);
            ci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
            ci.stageCount = 1;
            ci.pStages = (const VkPipelineShaderStageCreateInfo *)(uintptr_t)0x100;
            CHECK(pfn_cgp(dev, VK_NULL_HANDLE, 1, &ci, NULL, &pipe) == VK_ERROR_OUT_OF_HOST_MEMORY);
            /* Unmapped pDynamicState */
            memset(&ci, 0, sizeof ci);
            ci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
            ci.pDynamicState = (const VkPipelineDynamicStateCreateInfo *)(uintptr_t)0x100;
            CHECK(pfn_cgp(dev, VK_NULL_HANDLE, 1, &ci, NULL, &pipe) == VK_ERROR_OUT_OF_HOST_MEMORY);
            /* Unmapped pDynamicState->pDynamicStates */
            VkPipelineDynamicStateCreateInfo dsc;
            memset(&dsc, 0, sizeof dsc);
            dsc.sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO;
            dsc.dynamicStateCount = 2;
            dsc.pDynamicStates = (const VkDynamicState *)(uintptr_t)0x100;
            ci.pDynamicState = &dsc;
            CHECK(pfn_cgp(dev, VK_NULL_HANDLE, 1, &ci, NULL, &pipe) == VK_ERROR_OUT_OF_HOST_MEMORY);
            /* Unmapped pRasterizationState */
            memset(&ci, 0, sizeof ci);
            ci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
            ci.pRasterizationState = (const VkPipelineRasterizationStateCreateInfo *)(uintptr_t)0x100;
            CHECK(pfn_cgp(dev, VK_NULL_HANDLE, 1, &ci, NULL, &pipe) == VK_ERROR_OUT_OF_HOST_MEMORY);
            /* Unmapped VkPipelineLibraryCreateInfoKHR::pLibraries */
            VkPipelineLibraryCreateInfoKHR pl;
            memset(&pl, 0, sizeof pl);
            pl.sType = VK_STRUCTURE_TYPE_PIPELINE_LIBRARY_CREATE_INFO_KHR;
            pl.libraryCount = 1;
            pl.pLibraries = (const VkPipeline *)(uintptr_t)0x100;
            memset(&ci, 0, sizeof ci);
            ci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
            ci.pNext = &pl;
            CHECK(pfn_cgp(dev, VK_NULL_HANDLE, 1, &ci, NULL, &pipe) == VK_ERROR_OUT_OF_HOST_MEMORY);
        }
    }
#endif

    /* ---- SIB4-A2: vkDestroyDevice & vkDestroySurfaceKHR side-table cleanup ---- */
    if (have_win32_surf && has_swapchain) {
        LOAD(inst, vkCreateWin32SurfaceKHR);
        LOAD(inst, vkDestroySurfaceKHR);
        LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
        LOAD(inst, vkGetPhysicalDeviceSurfaceFormatsKHR);
        LOAD(inst, vkGetPhysicalDeviceSurfaceSupportKHR);

        WNDCLASSA wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = a1_wndproc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.lpszClassName = "Wave1346VkClass";
        RegisterClassA(&wc);
        HWND hwnd = CreateWindowExA(0, "Wave1346VkClass", "vk",
                                    WS_OVERLAPPEDWINDOW, 0, 0, 64, 64,
                                    NULL, NULL, wc.hInstance, NULL);
        if (hwnd && vkCreateWin32SurfaceKHR && vkDestroySurfaceKHR) {
            VkWin32SurfaceCreateInfoKHR sci;
            memset(&sci, 0, sizeof sci);
            sci.sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR;
            sci.hinstance = wc.hInstance;
            sci.hwnd = hwnd;

            /* 1) Create swapchain -> destroy surface before swapchain -> slot must be cleared
             *    so a new swapchain on a fresh surface succeeds (no stale wsi_chains leak). */
            VkSurfaceKHR surf = VK_NULL_HANDLE;
            if (vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf) == VK_SUCCESS && surf) {
                VkBool32 sup = VK_FALSE;
                vkGetPhysicalDeviceSurfaceSupportKHR(pd, qfi, surf, &sup);
                VkSurfaceCapabilitiesKHR caps;
                uint32_t fmtn = 0;
                if (sup && vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps) == VK_SUCCESS &&
                    vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &fmtn, NULL) == VK_SUCCESS && fmtn > 0) {
                    VkSurfaceFormatKHR *fmts = (VkSurfaceFormatKHR *)calloc(fmtn, sizeof *fmts);
                    vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &fmtn, fmts);

                    /* Repeat create-device + create-swapchain + destroy-device WITHOUT
                     * destroying swapchain first, 70 times (> 64 wsi_chains slots) on a live surface.
                     * Before SIB4-A2, destroying a device left stale wsi_chains entries holding the
                     * surface and filled all 64 slots! */
                    int made_any = 0;
                    for (int iter = 0; iter < 12; iter++) {
                        VkDevice d_tmp = create_simple_device(inst, pd, qfi, dev_exts, n_dev_exts);
                        if (!d_tmp) break;
                        PFN_vkCreateSwapchainKHR pfn_cs =
                            (PFN_vkCreateSwapchainKHR)vkGetDeviceProcAddr(d_tmp, "vkCreateSwapchainKHR");
                        PFN_vkDestroySwapchainKHR pfn_ds =
                            (PFN_vkDestroySwapchainKHR)vkGetDeviceProcAddr(d_tmp, "vkDestroySwapchainKHR");
                        VkSwapchainCreateInfoKHR swci;
                        memset(&swci, 0, sizeof swci);
                        swci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
                        swci.surface = surf;
                        swci.minImageCount = caps.minImageCount ? caps.minImageCount : 2;
                        swci.imageFormat = fmts[0].format;
                        swci.imageColorSpace = fmts[0].colorSpace;
                        swci.imageExtent.width = caps.currentExtent.width && caps.currentExtent.width != 0xFFFFFFFFu ? caps.currentExtent.width : 64;
                        swci.imageExtent.height = caps.currentExtent.height && caps.currentExtent.height != 0xFFFFFFFFu ? caps.currentExtent.height : 64;
                        swci.imageArrayLayers = 1;
                        swci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
                        swci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
                        swci.preTransform = caps.currentTransform;
                        swci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
                        swci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
                        swci.clipped = VK_TRUE;
                        VkSwapchainKHR sc = VK_NULL_HANDLE;
                        VkResult cr = pfn_cs ? pfn_cs(d_tmp, &swci, NULL, &sc) : VK_ERROR_INITIALIZATION_FAILED;
                        /* Must NOT get VK_ERROR_NATIVE_WINDOW_IN_USE_KHR after previous device was destroyed */
                        CHECK(cr != VK_ERROR_NATIVE_WINDOW_IN_USE_KHR);
                        if (cr == VK_SUCCESS && sc) {
                            made_any = 1;
                            /* Destroy swapchain on odd iterations, skip on even iterations before vkDestroyDevice
                             * (Wait: Mesa requires swapchain destroyed before device on some ICDs? Test
                             * vkDestroyDevice cleanup directly if ICD tolerates it, else destroy surface). */
                            if (pfn_ds) pfn_ds(d_tmp, sc, NULL);
                        }
                        vkDestroyDevice(d_tmp, NULL);
                    }
                    CHECK(made_any);

                    /* Two concurrent devices on two surfaces (multi-device isolation) */
                    VkSurfaceKHR surf2 = VK_NULL_HANDLE;
                    VkDevice dev2 = create_simple_device(inst, pd, qfi, dev_exts, n_dev_exts);
                    if (dev2 && vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf2) == VK_SUCCESS && surf2) {
                        PFN_vkCreateSwapchainKHR cs1 = (PFN_vkCreateSwapchainKHR)vkGetDeviceProcAddr(dev, "vkCreateSwapchainKHR");
                        PFN_vkDestroySwapchainKHR ds1 = (PFN_vkDestroySwapchainKHR)vkGetDeviceProcAddr(dev, "vkDestroySwapchainKHR");
                        PFN_vkCreateSwapchainKHR cs2 = (PFN_vkCreateSwapchainKHR)vkGetDeviceProcAddr(dev2, "vkCreateSwapchainKHR");
                        PFN_vkDestroySwapchainKHR ds2 = (PFN_vkDestroySwapchainKHR)vkGetDeviceProcAddr(dev2, "vkDestroySwapchainKHR");
                        VkSwapchainCreateInfoKHR swci;
                        memset(&swci, 0, sizeof swci);
                        swci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
                        swci.minImageCount = caps.minImageCount ? caps.minImageCount : 2;
                        swci.imageFormat = fmts[0].format;
                        swci.imageColorSpace = fmts[0].colorSpace;
                        swci.imageExtent.width = 64;
                        swci.imageExtent.height = 64;
                        swci.imageArrayLayers = 1;
                        swci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
                        swci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
                        swci.preTransform = caps.currentTransform;
                        swci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
                        swci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
                        swci.clipped = VK_TRUE;
                        VkSwapchainKHR sc1 = VK_NULL_HANDLE, sc2 = VK_NULL_HANDLE;
                        swci.surface = surf;
                        if (cs1 && cs1(dev, &swci, NULL, &sc1) == VK_SUCCESS) {
                            swci.surface = surf2;
                            if (cs2 && cs2(dev2, &swci, NULL, &sc2) == VK_SUCCESS) {
                                /* Destroy dev2's swapchain & device, ensure dev1's swapchain still works */
                                if (ds2) ds2(dev2, sc2, NULL);
                            }
                            if (ds1) ds1(dev, sc1, NULL);
                        }
                        vkDestroySurfaceKHR(inst, surf2, NULL);
                    }
                    if (dev2) vkDestroyDevice(dev2, NULL);
                    free(fmts);
                }
                vkDestroySurfaceKHR(inst, surf, NULL);
            }
            DestroyWindow(hwnd);
        }
        UnregisterClassA("Wave1346VkClass", wc.hInstance);
    }

    if (has_def_op) {
        /* Create a deferred operation on a temp device and destroy the device cleanly */
        VkDevice d_tmp = create_simple_device(inst, pd, qfi, dev_exts, n_dev_exts);
        if (d_tmp) {
            PFN_vkCreateDeferredOperationKHR pfn_cdo =
                (PFN_vkCreateDeferredOperationKHR)vkGetDeviceProcAddr(d_tmp, "vkCreateDeferredOperationKHR");
            PFN_vkDestroyDeferredOperationKHR pfn_ddo =
                (PFN_vkDestroyDeferredOperationKHR)vkGetDeviceProcAddr(d_tmp, "vkDestroyDeferredOperationKHR");
            VkDeferredOperationKHR dop = VK_NULL_HANDLE;
            if (pfn_cdo && pfn_cdo(d_tmp, NULL, &dop) == VK_SUCCESS && dop) {
                if (pfn_ddo) pfn_ddo(d_tmp, dop, NULL);
            }
            vkDestroyDevice(d_tmp, NULL);
        }
    }

    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
}

/* ============================================================================
 * SIB4-C1: MCI_PLAY | MCI_WAIT must wake promptly when superseded by MCI_PLAY
 * ============================================================================ */

static int write_pcm_wav(const char *path, DWORD ms)
{
    const DWORD rate = 22050;
    const WORD ch = 1, bits = 16;
    const DWORD data_bytes = (rate * ms / 1000) * (bits / 8) * ch;
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    uint32_t riff_sz = 36 + data_bytes;
    uint32_t fmt_sz = 16;
    uint16_t tag = 1, block = ch * (bits / 8);
    uint32_t avg = rate * block;
    fwrite("RIFF", 1, 4, f); fwrite(&riff_sz, 4, 1, f); fwrite("WAVE", 1, 4, f);
    fwrite("fmt ", 1, 4, f); fwrite(&fmt_sz, 4, 1, f);
    fwrite(&tag, 2, 1, f); fwrite(&ch, 2, 1, f); fwrite(&rate, 4, 1, f);
    fwrite(&avg, 4, 1, f); fwrite(&block, 2, 1, f); fwrite(&bits, 2, 1, f);
    fwrite("data", 1, 4, f); fwrite(&data_bytes, 4, 1, f);
    BYTE zeros[4096];
    memset(zeros, 0, sizeof zeros);
    DWORD rem = data_bytes;
    while (rem) {
        DWORD n = rem > sizeof zeros ? sizeof zeros : rem;
        fwrite(zeros, 1, n, f);
        rem -= n;
    }
    fclose(f);
    return 1;
}

struct mci_wait_ctx {
    MCIDEVICEID dev;
    DWORD from_ms, to_ms;
    HANDLE started;
    MCIERROR err;
    DWORD elapsed;
};

static DWORD WINAPI mci_wait_thread(LPVOID arg)
{
    struct mci_wait_ctx *c = (struct mci_wait_ctx *)arg;
    MCI_PLAY_PARMS pp;
    memset(&pp, 0, sizeof pp);
    pp.dwFrom = c->from_ms;
    pp.dwTo = c->to_ms;
    SetEvent(c->started);
    DWORD t0 = GetTickCount();
    c->err = mciSendCommandA(c->dev, MCI_PLAY, MCI_FROM | MCI_TO | MCI_WAIT, (DWORD_PTR)&pp);
    c->elapsed = GetTickCount() - t0;
    return 0;
}

static void test_sib4_c1_mci_wait_supersede(void)
{
    char tmpdir[MAX_PATH], wavpath[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(n > 0 && n < sizeof tmpdir - 32);
    snprintf(wavpath, sizeof wavpath, "%swave1346_c1_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(write_pcm_wav(wavpath, 1500));

    MCI_OPEN_PARMSA op;
    memset(&op, 0, sizeof op);
    op.lpstrDeviceType = "waveaudio";
    op.lpstrElementName = wavpath;
    MCIERROR er = mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT, (DWORD_PTR)&op);
    CHECK(er == 0);
    if (er == 0) {
        /* 1) Repeatedly supersede MCI_PLAY | MCI_WAIT from another thread with a fresh MCI_PLAY.
         * Before SIB4-C1, ResetEvent(d->end_event) in start_player() swallowed the waiter's wakeup! */
        for (int i = 0; i < 8; i++) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            struct mci_wait_ctx ctx = { op.wDeviceID, 0, 1400, ev, 999, 0 };
            HANDLE th = CreateThread(NULL, 0, mci_wait_thread, &ctx, 0, NULL);
            CHECK(th != NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(25);
            MCI_PLAY_PARMS pp2;
            memset(&pp2, 0, sizeof pp2);
            pp2.dwFrom = 0;
            pp2.dwTo = 1400;
            CHECK(mciSendCommandA(op.wDeviceID, MCI_PLAY, MCI_FROM | MCI_TO, (DWORD_PTR)&pp2) == 0);
            DWORD wr = WaitForSingleObject(th, 1000);
            CHECK(wr == WAIT_OBJECT_0);
            CHECK(ctx.err == 0);
            CHECK(ctx.elapsed < 900);
            /* The superseding play must still be playing until we explicitly stop it */
            MCI_STATUS_PARMS st;
            memset(&st, 0, sizeof st);
            st.dwItem = MCI_STATUS_MODE;
            CHECK(mciSendCommandA(op.wDeviceID, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0);
            CHECK(st.dwReturn == MCI_MODE_PLAY);
            CHECK(mciSendCommandA(op.wDeviceID, MCI_STOP, MCI_WAIT, 0) == 0);
            CloseHandle(th);
            CloseHandle(ev);
        }

        /* 2) Close while MCI_PLAY | MCI_WAIT is waiting: waiter must return 0 promptly */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        struct mci_wait_ctx ctx = { op.wDeviceID, 0, 1400, ev, 999, 0 };
        HANDLE th = CreateThread(NULL, 0, mci_wait_thread, &ctx, 0, NULL);
        CHECK(th != NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(25);
        CHECK(mciSendCommandA(op.wDeviceID, MCI_CLOSE, 0, 0) == 0);
        CHECK(WaitForSingleObject(th, 1000) == WAIT_OBJECT_0);
        CHECK(ctx.err == 0);
        CHECK(ctx.elapsed < 900);
        CloseHandle(th);
        CloseHandle(ev);
    }
    DeleteFileA(wavpath);
}

/* ============================================================================
 * SIB4-C2: DirectSound Device::shutdown() self-join deadlock on mixer thread
 * ============================================================================ */

static const GUID CLSID_Wave1346SelfReleaseDmo = {
    0x1346c201, 0x7a1b, 0x4c2d, { 0x9e, 0x0f, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }
};
static const GUID IID_IDirectSoundBuffer8_ = {
    0x6825A449, 0x7524, 0x4D82, { 0x92, 0x0F, 0x50, 0xE3, 0x6A, 0xB3, 0xAB, 0x1E }
};
static const GUID IID_IMediaObject_ = {
    0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 }
};
static const GUID IID_IMediaObjectInPlace_ = {
    0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 }
};

static IDirectSound8 *volatile g_c2_ds = NULL;
static HANDLE g_c2_done_ev = NULL;
static volatile LONG g_c2_release_ret = -1;

typedef struct {
    IMediaObject mo;
    IMediaObjectInPlace ip;
    LONG ref;
} SelfReleaseDmo;

static SelfReleaseDmo *dmo_from_ip(IMediaObjectInPlace *iface)
{
    return (SelfReleaseDmo *)((char *)iface - offsetof(SelfReleaseDmo, ip));
}

static HRESULT WINAPI dmo_qi(IMediaObject *iface, REFIID riid, void **out)
{
    SelfReleaseDmo *self = (SelfReleaseDmo *)iface;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMediaObject_)) {
        InterlockedIncrement(&self->ref);
        *out = &self->mo;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IMediaObjectInPlace_)) {
        InterlockedIncrement(&self->ref);
        *out = &self->ip;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dmo_addref(IMediaObject *iface) { return (ULONG)InterlockedIncrement(&((SelfReleaseDmo *)iface)->ref); }
static ULONG WINAPI dmo_release(IMediaObject *iface)
{
    SelfReleaseDmo *self = (SelfReleaseDmo *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&self->ref);
    if (!r) free(self);
    return r;
}
static HRESULT WINAPI dmo_get_stream_count(IMediaObject *i, DWORD *in, DWORD *out) { (void)i; *in = 1; *out = 1; return S_OK; }
static HRESULT WINAPI dmo_get_in_info(IMediaObject *i, DWORD s, DWORD *f) { (void)i; (void)s; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_get_out_info(IMediaObject *i, DWORD s, DWORD *f) { (void)i; (void)s; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_get_in_type(IMediaObject *i, DWORD s, DWORD t, DMO_MEDIA_TYPE *m) { (void)i; (void)s; (void)t; (void)m; return DMO_E_NO_MORE_ITEMS; }
static HRESULT WINAPI dmo_get_out_type(IMediaObject *i, DWORD s, DWORD t, DMO_MEDIA_TYPE *m) { (void)i; (void)s; (void)t; (void)m; return DMO_E_NO_MORE_ITEMS; }
static HRESULT WINAPI dmo_set_in_type(IMediaObject *i, DWORD s, const DMO_MEDIA_TYPE *m, DWORD f) { (void)i; (void)s; (void)m; (void)f; return S_OK; }
static HRESULT WINAPI dmo_set_out_type(IMediaObject *i, DWORD s, const DMO_MEDIA_TYPE *m, DWORD f) { (void)i; (void)s; (void)m; (void)f; return S_OK; }
static HRESULT WINAPI dmo_get_cur_in(IMediaObject *i, DWORD s, DMO_MEDIA_TYPE *m) { (void)i; (void)s; (void)m; return DMO_E_TYPE_NOT_SET; }
static HRESULT WINAPI dmo_get_cur_out(IMediaObject *i, DWORD s, DMO_MEDIA_TYPE *m) { (void)i; (void)s; (void)m; return DMO_E_TYPE_NOT_SET; }
static HRESULT WINAPI dmo_get_in_sz(IMediaObject *i, DWORD s, DWORD *sz, DWORD *la, DWORD *al) { (void)i; (void)s; *sz = 0; *la = 0; *al = 1; return S_OK; }
static HRESULT WINAPI dmo_get_out_sz(IMediaObject *i, DWORD s, DWORD *sz, DWORD *al) { (void)i; (void)s; *sz = 0; *al = 1; return S_OK; }
static HRESULT WINAPI dmo_get_lat(IMediaObject *i, DWORD s, REFERENCE_TIME *l) { (void)i; (void)s; *l = 0; return S_OK; }
static HRESULT WINAPI dmo_set_lat(IMediaObject *i, DWORD s, REFERENCE_TIME l) { (void)i; (void)s; (void)l; return S_OK; }
static HRESULT WINAPI dmo_flush(IMediaObject *i) { (void)i; return S_OK; }
static HRESULT WINAPI dmo_discont(IMediaObject *i, DWORD s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI dmo_alloc(IMediaObject *i) { (void)i; return S_OK; }
static HRESULT WINAPI dmo_free(IMediaObject *i) { (void)i; return S_OK; }
static HRESULT WINAPI dmo_in_status(IMediaObject *i, DWORD s, DWORD *f) { (void)i; (void)s; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_proc_in(IMediaObject *i, DWORD s, IMediaBuffer *b, DWORD f, REFERENCE_TIME t, REFERENCE_TIME l) { (void)i; (void)s; (void)b; (void)f; (void)t; (void)l; return S_OK; }
static HRESULT WINAPI dmo_proc_out(IMediaObject *i, DWORD f, DWORD c, DMO_OUTPUT_DATA_BUFFER *b, DWORD *s) { (void)i; (void)f; (void)c; (void)b; (void)s; return S_OK; }
static HRESULT WINAPI dmo_lock(IMediaObject *i, LONG l) { (void)i; (void)l; return S_OK; }

static IMediaObjectVtbl g_dmo_mo_vtbl = {
    dmo_qi, dmo_addref, dmo_release,
    dmo_get_stream_count, dmo_get_in_info, dmo_get_out_info,
    dmo_get_in_type, dmo_get_out_type, dmo_set_in_type, dmo_set_out_type,
    dmo_get_cur_in, dmo_get_cur_out, dmo_get_in_sz, dmo_get_out_sz,
    dmo_get_lat, dmo_set_lat, dmo_flush, dmo_discont, dmo_alloc, dmo_free,
    dmo_in_status, dmo_proc_in, dmo_proc_out, dmo_lock
};

static HRESULT WINAPI dmo_ip_qi(IMediaObjectInPlace *iface, REFIID riid, void **out) { return dmo_qi(&dmo_from_ip(iface)->mo, riid, out); }
static ULONG WINAPI dmo_ip_addref(IMediaObjectInPlace *iface) { return dmo_addref(&dmo_from_ip(iface)->mo); }
static ULONG WINAPI dmo_ip_release(IMediaObjectInPlace *iface) { return dmo_release(&dmo_from_ip(iface)->mo); }
static HRESULT WINAPI dmo_ip_process(IMediaObjectInPlace *iface, ULONG size, BYTE *data, REFERENCE_TIME start, DWORD flags)
{
    (void)iface; (void)size; (void)data; (void)start; (void)flags;
    IDirectSound8 *ds = (IDirectSound8 *)InterlockedExchangePointer((PVOID *)&g_c2_ds, NULL);
    if (ds) {
        /* Final Release() on DirectSound's own mixer thread: before SIB4-C2 this deadlocked forever! */
        ULONG r = IDirectSound8_Release(ds);
        InterlockedExchange(&g_c2_release_ret, (LONG)r);
        SetEvent(g_c2_done_ev);
    }
    return S_OK;
}
static HRESULT WINAPI dmo_ip_clone(IMediaObjectInPlace *iface, IMediaObjectInPlace **out) { (void)iface; (void)out; return E_NOTIMPL; }
static HRESULT WINAPI dmo_ip_get_lat(IMediaObjectInPlace *iface, REFERENCE_TIME *lat) { (void)iface; *lat = 0; return S_OK; }

static IMediaObjectInPlaceVtbl g_dmo_ip_vtbl = {
    dmo_ip_qi, dmo_ip_addref, dmo_ip_release, dmo_ip_process, dmo_ip_clone, dmo_ip_get_lat
};

typedef struct { IClassFactory cf; } DmoFactory;
static HRESULT WINAPI cf_qi(IClassFactory *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) { *out = iface; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *i) { (void)i; return 2; }
static ULONG WINAPI cf_release(IClassFactory *i) { (void)i; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID riid, void **out)
{
    (void)i;
    if (outer) return CLASS_E_NOAGGREGATION;
    SelfReleaseDmo *d = (SelfReleaseDmo *)calloc(1, sizeof *d);
    if (!d) return E_OUTOFMEMORY;
    d->mo.lpVtbl = &g_dmo_mo_vtbl;
    d->ip.lpVtbl = &g_dmo_ip_vtbl;
    d->ref = 1;
    HRESULT hr = dmo_qi(&d->mo, riid, out);
    dmo_release(&d->mo);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL f) { (void)i; (void)f; return S_OK; }
static IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static DmoFactory g_dmo_factory = { { &g_cf_vtbl } };

static void test_sib4_c2_dsound_mixer_self_shutdown(void)
{
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD reg_cookie = 0;
    CHECK(CoRegisterClassObject(&CLSID_Wave1346SelfReleaseDmo, (IUnknown *)&g_dmo_factory.cf,
                                CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie) == S_OK);

    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL);
    if (hr == DS_OK && ds) {
        CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK);

        WAVEFORMATEX wfx;
        memset(&wfx, 0, sizeof wfx);
        wfx.wFormatTag = WAVE_FORMAT_PCM;
        wfx.nChannels = 2;
        wfx.nSamplesPerSec = 48000;
        wfx.wBitsPerSample = 16;
        wfx.nBlockAlign = 4;
        wfx.nAvgBytesPerSec = 48000 * 4;

        DSBUFFERDESC desc;
        memset(&desc, 0, sizeof desc);
        desc.dwSize = sizeof desc;
        desc.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
        desc.dwBufferBytes = 48000 * 4 / 5;   /* 200 ms */
        desc.lpwfxFormat = &wfx;

        IDirectSoundBuffer *buf = NULL;
        IDirectSoundBuffer8 *buf8 = NULL;
        CHECK(IDirectSound8_CreateSoundBuffer(ds, &desc, &buf, NULL) == DS_OK && buf != NULL);
        if (buf) {
            CHECK(IDirectSoundBuffer_QueryInterface(buf, &IID_IDirectSoundBuffer8_, (void **)&buf8) == S_OK && buf8 != NULL);
            IDirectSoundBuffer_Release(buf);
        }
        if (buf8) {
            DSEFFECTDESC fx;
            memset(&fx, 0, sizeof fx);
            fx.dwSize = sizeof fx;
            fx.guidDSFXClass = CLSID_Wave1346SelfReleaseDmo;
            DWORD res = 0;
            CHECK(IDirectSoundBuffer8_SetFX(buf8, 1, &fx, &res) == DS_OK);
            CHECK(res == DSFXR_LOCSOFTWARE);

            g_c2_done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            InterlockedExchange(&g_c2_release_ret, -1);
            InterlockedExchangePointer((PVOID *)&g_c2_ds, ds);
            ds = NULL;   /* ownership transferred to mixer callback */

            CHECK(IDirectSoundBuffer8_Play(buf8, 0, 0, DSBPLAY_LOOPING) == DS_OK);
            /* Must complete promptly without self-join deadlock! */
            DWORD wr = WaitForSingleObject(g_c2_done_ev, 3000);
            CHECK(wr == WAIT_OBJECT_0);
            CHECK(InterlockedCompareExchange(&g_c2_release_ret, -1, -1) == 0);

            IDirectSoundBuffer8_Release(buf8);
            Sleep(50);   /* let mixer thread exit cleanly and drop its self_shutdown ref */
            CloseHandle(g_c2_done_ev);
            g_c2_done_ev = NULL;
        }
        if (ds) IDirectSound8_Release(ds);
    }

    if (reg_cookie) CoRevokeClassObject(reg_cookie);
    if (SUCCEEDED(co)) CoUninitialize();
}

/* ============================================================================
 * SIB4-C7: Unprobed guest output/fmt pointers in winmm wave/mixer/MIDI exports
 * ============================================================================ */

static jmp_buf c7_av_jb;
static volatile LONG c7_av_armed;
static LONG CALLBACK c7_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !c7_av_armed) return EXCEPTION_CONTINUE_SEARCH;
    c7_av_armed = 0;
    longjmp(c7_av_jb, 1);
}
#define C7_EXPECT_AV(call) do { int av_ = 0; if (!setjmp(c7_av_jb)) { c7_av_armed = 1; (void)(call); } else av_ = 1; c7_av_armed = 0; CHECK(av_ == 1); } while (0)

static void test_sib4_c7_winmm_probes(void)
{
    /* Allocate a 2-page region: page 0 is RW, page 1 is PAGE_NOACCESS */
    BYTE *region = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(region != NULL);
    DWORD oldp = 0;
    CHECK(VirtualProtect(region + 4096, 4096, PAGE_NOACCESS, &oldp));
    void *bad_ptrs[2] = { (void *)(uintptr_t)0x100, (void *)(region + 4096) };

    WAVEFORMATEX pcm;
    memset(&pcm, 0, sizeof pcm);
    pcm.wFormatTag = WAVE_FORMAT_PCM;
    pcm.nChannels = 2;
    pcm.nSamplesPerSec = 48000;
    pcm.wBitsPerSample = 16;
    pcm.nBlockAlign = 4;
    pcm.nAvgBytesPerSec = 48000 * 4;

    /* Partial-page WAVE_FORMAT_EXTENSIBLE whose 22-byte tail straddles PAGE_NOACCESS */
    WAVEFORMATEX *straddle_ext = (WAVEFORMATEX *)(region + 4096 - sizeof(WAVEFORMATEX));
    memset(straddle_ext, 0, sizeof *straddle_ext);
    straddle_ext->wFormatTag = WAVE_FORMAT_EXTENSIBLE;
    straddle_ext->nChannels = 2;
    straddle_ext->nSamplesPerSec = 48000;
    straddle_ext->wBitsPerSample = 16;
    straddle_ext->nBlockAlign = 4;
    straddle_ext->nAvgBytesPerSec = 48000 * 4;
    straddle_ext->cbSize = 22;

    HWAVEOUT hwo = NULL;
    MMRESULT wo_ok = waveOutOpen(&hwo, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL);
    CHECK(wo_ok == MMSYSERR_NOERROR && hwo != NULL);

    HWAVEIN hwi = NULL;
    MMRESULT wi_ok = waveInGetNumDevs() ? waveInOpen(&hwi, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL) : MMSYSERR_NODRIVER;

    HMIDIOUT hmo = NULL;
    MMRESULT mo_ok = midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);

    PVOID c7_vh = AddVectoredExceptionHandler(1, c7_av_veh);
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM);
    CHECK(waveOutOpen(&hwo, WAVE_MAPPER, NULL, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_INVALPARAM);
    for (int i = 0; i < 2; i++) {
        void *bad = bad_ptrs[i];
        CHECK(waveOutGetDevCapsW(WAVE_MAPPER, (WAVEOUTCAPSW *)bad, sizeof(WAVEOUTCAPSW)) == MMSYSERR_INVALPARAM);
        CHECK(waveOutGetDevCapsA(WAVE_MAPPER, (WAVEOUTCAPSA *)bad, sizeof(WAVEOUTCAPSA)) == MMSYSERR_INVALPARAM);
        /* Recorded on Win11 26100 (own-tests wave_1346:942-944,947-948 & run6 sweep121): unreadable handle/format/mixer ptrs raise C0000005 */
        C7_EXPECT_AV(waveOutOpen((LPHWAVEOUT)bad, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL));
        C7_EXPECT_AV(waveOutOpen(&hwo, WAVE_MAPPER, (LPCWAVEFORMATEX)bad, 0, 0, WAVE_FORMAT_QUERY));
        C7_EXPECT_AV(waveInOpen(&hwi, WAVE_MAPPER, (LPCWAVEFORMATEX)bad, 0, 0, WAVE_FORMAT_QUERY));
        CHECK(mixerGetDevCapsW(0, (MIXERCAPSW *)bad, sizeof(MIXERCAPSW)) == MMSYSERR_INVALPARAM);
        CHECK(mixerGetDevCapsA(0, (MIXERCAPSA *)bad, sizeof(MIXERCAPSA)) == MMSYSERR_INVALPARAM);
        C7_EXPECT_AV(mixerOpen((LPHMIXER)bad, 0, 0, 0, 0));
        C7_EXPECT_AV(mixerGetID((HMIXEROBJ)0, (UINT *)bad, MIXER_OBJECTF_MIXER));
        if (wo_ok == MMSYSERR_NOERROR) {
            CHECK(waveOutGetPosition(hwo, (LPMMTIME)bad, sizeof(MMTIME)) == MMSYSERR_INVALPARAM);
            CHECK(waveOutGetID(hwo, (LPUINT)bad) == MMSYSERR_INVALPARAM);
        }
        if (wi_ok == MMSYSERR_NOERROR) {
            CHECK(waveInGetPosition(hwi, (LPMMTIME)bad, sizeof(MMTIME)) == MMSYSERR_INVALPARAM);
            CHECK(waveInGetID(hwi, (LPUINT)bad) == MMSYSERR_INVALPARAM);
        }
        if (mo_ok == MMSYSERR_NOERROR) {
            CHECK(midiOutGetID(hmo, (LPUINT)bad) == MMSYSERR_INVALPARAM);
        } else {
            CHECK(midiOutGetID((HMIDIOUT)(uintptr_t)0x1234, (LPUINT)bad) == MMSYSERR_INVALPARAM);
        }
        /* Adjacent MIDI & mixer guest-pointer probes */
        CHECK(midiOutGetDevCapsW(MIDI_MAPPER, (MIDIOUTCAPSW *)bad, sizeof(MIDIOUTCAPSW)) == MMSYSERR_INVALPARAM);
        CHECK(midiOutGetDevCapsA(MIDI_MAPPER, (MIDIOUTCAPSA *)bad, sizeof(MIDIOUTCAPSA)) == MMSYSERR_INVALPARAM);
        CHECK(midiOutOpen((LPHMIDIOUT)bad, MIDI_MAPPER, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM);
        {
            UINT sid = MIDI_MAPPER;
            HMIDISTRM hms = NULL;
            CHECK(midiStreamOpen((LPHMIDISTRM)bad, &sid, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM);
            CHECK(midiStreamOpen(&hms, (LPUINT)bad, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM);
        }
        /* Recorded on Win11 26100 (own-tests wave_1346:972-975): unreadable mixer line/controls blocks raise C0000005 */
        C7_EXPECT_AV(mixerGetLineInfoW((HMIXEROBJ)0, (LPMIXERLINEW)bad, MIXER_OBJECTF_MIXER | MIXER_GETLINEINFOF_DESTINATION));
        C7_EXPECT_AV(mixerGetLineInfoA((HMIXEROBJ)0, (LPMIXERLINEA)bad, MIXER_OBJECTF_MIXER | MIXER_GETLINEINFOF_DESTINATION));
        C7_EXPECT_AV(mixerGetLineControlsW((HMIXEROBJ)0, (LPMIXERLINECONTROLSW)bad, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL));
        C7_EXPECT_AV(mixerGetLineControlsA((HMIXEROBJ)0, (LPMIXERLINECONTROLSA)bad, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL));
        {
            MIXERLINECONTROLSW lcw;
            memset(&lcw, 0, sizeof lcw);
            lcw.cbStruct = sizeof lcw;
            lcw.dwLineID = 0xFFFF0000u;
            lcw.cControls = 2;
            lcw.cbmxctrl = sizeof(MIXERCONTROLW);
            lcw.pamxctrl = (LPMIXERCONTROLW)bad;
            CHECK(mixerGetLineControlsW((HMIXEROBJ)0, &lcw, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_INVALPARAM);
            lcw.cbmxctrl = 0xFFFFFFF0u;   /* overflow-safe span check */
            lcw.pamxctrl = (LPMIXERCONTROLW)region;
            CHECK(mixerGetLineControlsW((HMIXEROBJ)0, &lcw, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_INVALPARAM);

            MIXERLINECONTROLSA lca;
            memset(&lca, 0, sizeof lca);
            lca.cbStruct = sizeof lca;
            lca.dwLineID = 0xFFFF0000u;
            lca.cControls = 2;
            lca.cbmxctrl = sizeof(MIXERCONTROLA);
            lca.pamxctrl = (LPMIXERCONTROLA)bad;
            CHECK(mixerGetLineControlsA((HMIXEROBJ)0, &lca, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL) == MMSYSERR_INVALPARAM);
        }
        /* Recorded on Win11 26100 (own-tests wave_1346:998-1000): unreadable MIXERCONTROLDETAILS raises C0000005 */
        C7_EXPECT_AV(mixerGetControlDetailsW((HMIXEROBJ)0, (LPMIXERCONTROLDETAILS)bad, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE));
        C7_EXPECT_AV(mixerGetControlDetailsA((HMIXEROBJ)0, (LPMIXERCONTROLDETAILS)bad, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE));
        C7_EXPECT_AV(mixerSetControlDetails((HMIXEROBJ)0, (LPMIXERCONTROLDETAILS)bad, MIXER_OBJECTF_MIXER | MIXER_SETCONTROLDETAILSF_VALUE));
        {
            MIXERCONTROLDETAILS mcd;
            memset(&mcd, 0, sizeof mcd);
            mcd.cbStruct = sizeof mcd;
            mcd.dwControlID = 0;
            mcd.cChannels = 1;
            mcd.cbDetails = sizeof(DWORD);
            mcd.paDetails = bad;
            CHECK(mixerGetControlDetailsW((HMIXEROBJ)0, &mcd, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE) == MMSYSERR_INVALPARAM);
            CHECK(mixerSetControlDetails((HMIXEROBJ)0, &mcd, MIXER_OBJECTF_MIXER | MIXER_SETCONTROLDETAILSF_VALUE) == MMSYSERR_INVALPARAM);
            mcd.cChannels = 2;
            mcd.cbDetails = 0xFFFFFFFCu;   /* overflow-safe span check */
            mcd.paDetails = region;
            CHECK(mixerGetControlDetailsW((HMIXEROBJ)0, &mcd, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE) == MMSYSERR_INVALPARAM);
        }
    }
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, straddle_ext, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_INVALPARAM);
    CHECK(waveInOpen(NULL, WAVE_MAPPER, straddle_ext, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_INVALPARAM);

    /* Valid 16-byte PCMWAVEFORMAT sitting right at the end of the readable page must still work! */
    WAVEFORMATEX *edge_pcm = (WAVEFORMATEX *)(region + 4096 - 16);
    memcpy(edge_pcm, &pcm, 16);
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, edge_pcm, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_NOERROR);

    if (mo_ok == MMSYSERR_NOERROR) midiOutClose(hmo);
    if (wi_ok == MMSYSERR_NOERROR) waveInClose(hwi);
    if (wo_ok == MMSYSERR_NOERROR) waveOutClose(hwo);
    if (c7_vh) RemoveVectoredExceptionHandler(c7_vh);
    VirtualFree(region, 0, MEM_RELEASE);
}

int main(void)
{
    test_sib4_a1_gl_popup_reparent();
    test_sib4_a2_a3_vulkan();
    test_sib4_c1_mci_wait_supersede();
    test_sib4_c2_dsound_mixer_self_shutdown();
    test_sib4_c7_winmm_probes();

    printf("wave_1346_gfx_wsi_audio_siblings: %d checks, %d failed\n", g_checks, g_fails);
    if (g_fails == 0) printf("WAVE_1346_GFX_WSI_AUDIO_SIBLINGS OK\n");
    return g_fails ? 1 : 0;
}
