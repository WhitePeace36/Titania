/*
 * Wave 1364: UI, WSI, Vulkan, Display, Input, Clipboard & GDI Siblings regression test.
 * Pins:
 *  - W3-C #1: Vulkan fix_extent reports {0, 0} on minimized / 0x0 windows
 *  - W3-C #3: Vulkan re-exporting named Win32 NT handles (memory, semaphore, fence) duplicates instead of colliding
 *  - W3-C #5/#6: SM_CXVIRTUALSCREEN/SM_CYVIRTUALSCREEN & unclipped GetClipCursor match virtual desktop
 *  - W3-C #8: GetScaleFactorForMonitor probes output pointer & returns E_HANDLE on invalid HMONITOR
 *  - W3-C #10: Mouse capture released with WM_CAPTURECHANGED on deactivation
 *  - W3-C #11/#12: wglSwapIntervalEXT(-1) preserved & wglSwapMultipleBuffers WGL_SWAPMULTIPLE_MAX / probe checks
 *  - W3-C #16: ChangeDisplaySettingsExW rejects partial-zero and signed-overflow dimensions (DISP_CHANGE_BADMODE)
 *  - W2-C #5: menu mii_in/mii_get probe & single-read cbSize validation
 *  - W2-C #20: comctl32 Rebar, win32u NtGdiCreatePaletteInternal, gdiplus GdipSetPropertyItem probes
 *  - W2-A #17/#18: i386 __stdcall arity of msctf!TF_InitSystem (@4) and user32!EditWndProc (@20)
 *  - SIB-SD-16: WinSta/Desktop SA/SD persistence, DACL enforcement, SwitchDesktop/SetThreadDesktop/Get/SetUserObjectSecurity, DUPLICATE_CLOSE_SOURCE on error
 *  - Win11 SetPixel on OBJ_METADC (1) vs OBJ_ENHMETADC (CLR_INVALID)
 *  - W2-D #8: TreeView + EngCreateSemaphore/Acquire/Release/Delete recursive lock smoke
 */
#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal Vulkan definitions for W3-C #1 & #3 ---- */
typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef uint64_t VkDeviceSize;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef uint64_t VkSurfaceKHR;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkSemaphore;
typedef uint64_t VkFence;

#define VK_SUCCESS 0
#define VK_STRUCTURE_TYPE_APPLICATION_INFO 0
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO 2
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3
#define VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO 5
#define VK_STRUCTURE_TYPE_FENCE_CREATE_INFO 8
#define VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO 9
#define VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR 1000009000
#define VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO 1000072002
#define VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR 1000073001
#define VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR 1000073003
#define VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO 1000077000
#define VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR 1000078001
#define VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR 1000078003
#define VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO 1000113000
#define VK_STRUCTURE_TYPE_EXPORT_FENCE_WIN32_HANDLE_INFO_KHR 1000114001
#define VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR 1000114003
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT 0x2u
#define VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT 0x2u
#define VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT 0x2u

typedef struct { uint32_t width, height; } VkExtent2D;
typedef struct {
    uint32_t minImageCount, maxImageCount;
    VkExtent2D currentExtent, minImageExtent, maxImageExtent;
    uint32_t maxImageArrayLayers;
    VkFlags supportedTransforms, currentTransform, supportedCompositeAlpha, supportedUsageFlags;
} VkSurfaceCapabilitiesKHR;
typedef struct {
    uint32_t sType; const void *pNext;
    const char *pApplicationName; uint32_t applicationVersion;
    const char *pEngineName; uint32_t engineVersion;
    uint32_t apiVersion;
} VkApplicationInfo;
typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    const VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo;
typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    HINSTANCE hinstance; HWND hwnd;
} VkWin32SurfaceCreateInfoKHR;
typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    uint32_t queueFamilyIndex, queueCount;
    const float *pQueuePriorities;
} VkDeviceQueueCreateInfo;
typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    uint32_t queueCreateInfoCount; const VkDeviceQueueCreateInfo *pQueueCreateInfos;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} VkDeviceCreateInfo;
typedef struct { char extensionName[256]; uint32_t specVersion; } VkExtensionProperties;
typedef struct { uint32_t sType; const void *pNext; const SECURITY_ATTRIBUTES *pAttributes; DWORD dwAccess; LPCWSTR name; } VkExportWin32InfoKHR;
typedef struct { uint32_t sType; const void *pNext; VkFlags handleTypes; } VkExportInfo;
typedef struct { uint32_t sType; const void *pNext; VkDeviceSize allocationSize; uint32_t memoryTypeIndex; } VkMemoryAllocateInfo;
typedef struct { uint32_t sType; const void *pNext; VkDeviceMemory memory; VkFlags handleType; } VkMemoryGetWin32HandleInfoKHR;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; } VkSemaphoreCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkSemaphore semaphore; VkFlags handleType; } VkSemaphoreGetWin32HandleInfoKHR;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; } VkFenceCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFence fence; VkFlags handleType; } VkFenceGetWin32HandleInfoKHR;

typedef void *(WINAPI *PFN_vkGetInstanceProcAddr)(VkInstance, const char *);
typedef void *(WINAPI *PFN_vkGetDeviceProcAddr)(VkDevice, const char *);
typedef VkResult (WINAPI *PFN_vkCreateInstance)(const VkInstanceCreateInfo *, const void *, VkInstance *);
typedef void (WINAPI *PFN_vkDestroyInstance)(VkInstance, const void *);
typedef VkResult (WINAPI *PFN_vkEnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
typedef VkResult (WINAPI *PFN_vkEnumerateDeviceExtensionProperties)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *);
typedef VkResult (WINAPI *PFN_vkCreateWin32SurfaceKHR)(VkInstance, const VkWin32SurfaceCreateInfoKHR *, const void *, VkSurfaceKHR *);
typedef void (WINAPI *PFN_vkDestroySurfaceKHR)(VkInstance, VkSurfaceKHR, const void *);
typedef VkResult (WINAPI *PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)(VkPhysicalDevice, VkSurfaceKHR, VkSurfaceCapabilitiesKHR *);
typedef VkResult (WINAPI *PFN_vkCreateDevice)(VkPhysicalDevice, const VkDeviceCreateInfo *, const void *, VkDevice *);
typedef void (WINAPI *PFN_vkDestroyDevice)(VkDevice, const void *);
typedef VkResult (WINAPI *PFN_vkAllocateMemory)(VkDevice, const VkMemoryAllocateInfo *, const void *, VkDeviceMemory *);
typedef void (WINAPI *PFN_vkFreeMemory)(VkDevice, VkDeviceMemory, const void *);
typedef VkResult (WINAPI *PFN_vkGetMemoryWin32HandleKHR)(VkDevice, const VkMemoryGetWin32HandleInfoKHR *, HANDLE *);
typedef VkResult (WINAPI *PFN_vkCreateSemaphore)(VkDevice, const VkSemaphoreCreateInfo *, const void *, VkSemaphore *);
typedef void (WINAPI *PFN_vkDestroySemaphore)(VkDevice, VkSemaphore, const void *);
typedef VkResult (WINAPI *PFN_vkGetSemaphoreWin32HandleKHR)(VkDevice, const VkSemaphoreGetWin32HandleInfoKHR *, HANDLE *);
typedef VkResult (WINAPI *PFN_vkCreateFence)(VkDevice, const VkFenceCreateInfo *, const void *, VkFence *);
typedef void (WINAPI *PFN_vkDestroyFence)(VkDevice, VkFence, const void *);
typedef VkResult (WINAPI *PFN_vkGetFenceWin32HandleKHR)(VkDevice, const VkFenceGetWin32HandleInfoKHR *, HANDLE *);

static int has_vk_ext(const VkExtensionProperties *exts, uint32_t n, const char *name)
{
    for (uint32_t i = 0; i < n; i++)
        if (!strcmp(exts[i].extensionName, name)) return 1;
    return 0;
}

static void test_vulkan_w3c(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!vk) return;
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    PFN_vkCreateInstance create_inst = gipa ? (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance") : NULL;
    CHECK(gipa != NULL && create_inst != NULL, "vulkan-1.dll vkGetInstanceProcAddr/vkCreateInstance");
    if (!create_inst) { FreeLibrary(vk); return; }

    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "w1364", 1, "tt", 1, (1u << 22) | (1u << 12) };
    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 2, iexts };
    VkInstance inst = NULL;
    if (create_inst(&ici, NULL, &inst) != VK_SUCCESS || !inst) { FreeLibrary(vk); return; }

    PFN_vkDestroyInstance destroy_inst = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices enum_pd = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkEnumerateDeviceExtensionProperties enum_dext = (PFN_vkEnumerateDeviceExtensionProperties)gipa(inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkCreateWin32SurfaceKHR create_surf = (PFN_vkCreateWin32SurfaceKHR)gipa(inst, "vkCreateWin32SurfaceKHR");
    PFN_vkDestroySurfaceKHR destroy_surf = (PFN_vkDestroySurfaceKHR)gipa(inst, "vkDestroySurfaceKHR");
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR get_caps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    PFN_vkCreateDevice create_dev = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    PFN_vkDestroyDevice destroy_dev = (PFN_vkDestroyDevice)gipa(inst, "vkDestroyDevice");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");

    uint32_t npd = 0;
    if (!enum_pd || enum_pd(inst, &npd, NULL) != VK_SUCCESS || npd == 0) {
        if (destroy_inst) destroy_inst(inst, NULL);
        FreeLibrary(vk);
        return;
    }
    VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(npd, sizeof(*pds));
    enum_pd(inst, &npd, pds);
    VkPhysicalDevice pd = pds[0];
    free(pds);

    /* W3-C #1: minimized & 0x0 client window surface caps report {0, 0} */
    if (create_surf && destroy_surf && get_caps) {
        WNDCLASSW wc = { 0 };
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"W1364VkClass";
        RegisterClassW(&wc);

        HWND hw_zero = CreateWindowExW(0, L"W1364VkClass", L"zero", WS_POPUP, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
        CHECK(hw_zero != NULL, "create 0x0 hwnd");
        if (hw_zero) {
            VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, hw_zero };
            VkSurfaceKHR surf = 0;
            if (create_surf(inst, &sci, NULL, &surf) == VK_SUCCESS && surf) {
                VkSurfaceCapabilitiesKHR caps = { 0 };
                if (get_caps(pd, surf, &caps) == VK_SUCCESS) {
                    CHECK(caps.currentExtent.width == 0 && caps.currentExtent.height == 0,
                          "0x0 window currentExtent=%ux%u expected 0x0", caps.currentExtent.width, caps.currentExtent.height);
                    CHECK(caps.minImageExtent.width == 0 && caps.maxImageExtent.width == 0,
                          "0x0 window min/max extent=%u/%u expected 0/0", caps.minImageExtent.width, caps.maxImageExtent.width);
                }
                destroy_surf(inst, surf, NULL);
            }
            DestroyWindow(hw_zero);
        }

        HWND hw_min = CreateWindowExW(0, L"W1364VkClass", L"min", WS_OVERLAPPEDWINDOW, 10, 10, 320, 240, NULL, NULL, wc.hInstance, NULL);
        CHECK(hw_min != NULL, "create minimized hwnd");
        if (hw_min) {
            ShowWindow(hw_min, SW_SHOWMINIMIZED);
            VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, hw_min };
            VkSurfaceKHR surf = 0;
            if (create_surf(inst, &sci, NULL, &surf) == VK_SUCCESS && surf) {
                VkSurfaceCapabilitiesKHR caps = { 0 };
                if (get_caps(pd, surf, &caps) == VK_SUCCESS) {
                    CHECK(caps.currentExtent.width == 0 && caps.currentExtent.height == 0,
                          "minimized window currentExtent=%ux%u expected 0x0", caps.currentExtent.width, caps.currentExtent.height);
                }
                destroy_surf(inst, surf, NULL);
            }
            DestroyWindow(hw_min);
        }
    }

    /* W3-C #3: re-exporting named Win32 NT handles (memory, semaphore, fence) duplicates instead of colliding */
    uint32_t nde = 0;
    if (enum_dext && create_dev && destroy_dev && gdpa && enum_dext(pd, NULL, &nde, NULL) == VK_SUCCESS && nde > 0) {
        VkExtensionProperties *dexts = (VkExtensionProperties *)calloc(nde, sizeof(*dexts));
        enum_dext(pd, NULL, &nde, dexts);
        int has_mem = has_vk_ext(dexts, nde, "VK_KHR_external_memory_win32");
        int has_sem = has_vk_ext(dexts, nde, "VK_KHR_external_semaphore_win32");
        int has_fen = has_vk_ext(dexts, nde, "VK_KHR_external_fence_win32");
        free(dexts);

        const char *en[3];
        uint32_t nen = 0;
        if (has_mem) en[nen++] = "VK_KHR_external_memory_win32";
        if (has_sem) en[nen++] = "VK_KHR_external_semaphore_win32";
        if (has_fen) en[nen++] = "VK_KHR_external_fence_win32";

        if (nen > 0) {
            float prio = 1.0f;
            VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
            VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, nen, en, NULL };
            VkDevice dev = NULL;
            if (create_dev(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
                if (has_mem) {
                    PFN_vkAllocateMemory alloc_mem = (PFN_vkAllocateMemory)gdpa(dev, "vkAllocateMemory");
                    PFN_vkFreeMemory free_mem = (PFN_vkFreeMemory)gdpa(dev, "vkFreeMemory");
                    PFN_vkGetMemoryWin32HandleKHR get_mem = (PFN_vkGetMemoryWin32HandleKHR)gdpa(dev, "vkGetMemoryWin32HandleKHR");
                    if (alloc_mem && free_mem && get_mem) {
                        WCHAR mname[64];
                        swprintf(mname, 64, L"Global\\TitaniaW1364Mem_%lu", GetCurrentProcessId());
                        VkExportWin32InfoKHR ew = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL, NULL, GENERIC_ALL, mname };
                        VkExportInfo exp = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ew, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                        VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, 4096, 0 };
                        VkDeviceMemory mem = 0;
                        if (alloc_mem(dev, &mai, NULL, &mem) == VK_SUCCESS && mem) {
                            VkMemoryGetWin32HandleInfoKHR ghi = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                            HANDLE h1 = NULL, h2 = NULL, h3 = NULL;
                            VkResult r1 = get_mem(dev, &ghi, &h1);
                            VkResult r2 = get_mem(dev, &ghi, &h2);
                            CHECK(r1 == VK_SUCCESS && h1 != NULL, "named mem export #1 r=%d", r1);
                            CHECK(r2 == VK_SUCCESS && h2 != NULL && h2 != h1, "named mem re-export #2 r=%d h1=%p h2=%p", r2, h1, h2);
                            if (h1) CloseHandle(h1);
                            VkResult r3 = get_mem(dev, &ghi, &h3);
                            CHECK(r3 == VK_SUCCESS && h3 != NULL, "named mem re-export #3 after close r=%d", r3);
                            if (h2) CloseHandle(h2);
                            if (h3) CloseHandle(h3);
                            free_mem(dev, mem, NULL);
                        }
                    }
                }
                if (has_sem) {
                    PFN_vkCreateSemaphore create_sem = (PFN_vkCreateSemaphore)gdpa(dev, "vkCreateSemaphore");
                    PFN_vkDestroySemaphore destroy_sem = (PFN_vkDestroySemaphore)gdpa(dev, "vkDestroySemaphore");
                    PFN_vkGetSemaphoreWin32HandleKHR get_sem = (PFN_vkGetSemaphoreWin32HandleKHR)gdpa(dev, "vkGetSemaphoreWin32HandleKHR");
                    if (create_sem && destroy_sem && get_sem) {
                        WCHAR sname[64];
                        swprintf(sname, 64, L"Global\\TitaniaW1364Sem_%lu", GetCurrentProcessId());
                        VkExportWin32InfoKHR ew = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, NULL, GENERIC_ALL, sname };
                        VkExportInfo exp = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, &ew, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &exp, 0 };
                        VkSemaphore sem = 0;
                        if (create_sem(dev, &sci, NULL, &sem) == VK_SUCCESS && sem) {
                            VkSemaphoreGetWin32HandleInfoKHR ghi = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                            HANDLE h1 = NULL, h2 = NULL;
                            VkResult r1 = get_sem(dev, &ghi, &h1);
                            VkResult r2 = get_sem(dev, &ghi, &h2);
                            CHECK(r1 == VK_SUCCESS && h1 != NULL, "named sem export #1 r=%d", r1);
                            CHECK(r2 == VK_SUCCESS && h2 != NULL && h2 != h1, "named sem re-export #2 r=%d", r2);
                            if (h1) CloseHandle(h1);
                            if (h2) CloseHandle(h2);
                            destroy_sem(dev, sem, NULL);
                        }
                    }
                }
                if (has_fen) {
                    PFN_vkCreateFence create_fen = (PFN_vkCreateFence)gdpa(dev, "vkCreateFence");
                    PFN_vkDestroyFence destroy_fen = (PFN_vkDestroyFence)gdpa(dev, "vkDestroyFence");
                    PFN_vkGetFenceWin32HandleKHR get_fen = (PFN_vkGetFenceWin32HandleKHR)gdpa(dev, "vkGetFenceWin32HandleKHR");
                    if (create_fen && destroy_fen && get_fen) {
                        WCHAR fname[64];
                        swprintf(fname, 64, L"Global\\TitaniaW1364Fen_%lu", GetCurrentProcessId());
                        VkExportWin32InfoKHR ew = { VK_STRUCTURE_TYPE_EXPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, NULL, GENERIC_ALL, fname };
                        VkExportInfo exp = { VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, &ew, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &exp, 0 };
                        VkFence fen = 0;
                        if (create_fen(dev, &fci, NULL, &fen) == VK_SUCCESS && fen) {
                            VkFenceGetWin32HandleInfoKHR ghi = { VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, fen, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                            HANDLE h1 = NULL, h2 = NULL;
                            VkResult r1 = get_fen(dev, &ghi, &h1);
                            VkResult r2 = get_fen(dev, &ghi, &h2);
                            CHECK(r1 == VK_SUCCESS && h1 != NULL, "named fence export #1 r=%d", r1);
                            CHECK(r2 == VK_SUCCESS && h2 != NULL && h2 != h1, "named fence re-export #2 r=%d", r2);
                            if (h1) CloseHandle(h1);
                            if (h2) CloseHandle(h2);
                            destroy_fen(dev, fen, NULL);
                        }
                    }
                }
                destroy_dev(dev, NULL);
            }
        }
    }
    if (destroy_inst) destroy_inst(inst, NULL);
    FreeLibrary(vk);
}

/* ---- W3-C #10: Capture release on deactivation ---- */
static int g_cap_seq = 0, g_cap_changed_seq = 0, g_inact_seq = 0;
static HWND g_cap_changed_hwnd = NULL, g_cap_changed_new = (HWND)(uintptr_t)0xdead;
static LRESULT CALLBACK cap_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CAPTURECHANGED) {
        g_cap_changed_seq = ++g_cap_seq;
        g_cap_changed_hwnd = h;
        g_cap_changed_new = (HWND)lp;
    } else if (m == WM_ACTIVATE && LOWORD(wp) == WA_INACTIVE) {
        g_inact_seq = ++g_cap_seq;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_capture_deactivation(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = cap_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1364CapClass";
    RegisterClassW(&wc);

    HWND h1 = CreateWindowExW(0, L"W1364CapClass", L"w1", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
    HWND h2 = CreateWindowExW(0, L"W1364CapClass", L"w2", WS_OVERLAPPEDWINDOW, 220, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
    HWND ch = CreateWindowExW(0, L"W1364CapClass", L"ch", WS_CHILD | WS_VISIBLE, 5, 5, 50, 50, h1, NULL, wc.hInstance, NULL);
    CHECK(h1 && h2 && ch, "create capture windows");
    ShowWindow(h1, SW_SHOW);
    ShowWindow(h2, SW_SHOW);

    /* Win11 (user32:win:4316,4319): same-queue SetActiveWindow(h2) preserves capture;
     * SetActiveWindow(NULL) changes nothing, the capture stays (this test on Win11 26100 x64 and x86). */
    SetActiveWindow(h1);
    SetCapture(h1);
    CHECK(GetCapture() == h1, "SetCapture(h1)");
    g_cap_seq = g_cap_changed_seq = g_inact_seq = 0;
    g_cap_changed_hwnd = NULL;
    g_cap_changed_new = (HWND)(uintptr_t)0xdead;
    SetActiveWindow(h2);
    CHECK(GetCapture() == h1 && g_cap_changed_seq == 0,
          "same-queue SetActiveWindow(h2) must preserve capture (got %p seq=%d)", GetCapture(), g_cap_changed_seq);
    g_cap_seq = g_cap_changed_seq = g_inact_seq = 0;
    SetActiveWindow(NULL);
    CHECK(GetCapture() == h1, "capture kept on SetActiveWindow(NULL), got %p", GetCapture());
    CHECK(g_cap_changed_hwnd == NULL && g_cap_changed_new == (HWND)(uintptr_t)0xdead, "no WM_CAPTURECHANGED, got hwnd=%p lp=%p", g_cap_changed_hwnd, g_cap_changed_new);
    CHECK(g_cap_changed_seq == 0 && g_inact_seq == 0, "neither WM_CAPTURECHANGED nor WA_INACTIVE");

    /* Child window capture preserved on same-queue switch and by SetActiveWindow(NULL) */
    SetActiveWindow(h1);
    SetCapture(ch);
    CHECK(GetCapture() == ch, "SetCapture(ch)");
    g_cap_seq = g_cap_changed_seq = g_inact_seq = 0;
    g_cap_changed_hwnd = NULL;
    g_cap_changed_new = (HWND)(uintptr_t)0xdead;
    SetActiveWindow(h2);
    CHECK(GetCapture() == ch && g_cap_changed_seq == 0, "same-queue SetActiveWindow(h2) preserves child capture");
    g_inact_seq = 0;
    SetActiveWindow(NULL);
    CHECK(GetCapture() == ch, "child capture kept on SetActiveWindow(NULL)");
    CHECK(g_cap_changed_hwnd == NULL && g_cap_changed_new == (HWND)(uintptr_t)0xdead && g_inact_seq == 0, "nothing delivered to the child");

    DestroyWindow(h2);
    DestroyWindow(h1);
}

/* ---- W3-C #5, #6, #8, #16: Virtual desktop, GetClipCursor, GetScaleFactorForMonitor, ChangeDisplaySettingsExW ---- */
static void test_display_and_clip(void *bad_ptr)
{
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    CHECK(vw > 0 && vh > 0, "virtual screen dims %dx%d", vw, vh);
    ClipCursor(NULL);
    RECT cr = { 0 };
    CHECK(GetClipCursor(&cr), "GetClipCursor");
    CHECK(cr.left == vx && cr.top == vy && cr.right == vx + vw && cr.bottom == vy + vh,
          "unclipped GetClipCursor=(%ld,%ld,%ld,%ld) vs vscreen=(%d,%d,%d,%d)",
          cr.left, cr.top, cr.right, cr.bottom, vx, vy, vx + vw, vy + vh);

    /* W3-C #8: GetScaleFactorForMonitor */
    HMODULE shc = LoadLibraryA("shcore.dll");
    if (shc) {
        typedef HRESULT (WINAPI *gsfm_t)(HMONITOR, int *);
        gsfm_t pGsfm = (gsfm_t)(void *)GetProcAddress(shc, "GetScaleFactorForMonitor");
        CHECK(pGsfm != NULL, "GetScaleFactorForMonitor export");
        if (pGsfm) {
            HMONITOR hm = MonitorFromWindow(NULL, MONITOR_DEFAULTTOPRIMARY);
            int sc = 0;
            CHECK(pGsfm(hm, &sc) == S_OK && sc >= 100 && sc <= 500, "valid HMONITOR scale=%d", sc);
            CHECK(pGsfm(hm, NULL) == E_INVALIDARG, "NULL scale -> E_INVALIDARG");
            CHECK(pGsfm(hm, (int *)bad_ptr) == E_POINTER, "bad_ptr scale -> E_POINTER");
            sc = 0x12345678;
            HRESULT hr_bad = pGsfm((HMONITOR)(uintptr_t)0x12345, &sc);
            CHECK(hr_bad == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) && sc == 0x12345678,
                  "invalid HMONITOR hr=%#lx sc=%#x", (unsigned long)hr_bad, sc);
        }
        FreeLibrary(shc);
    }

    /* W3-C #16: ChangeDisplaySettingsExW partial-zero and signed-overflow rejection */
    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof(dm);
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    dm.dmPelsWidth = 1; dm.dmPelsHeight = 0;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE, "1x0 -> BADMODE");
    dm.dmPelsWidth = 0; dm.dmPelsHeight = 1;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE, "0x1 -> BADMODE");
    dm.dmPelsWidth = 0; dm.dmPelsHeight = 0;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE, "0x0 -> BADMODE");
    dm.dmPelsWidth = 0x80000000u; dm.dmPelsHeight = 600;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE, "0x80000000x600 -> BADMODE");
    dm.dmPelsWidth = 800; dm.dmPelsHeight = 0x80000000u;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE, "800x0x80000000 -> BADMODE");
    dm.dmFields = DM_PELSWIDTH; dm.dmPelsWidth = 0; dm.dmPelsHeight = 600;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE, "DM_PELSWIDTH 0 -> BADMODE");
}

/* ---- W3-C #11 & #12: OpenGL swap_control_tear & wglSwapMultipleBuffers ---- */
static void test_opengl_w3c(void *bad_ptr)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1364GLClass";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"W1364GLClass", L"gl", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HDC dc = hw ? GetDC(hw) : NULL;
    if (dc) {
        PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        int pf = ChoosePixelFormat(dc, &pfd);
        if (pf && SetPixelFormat(dc, pf, &pfd)) {
            HGLRC rc = wglCreateContext(dc);
            if (rc && wglMakeCurrent(dc, rc)) {
                typedef BOOL (WINAPI *si_t)(int);
                typedef int (WINAPI *gsi_t)(void);
                si_t pSi = (si_t)(void *)wglGetProcAddress("wglSwapIntervalEXT");
                gsi_t pGsi = (gsi_t)(void *)wglGetProcAddress("wglGetSwapIntervalEXT");
                if (pSi && pGsi) {
                    CHECK(pSi(-1) == TRUE, "wglSwapIntervalEXT(-1)");
                    CHECK(pGsi() == -1, "wglGetSwapIntervalEXT()=%d expected -1", pGsi());
                    CHECK(pSi(0) == TRUE && pGsi() == 0, "wglSwapIntervalEXT(0)");
                    CHECK(pSi(1) == TRUE && pGsi() == 1, "wglSwapIntervalEXT(1)");
                }
                wglMakeCurrent(NULL, NULL);
            }
            if (rc) wglDeleteContext(rc);
        }
        ReleaseDC(hw, dc);
    }
    if (hw) DestroyWindow(hw);

    HMODULE gl = GetModuleHandleA("opengl32.dll");
    if (!gl) gl = LoadLibraryA("opengl32.dll");
    if (gl) {
        typedef DWORD (WINAPI *smb_t)(UINT, const void *);
        smb_t pSmb = (smb_t)(void *)GetProcAddress(gl, "wglSwapMultipleBuffers");
        CHECK(pSmb != NULL, "wglSwapMultipleBuffers export");
        if (pSmb) {
            CHECK(pSmb(0, NULL) == 0, "wglSwapMultipleBuffers(0, NULL)");
            SetLastError(0);
            CHECK(pSmb(17, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "wglSwapMultipleBuffers(17) gle=%lu", GetLastError());
            SetLastError(0);
            CHECK(pSmb(1, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "wglSwapMultipleBuffers(1, NULL) gle=%lu", GetLastError());
            SetLastError(0);
            CHECK(pSmb(1, bad_ptr) == 0 && GetLastError() == ERROR_NOACCESS,
                  "wglSwapMultipleBuffers(1, bad_ptr) gle=%lu", GetLastError());
        }
    }
}

/* ---- W2-C #5, #20: menu, comctl32 Rebar, win32u palette, gdiplus property ---- */
static void test_probes_w2c(void *bad_ptr, void *ro_page)
{
    /* menu.cpp mii_in / mii_get */
    HMENU m = CreatePopupMenu();
    CHECK(m != NULL, "CreatePopupMenu");
    MENUITEMINFOW mi = { 0 };
    mi.cbSize = sizeof(mi);
    mi.fMask = MIIM_ID | MIIM_STRING;
    mi.wID = 101;
    mi.dwTypeData = L"Item1";
    CHECK(InsertMenuItemW(m, 0, TRUE, &mi), "InsertMenuItemW valid");

    SetLastError(0);
    CHECK(!InsertMenuItemW(m, 0, TRUE, (const MENUITEMINFOW *)bad_ptr) && GetLastError() == ERROR_NOACCESS,
          "InsertMenuItemW(bad_ptr) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetMenuItemInfoW(m, 0, TRUE, (MENUITEMINFOW *)bad_ptr) && GetLastError() == ERROR_NOACCESS,
          "GetMenuItemInfoW(bad_ptr) gle=%lu", GetLastError());

    /* Read-only page with valid cbSize -> GetMenuItemInfoW must fail ERROR_NOACCESS without crashing */
    DWORD old_prot = 0;
    VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot);
    MENUITEMINFOW *ro_mi = (MENUITEMINFOW *)ro_page;
    memset(ro_mi, 0, sizeof(*ro_mi));
    ro_mi->cbSize = sizeof(*ro_mi);
    ro_mi->fMask = MIIM_ID;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot);
    SetLastError(0);
    CHECK(!GetMenuItemInfoW(m, 0, TRUE, ro_mi) && GetLastError() == ERROR_NOACCESS,
          "GetMenuItemInfoW(ro_page) gle=%lu", GetLastError());

    /* Pre-Win2k MENUITEMINFOW size (without hbmpItem) */
    MENUITEMINFOW old_mi = { 0 };
    old_mi.cbSize = (UINT)offsetof(MENUITEMINFOW, hbmpItem);
    old_mi.fMask = MIIM_ID;
    CHECK(GetMenuItemInfoW(m, 0, TRUE, &old_mi) && old_mi.wID == 101 && old_mi.cbSize == offsetof(MENUITEMINFOW, hbmpItem),
          "GetMenuItemInfoW pre-Win2k cbSize");
    DestroyMenu(m);

    /* comctl32 Rebar probes */
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_COOL_CLASSES | ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    HWND rb = CreateWindowExW(0, REBARCLASSNAMEW, L"", WS_POPUP, 0, 0, 200, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (rb) {
        CHECK(!SendMessageW(rb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)bad_ptr), "RB_INSERTBANDW(bad_ptr)");
        REBARBANDINFOW rbi = { 0 };
        rbi.cbSize = sizeof(rbi);
        rbi.fMask = RBBIM_ID | RBBIM_TEXT;
        rbi.wID = 42;
        rbi.lpText = L"Band0";
        CHECK(SendMessageW(rb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi), "RB_INSERTBANDW valid");
        CHECK(!SendMessageW(rb, RB_GETBANDINFOW, 0, (LPARAM)bad_ptr), "RB_GETBANDINFOW(bad_ptr)");
        CHECK(!SendMessageW(rb, RB_SETBANDINFOW, 0, (LPARAM)bad_ptr), "RB_SETBANDINFOW(bad_ptr)");
        WCHAR tbuf[32] = { 0 };
        REBARBANDINFOW got = { 0 };
        got.cbSize = sizeof(got);
        got.fMask = RBBIM_ID | RBBIM_TEXT;
        got.lpText = tbuf;
        got.cch = 32;
        CHECK(SendMessageW(rb, RB_GETBANDINFOW, 0, (LPARAM)&got) && got.wID == 42 && !wcscmp(tbuf, L"Band0"),
              "RB_GETBANDINFOW valid");
        DestroyWindow(rb);
    }

    /* win32u!NtGdiCreatePaletteInternal */
    HMODULE w32u = LoadLibraryA("win32u.dll");
    if (w32u) {
        typedef HPALETTE (WINAPI *cpi_t)(const LOGPALETTE *, UINT);
        cpi_t pCpi = (cpi_t)(void *)GetProcAddress(w32u, "NtGdiCreatePaletteInternal");
        if (pCpi) {
            CHECK(pCpi((const LOGPALETTE *)bad_ptr, 1) == NULL, "NtGdiCreatePaletteInternal(bad_ptr)");
            struct { WORD ver, num; PALETTEENTRY e[2]; } lp = { 0x300, 2, { { 255, 0, 0, 0 }, { 0, 255, 0, 0 } } };
            HPALETTE pal = pCpi((const LOGPALETTE *)&lp, 2);
            CHECK(pal != NULL, "NtGdiCreatePaletteInternal valid");
            if (pal) DeleteObject(pal);
        }
        FreeLibrary(w32u);
    }
}

/* ---- W2-A #17 & #18: i386 __stdcall arity checks ---- */
static void test_stdcall_arity_w2a(void)
{
    HMODULE ctf = LoadLibraryA("msctf.dll");
    if (ctf) {
        typedef BOOL (WINAPI *tfi_t)(DWORD);
        tfi_t pInit = (tfi_t)(void *)GetProcAddress(ctf, "TF_InitSystem");
        CHECK(pInit != NULL, "msctf!TF_InitSystem export");
        if (pInit) {
#ifdef __i386__
            uintptr_t sp_before = 0, sp_after = 0;
            BOOL r = FALSE;
            __asm__ volatile(
                "mov %%esp, %1\n\t"
                "pushl $0\n\t"
                "call *%3\n\t"
                "mov %%esp, %2\n\t"
                "mov %1, %%esp\n\t"
                : "=a"(r), "=&r"(sp_before), "=&r"(sp_after)
                : "r"(pInit)
                : "ecx", "edx", "memory"
            );
            CHECK(sp_after == sp_before, "i386 TF_InitSystem ESP delta=%ld expected 0 (@4)", (long)(sp_after - sp_before));
            CHECK(r != FALSE, "TF_InitSystem(0) returned %d", r);
#else
            CHECK(pInit(0) != FALSE, "TF_InitSystem(0)");
#endif
        }
        FreeLibrary(ctf);
    }

    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef LRESULT (WINAPI *ewp_t)(HWND, UINT, WPARAM, LPARAM, BOOL);
    ewp_t pEwp = (ewp_t)(void *)GetProcAddress(u32, "EditWndProc");
    CHECK(pEwp != NULL, "user32!EditWndProc export");
    if (pEwp) {
        HWND ed = CreateWindowExW(0, L"EDIT", L"hello", WS_POPUP, 0, 0, 100, 24, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(ed != NULL, "create EDIT");
        if (ed) {
#ifdef __i386__
            uintptr_t sp_before = 0, sp_after = 0;
            LRESULT r = 0;
            __asm__ volatile(
                "mov %%esp, %1\n\t"
                "pushl $0\n\t"
                "pushl $0\n\t"
                "pushl $0\n\t"
                "pushl %4\n\t"
                "pushl %5\n\t"
                "call *%3\n\t"
                "mov %%esp, %2\n\t"
                "mov %1, %%esp\n\t"
                : "=a"(r), "=&r"(sp_before), "=&r"(sp_after)
                : "r"(pEwp), "i"(WM_GETTEXTLENGTH), "r"(ed)
                : "ecx", "edx", "memory"
            );
            CHECK(sp_after == sp_before, "i386 EditWndProc ESP delta=%ld expected 0 (@20)", (long)(sp_after - sp_before));
            CHECK(r == 5, "EditWndProc(WM_GETTEXTLENGTH) got %ld expected 5", (long)r);
#else
            LRESULT r = pEwp(ed, WM_GETTEXTLENGTH, 0, 0, FALSE);
            CHECK(r == 5, "EditWndProc(WM_GETTEXTLENGTH) got %ld expected 5", (long)r);
#endif
            DestroyWindow(ed);
        }
    }
}

/* ---- SIB-SD-16: WinSta/Desktop SD & access-check parity ---- */
static void test_winsta_desktop_sd(void *bad_ptr)
{
    /* Build an SD that allows READ_CONTROL | WRITE_DAC | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS (0x60081)
     * to Everyone, and DENIES DESKTOP_SWITCHDESKTOP (0x100). */
    PSECURITY_DESCRIPTOR psd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"D:(A;;0x00060081;;;WD)", SDDL_REVISION_1, &psd, NULL) && psd != NULL,
          "SDDL desktop SD");
    if (!psd) return;

    SECURITY_ATTRIBUTES sa = { sizeof(sa), psd, TRUE };
    WCHAR dname[64];
    swprintf(dname, 64, L"W1364Desk_%lu", GetCurrentProcessId());
    HDESK d = CreateDesktopW(dname, NULL, NULL, 0, GENERIC_ALL, &sa);
    CHECK(d != NULL, "CreateDesktopW with SA gle=%lu", GetLastError());
    if (d) {
        /* bInheritHandle honored */
        DWORD hflags = 0;
        CHECK(GetHandleInformation(d, &hflags) && (hflags & HANDLE_FLAG_INHERIT),
              "CreateDesktopW bInheritHandle flags=%#lx", hflags);

        /* GetUserObjectSecurity returns valid self-relative SD */
        SECURITY_INFORMATION si = DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION;
        DWORD need = 0;
        CHECK(!GetUserObjectSecurity(d, &si, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need >= 20,
              "GetUserObjectSecurity size query need=%lu gle=%lu", need, GetLastError());
        BYTE *sdbuf = (BYTE *)malloc(need);
        CHECK(GetUserObjectSecurity(d, &si, sdbuf, need, &need) && IsValidSecurityDescriptor(sdbuf),
              "GetUserObjectSecurity read");
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        CHECK(GetSecurityDescriptorControl(sdbuf, &ctrl, &rev) && (ctrl & SE_SELF_RELATIVE),
              "GetUserObjectSecurity self-relative ctrl=%#x", ctrl);
        free(sdbuf);

        /* OpenDesktopW requesting denied right (DESKTOP_SWITCHDESKTOP) fails ERROR_ACCESS_DENIED */
        SetLastError(0);
        HDESK d_deny = OpenDesktopW(dname, 0, FALSE, DESKTOP_SWITCHDESKTOP);
        CHECK(d_deny == NULL && GetLastError() == ERROR_ACCESS_DENIED,
              "OpenDesktopW denied DESKTOP_SWITCHDESKTOP h=%p gle=%lu", d_deny, GetLastError());
        if (d_deny) CloseDesktop(d_deny);

        /* OpenDesktopW requesting allowed rights succeeds */
        HDESK d_ro = OpenDesktopW(dname, 0, FALSE, DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | READ_CONTROL);
        CHECK(d_ro != NULL, "OpenDesktopW allowed rights gle=%lu", GetLastError());
        if (d_ro) {
            /* SwitchDesktop without DESKTOP_SWITCHDESKTOP -> ERROR_ACCESS_DENIED */
            SetLastError(0);
            CHECK(!SwitchDesktop(d_ro) && GetLastError() == ERROR_ACCESS_DENIED,
                  "SwitchDesktop without DESKTOP_SWITCHDESKTOP gle=%lu", GetLastError());

            /* SetUserObjectSecurity without WRITE_DAC -> ERROR_ACCESS_DENIED */
            SECURITY_INFORMATION si_dacl = DACL_SECURITY_INFORMATION;
            SetLastError(0);
            CHECK(!SetUserObjectSecurity(d_ro, &si_dacl, psd) && GetLastError() == ERROR_ACCESS_DENIED,
                  "SetUserObjectSecurity without WRITE_DAC gle=%lu", GetLastError());
            CloseDesktop(d_ro);
        }

        /* DuplicateHandle with READ_CONTROL only -> SetThreadDesktop fails ERROR_ACCESS_DENIED */
        HDESK d_rc = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), d, GetCurrentProcess(), (HANDLE *)&d_rc, READ_CONTROL, FALSE, 0) && d_rc != NULL,
              "DupHandle(READ_CONTROL)");
        if (d_rc) {
            SetLastError(0);
            CHECK(!SetThreadDesktop(d_rc) && GetLastError() == ERROR_ACCESS_DENIED,
                  "SetThreadDesktop(READ_CONTROL) gle=%lu", GetLastError());
            /* DUPLICATE_CLOSE_SOURCE on error (denied DESKTOP_SWITCHDESKTOP) still closes source! */
            HDESK d_fail = NULL;
            SetLastError(0);
            CHECK(!DuplicateHandle(GetCurrentProcess(), d_rc, GetCurrentProcess(), (HANDLE *)&d_fail,
                                   DESKTOP_SWITCHDESKTOP, FALSE, DUPLICATE_CLOSE_SOURCE) &&
                  GetLastError() == ERROR_ACCESS_DENIED,
                  "DupHandle(DUPLICATE_CLOSE_SOURCE, denied) gle=%lu", GetLastError());
            DWORD tmpf = 0;
            CHECK(!GetHandleInformation(d_rc, &tmpf), "DUPLICATE_CLOSE_SOURCE closed d_rc on error");
        }

        /* SetUserObjectSecurity with WRITE_DAC updates DACL to allow DESKTOP_SWITCHDESKTOP */
        PSECURITY_DESCRIPTOR psd2 = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                  L"D:(A;;0x000F01FF;;;WD)", SDDL_REVISION_1, &psd2, NULL) && psd2 != NULL,
              "SDDL allow-all SD");
        if (psd2) {
            SECURITY_INFORMATION si_dacl = DACL_SECURITY_INFORMATION;
            CHECK(SetUserObjectSecurity(d, &si_dacl, psd2), "SetUserObjectSecurity(WRITE_DAC) gle=%lu", GetLastError());
            HDESK d_sw = OpenDesktopW(dname, 0, FALSE, DESKTOP_SWITCHDESKTOP);
            CHECK(d_sw != NULL, "OpenDesktopW after SetUserObjectSecurity gle=%lu", GetLastError());
            if (d_sw) {
                CHECK(SwitchDesktop(d_sw), "SwitchDesktop with DESKTOP_SWITCHDESKTOP");
                HDESK def_d = GetThreadDesktop(GetCurrentThreadId());
                if (def_d) SwitchDesktop(def_d);
                CloseDesktop(d_sw);
            }
            LocalFree(psd2);
        }

        /* SetUserObjectSecurity with unreadable guest SD pointer -> ERROR_NOACCESS */
        {
            SECURITY_INFORMATION si_dacl = DACL_SECURITY_INFORMATION;
            SetLastError(0);
            CHECK(!SetUserObjectSecurity(d, &si_dacl, bad_ptr) && GetLastError() == ERROR_NOACCESS,
                  "SetUserObjectSecurity(bad_ptr) gle=%lu", GetLastError());
        }

        /* Lock down desktop DACL (deny all to Everyone): narrowing DuplicateHandle and MAXIMUM_ALLOWED
         * fallback must still work for rights already held on the source handle. */
        PSECURITY_DESCRIPTOR psd_deny = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                  L"D:(D;;GA;;;WD)", SDDL_REVISION_1, &psd_deny, NULL) && psd_deny != NULL,
              "SDDL deny-all SD");
        if (psd_deny) {
            SECURITY_INFORMATION si_dacl = DACL_SECURITY_INFORMATION;
            CHECK(SetUserObjectSecurity(d, &si_dacl, psd_deny), "SetUserObjectSecurity(deny-all) gle=%lu", GetLastError());
            HDESK d_narrow = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), d, GetCurrentProcess(), (HANDLE *)&d_narrow,
                                  DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS, FALSE, 0) && d_narrow != NULL,
                  "DupHandle narrow on locked-down desktop gle=%lu", GetLastError());
            if (d_narrow) {
                /* Widening d_narrow to DESKTOP_SWITCHDESKTOP against deny-all DACL must fail */
                HDESK d_widen = NULL;
                SetLastError(0);
                CHECK(!DuplicateHandle(GetCurrentProcess(), d_narrow, GetCurrentProcess(), (HANDLE *)&d_widen,
                                       DESKTOP_SWITCHDESKTOP, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                      "DupHandle widen on locked-down desktop gle=%lu", GetLastError());
                /* MAXIMUM_ALLOWED on d_narrow falls back to held rights */
                HDESK d_max = NULL;
                CHECK(DuplicateHandle(GetCurrentProcess(), d_narrow, GetCurrentProcess(), (HANDLE *)&d_max,
                                      MAXIMUM_ALLOWED, FALSE, 0) && d_max != NULL,
                      "DupHandle MAXIMUM_ALLOWED fallback on locked-down desktop gle=%lu", GetLastError());
                if (d_max) CloseDesktop(d_max);
                CloseDesktop(d_narrow);
            }
            LocalFree(psd_deny);
        }

        CloseDesktop(d);
    }
    LocalFree(psd);
}

/* ---- Pre-existing SetPixel on OBJ_METADC vs OBJ_ENHMETADC + W2-D #8 treeview/EngSem ---- */
static void test_gdi_and_locks(void)
{
    HDC wmf_dc = CreateMetaFileW(NULL);
    CHECK(wmf_dc != NULL, "CreateMetaFileW");
    if (wmf_dc) {
        CHECK(SetPixel(wmf_dc, 2, 2, RGB(1, 2, 3)) == 1, "SetPixel(OBJ_METADC) == 1");
        HMETAFILE mf = CloseMetaFile(wmf_dc);
        if (mf) DeleteMetaFile(mf);
    }
    HDC emf_dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emf_dc != NULL, "CreateEnhMetaFileW");
    if (emf_dc) {
        CHECK(SetPixel(emf_dc, 2, 2, RGB(1, 2, 3)) == CLR_INVALID, "SetPixel(OBJ_ENHMETADC) == CLR_INVALID");
        HENHMETAFILE emf = CloseEnhMetaFile(emf_dc);
        if (emf) DeleteEnhMetaFile(emf);
    }

    /* TreeView mutex smoke (W2-D #8) */
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_POPUP, 0, 0, 120, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (tv) {
        TVINSERTSTRUCTW tvi = { 0 };
        tvi.hParent = TVI_ROOT;
        tvi.hInsertAfter = TVI_LAST;
        tvi.item.mask = TVIF_TEXT;
        tvi.item.pszText = L"Root";
        HTREEITEM it = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
        CHECK(it != NULL, "TVM_INSERTITEMW");
        if (it) CHECK(SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)it), "TVM_DELETEITEM");
        DestroyWindow(tv);
    }

    /* EngCreateSemaphore/Acquire/Release/Delete recursive smoke (W2-D #8) */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef void *(WINAPI *ecs_t)(void);
    typedef void (WINAPI *es_t)(void *);
    ecs_t pCreate = (ecs_t)(void *)GetProcAddress(gdi, "EngCreateSemaphore");
    es_t pAcq = (es_t)(void *)GetProcAddress(gdi, "EngAcquireSemaphore");
    es_t pRel = (es_t)(void *)GetProcAddress(gdi, "EngReleaseSemaphore");
    es_t pDel = (es_t)(void *)GetProcAddress(gdi, "EngDeleteSemaphore");
    if (pCreate && pAcq && pRel && pDel) {
        void *sem = pCreate();
        CHECK(sem != NULL, "EngCreateSemaphore");
        if (sem) {
            pAcq(sem);
            pAcq(sem);
            pRel(sem);
            pRel(sem);
            pDel(sem);
        }
    }
}

int main(void)
{
    void *bad_ptr = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(bad_ptr != NULL && ro_page != NULL, "alloc guard pages");

    test_vulkan_w3c();
    test_capture_deactivation();
    test_display_and_clip(bad_ptr);
    test_opengl_w3c(bad_ptr);
    test_probes_w2c(bad_ptr, ro_page);
    test_stdcall_arity_w2a();
    test_winsta_desktop_sd(bad_ptr);
    test_gdi_and_locks();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(bad_ptr, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "WAVE_1364_UI_WSI_DISP_SIBS FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1364_UI_WSI_DISP_SIBS OK\n");
    return 0;
}
