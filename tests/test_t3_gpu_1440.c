/*
 * Regression test for Tier 3 GPU/Vulkan/Wayland fixes:
 *   1. vkGet{Memory,Semaphore,Fence}Win32HandleKHR with PAGE_READONLY pHandle + VEH
 *      (EXCEPTION_CONTINUE_EXECUTION unprotects bad page -> VK_SUCCESS, raised == 1, valid handle),
 *      plus VEH longjmp unwind on NT handle export -> 0 NT handle leak and vk_lock released.
 *   2. Wayland SIB-H15P5-13 extreme coordinate ClipCursor / SetWindowRgn clamping without UB.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <setjmp.h>
#include "vk_common.h"

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static volatile LONG g_raised;
static void *g_ro_page;
static int g_veh_mode; /* 1 = unprotect & continue, 2 = longjmp */
static jmp_buf g_jb;

static LONG CALLBACK veh_ro(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (g_veh_mode == 1) {
        if (InterlockedIncrement(&g_raised) > 1) return EXCEPTION_CONTINUE_SEARCH;
        DWORD old = 0;
        return VirtualProtect(g_ro_page, 4096, PAGE_READWRITE, &old)
            ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
    }
    if (g_veh_mode == 2) {
        InterlockedIncrement(&g_raised);
        g_veh_mode = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_vk_win32_handle_veh(void)
{
    if (!vk_init()) { printf("SKIP vk_win32_handle_veh: no Vulkan\n"); return; }
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) return;
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "t3_gpu", 1, "tt", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) return;

    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkDestroyInstance);

    VkPhysicalDevice pds[8];
    uint32_t npd = 8;
    if (vkEnumeratePhysicalDevices(inst, &npd, pds) != VK_SUCCESS || !npd) {
        vkDestroyInstance(inst, NULL);
        return;
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    const char *exts[] = {
        "VK_KHR_external_memory", "VK_KHR_external_memory_win32",
        "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32",
        "VK_KHR_external_fence", "VK_KHR_external_fence_win32",
    };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 6, exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    for (uint32_t i = 0; i < npd && !dev; i++) {
        if (vkCreateDevice(pds[i], &dci, NULL, &dev) != VK_SUCCESS) dev = VK_NULL_HANDLE;
    }
    if (!dev) { vkDestroyInstance(inst, NULL); return; }

#define D(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    D(vkDestroyDevice); D(vkAllocateMemory); D(vkFreeMemory);
    D(vkCreateSemaphore); D(vkDestroySemaphore);
    D(vkCreateFence); D(vkDestroyFence);
#undef D
    typedef VkResult (VKAPI_PTR *pGetMemH)(VkDevice, const void *, HANDLE *);
    typedef VkResult (VKAPI_PTR *pGetSemH)(VkDevice, const void *, HANDLE *);
    typedef VkResult (VKAPI_PTR *pGetFenH)(VkDevice, const void *, HANDLE *);
    pGetMemH fn_gmh = (pGetMemH)vkGetDeviceProcAddr(dev, "vkGetMemoryWin32HandleKHR");
    pGetSemH fn_gsh = (pGetSemH)vkGetDeviceProcAddr(dev, "vkGetSemaphoreWin32HandleKHR");
    pGetFenH fn_gfh = (pGetFenH)vkGetDeviceProcAddr(dev, "vkGetFenceWin32HandleKHR");

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_ro_page != NULL, "VirtualAlloc RO page");
    if (!g_ro_page) { vkDestroyDevice(dev, NULL); vkDestroyInstance(inst, NULL); return; }
    void *veh = AddVectoredExceptionHandler(1, veh_ro);

    /* 1a. Memory NT handle: VEH unprotects PAGE_READONLY -> VK_SUCCESS, raised==1, valid handle */
    if (vkAllocateMemory && fn_gmh) {
        VkExportMemoryAllocateInfo emai = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &emai, 65536, 0 };
        VkDeviceMemory mem = VK_NULL_HANDLE;
        if (vkAllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS && mem) {
            struct { VkStructureType sType; const void *pNext; VkDeviceMemory mem; VkExternalMemoryHandleTypeFlagBits ht; } gmhi =
                { (VkStructureType)1000073004, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            DWORD old = 0;
            VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
            g_raised = 0; g_veh_mode = 1;
            VkResult r = fn_gmh(dev, &gmhi, (HANDLE *)g_ro_page);
            g_veh_mode = 0;
            HANDLE got = *(HANDLE *)g_ro_page;
            CHECK(r == VK_SUCCESS && g_raised == 1 && got != NULL,
                  "mem RO VEH continue: r=%d raised=%ld h=%p", r, (long)g_raised, got);
            if (got) CloseHandle(got);

            /* 1b. VEH longjmp unwind during NT handle export must not leak NT handle */
            VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
            DWORD hc0 = 0, hc1 = 0;
            GetProcessHandleCount(GetCurrentProcess(), &hc0);
            g_raised = 0; g_veh_mode = 2;
            int unwound = 0;
            if (!setjmp(g_jb)) {
                (void)fn_gmh(dev, &gmhi, (HANDLE *)g_ro_page);
            } else {
                unwound = 1;
            }
            g_veh_mode = 0;
            GetProcessHandleCount(GetCurrentProcess(), &hc1);
            CHECK(unwound == 1 && g_raised == 1, "mem RO VEH longjmp: unwound=%d raised=%ld", unwound, (long)g_raised);
            CHECK(hc1 == hc0, "mem RO VEH longjmp leaked NT handle: %lu -> %lu", (unsigned long)hc0, (unsigned long)hc1);
            vkFreeMemory(dev, mem, NULL);
        }

        /* 1c. Named (>SSO) + D3D11_TEXTURE_BIT (keyed-mutex) VEH longjmp unwind: zero NT handle leak and
         *     clean follow-up export (pins R1 finding #1: no live C++ destructors across ext_write_handle_out) */
        struct { VkStructureType sType; const void *pNext; const SECURITY_ATTRIBUTES *pAttributes; DWORD dwAccess; LPCWSTR name; } win32_info = {
            (VkStructureType)1000073001, NULL, NULL, 0x10000000u,
            L"Local\\titania_t3_gpu_r1_long_named_export_handle_beyond_sso_1440"
        };
        VkExportMemoryAllocateInfo emai_nm = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &win32_info,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_BIT
        };
        VkMemoryAllocateInfo mai_nm = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &emai_nm, 65536, 0 };
        VkDeviceMemory mem_nm = VK_NULL_HANDLE;
        if (vkAllocateMemory(dev, &mai_nm, NULL, &mem_nm) == VK_SUCCESS && mem_nm) {
            struct { VkStructureType sType; const void *pNext; VkDeviceMemory mem; VkExternalMemoryHandleTypeFlagBits ht; } gmhi_nm =
                { (VkStructureType)1000073004, NULL, mem_nm, VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_BIT };
            DWORD old = 0, hc0 = 0, hc1 = 0;
            VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
            GetProcessHandleCount(GetCurrentProcess(), &hc0);
            g_raised = 0; g_veh_mode = 2;
            int unwound = 0;
            if (!setjmp(g_jb)) {
                (void)fn_gmh(dev, &gmhi_nm, (HANDLE *)g_ro_page);
            } else {
                unwound = 1;
            }
            g_veh_mode = 0;
            GetProcessHandleCount(GetCurrentProcess(), &hc1);
            CHECK(unwound == 1 && g_raised == 1, "named/km RO VEH longjmp: unwound=%d raised=%ld", unwound, (long)g_raised);
            CHECK(hc1 == hc0, "named/km RO VEH longjmp leaked NT handle: %lu -> %lu", (unsigned long)hc0, (unsigned long)hc1);
            /* Follow-up valid export must still succeed with vk_lock clean */
            HANDLE h_ok = NULL;
            VkResult r2 = fn_gmh(dev, &gmhi_nm, &h_ok);
            CHECK(r2 == VK_SUCCESS && h_ok != NULL, "named/km post-unwind export: r=%d h=%p", r2, h_ok);
            if (h_ok) CloseHandle(h_ok);
            vkFreeMemory(dev, mem_nm, NULL);
        }
    }

    /* 2. Semaphore NT handle: VEH unprotects PAGE_READONLY -> VK_SUCCESS, raised==1, valid handle */
    if (vkCreateSemaphore && fn_gsh) {
        VkExportSemaphoreCreateInfo esci = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &esci, 0 };
        VkSemaphore sem = VK_NULL_HANDLE;
        if (vkCreateSemaphore(dev, &sci, NULL, &sem) == VK_SUCCESS && sem) {
            struct { VkStructureType sType; const void *pNext; VkSemaphore sem; VkExternalSemaphoreHandleTypeFlagBits ht; } gshi =
                { (VkStructureType)1000078004, NULL, sem, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            DWORD old = 0;
            VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
            g_raised = 0; g_veh_mode = 1;
            VkResult r = fn_gsh(dev, &gshi, (HANDLE *)g_ro_page);
            g_veh_mode = 0;
            HANDLE got = *(HANDLE *)g_ro_page;
            CHECK(r == VK_SUCCESS && g_raised == 1 && got != NULL,
                  "sem RO VEH continue: r=%d raised=%ld h=%p", r, (long)g_raised, got);
            if (got) CloseHandle(got);
            vkDestroySemaphore(dev, sem, NULL);
        }
    }

    /* 3. Fence NT handle: VEH unprotects PAGE_READONLY -> VK_SUCCESS, raised==1, valid handle */
    if (vkCreateFence && fn_gfh) {
        VkExportFenceCreateInfo efci = { VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, NULL, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &efci, 0 };
        VkFence fen = VK_NULL_HANDLE;
        if (vkCreateFence(dev, &fci, NULL, &fen) == VK_SUCCESS && fen) {
            struct { VkStructureType sType; const void *pNext; VkFence fen; VkExternalFenceHandleTypeFlagBits ht; } gfhi =
                { (VkStructureType)1000114004, NULL, fen, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            DWORD old = 0;
            VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
            g_raised = 0; g_veh_mode = 1;
            VkResult r = fn_gfh(dev, &gfhi, (HANDLE *)g_ro_page);
            g_veh_mode = 0;
            HANDLE got = *(HANDLE *)g_ro_page;
            CHECK(r == VK_SUCCESS && g_raised == 1 && got != NULL,
                  "fence RO VEH continue: r=%d raised=%ld h=%p", r, (long)g_raised, got);
            if (got) CloseHandle(got);
            vkDestroyFence(dev, fen, NULL);
        }
    }

    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
}

static void test_wayland_extreme_coords(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"t3_gpu_wl_cls";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"t3_gpu_wl_cls", L"t3", WS_POPUP | WS_VISIBLE, 10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW");
    if (h) {
        HRGN rgn = CreateRectRgn(INT_MIN / 4, INT_MIN / 4, INT_MAX / 4, INT_MAX / 4);
        CHECK(rgn != NULL, "CreateRectRgn extreme");
        if (rgn) CHECK(SetWindowRgn(h, rgn, TRUE) != 0, "SetWindowRgn extreme");
        RECT rc = { INT_MIN / 2, INT_MIN / 2, INT_MAX / 2, INT_MAX / 2 };
        CHECK(ClipCursor(&rc), "ClipCursor extreme");
        ClipCursor(NULL);
        DestroyWindow(h);
    }
}

int main(void)
{
    test_vk_win32_handle_veh();
    test_wayland_extreme_coords();
    if (g_fails) { printf("TEST_T3_GPU_1440 FAIL (%d)\n", g_fails); return 1; }
    printf("TEST_T3_GPU_1440 OK\n");
    return 0;
}
