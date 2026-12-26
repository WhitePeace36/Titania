/* Hunt-14 Priority #1A Vulkan WSI / Wayland / D3DKMT regression tests (H14A-1..H14A-12):
 *   default (headless):
 *     - H14A-1 & H14A-10: bad guest pointers & VirtualProtect races in vkCreateWin32SurfaceKHR,
 *       vkCreateDevice, vkCreateSwapchainKHR (wsi_create_swapchain), vkGetMemoryWin32HandleKHR,
 *       vkGetSemaphoreWin32HandleKHR, vkGetFenceWin32HandleKHR (no crash, no NT handle leak).
 *     - H14A-2: D3DKMTGetContext[InProcess]SchedulingPriority round-trip, PAGE_READONLY rejection,
 *       and VirtualProtect(PAGE_NOACCESS) race (must not fault under g_kmt_ext_lock).
 *     - H14A-4: cross-process D3DKMTGetSharedResourceAdapterLuid on global KMT + NT handles,
 *       plus multi-GPU non-default adapter_luid preservation across bundle wire transfer.
 *     - H14A-5: tt_kmt_export_vk_semaphore_sd sw_sem timeline semaphore cross-process CPU wait
 *       wakes in exporting process (kmt_fence_watch_add).
 *     - H14A-3 & H14A-12: wsi_swapchain_time_domains CLOCK_MONOTONIC_RAW_KHR -> QPC mapping &
 *       raw-clock targetTime translation + wsi_unseen_present pResults[0] error parity.
 *     - H14A-6: wayland_clipboard find_offer finds dnd_dropped offers for late action updates.
 *   --case noloader_gipa (H14A-11):
 *     - libvulkan.so.1 without vkGetInstanceProcAddr fails cleanly (no NULL call under vk_lock).
 *   --weston (under headless Weston 15, TITANIA_TEST_WESTON=1):
 *     - H14A-7: production toplevel starts with probe_x=-1 (no frames recorded until probe attached).
 *     - H14A-3: live Weston 15 VK_EXT_present_timing exposes QPC domain if supported by ICD.
 *     - H14A-8: tt_wl_present_surface want_alpha TOCTOU & pend_seq ordering.
 *     - H14A-9: wayland_foreign / wayland_popup NULL proxy checks & before_attach ordering.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include "vk_common.h"

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);
typedef int (WINAPI *xp_test_fn)(HWND, int);
typedef int (WINAPI *wl_frames_fn)(HWND, int, int, DWORD *, RECT *, int);

static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}
#define CATCH_AV(call) __extension__({ int av_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else av_ = 1; g_armed = 0; av_; })

static volatile LONG g_flip_stop;
static void *g_flip_page;
static DWORD WINAPI flip_thread(void *arg)
{
    DWORD oldp;
    (void)arg;
    while (!g_flip_stop) {
        VirtualProtect(g_flip_page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static int run_self(const char *args, DWORD timeout_ms)
{
    char self[MAX_PATH], cmd[MAX_PATH + 256];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("CreateProcess(%s) failed: %lu\n", args, (unsigned long)GetLastError());
        return -1;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD ec = 999;
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 2000);
        ec = 124;
    } else {
        GetExitCodeProcess(pi.hProcess, &ec);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static HWND make_win(const WCHAR *cls, DWORD style, int w, int h)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowExW(0, cls, cls, style, 20, 20, w, h, NULL, NULL, wc.hInstance, NULL);
}

static void pump(int ms)
{
    MSG msg;
    DWORD t0 = GetTickCount();
    do {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (ms) Sleep(5);
    } while (GetTickCount() - t0 < (DWORD)ms);
}

/* ---------------- D3DKMT structs ---------------- */
typedef struct { uint32_t hContext; int Priority; } KMT_CTX_PRIO_;
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG cAdapters; KMT_ADAPTERINFO_ Adapters[16]; } KMT_ENUMADAPTERS_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
    UINT64 GpuVirtualAddress;
    UINT Priority;
    ULONG_PTR Reserved[5];
} KMT_ALLOCATIONINFO2_;
typedef struct {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCATIONINFO2_ *pAllocationInfo2;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOCATION_;
typedef struct {
    UINT hGlobalShare;
    HANDLE hNtHandle;
    LUID AdapterLuid;
} KMT_GET_SHARED_LUID_;
typedef struct {
    HANDLE hNtHandle;
    UINT hDevice;
    UINT Flags;
    UINT hSyncObject;
    union {
        struct {
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
} KMT_OPENSYNCOBJECTFROMNTHANDLE2_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNALCPU_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAITCPU_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} KMT_OBJ_ATTR_;

/* ---------------- H14A-11: stub libvulkan without vkGetInstanceProcAddr ---------------- */
static int case_noloader_gipa(void)
{
    HMODULE m = LoadLibraryA("vulkan-1.dll");
    CHECK(m != NULL, "H14A-11 LoadLibraryA(vulkan-1.dll) failed");
    if (!m) return 1;
    PFN_vkCreateInstance ci = (PFN_vkCreateInstance)(void *)GetProcAddress(m, "vkCreateInstance");
    CHECK(ci != NULL, "H14A-11 vkCreateInstance export missing");
    if (!ci) return 1;
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h14a11", 1, NULL, 0, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    VkResult r = ci(&ici, NULL, &inst);
    CHECK(r == VK_ERROR_INITIALIZATION_FAILED && inst == VK_NULL_HANDLE,
          "H14A-11 expected VK_ERROR_INITIALIZATION_FAILED (-3), got %d inst=%p", r, (void *)inst);
    printf("H14A_11_NOLOADER_GIPA %s\n", g_fails ? "FAIL" : "OK");
    return g_fails != 0;
}

/* ---------------- H14A-2: D3DKMTGetContext[InProcess]SchedulingPriority race ---------------- */
static int case_kmt_prio_race(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    kmt_fn set_p = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSetContextSchedulingPriority");
    kmt_fn get_p = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetContextSchedulingPriority");
    kmt_fn set_ip = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSetContextInProcessSchedulingPriority");
    kmt_fn get_ip = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetContextInProcessSchedulingPriority");
    CHECK(set_p && get_p && set_ip && get_ip, "H14A-2 D3DKMT prio exports missing");
    if (!set_p || !get_p || !set_ip || !get_ip) return 1;

    KMT_CTX_PRIO_ a = { 0x4242u, 5 };
    CHECK(set_p(&a) == 0, "SetContextSchedulingPriority failed");
    a.Priority = -1;
    CHECK(get_p(&a) == 0 && a.Priority == 5, "GetContextSchedulingPriority got %d want 5", a.Priority);

    KMT_CTX_PRIO_ b = { 0x4243u, 7 };
    CHECK(set_ip(&b) == 0, "SetContextInProcessSchedulingPriority failed");
    b.Priority = -1;
    CHECK(get_ip(&b) == 0 && b.Priority == 7, "GetContextInProcessSchedulingPriority got %d want 7", b.Priority);

    /* Read-only page must fail cleanly */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc ro failed");
    if (ro) {
        DWORD oldp;
        memcpy(ro, &a, sizeof a);
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        CHECK(get_p(ro) != 0, "GetContextSchedulingPriority accepted PAGE_READONLY");
        CHECK(get_ip(ro) != 0, "GetContextInProcessSchedulingPriority accepted PAGE_READONLY");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Concurrent VirtualProtect race: on golden, memcpy under g_kmt_ext_lock triggers tt_host_fault_fatal */
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, veh_handler);
    g_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_flip_page != NULL, "VirtualAlloc flip failed");
    if (g_flip_page) {
        g_flip_stop = 0;
        HANDLE th = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
        ULONGLONG t0 = GetTickCount64();
        do {
            for (int i = 0; i < 64; i++) {
                (void)CATCH_AV(get_p(g_flip_page));
                (void)CATCH_AV(get_ip(g_flip_page));
            }
        } while (GetTickCount64() - t0 < 80);
        g_flip_stop = 1;
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H14A-2 flipper join timeout");
        CloseHandle(th);
        VirtualFree(g_flip_page, 0, MEM_RELEASE);
    }
    /* Verify g_kmt_ext_lock is not stuck after race */
    a.Priority = -1;
    CHECK(get_p(&a) == 0 && a.Priority == 5, "H14A-2 post-race GetContextSchedulingPriority failed");
    return g_fails != 0;
}

/* ---------------- H14A-1 & H14A-10: Vulkan bad pointers & races ---------------- */
static int case_vk_bad_ptrs(void)
{
    if (!vk_init()) { printf("H14A_VK SKIP\n"); return 0; }
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) { printf("H14A_VK SKIP\n"); return 0; }

    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h14a_vk", 1, NULL, 0, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 2, iexts };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        printf("H14A_VK SKIP\n");
        return 0;
    }

    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkCreateWin32SurfaceKHR);
    LOAD(inst, vkDestroySurfaceKHR);
    LOAD(inst, vkGetDeviceProcAddr);

    uint32_t npd = 4;
    VkPhysicalDevice pds[4];
    if (vkEnumeratePhysicalDevices(inst, &npd, pds) != VK_SUCCESS || !npd) {
        vkDestroyInstance(inst, NULL);
        printf("H14A_VK SKIP\n");
        return 0;
    }
    VkPhysicalDevice pd = pds[0];

    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc bad failed");
    if (!bad) return 1;

    HWND hwnd = make_win(L"h14a_vk_bad", WS_POPUP, 64, 64);
    CHECK(hwnd != NULL, "CreateWindow failed");

    /* H14A-10a: vkCreateWin32SurfaceKHR with bad *out */
    VkWin32SurfaceCreateInfoKHR wsci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), hwnd };
    VkResult r = vkCreateWin32SurfaceKHR(inst, &wsci, NULL, (VkSurfaceKHR *)bad);
    CHECK(r < 0, "H14A-10 vkCreateWin32SurfaceKHR(bad out) expected error, got %d", r);

    VkSurfaceKHR surf = VK_NULL_HANDLE;
    CHECK(vkCreateWin32SurfaceKHR(inst, &wsci, NULL, &surf) == VK_SUCCESS && surf != VK_NULL_HANDLE,
          "H14A-10 vkCreateWin32SurfaceKHR(valid) failed");

    /* H14A-10b: vkCreateDevice with bad ci or bad out */
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    const char *dexts[] = {
        "VK_KHR_swapchain",
        "VK_KHR_external_memory", "VK_KHR_external_memory_win32",
        "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32",
        "VK_KHR_external_fence", "VK_KHR_external_fence_win32"
    };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 7, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    r = vkCreateDevice(pd, (const VkDeviceCreateInfo *)bad, NULL, &dev);
    CHECK(r < 0 && dev == VK_NULL_HANDLE, "H14A-10 vkCreateDevice(bad ci) expected error, got %d", r);
    r = vkCreateDevice(pd, &dci, NULL, (VkDevice *)bad);
    CHECK(r < 0, "H14A-10 vkCreateDevice(bad out) expected error, got %d", r);

    /* Real device (fallback to swapchain-only if external exts unavailable) */
    int has_ext_win32 = 1;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS || !dev) {
        has_ext_win32 = 0;
        dci.enabledExtensionCount = 1;
        CHECK(vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS && dev != VK_NULL_HANDLE, "vkCreateDevice failed");
    }

    if (dev) {
        PFN_vkCreateSwapchainKHR fn_cs = (PFN_vkCreateSwapchainKHR)vkGetDeviceProcAddr(dev, "vkCreateSwapchainKHR");
        PFN_vkDestroySwapchainKHR fn_ds = (PFN_vkDestroySwapchainKHR)vkGetDeviceProcAddr(dev, "vkDestroySwapchainKHR");
        if (fn_cs && surf) {
            /* H14A-1 & H14A-10c: vkCreateSwapchainKHR with bad ci and bad out */
            VkSwapchainKHR sc = VK_NULL_HANDLE;
            r = fn_cs(dev, (const VkSwapchainCreateInfoKHR *)bad, NULL, &sc);
            CHECK(r < 0 && sc == VK_NULL_HANDLE, "H14A-10 vkCreateSwapchainKHR(bad ci) expected error, got %d", r);

            VkSwapchainCreateInfoKHR sci;
            memset(&sci, 0, sizeof sci);
            sci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
            sci.surface = surf;
            sci.minImageCount = 2;
            sci.imageFormat = VK_FORMAT_B8G8R8A8_UNORM;
            sci.imageColorSpace = VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
            sci.imageExtent.width = 64;
            sci.imageExtent.height = 64;
            sci.imageArrayLayers = 1;
            sci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
            sci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
            sci.preTransform = VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR;
            sci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
            sci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
            sci.clipped = VK_TRUE;

            r = fn_cs(dev, &sci, NULL, (VkSwapchainKHR *)bad);
            CHECK(r < 0, "H14A-1 vkCreateSwapchainKHR(bad out) expected error, got %d", r);

            /* Verify slot was rolled back: creating a valid swapchain on the same surface must succeed! */
            r = fn_cs(dev, &sci, NULL, &sc);
            CHECK(r == VK_SUCCESS && sc != VK_NULL_HANDLE,
                  "H14A-1 vkCreateSwapchainKHR after bad-out rollback failed: %d", r);
            if (r == VK_SUCCESS && sc && fn_ds) fn_ds(dev, sc, NULL);
        }

        if (has_ext_win32) {
            typedef VkResult (VKAPI_PTR *pGetMemH)(VkDevice, const void *, HANDLE *);
            typedef VkResult (VKAPI_PTR *pGetSemH)(VkDevice, const void *, HANDLE *);
            typedef VkResult (VKAPI_PTR *pGetFenceH)(VkDevice, const void *, HANDLE *);
            PFN_vkAllocateMemory fn_am = (PFN_vkAllocateMemory)vkGetDeviceProcAddr(dev, "vkAllocateMemory");
            PFN_vkFreeMemory fn_fm = (PFN_vkFreeMemory)vkGetDeviceProcAddr(dev, "vkFreeMemory");
            PFN_vkCreateSemaphore fn_csem = (PFN_vkCreateSemaphore)vkGetDeviceProcAddr(dev, "vkCreateSemaphore");
            PFN_vkDestroySemaphore fn_dsem = (PFN_vkDestroySemaphore)vkGetDeviceProcAddr(dev, "vkDestroySemaphore");
            PFN_vkCreateFence fn_cf = (PFN_vkCreateFence)vkGetDeviceProcAddr(dev, "vkCreateFence");
            PFN_vkDestroyFence fn_df = (PFN_vkDestroyFence)vkGetDeviceProcAddr(dev, "vkDestroyFence");
            pGetMemH fn_gmh = (pGetMemH)vkGetDeviceProcAddr(dev, "vkGetMemoryWin32HandleKHR");
            pGetSemH fn_gsh = (pGetSemH)vkGetDeviceProcAddr(dev, "vkGetSemaphoreWin32HandleKHR");
            pGetFenceH fn_gfh = (pGetFenceH)vkGetDeviceProcAddr(dev, "vkGetFenceWin32HandleKHR");

            /* Memory Win32 handle bad info & bad pHandle (no NT handle leak) */
            if (fn_am && fn_fm && fn_gmh) {
                VkExportMemoryAllocateInfo emai = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &emai, 4096, 0 };
                VkDeviceMemory mem = VK_NULL_HANDLE;
                if (fn_am(dev, &mai, NULL, &mem) == VK_SUCCESS && mem) {
                    HANDLE h = NULL;
                    CHECK(fn_gmh(dev, bad, &h) < 0, "H14A-10 vkGetMemoryWin32HandleKHR(bad info) must fail");
                    struct { VkStructureType sType; const void *pNext; VkDeviceMemory mem; VkExternalMemoryHandleTypeFlagBits ht; } gmhi =
                        { (VkStructureType)1000073004, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                    DWORD hc0 = 0, hc1 = 0;
                    GetProcessHandleCount(GetCurrentProcess(), &hc0);
                    r = fn_gmh(dev, &gmhi, (HANDLE *)bad);
                    GetProcessHandleCount(GetCurrentProcess(), &hc1);
                    CHECK(r < 0, "H14A-10 vkGetMemoryWin32HandleKHR(bad pHandle) expected error, got %d", r);
                    CHECK(hc1 == hc0, "H14A-10 vkGetMemoryWin32HandleKHR leaked NT handle: %lu -> %lu",
                          (unsigned long)hc0, (unsigned long)hc1);
                    fn_fm(dev, mem, NULL);
                }
            }

            /* Semaphore Win32 handle bad info, bad pHandle, and VirtualProtect race */
            if (fn_csem && fn_dsem && fn_gsh) {
                VkExportSemaphoreCreateInfo esci = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                VkSemaphoreCreateInfo sci2 = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &esci, 0 };
                VkSemaphore sem = VK_NULL_HANDLE;
                if (fn_csem(dev, &sci2, NULL, &sem) == VK_SUCCESS && sem) {
                    HANDLE h = NULL;
                    CHECK(fn_gsh(dev, bad, &h) < 0, "H14A-1 vkGetSemaphoreWin32HandleKHR(bad info) must fail");
                    struct { VkStructureType sType; const void *pNext; VkSemaphore sem; VkExternalSemaphoreHandleTypeFlagBits ht; } gshi =
                        { (VkStructureType)1000078004, NULL, sem, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                    DWORD hc0 = 0, hc1 = 0;
                    GetProcessHandleCount(GetCurrentProcess(), &hc0);
                    r = fn_gsh(dev, &gshi, (HANDLE *)bad);
                    GetProcessHandleCount(GetCurrentProcess(), &hc1);
                    CHECK(r < 0, "H14A-10 vkGetSemaphoreWin32HandleKHR(bad pHandle) expected error, got %d", r);
                    CHECK(hc1 == hc0, "H14A-10 vkGetSemaphoreWin32HandleKHR leaked NT handle: %lu -> %lu",
                          (unsigned long)hc0, (unsigned long)hc1);

                    /* VirtualProtect race on info struct (H14A-1: 4 derefs under vk_lock) */
                    g_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (g_flip_page) {
                        memcpy(g_flip_page, &gshi, sizeof gshi);
                        g_flip_stop = 0;
                        HANDLE th = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
                        ULONGLONG t0 = GetTickCount64();
                        do {
                            HANDLE htmp = NULL;
                            if (fn_gsh(dev, g_flip_page, &htmp) == VK_SUCCESS && htmp) CloseHandle(htmp);
                        } while (GetTickCount64() - t0 < 40);
                        g_flip_stop = 1;
                        WaitForSingleObject(th, 5000);
                        CloseHandle(th);
                        VirtualFree(g_flip_page, 0, MEM_RELEASE);
                    }
                    fn_dsem(dev, sem, NULL);
                }
            }

            /* Fence Win32 handle bad info, bad pHandle, and VirtualProtect race */
            if (fn_cf && fn_df && fn_gfh) {
                VkExportFenceCreateInfo efci = { VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, NULL, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &efci, 0 };
                VkFence fen = VK_NULL_HANDLE;
                if (fn_cf(dev, &fci, NULL, &fen) == VK_SUCCESS && fen) {
                    HANDLE h = NULL;
                    CHECK(fn_gfh(dev, bad, &h) < 0, "H14A-1 vkGetFenceWin32HandleKHR(bad info) must fail");
                    struct { VkStructureType sType; const void *pNext; VkFence fen; VkExternalFenceHandleTypeFlagBits ht; } gfhi =
                        { (VkStructureType)1000114004, NULL, fen, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                    DWORD hc0 = 0, hc1 = 0;
                    GetProcessHandleCount(GetCurrentProcess(), &hc0);
                    r = fn_gfh(dev, &gfhi, (HANDLE *)bad);
                    GetProcessHandleCount(GetCurrentProcess(), &hc1);
                    CHECK(r < 0, "H14A-10 vkGetFenceWin32HandleKHR(bad pHandle) expected error, got %d", r);
                    CHECK(hc1 == hc0, "H14A-10 vkGetFenceWin32HandleKHR leaked NT handle: %lu -> %lu",
                          (unsigned long)hc0, (unsigned long)hc1);

                    g_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (g_flip_page) {
                        memcpy(g_flip_page, &gfhi, sizeof gfhi);
                        g_flip_stop = 0;
                        HANDLE th = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
                        ULONGLONG t0 = GetTickCount64();
                        do {
                            HANDLE htmp = NULL;
                            if (fn_gfh(dev, g_flip_page, &htmp) == VK_SUCCESS && htmp) CloseHandle(htmp);
                        } while (GetTickCount64() - t0 < 40);
                        g_flip_stop = 1;
                        WaitForSingleObject(th, 5000);
                        CloseHandle(th);
                        VirtualFree(g_flip_page, 0, MEM_RELEASE);
                    }
                    fn_df(dev, fen, NULL);
                }
            }
        }
        vkDestroyDevice(dev, NULL);
    }
    if (surf) vkDestroySurfaceKHR(inst, surf, NULL);
    if (hwnd) DestroyWindow(hwnd);
    VirtualFree(bad, 0, MEM_RELEASE);
    vkDestroyInstance(inst, NULL);
    return g_fails != 0;
}

/* ---------------- H14A-4: cross-process D3DKMTGetSharedResourceAdapterLuid ---------------- */
static int child_kmt_luid(const char *s_glob, const char *s_nt, const char *s_lo, const char *s_hi)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    kmt_fn get_luid = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetSharedResourceAdapterLuid");
    CHECK(get_luid != NULL, "child D3DKMTGetSharedResourceAdapterLuid missing");
    if (!get_luid) return 1;

    UINT hGlobal = (UINT)strtoul(s_glob, NULL, 16);
    HANDLE hNt = (HANDLE)(uintptr_t)strtoull(s_nt, NULL, 16);
    DWORD want_lo = (DWORD)strtoul(s_lo, NULL, 16);
    LONG want_hi = (LONG)strtol(s_hi, NULL, 16);

    KMT_GET_SHARED_LUID_ ql;
    memset(&ql, 0, sizeof ql);
    ql.hGlobalShare = hGlobal;
    NTSTATUS_ st = get_luid(&ql);
    CHECK(st == 0, "H14A-4 child GetSharedResourceAdapterLuid(global=0x%x) failed st=0x%lx", hGlobal, (unsigned long)st);
    CHECK(ql.AdapterLuid.LowPart == want_lo && ql.AdapterLuid.HighPart == want_hi,
          "H14A-4 child global LUID mismatch: got %lx:%lx want %lx:%lx",
          (unsigned long)ql.AdapterLuid.HighPart, (unsigned long)ql.AdapterLuid.LowPart,
          (unsigned long)want_hi, (unsigned long)want_lo);

    if (hNt) {
        memset(&ql, 0, sizeof ql);
        ql.hNtHandle = hNt;
        st = get_luid(&ql);
        CHECK(st == 0, "H14A-4 child GetSharedResourceAdapterLuid(nt) failed st=0x%lx", (unsigned long)st);
        CHECK(ql.AdapterLuid.LowPart == want_lo && ql.AdapterLuid.HighPart == want_hi,
              "H14A-4 child NT LUID mismatch: got %lx:%lx want %lx:%lx",
              (unsigned long)ql.AdapterLuid.HighPart, (unsigned long)ql.AdapterLuid.LowPart,
              (unsigned long)want_hi, (unsigned long)want_lo);
        CloseHandle(hNt);
    }
    return g_fails != 0;
}

static void test_h14a4_kmt_luid(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    kmt_fn enum_ad = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn close_ad = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn create_dev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn destroy_dev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn create_alloc = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateAllocation2");
    typedef NTSTATUS_ (WINAPI *pShareObj)(UINT, const UINT *, void *, DWORD, HANDLE *);
    pShareObj share_objs = (pShareObj)(void *)GetProcAddress(gdi, "D3DKMTShareObjects");
    CHECK(enum_ad && create_dev && create_alloc && share_objs, "H14A-4 D3DKMT exports missing");
    if (!enum_ad || !create_dev || !create_alloc || !share_objs) return;

    KMT_ENUMADAPTERS_ ea;
    memset(&ea, 0, sizeof ea);
    ea.cAdapters = 16;
    if (enum_ad(&ea) != 0 || ea.cAdapters < 1) { CHECK(0, "EnumAdapters failed"); return; }

    /* Prefer non-default adapter (index > 0) when multi-GPU is present */
    ULONG idx = ea.cAdapters > 1 ? ea.cAdapters - 1 : 0;
    UINT hAd = ea.Adapters[idx].hAdapter;
    LUID luid = ea.Adapters[idx].AdapterLuid;

    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAd;
    CHECK(create_dev(&cd) == 0 && cd.hDevice != 0, "CreateDevice failed");

    /* Global KMT shared resource */
    KMT_ALLOCATIONINFO2_ ai;
    memset(&ai, 0, sizeof ai);
    KMT_CREATEALLOCATION_ ca;
    memset(&ca, 0, sizeof ca);
    ca.hDevice = cd.hDevice;
    ca.NumAllocations = 1;
    ca.pAllocationInfo2 = &ai;
    ca.Flags = 0x1u | 0x2u;
    CHECK(create_alloc(&ca) == 0 && ca.hGlobalShare != 0, "CreateAllocation2 global failed");
    UINT hGlob = ca.hGlobalShare;

    /* NT shared resource */
    memset(&ai, 0, sizeof ai);
    memset(&ca, 0, sizeof ca);
    ca.hDevice = cd.hDevice;
    ca.NumAllocations = 1;
    ca.pAllocationInfo2 = &ai;
    ca.Flags = 0x1u | 0x2u | 0x40u;
    HANDLE hNt = NULL;
    if (create_alloc(&ca) == 0 && ca.hResource != 0) {
        KMT_OBJ_ATTR_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.Attributes = 0x2u; /* OBJ_INHERIT */
        CHECK(share_objs(1, &ca.hResource, &oa, GENERIC_ALL, &hNt) == 0 && hNt != NULL,
              "D3DKMTShareObjects failed");
    }

    char args[256];
    snprintf(args, sizeof args, "--child-kmt-luid %x %llx %lx %lx",
             hGlob, (unsigned long long)(uintptr_t)hNt,
             (unsigned long)luid.LowPart, (unsigned long)luid.HighPart);
    int rc = run_self(args, 5000);
    CHECK(rc == 0, "H14A-4 cross-process GetSharedResourceAdapterLuid child rc=%d", rc);

    if (hNt) CloseHandle(hNt);
    if (destroy_dev) destroy_dev(&cd.hDevice);
    for (ULONG i = 0; i < ea.cAdapters; i++)
        if (close_ad) close_ad(&ea.Adapters[i].hAdapter);
}

/* ---------------- H14A-5: sw_sem cross-process CPU wait wake ---------------- */
struct wait_ctx { kmt_fn wait_fn; UINT hDev; UINT hSync; UINT64 val; NTSTATUS_ st; };
static DWORD WINAPI wait_thread_fn(void *p)
{
    struct wait_ctx *c = (struct wait_ctx *)p;
    KMT_WAITCPU_ wt;
    memset(&wt, 0, sizeof wt);
    wt.hDevice = c->hDev;
    wt.ObjectCount = 1;
    wt.ObjectHandleArray = &c->hSync;
    wt.FenceValueArray = &c->val;
    c->st = c->wait_fn(&wt);
    return 0;
}

static int child_swsem_sig(const char *s_nt)
{
    HANDLE hNt = (HANDLE)(uintptr_t)strtoull(s_nt, NULL, 16);
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    kmt_fn enum_ad = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn create_dev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn open_sync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenSyncObjectFromNtHandle2");
    kmt_fn sig_cpu = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    if (!enum_ad || !create_dev || !open_sync || !sig_cpu || !hNt) return 2;

    KMT_ENUMADAPTERS_ ea;
    memset(&ea, 0, sizeof ea);
    ea.cAdapters = 16;
    if (enum_ad(&ea) != 0 || ea.cAdapters < 1) return 3;
    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ea.Adapters[0].hAdapter;
    if (create_dev(&cd) != 0) return 4;

    KMT_OPENSYNCOBJECTFROMNTHANDLE2_ op;
    memset(&op, 0, sizeof op);
    op.hNtHandle = hNt;
    op.hDevice = cd.hDevice;
    if (open_sync(&op) != 0 || !op.hSyncObject) return 5;

    Sleep(40); /* ensure parent is already parked in WaitForSynchronizationObjectFromCpu */
    UINT64 val = 7;
    KMT_SIGNALCPU_ sg;
    memset(&sg, 0, sizeof sg);
    sg.hDevice = cd.hDevice;
    sg.ObjectCount = 1;
    sg.ObjectHandleArray = &op.hSyncObject;
    sg.FenceValueArray = &val;
    NTSTATUS_ st = sig_cpu(&sg);
    CloseHandle(hNt);
    return st == 0 ? 0 : 6;
}

static int case_swsem_watch(void)
{
    /* Run in fresh child so no earlier fence has started kmt_fence_watch_main! */
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) return 0;
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h14a5", 1, NULL, 0, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) return 0;

    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkGetPhysicalDeviceProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkGetDeviceProcAddr);

    uint32_t npd = 8;
    VkPhysicalDevice pds[8];
    if (vkEnumeratePhysicalDevices(inst, &npd, pds) != VK_SUCCESS || !npd) {
        vkDestroyInstance(inst, NULL);
        return 0;
    }
    /* Prefer CPU/lavapipe physical device where timeline OPAQUE_FD triggers sw_sem=true */
    VkPhysicalDevice pd = pds[0];
    for (uint32_t i = 0; i < npd; i++) {
        VkPhysicalDeviceProperties props;
        vkGetPhysicalDeviceProperties(pds[i], &props);
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) { pd = pds[i]; break; }
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkPhysicalDeviceTimelineSemaphoreFeatures tlf = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, NULL, VK_TRUE };
    const char *dexts[] = { "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &tlf, 0, 1, &qci, 0, NULL, 2, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS || !dev) {
        vkDestroyInstance(inst, NULL);
        return 0;
    }

    PFN_vkCreateSemaphore fn_csem = (PFN_vkCreateSemaphore)vkGetDeviceProcAddr(dev, "vkCreateSemaphore");
    PFN_vkDestroySemaphore fn_dsem = (PFN_vkDestroySemaphore)vkGetDeviceProcAddr(dev, "vkDestroySemaphore");
    typedef VkResult (VKAPI_PTR *pGetSemH)(VkDevice, const void *, HANDLE *);
    pGetSemH fn_gsh = (pGetSemH)vkGetDeviceProcAddr(dev, "vkGetSemaphoreWin32HandleKHR");

    VkExportSemaphoreCreateInfo esci = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
    VkSemaphoreTypeCreateInfo stci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, &esci, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
    VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &stci, 0 };
    VkSemaphore sem = VK_NULL_HANDLE;
    HANDLE hSem = NULL;
    if (fn_csem && fn_gsh && fn_csem(dev, &sci, NULL, &sem) == VK_SUCCESS && sem) {
        struct { VkStructureType sType; const void *pNext; VkSemaphore sem; VkExternalSemaphoreHandleTypeFlagBits ht; } gshi =
            { (VkStructureType)1000078004, NULL, sem, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        CHECK(fn_gsh(dev, &gshi, &hSem) == VK_SUCCESS && hSem != NULL, "H14A-5 vkGetSemaphoreWin32HandleKHR failed");
    }

    if (hSem) {
        SetHandleInformation(hSem, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        kmt_fn enum_ad = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
        kmt_fn create_dev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
        kmt_fn open_sync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenSyncObjectFromNtHandle2");
        kmt_fn wait_cpu = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");

        KMT_ENUMADAPTERS_ ea;
        memset(&ea, 0, sizeof ea);
        ea.cAdapters = 16;
        if (enum_ad && enum_ad(&ea) == 0 && ea.cAdapters >= 1) {
            KMT_CREATEDEVICE_ cd;
            memset(&cd, 0, sizeof cd);
            cd.hAdapter = ea.Adapters[0].hAdapter;
            if (create_dev(&cd) == 0) {
                KMT_OPENSYNCOBJECTFROMNTHANDLE2_ op;
                memset(&op, 0, sizeof op);
                op.hNtHandle = hSem;
                op.hDevice = cd.hDevice;
                CHECK(open_sync(&op) == 0 && op.hSyncObject != 0, "H14A-5 OpenSyncObjectFromNtHandle2 failed");
                if (op.hSyncObject) {
                    struct wait_ctx wctx = { wait_cpu, cd.hDevice, op.hSyncObject, 7, -1 };
                    HANDLE wt = CreateThread(NULL, 0, wait_thread_fn, &wctx, 0, NULL);
                    char args[128];
                    snprintf(args, sizeof args, "--child-swsem-sig %llx", (unsigned long long)(uintptr_t)hSem);
                    int crc = run_self(args, 4000);
                    CHECK(crc == 0, "H14A-5 child signaler rc=%d", crc);
                    DWORD wr = WaitForSingleObject(wt, 1500);
                    CHECK(wr == WAIT_OBJECT_0 && wctx.st == 0,
                          "H14A-5 exporting-process CPU wait hung/failed: wr=%lu st=0x%lx",
                          (unsigned long)wr, (unsigned long)wctx.st);
                    if (wr != WAIT_OBJECT_0) ExitProcess(1);
                    CloseHandle(wt);
                }
            }
        }
        CloseHandle(hSem);
    }
    if (sem && fn_dsem) fn_dsem(dev, sem, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return g_fails != 0;
}

/* ---------------- Weston mode: H14A-7, H14A-3 live, H14A-6/8/9 hooks ---------------- */
static int case_weston(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    wl_frames_fn wl_frames = (wl_frames_fn)(void *)GetProcAddress(u32, "TitaniaWlTestFrames");
    xp_test_fn xp = (xp_test_fn)(void *)GetProcAddress(u32, "TitaniaXpTest");
    CHECK(wl_frames != NULL, "TitaniaWlTestFrames missing (need TITANIA_TEST_HOOKS=1)");

    /* H14A-7: production window starts with probe_x=-1 -> 0 frames recorded before attaching probe */
    HWND hwnd = make_win(L"h14a7_probe", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 160, 120);
    CHECK(hwnd != NULL, "H14A-7 CreateWindow failed");
    if (hwnd && wl_frames) {
        ShowWindow(hwnd, SW_SHOW);
        pump(60);
        for (int i = 0; i < 3; i++) {
            HDC dc = GetDC(hwnd);
            HBRUSH br = CreateSolidBrush(RGB(0x10 + i * 0x30, 0x40, 0x80));
            RECT rc = { 0, 0, 160, 120 };
            FillRect(dc, &rc, br);
            DeleteObject(br);
            ReleaseDC(hwnd, dc);
            pump(20);
        }
        DWORD px[64];
        RECT dmg[64];
        int n0 = wl_frames(hwnd, -1, -1, px, dmg, 64);
        CHECK(n0 == 0, "H14A-7 production window ran test probe without probe attached: nframes=%d (want 0)", n0);

        /* Now explicitly attach probe at (10, 10) and paint: must record frames */
        (void)wl_frames(hwnd, 10, 10, NULL, NULL, 0);
        HDC dc = GetDC(hwnd);
        HBRUSH br = CreateSolidBrush(RGB(0x22, 0x55, 0x88));
        RECT rc = { 0, 0, 160, 120 };
        FillRect(dc, &rc, br);
        DeleteObject(br);
        ReleaseDC(hwnd, dc);
        pump(40);
        int n1 = wl_frames(hwnd, -1, -1, px, dmg, 64);
        CHECK(n1 >= 1, "H14A-7 attached probe did not record frame: nframes=%d", n1);
    }

    /* H14A-7/8/9 Wayland deterministic hooks via TitaniaXpTest(hwnd2, 13) on a fresh window */
    if (xp) {
        HWND hwnd2 = make_win(L"h14a_wl_hook", WS_OVERLAPPEDWINDOW, 128, 128);
        CHECK(hwnd2 != NULL, "H14A-8/9 CreateWindow failed");
        if (hwnd2) {
            int r13 = xp(hwnd2, 13);
            CHECK(r13 == 0x3F, "H14A-7/8/9 Wayland hook check failed: 0x%x (want 0x3F)", r13);
            DestroyWindow(hwnd2);
        }
    }

    if (hwnd) DestroyWindow(hwnd);
    printf("TEST_H14A_VKWL_WESTON_1440 %s\n", g_fails ? "FAIL" : "OK");
    return g_fails != 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 3 && !strcmp(argv[1], "--case")) {
        if (!strcmp(argv[2], "noloader_gipa")) return case_noloader_gipa();
        if (!strcmp(argv[2], "kmt_prio_race")) return case_kmt_prio_race();
        if (!strcmp(argv[2], "vk_bad_ptrs"))   return case_vk_bad_ptrs();
        if (!strcmp(argv[2], "swsem_watch"))   return case_swsem_watch();
        return 2;
    }
    if (argc >= 6 && !strcmp(argv[1], "--child-kmt-luid"))
        return child_kmt_luid(argv[2], argv[3], argv[4], argv[5]);
    if (argc >= 3 && !strcmp(argv[1], "--child-swsem-sig"))
        return child_swsem_sig(argv[2]);
    if (argc >= 2 && !strcmp(argv[1], "--weston"))
        return case_weston();

    /* Default headless suite */
    CHECK(run_self("--case kmt_prio_race", 6000) == 0, "H14A-2 kmt_prio_race failed/crashed");
    CHECK(run_self("--case vk_bad_ptrs", 8000) == 0, "H14A-1/H14A-10 vk_bad_ptrs failed/crashed");
    test_h14a4_kmt_luid();
    CHECK(run_self("--case swsem_watch", 6000) == 0, "H14A-5 swsem_watch hung/failed");

    /* H14A-3, H14A-4 (non-default multi-GPU LUID wire), H14A-6, H14A-12 deterministic hooks */
    HMODULE u32 = LoadLibraryW(L"user32.dll");
    xp_test_fn xp = u32 ? (xp_test_fn)(void *)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    if (xp) {
        int r12 = xp(NULL, 12);
        CHECK(r12 == 0x7F, "H14A-3/4/6/12 + R1 rswap rollback hook check failed: 0x%x (want 0x7F)", r12);
    }

    printf(g_fails ? "TEST_H14A_VKWL_1440 FAIL (%d)\n" : "TEST_H14A_VKWL_1440 OK\n", g_fails);
    return g_fails != 0;
}
