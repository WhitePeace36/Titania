/* Hunt-15 Priority #1A Vulkan / Wayland WSI / D3DKMT / DXCore regression tests (H15A-1..H15A-8):
 *   default (headless):
 *     - H15A-1: DXCoreAdapterFactory::GetAdapterByLuid VirtualProtect(PAGE_NOACCESS) race on
 *       ppvAdapter (both slow & cached fast paths) + bad pointer/IID checks + COM identity.
 *     - H15A-4: vkGetCalibratedTimestamps{KHR,EXT} post-snapshot info[i].timeDomain TOCTOU race
 *       (n=20 > 16 heap path) must never return unconverted ns as QPC on VK_SUCCESS, plus fault-safe ts.
 *     - H15A-5: ext_append_cloned_pnext failure on straddling PAGE_NOACCESS pNext node across all 6
 *       wrappers (vkGetPhysicalDeviceImageFormatProperties2, vkCreateImage, vkCreateBuffer,
 *       vkAllocateMemory [with prior import cleanup], vkCreateSemaphore [bin+timeline], vkCreateFence).
 *     - H15A-6: vkCreateInstance tt_poke_copy failure rollback resets dev_dispatch (tt_real_* == NULL).
 *     - H15A-8: tt_kmt_h14a_test does not double-close bundle_fd (errno stays 0, no EBADF).
 *   --weston (under headless Weston 15, TITANIA_TEST_WESTON=1):
 *     - H15A-2: fix_extent VirtualProtect(PAGE_NOACCESS) race on VkSurfaceCapabilitiesKHR *
 *       must not fault under vk_lock (no tt_host_fault_fatal, vk_lock stays usable).
 *     - H15A-3 & H15A-7: tt_wl_embed_present remote_frame OOM rollback + NULL Wayland proxy
 *       guards & pace_waiting/pw.pending preservation across all 6 src/wayland*.cpp files.
 */
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include "vk_common.h"

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef int (WINAPI *xp_test_fn)(HWND, int);

/* ---- VEH helper for intentional off-lock guest AVs ---- */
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

/* ---------------- H15A-1: DXCore GetAdapterByLuid race ---------------- */
DEFINE_GUID(IID_IDXCoreAdapterFactory_, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);
DEFINE_GUID(IID_IDXCoreAdapterList_,    0x526c7776, 0x40e9, 0x459b, 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28);
DEFINE_GUID(IID_IDXCoreAdapter_,        0xf0db4c7f, 0xfe5a, 0x42a2, 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e);
DEFINE_GUID(ATTR_D3D11_GRAPHICS_,       0x8c47866b, 0x7583, 0x450d, 0xf0, 0xf0, 0x6b, 0xad, 0xa8, 0x95, 0xaf, 0x4b);
DEFINE_GUID(IID_BOGUS_,                 0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x99);

typedef struct DXAdapter_ DXAdapter_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DXAdapter_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(DXAdapter_ *);
    ULONG   (WINAPI *Release)(DXAdapter_ *);
    BOOL    (WINAPI *IsValid)(DXAdapter_ *);
    BOOL    (WINAPI *IsAttributeSupported)(DXAdapter_ *, const GUID *);
    BOOL    (WINAPI *IsPropertySupported)(DXAdapter_ *, uint32_t);
    HRESULT (WINAPI *GetProperty)(DXAdapter_ *, uint32_t, size_t, void *);
    HRESULT (WINAPI *GetPropertySize)(DXAdapter_ *, uint32_t, size_t *);
    BOOL    (WINAPI *IsQueryStateSupported)(DXAdapter_ *, uint32_t);
    HRESULT (WINAPI *QueryState)(DXAdapter_ *, uint32_t, size_t, const void *, size_t, void *);
    BOOL    (WINAPI *IsSetStateSupported)(DXAdapter_ *, uint32_t);
    HRESULT (WINAPI *SetState)(DXAdapter_ *, uint32_t, size_t, const void *, size_t, const void *);
    HRESULT (WINAPI *GetFactory)(DXAdapter_ *, const GUID *, void **);
} DXAdapterVtbl_;
struct DXAdapter_ { const DXAdapterVtbl_ *lpVtbl; };

typedef struct DXAdapterList_ DXAdapterList_;
typedef struct {
    HRESULT  (WINAPI *QueryInterface)(DXAdapterList_ *, const GUID *, void **);
    ULONG    (WINAPI *AddRef)(DXAdapterList_ *);
    ULONG    (WINAPI *Release)(DXAdapterList_ *);
    HRESULT  (WINAPI *GetAdapter)(DXAdapterList_ *, uint32_t, const GUID *, void **);
    uint32_t (WINAPI *GetAdapterCount)(DXAdapterList_ *);
    BOOL     (WINAPI *IsStale)(DXAdapterList_ *);
    HRESULT  (WINAPI *GetFactory)(DXAdapterList_ *, const GUID *, void **);
    HRESULT  (WINAPI *Sort)(DXAdapterList_ *, uint32_t, const uint32_t *);
    BOOL     (WINAPI *IsAdapterPreferenceSupported)(DXAdapterList_ *, uint32_t);
} DXAdapterListVtbl_;
struct DXAdapterList_ { const DXAdapterListVtbl_ *lpVtbl; };

typedef struct DXFactory_ DXFactory_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DXFactory_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(DXFactory_ *);
    ULONG   (WINAPI *Release)(DXFactory_ *);
    HRESULT (WINAPI *CreateAdapterList)(DXFactory_ *, uint32_t, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *GetAdapterByLuid)(DXFactory_ *, const LUID *, const GUID *, void **);
    BOOL    (WINAPI *IsNotificationTypeSupported)(DXFactory_ *, uint32_t);
    HRESULT (WINAPI *RegisterEventNotification)(DXFactory_ *, void *, uint32_t, void *, void *, uint32_t *);
    HRESULT (WINAPI *UnregisterEventNotification)(DXFactory_ *, uint32_t);
} DXFactoryVtbl_;
struct DXFactory_ { const DXFactoryVtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *pDXCoreCreateAdapterFactory)(const GUID *, void **);

static int case_dxcore_race(void)
{
    HMODULE mod = LoadLibraryW(L"dxcore.dll");
    CHECK(mod != NULL, "H15A-1 LoadLibrary(dxcore.dll) failed");
    if (!mod) return 1;
    pDXCoreCreateAdapterFactory fn = (pDXCoreCreateAdapterFactory)(void *)GetProcAddress(mod, "DXCoreCreateAdapterFactory");
    CHECK(fn != NULL, "H15A-1 DXCoreCreateAdapterFactory missing");
    if (!fn) return 1;

    DXFactory_ *fac = NULL;
    HRESULT hr = fn(&IID_IDXCoreAdapterFactory_, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "H15A-1 DXCoreCreateAdapterFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return 1;

    DXAdapterList_ *list = NULL;
    hr = fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D11_GRAPHICS_, &IID_IDXCoreAdapterList_, (void **)&list);
    CHECK(hr == S_OK && list != NULL, "H15A-1 CreateAdapterList hr=0x%lx", (unsigned long)hr);
    if (!list) { fac->lpVtbl->Release(fac); return 1; }
    uint32_t cnt = list->lpVtbl->GetAdapterCount(list);
    CHECK(cnt >= 1, "H15A-1 GetAdapterCount=%u", cnt);
    if (cnt < 1) { list->lpVtbl->Release(list); fac->lpVtbl->Release(fac); return 1; }

    DXAdapter_ *ad0 = NULL;
    hr = list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_, (void **)&ad0);
    CHECK(hr == S_OK && ad0 != NULL, "H15A-1 GetAdapter(0) hr=0x%lx", (unsigned long)hr);
    LUID luid = { 0, 0 };
    if (ad0) {
        hr = ad0->lpVtbl->GetProperty(ad0, 0 /* InstanceLuid */, sizeof luid, &luid);
        CHECK(hr == S_OK, "H15A-1 GetProperty(InstanceLuid) hr=0x%lx", (unsigned long)hr);
    }

    /* Static bad-pointer checks */
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_, NULL) == E_POINTER, "H15A-1 NULL out");
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_, (void **)ro) == E_POINTER, "H15A-1 RO out");
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_, (void **)na) == E_POINTER, "H15A-1 NA out");
    void *tmp_out = (void *)(uintptr_t)0xdeadbeef;
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_BOGUS_, &tmp_out) == E_NOINTERFACE && tmp_out == NULL, "H15A-1 bogus IID");
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);

    /* Concurrent PAGE_NOACCESS/PAGE_READWRITE flip race on cached fast path (ad0 live) AND slow path */
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    g_flip_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_flip_stop = 0;
    HANDLE ft = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);

    int ok_hits = 0, err_hits = 0;
    DWORD t0 = GetTickCount();
    /* Phase 1: cached fast path (ad0 is still in live_adapters_) */
    while (GetTickCount() - t0 < 80) {
        DXAdapter_ *got = NULL;
        HRESULT r = E_FAIL;
        int av = CATCH_AV((r = fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_, (void **)g_flip_page)));
        if (!av && r == S_OK) {
            /* Safe read of written pointer while flipping */
            int av2 = CATCH_AV((got = *(DXAdapter_ *volatile *)g_flip_page));
            if (!av2 && got) { got->lpVtbl->Release(got); ok_hits++; }
        } else {
            err_hits++;
        }
    }
    /* Release list & ad0 so slow path (get_or_create_adapter_locked) is hit too */
    if (ad0) { ad0->lpVtbl->Release(ad0); ad0 = NULL; }
    list->lpVtbl->Release(list); list = NULL;
    t0 = GetTickCount();
    while (GetTickCount() - t0 < 80) {
        DXAdapter_ *got = NULL;
        HRESULT r = E_FAIL;
        int av = CATCH_AV((r = fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_, (void **)g_flip_page)));
        if (!av && r == S_OK) {
            int av2 = CATCH_AV((got = *(DXAdapter_ *volatile *)g_flip_page));
            if (!av2 && got) { got->lpVtbl->Release(got); ok_hits++; }
        } else {
            err_hits++;
        }
    }

    InterlockedExchange(&g_flip_stop, 1);
    WaitForSingleObject(ft, 2000);
    CloseHandle(ft);
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_flip_page, 0, MEM_RELEASE);

    /* Verify cache_lock_ is still healthy and COM identity is intact */
    DXAdapter_ *a1 = NULL, *a2 = NULL;
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_, (void **)&a1) == S_OK && a1 != NULL, "H15A-1 post-race GetAdapterByLuid #1");
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_, (void **)&a2) == S_OK && a2 == a1, "H15A-1 post-race COM identity");
    CHECK(ok_hits + err_hits > 10, "H15A-1 race executed (%d ok, %d err)", ok_hits, err_hits);
    if (a2) a2->lpVtbl->Release(a2);
    if (a1) a1->lpVtbl->Release(a1);
    fac->lpVtbl->Release(fac);
    return g_fails != 0;
}

/* ---------------- H15A-4: calibrated_timestamps TOCTOU ---------------- */
typedef int32_t VkTimeDomainKHR_;
#define VK_TD_DEVICE_KHR_ 0
#define VK_TD_QPC_KHR_    3
typedef struct {
    VkStructureType sType;
    const void *pNext;
    VkTimeDomainKHR_ timeDomain;
} VkCalibInfo_;
typedef VkResult (VKAPI_PTR *pGetCalibDomains)(VkPhysicalDevice, uint32_t *, VkTimeDomainKHR_ *);
typedef VkResult (VKAPI_PTR *pGetCalibTS)(VkDevice, uint32_t, const VkCalibInfo_ *, uint64_t *, uint64_t *);

static int case_vk_calibrated_toctou(void)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) return 0;

    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h15a4", 1, NULL, 0, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) return 0;

    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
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

    VkPhysicalDevice pd = VK_NULL_HANDLE;
    const char *ext_name = NULL;
    int is_khr = 0;
    for (uint32_t p = 0; p < npd && !ext_name; p++) {
        uint32_t ne = 0;
        vkEnumerateDeviceExtensionProperties(pds[p], NULL, &ne, NULL);
        if (!ne) continue;
        VkExtensionProperties *ep = (VkExtensionProperties *)calloc(ne, sizeof *ep);
        if (!ep) continue;
        vkEnumerateDeviceExtensionProperties(pds[p], NULL, &ne, ep);
        for (uint32_t i = 0; i < ne; i++) {
            if (!strcmp(ep[i].extensionName, "VK_KHR_calibrated_timestamps")) { pd = pds[p]; ext_name = "VK_KHR_calibrated_timestamps"; is_khr = 1; break; }
            if (!strcmp(ep[i].extensionName, "VK_EXT_calibrated_timestamps")) { pd = pds[p]; ext_name = "VK_EXT_calibrated_timestamps"; is_khr = 0; }
        }
        free(ep);
    }
    if (!pd || !ext_name) {
        vkDestroyInstance(inst, NULL);
        return 0;
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, &ext_name, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS || !dev) {
        vkDestroyInstance(inst, NULL);
        return 0;
    }

    pGetCalibDomains fn_dom = (pGetCalibDomains)gipa(inst, is_khr ? "vkGetPhysicalDeviceCalibrateableTimeDomainsKHR" : "vkGetPhysicalDeviceCalibrateableTimeDomainsEXT");
    pGetCalibTS fn_ts = (pGetCalibTS)vkGetDeviceProcAddr(dev, is_khr ? "vkGetCalibratedTimestampsKHR" : "vkGetCalibratedTimestampsEXT");
    CHECK(fn_dom != NULL && fn_ts != NULL, "H15A-4 calibrated timestamp functions missing");
    if (fn_dom && fn_ts) {
        uint32_t nd = 0;
        fn_dom(pd, &nd, NULL);
        VkTimeDomainKHR_ doms[16];
        if (nd > 16) nd = 16;
        int has_qpc = 0;
        if (nd && fn_dom(pd, &nd, doms) == VK_SUCCESS) {
            for (uint32_t i = 0; i < nd; i++) if (doms[i] == VK_TD_QPC_KHR_) has_qpc = 1;
        }
        CHECK(has_qpc, "H15A-4 QPC time domain not advertised");

        /* n = 20 (> 16 -> exercises heap allocation path too) */
        VkCalibInfo_ info[20];
        uint64_t ts[20], max_dev = 0;
        for (int i = 0; i < 20; i++) {
            info[i].sType = (VkStructureType)1000184000; /* VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_EXT/KHR */
            info[i].pNext = NULL;
            info[i].timeDomain = VK_TD_QPC_KHR_;
        }

        /* Sanity single call */
        LARGE_INTEGER qpc0, qpc1;
        QueryPerformanceCounter(&qpc0);
        VkResult r0 = fn_ts(dev, 20, info, ts, &max_dev);
        QueryPerformanceCounter(&qpc1);
        CHECK(r0 == VK_SUCCESS, "H15A-4 baseline calibrated_timestamps failed: %d", (int)r0);
        if (r0 == VK_SUCCESS) {
            int64_t diff = (int64_t)ts[1] - (int64_t)qpc0.QuadPart;
            if (diff < 0) diff = -diff;
            CHECK(diff < 50000000LL, "H15A-4 baseline ts[1] far from QPC: ts=%llu qpc=%llu",
                  (unsigned long long)ts[1], (unsigned long long)qpc0.QuadPart);
        }

        /* Concurrent PAGE_NOACCESS/PAGE_READWRITE race on ts[20] (n=20 > 16 heap path):
         * must never leak heap_buf or crash with tt_host_fault_fatal. */
        g_main_tid = GetCurrentThreadId();
        PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
        g_flip_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        g_flip_stop = 0;
        HANDLE t = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
        int succ = 0, iters = 0;
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 80) {
            VkResult r = VK_ERROR_UNKNOWN;
            int av = CATCH_AV((r = fn_ts(dev, 20, info, (uint64_t *)g_flip_page, &max_dev)));
            if (!av && r == VK_SUCCESS) succ++;
            iters++;
        }
        InterlockedExchange(&g_flip_stop, 1);
        WaitForSingleObject(t, 2000);
        CloseHandle(t);
        RemoveVectoredExceptionHandler(veh);
        VirtualFree(g_flip_page, 0, MEM_RELEASE);
        CHECK(iters > 10, "H15A-4 ts race executed (%d iters, %d succ)", iters, succ);
    }

    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return g_fails != 0;
}

/* ---------------- H15A-5: ext_append_cloned_pnext ignored returns ---------------- */
static int case_vk_pnext_clone(void)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) return 0;

    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h15a5", 1, NULL, 0, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) return 0;

    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkGetPhysicalDeviceImageFormatProperties2);
    LOAD(inst, vkGetPhysicalDeviceMemoryProperties);

    uint32_t npd = 8;
    VkPhysicalDevice pds[8];
    if (vkEnumeratePhysicalDevices(inst, &npd, pds) != VK_SUCCESS || !npd) {
        vkDestroyInstance(inst, NULL);
        return 0;
    }
    VkPhysicalDevice pd = pds[0];

    /* Allocate 2 adjacent pages: page 1 RW, page 2 NOACCESS.
     * Place a known pNext struct (VkImageStencilUsageCreateInfo: sType=1000246000) so its
     * header (sType + pNext) fits at the end of page 1, while its payload byte falls on page 2! */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H15A-5 VirtualAlloc failed");
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
    typedef struct { VkStructureType sType; const void *pNext; } BaseIn_;
    BaseIn_ *straddle = (BaseIn_ *)(pages + 4096 - sizeof(BaseIn_));
    straddle->sType = (VkStructureType)1000246000; /* VK_STRUCTURE_TYPE_IMAGE_STENCIL_USAGE_CREATE_INFO */

    /* 1. vkGetPhysicalDeviceImageFormatProperties2 (ext_image_format_props2_impl) */
    if (vkGetPhysicalDeviceImageFormatProperties2) {
        VkPhysicalDeviceExternalImageFormatInfo eifi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        straddle->pNext = &eifi;
        VkPhysicalDeviceImageFormatInfo2 ifi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2, straddle,
            VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
            VK_IMAGE_USAGE_TRANSFER_SRC_BIT, 0
        };
        VkExternalImageFormatProperties eifp = { VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES, NULL, {0,0,0} };
        VkImageFormatProperties2 ifp = { VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2, &eifp, {} };
        VkResult r = vkGetPhysicalDeviceImageFormatProperties2(pd, &ifi, &ifp);
        CHECK(r == VK_ERROR_OUT_OF_HOST_MEMORY, "H15A-5 ImageFormatProperties2 expected OOM, got %d", (int)r);
    }

    const char *want_exts[] = {
        "VK_KHR_external_memory", "VK_KHR_external_memory_win32",
        "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32",
        "VK_KHR_external_fence", "VK_KHR_external_fence_win32"
    };
    uint32_t ne = 0;
    vkEnumerateDeviceExtensionProperties(pd, NULL, &ne, NULL);
    VkExtensionProperties *ep = ne ? (VkExtensionProperties *)calloc(ne, sizeof *ep) : NULL;
    if (ep) vkEnumerateDeviceExtensionProperties(pd, NULL, &ne, ep);
    const char *en[6];
    uint32_t nen = 0;
    for (int k = 0; k < 6; k++) {
        for (uint32_t i = 0; i < ne; i++) {
            if (!strcmp(ep[i].extensionName, want_exts[k])) { en[nen++] = want_exts[k]; break; }
        }
    }
    free(ep);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkPhysicalDeviceTimelineSemaphoreFeatures tlf = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, NULL, VK_TRUE };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &tlf, 0, 1, &qci, 0, NULL, nen, en, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS || !dev) {
        dci.pNext = NULL;
        vkCreateDevice(pd, &dci, NULL, &dev);
    }
    CHECK(dev != VK_NULL_HANDLE, "H15A-5 vkCreateDevice failed");
    if (dev) {
        PFN_vkCreateImage fn_cimg = (PFN_vkCreateImage)vkGetDeviceProcAddr(dev, "vkCreateImage");
        PFN_vkDestroyImage fn_dimg = (PFN_vkDestroyImage)vkGetDeviceProcAddr(dev, "vkDestroyImage");
        PFN_vkCreateBuffer fn_cbuf = (PFN_vkCreateBuffer)vkGetDeviceProcAddr(dev, "vkCreateBuffer");
        PFN_vkDestroyBuffer fn_dbuf = (PFN_vkDestroyBuffer)vkGetDeviceProcAddr(dev, "vkDestroyBuffer");
        PFN_vkAllocateMemory fn_amem = (PFN_vkAllocateMemory)vkGetDeviceProcAddr(dev, "vkAllocateMemory");
        PFN_vkFreeMemory fn_fmem = (PFN_vkFreeMemory)vkGetDeviceProcAddr(dev, "vkFreeMemory");
        PFN_vkCreateSemaphore fn_csem = (PFN_vkCreateSemaphore)vkGetDeviceProcAddr(dev, "vkCreateSemaphore");
        PFN_vkDestroySemaphore fn_dsem = (PFN_vkDestroySemaphore)vkGetDeviceProcAddr(dev, "vkDestroySemaphore");
        PFN_vkCreateFence fn_cfen = (PFN_vkCreateFence)vkGetDeviceProcAddr(dev, "vkCreateFence");
        PFN_vkDestroyFence fn_dfen = (PFN_vkDestroyFence)vkGetDeviceProcAddr(dev, "vkDestroyFence");

#ifdef _WIN64
#define H15A5_OUT_OK(h, sentinel) ((h) == VK_NULL_HANDLE)
#else
/* On i386, vk32_conv_pnext rejects the straddling node with VK_ERROR_OUT_OF_HOST_MEMORY
 * before tt_vk_special_* runs, leaving *out untouched (sentinel) or zeroed. */
#define H15A5_OUT_OK(h, sentinel) ((h) == VK_NULL_HANDLE || (h) == (sentinel))
#endif
        /* 2. vkCreateImage */
        if (fn_cimg) {
            VkExternalMemoryImageCreateInfo emi = {
                VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, NULL,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            straddle->pNext = &emi;
            VkImageCreateInfo ci = {
                VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, straddle, 0,
                VK_IMAGE_TYPE_2D, VK_FORMAT_R8G8B8A8_UNORM, { 16, 16, 1 }, 1, 1,
                VK_SAMPLE_COUNT_1_BIT, VK_IMAGE_TILING_OPTIMAL, VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
                VK_SHARING_MODE_EXCLUSIVE, 0, NULL, VK_IMAGE_LAYOUT_UNDEFINED
            };
            VkImage img = (VkImage)(uintptr_t)0x1234;
            VkResult r = fn_cimg(dev, &ci, NULL, &img);
            CHECK(r == VK_ERROR_OUT_OF_HOST_MEMORY && H15A5_OUT_OK(img, (VkImage)(uintptr_t)0x1234),
                  "H15A-5 vkCreateImage expected OOM, got r=%d img=%llu", (int)r, (unsigned long long)img);
            if (r == VK_SUCCESS && img && fn_dimg) fn_dimg(dev, img, NULL);
        }

        /* 3. vkCreateBuffer */
        if (fn_cbuf) {
            VkExternalMemoryBufferCreateInfo emb = {
                VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            straddle->pNext = &emb;
            VkBufferCreateInfo ci = {
                VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, straddle, 0,
                4096, VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL
            };
            VkBuffer buf = (VkBuffer)(uintptr_t)0x1234;
            VkResult r = fn_cbuf(dev, &ci, NULL, &buf);
            CHECK(r == VK_ERROR_OUT_OF_HOST_MEMORY && H15A5_OUT_OK(buf, (VkBuffer)(uintptr_t)0x1234),
                  "H15A-5 vkCreateBuffer expected OOM, got r=%d buf=%llu", (int)r, (unsigned long long)buf);
            if (r == VK_SUCCESS && buf && fn_dbuf) fn_dbuf(dev, buf, NULL);
        }

        /* 4. vkAllocateMemory (plain export + prior Win32 import FD/pin cleanup path) */
        if (fn_amem) {
            VkExportMemoryAllocateInfo emai = {
                VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            straddle->pNext = &emai;
            VkMemoryAllocateInfo ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, straddle, 4096, 0 };
            VkDeviceMemory mem = (VkDeviceMemory)(uintptr_t)0x1234;
            VkResult r = fn_amem(dev, &ai, NULL, &mem);
            CHECK(r == VK_ERROR_OUT_OF_HOST_MEMORY && H15A5_OUT_OK(mem, (VkDeviceMemory)(uintptr_t)0x1234),
                  "H15A-5 vkAllocateMemory expected OOM, got r=%d mem=%llu", (int)r, (unsigned long long)mem);
            if (r == VK_SUCCESS && mem && fn_fmem) fn_fmem(dev, mem, NULL);

            /* Also test import-before-bad-node so import_fd + imp_nt_pin cleanup runs */
            typedef VkResult (VKAPI_PTR *pGetMemH)(VkDevice, const void *, HANDLE *);
            pGetMemH fn_gmh = (pGetMemH)vkGetDeviceProcAddr(dev, "vkGetMemoryWin32HandleKHR");
            if (fn_gmh) {
                VkMemoryAllocateInfo ai_exp = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &emai, 4096, 0 };
                VkDeviceMemory exp_mem = VK_NULL_HANDLE;
                if (fn_amem(dev, &ai_exp, NULL, &exp_mem) == VK_SUCCESS && exp_mem) {
                    struct { VkStructureType sType; const void *pNext; VkDeviceMemory mem; VkExternalMemoryHandleTypeFlagBits ht; } gmhi =
                        { (VkStructureType)1000073004, NULL, exp_mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                    HANDLE hMem = NULL;
                    if (fn_gmh(dev, &gmhi, &hMem) == VK_SUCCESS && hMem) {
                        /* Chain: ImportWin32HandleInfoKHR -> straddle (fails!) -> ExportMemoryAllocateInfo (last_mod=2) */
                        straddle->pNext = &emai;
                        struct { VkStructureType sType; const void *pNext; VkExternalMemoryHandleTypeFlagBits ht; HANDLE h; LPCWSTR name; } imwi =
                            { (VkStructureType)1000073000, straddle, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, hMem, NULL };
                        VkMemoryAllocateInfo ai_imp = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imwi, 4096, 0 };
                        VkDeviceMemory imp_mem = (VkDeviceMemory)(uintptr_t)0x5678;
                        VkResult ri = fn_amem(dev, &ai_imp, NULL, &imp_mem);
                        CHECK(ri == VK_ERROR_OUT_OF_HOST_MEMORY && H15A5_OUT_OK(imp_mem, (VkDeviceMemory)(uintptr_t)0x5678),
                              "H15A-5 vkAllocateMemory(import+bad pNext) expected OOM, got r=%d mem=%llu", (int)ri, (unsigned long long)imp_mem);
                        if (ri == VK_SUCCESS && imp_mem && fn_fmem) fn_fmem(dev, imp_mem, NULL);
                        CloseHandle(hMem);
                    }
                    if (fn_fmem) fn_fmem(dev, exp_mem, NULL);
                }
            }
        }

        /* 5. vkCreateSemaphore (binary + timeline export) */
        if (fn_csem) {
            VkExportSemaphoreCreateInfo esci = {
                VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL,
                VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            straddle->pNext = &esci;
            VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, straddle, 0 };
            VkSemaphore sem = (VkSemaphore)(uintptr_t)0x1234;
            VkResult r = fn_csem(dev, &sci, NULL, &sem);
            CHECK(r == VK_ERROR_OUT_OF_HOST_MEMORY && H15A5_OUT_OK(sem, (VkSemaphore)(uintptr_t)0x1234),
                  "H15A-5 vkCreateSemaphore expected OOM, got r=%d sem=%llu", (int)r, (unsigned long long)sem);
            if (r == VK_SUCCESS && sem && fn_dsem) fn_dsem(dev, sem, NULL);

            /* Straddling VkSemaphoreTypeCreateInfo before VkExportSemaphoreCreateInfo */
            BaseIn_ *st_straddle = (BaseIn_ *)(pages + 4096 - sizeof(BaseIn_));
            st_straddle->sType = VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO;
            st_straddle->pNext = &esci;
            VkSemaphoreCreateInfo sci2 = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, st_straddle, 0 };
            VkSemaphore sem2 = (VkSemaphore)(uintptr_t)0x5678;
            VkResult r2 = fn_csem(dev, &sci2, NULL, &sem2);
            CHECK(r2 == VK_ERROR_OUT_OF_HOST_MEMORY && H15A5_OUT_OK(sem2, (VkSemaphore)(uintptr_t)0x5678),
                  "H15A-5 vkCreateSemaphore(straddling semType) expected OOM, got r=%d sem=%llu", (int)r2, (unsigned long long)sem2);
            if (r2 == VK_SUCCESS && sem2 && fn_dsem) fn_dsem(dev, sem2, NULL);
            straddle->sType = (VkStructureType)1000246000;
        }

        /* 6. vkCreateFence */
        if (fn_cfen) {
            VkExportFenceCreateInfo efci = {
                VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, NULL,
                VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            straddle->pNext = &efci;
            VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, straddle, 0 };
            VkFence fen = (VkFence)(uintptr_t)0x1234;
            VkResult r = fn_cfen(dev, &fci, NULL, &fen);
            CHECK(r == VK_ERROR_OUT_OF_HOST_MEMORY && H15A5_OUT_OK(fen, (VkFence)(uintptr_t)0x1234),
                  "H15A-5 vkCreateFence expected OOM, got r=%d fen=%llu", (int)r, (unsigned long long)fen);
            if (r == VK_SUCCESS && fen && fn_dfen) fn_dfen(dev, fen, NULL);
        }
#undef H15A5_OUT_OK

        vkDestroyDevice(dev, NULL);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
    vkDestroyInstance(inst, NULL);
    return g_fails != 0;
}

/* ---------------- H15A-6 & H15A-8: vkCreateInstance rollback reset + d3dkmt no double close ---------------- */
static int case_vk_inst_reset(void)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) return 0;

    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro != NULL, "H15A-6 VirtualAlloc failed");
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h15a6", 1, NULL, 0, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkResult r = vkCreateInstance(&ici, NULL, (VkInstance *)ro);
    CHECK(r == VK_ERROR_OUT_OF_HOST_MEMORY, "H15A-6 vkCreateInstance(RO out) expected OOM, got %d", (int)r);
    VirtualFree(ro, 0, MEM_RELEASE);

    HMODULE u32 = LoadLibraryW(L"user32.dll");
    xp_test_fn xp = u32 ? (xp_test_fn)(void *)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    if (xp) {
        void *calib_pages = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(calib_pages != NULL, "H15A-4 VirtualAlloc(8192) failed");
        int r14 = xp((HWND)calib_pages, 14);
        CHECK(r14 == 0x07, "H15A-4/H15A-6/H15A-8 hook check failed: 0x%x (want 0x07)", r14);
        if (calib_pages) VirtualFree(calib_pages, 0, MEM_RELEASE);
    }
    return g_fails != 0;
}

/* ---------------- H15A-2: fix_extent lock-held guest read race (Weston) ---------------- */
typedef struct {
    VkStructureType sType;
    const void *pNext;
    uint32_t flags;
    HINSTANCE hinstance;
    HWND hwnd;
} VkWin32SurfCI_;
typedef VkResult (VKAPI_PTR *pCreateWin32Surf)(VkInstance, const VkWin32SurfCI_ *, const VkAllocationCallbacks *, VkSurfaceKHR *);
typedef VkResult (VKAPI_PTR *pGetSurfCaps)(VkPhysicalDevice, VkSurfaceKHR, VkSurfaceCapabilitiesKHR *);

static int case_vk_fix_extent_race(void)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) return 0;

    const char *exts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h15a2", 1, NULL, 0, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 2, exts };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) return 0;

    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkDestroySurfaceKHR);
    LOAD(inst, vkDestroyInstance);
    pCreateWin32Surf fn_csurf = (pCreateWin32Surf)gipa(inst, "vkCreateWin32SurfaceKHR");
    pGetSurfCaps fn_caps = (pGetSurfCaps)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");

    uint32_t npd = 8;
    VkPhysicalDevice pds[8];
    if (!fn_csurf || !fn_caps || vkEnumeratePhysicalDevices(inst, &npd, pds) != VK_SUCCESS || !npd) {
        vkDestroyInstance(inst, NULL);
        return 0;
    }

    HWND hwnd = make_win(L"h15a2_fix_extent", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 200, 150);
    CHECK(hwnd != NULL, "H15A-2 CreateWindow failed");
    ShowWindow(hwnd, SW_SHOW);
    pump(40);

    VkWin32SurfCI_ sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), hwnd };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    VkResult r = fn_csurf(inst, &sci, NULL, &surf);
    CHECK(r == VK_SUCCESS && surf != VK_NULL_HANDLE, "H15A-2 vkCreateWin32SurfaceKHR r=%d", (int)r);
    if (surf) {
        g_main_tid = GetCurrentThreadId();
        PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
        g_flip_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        g_flip_stop = 0;
        HANDLE ft = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);

        int iters = 0;
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 120) {
            (void)CATCH_AV(fn_caps(pds[0], surf, (VkSurfaceCapabilitiesKHR *)g_flip_page));
            iters++;
        }

        InterlockedExchange(&g_flip_stop, 1);
        WaitForSingleObject(ft, 2000);
        CloseHandle(ft);
        RemoveVectoredExceptionHandler(veh);
        VirtualFree(g_flip_page, 0, MEM_RELEASE);

        /* Verify vk_lock is not poisoned and normal query succeeds */
        VkSurfaceCapabilitiesKHR caps;
        memset(&caps, 0, sizeof caps);
        r = fn_caps(pds[0], surf, &caps);
        CHECK(r == VK_SUCCESS && caps.currentExtent.width > 0 && caps.currentExtent.height > 0,
              "H15A-2 post-race caps failed: r=%d ext=%ux%u (iters=%d)",
              (int)r, caps.currentExtent.width, caps.currentExtent.height, iters);
        vkDestroySurfaceKHR(inst, surf, NULL);
    }

    if (hwnd) DestroyWindow(hwnd);
    vkDestroyInstance(inst, NULL);
    return g_fails != 0;
}

/* ---------------- H15A-3 & H15A-7: Wayland NULL proxy & remote_frame OOM (Weston) ---------------- */
static int case_wl_null_proxies(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    xp_test_fn xp = (xp_test_fn)(void *)GetProcAddress(u32, "TitaniaXpTest");
    CHECK(xp != NULL, "H15A-3/7 TitaniaXpTest missing (need TITANIA_TEST_HOOKS=1)");
    HWND hwnd = make_win(L"h15a_wl_null", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 160, 120);
    CHECK(hwnd != NULL, "H15A-3/7 CreateWindow failed");
    if (hwnd && xp) {
        ShowWindow(hwnd, SW_SHOW);
        pump(60);
        int r15 = xp(hwnd, 15);
        CHECK(r15 == 0x3F, "H15A-3/H15A-7 Wayland NULL proxy / OOM hook failed: 0x%x (want 0x3F)", r15);
    }
    if (hwnd) DestroyWindow(hwnd);
    return g_fails != 0;
}

static int case_weston(void)
{
    CHECK(run_self("--case vk_fix_extent_race", 6000) == 0, "H15A-2 vk_fix_extent_race crashed/failed");
    CHECK(run_self("--case wl_null_proxies", 6000) == 0, "H15A-3/7 wl_null_proxies crashed/failed");
    printf(g_fails ? "TEST_H15A_VKWL_WESTON_1440 FAIL (%d)\n" : "TEST_H15A_VKWL_WESTON_1440 OK\n", g_fails);
    return g_fails != 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 3 && !strcmp(argv[1], "--case")) {
        if (!strcmp(argv[2], "dxcore_race"))         return case_dxcore_race();
        if (!strcmp(argv[2], "vk_calibrated_toctou")) return case_vk_calibrated_toctou();
        if (!strcmp(argv[2], "vk_pnext_clone"))      return case_vk_pnext_clone();
        if (!strcmp(argv[2], "vk_inst_reset"))       return case_vk_inst_reset();
        if (!strcmp(argv[2], "vk_fix_extent_race"))  return case_vk_fix_extent_race();
        if (!strcmp(argv[2], "wl_null_proxies"))     return case_wl_null_proxies();
        return 2;
    }
    if (argc >= 2 && !strcmp(argv[1], "--weston"))
        return case_weston();

    CHECK(run_self("--case dxcore_race", 6000) == 0, "H15A-1 dxcore_race crashed/failed");
    CHECK(run_self("--case vk_calibrated_toctou", 6000) == 0, "H15A-4 vk_calibrated_toctou failed");
    CHECK(run_self("--case vk_pnext_clone", 6000) == 0, "H15A-5 vk_pnext_clone failed");
    CHECK(run_self("--case vk_inst_reset", 6000) == 0, "H15A-6/8 vk_inst_reset failed");

    printf(g_fails ? "TEST_H15A_VKWL_1440 FAIL (%d)\n" : "TEST_H15A_VKWL_1440 OK\n", g_fails);
    return g_fails != 0;
}
