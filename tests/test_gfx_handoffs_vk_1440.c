/*
 * Regression tests for Cross-Device / Cross-API Graphics Handoff Sibling Bugs:
 *   H-2  (P0): vkImport{Semaphore,Fence}Win32HandleKHR -> vkGet{Semaphore,Fence}Win32HandleKHR
 *              on imported handles + KMT handle lifetime transfer on destroy/device-destroy.
 *   H-5  (P1): Multi-device same-ICD VK_KHR_win32_keyed_mutex queue->device resolution
 *              (non-blocking vkQueueSubmit / vkQueueSubmit2 without vkQueueWaitIdle deadlock).
 *   H-6  (P1): Unnamed NT export nt_obj caching across repeated vkGet*Win32HandleKHR calls
 *              (preserves D3DKMTEscape metadata even after closing Handle #1).
 *   H-7  (P1): OpenGL GL_DEVICE_LUID_EXT / GL_DEVICE_NODE_MASK_EXT queries matching DXGI LUID
 *              when GL_EXT_memory_object_win32 is advertised.
 *   H-10 (P1): DirectML RecordDispatch on non-CPU-mappable D3D12_HEAP_TYPE_DEFAULT GPU tensors
 *              (including multi-input binary op + cached staging reuse + in-place op).
 */
#define COBJMACROS
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <initguid.h>
#include <d3d12.h>
#include <dxgi.h>
#include <GL/gl.h>
#include <vulkan/vulkan.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- D3DKMT structs (Win11 ABI, 64-bit aligned) ---- */
typedef struct {
    UINT hAdapter;
    LUID AdapterLuid;
    ULONG NumOfSources;
    BOOL bPresentMoveRegionsPreferred;
} KMT_ADAPTERINFO;
typedef struct {
    ULONG NumAdapters;
    KMT_ADAPTERINFO Adapters[16];
} KMT_ENUMADAPTERS;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags;
    UINT hDevice;
    void *pCommandBuffer;
    UINT CommandBufferSize;
    void *pAllocationList;
    UINT AllocationListSize;
    void *pPatchLocationList;
    UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct {
    UINT hDevice;
} KMT_DESTROYDEVICE;
typedef struct {
    UINT hDevice;
    HANDLE hNtHandle;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
} KMT_QUERYRESINFO_NT;
typedef struct {
    UINT hAllocation;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT64 GpuVirtualAddress;
    ULONG_PTR Reserved[6];
} KMT_OPENALLOCINFO2;
typedef struct {
    UINT hDevice;
    HANDLE hNtHandle;
    UINT NumAllocations;
    KMT_OPENALLOCINFO2 *pOpenAllocationInfo2;
    UINT PrivateRuntimeDataSize;
    void *pPrivateRuntimeData;
    UINT ResourcePrivateDriverDataSize;
    void *pResourcePrivateDriverData;
    UINT TotalPrivateDriverDataBufferSize;
    void *pTotalPrivateDriverDataBuffer;
    UINT hResource;
    UINT hKeyedMutex;
    void *pKeyedMutexPrivateRuntimeData;
    UINT KeyedMutexPrivateRuntimeDataSize;
    UINT hSyncObject;
} KMT_OPENRES_NT;
typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
} KMT_DESTROYALLOC;
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    UINT Type;
    UINT Flags;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT hContext;
} KMT_ESCAPE;
typedef struct {
    HANDLE hNtHandle;
    UINT hSyncObject;
} KMT_OPENSYNC_NT;
typedef struct {
    UINT hSharedHandle;
    UINT hSyncObject;
    UINT64 Reserved[8];
} KMT_OPENSYNC;
typedef struct {
    UINT hSyncObject;
} KMT_DESTROYSYNC;

typedef LONG (WINAPI *pfn_kmt_t)(void *);
static pfn_kmt_t kmt_fn(const char *name)
{
    static HMODULE gdi = NULL;
    if (!gdi) gdi = LoadLibraryA("gdi32.dll");
    return gdi ? (pfn_kmt_t)(void *)GetProcAddress(gdi, name) : NULL;
}

typedef BOOL (WINAPI *pfn_CompareObjectHandles_t)(HANDLE, HANDLE);

static UINT open_kmt_device(UINT *out_adapter)
{
    pfn_kmt_t fn_enum = kmt_fn("D3DKMTEnumAdapters");
    pfn_kmt_t fn_cd = kmt_fn("D3DKMTCreateDevice");
    if (!fn_enum || !fn_cd) return 0;
    KMT_ENUMADAPTERS ea = { 0 };
    if (fn_enum(&ea) != 0 || ea.NumAdapters == 0) return 0;
    KMT_CREATEDEVICE cd = { 0 };
    cd.hAdapter = ea.Adapters[0].hAdapter;
    if (fn_cd(&cd) != 0) return 0;
    if (out_adapter) *out_adapter = cd.hAdapter;
    return cd.hDevice;
}

/* ---- Vulkan helpers ---- */
static BOOL has_dev_ext(PFN_vkEnumerateDeviceExtensionProperties pEnum, VkPhysicalDevice pd, const char *want)
{
    uint32_t n = 0;
    if (pEnum(pd, NULL, &n, NULL) != VK_SUCCESS || !n) return FALSE;
    VkExtensionProperties *exts = (VkExtensionProperties *)calloc(n, sizeof(*exts));
    if (!exts) return FALSE;
    BOOL found = FALSE;
    if (pEnum(pd, NULL, &n, exts) == VK_SUCCESS) {
        for (uint32_t i = 0; i < n; i++) {
            if (!strcmp(exts[i].extensionName, want)) { found = TRUE; break; }
        }
    }
    free(exts);
    return found;
}

static VkDevice create_vk_dev(PFN_vkCreateDevice pCreateDev, PFN_vkEnumerateDeviceExtensionProperties pEnumExt,
                              VkPhysicalDevice pd, uint32_t qfi, BOOL want_sync2, BOOL want_timeline,
                              BOOL *got_sync2, BOOL *got_timeline)
{
    const char *exts[16];
    uint32_t nexts = 0;
    const char *req[] = {
        "VK_KHR_external_memory_win32",
        "VK_KHR_win32_keyed_mutex",
        "VK_KHR_external_semaphore_win32",
        "VK_KHR_external_fence_win32",
    };
    for (size_t i = 0; i < sizeof(req) / sizeof(req[0]); i++) {
        if (!has_dev_ext(pEnumExt, pd, req[i])) return VK_NULL_HANDLE;
        exts[nexts++] = req[i];
    }
    BOOL sync2 = want_sync2 && has_dev_ext(pEnumExt, pd, "VK_KHR_synchronization2");
    if (sync2) exts[nexts++] = "VK_KHR_synchronization2";
    BOOL tl = want_timeline && has_dev_ext(pEnumExt, pd, "VK_KHR_timeline_semaphore");
    if (tl) exts[nexts++] = "VK_KHR_timeline_semaphore";
    if (got_sync2) *got_sync2 = sync2;
    if (got_timeline) *got_timeline = tl;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qfi, 1, &prio };
    VkPhysicalDeviceTimelineSemaphoreFeatures tl_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, NULL, VK_TRUE
    };
    VkPhysicalDeviceSynchronization2Features s2_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES, NULL, VK_TRUE
    };
    const void *pnext = NULL;
    if (tl) { tl_feat.pNext = (void *)pnext; pnext = &tl_feat; }
    if (sync2) { s2_feat.pNext = (void *)pnext; pnext = &s2_feat; }

    VkDeviceCreateInfo dci = {
        VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, pnext, 0,
        1, &qci, 0, NULL, nexts, exts, NULL
    };
    VkDevice dev = VK_NULL_HANDLE;
    if (pCreateDev(pd, &dci, NULL, &dev) != VK_SUCCESS) return VK_NULL_HANDLE;
    return dev;
}

typedef struct {
    HANDLE done;
    const char *volatile step;
} WatchCtx;
static DWORD WINAPI watchdog_proc(void *p)
{
    WatchCtx *w = (WatchCtx *)p;
    if (WaitForSingleObject(w->done, 4500) == WAIT_OBJECT_0) return 0;
    fprintf(stderr, "FAIL: H-5 deadlock watchdog fired at step=%s\n", w->step);
    fflush(stderr);
    ExitProcess(99);
}

static void test_vulkan_h2_h5_h6(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll)");
    if (!vk) return;

    PFN_vkGetInstanceProcAddr pGipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)(void *)GetProcAddress(vk, "vkCreateInstance");
    CHECK(pGipa && pCreateInst, "vkGetInstanceProcAddr / vkCreateInstance");
    if (!pGipa || !pCreateInst) { FreeLibrary(vk); return; }

    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "gfx_handoffs_1440", 1, "t", 1, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (pCreateInst(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        app.apiVersion = VK_API_VERSION_1_1;
        CHECK(pCreateInst(&ici, NULL, &inst) == VK_SUCCESS && inst, "vkCreateInstance");
    }
    if (!inst) { FreeLibrary(vk); return; }

    PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)pGipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices pEnumPd = (PFN_vkEnumeratePhysicalDevices)pGipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkEnumerateDeviceExtensionProperties pEnumExt = (PFN_vkEnumerateDeviceExtensionProperties)pGipa(inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkGetPhysicalDeviceMemoryProperties pGetMp = (PFN_vkGetPhysicalDeviceMemoryProperties)pGipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    PFN_vkGetPhysicalDeviceProperties pGetPdp = (PFN_vkGetPhysicalDeviceProperties)pGipa(inst, "vkGetPhysicalDeviceProperties");
    PFN_vkGetPhysicalDeviceExternalFenceProperties pGetEfp = (PFN_vkGetPhysicalDeviceExternalFenceProperties)pGipa(inst, "vkGetPhysicalDeviceExternalFenceProperties");
    PFN_vkCreateDevice pCreateDev = (PFN_vkCreateDevice)pGipa(inst, "vkCreateDevice");
    PFN_vkDestroyDevice pDestroyDev = (PFN_vkDestroyDevice)pGipa(inst, "vkDestroyDevice");
    PFN_vkGetDeviceProcAddr pGdpa = (PFN_vkGetDeviceProcAddr)pGipa(inst, "vkGetDeviceProcAddr");
    PFN_vkGetDeviceQueue pGetQueue = (PFN_vkGetDeviceQueue)pGipa(inst, "vkGetDeviceQueue");
    PFN_vkGetDeviceQueue2 pGetQueue2 = (PFN_vkGetDeviceQueue2)pGipa(inst, "vkGetDeviceQueue2");
    PFN_vkAllocateMemory pAllocMem = (PFN_vkAllocateMemory)pGipa(inst, "vkAllocateMemory");
    PFN_vkFreeMemory pFreeMem = (PFN_vkFreeMemory)pGipa(inst, "vkFreeMemory");
    PFN_vkCreateSemaphore pCreateSem = (PFN_vkCreateSemaphore)pGipa(inst, "vkCreateSemaphore");
    PFN_vkDestroySemaphore pDestroySem = (PFN_vkDestroySemaphore)pGipa(inst, "vkDestroySemaphore");
    PFN_vkSignalSemaphore pSignalSem = (PFN_vkSignalSemaphore)pGipa(inst, "vkSignalSemaphore");
    PFN_vkCreateFence pCreateFence = (PFN_vkCreateFence)pGipa(inst, "vkCreateFence");
    PFN_vkDestroyFence pDestroyFence = (PFN_vkDestroyFence)pGipa(inst, "vkDestroyFence");
    PFN_vkQueueSubmit pQueueSubmit = (PFN_vkQueueSubmit)pGipa(inst, "vkQueueSubmit");
    PFN_vkQueueWaitIdle pQueueWaitIdle = (PFN_vkQueueWaitIdle)pGipa(inst, "vkQueueWaitIdle");

    uint32_t npd = 0;
    CHECK(pEnumPd(inst, &npd, NULL) == VK_SUCCESS && npd > 0, "vkEnumeratePhysicalDevices count=%u", npd);
    if (!npd) { pDestroyInst(inst, NULL); FreeLibrary(vk); return; }
    VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(npd, sizeof(*pds));
    pEnumPd(inst, &npd, pds);
    VkPhysicalDevice pd = pds[0];
    for (uint32_t i = 0; i < npd; i++) {
        if (!has_dev_ext(pEnumExt, pds[i], "VK_KHR_external_memory_win32")) continue;
        VkPhysicalDeviceProperties pdp = { 0 };
        if (pGetPdp) pGetPdp(pds[i], &pdp);
        if (pdp.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU ||
            pdp.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) {
            pd = pds[i];
            break;
        }
    }
    free(pds);

    BOOL can_fence_opaque = FALSE;
    if (pGetEfp) {
        VkPhysicalDeviceExternalFenceInfo efi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_FENCE_INFO, NULL,
            VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkExternalFenceProperties efp = { VK_STRUCTURE_TYPE_EXTERNAL_FENCE_PROPERTIES, NULL, 0, 0, 0 };
        pGetEfp(pd, &efi, &efp);
        can_fence_opaque = (efp.externalFenceFeatures &
            (VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT)) ==
            (VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT);
    }

    BOOL got_sync2 = FALSE, got_tl = FALSE;
    VkDevice dev1 = create_vk_dev(pCreateDev, pEnumExt, pd, 0, TRUE, TRUE, &got_sync2, &got_tl);
    VkDevice dev2 = create_vk_dev(pCreateDev, pEnumExt, pd, 0, got_sync2, got_tl, NULL, NULL);
    CHECK(dev1 != VK_NULL_HANDLE && dev2 != VK_NULL_HANDLE, "create two VkDevices on same physical device");
    if (!dev1 || !dev2) {
        if (dev1) pDestroyDev(dev1, NULL);
        if (dev2) pDestroyDev(dev2, NULL);
        pDestroyInst(inst, NULL);
        FreeLibrary(vk);
        return;
    }

    PFN_vkGetMemoryWin32HandleKHR pGetMemH = (PFN_vkGetMemoryWin32HandleKHR)pGdpa(dev1, "vkGetMemoryWin32HandleKHR");
    PFN_vkGetSemaphoreWin32HandleKHR pGetSemH = (PFN_vkGetSemaphoreWin32HandleKHR)pGdpa(dev1, "vkGetSemaphoreWin32HandleKHR");
    PFN_vkImportSemaphoreWin32HandleKHR pImpSemH = (PFN_vkImportSemaphoreWin32HandleKHR)pGdpa(dev2, "vkImportSemaphoreWin32HandleKHR");
    PFN_vkGetFenceWin32HandleKHR pGetFenH = (PFN_vkGetFenceWin32HandleKHR)pGdpa(dev1, "vkGetFenceWin32HandleKHR");
    PFN_vkImportFenceWin32HandleKHR pImpFenH = (PFN_vkImportFenceWin32HandleKHR)pGdpa(dev2, "vkImportFenceWin32HandleKHR");
    PFN_vkQueueSubmit2 pQueueSubmit2 = got_sync2 ? (PFN_vkQueueSubmit2)pGdpa(dev1, "vkQueueSubmit2KHR") : NULL;
    if (!pQueueSubmit2 && got_sync2) pQueueSubmit2 = (PFN_vkQueueSubmit2)pGdpa(dev1, "vkQueueSubmit2");
    if (!pSignalSem && got_tl) pSignalSem = (PFN_vkSignalSemaphore)pGdpa(dev1, "vkSignalSemaphoreKHR");

    CHECK(pGetMemH && pGetSemH && pImpSemH && pGetFenH && pImpFenH, "Win32 external handle entry points");

    UINT kmt_adapter = 0;
    UINT kmt_dev = open_kmt_device(&kmt_adapter);
    CHECK(kmt_dev != 0, "open_kmt_device");

    pfn_CompareObjectHandles_t pCmpH = (pfn_CompareObjectHandles_t)(void *)GetProcAddress(
        GetModuleHandleA("kernelbase.dll"), "CompareObjectHandles");

    /* ================================================================
     * H-2 (P0): Imported Semaphore & Fence Re-Query + KMT Lifetime Transfer
     * ================================================================ */
    {
        /* 2a: Semaphore unnamed NT export -> dev2 import -> dev1 destroy -> dev2 re-export -> D3DKMT open */
        VkExportSemaphoreCreateInfo es = {
            VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
        };
        VkSemaphoreTypeCreateInfo tl_ci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, &es, VK_SEMAPHORE_TYPE_TIMELINE, 7 };
        VkSemaphoreCreateInfo sci1 = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, got_tl ? (const void *)&tl_ci : (const void *)&es, 0 };
        VkSemaphore sem1 = VK_NULL_HANDLE;
        CHECK(pCreateSem(dev1, &sci1, NULL, &sem1) == VK_SUCCESS && sem1, "H-2: create exportable sem1");

        HANDLE h_nt1 = NULL, h_nt1_dup = NULL;
        VkSemaphoreGetWin32HandleInfoKHR ghi1 = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem1, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        CHECK(pGetSemH(dev1, &ghi1, &h_nt1) == VK_SUCCESS && h_nt1, "H-2: export sem1 NT h1");
        /* H-6 check on unnamed semaphore: second export returns same underlying NT bundle */
        CHECK(pGetSemH(dev1, &ghi1, &h_nt1_dup) == VK_SUCCESS && h_nt1_dup, "H-6: export sem1 NT h1_dup");
        if (pCmpH && h_nt1 && h_nt1_dup)
            CHECK(pCmpH(h_nt1, h_nt1_dup), "H-6: unnamed semaphore NT handles refer to same object");
        if (h_nt1_dup) CloseHandle(h_nt1_dup);

        /* dev2 creates NON-exportable semaphore and imports h_nt1 */
        VkSemaphoreTypeCreateInfo tl_ci2 = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
        VkSemaphoreCreateInfo sci2 = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, got_tl ? (const void *)&tl_ci2 : NULL, 0 };
        VkSemaphore sem2 = VK_NULL_HANDLE;
        CHECK(pCreateSem(dev2, &sci2, NULL, &sem2) == VK_SUCCESS && sem2, "H-2: create non-exportable sem2");

        VkImportSemaphoreWin32HandleInfoKHR imp = {
            VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL,
            sem2, 0, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_nt1, NULL
        };
        CHECK(pImpSemH(dev2, &imp) == VK_SUCCESS, "H-2: dev2 import sem NT handle");
        CloseHandle(h_nt1);
        pDestroySem(dev1, sem1, NULL); /* destroy dev1's semaphore BEFORE dev2 re-exports! */

        HANDLE h_nt2 = NULL;
        VkSemaphoreGetWin32HandleInfoKHR ghi2 = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem2, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        CHECK(pGetSemH(dev2, &ghi2, &h_nt2) == VK_SUCCESS && h_nt2, "H-2: dev2 re-export imported sem NT handle after dev1 destroy");
        if (h_nt2 && kmt_dev) {
            pfn_kmt_t fn_open = kmt_fn("D3DKMTOpenSyncObjectFromNtHandle");
            pfn_kmt_t fn_dest = kmt_fn("D3DKMTDestroySynchronizationObject");
            KMT_OPENSYNC_NT os = { h_nt2, 0 };
            CHECK(fn_open && fn_open(&os) == 0 && os.hSyncObject != 0, "H-2: D3DKMTOpenSyncObjectFromNtHandle on re-exported sem");
            if (os.hSyncObject && fn_dest) { KMT_DESTROYSYNC ds = { os.hSyncObject }; fn_dest(&ds); }
            CloseHandle(h_nt2);
        }
        pDestroySem(dev2, sem2, NULL);

        /* 2b: Semaphore KMT export -> dev2 import -> dev1 destroy -> KMT handle stays alive via transfer! */
        VkSemaphore sem_k1 = VK_NULL_HANDLE, sem_k2 = VK_NULL_HANDLE;
        CHECK(pCreateSem(dev1, &sci1, NULL, &sem_k1) == VK_SUCCESS && sem_k1, "H-2: create sem_k1");
        CHECK(pCreateSem(dev2, &sci2, NULL, &sem_k2) == VK_SUCCESS && sem_k2, "H-2: create sem_k2");
        HANDLE hk1 = NULL, hk2 = NULL;
        VkSemaphoreGetWin32HandleInfoKHR gk1 = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem_k1, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT };
        CHECK(pGetSemH(dev1, &gk1, &hk1) == VK_SUCCESS && hk1, "H-2: export sem_k1 KMT");
        VkImportSemaphoreWin32HandleInfoKHR impk = {
            VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL,
            sem_k2, 0, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, hk1, NULL
        };
        CHECK(pImpSemH(dev2, &impk) == VK_SUCCESS, "H-2: dev2 import sem KMT");
        pDestroySem(dev1, sem_k1, NULL); /* transfers KMT ownership to sem_k2 */

        VkSemaphoreGetWin32HandleInfoKHR gk2 = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem_k2, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT };
        CHECK(pGetSemH(dev2, &gk2, &hk2) == VK_SUCCESS && hk2 == hk1,
              "H-2: dev2 re-export KMT sem after dev1 destroy (hk1=%p hk2=%p)", hk1, hk2);
        if (hk2) {
            pfn_kmt_t fn_os = kmt_fn("D3DKMTOpenSynchronizationObject");
            pfn_kmt_t fn_ds = kmt_fn("D3DKMTDestroySynchronizationObject");
            KMT_OPENSYNC os = { (UINT)(uintptr_t)hk2, 0, { 0 } };
            CHECK(fn_os && fn_os(&os) == 0 && os.hSyncObject != 0, "H-2: D3DKMTOpenSynchronizationObject on transferred KMT sem");
            if (os.hSyncObject && fn_ds) { KMT_DESTROYSYNC ds = { os.hSyncObject }; fn_ds(&ds); }
        }
        pDestroySem(dev2, sem_k2, NULL);

        /* 2c: Named NT semaphore import by case-mismatched name -> dev2 re-export -> CompareObjectHandles match */
        WCHAR sem_name[64], sem_name_ci[64];
        swprintf(sem_name, 64, L"Local\\tt_h2_CiSem_%lu", (unsigned long)GetCurrentProcessId());
        swprintf(sem_name_ci, 64, L"Local\\TT_H2_CISEM_%lu", (unsigned long)GetCurrentProcessId());
        VkExportSemaphoreWin32HandleInfoKHR ew_sem = {
            VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, NULL, 0x10000000u, sem_name
        };
        VkExportSemaphoreCreateInfo es_named = {
            VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, &ew_sem, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkSemaphoreCreateInfo sci_n = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &es_named, 0 };
        VkSemaphore sem_n1 = VK_NULL_HANDLE, sem_n2 = VK_NULL_HANDLE;
        VkSemaphoreCreateInfo sci_plain = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
        if (pCreateSem(dev1, &sci_n, NULL, &sem_n1) == VK_SUCCESS && sem_n1 &&
            pCreateSem(dev2, &sci_plain, NULL, &sem_n2) == VK_SUCCESS && sem_n2) {
            HANDLE hn1 = NULL, hn2 = NULL;
            VkSemaphoreGetWin32HandleInfoKHR ghn1 = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem_n1, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            CHECK(pGetSemH(dev1, &ghn1, &hn1) == VK_SUCCESS && hn1, "H-2: named sem export");
            VkImportSemaphoreWin32HandleInfoKHR impn = {
                VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL,
                sem_n2, 0, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, sem_name_ci
            };
            CHECK(pImpSemH(dev2, &impn) == VK_SUCCESS, "H-2: named sem import by case-insensitive name");
            VkSemaphoreGetWin32HandleInfoKHR ghn2 = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem_n2, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            CHECK(pGetSemH(dev2, &ghn2, &hn2) == VK_SUCCESS && hn2, "H-2: named sem re-export on dev2");
            if (pCmpH && hn1 && hn2)
                CHECK(pCmpH(hn1, hn2), "H-2: case-insensitive named sem re-export matches original NT object");
            if (hn1) CloseHandle(hn1);
            if (hn2) CloseHandle(hn2);
            pDestroySem(dev2, sem_n2, NULL);
            pDestroySem(dev1, sem_n1, NULL);
        }

        /* 2d: Fence NT + KMT import -> dev1 destroy -> dev2 re-export (when ICD supports opaque external fences) */
        if (can_fence_opaque) {
            VkExportFenceCreateInfo ef = {
                VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, NULL,
                VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
            };
            VkFenceCreateInfo fci1 = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &ef, 0 };
            VkFenceCreateInfo fci2 = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
            VkFence fen1 = VK_NULL_HANDLE, fen2 = VK_NULL_HANDLE;
            CHECK(pCreateFence(dev1, &fci1, NULL, &fen1) == VK_SUCCESS && fen1, "H-2: create exportable fen1");
            CHECK(pCreateFence(dev2, &fci2, NULL, &fen2) == VK_SUCCESS && fen2, "H-2: create non-exportable fen2");

            HANDLE hf1 = NULL, hf1_dup = NULL, hf2 = NULL;
            VkFenceGetWin32HandleInfoKHR gf1 = { VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, fen1, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            CHECK(pGetFenH(dev1, &gf1, &hf1) == VK_SUCCESS && hf1, "H-2: export fen1 NT");
            CHECK(pGetFenH(dev1, &gf1, &hf1_dup) == VK_SUCCESS && hf1_dup, "H-6: export fen1 NT dup");
            if (pCmpH && hf1 && hf1_dup)
                CHECK(pCmpH(hf1, hf1_dup), "H-6: unnamed fence NT handles refer to same object");
            if (hf1_dup) CloseHandle(hf1_dup);

            VkImportFenceWin32HandleInfoKHR impf = {
                VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL,
                fen2, 0, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT, hf1, NULL
            };
            CHECK(pImpFenH(dev2, &impf) == VK_SUCCESS, "H-2: dev2 import fence NT");
            CloseHandle(hf1);
            pDestroyFence(dev1, fen1, NULL);

            VkFenceGetWin32HandleInfoKHR gf2 = { VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, fen2, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            CHECK(pGetFenH(dev2, &gf2, &hf2) == VK_SUCCESS && hf2, "H-2: dev2 re-export imported fence NT after dev1 destroy");
            if (hf2) CloseHandle(hf2);
            pDestroyFence(dev2, fen2, NULL);

            /* Fence KMT transfer on destroy */
            VkFence fk1 = VK_NULL_HANDLE, fk2 = VK_NULL_HANDLE;
            CHECK(pCreateFence(dev1, &fci1, NULL, &fk1) == VK_SUCCESS && fk1, "H-2: create fk1");
            CHECK(pCreateFence(dev2, &fci2, NULL, &fk2) == VK_SUCCESS && fk2, "H-2: create fk2");
            HANDLE hfk1 = NULL, hfk2 = NULL;
            VkFenceGetWin32HandleInfoKHR gfk1 = { VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, fk1, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT };
            CHECK(pGetFenH(dev1, &gfk1, &hfk1) == VK_SUCCESS && hfk1, "H-2: export fk1 KMT");
            VkImportFenceWin32HandleInfoKHR impfk = {
                VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL,
                fk2, 0, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, hfk1, NULL
            };
            CHECK(pImpFenH(dev2, &impfk) == VK_SUCCESS, "H-2: dev2 import fence KMT");
            pDestroyFence(dev1, fk1, NULL);

            VkFenceGetWin32HandleInfoKHR gfk2 = { VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, fk2, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT };
            CHECK(pGetFenH(dev2, &gfk2, &hfk2) == VK_SUCCESS && hfk2 == hfk1,
                  "H-2: dev2 re-export KMT fence after dev1 destroy (hfk1=%p hfk2=%p)", hfk1, hfk2);
            pDestroyFence(dev2, fk2, NULL);
        }

        /* 2e: KMT semaphore lifetime transfer across vkDestroyDevice(dev_tmp) */
        {
            VkDevice dev_tmp = create_vk_dev(pCreateDev, pEnumExt, pd, 0, FALSE, got_tl, NULL, NULL);
            CHECK(dev_tmp != VK_NULL_HANDLE, "H-2: create dev_tmp for vkDestroyDevice transfer");
            if (dev_tmp) {
                VkSemaphore st1 = VK_NULL_HANDLE, st2 = VK_NULL_HANDLE;
                CHECK(pCreateSem(dev_tmp, &sci1, NULL, &st1) == VK_SUCCESS && st1, "H-2: create st1 on dev_tmp");
                CHECK(pCreateSem(dev2, &sci2, NULL, &st2) == VK_SUCCESS && st2, "H-2: create st2 on dev2");
                HANDLE htk1 = NULL, htk2 = NULL;
                VkSemaphoreGetWin32HandleInfoKHR gtk1 = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, st1, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT };
                CHECK(pGetSemH(dev_tmp, &gtk1, &htk1) == VK_SUCCESS && htk1, "H-2: export st1 KMT");
                VkImportSemaphoreWin32HandleInfoKHR impt = {
                    VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL,
                    st2, 0, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, htk1, NULL
                };
                CHECK(pImpSemH(dev2, &impt) == VK_SUCCESS, "H-2: import st1 KMT onto dev2");
                /* Destroy dev_tmp WITHOUT destroying st1 first: ext_win32_device_destroyed must transfer KMT to st2 */
                pDestroyDev(dev_tmp, NULL);
                VkSemaphoreGetWin32HandleInfoKHR gtk2 = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, st2, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT };
                CHECK(pGetSemH(dev2, &gtk2, &htk2) == VK_SUCCESS && htk2 == htk1,
                      "H-2: dev2 re-export KMT sem after vkDestroyDevice(dev_tmp) (htk1=%p htk2=%p)", htk1, htk2);
                pDestroySem(dev2, st2, NULL);
            }
        }
    }

    /* ================================================================
     * H-6 (P1): Unnamed NT Memory Export nt_obj Caching Preserves D3DKMTEscape
     * ================================================================ */
    VkPhysicalDeviceMemoryProperties mp = { 0 };
    pGetMp(pd, &mp);
    uint32_t mem_type = 0;
    for (uint32_t i = 0; i < mp.memoryTypeCount; i++) {
        if (mp.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) { mem_type = i; break; }
    }

    {
        VkExportMemoryAllocateInfo em = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &em, 4096, mem_type };
        VkDeviceMemory mem = VK_NULL_HANDLE;
        CHECK(pAllocMem(dev1, &mai, NULL, &mem) == VK_SUCCESS && mem, "H-6: allocate unnamed exportable memory");

        HANDLE h1 = NULL, h2 = NULL, h3 = NULL;
        VkMemoryGetWin32HandleInfoKHR gm = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        CHECK(pGetMemH(dev1, &gm, &h1) == VK_SUCCESS && h1, "H-6: export unnamed NT h1");
        if (h1 && kmt_dev) {
            pfn_kmt_t fn_open = kmt_fn("D3DKMTOpenResourceFromNtHandle");
            pfn_kmt_t fn_esc = kmt_fn("D3DKMTEscape");
            pfn_kmt_t fn_qri = kmt_fn("D3DKMTQueryResourceInfoFromNtHandle");
            pfn_kmt_t fn_da = kmt_fn("D3DKMTDestroyAllocation");

            KMT_OPENALLOCINFO2 alloc1 = { 0 };
            KMT_OPENRES_NT orn = { 0 };
            orn.hDevice = kmt_dev;
            orn.hNtHandle = h1;
            orn.NumAllocations = 1;
            orn.pOpenAllocationInfo2 = &alloc1;
            CHECK(fn_open && fn_open(&orn) == 0 && orn.hResource != 0, "H-6: OpenResourceFromNtHandle(h1)");

            /* Write 104-byte runtime metadata via D3DKMTEscape(0x80000000) */
            unsigned char payload[104];
            for (int i = 0; i < 104; i++) payload[i] = (unsigned char)(0xA0 ^ (i * 7 + 3));
            KMT_ESCAPE esc = { kmt_adapter, kmt_dev, 0x80000000u, 0, payload, sizeof(payload), orn.hResource };
            CHECK(fn_esc && fn_esc(&esc) == 0, "H-6: D3DKMTEscape(0x80000000)");

            /* Second export while h1 is open -> must preserve 104-byte Escape metadata */
            CHECK(pGetMemH(dev1, &gm, &h2) == VK_SUCCESS && h2, "H-6: export unnamed NT h2 while h1 open");
            if (pCmpH && h2) CHECK(pCmpH(h1, h2), "H-6: h1 and h2 refer to same NT object");
            KMT_QUERYRESINFO_NT q2 = { kmt_dev, h2, NULL, 0, 0, 0, 0 };
            CHECK(fn_qri && fn_qri(&q2) == 0 && q2.PrivateRuntimeDataSize == 104,
                  "H-6: QueryResourceInfo(h2) rt_sz=%u expected 104", q2.PrivateRuntimeDataSize);

            /* Close BOTH h1 and h2, then export h3 -> pinned unnamed nt_obj must still preserve Escape metadata! */
            CloseHandle(h1);
            CloseHandle(h2);
            CHECK(pGetMemH(dev1, &gm, &h3) == VK_SUCCESS && h3, "H-6: export unnamed NT h3 after closing h1+h2");
            KMT_QUERYRESINFO_NT q3 = { kmt_dev, h3, NULL, 0, 0, 0, 0 };
            CHECK(fn_qri && fn_qri(&q3) == 0 && q3.PrivateRuntimeDataSize == 104,
                  "H-6: QueryResourceInfo(h3) after CloseHandle(h1,h2) rt_sz=%u expected 104", q3.PrivateRuntimeDataSize);

            unsigned char rt_out[104] = { 0 };
            KMT_OPENALLOCINFO2 alloc3 = { 0 };
            KMT_OPENRES_NT orn3 = { 0 };
            orn3.hDevice = kmt_dev;
            orn3.hNtHandle = h3;
            orn3.NumAllocations = 1;
            orn3.pOpenAllocationInfo2 = &alloc3;
            orn3.PrivateRuntimeDataSize = sizeof(rt_out);
            orn3.pPrivateRuntimeData = rt_out;
            CHECK(fn_open(&orn3) == 0 && memcmp(rt_out, payload, sizeof(rt_out)) == 0,
                  "H-6: OpenResourceFromNtHandle(h3) read back exact 104B Escape payload");

            if (fn_da && orn3.hResource) { KMT_DESTROYALLOC da = { kmt_dev, orn3.hResource, NULL, 0 }; fn_da(&da); }
            if (fn_da && orn.hResource) { KMT_DESTROYALLOC da = { kmt_dev, orn.hResource, NULL, 0 }; fn_da(&da); }
            CloseHandle(h3);
        } else if (h1) {
            CloseHandle(h1);
        }
        pFreeMem(dev1, mem, NULL);
    }

    /* H-6 + ARC-1 regression: unnamed NT cache must separate non-km (D3D12_RESOURCE_BIT)
     * from km-bundled (OPAQUE_WIN32_BIT) exports on a keyed-mutex device in BOTH orders. */
    if (kmt_dev) {
        pfn_kmt_t fn_open = kmt_fn("D3DKMTOpenResourceFromNtHandle");
        pfn_kmt_t fn_da = kmt_fn("D3DKMTDestroyAllocation");
        pfn_kmt_t fn_dkm = kmt_fn("D3DKMTDestroyKeyedMutex");
        pfn_kmt_t fn_ds = kmt_fn("D3DKMTDestroySynchronizationObject");
        for (int order = 0; order < 2; order++) {
            VkExportMemoryAllocateInfo em2 = {
                VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT
            };
            VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &em2, 4096, mem_type };
            VkDeviceMemory mem2 = VK_NULL_HANDLE;
            CHECK(pAllocMem(dev1, &mai2, NULL, &mem2) == VK_SUCCESS && mem2,
                  "H-6/km-split order=%d: alloc dual-type mem", order);
            VkMemoryGetWin32HandleInfoKHR gd12 = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem2, VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT };
            VkMemoryGetWin32HandleInfoKHR gkm  = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem2, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            HANDLE h_d12 = NULL, h_km = NULL, h_rep = NULL;
            if (order == 0) {
                CHECK(pGetMemH(dev1, &gd12, &h_d12) == VK_SUCCESS && h_d12, "H-6/km-split[0]: export D3D12 first");
                CHECK(pGetMemH(dev1, &gkm,  &h_km)  == VK_SUCCESS && h_km,  "H-6/km-split[0]: export OPAQUE_WIN32 second");
                CHECK(pGetMemH(dev1, &gd12, &h_rep) == VK_SUCCESS && h_rep, "H-6/km-split[0]: re-export D3D12");
                if (pCmpH && h_d12 && h_rep) CHECK(pCmpH(h_d12, h_rep), "H-6/km-split[0]: D3D12 re-export shares NT obj");
                if (pCmpH && h_d12 && h_km)  CHECK(!pCmpH(h_d12, h_km), "H-6/km-split[0]: D3D12 and OPAQUE_WIN32 distinct");
            } else {
                CHECK(pGetMemH(dev1, &gkm,  &h_km)  == VK_SUCCESS && h_km,  "H-6/km-split[1]: export OPAQUE_WIN32 first");
                CHECK(pGetMemH(dev1, &gd12, &h_d12) == VK_SUCCESS && h_d12, "H-6/km-split[1]: export D3D12 second");
                CHECK(pGetMemH(dev1, &gkm,  &h_rep) == VK_SUCCESS && h_rep, "H-6/km-split[1]: re-export OPAQUE_WIN32");
                if (pCmpH && h_km && h_rep) CHECK(pCmpH(h_km, h_rep),  "H-6/km-split[1]: OPAQUE_WIN32 re-export shares NT obj");
                if (pCmpH && h_d12 && h_km) CHECK(!pCmpH(h_d12, h_km), "H-6/km-split[1]: D3D12 and OPAQUE_WIN32 distinct");
            }
            if (fn_open && h_d12) {
                KMT_OPENALLOCINFO2 ai = { 0 };
                KMT_OPENRES_NT orn = { 0 };
                orn.hDevice = kmt_dev; orn.hNtHandle = h_d12; orn.NumAllocations = 1; orn.pOpenAllocationInfo2 = &ai;
                CHECK(fn_open(&orn) == 0 && orn.hResource != 0, "H-6/km-split[%d]: open D3D12 NT", order);
                CHECK(orn.hKeyedMutex == 0 && orn.hSyncObject == 0,
                      "H-6/km-split[%d]: D3D12 must have no km=%u/sync=%u", order, orn.hKeyedMutex, orn.hSyncObject);
                if (fn_da && orn.hResource) { KMT_DESTROYALLOC da = { kmt_dev, orn.hResource, NULL, 0 }; fn_da(&da); }
                if (fn_dkm && orn.hKeyedMutex) { UINT hk = orn.hKeyedMutex; fn_dkm(&hk); }
                if (fn_ds && orn.hSyncObject) { UINT hs = orn.hSyncObject; fn_ds(&hs); }
            }
            if (fn_open && h_km) {
                KMT_OPENALLOCINFO2 ai = { 0 };
                KMT_OPENRES_NT orn = { 0 };
                orn.hDevice = kmt_dev; orn.hNtHandle = h_km; orn.NumAllocations = 1; orn.pOpenAllocationInfo2 = &ai;
                CHECK(fn_open(&orn) == 0 && orn.hResource != 0, "H-6/km-split[%d]: open OPAQUE_WIN32 NT", order);
                CHECK(orn.hKeyedMutex != 0 && orn.hSyncObject != 0,
                      "H-6/km-split[%d]: OPAQUE_WIN32 must bundle km=%u/sync=%u", order, orn.hKeyedMutex, orn.hSyncObject);
                if (fn_da && orn.hResource) { KMT_DESTROYALLOC da = { kmt_dev, orn.hResource, NULL, 0 }; fn_da(&da); }
                if (fn_dkm && orn.hKeyedMutex) { UINT hk = orn.hKeyedMutex; fn_dkm(&hk); }
                if (fn_ds && orn.hSyncObject) { UINT hs = orn.hSyncObject; fn_ds(&hs); }
            }
            if (h_rep) CloseHandle(h_rep);
            if (h_d12) CloseHandle(h_d12);
            if (h_km)  CloseHandle(h_km);
            pFreeMem(dev1, mem2, NULL);
        }
    }

    /* ================================================================
     * H-5 (P1): Multi-Device Same-ICD KeyedMutex Non-Blocking Release
     * ================================================================ */
    if (got_tl && pSignalSem) {
        VkQueue q1 = VK_NULL_HANDLE, q2 = VK_NULL_HANDLE;
        pGetQueue(dev1, 0, 0, &q1);
        if (pGetQueue2) {
            VkDeviceQueueInfo2 qi2 = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_INFO_2, NULL, 0, 0, 0 };
            pGetQueue2(dev2, &qi2, &q2);
        } else {
            pGetQueue(dev2, 0, 0, &q2);
        }
        CHECK(q1 != VK_NULL_HANDLE && q2 != VK_NULL_HANDLE, "H-5: get queues on dev1 and dev2");

        VkExportMemoryAllocateInfo em = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkMemoryAllocateInfo mai1 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &em, 4096, mem_type };
        VkDeviceMemory m1 = VK_NULL_HANDLE, m2 = VK_NULL_HANDLE;
        CHECK(pAllocMem(dev1, &mai1, NULL, &m1) == VK_SUCCESS && m1, "H-5: alloc m1");

        HANDLE hmem = NULL;
        VkMemoryGetWin32HandleInfoKHR gm = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, m1, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        CHECK(pGetMemH(dev1, &gm, &hmem) == VK_SUCCESS && hmem, "H-5: export m1 NT");

        VkImportMemoryWin32HandleInfoKHR im = {
            VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, hmem, NULL
        };
        VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &im, 4096, mem_type };
        CHECK(pAllocMem(dev2, &mai2, NULL, &m2) == VK_SUCCESS && m2, "H-5: import m2 on dev2");
        if (hmem) CloseHandle(hmem);

        VkSemaphoreTypeCreateInfo tci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &tci, 0 };
        VkSemaphore tl_sem = VK_NULL_HANDLE;
        CHECK(pCreateSem(dev1, &sci, NULL, &tl_sem) == VK_SUCCESS && tl_sem, "H-5: create timeline sem");

        WatchCtx wctx = { CreateEventA(NULL, TRUE, FALSE, NULL), "submit1" };
        HANDLE wth = CreateThread(NULL, 0, watchdog_proc, &wctx, 0, NULL);

        /* dev1 submits waiting on unsignaled tl_sem==1 and releasing keyed mutex 0->1.
         * Without H-5 fix, vk_dev_for_queue_locked marks ambiguous=true -> vkQueueWaitIdle deadlocks here! */
        uint64_t wait_v = 1, acq_k = 0, rel_k = 1;
        uint32_t acq_to = 2000;
        VkTimelineSemaphoreSubmitInfo tl_sub = {
            VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, NULL, 1, &wait_v, 0, NULL
        };
        VkWin32KeyedMutexAcquireReleaseInfoKHR km1 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, &tl_sub,
            1, &m1, &acq_k, &acq_to,
            1, &m1, &rel_k
        };
        VkPipelineStageFlags stage = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
        VkSubmitInfo si1 = {
            VK_STRUCTURE_TYPE_SUBMIT_INFO, &km1,
            1, &tl_sem, &stage, 0, NULL, 0, NULL
        };
        CHECK(pQueueSubmit(q1, 1, &si1, VK_NULL_HANDLE) == VK_SUCCESS, "H-5: dev1 non-blocking vkQueueSubmit");

        /* While tl_sem is still 0, dev2 acquire(key=1, timeout=0) must time out */
        wctx.step = "timeout_probe";
        uint64_t probe_k = 1, rel_k2 = 2;
        uint32_t to_zero = 0, to_wait = 3000;
        VkWin32KeyedMutexAcquireReleaseInfoKHR km_probe = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &m2, &probe_k, &to_zero, 0, NULL, NULL
        };
        VkSubmitInfo si_probe = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km_probe, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(pQueueSubmit(q2, 1, &si_probe, VK_NULL_HANDLE) == VK_TIMEOUT, "H-5: dev2 acquire(1, 0ms) before signal == VK_TIMEOUT");

        /* Signal timeline -> dev1 completes -> km_releaser releases key 1 -> dev2 acquires 1 and releases 2 */
        wctx.step = "signal_and_handoff";
        VkSemaphoreSignalInfo ssi = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, tl_sem, 1 };
        CHECK(pSignalSem(dev1, &ssi) == VK_SUCCESS, "H-5: vkSignalSemaphore(1)");

        VkWin32KeyedMutexAcquireReleaseInfoKHR km2 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &m2, &probe_k, &to_wait,
            1, &m2, &rel_k2
        };
        VkSubmitInfo si2 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km2, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(pQueueSubmit(q2, 1, &si2, VK_NULL_HANDLE) == VK_SUCCESS, "H-5: dev2 keyed-mutex handoff 1->2");

        /* Also exercise vkQueueSubmit2 on multi-device if available */
        if (pQueueSubmit2) {
            wctx.step = "submit2";
            uint64_t wait_v2 = 2, acq_k2 = 2, rel_k3 = 3;
            VkSemaphoreSubmitInfo winfo = {
                VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, tl_sem, wait_v2, VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, 0
            };
            VkWin32KeyedMutexAcquireReleaseInfoKHR km3 = {
                VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
                1, &m1, &acq_k2, &to_wait,
                1, &m1, &rel_k3
            };
            VkSubmitInfo2 s2 = {
                VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km3, 0,
                1, &winfo, 0, NULL, 0, NULL
            };
            CHECK(pQueueSubmit2(q1, 1, &s2, VK_NULL_HANDLE) == VK_SUCCESS, "H-5: dev1 non-blocking vkQueueSubmit2");
            VkSemaphoreSignalInfo ssi2 = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, tl_sem, 2 };
            CHECK(pSignalSem(dev1, &ssi2) == VK_SUCCESS, "H-5: vkSignalSemaphore(2)");
            uint64_t rel_k4 = 4;
            VkWin32KeyedMutexAcquireReleaseInfoKHR km4 = {
                VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
                1, &m2, &rel_k3, &to_wait,
                1, &m2, &rel_k4
            };
            VkSubmitInfo2 s2b = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km4, 0, 0, NULL, 0, NULL, 0, NULL };
            CHECK(pQueueSubmit2(q2, 1, &s2b, VK_NULL_HANDLE) == VK_SUCCESS, "H-5: dev2 vkQueueSubmit2 handoff 3->4");
        }

        pQueueWaitIdle(q1);
        pQueueWaitIdle(q2);
        SetEvent(wctx.done);
        if (wth) { WaitForSingleObject(wth, 2000); CloseHandle(wth); }
        CloseHandle(wctx.done);

        pDestroySem(dev1, tl_sem, NULL);
        pFreeMem(dev2, m2, NULL);
        pFreeMem(dev1, m1, NULL);
    }

    if (kmt_dev) {
        pfn_kmt_t fn_dd = kmt_fn("D3DKMTDestroyDevice");
        if (fn_dd) { KMT_DESTROYDEVICE dd = { kmt_dev }; fn_dd(&dd); }
    }
    pDestroyDev(dev2, NULL);
    pDestroyDev(dev1, NULL);
    pDestroyInst(inst, NULL);
    FreeLibrary(vk);
}

/* ================================================================
 * H-7 (P1): OpenGL GL_DEVICE_LUID_EXT / GL_DEVICE_NODE_MASK_EXT
 * ================================================================ */
typedef void (WINAPI *pfn_glGetUnsignedBytevEXT)(GLenum, GLubyte *);
typedef void (WINAPI *pfn_glGetUnsignedBytei_vEXT)(GLenum, GLuint, GLubyte *);
typedef void (WINAPI *pfn_glGetIntegeri_v)(GLenum, GLuint, GLint *);
typedef void (WINAPI *pfn_glGetInteger64v)(GLenum, int64_t *);
typedef const GLubyte *(WINAPI *pfn_glGetStringi)(GLenum, GLuint);
typedef HRESULT (WINAPI *pfn_CreateDXGIFactory1)(REFIID, void **);

static BOOL get_kmt_primary_luid(LUID *out)
{
    pfn_kmt_t fn_enum = kmt_fn("D3DKMTEnumAdapters");
    if (!fn_enum) return FALSE;
    KMT_ENUMADAPTERS ea = { 0 };
    if (fn_enum(&ea) != 0 || ea.NumAdapters == 0) return FALSE;
    *out = ea.Adapters[0].AdapterLuid;
    return TRUE;
}

static BOOL get_dxgi_primary_luid(LUID *out)
{
    HMODULE dxgi = LoadLibraryA("dxgi.dll");
    if (!dxgi) return FALSE;
    pfn_CreateDXGIFactory1 fn = (pfn_CreateDXGIFactory1)(void *)GetProcAddress(dxgi, "CreateDXGIFactory1");
    if (!fn) { FreeLibrary(dxgi); return FALSE; }
    IDXGIFactory1 *fac = NULL;
    BOOL ok = FALSE;
    if (SUCCEEDED(fn(&IID_IDXGIFactory1, (void **)&fac)) && fac) {
        IDXGIAdapter1 *ad = NULL;
        if (SUCCEEDED(IDXGIFactory1_EnumAdapters1(fac, 0, &ad)) && ad) {
            DXGI_ADAPTER_DESC1 desc = { 0 };
            if (SUCCEEDED(IDXGIAdapter1_GetDesc1(ad, &desc))) {
                *out = desc.AdapterLuid;
                ok = TRUE;
            }
            IDXGIAdapter1_Release(ad);
        }
        IDXGIFactory1_Release(fac);
    }
    FreeLibrary(dxgi);
    return ok;
}

static void test_opengl_h7(void)
{
    HMODULE gl = LoadLibraryA("opengl32.dll");
    CHECK(gl != NULL, "H-7: LoadLibraryA(opengl32.dll)");
    if (!gl) return;

    typedef HGLRC (WINAPI *pfn_wglCreateContext)(HDC);
    typedef BOOL  (WINAPI *pfn_wglDeleteContext)(HGLRC);
    typedef BOOL  (WINAPI *pfn_wglMakeCurrent)(HDC, HGLRC);
    typedef PROC  (WINAPI *pfn_wglGetProcAddress)(LPCSTR);
    typedef const GLubyte *(WINAPI *pfn_glGetString)(GLenum);
    typedef GLenum (WINAPI *pfn_glGetError)(void);
    typedef void (WINAPI *pfn_glGetIntegerv)(GLenum, GLint *);
    typedef void (WINAPI *pfn_glGetBooleanv)(GLenum, GLboolean *);
    typedef void (WINAPI *pfn_glGetFloatv)(GLenum, GLfloat *);
    typedef void (WINAPI *pfn_glGetDoublev)(GLenum, GLdouble *);

    pfn_wglCreateContext pCreateCtx = (pfn_wglCreateContext)(void *)GetProcAddress(gl, "wglCreateContext");
    pfn_wglDeleteContext pDeleteCtx = (pfn_wglDeleteContext)(void *)GetProcAddress(gl, "wglDeleteContext");
    pfn_wglMakeCurrent pMakeCur = (pfn_wglMakeCurrent)(void *)GetProcAddress(gl, "wglMakeCurrent");
    pfn_wglGetProcAddress pWglGpa = (pfn_wglGetProcAddress)(void *)GetProcAddress(gl, "wglGetProcAddress");
    pfn_glGetString pGetStr = (pfn_glGetString)(void *)GetProcAddress(gl, "glGetString");
    pfn_glGetError pGetErr = (pfn_glGetError)(void *)GetProcAddress(gl, "glGetError");
    pfn_glGetIntegerv pGetIv = (pfn_glGetIntegerv)(void *)GetProcAddress(gl, "glGetIntegerv");
    pfn_glGetBooleanv pGetBv = (pfn_glGetBooleanv)(void *)GetProcAddress(gl, "glGetBooleanv");
    pfn_glGetFloatv pGetFv = (pfn_glGetFloatv)(void *)GetProcAddress(gl, "glGetFloatv");
    pfn_glGetDoublev pGetDv = (pfn_glGetDoublev)(void *)GetProcAddress(gl, "glGetDoublev");

    HWND hwnd = CreateWindowExA(0, "static", "", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    HDC hdc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL, PFD_TYPE_RGBA, 24 };
    int fmt = ChoosePixelFormat(hdc, &pfd);
    CHECK(fmt != 0 && SetPixelFormat(hdc, fmt, &pfd), "H-7: ChoosePixelFormat / SetPixelFormat");
    HGLRC rc = pCreateCtx ? pCreateCtx(hdc) : NULL;
    CHECK(rc != NULL && pMakeCur && pMakeCur(hdc, rc), "H-7: wglCreateContext / wglMakeCurrent");
    if (rc && pMakeCur) {
        const char *exts = pGetStr ? (const char *)pGetStr(GL_EXTENSIONS) : NULL;
        BOOL has_win32 = exts && strstr(exts, "GL_EXT_memory_object_win32") != NULL;
        if (!has_win32 && pGetIv && pWglGpa) {
            pfn_glGetStringi pGetStri = (pfn_glGetStringi)(void *)pWglGpa("glGetStringi");
            GLint n = 0;
            pGetIv(0x821D /* GL_NUM_EXTENSIONS */, &n);
            for (GLint i = 0; pGetStri && i < n; i++) {
                const char *e = (const char *)pGetStri(GL_EXTENSIONS, (GLuint)i);
                if (e && !strcmp(e, "GL_EXT_memory_object_win32")) { has_win32 = TRUE; break; }
            }
        }
        while (pGetErr && pGetErr() != GL_NO_ERROR) {}

        if (has_win32) {
            LUID kmt_luid = { 0, 0 };
            BOOL have_kmt = get_kmt_primary_luid(&kmt_luid);
            CHECK(have_kmt, "H-7: get_kmt_primary_luid");
            LUID dxgi_luid = { 0, 0 };
            BOOL have_dxgi = get_dxgi_primary_luid(&dxgi_luid);

            pfn_glGetUnsignedBytevEXT pGetUB = (pfn_glGetUnsignedBytevEXT)(void *)pWglGpa("glGetUnsignedBytevEXT");
            pfn_glGetUnsignedBytei_vEXT pGetUBi = (pfn_glGetUnsignedBytei_vEXT)(void *)pWglGpa("glGetUnsignedBytei_vEXT");
            pfn_glGetIntegeri_v pGetIvi = (pfn_glGetIntegeri_v)(void *)pWglGpa("glGetIntegeri_v");
            pfn_glGetInteger64v pGetI64 = (pfn_glGetInteger64v)(void *)pWglGpa("glGetInteger64v");

            CHECK(pGetUB != NULL, "H-7: glGetUnsignedBytevEXT present");
            if (pGetUB) {
                GLubyte luid_bytes[8] = { 0 };
                pGetUB(0x9599u /* GL_DEVICE_LUID_EXT */, luid_bytes);
                GLenum err = pGetErr();
                CHECK(err == GL_NO_ERROR, "H-7: glGetUnsignedBytevEXT(LUID) err=%#x", err);
                LUID gl_luid = { 0, 0 };
                memcpy(&gl_luid, luid_bytes, 8);
                CHECK(gl_luid.LowPart != 0 || gl_luid.HighPart != 0, "H-7: non-zero GL LUID");
                if (have_kmt)
                    CHECK(gl_luid.LowPart == kmt_luid.LowPart && gl_luid.HighPart == kmt_luid.HighPart,
                          "H-7: GL LUID (%#lx:%ld) matches D3DKMT (%#lx:%ld)",
                          (unsigned long)gl_luid.LowPart, (long)gl_luid.HighPart,
                          (unsigned long)kmt_luid.LowPart, (long)kmt_luid.HighPart);
                if (have_dxgi)
                    CHECK(gl_luid.LowPart == dxgi_luid.LowPart && gl_luid.HighPart == dxgi_luid.HighPart,
                          "H-7: GL LUID (%#lx:%ld) matches DXGI (%#lx:%ld)",
                          (unsigned long)gl_luid.LowPart, (long)gl_luid.HighPart,
                          (unsigned long)dxgi_luid.LowPart, (long)dxgi_luid.HighPart);

                if (pGetUBi) {
                    GLubyte luid_i[8] = { 0 };
                    pGetUBi(0x9599u, 0, luid_i);
                    err = pGetErr();
                    CHECK(err == GL_NO_ERROR && memcmp(luid_i, luid_bytes, 8) == 0,
                          "H-7: glGetUnsignedBytei_vEXT(LUID, 0) err=%#x", err);
                    pGetUBi(0x9599u, 1, luid_i);
                    err = pGetErr();
                    CHECK(err == GL_INVALID_VALUE, "H-7: glGetUnsignedBytei_vEXT(LUID, 1) err=%#x expected INVALID_VALUE", err);
                }
            }

            GLint mask = 0;
            pGetIv(0x959Au /* GL_DEVICE_NODE_MASK_EXT */, &mask);
            CHECK(pGetErr() == GL_NO_ERROR && mask == 1, "H-7: glGetIntegerv(NODE_MASK) mask=%d", mask);

            GLboolean bmask = GL_FALSE;
            pGetBv(0x959Au, &bmask);
            CHECK(pGetErr() == GL_NO_ERROR && bmask == GL_TRUE, "H-7: glGetBooleanv(NODE_MASK) bmask=%u", bmask);

            GLfloat fmask = 0.0f;
            pGetFv(0x959Au, &fmask);
            CHECK(pGetErr() == GL_NO_ERROR && fmask == 1.0f, "H-7: glGetFloatv(NODE_MASK) fmask=%f", fmask);

            GLdouble dmask = 0.0;
            pGetDv(0x959Au, &dmask);
            CHECK(pGetErr() == GL_NO_ERROR && dmask == 1.0, "H-7: glGetDoublev(NODE_MASK) dmask=%f", dmask);

            if (pGetI64) {
                int64_t mask64 = 0;
                pGetI64(0x959Au, &mask64);
                CHECK(pGetErr() == GL_NO_ERROR && mask64 == 1, "H-7: glGetInteger64v(NODE_MASK) mask64=%lld", (long long)mask64);
            }
            if (pGetIvi) {
                GLint mask_i = 0;
                pGetIvi(0x959Au, 0, &mask_i);
                CHECK(pGetErr() == GL_NO_ERROR && mask_i == 1, "H-7: glGetIntegeri_v(NODE_MASK, 0) mask=%d", mask_i);
                pGetIvi(0x959Au, 1, &mask_i);
                CHECK(pGetErr() == GL_INVALID_VALUE, "H-7: glGetIntegeri_v(NODE_MASK, 1) expected INVALID_VALUE");
            }
        }
        pMakeCur(NULL, NULL);
        pDeleteCtx(rc);
    }
    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
    FreeLibrary(gl);
}

/* ================================================================
 * H-10 (P1): DirectML RecordDispatch on D3D12_HEAP_TYPE_DEFAULT Buffers
 * ================================================================ */
DEFINE_GUID(IID_IDMLDevice_t, 0x6dbd6437, 0x96fd, 0x423f, 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f);
DEFINE_GUID(IID_IDMLOperator_t, 0x26caae7a, 0x3081, 0x4633, 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d);
DEFINE_GUID(IID_IDMLCompiledOperator_t, 0x6b15e56a, 0xbf5c, 0x4902, 0x92, 0xd8, 0xda, 0x3a, 0x65, 0x0a, 0xfe, 0xa4);
DEFINE_GUID(IID_IDMLBindingTable_t, 0x29c687dc, 0xde74, 0x4e3b, 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc);
DEFINE_GUID(IID_IDMLCommandRecorder_t, 0xe6857a76, 0x2e3e, 0x4fdd, 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53);

typedef struct {
    UINT32 DataType, Flags, DimensionCount;
    const UINT32 *Sizes;
    const UINT32 *Strides;
    UINT64 TotalTensorSizeInBytes;
    UINT32 GuaranteedBaseOffsetAlignment;
} DML_BUF_TENSOR_DESC_t;
typedef struct { UINT32 Type; const void *Desc; } DML_TENSOR_DESC_t;
typedef struct { float Scale, Bias; } DML_SCALE_BIAS_t;
typedef struct { UINT32 Type; const void *Desc; } DML_OP_DESC_t;
typedef struct { const DML_TENSOR_DESC_t *A, *B, *Out; } DML_ADD_DESC_t;
typedef struct { const DML_TENSOR_DESC_t *In, *Out; const DML_SCALE_BIAS_t *SB; } DML_ID_DESC_t;
typedef struct {
    void *Dispatchable;
    SIZE_T CpuHandle;
    UINT64 GpuHandle;
    UINT32 SizeInDescriptors;
} DML_BT_DESC_t;
typedef struct { void *Buffer; UINT64 Offset; UINT64 SizeInBytes; } DML_BUF_BINDING_t;
typedef struct { UINT32 Type; const void *Desc; } DML_BINDING_DESC_t;

typedef struct IDMLDeviceVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, REFGUID, const IUnknown *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *CheckFeatureSupport)(void *, UINT32, UINT32, const void *, UINT32, void *);
    HRESULT (WINAPI *CreateOperator)(void *, const DML_OP_DESC_t *, REFIID, void **);
    HRESULT (WINAPI *CompileOperator)(void *, void *, UINT32, REFIID, void **);
    HRESULT (WINAPI *CreateOperatorInitializer)(void *, UINT32, void *const *, REFIID, void **);
    HRESULT (WINAPI *CreateCommandRecorder)(void *, REFIID, void **);
    HRESULT (WINAPI *CreateBindingTable)(void *, const DML_BT_DESC_t *, REFIID, void **);
} IDMLDeviceVtbl_t;
typedef struct { IDMLDeviceVtbl_t *lpVtbl; } IDMLDevice_t;

typedef struct IDMLBindingTableVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, REFGUID, const IUnknown *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, REFIID, void **);
    void    (WINAPI *BindInputs)(void *, UINT32, const DML_BINDING_DESC_t *);
    void    (WINAPI *BindOutputs)(void *, UINT32, const DML_BINDING_DESC_t *);
    void    (WINAPI *BindTemporaryResource)(void *, const DML_BINDING_DESC_t *);
    void    (WINAPI *BindPersistentResource)(void *, const DML_BINDING_DESC_t *);
    HRESULT (WINAPI *Reset)(void *, const DML_BT_DESC_t *);
} IDMLBindingTableVtbl_t;
typedef struct { IDMLBindingTableVtbl_t *lpVtbl; } IDMLBindingTable_t;

typedef struct IDMLCommandRecorderVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, REFGUID, const IUnknown *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, REFIID, void **);
    void    (WINAPI *RecordDispatch)(void *, void *, void *, void *);
} IDMLCommandRecorderVtbl_t;
typedef struct { IDMLCommandRecorderVtbl_t *lpVtbl; } IDMLCommandRecorder_t;

typedef HRESULT (WINAPI *pfn_D3D12CreateDevice_t)(IUnknown *, D3D_FEATURE_LEVEL, REFIID, void **);
typedef HRESULT (WINAPI *pfn_DMLCreateDevice_t)(void *, UINT32, REFIID, void **);

static ID3D12Resource *make_d12_buf(ID3D12Device *dev, D3D12_HEAP_TYPE ht, UINT64 sz,
                                    D3D12_RESOURCE_FLAGS flags, D3D12_RESOURCE_STATES state)
{
    D3D12_HEAP_PROPERTIES hp = { ht, D3D12_CPU_PAGE_PROPERTY_UNKNOWN, D3D12_MEMORY_POOL_UNKNOWN, 0, 0 };
    D3D12_RESOURCE_DESC rd = {
        D3D12_RESOURCE_DIMENSION_BUFFER, 0, sz, 1, 1, 1,
        DXGI_FORMAT_UNKNOWN, { 1, 0 }, D3D12_TEXTURE_LAYOUT_ROW_MAJOR, flags
    };
    ID3D12Resource *res = NULL;
    HRESULT hr = ID3D12Device_CreateCommittedResource(dev, &hp, D3D12_HEAP_FLAG_NONE, &rd, state, NULL,
                                                      &IID_ID3D12Resource, (void **)&res);
    return SUCCEEDED(hr) ? res : NULL;
}

static BOOL exec_and_wait_d12(ID3D12CommandQueue *q, ID3D12GraphicsCommandList *cl,
                              ID3D12Fence *fen, UINT64 *val, HANDLE ev)
{
    if (FAILED(ID3D12GraphicsCommandList_Close(cl))) return FALSE;
    ID3D12CommandList *lists[1] = { (ID3D12CommandList *)cl };
    ID3D12CommandQueue_ExecuteCommandLists(q, 1, lists);
    (*val)++;
    if (FAILED(ID3D12CommandQueue_Signal(q, fen, *val))) return FALSE;
    if (ID3D12Fence_GetCompletedValue(fen) < *val) {
        if (FAILED(ID3D12Fence_SetEventOnCompletion(fen, *val, ev))) return FALSE;
        if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) return FALSE;
    }
    return TRUE;
}

/* Minimal 3-slot dummy IUnknown (NOT an ID3D12Resource) for R1-2 */
typedef struct { const void *lpVtbl; LONG refs; } Dummy3Unk;
static HRESULT WINAPI d3_qi(void *p, REFIID r, void **o) { (void)r; *o = p; InterlockedIncrement(&((Dummy3Unk *)p)->refs); return S_OK; }
static ULONG WINAPI d3_add(void *p) { return (ULONG)InterlockedIncrement(&((Dummy3Unk *)p)->refs); }
static ULONG WINAPI d3_rel(void *p) { return (ULONG)InterlockedDecrement(&((Dummy3Unk *)p)->refs); }
static const void *g_d3_vtbl[3] = { (const void *)d3_qi, (const void *)d3_add, (const void *)d3_rel };

/* Mock ID3D12Device/CommandQueue/Resource for R1-3 SEH unwind during DmlStaging::init */
typedef struct { const void *lpVtbl; LONG refs; } MockObj;
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static LONG CALLBACK seh_av_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        InterlockedExchange(&g_seh_armed, 0)) {
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static HRESULT WINAPI mo_qi(void *p, REFIID r, void **o) { (void)r; *o = p; InterlockedIncrement(&((MockObj *)p)->refs); return S_OK; }
static ULONG WINAPI mo_add(void *p) { return (ULONG)InterlockedIncrement(&((MockObj *)p)->refs); }
static ULONG WINAPI mo_rel(void *p) { return (ULONG)InterlockedDecrement(&((MockObj *)p)->refs); }
static HRESULT WINAPI mo_noop_hr(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI mo_res_map_fail(void *p, UINT sub, const D3D12_RANGE *r, void **out) { (void)p; (void)sub; (void)r; if (out) *out = NULL; return E_INVALIDARG; }
static void WINAPI mo_res_unmap(void *p, UINT sub, const D3D12_RANGE *r) { (void)p; (void)sub; (void)r; }
static MockObj g_mock_queue = { NULL, 0 };
static HRESULT WINAPI mo_dev_create_queue(void *p, const void *d, REFIID r, void **o) {
    (void)p; (void)d; (void)r;
    InterlockedIncrement(&g_mock_queue.refs);
    *o = &g_mock_queue;
    return S_OK;
}
static HRESULT WINAPI mo_dev_create_alloc_av(void *p, UINT t, REFIID r, void **o) {
    (void)p; (void)t; (void)r; (void)o;
    *(volatile int *)0 = 1; /* trigger AV mid-init after CreateCommandQueue succeeded */
    return E_FAIL;
}
static const void *g_mock_queue_vtbl[16] = {
    (const void *)mo_qi, (const void *)mo_add, (const void *)mo_rel,
    (const void *)mo_noop_hr, (const void *)mo_noop_hr, (const void *)mo_noop_hr, (const void *)mo_noop_hr,
    (const void *)mo_noop_hr, (const void *)mo_noop_hr, (const void *)mo_noop_hr,
    (const void *)mo_noop_hr, /* 10 ExecuteCommandLists */
    (const void *)mo_noop_hr, (const void *)mo_noop_hr, (const void *)mo_noop_hr,
    (const void *)mo_noop_hr, /* 14 Signal */
    (const void *)mo_noop_hr
};
static const void *g_mock_res_vtbl[10] = {
    (const void *)mo_qi, (const void *)mo_add, (const void *)mo_rel,
    (const void *)mo_noop_hr, (const void *)mo_noop_hr, (const void *)mo_noop_hr, (const void *)mo_noop_hr,
    (const void *)mo_noop_hr, (const void *)mo_res_map_fail, (const void *)mo_res_unmap
};
static const void *g_mock_dev_vtbl[40];

static void test_directml_h10_review_edges(pfn_DMLCreateDevice_t fnDml)
{
    for (int i = 0; i < 40; i++) g_mock_dev_vtbl[i] = (const void *)mo_noop_hr;
    g_mock_dev_vtbl[0] = (const void *)mo_qi;
    g_mock_dev_vtbl[1] = (const void *)mo_add;
    g_mock_dev_vtbl[2] = (const void *)mo_rel;
    g_mock_dev_vtbl[8] = (const void *)mo_dev_create_queue;
    g_mock_dev_vtbl[9] = (const void *)mo_dev_create_alloc_av;

    g_mock_queue.lpVtbl = g_mock_queue_vtbl;
    g_mock_queue.refs = 0;
    MockObj mock_dev = { g_mock_dev_vtbl, 1 };
    MockObj mock_res = { g_mock_res_vtbl, 1 };
    Dummy3Unk mock_cl = { g_d3_vtbl, 1 };

    IDMLDevice_t *dml = NULL;
    CHECK(SUCCEEDED(fnDml(&mock_dev, 0, &IID_IDMLDevice_t, (void **)&dml)) && dml, "R1-3: DMLCreateDevice(mock)");
    if (!dml) return;
    UINT32 sizes[4] = { 1, 1, 1, 4 };
    DML_BUF_TENSOR_DESC_t btd = { 1, 0, 4, sizes, NULL, 16, 0 };
    DML_TENSOR_DESC_t td = { 1, &btd };
    DML_ID_DESC_t id_d = { &td, &td, NULL };
    DML_OP_DESC_t op_d = { 1, &id_d };
    IUnknown *op = NULL, *co = NULL;
    IDMLBindingTable_t *bt = NULL;
    IDMLCommandRecorder_t *rec = NULL;
    if (SUCCEEDED(dml->lpVtbl->CreateOperator(dml, &op_d, &IID_IDMLOperator_t, (void **)&op)) && op &&
        SUCCEEDED(dml->lpVtbl->CompileOperator(dml, op, 0, &IID_IDMLCompiledOperator_t, (void **)&co)) && co) {
        DML_BT_DESC_t btdesc = { co, 0, 0, 4 };
        if (SUCCEEDED(dml->lpVtbl->CreateBindingTable(dml, &btdesc, &IID_IDMLBindingTable_t, (void **)&bt)) && bt &&
            SUCCEEDED(dml->lpVtbl->CreateCommandRecorder(dml, &IID_IDMLCommandRecorder_t, (void **)&rec)) && rec) {
            DML_BUF_BINDING_t bb = { &mock_res, 0, 16 };
            DML_BINDING_DESC_t bd = { 1, &bb };
            bt->lpVtbl->BindInputs(bt, 1, &bd);
            bt->lpVtbl->BindOutputs(bt, 1, &bd);

            PVOID veh = AddVectoredExceptionHandler(1, seh_av_handler);
            int caught = 0;
            if (setjmp(g_seh_jmp) == 0) {
                InterlockedExchange(&g_seh_armed, 1);
                rec->lpVtbl->RecordDispatch(rec, &mock_cl, co, bt);
                InterlockedExchange(&g_seh_armed, 0);
            } else {
                caught = 1;
            }
            if (veh) RemoveVectoredExceptionHandler(veh);
            CHECK(caught == 1, "R1-3: AV during DmlStaging::init caught");
            CHECK(g_mock_queue.refs == 0, "R1-3: mock ID3D12CommandQueue released on SEH unwind (refs=%ld)", g_mock_queue.refs);
        }
    }
    if (rec) rec->lpVtbl->Release(rec);
    if (bt) bt->lpVtbl->Release(bt);
    if (co) IUnknown_Release(co);
    if (op) IUnknown_Release(op);
    dml->lpVtbl->Release(dml);
}

static void test_directml_h10(void)
{
    HMODULE h12 = LoadLibraryA("d3d12.dll");
    HMODULE hdml = LoadLibraryA("directml.dll");
    CHECK(h12 != NULL && hdml != NULL, "H-10: load d3d12.dll & directml.dll");
    if (!h12 || !hdml) { if (hdml) FreeLibrary(hdml); if (h12) FreeLibrary(h12); return; }

    pfn_D3D12CreateDevice_t fnD12 = (pfn_D3D12CreateDevice_t)(void *)GetProcAddress(h12, "D3D12CreateDevice");
    pfn_DMLCreateDevice_t fnDml = (pfn_DMLCreateDevice_t)(void *)GetProcAddress(hdml, "DMLCreateDevice");
    CHECK(fnD12 && fnDml, "H-10: D3D12CreateDevice & DMLCreateDevice");
    if (!fnD12 || !fnDml) { FreeLibrary(hdml); FreeLibrary(h12); return; }

    ID3D12Device *dev = NULL;
    HRESULT hr = fnD12(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&dev);
    CHECK(SUCCEEDED(hr) && dev, "H-10: D3D12CreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) { FreeLibrary(hdml); FreeLibrary(h12); return; }

    D3D12_COMMAND_QUEUE_DESC qd = { D3D12_COMMAND_LIST_TYPE_DIRECT, 0, D3D12_COMMAND_QUEUE_FLAG_NONE, 0 };
    ID3D12CommandQueue *q = NULL;
    ID3D12CommandAllocator *alloc = NULL;
    ID3D12GraphicsCommandList *cl = NULL;
    ID3D12Fence *fen = NULL;
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(SUCCEEDED(ID3D12Device_CreateCommandQueue(dev, &qd, &IID_ID3D12CommandQueue, (void **)&q)) && q, "H-10: queue");
    CHECK(SUCCEEDED(ID3D12Device_CreateCommandAllocator(dev, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void **)&alloc)) && alloc, "H-10: alloc");
    CHECK(SUCCEEDED(ID3D12Device_CreateCommandList(dev, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc, NULL, &IID_ID3D12GraphicsCommandList, (void **)&cl)) && cl, "H-10: cl");
    CHECK(SUCCEEDED(ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fen)) && fen, "H-10: fence");

    ID3D12Resource *upA = make_d12_buf(dev, D3D12_HEAP_TYPE_UPLOAD, 256, D3D12_RESOURCE_FLAG_NONE, D3D12_RESOURCE_STATE_GENERIC_READ);
    ID3D12Resource *upB = make_d12_buf(dev, D3D12_HEAP_TYPE_UPLOAD, 256, D3D12_RESOURCE_FLAG_NONE, D3D12_RESOURCE_STATE_GENERIC_READ);
    ID3D12Resource *defA = make_d12_buf(dev, D3D12_HEAP_TYPE_DEFAULT, 256, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COMMON);
    ID3D12Resource *defB = make_d12_buf(dev, D3D12_HEAP_TYPE_DEFAULT, 256, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COMMON);
    ID3D12Resource *defOut = make_d12_buf(dev, D3D12_HEAP_TYPE_DEFAULT, 256, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COMMON);
    ID3D12Resource *rbOut = make_d12_buf(dev, D3D12_HEAP_TYPE_READBACK, 256, D3D12_RESOURCE_FLAG_NONE, D3D12_RESOURCE_STATE_COPY_DEST);
    CHECK(upA && upB && defA && defB && defOut && rbOut, "H-10: create D3D12 buffers");

    if (q && alloc && cl && fen && ev && upA && upB && defA && defB && defOut && rbOut) {
        /* Confirm DEFAULT buffer truly cannot be CPU-mapped */
        void *bad_map = NULL;
        CHECK(FAILED(ID3D12Resource_Map(defA, 0, NULL, &bad_map)), "H-10: DEFAULT buffer Map() fails as expected");

        float inA[4] = { 1.5f, -2.0f, 3.25f, 10.0f };
        float inB[4] = { 2.5f,  5.0f, -0.25f, 20.0f };
        void *p = NULL;
        D3D12_RANGE empty = { 0, 0 };
        CHECK(SUCCEEDED(ID3D12Resource_Map(upA, 0, &empty, &p)) && p, "H-10: map upA");
        if (p) { memcpy(p, inA, sizeof(inA)); ID3D12Resource_Unmap(upA, 0, NULL); }
        p = NULL;
        CHECK(SUCCEEDED(ID3D12Resource_Map(upB, 0, &empty, &p)) && p, "H-10: map upB");
        if (p) { memcpy(p, inB, sizeof(inB)); ID3D12Resource_Unmap(upB, 0, NULL); }

        UINT64 fval = 0;
        ID3D12GraphicsCommandList_CopyBufferRegion(cl, defA, 0, upA, 0, sizeof(inA));
        ID3D12GraphicsCommandList_CopyBufferRegion(cl, defB, 0, upB, 0, sizeof(inB));
        CHECK(exec_and_wait_d12(q, cl, fen, &fval, ev), "H-10: upload inputs to DEFAULT heap");

        /* DirectML Add(defA, defB) -> defOut */
        IDMLDevice_t *dml = NULL;
        CHECK(SUCCEEDED(fnDml(dev, 0, &IID_IDMLDevice_t, (void **)&dml)) && dml, "H-10: DMLCreateDevice");
        if (dml) {
            UINT32 sizes[4] = { 1, 1, 1, 4 };
            DML_BUF_TENSOR_DESC_t btd = { 1 /* FLOAT32 */, 0, 4, sizes, NULL, 16, 0 };
            DML_TENSOR_DESC_t td = { 1 /* BUFFER */, &btd };
            DML_ADD_DESC_t add_d = { &td, &td, &td };
            DML_OP_DESC_t op_d = { 4 /* ELEMENT_WISE_ADD */, &add_d };
            IUnknown *op = NULL, *co = NULL;
            IDMLBindingTable_t *bt = NULL;
            IDMLCommandRecorder_t *rec = NULL;

            CHECK(SUCCEEDED(dml->lpVtbl->CreateOperator(dml, &op_d, &IID_IDMLOperator_t, (void **)&op)) && op, "H-10: CreateOperator(ADD)");
            CHECK(op && SUCCEEDED(dml->lpVtbl->CompileOperator(dml, op, 0, &IID_IDMLCompiledOperator_t, (void **)&co)) && co, "H-10: CompileOperator(ADD)");
            DML_BT_DESC_t btdesc = { co, 0, 0, 4 };
            CHECK(co && SUCCEEDED(dml->lpVtbl->CreateBindingTable(dml, &btdesc, &IID_IDMLBindingTable_t, (void **)&bt)) && bt, "H-10: CreateBindingTable");
            CHECK(SUCCEEDED(dml->lpVtbl->CreateCommandRecorder(dml, &IID_IDMLCommandRecorder_t, (void **)&rec)) && rec, "H-10: CreateCommandRecorder");

            if (bt && rec && co) {
                DML_BUF_BINDING_t bb_in[2] = { { defA, 0, 16 }, { defB, 0, 16 } };
                DML_BINDING_DESC_t bd_in[2] = { { 1, &bb_in[0] }, { 1, &bb_in[1] } };
                DML_BUF_BINDING_t bb_out = { defOut, 0, 16 };
                DML_BINDING_DESC_t bd_out = { 1, &bb_out };
                bt->lpVtbl->BindInputs(bt, 2, bd_in);
                bt->lpVtbl->BindOutputs(bt, 1, &bd_out);

                ID3D12CommandAllocator_Reset(alloc);
                ID3D12GraphicsCommandList_Reset(cl, alloc, NULL);
                rec->lpVtbl->RecordDispatch(rec, cl, co, bt);
                ID3D12GraphicsCommandList_CopyBufferRegion(cl, rbOut, 0, defOut, 0, 16);
                CHECK(exec_and_wait_d12(q, cl, fen, &fval, ev), "H-10: readback ADD result");

                D3D12_RANGE rd = { 0, 16 };
                float out1[4] = { 0 };
                p = NULL;
                CHECK(SUCCEEDED(ID3D12Resource_Map(rbOut, 0, &rd, &p)) && p, "H-10: map rbOut #1");
                if (p) { memcpy(out1, p, sizeof(out1)); ID3D12Resource_Unmap(rbOut, 0, &empty); }
                float exp1[4] = { 4.0f, 3.0f, 3.0f, 30.0f };
                for (int i = 0; i < 4; i++)
                    CHECK(fabsf(out1[i] - exp1[i]) < 1e-4f, "H-10: ADD out[%d]=%f expected %f", i, out1[i], exp1[i]);

                /* Second dispatch reusing cached DmlStaging + in-place DEFAULT buffer: defOut = 2*defOut + 1 */
                DML_SCALE_BIAS_t sb = { 2.0f, 1.0f };
                DML_ID_DESC_t id_d = { &td, &td, &sb };
                DML_OP_DESC_t op2_d = { 1 /* ELEMENT_WISE_IDENTITY */, &id_d };
                IUnknown *op2 = NULL, *co2 = NULL;
                CHECK(SUCCEEDED(dml->lpVtbl->CreateOperator(dml, &op2_d, &IID_IDMLOperator_t, (void **)&op2)) && op2, "H-10: CreateOperator(ID)");
                CHECK(op2 && SUCCEEDED(dml->lpVtbl->CompileOperator(dml, op2, 0, &IID_IDMLCompiledOperator_t, (void **)&co2)) && co2, "H-10: CompileOperator(ID)");
                if (co2) {
                    DML_BT_DESC_t btdesc2 = { co2, 0, 0, 4 };
                    CHECK(SUCCEEDED(bt->lpVtbl->Reset(bt, &btdesc2)), "H-10: BindingTable::Reset");
                    DML_BINDING_DESC_t bd_inplace = { 1, &bb_out };
                    bt->lpVtbl->BindInputs(bt, 1, &bd_inplace);
                    bt->lpVtbl->BindOutputs(bt, 1, &bd_inplace);

                    ID3D12CommandAllocator_Reset(alloc);
                    ID3D12GraphicsCommandList_Reset(cl, alloc, NULL);
                    rec->lpVtbl->RecordDispatch(rec, cl, co2, bt);
                    ID3D12GraphicsCommandList_CopyBufferRegion(cl, rbOut, 0, defOut, 0, 16);
                    CHECK(exec_and_wait_d12(q, cl, fen, &fval, ev), "H-10: readback in-place ScaleBias result");

                    float out2[4] = { 0 };
                    p = NULL;
                    CHECK(SUCCEEDED(ID3D12Resource_Map(rbOut, 0, &rd, &p)) && p, "H-10: map rbOut #2");
                    if (p) { memcpy(out2, p, sizeof(out2)); ID3D12Resource_Unmap(rbOut, 0, &empty); }
                    float exp2[4] = { 9.0f, 7.0f, 7.0f, 61.0f };
                    for (int i = 0; i < 4; i++)
                        CHECK(fabsf(out2[i] - exp2[i]) < 1e-4f, "H-10: in-place ScaleBias out[%d]=%f expected %f", i, out2[i], exp2[i]);

                    /* R1-2: Hostile 3-slot dummy IUnknown & overflowing Offset+Size on real ID3D12Device must not crash */
                    Dummy3Unk fake_res = { g_d3_vtbl, 1 };
                    DML_BUF_BINDING_t bb_fake = { &fake_res, 0, 16 };
                    DML_BINDING_DESC_t bd_fake = { 1, &bb_fake };
                    bt->lpVtbl->BindInputs(bt, 1, &bd_fake);
                    bt->lpVtbl->BindOutputs(bt, 1, &bd_fake);
                    rec->lpVtbl->RecordDispatch(rec, cl, co2, bt);
                    CHECK(fake_res.refs >= 1, "R1-2: 3-slot dummy IUnknown rejected safely without crash");

                    DML_BUF_BINDING_t bb_ovf = { defA, UINT64_MAX - 8, 16 };
                    DML_BINDING_DESC_t bd_ovf = { 1, &bb_ovf };
                    bt->lpVtbl->BindInputs(bt, 1, &bd_ovf);
                    bt->lpVtbl->BindOutputs(bt, 1, &bd_inplace);
                    rec->lpVtbl->RecordDispatch(rec, cl, co2, bt);

                    IUnknown_Release(co2);
                }
                if (op2) IUnknown_Release(op2);
            }
            if (rec) rec->lpVtbl->Release(rec);
            if (bt) bt->lpVtbl->Release(bt);
            if (co) IUnknown_Release(co);
            if (op) IUnknown_Release(op);
            dml->lpVtbl->Release(dml);
        }
    }

    test_directml_h10_review_edges(fnDml);

    if (rbOut) ID3D12Resource_Release(rbOut);
    if (defOut) ID3D12Resource_Release(defOut);
    if (defB) ID3D12Resource_Release(defB);
    if (defA) ID3D12Resource_Release(defA);
    if (upB) ID3D12Resource_Release(upB);
    if (upA) ID3D12Resource_Release(upA);
    if (ev) CloseHandle(ev);
    if (fen) ID3D12Fence_Release(fen);
    if (cl) ID3D12GraphicsCommandList_Release(cl);
    if (alloc) ID3D12CommandAllocator_Release(alloc);
    if (q) ID3D12CommandQueue_Release(q);
    ID3D12Device_Release(dev);
    FreeLibrary(hdml);
    FreeLibrary(h12);
}

int main(void)
{
    test_vulkan_h2_h5_h6();
    test_opengl_h7();
    test_directml_h10();

    if (g_fails) {
        fprintf(stderr, "TEST_GFX_HANDOFFS_VK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_GFX_HANDOFFS_VK_1440 OK\n");
    return 0;
}
