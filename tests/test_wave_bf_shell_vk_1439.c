/* Wave BF 1439: Vulkan minimized-WSI VK_SUBOPTIMAL_KHR & cross-process named-NT / KMT handle sharing.
 * Pins:
 *  1. Minimized HWND: swapchain created before SW_MINIMIZE returns VK_SUBOPTIMAL_KHR on
 *     vkAcquireNextImageKHR, vkQueuePresentKHR (and pResults[0]), vkAcquireNextImage2KHR,
 *     and vkGetSwapchainStatusKHR; child HWND under minimized top-level also reports VK_SUBOPTIMAL_KHR.
 *     Swapchain created after SW_MINIMIZE (0x0) returns VK_SUCCESS while minimized and
 *     VK_SUBOPTIMAL_KHR after SW_RESTORE.
 *  2. Cross-process Vulkan external memory import:
 *     - Named OPAQUE_WIN32 NT handle imported by exact and case-insensitive name in child process.
 *     - Global OPAQUE_WIN32_KMT handle passed numerically on command line imported in child process
 *       (+ vkGetMemoryWin32HandlePropertiesKHR).
 *     - Cross-process Vulkan external semaphore & fence import by name and KMT handle (when supported).
 *  3. Cross-process D3DKMT global shared resource (QueryResourceInfo + OpenResource + runtime data),
 *     global shared keyed mutex (OpenKeyedMutex2 + AcquireSync(0)/ReleaseSync(42) observed in parent),
 *     and named NT bundle (D3DKMTShareObjects + D3DKMTOpenNtHandleFromName).
 *  4. Cross-process name collision rejection while owner is alive, and post-close/free cleanup
 *     (child import fails cleanly after parent releases the named NT / KMT object).
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "vk_common.h"

static int fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { printf("FAIL(%d): " fmt "\n", __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA;

typedef struct {
    UINT hAdapter;
    LUID AdapterLuid;
    ULONG NumOfSources;
    BOOL bPrecisePresentRegionsPreferred;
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
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
    UINT64 GpuVirtualAddress;
    UINT Priority;
    void *Reserved[5];
} KMT_ALLOCINFO;
typedef struct {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCINFO *pAllocationInfo;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
} KMT_DESTROYALLOC;
typedef struct {
    UINT hDevice;
    UINT hGlobalShare;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
} KMT_QUERYRESINFO;
typedef struct {
    UINT hAllocation;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
} KMT_OPENALLOCINFO;
typedef struct {
    UINT hDevice;
    UINT hGlobalShare;
    UINT NumAllocations;
    KMT_OPENALLOCINFO *pOpenAllocationInfo;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    void *pResourcePrivateDriverData;
    UINT ResourcePrivateDriverDataSize;
    void *pTotalPrivateDriverDataBuffer;
    UINT TotalPrivateDriverDataBufferSize;
    UINT hResource;
} KMT_OPENRES;
typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} KMT_CREATEKM2;
typedef struct {
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_OPENKM2;
typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    LARGE_INTEGER *pTimeout;
    UINT64 FenceValue;
} KMT_ACQUIREKM;
typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
} KMT_RELEASEKM;
typedef struct { UINT hKeyedMutex; } KMT_DESTROYKM;
typedef struct {
    DWORD dwDesiredAccess;
    OA *pObjAttrib;
    HANDLE hNtHandle;
} KMT_OPENNTFROMNAME;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2;
typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2 Info;
    UINT hSyncObject;
} KMT_CREATESYNC2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC;
typedef struct {
    UINT hSharedHandle;
    UINT hSyncObject;
    UINT64 Reserved[8];
} KMT_OPENSYNC;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNALCPU;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAITCPU;
typedef struct {
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO;

typedef NTSTATUS (WINAPI *PFN_D3DKMTEnumAdapters)(KMT_ENUMADAPTERS *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTCreateDevice)(KMT_CREATEDEVICE *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTDestroyDevice)(KMT_DESTROYDEVICE *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTCreateAllocation)(KMT_CREATEALLOC *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTDestroyAllocation)(KMT_DESTROYALLOC *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTQueryResourceInfo)(KMT_QUERYRESINFO *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTOpenResource)(KMT_OPENRES *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTCreateKeyedMutex2)(KMT_CREATEKM2 *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTOpenKeyedMutex2)(KMT_OPENKM2 *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTAcquireKeyedMutex)(KMT_ACQUIREKM *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTReleaseKeyedMutex)(KMT_RELEASEKM *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTDestroyKeyedMutex)(KMT_DESTROYKM *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTShareObjects)(UINT, const UINT *, OA *, DWORD, HANDLE *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTOpenNtHandleFromName)(KMT_OPENNTFROMNAME *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTCreateSynchronizationObject2)(KMT_CREATESYNC2 *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTDestroySynchronizationObject)(KMT_DESTROYSYNC *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTOpenSynchronizationObject)(KMT_OPENSYNC *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTSignalSynchronizationObjectFromCpu)(KMT_SIGNALCPU *);
typedef NTSTATUS (WINAPI *PFN_D3DKMTWaitForSynchronizationObjectFromCpu)(KMT_WAITCPU *);
typedef NTSTATUS (WINAPI *PFN_NtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);

static void build_empty_dacl_sd(SECURITY_DESCRIPTOR *sd, ACL *acl, DWORD acl_sz)
{
    InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(acl, acl_sz, ACL_REVISION);
    SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE);
}

static void build_readonly_dacl_sd(SECURITY_DESCRIPTOR *sd, ACL *acl, DWORD acl_sz)
{
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid);
    InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(acl, acl_sz, ACL_REVISION);
    if (world_sid) {
        AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, world_sid);
        FreeSid(world_sid);
    }
    SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE);
}

static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static uint32_t find_mem_type(PFN_vkGetPhysicalDeviceMemoryProperties get_mp,
                              VkPhysicalDevice pd, uint32_t mask, VkMemoryPropertyFlags flags)
{
    VkPhysicalDeviceMemoryProperties mp;
    memset(&mp, 0, sizeof mp);
    get_mp(pd, &mp);
    for (uint32_t i = 0; i < mp.memoryTypeCount; i++) {
        if ((mask & (1u << i)) && (mp.memoryTypes[i].propertyFlags & flags) == flags)
            return i;
    }
    for (uint32_t i = 0; i < mp.memoryTypeCount; i++) {
        if (mask & (1u << i)) return i;
    }
    return UINT32_MAX;
}

static VkResult present_one(VkQueue q, VkDevice dev, VkCommandBuffer cb, VkFence fence,
                            VkSwapchainKHR sc, VkImage img, uint32_t idx,
                            PFN_vkResetCommandBuffer ResetCB, PFN_vkBeginCommandBuffer BeginCB,
                            PFN_vkEndCommandBuffer EndCB, PFN_vkCmdPipelineBarrier Barrier,
                            PFN_vkQueueSubmit Submit, PFN_vkWaitForFences WaitF,
                            PFN_vkResetFences ResetF, PFN_vkQueuePresentKHR Present,
                            VkResult *out_res)
{
    ResetCB(cb, 0);
    VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
    BeginCB(cb, &bi);
    VkImageMemoryBarrier bar = {
        VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, 0, 0,
        VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, img,
        { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 }
    };
    Barrier(cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &bar);
    EndCB(cb);
    ResetF(dev, 1, &fence);
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 0, NULL, NULL, 1, &cb, 0, NULL };
    Submit(q, 1, &si, fence);
    WaitF(dev, 1, &fence, VK_TRUE, 5000000000ull);
    ResetF(dev, 1, &fence);
    *out_res = (VkResult)0x7777;
    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 0, NULL, 1, &sc, &idx, out_res };
    return Present(q, &pi);
}

static void test_minimized_wsi(void)
{
    if (!vk_init()) { printf("SKIP: no vulkan\n"); return; }
    LOAD(NULL, vkCreateInstance);
    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "bf1439", 1, "bf1439", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 2, iexts };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) { printf("SKIP: no vkCreateInstance\n"); return; }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceSupportKHR);
    LOAD(inst, vkCreateWin32SurfaceKHR);
    LOAD(inst, vkDestroySurfaceKHR);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"bf1439_wsi_cls";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowW(L"bf1439_wsi_cls", L"bf1439", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              40, 40, 200, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    pump();
    CHECK(hwnd != NULL, "CreateWindowW");

    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), hwnd };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    VkResult vr = vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf);
    CHECK(vr == VK_SUCCESS, "vkCreateWin32SurfaceKHR: %d", vr);

    uint32_t nd = 0;
    vkEnumeratePhysicalDevices(inst, &nd, NULL);
    if (!nd) { vkDestroySurfaceKHR(inst, surf, NULL); DestroyWindow(hwnd); vkDestroyInstance(inst, NULL); printf("SKIP: no physical devices\n"); return; }
    VkPhysicalDevice pds[16];
    if (nd > 16) nd = 16;
    vkEnumeratePhysicalDevices(inst, &nd, pds);
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t qi = 0;
    for (uint32_t di = 0; di < nd && !pd; di++) {
        uint32_t qn = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(pds[di], &qn, NULL);
        VkQueueFamilyProperties qps[16];
        if (qn > 16) qn = 16;
        vkGetPhysicalDeviceQueueFamilyProperties(pds[di], &qn, qps);
        for (uint32_t i = 0; i < qn; i++) {
            VkBool32 sup = VK_FALSE;
            if ((qps[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) &&
                vkGetPhysicalDeviceSurfaceSupportKHR(pds[di], i, surf, &sup) == VK_SUCCESS && sup) {
                pd = pds[di];
                qi = i;
                break;
            }
        }
    }
    if (!pd) { vkDestroySurfaceKHR(inst, surf, NULL); DestroyWindow(hwnd); vkDestroyInstance(inst, NULL); printf("SKIP: no presentable physical device\n"); return; }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qi, 1, &prio };
    const char *dexts[] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    vr = vkCreateDevice(pd, &dci, NULL, &dev);
    CHECK(vr == VK_SUCCESS, "vkCreateDevice: %d", vr);
    if (vr != VK_SUCCESS) { vkDestroySurfaceKHR(inst, surf, NULL); DestroyWindow(hwnd); vkDestroyInstance(inst, NULL); return; }

#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkDestroyDevice);
    DLOAD(vkGetDeviceQueue);
    DLOAD(vkCreateCommandPool);
    DLOAD(vkDestroyCommandPool);
    DLOAD(vkAllocateCommandBuffers);
    DLOAD(vkResetCommandBuffer);
    DLOAD(vkBeginCommandBuffer);
    DLOAD(vkEndCommandBuffer);
    DLOAD(vkCmdPipelineBarrier);
    DLOAD(vkCreateFence);
    DLOAD(vkDestroyFence);
    DLOAD(vkWaitForFences);
    DLOAD(vkResetFences);
    DLOAD(vkQueueSubmit);
    DLOAD(vkDeviceWaitIdle);
    DLOAD(vkCreateSwapchainKHR);
    DLOAD(vkDestroySwapchainKHR);
    DLOAD(vkGetSwapchainImagesKHR);
    DLOAD(vkAcquireNextImageKHR);
    DLOAD(vkAcquireNextImage2KHR);
    DLOAD(vkQueuePresentKHR);
    DLOAD(vkGetSwapchainStatusKHR);
#undef DLOAD

    VkQueue q = VK_NULL_HANDLE;
    vkGetDeviceQueue(dev, qi, 0, &q);
    VkCommandPoolCreateInfo pci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, qi };
    VkCommandPool pool = VK_NULL_HANDLE;
    vkCreateCommandPool(dev, &pci, NULL, &pool);
    VkCommandBufferAllocateInfo cbai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    VkCommandBuffer cb = VK_NULL_HANDLE;
    vkAllocateCommandBuffers(dev, &cbai, &cb);
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VkFence fence = VK_NULL_HANDLE;
    vkCreateFence(dev, &fci, NULL, &fence);

    VkSurfaceCapabilitiesKHR caps;
    memset(&caps, 0, sizeof caps);
    vr = vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps);
    CHECK(vr == VK_SUCCESS && caps.currentExtent.width > 0 && caps.currentExtent.height > 0,
          "caps before minimize: vr=%d %ux%u", vr, caps.currentExtent.width, caps.currentExtent.height);

    VkSwapchainCreateInfoKHR swci = {
        VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, surf,
        caps.minImageCount ? caps.minImageCount : 2u,
        VK_FORMAT_B8G8R8A8_UNORM, VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
        caps.currentExtent, 1, VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
        VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, VK_NULL_HANDLE
    };
    VkSwapchainKHR sc = VK_NULL_HANDLE;
    vr = vkCreateSwapchainKHR(dev, &swci, NULL, &sc);
    CHECK(vr == VK_SUCCESS, "vkCreateSwapchainKHR: %d", vr);

    uint32_t img_cnt = 0;
    vkGetSwapchainImagesKHR(dev, sc, &img_cnt, NULL);
    VkImage imgs[16];
    if (img_cnt > 16) img_cnt = 16;
    vkGetSwapchainImagesKHR(dev, sc, &img_cnt, imgs);

    /* Minimize top-level HWND: existing non-zero swapchain must report VK_SUBOPTIMAL_KHR */
    ShowWindow(hwnd, SW_MINIMIZE);
    pump();

    uint32_t idx = 0xdeadbeef;
    vkResetFences(dev, 1, &fence);
    vr = vkAcquireNextImageKHR(dev, sc, UINT64_MAX, VK_NULL_HANDLE, fence, &idx);
    CHECK(vr == VK_SUBOPTIMAL_KHR && idx < img_cnt, "AcquireNextImageKHR after SW_MINIMIZE: vr=%d idx=%u", vr, idx);
    CHECK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull) == VK_SUCCESS, "WaitForFences minimized acquire");

    VkResult per_res = VK_SUCCESS;
    vr = present_one(q, dev, cb, fence, sc, imgs[idx], idx,
                     vkResetCommandBuffer, vkBeginCommandBuffer, vkEndCommandBuffer, vkCmdPipelineBarrier,
                     vkQueueSubmit, vkWaitForFences, vkResetFences, vkQueuePresentKHR, &per_res);
    CHECK(vr == VK_SUBOPTIMAL_KHR && per_res == VK_SUBOPTIMAL_KHR,
          "QueuePresentKHR after SW_MINIMIZE: vr=%d per=%d", vr, per_res);

    if (vkAcquireNextImage2KHR) {
        VkAcquireNextImageInfoKHR ai2 = { VK_STRUCTURE_TYPE_ACQUIRE_NEXT_IMAGE_INFO_KHR, NULL, sc, UINT64_MAX, VK_NULL_HANDLE, fence, 1 };
        idx = 0xdeadbeef;
        vkResetFences(dev, 1, &fence);
        vr = vkAcquireNextImage2KHR(dev, &ai2, &idx);
        CHECK(vr == VK_SUBOPTIMAL_KHR && idx < img_cnt, "AcquireNextImage2KHR after SW_MINIMIZE: vr=%d idx=%u", vr, idx);
        CHECK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull) == VK_SUCCESS, "WaitForFences minimized acquire2");
    }
    if (vkGetSwapchainStatusKHR) {
        vr = vkGetSwapchainStatusKHR(dev, sc);
        CHECK(vr == VK_SUBOPTIMAL_KHR, "GetSwapchainStatusKHR after SW_MINIMIZE: vr=%d", vr);
    }

    vkDeviceWaitIdle(dev);
    vkDestroySwapchainKHR(dev, sc, NULL);

    /* Swapchain created AFTER SW_MINIMIZE (0x0): VK_SUCCESS while minimized, VK_SUBOPTIMAL_KHR on SW_RESTORE */
    memset(&caps, 0, sizeof caps);
    vr = vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps);
    CHECK(vr == VK_SUCCESS && caps.currentExtent.width == 0 && caps.currentExtent.height == 0,
          "caps while minimized: vr=%d %ux%u", vr, caps.currentExtent.width, caps.currentExtent.height);
    swci.imageExtent = caps.currentExtent;
    sc = VK_NULL_HANDLE;
    vr = vkCreateSwapchainKHR(dev, &swci, NULL, &sc);
    CHECK(vr == VK_SUCCESS, "CreateSwapchainKHR 0x0 while minimized: %d", vr);
    img_cnt = 0;
    vkGetSwapchainImagesKHR(dev, sc, &img_cnt, NULL);
    if (img_cnt > 16) img_cnt = 16;
    vkGetSwapchainImagesKHR(dev, sc, &img_cnt, imgs);

    idx = 0xdeadbeef;
    vkResetFences(dev, 1, &fence);
    vr = vkAcquireNextImageKHR(dev, sc, UINT64_MAX, VK_NULL_HANDLE, fence, &idx);
    CHECK(vr == VK_SUCCESS && idx < img_cnt, "AcquireNextImageKHR 0x0 while minimized: vr=%d", vr);
    vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull);
    vr = present_one(q, dev, cb, fence, sc, imgs[idx], idx,
                     vkResetCommandBuffer, vkBeginCommandBuffer, vkEndCommandBuffer, vkCmdPipelineBarrier,
                     vkQueueSubmit, vkWaitForFences, vkResetFences, vkQueuePresentKHR, &per_res);
    CHECK(vr == VK_SUCCESS && per_res == VK_SUCCESS, "QueuePresentKHR 0x0 while minimized: vr=%d per=%d", vr, per_res);

    ShowWindow(hwnd, SW_RESTORE);
    pump();
    idx = 0xdeadbeef;
    vkResetFences(dev, 1, &fence);
    vr = vkAcquireNextImageKHR(dev, sc, UINT64_MAX, VK_NULL_HANDLE, fence, &idx);
    CHECK(vr == VK_SUBOPTIMAL_KHR && idx < img_cnt, "AcquireNextImageKHR 0x0 after SW_RESTORE: vr=%d", vr);
    vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull);

    vkDeviceWaitIdle(dev);
    vkDestroySwapchainKHR(dev, sc, NULL);
    vkDestroySurfaceKHR(inst, surf, NULL);

    /* Child HWND under minimized top-level also reports VK_SUBOPTIMAL_KHR */
    HWND child = CreateWindowW(L"bf1439_wsi_cls", L"child", WS_CHILD | WS_VISIBLE,
                               10, 10, 80, 80, hwnd, NULL, GetModuleHandleW(NULL), NULL);
    pump();
    CHECK(child != NULL, "CreateWindowW child");
    sci.hwnd = child;
    surf = VK_NULL_HANDLE;
    CHECK(vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf) == VK_SUCCESS, "child surface");
    memset(&caps, 0, sizeof caps);
    CHECK(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps) == VK_SUCCESS && caps.currentExtent.width > 0,
          "child caps %ux%u", caps.currentExtent.width, caps.currentExtent.height);
    swci.surface = surf;
    swci.imageExtent = caps.currentExtent;
    sc = VK_NULL_HANDLE;
    CHECK(vkCreateSwapchainKHR(dev, &swci, NULL, &sc) == VK_SUCCESS, "child swapchain");
    ShowWindow(hwnd, SW_MINIMIZE);
    pump();
    idx = 0xdeadbeef;
    vkResetFences(dev, 1, &fence);
    vr = vkAcquireNextImageKHR(dev, sc, UINT64_MAX, VK_NULL_HANDLE, fence, &idx);
    CHECK(vr == VK_SUBOPTIMAL_KHR, "child AcquireNextImageKHR when parent minimized: vr=%d", vr);
    vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull);

    vkDeviceWaitIdle(dev);
    vkDestroySwapchainKHR(dev, sc, NULL);
    vkDestroySurfaceKHR(inst, surf, NULL);
    DestroyWindow(hwnd);
    vkDestroyFence(dev, fence, NULL);
    vkDestroyCommandPool(dev, pool, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
}

static int run_child(const char *exe, const char *args)
{
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        printf("FAIL: CreateProcess(%s) err=%lu\n", cmd, GetLastError());
        fails++;
        return -1;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 99;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else { TerminateProcess(pi.hProcess, 98); ec = 98; }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static int child_vk_import(const char *mode, const char *arg1, const char *arg2)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "bf1439c", 1, "bf1439c", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) return 2;

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    uint32_t nd = 1;
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    vkEnumeratePhysicalDevices(inst, &nd, &pd);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    const char *dexts[] = {
        "VK_KHR_external_memory", "VK_KHR_external_memory_win32",
        "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32",
        "VK_KHR_external_fence", "VK_KHR_external_fence_win32"
    };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (strcmp(mode, "sem") == 0) dci.enabledExtensionCount = 4;
    else if (strcmp(mode, "fence") == 0) dci.enabledExtensionCount = 6;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) { vkDestroyInstance(inst, NULL); return 3; }

#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkDestroyDevice);
    DLOAD(vkCreateBuffer);
    DLOAD(vkDestroyBuffer);
    DLOAD(vkGetBufferMemoryRequirements);
    DLOAD(vkAllocateMemory);
    DLOAD(vkFreeMemory);
    DLOAD(vkGetMemoryWin32HandleKHR);
    DLOAD(vkGetMemoryWin32HandlePropertiesKHR);
    DLOAD(vkCreateSemaphore);
    DLOAD(vkDestroySemaphore);
    DLOAD(vkImportSemaphoreWin32HandleKHR);
    DLOAD(vkCreateFence);
    DLOAD(vkDestroyFence);
    DLOAD(vkImportFenceWin32HandleKHR);
#undef DLOAD

    if (strcmp(mode, "mem_name") == 0 || strcmp(mode, "mem_name_expect_fail") == 0 ||
        strcmp(mode, "mem_kmt") == 0 || strcmp(mode, "mem_kmt_expect_fail") == 0 ||
        strcmp(mode, "mem_collide") == 0) {
        int is_kmt = (strncmp(mode, "mem_kmt", 7) == 0);
        int expect_fail = (strstr(mode, "expect_fail") != NULL);
        VkExternalMemoryBufferCreateInfo emb = {
            VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
            is_kmt ? VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
                   : VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkBufferCreateInfo bci = {
            VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &emb, 0, 4096,
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_SHARING_MODE_EXCLUSIVE, 0, NULL
        };
        VkBuffer buf = VK_NULL_HANDLE;
        CHECK(vkCreateBuffer(dev, &bci, NULL, &buf) == VK_SUCCESS, "child vkCreateBuffer");
        VkMemoryRequirements mr = { 0 };
        vkGetBufferMemoryRequirements(dev, buf, &mr);
        uint32_t mt = find_mem_type(vkGetPhysicalDeviceMemoryProperties, pd, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        VkMemoryDedicatedAllocateInfo ded = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, NULL, VK_NULL_HANDLE, buf };

        if (strcmp(mode, "mem_collide") == 0) {
            WCHAR wname[128] = { 0 };
            MultiByteToWideChar(CP_UTF8, 0, arg1, -1, wname, 128);
            VkExportMemoryWin32HandleInfoKHR ewh = {
                VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR, &ded, NULL, GENERIC_ALL, wname
            };
            VkExportMemoryAllocateInfo emai = {
                VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ewh, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &emai, mr.size, mt };
            VkDeviceMemory mem = VK_NULL_HANDLE;
            CHECK(vkAllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS, "child collide vkAllocateMemory");
            VkMemoryGetWin32HandleInfoKHR ghi = {
                VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            HANDLE h = NULL;
            VkResult gr = vkGetMemoryWin32HandleKHR(dev, &ghi, &h);
            CHECK(gr != VK_SUCCESS && h == NULL, "child collide export must fail: gr=%d h=%p", gr, h);
            vkFreeMemory(dev, mem, NULL);
        } else if (is_kmt) {
            HANDLE kh = (HANDLE)(uintptr_t)strtoull(arg1, NULL, 16);
            if (!expect_fail && vkGetMemoryWin32HandlePropertiesKHR) {
                VkMemoryWin32HandlePropertiesKHR hp = { VK_STRUCTURE_TYPE_MEMORY_WIN32_HANDLE_PROPERTIES_KHR, NULL, 0 };
                VkResult pr = vkGetMemoryWin32HandlePropertiesKHR(dev, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, kh, &hp);
                CHECK(pr == VK_SUCCESS && hp.memoryTypeBits != 0, "child KMT props: pr=%d bits=%#x", pr, hp.memoryTypeBits);
            }
            VkImportMemoryWin32HandleInfoKHR imp = {
                VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, &ded,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, kh, NULL
            };
            VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp, mr.size, mt };
            VkDeviceMemory mem = VK_NULL_HANDLE;
            VkResult ar = vkAllocateMemory(dev, &mai, NULL, &mem);
            if (expect_fail) {
                CHECK(ar == VK_ERROR_INVALID_EXTERNAL_HANDLE, "child freed KMT expected INVALID_EXTERNAL_HANDLE got %d", ar);
            } else {
                CHECK(ar == VK_SUCCESS && mem != VK_NULL_HANDLE, "child KMT import failed: %d", ar);
            }
            if (mem) vkFreeMemory(dev, mem, NULL);
        } else {
            WCHAR wname[128] = { 0 };
            MultiByteToWideChar(CP_UTF8, 0, arg1, -1, wname, 128);
            VkImportMemoryWin32HandleInfoKHR imp = {
                VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, &ded,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, wname
            };
            VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp, mr.size, mt };
            VkDeviceMemory mem = VK_NULL_HANDLE;
            VkResult ar = vkAllocateMemory(dev, &mai, NULL, &mem);
            if (expect_fail) {
                CHECK(ar == VK_ERROR_INVALID_EXTERNAL_HANDLE, "child closed name expected INVALID_EXTERNAL_HANDLE got %d", ar);
            } else {
                CHECK(ar == VK_SUCCESS && mem != VK_NULL_HANDLE, "child name import(%s) failed: %d", arg1, ar);
                if (mem) vkFreeMemory(dev, mem, NULL);
                /* Also test case-insensitive match when arg2 is provided */
                if (arg2 && arg2[0]) {
                    WCHAR wci[128] = { 0 };
                    MultiByteToWideChar(CP_UTF8, 0, arg2, -1, wci, 128);
                    imp.name = wci;
                    mem = VK_NULL_HANDLE;
                    ar = vkAllocateMemory(dev, &mai, NULL, &mem);
                    CHECK(ar == VK_SUCCESS && mem != VK_NULL_HANDLE, "child CI name import(%s) failed: %d", arg2, ar);
                    if (mem) vkFreeMemory(dev, mem, NULL);
                }
            }
        }
        vkDestroyBuffer(dev, buf, NULL);
    } else if (strcmp(mode, "sem") == 0) {
        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
        VkSemaphore s1 = VK_NULL_HANDLE, s2 = VK_NULL_HANDLE;
        CHECK(vkCreateSemaphore(dev, &sci, NULL, &s1) == VK_SUCCESS, "child sem1");
        CHECK(vkCreateSemaphore(dev, &sci, NULL, &s2) == VK_SUCCESS, "child sem2");
        WCHAR wname[128] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, arg1, -1, wname, 128);
        VkImportSemaphoreWin32HandleInfoKHR is1 = {
            VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, s1, 0,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, wname
        };
        CHECK(vkImportSemaphoreWin32HandleKHR(dev, &is1) == VK_SUCCESS, "child sem import by name");
        HANDLE kh = (HANDLE)(uintptr_t)strtoull(arg2, NULL, 16);
        VkImportSemaphoreWin32HandleInfoKHR is2 = {
            VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, s2, 0,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, kh, NULL
        };
        CHECK(vkImportSemaphoreWin32HandleKHR(dev, &is2) == VK_SUCCESS, "child sem import by KMT");
        vkDestroySemaphore(dev, s1, NULL);
        vkDestroySemaphore(dev, s2, NULL);
    } else if (strcmp(mode, "fence") == 0) {
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        VkFence f1 = VK_NULL_HANDLE, f2 = VK_NULL_HANDLE;
        CHECK(vkCreateFence(dev, &fci, NULL, &f1) == VK_SUCCESS, "child fence1");
        CHECK(vkCreateFence(dev, &fci, NULL, &f2) == VK_SUCCESS, "child fence2");
        WCHAR wname[128] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, arg1, -1, wname, 128);
        VkImportFenceWin32HandleInfoKHR if1 = {
            VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, f1, 0,
            VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, wname
        };
        CHECK(vkImportFenceWin32HandleKHR(dev, &if1) == VK_SUCCESS, "child fence import by name");
        HANDLE kh = (HANDLE)(uintptr_t)strtoull(arg2, NULL, 16);
        VkImportFenceWin32HandleInfoKHR if2 = {
            VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, f2, 0,
            VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, kh, NULL
        };
        CHECK(vkImportFenceWin32HandleKHR(dev, &if2) == VK_SUCCESS, "child fence import by KMT");
        vkDestroyFence(dev, f1, NULL);
        vkDestroyFence(dev, f2, NULL);
    }

    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return fails ? 1 : 0;
}

static int child_d3dkmt(const char *res_hex, const char *km_hex, const char *nt_name)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "gdi32");
    if (!gdi) return 1;
    PFN_D3DKMTEnumAdapters pEnum = (PFN_D3DKMTEnumAdapters)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    PFN_D3DKMTCreateDevice pCreateDev = (PFN_D3DKMTCreateDevice)GetProcAddress(gdi, "D3DKMTCreateDevice");
    PFN_D3DKMTDestroyDevice pDestroyDev = (PFN_D3DKMTDestroyDevice)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    PFN_D3DKMTQueryResourceInfo pQueryRes = (PFN_D3DKMTQueryResourceInfo)GetProcAddress(gdi, "D3DKMTQueryResourceInfo");
    PFN_D3DKMTOpenResource pOpenRes = (PFN_D3DKMTOpenResource)GetProcAddress(gdi, "D3DKMTOpenResource");
    PFN_D3DKMTDestroyAllocation pDestroyAlloc = (PFN_D3DKMTDestroyAllocation)GetProcAddress(gdi, "D3DKMTDestroyAllocation");
    PFN_D3DKMTOpenKeyedMutex2 pOpenKM2 = (PFN_D3DKMTOpenKeyedMutex2)GetProcAddress(gdi, "D3DKMTOpenKeyedMutex2");
    PFN_D3DKMTAcquireKeyedMutex pAcqKM = (PFN_D3DKMTAcquireKeyedMutex)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex");
    PFN_D3DKMTReleaseKeyedMutex pRelKM = (PFN_D3DKMTReleaseKeyedMutex)GetProcAddress(gdi, "D3DKMTReleaseKeyedMutex");
    PFN_D3DKMTDestroyKeyedMutex pDestroyKM = (PFN_D3DKMTDestroyKeyedMutex)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    PFN_D3DKMTOpenNtHandleFromName pOpenNtName = (PFN_D3DKMTOpenNtHandleFromName)GetProcAddress(gdi, "D3DKMTOpenNtHandleFromName");
    CHECK(pEnum && pCreateDev && pDestroyDev && pQueryRes && pOpenRes && pDestroyAlloc &&
          pOpenKM2 && pAcqKM && pRelKM && pDestroyKM && pOpenNtName, "D3DKMT exports");
    if (fails) return 1;

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(pEnum(&ea) == 0 && ea.NumAdapters > 0, "child EnumAdapters");
    KMT_CREATEDEVICE cd = { 0 };
    cd.hAdapter = ea.Adapters[0].hAdapter;
    CHECK(pCreateDev(&cd) == 0 && cd.hDevice != 0, "child CreateDevice");

    /* 1. Cross-process D3DKMTQueryResourceInfo + D3DKMTOpenResource on global KMT handle */
    UINT h_res_global = (UINT)strtoul(res_hex, NULL, 16);
    KMT_QUERYRESINFO qi = { 0 };
    qi.hDevice = cd.hDevice;
    qi.hGlobalShare = h_res_global;
    NTSTATUS st = pQueryRes(&qi);
    CHECK(st == 0 && qi.PrivateRuntimeDataSize == 10 && qi.NumAllocations == 1,
          "child QueryResourceInfo: st=%#lx rt=%u allocs=%u", (unsigned long)st, qi.PrivateRuntimeDataSize, qi.NumAllocations);

    char rt_buf[32] = { 0 };
    KMT_OPENALLOCINFO oai = { 0 };
    KMT_OPENRES ores = { 0 };
    ores.hDevice = cd.hDevice;
    ores.hGlobalShare = h_res_global;
    ores.NumAllocations = 1;
    ores.pOpenAllocationInfo = &oai;
    ores.pPrivateRuntimeData = rt_buf;
    ores.PrivateRuntimeDataSize = qi.PrivateRuntimeDataSize;
    st = pOpenRes(&ores);
    CHECK(st == 0 && ores.hResource != 0 && memcmp(rt_buf, "BF1439-RES", 10) == 0,
          "child OpenResource: st=%#lx h=%#x rt='%.10s'", (unsigned long)st, ores.hResource, rt_buf);
    if (ores.hResource) {
        KMT_DESTROYALLOC da = { cd.hDevice, ores.hResource, NULL, 0 };
        pDestroyAlloc(&da);
    }

    /* 2. Cross-process D3DKMTOpenKeyedMutex2 + AcquireSync(0) -> ReleaseSync(42) */
    UINT h_km_global = (UINT)strtoul(km_hex, NULL, 16);
    char km_priv[32] = { 0 };
    KMT_OPENKM2 okm = { h_km_global, 0, km_priv, sizeof km_priv };
    st = pOpenKM2(&okm);
    CHECK(st == 0 && okm.hKeyedMutex != 0,
          "child OpenKeyedMutex2: st=%#lx h=%#x", (unsigned long)st, okm.hKeyedMutex);
    if (okm.hKeyedMutex) {
        LARGE_INTEGER to; to.QuadPart = -50000000LL; /* 5s */
        KMT_ACQUIREKM acq = { okm.hKeyedMutex, 0, &to, 0 };
        CHECK(pAcqKM(&acq) == 0, "child AcquireKeyedMutex(0)");
        KMT_RELEASEKM rel = { okm.hKeyedMutex, 42, 0 };
        CHECK(pRelKM(&rel) == 0, "child ReleaseKeyedMutex(42)");
        KMT_DESTROYKM dkm = { okm.hKeyedMutex };
        pDestroyKM(&dkm);
    }

    /* 3. Cross-process D3DKMTOpenNtHandleFromName */
    WCHAR wname[128] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, nt_name, -1, wname, 128);
    USTR us = { (USHORT)(wcslen(wname) * sizeof(WCHAR)), (USHORT)((wcslen(wname) + 1) * sizeof(WCHAR)), wname };
    OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
    KMT_OPENNTFROMNAME onfn = { GENERIC_ALL, &oa, NULL };
    st = pOpenNtName(&onfn);
    CHECK(st == 0 && onfn.hNtHandle != NULL, "child OpenNtHandleFromName(%s): st=%#lx h=%p", nt_name, (unsigned long)st, onfn.hNtHandle);
    if (onfn.hNtHandle) CloseHandle(onfn.hNtHandle);

    KMT_DESTROYDEVICE dd = { cd.hDevice };
    pDestroyDev(&dd);
    return fails ? 1 : 0;
}

static int child_review_checks(const char *mode, const char *arg1, const char *arg2)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(gdi && ntdll, "child_review modules");
    if (!gdi || !ntdll) return 1;
    PFN_D3DKMTEnumAdapters pEnum = (PFN_D3DKMTEnumAdapters)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    PFN_D3DKMTCreateDevice pCreateDev = (PFN_D3DKMTCreateDevice)GetProcAddress(gdi, "D3DKMTCreateDevice");
    PFN_D3DKMTDestroyDevice pDestroyDev = (PFN_D3DKMTDestroyDevice)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    PFN_D3DKMTCreateAllocation pCreateAlloc = (PFN_D3DKMTCreateAllocation)GetProcAddress(gdi, "D3DKMTCreateAllocation");
    PFN_D3DKMTDestroyAllocation pDestroyAlloc = (PFN_D3DKMTDestroyAllocation)GetProcAddress(gdi, "D3DKMTDestroyAllocation");
    PFN_D3DKMTShareObjects pShareObjs = (PFN_D3DKMTShareObjects)GetProcAddress(gdi, "D3DKMTShareObjects");
    PFN_D3DKMTOpenNtHandleFromName pOpenNtName = (PFN_D3DKMTOpenNtHandleFromName)GetProcAddress(gdi, "D3DKMTOpenNtHandleFromName");
    PFN_D3DKMTOpenSynchronizationObject pOpenSync = (PFN_D3DKMTOpenSynchronizationObject)GetProcAddress(gdi, "D3DKMTOpenSynchronizationObject");
    PFN_D3DKMTDestroySynchronizationObject pDestroySync = (PFN_D3DKMTDestroySynchronizationObject)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    PFN_D3DKMTSignalSynchronizationObjectFromCpu pSigCpu = (PFN_D3DKMTSignalSynchronizationObjectFromCpu)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    PFN_D3DKMTWaitForSynchronizationObjectFromCpu pWaitCpu = (PFN_D3DKMTWaitForSynchronizationObjectFromCpu)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    PFN_NtQueryObject pNtQueryObj = (PFN_NtQueryObject)GetProcAddress(ntdll, "NtQueryObject");

    if (strcmp(mode, "sd_deny") == 0) {
        WCHAR wname[160] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, arg1, -1, wname, 160);
        USTR us = { (USHORT)(wcslen(wname) * sizeof(WCHAR)), (USHORT)((wcslen(wname) + 1) * sizeof(WCHAR)), wname };
        OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
        KMT_OPENNTFROMNAME onfn = { GENERIC_ALL, &oa, NULL };
        NTSTATUS st = pOpenNtName(&onfn);
        CHECK(st == (NTSTATUS)0xC0000022 && onfn.hNtHandle == NULL,
              "child sd_deny(%s) GENERIC_ALL expected ACCESS_DENIED got %#lx h=%p", arg1, (unsigned long)st, onfn.hNtHandle);
        onfn.dwDesiredAccess = GENERIC_READ;
        onfn.hNtHandle = NULL;
        st = pOpenNtName(&onfn);
        CHECK(st == (NTSTATUS)0xC0000022 && onfn.hNtHandle == NULL,
              "child sd_deny(%s) GENERIC_READ expected ACCESS_DENIED got %#lx h=%p", arg1, (unsigned long)st, onfn.hNtHandle);
        onfn.dwDesiredAccess = MAXIMUM_ALLOWED;
        onfn.hNtHandle = NULL;
        st = pOpenNtName(&onfn);
        /* Win11 SeAccessCheck: owner implicitly receives READ_CONTROL|WRITE_DAC (0x60000), never object R/W rights (0x3) or 0x1F0003. */
        if (st == 0 && onfn.hNtHandle != NULL) {
            OBJ_BASIC_INFO bi = { 0 };
            ULONG retlen = 0;
            CHECK(pNtQueryObj(onfn.hNtHandle, 0 /* ObjectBasicInformation */, &bi, sizeof bi, &retlen) == 0, "sd_deny NtQueryObject");
            CHECK((bi.GrantedAccess & 0x3u) == 0 && bi.GrantedAccess != 0x1F0003u,
                  "child sd_deny(%s) MAXIMUM_ALLOWED must not grant R/W or full: GrantedAccess=%#lx", arg1, (unsigned long)bi.GrantedAccess);
            CloseHandle(onfn.hNtHandle);
        } else {
            CHECK(st == (NTSTATUS)0xC0000022 && onfn.hNtHandle == NULL,
                  "child sd_deny(%s) MAXIMUM_ALLOWED unexpected st=%#lx h=%p", arg1, (unsigned long)st, onfn.hNtHandle);
        }
    } else if (strcmp(mode, "sd_ro") == 0) {
        WCHAR wname[160] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, arg1, -1, wname, 160);
        USTR us = { (USHORT)(wcslen(wname) * sizeof(WCHAR)), (USHORT)((wcslen(wname) + 1) * sizeof(WCHAR)), wname };
        OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
        KMT_OPENNTFROMNAME onfn = { GENERIC_ALL, &oa, NULL };
        NTSTATUS st = pOpenNtName(&onfn);
        CHECK(st == (NTSTATUS)0xC0000022 && onfn.hNtHandle == NULL,
              "child sd_ro(%s) GENERIC_ALL expected ACCESS_DENIED got %#lx", arg1, (unsigned long)st);
        onfn.dwDesiredAccess = GENERIC_READ;
        onfn.hNtHandle = NULL;
        st = pOpenNtName(&onfn);
        CHECK(st == 0 && onfn.hNtHandle != NULL,
              "child sd_ro(%s) GENERIC_READ expected 0 got %#lx", arg1, (unsigned long)st);
        if (onfn.hNtHandle) CloseHandle(onfn.hNtHandle);
        onfn.dwDesiredAccess = MAXIMUM_ALLOWED;
        onfn.hNtHandle = NULL;
        st = pOpenNtName(&onfn);
        CHECK(st == 0 && onfn.hNtHandle != NULL,
              "child sd_ro(%s) MAXIMUM_ALLOWED expected 0 got %#lx", arg1, (unsigned long)st);
        if (onfn.hNtHandle) {
            OBJ_BASIC_INFO bi = { 0 };
            ULONG retlen = 0;
            CHECK(pNtQueryObj(onfn.hNtHandle, 0 /* ObjectBasicInformation */, &bi, sizeof bi, &retlen) == 0, "NtQueryObject basic");
            CHECK((bi.GrantedAccess & 0x2u) == 0 && (bi.GrantedAccess & 0x1u) != 0,
                  "child sd_ro MAXIMUM_ALLOWED GrantedAccess=%#lx (must have READ, no WRITE)", (unsigned long)bi.GrantedAccess);
            CloseHandle(onfn.hNtHandle);
        }
    } else if (strcmp(mode, "claim_name") == 0) {
        KMT_ENUMADAPTERS ea = { 0 };
        CHECK(pEnum(&ea) == 0 && ea.NumAdapters > 0, "child claim_name EnumAdapters");
        KMT_CREATEDEVICE cd = { 0 };
        cd.hAdapter = ea.Adapters[0].hAdapter;
        CHECK(pCreateDev(&cd) == 0 && cd.hDevice != 0, "child claim_name CreateDevice");
        KMT_ALLOCINFO ai = { 0 };
        KMT_CREATEALLOC ca = { 0 };
        ca.hDevice = cd.hDevice;
        ca.NumAllocations = 1;
        ca.pAllocationInfo = &ai;
        ca.Flags = 0x1 | 0x2 | 0x40;
        CHECK(pCreateAlloc(&ca) == 0 && ca.hResource != 0, "child claim_name CreateAllocation");
        WCHAR wname[160] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, arg1, -1, wname, 160);
        USTR us = { (USHORT)(wcslen(wname) * sizeof(WCHAR)), (USHORT)((wcslen(wname) + 1) * sizeof(WCHAR)), wname };
        OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
        HANDLE h = NULL;
        NTSTATUS st = pShareObjs(1, &ca.hResource, &oa, GENERIC_ALL, &h);
        CHECK(st == 0 && h != NULL, "child claim_name(%s) after rollback expected 0 got %#lx", arg1, (unsigned long)st);
        if (h) CloseHandle(h);
        KMT_DESTROYALLOC da = { cd.hDevice, ca.hResource, NULL, 0 };
        pDestroyAlloc(&da);
        KMT_DESTROYDEVICE dd = { cd.hDevice };
        pDestroyDev(&dd);
    } else if (strcmp(mode, "open_name") == 0) {
        WCHAR wname[160] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, arg1, -1, wname, 160);
        USTR us = { (USHORT)(wcslen(wname) * sizeof(WCHAR)), (USHORT)((wcslen(wname) + 1) * sizeof(WCHAR)), wname };
        OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
        KMT_OPENNTFROMNAME onfn = { GENERIC_ALL, &oa, NULL };
        NTSTATUS st = pOpenNtName(&onfn);
        CHECK(st == 0 && onfn.hNtHandle != NULL, "child open_name(%s) expected 0 got %#lx", arg1, (unsigned long)st);
        if (onfn.hNtHandle) CloseHandle(onfn.hNtHandle);
    } else if (strcmp(mode, "gfence") == 0) {
        KMT_ENUMADAPTERS ea = { 0 };
        CHECK(pEnum(&ea) == 0 && ea.NumAdapters > 0, "child gfence EnumAdapters");
        KMT_CREATEDEVICE cd = { 0 };
        cd.hAdapter = ea.Adapters[0].hAdapter;
        CHECK(pCreateDev(&cd) == 0 && cd.hDevice != 0, "child gfence CreateDevice");
        UINT gh = (UINT)strtoul(arg1, NULL, 16);
        KMT_OPENSYNC os = { 0 };
        os.hSharedHandle = gh;
        NTSTATUS st = pOpenSync(&os);
        CHECK(st == 0 && os.hSyncObject != 0, "child OpenSynchronizationObject(%#x): st=%#lx", gh, (unsigned long)st);
        if (os.hSyncObject) {
            UINT64 wait_v = 7;
            KMT_WAITCPU wc = { cd.hDevice, 1, &os.hSyncObject, &wait_v, NULL, 0 };
            CHECK(pWaitCpu(&wc) == 0, "child WaitForSyncFromCpu(7) on global monitored fence");
            UINT64 sig_v = (UINT64)strtoull(arg2, NULL, 10);
            KMT_SIGNALCPU sc = { cd.hDevice, 1, &os.hSyncObject, &sig_v, 0 };
            CHECK(pSigCpu(&sc) == 0, "child SignalSyncFromCpu(%llu) on global monitored fence", (unsigned long long)sig_v);
            KMT_DESTROYSYNC ds = { os.hSyncObject };
            pDestroySync(&ds);
        }
        KMT_DESTROYDEVICE dd = { cd.hDevice };
        pDestroyDev(&dd);
    }
    return fails ? 1 : 0;
}

typedef struct {
    PFN_D3DKMTShareObjects pShareObjs;
    UINT hResource;
    WCHAR wname[96];
    volatile LONG ok_count;
    volatile LONG bad_status;
    volatile LONG start_go;
} mt_hammer_ctx;

static DWORD WINAPI mt_share_hammer_thread(LPVOID param)
{
    mt_hammer_ctx *ctx = (mt_hammer_ctx *)param;
    USTR us = { (USHORT)(wcslen(ctx->wname) * sizeof(WCHAR)), (USHORT)((wcslen(ctx->wname) + 1) * sizeof(WCHAR)), ctx->wname };
    OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
    while (!InterlockedCompareExchange(&ctx->start_go, 0, 0)) SwitchToThread();
    for (int i = 0; i < 120; i++) {
        HANDLE h = NULL;
        NTSTATUS st = ctx->pShareObjs(1, &ctx->hResource, &oa, GENERIC_ALL, &h);
        if (st == 0 && h != NULL) {
            InterlockedIncrement(&ctx->ok_count);
            CloseHandle(h);
        } else if (st == (NTSTATUS)0xC0000035 && h == NULL) {
            /* Expected race collision against the peer thread's live handle. */
        } else {
            InterlockedIncrement(&ctx->bad_status);
            if (h) CloseHandle(h);
        }
    }
    return 0;
}

static void test_xproc_vk_and_d3dkmt(const char *exe)
{
    DWORD pid = GetCurrentProcessId();

    /* --- Part A: Vulkan cross-process named NT + KMT memory (and sem/fence when supported) --- */
    if (vk_init()) {
        LOAD(NULL, vkCreateInstance);
        VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "bf1439p", 1, "bf1439p", 1, VK_API_VERSION_1_1 };
        VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
        VkInstance inst = VK_NULL_HANDLE;
        if (vkCreateInstance(&ici, NULL, &inst) == VK_SUCCESS) {
            LOAD(inst, vkDestroyInstance);
            LOAD(inst, vkEnumeratePhysicalDevices);
            LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
            LOAD(inst, vkGetPhysicalDeviceExternalBufferProperties);
            LOAD(inst, vkGetPhysicalDeviceExternalSemaphoreProperties);
            LOAD(inst, vkGetPhysicalDeviceExternalFenceProperties);
            LOAD(inst, vkCreateDevice);
            LOAD(inst, vkGetDeviceProcAddr);

            uint32_t nd = 1;
            VkPhysicalDevice pd = VK_NULL_HANDLE;
            vkEnumeratePhysicalDevices(inst, &nd, &pd);
            if (nd && pd) {
                float prio = 1.0f;
                VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
                const char *dexts[] = {
                    "VK_KHR_external_memory", "VK_KHR_external_memory_win32",
                    "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32",
                    "VK_KHR_external_fence", "VK_KHR_external_fence_win32"
                };
                VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, dexts, NULL };
                VkDevice dev = VK_NULL_HANDLE;
                int have_sem_ext = 0, have_fence_ext = 0;
                dci.enabledExtensionCount = 6;
                if (vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS) {
                    have_sem_ext = 1; have_fence_ext = 1;
                } else {
                    dci.enabledExtensionCount = 4;
                    if (vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS) {
                        have_sem_ext = 1;
                    } else {
                        dci.enabledExtensionCount = 2;
                        vkCreateDevice(pd, &dci, NULL, &dev);
                    }
                }
                CHECK(dev != VK_NULL_HANDLE, "parent vkCreateDevice ext_mem_win32");
                if (dev) {
#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
                    DLOAD(vkDestroyDevice);
                    DLOAD(vkCreateBuffer);
                    DLOAD(vkDestroyBuffer);
                    DLOAD(vkGetBufferMemoryRequirements);
                    DLOAD(vkAllocateMemory);
                    DLOAD(vkFreeMemory);
                    DLOAD(vkGetMemoryWin32HandleKHR);
                    DLOAD(vkCreateSemaphore);
                    DLOAD(vkDestroySemaphore);
                    DLOAD(vkGetSemaphoreWin32HandleKHR);
                    DLOAD(vkCreateFence);
                    DLOAD(vkDestroyFence);
                    DLOAD(vkGetFenceWin32HandleKHR);
#undef DLOAD
                    /* 1. Named NT external memory -> child import exact + CI + collision + post-close fail */
                    char name_lo[64], name_hi[64], args[256];
                    snprintf(name_lo, sizeof name_lo, "wave_bf_1439_mem_%lu", (unsigned long)pid);
                    snprintf(name_hi, sizeof name_hi, "WAVE_BF_1439_MEM_%lu", (unsigned long)pid);
                    WCHAR wname[64] = { 0 };
                    MultiByteToWideChar(CP_UTF8, 0, name_lo, -1, wname, 64);

                    VkExternalMemoryBufferCreateInfo emb = {
                        VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
                        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    VkBufferCreateInfo bci = {
                        VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &emb, 0, 4096,
                        VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                        VK_SHARING_MODE_EXCLUSIVE, 0, NULL
                    };
                    VkBuffer buf = VK_NULL_HANDLE;
                    CHECK(vkCreateBuffer(dev, &bci, NULL, &buf) == VK_SUCCESS, "parent buf NT");
                    VkMemoryRequirements mr = { 0 };
                    vkGetBufferMemoryRequirements(dev, buf, &mr);
                    uint32_t mt = find_mem_type(vkGetPhysicalDeviceMemoryProperties, pd, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
                    VkMemoryDedicatedAllocateInfo ded = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, NULL, VK_NULL_HANDLE, buf };
                    VkExportMemoryWin32HandleInfoKHR ewh = {
                        VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR, &ded, NULL, GENERIC_ALL, wname
                    };
                    VkExportMemoryAllocateInfo emai = {
                        VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ewh, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &emai, mr.size, mt };
                    VkDeviceMemory mem = VK_NULL_HANDLE;
                    CHECK(vkAllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS, "parent alloc NT");
                    VkMemoryGetWin32HandleInfoKHR ghi = {
                        VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    HANDLE h_nt = NULL;
                    CHECK(vkGetMemoryWin32HandleKHR(dev, &ghi, &h_nt) == VK_SUCCESS && h_nt != NULL, "parent export NT");

                    snprintf(args, sizeof args, "child_vk mem_name %s %s", name_lo, name_hi);
                    CHECK(run_child(exe, args) == 0, "child xproc named NT memory import");

                    snprintf(args, sizeof args, "child_vk mem_collide %s x", name_lo);
                    CHECK(run_child(exe, args) == 0, "child xproc name collision rejection");

                    CloseHandle(h_nt);
                    vkFreeMemory(dev, mem, NULL);
                    vkDestroyBuffer(dev, buf, NULL);

                    snprintf(args, sizeof args, "child_vk mem_name_expect_fail %s x", name_lo);
                    CHECK(run_child(exe, args) == 0, "child xproc closed named NT rejected");

                    /* 1b. Cross-process deny-all SD on named Vulkan export (pAttributes); 1: a descriptor that is refused
                     * (its ACL is invalid), 2: attributes that cannot be read. Bug: both exported a handle without any
                     * descriptor, which every process could open */
                    for (int refused = 0; refused < 3; refused++) {
                        char deny_name[64], deny_nt[96];
                        snprintf(deny_name, sizeof deny_name, "wave_bf_1439_vkdeny_%lu", (unsigned long)pid);
                        snprintf(deny_nt, sizeof deny_nt, "\\BaseNamedObjects\\%s", deny_name);
                        WCHAR wdeny[64] = { 0 };
                        MultiByteToWideChar(CP_UTF8, 0, deny_name, -1, wdeny, 64);
                        SECURITY_DESCRIPTOR sd;
                        BYTE acl_buf[128];
                        build_empty_dacl_sd(&sd, (ACL *)acl_buf, sizeof acl_buf);
                        SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
                        if (refused == 1) ((ACL *)acl_buf)->AclRevision = 9;

                        VkBuffer dbuf = VK_NULL_HANDLE;
                        CHECK(vkCreateBuffer(dev, &bci, NULL, &dbuf) == VK_SUCCESS, "parent buf deny SD");
                        VkMemoryRequirements dmr = { 0 };
                        vkGetBufferMemoryRequirements(dev, dbuf, &dmr);
                        uint32_t dmt = find_mem_type(vkGetPhysicalDeviceMemoryProperties, pd, dmr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
                        VkMemoryDedicatedAllocateInfo dded = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, NULL, VK_NULL_HANDLE, dbuf };
                        VkExportMemoryWin32HandleInfoKHR dewh = {
                            VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR, &dded, refused == 2 ? (SECURITY_ATTRIBUTES *)VirtualAlloc(NULL, 1, MEM_RESERVE, PAGE_NOACCESS) : &sa, GENERIC_ALL, wdeny
                        };
                        VkExportMemoryAllocateInfo demai = {
                            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &dewh, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                        };
                        VkMemoryAllocateInfo dmai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &demai, dmr.size, dmt };
                        VkDeviceMemory dmem = VK_NULL_HANDLE;
                        CHECK(vkAllocateMemory(dev, &dmai, NULL, &dmem) == VK_SUCCESS, "parent alloc deny SD");
                        VkMemoryGetWin32HandleInfoKHR dghi = {
                            VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, dmem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                        };
                        HANDLE h_deny = NULL;
                        CHECK(vkGetMemoryWin32HandleKHR(dev, &dghi, &h_deny) == VK_SUCCESS && h_deny != NULL, "parent export deny SD");

                        snprintf(args, sizeof args, "child_vk mem_name_expect_fail %s x", deny_name);
                        CHECK(run_child(exe, args) == 0, "child xproc deny-all Vulkan named import rejected (%d)", refused);
                        snprintf(args, sizeof args, "child_rev sd_deny %s x", deny_name);
                        CHECK(run_child(exe, args) == 0, "child xproc deny-all Vulkan OpenNtHandleFromName rejected (%d)", refused);

                        CloseHandle(h_deny);
                        vkFreeMemory(dev, dmem, NULL);
                        vkDestroyBuffer(dev, dbuf, NULL);
                    }

                    /* 2. Global KMT external memory -> child import + props + post-free rejection */
                    emb.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
                    buf = VK_NULL_HANDLE;
                    CHECK(vkCreateBuffer(dev, &bci, NULL, &buf) == VK_SUCCESS, "parent buf KMT");
                    vkGetBufferMemoryRequirements(dev, buf, &mr);
                    mt = find_mem_type(vkGetPhysicalDeviceMemoryProperties, pd, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
                    ded.buffer = buf;
                    emai.pNext = &ded;
                    emai.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
                    mai.allocationSize = mr.size;
                    mai.memoryTypeIndex = mt;
                    mem = VK_NULL_HANDLE;
                    CHECK(vkAllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS, "parent alloc KMT");
                    ghi.memory = mem;
                    ghi.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
                    HANDLE h_kmt = NULL;
                    CHECK(vkGetMemoryWin32HandleKHR(dev, &ghi, &h_kmt) == VK_SUCCESS && h_kmt != NULL, "parent export KMT");

                    snprintf(args, sizeof args, "child_vk mem_kmt %llx x", (unsigned long long)(uintptr_t)h_kmt);
                    CHECK(run_child(exe, args) == 0, "child xproc KMT memory import");

                    vkFreeMemory(dev, mem, NULL);
                    vkDestroyBuffer(dev, buf, NULL);

                    snprintf(args, sizeof args, "child_vk mem_kmt_expect_fail %llx x", (unsigned long long)(uintptr_t)h_kmt);
                    CHECK(run_child(exe, args) == 0, "child xproc freed KMT memory rejected");

                    /* 3. Cross-process Vulkan external semaphore (named NT + KMT) when supported */
                    if (have_sem_ext && vkGetPhysicalDeviceExternalSemaphoreProperties && vkGetSemaphoreWin32HandleKHR) {
                        VkPhysicalDeviceExternalSemaphoreInfo esi = {
                            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_SEMAPHORE_INFO, NULL,
                            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
                        };
                        VkExternalSemaphoreProperties esp = { VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES, NULL, 0, 0, 0 };
                        vkGetPhysicalDeviceExternalSemaphoreProperties(pd, &esi, &esp);
                        if ((esp.externalSemaphoreFeatures & (VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT)) ==
                            (VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT)) {
                            char sname[64];
                            snprintf(sname, sizeof sname, "wave_bf_1439_sem_%lu", (unsigned long)pid);
                            WCHAR wsname[64] = { 0 };
                            MultiByteToWideChar(CP_UTF8, 0, sname, -1, wsname, 64);
                            VkExportSemaphoreWin32HandleInfoKHR eswh = {
                                VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, NULL, GENERIC_ALL, wsname
                            };
                            VkExportSemaphoreCreateInfo esci = {
                                VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, &eswh,
                                VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
                            };
                            VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &esci, 0 };
                            VkSemaphore sem = VK_NULL_HANDLE;
                            if (vkCreateSemaphore(dev, &sci, NULL, &sem) == VK_SUCCESS) {
                                VkSemaphoreGetWin32HandleInfoKHR sgi = {
                                    VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem,
                                    VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
                                };
                                HANDLE hs_nt = NULL, hs_kmt = NULL;
                                VkResult r1 = vkGetSemaphoreWin32HandleKHR(dev, &sgi, &hs_nt);
                                sgi.handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
                                VkResult r2 = vkGetSemaphoreWin32HandleKHR(dev, &sgi, &hs_kmt);
                                if (r1 == VK_SUCCESS && r2 == VK_SUCCESS && hs_nt && hs_kmt) {
                                    snprintf(args, sizeof args, "child_vk sem %s %llx", sname, (unsigned long long)(uintptr_t)hs_kmt);
                                    CHECK(run_child(exe, args) == 0, "child xproc semaphore named NT + KMT");
                                }
                                if (hs_nt) CloseHandle(hs_nt);
                                vkDestroySemaphore(dev, sem, NULL);
                            }
                        }
                    }

                    /* 4. Cross-process Vulkan external fence (named NT + KMT) when supported */
                    if (have_fence_ext && vkGetPhysicalDeviceExternalFenceProperties && vkGetFenceWin32HandleKHR) {
                        VkPhysicalDeviceExternalFenceInfo efi = {
                            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_FENCE_INFO, NULL,
                            VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT
                        };
                        VkExternalFenceProperties efp = { VK_STRUCTURE_TYPE_EXTERNAL_FENCE_PROPERTIES, NULL, 0, 0, 0 };
                        vkGetPhysicalDeviceExternalFenceProperties(pd, &efi, &efp);
                        if ((efp.externalFenceFeatures & (VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT)) ==
                            (VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT)) {
                            char fname[64];
                            snprintf(fname, sizeof fname, "wave_bf_1439_fence_%lu", (unsigned long)pid);
                            WCHAR wfname[64] = { 0 };
                            MultiByteToWideChar(CP_UTF8, 0, fname, -1, wfname, 64);
                            VkExportFenceWin32HandleInfoKHR efwh = {
                                VK_STRUCTURE_TYPE_EXPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, NULL, GENERIC_ALL, wfname
                            };
                            VkExportFenceCreateInfo efci = {
                                VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, &efwh,
                                VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
                            };
                            VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &efci, 0 };
                            VkFence f = VK_NULL_HANDLE;
                            if (vkCreateFence(dev, &fci, NULL, &f) == VK_SUCCESS) {
                                VkFenceGetWin32HandleInfoKHR fgi = {
                                    VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, f,
                                    VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT
                                };
                                HANDLE hf_nt = NULL, hf_kmt = NULL;
                                VkResult r1 = vkGetFenceWin32HandleKHR(dev, &fgi, &hf_nt);
                                fgi.handleType = VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
                                VkResult r2 = vkGetFenceWin32HandleKHR(dev, &fgi, &hf_kmt);
                                if (r1 == VK_SUCCESS && r2 == VK_SUCCESS && hf_nt && hf_kmt) {
                                    snprintf(args, sizeof args, "child_vk fence %s %llx", fname, (unsigned long long)(uintptr_t)hf_kmt);
                                    CHECK(run_child(exe, args) == 0, "child xproc fence named NT + KMT");
                                }
                                if (hf_nt) CloseHandle(hf_nt);
                                vkDestroyFence(dev, f, NULL);
                            }
                        }
                    }

                    vkDestroyDevice(dev, NULL);
                }
            }
            vkDestroyInstance(inst, NULL);
        }
    }

    /* --- Part B: D3DKMT cross-process global resource, global keyed mutex, and named NT bundle --- */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "parent gdi32");
    if (!gdi) return;
    PFN_D3DKMTEnumAdapters pEnum = (PFN_D3DKMTEnumAdapters)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    PFN_D3DKMTCreateDevice pCreateDev = (PFN_D3DKMTCreateDevice)GetProcAddress(gdi, "D3DKMTCreateDevice");
    PFN_D3DKMTDestroyDevice pDestroyDev = (PFN_D3DKMTDestroyDevice)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    PFN_D3DKMTCreateAllocation pCreateAlloc = (PFN_D3DKMTCreateAllocation)GetProcAddress(gdi, "D3DKMTCreateAllocation");
    PFN_D3DKMTDestroyAllocation pDestroyAlloc = (PFN_D3DKMTDestroyAllocation)GetProcAddress(gdi, "D3DKMTDestroyAllocation");
    PFN_D3DKMTCreateKeyedMutex2 pCreateKM2 = (PFN_D3DKMTCreateKeyedMutex2)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
    PFN_D3DKMTAcquireKeyedMutex pAcqKM = (PFN_D3DKMTAcquireKeyedMutex)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex");
    PFN_D3DKMTReleaseKeyedMutex pRelKM = (PFN_D3DKMTReleaseKeyedMutex)GetProcAddress(gdi, "D3DKMTReleaseKeyedMutex");
    PFN_D3DKMTDestroyKeyedMutex pDestroyKM = (PFN_D3DKMTDestroyKeyedMutex)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    PFN_D3DKMTShareObjects pShareObjs = (PFN_D3DKMTShareObjects)GetProcAddress(gdi, "D3DKMTShareObjects");

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(pEnum(&ea) == 0 && ea.NumAdapters > 0, "parent EnumAdapters");
    KMT_CREATEDEVICE cd = { 0 };
    cd.hAdapter = ea.Adapters[0].hAdapter;
    CHECK(pCreateDev(&cd) == 0 && cd.hDevice != 0, "parent CreateDevice");

    /* Global shared resource */
    KMT_ALLOCINFO ai = { 0 };
    KMT_CREATEALLOC ca = { 0 };
    ca.hDevice = cd.hDevice;
    ca.pPrivateRuntimeData = "BF1439-RES";
    ca.PrivateRuntimeDataSize = 10;
    ca.NumAllocations = 1;
    ca.pAllocationInfo = &ai;
    ca.Flags = 0x1 /* CreateResource */ | 0x2 /* CreateShared */;
    CHECK(pCreateAlloc(&ca) == 0 && ca.hResource != 0 && ca.hGlobalShare != 0,
          "parent CreateAllocation global share: h=%#x g=%#x", ca.hResource, ca.hGlobalShare);

    /* Global shared keyed mutex */
    KMT_CREATEKM2 ckm = { 0 };
    ckm.InitialValue = 0;
    ckm.pPrivateRuntimeData = (void *)"BF1439-KM";
    ckm.PrivateRuntimeDataSize = 9;
    CHECK(pCreateKM2(&ckm) == 0 && ckm.hKeyedMutex != 0 && ckm.hSharedHandle != 0,
          "parent CreateKeyedMutex2 global: h=%#x g=%#x", ckm.hKeyedMutex, ckm.hSharedHandle);

    /* Named NT shared resource via D3DKMTShareObjects */
    KMT_ALLOCINFO ai2 = { 0 };
    KMT_CREATEALLOC ca2 = { 0 };
    ca2.hDevice = cd.hDevice;
    ca2.NumAllocations = 1;
    ca2.pAllocationInfo = &ai2;
    ca2.Flags = 0x1 /* CreateResource */ | 0x2 /* CreateShared */ | 0x40 /* NtSecuritySharing */;
    CHECK(pCreateAlloc(&ca2) == 0 && ca2.hResource != 0, "parent CreateAllocation NT");

    char d3d_name[64];
    snprintf(d3d_name, sizeof d3d_name, "\\BaseNamedObjects\\wave_bf_1439_d3dkmt_%lu", (unsigned long)pid);
    WCHAR wd3d[64] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, d3d_name, -1, wd3d, 64);
    USTR us = { (USHORT)(wcslen(wd3d) * sizeof(WCHAR)), (USHORT)((wcslen(wd3d) + 1) * sizeof(WCHAR)), wd3d };
    OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
    HANDLE h_nt_d3d = NULL;
    CHECK(pShareObjs(1, &ca2.hResource, &oa, GENERIC_ALL, &h_nt_d3d) == 0 && h_nt_d3d != NULL, "parent ShareObjects named NT");

    char args[256];
    snprintf(args, sizeof args, "child_d3dkmt %x %x %s", ca.hGlobalShare, ckm.hSharedHandle, d3d_name);
    CHECK(run_child(exe, args) == 0, "child D3DKMT xproc global res + global KM + named NT");

    /* Verify parent observes key 42 released by child on the shared global keyed mutex */
    LARGE_INTEGER to; to.QuadPart = -50000000LL;
    KMT_ACQUIREKM acq = { ckm.hKeyedMutex, 42, &to, 0 };
    CHECK(pAcqKM(&acq) == 0, "parent AcquireKeyedMutex(42) after child ReleaseSync(42)");
    KMT_RELEASEKM rel = { ckm.hKeyedMutex, 0, 0 };
    pRelKM(&rel);

    /* --- Part C: Review regression checks (D3DKMT SDs, Event collision rollback, close+recreate, global monitored fence) --- */
    PFN_D3DKMTCreateSynchronizationObject2 pCreateSync2 =
        (PFN_D3DKMTCreateSynchronizationObject2)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    PFN_D3DKMTDestroySynchronizationObject pDestroySync =
        (PFN_D3DKMTDestroySynchronizationObject)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    CHECK(pCreateSync2 && pDestroySync, "D3DKMT sync exports");

    /* C1. D3DKMTShareObjects deny-all & read-only SD enforcement cross-process */
    {
        SECURITY_DESCRIPTOR sd_deny, sd_ro;
        BYTE acl_deny[128], acl_ro[256];
        build_empty_dacl_sd(&sd_deny, (ACL *)acl_deny, sizeof acl_deny);
        build_readonly_dacl_sd(&sd_ro, (ACL *)acl_ro, sizeof acl_ro);

        char n_deny[96], n_ro[96];
        snprintf(n_deny, sizeof n_deny, "\\BaseNamedObjects\\wave_bf_1439_sddeny_%lu", (unsigned long)pid);
        snprintf(n_ro, sizeof n_ro, "\\BaseNamedObjects\\wave_bf_1439_sdro_%lu", (unsigned long)pid);
        WCHAR wn_deny[96] = { 0 }, wn_ro[96] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, n_deny, -1, wn_deny, 96);
        MultiByteToWideChar(CP_UTF8, 0, n_ro, -1, wn_ro, 96);

        USTR u_deny = { (USHORT)(wcslen(wn_deny) * sizeof(WCHAR)), (USHORT)((wcslen(wn_deny) + 1) * sizeof(WCHAR)), wn_deny };
        OA oa_deny = { sizeof(OA), NULL, &u_deny, 0, &sd_deny, NULL };
        HANDLE h_sd_deny = NULL;
        CHECK(pShareObjs(1, &ca2.hResource, &oa_deny, GENERIC_ALL, &h_sd_deny) == 0 && h_sd_deny != NULL, "parent ShareObjects deny SD");
        snprintf(args, sizeof args, "child_rev sd_deny %s x", n_deny);
        CHECK(run_child(exe, args) == 0, "child D3DKMTShareObjects deny-all SD enforcement");
        if (h_sd_deny) CloseHandle(h_sd_deny);

        USTR u_ro = { (USHORT)(wcslen(wn_ro) * sizeof(WCHAR)), (USHORT)((wcslen(wn_ro) + 1) * sizeof(WCHAR)), wn_ro };
        OA oa_ro = { sizeof(OA), NULL, &u_ro, 0, &sd_ro, NULL };
        HANDLE h_sd_ro = NULL;
        CHECK(pShareObjs(1, &ca2.hResource, &oa_ro, GENERIC_ALL, &h_sd_ro) == 0 && h_sd_ro != NULL, "parent ShareObjects ro SD");
        snprintf(args, sizeof args, "child_rev sd_ro %s x", n_ro);
        CHECK(run_child(exe, args) == 0, "child D3DKMTShareObjects read-only SD + MAXIMUM_ALLOWED");
        if (h_sd_ro) CloseHandle(h_sd_ro);
    }

    /* C2. Non-KMT named Event collision -> failed D3DKMTShareObjects -> CloseHandle(ev) -> child claims name */
    {
        char ev_short[64], ev_nt[96];
        snprintf(ev_short, sizeof ev_short, "Global\\wave_bf_1439_evcol_%lu", (unsigned long)pid);
        snprintf(ev_nt, sizeof ev_nt, "\\BaseNamedObjects\\wave_bf_1439_evcol_%lu", (unsigned long)pid);
        WCHAR wev[64] = { 0 }, wnt[96] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, ev_short, -1, wev, 64);
        MultiByteToWideChar(CP_UTF8, 0, ev_nt, -1, wnt, 96);
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, wev);
        CHECK(ev != NULL, "parent CreateEventW for collision rollback");
        USTR u_ev = { (USHORT)(wcslen(wnt) * sizeof(WCHAR)), (USHORT)((wcslen(wnt) + 1) * sizeof(WCHAR)), wnt };
        OA oa_ev = { sizeof(OA), NULL, &u_ev, 0, NULL, NULL };
        HANDLE h_col = (HANDLE)(uintptr_t)0xdead;
        NTSTATUS cst = pShareObjs(1, &ca2.hResource, &oa_ev, GENERIC_ALL, &h_col);
        CHECK(cst == (NTSTATUS)0xC0000035 && h_col == NULL, "ShareObjects vs Event expected COLLISION got %#lx", (unsigned long)cst);
        CloseHandle(ev);
        snprintf(args, sizeof args, "child_rev claim_name %s x", ev_nt);
        CHECK(run_child(exe, args) == 0, "child claims name after non-KMT Event collision rollback");
    }

    /* C3. Rapid close+recreate of named KMT object -> child opens final live handle */
    {
        char rname[96];
        snprintf(rname, sizeof rname, "\\BaseNamedObjects\\wave_bf_1439_recreate_%lu", (unsigned long)pid);
        WCHAR wr[96] = { 0 };
        MultiByteToWideChar(CP_UTF8, 0, rname, -1, wr, 96);
        USTR u_r = { (USHORT)(wcslen(wr) * sizeof(WCHAR)), (USHORT)((wcslen(wr) + 1) * sizeof(WCHAR)), wr };
        OA oa_r = { sizeof(OA), NULL, &u_r, 0, NULL, NULL };
        HANDLE h_cur = NULL;
        for (int it = 0; it < 16; it++) {
            HANDLE h_next = NULL;
            if (h_cur) { CloseHandle(h_cur); h_cur = NULL; }
            CHECK(pShareObjs(1, &ca2.hResource, &oa_r, GENERIC_ALL, &h_next) == 0 && h_next != NULL,
                  "rapid recreate iter %d", it);
            h_cur = h_next;
        }
        snprintf(args, sizeof args, "child_rev open_name %s x", rname);
        CHECK(run_child(exe, args) == 0, "child opens named KMT object after rapid close+recreate");
        if (h_cur) CloseHandle(h_cur);
    }

    /* C3b. Multi-threaded D3DKMTShareObjects + CloseHandle collision hammer on same name (regression for name_reg_lock reentrancy deadlock) */
    {
        mt_hammer_ctx hctx;
        memset(&hctx, 0, sizeof hctx);
        hctx.pShareObjs = pShareObjs;
        hctx.hResource = ca2.hResource;
        char hname[96];
        snprintf(hname, sizeof hname, "\\BaseNamedObjects\\wave_bf_1439_mthammer_%lu", (unsigned long)pid);
        MultiByteToWideChar(CP_UTF8, 0, hname, -1, hctx.wname, 96);
        HANDLE th[2];
        th[0] = CreateThread(NULL, 0, mt_share_hammer_thread, &hctx, 0, NULL);
        th[1] = CreateThread(NULL, 0, mt_share_hammer_thread, &hctx, 0, NULL);
        CHECK(th[0] != NULL && th[1] != NULL, "mt hammer CreateThread");
        InterlockedExchange(&hctx.start_go, 1);
        if (th[0] && th[1]) {
            DWORD wr = WaitForMultipleObjects(2, th, TRUE, 15000);
            CHECK(wr == WAIT_OBJECT_0, "mt hammer WaitForMultipleObjects (wr=%lu, deadlock check)", (unsigned long)wr);
            CHECK(hctx.bad_status == 0 && hctx.ok_count > 0, "mt hammer ok=%ld bad=%ld", (long)hctx.ok_count, (long)hctx.bad_status);
        }
        if (th[0]) CloseHandle(th[0]);
        if (th[1]) CloseHandle(th[1]);
        /* Verify name is completely clean after hammer finishes. */
        USTR u_h = { (USHORT)(wcslen(hctx.wname) * sizeof(WCHAR)), (USHORT)((wcslen(hctx.wname) + 1) * sizeof(WCHAR)), hctx.wname };
        OA oa_h = { sizeof(OA), NULL, &u_h, 0, NULL, NULL };
        HANDLE h_post = NULL;
        CHECK(pShareObjs(1, &ca2.hResource, &oa_h, GENERIC_ALL, &h_post) == 0 && h_post != NULL, "post-hammer ShareObjects clean");
        if (h_post) CloseHandle(h_post);
    }

    /* C4. Cross-process global-shared monitored fence (shm page live signal/observe) */
    if (pCreateSync2 && pDestroySync) {
        KMT_CREATESYNC2 cs = { 0 };
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5 /* KMT_SYNC_MONITORED_FENCE */;
        cs.Info.Flags = 0x1 /* KMT_SYNC_FLAG_SHARED (global, non-NT) */;
        cs.Info.MonitoredFence.InitialFenceValue = 7;
        NTSTATUS st = pCreateSync2(&cs);
        CHECK(st == 0 && cs.hSyncObject != 0 && cs.Info.SharedHandle != 0 && cs.Info.MonitoredFence.FenceValueCPUVirtualAddress != NULL,
              "parent global monitored fence: st=%#lx h=%#x g=%#x va=%p",
              (unsigned long)st, cs.hSyncObject, cs.Info.SharedHandle, cs.Info.MonitoredFence.FenceValueCPUVirtualAddress);
        if (st == 0 && cs.Info.SharedHandle && cs.Info.MonitoredFence.FenceValueCPUVirtualAddress) {
            volatile UINT64 *fva = (volatile UINT64 *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
            CHECK(*fva == 7, "parent global fence initial value %llu", (unsigned long long)*fva);
            snprintf(args, sizeof args, "child_rev gfence %x 99", cs.Info.SharedHandle);
            CHECK(run_child(exe, args) == 0, "child xproc global monitored fence wait+signal");
            CHECK(*fva == 99, "parent observes child global monitored fence value: got %llu expected 99", (unsigned long long)*fva);
            KMT_DESTROYSYNC ds = { cs.hSyncObject };
            pDestroySync(&ds);
        }
    }

    if (h_nt_d3d) CloseHandle(h_nt_d3d);
    KMT_DESTROYALLOC da1 = { cd.hDevice, ca.hResource, NULL, 0 };
    KMT_DESTROYALLOC da2 = { cd.hDevice, ca2.hResource, NULL, 0 };
    pDestroyAlloc(&da1);
    pDestroyAlloc(&da2);
    KMT_DESTROYKM dkm = { ckm.hKeyedMutex };
    pDestroyKM(&dkm);
    KMT_DESTROYDEVICE dd = { cd.hDevice };
    pDestroyDev(&dd);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "child_vk") == 0)
        return child_vk_import(argv[2], argv[3], argc >= 5 ? argv[4] : NULL);
    if (argc >= 5 && strcmp(argv[1], "child_d3dkmt") == 0)
        return child_d3dkmt(argv[2], argv[3], argv[4]);
    if (argc >= 5 && strcmp(argv[1], "child_rev") == 0)
        return child_review_checks(argv[2], argv[3], argv[4]);

    test_minimized_wsi();
    test_xproc_vk_and_d3dkmt(argv[0]);

    printf(fails ? "TEST_WAVE_BF_SHELL_VK_1439 FAILED (%d)\n" : "TEST_WAVE_BF_SHELL_VK_1439 OK\n", fails);
    return fails ? 1 : 0;
}
