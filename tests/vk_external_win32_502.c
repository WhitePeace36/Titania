#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "vk_common.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *kmt_fn)(void *);
typedef NTSTATUS (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);

#define ST_SUCCESS        ((NTSTATUS)0x00000000)
#define ST_NOT_SUPPORTED  ((NTSTATUS)0xC00000BB)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000D)

typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID;
typedef struct { UINT hAdapter; KMT_LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct {
    UINT hAllocation;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT64 GpuVirtualAddress;
    ULONG_PTR Reserved[6];
} KMT_OPENALLOCATIONINFO2;
typedef struct {
    UINT hDevice;
    UINT hGlobalShare;
    UINT NumAllocations;
    KMT_OPENALLOCATIONINFO2 *pOpenAllocationInfo2;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    void *pResourcePrivateDriverData;
    UINT ResourcePrivateDriverDataSize;
    void *pTotalPrivateDriverDataBuffer;
    UINT TotalPrivateDriverDataBufferSize;
    UINT hResource;
} KMT_OPENRESOURCE;
typedef struct {
    UINT hDevice;
    HANDLE hNtHandle;
    UINT NumAllocations;
    KMT_OPENALLOCATIONINFO2 *pOpenAllocationInfo2;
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
} KMT_OPENRESOURCEFROMNTHANDLE;
typedef struct {
    UINT hDevice;
    UINT hGlobalShare;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
} KMT_QUERYRESOURCEINFO;
typedef struct {
    UINT hDevice;
    HANDLE hNtHandle;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
} KMT_QUERYRESOURCEINFOFROMNTHANDLE;
typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
    UINT Flags;
} KMT_DESTROYALLOCATION2;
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
} KMT_OPENSYNCOBJECTFROMNTHANDLE2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC;

static uint32_t pick_mem_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t bits, VkMemoryPropertyFlags want)
{
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++)
        if ((bits & (1u << i)) && (mp->memoryTypes[i].propertyFlags & want) == want) return i;
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++)
        if (bits & (1u << i)) return i;
    return UINT32_MAX;
}

int main(void)
{
    if (!vk_init()) {
        printf("VK_EXTERNAL_WIN32_502 OK (skipped: no vulkan-1.dll)\n");
        return 0;
    }

    LOAD(NULL, vkCreateInstance);
    CHECK(vkCreateInstance != NULL);
    if (!vkCreateInstance) return 1;

    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vk_ext_win32_502", 1, "test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    VkResult r = vkCreateInstance(&ici, NULL, &inst);
    if (r != VK_SUCCESS) {
        /* Try Vulkan 1.0 instance if loader/ICD is 1.0 only */
        app.apiVersion = VK_API_VERSION_1_0;
        r = vkCreateInstance(&ici, NULL, &inst);
    }
    if (r != VK_SUCCESS || !inst) {
        printf("VK_EXTERNAL_WIN32_502 OK (skipped: vkCreateInstance=%d)\n", (int)r);
        return 0;
    }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    LOAD(inst, vkGetPhysicalDeviceProperties);
    LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceImageFormatProperties2);
    LOAD(inst, vkGetPhysicalDeviceExternalBufferProperties);
    LOAD(inst, vkGetPhysicalDeviceExternalSemaphoreProperties);
    LOAD(inst, vkGetPhysicalDeviceExternalFenceProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkGetDeviceQueue);
    LOAD(inst, vkQueueSubmit);
    LOAD(inst, vkQueueWaitIdle);
    LOAD(inst, vkCreateImage);
    LOAD(inst, vkDestroyImage);
    LOAD(inst, vkGetImageMemoryRequirements);
    LOAD(inst, vkBindImageMemory);
    LOAD(inst, vkCreateBuffer);
    LOAD(inst, vkDestroyBuffer);
    LOAD(inst, vkGetBufferMemoryRequirements);
    LOAD(inst, vkBindBufferMemory);
    LOAD(inst, vkAllocateMemory);
    LOAD(inst, vkFreeMemory);
    LOAD(inst, vkCreateSemaphore);
    LOAD(inst, vkDestroySemaphore);
    LOAD(inst, vkCreateFence);
    LOAD(inst, vkDestroyFence);
    LOAD(inst, vkWaitForFences);

    uint32_t npd = 0;
    r = vkEnumeratePhysicalDevices(inst, &npd, NULL);
    if (r != VK_SUCCESS || npd == 0) {
        printf("VK_EXTERNAL_WIN32_502 OK (skipped: no physical devices)\n");
        vkDestroyInstance(inst, NULL);
        return 0;
    }
    VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(npd, sizeof *pds);
    CHECK(vkEnumeratePhysicalDevices(inst, &npd, pds) == VK_SUCCESS);

    /* Pick a physical device that advertises VK_KHR_external_memory_win32 (prefer hardware GPU if available) */
    VkPhysicalDevice chosen = VK_NULL_HANDLE;
    int chosen_has_sem = 0, chosen_has_fence = 0;
    for (uint32_t i = 0; i < npd; i++) {
        uint32_t ne = 0;
        CHECK(vkEnumerateDeviceExtensionProperties(pds[i], NULL, &ne, NULL) == VK_SUCCESS);
        VkExtensionProperties *exts = (VkExtensionProperties *)calloc(ne + 1, sizeof *exts);
        /* Partial query must return VK_INCOMPLETE when ne > 1 */
        if (ne > 1) {
            uint32_t one = 1;
            CHECK(vkEnumerateDeviceExtensionProperties(pds[i], NULL, &one, exts) == VK_INCOMPLETE && one == 1);
        }
        uint32_t got = ne;
        CHECK(vkEnumerateDeviceExtensionProperties(pds[i], NULL, &got, exts) == VK_SUCCESS && got == ne);

        int has_mem = 0, has_sem = 0, has_fence = 0, leaked_fd = 0;
        for (uint32_t k = 0; k < got; k++) {
            if (!strcmp(exts[k].extensionName, VK_KHR_EXTERNAL_MEMORY_WIN32_EXTENSION_NAME)) {
                has_mem++;
                CHECK(exts[k].specVersion == 1);
            }
            if (!strcmp(exts[k].extensionName, VK_KHR_EXTERNAL_SEMAPHORE_WIN32_EXTENSION_NAME)) {
                has_sem++;
                CHECK(exts[k].specVersion == 1);
            }
            if (!strcmp(exts[k].extensionName, VK_KHR_EXTERNAL_FENCE_WIN32_EXTENSION_NAME)) {
                has_fence++;
                CHECK(exts[k].specVersion == 1);
            }
            if (!strcmp(exts[k].extensionName, "VK_KHR_external_memory_fd") ||
                !strcmp(exts[k].extensionName, "VK_KHR_external_semaphore_fd") ||
                !strcmp(exts[k].extensionName, "VK_KHR_external_fence_fd") ||
                !strcmp(exts[k].extensionName, "VK_EXT_external_memory_dma_buf")) {
                leaked_fd++;
            }
        }
        CHECK(has_mem <= 1 && has_sem <= 1 && has_fence <= 1);
        CHECK(leaked_fd == 0);
        free(exts);

        VkPhysicalDeviceProperties pdp = { 0 };
        vkGetPhysicalDeviceProperties(pds[i], &pdp);
        printf("GPU[%u]: %s (api=%u.%u) ext_win32 mem=%d sem=%d fence=%d\n",
               i, pdp.deviceName, VK_VERSION_MAJOR(pdp.apiVersion), VK_VERSION_MINOR(pdp.apiVersion),
               has_mem, has_sem, has_fence);
        if (has_mem && (!chosen || pdp.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU || pdp.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU)) {
            chosen = pds[i];
            chosen_has_sem = has_sem;
            chosen_has_fence = has_fence;
        }
    }
    free(pds);

    if (!chosen) {
        printf("VK_EXTERNAL_WIN32_502 OK (skipped: host ICD lacks VK_KHR_external_memory_fd)\n");
        vkDestroyInstance(inst, NULL);
        return fails;
    }

    const VkExternalMemoryHandleTypeFlags linux_mem_bits =
        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT | VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
    const VkExternalSemaphoreHandleTypeFlags linux_sem_bits =
        VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT | VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT;
    const VkExternalFenceHandleTypeFlags linux_fence_bits =
        VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT | VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT;

    /* 1. Physical-device external handle-type queries */
    if (vkGetPhysicalDeviceExternalBufferProperties) {
        VkPhysicalDeviceExternalBufferInfo bi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_BUFFER_INFO, NULL, 0,
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkExternalBufferProperties bp = { VK_STRUCTURE_TYPE_EXTERNAL_BUFFER_PROPERTIES, NULL };
        vkGetPhysicalDeviceExternalBufferProperties(chosen, &bi, &bp);
        CHECK((bp.externalMemoryProperties.compatibleHandleTypes & linux_mem_bits) == 0);
        CHECK((bp.externalMemoryProperties.exportFromImportedHandleTypes & linux_mem_bits) == 0);
        CHECK((bp.externalMemoryProperties.compatibleHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT) != 0);
        CHECK((bp.externalMemoryProperties.compatibleHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT) != 0);
        CHECK((bp.externalMemoryProperties.compatibleHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT) != 0);

        /* Linux OPAQUE_FD_BIT must not be reported as supported */
        bi.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
        memset(&bp.externalMemoryProperties, 0xCC, sizeof bp.externalMemoryProperties);
        vkGetPhysicalDeviceExternalBufferProperties(chosen, &bi, &bp);
        CHECK(bp.externalMemoryProperties.externalMemoryFeatures == 0);
        CHECK(bp.externalMemoryProperties.compatibleHandleTypes == 0);
    }

    if (vkGetPhysicalDeviceImageFormatProperties2) {
        VkPhysicalDeviceExternalImageFormatInfo eifi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkPhysicalDeviceImageFormatInfo2 ifi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2, &eifi,
            VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
            VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT, 0
        };
        VkExternalImageFormatProperties eifp = { VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES, NULL };
        VkImageFormatProperties2 ifp = { VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2, &eifp };
        CHECK(vkGetPhysicalDeviceImageFormatProperties2(chosen, &ifi, &ifp) == VK_SUCCESS);
        CHECK((eifp.externalMemoryProperties.compatibleHandleTypes & linux_mem_bits) == 0);
        CHECK((eifp.externalMemoryProperties.exportFromImportedHandleTypes & linux_mem_bits) == 0);
        CHECK(eifp.externalMemoryProperties.compatibleHandleTypes == VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT);
        CHECK(eifi.handleType == VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT); /* caller struct untouched */

        eifi.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_BIT;
        memset(&eifp.externalMemoryProperties, 0, sizeof eifp.externalMemoryProperties);
        CHECK(vkGetPhysicalDeviceImageFormatProperties2(chosen, &ifi, &ifp) == VK_SUCCESS);
        CHECK(eifp.externalMemoryProperties.compatibleHandleTypes == VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_BIT);

        eifi.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
        memset(&eifp.externalMemoryProperties, 0, sizeof eifp.externalMemoryProperties);
        CHECK(vkGetPhysicalDeviceImageFormatProperties2(chosen, &ifi, &ifp) == VK_ERROR_FORMAT_NOT_SUPPORTED);
        CHECK(eifp.externalMemoryProperties.externalMemoryFeatures == 0);
    }

    int can_sem_opaque = 0, can_fence_opaque = 0;
    if (vkGetPhysicalDeviceExternalSemaphoreProperties && chosen_has_sem) {
        VkPhysicalDeviceExternalSemaphoreInfo si = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_SEMAPHORE_INFO, NULL,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkExternalSemaphoreProperties sp = { VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES, NULL };
        vkGetPhysicalDeviceExternalSemaphoreProperties(chosen, &si, &sp);
        CHECK((sp.compatibleHandleTypes & linux_sem_bits) == 0);
        CHECK((sp.exportFromImportedHandleTypes & linux_sem_bits) == 0);
        if ((sp.externalSemaphoreFeatures & (VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT)) ==
            (VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT)) {
            can_sem_opaque = 1;
            CHECK(sp.compatibleHandleTypes == VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT);
            si.handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT;
            memset(&sp, 0, sizeof sp);
            sp.sType = VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES;
            vkGetPhysicalDeviceExternalSemaphoreProperties(chosen, &si, &sp);
            CHECK(sp.compatibleHandleTypes == VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT);
        }

        si.handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT;
        vkGetPhysicalDeviceExternalSemaphoreProperties(chosen, &si, &sp);
        CHECK(sp.externalSemaphoreFeatures == 0 && sp.compatibleHandleTypes == 0);
    }

    if (vkGetPhysicalDeviceExternalFenceProperties && chosen_has_fence) {
        VkPhysicalDeviceExternalFenceInfo fi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_FENCE_INFO, NULL,
            VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkExternalFenceProperties fp = { VK_STRUCTURE_TYPE_EXTERNAL_FENCE_PROPERTIES, NULL };
        vkGetPhysicalDeviceExternalFenceProperties(chosen, &fi, &fp);
        CHECK((fp.compatibleHandleTypes & linux_fence_bits) == 0);
        CHECK((fp.exportFromImportedHandleTypes & linux_fence_bits) == 0);
        if ((fp.externalFenceFeatures & (VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT)) ==
            (VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT)) {
            can_fence_opaque = 1;
            CHECK((fp.compatibleHandleTypes & VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT) != 0);
            CHECK((fp.compatibleHandleTypes & VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT) != 0);
        }

        fi.handleType = VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT;
        vkGetPhysicalDeviceExternalFenceProperties(chosen, &fi, &fp);
        CHECK(fp.externalFenceFeatures == 0 && fp.compatibleHandleTypes == 0);
    }
    printf("opaque support: sem=%d fence=%d\n", can_sem_opaque, can_fence_opaque);

    /* 2. Queue family & device creation */
    uint32_t nqf = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(chosen, &nqf, NULL);
    CHECK(nqf > 0);
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };

    /* Device without external extensions: vkGetDeviceProcAddr must return NULL for Win32 external cmds */
    {
        VkDeviceCreateInfo dci0 = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
        VkDevice dev0 = VK_NULL_HANDLE;
        CHECK(vkCreateDevice(chosen, &dci0, NULL, &dev0) == VK_SUCCESS);
        if (dev0) {
            CHECK(vkGetDeviceProcAddr(dev0, "vkGetMemoryWin32HandleKHR") == NULL);
            CHECK(vkGetDeviceProcAddr(dev0, "vkGetMemoryWin32HandlePropertiesKHR") == NULL);
            CHECK(vkGetDeviceProcAddr(dev0, "vkGetSemaphoreWin32HandleKHR") == NULL);
            CHECK(vkGetDeviceProcAddr(dev0, "vkImportSemaphoreWin32HandleKHR") == NULL);
            CHECK(vkGetDeviceProcAddr(dev0, "vkGetFenceWin32HandleKHR") == NULL);
            CHECK(vkGetDeviceProcAddr(dev0, "vkImportFenceWin32HandleKHR") == NULL);
            vkDestroyDevice(dev0, NULL);
        }
    }

    const char *dexts[4];
    uint32_t ndexts = 0;
    dexts[ndexts++] = VK_KHR_EXTERNAL_MEMORY_WIN32_EXTENSION_NAME;
    if (chosen_has_sem) dexts[ndexts++] = VK_KHR_EXTERNAL_SEMAPHORE_WIN32_EXTENSION_NAME;
    if (chosen_has_fence) dexts[ndexts++] = VK_KHR_EXTERNAL_FENCE_WIN32_EXTENSION_NAME;

    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, ndexts, dexts, NULL };
    VkDevice dev1 = VK_NULL_HANDLE, dev2 = VK_NULL_HANDLE;
    CHECK(vkCreateDevice(chosen, &dci, NULL, &dev1) == VK_SUCCESS);
    CHECK(vkCreateDevice(chosen, &dci, NULL, &dev2) == VK_SUCCESS);
    if (!dev1 || !dev2) {
        if (dev1) vkDestroyDevice(dev1, NULL);
        if (dev2) vkDestroyDevice(dev2, NULL);
        vkDestroyInstance(inst, NULL);
        return 1;
    }

    /* Instance proc addr & device proc addr checks */
    PFN_vkGetMemoryWin32HandleKHR pGetMemH = (PFN_vkGetMemoryWin32HandleKHR)vkGetDeviceProcAddr(dev1, "vkGetMemoryWin32HandleKHR");
    PFN_vkGetMemoryWin32HandlePropertiesKHR pGetMemProps = (PFN_vkGetMemoryWin32HandlePropertiesKHR)vkGetDeviceProcAddr(dev1, "vkGetMemoryWin32HandlePropertiesKHR");
    CHECK(pGetMemH != NULL && pGetMemProps != NULL);
    CHECK(gipa(inst, "vkGetMemoryWin32HandleKHR") != NULL);
    CHECK(gipa(inst, "vkGetMemoryWin32HandlePropertiesKHR") != NULL);
    CHECK(vkGetDeviceProcAddr(dev1, "vkGetMemoryFdKHR") == NULL);
    CHECK(vkGetDeviceProcAddr(dev1, "vkGetSemaphoreFdKHR") == NULL);
    CHECK(vkGetDeviceProcAddr(dev1, "vkGetFenceFdKHR") == NULL);

    PFN_vkGetSemaphoreWin32HandleKHR pGetSemH = (PFN_vkGetSemaphoreWin32HandleKHR)vkGetDeviceProcAddr(dev1, "vkGetSemaphoreWin32HandleKHR");
    PFN_vkImportSemaphoreWin32HandleKHR pImpSemH = (PFN_vkImportSemaphoreWin32HandleKHR)vkGetDeviceProcAddr(dev1, "vkImportSemaphoreWin32HandleKHR");
    if (chosen_has_sem) {
        CHECK(pGetSemH != NULL && pImpSemH != NULL);
        CHECK(gipa(inst, "vkGetSemaphoreWin32HandleKHR") != NULL);
        CHECK(gipa(inst, "vkImportSemaphoreWin32HandleKHR") != NULL);
    }

    PFN_vkGetFenceWin32HandleKHR pGetFenceH = (PFN_vkGetFenceWin32HandleKHR)vkGetDeviceProcAddr(dev1, "vkGetFenceWin32HandleKHR");
    PFN_vkImportFenceWin32HandleKHR pImpFenceH = (PFN_vkImportFenceWin32HandleKHR)vkGetDeviceProcAddr(dev1, "vkImportFenceWin32HandleKHR");
    if (chosen_has_fence) {
        CHECK(pGetFenceH != NULL && pImpFenceH != NULL);
        CHECK(gipa(inst, "vkGetFenceWin32HandleKHR") != NULL);
        CHECK(gipa(inst, "vkImportFenceWin32HandleKHR") != NULL);
    }

    /* Load D3DKMT entry points */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL);
    kmt_fn pKmtEnum = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn pKmtCloseAd = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pKmtCreateDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pKmtDestroyDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pKmtOpenResNt = (kmt_fn)GetProcAddress(gdi, "D3DKMTOpenResourceFromNtHandle");
    kmt_fn pKmtQueryResNt = (kmt_fn)GetProcAddress(gdi, "D3DKMTQueryResourceInfoFromNtHandle");
    kmt_fn pKmtOpenRes2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTOpenResource2");
    kmt_fn pKmtQueryRes = (kmt_fn)GetProcAddress(gdi, "D3DKMTQueryResourceInfo");
    kmt_fn pKmtDestroyAlloc2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyAllocation2");
    kmt_fn pKmtEscape = (kmt_fn)GetProcAddress(gdi, "D3DKMTEscape");
    kmt_share_fn pKmtShare = (kmt_share_fn)(void *)GetProcAddress(gdi, "D3DKMTShareObjects");
    kmt_fn pKmtOpenSyncNt2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTOpenSyncObjectFromNtHandle2");
    kmt_fn pKmtDestroySync = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    CHECK(pKmtEnum && pKmtCloseAd && pKmtCreateDev && pKmtDestroyDev && pKmtOpenResNt &&
          pKmtQueryResNt && pKmtOpenRes2 && pKmtQueryRes && pKmtDestroyAlloc2 && pKmtEscape &&
          pKmtShare && pKmtOpenSyncNt2 && pKmtDestroySync);

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(pKmtEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
    UINT hAd = ea.Adapters[0].hAdapter;
    KMT_CREATEDEVICE kcd = { 0 };
    kcd.hAdapter = hAd;
    CHECK(pKmtCreateDev(&kcd) == ST_SUCCESS && kcd.hDevice != 0);
    UINT hKmtDev = kcd.hDevice;

    VkPhysicalDeviceMemoryProperties mp = { 0 };
    vkGetPhysicalDeviceMemoryProperties(chosen, &mp);

    /* 3. End-to-end VKD3D-Proton d3d12_resource_open_export_kmt flow (NT handle + D3DKMT + Escape + cross-device import) */
    {
        VkExternalMemoryImageCreateInfo emi = {
            VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkImageCreateInfo ici_img = {
            VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, &emi, 0, VK_IMAGE_TYPE_2D,
            VK_FORMAT_R8G8B8A8_UNORM, { 64, 64, 1 }, 1, 1, VK_SAMPLE_COUNT_1_BIT,
            VK_IMAGE_TILING_OPTIMAL, VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
            VK_SHARING_MODE_EXCLUSIVE, 0, NULL, VK_IMAGE_LAYOUT_UNDEFINED
        };
        VkImage img1 = VK_NULL_HANDLE, img2 = VK_NULL_HANDLE;
        CHECK(vkCreateImage(dev1, &ici_img, NULL, &img1) == VK_SUCCESS);
        CHECK(vkCreateImage(dev2, &ici_img, NULL, &img2) == VK_SUCCESS);

        VkMemoryRequirements mr = { 0 };
        vkGetImageMemoryRequirements(dev1, img1, &mr);
        uint32_t mt = pick_mem_type(&mp, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        CHECK(mt != UINT32_MAX);

        VkMemoryDedicatedAllocateInfo ded1 = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, NULL, img1, VK_NULL_HANDLE };
        VkExportMemoryWin32HandleInfoKHR ew = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR, &ded1, NULL, GENERIC_ALL, NULL
        };
        VkExportMemoryAllocateInfo exp = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ew,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkMemoryAllocateInfo mai1 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, mr.size, mt };
        VkDeviceMemory mem1 = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev1, &mai1, NULL, &mem1) == VK_SUCCESS);
        CHECK(vkBindImageMemory(dev1, img1, mem1, 0) == VK_SUCCESS);

        VkMemoryGetWin32HandleInfoKHR ghi = {
            VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem1,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        HANDLE h_nt = NULL;
        CHECK(pGetMemH(dev1, &ghi, &h_nt) == VK_SUCCESS && h_nt != NULL);

        /* VKD3D-Proton: D3DKMTOpenResourceFromNtHandle(NumAllocations=1) -> D3DKMTEscape(0x80000000) -> CloseHandle */
        KMT_OPENALLOCATIONINFO2 oai = { 0 };
        KMT_OPENRESOURCEFROMNTHANDLE ornt = { 0 };
        ornt.hDevice = hKmtDev;
        ornt.hNtHandle = h_nt;
        ornt.NumAllocations = 1;
        ornt.pOpenAllocationInfo2 = &oai;
        CHECK(pKmtOpenResNt(&ornt) == ST_SUCCESS && ornt.hResource != 0 && oai.hAllocation != 0);

        BYTE meta[0x108];
        for (size_t k = 0; k < sizeof meta; k++) meta[k] = (BYTE)((k * 37 + 11) & 0xFF);
        KMT_ESCAPE esc = { 0 };
        esc.hAdapter = hAd;
        esc.hDevice = hKmtDev;
        esc.Type = 0x80000000u;
        esc.pPrivateDriverData = meta;
        esc.PrivateDriverDataSize = sizeof meta;
        esc.hContext = ornt.hResource;
        CHECK(pKmtEscape(&esc) == ST_SUCCESS);

        /* Unsupported escape type returns STATUS_INVALID_PARAMETER on Win11 */
        KMT_ESCAPE esc_bad = esc;
        esc_bad.Type = 0x1234u;
        CHECK(pKmtEscape(&esc_bad) == ST_INVALID_PARAMETER);

        /* Query runtime metadata size back via h_nt before closing (Win11: QueryResourceInfoFromNtHandle never writes buffer) */
        BYTE qbuf[0x108];
        memset(qbuf, 0xCD, sizeof qbuf);
        KMT_QUERYRESOURCEINFOFROMNTHANDLE qr = { 0 };
        qr.hDevice = hKmtDev;
        qr.hNtHandle = h_nt;
        qr.pPrivateRuntimeData = qbuf;
        qr.PrivateRuntimeDataSize = sizeof qbuf;
        CHECK(pKmtQueryResNt(&qr) == ST_SUCCESS);
        CHECK(qr.NumAllocations == 1 && qr.PrivateRuntimeDataSize == sizeof meta);
        CHECK(qbuf[0] == 0xCD);

        /* Re-share from local hResource via D3DKMTShareObjects, then close original h_nt */
        HANDLE h_shared = NULL;
        UINT objs[1] = { ornt.hResource };
        CHECK(pKmtShare(1, objs, NULL, GENERIC_ALL, &h_shared) == ST_SUCCESS && h_shared != NULL);
        CHECK(CloseHandle(h_nt));

        /* Query size & OpenResourceFromNtHandle metadata back via h_shared after h_nt was closed */
        memset(qbuf, 0xCD, sizeof qbuf);
        qr.hNtHandle = h_shared;
        qr.PrivateRuntimeDataSize = sizeof qbuf;
        CHECK(pKmtQueryResNt(&qr) == ST_SUCCESS && qr.PrivateRuntimeDataSize == sizeof meta);
        CHECK(qbuf[0] == 0xCD);
        {
            KMT_OPENALLOCATIONINFO2 oai2 = { 0 };
            KMT_OPENRESOURCEFROMNTHANDLE or2 = { 0 };
            or2.hDevice = hKmtDev;
            or2.hNtHandle = h_shared;
            or2.NumAllocations = 1;
            or2.pOpenAllocationInfo2 = &oai2;
            or2.pPrivateRuntimeData = qbuf;
            or2.PrivateRuntimeDataSize = sizeof meta;
            CHECK(pKmtOpenResNt(&or2) == ST_SUCCESS && or2.hResource != 0);
            CHECK(memcmp(qbuf, meta, sizeof meta) == 0);
            KMT_DESTROYALLOCATION2 da2 = { hKmtDev, or2.hResource, NULL, 0, 0 };
            CHECK(pKmtDestroyAlloc2(&da2) == ST_SUCCESS);
        }

        /* Query memory properties & import h_shared into dev2 */
        VkMemoryWin32HandlePropertiesKHR hprops = { VK_STRUCTURE_TYPE_MEMORY_WIN32_HANDLE_PROPERTIES_KHR, NULL, 0 };
        CHECK(pGetMemProps(dev2, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_shared, &hprops) == VK_SUCCESS);
        CHECK(hprops.memoryTypeBits != 0);
        uint32_t mt2 = pick_mem_type(&mp, mr.memoryTypeBits & hprops.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        if (mt2 == UINT32_MAX) mt2 = pick_mem_type(&mp, hprops.memoryTypeBits, 0);
        CHECK(mt2 != UINT32_MAX);

        VkMemoryDedicatedAllocateInfo ded2 = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, NULL, img2, VK_NULL_HANDLE };
        VkImportMemoryWin32HandleInfoKHR imp = {
            VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, &ded2,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_shared, NULL
        };
        VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp, mr.size, mt2 };
        VkDeviceMemory mem2 = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev2, &mai2, NULL, &mem2) == VK_SUCCESS && mem2 != VK_NULL_HANDLE);
        if (mem2) {
            CHECK(vkBindImageMemory(dev2, img2, mem2, 0) == VK_SUCCESS);
            vkFreeMemory(dev2, mem2, NULL);
        }

        CHECK(CloseHandle(h_shared));
        KMT_DESTROYALLOCATION2 da = { hKmtDev, ornt.hResource, NULL, 0, 0 };
        CHECK(pKmtDestroyAlloc2(&da) == ST_SUCCESS);
        vkDestroyImage(dev2, img2, NULL);
        vkDestroyImage(dev1, img1, NULL);
        vkFreeMemory(dev1, mem1, NULL);
    }

    /* 4. Named NT handle export + import by name */
    {
        static const WCHAR kMemName[] = L"Global\\TitaniaVkExt502Mem";
        VkExternalMemoryBufferCreateInfo emb = {
            VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkBufferCreateInfo bci = {
            VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &emb, 0, 4096,
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_SHARING_MODE_EXCLUSIVE, 0, NULL
        };
        VkBuffer buf1 = VK_NULL_HANDLE, buf2 = VK_NULL_HANDLE;
        CHECK(vkCreateBuffer(dev1, &bci, NULL, &buf1) == VK_SUCCESS);
        CHECK(vkCreateBuffer(dev2, &bci, NULL, &buf2) == VK_SUCCESS);

        VkMemoryRequirements mr = { 0 };
        vkGetBufferMemoryRequirements(dev1, buf1, &mr);
        uint32_t mt = pick_mem_type(&mp, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
        CHECK(mt != UINT32_MAX);

        VkExportMemoryWin32HandleInfoKHR ew = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL, NULL, GENERIC_ALL, kMemName
        };
        VkExportMemoryAllocateInfo exp = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ew,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkMemoryAllocateInfo mai1 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, mr.size, mt };
        VkDeviceMemory mem1 = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev1, &mai1, NULL, &mem1) == VK_SUCCESS);
        CHECK(vkBindBufferMemory(dev1, buf1, mem1, 0) == VK_SUCCESS);

        VkMemoryGetWin32HandleInfoKHR ghi = {
            VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem1,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        HANDLE h_named = NULL;
        CHECK(pGetMemH(dev1, &ghi, &h_named) == VK_SUCCESS && h_named != NULL);

        VkImportMemoryWin32HandleInfoKHR imp = {
            VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, kMemName
        };
        VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp, mr.size, mt };
        VkDeviceMemory mem2 = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev2, &mai2, NULL, &mem2) == VK_SUCCESS && mem2 != VK_NULL_HANDLE);
        if (mem2) {
            CHECK(vkBindBufferMemory(dev2, buf2, mem2, 0) == VK_SUCCESS);
            vkFreeMemory(dev2, mem2, NULL);
        }
        CHECK(CloseHandle(h_named));
        vkDestroyBuffer(dev2, buf2, NULL);
        vkDestroyBuffer(dev1, buf1, NULL);
        vkFreeMemory(dev1, mem1, NULL);
    }

    /* 5. KMT global handle export + D3DKMTQueryResourceInfo + D3DKMTOpenResource2 + Vulkan import */
    {
        VkExternalMemoryBufferCreateInfo emb = {
            VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
        };
        VkBufferCreateInfo bci = {
            VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &emb, 0, 4096,
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_SHARING_MODE_EXCLUSIVE, 0, NULL
        };
        VkBuffer buf1 = VK_NULL_HANDLE, buf2 = VK_NULL_HANDLE;
        CHECK(vkCreateBuffer(dev1, &bci, NULL, &buf1) == VK_SUCCESS);
        CHECK(vkCreateBuffer(dev2, &bci, NULL, &buf2) == VK_SUCCESS);

        VkMemoryRequirements mr = { 0 };
        vkGetBufferMemoryRequirements(dev1, buf1, &mr);
        uint32_t mt = pick_mem_type(&mp, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
        CHECK(mt != UINT32_MAX);

        VkExportMemoryAllocateInfo exp = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
        };
        VkMemoryAllocateInfo mai1 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, mr.size, mt };
        VkDeviceMemory mem1 = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev1, &mai1, NULL, &mem1) == VK_SUCCESS);
        CHECK(vkBindBufferMemory(dev1, buf1, mem1, 0) == VK_SUCCESS);

        VkMemoryGetWin32HandleInfoKHR ghi = {
            VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem1,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
        };
        HANDLE h_kmt = NULL, h_kmt2 = NULL;
        CHECK(pGetMemH(dev1, &ghi, &h_kmt) == VK_SUCCESS && h_kmt != NULL);
        CHECK(pGetMemH(dev1, &ghi, &h_kmt2) == VK_SUCCESS && h_kmt2 == h_kmt);

        KMT_QUERYRESOURCEINFO qri = { 0 };
        qri.hDevice = hKmtDev;
        qri.hGlobalShare = (UINT)(uintptr_t)h_kmt;
        CHECK(pKmtQueryRes(&qri) == ST_SUCCESS && qri.NumAllocations == 1);

        KMT_OPENALLOCATIONINFO2 oai = { 0 };
        KMT_OPENRESOURCE ore = { 0 };
        ore.hDevice = hKmtDev;
        ore.hGlobalShare = (UINT)(uintptr_t)h_kmt;
        ore.NumAllocations = 1;
        ore.pOpenAllocationInfo2 = &oai;
        CHECK(pKmtOpenRes2(&ore) == ST_SUCCESS && ore.hResource != 0 && oai.hAllocation != 0);

        VkMemoryWin32HandlePropertiesKHR hprops = { VK_STRUCTURE_TYPE_MEMORY_WIN32_HANDLE_PROPERTIES_KHR, NULL, 0 };
        CHECK(pGetMemProps(dev2, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, h_kmt, &hprops) == VK_SUCCESS);
        CHECK(hprops.memoryTypeBits != 0);

        /* Multi-bit handleType masks must be rejected */
        VkMemoryGetWin32HandleInfoKHR ghi_bad = ghi;
        ghi_bad.handleType = (VkExternalMemoryHandleTypeFlagBits)(VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT);
        HANDLE h_bad = NULL;
        CHECK(pGetMemH(dev1, &ghi_bad, &h_bad) == VK_ERROR_INVALID_EXTERNAL_HANDLE);
        CHECK(pGetMemProps(dev2, ghi_bad.handleType, h_kmt, &hprops) == VK_ERROR_INVALID_EXTERNAL_HANDLE);
#ifdef _WIN64
        /* Non-zero upper 32 bits on a KMT handle must not truncate to a valid KMT handle */
        HANDLE h_hi = (HANDLE)((uintptr_t)h_kmt | ((uintptr_t)0x1234u << 32));
        CHECK(pGetMemProps(dev2, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, h_hi, &hprops) == VK_ERROR_INVALID_EXTERNAL_HANDLE);
#endif

        VkImportMemoryWin32HandleInfoKHR imp = {
            VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, h_kmt, NULL
        };
        VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp, mr.size, mt };
        VkDeviceMemory mem2 = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev2, &mai2, NULL, &mem2) == VK_SUCCESS && mem2 != VK_NULL_HANDLE);
        if (mem2) {
            CHECK(vkBindBufferMemory(dev2, buf2, mem2, 0) == VK_SUCCESS);
            vkFreeMemory(dev2, mem2, NULL);
        }

        KMT_DESTROYALLOCATION2 da = { hKmtDev, ore.hResource, NULL, 0, 0 };
        CHECK(pKmtDestroyAlloc2(&da) == ST_SUCCESS);
        vkDestroyBuffer(dev2, buf2, NULL);
        vkDestroyBuffer(dev1, buf1, NULL);
        vkFreeMemory(dev1, mem1, NULL);
    }

    /* 6. External semaphore (NT + D3DKMT + KMT) */
    if (chosen_has_sem && can_sem_opaque && pGetSemH && pImpSemH) {
        VkExportSemaphoreCreateInfo es = {
            VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
        };
        VkSemaphoreCreateInfo sci_exp = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &es, 0 };
        VkSemaphoreCreateInfo sci_plain = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
        VkSemaphore sem1 = VK_NULL_HANDLE, sem2_nt = VK_NULL_HANDLE, sem2_kmt = VK_NULL_HANDLE;
        CHECK(vkCreateSemaphore(dev1, &sci_exp, NULL, &sem1) == VK_SUCCESS && sem1 != VK_NULL_HANDLE);
        CHECK(vkCreateSemaphore(dev2, &sci_plain, NULL, &sem2_nt) == VK_SUCCESS && sem2_nt != VK_NULL_HANDLE);
        CHECK(vkCreateSemaphore(dev2, &sci_plain, NULL, &sem2_kmt) == VK_SUCCESS && sem2_kmt != VK_NULL_HANDLE);

        if (sem1 && sem2_nt && sem2_kmt) {
            VkSemaphoreGetWin32HandleInfoKHR sgi_nt = {
                VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem1,
                VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            HANDLE h_sem_nt = NULL;
            CHECK(pGetSemH(dev1, &sgi_nt, &h_sem_nt) == VK_SUCCESS && h_sem_nt != NULL);

            if (h_sem_nt) {
                /* D3DKMTOpenSyncObjectFromNtHandle2 must also accept the exported semaphore NT handle */
                KMT_OPENSYNCOBJECTFROMNTHANDLE2 os2 = { 0 };
                os2.hNtHandle = h_sem_nt;
                os2.hDevice = hKmtDev;
                CHECK(pKmtOpenSyncNt2(&os2) == ST_SUCCESS && os2.hSyncObject != 0);
                if (os2.hSyncObject) {
                    KMT_DESTROYSYNC ds = { os2.hSyncObject };
                    CHECK(pKmtDestroySync(&ds) == ST_SUCCESS);
                }

                VkImportSemaphoreWin32HandleInfoKHR isi_nt = {
                    VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, sem2_nt, 0,
                    VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_sem_nt, NULL
                };
                CHECK(pImpSemH(dev2, &isi_nt) == VK_SUCCESS);
                CHECK(CloseHandle(h_sem_nt));
            }

            VkSemaphoreGetWin32HandleInfoKHR sgi_kmt = {
                VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem1,
                VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
            };
            HANDLE h_sem_kmt = NULL;
            CHECK(pGetSemH(dev1, &sgi_kmt, &h_sem_kmt) == VK_SUCCESS && h_sem_kmt != NULL);

            if (h_sem_kmt) {
                VkImportSemaphoreWin32HandleInfoKHR isi_kmt = {
                    VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, sem2_kmt, 0,
                    VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, h_sem_kmt, NULL
                };
                CHECK(pImpSemH(dev2, &isi_kmt) == VK_SUCCESS);
            }

            /* Invalid handle must fail cleanly */
            VkImportSemaphoreWin32HandleInfoKHR isi_bad = {
                VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, sem2_nt, 0,
                VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, (HANDLE)(uintptr_t)0xDEADBEEFu, NULL
            };
            CHECK(pImpSemH(dev2, &isi_bad) == VK_ERROR_INVALID_EXTERNAL_HANDLE);
        }

        if (sem2_kmt) vkDestroySemaphore(dev2, sem2_kmt, NULL);
        if (sem2_nt) vkDestroySemaphore(dev2, sem2_nt, NULL);
        if (sem1) vkDestroySemaphore(dev1, sem1, NULL);
    }

    /* 7. External fence (NT + KMT + cross-device signal/wait) */
    if (chosen_has_fence && can_fence_opaque && pGetFenceH && pImpFenceH) {
        VkExportFenceCreateInfo ef = {
            VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, NULL,
            VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT | VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
        };
        VkFenceCreateInfo fci_exp = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &ef, 0 };
        VkFenceCreateInfo fci_plain = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        VkFence fence1 = VK_NULL_HANDLE, fence2_nt = VK_NULL_HANDLE, fence2_kmt = VK_NULL_HANDLE;
        CHECK(vkCreateFence(dev1, &fci_exp, NULL, &fence1) == VK_SUCCESS && fence1 != VK_NULL_HANDLE);
        CHECK(vkCreateFence(dev2, &fci_plain, NULL, &fence2_nt) == VK_SUCCESS && fence2_nt != VK_NULL_HANDLE);
        CHECK(vkCreateFence(dev2, &fci_plain, NULL, &fence2_kmt) == VK_SUCCESS && fence2_kmt != VK_NULL_HANDLE);

        if (fence1 && fence2_nt && fence2_kmt) {
            VkFenceGetWin32HandleInfoKHR fgi_nt = {
                VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, fence1,
                VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            HANDLE h_fence_nt = NULL;
            CHECK(pGetFenceH(dev1, &fgi_nt, &h_fence_nt) == VK_SUCCESS && h_fence_nt != NULL);

            if (h_fence_nt) {
                VkImportFenceWin32HandleInfoKHR ifi_nt = {
                    VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, fence2_nt, 0,
                    VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_fence_nt, NULL
                };
                CHECK(pImpFenceH(dev2, &ifi_nt) == VK_SUCCESS);
                CHECK(CloseHandle(h_fence_nt));

                /* Signal fence1 on dev1's queue and wait on imported fence2_nt on dev2 */
                VkQueue q1 = VK_NULL_HANDLE;
                vkGetDeviceQueue(dev1, 0, 0, &q1);
                CHECK(vkQueueSubmit(q1, 0, NULL, fence1) == VK_SUCCESS);
                CHECK(vkWaitForFences(dev2, 1, &fence2_nt, VK_TRUE, 5000000000ull) == VK_SUCCESS);
            }

            VkFenceGetWin32HandleInfoKHR fgi_kmt = {
                VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, fence1,
                VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
            };
            HANDLE h_fence_kmt = NULL;
            CHECK(pGetFenceH(dev1, &fgi_kmt, &h_fence_kmt) == VK_SUCCESS && h_fence_kmt != NULL);

            if (h_fence_kmt) {
                VkImportFenceWin32HandleInfoKHR ifi_kmt = {
                    VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, fence2_kmt, 0,
                    VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, h_fence_kmt, NULL
                };
                CHECK(pImpFenceH(dev2, &ifi_kmt) == VK_SUCCESS);
            }

            VkImportFenceWin32HandleInfoKHR ifi_bad = {
                VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, fence2_nt, 0,
                VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT, (HANDLE)(uintptr_t)0xDEADBEEFu, NULL
            };
            CHECK(pImpFenceH(dev2, &ifi_bad) == VK_ERROR_INVALID_EXTERNAL_HANDLE);
        }

        if (fence2_kmt) vkDestroyFence(dev2, fence2_kmt, NULL);
        if (fence2_nt) vkDestroyFence(dev2, fence2_nt, NULL);
        if (fence1) vkDestroyFence(dev1, fence1, NULL);
    }

    CHECK(pKmtDestroyDev(&hKmtDev) == ST_SUCCESS);
    CHECK(pKmtCloseAd(&hAd) == ST_SUCCESS);
    vkDestroyDevice(dev2, NULL);
    vkDestroyDevice(dev1, NULL);
    vkDestroyInstance(inst, NULL);

    printf("%s (%d failures)\n", fails ? "VK_EXTERNAL_WIN32_502 FAIL" : "VK_EXTERNAL_WIN32_502 OK", fails);
    return fails ? 1 : 0;
}
