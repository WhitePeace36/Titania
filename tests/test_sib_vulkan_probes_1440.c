/* W1 Vulkan probe, pNext cycle, OOM, and cap-removal sibling regression test. */
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <vulkan/vulkan.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " __VA_ARGS__, __FILE__, __LINE__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

typedef struct {
    VkStructureType sType;
    const void *pNext;
    uint32_t waitSemaphoreValuesCount;
    const uint64_t *pWaitSemaphoreValues;
    uint32_t signalSemaphoreValuesCount;
    const uint64_t *pSignalSemaphoreValues;
} D3D12FenceSubmitInfoKHR_T;

typedef struct {
    VkStructureType sType;
    void *pNext;
    uint32_t memoryTypeBits;
} MemWin32HandlePropsKHR_T;

typedef struct {
    VkStructureType sType;
    const void *pNext;
    VkSemaphore semaphore;
    VkSemaphoreImportFlags flags;
    VkExternalSemaphoreHandleTypeFlagBits handleType;
    HANDLE handle;
    LPCWSTR name;
} ImpSemWin32InfoKHR_T;

typedef struct {
    VkStructureType sType;
    const void *pNext;
    VkFence fence;
    VkFenceImportFlags flags;
    VkExternalFenceHandleTypeFlagBits handleType;
    HANDLE handle;
    LPCWSTR name;
} ImpFenceWin32InfoKHR_T;

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcA(h, m, w, l);
}

int main(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) {
        printf("TEST_SIB_VULKAN_PROBES_1440 SKIP (no vulkan-1.dll)\n");
        return 0;
    }

    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr missing");
    if (!gipa) return 1;

    const void *bad_ptr = (const void *)(uintptr_t)0x100;
    void *bad_wptr = (void *)(uintptr_t)0x100;

    /* 1. vkGetInstanceProcAddr unreadable name */
    CHECK(gipa(VK_NULL_HANDLE, (const char *)bad_ptr) == NULL, "gipa(bad name) should return NULL");

    /* 2. Instance-level enumeration probes */
    PFN_vkEnumerateInstanceVersion eiv = (PFN_vkEnumerateInstanceVersion)gipa(VK_NULL_HANDLE, "vkEnumerateInstanceVersion");
    PFN_vkEnumerateInstanceLayerProperties eilp = (PFN_vkEnumerateInstanceLayerProperties)gipa(VK_NULL_HANDLE, "vkEnumerateInstanceLayerProperties");
    PFN_vkEnumerateInstanceExtensionProperties eiep = (PFN_vkEnumerateInstanceExtensionProperties)gipa(VK_NULL_HANDLE, "vkEnumerateInstanceExtensionProperties");
    PFN_vkCreateInstance ci_fn = (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    CHECK(ci_fn != NULL, "vkCreateInstance missing");
    if (!ci_fn) return 1;

    if (eiv) {
        CHECK(eiv(NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "eiv(NULL)");
        CHECK(eiv((uint32_t *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "eiv(bad)");
    }
    if (eilp) {
        CHECK(eilp((uint32_t *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "eilp(bad count)");
    }
    if (eiep) {
        CHECK(eiep(NULL, NULL, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "eiep(NULL count)");
        CHECK(eiep(NULL, (uint32_t *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "eiep(bad count)");
        uint32_t cnt = 4;
        CHECK(eiep(NULL, &cnt, (VkExtensionProperties *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "eiep(bad out)");
        cnt = 0xFFFFFFFFu;
        CHECK(eiep(NULL, &cnt, (VkExtensionProperties *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "eiep(huge bad out)");
    }

    /* 3. vkCreateInstance probes + pNext cycle */
    {
        VkInstance dummy = VK_NULL_HANDLE;
        CHECK(ci_fn((const VkInstanceCreateInfo *)bad_ptr, NULL, &dummy) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateInstance(bad ci)");

        VkInstanceCreateInfo ici;
        memset(&ici, 0, sizeof ici);
        ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        CHECK(ci_fn(&ici, NULL, (VkInstance *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateInstance(bad out)");

        ici.enabledExtensionCount = 1;
        ici.ppEnabledExtensionNames = NULL;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_INITIALIZATION_FAILED, "CreateInstance(NULL exts)");
        ici.ppEnabledExtensionNames = (const char *const *)bad_ptr;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_INITIALIZATION_FAILED, "CreateInstance(bad exts ptr)");
        ici.enabledExtensionCount = 0xFFFFFFFFu;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_INITIALIZATION_FAILED, "CreateInstance(overflow exts)");

        const char *bad_str_arr[1] = { (const char *)bad_ptr };
        ici.enabledExtensionCount = 1;
        ici.ppEnabledExtensionNames = bad_str_arr;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_INITIALIZATION_FAILED, "CreateInstance(bad ext string)");

        memset(&ici, 0, sizeof ici);
        ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        ici.pApplicationInfo = (const VkApplicationInfo *)bad_ptr;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateInstance(bad pApplicationInfo)");

        VkApplicationInfo bad_app;
        memset(&bad_app, 0, sizeof bad_app);
        bad_app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        bad_app.pEngineName = (const char *)bad_ptr;
        ici.pApplicationInfo = &bad_app;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_INITIALIZATION_FAILED, "CreateInstance(bad pEngineName)");

        memset(&bad_app, 0, sizeof bad_app);
        bad_app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        bad_app.pNext = bad_ptr;
        ici.pApplicationInfo = &bad_app;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateInstance(bad pApplicationInfo->pNext)");

#ifdef _WIN64
        VkBaseInStructure app_cyc;
        app_cyc.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        app_cyc.pNext = &app_cyc;
        bad_app.pNext = &app_cyc;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateInstance(cyclic pApplicationInfo->pNext)");
#endif

        memset(&ici, 0, sizeof ici);
        ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        ici.pNext = bad_ptr;
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateInstance(bad pNext)");

        VkBaseInStructure cyc;
        cyc.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        cyc.pNext = &cyc;
        ici.pNext = &cyc;
#ifdef _WIN64
        CHECK(ci_fn(&ici, NULL, &dummy) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateInstance(cyclic pNext)");
#else
        /* i386 vulkan32.h:259 vk32_chain_in truncates cycles at 1024 without a->oom; verify no hang/crash */
        { VkInstance ci_tmp = VK_NULL_HANDLE; if (ci_fn(&ici, NULL, &ci_tmp) == VK_SUCCESS && ci_tmp) { PFN_vkDestroyInstance di0 = (PFN_vkDestroyInstance)gipa(ci_tmp, "vkDestroyInstance"); if (di0) di0(ci_tmp, NULL); } }
#endif
    }

    /* Create real instance */
    uint32_t ie_cnt = 0;
    int has_surface = 0, has_win32_surface = 0;
    if (eiep && eiep(NULL, &ie_cnt, NULL) == VK_SUCCESS && ie_cnt > 0) {
        VkExtensionProperties *ies = (VkExtensionProperties *)HeapAlloc(GetProcessHeap(), 0, ie_cnt * sizeof(*ies));
        if (ies && eiep(NULL, &ie_cnt, ies) >= 0) {
            for (uint32_t i = 0; i < ie_cnt; i++) {
                if (!strcmp(ies[i].extensionName, "VK_KHR_surface")) has_surface = 1;
                if (!strcmp(ies[i].extensionName, "VK_KHR_win32_surface")) has_win32_surface = 1;
            }
        }
        if (ies) HeapFree(GetProcessHeap(), 0, ies);
    }

    const char *inst_exts[2];
    uint32_t inst_ext_n = 0;
    if (has_surface && has_win32_surface) {
        inst_exts[inst_ext_n++] = "VK_KHR_surface";
        inst_exts[inst_ext_n++] = "VK_KHR_win32_surface";
    }
    VkApplicationInfo app;
    memset(&app, 0, sizeof app);
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "test_sib_vulkan_probes_1440";
    app.apiVersion = VK_API_VERSION_1_3;
    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof ici);
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    ici.enabledExtensionCount = inst_ext_n;
    ici.ppEnabledExtensionNames = inst_ext_n ? inst_exts : NULL;

    VkInstance inst = VK_NULL_HANDLE;
    VkResult ir = ci_fn(&ici, NULL, &inst);
    if (ir != VK_SUCCESS) {
        app.apiVersion = VK_API_VERSION_1_1;
        ir = ci_fn(&ici, NULL, &inst);
    }
    if (ir != VK_SUCCESS || !inst) {
        printf("TEST_SIB_VULKAN_PROBES_1440 SKIP (no Vulkan ICD: %d)\n", ir);
        return 0;
    }

    PFN_vkDestroyInstance di_fn = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices epd = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkEnumeratePhysicalDeviceGroups epdg = (PFN_vkEnumeratePhysicalDeviceGroups)gipa(inst, "vkEnumeratePhysicalDeviceGroups");
    PFN_vkEnumerateDeviceLayerProperties edlp = (PFN_vkEnumerateDeviceLayerProperties)gipa(inst, "vkEnumerateDeviceLayerProperties");
    PFN_vkEnumerateDeviceExtensionProperties edep = (PFN_vkEnumerateDeviceExtensionProperties)gipa(inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkGetPhysicalDeviceMemoryProperties gpdmp = (PFN_vkGetPhysicalDeviceMemoryProperties)gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    PFN_vkGetPhysicalDeviceMemoryProperties2 gpdmp2 = (PFN_vkGetPhysicalDeviceMemoryProperties2)gipa(inst, "vkGetPhysicalDeviceMemoryProperties2");
    PFN_vkGetPhysicalDeviceImageFormatProperties2 gpdifp2 = (PFN_vkGetPhysicalDeviceImageFormatProperties2)gipa(inst, "vkGetPhysicalDeviceImageFormatProperties2");
    PFN_vkGetPhysicalDeviceExternalBufferProperties gpdebp = (PFN_vkGetPhysicalDeviceExternalBufferProperties)gipa(inst, "vkGetPhysicalDeviceExternalBufferProperties");
    PFN_vkGetPhysicalDeviceExternalSemaphoreProperties gpdesp = (PFN_vkGetPhysicalDeviceExternalSemaphoreProperties)gipa(inst, "vkGetPhysicalDeviceExternalSemaphoreProperties");
    PFN_vkGetPhysicalDeviceExternalFenceProperties gpdefp = (PFN_vkGetPhysicalDeviceExternalFenceProperties)gipa(inst, "vkGetPhysicalDeviceExternalFenceProperties");
    PFN_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT gpdctd =
        (PFN_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT)gipa(inst, "vkGetPhysicalDeviceCalibrateableTimeDomainsEXT");
    if (!gpdctd)
        gpdctd = (PFN_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT)gipa(inst, "vkGetPhysicalDeviceCalibrateableTimeDomainsKHR");
    PFN_vkCreateDevice cd_fn = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");

    /* 4. EnumeratePhysicalDevices / Groups probes */
    CHECK(epd(inst, NULL, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "epd(NULL count)");
    CHECK(epd(inst, (uint32_t *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "epd(bad count)");
    {
        uint32_t cnt = 2;
        CHECK(epd(inst, &cnt, (VkPhysicalDevice *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "epd(bad pds)");
    }
    if (epdg) {
        CHECK(epdg(inst, NULL, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "epdg(NULL count)");
        CHECK(epdg(inst, (uint32_t *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "epdg(bad count)");
        uint32_t cnt = 1;
        CHECK(epdg(inst, &cnt, (VkPhysicalDeviceGroupProperties *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "epdg(bad groups)");
        VkPhysicalDeviceGroupProperties bad_g;
        memset(&bad_g, 0, sizeof bad_g);
        bad_g.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES;
        bad_g.pNext = bad_wptr;
        cnt = 1;
        CHECK(epdg(inst, &cnt, &bad_g) == VK_ERROR_OUT_OF_HOST_MEMORY, "epdg(bad pNext)");
#ifdef _WIN64
        VkBaseOutStructure cyc_g;
        cyc_g.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES;
        cyc_g.pNext = &cyc_g;
        bad_g.pNext = &cyc_g;
        cnt = 1;
        CHECK(epdg(inst, &cnt, &bad_g) == VK_ERROR_OUT_OF_HOST_MEMORY, "epdg(cyclic pNext)");
#endif
    }

    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t pd_n = 1;
    if (epd(inst, &pd_n, &pd) < 0 || pd_n < 1 || !pd) {
        di_fn(inst, NULL);
        printf("TEST_SIB_VULKAN_PROBES_1440 SKIP (no physical device)\n");
        return 0;
    }

    if (edlp) CHECK(edlp(pd, (uint32_t *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "edlp(bad count)");
    if (edep) {
        CHECK(edep(pd, NULL, NULL, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "edep(NULL count)");
        CHECK(edep(pd, NULL, (uint32_t *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "edep(bad count)");
        uint32_t cnt = 4;
        CHECK(edep(pd, NULL, &cnt, (VkExtensionProperties *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "edep(bad out)");
    }

    /* 5. External props + i386 memory props wrapper probes */
#ifndef _WIN64
    if (gpdmp) gpdmp(pd, (VkPhysicalDeviceMemoryProperties *)bad_wptr);
    if (gpdmp2) {
        gpdmp2(pd, (VkPhysicalDeviceMemoryProperties2 *)bad_wptr);
        VkPhysicalDeviceMemoryProperties2 mp2;
        memset(&mp2, 0, sizeof mp2);
        mp2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_PROPERTIES_2;
        mp2.pNext = bad_wptr;
        gpdmp2(pd, &mp2);
    }
#else
    (void)gpdmp;
    (void)gpdmp2;
#endif
    if (gpdifp2) {
        VkPhysicalDeviceImageFormatInfo2 ifi;
        memset(&ifi, 0, sizeof ifi);
        ifi.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2;
        ifi.format = VK_FORMAT_R8G8B8A8_UNORM;
        ifi.type = VK_IMAGE_TYPE_2D;
        ifi.tiling = VK_IMAGE_TILING_OPTIMAL;
        ifi.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
        VkImageFormatProperties2 ifp;
        memset(&ifp, 0, sizeof ifp);
        ifp.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2;
        CHECK(gpdifp2(pd, (const VkPhysicalDeviceImageFormatInfo2 *)bad_ptr, &ifp) == VK_ERROR_OUT_OF_HOST_MEMORY, "ifp2(bad info)");
        CHECK(gpdifp2(pd, &ifi, (VkImageFormatProperties2 *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "ifp2(bad props)");
        ifi.pNext = bad_ptr;
        CHECK(gpdifp2(pd, &ifi, &ifp) == VK_ERROR_OUT_OF_HOST_MEMORY, "ifp2(bad info.pNext)");
        ifi.pNext = NULL;
        ifp.pNext = bad_wptr;
        CHECK(gpdifp2(pd, &ifi, &ifp) == VK_ERROR_OUT_OF_HOST_MEMORY, "ifp2(bad props.pNext)");
    }
    if (gpdebp) {
        VkPhysicalDeviceExternalBufferInfo ebi;
        memset(&ebi, 0, sizeof ebi);
        ebi.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_BUFFER_INFO;
        VkExternalBufferProperties ebp;
        memset(&ebp, 0, sizeof ebp);
        ebp.sType = VK_STRUCTURE_TYPE_EXTERNAL_BUFFER_PROPERTIES;
        gpdebp(pd, (const VkPhysicalDeviceExternalBufferInfo *)bad_ptr, &ebp);
        gpdebp(pd, &ebi, (VkExternalBufferProperties *)bad_wptr);
        ebi.pNext = bad_ptr;
        gpdebp(pd, &ebi, &ebp);
    }
    if (gpdesp) {
        VkPhysicalDeviceExternalSemaphoreInfo esi;
        memset(&esi, 0, sizeof esi);
        esi.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_SEMAPHORE_INFO;
        VkExternalSemaphoreProperties esp;
        memset(&esp, 0, sizeof esp);
        esp.sType = VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES;
        gpdesp(pd, (const VkPhysicalDeviceExternalSemaphoreInfo *)bad_ptr, &esp);
        gpdesp(pd, &esi, (VkExternalSemaphoreProperties *)bad_wptr);
    }
    if (gpdefp) {
        VkPhysicalDeviceExternalFenceInfo efi;
        memset(&efi, 0, sizeof efi);
        efi.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_FENCE_INFO;
        VkExternalFenceProperties efp;
        memset(&efp, 0, sizeof efp);
        efp.sType = VK_STRUCTURE_TYPE_EXTERNAL_FENCE_PROPERTIES;
        gpdefp(pd, (const VkPhysicalDeviceExternalFenceInfo *)bad_ptr, &efp);
        gpdefp(pd, &efi, (VkExternalFenceProperties *)bad_wptr);
    }
    if (gpdctd) {
        CHECK(gpdctd(pd, NULL, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "gpdctd(NULL count)");
        CHECK(gpdctd(pd, (uint32_t *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "gpdctd(bad count)");
        uint32_t cnt = 4;
        CHECK(gpdctd(pd, &cnt, (VkTimeDomainKHR *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "gpdctd(bad out)");
    }

    /* 6. vkCreateDevice probes */
    {
        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci;
        memset(&qci, 0, sizeof qci);
        qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
        qci.queueCount = 1;
        qci.pQueuePriorities = (const float *)bad_ptr;
        VkDeviceCreateInfo dci;
        memset(&dci, 0, sizeof dci);
        dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
        dci.queueCreateInfoCount = 1;
        dci.pQueueCreateInfos = &qci;
        VkDevice dummy_dev = VK_NULL_HANDLE;
        CHECK(cd_fn(pd, &dci, NULL, &dummy_dev) == VK_ERROR_INITIALIZATION_FAILED, "CreateDevice(bad pQueuePriorities)");

        qci.pQueuePriorities = &prio;
        dci.pEnabledFeatures = (const VkPhysicalDeviceFeatures *)bad_ptr;
        CHECK(cd_fn(pd, &dci, NULL, &dummy_dev) == VK_ERROR_INITIALIZATION_FAILED, "CreateDevice(bad pEnabledFeatures)");

        dci.pEnabledFeatures = NULL;
        dci.pNext = bad_ptr;
        CHECK(cd_fn(pd, &dci, NULL, &dummy_dev) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateDevice(bad pNext)");

#ifdef _WIN64
        VkBaseInStructure cyc;
        cyc.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2;
        cyc.pNext = &cyc;
        dci.pNext = &cyc;
        CHECK(cd_fn(pd, &dci, NULL, &dummy_dev) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateDevice(cyclic pNext)");
#endif

        dci.pNext = NULL;
        const char *bad_ext[1] = { (const char *)bad_ptr };
        dci.enabledExtensionCount = 1;
        dci.ppEnabledExtensionNames = bad_ext;
        CHECK(cd_fn(pd, &dci, NULL, &dummy_dev) == VK_ERROR_INITIALIZATION_FAILED, "CreateDevice(bad ext str)");
    }

    /* Create real device */
    int has_swapchain = 0, has_sync2 = 0, has_maint1 = 0, has_present_timing = 0, has_hdr = 0;
    int has_ext_mem = 0, has_ext_sem = 0, has_ext_fence = 0;
    uint32_t de_cnt = 0;
    if (edep && edep(pd, NULL, &de_cnt, NULL) == VK_SUCCESS && de_cnt > 0) {
        VkExtensionProperties *des = (VkExtensionProperties *)HeapAlloc(GetProcessHeap(), 0, de_cnt * sizeof(*des));
        if (des && edep(pd, NULL, &de_cnt, des) >= 0) {
            for (uint32_t i = 0; i < de_cnt; i++) {
                if (!strcmp(des[i].extensionName, "VK_KHR_swapchain")) has_swapchain = 1;
                if (!strcmp(des[i].extensionName, "VK_KHR_synchronization2")) has_sync2 = 1;
                if (!strcmp(des[i].extensionName, "VK_KHR_swapchain_maintenance1") ||
                    !strcmp(des[i].extensionName, "VK_EXT_swapchain_maintenance1")) has_maint1 = 1;
                if (!strcmp(des[i].extensionName, "VK_EXT_present_timing")) has_present_timing = 1;
                if (!strcmp(des[i].extensionName, "VK_EXT_hdr_metadata")) has_hdr = 1;
                if (!strcmp(des[i].extensionName, "VK_KHR_external_memory_win32")) has_ext_mem = 1;
                if (!strcmp(des[i].extensionName, "VK_KHR_external_semaphore_win32")) has_ext_sem = 1;
                if (!strcmp(des[i].extensionName, "VK_KHR_external_fence_win32")) has_ext_fence = 1;
            }
        }
        if (des) HeapFree(GetProcessHeap(), 0, des);
    }

    const char *dev_exts[8];
    uint32_t dev_ext_n = 0;
    if (has_swapchain) dev_exts[dev_ext_n++] = "VK_KHR_swapchain";
    if (has_sync2) dev_exts[dev_ext_n++] = "VK_KHR_synchronization2";
    if (has_ext_mem) dev_exts[dev_ext_n++] = "VK_KHR_external_memory_win32";
    if (has_ext_sem) dev_exts[dev_ext_n++] = "VK_KHR_external_semaphore_win32";
    if (has_ext_fence) dev_exts[dev_ext_n++] = "VK_KHR_external_fence_win32";
    if (has_hdr) dev_exts[dev_ext_n++] = "VK_EXT_hdr_metadata";

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci;
    memset(&qci, 0, sizeof qci);
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;
    VkDeviceCreateInfo dci;
    memset(&dci, 0, sizeof dci);
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    dci.enabledExtensionCount = dev_ext_n;
    dci.ppEnabledExtensionNames = dev_ext_n ? dev_exts : NULL;

    VkDevice dev = VK_NULL_HANDLE;
    CHECK(cd_fn(pd, &dci, NULL, &dev) == VK_SUCCESS && dev != VK_NULL_HANDLE, "vkCreateDevice failed");
    if (!dev) { di_fn(inst, NULL); return 1; }

    /* 7. vkGetDeviceProcAddr unreadable name */
    CHECK(gdpa(dev, (const char *)bad_ptr) == NULL, "gdpa(bad name) should return NULL");

    PFN_vkDestroyDevice dd_fn = (PFN_vkDestroyDevice)gdpa(dev, "vkDestroyDevice");
    PFN_vkGetDeviceQueue gdq = (PFN_vkGetDeviceQueue)gdpa(dev, "vkGetDeviceQueue");
    PFN_vkCreateImage cimg = (PFN_vkCreateImage)gdpa(dev, "vkCreateImage");
    PFN_vkCreateBuffer cbuf = (PFN_vkCreateBuffer)gdpa(dev, "vkCreateBuffer");
    PFN_vkAllocateMemory amem = (PFN_vkAllocateMemory)gdpa(dev, "vkAllocateMemory");
    PFN_vkMapMemory mmem = (PFN_vkMapMemory)gdpa(dev, "vkMapMemory");
    PFN_vkCreateSemaphore csem = (PFN_vkCreateSemaphore)gdpa(dev, "vkCreateSemaphore");
    PFN_vkCreateFence cfence = (PFN_vkCreateFence)gdpa(dev, "vkCreateFence");
    PFN_vkQueueSubmit qsub = (PFN_vkQueueSubmit)gdpa(dev, "vkQueueSubmit");
    PFN_vkQueueSubmit2 qsub2 = (PFN_vkQueueSubmit2)gdpa(dev, "vkQueueSubmit2");
    PFN_vkQueueSubmit2KHR qsub2khr = (PFN_vkQueueSubmit2KHR)gdpa(dev, "vkQueueSubmit2KHR");

    VkQueue q = VK_NULL_HANDLE;
    gdq(dev, 0, 0, &q);

    /* 8. CreateImage / Buffer / AllocateMemory / Semaphore / Fence probes */
    {
        VkImage img = VK_NULL_HANDLE;
        VkImageCreateInfo ici2;
        memset(&ici2, 0, sizeof ici2);
        ici2.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
        ici2.imageType = VK_IMAGE_TYPE_2D;
        ici2.format = VK_FORMAT_R8G8B8A8_UNORM;
        ici2.extent.width = 16; ici2.extent.height = 16; ici2.extent.depth = 1;
        ici2.mipLevels = 1; ici2.arrayLayers = 1; ici2.samples = VK_SAMPLE_COUNT_1_BIT;
        ici2.tiling = VK_IMAGE_TILING_OPTIMAL;
        ici2.usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT;
        ici2.sharingMode = VK_SHARING_MODE_CONCURRENT;
        ici2.queueFamilyIndexCount = 2;
        ici2.pQueueFamilyIndices = (const uint32_t *)bad_ptr;
        CHECK(cimg(dev, &ici2, NULL, &img) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateImage(bad qfi)");
        CHECK(cimg(dev, (const VkImageCreateInfo *)bad_ptr, NULL, &img) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateImage(bad ci)");
        ici2.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        ici2.queueFamilyIndexCount = 0; ici2.pQueueFamilyIndices = NULL;
        CHECK(cimg(dev, &ici2, NULL, (VkImage *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateImage(bad out)");
        ici2.pNext = bad_ptr;
        CHECK(cimg(dev, &ici2, NULL, &img) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateImage(bad pNext)");
        VkBaseInStructure cyc;
        cyc.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO;
        cyc.pNext = &cyc;
#ifdef _WIN64
        ici2.pNext = &cyc;
        CHECK(cimg(dev, &ici2, NULL, &img) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateImage(cyclic pNext)");
#endif

        VkBuffer buf = VK_NULL_HANDLE;
        VkBufferCreateInfo bci;
        memset(&bci, 0, sizeof bci);
        bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bci.size = 256;
        bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
        bci.sharingMode = VK_SHARING_MODE_CONCURRENT;
        bci.queueFamilyIndexCount = 0xFFFFFFFFu;
        bci.pQueueFamilyIndices = (const uint32_t *)bad_ptr;
        CHECK(cbuf(dev, &bci, NULL, &buf) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateBuffer(bad qfi)");
        CHECK(cbuf(dev, (const VkBufferCreateInfo *)bad_ptr, NULL, &buf) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateBuffer(bad ci)");
        bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        bci.queueFamilyIndexCount = 0; bci.pQueueFamilyIndices = NULL;
        CHECK(cbuf(dev, &bci, NULL, (VkBuffer *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateBuffer(bad out)");
        bci.pNext = bad_ptr;
        CHECK(cbuf(dev, &bci, NULL, &buf) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateBuffer(bad pNext)");
#ifdef _WIN64
        bci.pNext = &cyc;
        CHECK(cbuf(dev, &bci, NULL, &buf) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateBuffer(cyclic pNext)");
#endif

        VkDeviceMemory mem = VK_NULL_HANDLE;
        VkMemoryAllocateInfo mai;
        memset(&mai, 0, sizeof mai);
        mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        mai.allocationSize = 4096;
        CHECK(amem(dev, (const VkMemoryAllocateInfo *)bad_ptr, NULL, &mem) == VK_ERROR_OUT_OF_HOST_MEMORY, "AllocateMemory(bad ai)");
        CHECK(amem(dev, &mai, NULL, (VkDeviceMemory *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "AllocateMemory(bad out)");
        mai.pNext = bad_ptr;
        CHECK(amem(dev, &mai, NULL, &mem) == VK_ERROR_OUT_OF_HOST_MEMORY, "AllocateMemory(bad pNext)");
#ifdef _WIN64
        mai.pNext = &cyc;
        CHECK(amem(dev, &mai, NULL, &mem) == VK_ERROR_OUT_OF_HOST_MEMORY, "AllocateMemory(cyclic pNext)");
#endif

        VkSemaphore sem = VK_NULL_HANDLE;
        VkSemaphoreCreateInfo sci;
        memset(&sci, 0, sizeof sci);
        sci.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;
        CHECK(csem(dev, (const VkSemaphoreCreateInfo *)bad_ptr, NULL, &sem) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateSemaphore(bad ci)");
        CHECK(csem(dev, &sci, NULL, (VkSemaphore *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateSemaphore(bad out)");
        sci.pNext = bad_ptr;
        CHECK(csem(dev, &sci, NULL, &sem) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateSemaphore(bad pNext)");
#ifdef _WIN64
        sci.pNext = &cyc;
        CHECK(csem(dev, &sci, NULL, &sem) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateSemaphore(cyclic pNext)");
#endif

        VkFence fen = VK_NULL_HANDLE;
        VkFenceCreateInfo fci;
        memset(&fci, 0, sizeof fci);
        fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        CHECK(cfence(dev, (const VkFenceCreateInfo *)bad_ptr, NULL, &fen) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateFence(bad ci)");
        CHECK(cfence(dev, &fci, NULL, (VkFence *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateFence(bad out)");
        fci.pNext = bad_ptr;
        CHECK(cfence(dev, &fci, NULL, &fen) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateFence(bad pNext)");
#ifdef _WIN64
        fci.pNext = &cyc;
        CHECK(cfence(dev, &fci, NULL, &fen) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateFence(cyclic pNext)");
#endif
        (void)cyc;

#ifndef _WIN64
        if (mmem) {
            CHECK(mmem(dev, VK_NULL_HANDLE, 0, 4096, 0, (void **)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "MapMemory(bad ppData)");
        }
#else
        (void)mmem;
#endif
    }

    /* 9. Win32 external handle probes */
    {
        typedef VkResult (VKAPI_PTR *PFN_getMemProps)(VkDevice, VkExternalMemoryHandleTypeFlagBits, HANDLE, MemWin32HandlePropsKHR_T *);
        typedef VkResult (VKAPI_PTR *PFN_impSem)(VkDevice, const ImpSemWin32InfoKHR_T *);
        typedef VkResult (VKAPI_PTR *PFN_impFence)(VkDevice, const ImpFenceWin32InfoKHR_T *);
        PFN_getMemProps gmp = (PFN_getMemProps)gdpa(dev, "vkGetMemoryWin32HandlePropertiesKHR");
        PFN_impSem isem = (PFN_impSem)gdpa(dev, "vkImportSemaphoreWin32HandleKHR");
        PFN_impFence ifen = (PFN_impFence)gdpa(dev, "vkImportFenceWin32HandleKHR");
        if (gmp) CHECK(gmp(dev, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, (MemWin32HandlePropsKHR_T *)bad_wptr) == VK_ERROR_INVALID_EXTERNAL_HANDLE, "GetMemWin32Props(bad props)");
        if (isem) CHECK(isem(dev, (const ImpSemWin32InfoKHR_T *)bad_ptr) == VK_ERROR_INVALID_EXTERNAL_HANDLE, "ImportSemWin32(bad info)");
        if (ifen) CHECK(ifen(dev, (const ImpFenceWin32InfoKHR_T *)bad_ptr) == VK_ERROR_INVALID_EXTERNAL_HANDLE, "ImportFenceWin32(bad info)");
    }

    /* 10. vkQueueSubmit / vkQueueSubmit2 / vkQueueSubmit2KHR probes */
    if (qsub && q) {
        CHECK(qsub(q, 0, NULL, VK_NULL_HANDLE) == VK_SUCCESS, "QueueSubmit(0, NULL) should succeed");
        CHECK(qsub(q, 1, NULL, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(1, NULL)");
        CHECK(qsub(q, 0xFFFFFFFFu, (const VkSubmitInfo *)bad_ptr, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(huge bad)");

        VkSubmitInfo si;
        memset(&si, 0, sizeof si);
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.waitSemaphoreCount = 1;
        si.pWaitSemaphores = (const VkSemaphore *)bad_ptr;
        CHECK(qsub(q, 1, &si, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(bad pWaitSemaphores)");

        memset(&si, 0, sizeof si);
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = NULL;
        CHECK(qsub(q, 1, &si, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(NULL pCommandBuffers)");

        memset(&si, 0, sizeof si);
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.signalSemaphoreCount = 0xFFFFFFFFu;
        si.pSignalSemaphores = (const VkSemaphore *)bad_ptr;
        CHECK(qsub(q, 1, &si, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(huge pSignalSemaphores)");

        memset(&si, 0, sizeof si);
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.pNext = bad_ptr;
        CHECK(qsub(q, 1, &si, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(bad pNext)");

#ifdef _WIN64
        VkBaseInStructure cyc;
        cyc.sType = VK_STRUCTURE_TYPE_PROTECTED_SUBMIT_INFO;
        cyc.pNext = &cyc;
        si.pNext = &cyc;
        CHECK(qsub(q, 1, &si, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(cyclic pNext)");
#endif

        D3D12FenceSubmitInfoKHR_T d12;
        memset(&d12, 0, sizeof d12);
        d12.sType = VK_STRUCTURE_TYPE_D3D12_FENCE_SUBMIT_INFO_KHR;
        d12.waitSemaphoreValuesCount = 2;
        d12.pWaitSemaphoreValues = (const uint64_t *)bad_ptr;
        si.pNext = &d12;
        VkResult d12r = qsub(q, 1, &si, VK_NULL_HANDLE);
        CHECK(d12r == VK_ERROR_INVALID_EXTERNAL_HANDLE || d12r == VK_ERROR_OUT_OF_HOST_MEMORY,
              "QueueSubmit(bad D3D12FenceSubmitInfo): got %d", d12r);

        VkDeviceGroupSubmitInfo dg;
        memset(&dg, 0, sizeof dg);
        dg.sType = VK_STRUCTURE_TYPE_DEVICE_GROUP_SUBMIT_INFO;
        dg.waitSemaphoreCount = 1;
        dg.pWaitSemaphoreDeviceIndices = NULL;
        si.pNext = &dg;
        CHECK(qsub(q, 1, &si, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(DeviceGroup NULL wait indices)");
        dg.waitSemaphoreCount = 0;
        dg.commandBufferCount = 1;
        dg.pCommandBufferDeviceMasks = NULL;
        CHECK(qsub(q, 1, &si, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(DeviceGroup NULL cb masks)");
        dg.commandBufferCount = 0;
        dg.signalSemaphoreCount = 1;
        dg.pSignalSemaphoreDeviceIndices = NULL;
        CHECK(qsub(q, 1, &si, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit(DeviceGroup NULL signal indices)");
    }
    if (qsub2 && q) {
        CHECK(qsub2(q, 0, NULL, VK_NULL_HANDLE) == VK_SUCCESS, "QueueSubmit2(0, NULL)");
        CHECK(qsub2(q, 1, NULL, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit2(1, NULL)");
        VkSubmitInfo2 si2;
        memset(&si2, 0, sizeof si2);
        si2.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2;
        si2.commandBufferInfoCount = 1;
        si2.pCommandBufferInfos = (const VkCommandBufferSubmitInfo *)bad_ptr;
        CHECK(qsub2(q, 1, &si2, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit2(bad pCommandBufferInfos)");
        memset(&si2, 0, sizeof si2);
        si2.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2;
        si2.pNext = bad_ptr;
        CHECK(qsub2(q, 1, &si2, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit2(bad pNext)");
#ifdef _WIN64
        VkBaseInStructure cyc;
        cyc.sType = VK_STRUCTURE_TYPE_PROTECTED_SUBMIT_INFO;
        cyc.pNext = &cyc;
        si2.pNext = &cyc;
        CHECK(qsub2(q, 1, &si2, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit2(cyclic pNext)");
#endif
    }
    if (qsub2khr && q) {
        CHECK(qsub2khr(q, 1, NULL, VK_NULL_HANDLE) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueueSubmit2KHR(1, NULL)");
    }

    /* 11. WSI / Swapchain / Present / Release / Timing / HDR probes */
    if (has_surface && has_win32_surface && has_swapchain) {
        PFN_vkCreateWin32SurfaceKHR cw32s = (PFN_vkCreateWin32SurfaceKHR)gipa(inst, "vkCreateWin32SurfaceKHR");
        PFN_vkDestroySurfaceKHR dsurf = (PFN_vkDestroySurfaceKHR)gipa(inst, "vkDestroySurfaceKHR");
        PFN_vkGetPhysicalDeviceSurfaceSupportKHR surf_sup = (PFN_vkGetPhysicalDeviceSurfaceSupportKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceSupportKHR");
        PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR surf_caps = (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
        PFN_vkGetPhysicalDeviceSurfaceFormatsKHR surf_fmts = (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
        PFN_vkCreateSwapchainKHR csc = (PFN_vkCreateSwapchainKHR)gdpa(dev, "vkCreateSwapchainKHR");
        PFN_vkDestroySwapchainKHR dsc = (PFN_vkDestroySwapchainKHR)gdpa(dev, "vkDestroySwapchainKHR");
        PFN_vkGetSwapchainImagesKHR gsci = (PFN_vkGetSwapchainImagesKHR)gdpa(dev, "vkGetSwapchainImagesKHR");
        PFN_vkAcquireNextImageKHR ani = (PFN_vkAcquireNextImageKHR)gdpa(dev, "vkAcquireNextImageKHR");
        PFN_vkAcquireNextImage2KHR ani2 = (PFN_vkAcquireNextImage2KHR)gdpa(dev, "vkAcquireNextImage2KHR");
        PFN_vkQueuePresentKHR qpres = (PFN_vkQueuePresentKHR)gdpa(dev, "vkQueuePresentKHR");
        PFN_vkReleaseSwapchainImagesKHR rsci = (PFN_vkReleaseSwapchainImagesKHR)gdpa(dev, "vkReleaseSwapchainImagesKHR");
        if (!rsci) rsci = (PFN_vkReleaseSwapchainImagesKHR)gdpa(dev, "vkReleaseSwapchainImagesEXT");
        PFN_vkSetHdrMetadataEXT shdr = (PFN_vkSetHdrMetadataEXT)gdpa(dev, "vkSetHdrMetadataEXT");
        PFN_vkGetSwapchainTimingPropertiesEXT gstp = (PFN_vkGetSwapchainTimingPropertiesEXT)gdpa(dev, "vkGetSwapchainTimingPropertiesEXT");

        WNDCLASSA wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = test_wndproc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.lpszClassName = "sib_vk_probes_cls";
        RegisterClassA(&wc);
        HWND hwnd = CreateWindowA("sib_vk_probes_cls", "sib_vk", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
        if (hwnd && cw32s) {
            VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, hwnd };
            VkSurfaceKHR surf = VK_NULL_HANDLE;
            if (cw32s(inst, &sci, NULL, &surf) == VK_SUCCESS && surf) {
                if (surf_sup) {
                    CHECK(surf_sup(pd, 0, surf, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "SurfaceSupport(NULL)");
                    CHECK(surf_sup(pd, 0, surf, (VkBool32 *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "SurfaceSupport(bad)");
                }
                VkSurfaceCapabilitiesKHR caps;
                VkSurfaceFormatKHR fmt = { VK_FORMAT_B8G8R8A8_UNORM, VK_COLOR_SPACE_SRGB_NONLINEAR_KHR };
                uint32_t fc = 1;
                if (csc && surf_caps(pd, surf, &caps) == VK_SUCCESS && surf_fmts(pd, surf, &fc, &fmt) >= 0 && fc >= 1) {
                    VkSwapchainCreateInfoKHR swci;
                    memset(&swci, 0, sizeof swci);
                    swci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
                    swci.surface = surf;
                    swci.minImageCount = caps.minImageCount ? caps.minImageCount : 2;
                    swci.imageFormat = fmt.format;
                    swci.imageColorSpace = fmt.colorSpace;
                    swci.imageExtent.width = 64; swci.imageExtent.height = 64;
                    swci.imageArrayLayers = 1;
                    swci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
                    swci.imageSharingMode = VK_SHARING_MODE_CONCURRENT;
                    swci.queueFamilyIndexCount = 2;
                    swci.pQueueFamilyIndices = (const uint32_t *)bad_ptr;
                    swci.preTransform = caps.currentTransform ? caps.currentTransform : VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR;
                    swci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
                    swci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
                    swci.clipped = VK_TRUE;

                    VkSwapchainKHR sc = VK_NULL_HANDLE;
                    CHECK(csc(dev, &swci, NULL, &sc) == VK_ERROR_INITIALIZATION_FAILED, "CreateSwapchain(bad qfi)");
                    swci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
                    swci.queueFamilyIndexCount = 0; swci.pQueueFamilyIndices = NULL;
                    swci.pNext = bad_ptr;
                    CHECK(csc(dev, &swci, NULL, &sc) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateSwapchain(bad pNext)");
                    VkBaseInStructure cyc;
                    cyc.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODES_CREATE_INFO_KHR;
                    cyc.pNext = &cyc;
#ifdef _WIN64
                    swci.pNext = &cyc;
                    CHECK(csc(dev, &swci, NULL, &sc) == VK_ERROR_OUT_OF_HOST_MEMORY, "CreateSwapchain(cyclic pNext)");
#endif

                    swci.pNext = NULL;
                    if (csc(dev, &swci, NULL, &sc) == VK_SUCCESS && sc) {
                        if (gsci) {
                            CHECK(gsci(dev, sc, NULL, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "GetSwapchainImages(NULL n)");
                            CHECK(gsci(dev, sc, (uint32_t *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "GetSwapchainImages(bad n)");
                            uint32_t cnt = 4;
                            CHECK(gsci(dev, sc, &cnt, (VkImage *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "GetSwapchainImages(bad out)");
                        }
                        if (ani) {
                            CHECK(ani(dev, sc, 0, VK_NULL_HANDLE, VK_NULL_HANDLE, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "AcquireNextImage(NULL idx)");
                            CHECK(ani(dev, sc, 0, VK_NULL_HANDLE, VK_NULL_HANDLE, (uint32_t *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "AcquireNextImage(bad idx)");
                        }
                        if (ani2) {
                            VkAcquireNextImageInfoKHR aii;
                            memset(&aii, 0, sizeof aii);
                            aii.sType = VK_STRUCTURE_TYPE_ACQUIRE_NEXT_IMAGE_INFO_KHR;
                            aii.swapchain = sc;
                            aii.deviceMask = 1;
                            CHECK(ani2(dev, &aii, (uint32_t *)bad_wptr) == VK_ERROR_OUT_OF_HOST_MEMORY, "AcquireNextImage2(bad idx)");
                            uint32_t dummy_idx = 0;
                            aii.pNext = bad_ptr;
                            CHECK(ani2(dev, &aii, &dummy_idx) == VK_ERROR_OUT_OF_HOST_MEMORY, "AcquireNextImage2(bad pNext)");
#ifdef _WIN64
                            aii.pNext = &cyc;
                            CHECK(ani2(dev, &aii, &dummy_idx) == VK_ERROR_OUT_OF_HOST_MEMORY, "AcquireNextImage2(cyclic pNext)");
#endif
                        }
                        if (qpres && q) {
                            uint32_t img_idx = 0;
                            VkPresentInfoKHR pi;
                            memset(&pi, 0, sizeof pi);
                            pi.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
                            pi.swapchainCount = 0xFFFFFFFFu;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(huge NULL pSwapchains)");

                            pi.swapchainCount = 65u;
                            pi.pSwapchains = (const VkSwapchainKHR *)bad_ptr;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(bad pSwapchains)");

                            memset(&pi, 0, sizeof pi);
                            pi.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
                            pi.swapchainCount = 1;
                            pi.pSwapchains = &sc;
                            pi.pImageIndices = NULL;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(NULL pImageIndices)");

                            pi.pImageIndices = &img_idx;
                            pi.pResults = (VkResult *)bad_wptr;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(bad pResults)");

                            pi.pResults = NULL;
                            pi.waitSemaphoreCount = 1;
                            pi.pWaitSemaphores = (const VkSemaphore *)bad_ptr;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(bad pWaitSemaphores)");

                            pi.waitSemaphoreCount = 0; pi.pWaitSemaphores = NULL;
                            pi.pNext = bad_ptr;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(bad pNext)");
#ifdef _WIN64
                            pi.pNext = &cyc;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(cyclic pNext)");
#endif

                            VkSwapchainPresentFenceInfoKHR pf;
                            memset(&pf, 0, sizeof pf);
                            pf.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR;
                            pf.swapchainCount = 1;
                            pf.pFences = (const VkFence *)bad_ptr;
                            pi.pNext = &pf;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(bad pFences)");

                            VkSwapchainPresentModeInfoKHR pm;
                            memset(&pm, 0, sizeof pm);
                            pm.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_KHR;
                            pm.swapchainCount = 1;
                            pm.pPresentModes = (const VkPresentModeKHR *)bad_ptr;
                            pi.pNext = &pm;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(bad pPresentModes)");

                            VkPresentRegionsKHR pr;
                            memset(&pr, 0, sizeof pr);
                            pr.sType = VK_STRUCTURE_TYPE_PRESENT_REGIONS_KHR;
                            pr.swapchainCount = 1;
                            pr.pRegions = (const VkPresentRegionKHR *)bad_ptr;
                            pi.pNext = &pr;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(bad pRegions)");

                            VkPresentIdKHR pid;
                            memset(&pid, 0, sizeof pid);
                            pid.sType = VK_STRUCTURE_TYPE_PRESENT_ID_KHR;
                            pid.swapchainCount = 1;
                            pid.pPresentIds = (const uint64_t *)bad_ptr;
                            pi.pNext = &pid;
                            CHECK(qpres(q, &pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "QueuePresent(bad pPresentIds)");
                        }
                        if (rsci) {
                            VkReleaseSwapchainImagesInfoKHR ri;
                            memset(&ri, 0, sizeof ri);
                            ri.sType = VK_STRUCTURE_TYPE_RELEASE_SWAPCHAIN_IMAGES_INFO_KHR;
                            ri.swapchain = sc;
                            ri.imageIndexCount = 1;
                            ri.pImageIndices = (const uint32_t *)bad_ptr;
                            CHECK(rsci(dev, &ri) == VK_ERROR_OUT_OF_HOST_MEMORY, "ReleaseSwapchainImages(bad pImageIndices)");
                            ri.imageIndexCount = 0; ri.pImageIndices = NULL; ri.pNext = bad_ptr;
                            CHECK(rsci(dev, &ri) == VK_ERROR_OUT_OF_HOST_MEMORY, "ReleaseSwapchainImages(bad pNext)");
#ifdef _WIN64
                            ri.pNext = &cyc;
                            CHECK(rsci(dev, &ri) == VK_ERROR_OUT_OF_HOST_MEMORY, "ReleaseSwapchainImages(cyclic pNext)");
#endif
                        }
                        (void)cyc;
                        if (gstp && has_present_timing) {
                            CHECK(gstp(dev, sc, (VkSwapchainTimingPropertiesEXT *)bad_wptr, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "GetSwapchainTimingProps(bad props)");
                        }
                        if (shdr) {
                            shdr(dev, 0xFFFFFFFFu, (const VkSwapchainKHR *)bad_ptr, (const VkHdrMetadataEXT *)bad_ptr);
                        }
                        dsc(dev, sc, NULL);
                    }
                }
                dsurf(inst, surf, NULL);
            }
            DestroyWindow(hwnd);
        }
    }

    dd_fn(dev, NULL);
    di_fn(inst, NULL);

    if (fails == 0) {
        printf("TEST_SIB_VULKAN_PROBES_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_VULKAN_PROBES_1440 FAILED (%d)\n", fails);
    return 1;
}
