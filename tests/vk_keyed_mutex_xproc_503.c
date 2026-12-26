#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "vk_common.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

#define VK_GLOBAL_FUNCS(X) \
    X(vkEnumerateInstanceExtensionProperties) \
    X(vkCreateInstance)
#define VK_INST_FUNCS(X) \
    X(vkDestroyInstance) \
    X(vkEnumeratePhysicalDevices) \
    X(vkEnumerateDeviceExtensionProperties) \
    X(vkGetPhysicalDeviceProperties) \
    X(vkGetPhysicalDeviceMemoryProperties) \
    X(vkGetPhysicalDeviceQueueFamilyProperties) \
    X(vkGetPhysicalDeviceExternalSemaphoreProperties) \
    X(vkGetPhysicalDeviceExternalFenceProperties) \
    X(vkCreateDevice) \
    X(vkGetDeviceProcAddr) \
    X(vkDestroyDevice) \
    X(vkGetDeviceQueue) \
    X(vkCreateBuffer) \
    X(vkDestroyBuffer) \
    X(vkGetBufferMemoryRequirements) \
    X(vkBindBufferMemory) \
    X(vkCreateImage) \
    X(vkDestroyImage) \
    X(vkGetImageMemoryRequirements) \
    X(vkBindImageMemory) \
    X(vkAllocateMemory) \
    X(vkFreeMemory) \
    X(vkMapMemory) \
    X(vkUnmapMemory) \
    X(vkCreateSemaphore) \
    X(vkDestroySemaphore) \
    X(vkCreateFence) \
    X(vkDestroyFence) \
    X(vkWaitForFences) \
    X(vkQueueSubmit)

#define DECL_PFN(f) static PFN_##f f;
VK_GLOBAL_FUNCS(DECL_PFN)
VK_INST_FUNCS(DECL_PFN)
#undef DECL_PFN

static int load_vk_global(void)
{
    if (!vk_init()) return 0;
#define LOAD_G(f) f = (PFN_##f)gipa(NULL, #f); if (!f) { printf("missing global %s\n", #f); return 0; }
    VK_GLOBAL_FUNCS(LOAD_G)
#undef LOAD_G
    return 1;
}

static int load_vk_inst(VkInstance inst)
{
#define LOAD_I(f) f = (PFN_##f)gipa(inst, #f); if (!f) { printf("missing inst %s\n", #f); return 0; }
    VK_INST_FUNCS(LOAD_I)
#undef LOAD_I
    return 1;
}

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *kmt_fn)(void *);

#define ST_SUCCESS ((NTSTATUS)0x00000000)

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

typedef struct {
    uint64_t h_mem;
    uint64_t h_sem;
    uint64_t h_fence;
    uint32_t mem_size;
    uint32_t has_pattern;
} xproc_msg;

static void fill_meta(BYTE *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) buf[i] = (BYTE)((i * 53 + 19) & 0xFF);
}

static int has_ext(const VkExtensionProperties *exts, uint32_t count, const char *name, uint32_t *ver_out)
{
    for (uint32_t i = 0; i < count; i++) {
        if (!strcmp(exts[i].extensionName, name)) {
            if (ver_out) *ver_out = exts[i].specVersion;
            return 1;
        }
    }
    return 0;
}

static uint32_t pick_mem_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t bits, VkMemoryPropertyFlags req)
{
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
        if ((bits & (1u << i)) && (mp->memoryTypes[i].propertyFlags & req) == req)
            return i;
    }
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
        if (bits & (1u << i)) return i;
    }
    return 0xFFFFFFFFu;
}

static uint32_t pick_phys_dev(VkInstance inst, VkPhysicalDevice *pd_out, uint32_t *qf_out,
                              int *has_sem_out, int *has_fence_out, int *has_sync2_out, int *has_timeline_out)
{
    uint32_t n = 0;
    if (vkEnumeratePhysicalDevices(inst, &n, NULL) != VK_SUCCESS || n == 0) return 0;
    VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(n, sizeof *pds);
    vkEnumeratePhysicalDevices(inst, &n, pds);
    int found = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t ne = 0;
        if (vkEnumerateDeviceExtensionProperties(pds[i], NULL, &ne, NULL) != VK_SUCCESS) continue;
        VkExtensionProperties *exts = (VkExtensionProperties *)calloc(ne + 1, sizeof *exts);
        vkEnumerateDeviceExtensionProperties(pds[i], NULL, &ne, exts);
        int ok = has_ext(exts, ne, "VK_KHR_external_memory_win32", NULL) &&
                 has_ext(exts, ne, "VK_KHR_win32_keyed_mutex", NULL) &&
                 has_ext(exts, ne, "VK_NV_win32_keyed_mutex", NULL) &&
                 has_ext(exts, ne, "VK_NV_external_memory", NULL) &&
                 has_ext(exts, ne, "VK_NV_external_memory_win32", NULL);
        if (ok) {
            VkPhysicalDeviceProperties props;
            vkGetPhysicalDeviceProperties(pds[i], &props);
            uint32_t qn = 0;
            vkGetPhysicalDeviceQueueFamilyProperties(pds[i], &qn, NULL);
            if (qn > 0) {
                *pd_out = pds[i];
                *qf_out = 0;
                if (has_sem_out) *has_sem_out = has_ext(exts, ne, "VK_KHR_external_semaphore_win32", NULL);
                if (has_fence_out) *has_fence_out = has_ext(exts, ne, "VK_KHR_external_fence_win32", NULL);
                if (has_sync2_out) *has_sync2_out = (props.apiVersion >= VK_API_VERSION_1_3) || has_ext(exts, ne, "VK_KHR_synchronization2", NULL);
                if (has_timeline_out) *has_timeline_out = (props.apiVersion >= VK_API_VERSION_1_2) || has_ext(exts, ne, "VK_KHR_timeline_semaphore", NULL);
                found = 1;
                free(exts);
                break;
            }
        }
        free(exts);
    }
    free(pds);
    return (uint32_t)found;
}

static int run_child_verify(HANDLE h_mem, HANDLE h_sem, HANDLE h_fence, uint32_t mem_size, uint32_t has_pattern)
{
    if (!load_vk_global()) { printf("child: load_vk_global failed\n"); return 10; }
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL);
    kmt_fn pKmtEnum = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn pKmtCloseAd = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pKmtCreateDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pKmtDestroyDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pKmtQueryResNt = (kmt_fn)GetProcAddress(gdi, "D3DKMTQueryResourceInfoFromNtHandle");
    kmt_fn pKmtOpenResNt = (kmt_fn)GetProcAddress(gdi, "D3DKMTOpenResourceFromNtHandle");
    kmt_fn pKmtDestroyAlloc2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyAllocation2");
    kmt_fn pKmtOpenSyncNt2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTOpenSyncObjectFromNtHandle2");
    kmt_fn pKmtDestroySync = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    CHECK(pKmtEnum && pKmtCloseAd && pKmtCreateDev && pKmtDestroyDev && pKmtQueryResNt && pKmtOpenResNt && pKmtDestroyAlloc2);

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(pKmtEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
    UINT hAd = ea.Adapters[0].hAdapter;
    KMT_CREATEDEVICE cd = { 0 };
    cd.hAdapter = hAd;
    CHECK(pKmtCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);
    UINT hKmtDev = cd.hDevice;

    BYTE expect_meta[264];
    fill_meta(expect_meta, sizeof expect_meta);

    /* QueryResourceInfoFromNtHandle in child process (Win11: returns size without writing buffer) */
    BYTE got_qmeta[264];
    memset(got_qmeta, 0xCD, sizeof got_qmeta);
    KMT_QUERYRESOURCEINFOFROMNTHANDLE qr = { 0 };
    qr.hDevice = hKmtDev;
    qr.hNtHandle = h_mem;
    qr.pPrivateRuntimeData = got_qmeta;
    qr.PrivateRuntimeDataSize = sizeof got_qmeta;
    CHECK(pKmtQueryResNt(&qr) == ST_SUCCESS);
    CHECK(qr.NumAllocations == 1);
    CHECK(qr.PrivateRuntimeDataSize == sizeof expect_meta);
    CHECK(got_qmeta[0] == 0xCD);

    /* OpenResourceFromNtHandle in child process */
    BYTE got_ometa[264] = { 0 };
    KMT_OPENALLOCATIONINFO2 oai = { 0 };
    KMT_OPENRESOURCEFROMNTHANDLE ornt = { 0 };
    ornt.hDevice = hKmtDev;
    ornt.hNtHandle = h_mem;
    ornt.NumAllocations = 1;
    ornt.pOpenAllocationInfo2 = &oai;
    ornt.pPrivateRuntimeData = got_ometa;
    ornt.PrivateRuntimeDataSize = sizeof got_ometa;
    CHECK(pKmtOpenResNt(&ornt) == ST_SUCCESS && ornt.hResource != 0 && oai.hAllocation != 0);
    CHECK(ornt.PrivateRuntimeDataSize == sizeof expect_meta);
    CHECK(memcmp(got_ometa, expect_meta, sizeof expect_meta) == 0);
    KMT_DESTROYALLOCATION2 da = { hKmtDev, ornt.hResource, NULL, 0, 0 };
    CHECK(pKmtDestroyAlloc2(&da) == ST_SUCCESS);

    if (h_sem && pKmtOpenSyncNt2 && pKmtDestroySync) {
        KMT_OPENSYNCOBJECTFROMNTHANDLE2 os = { 0 };
        os.hNtHandle = h_sem;
        os.hDevice = hKmtDev;
        CHECK(pKmtOpenSyncNt2(&os) == ST_SUCCESS && os.hSyncObject != 0);
        UINT hsync = os.hSyncObject;
        CHECK(pKmtDestroySync(&hsync) == ST_SUCCESS);
    }

    /* Import memory, semaphore, and fence into Vulkan in child process */
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "t503_child", 1, "t503", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    CHECK(vkCreateInstance(&ici, NULL, &inst) == VK_SUCCESS);
    CHECK(load_vk_inst(inst));

    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t qf = 0;
    int has_sem = 0, has_fence = 0;
    CHECK(pick_phys_dev(inst, &pd, &qf, &has_sem, &has_fence, NULL, NULL));

    const char *dexts[4];
    uint32_t ndexts = 0;
    dexts[ndexts++] = "VK_KHR_external_memory_win32";
    if (has_sem) dexts[ndexts++] = "VK_KHR_external_semaphore_win32";
    if (has_fence) dexts[ndexts++] = "VK_KHR_external_fence_win32";
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qf, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, ndexts, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    CHECK(vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS);

    VkExternalMemoryBufferCreateInfo embci = {
        VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
    };
    VkBufferCreateInfo bci = {
        VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &embci, 0, 4096,
        VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL
    };
    VkBuffer buf = VK_NULL_HANDLE;
    CHECK(vkCreateBuffer(dev, &bci, NULL, &buf) == VK_SUCCESS);
    VkMemoryRequirements mr;
    vkGetBufferMemoryRequirements(dev, buf, &mr);
    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(pd, &mp);
    uint32_t mt = pick_mem_type(&mp, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    CHECK(mt != 0xFFFFFFFFu);

    VkImportMemoryWin32HandleInfoKHR imp = {
        VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_mem, NULL
    };
    VkMemoryAllocateInfo mai = {
        VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp,
        mem_size >= mr.size ? (VkDeviceSize)mem_size : mr.size, mt
    };
    VkDeviceMemory mem = VK_NULL_HANDLE;
    CHECK(vkAllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS);
    CHECK(vkBindBufferMemory(dev, buf, mem, 0) == VK_SUCCESS);

    if (has_pattern && (mp.memoryTypes[mt].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)) {
        void *mapped = NULL;
        CHECK(vkMapMemory(dev, mem, 0, 64, 0, &mapped) == VK_SUCCESS && mapped != NULL);
        if (mapped) {
            const uint32_t *w = (const uint32_t *)mapped;
            CHECK(w[0] == 0x503A503Au && w[1] == 0xCAFEBABEu && w[2] == 0x12345678u && w[3] == 0xDEADBEEFu);
            vkUnmapMemory(dev, mem);
        }
    }

    if (h_sem && has_sem) {
        PFN_vkImportSemaphoreWin32HandleKHR pImpSem =
            (PFN_vkImportSemaphoreWin32HandleKHR)vkGetDeviceProcAddr(dev, "vkImportSemaphoreWin32HandleKHR");
        CHECK(pImpSem != NULL);
        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
        VkSemaphore sem = VK_NULL_HANDLE;
        CHECK(vkCreateSemaphore(dev, &sci, NULL, &sem) == VK_SUCCESS);
        VkImportSemaphoreWin32HandleInfoKHR isi = {
            VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL,
            sem, 0, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_sem, NULL
        };
        CHECK(pImpSem(dev, &isi) == VK_SUCCESS);
        vkDestroySemaphore(dev, sem, NULL);
    }

    if (h_fence && has_fence) {
        PFN_vkImportFenceWin32HandleKHR pImpFence =
            (PFN_vkImportFenceWin32HandleKHR)vkGetDeviceProcAddr(dev, "vkImportFenceWin32HandleKHR");
        CHECK(pImpFence != NULL);
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        VkFence fence = VK_NULL_HANDLE;
        CHECK(vkCreateFence(dev, &fci, NULL, &fence) == VK_SUCCESS);
        VkImportFenceWin32HandleInfoKHR ifi = {
            VK_STRUCTURE_TYPE_IMPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL,
            fence, 0, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_fence, NULL
        };
        CHECK(pImpFence(dev, &ifi) == VK_SUCCESS);
        vkDestroyFence(dev, fence, NULL);
    }

    vkDestroyBuffer(dev, buf, NULL);
    vkFreeMemory(dev, mem, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);

    CHECK(pKmtDestroyDev(&hKmtDev) == ST_SUCCESS);
    CHECK(pKmtCloseAd(&hAd) == ST_SUCCESS);
    CloseHandle(h_mem);
    if (h_sem) CloseHandle(h_sem);
    if (h_fence) CloseHandle(h_fence);
    return fails ? 20 + fails : 0;
}

typedef struct {
    VkQueue queue;
    VkDeviceMemory mem;
    uint64_t acq_key;
    uint64_t rel_key;
    int use_submit2;
    PFN_vkQueueSubmit2 submit2_fn;
    volatile LONG *order_seq;
    LONG expected_step;
    VkResult result;
} km_worker_arg;

static DWORD WINAPI km_worker_thread(LPVOID p)
{
    km_worker_arg *a = (km_worker_arg *)p;
    uint32_t timeout = 5000;
    VkWin32KeyedMutexAcquireReleaseInfoKHR km = {
        VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
        1, &a->mem, &a->acq_key, &timeout,
        1, &a->mem, &a->rel_key
    };
    if (a->use_submit2 && a->submit2_fn) {
        VkSubmitInfo2 si2 = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km, 0, 0, NULL, 0, NULL, 0, NULL };
        a->result = a->submit2_fn(a->queue, 1, &si2, VK_NULL_HANDLE);
    } else {
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km, 0, NULL, NULL, 0, NULL, 0, NULL };
        a->result = vkQueueSubmit(a->queue, 1, &si, VK_NULL_HANDLE);
    }
    if (a->result == VK_SUCCESS) {
        LONG step = InterlockedIncrement(a->order_seq);
        if (step != a->expected_step) a->result = VK_ERROR_UNKNOWN;
    }
    return 0;
}

typedef struct {
    VkQueue queue;
    VkSemaphore sem;
    uint64_t wait_val;
    uint64_t sig_val;
    VkResult result;
} d3d12_worker_arg;

static DWORD WINAPI d3d12_fence_worker(LPVOID p)
{
    d3d12_worker_arg *a = (d3d12_worker_arg *)p;
    VkPipelineStageFlags stage = VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT;
    VkD3D12FenceSubmitInfoKHR d12 = {
        VK_STRUCTURE_TYPE_D3D12_FENCE_SUBMIT_INFO_KHR, NULL,
        1, &a->wait_val,
        1, &a->sig_val
    };
    VkSubmitInfo si = {
        VK_STRUCTURE_TYPE_SUBMIT_INFO, &d12,
        1, &a->sem, &stage,
        0, NULL,
        1, &a->sem
    };
    a->result = vkQueueSubmit(a->queue, 1, &si, VK_NULL_HANDLE);
    return 0;
}

static int run_child_process_inh(const char *exe, HANDLE h_mem, HANDLE h_sem, HANDLE h_fence, uint32_t mem_size, uint32_t has_pat)
{
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" --child-inh %llx %llx %llx %u %u", exe,
             (unsigned long long)(uintptr_t)h_mem,
             (unsigned long long)(uintptr_t)h_sem,
             (unsigned long long)(uintptr_t)h_fence,
             mem_size, has_pat);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("CreateProcess(--child-inh) failed: %lu\n", GetLastError());
        return -1;
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 30000);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0) { printf("child-inh timed out\n"); return -2; }
    return (int)ec;
}

static int run_child_process_dup(const char *exe, HANDLE h_mem, HANDLE h_sem, HANDLE h_fence, uint32_t mem_size, uint32_t has_pat)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rp = NULL, wp = NULL;
    if (!CreatePipe(&rp, &wp, &sa, 0)) return -1;
    SetHandleInformation(wp, HANDLE_FLAG_INHERIT, 0);

    char cmd[256];
    snprintf(cmd, sizeof cmd, "\"%s\" --child-dup %llx", exe, (unsigned long long)(uintptr_t)rp);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("CreateProcess(--child-dup) failed: %lu\n", GetLastError());
        CloseHandle(rp); CloseHandle(wp);
        return -1;
    }
    CloseHandle(rp);

    HANDLE d_mem = NULL, d_sem = NULL, d_fence = NULL;
    int ok = DuplicateHandle(GetCurrentProcess(), h_mem, pi.hProcess, &d_mem, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (ok && h_sem)
        ok = DuplicateHandle(GetCurrentProcess(), h_sem, pi.hProcess, &d_sem, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (ok && h_fence)
        ok = DuplicateHandle(GetCurrentProcess(), h_fence, pi.hProcess, &d_fence, 0, FALSE, DUPLICATE_SAME_ACCESS);

    xproc_msg msg = {
        (uint64_t)(uintptr_t)d_mem,
        (uint64_t)(uintptr_t)d_sem,
        (uint64_t)(uintptr_t)d_fence,
        mem_size, has_pat
    };
    DWORD bw = 0;
    if (!ok || !WriteFile(wp, &msg, sizeof msg, &bw, NULL) || bw != sizeof msg) {
        printf("DuplicateHandle/WriteFile failed: ok=%d err=%lu\n", ok, GetLastError());
        TerminateProcess(pi.hProcess, 99);
        CloseHandle(wp); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return -2;
    }
    CloseHandle(wp);

    DWORD wr = WaitForSingleObject(pi.hProcess, 30000);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0) { printf("child-dup timed out\n"); return -3; }
    return (int)ec;
}

int main(int argc, char **argv)
{
    if (argc >= 7 && !strcmp(argv[1], "--child-inh")) {
        HANDLE hm = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
        HANDLE hs = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 16);
        HANDLE hf = (HANDLE)(uintptr_t)strtoull(argv[4], NULL, 16);
        uint32_t msz = (uint32_t)strtoul(argv[5], NULL, 10);
        uint32_t hpat = (uint32_t)strtoul(argv[6], NULL, 10);
        return run_child_verify(hm, hs, hf, msz, hpat);
    }
    if (argc >= 3 && !strcmp(argv[1], "--child-dup")) {
        HANDLE rp = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
        xproc_msg msg = { 0 };
        DWORD br = 0;
        if (!ReadFile(rp, &msg, sizeof msg, &br, NULL) || br != sizeof msg) {
            printf("child-dup ReadFile failed: br=%lu err=%lu\n", br, GetLastError());
            CloseHandle(rp);
            return 11;
        }
        CloseHandle(rp);
        return run_child_verify((HANDLE)(uintptr_t)msg.h_mem,
                                (HANDLE)(uintptr_t)msg.h_sem,
                                (HANDLE)(uintptr_t)msg.h_fence,
                                msg.mem_size, msg.has_pattern);
    }

    CHECK(load_vk_global());
    if (fails) return 1;

    HMODULE vk_dll = GetModuleHandleA("vulkan-1.dll");
    if (!vk_dll) vk_dll = LoadLibraryA("vulkan-1.dll");
    CHECK(vk_dll != NULL);

    /* 1. Instance extension advertisement: VK_NV_external_memory_capabilities */
    uint32_t nie = 0;
    CHECK(vkEnumerateInstanceExtensionProperties(NULL, &nie, NULL) == VK_SUCCESS);
    VkExtensionProperties *iexts = (VkExtensionProperties *)calloc(nie + 1, sizeof *iexts);
    CHECK(vkEnumerateInstanceExtensionProperties(NULL, &nie, iexts) == VK_SUCCESS);
    uint32_t nv_caps_ver = 0;
    CHECK(has_ext(iexts, nie, "VK_NV_external_memory_capabilities", &nv_caps_ver) && nv_caps_ver == 1);
    free(iexts);

    const char *inst_exts[] = { "VK_NV_external_memory_capabilities" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "t503", 1, "t503", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 1, inst_exts };
    VkInstance inst = VK_NULL_HANDLE;
    VkResult ir = vkCreateInstance(&ici, NULL, &inst);
    if (ir != VK_SUCCESS) {
        ai.apiVersion = VK_API_VERSION_1_1;
        ir = vkCreateInstance(&ici, NULL, &inst);
    }
    CHECK(ir == VK_SUCCESS && inst != VK_NULL_HANDLE);
    CHECK(load_vk_inst(inst));

    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t qf = 0;
    int has_sem = 0, has_fence = 0, has_sync2 = 0, has_timeline = 0;
    CHECK(pick_phys_dev(inst, &pd, &qf, &has_sem, &has_fence, &has_sync2, &has_timeline));
    if (fails) return 1;

    /* Verify device extension versions */
    uint32_t nde = 0;
    CHECK(vkEnumerateDeviceExtensionProperties(pd, NULL, &nde, NULL) == VK_SUCCESS);
    VkExtensionProperties *dexts_all = (VkExtensionProperties *)calloc(nde + 1, sizeof *dexts_all);
    CHECK(vkEnumerateDeviceExtensionProperties(pd, NULL, &nde, dexts_all) == VK_SUCCESS);
    uint32_t v_khr_km = 0, v_nv_km = 0, v_nv_em = 0, v_nv_emw = 0;
    CHECK(has_ext(dexts_all, nde, "VK_KHR_win32_keyed_mutex", &v_khr_km) && v_khr_km == 1);
    CHECK(has_ext(dexts_all, nde, "VK_NV_win32_keyed_mutex", &v_nv_km) && v_nv_km == 2);
    CHECK(has_ext(dexts_all, nde, "VK_NV_external_memory", &v_nv_em) && v_nv_em == 1);
    CHECK(has_ext(dexts_all, nde, "VK_NV_external_memory_win32", &v_nv_emw) && v_nv_emw == 1);
    int has_khr_sync2 = has_ext(dexts_all, nde, "VK_KHR_synchronization2", NULL);
    int has_khr_timeline = has_ext(dexts_all, nde, "VK_KHR_timeline_semaphore", NULL);
    free(dexts_all);

    VkPhysicalDeviceProperties pd_props;
    vkGetPhysicalDeviceProperties(pd, &pd_props);

    int can_sem_opaque = 0, can_fence_opaque = 0;
    if (has_sem) {
        VkPhysicalDeviceExternalSemaphoreInfo esi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_SEMAPHORE_INFO, NULL,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkExternalSemaphoreProperties esp = { VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES, NULL, 0, 0, 0 };
        vkGetPhysicalDeviceExternalSemaphoreProperties(pd, &esi, &esp);
        if ((esp.externalSemaphoreFeatures & (VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT)) ==
            (VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT))
            can_sem_opaque = 1;
    }
    if (has_fence) {
        VkPhysicalDeviceExternalFenceInfo efi = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_FENCE_INFO, NULL,
            VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkExternalFenceProperties efp = { VK_STRUCTURE_TYPE_EXTERNAL_FENCE_PROPERTIES, NULL, 0, 0, 0 };
        vkGetPhysicalDeviceExternalFenceProperties(pd, &efi, &efp);
        if ((efp.externalFenceFeatures & (VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT)) ==
            (VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT))
            can_fence_opaque = 1;
    }
    printf("GPU: %s (api=%u.%u) opaque_sem=%d opaque_fence=%d sync2=%d timeline=%d\n",
           pd_props.deviceName, VK_VERSION_MAJOR(pd_props.apiVersion), VK_VERSION_MINOR(pd_props.apiVersion),
           can_sem_opaque, can_fence_opaque, has_sync2, has_timeline);

    /* 2. VK_NV_external_memory_capabilities: vkGetPhysicalDeviceExternalImageFormatPropertiesNV */
    PFN_vkGetPhysicalDeviceExternalImageFormatPropertiesNV pGetExtImgNV =
        (PFN_vkGetPhysicalDeviceExternalImageFormatPropertiesNV)gipa(inst, "vkGetPhysicalDeviceExternalImageFormatPropertiesNV");
    CHECK(pGetExtImgNV != NULL);
    CHECK(GetProcAddress(vk_dll, "vkGetPhysicalDeviceExternalImageFormatPropertiesNV") != NULL);
    if (pGetExtImgNV) {
        VkExternalImageFormatPropertiesNV eip = { 0 };
        CHECK(pGetExtImgNV(pd, VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
                           VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT, 0,
                           0, &eip) == VK_SUCCESS);
        CHECK(eip.imageFormatProperties.maxExtent.width > 0);
        CHECK(eip.externalMemoryFeatures == 0);

        memset(&eip, 0, sizeof eip);
        CHECK(pGetExtImgNV(pd, VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
                           VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT, 0,
                           VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV, &eip) == VK_SUCCESS);
        CHECK(eip.imageFormatProperties.maxExtent.width > 0);
        CHECK((eip.externalMemoryFeatures & (VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT_NV | VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT_NV)) != 0);
        CHECK((eip.compatibleHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV) != 0);
        CHECK((eip.compatibleHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV) != 0);
        CHECK((eip.compatibleHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_BIT_NV) != 0);
        CHECK((eip.compatibleHandleTypes & VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_KMT_BIT_NV) != 0);

        memset(&eip, 0, sizeof eip);
        CHECK(pGetExtImgNV(pd, VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
                           VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, 0,
                           VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV, &eip) == VK_SUCCESS);
        /* Multi-bit NV handleType must fail */
        CHECK(pGetExtImgNV(pd, VK_FORMAT_R8G8B8A8_UNORM, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_OPTIMAL,
                           VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, 0, 0x3, &eip) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    }

    /* 3. Create primary device (KHR external + keyed mutex + timeline/sync2) and NV device */
    const char *dexts1[8];
    uint32_t nd1 = 0;
    dexts1[nd1++] = "VK_KHR_external_memory_win32";
    dexts1[nd1++] = "VK_KHR_win32_keyed_mutex";
    dexts1[nd1++] = "VK_NV_win32_keyed_mutex";
    if (has_sem) dexts1[nd1++] = "VK_KHR_external_semaphore_win32";
    if (has_fence) dexts1[nd1++] = "VK_KHR_external_fence_win32";
    int use_vk13_sync2 = (pd_props.apiVersion >= VK_API_VERSION_1_3 && ai.apiVersion >= VK_API_VERSION_1_3);
    int use_vk12_tl = (pd_props.apiVersion >= VK_API_VERSION_1_2 && ai.apiVersion >= VK_API_VERSION_1_2);
    if (!use_vk13_sync2 && has_khr_sync2) dexts1[nd1++] = "VK_KHR_synchronization2";
    if (!use_vk12_tl && has_khr_timeline) dexts1[nd1++] = "VK_KHR_timeline_semaphore";

    VkPhysicalDeviceSynchronization2Features sync2_feat = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES, NULL, VK_TRUE };
    VkPhysicalDeviceTimelineSemaphoreFeatures tl_feat = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, NULL, VK_TRUE };
    void *d1_pnext = NULL;
    if (has_timeline && (use_vk12_tl || has_khr_timeline)) { tl_feat.pNext = d1_pnext; d1_pnext = &tl_feat; }
    if (has_sync2 && (use_vk13_sync2 || has_khr_sync2)) { sync2_feat.pNext = d1_pnext; d1_pnext = &sync2_feat; }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qf, 1, &prio };
    VkDeviceCreateInfo dci1 = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, d1_pnext, 0, 1, &qci, 0, NULL, nd1, dexts1, NULL };
    VkDevice dev1 = VK_NULL_HANDLE;
    CHECK(vkCreateDevice(pd, &dci1, NULL, &dev1) == VK_SUCCESS);
    VkQueue q1 = VK_NULL_HANDLE;
    vkGetDeviceQueue(dev1, qf, 0, &q1);

    /* Second device for cross-device keyed mutex + NV external memory */
    const char *dexts2[] = {
        "VK_KHR_external_memory_win32",
        "VK_KHR_win32_keyed_mutex",
        "VK_NV_win32_keyed_mutex",
        "VK_NV_external_memory",
        "VK_NV_external_memory_win32",
    };
    VkDeviceCreateInfo dci2 = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 5, dexts2, NULL };
    VkDevice dev2 = VK_NULL_HANDLE;
    CHECK(vkCreateDevice(pd, &dci2, NULL, &dev2) == VK_SUCCESS);
    VkQueue q2 = VK_NULL_HANDLE;
    vkGetDeviceQueue(dev2, qf, 0, &q2);

    PFN_vkGetMemoryWin32HandleKHR pGetMemKHR = (PFN_vkGetMemoryWin32HandleKHR)vkGetDeviceProcAddr(dev1, "vkGetMemoryWin32HandleKHR");
    PFN_vkGetMemoryWin32HandleNV pGetMemNV = (PFN_vkGetMemoryWin32HandleNV)vkGetDeviceProcAddr(dev2, "vkGetMemoryWin32HandleNV");
    CHECK(pGetMemKHR != NULL);
    CHECK(pGetMemNV != NULL);
    CHECK(vkGetDeviceProcAddr(dev1, "vkGetMemoryWin32HandleNV") == NULL); /* not enabled on dev1 */
    CHECK(gipa(inst, "vkGetMemoryWin32HandleNV") != NULL);
    CHECK(GetProcAddress(vk_dll, "vkGetMemoryWin32HandleNV") != NULL);

    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(pd, &mp);

    /* 4. Cross-process KMT_NT_KIND test: CreateProcess inheritance + DuplicateHandle */
    {
        VkExternalMemoryBufferCreateInfo embci = {
            VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkBufferCreateInfo bci = {
            VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &embci, 0, 4096,
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_SHARING_MODE_EXCLUSIVE, 0, NULL
        };
        VkBuffer buf1 = VK_NULL_HANDLE;
        CHECK(vkCreateBuffer(dev1, &bci, NULL, &buf1) == VK_SUCCESS);
        VkMemoryRequirements mr;
        vkGetBufferMemoryRequirements(dev1, buf1, &mr);
        uint32_t mt = pick_mem_type(&mp, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        CHECK(mt != 0xFFFFFFFFu);

        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; /* inheritable NT handle */
        VkExportMemoryWin32HandleInfoKHR ew = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
            &sa, GENERIC_ALL, NULL
        };
        VkExportMemoryAllocateInfo exp = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ew,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, mr.size, mt };
        VkDeviceMemory mem1 = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev1, &mai, NULL, &mem1) == VK_SUCCESS);
        CHECK(vkBindBufferMemory(dev1, buf1, mem1, 0) == VK_SUCCESS);

        uint32_t has_pat = 0;
        if (mp.memoryTypes[mt].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) {
            void *mapped = NULL;
            if (vkMapMemory(dev1, mem1, 0, 64, 0, &mapped) == VK_SUCCESS && mapped) {
                uint32_t *w = (uint32_t *)mapped;
                w[0] = 0x503A503Au; w[1] = 0xCAFEBABEu; w[2] = 0x12345678u; w[3] = 0xDEADBEEFu;
                vkUnmapMemory(dev1, mem1);
                has_pat = 1;
            }
        }

        VkMemoryGetWin32HandleInfoKHR ghi = {
            VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem1,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        HANDLE h_nt = NULL;
        CHECK(pGetMemKHR(dev1, &ghi, &h_nt) == VK_SUCCESS && h_nt != NULL);

        /* Attach private_runtime_data via D3DKMTEscape(0x80000000) before cross-process transfer */
        HMODULE gdi = LoadLibraryA("gdi32.dll");
        kmt_fn pKmtEnum = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters");
        kmt_fn pKmtCloseAd = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
        kmt_fn pKmtCreateDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateDevice");
        kmt_fn pKmtDestroyDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyDevice");
        kmt_fn pKmtOpenResNt = (kmt_fn)GetProcAddress(gdi, "D3DKMTOpenResourceFromNtHandle");
        kmt_fn pKmtDestroyAlloc2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyAllocation2");
        kmt_fn pKmtEscape = (kmt_fn)GetProcAddress(gdi, "D3DKMTEscape");
        KMT_ENUMADAPTERS ea = { 0 };
        CHECK(pKmtEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
        UINT hAd = ea.Adapters[0].hAdapter;
        KMT_CREATEDEVICE cd = { 0 }; cd.hAdapter = hAd;
        CHECK(pKmtCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);
        UINT hKmtDev = cd.hDevice;

        KMT_OPENALLOCATIONINFO2 oai = { 0 };
        KMT_OPENRESOURCEFROMNTHANDLE ornt = { 0 };
        ornt.hDevice = hKmtDev;
        ornt.hNtHandle = h_nt;
        ornt.NumAllocations = 1;
        ornt.pOpenAllocationInfo2 = &oai;
        CHECK(pKmtOpenResNt(&ornt) == ST_SUCCESS && ornt.hResource != 0);

        BYTE meta[264];
        fill_meta(meta, sizeof meta);
        KMT_ESCAPE esc = { hAd, hKmtDev, 0x80000000u, 0, meta, sizeof meta, ornt.hResource };
        CHECK(pKmtEscape(&esc) == ST_SUCCESS);
        KMT_DESTROYALLOCATION2 da = { hKmtDev, ornt.hResource, NULL, 0, 0 };
        CHECK(pKmtDestroyAlloc2(&da) == ST_SUCCESS);
        CHECK(pKmtDestroyDev(&hKmtDev) == ST_SUCCESS);
        CHECK(pKmtCloseAd(&hAd) == ST_SUCCESS);

        /* Export inheritable semaphore and fence NT handles (when ICD supports opaque fd export) */
        HANDLE h_sem = NULL, h_fence = NULL;
        VkSemaphore sem1 = VK_NULL_HANDLE;
        VkFence fence1 = VK_NULL_HANDLE;
        if (can_sem_opaque) {
            PFN_vkGetSemaphoreWin32HandleKHR pGetSem = (PFN_vkGetSemaphoreWin32HandleKHR)vkGetDeviceProcAddr(dev1, "vkGetSemaphoreWin32HandleKHR");
            VkExportSemaphoreWin32HandleInfoKHR esw = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_WIN32_HANDLE_INFO_KHR, NULL, &sa, GENERIC_ALL, NULL };
            VkExportSemaphoreCreateInfo esci = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, &esw, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &esci, 0 };
            CHECK(vkCreateSemaphore(dev1, &sci, NULL, &sem1) == VK_SUCCESS);
            if (sem1 != VK_NULL_HANDLE) {
                VkSemaphoreGetWin32HandleInfoKHR sgi = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR, NULL, sem1, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                CHECK(pGetSem(dev1, &sgi, &h_sem) == VK_SUCCESS && h_sem != NULL);
            }
        }
        if (can_fence_opaque) {
            PFN_vkGetFenceWin32HandleKHR pGetFence = (PFN_vkGetFenceWin32HandleKHR)vkGetDeviceProcAddr(dev1, "vkGetFenceWin32HandleKHR");
            VkExportFenceWin32HandleInfoKHR efw = { VK_STRUCTURE_TYPE_EXPORT_FENCE_WIN32_HANDLE_INFO_KHR, NULL, &sa, GENERIC_ALL, NULL };
            VkExportFenceCreateInfo efci = { VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, &efw, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &efci, 0 };
            CHECK(vkCreateFence(dev1, &fci, NULL, &fence1) == VK_SUCCESS);
            if (fence1 != VK_NULL_HANDLE) {
                VkFenceGetWin32HandleInfoKHR fgi = { VK_STRUCTURE_TYPE_FENCE_GET_WIN32_HANDLE_INFO_KHR, NULL, fence1, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
                CHECK(pGetFence(dev1, &fgi, &h_fence) == VK_SUCCESS && h_fence != NULL);
            }
        }

        char exe[MAX_PATH];
        GetModuleFileNameA(NULL, exe, sizeof exe);
        int rc_inh = run_child_process_inh(exe, h_nt, h_sem, h_fence, (uint32_t)mr.size, has_pat);
        CHECK(rc_inh == 0);
        int rc_dup = run_child_process_dup(exe, h_nt, h_sem, h_fence, (uint32_t)mr.size, has_pat);
        CHECK(rc_dup == 0);

        /* 5. VK_KHR_win32_keyed_mutex + VK_NV_win32_keyed_mutex on dev1 <-> dev2 */
        VkImportMemoryWin32HandleInfoKHR imp2 = {
            VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_nt, NULL
        };
        VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp2, mr.size, mt };
        VkDeviceMemory mem2 = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev2, &mai2, NULL, &mem2) == VK_SUCCESS);

        /* Multi-threaded 0 -> 1 -> 2 -> 3 handoff via vkQueueSubmit */
        volatile LONG order_seq = 0;
        km_worker_arg w1 = { q2, mem2, 1, 2, 0, NULL, &order_seq, 1, VK_ERROR_UNKNOWN };
        km_worker_arg w2 = { q1, mem1, 2, 3, 0, NULL, &order_seq, 2, VK_ERROR_UNKNOWN };
        HANDLE t1 = CreateThread(NULL, 0, km_worker_thread, &w1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, km_worker_thread, &w2, 0, NULL);
        CHECK(t1 && t2);
        Sleep(25);
        CHECK(InterlockedCompareExchange(&order_seq, 0, 0) == 0); /* neither worker can proceed before 0 -> 1 */

        VkFence user_fence = VK_NULL_HANDLE;
        VkFenceCreateInfo ufci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        CHECK(vkCreateFence(dev1, &ufci, NULL, &user_fence) == VK_SUCCESS);
        uint64_t k0 = 0, k1 = 1;
        uint32_t inf = 0xFFFFFFFFu;
        VkWin32KeyedMutexAcquireReleaseInfoKHR km01 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &mem1, &k0, &inf,
            1, &mem1, &k1
        };
        VkSubmitInfo si01 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km01, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q1, 1, &si01, user_fence) == VK_SUCCESS);
        CHECK(vkWaitForFences(dev1, 1, &user_fence, VK_TRUE, 5000000000ULL) == VK_SUCCESS);
        vkDestroyFence(dev1, user_fence, NULL);

        CHECK(WaitForSingleObject(t1, 10000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0);
        CloseHandle(t1); CloseHandle(t2);
        CHECK(w1.result == VK_SUCCESS && w2.result == VK_SUCCESS);
        CHECK(order_seq == 2);

        /* Acquire key 3 -> release back to 0 */
        uint64_t k3 = 3;
        uint32_t to0 = 0;
        VkWin32KeyedMutexAcquireReleaseInfoKHR km30 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &mem2, &k3, &to0,
            1, &mem2, &k0
        };
        VkSubmitInfo si30 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km30, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q2, 1, &si30, VK_NULL_HANDLE) == VK_SUCCESS);

        /* VK_TIMEOUT on wrong key without deadlock */
        uint64_t k_wrong = 99;
        uint32_t to20 = 20;
        VkWin32KeyedMutexAcquireReleaseInfoKHR km_bad = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &mem1, &k_wrong, &to20,
            0, NULL, NULL
        };
        VkSubmitInfo si_bad = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km_bad, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q1, 1, &si_bad, VK_NULL_HANDLE) == VK_TIMEOUT);

        /* Rollback test: acquire [mem1(key=0), memB(key=77)] must time out AND roll back mem1 */
        VkExportMemoryAllocateInfo expB = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkMemoryAllocateInfo maiB = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &expB, mr.size, mt };
        VkDeviceMemory memB = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev1, &maiB, NULL, &memB) == VK_SUCCESS);
        VkDeviceMemory pair_m[2] = { mem1, memB };
        uint64_t pair_k[2] = { 0, 77 };
        uint32_t pair_t[2] = { 100, 20 };
        VkWin32KeyedMutexAcquireReleaseInfoKHR km_rb = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            2, pair_m, pair_k, pair_t,
            0, NULL, NULL
        };
        VkSubmitInfo si_rb = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km_rb, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q1, 1, &si_rb, VK_NULL_HANDLE) == VK_TIMEOUT);
        /* mem1 must still be acquirable at key 0 immediately! */
        VkWin32KeyedMutexAcquireReleaseInfoKHR km_check = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &mem1, &k0, &to0,
            1, &mem1, &k0
        };
        VkSubmitInfo si_check = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km_check, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q1, 1, &si_check, VK_NULL_HANDLE) == VK_SUCCESS);
        vkFreeMemory(dev1, memB, NULL);

        /* VK_NV_win32_keyed_mutex (0 -> 7 -> 0 + VK_TIMEOUT) */
        uint64_t k7 = 7;
        VkWin32KeyedMutexAcquireReleaseInfoNV kmnv1 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV, NULL,
            1, &mem1, &k0, &to0,
            1, &mem1, &k7
        };
        VkSubmitInfo sinv1 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &kmnv1, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q1, 1, &sinv1, VK_NULL_HANDLE) == VK_SUCCESS);
        VkWin32KeyedMutexAcquireReleaseInfoNV kmnv_bad = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV, NULL,
            1, &mem2, &k0, &to20,
            0, NULL, NULL
        };
        VkSubmitInfo sinv_bad = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &kmnv_bad, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q2, 1, &sinv_bad, VK_NULL_HANDLE) == VK_TIMEOUT);
        VkWin32KeyedMutexAcquireReleaseInfoNV kmnv2 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV, NULL,
            1, &mem2, &k7, &to0,
            1, &mem2, &k0
        };
        VkSubmitInfo sinv2 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &kmnv2, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q2, 1, &sinv2, VK_NULL_HANDLE) == VK_SUCCESS);

        /* vkQueueSubmit2 / vkQueueSubmit2KHR with keyed mutex */
        PFN_vkQueueSubmit2 pSubmit2 = NULL;
        if (has_sync2) {
            pSubmit2 = (PFN_vkQueueSubmit2)vkGetDeviceProcAddr(dev1, use_vk13_sync2 ? "vkQueueSubmit2" : "vkQueueSubmit2KHR");
        }
        if (pSubmit2) {
            volatile LONG s2_seq = 0;
            km_worker_arg sw1 = { q1, mem1, 11, 12, 1, pSubmit2, &s2_seq, 1, VK_ERROR_UNKNOWN };
            HANDLE st1 = CreateThread(NULL, 0, km_worker_thread, &sw1, 0, NULL);
            CHECK(st1 != NULL);
            Sleep(20);
            CHECK(InterlockedCompareExchange(&s2_seq, 0, 0) == 0);
            uint64_t k11 = 11, k12 = 12;
            VkWin32KeyedMutexAcquireReleaseInfoKHR km_s2 = {
                VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
                1, &mem1, &k0, &inf,
                1, &mem1, &k11
            };
            VkSubmitInfo2 si2 = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km_s2, 0, 0, NULL, 0, NULL, 0, NULL };
            CHECK(pSubmit2(q1, 1, &si2, VK_NULL_HANDLE) == VK_SUCCESS);
            CHECK(WaitForSingleObject(st1, 10000) == WAIT_OBJECT_0);
            CloseHandle(st1);
            CHECK(sw1.result == VK_SUCCESS && s2_seq == 1);
            VkWin32KeyedMutexAcquireReleaseInfoKHR km_s2_bad = {
                VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
                1, &mem1, &k_wrong, &to20,
                0, NULL, NULL
            };
            VkSubmitInfo2 si2_bad = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km_s2_bad, 0, 0, NULL, 0, NULL, 0, NULL };
            CHECK(pSubmit2(q1, 1, &si2_bad, VK_NULL_HANDLE) == VK_TIMEOUT);
            VkWin32KeyedMutexAcquireReleaseInfoKHR km_s2_back = {
                VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
                1, &mem1, &k12, &to0,
                1, &mem1, &k0
            };
            VkSubmitInfo2 si2_back = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km_s2_back, 0, 0, NULL, 0, NULL, 0, NULL };
            CHECK(pSubmit2(q1, 1, &si2_back, VK_NULL_HANDLE) == VK_SUCCESS);
        }

        vkFreeMemory(dev2, mem2, NULL);
        CloseHandle(h_nt);
        if (h_sem) CloseHandle(h_sem);
        if (h_fence) CloseHandle(h_fence);
        if (sem1) vkDestroySemaphore(dev1, sem1, NULL);
        if (fence1) vkDestroyFence(dev1, fence1, NULL);
        vkDestroyBuffer(dev1, buf1, NULL);
        vkFreeMemory(dev1, mem1, NULL);
    }

    /* 6. VkD3D12FenceSubmitInfoKHR on vkQueueSubmit with timeline semaphore */
    if (has_timeline && (use_vk12_tl || has_khr_timeline)) {
        PFN_vkGetSemaphoreCounterValue pGetVal = (PFN_vkGetSemaphoreCounterValue)vkGetDeviceProcAddr(
            dev1, use_vk12_tl ? "vkGetSemaphoreCounterValue" : "vkGetSemaphoreCounterValueKHR");
        PFN_vkWaitSemaphores pWaitSems = (PFN_vkWaitSemaphores)vkGetDeviceProcAddr(
            dev1, use_vk12_tl ? "vkWaitSemaphores" : "vkWaitSemaphoresKHR");
        PFN_vkSignalSemaphore pSigSem = (PFN_vkSignalSemaphore)vkGetDeviceProcAddr(
            dev1, use_vk12_tl ? "vkSignalSemaphore" : "vkSignalSemaphoreKHR");
        CHECK(pGetVal != NULL && pWaitSems != NULL && pSigSem != NULL);

        VkSemaphoreTypeCreateInfo stci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 1 };
        VkExportSemaphoreCreateInfo esci = {
            VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, &stci,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE_BIT
        };
        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, can_sem_opaque ? (void *)&esci : (void *)&stci, 0 };
        VkSemaphore tl_sem = VK_NULL_HANDLE;
        CHECK(vkCreateSemaphore(dev1, &sci, NULL, &tl_sem) == VK_SUCCESS);

        uint64_t wait_v = 1, sig_v = 5;
        VkPipelineStageFlags stage = VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT;
        VkD3D12FenceSubmitInfoKHR d12 = {
            VK_STRUCTURE_TYPE_D3D12_FENCE_SUBMIT_INFO_KHR, NULL,
            1, &wait_v,
            1, &sig_v
        };
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &d12, 1, &tl_sem, &stage, 0, NULL, 1, &tl_sem };
        CHECK(vkQueueSubmit(q1, 1, &si, VK_NULL_HANDLE) == VK_SUCCESS);

        VkSemaphoreWaitInfo wi = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &tl_sem, &sig_v };
        CHECK(pWaitSems(dev1, &wi, 5000000000ULL) == VK_SUCCESS);
        uint64_t cur = 0;
        CHECK(pGetVal(dev1, tl_sem, &cur) == VK_SUCCESS && cur == 5);

        /* Wait-before-signal: submit wait(10)->signal(15) via VkD3D12FenceSubmitInfoKHR, then signal 10 from host */
        d3d12_worker_arg dw = { q1, tl_sem, 10, 15, VK_ERROR_UNKNOWN };
        HANDLE dt = CreateThread(NULL, 0, d3d12_fence_worker, &dw, 0, NULL);
        CHECK(dt != NULL);
        Sleep(20);
        VkSemaphoreSignalInfo ssi = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, tl_sem, 10 };
        CHECK(pSigSem(dev1, &ssi) == VK_SUCCESS);
        CHECK(WaitForSingleObject(dt, 10000) == WAIT_OBJECT_0);
        CloseHandle(dt);
        CHECK(dw.result == VK_SUCCESS);
        uint64_t v15 = 15;
        VkSemaphoreWaitInfo wi15 = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &tl_sem, &v15 };
        CHECK(pWaitSems(dev1, &wi15, 5000000000ULL) == VK_SUCCESS);
        CHECK(pGetVal(dev1, tl_sem, &cur) == VK_SUCCESS && cur == 15);
        vkDestroySemaphore(dev1, tl_sem, NULL);
    }

    /* 7. VK_NV_external_memory + VK_NV_external_memory_win32: NT & KMT export + NV import */
    {
        VkExternalMemoryImageCreateInfoNV nv_img_ci = {
            VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO_NV, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV | VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV
        };
        VkImageCreateInfo ici_nv = {
            VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, &nv_img_ci, 0, VK_IMAGE_TYPE_2D,
            VK_FORMAT_R8G8B8A8_UNORM, { 64, 64, 1 }, 1, 1, VK_SAMPLE_COUNT_1_BIT,
            VK_IMAGE_TILING_OPTIMAL, VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
            VK_SHARING_MODE_EXCLUSIVE, 0, NULL, VK_IMAGE_LAYOUT_UNDEFINED
        };
        VkImage img_nv = VK_NULL_HANDLE;
        CHECK(vkCreateImage(dev2, &ici_nv, NULL, &img_nv) == VK_SUCCESS);
        VkMemoryRequirements mr;
        vkGetImageMemoryRequirements(dev2, img_nv, &mr);
        uint32_t mt = pick_mem_type(&mp, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        CHECK(mt != 0xFFFFFFFFu);

        VkExportMemoryWin32HandleInfoNV ew_nv = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_NV, NULL,
            NULL, GENERIC_ALL
        };
        VkExportMemoryAllocateInfoNV exp_nv = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO_NV, &ew_nv,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV | VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV
        };
        VkMemoryDedicatedAllocateInfo ded_nv = {
            VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, &exp_nv, img_nv, VK_NULL_HANDLE
        };
        VkMemoryAllocateInfo mai_nv = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ded_nv, mr.size, mt };
        VkDeviceMemory mem_nv = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev2, &mai_nv, NULL, &mem_nv) == VK_SUCCESS);
        CHECK(vkBindImageMemory(dev2, img_nv, mem_nv, 0) == VK_SUCCESS);

        /* Multi-bit NV handleType must fail */
        HANDLE h_bad = NULL;
        CHECK(pGetMemNV(dev2, mem_nv, 0x3, &h_bad) == VK_ERROR_INVALID_EXTERNAL_HANDLE);

        /* Export NT handle and import via VkImportMemoryWin32HandleInfoNV */
        HANDLE h_nv_nt = NULL;
        CHECK(pGetMemNV(dev2, mem_nv, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV, &h_nv_nt) == VK_SUCCESS && h_nv_nt != NULL);

        VkImage img_imp = VK_NULL_HANDLE;
        CHECK(vkCreateImage(dev2, &ici_nv, NULL, &img_imp) == VK_SUCCESS);
        VkImportMemoryWin32HandleInfoNV imp_nv = {
            VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_NV, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV, h_nv_nt
        };
        VkMemoryDedicatedAllocateInfo ded_imp = {
            VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, &imp_nv, img_imp, VK_NULL_HANDLE
        };
        VkMemoryAllocateInfo mai_imp = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ded_imp, mr.size, mt };
        VkDeviceMemory mem_imp = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev2, &mai_imp, NULL, &mem_imp) == VK_SUCCESS);
        CHECK(vkBindImageMemory(dev2, img_imp, mem_imp, 0) == VK_SUCCESS);

        /* Shared keyed mutex works across NV export -> NV import */
        uint64_t k0 = 0, k5 = 5;
        uint32_t to0 = 0;
        VkWin32KeyedMutexAcquireReleaseInfoNV kma = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV, NULL,
            1, &mem_nv, &k0, &to0,
            1, &mem_nv, &k5
        };
        VkSubmitInfo sia = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &kma, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q2, 1, &sia, VK_NULL_HANDLE) == VK_SUCCESS);
        VkWin32KeyedMutexAcquireReleaseInfoNV kmb = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_NV, NULL,
            1, &mem_imp, &k5, &to0,
            1, &mem_imp, &k0
        };
        VkSubmitInfo sib = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &kmb, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q2, 1, &sib, VK_NULL_HANDLE) == VK_SUCCESS);
        /* Batched submitCount=2 immediate handoff (0 -> 5 -> 0 with timeout=0) */
        VkSubmitInfo si_pair[2] = { sia, sib };
        CHECK(vkQueueSubmit(q2, 2, si_pair, VK_NULL_HANDLE) == VK_SUCCESS);

        vkDestroyImage(dev2, img_imp, NULL);
        vkFreeMemory(dev2, mem_imp, NULL);
        CloseHandle(h_nv_nt);

        /* Export KMT handle and import via VkImportMemoryWin32HandleInfoNV */
        HANDLE h_nv_kmt = NULL;
        CHECK(pGetMemNV(dev2, mem_nv, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV, &h_nv_kmt) == VK_SUCCESS && h_nv_kmt != NULL);
        VkImage img_kmt = VK_NULL_HANDLE;
        CHECK(vkCreateImage(dev2, &ici_nv, NULL, &img_kmt) == VK_SUCCESS);
        VkImportMemoryWin32HandleInfoNV imp_kmt = {
            VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_NV, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV, h_nv_kmt
        };
        VkMemoryDedicatedAllocateInfo ded_kmt = {
            VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, &imp_kmt, img_kmt, VK_NULL_HANDLE
        };
        VkMemoryAllocateInfo mai_kmt = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ded_kmt, mr.size, mt };
        VkDeviceMemory mem_kmt = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev2, &mai_kmt, NULL, &mem_kmt) == VK_SUCCESS);
        CHECK(vkBindImageMemory(dev2, img_kmt, mem_kmt, 0) == VK_SUCCESS);

        vkDestroyImage(dev2, img_kmt, NULL);
        vkFreeMemory(dev2, mem_kmt, NULL);
        vkDestroyImage(dev2, img_nv, NULL);
        vkFreeMemory(dev2, mem_nv, NULL);
    }

    vkDestroyDevice(dev2, NULL);
    vkDestroyDevice(dev1, NULL);
    vkDestroyInstance(inst, NULL);

    if (fails) {
        printf("VK_KEYED_MUTEX_XPROC_503 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("VK_KEYED_MUTEX_XPROC_503 OK\n");
    return 0;
}
