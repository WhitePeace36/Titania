#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "vk_common.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

#define VK_GLOBAL_FUNCS(X) \
    X(vkCreateInstance)
#define VK_INST_FUNCS(X) \
    X(vkDestroyInstance) \
    X(vkEnumeratePhysicalDevices) \
    X(vkEnumerateDeviceExtensionProperties) \
    X(vkGetPhysicalDeviceMemoryProperties) \
    X(vkGetPhysicalDeviceQueueFamilyProperties) \
    X(vkCreateDevice) \
    X(vkGetDeviceProcAddr) \
    X(vkDestroyDevice) \
    X(vkGetDeviceQueue) \
    X(vkCreateBuffer) \
    X(vkDestroyBuffer) \
    X(vkGetBufferMemoryRequirements) \
    X(vkBindBufferMemory) \
    X(vkAllocateMemory) \
    X(vkFreeMemory) \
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
typedef NTSTATUS (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);

#define ST_SUCCESS           ((NTSTATUS)0x00000000)
#define ST_ABANDONED_WAIT_0  ((NTSTATUS)0x00000080)
#define ST_TIMEOUT           ((NTSTATUS)0x00000102)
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
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} KMT_OA;
typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle, hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} KMT_CREATEKM2;
typedef struct { UINT hKeyedMutex; } KMT_DESTROYKM;
typedef struct { HANDLE hNtHandle; UINT hKeyedMutex; void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize; } KMT_OPENKM_NT;
typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    const LARGE_INTEGER *pTimeout;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_ACQKM2;
typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_RELKM2;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
    UINT64 GpuVirtualAddress;
    ULONG_PTR Priority;
    ULONG_PTR Reserved[5];
} KMT_ALLOCINFO2;
typedef struct {
    UINT hDevice, hResource, hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCINFO2 *pAllocationInfo2;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; UINT Flags; } KMT_DESTROYALLOC2;
typedef struct { UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT64 GpuVirtualAddress; ULONG_PTR Reserved[6]; } KMT_OPENALLOC2;
typedef struct {
    UINT hDevice; HANDLE hNtHandle; UINT NumAllocations;
    KMT_OPENALLOC2 *pOpenAllocationInfo2;
    UINT PrivateRuntimeDataSize; void *pPrivateRuntimeData;
    UINT ResourcePrivateDriverDataSize; void *pResourcePrivateDriverData;
    UINT TotalPrivateDriverDataBufferSize; void *pTotalPrivateDriverDataBuffer;
    UINT hResource, hKeyedMutex;
    void *pKeyedMutexPrivateRuntimeData; UINT KeyedMutexPrivateRuntimeDataSize;
    UINT hSyncObject;
} KMT_OPENRES_NT;

typedef struct {
    UINT hDevice;
    UINT _pad;
    UINT Type;
    UINT Flags;
    UINT64 Data[8];
    UINT SharedHandle;
    UINT _pad2;
    UINT hSyncObject;
    UINT _pad3;
} KMT_CREATESYNC2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC;

typedef struct {
    kmt_fn pEnum, pCloseAd, pCreateDev, pDestroyDev;
    kmt_fn pCreateKm2, pDestroyKm, pOpenKmNt, pAcqKm2, pRelKm2;
    kmt_fn pCreateAlloc2, pDestroyAlloc2, pOpenResNt;
    kmt_fn pCreateSync2, pDestroySync;
    kmt_share_fn pShare;
} KmtApi;

static int load_kmt(KmtApi *k)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    if (!g) return 0;
    k->pEnum          = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    k->pCloseAd       = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    k->pCreateDev     = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    k->pDestroyDev    = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    k->pCreateKm2     = (kmt_fn)GetProcAddress(g, "D3DKMTCreateKeyedMutex2");
    k->pDestroyKm     = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyKeyedMutex");
    k->pOpenKmNt      = (kmt_fn)GetProcAddress(g, "D3DKMTOpenKeyedMutexFromNtHandle");
    k->pAcqKm2        = (kmt_fn)GetProcAddress(g, "D3DKMTAcquireKeyedMutex2");
    k->pRelKm2        = (kmt_fn)GetProcAddress(g, "D3DKMTReleaseKeyedMutex2");
    k->pCreateAlloc2  = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation2");
    k->pDestroyAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    k->pOpenResNt     = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResourceFromNtHandle");
    k->pCreateSync2   = (kmt_fn)GetProcAddress(g, "D3DKMTCreateSynchronizationObject2");
    k->pDestroySync   = (kmt_fn)GetProcAddress(g, "D3DKMTDestroySynchronizationObject");
    k->pShare         = (kmt_share_fn)(void *)GetProcAddress(g, "D3DKMTShareObjects");
    return k->pEnum && k->pCloseAd && k->pCreateDev && k->pDestroyDev &&
           k->pCreateKm2 && k->pDestroyKm && k->pOpenKmNt && k->pAcqKm2 && k->pRelKm2 &&
           k->pCreateAlloc2 && k->pDestroyAlloc2 && k->pOpenResNt &&
           k->pCreateSync2 && k->pDestroySync && k->pShare;
}

static UINT open_km_from_nt_bundle(const KmtApi *k, UINT hDev, HANDLE hNt, void *km_rt, UINT *km_rt_sz)
{
    KMT_OPENALLOC2 oai = { 0 };
    KMT_OPENRES_NT o = { 0 };
    o.hDevice = hDev;
    o.hNtHandle = hNt;
    o.NumAllocations = 1;
    o.pOpenAllocationInfo2 = &oai;
    o.pKeyedMutexPrivateRuntimeData = km_rt;
    o.KeyedMutexPrivateRuntimeDataSize = km_rt_sz ? *km_rt_sz : 0;
    if (k->pOpenResNt(&o) != ST_SUCCESS || !o.hKeyedMutex) return 0;
    if (km_rt_sz) *km_rt_sz = o.KeyedMutexPrivateRuntimeDataSize;
    if (o.hResource) { KMT_DESTROYALLOC2 da = { hDev, o.hResource, NULL, 0, 0 }; k->pDestroyAlloc2(&da); }
    if (o.hSyncObject) { KMT_DESTROYSYNC ds = { o.hSyncObject }; k->pDestroySync(&ds); }
    return o.hKeyedMutex;
}

static int pipe_write_all(HANDLE h, const void *buf, DWORD len)
{
    const BYTE *p = (const BYTE *)buf;
    while (len > 0) {
        DWORD w = 0;
        if (!WriteFile(h, p, len, &w, NULL) || w == 0) return 0;
        p += w;
        len -= w;
    }
    return 1;
}

static int pipe_read_all(HANDLE h, void *buf, DWORD len)
{
    BYTE *p = (BYTE *)buf;
    while (len > 0) {
        DWORD r = 0;
        if (!ReadFile(h, p, len, &r, NULL) || r == 0) return 0;
        p += r;
        len -= r;
    }
    return 1;
}

static int pipe_send_tag(HANDLE h, const char tag[4]) { return pipe_write_all(h, tag, 4); }
static int pipe_expect_tag(HANDLE h, const char tag[4])
{
    char got[4] = { 0 };
    return pipe_read_all(h, got, 4) && memcmp(got, tag, 4) == 0;
}

static int has_ext(const VkExtensionProperties *exts, uint32_t count, const char *name)
{
    for (uint32_t i = 0; i < count; i++) {
        if (!strcmp(exts[i].extensionName, name)) return 1;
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

static int pick_phys_dev(VkInstance inst, VkPhysicalDevice *pd_out, uint32_t *qf_out)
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
        int ok = has_ext(exts, ne, "VK_KHR_external_memory_win32") &&
                 has_ext(exts, ne, "VK_KHR_win32_keyed_mutex");
        free(exts);
        if (ok) {
            uint32_t qn = 0;
            vkGetPhysicalDeviceQueueFamilyProperties(pds[i], &qn, NULL);
            if (qn > 0) {
                *pd_out = pds[i];
                *qf_out = 0;
                found = 1;
                break;
            }
        }
    }
    free(pds);
    return found;
}

static int run_worker1(HANDLE hBundle, HANDLE hVkMem, HANDLE hRd, HANDLE hWr, uint32_t vk_mem_size)
{
    KmtApi k;
    CHECK(load_kmt(&k));

    uint64_t dup_stand_raw = 0;
    CHECK(pipe_read_all(hRd, &dup_stand_raw, sizeof dup_stand_raw));
    HANDLE hStand = (HANDLE)(ULONG_PTR)dup_stand_raw;
    CHECK(hStand != NULL);

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(k.pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
    UINT hAd = ea.Adapters[0].hAdapter;
    KMT_CREATEDEVICE cd = { 0 };
    cd.hAdapter = hAd;
    CHECK(k.pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);
    UINT hDev = cd.hDevice;

    /* Open bundled resource + keyed mutex + sync (Win11 requires exact PrivateRuntimeDataSize == 12) */
    KMT_OPENALLOC2 oai = { 0 };
    char km_rt[16] = { 0 };
    char res_rt[12] = { 0 };
    KMT_OPENRES_NT ornt = { 0 };
    ornt.hDevice = hDev;
    ornt.hNtHandle = hBundle;
    ornt.NumAllocations = 1;
    ornt.pOpenAllocationInfo2 = &oai;
    ornt.pPrivateRuntimeData = res_rt;
    ornt.PrivateRuntimeDataSize = sizeof res_rt;
    ornt.pKeyedMutexPrivateRuntimeData = km_rt;
    ornt.KeyedMutexPrivateRuntimeDataSize = sizeof km_rt;
    CHECK(k.pOpenResNt(&ornt) == ST_SUCCESS && ornt.hResource != 0 && ornt.hKeyedMutex != 0 && ornt.hSyncObject != 0);
    CHECK(ornt.KeyedMutexPrivateRuntimeDataSize == 16 && memcmp(km_rt, "INIT_SHM_506_00", 16) == 0);
    CHECK(ornt.PrivateRuntimeDataSize == 12 && memcmp(res_rt, "RES_SHM_506", 12) == 0);
    UINT hKm = ornt.hKeyedMutex;

    /* Open second keyed mutex bundle transferred via DuplicateHandle */
    char st_rt[16] = { 0 };
    UINT st_rt_sz = sizeof st_rt;
    UINT hStandKm = open_km_from_nt_bundle(&k, hDev, hStand, st_rt, &st_rt_sz);
    CHECK(hStandKm != 0 && st_rt_sz == 16 && memcmp(st_rt, "STND_SHM_506_00", 16) == 0);

    /* Step A: Notify parent ready, then block on key 1 */
    CHECK(pipe_send_tag(hWr, "RDY1"));
    LARGE_INTEGER to5s; to5s.QuadPart = -50000000LL; /* 5s */
    char got_priv[16] = { 0 };
    KMT_ACQKM2 acq = { hKm, 1, &to5s, 0, got_priv, sizeof got_priv };
    CHECK(k.pAcqKm2(&acq) == ST_SUCCESS);
    CHECK(acq.FenceValue == 0x50600001ULL);
    CHECK(acq.PrivateRuntimeDataSize == 16 && memcmp(got_priv, "PING_SHM_506_01", 16) == 0);

    /* Release key 2 back to parent with updated private data & fence */
    char pong_priv[16] = "PONG_SHM_506_02";
    KMT_RELKM2 rel = { hKm, 2, 0x50600002ULL, pong_priv, sizeof pong_priv };
    CHECK(k.pRelKm2(&rel) == ST_SUCCESS);

    /* Step B: Timeout + non-owner release check while parent holds key 2 */
    CHECK(pipe_expect_tag(hRd, "GO_T"));
    {
        LARGE_INTEGER to0; to0.QuadPart = 0;
        char sent[16];
        memset(sent, 0xA5, sizeof sent);
        KMT_ACQKM2 aq0 = { hKm, 2, &to0, 0, sent, sizeof sent };
        CHECK(k.pAcqKm2(&aq0) == ST_TIMEOUT);
        CHECK((unsigned char)sent[0] == 0xA5 && (unsigned char)sent[15] == 0xA5);

        LARGE_INTEGER to50ms; to50ms.QuadPart = -500000LL; /* 50ms */
        DWORD t0 = GetTickCount();
        KMT_ACQKM2 aq50 = { hKm, 2, &to50ms, 0, sent, sizeof sent };
        CHECK(k.pAcqKm2(&aq50) == ST_TIMEOUT);
        DWORD dt = GetTickCount() - t0;
        CHECK(dt >= 30);
        CHECK((unsigned char)sent[0] == 0xA5 && (unsigned char)sent[15] == 0xA5);

        /* Non-owner release must fail even across processes */
        KMT_RELKM2 bad_rel = { hKm, 99, 0, NULL, 0 };
        CHECK(k.pRelKm2(&bad_rel) == ST_INVALID_PARAMETER);
    }
    CHECK(pipe_send_tag(hWr, "TOOK"));

    /* Step C: Standalone keyed mutex (DuplicateHandle) ping-pong */
    {
        KMT_ACQKM2 saq = { hStandKm, 11, &to5s, 0, NULL, 0 };
        CHECK(k.pAcqKm2(&saq) == ST_SUCCESS && saq.FenceValue == 111ULL);
        KMT_RELKM2 srl = { hStandKm, 12, 222ULL, NULL, 0 };
        CHECK(k.pRelKm2(&srl) == ST_SUCCESS);
    }

    /* Step D: Vulkan <-> D3DKMT <-> Vulkan cross-process synchronization */
    CHECK(pipe_expect_tag(hRd, "GOVK"));
    if (hVkMem != NULL) {
        /* Acquire key 1 (released by parent's Vulkan submit) via D3DKMT (Win11: open NT resource bundle) */
        UINT hVkKm = open_km_from_nt_bundle(&k, hDev, hVkMem, NULL, NULL);
        CHECK(hVkKm != 0);
        KMT_ACQKM2 vaq = { hVkKm, 1, &to5s, 0, NULL, 0 };
        CHECK(k.pAcqKm2(&vaq) == ST_SUCCESS);
        KMT_RELKM2 vrl = { hVkKm, 2, 0, NULL, 0 };
        CHECK(k.pRelKm2(&vrl) == ST_SUCCESS);
        KMT_DESTROYKM vdk = { hVkKm };
        CHECK(k.pDestroyKm(&vdk) == ST_SUCCESS);

        /* Import into Vulkan in child and submit acquire 2 -> release 3 */
        CHECK(load_vk_global());
        VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "t506_child", 1, "t506", 1, VK_API_VERSION_1_1 };
        VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
        VkInstance inst = VK_NULL_HANDLE;
        CHECK(vkCreateInstance(&ici, NULL, &inst) == VK_SUCCESS);
        CHECK(load_vk_inst(inst));
        VkPhysicalDevice pd = VK_NULL_HANDLE;
        uint32_t qf = 0;
        CHECK(pick_phys_dev(inst, &pd, &qf));
        const char *dexts[] = { "VK_KHR_external_memory_win32", "VK_KHR_win32_keyed_mutex" };
        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qf, 1, &prio };
        VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, dexts, NULL };
        VkDevice dev = VK_NULL_HANDLE;
        CHECK(vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS);
        VkQueue q = VK_NULL_HANDLE;
        vkGetDeviceQueue(dev, qf, 0, &q);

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
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, hVkMem, NULL
        };
        VkMemoryAllocateInfo mai = {
            VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp,
            vk_mem_size >= mr.size ? (VkDeviceSize)vk_mem_size : mr.size, mt
        };
        VkDeviceMemory mem = VK_NULL_HANDLE;
        CHECK(vkAllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS);
        CHECK(vkBindBufferMemory(dev, buf, mem, 0) == VK_SUCCESS);

        uint64_t acq_k = 2, rel_k = 3;
        uint32_t to_ms = 5000;
        VkWin32KeyedMutexAcquireReleaseInfoKHR km = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &mem, &acq_k, &to_ms,
            1, &mem, &rel_k
        };
        VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q, 1, &si, VK_NULL_HANDLE) == VK_SUCCESS);

        vkDestroyBuffer(dev, buf, NULL);
        vkFreeMemory(dev, mem, NULL);
        vkDestroyDevice(dev, NULL);
        vkDestroyInstance(inst, NULL);
    }
    CHECK(pipe_send_tag(hWr, "VKOK"));

    /* Step E: Acquire key 3 and terminate abruptly without releasing */
    CHECK(pipe_expect_tag(hRd, "CRSH"));
    {
        KMT_ACQKM2 aq3 = { hKm, 3, &to5s, 0, NULL, 0 };
        CHECK(k.pAcqKm2(&aq3) == ST_SUCCESS);
        if (fails) {
            /* Report child failures via distinct exit code */
            TerminateProcess(GetCurrentProcess(), 200u + (UINT)fails);
        }
        CHECK(pipe_send_tag(hWr, "HLD3"));
        Sleep(50); /* let parent enter Acquire(key=4, 3000ms) */
        TerminateProcess(GetCurrentProcess(), 77);
    }
    return 99;
}

static int run_crash_vk(HANDLE hVkMem, HANDLE hWr)
{
    KmtApi k;
    CHECK(load_kmt(&k));
    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(k.pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
    KMT_CREATEDEVICE cd = { 0 }; cd.hAdapter = ea.Adapters[0].hAdapter;
    CHECK(k.pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);
    UINT hVkKm = open_km_from_nt_bundle(&k, cd.hDevice, hVkMem, NULL, NULL);
    CHECK(hVkKm != 0);
    LARGE_INTEGER to5s; to5s.QuadPart = -50000000LL;
    KMT_ACQKM2 aq4 = { hVkKm, 4, &to5s, 0, NULL, 0 };
    CHECK(k.pAcqKm2(&aq4) == ST_SUCCESS);
    if (fails) TerminateProcess(GetCurrentProcess(), 220u + (UINT)fails);
    CHECK(pipe_send_tag(hWr, "VKH4"));
    Sleep(50);
    TerminateProcess(GetCurrentProcess(), 88);
    return 99;
}

static int run_crash_unheld(HANDLE hStand, HANDLE hWr)
{
    KmtApi k;
    CHECK(load_kmt(&k));
    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(k.pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
    KMT_CREATEDEVICE cd = { 0 }; cd.hAdapter = ea.Adapters[0].hAdapter;
    CHECK(k.pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);
    UINT hStandKm = open_km_from_nt_bundle(&k, cd.hDevice, hStand, NULL, NULL);
    CHECK(hStandKm != 0);
    /* Notify parent so parent enters INFINITE Acquire(key=14) while mutex is UNHELD at key=13 */
    CHECK(pipe_send_tag(hWr, "UNHR"));
    Sleep(60); /* parent is now sleeping unbounded in Acquire(key=14, pTimeout=NULL) */
    LARGE_INTEGER to5s; to5s.QuadPart = -50000000LL;
    KMT_ACQKM2 aq13 = { hStandKm, 13, &to5s, 0, NULL, 0 };
    CHECK(k.pAcqKm2(&aq13) == ST_SUCCESS);
    if (fails) TerminateProcess(GetCurrentProcess(), 230u + (UINT)fails);
    TerminateProcess(GetCurrentProcess(), 89);
    return 99;
}

int main(int argc, char **argv)
{
    if (argc >= 6 && !strcmp(argv[1], "--worker1")) {
        HANDLE hBundle = (HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 16);
        HANDLE hVkMem  = (HANDLE)(ULONG_PTR)_strtoui64(argv[3], NULL, 16);
        HANDLE hRd     = (HANDLE)(ULONG_PTR)_strtoui64(argv[4], NULL, 16);
        HANDLE hWr     = (HANDLE)(ULONG_PTR)_strtoui64(argv[5], NULL, 16);
        uint32_t msz   = argc >= 7 ? (uint32_t)strtoul(argv[6], NULL, 10) : 0;
        return run_worker1(hBundle, hVkMem, hRd, hWr, msz);
    }
    if (argc >= 4 && !strcmp(argv[1], "--crash-vk")) {
        HANDLE hVkMem = (HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 16);
        HANDLE hWr    = (HANDLE)(ULONG_PTR)_strtoui64(argv[3], NULL, 16);
        return run_crash_vk(hVkMem, hWr);
    }
    if (argc >= 4 && !strcmp(argv[1], "--crash-unheld")) {
        HANDLE hStand = (HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 16);
        HANDLE hWr    = (HANDLE)(ULONG_PTR)_strtoui64(argv[3], NULL, 16);
        return run_crash_unheld(hStand, hWr);
    }

    KmtApi k;
    CHECK(load_kmt(&k));
    if (fails) return 1;

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(k.pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
    UINT hAd = ea.Adapters[0].hAdapter;
    KMT_CREATEDEVICE cd = { 0 };
    cd.hAdapter = hAd;
    CHECK(k.pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);
    UINT hDev = cd.hDevice;

    /* Create D3DKMT shared resource + KeyedMutex2 (InitialValue=0) + bundle via D3DKMTShareObjects */
    char res_rt[12] = "RES_SHM_506";
    KMT_ALLOCINFO2 ai2 = { 0 };
    KMT_CREATEALLOC ca = { 0 };
    ca.hDevice = hDev;
    ca.pPrivateRuntimeData = res_rt;
    ca.PrivateRuntimeDataSize = sizeof res_rt;
    ca.NumAllocations = 1;
    ca.pAllocationInfo2 = &ai2;
    ca.Flags = 1u | 2u | 0x40u; /* CreateResource | CreateShared | NtSecuritySharing */
    CHECK(k.pCreateAlloc2(&ca) == ST_SUCCESS && ca.hResource != 0);

    char init_priv[16] = "INIT_SHM_506_00";
    KMT_CREATEKM2 ck = { 0 };
    ck.InitialValue = 0;
    ck.pPrivateRuntimeData = init_priv;
    ck.PrivateRuntimeDataSize = sizeof init_priv;
    ck.Flags = 1u; /* NtSecuritySharing */
    CHECK(k.pCreateKm2(&ck) == ST_SUCCESS && ck.hKeyedMutex != 0);
    UINT hKm = ck.hKeyedMutex;

    KMT_CREATESYNC2 cs1 = { 0 };
    cs1.hDevice = hDev;
    cs1.Type = 1u /* D3DDDI_SYNCHRONIZATION_MUTEX */;
    cs1.Flags = 1u /* Shared */ | 2u /* NtSecuritySharing */;
    CHECK(k.pCreateSync2(&cs1) == ST_SUCCESS && cs1.hSyncObject != 0);

    KMT_OA oa_inh = { sizeof(KMT_OA), NULL, NULL, 2 /* OBJ_INHERIT */, NULL, NULL };
    UINT bundle_objs[3] = { ca.hResource, hKm, cs1.hSyncObject };
    HANDLE hBundle = NULL;
    CHECK(k.pShare(3, bundle_objs, &oa_inh, GENERIC_ALL, &hBundle) == ST_SUCCESS && hBundle != NULL);

    /* Second KeyedMutex2 bundle (non-inheritable; transferred via DuplicateHandle; Win11 requires [res, km, sync]) */
    KMT_ALLOCINFO2 ai2_st = { 0 };
    KMT_CREATEALLOC ca_st = { 0 };
    ca_st.hDevice = hDev;
    ca_st.NumAllocations = 1;
    ca_st.pAllocationInfo2 = &ai2_st;
    ca_st.Flags = 1u | 2u | 0x40u;
    CHECK(k.pCreateAlloc2(&ca_st) == ST_SUCCESS && ca_st.hResource != 0);

    char st_priv[16] = "STND_SHM_506_00";
    KMT_CREATEKM2 ck_st = { 0 };
    ck_st.InitialValue = 10;
    ck_st.pPrivateRuntimeData = st_priv;
    ck_st.PrivateRuntimeDataSize = sizeof st_priv;
    ck_st.Flags = 1u;
    CHECK(k.pCreateKm2(&ck_st) == ST_SUCCESS && ck_st.hKeyedMutex != 0);
    UINT hStandKm = ck_st.hKeyedMutex;

    KMT_CREATESYNC2 cs2 = { 0 };
    cs2.hDevice = hDev;
    cs2.Type = 1u /* D3DDDI_SYNCHRONIZATION_MUTEX */;
    cs2.Flags = 1u | 2u;
    CHECK(k.pCreateSync2(&cs2) == ST_SUCCESS && cs2.hSyncObject != 0);

    UINT stand_objs[3] = { ca_st.hResource, hStandKm, cs2.hSyncObject };
    HANDLE hStandNt = NULL;
    CHECK(k.pShare(3, stand_objs, NULL, GENERIC_ALL, &hStandNt) == ST_SUCCESS && hStandNt != NULL);

    /* Setup Vulkan external memory with VK_KHR_win32_keyed_mutex */
    int has_vk = load_vk_global();
    VkInstance inst = VK_NULL_HANDLE;
    VkDevice dev = VK_NULL_HANDLE;
    VkQueue q = VK_NULL_HANDLE;
    VkBuffer buf = VK_NULL_HANDLE;
    VkDeviceMemory mem = VK_NULL_HANDLE;
    HANDLE hVkMem = NULL;
    uint32_t vk_mem_size = 0;

    if (has_vk) {
        VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "t506_parent", 1, "t506", 1, VK_API_VERSION_1_1 };
        VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
        CHECK(vkCreateInstance(&ici, NULL, &inst) == VK_SUCCESS);
        CHECK(load_vk_inst(inst));
        VkPhysicalDevice pd = VK_NULL_HANDLE;
        uint32_t qf = 0;
        CHECK(pick_phys_dev(inst, &pd, &qf));
        const char *dexts[] = { "VK_KHR_external_memory_win32", "VK_KHR_win32_keyed_mutex" };
        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qf, 1, &prio };
        VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, dexts, NULL };
        CHECK(vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS);
        vkGetDeviceQueue(dev, qf, 0, &q);

        PFN_vkGetMemoryWin32HandleKHR pGetMem = (PFN_vkGetMemoryWin32HandleKHR)vkGetDeviceProcAddr(dev, "vkGetMemoryWin32HandleKHR");
        CHECK(pGetMem != NULL);

        VkExternalMemoryBufferCreateInfo embci = {
            VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkBufferCreateInfo bci = {
            VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &embci, 0, 4096,
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_SHARING_MODE_EXCLUSIVE, 0, NULL
        };
        CHECK(vkCreateBuffer(dev, &bci, NULL, &buf) == VK_SUCCESS);
        VkMemoryRequirements mr;
        vkGetBufferMemoryRequirements(dev, buf, &mr);
        VkPhysicalDeviceMemoryProperties mp;
        vkGetPhysicalDeviceMemoryProperties(pd, &mp);
        uint32_t mt = pick_mem_type(&mp, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        CHECK(mt != 0xFFFFFFFFu);

        SECURITY_ATTRIBUTES sa_vk = { sizeof sa_vk, NULL, TRUE };
        VkExportMemoryWin32HandleInfoKHR ew = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
            &sa_vk, GENERIC_ALL, NULL
        };
        VkExportMemoryAllocateInfo exp = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ew,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, mr.size, mt };
        CHECK(vkAllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS);
        CHECK(vkBindBufferMemory(dev, buf, mem, 0) == VK_SUCCESS);
        vk_mem_size = (uint32_t)mr.size;

        VkMemoryGetWin32HandleInfoKHR ghi = {
            VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        CHECK(pGetMem(dev, &ghi, &hVkMem) == VK_SUCCESS && hVkMem != NULL);
    }

    /* Acquire key 0 BEFORE spawning child so child sees key 0 held */
    LARGE_INTEGER to5s; to5s.QuadPart = -50000000LL;
    char got_priv[16] = { 0 };
    KMT_ACQKM2 acq = { hKm, 0, &to5s, 0, got_priv, sizeof got_priv };
    CHECK(k.pAcqKm2(&acq) == ST_SUCCESS);
    CHECK(acq.PrivateRuntimeDataSize == 16 && memcmp(got_priv, "INIT_SHM_506_00", 16) == 0);

    /* Create pipes for deterministic parent <-> child handshakes */
    SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };
    HANDLE p2c_rd = NULL, p2c_wr = NULL, c2p_rd = NULL, c2p_wr = NULL;
    CHECK(CreatePipe(&p2c_rd, &p2c_wr, &sa_inh, 0));
    CHECK(CreatePipe(&c2p_rd, &c2p_wr, &sa_inh, 0));
    SetHandleInformation(p2c_wr, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(c2p_rd, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH] = { 0 };
    CHECK(GetModuleFileNameA(NULL, exe, sizeof exe) > 0);
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "\"%s\" --worker1 %llx %llx %llx %llx %u",
             exe,
             (unsigned long long)(ULONG_PTR)hBundle,
             (unsigned long long)(ULONG_PTR)hVkMem,
             (unsigned long long)(ULONG_PTR)p2c_rd,
             (unsigned long long)(ULONG_PTR)c2p_wr,
             vk_mem_size);

    STARTUPINFOA si = { 0 };
    si.cb = sizeof si;
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CloseHandle(p2c_rd);
    CloseHandle(c2p_wr);

    /* Duplicate standalone keyed mutex into child process */
    HANDLE dup_stand = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), hStandNt, pi.hProcess, &dup_stand, 0, FALSE, DUPLICATE_SAME_ACCESS));
    uint64_t dup_stand_raw = (uint64_t)(ULONG_PTR)dup_stand;
    CHECK(pipe_write_all(p2c_wr, &dup_stand_raw, sizeof dup_stand_raw));

    /* Step A: Wait for child ready, let it block on key 1, then release key 1 */
    CHECK(pipe_expect_tag(c2p_rd, "RDY1"));
    Sleep(30);
    char ping_priv[16] = "PING_SHM_506_01";
    KMT_RELKM2 rel = { hKm, 1, 0x50600001ULL, ping_priv, sizeof ping_priv };
    CHECK(k.pRelKm2(&rel) == ST_SUCCESS);

    /* Block on key 2; wake immediately when child releases key 2 */
    memset(got_priv, 0, sizeof got_priv);
    acq.Key = 2;
    acq.PrivateRuntimeDataSize = sizeof got_priv;
    CHECK(k.pAcqKm2(&acq) == ST_SUCCESS);
    CHECK(acq.FenceValue == 0x50600002ULL);
    CHECK(acq.PrivateRuntimeDataSize == 16 && memcmp(got_priv, "PONG_SHM_506_02", 16) == 0);

    /* Step B: Keep holding key 2 while child verifies cross-process timeout & non-owner release rejection */
    CHECK(pipe_send_tag(p2c_wr, "GO_T"));
    CHECK(pipe_expect_tag(c2p_rd, "TOOK"));
    rel.Key = 3;
    rel.FenceValue = 0x50600003ULL;
    rel.pPrivateRuntimeData = NULL;
    rel.PrivateRuntimeDataSize = 0;
    CHECK(k.pRelKm2(&rel) == ST_SUCCESS);

    /* Step C: Standalone keyed mutex (DuplicateHandle) ping-pong */
    {
        KMT_ACQKM2 saq = { hStandKm, 10, &to5s, 0, NULL, 0 };
        CHECK(k.pAcqKm2(&saq) == ST_SUCCESS);
        KMT_RELKM2 srl = { hStandKm, 11, 111ULL, NULL, 0 };
        CHECK(k.pRelKm2(&srl) == ST_SUCCESS);
        saq.Key = 12;
        saq.PrivateRuntimeDataSize = 0;
        CHECK(k.pAcqKm2(&saq) == ST_SUCCESS && saq.FenceValue == 222ULL);
        srl.Key = 13;
        srl.FenceValue = 333ULL;
        CHECK(k.pRelKm2(&srl) == ST_SUCCESS);
    }

    /* Step D: Vulkan submit acquire 0 -> release 1, hand off to child, then Vulkan acquire 3 -> release 4 */
    if (has_vk && hVkMem) {
        uint64_t k0 = 0, k1 = 1;
        uint32_t to_ms = 5000;
        VkWin32KeyedMutexAcquireReleaseInfoKHR km0 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &mem, &k0, &to_ms,
            1, &mem, &k1
        };
        VkSubmitInfo vsi0 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km0, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q, 1, &vsi0, VK_NULL_HANDLE) == VK_SUCCESS);
    }
    CHECK(pipe_send_tag(p2c_wr, "GOVK"));
    CHECK(pipe_expect_tag(c2p_rd, "VKOK"));
    if (has_vk && hVkMem) {
        uint64_t k3 = 3, k4 = 4;
        uint32_t to_ms = 5000;
        VkWin32KeyedMutexAcquireReleaseInfoKHR km3 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &mem, &k3, &to_ms,
            1, &mem, &k4
        };
        VkSubmitInfo vsi3 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km3, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q, 1, &vsi3, VK_NULL_HANDLE) == VK_SUCCESS);
    }

    /* Step E: Cross-process owner-crash abandonment (STATUS_ABANDONED_WAIT_0) */
    CHECK(pipe_send_tag(p2c_wr, "CRSH"));
    CHECK(pipe_expect_tag(c2p_rd, "HLD3"));
    {
        LARGE_INTEGER to3s; to3s.QuadPart = -30000000LL; /* 3s */
        KMT_ACQKM2 aq4 = { hKm, 4, &to3s, 0, NULL, 0 };
        NTSTATUS st_ab = k.pAcqKm2(&aq4);
        CHECK(st_ab == ST_ABANDONED_WAIT_0);

        /* Subsequent immediate acquire & release must also report STATUS_ABANDONED_WAIT_0 */
        LARGE_INTEGER to0; to0.QuadPart = 0;
        KMT_ACQKM2 aq0 = { hKm, 4, &to0, 0, NULL, 0 };
        CHECK(k.pAcqKm2(&aq0) == ST_ABANDONED_WAIT_0);
        KMT_RELKM2 rl_ab = { hKm, 5, 0, NULL, 0 };
        CHECK(k.pRelKm2(&rl_ab) == ST_ABANDONED_WAIT_0);
    }

    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    DWORD exit_code = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code == 77);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(p2c_wr);
    CloseHandle(c2p_rd);

    /* Step F: Cross-process crash abandonment observed by Vulkan vkQueueSubmit -> VK_ERROR_DEVICE_LOST */
    if (has_vk && hVkMem) {
        HANDLE c2_rd = NULL, c2_wr = NULL;
        CHECK(CreatePipe(&c2_rd, &c2_wr, &sa_inh, 0));
        SetHandleInformation(c2_rd, HANDLE_FLAG_INHERIT, 0);
        snprintf(cmd, sizeof cmd, "\"%s\" --crash-vk %llx %llx",
                 exe,
                 (unsigned long long)(ULONG_PTR)hVkMem,
                 (unsigned long long)(ULONG_PTR)c2_wr);
        STARTUPINFOA si2 = { 0 };
        si2.cb = sizeof si2;
        PROCESS_INFORMATION pi2 = { 0 };
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si2, &pi2));
        CloseHandle(c2_wr);

        CHECK(pipe_expect_tag(c2_rd, "VKH4"));
        uint64_t k5 = 5, k6 = 6;
        uint32_t to_ms = 3000;
        VkWin32KeyedMutexAcquireReleaseInfoKHR km5 = {
            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
            1, &mem, &k5, &to_ms,
            1, &mem, &k6
        };
        VkSubmitInfo vsi5 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km5, 0, NULL, NULL, 0, NULL, 0, NULL };
        CHECK(vkQueueSubmit(q, 1, &vsi5, VK_NULL_HANDLE) == VK_ERROR_DEVICE_LOST);

        CHECK(WaitForSingleObject(pi2.hProcess, 10000) == WAIT_OBJECT_0);
        DWORD ec2 = 0;
        CHECK(GetExitCodeProcess(pi2.hProcess, &ec2) && ec2 == 88);
        CloseHandle(pi2.hThread);
        CloseHandle(pi2.hProcess);
        CloseHandle(c2_rd);
    }

    /* Step G: Unheld-wait INFINITE timeout regression (rev-506 #1):
     * Parent sleeps with pTimeout=NULL on key=14 while hStandKm is UNHELD at key=13;
     * child then acquires key=13 and terminates abruptly -> parent MUST wake with ST_ABANDONED_WAIT_0. */
    {
        HANDLE hStandInh = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), hStandNt, GetCurrentProcess(), &hStandInh, 0, TRUE, DUPLICATE_SAME_ACCESS));
        HANDLE c3_rd = NULL, c3_wr = NULL;
        CHECK(CreatePipe(&c3_rd, &c3_wr, &sa_inh, 0));
        SetHandleInformation(c3_rd, HANDLE_FLAG_INHERIT, 0);
        snprintf(cmd, sizeof cmd, "\"%s\" --crash-unheld %llx %llx",
                 exe,
                 (unsigned long long)(ULONG_PTR)hStandInh,
                 (unsigned long long)(ULONG_PTR)c3_wr);
        STARTUPINFOA si3 = { 0 };
        si3.cb = sizeof si3;
        PROCESS_INFORMATION pi3 = { 0 };
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si3, &pi3));
        CloseHandle(c3_wr);
        CloseHandle(hStandInh);

        CHECK(pipe_expect_tag(c3_rd, "UNHR"));
        KMT_ACQKM2 aq_inf = { hStandKm, 14, NULL /* INFINITE */, 0, NULL, 0 };
        CHECK(k.pAcqKm2(&aq_inf) == ST_ABANDONED_WAIT_0);

        CHECK(WaitForSingleObject(pi3.hProcess, 10000) == WAIT_OBJECT_0);
        DWORD ec3 = 0;
        CHECK(GetExitCodeProcess(pi3.hProcess, &ec3) && ec3 == 89);
        CloseHandle(pi3.hThread);
        CloseHandle(pi3.hProcess);
        CloseHandle(c3_rd);
    }

    if (has_vk) {
        if (hVkMem) CloseHandle(hVkMem);
        if (buf) vkDestroyBuffer(dev, buf, NULL);
        if (mem) vkFreeMemory(dev, mem, NULL);
        if (dev) vkDestroyDevice(dev, NULL);
        if (inst) vkDestroyInstance(inst, NULL);
    }

    KMT_DESTROYKM dk1 = { hKm }, dk2 = { hStandKm };
    CHECK(k.pDestroyKm(&dk1) == ST_SUCCESS);
    CHECK(k.pDestroyKm(&dk2) == ST_SUCCESS);
    KMT_DESTROYSYNC ds1 = { cs1.hSyncObject }, ds2 = { cs2.hSyncObject };
    CHECK(k.pDestroySync(&ds1) == ST_SUCCESS);
    CHECK(k.pDestroySync(&ds2) == ST_SUCCESS);
    KMT_DESTROYALLOC2 da = { hDev, ca.hResource, NULL, 0, 0 };
    CHECK(k.pDestroyAlloc2(&da) == ST_SUCCESS);
    KMT_DESTROYALLOC2 da_st = { hDev, ca_st.hResource, NULL, 0, 0 };
    CHECK(k.pDestroyAlloc2(&da_st) == ST_SUCCESS);
    CloseHandle(hBundle);
    CloseHandle(hStandNt);
    CHECK(k.pDestroyDev(&hDev) == ST_SUCCESS);
    CHECK(k.pCloseAd(&hAd) == ST_SUCCESS);

    if (fails) {
        printf("KMT_KEYED_MUTEX_SHM_506 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("KMT_KEYED_MUTEX_SHM_506 OK\n");
    return 0;
}
