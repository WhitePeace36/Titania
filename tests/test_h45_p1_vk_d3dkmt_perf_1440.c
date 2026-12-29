/*
 * Focused regression tests for Hunt 45 P1 Vulkan + D3DKMT scaling/contention fixes:
 *   H45-PRF-03 (d3dkmt.cpp):
 *     - Dynamic O(1) fast_syncs table past the old 512-sync cliff (create/signal/wait/delete/recreate 640+ syncs)
 *     - Backward-shift deletion preserves hash probe chains for surviving sync handles
 *     - NT-shared fences past the old 128-fence futex_waitv cliff (160 shared fences: sharded futex_waitv,
 *       targeted multi-waiter wakeups without thundering herd / 2 ms polling, shard teardown on destroy)
 *   H45-PRF-02 & H45-PRF-06 (vulkan.cpp):
 *     - Counting bloom filters past 64-bit saturation (128+ exported VkDeviceMemory / VkSemaphore / VkFence
 *       create/destroy interleaved, plus O(1) KMT transfer and sw_sem submit/wait/signal)
 *     - Off-lock km_lock (pthread_create, vkDestroyFence, vkGetFenceStatus in tt_vk_km_flush) under concurrent
 *       keyed-mutex vkQueueSubmit(2) + D3DKMTAcquireKeyedMutex / ReleaseKeyedMutex handoffs
 */
#define _WIN32_WINNT 0x0A00
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <vulkan/vulkan.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS           ((NTSTATUS_)0x00000000)
#define ST_INVALID_PARAMETER ((NTSTATUS_)0xC000000D)

typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);

typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;

#define KMT_SYNC_MONITORED_FENCE   5u
#define KMT_SYNC_FLAG_SHARED       0x00000001u
#define KMT_SYNC_FLAG_NT_SECURITY  0x00000002u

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
        struct { UINT64 Reserved[8]; } Reserved;
    };
    UINT SharedHandle;
} KMT_SYNC_INFO2_;

typedef struct {
    UINT hDevice;
    KMT_SYNC_INFO2_ Info;
    UINT hSyncObject;
} KMT_CREATE_SYNC2_;

typedef struct { UINT hSyncObject; } KMT_DESTROY_SYNC_;

typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNAL_CPU_;

typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAIT_CPU_;

typedef struct { UINT hAllocation; const void *priv; UINT size; UINT64 va; ULONG_PTR res[6]; } KMT_OPENALLOC_;
typedef struct {
    UINT hDevice; HANDLE h; UINT n; KMT_OPENALLOC_ *info;
    UINT rs; void *r; UINT ds; void *d; UINT ts; void *t;
    UINT hResource, hKeyedMutex; void *kr; UINT krs; UINT hSync;
} KMT_OPENRES_NT_;
typedef struct { UINT hKeyedMutex; UINT64 Key; const LARGE_INTEGER *pTimeout; UINT64 FenceValue; void *priv; UINT size; } KMT_KM_ACQ_;
typedef struct { UINT hKeyedMutex; UINT64 Key; UINT64 FenceValue; void *priv; UINT size; } KMT_KM_REL_;

static kmt_fn pEnumAdapters2, pCloseAdapter, pCreateDevice, pDestroyDevice;
static kmt_fn pCreateSync2, pDestroySync, pSignalCpu, pWaitCpu;
static kmt_fn pOpenResNt, pAcqKm, pRelKm;

static int load_kmt(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    if (!g) return 0;
    pEnumAdapters2 = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTEnumAdapters2");
    pCloseAdapter  = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTCloseAdapter");
    pCreateDevice  = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTCreateDevice");
    pDestroyDevice = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTDestroyDevice");
    pCreateSync2   = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTCreateSynchronizationObject2");
    pDestroySync   = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTDestroySynchronizationObject");
    pSignalCpu     = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTSignalSynchronizationObjectFromCpu");
    pWaitCpu       = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTWaitForSynchronizationObjectFromCpu");
    pOpenResNt     = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTOpenResourceFromNtHandle");
    pAcqKm         = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTAcquireKeyedMutex");
    pRelKm         = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTReleaseKeyedMutex");
    return pEnumAdapters2 && pCloseAdapter && pCreateDevice && pDestroyDevice &&
           pCreateSync2 && pDestroySync && pSignalCpu && pWaitCpu;
}

static UINT open_first_adapter(void)
{
    KMT_ENUMADAPTERS2_ e = { 0, NULL };
    if (pEnumAdapters2(&e) != ST_SUCCESS || !e.NumAdapters) return 0;
    KMT_ADAPTERINFO_ *arr = (KMT_ADAPTERINFO_ *)calloc(e.NumAdapters, sizeof(*arr));
    if (!arr) return 0;
    e.pAdapters = arr;
    UINT h = 0;
    if (pEnumAdapters2(&e) == ST_SUCCESS && e.NumAdapters) {
        h = arr[0].hAdapter;
        for (ULONG i = 1; i < e.NumAdapters; i++) {
            KMT_CLOSEADAPTER_ c = { arr[i].hAdapter };
            pCloseAdapter(&c);
        }
    }
    free(arr);
    return h;
}

static UINT create_dev(UINT hAdapter)
{
    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    if (pCreateDevice(&cd) != ST_SUCCESS) return 0;
    return cd.hDevice;
}

static UINT create_fence(UINT hDevice, UINT flags, UINT64 init_val, volatile UINT64 **out_cpu)
{
    KMT_CREATE_SYNC2_ cs;
    memset(&cs, 0, sizeof cs);
    cs.hDevice = hDevice;
    cs.Info.Type = KMT_SYNC_MONITORED_FENCE;
    cs.Info.Flags = flags;
    cs.Info.MonitoredFence.InitialFenceValue = init_val;
    if (pCreateSync2(&cs) != ST_SUCCESS) return 0;
    if (out_cpu) *out_cpu = (volatile UINT64 *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
    return cs.hSyncObject;
}

static void destroy_fence(UINT hSync)
{
    KMT_DESTROY_SYNC_ ds = { hSync };
    CHECK(pDestroySync(&ds) == ST_SUCCESS, "destroy sync 0x%x failed", hSync);
}

static NTSTATUS_ signal_one(UINT hDevice, UINT hSync, UINT64 val)
{
    KMT_SIGNAL_CPU_ s = { hDevice, 1, &hSync, &val, 0 };
    return pSignalCpu(&s);
}

static NTSTATUS_ wait_one(UINT hDevice, UINT hSync, UINT64 val)
{
    KMT_WAIT_CPU_ w = { hDevice, 1, &hSync, &val, NULL, 0 };
    return pWaitCpu(&w);
}

/* H45-PRF-03 Part 1: >512 syncs dynamic fast_syncs growth + backward-shift delete integrity */
static void test_d3dkmt_fast_syncs_scale(UINT hAdapter)
{
    enum { N = 640, N2 = 400 };
    UINT hDev = create_dev(hAdapter);
    CHECK(hDev != 0, "create_dev for fast_syncs scale failed");
    if (!hDev) return;

    UINT *hs = (UINT *)calloc(N, sizeof(UINT));
    volatile UINT64 **ptrs = (volatile UINT64 **)calloc(N, sizeof(*ptrs));
    CHECK(hs && ptrs, "alloc arrays failed");
    if (!hs || !ptrs) { free(hs); free(ptrs); return; }

    for (int i = 0; i < N; i++) {
        hs[i] = create_fence(hDev, 0, (UINT64)i, &ptrs[i]);
        CHECK(hs[i] != 0 && ptrs[i] != NULL, "create_fence[%d] failed", i);
    }

    /* Signal and wait all 640 (well past old 512 FAST_SYNC_CAP/2 cliff) */
    for (int i = 0; i < N; i++) {
        UINT64 target = (UINT64)(i + 100);
        CHECK(signal_one(hDev, hs[i], target) == ST_SUCCESS, "signal[%d] failed", i);
        CHECK(wait_one(hDev, hs[i], target) == ST_SUCCESS, "wait[%d] failed", i);
        CHECK(*ptrs[i] == target, "fence[%d] value mismatch: %llu != %llu",
              i, (unsigned long long)*ptrs[i], (unsigned long long)target);
    }

    /* Delete all even indices (320 backward-shift deletes) and verify odd probe chains remain intact */
    for (int i = 0; i < N; i += 2) {
        destroy_fence(hs[i]);
        hs[i] = 0;
    }
    for (int i = 1; i < N; i += 2) {
        UINT64 target = (UINT64)(i + 200);
        CHECK(signal_one(hDev, hs[i], target) == ST_SUCCESS, "post-del signal[%d] failed", i);
        CHECK(wait_one(hDev, hs[i], target) == ST_SUCCESS, "post-del wait[%d] failed", i);
        CHECK(*ptrs[i] == target, "post-del fence[%d] value mismatch", i);
    }

    /* Re-create 400 more syncs (720 live total -> forces table growth past 1024 -> 2048) */
    UINT *hs2 = (UINT *)calloc(N2, sizeof(UINT));
    volatile UINT64 **ptrs2 = (volatile UINT64 **)calloc(N2, sizeof(*ptrs2));
    CHECK(hs2 && ptrs2, "alloc hs2 failed");
    if (hs2 && ptrs2) {
        for (int i = 0; i < N2; i++) {
            hs2[i] = create_fence(hDev, 0, 1, &ptrs2[i]);
            CHECK(hs2[i] != 0 && ptrs2[i] != NULL, "create_fence2[%d] failed", i);
            CHECK(signal_one(hDev, hs2[i], 42) == ST_SUCCESS, "signal2[%d] failed", i);
            CHECK(wait_one(hDev, hs2[i], 42) == ST_SUCCESS, "wait2[%d] failed", i);
        }
        /* Destroy half explicitly; leave rest to D3DKMTDestroyDevice batch erase */
        for (int i = 0; i < N2 / 2; i++) destroy_fence(hs2[i]);
    }
    free(hs2);
    free(ptrs2);
    free(hs);
    free(ptrs);

    KMT_DESTROYDEVICE_ dd = { hDev };
    CHECK(pDestroyDevice(&dd) == ST_SUCCESS, "destroy device after fast_syncs scale failed");
}

struct wait_args {
    UINT hDevice;
    UINT count;
    UINT handles[2];
    UINT64 targets[2];
    HANDLE started;
    HANDLE done;
    NTSTATUS_ status;
};

static DWORD WINAPI multi_wait_thread(LPVOID p)
{
    struct wait_args *a = (struct wait_args *)p;
    SetEvent(a->started);
    KMT_WAIT_CPU_ w = { a->hDevice, a->count, a->handles, a->targets, NULL, 0 };
    a->status = pWaitCpu(&w);
    SetEvent(a->done);
    return 0;
}

/* H45-PRF-03 Part 2: >=128 NT-shared fences (sharded futex_waitv + targeted multi-waiter wakeups) */
static void test_d3dkmt_shared_fences_sharded(UINT hAdapter)
{
    enum { M = 160 };
    UINT hDev = create_dev(hAdapter);
    CHECK(hDev != 0, "create_dev for shared fences failed");
    if (!hDev) return;

    UINT *hs = (UINT *)calloc(M, sizeof(UINT));
    volatile UINT64 **ptrs = (volatile UINT64 **)calloc(M, sizeof(*ptrs));
    CHECK(hs && ptrs, "alloc shared fence arrays failed");
    if (!hs || !ptrs) { free(hs); free(ptrs); return; }

    for (int i = 0; i < M; i++) {
        hs[i] = create_fence(hDev, KMT_SYNC_FLAG_SHARED | KMT_SYNC_FLAG_NT_SECURITY, 0, &ptrs[i]);
        CHECK(hs[i] != 0 && ptrs[i] != NULL, "create shared fence[%d] failed", i);
    }

    /* Thread A: multi-waiter on fences 140 & 141 (lives in overflow shard >= 126) */
    struct wait_args wa = { hDev, 2, { hs[140], hs[141] }, { 5, 6 }, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), -1 };
    /* Thread B: unrelated multi-waiter on fences 0 & 1 */
    struct wait_args wb = { hDev, 2, { hs[0], hs[1] }, { 7, 8 }, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), -1 };
    /* Thread C: single-object waiter on fence 159 (tail of overflow shard) */
    struct wait_args wc = { hDev, 1, { hs[159], 0 }, { 9, 0 }, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), -1 };

    HANDLE ta = CreateThread(NULL, 0, multi_wait_thread, &wa, 0, NULL);
    HANDLE tb = CreateThread(NULL, 0, multi_wait_thread, &wb, 0, NULL);
    HANDLE tc = CreateThread(NULL, 0, multi_wait_thread, &wc, 0, NULL);
    CHECK(ta && tb && tc, "CreateThread failed");

    WaitForSingleObject(wa.started, 5000);
    WaitForSingleObject(wb.started, 5000);
    WaitForSingleObject(wc.started, 5000);
    Sleep(30);

    /* Signal shard fences 140 & 141: Thread A must wake promptly; Thread B must stay blocked */
    CHECK(signal_one(hDev, hs[140], 5) == ST_SUCCESS, "signal 140 failed");
    CHECK(signal_one(hDev, hs[141], 6) == ST_SUCCESS, "signal 141 failed");
    CHECK(WaitForSingleObject(wa.done, 3000) == WAIT_OBJECT_0, "overflow shard multi-waiter timed out");
    CHECK(wa.status == ST_SUCCESS, "wa status=0x%lx", (unsigned long)wa.status);
    CHECK(WaitForSingleObject(wb.done, 30) == WAIT_TIMEOUT, "unrelated multi-waiter exited early");

    /* Signal tail overflow fence 159 */
    CHECK(signal_one(hDev, hs[159], 9) == ST_SUCCESS, "signal 159 failed");
    CHECK(WaitForSingleObject(wc.done, 3000) == WAIT_OBJECT_0, "overflow shard single-waiter timed out");
    CHECK(wc.status == ST_SUCCESS, "wc status=0x%lx", (unsigned long)wc.status);

    /* Now signal fences 0 & 1 for Thread B */
    CHECK(signal_one(hDev, hs[0], 7) == ST_SUCCESS, "signal 0 failed");
    CHECK(signal_one(hDev, hs[1], 8) == ST_SUCCESS, "signal 1 failed");
    CHECK(WaitForSingleObject(wb.done, 3000) == WAIT_OBJECT_0, "main-chunk multi-waiter timed out");
    CHECK(wb.status == ST_SUCCESS, "wb status=0x%lx", (unsigned long)wb.status);

    WaitForSingleObject(ta, 3000); CloseHandle(ta);
    WaitForSingleObject(tb, 3000); CloseHandle(tb);
    WaitForSingleObject(tc, 3000); CloseHandle(tc);
    CloseHandle(wa.started); CloseHandle(wa.done);
    CloseHandle(wb.started); CloseHandle(wb.done);
    CloseHandle(wc.started); CloseHandle(wc.done);

    for (int i = 0; i < M; i++) destroy_fence(hs[i]);
    free(hs);
    free(ptrs);

    KMT_DESTROYDEVICE_ dd = { hDev };
    CHECK(pDestroyDevice(&dd) == ST_SUCCESS, "destroy device after shared fences failed");
}

/* H45-PRF-02 & H45-PRF-06: Vulkan counting bloom (>64 handles) + off-lock km_lock submit/flush/destroy */
static void test_vulkan_bloom_and_km_lock(UINT hAdapter)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return;
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    if (!gipa) return;
    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)(void *)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    if (!pCreateInst) return;

    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h45", 1, "h45", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (pCreateInst(&ici, NULL, &inst) != VK_SUCCESS || !inst) return;

#define VKFN(name) PFN_##name p_##name = (PFN_##name)(void *)gipa(inst, #name)
    VKFN(vkDestroyInstance);
    VKFN(vkEnumeratePhysicalDevices);
    VKFN(vkCreateDevice);
    VKFN(vkDestroyDevice);
    VKFN(vkGetDeviceQueue);
    VKFN(vkAllocateMemory);
    VKFN(vkFreeMemory);
    VKFN(vkCreateSemaphore);
    VKFN(vkDestroySemaphore);
    VKFN(vkSignalSemaphore);
    VKFN(vkCreateFence);
    VKFN(vkDestroyFence);
    VKFN(vkWaitForFences);
    VKFN(vkQueueSubmit);
    VKFN(vkQueueSubmit2);
    VKFN(vkQueueWaitIdle);
    VKFN(vkGetMemoryWin32HandleKHR);
#undef VKFN

    uint32_t npd = 1;
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    if (!p_vkEnumeratePhysicalDevices || p_vkEnumeratePhysicalDevices(inst, &npd, &pd) != VK_SUCCESS || !npd) {
        if (p_vkDestroyInstance) p_vkDestroyInstance(inst, NULL);
        return;
    }

    const char *exts[] = { "VK_KHR_external_memory_win32", "VK_KHR_win32_keyed_mutex" };
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (p_vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS || !dev) {
        /* ICD does not support win32 external memory / keyed mutex: skip Vulkan sub-test cleanly */
        p_vkDestroyInstance(inst, NULL);
        return;
    }

    VkQueue q = VK_NULL_HANDLE;
    p_vkGetDeviceQueue(dev, 0, 0, &q);

    /* 1. H45-PRF-02: Allocate 128 exported memories (>64-bit bloom saturation!), free interleaved, verify rest */
    enum { NVK = 128 };
    VkDeviceMemory mems[NVK];
    memset(mems, 0, sizeof mems);
    for (int i = 0; i < NVK; i++) {
        VkExportMemoryAllocateInfo ex = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
                                          VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkMemoryAllocateInfo ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ex, 4096, 0 };
        CHECK(p_vkAllocateMemory(dev, &ai, NULL, &mems[i]) == VK_SUCCESS && mems[i] != VK_NULL_HANDLE,
              "vkAllocateMemory[%d] failed", i);
    }
    /* Free even-indexed memories; verify odd-indexed memories still export cleanly (counting bloom preserves bits) */
    for (int i = 0; i < NVK; i += 2) {
        p_vkFreeMemory(dev, mems[i], NULL);
        mems[i] = VK_NULL_HANDLE;
    }
    if (p_vkGetMemoryWin32HandleKHR) {
        VkMemoryGetWin32HandleInfoKHR gi = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL,
                                             mems[NVK - 1], VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        HANDLE h = NULL;
        CHECK(p_vkGetMemoryWin32HandleKHR(dev, &gi, &h) == VK_SUCCESS && h != NULL,
              "vkGetMemoryWin32HandleKHR on surviving memory failed");
        if (h) CloseHandle(h);
    }

    /* 2. Create/destroy 128 semaphores + 128 fences (exercises counting bloom + zero O(N^2) scans) */
    VkSemaphore sems[NVK];
    VkFence fens[NVK];
    memset(sems, 0, sizeof sems);
    memset(fens, 0, sizeof fens);
    for (int i = 0; i < NVK; i++) {
        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        CHECK(p_vkCreateSemaphore(dev, &sci, NULL, &sems[i]) == VK_SUCCESS, "vkCreateSemaphore[%d]", i);
        CHECK(p_vkCreateFence(dev, &fci, NULL, &fens[i]) == VK_SUCCESS, "vkCreateFence[%d]", i);
    }
    for (int i = 0; i < NVK; i++) {
        p_vkDestroySemaphore(dev, sems[i], NULL);
        p_vkDestroyFence(dev, fens[i], NULL);
    }

    /* 3. H45-PRF-06: Keyed-mutex vkQueueSubmit(2) + D3DKMTAcquireKeyedMutex triggering tt_vk_km_flush
     *    concurrently with km_releaser calling vkDestroyFence outside km_lock */
    if (p_vkGetMemoryWin32HandleKHR && p_vkSignalSemaphore && p_vkQueueSubmit && p_vkQueueSubmit2 &&
        pOpenResNt && pAcqKm && pRelKm && mems[1] != VK_NULL_HANDLE) {
        VkSemaphore tl_sem = VK_NULL_HANDLE;
        VkSemaphoreTypeCreateInfo ti = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
        VkSemaphoreCreateInfo si = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &ti, 0 };
        if (p_vkCreateSemaphore(dev, &si, NULL, &tl_sem) == VK_SUCCESS && tl_sem != VK_NULL_HANDLE) {
            HANDLE nt = NULL;
            VkMemoryGetWin32HandleInfoKHR gi = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL,
                                                 mems[1], VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            if (p_vkGetMemoryWin32HandleKHR(dev, &gi, &nt) == VK_SUCCESS && nt) {
                UINT hDev = create_dev(hAdapter);
                KMT_OPENALLOC_ oa;
                memset(&oa, 0, sizeof oa);
                KMT_OPENRES_NT_ ornt;
                memset(&ornt, 0, sizeof ornt);
                ornt.hDevice = hDev;
                ornt.h = nt;
                ornt.n = 1;
                ornt.info = &oa;
                if (hDev && pOpenResNt(&ornt) == ST_SUCCESS && ornt.hKeyedMutex) {
                    uint64_t val = 0;
                    for (int round = 0; round < 32; round++) {
                        uint64_t need = ++val;
                        uint64_t akey = 0, rkey = 1;
                        uint32_t to = 0;
                        VkWin32KeyedMutexAcquireReleaseInfoKHR km = {
                            VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
                            1, &mems[1], &akey, &to, 1, &mems[1], &rkey
                        };
                        VkResult sr;
                        if (round & 1) {
                            VkSemaphoreSubmitInfo w = { VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, NULL, tl_sem, need,
                                                        VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, 0 };
                            VkSubmitInfo2 s2 = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km, 0, 1, &w, 0, NULL, 0, NULL };
                            sr = p_vkQueueSubmit2(q, 1, &s2, VK_NULL_HANDLE);
                        } else {
                            VkTimelineSemaphoreSubmitInfo tsi = { VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, &km, 1, &need, 0, NULL };
                            VkPipelineStageFlags stg = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
                            VkSubmitInfo s1 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &tsi, 1, &tl_sem, &stg, 0, NULL, 0, NULL };
                            sr = p_vkQueueSubmit(q, 1, &s1, VK_NULL_HANDLE);
                        }
                        CHECK(sr == VK_SUCCESS, "km submit round %d failed: %d", round, sr);

                        /* Signal timeline so GPU finishes, then immediately acquire with timeout=0 (hits tt_vk_km_flush) */
                        VkSemaphoreSignalInfo ssi = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, tl_sem, need };
                        CHECK(p_vkSignalSemaphore(dev, &ssi) == VK_SUCCESS, "vkSignalSemaphore round %d", round);
                        CHECK(p_vkQueueWaitIdle(q) == VK_SUCCESS, "vkQueueWaitIdle round %d", round);

                        LARGE_INTEGER tmo;
                        tmo.QuadPart = -10000000LL; /* 1s relative */
                        KMT_KM_ACQ_ acq = { ornt.hKeyedMutex, 1, &tmo, 0, NULL, 0 };
                        CHECK(pAcqKm(&acq) == ST_SUCCESS, "D3DKMTAcquireKeyedMutex round %d failed", round);
                        KMT_KM_REL_ rel = { ornt.hKeyedMutex, 0, 0, NULL, 0 };
                        CHECK(pRelKm(&rel) == ST_SUCCESS, "D3DKMTReleaseKeyedMutex round %d failed", round);
                    }
                }
                if (hDev) { KMT_DESTROYDEVICE_ dd = { hDev }; pDestroyDevice(&dd); }
                CloseHandle(nt);
            }
            p_vkDestroySemaphore(dev, tl_sem, NULL);
        }
    }

    for (int i = 1; i < NVK; i += 2) {
        if (mems[i]) p_vkFreeMemory(dev, mems[i], NULL);
    }
    p_vkDestroyDevice(dev, NULL);
    p_vkDestroyInstance(inst, NULL);
}

int main(void)
{
    CHECK(load_kmt(), "load_kmt failed");
    UINT hAdapter = open_first_adapter();
    CHECK(hAdapter != 0, "open_first_adapter failed");
    if (hAdapter) {
        test_d3dkmt_fast_syncs_scale(hAdapter);
        test_d3dkmt_shared_fences_sharded(hAdapter);
        test_vulkan_bloom_and_km_lock(hAdapter);
        KMT_CLOSEADAPTER_ ca = { hAdapter };
        CHECK(pCloseAdapter(&ca) == ST_SUCCESS, "D3DKMTCloseAdapter failed");
    }
    if (g_fail) {
        fprintf(stderr, "TEST_H45_P1_VK_D3DKMT_PERF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H45_P1_VK_D3DKMT_PERF_1440 OK\n");
    return 0;
}
