/*
 * Focused dual-arch regression test for PerfHunt 1 PH1-ABI-09 (src/d3dkmt.cpp):
 *   1. KmtFastRwLock::wake_writer() zero-spill futex bitset wakeup under concurrent
 *      reader/writer contention (hot QueryAdapterInfo / GetScanLine readers vs
 *      Create/DestroyDevice & Create/DestroySyncObj2 writers).
 *   2. Zero-spill WINAPI / TT_NOSP D3DKMT exports: functional parity, error handling,
 *      and Win64 XMM6-15 callee-saved preservation across:
 *      D3DKMTCreateSynchronizationObject(2), D3DKMTDestroySynchronizationObject,
 *      D3DKMTGetDeviceState, D3DKMTCheckOcclusion, D3DKMT{Get,Set}YieldPercentage,
 *      D3DKMT{Get,Set}MemoryBudgetTarget, D3DKMTReserveGpuVirtualAddress,
 *      D3DKMTIsFeatureEnabled, D3DKMTCreateContext(Virtual)/DestroyContext,
 *      D3DKMTCreateHwContext/DestroyHwContext, D3DKMTCreateHwQueue/DestroyHwQueue,
 *      D3DKMTGetProcessSchedulingPriorityClass, D3DKMT{Get,Set}ProcessSchedulingPriorityBand.
 *   3. O(1) intrusive doubly-linked list multi-waiter register/unregister under sync_lock:
 *      high-fanout concurrent WAIT_ALL / WAIT_ANY across local + NT-shared fences,
 *      duplicate handles, two handles sharing the same shm kmt_fence_map, out-of-order
 *      head/middle/tail unlinks, and fence destruction waking blocked multi-waiters.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define ST_SUCCESS           ((LONG)0x00000000L)
#define ST_ACCESS_VIOLATION  ((LONG)0xC0000005L)
#define ST_INVALID_HANDLE    ((LONG)0xC0000008L)
#define ST_INVALID_PARAMETER ((LONG)0xC000000DL)

/* ---- D3DKMT ABI structs (pinned to src/d3dkmt.cpp for x64 & i386) ---- */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags, hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct {
    UINT hAdapter;
    UINT Type;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
} KMT_QUERYADAPTERINFO;
typedef struct {
    UINT hAdapter;
    UINT VidPnSourceId;
    BOOLEAN InVerticalBlank;
    UINT ScanLine;
} KMT_GETSCANLINE;
typedef struct { HWND hWnd; } KMT_CHECKOCCLUSION;
typedef struct {
    UINT Type;
    union {
        struct { BOOL InitialState; } SynchronizationMutex;
        struct { UINT MaxCount; UINT InitialCount; } Semaphore;
        struct { UINT Reserved[16]; } Reserved;
    };
} KMT_SYNCHRONIZATIONOBJECTINFO;
typedef struct {
    UINT hDevice;
    KMT_SYNCHRONIZATIONOBJECTINFO Info;
    UINT hSyncObject;
} KMT_CREATESYNCHRONIZATIONOBJECT;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct { BOOL InitialState; } SynchronizationMutex;
        struct { UINT MaxCount; UINT InitialCount; } Semaphore;
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCHRONIZATIONOBJECTINFO2;
typedef struct {
    UINT hDevice;
    KMT_SYNCHRONIZATIONOBJECTINFO2 Info;
    UINT hSyncObject;
} KMT_CREATESYNCHRONIZATIONOBJECT2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNCHRONIZATIONOBJECT;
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
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU;

typedef struct { HANDLE hProcess; uint32_t Value; } KMT_PROC_U32;
typedef struct { HANDLE hProcess; int PriorityBand; } KMT_PROC_BAND;
typedef struct { uint32_t hDevice; uint32_t StateType; uint32_t StateValue; uint32_t Reserved; } KMT_GETDEVICESTATE;
typedef struct { uint32_t hAdapter; uint32_t FeatureId; uint32_t Result; } KMT_IS_FEAT;
typedef struct {
    uint32_t hPagingQueue;
    uint32_t _pad0;
    uint64_t BaseAddress;
    uint64_t MinimumAddress;
    uint64_t MaximumAddress;
    uint64_t Size;
    uint32_t ReservationType;
    uint32_t _pad1;
    uint64_t DriverProtection;
    uint64_t VirtualAddress;
    uint64_t PagingFenceValue;
} KMT_RESERVE_VA;
typedef struct {
    uint32_t hDevice;
    uint32_t NodeOrdinal;
    uint32_t EngineAffinity;
    uint32_t Flags;
    void    *pPrivateDriverData;
    uint32_t PrivateDriverDataSize;
    uint32_t ClientHint;
    uint32_t hContext;
} KMT_CREATE_CTX;
typedef struct {
    uint32_t hDevice;
    uint32_t NodeOrdinal;
    uint32_t EngineAffinity;
    uint32_t Flags;
    uint32_t PrivateDriverDataSize;
    void    *pPrivateDriverData;
    uint32_t hHwContext;
} KMT_CREATE_HWCTX;
typedef struct {
    uint32_t hHwContext;
    uint32_t Flags;
    uint32_t PrivateDriverDataSize;
    void    *pPrivateDriverData;
    uint32_t hHwQueue;
} KMT_CREATE_HWQ;

typedef LONG (WINAPI *pfn_kmt1_t)(void *);
typedef LONG (WINAPI *pfn_get_prio_cls_t)(HANDLE, int *);
typedef LONG (WINAPI *pfn_share_objs_t)(UINT, const UINT *, void *, DWORD, HANDLE *);

static pfn_kmt1_t pEnumAdapters;
static pfn_kmt1_t pCloseAdapter;
static pfn_kmt1_t pCreateDevice;
static pfn_kmt1_t pDestroyDevice;
static pfn_kmt1_t pQueryAdapterInfo;
static pfn_kmt1_t pGetScanLine;
static pfn_kmt1_t pCheckOcclusion;
static pfn_kmt1_t pCreateSync;
static pfn_kmt1_t pCreateSync2;
static pfn_kmt1_t pDestroySync;
static pfn_kmt1_t pOpenSyncNt2;
static pfn_kmt1_t pSignalCpu;
static pfn_kmt1_t pWaitCpu;
static pfn_kmt1_t pGetDevState;
static pfn_kmt1_t pGetYield;
static pfn_kmt1_t pSetYield;
static pfn_kmt1_t pGetBudget;
static pfn_kmt1_t pSetBudget;
static pfn_kmt1_t pReserveVA;
static pfn_kmt1_t pIsFeat;
static pfn_kmt1_t pCreateCtx;
static pfn_kmt1_t pCreateCtxVirt;
static pfn_kmt1_t pDestroyCtx;
static pfn_kmt1_t pCreateHwCtx;
static pfn_kmt1_t pDestroyHwCtx;
static pfn_kmt1_t pCreateHwQ;
static pfn_kmt1_t pDestroyHwQ;
static pfn_get_prio_cls_t pGetPrioCls;
static pfn_kmt1_t pGetPrioBand;
static pfn_kmt1_t pSetPrioBand;
static pfn_share_objs_t pShareObjects;

#if defined(__x86_64__)
__attribute__((noinline))
static LONG call_kmt1_xmm(pfn_kmt1_t fn, void *arg, int *xmm_ok)
{
    uint64_t saved[20] __attribute__((aligned(16)));
    uint64_t want[20]  __attribute__((aligned(16)));
    uint64_t got[20]   __attribute__((aligned(16)));
    for (int i = 0; i < 10; i++) {
        want[2 * i]     = 0xA55A000011223344ULL ^ ((uint64_t)(i + 6) * 0x0101010101010101ULL);
        want[2 * i + 1] = 0x5AA5FEDCBA987654ULL ^ ((uint64_t)(i + 6) * 0x1020304050607080ULL);
    }
    register void *r_sav __asm__("r12") = saved;
    register void *r_wnt __asm__("r13") = want;
    register void *r_got __asm__("r14") = got;
    register void *r_fn  __asm__("r15") = (void *)fn;
    void *arg_io = arg;
    LONG ret;
    __asm__ __volatile__(
        "movaps %%xmm6,  0x00(%%r12)\n\t"
        "movaps %%xmm7,  0x10(%%r12)\n\t"
        "movaps %%xmm8,  0x20(%%r12)\n\t"
        "movaps %%xmm9,  0x30(%%r12)\n\t"
        "movaps %%xmm10, 0x40(%%r12)\n\t"
        "movaps %%xmm11, 0x50(%%r12)\n\t"
        "movaps %%xmm12, 0x60(%%r12)\n\t"
        "movaps %%xmm13, 0x70(%%r12)\n\t"
        "movaps %%xmm14, 0x80(%%r12)\n\t"
        "movaps %%xmm15, 0x90(%%r12)\n\t"
        "movaps 0x00(%%r13), %%xmm6\n\t"
        "movaps 0x10(%%r13), %%xmm7\n\t"
        "movaps 0x20(%%r13), %%xmm8\n\t"
        "movaps 0x30(%%r13), %%xmm9\n\t"
        "movaps 0x40(%%r13), %%xmm10\n\t"
        "movaps 0x50(%%r13), %%xmm11\n\t"
        "movaps 0x60(%%r13), %%xmm12\n\t"
        "movaps 0x70(%%r13), %%xmm13\n\t"
        "movaps 0x80(%%r13), %%xmm14\n\t"
        "movaps 0x90(%%r13), %%xmm15\n\t"
        "movq %%rsp, %%rbx\n\t"
        "andq $-16, %%rsp\n\t"
        "subq $0x20, %%rsp\n\t"
        "call *%%r15\n\t"
        "movq %%rbx, %%rsp\n\t"
        "movaps %%xmm6,  0x00(%%r14)\n\t"
        "movaps %%xmm7,  0x10(%%r14)\n\t"
        "movaps %%xmm8,  0x20(%%r14)\n\t"
        "movaps %%xmm9,  0x30(%%r14)\n\t"
        "movaps %%xmm10, 0x40(%%r14)\n\t"
        "movaps %%xmm11, 0x50(%%r14)\n\t"
        "movaps %%xmm12, 0x60(%%r14)\n\t"
        "movaps %%xmm13, 0x70(%%r14)\n\t"
        "movaps %%xmm14, 0x80(%%r14)\n\t"
        "movaps %%xmm15, 0x90(%%r14)\n\t"
        "movaps 0x00(%%r12), %%xmm6\n\t"
        "movaps 0x10(%%r12), %%xmm7\n\t"
        "movaps 0x20(%%r12), %%xmm8\n\t"
        "movaps 0x30(%%r12), %%xmm9\n\t"
        "movaps 0x40(%%r12), %%xmm10\n\t"
        "movaps 0x50(%%r12), %%xmm11\n\t"
        "movaps 0x60(%%r12), %%xmm12\n\t"
        "movaps 0x70(%%r12), %%xmm13\n\t"
        "movaps 0x80(%%r12), %%xmm14\n\t"
        "movaps 0x90(%%r12), %%xmm15\n\t"
        : "=a"(ret), "+c"(arg_io)
        : "r"(r_sav), "r"(r_wnt), "r"(r_got), "r"(r_fn)
        : "rbx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
    *xmm_ok = (memcmp(want, got, sizeof want) == 0);
    return ret;
}
#else
static LONG call_kmt1_xmm(pfn_kmt1_t fn, void *arg, int *xmm_ok)
{
    *xmm_ok = 1;
    return fn(arg);
}
#endif

static UINT make_fence(UINT hDevice, UINT flags, UINT64 init_val)
{
    KMT_CREATESYNCHRONIZATIONOBJECT2 c;
    memset(&c, 0, sizeof c);
    c.hDevice = hDevice;
    c.Info.Type = 5; /* KMT_SYNC_MONITORED_FENCE */
    c.Info.Flags = flags;
    c.Info.MonitoredFence.InitialFenceValue = init_val;
    int ok = 0;
    LONG st = call_kmt1_xmm(pCreateSync2, &c, &ok);
    CHECK(st == ST_SUCCESS && ok && c.hSyncObject != 0,
          "make_fence flags=%u st=0x%08lx ok=%d h=%u", flags, (unsigned long)st, ok, c.hSyncObject);
    return c.hSyncObject;
}

static void destroy_sync(UINT h)
{
    if (!h) return;
    KMT_DESTROYSYNCHRONIZATIONOBJECT d = { h };
    int ok = 0;
    LONG st = call_kmt1_xmm(pDestroySync, &d, &ok);
    CHECK(st == ST_SUCCESS && ok, "destroy_sync(%u) st=0x%08lx ok=%d", h, (unsigned long)st, ok);
}

/* ---- Test 1: All touched D3DKMT exports parity + XMM6-15 preservation ---- */
static void test_exports_parity_and_xmm(UINT hAdapter, UINT hDevice)
{
    int ok = 0;
    LONG st;

    /* Read-only page for write-probe tests */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    /* 1. D3DKMTCreateSynchronizationObject (v1 mutex + semaphore + invalid type) */
    {
        KMT_CREATESYNCHRONIZATIONOBJECT c1;
        memset(&c1, 0, sizeof c1);
        c1.hDevice = hDevice;
        c1.Info.Type = 1; /* MUTEX */
        c1.Info.SynchronizationMutex.InitialState = TRUE;
        st = call_kmt1_xmm(pCreateSync, &c1, &ok);
        CHECK(st == ST_SUCCESS && ok && c1.hSyncObject != 0, "CreateSync1 mutex st=0x%08lx ok=%d", (unsigned long)st, ok);
        destroy_sync(c1.hSyncObject);

        memset(&c1, 0, sizeof c1);
        c1.hDevice = hDevice;
        c1.Info.Type = 2; /* SEMAPHORE */
        c1.Info.Semaphore.MaxCount = 4;
        c1.Info.Semaphore.InitialCount = 1;
        st = call_kmt1_xmm(pCreateSync, &c1, &ok);
        CHECK(st == ST_SUCCESS && ok && c1.hSyncObject != 0, "CreateSync1 sem st=0x%08lx ok=%d", (unsigned long)st, ok);
        destroy_sync(c1.hSyncObject);

        memset(&c1, 0, sizeof c1);
        c1.hDevice = hDevice;
        c1.Info.Type = 5; /* MONITORED_FENCE invalid on v1 */
        st = call_kmt1_xmm(pCreateSync, &c1, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "CreateSync1 bad type st=0x%08lx ok=%d", (unsigned long)st, ok);

        st = call_kmt1_xmm(pCreateSync, NULL, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "CreateSync1 NULL");
        st = call_kmt1_xmm(pCreateSync, ro_page, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "CreateSync1 RO");
    }

    /* 2. D3DKMTCreateSynchronizationObject2 */
    {
        UINT hf = make_fence(hDevice, 0, 7);
        destroy_sync(hf);
        st = call_kmt1_xmm(pCreateSync2, NULL, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "CreateSync2 NULL");
        st = call_kmt1_xmm(pCreateSync2, ro_page, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "CreateSync2 RO");
    }

    /* 3. D3DKMTGetDeviceState */
    {
        KMT_GETDEVICESTATE ds = { hDevice, 1u, 0xDEADBEEFu, 0 };
        st = call_kmt1_xmm(pGetDevState, &ds, &ok);
        CHECK(st == ST_SUCCESS && ok && ds.StateValue == 1u, "GetDeviceState EXEC=%u", ds.StateValue);
        ds.StateType = 2u; ds.StateValue = 99u;
        st = call_kmt1_xmm(pGetDevState, &ds, &ok);
        CHECK(st == ST_SUCCESS && ok && ds.StateValue == 0u, "GetDeviceState PRESENT=%u", ds.StateValue);
        ds.StateType = 3u; ds.StateValue = 99u;
        st = call_kmt1_xmm(pGetDevState, &ds, &ok);
        CHECK(st == ST_SUCCESS && ok && ds.StateValue == 0u, "GetDeviceState RESET=%u", ds.StateValue);
        st = call_kmt1_xmm(pGetDevState, NULL, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "GetDeviceState NULL");
        st = call_kmt1_xmm(pGetDevState, ro_page, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "GetDeviceState RO");
    }

    /* 4. D3DKMTCheckOcclusion */
    {
        HWND hw = CreateWindowExA(0, "STATIC", "ph1_occ", WS_OVERLAPPEDWINDOW,
                                  0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(hw != NULL, "CreateWindowExA for CheckOcclusion");
        KMT_CHECKOCCLUSION co = { hw };
        st = call_kmt1_xmm(pCheckOcclusion, &co, &ok);
        CHECK(st == ST_SUCCESS && ok, "CheckOcclusion live hwnd st=0x%08lx ok=%d", (unsigned long)st, ok);
        DestroyWindow(hw);
        st = call_kmt1_xmm(pCheckOcclusion, &co, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "CheckOcclusion destroyed hwnd st=0x%08lx ok=%d", (unsigned long)st, ok);
        co.hWnd = NULL;
        st = call_kmt1_xmm(pCheckOcclusion, &co, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "CheckOcclusion NULL hwnd");
        st = call_kmt1_xmm(pCheckOcclusion, NULL, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "CheckOcclusion NULL ptr");
    }

    /* 5. D3DKMT{Get,Set}YieldPercentage & D3DKMT{Get,Set}MemoryBudgetTarget */
    {
        KMT_PROC_U32 y = { GetCurrentProcess(), 42u };
        st = call_kmt1_xmm(pSetYield, &y, &ok);
        CHECK(st == ST_SUCCESS && ok, "SetYield 42");
        y.Value = 0;
        st = call_kmt1_xmm(pGetYield, &y, &ok);
        CHECK(st == ST_SUCCESS && ok && y.Value == 42u, "GetYield=%u", y.Value);
        y.Value = 101u;
        st = call_kmt1_xmm(pSetYield, &y, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "SetYield 101 invalid");
        y.Value = 0u;
        st = call_kmt1_xmm(pSetYield, &y, &ok);
        CHECK(st == ST_SUCCESS && ok, "SetYield restore 0");
        st = call_kmt1_xmm(pGetYield, ro_page, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "GetYield RO");

        KMT_PROC_U32 b = { GetCurrentProcess(), 0x12345678u };
        st = call_kmt1_xmm(pSetBudget, &b, &ok);
        CHECK(st == ST_SUCCESS && ok, "SetBudget");
        b.Value = 0;
        st = call_kmt1_xmm(pGetBudget, &b, &ok);
        CHECK(st == ST_SUCCESS && ok && b.Value == 0x12345678u, "GetBudget=0x%x", b.Value);
        b.Value = 0;
        call_kmt1_xmm(pSetBudget, &b, &ok);
        st = call_kmt1_xmm(pGetBudget, ro_page, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "GetBudget RO");
    }

    /* 6. D3DKMTReserveGpuVirtualAddress & D3DKMTIsFeatureEnabled */
    {
        KMT_RESERVE_VA r1, r2;
        memset(&r1, 0, sizeof r1);
        memset(&r2, 0, sizeof r2);
        r1.PagingFenceValue = 999;
        st = call_kmt1_xmm(pReserveVA, &r1, &ok);
        CHECK(st == ST_SUCCESS && ok && r1.VirtualAddress != 0 && r1.PagingFenceValue == 0,
              "ReserveVA1 va=0x%llx fence=%llu", (unsigned long long)r1.VirtualAddress, (unsigned long long)r1.PagingFenceValue);
        st = call_kmt1_xmm(pReserveVA, &r2, &ok);
        CHECK(st == ST_SUCCESS && ok && r2.VirtualAddress > r1.VirtualAddress, "ReserveVA2 monotonic");
        st = call_kmt1_xmm(pReserveVA, ro_page, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "ReserveVA RO");

        KMT_IS_FEAT ft = { hAdapter, 1u, 0xCAFEBABEu };
        st = call_kmt1_xmm(pIsFeat, &ft, &ok);
        CHECK(st == ST_SUCCESS && ok && ft.Result == 0u, "IsFeatureEnabled Result=%u", ft.Result);
        st = call_kmt1_xmm(pIsFeat, ro_page, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "IsFeatureEnabled RO");
    }

    /* 7. Context / ContextVirtual / HwContext / HwQueue create + destroy */
    {
        KMT_CREATE_CTX cc;
        memset(&cc, 0, sizeof cc);
        cc.hDevice = hDevice;
        st = call_kmt1_xmm(pCreateCtx, &cc, &ok);
        CHECK(st == ST_SUCCESS && ok && cc.hContext != 0, "CreateContext h=%u", cc.hContext);
        uint32_t h = cc.hContext;
        st = call_kmt1_xmm(pDestroyCtx, &h, &ok);
        CHECK(st == ST_SUCCESS && ok, "DestroyContext");
        st = call_kmt1_xmm(pDestroyCtx, &h, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "DestroyContext double-free");

        memset(&cc, 0, sizeof cc);
        cc.hDevice = hDevice;
        st = call_kmt1_xmm(pCreateCtxVirt, &cc, &ok);
        CHECK(st == ST_SUCCESS && ok && cc.hContext != 0, "CreateContextVirtual h=%u", cc.hContext);
        h = cc.hContext;
        st = call_kmt1_xmm(pDestroyCtx, &h, &ok);
        CHECK(st == ST_SUCCESS && ok, "DestroyContext(virt)");

        KMT_CREATE_HWCTX hc;
        memset(&hc, 0, sizeof hc);
        hc.hDevice = hDevice;
        st = call_kmt1_xmm(pCreateHwCtx, &hc, &ok);
        CHECK(st == ST_SUCCESS && ok && hc.hHwContext != 0, "CreateHwContext h=%u", hc.hHwContext);

        KMT_CREATE_HWQ hq;
        memset(&hq, 0, sizeof hq);
        hq.hHwContext = hc.hHwContext;
        st = call_kmt1_xmm(pCreateHwQ, &hq, &ok);
        CHECK(st == ST_SUCCESS && ok && hq.hHwQueue != 0, "CreateHwQueue h=%u", hq.hHwQueue);

        h = hq.hHwQueue;
        st = call_kmt1_xmm(pDestroyHwQ, &h, &ok);
        CHECK(st == ST_SUCCESS && ok, "DestroyHwQueue");
        st = call_kmt1_xmm(pDestroyHwQ, &h, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "DestroyHwQueue double-free");

        h = hc.hHwContext;
        st = call_kmt1_xmm(pDestroyHwCtx, &h, &ok);
        CHECK(st == ST_SUCCESS && ok, "DestroyHwContext");
        st = call_kmt1_xmm(pDestroyHwCtx, &h, &ok);
        CHECK(st == ST_INVALID_PARAMETER && ok, "DestroyHwContext double-free");
    }

    /* 8. Process scheduling priority class / band neighbors */
    {
        int cls = -1;
        st = pGetPrioCls(GetCurrentProcess(), &cls);
        CHECK(st == ST_SUCCESS && cls >= 0, "GetPrioCls=%d", cls);
        KMT_PROC_BAND pb = { GetCurrentProcess(), 2 };
        st = call_kmt1_xmm(pSetPrioBand, &pb, &ok);
        CHECK(st == ST_SUCCESS && ok, "SetPrioBand 2");
        pb.PriorityBand = -1;
        st = call_kmt1_xmm(pGetPrioBand, &pb, &ok);
        CHECK(st == ST_SUCCESS && ok && pb.PriorityBand == 2, "GetPrioBand=%d", pb.PriorityBand);
        pb.PriorityBand = 0;
        call_kmt1_xmm(pSetPrioBand, &pb, &ok);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ---- Test 2: KmtFastRwLock::wake_writer() contention stress ---- */
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    volatile LONG stop;
    LONG xmm_bad;
    LONG ops;
} rw_stress_ctx;

static DWORD WINAPI rw_reader_thread(void *arg)
{
    rw_stress_ctx *ctx = (rw_stress_ctx *)arg;
    GUID g;
    KMT_QUERYADAPTERINFO q = { ctx->hAdapter, 4u /* ADAPTERGUID */, &g, sizeof g };
    KMT_GETSCANLINE sl;
    memset(&sl, 0, sizeof sl);
    sl.hAdapter = ctx->hAdapter;
    int iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        int ok1 = 0, ok2 = 0;
        call_kmt1_xmm(pQueryAdapterInfo, &q, &ok1);
        call_kmt1_xmm(pGetScanLine, &sl, &ok2);
        if (!ok1 || !ok2) InterlockedIncrement(&ctx->xmm_bad);
        iter++;
    }
    InterlockedExchangeAdd(&ctx->ops, iter);
    return 0;
}

static DWORD WINAPI rw_writer_thread(void *arg)
{
    rw_stress_ctx *ctx = (rw_stress_ctx *)arg;
    for (int i = 0; i < 80; i++) {
        /* Creating & destroying sync objects acquires st->fast_lock.wrlock() while readers hold rdlock(),
         * forcing readers' KmtFastRwLock::rdunlock() to execute wake_writer(). */
        KMT_CREATESYNCHRONIZATIONOBJECT2 c;
        memset(&c, 0, sizeof c);
        c.hDevice = ctx->hDevice;
        c.Info.Type = 5;
        if (pCreateSync2(&c) == ST_SUCCESS && c.hSyncObject) {
            KMT_DESTROYSYNCHRONIZATIONOBJECT d = { c.hSyncObject };
            pDestroySync(&d);
        }
    }
    return 0;
}

static void test_fast_rwlock_wake_writer_stress(UINT hAdapter, UINT hDevice)
{
    rw_stress_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.hAdapter = hAdapter;
    ctx.hDevice = hDevice;

    HANDLE rth[4], wth[2];
    for (int i = 0; i < 4; i++) rth[i] = CreateThread(NULL, 0, rw_reader_thread, &ctx, 0, NULL);
    for (int i = 0; i < 2; i++) wth[i] = CreateThread(NULL, 0, rw_writer_thread, &ctx, 0, NULL);

    DWORD wr = WaitForMultipleObjects(2, wth, TRUE, 15000);
    CHECK(wr == WAIT_OBJECT_0, "rw_writer_threads completed (wr=%lu)", (unsigned long)wr);
    InterlockedExchange(&ctx.stop, 1);
    DWORD rr = WaitForMultipleObjects(4, rth, TRUE, 15000);
    CHECK(rr == WAIT_OBJECT_0, "rw_reader_threads completed (rr=%lu)", (unsigned long)rr);
    for (int i = 0; i < 4; i++) CloseHandle(rth[i]);
    for (int i = 0; i < 2; i++) CloseHandle(wth[i]);

    CHECK(ctx.xmm_bad == 0 && ctx.ops > 0, "KmtFastRwLock wake_writer stress xmm_bad=%ld ops=%ld",
          (long)ctx.xmm_bad, (long)ctx.ops);
}

/* ---- Test 3: O(1) intrusive DLL kmt_multi_waiter stress & edge cases ---- */
#define MW_NFENCES 12
#define MW_NWAITERS 12

typedef struct {
    UINT hDevice;
    UINT handles[MW_NFENCES];
    UINT64 targets[MW_NFENCES];
    UINT count;
    UINT flags;
    HANDLE ready_ev;
    LONG status;
} mw_wait_arg;

static DWORD WINAPI mw_waiter_thread(void *p)
{
    mw_wait_arg *a = (mw_wait_arg *)p;
    KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU w;
    memset(&w, 0, sizeof w);
    w.hDevice = a->hDevice;
    w.ObjectCount = a->count;
    w.ObjectHandleArray = a->handles;
    w.FenceValueArray = a->targets;
    w.Flags = a->flags;
    if (a->ready_ev) SetEvent(a->ready_ev);
    a->status = pWaitCpu(&w);
    return 0;
}

static void signal_fence(UINT hDevice, UINT hSync, UINT64 val)
{
    KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU s;
    memset(&s, 0, sizeof s);
    s.hDevice = hDevice;
    s.ObjectCount = 1;
    s.ObjectHandleArray = &hSync;
    s.FenceValueArray = &val;
    LONG st = pSignalCpu(&s);
    CHECK(st == ST_SUCCESS, "signal_fence(%u, %llu) st=0x%08lx", hSync, (unsigned long long)val, (unsigned long)st);
}

static void test_multi_waiter_intrusive_dll(UINT hDevice)
{
    /* Mix of local fences + NT-shared fences (with two local handles aliasing the same shm kmt_fence_map!) */
    UINT fences[MW_NFENCES];
    memset(fences, 0, sizeof fences);
    for (int i = 0; i < MW_NFENCES - 3; i++)
        fences[i] = make_fence(hDevice, 0, 0);
    /* Shared fences */
    fences[MW_NFENCES - 3] = make_fence(hDevice, 3u /* SHARED | NT_SECURITY */, 0);
    fences[MW_NFENCES - 2] = make_fence(hDevice, 3u /* SHARED | NT_SECURITY */, 0);

    /* Alias the last shared fence through D3DKMTShareObjects + OpenSyncObjectFromNtHandle2
     * so two distinct kmt_sync_obj handles point to the SAME kmt_fence_map (tests per-entry shm_link!). */
    HANDLE hNt = NULL;
    LONG sh_st = pShareObjects(1, &fences[MW_NFENCES - 2], NULL, GENERIC_ALL, &hNt);
    CHECK(sh_st == ST_SUCCESS && hNt != NULL, "D3DKMTShareObjects st=0x%08lx hNt=%p", (unsigned long)sh_st, hNt);
    if (hNt) {
        KMT_OPENSYNCOBJECTFROMNTHANDLE2 o2;
        memset(&o2, 0, sizeof o2);
        o2.hNtHandle = hNt;
        o2.hDevice = hDevice;
        LONG ost = pOpenSyncNt2(&o2);
        CHECK(ost == ST_SUCCESS && o2.hSyncObject != 0, "OpenSyncObjectFromNtHandle2 st=0x%08lx h=%u",
              (unsigned long)ost, o2.hSyncObject);
        fences[MW_NFENCES - 1] = o2.hSyncObject;
        CloseHandle(hNt);
    } else {
        fences[MW_NFENCES - 1] = make_fence(hDevice, 0, 0);
    }

    /* Round A: 12 waiters on overlapping fence sets (including duplicate handle + shared alias),
     * woken OUT OF ORDER (middle, tail, head) via WAIT_ANY to stress every DLL unlink case! */
    mw_wait_arg args[MW_NWAITERS];
    HANDLE ths[MW_NWAITERS];
    for (int w = 0; w < MW_NWAITERS; w++) {
        memset(&args[w], 0, sizeof args[w]);
        args[w].hDevice = hDevice;
        args[w].flags = 1u; /* WAIT_ANY */
        /* Wait on own fence + next fence + duplicate of own fence + shared fence + aliased shared fence */
        args[w].handles[0] = fences[w];
        args[w].targets[0] = 10;
        args[w].handles[1] = fences[(w + 1) % (MW_NFENCES - 2)];
        args[w].targets[1] = 100;
        args[w].handles[2] = fences[w]; /* duplicate handle -> tests dedup */
        args[w].targets[2] = 10;
        args[w].handles[3] = fences[MW_NFENCES - 2]; /* shared */
        args[w].targets[3] = 200;
        args[w].handles[4] = fences[MW_NFENCES - 1]; /* distinct handle, SAME shm kmt_fence_map */
        args[w].targets[4] = 200;
        args[w].count = 5;
        args[w].status = -1;
        ths[w] = CreateThread(NULL, 0, mw_waiter_thread, &args[w], 0, NULL);
    }
    Sleep(30); /* Let waiters register & sleep in DLLs */

    /* Wake in middle -> tail -> head order */
    int order[MW_NWAITERS] = { 5, 6, 11, 0, 3, 8, 10, 1, 4, 9, 2, 7 };
    for (int k = 0; k < MW_NWAITERS; k++) {
        int idx = order[k];
        if (idx == MW_NFENCES - 1) continue; /* aliased with MW_NFENCES - 2 */
        signal_fence(hDevice, fences[idx], 10);
        if (k % 3 == 0) Sleep(2);
    }
    DWORD wr = WaitForMultipleObjects(MW_NWAITERS, ths, TRUE, 10000);
    CHECK(wr == WAIT_OBJECT_0, "Round A WAIT_ANY out-of-order unlink wr=%lu", (unsigned long)wr);
    for (int w = 0; w < MW_NWAITERS; w++) {
        CHECK(args[w].status == ST_SUCCESS, "Round A waiter %d status=0x%08lx", w, (unsigned long)args[w].status);
        CloseHandle(ths[w]);
    }

    /* Round B: WAIT_ALL across all fences (including both handles to the shared shm map),
     * verifying subsequent waits still wake cleanly after Round A's unlinks! */
    mw_wait_arg all_arg;
    memset(&all_arg, 0, sizeof all_arg);
    all_arg.hDevice = hDevice;
    all_arg.flags = 0u; /* WAIT_ALL */
    all_arg.count = MW_NFENCES;
    for (int i = 0; i < MW_NFENCES; i++) {
        all_arg.handles[i] = fences[i];
        all_arg.targets[i] = 250;
    }
    all_arg.status = -1;
    HANDLE th_all = CreateThread(NULL, 0, mw_waiter_thread, &all_arg, 0, NULL);
    Sleep(20);
    for (int i = 0; i < MW_NFENCES - 1; i++) signal_fence(hDevice, fences[i], 250);
    /* Note: fences[MW_NFENCES-1] aliases fences[MW_NFENCES-2] so signaling -2 satisfies both! */
    CHECK(WaitForSingleObject(th_all, 10000) == WAIT_OBJECT_0 && all_arg.status == ST_SUCCESS,
          "Round B WAIT_ALL across all fences + shm alias status=0x%08lx", (unsigned long)all_arg.status);
    CloseHandle(th_all);

    /* Round C: Destroy one fence while two multi-waiters are blocked on it -> both wake with
     * STATUS_INVALID_HANDLE and cleanly unlink from remaining live fences! */
    UINT victim = make_fence(hDevice, 0, 0);
    mw_wait_arg darg[2];
    HANDLE dth[2];
    for (int i = 0; i < 2; i++) {
        memset(&darg[i], 0, sizeof darg[i]);
        darg[i].hDevice = hDevice;
        darg[i].flags = 0; /* WAIT_ALL */
        darg[i].handles[0] = fences[0];
        darg[i].targets[0] = 500;
        darg[i].handles[1] = victim;
        darg[i].targets[1] = 1;
        darg[i].count = 2;
        darg[i].status = -1;
        dth[i] = CreateThread(NULL, 0, mw_waiter_thread, &darg[i], 0, NULL);
    }
    Sleep(25);
    destroy_sync(victim);
    CHECK(WaitForMultipleObjects(2, dth, TRUE, 10000) == WAIT_OBJECT_0, "Round C destroy wakes multi-waiters");
    for (int i = 0; i < 2; i++) {
        CHECK(darg[i].status == ST_INVALID_HANDLE, "Round C waiter %d status=0x%08lx", i, (unsigned long)darg[i].status);
        CloseHandle(dth[i]);
    }

    /* Post-C sanity: fences[0] DLL is still healthy for a fresh waiter */
    mw_wait_arg post;
    memset(&post, 0, sizeof post);
    post.hDevice = hDevice;
    post.handles[0] = fences[0]; post.targets[0] = 500;
    post.handles[1] = fences[1]; post.targets[1] = 500;
    post.count = 2;
    post.status = -1;
    HANDLE th_post = CreateThread(NULL, 0, mw_waiter_thread, &post, 0, NULL);
    Sleep(15);
    signal_fence(hDevice, fences[0], 500);
    signal_fence(hDevice, fences[1], 500);
    CHECK(WaitForSingleObject(th_post, 10000) == WAIT_OBJECT_0 && post.status == ST_SUCCESS,
          "Post-destroy multi-waiter health status=0x%08lx", (unsigned long)post.status);
    CloseHandle(th_post);

    for (int i = 0; i < MW_NFENCES; i++) destroy_sync(fences[i]);
}

int main(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll)");
    if (!gdi) return 1;

#define LOAD(var, sym, type) do { \
    var = (type)GetProcAddress(gdi, sym); \
    CHECK(var != NULL, "GetProcAddress(" sym ")"); \
} while (0)
    LOAD(pEnumAdapters,    "D3DKMTEnumAdapters",                        pfn_kmt1_t);
    LOAD(pCloseAdapter,    "D3DKMTCloseAdapter",                        pfn_kmt1_t);
    LOAD(pCreateDevice,    "D3DKMTCreateDevice",                        pfn_kmt1_t);
    LOAD(pDestroyDevice,   "D3DKMTDestroyDevice",                       pfn_kmt1_t);
    LOAD(pQueryAdapterInfo,"D3DKMTQueryAdapterInfo",                    pfn_kmt1_t);
    LOAD(pGetScanLine,     "D3DKMTGetScanLine",                         pfn_kmt1_t);
    LOAD(pCheckOcclusion,  "D3DKMTCheckOcclusion",                      pfn_kmt1_t);
    LOAD(pCreateSync,      "D3DKMTCreateSynchronizationObject",         pfn_kmt1_t);
    LOAD(pCreateSync2,     "D3DKMTCreateSynchronizationObject2",        pfn_kmt1_t);
    LOAD(pDestroySync,     "D3DKMTDestroySynchronizationObject",        pfn_kmt1_t);
    LOAD(pOpenSyncNt2,     "D3DKMTOpenSyncObjectFromNtHandle2",         pfn_kmt1_t);
    LOAD(pSignalCpu,       "D3DKMTSignalSynchronizationObjectFromCpu",  pfn_kmt1_t);
    LOAD(pWaitCpu,         "D3DKMTWaitForSynchronizationObjectFromCpu", pfn_kmt1_t);
    LOAD(pGetDevState,     "D3DKMTGetDeviceState",                      pfn_kmt1_t);
    LOAD(pGetYield,        "D3DKMTGetYieldPercentage",                  pfn_kmt1_t);
    LOAD(pSetYield,        "D3DKMTSetYieldPercentage",                  pfn_kmt1_t);
    LOAD(pGetBudget,       "D3DKMTGetMemoryBudgetTarget",               pfn_kmt1_t);
    LOAD(pSetBudget,       "D3DKMTSetMemoryBudgetTarget",               pfn_kmt1_t);
    LOAD(pReserveVA,       "D3DKMTReserveGpuVirtualAddress",            pfn_kmt1_t);
    LOAD(pIsFeat,          "D3DKMTIsFeatureEnabled",                    pfn_kmt1_t);
    LOAD(pCreateCtx,       "D3DKMTCreateContext",                       pfn_kmt1_t);
    LOAD(pCreateCtxVirt,   "D3DKMTCreateContextVirtual",                pfn_kmt1_t);
    LOAD(pDestroyCtx,      "D3DKMTDestroyContext",                      pfn_kmt1_t);
    LOAD(pCreateHwCtx,     "D3DKMTCreateHwContext",                     pfn_kmt1_t);
    LOAD(pDestroyHwCtx,    "D3DKMTDestroyHwContext",                    pfn_kmt1_t);
    LOAD(pCreateHwQ,       "D3DKMTCreateHwQueue",                       pfn_kmt1_t);
    LOAD(pDestroyHwQ,      "D3DKMTDestroyHwQueue",                      pfn_kmt1_t);
    LOAD(pGetPrioCls,      "D3DKMTGetProcessSchedulingPriorityClass",   pfn_get_prio_cls_t);
    LOAD(pGetPrioBand,     "D3DKMTGetProcessSchedulingPriorityBand",    pfn_kmt1_t);
    LOAD(pSetPrioBand,     "D3DKMTSetProcessSchedulingPriorityBand",    pfn_kmt1_t);
    LOAD(pShareObjects,    "D3DKMTShareObjects",                        pfn_share_objs_t);
#undef LOAD

    if (g_fails) return 1;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    LONG st = pEnumAdapters(&ea);
    CHECK(st == ST_SUCCESS && ea.NumAdapters > 0, "EnumAdapters st=0x%08lx n=%lu", (unsigned long)st, (unsigned long)ea.NumAdapters);
    if (ea.NumAdapters == 0) return 1;
    UINT hAdapter = ea.Adapters[0].hAdapter;

    KMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    st = pCreateDevice(&cd);
    CHECK(st == ST_SUCCESS && cd.hDevice != 0, "CreateDevice st=0x%08lx h=%u", (unsigned long)st, cd.hDevice);

    if (cd.hDevice) {
        test_exports_parity_and_xmm(hAdapter, cd.hDevice);
        test_fast_rwlock_wake_writer_stress(hAdapter, cd.hDevice);
        test_multi_waiter_intrusive_dll(cd.hDevice);

        KMT_DESTROYDEVICE dd = { cd.hDevice };
        CHECK(pDestroyDevice(&dd) == ST_SUCCESS, "DestroyDevice");
    }

    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER ca = { ea.Adapters[i].hAdapter };
        pCloseAdapter(&ca);
    }

    if (g_fails) {
        fprintf(stderr, "TEST_PH1_ABI_D3DKMT_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_PH1_ABI_D3DKMT_1440 OK (%d checks)\n", g_checks);
    return 0;
}
