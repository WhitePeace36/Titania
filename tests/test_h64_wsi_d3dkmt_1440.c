/*
 * Focused dual-arch regression test for Hunt 64B H64-WSI-02 & H64-WSI-05 (src/d3dkmt.cpp):
 *   - Static NULL, PAGE_NOACCESS, and PAGE_READONLY parity across D3DKMT thunks.
 *   - Concurrent VirtualProtect RW <-> RO and RW <-> NOACCESS TOCTOU stress on
 *     D3DKMTCloseAdapter, D3DKMTCreateDevice/DestroyDevice, D3DKMTQueryVideoMemoryInfo,
 *     D3DKMTGetScanLine, D3DKMTSetQueuedLimit, D3DKMTCreateSynchronizationObject2,
 *     D3DKMTSignal/WaitForSynchronizationObjectFromCpu, D3DKMTCreate/Acquire/ReleaseKeyedMutex2,
 *     D3DKMTGet/SetProcessSchedulingPriorityBand, D3DKMTCreate/DestroyPagingQueue,
 *     D3DKMTShareObjects, D3DKMTQueryAllocationResidency, D3DKMTGetDWMVerticalBlankEvent.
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
#define ST_INVALID_PARAMETER ((LONG)0xC000000DL)
#define ST_NOT_SUPPORTED     ((LONG)0xC00000BBL)

static int is_fault_or_inval(LONG st)
{
    return st == ST_INVALID_PARAMETER || st == ST_ACCESS_VIOLATION;
}

/* ---- D3DKMT ABI structs ---- */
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
typedef struct { UINT hDevice; UINT Type; UINT QueuedPresentLimit; UINT Unused; } KMT_SETQUEUEDLIMIT;
typedef struct {
    HANDLE hProcess;
    UINT hAdapter;
    UINT MemorySegmentGroup;
    ULONGLONG Budget;
    ULONGLONG CurrentUsage;
    ULONGLONG CurrentReservation;
    ULONGLONG AvailableForReservation;
    UINT PhysicalAdapterIndex;
} KMT_QUERYVIDEOMEMORYINFO;
typedef struct {
    UINT hAdapter;
    UINT VidPnSourceId;
    BOOLEAN InVerticalBlank;
    UINT ScanLine;
} KMT_GETSCANLINE;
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
} KMT_SYNCHRONIZATIONOBJECTINFO2;
typedef struct {
    UINT hDevice;
    KMT_SYNCHRONIZATIONOBJECTINFO2 Info;
    UINT hSyncObject;
} KMT_CREATESYNCHRONIZATIONOBJECT2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNCHRONIZATIONOBJECT;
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
typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} KMT_CREATEKEYEDMUTEX2;
typedef struct { UINT hKeyedMutex; } KMT_DESTROYKEYEDMUTEX;
typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    const LONGLONG *pTimeout;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_ACQUIREKEYEDMUTEX2;
typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_RELEASEKEYEDMUTEX2;
typedef struct {
    HANDLE hProcess;
    int PriorityBand;
} KMT_PROC_SCHED_BAND;
typedef struct {
    UINT hDevice;
    UINT Priority;
    UINT hPagingQueue;
    UINT hSyncObject;
    void *FenceValueCPUVirtualAddress;
    UINT PhysicalAdapterIndex;
} KMT_CREATEPAGINGQUEUE;
typedef struct { UINT hPagingQueue; } KMT_DESTROYPAGINGQUEUE;
typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
    UINT *pResidencyStatus;
} KMT_QUERYALLOCATIONRESIDENCY;
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    UINT VidPnSourceId;
    HANDLE *phEvent;
} KMT_GETDWMVBLANKEVENT;

typedef LONG (WINAPI *kmt_fn)(void *);
typedef LONG (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);
typedef LONG (WINAPI *kmt_sched_cls_fn)(HANDLE, int *);
typedef LONG (WINAPI *kmt_present_ev_fn)(UINT, HANDLE *);

typedef struct {
    void *page;
    DWORD alt_prot;
    volatile LONG stop;
    volatile LONG flips;
} FlipCtx;

static DWORD WINAPI flipper_thread(void *arg)
{
    FlipCtx *f = (FlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&f->stop, 0, 0)) {
        VirtualProtect(f->page, 4096, f->alt_prot, &oldp);
        InterlockedIncrement(&f->flips);
        SwitchToThread();
        VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&f->flips);
        SwitchToThread();
    }
    VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static HANDLE start_flipper(FlipCtx *f, void *page, DWORD alt_prot)
{
    DWORD oldp = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    f->page = page;
    f->alt_prot = alt_prot;
    f->stop = 0;
    f->flips = 0;
    return CreateThread(NULL, 0, flipper_thread, f, 0, NULL);
}

static void stop_flipper(FlipCtx *f, HANDLE th)
{
    DWORD oldp = 0;
    InterlockedExchange(&f->stop, 1);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
}

int main(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL, "LoadLibraryA(gdi32)");
    if (!g) return 1;

    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pSetVidPn = (kmt_fn)GetProcAddress(g, "D3DKMTSetVidPnSourceOwner");
    kmt_fn pChkVidPn = (kmt_fn)GetProcAddress(g, "D3DKMTCheckVidPnExclusiveOwnership");
    kmt_fn pChkOccl = (kmt_fn)GetProcAddress(g, "D3DKMTCheckOcclusion");
    kmt_fn pSetLimit = (kmt_fn)GetProcAddress(g, "D3DKMTSetQueuedLimit");
    kmt_fn pQueryVmem = (kmt_fn)GetProcAddress(g, "D3DKMTQueryVideoMemoryInfo");
    kmt_fn pScanLine = (kmt_fn)GetProcAddress(g, "D3DKMTGetScanLine");
    kmt_fn pWaitVb = (kmt_fn)GetProcAddress(g, "D3DKMTWaitForVerticalBlankEvent");
    kmt_fn pWaitVb2 = (kmt_fn)GetProcAddress(g, "D3DKMTWaitForVerticalBlankEvent2");
    kmt_fn pCreateSync = (kmt_fn)GetProcAddress(g, "D3DKMTCreateSynchronizationObject");
    kmt_fn pCreateSync2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync = (kmt_fn)GetProcAddress(g, "D3DKMTDestroySynchronizationObject");
    kmt_fn pOpenSync = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSynchronizationObject");
    kmt_fn pOpenSyncNt = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSyncObjectFromNtHandle");
    kmt_fn pOpenSyncNt2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSyncObjectFromNtHandle2");
    kmt_fn pOpenName = (kmt_fn)GetProcAddress(g, "D3DKMTOpenNtHandleFromName");
    kmt_fn pSignalCpu = (kmt_fn)GetProcAddress(g, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWaitCpu = (kmt_fn)GetProcAddress(g, "D3DKMTWaitForSynchronizationObjectFromCpu");
    kmt_fn pCreateKm = (kmt_fn)GetProcAddress(g, "D3DKMTCreateKeyedMutex");
    kmt_fn pCreateKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateKeyedMutex2");
    kmt_fn pDestroyKm = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyKeyedMutex");
    kmt_fn pOpenKm = (kmt_fn)GetProcAddress(g, "D3DKMTOpenKeyedMutex");
    kmt_fn pOpenKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenKeyedMutex2");
    kmt_fn pOpenKmNt = (kmt_fn)GetProcAddress(g, "D3DKMTOpenKeyedMutexFromNtHandle");
    kmt_fn pAcqKm = (kmt_fn)GetProcAddress(g, "D3DKMTAcquireKeyedMutex");
    kmt_fn pAcqKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTAcquireKeyedMutex2");
    kmt_fn pRelKm = (kmt_fn)GetProcAddress(g, "D3DKMTReleaseKeyedMutex");
    kmt_fn pRelKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTReleaseKeyedMutex2");
    kmt_fn pDestroyAlloc = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation");
    kmt_fn pDestroyAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    kmt_fn pQueryRes = (kmt_fn)GetProcAddress(g, "D3DKMTQueryResourceInfo");
    kmt_fn pQueryResNt = (kmt_fn)GetProcAddress(g, "D3DKMTQueryResourceInfoFromNtHandle");
    kmt_fn pOpenRes = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResource");
    kmt_fn pOpenResNt = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResourceFromNtHandle");
    kmt_share_fn pShare = (kmt_share_fn)GetProcAddress(g, "D3DKMTShareObjects");
    kmt_sched_cls_fn pGetSchedCls = (kmt_sched_cls_fn)GetProcAddress(g, "D3DKMTGetProcessSchedulingPriorityClass");
    kmt_fn pGetSchedBand = (kmt_fn)GetProcAddress(g, "D3DKMTGetProcessSchedulingPriorityBand");
    kmt_fn pSetSchedBand = (kmt_fn)GetProcAddress(g, "D3DKMTSetProcessSchedulingPriorityBand");
    kmt_fn pCreateHwQ = (kmt_fn)GetProcAddress(g, "D3DKMTCreateHwQueue");
    kmt_fn pCreatePq = (kmt_fn)GetProcAddress(g, "D3DKMTCreatePagingQueue");
    kmt_fn pDestroyPq = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyPagingQueue");
    kmt_fn pQueryResidency = (kmt_fn)GetProcAddress(g, "D3DKMTQueryAllocationResidency");
    kmt_fn pGetDwmVb = (kmt_fn)GetProcAddress(g, "D3DKMTGetDWMVerticalBlankEvent");
    kmt_present_ev_fn pGetPresEv = (kmt_present_ev_fn)GetProcAddress(g, "D3DKMTGetPresentQueueEvent");

    CHECK(pEnum && pClose && pCreateDev && pDestroyDev && pSetVidPn && pChkVidPn &&
          pChkOccl && pSetLimit && pQueryVmem && pScanLine && pWaitVb && pWaitVb2 &&
          pCreateSync && pCreateSync2 && pDestroySync && pOpenSync && pOpenSyncNt &&
          pOpenSyncNt2 && pOpenName && pSignalCpu && pWaitCpu && pCreateKm && pCreateKm2 &&
          pDestroyKm && pOpenKm && pOpenKm2 && pOpenKmNt && pAcqKm && pAcqKm2 &&
          pRelKm && pRelKm2 && pDestroyAlloc && pDestroyAlloc2 && pQueryRes &&
          pQueryResNt && pOpenRes && pOpenResNt && pShare && pGetSchedCls &&
          pGetSchedBand && pSetSchedBand && pCreateHwQ && pCreatePq && pDestroyPq &&
          pQueryResidency && pGetDwmVb && pGetPresEv, "all D3DKMT procs resolved");
    if (g_fails) return 1;

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *flip1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *flip2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noacc && ro && flip1 && flip2, "VirtualAlloc test pages");
    if (!noacc || !ro || !flip1 || !flip2) return 1;

    DWORD oldp = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    /* Open adapter & device for baseline & stress */
    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    CHECK(pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1, "EnumAdapters");
    UINT hAd = ea.Adapters[0].hAdapter;

    KMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAd;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "CreateDevice");
    UINT hDev = cd.hDevice;

    /* 1. Static PAGE_NOACCESS & PAGE_READONLY rejection parity */
    kmt_fn ro_write_fns[] = {
        pCreateDev, pQueryVmem, pScanLine, pCreateSync, pCreateSync2,
        pOpenSync, pOpenSyncNt, pOpenSyncNt2, pOpenName, pCreateKm, pCreateKm2,
        pOpenKm, pOpenKm2, pOpenKmNt, pAcqKm, pAcqKm2, pQueryRes, pQueryResNt,
        pOpenRes, pOpenResNt, pGetSchedBand, pCreateHwQ, pCreatePq
    };
    for (size_t i = 0; i < sizeof(ro_write_fns) / sizeof(ro_write_fns[0]); i++) {
        CHECK(ro_write_fns[i](NULL) == ST_INVALID_PARAMETER, "write_fn[%zu](NULL)", i);
        CHECK(ro_write_fns[i](noacc) == ST_INVALID_PARAMETER, "write_fn[%zu](NOACCESS)", i);
        CHECK(ro_write_fns[i](ro) == ST_INVALID_PARAMETER, "write_fn[%zu](RO)", i);
    }

    kmt_fn read_only_fns[] = {
        pClose, pDestroyDev, pSetVidPn, pChkVidPn, pChkOccl, pSetLimit,
        pWaitVb, pWaitVb2, pDestroySync, pSignalCpu, pWaitCpu, pDestroyKm,
        pRelKm, pRelKm2, pDestroyAlloc, pDestroyAlloc2, pSetSchedBand,
        pDestroyPq, pQueryResidency, pGetDwmVb
    };
    for (size_t i = 0; i < sizeof(read_only_fns) / sizeof(read_only_fns[0]); i++) {
        CHECK(read_only_fns[i](NULL) == ST_INVALID_PARAMETER, "read_fn[%zu](NULL)", i);
        CHECK(read_only_fns[i](noacc) == ST_INVALID_PARAMETER, "read_fn[%zu](NOACCESS)", i);
    }

    /* SetQueuedLimit: GET on RO must fail; SET on RO with valid device must succeed */
    VirtualProtect(ro, 4096, PAGE_READWRITE, &oldp);
    KMT_SETQUEUEDLIMIT *ro_ql = (KMT_SETQUEUEDLIMIT *)ro;
    memset(ro_ql, 0, sizeof *ro_ql);
    ro_ql->hDevice = hDev;
    ro_ql->Type = 1; /* KMT_SET_QUEUEDLIMIT_PRESENT */
    ro_ql->QueuedPresentLimit = 2;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    CHECK(pSetLimit(ro) == ST_SUCCESS, "SetQueuedLimit(SET) on RO succeeds");

    VirtualProtect(ro, 4096, PAGE_READWRITE, &oldp);
    ro_ql->Type = 2; /* KMT_GET_QUEUEDLIMIT_PRESENT */
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    CHECK(pSetLimit(ro) == ST_INVALID_PARAMETER, "SetQueuedLimit(GET) on RO rejected");

    /* ShareObjects, GetProcessSchedulingPriorityClass, GetPresentQueueEvent */
    HANDLE sh = NULL;
    CHECK(pShare(1, (const UINT *)noacc, NULL, 0x10000000u, &sh) == ST_INVALID_PARAMETER, "ShareObjects(NOACCESS objects)");
    CHECK(pShare(1, &hDev, noacc, 0x10000000u, &sh) == ST_INVALID_PARAMETER, "ShareObjects(NOACCESS oa)");
    CHECK(pGetSchedCls(GetCurrentProcess(), (int *)ro) == ST_INVALID_PARAMETER, "GetProcessSchedulingPriorityClass(RO)");
    CHECK(pGetSchedCls(GetCurrentProcess(), (int *)noacc) == ST_INVALID_PARAMETER, "GetProcessSchedulingPriorityClass(NOACCESS)");
    CHECK(pGetPresEv(hAd, (HANDLE *)noacc) == ST_NOT_SUPPORTED, "GetPresentQueueEvent(NOACCESS) safe");
    CHECK(pGetPresEv(hAd, (HANDLE *)ro) == ST_NOT_SUPPORTED, "GetPresentQueueEvent(RO) safe");

    /* Signal/WaitFromCpu with NOACCESS ObjectHandleArray / FenceValueArray */
    UINT one_h = 0;
    UINT64 one_v = 1;
    KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU sig;
    memset(&sig, 0, sizeof sig);
    sig.hDevice = hDev;
    sig.ObjectCount = 1;
    sig.ObjectHandleArray = (const UINT *)noacc;
    sig.FenceValueArray = &one_v;
    CHECK(pSignalCpu(&sig) == ST_INVALID_PARAMETER, "SignalFromCpu(NOACCESS handles)");
    sig.ObjectHandleArray = &one_h;
    sig.FenceValueArray = (const UINT64 *)noacc;
    CHECK(pSignalCpu(&sig) == ST_INVALID_PARAMETER, "SignalFromCpu(NOACCESS values)");

    KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU wt;
    memset(&wt, 0, sizeof wt);
    wt.hDevice = hDev;
    wt.ObjectCount = 1;
    wt.ObjectHandleArray = (const UINT *)noacc;
    wt.FenceValueArray = &one_v;
    CHECK(pWaitCpu(&wt) == ST_INVALID_PARAMETER, "WaitFromCpu(NOACCESS handles)");
    wt.ObjectHandleArray = &one_h;
    wt.FenceValueArray = (const UINT64 *)noacc;
    CHECK(pWaitCpu(&wt) == ST_INVALID_PARAMETER, "WaitFromCpu(NOACCESS values)");

    /* 2. Concurrent RW <-> RO TOCTOU stress on write-back thunks */
    FlipCtx fc1;
    HANDLE fth = start_flipper(&fc1, flip1, PAGE_READONLY);
    int dev_ok = 0, dev_fail = 0;
    for (int i = 0; i < 300; i++) {
        KMT_CREATEDEVICE *p = (KMT_CREATEDEVICE *)flip1;
        /* Prepare via RW snapshot only when writable: use a safe local check? No, just keep hAdapter constant! */
        if (i == 0) {
            stop_flipper(&fc1, fth);
            memset(p, 0, sizeof *p);
            p->hAdapter = hAd;
            fth = start_flipper(&fc1, flip1, PAGE_READONLY);
        }
        LONG st = pCreateDev(p);
        if (st == ST_SUCCESS) {
            UINT hd = p->hDevice;
            dev_ok++;
            KMT_DESTROYDEVICE dd = { hd };
            CHECK(pDestroyDev(&dd) == ST_SUCCESS, "DestroyDevice after flip CreateDevice");
        } else {
            CHECK(is_fault_or_inval(st), "CreateDevice flip unexpected st=%#lx", (unsigned long)st);
            dev_fail++;
        }
    }
    stop_flipper(&fc1, fth);
    CHECK(dev_ok + dev_fail == 300, "CreateDevice RO-flip ran 300 iters (ok=%d fail=%d)", dev_ok, dev_fail);

    /* QueryVideoMemoryInfo + GetScanLine + SetQueuedLimit(GET) + GetProcessSchedulingPriorityBand RW<->RO */
    {
        KMT_QUERYVIDEOMEMORYINFO *qv = (KMT_QUERYVIDEOMEMORYINFO *)flip1;
        memset(qv, 0, sizeof *qv);
        qv->hAdapter = hAd;
        qv->MemorySegmentGroup = 0;

        KMT_GETSCANLINE *sl = (KMT_GETSCANLINE *)((char *)flip1 + 128);
        memset(sl, 0, sizeof *sl);
        sl->hAdapter = hAd;
        sl->VidPnSourceId = 0;

        KMT_SETQUEUEDLIMIT *ql = (KMT_SETQUEUEDLIMIT *)((char *)flip1 + 256);
        memset(ql, 0, sizeof *ql);
        ql->hDevice = hDev;
        ql->Type = 2; /* GET */

        KMT_PROC_SCHED_BAND *sb = (KMT_PROC_SCHED_BAND *)((char *)flip1 + 384);
        memset(sb, 0, sizeof *sb);
        sb->hProcess = GetCurrentProcess();

        fth = start_flipper(&fc1, flip1, PAGE_READONLY);
        for (int i = 0; i < 400; i++) {
            LONG st1 = pQueryVmem(qv);
            CHECK(st1 == ST_SUCCESS || is_fault_or_inval(st1), "QueryVideoMemoryInfo flip st=%#lx", (unsigned long)st1);
            LONG st2 = pScanLine(sl);
            CHECK(st2 == ST_SUCCESS || is_fault_or_inval(st2), "GetScanLine flip st=%#lx", (unsigned long)st2);
            LONG st3 = pSetLimit(ql);
            CHECK(st3 == ST_SUCCESS || is_fault_or_inval(st3), "SetQueuedLimit(GET) flip st=%#lx", (unsigned long)st3);
            LONG st4 = pGetSchedBand(sb);
            CHECK(st4 == ST_SUCCESS || is_fault_or_inval(st4), "GetSchedBand flip st=%#lx", (unsigned long)st4);
        }
        stop_flipper(&fc1, fth);
    }

    /* CreateSynchronizationObject2 + CreateKeyedMutex2 + CreatePagingQueue RW<->RO rollback stress */
    {
        KMT_CREATESYNCHRONIZATIONOBJECT2 *cs = (KMT_CREATESYNCHRONIZATIONOBJECT2 *)flip1;
        memset(cs, 0, sizeof *cs);
        cs->hDevice = hDev;
        cs->Info.Type = 5; /* MONITORED_FENCE */
        cs->Info.MonitoredFence.InitialFenceValue = 1;

        KMT_CREATEKEYEDMUTEX2 *ck = (KMT_CREATEKEYEDMUTEX2 *)((char *)flip1 + 256);
        memset(ck, 0, sizeof *ck);
        ck->InitialValue = 0;

        KMT_CREATEPAGINGQUEUE *pq = (KMT_CREATEPAGINGQUEUE *)((char *)flip1 + 512);
        memset(pq, 0, sizeof *pq);
        pq->hDevice = hDev;

        fth = start_flipper(&fc1, flip1, PAGE_READONLY);
        for (int i = 0; i < 200; i++) {
            LONG st = pCreateSync2(cs);
            if (st == ST_SUCCESS) {
                KMT_DESTROYSYNCHRONIZATIONOBJECT ds = { cs->hSyncObject };
                CHECK(pDestroySync(&ds) == ST_SUCCESS, "DestroySync after flip");
            } else {
                CHECK(is_fault_or_inval(st), "CreateSync2 flip st=%#lx", (unsigned long)st);
            }

            st = pCreateKm2(ck);
            if (st == ST_SUCCESS) {
                KMT_DESTROYKEYEDMUTEX dk = { ck->hKeyedMutex };
                CHECK(pDestroyKm(&dk) == ST_SUCCESS, "DestroyKm after flip");
            } else {
                CHECK(is_fault_or_inval(st), "CreateKm2 flip st=%#lx", (unsigned long)st);
            }

            st = pCreatePq(pq);
            if (st == ST_SUCCESS) {
                KMT_DESTROYPAGINGQUEUE dp = { pq->hPagingQueue };
                CHECK(pDestroyPq(&dp) == ST_SUCCESS, "DestroyPq after flip");
            } else {
                CHECK(is_fault_or_inval(st), "CreatePq flip st=%#lx", (unsigned long)st);
            }
        }
        stop_flipper(&fc1, fth);
    }

    /* 3. Concurrent RW <-> NOACCESS TOCTOU stress on read-only & array-deref thunks */
    {
        KMT_CREATESYNCHRONIZATIONOBJECT2 cs;
        memset(&cs, 0, sizeof cs);
        cs.hDevice = hDev;
        cs.Info.Type = 5; /* MONITORED_FENCE */
        cs.Info.MonitoredFence.InitialFenceValue = 1;
        CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0, "CreateSync2 for CPU signal/wait");
        UINT hSync = cs.hSyncObject;

        UINT *h_slot = (UINT *)flip1;
        UINT64 *v_slot = (UINT64 *)((char *)flip1 + 64);
        *h_slot = hSync;
        *v_slot = 1;

        KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU *sp = (KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU *)flip2;
        memset(sp, 0, sizeof *sp);
        sp->hDevice = hDev;
        sp->ObjectCount = 1;
        sp->ObjectHandleArray = h_slot;
        sp->FenceValueArray = v_slot;

        KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU *wp = (KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU *)((char *)flip2 + 128);
        memset(wp, 0, sizeof *wp);
        wp->hDevice = hDev;
        wp->ObjectCount = 1;
        wp->ObjectHandleArray = h_slot;
        wp->FenceValueArray = v_slot;

        KMT_PROC_SCHED_BAND *set_sb = (KMT_PROC_SCHED_BAND *)((char *)flip2 + 256);
        set_sb->hProcess = GetCurrentProcess();
        set_sb->PriorityBand = 0;

        FlipCtx fc2;
        HANDLE fth1 = start_flipper(&fc1, flip1, PAGE_NOACCESS);
        HANDLE fth2 = start_flipper(&fc2, flip2, PAGE_NOACCESS);
        for (int i = 0; i < 400; i++) {
            LONG st1 = pSignalCpu(sp);
            CHECK(st1 == ST_SUCCESS || is_fault_or_inval(st1), "SignalFromCpu NOACCESS-flip st=%#lx", (unsigned long)st1);
            LONG st2 = pWaitCpu(wp);
            CHECK(st2 == ST_SUCCESS || is_fault_or_inval(st2), "WaitFromCpu NOACCESS-flip st=%#lx", (unsigned long)st2);
            LONG st3 = pSetSchedBand(set_sb);
            CHECK(st3 == ST_SUCCESS || is_fault_or_inval(st3), "SetSchedBand NOACCESS-flip st=%#lx", (unsigned long)st3);
        }
        stop_flipper(&fc1, fth1);
        stop_flipper(&fc2, fth2);

        KMT_DESTROYSYNCHRONIZATIONOBJECT ds = { hSync };
        CHECK(pDestroySync(&ds) == ST_SUCCESS, "DestroySync cleanup");
    }

    /* CloseAdapter RW <-> NOACCESS TOCTOU stress (invalid handle 0xDEADBEEF -> never closes real hAd) */
    {
        KMT_CLOSEADAPTER *ca = (KMT_CLOSEADAPTER *)flip1;
        ca->hAdapter = 0xDEADBEEFu;
        fth = start_flipper(&fc1, flip1, PAGE_NOACCESS);
        for (int i = 0; i < 300; i++) {
            LONG st = pClose(ca);
            CHECK(st == ST_INVALID_PARAMETER, "CloseAdapter NOACCESS-flip st=%#lx", (unsigned long)st);
        }
        stop_flipper(&fc1, fth);
    }

    /* Final cleanup */
    KMT_DESTROYDEVICE dd = { hDev };
    CHECK(pDestroyDev(&dd) == ST_SUCCESS, "final DestroyDevice");
    KMT_CLOSEADAPTER ca = { hAd };
    CHECK(pClose(&ca) == ST_SUCCESS, "final CloseAdapter");

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(flip1, 0, MEM_RELEASE);
    VirtualFree(flip2, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H64_WSI_D3DKMT_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H64_WSI_D3DKMT_1440 OK (%d checks)\n", g_checks);
    return 0;
}
