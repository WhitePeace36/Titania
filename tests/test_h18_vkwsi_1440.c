/*
 * Regression tests for Bug Hunt 18 Gaming-First P1 Vulkan / Wayland WSI / D3DKMT / DComp fixes:
 *   H18A-1 (src/d3dkmt.cpp): D3DKMTAcquireKeyedMutex{,2} rolls back mutex ownership on post-acquire poke fault
 *   H18A-2 (src/dcomp.cpp): at_end=true d12_drop_busy uses tt::PlainLock
 *   H18A-3 (src/wayland_popup.cpp): tt_wl_detach_content_surface preserves pointer lock/confinement/idle-inhibit when sibling presenters remain
 *   H18A-4 (src/vulkan.cpp): probed guest reads/writes in SurfaceCapabilities2KHR, PresentRectanglesKHR, SurfaceFormats{,2}KHR, Properties2{,KHR}, PastPresentationTimingEXT
 *   H18A-5 (src/vulkan.cpp, src/d3dkmt.cpp, src/dcomp.cpp, src/dcomp_effects.inc): remove artificial caps & fixed tables
 *   H18A-6 (src/wayland*.cpp): fallible new (std::nothrow) under tt_wl_lock
 *   H18A-7 (src/d3dkmt.cpp): cross-process keyed mutex PrivateRuntimeData > 3968 bytes propagates on ReleaseKeyedMutex2
 *   H18A-8 (src/wayland_surface.cpp, src/wlhints.cpp, src/cursoricon.cpp): late icon_done refreshes scaled sizes + remove 64-entry / 1024px icon caps
 *   H18A-9 (src/wayland*.cpp): dynamic grab_stack, layer_stack, touch_slots, wl.monitors (>16/32)
 */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        DWORD e_ = GetLastError(); \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)e_); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS           ((NTSTATUS_)0x00000000)
#define ST_TIMEOUT           ((NTSTATUS_)0x00000102)
#define ST_ACCESS_VIOLATION  ((NTSTATUS_)0xC0000005)
#define ST_BUFFER_TOO_SMALL  ((NTSTATUS_)0xC0000023)

typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);
typedef NTSTATUS_ (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);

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

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} KMT_OA_;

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
} KMT_SYNCINFO2_;

typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2_ Info;
    UINT hSyncObject;
} KMT_CREATESYNC2_;

typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;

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

typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} KMT_CREATE_KM2_;

typedef struct {
    HANDLE hNtHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_OPEN_KM_NT_;

typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    const LONGLONG *pTimeout;
    UINT64 FenceValue;
} KMT_ACQUIRE_KM1_;

typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    const LONGLONG *pTimeout;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_ACQUIRE_KM2_;

typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_RELEASE_KM2_;

typedef struct { UINT hKeyedMutex; } KMT_DESTROY_KM_;

typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
} KMT_ALLOCINFO_;

typedef struct {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCINFO_ *pAllocationInfo;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC_;

typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
} KMT_DESTROYALLOC_;

static UINT kmt_open_adapter(HMODULE gdi)
{
    kmt_fn pEnum2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    if (!pEnum2) return 0;
    KMT_ENUMADAPTERS2_ e2;
    memset(&e2, 0, sizeof e2);
    if (pEnum2(&e2) != ST_SUCCESS || e2.NumAdapters == 0) return 0;
    KMT_ADAPTERINFO_ *infos = (KMT_ADAPTERINFO_ *)calloc(e2.NumAdapters, sizeof *infos);
    if (!infos) return 0;
    e2.pAdapters = infos;
    UINT ha = 0;
    if (pEnum2(&e2) == ST_SUCCESS && e2.NumAdapters > 0) {
        ha = infos[0].hAdapter;
        kmt_fn pClose = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
        for (ULONG i = 1; i < e2.NumAdapters; i++) {
            KMT_CLOSEADAPTER_ ca = { infos[i].hAdapter };
            if (pClose) pClose(&ca);
        }
    }
    free(infos);
    return ha;
}

typedef struct {
    kmt_fn fn;
    void *arg;
    HANDLE ev_start;
    NTSTATUS_ st;
} KmtWorkerArg;

static DWORD WINAPI kmt_call_worker(void *p)
{
    KmtWorkerArg *a = (KmtWorkerArg *)p;
    SetEvent(a->ev_start);
    a->st = a->fn(a->arg);
    return 0;
}

/* ============================================================================
 * Child entry point for H18A-7 cross-process keyed mutex >3968B propagation
 * ============================================================================ */
typedef struct {
    UINT hAllocation;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT64 GpuVirtualAddress;
    ULONG_PTR Reserved[6];
} KMT_OPENALLOC2_;

typedef struct {
    UINT hDevice;
    HANDLE hNtHandle;
    UINT NumAllocations;
    KMT_OPENALLOC2_ *pOpenAllocationInfo2;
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
} KMT_OPEN_RES_NT_;

static int run_child_km(const char *handle_str)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (!gdi) return 10;
    kmt_fn pOpenResNt = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenResourceFromNtHandle");
    kmt_fn pCreateDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCloseAd   = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pAcqKm2    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex2");
    kmt_fn pRelKm2    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTReleaseKeyedMutex2");
    kmt_fn pDestroyKm = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    if (!pOpenResNt || !pCreateDev || !pDestroyDev || !pCloseAd || !pAcqKm2 || !pRelKm2 || !pDestroyKm) return 11;

    UINT ha = kmt_open_adapter(gdi);
    if (!ha) return 11;
    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ha;
    if (pCreateDev(&cd) != ST_SUCCESS || !cd.hDevice) return 11;

    HANDLE h_nt = (HANDLE)(uintptr_t)_strtoui64(handle_str, NULL, 16);
    const UINT priv_sz = 8192;
    BYTE *buf = (BYTE *)calloc(1, priv_sz);
    if (!buf) return 12;

    KMT_OPENALLOC2_ oa2;
    memset(&oa2, 0, sizeof oa2);
    KMT_OPEN_RES_NT_ ornt;
    memset(&ornt, 0, sizeof ornt);
    ornt.hDevice = cd.hDevice;
    ornt.hNtHandle = h_nt;
    ornt.NumAllocations = 1;
    ornt.pOpenAllocationInfo2 = &oa2;
    ornt.pKeyedMutexPrivateRuntimeData = buf;
    ornt.KeyedMutexPrivateRuntimeDataSize = priv_sz;
    NTSTATUS_ st = pOpenResNt(&ornt);
    if (st != ST_SUCCESS || !ornt.hKeyedMutex || ornt.KeyedMutexPrivateRuntimeDataSize != priv_sz) {
        fprintf(stderr, "child OpenResourceFromNtHandle failed st=0x%08lX km=%u sz=%u\n",
                (unsigned long)st, ornt.hKeyedMutex, ornt.KeyedMutexPrivateRuntimeDataSize);
        free(buf);
        return 13;
    }

    memset(buf, 0, priv_sz);
    LONGLONG to = -5000LL * 10000LL;
    KMT_ACQUIRE_KM2_ acq;
    memset(&acq, 0, sizeof acq);
    acq.hKeyedMutex = ornt.hKeyedMutex;
    acq.Key = 1;
    acq.pTimeout = &to;
    acq.pPrivateRuntimeData = buf;
    acq.PrivateRuntimeDataSize = priv_sz;
    st = pAcqKm2(&acq);
    if (st != ST_SUCCESS || acq.PrivateRuntimeDataSize != priv_sz) {
        fprintf(stderr, "child AcquireKeyedMutex2 failed st=0x%08lX sz=%u\n", (unsigned long)st, acq.PrivateRuntimeDataSize);
        free(buf);
        return 14;
    }

    for (UINT i = 0; i < priv_sz; i++) {
        if (buf[i] != 0x5A) {
            fprintf(stderr, "child H18A-7 mismatch at %u: got 0x%02X expected 0x5A\n", i, buf[i]);
            free(buf);
            return 15;
        }
    }

    memset(buf, 0xA5, priv_sz);
    KMT_RELEASE_KM2_ rel;
    memset(&rel, 0, sizeof rel);
    rel.hKeyedMutex = ornt.hKeyedMutex;
    rel.Key = 2;
    rel.FenceValue = 77;
    rel.pPrivateRuntimeData = buf;
    rel.PrivateRuntimeDataSize = priv_sz;
    st = pRelKm2(&rel);
    KMT_DESTROY_KM_ dk = { ornt.hKeyedMutex };
    pDestroyKm(&dk);
    KMT_DESTROYDEVICE_ dd = { cd.hDevice };
    pDestroyDev(&dd);
    KMT_CLOSEADAPTER_ ca = { ha };
    pCloseAd(&ca);
    CloseHandle(h_nt);
    free(buf);
    return st == ST_SUCCESS ? 0 : 16;
}

/* ============================================================================
 * 1. H18A-1, H18A-5 (D3DKMT), H18A-7
 * ============================================================================ */
static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "load gdi32.dll");
    if (!gdi) return;

    kmt_fn pCreateKm2  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
    kmt_fn pAcqKm1     = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex");
    kmt_fn pAcqKm2     = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex2");
    kmt_fn pRelKm2     = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTReleaseKeyedMutex2");
    kmt_fn pDestroyKm  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    kmt_share_fn pShare = (kmt_share_fn)(void *)GetProcAddress(gdi, "D3DKMTShareObjects");
    kmt_fn pCreateDev  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCloseAd    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCreateAlloc = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateAllocation");
    kmt_fn pDestroyAlloc = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyAllocation");
    kmt_fn pCreateSync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pSignalCpu  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWaitCpu    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");

    CHECK(pCreateKm2 && pAcqKm1 && pAcqKm2 && pRelKm2 && pDestroyKm && pShare, "kmt keyed mutex exports");
    if (!pCreateKm2 || !pAcqKm1 || !pAcqKm2 || !pRelKm2 || !pDestroyKm) return;

    /* --- H18A-1a: D3DKMTAcquireKeyedMutex2 post-acquire priv_buf poke fault must release mutex --- */
    {
        BYTE init_priv[64];
        memset(init_priv, 0x33, sizeof init_priv);
        KMT_CREATE_KM2_ ck;
        memset(&ck, 0, sizeof ck);
        ck.InitialValue = 0;
        ck.pPrivateRuntimeData = init_priv;
        ck.PrivateRuntimeDataSize = sizeof init_priv;
        CHECK(pCreateKm2(&ck) == ST_SUCCESS && ck.hKeyedMutex != 0, "H18A-1a CreateKeyedMutex2");

        LONGLONG zero_to = 0;
        KMT_ACQUIRE_KM1_ hold;
        memset(&hold, 0, sizeof hold);
        hold.hKeyedMutex = ck.hKeyedMutex;
        hold.Key = 0;
        hold.pTimeout = &zero_to;
        CHECK(pAcqKm1(&hold) == ST_SUCCESS, "H18A-1a initial acquire key 0");

        void *priv_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *acq_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(priv_page && acq_page, "H18A-1a VirtualAlloc");
        if (priv_page && acq_page) {
            LONGLONG wait_to = -2000LL * 10000LL;
            KMT_ACQUIRE_KM2_ *a2 = (KMT_ACQUIRE_KM2_ *)acq_page;
            memset(a2, 0, sizeof *a2);
            a2->hKeyedMutex = ck.hKeyedMutex;
            a2->Key = 1;
            a2->pTimeout = &wait_to;
            a2->pPrivateRuntimeData = priv_page;
            a2->PrivateRuntimeDataSize = sizeof init_priv;

            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            KmtWorkerArg wa = { pAcqKm2, a2, ev, -1 };
            HANDLE th = CreateThread(NULL, 0, kmt_call_worker, &wa, 0, NULL);
            CHECK(th != NULL, "H18A-1a CreateThread");
            if (th) {
                WaitForSingleObject(ev, 2000);
                Sleep(30); /* let worker pass pre-wait probe and block in kmt_acquire_mutex_shm */
                DWORD oldp = 0;
                CHECK(VirtualProtect(priv_page, 4096, PAGE_READONLY, &oldp), "H18A-1a protect priv_page RO");
                KMT_RELEASE_KM2_ rel;
                memset(&rel, 0, sizeof rel);
                rel.hKeyedMutex = ck.hKeyedMutex;
                rel.Key = 1;
                rel.FenceValue = 42;
                CHECK(pRelKm2(&rel) == ST_SUCCESS, "H18A-1a release key 1");
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H18A-1a join worker");
                CHECK(wa.st == ST_ACCESS_VIOLATION, "H18A-1a worker expected AV, got 0x%08lX", (unsigned long)wa.st);
                CloseHandle(th);
            }
            CloseHandle(ev);

            /* Must NOT be deadlocked: acquiring key 1 immediately must succeed! */
            KMT_ACQUIRE_KM1_ check_acq;
            memset(&check_acq, 0, sizeof check_acq);
            check_acq.hKeyedMutex = ck.hKeyedMutex;
            check_acq.Key = 1;
            check_acq.pTimeout = &zero_to;
            NTSTATUS_ st = pAcqKm1(&check_acq);
            CHECK(st == ST_SUCCESS && check_acq.FenceValue == 42,
                  "H18A-1a mutex leaked/deadlocked after priv_buf poke fault: st=0x%08lX fence=%llu",
                  (unsigned long)st, (unsigned long long)check_acq.FenceValue);

            /* --- H18A-1b: D3DKMTAcquireKeyedMutex (v1) post-acquire struct poke fault must release mutex --- */
            KMT_ACQUIRE_KM1_ *a1 = (KMT_ACQUIRE_KM1_ *)acq_page;
            memset(a1, 0, sizeof *a1);
            a1->hKeyedMutex = ck.hKeyedMutex;
            a1->Key = 2;
            a1->pTimeout = &wait_to;
            ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            KmtWorkerArg wa1 = { pAcqKm1, a1, ev, -1 };
            th = CreateThread(NULL, 0, kmt_call_worker, &wa1, 0, NULL);
            CHECK(th != NULL, "H18A-1b CreateThread");
            if (th) {
                WaitForSingleObject(ev, 2000);
                Sleep(30);
                DWORD oldp = 0;
                CHECK(VirtualProtect(acq_page, 4096, PAGE_READONLY, &oldp), "H18A-1b protect acq_page RO");
                KMT_RELEASE_KM2_ rel;
                memset(&rel, 0, sizeof rel);
                rel.hKeyedMutex = ck.hKeyedMutex;
                rel.Key = 2;
                rel.FenceValue = 99;
                CHECK(pRelKm2(&rel) == ST_SUCCESS, "H18A-1b release key 2");
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H18A-1b join worker");
                CHECK(wa1.st == ST_ACCESS_VIOLATION, "H18A-1b worker expected AV, got 0x%08lX", (unsigned long)wa1.st);
                CloseHandle(th);
            }
            CloseHandle(ev);

            memset(&check_acq, 0, sizeof check_acq);
            check_acq.hKeyedMutex = ck.hKeyedMutex;
            check_acq.Key = 2;
            check_acq.pTimeout = &zero_to;
            st = pAcqKm1(&check_acq);
            CHECK(st == ST_SUCCESS && check_acq.FenceValue == 99,
                  "H18A-1b mutex leaked/deadlocked after struct poke fault: st=0x%08lX fence=%llu",
                  (unsigned long)st, (unsigned long long)check_acq.FenceValue);

            VirtualFree(priv_page, 0, MEM_RELEASE);
            VirtualFree(acq_page, 0, MEM_RELEASE);
        }
        KMT_DESTROY_KM_ dk = { ck.hKeyedMutex };
        pDestroyKm(&dk);
    }

    /* --- H18A-7: Cross-process keyed mutex PrivateRuntimeData > 3968 bytes propagation --- */
    UINT ha = kmt_open_adapter(gdi);
    CHECK(ha != 0, "kmt_open_adapter");
    if (ha && pCreateDev && pDestroyDev) {
        KMT_CREATEDEVICE_ cd;
        memset(&cd, 0, sizeof cd);
        cd.hAdapter = ha;
        CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "CreateDevice");
        if (cd.hDevice) {
            if (pShare && pCreateAlloc && pDestroyAlloc && pCreateSync && pDestroySync) {
                const UINT priv_sz = 8192;
                BYTE *buf = (BYTE *)malloc(priv_sz);
                CHECK(buf != NULL, "H18A-7 malloc");
                if (buf) {
                    memset(buf, 0x11, priv_sz);
                    KMT_CREATE_KM2_ ck;
                    memset(&ck, 0, sizeof ck);
                    ck.InitialValue = 0;
                    ck.pPrivateRuntimeData = buf;
                    ck.PrivateRuntimeDataSize = priv_sz;
                    ck.Flags = 1; /* NT shared */
                    CHECK(pCreateKm2(&ck) == ST_SUCCESS && ck.hKeyedMutex != 0, "H18A-7 CreateKeyedMutex2 8192B");

                    KMT_ALLOCINFO_ ai_sh;
                    memset(&ai_sh, 0, sizeof ai_sh);
                    KMT_CREATEALLOC_ ca_sh;
                    memset(&ca_sh, 0, sizeof ca_sh);
                    ca_sh.hDevice = cd.hDevice;
                    ca_sh.NumAllocations = 1;
                    ca_sh.pAllocationInfo = &ai_sh;
                    ca_sh.Flags = 1u | 2u | 0x40u; /* CreateResource | CreateShared | NtSecuritySharing */
                    CHECK(pCreateAlloc(&ca_sh) == ST_SUCCESS && ca_sh.hResource != 0, "H18A-7 CreateAllocation shared");

                    KMT_CREATESYNC2_ cs_sh;
                    memset(&cs_sh, 0, sizeof cs_sh);
                    cs_sh.hDevice = cd.hDevice;
                    cs_sh.Info.Type = 1; /* D3DDDI_SYNCHRONIZATION_MUTEX */
                    cs_sh.Info.Flags = 1u | 2u; /* Shared | NtSecuritySharing */
                    CHECK(pCreateSync(&cs_sh) == ST_SUCCESS && cs_sh.hSyncObject != 0, "H18A-7 CreateSync shared");

                    KMT_OA_ oa;
                    memset(&oa, 0, sizeof oa);
                    oa.Length = sizeof oa;
                    oa.Attributes = 0x2; /* OBJ_INHERIT */
                    UINT objs[3] = { ca_sh.hResource, ck.hKeyedMutex, cs_sh.hSyncObject };
                    HANDLE h_nt = NULL;
                    NTSTATUS_ st = pShare(3, objs, &oa, GENERIC_ALL, &h_nt);
                    CHECK(st == ST_SUCCESS && h_nt != NULL, "H18A-7 D3DKMTShareObjects st=0x%08lX", (unsigned long)st);

                    if (st == ST_SUCCESS && h_nt) {
                        /* Acquire key 0, update all 8192 bytes to 0x5A, release to key 1 */
                        LONGLONG zero_to = 0;
                        KMT_ACQUIRE_KM2_ a2;
                        memset(&a2, 0, sizeof a2);
                        a2.hKeyedMutex = ck.hKeyedMutex;
                        a2.Key = 0;
                        a2.pTimeout = &zero_to;
                        a2.pPrivateRuntimeData = buf;
                        a2.PrivateRuntimeDataSize = priv_sz;
                        CHECK(pAcqKm2(&a2) == ST_SUCCESS, "H18A-7 parent acquire key 0");

                        memset(buf, 0x5A, priv_sz);
                        KMT_RELEASE_KM2_ r2;
                        memset(&r2, 0, sizeof r2);
                        r2.hKeyedMutex = ck.hKeyedMutex;
                        r2.Key = 1;
                        r2.FenceValue = 55;
                        r2.pPrivateRuntimeData = buf;
                        r2.PrivateRuntimeDataSize = priv_sz;
                        CHECK(pRelKm2(&r2) == ST_SUCCESS, "H18A-7 parent release key 1 (0x5A)");

                        /* Spawn child process to verify 0x5A and release 0xA5 to key 2 */
                        WCHAR self_path[MAX_PATH];
                        GetModuleFileNameW(NULL, self_path, MAX_PATH);
                        WCHAR cmd[MAX_PATH + 64];
                        wsprintfW(cmd, L"\"%s\" --child-km %I64x", self_path, (unsigned long long)(uintptr_t)h_nt);
                        STARTUPINFOW si;
                        PROCESS_INFORMATION pi;
                        memset(&si, 0, sizeof si);
                        memset(&pi, 0, sizeof pi);
                        si.cb = sizeof si;
                        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
                        CHECK(ok, "H18A-7 CreateProcessW child");
                        if (ok) {
                            DWORD w = WaitForSingleObject(pi.hProcess, 5000);
                            DWORD ec = 999;
                            GetExitCodeProcess(pi.hProcess, &ec);
                            CHECK(w == WAIT_OBJECT_0 && ec == 0, "H18A-7 child failed w=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
                            CloseHandle(pi.hThread);
                            CloseHandle(pi.hProcess);

                            if (w == WAIT_OBJECT_0 && ec == 0) {
                                memset(buf, 0, priv_sz);
                                LONGLONG to = -2000LL * 10000LL;
                                memset(&a2, 0, sizeof a2);
                                a2.hKeyedMutex = ck.hKeyedMutex;
                                a2.Key = 2;
                                a2.pTimeout = &to;
                                a2.pPrivateRuntimeData = buf;
                                a2.PrivateRuntimeDataSize = priv_sz;
                                st = pAcqKm2(&a2);
                                CHECK(st == ST_SUCCESS && a2.FenceValue == 77 && a2.PrivateRuntimeDataSize == priv_sz,
                                      "H18A-7 parent acquire key 2 st=0x%08lX sz=%u", (unsigned long)st, a2.PrivateRuntimeDataSize);
                                int bad_idx = -1;
                                for (UINT i = 0; i < priv_sz; i++) {
                                    if (buf[i] != 0xA5) { bad_idx = (int)i; break; }
                                }
                                CHECK(bad_idx < 0, "H18A-7 parent saw stale byte at %d: 0x%02X (expected 0xA5)",
                                      bad_idx, bad_idx >= 0 ? buf[bad_idx] : 0);
                            }
                        }
                        CloseHandle(h_nt);
                    }
                    if (cs_sh.hSyncObject) { KMT_DESTROYSYNC_ ds = { cs_sh.hSyncObject }; pDestroySync(&ds); }
                    if (ca_sh.hResource) { KMT_DESTROYALLOC_ da = { cd.hDevice, ca_sh.hResource, NULL, 0 }; pDestroyAlloc(&da); }
                    if (ck.hKeyedMutex) { KMT_DESTROY_KM_ dk = { ck.hKeyedMutex }; pDestroyKm(&dk); }
                    free(buf);
                }
            }

            /* --- H18A-5 (D3DKMT): >1024 allocations and >256 sync objects in a single batch --- */
            if (pCreateAlloc && pDestroyAlloc) {
                const UINT N = 1100;
                KMT_ALLOCINFO_ *ais = (KMT_ALLOCINFO_ *)calloc(N, sizeof *ais);
                UINT *hs = (UINT *)calloc(N, sizeof *hs);
                CHECK(ais && hs, "H18A-5 alloc arrays");
                if (ais && hs) {
                    KMT_CREATEALLOC_ ca;
                    memset(&ca, 0, sizeof ca);
                    ca.hDevice = cd.hDevice;
                    ca.NumAllocations = N;
                    ca.pAllocationInfo = ais;
                    NTSTATUS_ st = pCreateAlloc(&ca);
                    CHECK(st == ST_SUCCESS, "H18A-5 CreateAllocation(1100) st=0x%08lX", (unsigned long)st);
                    if (st == ST_SUCCESS) {
                        for (UINT i = 0; i < N; i++) hs[i] = ais[i].hAllocation;
                        KMT_DESTROYALLOC_ da;
                        memset(&da, 0, sizeof da);
                        da.hDevice = cd.hDevice;
                        da.phAllocationList = hs;
                        da.AllocationCount = N;
                        st = pDestroyAlloc(&da);
                        CHECK(st == ST_SUCCESS, "H18A-5 DestroyAllocation(1100) st=0x%08lX", (unsigned long)st);
                    }
                }
                free(ais);
                free(hs);
                /* R1 #5: DestroyAllocation must probe list BEFORE allocating handles array */
                void *da_noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                if (da_noacc) {
                    KMT_DESTROYALLOC_ da_bad;
                    memset(&da_bad, 0, sizeof da_bad);
                    da_bad.hDevice = cd.hDevice;
                    da_bad.phAllocationList = (const UINT *)da_noacc;
                    da_bad.AllocationCount = 0x3FFFFFFFu;
                    NTSTATUS_ st_bad = pDestroyAlloc(&da_bad);
                    CHECK(st_bad == (NTSTATUS_)0xC000000DL, "R1-5 DestroyAllocation(noacc, 0x3FFFFFFF) expected INVALID_PARAM, got 0x%08lX", (unsigned long)st_bad);
                    VirtualFree(da_noacc, 0, MEM_RELEASE);
                }
            }
            if (pCreateSync && pDestroySync && pSignalCpu && pWaitCpu) {
                const UINT NS = 300;
                UINT *sh = (UINT *)calloc(NS, sizeof *sh);
                UINT64 *sv = (UINT64 *)calloc(NS, sizeof *sv);
                if (sh && sv) {
                    UINT made = 0;
                    for (UINT i = 0; i < NS; i++) {
                        KMT_CREATESYNC2_ cs;
                        memset(&cs, 0, sizeof cs);
                        cs.hDevice = cd.hDevice;
                        cs.Info.Type = 5; /* MONITORED_FENCE */
                        if (pCreateSync(&cs) == ST_SUCCESS && cs.hSyncObject) {
                            sh[made] = cs.hSyncObject;
                            sv[made] = 1;
                            made++;
                        }
                    }
                    CHECK(made == NS, "H18A-5 created %u/%u syncs", made, NS);
                    if (made == NS) {
                        KMT_SIGNAL_CPU_ sig = { cd.hDevice, NS, sh, sv, 0 };
                        NTSTATUS_ st1 = pSignalCpu(&sig);
                        CHECK(st1 == ST_SUCCESS, "H18A-5 SignalSyncFromCpu(300) st=0x%08lX", (unsigned long)st1);
                        KMT_WAIT_CPU_ wt = { cd.hDevice, NS, sh, sv, NULL, 0 };
                        NTSTATUS_ st2 = pWaitCpu(&wt);
                        CHECK(st2 == ST_SUCCESS, "H18A-5 WaitSyncFromCpu(300) st=0x%08lX", (unsigned long)st2);
                    }
                    for (UINT i = 0; i < made; i++) {
                        KMT_DESTROYSYNC_ ds = { sh[i] };
                        pDestroySync(&ds);
                    }
                }
                free(sh);
                free(sv);
            }
            KMT_DESTROYDEVICE_ dd = { cd.hDevice };
            pDestroyDev(&dd);
        }
        KMT_CLOSEADAPTER_ ca = { ha };
        if (pCloseAd) pCloseAd(&ca);
    }
}

/* ============================================================================
 * 2. H18A-5 (DComp): 520-node acyclic filter chain + >65536 TableTransferEffect
 * ============================================================================ */
typedef struct { const void **vtbl; } T_Obj;
#define VT(o, idx, ty) ((ty)(((T_Obj *)(o))->vtbl[(idx)]))
typedef ULONG   (STDMETHODCALLTYPE *FnRel)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnOut)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnSetIn)(void *, UINT, void *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnSetTbl)(void *, const float *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnSetTblVal)(void *, UINT, float);

static void test_dcomp(void)
{
    HMODULE m = LoadLibraryA("dcomp.dll");
    CHECK(m != NULL, "load dcomp.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *dc3_t)(void *, const GUID *, void **);
    dc3_t pCreate3 = (dc3_t)(void *)GetProcAddress(m, "DCompositionCreateDevice3");
    CHECK(pCreate3 != NULL, "DCompositionCreateDevice3");
    if (!pCreate3) return;

    static const GUID IID_IDCompDesktopDevice = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c,0x75,0xce,0x24,0x33,0x3f,0x56,0x02 } };
    static const GUID IID_IDCompDevice3       = { 0x0987cb06, 0xf916, 0x48bf, { 0x8d,0x35,0xce,0x76,0x41,0x78,0x1b,0xd9 } };
    void *desk = NULL, *dev3 = NULL;
    HRESULT hr = pCreate3(NULL, &IID_IDCompDesktopDevice, &desk);
    CHECK(hr == S_OK && desk, "DCompositionCreateDevice3(desktop) hr=0x%08lX", (unsigned long)hr);
    if (!desk) return;
    typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
    hr = VT(desk, 0, FnQI)(desk, &IID_IDCompDevice3, &dev3);
    CHECK(hr == S_OK && dev3, "QI IDCompositionDevice3 hr=0x%08lX", (unsigned long)hr);
    if (dev3) {
        /* H18A-5: 520-node acyclic GaussianBlurEffect chain (was falsely rejected at 512) */
        const int N = 520;
        void **blurs = (void **)calloc(N, sizeof(void *));
        CHECK(blurs != NULL, "calloc blurs");
        if (blurs) {
            int ok_made = 1;
            for (int i = 0; i < N; i++) {
                if (VT(dev3, 24, FnOut)(dev3, &blurs[i]) != S_OK || !blurs[i]) { ok_made = 0; break; }
            }
            CHECK(ok_made, "create 520 GaussianBlurEffects");
            if (ok_made) {
                HRESULT chain_hr = S_OK;
                int fail_i = -1;
                for (int i = 1; i < N; i++) {
                    chain_hr = VT(blurs[i], 3, FnSetIn)(blurs[i], 0, blurs[i - 1], 0);
                    if (chain_hr != S_OK) { fail_i = i; break; }
                }
                CHECK(chain_hr == S_OK, "H18A-5 520-node acyclic filter chain failed at %d hr=0x%08lX", fail_i, (unsigned long)chain_hr);
                /* Verify blurs[519] ACTUALLY retained a ref to blurs[518] (not falsely dropped as a 512-node cycle) */
                typedef ULONG (STDMETHODCALLTYPE *FnAddRef)(void *);
                ULONG ref518 = VT(blurs[N - 2], 1, FnAddRef)(blurs[N - 2]);
                VT(blurs[N - 2], 2, FnRel)(blurs[N - 2]);
                CHECK(ref518 >= 3, "H18A-5 520-node chain dropped ref at >=512 (ref518 after AddRef=%lu, expected >=3)", (unsigned long)ref518);
                /* Closing the real 520-node cycle must drop the cyclic ref (blurs[519] ref stays 1) */
                HRESULT cyc_hr = VT(blurs[0], 3, FnSetIn)(blurs[0], 0, blurs[N - 1], 0);
                ULONG ref519 = VT(blurs[N - 1], 1, FnAddRef)(blurs[N - 1]);
                VT(blurs[N - 1], 2, FnRel)(blurs[N - 1]);
                CHECK(cyc_hr == S_OK && ref519 == 2, "H18A-5 real 520-node cycle was not rejected: hr=0x%08lX ref519=%lu",
                      (unsigned long)cyc_hr, (unsigned long)ref519);
                /* Break links before releasing */
                for (int i = 1; i < N; i++) VT(blurs[i], 3, FnSetIn)(blurs[i], 0, NULL, 0);
            }
            for (int i = 0; i < N; i++) if (blurs[i]) VT(blurs[i], 2, FnRel)(blurs[i]);
            free(blurs);
        }

        /* H18A-5: TableTransferEffect count > 65536 */
        void *tt = NULL;
        hr = VT(dev3, 32, FnOut)(dev3, &tt);
        CHECK(hr == S_OK && tt, "CreateTableTransferEffect hr=0x%08lX", (unsigned long)hr);
        if (tt) {
            const UINT CNT = 65540;
            float *vals = (float *)malloc(CNT * sizeof(float));
            CHECK(vals != NULL, "malloc table");
            if (vals) {
                for (UINT i = 0; i < CNT; i++) vals[i] = (float)i / (float)CNT;
                hr = VT(tt, 4, FnSetTbl)(tt, vals, CNT);
                CHECK(hr == S_OK, "H18A-5 SetRedTable(65540) hr=0x%08lX", (unsigned long)hr);
                hr = VT(tt, 14, FnSetTblVal)(tt, CNT - 1, 0.5f);
                CHECK(hr == S_OK, "H18A-5 SetRedTableValue(65539) hr=0x%08lX", (unsigned long)hr);
                free(vals);
            }
            VT(tt, 2, FnRel)(tt);
        }
        VT(dev3, 2, FnRel)(dev3);
    }
    VT(desk, 2, FnRel)(desk);
}

/* ============================================================================
 * 3. H18A-4 (Vulkan unprobed WSI/properties) + H18A-5 (>256 VkSurfaceKHR)
 * ============================================================================ */
static void test_vulkan(void)
{
    if (!vk_init()) { printf("H18A_VK SKIP (no vulkan)\n"); return; }
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) { printf("H18A_VK SKIP (no vkCreateInstance)\n"); return; }

    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface", "VK_KHR_get_surface_capabilities2" };
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h18_vk", 1, NULL, 0, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 3, iexts };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        ici.enabledExtensionCount = 2;
        if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
            printf("H18A_VK SKIP (vkCreateInstance failed)\n");
            return;
        }
    }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkCreateWin32SurfaceKHR);
    LOAD(inst, vkDestroySurfaceKHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilities2KHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceFormatsKHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceFormats2KHR);
    LOAD(inst, vkGetPhysicalDevicePresentRectanglesKHR);
    LOAD(inst, vkGetPhysicalDeviceProperties2);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkGetDeviceQueue);
    LOAD(inst, vkCreateFence);
    LOAD(inst, vkDestroyFence);
    LOAD(inst, vkWaitForFences);
    LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilitiesKHR);

    uint32_t npd = 4;
    VkPhysicalDevice pds[4];
    if (!vkEnumeratePhysicalDevices || vkEnumeratePhysicalDevices(inst, &npd, pds) != VK_SUCCESS || !npd) {
        vkDestroyInstance(inst, NULL);
        printf("H18A_VK SKIP (no physical device)\n");
        return;
    }
    VkPhysicalDevice pd = pds[0];

    HWND hwnd = CreateWindowExA(0, "STATIC", "h18vk", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindow for vulkan");
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc && ro, "VirtualAlloc noacc/ro");

    if (hwnd && vkCreateWin32SurfaceKHR && vkDestroySurfaceKHR && noacc && ro) {
        /* H18A-5: Create >256 VkSurfaceKHR handles simultaneously */
        const int NSURF = 264;
        VkSurfaceKHR *surfs = (VkSurfaceKHR *)calloc(NSURF, sizeof(VkSurfaceKHR));
        CHECK(surfs != NULL, "calloc surfs");
        if (surfs) {
            VkWin32SurfaceCreateInfoKHR wsci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), hwnd };
            int created = 0;
            for (int i = 0; i < NSURF; i++) {
                if (vkCreateWin32SurfaceKHR(inst, &wsci, NULL, &surfs[i]) == VK_SUCCESS && surfs[i] != VK_NULL_HANDLE)
                    created++;
                else
                    break;
            }
            CHECK(created == NSURF, "H18A-5 created %d/%d VkSurfaceKHR (256 cap)", created, NSURF);

            VkSurfaceKHR s0 = created > 0 ? surfs[0] : VK_NULL_HANDLE;
            if (s0 != VK_NULL_HANDLE) {
                /* H18A-4: Probed guest reads/writes in WSI & properties wrappers */
                if (vkGetPhysicalDeviceSurfaceCapabilities2KHR) {
                    VkPhysicalDeviceSurfaceInfo2KHR sinfo = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, s0 };
                    VkResult r1 = vkGetPhysicalDeviceSurfaceCapabilities2KHR(pd, (const VkPhysicalDeviceSurfaceInfo2KHR *)noacc, (VkSurfaceCapabilities2KHR *)ro);
                    CHECK(r1 < 0, "H18A-4 Caps2(noacc info) expected error, got %d", r1);
                    VkResult r2 = vkGetPhysicalDeviceSurfaceCapabilities2KHR(pd, &sinfo, (VkSurfaceCapabilities2KHR *)ro);
                    CHECK(r2 < 0, "H18A-4 Caps2(ro caps) expected error, got %d", r2);
                    VkSurfaceCapabilities2KHR cbad = { VK_STRUCTURE_TYPE_SURFACE_CAPABILITIES_2_KHR, noacc, {} };
                    VkResult r3 = vkGetPhysicalDeviceSurfaceCapabilities2KHR(pd, &sinfo, &cbad);
                    CHECK(r3 < 0, "H18A-4 Caps2(noacc pNext) expected error, got %d", r3);
                }
                if (vkGetPhysicalDeviceSurfaceFormatsKHR) {
                    VkResult r1 = vkGetPhysicalDeviceSurfaceFormatsKHR(pd, s0, (uint32_t *)ro, NULL);
                    CHECK(r1 < 0, "H18A-4 SurfaceFormats(ro n) expected error, got %d", r1);
                    uint32_t cnt = 4;
                    VkResult r2 = vkGetPhysicalDeviceSurfaceFormatsKHR(pd, s0, &cnt, (VkSurfaceFormatKHR *)ro);
                    CHECK(r2 < 0, "H18A-4 SurfaceFormats(ro fmts) expected error, got %d", r2);
                }
                if (vkGetPhysicalDeviceSurfaceFormats2KHR) {
                    VkPhysicalDeviceSurfaceInfo2KHR sinfo = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, s0 };
                    VkResult r1 = vkGetPhysicalDeviceSurfaceFormats2KHR(pd, (const VkPhysicalDeviceSurfaceInfo2KHR *)noacc, (uint32_t *)ro, NULL);
                    CHECK(r1 < 0, "H18A-4 SurfaceFormats2(noacc info) expected error, got %d", r1);
                    uint32_t cnt = 4;
                    VkResult r2 = vkGetPhysicalDeviceSurfaceFormats2KHR(pd, &sinfo, &cnt, (VkSurfaceFormat2KHR *)ro);
                    CHECK(r2 < 0, "H18A-4 SurfaceFormats2(ro fmts) expected error, got %d", r2);
                }
                if (vkGetPhysicalDevicePresentRectanglesKHR) {
                    VkResult r1 = vkGetPhysicalDevicePresentRectanglesKHR(pd, s0, (uint32_t *)ro, NULL);
                    CHECK(r1 < 0, "H18A-4 PresentRects(ro n) expected error, got %d", r1);
                    uint32_t cnt = 4;
                    VkResult r2 = vkGetPhysicalDevicePresentRectanglesKHR(pd, s0, &cnt, (VkRect2D *)ro);
                    CHECK(r2 < 0, "H18A-4 PresentRects(ro rects) expected error, got %d", r2);
                }
                if (vkGetPhysicalDeviceProperties2) {
                    vkGetPhysicalDeviceProperties2(pd, (VkPhysicalDeviceProperties2 *)ro);
                    VkPhysicalDeviceProperties2 pbad;
                    memset(&pbad, 0, sizeof pbad);
                    pbad.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
                    pbad.pNext = noacc;
                    vkGetPhysicalDeviceProperties2(pd, &pbad);
                }
                /* R1 #4: vkCreateDevice queueCreateInfoCount > 65536 must probe instead of hitting removed cap */
                if (vkCreateDevice) {
                    VkDeviceCreateInfo dci_bad;
                    memset(&dci_bad, 0, sizeof dci_bad);
                    dci_bad.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
                    dci_bad.queueCreateInfoCount = 70000u;
                    dci_bad.pQueueCreateInfos = (const VkDeviceQueueCreateInfo *)noacc;
                    VkDevice dev_bad = VK_NULL_HANDLE;
                    VkResult r_bad = vkCreateDevice(pd, &dci_bad, NULL, &dev_bad);
                    CHECK(sizeof(void *) == 8 ? (r_bad == VK_ERROR_INITIALIZATION_FAILED) : (r_bad < 0),
                          "R1-4 vkCreateDevice(70000 noacc) unexpected r=%d", r_bad);
                }
                /* R1 #2: wsi_lost_present must signal >64 fences and handle huge waitSemaphoreCount without OOM abort */
                if (vkCreateDevice && vkDestroyDevice && vkGetDeviceQueue && vkCreateFence && vkDestroyFence && vkWaitForFences && vkGetPhysicalDeviceSurfaceCapabilitiesKHR) {
                    float prio = 1.0f;
                    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
                    const char *dexts[] = { "VK_KHR_swapchain" };
                    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, dexts, NULL };
                    VkDevice dev = VK_NULL_HANDLE;
                    if (vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
                        PFN_vkCreateSwapchainKHR pCreateSc = (PFN_vkCreateSwapchainKHR)(void *)vkGetDeviceProcAddr(dev, "vkCreateSwapchainKHR");
                        PFN_vkDestroySwapchainKHR pDestroySc = (PFN_vkDestroySwapchainKHR)(void *)vkGetDeviceProcAddr(dev, "vkDestroySwapchainKHR");
                        PFN_vkQueuePresentKHR pPresent = (PFN_vkQueuePresentKHR)(void *)vkGetDeviceProcAddr(dev, "vkQueuePresentKHR");
                        VkQueue q = VK_NULL_HANDLE;
                        vkGetDeviceQueue(dev, 0, 0, &q);
                        HWND lost_hw = CreateWindowExA(0, "STATIC", "h18lost", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
                        VkSurfaceKHR lost_surf = VK_NULL_HANDLE;
                        if (lost_hw && pCreateSc && pDestroySc && pPresent && q) {
                            VkWin32SurfaceCreateInfoKHR lwsci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), lost_hw };
                            if (vkCreateWin32SurfaceKHR(inst, &lwsci, NULL, &lost_surf) == VK_SUCCESS && lost_surf) {
                                VkSurfaceCapabilitiesKHR caps;
                                memset(&caps, 0, sizeof caps);
                                if (vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, lost_surf, &caps) == VK_SUCCESS) {
                                    VkSwapchainCreateInfoKHR sci;
                                    memset(&sci, 0, sizeof sci);
                                    sci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
                                    sci.surface = lost_surf;
                                    sci.minImageCount = caps.minImageCount ? caps.minImageCount : 2;
                                    sci.imageFormat = VK_FORMAT_B8G8R8A8_UNORM;
                                    sci.imageColorSpace = VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
                                    sci.imageExtent.width = 64;
                                    sci.imageExtent.height = 64;
                                    sci.imageArrayLayers = 1;
                                    sci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
                                    sci.preTransform = VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR;
                                    sci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
                                    sci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
                                    sci.clipped = VK_TRUE;
                                    VkSwapchainKHR sc = VK_NULL_HANDLE;
                                    if (pCreateSc(dev, &sci, NULL, &sc) == VK_SUCCESS && sc) {
                                        DestroyWindow(lost_hw);
                                        lost_hw = NULL;
                                        const uint32_t NF = 66;
                                        VkFence fences[66];
                                        VkSwapchainKHR scs[66];
                                        uint32_t idxs[66];
                                        VkResult ress[66];
                                        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
                                        uint32_t fmade = 0;
                                        for (uint32_t i = 0; i < NF; i++) {
                                            fences[i] = VK_NULL_HANDLE;
                                            scs[i] = sc;
                                            idxs[i] = 0;
                                            ress[i] = VK_SUCCESS;
                                            if (vkCreateFence(dev, &fci, NULL, &fences[i]) == VK_SUCCESS) fmade++;
                                        }
                                        if (fmade == NF) {
                                            VkSwapchainPresentFenceInfoKHR pfi = { VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR, NULL, NF, fences };
                                            VkPresentInfoKHR pi_bad = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, &pfi, 0x10000000u, (const VkSemaphore *)noacc, NF, scs, idxs, ress };
                                            VkResult pr_bad = pPresent(q, &pi_bad);
                                            CHECK(pr_bad == VK_ERROR_OUT_OF_HOST_MEMORY, "R1-2 bad waitSemaphoreCount/noacc expected OUT_OF_HOST_MEMORY (-1), got %d", pr_bad);
                                            VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, &pfi, 0, NULL, NF, scs, idxs, ress };
                                            VkResult pr = pPresent(q, &pi);
                                            CHECK(pr == VK_ERROR_SURFACE_LOST_KHR, "R1-2 lost present(66) expected SURFACE_LOST, got %d", pr);
                                            CHECK(ress[65] == VK_ERROR_SURFACE_LOST_KHR, "R1-2 lost present ress[65]=%d", ress[65]);
                                            VkResult wr = vkWaitForFences(dev, NF, fences, VK_TRUE, 2000000000ULL);
                                            CHECK(wr == VK_SUCCESS, "R1-2 lost present fence #65 not signaled (64 cap): wr=%d", wr);
                                        }
                                        for (uint32_t i = 0; i < NF; i++) if (fences[i]) vkDestroyFence(dev, fences[i], NULL);
                                        pDestroySc(dev, sc, NULL);
                                    }
                                }
                                vkDestroySurfaceKHR(inst, lost_surf, NULL);
                            }
                        }
                        if (lost_hw) DestroyWindow(lost_hw);
                        vkDestroyDevice(dev, NULL);
                    }
                }
            }

            for (int i = 0; i < created; i++) vkDestroySurfaceKHR(inst, surfs[i], NULL);
            free(surfs);
        }
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (hwnd) DestroyWindow(hwnd);
    vkDestroyInstance(inst, NULL);
}

/* ============================================================================
 * 4. H18A-3, H18A-8 (icon >1024px & late icon_done), H18A-9 (Wayland dynamic stacks/monitors)
 * ============================================================================ */
static HICON make_solid_icon(int n, DWORD argb)
{
    BITMAPV5HEADER bi;
    memset(&bi, 0, sizeof bi);
    bi.bV5Size = sizeof bi;
    bi.bV5Width = n;
    bi.bV5Height = -n;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask   = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask  = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;
    void *bits = NULL;
    HDC dc = GetDC(NULL);
    HBITMAP color = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    ReleaseDC(NULL, dc);
    if (!color || !bits) return NULL;
    DWORD *px = (DWORD *)bits;
    for (int i = 0; i < n * n; i++) px[i] = argb;
    HBITMAP mask = CreateBitmap(n, n, 1, 1, NULL);
    ICONINFO ii = { TRUE, 0, 0, mask, color };
    HICON hi = CreateIconIndirect(&ii);
    DeleteObject(color);
    DeleteObject(mask);
    return hi;
}

static void test_wayland_icons_and_hooks(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef int (WINAPI *wl_hints_t)(HWND, int);
    wl_hints_t p_hints = (wl_hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints");
    CHECK(p_hints != NULL, "TitaniaWlTestHints");
    if (!p_hints) return;

    /* H18A-8: Icon > 1024px must NOT be rejected by the 1024px cap */
    HWND hw = CreateWindowExA(0, "STATIC", "h18icon", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "CreateWindow for icon");
    if (hw) {
        HICON big = make_solid_icon(1028, 0xFF2288EEu);
        CHECK(big != NULL, "make_solid_icon(1028)");
        if (big) {
            SendMessageA(hw, WM_SETICON, ICON_BIG, (LPARAM)big);
            int cnt = p_hints(hw, 0x60);
            CHECK(cnt >= 1, "H18A-8 icon_images(1028px) rejected by 1024px cap: cnt=%d", cnt);
            SendMessageA(hw, WM_SETICON, ICON_BIG, 0);
            DestroyIcon(big);
        }
        /* H18A-3 / H18A-8 (late icon_done) / H18A-9 (dynamic stacks/slots/monitors) internal hook */
        int bits = p_hints(hw, 0x65);
        CHECK(bits == 0x3F, "H18A-3/8/9 wayland hook mask expected 0x3F, got 0x%X", bits);
        DestroyWindow(hw);
    }
    /* R1 #1: decode_dib must reject 32-bit w*h overflow cleanly without heap wrap or abort */
    {
        BYTE dib[64];
        memset(dib, 0, sizeof dib);
        *(DWORD *)(dib + 0) = 40;
        *(LONG *)(dib + 4) = 65536;
        *(LONG *)(dib + 8) = 131072;
        *(WORD *)(dib + 12) = 1;
        *(WORD *)(dib + 14) = 1;
        HICON bad1 = CreateIconFromResourceEx(dib, sizeof dib, TRUE, 0x00030000, 0, 0, 0);
        CHECK(bad1 == NULL, "R1-1 decode_dib(65536x65536) must fail cleanly");
        *(LONG *)(dib + 4) = 32768;
        *(LONG *)(dib + 8) = 65536;
        HICON bad2 = CreateIconFromResourceEx(dib, sizeof dib, TRUE, 0x00030000, 0, 0, 0);
        CHECK(bad2 == NULL, "R1-1 decode_dib(32768x32768) must fail cleanly");
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child-km") == 0)
        return run_child_km(argv[2]);

    test_d3dkmt();
    test_dcomp();
    test_vulkan();
    test_wayland_icons_and_hooks();

    if (g_fails) {
        printf("TEST_H18_VKWSI_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H18_VKWSI_1440 OK\n");
    return 0;
}
