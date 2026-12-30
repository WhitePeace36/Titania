/*
 * Focused regression tests for Bug Hunt 56 P1/P2 (d3dkmt + ws2_32_dns + H56-AV-06):
 *   1. H56-PRF-02 / H56-PRF-08 / H56-PRF-09 (src/d3dkmt.cpp):
 *      - >FAST_DEV_CAP (80) devices stored/looked up/destroyed via hash map st->devices.
 *      - Concurrent D3DKMTOpenSynchronizationObject & D3DKMTOpenKeyedMutex2 on shared
 *        handles (ScopedRdLock fast path) + partial destroy while peer refs remain alive
 *        (!wp.expired() skip-2nd-lock) + final destroy & stale weak_ptr prune.
 *   2. H56-PRF-03 (src/ws2_32_dns.cpp):
 *      - getaddrinfo("", ...) single-family AF_INET, AF_INET6, and AF_UNSPEC queries.
 *   3. H56-AV-06 (11 disjoint files — post-writeback live guest *out re-reads):
 *      - PAGE_READONLY *out pointers return E_POINTER/E_INVALIDARG cleanly without crash.
 *      - Concurrent zeroing mutator thread on *out never triggers false E_OUTOFMEMORY.
 *      - Covers oleaut32_num, oleaut32_ext, mf_ext, propsys, shell32_folder, shell32_ui,
 *        uiautomation, dshow_classes (WMP), p3_com_sat (xolehlp/mtxdm), p3_zero_empty (inseng).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define ST_SUCCESS           ((LONG)0x00000000L)
#define ST_INVALID_PARAMETER ((LONG)0xC000000DL)

/* ---- D3DKMT ABI structs ---- */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags, hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; UINT Type; UINT QueuedPresentLimit; UINT Unused; } KMT_SETQUEUEDLIMIT;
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
typedef struct { UINT hSharedHandle; UINT hSyncObject; UINT64 Reserved[8]; } KMT_OPENSYNCHRONIZATIONOBJECT;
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
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_OPENKEYEDMUTEX2;

typedef LONG (WINAPI *kmt_fn)(void *);

typedef struct {
    kmt_fn pOpenSync;
    kmt_fn pDestroySync;
    kmt_fn pOpenKm2;
    kmt_fn pDestroyKm;
    UINT hSyncGlobal;
    UINT hKmGlobal;
    volatile LONG fails;
} KmtWorkerCtx;

static DWORD WINAPI kmt_open_worker(LPVOID arg)
{
    KmtWorkerCtx *c = (KmtWorkerCtx *)arg;
    for (int i = 0; i < 64; i++) {
        KMT_OPENSYNCHRONIZATIONOBJECT os;
        memset(&os, 0, sizeof os);
        os.hSharedHandle = c->hSyncGlobal;
        if (c->pOpenSync(&os) != ST_SUCCESS || !os.hSyncObject) {
            InterlockedIncrement(&c->fails);
            break;
        }
        KMT_DESTROYSYNCHRONIZATIONOBJECT ds = { os.hSyncObject };
        if (c->pDestroySync(&ds) != ST_SUCCESS) {
            InterlockedIncrement(&c->fails);
            break;
        }

        KMT_OPENKEYEDMUTEX2 okm;
        memset(&okm, 0, sizeof okm);
        okm.hSharedHandle = c->hKmGlobal;
        if (c->pOpenKm2(&okm) != ST_SUCCESS || !okm.hKeyedMutex) {
            InterlockedIncrement(&c->fails);
            break;
        }
        KMT_DESTROYKEYEDMUTEX dkm = { okm.hKeyedMutex };
        if (c->pDestroyKm(&dkm) != ST_SUCCESS) {
            InterlockedIncrement(&c->fails);
            break;
        }
    }
    return 0;
}

typedef struct {
    kmt_fn pWaitCpu;
    UINT hDevice;
    UINT hSync;
    UINT64 target;
    volatile LONG entered;
    volatile LONG status;
} KmtWaitCtx;

static DWORD WINAPI kmt_wait_worker(LPVOID arg)
{
    KmtWaitCtx *w = (KmtWaitCtx *)arg;
    InterlockedExchange(&w->entered, 1);
    KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU wt;
    memset(&wt, 0, sizeof wt);
    wt.hDevice = w->hDevice;
    wt.ObjectCount = 1;
    wt.ObjectHandleArray = &w->hSync;
    wt.FenceValueArray = &w->target;
    w->status = w->pWaitCpu(&wt);
    return 0;
}

static void test_d3dkmt_perf_and_lifetime(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL, "LoadLibraryA(gdi32)");
    if (!g) return;

    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pSetLimit = (kmt_fn)GetProcAddress(g, "D3DKMTSetQueuedLimit");
    kmt_fn pCreateSync2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pOpenSync = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSynchronizationObject");
    kmt_fn pDestroySync = (kmt_fn)GetProcAddress(g, "D3DKMTDestroySynchronizationObject");
    kmt_fn pSignalCpu = (kmt_fn)GetProcAddress(g, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWaitCpu = (kmt_fn)GetProcAddress(g, "D3DKMTWaitForSynchronizationObjectFromCpu");
    kmt_fn pCreateKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateKeyedMutex2");
    kmt_fn pOpenKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenKeyedMutex2");
    kmt_fn pDestroyKm = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyKeyedMutex");
    CHECK(pEnum && pClose && pCreateDev && pDestroyDev && pSetLimit &&
          pCreateSync2 && pOpenSync && pDestroySync && pSignalCpu && pWaitCpu &&
          pCreateKm2 && pOpenKm2 && pDestroyKm, "d3dkmt procs");
    if (!pEnum || !pClose || !pCreateDev || !pDestroyDev || !pSetLimit ||
        !pCreateSync2 || !pOpenSync || !pDestroySync || !pSignalCpu || !pWaitCpu ||
        !pCreateKm2 || !pOpenKm2 || !pDestroyKm) return;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    CHECK(pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1, "EnumAdapters");
    if (ea.NumAdapters < 1) return;
    UINT hAd = ea.Adapters[0].hAdapter;

    /* H56-PRF-08: create 80 devices (> FAST_DEV_CAP=64) and exercise hash-map lookups */
    UINT devs[80];
    memset(devs, 0, sizeof devs);
    for (int i = 0; i < 80; i++) {
        KMT_CREATEDEVICE cd;
        memset(&cd, 0, sizeof cd);
        cd.hAdapter = hAd;
        LONG st = pCreateDev(&cd);
        CHECK(st == ST_SUCCESS && cd.hDevice != 0, "CreateDevice[%d] st=0x%lx", i, (unsigned long)st);
        devs[i] = cd.hDevice;
    }
    int probe_idx[4] = { 0, 31, 64, 79 };
    for (int k = 0; k < 4; k++) {
        KMT_SETQUEUEDLIMIT ql = { devs[probe_idx[k]], 1 /* PRESENT */, 3, 0 };
        CHECK(pSetLimit(&ql) == ST_SUCCESS, "SetQueuedLimit[%d]", probe_idx[k]);
    }

    /* H56-PRF-02 + H56-PRF-09: shared monitored fence + shared keyed mutex */
    KMT_CREATESYNCHRONIZATIONOBJECT2 cs;
    memset(&cs, 0, sizeof cs);
    cs.hDevice = devs[79];
    cs.Info.Type = 5;  /* D3DDDI_MONITORED_FENCE */
    cs.Info.Flags = 1; /* Shared */
    cs.Info.MonitoredFence.InitialFenceValue = 7;
    LONG st = pCreateSync2(&cs);
    CHECK(st == ST_SUCCESS && cs.hSyncObject != 0 && cs.Info.SharedHandle != 0,
          "CreateSync2 shared st=0x%lx", (unsigned long)st);
    UINT hSyncLocal1 = cs.hSyncObject;
    UINT hSyncGlobal = cs.Info.SharedHandle;

    KMT_CREATEKEYEDMUTEX2 ckm;
    memset(&ckm, 0, sizeof ckm);
    ckm.InitialValue = 1;
    st = pCreateKm2(&ckm);
    CHECK(st == ST_SUCCESS && ckm.hKeyedMutex != 0 && ckm.hSharedHandle != 0,
          "CreateKeyedMutex2 st=0x%lx", (unsigned long)st);
    UINT hKmLocal1 = ckm.hKeyedMutex;
    UINT hKmGlobal = ckm.hSharedHandle;

    /* Concurrent opens + destroys while owner handle stays alive (!wp.expired() path) */
    KmtWorkerCtx ctx = { pOpenSync, pDestroySync, pOpenKm2, pDestroyKm, hSyncGlobal, hKmGlobal, 0 };
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, kmt_open_worker, &ctx, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    CHECK(ctx.fails == 0, "kmt concurrent open/destroy fails=%ld", (long)ctx.fails);

    /* Open second handles, destroy originals (not expired), verify second handles remain live */
    KMT_OPENSYNCHRONIZATIONOBJECT os2;
    memset(&os2, 0, sizeof os2);
    os2.hSharedHandle = hSyncGlobal;
    CHECK(pOpenSync(&os2) == ST_SUCCESS && os2.hSyncObject != 0, "OpenSync 2");
    KMT_DESTROYSYNCHRONIZATIONOBJECT ds1 = { hSyncLocal1 };
    CHECK(pDestroySync(&ds1) == ST_SUCCESS, "DestroySync 1");
    UINT64 val = 42;
    KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU sig = { devs[79], 1, &os2.hSyncObject, &val, 0 };
    CHECK(pSignalCpu(&sig) == ST_SUCCESS, "SignalSync 2 after 1 destroyed");
    KMT_DESTROYSYNCHRONIZATIONOBJECT ds2 = { os2.hSyncObject };
    CHECK(pDestroySync(&ds2) == ST_SUCCESS, "DestroySync 2 (final)");
    /* After final destroy, global sync must no longer open */
    KMT_OPENSYNCHRONIZATIONOBJECT os3;
    memset(&os3, 0, sizeof os3);
    os3.hSharedHandle = hSyncGlobal;
    CHECK(pOpenSync(&os3) == ST_INVALID_PARAMETER, "OpenSync after final destroy");

    /* Review follow-up: destroy shared sync after a wait sets wake_seq bit 0 (wake_obj path) */
    {
        KMT_CREATESYNCHRONIZATIONOBJECT2 csw;
        memset(&csw, 0, sizeof csw);
        csw.hDevice = devs[79];
        csw.Info.Type = 5;  /* D3DDDI_MONITORED_FENCE */
        csw.Info.Flags = 1; /* Shared */
        csw.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(pCreateSync2(&csw) == ST_SUCCESS && csw.hSyncObject != 0 && csw.Info.SharedHandle != 0,
              "CreateSync2 wait-destroy");
        if (csw.hSyncObject && csw.Info.SharedHandle) {
            KmtWaitCtx wc = { pWaitCpu, devs[79], csw.hSyncObject, 100, 0, 0 };
            HANDLE wt = CreateThread(NULL, 0, kmt_wait_worker, &wc, 0, NULL);
            CHECK(wt != NULL, "CreateThread kmt_wait_worker");
            if (wt) {
                while (!InterlockedCompareExchange(&wc.entered, 0, 0)) Sleep(1);
                Sleep(20);
                KMT_DESTROYSYNCHRONIZATIONOBJECT dsw = { csw.hSyncObject };
                CHECK(pDestroySync(&dsw) == ST_SUCCESS, "DestroySync while waited (wake_seq bit 0)");
                CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "kmt_wait_worker woke on destroy");
                CloseHandle(wt);
            }
            KMT_OPENSYNCHRONIZATIONOBJECT osw;
            memset(&osw, 0, sizeof osw);
            osw.hSharedHandle = csw.Info.SharedHandle;
            CHECK(pOpenSync(&osw) == ST_INVALID_PARAMETER, "OpenSync after wait+destroy");
        }
    }

    KMT_OPENKEYEDMUTEX2 okm2;
    memset(&okm2, 0, sizeof okm2);
    okm2.hSharedHandle = hKmGlobal;
    CHECK(pOpenKm2(&okm2) == ST_SUCCESS && okm2.hKeyedMutex != 0, "OpenKm2 2");
    KMT_DESTROYKEYEDMUTEX dkm1 = { hKmLocal1 };
    CHECK(pDestroyKm(&dkm1) == ST_SUCCESS, "DestroyKm 1");
    KMT_OPENKEYEDMUTEX2 okm3;
    memset(&okm3, 0, sizeof okm3);
    okm3.hSharedHandle = hKmGlobal;
    CHECK(pOpenKm2(&okm3) == ST_SUCCESS && okm3.hKeyedMutex != 0, "OpenKm2 3 while 2 live");
    KMT_DESTROYKEYEDMUTEX dkm2 = { okm2.hKeyedMutex };
    KMT_DESTROYKEYEDMUTEX dkm3 = { okm3.hKeyedMutex };
    CHECK(pDestroyKm(&dkm2) == ST_SUCCESS && pDestroyKm(&dkm3) == ST_SUCCESS, "DestroyKm 2+3");
    KMT_OPENKEYEDMUTEX2 okm4;
    memset(&okm4, 0, sizeof okm4);
    okm4.hSharedHandle = hKmGlobal;
    CHECK(pOpenKm2(&okm4) == ST_INVALID_PARAMETER, "OpenKm2 after final destroy");

    for (int i = 0; i < 80; i++) {
        CHECK(pDestroyDev(&devs[i]) == ST_SUCCESS, "DestroyDevice[%d]", i);
    }
    KMT_SETQUEUEDLIMIT ql_dead = { devs[79], 1, 3, 0 };
    CHECK(pSetLimit(&ql_dead) == ST_INVALID_PARAMETER, "SetQueuedLimit destroyed device");
    CHECK(pClose(&hAd) == ST_SUCCESS, "CloseAdapter");
}

/* ---- H56-PRF-03: ws2_32_dns single-family own_addresses ---- */
static void test_ws2_dns_single_family(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "LoadLibraryA(ws2_32)");
    if (!ws) return;
    typedef int (WSAAPI *wsastartup_t)(WORD, LPWSADATA);
    typedef int (WSAAPI *wsacleanup_t)(void);
    typedef int (WSAAPI *getaddrinfo_t)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    typedef void (WSAAPI *freeaddrinfo_t)(struct addrinfo *);
    wsastartup_t pStart = (wsastartup_t)GetProcAddress(ws, "WSAStartup");
    wsacleanup_t pClean = (wsacleanup_t)GetProcAddress(ws, "WSACleanup");
    getaddrinfo_t pGai = (getaddrinfo_t)GetProcAddress(ws, "getaddrinfo");
    freeaddrinfo_t pFree = (freeaddrinfo_t)GetProcAddress(ws, "freeaddrinfo");
    CHECK(pStart && pClean && pGai && pFree, "ws2 procs");
    if (!pStart || !pClean || !pGai || !pFree) return;

    WSADATA wd;
    CHECK(pStart(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* AF_INET single-family */
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int rc = pGai("", "80", &hints, &res);
    CHECK(rc == 0 && res != NULL, "getaddrinfo AF_INET rc=%d", rc);
    for (struct addrinfo *a = res; a; a = a->ai_next)
        CHECK(a->ai_family == AF_INET, "AF_INET query returned fam=%d", a->ai_family);
    if (res) pFree(res);

    /* AF_INET6 single-family (may return v6 or host-not-found if host has no v6) */
    res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET6;
    hints.ai_socktype = SOCK_STREAM;
    rc = pGai("", "80", &hints, &res);
    if (rc == 0) {
        for (struct addrinfo *a = res; a; a = a->ai_next)
            CHECK(a->ai_family == AF_INET6, "AF_INET6 query returned fam=%d", a->ai_family);
        if (res) pFree(res);
    }

    /* AF_UNSPEC */
    res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = pGai("", "80", &hints, &res);
    CHECK(rc == 0 && res != NULL, "getaddrinfo AF_UNSPEC rc=%d", rc);
    if (res) pFree(res);

    pClean();
}

/* ---- Concurrent *out zeroer thread to catch post-writeback *out re-reads ---- */
typedef struct {
    void *volatile *slot;
    volatile LONG stop;
} ZeroerCtx;

static DWORD WINAPI zeroer_thread(LPVOID arg)
{
    ZeroerCtx *z = (ZeroerCtx *)arg;
    while (!InterlockedCompareExchange(&z->stop, 0, 0)) {
        *z->slot = NULL;
    }
    return 0;
}

/* ---- H56-AV-06: Read-only *out + concurrent zeroer across touched DLLs ---- */
static const GUID kCLSID_CUIAutomation = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID kIID_IUIAutomation   = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };
static const GUID kCLSID_WMP           = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } };
static const GUID kIID_IWMPPlayer4     = { 0x6c497d62, 0x8919, 0x413c, { 0x82, 0xdb, 0xe9, 0x35, 0xfb, 0x3e, 0xc5, 0x84 } };
static const GUID kIID_IPersistFolder2 = { 0x1ac3d9f0, 0x175c, 0x11d1, { 0x95, 0xbe, 0x00, 0x60, 0x97, 0x97, 0xea, 0x4f } };
static const GUID kIID_ITransDisp      = { 0x3A6AD9E1, 0x23B9, 0x11CF, { 0xAD, 0x60, 0x00, 0xAA, 0x00, 0xA7, 0x4C, 0xCD } };

static void test_av06_out_safety(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (!ro_page) return;

    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    HMODULE hOleAut = LoadLibraryA("oleaut32.dll");
    CHECK(hOle32 && hOleAut, "ole32/oleaut32");
    if (!hOle32 || !hOleAut) { VirtualFree(ro_page, 0, MEM_RELEASE); return; }

    typedef HRESULT (WINAPI *co_init_t)(void *, DWORD);
    typedef void    (WINAPI *co_uninit_t)(void);
    typedef HRESULT (WINAPI *co_create_t)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void    (WINAPI *co_free_t)(void *);
    typedef void    (WINAPI *sys_free_t)(BSTR);
    typedef HRESULT (WINAPI *sa_destroy_t)(SAFEARRAY *);
    co_init_t pCoInit = (co_init_t)GetProcAddress(hOle32, "CoInitializeEx");
    co_uninit_t pCoUninit = (co_uninit_t)GetProcAddress(hOle32, "CoUninitialize");
    co_create_t pCoCreate = (co_create_t)GetProcAddress(hOle32, "CoCreateInstance");
    co_free_t pCoFree = (co_free_t)GetProcAddress(hOle32, "CoTaskMemFree");
    sys_free_t pSysFree = (sys_free_t)GetProcAddress(hOleAut, "SysFreeString");
    sa_destroy_t pSaDestroy = (sa_destroy_t)GetProcAddress(hOleAut, "SafeArrayDestroy");
    CHECK(pCoInit && pCoUninit && pCoCreate && pCoFree && pSysFree && pSaDestroy, "com base procs");
    if (!pCoInit || !pCoUninit || !pCoCreate || !pCoFree || !pSysFree || !pSaDestroy) {
        VirtualFree(ro_page, 0, MEM_RELEASE);
        return;
    }
    pCoInit(NULL, COINIT_MULTITHREADED);

    /* 1. oleaut32_num.cpp & oleaut32_ext.cpp */
    {
        typedef HRESULT (WINAPI *vbfd_t)(DATE, LCID, ULONG, BSTR *);
        typedef HRESULT (WINAPI *vbfdec_t)(const DECIMAL *, LCID, ULONG, BSTR *);
        typedef HRESULT (WINAPI *vbfcy_t)(CY, LCID, ULONG, BSTR *);
        typedef HRESULT (WINAPI *vmn_t)(int, int, ULONG, BSTR *);
        typedef HRESULT (WINAPI *vwn_t)(int, int, int, ULONG, BSTR *);
        typedef HRESULT (WINAPI *vfn_t)(VARIANT *, int, int, int, int, ULONG, BSTR *);
        vbfd_t pVbfd = (vbfd_t)GetProcAddress(hOleAut, "VarBstrFromDate");
        vbfdec_t pVbfdec = (vbfdec_t)GetProcAddress(hOleAut, "VarBstrFromDec");
        vbfcy_t pVbfcy = (vbfcy_t)GetProcAddress(hOleAut, "VarBstrFromCy");
        vmn_t pVmn = (vmn_t)GetProcAddress(hOleAut, "VarMonthName");
        vwn_t pVwn = (vwn_t)GetProcAddress(hOleAut, "VarWeekdayName");
        vfn_t pVfn = (vfn_t)GetProcAddress(hOleAut, "VarFormatNumber");
        CHECK(pVbfd && pVbfdec && pVbfcy && pVmn && pVwn && pVfn, "oleaut procs");

        if (pVbfd) {
            BSTR b = NULL;
            CHECK(pVbfd(45000.5, 0x0409, 0, &b) == S_OK && b != NULL, "VarBstrFromDate ok");
            if (b) pSysFree(b);
            CHECK(pVbfd(45000.5, 0x0409, 0, (BSTR *)ro_page) == E_POINTER, "VarBstrFromDate RO");
        }
        if (pVbfdec) {
            DECIMAL dec;
            memset(&dec, 0, sizeof dec);
            dec.Lo32 = 12345;
            BSTR b = NULL;
            CHECK(pVbfdec(&dec, 0x0409, 0, &b) == S_OK && b != NULL, "VarBstrFromDec ok");
            if (b) pSysFree(b);
            CHECK(pVbfdec(&dec, 0x0409, 0, (BSTR *)ro_page) == E_POINTER, "VarBstrFromDec RO");
        }
        if (pVbfcy) {
            CY cy;
            cy.int64 = 1234500;
            BSTR b = NULL;
            CHECK(pVbfcy(cy, 0x0409, 0, &b) == S_OK && b != NULL, "VarBstrFromCy ok");
            if (b) pSysFree(b);
            CHECK(pVbfcy(cy, 0x0409, 0, (BSTR *)ro_page) == E_POINTER, "VarBstrFromCy RO");
        }
        if (pVmn) {
            BSTR b = NULL;
            CHECK(pVmn(1, 0, 0, &b) == S_OK && b != NULL, "VarMonthName ok");
            if (b) pSysFree(b);
            CHECK(pVmn(1, 0, 0, (BSTR *)ro_page) == E_POINTER, "VarMonthName RO");
        }
        if (pVwn) {
            BSTR b = NULL;
            CHECK(pVwn(1, 0, 0, 0, &b) == S_OK && b != NULL, "VarWeekdayName ok");
            if (b) pSysFree(b);
            CHECK(pVwn(1, 0, 0, 0, (BSTR *)ro_page) == E_POINTER, "VarWeekdayName RO");
        }
        if (pVfn) {
            VARIANT v;
            memset(&v, 0, sizeof v);
            v.vt = VT_I4;
            v.lVal = 42;
            BSTR b = NULL;
            CHECK(pVfn(&v, 2, -1, 0, 0, 0, &b) == S_OK && b != NULL, "VarFormatNumber ok");
            if (b) pSysFree(b);
            HRESULT hr = pVfn(&v, 2, -1, 0, 0, 0, (BSTR *)ro_page);
            CHECK(hr == E_INVALIDARG || hr == E_POINTER, "VarFormatNumber RO hr=0x%lx", (unsigned long)hr);
        }

        /* Concurrent zeroer test: VarMonthName must NEVER return E_OUTOFMEMORY due to *out zeroing */
        if (pVmn) {
            void *volatile slot = NULL;
            ZeroerCtx zc = { &slot, 0 };
            HANDLE zt = CreateThread(NULL, 0, zeroer_thread, &zc, 0, NULL);
            int bad_oom = 0;
            for (int i = 0; i < 200; i++) {
                HRESULT hr = pVmn(3, 0, 0, (BSTR *)&slot);
                if (hr != S_OK) bad_oom++;
            }
            InterlockedExchange(&zc.stop, 1);
            WaitForSingleObject(zt, 5000);
            CloseHandle(zt);
            CHECK(bad_oom == 0, "VarMonthName concurrent zeroer bad_oom=%d", bad_oom);
        }
    }

    /* 2. mf_ext.cpp: MFCreateURLFromPath */
    {
        HMODULE hMf = LoadLibraryA("mfplat.dll");
        if (hMf) {
            typedef HRESULT (WINAPI *mufp_t)(const WCHAR *, WCHAR **);
            mufp_t pMufp = (mufp_t)GetProcAddress(hMf, "MFCreateURLFromPath");
            CHECK(pMufp != NULL, "MFCreateURLFromPath proc");
            if (pMufp) {
                WCHAR *url = NULL;
                HRESULT hr = pMufp(L"C:\\temp\\a b.mp4", &url);
                CHECK(hr == S_OK && url != NULL, "MFCreateURLFromPath ok hr=0x%lx", (unsigned long)hr);
                if (url) pCoFree(url);
                hr = pMufp(L"C:\\temp\\a b.mp4", (WCHAR **)ro_page);
                CHECK(hr == E_INVALIDARG || hr == E_POINTER, "MFCreateURLFromPath RO hr=0x%lx", (unsigned long)hr);
            }
        }
    }

    /* 3. shell32_folder.cpp: SHGetDesktopFolder -> IPersistFolder2::GetCurFolder */
    {
        HMODULE hSh = LoadLibraryA("shell32.dll");
        if (hSh) {
            typedef HRESULT (WINAPI *shgdf_t)(void **);
            shgdf_t pShgdf = (shgdf_t)GetProcAddress(hSh, "SHGetDesktopFolder");
            CHECK(pShgdf != NULL, "SHGetDesktopFolder proc");
            if (pShgdf) {
                void *desk = NULL;
                if (pShgdf(&desk) == S_OK && desk) {
                    void **vt = *(void ***)desk;
                    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
                    typedef ULONG   (WINAPI *rel_t)(void *);
                    typedef HRESULT (WINAPI *gcf_t)(void *, void **);
                    void *pf2 = NULL;
                    if (((qi_t)vt[0])(desk, &kIID_IPersistFolder2, &pf2) == S_OK && pf2) {
                        void **pvt = *(void ***)pf2;
                        /* IPersistFolder2: 0=QI,1=AddRef,2=Release,3=GetClassID,4=Initialize,5=GetCurFolder */
                        void *pidl = NULL;
                        HRESULT hr = ((gcf_t)pvt[5])(pf2, &pidl);
                        CHECK(hr == S_OK && pidl != NULL, "GetCurFolder ok hr=0x%lx", (unsigned long)hr);
                        if (pidl) pCoFree(pidl);
                        hr = ((gcf_t)pvt[5])(pf2, (void **)ro_page);
                        CHECK(hr == E_POINTER, "GetCurFolder RO hr=0x%lx", (unsigned long)hr);
                        ((rel_t)pvt[2])(pf2);
                    }
                    ((rel_t)vt[2])(desk);
                }
            }
        }
    }

    /* 4. uiautomation.cpp: CUIAutomation CreateTrueCondition / CreateFalseCondition / IntNativeArrayToSafeArray / GetPropertyProgrammaticName */
    {
        void *uia = NULL;
        HRESULT hr = pCoCreate(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, &uia);
        CHECK(hr == S_OK && uia != NULL, "CoCreate CUIAutomation hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && uia) {
            void **vt = *(void ***)uia;
            typedef ULONG   (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *cond_t)(void *, void **);
            typedef HRESULT (WINAPI *i2sa_t)(void *, int *, int, SAFEARRAY **);
            typedef HRESULT (WINAPI *gpn_t)(void *, int, BSTR *);
            /* IUIAutomation vtable slots:
             * 0..2 IUnknown; 21=CreateTrueCondition, 22=CreateFalseCondition,
             * 45=IntNativeArrayToSafeArray, 49=GetPropertyProgrammaticName, 50=GetPatternProgrammaticName */
            void *c = NULL;
            hr = ((cond_t)vt[21])(uia, &c);
            CHECK(hr == S_OK && c != NULL, "CreateTrueCondition ok hr=0x%lx", (unsigned long)hr);
            if (c) ((rel_t)(*(void ***)c)[2])(c);
            CHECK(((cond_t)vt[21])(uia, (void **)ro_page) == E_POINTER, "CreateTrueCondition RO");

            c = NULL;
            hr = ((cond_t)vt[22])(uia, &c);
            CHECK(hr == S_OK && c != NULL, "CreateFalseCondition ok hr=0x%lx", (unsigned long)hr);
            if (c) ((rel_t)(*(void ***)c)[2])(c);
            CHECK(((cond_t)vt[22])(uia, (void **)ro_page) == E_POINTER, "CreateFalseCondition RO");

            int nums[2] = { 10, 20 };
            SAFEARRAY *sa = NULL;
            hr = ((i2sa_t)vt[42])(uia, nums, 2, &sa);
            CHECK(hr == S_OK && sa != NULL, "IntNativeArrayToSafeArray ok hr=0x%lx", (unsigned long)hr);
            if (sa) pSaDestroy(sa);
            CHECK(((i2sa_t)vt[42])(uia, nums, 2, (SAFEARRAY **)ro_page) == E_POINTER, "IntNativeArrayToSafeArray RO");

            BSTR nm = NULL;
            hr = ((gpn_t)vt[49])(uia, 30005 /* Name */, &nm);
            CHECK(hr == S_OK && nm != NULL, "GetPropertyProgrammaticName ok hr=0x%lx", (unsigned long)hr);
            if (nm) pSysFree(nm);
            CHECK(((gpn_t)vt[49])(uia, 30005, (BSTR *)ro_page) == E_POINTER, "GetPropertyProgrammaticName RO");

            ((rel_t)vt[2])(uia);
        }
    }

    /* 5. dshow_classes.cpp: WindowsMediaPlayer get_versionInfo / get_status */
    {
        void *wmp = NULL;
        HRESULT hr = pCoCreate(&kCLSID_WMP, NULL, CLSCTX_INPROC_SERVER, &kIID_IWMPPlayer4, &wmp);
        CHECK(hr == S_OK && wmp != NULL, "CoCreate WMP hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && wmp) {
            void **vt = *(void ***)wmp;
            typedef ULONG   (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *get_bstr_t)(void *, BSTR *);
            /* IWMPPlayer4 (inherits IDispatch=7 slots):
             * 7=close, 8=get_URL, 9=put_URL, 10=get_openState, 11=get_playState,
             * 12=get_controls, 13=get_settings, 14=get_currentMedia, 15=put_currentMedia,
             * 16=get_mediaCollection, 17=get_playlistCollection, 18=get_versionInfo */
            BSTR ver = NULL;
            hr = ((get_bstr_t)vt[18])(wmp, &ver);
            CHECK(hr == S_OK && ver != NULL, "WMP get_versionInfo ok hr=0x%lx", (unsigned long)hr);
            if (ver) pSysFree(ver);
            CHECK(((get_bstr_t)vt[18])(wmp, (BSTR *)ro_page) == E_POINTER, "WMP get_versionInfo RO");

            BSTR url = NULL;
            hr = ((get_bstr_t)vt[8])(wmp, &url);
            CHECK(hr == S_OK && url != NULL, "WMP get_URL ok hr=0x%lx", (unsigned long)hr);
            if (url) pSysFree(url);
            CHECK(((get_bstr_t)vt[8])(wmp, (BSTR *)ro_page) == E_POINTER, "WMP get_URL RO");

            ((rel_t)vt[2])(wmp);
        }
    }

    /* 6. p3_com_sat.cpp: DtcGetTransactionManager + GetDispenserManager */
    {
        HMODULE hDtc = LoadLibraryA("xolehlp.dll");
        if (hDtc) {
            typedef HRESULT (__cdecl *dtc_t)(const char *, const char *, const GUID *, DWORD, WORD, void *, void **);
            dtc_t pDtc = (dtc_t)GetProcAddress(hDtc, "DtcGetTransactionManager");
            if (pDtc) {
                void *disp = NULL;
                HRESULT hr = pDtc(NULL, NULL, &kIID_ITransDisp, 0, 0, NULL, &disp);
                CHECK(hr == S_OK && disp != NULL, "DtcGetTransactionManager hr=0x%lx", (unsigned long)hr);
                if (hr == S_OK && disp) {
                    void **vt = *(void ***)disp;
                    typedef ULONG (WINAPI *rel_t)(void *);
                    typedef HRESULT (WINAPI *get_opt_t)(void *, void **);
                    typedef HRESULT (WINAPI *beg_tx_t)(void *, void *, LONG, ULONG, void *, void **);
                    void *opt = NULL;
                    hr = ((get_opt_t)vt[3])(disp, &opt);
                    CHECK(hr == S_OK && opt != NULL, "GetOptionsObject ok");
                    if (opt) ((rel_t)(*(void ***)opt)[2])(opt);
                    hr = ((get_opt_t)vt[3])(disp, (void **)ro_page);
                    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "GetOptionsObject RO hr=0x%lx", (unsigned long)hr);

                    void *tx = NULL;
                    hr = ((beg_tx_t)vt[4])(disp, NULL, 0, 0, NULL, &tx);
                    CHECK(hr == S_OK && tx != NULL, "BeginTransaction ok");
                    if (tx) ((rel_t)(*(void ***)tx)[2])(tx);
                    hr = ((beg_tx_t)vt[4])(disp, NULL, 0, 0, NULL, (void **)ro_page);
                    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "BeginTransaction RO hr=0x%lx", (unsigned long)hr);
                    ((rel_t)vt[2])(disp);
                }
            }
        }
        HMODULE hMtx = LoadLibraryA("mtxdm.dll");
        if (hMtx) {
            typedef HRESULT (__cdecl *gdm_t)(void **);
            gdm_t pGdm = (gdm_t)GetProcAddress(hMtx, "GetDispenserManager");
            if (pGdm) {
                void *dm = NULL;
                HRESULT hr = pGdm(&dm);
                CHECK(hr == S_OK && dm != NULL, "GetDispenserManager ok");
                if (dm) { typedef ULONG (WINAPI *rel_t)(void *); ((rel_t)(*(void ***)dm)[2])(dm); }
                hr = pGdm((void **)ro_page);
                CHECK(hr == E_INVALIDARG || hr == E_POINTER, "GetDispenserManager RO hr=0x%lx", (unsigned long)hr);
            }
        }
    }

    /* 7. p3_zero_empty.cpp: inseng GetICifFileFromFile -> EnumComponents */
    {
        HMODULE hIns = LoadLibraryA("inseng.dll");
        if (hIns) {
            typedef HRESULT (WINAPI *gcif_t)(void **, const char *);
            gcif_t pGcif = (gcif_t)GetProcAddress(hIns, "GetICifFileFromFile");
            if (pGcif) {
                void *cif = NULL;
                HRESULT hr = pGcif(&cif, "C:\\test_h56.cif");
                CHECK(hr == S_OK && cif != NULL, "GetICifFileFromFile ok hr=0x%lx", (unsigned long)hr);
                if (hr == S_OK && cif) {
                    void **vt = *(void ***)cif;
                    typedef ULONG (WINAPI *rel_t)(void *);
                    typedef HRESULT (WINAPI *enum_c_t)(void *, void **, DWORD, void *);
                    /* ICifFile: 0..2 IUnknown, 3=EnumComponents */
                    void *en = NULL;
                    hr = ((enum_c_t)vt[3])(cif, &en, 0, NULL);
                    CHECK(hr == S_OK && en != NULL, "ICifFile::EnumComponents ok");
                    if (en) ((rel_t)(*(void ***)en)[2])(en);
                    hr = ((enum_c_t)vt[3])(cif, (void **)ro_page, 0, NULL);
                    CHECK(hr == E_POINTER, "ICifFile::EnumComponents RO hr=0x%lx", (unsigned long)hr);
                    ((rel_t)vt[2])(cif);
                }
            }
        }
    }

    pCoUninit();
    VirtualFree(ro_page, 0, MEM_RELEASE);
}

int main(void)
{
    test_d3dkmt_perf_and_lifetime();
    test_ws2_dns_single_family();
    test_av06_out_safety();

    if (g_fails) {
        fprintf(stderr, "TEST_H56_P1_D3DKMT_AV6_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H56_P1_D3DKMT_AV6_1440 OK\n");
    return 0;
}
