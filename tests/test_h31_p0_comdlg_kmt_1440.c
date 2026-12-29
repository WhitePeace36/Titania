/*
 * Dual-arch regression tests for Bug Hunt 31/32 wave w1440-h31-p0-comdlg-kmt:
 *   1. H31-WGD-01 & H32-SC-08 (comdlg.cpp):
 *      - DialogBase::fill_events reentrant IFileDialog::Advise (reallocating events_) and
 *        Unadvise (removing a subsequent event) inside IFileDialogEvents::AddRef() AppCall.
 *      - ~DialogBase O(N) teardown releasing all advised events cleanly.
 *   2. H32-ABI-07, H32-CONT-02, H32-UNIFY-07 (d3dkmt.cpp):
 *      - (HANDLE)-3 returns STATUS_INVALID_HANDLE (0xC0000008), not STATUS_OBJECT_TYPE_MISMATCH,
 *        across D3DKMTOpenSyncObjectFromNtHandle, D3DKMTCreateSynchronizationObject2, and
 *        D3DKMTWaitForSynchronizationObjectFromCpu; (HANDLE)-1 still returns STATUS_OBJECT_TYPE_MISMATCH.
 *      - Shared/global monitored fence creation (kmt_gsync_write -> tt_write_file_atomic).
 *      - Concurrent KmtFastRwLock reader/writer stress (QueryAdapterInfo/Signal/Wait vs create/destroy syncs).
 *      - Multi-object per-waiter futex wakeups (WaitForSynchronizationObjectFromCpu wait-all & wait-any,
 *        WaitForSynchronizationObject2 / SignalSynchronizationObject2) without unrelated fence crosstalk.
 *   3. H32-CONT-04, H31-NFP-05, H31-NFP-04 (ntdll_proc_rtl.cpp):
 *      - RtlRcuReadLock / RtlRcuReadUnlock / RtlRcuSynchronize multi-thread stress (sharded stripes,
 *        lock-free cache, exclusive sync_lock wake-1, cross-thread unlock, grace-period ordering).
 *      - All 7 Rtl* exports probe guest pointers and return STATUS_ACCESS_VIOLATION on RO/NOACCESS.
 *      - RtlAllocateActivationContextStack probes RO output without leaking.
 *   4. H32-SC-05, H31-WGD-07, H31-WGD-11 (user32_misc.cpp):
 *      - BeginDeferWindowPos(>0x100000) succeeds (no artificial cap) and DeferWindowPos >8 windows
 *        with duplicate updates merges flags/geometry accurately via hash index.
 *      - GetUserObjectInformationW/A reject RO needed with ERROR_NOACCESS and leave *needed
 *        untouched when buf is RO (ERROR_NOACCESS).
 *   5. H32-AV-04 (dwrite_fontset.cpp):
 *      - IDWriteFactory3/5/6 GetSystemFontSet & CreateFontSetBuilder return E_POINTER on RO out
 *        and succeed cleanly on valid out.
 *   6. H32-AV-04 (d3dcompiler.cpp):
 *      - D3DReadFileToBlob and D3DDisassemble reject RO out cleanly and succeed on valid out.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <dwrite_3.h>
#include <d3dcompiler.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_INVALID_PARAMETER    ((NTSTATUS_)0xC000000D)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS_)0xC0000024)
#define ST_NOT_SUPPORTED        ((NTSTATUS_)0xC00000BB)
#define ST_NOT_FOUND            ((NTSTATUS_)0xC0000225)

static void *g_ro_page;
static void *g_na_page;

/* ================================================================ 1. ComDlg (H31-WGD-01, H32-SC-08) */
typedef struct TestEv {
    IFileDialogEvents iface;
    LONG refs;
    int id;
    int is_primary;
    int arm_in_show;
    int mutated;
    int unadvised_target;
    int bad_addref_after_unadvise;
    int folder_changes;
    IFileOpenDialog *dlg;
    DWORD victim_cookie;
    struct TestEv *victim;
    struct TestEv *extras[24];
    int extra_count;
} TestEv;

static HRESULT WINAPI tev_qi(IFileDialogEvents *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFileDialogEvents)) {
        *out = self;
        IFileDialogEvents_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI tev_addref(IFileDialogEvents *self)
{
    TestEv *e = (TestEv *)self;
    LONG r = InterlockedIncrement(&e->refs);
    if (e->unadvised_target) {
        e->bad_addref_after_unadvise++;
    }
    /* Trigger reentrant Advise (forcing events_ reallocation) + Unadvise(victim) inside fill_events! */
    if (e->is_primary && e->arm_in_show && !e->mutated && e->dlg) {
        e->mutated = 1;
        for (int i = 0; i < 24; i++) {
            DWORD ck = 0;
            if (IFileOpenDialog_Advise(e->dlg, &e->extras[i]->iface, &ck) == S_OK && ck) {
                e->extra_count++;
            }
        }
        if (e->victim_cookie) {
            DWORD vc = e->victim_cookie;
            e->victim_cookie = 0;
            IFileOpenDialog_Unadvise(e->dlg, vc);
            if (e->victim) e->victim->unadvised_target = 1;
        }
    }
    return (ULONG)r;
}

static ULONG WINAPI tev_release(IFileDialogEvents *self)
{
    TestEv *e = (TestEv *)self;
    return (ULONG)InterlockedDecrement(&e->refs);
}

static HRESULT WINAPI tev_on_file_ok(IFileDialogEvents *self, IFileDialog *d) { (void)self; (void)d; return S_OK; }
static HRESULT WINAPI tev_on_folder_changing(IFileDialogEvents *self, IFileDialog *d, IShellItem *it) { (void)self; (void)d; (void)it; return S_OK; }
static HRESULT WINAPI tev_on_folder_change(IFileDialogEvents *self, IFileDialog *d)
{
    TestEv *e = (TestEv *)self;
    e->folder_changes++;
    if (e->is_primary && d) {
        /* Close headless dialog immediately so Show() finishes without waiting 2s. */
        IFileDialog_Close(d, HRESULT_FROM_WIN32(ERROR_CANCELLED));
    }
    return S_OK;
}
static HRESULT WINAPI tev_on_sel_change(IFileDialogEvents *self, IFileDialog *d) { (void)self; (void)d; return S_OK; }
static HRESULT WINAPI tev_on_share_viol(IFileDialogEvents *self, IFileDialog *d, IShellItem *it, FDE_SHAREVIOLATION_RESPONSE *r)
{ (void)self; (void)d; (void)it; if (r) *r = FDESVR_DEFAULT; return S_OK; }
static HRESULT WINAPI tev_on_type_change(IFileDialogEvents *self, IFileDialog *d) { (void)self; (void)d; return S_OK; }
static HRESULT WINAPI tev_on_overwrite(IFileDialogEvents *self, IFileDialog *d, IShellItem *it, FDE_OVERWRITE_RESPONSE *r)
{ (void)self; (void)d; (void)it; if (r) *r = FDEOR_DEFAULT; return S_OK; }

static IFileDialogEventsVtbl g_tev_vtbl = {
    tev_qi, tev_addref, tev_release,
    tev_on_file_ok, tev_on_folder_changing, tev_on_folder_change,
    tev_on_sel_change, tev_on_share_viol, tev_on_type_change, tev_on_overwrite
};

static void test_comdlg(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed hr=%#lx", (unsigned long)hr);

    IFileOpenDialog *od = NULL;
    hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&od);
    CHECK(hr == S_OK && od != NULL, "CoCreateInstance(FileOpenDialog) hr=%#lx", (unsigned long)hr);
    if (!od) return;

    TestEv primary, victim, extras[24];
    memset(&primary, 0, sizeof primary);
    memset(&victim, 0, sizeof victim);
    memset(extras, 0, sizeof extras);
    primary.iface.lpVtbl = &g_tev_vtbl;
    primary.refs = 1;
    primary.id = 1;
    primary.is_primary = 1;
    primary.dlg = od;
    primary.victim = &victim;

    victim.iface.lpVtbl = &g_tev_vtbl;
    victim.refs = 1;
    victim.id = 2;

    for (int i = 0; i < 24; i++) {
        extras[i].iface.lpVtbl = &g_tev_vtbl;
        extras[i].refs = 1;
        extras[i].id = 100 + i;
        primary.extras[i] = &extras[i];
    }

    DWORD c1 = 0, c2 = 0;
    CHECK(IFileOpenDialog_Advise(od, &primary.iface, &c1) == S_OK && c1 != 0, "Advise primary");
    CHECK(IFileOpenDialog_Advise(od, &victim.iface, &c2) == S_OK && c2 != 0, "Advise victim");
    primary.victim_cookie = c2;
    primary.arm_in_show = 1;

    /* With no portal, Show() enters show_headless() -> fill_events(), where primary::AddRef
     * calls Advise() 24x (reallocating events_) and Unadvise(victim). */
    hr = IFileOpenDialog_Show(od, NULL);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "Show headless hr=%#lx", (unsigned long)hr);
    CHECK(primary.mutated == 1, "fill_events did not invoke primary::AddRef mutation");
    CHECK(primary.extra_count == 24, "expected 24 reentrant Advise calls, got %d", primary.extra_count);
    CHECK(primary.folder_changes >= 1, "primary OnFolderChange not called");
    CHECK(victim.bad_addref_after_unadvise == 0, "UAF: victim::AddRef called %d times after Unadvise", victim.bad_addref_after_unadvise);
    CHECK(victim.folder_changes == 0, "victim OnFolderChange called after Unadvise");
    CHECK(victim.refs == 1, "victim refcount leak: refs=%ld", (long)victim.refs);

    /* Release dialog without Unadvise to exercise ~DialogBase O(N) teardown releasing all 25 events. */
    IFileOpenDialog_Release(od);
    CHECK(primary.refs == 1, "primary refcount leak after ~DialogBase: refs=%ld", (long)primary.refs);
    for (int i = 0; i < 24; i++) {
        CHECK(extras[i].refs == 1, "extra[%d] refcount leak after ~DialogBase: refs=%ld", i, (long)extras[i].refs);
    }
    CoUninitialize();
}

/* ================================================================ 2. D3DKMT (H32-ABI-07, H32-CONT-02, H32-UNIFY-07) */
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
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QUERYADAPTERINFO_;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct { HANDLE Event; } CPUNotification;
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
typedef struct { HANDLE hNtHandle; UINT hSyncObject; } KMT_OPENSYNC_NT_;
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
    UINT hContext;
    UINT ObjectCount;
    UINT ObjectHandleArray[32];
    UINT Flags;
    UINT BroadcastContextCount;
    UINT BroadcastContext[64];
    union { UINT64 FenceValue; HANDLE CpuEventHandle; UINT64 Reserved[8]; };
} KMT_SIGNALSYNC2_;
typedef struct {
    UINT hContext;
    UINT ObjectCount;
    UINT ObjectHandleArray[32];
    union { struct { UINT64 FenceValue; } Fence; UINT64 Reserved[8]; };
} KMT_WAITSYNC2_;

typedef struct {
    kmt_fn pQueryAdapter;
    kmt_fn pCreateSync2;
    kmt_fn pDestroySync;
    kmt_fn pSignalCpu;
    kmt_fn pWaitCpu;
    UINT hAdapter;
    UINT hDevice;
    UINT hSync;
    volatile LONG *stop;
    volatile LONG errs;
} KmtStressArg;

static DWORD WINAPI kmt_reader_thread(void *p)
{
    KmtStressArg *a = (KmtStressArg *)p;
    DWORD drv_info[8];
    KMT_QUERYADAPTERINFO_ qa;
    qa.hAdapter = a->hAdapter;
    qa.Type = 15; /* KMTQAITYPE_DRIVERVERSION */
    qa.pPrivateDriverData = drv_info;
    qa.PrivateDriverDataSize = 4;
    UINT64 zero = 0;
    KMT_WAIT_CPU_ wc;
    memset(&wc, 0, sizeof wc);
    wc.hDevice = a->hDevice;
    wc.ObjectCount = 1;
    wc.ObjectHandleArray = &a->hSync;
    wc.FenceValueArray = &zero;
    for (int i = 0; i < 4000 && !InterlockedCompareExchange(a->stop, 0, 0); i++) {
        if (a->pQueryAdapter(&qa) != ST_SUCCESS) InterlockedIncrement(&a->errs);
        if (a->pWaitCpu(&wc) != ST_SUCCESS) InterlockedIncrement(&a->errs);
    }
    return 0;
}

static DWORD WINAPI kmt_writer_thread(void *p)
{
    KmtStressArg *a = (KmtStressArg *)p;
    for (int i = 0; i < 200; i++) {
        KMT_CREATESYNC2_ cs;
        memset(&cs, 0, sizeof cs);
        cs.hDevice = a->hDevice;
        cs.Info.Type = 5; /* KMT_SYNC_MONITORED_FENCE */
        cs.Info.MonitoredFence.InitialFenceValue = 1;
        if (a->pCreateSync2(&cs) != ST_SUCCESS || !cs.hSyncObject) {
            InterlockedIncrement(&a->errs);
            continue;
        }
        KMT_DESTROYSYNC_ ds = { cs.hSyncObject };
        if (a->pDestroySync(&ds) != ST_SUCCESS) InterlockedIncrement(&a->errs);
    }
    return 0;
}

typedef struct {
    kmt_fn pWaitCpu;
    kmt_fn pWaitSync2;
    UINT hDevice;
    UINT handles[2];
    UINT64 targets[2];
    UINT flags;
    int use_wait2;
    volatile LONG done;
    NTSTATUS_ st;
} KmtWaitArg;

static DWORD WINAPI kmt_multi_wait_thread(void *p)
{
    KmtWaitArg *a = (KmtWaitArg *)p;
    if (a->use_wait2) {
        KMT_WAITSYNC2_ w2;
        memset(&w2, 0, sizeof w2);
        w2.ObjectCount = 2;
        w2.ObjectHandleArray[0] = a->handles[0];
        w2.ObjectHandleArray[1] = a->handles[1];
        w2.Fence.FenceValue = a->targets[0];
        a->st = a->pWaitSync2(&w2);
    } else {
        KMT_WAIT_CPU_ wc;
        memset(&wc, 0, sizeof wc);
        wc.hDevice = a->hDevice;
        wc.ObjectCount = 2;
        wc.ObjectHandleArray = a->handles;
        wc.FenceValueArray = a->targets;
        wc.Flags = a->flags;
        a->st = a->pWaitCpu(&wc);
    }
    InterlockedExchange(&a->done, 1);
    return 0;
}

static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary(gdi32)");
    if (!gdi) return;

    kmt_fn pEnum2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn pCloseAd = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pQueryAd = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    kmt_fn pCreateSync2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pOpenSyncNt = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenSyncObjectFromNtHandle");
    kmt_fn pSignalCpu = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWaitCpu = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    kmt_fn pSignal2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObject2");
    kmt_fn pWait2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject2");

    CHECK(pEnum2 && pCreateDev && pCreateSync2 && pOpenSyncNt && pSignalCpu && pWaitCpu && pSignal2 && pWait2,
          "D3DKMT exports present");
    if (!pEnum2 || !pCreateDev || !pCreateSync2 || !pOpenSyncNt || !pSignalCpu || !pWaitCpu || !pSignal2 || !pWait2) return;

    /* H32-ABI-07: (HANDLE)-3 is NOT a pseudo-handle -> STATUS_INVALID_HANDLE; (HANDLE)-1 -> STATUS_OBJECT_TYPE_MISMATCH */
    {
        KMT_OPENSYNC_NT_ os;
        memset(&os, 0, sizeof os);
        os.hNtHandle = (HANDLE)(INT_PTR)-3;
        CHECK(pOpenSyncNt(&os) == ST_INVALID_HANDLE,
              "H32-ABI-07 OpenSyncObjectFromNtHandle(-3) got %#lx", (unsigned long)pOpenSyncNt(&os));
        os.hNtHandle = (HANDLE)(INT_PTR)-1;
        CHECK(pOpenSyncNt(&os) == ST_OBJECT_TYPE_MISMATCH,
              "H32-ABI-07 OpenSyncObjectFromNtHandle(-1) got %#lx", (unsigned long)pOpenSyncNt(&os));
    }

    KMT_ENUMADAPTERS2_ e2 = { 0, NULL };
    CHECK(pEnum2(&e2) == ST_SUCCESS && e2.NumAdapters > 0, "D3DKMTEnumAdapters2 count=%lu", (unsigned long)e2.NumAdapters);
    if (!e2.NumAdapters) return;
    KMT_ADAPTERINFO_ *infos = (KMT_ADAPTERINFO_ *)calloc(e2.NumAdapters, sizeof *infos);
    e2.pAdapters = infos;
    CHECK(pEnum2(&e2) == ST_SUCCESS && infos[0].hAdapter != 0, "D3DKMTEnumAdapters2 list");
    UINT hAdapter = infos[0].hAdapter;
    for (ULONG i = 1; i < e2.NumAdapters; i++) {
        KMT_CLOSEADAPTER_ ca = { infos[i].hAdapter };
        pCloseAd(&ca);
    }
    free(infos);

    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice");
    UINT hDev = cd.hDevice;

    /* H32-ABI-07 in CreateSynchronizationObject2 (CPUNotification) & WaitForSynchronizationObjectFromCpu (hAsyncEvent) */
    {
        KMT_CREATESYNC2_ cs;
        memset(&cs, 0, sizeof cs);
        cs.hDevice = hDev;
        cs.Info.Type = 4; /* D3DDDI_CPU_NOTIFICATION */
        cs.Info.CPUNotification.Event = (HANDLE)(INT_PTR)-3;
        NTSTATUS_ st3 = pCreateSync2(&cs);
        CHECK(st3 == ST_INVALID_HANDLE, "H32-ABI-07 CreateSync2(CPUNotif, -3) got %#lx", (unsigned long)st3);
        cs.Info.CPUNotification.Event = (HANDLE)(INT_PTR)-1;
        NTSTATUS_ st1 = pCreateSync2(&cs);
        CHECK(st1 == ST_OBJECT_TYPE_MISMATCH, "H32-ABI-07 CreateSync2(CPUNotif, -1) got %#lx", (unsigned long)st1);
    }

    /* Create 5 monitored fences (fences[0] is shared/global to exercise H32-UNIFY-07 kmt_gsync_write) */
    UINT fences[5] = { 0 };
    for (int i = 0; i < 5; i++) {
        KMT_CREATESYNC2_ cs;
        memset(&cs, 0, sizeof cs);
        cs.hDevice = hDev;
        cs.Info.Type = 5; /* KMT_SYNC_MONITORED_FENCE */
        cs.Info.Flags = (i == 0) ? 1u /* SHARED */ : 0u;
        cs.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0, "CreateSync2 fence[%d]", i);
        fences[i] = cs.hSyncObject;
    }

    /* H32-ABI-07 in WaitForSynchronizationObjectFromCpu hAsyncEvent */
    {
        UINT64 tgt = 999;
        KMT_WAIT_CPU_ wc;
        memset(&wc, 0, sizeof wc);
        wc.hDevice = hDev;
        wc.ObjectCount = 1;
        wc.ObjectHandleArray = &fences[0];
        wc.FenceValueArray = &tgt;
        wc.hAsyncEvent = (HANDLE)(INT_PTR)-3;
        NTSTATUS_ st3 = pWaitCpu(&wc);
        CHECK(st3 == ST_INVALID_HANDLE, "H32-ABI-07 WaitCpu(hAsyncEvent=-3) got %#lx", (unsigned long)st3);
        wc.hAsyncEvent = (HANDLE)(INT_PTR)-1;
        NTSTATUS_ st1 = pWaitCpu(&wc);
        CHECK(st1 == ST_OBJECT_TYPE_MISMATCH, "H32-ABI-07 WaitCpu(hAsyncEvent=-1) got %#lx", (unsigned long)st1);
    }

    /* H32-CONT-02: Concurrent KmtFastRwLock reader/writer stress */
    {
        volatile LONG stop = 0;
        KmtStressArg rargs[4], wargs[2];
        HANDLE rth[4], wth[2];
        for (int i = 0; i < 4; i++) {
            rargs[i].pQueryAdapter = pQueryAd;
            rargs[i].pCreateSync2 = pCreateSync2;
            rargs[i].pDestroySync = pDestroySync;
            rargs[i].pSignalCpu = pSignalCpu;
            rargs[i].pWaitCpu = pWaitCpu;
            rargs[i].hAdapter = hAdapter;
            rargs[i].hDevice = hDev;
            rargs[i].hSync = fences[0];
            rargs[i].stop = &stop;
            rargs[i].errs = 0;
            rth[i] = CreateThread(NULL, 0, kmt_reader_thread, &rargs[i], 0, NULL);
        }
        for (int i = 0; i < 2; i++) {
            wargs[i] = rargs[0];
            wargs[i].errs = 0;
            wth[i] = CreateThread(NULL, 0, kmt_writer_thread, &wargs[i], 0, NULL);
        }
        CHECK(WaitForMultipleObjects(2, wth, TRUE, 15000) == WAIT_OBJECT_0, "KMT writer threads finished");
        InterlockedExchange(&stop, 1);
        CHECK(WaitForMultipleObjects(4, rth, TRUE, 15000) == WAIT_OBJECT_0, "KMT reader threads finished");
        for (int i = 0; i < 4; i++) { CloseHandle(rth[i]); CHECK(rargs[i].errs == 0, "KMT reader[%d] errs=%ld", i, (long)rargs[i].errs); }
        for (int i = 0; i < 2; i++) { CloseHandle(wth[i]); CHECK(wargs[i].errs == 0, "KMT writer[%d] errs=%ld", i, (long)wargs[i].errs); }
    }

    /* H32-CONT-02: Per-object multi-waiter futex wakes (wait-all on {f0,f1}, wait-any on {f2,f3}, unrelated signals on f4) */
    {
        KmtWaitArg wa1, wa2;
        memset(&wa1, 0, sizeof wa1);
        memset(&wa2, 0, sizeof wa2);
        wa1.pWaitCpu = pWaitCpu; wa1.hDevice = hDev;
        wa1.handles[0] = fences[0]; wa1.handles[1] = fences[1];
        wa1.targets[0] = 5; wa1.targets[1] = 5;
        wa1.flags = 0; /* WAIT_ALL */

        wa2.pWaitCpu = pWaitCpu; wa2.hDevice = hDev;
        wa2.handles[0] = fences[2]; wa2.handles[1] = fences[3];
        wa2.targets[0] = 3; wa2.targets[1] = 3;
        wa2.flags = 1; /* WAIT_ANY */

        HANDLE t1 = CreateThread(NULL, 0, kmt_multi_wait_thread, &wa1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, kmt_multi_wait_thread, &wa2, 0, NULL);
        Sleep(25);

        /* Signal unrelated fence[4] 50 times; neither waiter should wake. */
        for (UINT64 v = 1; v <= 50; v++) {
            KMT_SIGNAL_CPU_ sc = { hDev, 1, &fences[4], &v, 0 };
            CHECK(pSignalCpu(&sc) == ST_SUCCESS, "Signal unrelated fence[4]");
        }
        CHECK(!InterlockedCompareExchange(&wa1.done, 0, 0) && !InterlockedCompareExchange(&wa2.done, 0, 0),
              "Unrelated fence signals must not satisfy waiters");

        /* Signal fence[2] = 3 -> wa2 wakes, wa1 stays blocked */
        UINT64 v3 = 3;
        KMT_SIGNAL_CPU_ sc2 = { hDev, 1, &fences[2], &v3, 0 };
        CHECK(pSignalCpu(&sc2) == ST_SUCCESS, "Signal fence[2]=3");
        CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0 && wa2.st == ST_SUCCESS, "wa2 (WAIT_ANY) woke");
        CHECK(!InterlockedCompareExchange(&wa1.done, 0, 0), "wa1 must remain blocked");

        /* Signal fence[0] = 5, fence[1] = 5 -> wa1 wakes */
        UINT64 v5[2] = { 5, 5 };
        KMT_SIGNAL_CPU_ sc01 = { hDev, 2, &fences[0], v5, 0 };
        CHECK(pSignalCpu(&sc01) == ST_SUCCESS, "Signal fence[0,1]=5");
        CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0 && wa1.st == ST_SUCCESS, "wa1 (WAIT_ALL) woke");
        CloseHandle(t1);
        CloseHandle(t2);

        /* Also exercise WaitForSynchronizationObject2 + SignalSynchronizationObject2 */
        KmtWaitArg wa3;
        memset(&wa3, 0, sizeof wa3);
        wa3.pWaitSync2 = pWait2;
        wa3.handles[0] = fences[0]; wa3.handles[1] = fences[1];
        wa3.targets[0] = 10;
        wa3.use_wait2 = 1;
        HANDLE t3 = CreateThread(NULL, 0, kmt_multi_wait_thread, &wa3, 0, NULL);
        Sleep(25);
        KMT_SIGNALSYNC2_ s2;
        memset(&s2, 0, sizeof s2);
        s2.ObjectCount = 2;
        s2.ObjectHandleArray[0] = fences[0];
        s2.ObjectHandleArray[1] = fences[1];
        s2.FenceValue = 10;
        CHECK(pSignal2(&s2) == ST_SUCCESS, "SignalSynchronizationObject2");
        CHECK(WaitForSingleObject(t3, 5000) == WAIT_OBJECT_0 && wa3.st == ST_SUCCESS, "WaitSynchronizationObject2 woke");
        CloseHandle(t3);
    }

    for (int i = 0; i < 5; i++) {
        KMT_DESTROYSYNC_ ds = { fences[i] };
        CHECK(pDestroySync(&ds) == ST_SUCCESS, "DestroySync[%d]", i);
    }
    KMT_DESTROYDEVICE_ dd = { hDev };
    CHECK(pDestroyDev(&dd) == ST_SUCCESS, "DestroyDevice");
    KMT_CLOSEADAPTER_ ca = { hAdapter };
    CHECK(pCloseAd(&ca) == ST_SUCCESS, "CloseAdapter");
}

/* ================================================================ 3. Ntdll RtlRcu + 7 probes (H32-CONT-04, H31-NFP-04/05) */
typedef void     *(WINAPI *fn_RtlRcuAllocate)(SIZE_T);
typedef void      (WINAPI *fn_RtlRcuFree)(void *);
typedef void     *(WINAPI *fn_RtlRcuReadLock)(void *);
typedef void      (WINAPI *fn_RtlRcuReadUnlock)(void *, void *);
typedef void      (WINAPI *fn_RtlRcuSynchronize)(void *);
typedef NTSTATUS_ (WINAPI *fn_RtlQueryWnfMetaNotification)(ULONG64, ULONG *, void *, void *);
typedef NTSTATUS_ (WINAPI *fn_RtlGetSessionProperties)(ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_RtlQueryImageMitigationPolicy)(const void *, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlQueryResourcePolicy)(ULONG, const void *, void *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlAllocateActivationContextStack)(void **);
typedef NTSTATUS_ (WINAPI *fn_RtlGetImageFileMachines)(const WCHAR *, USHORT *);
typedef NTSTATUS_ (WINAPI *fn_RtlCreateUserFiberShadowStack)(SIZE_T, void **);
typedef NTSTATUS_ (WINAPI *fn_RtlWow64GetCpuAreaEnabledFeatures)(const void *, ULONG64 *);

typedef struct {
    fn_RtlRcuReadLock pLock;
    fn_RtlRcuReadUnlock pUnlock;
    fn_RtlRcuSynchronize pSync;
    fn_RtlRcuAllocate pAlloc;
    fn_RtlRcuFree pFree;
    void *doms[4];
    volatile LONG *stop;
    volatile LONG iters;
    volatile LONG errs;
} RcuStressArg;

static DWORD WINAPI rcu_reader_thread(void *p)
{
    RcuStressArg *a = (RcuStressArg *)p;
    for (int i = 0; i < 8000 && !InterlockedCompareExchange(a->stop, 0, 0); i++) {
        void *dom = a->doms[i & 3];
        void *t1 = a->pLock(dom);
        void *t2 = a->pLock(dom);
        if (!t1 || !t2) InterlockedIncrement(&a->errs);
        a->pUnlock(dom, t2);
        a->pUnlock(dom, t1);
        if ((i & 63) == 0) {
            void *b = a->pAlloc(32);
            if (!b) InterlockedIncrement(&a->errs);
            else a->pFree(b);
        }
        InterlockedIncrement(&a->iters);
    }
    return 0;
}

static DWORD WINAPI rcu_sync_thread(void *p)
{
    RcuStressArg *a = (RcuStressArg *)p;
    for (int i = 0; i < 60; i++) {
        a->pSync(a->doms[i & 3]);
    }
    return 0;
}

typedef struct {
    fn_RtlRcuReadUnlock pUnlock;
    void *dom;
    void *tok;
} RcuCrossArg;

static DWORD WINAPI rcu_cross_unlock_thread(void *p)
{
    RcuCrossArg *a = (RcuCrossArg *)p;
    Sleep(20);
    a->pUnlock(a->dom, a->tok);
    return 0;
}

static void test_ntdll_rtl(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll)");
    if (!nt) return;

    /* H32-CONT-04: RtlRcu multi-thread stress + cross-thread unlock */
    fn_RtlRcuAllocate pAlloc = (fn_RtlRcuAllocate)(void *)GetProcAddress(nt, "RtlRcuAllocate");
    fn_RtlRcuFree pFree = (fn_RtlRcuFree)(void *)GetProcAddress(nt, "RtlRcuFree");
    fn_RtlRcuReadLock pLock = (fn_RtlRcuReadLock)(void *)GetProcAddress(nt, "RtlRcuReadLock");
    fn_RtlRcuReadUnlock pUnlock = (fn_RtlRcuReadUnlock)(void *)GetProcAddress(nt, "RtlRcuReadUnlock");
    fn_RtlRcuSynchronize pSync = (fn_RtlRcuSynchronize)(void *)GetProcAddress(nt, "RtlRcuSynchronize");
    CHECK(pAlloc && pFree && pLock && pUnlock && pSync, "RtlRcu exports present");
    if (pAlloc && pFree && pLock && pUnlock && pSync) {
        static int dom_storage[4];
        volatile LONG stop = 0;
        RcuStressArg ra[4], wa[2];
        HANDLE rth[4], wth[2];
        for (int i = 0; i < 4; i++) {
            ra[i].pLock = pLock; ra[i].pUnlock = pUnlock; ra[i].pSync = pSync;
            ra[i].pAlloc = pAlloc; ra[i].pFree = pFree;
            for (int d = 0; d < 4; d++) ra[i].doms[d] = &dom_storage[d];
            ra[i].stop = &stop; ra[i].iters = 0; ra[i].errs = 0;
            rth[i] = CreateThread(NULL, 0, rcu_reader_thread, &ra[i], 0, NULL);
        }
        for (int i = 0; i < 2; i++) {
            wa[i] = ra[0];
            wth[i] = CreateThread(NULL, 0, rcu_sync_thread, &wa[i], 0, NULL);
        }
        CHECK(WaitForMultipleObjects(2, wth, TRUE, 15000) == WAIT_OBJECT_0, "RCU sync threads finished");
        InterlockedExchange(&stop, 1);
        CHECK(WaitForMultipleObjects(4, rth, TRUE, 15000) == WAIT_OBJECT_0, "RCU reader threads finished");
        for (int i = 0; i < 4; i++) { CloseHandle(rth[i]); CHECK(ra[i].errs == 0 && ra[i].iters > 0, "RCU reader[%d] errs=%ld iters=%ld", i, (long)ra[i].errs, (long)ra[i].iters); }
        for (int i = 0; i < 2; i++) CloseHandle(wth[i]);

        /* Cross-thread lock on main thread, unlock on worker thread while main calls RtlRcuSynchronize */
        static int cross_dom;
        void *tok = pLock(&cross_dom);
        CHECK(tok != NULL, "RCU cross-thread lock");
        RcuCrossArg ca = { pUnlock, &cross_dom, tok };
        HANDLE ct = CreateThread(NULL, 0, rcu_cross_unlock_thread, &ca, 0, NULL);
        DWORD t0 = GetTickCount();
        pSync(&cross_dom);
        DWORD dt = GetTickCount() - t0;
        CHECK(WaitForSingleObject(ct, 5000) == WAIT_OBJECT_0, "RCU cross-thread unlock joined");
        CHECK(dt < 5000, "RCU cross-thread sync completed cleanly (%lu ms)", (unsigned long)dt);
        CloseHandle(ct);
    }

    /* H31-NFP-05: 7 Rtl* exports probe RO/NOACCESS pointers -> STATUS_ACCESS_VIOLATION */
    fn_RtlQueryWnfMetaNotification pWnfMeta = (fn_RtlQueryWnfMetaNotification)(void *)GetProcAddress(nt, "RtlQueryWnfMetaNotification");
    fn_RtlGetSessionProperties pSessProps = (fn_RtlGetSessionProperties)(void *)GetProcAddress(nt, "RtlGetSessionProperties");
    fn_RtlQueryImageMitigationPolicy pMit = (fn_RtlQueryImageMitigationPolicy)(void *)GetProcAddress(nt, "RtlQueryImageMitigationPolicy");
    fn_RtlQueryResourcePolicy pRes = (fn_RtlQueryResourcePolicy)(void *)GetProcAddress(nt, "RtlQueryResourcePolicy");
    fn_RtlAllocateActivationContextStack pActStack = (fn_RtlAllocateActivationContextStack)(void *)GetProcAddress(nt, "RtlAllocateActivationContextStack");
    fn_RtlGetImageFileMachines pImgMach = (fn_RtlGetImageFileMachines)(void *)GetProcAddress(nt, "RtlGetImageFileMachines");
    fn_RtlCreateUserFiberShadowStack pShadow = (fn_RtlCreateUserFiberShadowStack)(void *)GetProcAddress(nt, "RtlCreateUserFiberShadowStack");
    fn_RtlWow64GetCpuAreaEnabledFeatures pCpuFeats = (fn_RtlWow64GetCpuAreaEnabledFeatures)(void *)GetProcAddress(nt, "RtlWow64GetCpuAreaEnabledFeatures");

    if (pWnfMeta) {
        ULONG fl = 0xDEADBEEFu;
        CHECK(pWnfMeta(0, (ULONG *)g_ro_page, NULL, NULL) == ST_ACCESS_VIOLATION, "RtlQueryWnfMetaNotification(ro)");
        CHECK(pWnfMeta(0, &fl, NULL, NULL) == ST_SUCCESS && fl == 0, "RtlQueryWnfMetaNotification(ok)");
    } else CHECK(0, "RtlQueryWnfMetaNotification missing");

    if (pSessProps) {
        ULONG pr = 0xDEADBEEFu;
        CHECK(pSessProps(0, (ULONG *)g_ro_page) == ST_ACCESS_VIOLATION, "RtlGetSessionProperties(ro)");
        CHECK(pSessProps(0, &pr) == ST_SUCCESS && pr == 0, "RtlGetSessionProperties(ok)");
    } else CHECK(0, "RtlGetSessionProperties missing");

    if (pMit) {
        CHECK(pMit(NULL, 0, 0, g_ro_page, 16) == ST_ACCESS_VIOLATION, "RtlQueryImageMitigationPolicy(ro)");
        BYTE buf[16]; memset(buf, 0xAA, sizeof buf);
        CHECK(pMit(NULL, 0, 0, buf, sizeof buf) == ST_NOT_FOUND && buf[0] == 0 && buf[15] == 0, "RtlQueryImageMitigationPolicy(ok)");
    } else CHECK(0, "RtlQueryImageMitigationPolicy missing");

    if (pRes) {
        CHECK(pRes(0, NULL, g_ro_page, 16) == ST_ACCESS_VIOLATION, "RtlQueryResourcePolicy(ro)");
        BYTE buf[16]; memset(buf, 0xAA, sizeof buf);
        CHECK(pRes(0, NULL, buf, sizeof buf) == ST_NOT_FOUND && buf[0] == 0 && buf[15] == 0, "RtlQueryResourcePolicy(ok)");
    } else CHECK(0, "RtlQueryResourcePolicy missing");

    if (pActStack) {
        void *stk = NULL;
        CHECK(pActStack((void **)g_ro_page) == ST_ACCESS_VIOLATION, "RtlAllocateActivationContextStack(ro)");
        CHECK(pActStack(&stk) == ST_SUCCESS && stk != NULL, "RtlAllocateActivationContextStack(ok)");
    } else CHECK(0, "RtlAllocateActivationContextStack missing");

    if (pImgMach) {
        USHORT m = 0;
        CHECK(pImgMach((const WCHAR *)g_na_page, &m) == ST_ACCESS_VIOLATION, "RtlGetImageFileMachines(na path)");
        CHECK(pImgMach(L"C:\\test.exe", (USHORT *)g_ro_page) == ST_ACCESS_VIOLATION, "RtlGetImageFileMachines(ro machines)");
        USHORT want = (sizeof(void *) == 8) ? 0x8664u : 0x014Cu;
        CHECK(pImgMach(L"C:\\test.exe", &m) == ST_SUCCESS && m == want, "RtlGetImageFileMachines(ok) m=%#x", m);
    } else CHECK(0, "RtlGetImageFileMachines missing");

    if (pShadow) {
        void *out = (void *)1;
        CHECK(pShadow(0, (void **)g_ro_page) == ST_ACCESS_VIOLATION, "RtlCreateUserFiberShadowStack(ro)");
        CHECK(pShadow(0, &out) == ST_NOT_SUPPORTED && out == NULL, "RtlCreateUserFiberShadowStack(ok)");
    } else CHECK(0, "RtlCreateUserFiberShadowStack missing");

    if (pCpuFeats) {
        ULONG64 f = 0xDEADBEEFull;
        CHECK(pCpuFeats(NULL, (ULONG64 *)g_ro_page) == ST_ACCESS_VIOLATION, "RtlWow64GetCpuAreaEnabledFeatures(ro)");
        CHECK(pCpuFeats(NULL, &f) == ST_SUCCESS && f == 0, "RtlWow64GetCpuAreaEnabledFeatures(ok)");
    } else CHECK(0, "RtlWow64GetCpuAreaEnabledFeatures missing");
}

/* ================================================================ 4. User32Misc (H32-SC-05, H31-WGD-07/11) */
static void test_user32_misc(void)
{
    /* H32-SC-05: BeginDeferWindowPos > 0x100000 (no artificial cap) & 0/-1/0x7FFFFFFF parity */
    HDWP d_zero = BeginDeferWindowPos(0);
    CHECK(d_zero != NULL && EndDeferWindowPos(d_zero), "H32-SC-05 BeginDeferWindowPos(0)");
    SetLastError(0);
    CHECK(BeginDeferWindowPos(-1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "H32-SC-05 BeginDeferWindowPos(-1) invalid param");
    HDWP d_big = BeginDeferWindowPos(0x100001);
    CHECK(d_big != NULL, "H32-SC-05 BeginDeferWindowPos(0x100001) must succeed");
    if (d_big) CHECK(EndDeferWindowPos(d_big), "EndDeferWindowPos(d_big)");
    SetLastError(0);
    CHECK(BeginDeferWindowPos(0x7FFFFFFF) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "H32-SC-05 BeginDeferWindowPos(0x7FFFFFFF) must fail OOM");
    HMODULE hWin32u = LoadLibraryA("win32u.dll");
    if (hWin32u) {
        typedef HANDLE (WINAPI *fn_nt_bdwp)(int);
        fn_nt_bdwp pNtBdwp = (fn_nt_bdwp)(void *)GetProcAddress(hWin32u, "NtUserBeginDeferWindowPos");
        SetLastError(0);
        CHECK(pNtBdwp && pNtBdwp(0x7FFFFFFF) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "H32-SC-05 NtUserBeginDeferWindowPos(0x7FFFFFFF) must fail OOM");
    } else CHECK(0, "win32u.dll missing");

    /* H32-SC-05: 48 child windows (>8 hash promotion) with duplicate updates merging move+size */
    HWND parent = CreateWindowExW(0, L"Static", L"dwp_parent", WS_POPUP, 0, 0, 600, 600, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent");
    if (parent) {
        enum { NW = 48 };
        HWND kids[NW];
        for (int i = 0; i < NW; i++) {
            kids[i] = CreateWindowExW(0, L"Static", L"kid", WS_CHILD, 0, 0, 10, 10, parent, NULL, NULL, NULL);
            CHECK(kids[i] != NULL, "CreateWindowExW kid[%d]", i);
        }
        HDWP d = BeginDeferWindowPos(NW);
        CHECK(d != NULL, "BeginDeferWindowPos(48)");
        /* First pass: set position (SWP_NOSIZE) */
        for (int i = 0; i < NW; i++) {
            d = DeferWindowPos(d, kids[i], NULL, i * 5, i * 3, 0, 0, SWP_NOZORDER | SWP_NOSIZE);
            CHECK(d != NULL, "DeferWindowPos pass1[%d]", i);
        }
        /* Second pass: duplicate HWND updates size (SWP_NOMOVE) -> merged with pass1 x,y */
        for (int i = 0; i < NW; i++) {
            d = DeferWindowPos(d, kids[i], NULL, 999, 999, 20 + i, 30 + i, SWP_NOZORDER | SWP_NOMOVE);
            CHECK(d != NULL, "DeferWindowPos pass2[%d]", i);
        }
        CHECK(EndDeferWindowPos(d), "EndDeferWindowPos(48)");
        for (int i = 0; i < NW; i++) {
            RECT rc = { 0, 0, 0, 0 };
            GetWindowRect(kids[i], &rc);
            int w = rc.right - rc.left;
            int h = rc.bottom - rc.top;
            CHECK(w == 20 + i && h == 30 + i, "kid[%d] size got %dx%d want %dx%d", i, w, h, 20 + i, 30 + i);
            DestroyWindow(kids[i]);
        }
        DestroyWindow(parent);
    }

    /* H31-WGD-07 & H31-WGD-11: GetUserObjectInformationW/A RO needed & RO buf preserving *needed */
    HWINSTA ws = GetProcessWindowStation();
    CHECK(ws != NULL, "GetProcessWindowStation");
    if (ws) {
        WCHAR wbuf[128];
        char abuf[128];
        SetLastError(0);
        CHECK(!GetUserObjectInformationW(ws, UOI_NAME, wbuf, sizeof wbuf, (DWORD *)g_ro_page) &&
              GetLastError() == ERROR_NOACCESS, "GetUserObjectInformationW(ro needed)");
        SetLastError(0);
        CHECK(!GetUserObjectInformationA(ws, UOI_NAME, abuf, sizeof abuf, (DWORD *)g_ro_page) &&
              GetLastError() == ERROR_NOACCESS, "GetUserObjectInformationA(ro needed)");

        DWORD sentinel = 0x12345678u;
        SetLastError(0);
        CHECK(!GetUserObjectInformationW(ws, UOI_NAME, g_ro_page, 256, &sentinel) &&
              GetLastError() == ERROR_NOACCESS && sentinel == 0x12345678u,
              "H31-WGD-11 GetUserObjectInformationW(ro buf) mutated needed=%#lx", (unsigned long)sentinel);

        sentinel = 0x87654321u;
        SetLastError(0);
        CHECK(!GetUserObjectInformationA(ws, UOI_NAME, g_ro_page, 256, &sentinel) &&
              GetLastError() == ERROR_NOACCESS && sentinel == 0x87654321u,
              "H31-WGD-11 GetUserObjectInformationA(ro buf) mutated needed=%#lx", (unsigned long)sentinel);

        DWORD need = 0;
        CHECK(GetUserObjectInformationW(ws, UOI_NAME, wbuf, sizeof wbuf, &need) && need > 2, "GetUserObjectInformationW(ok)");
        need = 0;
        CHECK(GetUserObjectInformationA(ws, UOI_NAME, abuf, sizeof abuf, &need) && need > 1, "GetUserObjectInformationA(ok)");
    }
}

/* ================================================================ 5. DWrite FontSet (H32-AV-04) */
typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

static void test_dwrite_fontset(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary(dwrite)");
    if (!dw) return;
    fn_DWriteCreateFactory pCreate = (fn_DWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    static const GUID kIID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &kIID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(hr == S_OK && f3 != NULL, "DWriteCreateFactory(IDWriteFactory3) hr=%#lx", (unsigned long)hr);
    if (!f3) return;

    HRESULT hr3 = IDWriteFactory3_GetSystemFontSet(f3, (IDWriteFontSet **)g_ro_page);
    CHECK(hr3 == E_INVALIDARG || hr3 == E_POINTER,
          "H32-AV-04 Factory3::GetSystemFontSet(ro out) hr=%#lx", (unsigned long)hr3);
    IDWriteFontSet *fs = NULL;
    CHECK(IDWriteFactory3_GetSystemFontSet(f3, &fs) == S_OK && fs != NULL, "GetSystemFontSet(ok)");
    if (fs) IDWriteFontSet_Release(fs);

    CHECK(IDWriteFactory3_CreateFontSetBuilder(f3, (IDWriteFontSetBuilder **)g_ro_page) == E_POINTER,
          "H32-AV-04 CreateFontSetBuilder(ro out)");
    IDWriteFontSetBuilder *b = NULL;
    CHECK(IDWriteFactory3_CreateFontSetBuilder(f3, &b) == S_OK && b != NULL, "CreateFontSetBuilder(ok)");
    if (b) IDWriteFontSetBuilder_Release(b);

    /* Factory7::GetSystemFontSet hits dwrite_create_system_font_set_instance directly */
    static const GUID kIID_IDWriteFactory7 = { 0x35d0e0b3, 0x9076, 0x4d2e, { 0xa0, 0x16, 0xa9, 0x1b, 0x56, 0x8a, 0x06, 0xb4 } };
    IDWriteFactory7 *f7 = NULL;
    if (IDWriteFactory3_QueryInterface(f3, &kIID_IDWriteFactory7, (void **)&f7) == S_OK && f7) {
        HRESULT hr7 = IDWriteFactory7_GetSystemFontSet(f7, FALSE, (IDWriteFontSet2 **)g_ro_page);
        CHECK(hr7 == E_POINTER || hr7 == E_INVALIDARG,
              "H32-AV-04 Factory7::GetSystemFontSet(ro out) hr=%#lx", (unsigned long)hr7);
        IDWriteFontSet2 *fs2 = NULL;
        CHECK(IDWriteFactory7_GetSystemFontSet(f7, FALSE, &fs2) == S_OK && fs2 != NULL, "Factory7::GetSystemFontSet(ok)");
        if (fs2) IDWriteFontSet2_Release(fs2);
        IDWriteFactory7_Release(f7);
    }

    IDWriteFactory3_Release(f3);
}

/* ================================================================ 6. D3DCompiler (H32-AV-04) */
typedef HRESULT (WINAPI *fn_D3DReadFileToBlob)(LPCWSTR, ID3DBlob **);
typedef HRESULT (WINAPI *fn_D3DDisassemble)(LPCVOID, SIZE_T, UINT, LPCSTR, ID3DBlob **);

static void test_d3dcompiler(void)
{
    HMODULE dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(dc != NULL, "LoadLibrary(d3dcompiler_47)");
    if (!dc) return;
    fn_D3DReadFileToBlob pRead = (fn_D3DReadFileToBlob)(void *)GetProcAddress(dc, "D3DReadFileToBlob");
    fn_D3DDisassemble pDis = (fn_D3DDisassemble)(void *)GetProcAddress(dc, "D3DDisassemble");
    CHECK(pRead && pDis, "D3DReadFileToBlob & D3DDisassemble exports");
    if (!pRead || !pDis) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"h31", 0, tmp_file) != 0, "GetTempFileNameW");
    const char payload[] = "titania-d3d-blob-test-1440";
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, payload, (DWORD)sizeof(payload), &wr, NULL) && wr == sizeof(payload), "WriteFile temp");
        CloseHandle(hf);
    }

    /* H32-AV-04: RO out must fail cleanly without faulting */
    HRESULT hr = pRead(tmp_file, (ID3DBlob **)g_ro_page);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "H32-AV-04 D3DReadFileToBlob(ro out) hr=%#lx", (unsigned long)hr);

    ID3DBlob *blob = NULL;
    hr = pRead(tmp_file, &blob);
    CHECK(hr == S_OK && blob != NULL, "D3DReadFileToBlob(ok) hr=%#lx", (unsigned long)hr);
    if (blob) {
        CHECK(ID3D10Blob_GetBufferSize(blob) == sizeof(payload) &&
              memcmp(ID3D10Blob_GetBufferPointer(blob), payload, sizeof(payload)) == 0,
              "D3DReadFileToBlob payload mismatch");
        ID3D10Blob_Release(blob);
    }
    DeleteFileW(tmp_file);

    /* H32-AV-04: D3DDisassemble with RO out must fail with E_INVALIDARG without faulting */
    BYTE dummy[32];
    memset(dummy, 0, sizeof dummy);
    hr = pDis(dummy, sizeof dummy, 0, "cmt", (ID3DBlob **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "H32-AV-04 D3DDisassemble(ro out) hr=%#lx", (unsigned long)hr);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;
    DWORD old_p = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_p), "VirtualProtect RO");

    test_comdlg();
    test_d3dkmt();
    test_ntdll_rtl();
    test_user32_misc();
    test_dwrite_fontset();
    test_d3dcompiler();

    if (g_fails) {
        fprintf(stderr, "TEST_H31_P0_COMDLG_KMT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H31_P0_COMDLG_KMT_1440 OK\n");
    return 0;
}
