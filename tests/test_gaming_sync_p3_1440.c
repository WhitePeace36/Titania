/*
 * Wave 1440 GAMING-SYNC-VBLANK-P2P3 regression tests:
 *   time11  - TIME-11: D3DKMTGetScanLine and DirectDraw agree on vblank state after vblank waits
 *   ws27    - WS-27: killed cross-process shared D3DKMT fence waiter leaves no stuck sleeper
 *   wt2b    - WT-2b: terminated/suspended waiters in pipe, d3dkmt, and pthread_cond leave no stuck waiter
 *   nta7    - NTA-7: D3DKMTOpenSyncObjectNtHandleFromName & NtCreateDebugObject(OBJ_OPENIF) pin handle before unlock
 *   sdu3    - SDU-3: thread stopped in region-lock wait (VIEW_KUED) and moved by SetThreadContext clears tt_nosuspend/tt_ns_blocked
 *   sav4    - SAV-4: special APCs queued to a suspended thread do not pile up RT signals or break SuspendThread
 *   lock18  - LOCK-18: TerminateThread inside CancelIoEx/NtCancelIoFileEx releases its object reference
 *   life3   - LIFE-3: NotifyAddrChange / NotifyRouteChange requests cancel on issuing thread exit
 *   conf14  - CONF-14: GetRawInputDeviceInfo(RIDI_DEVICENAME) mouse/keyboard paths open with 0/0x80/GENERIC_WRITE, fail GENERIC_READ=5
 *   pcr3_5  - PCR3-5: _cputs/_putch/_cputws to message-mode piped stdout frame messages cleanly without data loss
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <conio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

/* ---- D3DKMT structs (exact Win11/Titania layout) ---- */
typedef struct { WCHAR DeviceName[32]; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } KMT_OPENADAPTER_GDI;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; UINT VidPnSourceId; BOOLEAN InVerticalBlank; UINT ScanLine; } KMT_GETSCANLINE_;
typedef struct { UINT hAdapter; UINT hDevice; UINT VidPnSourceId; } KMT_WAITVBLANK_;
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
} KMT_OPENSYNC_NT2_;
typedef struct {
    DWORD dwDesiredAccess;
    void *pObjAttrib;
    HANDLE hNtHandle;
} KMT_OPENNT_NAME_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNALCPU_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAITCPU_;

typedef NTSTATUS (WINAPI *pfn_KmtOpenGdi)(KMT_OPENADAPTER_GDI *);
typedef NTSTATUS (WINAPI *pfn_KmtCloseAdapter)(KMT_CLOSEADAPTER *);
typedef NTSTATUS (WINAPI *pfn_KmtCreateDevice)(KMT_CREATEDEVICE_ *);
typedef NTSTATUS (WINAPI *pfn_KmtDestroyDevice)(KMT_DESTROYDEVICE_ *);
typedef NTSTATUS (WINAPI *pfn_KmtGetScanLine)(KMT_GETSCANLINE_ *);
typedef NTSTATUS (WINAPI *pfn_KmtWaitVBlank)(KMT_WAITVBLANK_ *);
typedef NTSTATUS (WINAPI *pfn_KmtCreateSync2)(KMT_CREATESYNC2_ *);
typedef NTSTATUS (WINAPI *pfn_KmtDestroySync)(KMT_DESTROYSYNC_ *);
typedef NTSTATUS (WINAPI *pfn_KmtShareObjects)(UINT, const UINT *, OBJECT_ATTRIBUTES_ *, DWORD, HANDLE *);
typedef NTSTATUS (WINAPI *pfn_KmtOpenSyncNtName)(KMT_OPENNT_NAME_ *);
typedef NTSTATUS (WINAPI *pfn_KmtOpenSyncNt2)(KMT_OPENSYNC_NT2_ *);
typedef NTSTATUS (WINAPI *pfn_KmtSignalCpu)(KMT_SIGNALCPU_ *);
typedef NTSTATUS (WINAPI *pfn_KmtWaitCpu)(KMT_WAITCPU_ *);

static HMODULE g_gdi;
static pfn_KmtOpenGdi kmt_open_gdi;
static pfn_KmtCloseAdapter kmt_close_adapter;
static pfn_KmtCreateDevice kmt_create_device;
static pfn_KmtDestroyDevice kmt_destroy_device;
static pfn_KmtGetScanLine kmt_get_scanline;
static pfn_KmtWaitVBlank kmt_wait_vblank;
static pfn_KmtCreateSync2 kmt_create_sync2;
static pfn_KmtDestroySync kmt_destroy_sync;
static pfn_KmtShareObjects kmt_share_objects;
static pfn_KmtOpenSyncNtName kmt_open_sync_nt_name;
static pfn_KmtOpenSyncNt2 kmt_open_sync_nt2;
static pfn_KmtSignalCpu kmt_signal_cpu;
static pfn_KmtWaitCpu kmt_wait_cpu;

static int load_kmt(void)
{
    if (g_gdi) return 1;
    g_gdi = LoadLibraryA("gdi32.dll");
    if (!g_gdi) return 0;
    kmt_open_gdi = (pfn_KmtOpenGdi)(void *)GetProcAddress(g_gdi, "D3DKMTOpenAdapterFromGdiDisplayName");
    kmt_close_adapter = (pfn_KmtCloseAdapter)(void *)GetProcAddress(g_gdi, "D3DKMTCloseAdapter");
    kmt_create_device = (pfn_KmtCreateDevice)(void *)GetProcAddress(g_gdi, "D3DKMTCreateDevice");
    kmt_destroy_device = (pfn_KmtDestroyDevice)(void *)GetProcAddress(g_gdi, "D3DKMTDestroyDevice");
    kmt_get_scanline = (pfn_KmtGetScanLine)(void *)GetProcAddress(g_gdi, "D3DKMTGetScanLine");
    kmt_wait_vblank = (pfn_KmtWaitVBlank)(void *)GetProcAddress(g_gdi, "D3DKMTWaitForVerticalBlankEvent");
    kmt_create_sync2 = (pfn_KmtCreateSync2)(void *)GetProcAddress(g_gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_destroy_sync = (pfn_KmtDestroySync)(void *)GetProcAddress(g_gdi, "D3DKMTDestroySynchronizationObject");
    kmt_share_objects = (pfn_KmtShareObjects)(void *)GetProcAddress(g_gdi, "D3DKMTShareObjects");
    kmt_open_sync_nt_name = (pfn_KmtOpenSyncNtName)(void *)GetProcAddress(g_gdi, "D3DKMTOpenSyncObjectNtHandleFromName");
    kmt_open_sync_nt2 = (pfn_KmtOpenSyncNt2)(void *)GetProcAddress(g_gdi, "D3DKMTOpenSyncObjectFromNtHandle2");
    kmt_signal_cpu = (pfn_KmtSignalCpu)(void *)GetProcAddress(g_gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_wait_cpu = (pfn_KmtWaitCpu)(void *)GetProcAddress(g_gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    return kmt_open_gdi && kmt_close_adapter && kmt_create_device && kmt_destroy_device &&
           kmt_get_scanline && kmt_wait_vblank && kmt_create_sync2 && kmt_destroy_sync &&
           kmt_share_objects && kmt_open_sync_nt_name && kmt_open_sync_nt2 &&
           kmt_signal_cpu && kmt_wait_cpu;
}

static int open_kmt_dev(UINT *out_ad, UINT *out_dev, UINT *out_src)
{
    KMT_OPENADAPTER_GDI oa;
    memset(&oa, 0, sizeof oa);
    wcscpy(oa.DeviceName, L"\\\\.\\DISPLAY1");
    if (kmt_open_gdi(&oa) != 0) return 0;
    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = oa.hAdapter;
    if (kmt_create_device(&cd) != 0) {
        KMT_CLOSEADAPTER ca = { oa.hAdapter };
        kmt_close_adapter(&ca);
        return 0;
    }
    *out_ad = oa.hAdapter;
    *out_dev = cd.hDevice;
    *out_src = oa.VidPnSourceId;
    return 1;
}

/* ================================================================== 1. TIME-11 */
typedef struct IDD_vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *Compact, *CreateClipper, *CreatePalette, *CreateSurface, *DuplicateSurface;
    void *EnumDisplayModes, *EnumSurfaces, *FlipToGDISurface, *GetCaps, *GetDisplayMode;
    void *GetFourCCCodes, *GetGDISurface, *GetMonitorFrequency;
    HRESULT (WINAPI *GetScanLine)(void *, DWORD *);
    HRESULT (WINAPI *GetVerticalBlankStatus)(void *, BOOL *);
    void *Initialize, *RestoreDisplayMode, *SetCooperativeLevel, *SetDisplayMode;
    HRESULT (WINAPI *WaitForVerticalBlank)(void *, DWORD, HANDLE);
} IDD_vtbl;
typedef struct { IDD_vtbl *lpVtbl; } IDD_;

static void test_time11(void)
{
    CHECK(load_kmt(), "load_kmt");
    UINT ad = 0, dev = 0, src = 0;
    CHECK(open_kmt_dev(&ad, &dev, &src), "open_kmt_dev");
    HMODULE ddmod = LoadLibraryA("ddraw.dll");
    CHECK(ddmod != NULL, "LoadLibrary ddraw");
    HRESULT (WINAPI *pDirectDrawCreate)(GUID *, void **, void *) =
        (HRESULT (WINAPI *)(GUID *, void **, void *))(void *)GetProcAddress(ddmod, "DirectDrawCreate");
    CHECK(pDirectDrawCreate != NULL, "DirectDrawCreate");
    IDD_ *dd = NULL;
    HRESULT hr = pDirectDrawCreate ? pDirectDrawCreate(NULL, (void **)&dd, NULL) : E_FAIL;
    CHECK(hr == S_OK && dd != NULL, "DirectDrawCreate hr=%#lx", (unsigned long)hr);
    if (!dd || !ad) return;

    int kmt_after_kmt = 0, dd_after_kmt = 0;
    int kmt_after_dd_begin = 0, dd_after_dd_begin = 0;
    int kmt_after_dd_end = 0, dd_after_dd_end = 0;
    for (int i = 0; i < 6; i++) {
        KMT_WAITVBLANK_ wv = { ad, dev, src };
        CHECK(kmt_wait_vblank(&wv) == 0, "D3DKMTWaitForVerticalBlankEvent");
        KMT_GETSCANLINE_ gs = { ad, src, 0, 0 };
        BOOL ddv = FALSE;
        CHECK(kmt_get_scanline(&gs) == 0, "D3DKMTGetScanLine");
        CHECK(dd->lpVtbl->GetVerticalBlankStatus(dd, &ddv) == S_OK, "GetVerticalBlankStatus");
        if (gs.InVerticalBlank) kmt_after_kmt++;
        if (ddv) dd_after_kmt++;

        CHECK(dd->lpVtbl->WaitForVerticalBlank(dd, 1 /* DDWAITVB_BLOCKBEGIN */, NULL) == S_OK, "DDWAITVB_BLOCKBEGIN");
        memset(&gs, 0, sizeof gs); gs.hAdapter = ad; gs.VidPnSourceId = src;
        ddv = FALSE;
        CHECK(kmt_get_scanline(&gs) == 0, "D3DKMTGetScanLine 2");
        CHECK(dd->lpVtbl->GetVerticalBlankStatus(dd, &ddv) == S_OK, "GetVerticalBlankStatus 2");
        if (gs.InVerticalBlank) kmt_after_dd_begin++;
        if (ddv) dd_after_dd_begin++;

        CHECK(dd->lpVtbl->WaitForVerticalBlank(dd, 4 /* DDWAITVB_BLOCKEND */, NULL) == S_OK, "DDWAITVB_BLOCKEND");
        memset(&gs, 0, sizeof gs); gs.hAdapter = ad; gs.VidPnSourceId = src;
        ddv = TRUE;
        CHECK(kmt_get_scanline(&gs) == 0, "D3DKMTGetScanLine 3");
        CHECK(dd->lpVtbl->GetVerticalBlankStatus(dd, &ddv) == S_OK, "GetVerticalBlankStatus 3");
        if (!gs.InVerticalBlank) kmt_after_dd_end++;
        if (!ddv) dd_after_dd_end++;
    }
    CHECK(kmt_after_kmt >= 4 && dd_after_kmt >= 4,
          "TIME-11 after D3DKMTWaitForVerticalBlankEvent: kmt_vb=%d/6 dd_vb=%d/6", kmt_after_kmt, dd_after_kmt);
    CHECK(kmt_after_dd_begin >= 4 && dd_after_dd_begin >= 4,
          "TIME-11 after DDWAITVB_BLOCKBEGIN: kmt_vb=%d/6 dd_vb=%d/6", kmt_after_dd_begin, dd_after_dd_begin);
    CHECK(kmt_after_dd_end >= 4 && dd_after_dd_end >= 4,
          "TIME-11 after DDWAITVB_BLOCKEND: kmt_active=%d/6 dd_active=%d/6", kmt_after_dd_end, dd_after_dd_end);

    dd->lpVtbl->Release(dd);
    KMT_DESTROYDEVICE_ ddv2 = { dev };
    KMT_CLOSEADAPTER ca = { ad };
    kmt_destroy_device(&ddv2);
    kmt_close_adapter(&ca);
}

/* ================================================================== 2. WS-27 & 3. WT-2b */
static UINT g_wt_dev, g_wt_sync1, g_wt_sync2;
static volatile LONG g_wt_entered;

static DWORD WINAPI kmt_single_wait_thread(void *arg)
{
    UINT64 target = (UINT64)(uintptr_t)arg;
    KMT_WAITCPU_ w = { g_wt_dev, 1, &g_wt_sync1, &target, NULL, 0 };
    InterlockedExchange(&g_wt_entered, 1);
    kmt_wait_cpu(&w);
    return 0;
}

static DWORD WINAPI kmt_multi_wait_thread(void *arg)
{
    (void)arg;
    UINT hs[2] = { g_wt_sync1, g_wt_sync2 };
    UINT64 ts[2] = { 100, 100 };
    KMT_WAITCPU_ w = { g_wt_dev, 2, hs, ts, NULL, 0 };
    InterlockedExchange(&g_wt_entered, 1);
    kmt_wait_cpu(&w);
    return 0;
}

static int run_ws27_child(const char *name_a, const char *ev_a)
{
    if (!load_kmt()) return 2;
    UINT ad = 0, dev = 0, src = 0;
    if (!open_kmt_dev(&ad, &dev, &src)) return 3;
    WCHAR wname[128];
    MultiByteToWideChar(CP_ACP, 0, name_a, -1, wname, 128);
    UNICODE_STRING_ us = { (USHORT)(wcslen(wname) * 2), (USHORT)((wcslen(wname) + 1) * 2), wname };
    OBJECT_ATTRIBUTES_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
    KMT_OPENNT_NAME_ on = { GENERIC_ALL, &oa, NULL };
    if (kmt_open_sync_nt_name(&on) != 0 || !on.hNtHandle) return 4;
    KMT_OPENSYNC_NT2_ os;
    memset(&os, 0, sizeof os);
    os.hNtHandle = on.hNtHandle;
    os.hDevice = dev;
    if (kmt_open_sync_nt2(&os) != 0) return 5;
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_a);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    UINT64 target = 100000;
    KMT_WAITCPU_ w = { dev, 1, &os.hSyncObject, &target, NULL, 0 };
    kmt_wait_cpu(&w);
    return 0;
}

static void test_ws27_wt2b(const char *exe_path)
{
    CHECK(load_kmt(), "load_kmt");
    UINT ad = 0, dev = 0, src = 0;
    CHECK(open_kmt_dev(&ad, &dev, &src), "open_kmt_dev");
    if (!ad) return;

    /* Create NT-shared monitored fence */
    KMT_CREATESYNC2_ cs;
    memset(&cs, 0, sizeof cs);
    cs.hDevice = dev;
    cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
    cs.Info.Flags = (1u << 0) | (1u << 1); /* Shared | NtSecuritySharing */
    cs.Info.MonitoredFence.InitialFenceValue = 0;
    CHECK(kmt_create_sync2(&cs) == 0, "create shared fence");

    WCHAR fname[128];
    char fname_a[128], ev_a[128];
    DWORD pid = GetCurrentProcessId();
    swprintf(fname, 128, L"Local\\tt_ws27_fence_%lu", (unsigned long)pid);
    snprintf(fname_a, sizeof fname_a, "Local\\tt_ws27_fence_%lu", (unsigned long)pid);
    snprintf(ev_a, sizeof ev_a, "Local\\tt_ws27_ev_%lu", (unsigned long)pid);
    UNICODE_STRING_ us = { (USHORT)(wcslen(fname) * 2), (USHORT)((wcslen(fname) + 1) * 2), fname };
    OBJECT_ATTRIBUTES_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40;
    HANDLE hnt = NULL;
    CHECK(kmt_share_objects(1, &cs.hSyncObject, &oa, GENERIC_ALL, &hnt) == 0 && hnt != NULL, "D3DKMTShareObjects");

    /* Spawn child that blocks on shared fence, then kill it while waiting (WS-27) */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_a);
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" ws27_child %s %s", exe_path, fname_a, ev_a);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn ws27_child");
    CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "ws27_child ready");
    Sleep(30); /* let child enter futex_waitv */
    CHECK(TerminateProcess(pi.hProcess, 9), "TerminateProcess ws27_child");
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);

    /* Inspect shared fence shm sleepers word directly: fence_value is at offset +16, sleepers is at offset +8 */
    volatile uint32_t *shm_sleepers = NULL;
    if (cs.Info.MonitoredFence.FenceValueCPUVirtualAddress) {
        shm_sleepers = (volatile uint32_t *)((char *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress - 8);
    }
    /* Signal twice after child killed: first signal clears any leftover wake mark, second sees 0 sleepers */
    for (UINT64 v = 1; v <= 3; v++) {
        KMT_SIGNALCPU_ sg = { dev, 1, &cs.hSyncObject, &v, 0 };
        CHECK(kmt_signal_cpu(&sg) == 0, "signal %llu", (unsigned long long)v);
    }
    if (shm_sleepers) {
        CHECK(*shm_sleepers == 0, "WS-27: dead process left kmt_fence_shm::sleepers=%u (triggers useless FUTEX_WAKE forever)", *shm_sleepers);
    }

    /* WT-2b (d3dkmt single_waiters + process_suspend pthread_cond_wait):
     * Create second local fence and terminate threads blocked in single-fence wait and multi-fence (pthread_cond_wait) */
    KMT_CREATESYNC2_ cs2;
    memset(&cs2, 0, sizeof cs2);
    cs2.hDevice = dev;
    cs2.Info.Type = 5;
    cs2.Info.MonitoredFence.InitialFenceValue = 0;
    CHECK(kmt_create_sync2(&cs2) == 0, "create fence 2");

    g_wt_dev = dev; g_wt_sync1 = cs.hSyncObject; g_wt_sync2 = cs2.hSyncObject;

    /* 1) Terminate thread blocked in single-fence wait (d3dkmt single_waiters) */
    InterlockedExchange(&g_wt_entered, 0);
    HANDLE t1 = CreateThread(NULL, 0, kmt_single_wait_thread, (void *)(uintptr_t)50, 0, NULL);
    while (!InterlockedCompareExchange(&g_wt_entered, 0, 0)) Sleep(1);
    Sleep(20);
    CHECK(TerminateThread(t1, 1), "TerminateThread single fence waiter");
    CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "t1 exited");
    CloseHandle(t1);

    /* Verify a subsequent waiter on the SAME fence still wakes cleanly on partial + final signals */
    InterlockedExchange(&g_wt_entered, 0);
    HANDLE t1b = CreateThread(NULL, 0, kmt_single_wait_thread, (void *)(uintptr_t)20, 0, NULL);
    while (!InterlockedCompareExchange(&g_wt_entered, 0, 0)) Sleep(1);
    Sleep(15);
    UINT64 v10 = 10, v20 = 20;
    KMT_SIGNALCPU_ sg10 = { dev, 1, &cs.hSyncObject, &v10, 0 };
    KMT_SIGNALCPU_ sg20 = { dev, 1, &cs.hSyncObject, &v20, 0 };
    CHECK(kmt_signal_cpu(&sg10) == 0, "partial signal 10");
    Sleep(5);
    CHECK(kmt_signal_cpu(&sg20) == 0, "final signal 20");
    CHECK(WaitForSingleObject(t1b, 3000) == WAIT_OBJECT_0, "WT-2b: second single-fence waiter woke");
    CloseHandle(t1b);

    /* 2) Terminate thread blocked in multi-fence wait (pthread_cond_wait in process_suspend.cpp) */
    InterlockedExchange(&g_wt_entered, 0);
    HANDLE t2 = CreateThread(NULL, 0, kmt_multi_wait_thread, NULL, 0, NULL);
    while (!InterlockedCompareExchange(&g_wt_entered, 0, 0)) Sleep(1);
    Sleep(20);
    CHECK(TerminateThread(t2, 1), "TerminateThread cond waiter");
    CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "t2 exited");
    CloseHandle(t2);

    /* Verify a subsequent multi-fence waiter still wakes cleanly */
    InterlockedExchange(&g_wt_entered, 0);
    HANDLE t2b = CreateThread(NULL, 0, kmt_multi_wait_thread, NULL, 0, NULL);
    while (!InterlockedCompareExchange(&g_wt_entered, 0, 0)) Sleep(1);
    Sleep(15);
    UINT hs2[2] = { cs.hSyncObject, cs2.hSyncObject };
    UINT64 vs2[2] = { 100, 100 };
    KMT_SIGNALCPU_ sg2 = { dev, 2, hs2, vs2, 0 };
    CHECK(kmt_signal_cpu(&sg2) == 0, "signal multi fences");
    CHECK(WaitForSingleObject(t2b, 3000) == WAIT_OBJECT_0, "WT-2b: second cond waiter woke");
    CloseHandle(t2b);

    CloseHandle(hnt);
    KMT_DESTROYSYNC_ ds1 = { cs.hSyncObject }, ds2 = { cs2.hSyncObject };
    kmt_destroy_sync(&ds1);
    kmt_destroy_sync(&ds2);
    KMT_DESTROYDEVICE_ ddv = { dev };
    KMT_CLOSEADAPTER ca = { ad };
    kmt_destroy_device(&ddv);
    kmt_close_adapter(&ca);
}

/* ================================================================== 4. NTA-7 */
typedef NTSTATUS (WINAPI *pfn_NtCreateDebugObject)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_ *, ULONG);
static volatile LONG g_nta7_gap;
static HANDLE g_nta7_opened;
static NTSTATUS g_nta7_st;
static WCHAR g_nta7_name[128];

static DWORD WINAPI nta7_kmt_opener(void *arg)
{
    (void)arg;
    UNICODE_STRING_ us = { (USHORT)(wcslen(g_nta7_name) * 2), (USHORT)((wcslen(g_nta7_name) + 1) * 2), g_nta7_name };
    OBJECT_ATTRIBUTES_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40;
    KMT_OPENNT_NAME_ on = { GENERIC_ALL, &oa, NULL };
    g_nta7_st = kmt_open_sync_nt_name(&on);
    g_nta7_opened = on.hNtHandle;
    return 0;
}

static pfn_NtCreateDebugObject g_nt_create_dbg;
static HANDLE g_dbg_h1;
static volatile LONG g_dbg_race_stop;
static volatile LONG g_dbg_dup_created;

static DWORD WINAPI nta7_dbg_closer(void *arg)
{
    WCHAR *dname = (WCHAR *)arg;
    UNICODE_STRING_ us = { (USHORT)(wcslen(dname) * 2), (USHORT)((wcslen(dname) + 1) * 2), dname };
    OBJECT_ATTRIBUTES_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40; /* no OBJ_OPENIF */
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&g_dbg_race_stop, 0, 0); i++) {
        HANDLE h = NULL;
        if (g_nt_create_dbg(&h, 0x001F000F, &oa, 0) == 0 && h) {
            HANDLE prev = InterlockedExchangePointer(&g_dbg_h1, h);
            if (prev) CloseHandle(prev);
            Sleep(0);
            HANDLE cur = InterlockedExchangePointer(&g_dbg_h1, NULL);
            if (cur) CloseHandle(cur);
        }
    }
    return 0;
}

static void test_nta7(void)
{
    CHECK(load_kmt(), "load_kmt");
    BOOL (WINAPI *arm_gap)(volatile LONG *) =
        (BOOL (WINAPI *)(volatile LONG *))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestNamedGap");
    CHECK(arm_gap != NULL && arm_gap(NULL), "TitaniaTestNamedGap available (TITANIA_TEST_HOOKS=1)");
    if (!arm_gap) return;

    UINT ad = 0, dev = 0, src = 0;
    CHECK(open_kmt_dev(&ad, &dev, &src), "open_kmt_dev");
    if (!ad) return;

    KMT_CREATESYNC2_ cs1, cs2;
    memset(&cs1, 0, sizeof cs1);
    cs1.hDevice = dev; cs1.Info.Type = 5; cs1.Info.Flags = (1u << 0) | (1u << 1);
    CHECK(kmt_create_sync2(&cs1) == 0, "create fence 1");
    memset(&cs2, 0, sizeof cs2);
    cs2.hDevice = dev; cs2.Info.Type = 5; cs2.Info.Flags = (1u << 0) | (1u << 1);
    CHECK(kmt_create_sync2(&cs2) == 0, "create fence 2");

    swprintf(g_nta7_name, 128, L"Local\\tt_nta7_kmt_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_ us = { (USHORT)(wcslen(g_nta7_name) * 2), (USHORT)((wcslen(g_nta7_name) + 1) * 2), g_nta7_name };
    OBJECT_ATTRIBUTES_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40;
    HANDLE h1 = NULL;
    CHECK(kmt_share_objects(1, &cs1.hSyncObject, &oa, GENERIC_ALL, &h1) == 0 && h1 != NULL, "share fence 1");

    /* Arm TitaniaTestNamedGap: tt_named_open pauses right after lookup; closing h1 while paused MUST NOT free the name! */
    g_nta7_gap = 0; g_nta7_opened = NULL; g_nta7_st = -1;
    arm_gap(&g_nta7_gap);
    HANDLE th = CreateThread(NULL, 0, nta7_kmt_opener, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(&g_nta7_gap, 0, 0) != 1 && GetTickCount() - t0 < 1500) Sleep(1);
    int hit_gap = (InterlockedCompareExchange(&g_nta7_gap, 0, 0) == 1);
    CHECK(hit_gap, "NTA-7: D3DKMTOpenSyncObjectNtHandleFromName uses tt_named_open (hit gap=%d)", hit_gap);
    if (hit_gap) {
        /* Close the ONLY handle while opener is paused between lookup and handle alloc */
        CloseHandle(h1);
        h1 = NULL;
        /* Name MUST still be pinned by opener, so creating a second object with the same name MUST collide! */
        HANDLE h2 = NULL;
        NTSTATUS col = kmt_share_objects(1, &cs2.hSyncObject, &oa, GENERIC_ALL, &h2);
        CHECK(col == (NTSTATUS)0xC0000035, "NTA-7: name stayed pinned while opener paused (col=%#lx)", (unsigned long)col);
        if (h2) CloseHandle(h2);
        InterlockedExchange(&g_nta7_gap, 2);
    }
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    arm_gap(NULL);
    CHECK(g_nta7_st == 0 && g_nta7_opened != NULL, "NTA-7: opener got valid handle (st=%#lx)", (unsigned long)g_nta7_st);
    if (g_nta7_opened) CloseHandle(g_nta7_opened);
    if (h1) CloseHandle(h1);

    /* Now name MUST be free again */
    HANDLE h3 = NULL;
    CHECK(kmt_share_objects(1, &cs2.hSyncObject, &oa, GENERIC_ALL, &h3) == 0 && h3 != NULL, "NTA-7: name free after last close");
    if (h3) CloseHandle(h3);

    KMT_DESTROYSYNC_ ds1 = { cs1.hSyncObject }, ds2 = { cs2.hSyncObject };
    kmt_destroy_sync(&ds1); kmt_destroy_sync(&ds2);
    KMT_DESTROYDEVICE_ ddv = { dev }; KMT_CLOSEADAPTER ca = { ad };
    kmt_destroy_device(&ddv); kmt_close_adapter(&ca);

    /* Also race NtCreateDebugObject(OBJ_OPENIF) vs CloseHandle */
    g_nt_create_dbg = (pfn_NtCreateDebugObject)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateDebugObject");
    CHECK(g_nt_create_dbg != NULL, "NtCreateDebugObject");
    if (g_nt_create_dbg) {
        WCHAR dname[128];
        swprintf(dname, 128, L"\\BaseNamedObjects\\tt_nta7_dbg_%lu", (unsigned long)GetCurrentProcessId());
        g_dbg_h1 = NULL; g_dbg_race_stop = 0; g_dbg_dup_created = 0;
        HANDLE ct = CreateThread(NULL, 0, nta7_dbg_closer, dname, 0, NULL);
        UNICODE_STRING_ dus = { (USHORT)(wcslen(dname) * 2), (USHORT)((wcslen(dname) + 1) * 2), dname };
        OBJECT_ATTRIBUTES_ doa;
        memset(&doa, 0, sizeof doa);
        doa.Length = sizeof doa;
        doa.ObjectName = &dus;
        doa.Attributes = 0x40 | 0x80; /* OBJ_CASE_INSENSITIVE | OBJ_OPENIF */
        OBJECT_ATTRIBUTES_ doa_excl = doa;
        doa_excl.Attributes = 0x40;
        for (int i = 0; i < 400; i++) {
            HANDLE h = NULL;
            NTSTATUS st = g_nt_create_dbg(&h, 0x001F000F, &doa, 0);
            if (st == 0 || st == 0x40000000) {
                /* While we hold h, an exclusive create MUST fail with STATUS_OBJECT_NAME_COLLISION */
                HANDLE hx = NULL;
                NTSTATUS stx = g_nt_create_dbg(&hx, 0x001F000F, &doa_excl, 0);
                if (stx == 0) {
                    InterlockedIncrement(&g_dbg_dup_created);
                    if (hx) CloseHandle(hx);
                }
                CloseHandle(h);
            }
        }
        InterlockedExchange(&g_dbg_race_stop, 1);
        WaitForSingleObject(ct, 3000);
        CloseHandle(ct);
        HANDLE rem = InterlockedExchangePointer(&g_dbg_h1, NULL);
        if (rem) CloseHandle(rem);
        CHECK(g_dbg_dup_created == 0, "NTA-7: NtCreateDebugObject(OBJ_OPENIF) handed out unnamed/dying handle %ld times", g_dbg_dup_created);
    }
}

/* ================================================================== 5. SDU-3 */
static volatile LONG g_sdu3_in, g_sdu3_ticks, g_sdu3_stop;
static LONG (WINAPI *g_ldr_lock)(ULONG, ULONG *, ULONG_PTR *);
static LONG (WINAPI *g_ldr_unlock)(ULONG, ULONG_PTR);

static void sdu3_escape(void)
{
    while (!InterlockedCompareExchange(&g_sdu3_stop, 0, 0)) {
        InterlockedIncrement(&g_sdu3_ticks);
    }
    ExitThread(0);
}

static DWORD WINAPI sdu3_worker(void *arg)
{
    (void)arg;
    return 0;
}

static void test_sdu3(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_ldr_lock = (LONG (WINAPI *)(ULONG, ULONG *, ULONG_PTR *))(void *)GetProcAddress(nt, "LdrLockLoaderLock");
    g_ldr_unlock = (LONG (WINAPI *)(ULONG, ULONG_PTR))(void *)GetProcAddress(nt, "LdrUnlockLoaderLock");
    CHECK(g_ldr_lock && g_ldr_unlock, "LdrLockLoaderLock/Unlock");
    if (!g_ldr_lock || !g_ldr_unlock) return;

    g_sdu3_in = 0; g_sdu3_ticks = 0; g_sdu3_stop = 0;
    static char esc_stack[16384] __attribute__((aligned(16)));
    /* Hold tt_loader_lock (region lock) BEFORE CreateThread: new thread blocks in DllMain(DLL_THREAD_ATTACH)
     * waiting on tt_loader_lock with tt_nosuspend=1, tt_ns_blocked=1 and no PE frame (VIEW_MASKED). */
    ULONG_PTR cookie = 0;
    CHECK(g_ldr_lock(0, NULL, &cookie) == 0, "acquire loader lock");
    HANDLE th = CreateThread(NULL, 0, sdu3_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread sdu3");
    if (!th) { g_ldr_unlock(0, cookie); return; }
    Sleep(40); /* worker is now blocked waiting on tt_loader_lock */

    CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread 1");
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext");
#ifdef _WIN64
    ctx.Rip = (DWORD64)(uintptr_t)&sdu3_escape;
    ctx.Rsp = (DWORD64)(((uintptr_t)(esc_stack + sizeof esc_stack) & ~(uintptr_t)15) - 8);
#else
    ctx.Eip = (DWORD)(uintptr_t)&sdu3_escape;
    ctx.Esp = (DWORD)(((uintptr_t)(esc_stack + sizeof esc_stack) & ~(uintptr_t)15) - 4);
#endif
    CHECK(SetThreadContext(th, &ctx), "SetThreadContext to sdu3_escape");
    CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread 1");
    g_ldr_unlock(0, cookie);

    /* Wait until worker is actively running sdu3_escape */
    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(&g_sdu3_ticks, 0, 0) < 100 && GetTickCount() - t0 < 2000) Sleep(1);
    CHECK(InterlockedCompareExchange(&g_sdu3_ticks, 0, 0) >= 100, "sdu3_escape running");

    /* Now SuspendThread MUST actually stop the worker! (SDU-3: stuck tt_nosuspend=1/tt_ns_blocked=1 lets it keep running) */
    CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread 2");
    LONG a = InterlockedCompareExchange(&g_sdu3_ticks, 0, 0);
    Sleep(40);
    LONG b = InterlockedCompareExchange(&g_sdu3_ticks, 0, 0);
    CHECK(a == b, "SDU-3: worker kept running while suspended (ticks %ld -> %ld)", a, b);

    InterlockedExchange(&g_sdu3_stop, 1);
    ResumeThread(th);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "sdu3 worker exit");
    CloseHandle(th);
}

/* ================================================================== 6. SAV-4 */
#ifdef _WIN64
static volatile LONG g_sav4_ran, g_sav4_stop;
static void WINAPI sav4_apc(ULONG_PTR arg) { (void)arg; InterlockedIncrement(&g_sav4_ran); }
static DWORD WINAPI sav4_worker(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_sav4_stop, 0, 0)) Sleep(1);
    return 0;
}
static void test_sav4(void)
{
    BOOL (WINAPI *apc2)(PAPCFUNC, HANDLE, ULONG_PTR, DWORD) =
        (BOOL (WINAPI *)(PAPCFUNC, HANDLE, ULONG_PTR, DWORD))(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "QueueUserAPC2");
    CHECK(apc2 != NULL, "QueueUserAPC2");
    if (!apc2) return;
    g_sav4_ran = 0; g_sav4_stop = 0;
    HANDLE th = CreateThread(NULL, 0, sav4_worker, NULL, 0, NULL);
    Sleep(15);
    CHECK(SuspendThread(th) != (DWORD)-1, "SAV-4 SuspendThread");
    const int N = 2000;
    int queued = 0;
    for (int i = 0; i < N; i++) {
        if (apc2(sav4_apc, th, (ULONG_PTR)i, 1 /* QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC */)) queued++;
    }
    CHECK(queued == N, "SAV-4 queued %d/%d", queued, N);
    /* A second SuspendThread/ResumeThread pair must still succeed cleanly */
    CHECK(SuspendThread(th) == 1, "SAV-4 nested SuspendThread");
    CHECK(ResumeThread(th) == 2, "SAV-4 nested ResumeThread");
    CHECK(ResumeThread(th) == 1, "SAV-4 ResumeThread");
    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(&g_sav4_ran, 0, 0) < N && GetTickCount() - t0 < 3000) Sleep(5);
    CHECK(InterlockedCompareExchange(&g_sav4_ran, 0, 0) == N, "SAV-4 ran %ld/%d", g_sav4_ran, N);
    InterlockedExchange(&g_sav4_stop, 1);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SAV-4 worker exit");
    CloseHandle(th);
}
#else
static void test_sav4(void) {}
#endif

/* ================================================================== 7. LOCK-18 */
typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO_;

static HANDLE g_l18_pipe;
static volatile LONG g_l18_entered;

static DWORD WINAPI l18_cancel_thread(void *arg)
{
    (void)arg;
    InterlockedExchange(&g_l18_entered, 1);
    CancelIoEx(g_l18_pipe, NULL);
    return 0;
}

static int run_lock18_child(void)
{
    NTSTATUS (WINAPI *pNtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *) =
        (NTSTATUS (WINAPI *)(HANDLE, ULONG, void *, ULONG, ULONG *))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    if (!pNtQueryObject) return 2;

    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_lock18_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    if (srv == INVALID_HANDLE_VALUE) return 3;

    OBJ_BASIC_INFO_ b0;
    memset(&b0, 0, sizeof b0);
    if (pNtQueryObject(srv, 0, &b0, sizeof b0, NULL) != 0) { CloseHandle(srv); return 5; }

    /* Run 4 iterations of terminating a thread blocked in CancelIoEx::cancel_wait on ConnectNamedPipe
     * (iocp worker pauses 120ms at tt_test_io_pause(0) before posting completion). */
    for (int i = 0; i < 4; i++) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL cn = ConnectNamedPipe(srv, &ov);
        if (cn || GetLastError() != ERROR_IO_PENDING) { CloseHandle(ov.hEvent); CloseHandle(srv); return 6; }

        g_l18_pipe = srv;
        InterlockedExchange(&g_l18_entered, 0);
        HANDLE ct = CreateThread(NULL, 0, l18_cancel_thread, NULL, 0, NULL);
        while (!InterlockedCompareExchange(&g_l18_entered, 0, 0)) Sleep(1);
        Sleep(25); /* ct is blocked inside CancelIoEx::cancel_wait holding tt::Ref o */
        TerminateThread(ct, 1);
        WaitForSingleObject(ct, 3000);
        CloseHandle(ct);
        /* Wait for the paused worker completion to finish and release its own ref */
        WaitForSingleObject(ov.hEvent, 3000);
        CloseHandle(ov.hEvent);
    }
    Sleep(50);
    OBJ_BASIC_INFO_ b1;
    memset(&b1, 0, sizeof b1);
    pNtQueryObject(srv, 0, &b1, sizeof b1, NULL);
    CloseHandle(srv);
    if (b1.PointerCount != b0.PointerCount) {
        printf("FAIL [lock18_child]: PointerCount leaked %lu -> %lu (+%ld leaked tt::Ref)\n",
               (unsigned long)b0.PointerCount, (unsigned long)b1.PointerCount,
               (long)(b1.PointerCount - b0.PointerCount));
        return 10;
    }
    return 0;
}

static void test_lock18(const char *exe_path)
{
    SetEnvironmentVariableA("TITANIA_TEST_IO_PAUSE", "120,0,0,0,0,0,0,120,0,0,0,120");
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" lock18_child", exe_path);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn lock18_child");
    SetEnvironmentVariableA("TITANIA_TEST_IO_PAUSE", NULL);
    if (!pi.hProcess) return;
    CHECK(WaitForSingleObject(pi.hProcess, 4500) == WAIT_OBJECT_0, "lock18_child finished");
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "LOCK-18: lock18_child exit=%lu (expected 0)", (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ================================================================== 8. LIFE-3 */
typedef DWORD (WINAPI *pfn_NotifyAddrChange)(HANDLE *, LPOVERLAPPED);
typedef DWORD (WINAPI *pfn_NotifyRouteChange)(HANDLE *, LPOVERLAPPED);
typedef BOOL  (WINAPI *pfn_CancelIPChangeNotify)(LPOVERLAPPED);

typedef struct {
    pfn_NotifyAddrChange notify_addr;
    pfn_NotifyRouteChange notify_route;
    OVERLAPPED *ov_addr;
    OVERLAPPED *ov_route;
    DWORD r_addr, r_route;
} life3_args;

static DWORD WINAPI life3_worker(void *arg)
{
    life3_args *a = (life3_args *)arg;
    HANDLE h1 = NULL, h2 = NULL;
    a->r_addr = a->notify_addr(&h1, a->ov_addr);
    a->r_route = a->notify_route(&h2, a->ov_route);
    return 0; /* exit immediately without cancelling! */
}

static void test_life3(void)
{
    HMODULE ip = LoadLibraryA("iphlpapi.dll");
    CHECK(ip != NULL, "LoadLibrary iphlpapi");
    if (!ip) return;
    pfn_NotifyAddrChange pAddr = (pfn_NotifyAddrChange)(void *)GetProcAddress(ip, "NotifyAddrChange");
    pfn_NotifyRouteChange pRoute = (pfn_NotifyRouteChange)(void *)GetProcAddress(ip, "NotifyRouteChange");
    pfn_CancelIPChangeNotify pCancel = (pfn_CancelIPChangeNotify)(void *)GetProcAddress(ip, "CancelIPChangeNotify");
    CHECK(pAddr && pRoute && pCancel, "iphlpapi exports");
    if (!pAddr || !pRoute || !pCancel) return;

    OVERLAPPED *ovs = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ovs != NULL, "VirtualAlloc");
    if (!ovs) return;
    memset(ovs, 0, 2 * sizeof(OVERLAPPED));
    ovs[0].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ovs[1].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);

    life3_args a = { pAddr, pRoute, &ovs[0], &ovs[1], 0, 0 };
    HANDLE th = CreateThread(NULL, 0, life3_worker, &a, 0, NULL);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "life3_worker exit");
    CloseHandle(th);

    CHECK(a.r_addr == ERROR_IO_PENDING, "NotifyAddrChange=%lu", (unsigned long)a.r_addr);
    CHECK(a.r_route == ERROR_IO_PENDING, "NotifyRouteChange=%lu", (unsigned long)a.r_route);
    CHECK((DWORD)ovs[0].Internal == 0xC0000120u, "LIFE-3: addr ov.Internal=%#lx (want STATUS_CANCELLED)", (unsigned long)ovs[0].Internal);
    CHECK((DWORD)ovs[1].Internal == 0xC0000120u, "LIFE-3: route ov.Internal=%#lx (want STATUS_CANCELLED)", (unsigned long)ovs[1].Internal);
    CHECK(WaitForSingleObject(ovs[0].hEvent, 0) == WAIT_OBJECT_0, "LIFE-3: addr event signaled on thread exit");
    CHECK(WaitForSingleObject(ovs[1].hEvent, 0) == WAIT_OBJECT_0, "LIFE-3: route event signaled on thread exit");
    CHECK(!pCancel(&ovs[0]), "LIFE-3: CancelIPChangeNotify(addr) must be FALSE after thread exit");
    CHECK(!pCancel(&ovs[1]), "LIFE-3: CancelIPChangeNotify(route) must be FALSE after thread exit");

    CloseHandle(ovs[0].hEvent);
    CloseHandle(ovs[1].hEvent);
    VirtualFree(ovs, 0, MEM_RELEASE);

    /* Concurrent CancelIPChangeNotify vs exiting-thread race (review finding 2):
     * once CancelIPChangeNotify returns FALSE or TRUE and the thread has exited, no stale write may hit freed OVERLAPPED. */
    for (int iter = 0; iter < 32; iter++) {
        OVERLAPPED *page = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!page) { CHECK(0, "VirtualAlloc race"); break; }
        memset(page, 0, 2 * sizeof(OVERLAPPED));
        page[0].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        page[1].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        /* Keep a sibling request active so CancelIPChangeNotify exercises ip_completing alongside tt_iphlp_thread_gone */
        HANDLE h_sib = NULL;
        OVERLAPPED ov_sib;
        memset(&ov_sib, 0, sizeof ov_sib);
        ov_sib.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        pAddr(&h_sib, &ov_sib);
        life3_args ra = { pAddr, pRoute, &page[0], &page[1], 0, 0 };
        HANDLE rt = CreateThread(NULL, 0, life3_worker, &ra, 0, NULL);
        pCancel(&ov_sib);
        pCancel(&page[0]);
        pCancel(&page[1]);
        CHECK(WaitForSingleObject(rt, 3000) == WAIT_OBJECT_0, "life3 race worker exit %d", iter);
        CloseHandle(rt);
        CHECK((DWORD)page[0].Internal == 0xC0000120u && (DWORD)page[1].Internal == 0xC0000120u,
              "LIFE-3 race %d: Internal=%#lx/%#lx", iter, (unsigned long)page[0].Internal, (unsigned long)page[1].Internal);
        CloseHandle(page[0].hEvent);
        CloseHandle(page[1].hEvent);
        CloseHandle(ov_sib.hEvent);
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

/* ================================================================== 9. CONF-14 */
typedef struct { ULONG Size; USHORT VendorID, ProductID, VersionNumber; } HIDD_ATTR_;

static void test_conf14(void)
{
    HMODULE hid = LoadLibraryA("hid.dll");
    CHECK(hid != NULL, "LoadLibrary hid.dll");
    if (!hid) return;
    BOOLEAN (WINAPI *pGetAttr)(HANDLE, HIDD_ATTR_ *) = (void *)GetProcAddress(hid, "HidD_GetAttributes");
    BOOLEAN (WINAPI *pGetPP)(HANDLE, void **) = (void *)GetProcAddress(hid, "HidD_GetPreparsedData");
    BOOLEAN (WINAPI *pFreePP)(void *) = (void *)GetProcAddress(hid, "HidD_FreePreparsedData");
    BOOLEAN (WINAPI *pGetNumBuf)(HANDLE, ULONG *) = (void *)GetProcAddress(hid, "HidD_GetNumInputBuffers");
    BOOLEAN (WINAPI *pGetProd)(HANDLE, void *, ULONG) = (void *)GetProcAddress(hid, "HidD_GetProductString");
    CHECK(pGetAttr && pGetPP && pFreePP && pGetNumBuf && pGetProd, "hid exports");

    UINT n = 0;
    CHECK(GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST)) == 0 && n >= 2, "GetRawInputDeviceList count=%u", n);
    RAWINPUTDEVICELIST list[32];
    if (n > 32) n = 32;
    UINT got = GetRawInputDeviceList(list, &n, sizeof(RAWINPUTDEVICELIST));
    CHECK(got != (UINT)-1 && got >= 2, "GetRawInputDeviceList got=%u", got);

    int checked_mouse = 0, checked_kbd = 0;
    for (UINT i = 0; i < got; i++) {
        if (list[i].dwType != RIM_TYPEMOUSE && list[i].dwType != RIM_TYPEKEYBOARD) continue;
        WCHAR name[256];
        UINT sz = 256;
        UINT r = GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICENAME, name, &sz);
        CHECK(r != (UINT)-1 && name[0] != 0, "RIDI_DEVICENAME type=%lu", (unsigned long)list[i].dwType);
        if (r == (UINT)-1) continue;

        /* Win11 26100 RUN21 EJ 6: access 0, 0x80, 0x40000000 succeed; 0x80000000 & 0xC0000000 fail with ERROR_ACCESS_DENIED (5) */
        const DWORD ok_acc[3] = { 0, FILE_READ_ATTRIBUTES, GENERIC_WRITE };
        for (int k = 0; k < 3; k++) {
            HANDLE h = CreateFileW(name, ok_acc[k], FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "CONF-14: open type=%lu access=%#lx failed err=%lu",
                  (unsigned long)list[i].dwType, (unsigned long)ok_acc[k], (unsigned long)GetLastError());
            if (h != INVALID_HANDLE_VALUE) {
                if (k == 0) {
                    char buf[64];
                    DWORD nr = 0;
                    CHECK(!ReadFile(h, buf, sizeof buf, &nr, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
                          "CONF-14: ReadFile err=%lu (want 5)", (unsigned long)GetLastError());
                    HIDD_ATTR_ a = { sizeof a, 0, 0, 0 };
                    CHECK(pGetAttr(h, &a) && a.Size == sizeof a && a.VendorID != 0,
                          "CONF-14: HidD_GetAttributes ok=%d vid=%#x", pGetAttr(h, &a), a.VendorID);
                    void *pp = NULL;
                    CHECK(pGetPP(h, &pp) && pp != NULL, "CONF-14: HidD_GetPreparsedData");
                    if (pp) CHECK(pFreePP(pp), "CONF-14: HidD_FreePreparsedData");
                    ULONG nb = 0;
                    CHECK(pGetNumBuf(h, &nb) && nb >= 2, "CONF-14: HidD_GetNumInputBuffers nb=%lu", (unsigned long)nb);
                    WCHAR ps[128];
                    if (!pGetProd(h, ps, sizeof ps)) {
                        DWORD e = GetLastError();
                        CHECK(e == ERROR_NOT_SUPPORTED || e == ERROR_INVALID_PARAMETER,
                              "CONF-14: HidD_GetProductString err=%lu", (unsigned long)e);
                    }
                }
                CloseHandle(h);
            }
        }
        const DWORD deny_acc[2] = { GENERIC_READ, GENERIC_READ | GENERIC_WRITE };
        for (int k = 0; k < 2; k++) {
            SetLastError(0);
            HANDLE h = CreateFileW(name, deny_acc[k], FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "CONF-14: open type=%lu access=%#lx got=%p err=%lu (want 5)",
                  (unsigned long)list[i].dwType, (unsigned long)deny_acc[k], h, (unsigned long)GetLastError());
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        if (list[i].dwType == RIM_TYPEMOUSE) checked_mouse++;
        else checked_kbd++;
    }
    CHECK(checked_mouse >= 1 && checked_kbd >= 1, "CONF-14: checked mouse=%d kbd=%d", checked_mouse, checked_kbd);
}

/* ================================================================== 10. PCR3-5 */
static int run_pcr3_5_child(void)
{
    _cputs("hello");
    _putch('w');
    _putch('o');
    _cputws(L"rld");
    DWORD wr = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "last", 4, &wr, NULL);
    return 0;
}

static void test_pcr3_5(const char *exe_path)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_pcr3_5_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW message");
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client");
    if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE) return;

    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" pcr3_5_child", exe_path);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = cli;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, DETACHED_PROCESS, NULL, NULL, &si, &pi), "spawn pcr3_5_child");
    CloseHandle(cli);
    if (!pi.hProcess) { CloseHandle(srv); return; }

    CHECK(WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0, "pcr3_5_child exit");
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    DWORD avail = 0;
    BOOL pk = PeekNamedPipe(srv, NULL, 0, NULL, &avail, NULL);
    CHECK(pk && avail > 0, "PCR3-5: PeekNamedPipe ok=%d avail=%lu err=%lu", pk, (unsigned long)avail, (unsigned long)GetLastError());

    char total[128];
    size_t len = 0;
    for (;;) {
        char tmp[64];
        DWORD got = 0;
        BOOL ok = ReadFile(srv, tmp, sizeof tmp, &got, NULL);
        if (!ok) {
            DWORD e = GetLastError();
            if (e == ERROR_BROKEN_PIPE) break;
            if (e != ERROR_MORE_DATA) {
                CHECK(0, "PCR3-5: ReadFile unexpected err=%lu", (unsigned long)e);
                break;
            }
        }
        if (len + got < sizeof total) {
            memcpy(total + len, tmp, got);
            len += got;
        }
    }
    total[len] = 0;
    CHECK(len == 14 && strcmp(total, "helloworldlast") == 0,
          "PCR3-5: received '%s' (%zu bytes, want 'helloworldlast')", total, len);
    CloseHandle(srv);
}

/* Regression test for review finding 1 (CONF-14 hid_list.open balance):
 * open & close a virtual RawInput mouse node, then open a real HID gamepad (fake_hid.py),
 * start an overlapped ReadFile on a short-lived thread, and verify tt_hid_thread_gone cancels it. */
typedef struct { HANDLE pad; OVERLAPPED *ov; char buf[64]; } hid_bal_args;
static DWORD WINAPI hid_bal_reader(void *arg)
{
    hid_bal_args *a = (hid_bal_args *)arg;
    DWORD nr = 0;
    ReadFile(a->pad, a->buf, sizeof a->buf, &nr, a->ov);
    return 0; /* exit with overlapped read pending */
}

static void test_hid_balance(void)
{
    HMODULE hid = LoadLibraryA("hid.dll");
    HMODULE setup = LoadLibraryA("setupapi.dll");
    CHECK(hid && setup, "load hid/setupapi");
    if (!hid || !setup) return;
    void (WINAPI *pGetHidGuid)(GUID *) = (void *)GetProcAddress(hid, "HidD_GetHidGuid");
    BOOLEAN (WINAPI *pGetAttr)(HANDLE, HIDD_ATTR_ *) = (void *)GetProcAddress(hid, "HidD_GetAttributes");
    typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } SP_IF_DATA_;
    typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } SP_IF_DETAIL_W_;
    HANDLE (WINAPI *pGetClassDevs)(const GUID *, const WCHAR *, HWND, DWORD) = (void *)GetProcAddress(setup, "SetupDiGetClassDevsW");
    BOOL (WINAPI *pEnumIf)(HANDLE, void *, const GUID *, DWORD, SP_IF_DATA_ *) = (void *)GetProcAddress(setup, "SetupDiEnumDeviceInterfaces");
    BOOL (WINAPI *pGetDetail)(HANDLE, SP_IF_DATA_ *, SP_IF_DETAIL_W_ *, DWORD, DWORD *, void *) = (void *)GetProcAddress(setup, "SetupDiGetDeviceInterfaceDetailW");
    BOOL (WINAPI *pDestroy)(HANDLE) = (void *)GetProcAddress(setup, "SetupDiDestroyDeviceInfoList");
    CHECK(pGetHidGuid && pGetAttr && pGetClassDevs && pEnumIf && pGetDetail && pDestroy, "setupapi/hid exports");
    if (!pGetHidGuid || !pGetAttr || !pGetClassDevs || !pEnumIf || !pGetDetail || !pDestroy) return;

    /* Step 1: open & close the virtual RawInput mouse handle once (previously underflowed hid_list.open to -1!) */
    UINT n = 0;
    CHECK(GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST)) == 0 && n >= 2, "RawInput list");
    RAWINPUTDEVICELIST list[32];
    if (n > 32) n = 32;
    UINT got = GetRawInputDeviceList(list, &n, sizeof(RAWINPUTDEVICELIST));
    int opened_mouse = 0;
    for (UINT i = 0; i < got; i++) {
        if (list[i].dwType != RIM_TYPEMOUSE) continue;
        WCHAR name[256]; UINT sz = 256;
        if (GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICENAME, name, &sz) != (UINT)-1) {
            HANDLE mh = CreateFileW(name, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(mh != INVALID_HANDLE_VALUE, "open virtual mouse err=%lu", (unsigned long)GetLastError());
            if (mh != INVALID_HANDLE_VALUE) { CloseHandle(mh); opened_mouse = 1; }
        }
        break;
    }
    CHECK(opened_mouse, "opened & closed virtual mouse");

    /* Step 2: open the real fake_hid.py gamepad (VID 054C) with GENERIC_READ | FILE_FLAG_OVERLAPPED.
     * If hid_list.open underflowed to -1 in Step 1, opening this real pad brought it back to 0! */
    GUID hg;
    pGetHidGuid(&hg);
    HANDLE set = pGetClassDevs(&hg, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
    HANDLE pad = INVALID_HANDLE_VALUE;
    if (set != INVALID_HANDLE_VALUE) {
        for (DWORD i = 0; i < 16; i++) {
            SP_IF_DATA_ ifd; memset(&ifd, 0, sizeof ifd); ifd.cbSize = sizeof ifd;
            if (!pEnumIf(set, NULL, &hg, i, &ifd)) break;
            SP_IF_DETAIL_W_ det; memset(&det, 0, sizeof det);
            det.cbSize = sizeof(DWORD) + sizeof(WCHAR);
#ifdef _WIN64
            det.cbSize = 8;
#else
            det.cbSize = 6;
#endif
            if (!pGetDetail(set, &ifd, &det, sizeof det, NULL, NULL)) continue;
            HANDLE h = CreateFileW(det.DevicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            if (h == INVALID_HANDLE_VALUE) continue;
            HIDD_ATTR_ a = { sizeof a, 0, 0, 0 };
            if (pGetAttr(h, &a) && a.VendorID == 0x054C) { pad = h; break; }
            CloseHandle(h);
        }
        pDestroy(set);
    }
    CHECK(pad != INVALID_HANDLE_VALUE, "opened fake_hid.py gamepad 054C");
    if (pad == INVALID_HANDLE_VALUE) return;

    /* Step 3: thread starts overlapped ReadFile on pad and exits -> tt_hid_thread_gone MUST cancel it! */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    hid_bal_args a;
    memset(&a, 0, sizeof a);
    a.pad = pad; a.ov = &ov;
    HANDLE th = CreateThread(NULL, 0, hid_bal_reader, &a, 0, NULL);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "hid_bal_reader exit");
    CloseHandle(th);
    CHECK((DWORD)ov.Internal == 0xC0000120u,
          "CONF-14 hid_list.open balance: pad ReadFile Internal=%#lx (want STATUS_CANCELLED, 0x103 means hid_list.open underflowed!)",
          (unsigned long)ov.Internal);
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0, "pad ReadFile event signaled on thread exit");
    CancelIoEx(pad, NULL);
    CloseHandle(ov.hEvent);
    CloseHandle(pad);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 2 && !strcmp(argv[1], "ws27_child") && argc >= 4) return run_ws27_child(argv[2], argv[3]);
    if (argc >= 2 && !strcmp(argv[1], "lock18_child")) return run_lock18_child();
    if (argc >= 2 && !strcmp(argv[1], "pcr3_5_child")) return run_pcr3_5_child();

    const char *mode = argc >= 2 ? argv[1] : "all";
    if (!strcmp(mode, "all") || !strcmp(mode, "vblank_sync")) {
        test_time11();
        test_ws27_wt2b(argv[0]);
        test_nta7();
    }
    if (!strcmp(mode, "all") || !strcmp(mode, "suspend_io")) {
        test_sdu3();
        test_sav4();
        test_lock18(argv[0]);
        test_life3();
        test_conf14();
        test_pcr3_5(argv[0]);
    }
    if (!strcmp(mode, "hid_balance")) {
        test_hid_balance();
    }
    if (fails) {
        printf("TEST_GAMING_SYNC_P3_1440 %s: %d failed\n", mode, fails);
        return 1;
    }
    printf("TEST_GAMING_SYNC_P3_1440 OK\n");
    return 0;
}
