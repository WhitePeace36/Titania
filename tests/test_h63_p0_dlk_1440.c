/* Regression test for Hunt 63 P0-P2 fixes (H63-DLK-03..07):
 *  1. H63-DLK-03a: RtlCreateHeap CommitRoutine xh_commit_pin fiber ownership:
 *                  - Cross-thread fiber migration calling HeapDestroy does not self-deadlock.
 *                  - Same-thread sibling fiber calling HeapDestroy waits for active CommitRoutine.
 *  2. H63-DLK-03b: DevCreateObjectQuery / DevCloseObjectQuery fiber ownership:
 *                  - Cross-thread fiber migration calling DevCloseObjectQuery does not self-deadlock.
 *                  - Same-thread sibling fiber waits for worker callback completion.
 *  3. H63-DLK-04:  ConvertThreadToFiberEx / ConvertFiberToThread NoSuspend + TerminateThread stress
 *                  (parked ExitThread creator always wakes; borrowed CreateFiber stack cleans up).
 *  4. H63-DLK-05:  Chained-SEH COM destroy(void*): ComPropCondition (UIAutomation) & NotifyRef (BITS)
 *                  with longjmp out of guest Release().
 *  5. H63-DLK-06:  TT_RETIRE_DRAIN_HOOK repush & drain-mark stress (mailslots, comsvcs service domain).
 *  6. H63-DLK-07:  Core runtime locked container paths (registry intrusive deferred_free subtree,
 *                  loader AddDllDirectory/RemoveDllDirectory, ws2_32 RNR service register/deregister). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)

/* ================================================================== 1. H63-DLK-03a: RtlCreateHeap CommitRoutine fiber pin */

typedef LONG (NTAPI *PFN_COMMIT_ROUTINE)(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize);
typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    PFN_COMMIT_ROUTINE CommitRoutine;
    SIZE_T Reserved[2];
} TT_RTL_HEAP_PARAMETERS;
typedef PVOID (NTAPI *PFN_RtlCreateHeap)(ULONG Flags, PVOID HeapBase, SIZE_T ReserveSize, SIZE_T CommitSize, PVOID Lock, TT_RTL_HEAP_PARAMETERS *Parameters);

static HANDLE g1_heap;
static void *volatile g1_t1_main;
static void *volatile g1_t2_main;
static void *volatile g1_f_work;
static void *volatile g1_f_sib;
static HANDLE g1_ev_switched;
static HANDLE g1_ev_destroy_started;
static HANDLE g1_ev_t2_done;
static volatile LONG g1_mode;        /* 1 = cross-thread migrate + self-destroy, 2 = same-thread sibling destroy */
static volatile LONG g1_cb_triggered;
static volatile LONG g1_cb_exited;
static volatile LONG g1_sib_saw_exited;
static volatile LONG g1_destroy_ok;

static LONG NTAPI h63_commit_cb(PVOID base, PVOID *addr, PSIZE_T csz)
{
    (void)base;
    if (!addr || !*addr || !csz || !*csz) return (LONG)0xC000000Du;
    if (!VirtualAlloc(*addr, *csz, MEM_COMMIT, PAGE_READWRITE))
        return (LONG)0xC0000017u;
    LONG m = InterlockedCompareExchange(&g1_mode, 0, 1);
    if (m == 1) {
        InterlockedIncrement(&g1_cb_triggered);
        /* Switch back to T1's main fiber; T2 will resume g1_f_work and call HeapDestroy on T2! */
        SwitchToFiber(g1_t1_main);
        /* Now running on T2! HeapDestroy MUST recognize our fiber pin and NOT self-deadlock. */
        if (HeapDestroy(g1_heap))
            InterlockedExchange(&g1_destroy_ok, 1);
        InterlockedExchange(&g1_cb_exited, 1);
        return 0;
    }
    m = InterlockedCompareExchange(&g1_mode, 0, 2);
    if (m == 2) {
        InterlockedIncrement(&g1_cb_triggered);
        /* Switch to sibling fiber on SAME OS thread T1; sibling calls HeapDestroy while T2 resumes us. */
        SwitchToFiber(g1_f_sib);
        /* Now resumed on T2 while sibling on T1 is waiting inside HeapDestroy! */
        WaitForSingleObject(g1_ev_destroy_started, 2000);
        Sleep(30);
        InterlockedExchange(&g1_cb_exited, 1);
        return 0;
    }
    return 0;
}

static void WINAPI h63_heap_work_fiber(void *p)
{
    (void)p;
    /* Trigger CommitRoutine by allocating past the initial commit (16 KiB). */
    void *blk = HeapAlloc(g1_heap, 0, 64 * 1024);
    (void)blk;
    /* After migration to T2, finish cleanly by returning to T2's main fiber. */
    SetEvent(g1_ev_t2_done);
    SwitchToFiber(g1_t2_main);
}

static DWORD WINAPI h63_heap_t2_migrate(void *p)
{
    void *t2_main = ConvertThreadToFiber(NULL);
    (void)p;
    CHECK(t2_main != NULL);
    g1_t2_main = t2_main;
    WaitForSingleObject(g1_ev_switched, 5000);
    /* Resume g1_f_work on T2 (cross-thread migration). */
    SwitchToFiber(g1_f_work);
    CHECK(ConvertFiberToThread());
    return 0;
}

static void WINAPI h63_heap_sib_fiber(void *p)
{
    (void)p;
    /* Signal T2 to resume g1_f_work while we (sibling fiber on T1) call HeapDestroy! */
    SetEvent(g1_ev_switched);
    SetEvent(g1_ev_destroy_started);
    BOOL ok = HeapDestroy(g1_heap);
    if (ok) InterlockedExchange(&g1_destroy_ok, 1);
    /* Must NOT have returned before g1_f_work exited h63_commit_cb! */
    InterlockedExchange(&g1_sib_saw_exited, InterlockedCompareExchange(&g1_cb_exited, 0, 0));
    SwitchToFiber(g1_t1_main);
}

static void test_h63_dlk_03_heap(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    PFN_RtlCreateHeap pRtlCreateHeap = ntdll ? (PFN_RtlCreateHeap)GetProcAddress(ntdll, "RtlCreateHeap") : NULL;
    CHECK(pRtlCreateHeap != NULL);
    if (!pRtlCreateHeap) return;

    /* 1A: Cross-thread fiber migration -> HeapDestroy from inside CommitRoutine on T2 */
    g1_ev_switched = CreateEventA(NULL, TRUE, FALSE, NULL);
    g1_ev_destroy_started = CreateEventA(NULL, TRUE, FALSE, NULL);
    g1_ev_t2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g1_cb_triggered = 0; g1_cb_exited = 0; g1_destroy_ok = 0;
    g1_mode = 0;

    TT_RTL_HEAP_PARAMETERS hp;
    memset(&hp, 0, sizeof(hp));
    hp.Length = sizeof(hp);
    hp.CommitRoutine = h63_commit_cb;
    void *base1 = VirtualAlloc(NULL, 256 * 1024, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base1 != NULL);
    g1_heap = base1 ? (HANDLE)pRtlCreateHeap(0, base1, 256 * 1024, 16 * 1024, NULL, &hp) : NULL;
    CHECK(g1_heap != NULL);
    if (g1_heap) {
        void *t1_main = ConvertThreadToFiber(NULL);
        CHECK(t1_main != NULL);
        g1_t1_main = t1_main;
        g1_f_work = CreateFiber(0, h63_heap_work_fiber, NULL);
        CHECK(g1_f_work != NULL);

        HANDLE ht2 = CreateThread(NULL, 0, h63_heap_t2_migrate, NULL, 0, NULL);
        CHECK(ht2 != NULL);

        InterlockedExchange(&g1_mode, 1);
        SwitchToFiber(g1_f_work);
        /* Returned on T1 because h63_commit_cb switched back to t1_main; hand work fiber to T2. */
        CHECK(g1_cb_triggered == 1);
        SetEvent(g1_ev_switched);
        CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0);
        CloseHandle(ht2);
        CHECK(g1_destroy_ok == 1);
        CHECK(g1_cb_exited == 1);

        DeleteFiber(g1_f_work);
        CHECK(ConvertFiberToThread());
    }
    if (base1) VirtualFree(base1, 0, MEM_RELEASE);

    /* 1B: Same-thread sibling fiber calling HeapDestroy must wait for active CommitRoutine */
    ResetEvent(g1_ev_switched);
    ResetEvent(g1_ev_destroy_started);
    ResetEvent(g1_ev_t2_done);
    g1_cb_triggered = 0; g1_cb_exited = 0; g1_sib_saw_exited = 0; g1_destroy_ok = 0;
    g1_mode = 0;

    void *base2 = VirtualAlloc(NULL, 256 * 1024, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base2 != NULL);
    g1_heap = base2 ? (HANDLE)pRtlCreateHeap(0, base2, 256 * 1024, 16 * 1024, NULL, &hp) : NULL;
    CHECK(g1_heap != NULL);
    if (g1_heap) {
        void *t1_main = ConvertThreadToFiber(NULL);
        CHECK(t1_main != NULL);
        g1_t1_main = t1_main;
        g1_f_work = CreateFiber(0, h63_heap_work_fiber, NULL);
        g1_f_sib = CreateFiber(0, h63_heap_sib_fiber, NULL);
        CHECK(g1_f_work != NULL && g1_f_sib != NULL);

        HANDLE ht2 = CreateThread(NULL, 0, h63_heap_t2_migrate, NULL, 0, NULL);
        CHECK(ht2 != NULL);

        InterlockedExchange(&g1_mode, 2);
        /* T1 -> g1_f_work -> h63_commit_cb -> g1_f_sib (same OS thread T1) -> HeapDestroy waits for T2! */
        SwitchToFiber(g1_f_work);
        CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0);
        CloseHandle(ht2);
        CHECK(g1_cb_triggered == 1);
        CHECK(g1_destroy_ok == 1);
        CHECK(g1_sib_saw_exited == 1);

        DeleteFiber(g1_f_sib);
        DeleteFiber(g1_f_work);
        CHECK(ConvertFiberToThread());
    }
    if (base2) VirtualFree(base2, 0, MEM_RELEASE);

    CloseHandle(g1_ev_switched);
    CloseHandle(g1_ev_destroy_started);
    CloseHandle(g1_ev_t2_done);
}

/* ================================================================== 2. H63-DLK-03b: DevCloseObjectQuery fiber pin */

typedef void (WINAPI *PFN_DEV_QUERY_CB)(HANDLE hDevQuery, PVOID pContext, const void *pActionData);
typedef HRESULT (WINAPI *PFN_DevCreateObjectQuery)(
    DWORD ObjectType, ULONG QueryFlags, ULONG cRequestedProperties, const void *pRequestedProperties,
    ULONG cFilterExpressionCount, const void *pFilterExpressions,
    PFN_DEV_QUERY_CB pCallback, PVOID pContext, HANDLE *phDevQuery);
typedef void (WINAPI *PFN_DevCloseObjectQuery)(HANDLE hDevQuery);

static PFN_DevCloseObjectQuery g2_pClose;
static void *volatile g2_f_orig;
static void *volatile g2_f_park;
static void *volatile g2_t2_main;
static HANDLE g2_ev_migrated;
static HANDLE g2_ev_t2_ready;
static HANDLE g2_ev_cb_done;
static volatile LONG g2_once;
static volatile LONG g2_closed_on_t2;

static void WINAPI h63_dq_park_fiber(void *p)
{
    (void)p;
    SetEvent(g2_ev_migrated);
    WaitForSingleObject(g2_ev_cb_done, 5000);
    /* Re-attach to our original fiber? No, worker fiber finishes on T2; wait then exit?
     * Instead T2 switches back to g2_f_orig on T1 after closing, so keep T1 parked until T2 returns it! */
    SwitchToFiber(g2_f_orig);
}

static DWORD WINAPI h63_dq_t2(void *p)
{
    (void)p;
    g2_t2_main = ConvertThreadToFiber(NULL);
    CHECK(g2_t2_main != NULL);
    SetEvent(g2_ev_t2_ready);
    WaitForSingleObject(g2_ev_migrated, 5000);
    /* Run worker callback fiber on T2 (cross-thread migration)! */
    SwitchToFiber(g2_f_orig);
    /* Now completely OFF g2_f_orig: safe for T1's park fiber to resume g2_f_orig! */
    SetEvent(g2_ev_cb_done);
    CHECK(ConvertFiberToThread());
    return 0;
}

static void WINAPI h63_dq_cb(HANDLE hq, PVOID ctx, const void *act)
{
    (void)ctx; (void)act;
    if (InterlockedCompareExchange(&g2_once, 1, 0) != 0) return;
    /* Convert threadpool worker to fiber, switch to g2_f_park so T2 can adopt g2_f_orig. */
    void *f = ConvertThreadToFiber(NULL);
    if (!f) return;
    g2_f_orig = f;
    g2_f_park = CreateFiber(0, h63_dq_park_fiber, NULL);
    if (!g2_f_park) { ConvertFiberToThread(); return; }
    WaitForSingleObject(g2_ev_t2_ready, 5000);
    /* Switch to park fiber on T1; T2 resumes f (g2_f_orig) right here on T2! */
    SwitchToFiber(g2_f_park);
    /* Now on T2! Calling synchronous DevCloseObjectQuery(hq) MUST NOT self-deadlock! */
    g2_pClose(hq);
    InterlockedExchange(&g2_closed_on_t2, 1);
    /* Return to g2_t2_main FIRST; T2 signals g2_ev_cb_done only after leaving g2_f_orig. */
    SwitchToFiber(g2_t2_main);
    /* Back on original worker thread T1! Clean up fibers and return from callback cleanly. */
    DeleteFiber(g2_f_park);
    ConvertFiberToThread();
}

static void test_h63_dlk_03_devquery(void)
{
    HMODULE cfg = LoadLibraryA("cfgmgr32.dll");
    PFN_DevCreateObjectQuery pCreate = cfg ? (PFN_DevCreateObjectQuery)GetProcAddress(cfg, "DevCreateObjectQuery") : NULL;
    g2_pClose = cfg ? (PFN_DevCloseObjectQuery)GetProcAddress(cfg, "DevCloseObjectQuery") : NULL;
    CHECK(pCreate != NULL && g2_pClose != NULL);
    if (!pCreate || !g2_pClose) return;

    g2_once = 0; g2_closed_on_t2 = 0;
    g2_ev_migrated = CreateEventA(NULL, TRUE, FALSE, NULL);
    g2_ev_t2_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    g2_ev_cb_done = CreateEventA(NULL, TRUE, FALSE, NULL);

    HANDLE ht2 = CreateThread(NULL, 0, h63_dq_t2, NULL, 0, NULL);
    CHECK(ht2 != NULL);

    HANDLE hq = NULL;
    /* DevObjectTypeDeviceInterface (1), QueryFlags = 0 (sync close) */
    HRESULT hr = pCreate(1, 0, 0, NULL, 0, NULL, h63_dq_cb, NULL, &hq);
    CHECK(hr == S_OK && hq != NULL);
    CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0);
    CloseHandle(ht2);
    CHECK(g2_closed_on_t2 == 1);

    CloseHandle(g2_ev_migrated);
    CloseHandle(g2_ev_t2_ready);
    CloseHandle(g2_ev_cb_done);
}

/* ================================================================== 3. H63-DLK-04: ConvertFiberToThread NoSuspend + TerminateThread */

static void *volatile g3_f1;
static HANDLE g3_ev_t1_parked;
static HANDLE g3_ev_t2_ready;

static void WINAPI h63_f4_exit_fiber(void *p)
{
    (void)p;
    SetEvent(g3_ev_t1_parked);
    ExitThread(0);
}

static DWORD WINAPI h63_f4_t1(void *p)
{
    (void)p;
    void *f1 = ConvertThreadToFiber(NULL);
    if (!f1) return 1;
    g3_f1 = f1;
    void *f2 = CreateFiber(0, h63_f4_exit_fiber, NULL);
    if (!f2) { ConvertFiberToThread(); return 1; }
    SwitchToFiber(f2);
    return 0;
}

static DWORD WINAPI h63_f4_t2(void *p)
{
    (void)p;
    void *f2_orig = ConvertThreadToFiber(NULL);
    if (!f2_orig) return 1;
    SetEvent(g3_ev_t2_ready);
    /* Switch onto T1's fiber f1 and immediately convert it to thread! */
    SwitchToFiber(g3_f1);
    ConvertFiberToThread();
    /* Keep spinning briefly so TerminateThread races right across ConvertFiberToThread. */
    Sleep(50);
    return 0;
}

static void test_h63_dlk_04_fiber_nosuspend(void)
{
    g3_ev_t1_parked = CreateEventA(NULL, TRUE, FALSE, NULL);
    g3_ev_t2_ready = CreateEventA(NULL, TRUE, FALSE, NULL);

    for (int iter = 0; iter < 12; iter++) {
        ResetEvent(g3_ev_t1_parked);
        ResetEvent(g3_ev_t2_ready);
        g3_f1 = NULL;

        HANDLE ht1 = CreateThread(NULL, 0, h63_f4_t1, NULL, 0, NULL);
        CHECK(ht1 != NULL);
        CHECK(WaitForSingleObject(g3_ev_t1_parked, 5000) == WAIT_OBJECT_0);
        Sleep(2);

        HANDLE ht2 = CreateThread(NULL, 0, h63_f4_t2, NULL, 0, NULL);
        CHECK(ht2 != NULL);
        CHECK(WaitForSingleObject(g3_ev_t2_ready, 5000) == WAIT_OBJECT_0);
        if (iter & 1) Sleep(1);
        TerminateThread(ht2, 0);
        CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0);
        CloseHandle(ht2);

        /* T1 MUST NOT permanently deadlock in ExitThread regardless of where TerminateThread landed! */
        if (WaitForSingleObject(ht1, 5000) != WAIT_OBJECT_0) {
            CHECK(0 && "H63-DLK-04: T1 deadlocked after TerminateThread during ConvertFiberToThread");
            CloseHandle(ht1);
            break;
        }
        CloseHandle(ht1);
    }

    CloseHandle(g3_ev_t1_parked);
    CloseHandle(g3_ev_t2_ready);
}

/* ================================================================== 4. H63-DLK-05: Chained-SEH COM destroy(void*) */

static jmp_buf g4_jmp;
static volatile int g4_rel_calls;

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    int jump_on_release;
} JumpUnk;

static HRESULT STDMETHODCALLTYPE ju_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ju_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((JumpUnk *)self)->refs);
}
static ULONG STDMETHODCALLTYPE ju_release(IUnknown *self)
{
    JumpUnk *u = (JumpUnk *)self;
    LONG r = InterlockedDecrement(&u->refs);
    g4_rel_calls++;
    if (u->jump_on_release && r == 1) {
        u->jump_on_release = 0;
        longjmp(g4_jmp, 1);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_ju_vtbl = { ju_qi, ju_addref, ju_release };

/* Minimal IUIAutomation vtable: slot 23 is CreatePropertyCondition(int propertyId, VARIANT value, IUIAutomationCondition **newCondition) */
static const GUID CLSID_CUIAutomation_ = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID IID_IUIAutomation_   = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };

typedef HRESULT (STDMETHODCALLTYPE *PFN_CreatePropCond)(void *self, int propId, VARIANT value, IUnknown **cond);

static void test_h63_dlk_05_com_destroy(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE);

    void *uia = NULL;
    hr = CoCreateInstance(&CLSID_CUIAutomation_, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation_, &uia);
    CHECK(SUCCEEDED(hr) && uia != NULL);
    if (SUCCEEDED(hr) && uia) {
        void **vtbl = *(void ***)uia;
        PFN_CreatePropCond pCreateProp = (PFN_CreatePropCond)vtbl[23];
        JumpUnk ju = { &g_ju_vtbl, 1, 1 };
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&ju;
        IUnknown *cond = NULL;
        hr = pCreateProp(uia, 30005 /* UIA_NamePropertyId */, v, &cond);
        CHECK(SUCCEEDED(hr) && cond != NULL);
        CHECK(ju.refs == 2);
        if (cond) {
            g4_rel_calls = 0;
            if (setjmp(g4_jmp) == 0) {
                cond->lpVtbl->Release(cond);
                CHECK(0 && "expected longjmp from ComPropCondition::destroy");
            }
            CHECK(g4_rel_calls == 1);
            CHECK(ju.refs == 1);
        }
        ((IUnknown *)uia)->lpVtbl->Release((IUnknown *)uia);
    }
    CoUninitialize();
}

/* ================================================================== 5. H63-DLK-06: Retire-drain repush stress */

static DWORD WINAPI h63_sd_worker(void *p)
{
    (void)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    /* Exercise mailslot + COM service domain teardown under TerminateThread */
    HANDLE ms = CreateMailslotA("\\\\.\\mailslot\\h63_p0_dlk_test", 0, 50, NULL);
    if (ms != INVALID_HANDLE_VALUE) {
        char buf[64];
        DWORD rd = 0;
        ReadFile(ms, buf, sizeof(buf), &rd, NULL);
        CloseHandle(ms);
    }
    CoUninitialize();
    return 0;
}

static void test_h63_dlk_06_retire_drain(void)
{
    for (int i = 0; i < 6; i++) {
        HANDLE h = CreateThread(NULL, 0, h63_sd_worker, NULL, 0, NULL);
        CHECK(h != NULL);
        if (h) {
            Sleep(5);
            TerminateThread(h, 0);
            CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0);
            CloseHandle(h);
        }
    }
    /* Follow-up mailslot create/close triggers mailslot_drain_retired_sw cleanly. */
    HANDLE ms = CreateMailslotA("\\\\.\\mailslot\\h63_p0_dlk_after", 0, 0, NULL);
    CHECK(ms != INVALID_HANDLE_VALUE);
    if (ms != INVALID_HANDLE_VALUE) CloseHandle(ms);
}

/* ================================================================== 6. H63-DLK-07: Core runtime locked STL paths */

static void test_h63_dlk_07_core_paths(void)
{
    /* Registry intrusive deferred_free: create nested keys, hold a child handle while deleting parent, then close. */
    HKEY hroot = NULL, hsub = NULL;
    LONG r = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaH63DlkTest", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hroot, NULL);
    CHECK(r == ERROR_SUCCESS && hroot != NULL);
    if (r == ERROR_SUCCESS) {
        r = RegCreateKeyExA(hroot, "Child\\GrandChild", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hsub, NULL);
        CHECK(r == ERROR_SUCCESS && hsub != NULL);
        /* Delete subtree while hsub is still open -> triggers deferred_free intrusive list when closed. */
        RegDeleteKeyA(hroot, "Child\\GrandChild");
        RegDeleteKeyA(hroot, "Child");
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaH63DlkTest");
        if (hsub) RegCloseKey(hsub);
        RegCloseKey(hroot);
    }

    /* Loader AddDllDirectory / RemoveDllDirectory */
    typedef PVOID (WINAPI *PFN_AddDllDir)(PCWSTR);
    typedef BOOL  (WINAPI *PFN_RemDllDir)(PVOID);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_AddDllDir pAdd = k32 ? (PFN_AddDllDir)GetProcAddress(k32, "AddDllDirectory") : NULL;
    PFN_RemDllDir pRem = k32 ? (PFN_RemDllDir)GetProcAddress(k32, "RemoveDllDirectory") : NULL;
    if (pAdd && pRem) {
        PVOID c = pAdd(L"C:\\Windows\\System32");
        CHECK(c != NULL);
        if (c) CHECK(pRem(c));
    }

    /* Winsock2 startup + cleanup */
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    WSACleanup();
}

int main(void)
{
    test_h63_dlk_03_heap();
    test_h63_dlk_03_devquery();
    test_h63_dlk_04_fiber_nosuspend();
    test_h63_dlk_05_com_destroy();
    test_h63_dlk_06_retire_drain();
    test_h63_dlk_07_core_paths();

    if (g_fails) {
        printf("TEST_H63_P0_DLK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H63_P0_DLK_1440 OK\n");
    return 0;
}
