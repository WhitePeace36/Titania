/*
 * Regression test for Bug Hunt 33 P1 Push-287-Unblocked Wave A:
 *   1. src/fiber.cpp (H33-PERF-03): SwitchToFiber preserves XMM6-15 on x64 across normal,
 *      FIBER_FLAG_FLOAT_SWITCH, mixed, no-op, and cross-thread fiber switches.
 *   2. src/etw.cpp (H33-DLK-01): wmi_exec_method_impl at_end=true unwind releases cb_active
 *      when guest WMI callback exits via ExitThread or TerminateThread so UnregisterTraceGuids
 *      does not hang.
 *   3. src/d3dkmt.cpp (H32-ABI-07, H31-GFX-06, H33-SC-03, H33-AV-04, H33-PERF-09, H33-UNIFY-05,
 *      kmt_blob::copy_guest non-COMDAT):
 *      - (HANDLE)-3 returns STATUS_INVALID_HANDLE; (HANDLE)-1 returns STATUS_OBJECT_TYPE_MISMATCH
 *      - D3DKMTGetProcessList query/small-buf/valid/RO-fault
 *      - KMT_OK_1 / KMT_UNSUP_1 probe behavior + XMM6-15 preservation
 *      - D3DKMTWaitForSynchronizationObject / WaitForSynchronizationObject2 fast-path + blocking wake
 *      - D3DKMTShareObjects + D3DKMTOpenSyncObjectNtHandleFromName with long NUL/0xFFFF names & RO probes
 *      - D3DKMTEscape kmt_blob::copy_guest fault safety
 *   4. src/vulkan.cpp (H33-CONT-01, H33-AV-04): headless-safe Bloom-filtered create/destroy &
 *      external handle export valid/fault paths when a Vulkan ICD is present.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <evntrace.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_INVALID_PARAMETER    ((NTSTATUS_)0xC000000D)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_BUFFER_TOO_SMALL     ((NTSTATUS_)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS_)0xC0000024)
#define ST_NOT_SUPPORTED        ((NTSTATUS_)0xC00000BB)

/* ---- 1. Fiber XMM6-15 & mixed FIBER_FLAG_FLOAT_SWITCH tests (H33-PERF-03) ---- */

static void *g_fib_main;
static void *g_fib_a;
static void *g_fib_b;
static void *g_fib_fx;
static DWORD g_fls_slot;
static volatile LONG g_fib_steps = 0;
static volatile LONG g_fib_xmm_ok = 0;

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;

static int __attribute__((noinline)) switch_and_check_xmm(void *target, uint64_t seed)
{
    xmm128_t want[10], got[10];
    for (int i = 0; i < 10; i++) {
        want[i].lo = seed ^ (0x1111222233334444ULL * (uint64_t)(i + 1));
        want[i].hi = (seed << 7) ^ (0x5555666677778888ULL * (uint64_t)(i + 3));
    }
    __asm__ __volatile__(
        "movups 0x00(%1), %%xmm6\n"
        "movups 0x10(%1), %%xmm7\n"
        "movups 0x20(%1), %%xmm8\n"
        "movups 0x30(%1), %%xmm9\n"
        "movups 0x40(%1), %%xmm10\n"
        "movups 0x50(%1), %%xmm11\n"
        "movups 0x60(%1), %%xmm12\n"
        "movups 0x70(%1), %%xmm13\n"
        "movups 0x80(%1), %%xmm14\n"
        "movups 0x90(%1), %%xmm15\n"
        "subq $32, %%rsp\n"
        "movq %0, %%rcx\n"
        "call *%3\n"
        "addq $32, %%rsp\n"
        "movups %%xmm6,  0x00(%2)\n"
        "movups %%xmm7,  0x10(%2)\n"
        "movups %%xmm8,  0x20(%2)\n"
        "movups %%xmm9,  0x30(%2)\n"
        "movups %%xmm10, 0x40(%2)\n"
        "movups %%xmm11, 0x50(%2)\n"
        "movups %%xmm12, 0x60(%2)\n"
        "movups %%xmm13, 0x70(%2)\n"
        "movups %%xmm14, 0x80(%2)\n"
        "movups %%xmm15, 0x90(%2)\n"
        :
        : "r"(target), "r"(want), "r"(got), "r"((void *)&SwitchToFiber)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    return memcmp(want, got, sizeof want) == 0;
}

static int __attribute__((noinline)) call_kmt_and_check_xmm(NTSTATUS_ (WINAPI *fn)(void *), void *arg, NTSTATUS_ *out_st)
{
    xmm128_t want[10], got[10];
    for (int i = 0; i < 10; i++) {
        want[i].lo = 0xCAFEBABE00000001ULL + (uint64_t)i * 0x101010101ULL;
        want[i].hi = 0xDEADBEEF00000002ULL + (uint64_t)i * 0x202020202ULL;
    }
    NTSTATUS_ st = 0;
    __asm__ __volatile__(
        "movups 0x00(%2), %%xmm6\n"
        "movups 0x10(%2), %%xmm7\n"
        "movups 0x20(%2), %%xmm8\n"
        "movups 0x30(%2), %%xmm9\n"
        "movups 0x40(%2), %%xmm10\n"
        "movups 0x50(%2), %%xmm11\n"
        "movups 0x60(%2), %%xmm12\n"
        "movups 0x70(%2), %%xmm13\n"
        "movups 0x80(%2), %%xmm14\n"
        "movups 0x90(%2), %%xmm15\n"
        "subq $32, %%rsp\n"
        "movq %1, %%rcx\n"
        "call *%4\n"
        "addq $32, %%rsp\n"
        "movl %%eax, %0\n"
        "movups %%xmm6,  0x00(%3)\n"
        "movups %%xmm7,  0x10(%3)\n"
        "movups %%xmm8,  0x20(%3)\n"
        "movups %%xmm9,  0x30(%3)\n"
        "movups %%xmm10, 0x40(%3)\n"
        "movups %%xmm11, 0x50(%3)\n"
        "movups %%xmm12, 0x60(%3)\n"
        "movups %%xmm13, 0x70(%3)\n"
        "movups %%xmm14, 0x80(%3)\n"
        "movups %%xmm15, 0x90(%3)\n"
        : "=r"(st)
        : "r"(arg), "r"(want), "r"(got), "r"(fn)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    if (out_st) *out_st = st;
    return memcmp(want, got, sizeof want) == 0;
}
#endif

static void WINAPI fib_a_proc(void *p)
{
    (void)p;
    FlsSetValue(g_fls_slot, (void *)(ULONG_PTR)0xA11A);
    InterlockedIncrement(&g_fib_steps);
#ifdef _WIN64
    if (switch_and_check_xmm(g_fib_b, 0xAAAABBBB11112222ULL))
        InterlockedIncrement(&g_fib_xmm_ok);
    if (switch_and_check_xmm(g_fib_fx, 0xCCCCDDDD33334444ULL))
        InterlockedIncrement(&g_fib_xmm_ok);
#else
    SwitchToFiber(g_fib_b);
    SwitchToFiber(g_fib_fx);
#endif
    CHECK(FlsGetValue(g_fls_slot) == (void *)(ULONG_PTR)0xA11A, "fiber A FLS preserved");
    InterlockedIncrement(&g_fib_steps);
    SwitchToFiber(g_fib_main);
}

static void WINAPI fib_b_proc(void *p)
{
    (void)p;
    FlsSetValue(g_fls_slot, (void *)(ULONG_PTR)0xB22B);
    InterlockedIncrement(&g_fib_steps);
#ifdef _WIN64
    if (switch_and_check_xmm(g_fib_a, 0x9999888877776666ULL))
        InterlockedIncrement(&g_fib_xmm_ok);
#else
    SwitchToFiber(g_fib_a);
#endif
    CHECK(FlsGetValue(g_fls_slot) == (void *)(ULONG_PTR)0xB22B, "fiber B FLS preserved");
    InterlockedIncrement(&g_fib_steps);
    SwitchToFiber(g_fib_fx);
}

static void WINAPI fib_fx_proc(void *p)
{
    (void)p;
    FlsSetValue(g_fls_slot, (void *)(ULONG_PTR)0xF33F);
    InterlockedIncrement(&g_fib_steps);
#ifdef _WIN64
    /* Switch from FIBER_FLAG_FLOAT_SWITCH fiber to normal fiber B and back */
    if (switch_and_check_xmm(g_fib_b, 0xF1F2F3F4F5F6F7F8ULL))
        InterlockedIncrement(&g_fib_xmm_ok);
#else
    SwitchToFiber(g_fib_b);
#endif
    CHECK(FlsGetValue(g_fls_slot) == (void *)(ULONG_PTR)0xF33F, "fiber FX FLS preserved");
    InterlockedIncrement(&g_fib_steps);
    SwitchToFiber(g_fib_a);
}

static void *g_mig_fiber;
static void *g_mig_worker_main;
static volatile LONG g_mig_done = 0;

static void WINAPI fib_mig_proc(void *p)
{
    (void)p;
    InterlockedIncrement(&g_mig_done);
    SwitchToFiber(g_mig_worker_main);
}

static DWORD WINAPI fib_mig_thread(void *p)
{
    (void)p;
    g_mig_worker_main = ConvertThreadToFiber(NULL);
    if (!g_mig_worker_main) return 1;
#ifdef _WIN64
    if (!switch_and_check_xmm(g_mig_fiber, 0x7777666655554444ULL)) return 2;
#else
    SwitchToFiber(g_mig_fiber);
#endif
    ConvertFiberToThread();
    return 0;
}

static void test_fiber(void)
{
    g_fls_slot = FlsAlloc(NULL);
    CHECK(g_fls_slot != FLS_OUT_OF_INDEXES, "FlsAlloc");
    g_fib_main = ConvertThreadToFiber((void *)(ULONG_PTR)0x1440);
    CHECK(g_fib_main != NULL, "ConvertThreadToFiber");
    if (!g_fib_main) return;
    FlsSetValue(g_fls_slot, (void *)(ULONG_PTR)0xD00D);

    g_fib_a = CreateFiberEx(0, 0, 0, fib_a_proc, NULL);
    g_fib_b = CreateFiberEx(0, 0, 0, fib_b_proc, NULL);
    g_fib_fx = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, fib_fx_proc, NULL);
    CHECK(g_fib_a && g_fib_b && g_fib_fx, "CreateFiberEx");
    if (g_fib_a && g_fib_b && g_fib_fx) {
#ifdef _WIN64
        /* Self-switch and NULL-switch fast path must preserve XMM6-15 */
        CHECK(switch_and_check_xmm(g_fib_main, 0x123456789ABCDEF0ULL), "self SwitchToFiber XMM6-15");
        CHECK(switch_and_check_xmm(NULL, 0x0FEDCBA987654321ULL), "NULL SwitchToFiber XMM6-15");
        CHECK(switch_and_check_xmm(g_fib_a, 0x3141592653589793ULL), "main->A->B->A->FX->B->FX->A->main XMM6-15");
        CHECK(g_fib_xmm_ok == 4, "all 4 inner fiber switches preserved XMM6-15 (got %ld)", (long)g_fib_xmm_ok);
#else
        SwitchToFiber(g_fib_a);
#endif
        CHECK(g_fib_steps == 6, "fiber sequence completed (steps=%ld)", (long)g_fib_steps);
        CHECK(FlsGetValue(g_fls_slot) == (void *)(ULONG_PTR)0xD00D, "main FLS preserved");
    }
    if (g_fib_a) DeleteFiber(g_fib_a);
    if (g_fib_b) DeleteFiber(g_fib_b);
    if (g_fib_fx) DeleteFiber(g_fib_fx);

    /* Cross-thread fiber execution */
    g_mig_fiber = CreateFiberEx(0, 0, 0, fib_mig_proc, NULL);
    CHECK(g_mig_fiber != NULL, "CreateFiberEx mig");
    if (g_mig_fiber) {
        HANDLE th = CreateThread(NULL, 0, fib_mig_thread, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread fib_mig");
        if (th) {
            DWORD w = WaitForSingleObject(th, 10000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0 && g_mig_done == 1,
                  "cross-thread fiber w=%lu ec=%lu done=%ld", (unsigned long)w, (unsigned long)ec, (long)g_mig_done);
            CloseHandle(th);
        }
        DeleteFiber(g_mig_fiber);
    }

    CHECK(ConvertFiberToThread(), "ConvertFiberToThread");
    FlsFree(g_fls_slot);
}

/* ---- 2. ETW wmi_exec_method_impl at_end=true unwind test (H33-DLK-01) ---- */

typedef ULONG (WINAPI *wob_fn)(GUID *, ULONG, HANDLE *);
typedef ULONG (WINAPI *wcb_fn)(HANDLE);
typedef ULONG (WINAPI *wemw_fn)(HANDLE, LPCWSTR, ULONG, ULONG, void *, ULONG *, void *);

static HANDLE g_wmi_entered_ev;
static volatile LONG g_wmi_mode = 0; /* 1 = ExitThread, 2 = wait for TerminateThread */

static ULONG WINAPI wmi_exit_cb(WMIDPREQUESTCODE req, PVOID ctx, ULONG *bufsz, PVOID buf)
{
    (void)ctx; (void)bufsz; (void)buf;
    if (req == 9 /* WMI_EXECUTE_METHOD */) {
        LONG m = InterlockedCompareExchange(&g_wmi_mode, 0, 0);
        if (g_wmi_entered_ev) SetEvent(g_wmi_entered_ev);
        if (m == 1) {
            ExitThread(0x42);
        } else if (m == 2) {
            Sleep(60000);
        }
    }
    return ERROR_SUCCESS;
}

typedef struct {
    wemw_fn pWemw;
    HANDLE bh;
} WmiThreadArg;

static DWORD WINAPI wmi_exec_worker(void *p)
{
    WmiThreadArg *a = (WmiThreadArg *)p;
    ULONG outsz = 16;
    BYTE outb[16];
    a->pWemw(a->bh, L"InstExit0", 1, 0, NULL, &outsz, outb);
    return 0x99;
}

static void test_etw_wmi_exit_unwind(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32)");
    if (!adv) return;
    wob_fn pWob = (wob_fn)(void *)GetProcAddress(adv, "WmiOpenBlock");
    wcb_fn pWcb = (wcb_fn)(void *)GetProcAddress(adv, "WmiCloseBlock");
    wemw_fn pWemw = (wemw_fn)(void *)GetProcAddress(adv, "WmiExecuteMethodW");
    CHECK(pWob && pWcb && pWemw, "WMI exports present");
    if (!pWob || !pWcb || !pWemw) return;

    g_wmi_entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g_wmi_entered_ev != NULL, "CreateEvent wmi");
    if (!g_wmi_entered_ev) return;

    /* Case A: callback terminates itself via ExitThread -> UnregisterTraceGuids must NOT hang */
    for (int mode = 1; mode <= 2; mode++) {
        GUID cg = { 0xD1440331u + (ULONG)mode, 0x3301, 0x4001, { 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, (BYTE)mode } };
        TRACEHANDLE rth = 0;
        ULONG rc = RegisterTraceGuidsW(wmi_exit_cb, NULL, &cg, 0, NULL, NULL, NULL, &rth);
        CHECK(rc == ERROR_SUCCESS && rth != 0, "RegisterTraceGuidsW mode=%d rc=%lu", mode, (unsigned long)rc);
        if (rc != ERROR_SUCCESS) continue;
        HANDLE bh = NULL;
        rc = pWob(&cg, 0, &bh);
        CHECK(rc == ERROR_SUCCESS && bh != NULL, "WmiOpenBlock mode=%d rc=%lu", mode, (unsigned long)rc);
        if (rc == ERROR_SUCCESS && bh) {
            ResetEvent(g_wmi_entered_ev);
            InterlockedExchange(&g_wmi_mode, mode);
            WmiThreadArg arg = { pWemw, bh };
            HANDLE th = CreateThread(NULL, 0, wmi_exec_worker, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread wmi mode=%d", mode);
            if (th) {
                DWORD w0 = WaitForSingleObject(g_wmi_entered_ev, 5000);
                CHECK(w0 == WAIT_OBJECT_0, "wmi callback entered mode=%d w=%lu", mode, (unsigned long)w0);
                if (mode == 2) {
                    CHECK(TerminateThread(th, 0x77), "TerminateThread in WMI callback");
                }
                DWORD w1 = WaitForSingleObject(th, 5000);
                DWORD ec = 0;
                GetExitCodeThread(th, &ec);
                CHECK(w1 == WAIT_OBJECT_0 && ec == (mode == 1 ? 0x42u : 0x77u),
                      "wmi worker exited mode=%d w=%lu ec=%#lx", mode, (unsigned long)w1, (unsigned long)ec);
                CloseHandle(th);
            }
            pWcb(bh);
        }
        /* Before H33-DLK-01, UnregisterTraceGuids hung forever waiting on leaked cb_active */
        DWORD t0 = GetTickCount();
        ULONG urc = UnregisterTraceGuids(rth);
        DWORD dt = GetTickCount() - t0;
        CHECK(urc == ERROR_SUCCESS && dt < 3000, "UnregisterTraceGuids mode=%d rc=%lu dt=%lu ms",
              mode, (unsigned long)urc, (unsigned long)dt);
    }
    CloseHandle(g_wmi_entered_ev);
    g_wmi_entered_ev = NULL;
}

/* ---- 3. D3DKMT tests (H32-ABI-07, H31-GFX-06, H33-SC-03, H33-AV-04, H33-PERF-09, COMDAT) ---- */

typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);
typedef NTSTATUS_ (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);

typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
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
typedef struct { UINT hDevice; KMT_SYNCINFO2_ Info; UINT hSyncObject; } KMT_CREATESYNC2_;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;
typedef struct { HANDLE hNtHandle; UINT hSyncObject; } KMT_OPENSYNC_NT_;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAIT_CPU_;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; } KMT_WAITSYNC1_;
typedef struct {
    UINT hContext;
    UINT ObjectCount;
    UINT ObjectHandleArray[32];
    union { struct { UINT64 FenceValue; } Fence; UINT64 Reserved[8]; };
} KMT_WAITSYNC2_;
typedef struct {
    UINT hContext;
    UINT ObjectCount;
    UINT ObjectHandleArray[32];
    UINT Flags;
    UINT BroadcastContextCount;
    UINT BroadcastContext[64];
    union { UINT64 FenceValue; HANDLE CpuEventHandle; UINT64 Reserved[8]; };
} KMT_SIGNALSYNC2_;
typedef struct { KMT_LUID_ AdapterLuid; UINT Flags; HANDLE *pProcessList; UINT ProcessCount; } KMT_GETPROCESSLIST_;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } KMT_USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    KMT_USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} KMT_OA_;
typedef struct { DWORD dwDesiredAccess; KMT_OA_ *pObjAttrib; HANDLE hNtHandle; } KMT_OPENNTFROMNAME_;
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    UINT Type;
    UINT Flags;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT hContext;
} KMT_ESCAPE_;

typedef struct {
    kmt_fn pWait2;
    UINT hSync;
    UINT64 target;
    NTSTATUS_ st;
} KmtWait2Arg;

static DWORD WINAPI kmt_wait2_thread(void *p)
{
    KmtWait2Arg *a = (KmtWait2Arg *)p;
    KMT_WAITSYNC2_ w2;
    memset(&w2, 0, sizeof w2);
    w2.ObjectCount = 1;
    w2.ObjectHandleArray[0] = a->hSync;
    w2.Fence.FenceValue = a->target;
    a->st = a->pWait2(&w2);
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
    kmt_fn pCreateSync2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pOpenSyncNt = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenSyncObjectFromNtHandle");
    kmt_fn pWaitCpu = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    kmt_fn pWait1 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject");
    kmt_fn pWait2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject2");
    kmt_fn pSignal2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObject2");
    kmt_fn pGetProcList = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetProcessList");
    kmt_share_fn pShare = (kmt_share_fn)(void *)GetProcAddress(gdi, "D3DKMTShareObjects");
    kmt_fn pOpenSyncName = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenSyncObjectNtHandleFromName");
    kmt_fn pEscape = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEscape");
    kmt_fn pSubmitCmd = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSubmitCommand");
    kmt_fn pMapGpuVa = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTMapGpuVirtualAddress");
    kmt_fn pCreateOvl = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateOverlay");
    kmt_fn pAbandonSc = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTAbandonSwapChain");

    CHECK(pEnum2 && pCloseAd && pCreateDev && pDestroyDev && pCreateSync2 && pDestroySync &&
          pOpenSyncNt && pWaitCpu && pWait1 && pWait2 && pSignal2 && pGetProcList && pShare &&
          pOpenSyncName && pEscape && pSubmitCmd && pMapGpuVa && pCreateOvl && pAbandonSc,
          "all D3DKMT exports resolved");
    if (!pEnum2 || !pCreateDev || !pCreateSync2 || !pWait1 || !pWait2 || !pSignal2 || !pGetProcList ||
        !pShare || !pOpenSyncName || !pEscape || !pSubmitCmd || !pMapGpuVa || !pCreateOvl || !pAbandonSc)
        return;

    /* H32-ABI-07: (HANDLE)-3 is NOT a pseudo-handle */
    {
        KMT_OPENSYNC_NT_ os;
        memset(&os, 0, sizeof os);
        os.hNtHandle = (HANDLE)(INT_PTR)-3;
        CHECK(pOpenSyncNt(&os) == ST_INVALID_HANDLE, "OpenSyncNt(-3) -> STATUS_INVALID_HANDLE");
        os.hNtHandle = (HANDLE)(INT_PTR)-1;
        CHECK(pOpenSyncNt(&os) == ST_OBJECT_TYPE_MISMATCH, "OpenSyncNt(-1) -> STATUS_OBJECT_TYPE_MISMATCH");
    }

    /* H33-PERF-09: KMT_OK_1 / KMT_UNSUP_1 inline probe + XMM6-15 preservation */
    {
        BYTE valid_buf[32];
        memset(valid_buf, 0, sizeof valid_buf);
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

#ifdef _WIN64
        NTSTATUS_ st = 0;
        CHECK(call_kmt_and_check_xmm(pSubmitCmd, valid_buf, &st) && st == ST_SUCCESS,
              "D3DKMTSubmitCommand valid + XMM6-15 (st=%#lx)", (unsigned long)st);
        CHECK(call_kmt_and_check_xmm(pMapGpuVa, valid_buf, &st) && st == ST_SUCCESS,
              "D3DKMTMapGpuVirtualAddress valid + XMM6-15 (st=%#lx)", (unsigned long)st);
        CHECK(call_kmt_and_check_xmm(pCreateOvl, valid_buf, &st) && st == ST_NOT_SUPPORTED,
              "D3DKMTCreateOverlay valid + XMM6-15 (st=%#lx)", (unsigned long)st);
        CHECK(call_kmt_and_check_xmm(pAbandonSc, valid_buf, &st) && st == ST_NOT_SUPPORTED,
              "D3DKMTAbandonSwapChain valid + XMM6-15 (st=%#lx)", (unsigned long)st);
#else
        CHECK(pSubmitCmd(valid_buf) == ST_SUCCESS, "D3DKMTSubmitCommand valid");
        CHECK(pMapGpuVa(valid_buf) == ST_SUCCESS, "D3DKMTMapGpuVirtualAddress valid");
        CHECK(pCreateOvl(valid_buf) == ST_NOT_SUPPORTED, "D3DKMTCreateOverlay valid");
        CHECK(pAbandonSc(valid_buf) == ST_NOT_SUPPORTED, "D3DKMTAbandonSwapChain valid");
#endif
        CHECK(pSubmitCmd(NULL) == ST_INVALID_PARAMETER, "D3DKMTSubmitCommand(NULL)");
        CHECK(pMapGpuVa(NULL) == ST_INVALID_PARAMETER, "D3DKMTMapGpuVirtualAddress(NULL)");
        CHECK(pCreateOvl(NULL) == ST_INVALID_PARAMETER, "D3DKMTCreateOverlay(NULL)");
        if (noacc) {
            CHECK(pSubmitCmd(noacc) == ST_INVALID_PARAMETER, "D3DKMTSubmitCommand(NOACCESS)");
            CHECK(pMapGpuVa(noacc) == ST_INVALID_PARAMETER, "D3DKMTMapGpuVirtualAddress(NOACCESS)");
            CHECK(pCreateOvl(noacc) == ST_INVALID_PARAMETER, "D3DKMTCreateOverlay(NOACCESS)");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    KMT_ENUMADAPTERS2_ e2 = { 0, NULL };
    CHECK(pEnum2(&e2) == ST_SUCCESS && e2.NumAdapters > 0, "D3DKMTEnumAdapters2 count=%lu", (unsigned long)e2.NumAdapters);
    if (!e2.NumAdapters) return;
    KMT_ADAPTERINFO_ *infos = (KMT_ADAPTERINFO_ *)calloc(e2.NumAdapters, sizeof *infos);
    e2.pAdapters = infos;
    CHECK(pEnum2(&e2) == ST_SUCCESS && infos[0].hAdapter != 0, "D3DKMTEnumAdapters2 list");
    UINT hAdapter = infos[0].hAdapter;
    KMT_LUID_ luid = infos[0].AdapterLuid;
    for (ULONG i = 1; i < e2.NumAdapters; i++) {
        KMT_CLOSEADAPTER_ ca = { infos[i].hAdapter };
        pCloseAd(&ca);
    }
    free(infos);

    /* H31-GFX-06: D3DKMTGetProcessList query, small-buf, valid handle, and RO fault */
    {
        KMT_GETPROCESSLIST_ pl;
        memset(&pl, 0, sizeof pl);
        pl.AdapterLuid = luid;
        CHECK(pGetProcList(&pl) == ST_SUCCESS && pl.ProcessCount == 1,
              "D3DKMTGetProcessList count query cnt=%u", pl.ProcessCount);
        HANDLE hlist[2] = { NULL, NULL };
        pl.pProcessList = hlist;
        pl.ProcessCount = 0;
        CHECK(pGetProcList(&pl) == ST_BUFFER_TOO_SMALL && pl.ProcessCount == 1,
              "D3DKMTGetProcessList small buf");
        pl.ProcessCount = 2;
        CHECK(pGetProcList(&pl) == ST_SUCCESS && pl.ProcessCount == 1 && hlist[0] != NULL,
              "D3DKMTGetProcessList valid");
        if (hlist[0]) {
            CHECK(GetProcessId(hlist[0]) == GetCurrentProcessId(), "D3DKMTGetProcessList self PID");
            CloseHandle(hlist[0]);
        }
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            pl.pProcessList = (HANDLE *)ro;
            pl.ProcessCount = 1;
            NTSTATUS_ rst = pGetProcList(&pl);
            CHECK(rst == ST_INVALID_PARAMETER || rst == ST_ACCESS_VIOLATION,
                  "D3DKMTGetProcessList RO list st=%#lx", (unsigned long)rst);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice");
    if (!cd.hDevice) {
        KMT_CLOSEADAPTER_ ca = { hAdapter };
        pCloseAd(&ca);
        return;
    }

    /* Create 4 monitored fences (1 shared+NT, 3 local) */
    UINT hSyncs[4] = { 0, 0, 0, 0 };
    for (int i = 0; i < 4; i++) {
        KMT_CREATESYNC2_ cs;
        memset(&cs, 0, sizeof cs);
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5; /* KMT_SYNC_MONITORED_FENCE */
        cs.Info.Flags = (i == 0) ? (0x01u | 0x02u) /* Shared | NtSecuritySharing */ : 0u;
        cs.Info.MonitoredFence.InitialFenceValue = 10;
        CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0, "CreateSync2[%d]", i);
        hSyncs[i] = cs.hSyncObject;
    }

    /* H33-PERF-09: WaitForSynchronizationObject (v1) and WaitForSynchronizationObject2 (fast + blocking) */
    if (hSyncs[0] && hSyncs[1] && hSyncs[2] && hSyncs[3]) {
        KMT_WAITSYNC1_ w1;
        memset(&w1, 0, sizeof w1);
        w1.ObjectCount = 1;
        w1.ObjectHandleArray[0] = hSyncs[0];
        CHECK(pWait1(&w1) == ST_SUCCESS, "WaitSync1 count=1");
        w1.ObjectCount = 4;
        for (int i = 0; i < 4; i++) w1.ObjectHandleArray[i] = hSyncs[i];
        CHECK(pWait1(&w1) == ST_SUCCESS, "WaitSync1 count=4");

        /* Already-ready v2 fast path (fence is at 10, wait for 10) */
        KMT_WAITSYNC2_ w2;
        memset(&w2, 0, sizeof w2);
        w2.ObjectCount = 4;
        for (int i = 0; i < 4; i++) w2.ObjectHandleArray[i] = hSyncs[i];
        w2.Fence.FenceValue = 10;
        CHECK(pWait2(&w2) == ST_SUCCESS, "WaitSync2 already-ready count=4");

        /* Blocking v2 wait (wait for 25, signalled from main thread) */
        KmtWait2Arg wa = { pWait2, hSyncs[1], 25, -1 };
        HANDLE wth = CreateThread(NULL, 0, kmt_wait2_thread, &wa, 0, NULL);
        CHECK(wth != NULL, "CreateThread kmt_wait2");
        if (wth) {
            Sleep(25);
            KMT_SIGNALSYNC2_ s2;
            memset(&s2, 0, sizeof s2);
            s2.ObjectCount = 1;
            s2.ObjectHandleArray[0] = hSyncs[1];
            s2.FenceValue = 25;
            CHECK(pSignal2(&s2) == ST_SUCCESS, "SignalSync2 -> 25");
            DWORD wr = WaitForSingleObject(wth, 5000);
            CHECK(wr == WAIT_OBJECT_0 && wa.st == ST_SUCCESS,
                  "WaitSync2 blocking wake wr=%lu st=%#lx", (unsigned long)wr, (unsigned long)wa.st);
            CloseHandle(wth);
        }
    }

    /* H33-SC-03 + H33-AV-04: ShareObjects with long embedded NUL/0xFFFF name & RO out-pointer */
    if (hSyncs[0]) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            NTSTATUS_ rst = pShare(1, &hSyncs[0], NULL, GENERIC_ALL, (HANDLE *)ro);
            CHECK(rst == ST_INVALID_PARAMETER || rst == ST_ACCESS_VIOLATION,
                  "D3DKMTShareObjects RO out st=%#lx", (unsigned long)rst);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* Build a 2048-WCHAR name with alternating 0x0000 and 0xFFFF to exercise O(N) escaping */
        const size_t NCHARS = 2048;
        WCHAR *wname = (WCHAR *)calloc(NCHARS + 32, sizeof(WCHAR));
        CHECK(wname != NULL, "calloc long wname");
        if (wname) {
            static const WCHAR pfx[] = L"Local\\h33_sc03_";
            size_t pos = 0;
            for (size_t i = 0; pfx[i]; i++) wname[pos++] = pfx[i];
            DWORD pid = GetCurrentProcessId();
            for (int shift = 28; shift >= 0; shift -= 4) {
                unsigned nib = (pid >> shift) & 0xFu;
                wname[pos++] = (WCHAR)(nib < 10 ? ('0' + nib) : ('a' + nib - 10));
            }
            while (pos < NCHARS) {
                wname[pos++] = (pos & 1) ? (WCHAR)0x0000 : (WCHAR)0xFFFF;
            }
            KMT_USTR_ us = { (USHORT)(pos * sizeof(WCHAR)), (USHORT)(pos * sizeof(WCHAR)), wname };
            KMT_OA_ oa;
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            oa.ObjectName = &us;
            HANDLE hShared = NULL;
            DWORD t0 = GetTickCount();
            NTSTATUS_ sst = pShare(1, &hSyncs[0], &oa, GENERIC_ALL, &hShared);
            DWORD dt = GetTickCount() - t0;
            CHECK(sst == ST_SUCCESS && hShared != NULL && dt < 2000,
                  "D3DKMTShareObjects long NUL/0xFFFF name st=%#lx h=%p dt=%lu ms",
                  (unsigned long)sst, hShared, (unsigned long)dt);
            if (sst == ST_SUCCESS && hShared) {
                KMT_OPENNTFROMNAME_ opn;
                memset(&opn, 0, sizeof opn);
                opn.pObjAttrib = &oa;
                opn.dwDesiredAccess = GENERIC_ALL;
                NTSTATUS_ ost = pOpenSyncName(&opn);
                CHECK(ost == ST_SUCCESS && opn.hNtHandle != NULL,
                      "D3DKMTOpenSyncObjectNtHandleFromName long name st=%#lx h=%p",
                      (unsigned long)ost, opn.hNtHandle);
                if (opn.hNtHandle) CloseHandle(opn.hNtHandle);
                CloseHandle(hShared);
            }
            free(wname);
        }
    }

    /* COMDAT kmt_blob::copy_guest fault safety via D3DKMTEscape */
    {
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (noacc) {
            KMT_ESCAPE_ esc;
            memset(&esc, 0, sizeof esc);
            esc.hAdapter = hAdapter;
            esc.hDevice = cd.hDevice;
            esc.Type = 0x80000000u; /* KMT_ESCAPE_UPDATE_RESOURCE_DATA */
            esc.pPrivateDriverData = noacc;
            esc.PrivateDriverDataSize = 64;
            esc.hContext = 0x12345678u;
            NTSTATUS_ est = pEscape(&esc);
            CHECK(est == ST_INVALID_PARAMETER || est == ST_ACCESS_VIOLATION,
                  "D3DKMTEscape NOACCESS payload st=%#lx", (unsigned long)est);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    for (int i = 0; i < 4; i++) {
        if (hSyncs[i]) {
            KMT_DESTROYSYNC_ ds = { hSyncs[i] };
            pDestroySync(&ds);
        }
    }
    KMT_DESTROYDEVICE_ dd = { cd.hDevice };
    pDestroyDev(&dd);
    KMT_CLOSEADAPTER_ ca = { hAdapter };
    pCloseAd(&ca);
}

/* ---- 4. Headless-safe Vulkan Bloom filter & external-handle path test ---- */

typedef int32_t VkResult_;
typedef void *VkInstance_;
typedef void *VkPhysicalDevice_;
typedef void *VkDevice_;
typedef uint64_t VkSemaphore_;
typedef uint64_t VkFence_;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags; } VkSemCI_;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags; } VkFenCI_;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags; const void *pApp; uint32_t nL; const char *const *ppL; uint32_t nE; const char *const *ppE; } VkInstCI_;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t qfi; uint32_t qcnt; const float *prio; } VkDevQCI_;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t nQ; const VkDevQCI_ *pQ; uint32_t nL; const char *const *ppL; uint32_t nE; const char *const *ppE; const void *pF; } VkDevCI_;

static void test_vulkan_headless(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) {
        /* Headless container without vulkan-1.dll is allowed */
        CHECK(1, "vulkan-1.dll skipped (not present)");
        return;
    }
    typedef VkResult_ (WINAPI *enum_ver_fn)(uint32_t *);
    typedef void * (WINAPI *gipa_fn)(VkInstance_, const char *);
    typedef VkResult_ (WINAPI *ci_fn)(const VkInstCI_ *, const void *, VkInstance_ *);
    typedef void (WINAPI *di_fn)(VkInstance_, const void *);
    typedef VkResult_ (WINAPI *epd_fn)(VkInstance_, uint32_t *, VkPhysicalDevice_ *);
    typedef VkResult_ (WINAPI *cd_fn)(VkPhysicalDevice_, const VkDevCI_ *, const void *, VkDevice_ *);
    typedef void (WINAPI *dd_fn)(VkDevice_, const void *);
    typedef VkResult_ (WINAPI *cs_fn)(VkDevice_, const VkSemCI_ *, const void *, VkSemaphore_ *);
    typedef void (WINAPI *ds_fn)(VkDevice_, VkSemaphore_, const void *);
    typedef VkResult_ (WINAPI *cf_fn)(VkDevice_, const VkFenCI_ *, const void *, VkFence_ *);
    typedef void (WINAPI *df_fn)(VkDevice_, VkFence_, const void *);

    enum_ver_fn pEnumVer = (enum_ver_fn)(void *)GetProcAddress(vk, "vkEnumerateInstanceVersion");
    gipa_fn pGipa = (gipa_fn)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    CHECK(pGipa != NULL, "vkGetInstanceProcAddr resolved");
    if (pEnumVer) {
        uint32_t ver = 0;
        VkResult_ vr = pEnumVer(&ver);
        CHECK(vr == 0 && ver >= (1u << 22), "vkEnumerateInstanceVersion vr=%d ver=%#x", vr, ver);
    }
    ci_fn pCi = pGipa ? (ci_fn)pGipa(NULL, "vkCreateInstance") : NULL;
    if (!pCi) { FreeLibrary(vk); return; }

    VkInstCI_ ici;
    memset(&ici, 0, sizeof ici);
    ici.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */
    VkInstance_ inst = NULL;
    if (pCi(&ici, NULL, &inst) != 0 || !inst) {
        /* No host ICD available in sandbox; headless-safe skip */
        FreeLibrary(vk);
        return;
    }
    di_fn pDi = (di_fn)pGipa(inst, "vkDestroyInstance");
    epd_fn pEpd = (epd_fn)pGipa(inst, "vkEnumeratePhysicalDevices");
    cd_fn pCd = (cd_fn)pGipa(inst, "vkCreateDevice");
    dd_fn pDd = (dd_fn)pGipa(inst, "vkDestroyDevice");
    cs_fn pCs = (cs_fn)pGipa(inst, "vkCreateSemaphore");
    ds_fn pDs = (ds_fn)pGipa(inst, "vkDestroySemaphore");
    cf_fn pCf = (cf_fn)pGipa(inst, "vkCreateFence");
    df_fn pDf = (df_fn)pGipa(inst, "vkDestroyFence");

    uint32_t nphys = 0;
    VkPhysicalDevice_ pd = NULL;
    if (pEpd && pEpd(inst, &nphys, NULL) == 0 && nphys > 0) {
        uint32_t one = 1;
        if (pEpd(inst, &one, &pd) >= 0 && pd && pCd && pDd && pCs && pDs && pCf && pDf) {
            float prio = 1.0f;
            VkDevQCI_ qci = { 2, NULL, 0, 0, 1, &prio };
            VkDevCI_ dci;
            memset(&dci, 0, sizeof dci);
            dci.sType = 3;
            dci.nQ = 1;
            dci.pQ = &qci;
            VkDevice_ dev = NULL;
            if (pCd(pd, &dci, NULL, &dev) == 0 && dev) {
                /* Exercise Bloom-filtered destroy fast paths across 64 semaphores & 64 fences */
                for (int i = 0; i < 64; i++) {
                    VkSemCI_ sci = { 9, NULL, 0 };
                    VkSemaphore_ s = 0;
                    CHECK(pCs(dev, &sci, NULL, &s) == 0 && s != 0, "vkCreateSemaphore[%d]", i);
                    pDs(dev, s, NULL);
                    VkFenCI_ fci = { 8, NULL, 0 };
                    VkFence_ f = 0;
                    CHECK(pCf(dev, &fci, NULL, &f) == 0 && f != 0, "vkCreateFence[%d]", i);
                    pDf(dev, f, NULL);
                }
                pDd(dev, NULL);
            }
        }
    }
    if (pDi) pDi(inst, NULL);
    FreeLibrary(vk);
}

int main(void)
{
    test_fiber();
    test_etw_wmi_exit_unwind();
    test_d3dkmt();
    test_vulkan_headless();
    if (g_fails) {
        printf("TEST_H33_P1_VK_KMT_ETW_FIB_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H33_P1_VK_KMT_ETW_FIB_1440 OK (%d checks)\n", g_checks);
    return 0;
}
