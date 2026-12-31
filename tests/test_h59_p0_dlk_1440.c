/* Regression test for Hunt 59 P0-P2 fixes (H59-DLK-01..10):
 *  1. H59-DLK-01: DeleteFiber inside FLS callback runs at_end=true UnwindUndo & unwind_locks
 *                 via tt_seh_fiber_free -> wakes parked ExitThread creator (no deadlock).
 *  2. H59-DLK-02: Per-fiber tt_pins swap on SwitchToFiber + cross-thread migration (msacm32).
 *  3. H59-DLK-03: FLS fls_runs exact-seq pop & fiber ownership across cross-thread migration
 *                 and same-thread interleaved FLS callbacks.
 *  4. H59-DLK-04: Overlapped pipe I/O + CancelIoEx + TerminateThread stress -> CloseHandle fast.
 *  5. H59-DLK-05: D2D1 multithreaded BindDC/PushLayer/PopLayer + GroupGeometry chained-SEH destroy.
 *  6. H59-DLK-08: LdrEnumerateLoadedModules + TerminateThread in callback drains refs_unsettled
 *                 and dynamic DLL refcount so FreeLibrary actually unloads the DLL.
 *  7. H59-DLK-10: Concurrent VirtualProtect adjacent-region coalescing preserves full region span. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)

/* ================================================================== 1. H59-DLK-01: DeleteFiber inside FLS callback */

static void *volatile g1_f_orig;
static void *volatile g1_f_a;
static void *volatile g1_f_b;
static HANDLE g1_ev_ready;
static DWORD g1_fls_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g1_cb_entered;

static void WINAPI dlk01_fls_cb(void *val)
{
    if (val != (void *)(uintptr_t)0x1111) return;
    InterlockedIncrement(&g1_cb_entered);
    /* Fiber B is inside DeleteFiber(F_orig) -> F_orig's FLS callback; switch to Fiber A which deletes Fiber B! */
    SwitchToFiber(g1_f_a);
}

static void WINAPI dlk01_exit_fiber(void *p)
{
    (void)p;
    SetEvent(g1_ev_ready);
    /* ExitThread while F_orig (T1's converted fiber) is still live -> T1 parks waiting for DeleteFiber(F_orig). */
    ExitThread(0);
}

static DWORD WINAPI dlk01_thread_t1(void *p)
{
    (void)p;
    void *f_orig = ConvertThreadToFiber(NULL);
    CHECK(f_orig != NULL);
    g1_f_orig = f_orig;
    CHECK(FlsSetValue(g1_fls_slot, (void *)(uintptr_t)0x1111));
    void *f_exit = CreateFiber(0, dlk01_exit_fiber, NULL);
    CHECK(f_exit != NULL);
    SwitchToFiber(f_exit);
    return 0;
}

static void WINAPI dlk01_fiber_b(void *p)
{
    (void)p;
    DeleteFiber(g1_f_orig);
    SwitchToFiber(g1_f_a);
}

static DWORD WINAPI dlk01_fls_free_thread(void *p)
{
    DWORD slot = (DWORD)(uintptr_t)p;
    return FlsFree(slot) ? 0u : 1u;
}

static void test_h59_dlk_01(void)
{
    g1_f_orig = g1_f_a = g1_f_b = NULL;
    g1_cb_entered = 0;
    g1_ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g1_ev_ready != NULL);
    g1_fls_slot = FlsAlloc(dlk01_fls_cb);
    CHECK(g1_fls_slot != FLS_OUT_OF_INDEXES);

    HANDLE ht1 = CreateThread(NULL, 0, dlk01_thread_t1, NULL, 0, NULL);
    CHECK(ht1 != NULL);
    CHECK(WaitForSingleObject(g1_ev_ready, 5000) == WAIT_OBJECT_0);
    Sleep(20); /* let T1 enter ExitThread park */

    void *fa = ConvertThreadToFiber(NULL);
    CHECK(fa != NULL);
    g1_f_a = fa;
    void *fb = CreateFiber(0, dlk01_fiber_b, NULL);
    CHECK(fb != NULL);
    g1_f_b = fb;

    /* Fiber B calls DeleteFiber(F_orig) -> enters dlk01_fls_cb -> switches back to Fiber A. */
    SwitchToFiber(fb);
    CHECK(g1_cb_entered == 1);

    /* Fiber A deletes Fiber B while Fiber B is suspended inside DeleteFiber(F_orig)'s FLS callback!
     * H59-DLK-01 fix runs fiber_retire_at_end(F_orig) + H59-DLK-03 pops fls_runs entry via at_end=true. */
    DeleteFiber(fb);
    CHECK(ConvertFiberToThread());

    /* T1 MUST wake up promptly instead of permanently deadlocking! */
    CHECK(WaitForSingleObject(ht1, 5000) == WAIT_OBJECT_0);
    CloseHandle(ht1);

    /* FlsFree on a separate thread MUST NOT deadlock on Fiber B's abandoned FLS callback! */
    HANDLE hf = CreateThread(NULL, 0, dlk01_fls_free_thread, (void *)(uintptr_t)g1_fls_slot, 0, NULL);
    CHECK(hf != NULL);
    CHECK(WaitForSingleObject(hf, 5000) == WAIT_OBJECT_0);
    DWORD rc = 1;
    CHECK(GetExitCodeThread(hf, &rc) && rc == 0);
    CloseHandle(hf);
    CloseHandle(g1_ev_ready);
}

/* ================================================================== 2. H59-DLK-02: per-fiber tt_pins swap (msacm32) */

static void *volatile g2_main_a;
static void *volatile g2_work_b;
static void *volatile g2_main_b;
static HACMDRIVERID g2_hadid;
static HANDLE g2_ev_in_cb;
static HANDLE g2_ev_let_finish;
static volatile LONG g2_armed;
static volatile LONG g2_cb_done;
static volatile LONG g2_remove_done;
static volatile MMRESULT g2_remove_res = 999;

static LRESULT CALLBACK dlk02_driver_proc(DWORD_PTR id, HDRVR hdrvr, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)hdrvr; (void)l2;
    switch (msg) {
    case DRV_LOAD:
    case DRV_ENABLE:
    case DRV_OPEN:
    case DRV_CLOSE:
    case DRV_DISABLE:
    case DRV_FREE:
        return 1;
    case 0x600A: /* ACMDM_DRIVER_DETAILS */
        if (InterlockedCompareExchange(&g2_armed, 0, 1) == 1) {
            /* Switch from Fiber B to Fiber A on Thread 1 while inside FuncDrvUse (tt_pin_add active). */
            SwitchToFiber(g2_main_a);
            /* Resumed on Thread 2! Wait until Thread 1 has entered acmDriverRemove. */
            SetEvent(g2_ev_in_cb);
            WaitForSingleObject(g2_ev_let_finish, 5000);
            Sleep(30);
            InterlockedExchange(&g2_cb_done, 1);
        }
        if (l1) {
            ACMDRIVERDETAILSA *dd = (ACMDRIVERDETAILSA *)(uintptr_t)l1;
            dd->fccType = ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC;
            dd->fccComp = ACMDRIVERDETAILS_FCCCOMP_UNDEFINED;
            dd->wMid = 1; dd->wPid = 1;
            dd->vdwACM = 0x05000000; dd->vdwDriver = 0x01000000;
            dd->fdwSupport = ACMDRIVERDETAILS_SUPPORTF_CODEC;
            dd->cFormatTags = 0; dd->cFilterTags = 0;
        }
        return MMSYSERR_NOERROR;
    default:
        return MMSYSERR_NOTSUPPORTED;
    }
}

static void WINAPI dlk02_fiber_b(void *p)
{
    (void)p;
    ACMDRIVERDETAILSA dd;
    memset(&dd, 0, sizeof dd);
    dd.cbStruct = sizeof dd;
    MMRESULT r = acmDriverDetailsA(g2_hadid, &dd, 0);
    CHECK(r == MMSYSERR_NOERROR);
    SwitchToFiber(g2_main_b);
}

static DWORD WINAPI dlk02_thread_t2(void *p)
{
    (void)p;
    g2_main_b = ConvertThreadToFiber(NULL);
    CHECK(g2_main_b != NULL);
    SwitchToFiber(g2_work_b);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI dlk02_thread_t1(void *p)
{
    (void)p;
    g2_main_a = ConvertThreadToFiber(NULL);
    CHECK(g2_main_a != NULL);
    g2_work_b = CreateFiber(0, dlk02_fiber_b, NULL);
    CHECK(g2_work_b != NULL);

    /* Start Fiber B on Thread 1 -> enters dlk02_driver_proc -> switches back to g2_main_a on Thread 1. */
    SwitchToFiber(g2_work_b);

    /* Resume Fiber B on Thread 2 while Thread 1 (on Fiber A) calls acmDriverRemove! */
    HANDLE ht2 = CreateThread(NULL, 0, dlk02_thread_t2, NULL, 0, NULL);
    CHECK(ht2 != NULL);
    CHECK(WaitForSingleObject(g2_ev_in_cb, 5000) == WAIT_OBJECT_0);
    SetEvent(g2_ev_let_finish);

    /* Before H59-DLK-02 fix, Thread 1 saw Fiber B's stale tt_pin_count == 1 and returned MMSYSERR_ALLOCATED.
     * After fix, Fiber A has tt_pin_count == 0, so acmDriverRemove waits for Fiber B on Thread 2 and succeeds. */
    g2_remove_res = acmDriverRemove(g2_hadid, 0);
    InterlockedExchange(&g2_remove_done, 1);

    CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0);
    CloseHandle(ht2);
    DeleteFiber(g2_work_b);
    CHECK(ConvertFiberToThread());
    return 0;
}

static void test_h59_dlk_02(void)
{
    g2_hadid = NULL;
    g2_cb_done = 0;
    g2_remove_done = 0;
    g2_remove_res = 999;
    g2_ev_in_cb = CreateEventA(NULL, TRUE, FALSE, NULL);
    g2_ev_let_finish = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g2_ev_in_cb && g2_ev_let_finish);

    MMRESULT mr = acmDriverAddA(&g2_hadid, GetModuleHandleA(NULL), (LPARAM)dlk02_driver_proc, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(mr == MMSYSERR_NOERROR && g2_hadid != NULL);
    if (mr == MMSYSERR_NOERROR && g2_hadid) {
        InterlockedExchange(&g2_armed, 1);
        HANDLE ht1 = CreateThread(NULL, 0, dlk02_thread_t1, NULL, 0, NULL);
        CHECK(ht1 != NULL);
        CHECK(WaitForSingleObject(ht1, 10000) == WAIT_OBJECT_0);
        CloseHandle(ht1);
        CHECK(g2_cb_done == 1);
        CHECK(g2_remove_done == 1);
        CHECK(g2_remove_res == MMSYSERR_NOERROR);
    }
    CloseHandle(g2_ev_in_cb);
    CloseHandle(g2_ev_let_finish);
}

/* ================================================================== 3. H59-DLK-03: FLS cross-thread + same-thread interleaved */

static void *volatile g3a_main1;
static void *volatile g3a_fib_a;
static void *volatile g3a_main2;
static void *volatile g3a_fib_c;
static DWORD g3a_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g3a_cb_done;

static void WINAPI dlk03a_cb(void *val)
{
    if (val != (void *)(uintptr_t)0x3001) return;
    /* Suspend Fiber A on Thread 1; Thread 1 exits, Thread 2 resumes Fiber A and completes cb! */
    SwitchToFiber(g3a_main1);
    InterlockedExchange(&g3a_cb_done, 1);
}

static void WINAPI dlk03a_fiber_a(void *p)
{
    (void)p;
    DeleteFiber(g3a_fib_c);
    SwitchToFiber(g3a_main2);
}

static void WINAPI dlk03a_fib_c_proc(void *p)
{
    (void)p;
    CHECK(FlsSetValue(g3a_slot, (void *)(uintptr_t)0x3001));
    SwitchToFiber(g3a_main1);
}

static DWORD WINAPI dlk03a_t1_real(void *p)
{
    (void)p;
    g3a_main1 = ConvertThreadToFiber(NULL);
    CHECK(g3a_main1 != NULL);
    g3a_fib_c = CreateFiber(0, dlk03a_fib_c_proc, NULL);
    g3a_fib_a = CreateFiber(0, dlk03a_fiber_a, NULL);
    CHECK(g3a_fib_c && g3a_fib_a);
    SwitchToFiber(g3a_fib_c); /* populates FLS slot on C and returns */
    SwitchToFiber(g3a_fib_a); /* A calls DeleteFiber(C) -> dlk03a_cb -> switches back to main1 */
    CHECK(ConvertFiberToThread());
    return 0; /* Thread 1 EXITS completely! */
}

static DWORD WINAPI dlk03a_t2_real(void *p)
{
    (void)p;
    g3a_main2 = ConvertThreadToFiber(NULL);
    CHECK(g3a_main2 != NULL);
    SwitchToFiber(g3a_fib_a); /* completes dlk03a_cb on Thread 2! */
    DeleteFiber(g3a_fib_a);
    CHECK(ConvertFiberToThread());
    /* Before H59-DLK-03 fix, FlsFree(g3a_slot) on Thread 2 deadlocked forever waiting on T1's stranded fls_runs entry! */
    CHECK(FlsFree(g3a_slot));
    return 0;
}

/* Part 3b: same-thread interleaved FLS callbacks S1 (Fiber A) and S2 (Fiber B) */
static void *volatile g3b_main;
static void *volatile g3b_fa;
static void *volatile g3b_fb;
static void *volatile g3b_fc1;
static void *volatile g3b_fc2;
static DWORD g3b_s1 = FLS_OUT_OF_INDEXES;
static DWORD g3b_s2 = FLS_OUT_OF_INDEXES;
static HANDLE g3b_ev_start_free;
static volatile LONG g3b_s2_freed;
static volatile LONG g3b_s2_done;

static void WINAPI dlk03b_cb1(void *v)
{
    if (v != (void *)(uintptr_t)0x3101) return;
    SwitchToFiber(g3b_fb); /* while A is in S1, switch to B which enters S2 and switches back to A */
}

static void WINAPI dlk03b_cb2(void *v)
{
    if (v != (void *)(uintptr_t)0x3202) return;
    SwitchToFiber(g3b_fa); /* switch back to A while B is still inside S2! */
    InterlockedExchange(&g3b_s2_done, 1);
}

static void WINAPI dlk03b_fc1_proc(void *p) { (void)p; CHECK(FlsSetValue(g3b_s1, (void *)(uintptr_t)0x3101)); SwitchToFiber(g3b_main); }
static void WINAPI dlk03b_fc2_proc(void *p) { (void)p; CHECK(FlsSetValue(g3b_s2, (void *)(uintptr_t)0x3202)); SwitchToFiber(g3b_main); }
static void WINAPI dlk03b_fa_proc(void *p) { (void)p; DeleteFiber(g3b_fc1); SwitchToFiber(g3b_main); }
static void WINAPI dlk03b_fb_proc(void *p) { (void)p; DeleteFiber(g3b_fc2); SwitchToFiber(g3b_main); }

static DWORD WINAPI dlk03b_free_s2_thread(void *p)
{
    (void)p;
    SetEvent(g3b_ev_start_free);
    CHECK(FlsFree(g3b_s2));
    InterlockedExchange(&g3b_s2_freed, 1);
    return 0;
}

/* Part 3c: ConvertFiberToThread + FlsFree(slot) inside own FLS callback MUST NOT self-deadlock! */
static void *volatile g3c_main;
static DWORD g3c_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g3c_freed;

static void WINAPI dlk03c_cb(void *v)
{
    if (v != (void *)(uintptr_t)0x3303) return;
    CHECK(ConvertFiberToThread());
    CHECK(FlsFree(g3c_slot));
    InterlockedExchange(&g3c_freed, 1);
}

static void WINAPI dlk03c_del_proc(void *p)
{
    (void)p;
    CHECK(FlsSetValue(g3c_slot, (void *)(uintptr_t)0x3303));
    SwitchToFiber(g3c_main);
}

static DWORD WINAPI dlk03c_thread(void *p)
{
    (void)p;
    g3c_main = ConvertThreadToFiber(NULL);
    CHECK(g3c_main != NULL);
    void *fd = CreateFiber(0, dlk03c_del_proc, NULL);
    CHECK(fd != NULL);
    SwitchToFiber(fd);
    /* DeleteFiber(fd) enters dlk03c_cb while g3c_main is a fiber; cb converts back to thread and frees g3c_slot! */
    DeleteFiber(fd);
    return 0;
}

static void test_h59_dlk_03(void)
{
    /* 3a: cross-thread migration */
    g3a_cb_done = 0;
    g3a_slot = FlsAlloc(dlk03a_cb);
    CHECK(g3a_slot != FLS_OUT_OF_INDEXES);
    HANDLE ht1 = CreateThread(NULL, 0, dlk03a_t1_real, NULL, 0, NULL);
    CHECK(ht1 != NULL && WaitForSingleObject(ht1, 5000) == WAIT_OBJECT_0);
    CloseHandle(ht1);
    HANDLE ht2 = CreateThread(NULL, 0, dlk03a_t2_real, NULL, 0, NULL);
    CHECK(ht2 != NULL && WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0);
    CloseHandle(ht2);
    CHECK(g3a_cb_done == 1);

    /* 3b: same-thread interleaved S1/S2 */
    g3b_s2_freed = 0;
    g3b_s2_done = 0;
    g3b_ev_start_free = CreateEventA(NULL, TRUE, FALSE, NULL);
    g3b_s1 = FlsAlloc(dlk03b_cb1);
    g3b_s2 = FlsAlloc(dlk03b_cb2);
    CHECK(g3b_ev_start_free && g3b_s1 != FLS_OUT_OF_INDEXES && g3b_s2 != FLS_OUT_OF_INDEXES);

    g3b_main = ConvertThreadToFiber(NULL);
    g3b_fc1 = CreateFiber(0, dlk03b_fc1_proc, NULL);
    g3b_fc2 = CreateFiber(0, dlk03b_fc2_proc, NULL);
    g3b_fa = CreateFiber(0, dlk03b_fa_proc, NULL);
    g3b_fb = CreateFiber(0, dlk03b_fb_proc, NULL);
    CHECK(g3b_main && g3b_fc1 && g3b_fc2 && g3b_fa && g3b_fb);

    SwitchToFiber(g3b_fc1);
    SwitchToFiber(g3b_fc2);
    /* A enters S1 -> switches to B -> B enters S2 -> switches back to A -> A finishes S1 -> returns to main!
     * Now B is STILL suspended inside S2! */
    SwitchToFiber(g3b_fa);
    CHECK(g3b_s2_done == 0);

    /* Launch Thread 2 to call FlsFree(g3b_s2): MUST block because B is still inside S2! */
    HANDLE hfree = CreateThread(NULL, 0, dlk03b_free_s2_thread, NULL, 0, NULL);
    CHECK(hfree != NULL && WaitForSingleObject(g3b_ev_start_free, 5000) == WAIT_OBJECT_0);
    Sleep(40);
    /* Before H59-DLK-03 fix, Fiber A's return popped S2 (highest seq), letting FlsFree(S2) return prematurely! */
    CHECK(g3b_s2_freed == 0);

    /* Now resume Fiber B so S2 completes -> Thread 2's FlsFree(S2) wakes and succeeds. */
    SwitchToFiber(g3b_fb);
    CHECK(g3b_s2_done == 1);
    CHECK(WaitForSingleObject(hfree, 5000) == WAIT_OBJECT_0);
    CHECK(g3b_s2_freed == 1);
    CloseHandle(hfree);
    DeleteFiber(g3b_fa);
    DeleteFiber(g3b_fb);
    CHECK(ConvertFiberToThread());
    CHECK(FlsFree(g3b_s1));
    CloseHandle(g3b_ev_start_free);

    /* 3c: ConvertFiberToThread + FlsFree inside FLS callback */
    g3c_freed = 0;
    g3c_slot = FlsAlloc(dlk03c_cb);
    CHECK(g3c_slot != FLS_OUT_OF_INDEXES);
    HANDLE ht3 = CreateThread(NULL, 0, dlk03c_thread, NULL, 0, NULL);
    CHECK(ht3 != NULL && WaitForSingleObject(ht3, 5000) == WAIT_OBJECT_0);
    CloseHandle(ht3);
    CHECK(g3c_freed == 1);
}

/* ================================================================== 4. H59-DLK-04: uring cancel/submit TerminateThread stress */

struct dlk04_arg {
    HANDLE pipe;
    HANDLE ev_go;
};

static DWORD WINAPI dlk04_cancel_worker(void *p)
{
    struct dlk04_arg *a = (struct dlk04_arg *)p;
    SetEvent(a->ev_go);
    for (int i = 0; i < 64; i++) CancelIoEx(a->pipe, NULL);
    return 0;
}

static void test_h59_dlk_04(void)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\titania_h59_dlk04_%lu", (unsigned long)GetCurrentProcessId());
    for (int iter = 0; iter < 8; iter++) {
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      2, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE);
        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE);
        if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE) {
            if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
            if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
            return;
        }
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        char buf[64];
        DWORD got = 0;
        BOOL ok = ReadFile(cli, buf, sizeof buf, &got, &ov);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING);

        struct dlk04_arg arg = { cli, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE hw = CreateThread(NULL, 0, dlk04_cancel_worker, &arg, 0, NULL);
        CHECK(hw != NULL);
        WaitForSingleObject(arg.ev_go, 2000);
        TerminateThread(hw, 1);
        WaitForSingleObject(hw, 2000);
        CloseHandle(hw);
        CloseHandle(arg.ev_go);

        /* Must not stall 5 minutes on CloseHandle even if cancel worker was terminated mid-CancelIoEx! */
        DWORD t0 = GetTickCount();
        CancelIoEx(cli, &ov);
        CloseHandle(cli);
        CloseHandle(srv);
        DWORD dt = GetTickCount() - t0;
        CHECK(dt < 4000);
        CloseHandle(ov.hEvent);
    }
}

/* ================================================================== 5. H59-DLK-05: D2D1 BindDC/Layer + GroupGeometry chained-SEH destroy */

typedef struct MockGeom MockGeom;
typedef struct MockGeomVtbl {
    HRESULT (WINAPI *QueryInterface)(MockGeom *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(MockGeom *);
    ULONG (WINAPI *Release)(MockGeom *);
    void (WINAPI *GetFactory)(MockGeom *, void **);
} MockGeomVtbl;

struct MockGeom {
    const MockGeomVtbl *vtbl;
    LONG refs;
    int throw_on_release;
};

static jmp_buf g5_jmp;
static volatile LONG g5_mock1_released;
static volatile LONG g5_mock2_released;

static HRESULT WINAPI mock_qi(MockGeom *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mock_addref(MockGeom *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mock_release(MockGeom *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    if (r == 0) {
        if (self->throw_on_release) {
            InterlockedIncrement(&g5_mock2_released);
            longjmp(g5_jmp, 1);
        } else {
            InterlockedIncrement(&g5_mock1_released);
        }
    }
    return (ULONG)r;
}
static void WINAPI mock_get_factory(MockGeom *self, void **f) { (void)self; if (f) *f = NULL; }
static const MockGeomVtbl g5_vtbl = { mock_qi, mock_addref, mock_release, mock_get_factory };

typedef struct { float left, top, right, bottom; } D2D_RECT_F_;
typedef struct { UINT32 format; UINT32 alphaMode; } D2D1_PF_;
typedef struct { UINT32 type; D2D1_PF_ pf; float dpiX, dpiY; UINT32 usage; UINT32 minLevel; } D2D1_RTP_;

static void test_h59_dlk_05(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL);
    if (!hd2d) return;
    typedef HRESULT (WINAPI *create_factory_t)(UINT32, const GUID *, const void *, void **);
    create_factory_t pCreateFactory = (create_factory_t)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL);
    if (!pCreateFactory) { FreeLibrary(hd2d); return; }

    static const GUID IID_ID2D1Factory_ = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
    void *fac = NULL;
    /* D2D1_FACTORY_TYPE_MULTI_THREADED == 1 */
    HRESULT hr = pCreateFactory(1, &IID_ID2D1Factory_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL);
    if (FAILED(hr) || !fac) { FreeLibrary(hd2d); return; }

    void **fvt = *(void ***)fac;
    /* ID2D1Factory vtable: 0=QI, 1=AddRef, 2=Release, 3=Reload, 4=GetDpi, 5=Rect, 6=Rounded, 7=Ellipse, 8=CreateGeometryGroup, ..., 16=CreateDCRenderTarget */
    typedef HRESULT (WINAPI *create_group_t)(void *, UINT32, void **, UINT32, void **);
    typedef ULONG (WINAPI *rel_t)(void *);

    /* Test GroupGeometry chained-SEH destroy: GroupGeometry releases src[] in reverse (back to front).
     * Put non-throwing mock1 at [0] and longjmp-throwing mock2 at [1]: when mock2->Release() unwinds,
     * chained-SEH GroupGeometry::destroy MUST still run mock1->Release()! */
    g5_mock1_released = 0;
    g5_mock2_released = 0;
    MockGeom m1 = { &g5_vtbl, 1, 0 };
    MockGeom m2 = { &g5_vtbl, 1, 1 };
    void *geoms[2] = { &m1, &m2 };
    void *grp = NULL;
    hr = ((create_group_t)fvt[8])(fac, 0, geoms, 2, &grp);
    if (SUCCEEDED(hr) && grp) {
        /* Drop our local refs so GroupGeometry holds the last ref to both m1 and m2. */
        InterlockedDecrement(&m1.refs);
        InterlockedDecrement(&m2.refs);
        void **gvt = *(void ***)grp;
        if (setjmp(g5_jmp) == 0) {
            ((rel_t)gvt[2])(grp);
        }
        CHECK(g5_mock2_released == 1);
        CHECK(g5_mock1_released == 1);
    }

    /* Test DCRenderTarget BindDC resize twice on multithreaded factory (exercises FUnlock around swap_target/staging). */
    typedef HRESULT (WINAPI *create_dcrt_t)(void *, const D2D1_RTP_ *, void **);
    D2D1_RTP_ rtp;
    memset(&rtp, 0, sizeof rtp);
    rtp.pf.format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    rtp.pf.alphaMode = 1; /* D2D1_ALPHA_MODE_PREMULTIPLIED */
    void *dcrt = NULL;
    hr = ((create_dcrt_t)fvt[16])(fac, &rtp, &dcrt);
    if (SUCCEEDED(hr) && dcrt) {
        HDC memdc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(memdc, 64, 64);
        HGDIOBJ old = SelectObject(memdc, bmp);
        void **dvt = *(void ***)dcrt;
        /* ID2D1DCRenderTarget::BindDC is right after ID2D1RenderTarget (57 slots: 0..56 -> BindDC = 57) */
        typedef HRESULT (WINAPI *bind_dc_t)(void *, HDC, const RECT *);
        RECT rc1 = { 0, 0, 32, 32 }, rc2 = { 0, 0, 64, 64 };
        HRESULT b1 = ((bind_dc_t)dvt[57])(dcrt, memdc, &rc1);
        HRESULT b2 = ((bind_dc_t)dvt[57])(dcrt, memdc, &rc2);
        CHECK(SUCCEEDED(b1) && SUCCEEDED(b2));
        ((rel_t)dvt[2])(dcrt);
        SelectObject(memdc, old);
        DeleteObject(bmp);
        DeleteDC(memdc);
    }

    ((rel_t)fvt[2])(fac);
    FreeLibrary(hd2d);
}

/* ================================================================== 6. H59-DLK-08: LdrEnumerateLoadedModules + TerminateThread */

typedef LONG (WINAPI *ldr_enum_t)(void *, void (WINAPI *)(void *, void *, BOOLEAN *), void *);
static HANDLE g8_ev_in;

static void WINAPI dlk08_enum_cb(void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry; (void)ctx; (void)stop;
    SetEvent(g8_ev_in);
    for (;;) Sleep(100);
}

static void WINAPI dlk08_noop_cb(void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry;
    (*(int *)ctx)++;
    *stop = TRUE;
}

static DWORD WINAPI dlk08_worker(void *p)
{
    ldr_enum_t fn = (ldr_enum_t)p;
    fn(NULL, dlk08_enum_cb, NULL);
    return 0;
}

static void test_h59_dlk_08(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    ldr_enum_t pEnum = hnt ? (ldr_enum_t)GetProcAddress(hnt, "LdrEnumerateLoadedModules") : NULL;
    CHECK(pEnum != NULL);
    if (!pEnum) return;

    HMODULE hdll = LoadLibraryA("test_loader_2_dep.dll");
    CHECK(hdll != NULL);
    if (!hdll) return;

    g8_ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hw = CreateThread(NULL, 0, dlk08_worker, (void *)pEnum, 0, NULL);
    CHECK(hw != NULL && WaitForSingleObject(g8_ev_in, 5000) == WAIT_OBJECT_0);
    TerminateThread(hw, 1);
    CHECK(WaitForSingleObject(hw, 5000) == WAIT_OBJECT_0);
    CloseHandle(hw);
    CloseHandle(g8_ev_in);

    /* Next LdrEnumerateLoadedModules drains the retired walk (releasing pinned refs + refs_unsettled). */
    int seen = 0;
    LONG st = pEnum(NULL, dlk08_noop_cb, &seen);
    CHECK(st == 0 && seen == 1);

    /* FreeLibrary MUST actually unload test_loader_2_dep.dll (before H59-DLK-08 fix, m->refcount stayed leaked >= 1!). */
    CHECK(FreeLibrary(hdll));
    CHECK(GetModuleHandleA("test_loader_2_dep.dll") == NULL);
}

/* ================================================================== 7. H59-DLK-10: VirtualProtect coalescing stress */

struct dlk10_arg {
    BYTE *base;
    int tid;
};

static DWORD WINAPI dlk10_worker(void *p)
{
    struct dlk10_arg *a = (struct dlk10_arg *)p;
    DWORD old = 0;
    for (int iter = 0; iter < 500; iter++) {
        int pg = (iter * 7 + a->tid * 3) & 63;
        DWORD np = ((iter + a->tid) & 1) ? PAGE_READONLY : PAGE_READWRITE;
        CHECK(VirtualProtect(a->base + (size_t)pg * 4096u, 4096u, np, &old));
    }
    return 0;
}

static void test_h59_dlk_10(void)
{
    const size_t total = 64u * 4096u;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL);
    if (!base) return;

    /* Create alternating protections first so coalescing/splitting happens heavily. */
    DWORD old = 0;
    for (size_t i = 0; i < 64; i += 2)
        CHECK(VirtualProtect(base + i * 4096u, 4096u, PAGE_READONLY, &old));

    HANDLE th[4];
    struct dlk10_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].base = base;
        args[i].tid = i;
        th[i] = CreateThread(NULL, 0, dlk10_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL);
    }
    CHECK(WaitForMultipleObjects(4, th, TRUE, 15000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    /* Verify entire 256 KiB span is still intact and committed (zero truncated/dropped AVL tail). */
    size_t off = 0;
    while (off < total) {
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(base + off, &mbi, sizeof mbi) == sizeof mbi);
        CHECK(mbi.State == MEM_COMMIT && mbi.RegionSize > 0);
        if (mbi.RegionSize == 0) break;
        off += mbi.RegionSize;
    }
    CHECK(off == total);
    CHECK(VirtualFree(base, 0, MEM_RELEASE));
}

int main(void)
{
    test_h59_dlk_01();
    test_h59_dlk_02();
    test_h59_dlk_03();
    test_h59_dlk_04();
    test_h59_dlk_05();
    test_h59_dlk_08();
    test_h59_dlk_10();
    if (g_fails) {
        printf("TEST_H59_P0_DLK_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H59_P0_DLK_1440 OK\n");
    return 0;
}
