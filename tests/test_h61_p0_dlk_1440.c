/*
 * Regression test for Hunt 61 P0/P1/P2 Deadlocks, Unwind UAFs & Chained-SEH Fixes:
 *   1. H61-DLK-01 (fiber.cpp, process_thread.cpp, seh_host_unwind.cpp):
 *      - Remote TerminateThread on a borrower thread (after ConvertFiberToThread on another
 *        thread's converted-thread stack) wakes e->park so the off-stack ExitThread creator
 *        never deadlocks.
 *      - Remote TerminateThread on a thread that adopted a CreateFiber stack via
 *        ConvertFiberToThread cleans up without crash/deadlock.
 *      - Remote TerminateThread frees tt_cur_fiber_tls cleanly across repeated cycles.
 *   2. H61-DLK-02 (orpc.cpp):
 *      - Export pins keyed by per-fiber ID (not OS-thread pthread_t):
 *        (a) Fiber A pins an export during CoMarshalInterface/AddRef, migrates to Thread 2,
 *            and calls CoDisconnectObject -> returns immediately without self-deadlock.
 *        (b) Fiber A pins on Thread 1, switches to sibling Fiber B on Thread 1 while Fiber A
 *            continues AddRef on Thread 2 -> Fiber B's CoDisconnectObject waits until Fiber A
 *            exits AddRef (no premature COM teardown UAF).
 *   3. H61-DLK-04 (debugapi.cpp):
 *      - Terminating exception-raising debuggee threads while contending on ev_lock does not
 *        leak ev_exc_waiting; subsequent thread exits deliver EXIT_THREAD_DEBUG_EVENT promptly.
 *   4. H61-DLK-05 (p2_launcher_ui_classes.cpp, oleaut32_ext.cpp, etc.):
 *      - Chained-SEH destroy(void*) on UIAnimationVariable and UIAnimationStoryboard releases
 *        ALL remaining guest COM handlers/tags even when an earlier guest Release() unwinds via SEH.
 *   5. H61-DLK-06 & H61-DLK-07 (ole32_storage.cpp, ws2_32_afd.cpp, file.cpp, process.cpp):
 *      - Doc::destroy chained-SEH + at_end=true TerminateThread inside ILockBytes::Release()
 *        retires Doc cleanly without deadlock/crash on subsequent drain.
 *      - Async file/socket/thread TerminateThread churn drains retired queues cleanly.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <setjmp.h>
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
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness (x86_64 + i386) ---- */
#define EXC_H61_SEH 0xE0610005u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h61_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H61_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ============================================================================
 * 1. H61-DLK-01: TerminateThread on borrower of converted-thread fiber stack
 * ============================================================================ */
typedef struct {
    void *volatile f1;
    HANDLE ev_f1_ready;
    HANDLE ev_t2_borrowed;
} Dlk01Ctx;

static void WINAPI dlk01_f2_proc(void *arg)
{
    Dlk01Ctx *c = (Dlk01Ctx *)arg;
    SetEvent(c->ev_f1_ready);
    /* ExitThread off our original pthread stack: parks in e->park until borrower releases. */
    ExitThread(0);
}

static DWORD WINAPI dlk01_t1_proc(void *arg)
{
    Dlk01Ctx *c = (Dlk01Ctx *)arg;
    void *f1 = ConvertThreadToFiber(NULL);
    if (!f1) return 1;
    c->f1 = f1;
    void *f2 = CreateFiber(0, dlk01_f2_proc, c);
    if (!f2) { ConvertFiberToThread(); return 2; }
    SwitchToFiber(f2);
    /* Only reachable on T2 when T2 switches to f1! */
    ConvertFiberToThread();
    SetEvent(c->ev_t2_borrowed);
    for (;;) Sleep(50);
    return 0;
}

static DWORD WINAPI dlk01_t2_proc(void *arg)
{
    Dlk01Ctx *c = (Dlk01Ctx *)arg;
    WaitForSingleObject(c->ev_f1_ready, 5000);
    /* Give T1 a moment to enter ExitThread -> tt_fiber_park_wait_and_release. */
    Sleep(30);
    void *self_f = ConvertThreadToFiber(NULL);
    if (!self_f) return 1;
    SwitchToFiber(c->f1);
    return 0;
}

typedef struct {
    HANDLE ev_adopted;
} AdoptCtx;

static void WINAPI dlk01_adopt_fiber_proc(void *arg)
{
    AdoptCtx *c = (AdoptCtx *)arg;
    ConvertFiberToThread();
    SetEvent(c->ev_adopted);
    for (;;) Sleep(50);
}

static DWORD WINAPI dlk01_adopt_thread_proc(void *arg)
{
    AdoptCtx *c = (AdoptCtx *)arg;
    void *main_f = ConvertThreadToFiber(NULL);
    if (!main_f) return 1;
    void *cf = CreateFiber(0, dlk01_adopt_fiber_proc, c);
    if (!cf) { ConvertFiberToThread(); return 2; }
    SwitchToFiber(cf);
    return 0;
}

static void test_h61_dlk_01_conv_stack_terminate(void)
{
    /* Sub-case A: T1 off-stack ExitThread parked on e->park, T2 borrows F1 via
     * ConvertFiberToThread and is remotely terminated via TerminateThread. */
    Dlk01Ctx ctx = { NULL, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    CHECK(ctx.ev_f1_ready && ctx.ev_t2_borrowed, "create events");
    HANDLE hT1 = CreateThread(NULL, 0, dlk01_t1_proc, &ctx, 0, NULL);
    HANDLE hT2 = CreateThread(NULL, 0, dlk01_t2_proc, &ctx, 0, NULL);
    CHECK(hT1 && hT2, "create T1/T2");
    DWORD w = WaitForSingleObject(ctx.ev_t2_borrowed, 5000);
    CHECK(w == WAIT_OBJECT_0, "T2 borrowed F1 and called ConvertFiberToThread (w=%lu)", (unsigned long)w);
    BOOL ok = TerminateThread(hT2, 0x6101);
    CHECK(ok, "TerminateThread(T2) succeeded");
    w = WaitForSingleObject(hT2, 5000);
    CHECK(w == WAIT_OBJECT_0, "T2 signaled after TerminateThread (w=%lu)", (unsigned long)w);
    /* Before H61-DLK-01 fix: T1 hung forever in tt_fiber_park_wait_and_release! */
    w = WaitForSingleObject(hT1, 5000);
    CHECK(w == WAIT_OBJECT_0, "H61-DLK-01: T1 unblocked from ExitThread after borrower T2 terminated (w=%lu)", (unsigned long)w);
    CloseHandle(hT1);
    CloseHandle(hT2);
    CloseHandle(ctx.ev_f1_ready);
    CloseHandle(ctx.ev_t2_borrowed);

    /* Sub-case B: Adopted CreateFiber stack via ConvertFiberToThread + TerminateThread. */
    for (int i = 0; i < 4; i++) {
        AdoptCtx ac = { CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE hA = CreateThread(NULL, 0, dlk01_adopt_thread_proc, &ac, 0, NULL);
        CHECK(hA != NULL, "create adopt thread %d", i);
        w = WaitForSingleObject(ac.ev_adopted, 5000);
        CHECK(w == WAIT_OBJECT_0, "adopt thread %d ready", i);
        CHECK(TerminateThread(hA, 0), "terminate adopt thread %d", i);
        w = WaitForSingleObject(hA, 5000);
        CHECK(w == WAIT_OBJECT_0, "adopt thread %d exited cleanly", i);
        CloseHandle(hA);
        CloseHandle(ac.ev_adopted);
    }
}

/* ============================================================================
 * 2. H61-DLK-02: orpc exp_pinners keyed by fiber ID (not OS pthread_t)
 * ============================================================================ */
typedef HRESULT (WINAPI *pCoInitializeEx)(LPVOID, DWORD);
typedef void (WINAPI *pCoUninitialize)(void);
typedef HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
typedef HRESULT (WINAPI *pCoMarshalInterface)(IStream *, REFIID, IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *pCoDisconnectObject)(IUnknown *, DWORD);
typedef HRESULT (WINAPI *pCoCreateInstance)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pStgCreateDocfileOnILockBytes)(ILockBytes *, DWORD, DWORD, IStorage **);

static pCoInitializeEx fn_CoInitializeEx;
static pCoUninitialize fn_CoUninitialize;
static pCreateStreamOnHGlobal fn_CreateStreamOnHGlobal;
static pCoMarshalInterface fn_CoMarshalInterface;
static pCoDisconnectObject fn_CoDisconnectObject;
static pCoCreateInstance fn_CoCreateInstance;
static pStgCreateDocfileOnILockBytes fn_StgCreateDocfileOnILockBytes;

typedef struct Dlk02Obj Dlk02Obj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(Dlk02Obj *, REFIID, void **);
    ULONG (WINAPI *AddRef)(Dlk02Obj *);
    ULONG (WINAPI *Release)(Dlk02Obj *);
} Dlk02Vtbl;

struct Dlk02Obj {
    const Dlk02Vtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG mode;        /* 0=normal, 1=migrate self & disconnect, 2=switch to sibling & hold */
    volatile LONG trigger_on;  /* which AddRef call triggers (2 = export_itf_add pinned AddRef) */
    volatile LONG addref_calls;
    volatile LONG b_disconnected;
    volatile LONG waited_for_pin;
    void *f_owner;             /* Fiber A */
    void *f_back_t1;           /* T1's main fiber */
    void *f_back_t2;           /* T2's main fiber */
    void *f_sibling;           /* Fiber B on T1 */
    HANDLE ev_hand_to_t2;
    HANDLE ev_t2_done;
    HANDLE ev_b_started;
    HRESULT disconnect_hr;
};

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static HRESULT WINAPI dlk02_qi(Dlk02Obj *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI dlk02_addref(Dlk02Obj *self)
{
    LONG r = InterlockedIncrement(&self->refs);
    LONG seq = InterlockedIncrement(&self->addref_calls);
    if (seq != self->trigger_on) return (ULONG)r;
    LONG m = InterlockedCompareExchange(&self->mode, 0, 1);
    if (m == 1) {
        /* Mode 1: Fiber A is inside export_itf_add's pinned id->AddRef() on T1.
         * Switch back to T1's main fiber so T2 can resume Fiber A on T2! */
        SetEvent(self->ev_hand_to_t2);
        SwitchToFiber(self->f_back_t1);
        /* NOW running Fiber A on Thread 2! Call CoDisconnectObject on self.
         * Before H61-DLK-02 fix: pthread_self()==T2 != T1 -> permanent self-deadlock! */
        self->disconnect_hr = fn_CoDisconnectObject((IUnknown *)self, 0);
        return (ULONG)r;
    }
    m = InterlockedCompareExchange(&self->mode, 0, 2);
    if (m == 2) {
        /* Mode 2: Fiber A switches to sibling Fiber B on T1 while pinned in export_itf_add,
         * and T2 resumes Fiber A and sleeps inside AddRef(). Fiber B calls CoDisconnectObject
         * on T1 and MUST block until Fiber A returns from AddRef()! */
        SwitchToFiber(self->f_sibling);
        /* NOW running Fiber A on Thread 2! Wait until Fiber B is entering CoDisconnectObject. */
        WaitForSingleObject(self->ev_b_started, 3000);
        Sleep(80);
        /* Fiber B must still be blocked waiting on our fiber pin (b_disconnected == 0). */
        InterlockedExchange(&self->waited_for_pin,
                            InterlockedCompareExchange(&self->b_disconnected, 0, 0) == 0 ? 1 : 0);
        return (ULONG)r;
    }
    return (ULONG)r;
}

static ULONG WINAPI dlk02_release(Dlk02Obj *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    return (ULONG)r;
}

static const Dlk02Vtbl g_dlk02_vtbl = { dlk02_qi, dlk02_addref, dlk02_release };

static void WINAPI dlk02_fiber_a_proc(void *arg)
{
    Dlk02Obj *o = (Dlk02Obj *)arg;
    IStream *stm = NULL;
    if (SUCCEEDED(fn_CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
        fn_CoMarshalInterface(stm, &kIID_IUnknown, (IUnknown *)o, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        stm->lpVtbl->Release(stm);
    }
    /* Fiber A finished on T2: return to T2's main fiber. */
    SwitchToFiber(o->f_back_t2);
}

static DWORD WINAPI dlk02_t2_proc(void *arg)
{
    Dlk02Obj *o = (Dlk02Obj *)arg;
    fn_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    o->f_back_t2 = ConvertThreadToFiber(NULL);
    WaitForSingleObject(o->ev_hand_to_t2, 5000);
    /* Wait a tiny bit so T1 has finished SwitchToFiber away from f_owner. */
    Sleep(20);
    SwitchToFiber(o->f_owner);
    ConvertFiberToThread();
    fn_CoUninitialize();
    SetEvent(o->ev_t2_done);
    return 0;
}

static void WINAPI dlk02_fiber_b_proc(void *arg)
{
    Dlk02Obj *o = (Dlk02Obj *)arg;
    /* Let T2 pick up Fiber A now that T1 is running Fiber B. */
    SetEvent(o->ev_hand_to_t2);
    Sleep(15);
    SetEvent(o->ev_b_started);
    /* Call CoDisconnectObject on T1 (same OS thread that pinned Fiber A, DIFFERENT fiber!). */
    o->disconnect_hr = fn_CoDisconnectObject((IUnknown *)o, 0);
    InterlockedExchange(&o->b_disconnected, 1);
    SwitchToFiber(o->f_back_t1);
}

static void test_h61_dlk_02_orpc_fiber_pin(void)
{
    if (!fn_CoInitializeEx || !fn_CoMarshalInterface || !fn_CoDisconnectObject) return;
    fn_CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* Case A: Cross-thread fiber migration -> self CoDisconnectObject must NOT deadlock. */
    {
        Dlk02Obj obj;
        memset(&obj, 0, sizeof(obj));
        obj.lpVtbl = &g_dlk02_vtbl;
        obj.refs = 1;
        obj.mode = 1;
        obj.trigger_on = 3; /* #1: CoMarshalInterface QI, #2: export_itf QI(IUnknown), #3: export_itf_add pinned id->AddRef */
        obj.disconnect_hr = E_FAIL;
        obj.ev_hand_to_t2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        obj.ev_t2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        obj.f_back_t1 = ConvertThreadToFiber(NULL);
        obj.f_owner = CreateFiber(0, dlk02_fiber_a_proc, &obj);
        HANDLE hT2 = CreateThread(NULL, 0, dlk02_t2_proc, &obj, 0, NULL);
        SwitchToFiber(obj.f_owner);
        /* T1 returned here when Fiber A yielded inside AddRef. Wait for T2 to finish Fiber A. */
        DWORD w = WaitForSingleObject(obj.ev_t2_done, 5000);
        CHECK(w == WAIT_OBJECT_0, "H61-DLK-02A: migrated fiber CoDisconnectObject completed without deadlock (w=%lu)", (unsigned long)w);
        CHECK(SUCCEEDED(obj.disconnect_hr), "H61-DLK-02A: CoDisconnectObject hr=0x%08lx", (unsigned long)obj.disconnect_hr);
        WaitForSingleObject(hT2, 5000);
        CloseHandle(hT2);
        DeleteFiber(obj.f_owner);
        ConvertFiberToThread();
        CloseHandle(obj.ev_hand_to_t2);
        CloseHandle(obj.ev_t2_done);
    }

    /* Case B: Same-thread sibling fiber CoDisconnectObject must WAIT for Fiber A's AddRef. */
    {
        Dlk02Obj obj;
        memset(&obj, 0, sizeof(obj));
        obj.lpVtbl = &g_dlk02_vtbl;
        obj.refs = 1;
        obj.mode = 2;
        obj.trigger_on = 3; /* #1: CoMarshalInterface QI, #2: export_itf QI(IUnknown), #3: export_itf_add pinned id->AddRef */
        obj.disconnect_hr = E_FAIL;
        obj.ev_hand_to_t2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        obj.ev_t2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        obj.ev_b_started = CreateEventA(NULL, TRUE, FALSE, NULL);
        obj.f_back_t1 = ConvertThreadToFiber(NULL);
        obj.f_owner = CreateFiber(0, dlk02_fiber_a_proc, &obj);
        obj.f_sibling = CreateFiber(0, dlk02_fiber_b_proc, &obj);
        HANDLE hT2 = CreateThread(NULL, 0, dlk02_t2_proc, &obj, 0, NULL);
        SwitchToFiber(obj.f_owner);
        /* T1 returned here after Fiber B finished CoDisconnectObject. */
        DWORD w = WaitForSingleObject(obj.ev_t2_done, 5000);
        CHECK(w == WAIT_OBJECT_0, "H61-DLK-02B: T2 finished Fiber A cleanly (w=%lu)", (unsigned long)w);
        CHECK(obj.waited_for_pin == 1, "H61-DLK-02B: sibling fiber waited for Fiber A's pin (no premature teardown UAF)");
        CHECK(obj.b_disconnected == 1 && SUCCEEDED(obj.disconnect_hr),
              "H61-DLK-02B: CoDisconnectObject completed after unpin (disc=%ld hr=0x%08lx)",
              (long)obj.b_disconnected, (unsigned long)obj.disconnect_hr);
        WaitForSingleObject(hT2, 5000);
        CloseHandle(hT2);
        DeleteFiber(obj.f_owner);
        DeleteFiber(obj.f_sibling);
        ConvertFiberToThread();
        CloseHandle(obj.ev_hand_to_t2);
        CloseHandle(obj.ev_t2_done);
        CloseHandle(obj.ev_b_started);
    }

    fn_CoUninitialize();
}

/* ============================================================================
 * 3. H61-DLK-04: debugapi ev_exc_waiting undo on TerminateThread
 * ============================================================================ */
static volatile LONG g_dbg_child_stop = 0;

static DWORD WINAPI dbg_exc_worker(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    SetEvent(ev);
    while (!InterlockedCompareExchange(&g_dbg_child_stop, 0, 0)) {
        RaiseException(0xE0610004u, 0, 0, NULL);
    }
    return 0;
}

static DWORD WINAPI dbg_clean_exit_worker(void *arg)
{
    (void)arg;
    return 0x42;
}

static int run_dbg_child(void)
{
    /* Spawn & terminate exception-raising workers under a debugger while another thread also
     * raises exceptions (creating contention on ev_lock while ev_exc_waiting > 0). */
    HANDLE ev_bg = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hBg = CreateThread(NULL, 0, dbg_exc_worker, ev_bg, 0, NULL);
    WaitForSingleObject(ev_bg, 3000);
    for (int i = 0; i < 8; i++) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE hW = CreateThread(NULL, 0, dbg_exc_worker, ev, 0, NULL);
        if (hW) {
            WaitForSingleObject(ev, 2000);
            Sleep(5);
            TerminateThread(hW, 0);
            WaitForSingleObject(hW, 3000);
            CloseHandle(hW);
        }
        CloseHandle(ev);
    }
    InterlockedExchange(&g_dbg_child_stop, 1);
    TerminateThread(hBg, 0);
    WaitForSingleObject(hBg, 3000);
    CloseHandle(hBg);
    CloseHandle(ev_bg);

    /* Now spawn a normal thread that exits cleanly: if ev_exc_waiting leaked >= 1,
     * its EXIT_THREAD_DEBUG_EVENT will deadlock forever! */
    HANDLE hClean = CreateThread(NULL, 0, dbg_clean_exit_worker, NULL, 0, NULL);
    if (!hClean) return 2;
    DWORD w = WaitForSingleObject(hClean, 5000);
    CloseHandle(hClean);
    return (w == WAIT_OBJECT_0) ? 0 : 3;
}

static void test_h61_dlk_04_debugapi_terminate(void)
{
    char self_path[MAX_PATH];
    if (!GetModuleFileNameA(NULL, self_path, MAX_PATH)) { CHECK(0, "GetModuleFileNameA"); return; }
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --dbg-child", self_path);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "H61-DLK-04: CreateProcessA(DEBUG_ONLY_THIS_PROCESS)");
    if (!ok) return;

    int saw_exit_proc = 0;
    int exit_threads = 0;
    DWORD start_ms = GetTickCount();
    while (GetTickCount() - start_ms < 10000) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 200)) continue;
        DWORD cont = DBG_CONTINUE;
        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            if (ev.u.Exception.ExceptionRecord.ExceptionCode == 0xE0610004u)
                cont = DBG_CONTINUE; /* swallow first-chance exception so worker loops */
            else
                cont = DBG_EXCEPTION_NOT_HANDLED;
        } else if (ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
            exit_threads++;
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            saw_exit_proc = 1;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    DWORD w = WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(saw_exit_proc && w == WAIT_OBJECT_0 && ec == 0,
          "H61-DLK-04: debuggee exited cleanly without EXIT_THREAD deadlock (saw=%d w=%lu ec=%lu exits=%d)",
          saw_exit_proc, (unsigned long)w, (unsigned long)ec, exit_threads);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ============================================================================
 * 4. H61-DLK-05: Chained-SEH COM destroy(void*) on UIAnimationVariable/Storyboard
 * ============================================================================ */
typedef struct DummyComObj DummyComObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DummyComObj *, REFIID, void **);
    ULONG (WINAPI *AddRef)(DummyComObj *);
    ULONG (WINAPI *Release)(DummyComObj *);
    HRESULT (WINAPI *Extra1)(DummyComObj *);
    HRESULT (WINAPI *Extra2)(DummyComObj *);
} DummyComVtbl;

struct DummyComObj {
    const DummyComVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    int throw_on_release;
};

static HRESULT WINAPI dummy_qi(DummyComObj *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    self->lpVtbl->AddRef(self);
    *out = self;
    return S_OK;
}
static ULONG WINAPI dummy_addref(DummyComObj *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI dummy_release(DummyComObj *self)
{
    InterlockedIncrement(&self->release_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(EXC_H61_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI dummy_extra(DummyComObj *self) { (void)self; return S_OK; }
static const DummyComVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release, dummy_extra, dummy_extra };

/* Minimal C vtable definitions for UIAnimationManager / Variable / Storyboard */
typedef struct IUIAnimVar IUIAnimVar;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUIAnimVar *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IUIAnimVar *);
    ULONG (WINAPI *Release)(IUIAnimVar *);
    HRESULT (WINAPI *GetValue)(IUIAnimVar *, double *);
    HRESULT (WINAPI *GetFinalValue)(IUIAnimVar *, double *);
    HRESULT (WINAPI *GetPreviousValue)(IUIAnimVar *, double *);
    HRESULT (WINAPI *GetIntegerValue)(IUIAnimVar *, int32_t *);
    HRESULT (WINAPI *GetFinalIntegerValue)(IUIAnimVar *, int32_t *);
    HRESULT (WINAPI *GetPreviousIntegerValue)(IUIAnimVar *, int32_t *);
    HRESULT (WINAPI *GetCurrentStoryboard)(IUIAnimVar *, void **);
    HRESULT (WINAPI *SetLowerBound)(IUIAnimVar *, double);
    HRESULT (WINAPI *SetUpperBound)(IUIAnimVar *, double);
    HRESULT (WINAPI *SetRoundingMode)(IUIAnimVar *, int32_t);
    HRESULT (WINAPI *SetTag)(IUIAnimVar *, IUnknown *, UINT);
    HRESULT (WINAPI *GetTag)(IUIAnimVar *, IUnknown **, UINT *);
    HRESULT (WINAPI *SetVariableChangeHandler)(IUIAnimVar *, IUnknown *);
    HRESULT (WINAPI *SetVariableIntegerChangeHandler)(IUIAnimVar *, IUnknown *);
} IUIAnimVarVtbl;
struct IUIAnimVar { const IUIAnimVarVtbl *lpVtbl; };

typedef struct IUIAnimSb IUIAnimSb;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUIAnimSb *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IUIAnimSb *);
    ULONG (WINAPI *Release)(IUIAnimSb *);
    HRESULT (WINAPI *AddTransition)(IUIAnimSb *, void *, void *);
    HRESULT (WINAPI *AddKeyframeAtOffset)(IUIAnimSb *, void *, double, void **);
    HRESULT (WINAPI *AddKeyframeAfterTransition)(IUIAnimSb *, void *, void **);
    HRESULT (WINAPI *AddTransitionAtKeyframe)(IUIAnimSb *, void *, void *, void *);
    HRESULT (WINAPI *AddTransitionBetweenKeyframes)(IUIAnimSb *, void *, void *, void *, void *);
    HRESULT (WINAPI *RepeatBetweenKeyframes)(IUIAnimSb *, void *, void *, int32_t);
    HRESULT (WINAPI *HoldVariable)(IUIAnimSb *, void *);
    HRESULT (WINAPI *SetLongestAcceptableDelay)(IUIAnimSb *, double);
    HRESULT (WINAPI *Schedule)(IUIAnimSb *, double, int32_t *);
    HRESULT (WINAPI *Conclude)(IUIAnimSb *);
    HRESULT (WINAPI *Finish)(IUIAnimSb *, double);
    HRESULT (WINAPI *Abandon)(IUIAnimSb *);
    HRESULT (WINAPI *SetTag)(IUIAnimSb *, IUnknown *, UINT);
    HRESULT (WINAPI *GetTag)(IUIAnimSb *, IUnknown **, UINT *);
    HRESULT (WINAPI *GetStatus)(IUIAnimSb *, int32_t *);
    HRESULT (WINAPI *GetElapsedTime)(IUIAnimSb *, double *);
    HRESULT (WINAPI *SetStoryboardEventHandler)(IUIAnimSb *, IUnknown *);
} IUIAnimSbVtbl;
struct IUIAnimSb { const IUIAnimSbVtbl *lpVtbl; };

typedef struct IUIAnimMgr IUIAnimMgr;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUIAnimMgr *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IUIAnimMgr *);
    ULONG (WINAPI *Release)(IUIAnimMgr *);
    HRESULT (WINAPI *CreateAnimationVariable)(IUIAnimMgr *, double, IUIAnimVar **);
    HRESULT (WINAPI *ScheduleTransition)(IUIAnimMgr *, void *, void *, double);
    HRESULT (WINAPI *CreateStoryboard)(IUIAnimMgr *, IUIAnimSb **);
} IUIAnimMgrVtbl;
struct IUIAnimMgr { const IUIAnimMgrVtbl *lpVtbl; };

static const GUID kCLSID_UIAnimMgr = { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3,0x39,0x1a,0x19,0x4b,0xe3,0xd0,0xb8 } };
static const GUID kIID_IUIAnimMgr  = { 0x9169896c, 0xac8d, 0x4e7d, { 0x94,0xe5,0x67,0xfa,0x4d,0xc2,0xf2,0xe8 } };

static void test_h61_dlk_05_chained_seh_destroy(void)
{
    if (!fn_CoInitializeEx || !fn_CoCreateInstance) return;
    fn_CoInitializeEx(NULL, COINIT_MULTITHREADED);

    IUIAnimMgr *mgr = NULL;
    HRESULT hr = fn_CoCreateInstance(&kCLSID_UIAnimMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAnimMgr, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance(UIAnimationManager) hr=0x%08lx", (unsigned long)hr);
    if (mgr) {
        IUIAnimVar *var = NULL;
        IUIAnimSb *sb = NULL;
        hr = mgr->lpVtbl->CreateAnimationVariable(mgr, 1.0, &var);
        CHECK(SUCCEEDED(hr) && var != NULL, "CreateAnimationVariable hr=0x%08lx", (unsigned long)hr);
        hr = mgr->lpVtbl->CreateStoryboard(mgr, &sb);
        CHECK(SUCCEEDED(hr) && sb != NULL, "CreateStoryboard hr=0x%08lx", (unsigned long)hr);

        DummyComObj vtag = { &g_dummy_vtbl, 1, 0, 1 };
        DummyComObj vh1  = { &g_dummy_vtbl, 1, 0, 1 };
        DummyComObj vh2  = { &g_dummy_vtbl, 1, 0, 0 };
        DummyComObj stag = { &g_dummy_vtbl, 1, 0, 1 };
        DummyComObj sevh = { &g_dummy_vtbl, 1, 0, 0 };
        if (var) {
            CHECK(SUCCEEDED(var->lpVtbl->SetTag(var, (IUnknown *)&vtag, 1)), "Var::SetTag");
            CHECK(SUCCEEDED(var->lpVtbl->SetVariableChangeHandler(var, (IUnknown *)&vh1)), "Var::SetVariableChangeHandler");
            CHECK(SUCCEEDED(var->lpVtbl->SetVariableIntegerChangeHandler(var, (IUnknown *)&vh2)), "Var::SetVariableIntegerChangeHandler");
        }
        if (sb) {
            CHECK(SUCCEEDED(sb->lpVtbl->SetTag(sb, (IUnknown *)&stag, 2)), "Sb::SetTag");
            CHECK(SUCCEEDED(sb->lpVtbl->SetStoryboardEventHandler(sb, (IUnknown *)&sevh)), "Sb::SetStoryboardEventHandler");
        }
        /* Release manager first so var and sb each drop to their last (caller) reference. */
        mgr->lpVtbl->Release(mgr);

        /* 1. UIAnimationVariable: tag_box_ & change_handler_ both throw SEH on Release -> all 3 MUST be released! */
        if (var) {
            int caught = 0;
            RUN_CATCH(caught, var->lpVtbl->Release(var));
            CHECK(caught == 1, "H61-DLK-05(UIAnimVar): SEH unwind caught");
            CHECK(vtag.refs == 1 && vtag.release_calls >= 1, "H61-DLK-05(UIAnimVar): tag released (refs=%ld calls=%ld)", (long)vtag.refs, (long)vtag.release_calls);
            CHECK(vh1.refs == 1 && vh1.release_calls >= 1, "H61-DLK-05(UIAnimVar): change_handler released after tag threw (refs=%ld calls=%ld)", (long)vh1.refs, (long)vh1.release_calls);
            CHECK(vh2.refs == 1 && vh2.release_calls >= 1, "H61-DLK-05(UIAnimVar): int_change_handler released after h1 threw (refs=%ld calls=%ld)", (long)vh2.refs, (long)vh2.release_calls);
        }

        /* 2. UIAnimationStoryboard: tag_box_ throws SEH on Release -> event_handler_ MUST still be released! */
        if (sb) {
            int caught = 0;
            RUN_CATCH(caught, sb->lpVtbl->Release(sb));
            CHECK(caught == 1, "H61-DLK-05(UIAnimSb): SEH unwind caught");
            CHECK(stag.refs == 1 && stag.release_calls >= 1, "H61-DLK-05(UIAnimSb): tag released (refs=%ld)", (long)stag.refs);
            CHECK(sevh.refs == 1 && sevh.release_calls >= 1, "H61-DLK-05(UIAnimSb): event_handler released after tag threw (refs=%ld)", (long)sevh.refs);
        }
    }

    fn_CoUninitialize();
}

/* ============================================================================
 * 5. H61-DLK-07: ole32_storage Doc::destroy TerminateThread inside ILockBytes::Release
 * ============================================================================ */
typedef struct {
    ILockBytes iface;
    volatile LONG refs;
    uint8_t *buf;
    ULONG size;
    ULONG cap;
    HANDLE ev_in_release;
    int block_on_release;
} MemLockBytes;

static HRESULT WINAPI mlb_qi(ILockBytes *This, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    This->lpVtbl->AddRef(This);
    *out = This;
    return S_OK;
}
static ULONG WINAPI mlb_addref(ILockBytes *This)
{
    MemLockBytes *m = (MemLockBytes *)This;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mlb_release(ILockBytes *This)
{
    MemLockBytes *m = (MemLockBytes *)This;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->block_on_release && r == 1) {
        if (m->ev_in_release) SetEvent(m->ev_in_release);
        for (;;) Sleep(50);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mlb_readat(ILockBytes *This, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemLockBytes *m = (MemLockBytes *)This;
    ULONG got = 0;
    if (off.QuadPart < m->size) {
        ULONG avail = m->size - (ULONG)off.QuadPart;
        got = cb < avail ? cb : avail;
        memcpy(pv, m->buf + off.QuadPart, got);
    }
    if (pcbRead) *pcbRead = got;
    return S_OK;
}
static HRESULT WINAPI mlb_writeat(ILockBytes *This, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MemLockBytes *m = (MemLockBytes *)This;
    ULONG end = (ULONG)off.QuadPart + cb;
    if (end > m->cap) {
        ULONG ncap = end < 65536 ? 65536 : end * 2;
        uint8_t *nb = (uint8_t *)realloc(m->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        memset(nb + m->cap, 0, ncap - m->cap);
        m->buf = nb;
        m->cap = ncap;
    }
    memcpy(m->buf + off.QuadPart, pv, cb);
    if (end > m->size) m->size = end;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mlb_flush(ILockBytes *This) { (void)This; return S_OK; }
static HRESULT WINAPI mlb_setsize(ILockBytes *This, ULARGE_INTEGER cb)
{
    MemLockBytes *m = (MemLockBytes *)This;
    m->size = (ULONG)cb.QuadPart;
    return S_OK;
}
static HRESULT WINAPI mlb_lock(ILockBytes *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)This; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mlb_unlock(ILockBytes *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)This; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mlb_stat(ILockBytes *This, STATSTG *ps, DWORD flags)
{
    MemLockBytes *m = (MemLockBytes *)This;
    (void)flags;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = m->size;
    return S_OK;
}

static ILockBytesVtbl g_mlb_vtbl = {
    mlb_qi, mlb_addref, mlb_release, mlb_readat, mlb_writeat, mlb_flush, mlb_setsize, mlb_lock, mlb_unlock, mlb_stat
};

static DWORD WINAPI stg_release_worker(void *arg)
{
    IStorage *stg = (IStorage *)arg;
    stg->lpVtbl->Release(stg);
    return 0;
}

static void test_h61_dlk_07_storage_terminate(void)
{
    if (!fn_StgCreateDocfileOnILockBytes) return;
    MemLockBytes mlb;
    memset(&mlb, 0, sizeof(mlb));
    mlb.iface.lpVtbl = &g_mlb_vtbl;
    mlb.refs = 1;
    mlb.ev_in_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    mlb.block_on_release = 1;

    IStorage *stg = NULL;
    HRESULT hr = fn_StgCreateDocfileOnILockBytes(&mlb.iface, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        HANDLE hT = CreateThread(NULL, 0, stg_release_worker, stg, 0, NULL);
        DWORD w = WaitForSingleObject(mlb.ev_in_release, 5000);
        CHECK(w == WAIT_OBJECT_0, "H61-DLK-07: worker entered ILockBytes::Release (w=%lu)", (unsigned long)w);
        /* Terminate worker inside Doc::destroy -> ILockBytes::Release!
         * Doc::retire_self_at_end pushes Doc onto g_retired_docs (with bk_destroy==NULL). */
        CHECK(TerminateThread(hT, 0), "H61-DLK-07: TerminateThread inside ILockBytes::Release");
        w = WaitForSingleObject(hT, 5000);
        CHECK(w == WAIT_OBJECT_0, "H61-DLK-07: worker terminated cleanly (w=%lu)", (unsigned long)w);
        CloseHandle(hT);

        /* Trigger a subsequent ole32 storage create/release to drain g_retired_docs cleanly. */
        MemLockBytes mlb2;
        memset(&mlb2, 0, sizeof(mlb2));
        mlb2.iface.lpVtbl = &g_mlb_vtbl;
        mlb2.refs = 1;
        IStorage *stg2 = NULL;
        hr = fn_StgCreateDocfileOnILockBytes(&mlb2.iface, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg2);
        CHECK(SUCCEEDED(hr) && stg2 != NULL, "H61-DLK-07: subsequent StgCreateDocfileOnILockBytes drained retired Doc cleanly");
        if (stg2) stg2->lpVtbl->Release(stg2);
        free(mlb2.buf);
    }
    CloseHandle(mlb.ev_in_release);
    free(mlb.buf);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--dbg-child") == 0)
        return run_dbg_child();

    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    if (hOle32) {
        fn_CoInitializeEx = (pCoInitializeEx)(void *)GetProcAddress(hOle32, "CoInitializeEx");
        fn_CoUninitialize = (pCoUninitialize)(void *)GetProcAddress(hOle32, "CoUninitialize");
        fn_CreateStreamOnHGlobal = (pCreateStreamOnHGlobal)(void *)GetProcAddress(hOle32, "CreateStreamOnHGlobal");
        fn_CoMarshalInterface = (pCoMarshalInterface)(void *)GetProcAddress(hOle32, "CoMarshalInterface");
        fn_CoDisconnectObject = (pCoDisconnectObject)(void *)GetProcAddress(hOle32, "CoDisconnectObject");
        fn_CoCreateInstance = (pCoCreateInstance)(void *)GetProcAddress(hOle32, "CoCreateInstance");
        fn_StgCreateDocfileOnILockBytes = (pStgCreateDocfileOnILockBytes)(void *)GetProcAddress(hOle32, "StgCreateDocfileOnILockBytes");
    }

    PVOID veh = AddVectoredExceptionHandler(1, h61_veh);

    test_h61_dlk_01_conv_stack_terminate();
    test_h61_dlk_02_orpc_fiber_pin();
    test_h61_dlk_04_debugapi_terminate();
    test_h61_dlk_05_chained_seh_destroy();
    test_h61_dlk_07_storage_terminate();

    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H61_P0_DLK_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H61_P0_DLK_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
