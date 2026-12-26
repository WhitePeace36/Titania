/*
 * Regression test for SIB-H14A-4 Part 1:
 * Verify at_end=true UnwindUndo callbacks using tt::PlainLock across sync (FlsFree),
 * shlwapi_misc (SHGetInstanceExplorer/SHSetInstanceExplorer), msacm (FuncDrvUse &
 * acmDriverRemove), msvfw32 (ICOpenFunction & ICSendMessage), and hlink (IHlink::Navigate)
 * clean up cleanly on longjmp/SEH unwind, TerminateThread (under contention & waiter wakeup),
 * and ExitThread (free_at_thread_end TLS teardown) without deadlocking, leaking tt_nosuspend,
 * or clobbering LastError.
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    HANDLE h;
    HANDLE done;
    DWORD prev;
} SuspCheck;

static DWORD WINAPI susp_helper(void *p)
{
    SuspCheck *sc = (SuspCheck *)p;
    sc->prev = SuspendThread(sc->h);
    if (sc->prev != (DWORD)-1) ResumeThread(sc->h);
    SetEvent(sc->done);
    return 0;
}

static void check_thread_suspendable(HANDLE thr, const char *label)
{
    SuspCheck sc;
    sc.h = thr;
    sc.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    sc.prev = (DWORD)-1;
    HANDLE h = CreateThread(NULL, 0, susp_helper, &sc, 0, NULL);
    DWORD w = WaitForSingleObject(sc.done, 1000);
    CHECK(w == WAIT_OBJECT_0 && sc.prev != (DWORD)-1,
          "%s: thread not suspendable (wait=%lu prev=%lu)",
          label, (unsigned long)w, (unsigned long)sc.prev);
    if (w == WAIT_OBJECT_0) WaitForSingleObject(h, 1000);
    CloseHandle(h);
    CloseHandle(sc.done);
}

/* ============================================================================
 * 1. src/sync.cpp: fls_free_finish (longjmp, TerminateThread + contention, ExitThread)
 * ============================================================================ */

static jmp_buf g_fls_jb;
static volatile LONG g_fls_mode; /* 1=longjmp, 2=block, 3=ExitThread */
static HANDLE g_fls_entered;
static HANDLE g_fls_never;

static void WINAPI fls_cb(void *val)
{
    (void)val;
    LONG m = g_fls_mode;
    if (m == 1) {
        g_fls_mode = 0;
        longjmp(g_fls_jb, 1);
    } else if (m == 2) {
        SetEvent(g_fls_entered);
        WaitForSingleObject(g_fls_never, INFINITE);
    } else if (m == 3) {
        ExitThread(7);
    }
}

typedef struct {
    DWORD slot;
} FlsWorkerArg;

static DWORD WINAPI fls_free_worker(void *p)
{
    FlsWorkerArg *a = (FlsWorkerArg *)p;
    FlsFree(a->slot);
    return 0;
}

static volatile LONG g_fls_churn_stop;
static DWORD WINAPI fls_churn_worker(void *p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_fls_churn_stop, 0, 0)) {
        DWORD s = FlsAlloc(NULL);
        if (s != FLS_OUT_OF_INDEXES) FlsFree(s);
    }
    return 0;
}

static void test_sync_fls(HANDLE self_thr)
{
    /* 1a: longjmp out of FlsFree callback */
    DWORD slot = FlsAlloc(fls_cb);
    CHECK(slot != FLS_OUT_OF_INDEXES, "fls 1a: FlsAlloc");
    CHECK(FlsSetValue(slot, (void *)0x1234), "fls 1a: FlsSetValue");
    g_fls_mode = 1;
    if (setjmp(g_fls_jb) == 0) {
        FlsFree(slot);
        CHECK(0, "fls 1a: expected longjmp");
    }
    SetLastError(0);
    CHECK(!FlsFree(slot) && GetLastError() == ERROR_INVALID_PARAMETER,
          "fls 1a: slot not freed after unwind (le=%lu)", (unsigned long)GetLastError());
    check_thread_suspendable(self_thr, "fls 1a");

    /* 1b: TerminateThread while worker is in FlsFree callback + tls_lock contention */
    g_fls_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fls_never = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fls_churn_stop = 0;
    HANDLE churn = CreateThread(NULL, 0, fls_churn_worker, NULL, 0, NULL);

    slot = FlsAlloc(fls_cb);
    CHECK(slot != FLS_OUT_OF_INDEXES, "fls 1b: FlsAlloc");
    CHECK(FlsSetValue(slot, (void *)0x5678), "fls 1b: FlsSetValue");
    g_fls_mode = 2;
    FlsWorkerArg arg = { slot };
    HANDLE w = CreateThread(NULL, 0, fls_free_worker, &arg, 0, NULL);
    CHECK(WaitForSingleObject(g_fls_entered, 2000) == WAIT_OBJECT_0, "fls 1b: entered");

    SetLastError(0x12345678u);
    BOOL ok = TerminateThread(w, 42);
    DWORD le = GetLastError();
    CHECK(ok, "fls 1b: TerminateThread failed");
    CHECK(le == 0x12345678u, "fls 1b: LastError clobbered (0x%lx)", (unsigned long)le);
    CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "fls 1b: worker exit");
    DWORD ec = 0;
    GetExitCodeThread(w, &ec);
    CHECK(ec == 42, "fls 1b: exit code=%lu", (unsigned long)ec);
    CloseHandle(w);

    InterlockedExchange(&g_fls_churn_stop, 1);
    WaitForSingleObject(churn, 2000);
    CloseHandle(churn);

    SetLastError(0);
    CHECK(!FlsFree(slot) && GetLastError() == ERROR_INVALID_PARAMETER,
          "fls 1b: slot still stuck at FLS_CB_FREEING_ (le=%lu)", (unsigned long)GetLastError());
    check_thread_suspendable(self_thr, "fls 1b");

    /* 1c: ExitThread inside FlsFree callback (free_at_thread_end TLS teardown) */
    for (int iter = 0; iter < 4; iter++) {
        slot = FlsAlloc(fls_cb);
        CHECK(slot != FLS_OUT_OF_INDEXES, "fls 1c[%d]: FlsAlloc", iter);
        CHECK(FlsSetValue(slot, (void *)0x9abc), "fls 1c[%d]: FlsSetValue", iter);
        g_fls_mode = 3;
        arg.slot = slot;
        w = CreateThread(NULL, 0, fls_free_worker, &arg, 0, NULL);
        CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "fls 1c[%d]: ExitThread wait", iter);
        ec = 0;
        GetExitCodeThread(w, &ec);
        CHECK(ec == 7, "fls 1c[%d]: exit code=%lu", iter, (unsigned long)ec);
        CloseHandle(w);
        SetLastError(0);
        CHECK(!FlsFree(slot) && GetLastError() == ERROR_INVALID_PARAMETER,
              "fls 1c[%d]: slot not freed on ExitThread (le=%lu)", iter, (unsigned long)GetLastError());
    }
    CloseHandle(g_fls_entered);
    CloseHandle(g_fls_never);
}

/* ============================================================================
 * 2. src/shlwapi_misc.cpp: SHGetInstanceExplorer pin_undo on g_pref_mu
 * ============================================================================ */

typedef struct FakeUnk FakeUnk;
typedef struct FakeUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeUnk *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(FakeUnk *);
    ULONG   (WINAPI *Release)(FakeUnk *);
} FakeUnkVtbl;

struct FakeUnk {
    FakeUnkVtbl *lpVtbl;
    LONG refs;
    volatile LONG mode; /* 0=normal, 1=longjmp, 2=block, 3=ExitThread */
    HANDLE entered;
    HANDLE never;
    jmp_buf *jb;
};

static HRESULT WINAPI fu_qi(FakeUnk *self, const GUID *iid, void **out)
{
    (void)iid;
    InterlockedIncrement(&self->refs);
    *out = self;
    return S_OK;
}

static ULONG WINAPI fu_addref(FakeUnk *self)
{
    LONG m = self->mode;
    if (m == 1) {
        self->mode = 0;
        longjmp(*self->jb, 1);
    } else if (m == 2) {
        SetEvent(self->entered);
        WaitForSingleObject(self->never, INFINITE);
    } else if (m == 3) {
        ExitThread(9);
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG WINAPI fu_release(FakeUnk *self)
{
    return (ULONG)InterlockedDecrement(&self->refs);
}

static FakeUnkVtbl g_fu_vtbl = { fu_qi, fu_addref, fu_release };

typedef void (WINAPI *fn_SHSetInstanceExplorer)(void *);
typedef HRESULT (WINAPI *fn_SHGetInstanceExplorer)(void **);

static fn_SHGetInstanceExplorer g_sh_get_ie;
static fn_SHSetInstanceExplorer g_sh_set_ie;

static DWORD WINAPI sh_get_worker(void *p)
{
    (void)p;
    void *out = NULL;
    g_sh_get_ie(&out);
    return 0;
}

static DWORD WINAPI sh_clear_worker(void *p)
{
    HANDLE done = (HANDLE)p;
    g_sh_set_ie(NULL);
    SetEvent(done);
    return 0;
}

static void test_shlwapi_pref(HANDLE self_thr)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "shlwapi: LoadLibrary shell32");
    if (!sh) return;
    g_sh_set_ie = (fn_SHSetInstanceExplorer)GetProcAddress(sh, "SHSetInstanceExplorer");
    g_sh_get_ie = (fn_SHGetInstanceExplorer)GetProcAddress(sh, "SHGetInstanceExplorer");
    CHECK(g_sh_set_ie && g_sh_get_ie, "shlwapi: GetProcAddress");
    if (!g_sh_set_ie || !g_sh_get_ie) return;

    jmp_buf jb;
    FakeUnk obj = { &g_fu_vtbl, 1, 0, CreateEventA(NULL, TRUE, FALSE, NULL),
                    CreateEventA(NULL, TRUE, FALSE, NULL), &jb };

    /* 2a: longjmp out of AddRef during SHGetInstanceExplorer */
    g_sh_set_ie(&obj);
    obj.mode = 1;
    void *out = NULL;
    if (setjmp(jb) == 0) {
        g_sh_get_ie(&out);
        CHECK(0, "shlwapi 2a: expected longjmp");
    }
    g_sh_set_ie(NULL); /* would hang forever if g_pref_readers was not decremented */
    check_thread_suspendable(self_thr, "shlwapi 2a");

    /* 2b: TerminateThread while worker blocks in AddRef & another thread waits in SHSetInstanceExplorer(NULL) */
    g_sh_set_ie(&obj);
    ResetEvent(obj.entered);
    obj.mode = 2;
    HANDLE w = CreateThread(NULL, 0, sh_get_worker, NULL, 0, NULL);
    CHECK(WaitForSingleObject(obj.entered, 2000) == WAIT_OBJECT_0, "shlwapi 2b: entered");

    HANDLE cleared = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE cw = CreateThread(NULL, 0, sh_clear_worker, cleared, 0, NULL);
    Sleep(20); /* let cw enter SHSetInstanceExplorer(NULL) wait on g_pref_cv */

    SetLastError(0x23456789u);
    BOOL ok = TerminateThread(w, 11);
    DWORD le = GetLastError();
    CHECK(ok, "shlwapi 2b: TerminateThread");
    CHECK(le == 0x23456789u, "shlwapi 2b: LastError clobbered (0x%lx)", (unsigned long)le);
    CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "shlwapi 2b: worker exit");
    CHECK(WaitForSingleObject(cleared, 2000) == WAIT_OBJECT_0, "shlwapi 2b: SHSetInstanceExplorer(NULL) woke");
    WaitForSingleObject(cw, 2000);
    CloseHandle(w);
    CloseHandle(cw);
    CloseHandle(cleared);
    check_thread_suspendable(self_thr, "shlwapi 2b");

    /* 2c: ExitThread inside AddRef (free_at_thread_end TLS teardown) */
    g_sh_set_ie(&obj);
    obj.mode = 3;
    w = CreateThread(NULL, 0, sh_get_worker, NULL, 0, NULL);
    CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "shlwapi 2c: worker exit");
    DWORD ec = 0;
    GetExitCodeThread(w, &ec);
    CHECK(ec == 9, "shlwapi 2c: exit code=%lu", (unsigned long)ec);
    CloseHandle(w);
    g_sh_set_ie(NULL);

    CloseHandle(obj.entered);
    CloseHandle(obj.never);
}

/* ============================================================================
 * 3. src/msacm.cpp: FuncDrvUse & acmDriverRemove on_unwind
 * ============================================================================ */

typedef LRESULT (WINAPI *ACMDRVPROC_)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
typedef UINT (WINAPI *fn_acmDriverAddW)(HANDLE *, HANDLE, LPARAM, DWORD, DWORD);
typedef UINT (WINAPI *fn_acmDriverRemove)(HANDLE, DWORD);
typedef UINT (WINAPI *fn_acmDriverDetailsW)(HANDLE, void *, DWORD);

static jmp_buf g_acm_jb;
static volatile LONG g_acm_msg_mode;   /* 1=longjmp, 2=block on ACMDM_DRIVER_DETAILS */
static volatile LONG g_acm_close_mode; /* 1=block on DRV_CLOSE */
static HANDLE g_acm_entered;
static HANDLE g_acm_never;

static LRESULT WINAPI test_acm_proc(DWORD_PTR id, HANDLE hadid, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)hadid; (void)l1; (void)l2;
    switch (msg) {
    case 1: /* DRV_LOAD */
    case 2: /* DRV_ENABLE */
    case 3: /* DRV_OPEN */
    case 5: /* DRV_DISABLE */
    case 6: /* DRV_FREE */
        return 1;
    case 4: /* DRV_CLOSE */
        if (g_acm_close_mode == 1) {
            g_acm_close_mode = 0;
            SetEvent(g_acm_entered);
            WaitForSingleObject(g_acm_never, INFINITE);
        }
        return 1;
    case 0x600A: /* ACMDM_DRIVER_DETAILS */
        if (g_acm_msg_mode == 1) {
            g_acm_msg_mode = 0;
            longjmp(g_acm_jb, 1);
        } else if (g_acm_msg_mode == 2) {
            SetEvent(g_acm_entered);
            WaitForSingleObject(g_acm_never, INFINITE);
        }
        return 0;
    }
    return 0;
}

static fn_acmDriverDetailsW g_acm_details;
static fn_acmDriverRemove g_acm_rem;

static DWORD WINAPI acm_details_worker(void *p)
{
    DWORD buf[512];
    memset(buf, 0, sizeof(buf));
    buf[0] = sizeof(buf);
    g_acm_details((HANDLE)p, buf, 0);
    return 0;
}

typedef struct {
    HANDLE hadid;
    HANDLE done;
    UINT res;
} AcmRemArg;

static DWORD WINAPI acm_rem_worker(void *p)
{
    AcmRemArg *a = (AcmRemArg *)p;
    a->res = g_acm_rem(a->hadid, 0);
    SetEvent(a->done);
    return 0;
}

static void test_msacm(HANDLE self_thr)
{
    HMODULE mod = LoadLibraryA("msacm32.dll");
    CHECK(mod != NULL, "msacm: LoadLibrary");
    if (!mod) return;
    fn_acmDriverAddW add_w = (fn_acmDriverAddW)GetProcAddress(mod, "acmDriverAddW");
    g_acm_rem = (fn_acmDriverRemove)GetProcAddress(mod, "acmDriverRemove");
    g_acm_details = (fn_acmDriverDetailsW)GetProcAddress(mod, "acmDriverDetailsW");
    CHECK(add_w && g_acm_rem && g_acm_details, "msacm: GetProcAddress");
    if (!add_w || !g_acm_rem || !g_acm_details) return;

    g_acm_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_acm_never = CreateEventA(NULL, TRUE, FALSE, NULL);

    HMODULE self_mod = GetModuleHandleW(NULL);

    /* 3a: longjmp out of acmDriverDetailsW (FuncDrvUse at_end=true) */
    HANDLE hadid = NULL;
    g_acm_msg_mode = 0;
    UINT r = add_w(&hadid, self_mod, (LPARAM)(ACMDRVPROC_)test_acm_proc, 0, 3 /* ACM_DRIVERADDF_FUNCTION */);
    CHECK(r == 0 && hadid != NULL, "msacm 3a: acmDriverAddW r=%u", r);
    if (r == 0 && hadid) {
        DWORD buf[512];
        memset(buf, 0, sizeof(buf));
        buf[0] = sizeof(buf);
        g_acm_msg_mode = 1;
        if (setjmp(g_acm_jb) == 0) {
            g_acm_details(hadid, buf, 0);
            CHECK(0, "msacm 3a: expected longjmp");
        }
        r = g_acm_rem(hadid, 0);
        CHECK(r == 0, "msacm 3a: acmDriverRemove after unwind r=%u", r);
    }
    check_thread_suspendable(self_thr, "msacm 3a");

    /* 3b: TerminateThread while worker is in acmDriverDetailsW & remover waits on idle cond */
    hadid = NULL;
    g_acm_msg_mode = 0;
    r = add_w(&hadid, self_mod, (LPARAM)(ACMDRVPROC_)test_acm_proc, 0, 3);
    CHECK(r == 0 && hadid != NULL, "msacm 3b: acmDriverAddW r=%u", r);
    if (r == 0 && hadid) {
        ResetEvent(g_acm_entered);
        g_acm_msg_mode = 2;
        HANDLE w = CreateThread(NULL, 0, acm_details_worker, hadid, 0, NULL);
        CHECK(WaitForSingleObject(g_acm_entered, 2000) == WAIT_OBJECT_0, "msacm 3b: entered");

        AcmRemArg ra = { hadid, CreateEventA(NULL, TRUE, FALSE, NULL), 99 };
        HANDLE rw = CreateThread(NULL, 0, acm_rem_worker, &ra, 0, NULL);
        Sleep(20); /* let rw wait on fd->users == 0 */

        SetLastError(0x3456789au);
        BOOL ok = TerminateThread(w, 13);
        DWORD le = GetLastError();
        CHECK(ok, "msacm 3b: TerminateThread");
        CHECK(le == 0x3456789au, "msacm 3b: LastError clobbered (0x%lx)", (unsigned long)le);
        CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "msacm 3b: worker exit");
        CHECK(WaitForSingleObject(ra.done, 2000) == WAIT_OBJECT_0 && ra.res == 0,
              "msacm 3b: remover woke (res=%u)", ra.res);
        WaitForSingleObject(rw, 2000);
        CloseHandle(w);
        CloseHandle(rw);
        CloseHandle(ra.done);
    }
    check_thread_suspendable(self_thr, "msacm 3b");

    /* 3c: TerminateThread while worker is in DRV_CLOSE inside acmDriverRemove */
    hadid = NULL;
    g_acm_msg_mode = 0;
    r = add_w(&hadid, self_mod, (LPARAM)(ACMDRVPROC_)test_acm_proc, 0, 3);
    CHECK(r == 0 && hadid != NULL, "msacm 3c: acmDriverAddW r=%u", r);
    if (r == 0 && hadid) {
        ResetEvent(g_acm_entered);
        g_acm_close_mode = 1;
        AcmRemArg ra = { hadid, CreateEventA(NULL, TRUE, FALSE, NULL), 99 };
        HANDLE rw = CreateThread(NULL, 0, acm_rem_worker, &ra, 0, NULL);
        CHECK(WaitForSingleObject(g_acm_entered, 2000) == WAIT_OBJECT_0, "msacm 3c: entered DRV_CLOSE");

        SetLastError(0x456789abu);
        BOOL ok = TerminateThread(rw, 15);
        DWORD le = GetLastError();
        CHECK(ok, "msacm 3c: TerminateThread");
        CHECK(le == 0x456789abu, "msacm 3c: LastError clobbered (0x%lx)", (unsigned long)le);
        CHECK(WaitForSingleObject(rw, 2000) == WAIT_OBJECT_0, "msacm 3c: remover exit");
        CloseHandle(rw);
        CloseHandle(ra.done);

        /* Driver must not be stuck with remover != NULL */
        r = g_acm_rem(hadid, 0);
        CHECK(r == 0, "msacm 3c: follow-up acmDriverRemove r=%u", r);
    }
    check_thread_suspendable(self_thr, "msacm 3c");

    CloseHandle(g_acm_entered);
    CloseHandle(g_acm_never);
}

/* ============================================================================
 * 4. src/msvfw32.cpp: free_hic_entry_plain & ICSendMessage undo_inflight
 * ============================================================================ */

typedef LRESULT (WINAPI *DRIVERPROC__)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
typedef HANDLE (WINAPI *fn_ICOpenFunction)(DWORD, DWORD, UINT, DRIVERPROC__);
typedef LRESULT (WINAPI *fn_ICSendMessage)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
typedef LRESULT (WINAPI *fn_ICClose)(HANDLE);

static jmp_buf g_vfw_jb;
static volatile LONG g_vfw_open_jmp;
static volatile LONG g_vfw_msg_mode; /* 1=longjmp, 2=block */
static HANDLE g_vfw_entered;
static HANDLE g_vfw_never;

static LRESULT WINAPI test_vfw_proc(DWORD_PTR id, HANDLE hic, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)hic; (void)l1; (void)l2;
    switch (msg) {
    case 1: /* DRV_LOAD */
    case 2: /* DRV_ENABLE */
    case 4: /* DRV_CLOSE */
    case 5: /* DRV_DISABLE */
    case 6: /* DRV_FREE */
        return 1;
    case 3: /* DRV_OPEN */
        if (g_vfw_open_jmp) {
            g_vfw_open_jmp = 0;
            longjmp(g_vfw_jb, 1);
        }
        return 1;
    case 0x4000: /* DRV_USER */
        if (g_vfw_msg_mode == 1) {
            g_vfw_msg_mode = 0;
            longjmp(g_vfw_jb, 1);
        } else if (g_vfw_msg_mode == 2) {
            SetEvent(g_vfw_entered);
            WaitForSingleObject(g_vfw_never, INFINITE);
        }
        return 55;
    }
    return 0;
}

static fn_ICSendMessage g_ic_send;

static DWORD WINAPI vfw_send_worker(void *p)
{
    g_ic_send((HANDLE)p, 0x4000, 0, 0);
    return 0;
}

static void test_msvfw32(HANDLE self_thr)
{
    HMODULE mod = LoadLibraryA("msvfw32.dll");
    CHECK(mod != NULL, "msvfw32: LoadLibrary");
    if (!mod) return;
    fn_ICOpenFunction ic_open = (fn_ICOpenFunction)GetProcAddress(mod, "ICOpenFunction");
    g_ic_send = (fn_ICSendMessage)GetProcAddress(mod, "ICSendMessage");
    fn_ICClose ic_close = (fn_ICClose)GetProcAddress(mod, "ICClose");
    CHECK(ic_open && g_ic_send && ic_close, "msvfw32: GetProcAddress");
    if (!ic_open || !g_ic_send || !ic_close) return;

    g_vfw_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_vfw_never = CreateEventA(NULL, TRUE, FALSE, NULL);

    DWORD fcc_type = ((DWORD)'v') | ((DWORD)'i' << 8) | ((DWORD)'d' << 16) | ((DWORD)'c' << 24);
    DWORD fcc_hand = ((DWORD)'t') | ((DWORD)'s' << 8) | ((DWORD)'t' << 16) | ((DWORD)'1' << 24);

    /* 4a: longjmp out of DRV_OPEN in ICOpenFunction -> undo_entry -> free_hic_entry_plain */
    g_vfw_open_jmp = 1;
    if (setjmp(g_vfw_jb) == 0) {
        ic_open(fcc_type, fcc_hand, 1 /* ICMODE_COMPRESS */, test_vfw_proc);
        CHECK(0, "msvfw32 4a: expected longjmp");
    }
    check_thread_suspendable(self_thr, "msvfw32 4a");

    /* 4b: longjmp out of ICSendMessage -> undo_inflight */
    HANDLE hic = ic_open(fcc_type, fcc_hand, 1, test_vfw_proc);
    CHECK(hic != NULL, "msvfw32 4b: ICOpenFunction");
    if (hic) {
        g_vfw_msg_mode = 1;
        if (setjmp(g_vfw_jb) == 0) {
            g_ic_send(hic, 0x4000, 0, 0);
            CHECK(0, "msvfw32 4b: expected longjmp");
        }
        CHECK(ic_close(hic) == 0, "msvfw32 4b: ICClose");
    }

    /* 4c: TerminateThread in ICSendMessage after ICClose marks closing=true -> undo_inflight frees entry */
    hic = ic_open(fcc_type, fcc_hand, 1, test_vfw_proc);
    CHECK(hic != NULL, "msvfw32 4c: ICOpenFunction");
    if (hic) {
        ResetEvent(g_vfw_entered);
        g_vfw_msg_mode = 2;
        HANDLE w = CreateThread(NULL, 0, vfw_send_worker, hic, 0, NULL);
        CHECK(WaitForSingleObject(g_vfw_entered, 2000) == WAIT_OBJECT_0, "msvfw32 4c: entered");

        /* Mark closing while worker is inflight */
        CHECK(ic_close(hic) == 0, "msvfw32 4c: ICClose while inflight");

        SetLastError(0x56789abcu);
        BOOL ok = TerminateThread(w, 17);
        DWORD le = GetLastError();
        CHECK(ok, "msvfw32 4c: TerminateThread");
        CHECK(le == 0x56789abcu, "msvfw32 4c: LastError clobbered (0x%lx)", (unsigned long)le);
        CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "msvfw32 4c: worker exit");
        CloseHandle(w);

        LRESULT sr = g_ic_send(hic, 0x4000, 0, 0);
        CHECK(sr == -8 /* ICERR_BADHANDLE */, "msvfw32 4c: post-close ICSendMessage=%ld", (long)sr);
    }
    check_thread_suspendable(self_thr, "msvfw32 4c");

    CloseHandle(g_vfw_entered);
    CloseHandle(g_vfw_never);
}

/* ============================================================================
 * 5. src/hlink.cpp: clear_async_nav_plain via IHlink::Navigate
 * ============================================================================ */

static const GUID kIID_IHlink = { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };

typedef struct FakeMoniker FakeMoniker;
typedef struct FakeMonikerVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeMoniker *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(FakeMoniker *);
    ULONG   (WINAPI *Release)(FakeMoniker *);
    HRESULT (WINAPI *GetClassID)(FakeMoniker *, GUID *);
    HRESULT (WINAPI *IsDirty)(FakeMoniker *);
    HRESULT (WINAPI *Load)(FakeMoniker *, void *);
    HRESULT (WINAPI *Save)(FakeMoniker *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(FakeMoniker *, ULARGE_INTEGER *);
    HRESULT (WINAPI *BindToObject)(FakeMoniker *, void *, void *, const GUID *, void **);
    HRESULT (WINAPI *BindToStorage)(FakeMoniker *, void *, void *, const GUID *, void **);
    HRESULT (WINAPI *Reduce)(FakeMoniker *, void *, DWORD, void **, void **);
    HRESULT (WINAPI *ComposeWith)(FakeMoniker *, void *, BOOL, void **);
    HRESULT (WINAPI *Enum)(FakeMoniker *, BOOL, void **);
    HRESULT (WINAPI *IsEqual)(FakeMoniker *, void *);
    HRESULT (WINAPI *Hash)(FakeMoniker *, DWORD *);
    HRESULT (WINAPI *IsRunning)(FakeMoniker *, void *, void *, void *);
    HRESULT (WINAPI *GetTimeOfLastChange)(FakeMoniker *, void *, void *, FILETIME *);
    HRESULT (WINAPI *Inverse)(FakeMoniker *, void **);
    HRESULT (WINAPI *CommonPrefixWith)(FakeMoniker *, void *, void **);
    HRESULT (WINAPI *RelativePathTo)(FakeMoniker *, void *, void **);
    HRESULT (WINAPI *GetDisplayName)(FakeMoniker *, void *, void *, WCHAR **);
    HRESULT (WINAPI *ParseDisplayName)(FakeMoniker *, void *, void *, WCHAR *, ULONG *, void **);
    HRESULT (WINAPI *IsSystemMoniker)(FakeMoniker *, DWORD *);
} FakeMonikerVtbl;

struct FakeMoniker {
    FakeMonikerVtbl *lpVtbl;
    LONG refs;
    volatile LONG mode; /* 0=E_FAIL, 1=longjmp, 2=block */
    HANDLE entered;
    HANDLE never;
    jmp_buf *jb;
};

static HRESULT WINAPI fm_qi(FakeMoniker *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&s->refs); *out = s; return S_OK; }
static ULONG   WINAPI fm_addref(FakeMoniker *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI fm_release(FakeMoniker *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fm_notimpl1(FakeMoniker *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI fm_notimpl0(FakeMoniker *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fm_notimpl2(FakeMoniker *s, void *a, BOOL b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fm_notimpl2p(FakeMoniker *s, void *a, void **b) { (void)s; (void)a; if (b) *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fm_notimpl3(FakeMoniker *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fm_compose(FakeMoniker *s, void *a, BOOL b, void **c) { (void)s; (void)a; (void)b; if (c) *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fm_enum(FakeMoniker *s, BOOL a, void **b) { (void)s; (void)a; if (b) *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fm_disp(FakeMoniker *s, void *a, void *b, WCHAR **c) { (void)s; (void)a; (void)b; if (c) *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fm_parse(FakeMoniker *s, void *a, void *b, WCHAR *c, ULONG *d, void **e) { (void)s; (void)a; (void)b; (void)c; (void)d; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fm_sys(FakeMoniker *s, DWORD *d) { (void)s; if (d) *d = 0; return S_FALSE; }
static HRESULT WINAPI fm_reduce(FakeMoniker *s, void *bc, DWORD how, void **left, void **red)
{
    (void)s; (void)bc; (void)how; (void)left;
    if (red) *red = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI fm_bind_obj(FakeMoniker *s, void *bc, void *left, const GUID *iid, void **out)
{
    (void)bc; (void)left; (void)iid;
    if (out) *out = NULL;
    LONG m = s->mode;
    if (m == 1) {
        s->mode = 0;
        longjmp(*s->jb, 1);
    } else if (m == 2) {
        SetEvent(s->entered);
        WaitForSingleObject(s->never, INFINITE);
    }
    return E_FAIL;
}
static HRESULT WINAPI fm_bind_stg(FakeMoniker *s, void *bc, void *left, const GUID *iid, void **out)
{
    (void)s; (void)bc; (void)left; (void)iid;
    if (out) *out = NULL;
    return E_FAIL;
}

static FakeMonikerVtbl g_fm_vtbl = {
    fm_qi, fm_addref, fm_release,
    (HRESULT (WINAPI *)(FakeMoniker *, GUID *))fm_notimpl1,
    fm_notimpl0,
    fm_notimpl1,
    fm_notimpl2,
    (HRESULT (WINAPI *)(FakeMoniker *, ULARGE_INTEGER *))fm_notimpl1,
    fm_bind_obj,
    fm_bind_stg,
    fm_reduce,
    fm_compose,
    fm_enum,
    fm_notimpl1,
    (HRESULT (WINAPI *)(FakeMoniker *, DWORD *))fm_notimpl1,
    fm_notimpl3,
    (HRESULT (WINAPI *)(FakeMoniker *, void *, void *, FILETIME *))fm_notimpl3,
    (HRESULT (WINAPI *)(FakeMoniker *, void **))fm_notimpl1,
    fm_notimpl2p,
    fm_notimpl2p,
    fm_disp,
    fm_parse,
    fm_sys
};

typedef struct IHlinkVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[11];
    HRESULT (WINAPI *Navigate)(void *, DWORD, void *, void *, void *);
} IHlinkVtbl_;

typedef struct IHlink_ { IHlinkVtbl_ *lpVtbl; } IHlink_;

typedef HRESULT (WINAPI *fn_CoInitializeEx)(void *, DWORD);
typedef void (WINAPI *fn_CoUninitialize)(void);
typedef HRESULT (WINAPI *fn_HlinkCreateFromMoniker)(void *, const WCHAR *, const WCHAR *, void *, DWORD, void *, const GUID *, void **);

static fn_CoInitializeEx g_co_init;
static fn_CoUninitialize g_co_uninit;

static DWORD WINAPI hlink_nav_worker(void *p)
{
    IHlink_ *hl = (IHlink_ *)p;
    g_co_init(NULL, 0 /* COINIT_MULTITHREADED */);
    hl->lpVtbl->Navigate(hl, 0, NULL, NULL, NULL);
    g_co_uninit();
    return 0;
}

static void test_hlink(HANDLE self_thr)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE hlm = LoadLibraryA("hlink.dll");
    CHECK(ole && hlm, "hlink: LoadLibrary ole32/hlink");
    if (!ole || !hlm) return;
    g_co_init = (fn_CoInitializeEx)GetProcAddress(ole, "CoInitializeEx");
    g_co_uninit = (fn_CoUninitialize)GetProcAddress(ole, "CoUninitialize");
    fn_HlinkCreateFromMoniker create_mk = (fn_HlinkCreateFromMoniker)GetProcAddress(hlm, "HlinkCreateFromMoniker");
    CHECK(g_co_init && g_co_uninit && create_mk, "hlink: GetProcAddress");
    if (!g_co_init || !g_co_uninit || !create_mk) return;

    g_co_init(NULL, 0);
    jmp_buf jb;
    FakeMoniker mk = { &g_fm_vtbl, 1, 0, CreateEventA(NULL, TRUE, FALSE, NULL),
                       CreateEventA(NULL, TRUE, FALSE, NULL), &jb };
    IHlink_ *hl = NULL;
    HRESULT hr = create_mk(&mk, NULL, L"test", NULL, 0, NULL, &kIID_IHlink, (void **)&hl);
    CHECK(SUCCEEDED(hr) && hl != NULL, "hlink: HlinkCreateFromMoniker hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && hl) {
        /* 5a: longjmp out of Navigate -> nav_undo -> clear_async_nav_plain */
        mk.mode = 1;
        if (setjmp(jb) == 0) {
            hl->lpVtbl->Navigate(hl, 0, NULL, NULL, NULL);
            CHECK(0, "hlink 5a: expected longjmp");
        }
        mk.mode = 0;
        hr = hl->lpVtbl->Navigate(hl, 0, NULL, NULL, NULL);
        CHECK(hr != (HRESULT)0x8000FFFFu /* E_UNEXPECTED */,
              "hlink 5a: async_nav_ stuck after longjmp (hr=0x%lx)", (unsigned long)hr);
        check_thread_suspendable(self_thr, "hlink 5a");

        /* 5b: TerminateThread while worker blocks in Navigate -> clear_async_nav_plain */
        ResetEvent(mk.entered);
        mk.mode = 2;
        HANDLE w = CreateThread(NULL, 0, hlink_nav_worker, hl, 0, NULL);
        CHECK(WaitForSingleObject(mk.entered, 2000) == WAIT_OBJECT_0, "hlink 5b: entered");

        SetLastError(0x6789abcdu);
        BOOL ok = TerminateThread(w, 19);
        DWORD le = GetLastError();
        CHECK(ok, "hlink 5b: TerminateThread");
        CHECK(le == 0x6789abcdu, "hlink 5b: LastError clobbered (0x%lx)", (unsigned long)le);
        CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "hlink 5b: worker exit");
        CloseHandle(w);

        mk.mode = 0;
        hr = hl->lpVtbl->Navigate(hl, 0, NULL, NULL, NULL);
        CHECK(hr != (HRESULT)0x8000FFFFu,
              "hlink 5b: async_nav_ stuck after TerminateThread (hr=0x%lx)", (unsigned long)hr);
        check_thread_suspendable(self_thr, "hlink 5b");

        hl->lpVtbl->Release(hl);
    }
    CloseHandle(mk.entered);
    CloseHandle(mk.never);
    g_co_uninit();
}

/* ============================================================================
 * 6. src/wgi.cpp: attach_custom_controller (create_u/create_refs_u + ~Dev) and
 *    finish_remove_custom (cc_u at_end=false -> guest Release runs with tt_nosuspend == 0)
 * ============================================================================ */

static const GUID kIID_IUnknown_wgi = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IInspectable_wgi = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };
static const GUID kIID_IGameController_wgi = { 0x1BAF6522, 0x5F64, 0x42C5, { 0x82, 0x67, 0xB9, 0xFE, 0x22, 0x15, 0xBF, 0xBD } };
static const GUID kIID_ICustomGameControllerFactory_wgi = { 0x69A0AE5E, 0x758E, 0x4CBE, { 0xAC, 0xE6, 0x62, 0x15, 0x5F, 0xE9, 0x12, 0x6F } };
static const GUID kIID_IGameControllerFactoryManagerStatics_wgi = { 0x36CB66E3, 0xD0A1, 0x4986, { 0xA2, 0x4C, 0x40, 0xB1, 0x37, 0xDE, 0xBA, 0x9E } };
static const GUID kIID_IGamepadStatics_wgi = { 0x8BBCE529, 0xD49C, 0x39E9, { 0x95, 0x60, 0xE4, 0x7D, 0xDE, 0x96, 0xB7, 0xC8 } };

static int wgi_guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

typedef struct WgiGc {
    void **lpVtbl;
    LONG refs;
    int jmp_on_rel;
    int rel_jumped;
    jmp_buf *jb;
    HANDLE self_thr;
} WgiGc;

static void check_thread_actually_pauses(HANDLE thr, const char *label);

static HRESULT WINAPI wgc_qi(WgiGc *s, const GUID *iid, void **out)
{
    if (wgi_guid_eq(iid, &kIID_IUnknown_wgi) || wgi_guid_eq(iid, &kIID_IInspectable_wgi) ||
        wgi_guid_eq(iid, &kIID_IGameController_wgi)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wgc_addref(WgiGc *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI wgc_release(WgiGc *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->jmp_on_rel) {
        s->jmp_on_rel = 0;
        s->rel_jumped = 1;
        /* cc_u must be at_end=false so guest Release runs with tt_nosuspend == 0 (actually pauses!) */
        check_thread_actually_pauses(s->self_thr, "wgi 6c inside gc::Release");
        longjmp(*s->jb, 3);
    }
    return r;
}
static HRESULT WINAPI wgc_getiids(WgiGc *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI wgc_getname(WgiGc *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI wgc_gettrust(WgiGc *s, int *t) { (void)s; *t = 0; return S_OK; }
static void *g_wgc_vtbl[6] = {
    (void *)wgc_qi, (void *)wgc_addref, (void *)wgc_release,
    (void *)wgc_getiids, (void *)wgc_getname, (void *)wgc_gettrust
};

typedef struct WgiFactory {
    void **lpVtbl;
    LONG refs;
    int create_mode; /* 0=return gc, 1=longjmp, 2=block */
    int added_mode;  /* 0=normal, 1=unplug+wait+longjmp(1) */
    int rem_jmp;     /* 1=longjmp(2) inside OnGameControllerRemoved */
    WgiGc *gc;
    jmp_buf *jb;
    HANDLE entered;
    HANDLE never;
    HANDLE removed_ev;
    char unplug_path[MAX_PATH];
} WgiFactory;

static HRESULT WINAPI wf_qi(WgiFactory *s, const GUID *iid, void **out)
{
    if (wgi_guid_eq(iid, &kIID_IUnknown_wgi) || wgi_guid_eq(iid, &kIID_IInspectable_wgi) ||
        wgi_guid_eq(iid, &kIID_ICustomGameControllerFactory_wgi)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wf_addref(WgiFactory *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI wf_release(WgiFactory *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI wf_getiids(WgiFactory *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI wf_getname(WgiFactory *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI wf_gettrust(WgiFactory *s, int *t) { (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI wf_create(WgiFactory *s, void *prov, void **out)
{
    (void)prov;
    if (s->create_mode == 1) {
        s->create_mode = 0;
        longjmp(*s->jb, 1);
    } else if (s->create_mode == 2) {
        SetEvent(s->entered);
        WaitForSingleObject(s->never, INFINITE);
    }
    InterlockedIncrement(&s->gc->refs);
    *out = s->gc;
    return S_OK;
}
static HRESULT WINAPI wf_added(WgiFactory *s, void *gc)
{
    (void)gc;
    if (s->added_mode == 1) {
        s->added_mode = 0;
        HANDLE uf = CreateFileA(s->unplug_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (uf != INVALID_HANDLE_VALUE) CloseHandle(uf);
        WaitForSingleObject(s->removed_ev, 3000);
        longjmp(*s->jb, 1);
    }
    return S_OK;
}
static HRESULT WINAPI wf_removed(WgiFactory *s, void *gc)
{
    (void)gc;
    if (s->rem_jmp) {
        s->rem_jmp = 0;
        s->gc->jmp_on_rel = 1;
        longjmp(*s->jb, 2);
    }
    return S_OK;
}
static void *g_wf_vtbl[9] = {
    (void *)wf_qi, (void *)wf_addref, (void *)wf_release,
    (void *)wf_getiids, (void *)wf_getname, (void *)wf_gettrust,
    (void *)wf_create, (void *)wf_added, (void *)wf_removed
};

typedef struct WgiEvH {
    void **lpVtbl;
    LONG refs;
    HANDLE ev;
} WgiEvH;

static HRESULT WINAPI weh_qi(WgiEvH *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&s->refs); *out = s; return S_OK; }
static ULONG   WINAPI weh_addref(WgiEvH *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI weh_release(WgiEvH *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI weh_invoke(WgiEvH *s, void *sender, void *arg) { (void)sender; (void)arg; SetEvent(s->ev); return S_OK; }
static void *g_weh_vtbl[4] = { (void *)weh_qi, (void *)weh_addref, (void *)weh_release, (void *)weh_invoke };

typedef struct {
    void *fm_statics;
    WgiFactory *fac;
} WgiHwidArg;

static DWORD WINAPI wgi_reg_hwid_worker(void *p)
{
    WgiHwidArg *a = (WgiHwidArg *)p;
    typedef HRESULT (WINAPI *reg_hwid_t)(void *, void *, UINT16, UINT16);
    void **vt = *(void ***)a->fm_statics;
    ((reg_hwid_t)vt[7])(a->fm_statics, a->fac, 0x045E, 0x028E);
    return 0;
}

typedef struct {
    HANDLE thr;
    volatile LONG *spin_cnt;
    volatile LONG stop;
    LONG delta;
    DWORD susp_prev;
    HANDLE done;
} SpinSuspArg;

static DWORD WINAPI spin_susp_worker(void *p)
{
    SpinSuspArg *a = (SpinSuspArg *)p;
    /* Wait until target thread is actively spinning */
    while (InterlockedCompareExchange(a->spin_cnt, 0, 0) == 0) Sleep(1);
    a->susp_prev = SuspendThread(a->thr);
    LONG c1 = InterlockedCompareExchange(a->spin_cnt, 0, 0);
    Sleep(40);
    LONG c2 = InterlockedCompareExchange(a->spin_cnt, 0, 0);
    a->delta = c2 - c1;
    InterlockedExchange(&a->stop, 1);
    if (a->susp_prev != (DWORD)-1) ResumeThread(a->thr);
    SetEvent(a->done);
    return 0;
}

static void check_thread_actually_pauses(HANDLE thr, const char *label)
{
    volatile LONG spin_cnt = 0;
    SpinSuspArg a = { thr, &spin_cnt, 0, -1, (DWORD)-1, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE h = CreateThread(NULL, 0, spin_susp_worker, &a, 0, NULL);
    while (!InterlockedCompareExchange(&a.stop, 0, 0)) {
        InterlockedIncrement(&spin_cnt);
    }
    DWORD w = WaitForSingleObject(a.done, 2000);
    CHECK(w == WAIT_OBJECT_0 && a.susp_prev != (DWORD)-1 && a.delta == 0,
          "%s: thread did not actually pause under SuspendThread (wait=%lu prev=%lu delta=%ld — leaked tt_nosuspend!)",
          label, (unsigned long)w, (unsigned long)a.susp_prev, (long)a.delta);
    WaitForSingleObject(h, 1000);
    CloseHandle(h);
    CloseHandle(a.done);
}

static void test_wgi(HANDLE self_thr)
{
    char input_dir[MAX_PATH];
    if (!GetEnvironmentVariableA("TITANIA_INPUT_DIR", input_dir, sizeof input_dir)) {
        CHECK(0, "wgi: TITANIA_INPUT_DIR must be set");
        return;
    }

    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "wgi: LoadLibrary combase");
    if (!combase) return;
    typedef HRESULT (WINAPI *roinit_t)(int);
    typedef void    (WINAPI *rouninit_t)(void);
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *wds_t)(void *);
    typedef HRESULT (WINAPI *rogaf_t)(void *, const GUID *, void **);
    roinit_t pRoInit = (roinit_t)GetProcAddress(combase, "RoInitialize");
    rouninit_t pRoUninit = (rouninit_t)GetProcAddress(combase, "RoUninitialize");
    wcs_t pCreateStr = (wcs_t)GetProcAddress(combase, "WindowsCreateString");
    wds_t pDeleteStr = (wds_t)GetProcAddress(combase, "WindowsDeleteString");
    rogaf_t pRoGet = (rogaf_t)GetProcAddress(combase, "RoGetActivationFactory");
    CHECK(pRoInit && pCreateStr && pDeleteStr && pRoGet, "wgi: combase WinRT exports");
    if (!pRoInit || !pCreateStr || !pDeleteStr || !pRoGet) return;
    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    void *hs_gp = NULL, *hs_fm = NULL;
    const WCHAR *s_gp = L"Windows.Gaming.Input.Gamepad";
    const WCHAR *s_fm = L"Windows.Gaming.Input.Custom.GameControllerFactoryManager";
    pCreateStr(s_gp, (UINT32)lstrlenW(s_gp), &hs_gp);
    pCreateStr(s_fm, (UINT32)lstrlenW(s_fm), &hs_fm);

    void *gp_statics = NULL, *fm_statics = NULL;
    CHECK(pRoGet(hs_gp, &kIID_IGamepadStatics_wgi, &gp_statics) == S_OK && gp_statics, "wgi: Gamepad statics");
    CHECK(pRoGet(hs_fm, &kIID_IGameControllerFactoryManagerStatics_wgi, &fm_statics) == S_OK && fm_statics, "wgi: FactoryManager statics");
    pDeleteStr(hs_gp);
    pDeleteStr(hs_fm);
    if (!gp_statics || !fm_statics) return;

    static WgiEvH h_add, h_rem;
    HANDLE added_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE removed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    h_add = (WgiEvH){ g_weh_vtbl, 1, added_ev };
    h_rem = (WgiEvH){ g_weh_vtbl, 1, removed_ev };
    typedef HRESULT (WINAPI *add_ev_t)(void *, void *, INT64 *);
    typedef HRESULT (WINAPI *get_list_t)(void *, void **);
    typedef HRESULT (WINAPI *vec_size_t)(void *, UINT32 *);
    typedef HRESULT (WINAPI *reg_hwid_t)(void *, void *, UINT16, UINT16);
    typedef HRESULT (WINAPI *reg_xusb_t)(void *, void *, int, int);
    void **gpvt = *(void ***)gp_statics;
    INT64 tok_add = 0, tok_rem = 0;
    ((add_ev_t)gpvt[6])(gp_statics, &h_add, &tok_add);
    ((add_ev_t)gpvt[8])(gp_statics, &h_rem, &tok_rem);

    int pad_found = 0;
    for (int i = 0; i < 60 && !pad_found; i++) {
        void *list = NULL;
        if (((get_list_t)gpvt[10])(gp_statics, &list) == S_OK && list) {
            UINT32 n = 0;
            void **lvt = *(void ***)list;
            if (((vec_size_t)lvt[7])(list, &n) == S_OK && n > 0) pad_found = 1;
            typedef ULONG (WINAPI *rel_t)(void *);
            ((rel_t)lvt[2])(list);
        }
        if (!pad_found) WaitForSingleObject(added_ev, 50);
    }
    CHECK(pad_found, "wgi: synthetic Xbox 360 pad present");
    if (!pad_found) return;

    void **fmvt = *(void ***)fm_statics;

    /* 6a: longjmp out of CreateGameController -> create_u (PlainLock) + create_refs_u (at_end=false) */
    {
        static WgiGc gc_a;
        static WgiFactory fac_a;
        jmp_buf jb;
        gc_a = (WgiGc){ g_wgc_vtbl, 1, 0, 0, &jb, self_thr };
        fac_a = (WgiFactory){ g_wf_vtbl, 1, 1, 0, 0, &gc_a, &jb, NULL, NULL, NULL, "" };
        if (setjmp(jb) == 0) {
            ((reg_hwid_t)fmvt[7])(fm_statics, &fac_a, 0x045E, 0x028E);
            CHECK(0, "wgi 6a: expected longjmp from CreateGameController");
        }
        check_thread_actually_pauses(self_thr, "wgi 6a");
    }

    /* 6b: TerminateThread inside CreateGameController -> create_u (at_end=true, PlainLock) + ~Dev guard */
    {
        static WgiGc gc_b;
        static WgiFactory fac_b;
        HANDLE ent = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE nev = CreateEventA(NULL, TRUE, FALSE, NULL);
        gc_b = (WgiGc){ g_wgc_vtbl, 1, 0, 0, NULL, self_thr };
        fac_b = (WgiFactory){ g_wf_vtbl, 1, 2, 0, 0, &gc_b, NULL, ent, nev, NULL, "" };
        WgiHwidArg arg = { fm_statics, &fac_b };
        HANDLE w = CreateThread(NULL, 0, wgi_reg_hwid_worker, &arg, 0, NULL);
        CHECK(WaitForSingleObject(ent, 2000) == WAIT_OBJECT_0, "wgi 6b: entered CreateGameController");

        SetLastError(0x789abcdeu);
        BOOL ok = TerminateThread(w, 21);
        DWORD le = GetLastError();
        CHECK(ok, "wgi 6b: TerminateThread");
        CHECK(le == 0x789abcdeu, "wgi 6b: LastError clobbered (0x%lx)", (unsigned long)le);
        CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "wgi 6b: worker exit");
        CloseHandle(w);
        CloseHandle(ent);
        CloseHandle(nev);
        check_thread_actually_pauses(self_thr, "wgi 6b");
    }

    /* 6c: longjmp out of OnGameControllerAdded (with pending_remove) -> remove_u -> finish_remove_custom ->
     *     longjmp out of OnGameControllerRemoved -> cc_u (at_end=false) -> longjmp out of gc::Release():
     *     must NOT leak tt_nosuspend >= 1 (thread must still actually pause under SuspendThread!) */
    {
        static WgiGc gc_c;
        static WgiFactory fac_c;
        jmp_buf jb;
        gc_c = (WgiGc){ g_wgc_vtbl, 1, 0, 0, &jb, self_thr };
        fac_c = (WgiFactory){ g_wf_vtbl, 1, 0, 1, 1, &gc_c, &jb, NULL, NULL, removed_ev, "" };
        snprintf(fac_c.unplug_path, sizeof fac_c.unplug_path, "Z:%s/unplug", input_dir);
        int jv = setjmp(jb);
        if (jv == 0) {
            ((reg_xusb_t)fmvt[8])(fm_statics, &fac_c, 1 /* XusbDeviceType_Gamepad */, 1 /* XusbDeviceSubtype_Gamepad */);
            CHECK(0, "wgi 6c: expected longjmp from OnGameControllerAdded");
        }
        CHECK(jv == 3, "wgi 6c: expected longjmp from gc::Release inside cc_u (jv=%d)", jv);
        CHECK(gc_c.rel_jumped == 1, "wgi 6c: gc::Release jumped inside cc_u");
        check_thread_actually_pauses(self_thr, "wgi 6c post-cc_u-longjmp");
    }

    typedef HRESULT (WINAPI *rem_ev_t)(void *, INT64);
    ((rem_ev_t)gpvt[7])(gp_statics, tok_add);
    ((rem_ev_t)gpvt[9])(gp_statics, tok_rem);
    CloseHandle(added_ev);
    CloseHandle(removed_ev);
    if (pRoUninit) pRoUninit();
}

int main(void)
{
    HANDLE self_thr = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                    &self_thr, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(self_thr != NULL, "DuplicateHandle self");

    test_sync_fls(self_thr);
    test_shlwapi_pref(self_thr);
    test_msacm(self_thr);
    test_msvfw32(self_thr);
    test_hlink(self_thr);
    test_wgi(self_thr);

    if (self_thr) CloseHandle(self_thr);
    if (g_fails) {
        printf("TEST_H14_SIBA4A_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H14_SIBA4A_1440 OK\n");
    return 0;
}
