/*
 * test_h56_p0_dlk1_dlk2_uaf1_1440:
 *   1. H56-UAF-01 (src/wmvcore.cpp RefClockStub): AdviseTime/AdvisePeriodic + child ExitProcess
 *      while worker is parked in timed tt_cond_wait_look (no hang, no RefClockState UAF).
 *   2. H56-DLK-02 (src/mfsession.cpp PresentationClock::poll_proc): custom IMFPresentationTimeSource
 *      parked at rate 0 (idle tt_cond_wait_look) & child ExitProcess exits promptly without hanging.
 *   3. H56-DLK-03 (src/rtworkq.cpp): TerminateThread inside IRtwqPlatformEvents::ShutdownStart
 *      unwinds at_end=true mta_undo without leaking process MTA usage (CoGetApartmentType returns
 *      CO_E_NOTINITIALIZED afterward) and allows subsequent RtwqStartup/RtwqShutdown cleanly.
 *   4. H56-DLK-03 (src/propsheet.cpp): TerminateThread inside PropertySheetW PSCB_PRECREATE
 *      unwinds at_end=true u_sheet (undo_propsheet_busy + retire_sheet + drain_retired_sheets).
 *   5. H56-DLK-03 (src/treeview.cpp): longjmp out of TVN_GETDISPINFO during update_scroll
 *      unwinds at_end=true scroll_undo (clears in_scroll and retires cleanly).
 *   6. H56-DLK-03 (src/dsound_internal.h): DirectSoundCreate + Release properly decrements
 *      mta_cookie via at_end=true retire drain so process implicit MTA returns to uninitialized.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <prsht.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pCoGetApartmentType_t)(int *, int *);
static pCoGetApartmentType_t g_CoGetApartmentType;

static HRESULT query_apt(int *type, int *qual)
{
    *type = -99;
    *qual = -99;
    if (!g_CoGetApartmentType) {
        HMODULE ole = LoadLibraryA("ole32.dll");
        if (ole) g_CoGetApartmentType = (pCoGetApartmentType_t)(void *)GetProcAddress(ole, "CoGetApartmentType");
    }
    return g_CoGetApartmentType ? g_CoGetApartmentType(type, qual) : E_FAIL;
}

/* ---- 1. wmvcore RefClockStub (H56-UAF-01) ---- */
static const GUID IID_IReferenceClock_t = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

typedef struct IRefClock_t IRefClock_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRefClock_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IRefClock_t *);
    ULONG   (WINAPI *Release)(IRefClock_t *);
    HRESULT (WINAPI *GetTime)(IRefClock_t *, LONGLONG *);
    HRESULT (WINAPI *AdviseTime)(IRefClock_t *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *AdvisePeriodic)(IRefClock_t *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *Unadvise)(IRefClock_t *, DWORD_PTR);
} IRefClockVtbl_t;
struct IRefClock_t { const IRefClockVtbl_t *lpVtbl; };

static int run_child_mode(const char *arg, DWORD timeout_ms)
{
    WCHAR exe[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return -1;
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %hs", exe, arg);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -2;
    DWORD w = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD ec = 999;
    if (w == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &ec);
    } else {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 2000);
        ec = 124;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static void child_wmv_refclock_exit(void)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    if (!wmv) ExitProcess(10);
    typedef HRESULT (WINAPI *pWMCreateReader_t)(IUnknown *, DWORD, void **);
    pWMCreateReader_t fn = (pWMCreateReader_t)(void *)GetProcAddress(wmv, "WMCreateReader");
    if (!fn) ExitProcess(11);
    IUnknown *rdr = NULL;
    if (FAILED(fn(NULL, 0, (void **)&rdr)) || !rdr) ExitProcess(12);
    IRefClock_t *clk = NULL;
    if (FAILED(rdr->lpVtbl->QueryInterface(rdr, &IID_IReferenceClock_t, (void **)&clk)) || !clk) ExitProcess(13);
    LONGLONG now = 0;
    clk->lpVtbl->GetTime(clk, &now);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD_PTR cookie = 0;
    /* Park worker in long timed wait (100 seconds) then ExitProcess immediately */
    clk->lpVtbl->AdviseTime(clk, now, 1000000000LL, ev, &cookie);
    Sleep(25);
    ExitProcess(0);
}

static void test_wmv_refclock(void)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "LoadLibraryA(wmvcore.dll)");
    if (!wmv) return;
    typedef HRESULT (WINAPI *pWMCreateReader_t)(IUnknown *, DWORD, void **);
    pWMCreateReader_t fn = (pWMCreateReader_t)(void *)GetProcAddress(wmv, "WMCreateReader");
    CHECK(fn != NULL, "WMCreateReader export");
    if (!fn) return;
    IUnknown *rdr = NULL;
    HRESULT hr = fn(NULL, 0, (void **)&rdr);
    CHECK(SUCCEEDED(hr) && rdr != NULL, "WMCreateReader hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rdr) {
        IRefClock_t *clk = NULL;
        hr = rdr->lpVtbl->QueryInterface(rdr, &IID_IReferenceClock_t, (void **)&clk);
        CHECK(SUCCEEDED(hr) && clk != NULL, "QI IReferenceClock hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && clk) {
            LONGLONG now = 0;
            CHECK(SUCCEEDED(clk->lpVtbl->GetTime(clk, &now)), "GetTime");
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD_PTR ck = 0;
            CHECK(SUCCEEDED(clk->lpVtbl->AdviseTime(clk, now, 200000LL /* 20ms */, ev, &ck)), "AdviseTime");
            CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "AdviseTime event fired");
            /* Park in long timed wait then Unadvise + Release */
            ResetEvent(ev);
            DWORD_PTR ck2 = 0;
            CHECK(SUCCEEDED(clk->lpVtbl->AdviseTime(clk, now, 600000000LL /* 60s */, ev, &ck2)), "AdviseTime long");
            Sleep(20);
            CHECK(clk->lpVtbl->Unadvise(clk, ck2) == S_OK, "Unadvise");
            CloseHandle(ev);
            clk->lpVtbl->Release(clk);
        }
        rdr->lpVtbl->Release(rdr);
    }
    int ec = run_child_mode("--child-wmv-clock", 5000);
    CHECK(ec == 0, "child wmv refclock ExitProcess exited cleanly (ec=%d)", ec);
}

/* ---- 2. mfsession PresentationClock::poll_proc (H56-DLK-02) ---- */
static const GUID IID_IMFPresentationTimeSource_t = { 0x7ff12cce, 0x093c, 0x4b1b, { 0x83,0x61,0x5f,0x91,0x3f,0x10,0x49,0x68 } };
static const GUID IID_IMFClockStateSink_t         = { 0xf6696e82, 0x74f7, 0x4f3d, { 0xa1,0x78,0x8a,0x5e,0x09,0xc3,0x65,0x9f } };

typedef struct CustomTimeSource_t CustomTimeSource_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CustomTimeSource_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(CustomTimeSource_t *);
    ULONG   (WINAPI *Release)(CustomTimeSource_t *);
    HRESULT (WINAPI *GetClockCharacteristics)(CustomTimeSource_t *, DWORD *);
    HRESULT (WINAPI *GetCorrelatedTime)(CustomTimeSource_t *, DWORD, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetContinuityKey)(CustomTimeSource_t *, DWORD *);
    HRESULT (WINAPI *GetState)(CustomTimeSource_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetProperties)(CustomTimeSource_t *, void *);
    HRESULT (WINAPI *GetUnderlyingClock)(CustomTimeSource_t *, void **);
} CustomTimeSourceVtbl_t;
struct CustomTimeSource_t {
    const CustomTimeSourceVtbl_t *lpVtbl;
    LONG refs;
};
static HRESULT WINAPI cts_qi(CustomTimeSource_t *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFPresentationTimeSource_t)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cts_addref(CustomTimeSource_t *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cts_rel(CustomTimeSource_t *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI cts_chars(CustomTimeSource_t *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI cts_corr(CustomTimeSource_t *s, DWORD r, LONGLONG *ct, LONGLONG *st)
{
    (void)s; (void)r;
    LONGLONG t = (LONGLONG)GetTickCount64() * 10000LL;
    *ct = t; *st = t;
    return S_OK;
}
static HRESULT WINAPI cts_ckey(CustomTimeSource_t *s, DWORD *k) { (void)s; *k = 0; return S_OK; }
static HRESULT WINAPI cts_state(CustomTimeSource_t *s, DWORD r, DWORD *st) { (void)s; (void)r; *st = 1; return S_OK; }
static HRESULT WINAPI cts_props(CustomTimeSource_t *s, void *p) { (void)s; memset(p, 0, 48); return S_OK; }
static HRESULT WINAPI cts_under(CustomTimeSource_t *s, void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static const CustomTimeSourceVtbl_t g_cts_vtbl = {
    cts_qi, cts_addref, cts_rel, cts_chars, cts_corr, cts_ckey, cts_state, cts_props, cts_under
};

typedef struct IMFPresClock_t IMFPresClock_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFPresClock_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFPresClock_t *);
    ULONG   (WINAPI *Release)(IMFPresClock_t *);
    HRESULT (WINAPI *GetClockCharacteristics)(IMFPresClock_t *, DWORD *);
    HRESULT (WINAPI *GetCorrelatedTime)(IMFPresClock_t *, DWORD, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetContinuityKey)(IMFPresClock_t *, DWORD *);
    HRESULT (WINAPI *GetState)(IMFPresClock_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetProperties)(IMFPresClock_t *, void *);
    HRESULT (WINAPI *SetTimeSource)(IMFPresClock_t *, void *);
    HRESULT (WINAPI *GetTimeSource)(IMFPresClock_t *, void **);
    HRESULT (WINAPI *GetTime)(IMFPresClock_t *, LONGLONG *);
    HRESULT (WINAPI *AddClockStateSink)(IMFPresClock_t *, void *);
    HRESULT (WINAPI *RemoveClockStateSink)(IMFPresClock_t *, void *);
    HRESULT (WINAPI *Start)(IMFPresClock_t *, LONGLONG);
    HRESULT (WINAPI *Stop)(IMFPresClock_t *);
    HRESULT (WINAPI *Pause)(IMFPresClock_t *);
} IMFPresClockVtbl_t;
struct IMFPresClock_t { const IMFPresClockVtbl_t *lpVtbl; };

static const GUID IID_IMFRateControl_t = { 0x88ddcd21, 0x03c3, 0x4275, { 0x91,0xed,0x55,0xee,0x39,0x29,0x32,0x86 } };
typedef struct IMFRateCtrl_t IMFRateCtrl_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFRateCtrl_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFRateCtrl_t *);
    ULONG   (WINAPI *Release)(IMFRateCtrl_t *);
    HRESULT (WINAPI *SetRate)(IMFRateCtrl_t *, BOOL, float);
    HRESULT (WINAPI *GetRate)(IMFRateCtrl_t *, BOOL *, float *);
} IMFRateCtrlVtbl_t;
struct IMFRateCtrl_t { const IMFRateCtrlVtbl_t *lpVtbl; };

static void child_mfsession_poll_exit(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    if (!mfp || !mf) ExitProcess(20);
    typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFCreatePresClock_t)(IMFPresClock_t **);
    pMFStartup_t fnStart = (pMFStartup_t)(void *)GetProcAddress(mfp, "MFStartup");
    pMFCreatePresClock_t fnClock = (pMFCreatePresClock_t)(void *)GetProcAddress(mf, "MFCreatePresentationClock");
    if (!fnStart || !fnClock) ExitProcess(21);
    if (FAILED(fnStart(0x00020070u, 0))) ExitProcess(22);
    IMFPresClock_t *clk = NULL;
    if (FAILED(fnClock(&clk)) || !clk) ExitProcess(23);
    static CustomTimeSource_t src = { &g_cts_vtbl, 1 };
    if (FAILED(clk->lpVtbl->SetTimeSource(clk, &src))) ExitProcess(24);
    IMFRateCtrl_t *rc = NULL;
    if (SUCCEEDED(clk->lpVtbl->QueryInterface(clk, &IID_IMFRateControl_t, (void **)&rc)) && rc) {
        rc->lpVtbl->SetRate(rc, FALSE, 0.0f);
        rc->lpVtbl->Release(rc);
    }
    clk->lpVtbl->Start(clk, 0);
    Sleep(30);
    /* poll_proc is parked at rate 0 in tt_cond_wait_look; ExitProcess must complete promptly */
    ExitProcess(0);
}

static void test_mfsession_poll_exit(void)
{
    int ec = run_child_mode("--child-mfsession-poll", 5000);
    CHECK(ec == 0, "child mfsession poll_proc ExitProcess exited cleanly (ec=%d)", ec);
}

/* ---- 3. rtworkq TerminateThread inside ShutdownStart (H56-DLK-03 MTA leak) ---- */
static const GUID IID_IRtwqPlatformEvents_t = { 0x63d9255a, 0x7ff1, 0x4b61, { 0x8f,0xaf,0xed,0x64,0x60,0xda,0xcf,0x2b } };

typedef struct TestRtwqEv_t TestRtwqEv_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestRtwqEv_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(TestRtwqEv_t *);
    ULONG   (WINAPI *Release)(TestRtwqEv_t *);
    HRESULT (WINAPI *InitializationComplete)(TestRtwqEv_t *);
    HRESULT (WINAPI *ShutdownStart)(TestRtwqEv_t *);
    HRESULT (WINAPI *ShutdownComplete)(TestRtwqEv_t *);
} TestRtwqEvVtbl_t;
struct TestRtwqEv_t {
    const TestRtwqEvVtbl_t *lpVtbl;
    LONG refs;
    HANDLE entered;
    HANDLE hold;
};
static HRESULT WINAPI rtwev_qi(TestRtwqEv_t *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IRtwqPlatformEvents_t)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rtwev_addref(TestRtwqEv_t *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rtwev_rel(TestRtwqEv_t *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rtwev_init(TestRtwqEv_t *s) { (void)s; return S_OK; }
static HRESULT WINAPI rtwev_shut_start(TestRtwqEv_t *s)
{
    if (s->entered) SetEvent(s->entered);
    if (s->hold) WaitForSingleObject(s->hold, 5000);
    return S_OK;
}
static HRESULT WINAPI rtwev_shut_done(TestRtwqEv_t *s) { (void)s; return S_OK; }
static const TestRtwqEvVtbl_t g_rtwev_vtbl = {
    rtwev_qi, rtwev_addref, rtwev_rel, rtwev_init, rtwev_shut_start, rtwev_shut_done
};

typedef HRESULT (WINAPI *pRtwqStartup_t)(void);
typedef HRESULT (WINAPI *pRtwqShutdown_t)(void);
typedef HRESULT (WINAPI *pRtwqRegEv_t)(void *);
typedef HRESULT (WINAPI *pRtwqUnregEv_t)(void *);

static DWORD WINAPI rtwq_shutdown_thr(void *p)
{
    pRtwqShutdown_t fn = (pRtwqShutdown_t)p;
    fn();
    return 0;
}

static void test_rtworkq_mta_terminate(void)
{
    int type = 0, qual = 0;
    HRESULT hr0 = query_apt(&type, &qual);
    CHECK(hr0 == (HRESULT)0x800401F0, "initial CoGetApartmentType CO_E_NOTINITIALIZED (got 0x%08lx)", (unsigned long)hr0);

    HMODULE rtwq = LoadLibraryA("rtworkq.dll");
    CHECK(rtwq != NULL, "LoadLibraryA(rtworkq.dll)");
    if (!rtwq) return;
    pRtwqStartup_t pStart = (pRtwqStartup_t)(void *)GetProcAddress(rtwq, "RtwqStartup");
    pRtwqShutdown_t pShut = (pRtwqShutdown_t)(void *)GetProcAddress(rtwq, "RtwqShutdown");
    pRtwqRegEv_t pReg = (pRtwqRegEv_t)(void *)GetProcAddress(rtwq, "RtwqRegisterPlatformEvents");
    pRtwqUnregEv_t pUnreg = (pRtwqUnregEv_t)(void *)GetProcAddress(rtwq, "RtwqUnregisterPlatformEvents");
    CHECK(pStart && pShut && pReg && pUnreg, "rtworkq exports");
    if (!pStart || !pShut || !pReg || !pUnreg) return;

    TestRtwqEv_t ev = { &g_rtwev_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    CHECK(SUCCEEDED(pReg(&ev)), "RtwqRegisterPlatformEvents");

    CHECK(SUCCEEDED(pStart()), "RtwqStartup");
    /* Implicit MTA must now be alive */
    CHECK(query_apt(&type, &qual) == S_OK && type == 1, "implicit MTA active after RtwqStartup (type=%d)", type);

    HANDLE th = CreateThread(NULL, 0, rtwq_shutdown_thr, (void *)pShut, 0, NULL);
    CHECK(th != NULL, "CreateThread rtwq_shutdown_thr");
    if (th) {
        CHECK(WaitForSingleObject(ev.entered, 5000) == WAIT_OBJECT_0, "ShutdownStart entered");
        CHECK(TerminateThread(th, 0) != 0, "TerminateThread inside RtwqShutdown");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wait terminated RtwqShutdown thread");
        CloseHandle(th);
    }
    pUnreg(&ev);
    CloseHandle(ev.entered);
    CloseHandle(ev.hold);

    /* Process-wide MTA usage must NOT be leaked after TerminateThread in RtwqShutdown! */
    HRESULT hr1 = query_apt(&type, &qual);
    CHECK(hr1 == (HRESULT)0x800401F0, "MTA usage drained after TerminateThread in RtwqShutdown (got 0x%08lx type=%d)", (unsigned long)hr1, type);

    /* Verify platform_shutting_down was also cleared and subsequent startup/shutdown works */
    CHECK(SUCCEEDED(pStart()), "RtwqStartup #2 after TerminateThread");
    CHECK(SUCCEEDED(pShut()), "RtwqShutdown #2 after TerminateThread");
    HRESULT hr2 = query_apt(&type, &qual);
    CHECK(hr2 == (HRESULT)0x800401F0, "MTA uninitialized after RtwqShutdown #2 (got 0x%08lx)", (unsigned long)hr2);
}

/* ---- 4. propsheet u_sheet TerminateThread (H56-DLK-03) ---- */
static HANDLE g_ps_entered;
static HANDLE g_ps_hold;
static int CALLBACK ps_block_cb(HWND hwnd, UINT msg, LPARAM lp)
{
    (void)hwnd; (void)lp;
    if (msg == PSCB_PRECREATE) {
        SetEvent(g_ps_entered);
        WaitForSingleObject(g_ps_hold, 5000);
    }
    return 0;
}
static INT_PTR CALLBACK ps_dummy_dlg(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)m; (void)w; (void)l;
    return FALSE;
}
static DWORD WINAPI ps_worker_thr(void *p)
{
    (void)p;
    typedef struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } MinDlg;
    static MinDlg dlg = { { WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, 100, 60 }, 0, 0, 0 };
    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof psp);
    psp.dwSize = sizeof psp;
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
    psp.pResource = &dlg.dt;
    psp.pfnDlgProc = ps_dummy_dlg;
    psp.pszTitle = L"P1";

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof psh);
    psh.dwSize = sizeof psh;
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_USECALLBACK | PSH_MODELESS;
    psh.nPages = 1;
    psh.ppsp = &psp;
    psh.pfnCallback = ps_block_cb;
    psh.pszCaption = L"H56Test";
    PropertySheetW(&psh);
    return 0;
}

static void test_propsheet_terminate(void)
{
    g_ps_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ps_hold = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, ps_worker_thr, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread ps_worker_thr");
    if (th) {
        CHECK(WaitForSingleObject(g_ps_entered, 5000) == WAIT_OBJECT_0, "PSCB_PRECREATE entered");
        CHECK(TerminateThread(th, 0) != 0, "TerminateThread inside PropertySheetW");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wait terminated PropertySheetW thread");
        CloseHandle(th);
    }
    CloseHandle(g_ps_entered);
    CloseHandle(g_ps_hold);

    /* Now create and destroy a normal modeless PropertySheetW (also drains retired sheet) */
    typedef struct { DLGTEMPLATE dt; WORD menu, cls, title; } MinDlg;
    static MinDlg dlg = { { WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, 100, 60 }, 0, 0, 0 };
    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof psp);
    psp.dwSize = sizeof psp;
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
    psp.pResource = &dlg.dt;
    psp.pfnDlgProc = ps_dummy_dlg;
    psp.pszTitle = L"OK";
    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof psh);
    psh.dwSize = sizeof psh;
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS;
    psh.nPages = 1;
    psh.ppsp = &psp;
    psh.pszCaption = L"H56After";
    HWND h = (HWND)PropertySheetW(&psh);
    CHECK(h != NULL && IsWindow(h), "post-terminate modeless PropertySheetW succeeded");
    if (h) DestroyWindow(h);
}

/* ---- 5. treeview in_scroll unwind (H56-DLK-03) ---- */
static jmp_buf g_tv_jmp;
static int g_tv_should_jmp;
static int g_tv_dispinfo_calls;

static LRESULT CALLBACK tv_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFY) {
        NMHDR *nm = (NMHDR *)l;
        if (nm && (nm->code == TVN_GETDISPINFOW || nm->code == TVN_GETDISPINFOA)) {
            g_tv_dispinfo_calls++;
            if (g_tv_should_jmp) {
                g_tv_should_jmp = 0;
                longjmp(g_tv_jmp, 1);
            }
            NMTVDISPINFOW *di = (NMTVDISPINFOW *)l;
            if ((di->item.mask & TVIF_TEXT) && di->item.pszText && di->item.cchTextMax > 4)
                wcscpy(di->item.pszText, L"Item");
            return 0;
        }
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_treeview_scroll_unwind(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = tv_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H56TvParent";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"H56TvParent", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindow parent");
    if (!parent) return;
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_LINESATROOT,
                              0, 0, 180, 100, parent, (HMENU)101, wc.hInstance, NULL);
    CHECK(tv != NULL, "CreateWindow SysTreeView32");
    if (tv) {
        TVINSERTSTRUCTW ins;
        memset(&ins, 0, sizeof ins);
        ins.hParent = TVI_ROOT;
        ins.hInsertAfter = TVI_LAST;
        ins.item.mask = TVIF_TEXT;
        ins.item.pszText = LPSTR_TEXTCALLBACKW;

        /* Insert first item normally, then trigger update_scroll with longjmp inside TVN_GETDISPINFO */
        HTREEITEM h1 = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        CHECK(h1 != NULL, "TVM_INSERTITEMW #1");
        g_tv_dispinfo_calls = 0;
        g_tv_should_jmp = 1;
        if (setjmp(g_tv_jmp) == 0) {
            SendMessageW(tv, WM_SIZE, 0, MAKELPARAM(180, 80));
        }
        /* After longjmp out of update_scroll, in_scroll must be cleared so subsequent scroll updates still fire TVN_GETDISPINFO */
        g_tv_should_jmp = 0;
        int before = g_tv_dispinfo_calls;
        HTREEITEM h2 = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        CHECK(h2 != NULL, "TVM_INSERTITEMW #2 after longjmp");
        SendMessageW(tv, WM_SIZE, 0, MAKELPARAM(180, 60));
        CHECK(g_tv_dispinfo_calls > before, "in_scroll cleared after unwind (before=%d after=%d)", before, g_tv_dispinfo_calls);
        DestroyWindow(tv);
    }
    DestroyWindow(parent);
}

/* ---- 6. dsound mta_cookie cleanup on Release (H56-DLK-03) ---- */
static void test_dsound_mta_cleanup(void)
{
    int type = 0, qual = 0;
    CHECK(query_apt(&type, &qual) == (HRESULT)0x800401F0, "pre-dsound MTA uninitialized");
    HMODULE ds = LoadLibraryA("dsound.dll");
    CHECK(ds != NULL, "LoadLibraryA(dsound.dll)");
    if (!ds) return;
    typedef HRESULT (WINAPI *pDSC_t)(const GUID *, IUnknown **, IUnknown *);
    pDSC_t pDSC = (pDSC_t)(void *)GetProcAddress(ds, "DirectSoundCreate");
    CHECK(pDSC != NULL, "DirectSoundCreate export");
    if (!pDSC) return;
    IUnknown *obj = NULL;
    HRESULT hr = pDSC(NULL, &obj, NULL);
    if (SUCCEEDED(hr) && obj) {
        obj->lpVtbl->Release(obj);
        HRESULT hra = query_apt(&type, &qual);
        CHECK(hra == (HRESULT)0x800401F0, "post-dsound Release MTA uninitialized (got 0x%08lx type=%d)", (unsigned long)hra, type);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-wmv-clock") == 0) {
        child_wmv_refclock_exit();
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-mfsession-poll") == 0) {
        child_mfsession_poll_exit();
        return 0;
    }

    test_rtworkq_mta_terminate();
    test_dsound_mta_cleanup();
    test_wmv_refclock();
    test_mfsession_poll_exit();
    test_propsheet_terminate();
    test_treeview_scroll_unwind();

    if (g_fail) {
        fprintf(stderr, "TEST_H56_P0_DLK1_DLK2_UAF1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H56_P0_DLK1_DLK2_UAF1_1440 OK\n");
    return 0;
}
