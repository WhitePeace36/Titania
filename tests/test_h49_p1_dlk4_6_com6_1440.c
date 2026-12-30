#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal mock COM object for ole32_ext + comsvcs refcount tests ---- */
typedef struct MockUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *self, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *self);
    ULONG   (WINAPI *Release)(void *self);
} MockUnkVtbl;

typedef struct MockUnk {
    const MockUnkVtbl *lpVtbl;
    volatile LONG refs;
} MockUnk;

static HRESULT WINAPI mock_qi(void *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(void *self)
{
    MockUnk *m = (MockUnk *)self;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mock_release(void *self)
{
    MockUnk *m = (MockUnk *)self;
    return (ULONG)InterlockedDecrement(&m->refs);
}
static const MockUnkVtbl g_mock_vtbl = { mock_qi, mock_addref, mock_release };

/* ---- 1. H49-COM-06 (pipe.cpp): TerminateThread alertable pipe eventfd FD leak ---- */
static int count_proc_self_fds(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int cnt = 0;
    do {
        if (fd.cFileName[0] != '.') cnt++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return cnt;
}

typedef struct PipeTermArg {
    HANDLE hPipe;
    HANDLE hReady;
} PipeTermArg;

static DWORD WINAPI pipe_alertable_worker(void *arg)
{
    PipeTermArg *a = (PipeTermArg *)arg;
    BYTE buf[16];
    DWORD got = 0;
    /* Complete one synchronous alertable read so tl_sio_efd is created & cached. */
    ReadFile(a->hPipe, buf, 4, &got, NULL);
    SetEvent(a->hReady);
    /* Block in a second alertable read waiting for TerminateThread. */
    ReadFile(a->hPipe, buf, 4, &got, NULL);
    return 0;
}

typedef LONG (WINAPI *pNtCreateFile)(PHANDLE, ACCESS_MASK, void *, void *, PLARGE_INTEGER,
                                     ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_LOCAL;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_LOCAL *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_LOCAL;
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB_LOCAL;

static void test_pipe_efd_terminate_no_leak(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtCreateFile fnNtCreateFile = (pNtCreateFile)GetProcAddress(ntdll, "NtCreateFile");
    CHECK(fnNtCreateFile != NULL, "NtCreateFile missing");
    if (!fnNtCreateFile) return;

    /* Warm up once to stabilize baseline FD count. */
    int fd_before = count_proc_self_fds();
    CHECK(fd_before > 0, "could not read Z:\\proc\\self\\fd (%d)", fd_before);
    if (fd_before <= 0) return;

    const int N = 32;
    for (int i = 0; i < N; i++) {
        WCHAR pname[128];
        WCHAR ntname[160];
        wsprintfW(pname, L"\\\\.\\pipe\\tt_h49_efd_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        wsprintfW(ntname, L"\\??\\pipe\\tt_h49_efd_%lu_%d", (unsigned long)GetCurrentProcessId(), i);

        HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                       PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                       2, 4096, 4096, 0, NULL);
        CHECK(hSrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed (%lu)", (unsigned long)GetLastError());
        if (hSrv == INVALID_HANDLE_VALUE) break;

        US_LOCAL us;
        us.Length = (USHORT)(lstrlenW(ntname) * sizeof(WCHAR));
        us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
        us.Buffer = ntname;
        OA_LOCAL oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        IOSB_LOCAL iosb = {};
        HANDLE hCli = NULL;
        /* FILE_SYNCHRONOUS_IO_ALERT (0x10) triggers pipe_sio_poll_n -> eventfd caching */
        LONG st = fnNtCreateFile(&hCli, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                                 &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 1 /* FILE_OPEN */, 0x10 /* FILE_SYNCHRONOUS_IO_ALERT */, NULL, 0);
        CHECK(st == 0 && hCli != NULL, "NtCreateFile alertable pipe failed (0x%08lx)", (unsigned long)st);
        if (st != 0 || !hCli) { CloseHandle(hSrv); break; }

        HANDLE hReady = CreateEventW(NULL, TRUE, FALSE, NULL);
        PipeTermArg arg = { hCli, hReady };
        HANDLE th = CreateThread(NULL, 0, pipe_alertable_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread pipe worker failed");
        if (th) {
            DWORD wr = 0;
            WriteFile(hSrv, "PING", 4, &wr, NULL);
            WaitForSingleObject(hReady, 5000);
            Sleep(5);
            TerminateThread(th, 99);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(hReady);
        CloseHandle(hCli);
        CloseHandle(hSrv);
    }

    int fd_after = count_proc_self_fds();
    int delta = fd_after - fd_before;
    CHECK(delta <= 4, "pipe TerminateThread leaked Linux FDs: before=%d after=%d delta=%d",
          fd_before, fd_after, delta);
}

/* ---- 2. H49-COM-06 (rpcrt4_ext): I_RpcTransGetThreadEvent handle leak ---- */
typedef HANDLE (WINAPI *pI_RpcTransGetThreadEvent)(void);
static pI_RpcTransGetThreadEvent g_fnRpcTransEv = NULL;

static DWORD WINAPI rpc_ev_normal_worker(void *arg)
{
    (void)arg;
    HANDLE h = g_fnRpcTransEv();
    if (!h) return 1;
    HANDLE h2 = g_fnRpcTransEv();
    if (h != h2) return 2;
    return 0;
}

static DWORD WINAPI rpc_ev_term_worker(void *arg)
{
    HANDLE ready = (HANDLE)arg;
    HANDLE h = g_fnRpcTransEv();
    SetEvent(ready);
    if (h) WaitForSingleObject(h, INFINITE);
    return 0;
}

static void test_rpc_trans_event_cleanup(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    g_fnRpcTransEv = rpc ? (pI_RpcTransGetThreadEvent)GetProcAddress(rpc, "I_RpcTransGetThreadEvent") : NULL;
    CHECK(g_fnRpcTransEv != NULL, "I_RpcTransGetThreadEvent missing");
    if (!g_fnRpcTransEv) return;

    /* Warm main thread once */
    HANDLE main_ev = g_fnRpcTransEv();
    CHECK(main_ev != NULL, "main thread I_RpcTransGetThreadEvent returned NULL");

    DWORD h_before = 0, h_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h_before);

    for (int i = 0; i < 24; i++) {
        HANDLE th = CreateThread(NULL, 0, rpc_ev_normal_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread rpc normal failed");
        if (th) {
            WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(ec == 0, "rpc normal worker failed (%lu)", (unsigned long)ec);
            CloseHandle(th);
        }
    }
    for (int i = 0; i < 24; i++) {
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, rpc_ev_term_worker, ready, 0, NULL);
        CHECK(th != NULL, "CreateThread rpc term failed");
        if (th) {
            WaitForSingleObject(ready, 5000);
            TerminateThread(th, 77);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(ready);
    }
    /* Trigger one call on main thread to guarantee drain hook ran */
    (void)g_fnRpcTransEv();

    GetProcessHandleCount(GetCurrentProcess(), &h_after);
    int delta = (int)h_after - (int)h_before;
    CHECK(delta <= 4, "I_RpcTransGetThreadEvent leaked NT handles: before=%lu after=%lu delta=%d",
          (unsigned long)h_before, (unsigned long)h_after, delta);
}

/* ---- 3. H49-COM-06 (ole32_ext): CoSetMessageDispatcher COM ref leak ---- */
typedef void (WINAPI *pCoSetMessageDispatcher)(void *);
typedef void (WINAPI *pCoHandlePriorityEventsFromMessagePump)(void);
static pCoSetMessageDispatcher g_fnSetMsgDisp = NULL;

typedef struct DispArg {
    MockUnk *obj;
    HANDLE ready;
    HANDLE block;
} DispArg;

static DWORD WINAPI disp_normal_worker(void *arg)
{
    DispArg *a = (DispArg *)arg;
    g_fnSetMsgDisp(a->obj);
    return 0;
}

static DWORD WINAPI disp_term_worker(void *arg)
{
    DispArg *a = (DispArg *)arg;
    g_fnSetMsgDisp(a->obj);
    SetEvent(a->ready);
    WaitForSingleObject(a->block, INFINITE);
    return 0;
}

static void test_ole32_msg_dispatcher_cleanup(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    g_fnSetMsgDisp = combase ? (pCoSetMessageDispatcher)GetProcAddress(combase, (LPCSTR)110) : NULL;
    pCoHandlePriorityEventsFromMessagePump fnHandle =
        combase ? (pCoHandlePriorityEventsFromMessagePump)GetProcAddress(combase, (LPCSTR)111) : NULL;
    if (!g_fnSetMsgDisp) {
        HMODULE ole32 = LoadLibraryA("ole32.dll");
        g_fnSetMsgDisp = ole32 ? (pCoSetMessageDispatcher)GetProcAddress(ole32, "CoSetMessageDispatcher") : NULL;
        fnHandle = ole32 ? (pCoHandlePriorityEventsFromMessagePump)GetProcAddress(ole32, "CoHandlePriorityEventsFromMessagePump") : NULL;
    }
    CHECK(g_fnSetMsgDisp != NULL, "CoSetMessageDispatcher missing");
    if (!g_fnSetMsgDisp) return;

    MockUnk obj = { &g_mock_vtbl, 1 };

    /* Normal exit must release dispatcher ref */
    DispArg a = { &obj, NULL, NULL };
    HANDLE th = CreateThread(NULL, 0, disp_normal_worker, &a, 0, NULL);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    if (fnHandle) fnHandle();
    CHECK(obj.refs == 1, "CoSetMessageDispatcher leaked ref on normal thread exit (refs=%ld)", (long)obj.refs);

    /* TerminateThread must release dispatcher ref (deferred safely off drain hook) */
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE block = CreateEventW(NULL, TRUE, FALSE, NULL);
    DispArg b = { &obj, ready, block };
    th = CreateThread(NULL, 0, disp_term_worker, &b, 0, NULL);
    if (th) {
        WaitForSingleObject(ready, 5000);
        CHECK(obj.refs == 2, "CoSetMessageDispatcher did not AddRef (refs=%ld)", (long)obj.refs);
        TerminateThread(th, 55);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(ready);
    CloseHandle(block);
    /* Drain deferred COM release on normal API entry */
    if (fnHandle) fnHandle();
    else g_fnSetMsgDisp(NULL);
    CHECK(obj.refs == 1, "CoSetMessageDispatcher leaked ref on TerminateThread (refs=%ld)", (long)obj.refs);

    /* Bogus pointer must not crash */
    g_fnSetMsgDisp((void *)(uintptr_t)0x12345);
}

/* ---- 4. H49-COM-06 (comsvcs): ServiceDomainTls leak on normal exit & TerminateThread ---- */
typedef HRESULT (WINAPI *pCoEnterServiceDomain)(void *);
typedef void    (WINAPI *pCoLeaveServiceDomain)(void *);
static pCoEnterServiceDomain g_fnEnterSD = NULL;
static pCoLeaveServiceDomain g_fnLeaveSD = NULL;

/* Re-entrant AddRef mock: calls CoLeaveServiceDomain / CoEnterServiceDomain inside AddRef(). */
typedef struct ReentUnk {
    const MockUnkVtbl *lpVtbl;
    volatile LONG refs;
    int mode; /* 1 = leave on addref, 2 = enter(inner) on addref */
    int fired;
    MockUnk *inner;
} ReentUnk;

static ULONG WINAPI reent_addref(void *self)
{
    ReentUnk *r = (ReentUnk *)self;
    if (!r->fired) {
        r->fired = 1;
        if (r->mode == 1) g_fnLeaveSD(NULL);
        else if (r->mode == 2) g_fnEnterSD(r->inner);
    }
    return (ULONG)InterlockedIncrement(&r->refs);
}
static const MockUnkVtbl g_reent_vtbl = { mock_qi, reent_addref, mock_release };

static DWORD WINAPI sd_normal_worker(void *arg)
{
    DispArg *a = (DispArg *)arg;
    g_fnEnterSD(a->obj);
    g_fnEnterSD(a->obj);
    return 0;
}

static DWORD WINAPI sd_term_worker(void *arg)
{
    DispArg *a = (DispArg *)arg;
    g_fnEnterSD(a->obj);
    g_fnEnterSD(a->obj);
    SetEvent(a->ready);
    WaitForSingleObject(a->block, INFINITE);
    return 0;
}

static void test_comsvcs_service_domain_cleanup(void)
{
    HMODULE cs = LoadLibraryA("comsvcs.dll");
    g_fnEnterSD = cs ? (pCoEnterServiceDomain)GetProcAddress(cs, "CoEnterServiceDomain") : NULL;
    g_fnLeaveSD = cs ? (pCoLeaveServiceDomain)GetProcAddress(cs, "CoLeaveServiceDomain") : NULL;
    CHECK(g_fnEnterSD && g_fnLeaveSD, "CoEnter/LeaveServiceDomain missing");
    if (!g_fnEnterSD || !g_fnLeaveSD) return;

    MockUnk cfg = { &g_mock_vtbl, 1 };

    /* Normal exit: 2 nested frames released */
    DispArg a = { &cfg, NULL, NULL };
    HANDLE th = CreateThread(NULL, 0, sd_normal_worker, &a, 0, NULL);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    g_fnLeaveSD(NULL);
    CHECK(cfg.refs == 1, "ServiceDomainTls leaked ref on normal exit (refs=%ld)", (long)cfg.refs);

    /* TerminateThread: 2 nested frames released */
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE block = CreateEventW(NULL, TRUE, FALSE, NULL);
    DispArg b = { &cfg, ready, block };
    th = CreateThread(NULL, 0, sd_term_worker, &b, 0, NULL);
    if (th) {
        WaitForSingleObject(ready, 5000);
        CHECK(cfg.refs == 3, "CoEnterServiceDomain did not AddRef x2 (refs=%ld)", (long)cfg.refs);
        TerminateThread(th, 44);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(ready);
    CloseHandle(block);
    g_fnLeaveSD(NULL);
    CHECK(cfg.refs == 1, "ServiceDomainTls leaked ref on TerminateThread (refs=%ld)", (long)cfg.refs);

    /* Re-entrant AddRef(): CoLeaveServiceDomain inside AddRef() (deletes slot) and nested CoEnterServiceDomain */
    CHECK(g_fnEnterSD(&cfg) == S_OK && cfg.refs == 2, "outer CoEnterServiceDomain(&cfg) failed");
    ReentUnk rleave = { &g_reent_vtbl, 1, 1, 0, NULL };
    CHECK(g_fnEnterSD(&rleave) == S_OK && rleave.fired == 1 && rleave.refs == 2 && cfg.refs == 1,
          "re-entrant CoLeaveServiceDomain inside AddRef failed (fired=%d rrefs=%ld crefs=%ld)",
          rleave.fired, (long)rleave.refs, (long)cfg.refs);
    g_fnLeaveSD(NULL);
    CHECK(rleave.refs == 1, "re-entrant CoLeaveServiceDomain leaked ref (refs=%ld)", (long)rleave.refs);

    ReentUnk renter = { &g_reent_vtbl, 1, 2, 0, &cfg };
    CHECK(g_fnEnterSD(&renter) == S_OK && renter.fired == 1 && renter.refs == 2 && cfg.refs == 2,
          "re-entrant CoEnterServiceDomain inside AddRef failed (fired=%d rrefs=%ld crefs=%ld)",
          renter.fired, (long)renter.refs, (long)cfg.refs);
    g_fnLeaveSD(NULL);
    g_fnLeaveSD(NULL);
    CHECK(renter.refs == 1 && cfg.refs == 1, "re-entrant CoEnterServiceDomain leaked ref (rrefs=%ld crefs=%ld)",
          (long)renter.refs, (long)cfg.refs);
}

/* ---- 5. H49-COM-06 (kernel32_win10_txf): PvcStack cleanup on normal exit & TerminateThread ---- */
typedef HRESULT (WINAPI *pCreatePVC)(const WCHAR *, HANDLE *);
typedef void    (WINAPI *pReleasePVC)(HANDLE);
typedef HRESULT (WINAPI *pActivatePVC)(HANDLE, ULONG_PTR *);
typedef void    (WINAPI *pDeactivatePVC)(ULONG_PTR);
typedef HANDLE  (WINAPI *pGetCurrentPVC)(void);
static pActivatePVC g_fnActPVC = NULL;

typedef struct PvcArg {
    HANDLE ctx;
    HANDLE ready;
    HANDLE block;
} PvcArg;

static DWORD WINAPI pvc_term_worker(void *arg)
{
    PvcArg *a = (PvcArg *)arg;
    ULONG_PTR cookie = 0;
    g_fnActPVC(a->ctx, &cookie);
    SetEvent(a->ready);
    WaitForSingleObject(a->block, INFINITE);
    return 0;
}

static void test_txf_pvc_cleanup(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pCreatePVC fnCreate = (pCreatePVC)GetProcAddress(k32, "CreatePackageVirtualizationContext");
    pReleasePVC fnRelease = (pReleasePVC)GetProcAddress(k32, "ReleasePackageVirtualizationContext");
    g_fnActPVC = (pActivatePVC)GetProcAddress(k32, "ActivatePackageVirtualizationContext");
    pDeactivatePVC fnDeact = (pDeactivatePVC)GetProcAddress(k32, "DeactivatePackageVirtualizationContext");
    pGetCurrentPVC fnCur = (pGetCurrentPVC)GetProcAddress(k32, "GetCurrentPackageVirtualizationContext");
    CHECK(fnCreate && fnRelease && g_fnActPVC && fnDeact && fnCur, "PVC exports missing");
    if (!fnCreate || !fnRelease || !g_fnActPVC || !fnDeact || !fnCur) return;

    HANDLE ctx = NULL;
    HRESULT hr = fnCreate(L"TitaniaH49TestPkg_0123456789abc", &ctx);
    CHECK(hr == S_OK && ctx != NULL, "CreatePackageVirtualizationContext failed (0x%08lx)", (unsigned long)hr);
    if (hr != S_OK || !ctx) return;

    HANDLE block = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 16; i++) {
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        PvcArg a = { ctx, ready, block };
        HANDLE th = CreateThread(NULL, 0, pvc_term_worker, &a, 0, NULL);
        if (th) {
            WaitForSingleObject(ready, 5000);
            TerminateThread(th, 33);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(ready);
    }
    CloseHandle(block);
    /* Verify main thread can still activate/deactivate cleanly */
    ULONG_PTR cookie = 0;
    hr = g_fnActPVC(ctx, &cookie);
    CHECK(hr == S_OK && cookie != 0 && fnCur() != NULL, "main thread PVC activate failed");
    fnDeact(cookie);
    CHECK(fnCur() == NULL, "main thread PVC deactivate failed");
    fnRelease(ctx);
}

/* ---- 6. H49-DLK-06 (threadpool.cpp): concurrent CloseThreadpool + SuspendThread/ResumeThread ---- */
static volatile LONG g_tp_ran = 0;
static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_ran);
}

static DWORD WINAPI tp_churn_worker(void *arg)
{
    int loops = (int)(intptr_t)arg;
    for (int i = 0; i < loops; i++) {
        PTP_POOL pool = CreateThreadpool(NULL);
        if (!pool) return 1;
        SetThreadpoolThreadMaximum(pool, 2);
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, &env);
        if (w) {
            SubmitThreadpoolWork(w);
            WaitForThreadpoolWorkCallbacks(w, FALSE);
            CloseThreadpoolWork(w);
        }
        DestroyThreadpoolEnvironment(&env);
        CloseThreadpool(pool);
    }
    return 0;
}

static void test_threadpool_pin_drain_suspend(void)
{
    g_tp_ran = 0;
    HANDLE workers[3];
    for (int i = 0; i < 3; i++)
        workers[i] = CreateThread(NULL, 0, tp_churn_worker, (void *)(intptr_t)25, 0, NULL);

    /* Repeatedly Suspend/Resume churn workers while they contend in tp_pin_drain() */
    for (int r = 0; r < 15; r++) {
        for (int i = 0; i < 3; i++) {
            if (workers[i]) {
                if (SuspendThread(workers[i]) != (DWORD)-1) {
                    Sleep(1);
                    ResumeThread(workers[i]);
                }
            }
        }
    }
    DWORD wr = WaitForMultipleObjects(3, workers, TRUE, 10000);
    CHECK(wr >= WAIT_OBJECT_0 && wr < WAIT_OBJECT_0 + 3, "threadpool churn deadlocked/timed out (wr=%lu)", (unsigned long)wr);
    for (int i = 0; i < 3; i++) if (workers[i]) CloseHandle(workers[i]);
    CHECK(g_tp_ran == 75, "threadpool callbacks missed (%ld != 75)", (long)g_tp_ran);
}

/* ---- 7. H49-DLK-04 + H49-DLK-01 (winmm_mci.cpp) & H49-DLK-05 (wpcap.cpp) ---- */
typedef DWORD (WINAPI *pMciSendStringW)(const WCHAR *, WCHAR *, UINT, HWND);
typedef void *(WINAPI *pMciGetYieldProc)(UINT, DWORD *);
typedef DWORD_PTR (WINAPI *pMciGetDriverData)(UINT);

static void test_mci_and_wpcap_retire(void)
{
    HMODULE winmm = LoadLibraryA("winmm.dll");
    if (winmm) {
        pMciSendStringW fnSend = (pMciSendStringW)GetProcAddress(winmm, "mciSendStringW");
        pMciGetYieldProc fnGetY = (pMciGetYieldProc)GetProcAddress(winmm, "mciGetYieldProc");
        pMciGetDriverData fnGetD = (pMciGetDriverData)GetProcAddress(winmm, "mciGetDriverData");
        CHECK(fnSend && fnGetY && fnGetD, "winmm MCI exports missing");
        if (fnSend && fnGetY && fnGetD) {
            /* Invalid output pointer on mciGetYieldProc must not abandon cmd_lock */
            (void)fnGetY(1, (DWORD *)(uintptr_t)0x10);
            /* Subsequent cmd_lock calls must still succeed without deadlock */
            (void)fnGetD(1);
            WCHAR errbuf[64] = {};
            (void)fnSend(L"status nonexistent mode", errbuf, 64, NULL);
        }
    }
    HMODULE wpcap = LoadLibraryA("wpcap.dll");
    if (wpcap) {
        typedef void *(__cdecl *pPcapOpenDead)(int, int);
        typedef void  (__cdecl *pPcapClose)(void *);
        pPcapOpenDead fnDead = (pPcapOpenDead)GetProcAddress(wpcap, "pcap_open_dead");
        pPcapClose fnClose = (pPcapClose)GetProcAddress(wpcap, "pcap_close");
        if (fnDead && fnClose) {
            void *p = fnDead(1, 65535);
            CHECK(p != NULL, "pcap_open_dead returned NULL");
            if (p) fnClose(p);
        }
    }
}

/* ---- 8. H49-ABI-05 (session.cpp + ntdll.cpp): live guest PEB->SessionId ---- */
typedef LONG (WINAPI *pNtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
typedef BOOL (WINAPI *pWTSQuerySessionInformationW)(HANDLE, DWORD, int, WCHAR **, DWORD *);
typedef BOOL (WINAPI *pWTSEnumerateProcessesW)(HANDLE, DWORD, DWORD, void **, DWORD *);
typedef void (WINAPI *pWTSFreeMemory)(void *);
typedef struct { DWORD SessionId; DWORD ProcessId; WCHAR *pProcessName; void *pUserSid; } WTS_PROC_W_L;

static DWORD *peb_session_id_ptr(void)
{
    BYTE *peb = NULL;
#if defined(_WIN64) || defined(__x86_64__)
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    return (DWORD *)(peb + 0x2C0);
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    return (DWORD *)(peb + 0x1D4);
#endif
}

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    US_LOCAL ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
} SPI_PREFIX;

static void test_live_peb_session_id(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtQuerySystemInformation fnQSI = (pNtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    pWTSQuerySessionInformationW fnWTS = wts ? (pWTSQuerySessionInformationW)GetProcAddress(wts, "WTSQuerySessionInformationW") : NULL;
    pWTSEnumerateProcessesW fnWTSEnum = wts ? (pWTSEnumerateProcessesW)GetProcAddress(wts, "WTSEnumerateProcessesW") : NULL;
    pWTSFreeMemory fnWTSFree = wts ? (pWTSFreeMemory)GetProcAddress(wts, "WTSFreeMemory") : NULL;
    CHECK(fnQSI && fnWTS && fnWTSEnum && fnWTSFree, "QSI/WTS exports missing");
    if (!fnQSI || !fnWTS || !fnWTSEnum || !fnWTSFree) return;

    DWORD *psid = peb_session_id_ptr();
    DWORD orig_sid = *psid;
    const DWORD canary = 66;
    *psid = canary;

    /* Check WTSQuerySessionInformationW(WTS_CURRENT_SESSION, WTSSessionId=4) */
    WCHAR *wbuf = NULL;
    DWORD wbytes = 0;
    BOOL ok = fnWTS(NULL, 0xFFFFFFFFu /* WTS_CURRENT_SESSION */, 4 /* WTSSessionId */, &wbuf, &wbytes);
    CHECK(ok && wbuf && wbytes == 4 && *(DWORD *)wbuf == canary,
          "WTSQuerySessionInformationW(WTSSessionId) ignored live PEB->SessionId (ok=%d got=%lu)",
          (int)ok, (ok && wbuf) ? (unsigned long)*(DWORD *)wbuf : 0UL);
    if (wbuf) fnWTSFree(wbuf);

    /* Check explicit session query for live PEB->SessionId succeeds (wts_is_valid_session) */
    wbuf = NULL; wbytes = 0;
    ok = fnWTS(NULL, canary, 24 /* WTSSessionInfo */, &wbuf, &wbytes);
    CHECK(ok && wbuf != NULL, "WTSQuerySessionInformationW(canary, WTSSessionInfo) failed (%lu)",
          (unsigned long)GetLastError());
    if (wbuf) fnWTSFree(wbuf);

    /* Check WTSEnumerateProcessesW sees self with live PEB->SessionId */
    void *procs = NULL;
    DWORD pcnt = 0;
    int wts_found_self = 0;
    DWORD wts_self_sid = 0xFFFFFFFFu;
    if (fnWTSEnum(NULL, 0, 1, &procs, &pcnt) && procs) {
        WTS_PROC_W_L *arr = (WTS_PROC_W_L *)procs;
        DWORD mypid = GetCurrentProcessId();
        for (DWORD i = 0; i < pcnt; i++) {
            if (arr[i].ProcessId == mypid) {
                wts_found_self = 1;
                wts_self_sid = arr[i].SessionId;
                break;
            }
        }
        fnWTSFree(procs);
    }
    CHECK(wts_found_self && wts_self_sid == canary,
          "WTSEnumerateProcessesW missed self or stale SessionId (found=%d got=%lu want=%lu)",
          wts_found_self, (unsigned long)wts_self_sid, (unsigned long)canary);

    /* Check NtQuerySystemInformation(SystemProcessInformation=5) self SessionId */
    ULONG bufsz = 256 * 1024;
    BYTE *buf = (BYTE *)malloc(bufsz);
    ULONG retlen = 0;
    LONG st = buf ? fnQSI(5, buf, bufsz, &retlen) : -1;
    if (st == (LONG)0xC0000004 && retlen > bufsz) {
        free(buf);
        bufsz = retlen + 65536;
        buf = (BYTE *)malloc(bufsz);
        st = buf ? fnQSI(5, buf, bufsz, &retlen) : -1;
    }
    int found_self = 0;
    DWORD spi_sid = 0xFFFFFFFFu;
    if (st == 0 && buf) {
        ULONG off = 0;
        DWORD mypid = GetCurrentProcessId();
        for (;;) {
            SPI_PREFIX *p = (SPI_PREFIX *)(buf + off);
            if ((DWORD)(ULONG_PTR)p->UniqueProcessId == mypid) {
                found_self = 1;
                spi_sid = p->SessionId;
                break;
            }
            if (!p->NextEntryOffset) break;
            off += p->NextEntryOffset;
        }
    }
    free(buf);
    *psid = orig_sid;

    CHECK(found_self && spi_sid == canary,
          "SystemProcessInformation ignored live PEB->SessionId (found=%d got=%lu want=%lu)",
          found_self, (unsigned long)spi_sid, (unsigned long)canary);
}

/* ---- 9. H49-UNI-09 (schannel.cpp): dynamic slab growth beyond slab 0 (>256 concurrent handles) ---- */
typedef struct { ULONG_PTR dwLower, dwUpper; } SEC_HANDLE_L;
typedef struct { DWORD dwVersion, cCreds; void *paCred; void *hRootStore; DWORD cMappers; void *aphMappers; DWORD cSupportedAlgs; void *palgSupportedAlgs; DWORD grbitEnabledProtocols, dwMinimumCipherStrength, dwMaximumCipherStrength, dwSessionLifespan, dwFlags, dwCredFormat; } SCH_CRED_L;
typedef LONG (WINAPI *pAcquireCredentialsHandleW)(WCHAR *, WCHAR *, ULONG, void *, void *, void *, void *, SEC_HANDLE_L *, LARGE_INTEGER *);
typedef LONG (WINAPI *pFreeCredentialsHandle)(SEC_HANDLE_L *);

static void test_schannel_dynamic_slabs(void)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    pAcquireCredentialsHandleW fnAcq = sec ? (pAcquireCredentialsHandleW)GetProcAddress(sec, "AcquireCredentialsHandleW") : NULL;
    pFreeCredentialsHandle fnFree = sec ? (pFreeCredentialsHandle)GetProcAddress(sec, "FreeCredentialsHandle") : NULL;
    CHECK(fnAcq && fnFree, "Acquire/FreeCredentialsHandle missing");
    if (!fnAcq || !fnFree) return;

    /* Allocate 1024 concurrent handles (crosses slab 0 [256] -> slab 1 [512] -> slab 2 [1024]) */
    const int N = 1024;
    SEC_HANDLE_L *hs = (SEC_HANDLE_L *)calloc(N, sizeof(SEC_HANDLE_L));
    CHECK(hs != NULL, "calloc failed");
    if (!hs) return;

    SCH_CRED_L cred = {};
    cred.dwVersion = 4; /* SCHANNEL_CRED_VERSION */
    int created = 0;
    for (int i = 0; i < N; i++) {
        LARGE_INTEGER exp = {};
        LONG st = fnAcq(NULL, (WCHAR *)L"Microsoft Unified Security Protocol Provider",
                        2 /* SECPKG_CRED_OUTBOUND */, NULL, &cred, NULL, NULL, &hs[i], &exp);
        if (st != 0) {
            CHECK(0, "AcquireCredentialsHandleW failed at i=%d (0x%08lx)", i, (unsigned long)st);
            break;
        }
        CHECK(hs[i].dwLower != 0 && hs[i].dwLower != (ULONG_PTR)-1, "bad SecHandle dwLower at i=%d", i);
        created++;
    }
    CHECK(created == N, "created %d / %d schannel handles", created, N);
    for (int i = 0; i < created; i++) {
        LONG st = fnFree(&hs[i]);
        CHECK(st == 0, "FreeCredentialsHandle failed at i=%d (0x%08lx)", i, (unsigned long)st);
    }
    free(hs);
}

int main(void)
{
    test_pipe_efd_terminate_no_leak();
    test_rpc_trans_event_cleanup();
    test_ole32_msg_dispatcher_cleanup();
    test_comsvcs_service_domain_cleanup();
    test_txf_pvc_cleanup();
    test_threadpool_pin_drain_suspend();
    test_mci_and_wpcap_retire();
    test_live_peb_session_id();
    test_schannel_dynamic_slabs();

    if (g_fail) {
        fprintf(stderr, "TEST_H49_P1_DLK4_6_COM6_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H49_P1_DLK4_6_COM6_1440 OK\n");
    return 0;
}
