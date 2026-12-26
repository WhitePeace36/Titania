/* Regression tests for Hunt-14E core threadpool / IOCP / sync / comm fixes:
 *   H14E-1: tp_pool refcount pinning (tp_pin_pool, unregister before ref==0, TrySubmit/pool_set_min/apply_env)
 *   H14E-2: StartThreadpoolIo ST_S_ONE + ST_CLOSED under o->lock (no CancelThreadpoolIo wedge or CloseThreadpoolIo UAF)
 *   H14E-5: open_iocp ACCESS_SYSTEM_SECURITY with MAXIMUM_ALLOWED + handle leak on bad *out (open_iocp / NtAllocateReserveObject)
 *   H14E-6: NtQueryIoCompletion atomic p->sh & port_lock(p) for p->sh->more.count
 *   H14E-7: Win32 SignalObjectAndWait & SleepEx retry on STATUS_ALERTED (NtSignalAndWaitForSingleObject keeps 0x101)
 *   H14E-8: ov_wait_alerted & ov_wait_slow tt::UnwindUndo on ov_wait_buckets[h].waiters
 *   H14E-10: FlsFree clears all remaining fibers' FLS slots even on realloc OOM
 *   Bonus P1 (comm.cpp:545): overlapped comm submit fault-safe when ov is concurrently unmapped
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA;
typedef struct { ULONG Attributes; ACCESS_MASK GrantedAccess; ULONG HandleCount; ULONG PointerCount; ULONG Rest[10]; } OBI;

typedef NTSTATUS (WINAPI *NtCreateIoCompletion_t)(HANDLE *, ACCESS_MASK, OA *, ULONG);
typedef NTSTATUS (WINAPI *NtOpenIoCompletion_t)(HANDLE *, ACCESS_MASK, OA *);
typedef NTSTATUS (WINAPI *NtQueryIoCompletion_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *NtSetIoCompletion_t)(HANDLE, ULONG_PTR, PVOID, NTSTATUS, ULONG_PTR);
typedef NTSTATUS (WINAPI *NtAllocateReserveObject_t)(HANDLE *, OA *, ULONG);
typedef NTSTATUS (WINAPI *NtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *NtAlertThread_t)(HANDLE);
typedef NTSTATUS (WINAPI *NtSignalAndWaitForSingleObject_t)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *TpCallbackMayRunLong_t)(PTP_CALLBACK_INSTANCE);
typedef NTSTATUS (WINAPI *TpSetPoolStackInformation_t)(PTP_POOL, const TP_POOL_STACK_INFORMATION *);
typedef NTSTATUS (WINAPI *TpQueryPoolStackInformation_t)(PTP_POOL, TP_POOL_STACK_INFORMATION *);
typedef BOOL (WINAPI *GetOverlappedResultEx_t)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);

static NtCreateIoCompletion_t pNtCreateIoCompletion;
static NtOpenIoCompletion_t pNtOpenIoCompletion;
static NtQueryIoCompletion_t pNtQueryIoCompletion;
static NtSetIoCompletion_t pNtSetIoCompletion;
static NtAllocateReserveObject_t pNtAllocateReserveObject;
static NtQueryObject_t pNtQueryObject;
static NtAlertThread_t pNtAlertThread;
static NtSignalAndWaitForSingleObject_t pNtSignalAndWaitForSingleObject;
static TpCallbackMayRunLong_t pTpCallbackMayRunLong;
static TpSetPoolStackInformation_t pTpSetPoolStackInformation;
static TpQueryPoolStackInformation_t pTpQueryPoolStackInformation;
static GetOverlappedResultEx_t pGetOverlappedResultEx;

static void init_apis(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pNtCreateIoCompletion = (NtCreateIoCompletion_t)GetProcAddress(nt, "NtCreateIoCompletion");
    pNtOpenIoCompletion = (NtOpenIoCompletion_t)GetProcAddress(nt, "NtOpenIoCompletion");
    pNtQueryIoCompletion = (NtQueryIoCompletion_t)GetProcAddress(nt, "NtQueryIoCompletion");
    pNtSetIoCompletion = (NtSetIoCompletion_t)GetProcAddress(nt, "NtSetIoCompletion");
    pNtAllocateReserveObject = (NtAllocateReserveObject_t)GetProcAddress(nt, "NtAllocateReserveObject");
    pNtQueryObject = (NtQueryObject_t)GetProcAddress(nt, "NtQueryObject");
    pNtAlertThread = (NtAlertThread_t)GetProcAddress(nt, "NtAlertThread");
    pNtSignalAndWaitForSingleObject = (NtSignalAndWaitForSingleObject_t)GetProcAddress(nt, "NtSignalAndWaitForSingleObject");
    pTpCallbackMayRunLong = (TpCallbackMayRunLong_t)GetProcAddress(nt, "TpCallbackMayRunLong");
    pTpSetPoolStackInformation = (TpSetPoolStackInformation_t)GetProcAddress(nt, "TpSetPoolStackInformation");
    pTpQueryPoolStackInformation = (TpQueryPoolStackInformation_t)GetProcAddress(nt, "TpQueryPoolStackInformation");
    pGetOverlappedResultEx = (GetOverlappedResultEx_t)GetProcAddress(k32, "GetOverlappedResultEx");
}

static BOOL set_priv(LPCWSTR name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    LUID luid;
    BOOL ok = LookupPrivilegeValueW(NULL, name, &luid);
    if (ok) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

/* ---- H14E-5: open_iocp ACCESS_SYSTEM_SECURITY + bad *out handle leak ---- */
struct prot_flip_ctx {
    void *page;
    volatile LONG stop;
    DWORD prot_bad;
};
static DWORD WINAPI prot_flip_thread(void *arg)
{
    struct prot_flip_ctx *c = (struct prot_flip_ctx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, c->prot_bad, &old);
        Sleep(0);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
        Sleep(0);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h14e_5_open_iocp_and_reserve(void)
{
    CHECK(pNtCreateIoCompletion && pNtOpenIoCompletion && pNtAllocateReserveObject && pNtQueryObject,
          "H14E-5 APIs resolved");
    if (!pNtCreateIoCompletion || !pNtOpenIoCompletion || !pNtAllocateReserveObject || !pNtQueryObject) return;

    WCHAR name[128];
    wsprintfW(name, L"\\BaseNamedObjects\\h14e_iocp_1440_%lu", (unsigned long)GetCurrentProcessId());
    USTR us = { (USHORT)(lstrlenW(name) * sizeof(WCHAR)), (USHORT)((lstrlenW(name) + 1) * sizeof(WCHAR)), name };
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
    OA oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, &sd, NULL };

    HANDLE h_create = NULL;
    NTSTATUS st = pNtCreateIoCompletion(&h_create, IO_COMPLETION_ALL_ACCESS, &oa, 0);
    CHECK(st == 0 && h_create != NULL, "NtCreateIoCompletion st=0x%lx", (unsigned long)st);
    if (st != 0 || !h_create) return;

    /* (a) MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY must preserve ACCESS_SYSTEM_SECURITY */
    CHECK(set_priv(L"SeSecurityPrivilege", TRUE), "enable SeSecurityPrivilege");
    HANDLE h_open = NULL;
    st = pNtOpenIoCompletion(&h_open, MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY, &oa);
    CHECK(st == 0 && h_open != NULL, "NtOpenIoCompletion(MAX_ALLOWED|ACCESS_SYSTEM_SECURITY) st=0x%lx", (unsigned long)st);
    if (h_open) {
        OBI obi;
        memset(&obi, 0, sizeof(obi));
        NTSTATUS qst = pNtQueryObject(h_open, 0 /* ObjectBasicInformation */, &obi, sizeof(obi), NULL);
        CHECK(qst == 0, "NtQueryObject(h_open) st=0x%lx", (unsigned long)qst);
        CHECK((obi.GrantedAccess & ACCESS_SYSTEM_SECURITY) != 0,
              "H14E-5: open_iocp dropped ACCESS_SYSTEM_SECURITY with MAXIMUM_ALLOWED (granted=0x%lx)",
              (unsigned long)obi.GrantedAccess);
        CHECK((obi.GrantedAccess & IO_COMPLETION_ALL_ACCESS) == IO_COMPLETION_ALL_ACCESS,
              "H14E-5: open_iocp MAXIMUM_ALLOWED missing IOCP rights (granted=0x%lx)",
              (unsigned long)obi.GrantedAccess);
        CloseHandle(h_open);
    }
    set_priv(L"SeSecurityPrivilege", FALSE);

    /* (b) Racing VirtualProtect(PAGE_READONLY) on *out must not crash or leak handles */
    HANDLE *out_page = (HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc out_page");
    if (out_page) {
        DWORD h_before = 0, h_after = 0;
        GetProcessHandleCount(GetCurrentProcess(), &h_before);
        struct prot_flip_ctx fc = { out_page, 0, PAGE_READONLY };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
        CHECK(th != NULL, "CreateThread prot_flip");
        if (th) {
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 80) {
                HANDLE h = NULL;
                NTSTATUS r1 = pNtOpenIoCompletion(out_page, IO_COMPLETION_ALL_ACCESS, &oa);
                if (r1 == 0) {
                    DWORD old = 0;
                    VirtualProtect(out_page, 4096, PAGE_READWRITE, &old);
                    h = *out_page;
                    if (h) CloseHandle(h);
                } else {
                    CHECK(r1 == (NTSTATUS)0xC0000005, "NtOpenIoCompletion race unexpected st=0x%lx", (unsigned long)r1);
                }
                NTSTATUS r2 = pNtAllocateReserveObject(out_page, NULL, 1 /* IoCompletion */);
                if (r2 == 0) {
                    DWORD old = 0;
                    VirtualProtect(out_page, 4096, PAGE_READWRITE, &old);
                    h = *out_page;
                    if (h) CloseHandle(h);
                } else {
                    CHECK(r2 == (NTSTATUS)0xC0000005, "NtAllocateReserveObject race unexpected st=0x%lx", (unsigned long)r2);
                }
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        GetProcessHandleCount(GetCurrentProcess(), &h_after);
        CHECK(h_after == h_before, "H14E-5 handle leak on raced *out: before=%lu after=%lu",
              (unsigned long)h_before, (unsigned long)h_after);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }

    CloseHandle(h_create);
}

/* ---- H14E-7: Win32 SignalObjectAndWait & SleepEx retry on STATUS_ALERTED ---- */
static volatile LONG g_apc_ran = 0;
static void WINAPI h14e7_apc(ULONG_PTR arg)
{
    InterlockedAdd(&g_apc_ran, (LONG)arg);
}

struct alert_helper_ctx {
    HANDLE target_th;
    HANDLE ev_ready;
    HANDLE ev_finish;
    BOOL queue_apc;
};
static DWORD WINAPI alert_helper_thread(void *arg)
{
    struct alert_helper_ctx *c = (struct alert_helper_ctx *)arg;
    WaitForSingleObject(c->ev_ready, 2000);
    Sleep(15);
    pNtAlertThread(c->target_th);
    Sleep(25);
    if (c->queue_apc) QueueUserAPC(h14e7_apc, c->target_th, 1);
    else if (c->ev_finish) SetEvent(c->ev_finish);
    return 0;
}

static void test_h14e_7_alerted_waits(void)
{
    CHECK(pNtAlertThread && pNtSignalAndWaitForSingleObject, "H14E-7 NT APIs resolved");
    if (!pNtAlertThread || !pNtSignalAndWaitForSingleObject) return;

    HANDLE ev_sig = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_wait = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE cur_th = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_th, THREAD_ALL_ACCESS, FALSE, 0);
    CHECK(ev_sig && ev_wait && cur_th, "H14E-7 handles");
    if (!ev_sig || !ev_wait || !cur_th) return;

    /* (a) Pre-alerted Win32 SignalObjectAndWait must ignore STATUS_ALERTED and wait for timeout */
    ResetEvent(ev_sig);
    ResetEvent(ev_wait);
    CHECK(pNtAlertThread(GetCurrentThread()) == 0, "NtAlertThread pre-SOAW");
    DWORD t0 = GetTickCount();
    DWORD r = SignalObjectAndWait(ev_sig, ev_wait, 60, TRUE);
    DWORD dt = GetTickCount() - t0;
    CHECK(r == WAIT_TIMEOUT, "H14E-7: pre-alerted SignalObjectAndWait expected WAIT_TIMEOUT(258), got 0x%lx", (unsigned long)r);
    CHECK(dt >= 45, "H14E-7: pre-alerted SignalObjectAndWait returned early dt=%lums", (unsigned long)dt);
    CHECK(WaitForSingleObject(ev_sig, 0) == WAIT_OBJECT_0, "H14E-7: SignalObjectAndWait did not signal ev_sig");

    /* (b) Mid-wait NtAlertThread during SignalObjectAndWait -> continues waiting for ev_wait */
    ResetEvent(ev_sig);
    ResetEvent(ev_wait);
    struct alert_helper_ctx c1 = { cur_th, ev_sig, ev_wait, FALSE };
    HANDLE h1 = CreateThread(NULL, 0, alert_helper_thread, &c1, 0, NULL);
    r = SignalObjectAndWait(ev_sig, ev_wait, 2000, TRUE);
    CHECK(r == WAIT_OBJECT_0, "H14E-7: mid-wait alerted SignalObjectAndWait expected WAIT_OBJECT_0, got 0x%lx", (unsigned long)r);
    WaitForSingleObject(h1, 2000);
    CloseHandle(h1);

    /* (c) Mid-wait NtAlertThread + QueueUserAPC during SignalObjectAndWait -> WAIT_IO_COMPLETION */
    ResetEvent(ev_sig);
    ResetEvent(ev_wait);
    InterlockedExchange(&g_apc_ran, 0);
    struct alert_helper_ctx c2 = { cur_th, ev_sig, NULL, TRUE };
    HANDLE h2 = CreateThread(NULL, 0, alert_helper_thread, &c2, 0, NULL);
    r = SignalObjectAndWait(ev_sig, ev_wait, 2000, TRUE);
    CHECK(r == WAIT_IO_COMPLETION && g_apc_ran == 1,
          "H14E-7: alerted+APC SignalObjectAndWait expected WAIT_IO_COMPLETION + apc=1, got 0x%lx apc=%ld",
          (unsigned long)r, (long)g_apc_ran);
    WaitForSingleObject(h2, 2000);
    CloseHandle(h2);

    /* (d) NT NtSignalAndWaitForSingleObject MUST still return STATUS_ALERTED (0x101) */
    ResetEvent(ev_sig);
    ResetEvent(ev_wait);
    CHECK(pNtAlertThread(GetCurrentThread()) == 0, "NtAlertThread pre-NtSOAW");
    LARGE_INTEGER rel;
    rel.QuadPart = -600000LL; /* 60ms */
    NTSTATUS nst = pNtSignalAndWaitForSingleObject(ev_sig, ev_wait, TRUE, &rel);
    CHECK(nst == 0x101, "H14E-7: NtSignalAndWaitForSingleObject must keep STATUS_ALERTED(0x101), got 0x%lx", (unsigned long)nst);
    CHECK(WaitForSingleObject(ev_sig, 0) == WAIT_OBJECT_0, "H14E-7: NtSignalAndWait signaled ev_sig");

    /* (e) Pre-alerted Win32 SleepEx(60, TRUE) must not wake early on STATUS_ALERTED */
    CHECK(pNtAlertThread(GetCurrentThread()) == 0, "NtAlertThread pre-SleepEx");
    t0 = GetTickCount();
    r = SleepEx(60, TRUE);
    dt = GetTickCount() - t0;
    CHECK(r == 0, "H14E-7: pre-alerted SleepEx(60, TRUE) expected 0, got 0x%lx", (unsigned long)r);
    CHECK(dt >= 45, "H14E-7: pre-alerted SleepEx(60, TRUE) woke early dt=%lums", (unsigned long)dt);

    /* (f) Mid-sleep NtAlertThread during SleepEx(INFINITE, TRUE) must keep sleeping until APC */
    ResetEvent(ev_sig);
    InterlockedExchange(&g_apc_ran, 0);
    struct alert_helper_ctx c3 = { cur_th, ev_sig, NULL, TRUE };
    HANDLE h3 = CreateThread(NULL, 0, alert_helper_thread, &c3, 0, NULL);
    SetEvent(ev_sig);
    r = SleepEx(INFINITE, TRUE);
    CHECK(r == WAIT_IO_COMPLETION && g_apc_ran == 1,
          "H14E-7: SleepEx(INFINITE, TRUE) woke early on NtAlertThread: r=0x%lx apc=%ld",
          (unsigned long)r, (long)g_apc_ran);
    WaitForSingleObject(h3, 2000);
    CloseHandle(h3);

    CloseHandle(cur_th);
    CloseHandle(ev_sig);
    CloseHandle(ev_wait);
}

/* ---- H14E-1: tp_pool pinning, unregister before ref==0, apply_env group pin ---- */
struct closed_pool_cb_ctx {
    HANDLE ev_entered;
    HANDLE ev_closed;
    BOOL cml_k32;
    NTSTATUS cml_nt;
};
static void CALLBACK closed_pool_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)work;
    struct closed_pool_cb_ctx *c = (struct closed_pool_cb_ctx *)ctx;
    SetEvent(c->ev_entered);
    WaitForSingleObject(c->ev_closed, 2000);
    c->cml_k32 = CallbackMayRunLong(inst);
    c->cml_nt = pTpCallbackMayRunLong ? pTpCallbackMayRunLong(inst) : 0;
}

static void CALLBACK h14e1_simple_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst;
    if (ctx) InterlockedIncrement((volatile LONG *)ctx);
}
static void CALLBACK h14e1_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    if (ctx) InterlockedIncrement((volatile LONG *)ctx);
}

struct pool_race_ctx {
    PTP_POOL volatile pool;
    PTP_CLEANUP_GROUP volatile group;
    volatile LONG stop;
    volatile LONG ran;
};
static DWORD WINAPI pool_racer_thread(void *arg)
{
    struct pool_race_ctx *c = (struct pool_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        PTP_POOL p = c->pool;
        PTP_CLEANUP_GROUP g = c->group;
        if (p) {
            TP_CALLBACK_ENVIRON env;
            InitializeThreadpoolEnvironment(&env);
            SetThreadpoolCallbackPool(&env, p);
            TrySubmitThreadpoolCallback(h14e1_simple_cb, (void *)&c->ran, &env);
            SetThreadpoolThreadMaximum(p, 4);
            SetThreadpoolThreadMinimum(p, 1);
            TP_POOL_STACK_INFORMATION si = { 256 * 1024, 64 * 1024 };
            SetThreadpoolStackInformation(p, &si);
            QueryThreadpoolStackInformation(p, &si);
            if (g) {
                SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
                PTP_WORK w = CreateThreadpoolWork(h14e1_work_cb, (void *)&c->ran, &env);
                if (w) CloseThreadpoolWork(w);
            }
            DestroyThreadpoolEnvironment(&env);
        }
    }
    return 0;
}

static void test_h14e_1_pool_group_pin(void)
{
    /* (a) CallbackMayRunLong & TpCallbackMayRunLong on closed-but-still-running private pool */
    PTP_POOL p = CreateThreadpool(NULL);
    CHECK(p != NULL, "CreateThreadpool");
    if (p) {
        SetThreadpoolThreadMaximum(p, 4);
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, p);
        struct closed_pool_cb_ctx cc = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), FALSE, -1 };
        PTP_WORK w = CreateThreadpoolWork(closed_pool_work_cb, &cc, &env);
        CHECK(w != NULL, "CreateThreadpoolWork on private pool");
        if (w) {
            SubmitThreadpoolWork(w);
            CHECK(WaitForSingleObject(cc.ev_entered, 2000) == WAIT_OBJECT_0, "work cb entered");
            CloseThreadpool(p); /* async close while work + worker still alive */
            SetEvent(cc.ev_closed);
            WaitForThreadpoolWorkCallbacks(w, FALSE);
            CloseThreadpoolWork(w);
            CHECK(cc.cml_k32 == TRUE, "H14E-1: CallbackMayRunLong on closed-but-running pool failed");
            CHECK(cc.cml_nt == 0, "H14E-1: TpCallbackMayRunLong on closed-but-running pool st=0x%lx", (unsigned long)cc.cml_nt);
        }
        CloseHandle(cc.ev_entered);
        CloseHandle(cc.ev_closed);
        DestroyThreadpoolEnvironment(&env);
    }

    /* (b) Concurrent pool/group teardown vs TrySubmit/SetMin/SetMax/StackInfo/CreateWork */
    struct pool_race_ctx rc = { NULL, NULL, 0, 0 };
    HANDLE t1 = CreateThread(NULL, 0, pool_racer_thread, &rc, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, pool_racer_thread, &rc, 0, NULL);
    for (int i = 0; i < 60; i++) {
        PTP_POOL np = CreateThreadpool(NULL);
        PTP_CLEANUP_GROUP ng = CreateThreadpoolCleanupGroup();
        rc.pool = np;
        rc.group = ng;
        Sleep(1);
        rc.pool = NULL;
        rc.group = NULL;
        if (ng) {
            CloseThreadpoolCleanupGroupMembers(ng, TRUE, NULL);
            CloseThreadpoolCleanupGroup(ng);
        }
        if (np) CloseThreadpool(np);
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForSingleObject(t1, 3000);
    WaitForSingleObject(t2, 3000);
    CloseHandle(t1);
    CloseHandle(t2);

    /* (c) Review #2: racing PAGE_NOACCESS on StackInformation buffer must not fault or leak tp_pool refs */
    PTP_POOL sp = CreateThreadpool(NULL);
    TP_POOL_STACK_INFORMATION *si_page = (TP_POOL_STACK_INFORMATION *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(sp != NULL && si_page != NULL, "H14E-1 StackInfo race alloc");
    if (sp && si_page) {
        si_page->StackReserve = 256 * 1024;
        si_page->StackCommit = 64 * 1024;
        struct prot_flip_ctx fc = { si_page, 0, PAGE_NOACCESS };
        HANDLE tf = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
        CHECK(tf != NULL, "H14E-1 StackInfo prot_flip thread");
        if (tf) {
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 80) {
                if (!SetThreadpoolStackInformation(sp, si_page))
                    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetThreadpoolStackInformation gle=%lu", (unsigned long)GetLastError());
                if (!QueryThreadpoolStackInformation(sp, si_page))
                    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "QueryThreadpoolStackInformation gle=%lu", (unsigned long)GetLastError());
                if (pTpSetPoolStackInformation) {
                    NTSTATUS st = pTpSetPoolStackInformation(sp, si_page);
                    CHECK(st == 0 || st == (NTSTATUS)0xC0000005, "TpSetPoolStackInformation st=0x%lx", (unsigned long)st);
                }
                if (pTpQueryPoolStackInformation) {
                    NTSTATUS st = pTpQueryPoolStackInformation(sp, si_page);
                    CHECK(st == 0 || st == (NTSTATUS)0xC0000005, "TpQueryPoolStackInformation st=0x%lx", (unsigned long)st);
                }
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(tf, 2000);
            CloseHandle(tf);
        }
        VirtualFree(si_page, 0, MEM_RELEASE);
        CloseThreadpool(sp);
    }
}

/* ---- H14E-2: StartThreadpoolIo ST_S_ONE + ST_CLOSED under o->lock ---- */
static void CALLBACK h14e2_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov, ULONG res, ULONG_PTR n, PTP_IO io)
{
    (void)inst; (void)ctx; (void)ov; (void)res; (void)n; (void)io;
}

struct tpio_race_ctx {
    PTP_IO volatile io;
    volatile LONG phase;
    volatile LONG stop;
};
static DWORD WINAPI tpio_cancel_thread(void *arg)
{
    struct tpio_race_ctx *c = (struct tpio_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        PTP_IO io = c->io;
        if (io) CancelThreadpoolIo(io);
    }
    return 0;
}

static DWORD WINAPI tpio_start_cancel_thread(void *arg)
{
    struct tpio_race_ctx *c = (struct tpio_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        PTP_IO io = c->io;
        if (io) {
            StartThreadpoolIo(io);
            CancelThreadpoolIo(io);
        }
    }
    return 0;
}

static void test_h14e_2_tp_io_race(void)
{
    char pname[128];
    wsprintfA(pname, "\\\\.\\pipe\\h14e2_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA");
    if (srv == INVALID_HANDLE_VALUE) return;

    /* (a) Tight StartThreadpoolIo vs CancelThreadpoolIo race: WaitForThreadpoolIoCallbacks must not wedge */
    PTP_IO io = CreateThreadpoolIo(srv, h14e2_io_cb, NULL, NULL);
    CHECK(io != NULL, "CreateThreadpoolIo");
    if (io) {
        struct tpio_race_ctx rc = { io, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, tpio_cancel_thread, &rc, 0, NULL);
        for (int i = 0; i < 400; i++) {
            StartThreadpoolIo(io);
            CancelThreadpoolIo(io);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        WaitForThreadpoolIoCallbacks(io, FALSE);
        CloseThreadpoolIo(io);
    }
    CloseHandle(srv);

    /* (b) True concurrent StartThreadpoolIo/CancelThreadpoolIo thread racing CloseThreadpoolIo */
    for (int i = 0; i < 40; i++) {
        wsprintfA(pname, "\\\\.\\pipe\\h14e2_c_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        HANDLE p = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
        if (p == INVALID_HANDLE_VALUE) continue;
        PTP_IO tio = CreateThreadpoolIo(p, h14e2_io_cb, NULL, NULL);
        if (tio) {
            struct tpio_race_ctx crc = { tio, 0, 0 };
            HANDLE ct = CreateThread(NULL, 0, tpio_start_cancel_thread, &crc, 0, NULL);
            Sleep(0);
            CloseThreadpoolIo(tio);
            InterlockedExchange(&crc.stop, 1);
            if (ct) { WaitForSingleObject(ct, 2000); CloseHandle(ct); }
        }
        CloseHandle(p);
    }
}

/* ---- H14E-6 + Review #1: NtQueryIoCompletion on shared IOCP + waiter TerminateThread vs port_share ---- */
struct iocp_waiter_ctx {
    HANDLE iocp;
    HANDLE ev_ready;
    HANDLE ev_park;
    ULONG_PTR last_key;
};
static DWORD WINAPI iocp_term_waiter(void *arg)
{
    struct iocp_waiter_ctx *c = (struct iocp_waiter_ctx *)arg;
    DWORD bytes = 0;
    LPOVERLAPPED ov = NULL;
    SetEvent(c->ev_ready);
    GetQueuedCompletionStatus(c->iocp, &bytes, &c->last_key, &ov, INFINITE);
    WaitForSingleObject(c->ev_park, INFINITE);
    return 0;
}

static void test_h14e_6_query_shared_iocp(const char *self_exe)
{
    CHECK(pNtQueryIoCompletion && pNtSetIoCompletion, "H14E-6 APIs resolved");
    if (!pNtQueryIoCompletion || !pNtSetIoCompletion) return;

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (!iocp) return;
    HANDLE inh = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), iocp, GetCurrentProcess(), &inh, 0, TRUE, DUPLICATE_SAME_ACCESS),
          "DuplicateHandle inheritable IOCP");
    if (!inh) { CloseHandle(iocp); return; }

    /* Review #1: race waiter TerminateThread with posted packets against port_share promotion */
    HANDLE ev_w = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_p = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct iocp_waiter_ctx wc = { iocp, ev_w, ev_p, 0 };
    HANDLE wth = CreateThread(NULL, 0, iocp_term_waiter, &wc, 0, NULL);
    if (wth && ev_w) WaitForSingleObject(ev_w, 1000);
    for (int i = 0; i < 8; i++)
        pNtSetIoCompletion(iocp, (ULONG_PTR)(101 + i), NULL, 0, (ULONG_PTR)i);

    /* Spawn child holding inherited IOCP so port_share promotes p->sh != NULL concurrently */
    char cmd[1024];
    wsprintfA(cmd, "\"%s\" --child-iocp %llu", self_exe, (unsigned long long)(uintptr_t)inh);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, &sa, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    if (wth) {
        TerminateThread(wth, 1);
        WaitForSingleObject(wth, 2000);
        CloseHandle(wth);
    }
    if (ev_w) CloseHandle(ev_w);
    if (ev_p) CloseHandle(ev_p);
    CHECK(ok, "CreateProcess child-iocp gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        /* Concurrently query completion depth while child posts 32 packets */
        for (int i = 0; i < 64; i++) {
            ULONG depth = 0, retlen = 0;
            NTSTATUS qst = pNtQueryIoCompletion(iocp, 0, &depth, sizeof(depth), &retlen);
            CHECK(qst == 0 && retlen == sizeof(ULONG), "NtQueryIoCompletion race st=0x%lx rl=%lu",
                  (unsigned long)qst, (unsigned long)retlen);
            Sleep(1);
        }
        CHECK(WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0, "child-iocp exited");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        ULONG taken = wc.last_key ? 1u : 0u;
        ULONG expected = 32u + 8u - taken;
        ULONG depth = 0, retlen = 0;
        NTSTATUS qst = pNtQueryIoCompletion(iocp, 0, &depth, sizeof(depth), &retlen);
        CHECK(qst == 0 && depth == expected, "H14E-6: shared IOCP final depth expected %lu (last_key=%lu), got %lu (st=0x%lx)",
              (unsigned long)expected, (unsigned long)wc.last_key, (unsigned long)depth, (unsigned long)qst);
        for (ULONG i = 0; i < expected; i++) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED ov = NULL;
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 1000), "drain shared IOCP pkt %lu", (unsigned long)i);
        }
        depth = 99;
        qst = pNtQueryIoCompletion(iocp, 0, &depth, sizeof(depth), &retlen);
        CHECK(qst == 0 && depth == 0, "H14E-6: shared IOCP drained depth expected 0, got %lu", (unsigned long)depth);
    }
    CloseHandle(inh);
    CloseHandle(iocp);
}

/* ---- H14E-8: ov_wait_alerted & ov_wait_slow UnwindUndo on TerminateThread ---- */
struct ov_term_ctx {
    HANDLE file;
    OVERLAPPED *ov;
    BOOL alertable;
    HANDLE ev_ready;
};
static DWORD WINAPI ov_wait_term_thread(void *arg)
{
    struct ov_term_ctx *c = (struct ov_term_ctx *)arg;
    DWORD n = 0;
    SetEvent(c->ev_ready);
    if (c->alertable && pGetOverlappedResultEx)
        pGetOverlappedResultEx(c->file, c->ov, &n, INFINITE, TRUE);
    else
        GetOverlappedResult(c->file, c->ov, &n, TRUE);
    return 0;
}

static void test_h14e_8_ov_wait_unwind(void)
{
    char pname[128];
    wsprintfA(pname, "\\\\.\\pipe\\h14e8_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H14E-8 CreateNamedPipeA");
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Internal = (ULONG_PTR)STATUS_PENDING;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int mode = 0; mode < 2; mode++) {
        for (int i = 0; i < 6; i++) {
            ResetEvent(ev);
            struct ov_term_ctx tc = { srv, &ov, mode != 0, ev };
            HANDLE th = CreateThread(NULL, 0, ov_wait_term_thread, &tc, 0, NULL);
            CHECK(th != NULL, "H14E-8 CreateThread");
            if (!th) continue;
            WaitForSingleObject(ev, 1000);
            Sleep(5);
            CHECK(TerminateThread(th, 1), "H14E-8 TerminateThread");
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
    }
    CloseHandle(ev);

    /* Verify normal overlapped completion on the same address still succeeds cleanly */
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "H14E-8 CreateFileA pipe client");
    if (cli != INVALID_HANDLE_VALUE) {
        char rbuf[8] = {0};
        memset(&ov, 0, sizeof(ov));
        DWORD n = 0;
        BOOL ok = ReadFile(srv, rbuf, 4, &n, &ov);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "H14E-8 pending ReadFile");
        DWORD wn = 0;
        CHECK(WriteFile(cli, "PING", 4, &wn, NULL) && wn == 4, "H14E-8 WriteFile");
        CHECK(GetOverlappedResult(srv, &ov, &n, TRUE) && n == 4 && memcmp(rbuf, "PING", 4) == 0,
              "H14E-8 GetOverlappedResult after terminated waiters");
        CloseHandle(cli);
    }
    CloseHandle(srv);
}

/* ---- H14E-10: FlsFree clears all remaining fibers' slots even on realloc OOM ---- */
static volatile LONG g_fls_cb_count = 0;
static void WINAPI h14e10_fls_cb(PVOID val)
{
    if (val) InterlockedIncrement(&g_fls_cb_count);
}

struct fiber_ctx {
    void *main_fib;
    DWORD fls_idx;
    void *set_val;
    void *read_val;
    int phase;
};
static void WINAPI h14e10_fiber_proc(PVOID arg)
{
    struct fiber_ctx *c = (struct fiber_ctx *)arg;
    FlsSetValue(c->fls_idx, c->set_val);
    SwitchToFiber(c->main_fib);
    /* Phase 2: after FlsFree + re-FlsAlloc, read reused slot */
    c->read_val = FlsGetValue(c->fls_idx);
    SwitchToFiber(c->main_fib);
}

static void run_fls_free_check(BOOL expect_oom)
{
    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "ConvertThreadToFiber");
    if (!main_fib) return;

    DWORD idx = FlsAlloc(h14e10_fls_cb);
    CHECK(idx != FLS_OUT_OF_INDEXES, "FlsAlloc");
    if (idx == FLS_OUT_OF_INDEXES) { ConvertFiberToThread(); return; }

    enum { NFIB = 24 };
    void *fibs[NFIB];
    struct fiber_ctx ctx[NFIB];
    InterlockedExchange(&g_fls_cb_count, 0);
    for (int i = 0; i < NFIB; i++) {
        ctx[i].main_fib = main_fib;
        ctx[i].fls_idx = idx;
        ctx[i].set_val = (void *)(uintptr_t)(0x1000 + i);
        ctx[i].read_val = (void *)(uintptr_t)0xDEAD;
        ctx[i].phase = 0;
        fibs[i] = CreateFiber(64 * 1024, h14e10_fiber_proc, &ctx[i]);
        CHECK(fibs[i] != NULL, "CreateFiber %d", i);
        if (fibs[i]) SwitchToFiber(fibs[i]);
    }

    CHECK(FlsFree(idx), "FlsFree");
    if (expect_oom) {
        CHECK(g_fls_cb_count == 16, "H14E-10 OOM FlsFree expected 16 callbacks (cap=16 before realloc OOM), got %ld",
              (long)g_fls_cb_count);
    } else {
        CHECK(g_fls_cb_count == NFIB, "H14E-10 normal FlsFree cb_count=%ld expected %d",
              (long)g_fls_cb_count, NFIB);
    }

    /* Reallocate FLS slot: must reuse idx and every surviving fiber must see NULL (no stale pointer!) */
    DWORD idx2 = FlsAlloc(NULL);
    CHECK(idx2 != FLS_OUT_OF_INDEXES, "FlsAlloc reuse");
    for (int i = 0; i < NFIB; i++) {
        if (!fibs[i]) continue;
        ctx[i].fls_idx = idx2;
        SwitchToFiber(fibs[i]);
        CHECK(ctx[i].read_val == NULL,
              "H14E-10 stale FLS value leaked on fiber %d (oom=%d): got %p (idx=%lu idx2=%lu)",
              i, (int)expect_oom, ctx[i].read_val, (unsigned long)idx, (unsigned long)idx2);
        DeleteFiber(fibs[i]);
    }
    if (idx2 != FLS_OUT_OF_INDEXES) FlsFree(idx2);
    ConvertFiberToThread();
}

static void test_h14e_10_fls_free(void)
{
    run_fls_free_check(FALSE);
    /* Exercise exact realloc OOM branch (requires TITANIA_TEST_HOOKS=1 from run_tests.sh) */
    SetEnvironmentVariableA("TITANIA_TEST_FLS_OOM", "1");
    run_fls_free_check(TRUE);
    SetEnvironmentVariableA("TITANIA_TEST_FLS_OOM", NULL);
}

/* ---- Bonus P1 (comm.cpp:545): overlapped comm submit fault-safe when ov is unmapped concurrently ---- */
static void test_comm_545_ov_unmap(void)
{
    HANDLE h = CreateFileA("COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "comm.cpp:545 CreateFileA(COM7) failed gle=%lu", (unsigned long)GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    COMMTIMEOUTS to = { MAXDWORD, 0, 0, 0, 0 };
    SetCommTimeouts(h, &to);
    SetCommMask(h, EV_RXCHAR);
    PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);

    OVERLAPPED *ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    CHECK(ov != NULL && ev != NULL, "comm.cpp:545 alloc");
    if (ov && ev) {
        ov->hEvent = ev;
        struct prot_flip_ctx fc = { ov, 0, PAGE_NOACCESS };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
        CHECK(th != NULL, "comm.cpp:545 flip thread");
        if (th) {
            char buf[16];
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 100) {
                DWORD n = 0, mask = 0;
                BOOL r = ReadFile(h, buf, sizeof(buf), &n, ov);
                if (!r) {
                    DWORD gle = GetLastError();
                    if (gle == ERROR_IO_PENDING) CancelIo(h);
                    else CHECK(gle == ERROR_NOACCESS, "comm ReadFile race unexpected gle=%lu", (unsigned long)gle);
                }
                BOOL w = WaitCommEvent(h, &mask, ov);
                if (!w) {
                    DWORD gle = GetLastError();
                    if (gle == ERROR_IO_PENDING) CancelIo(h);
                    else CHECK(gle == ERROR_NOACCESS || gle == ERROR_INVALID_PARAMETER,
                               "comm WaitCommEvent race unexpected gle=%lu", (unsigned long)gle);
                }
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        CancelIo(h);
        VirtualFree(ov, 0, MEM_RELEASE);
        CloseHandle(ev);
    }
    CloseHandle(h);
}

int main(int argc, char **argv)
{
    init_apis();
    if (argc >= 3 && strcmp(argv[1], "--child-iocp") == 0) {
        HANDLE iocp = (HANDLE)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        for (int i = 0; i < 32; i++)
            pNtSetIoCompletion(iocp, (ULONG_PTR)(i + 1), NULL, 0, (ULONG_PTR)i);
        return 0;
    }

    test_h14e_5_open_iocp_and_reserve();
    test_h14e_7_alerted_waits();
    test_h14e_1_pool_group_pin();
    test_h14e_2_tp_io_race();
    test_h14e_6_query_shared_iocp(argv[0]);
    test_h14e_8_ov_wait_unwind();
    test_h14e_10_fls_free();
    test_comm_545_ov_unmap();

    if (fails) {
        printf("TEST_H14E_TPIOCP_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H14E_TPIOCP_1440 OK\n");
    return 0;
}
