/*
 * Wave 993 regression test (Deep Audit #14 Part 1: CpuSets / Threadpool / WaitOnAddress / Services / Registry P0/P1 Hardening):
 * 1. Get/SetProcessDefaultCpuSets & Get/SetThreadSelectedCpuSets: NULL/bad/RO/overflow pointers + post-fault cpuset_lock liveness.
 * 2. DisassociateCurrentThreadFromCallback + CloseThreadpoolCleanupGroupMembers waiting properly for sibling concurrent callback.
 * 3. WaitOnAddress concurrent PAGE_NOACCESS race: clean AV unwind without addr_buckets deadlock or tt_nosuspend leak.
 * 4. QueryServiceConfig2A under UTF-8 ACP (level 1 description & level 6 required privileges): CJK 3-byte UTF-8 sizing with guard page (zero overflow).
 * 5. ControlServiceExW/A & ControlService: error paths preserve caller's params->ServiceStatus (zero uninitialized host stack leak) + bad ptr probing.
 * 6. RegLoadMUIStringW on odd-length REG_SZ values: safe NUL padding, zero heap over-read.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [line %d]: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef BOOL (WINAPI *fn_GetProcessDefaultCpuSets)(HANDLE, ULONG *, ULONG, ULONG *);
typedef BOOL (WINAPI *fn_SetProcessDefaultCpuSets)(HANDLE, const ULONG *, ULONG);
typedef BOOL (WINAPI *fn_GetThreadSelectedCpuSets)(HANDLE, ULONG *, ULONG, ULONG *);
typedef BOOL (WINAPI *fn_SetThreadSelectedCpuSets)(HANDLE, const ULONG *, ULONG);
typedef BOOL (WINAPI *fn_WaitOnAddress)(volatile void *, void *, SIZE_T, DWORD);
typedef void (WINAPI *fn_WakeByAddressSingle)(void *);
typedef void (WINAPI *fn_WakeByAddressAll)(void *);
typedef BOOL (WINAPI *fn_ControlServiceExW)(SC_HANDLE, DWORD, DWORD, void *);
typedef BOOL (WINAPI *fn_ControlServiceExA)(SC_HANDLE, DWORD, DWORD, void *);
typedef LONG (WINAPI *fn_RegLoadMUIStringW)(HKEY, LPCWSTR, LPWSTR, DWORD, LPDWORD, DWORD, LPCWSTR);

/* ---- Test 1: CpuSets bad/NULL ptr + post-fault cpuset_lock liveness ---- */
static DWORD WINAPI cpuset_liveness_worker(LPVOID arg)
{
    (void)arg;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_GetProcessDefaultCpuSets pGetP = (fn_GetProcessDefaultCpuSets)(void *)GetProcAddress(k32, "GetProcessDefaultCpuSets");
    fn_SetProcessDefaultCpuSets pSetP = (fn_SetProcessDefaultCpuSets)(void *)GetProcAddress(k32, "SetProcessDefaultCpuSets");
    fn_GetThreadSelectedCpuSets pGetT = (fn_GetThreadSelectedCpuSets)(void *)GetProcAddress(k32, "GetThreadSelectedCpuSets");
    fn_SetThreadSelectedCpuSets pSetT = (fn_SetThreadSelectedCpuSets)(void *)GetProcAddress(k32, "SetThreadSelectedCpuSets");
    ULONG ids[4] = { 0 }, req = 0, cpu0 = 0x100;
    if (!pGetP(GetCurrentProcess(), ids, 4, &req) || req != 1 || ids[0] != 0x100) return 1;
    if (!pSetT(GetCurrentThread(), &cpu0, 1)) return 2;
    if (!pGetT(GetCurrentThread(), ids, 4, &req) || req != 1 || ids[0] != 0x100) return 3;
    if (!pSetT(GetCurrentThread(), NULL, 0)) return 4;
    if (!pSetP(GetCurrentProcess(), NULL, 0)) return 5;
    return 0;
}

static void test_cpusets_hardening(void *noaccess, void *readonly)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_GetProcessDefaultCpuSets pGetP = (fn_GetProcessDefaultCpuSets)(void *)GetProcAddress(k32, "GetProcessDefaultCpuSets");
    fn_SetProcessDefaultCpuSets pSetP = (fn_SetProcessDefaultCpuSets)(void *)GetProcAddress(k32, "SetProcessDefaultCpuSets");
    fn_GetThreadSelectedCpuSets pGetT = (fn_GetThreadSelectedCpuSets)(void *)GetProcAddress(k32, "GetThreadSelectedCpuSets");
    fn_SetThreadSelectedCpuSets pSetT = (fn_SetThreadSelectedCpuSets)(void *)GetProcAddress(k32, "SetThreadSelectedCpuSets");
    CHECK(pGetP && pSetP && pGetT && pSetT, "CpuSets APIs present");
    if (!pGetP || !pSetP || !pGetT || !pSetT) return;

    ULONG cpu0 = 0x100, ids[4] = { 0 }, req = 0;
    CHECK(pSetP(GetCurrentProcess(), &cpu0, 1), "SetProcessDefaultCpuSets(cpu0)");
    CHECK(pSetT(GetCurrentThread(), &cpu0, 1), "SetThreadSelectedCpuSets(cpu0)");

    /* count > 0 with NULL ids -> ERROR_INVALID_PARAMETER (must NOT NULL-deref) */
    SetLastError(0);
    CHECK(!pGetP(GetCurrentProcess(), NULL, 1, &req) && GetLastError() == ERROR_INVALID_PARAMETER, "GetProcessDefaultCpuSets(NULL, 1)");
    SetLastError(0);
    CHECK(!pGetT(GetCurrentThread(), NULL, 1, &req) && GetLastError() == ERROR_INVALID_PARAMETER, "GetThreadSelectedCpuSets(NULL, 1)");

    /* count overflow guard -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!pGetP(GetCurrentProcess(), ids, 0x40000000u, &req) && GetLastError() == ERROR_INVALID_PARAMETER, "GetProcessDefaultCpuSets overflow count");
    SetLastError(0);
    CHECK(!pGetT(GetCurrentThread(), ids, 0x40000000u, &req) && GetLastError() == ERROR_INVALID_PARAMETER, "GetThreadSelectedCpuSets overflow count");

    /* Set* readable-range & overflow guards (artificial 65536 cap removed in 74d416781; no OOM abort) */
    SetLastError(0);
    CHECK(!pSetP(GetCurrentProcess(), &cpu0, 0x10001u) && GetLastError() == ERROR_NOACCESS, "SetProcessDefaultCpuSets short-buf huge count");
    SetLastError(0);
    CHECK(!pSetT(GetCurrentThread(), &cpu0, 0x10001u) && GetLastError() == ERROR_NOACCESS, "SetThreadSelectedCpuSets short-buf huge count");
    SetLastError(0);
    CHECK(!pSetP(GetCurrentProcess(), &cpu0, 0x40000001u) && GetLastError() == ERROR_NOACCESS, "SetProcessDefaultCpuSets overflow count");
    SetLastError(0);
    CHECK(!pSetT(GetCurrentThread(), &cpu0, 0x40000001u) && GetLastError() == ERROR_NOACCESS, "SetThreadSelectedCpuSets overflow count");

    /* Unmapped / read-only pointers must fail cleanly without deadlocking cpuset_lock */
    SetLastError(0);
    CHECK(!pGetP(GetCurrentProcess(), ids, 4, (ULONG *)noaccess) && GetLastError() == ERROR_NOACCESS, "GetProcessDefaultCpuSets noaccess required");
    SetLastError(0);
    CHECK(!pGetP(GetCurrentProcess(), ids, 4, (ULONG *)readonly) && GetLastError() == ERROR_NOACCESS, "GetProcessDefaultCpuSets readonly required");
    SetLastError(0);
    CHECK(!pGetP(GetCurrentProcess(), (ULONG *)noaccess, 4, &req) && GetLastError() == ERROR_NOACCESS, "GetProcessDefaultCpuSets noaccess ids");
    SetLastError(0);
    CHECK(!pGetP(GetCurrentProcess(), (ULONG *)readonly, 4, &req) && GetLastError() == ERROR_NOACCESS, "GetProcessDefaultCpuSets readonly ids");
    SetLastError(0);
    CHECK(!pSetP(GetCurrentProcess(), (const ULONG *)noaccess, 1) && GetLastError() == ERROR_NOACCESS, "SetProcessDefaultCpuSets noaccess ids");

    SetLastError(0);
    CHECK(!pGetT(GetCurrentThread(), ids, 4, (ULONG *)noaccess) && GetLastError() == ERROR_NOACCESS, "GetThreadSelectedCpuSets noaccess required");
    SetLastError(0);
    CHECK(!pGetT(GetCurrentThread(), (ULONG *)noaccess, 4, &req) && GetLastError() == ERROR_NOACCESS, "GetThreadSelectedCpuSets noaccess ids");
    SetLastError(0);
    CHECK(!pGetT(GetCurrentThread(), (ULONG *)readonly, 4, &req) && GetLastError() == ERROR_NOACCESS, "GetThreadSelectedCpuSets readonly ids");
    SetLastError(0);
    CHECK(!pSetT(GetCurrentThread(), (const ULONG *)noaccess, 1) && GetLastError() == ERROR_NOACCESS, "SetThreadSelectedCpuSets noaccess ids");

    /* Reset thread sets and verify post-fault liveness on another thread */
    CHECK(pSetT(GetCurrentThread(), NULL, 0), "clear thread sets");
    HANDLE th = CreateThread(NULL, 0, cpuset_liveness_worker, NULL, 0, NULL);
    CHECK(th != NULL, "create cpuset liveness worker");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 5000);
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "cpuset_lock liveness after bad ptrs (wr=%lu ec=%lu)", (unsigned long)wr, (unsigned long)ec);
        CloseHandle(th);
    }
}

/* ---- Test 2: DisassociateCurrentThreadFromCallback + CloseThreadpoolCleanupGroupMembers ---- */
struct tp_disassoc_ctx {
    PTP_CLEANUP_GROUP cg;
    HANDLE ev_cb2_entered;
    HANDLE ev_cb1_done;
    volatile LONG slot;
    volatile LONG cb2_finished;
    volatile LONG cb2_finished_at_close_return;
};

static void CALLBACK tp_disassoc_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID context, PTP_WORK work)
{
    (void)work;
    struct tp_disassoc_ctx *c = (struct tp_disassoc_ctx *)context;
    LONG me = InterlockedIncrement(&c->slot);
    if (me == 1) {
        /* Wait until sibling callback #2 is actively running */
        WaitForSingleObject(c->ev_cb2_entered, 5000);
        /* Disassociate THIS thread from the callback, then close cleanup group members.
         * Must wait for sibling callback #2 to complete before returning! */
        DisassociateCurrentThreadFromCallback(inst);
        CloseThreadpoolCleanupGroupMembers(c->cg, FALSE, NULL);
        c->cb2_finished_at_close_return = InterlockedCompareExchange(&c->cb2_finished, 0, 0);
        SetEvent(c->ev_cb1_done);
    } else {
        SetEvent(c->ev_cb2_entered);
        Sleep(120);
        InterlockedExchange(&c->cb2_finished, 1);
    }
}

static void test_tp_disassociate_cleanup_wait(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (!pool) return;
    SetThreadpoolThreadMaximum(pool, 4);
    CHECK(SetThreadpoolThreadMinimum(pool, 2), "SetThreadpoolThreadMinimum(2)");

    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    CHECK(cg != NULL, "CreateThreadpoolCleanupGroup");
    if (!cg) { CloseThreadpool(pool); return; }

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);

    struct tp_disassoc_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cg = cg;
    ctx.ev_cb2_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_cb1_done = CreateEventA(NULL, TRUE, FALSE, NULL);

    PTP_WORK w = CreateThreadpoolWork(tp_disassoc_work_cb, &ctx, &env);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (w) {
        SubmitThreadpoolWork(w);
        SubmitThreadpoolWork(w);
        DWORD wr = WaitForSingleObject(ctx.ev_cb1_done, 5000);
        CHECK(wr == WAIT_OBJECT_0, "disassociated callback finished CloseThreadpoolCleanupGroupMembers");
        CHECK(ctx.cb2_finished_at_close_return == 1,
              "CloseThreadpoolCleanupGroupMembers waited for sibling callback after DisassociateCurrentThreadFromCallback (saw=%ld)",
              (long)ctx.cb2_finished_at_close_return);
    }

    CloseHandle(ctx.ev_cb1_done);
    CloseHandle(ctx.ev_cb2_entered);
    CloseThreadpoolCleanupGroup(cg);
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);
}

/* ---- Test 3: WaitOnAddress concurrent PAGE_NOACCESS + post-fault liveness ---- */
static jmp_buf g_woa_jmp;
static volatile DWORD g_woa_waiter_tid = 0;
static volatile LONG g_woa_catch = 0;
static volatile LONG g_woa_av_hits = 0;
static volatile void *g_woa_page = NULL;

static LONG CALLBACK woa_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        GetCurrentThreadId() == g_woa_waiter_tid &&
        InterlockedCompareExchange(&g_woa_catch, 0, 1) == 1) {
        InterlockedIncrement(&g_woa_av_hits);
        longjmp(g_woa_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

struct woa_race_ctx {
    fn_WaitOnAddress pWait;
    fn_WakeByAddressAll pWakeAll;
    volatile DWORD *addr;
    volatile LONG stop;
    HANDLE ev_ready;
    HANDLE ev_done_race;
    HANDLE ev_exit_waiter;
};

static DWORD WINAPI woa_flipper_thread(LPVOID arg)
{
    struct woa_race_ctx *c = (struct woa_race_ctx *)arg;
    WaitForSingleObject(c->ev_ready, 5000);
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect((void *)c->addr, 4096, PAGE_NOACCESS, &old);
        c->pWakeAll((void *)c->addr);
        Sleep(0);
        VirtualProtect((void *)c->addr, 4096, PAGE_READWRITE, &old);
        c->pWakeAll((void *)c->addr);
    }
    VirtualProtect((void *)c->addr, 4096, PAGE_READWRITE, &old);
    c->pWakeAll((void *)c->addr);
    return 0;
}

static DWORD WINAPI woa_waiter_thread(LPVOID arg)
{
    struct woa_race_ctx *c = (struct woa_race_ctx *)arg;
    g_woa_waiter_tid = GetCurrentThreadId();
    SetEvent(c->ev_ready);
    DWORD zero = 0;
    for (int i = 0; i < 400; i++) {
        if (setjmp(g_woa_jmp) == 0) {
            InterlockedExchange(&g_woa_catch, 1);
            c->pWait(c->addr, &zero, sizeof(DWORD), 1);
            InterlockedExchange(&g_woa_catch, 0);
        }
        if (InterlockedCompareExchange(&g_woa_av_hits, 0, 0) >= 20 && i >= 100) break;
    }
    InterlockedExchange(&g_woa_catch, 0);
    SetEvent(c->ev_done_race);
    WaitForSingleObject(c->ev_exit_waiter, 5000);
    return 0;
}

struct woa_liveness_ctx {
    fn_WaitOnAddress pWait;
    fn_WakeByAddressSingle pWake;
    volatile DWORD *addr;
    HANDLE ev_waiting;
};

static DWORD WINAPI woa_liveness_waiter(LPVOID arg)
{
    struct woa_liveness_ctx *c = (struct woa_liveness_ctx *)arg;
    DWORD zero = 0;
    SetEvent(c->ev_waiting);
    return c->pWait(c->addr, &zero, sizeof(DWORD), 5000) ? 0 : 1;
}

static void test_wait_on_address_noaccess(void)
{
    HMODULE kb = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    if (!kb) kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = GetModuleHandleA("kernel32.dll");
    fn_WaitOnAddress pWait = (fn_WaitOnAddress)(void *)GetProcAddress(kb, "WaitOnAddress");
    fn_WakeByAddressSingle pWake = (fn_WakeByAddressSingle)(void *)GetProcAddress(kb, "WakeByAddressSingle");
    fn_WakeByAddressAll pWakeAll = (fn_WakeByAddressAll)(void *)GetProcAddress(kb, "WakeByAddressAll");
    CHECK(pWait && pWake && pWakeAll, "WaitOnAddress APIs present");
    if (!pWait || !pWake || !pWakeAll) return;

    volatile DWORD *page = (volatile DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc woa page");
    if (!page) return;
    *page = 0;
    g_woa_page = page;

    PVOID vh = AddVectoredExceptionHandler(1, woa_veh);
    struct woa_race_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pWait = pWait;
    ctx.pWakeAll = pWakeAll;
    ctx.addr = page;
    ctx.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_done_race = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_exit_waiter = CreateEventA(NULL, TRUE, FALSE, NULL);

    HANDLE th_waiter = CreateThread(NULL, 0, woa_waiter_thread, &ctx, 0, NULL);
    HANDLE th_flipper = CreateThread(NULL, 0, woa_flipper_thread, &ctx, 0, NULL);

    DWORD wr = WaitForSingleObject(ctx.ev_done_race, 5000);
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th_flipper, 5000);
    CloseHandle(th_flipper);
    CHECK(wr == WAIT_OBJECT_0, "WaitOnAddress concurrent PAGE_NOACCESS loop completed");
    CHECK(g_woa_av_hits > 0, "WaitOnAddress concurrent PAGE_NOACCESS hit at least one AV (hits=%ld)", (long)g_woa_av_hits);

    /* Verify tt_nosuspend did not leak on the waiter thread */
    DWORD sc = SuspendThread(th_waiter);
    CHECK(sc != (DWORD)-1, "SuspendThread on waiter succeeded after AV unwind (no tt_nosuspend leak)");
    if (sc != (DWORD)-1) CHECK(ResumeThread(th_waiter) != (DWORD)-1, "ResumeThread on waiter succeeded");
    SetEvent(ctx.ev_exit_waiter);
    WaitForSingleObject(th_waiter, 5000);
    CloseHandle(th_waiter);

    /* Verify addr_buckets[idx].lock is NOT deadlocked on the exact same address */
    DWORD old = 0;
    VirtualProtect((void *)page, 4096, PAGE_READWRITE, &old);
    *page = 0;
    struct woa_liveness_ctx lctx = { pWait, pWake, page, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE th_live = CreateThread(NULL, 0, woa_liveness_waiter, &lctx, 0, NULL);
    WaitForSingleObject(lctx.ev_waiting, 5000);
    Sleep(20);
    *page = 1;
    pWake((void *)page);
    DWORD lwr = WaitForSingleObject(th_live, 5000);
    DWORD lec = 99;
    GetExitCodeThread(th_live, &lec);
    CHECK(lwr == WAIT_OBJECT_0 && lec == 0, "WaitOnAddress bucket liveness after PAGE_NOACCESS AV (wr=%lu ec=%lu)", (unsigned long)lwr, (unsigned long)lec);
    CloseHandle(th_live);
    CloseHandle(lctx.ev_waiting);

    CloseHandle(ctx.ev_ready);
    CloseHandle(ctx.ev_done_race);
    CloseHandle(ctx.ev_exit_waiter);
    if (vh) RemoveVectoredExceptionHandler(vh);
    VirtualFree((void *)page, 0, MEM_RELEASE);
}

/* ---- Test 4: QueryServiceConfig2A UTF-8 CJK sizing (zero caller buffer overflow) ---- */
static void test_query_service_config2a_utf8(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (!scm) return;

    WCHAR name[64];
    wsprintfW(name, L"TitaniaW993Svc_%lu", (unsigned long)GetCurrentProcessId());
    SC_HANDLE old = OpenServiceW(scm, name, DELETE);
    if (old) { DeleteService(old); CloseServiceHandle(old); }

    SC_HANDLE svc = CreateServiceW(scm, name, name, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
        L"C:\\Windows\\System32\\svchost.exe", NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateServiceW");
    if (!svc) { CloseServiceHandle(scm); return; }

    /* 4 CJK characters: UTF-16 = 5 WCHARs (10 bytes), UTF-8 = 12 bytes + NUL (13 bytes) */
    WCHAR cjk_desc[] = { 0x4E2D, 0x6587, 0x6D4B, 0x8BD5, 0 };
    SERVICE_DESCRIPTIONW sd = { cjk_desc };
    CHECK(ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &sd), "ChangeServiceConfig2W(CJK desc)");

    DWORD acp = GetACP();
    DWORD need = 0;
    SetLastError(0);
    BOOL ok = QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, NULL, 0, &need);
    CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "QueryServiceConfig2A size query");
    DWORD min_need = (DWORD)sizeof(void *) + (acp == 65001u ? 13u : 10u);
    CHECK(need >= min_need, "QueryServiceConfig2A(desc) need=%lu >= %lu (acp=%lu)", (unsigned long)need, (unsigned long)min_need, (unsigned long)acp);

    /* Place exact `need`-byte buffer right before a PAGE_NOACCESS guard page to prove 0-byte overflow! */
    BYTE *guard_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard_pair != NULL, "VirtualAlloc guard pair");
    if (guard_pair) {
        DWORD oldp = 0;
        VirtualProtect(guard_pair + 4096, 4096, PAGE_NOACCESS, &oldp);

        /* Too-small buffer (need - 1) must fail with ERROR_INSUFFICIENT_BUFFER */
        if (need > 1) {
            BYTE *small_buf = guard_pair + 4096 - (need - 1);
            DWORD need2 = 0;
            SetLastError(0);
            CHECK(!QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, small_buf, need - 1, &need2) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER && need2 == need,
                  "QueryServiceConfig2A(need-1) fails with INSUFFICIENT_BUFFER");
        }

        /* Exact `need`-byte buffer flush against PAGE_NOACCESS must succeed with zero overflow */
        BYTE *exact_buf = guard_pair + 4096 - need;
        DWORD need3 = 0;
        CHECK(QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, exact_buf, need, &need3),
              "QueryServiceConfig2A(desc) exact buffer succeeded without overflowing guard page");
        if (acp == 65001u) {
            const char *got = ((SERVICE_DESCRIPTIONA *)exact_buf)->lpDescription;
            const char want_utf8[] = "\xE4\xB8\xAD\xE6\x96\x87\xE6\xB5\x8B\xE8\xAF\x95";
            CHECK(got && strcmp(got, want_utf8) == 0, "QueryServiceConfig2A UTF-8 description matches");
        }

        /* Also test level 6 (SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO) with CJK privilege string */
        WCHAR cjk_priv[] = { 0x4E2D, 0x6587, 0x6743, 0x9650, 0, 0 };
        SERVICE_REQUIRED_PRIVILEGES_INFOW sp = { cjk_priv };
        if (ChangeServiceConfig2W(svc, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &sp)) {
            DWORD pneed = 0;
            SetLastError(0);
            CHECK(!QueryServiceConfig2A(svc, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, NULL, 0, &pneed) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER, "QueryServiceConfig2A(privs) size query");
            DWORD min_pneed = (DWORD)sizeof(void *) + (acp == 65001u ? 14u : 12u);
            CHECK(pneed >= min_pneed, "QueryServiceConfig2A(privs) need=%lu >= %lu", (unsigned long)pneed, (unsigned long)min_pneed);
            BYTE *pbuf = guard_pair + 4096 - pneed;
            DWORD pneed2 = 0;
            CHECK(QueryServiceConfig2A(svc, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, pbuf, pneed, &pneed2),
                  "QueryServiceConfig2A(privs) exact buffer succeeded without overflowing guard page");
        }

        VirtualFree(guard_pair, 0, MEM_RELEASE);
    }

    DeleteService(svc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
}

/* ---- Test 5: ControlServiceExW/A failure preserves params + bad ptr probing ---- */
static int mem_all_byte(const void *p, size_t n, unsigned char b)
{
    const unsigned char *s = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) if (s[i] != b) return 0;
    return 1;
}

static void test_control_service_ex_hardening(void *noaccess, void *readonly)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    fn_ControlServiceExW pCtrlExW = (fn_ControlServiceExW)(void *)GetProcAddress(adv, "ControlServiceExW");
    fn_ControlServiceExA pCtrlExA = (fn_ControlServiceExA)(void *)GetProcAddress(adv, "ControlServiceExA");
    CHECK(pCtrlExW && pCtrlExA, "ControlServiceExW/A present");
    if (!pCtrlExW || !pCtrlExA) return;

    SERVICE_CONTROL_STATUS_REASON_PARAMSW params;
    memset(&params, 0xA5, sizeof(params));

    /* Invalid handle -> ERROR_INVALID_HANDLE, ServiceStatus untouched (no host stack leak!) */
    SetLastError(0);
    CHECK(!pCtrlExW((SC_HANDLE)(uintptr_t)0xDEAD1234u, SERVICE_CONTROL_STOP, SERVICE_CONTROL_STATUS_REASON_INFO, &params) &&
          GetLastError() == ERROR_INVALID_HANDLE, "ControlServiceExW invalid handle");
    CHECK(mem_all_byte(&params.ServiceStatus, sizeof(params.ServiceStatus), 0xA5),
          "ControlServiceExW invalid handle preserved params.ServiceStatus");

    SetLastError(0);
    CHECK(!pCtrlExA((SC_HANDLE)(uintptr_t)0xDEAD1234u, SERVICE_CONTROL_STOP, SERVICE_CONTROL_STATUS_REASON_INFO, &params) &&
          GetLastError() == ERROR_INVALID_HANDLE, "ControlServiceExA invalid handle");
    CHECK(mem_all_byte(&params.ServiceStatus, sizeof(params.ServiceStatus), 0xA5),
          "ControlServiceExA invalid handle preserved params.ServiceStatus");

    /* Open builtin service without STOP/INTERROGATE rights -> ERROR_ACCESS_DENIED & invalid code -> params untouched */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_STATUS);
        CHECK(svc != NULL, "OpenServiceW(EventLog, SERVICE_QUERY_STATUS)");
        if (svc) {
            memset(&params, 0x5A, sizeof(params));
            SetLastError(0);
            CHECK(!pCtrlExW(svc, SERVICE_CONTROL_STOP, SERVICE_CONTROL_STATUS_REASON_INFO, &params) &&
                  GetLastError() == ERROR_ACCESS_DENIED, "ControlServiceExW access denied");
            CHECK(mem_all_byte(&params.ServiceStatus, sizeof(params.ServiceStatus), 0x5A),
                  "ControlServiceExW access denied preserved params.ServiceStatus");

            SetLastError(0);
            CHECK(!pCtrlExW(svc, 99, SERVICE_CONTROL_STATUS_REASON_INFO, &params) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "ControlServiceExW invalid control code");
            CHECK(mem_all_byte(&params.ServiceStatus, sizeof(params.ServiceStatus), 0x5A),
                  "ControlServiceExW invalid code preserved params.ServiceStatus");

            /* Bad params / status pointers */
            SetLastError(0);
            CHECK(!pCtrlExW(svc, SERVICE_CONTROL_STOP, SERVICE_CONTROL_STATUS_REASON_INFO, NULL) &&
                  GetLastError() == ERROR_INVALID_ADDRESS, "ControlServiceExW NULL params");
            SetLastError(0);
            CHECK(!pCtrlExW(svc, SERVICE_CONTROL_STOP, SERVICE_CONTROL_STATUS_REASON_INFO, noaccess) &&
                  GetLastError() == ERROR_INVALID_ADDRESS, "ControlServiceExW noaccess params");
            SetLastError(0);
            CHECK(!pCtrlExW(svc, SERVICE_CONTROL_STOP, SERVICE_CONTROL_STATUS_REASON_INFO, readonly) &&
                  GetLastError() == ERROR_INVALID_ADDRESS, "ControlServiceExW readonly params");
            SetLastError(0);
            CHECK(!ControlService(svc, SERVICE_CONTROL_STOP, NULL) &&
                  GetLastError() == ERROR_INVALID_ADDRESS, "ControlService NULL status");
            SetLastError(0);
            CHECK(!ControlService(svc, SERVICE_CONTROL_STOP, (LPSERVICE_STATUS)noaccess) &&
                  GetLastError() == ERROR_INVALID_ADDRESS, "ControlService noaccess status");
            SetLastError(0);
            CHECK(!ControlService(svc, SERVICE_CONTROL_STOP, (LPSERVICE_STATUS)readonly) &&
                  GetLastError() == ERROR_INVALID_ADDRESS, "ControlService readonly status");

            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
}

/* ---- Test 6: RegLoadMUIStringW odd-length REG_SZ (zero heap over-read) ---- */
static void test_reg_load_mui_odd_sz(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    fn_RegLoadMUIStringW pLoadMui = (fn_RegLoadMUIStringW)(void *)GetProcAddress(adv, "RegLoadMUIStringW");
    CHECK(pLoadMui != NULL, "RegLoadMUIStringW present");
    if (!pLoadMui) return;

    WCHAR subkey[64];
    wsprintfW(subkey, L"Software\\TitaniaW993Mui_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW");
    if (r != ERROR_SUCCESS || !hk) return;

    /* 1-byte, 3-byte, and 5-byte odd-length REG_SZ values starting with '@' */
    const BYTE odd1[1] = { '@' };
    const BYTE odd3[3] = { '@', 0, 'X' };
    const BYTE odd5[5] = { '@', 0, 'a', 0, ',' };
    CHECK(RegSetValueExW(hk, L"Odd1", 0, REG_SZ, odd1, sizeof(odd1)) == ERROR_SUCCESS, "RegSetValueExW Odd1");
    CHECK(RegSetValueExW(hk, L"Odd3", 0, REG_SZ, odd3, sizeof(odd3)) == ERROR_SUCCESS, "RegSetValueExW Odd3");
    CHECK(RegSetValueExW(hk, L"Odd5", 0, REG_SZ, odd5, sizeof(odd5)) == ERROR_SUCCESS, "RegSetValueExW Odd5");

    WCHAR out[64];
    DWORD needed = 0;
    LONG r1 = pLoadMui(hk, L"Odd1", out, sizeof(out), &needed, 0, NULL);
    CHECK(r1 == ERROR_INVALID_DATA, "RegLoadMUIStringW(Odd1) -> ERROR_INVALID_DATA (got=%ld)", (long)r1);
    LONG r3 = pLoadMui(hk, L"Odd3", out, sizeof(out), &needed, 0, NULL);
    CHECK(r3 == ERROR_INVALID_DATA, "RegLoadMUIStringW(Odd3) -> ERROR_INVALID_DATA (got=%ld)", (long)r3);
    LONG r5 = pLoadMui(hk, L"Odd5", out, sizeof(out), &needed, 0, NULL);
    CHECK(r5 == ERROR_INVALID_DATA, "RegLoadMUIStringW(Odd5) -> ERROR_INVALID_DATA (got=%ld)", (long)r5);

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, subkey);
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (readonly) {
        memset(readonly, 0, 4096);
        VirtualProtect(readonly, 4096, PAGE_READONLY, &oldp);
    }
    CHECK(noaccess && readonly, "allocate probe pages");
    if (!noaccess || !readonly) return 1;

    test_cpusets_hardening(noaccess, readonly);
    test_tp_disassociate_cleanup_wait();
    test_wait_on_address_noaccess();
    test_query_service_config2a_utf8();
    test_control_service_ex_hardening(noaccess, readonly);
    test_reg_load_mui_odd_sz();

    VirtualFree(noaccess, 0, MEM_RELEASE);
    VirtualFree(readonly, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "WAVE_993 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_993 OK\n");
    return 0;
}
