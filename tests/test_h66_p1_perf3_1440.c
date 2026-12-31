/* Hunt 66 Perf Wave 3 regression test (H66-PRF-02):
 *  - tt_cond_wake (TT_NOSP + 0-spill tt_host_syscall6_ms on x86_64):
 *      exercised via threadpool SubmitThreadpoolWork/WaitForThreadpoolWorkCallbacks
 *      with real sleeping waiters (single & broadcast).
 *  - tt_futex_wait / tt_futex_wake (0-spill tt_host_syscall6_ms fast path + exact errno/return
 *      parity + tt_known_wait preservation + SUD/SuspendThread safety):
 *      exercised via WakeConditionVariable/WakeAllConditionVariable, WakeByAddressSingle/All,
 *      WaitOnAddress (timeout, immediate value-mismatch/EAGAIN, real waiter wake, SuspendThread
 *      during futex wait), and contended Event/CRITICAL_SECTION waits.
 *  - ws2_snd_fast_wake_ms (TT_NOSP + 0-spill tt_host_syscall6_ms):
 *      exercised via concurrent TCP loopback send() + setsockopt()/shutdown() barrier wakes.
 *  - Verifies Win64 XMM6-15 preservation across actual waiter wakeups on x86_64.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static __attribute__((noinline)) void xmm_seed_begin(xmm_val saved[10], xmm_val out[10])
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = 0x2468ACE013579BDFULL + (uint64_t)i * 0x0102030405060708ULL;
        out[i].hi = 0x0123456789ABCDEFULL ^ ((uint64_t)(i + 1) * 0x1111222233334444ULL);
    }
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n"
        "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n"
        "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n"
        "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n"
        "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n"
        "movdqu %%xmm15, 0x90(%0)\n"
        "movdqu 0x00(%1), %%xmm6\n"
        "movdqu 0x10(%1), %%xmm7\n"
        "movdqu 0x20(%1), %%xmm8\n"
        "movdqu 0x30(%1), %%xmm9\n"
        "movdqu 0x40(%1), %%xmm10\n"
        "movdqu 0x50(%1), %%xmm11\n"
        "movdqu 0x60(%1), %%xmm12\n"
        "movdqu 0x70(%1), %%xmm13\n"
        "movdqu 0x80(%1), %%xmm14\n"
        "movdqu 0x90(%1), %%xmm15\n"
        :: "r"(saved), "r"(out) : "memory");
}
static __attribute__((noinline)) int xmm_seed_end(const xmm_val saved[10], const xmm_val expect[10])
{
    xmm_val got[10];
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n"
        "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n"
        "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n"
        "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n"
        "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n"
        "movdqu %%xmm15, 0x90(%0)\n"
        "movdqu 0x00(%1), %%xmm6\n"
        "movdqu 0x10(%1), %%xmm7\n"
        "movdqu 0x20(%1), %%xmm8\n"
        "movdqu 0x30(%1), %%xmm9\n"
        "movdqu 0x40(%1), %%xmm10\n"
        "movdqu 0x50(%1), %%xmm11\n"
        "movdqu 0x60(%1), %%xmm12\n"
        "movdqu 0x70(%1), %%xmm13\n"
        "movdqu 0x80(%1), %%xmm14\n"
        "movdqu 0x90(%1), %%xmm15\n"
        :: "r"(got), "r"(saved) : "memory");
    return memcmp(expect, got, sizeof(got)) == 0;
}
#define XMM_GUARD_DECL() xmm_val _xmm_saved[10], _xmm_exp[10]
#define XMM_GUARD_BEGIN() xmm_seed_begin(_xmm_saved, _xmm_exp)
#define XMM_GUARD_CHECK() xmm_seed_end(_xmm_saved, _xmm_exp)
#define XMM_GUARD_END(tag) CHECK(xmm_seed_end(_xmm_saved, _xmm_exp), "XMM6-15 clobbered in " tag)
#else
#define XMM_GUARD_DECL() ((void)0)
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_CHECK() 1
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* ---- 1. WakeConditionVariable / WakeAllConditionVariable + XMM6-15 ---- */
typedef struct {
    SRWLOCK srw;
    CONDITION_VARIABLE cv;
    LONG sleeping;
    LONG go;
    LONG woke;
    LONG xmm_ok;
} cv_ctx;

static DWORD WINAPI cv_waiter_thread(LPVOID param)
{
    cv_ctx *c = (cv_ctx *)param;
    XMM_GUARD_DECL();
    AcquireSRWLockExclusive(&c->srw);
    InterlockedIncrement(&c->sleeping);
    int ok = 1;
    while (!c->go) {
        XMM_GUARD_BEGIN();
        BOOL r = SleepConditionVariableSRW(&c->cv, &c->srw, 5000, 0);
        if (!XMM_GUARD_CHECK()) ok = 0;
        if (!r) { ok = 0; break; }
    }
    ReleaseSRWLockExclusive(&c->srw);
    if (ok) InterlockedIncrement(&c->xmm_ok);
    InterlockedIncrement(&c->woke);
    return 0;
}

static void test_condition_variables(void)
{
    XMM_GUARD_DECL();

    /* 1a. Timeout path */
    SRWLOCK srw = SRWLOCK_INIT;
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
    AcquireSRWLockExclusive(&srw);
    SetLastError(0);
    XMM_GUARD_BEGIN();
    BOOL ok = SleepConditionVariableSRW(&cv, &srw, 15, 0);
    XMM_GUARD_END("SleepConditionVariableSRW(timeout)");
    DWORD gle = GetLastError();
    ReleaseSRWLockExclusive(&srw);
    CHECK(!ok && gle == ERROR_TIMEOUT, "SleepConditionVariableSRW timeout -> ERROR_TIMEOUT");

    /* 1b. WakeConditionVariable waking an actual sleeping waiter (32 rounds) */
    cv_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    InitializeSRWLock(&ctx.srw);
    InitializeConditionVariable(&ctx.cv);

    for (int round = 0; round < 32; round++) {
        ctx.sleeping = 0;
        ctx.go = 0;
        ctx.woke = 0;
        ctx.xmm_ok = 0;
        HANDLE th = CreateThread(NULL, 0, cv_waiter_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread cv single");
        if (!th) break;
        while (InterlockedCompareExchange(&ctx.sleeping, 0, 0) < 1) Sleep(0);
        /* Give waiter a moment to enter kernel futex sleep after releasing SRW */
        AcquireSRWLockExclusive(&ctx.srw);
        ctx.go = 1;
        ReleaseSRWLockExclusive(&ctx.srw);
        XMM_GUARD_BEGIN();
        WakeConditionVariable(&ctx.cv);
        XMM_GUARD_END("WakeConditionVariable(single)");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "cv single waiter join");
        CloseHandle(th);
        CHECK(ctx.woke == 1 && ctx.xmm_ok == 1, "cv single waiter woke + XMM intact");
    }

    /* 1c. WakeAllConditionVariable waking 4 sleeping waiters */
    memset(&ctx, 0, sizeof(ctx));
    InitializeSRWLock(&ctx.srw);
    InitializeConditionVariable(&ctx.cv);
    HANDLE ths[4] = {0};
    for (int i = 0; i < 4; i++) {
        ths[i] = CreateThread(NULL, 0, cv_waiter_thread, &ctx, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread cv all");
    }
    while (InterlockedCompareExchange(&ctx.sleeping, 0, 0) < 4) Sleep(0);
    Sleep(5);
    AcquireSRWLockExclusive(&ctx.srw);
    ctx.go = 1;
    ReleaseSRWLockExclusive(&ctx.srw);
    XMM_GUARD_BEGIN();
    WakeAllConditionVariable(&ctx.cv);
    XMM_GUARD_END("WakeAllConditionVariable(4 waiters)");
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 5000) == WAIT_OBJECT_0, "cv all join");
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    CHECK(ctx.woke == 4 && ctx.xmm_ok == 4, "cv all 4 waiters woke + XMM intact");
}

/* ---- 2. WaitOnAddress / WakeByAddressSingle / WakeByAddressAll + SuspendThread ---- */
typedef struct {
    volatile LONG val;
    LONG sleeping;
    LONG woke;
    LONG xmm_ok;
} addr_ctx;

static DWORD WINAPI addr_waiter_thread(LPVOID param)
{
    addr_ctx *c = (addr_ctx *)param;
    XMM_GUARD_DECL();
    LONG unwanted = 0;
    InterlockedIncrement(&c->sleeping);
    int ok = 1;
    while (InterlockedCompareExchange(&c->val, 0, 0) == 0) {
        XMM_GUARD_BEGIN();
        BOOL r = WaitOnAddress(&c->val, &unwanted, sizeof(LONG), 5000);
        if (!XMM_GUARD_CHECK()) ok = 0;
        if (!r) { ok = 0; break; }
    }
    if (ok) InterlockedIncrement(&c->xmm_ok);
    InterlockedIncrement(&c->woke);
    return 0;
}

static void test_wait_on_address(void)
{
    XMM_GUARD_DECL();

    /* 2a. Immediate value mismatch (spurious / EAGAIN fast return TRUE) */
    volatile LONG v = 42;
    LONG cmp = 99;
    SetLastError(0x1234);
    XMM_GUARD_BEGIN();
    BOOL ok = WaitOnAddress(&v, &cmp, sizeof(LONG), 1000);
    XMM_GUARD_END("WaitOnAddress(mismatch)");
    CHECK(ok, "WaitOnAddress mismatch returns TRUE immediately");

    /* 2b. Timeout path -> FALSE + ERROR_TIMEOUT */
    cmp = 42;
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = WaitOnAddress(&v, &cmp, sizeof(LONG), 15);
    XMM_GUARD_END("WaitOnAddress(timeout)");
    CHECK(!ok && GetLastError() == ERROR_TIMEOUT, "WaitOnAddress timeout -> ERROR_TIMEOUT");

    /* 2c. WakeByAddressSingle waking an actual sleeping waiter */
    addr_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    HANDLE th = CreateThread(NULL, 0, addr_waiter_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread addr single");
    if (th) {
        while (InterlockedCompareExchange(&ctx.sleeping, 0, 0) < 1) Sleep(0);
        Sleep(5);
        InterlockedExchange(&ctx.val, 1);
        XMM_GUARD_BEGIN();
        WakeByAddressSingle((PVOID)&ctx.val);
        XMM_GUARD_END("WakeByAddressSingle");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "addr single join");
        CloseHandle(th);
        CHECK(ctx.woke == 1 && ctx.xmm_ok == 1, "addr single woke + XMM intact");
    }

    /* 2d. WakeByAddressAll waking 4 sleeping waiters */
    memset(&ctx, 0, sizeof(ctx));
    HANDLE ths[4] = {0};
    for (int i = 0; i < 4; i++) {
        ths[i] = CreateThread(NULL, 0, addr_waiter_thread, &ctx, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread addr all");
    }
    while (InterlockedCompareExchange(&ctx.sleeping, 0, 0) < 4) Sleep(0);
    Sleep(5);
    InterlockedExchange(&ctx.val, 1);
    XMM_GUARD_BEGIN();
    WakeByAddressAll((PVOID)&ctx.val);
    XMM_GUARD_END("WakeByAddressAll");
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 5000) == WAIT_OBJECT_0, "addr all join");
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    CHECK(ctx.woke == 4 && ctx.xmm_ok == 4, "addr all 4 woke + XMM intact");

    /* 2e. SuspendThread / ResumeThread while waiter sleeps in futex wait (SUD/signal window safety) */
    memset(&ctx, 0, sizeof(ctx));
    th = CreateThread(NULL, 0, addr_waiter_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread addr suspend");
    if (th) {
        while (InterlockedCompareExchange(&ctx.sleeping, 0, 0) < 1) Sleep(0);
        Sleep(10);
        DWORD sc = SuspendThread(th);
        CHECK(sc != (DWORD)-1, "SuspendThread during WaitOnAddress");
        Sleep(5);
        DWORD rc = ResumeThread(th);
        CHECK(rc != (DWORD)-1, "ResumeThread during WaitOnAddress");
        InterlockedExchange(&ctx.val, 1);
        XMM_GUARD_BEGIN();
        WakeByAddressSingle((PVOID)&ctx.val);
        XMM_GUARD_END("WakeByAddressSingle(after suspend)");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "addr suspend join");
        CloseHandle(th);
        CHECK(ctx.woke == 1 && ctx.xmm_ok == 1, "addr suspend woke + XMM intact");
    }
}

/* ---- 3. Threadpool work (direct tt_cond_wake single + broadcast with sleeping waiters) ---- */
static volatile LONG g_tp_ran = 0;
static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    HANDLE gate = (HANDLE)ctx;
    if (gate) WaitForSingleObject(gate, 2000);
    InterlockedIncrement(&g_tp_ran);
}

static void test_threadpool_cond_wake(void)
{
    XMM_GUARD_DECL();
    g_tp_ran = 0;
    HANDLE gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(gate != NULL, "CreateEvent tp gate");
    PTP_WORK work = CreateThreadpoolWork(tp_work_cb, gate, NULL);
    CHECK(work != NULL, "CreateThreadpoolWork");
    if (!work || !gate) return;

    for (int i = 0; i < 8; i++) {
        XMM_GUARD_BEGIN();
        SubmitThreadpoolWork(work);
        XMM_GUARD_END("SubmitThreadpoolWork");
    }
    /* Release gate while main thread enters WaitForThreadpoolWorkCallbacks -> tt_cond_wake broadcast */
    SetEvent(gate);
    XMM_GUARD_BEGIN();
    WaitForThreadpoolWorkCallbacks(work, FALSE);
    XMM_GUARD_END("WaitForThreadpoolWorkCallbacks");
    CHECK(g_tp_ran == 8, "all 8 threadpool callbacks ran");

    CloseThreadpoolWork(work);
    CloseHandle(gate);
}

/* ---- 4. Winsock ws2_snd_fast_wake_ms + XMM6-15 ---- */
typedef struct {
    SOCKET s;
    volatile LONG stop;
    volatile LONG opts_done;
} ws2_opt_ctx;

typedef struct {
    SOCKET s;
    volatile LONG total_recv;
} ws2_recv_ctx;

static DWORD WINAPI ws2_opt_thread(LPVOID param)
{
    ws2_opt_ctx *c = (ws2_opt_ctx *)param;
    int buf = 65536;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        setsockopt(c->s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf, sizeof(buf));
        buf = (buf == 65536) ? 131072 : 65536;
        InterlockedIncrement(&c->opts_done);
        Sleep(0);
    }
    return 0;
}

static DWORD WINAPI ws2_recv_thread(LPVOID param)
{
    ws2_recv_ctx *c = (ws2_recv_ctx *)param;
    char buf[4096];
    for (;;) {
        int r = recv(c->s, buf, sizeof(buf), 0);
        if (r <= 0) break;
        InterlockedExchangeAdd(&c->total_recv, r);
    }
    return 0;
}

static void test_winsock_fast_wake(void)
{
    XMM_GUARD_DECL();
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind loopback");
    int slen = sizeof(sa);
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "getsockname");
    CHECK(listen(ls, 4) == 0, "listen");

    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cs != INVALID_SOCKET, "client socket");
    CHECK(connect(cs, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect loopback");
    SOCKET as = accept(ls, NULL, NULL);
    CHECK(as != INVALID_SOCKET, "accept loopback");

    ws2_recv_ctx rctx = { as, 0 };
    ws2_opt_ctx octx = { cs, 0, 0 };
    HANDLE rth = CreateThread(NULL, 0, ws2_recv_thread, &rctx, 0, NULL);
    HANDLE oth = CreateThread(NULL, 0, ws2_opt_thread, &octx, 0, NULL);
    CHECK(rth != NULL && oth != NULL, "CreateThread ws2 recv/opt");

    char payload[1024];
    memset(payload, 0x5A, sizeof(payload));
    LONG total_sent = 0;
    int xmm_bad = 0;
    for (int i = 0; i < 400; i++) {
        XMM_GUARD_BEGIN();
        int n = send(cs, payload, sizeof(payload), 0);
        if (!XMM_GUARD_CHECK()) xmm_bad++;
        if (n <= 0) {
            CHECK(n > 0, "loopback send failed");
            break;
        }
        total_sent += n;
    }
    CHECK(xmm_bad == 0, "XMM6-15 preserved across 400 contended send() calls");

    InterlockedExchange(&octx.stop, 1);
    CHECK(WaitForSingleObject(oth, 5000) == WAIT_OBJECT_0, "ws2 opt thread join");
    CloseHandle(oth);
    CHECK(octx.opts_done > 0, "setsockopt barrier ran concurrently");

    XMM_GUARD_BEGIN();
    int sr = shutdown(cs, SD_SEND);
    XMM_GUARD_END("shutdown(SD_SEND)");
    CHECK(sr == 0, "shutdown SD_SEND");

    CHECK(WaitForSingleObject(rth, 5000) == WAIT_OBJECT_0, "ws2 recv thread join");
    CloseHandle(rth);
    CHECK(rctx.total_recv == total_sent, "all TCP bytes delivered intact");

    closesocket(cs);
    closesocket(as);
    closesocket(ls);
    WSACleanup();
}

int main(void)
{
    test_condition_variables();
    test_wait_on_address();
    test_threadpool_cond_wake();
    test_winsock_fast_wake();

    if (g_fail == 0) {
        printf("TEST_H66_P1_PERF3_1440 OK\n");
        return 0;
    }
    printf("TEST_H66_P1_PERF3_1440 FAILED (%d failures)\n", g_fail);
    return 1;
}
