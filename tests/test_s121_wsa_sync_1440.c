/*
 * test_s121_wsa_sync_1440.c: Regression tests for Sweep-121 Wave 4 Winsock/Sync fixes (6 confirmed Win11 26100 bugs):
 *   1. S121-OPEN-3  (S121-LC-48):  send/sendto/recvfrom with len < 0 fail SOCKET_ERROR / WSAEFAULT (10014),
 *                                  while len == 0 with NULL/bogus buffer still returns 0/0, and recvfrom
 *                                  with WSAAsyncSelect still re-enables FD_READ on len < 0
 *   2. S121-OPEN-4  (S121-LC-50):  ioctlsocket & WSAIoctl(FIONREAD) on listening TCP socket return 0 with *arg=0,
 *                                  and closed socket fails WSAENOTSOCK (10038)
 *   3. S121-OPEN-13 (S121-OSS-16): CreateWaitableTimerEx{W,A}(HIGH_RESOLUTION) rejects non-empty names (NULL/87),
 *                                  allows NULL/empty name; SetWaitableTimer(Ex) on IRTimer rejects APC callback,
 *                                  fResume=TRUE, and WakeContext!=NULL (FALSE/87), while arm+wait+cancel works
 *   4. S121-OPEN-21 (S121-LC-40):  InitializeCriticalSectionAndSpinCount masks low 24 bits first: 0 and 0xFF000000
 *                                  store 0x020007D0 (2000 | DYNAMIC_SPIN), 0xFFFFFFFF stores 0x00FFFFFF,
 *                                  SetCriticalSectionSpinCount returns previous and updates SpinCount
 *   5. S121-OPEN-38 (S121-OSS-51): getnameinfo & GetNameInfoW with both host and serv NULL/0 return 0 and clear
 *                                  WSAGetLastError to 0 after validating sa/salen/af
 *   6. S121-OPEN-43 (S121-OSS-17): SleepConditionVariableSRW (exclusive & shared) and SleepConditionVariableCS
 *                                  clear LastError to 0 on wake success (while RtlSleepConditionVariable* preserves it)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const DWORD SEED = 0x13572468u;

#ifndef CREATE_WAITABLE_TIMER_MANUAL_RESET
#define CREATE_WAITABLE_TIMER_MANUAL_RESET 0x00000001u
#endif
#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002u
#endif
#ifndef CONDITION_VARIABLE_LOCKMODE_SHARED
#define CONDITION_VARIABLE_LOCKMODE_SHARED 0x1u
#endif

static volatile LONG g_timer_apc_hits = 0;
static VOID CALLBACK dummy_timer_apc(LPVOID arg, DWORD lo, DWORD hi)
{
    (void)arg; (void)lo; (void)hi;
    InterlockedIncrement(&g_timer_apc_hits);
}

typedef struct {
    ULONG Version;
    DWORD Flags;
    LPWSTR SimpleReasonString;
} MIN_REASON_CTX;

typedef BOOL (WINAPI *fn_SetWaitableTimerEx)(HANDLE, const LARGE_INTEGER *, LONG, PTIMERAPCROUTINE, LPVOID, MIN_REASON_CTX *, ULONG);
typedef LONG (WINAPI *fn_RtlInitCSSpin)(PCRITICAL_SECTION, ULONG);
typedef LONG (WINAPI *fn_RtlSleepCVSRW)(PCONDITION_VARIABLE, PSRWLOCK, const LARGE_INTEGER *, ULONG);

/* 1 & 2. S121-OPEN-3 & S121-OPEN-4 */
static void test_wsa_send_recv_neg_and_fionread(void)
{
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv != INVALID_SOCKET, "socket tcp srv");
    if (srv == INVALID_SOCKET) return;

    /* S121-OPEN-4: unconnected TCP FIONREAD == 0/0 */
    u_long n = 0xDEADu;
    WSASetLastError(SEED);
    CHECK(ioctlsocket(srv, FIONREAD, &n) == 0 && n == 0 && WSAGetLastError() == 0,
          "FIONREAD unconnected tcp n=%lu err=%d", n, WSAGetLastError());

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0, "bind tcp srv");
    int sal = sizeof sa;
    CHECK(getsockname(srv, (struct sockaddr *)&sa, &sal) == 0, "getsockname tcp srv");
    CHECK(listen(srv, 4) == 0, "listen tcp srv");

    /* S121-OPEN-4: listening TCP FIONREAD == 0/0 via both ioctlsocket and WSAIoctl */
    n = 0xDEADu;
    WSASetLastError(SEED);
    CHECK(ioctlsocket(srv, FIONREAD, &n) == 0 && n == 0 && WSAGetLastError() == 0,
          "FIONREAD listening tcp n=%lu err=%d", n, WSAGetLastError());

    DWORD out_val = 0xBEEFu, got_bytes = 0;
    WSASetLastError(SEED);
    CHECK(WSAIoctl(srv, FIONREAD, NULL, 0, &out_val, sizeof out_val, &got_bytes, NULL, NULL) == 0 &&
          got_bytes == sizeof out_val && out_val == 0 && WSAGetLastError() == 0,
          "WSAIoctl FIONREAD listening tcp val=%lu bytes=%lu err=%d",
          (unsigned long)out_val, (unsigned long)got_bytes, WSAGetLastError());

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET, "socket tcp cli");
    CHECK(connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "connect tcp cli");
    SOCKET acc = accept(srv, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "accept tcp");

    /* S121-OPEN-3: len == 0 succeeds, len < 0 -> WSAEFAULT on send/recv/sendto/recvfrom */
    WSASetLastError(SEED);
    CHECK(send(cli, NULL, 0, 0) == 0 && WSAGetLastError() == 0, "send(NULL, 0) err=%d", WSAGetLastError());
    CHECK(send(cli, (const char *)(uintptr_t)0x1234, 0, 0) == 0, "send(bogus, 0) err=%d", WSAGetLastError());

    WSASetLastError(0);
    CHECK(send(cli, "A", -1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "send(-1) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(send(cli, "A", INT_MIN, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "send(INT_MIN) err=%d", WSAGetLastError());

    CHECK(send(cli, "X", 1, 0) == 1, "send 1 byte");
    char buf[8];
    WSASetLastError(SEED);
    CHECK(recv(acc, NULL, 0, 0) == 0 && WSAGetLastError() == 0, "recv(NULL, 0) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(recv(acc, buf, -1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "recv(-1) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(recvfrom(acc, buf, -1, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "recvfrom(tcp, -1) err=%d", WSAGetLastError());

    /* UDP sendto/recvfrom negative lengths */
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(u != INVALID_SOCKET, "socket udp");
    struct sockaddr_in usa;
    memset(&usa, 0, sizeof usa);
    usa.sin_family = AF_INET;
    usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    usa.sin_port = 0;
    CHECK(bind(u, (struct sockaddr *)&usa, sizeof usa) == 0, "bind udp");
    int usal = sizeof usa;
    CHECK(getsockname(u, (struct sockaddr *)&usa, &usal) == 0, "getsockname udp");

    WSASetLastError(0);
    CHECK(sendto(u, "A", -1, 0, (struct sockaddr *)&usa, sizeof usa) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "sendto(udp, -1) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(sendto(u, "A", INT_MIN, 0, (struct sockaddr *)&usa, sizeof usa) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "sendto(udp, INT_MIN) err=%d", WSAGetLastError());

    struct sockaddr_in from;
    int fromlen = sizeof from;
    WSASetLastError(0);
    CHECK(recvfrom(u, buf, -1, 0, (struct sockaddr *)&from, &fromlen) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "recvfrom(udp, -1) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(recvfrom(u, buf, INT_MIN, 0, NULL, NULL) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "recvfrom(udp, INT_MIN) err=%d", WSAGetLastError());

    /* Verify WSAAsyncSelect FD_READ re-enable on recvfrom(..., -1) */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S121WsaAsyncCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW message-only");
    if (hw) {
        UINT wm = WM_APP + 11;
        CHECK(WSAAsyncSelect(u, hw, wm, FD_READ) == 0, "WSAAsyncSelect FD_READ");
        CHECK(sendto(u, "HI", 2, 0, (struct sockaddr *)&usa, sizeof usa) == 2, "sendto HI");
        int got_msg1 = 0, got_msg2 = 0;
        MSG msg;
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 1000 && !got_msg1) {
            while (PeekMessageW(&msg, hw, wm, wm, PM_REMOVE))
                if (LOWORD(msg.lParam) == FD_READ) got_msg1 = 1;
            if (!got_msg1) Sleep(2);
        }
        CHECK(got_msg1 == 1, "first FD_READ message");
        /* recvfrom with len < 0 must fail WSAEFAULT and re-enable FD_READ */
        CHECK(recvfrom(u, buf, -1, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "async recvfrom(-1) WSAEFAULT");
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 1000 && !got_msg2) {
            while (PeekMessageW(&msg, hw, wm, wm, PM_REMOVE))
                if (LOWORD(msg.lParam) == FD_READ) got_msg2 = 1;
            if (!got_msg2) Sleep(2);
        }
        CHECK(got_msg2 == 1, "FD_READ re-enabled after recvfrom(-1)");
        WSAAsyncSelect(u, hw, 0, 0);
        DestroyWindow(hw);
    }
    UnregisterClassW(wc.lpszClassName, wc.hInstance);

    closesocket(u);
    closesocket(acc);
    closesocket(cli);
    closesocket(srv);

    /* Closed socket FIONREAD -> WSAENOTSOCK */
    WSASetLastError(0);
    CHECK(ioctlsocket(srv, FIONREAD, &n) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "FIONREAD closed err=%d", WSAGetLastError());
}

/* 5. S121-OPEN-38: getnameinfo / GetNameInfoW with both host and serv NULL/0 */
static void test_getnameinfo_both_null(void)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(80);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    /* Valid sockaddr + both host & serv NULL -> 0 and clears WSAGetLastError */
    WSASetLastError(SEED);
    int r = getnameinfo((struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, 0, 0);
    CHECK(r == 0 && WSAGetLastError() == 0, "getnameinfo(NULL,0,NULL,0) r=%d err=%d", r, WSAGetLastError());

    /* Non-NULL pointers with 0 lengths -> also 0 */
    char h[8], s[8];
    WSASetLastError(SEED);
    r = getnameinfo((struct sockaddr *)&sa, sizeof sa, h, 0, s, 0, NI_NUMERICHOST | NI_NUMERICSERV);
    CHECK(r == 0 && WSAGetLastError() == 0, "getnameinfo(h,0,s,0) r=%d err=%d", r, WSAGetLastError());

    /* GetNameInfoW with both NULL -> 0 */
    WSASetLastError(SEED);
    r = GetNameInfoW((struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, 0, 0);
    CHECK(r == 0 && WSAGetLastError() == 0, "GetNameInfoW(NULL,0,NULL,0) r=%d err=%d", r, WSAGetLastError());

    /* Validation errors still precede both-NULL return */
    r = getnameinfo(NULL, sizeof sa, NULL, 0, NULL, 0, 0);
    CHECK(r == WSAEFAULT, "getnameinfo(sa=NULL, both NULL) r=%d", r);
    r = getnameinfo((struct sockaddr *)&sa, 4, NULL, 0, NULL, 0, 0);
    CHECK(r == WSAEFAULT, "getnameinfo(short salen, both NULL) r=%d", r);
    struct sockaddr_in bad = sa;
    bad.sin_family = 99;
    r = getnameinfo((struct sockaddr *)&bad, sizeof bad, NULL, 0, NULL, 0, 0);
    CHECK(r == WSAEAFNOSUPPORT, "getnameinfo(bad af, both NULL) r=%d", r);
}

/* 3. S121-OPEN-13: High-resolution waitable timer limits */
static void test_highres_waitable_timer_limits(void)
{
    fn_SetWaitableTimerEx pSWTE = (fn_SetWaitableTimerEx)(void *)GetProcAddress(
        GetModuleHandleW(L"kernel32.dll"), "SetWaitableTimerEx");

    /* Invalid flag -> NULL / 87 */
    SetLastError(0);
    HANDLE hb = CreateWaitableTimerExW(NULL, NULL, 0x4, TIMER_ALL_ACCESS);
    CHECK(hb == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "HR bad flag h=%p err=%lu", hb, GetLastError());

    /* Named high-res timer -> NULL / 87 (both W and A) */
    WCHAR wname[64];
    char aname[64];
    wsprintfW(wname, L"Local\\S121_HR_W_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(aname, sizeof aname, "Local\\S121_HR_A_%lu", (unsigned long)GetCurrentProcessId());

    SetLastError(0);
    HANDLE hnw = CreateWaitableTimerExW(NULL, wname, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    CHECK(hnw == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "HR named W h=%p err=%lu", hnw, GetLastError());
    if (hnw) CloseHandle(hnw);

    SetLastError(0);
    HANDLE hna = CreateWaitableTimerExA(NULL, aname, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION | CREATE_WAITABLE_TIMER_MANUAL_RESET, TIMER_ALL_ACCESS);
    CHECK(hna == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "HR named A h=%p err=%lu", hna, GetLastError());
    if (hna) CloseHandle(hna);

    /* Empty name is treated as unnamed and succeeds */
    HANDLE he = CreateWaitableTimerExW(NULL, L"", CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    CHECK(he != NULL, "HR empty name W err=%lu", GetLastError());
    if (he) CloseHandle(he);

    /* Valid unnamed manual-reset high-res timer */
    HANDLE h = CreateWaitableTimerExW(NULL, NULL,
        CREATE_WAITABLE_TIMER_MANUAL_RESET | CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    CHECK(h != NULL, "HR manual create err=%lu", GetLastError());
    if (!h) return;

    LARGE_INTEGER due;
    due.QuadPart = -10000; /* 1 ms */

    /* APC callback rejected with FALSE / 87 */
    SetLastError(0);
    CHECK(!SetWaitableTimer(h, &due, 0, dummy_timer_apc, NULL, FALSE) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "HR SetWaitableTimer apc err=%lu", GetLastError());

    /* fResume == TRUE rejected with FALSE / 87 */
    SetLastError(0);
    CHECK(!SetWaitableTimer(h, &due, 0, NULL, NULL, TRUE) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "HR SetWaitableTimer resume err=%lu", GetLastError());

    if (pSWTE) {
        /* SetWaitableTimerEx APC rejected with FALSE / 87 */
        SetLastError(0);
        CHECK(!pSWTE(h, &due, 0, dummy_timer_apc, NULL, NULL, 0) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "HR SetWaitableTimerEx apc err=%lu", GetLastError());

        /* SetWaitableTimerEx WakeContext != NULL rejected with FALSE / 87 */
        MIN_REASON_CTX rc = { 0, 1 /* POWER_REQUEST_CONTEXT_SIMPLE_STRING */, (LPWSTR)L"s121" };
        SetLastError(0);
        CHECK(!pSWTE(h, &due, 0, NULL, NULL, &rc, 0) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "HR SetWaitableTimerEx wc err=%lu", GetLastError());

        /* Arm without APC/WakeContext succeeds, fires, and CancelWaitableTimer preserves manual signaled state */
        CHECK(pSWTE(h, &due, 0, NULL, NULL, NULL, 0), "HR SetWaitableTimerEx arm err=%lu", GetLastError());
        CHECK(WaitForSingleObject(h, 500) == WAIT_OBJECT_0, "HR wait fired");
        CHECK(CancelWaitableTimer(h), "HR cancel err=%lu", GetLastError());
        CHECK(WaitForSingleObject(h, 0) == WAIT_OBJECT_0, "HR manual stays signaled after cancel");
    }
    CloseHandle(h);
}

/* 4. S121-OPEN-21: InitializeCriticalSectionAndSpinCount high-byte & zero defaults */
static void test_cs_spincount_defaults(void)
{
    CRITICAL_SECTION cs;

    memset(&cs, 0xCC, sizeof cs);
    CHECK(InitializeCriticalSectionAndSpinCount(&cs, 0), "InitCS(0)");
    CHECK(cs.SpinCount == 0x020007D0u, "InitCS(0) SpinCount=0x%lX (want 0x20007D0)", (unsigned long)cs.SpinCount);
    DeleteCriticalSection(&cs);

    memset(&cs, 0xCC, sizeof cs);
    CHECK(InitializeCriticalSectionAndSpinCount(&cs, 0xFF000000u), "InitCS(0xFF000000)");
    CHECK(cs.SpinCount == 0x020007D0u, "InitCS(0xFF000000) SpinCount=0x%lX (want 0x20007D0)", (unsigned long)cs.SpinCount);
    DeleteCriticalSection(&cs);

    memset(&cs, 0xCC, sizeof cs);
    CHECK(InitializeCriticalSectionAndSpinCount(&cs, 0xFFFFFFFFu), "InitCS(0xFFFFFFFF)");
    CHECK(cs.SpinCount == 0x00FFFFFFu, "InitCS(0xFFFFFFFF) SpinCount=0x%lX (want 0xFFFFFF)", (unsigned long)cs.SpinCount);
    DWORD prev = SetCriticalSectionSpinCount(&cs, 123);
    CHECK(prev == 0x00FFFFFFu && cs.SpinCount == 123u, "SetCSSpin prev=0x%lX cur=%lu", (unsigned long)prev, (unsigned long)cs.SpinCount);
    EnterCriticalSection(&cs);
    EnterCriticalSection(&cs);
    CHECK(TryEnterCriticalSection(&cs) && cs.RecursionCount == 3, "recursive TryEnter rec=%ld", cs.RecursionCount);
    LeaveCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);

    /* InitializeCriticalSectionEx rejects high-byte spin */
    SetLastError(0);
    CHECK(!InitializeCriticalSectionEx(&cs, 0x01000000u, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "InitCSEx high byte err=%lu", GetLastError());
    CHECK(InitializeCriticalSectionEx(&cs, 0, 0) && cs.SpinCount == 0x020007D0u,
          "InitCSEx(0,0) SpinCount=0x%lX", (unsigned long)cs.SpinCount);
    DeleteCriticalSection(&cs);

    /* RtlInitializeCriticalSectionAndSpinCount(0xFF000000) matches */
    fn_RtlInitCSSpin pRtlInit = (fn_RtlInitCSSpin)(void *)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlInitializeCriticalSectionAndSpinCount");
    if (pRtlInit) {
        CHECK(pRtlInit(&cs, 0xFF000000u) == 0 && cs.SpinCount == 0x020007D0u,
              "RtlInitCSSpin(0xFF000000) SpinCount=0x%lX", (unsigned long)cs.SpinCount);
        DeleteCriticalSection(&cs);
    }
}

/* 6. S121-OPEN-43: SleepConditionVariableSRW/CS clears LastError on wake */
typedef struct {
    CONDITION_VARIABLE *cv;
    SRWLOCK *srw;
    CRITICAL_SECTION *cs;
    volatile LONG *ready;
    int shared;
} cv_wake_arg;

static DWORD WINAPI cv_waker_thread(LPVOID p)
{
    cv_wake_arg *a = (cv_wake_arg *)p;
    Sleep(5);
    if (a->srw) {
        AcquireSRWLockExclusive(a->srw);
        *a->ready = 1;
        WakeConditionVariable(a->cv);
        ReleaseSRWLockExclusive(a->srw);
    } else if (a->cs) {
        EnterCriticalSection(a->cs);
        *a->ready = 1;
        WakeConditionVariable(a->cv);
        LeaveCriticalSection(a->cs);
    }
    return 0;
}

static void test_condvar_wake_clears_lasterror(void)
{
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
    SRWLOCK srw = SRWLOCK_INIT;
    volatile LONG ready = 0;

    /* Exclusive SRW wake clears LastError to 0 */
    cv_wake_arg wa = { &cv, &srw, NULL, &ready, 0 };
    HANDLE th = CreateThread(NULL, 0, cv_waker_thread, &wa, 0, NULL);
    CHECK(th != NULL, "CreateThread srw excl waker");
    AcquireSRWLockExclusive(&srw);
    BOOL ok = TRUE;
    DWORD gle = SEED;
    while (!ready && ok) {
        SetLastError(SEED);
        ok = SleepConditionVariableSRW(&cv, &srw, 2000, 0);
        gle = GetLastError();
    }
    ReleaseSRWLockExclusive(&srw);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    CHECK(ok && ready == 1 && gle == 0, "SleepCVSRW excl wake ok=%d ready=%ld gle=0x%lX", ok, ready, (unsigned long)gle);

    /* Shared SRW wake clears LastError to 0 */
    ready = 0;
    th = CreateThread(NULL, 0, cv_waker_thread, &wa, 0, NULL);
    CHECK(th != NULL, "CreateThread srw shared waker");
    AcquireSRWLockShared(&srw);
    ok = TRUE;
    gle = SEED;
    while (!ready && ok) {
        SetLastError(SEED);
        ok = SleepConditionVariableSRW(&cv, &srw, 2000, CONDITION_VARIABLE_LOCKMODE_SHARED);
        gle = GetLastError();
    }
    ReleaseSRWLockShared(&srw);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    CHECK(ok && ready == 1 && gle == 0, "SleepCVSRW shared wake ok=%d ready=%ld gle=0x%lX", ok, ready, (unsigned long)gle);

    /* CS wake clears LastError to 0 */
    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    ready = 0;
    cv_wake_arg wcs = { &cv, NULL, &cs, &ready, 0 };
    th = CreateThread(NULL, 0, cv_waker_thread, &wcs, 0, NULL);
    CHECK(th != NULL, "CreateThread cs waker");
    EnterCriticalSection(&cs);
    ok = TRUE;
    gle = SEED;
    while (!ready && ok) {
        SetLastError(SEED);
        ok = SleepConditionVariableCS(&cv, &cs, 2000);
        gle = GetLastError();
    }
    LeaveCriticalSection(&cs);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    DeleteCriticalSection(&cs);
    CHECK(ok && ready == 1 && gle == 0, "SleepCVCS wake ok=%d ready=%ld gle=0x%lX", ok, ready, (unsigned long)gle);

    /* RtlSleepConditionVariableSRW still preserves LastError on wake */
    fn_RtlSleepCVSRW pRtlSleep = (fn_RtlSleepCVSRW)(void *)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlSleepConditionVariableSRW");
    if (pRtlSleep) {
        ready = 0;
        th = CreateThread(NULL, 0, cv_waker_thread, &wa, 0, NULL);
        AcquireSRWLockExclusive(&srw);
        LARGE_INTEGER to;
        to.QuadPart = -2000LL * 10000LL;
        LONG st = 0;
        gle = 0;
        while (!ready && st == 0) {
            SetLastError(SEED);
            st = pRtlSleep(&cv, &srw, &to, 0);
            gle = GetLastError();
        }
        ReleaseSRWLockExclusive(&srw);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CHECK(st == 0 && ready == 1 && gle == SEED, "RtlSleepCVSRW preserves gle=0x%lX st=0x%lX",
              (unsigned long)gle, (unsigned long)st);
    }
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    test_wsa_send_recv_neg_and_fionread();
    test_getnameinfo_both_null();
    WSACleanup();

    test_highres_waitable_timer_limits();
    test_cs_spincount_defaults();
    test_condvar_wake_clears_lasterror();

    if (g_fail) {
        printf("TEST_S121_WSA_SYNC_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S121_WSA_SYNC_1440 OK\n");
    return 0;
}
