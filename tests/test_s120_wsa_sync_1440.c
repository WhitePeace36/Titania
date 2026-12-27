/*
 * test_s120_wsa_sync_1440.c: Regression tests for Sweep-120 Wave A (7 confirmed Win11 26100 bugs)
 * + pre-existing winsqlite3 INT_MIN width bug (p4_db_459:356):
 *   1. S120-OPEN-7:  TCP connect()/ConnectEx() to port 0 -> sync WSAEADDRNOTAVAIL (10049), SO_ERROR=0,
 *                    ConnectEx Internal=0x103 & no IOCP; UDP connect() to port 0 still returns 0
 *   2. S120-OPEN-11: ExitThread FLS callback keeps FlsGetValue(slot)==v during callback, clears after
 *                    before PE TLS detach, and does not double-invoke on re-entrant/concurrent FlsFree
 *   3. S120-OPEN-22: Fresh TCP & UDP SO_RCVBUF/SO_SNDBUF defaults == 131072 (128 KiB)
 *   4. S120-OPEN-23: SetHandleInformation/GetHandleInformation on token pseudo-handles (-4/-5/-6)
 *                    return ERROR_INVALID_HANDLE (6), while -1/-2 return ERROR_ACCESS_DENIED (5)
 *   5. S120-OPEN-26: GetHostNameW clears WSAGetLastError()/LastError to 0 on success
 *   6. S120-OPEN-27: WSAEventSelect & WSAAsyncSelect clear WSAGetLastError()/LastError to 0 on success
 *   7. S120-OPEN-28: Schannel AcquireCredentialsHandle{W,A} & InitializeSecurityContext{W,A} clear
 *                    LastError to 0 on >= 0 success without implicitly starting Winsock
 *   8. p4_db_459:356: winsqlite3 sqlite3_mprintf("%*s", INT_MIN, "hi") -> "hi" (upstream SQLite parity)
 */
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <security.h>
#include <schannel.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const DWORD SEED = 0x13572468u;

/* Ensure MinGW emits the PE TLS directory so .CRT$XLB callbacks fire on DLL_THREAD_DETACH */
static __thread int g_tls_anchor = 1;

/* =========================================================================
 * 2. S120-OPEN-11: FLS callback value visibility, PE TLS detach order, FlsFree concurrency
 * ========================================================================= */
static DWORD g_fls_order_slot = FLS_OUT_OF_INDEXES;
static volatile DWORD g_fls_worker_tid = 0;
static void * volatile g_fls_cb_arg = NULL;
static void * volatile g_fls_cb_get = NULL;
static void * volatile g_tls_saw_fls = (void *)(uintptr_t)0xDEADBEEFu;
static char g_order_buf[8];
static volatile LONG g_order_len = 0;

static VOID NTAPI pe_tls_cb(PVOID dll, DWORD reason, PVOID reserved)
{
    (void)dll; (void)reserved;
    if (reason == DLL_THREAD_DETACH && g_fls_order_slot != FLS_OUT_OF_INDEXES &&
        GetCurrentThreadId() == g_fls_worker_tid) {
        g_tls_saw_fls = FlsGetValue(g_fls_order_slot);
        LONG idx = InterlockedIncrement(&g_order_len) - 1;
        if (idx >= 0 && idx < 7) g_order_buf[idx] = 'T';
    }
}

__attribute__((section(".CRT$XLB"), used))
const PIMAGE_TLS_CALLBACK p_s120_tls_cb = pe_tls_cb;

static VOID WINAPI fls_order_cb(PVOID v)
{
    g_fls_cb_arg = v;
    g_fls_cb_get = FlsGetValue(g_fls_order_slot);
    LONG idx = InterlockedIncrement(&g_order_len) - 1;
    if (idx >= 0 && idx < 7) g_order_buf[idx] = 'F';
}

static DWORD WINAPI fls_order_worker(LPVOID param)
{
    g_fls_worker_tid = GetCurrentThreadId();
    FlsSetValue(g_fls_order_slot, param);
    ExitThread(0);
    return 0;
}

/* Re-entrant FlsFree(self_slot) from inside FLS callback must not double-invoke or deadlock */
static DWORD g_reent_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g_reent_calls = 0;
static void * volatile g_reent_get_before = NULL;
static volatile BOOL g_reent_free_ok = FALSE;

static VOID WINAPI fls_reent_cb(PVOID v)
{
    (void)v;
    LONG n = InterlockedIncrement(&g_reent_calls);
    if (n == 1) {
        g_reent_get_before = FlsGetValue(g_reent_slot);
        g_reent_free_ok = FlsFree(g_reent_slot);
    }
}

static DWORD WINAPI fls_reent_worker(LPVOID param)
{
    FlsSetValue(g_reent_slot, param);
    ExitThread(0);
    return 0;
}

/* Concurrent FlsFree from another thread while worker is inside FLS callback must run cb once & wait */
static DWORD g_conc_slot = FLS_OUT_OF_INDEXES;
static HANDLE g_conc_in_cb_ev = NULL;
static HANDLE g_conc_let_go_ev = NULL;
static volatile LONG g_conc_calls = 0;
static volatile LONG g_conc_cb_done = 0;
static void * volatile g_conc_get = NULL;
static volatile LONG g_conc_free_after_cb_done = -1;

static VOID WINAPI fls_conc_cb(PVOID v)
{
    (void)v;
    InterlockedIncrement(&g_conc_calls);
    g_conc_get = FlsGetValue(g_conc_slot);
    SetEvent(g_conc_in_cb_ev);
    WaitForSingleObject(g_conc_let_go_ev, 5000);
    Sleep(15);
    InterlockedExchange(&g_conc_cb_done, 1);
}

static DWORD WINAPI fls_conc_worker(LPVOID param)
{
    FlsSetValue(g_conc_slot, param);
    ExitThread(0);
    return 0;
}

static DWORD WINAPI fls_conc_freer(LPVOID param)
{
    (void)param;
    WaitForSingleObject(g_conc_in_cb_ev, 5000);
    BOOL ok = FlsFree(g_conc_slot);
    InterlockedExchange(&g_conc_free_after_cb_done, ok ? g_conc_cb_done : -2);
    return 0;
}

/* Review regression (R1): RtlProcessFlsData(teb->FlsSlots, 1) -> callback calls ExitThread(0x42).
 * tt_fls_thread_free frees TEB_FLS_DATA_ before tt_fls_thread_gone -> fls_run_end runs; must not UAF or recurse. */
typedef VOID (WINAPI *pfn_RtlProcessFlsData)(PVOID, ULONG);
static pfn_RtlProcessFlsData g_pRtlProcessFlsData = NULL;
static DWORD g_exit_cb_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g_exit_cb_calls = 0;
static void * volatile g_exit_cb_get = NULL;

static void *read_teb_fls_slots(void)
{
    void *p = NULL;
#ifdef _WIN64
    __asm__ volatile ("mov %%gs:0x17C8, %0" : "=r"(p));
#else
    __asm__ volatile ("mov %%fs:0xFB4, %0" : "=r"(p));
#endif
    return p;
}

static VOID WINAPI fls_exit_in_cb(PVOID v)
{
    (void)v;
    InterlockedIncrement(&g_exit_cb_calls);
    g_exit_cb_get = FlsGetValue(g_exit_cb_slot);
    ExitThread(0x42);
}

static DWORD WINAPI fls_exit_in_cb_worker(LPVOID param)
{
    FlsSetValue(g_exit_cb_slot, param);
    void *fls = read_teb_fls_slots();
    if (g_pRtlProcessFlsData && fls) g_pRtlProcessFlsData(fls, 1);
    return 0x99;
}

static void test_s120_open_11_fls(void)
{
    void *sentinel = (void *)(uintptr_t)0x5120BEEFu;
    memset(g_order_buf, 0, sizeof g_order_buf);
    g_order_len = 0;
    g_fls_cb_arg = NULL;
    g_fls_cb_get = NULL;
    g_tls_saw_fls = (void *)(uintptr_t)0xDEADBEEFu;

    g_fls_order_slot = FlsAlloc(fls_order_cb);
    CHECK(g_fls_order_slot != FLS_OUT_OF_INDEXES, "FlsAlloc order slot failed");
    if (g_fls_order_slot != FLS_OUT_OF_INDEXES) {
        HANDLE th = CreateThread(NULL, 0, fls_order_worker, sentinel, 0, NULL);
        CHECK(th != NULL, "CreateThread order worker failed");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "order worker wait failed");
            CloseHandle(th);
        }
        CHECK(g_fls_cb_arg == sentinel, "FLS cb arg=%p want %p", g_fls_cb_arg, sentinel);
        CHECK(g_fls_cb_get == sentinel, "S120-OPEN-11: FlsGetValue inside FLS cb=%p want %p", g_fls_cb_get, sentinel);
        CHECK(g_tls_saw_fls == NULL, "PE TLS detach saw FlsGetValue=%p want NULL", g_tls_saw_fls);
        CHECK(strcmp(g_order_buf, "FT") == 0, "FLS vs PE TLS order='%s' want 'FT'", g_order_buf);
        CHECK(FlsFree(g_fls_order_slot), "FlsFree order slot failed");
        g_fls_order_slot = FLS_OUT_OF_INDEXES;
    }

    /* Re-entrant FlsFree(self_slot) from inside FLS callback */
    g_reent_calls = 0;
    g_reent_get_before = NULL;
    g_reent_free_ok = FALSE;
    g_reent_slot = FlsAlloc(fls_reent_cb);
    CHECK(g_reent_slot != FLS_OUT_OF_INDEXES, "FlsAlloc reent slot failed");
    if (g_reent_slot != FLS_OUT_OF_INDEXES) {
        void *tag = (void *)(uintptr_t)0x5120CAFEu;
        HANDLE th = CreateThread(NULL, 0, fls_reent_worker, tag, 0, NULL);
        CHECK(th != NULL, "CreateThread reent worker failed");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "reent worker wait failed");
            CloseHandle(th);
        }
        CHECK(g_reent_calls == 1, "re-entrant FlsFree cb calls=%ld want 1", g_reent_calls);
        CHECK(g_reent_get_before == tag, "re-entrant FlsGetValue=%p want %p", g_reent_get_before, tag);
        CHECK(g_reent_free_ok == TRUE, "re-entrant FlsFree returned FALSE");
        g_reent_slot = FLS_OUT_OF_INDEXES;
    }

    /* Concurrent FlsFree from another thread while worker is inside FLS callback */
    g_conc_calls = 0;
    g_conc_cb_done = 0;
    g_conc_get = NULL;
    g_conc_free_after_cb_done = -1;
    g_conc_in_cb_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_conc_let_go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_conc_slot = FlsAlloc(fls_conc_cb);
    CHECK(g_conc_slot != FLS_OUT_OF_INDEXES && g_conc_in_cb_ev && g_conc_let_go_ev, "conc setup failed");
    if (g_conc_slot != FLS_OUT_OF_INDEXES && g_conc_in_cb_ev && g_conc_let_go_ev) {
        void *tag = (void *)(uintptr_t)0x5120F00Du;
        HANDLE tw = CreateThread(NULL, 0, fls_conc_worker, tag, 0, NULL);
        HANDLE tf = CreateThread(NULL, 0, fls_conc_freer, NULL, 0, NULL);
        CHECK(tw && tf, "conc CreateThread failed");
        if (tw && tf) {
            CHECK(WaitForSingleObject(g_conc_in_cb_ev, 5000) == WAIT_OBJECT_0, "conc worker never entered cb");
            Sleep(25);
            SetEvent(g_conc_let_go_ev);
            CHECK(WaitForSingleObject(tw, 5000) == WAIT_OBJECT_0, "conc worker wait failed");
            CHECK(WaitForSingleObject(tf, 5000) == WAIT_OBJECT_0, "conc freer wait failed");
            CHECK(g_conc_calls == 1, "concurrent FlsFree cb calls=%ld want 1", g_conc_calls);
            CHECK(g_conc_get == tag, "concurrent FlsGetValue=%p want %p", g_conc_get, tag);
            CHECK(g_conc_free_after_cb_done == 1, "concurrent FlsFree did not wait for cb (state=%ld)", g_conc_free_after_cb_done);
        }
        if (tw) CloseHandle(tw);
        if (tf) CloseHandle(tf);
    }
    if (g_conc_in_cb_ev) CloseHandle(g_conc_in_cb_ev);
    if (g_conc_let_go_ev) CloseHandle(g_conc_let_go_ev);
    g_conc_slot = FLS_OUT_OF_INDEXES;

    /* R1 review regression: RtlProcessFlsData(teb->FlsSlots, 1) -> callback calls ExitThread(0x42) */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    g_pRtlProcessFlsData = hnt ? (pfn_RtlProcessFlsData)(void *)GetProcAddress(hnt, "RtlProcessFlsData") : NULL;
    CHECK(g_pRtlProcessFlsData != NULL, "GetProcAddress(RtlProcessFlsData) failed");
    if (g_pRtlProcessFlsData) {
        g_exit_cb_slot = FlsAlloc(fls_exit_in_cb);
        CHECK(g_exit_cb_slot != FLS_OUT_OF_INDEXES, "FlsAlloc exit_cb slot failed");
        if (g_exit_cb_slot != FLS_OUT_OF_INDEXES) {
            for (int iter = 0; iter < 16; iter++) {
                void *tag = (void *)(uintptr_t)(0x5120E000u + (unsigned)iter);
                g_exit_cb_calls = 0;
                g_exit_cb_get = NULL;
                HANDLE th = CreateThread(NULL, 0, fls_exit_in_cb_worker, tag, 0, NULL);
                CHECK(th != NULL, "CreateThread exit_in_cb iter=%d failed", iter);
                if (th) {
                    DWORD ec = 0;
                    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "exit_in_cb wait iter=%d failed", iter);
                    CHECK(GetExitCodeThread(th, &ec) && ec == 0x42, "exit_in_cb iter=%d ec=0x%lx want 0x42", iter, (unsigned long)ec);
                    CloseHandle(th);
                }
                /* Heap churn matching TEB_FLS_DATA / chunk sizes to catch UAF writes */
                void *churn[8];
                for (int k = 0; k < 8; k++) churn[k] = HeapAlloc(GetProcessHeap(), 0, 128);
                for (int k = 0; k < 8; k++) if (churn[k]) HeapFree(GetProcessHeap(), 0, churn[k]);
                CHECK(g_exit_cb_calls == 1, "exit_in_cb iter=%d calls=%ld want 1", iter, g_exit_cb_calls);
                CHECK(g_exit_cb_get == tag, "exit_in_cb iter=%d get=%p want %p", iter, g_exit_cb_get, tag);
            }
            CHECK(FlsFree(g_exit_cb_slot), "FlsFree exit_cb slot failed");
            g_exit_cb_slot = FLS_OUT_OF_INDEXES;
        }
    }
}

/* =========================================================================
 * 7. S120-OPEN-28: Schannel AcquireCredentialsHandle{W,A} & InitializeSecurityContext{W,A}
 *    clear LastError to 0 on >= 0 success (tested BEFORE WSAStartup)
 * ========================================================================= */
static void test_s120_open_28_schannel(void)
{
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;

    /* Wide variants */
    CredHandle credW;
    memset(&credW, 0, sizeof credW);
    TimeStamp exp;
    SetLastError(SEED);
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &credW, &exp);
    DWORD le = GetLastError();
    CHECK(st == SEC_E_OK && le == 0, "S120-OPEN-28: AcquireCredentialsHandleW st=0x%lx le=%lu want 0/0", (unsigned long)st, (unsigned long)le);

    if (st == SEC_E_OK) {
        CtxtHandle ctxW;
        memset(&ctxW, 0, sizeof ctxW);
        SecBuffer outb = { 0, SECBUFFER_TOKEN, NULL };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        ULONG attr = 0;
        ULONG req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                    ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
        SetLastError(SEED);
        st = InitializeSecurityContextW(&credW, NULL, (SEC_WCHAR *)L"example.com", req, 0, 0, NULL, 0, &ctxW, &outd, &attr, &exp);
        le = GetLastError();
        CHECK(st == SEC_I_CONTINUE_NEEDED && le == 0, "S120-OPEN-28: InitializeSecurityContextW st=0x%lx le=%lu want 0x90312/0", (unsigned long)st, (unsigned long)le);
        if (outb.pvBuffer) FreeContextBuffer(outb.pvBuffer);
        if (st >= 0) DeleteSecurityContext(&ctxW);
        FreeCredentialsHandle(&credW);
    }

    /* ANSI variants */
    CredHandle credA;
    memset(&credA, 0, sizeof credA);
    SetLastError(SEED);
    st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &credA, &exp);
    le = GetLastError();
    CHECK(st == SEC_E_OK && le == 0, "S120-OPEN-28: AcquireCredentialsHandleA st=0x%lx le=%lu want 0/0", (unsigned long)st, (unsigned long)le);

    if (st == SEC_E_OK) {
        CtxtHandle ctxA;
        memset(&ctxA, 0, sizeof ctxA);
        SecBuffer outb = { 0, SECBUFFER_TOKEN, NULL };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        ULONG attr = 0;
        ULONG req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                    ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
        SetLastError(SEED);
        st = InitializeSecurityContextA(&credA, NULL, (SEC_CHAR *)"example.com", req, 0, 0, NULL, 0, &ctxA, &outd, &attr, &exp);
        le = GetLastError();
        CHECK(st == SEC_I_CONTINUE_NEEDED && le == 0, "S120-OPEN-28: InitializeSecurityContextA st=0x%lx le=%lu want 0x90312/0", (unsigned long)st, (unsigned long)le);
        if (outb.pvBuffer) FreeContextBuffer(outb.pvBuffer);
        if (st >= 0) DeleteSecurityContext(&ctxA);
        FreeCredentialsHandle(&credA);
    }

    /* Schannel must NOT implicitly initialize Winsock */
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int werr = WSAGetLastError();
    CHECK(s == INVALID_SOCKET && werr == WSANOTINITIALISED, "Schannel implicitly initialized Winsock (s=%p err=%d)", (void *)(uintptr_t)s, werr);
    if (s != INVALID_SOCKET) closesocket(s);
}

/* =========================================================================
 * 4. S120-OPEN-23: SetHandleInformation / GetHandleInformation on -4/-5/-6 vs -1/-2
 * ========================================================================= */
static void test_s120_open_23_pseudo_handles(void)
{
    static const LONG_PTR tok_handles[3] = { -4, -5, -6 };
    for (int i = 0; i < 3; i++) {
        HANDLE h = (HANDLE)tok_handles[i];
        DWORD fl = 0xAA;
        SetLastError(SEED);
        BOOL gr = GetHandleInformation(h, &fl);
        DWORD ge = GetLastError();
        CHECK(!gr && ge == ERROR_INVALID_HANDLE, "GetHandleInformation(%ld) r=%d e=%lu want 0/6", (long)tok_handles[i], gr, (unsigned long)ge);

        SetLastError(SEED);
        BOOL sr = SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        DWORD se = GetLastError();
        CHECK(!sr && se == ERROR_INVALID_HANDLE, "S120-OPEN-23: SetHandleInformation(%ld) r=%d e=%lu want 0/6", (long)tok_handles[i], sr, (unsigned long)se);
    }

    /* -1 and -2 must still return ERROR_ACCESS_DENIED (5) */
    SetLastError(SEED);
    CHECK(!SetHandleInformation(GetCurrentProcess(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) && GetLastError() == ERROR_ACCESS_DENIED,
          "SetHandleInformation(-1) want ERROR_ACCESS_DENIED got %lu", (unsigned long)GetLastError());
    SetLastError(SEED);
    CHECK(!SetHandleInformation(GetCurrentThread(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) && GetLastError() == ERROR_ACCESS_DENIED,
          "SetHandleInformation(-2) want ERROR_ACCESS_DENIED got %lu", (unsigned long)GetLastError());
}

/* =========================================================================
 * 1, 3, 5, 6. Winsock: S120-OPEN-7, S120-OPEN-22, S120-OPEN-26, S120-OPEN-27
 * ========================================================================= */
static void test_s120_winsock(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    /* --- S120-OPEN-7: IPv4 TCP connect port 0 (blocking & non-blocking) --- */
    {
        struct sockaddr_in a4;
        memset(&a4, 0, sizeof a4);
        a4.sin_family = AF_INET;
        a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a4.sin_port = 0;

        SOCKET sb = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(sb != INVALID_SOCKET, "tcp4 blk socket failed");
        int rc = connect(sb, (struct sockaddr *)&a4, sizeof a4);
        int err = WSAGetLastError();
        CHECK(rc == SOCKET_ERROR && err == WSAEADDRNOTAVAIL, "S120-OPEN-7: tcp4 blk port0 rc=%d err=%d want -1/10049", rc, err);
        closesocket(sb);

        SOCKET sn = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(sn != INVALID_SOCKET, "tcp4 nb socket failed");
        u_long nb = 1;
        CHECK(ioctlsocket(sn, FIONBIO, &nb) == 0, "FIONBIO tcp4 failed");
        rc = connect(sn, (struct sockaddr *)&a4, sizeof a4);
        err = WSAGetLastError();
        int soerr = -1, slen = sizeof soerr;
        CHECK(getsockopt(sn, SOL_SOCKET, SO_ERROR, (char *)&soerr, &slen) == 0, "getsockopt SO_ERROR tcp4 failed");
        CHECK(rc == SOCKET_ERROR && err == WSAEADDRNOTAVAIL && soerr == 0,
              "S120-OPEN-7: tcp4 nb port0 rc=%d err=%d soerr=%d want -1/10049/0", rc, err, soerr);

        /* Non-blocking 0.0.0.0:80 must also fail synchronously without setting SO_ERROR */
        a4.sin_addr.s_addr = htonl(INADDR_ANY);
        a4.sin_port = htons(80);
        rc = connect(sn, (struct sockaddr *)&a4, sizeof a4);
        err = WSAGetLastError();
        soerr = -1; slen = sizeof soerr;
        CHECK(getsockopt(sn, SOL_SOCKET, SO_ERROR, (char *)&soerr, &slen) == 0, "getsockopt SO_ERROR any failed");
        CHECK(rc == SOCKET_ERROR && err == WSAEADDRNOTAVAIL && soerr == 0,
              "tcp4 nb INADDR_ANY rc=%d err=%d soerr=%d want -1/10049/0", rc, err, soerr);
        closesocket(sn);
    }

    /* --- S120-OPEN-7: IPv6 TCP connect port 0 (blocking & non-blocking) --- */
    {
        struct sockaddr_in6 a6;
        memset(&a6, 0, sizeof a6);
        a6.sin6_family = AF_INET6;
        a6.sin6_addr = in6addr_loopback;
        a6.sin6_port = 0;

        SOCKET sb = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        CHECK(sb != INVALID_SOCKET, "tcp6 blk socket failed");
        int rc = connect(sb, (struct sockaddr *)&a6, sizeof a6);
        int err = WSAGetLastError();
        CHECK(rc == SOCKET_ERROR && err == WSAEADDRNOTAVAIL, "S120-OPEN-7: tcp6 blk port0 rc=%d err=%d want -1/10049", rc, err);
        closesocket(sb);

        SOCKET sn = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        CHECK(sn != INVALID_SOCKET, "tcp6 nb socket failed");
        u_long nb = 1;
        CHECK(ioctlsocket(sn, FIONBIO, &nb) == 0, "FIONBIO tcp6 failed");
        rc = connect(sn, (struct sockaddr *)&a6, sizeof a6);
        err = WSAGetLastError();
        int soerr = -1, slen = sizeof soerr;
        CHECK(getsockopt(sn, SOL_SOCKET, SO_ERROR, (char *)&soerr, &slen) == 0, "getsockopt SO_ERROR tcp6 failed");
        CHECK(rc == SOCKET_ERROR && err == WSAEADDRNOTAVAIL && soerr == 0,
              "S120-OPEN-7: tcp6 nb port0 rc=%d err=%d soerr=%d want -1/10049/0", rc, err, soerr);
        closesocket(sn);
    }

    /* --- S120-OPEN-7: ConnectEx IPv4 & IPv6 port 0 -> FALSE/10049, Internal=0x103, iocp=0 --- */
    {
        SOCKET sc = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(sc != INVALID_SOCKET, "ConnectEx tcp4 socket failed");
        struct sockaddr_in b4;
        memset(&b4, 0, sizeof b4);
        b4.sin_family = AF_INET;
        b4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        b4.sin_port = 0;
        CHECK(bind(sc, (struct sockaddr *)&b4, sizeof b4) == 0, "ConnectEx bind4 failed");

        GUID g_ce = WSAID_CONNECTEX;
        LPFN_CONNECTEX pConnectEx = NULL;
        DWORD br = 0;
        CHECK(WSAIoctl(sc, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_ce, sizeof g_ce,
                       &pConnectEx, sizeof pConnectEx, &br, NULL, NULL) == 0 && pConnectEx != NULL,
              "WSAIoctl WSAID_CONNECTEX failed");

        if (pConnectEx) {
            HANDLE iocp = CreateIoCompletionPort((HANDLE)sc, NULL, 0x120, 0);
            CHECK(iocp != NULL, "CreateIoCompletionPort failed");
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            DWORD sent = 0;
            BOOL ok = pConnectEx(sc, (struct sockaddr *)&b4, sizeof b4, NULL, 0, &sent, &ov);
            int err = WSAGetLastError();
            DWORD xfer = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED pov = NULL;
            BOOL got = GetQueuedCompletionStatus(iocp, &xfer, &key, &pov, 50);
            CHECK(!ok && err == WSAEADDRNOTAVAIL && ov.Internal == 0x103 && !got,
                  "S120-OPEN-7: ConnectEx4 port0 ok=%d err=%d intl=0x%lx iocp=%d want 0/10049/0x103/0",
                  ok, err, (unsigned long)ov.Internal, got);
            if (iocp) CloseHandle(iocp);

            /* IPv6 ConnectEx port 0 */
            SOCKET sc6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
            CHECK(sc6 != INVALID_SOCKET, "ConnectEx tcp6 socket failed");
            struct sockaddr_in6 b6;
            memset(&b6, 0, sizeof b6);
            b6.sin6_family = AF_INET6;
            b6.sin6_addr = in6addr_loopback;
            b6.sin6_port = 0;
            CHECK(bind(sc6, (struct sockaddr *)&b6, sizeof b6) == 0, "ConnectEx bind6 failed");
            HANDLE iocp6 = CreateIoCompletionPort((HANDLE)sc6, NULL, 0x126, 0);
            memset(&ov, 0, sizeof ov);
            ok = pConnectEx(sc6, (struct sockaddr *)&b6, sizeof b6, NULL, 0, &sent, &ov);
            err = WSAGetLastError();
            got = GetQueuedCompletionStatus(iocp6, &xfer, &key, &pov, 50);
            CHECK(!ok && err == WSAEADDRNOTAVAIL && ov.Internal == 0x103 && !got,
                  "S120-OPEN-7: ConnectEx6 port0 ok=%d err=%d intl=0x%lx iocp=%d want 0/10049/0x103/0",
                  ok, err, (unsigned long)ov.Internal, got);
            if (iocp6) CloseHandle(iocp6);
            closesocket(sc6);
        }
        closesocket(sc);
    }

    /* --- S120-NSC-04 parity: UDP connect to 127.0.0.1:0 MUST succeed --- */
    {
        SOCKET su = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(su != INVALID_SOCKET, "udp4 socket failed");
        struct sockaddr_in u4;
        memset(&u4, 0, sizeof u4);
        u4.sin_family = AF_INET;
        u4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        u4.sin_port = 0;
        SetLastError(SEED);
        int rc = connect(su, (struct sockaddr *)&u4, sizeof u4);
        int err = WSAGetLastError();
        struct sockaddr_in peer;
        int plen = sizeof peer;
        memset(&peer, 0xCC, sizeof peer);
        int gpr = getpeername(su, (struct sockaddr *)&peer, &plen);
        CHECK(rc == 0 && err == 0 && gpr == 0 && peer.sin_port == 0,
              "S120-NSC-04: udp4 port0 rc=%d err=%d gpr=%d port=%u want 0/0/0/0", rc, err, gpr, (unsigned)ntohs(peer.sin_port));
        closesocket(su);
    }

    /* --- S120-OPEN-22: Fresh TCP & UDP SO_RCVBUF / SO_SNDBUF defaults == 131072 --- */
    {
        const int fams[2] = { AF_INET, AF_INET6 };
        for (int f = 0; f < 2; f++) {
            SOCKET st = socket(fams[f], SOCK_STREAM, IPPROTO_TCP);
            SOCKET su = socket(fams[f], SOCK_DGRAM, IPPROTO_UDP);
            int tsnd = 0, trcv = 0, usnd = 0, urcv = 0, l = sizeof(int);
            CHECK(getsockopt(st, SOL_SOCKET, SO_SNDBUF, (char *)&tsnd, &l) == 0, "getsockopt tsnd failed");
            l = sizeof(int);
            CHECK(getsockopt(st, SOL_SOCKET, SO_RCVBUF, (char *)&trcv, &l) == 0, "getsockopt trcv failed");
            l = sizeof(int);
            CHECK(getsockopt(su, SOL_SOCKET, SO_SNDBUF, (char *)&usnd, &l) == 0, "getsockopt usnd failed");
            l = sizeof(int);
            CHECK(getsockopt(su, SOL_SOCKET, SO_RCVBUF, (char *)&urcv, &l) == 0, "getsockopt urcv failed");
            CHECK(tsnd == 131072 && trcv == 131072 && usnd == 131072 && urcv == 131072,
                  "S120-OPEN-22 (af=%d): tsnd=%d trcv=%d usnd=%d urcv=%d want all 131072",
                  fams[f], tsnd, trcv, usnd, urcv);
            int custom = 8192;
            CHECK(setsockopt(st, SOL_SOCKET, SO_RCVBUF, (char *)&custom, sizeof custom) == 0, "setsockopt SO_RCVBUF failed");
            trcv = 0; l = sizeof(int);
            CHECK(getsockopt(st, SOL_SOCKET, SO_RCVBUF, (char *)&trcv, &l) == 0 && trcv == 8192,
                  "setsockopt SO_RCVBUF readback=%d want 8192", trcv);
            closesocket(st);
            closesocket(su);
        }
    }

    /* --- S120-OPEN-26: GetHostNameW clears WSAGetLastError to 0 on success --- */
    {
        typedef int (WSAAPI *pfn_GetHostNameW)(PWSTR, int);
        HMODULE hws = GetModuleHandleA("ws2_32.dll");
        pfn_GetHostNameW pGetHostNameW = hws ? (pfn_GetHostNameW)(void *)GetProcAddress(hws, "GetHostNameW") : NULL;
        CHECK(pGetHostNameW != NULL, "GetProcAddress(GetHostNameW) failed");
        if (pGetHostNameW) {
            WCHAR host[256] = {0};
            WSASetLastError((int)SEED);
            int rc = pGetHostNameW(host, 256);
            int err = WSAGetLastError();
            CHECK(rc == 0 && err == 0 && host[0] != 0, "S120-OPEN-26: GetHostNameW rc=%d err=%d want 0/0", rc, err);
        }
    }

    /* --- S120-OPEN-27: WSAEventSelect & WSAAsyncSelect clear WSAGetLastError to 0 on success --- */
    {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in b;
        memset(&b, 0, sizeof b);
        b.sin_family = AF_INET;
        b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(s, (struct sockaddr *)&b, sizeof b) == 0, "udp bind failed");

        WSAEVENT ev = WSACreateEvent();
        WSASetLastError((int)SEED);
        int rc = WSAEventSelect(s, ev, FD_READ);
        int err = WSAGetLastError();
        CHECK(rc == 0 && err == 0, "S120-OPEN-27: WSAEventSelect set rc=%d err=%d want 0/0", rc, err);

        WSASetLastError((int)SEED);
        rc = WSAEventSelect(s, NULL, 0);
        err = WSAGetLastError();
        CHECK(rc == 0 && err == 0, "S120-OPEN-27: WSAEventSelect cancel rc=%d err=%d want 0/0", rc, err);
        WSACloseEvent(ev);
        closesocket(s);

        /* Fresh blocking socket with WSAEventSelect(s, NULL, 0): clears LastError AND switches to non-blocking */
        SOCKET sf = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(bind(sf, (struct sockaddr *)&b, sizeof b) == 0, "fresh udp bind failed");
        WSASetLastError((int)SEED);
        rc = WSAEventSelect(sf, NULL, 0);
        err = WSAGetLastError();
        char ch = 0;
        int rr = recv(sf, &ch, 1, 0);
        int re = WSAGetLastError();
        CHECK(rc == 0 && err == 0 && rr == SOCKET_ERROR && re == WSAEWOULDBLOCK,
              "S120-OPEN-27: WSAEventSelect(0) fresh rc=%d err=%d rr=%d re=%d want 0/0/-1/10035", rc, err, rr, re);
        closesocket(sf);

        /* WSAAsyncSelect set & cancel clear LastError */
        HWND hw = CreateWindowA("STATIC", "", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowA(STATIC) failed");
        if (hw) {
            SOCKET sa = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            CHECK(bind(sa, (struct sockaddr *)&b, sizeof b) == 0, "async udp bind failed");
            WSASetLastError((int)SEED);
            rc = WSAAsyncSelect(sa, hw, WM_USER + 1, FD_READ);
            err = WSAGetLastError();
            CHECK(rc == 0 && err == 0, "S120-OPEN-27: WSAAsyncSelect set rc=%d err=%d want 0/0", rc, err);

            WSASetLastError((int)SEED);
            rc = WSAAsyncSelect(sa, hw, 0, 0);
            err = WSAGetLastError();
            CHECK(rc == 0 && err == 0, "S120-OPEN-27: WSAAsyncSelect cancel rc=%d err=%d want 0/0", rc, err);
            closesocket(sa);
            DestroyWindow(hw);
        }
    }

    WSACleanup();
}

/* =========================================================================
 * 8. p4_db_459:356: winsqlite3 sqlite3_mprintf INT_MIN width -> "hi"
 * ========================================================================= */
static void test_winsqlite3_int_min_width(void)
{
    HMODULE hdb = LoadLibraryA("winsqlite3.dll");
    CHECK(hdb != NULL, "LoadLibraryA(winsqlite3.dll) failed (%lu)", (unsigned long)GetLastError());
    if (!hdb) return;

    typedef char *(__cdecl *pfn_mprintf)(const char *, ...);
    typedef void (WINAPI *pfn_free)(void *);
    pfn_mprintf p_mprintf = (pfn_mprintf)(void *)GetProcAddress(hdb, "sqlite3_mprintf");
    pfn_free p_free = (pfn_free)(void *)GetProcAddress(hdb, "sqlite3_free");
    CHECK(p_mprintf != NULL && p_free != NULL, "GetProcAddress sqlite3_mprintf/free failed");
    if (p_mprintf && p_free) {
        char *neg_w = p_mprintf("%*s", (-2147483647 - 1), "hi");
        CHECK(neg_w != NULL && strcmp(neg_w, "hi") == 0,
              "p4_db_459:356: mprintf(\"%%*s\", INT_MIN, \"hi\") got '%s' want 'hi'", neg_w ? neg_w : "(null)");
        if (neg_w) p_free(neg_w);

        char *neg_d = p_mprintf("%*d", (-2147483647 - 1), 42);
        CHECK(neg_d != NULL && strcmp(neg_d, "42") == 0,
              "mprintf(\"%%*d\", INT_MIN, 42) got '%s' want '42'", neg_d ? neg_d : "(null)");
        if (neg_d) p_free(neg_d);

        char *left_w = p_mprintf("%*s", -5, "hi");
        CHECK(left_w != NULL && strcmp(left_w, "hi   ") == 0,
              "mprintf(\"%%*s\", -5, \"hi\") got '%s' want 'hi   '", left_w ? left_w : "(null)");
        if (left_w) p_free(left_w);
    }
    FreeLibrary(hdb);
}

int main(void)
{
    (void)g_tls_anchor;
    /* Run Schannel BEFORE WSAStartup so we also verify Schannel doesn't implicitly start Winsock */
    test_s120_open_28_schannel();
    test_s120_open_11_fls();
    test_s120_open_23_pseudo_handles();
    test_s120_winsock();
    test_winsqlite3_int_min_width();

    if (g_fail) {
        printf("TEST_S120_WSA_SYNC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S120_WSA_SYNC_1440 OK\n");
    return 0;
}
