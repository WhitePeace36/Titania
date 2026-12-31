/* Regression tests for PerfHunt 1 network thread-pool/reactor siblings (Wave 1440):
 *  - SIB-PH1-ALC-05 (src/ws2_32_dns.cpp): bounded native DNS worker pool + pooled Win32
 *    GetAddrInfoExW completion workers (WSAAsyncGet*ByName burst/cancel/error, GetAddrInfoExW
 *    event + callback + nested callback + timeout + GetAddrInfoExCancel + Win32 thread reuse).
 *  - SIB-PH1-ALC-06 (src/iphlpapi.cpp): single-thread epoll ICMP ping reactor for async
 *    IcmpSendEcho2 / Icmp6SendEcho2 (128 concurrent event + APC pings, timeout=0, IcmpCloseHandle
 *    with in-flight async ping).
 *  - SIB-PH1-ALC-09 (src/orpc.cpp): pooled ORPC server dispatcher workers across 24 sequential
 *    short-lived cross-process connections (verifying thread reuse) + 6 concurrent connections.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0602
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    ULONG_PTR Status;
    ULONG_PTR Information;
} TEST_IOSB;

typedef int (WSAAPI *pfn_GetAddrInfoExCancel)(LPHANDLE);
typedef int (WSAAPI *pfn_GetAddrInfoExOverlappedResult)(LPOVERLAPPED);
static pfn_GetAddrInfoExCancel p_GetAddrInfoExCancel;
static pfn_GetAddrInfoExOverlappedResult p_GetAddrInfoExOverlappedResult;

static int g_fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL line %d: %s (%s)\n", __LINE__, msg, #c); g_fails++; } } while (0)

/* ------------------------------------------------------------------ 1. SIB-PH1-ALC-05: ws2_32_dns */

#define WM_DNS_DONE (WM_APP + 77)

typedef struct {
    int count;
    int expected;
    HANDLE handles[96];
    LPARAM lparams[96];
    int seen[96];
} WsaMsgState;

static WsaMsgState *g_wsa_state;

static LRESULT CALLBACK dns_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DNS_DONE && g_wsa_state) {
        HANDLE h = (HANDLE)wp;
        for (int i = 0; i < g_wsa_state->expected; i++) {
            if (g_wsa_state->handles[i] == h && !g_wsa_state->seen[i]) {
                g_wsa_state->seen[i] = 1;
                g_wsa_state->lparams[i] = lp;
                g_wsa_state->count++;
                break;
            }
        }
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_wsa_async_get(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = dns_wnd_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "TitaniaDnsPoolTest1440";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowA(wc.lpszClassName, "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "HWND_MESSAGE created for WSAAsyncGet*");
    if (!hwnd) return;

    enum { N_HOST = 48, N_SERV = 12, N_PROTO = 12, N_TOTAL = N_HOST + N_SERV + N_PROTO };
    static char bufs[N_TOTAL][MAXGETHOSTSTRUCT];
    WsaMsgState st;
    memset(&st, 0, sizeof st);
    st.expected = N_TOTAL;
    g_wsa_state = &st;

    for (int i = 0; i < N_HOST; i++) {
        st.handles[i] = WSAAsyncGetHostByName(hwnd, WM_DNS_DONE, "localhost", bufs[i], MAXGETHOSTSTRUCT);
        CHECK(st.handles[i] != NULL, "WSAAsyncGetHostByName queued");
    }
    for (int i = 0; i < N_SERV; i++) {
        st.handles[N_HOST + i] = WSAAsyncGetServByName(hwnd, WM_DNS_DONE, "http", "tcp", bufs[N_HOST + i], MAXGETHOSTSTRUCT);
        CHECK(st.handles[N_HOST + i] != NULL, "WSAAsyncGetServByName queued");
    }
    for (int i = 0; i < N_PROTO; i++) {
        st.handles[N_HOST + N_SERV + i] = WSAAsyncGetProtoByName(hwnd, WM_DNS_DONE, "tcp", bufs[N_HOST + N_SERV + i], MAXGETHOSTSTRUCT);
        CHECK(st.handles[N_HOST + N_SERV + i] != NULL, "WSAAsyncGetProtoByName queued");
    }

    DWORD t0 = GetTickCount();
    MSG m;
    while (st.count < N_TOTAL && (GetTickCount() - t0) < 10000) {
        if (PeekMessageA(&m, hwnd, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageA(&m);
        } else {
            MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_POSTMESSAGE);
        }
    }
    CHECK(st.count == N_TOTAL, "all 72 WSAAsyncGet* completions arrived");
    for (int i = 0; i < N_HOST; i++) {
        int err = WSAGETASYNCERROR(st.lparams[i]);
        int len = WSAGETASYNCBUFLEN(st.lparams[i]);
        CHECK(st.seen[i] && err == 0 && len > 0, "WSAAsyncGetHostByName succeeded");
        if (err == 0) {
            struct hostent *he = (struct hostent *)bufs[i];
            CHECK(he->h_addr_list && he->h_addr_list[0], "hostent has address");
        }
    }
    for (int i = 0; i < N_SERV; i++) {
        int err = WSAGETASYNCERROR(st.lparams[N_HOST + i]);
        CHECK(st.seen[N_HOST + i] && err == 0, "WSAAsyncGetServByName succeeded");
    }
    for (int i = 0; i < N_PROTO; i++) {
        int err = WSAGETASYNCERROR(st.lparams[N_HOST + N_SERV + i]);
        CHECK(st.seen[N_HOST + N_SERV + i] && err == 0, "WSAAsyncGetProtoByName succeeded");
    }

    /* Tiny buffer -> WSAENOBUFS */
    memset(&st, 0, sizeof st);
    st.expected = 1;
    char tiny[4];
    st.handles[0] = WSAAsyncGetHostByName(hwnd, WM_DNS_DONE, "localhost", tiny, sizeof tiny);
    CHECK(st.handles[0] != NULL, "WSAAsyncGetHostByName tiny buf queued");
    t0 = GetTickCount();
    while (st.count < 1 && (GetTickCount() - t0) < 5000) {
        if (PeekMessageA(&m, hwnd, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
        else MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_POSTMESSAGE);
    }
    CHECK(st.count == 1 && WSAGETASYNCERROR(st.lparams[0]) == WSAENOBUFS, "tiny buf yields WSAENOBUFS");

    /* Cancel on already-completed handle -> WSAEALREADY */
    int cr = WSACancelAsyncRequest(st.handles[0]);
    CHECK(cr == SOCKET_ERROR && WSAGetLastError() == WSAEALREADY, "cancel completed -> WSAEALREADY");

    g_wsa_state = NULL;
    DestroyWindow(hwnd);
}

typedef struct {
    OVERLAPPED ov;
    PADDRINFOEXW res;
    volatile LONG done;
    DWORD err;
    DWORD tid;
    HANDLE ev_done;
    int do_nested;
} GaiCbCtx;

static void WINAPI gai_test_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)bytes;
    GaiCbCtx *c = (GaiCbCtx *)ov;
    c->err = err;
    c->tid = GetCurrentThreadId();
    if (c->do_nested) {
        OVERLAPPED nov;
        memset(&nov, 0, sizeof nov);
        HANDLE nev = CreateEventA(NULL, TRUE, FALSE, NULL);
        nov.hEvent = nev;
        PADDRINFOEXW nres = NULL;
        int nr = GetAddrInfoExW(L"localhost", L"80", NS_DNS, NULL, NULL, &nres, NULL, &nov, NULL, NULL);
        if (nr == WSA_IO_PENDING) {
            WaitForSingleObject(nev, 5000);
            nr = p_GetAddrInfoExOverlappedResult(&nov);
        }
        if (nr != 0 || !nres) c->err = 0xBAD00001u;
        if (nres) FreeAddrInfoExW(nres);
        CloseHandle(nev);
    }
    InterlockedExchange(&c->done, 1);
    if (c->ev_done) SetEvent(c->ev_done);
}

static int count_distinct_dwords(const DWORD *a, int n)
{
    int uniq = 0;
    for (int i = 0; i < n; i++) {
        int seen = 0;
        for (int j = 0; j < i; j++) if (a[j] == a[i]) { seen = 1; break; }
        if (!seen) uniq++;
    }
    return uniq;
}

static volatile LONG g_nest_arrived;
static HANDLE g_nest_all_in;
static volatile LONG g_nest_ok;

static void WINAPI gai_barrier_nested_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)bytes;
    GaiCbCtx *c = (GaiCbCtx *)ov;
    c->err = err;
    c->tid = GetCurrentThreadId();
    if (InterlockedIncrement(&g_nest_arrived) == 6) SetEvent(g_nest_all_in);
    if (WaitForSingleObject(g_nest_all_in, 8000) == WAIT_OBJECT_0) {
        OVERLAPPED nov;
        memset(&nov, 0, sizeof nov);
        HANDLE nev = CreateEventA(NULL, TRUE, FALSE, NULL);
        nov.hEvent = nev;
        PADDRINFOEXW nres = NULL;
        int nr = GetAddrInfoExW(L"localhost", L"80", NS_DNS, NULL, NULL, &nres, NULL, &nov, NULL, NULL);
        if (nr == WSA_IO_PENDING) {
            WaitForSingleObject(nev, 5000);
            nr = p_GetAddrInfoExOverlappedResult(&nov);
        }
        if (nr == 0 && nres) InterlockedIncrement(&g_nest_ok);
        else c->err = 0xBAD00002u;
        if (nres) FreeAddrInfoExW(nres);
        CloseHandle(nev);
    } else {
        c->err = 0xBAD00003u;
    }
    InterlockedExchange(&c->done, 1);
    if (c->ev_done) SetEvent(c->ev_done);
}

static HANDLE g_exit_cb_fired;
static void WINAPI gai_exit_thread_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)err; (void)bytes; (void)ov;
    SetEvent(g_exit_cb_fired);
    ExitThread(0);
}

static void test_getaddrinfoex_pool(void)
{
    /* 1. Burst of 48 event-based async GetAddrInfoExW lookups */
    enum { N_EV = 48 };
    OVERLAPPED ovs[N_EV];
    HANDLE evs[N_EV];
    PADDRINFOEXW res[N_EV];
    memset(ovs, 0, sizeof ovs);
    memset(res, 0, sizeof res);
    for (int i = 0; i < N_EV; i++) {
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        ovs[i].hEvent = evs[i];
        int r = GetAddrInfoExW(L"localhost", L"80", NS_DNS, NULL, NULL, &res[i], NULL, &ovs[i], NULL, NULL);
        CHECK(r == WSA_IO_PENDING || r == 0, "GetAddrInfoExW event queued");
    }
    DWORD wr = WaitForMultipleObjects(N_EV, evs, TRUE, 10000);
    CHECK(wr == WAIT_OBJECT_0, "all 48 event GetAddrInfoExW completed");
    for (int i = 0; i < N_EV; i++) {
        int er = p_GetAddrInfoExOverlappedResult(&ovs[i]);
        CHECK(er == 0 && res[i] != NULL, "event GetAddrInfoExW result valid");
        if (res[i]) FreeAddrInfoExW(res[i]);
        CloseHandle(evs[i]);
    }

    /* 2. Burst of 32 callback-based async GetAddrInfoExW lookups: verify Win32 worker pool reuse */
    enum { N_CB = 32 };
    GaiCbCtx cbs[N_CB];
    HANDLE cb_evs[N_CB];
    memset(cbs, 0, sizeof cbs);
    for (int i = 0; i < N_CB; i++) {
        cb_evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        cbs[i].ev_done = cb_evs[i];
        cbs[i].do_nested = (i == 0 || i == 15) ? 1 : 0;
        int r = GetAddrInfoExW(L"localhost", L"443", NS_DNS, NULL, NULL, &cbs[i].res, NULL, &cbs[i].ov, gai_test_cb, NULL);
        CHECK(r == WSA_IO_PENDING, "GetAddrInfoExW callback queued");
    }
    wr = WaitForMultipleObjects(N_CB, cb_evs, TRUE, 10000);
    CHECK(wr == WAIT_OBJECT_0, "all 32 callback GetAddrInfoExW completed");
    DWORD tids[N_CB];
    for (int i = 0; i < N_CB; i++) {
        CHECK(cbs[i].done == 1 && cbs[i].err == 0 && cbs[i].res != NULL, "callback GetAddrInfoExW succeeded");
        tids[i] = cbs[i].tid;
        if (cbs[i].res) FreeAddrInfoExW(cbs[i].res);
        CloseHandle(cb_evs[i]);
    }
    int uniq_tids = count_distinct_dwords(tids, N_CB);
    CHECK(uniq_tids >= 1 && uniq_tids <= 4, "GetAddrInfoExW Win32 callback worker pool bounded <= 4");

    /* 3. Timeout & Cancel with slow.titania.invalid (when TITANIA_TEST_HOOKS=1) */
    char hook[8] = { 0 };
    if (GetEnvironmentVariableA("TITANIA_TEST_HOOKS", hook, sizeof hook) > 0 && hook[0] == '1') {
        OVERLAPPED tov;
        memset(&tov, 0, sizeof tov);
        HANDLE tev = CreateEventA(NULL, TRUE, FALSE, NULL);
        tov.hEvent = tev;
        PADDRINFOEXW tres = NULL;
        struct timeval tv = { 0, 80000 }; /* 80 ms */
        DWORD t0 = GetTickCount();
        int r = GetAddrInfoExW(L"slow.titania.invalid", NULL, NS_DNS, NULL, NULL, &tres, &tv, &tov, NULL, NULL);
        CHECK(r == WSA_IO_PENDING, "slow timeout GetAddrInfoExW pending");
        wr = WaitForSingleObject(tev, 2000);
        DWORD elapsed = GetTickCount() - t0;
        CHECK(wr == WAIT_OBJECT_0 && elapsed < 1500, "slow GetAddrInfoExW timed out promptly");
        CHECK(p_GetAddrInfoExOverlappedResult(&tov) == WSAETIMEDOUT && tres == NULL, "slow GetAddrInfoExW -> WSAETIMEDOUT");
        CloseHandle(tev);

        OVERLAPPED cov;
        memset(&cov, 0, sizeof cov);
        HANDLE cev = CreateEventA(NULL, TRUE, FALSE, NULL);
        cov.hEvent = cev;
        PADDRINFOEXW cres = NULL;
        HANDLE ch = NULL;
        r = GetAddrInfoExW(L"slow.titania.invalid", NULL, NS_DNS, NULL, NULL, &cres, NULL, &cov, NULL, &ch);
        CHECK(r == WSA_IO_PENDING && ch != NULL, "slow cancel GetAddrInfoExW pending");
        int cr = p_GetAddrInfoExCancel(&ch);
        CHECK(cr == 0, "GetAddrInfoExCancel returned 0");
        CHECK(p_GetAddrInfoExOverlappedResult(&cov) == WSA_E_CANCELLED && cres == NULL, "cancelled -> WSA_E_CANCELLED");
        CHECK(WaitForSingleObject(cev, 1000) == WAIT_OBJECT_0, "cancelled event signaled");
        CHECK(p_GetAddrInfoExCancel(&ch) == WSA_INVALID_HANDLE, "second cancel -> WSA_INVALID_HANDLE");
        CloseHandle(cev);
    }

    /* 4. Regression pin (Item 11a): 6 concurrent GetAddrInfoExW callbacks (> idle cap 4) all at barrier
     *    doing nested GetAddrInfoExW + wait must not deadlock */
    {
        enum { N_NEST = 6 };
        GaiCbCtx ncbs[N_NEST];
        HANDLE nevs[N_NEST];
        memset(ncbs, 0, sizeof ncbs);
        g_nest_arrived = 0;
        g_nest_ok = 0;
        g_nest_all_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < N_NEST; i++) {
            nevs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            ncbs[i].ev_done = nevs[i];
            int r = GetAddrInfoExW(L"localhost", L"443", NS_DNS, NULL, NULL, &ncbs[i].res, NULL, &ncbs[i].ov, gai_barrier_nested_cb, NULL);
            CHECK(r == WSA_IO_PENDING, "6-way nested GetAddrInfoExW queued");
        }
        wr = WaitForMultipleObjects(N_NEST, nevs, TRUE, 10000);
        CHECK(wr == WAIT_OBJECT_0 && g_nest_arrived == N_NEST && g_nest_ok == N_NEST,
              "6 concurrent GetAddrInfoExW callbacks with nested lookups completed without deadlock");
        for (int i = 0; i < N_NEST; i++) {
            CHECK(ncbs[i].done == 1 && ncbs[i].err == 0 && ncbs[i].res != NULL, "nested callback result valid");
            if (ncbs[i].res) FreeAddrInfoExW(ncbs[i].res);
            CloseHandle(nevs[i]);
        }
        CloseHandle(g_nest_all_in);
        g_nest_all_in = NULL;
    }

    /* 5. Regression pin (Item 11b): ExitThread inside a GetAddrInfoExW callback while another lookup is pending */
    {
        g_exit_cb_fired = CreateEventA(NULL, TRUE, FALSE, NULL);
        OVERLAPPED eov, pov;
        memset(&eov, 0, sizeof eov);
        memset(&pov, 0, sizeof pov);
        HANDLE pev = CreateEventA(NULL, TRUE, FALSE, NULL);
        pov.hEvent = pev;
        PADDRINFOEXW eres = NULL, pres = NULL;
        struct timeval ptv = { 0, 150000 }; /* 150 ms */
        const WCHAR *pname = (hook[0] == '1') ? L"slow.titania.invalid" : L"localhost";
        int pr = GetAddrInfoExW(pname, NULL, NS_DNS, NULL, NULL, &pres, &ptv, &pov, NULL, NULL);
        CHECK(pr == WSA_IO_PENDING || pr == 0, "pending lookup queued alongside ExitThread callback");
        int er = GetAddrInfoExW(L"localhost", L"80", NS_DNS, NULL, NULL, &eres, NULL, &eov, gai_exit_thread_cb, NULL);
        CHECK(er == WSA_IO_PENDING, "ExitThread callback lookup queued");
        CHECK(WaitForSingleObject(g_exit_cb_fired, 5000) == WAIT_OBJECT_0, "ExitThread callback ran");
        CHECK(WaitForSingleObject(pev, 5000) == WAIT_OBJECT_0, "pending lookup still completes after callback ExitThread");
        int pres_code = p_GetAddrInfoExOverlappedResult(&pov);
        CHECK(hook[0] == '1' ? (pres_code == WSAETIMEDOUT) : (pres_code == 0), "pending lookup result valid after ExitThread");
        if (eres) FreeAddrInfoExW(eres);
        if (pres) FreeAddrInfoExW(pres);
        CloseHandle(pev);
        CloseHandle(g_exit_cb_fired);
        g_exit_cb_fired = NULL;
    }
}

/* ------------------------------------------------------------------ 2. SIB-PH1-ALC-06: iphlpapi ICMP */

static volatile LONG g_icmp_apcs;
static volatile LONG g_icmp_apc_ok;
static int g_icmp_permitted;

static void WINAPI icmp_apc_cb(PVOID ctx, void *iosb_v, ULONG reserved)
{
    (void)reserved;
    TEST_IOSB *iosb = (TEST_IOSB *)iosb_v;
    void *reply_buf = ctx;
    InterlockedIncrement(&g_icmp_apcs);
    if (iosb && iosb->Status == 0) {
        DWORD cnt = IcmpParseReplies(reply_buf, 128);
        if (g_icmp_permitted ? (cnt == 1) : (cnt == 0))
            InterlockedIncrement(&g_icmp_apc_ok);
    }
}

static void test_icmp_reactor(void)
{
    HANDLE ih = IcmpCreateFile();
    CHECK(ih != INVALID_HANDLE_VALUE, "IcmpCreateFile succeeded");
    if (ih == INVALID_HANDLE_VALUE) return;

    const char payload[] = "titania-icmp-1440";
    DWORD dst = htonl(INADDR_LOOPBACK);
    unsigned char probe_buf[128];
    DWORD pn = IcmpSendEcho(ih, dst, (void *)payload, (WORD)sizeof payload, NULL, probe_buf, sizeof probe_buf, 500);
    DWORD perr = GetLastError();
    g_icmp_permitted = (pn == 1) ? 1 : 0;
    CHECK(pn == 1 || perr == ERROR_ACCESS_DENIED, "sync IcmpSendEcho loopback ok or EACCES in restricted sandbox");

    /* Burst: 64 concurrent event-based + 64 concurrent APC-based async IcmpSendEcho2 (128 total) */
    enum { N_EV = 64, N_APC = 64 };
    HANDLE evs[N_EV];
    static unsigned char ev_bufs[N_EV][128];
    static unsigned char apc_bufs[N_APC][128];
    g_icmp_apcs = 0;
    g_icmp_apc_ok = 0;

    for (int i = 0; i < N_EV; i++) {
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD to = (i % 8 == 0) ? 0 : 1000;
        DWORD r = IcmpSendEcho2(ih, evs[i], NULL, NULL, dst, (void *)payload, (WORD)sizeof payload, NULL, ev_bufs[i], sizeof ev_bufs[i], to);
        CHECK(r == 0 && GetLastError() == ERROR_IO_PENDING, "IcmpSendEcho2 event pending");
    }
    for (int i = 0; i < N_APC; i++) {
        DWORD to = (i % 8 == 0) ? 0 : 1000;
        DWORD r = IcmpSendEcho2(ih, NULL, (FARPROC)(void *)icmp_apc_cb, apc_bufs[i], dst, (void *)payload, (WORD)sizeof payload, NULL, apc_bufs[i], sizeof apc_bufs[i], to);
        CHECK(r == 0 && GetLastError() == ERROR_IO_PENDING, "IcmpSendEcho2 APC pending");
    }

    DWORD wr = WaitForMultipleObjects(N_EV, evs, TRUE, 10000);
    CHECK(wr == WAIT_OBJECT_0, "all 64 async event IcmpSendEcho2 completed");
    int ev_ok = 0;
    for (int i = 0; i < N_EV; i++) {
        DWORD cnt = IcmpParseReplies(ev_bufs[i], sizeof ev_bufs[i]);
        if (g_icmp_permitted) {
            ICMP_ECHO_REPLY *rep = (ICMP_ECHO_REPLY *)ev_bufs[i];
            if (cnt == 1 && rep->Status == IP_SUCCESS && rep->DataSize == sizeof payload &&
                memcmp(rep->Data, payload, sizeof payload) == 0)
                ev_ok++;
        } else if (cnt == 0 && GetLastError() == ERROR_ACCESS_DENIED) {
            ev_ok++;
        }
        CloseHandle(evs[i]);
    }
    CHECK(ev_ok == N_EV, "all 64 event ICMP replies valid");

    DWORD t0 = GetTickCount();
    while (g_icmp_apcs < N_APC && (GetTickCount() - t0) < 10000)
        SleepEx(50, TRUE);
    CHECK(g_icmp_apcs == N_APC && g_icmp_apc_ok == N_APC, "all 64 APC ICMP replies valid");

    /* Close handle immediately while an async ping is in flight (Win11: close succeeds and ping completes) */
    HANDLE ih2 = IcmpCreateFile();
    HANDLE ev_close = CreateEventA(NULL, TRUE, FALSE, NULL);
    unsigned char close_buf[128];
    DWORD r = IcmpSendEcho2(ih2, ev_close, NULL, NULL, dst, (void *)payload, (WORD)sizeof payload, NULL, close_buf, sizeof close_buf, 1000);
    CHECK(r == 0 && GetLastError() == ERROR_IO_PENDING, "in-flight IcmpSendEcho2 before close pending");
    CHECK(IcmpCloseHandle(ih2), "IcmpCloseHandle returns immediately");
    CHECK(WaitForSingleObject(ev_close, 5000) == WAIT_OBJECT_0, "in-flight IcmpSendEcho2 completes after close");
    CloseHandle(ev_close);

    /* IPv6 async Icmp6SendEcho2 to ::1 */
    HANDLE ih6 = Icmp6CreateFile();
    CHECK(ih6 != INVALID_HANDLE_VALUE, "Icmp6CreateFile succeeded");
    if (ih6 != INVALID_HANDLE_VALUE) {
        struct sockaddr_in6 src6, dst6;
        memset(&src6, 0, sizeof src6);
        memset(&dst6, 0, sizeof dst6);
        src6.sin6_family = AF_INET6;
        dst6.sin6_family = AF_INET6;
        dst6.sin6_addr.s6_addr[15] = 1;
        HANDLE ev6 = CreateEventA(NULL, TRUE, FALSE, NULL);
        unsigned char buf6[128];
        DWORD r6 = Icmp6SendEcho2(ih6, ev6, NULL, NULL, &src6, &dst6, (void *)payload, (WORD)sizeof payload, NULL, buf6, sizeof buf6, 1000);
        CHECK(r6 == 0 && GetLastError() == ERROR_IO_PENDING, "Icmp6SendEcho2 pending");
        CHECK(WaitForSingleObject(ev6, 5000) == WAIT_OBJECT_0, "Icmp6SendEcho2 completed");
        CloseHandle(ev6);
        IcmpCloseHandle(ih6);
    }

    IcmpCloseHandle(ih);
}

/* ------------------------------------------------------------------ 3. SIB-PH1-ALC-09: ORPC pool */

typedef struct {
    IStream iface;
    volatile LONG refs;
    volatile LONG calls;
    DWORD seq_tids[64];
    volatile LONG seq_count;
    HANDLE ev_conn2;
    volatile LONG conn1_woke;
    HRESULT sta_after_mta_hr;
} OrpcPingStream;

static HRESULT WINAPI ops_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        *out = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ops_addref(IStream *s) { return InterlockedIncrement(&((OrpcPingStream *)s)->refs); }
static ULONG WINAPI ops_release(IStream *s) { return InterlockedDecrement(&((OrpcPingStream *)s)->refs); }
static HRESULT WINAPI ops_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    OrpcPingStream *o = (OrpcPingStream *)s;
    if (cb == 8) {
        /* Item 11c: Connection 1 blocks until Connection 2 calls Write() to signal ev_conn2. */
        DWORD w = WaitForSingleObject(o->ev_conn2, 5000);
        if (w == WAIT_OBJECT_0) InterlockedExchange(&o->conn1_woke, 1);
        memset(pv, 0, 8);
        if (pcbRead) *pcbRead = 8;
        return (w == WAIT_OBJECT_0) ? S_OK : E_FAIL;
    }
    DWORD tid = GetCurrentThreadId();
    LONG idx = InterlockedIncrement(&o->calls) - 1;
    if (idx >= 0 && idx < 24) {
        o->seq_tids[idx] = tid;
        InterlockedIncrement(&o->seq_count);
    }
    if (cb >= sizeof tid) {
        memcpy(pv, &tid, sizeof tid);
        if (pcbRead) *pcbRead = sizeof tid;
    } else if (pcbRead) {
        *pcbRead = 0;
    }
    return S_OK;
}
static HRESULT WINAPI ops_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    OrpcPingStream *o = (OrpcPingStream *)s;
    (void)pv;
    SetEvent(o->ev_conn2);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI ops_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ops_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ops_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ops_commit(IStream *s, DWORD f)
{
    OrpcPingStream *o = (OrpcPingStream *)s;
    if (f == 1) {
        /* Item 11d: intentionally leak CoInitializeEx(COINIT_MULTITHREADED) without CoUninitialize(). */
        return CoInitializeEx(NULL, COINIT_MULTITHREADED);
    }
    if (f == 2) {
        /* Item 11d: fresh connection after polluted worker retired must get S_OK for COINIT_APARTMENTTHREADED. */
        HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        o->sta_after_mta_hr = hr;
        if (SUCCEEDED(hr)) CoUninitialize();
        return hr;
    }
    return S_OK;
}
static HRESULT WINAPI ops_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ops_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ops_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ops_stat(IStream *s, STATSTG *p, DWORD f) { (void)s; (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ops_clone(IStream *s, IStream **p) { (void)s; (void)p; return E_NOTIMPL; }

static IStreamVtbl g_ops_vtbl = {
    ops_qi, ops_addref, ops_release, ops_read, ops_write, ops_seek,
    ops_setsize, ops_copyto, ops_commit, ops_revert, ops_lock, ops_unlock, ops_stat, ops_clone
};

typedef struct {
    const BYTE *blob;
    DWORD blob_len;
    int calls;
    int mode; /* 0 = normal Read(4), 1 = wait-Read(8), 2 = signal-Write(2), 3 = Commit(1), 4 = Commit(2) */
    HANDLE go_ev;
    volatile LONG *ready_cnt;
    int ok;
} OrpcClientThrArg;

static DWORD WINAPI orpc_client_thread(void *p)
{
    OrpcClientThrArg *a = (OrpcClientThrArg *)p;
    a->ok = 0;
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 1;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, a->blob_len);
    if (!hg) { CoUninitialize(); return 2; }
    void *ptr = GlobalLock(hg);
    memcpy(ptr, a->blob, a->blob_len);
    GlobalUnlock(hg);
    IStream *mstm = NULL;
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &mstm))) { GlobalFree(hg); CoUninitialize(); return 3; }
    IStream *proxy = NULL;
    HRESULT hr = CoUnmarshalInterface(mstm, &IID_IStream, (void **)&proxy);
    IStream_Release(mstm);
    if (FAILED(hr) || !proxy) { CoUninitialize(); return 4; }
    if (a->ready_cnt) InterlockedIncrement(a->ready_cnt);
    if (a->go_ev) WaitForSingleObject(a->go_ev, 10000);
    int good = 1;
    if (a->mode == 1) {
        BYTE b8[8];
        ULONG got = 0;
        hr = IStream_Read(proxy, b8, sizeof b8, &got);
        if (FAILED(hr) || got != 8) good = 0;
    } else if (a->mode == 2) {
        ULONG wr = 0;
        hr = IStream_Write(proxy, "go", 2, &wr);
        if (FAILED(hr) || wr != 2) good = 0;
    } else if (a->mode == 3) {
        hr = IStream_Commit(proxy, 1);
        if (FAILED(hr)) good = 0;
    } else if (a->mode == 4) {
        hr = IStream_Commit(proxy, 2);
        if (hr != S_OK) good = 0;
    } else {
        for (int i = 0; i < a->calls; i++) {
            DWORD stid = 0;
            ULONG got = 0;
            hr = IStream_Read(proxy, &stid, sizeof stid, &got);
            if (FAILED(hr) || got != sizeof stid || stid == 0) { good = 0; break; }
        }
    }
    IStream_Release(proxy);
    CoUninitialize();
    a->ok = good;
    return good ? 0 : 5;
}

static int run_orpc_client(const char *blob_path)
{
    HANDLE hf = CreateFileA(blob_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 10;
    DWORD sz = GetFileSize(hf, NULL);
    if (sz == INVALID_FILE_SIZE || sz == 0 || sz > 65536) { CloseHandle(hf); return 11; }
    BYTE *blob = (BYTE *)malloc(sz);
    DWORD rd = 0;
    if (!blob || !ReadFile(hf, blob, sz, &rd, NULL) || rd != sz) { free(blob); CloseHandle(hf); return 12; }
    CloseHandle(hf);

    /* Phase 1: 24 sequential short-lived threads -> 24 separate accepted ORPC connections */
    for (int i = 0; i < 24; i++) {
        OrpcClientThrArg a = { blob, sz, 1, 0, NULL, NULL, 0 };
        HANDLE th = CreateThread(NULL, 0, orpc_client_thread, &a, 0, NULL);
        if (!th) { free(blob); return 20; }
        if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0 || !a.ok) { CloseHandle(th); free(blob); return 21; }
        CloseHandle(th);
    }

    /* Phase 2 (Item 11c): After 1 idle worker is parked, launch 2 concurrent connections where
     * conn 1 blocks on server waiting for conn 2 (must not serialize behind 1 idle worker). */
    Sleep(40);
    {
        HANDLE go_pair = CreateEventA(NULL, TRUE, FALSE, NULL);
        volatile LONG rdy = 0;
        OrpcClientThrArg a1 = { blob, sz, 1, 1, go_pair, &rdy, 0 };
        OrpcClientThrArg a2 = { blob, sz, 1, 2, go_pair, &rdy, 0 };
        HANDLE pair[2];
        pair[0] = CreateThread(NULL, 0, orpc_client_thread, &a1, 0, NULL);
        pair[1] = CreateThread(NULL, 0, orpc_client_thread, &a2, 0, NULL);
        if (!pair[0] || !pair[1]) { CloseHandle(go_pair); free(blob); return 25; }
        DWORD t0 = GetTickCount();
        while (rdy < 2 && (GetTickCount() - t0) < 5000) Sleep(5);
        SetEvent(go_pair);
        DWORD pw = WaitForMultipleObjects(2, pair, TRUE, 8000);
        CloseHandle(pair[0]); CloseHandle(pair[1]); CloseHandle(go_pair);
        if (pw != WAIT_OBJECT_0 || !a1.ok || !a2.ok) { free(blob); return 26; }
    }

    /* Phase 3 (Item 11d): Server method leaks CoInitializeEx(COINIT_MULTITHREADED); next connection
     * calling CoInitializeEx(COINIT_APARTMENTTHREADED) must get S_OK (polluted worker retired). */
    {
        OrpcClientThrArg leak_a = { blob, sz, 1, 3, NULL, NULL, 0 };
        HANDLE th1 = CreateThread(NULL, 0, orpc_client_thread, &leak_a, 0, NULL);
        if (!th1) { free(blob); return 27; }
        if (WaitForSingleObject(th1, 10000) != WAIT_OBJECT_0 || !leak_a.ok) { CloseHandle(th1); free(blob); return 28; }
        CloseHandle(th1);
        Sleep(40);
        OrpcClientThrArg sta_a = { blob, sz, 1, 4, NULL, NULL, 0 };
        HANDLE th2 = CreateThread(NULL, 0, orpc_client_thread, &sta_a, 0, NULL);
        if (!th2) { free(blob); return 29; }
        if (WaitForSingleObject(th2, 10000) != WAIT_OBJECT_0 || !sta_a.ok) { CloseHandle(th2); free(blob); return 33; }
        CloseHandle(th2);
    }

    /* Phase 4: 6 concurrent client threads making 3 calls each simultaneously */
    enum { N_CONC = 6 };
    HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    volatile LONG ready = 0;
    OrpcClientThrArg args[N_CONC];
    HANDLE ths[N_CONC];
    for (int i = 0; i < N_CONC; i++) {
        args[i].blob = blob; args[i].blob_len = sz; args[i].calls = 3; args[i].mode = 0;
        args[i].go_ev = go_ev; args[i].ready_cnt = &ready; args[i].ok = 0;
        ths[i] = CreateThread(NULL, 0, orpc_client_thread, &args[i], 0, NULL);
        if (!ths[i]) { CloseHandle(go_ev); free(blob); return 30; }
    }
    DWORD t0 = GetTickCount();
    while (ready < N_CONC && (GetTickCount() - t0) < 5000) Sleep(5);
    SetEvent(go_ev);
    if (WaitForMultipleObjects(N_CONC, ths, TRUE, 10000) != WAIT_OBJECT_0) {
        CloseHandle(go_ev); free(blob); return 31;
    }
    int all_ok = 1;
    for (int i = 0; i < N_CONC; i++) {
        if (!args[i].ok) all_ok = 0;
        CloseHandle(ths[i]);
    }
    CloseHandle(go_ev);
    free(blob);
    return all_ok ? 0 : 32;
}

static void test_orpc_dispatcher_pool(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx MTA succeeded");
    if (FAILED(hr)) return;

    OrpcPingStream srv;
    memset(&srv, 0, sizeof srv);
    srv.iface.lpVtbl = &g_ops_vtbl;
    srv.refs = 1;
    srv.ev_conn2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    srv.sta_after_mta_hr = E_FAIL;

    IStream *mstm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &mstm);
    CHECK(SUCCEEDED(hr), "CreateStreamOnHGlobal for ORPC marshal");
    hr = CoMarshalInterface(mstm, &IID_IStream, (IUnknown *)&srv.iface, MSHCTX_LOCAL, NULL, MSHLFLAGS_TABLESTRONG);
    CHECK(SUCCEEDED(hr), "CoMarshalInterface TABLESTRONG");
    if (SUCCEEDED(hr)) {
        HGLOBAL hg = NULL;
        GetHGlobalFromStream(mstm, &hg);
        SIZE_T sz = GlobalSize(hg);
        void *ptr = GlobalLock(hg);
        char tmpdir[MAX_PATH], blob_path[MAX_PATH + 64];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(blob_path, sizeof blob_path, "%sorpc_pool_1440_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(blob_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, ptr, (DWORD)sz, &wr, NULL) && wr == (DWORD)sz, "wrote ORPC marshal blob");
        GlobalUnlock(hg);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        char exe[MAX_PATH], cmd[MAX_PATH * 2 + 64];
        GetModuleFileNameA(NULL, exe, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" --orpc-client \"%s\"", exe, blob_path);
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawned ORPC client child");
        if (ok) {
            DWORD w = WaitForSingleObject(pi.hProcess, 15000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "ORPC client child passed");
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        LARGE_INTEGER zero = { 0 };
        IStream_Seek(mstm, zero, STREAM_SEEK_SET, NULL);
        CoReleaseMarshalData(mstm);
        DeleteFileA(blob_path);

        CHECK(srv.calls == 24 + 6 * 3, "server received all 42 cross-process ORPC calls");
        CHECK(srv.seq_count == 24, "server recorded all 24 sequential connection TIDs");
        int uniq = count_distinct_dwords(srv.seq_tids, 24);
        CHECK(uniq >= 1 && uniq <= 8, "ORPC sequential connections reused pooled dispatcher workers (<= 8 distinct TIDs)");
        CHECK(srv.conn1_woke == 1, "ORPC conn 1 unblocked by concurrent conn 2 after idle worker parked");
        CHECK(srv.sta_after_mta_hr == S_OK, "ORPC MTA-polluted worker retired before next STA CoInitializeEx");
    }
    CloseHandle(srv.ev_conn2);
    if (mstm) IStream_Release(mstm);
    CoUninitialize();
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--orpc-client") == 0)
        return run_orpc_client(argv[2]);

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE hws = GetModuleHandleA("ws2_32.dll");
    p_GetAddrInfoExCancel = (pfn_GetAddrInfoExCancel)(void *)GetProcAddress(hws, "GetAddrInfoExCancel");
    p_GetAddrInfoExOverlappedResult = (pfn_GetAddrInfoExOverlappedResult)(void *)GetProcAddress(hws, "GetAddrInfoExOverlappedResult");
    CHECK(p_GetAddrInfoExCancel && p_GetAddrInfoExOverlappedResult, "resolved GetAddrInfoExCancel & OverlappedResult");
    test_wsa_async_get();
    test_getaddrinfoex_pool();
    test_icmp_reactor();
    test_orpc_dispatcher_pool();
    WSACleanup();

    if (g_fails) {
        printf("TEST_SIB_PH1_ALC_NET_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_PH1_ALC_NET_1440 OK\n");
    return 0;
}
