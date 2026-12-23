/* Wave 1392: Hunt-3E algorithmic scaling + Hunt-3C P1-11 pipe eventfd + Hunt-3A/3F additions */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "test_hooks.h"

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. SEH dynamic function tables (x64 only) ---- */
#ifdef _WIN64
typedef BOOLEAN (WINAPI *pRtlAddFunctionTable)(PRUNTIME_FUNCTION, DWORD, DWORD64);
typedef BOOLEAN (WINAPI *pRtlDeleteFunctionTable)(PRUNTIME_FUNCTION);
typedef BOOLEAN (WINAPI *pRtlInstallFunctionTableCallback)(DWORD64, DWORD64, DWORD, PGET_RUNTIME_FUNCTION_CALLBACK, PVOID, PCWSTR);
typedef DWORD (WINAPI *pRtlAddGrowableFunctionTable)(PVOID *, PRUNTIME_FUNCTION, DWORD, DWORD, ULONG_PTR, ULONG_PTR);
typedef VOID (WINAPI *pRtlGrowFunctionTable)(PVOID, DWORD);
typedef VOID (WINAPI *pRtlDeleteGrowableFunctionTable)(PVOID);
typedef PRUNTIME_FUNCTION (WINAPI *pRtlLookupFunctionEntry)(DWORD64, PDWORD64, PUNWIND_HISTORY_TABLE);
typedef PRUNTIME_FUNCTION (WINAPI *pRtlLookupFunctionTable)(DWORD64, PDWORD64, PULONG);

static RUNTIME_FUNCTION g_cb_rf = { 0x100, 0x200, 0x300 };
static int g_cb_hits = 0;
static PRUNTIME_FUNCTION WINAPI test_ft_cb(DWORD64 pc, PVOID ctx)
{
    (void)pc;
    if (ctx == (PVOID)(ULONG_PTR)0xCAFEBABEULL) g_cb_hits++;
    return &g_cb_rf;
}

static void test_seh_scaling(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlAddFunctionTable fnAdd = (pRtlAddFunctionTable)GetProcAddress(nt, "RtlAddFunctionTable");
    pRtlDeleteFunctionTable fnDel = (pRtlDeleteFunctionTable)GetProcAddress(nt, "RtlDeleteFunctionTable");
    pRtlInstallFunctionTableCallback fnCb = (pRtlInstallFunctionTableCallback)GetProcAddress(nt, "RtlInstallFunctionTableCallback");
    pRtlAddGrowableFunctionTable fnAddG = (pRtlAddGrowableFunctionTable)GetProcAddress(nt, "RtlAddGrowableFunctionTable");
    pRtlGrowFunctionTable fnGrow = (pRtlGrowFunctionTable)GetProcAddress(nt, "RtlGrowFunctionTable");
    pRtlDeleteGrowableFunctionTable fnDelG = (pRtlDeleteGrowableFunctionTable)GetProcAddress(nt, "RtlDeleteGrowableFunctionTable");
    pRtlLookupFunctionEntry fnLook = (pRtlLookupFunctionEntry)GetProcAddress(nt, "RtlLookupFunctionEntry");
    pRtlLookupFunctionTable fnLookTab = (pRtlLookupFunctionTable)GetProcAddress(nt, "RtlLookupFunctionTable");
    CHECK(fnAdd && fnDel && fnCb && fnAddG && fnGrow && fnDelG && fnLook, "ntdll SEH exports resolved");
    if (!fnAdd || !fnDel || !fnCb || !fnAddG || !fnGrow || !fnDelG || !fnLook) return;

    enum { N_STATIC = 1500, N_GROW = 300 };
    RUNTIME_FUNCTION *rfs = (RUNTIME_FUNCTION *)calloc(N_STATIC, sizeof(RUNTIME_FUNCTION));
    RUNTIME_FUNCTION (*grfs)[4] = (RUNTIME_FUNCTION (*)[4])calloc(N_GROW, sizeof(*grfs));
    PVOID *ghandles = (PVOID *)calloc(N_GROW, sizeof(PVOID));
    CHECK(rfs && grfs && ghandles, "seh alloc");

    DWORD64 base0 = 0x0000400000000000ULL;
    ULONGLONG t0 = GetTickCount64();
    /* Register N_STATIC disjoint tables in scrambled order */
    for (int i = 0; i < N_STATIC; i++) {
        int idx = (i * 37) % N_STATIC;
        rfs[idx].BeginAddress = 0x10;
        rfs[idx].EndAddress = 0x80;
        rfs[idx].UnwindData = 0x100;
        BOOLEAN ok = fnAdd(&rfs[idx], 1, base0 + (DWORD64)idx * 0x1000ULL);
        if (!ok) { CHECK(0, "RtlAddFunctionTable failed at %d", idx); break; }
    }
    /* Register N_GROW growable tables, initially count=1, then grow to count=2 */
    DWORD64 gbase0 = 0x0000410000000000ULL;
    for (int i = 0; i < N_GROW; i++) {
        grfs[i][0].BeginAddress = 0x10; grfs[i][0].EndAddress = 0x40; grfs[i][0].UnwindData = 0x100;
        grfs[i][1].BeginAddress = 0x50; grfs[i][1].EndAddress = 0x90; grfs[i][1].UnwindData = 0x100;
        DWORD st = fnAddG(&ghandles[i], grfs[i], 1, 4, (ULONG_PTR)(gbase0 + (DWORD64)i * 0x1000ULL),
                          (ULONG_PTR)(gbase0 + (DWORD64)i * 0x1000ULL + 0x200ULL));
        if (st != 0) { CHECK(0, "RtlAddGrowableFunctionTable failed at %d: %lu", i, (unsigned long)st); break; }
    }
    for (int i = 0; i < N_GROW; i++) fnGrow(ghandles[i], 2);

    /* Overlapping outer + inner + same-start LIFO override + callback */
    DWORD64 ov_base = 0x0000420000000000ULL;
    RUNTIME_FUNCTION outer_rf = { 0x0000, 0x4000, 0x100 };
    RUNTIME_FUNCTION inner_rf = { 0x1000, 0x1200, 0x200 };
    RUNTIME_FUNCTION inner_rf2 = { 0x1000, 0x1200, 0x240 };
    CHECK(fnAdd(&outer_rf, 1, ov_base), "add outer overlap");
    CHECK(fnAdd(&inner_rf, 1, ov_base), "add inner overlap");
    CHECK(fnAdd(&inner_rf2, 1, ov_base), "add inner override");
    DWORD64 cb_base = 0x0000430000000000ULL;
    DWORD64 cb_id = cb_base | 3ULL;
    CHECK(fnCb(cb_id, cb_base, 0x1000, test_ft_cb, (PVOID)(ULONG_PTR)0xCAFEBABEULL, NULL), "install cb");

    /* Verify lookups across static, growable, gaps, overlaps, callback */
    int ok_static = 1, ok_grow = 1, ok_gap = 1;
    for (int i = 0; i < N_STATIC; i++) {
        DWORD64 b = 0;
        PRUNTIME_FUNCTION f = fnLook(base0 + (DWORD64)i * 0x1000ULL + 0x20, &b, NULL);
        if (f != &rfs[i] || b != base0 + (DWORD64)i * 0x1000ULL) { ok_static = 0; break; }
        DWORD64 gb = 0;
        if (fnLook(base0 + (DWORD64)i * 0x1000ULL + 0x500, &gb, NULL) != NULL) { ok_gap = 0; break; }
    }
    CHECK(ok_static, "1500 static dyn tables exact binary-search lookup");
    CHECK(ok_gap, "1500 inter-table gap misses");

    for (int i = 0; i < N_GROW; i++) {
        DWORD64 b = 0;
        PRUNTIME_FUNCTION f = fnLook(gbase0 + (DWORD64)i * 0x1000ULL + 0x60, &b, NULL);
        if (f != &grfs[i][1] || b != gbase0 + (DWORD64)i * 0x1000ULL) { ok_grow = 0; break; }
    }
    CHECK(ok_grow, "300 growable tables grown-entry lookup");

    DWORD64 ob = 0;
    PRUNTIME_FUNCTION of = fnLook(ov_base + 0x1100, &ob, NULL);
    CHECK(of == &inner_rf2 && ob == ov_base, "overlapping same-start LIFO override wins");
    of = fnLook(ov_base + 0x3000, &ob, NULL);
    CHECK(of == &outer_rf && ob == ov_base, "overlapping outer span still found via prefix_max_end");
    if (fnLookTab) {
        ULONG tlen = 0;
        PRUNTIME_FUNCTION tf = fnLookTab(base0 + 750ULL * 0x1000ULL + 0x20, &ob, &tlen);
        CHECK(tf == &rfs[750] && ob == base0 + 750ULL * 0x1000ULL && tlen == sizeof(RUNTIME_FUNCTION),
              "RtlLookupFunctionTable hit");
    }

    g_cb_hits = 0;
    PRUNTIME_FUNCTION cf = fnLook(cb_base + 0x150, &ob, NULL);
    CHECK(cf == &g_cb_rf && ob == cb_base && g_cb_hits == 1, "callback table invoked");

    /* Delete half, verify immediate invisibility + compaction, then delete rest */
    CHECK(fnDel(&inner_rf2), "delete inner override");
    of = fnLook(ov_base + 0x1100, &ob, NULL);
    CHECK(of == &inner_rf, "deleted override falls back to prior inner");
    CHECK(fnDel(&inner_rf) && fnDel(&outer_rf) && fnDel((PRUNTIME_FUNCTION)cb_id), "delete overlap & cb");
    CHECK(fnLook(cb_base + 0x150, &ob, NULL) == NULL, "deleted callback no longer matches");

    int ok_del = 1;
    for (int i = 0; i < N_STATIC; i += 2) {
        if (!fnDel(&rfs[i])) { ok_del = 0; break; }
    }
    for (int i = 0; i < N_STATIC; i++) {
        DWORD64 b = 0;
        PRUNTIME_FUNCTION f = fnLook(base0 + (DWORD64)i * 0x1000ULL + 0x20, &b, NULL);
        if ((i % 2 == 0 && f != NULL) || (i % 2 == 1 && f != &rfs[i])) { ok_del = 0; break; }
    }
    CHECK(ok_del, "half-delete + compaction visibility exact");

    for (int i = 1; i < N_STATIC; i += 2) fnDel(&rfs[i]);
    for (int i = 0; i < N_GROW; i++) fnDelG(ghandles[i]);
    CHECK(fnLook(base0 + 0x20, &ob, NULL) == NULL && fnLook(gbase0 + 0x60, &ob, NULL) == NULL,
          "full delete empties dyn_cur cleanly");
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(dt < 5000, "SEH 1800 add+lookup+delete completed quickly (%llums)", (unsigned long long)dt);

    free(ghandles); free(grfs); free(rfs);
}
#endif

/* ---- 2. Winsock scaling + excl_binds + thread exit + wait_finishing ---- */
static DWORD WINAPI idle_thread_proc(LPVOID arg) { (void)arg; return 0; }

struct sock_exit_ctx {
    SOCKET s;
    WSAOVERLAPPED ov;
    char buf[64];
    DWORD flags;
    HANDLE started;
};
static DWORD WINAPI sock_ov_exit_thread(LPVOID arg)
{
    struct sock_exit_ctx *ctx = (struct sock_exit_ctx *)arg;
    WSABUF wb = { sizeof(ctx->buf), ctx->buf };
    DWORD recvd = 0;
    ctx->flags = 0;
    int rc = WSARecv(ctx->s, &wb, 1, &recvd, &ctx->flags, &ctx->ov, NULL);
    (void)rc;
    SetEvent(ctx->started);
    Sleep(10);
    return 0; /* exits with pending overlapped WSARecv */
}

struct bind_close_race_ctx {
    volatile SOCKET s;
    struct sockaddr_in sa;
    HANDLE go_ev;
    HANDLE done_ev;
    volatile int stop;
};
static DWORD WINAPI bind_close_closer_thread(LPVOID arg)
{
    struct bind_close_race_ctx *c = (struct bind_close_race_ctx *)arg;
    while (WaitForSingleObject(c->go_ev, 5000) == WAIT_OBJECT_0 && !c->stop) {
        SOCKET s = c->s;
        if (s != INVALID_SOCKET) closesocket(s);
        SetEvent(c->done_ev);
    }
    return 0;
}

static void test_ws2_scaling(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    enum { N_SOCK = 160 };
    SOCKET socks[N_SOCK];
    int created = 1;
    for (int i = 0; i < N_SOCK; i++) {
        socks[i] = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (socks[i] == INVALID_SOCKET) { created = 0; break; }
        if (i < 64) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            if (bind(socks[i], (struct sockaddr *)&sa, sizeof sa) != 0) created = 0;
        }
    }
    CHECK(created, "160 sockets (64 bound + 96 unbound) created");

    /* Verify SO_EXCLUSIVEADDRUSE & SO_REUSEADDR conflict rules + standby promotion */
    SOCKET l1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET l2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET l3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    setsockopt(l1, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    setsockopt(l2, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    setsockopt(l3, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
    struct sockaddr_in lsa;
    memset(&lsa, 0, sizeof lsa);
    lsa.sin_family = AF_INET;
    lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lsa.sin_port = 0;
    CHECK(bind(l1, (struct sockaddr *)&lsa, sizeof lsa) == 0, "l1 bind");
    int slen = sizeof(lsa);
    getsockname(l1, (struct sockaddr *)&lsa, &slen);
    CHECK(listen(l1, 8) == 0, "l1 listen");
    CHECK(bind(l2, (struct sockaddr *)&lsa, sizeof lsa) == 0, "l2 SO_REUSEADDR bind same port");
    CHECK(listen(l2, 8) == 0, "l2 standby listen");
    CHECK(bind(l3, (struct sockaddr *)&lsa, sizeof lsa) == SOCKET_ERROR, "l3 SO_EXCLUSIVEADDRUSE rejected");
    closesocket(l3);
    closesocket(l1); /* promotes l2 */
    SOCKET cl = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(cl, (struct sockaddr *)&lsa, sizeof lsa) == 0, "connect hits promoted standby l2");
    SOCKET ac = accept(l2, NULL, NULL);
    CHECK(ac != INVALID_SOCKET, "promoted l2 accepts");

    /* Spawn 32 idle threads while 160 sockets are live (tests O(1) tt_sock_cancel_thread skip) */
    int idle_ok = 1;
    for (int i = 0; i < 32; i++) {
        HANDLE th = CreateThread(NULL, 0, idle_thread_proc, NULL, 0, NULL);
        if (!th || WaitForSingleObject(th, 5000) != WAIT_OBJECT_0) idle_ok = 0;
        if (th) CloseHandle(th);
    }
    CHECK(idle_ok, "32 idle thread exits with 160 live sockets");

    /* Thread exiting with pending overlapped WSARecv must cancel its op */
    struct sock_exit_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.s = cl;
    ctx.ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.started = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE eth = CreateThread(NULL, 0, sock_ov_exit_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.started, 5000);
    CHECK(WaitForSingleObject(eth, 5000) == WAIT_OBJECT_0, "sock ov exit thread joined");
    CloseHandle(eth);
    DWORD xfer = 0, fl = 0;
    BOOL ok = WSAGetOverlappedResult(cl, &ctx.ov, &xfer, FALSE, &fl);
    DWORD werr = WSAGetLastError();
    CHECK(!ok && werr == WSA_OPERATION_ABORTED, "exiting thread WSARecv cancelled (err=%lu)", (unsigned long)werr);
    CloseHandle(ctx.ov.hEvent);
    CloseHandle(ctx.started);

    closesocket(ac);
    closesocket(cl);
    closesocket(l2);
    for (int i = 0; i < N_SOCK; i++) closesocket(socks[i]);

    /* Concurrent bind() + closesocket() Dekker race on in_excl_binds: must never leak a closed entry */
    {
        SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in rsa;
        memset(&rsa, 0, sizeof rsa);
        rsa.sin_family = AF_INET;
        rsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        rsa.sin_port = 0;
        int rlen = sizeof rsa;
        CHECK(bind(probe, (struct sockaddr *)&rsa, sizeof rsa) == 0 &&
              getsockname(probe, (struct sockaddr *)&rsa, &rlen) == 0, "pick race port");
        closesocket(probe);

        struct bind_close_race_ctx rc;
        memset(&rc, 0, sizeof rc);
        rc.sa = rsa;
        rc.s = INVALID_SOCKET;
        rc.go_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        rc.done_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        HANDLE cth = CreateThread(NULL, 0, bind_close_closer_thread, &rc, 0, NULL);
        int race_ok = 1;
        for (int it = 0; it < 120; it++) {
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) { race_ok = 0; break; }
            rc.s = s;
            SetEvent(rc.go_ev);
            (void)bind(s, (struct sockaddr *)&rsa, sizeof rsa);
            WaitForSingleObject(rc.done_ev, 5000);
            /* If excl_binds leaked a stale entry for s, fresh exclusive bind on rsa fails with WSAEADDRINUSE */
            SOCKET check = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (check == INVALID_SOCKET || bind(check, (struct sockaddr *)&rsa, sizeof rsa) != 0) {
                if (check != INVALID_SOCKET) closesocket(check);
                race_ok = 0;
                break;
            }
            closesocket(check);
        }
        rc.stop = 1;
        rc.s = INVALID_SOCKET;
        SetEvent(rc.go_ev);
        WaitForSingleObject(cth, 5000);
        CloseHandle(cth);
        CloseHandle(rc.go_ev);
        CloseHandle(rc.done_ev);
        CHECK(race_ok, "120x concurrent bind()+closesocket() never leaked excl_binds entry");
    }

    WSACleanup();
}

/* ---- 3. Pipe scaling + persistent eventfd pool + multi-reader + thread exit ---- */
struct pipe_mr_ctx {
    HANDLE h;
    int got_msgs;
    int sum;
};
static DWORD WINAPI pipe_reader_thread(LPVOID arg)
{
    struct pipe_mr_ctx *ctx = (struct pipe_mr_ctx *)arg;
    for (;;) {
        DWORD v = 0, rd = 0;
        if (!ReadFile(ctx->h, &v, sizeof v, &rd, NULL) || rd != sizeof v) break;
        if (v == 0xFFFFFFFFu) break;
        ctx->got_msgs++;
        ctx->sum += (int)v;
    }
    return 0;
}

struct pipe_ov_exit_ctx {
    HANDLE h;
    OVERLAPPED ov;
    char buf[32];
    HANDLE started;
};
static DWORD WINAPI pipe_ov_exit_thread(LPVOID arg)
{
    struct pipe_ov_exit_ctx *ctx = (struct pipe_ov_exit_ctx *)arg;
    DWORD rd = 0;
    ReadFile(ctx->h, ctx->buf, sizeof ctx->buf, &rd, &ctx->ov);
    SetEvent(ctx->started);
    Sleep(10);
    return 0;
}

static DWORD WINAPI pipe_writer_ping_thread(LPVOID arg)
{
    HANDLE h = (HANDLE)arg;
    for (DWORD i = 1; i <= 500; i++) {
        DWORD w = 0;
        if (!WriteFile(h, &i, sizeof i, &w, NULL) || w != sizeof i) return 1;
    }
    return 0;
}

static void test_pipe_scaling(void)
{
    char pname[128];
    DWORD pid = GetCurrentProcessId();

    /* 3a. Persistent eventfd reuse: 500 blocking reads on in-process named pipe */
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\w1392_ping_%lu", (unsigned long)pid);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  4, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "create ping pipe");
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "connect ping pipe");
    HANDLE wth = CreateThread(NULL, 0, pipe_writer_ping_thread, cli, 0, NULL);
    int ping_ok = 1;
    for (DWORD i = 1; i <= 500; i++) {
        DWORD v = 0, rd = 0;
        if (!ReadFile(srv, &v, sizeof v, &rd, NULL) || rd != sizeof v || v != i) { ping_ok = 0; break; }
    }
    WaitForSingleObject(wth, 5000);
    CloseHandle(wth);
    CHECK(ping_ok, "500 blocking pipe reads with persistent eventfd pool");

    /* 3b. Concurrent multi-reader blocking wakeups on same pipe_dir_q (no lost wakeup!) */
    struct pipe_mr_ctx r1 = { srv, 0, 0 }, r2 = { srv, 0, 0 };
    HANDLE t1 = CreateThread(NULL, 0, pipe_reader_thread, &r1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, pipe_reader_thread, &r2, 0, NULL);
    Sleep(20);
    int expected_sum = 0;
    for (DWORD i = 1; i <= 200; i++) {
        DWORD w = 0;
        WriteFile(cli, &i, sizeof i, &w, NULL);
        expected_sum += (int)i;
    }
    DWORD sentinel = 0xFFFFFFFFu, w = 0;
    WriteFile(cli, &sentinel, sizeof sentinel, &w, NULL);
    WriteFile(cli, &sentinel, sizeof sentinel, &w, NULL);
    CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0 && WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0,
          "2 concurrent blocking pipe readers exited cleanly");
    CHECK(r1.got_msgs + r2.got_msgs == 200 && r1.sum + r2.sum == expected_sum,
          "2 concurrent readers received all 200 messages (got=%d sum=%d)", r1.got_msgs + r2.got_msgs, r1.sum + r2.sum);
    CloseHandle(t1); CloseHandle(t2);
    CloseHandle(cli); CloseHandle(srv);

    /* 3c. Many live pipes + g_pend_rd_objs indexed lookup + idle/active thread exit */
    enum { N_PIPES = 48 };
    HANDLE ps[N_PIPES], pc[N_PIPES];
    int p_ok = 1;
    for (int i = 0; i < N_PIPES; i++) {
        snprintf(pname, sizeof pname, "\\\\.\\pipe\\w1392_m_%lu_%d", (unsigned long)pid, i);
        ps[i] = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        pc[i] = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (ps[i] == INVALID_HANDLE_VALUE || pc[i] == INVALID_HANDLE_VALUE) p_ok = 0;
    }
    CHECK(p_ok, "48 overlapped pipe pairs created");

    /* Idle thread exit with 48 live pipe pairs */
    for (int i = 0; i < 16; i++) {
        HANDLE th = CreateThread(NULL, 0, idle_thread_proc, NULL, 0, NULL);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* Active overlapped read on pipe 0 cancelled on thread exit */
    struct pipe_ov_exit_ctx pctx;
    memset(&pctx, 0, sizeof pctx);
    pctx.h = ps[0];
    pctx.ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    pctx.started = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE pth = CreateThread(NULL, 0, pipe_ov_exit_thread, &pctx, 0, NULL);
    WaitForSingleObject(pctx.started, 5000);
    CHECK(WaitForSingleObject(pth, 5000) == WAIT_OBJECT_0, "pipe ov exit thread joined");
    CloseHandle(pth);
    DWORD xfer = 0;
    BOOL rok = GetOverlappedResult(ps[0], &pctx.ov, &xfer, FALSE);
    DWORD perr = GetLastError();
    CHECK(!rok && perr == ERROR_OPERATION_ABORTED, "exiting thread pipe ReadFile cancelled (err=%lu)", (unsigned long)perr);
    CloseHandle(pctx.ov.hEvent);
    CloseHandle(pctx.started);

    for (int i = 0; i < N_PIPES; i++) { CloseHandle(pc[i]); CloseHandle(ps[i]); }
}

/* ---- 4. Share & file_map (dev, ino) indexing ---- */
static void test_share_and_file_map(void)
{
    WCHAR tmpdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    WCHAR sub[MAX_PATH];
    swprintf(sub, MAX_PATH, L"%sw1392_sfm_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub, NULL);

    enum { N_FILES = 128 };
    HANDLE fh[N_FILES], mh[N_FILES];
    WCHAR paths[N_FILES][MAX_PATH];
    int ok = 1;
    for (int i = 0; i < N_FILES; i++) {
        swprintf(paths[i], MAX_PATH, L"%s\\f_%d.bin", sub, i);
        fh[i] = CreateFileW(paths[i], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh[i] == INVALID_HANDLE_VALUE) { ok = 0; break; }
        DWORD w = 0, val = (DWORD)i;
        WriteFile(fh[i], &val, sizeof val, &w, NULL);
        mh[i] = CreateFileMappingW(fh[i], NULL, PAGE_READWRITE, 0, 4096, NULL);
        if (!mh[i]) { ok = 0; break; }
    }
    CHECK(ok, "128 files + PAGE_READWRITE mappings created");

    /* Close file handle on #64 while keeping mapping open: Win11 still blocks open lacking FILE_SHARE_WRITE */
    CloseHandle(fh[64]); fh[64] = INVALID_HANDLE_VALUE;
    HANDLE hfail = CreateFileW(paths[64], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hfail == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
          "active RW section blocks open without FILE_SHARE_WRITE (err=%lu)", (unsigned long)GetLastError());
    HANDLE hok = CreateFileW(paths[64], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hok != INVALID_HANDLE_VALUE, "active RW section allows open with FILE_SHARE_WRITE");
    if (hok != INVALID_HANDLE_VALUE) CloseHandle(hok);

    /* Close mapping #64 -> now open without FILE_SHARE_WRITE succeeds */
    CloseHandle(mh[64]); mh[64] = NULL;
    hok = CreateFileW(paths[64], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hok != INVALID_HANDLE_VALUE, "after mapping close, open without FILE_SHARE_WRITE succeeds");
    if (hok != INVALID_HANDLE_VALUE) CloseHandle(hok);

    /* Delete-pending check */
    HANDLE hdel = CreateFileW(paths[64], GENERIC_READ | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hdel != INVALID_HANDLE_VALUE, "open DELETE_ON_CLOSE");
    CloseHandle(hdel);
    CHECK(GetFileAttributesW(paths[64]) == INVALID_FILE_ATTRIBUTES, "DELETE_ON_CLOSE removed file");

    for (int i = 0; i < N_FILES; i++) {
        if (mh[i]) CloseHandle(mh[i]);
        if (fh[i] != INVALID_HANDLE_VALUE) CloseHandle(fh[i]);
        DeleteFileW(paths[i]);
    }
    RemoveDirectoryW(sub);
}

/* ---- 5. Dirwatch deque + incremental queued_bytes ---- */
/* Recorded on Windows 10.0.26100 x64 and x86 (sweep119):
 *   q1440.dwburst.wave_1392.first_128.later_128.round0-2  added=1 of 60 requests=3 log=36/0:1r;0/0:0r;waits;
 *   q1440.dwburst.wave_1392.first_4096.later_128.round0-2 added=1 of 60 requests=3 log=36/0:1r;0/0:0r;waits;
 *   q1440.dwburst.first_4096.later_4096                   added=60 of 60 requests=2 log=36/0:1r;2124/0:59r;
 * (what is kept between requests has the size of the first one, and a later request gets all of it or 0 bytes) */
static void test_dirwatch_scaling(DWORD first, DWORD later, int want_added, const char *want)
{
    WCHAR tmpdir[MAX_PATH], sub[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(sub, MAX_PATH, L"%sw1392_dw_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub, NULL);

    HANDLE dh = CreateFileW(sub, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(dh != INVALID_HANDLE_VALUE, "open dirwatch dir");

    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    static DWORD buf[1024];
    char log[256] = "";
    CHECK(ReadDirectoryChangesW(dh, buf, first, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL),
          "arm initial ReadDirectoryChangesW");

    /* Burst 60 files */
    WCHAR fp[MAX_PATH];
    for (int i = 0; i < 60; i++) {
        swprintf(fp, MAX_PATH, L"%s\\item_%03d.txt", sub, i);
        HANDLE f = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }

    int got_added = 0;
    for (int round = 0; round < 80 && got_added < 60; round++) {
        if (round > 0) {
            ResetEvent(ov.hEvent);
            if (!ReadDirectoryChangesW(dh, buf, later, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL)) break;
        }
        size_t u = strlen(log);
        if (WaitForSingleObject(ov.hEvent, 1500) != WAIT_OBJECT_0) { snprintf(log + u, sizeof log - u, "waits;"); break; }
        DWORD bytes = 0, off = 0;
        int records = 0;
        BOOL ok = GetOverlappedResult(dh, &ov, &bytes, FALSE);
        if (!ok || bytes == 0) { snprintf(log + u, sizeof log - u, "%lu/%lu:0r;", bytes, ok ? 0 : GetLastError()); continue; }
        for (;;) {
            FILE_NOTIFY_INFORMATION *fni = (FILE_NOTIFY_INFORMATION *)((BYTE *)buf + off);
            records++;
            if (fni->Action == FILE_ACTION_ADDED) got_added++;
            if (!fni->NextEntryOffset) break;
            off += fni->NextEntryOffset;
        }
        snprintf(log + u, sizeof log - u, "%lu/0:%dr;", bytes, records);
    }
    CHECK(got_added == want_added && !strcmp(log, want), "dirwatch: 60 files, first %lu, later %lu bytes: got %d, %s", first, later, got_added, log);

    CloseHandle(ov.hEvent);
    CloseHandle(dh);
    for (int i = 0; i < 60; i++) {
        swprintf(fp, MAX_PATH, L"%s\\item_%03d.txt", sub, i);
        DeleteFileW(fp);
    }
    RemoveDirectoryW(sub);
}

/* ---- 6. DbgHelp sorted mods + lazy syms_by_name ---- */
static void test_dbghelp_scaling(void)
{
    HANDLE proc = (HANDLE)(ULONG_PTR)0x1392BEEFULL;
    CHECK(SymInitialize(proc, NULL, FALSE), "SymInitialize");
    enum { N_MOD = 64 };
    DWORD64 bases[N_MOD];
    /* Load modules in scrambled order */
    for (int i = 0; i < N_MOD; i++) {
        int idx = (i * 19) % N_MOD;
        bases[idx] = 0x20000000ULL + (DWORD64)idx * 0x100000ULL;
        char mname[32];
        snprintf(mname, sizeof mname, "vmod_%d.dll", idx);
        DWORD64 r = SymLoadModuleEx(proc, NULL, mname, mname, bases[idx], 0x80000, NULL, SLMFLAG_VIRTUAL);
        if (r != bases[idx]) { CHECK(0, "SymLoadModuleEx failed at %d", idx); break; }
    }
    for (int i = 0; i < N_MOD; i++) {
        for (int j = 0; j < 8; j++) {
            char sname[64];
            snprintf(sname, sizeof sname, "sym_%d_%d", i, j);
            SymAddSymbol(proc, bases[i], sname, bases[i] + 0x1000 + (DWORD64)j * 0x100, 0x80, 0);
        }
    }

    int mod_ok = 1, name_ok = 1;
    for (int i = 0; i < N_MOD; i++) {
        if (SymGetModuleBase64(proc, bases[i] + 0x1234) != bases[i]) { mod_ok = 0; break; }
    }
    CHECK(mod_ok, "64 scrambled virtual modules binary-search SymGetModuleBase64");

    char sibuf[sizeof(SYMBOL_INFO) + 128];
    PSYMBOL_INFO si = (PSYMBOL_INFO)sibuf;
    for (int round = 0; round < 4; round++) {
        for (int i = 0; i < N_MOD; i++) {
            char spec[96];
            snprintf(spec, sizeof spec, "vmod_%d!sym_%d_5", i, i);
            memset(sibuf, 0, sizeof sibuf);
            si->SizeOfStruct = sizeof(SYMBOL_INFO);
            si->MaxNameLen = 120;
            if (!SymFromName(proc, spec, si) || si->Address != bases[i] + 0x1500) { name_ok = 0; break; }
        }
    }
    CHECK(name_ok, "SymFromName lazy per-module map exact across repeated lookups");

    /* Verify SymAddSymbol & SymDeleteSymbol invalidate lazy name map */
    CHECK(SymAddSymbol(proc, bases[0], "added_late", bases[0] + 0x7000, 0x40, 0), "SymAddSymbol late");
    memset(sibuf, 0, sizeof sibuf);
    si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 120;
    CHECK(SymFromName(proc, "vmod_0!added_late", si) && si->Address == bases[0] + 0x7000, "SymFromName sees added_late");
    CHECK(SymDeleteSymbol(proc, bases[0], "added_late", 0, 0), "SymDeleteSymbol added_late");
    memset(sibuf, 0, sizeof sibuf);
    si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 120;
    CHECK(!SymFromName(proc, "vmod_0!added_late", si), "SymFromName invalidated after SymDeleteSymbol");

    for (int i = 0; i < N_MOD; i++) SymUnloadModule64(proc, bases[i]);
    SymCleanup(proc);
}

/* ---- 7. Profile INI index + LRU eviction ---- */
static void test_profile_scaling(void)
{
    WCHAR tmpdir[MAX_PATH], ini[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(ini, MAX_PATH, L"%sw1392_big_%lu.ini", tmpdir, (unsigned long)GetCurrentProcessId());

    /* Create a 100-section x 20-key INI with comments, duplicate section, duplicate key, and no-eq line */
    HANDLE h = CreateFileW(ini, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create big ini");
    char line[256];
    DWORD w = 0;
    const char *hdr = "; top comment\r\n[DupSec]\r\nnoeq\r\nk = first\r\nk = second\r\n; keep comment\r\n[DupSec]\r\nk = third\r\n";
    WriteFile(h, hdr, (DWORD)strlen(hdr), &w, NULL);
    for (int s = 0; s < 100; s++) {
        int n = snprintf(line, sizeof line, "[Sec_%03d]\r\n", s);
        WriteFile(h, line, (DWORD)n, &w, NULL);
        for (int k = 0; k < 20; k++) {
            n = snprintf(line, sizeof line, "Key_%02d = Val_%03d_%02d\r\n", k, s, k);
            WriteFile(h, line, (DWORD)n, &w, NULL);
        }
    }
    CloseHandle(h);

    WCHAR out[128];
    GetPrivateProfileStringW(L"dupsec", L"K", L"def", out, 128, ini);
    CHECK(wcscmp(out, L"first") == 0, "INI first section + first key wins");
    GetPrivateProfileStringW(L"dupsec", L"noeq", L"def", out, 128, ini);
    CHECK(wcscmp(out, L"def") == 0, "INI no-eq line returns default on read");

    int read_ok = 1;
    for (int s = 0; s < 100 && read_ok; s++) {
        WCHAR sn[32], kn[32], exp[64];
        swprintf(sn, 32, L"SEC_%03d", s);
        for (int k = 0; k < 20; k++) {
            swprintf(kn, 32, L"key_%02d", k);
            swprintf(exp, 64, L"Val_%03d_%02d", s, k);
            GetPrivateProfileStringW(sn, kn, L"miss", out, 128, ini);
            if (wcscmp(out, exp) != 0) { read_ok = 0; break; }
        }
    }
    CHECK(read_ok, "2000 indexed GetPrivateProfileStringW lookups exact");

    /* Write updates existing key & no-eq key */
    CHECK(WritePrivateProfileStringW(L"DupSec", L"noeq", L"now_has_eq", ini), "write upgrades no-eq line");
    GetPrivateProfileStringW(L"DupSec", L"noeq", L"def", out, 128, ini);
    CHECK(wcscmp(out, L"now_has_eq") == 0, "upgraded no-eq key readable");
    CHECK(WritePrivateProfileStringW(L"Sec_050", L"Key_10", L"Updated50", ini), "update key in big ini");
    GetPrivateProfileStringW(L"Sec_050", L"Key_10", L"def", out, 128, ini);
    CHECK(wcscmp(out, L"Updated50") == 0, "updated key readable");
    DeleteFileW(ini);

    /* LRU eviction (> 64 distinct INI files) */
    int lru_ok = 1;
    for (int i = 0; i < 80; i++) {
        WCHAR p[MAX_PATH], exp[32];
        swprintf(p, MAX_PATH, L"%sw1392_lru_%lu_%d.ini", tmpdir, (unsigned long)GetCurrentProcessId(), i);
        swprintf(exp, 32, L"v%d", i);
        if (!WritePrivateProfileStringW(L"S", L"K", exp, p)) { lru_ok = 0; break; }
        GetPrivateProfileStringW(L"S", L"K", L"miss", out, 128, p);
        if (wcscmp(out, exp) != 0) { lru_ok = 0; break; }
        DeleteFileW(p);
    }
    CHECK(lru_ok, "80 distinct INI files through capped LRU cache");
}

/* ---- 8. Atom table O(1) lookup + free-slot stack ---- */
static void test_atom_scaling(void)
{
    enum { N_ATOM = 600 };
    ATOM la[N_ATOM], ga[N_ATOM];
    WCHAR nm[64];
    DWORD pid = GetCurrentProcessId();

    int loc_ok = 1, glob_ok = 1;
    for (int i = 0; i < N_ATOM; i++) {
        swprintf(nm, 64, L"W1392_Loc_%lu_%d", (unsigned long)pid, i);
        la[i] = AddAtomW(nm);
        if (!la[i]) { loc_ok = 0; break; }
        swprintf(nm, 64, L"W1392_Glb_%lu_%d", (unsigned long)pid, i);
        ga[i] = GlobalAddAtomW(nm);
        if (!ga[i]) { glob_ok = 0; break; }
    }
    CHECK(loc_ok && glob_ok, "600 local + 600 global atoms added");

    /* Case-insensitive FindAtom + integer atom */
    for (int i = 0; i < N_ATOM; i++) {
        swprintf(nm, 64, L"w1392_loc_%lu_%d", (unsigned long)pid, i);
        if (FindAtomW(nm) != la[i]) { loc_ok = 0; break; }
        swprintf(nm, 64, L"w1392_glb_%lu_%d", (unsigned long)pid, i);
        if (GlobalFindAtomW(nm) != ga[i]) { glob_ok = 0; break; }
    }
    CHECK(loc_ok && glob_ok, "case-insensitive O(1) FindAtom/GlobalFindAtom exact");
    CHECK(AddAtomW(L"#42") == 42 && GlobalFindAtomW(L"#42") == 42, "integer atoms preserved");

    /* Delete even atoms, verify gone, re-add new ones (exercises free_stack reuse) */
    for (int i = 0; i < N_ATOM; i += 2) {
        DeleteAtom(la[i]);
        GlobalDeleteAtom(ga[i]);
    }
    for (int i = 0; i < N_ATOM; i += 2) {
        swprintf(nm, 64, L"W1392_Loc_%lu_%d", (unsigned long)pid, i);
        if (FindAtomW(nm) != 0) loc_ok = 0;
        swprintf(nm, 64, L"W1392_Glb_%lu_%d", (unsigned long)pid, i);
        if (GlobalFindAtomW(nm) != 0) glob_ok = 0;
        swprintf(nm, 64, L"W1392_LocR_%lu_%d", (unsigned long)pid, i);
        la[i] = AddAtomW(nm);
        swprintf(nm, 64, L"W1392_GlbR_%lu_%d", (unsigned long)pid, i);
        ga[i] = GlobalAddAtomW(nm);
        if (!la[i] || !ga[i]) { loc_ok = glob_ok = 0; break; }
    }
    CHECK(loc_ok && glob_ok, "delete + free-slot reuse exact for local & global atoms");

    for (int i = 0; i < N_ATOM; i++) { DeleteAtom(la[i]); GlobalDeleteAtom(ga[i]); }

    /* Dead-namespace takeover via claim_shared() must clear idx[].built so shared hash rebuilds cleanly */
    {
        typedef INT_PTR (WINAPI *xm_test_t)(int, HWND, const void *, UINT, void *, UINT, UINT_PTR, UINT_PTR);
        HMODULE u32 = LoadLibraryA("user32.dll");
        xm_test_t xm_test = u32 ? (xm_test_t)GetProcAddress(u32, "TitaniaXmTest") : NULL;
        CHECK(xm_test || !test_hooks_on(), "no TitaniaXmTest");
        if (xm_test) {
            WCHAR n1[64], n2[64], n3[64], n4[64];
            swprintf(n1, 64, L"W1392_ClaimA_%lu", (unsigned long)pid);
            swprintf(n2, 64, L"W1392_ClaimB_%lu", (unsigned long)pid);
            swprintf(n3, 64, L"W1392_ClaimC_%lu", (unsigned long)pid);
            swprintf(n4, 64, L"W1392_ClaimD_%lu", (unsigned long)pid);
            ATOM a1 = GlobalAddAtomW(n1);
            ATOM a2 = GlobalAddAtomW(n2);
            ATOM a3 = GlobalAddAtomW(n3);
            GlobalDeleteAtom(a2);
            if (xm_test(6, NULL, NULL, 0, NULL, 0, 0x1392BEEFu, 0) == 1 &&
                xm_test(6, NULL, NULL, 0, NULL, 0, 0, 0) == 1) {
                CHECK(GlobalFindAtomW(n1) == a1 && GlobalFindAtomW(n3) == a3 && GlobalFindAtomW(n2) == 0,
                      "claim_shared() rebuilt shared_index accurately for live/deleted atoms");
                ATOM a4 = GlobalAddAtomW(n4);
                CHECK(a4 != 0 && GlobalFindAtomW(n4) == a4, "post-claim_shared GlobalAddAtomW/FindAtomW works");
                GlobalDeleteAtom(a4);
            }
            GlobalDeleteAtom(a1);
            GlobalDeleteAtom(a3);
        }
    }
}

/* ---- 9. ESENT undo log + incremental index maintenance ---- */
typedef ULONG_PTR JET_INSTANCE_, JET_SESID_, JET_TABLEID_;
typedef ULONG JET_DBID_, JET_COLUMNID_, JET_GRBIT_;
typedef LONG JET_ERR_;
typedef struct {
    ULONG cbStruct; JET_COLUMNID_ columnid; ULONG coltyp; WORD wCountry; WORD langid; WORD cp; WORD wCollate; ULONG cbMax; JET_GRBIT_ grbit;
} JET_COLUMNDEF_;

static void test_esent_scaling(void)
{
    HMODULE es = LoadLibraryA("esent.dll");
    CHECK(es != NULL, "load esent.dll");
    if (!es) return;

    typedef JET_ERR_ (WINAPI *fCreateInst)(JET_INSTANCE_ *, const char *);
    typedef JET_ERR_ (WINAPI *fInit)(JET_INSTANCE_ *);
    typedef JET_ERR_ (WINAPI *fTerm)(JET_INSTANCE_);
    typedef JET_ERR_ (WINAPI *fBeginSes)(JET_INSTANCE_, JET_SESID_ *, const char *, const char *);
    typedef JET_ERR_ (WINAPI *fEndSes)(JET_SESID_, JET_GRBIT_);
    typedef JET_ERR_ (WINAPI *fCreateDb)(JET_SESID_, const char *, const char *, JET_DBID_ *, JET_GRBIT_);
    typedef JET_ERR_ (WINAPI *fCreateTbl)(JET_SESID_, JET_DBID_, const char *, ULONG, ULONG, JET_TABLEID_ *);
    typedef JET_ERR_ (WINAPI *fAddCol)(JET_SESID_, JET_TABLEID_, const char *, const JET_COLUMNDEF_ *, const void *, ULONG, JET_COLUMNID_ *);
    typedef JET_ERR_ (WINAPI *fCreateIdx)(JET_SESID_, JET_TABLEID_, const char *, JET_GRBIT_, const char *, ULONG, ULONG);
    typedef JET_ERR_ (WINAPI *fSetCurIdx)(JET_SESID_, JET_TABLEID_, const char *);
    typedef JET_ERR_ (WINAPI *fBeginTx)(JET_SESID_);
    typedef JET_ERR_ (WINAPI *fCommitTx)(JET_SESID_, JET_GRBIT_);
    typedef JET_ERR_ (WINAPI *fRollback)(JET_SESID_, JET_GRBIT_);
    typedef JET_ERR_ (WINAPI *fPrepUpd)(JET_SESID_, JET_TABLEID_, ULONG);
    typedef JET_ERR_ (WINAPI *fSetCol)(JET_SESID_, JET_TABLEID_, JET_COLUMNID_, const void *, ULONG, JET_GRBIT_, const void *);
    typedef JET_ERR_ (WINAPI *fUpdate)(JET_SESID_, JET_TABLEID_, void *, ULONG, ULONG *);
    typedef JET_ERR_ (WINAPI *fDelete)(JET_SESID_, JET_TABLEID_);
    typedef JET_ERR_ (WINAPI *fMove)(JET_SESID_, JET_TABLEID_, LONG, JET_GRBIT_);
    typedef JET_ERR_ (WINAPI *fMakeKey)(JET_SESID_, JET_TABLEID_, const void *, ULONG, JET_GRBIT_);
    typedef JET_ERR_ (WINAPI *fSeek)(JET_SESID_, JET_TABLEID_, JET_GRBIT_);
    typedef JET_ERR_ (WINAPI *fRetCol)(JET_SESID_, JET_TABLEID_, JET_COLUMNID_, void *, ULONG, ULONG *, JET_GRBIT_, void *);
    typedef JET_ERR_ (WINAPI *fCloseTbl)(JET_SESID_, JET_TABLEID_);
    typedef JET_ERR_ (WINAPI *fSetDef)(JET_SESID_, JET_DBID_, const char *, const char *, const void *, ULONG, JET_GRBIT_);

    fCreateInst pCreateInst = (fCreateInst)GetProcAddress(es, "JetCreateInstanceA");
    fInit pInit = (fInit)GetProcAddress(es, "JetInit");
    fTerm pTerm = (fTerm)GetProcAddress(es, "JetTerm");
    fBeginSes pBeginSes = (fBeginSes)GetProcAddress(es, "JetBeginSessionA");
    fEndSes pEndSes = (fEndSes)GetProcAddress(es, "JetEndSession");
    fCreateDb pCreateDb = (fCreateDb)GetProcAddress(es, "JetCreateDatabaseA");
    fCreateTbl pCreateTbl = (fCreateTbl)GetProcAddress(es, "JetCreateTableA");
    fAddCol pAddCol = (fAddCol)GetProcAddress(es, "JetAddColumnA");
    fCreateIdx pCreateIdx = (fCreateIdx)GetProcAddress(es, "JetCreateIndexA");
    fSetCurIdx pSetCurIdx = (fSetCurIdx)GetProcAddress(es, "JetSetCurrentIndexA");
    fBeginTx pBeginTx = (fBeginTx)GetProcAddress(es, "JetBeginTransaction");
    fCommitTx pCommitTx = (fCommitTx)GetProcAddress(es, "JetCommitTransaction");
    fRollback pRollback = (fRollback)GetProcAddress(es, "JetRollback");
    fPrepUpd pPrepUpd = (fPrepUpd)GetProcAddress(es, "JetPrepareUpdate");
    fSetCol pSetCol = (fSetCol)GetProcAddress(es, "JetSetColumn");
    fUpdate pUpdate = (fUpdate)GetProcAddress(es, "JetUpdate");
    fDelete pDelete = (fDelete)GetProcAddress(es, "JetDelete");
    fMove pMove = (fMove)GetProcAddress(es, "JetMove");
    fMakeKey pMakeKey = (fMakeKey)GetProcAddress(es, "JetMakeKey");
    fSeek pSeek = (fSeek)GetProcAddress(es, "JetSeek");
    fRetCol pRetCol = (fRetCol)GetProcAddress(es, "JetRetrieveColumn");
    fCloseTbl pCloseTbl = (fCloseTbl)GetProcAddress(es, "JetCloseTable");
    fSetDef pSetDef = (fSetDef)GetProcAddress(es, "JetSetColumnDefaultValueA");

    char tmpdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(dbpath, sizeof dbpath, "%sw1392_ese_%lu.edb", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileA(dbpath);

    JET_INSTANCE_ inst = 0; JET_SESID_ ses = 0; JET_DBID_ db = 0; JET_TABLEID_ tbl = 0;
    CHECK(pCreateInst(&inst, "w1392") == 0 && pInit(&inst) == 0, "JetInit");
    CHECK(pBeginSes(inst, &ses, NULL, NULL) == 0, "JetBeginSession");
    CHECK(pCreateDb(ses, dbpath, NULL, &db, 0) == 0, "JetCreateDatabase");
    CHECK(pCreateTbl(ses, db, "items", 16, 80, &tbl) == 0, "JetCreateTable");

    JET_COLUMNDEF_ cd;
    memset(&cd, 0, sizeof cd);
    cd.cbStruct = sizeof cd; cd.coltyp = 4 /* JET_coltypLong */; cd.cbMax = 4;
    JET_COLUMNID_ col_id = 0, col_val = 0;
    CHECK(pAddCol(ses, tbl, "id", &cd, NULL, 0, &col_id) == 0, "add id col");
    CHECK(pAddCol(ses, tbl, "val", &cd, NULL, 0, &col_val) == 0, "add val col");
    const char idx_p[] = "+id\0";
    const char idx_v[] = "-val\0";
    CHECK(pCreateIdx(ses, tbl, "pk", 2 /* JET_bitIndexPrimary */, idx_p, sizeof idx_p, 80) == 0, "create pk index");
    CHECK(pCreateIdx(ses, tbl, "by_val", 0, idx_v, sizeof idx_v, 80) == 0, "create secondary desc index");

    /* Interleaved insert + seek in a single outer tx (tests incremental index maintenance) */
    CHECK(pBeginTx(ses) == 0, "outer insert tx");
    int ins_ok = 1;
    for (int i = 0; i < 400; i++) {
        int32_t k = (i % 2 == 0) ? (i * 3) : (1200 - i * 3);
        int32_t v = k * 10;
        if (pPrepUpd(ses, tbl, 0 /* Insert */) != 0 ||
            pSetCol(ses, tbl, col_id, &k, 4, 0, NULL) != 0 ||
            pSetCol(ses, tbl, col_val, &v, 4, 0, NULL) != 0 ||
            pUpdate(ses, tbl, NULL, 0, NULL) != 0) { ins_ok = 0; break; }
        /* Seek immediately after insert to exercise incremental index maintenance */
        if (pMakeKey(ses, tbl, &k, 4, 1 /* NewKey */) != 0 || pSeek(ses, tbl, 1 /* SeekEQ */) != 0) {
            ins_ok = 0; break;
        }
        int32_t got = 0; ULONG act = 0;
        if (pRetCol(ses, tbl, col_val, &got, 4, &act, 0, NULL) != 0 || got != v) { ins_ok = 0; break; }
    }
    CHECK(ins_ok, "400 interleaved insert+seek maintained index accurately");
    CHECK(pCommitTx(ses, 0) == 0, "commit 400 rows");

    /* 150 tiny transactions on 400-row DB (tests O(1) undo-log JetBeginTransaction) */
    int tx_ok = 1;
    for (int i = 0; i < 150; i++) {
        int32_t k = 5000 + i, v = i;
        if (pBeginTx(ses) != 0 ||
            pPrepUpd(ses, tbl, 0) != 0 ||
            pSetCol(ses, tbl, col_id, &k, 4, 0, NULL) != 0 ||
            pSetCol(ses, tbl, col_val, &v, 4, 0, NULL) != 0 ||
            pUpdate(ses, tbl, NULL, 0, NULL) != 0 ||
            pCommitTx(ses, 0) != 0) { tx_ok = 0; break; }
    }
    CHECK(tx_ok, "150 tiny transactions committed cleanly");

    /* Nested transactions: outer insert+replace+delete, inner1 commit, inner2 rollback, outer rollback */
    int32_t k5000 = 5000, k5001 = 5001, k9901 = 9901, k9902 = 9902, k9903 = 9903;
    int32_t v777 = 777, v888 = 888;
    CHECK(pBeginTx(ses) == 0, "outer nested tx");
    /* Insert 9901 */
    pPrepUpd(ses, tbl, 0); pSetCol(ses, tbl, col_id, &k9901, 4, 0, NULL); pSetCol(ses, tbl, col_val, &v777, 4, 0, NULL); pUpdate(ses, tbl, NULL, 0, NULL);
    /* Replace 5000's val from 0 -> 888 */
    pMakeKey(ses, tbl, &k5000, 4, 1); pSeek(ses, tbl, 1);
    pPrepUpd(ses, tbl, 2 /* Replace */); pSetCol(ses, tbl, col_val, &v888, 4, 0, NULL); pUpdate(ses, tbl, NULL, 0, NULL);
    /* Delete 5001 */
    pMakeKey(ses, tbl, &k5001, 4, 1); pSeek(ses, tbl, 1); pDelete(ses, tbl);
    /* Inner1: insert 9902 and commit */
    CHECK(pBeginTx(ses) == 0, "inner1 tx");
    pPrepUpd(ses, tbl, 0); pSetCol(ses, tbl, col_id, &k9902, 4, 0, NULL); pSetCol(ses, tbl, col_val, &v777, 4, 0, NULL); pUpdate(ses, tbl, NULL, 0, NULL);
    CHECK(pCommitTx(ses, 0) == 0, "inner1 commit");
    /* Inner2: insert 9903 and rollback */
    CHECK(pBeginTx(ses) == 0, "inner2 tx");
    pPrepUpd(ses, tbl, 0); pSetCol(ses, tbl, col_id, &k9903, 4, 0, NULL); pSetCol(ses, tbl, col_val, &v777, 4, 0, NULL); pUpdate(ses, tbl, NULL, 0, NULL);
    CHECK(pRollback(ses, 0) == 0, "inner2 rollback");
    /* After inner2 rollback: 9903 gone, 9902 & 9901 present, 5000 == 888, 5001 gone */
    pMakeKey(ses, tbl, &k9903, 4, 1); CHECK(pSeek(ses, tbl, 1) != 0, "inner2 rollback undid 9903");
    pMakeKey(ses, tbl, &k9902, 4, 1); CHECK(pSeek(ses, tbl, 1) == 0, "inner1 committed 9902 still visible");
    pMakeKey(ses, tbl, &k5001, 4, 1); CHECK(pSeek(ses, tbl, 1) != 0, "outer delete 5001 still deleted");
    /* Rollback outer: 9901 & committed-inner 9902 gone, 5000 restored to 0, 5001 restored! */
    CHECK(pRollback(ses, 0) == 0, "outer rollback");
    pMakeKey(ses, tbl, &k9901, 4, 1); CHECK(pSeek(ses, tbl, 1) != 0, "outer rollback undid 9901");
    pMakeKey(ses, tbl, &k9902, 4, 1); CHECK(pSeek(ses, tbl, 1) != 0, "outer rollback undid committed-inner 9902");
    pMakeKey(ses, tbl, &k5000, 4, 1);
    int32_t rv = -1; ULONG act = 0;
    CHECK(pSeek(ses, tbl, 1) == 0 && pRetCol(ses, tbl, col_val, &rv, 4, &act, 0, NULL) == 0 && rv == 0,
          "outer rollback restored 5000 val=0 (got %d)", rv);
    pMakeKey(ses, tbl, &k5001, 4, 1);
    CHECK(pSeek(ses, tbl, 1) == 0 && pRetCol(ses, tbl, col_val, &rv, 4, &act, 0, NULL) == 0 && rv == 1,
          "outer rollback restored deleted 5001 val=1 (got %d)", rv);

    /* Verify secondary descending index order */
    CHECK(pSetCurIdx(ses, tbl, "by_val") == 0, "switch to by_val desc index");
    CHECK(pMove(ses, tbl, (LONG)0x80000000 /* JET_MoveFirst */, 0) == 0, "move first on desc index");
    int32_t prev = 0x7FFFFFFF; int desc_ok = 1, cnt = 0;
    for (;;) {
        int32_t v = 0;
        pRetCol(ses, tbl, col_val, &v, 4, &act, 0, NULL);
        if (v > prev) { desc_ok = 0; break; }
        prev = v; cnt++;
        if (pMove(ses, tbl, 1, 0) != 0) break;
    }
    CHECK(desc_ok && cnt == 550, "secondary desc index order exact across all 550 rows (cnt=%d)", cnt);

    /* Indexed column default value change + COL_DEFAULT rollback must invalidate index cache */
    if (pSetDef) {
        JET_TABLEID_ dtbl = 0;
        CHECK(pCreateTbl(ses, db, "defitems", 16, 80, &dtbl) == 0, "create defitems table");
        JET_COLUMNID_ dc_id = 0, dc_val = 0;
        int32_t def100 = 100, def300 = 300;
        CHECK(pAddCol(ses, dtbl, "id", &cd, NULL, 0, &dc_id) == 0 &&
              pAddCol(ses, dtbl, "val", &cd, &def100, 4, &dc_val) == 0, "add defitems cols");
        const char didx[] = "+val\0";
        CHECK(pCreateIdx(ses, dtbl, "by_val_asc", 0, didx, sizeof didx, 80) == 0, "create asc val index");
        /* Row 1: val=50; Row 2: val omitted (uses default); Row 3: val=200 */
        int32_t id1 = 1, v50 = 50, id2 = 2, id3 = 3, v200 = 200;
        pPrepUpd(ses, dtbl, 0); pSetCol(ses, dtbl, dc_id, &id1, 4, 0, NULL); pSetCol(ses, dtbl, dc_val, &v50, 4, 0, NULL); pUpdate(ses, dtbl, NULL, 0, NULL);
        pPrepUpd(ses, dtbl, 0); pSetCol(ses, dtbl, dc_id, &id2, 4, 0, NULL); pSetCol(ses, dtbl, dc_val, NULL, 0, 0, NULL); pUpdate(ses, dtbl, NULL, 0, NULL);
        pPrepUpd(ses, dtbl, 0); pSetCol(ses, dtbl, dc_id, &id3, 4, 0, NULL); pSetCol(ses, dtbl, dc_val, &v200, 4, 0, NULL); pUpdate(ses, dtbl, NULL, 0, NULL);

        CHECK(pSetCurIdx(ses, dtbl, "by_val_asc") == 0, "select by_val_asc");
        int32_t seq[3] = { 0, 0, 0 };
        pMove(ses, dtbl, (LONG)0x80000000, 0);
        for (int j = 0; j < 3; j++) { pRetCol(ses, dtbl, dc_id, &seq[j], 4, &act, 0, NULL); pMove(ses, dtbl, 1, 0); }
        CHECK(seq[0] == 1 && seq[1] == 2 && seq[2] == 3, "initial default=100 index order [1,2,3] (got [%d,%d,%d])", seq[0], seq[1], seq[2]);

        /* Change default 100 -> 300 inside tx: row 2 must move to the end -> [1,3,2] */
        CHECK(pBeginTx(ses) == 0 && pSetDef(ses, db, "defitems", "val", &def300, 4, 0) == 0, "tx set default=300");
        pMove(ses, dtbl, (LONG)0x80000000, 0);
        for (int j = 0; j < 3; j++) { pRetCol(ses, dtbl, dc_id, &seq[j], 4, &act, 0, NULL); pMove(ses, dtbl, 1, 0); }
        CHECK(seq[0] == 1 && seq[1] == 3 && seq[2] == 2, "post-SetDefault=300 index order [1,3,2] (got [%d,%d,%d])", seq[0], seq[1], seq[2]);

        /* Rollback tx: row 2 reverts to default=100 -> [1,2,3] */
        CHECK(pRollback(ses, 0) == 0, "rollback COL_DEFAULT");
        pMove(ses, dtbl, (LONG)0x80000000, 0);
        for (int j = 0; j < 3; j++) { pRetCol(ses, dtbl, dc_id, &seq[j], 4, &act, 0, NULL); pMove(ses, dtbl, 1, 0); }
        CHECK(seq[0] == 1 && seq[1] == 2 && seq[2] == 3, "post-rollback COL_DEFAULT index order [1,2,3] (got [%d,%d,%d])", seq[0], seq[1], seq[2]);
        pCloseTbl(ses, dtbl);
    }

    pCloseTbl(ses, tbl);
    pEndSes(ses, 0);
    pTerm(inst);
    DeleteFileA(dbpath);
}

int main(void)
{
#ifdef _WIN64
    test_seh_scaling();
#endif
    test_ws2_scaling();
    test_pipe_scaling();
    test_share_and_file_map();
    test_dirwatch_scaling(128, 128, 1, "36/0:1r;0/0:0r;waits;");
    test_dirwatch_scaling(4096, 128, 1, "36/0:1r;0/0:0r;waits;");
    test_dirwatch_scaling(4096, 4096, 60, "36/0:1r;2124/0:59r;");
    test_dbghelp_scaling();
    test_profile_scaling();
    test_atom_scaling();
    test_esent_scaling();
    printf("Checks: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1392_H3E_CORE_SCALE OK\n");
    return g_fail ? 1 : 0;
}
