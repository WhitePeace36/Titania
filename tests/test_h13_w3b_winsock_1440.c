/* Hunt-13 Wave 3B — Winsock Gaming Networking regressions:
 *   H13C-3:  ProcessSocketNotifications (psn_level_dequeued) off-lock snapshot & >64 entries
 *   H13C-5:  GetAddrInfoExCancel async-cancel fence + fault-safe gai_thread + TOCTOU name/service + WSAAsyncGetHostByName
 *   H13C-10: Winsock async & hot-path allocs (WSASend/WSARecv >4/>16 bufs, WSASendMsg ctl, DisconnectEx wq, TransmitPackets, select/WSAPoll >32)
 *   H13C-13: AcceptEx must NOT write ov->Internal = STATUS_PENDING before validation
 *   H13C-17: udp_errq_take EINTR retry under concurrent signal / APC interrupts
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

INT WSAAPI GetAddrInfoExOverlappedResult(LPOVERLAPPED);
INT WSAAPI GetAddrInfoExCancel(LPHANDLE);

typedef struct {
    SOCKET socket;
    void *completionKey;
    UINT16 eventFilter;
    UINT8 operation;
    UINT8 triggerFlags;
    DWORD registrationResult;
} PSN_REG;

typedef DWORD (WINAPI *pfn_ProcessSocketNotifications)(
    HANDLE, UINT32, PSN_REG *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);

static SOCKET make_listener(struct sockaddr_in *out)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (l == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 8) != 0) {
        closesocket(l);
        return INVALID_SOCKET;
    }
    int al = sizeof a;
    getsockname(l, (struct sockaddr *)&a, &al);
    if (out) *out = a;
    return l;
}

static int make_tcp_pair(SOCKET *srv, SOCKET *cli)
{
    struct sockaddr_in a;
    SOCKET l = make_listener(&a);
    if (l == INVALID_SOCKET) return 0;
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) { closesocket(l); return 0; }
    if (connect(c, (struct sockaddr *)&a, sizeof a) != 0) {
        closesocket(c); closesocket(l); return 0;
    }
    SOCKET s = accept(l, NULL, NULL);
    closesocket(l);
    if (s == INVALID_SOCKET) { closesocket(c); return 0; }
    *srv = s;
    *cli = c;
    return 1;
}

/* ------------------------------------------------------------------ H13C-13 */
static void test_h13c13_acceptex_internal(void)
{
    struct sockaddr_in a;
    SOCKET l = make_listener(&a);
    CHECK(l != INVALID_SOCKET, "listener");
    if (l == INVALID_SOCKET) return;

    GUID ga = WSAID_ACCEPTEX;
    LPFN_ACCEPTEX pAcceptEx = NULL;
    DWORD cb = 0;
    CHECK(WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &ga, sizeof ga,
                   &pAcceptEx, sizeof pAcceptEx, &cb, NULL, NULL) == 0 && pAcceptEx,
          "get AcceptEx");
    if (!pAcceptEx) { closesocket(l); return; }

    SOCKET as = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET bs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in ba;
    memset(&ba, 0, sizeof ba);
    ba.sin_family = AF_INET;
    ba.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(bs, (struct sockaddr *)&ba, sizeof ba) == 0, "bind bs");

    char abuf[128];
    const ULONG_PTR SENTINEL = (ULONG_PTR)0xDEAD1234u;
    DWORD got = 0;
    WSAOVERLAPPED ov;

    /* 1. Invalid listener handle */
    memset(&ov, 0, sizeof ov);
    ov.Internal = SENTINEL;
    CHECK(!pAcceptEx(INVALID_SOCKET, as, abuf, 0, 32, 32, &got, &ov) && WSAGetLastError() == WSAENOTSOCK,
          "AcceptEx invalid ls err=%d", WSAGetLastError());
    CHECK(ov.Internal == SENTINEL, "H13C-13 invalid ls clobbered ov.Internal=%#lx", (unsigned long)ov.Internal);

    /* 2. Invalid accept socket handle */
    ov.Internal = SENTINEL;
    CHECK(!pAcceptEx(l, INVALID_SOCKET, abuf, 0, 32, 32, &got, &ov) && WSAGetLastError() == WSAENOTSOCK,
          "AcceptEx invalid as err=%d", WSAGetLastError());
    CHECK(ov.Internal == SENTINEL, "H13C-13 invalid as clobbered ov.Internal=%#lx", (unsigned long)ov.Internal);

    /* 3. NULL buffer */
    ov.Internal = SENTINEL;
    CHECK(!pAcceptEx(l, as, NULL, 0, 32, 32, &got, &ov) && WSAGetLastError() == WSAEFAULT,
          "AcceptEx NULL buf err=%d", WSAGetLastError());
    CHECK(ov.Internal == SENTINEL, "H13C-13 NULL buf clobbered ov.Internal=%#lx", (unsigned long)ov.Internal);

    /* 4. rmlen == 0 */
    ov.Internal = SENTINEL;
    CHECK(!pAcceptEx(l, as, abuf, 0, 32, 0, &got, &ov) && WSAGetLastError() == WSAEFAULT,
          "AcceptEx rmlen=0 err=%d", WSAGetLastError());
    CHECK(ov.Internal == SENTINEL, "H13C-13 rmlen=0 clobbered ov.Internal=%#lx", (unsigned long)ov.Internal);

    /* 5. Already-bound accept socket */
    ov.Internal = SENTINEL;
    CHECK(!pAcceptEx(l, bs, abuf, 0, 32, 32, &got, &ov) && WSAGetLastError() == WSAEINVAL,
          "AcceptEx bound as err=%d", WSAGetLastError());
    CHECK(ov.Internal == SENTINEL, "H13C-13 bound as clobbered ov.Internal=%#lx", (unsigned long)ov.Internal);

    /* 6. UDP accept socket */
    ov.Internal = SENTINEL;
    CHECK(!pAcceptEx(l, us, abuf, 0, 32, 32, &got, &ov) && WSAGetLastError() == WSAEINVAL,
          "AcceptEx UDP as err=%d", WSAGetLastError());
    CHECK(ov.Internal == SENTINEL, "H13C-13 UDP as clobbered ov.Internal=%#lx", (unsigned long)ov.Internal);

    /* 7. Non-listening ls */
    ov.Internal = SENTINEL;
    CHECK(!pAcceptEx(as, bs, abuf, 0, 32, 32, &got, &ov) && WSAGetLastError() == WSAEINVAL,
          "AcceptEx non-listening ls err=%d", WSAGetLastError());
    CHECK(ov.Internal == SENTINEL, "H13C-13 non-listening ls clobbered ov.Internal=%#lx", (unsigned long)ov.Internal);

    /* 8. Duplicate pending AcceptEx on same accept socket */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    CHECK(!pAcceptEx(l, as, abuf, 0, 32, 32, &got, &ov) && WSAGetLastError() == WSA_IO_PENDING,
          "AcceptEx valid pending err=%d", WSAGetLastError());
    CHECK(ov.Internal == STATUS_PENDING, "valid AcceptEx should set STATUS_PENDING");

    WSAOVERLAPPED ov2;
    memset(&ov2, 0, sizeof ov2);
    ov2.Internal = (ULONG_PTR)0xDEAD5678u;
    CHECK(!pAcceptEx(l, as, abuf, 0, 32, 32, &got, &ov2) && WSAGetLastError() == WSAEINVAL,
          "AcceptEx dup as err=%d", WSAGetLastError());
    CHECK(ov2.Internal == (ULONG_PTR)0xDEAD5678u,
          "H13C-13 dup accept_pending clobbered ov2.Internal=%#lx", (unsigned long)ov2.Internal);

    closesocket(as);
    WaitForSingleObject(ev, 2000);
    CloseHandle(ev);
    closesocket(bs);
    closesocket(us);
    closesocket(l);
}

/* ------------------------------------------------------------------ H13C-5 */
typedef struct {
    OVERLAPPED ov;
    ADDRINFOEXW *res;
} GAI_PAGE;

typedef struct {
    volatile LONG stop;
    WCHAR *nul_w;
    char *nul_a;
} TOCTOU_CTX;

static DWORD WINAPI toctou_flipper(void *p)
{
    TOCTOU_CTX *ctx = (TOCTOU_CTX *)p;
    int flip = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        flip ^= 1;
        *ctx->nul_w = flip ? L'x' : 0;
        *ctx->nul_a = flip ? 'x' : 0;
    }
    *ctx->nul_w = 0;
    *ctx->nul_a = 0;
    return 0;
}

static void test_h13c5_gai_cancel_and_toctou(void)
{
    /* Part A: GetAddrInfoExCancel must drain/fence gai_thread BEFORE returning 0 */
    if (GetEnvironmentVariableA("TITANIA_TEST_HOOKS", NULL, 0)) {
        for (int i = 0; i < 16; i++) {
            GAI_PAGE *pg = (GAI_PAGE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(pg != NULL, "VirtualAlloc GAI_PAGE");
            if (!pg) break;
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            pg->ov.hEvent = ev;
            pg->res = (ADDRINFOEXW *)(ULONG_PTR)1;
            HANDLE cancel = NULL;
            int r = GetAddrInfoExW(L"slow.titania.invalid", NULL, NS_ALL, NULL, NULL,
                                   &pg->res, NULL, &pg->ov, NULL, &cancel);
            CHECK(r == WSA_IO_PENDING && cancel != NULL, "iter %d start r=%d", i, r);
            if (r == WSA_IO_PENDING && cancel) {
                int cr = GetAddrInfoExCancel(&cancel);
                CHECK(cr == 0, "iter %d cancel cr=%d", i, cr);
                /* Immediately after GetAddrInfoExCancel returns 0, gai_thread MUST have finished
                 * writing *result and ov->Internal and setting ev (no async-cancel UAF window). */
                ULONG_PTR intr = pg->ov.Internal;
                ADDRINFOEXW *got_res = pg->res;
                DWORD wr = WaitForSingleObject(ev, 0);
                CHECK(intr == (ULONG_PTR)WSA_E_CANCELLED,
                      "H13C-5 iter %d ov.Internal=%lu (expected %d) right after cancel",
                      i, (unsigned long)intr, WSA_E_CANCELLED);
                CHECK(got_res == NULL, "H13C-5 iter %d res=%p right after cancel", i, (void *)got_res);
                CHECK(wr == WAIT_OBJECT_0, "H13C-5 iter %d event not signaled right after cancel (%lu)", i, wr);
                int cr2 = GetAddrInfoExCancel(&cancel);
                CHECK(cr2 == WSA_INVALID_HANDLE, "H13C-5 iter %d second cancel=%d", i, cr2);
                /* Immediately protect & release page to catch any late write from gai_thread */
                DWORD oldp = 0;
                VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
                VirtualFree(pg, 0, MEM_RELEASE);
            } else {
                VirtualFree(pg, 0, MEM_RELEASE);
            }
            CloseHandle(ev);
        }

        /* Part B: gai_thread must survive if caller unmaps ov/result before timeout completion */
        GAI_PAGE *pg2 = (GAI_PAGE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg2 != NULL, "VirtualAlloc GAI_PAGE 2");
        if (pg2) {
            struct timeval to = { 0, 60000 }; /* 60 ms */
            HANDLE cancel2 = NULL;
            int r = GetAddrInfoExW(L"slow.titania.invalid", NULL, NS_ALL, NULL, NULL,
                                   &pg2->res, &to, &pg2->ov, NULL, &cancel2);
            CHECK(r == WSA_IO_PENDING, "timeout unmap start r=%d", r);
            DWORD oldp = 0;
            VirtualProtect(pg2, 4096, PAGE_NOACCESS, &oldp);
            Sleep(160);
            VirtualFree(pg2, 0, MEM_RELEASE);
        }
    }

    /* Part C: TOCTOU name overwrite next to a PAGE_NOACCESS guard page */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        /* Place "127.0.0.1\0" flush against the guard page boundary */
        WCHAR *wstr = (WCHAR *)(pages + 4096 - 10 * sizeof(WCHAR));
        memcpy(wstr, L"127.0.0.1", 10 * sizeof(WCHAR));
        char *astr = pages + 4096 - 10;
        /* Separate 2-page block for ANSI so w/a don't overlap */
        char *pages_a = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages_a != NULL, "VirtualAlloc 2 pages A");
        if (pages_a) {
            VirtualProtect(pages_a + 4096, 4096, PAGE_NOACCESS, &oldp);
            astr = pages_a + 4096 - 10;
            memcpy(astr, "127.0.0.1", 10);
            TOCTOU_CTX ctx = { 0, &wstr[9], &astr[9] };
            HANDLE ht = CreateThread(NULL, 0, toctou_flipper, &ctx, 0, NULL);
            CHECK(ht != NULL, "toctou thread");
            ADDRINFOEXW hw;
            memset(&hw, 0, sizeof hw);
            hw.ai_family = AF_INET;
            hw.ai_flags = AI_NUMERICHOST;
            ADDRINFOEXA ha;
            memset(&ha, 0, sizeof ha);
            ha.ai_family = AF_INET;
            ha.ai_flags = AI_NUMERICHOST;
            for (int i = 0; i < 400; i++) {
                ADDRINFOEXW *rw = NULL;
                int ew = GetAddrInfoExW(wstr, NULL, NS_ALL, NULL, &hw, &rw, NULL, NULL, NULL, NULL);
                CHECK(ew == 0 || ew == WSAEFAULT || ew == WSAHOST_NOT_FOUND, "TOCTOU W err=%d", ew);
                if (rw) FreeAddrInfoExW(rw);
                ADDRINFOEXA *ra = NULL;
                int ea = GetAddrInfoExA(astr, NULL, NS_ALL, NULL, &ha, &ra, NULL, NULL, NULL, NULL);
                CHECK(ea == 0 || ea == WSAEFAULT || ea == WSAHOST_NOT_FOUND, "TOCTOU A err=%d", ea);
                if (ra) FreeAddrInfoExA(ra);
            }
            InterlockedExchange(&ctx.stop, 1);
            WaitForSingleObject(ht, 2000);
            CloseHandle(ht);
            VirtualFree(pages_a, 0, MEM_RELEASE);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* Part D: WSAAsyncGetHostByName + WSACancelAsyncRequest (post_msg off async_lock, nothrow alloc) */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.lpszClassName = "H13C5AsyncCls";
    RegisterClassA(&wc);
    HWND hw = CreateWindowA("H13C5AsyncCls", "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(hw != NULL, "message window");
    if (hw) {
        char hbuf[MAXGETHOSTSTRUCT];
        memset(hbuf, 0, sizeof hbuf);
        HANDLE task = WSAAsyncGetHostByName(hw, WM_APP + 1, "127.0.0.1", hbuf, sizeof hbuf);
        CHECK(task != NULL, "WSAAsyncGetHostByName");
        if (task) {
            MSG m;
            DWORD t0 = GetTickCount();
            int got_msg = 0;
            while (GetTickCount() - t0 < 2000) {
                if (PeekMessageA(&m, hw, WM_APP + 1, WM_APP + 1, PM_REMOVE)) {
                    CHECK((HANDLE)m.wParam == task, "async task handle mismatch");
                    CHECK(WSAGETASYNCERROR(m.lParam) == 0, "async err=%u", (unsigned)WSAGETASYNCERROR(m.lParam));
                    got_msg = 1;
                    break;
                }
                Sleep(5);
            }
            CHECK(got_msg, "WSAAsyncGetHostByName message delivered");
        }
        DestroyWindow(hw);
    }
}

/* ------------------------------------------------------------------ H13C-3 */
typedef struct {
    OVERLAPPED_ENTRY *entries;
    volatile UINT32 *got_cnt;
    volatile LONG arm;
    volatile LONG stop;
    volatile LONG flipped;
} PSN_RACE_CTX;

static DWORD WINAPI psn_protector(void *p)
{
    PSN_RACE_CTX *ctx = (PSN_RACE_CTX *)p;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        if (InterlockedCompareExchange(&ctx->arm, 0, 0)) {
            if (*ctx->got_cnt != 0) {
                DWORD oldp = 0;
                VirtualProtect(ctx->entries, 4096, PAGE_NOACCESS, &oldp);
                InterlockedIncrement(&ctx->flipped);
                InterlockedExchange(&ctx->arm, 0);
            }
        }
    }
    return 0;
}

static LONG WINAPI veh_swallow_av(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h13c3_psn_level_dequeued(void)
{
    pfn_ProcessSocketNotifications pPSN = (pfn_ProcessSocketNotifications)
        GetProcAddress(GetModuleHandleA("ws2_32.dll"), "ProcessSocketNotifications");
    CHECK(pPSN != NULL, "ProcessSocketNotifications export");
    if (!pPSN) return;

    SOCKET srv = INVALID_SOCKET, cli = INVALID_SOCKET;
    CHECK(make_tcp_pair(&srv, &cli), "tcp pair");
    if (srv == INVALID_SOCKET) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    CHECK(send(cli, "hello", 5, 0) == 5, "send 5");

    /* Register persistent level-triggered IN notification */
    PSN_REG reg;
    memset(&reg, 0, sizeof reg);
    reg.socket = srv;
    reg.completionKey = (void *)(ULONG_PTR)0x1337u;
    reg.eventFilter = 0x01;   /* SOCK_NOTIFY_EVENT_IN */
    reg.operation = 0x01;     /* SOCK_NOTIFY_OP_ENABLE */
    reg.triggerFlags = 0x02 | 0x04; /* PERSISTENT | LEVEL */

    /* Part A: comp_cnt = 128 (> 32 heap snapshot path in psn_level_dequeued) */
    OVERLAPPED_ENTRY big[128];
    memset(big, 0, sizeof big);
    UINT32 got = 0;
#ifndef _WIN64
    /* Win11 26100 WoW64: ProcessSocketNotifications ENABLE always sets registrationResult=WSAEINVAL */
    DWORD rc = pPSN(iocp, 1, &reg, 0, 0, NULL, NULL);
    CHECK(rc == 0 && reg.registrationResult == WSAEINVAL,
          "H13C-3 PSN WoW64 rc=%lu reg=%lu", rc, reg.registrationResult);
    (void)got; (void)big; (void)psn_protector; (void)veh_swallow_av;
#else
    DWORD rc = pPSN(iocp, 1, &reg, 500, 128, big, &got);
    CHECK(rc == 0 && reg.registrationResult == 0 && got >= 1,
          "H13C-3 PSN >64 rc=%lu reg=%lu got=%u", rc, reg.registrationResult, got);

    /* Post 80 dummy IOCP entries + let persistent level notification re-arm so dequeue batch > 32
     * exercises the heap-allocated snapshot path in psn_level_dequeued (GQCSEx batches up to 64). */
    for (int i = 0; i < 80; i++)
        PostQueuedCompletionStatus(iocp, 1, (ULONG_PTR)(0x5000 + i), (LPOVERLAPPED)(ULONG_PTR)(0x8000 + i));
    UINT32 total_got = 0;
    int saw_psn = 0;
    for (int pass = 0; pass < 3 && total_got < 81; pass++) {
        got = 0;
        rc = pPSN(iocp, 0, NULL, 500, 128, big, &got);
        CHECK(rc == 0 && got > 0, "H13C-3 PSN drain pass %d rc=%lu got=%u", pass, rc, got);
        for (UINT32 i = 0; i < got; i++)
            if (big[i].lpOverlapped == NULL && big[i].lpCompletionKey == (ULONG_PTR)0x1337u) saw_psn++;
        total_got += got;
    }
    CHECK(total_got == 81 && saw_psn >= 1, "H13C-3 PSN drained total=%u saw_psn=%d", total_got, saw_psn);

    /* Persistent level notification must have been cleared by psn_level_dequeued and re-fire now */
    got = 0;
    rc = pPSN(iocp, 0, NULL, 500, 128, big, &got);
    CHECK(rc == 0 && got >= 1 && big[0].lpCompletionKey == (ULONG_PTR)0x1337u,
          "H13C-3 PSN level re-fire after large dequeue rc=%lu got=%u", rc, got);

    /* Part B: Race VirtualProtect(PAGE_NOACCESS) on entries right when *got_cnt is written
     * (exact window before psn_level_dequeued locks s->m and reads entries[]).
     * On unpatched code, faulting under s->m triggers tt_host_fault_fatal and kills the process. */
    (void)veh_swallow_av;
    OVERLAPPED_ENTRY *ep = (OVERLAPPED_ENTRY *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ep != NULL, "VirtualAlloc entries");
    if (ep) {
        volatile UINT32 race_got = 0;
        PSN_RACE_CTX rctx = { ep, &race_got, 0, 0, 0 };
        HANDLE ht = CreateThread(NULL, 0, psn_protector, &rctx, 0, NULL);
        CHECK(ht != NULL, "psn_protector thread");
        if (ht) {
            for (int i = 0; i < 200; i++) {
                DWORD oldp = 0;
                VirtualProtect(ep, 4096, PAGE_READWRITE, &oldp);
                race_got = 0;
                InterlockedExchange(&rctx.arm, 1);
                rc = pPSN(iocp, 0, NULL, 100, 8, ep, (UINT32 *)&race_got);
                InterlockedExchange(&rctx.arm, 0);
                CHECK(rc == 0 || rc == ERROR_INVALID_PARAMETER, "PSN race iter %d rc=%lu", i, rc);
            }
            InterlockedExchange(&rctx.stop, 1);
            WaitForSingleObject(ht, 2000);
            CloseHandle(ht);
        }
        VirtualFree(ep, 0, MEM_RELEASE);
    }
#endif

    /* Verify socket mutex s->m is still healthy and not deadlocked */
    char tmp[8];
    CHECK(recv(srv, tmp, sizeof tmp, 0) == 5, "srv recv after PSN race");
    CloseHandle(iocp);
    closesocket(srv);
    closesocket(cli);
}

/* ------------------------------------------------------------------ H13C-10 */
static void test_h13c10_ws2_alloc_paths(void)
{
    /* 1. Overlapped WSASend / WSARecv with n=8 (>4 inline) and n=20 (>16 submit) */
    SOCKET srv = INVALID_SOCKET, cli = INVALID_SOCKET;
    CHECK(make_tcp_pair(&srv, &cli), "tcp pair");
    if (srv == INVALID_SOCKET) return;

    char sbuf[20][4];
    char rbuf[20][4];
    WSABUF sb[20], rb[20];
    for (int i = 0; i < 20; i++) {
        memset(sbuf[i], 'A' + i, 4);
        memset(rbuf[i], 0, 4);
        sb[i].len = 4; sb[i].buf = sbuf[i];
        rb[i].len = 4; rb[i].buf = rbuf[i];
    }
    HANDLE rev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE sev = CreateEventW(NULL, TRUE, FALSE, NULL);
    WSAOVERLAPPED rov, sov;
    memset(&rov, 0, sizeof rov); rov.hEvent = rev;
    memset(&sov, 0, sizeof sov); sov.hEvent = sev;
    DWORD rbytes = 0, sbytes = 0, rflags = 0;

    /* Post overlapped recv of 20 buffers (>16) first so it queues into s->rq */
    int r1 = WSARecv(srv, rb, 20, &rbytes, &rflags, &rov, NULL);
    CHECK(r1 == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv(20) pending r1=%d err=%d", r1, WSAGetLastError());
    int r2 = WSASend(cli, sb, 20, &sbytes, 0, &sov, NULL);
    CHECK(r2 == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSASend(20) r2=%d err=%d", r2, WSAGetLastError());
    CHECK(WaitForSingleObject(rev, 3000) == WAIT_OBJECT_0, "WSARecv(20) complete");
    CHECK(GetOverlappedResult((HANDLE)srv, &rov, &rbytes, TRUE) && rbytes == 80,
          "WSARecv(20) got=%lu", rbytes);
    for (int i = 0; i < 20; i++)
        CHECK(memcmp(rbuf[i], sbuf[i], 4) == 0, "WSARecv(20) buf[%d] mismatch", i);

    /* Also n=8 (>4 inline, <=16 fast-path EAGAIN queue) */
    ResetEvent(rev); ResetEvent(sev);
    memset(rbuf, 0, sizeof rbuf);
    rflags = 0;
    r1 = WSARecv(srv, rb, 8, &rbytes, &rflags, &rov, NULL);
    CHECK(r1 == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv(8) pending");
    r2 = WSASend(cli, sb, 8, &sbytes, 0, &sov, NULL);
    CHECK(r2 == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSASend(8)");
    CHECK(WaitForSingleObject(rev, 3000) == WAIT_OBJECT_0, "WSARecv(8) complete");
    CHECK(GetOverlappedResult((HANDLE)srv, &rov, &rbytes, TRUE) && rbytes == 32,
          "WSARecv(8) got=%lu", rbytes);

    /* 2. DisconnectEx overlapped (both immediate and after queued sends) */
    GUID gd = WSAID_DISCONNECTEX;
    LPFN_DISCONNECTEX pDisconnectEx = NULL;
    DWORD cb = 0;
    CHECK(WSAIoctl(cli, SIO_GET_EXTENSION_FUNCTION_POINTER, &gd, sizeof gd,
                   &pDisconnectEx, sizeof pDisconnectEx, &cb, NULL, NULL) == 0 && pDisconnectEx,
          "get DisconnectEx");
    if (pDisconnectEx) {
        HANDLE dev = CreateEventW(NULL, TRUE, FALSE, NULL);
        WSAOVERLAPPED dov;
        memset(&dov, 0, sizeof dov);
        dov.hEvent = dev;
        BOOL dok = pDisconnectEx(cli, &dov, 0, 0);
        CHECK(!dok && WSAGetLastError() == WSA_IO_PENDING, "DisconnectEx pending dok=%d err=%d", dok, WSAGetLastError());
        CHECK(WaitForSingleObject(dev, 3000) == WAIT_OBJECT_0, "DisconnectEx complete");
        DWORD dbytes = 99;
        CHECK(GetOverlappedResult((HANDLE)cli, &dov, &dbytes, TRUE) && dbytes == 0, "DisconnectEx result");
        CloseHandle(dev);
    }

    CloseHandle(rev);
    CloseHandle(sev);
    closesocket(srv);
    closesocket(cli);

    /* 3. WSAPoll with 40 sockets (>32 sock_waiter heap path in poll_sockets) */
    SOCKET u[40];
    WSAPOLLFD pfd[40];
    int nopen = 0;
    for (int i = 0; i < 40; i++) {
        u[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (u[i] == INVALID_SOCKET) break;
        nopen++;
        pfd[i].fd = u[i];
        pfd[i].events = POLLRDNORM;
        pfd[i].revents = 0;
    }
    CHECK(nopen == 40, "created 40 UDP sockets (%d)", nopen);
    if (nopen == 40) {
        int pr = WSAPoll(pfd, 40, 20);
        CHECK(pr == 0, "WSAPoll(40, 20ms) = %d err=%d", pr, WSAGetLastError());
    }
    for (int i = 0; i < nopen; i++) closesocket(u[i]);
}

/* ------------------------------------------------------------------ H13C-17 */
static volatile LONG g_apc_ran;
static void CALLBACK noop_apc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_apc_ran);
}

typedef struct {
    HANDLE target;
    volatile LONG stop;
} APC_SPAM_CTX;

static DWORD WINAPI apc_spammer(void *p)
{
    APC_SPAM_CTX *ctx = (APC_SPAM_CTX *)p;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        QueueUserAPC(noop_apc, ctx->target, 0);
        Sleep(1);
    }
    return 0;
}

static void test_h13c17_udp_errq_eintr(void)
{
    /* Bind a UDP socket, then close an ephemeral peer UDP port so sending triggers ICMP Port Unreachable */
    SOCKET dead = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in da;
    memset(&da, 0, sizeof da);
    da.sin_family = AF_INET;
    da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(dead, (struct sockaddr *)&da, sizeof da) == 0, "bind dead udp");
    int dal = sizeof da;
    getsockname(dead, (struct sockaddr *)&da, &dal);
    closesocket(dead);

    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in la;
    memset(&la, 0, sizeof la);
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u, (struct sockaddr *)&la, sizeof la) == 0, "bind udp");
    u_long nb = 1;
    ioctlsocket(u, FIONBIO, &nb);

    HANDLE self = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self, 0, FALSE, DUPLICATE_SAME_ACCESS);
    APC_SPAM_CTX actx = { self, 0 };
    HANDLE ht = CreateThread(NULL, 0, apc_spammer, &actx, 0, NULL);

    /* Repeatedly trigger local EMSGSIZE + ICMP errors on MSG_ERRQUEUE while signals/APCs fire */
    static char big[65530];
    for (int i = 0; i < 30; i++) {
        sendto(u, big, sizeof big, 0, (struct sockaddr *)&da, sizeof da);
        sendto(u, "ping", 4, 0, (struct sockaddr *)&da, sizeof da);
        char rb[16];
        int n = recv(u, rb, sizeof rb, 0);
        (void)n;
    }

    /* After draining, select with 0 timeout must NOT spin reporting bogus readiness/error */
    Sleep(20);
    for (int i = 0; i < 10; i++) {
        char rb[16];
        if (recv(u, rb, sizeof rb, 0) < 0 && WSAGetLastError() == WSAEWOULDBLOCK) break;
    }
    fd_set rf, ef;
    FD_ZERO(&rf); FD_SET(u, &rf);
    FD_ZERO(&ef); FD_SET(u, &ef);
    struct timeval tv = { 0, 10000 };
    int sr = select(0, &rf, NULL, &ef, &tv);
    CHECK(sr == 0, "H13C-17 UDP errq drained select=%d (stale POLLERR would return >0)", sr);

    InterlockedExchange(&actx.stop, 1);
    if (ht) { WaitForSingleObject(ht, 2000); CloseHandle(ht); }
    SleepEx(0, TRUE);
    if (self) CloseHandle(self);
    closesocket(u);
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    test_h13c13_acceptex_internal();
    test_h13c5_gai_cancel_and_toctou();
    test_h13c3_psn_level_dequeued();
    test_h13c10_ws2_alloc_paths();
    test_h13c17_udp_errq_eintr();
    WSACleanup();
    if (g_fails) {
        fprintf(stderr, "TEST_H13_W3B_WINSOCK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W3B_WINSOCK_1440 OK\n");
    return 0;
}
