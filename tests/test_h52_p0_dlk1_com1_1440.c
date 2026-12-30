#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H52-DLK-03: ReadFile/WriteFile RetireObjPin + TerminateThread ---- */
typedef struct { HANDLE h; HANDLE started; } PipeBlkCtx;
static DWORD WINAPI blk_read_proc(void *p) {
    PipeBlkCtx *c = (PipeBlkCtx *)p;
    char buf[64];
    DWORD nr = 0;
    SetEvent(c->started);
    ReadFile(c->h, buf, sizeof(buf), &nr, NULL);
    return 0;
}
static DWORD WINAPI blk_write_proc(void *p) {
    PipeBlkCtx *c = (PipeBlkCtx *)p;
    char buf[4096];
    memset(buf, 'A', sizeof(buf));
    DWORD nw = 0;
    SetEvent(c->started);
    for (;;) {
        if (!WriteFile(c->h, buf, sizeof(buf), &nw, NULL)) break;
    }
    return 0;
}
static void test_file_rw_term(void) {
    /* Fast path: regular file 0-byte read/write and invalid-buffer error codes */
    char tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    GetTempFileNameA(tmp, "h52", 0, path);
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHK(hf != INVALID_HANDLE_VALUE, "CreateFileA failed (%lu)", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD n = 123;
        CHK(WriteFile(hf, "hello", 5, &n, NULL) && n == 5, "WriteFile reg failed");
        n = 99;
        CHK(WriteFile(hf, "x", 0, &n, NULL) && n == 0, "WriteFile 0-byte failed");
        SetLastError(0);
        CHK(!WriteFile(hf, (const void *)(uintptr_t)0x1000, 16, &n, NULL) &&
            GetLastError() == ERROR_INVALID_USER_BUFFER, "WriteFile bad buf err=%lu", GetLastError());
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        char rb[16] = {0};
        CHK(ReadFile(hf, rb, 5, &n, NULL) && n == 5 && memcmp(rb, "hello", 5) == 0, "ReadFile reg failed");
        n = 99;
        CHK(ReadFile(hf, rb, 0, &n, NULL) && n == 0, "ReadFile 0-byte failed");
        SetLastError(0);
        CHK(!ReadFile(hf, (void *)(uintptr_t)0x1000, 16, &n, NULL) &&
            GetLastError() == ERROR_NOACCESS, "ReadFile bad buf err=%lu", GetLastError());
        CloseHandle(hf);
    }
    DeleteFileA(path);

    /* TerminateThread mid-blocking ReadFile and mid-blocking WriteFile on anonymous pipe */
    for (int iter = 0; iter < 4; iter++) {
        HANDLE hr = NULL, hw = NULL;
        CHK(CreatePipe(&hr, &hw, NULL, 4096), "CreatePipe failed");
        HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
        PipeBlkCtx rc = { hr, ev1 };
        HANDLE tr = CreateThread(NULL, 0, blk_read_proc, &rc, 0, NULL);
        CHK(tr != NULL, "CreateThread read failed");
        WaitForSingleObject(ev1, 2000);
        Sleep(15);
        CHK(TerminateThread(tr, 7), "TerminateThread read failed");
        CHK(WaitForSingleObject(tr, 3000) == WAIT_OBJECT_0, "join terminated read thread");
        CloseHandle(tr);
        CloseHandle(ev1);

        HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        PipeBlkCtx wc = { hw, ev2 };
        HANDLE tw = CreateThread(NULL, 0, blk_write_proc, &wc, 0, NULL);
        CHK(tw != NULL, "CreateThread write failed");
        WaitForSingleObject(ev2, 2000);
        Sleep(15);
        CHK(TerminateThread(tw, 8), "TerminateThread write failed");
        CHK(WaitForSingleObject(tw, 3000) == WAIT_OBJECT_0, "join terminated write thread");
        CloseHandle(tw);
        CloseHandle(ev2);

        CloseHandle(hw);
        CloseHandle(hr);
    }
}

/* ---- 2. H52-DLK-06 & H52-DLK-05 (ws2_32_afd + ws2_32_dns) ---- */
typedef struct { SOCKET s[20]; int n; HANDLE started; } PollCtx;
static DWORD WINAPI blk_poll_proc(void *p) {
    PollCtx *c = (PollCtx *)p;
    WSAPOLLFD fds[20];
    for (int i = 0; i < c->n; i++) {
        fds[i].fd = c->s[i];
        fds[i].events = POLLRDNORM;
        fds[i].revents = 0;
    }
    SetEvent(c->started);
    WSAPoll(fds, (ULONG)c->n, 60000);
    return 0;
}
static void test_afd_and_dns(void) {
    WSADATA wd;
    CHK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    /* >16 sockets exercises heap afd_probe_batch + TerminateThread unwind */
    PollCtx pc;
    pc.n = 18;
    pc.started = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < pc.n; i++) {
        pc.s[i] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHK(pc.s[i] != INVALID_SOCKET, "socket %d failed", i);
    }
    HANDLE tp = CreateThread(NULL, 0, blk_poll_proc, &pc, 0, NULL);
    CHK(tp != NULL, "CreateThread poll failed");
    WaitForSingleObject(pc.started, 2000);
    Sleep(20);
    CHK(TerminateThread(tp, 9), "TerminateThread poll failed");
    CHK(WaitForSingleObject(tp, 3000) == WAIT_OBJECT_0, "join terminated poll thread");
    CloseHandle(tp);
    CloseHandle(pc.started);

    /* Subsequent poll + close must work without leak or deadlock */
    WSAPOLLFD one = { pc.s[0], POLLRDNORM, 0 };
    CHK(WSAPoll(&one, 1, 0) == 0, "immediate WSAPoll after terminate");
    for (int i = 0; i < pc.n; i++) closesocket(pc.s[i]);

    /* Async GetAddrInfoExW (ws2_32_dns.cpp narrowed NoStop/NoSuspend) */
    HMODULE hws = LoadLibraryA("ws2_32.dll");
    typedef INT (WSAAPI *pGetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const void *, void **,
                                          void *, LPOVERLAPPED, void *, LPHANDLE);
    typedef VOID (WSAAPI *pFreeAddrInfoExW)(void *);
    pGetAddrInfoExW fnGai = hws ? (pGetAddrInfoExW)GetProcAddress(hws, "GetAddrInfoExW") : NULL;
    pFreeAddrInfoExW fnFree = hws ? (pFreeAddrInfoExW)GetProcAddress(hws, "FreeAddrInfoExW") : NULL;
    if (fnGai && fnFree) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        void *res = NULL;
        HANDLE cancel = NULL;
        INT r = fnGai(L"localhost", L"80", 0 /* NS_ALL */, NULL, NULL, &res, NULL, &ov, NULL, &cancel);
        if (r == WSA_IO_PENDING) {
            CHK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "GetAddrInfoExW event wait");
            r = (INT)ov.Internal;
        }
        CHK(r == 0 && res != NULL, "GetAddrInfoExW localhost r=%d res=%p", r, res);
        if (res) fnFree(res);
        CloseHandle(ov.hEvent);
    }
    WSACleanup();
}

/* ---- 3. H52-DLK-01: WinHTTP HostSlots::acquire + TerminateThread ---- */
typedef struct {
    SOCKET srv;
    HANDLE ready;
    HANDLE release_first;
    volatile LONG accepted;
    volatile LONG stop;
    USHORT port;
} MiniHttpSrv;

static DWORD WINAPI http_srv_proc(void *p) {
    MiniHttpSrv *s = (MiniHttpSrv *)p;
    SetEvent(s->ready);
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        SOCKET c = accept(s->srv, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        LONG idx = InterlockedIncrement(&s->accepted);
        char req[512];
        recv(c, req, sizeof(req), 0);
        if (idx == 1) WaitForSingleObject(s->release_first, 5000);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        send(c, resp, (int)strlen(resp), 0);
        shutdown(c, SD_SEND);
        closesocket(c);
    }
    return 0;
}
typedef struct {
    HMODULE hwh;
    void *hSess;
    USHORT port;
    HANDLE started;
    BOOL ok;
} HttpCliCtx;

typedef void * (WINAPI *pWinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef BOOL   (WINAPI *pWinHttpSetOption)(void *, DWORD, void *, DWORD);
typedef void * (WINAPI *pWinHttpConnect)(void *, LPCWSTR, WORD, DWORD);
typedef void * (WINAPI *pWinHttpOpenRequest)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL   (WINAPI *pWinHttpSendRequest)(void *, LPCWSTR, DWORD, void *, DWORD, DWORD, DWORD_PTR);
typedef BOOL   (WINAPI *pWinHttpReceiveResponse)(void *, void *);
typedef BOOL   (WINAPI *pWinHttpCloseHandle)(void *);

static DWORD WINAPI http_cli_proc(void *p) {
    HttpCliCtx *c = (HttpCliCtx *)p;
    pWinHttpConnect fnConn = (pWinHttpConnect)GetProcAddress(c->hwh, "WinHttpConnect");
    pWinHttpOpenRequest fnReq = (pWinHttpOpenRequest)GetProcAddress(c->hwh, "WinHttpOpenRequest");
    pWinHttpSendRequest fnSend = (pWinHttpSendRequest)GetProcAddress(c->hwh, "WinHttpSendRequest");
    pWinHttpReceiveResponse fnRecv = (pWinHttpReceiveResponse)GetProcAddress(c->hwh, "WinHttpReceiveResponse");
    pWinHttpCloseHandle fnClose = (pWinHttpCloseHandle)GetProcAddress(c->hwh, "WinHttpCloseHandle");
    void *hc = fnConn(c->hSess, L"127.0.0.1", c->port, 0);
    void *hr = hc ? fnReq(hc, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
    SetEvent(c->started);
    if (hr && fnSend(hr, NULL, 0, NULL, 0, 0, 0) && fnRecv(hr, NULL)) c->ok = TRUE;
    else fprintf(stderr, "http_cli_proc failed err=%lu hr=%p\n", (unsigned long)GetLastError(), hr);
    if (hr) fnClose(hr);
    if (hc) fnClose(hc);
    return 0;
}
static void test_http_slots_term(void) {
    HMODULE hwh = LoadLibraryA("winhttp.dll");
    CHK(hwh != NULL, "LoadLibrary winhttp failed");
    if (!hwh) return;
    pWinHttpOpen fnOpen = (pWinHttpOpen)GetProcAddress(hwh, "WinHttpOpen");
    pWinHttpSetOption fnOpt = (pWinHttpSetOption)GetProcAddress(hwh, "WinHttpSetOption");
    pWinHttpCloseHandle fnClose = (pWinHttpCloseHandle)GetProcAddress(hwh, "WinHttpCloseHandle");
    if (!fnOpen || !fnOpt || !fnClose) return;

    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHK(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(srv, 8) == 0, "http test srv bind/listen");
    int slen = sizeof(sa);
    getsockname(srv, (struct sockaddr *)&sa, &slen);
    USHORT port = ntohs(sa.sin_port);

    MiniHttpSrv ms = { srv, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0, port };
    HANDLE tsrv = CreateThread(NULL, 0, http_srv_proc, &ms, 0, NULL);
    WaitForSingleObject(ms.ready, 2000);

    void *hSess = fnOpen(L"h52-test", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
    CHK(hSess != NULL, "WinHttpOpen failed");
    DWORD maxc = 1;
    CHK(fnOpt(hSess, 73 /* WINHTTP_OPTION_MAX_CONNS_PER_SERVER */, &maxc, sizeof(maxc)), "set MAX_CONNS_PER_SERVER=1");

    /* Client 1 holds the single origin slot */
    HttpCliCtx c1 = { hwh, hSess, port, CreateEventA(NULL, TRUE, FALSE, NULL), FALSE };
    HANDLE t1 = CreateThread(NULL, 0, http_cli_proc, &c1, 0, NULL);
    for (int i = 0; i < 100 && ms.accepted < 1; i++) Sleep(10);
    CHK(ms.accepted == 1, "client 1 did not reach server");

    /* Client 2 blocks in HostSlots::acquire -> TerminateThread it! */
    HttpCliCtx c2 = { hwh, hSess, port, CreateEventA(NULL, TRUE, FALSE, NULL), FALSE };
    HANDLE t2 = CreateThread(NULL, 0, http_cli_proc, &c2, 0, NULL);
    WaitForSingleObject(c2.started, 2000);
    Sleep(50);
    CHK(TerminateThread(t2, 11), "TerminateThread http waiter failed");
    CHK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "join terminated http waiter");
    CloseHandle(t2);
    CloseHandle(c2.started);

    /* Client 3 waits for the slot; releasing client 1 must wake client 3 cleanly (no UAF/deadlock!) */
    HttpCliCtx c3 = { hwh, hSess, port, CreateEventA(NULL, TRUE, FALSE, NULL), FALSE };
    HANDLE t3 = CreateThread(NULL, 0, http_cli_proc, &c3, 0, NULL);
    WaitForSingleObject(c3.started, 2000);
    Sleep(30);
    SetEvent(ms.release_first);
    CHK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0 && c1.ok, "client 1 failed");
    CHK(WaitForSingleObject(t3, 5000) == WAIT_OBJECT_0 && c3.ok, "client 3 failed after waiter termination");
    CloseHandle(t1); CloseHandle(c1.started);
    CloseHandle(t3); CloseHandle(c3.started);
    InterlockedExchange(&ms.stop, 1);
    closesocket(srv);
    WaitForSingleObject(tsrv, 3000);
    CloseHandle(tsrv);
    CloseHandle(ms.ready);
    CloseHandle(ms.release_first);
    fnClose(hSess);
    WSACleanup();
}

/* ---- 4. H52-COM-01: webservices WsAcceptChannel NetPipe + TerminateThread ---- */
typedef struct { ULONG length; WCHAR *chars; } WS_STR;
typedef struct { WS_STR url; void *headers; ULONG headerCount; void *ext; ULONG extCount; } WS_EA;
typedef HRESULT (WINAPI *pWsCreateListener)(DWORD, DWORD, const void *, ULONG, const void *, void **, void *);
typedef HRESULT (WINAPI *pWsOpenListener)(void *, const WS_STR *, void *, void *);
typedef HRESULT (WINAPI *pWsCreateChannelForListener)(void *, const void *, ULONG, void **, void *);
typedef HRESULT (WINAPI *pWsAcceptChannel)(void *, void *, void *, void *);
typedef HRESULT (WINAPI *pWsCloseListener)(void *, void *, void *);
typedef void    (WINAPI *pWsFreeListener)(void *);
typedef void    (WINAPI *pWsFreeChannel)(void *);
typedef HRESULT (WINAPI *pWsCloseChannel)(void *, void *, void *);
typedef HRESULT (WINAPI *pWsCreateChannel)(DWORD, DWORD, const void *, ULONG, const void *, void **, void *);
typedef HRESULT (WINAPI *pWsOpenChannel)(void *, const WS_EA *, void *, void *);

typedef struct {
    pWsAcceptChannel fnAccept;
    void *listener;
    void *ch;
    HANDLE started;
    HRESULT hr;
} WsAccCtx;
static DWORD WINAPI ws_acc_proc(void *p) {
    WsAccCtx *c = (WsAccCtx *)p;
    SetEvent(c->started);
    c->hr = c->fnAccept(c->listener, c->ch, NULL, NULL);
    return 0;
}
static void test_ws_netpipe_accept_term(void) {
    HMODULE h = LoadLibraryA("webservices.dll");
    CHK(h != NULL, "LoadLibrary webservices failed");
    if (!h) return;
    pWsCreateListener fnCreateL = (pWsCreateListener)GetProcAddress(h, "WsCreateListener");
    pWsOpenListener fnOpenL = (pWsOpenListener)GetProcAddress(h, "WsOpenListener");
    pWsCreateChannelForListener fnCreateChL = (pWsCreateChannelForListener)GetProcAddress(h, "WsCreateChannelForListener");
    pWsAcceptChannel fnAccept = (pWsAcceptChannel)GetProcAddress(h, "WsAcceptChannel");
    pWsCloseListener fnCloseL = (pWsCloseListener)GetProcAddress(h, "WsCloseListener");
    pWsFreeListener fnFreeL = (pWsFreeListener)GetProcAddress(h, "WsFreeListener");
    pWsFreeChannel fnFreeCh = (pWsFreeChannel)GetProcAddress(h, "WsFreeChannel");
    pWsCloseChannel fnCloseCh = (pWsCloseChannel)GetProcAddress(h, "WsCloseChannel");
    pWsCreateChannel fnCreateCh = (pWsCreateChannel)GetProcAddress(h, "WsCreateChannel");
    pWsOpenChannel fnOpenCh = (pWsOpenChannel)GetProcAddress(h, "WsOpenChannel");
    if (!fnCreateL || !fnOpenL || !fnCreateChL || !fnAccept) return;

    void *listener = NULL;
    /* WS_CHANNEL_TYPE_DUPLEX_SESSION = 0x07, WS_NAMEDPIPE_CHANNEL_BINDING = 4 */
    HRESULT hr = fnCreateL(0x07, 4, NULL, 0, NULL, &listener, NULL);
    CHK(SUCCEEDED(hr) && listener, "WsCreateListener netpipe hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !listener) return;
    WCHAR urlBuf[128];
    int ulen = swprintf(urlBuf, 128, L"net.pipe://localhost/h52_test_%lu", (unsigned long)GetCurrentProcessId());
    WS_STR url = { (ULONG)ulen, urlBuf };
    hr = fnOpenL(listener, &url, NULL, NULL);
    CHK(SUCCEEDED(hr), "WsOpenListener netpipe hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        void *ch1 = NULL;
        hr = fnCreateChL(listener, NULL, 0, &ch1, NULL);
        CHK(SUCCEEDED(hr) && ch1, "WsCreateChannelForListener 1 hr=0x%lx", (unsigned long)hr);
        if (ch1) {
            WsAccCtx ac = { fnAccept, listener, ch1, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL };
            HANDLE ta = CreateThread(NULL, 0, ws_acc_proc, &ac, 0, NULL);
            WaitForSingleObject(ac.started, 2000);
            Sleep(40);
            CHK(TerminateThread(ta, 12), "TerminateThread WsAcceptChannel failed");
            CHK(WaitForSingleObject(ta, 3000) == WAIT_OBJECT_0, "join terminated WsAcceptChannel");
            CloseHandle(ta);
            CloseHandle(ac.started);
            fnCloseCh(ch1, NULL, NULL);
            fnFreeCh(ch1);
        }
        /* Now verify a fresh accept + client connect works cleanly! */
        void *ch2 = NULL, *cli = NULL;
        hr = fnCreateChL(listener, NULL, 0, &ch2, NULL);
        HRESULT hr2 = fnCreateCh(0x07, 4, NULL, 0, NULL, &cli, NULL);
        CHK(SUCCEEDED(hr) && SUCCEEDED(hr2) && ch2 && cli, "create ch2/cli hr=0x%lx hr2=0x%lx", (unsigned long)hr, (unsigned long)hr2);
        if (ch2 && cli) {
            WsAccCtx ac2 = { fnAccept, listener, ch2, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL };
            HANDLE ta2 = CreateThread(NULL, 0, ws_acc_proc, &ac2, 0, NULL);
            WaitForSingleObject(ac2.started, 2000);
            Sleep(20);
            WS_EA ea;
            memset(&ea, 0, sizeof(ea));
            ea.url = url;
            HRESULT hro = fnOpenCh(cli, &ea, NULL, NULL);
            CHK(SUCCEEDED(hro), "WsOpenChannel netpipe hr=0x%lx", (unsigned long)hro);
            CHK(WaitForSingleObject(ta2, 5000) == WAIT_OBJECT_0 && SUCCEEDED(ac2.hr),
                "WsAcceptChannel 2 after terminate hr=0x%lx", (unsigned long)ac2.hr);
            CloseHandle(ta2);
            CloseHandle(ac2.started);
            fnCloseCh(cli, NULL, NULL); fnFreeCh(cli);
            fnCloseCh(ch2, NULL, NULL); fnFreeCh(ch2);
        }
        fnCloseL(listener, NULL, NULL);
    }
    fnFreeL(listener);
}

/* ---- 5. H52-DLK-05 / threadpool: >63 waits + DeleteTimerQueueEx ---- */
static void CALLBACK dummy_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res) {
    (void)inst; (void)ctx; (void)wait; (void)res;
}
static void CALLBACK dummy_tq_cb(PVOID ctx, BOOLEAN fired) {
    (void)fired;
    HANDLE ev = (HANDLE)ctx;
    if (ev) WaitForSingleObject(ev, 2000);
}
typedef struct { HANDLE q; HANDLE started; } DelTqCtx;
static DWORD WINAPI del_tq_proc(void *p) {
    DelTqCtx *c = (DelTqCtx *)p;
    SetEvent(c->started);
    DeleteTimerQueueEx(c->q, INVALID_HANDLE_VALUE);
    return 0;
}
static void test_threadpool_waits_and_tq(void) {
    /* >63 waits to trigger waiter_spawning + wq_spawn_waiters */
    enum { NWAITS = 70 };
    HANDLE evs[NWAITS];
    PTP_WAIT ws[NWAITS];
    for (int i = 0; i < NWAITS; i++) {
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        ws[i] = CreateThreadpoolWait(dummy_wait_cb, NULL, NULL);
        CHK(evs[i] && ws[i], "create tp wait %d", i);
        if (ws[i] && evs[i]) SetThreadpoolWait(ws[i], evs[i], NULL);
    }
    for (int i = 0; i < NWAITS; i++) {
        if (ws[i]) { SetThreadpoolWait(ws[i], NULL, NULL); CloseThreadpoolWait(ws[i]); }
        if (evs[i]) CloseHandle(evs[i]);
    }

    /* DeleteTimerQueueEx empty (!live) + active + TerminateThread mid-DeleteTimerQueueEx */
    HANDLE q0 = CreateTimerQueue();
    CHK(q0 != NULL, "CreateTimerQueue 0");
    CHK(DeleteTimerQueueEx(q0, INVALID_HANDLE_VALUE), "DeleteTimerQueueEx empty");

    HANDLE q1 = CreateTimerQueue();
    HANDLE blk = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t1 = NULL;
    CHK(CreateTimerQueueTimer(&t1, q1, dummy_tq_cb, blk, 10, 0, WT_EXECUTEONLYONCE), "CreateTimerQueueTimer");
    Sleep(30);
    DelTqCtx dc = { q1, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE td = CreateThread(NULL, 0, del_tq_proc, &dc, 0, NULL);
    WaitForSingleObject(dc.started, 2000);
    Sleep(20);
    CHK(TerminateThread(td, 13), "TerminateThread DeleteTimerQueueEx");
    CHK(WaitForSingleObject(td, 3000) == WAIT_OBJECT_0, "join terminated DeleteTimerQueueEx");
    CloseHandle(td);
    CloseHandle(dc.started);
    SetEvent(blk);
    Sleep(30);
    CloseHandle(blk);
}

/* ---- 6. H52-DLK-04 (winmm_midi), H52-DLK-07 (devenum), H52-COM-02 (wmvcore), H52-DLK-05 (orpc, ktm) ---- */
static DWORD CALLBACK cm_cb_dummy(void *h, void *ctx, DWORD act, void *ev, DWORD sz) {
    (void)h; (void)ctx; (void)act; (void)ev; (void)sz;
    return 0;
}
typedef struct {
    HANDLE rm;
    HANDLE started;
} KtmWaitCtx;
typedef BOOL (WINAPI *pGetNotifRM)(HANDLE, void *, ULONG, DWORD, ULONG *, LPOVERLAPPED);
static DWORD WINAPI ktm_wait_proc(void *p) {
    KtmWaitCtx *c = (KtmWaitCtx *)p;
    HMODULE hk = LoadLibraryA("ktmw32.dll");
    pGetNotifRM fn = hk ? (pGetNotifRM)GetProcAddress(hk, "GetNotificationResourceManager") : NULL;
    char buf[128];
    ULONG ret = 0;
    SetEvent(c->started);
    if (fn) fn(c->rm, buf, sizeof(buf), INFINITE, &ret, NULL);
    return 0;
}
typedef struct {
    IStream *stm;
    HANDLE ready;
    HANDLE done;
    HRESULT hr;
} StaMtaCtx;
static DWORD WINAPI sta_call_mta_proc(void *p) {
    StaMtaCtx *c = (StaMtaCtx *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IUnknown *u = NULL;
    c->hr = CoGetInterfaceAndReleaseStream(c->stm, &IID_IUnknown, (void **)&u);
    if (SUCCEEDED(c->hr) && u) {
        u->lpVtbl->AddRef(u);
        u->lpVtbl->Release(u);
        u->lpVtbl->Release(u);
    }
    CoUninitialize();
    SetEvent(c->done);
    return 0;
}
static void test_misc_subsystems(void) {
    /* winmm midiInClose invalid handle sanity */
    HMODULE hwm = LoadLibraryA("winmm.dll");
    if (hwm) {
        typedef UINT (WINAPI *pMidiInClose)(HANDLE);
        pMidiInClose fn = (pMidiInClose)GetProcAddress(hwm, "midiInClose");
        if (fn) CHK(fn((HANDLE)(uintptr_t)0x1234) == 5 /* MMSYSERR_INVALHANDLE */, "midiInClose invalid");
    }

    /* devenum CM_Register_Notification + CM_Unregister_Notification */
    HMODULE hcfg = LoadLibraryA("cfgmgr32.dll");
    if (hcfg) {
        typedef DWORD (WINAPI *pCmReg)(void *, void *, void *, HANDLE *);
        typedef DWORD (WINAPI *pCmUnreg)(HANDLE);
        pCmReg fnReg = (pCmReg)GetProcAddress(hcfg, "CM_Register_Notification");
        pCmUnreg fnUnreg = (pCmUnreg)GetProcAddress(hcfg, "CM_Unregister_Notification");
        if (fnReg && fnUnreg) {
            struct { DWORD cbSize, Flags; int FilterType; DWORD Reserved; WCHAR pad[200]; } flt;
            memset(&flt, 0, sizeof(flt));
            flt.cbSize = sizeof(flt);
            flt.Flags = 1; /* CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES */
            flt.FilterType = 0; /* CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE */
            HANDLE hn = NULL;
            DWORD cr = fnReg(&flt, NULL, (void *)cm_cb_dummy, &hn);
            CHK(cr == 0 && hn != NULL, "CM_Register_Notification cr=%lu", (unsigned long)cr);
            if (hn) CHK(fnUnreg(hn) == 0, "CM_Unregister_Notification failed");
        }
    }

    /* ktm_internal.h RmRefGuard + TerminateThread mid-GetNotificationResourceManager */
    HMODULE hk = LoadLibraryA("ktmw32.dll");
    if (hk) {
        typedef HANDLE (WINAPI *pCreateTM)(void *, LPCWSTR, ULONG, ULONG);
        typedef HANDLE (WINAPI *pCreateRM)(void *, LPGUID, DWORD, HANDLE, LPCWSTR);
        pCreateTM fnTM = (pCreateTM)GetProcAddress(hk, "CreateTransactionManager");
        pCreateRM fnRM = (pCreateRM)GetProcAddress(hk, "CreateResourceManager");
        if (fnTM && fnRM) {
            HANDLE tm = fnTM(NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
            CHK(tm != INVALID_HANDLE_VALUE && tm != NULL, "CreateTransactionManager failed");
            if (tm && tm != INVALID_HANDLE_VALUE) {
                GUID g = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
                HANDLE rm = fnRM(NULL, &g, 1 /* RESOURCE_MANAGER_VOLATILE */, tm, L"h52_rm");
                CHK(rm != INVALID_HANDLE_VALUE && rm != NULL, "CreateResourceManager failed");
                if (rm && rm != INVALID_HANDLE_VALUE) {
                    KtmWaitCtx kc = { rm, CreateEventA(NULL, TRUE, FALSE, NULL) };
                    HANDLE tk = CreateThread(NULL, 0, ktm_wait_proc, &kc, 0, NULL);
                    WaitForSingleObject(kc.started, 2000);
                    Sleep(20);
                    CHK(TerminateThread(tk, 14), "TerminateThread KTM RM wait");
                    CHK(WaitForSingleObject(tk, 3000) == WAIT_OBJECT_0, "join terminated KTM wait");
                    CloseHandle(tk);
                    CloseHandle(kc.started);
                    CloseHandle(rm);
                }
                CloseHandle(tm);
            }
        }
    }

    /* orpc.cpp: STA -> MTA call_sta (narrowed NoSuspend) */
    HRESULT hrco = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(hrco)) {
        IStream *mem = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &mem)) && mem) {
            IStream *marsh = NULL;
            if (SUCCEEDED(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)mem, &marsh)) && marsh) {
                StaMtaCtx sc = { marsh, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL };
                HANDLE ts = CreateThread(NULL, 0, sta_call_mta_proc, &sc, 0, NULL);
                CHK(WaitForSingleObject(sc.done, 5000) == WAIT_OBJECT_0 && SUCCEEDED(sc.hr),
                    "STA->MTA orpc::call_sta hr=0x%lx", (unsigned long)sc.hr);
                WaitForSingleObject(ts, 3000);
                CloseHandle(ts);
                CloseHandle(sc.done);
            }
            mem->lpVtbl->Release(mem);
        }
        CoUninitialize();
    }

    /* wmvcore.cpp: WMCreateReader + Open (exercises RpcWorker::call with heap RpcJob) */
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    if (hwmv) {
        typedef HRESULT (WINAPI *pWMCreateReader)(IUnknown *, DWORD, void **);
        pWMCreateReader fn = (pWMCreateReader)GetProcAddress(hwmv, "WMCreateReader");
        if (fn) {
            IUnknown *rdr = NULL;
            HRESULT hr = fn(NULL, 0, (void **)&rdr);
            CHK(SUCCEEDED(hr) && rdr != NULL, "WMCreateReader hr=0x%lx", (unsigned long)hr);
            if (rdr) rdr->lpVtbl->Release(rdr);
        }
    }
}

int main(void) {
    test_file_rw_term();
    test_afd_and_dns();
    test_http_slots_term();
    test_ws_netpipe_accept_term();
    test_threadpool_waits_and_tq();
    test_misc_subsystems();
    if (g_fail) {
        fprintf(stderr, "TEST_H52_P0_DLK1_COM1_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H52_P0_DLK1_COM1_1440 OK\n");
    return 0;
}
