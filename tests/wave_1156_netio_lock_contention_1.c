/*
 * wave_1156_netio_lock_contention_1.c — Network & I/O Lock Contention, Deadlock, UAF & Reliability
 * regression & stress tests (13 fixes):
 *   1. iphlpapi start_monitor concurrent startup (3-state monitor_state, no AB-BA deadlock).
 *   2. iphlpapi NotifyAddrChange / NotifyRouteChange / CancelIPChangeNotify outside note_lock + barrier.
 *   3. iphlpapi IcmpSendEcho2 invalid-event ERROR_INVALID_HANDLE, IcmpCloseHandle cancel_fd wakeup +
 *      no reply-buffer UAF, APC echo_job free & TerminateThread safety.
 *   4. ws2_32_afd IOCTL_AFD_POLL userspace-latched readiness re-check under s->m.
 *   5. ws2_32 TransmitFile 64 KiB reactor slicing fairness across concurrent sockets.
 *   6. ws2_32 defer_release coalesced eventfd wakeup under high close churn.
 *   7. dirwatch TerminateThread safety (finished-thread APC guard, watcher thread stays alive).
 *   8. dirwatch CancelIoEx / CloseHandle completion barrier (no OVERLAPPED / IO_STATUS_BLOCK UAF).
 *   9. winhttp concurrent credentials + sync WebSocket send_frag serialization (valid RFC 6455 wire).
 *  10. wininet concurrent URL cache commits/reads/deletes (g_cache_mu released before index.dat fsync).
 *  11. http tt_http_worker async WinHTTP callback serialization & clean close.
 *  12. httpapi O(1) g_conns lookup under 64 concurrent keep-alive connections.
 *  13. file console_read / sync read cancellation responsiveness (CancelSynchronousIo).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winternl.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <winhttp.h>
#include <http.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt " (err=%lu wsa=%d)\n", \
                __LINE__, ##__VA_ARGS__, GetLastError(), WSAGetLastError()); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ---- helpers ---- */
static void make_tcp_pair(SOCKET *cli, SOCKET *srv)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    int len = sizeof sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&sa, sizeof sa) == 0, "bind pair");
    CHECK(listen(l, 4) == 0, "listen pair");
    CHECK(getsockname(l, (struct sockaddr *)&sa, &len) == 0, "getsockname pair");
    *cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(*cli, (struct sockaddr *)&sa, sizeof sa) == 0, "connect pair");
    *srv = accept(l, NULL, NULL);
    CHECK(*srv != INVALID_SOCKET, "accept pair");
    closesocket(l);
}

static int recv_all(SOCKET s, void *p, int n)
{
    char *b = (char *)p;
    while (n > 0) {
        int k = recv(s, b, n, 0);
        if (k <= 0) return 0;
        b += k;
        n -= k;
    }
    return 1;
}

static int send_all(SOCKET s, const void *p, int n)
{
    const char *b = (const char *)p;
    while (n > 0) {
        int k = send(s, b, n, 0);
        if (k <= 0) return 0;
        b += k;
        n -= k;
    }
    return 1;
}

/* ==================================================================
 * 1 & 2. iphlpapi: start_monitor concurrency + CancelIPChangeNotify outside note_lock + barrier
 * ================================================================== */
static DWORD WINAPI ip_notify_worker(void *arg)
{
    int tid = (int)(intptr_t)arg;
    for (int i = 0; i < 40; i++) {
        OVERLAPPED *ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!ov) continue;
        ov->hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE nh = NULL;
        DWORD rc = ((tid + i) & 1) ? NotifyRouteChange(&nh, ov) : NotifyAddrChange(&nh, ov);
        CHECK(rc == ERROR_IO_PENDING, "Notify*Change pending rc=%lu", rc);
        BOOL cr = CancelIPChangeNotify(ov);
        /* Once CancelIPChangeNotify returns, completion barrier guarantees ov is no longer touched. */
        if (cr) {
            CHECK(WaitForSingleObject(ov->hEvent, 2000) == WAIT_OBJECT_0, "CancelIPChangeNotify event");
            DWORD tr = 0;
            BOOL ok = GetOverlappedResult(nh, ov, &tr, FALSE);
            CHECK(!ok && GetLastError() == ERROR_OPERATION_ABORTED, "CancelIPChangeNotify aborted ok=%d err=%lu", ok, GetLastError());
        }
        CloseHandle(ov->hEvent);
        VirtualFree(ov, 0, MEM_RELEASE);
    }
    return 0;
}

static void test_iphlpapi_notify(void)
{
    HANDLE ths[8];
    for (int i = 0; i < 8; i++) {
        ths[i] = CreateThread(NULL, 0, ip_notify_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread ip_notify_worker");
    }
    DWORD w = WaitForMultipleObjects(8, ths, TRUE, 15000);
    CHECK(w == WAIT_OBJECT_0, "ip_notify_worker join w=%lu", w);
    for (int i = 0; i < 8; i++) CloseHandle(ths[i]);
}

/* ==================================================================
 * 3. iphlpapi: IcmpSendEcho2 invalid event + IcmpCloseHandle cancel/UAF + APC TerminateThread
 * ================================================================== */
static volatile LONG g_icmp_apc_ran = 0;
static void WINAPI icmp_apc_cb(PVOID ctx, PIO_STATUS_BLOCK iosb, ULONG reserved)
{
    (void)ctx; (void)iosb; (void)reserved;
    InterlockedIncrement(&g_icmp_apc_ran);
}

typedef struct {
    HANDLE icmp;
    HANDLE started;
    void *reply;
    DWORD reply_sz;
} icmp_term_ctx;

static DWORD WINAPI icmp_term_worker(void *arg)
{
    icmp_term_ctx *c = (icmp_term_ctx *)arg;
    char req[] = "term-echo";
    /* Use TEST-NET-1 (192.0.2.1) with a 10s timeout so echo stays in flight until IcmpCloseHandle */
    DWORD r = IcmpSendEcho2(c->icmp, NULL, (FARPROC)(void *)icmp_apc_cb, (PVOID)0x42,
                            inet_addr("192.0.2.1"), req, (WORD)sizeof req, NULL,
                            c->reply, c->reply_sz, 10000);
    (void)r;
    SetEvent(c->started);
    Sleep(30000);
    return 0;
}

static void test_icmp_safety(void)
{
    HANDLE h = IcmpCreateFile();
    CHECK(h != INVALID_HANDLE_VALUE, "IcmpCreateFile");
    if (h == INVALID_HANDLE_VALUE) return;

    char req[] = "ping-check";
    DWORD reply_sz = sizeof(ICMP_ECHO_REPLY) + sizeof req + 64;
    void *reply = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(reply != NULL, "VirtualAlloc icmp reply");

    /* 3a: invalid event handle -> immediate ERROR_INVALID_HANDLE (no hang / no ERROR_IO_PENDING) */
    SetLastError(0);
    DWORD r = IcmpSendEcho2(h, (HANDLE)(uintptr_t)0xdeadbeef, NULL, NULL,
                            htonl(INADDR_LOOPBACK), req, (WORD)sizeof req, NULL,
                            reply, reply_sz, 5000);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "IcmpSendEcho2 invalid event r=%lu err=%lu", r, GetLastError());

    /* non-event handle (mutex) -> ERROR_INVALID_HANDLE */
    HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
    SetLastError(0);
    r = IcmpSendEcho2(h, mtx, NULL, NULL, htonl(INADDR_LOOPBACK), req, (WORD)sizeof req,
                      NULL, reply, reply_sz, 5000);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "IcmpSendEcho2 mutex-as-event r=%lu err=%lu", r, GetLastError());
    CloseHandle(mtx);

    /* 3b: in-flight long-timeout async echo cancelled by IcmpCloseHandle promptly + free reply page */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    r = IcmpSendEcho2(h, ev, NULL, NULL, inet_addr("192.0.2.1"), req, (WORD)sizeof req,
                      NULL, reply, reply_sz, 15000);
    CHECK(r == 0 && GetLastError() == ERROR_IO_PENDING,
          "IcmpSendEcho2 async start r=%lu err=%lu", r, GetLastError());
    ULONGLONG t0 = GetTickCount64();
    CHECK(IcmpCloseHandle(h), "IcmpCloseHandle cancels in-flight echo");
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(dt < 4000, "IcmpCloseHandle woke ppoll quickly (dt=%llu ms)", (unsigned long long)dt);
    /* Immediately unmap reply buffer: any un-drained echo_thread write would fault here */
    VirtualFree(reply, 0, MEM_RELEASE);
    CloseHandle(ev);

    /* 3c: TerminateThread while APC echo is in flight -> no deadlock on finished thread */
    HANDLE h2 = IcmpCreateFile();
    CHECK(h2 != INVALID_HANDLE_VALUE, "IcmpCreateFile #2");
    void *reply2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    icmp_term_ctx tc = { h2, CreateEventW(NULL, TRUE, FALSE, NULL), reply2, reply_sz };
    HANDLE wt = CreateThread(NULL, 0, icmp_term_worker, &tc, 0, NULL);
    CHECK(wt != NULL, "CreateThread icmp_term_worker");
    CHECK(WaitForSingleObject(tc.started, 5000) == WAIT_OBJECT_0, "icmp_term_worker started");
    TerminateThread(wt, 1);
    WaitForSingleObject(wt, 5000);
    CloseHandle(wt);
    CloseHandle(tc.started);
    CHECK(IcmpCloseHandle(h2), "IcmpCloseHandle after TerminateThread");
    VirtualFree(reply2, 0, MEM_RELEASE);

    /* 3d: Normal loopback APC echo if host permits ICMP ping sockets (verifies echo_job APC free) */
    HANDLE h3 = IcmpCreateFile();
    if (h3 != INVALID_HANDLE_VALUE) {
        char sync_rep[sizeof(ICMP_ECHO_REPLY) + sizeof req + 64];
        DWORD sn = IcmpSendEcho(h3, htonl(INADDR_LOOPBACK), req, (WORD)sizeof req,
                                NULL, sync_rep, sizeof sync_rep, 1000);
        if (sn == 1) {
            g_icmp_apc_ran = 0;
            for (int k = 0; k < 5; k++) {
                r = IcmpSendEcho2(h3, NULL, (FARPROC)(void *)icmp_apc_cb, (PVOID)(uintptr_t)(k + 1),
                                  htonl(INADDR_LOOPBACK), req, (WORD)sizeof req,
                                  NULL, sync_rep, sizeof sync_rep, 2000);
                CHECK(r == 0 && GetLastError() == ERROR_IO_PENDING, "IcmpSendEcho2 APC #%d", k);
                CHECK(SleepEx(3000, TRUE) == WAIT_IO_COMPLETION, "IcmpSendEcho2 APC wait #%d", k);
            }
            CHECK(g_icmp_apc_ran == 5, "IcmpSendEcho2 APC ran %ld/5", g_icmp_apc_ran);
        }
        IcmpCloseHandle(h3);
    }
}

/* ==================================================================
 * 4. ws2_32_afd: IOCTL_AFD_POLL userspace-latched readiness race
 * ================================================================== */
#define AFD_POLL_READ        0x001
#define AFD_POLL_WRITE       0x004
#define AFD_POLL_HUP         0x008
#define AFD_POLL_RESET       0x010
#define AFD_POLL_CLOSE       0x020
#define AFD_POLL_CONNECT_ERR 0x100
#define IOCTL_AFD_POLL       0x12024
#pragma pack(push, 4)
typedef struct {
    LONGLONG timeout;
    ULONG count;
    BOOLEAN exclusive;
    struct { SOCKET s; int flags; int status; } e[2];
} AFD_POLL_PARAMS;
#pragma pack(pop)
#define AFD_POLL_SZ(n) ((ULONG)offsetof(AFD_POLL_PARAMS, e[n]))

typedef NTSTATUS (NTAPI *fn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *,
                                                   ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtOpenFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *,
                                        IO_STATUS_BLOCK *, ULONG, ULONG);

typedef struct {
    SOCKET s;
    HANDLE go;
} afd_racer_ctx;

static DWORD WINAPI afd_reset_racer(void *arg)
{
    afd_racer_ctx *c = (afd_racer_ctx *)arg;
    WaitForSingleObject(c->go, 5000);
    struct linger lg = { 1, 0 };
    setsockopt(c->s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg);
    closesocket(c->s);
    return 0;
}

static void test_afd_poll_latched(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtDeviceIoControlFile pIoctl = (fn_NtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    fn_NtOpenFile pOpen = (fn_NtOpenFile)(void *)GetProcAddress(nt, "NtOpenFile");
    CHECK(pIoctl && pOpen, "ntdll AFD procs");
    if (!pIoctl || !pOpen) return;

    UNICODE_STRING u;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE afd = NULL;
    WCHAR name[] = L"\\Device\\Afd\\Wave1156";
    u.Buffer = name;
    u.Length = (USHORT)(lstrlenW(name) * 2);
    u.MaximumLength = u.Length + 2;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    NTSTATUS st = pOpen(&afd, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(st == 0 && afd != NULL, "open \\Device\\Afd st=0x%lx", (unsigned long)st);
    if (st != 0 || !afd) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    /* Race IOCTL_AFD_POLL registration against peer RST / close across 30 iterations */
    for (int i = 0; i < 30; i++) {
        SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET;
        make_tcp_pair(&a, &b);
        HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
        afd_racer_ctx rc = { b, go };
        HANDLE th = CreateThread(NULL, 0, afd_reset_racer, &rc, 0, NULL);

        ResetEvent(ev);
        AFD_POLL_PARAMS in, out;
        memset(&in, 0, sizeof in);
        in.timeout = -50000000LL; /* 5s relative */
        in.count = 1;
        in.e[0].s = a;
        in.e[0].flags = AFD_POLL_READ | AFD_POLL_HUP | AFD_POLL_RESET;

        SetEvent(go);
        st = pIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_POLL_SZ(1), &out, AFD_POLL_SZ(1));
        if (st == 0x103 /* STATUS_PENDING */) {
            DWORD w = WaitForSingleObject(ev, 3000);
            CHECK(w == WAIT_OBJECT_0, "AFD_POLL iter %d missed readiness (w=%lu)", i, w);
            st = io.Status;
        }
        CHECK(st == 0 && out.count == 1 && (out.e[0].flags & (AFD_POLL_RESET | AFD_POLL_HUP | AFD_POLL_READ)),
              "AFD_POLL iter %d bad result st=0x%lx cnt=%lu flags=0x%x",
              i, (unsigned long)st, out.count, out.e[0].flags);

        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(go);
        closesocket(a);
    }
    CloseHandle(ev);
    CloseHandle(afd);
}

/* ==================================================================
 * 5. ws2_32: TransmitFile 64 KiB reactor slicing fairness
 * ================================================================== */
typedef struct {
    SOCKET s;
    DWORD total;
    DWORD got;
    uint32_t checksum;
} xmit_reader_ctx;

static DWORD WINAPI xmit_reader_thread(void *arg)
{
    xmit_reader_ctx *c = (xmit_reader_ctx *)arg;
    unsigned char buf[16384];
    DWORD got = 0;
    uint32_t sum = 0;
    while (got < c->total) {
        int want = (int)((c->total - got) < sizeof buf ? (c->total - got) : sizeof buf);
        int r = recv(c->s, (char *)buf, want, 0);
        if (r <= 0) break;
        for (int i = 0; i < r; i++) sum = (sum * 33u) ^ buf[i];
        got += (DWORD)r;
    }
    c->got = got;
    c->checksum = sum;
    return 0;
}

static void test_transmitfile_fairness(void)
{
    SOCKET c1, s1, c2, s2;
    make_tcp_pair(&c1, &s1);
    make_tcp_pair(&c2, &s2);

    GUID g_tf = WSAID_TRANSMITFILE;
    LPFN_TRANSMITFILE pTransmitFile = NULL;
    DWORD cb = 0;
    CHECK(WSAIoctl(c1, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_tf, sizeof g_tf,
                   &pTransmitFile, sizeof pTransmitFile, &cb, NULL, NULL) == 0 && pTransmitFile,
          "get TransmitFile");
    if (!pTransmitFile) { closesocket(c1); closesocket(s1); closesocket(c2); closesocket(s2); return; }

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"w56", 0, path);
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp file for TransmitFile");

    const DWORD FILE_SZ = 2u * 1024u * 1024u;
    unsigned char *chunk = (unsigned char *)malloc(65536);
    uint32_t expect_sum = 0;
    for (DWORD off = 0; off < FILE_SZ; off += 65536) {
        for (DWORD i = 0; i < 65536; i++) {
            unsigned char b = (unsigned char)(((off + i) * 131u) ^ ((off + i) >> 8));
            chunk[i] = b;
            expect_sum = (expect_sum * 33u) ^ b;
        }
        DWORD nw = 0;
        CHECK(WriteFile(hf, chunk, 65536, &nw, NULL) && nw == 65536, "write xmit file");
    }
    free(chunk);
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);

    xmit_reader_ctx rc = { s1, FILE_SZ, 0, 0 };
    HANDLE rth = CreateThread(NULL, 0, xmit_reader_thread, &rc, 0, NULL);

    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL ok = pTransmitFile(c1, hf, FILE_SZ, 0, &ov, NULL, 0);
    CHECK(!ok && WSAGetLastError() == WSA_IO_PENDING, "TransmitFile pends ok=%d", ok);

    /* Simultaneously exchange 32 overlapped ping/pongs on unrelated socket pair (c2, s2) */
    HANDLE ev_r = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 32; i++) {
        char tx[16], rx[16];
        sprintf(tx, "ping-%04d", i);
        WSABUF rb = { sizeof rx, rx };
        DWORD flags = 0, got = 0;
        OVERLAPPED rov;
        memset(&rov, 0, sizeof rov);
        rov.hEvent = ev_r;
        ResetEvent(ev_r);
        int rr = WSARecv(s2, &rb, 1, &got, &flags, &rov, NULL);
        CHECK(rr == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSARecv ping %d", i);
        CHECK(send_all(c2, tx, (int)strlen(tx) + 1), "send ping %d", i);
        if (rr != 0) {
            CHECK(WaitForSingleObject(ev_r, 5000) == WAIT_OBJECT_0, "ping %d recv wait", i);
            CHECK(WSAGetOverlappedResult(s2, &rov, &got, FALSE, &flags), "ping %d result", i);
        }
        CHECK(strcmp(tx, rx) == 0, "ping %d mismatch", i);
    }
    CloseHandle(ev_r);

    CHECK(WaitForSingleObject(ov.hEvent, 10000) == WAIT_OBJECT_0, "TransmitFile wait");
    DWORD sent = 0, fl = 0;
    CHECK(WSAGetOverlappedResult(c1, &ov, &sent, FALSE, &fl) && sent == FILE_SZ,
          "TransmitFile sent=%lu expect=%lu", sent, FILE_SZ);
    WaitForSingleObject(rth, 10000);
    CloseHandle(rth);
    CHECK(rc.got == FILE_SZ && rc.checksum == expect_sum,
          "TransmitFile data integrity got=%lu sum=0x%x expect=0x%x", rc.got, rc.checksum, expect_sum);

    CloseHandle(ov.hEvent);
    CloseHandle(hf);
    DeleteFileW(path);
    closesocket(c1); closesocket(s1);
    closesocket(c2); closesocket(s2);
}

/* ==================================================================
 * 6. ws2_32: defer_release coalesced eventfd wakeup under close churn
 * ================================================================== */
static DWORD WINAPI defer_release_churn_worker(void *arg)
{
    (void)arg;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 60; i++) {
        SOCKET a, b;
        make_tcp_pair(&a, &b);
        WSAEventSelect(a, ev, FD_READ | FD_CLOSE);
        char buf[16];
        WSABUF wb = { sizeof buf, buf };
        DWORD fl = 0;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        WSARecv(b, &wb, 1, NULL, &fl, &ov, NULL);
        closesocket(a);
        closesocket(b);
    }
    CloseHandle(ev);
    return 0;
}

static void test_defer_release_churn(void)
{
    HANDLE ths[4];
    for (int i = 0; i < 4; i++)
        ths[i] = CreateThread(NULL, 0, defer_release_churn_worker, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 15000) == WAIT_OBJECT_0, "defer_release churn join");
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
}

/* ==================================================================
 * 7 & 8. dirwatch: TerminateThread APC safety + CancelIoEx/CloseHandle completion UAF barrier
 * ================================================================== */
static void CALLBACK dw_dummy_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)err; (void)bytes; (void)ov;
}

typedef struct {
    HANDLE dir;
    HANDLE ready;
    OVERLAPPED ov;
    char buf[1024];
} dw_term_ctx;

static DWORD WINAPI dw_term_worker(void *arg)
{
    dw_term_ctx *c = (dw_term_ctx *)arg;
    memset(&c->ov, 0, sizeof c->ov);
    BOOL ok = ReadDirectoryChangesW(c->dir, c->buf, sizeof c->buf, FALSE,
                                    FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &c->ov, dw_dummy_apc);
    CHECK(ok, "ReadDirectoryChangesW in dw_term_worker");
    SetEvent(c->ready);
    Sleep(30000);
    return 0;
}

typedef struct {
    WCHAR dir[MAX_PATH];
    volatile LONG stop;
} dw_writer_ctx;

static DWORD WINAPI dw_writer_thread(void *arg)
{
    dw_writer_ctx *c = (dw_writer_ctx *)arg;
    int seq = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        WCHAR fp[MAX_PATH];
        wsprintfW(fp, L"%s\\f_%d.tmp", c->dir, seq++ & 15);
        HANDLE f = CreateFileW(fp, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(f, "x", 1, &nw, NULL);
            CloseHandle(f);
        }
        DeleteFileW(fp);
    }
    return 0;
}

static void test_dirwatch_safety(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%s\\w1156_dw_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    /* 7. TerminateThread while ReadDirectoryChangesW APC completion is triggered */
    HANDLE dh = CreateFileW(dir, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(dh != INVALID_HANDLE_VALUE, "open dirwatch dir");
    if (dh == INVALID_HANDLE_VALUE) { RemoveDirectoryW(dir); return; }

    dw_term_ctx *tc = (dw_term_ctx *)calloc(1, sizeof *tc);
    tc->dir = dh;
    tc->ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wt = CreateThread(NULL, 0, dw_term_worker, tc, 0, NULL);
    CHECK(WaitForSingleObject(tc->ready, 5000) == WAIT_OBJECT_0, "dw_term_worker ready");
    TerminateThread(wt, 1);
    WaitForSingleObject(wt, 5000);
    CloseHandle(wt);
    CloseHandle(tc->ready);

    /* Trigger inotify event targeting the terminated thread's pending APC request */
    WCHAR trig[MAX_PATH];
    wsprintfW(trig, L"%s\\trigger.txt", dir);
    HANDLE tf = CreateFileW(trig, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (tf != INVALID_HANDLE_VALUE) CloseHandle(tf);
    DeleteFileW(trig);
    Sleep(50);
    CloseHandle(dh);
    free(tc);

    /* Verify global dirwatch watcher thread is STILL alive (not deadlocked on terminated thread) */
    HANDLE dh2 = CreateFileW(dir, FILE_LIST_DIRECTORY,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(dh2 != INVALID_HANDLE_VALUE, "reopen dirwatch dir");
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    char nbuf[1024];
    CHECK(ReadDirectoryChangesW(dh2, nbuf, sizeof nbuf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL),
          "ReadDirectoryChangesW after TerminateThread");
    tf = CreateFileW(trig, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (tf != INVALID_HANDLE_VALUE) CloseHandle(tf);
    CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0,
          "dirwatch watcher thread still alive after TerminateThread");
    DeleteFileW(trig);
    CloseHandle(ov.hEvent);
    CloseHandle(dh2);

    /* 8. CancelIoEx / CloseHandle UAF barrier: unmap OVERLAPPED page immediately after cancel/close */
    dw_writer_ctx wc;
    lstrcpynW(wc.dir, dir, MAX_PATH);
    wc.stop = 0;
    HANDLE wth = CreateThread(NULL, 0, dw_writer_thread, &wc, 0, NULL);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int i = 0; i < 80; i++) {
        HANDLE d = CreateFileW(dir, FILE_LIST_DIRECTORY,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        if (d == INVALID_HANDLE_VALUE) continue;
        unsigned char *page = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        OVERLAPPED *pov = (OVERLAPPED *)page;
        void *pbuf = page + 4096;
        ResetEvent(ev);
        pov->hEvent = ev;
        if (ReadDirectoryChangesW(d, pbuf, 4096, FALSE,
                                  FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
                                  NULL, pov, NULL)) {
            if (i & 1) {
                CancelIoEx(d, pov);
                /* Must be safe to free OVERLAPPED immediately once CancelIoEx returns */
                VirtualFree(page, 0, MEM_RELEASE);
                CloseHandle(d);
            } else {
                CloseHandle(d);
                /* Must be safe to free OVERLAPPED immediately once CloseHandle returns */
                VirtualFree(page, 0, MEM_RELEASE);
            }
        } else {
            VirtualFree(page, 0, MEM_RELEASE);
            CloseHandle(d);
        }
    }

    InterlockedExchange(&wc.stop, 1);
    WaitForSingleObject(wth, 5000);
    CloseHandle(wth);
    CloseHandle(ev);
    for (int i = 0; i < 16; i++) {
        WCHAR fp[MAX_PATH];
        wsprintfW(fp, L"%s\\f_%d.tmp", dir, i);
        DeleteFileW(fp);
    }
    RemoveDirectoryW(dir);
}

/* ==================================================================
 * 9 & 11. winhttp + http: credentials race + sync WebSocket send_frag + async callback worker
 * ================================================================== */
static void ws_sha1(const unsigned char *m, size_t n, unsigned char out[20])
{
    unsigned h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    size_t total = ((n + 9 + 63) / 64) * 64;
    unsigned char *b = (unsigned char *)calloc(1, total);
    memcpy(b, m, n); b[n] = 0x80;
    unsigned long long bits = (unsigned long long)n * 8;
    for (int i = 0; i < 8; i++) b[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        unsigned w[80];
        for (int i = 0; i < 16; i++)
            w[i] = ((unsigned)b[off + 4 * i] << 24) | ((unsigned)b[off + 4 * i + 1] << 16) |
                   ((unsigned)b[off + 4 * i + 2] << 8) | b[off + 4 * i + 3];
        for (int i = 16; i < 80; i++) {
            unsigned x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = (x << 1) | (x >> 31);
        }
        unsigned a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            unsigned f, k;
            if (i < 20) { f = (bb & c) | (~bb & d); k = 0x5A827999; }
            else if (i < 40) { f = bb ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = bb ^ c ^ d; k = 0xCA62C1D6; }
            unsigned t = ((a << 5) | (a >> 27)) + f + e + k + w[i];
            e = d; d = c; c = (bb << 30) | (bb >> 2); bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++) out[4 * i + j] = (unsigned char)(h[i] >> (24 - 8 * j));
    free(b);
}

static void ws_b64(const unsigned char *p, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = ((unsigned)p[i] << 16) | (i + 1 < n ? (unsigned)p[i + 1] << 8 : 0) |
                     (i + 2 < n ? (unsigned)p[i + 2] : 0);
        out[o++] = t[v >> 18];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? t[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = 0;
}

typedef struct {
    SOCKET ls;
    int proto_errors;
    int frames_ok;
} ws_srv_ctx;

static DWORD WINAPI ws_validator_server(void *arg)
{
    ws_srv_ctx *sc = (ws_srv_ctx *)arg;
    SOCKET cs = accept(sc->ls, NULL, NULL);
    if (cs == INVALID_SOCKET) return 1;

    char req[4096];
    int got = 0;
    while (got < (int)sizeof req - 1) {
        int r = recv(cs, req + got, (int)sizeof req - 1 - got, 0);
        if (r <= 0) break;
        got += r;
        req[got] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    const char *k = strstr(req, "Sec-WebSocket-Key:");
    if (!k) k = strstr(req, "sec-websocket-key:");
    if (!k) { closesocket(cs); return 1; }
    k += 18;
    while (*k == ' ') k++;
    char key[128];
    int kl = 0;
    while (k[kl] && k[kl] != '\r' && k[kl] != '\n' && kl < 100) { key[kl] = k[kl]; kl++; }
    key[kl] = 0;

    char cat[256];
    sprintf(cat, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    unsigned char sha[20];
    char acc[64];
    ws_sha1((const unsigned char *)cat, strlen(cat), sha);
    ws_b64(sha, 20, acc);

    char resp[512];
    sprintf(resp,
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n\r\n", acc);
    send_all(cs, resp, (int)strlen(resp));

    /* Validate RFC 6455 framing state machine across every incoming frame */
    int in_frag = 0;
    unsigned char payload[1024];
    for (;;) {
        unsigned char h[2], mask[4];
        if (!recv_all(cs, h, 2)) break;
        int fin = (h[0] & 0x80) != 0;
        int op = h[0] & 0x0F;
        int masked = (h[1] & 0x80) != 0;
        int len = h[1] & 0x7F;
        if (len == 126) {
            unsigned char e[2];
            if (!recv_all(cs, e, 2)) break;
            len = (e[0] << 8) | e[1];
        }
        if (masked && !recv_all(cs, mask, 4)) break;
        if (len > (int)sizeof payload) break;
        if (len && !recv_all(cs, payload, len)) break;
        if (op == 8) { /* CLOSE */
            unsigned char cf[2] = { 0x88, 0x00 };
            send_all(cs, cf, 2);
            break;
        }
        if (op == 0) {
            if (!in_frag) sc->proto_errors++;
            if (fin) in_frag = 0;
        } else if (op == 1 || op == 2) {
            if (in_frag) sc->proto_errors++;
            if (!fin) in_frag = op;
        }
        sc->frames_ok++;
    }
    closesocket(cs);
    return 0;
}

typedef struct {
    HINTERNET ws;
    int tid;
} ws_sender_ctx;

static DWORD WINAPI ws_sync_sender(void *arg)
{
    ws_sender_ctx *c = (ws_sender_ctx *)arg;
    char msg[64];
    sprintf(msg, "frag-from-thread-%d", c->tid);
    for (int i = 0; i < 40; i++) {
        /* Mix complete UTF-8 messages, fragmented UTF-8 sequences, and complete binary messages */
        DWORD bt = ((c->tid + i) % 3 == 0) ? WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE
                 : ((c->tid + i) % 3 == 1) ? WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE
                                           : WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
        DWORD err = WinHttpWebSocketSend(c->ws, bt, msg, (DWORD)strlen(msg));
        /* Valid results: 0 (sent) or ERROR_INVALID_PARAMETER (mismatched type during open frag) */
        CHECK(err == 0 || err == ERROR_INVALID_PARAMETER,
              "WinHttpWebSocketSend unexpected err=%lu", err);
    }
    return 0;
}

static DWORD WINAPI cred_racer_worker(void *arg)
{
    HINTERNET req = (HINTERNET)arg;
    WCHAR qbuf[128];
    for (int i = 0; i < 100; i++) {
        WCHAR u[32], p[32];
        wsprintfW(u, L"user_%d", i);
        wsprintfW(p, L"pass_%d", i);
        WinHttpSetOption(req, WINHTTP_OPTION_USERNAME, u, (DWORD)lstrlenW(u));
        WinHttpSetOption(req, WINHTTP_OPTION_PASSWORD, p, (DWORD)lstrlenW(p));
        WinHttpSetCredentials(req, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, u, p, NULL);
        DWORD len = sizeof qbuf;
        WinHttpQueryOption(req, WINHTTP_OPTION_USERNAME, qbuf, &len);
    }
    return 0;
}

static volatile LONG g_wh_async_closed = 0;
static HANDLE g_wh_async_ev = NULL;
static void CALLBACK wh_async_cb(HINTERNET h, DWORD_PTR ctx, DWORD st, void *info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    if (st == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
        InterlockedIncrement(&g_wh_async_closed);
        if (g_wh_async_ev) SetEvent(g_wh_async_ev);
    }
}

static void test_winhttp_and_ws_sync(void)
{
    /* 9a: Concurrent credentials & option stress */
    HINTERNET ses = WinHttpOpen(L"wave1156", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", 80, 0);
    HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/", NULL, NULL, NULL, 0);
    HANDLE cths[4];
    for (int i = 0; i < 4; i++)
        cths[i] = CreateThread(NULL, 0, cred_racer_worker, req, 0, NULL);
    CHECK(WaitForMultipleObjects(4, cths, TRUE, 10000) == WAIT_OBJECT_0, "cred_racer join");
    for (int i = 0; i < 4; i++) CloseHandle(cths[i]);
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(con);

    /* 9b: Sync WebSocket concurrent WinHttpWebSocketSend send_frag race */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    int slen = sizeof sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "ws bind/listen");
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    USHORT port = ntohs(sa.sin_port);

    ws_srv_ctx sc = { ls, 0, 0 };
    HANDLE sth = CreateThread(NULL, 0, ws_validator_server, &sc, 0, NULL);

    HINTERNET wcon = WinHttpConnect(ses, L"127.0.0.1", port, 0);
    HINTERNET wreq = WinHttpOpenRequest(wcon, L"GET", L"/ws", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetOption(wreq, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "ws upgrade opt");
    CHECK(WinHttpSendRequest(wreq, NULL, 0, NULL, 0, 0, 0), "ws send req");
    CHECK(WinHttpReceiveResponse(wreq, NULL), "ws recv resp");
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(wreq, 0);
    CHECK(ws != NULL, "WinHttpWebSocketCompleteUpgrade");
    WinHttpCloseHandle(wreq);

    if (ws) {
        ws_sender_ctx ctxs[4];
        HANDLE sths[4];
        for (int i = 0; i < 4; i++) {
            ctxs[i].ws = ws;
            ctxs[i].tid = i;
            sths[i] = CreateThread(NULL, 0, ws_sync_sender, &ctxs[i], 0, NULL);
        }
        CHECK(WaitForMultipleObjects(4, sths, TRUE, 15000) == WAIT_OBJECT_0, "ws_sync_sender join");
        for (int i = 0; i < 4; i++) CloseHandle(sths[i]);
        /* Finish any open UTF-8 fragment cleanly before close */
        WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE, (void *)"end", 3);
        WinHttpWebSocketClose(ws, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, NULL, 0);
        WinHttpCloseHandle(ws);
    }
    WinHttpCloseHandle(wcon);
    WinHttpCloseHandle(ses);
    CHECK(WaitForSingleObject(sth, 10000) == WAIT_OBJECT_0, "ws_validator_server join");
    CloseHandle(sth);
    closesocket(ls);
    CHECK(sc.proto_errors == 0 && sc.frames_ok > 0,
          "sync WebSocket RFC 6455 framing errors=%d frames=%d", sc.proto_errors, sc.frames_ok);

    /* 11. Async WinHTTP callback strand & HANDLE_CLOSING delivery (tt_http_worker) */
    g_wh_async_closed = 0;
    g_wh_async_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HINTERNET ases = WinHttpOpen(L"wave1156-async", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    CHECK(ases != NULL, "WinHttpOpen async");
    if (ases) {
        WinHttpSetStatusCallback(ases, wh_async_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        HINTERNET acon = WinHttpConnect(ases, L"127.0.0.1", 1, 0);
        HINTERNET areq = WinHttpOpenRequest(acon, L"GET", L"/", NULL, NULL, NULL, 0);
        WinHttpCloseHandle(areq);
        WinHttpCloseHandle(acon);
        WinHttpCloseHandle(ases);
        CHECK(WaitForSingleObject(g_wh_async_ev, 5000) == WAIT_OBJECT_0 && g_wh_async_closed >= 1,
              "async WinHTTP HANDLE_CLOSING callback closed=%ld", g_wh_async_closed);
    }
    CloseHandle(g_wh_async_ev);
    g_wh_async_ev = NULL;
}

/* ==================================================================
 * 10. wininet: concurrent URL cache commits/reads/deletes outside g_cache_mu fsync
 * ================================================================== */
typedef BOOL (WINAPI *fn_CreateUrlCacheEntryW)(LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD);
typedef BOOL (WINAPI *fn_CommitUrlCacheEntryW)(LPCWSTR, LPCWSTR, FILETIME, FILETIME, DWORD, LPWSTR, DWORD, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *fn_GetUrlCacheEntryInfoW)(LPCWSTR, void *, LPDWORD);
typedef BOOL (WINAPI *fn_DeleteUrlCacheEntryW)(LPCWSTR);

typedef struct {
    fn_CreateUrlCacheEntryW pCreate;
    fn_CommitUrlCacheEntryW pCommit;
    fn_GetUrlCacheEntryInfoW pGet;
    fn_DeleteUrlCacheEntryW pDelete;
    int tid;
} wininet_cache_ctx;

static DWORD WINAPI wininet_cache_worker(void *arg)
{
    wininet_cache_ctx *c = (wininet_cache_ctx *)arg;
    BYTE info[2048];
    for (int i = 0; i < 15; i++) {
        WCHAR url[128], fname[MAX_PATH];
        wsprintfW(url, L"http://wave1156.invalid/t%d/item_%d.dat", c->tid, i);
        memset(fname, 0, sizeof fname);
        CHECK(c->pCreate(url, 16, L"dat", fname, 0), "CreateUrlCacheEntryW %d/%d", c->tid, i);
        HANDLE f = CreateFileW(fname, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(f, "0123456789abcdef", 16, &nw, NULL);
            CloseHandle(f);
        }
        FILETIME ft = { 0, 0 };
        CHECK(c->pCommit(url, fname, ft, ft, 1 /* NORMAL_CACHE_ENTRY */, NULL, 0, L"dat", NULL),
              "CommitUrlCacheEntryW %d/%d", c->tid, i);
        DWORD sz = sizeof info;
        CHECK(c->pGet(url, info, &sz), "GetUrlCacheEntryInfoW %d/%d", c->tid, i);
        CHECK(c->pDelete(url), "DeleteUrlCacheEntryW %d/%d", c->tid, i);
    }
    return 0;
}

static void test_wininet_cache_concurrency(void)
{
    HMODULE wi = LoadLibraryA("wininet.dll");
    CHECK(wi != NULL, "LoadLibrary wininet.dll");
    if (!wi) return;
    fn_CreateUrlCacheEntryW pCreate = (fn_CreateUrlCacheEntryW)(void *)GetProcAddress(wi, "CreateUrlCacheEntryW");
    fn_CommitUrlCacheEntryW pCommit = (fn_CommitUrlCacheEntryW)(void *)GetProcAddress(wi, "CommitUrlCacheEntryW");
    fn_GetUrlCacheEntryInfoW pGet = (fn_GetUrlCacheEntryInfoW)(void *)GetProcAddress(wi, "GetUrlCacheEntryInfoW");
    fn_DeleteUrlCacheEntryW pDelete = (fn_DeleteUrlCacheEntryW)(void *)GetProcAddress(wi, "DeleteUrlCacheEntryW");
    CHECK(pCreate && pCommit && pGet && pDelete, "wininet cache exports");
    if (!pCreate || !pCommit || !pGet || !pDelete) return;

    wininet_cache_ctx ctxs[4];
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        ctxs[i].pCreate = pCreate;
        ctxs[i].pCommit = pCommit;
        ctxs[i].pGet = pGet;
        ctxs[i].pDelete = pDelete;
        ctxs[i].tid = i;
        ths[i] = CreateThread(NULL, 0, wininet_cache_worker, &ctxs[i], 0, NULL);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 20000) == WAIT_OBJECT_0, "wininet cache join");
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
}

/* ==================================================================
 * 12. httpapi: O(1) g_conns lookup under 64 concurrent keep-alive connections
 * ================================================================== */
typedef struct {
    HANDLE queue;
    int expected;
} httpapi_srv_ctx;

static DWORD WINAPI httpapi_server_thread(void *arg)
{
    httpapi_srv_ctx *sc = (httpapi_srv_ctx *)arg;
    BYTE buf[8192];
    for (int i = 0; i < sc->expected; i++) {
        ULONG got = 0;
        ULONG rc = HttpReceiveHttpRequest(sc->queue, HTTP_NULL_ID, 0,
                                          (PHTTP_REQUEST)buf, sizeof buf, &got, NULL);
        if (rc != NO_ERROR) {
            CHECK(0, "HttpReceiveHttpRequest #%d rc=%lu", i, rc);
            break;
        }
        PHTTP_REQUEST req = (PHTTP_REQUEST)buf;
        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200;
        resp.pReason = "OK";
        resp.ReasonLength = 2;
        HTTP_DATA_CHUNK chunk;
        memset(&chunk, 0, sizeof chunk);
        chunk.DataChunkType = HttpDataChunkFromMemory;
        chunk.FromMemory.pBuffer = (PVOID)"HTTPAPI-OK";
        chunk.FromMemory.BufferLength = 10;
        resp.EntityChunkCount = 1;
        resp.pEntityChunks = &chunk;
        ULONG sent = 0;
        rc = HttpSendHttpResponse(sc->queue, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
        CHECK(rc == NO_ERROR, "HttpSendHttpResponse #%d rc=%lu", i, rc);
    }
    return 0;
}

static void test_httpapi_many_conns(void)
{
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    ULONG rc = HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL);
    CHECK(rc == NO_ERROR, "HttpInitialize rc=%lu", rc);
    if (rc != NO_ERROR) return;

    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid = 0;
    HANDLE q = NULL;
    CHECK(HttpCreateServerSession(ver, &sid, 0) == NO_ERROR, "HttpCreateServerSession");
    CHECK(HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR, "HttpCreateUrlGroup");
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, 0, &q) == NO_ERROR, "HttpCreateRequestQueue");

    HTTP_BINDING_INFO bi;
    bi.Flags.Present = 1;
    bi.RequestQueueHandle = q;
    CHECK(HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi) == NO_ERROR,
          "HttpSetUrlGroupProperty binding");

    /* Pick a free ephemeral port by briefly binding a probe socket */
    SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    int slen = sizeof sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(probe, (struct sockaddr *)&sa, sizeof sa);
    getsockname(probe, (struct sockaddr *)&sa, &slen);
    USHORT port = ntohs(sa.sin_port);
    closesocket(probe);

    WCHAR url[128];
    wsprintfW(url, L"http://127.0.0.1:%u/w1156/", (unsigned)port);
    rc = HttpAddUrlToUrlGroup(gid, url, 0, 0);
    CHECK(rc == NO_ERROR, "HttpAddUrlToUrlGroup rc=%lu", rc);
    if (rc == NO_ERROR) {
        const int NCONNS = 64;
        httpapi_srv_ctx sc = { q, NCONNS };
        HANDLE sth = CreateThread(NULL, 0, httpapi_server_thread, &sc, 0, NULL);

        SOCKET cs[64];
        char req_txt[160];
        sprintf(req_txt, "GET /w1156/ping HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: keep-alive\r\n\r\n",
                (unsigned)port);
        for (int i = 0; i < NCONNS; i++) {
            cs[i] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            CHECK(connect(cs[i], (struct sockaddr *)&sa, sizeof sa) == 0, "httpapi connect %d", i);
        }
        for (int i = 0; i < NCONNS; i++)
            CHECK(send_all(cs[i], req_txt, (int)strlen(req_txt)), "httpapi send %d", i);
        for (int i = 0; i < NCONNS; i++) {
            char rbuf[512];
            int total = 0;
            while (total < (int)sizeof rbuf - 1) {
                int r = recv(cs[i], rbuf + total, (int)sizeof rbuf - 1 - total, 0);
                if (r <= 0) break;
                total += r;
                rbuf[total] = 0;
                if (strstr(rbuf, "HTTPAPI-OK")) break;
            }
            CHECK(strstr(rbuf, "HTTPAPI-OK") != NULL, "httpapi resp %d missing body", i);
        }
        for (int i = 0; i < NCONNS; i++) closesocket(cs[i]);
        CHECK(WaitForSingleObject(sth, 15000) == WAIT_OBJECT_0, "httpapi server join");
        CloseHandle(sth);
        HttpRemoveUrlFromUrlGroup(gid, url, 0);
    }

    HttpCloseRequestQueue(q);
    HttpCloseUrlGroup(gid);
    HttpCloseServerSession(sid);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
}

/* ==================================================================
 * 13. file: sync read CancelSynchronousIo responsiveness (no lock held across blocking read)
 * ================================================================== */
typedef struct {
    HANDLE h;
    HANDLE started;
    BOOL ok;
    DWORD err;
} sync_read_ctx;

static DWORD WINAPI blocking_reader_thread(void *arg)
{
    sync_read_ctx *c = (sync_read_ctx *)arg;
    char buf[32];
    DWORD nr = 0;
    SetEvent(c->started);
    c->ok = ReadFile(c->h, buf, sizeof buf, &nr, NULL);
    c->err = GetLastError();
    return 0;
}

static void test_file_sync_cancel(void)
{
    HANDLE rp = NULL, wp = NULL;
    CHECK(CreatePipe(&rp, &wp, NULL, 0), "CreatePipe for sync cancel");
    if (!rp || !wp) return;

    sync_read_ctx c1 = { rp, CreateEventW(NULL, TRUE, FALSE, NULL), TRUE, 0 };
    sync_read_ctx c2 = { rp, CreateEventW(NULL, TRUE, FALSE, NULL), TRUE, 0 };
    HANDLE t1 = CreateThread(NULL, 0, blocking_reader_thread, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, blocking_reader_thread, &c2, 0, NULL);
    WaitForSingleObject(c1.started, 5000);
    WaitForSingleObject(c2.started, 5000);
    Sleep(50);

    /* Cancel the second reader while the first reader is still blocked */
    BOOL cancelled = FALSE;
    for (int tries = 0; tries < 20 && !cancelled; tries++) {
        cancelled = CancelSynchronousIo(t2);
        if (!cancelled) Sleep(10);
    }
    CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "second sync reader cancelled promptly");
    CHECK(!c2.ok && c2.err == ERROR_OPERATION_ABORTED, "c2 err=%lu", c2.err);

    /* Now release the first reader with real data */
    DWORD nw = 0;
    CHECK(WriteFile(wp, "ok", 2, &nw, NULL) && nw == 2, "write pipe for first reader");
    CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0 && c1.ok, "first sync reader completed");

    CloseHandle(t1);
    CloseHandle(t2);
    CloseHandle(c1.started);
    CloseHandle(c2.started);
    CloseHandle(rp);
    CloseHandle(wp);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_iphlpapi_notify();
    test_icmp_safety();
    test_afd_poll_latched();
    test_transmitfile_fairness();
    test_defer_release_churn();
    test_dirwatch_safety();
    test_winhttp_and_ws_sync();
    test_wininet_cache_concurrency();
    test_httpapi_many_conns();
    test_file_sync_cancel();

    WSACleanup();
    if (g_fails == 0) {
        printf("WAVE_1156 OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_1156 FAILED (%ld failures)\n", g_fails);
    return 1;
}
