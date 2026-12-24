/*
 * Regression tests for H7-B3-NET-SOCK-AFD:
 *   core:
 *     - TMR-12: IOCTL_AFD_POLL already-expired positive absolute FILETIME completes immediately
 *               (not STATUS_PENDING), while future positive FILETIME & INT64_MIN pend cleanly
 *     - HPP-3:  IOCTL_AFD_POLL stack SBO (count <= 16) + inline afd_ent (count == 1) + heap fallback (> 16),
 *               error cleanup, cancellation, and immediate-ready hot burst
 *     - LPF-3:  Per-socket UDP SO_PEEK_OFF tracking on tt_sock (0 global mutex/map contention) preserving
 *               full NETST-1 semantics across concurrent tracked + untracked UDP sockets & WSADuplicateSocket
 *     - LPF-10: tt_ws2::adopt off-lock socket probing + concurrent multi-thread adoption race on inherited sockets
 *   dns (under unshare -Urnm with private 127.0.0.1:53 DNS + /etc/resolv.conf):
 *     - TMR-5:  Winsock DNS cache expires positive (30 s) & negative (2 s) TTLs on CLOCK_BOOTTIME across
 *               simulated suspend (TitaniaTestSlept) and invalidates on live /etc/resolv.conf changes without iphlpapi
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

static volatile LONG g_fail;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (wsa=%d err=%lu)\n", WSAGetLastError(), GetLastError()); \
        fflush(stdout); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

/* ---- AFD definitions ---- */
#define POLL_READ 1
#define POLL_WRITE 4
#define POLL_HUP 8
#define POLL_RESET 0x10
#define POLL_CLOSE 0x20
#define POLL_CONNECT 0x40
#define POLL_ACCEPT 0x80
#define IOCTL_AFD_POLL 0x00012024u
#define ST_PENDING   ((NTSTATUS)0x00000103)
#define ST_TIMEOUT   ((NTSTATUS)0x00000102)
#define ST_CANCELLED ((NTSTATUS)0xC0000120)
#define ST_BADHANDLE ((NTSTATUS)0xC0000008)
#define ST_TYPEMIS   ((NTSTATUS)0xC0000024)

#pragma pack(push, 4)
typedef struct { SOCKET s; int flags, status; } AFD_ENT;
typedef struct { LONGLONG timeout; ULONG count; BOOLEAN exclusive; BYTE pad[3]; AFD_ENT e[24]; } AFD_POLL_BUF;
#pragma pack(pop)
#define AFD_PSIZE(n) ((ULONG)(offsetof(AFD_POLL_BUF, e) + (size_t)(n) * sizeof(AFD_ENT)))

typedef NTSTATUS (NTAPI *pfn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *pfn_NtOpenFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *pfn_NtCancelIoFileEx)(HANDLE, IO_STATUS_BLOCK *, IO_STATUS_BLOCK *);

static pfn_NtDeviceIoControlFile pNtIoctl;
static pfn_NtOpenFile pNtOpenFile;
static pfn_NtCancelIoFileEx pNtCancelIoFileEx;

static HANDLE open_afd(void)
{
    static const WCHAR name[] = L"\\Device\\Afd\\Wepoll";
    UNICODE_STRING u = { (USHORT)(sizeof(name) - 2), (USHORT)sizeof(name), (WCHAR *)name };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE h = NULL;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    NTSTATUS st = pNtOpenFile(&h, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    return st == 0 ? h : NULL;
}

static void tcp_pair(SOCKET *c, SOCKET *s)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 };
    int al = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(ls, (struct sockaddr *)&a, sizeof a) && !getsockname(ls, (struct sockaddr *)&a, &al) && !listen(ls, 4), "tcp_pair listen");
    *c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!connect(*c, (struct sockaddr *)&a, sizeof a), "tcp_pair connect");
    *s = accept(ls, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "tcp_pair accept");
    closesocket(ls);
}

static int64_t now_filetime(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return (int64_t)(((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
}

/* ---- TMR-12 & HPP-3: IOCTL_AFD_POLL ---- */
static void part_afd(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtIoctl = (pfn_NtDeviceIoControlFile)(void *)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    pNtOpenFile = (pfn_NtOpenFile)(void *)GetProcAddress(ntdll, "NtOpenFile");
    pNtCancelIoFileEx = (pfn_NtCancelIoFileEx)(void *)GetProcAddress(ntdll, "NtCancelIoFileEx");
    CHECK(pNtIoctl && pNtOpenFile && pNtCancelIoFileEx, "resolve ntdll AFD exports");

    HANDLE afd = open_afd();
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(afd != NULL && ev != NULL, "open_afd/event");

    SOCKET a, b;
    tcp_pair(&a, &b);

    AFD_POLL_BUF in, out;
    IO_STATUS_BLOCK io, cio;
    NTSTATUS st;

    /* TMR-12a: far-past positive absolute FILETIME (1) on non-ready socket -> synchronous immediate completion */
    memset(&in, 0, sizeof in);
    in.timeout = 1;
    in.count = 1;
    in.e[0].s = a;
    in.e[0].flags = POLL_READ;
    memset(&out, 0xcc, sizeof out);
    memset(&io, 0xcc, sizeof io);
    ResetEvent(ev);
    st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(1), &out, AFD_PSIZE(1));
    CHECK(st == 0, "TMR-12 past FILETIME=1 st=0x%08lx want 0 (not STATUS_PENDING)", (unsigned long)st);
    if (st == ST_PENDING) {
        WaitForSingleObject(ev, 2000);
    } else {
        CHECK(io.Status == 0 && io.Information == AFD_PSIZE(0) && out.count == 0,
              "TMR-12 past=1 io=0x%08lx info=%lu cnt=%lu", (unsigned long)io.Status, (unsigned long)io.Information, (unsigned long)out.count);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "TMR-12 past=1 event signaled");
    }

    /* TMR-12b: recently expired positive absolute FILETIME (now - 5s) on non-ready socket -> synchronous immediate */
    memset(&in, 0, sizeof in);
    in.timeout = now_filetime() - 5LL * 10000000LL;
    in.count = 1;
    in.e[0].s = a;
    in.e[0].flags = POLL_READ;
    memset(&out, 0xcc, sizeof out);
    memset(&io, 0xcc, sizeof io);
    ResetEvent(ev);
    st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(1), &out, AFD_PSIZE(1));
    CHECK(st == 0, "TMR-12 expired (now-5s) st=0x%08lx want 0", (unsigned long)st);
    if (st == ST_PENDING) {
        WaitForSingleObject(ev, 2000);
    } else {
        CHECK(io.Status == 0 && io.Information == AFD_PSIZE(0) && out.count == 0,
              "TMR-12 expired (now-5s) io=0x%08lx info=%lu cnt=%lu", (unsigned long)io.Status, (unsigned long)io.Information, (unsigned long)out.count);
    }

    /* TMR-12c: expired positive FILETIME on ALREADY-READY socket -> immediate with ready flags */
    memset(&in, 0, sizeof in);
    in.timeout = now_filetime() - 5LL * 10000000LL;
    in.count = 1;
    in.e[0].s = a;
    in.e[0].flags = POLL_WRITE;
    memset(&out, 0xcc, sizeof out);
    st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(1), &out, AFD_PSIZE(1));
    CHECK(st == 0 && out.count == 1 && out.e[0].s == a && (out.e[0].flags & POLL_WRITE),
          "TMR-12 expired ready st=0x%08lx cnt=%lu fl=%d", (unsigned long)st, (unsigned long)out.count, out.e[0].flags);

    /* TMR-12d: future positive absolute FILETIME (now + 80ms) -> STATUS_PENDING then STATUS_TIMEOUT */
    ULONGLONG t0 = GetTickCount64();
    memset(&in, 0, sizeof in);
    in.timeout = now_filetime() + 80LL * 10000LL;
    in.count = 1;
    in.e[0].s = a;
    in.e[0].flags = POLL_READ;
    memset(&out, 0xcc, sizeof out);
    ResetEvent(ev);
    st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(1), &out, AFD_PSIZE(1));
    CHECK(st == ST_PENDING, "TMR-12 future abs st=0x%08lx want PENDING", (unsigned long)st);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "TMR-12 future abs wait");
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(io.Status == ST_TIMEOUT && io.Information == AFD_PSIZE(0) && out.count == 0 && dt >= 50 && dt < 1500,
          "TMR-12 future abs io=0x%08lx cnt=%lu dt=%llu", (unsigned long)io.Status, (unsigned long)out.count, (unsigned long long)dt);

    /* TMR-12e: relative INT64_MIN -> STATUS_PENDING then cancel cleanly */
    memset(&in, 0, sizeof in);
    in.timeout = INT64_MIN;
    in.count = 1;
    in.e[0].s = a;
    in.e[0].flags = POLL_READ;
    ResetEvent(ev);
    st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(1), &out, AFD_PSIZE(1));
    CHECK(st == ST_PENDING, "TMR-12 INT64_MIN st=0x%08lx want PENDING", (unsigned long)st);
    CHECK(pNtCancelIoFileEx(afd, &io, &cio) == 0, "TMR-12 cancel INT64_MIN");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && io.Status == ST_CANCELLED, "TMR-12 cancelled INT64_MIN");

    /* HPP-3: SBO boundary counts (1, 16, 17, 20): immediate-ready, immediate timeout=0, pending wake, cancel, errors */
    SOCKET ca[20], sb[20];
    for (int i = 0; i < 20; i++) tcp_pair(&ca[i], &sb[i]);
    const ULONG counts[4] = { 1, 16, 17, 20 };
    for (int ci = 0; ci < 4; ci++) {
        ULONG n = counts[ci];
        /* immediate timeout=0, none ready */
        memset(&in, 0, sizeof in);
        in.timeout = 0;
        in.count = n;
        for (ULONG i = 0; i < n; i++) { in.e[i].s = ca[i]; in.e[i].flags = POLL_READ; }
        st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(n), &out, AFD_PSIZE(n));
        CHECK(st == 0 && io.Information == AFD_PSIZE(0) && out.count == 0, "HPP-3 imm0 n=%lu st=0x%08lx cnt=%lu", (unsigned long)n, (unsigned long)st, (unsigned long)out.count);

        /* immediate ready (last entry asks POLL_WRITE) */
        in.timeout = MAXLONGLONG;
        in.e[n - 1].flags = POLL_WRITE;
        st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(n), &out, AFD_PSIZE(n));
        CHECK(st == 0 && io.Information == AFD_PSIZE(1) && out.count == 1 && out.e[0].s == ca[n - 1] && out.e[0].flags == POLL_WRITE,
              "HPP-3 imm-ready n=%lu st=0x%08lx cnt=%lu", (unsigned long)n, (unsigned long)st, (unsigned long)out.count);

        /* pending then wake last socket */
        in.e[n - 1].flags = POLL_READ;
        ResetEvent(ev);
        st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(n), &out, AFD_PSIZE(n));
        CHECK(st == ST_PENDING, "HPP-3 pend n=%lu st=0x%08lx", (unsigned long)n, (unsigned long)st);
        CHECK(send(sb[n - 1], "z", 1, 0) == 1, "HPP-3 wake send n=%lu", (unsigned long)n);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "HPP-3 wake wait n=%lu", (unsigned long)n);
        CHECK(io.Status == 0 && out.count == 1 && out.e[0].s == ca[n - 1] && out.e[0].flags == POLL_READ,
              "HPP-3 woke n=%lu io=0x%08lx cnt=%lu", (unsigned long)n, (unsigned long)io.Status, (unsigned long)out.count);
        char ch = 0;
        CHECK(recv(ca[n - 1], &ch, 1, 0) == 1 && ch == 'z', "HPP-3 drain n=%lu", (unsigned long)n);

        /* pending then cancel */
        ResetEvent(ev);
        st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(n), &out, AFD_PSIZE(n));
        CHECK(st == ST_PENDING && pNtCancelIoFileEx(afd, &io, &cio) == 0, "HPP-3 cancel n=%lu", (unsigned long)n);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && io.Status == ST_CANCELLED, "HPP-3 cancelled n=%lu", (unsigned long)n);
    }

    /* HPP-3 error cleanup mid-array (count = 17, heap items path) */
    memset(&in, 0, sizeof in);
    in.timeout = 0;
    in.count = 17;
    for (ULONG i = 0; i < 17; i++) { in.e[i].s = ca[i]; in.e[i].flags = POLL_READ; }
    in.e[15].s = (SOCKET)0xdeadbe0;
    st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(17), &out, AFD_PSIZE(17));
    CHECK(st == ST_BADHANDLE, "HPP-3 err bad handle st=0x%08lx", (unsigned long)st);
    in.e[15].s = ca[15];
    in.e[16].s = (SOCKET)ev;
    st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(17), &out, AFD_PSIZE(17));
    CHECK(st == ST_TYPEMIS, "HPP-3 err non-socket handle st=0x%08lx", (unsigned long)st);

    /* HPP-3 hot burst: 5,000 immediate-ready count=1 polls */
    memset(&in, 0, sizeof in);
    in.timeout = 0;
    in.count = 1;
    in.e[0].s = a;
    in.e[0].flags = POLL_WRITE;
    ULONGLONG bt0 = GetTickCount64();
    for (int i = 0; i < 5000; i++) {
        st = pNtIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL, &in, AFD_PSIZE(1), &out, AFD_PSIZE(1));
        if (st != 0 || out.count != 1 || !(out.e[0].flags & POLL_WRITE)) {
            CHECK(0, "HPP-3 burst iter=%d st=0x%08lx", i, (unsigned long)st);
            break;
        }
    }
    ULONGLONG bdt = GetTickCount64() - bt0;
    CHECK(bdt < 2500, "HPP-3 5000 immediate polls too slow: %llu ms", (unsigned long long)bdt);

    for (int i = 0; i < 20; i++) { closesocket(ca[i]); closesocket(sb[i]); }
    closesocket(a); closesocket(b);
    CloseHandle(ev); CloseHandle(afd);
}

/* ---- LPF-3: Per-socket UDP SO_PEEK_OFF state ---- */
static u_long get_fionread(SOCKET s)
{
    u_long n = 0xdeadbeefu;
    CHECK(ioctlsocket(s, FIONREAD, &n) == 0, "FIONREAD failed");
    return n;
}

typedef struct {
    SOCKET rx, tx;
    struct sockaddr_in dst;
    int tracked;
    int id;
    volatile LONG bad;
} udp_worker_ctx;

static DWORD WINAPI udp_worker(void *p)
{
    udp_worker_ctx *c = (udp_worker_ctx *)p;
    char sbuf[64], rbuf[64];
    for (int i = 0; i < 250; i++) {
        int len = (i % 19) + 1;
        memset(sbuf, 'A' + ((c->id + i) % 26), (size_t)len);
        if (sendto(c->tx, sbuf, len, 0, (struct sockaddr *)&c->dst, sizeof c->dst) != len) {
            InterlockedIncrement(&c->bad);
            break;
        }
        if (c->tracked) {
            u_long av = 0;
            for (int w = 0; w < 50; w++) {
                if (ioctlsocket(c->rx, FIONREAD, &av) != 0) { InterlockedIncrement(&c->bad); break; }
                if (av != 0) break;
                Sleep(1);
            }
            if (av != (u_long)len) InterlockedIncrement(&c->bad);
        }
        int got = recv(c->rx, rbuf, sizeof rbuf, 0);
        if (got != len || memcmp(rbuf, sbuf, (size_t)len) != 0) InterlockedIncrement(&c->bad);
    }
    if (c->tracked) {
        /* 3-datagram burst check on tracked worker */
        sendto(c->tx, "aa", 2, 0, (struct sockaddr *)&c->dst, sizeof c->dst);
        sendto(c->tx, "bbbb", 4, 0, (struct sockaddr *)&c->dst, sizeof c->dst);
        sendto(c->tx, "cccccc", 6, 0, (struct sockaddr *)&c->dst, sizeof c->dst);
        u_long av = 0;
        for (int w = 0; w < 50 && av < 12; w++) { ioctlsocket(c->rx, FIONREAD, &av); if (av < 12) Sleep(1); }
        if (av != 12) InterlockedIncrement(&c->bad);
        if (recv(c->rx, rbuf, sizeof rbuf, MSG_PEEK) != 2) InterlockedIncrement(&c->bad);
        if (recv(c->rx, rbuf, sizeof rbuf, 0) != 2) InterlockedIncrement(&c->bad);
        if (ioctlsocket(c->rx, FIONREAD, &av) != 0 || av != 10) InterlockedIncrement(&c->bad);
        if (recv(c->rx, rbuf, sizeof rbuf, 0) != 4 || recv(c->rx, rbuf, sizeof rbuf, 0) != 6) InterlockedIncrement(&c->bad);
        if (ioctlsocket(c->rx, FIONREAD, &av) != 0 || av != 0) InterlockedIncrement(&c->bad);
    }
    return 0;
}

static void part_udp_peek(void)
{
    /* Activate tracking on primary UDP socket + verify multi-dgram & empty-dgram parity */
    SOCKET r1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a1 = { 0 };
    int al = sizeof a1;
    a1.sin_family = AF_INET;
    a1.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(r1, (struct sockaddr *)&a1, sizeof a1) && !getsockname(r1, (struct sockaddr *)&a1, &al), "udp r1 bind");
    CHECK(get_fionread(r1) == 0, "r1 empty");
    CHECK(sendto(s1, "abc", 3, 0, (struct sockaddr *)&a1, al) == 3, "r1 send 3");
    CHECK(sendto(s1, "defgh", 5, 0, (struct sockaddr *)&a1, al) == 5, "r1 send 5");
    Sleep(5);
    CHECK(get_fionread(r1) == 8, "r1 3+5=%lu", get_fionread(r1));
    char buf[32];
    CHECK(recv(r1, buf, sizeof buf, 0) == 3 && get_fionread(r1) == 5, "r1 after 3");
    CHECK(recv(r1, buf, sizeof buf, 0) == 5 && get_fionread(r1) == 0, "r1 drained");
    /* empty datagram [0] + [0,3] */
    CHECK(sendto(s1, "", 0, 0, (struct sockaddr *)&a1, al) == 0, "r1 send 0");
    Sleep(5);
    CHECK(get_fionread(r1) == 1 && get_fionread(r1) == 1, "r1 [0]=%lu", get_fionread(r1));
    CHECK(recv(r1, buf, sizeof buf, 0) == 0 && get_fionread(r1) == 0, "r1 drain 0");

    /* 4 independent UDP pairs (2 untracked, 2 tracked) running concurrently while r1 stays tracked */
    udp_worker_ctx ctx[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctx[i], 0, sizeof ctx[i]);
        ctx[i].rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        ctx[i].tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        ctx[i].dst.sin_family = AF_INET;
        ctx[i].dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int dl = sizeof ctx[i].dst;
        CHECK(!bind(ctx[i].rx, (struct sockaddr *)&ctx[i].dst, sizeof ctx[i].dst) &&
              !getsockname(ctx[i].rx, (struct sockaddr *)&ctx[i].dst, &dl), "udp worker %d bind", i);
        ctx[i].tracked = (i >= 2);
        ctx[i].id = i;
        th[i] = CreateThread(NULL, 0, udp_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "spawn udp worker %d", i);
    }
    CHECK(WaitForMultipleObjects(4, th, TRUE, 5000) == WAIT_OBJECT_0, "udp workers join");
    for (int i = 0; i < 4; i++) {
        CHECK(ctx[i].bad == 0, "udp worker %d bad=%ld", i, ctx[i].bad);
        CloseHandle(th[i]);
        closesocket(ctx[i].rx);
        closesocket(ctx[i].tx);
    }

    /* Exercise WSADuplicateSocketW (drops per-socket SO_PEEK_OFF cleanly) */
    WSAPROTOCOL_INFOW pi;
    CHECK(WSADuplicateSocketW(r1, GetCurrentProcessId(), &pi) == 0, "WSADuplicateSocketW tracked r1");
    CHECK(sendto(s1, "hello", 5, 0, (struct sockaddr *)&a1, al) == 5, "send after dup");
    Sleep(5);
    CHECK(get_fionread(r1) == 5 && recv(r1, buf, sizeof buf, 0) == 5, "fionread+recv after dup");
    closesocket(r1);
    closesocket(s1);
}

/* ---- LPF-10: off-lock tt_ws2::adopt & concurrent adoption race ---- */
typedef struct {
    SOCKET socks[5];
    HANDLE go;
    volatile LONG bad;
} adopt_race_ctx;

static DWORD WINAPI adopt_racer(void *p)
{
    adopt_race_ctx *c = (adopt_race_ctx *)p;
    WaitForSingleObject(c->go, 5000);
    /* Race all 5 inherited sockets simultaneously so multiple threads enter tt_ws2::adopt(o) */
    for (int i = 0; i < 5; i++) {
        int ty = 0, len = sizeof ty;
        if (getsockopt(c->socks[i], SOL_SOCKET, SO_TYPE, (char *)&ty, &len) != 0)
            InterlockedIncrement(&c->bad);
        struct sockaddr_in sa;
        int sl = sizeof sa;
        if (getsockname(c->socks[i], (struct sockaddr *)&sa, &sl) != 0 || sa.sin_family != AF_INET)
            InterlockedIncrement(&c->bad);
    }
    return 0;
}

typedef struct {
    SOCKET h;
    HANDLE go;
    int use_closehandle;
} adopt_close_ctx;

static DWORD WINAPI adopt_prober_fn(void *p)
{
    adopt_close_ctx *c = (adopt_close_ctx *)p;
    WaitForSingleObject(c->go, 5000);
    struct sockaddr_in sa;
    int sl = sizeof sa;
    getsockname(c->h, (struct sockaddr *)&sa, &sl);
    getpeername(c->h, (struct sockaddr *)&sa, &sl);
    return 0;
}

static DWORD WINAPI adopt_closer_fn(void *p)
{
    adopt_close_ctx *c = (adopt_close_ctx *)p;
    WaitForSingleObject(c->go, 5000);
    if (c->use_closehandle) CloseHandle((HANDLE)c->h);
    else closesocket(c->h);
    return 0;
}

static int run_adopt_child(int argc, char **argv)
{
    if (argc < 11) { printf("FAIL adopt_child argc=%d\n", argc); return 1; }
    adopt_race_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    for (int i = 0; i < 5; i++) ctx.socks[i] = (SOCKET)(uintptr_t)strtoull(argv[2 + i], NULL, 16);
    ctx.go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, adopt_racer, &ctx, 0, NULL);
    Sleep(10);
    SetEvent(ctx.go);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 5000) == WAIT_OBJECT_0, "adopt child join");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CloseHandle(ctx.go);
    CHECK(ctx.bad == 0, "adopt child race bad=%ld", ctx.bad);

    /* Verify restored socket options & states across all 5 adopted sockets:
     * 0: TCP client (SO_RCVTIMEO=1234, SO_SNDTIMEO=2345, SO_OOBINLINE=1, SO_LINGER={1,5}, connected)
     * 1: TCP server (wr_shut via shutdown(SD_SEND))
     * 2: TCP listener (SO_ACCEPTCONN=1)
     * 3: UDP bound (SO_BROADCAST=1)
     * 4: sync TCP client (connected) */
    DWORD rto = 0, sto = 0;
    int oob = 0, bcast = 0, acc = 0, len;
    struct linger lg = { 0, 0 };
    len = sizeof rto; CHECK(getsockopt(ctx.socks[0], SOL_SOCKET, SO_RCVTIMEO, (char *)&rto, &len) == 0 && rto >= 1200, "adopt rto=%lu", (unsigned long)rto);
    len = sizeof sto; CHECK(getsockopt(ctx.socks[0], SOL_SOCKET, SO_SNDTIMEO, (char *)&sto, &len) == 0 && sto >= 2300, "adopt sto=%lu", (unsigned long)sto);
    len = sizeof oob; CHECK(getsockopt(ctx.socks[0], SOL_SOCKET, SO_OOBINLINE, (char *)&oob, &len) == 0 && oob != 0, "adopt oob=%d", oob);
    len = sizeof lg;  CHECK(getsockopt(ctx.socks[0], SOL_SOCKET, SO_LINGER, (char *)&lg, &len) == 0 && lg.l_onoff != 0, "adopt linger=%d", lg.l_onoff);
    struct sockaddr_in peer;
    len = sizeof peer;
    CHECK(getpeername(ctx.socks[0], (struct sockaddr *)&peer, &len) == 0 && peer.sin_family == AF_INET, "adopt peer0");

    /* sock 1 had shutdown(SD_SEND) -> send must report WSAESHUTDOWN */
    int sr = send(ctx.socks[1], "x", 1, 0);
    CHECK(sr == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN, "adopt wr_shut sr=%d err=%d", sr, WSAGetLastError());

    len = sizeof acc; CHECK(getsockopt(ctx.socks[2], SOL_SOCKET, SO_ACCEPTCONN, (char *)&acc, &len) == 0 && acc != 0, "adopt lis acc=%d", acc);
    len = sizeof bcast; CHECK(getsockopt(ctx.socks[3], SOL_SOCKET, SO_BROADCAST, (char *)&bcast, &len) == 0 && bcast != 0, "adopt udp bcast=%d", bcast);
    len = sizeof peer; CHECK(getpeername(ctx.socks[4], (struct sockaddr *)&peer, &len) == 0 && peer.sin_family == AF_INET, "adopt sync peer4");

    for (int i = 0; i < 5; i++) closesocket(ctx.socks[i]);

    /* Review #381 #1: concurrent adopt + closesocket/CloseHandle + FD reuse on 4 fresh inherited sockets */
    for (int i = 0; i < 4; i++) {
        adopt_close_ctx ac;
        ac.h = (SOCKET)(uintptr_t)strtoull(argv[7 + i], NULL, 16);
        ac.go = CreateEventW(NULL, TRUE, FALSE, NULL);
        ac.use_closehandle = (i >= 2);
        HANDLE t1 = CreateThread(NULL, 0, adopt_prober_fn, &ac, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, adopt_closer_fn, &ac, 0, NULL);
        Sleep(2);
        SetEvent(ac.go);
        /* Immediately allocate & bind a fresh UDP socket to exercise host FD reuse */
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in ua = { 0 };
        ua.sin_family = AF_INET;
        ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(u != INVALID_SOCKET && bind(u, (struct sockaddr *)&ua, sizeof ua) == 0, "adopt reuse udp %d", i);
        HANDLE pair[2] = { t1, t2 };
        CHECK(WaitForMultipleObjects(2, pair, TRUE, 5000) == WAIT_OBJECT_0, "adopt close race join %d", i);
        CloseHandle(t1); CloseHandle(t2); CloseHandle(ac.go);
        u_long avail = 0xdeadbeefu;
        CHECK(ioctlsocket(u, FIONREAD, &avail) == 0 && avail == 0, "adopt reuse udp %d spurious pkt avail=%lu", i, avail);
        closesocket(u);
    }
    return g_fail != 0;
}

static void part_adopt(void)
{
    SOCKET s_c, s_s, s_lis, s_udp, s_sync_c, s_sync_s;
    tcp_pair(&s_c, &s_s);
    DWORD rto = 1234, sto = 2345;
    int one = 1;
    struct linger lg = { 1, 5 };
    CHECK(!setsockopt(s_c, SOL_SOCKET, SO_RCVTIMEO, (char *)&rto, sizeof rto), "set rto");
    CHECK(!setsockopt(s_c, SOL_SOCKET, SO_SNDTIMEO, (char *)&sto, sizeof sto), "set sto");
    CHECK(!setsockopt(s_c, SOL_SOCKET, SO_OOBINLINE, (char *)&one, sizeof one), "set oobinline");
    CHECK(!setsockopt(s_c, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg), "set linger");
    CHECK(!shutdown(s_s, SD_SEND), "shutdown SD_SEND");

    s_lis = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(s_lis, (struct sockaddr *)&a, sizeof a) && !listen(s_lis, 4), "adopt lis");

    s_udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(!bind(s_udp, (struct sockaddr *)&a, sizeof a) && !setsockopt(s_udp, SOL_SOCKET, SO_BROADCAST, (char *)&one, sizeof one), "adopt udp");

    /* Synchronous (non-overlapped) TCP socket */
    int al = sizeof a;
    CHECK(!getsockname(s_lis, (struct sockaddr *)&a, &al), "getsockname lis");
    s_sync_c = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(s_sync_c != INVALID_SOCKET && !connect(s_sync_c, (struct sockaddr *)&a, sizeof a), "sync connect");
    s_sync_s = accept(s_lis, NULL, NULL);
    CHECK(s_sync_s != INVALID_SOCKET, "sync accept");

    SOCKET race_c[4], race_s[4];
    for (int i = 0; i < 4; i++) tcp_pair(&race_c[i], &race_s[i]);

    SOCKET inh[9] = { s_c, s_s, s_lis, s_udp, s_sync_c, race_c[0], race_c[1], race_c[2], race_c[3] };
    for (int i = 0; i < 9; i++)
        CHECK(SetHandleInformation((HANDLE)inh[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "inherit %d", i);

    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" adopt_child %llx %llx %llx %llx %llx %llx %llx %llx %llx",
             exe,
             (unsigned long long)(uintptr_t)inh[0],
             (unsigned long long)(uintptr_t)inh[1],
             (unsigned long long)(uintptr_t)inh[2],
             (unsigned long long)(uintptr_t)inh[3],
             (unsigned long long)(uintptr_t)inh[4],
             (unsigned long long)(uintptr_t)inh[5],
             (unsigned long long)(uintptr_t)inh[6],
             (unsigned long long)(uintptr_t)inh[7],
             (unsigned long long)(uintptr_t)inh[8]);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "spawn adopt_child");
    /* Close parent's copies of race_c so child's close drops the last host FD and peer race_s sees EOF */
    for (int i = 0; i < 4; i++) closesocket(race_c[i]);
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "wait adopt_child");
        DWORD ec = 1;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "adopt_child exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    for (int i = 0; i < 4; i++) {
        DWORD tv = 500;
        setsockopt(race_s[i], SOL_SOCKET, SO_RCVTIMEO, (char *)&tv, sizeof tv);
        char c;
        CHECK(recv(race_s[i], &c, 1, 0) == 0, "adopt race peer %d expected EOF after child close", i);
        closesocket(race_s[i]);
    }
    closesocket(s_c); closesocket(s_s); closesocket(s_lis); closesocket(s_udp);
    closesocket(s_sync_c); closesocket(s_sync_s);
}

/* ---- TMR-5: Winsock DNS cache CLOCK_BOOTTIME suspend expiry & live /etc/resolv.conf invalidation ---- */
static int resolve_v4(const char *host, uint32_t *ip_out)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int r = getaddrinfo(host, "80", &hints, &res);
    if (r == 0 && res && res->ai_addr) {
        *ip_out = ntohl(((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr);
        freeaddrinfo(res);
    }
    return r;
}

typedef struct { HANDLE go; uint32_t stale; volatile LONG bad; } dns_conc_ctx;
static DWORD WINAPI dns_conc_worker(void *p)
{
    dns_conc_ctx *c = (dns_conc_ctx *)p;
    WaitForSingleObject(c->go, 5000);
    uint32_t ip = 0;
    if (resolve_v4("ctime.titania.test", &ip) != 0 || ip <= c->stale || ip > c->stale + 8u) InterlockedIncrement(&c->bad);
    return 0;
}

static void part_dns(void)
{
    HMODULE u32 = LoadLibraryA("user32.dll");
    BOOL (WINAPI *sleep_now)(int) = (BOOL (WINAPI *)(int))(void *)GetProcAddress(u32, "TitaniaTestSlept");
    CHECK(sleep_now != NULL, "no TitaniaTestSlept hook (TITANIA_TEST_HOOKS=1 required)");
    const char *dir = getenv("H7_DNS_DIR");
    CHECK(dir != NULL && *dir != '\0', "H7_DNS_DIR missing");
    if (!sleep_now || !dir) return;

    /* 1. Positive cache (30 s TTL) must expire across host suspend (CLOCK_BOOTTIME, not CLOCK_MONOTONIC) */
    uint32_t ip1 = 0, ip2 = 0, ip3 = 0;
    CHECK(resolve_v4("suspend.titania.test", &ip1) == 0 && ip1 == 0x7f00000bu, "dns suspend q1 ip=0x%08x", ip1);
    CHECK(resolve_v4("suspend.titania.test", &ip2) == 0 && ip2 == 0x7f00000bu, "dns suspend cached ip=0x%08x", ip2);
    CHECK(sleep_now(35000), "TitaniaTestSlept(35000)");
    CHECK(resolve_v4("suspend.titania.test", &ip3) == 0 && ip3 == 0x7f00000cu,
          "TMR-5 positive cache stale after 35s suspend: got 0x%08x want 0x7f00000c", ip3);

    /* 2. Negative cache (2 s TTL) must expire across host suspend */
    uint32_t nip = 0;
    int nr1 = resolve_v4("nohost.titania.test", &nip);
    CHECK(nr1 == WSAHOST_NOT_FOUND, "dns nohost q1 r=%d", nr1);
    int nr2 = resolve_v4("nohost.titania.test", &nip);
    CHECK(nr2 == WSAHOST_NOT_FOUND, "dns nohost cached r=%d", nr2);
    CHECK(sleep_now(40000), "TitaniaTestSlept(40000)");
    int nr3 = resolve_v4("nohost.titania.test", &nip);
    CHECK(nr3 == 0 && nip == 0x7f000037u,
          "TMR-5 negative cache stale after 5s suspend: r=%d ip=0x%08x want 0/0x7f000037", nr3, nip);

    /* 3. Live /etc/resolv.conf change invalidates cache without loading/calling iphlpapi */
    uint32_t sip1 = 0, sip2 = 0, sip3 = 0;
    CHECK(resolve_v4("switch.titania.test", &sip1) == 0 && sip1 == 0x7f000065u, "dns switch q1 ip=0x%08x", sip1);
    CHECK(resolve_v4("switch.titania.test", &sip2) == 0 && sip2 == 0x7f000065u, "dns switch cached ip=0x%08x", sip2);
    char flip[320], flipped[320];
    snprintf(flip, sizeof flip, "Z:%s/flip", dir);
    snprintf(flipped, sizeof flipped, "Z:%s/flipped", dir);
    HANDLE hf = CreateFileA(flip, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create flip trigger");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    for (int k = 0; k < 100 && GetFileAttributesA(flipped) == INVALID_FILE_ATTRIBUTES; k++) Sleep(20);
    CHECK(GetFileAttributesA(flipped) != INVALID_FILE_ATTRIBUTES, "resolv.conf flip did not complete");
    Sleep(150);   /* past rate-limit interval (100 ms), far below 30 s TTL */
    CHECK(resolve_v4("switch.titania.test", &sip3) == 0 && sip3 == 0x7f000066u,
          "TMR-5 cache missed live /etc/resolv.conf change: got 0x%08x want 0x7f000066", sip3);

    /* 4. Review #381 #2: mtime- and size-preserving /etc/resolv.conf update (only ctime changes) + concurrent lookups */
    uint32_t cip1 = 0, cip2 = 0;
    CHECK(resolve_v4("ctime.titania.test", &cip1) == 0 && cip1 == 0x7f0000c9u, "dns ctime q1 ip=0x%08x", cip1);
    CHECK(resolve_v4("ctime.titania.test", &cip2) == 0 && cip2 == 0x7f0000c9u, "dns ctime cached ip=0x%08x", cip2);
    char cflip[320], cflipped[320];
    snprintf(cflip, sizeof cflip, "Z:%s/flip_ctime", dir);
    snprintf(cflipped, sizeof cflipped, "Z:%s/flipped_ctime", dir);
    HANDLE hcf = CreateFileA(cflip, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hcf != INVALID_HANDLE_VALUE, "create flip_ctime trigger");
    if (hcf != INVALID_HANDLE_VALUE) CloseHandle(hcf);
    for (int k = 0; k < 100 && GetFileAttributesA(cflipped) == INVALID_FILE_ATTRIBUTES; k++) Sleep(20);
    CHECK(GetFileAttributesA(cflipped) != INVALID_FILE_ATTRIBUTES, "resolv.conf ctime flip did not complete");
    Sleep(150);
    dns_conc_ctx dctx = { CreateEventW(NULL, TRUE, FALSE, NULL), 0x7f0000c9u, 0 };
    HANDLE dth[4];
    for (int i = 0; i < 4; i++) dth[i] = CreateThread(NULL, 0, dns_conc_worker, &dctx, 0, NULL);
    Sleep(5);
    SetEvent(dctx.go);
    CHECK(WaitForMultipleObjects(4, dth, TRUE, 5000) == WAIT_OBJECT_0, "dns ctime concurrent join");
    for (int i = 0; i < 4; i++) CloseHandle(dth[i]);
    CloseHandle(dctx.go);
    CHECK(dctx.bad == 0, "TMR-5 ctime/concurrent invalidation failed: bad=%ld (stale cache on mtime-preserving update)", dctx.bad);

    /* 5. Hot-path cached lookup burst stays fast (rate-limited stat) */
    uint32_t cached_ip = 0;
    CHECK(resolve_v4("ctime.titania.test", &cached_ip) == 0 && cached_ip > 0x7f0000c9u, "dns cached_ip=0x%08x", cached_ip);
    ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < 2000; i++) {
        uint32_t hip = 0;
        if (resolve_v4("ctime.titania.test", &hip) != 0 || hip != cached_ip) {
            CHECK(0, "dns burst iter=%d ip=0x%08x want=0x%08x", i, hip, cached_ip);
            break;
        }
    }
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(dt < 1500, "dns 2000 cached lookups too slow: %llu ms", (unsigned long long)dt);
    sleep_now(0);
}

int main(int argc, char **argv)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        printf("FAIL WSAStartup\n");
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "adopt_child")) {
        int rc = run_adopt_child(argc, argv);
        WSACleanup();
        return rc;
    }
    if (argc > 1 && !strcmp(argv[1], "dns")) {
        part_dns();
        WSACleanup();
        if (!g_fail) printf("H7_NET_SOCK dns OK\n");
        fflush(stdout);
        return g_fail != 0;
    }
    part_afd();
    part_udp_peek();
    part_adopt();
    WSACleanup();
    if (!g_fail) printf("H7_NET_SOCK core OK\n");
    fflush(stdout);
    return g_fail != 0;
}
