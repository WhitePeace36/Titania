/* Wave 1438 Hunt-6 regression test:
 * - Winsock monotonic SO_CONNECT_TIME & SIO_TCP_INFO
 * - ProcessSocketNotifications EPOLLONESHOT re-arming / DISABLE / REMOVE
 * - AFD_POLL burst timeouts & multi-threaded sharded tt_nt_req
 * - MEM_WRITE_WATCH sorted binary search + atomic bounds fast-reject + recv dirty accuracy
 * - Multi-threaded GDI off-lock GetDIBits / SetDIBits / StretchDIBits / SetDIBitsToDevice
 * - GDI owner_kind (cache / CS_OWNDC / CS_CLASSDC), fast DC getters & 0-XMM preservation
 * - User32 >16 properties (ATOM hash index), Z-order hit-testing, OffsetRect 0-XMM, WM_NCLBUTTONDBLCLK on HTMENU
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- helpers for loopback TCP pair ---- */
static int make_tcp_pair(SOCKET *cli_out, SOCKET *srv_out)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(ls, 8) != 0) {
        closesocket(ls);
        return 0;
    }
    int sl = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &sl);
    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (cs == INVALID_SOCKET) { closesocket(ls); return 0; }
    if (connect(cs, (struct sockaddr *)&sa, sizeof sa) != 0) {
        closesocket(cs); closesocket(ls); return 0;
    }
    SOCKET as = accept(ls, NULL, NULL);
    closesocket(ls);
    if (as == INVALID_SOCKET) { closesocket(cs); return 0; }
    *cli_out = cs;
    *srv_out = as;
    return 1;
}

/* ---- 1. SO_CONNECT_TIME & SIO_TCP_INFO monotonic duration ---- */
typedef struct {
    DWORD State;
    DWORD Mss;
    ULONG64 ConnectionTimeMs;
    BOOLEAN TimestampsEnabled;
    DWORD RttUs;
    DWORD MinRttUs;
    DWORD BytesInFlight;
    DWORD Cwnd;
    DWORD SndWnd;
    DWORD RcvWnd;
    DWORD RcvBuf;
    ULONG64 BytesOut;
    ULONG64 BytesIn;
    DWORD BytesReordered;
    DWORD BytesRetrans;
    DWORD FastRetrans;
    DWORD DupAcksIn;
    DWORD TimeoutEpisodes;
    BYTE SynRetrans;
} MY_TCP_INFO_v0;

typedef struct {
    SOCKET s;
    volatile LONG stop;
    volatile LONG polls;
    volatile LONG bad_ct;
    volatile LONG bad_ti;
    volatile int worst_ct;
    volatile ULONG64 worst_ti;
} reuse_race_ctx;

static DWORD WINAPI reuse_race_worker(LPVOID arg)
{
    reuse_race_ctx *c = (reuse_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        int ct = -2, cl = sizeof ct;
        if (getsockopt(c->s, SOL_SOCKET, 0x700C /* SO_CONNECT_TIME */, (char *)&ct, &cl) == 0) {
            if (ct != -1 && (ct < 0 || ct >= 60)) {
                c->worst_ct = ct;
                InterlockedIncrement(&c->bad_ct);
            }
        }
        MY_TCP_INFO_v0 ti;
        memset(&ti, 0, sizeof ti);
        DWORD ver = 0, got = 0;
        if (WSAIoctl(c->s, 0xD8000027u /* SIO_TCP_INFO */, &ver, sizeof ver, &ti, sizeof ti, &got, NULL, NULL) == 0 && got == sizeof ti) {
            if (ti.ConnectionTimeMs >= 60000ull) {
                c->worst_ti = ti.ConnectionTimeMs;
                InterlockedIncrement(&c->bad_ti);
            }
        }
        InterlockedIncrement(&c->polls);
    }
    return 0;
}

static void test_ws2_connect_time(void)
{
    SOCKET fresh = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(fresh != INVALID_SOCKET, "fresh socket");
    int ct = 999, cl = sizeof ct;
    CHECK(getsockopt(fresh, SOL_SOCKET, 0x700C /* SO_CONNECT_TIME */, (char *)&ct, &cl) == 0 && ct == -1,
          "unconnected SO_CONNECT_TIME expected -1 got %d", ct);
    closesocket(fresh);

    SOCKET cs = INVALID_SOCKET, as = INVALID_SOCKET;
    CHECK(make_tcp_pair(&cs, &as), "make_tcp_pair for connect_time");
    if (cs == INVALID_SOCKET) return;

    ct = -2; cl = sizeof ct;
    CHECK(getsockopt(cs, SOL_SOCKET, 0x700C, (char *)&ct, &cl) == 0 && ct >= 0 && ct < 60,
          "connected SO_CONNECT_TIME=%d", ct);

    MY_TCP_INFO_v0 ti1, ti2;
    memset(&ti1, 0, sizeof ti1);
    memset(&ti2, 0, sizeof ti2);
    DWORD ver = 0, got = 0;
    int rc = WSAIoctl(cs, 0xD8000027u /* SIO_TCP_INFO */, &ver, sizeof ver, &ti1, sizeof ti1, &got, NULL, NULL);
    CHECK(rc == 0 && got == sizeof ti1, "SIO_TCP_INFO #1 rc=%d got=%lu err=%d", rc, (unsigned long)got, WSAGetLastError());
    CHECK(ti1.ConnectionTimeMs < 60000ull, "SIO_TCP_INFO #1 time=%llu", (unsigned long long)ti1.ConnectionTimeMs);

    Sleep(120);
    rc = WSAIoctl(cs, 0xD8000027u, &ver, sizeof ver, &ti2, sizeof ti2, &got, NULL, NULL);
    CHECK(rc == 0 && got == sizeof ti2, "SIO_TCP_INFO #2 rc=%d", rc);
    CHECK(ti2.ConnectionTimeMs >= ti1.ConnectionTimeMs + 50ull && ti2.ConnectionTimeMs < 60000ull,
          "SIO_TCP_INFO monotonic t1=%llu t2=%llu",
          (unsigned long long)ti1.ConnectionTimeMs, (unsigned long long)ti2.ConnectionTimeMs);

    ct = -2; cl = sizeof ct;
    CHECK(getsockopt(as, SOL_SOCKET, 0x700C, (char *)&ct, &cl) == 0 && ct >= 0 && ct < 60,
          "accepted SO_CONNECT_TIME=%d", ct);

    closesocket(cs);
    closesocket(as);

    /* Concurrent DisconnectEx(TF_REUSE_SOCKET) + ConnectEx vs SO_CONNECT_TIME / SIO_TCP_INFO race test:
     * single atomic connected_at_ms must never jump to host uptime during socket reuse transitions. */
    typedef BOOL (WINAPI *pfn_ConnectEx)(SOCKET, const struct sockaddr *, int, PVOID, DWORD, LPDWORD, LPOVERLAPPED);
    typedef BOOL (WINAPI *pfn_DisconnectEx)(SOCKET, LPOVERLAPPED, DWORD, DWORD);
    static const GUID g_connect_ex = { 0x25a207b9, 0xddf3, 0x4660, { 0x8e,0xe9,0x76,0xe5,0x8c,0x74,0x06,0x3e } };
    static const GUID g_disconnect_ex = { 0x7fda2e11, 0x8630, 0x436f, { 0xa0,0x31,0xf5,0x36,0xa6,0xee,0xc1,0x57 } };

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in lsa;
    memset(&lsa, 0, sizeof lsa);
    lsa.sin_family = AF_INET;
    lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int lsl = sizeof lsa;
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&lsa, sizeof lsa) == 0 &&
          listen(ls, 16) == 0 && getsockname(ls, (struct sockaddr *)&lsa, &lsl) == 0, "reuse listener");
    SOCKET rs = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    struct sockaddr_in bsa;
    memset(&bsa, 0, sizeof bsa);
    bsa.sin_family = AF_INET;
    bsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(rs != INVALID_SOCKET && bind(rs, (struct sockaddr *)&bsa, sizeof bsa) == 0, "reuse client bind");

    pfn_ConnectEx fn_cex = NULL;
    pfn_DisconnectEx fn_dex = NULL;
    DWORD cb = 0;
    CHECK(WSAIoctl(rs, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&g_connect_ex, sizeof g_connect_ex,
                   &fn_cex, sizeof fn_cex, &cb, NULL, NULL) == 0 && fn_cex != NULL, "load ConnectEx");
    CHECK(WSAIoctl(rs, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&g_disconnect_ex, sizeof g_disconnect_ex,
                   &fn_dex, sizeof fn_dex, &cb, NULL, NULL) == 0 && fn_dex != NULL, "load DisconnectEx");

    if (fn_cex && fn_dex) {
        reuse_race_ctx rctx;
        memset(&rctx, 0, sizeof rctx);
        rctx.s = rs;
        HANDLE th = CreateThread(NULL, 0, reuse_race_worker, &rctx, 0, NULL);
        CHECK(th != NULL, "reuse_race_worker thread");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 40; i++) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            DWORD sent = 0;
            BOOL ok = fn_cex(rs, (struct sockaddr *)&lsa, sizeof lsa, NULL, 0, &sent, &ov);
            if (!ok) {
                DWORD e = WSAGetLastError();
                CHECK(e == WSA_IO_PENDING, "ConnectEx iter %d err=%lu", i, (unsigned long)e);
                if (e == WSA_IO_PENDING) {
                    DWORD tr = 0, fl = 0;
                    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 &&
                          WSAGetOverlappedResult(rs, &ov, &tr, FALSE, &fl), "ConnectEx wait %d", i);
                }
            }
            SOCKET acc = accept(ls, NULL, NULL);
            CHECK(acc != INVALID_SOCKET, "reuse accept %d", i);
            /* DisconnectEx(TF_REUSE_SOCKET) synchronously clears connected_at_ms and resets socket for reuse */
            BOOL dok = fn_dex(rs, NULL, 0x02 /* TF_REUSE_SOCKET */, 0);
            CHECK(dok, "DisconnectEx(TF_REUSE_SOCKET) iter %d err=%d", i, WSAGetLastError());
            if (acc != INVALID_SOCKET) closesocket(acc);
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "reuse_race_worker exit");
            CloseHandle(th);
        }
        CloseHandle(ev);
        CHECK(rctx.polls > 0, "reuse race reader executed polls=%ld", (long)rctx.polls);
        CHECK(rctx.bad_ct == 0, "SO_CONNECT_TIME race bad=%ld worst=%d", (long)rctx.bad_ct, rctx.worst_ct);
        CHECK(rctx.bad_ti == 0, "SIO_TCP_INFO race bad=%ld worst=%llu", (long)rctx.bad_ti, (unsigned long long)rctx.worst_ti);
    }
    closesocket(rs);
    closesocket(ls);
}

/* ---- 2. ProcessSocketNotifications oneshot re-arming / DISABLE / REMOVE ---- */
typedef struct {
    SOCKET socket;
    void *completion_key;
    uint16_t event_filter;
    uint8_t operation;
    uint8_t trigger_flags;
    DWORD registration_result;
} MY_SOCK_NOTIFY_REG;

typedef DWORD (WINAPI *pfn_PSN)(HANDLE, UINT32, MY_SOCK_NOTIFY_REG *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);

static void test_process_socket_notifications(void)
{
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    pfn_PSN psn = ws2 ? (pfn_PSN)GetProcAddress(ws2, "ProcessSocketNotifications") : NULL;
    CHECK(psn != NULL, "ProcessSocketNotifications export missing");
    if (!psn) return;

    SOCKET cs = INVALID_SOCKET, as = INVALID_SOCKET;
    CHECK(make_tcp_pair(&cs, &as), "make_tcp_pair for PSN");
    if (cs == INVALID_SOCKET) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");

    MY_SOCK_NOTIFY_REG reg;
    memset(&reg, 0, sizeof reg);
    reg.socket = cs;
    reg.completion_key = (void *)(uintptr_t)0x1234;
    reg.event_filter = 0x01 /* IN */ | 0x02 /* OUT */;
    reg.operation = 0x01 /* ENABLE */;
    reg.trigger_flags = 0x01 /* ONESHOT */ | 0x04 /* LEVEL */;   /* Win11 26100 (RUN24 GT.7, sweep382): ONESHOT alone is WSAEINVAL */

    OVERLAPPED_ENTRY ents[4];
    UINT32 got = 0;
#ifndef _WIN64
    /* Win11 26100 WoW64 (RUN24 GT.5, sweep373/382): every ENABLE returns registrationResult 10022; REMOVE queues 0x80 */
    DWORD st = psn(iocp, 1, &reg, 0, 0, NULL, NULL);
    CHECK(st == 0 && reg.registration_result == WSAEINVAL, "PSN x86 ENABLE st=%lu res=%lu", (unsigned long)st, (unsigned long)reg.registration_result);
    reg.operation = 0x04 /* REMOVE */;
    st = psn(iocp, 1, &reg, 1000, 4, ents, &got);
    CHECK(st == 0 && reg.registration_result == 0 && got == 1 && (ents[0].dwNumberOfBytesTransferred & 0x80),
          "PSN x86 REMOVE st=%lu res=%lu got=%u ev=%#lx", (unsigned long)st, (unsigned long)reg.registration_result, got, got ? (unsigned long)ents[0].dwNumberOfBytesTransferred : 0ul);
#else
    DWORD st = psn(iocp, 1, &reg, 1000, 4, ents, &got);
    CHECK(st == 0 && reg.registration_result == 0 && got >= 1 && (ents[0].dwNumberOfBytesTransferred & 0x02),
          "PSN initial OUT st=%lu res=%lu got=%u ev=%#lx",
          (unsigned long)st, (unsigned long)reg.registration_result, got, got ? (unsigned long)ents[0].dwNumberOfBytesTransferred : 0ul);

    /* Oneshot should stay disarmed until re-armed */
    got = 99;
    st = psn(iocp, 0, NULL, 30, 4, ents, &got);
    CHECK(st == WAIT_TIMEOUT && got == 0, "PSN oneshot disarmed st=%lu got=%u", (unsigned long)st, got);

    /* Re-arm 4 times via EPOLL_CTL_MOD for IN */
    for (int round = 0; round < 4; round++) {
        char tx = (char)('A' + round);
        CHECK(send(as, &tx, 1, 0) == 1, "PSN send round %d", round);
        reg.event_filter = 0x01 /* IN */;
        reg.operation = 0x01 /* ENABLE */;
        reg.trigger_flags = 0x01 /* ONESHOT */ | 0x04 /* LEVEL */;
        got = 0;
        st = psn(iocp, 1, &reg, 1000, 4, ents, &got);
        CHECK(st == 0 && reg.registration_result == 0 && got == 1 && (ents[0].dwNumberOfBytesTransferred & 0x01),
              "PSN re-arm round %d st=%lu res=%lu got=%u ev=%#lx",
              round, (unsigned long)st, (unsigned long)reg.registration_result, got, got ? (unsigned long)ents[0].dwNumberOfBytesTransferred : 0ul);
        char rx = 0;
        CHECK(recv(cs, &rx, 1, 0) == 1 && rx == tx, "PSN recv round %d got=%d", round, rx);
    }

    /* ENABLE then DISABLE before sending: must not notify until re-enabled */
    reg.event_filter = 0x01; reg.operation = 0x01; reg.trigger_flags = 0x01 | 0x04;
    CHECK(psn(iocp, 1, &reg, 0, 0, NULL, NULL) == 0 && reg.registration_result == 0, "PSN pre-disable enable");
    reg.operation = 0x02 /* DISABLE */;
    CHECK(psn(iocp, 1, &reg, 0, 0, NULL, NULL) == 0 && reg.registration_result == 0, "PSN disable");
    char b = 'Z';
    CHECK(send(as, &b, 1, 0) == 1, "PSN send while disabled");
    got = 99;
    st = psn(iocp, 0, NULL, 30, 4, ents, &got);
    CHECK(st == WAIT_TIMEOUT && got == 0, "PSN disabled stayed quiet st=%lu got=%u", (unsigned long)st, got);

    /* Re-enable picks up queued byte */
    reg.operation = 0x01; reg.event_filter = 0x01; reg.trigger_flags = 0x01 | 0x04;
    got = 0;
    st = psn(iocp, 1, &reg, 1000, 4, ents, &got);
    CHECK(st == 0 && got == 1 && (ents[0].dwNumberOfBytesTransferred & 0x01), "PSN re-enable after disable");
    char rxb = 0;
    CHECK(recv(cs, &rxb, 1, 0) == 1 && rxb == 'Z', "PSN drain Z");

    /* REMOVE posts SOCK_NOTIFY_EVENT_REMOVE (0x80) */
    reg.operation = 0x04 /* REMOVE */;
    got = 0;
    st = psn(iocp, 1, &reg, 1000, 4, ents, &got);
    CHECK(st == 0 && reg.registration_result == 0 && got == 1 && (ents[0].dwNumberOfBytesTransferred & 0x80),
          "PSN remove st=%lu got=%u ev=%#lx", (unsigned long)st, got, got ? (unsigned long)ents[0].dwNumberOfBytesTransferred : 0ul);
#endif

    CloseHandle(iocp);
    closesocket(cs);
    closesocket(as);
}

/* ---- 3. AFD_POLL burst timeouts & multi-threaded sharded tt_nt_req ---- */
typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } MY_UNICODE_STRING;
typedef struct { ULONG Length; HANDLE RootDirectory; MY_UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } MY_OBJECT_ATTRIBUTES;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } MY_IO_STATUS_BLOCK;
typedef NTSTATUS (NTAPI *pfn_NtCreateFile)(HANDLE *, ACCESS_MASK, MY_OBJECT_ATTRIBUTES *, MY_IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *pfn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, MY_IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);

#pragma pack(push, 4)
typedef struct { ULONG_PTR socket; int flags, status; } AFD_POLL_HANDLE_INFO_;
typedef struct { int64_t timeout; ULONG count; BYTE exclusive, pad[3]; AFD_POLL_HANDLE_INFO_ h[1]; } AFD_POLL_INFO_;
#pragma pack(pop)

typedef struct {
    HANDLE afd;
    SOCKET s;
    pfn_NtDeviceIoControlFile nt_ioctl;
    int tid;
    volatile LONG ok_count;
} afd_burst_ctx;

static DWORD WINAPI afd_burst_worker(LPVOID arg)
{
    afd_burst_ctx *c = (afd_burst_ctx *)arg;
    enum { N = 16 };
    AFD_POLL_INFO_ in[N], out[N];
    MY_IO_STATUS_BLOCK iosb[N];
    HANDLE evs[N];
    for (int i = 0; i < N; i++) {
        evs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(&in[i], 0, sizeof in[i]);
        memset(&out[i], 0, sizeof out[i]);
        memset(&iosb[i], 0, sizeof iosb[i]);
        /* Staggered negative 100ns relative timeouts: 15ms..60ms */
        in[i].timeout = -(int64_t)(15 + ((i * 7 + c->tid * 3) % 45)) * 10000LL;
        in[i].count = 1;
        in[i].h[0].socket = (ULONG_PTR)c->s;
        in[i].h[0].flags = 1 /* AFD_POLL_RECEIVE */;
        NTSTATUS st = c->nt_ioctl(c->afd, evs[i], NULL, NULL, &iosb[i], 0x00012024u,
                                  &in[i], sizeof in[i], &out[i], sizeof out[i]);
        if (st == 0x103 /* STATUS_PENDING */) continue;
        if (st == 0x102 /* STATUS_TIMEOUT */) SetEvent(evs[i]);
    }
    DWORD wr = WaitForMultipleObjects(N, evs, TRUE, 5000);
    if (wr < WAIT_OBJECT_0 + N) {
        LONG ok = 0;
        for (int i = 0; i < N; i++)
            if (iosb[i].Status == (NTSTATUS)0x102 /* STATUS_TIMEOUT */) ok++;
        c->ok_count = ok;
    }
    for (int i = 0; i < N; i++) CloseHandle(evs[i]);
    return 0;
}

static void test_afd_poll_burst(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateFile nt_create = (pfn_NtCreateFile)GetProcAddress(nt, "NtCreateFile");
    pfn_NtDeviceIoControlFile nt_ioctl = (pfn_NtDeviceIoControlFile)GetProcAddress(nt, "NtDeviceIoControlFile");
    CHECK(nt_create && nt_ioctl, "ntdll exports");
    if (!nt_create || !nt_ioctl) return;

    static WCHAR dev_name[] = L"\\Device\\Afd\\Hunt6";
    MY_UNICODE_STRING us = { (USHORT)(wcslen(dev_name) * 2), (USHORT)(sizeof dev_name), dev_name };
    MY_OBJECT_ATTRIBUTES oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    MY_IO_STATUS_BLOCK isb = { { 0 }, 0 };
    HANDLE afd = NULL;
    NTSTATUS st = nt_create(&afd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &isb, NULL, 0,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0, NULL, 0);
    CHECK(st == 0 && afd != NULL, "NtCreateFile(\\Device\\Afd) st=%#lx", (unsigned long)st);
    if (st != 0 || !afd) return;

    SOCKET cs = INVALID_SOCKET, as = INVALID_SOCKET;
    CHECK(make_tcp_pair(&cs, &as), "make_tcp_pair for AFD");
    if (cs == INVALID_SOCKET) { CloseHandle(afd); return; }

    /* 4 threads x 16 staggered timed AFD_POLLs = 64 concurrent heap entries */
    afd_burst_ctx ctx[4];
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        ctx[i].afd = afd; ctx[i].s = cs; ctx[i].nt_ioctl = nt_ioctl; ctx[i].tid = i; ctx[i].ok_count = 0;
        ths[i] = CreateThread(NULL, 0, afd_burst_worker, &ctx[i], 0, NULL);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 8000) < WAIT_OBJECT_0 + 4, "AFD burst threads completed");
    for (int i = 0; i < 4; i++) {
        CloseHandle(ths[i]);
        CHECK(ctx[i].ok_count == 16, "AFD burst thread %d ok=%ld/16", i, (long)ctx[i].ok_count);
    }

    /* Pending AFD_POLL_RECEIVE wakes when peer sends 1 byte (tests state-unchanged arm + ready) */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    AFD_POLL_INFO_ in, out;
    memset(&in, 0, sizeof in); memset(&out, 0, sizeof out); memset(&isb, 0, sizeof isb);
    in.timeout = -5000LL * 10000LL;
    in.count = 1;
    in.h[0].socket = (ULONG_PTR)cs;
    in.h[0].flags = 1 /* AFD_POLL_RECEIVE */;
    st = nt_ioctl(afd, ev, NULL, NULL, &isb, 0x00012024u, &in, sizeof in, &out, sizeof out);
    CHECK(st == 0x103, "AFD pending read st=%#lx", (unsigned long)st);
    char ping = 'P';
    CHECK(send(as, &ping, 1, 0) == 1, "AFD send wake byte");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && isb.Status == 0 && out.count == 1 && (out.h[0].flags & 1),
          "AFD wake st=%#lx cnt=%lu fl=%#x", (unsigned long)isb.Status, (unsigned long)out.count, out.h[0].flags);
    char pong = 0;
    CHECK(recv(cs, &pong, 1, 0) == 1 && pong == 'P', "AFD drain P");

    CloseHandle(ev);
    CloseHandle(afd);
    closesocket(cs);
    closesocket(as);
}

/* ---- 4. MEM_WRITE_WATCH sorted binary search + atomic bounds + recv dirty accuracy ---- */
static void test_writewatch_recv(void)
{
    void *regs[4] = { NULL, NULL, NULL, NULL };
    for (int i = 0; i < 4; i++) {
        regs[i] = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        if (!regs[i] && i == 0 && GetLastError() == ERROR_NOT_SUPPORTED) {
            /* Linux < 6.7 / userfaultfd disabled */
            return;
        }
        CHECK(regs[i] != NULL, "VirtualAlloc(MEM_WRITE_WATCH) #%d err=%lu", i, (unsigned long)GetLastError());
    }
    for (int i = 0; i < 4; i++)
        if (regs[i]) CHECK(ResetWriteWatch(regs[i], 65536) == 0, "ResetWriteWatch #%d", i);

    SOCKET cs = INVALID_SOCKET, as = INVALID_SOCKET;
    CHECK(make_tcp_pair(&cs, &as), "make_tcp_pair for writewatch");
    if (cs != INVALID_SOCKET && regs[1]) {
        /* 4a: Non-overlapping stack buffer recv (hits O(1) lock-free bounds fast-reject) */
        const char msg1[] = "fast-reject-payload";
        char stk[64] = { 0 };
        CHECK(send(as, msg1, (int)sizeof msg1, 0) == (int)sizeof msg1, "ww send #1");
        int n = recv(cs, stk, sizeof msg1, MSG_WAITALL);
        CHECK(n == (int)sizeof msg1 && memcmp(stk, msg1, sizeof msg1) == 0, "ww recv #1 fast-reject");

        /* 4b: Recv directly into MEM_WRITE_WATCH page must NOT mark clean page dirty */
        const char msg2[] = "into-write-watch-page";
        char *ww_buf = (char *)regs[1] + 4096;
        CHECK(send(as, msg2, (int)sizeof msg2, 0) == (int)sizeof msg2, "ww send #2");
        n = recv(cs, ww_buf, sizeof msg2, MSG_WAITALL);
        CHECK(n == (int)sizeof msg2 && memcmp(ww_buf, msg2, sizeof msg2) == 0, "ww recv #2 into watched");

        void *addrs[16]; ULONG_PTR cnt = 16; DWORD gran = 0;
        CHECK(GetWriteWatch(0, regs[1], 65536, addrs, &cnt, &gran) == 0 && cnt == 0,
              "recv into clean write-watch page marked %lu dirty", (unsigned long)cnt);

        /* 4c: User write to page 3 MUST be detected */
        *((volatile char *)regs[1] + 3 * 4096) = 0x5A;
        cnt = 16;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, regs[1], 65536, addrs, &cnt, &gran) == 0 &&
              cnt == 1 && addrs[0] == (char *)regs[1] + 3 * 4096,
              "user write watch cnt=%lu p0=%p", (unsigned long)cnt, cnt ? addrs[0] : NULL);

        /* 4d: VirtualProtect on unwatched allocation (fast-reject) */
        void *plain = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (plain) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(plain, 4096, PAGE_READONLY, &oldp) != 0, "VirtualProtect plain");
            VirtualFree(plain, 0, MEM_RELEASE);
        }
        closesocket(cs);
        closesocket(as);
    }
    /* Free in shuffled order to exercise sorted array removals + min/max updates */
    int order[4] = { 2, 0, 3, 1 };
    for (int i = 0; i < 4; i++)
        if (regs[order[i]]) CHECK(VirtualFree(regs[order[i]], 0, MEM_RELEASE) != 0, "VirtualFree ww #%d", order[i]);
}

/* ---- 5. Multi-threaded GDI off-lock DIB ops + DC owner_kind + fast getters ---- */
typedef struct { int id; volatile LONG ok; } gdi_thr_ctx;

static DWORD WINAPI gdi_dib_worker(LPVOID arg)
{
    gdi_thr_ctx *c = (gdi_thr_ctx *)arg;
    const int W = 128, H = 128;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, W, H);
    /* Ensure 32bpp DIB section so pixel round-trip is exact */
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *sec_bits = NULL;
    HBITMAP dib = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &sec_bits, NULL, 0);
    HGDIOBJ old = SelectObject(dc, dib);

    uint32_t *src = (uint32_t *)malloc((size_t)W * H * 4);
    uint32_t *dst = (uint32_t *)calloc((size_t)W * H, 4);
    uint32_t color = 0x00102030u + (uint32_t)(c->id * 0x00110507u);
    for (int i = 0; i < W * H; i++) src[i] = color;

    int good = 1;
    for (int iter = 0; iter < 8 && good; iter++) {
        uint32_t c1 = color ^ (uint32_t)(iter * 0x00010203u);
        for (int i = 0; i < W * H; i++) src[i] = c1;
        /* SetDIBits -> GetDIBits */
        int r1 = SetDIBits(dc, dib, 0, H, src, &bi, DIB_RGB_COLORS);
        if (r1 != H) { fprintf(stderr, "w%d i%d SetDIBits=%d\n", c->id, iter, r1); good = 0; break; }
        memset(dst, 0, (size_t)W * H * 4);
        int r2 = GetDIBits(dc, dib, 0, H, dst, &bi, DIB_RGB_COLORS);
        if (r2 != H) { fprintf(stderr, "w%d i%d GetDIBits=%d\n", c->id, iter, r2); good = 0; break; }
        if ((dst[0] & 0xFFFFFFu) != (c1 & 0xFFFFFFu) || (dst[W * H - 1] & 0xFFFFFFu) != (c1 & 0xFFFFFFu)) {
            fprintf(stderr, "w%d i%d GetDIBits px=%#x,%#x exp=%#x\n", c->id, iter, dst[0], dst[W * H - 1], c1);
            good = 0; break;
        }

        /* StretchDIBits */
        uint32_t c2 = color ^ 0x00334455u;
        for (int i = 0; i < W * H; i++) src[i] = c2;
        int r3 = StretchDIBits(dc, 0, 0, W, H, 0, 0, W, H, src, &bi, DIB_RGB_COLORS, SRCCOPY);
        if (r3 <= 0) { fprintf(stderr, "w%d i%d StretchDIBits=%d\n", c->id, iter, r3); good = 0; break; }
        if ((((uint32_t *)sec_bits)[0] & 0xFFFFFFu) != (c2 & 0xFFFFFFu)) {
            fprintf(stderr, "w%d i%d StretchDIBits px=%#x exp=%#x\n", c->id, iter, ((uint32_t *)sec_bits)[0], c2);
            good = 0; break;
        }

        /* SetDIBitsToDevice */
        uint32_t c3 = color ^ 0x00661122u;
        for (int i = 0; i < W * H; i++) src[i] = c3;
        int r4 = SetDIBitsToDevice(dc, 0, 0, W, H, 0, 0, 0, H, src, &bi, DIB_RGB_COLORS);
        if (r4 != H) { fprintf(stderr, "w%d i%d SetDIBitsToDevice=%d\n", c->id, iter, r4); good = 0; break; }
        if ((((uint32_t *)sec_bits)[W * 3 + 7] & 0xFFFFFFu) != (c3 & 0xFFFFFFu)) {
            fprintf(stderr, "w%d i%d SetDIBitsToDevice px=%#x exp=%#x\n", c->id, iter, ((uint32_t *)sec_bits)[W * 3 + 7], c3);
            good = 0; break;
        }
    }

    SelectObject(dc, old);
    DeleteObject(dib);
    DeleteObject(bmp);
    DeleteDC(dc);
    free(src);
    free(dst);
    c->ok = good;
    return 0;
}

static void test_gdi_mt_and_fast(void)
{
    gdi_thr_ctx ctx[4];
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        ctx[i].id = i; ctx[i].ok = 0;
        ths[i] = CreateThread(NULL, 0, gdi_dib_worker, &ctx[i], 0, NULL);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 10000) < WAIT_OBJECT_0 + 4, "GDI MT workers finished");
    for (int i = 0; i < 4; i++) {
        CloseHandle(ths[i]);
        CHECK(ctx[i].ok == 1, "GDI MT worker %d failed", i);
    }

    /* Fast DC getters + owner_kind (cache / CS_OWNDC / CS_CLASSDC) */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.style = CS_OWNDC;
    wc.lpszClassName = L"Hunt6OwnDC";
    RegisterClassW(&wc);
    HWND h_own = CreateWindowW(wc.lpszClassName, L"own", WS_OVERLAPPEDWINDOW, 0, 0, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(h_own != NULL, "CreateWindow CS_OWNDC");
    HDC odc = GetDC(h_own);
    CHECK(odc != NULL, "GetDC own");
    SetDCBrushColor(odc, RGB(0x12, 0x34, 0x56));
    SetDCPenColor(odc, RGB(0x78, 0x9A, 0xBC));
    int prev_r2 = SetROP2(odc, R2_XORPEN);
    CHECK(prev_r2 == R2_COPYPEN, "SetROP2 prev=%d", prev_r2);
    CHECK(SetROP2(odc, R2_XORPEN) == R2_XORPEN, "SetROP2 noop fast path");
    CHECK(GetDCBrushColor(odc) == RGB(0x12, 0x34, 0x56), "GetDCBrushColor=%#lx", (unsigned long)GetDCBrushColor(odc));
    CHECK(GetDCPenColor(odc) == RGB(0x78, 0x9A, 0xBC), "GetDCPenColor=%#lx", (unsigned long)GetDCPenColor(odc));
    POINT org = { -99, -99 };
    CHECK(GetDCOrgEx(odc, &org) && org.x >= 0 && org.y >= 0, "GetDCOrgEx (%ld,%ld)", (long)org.x, (long)org.y);
    CHECK(GetDeviceCaps(odc, LOGPIXELSX) == 96 && GetDeviceCaps(odc, LOGPIXELSY) == 96 && GetDeviceCaps(odc, PLANES) == 1,
          "GetDeviceCaps own");
    CHECK(ReleaseDC(h_own, odc) == 1, "ReleaseDC own");
    /* CS_OWNDC must keep its handle & state after ReleaseDC */
    HDC odc2 = GetDC(h_own);
    CHECK(odc2 == odc && GetDCBrushColor(odc2) == RGB(0x12, 0x34, 0x56) && GetROP2(odc2) == R2_XORPEN,
          "CS_OWNDC persisted across ReleaseDC");
    ReleaseDC(h_own, odc2);
    DestroyWindow(h_own);

    wc.style = CS_CLASSDC;
    wc.lpszClassName = L"Hunt6ClassDC";
    RegisterClassW(&wc);
    HWND hc1 = CreateWindowW(wc.lpszClassName, L"c1", WS_OVERLAPPEDWINDOW, 0, 0, 100, 80, NULL, NULL, wc.hInstance, NULL);
    HWND hc2 = CreateWindowW(wc.lpszClassName, L"c2", WS_OVERLAPPEDWINDOW, 10, 10, 100, 80, NULL, NULL, wc.hInstance, NULL);
    HDC cdc1 = GetDC(hc1), cdc2 = GetDC(hc2);
    CHECK(cdc1 && cdc1 == cdc2, "CS_CLASSDC shared handle");
    CHECK(ReleaseDC(hc1, cdc1) == 1 && ReleaseDC(hc2, cdc2) == 1, "ReleaseDC class");
    DestroyWindow(hc1);
    DestroyWindow(hc2);

    /* GetObjectW/A */
    HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
    LOGBRUSH lb;
    memset(&lb, 0, sizeof lb);
    CHECK(GetObjectW(br, sizeof lb, &lb) == sizeof lb && lb.lbColor == RGB(1, 2, 3), "GetObjectW brush");
    memset(&lb, 0, sizeof lb);
    CHECK(GetObjectA(br, sizeof lb, &lb) == sizeof lb && lb.lbColor == RGB(1, 2, 3), "GetObjectA brush");
    DeleteObject(br);
}

/* ---- 6. User32 >16 props, Z-order hit-testing, OffsetRect XMM6-15, WM_NCLBUTTONDBLCLK HTMENU ---- */
static int g_enum_count = 0;
static BOOL CALLBACK enum_prop_cb(HWND h, LPCWSTR s, HANDLE d)
{
    (void)h; (void)s; (void)d;
    g_enum_count++;
    return TRUE;
}

static volatile WPARAM g_menu_syscmd = 0;
static LRESULT CALLBACK menu_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SYSCOMMAND) {
        g_menu_syscmd = wp;
        return 0; /* intercept so modal menu loop doesn't block */
    }
    return DefWindowProcW(h, m, wp, lp);
}

#ifdef __x86_64__
static void check_xmm_preserved_offset_rect(void)
{
    uint64_t in[20], out[20];
    for (int i = 0; i < 20; i++) in[i] = 0xA500000000000000ull | ((uint64_t)(i + 1) << 32) | (uint64_t)(0x13579BDFu ^ (i * 0x10101));
    RECT r = { 10, 20, 110, 220 };
    typedef BOOL (WINAPI *pfn_or)(RECT *, int, int);
    volatile pfn_or fn = OffsetRect;
    BOOL ok = FALSE;
    __asm__ __volatile__(
        "movdqu 0x00(%[in]), %%xmm6\n\t"
        "movdqu 0x10(%[in]), %%xmm7\n\t"
        "movdqu 0x20(%[in]), %%xmm8\n\t"
        "movdqu 0x30(%[in]), %%xmm9\n\t"
        "movdqu 0x40(%[in]), %%xmm10\n\t"
        "movdqu 0x50(%[in]), %%xmm11\n\t"
        "movdqu 0x60(%[in]), %%xmm12\n\t"
        "movdqu 0x70(%[in]), %%xmm13\n\t"
        "movdqu 0x80(%[in]), %%xmm14\n\t"
        "movdqu 0x90(%[in]), %%xmm15\n\t"
        "subq $32, %%rsp\n\t"
        "movq %[rp], %%rcx\n\t"
        "movl $5, %%edx\n\t"
        "movl $-3, %%r8d\n\t"
        "call *%[fn]\n\t"
        "addq $32, %%rsp\n\t"
        "movl %%eax, %[ok]\n\t"
        "movdqu %%xmm6,  0x00(%[out])\n\t"
        "movdqu %%xmm7,  0x10(%[out])\n\t"
        "movdqu %%xmm8,  0x20(%[out])\n\t"
        "movdqu %%xmm9,  0x30(%[out])\n\t"
        "movdqu %%xmm10, 0x40(%[out])\n\t"
        "movdqu %%xmm11, 0x50(%[out])\n\t"
        "movdqu %%xmm12, 0x60(%[out])\n\t"
        "movdqu %%xmm13, 0x70(%[out])\n\t"
        "movdqu %%xmm14, 0x80(%[out])\n\t"
        "movdqu %%xmm15, 0x90(%[out])\n\t"
        : [ok] "=m"(ok)
        : [in] "r"(in), [out] "r"(out), [rp] "r"(&r), [fn] "r"(fn)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory", "cc"
    );
    CHECK(ok && r.left == 15 && r.top == 17 && r.right == 115 && r.bottom == 217,
          "OffsetRect result (%ld,%ld,%ld,%ld)", (long)r.left, (long)r.top, (long)r.right, (long)r.bottom);
    CHECK(memcmp(in, out, sizeof in) == 0, "OffsetRect clobbered XMM6-15");
}
#endif

static void test_user32_props_zorder_menu(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = menu_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Hunt6User32";
    RegisterClassW(&wc);

    HMENU mb = CreateMenu();
    AppendMenuW(mb, MF_STRING, 1001, L"&File");
    HWND parent = CreateWindowW(wc.lpszClassName, L"parent", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                50, 50, 300, 250, NULL, mb, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindow parent");

    /* 6a: >16 properties (24 strings + 10 atoms + "#123" vs MAKEINTATOM(123)) */
    WCHAR name[64];
    for (int i = 0; i < 24; i++) {
        wsprintfW(name, L"Hunt6Prop_%02d", i);
        CHECK(SetPropW(parent, name, (HANDLE)(uintptr_t)(0x100 + i)), "SetPropW str %d", i);
    }
    for (int i = 1; i <= 10; i++) {
        CHECK(SetPropW(parent, (LPCWSTR)(ULONG_PTR)(WORD)i, (HANDLE)(uintptr_t)(0x200 + i)), "SetPropW atom %d", i);
    }
    CHECK(SetPropW(parent, L"#123", (HANDLE)(uintptr_t)0x301), "SetPropW #123");
    CHECK(SetPropW(parent, (LPCWSTR)(ULONG_PTR)(WORD)123, (HANDLE)(uintptr_t)0x302), "SetPropW MAKEINTATOM(123)");

    for (int i = 0; i < 24; i++) {
        wsprintfW(name, L"hunt6prop_%02d", i); /* case-insensitive */
        CHECK(GetPropW(parent, name) == (HANDLE)(uintptr_t)(0x100 + i), "GetPropW str %d", i);
    }
    for (int i = 1; i <= 10; i++) {
        CHECK(GetPropW(parent, (LPCWSTR)(ULONG_PTR)(WORD)i) == (HANDLE)(uintptr_t)(0x200 + i), "GetPropW atom %d", i);
    }
    /* Win11 26100 (S121-LU-06): L"#123" and MAKEINTATOM(123) share the same 16-bit integer atom */
    CHECK(GetPropW(parent, L"#123") == (HANDLE)(uintptr_t)0x302, "GetPropW #123 unified with atom 123");
    CHECK(GetPropW(parent, (LPCWSTR)(ULONG_PTR)(WORD)123) == (HANDLE)(uintptr_t)0x302, "GetPropW atom 123 unified with #123");

    g_enum_count = 0;
    EnumPropsW(parent, enum_prop_cb);
    CHECK(g_enum_count == 35, "EnumPropsW count=%d expected 35", g_enum_count);

    /* Remove half and re-verify */
    for (int i = 0; i < 12; i++) {
        wsprintfW(name, L"Hunt6Prop_%02d", i * 2);
        CHECK(RemovePropW(parent, name) == (HANDLE)(uintptr_t)(0x100 + i * 2), "RemovePropW %d", i * 2);
        CHECK(GetPropW(parent, name) == NULL, "GetPropW after remove %d", i * 2);
    }
    for (int i = 0; i < 12; i++) {
        wsprintfW(name, L"Hunt6Prop_%02d", i * 2 + 1);
        CHECK(GetPropW(parent, name) == (HANDLE)(uintptr_t)(0x100 + i * 2 + 1), "GetPropW remaining %d", i * 2 + 1);
    }

    /* 6b: Z-order hit-testing */
    HWND c1 = CreateWindowW(L"STATIC", L"c1", WS_CHILD | WS_VISIBLE | SS_NOTIFY, 10, 10, 80, 80, parent, NULL, wc.hInstance, NULL);
    HWND c2 = CreateWindowW(L"STATIC", L"c2", WS_CHILD | WS_VISIBLE | SS_NOTIFY, 10, 10, 80, 80, parent, NULL, wc.hInstance, NULL);
    HWND c3 = CreateWindowW(L"STATIC", L"c3", WS_CHILD | SS_NOTIFY, 10, 10, 80, 80, parent, NULL, wc.hInstance, NULL); /* hidden */
    SetWindowPos(c1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    SetWindowPos(c3, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE); /* hidden c3 on top, then c1, then c2 */

    POINT cpt = { 30, 30 };
    CHECK(ChildWindowFromPointEx(parent, cpt, CWP_ALL) == c3, "CWP_ALL expected hidden c3");
    CHECK(ChildWindowFromPointEx(parent, cpt, CWP_SKIPINVISIBLE) == c1, "CWP_SKIPINVISIBLE expected c1");
    SetWindowPos(c2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    CHECK(ChildWindowFromPointEx(parent, cpt, CWP_SKIPINVISIBLE) == c2, "CWP_SKIPINVISIBLE after Z swap expected c2");

    POINT spt = cpt;
    ClientToScreen(parent, &spt);
    CHECK(WindowFromPoint(spt) == c2, "WindowFromPoint expected c2");

    /* 6c: OffsetRect (and XMM6-15 preservation on x64) */
#ifdef __x86_64__
    check_xmm_preserved_offset_rect();
#else
    RECT r = { 10, 20, 110, 220 };
    CHECK(OffsetRect(&r, 5, -3) && r.left == 15 && r.top == 17 && r.right == 115 && r.bottom == 217, "OffsetRect i386");
#endif

    /* 6d: WM_NCLBUTTONDBLCLK on HTMENU triggers WM_SYSCOMMAND(SC_MOUSEMENU + HTMENU) */
    g_menu_syscmd = 0;
    DefWindowProcW(parent, WM_NCLBUTTONDBLCLK, HTMENU, MAKELPARAM(60, 60));
    CHECK(g_menu_syscmd == (SC_MOUSEMENU + HTMENU), "WM_NCLBUTTONDBLCLK HTMENU syscmd=%#lx expected %#x",
          (unsigned long)g_menu_syscmd, (unsigned)(SC_MOUSEMENU + HTMENU));

    DestroyWindow(parent);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    test_ws2_connect_time();
    test_process_socket_notifications();
    test_afd_poll_burst();
    test_writewatch_recv();
    test_gdi_mt_and_fast();
    test_user32_props_zorder_menu();
    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "HUNT6_WS2_NTIO_GDI_1438 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("HUNT6_WS2_NTIO_GDI_1438 OK\n");
    return 0;
}
