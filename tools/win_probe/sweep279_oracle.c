/*
 * sweep279_oracle.c - suite "q1440sock4": sockets of this machine only (rows SOCK-Q1, SOCK-Q2, SOCK-Q3).
 *   fionread  (SOCK-Q1) FIONREAD of a UDP socket with several datagrams, after every receive
 *   close     (SOCK-Q2) what a blocking send gives when the socket ends under it, alone, behind an overlapped and behind a blocking one
 *   soerror   (SOCK-Q3, tests/afd.c:570) SO_ERROR after a refused connect, with and without an AFD poll that waits
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <mswsock.h>
#pragma comment(lib, "ws2_32.lib")

static char o_[5000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
static struct sockaddr_in lo(void) { struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); return a; }

/* ==== fionread ==== */
static void f_ask(SOCKET s)
{
    u_long a = 0x1440, b = 0x1440; DWORD n = 0; int r, q;
    r = ioctlsocket(s, FIONREAD, &a); if (r) SAY(" error %d", WSAGetLastError()); else SAY(" %lu", a);
    q = WSAIoctl(s, FIONREAD, NULL, 0, &b, sizeof b, &n, NULL, NULL); if (q != r || a != b) SAY("(WSAIoctl %d: %lu)", q, b);
}
static void grp_fionread(int arg)
{
    static const struct { const char *n; int len[6], many; } k[] = { { "none", { -1 }, 0 }, { "0", { 0, -1 }, 0 }, { "0_3", { 0, 3, -1 }, 0 }, { "3_0", { 3, 0, -1 }, 0 }, { "0_0_5", { 0, 0, 5, -1 }, 0 }, { "3_5_7", { 3, 5, 7, -1 }, 0 },
        { "7_5_3", { 7, 5, 3, -1 }, 0 }, { "1000_2000_1", { 1000, 2000, 1, -1 }, 0 }, { "20000_20000", { 20000, 20000, -1 }, 0 }, { "300_of_1_byte", { -1 }, 300 }, { "3_and_300_of_1_byte", { 3, -1 }, 300 } };
    static char b[70000]; WSADATA wd; int i, c, j;
    (void)arg; WSAStartup(0x202, &wd);
    for (c = 0; c < 2; c++) for (i = 0; i < 11; i++) if (CASE("%s.%s", c ? "connected" : "not_connected", k[i].n)) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = lo(), z = lo(); int n = sizeof a, sent = 0, r;
        bind(s, (void *)&a, sizeof a); getsockname(s, (void *)&a, &n); bind(t, (void *)&z, sizeof z); n = sizeof z; getsockname(t, (void *)&z, &n); if (c) connect(s, (void *)&z, sizeof z);
        for (j = 0; k[i].len[j] >= 0; j++) sent += sendto(t, b, k[i].len[j], 0, (void *)&a, sizeof a) == k[i].len[j];
        for (j = 0; j < k[i].many; j++) sent += sendto(t, b, 1, 0, (void *)&a, sizeof a) == 1;
        Sleep(50); o_[0] = 0; SAY("sent=%d FIONREAD:", sent); f_ask(s);
        { u_long one = 1; ioctlsocket(s, FIONBIO, &one); }
        for (j = 0; j < 5; j++) { r = recv(s, b, sizeof b, 0); if (r < 0) { SAY(" | recv error %d:", WSAGetLastError()); f_ask(s); break; } SAY(" | recv %d:", r); f_ask(s); }
        closesocket(s); closesocket(t); put_row();
    }
}

/* ==== close ==== */
static int tcp_pair(SOCKET *a, SOCKET *b)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in sa = lo(); int n = sizeof sa, r;
    bind(l, (void *)&sa, sizeof sa); listen(l, 1); getsockname(l, (void *)&sa, &n); *a = socket(AF_INET, SOCK_STREAM, 0); r = connect(*a, (void *)&sa, sizeof sa); *b = accept(l, NULL, NULL); closesocket(l); return !r && *b != INVALID_SOCKET;
}
#define BIG (64 << 20)
static char *s_big;
typedef struct { SOCKET s; int len; volatile int r, e; volatile LONG done; DWORD at; } Sender;
static DWORD WINAPI s_run(void *p) { Sender *s = p; s->r = send(s->s, s_big, s->len, 0); s->e = s->r < 0 ? WSAGetLastError() : 0; s->at = GetTickCount(); InterlockedExchange(&s->done, 1); return 0; }
static void grp_close(int arg)
{
    static const char *const fn[] = { "alone", "behind_an_overlapped_send", "behind_a_blocking_send" }, *const an[] = { "closesocket", "shutdown_SD_SEND", "shutdown_SD_BOTH", "CancelIoEx_all", "peer_closes", "peer_resets" };
    WSADATA wd; int f, a, z;
    (void)arg; WSAStartup(0x202, &wd); s_big = VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    for (z = 0; z < 2; z++) for (f = 0; f < 3; f++) for (a = 0; a < 6; a++) if (CASE("SO_SNDBUF_%s.%s.%s", z ? "0" : "default", fn[f], an[a])) {
        static SOCKET s, p; static Sender one, two; static WSAOVERLAPPED ov; HANDLE t1 = NULL, t2; int r = 0, e = 0, zero = 0; WSABUF wb; DWORD n = 0, t0; HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        o_[0] = 0; if (!s_big || !tcp_pair(&s, &p)) { SKIPROW("no_pair"); NEXT_PROCESS(); }
        if (z) setsockopt(s, SOL_SOCKET, SO_SNDBUF, (char *)&zero, sizeof zero);
        if (f == 1) { ov.hEvent = ev; wb.buf = s_big; wb.len = BIG; r = WSASend(s, &wb, 1, &n, 0, &ov, NULL); e = r ? WSAGetLastError() : 0; SAY("overlapped=%d/%d ", r, e); }
        if (f == 2) { one.s = s; one.len = BIG; t1 = CreateThread(NULL, 0, s_run, &one, 0, NULL); Sleep(100); SAY("first_waits=%d ", !one.done); }
        two.s = s; two.len = f ? 100 : BIG; t2 = CreateThread(NULL, 0, s_run, &two, 0, NULL); Sleep(150); SAY("send_waits=%d", !two.done);
        t0 = GetTickCount(); SetLastError(0);
        switch (a) { case 0: r = closesocket(s); break; case 1: r = shutdown(s, SD_SEND); break; case 2: r = shutdown(s, SD_BOTH); break; case 3: r = CancelIoEx((HANDLE)s, NULL); break; case 4: r = closesocket(p); break;
            case 5: { struct linger lg; lg.l_onoff = 1; lg.l_linger = 0; setsockopt(p, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg); r = closesocket(p); break; } }
        SAY(" | %s=%d/%d", an[a], r, a == 3 ? (int)GetLastError() : r ? WSAGetLastError() : 0); (void)t0;
        if (WaitForSingleObject(t2, 1000)) SAY(" | send: still waits"); else SAY(" | send=%s%d/%d", two.r > 0 && two.r != two.len ? "part " : "", two.r > 0 && two.r != two.len ? 1 : two.r, two.e);
        if (f == 1) { if (WaitForSingleObject(ev, 300)) SAY(" overlapped: still waits"); else SAY(" overlapped: %08lX %s", (unsigned long)ov.Internal, !ov.InternalHigh ? "0 bytes" : ov.InternalHigh == BIG ? "all" : "a part"); }
        if (f == 2) { if (WaitForSingleObject(t1, 300)) SAY(" first: still waits"); else SAY(" first=%s/%d", one.r < 0 ? "-1" : one.r == BIG ? "all" : "a part", one.e); }
        put_row(); NEXT_PROCESS();
    }
}

/* ==== soerror ==== */
#pragma pack(push, 4)
typedef struct { LONGLONG timeout; ULONG count; ULONG excl; struct { SOCKET s; int flags, status; } e[1]; } Poll;
#pragma pack(pop)
static HANDLE afd_open(void)
{
    PF(NTS, (WINAPI *op))(HANDLE *, ACCESS_MASK, OAttr *, Iosb *, ULONG, ULONG) = GET(g_nt, "NtOpenFile"); static WCHAR n[] = L"\\Device\\Afd\\q1440"; UStr u; OAttr oa; Iosb io; HANDLE h = NULL;
    u.Buffer = n; u.Length = sizeof n - 2; u.MaximumLength = sizeof n; memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.ObjectName = &u; return op(&h, SYNCHRONIZE, &oa, &io, 3, 0) < 0 ? NULL : h;
}
static void so(SOCKET s, const char *w) { int e = -1, n = sizeof e; if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &n)) SAY(" | %s: error %d", w, WSAGetLastError()); else SAY(" | %s: SO_ERROR=%d", w, e); }
static void grp_soerror(int arg)
{
    static const char *const cn[] = { "blocking_connect", "nonblocking_connect", "ConnectEx" }, *const pn[] = { "no_poll", "poll_CONNECT_and_CONNECT_ERR", "poll_all_but_CLOSE", "poll_READ" }; static const int pf[] = { 0, 0x140, ~0x20, 1 };
    PF(NTS, (WINAPI *io_))(HANDLE, HANDLE, void *, void *, Iosb *, ULONG, void *, ULONG, void *, ULONG) = GET(g_nt, "NtDeviceIoControlFile"); WSADATA wd; int c, p;
    (void)arg; WSAStartup(0x202, &wd);
    for (c = 0; c < 3; c++) for (p = 0; p < 4; p++) if (CASE("%s.%s", cn[c], pn[p])) {
        SOCKET dead = socket(AF_INET, SOCK_STREAM, 0), s; struct sockaddr_in a = lo(), b = lo(); int n = sizeof a, r; HANDLE h = afd_open(), ev = CreateEventW(NULL, TRUE, FALSE, NULL), e2 = CreateEventW(NULL, TRUE, FALSE, NULL); static Poll in, out; static Iosb io; NTS st = 0; u_long one = 1; static OVERLAPPED ov;
        bind(dead, (void *)&a, sizeof a); getsockname(dead, (void *)&a, &n); s = socket(AF_INET, SOCK_STREAM, 0); o_[0] = 0;
        if (c == 1) ioctlsocket(s, FIONBIO, &one);
        if (c == 2) bind(s, (void *)&b, sizeof b);
        if (p) { in.timeout = 0x7FFFFFFFFFFFFFFFll; in.count = 1; in.e[0].s = s; in.e[0].flags = pf[p]; st = io_(h, ev, NULL, NULL, &io, 0x12024, &in, sizeof in, &out, sizeof out); SAY("poll=%08lX", st); }
        if (c < 2) { r = connect(s, (void *)&a, sizeof a); SAY(" | connect=%d/%d", r, WSAGetLastError()); }
        else { GUID g = WSAID_CONNECTEX; LPFN_CONNECTEX f = NULL; DWORD got = 0; WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &f, sizeof f, &got, NULL, NULL); ov.hEvent = e2; r = f ? f(s, (void *)&a, sizeof a, NULL, 0, NULL, &ov) : 9; SAY(" | ConnectEx=%d/%d", r, WSAGetLastError()); }
        so(s, "at_once");
        if (c == 1) { fd_set w, x; struct timeval tv = { 5, 0 }; if (!p) { FD_ZERO(&w); FD_ZERO(&x); FD_SET(s, &w); FD_SET(s, &x); r = select(0, NULL, &w, &x, &tv); SAY(" | select=%d writable=%d exception=%d", r, !!FD_ISSET(s, &w), !!FD_ISSET(s, &x)); } else if (p == 3) Sleep(3000); }
        if (c == 2) { r = (int)WaitForSingleObject(e2, 5000); SAY(" | wait=%d status=%08lX", r, (unsigned long)ov.Internal); }
        if (p) { r = (int)WaitForSingleObject(ev, c == 1 && p != 3 ? 5000 : 500); if (r) SAY(" | poll still waits"); else SAY(" | poll: %08lX count=%lu flags=%X status=%08X", io.Status, out.count, out.e[0].flags, out.e[0].status); }
        so(s, "then"); so(s, "again"); Sleep(100); so(s, "after_100_ms");
        if (c == 2) { r = setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0); SAY(" | SO_UPDATE_CONNECT_CONTEXT=%d/%d", r, r ? WSAGetLastError() : 0); so(s, "then"); }
        closesocket(s); closesocket(dead); if (p == 3 && !WaitForSingleObject(ev, 500)) SAY(" | poll after closesocket: %08lX count=%lu flags=%X", io.Status, out.count, out.e[0].flags); put_row(); NEXT_PROCESS();
    }
}
static const Group groups[] = { { "fionread", grp_fionread, 0, 0, 10000 }, { "close", grp_close, 0, 0, 30000 }, { "soerror", grp_soerror, 0, 0, 44000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sock4"); }
