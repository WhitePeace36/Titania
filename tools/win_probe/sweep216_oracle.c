/*
 * sweep216_oracle.c - suite "q1440netrest": questions 275 to 282 (review of w1440-fix-net-timeouts).
 *   line206    280  the values behind wave_879.c:206 and 211
 *   sendlimit  275  a blocking send, WSASend and TransmitFile with SO_SNDTIMEO against readers of different speed
 *   waitall    276  MSG_WAITALL with SO_RCVTIMEO after a part of the data
 *   badpage    277, 278  receives into memory that cannot be written, per transport, function and buffer
 *   watch      279  which pages GetWriteWatch reports after a receive
 *   filesock   281  ReadFile and WriteFile on plain and overlapped sockets by the state of the connection
 *   partial    282  ReadFile and WSARecv with an OVERLAPPED into two pages of which only the first one is committed
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <mswsock.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "mswsock.lib")
#endif
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
enum { TCP, UDP, UNIX };
static const char *const tn[] = { "tcp", "udp", "af_unix" };
static struct sockaddr_in g_at;             /* where a datagram for the last pair's receiver goes */

static void limit(SOCKET s, int which, DWORD ms) { setsockopt(s, SOL_SOCKET, which, (char *)&ms, sizeof ms); }
static void block(SOCKET s, u_long nb) { ioctlsocket(s, FIONBIO, &nb); }
static const char *span(DWORD ms) { return ms < 70 ? "at_once" : ms < 190 ? "70_to_190_ms" : ms < 400 ? "190_to_400_ms" : ms < 700 ? "400_to_700_ms" : ms < 1000 ? "700_to_1000_ms" : "over_1_s"; }

/* a connected pair: *r is the side under test (flags: those of WSASocketW), *p its peer */
static int pair(int kind, DWORD flags, SOCKET *r, SOCKET *p)
{
    struct sockaddr_in a; int l = sizeof a; SOCKET ls; static int count;
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); *r = *p = INVALID_SOCKET;
    if (kind == UDP) {
        *r = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, flags); *p = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        bind(*r, (struct sockaddr *)&a, sizeof a); getsockname(*r, (struct sockaddr *)&g_at, &l);
        return !connect(*p, (struct sockaddr *)&g_at, sizeof g_at);
    }
    if (kind == UNIX) {
        struct { USHORT family; char path[108]; } u; WCHAR w[MAX_PATH], n[40];
        _snwprintf(n, 40, L"s%d_%lu", ++count, GetTickCount()); path_in(w, n); memset(&u, 0, sizeof u); u.family = 1; WideCharToMultiByte(CP_UTF8, 0, w, -1, u.path, 107, NULL, NULL);
        ls = socket(1, SOCK_STREAM, 0); if (ls == INVALID_SOCKET || bind(ls, (struct sockaddr *)&u, sizeof u) || listen(ls, 1)) return 0;
        *r = WSASocketW(1, SOCK_STREAM, 0, NULL, 0, flags); if (connect(*r, (struct sockaddr *)&u, sizeof u)) return 0;
        *p = accept(ls, NULL, NULL); closesocket(ls); return *p != INVALID_SOCKET;
    }
    ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP); bind(ls, (struct sockaddr *)&a, sizeof a); listen(ls, 1); getsockname(ls, (struct sockaddr *)&a, &l);
    *r = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags); if (connect(*r, (struct sockaddr *)&a, sizeof a)) return 0;
    *p = accept(ls, NULL, NULL); closesocket(ls); return *p != INVALID_SOCKET;
}
static const char *res(int r) { static char t[8][40]; static int k; char *b = t[k++ & 7]; if (r >= 0) sprintf(b, "%d", r); else sprintf(b, "-1(%d)", WSAGetLastError()); return b; }
/* what the connection is good for afterwards: what waits, whether new data arrives, what the peer sees */
static void after(char *o, size_t osize, SOCKET r, SOCKET p, int kind)
{
    char b[64]; int n; size_t l;
#define ADD(...) (l = strlen(o), snprintf(o + l, osize - l, __VA_ARGS__))
    block(r, 1); n = recv(r, b, 63, 0); ADD(" next_recv=%s", res(n)); if (n > 0) { b[n < 20 ? n : 20] = 0; ADD("[%s]", b); }
    n = send(p, "again", 5, 0); ADD(" peer_sends=%s", res(n)); Sleep(30); n = recv(r, b, 63, 0); ADD(" then_recv=%s", res(n));
    n = send(r, "back", 4, 0); if (kind != UDP) ADD(" own_send=%s", res(n));
    if (kind != UDP) { Sleep(10); block(p, 1); n = recv(p, b, 63, 0); ADD(" peer_recv=%s", res(n)); }
}

static void grp_line206(int arg)
{
    WSADATA wd; int u; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    for (u = 0; u < 2; u++) if (CASE("wave_879.%s", u ? "line_211.bind_127.0.0.1:0" : "line_206.recvfrom")) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), c4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP); struct sockaddr_in a, un, f; int l = sizeof a, c1, c2, e2 = 0; char b[16]; DWORD t;
        memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(s, (struct sockaddr *)&a, sizeof a); getsockname(s, (struct sockaddr *)&a, &l);
        memset(&un, 0, sizeof un); un.sin_family = AF_UNSPEC; limit(c4, SO_RCVTIMEO, 1000); c1 = connect(c4, (struct sockaddr *)&a, sizeof a); c2 = connect(c4, (struct sockaddr *)&un, sizeof un); if (c2) e2 = WSAGetLastError();
        t = GetTickCount(); l = sizeof f; a.sin_port = 0; if (!u) CALL(recvfrom(c4, b, sizeof b, 0, (struct sockaddr *)&f, &l)); else CALL(bind(c4, (struct sockaddr *)&a, sizeof a));
        t = GetTickCount() - t; ROW("connect=%d AF_UNSPEC=%d(%d) elapsed=%s", c1, c2, e2, span(t)); closesocket(c4); closesocket(s);
    }
}

/* ==== 275 ==== */
#define BIG (4 * 1024 * 1024)
typedef struct { SOCKET s; int kind; volatile LONG stop; LONGLONG got, wrong_at; int end; } Reader;
static BYTE pat(LONGLONG i) { return (BYTE)(i * 7 + (i >> 9)); }
static DWORD WINAPI reader(void *v)     /* kind 0 never reads, 1: 64 KB every 10 ms, 2: 64 KB every 10 ms for 300 ms and then nothing, 3: nothing for 400 ms, then all, 4: 128 KB every 100 ms */
{
    Reader *r = v; DWORD t0 = GetTickCount(); static char b[131072]; int n, i;
    if (r->kind == 0) { while (!r->stop) Sleep(10); } if (r->kind == 3) Sleep(400);
    for (;;) {
        if (r->kind == 2 && GetTickCount() - t0 > 300) while (!r->stop) Sleep(10);
        n = recv(r->s, b, r->kind == 4 ? 131072 : 65536, 0); if (n <= 0) { r->end = n ? WSAGetLastError() : 0; return 0; }
        for (i = 0; i < n; i++) if (r->wrong_at < 0 && (BYTE)b[i] != pat(r->got + i)) { r->wrong_at = r->got + i; break; }
        r->got += n; if (!r->stop && r->kind != 3) Sleep(r->kind == 4 ? 100 : 10);
    }
}
static void grp_sendlimit(int arg)
{
    static const char *const on[] = { "send", "WSASend", "TransmitFile", "WriteFile" }, *const rn[] = { "nobody_reads", "slow_reader", "reader_stops_after_300_ms", "reader_starts_after_400_ms", "very_slow_reader" }; static const DWORD lim[] = { 200, 0, 1000 };
    static char *big; int o_, r_, l_, i; HANDLE f; WCHAR fn[MAX_PATH]; DWORD n; WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);   /* arg 1: WriteFile with a reader only; without one it never comes back on Windows */
    big = VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); for (i = 0; i < BIG; i++) big[i] = (char)pat(i);
    path_in(fn, L"big"); f = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); WriteFile(f, big, BIG, &n, NULL);
    for (l_ = 0; l_ < 3; l_++) for (o_ = 0; o_ < 4; o_++) for (r_ = 0; r_ < 5; r_++) {
        SOCKET s, p; Reader rd; HANDLE t; DWORD t0, el, sent = 0x1440; char o[900] = ""; LONGLONG ret; int e, x, one_byte, se, bufsize = 65536; if (l_ == 1 && r_ != 1 && r_ != 3) continue; if (l_ == 2 && (o_ > 2 || o_ == 1 || r_ < 2)) continue; if (arg && (o_ != 3 || !r_ || r_ == 2)) continue;
        if (!CASE("%s.%s.SO_SNDTIMEO_%lu", on[o_], rn[r_], lim[l_])) continue;
        if (!pair(TCP, o_ == 3 ? 0 : WSA_FLAG_OVERLAPPED, &s, &p)) { SKIPROW("no_pair"); continue; }
        setsockopt(p, SOL_SOCKET, SO_RCVBUF, (char *)&bufsize, 4); if (lim[l_]) limit(s, SO_SNDTIMEO, lim[l_]); memset(&rd, 0, sizeof rd); rd.s = p; rd.kind = r_; rd.wrong_at = -1; t = CreateThread(NULL, 0, reader, &rd, 0, NULL);
        t0 = GetTickCount();
        if (o_ == 0) CALL(send(s, big, BIG, 0)); else if (o_ == 1) { WSABUF w; w.len = BIG; w.buf = big; CALL(WSASend(s, &w, 1, &sent, 0, NULL, NULL)); }
        else if (o_ == 2) { SetFilePointer(f, 0, NULL, FILE_BEGIN); CALL(TransmitFile(s, f, 0, 0, NULL, NULL, 0)); } else CALL(WriteFile((HANDLE)s, big, BIG, &sent, NULL));
        el = GetTickCount() - t0; ret = g_ret; e = g_err; x = g_exc;
        if (o_ == 1 || o_ == 3) SAY("count=%s ", sent == BIG ? "all" : sent == 0x1440 ? "untouched" : sent ? "a_part" : "0"); if (o_ == 0) SAY("value=%s ", ret == BIG ? "all" : ret > 0 ? "a_part" : "-1");
        SAY("elapsed=%s", span(el)); limit(s, SO_SNDTIMEO, 100); { int l = 4; se = 77; getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&se, &l); } one_byte = send(s, "x", 1, 0); SAY(" SO_ERROR=%d another_send=%s", se, res(one_byte));
        InterlockedExchange(&rd.stop, 1); shutdown(s, SD_SEND); if (WaitForSingleObject(t, 4000)) SAY(" reader_hangs"); SAY(" arrived=%s end=%d content=%s", rd.got == BIG ? "all" : rd.got == BIG + 1 ? "all_and_the_other_byte" : rd.got > BIG ? "more" : rd.got ? "a_part" : "nothing", rd.end, rd.wrong_at < 0 ? "right" : rd.wrong_at == rd.got - 1 ? "right_and_then_the_other_byte" : "WRONG");
        g_ret = ret > 0 && o_ == 0 ? 1 : ret; g_err = (DWORD)e; g_exc = (DWORD)x; ROW("%s", o); closesocket(s); closesocket(p); CloseHandle(t);
        { char k[260]; char d[160]; snprintf(k, sizeof k, "%s.numbers", g_key); snprintf(d, sizeof d, "returned=%lld count=%lu elapsed_ms=%lu arrived=%lld", ret, sent, el, rd.got); line(k, "INFO", "-", "-", d); }
    }
}

/* ==== 276 ==== */
typedef struct { SOCKET s; int step[8], gap[8]; } Feeder;
static DWORD WINAPI feeder(void *v) { Feeder *f = v; int i; for (i = 0; i < 8 && (f->step[i] || f->gap[i]); i++) { Sleep((DWORD)f->gap[i]); if (f->step[i] > 0) send(f->s, "0123456789", f->step[i], 0); else if (f->step[i] == -1) shutdown(f->s, SD_SEND); } return 0; }
static void grp_waitall(int arg)
{
    static const char *const sn[] = { "nothing", "5_waiting_no_more", "5_waiting_rest_after_100_ms", "5_waiting_rest_after_350_ms", "2_bytes_every_120_ms", "5_waiting_then_end", "nothing_then_10_after_100_ms", "10_waiting", "5_waiting_then_2_after_150_ms", "2_waiting_no_more", "9_waiting_no_more", "nothing_then_2_after_150_ms" };
    static const Feeder plan[] = { { 0, { 0 }, { 0 } }, { 0, { 5 }, { 0 } }, { 0, { 5, 5 }, { 0, 150 } }, { 0, { 5, 5 }, { 0, 400 } }, { 0, { 2, 2, 2, 2, 2 }, { 0, 120, 120, 120, 120 } }, { 0, { 5, -1 }, { 0, 150 } }, { 0, { 10 }, { 150 } }, { 0, { 10 }, { 0 } }, { 0, { 5, 2 }, { 0, 150 } }, { 0, { 2 }, { 0 } }, { 0, { 9 }, { 0 } }, { 0, { 2 }, { 150 } } };
    static const char *const an[] = { "recv.MSG_WAITALL", "WSARecv.MSG_WAITALL", "recvfrom.MSG_WAITALL", "recv.no_flag", "WSARecv.MSG_WAITALL.overlapped_event", "recv.MSG_WAITALL.no_limit" }; int a, s_; WSADATA wd; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    for (a = 0; a < 6; a++) for (s_ = 0; s_ < 12; s_++) {
        SOCKET r, p; char b[32]; Feeder f; HANDLE t; char o[700] = ""; DWORD t0, el, n = 0x1440, fl = MSG_WAITALL; WSABUF w; LONGLONG ret; DWORD e, x; if (a == 5 && (s_ < 2 || s_ > 7)) continue; if (!CASE("%s.%s", an[a], sn[s_])) continue;
        if (!pair(TCP, WSA_FLAG_OVERLAPPED, &r, &p)) { SKIPROW("no_pair"); continue; } if (a != 5) limit(r, SO_RCVTIMEO, 200); f = plan[s_]; f.s = p; t = CreateThread(NULL, 0, feeder, &f, 0, NULL); Sleep(40); memset(b, '.', sizeof b); w.buf = b; w.len = 10; t0 = GetTickCount();
        if (a == 0 || a == 5) CALL(recv(r, b, 10, MSG_WAITALL)); else if (a == 1) CALL(WSARecv(r, &w, 1, &n, &fl, NULL, NULL)); else if (a == 2) CALL(recvfrom(r, b, 10, MSG_WAITALL, NULL, NULL)); else if (a == 3) CALL(recv(r, b, 10, 0));
        else { OVERLAPPED ov; memset(&ov, 0, sizeof ov); ov.hEvent = WSACreateEvent(); CALL(WSARecv(r, &w, 1, &n, &fl, &ov, NULL)); SAY("wait=%lu ", g_err == 997 ? WaitForSingleObject(ov.hEvent, 900) : 9999); fl = 0; n = 0; SAY("result=%d ", WSAGetOverlappedResult(r, &ov, &n, FALSE, &fl)); if (g_err == 997 && ov.Internal == 0x103) { CancelIo((HANDLE)r); WaitForSingleObject(ov.hEvent, 500); SAY("cancelled "); } }
        el = GetTickCount() - t0; ret = g_ret; e = g_err; x = g_exc; b[10] = 0; if (a == 1 || a == 4) SAY("count=%lu flags=%lX ", n, fl); SAY("elapsed=%s buffer=%s", span(el), b); WaitForSingleObject(t, 1500); Sleep(20); after(o, sizeof o, r, p, TCP);
        g_ret = ret; g_err = e; g_exc = x; ROW("%s", o); closesocket(r); closesocket(p); CloseHandle(t);
    }
}

/* ==== 277, 278 ==== */
static DWORD WINAPI late(void *v) { Sleep(100); send((SOCKET)(ULONG_PTR)v, "0123456789", 10, 0); return 0; }
static void grp_badpage(int kind)
{
    static const char *const an[] = { "recv", "recv.MSG_PEEK", "WSARecv", "WSARecv.overlapped", "WSARecv.two_buffers" }, *const bn[] = { "NOACCESS", "READONLY", "GUARD", "NULL_length_5", "enough_room_before_a_READONLY_page", "4_bytes_before_a_NOACCESS_page", "4_bytes_before_a_READONLY_page", "good" }, *const wn[] = { "10_waiting", "nothing_waiting" }; int a, b_, w_; WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    for (w_ = 0; w_ < 2; w_++) for (b_ = 0; b_ < 8; b_++) for (a = 0; a < 5; a++) {
        SOCKET r, p; char o[900] = ""; BYTE *pg; char *buf; int len, in = 0; DWORD old, n = 0x1440, fl = 0, t0, el, e, x; LONGLONG ret; WSABUF w[2]; HANDLE t = NULL; WSAOVERLAPPED ov; char first[8]; u_long wait = 0;
        if (b_ == 3 && a == 4) continue; if (!CASE("%s.%s.%s.%s", tn[kind], an[a], bn[b_], wn[w_])) continue;
        if (!pair(kind, WSA_FLAG_OVERLAPPED, &r, &p)) { SKIPROW("no_pair"); continue; } limit(r, SO_RCVTIMEO, 600);
        pg = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); memset(pg, '.', 0x2000);
        if (b_ < 3) { VirtualProtect(pg, 0x2000, b_ == 0 ? PAGE_NOACCESS : b_ == 1 ? PAGE_READONLY : PAGE_READWRITE | PAGE_GUARD, &old); buf = (char *)pg; len = 100; } else if (b_ == 3) { buf = NULL; len = 5; } else if (b_ == 7) { buf = (char *)pg; len = 100; }
        else { VirtualProtect(pg + 0x1000, 0x1000, b_ == 5 ? PAGE_NOACCESS : PAGE_READONLY, &old); buf = (char *)pg + (b_ == 4 ? 0 : 0xFFC); len = b_ == 4 ? 0x2000 : 100; }
        if (w_ == 0) { send(p, "0123456789", 10, 0); Sleep(15); ioctlsocket(r, FIONREAD, &wait); in = (int)wait; }
        w[0].buf = a == 4 ? first : buf; w[0].len = a == 4 ? 4 : (ULONG)len; w[1].buf = buf; w[1].len = (ULONG)len; memset(&ov, 0, sizeof ov); if (a == 3) ov.hEvent = WSACreateEvent(); if (w_) t = CreateThread(NULL, 0, late, (void *)(ULONG_PTR)p, 0, NULL); t0 = GetTickCount();
        if (a < 2) CALL(recv(r, buf, len, a ? MSG_PEEK : 0)); else CALL(WSARecv(r, w, a == 4 ? 2 : 1, &n, &fl, a == 3 ? &ov : NULL, NULL));
        ret = g_ret; e = g_err; x = g_exc; if (a == 3 && (!ret || e == 997)) { DWORD q = WaitForSingleObject(ov.hEvent, 500), gf = 0; BOOL g; n = 0x1440; g = q ? FALSE : WSAGetOverlappedResult(r, &ov, &n, FALSE, &gf); SAY(" wait=%lu result=%d(%d) flags=%lX", q, g, g || q ? 0 : WSAGetLastError(), gf); if (q) { CancelIo((HANDLE)r); WaitForSingleObject(ov.hEvent, 500); } }
        el = GetTickCount() - t0; if (a >= 2) SAY(" count=%lu", n); if (b_ >= 4) SAY(" in_the_good_page=%.*s", b_ == 4 || b_ == 7 ? 10 : 4, (char *)pg + (b_ == 4 || b_ == 7 ? 0 : 0xFFC)); { MEMORY_BASIC_INFORMATION m; memset(&m, 0, sizeof m); if (b_ == 2) { VirtualQuery(pg, &m, sizeof m); SAY(" guard=%d", (m.Protect & PAGE_GUARD) != 0); } }
        if (t) { WaitForSingleObject(t, 500); CloseHandle(t); Sleep(20); } after(o, sizeof o, r, p, kind); g_ret = ret; g_err = e; g_exc = x; ROW("%s=%d elapsed=%s%s", w_ ? "waiting" : "FIONREAD", in, span(el), o); closesocket(r); closesocket(p); VirtualFree(pg, 0, MEM_RELEASE); if (a == 3) WSACloseEvent(ov.hEvent);
    }
}

/* ==== 279 ==== */
static void grp_watch(int arg)
{
    static const char *const an[] = { "recv", "WSARecv", "WSARecv.overlapped.data_waits", "WSARecv.overlapped.data_later", "recv.MSG_PEEK", "ReadFile.overlapped.data_later" }; int k, a, z; WSADATA wd; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    for (k = 0; k < 3; k++) for (a = 0; a < 6; a++) for (z = 0; z < 2; z++) if (CASE("%s.%s.%s", tn[k], an[a], z ? "6000_bytes_over_a_page_border" : "10_bytes")) {
        SOCKET r, p; BYTE *m = VirtualAlloc(NULL, 0x6000, MEM_COMMIT | MEM_RESERVE | MEM_WRITE_WATCH, PAGE_READWRITE); void *ad[8]; ULONG_PTR c = 8, i; DWORD gr = 0, n = 0, fl = 0, w; char o[400] = ""; static char d[6000]; WSABUF b; WSAOVERLAPPED ov; LONGLONG ret; DWORD e; int sz = z ? 6000 : 10; UINT u;
        if (!m || !pair(k, WSA_FLAG_OVERLAPPED, &r, &p)) { SKIPROW("no_pair"); continue; } limit(r, SO_RCVTIMEO, 600); memset(d, 'x', sizeof d); memset(m, 0, 0x6000); ResetWriteWatch(m, 0x6000);
        memset(&ov, 0, sizeof ov); ov.hEvent = WSACreateEvent(); b.buf = (char *)m + 0x1800; b.len = 0x4000; if (a != 3 && a != 5) { send(p, d, sz, 0); Sleep(15); }
        if (a == 0 || a == 4) CALL(recv(r, b.buf, (int)b.len, a ? MSG_PEEK : 0)); else if (a == 5) CALL(ReadFile((HANDLE)r, b.buf, b.len, &n, &ov)); else CALL(WSARecv(r, &b, 1, &n, &fl, a > 1 ? &ov : NULL, NULL)); ret = g_ret; e = g_err;
        if (a == 3 || a == 5) { c = 8; u = GetWriteWatch(0, m, 0x6000, ad, &c, &gr); SAY("while_it_waits=%u:%d_pages ", u, (int)c); send(p, d, sz, 0); } if (a > 1 && a != 4) { w = WaitForSingleObject(ov.hEvent, 600); SAY("wait=%lu bytes=%d ", w, (int)ov.InternalHigh); }
        c = 8; u = GetWriteWatch(0, m, 0x6000, ad, &c, &gr); SAY("GetWriteWatch=%u pages:", u); for (i = 0; i < c && i < 8; i++) SAY(" %d", (int)(((BYTE *)ad[i] - m) >> 12)); if (!c) SAY(" none"); g_ret = ret; g_err = e; g_exc = 0; ROW("%s data_there=%d", o, m[0x1800] == 'x'); closesocket(r); closesocket(p); VirtualFree(m, 0, MEM_RELEASE);
    }
}

/* ==== 281 ==== */
static DWORD WINAPI late7(void *v) { Sleep(700); send((SOCKET)(ULONG_PTR)v, "late!", 5, 0); return 0; }     /* a ReadFile that ignores SO_RCVTIMEO comes back with these */
static void grp_filesock(int arg)
{
    static const char *const st[] = { "connected", "after_SD_SEND", "after_SD_RECEIVE", "after_SD_BOTH", "peer_closed", "peer_reset", "not_connected", "closed" }, *const on[] = { "WriteFile", "ReadFile", "send", "WSASend" }, *const fn[] = { "plain_socket", "overlapped_socket", "overlapped_socket.with_OVERLAPPED", "plain_socket.with_OVERLAPPED" }; int s_, o_, f_, k; WSADATA wd; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    for (k = 0; k < 3; k += 2) for (f_ = 0; f_ < 4; f_++) for (s_ = 0; s_ < 8; s_++) for (o_ = 0; o_ < 4; o_++) {
        SOCKET s, p; HANDLE t = NULL; DWORD n = 0x1440, t0; char b[64]; OVERLAPPED ov, *ovp = f_ >= 2 ? &ov : NULL; char o[300] = ""; if (f_ >= 2 && o_ == 2) continue; if (k && (f_ == 3 || o_ > 1)) continue; if (!CASE("%s.%s.%s.%s", tn[k], on[o_], fn[f_], st[s_])) continue;
        if (s_ == 6) { s = WSASocketW(k ? 1 : AF_INET, SOCK_STREAM, 0, NULL, 0, f_ == 0 || f_ == 3 ? 0 : WSA_FLAG_OVERLAPPED); p = INVALID_SOCKET; } else if (!pair(k, f_ == 0 || f_ == 3 ? 0 : WSA_FLAG_OVERLAPPED, &s, &p)) { SKIPROW("no_pair"); continue; }
        limit(s, SO_RCVTIMEO, 150); if (s_ == 1) shutdown(s, SD_SEND); if (s_ == 2) shutdown(s, SD_RECEIVE); if (s_ == 3) shutdown(s, SD_BOTH); if (s_ == 5) { struct linger li = { 1, 0 }; setsockopt(p, SOL_SOCKET, SO_LINGER, (char *)&li, sizeof li); } if (s_ == 4 || s_ == 5) { closesocket(p); p = INVALID_SOCKET; Sleep(20); } if (s_ == 7) closesocket(s);
        memset(&ov, 0, sizeof ov); if (s_ != 7) ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); if (o_ == 1 && (f_ == 0 || f_ == 3) && p != INVALID_SOCKET) t = CreateThread(NULL, 0, late7, (void *)(ULONG_PTR)p, 0, NULL); t0 = GetTickCount(); if (o_ == 0) CALL(WriteFile((HANDLE)s, "hello", 5, &n, ovp)); else if (o_ == 1) CALL(ReadFile((HANDLE)s, b, 5, &n, ovp)); else if (o_ == 2) CALL(send(s, "hello", 5, 0)); else { WSABUF w; w.buf = (char *)"hello"; w.len = 5; CALL(WSASend(s, &w, 1, &n, 0, ovp, NULL)); }
        SAY("elapsed=%s count=%lu", span(GetTickCount() - t0), n); if (t) { WaitForSingleObject(t, 1500); CloseHandle(t); SAY(" (the peer sends 5 after 700 ms)"); } if (ovp && s_ != 7 && (g_err == 997 || (o_ < 2 ? g_ret : !g_ret))) { DWORD w = WaitForSingleObject(ov.hEvent, 300), m = 0; BOOL q; LONGLONG r0 = g_ret; DWORD e0 = g_err; SAY(" wait=%lu", w); if (w) { CancelIoEx((HANDLE)s, &ov); } CALL(q = GetOverlappedResult((HANDLE)s, &ov, &m, TRUE)); (void)q; SAY(" result=%d(%ld) bytes=%lu", (int)g_ret, g_ret ? 0L : (long)g_err, m); g_ret = r0; g_err = e0; }
        if (p != INVALID_SOCKET) { DWORD e = g_err; int r; block(p, 1); r = recv(p, b, 60, 0); SAY(" peer_recv=%s", res(r)); g_err = e; } ROW("%s", o); if (s_ != 7) closesocket(s); if (p != INVALID_SOCKET) closesocket(p); if (ov.hEvent) CloseHandle(ov.hEvent);
    }
}

/* ==== 282 ==== */
static void grp_partial(int arg)
{
    static const char *const an[] = { "ReadFile.socket", "WSARecv.socket", "ReadFile.pipe", "ReadFile.file", "WSARecvFrom.udp" }, *const bn[] = { "second_page_only_reserved", "second_page_committed_later_never_touched", "both_committed", "second_page_NOACCESS" }, *const dn[] = { "10_waiting", "8192_waiting", "nothing_waiting_10_later", "nothing_waiting_8192_later" }; int a, b_, d; WSADATA wd; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    for (a = 0; a < 5; a++) for (b_ = 0; b_ < 4; b_++) for (d = 0; d < 4; d++) if (!(a == 3 && d > 1) && CASE("%s.%s.%s", an[a], bn[b_], dn[d])) {
        SOCKET r = INVALID_SOCKET, p = INVALID_SOCKET; HANDLE h = NULL, q = NULL; BYTE *m = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, b_ == 3 ? PAGE_READWRITE : PAGE_READWRITE); static char data[8192]; OVERLAPPED ov; DWORD n = 0x1440, fl = 0, w, w2, got = 0, old; int sz = d & 1 ? 8192 : 10; char o[700] = ""; LONGLONG ret; DWORD e, x; WCHAR f[MAX_PATH]; WSABUF wb; struct sockaddr_in from; int fl2 = sizeof from;
        memset(data, 'x', sizeof data); VirtualAlloc(m, b_ == 0 ? 0x1000 : 0x2000, MEM_COMMIT, PAGE_READWRITE); if (b_ == 3) VirtualProtect(m + 0x1000, 0x1000, PAGE_NOACCESS, &old); memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (a == 0 || a == 1 || a == 4) { if (!pair(a == 4 ? UDP : TCP, WSA_FLAG_OVERLAPPED, &r, &p)) { SKIPROW("no_pair"); continue; } h = (HANDLE)r; } else if (a == 2) { WCHAR pn[64]; _snwprintf(pn, 64, L"\\\\.\\pipe\\q1440p_%lu_%d_%d", GetCurrentProcessId(), b_, d); h = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 16384, 16384, 0, NULL); q = CreateFileW(pn, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); }
        else { path_in(f, L"part"); h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, data, (DWORD)sz, &w, NULL); CloseHandle(h); h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL); }
        if (d < 2) { if (a == 2) WriteFile(q, data, (DWORD)sz, &w, NULL); else if (a != 3) { send(p, data, sz, 0); Sleep(15); } } wb.buf = (char *)m; wb.len = 0x2000;
        if (a == 1) CALL(WSARecv(r, &wb, 1, &n, &fl, &ov, NULL)); else if (a == 4) CALL(WSARecvFrom(r, &wb, 1, &n, &fl, (struct sockaddr *)&from, &fl2, &ov, NULL)); else CALL(ReadFile(h, m, 0x2000, &n, &ov));
        ret = g_ret; e = g_err; x = g_exc; if (d >= 2) { if (a == 2) WriteFile(q, data, (DWORD)sz, &w, NULL); else send(p, data, sz, 0); }
        if (e == 997 || (a == 1 || a == 4 ? !ret : ret)) { w2 = WaitForSingleObject(ov.hEvent, 500); if (w2) CancelIoEx(h, &ov); CALL(GetOverlappedResult(h, &ov, &got, TRUE)); SAY("wait=%lu result=%d(%ld) bytes=%lu", w2, (int)g_ret, g_ret ? 0L : (long)g_err, got); } else SAY("not_started count=%lu", n);
        SAY(" first_page=%c", m[0] ? m[0] : '0'); if (a == 0 || a == 1 || a == 4) { char c[32]; int k; block(r, 1); Sleep(10); k = recv(r, c, 32, 0); SAY(" next_recv=%s", res(k)); k = send(p, "again", 5, 0); SAY(" peer_sends=%s", res(k)); Sleep(15); k = recv(r, c, 5, 0); SAY(" then_recv=%s", res(k)); closesocket(p); closesocket(r); } else { CloseHandle(h); if (q) CloseHandle(q); }
        g_ret = ret; g_err = e; g_exc = x; ROW("%s", o); CloseHandle(ov.hEvent); VirtualFree(m, 0, MEM_RELEASE);
    }
}

static const Group groups[] = {
    { "net_env", grp_env, 0, 0, 5000 }, { "line206", grp_line206, 0, 0, 5000 }, { "filesock", grp_filesock, 0, 0, 20000 }, { "badpage_tcp", grp_badpage, TCP, 0, 20000 }, { "badpage_udp", grp_badpage, UDP, 0, 20000 }, { "badpage_unix", grp_badpage, UNIX, 0, 20000 },
    { "waitall", grp_waitall, 0, 0, 25000 }, { "watch", grp_watch, 0, 0, 10000 }, { "partial", grp_partial, 0, 0, 12000 },
};
static const Group groups_b[] = { { "sendlimit2", grp_sendlimit, 1, 0, 40000 } };
#ifndef HALF
#define HALF 0
#endif
int main(int argc, char **argv)
{
    (void)guarded;
    if (HALF) return frame_main(argc, argv, groups_b, 1, "q1440send");
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440netrest");
}
